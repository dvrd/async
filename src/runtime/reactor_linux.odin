#+build linux
package async_runtime

import "core:net"
import linux "core:sys/linux"
import "core:sys/posix"
import "core:time"

_Platform_Error :: linux.Errno

// The clock of time.tick_now, which core:sys/posix does not name.
CLOCK_MONOTONIC_RAW :: posix.Clock(4)

// clock_tick reads the clock time.tick_now reads. time.tick_now and time.now
// make a system call on Linux; the C library's clock_gettime reads the vDSO.
clock_tick :: proc "contextless" () -> time.Tick {
	t: posix.timespec
	posix.clock_gettime(CLOCK_MONOTONIC_RAW, &t)

	return { _nsec = i64(t.tv_sec) * 1e9 + i64(t.tv_nsec) }
}

// clock_wall is time.now through the vDSO, as clock_tick is time.tick_now.
clock_wall :: proc "contextless" () -> time.Time {
	t: posix.timespec
	posix.clock_gettime(.REALTIME, &t)

	return { _nsec = i64(t.tv_sec) * 1e9 + i64(t.tv_nsec) }
}

reactor_kernel_init :: proc(r: ^Reactor) -> Error {
	fd, err := linux.epoll_create1({ .FDCLOEXEC })

	if err != nil {
		return err
	}

	r.kernel = i32(fd)
	fd, err = linux.eventfd(0, { .NONBLOCK, .CLOEXEC })
	if err != nil {
		return err
	}

	r.wake_fd = i32(fd)
	event := linux.EPoll_Event {
		events = { .IN },
		data = { u64 = 0 },
	}

	err = linux.epoll_ctl(linux.Fd(r.kernel), .ADD, fd, &event)
	if err != nil {
		return err
	}

	return {}
}

reactor_kernel_attach :: proc(r: ^Reactor, socket: net.TCP_Socket, token: u64) -> Error {
	event := linux.EPoll_Event {
		events = { .IN, .OUT, .RDHUP, .ET },
		data = { u64 = token },
	}

	for {
		err := linux.epoll_ctl(linux.Fd(r.kernel), .ADD, linux.Fd(socket), &event)

		if err == .EINTR {
			continue
		}

		if err != nil {
			return err
		}

		return {}
	}
}

// Write interest stays registered, edge-triggered: Linux reports a socket
// writable again only after a send found its buffer full (SOCK_NOSPACE), not
// on every ACK as kqueue does, so a wait needs nothing more.
reactor_kernel_arm_write :: proc(_: ^Reactor, _: net.TCP_Socket, _: u64) -> Error {
	return {}
}

// reactor_kernel_detach removes a descriptor before it is closed. epoll keeps
// an interest until every descriptor of its open file description is closed,
// so closing a dup of a socket that is still open elsewhere (the HTTP/3 client
// watches its lane socket through one) would leave the interest behind: it
// reports events with a stale token, and the next dup that reuses the number
// fails to attach with EEXIST.
reactor_kernel_detach :: proc(r: ^Reactor, socket: net.TCP_Socket) {
	for {
		err := linux.epoll_ctl(linux.Fd(r.kernel), .DEL, linux.Fd(socket), nil)

		if err == .EINTR {
			continue
		}

		return
	}
}

reactor_kernel_interrupt :: proc(r: ^Reactor) -> Error {
	one := u64(1)

	for {
		_, err := linux.write(linux.Fd(r.wake_fd), (cast(^[8]byte)&one)[:])

		if err == .EINTR {
			continue
		}

		if err != nil && err != .EAGAIN {
			return err
		}

		return {}
	}
}

// The kernel wait's timeout as epoll_pwait2 takes it, rounded up to the next
// microsecond so a deadline is never woken early. Zero polls; a negative
// timeout is unbounded (a nil timespec), a wait for an event without end.
reactor_kernel_timespec :: proc(timeout: time.Duration) -> (ts: linux.Time_Spec, bounded: bool) {
	if timeout < 0 {
		return {}, false
	}

	rounded := timeout

	part := timeout % time.Microsecond

	if part != 0 && timeout <= max(time.Duration) - time.Microsecond {
		rounded += time.Microsecond - part
	}

	return { time_sec = uint(rounded / time.Second), time_nsec = uint(rounded % time.Second) }, true
}

// epoll_pwait's timeout in whole milliseconds, rounded up: the wait of a
// kernel or seccomp profile that refuses epoll_pwait2.
reactor_kernel_wait_ms :: proc(timeout: time.Duration) -> i32 {
	if timeout < 0 {
		return -1
	}

	ms := timeout / time.Millisecond

	if timeout % time.Millisecond != 0 {
		ms += 1
	}

	return i32(min(ms, time.Duration(max(i32))))
}

// Waits for events up to timeout. epoll_pwait2 takes the timeout to the
// nanosecond, so a sub-millisecond deadline (a QUIC pacer's) is kept;
// epoll_pwait, which counts whole milliseconds, serves a kernel older than
// 5.11 (ENOSYS) or a seccomp profile that does not know the call (EPERM, as
// older Docker profiles answer), remembered in pwait2_refused so the call is
// not tried again.
reactor_kernel_wait :: proc(
	r: ^Reactor,
	output: []Ready_Event,
	timeout: time.Duration,
) -> (int, Error) {
	events: [128]linux.EPoll_Event
	result: i32
	err: linux.Errno

	if !r.pwait2_refused {
		ts, bounded := reactor_kernel_timespec(timeout)
		result, err = linux.epoll_pwait2(
			linux.Fd(r.kernel),
			raw_data(events[:]),
			i32(len(events)),
			&ts if bounded else nil,
			nil,
		)
		r.pwait2_refused = err == .ENOSYS || err == .EPERM
	}

	if r.pwait2_refused {
		raw := linux.syscall(
			linux.SYS_epoll_pwait,
			linux.Fd(r.kernel),
			raw_data(events[:]),
			i32(len(events)),
			reactor_kernel_wait_ms(timeout),
			rawptr(nil),
			uintptr(8),
		)
		result, err = i32(max(raw, 0)), linux.Errno(-min(raw, 0))
	}

	if err == .EINTR {
		return 0, {}
	}

	if err != nil {
		return 0, err
	}

	count := 0

	for event in events[:int(result)] {
		if event.data.u64 == 0 {
			value: u64
			_, read_err := linux.read(linux.Fd(r.wake_fd), (cast(^[8]byte)&value)[:])

			if read_err != nil && read_err != .EAGAIN && read_err != .EINTR {
				return 0, read_err
			}

			continue
		}

		directions: Directions
		if .IN in event.events ||
		   .RDHUP in event.events ||
		   .HUP in event.events ||
		   .ERR in event.events {
			directions += { .Read }
		}

		if .OUT in event.events || .HUP in event.events || .ERR in event.events {
			directions += { .Write }
		}

		output[count] = {
			token      = event.data.u64,
			directions = directions,
			closed     = .RDHUP in event.events || .HUP in event.events || .ERR in event.events,
		}; count += 1
	}

	return count, {}
}

reactor_kernel_destroy :: proc(r: ^Reactor) {
	if r.wake_fd >= 0 {
		linux.close(linux.Fd(r.wake_fd))
		r.wake_fd = -1
	}

	if r.kernel >= 0 {
		linux.close(linux.Fd(r.kernel))
		r.kernel = -1
	}
}
