#+build linux
package async_runtime

import "core:net"
import linux "core:sys/linux"
import "core:sys/posix"
import "core:time"

_Platform_Error :: linux.Errno

CLOCK_MONOTONIC_RAW :: posix.Clock(4)
SIOCOUTQ :: 0x5411

clock_tick :: proc "contextless" () -> time.Tick {
	t: posix.timespec
	posix.clock_gettime(CLOCK_MONOTONIC_RAW, &t)

	return { _nsec = i64(t.tv_sec) * 1e9 + i64(t.tv_nsec) }
}

clock_wall :: proc "contextless" () -> time.Time {
	t: posix.timespec
	posix.clock_gettime(.REALTIME, &t)

	return { _nsec = i64(t.tv_sec) * 1e9 + i64(t.tv_nsec) }
}

socket_unconfirmed :: proc(socket: net.TCP_Socket) -> (int, Error) {
	queued: i32
	result := int(linux.ioctl(linux.Fd(socket), SIOCOUTQ, uintptr(&queued)))

	if result < 0 {
		return 0, linux.Errno(-result)
	}

	return int(queued), {}
}

socket_limit_unsent :: proc(socket: net.TCP_Socket, octets: int) -> Error {
	limit := i32(octets)
	error := linux.setsockopt(linux.Fd(socket), linux.SOL_TCP, .NOTSENT_LOWAT, &limit)

	return error if error != nil else {}
}

TCP_Info_Start :: struct {
	state, ca_state, retransmits, probes: u8,
	backoff, options, scales, flags:      u8,
	rto, ato, snd_mss, rcv_mss:           u32,
	unacked, sacked, lost, retrans:       u32,
	fackets, last_data_sent:              u32,
	last_ack_sent, last_data_recv:        u32,
	last_ack_recv:                        u32,
}

#assert(offset_of(TCP_Info_Start, retransmits) == 2)
#assert(offset_of(TCP_Info_Start, last_ack_recv) == 56)

socket_give_up :: proc(
	socket: net.TCP_Socket,
	farewell: time.Duration,
) -> (
	says_farewell: bool,
	error: Error,
) {
	info: TCP_Info_Start

	if _, failed := linux.getsockopt(linux.Fd(socket), linux.SOL_TCP, .INFO, &info); failed != nil {
		return false, failed
	}

	peer_answers := info.retransmits == 0

	if peer_answers || farewell == 0 {
		if failed := net.set_option(socket, .Linger, time.Duration(0)); failed != nil {
			return false, network_error(failed)
		}

		return false, {}
	}

	silent_for_at_most := info.last_ack_recv + u32(farewell / time.Millisecond)
	failed := linux.setsockopt(
		linux.Fd(socket),
		linux.SOL_TCP,
		.USER_TIMEOUT,
		&silent_for_at_most,
	)

	if failed != nil {
		return false, failed
	}

	return true, {}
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

reactor_kernel_arm_write :: proc(_: ^Reactor, _: net.TCP_Socket, _: u64) -> Error {
	return {}
}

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

reactor_kernel_wait :: proc(
	r: ^Reactor,
	output: []Ready_Event,
	timeout: time.Duration,
) -> (int, Error) {
	events: [128]linux.EPoll_Event = ---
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
