#+build darwin, freebsd, openbsd, netbsd
package async_runtime

import "core:c"
import "core:net"
import kq "core:sys/kqueue"
import "core:sys/posix"
import "core:time"

_Platform_Error :: posix.Errno

// clock_tick is time.tick_now, which reads the clock without a system call
// here (the Linux backend reads it through the vDSO).
clock_tick :: proc "contextless" () -> time.Tick {
	return time.tick_now()
}

// clock_wall is time.now, as clock_tick is time.tick_now.
clock_wall :: proc "contextless" () -> time.Time {
	return time.now()
}

when ODIN_OS == .Darwin {
	KEvent64 :: struct {
		ident:  u64,
		filter: i16,
		flags:  u16,
		fflags: u32,
		data:   i64,
		udata:  u64,
		ext:    [2]u64,
	}

	foreign import system "system:System"
	foreign system {
		@(link_name = "kevent64")
		kernel_kevent64 :: proc(
			fd: i32,
			changes: [^]KEvent64,
			nc: c.int,
			events: [^]KEvent64,
			ne: c.int,
			flags: c.uint,
			timeout: ^posix.timespec,
		) -> c.int ---
	}
}

reactor_kevent :: proc(
	r: ^Reactor,
	changes: []kq.KEvent,
	events: []kq.KEvent,
	timeout: ^posix.timespec,
) -> (
	int,
	Error,
) {
	for {
		when ODIN_OS == .Darwin {
			cb: [2]KEvent64
			eb: [128]KEvent64

			for event, i in changes {
				cb[i] = {
					ident  = u64(event.ident),
					filter = i16(event.filter),
					flags  = transmute(u16)event.flags,
					fflags = transmute(u32)event.fflags,
					udata  = u64(uintptr(event.udata)),
				}
			}

			flags :=
				c.uint(1) if timeout != nil &&
				timeout.tv_sec == 0 &&
				timeout.tv_nsec == 0 else c.uint(0)
			n := kernel_kevent64(
				r.kernel,
				raw_data(cb[:]),
				c.int(len(changes)),
				raw_data(eb[:]),
				c.int(len(events)),
				flags,
				timeout,
			)

			if n < 0 {
				err := posix.errno()

				if err == .EINTR {
					if len(changes) > 0 {
						continue
					}

					return 0, {}
				}

				return 0, Platform_Error(i32(err))
			}

			for &event, i in events[:n] {
				event = {
					ident  = uintptr(eb[i].ident),
					filter = kq.Filter(eb[i].filter),
					flags  = transmute(kq.Flags)eb[i].flags,
					data   = c.long(eb[i].data),
					udata  = rawptr(uintptr(eb[i].udata)),
				}
			}

			return int(n), {}
		} else {
			n, err := kq.kevent(kq.KQ(r.kernel), changes, events, timeout)

			if err == .EINTR {
				if len(changes) > 0 {
					continue
				}

				return 0, {}
			}

			if err != nil {
				return 0, Platform_Error(i32(err))
			}

			return int(n), {}
		}
	}
}

reactor_kernel_init :: proc(r: ^Reactor) -> Error {
	fd, err := kq.kqueue()

	if err != nil {
		return Platform_Error(i32(err))
	}

	r.kernel = i32(fd)
	// A kqueue is not inherited across fork, but it survives an exec.
	if error := set_close_on_exec(net.TCP_Socket(fd)); error != nil {
		return error
	}

	change := [1]kq.KEvent{{ident = 0, filter = .User, flags = { .Add, .Clear }}}
	zero: posix.timespec
	_, result := reactor_kevent(r, change[:], nil, &zero)

	return result
}

// Only read interest stays registered. A write filter with EV_CLEAR would
// report every ACK that frees send space, an event per response for nothing:
// reactor_kernel_arm_write asks for one write event when a wait needs it.
reactor_kernel_attach :: proc(r: ^Reactor, socket: net.TCP_Socket, token: u64) -> Error {
	changes := [1]kq.KEvent {
		{
			ident = uintptr(socket),
			filter = .Read,
			flags = { .Add, .Clear },
			udata = rawptr(uintptr(token)),
		},
	}

	zero: posix.timespec
	_, err := reactor_kevent(r, changes[:], nil, &zero)

	return err
}

// One write event, reported at once when the socket is writable already
// (kqueue checks the filter as it adds it) and then dropped by the kernel.
// Adding it again before it fired replaces it.
reactor_kernel_arm_write :: proc(r: ^Reactor, socket: net.TCP_Socket, token: u64) -> Error {
	changes := [1]kq.KEvent {
		{
			ident = uintptr(socket),
			filter = .Write,
			flags = { .Add, .One_Shot },
			udata = rawptr(uintptr(token)),
		},
	}

	zero: posix.timespec
	_, err := reactor_kevent(r, changes[:], nil, &zero)

	return err
}

// kqueue keys its filters on the descriptor and drops them when that
// descriptor closes, a dup included: nothing to remove first.
reactor_kernel_detach :: proc(_: ^Reactor, _: net.TCP_Socket) {}

reactor_kernel_interrupt :: proc(r: ^Reactor) -> Error {
	change := [1]kq.KEvent{{ident = 0, filter = .User, fflags = {user = { .Trigger }}}}
	zero: posix.timespec
	_, err := reactor_kevent(r, change[:], nil, &zero)

	return err
}

REACTOR_KERNEL_WAIT_LIMIT :: 24 * time.Hour

reactor_kernel_wait :: proc(
	r: ^Reactor,
	output: []Ready_Event,
	timeout: time.Duration,
) -> (int, Error) {
	events: [128]kq.KEvent
	ts: posix.timespec
	ptr: ^posix.timespec

	if timeout >= 0 {
		// The kernel rejects a timespec too far in the future (EINVAL from about
		// 100 years), and a failed wait stops the runtime. A capped wait only
		// returns early: the next poll computes its timeout again.
		wait := min(timeout, REACTOR_KERNEL_WAIT_LIMIT)
		ts = {
			tv_sec  = posix.time_t(wait / time.Second),
			tv_nsec = c.long(wait % time.Second),
		}; ptr = &ts
	}

	n, err := reactor_kevent(r, nil, events[:], ptr)

	if err != nil {
		return 0, err
	}

	count := 0

	for event in events[:n] {
		if event.filter == .User {
			continue
		}

		// kevent sets EV_ERROR on a changelist entry it rejected, with errno
		// in data. This wait passes a nil changelist. A fault on one socket
		// arrives as EV_EOF on that filter and is reported as readiness below,
		// as EPOLLERR is on Linux. EV_ERROR here fails the wait, and a failed
		// wait stops the runtime.
		if .Error in event.flags {
			return 0, Platform_Error(i32(event.data))
		}

		directions: Directions
		if event.filter == .Read {
			directions += { .Read }
		}

		if event.filter == .Write {
			directions += { .Write }
		}

		output[count] = {
			token      = u64(uintptr(event.udata)),
			directions = directions,
			closed     = event.filter == .Read && .EOF in event.flags,
		}

		count += 1
	}

	return count, {}
}

reactor_kernel_destroy :: proc(r: ^Reactor) {
	if r.kernel >= 0 {
		posix.close(posix.FD(r.kernel))
		r.kernel = -1
	}
}
