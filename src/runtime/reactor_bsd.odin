#+build darwin, freebsd, openbsd, netbsd
package async_runtime

import "core:c"
import "core:net"
import kq "core:sys/kqueue"
import "core:sys/posix"
import "core:time"

_Platform_Error :: posix.Errno

clock_tick :: proc "contextless" () -> time.Tick {
	return time.tick_now()
}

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

DARWIN_SO_NWRITE :: 0x1024

socket_unconfirmed :: proc(socket: net.TCP_Socket) -> (int, Error) {
	when ODIN_OS == .Darwin {
		queued: c.int
		size := posix.socklen_t(size_of(queued))
		option := posix.Sock_Option(DARWIN_SO_NWRITE)

		if posix.getsockopt(posix.FD(socket), posix.SOL_SOCKET, option, &queued, &size) != .OK {
			return 0, posix.errno()
		}

		return int(queued), {}
	} else {
		return 0, .Unsupported_Operation
	}
}

socket_limit_unsent :: proc(_: net.TCP_Socket, _: int) -> Error {
	return .Unsupported_Operation
}

socket_give_up :: proc(_: net.TCP_Socket, _: time.Duration) -> (bool, Error) {
	return false, .Unsupported_Operation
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
	if error := set_close_on_exec(net.TCP_Socket(fd)); error != nil {
		return error
	}

	change := [1]kq.KEvent{{ident = 0, filter = .User, flags = { .Add, .Clear }}}
	zero: posix.timespec
	_, result := reactor_kevent(r, change[:], nil, &zero)

	return result
}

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
	events: [128]kq.KEvent = ---
	ts: posix.timespec
	ptr: ^posix.timespec

	if timeout >= 0 {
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
