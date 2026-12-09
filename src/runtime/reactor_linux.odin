#+build linux
package async_runtime

import "core:net"
import linux "core:sys/linux"
import "core:time"

_Platform_Error :: linux.Errno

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

reactor_kernel_wait :: proc(
	r: ^Reactor,
	output: []Ready_Event,
	timeout: time.Duration,
) -> (int, Error) {
	events: [128]linux.EPoll_Event
	ms :=
		i32(-1) if \
			timeout < 0 else \
			i32(min((timeout + time.Millisecond - 1) / time.Millisecond, time.Duration(max(i32))))
	result := linux.syscall(
		linux.SYS_epoll_pwait,
		linux.Fd(r.kernel),
		raw_data(events[:]),
		i32(len(events)),
		ms,
		rawptr(nil),
		uintptr(8),
	)

	if result < 0 {
		err := linux.Errno(-result)

		if err == .EINTR {
			return 0, {}
		}

		return 0, err
	}

	count := 0

	for event in events[:int(result)] {
		if event.data.u64 == 0 {
			value: u64
			_, err := linux.read(linux.Fd(r.wake_fd), (cast(^[8]byte)&value)[:])

			if err != nil && err != .EAGAIN && err != .EINTR {
				return 0, err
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
