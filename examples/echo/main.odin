package main

import async "shared:async"
import "core:fmt"
import "core:net"
import "core:os"

Server :: struct {
	runtime:  ^async.Runtime,
	task:     async.Task,
	listener: async.Socket,
}
Connection :: struct {
	task:           async.Task,
	socket:         async.Socket,
	buffer:         [4096]byte,
	count, written: int,
}

accept_connections :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^Server)data

	for _ in 0 ..< 32 {
		fd, err := async.accept(s.listener)
		if err.kind == .Pending {
			return .Waiting
		}
		if err.kind != .None {
			return .Done
		}
		c := new(Connection)
		c.task = {
			resume  = echo,
			data    = c,
			on_done = dispose_connection,
		}

		if async.register(s.runtime, &c.task).kind != .None {
			net.close(fd)
			free(c)
			continue
		}

		c.socket, err = async.adopt(s.runtime, &c.task, fd)

		if err.kind != .None {
			async.unregister(s.runtime, &c.task)
			free(c)
			continue
		}

		async.wake(s.runtime, &c.task)
	}

	return .Yield
}

echo :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^Connection)data

	for _ in 0 ..< 64 {
		if c.count == 0 {
			n, err := async.read(c.socket, c.buffer[:])
			if err.kind == .Pending {
				return .Waiting
			}
			if err.kind != .None {
				return .Done
			}
			c.count = n
		}

		n, err := async.write(c.socket, c.buffer[c.written:c.count])
		c.written += n
		if err.kind == .Pending {
			return .Waiting
		}
		if err.kind != .None {
			return .Done
		}

		if c.written == c.count {
			c.count = 0
			c.written = 0
		}
	}

	return .Yield
}

dispose_connection :: proc(data: rawptr) {
	// The library has already closed task-owned sockets and removed I/O watches.
	free(cast(^Connection)data)
}

main :: proc() {
	runtime: async.Runtime

	if err := async.init(&runtime, {workers = 4, task_capacity = 1024, io_capacity = 1024}); err.kind != .None {
		fmt.eprintln(err)
		return
	}

	defer async.destroy(&runtime)

	s := Server {
		runtime = &runtime,
	}

	s.task = {
		resume = accept_connections,
		data   = &s,
	}

	if err := async.register(&runtime, &s.task); err.kind != .None {
		fmt.eprintln(err)
		return
	}

	listener, err := async.listen(&runtime, &s.task, {net.IP4_Loopback, 0})

	if err.kind != .None {
		fmt.eprintln(err)
		return
	}

	s.listener = listener
	endpoint, ep_err := async.bound_endpoint(listener)

	if ep_err.kind != .None {
		fmt.eprintln(ep_err)
		return
	}

	async.wake(&runtime, &s.task)

	if err := async.start(&runtime); err.kind != .None {
		fmt.eprintln(err)
		return
	}

	fmt.printf("ready %d\n", endpoint.port)
	os.flush(os.stdout)

	// The controller can block; pool callbacks use nonblocking I/O only.
	stop: [1]byte
	os.read(os.stdin, stop[:])
	async.shutdown(&runtime)

	if err := async.join(&runtime); err.kind != .None {
		fmt.eprintln(err)
	}
}
