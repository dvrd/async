package main

import async "../../../.."
import "core:fmt"
import "core:net"
import "core:os"
import "core:sync"
import "core:time"

Server :: struct {
	runtime:  ^async.Runtime,
	task:     async.Task,
	listener: async.Socket,
	live:     i64,
}
Peer :: struct {
	task:          async.Task,
	socket:        async.Socket,
	server:        ^Server,
	deadline:      async.Deadline,
	buffer:        [4]u8,
	read, written: int,
}

accept_peers :: proc(data: rawptr) -> async.Resume_Result {
	server := cast(^Server)data

	for _ in 0 ..< 32 {
		fd, error := async.accept(server.listener)

		if error.kind == .Pending {
			return .Waiting
		}

		if error.kind != .None {
			return .Done
		}

		peer := new(Peer)
		peer.server = server
		peer.task = {
			resume  = exchange,
			data    = peer,
			on_done = dispose,
		}

		if async.register(server.runtime, &peer.task).kind != .None {
			net.close(fd)
			free(peer)
			continue
		}

		peer.socket, error = async.adopt(server.runtime, &peer.task, fd)

		if error.kind != .None {
			async.unregister(server.runtime, &peer.task)
			free(peer)
			continue
		}

		sync.atomic_add(&server.live, 1)
		async.wake(server.runtime, &peer.task)
	}

	return .Yield
}
exchange :: proc(data: rawptr) -> async.Resume_Result {
	peer := cast(^Peer)data

	for _ in 0 ..< 32 {
		if peer.deadline.epoch == 0 {
			peer.deadline = async.deadline_after(peer.server.runtime, 30 * time.Second)
		}

		if peer.read < 4 {
			count, error := async.read(peer.socket, peer.buffer[peer.read:], peer.deadline)
			peer.read += count

			if error.kind == .Pending {
				return .Waiting
			}

			if error.kind != .None {
				return .Done
			}

			if peer.read < 4 {
				continue
			}

			if string(peer.buffer[:]) == "quit" {
				return .Done
			}

			assert(string(peer.buffer[:]) == "ping")
		}

		response := transmute([]u8)string("pong")
		count, error := async.write(peer.socket, response[peer.written:], peer.deadline)
		peer.written += count

		if error.kind == .Pending {
			return .Waiting
		}

		if error.kind != .None {
			return .Done
		}

		if peer.written == 4 {
			peer.read = 0
			peer.written = 0
			peer.deadline = {}
		}
	}

	return .Yield
}
dispose :: proc(data: rawptr) {
	peer := cast(^Peer)data
	sync.atomic_add(&peer.server.live, -1)
	free(peer)
}
main :: proc() {
	runtime: async.Runtime
	assert(async.init(&runtime, {workers = 2, task_capacity = 4, io_capacity = 4}).kind == .None)
	defer async.destroy(&runtime)
	server := Server {
		runtime = &runtime,
	}

	server.task = {
		resume = accept_peers,
		data   = &server,
	}

	assert(async.register(&runtime, &server.task).kind == .None)
	listener, error := async.listen(&runtime, &server.task, {net.IP4_Loopback, 0}, backlog = 8192)
	assert(error.kind == .None)
	server.listener = listener
	endpoint, be := async.bound_endpoint(listener)
	assert(be.kind == .None)
	async.wake(&runtime, &server.task)
	assert(async.start(&runtime).kind == .None)
	fmt.printf("ready %d\n", endpoint.port)
	os.flush(os.stdout)
	command: [1]u8

	for {
		count, read_error := os.read(os.stdin, command[:])

		if count != 1 || read_error != nil {
			break
		}

		if command[0] == 'g' {
			assert(async.reserve(&runtime, {tasks = 65540, io = 65537}).kind == .None)
		}

		if command[0] == 's' {
			break
		}

		capacity := async.capacity(&runtime)
		fmt.printf("state %d %d %d\n", capacity.tasks, capacity.io, sync.atomic_load(&server.live))
		os.flush(os.stdout)
	}

	async.shutdown(&runtime)
	assert(async.join(&runtime).kind == .None)
	assert(sync.atomic_load(&server.live) == 0)
	fmt.println("stopped")
	os.flush(os.stdout)
}
