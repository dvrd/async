package main

import async "shared:async"
import http "shared:async/http"
import rt "base:runtime"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:time"

// Counts requested host/runtime grants. Headers, thread stacks, formatting and
// libc caches are not mislabeled as live application bytes or known retention.
Counter :: struct {
	mu:         sync.Mutex,
	backing:    mem.Allocator,
	live, peak: u64,
}
Header :: struct {
	raw:             []u8,
	size, alignment: int,
}
counted :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	p := cast(^Counter)data
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed:
		if size < 0 || alignment < 1 {
			return nil, .Invalid_Argument
		}
		align := max(alignment, align_of(Header))
		if size > max(int) - size_of(Header) - align {
			return nil, .Out_Of_Memory
		}
		raw, error := p.backing.procedure(
			p.backing.data,
			mode,
			size + size_of(Header) + align,
			align,
			nil,
			0,
			location,
		)
		if error != nil {
			return nil, error
		}
		address := (uintptr(raw_data(raw)) + uintptr(size_of(Header) + align - 1)) &~ uintptr(align - 1)
		header := cast(^Header)(address - uintptr(size_of(Header)))
		header^ = {raw, size, align}
		sync.lock(&p.mu)
		p.live += u64(size)
		p.peak = max(p.peak, p.live)
		sync.unlock(&p.mu)
		return (cast([^]u8)address)[:size], nil
	case .Free:
		if old_memory == nil {
			return nil, nil
		}
		header := (cast(^Header)(uintptr(old_memory) - uintptr(size_of(Header))))^
		sync.lock(&p.mu)
		assert(p.live >= u64(header.size))
		p.live -= u64(header.size)
		sync.unlock(&p.mu)
		return p.backing.procedure(
			p.backing.data,
			.Free,
			0,
			header.alignment,
			raw_data(header.raw),
			len(header.raw),
			location,
		)
	case .Resize, .Resize_Non_Zeroed:
		if old_memory == nil {
			return counted(data, .Alloc, size, alignment, nil, 0, location)
		}
		header := (cast(^Header)(uintptr(old_memory) - uintptr(size_of(Header))))^
		next, error := counted(data, .Alloc, size, alignment, nil, 0, location)
		if error != nil {
			return nil, error
		}
		copy(next, (cast([^]u8)old_memory)[:min(size, header.size)])
		_, _ = counted(data, .Free, 0, alignment, old_memory, old_size, location)
		return next, nil
	case .Query_Features:
		(cast(^mem.Allocator_Mode_Set)old_memory)^ = {
			.Alloc,
			.Alloc_Non_Zeroed,
			.Free,
			.Resize,
			.Resize_Non_Zeroed,
			.Query_Features,
		}
		return nil, nil
	}
	return nil, .Mode_Not_Implemented
}

Server :: struct {
	runtime:     async.Runtime,
	task:        async.Task,
	listener:    async.Socket,
	allocator:   mem.Allocator,
	counter:     ^Counter,
	protocol:    string,
	payload:     []u8,
	header:      [128]u8,
	header_size: int,
	live:        i64,
}
Peer :: struct {
	server:                   ^Server,
	task:                     async.Task,
	socket:                   async.Socket,
	deadline:                 async.Deadline,
	request:                  [4096]u8,
	used, header_at, body_at: int,
	writing, blocking:        bool,
}

parse_http :: proc(p: ^Peer) -> (bool, bool) {
	text := string(p.request[:p.used])
	end := strings.index(text, "\r\n\r\n")

	if end < 0 {
		return false, p.used < len(p.request)
	}

	if end + 4 != p.used {
		return false, false
	} // No body/pipelining in this load profile.
	first := strings.index(text, "\r\n")

	if first < 0 {
		return false, false
	}

	line := text[:first]

	if line == "GET /cheap HTTP/1.1" {
		p.blocking = false
	} else if line == "GET /block HTTP/1.1" {
		p.blocking = true
	} else {
		return false, false
	}

	at := first + 2
	host := false

	for at < end {
		n := strings.index(text[at:], "\r\n")

		if n < 0 {
			return false, false
		}

		field := text[at:at + n]
		colon := strings.index_byte(field, ':')

		if colon <= 0 {
			return false, false
		}

		name, value := field[:colon], strings.trim(field[colon + 1:], " \t")

		if !http.header_name_valid(name) || !http.header_value_valid(value) {
			return false, false
		}

		if strings.equal_fold(name, "Host") {
			if host || len(value) == 0 {
				return false, false
			}; host = true
		}

		if strings.equal_fold(name, "Transfer-Encoding") {
			return false, false
		}

		if strings.equal_fold(name, "Content-Length") && value != "0" {
			return false, false
		}

		at += n + 2
	}

	return host, host
}

serve_peer :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Peer)data

	if async.cancelled(&p.task) {
		return .Done
	}

	for _ in 0 ..< 32 {
		if !p.writing {
			if p.deadline.epoch == 0 {
				p.deadline = async.deadline_after(&p.server.runtime, 5 * time.Second)
			}

			size := 8 if p.server.protocol == "tcp" else len(p.request)
			n, error := async.read(p.socket, p.request[p.used:size], p.deadline)
			p.used += n

			if error.kind == .Pending {
				return .Waiting
			}

			if error.kind != .None {
				return .Done
			}

			ready := false

			if p.server.protocol == "tcp" {
				if p.used == 8 {
					route :=
						u32(p.request[4]) << 24 | u32(p.request[5]) << 16 | u32(p.request[6]) << 8 | u32(p.request[7])

					if route > 1 {
						return .Done
					}

					p.blocking = route == 1
					ready = true
				}
			} else {
				parsed, valid := parse_http(p)

				if !valid {
					return .Done
				}

				ready = parsed
			}

			if !ready {
				continue
			}

			// Core time.sleep calls POSIX nanosleep here: it blocks this OS worker,
			// unlike an async timer or a job submitted to a separate blocking pool.
			if p.blocking {
				time.sleep(2 * time.Millisecond)
			}

			p.writing = true
		}

		if p.server.protocol == "http1" && p.header_at < p.server.header_size {
			n, error := async.write(p.socket, p.server.header[p.header_at:p.server.header_size], p.deadline)
			p.header_at += n

			if error.kind == .Pending {
				return .Waiting
			}

			if error.kind != .None {
				return .Done
			}

			if p.header_at < p.server.header_size {
				continue
			}
		}

		n, error := async.write(p.socket, p.server.payload[p.body_at:], p.deadline)
		p.body_at += n

		if error.kind == .Pending {
			return .Waiting
		}

		if error.kind != .None {
			return .Done
		}

		if p.body_at == len(p.server.payload) {
			p.used = 0
			p.header_at = 0
			p.body_at = 0
			p.writing = false
			p.deadline = {}
		}
	}

	return .Yield
}
peer_done :: proc(data: rawptr) {
	p := cast(^Peer)data
	sync.atomic_add(&p.server.live, -1)
	free(p, p.server.allocator)
}
accept_peers :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^Server)data

	for _ in 0 ..< 32 {
		fd, error := async.accept(s.listener)

		if error.kind == .Pending {
			return .Waiting
		}

		if error.kind != .None {
			return .Done
		}

		if sync.atomic_load(&s.live) >= 64 {
			net.close(fd)
			continue
		}

		// Match the Go/Tokio hosts explicitly; do not rely on accept defaults.
		assert(net.set_option(fd, .TCP_Nodelay, true) == nil)
		p, cause := new(Peer, s.allocator)

		if cause != nil {
			net.close(fd)
			continue
		}

		p.server = s
		p.task = {
			data    = p,
			resume  = serve_peer,
			on_done = peer_done,
		}

		if async.register(&s.runtime, &p.task).kind != .None {
			net.close(fd)
			free(p, s.allocator)
			continue
		}

		p.socket, error = async.adopt(&s.runtime, &p.task, fd) // Consumes fd on every path.

		if error.kind != .None {
			async.unregister(&s.runtime, &p.task)
			free(p, s.allocator)
			continue
		}

		sync.atomic_add(&s.live, 1)
		_ = async.wake(&s.runtime, &p.task)
	}

	return .Yield
}

state :: proc(s: ^Server) {
	snapshot, error := async.runtime_snapshot(&s.runtime)
	assert(error.kind == .None)
	sync.lock(&s.counter.mu)
	live, peak := s.counter.live, s.counter.peak
	sync.unlock(&s.counter.mu)
	fmt.printf(
		"state {{\"runtime\":\"odin\",\"active_connections\":%d,\"task_capacity\":%d,\"io_capacity\":%d,\"registered_tasks\":%d,\"retiring_tasks\":%d,\"ready_tasks\":%d,\"running_callbacks\":%d,\"io_reserved\":%d,\"workers_configured\":%d,\"allocator_live_bytes\":%d,\"allocator_peak_live_bytes\":%d,\"allocator_backend_retained_bytes\":null,\"bookkeeping_storage_bytes\":%d,\"allocator_metric_scope\":\"requested bytes of supplied host/runtime allocator and main context; excludes headers, thread stacks, temp formatting and backend cache\",\"metrics_not_applicable\":{{\"allocator_backend_retained_bytes\":\"libc backend cache is not directly measured\"}}}}\n",
		sync.atomic_load(&s.live),
		snapshot.task_capacity,
		snapshot.io_capacity,
		snapshot.registered_tasks,
		snapshot.retiring_tasks,
		snapshot.ready_tasks,
		snapshot.running_callbacks,
		snapshot.io_reserved,
		snapshot.workers_configured,
		live,
		peak,
		snapshot.bookkeeping_storage_bytes,
	)
	os.flush(os.stdout)
}
growth :: proc(s: ^Server) {
	error, m := async.reserve_measured(&s.runtime, {tasks = 67, io = 65})
	fmt.printf(
		"growth {{\"runtime\":\"odin\",\"applicable\":true,\"error\":\"%v\",\"before\":{{\"tasks\":%d,\"io\":%d}},\"after\":{{\"tasks\":%d,\"io\":%d}},\"metrics\":{{\"changed\":%v,\"reactor_wait_ns\":%d,\"scheduler_wait_ns\":%d,\"both_locked_ns\":%d,\"allocation_ns\":%d,\"copy_commit_ns\":%d,\"free_ns\":%d,\"total_ns\":%d,\"copied_ready_bytes\":%d,\"copied_io_bytes\":%d,\"copied_free_index_bytes\":%d,\"initialized_io_slots\":%d,\"initialized_free_indices\":%d}}}}\n",
		error.kind,
		m.before.tasks,
		m.before.io,
		m.after.tasks,
		m.after.io,
		m.changed,
		m.reactor_wait_ns,
		m.scheduler_wait_ns,
		m.both_locked_ns,
		m.allocation_ns,
		m.copy_commit_ns,
		m.free_ns,
		m.total_ns,
		m.copied_ready_bytes,
		m.copied_io_bytes,
		m.copied_free_index_bytes,
		m.initialized_io_slots,
		m.initialized_free_indices,
	)
	os.flush(os.stdout)
}
main :: proc() {
	protocol := ""
	payload, workers, capacity := 0, 0, 0
	assert(len(os.args) == 9)

	for i := 1; i < len(os.args); i += 2 {
		switch os.args[i] {
		case "--protocol":
			protocol = os.args[i + 1]
		case "--payload":
			value, ok := strconv.parse_int(os.args[i + 1]); assert(ok); payload = int(value)
		case "--workers":
			value, ok := strconv.parse_int(os.args[i + 1]); assert(ok); workers = int(value)
		case "--capacity":
			value, ok := strconv.parse_int(os.args[i + 1]); assert(ok); capacity = int(value)
		case:
			panic("invalid argument")
		}
	}

	assert(
		(protocol == "tcp" || protocol == "http1") &&
		(payload == 1024 || payload == 65536) &&
		workers == 2 &&
		capacity == 32,
	)
	counter := Counter {
		backing = rt.heap_allocator(),
	}

	allocator := mem.Allocator{counted, &counter}
	previous_allocator := context.allocator
	context.allocator = allocator
	defer context.allocator = previous_allocator
	s := Server {
		protocol  = protocol,
		allocator = allocator,
		counter   = &counter,
	}

	s.payload = make([]u8, payload, allocator) or_else panic("payload allocation")

	for &b, i in s.payload {
		b = u8(i % 251)
	}

	s.header_size = len(
		fmt.bprintf(
			s.header[:],
			"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Type: application/octet-stream\r\n\r\n",
			payload,
		),
	)
	assert(
		async.init(&s.runtime, {workers = workers, task_capacity = capacity + workers + 1, io_capacity = capacity + 1, allocator = allocator}).kind ==
		.None,
	)
	s.task = {
		data   = &s,
		resume = accept_peers,
	}

	assert(async.register(&s.runtime, &s.task).kind == .None)
	socket, error := async.listen(&s.runtime, &s.task, {net.IP4_Loopback, 0}, backlog = 128)
	assert(error.kind == .None)
	s.listener = socket
	endpoint, bound := async.bound_endpoint(socket)
	assert(bound.kind == .None)
	_ = async.wake(&s.runtime, &s.task)
	assert(async.start(&s.runtime).kind == .None)
	fmt.printf(
		"ready {{\"runtime\":\"odin\",\"port\":%d,\"protocol\":\"%s\",\"payload\":%d,\"workers\":%d,\"initial_capacity\":%d,\"max_connections\":64}}\n",
		endpoint.port,
		protocol,
		payload,
		workers,
		capacity,
	)
	os.flush(os.stdout)
	command: [32]u8
	used := 0

	for {
		b: [1]u8
		n, error := os.read(os.stdin, b[:])

		if n != 1 || error != nil {
			break
		}

		if b[0] != '\n' {
			assert(used < len(command))
			command[used] = b[0]
			used += 1
			continue
		}

		text := string(command[:used])
		used = 0

		if text == "s" {
			break
		}

		if text == "p" {
			state(&s)
		} else if text == "g64" {
			growth(&s)
		} else {
			panic("invalid command")
		}
	}

	async.shutdown(&s.runtime)
	assert(async.join(&s.runtime).kind == .None)
	assert(sync.atomic_load(&s.live) == 0)
	assert(async.destroy(&s.runtime).kind == .None)
	delete(s.payload, allocator)
	sync.lock(&counter.mu)
	live := counter.live
	sync.unlock(&counter.mu)
	assert(live == 0)
	fmt.printf(
		"stopped {{\"runtime\":\"odin\",\"active_connections\":0,\"clean_shutdown\":true,\"allocator_live_bytes\":%d,\"metrics_not_applicable\":{{}}}}\n",
		live,
	)
	os.flush(os.stdout)
}
