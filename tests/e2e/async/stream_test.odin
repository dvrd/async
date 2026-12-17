package async_e2e

import "base:runtime"
import "base:sanitizer"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import "shared:async/tls"

CHAIN :: #load("../../testdata/credentials/pss-ec-chain.pem")
KEY :: #load("../../testdata/credentials/p256.pem")
ROOT :: #load("../../testdata/credentials/pss-root.pem")
SERVER_NAME :: "synthetic.invalid"
ECHO_BYTES :: 1024

ALPN_OFFER := []string{async.ALPN_H2, async.ALPN_HTTP1}

Role :: enum {
	Accept_TCP,
	Accept_TLS,
	Dial,
}

Step :: enum {
	Begin,
	Handshake,
	Run,
	Close,
	Quiesce,
	Finished,
}

Peer :: struct {
	task:                     async.Task,
	r:                        ^async.Runtime,
	role:                     Role,
	socket:                   async.Socket,
	accept:                   async.Accept_TLS_Config,
	dial:                     async.Dial_Config,
	timeout:                  time.Duration,
	stream:                   async.Stream,
	step:                     Step,
	client:                   bool,
	payload:                  []u8,
	sent, received, echoed:   int,
	back:                     [ECHO_BYTES]u8,
	buffer:                   [4096]u8,
	have, out:                int,
	protocol:                 [16]u8,
	protocol_size:            int,
	handshakes:               int,
	begin_error:              async.Error,
	finish_error:             async.Error,
	error:                    async.Error,
	tls_error:                async.Error,
	failed_at:                Step,
	waiting:                  sync.Sema,
	waited:                   bool,
	cancels:                  int,
	quiescent_at_done:        bool,
	finished:                 sync.Sema,
	probe:                    Probe,
	parts:                    bool,
	part_writes:              int,
	part_deadline:            async.Error,
}

peer_write :: proc(p: ^Peer, data: []u8) -> (int, async.Error) {
	if p.parts {
		return peer_write_parts(p, data)
	}

	return async.stream_write(&p.stream, data, {})
}

PEER_PART_SIZES :: [?]int{0, 1, 7, 0, 5, 3, 1, 0, 2, 4}

peer_write_parts :: proc(p: ^Peer, data: []u8) -> (int, async.Error) {
	if p.part_writes == 0 && p.part_deadline == nil {
		expired := async.Deadline{at = 1, epoch = ~u64(0)}
		_, p.part_deadline = async.stream_write_parts(&p.stream, [][]u8{data}, expired)
	}
	sizes := PEER_PART_SIZES
	parts: [2 * async.WRITE_PARTS_MAX][]u8
	at := 0
	for i in 0 ..< len(parts) - 1 {
		n := min(sizes[i % len(sizes)], len(data) - at)
		parts[i] = data[at:at + n]
		at += n
	}
	parts[len(parts) - 1] = data[at:]
	n, error := async.stream_write_parts(&p.stream, parts[:], {})
	if n > 0 {
		p.part_writes += 1
	}

	return n, error
}

peer_protocol :: proc(p: ^Peer) -> string {
	return string(p.protocol[:p.protocol_size])
}

peer_start :: proc(p: ^Peer, r: ^async.Runtime) {
	p.r = r
	p.task = {
		data      = p,
		resume    = peer_resume,
		on_cancel = peer_cancel,
		on_done   = proc(data: rawptr) {sync.post(&(cast(^Peer)data).finished)},
	}
}

peer_accept :: proc(p: ^Peer, r: ^async.Runtime, accepted: net.TCP_Socket) {
	peer_start(p, r)
	assert(async.register(r, &p.task) == nil)
	adopted: async.Runtime_Error
	p.socket, adopted = async.adopt(r, &p.task, accepted)
	assert(adopted == nil)
	assert(async.wake(r, &p.task))
}

peer_dial :: proc(p: ^Peer, r: ^async.Runtime) {
	peer_start(p, r)
	p.role = .Dial
	assert(async.spawn(r, &p.task) == nil)
}

peer_record :: proc(p: ^Peer, error: async.Error) {
	if p.error == nil {
		p.error = error
		p.failed_at = p.step
		if p.step != .Begin && p.step != .Finished {
			p.tls_error = async.stream_failure(&p.stream)
		}
	}
}

peer_expect_no_error :: proc(t: ^testing.T, name: string, p: ^Peer) {
	testing.expectf(
		t,
		p.error == nil,
		"%s: %v at step %v (failure %v); sent %d received %d echoed %d",
		name,
		p.error,
		p.failed_at,
		p.tls_error,
		p.sent,
		p.received,
		p.echoed,
	)
}

peer_fail :: proc(p: ^Peer, error: async.Error) -> async.Resume_Result {
	peer_record(p, error)
	async.stream_abort(&p.stream)
	p.step = .Quiesce
	return .Yield
}

peer_wait :: proc(p: ^Peer, read, write: bool) -> async.Resume_Result {
	error := async.stream_wait(&p.stream, read, write, {})
	switch error {
	case nil:
		return .Yield
	case .Pending:
		return .Waiting
	}
	if p.step == .Quiesce {
		return .Yield
	}

	return peer_fail(p, error)
}

peer_resume :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Peer)data

	if p.step != .Begin && p.step != .Handshake && p.step != .Finished {
		if error := async.stream_drive(&p.stream); error != nil && p.step != .Quiesce {
			return peer_fail(p, error)
		}
	}

	for {
		switch p.step {
		case .Begin:
			error: async.Error
			switch p.role {
			case .Accept_TCP:
				error = async.accept_tcp(&p.stream, &p.task, p.socket, {})
			case .Accept_TLS:
				error = async.accept_tls_begin(&p.stream, &p.task, p.socket, p.accept)
			case .Dial:
				if p.dial.deadline == {} {
					p.dial.deadline = async.deadline_after(p.r, p.timeout if p.timeout > 0 else 10 * time.Second)
				}
				error = async.dial_begin(&p.stream, &p.task, p.dial)
			}
			if error != nil {
				p.begin_error = error
				peer_record(p, error)
				if p.role != .Dial {
					_ = async.close(p.socket)
				}
				p.step = .Finished
				continue
			}
			p.step = .Handshake

		case .Handshake:
			error: async.Error
			switch p.role {
			case .Accept_TCP:
			case .Accept_TLS:
				error = async.accept_tls_finish(&p.stream)
			case .Dial:
				error = async.dial_finish(&p.stream)
			}
			if error == .Pending {
				if !p.waited {
					p.waited = true
					sync.post(&p.waiting)
				}
				waited := async.accept_tls_wait(&p.stream) if p.role == .Accept_TLS else async.dial_wait(&p.stream)
				switch waited {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				}
				p.finish_error = waited
				return peer_fail(p, waited)
			}
			if error != nil {
				p.finish_error = error
				return peer_fail(p, error)
			}
			p.protocol_size = copy(p.protocol[:], p.stream.protocol)
			p.handshakes += 1
			p.step = .Run

		case .Run:
			result, done := peer_run(p)
			if !done {
				return result
			}
			if p.step == .Run {
				p.step = .Close
			}

		case .Close:
			if p.probe.on && !p.probe.graceful && !p.probe.checked {
				async.stream_abort(&p.stream)
				p.probe.aborted = async.stream_idle(&p.stream)
				p.probe.checked = true
				p.step = .Quiesce
				continue
			}
			error := async.stream_close(&p.stream, {})
			if error == .Pending {
				return peer_wait(p, false, false)
			}
			if error != nil {
				peer_record(p, error)
			}
			p.step = .Quiesce

		case .Quiesce:
			if async.stream_quiescent(&p.stream) {
				p.quiescent_at_done = true
				async.stream_destroy(&p.stream)
				p.step = .Finished
				continue
			}
			return peer_wait(p, false, false)

		case .Finished:
			return .Done
		}
	}
}

peer_run :: proc(p: ^Peer) -> (async.Resume_Result, bool) {
	if p.probe.on && p.probe.stage <= 3 {
		result, done := probe_run(p)
		if !done {
			return result, p.step != .Run
		}
	}
	for {
		if p.client {
			if p.sent < len(p.payload) {
				n, error := peer_write(p, p.payload[p.sent:])
				if error == .Pending {
					return peer_wait(p, false, true), p.step != .Run
				}
				if error != nil {
					return peer_fail(p, error), true
				}
				p.sent += n
				continue
			}
			if p.received < len(p.payload) {
				n, error := async.stream_read(&p.stream, p.back[p.received:len(p.payload)], {})
				if error == .Pending {
					return peer_wait(p, true, false), p.step != .Run
				}
				if error != nil {
					return peer_fail(p, error), true
				}
				p.received += n
				continue
			}
			return .Yield, true
		}

		if p.out < p.have {
			n, error := peer_write(p, p.buffer[p.out:p.have])
			if error == .Pending {
				return peer_wait(p, false, true), p.step != .Run
			}
			if error != nil {
				return peer_fail(p, error), true
			}
			p.out += n
			p.echoed += n
			continue
		}
		n, error := async.stream_read(&p.stream, p.buffer[:], {})
		if error == .Pending {
			return peer_wait(p, true, false), p.step != .Run
		}
		if error == .EOF {
			return .Yield, true
		}
		if error != nil {
			return peer_fail(p, error), true
		}
		p.have, p.out = n, 0
	}
}

peer_cancel :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Peer)data
	p.cancels += 1

	if p.step == .Begin {
		if p.role != .Dial {
			_ = async.close(p.socket)
		}
		p.step = .Finished
	}
	if p.step == .Finished {
		return .Done
	}
	async.stream_abort(&p.stream)
	_ = async.stream_drive(&p.stream)

	if async.stream_quiescent(&p.stream) {
		p.quiescent_at_done = true
		async.stream_destroy(&p.stream)
		p.step = .Finished
		return .Done
	}
	p.step = .Quiesce

	return .Waiting if async.stream_wait(&p.stream, false, false, {}) == .Pending else .Yield
}

new_runtime :: proc(r: ^async.Runtime) {
	assert(async.init(r, {workers = 2, task_capacity = 8, io_capacity = 16}) == nil)
	assert(async.start(r) == nil)
}

E2E_STOP_GUARD :: 60 * time.Second

E2E_Stop_Step :: enum {
	Wait_Idle,
	Join,
	Destroy,
	Stopped,
}

E2E_Stop :: struct {
	r:         ^async.Runtime,
	step:      E2E_Stop_Step,
	idle:      async.Runtime_Error,
	joined:    async.Runtime_Error,
	destroyed: async.Runtime_Error,
	done:      sync.Sema,
	worker:    ^thread.Thread,
}

end_runtime_within :: proc(r: ^async.Runtime, guard: time.Duration) -> (^E2E_Stop, bool) {
	stop := new(E2E_Stop, runtime.heap_allocator())
	stop.r = r
	stop.worker = thread.create_and_start_with_poly_data(stop, proc(stop: ^E2E_Stop) {
		stop.idle = async.wait_idle(stop.r)
		sync.atomic_store(&stop.step, E2E_Stop_Step.Join)
		async.shutdown(stop.r)
		stop.joined = async.join(stop.r)
		sync.atomic_store(&stop.step, E2E_Stop_Step.Destroy)
		stop.destroyed = async.destroy(stop.r)
		sync.atomic_store(&stop.step, E2E_Stop_Step.Stopped)
		sync.post(&stop.done)
	})

	return stop, sync.sema_wait_with_timeout(&stop.done, guard)
}

end_runtime_join :: proc(stop: ^E2E_Stop) {
	thread.destroy(stop.worker)
	free(stop, runtime.heap_allocator())
}

E2E_REPORT_TASKS :: 64

e2e_runtime_report :: proc(b: ^strings.Builder, r: ^async.Runtime) {
	s := &r.scheduler
	fmt.sbprintfln(
		b,
		"runtime: registered %d, retiring %d, stopping %v, joined %v",
		s.registered,
		s.retiring,
		s.stopping,
		s.joined,
	)
	for &w in s.workers {
		fmt.sbprintfln(
			b,
			"worker %d: queued %d, callback running %v, parked %v, polling %v (blocked %v), stopping %v, tasks %d, in on_done %d",
			w.number,
			w.count,
			w.active,
			w.parked,
			w.polling,
			w.poll_blocked,
			w.stopping,
			w.registered,
			w.retiring,
		)
	}
	listed := 0
	for task := s.tasks; task != nil && listed < E2E_REPORT_TASKS; task = task.next {
		fmt.sbprintfln(
			b,
			"task %p: %v on worker %d, cancel requested %v, timer %v, waits %d, resume %p, on_cancel %p, on_done %p, data %p",
			task,
			task.state,
			task.affinity_worker,
			task.cancel_requested,
			task.timer_active,
			task.io_waiting,
			rawptr(task.resume),
			rawptr(task.on_cancel),
			rawptr(task.on_done),
			task.data,
		)
		listed += 1
	}
}

e2e_detach :: proc(data: $T, fn: proc(data: T)) -> ^thread.Thread {
	context.allocator = runtime.heap_allocator()
	return thread.create_and_start_with_poly_data(data, fn, self_cleanup = true)
}

E2E_Detach_Probe :: struct {
	running, release, ending: sync.Sema,
}

e2e_detach_probe: E2E_Detach_Probe

@(test)
e2e_detach_makes_its_thread_with_the_heap :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	started: ^thread.Thread
	{
		context.allocator = mem.tracking_allocator(&track)
		started = e2e_detach(&e2e_detach_probe, proc(probe: ^E2E_Detach_Probe) {
			sync.post(&probe.running)
			sync.wait(&probe.release)
			sync.post(&probe.ending)
		})
	}
	testing.expect(t, sync.sema_wait_with_timeout(&e2e_detach_probe.running, 10 * time.Second), "the thread ran")
	testing.expect(t, started.creation_allocator.procedure == runtime.heap_allocator_proc, "made with the heap allocator")
	testing.expect_value(t, len(track.allocation_map), 0)
	sync.post(&e2e_detach_probe.release)
	testing.expect(t, sync.sema_wait_with_timeout(&e2e_detach_probe.ending, 10 * time.Second), "the thread ended")
}

E2E_WORKER_LINGER :: 100 * time.Millisecond

end_runtime :: proc(t: ^testing.T, r: ^async.Runtime) {
	stop, stopped := end_runtime_within(r, E2E_STOP_GUARD)
	if !stopped {
		step := sync.atomic_load(&stop.step)
		report: strings.Builder
		strings.builder_init(&report, runtime.heap_allocator())
		e2e_runtime_report(&report, r)
		fmt.eprintfln(
			"end_runtime: the runtime did not stop within %v (stuck in %v)\n%s",
			E2E_STOP_GUARD,
			step,
			strings.to_string(report),
		)
		os.exit(1)
	}

	testing.expect_value(t, stop.idle, nil)
	testing.expect_value(t, stop.joined, nil)
	testing.expect_value(t, stop.destroyed, nil)
	end_runtime_join(stop)
}

@(test)
end_runtime_frees_its_stop_before_it_returns :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for _ in 0 ..< 50 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, runtime.heap_allocator())
		defer mem.tracking_allocator_destroy(&track)
		context.allocator = mem.tracking_allocator(&track)
		r := new(async.Runtime, runtime.heap_allocator())
		new_runtime(r)
		end_runtime(t, r)
		free(r, runtime.heap_allocator())
		if !testing.expectf(t, len(track.allocation_map) == 0, "%d allocations left after end_runtime", len(track.allocation_map)) {
			return
		}
	}
}

@(test)
end_runtime_reports_a_runtime_that_does_not_stop :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r := new(async.Runtime, runtime.heap_allocator())
	defer free(r, runtime.heap_allocator())
	new_runtime(r)
	Spinner :: struct {
		task: async.Task,
		go:   bool,
	}
	spinner := new(Spinner, runtime.heap_allocator())
	defer free(spinner, runtime.heap_allocator())
	spinner.task = {
		data   = spinner,
		resume = proc(data: rawptr) -> async.Resume_Result {
			spinner := cast(^Spinner)data
			return .Done if sync.atomic_load(&spinner.go) else .Yield
		},
	}
	testing.expect_value(t, async.spawn(r, &spinner.task), nil)
	stop, stopped := end_runtime_within(r, 200 * time.Millisecond)
	testing.expect(t, !stopped, "a runtime with a yielding task did not stop")
	testing.expect_value(t, sync.atomic_load(&stop.step), E2E_Stop_Step.Wait_Idle)
	report: strings.Builder
	strings.builder_init(&report, runtime.heap_allocator())
	defer strings.builder_destroy(&report)
	e2e_runtime_report(&report, r)
	text := strings.to_string(report)
	testing.expectf(t, strings.contains(text, "registered 1,"), "the report counts the task: %s", text)
	testing.expectf(t, strings.contains(text, fmt.tprintf("task %p:", &spinner.task)), "the report names the task: %s", text)
	sync.atomic_store(&spinner.go, true)
	testing.expect(t, sync.sema_wait_with_timeout(&stop.done, 20 * time.Second), "the stop finished once the task was done")
	testing.expect_value(t, sync.atomic_load(&stop.step), E2E_Stop_Step.Stopped)
	testing.expect_value(t, stop.idle, nil)
	testing.expect_value(t, stop.joined, nil)
	testing.expect_value(t, stop.destroyed, nil)
	end_runtime_join(stop)
}

e2e_dial_tcp :: proc(endpoint: net.Endpoint) -> (net.TCP_Socket, net.Network_Error) {
	socket, error := net.dial_tcp(endpoint)
	if error == nil {
		_ = async.set_close_on_exec(socket)
	}
	return socket, error
}

e2e_listen_tcp :: proc(endpoint: net.Endpoint) -> (net.TCP_Socket, net.Network_Error) {
	socket, error := net.listen_tcp(endpoint)
	if error == nil {
		_ = async.set_close_on_exec(socket)
	}
	return socket, error
}

e2e_accept_tcp :: proc(listener: net.TCP_Socket) -> (net.TCP_Socket, net.Endpoint, net.Accept_Error) {
	socket, source, error := net.accept_tcp(listener)
	if error == nil {
		_ = async.set_close_on_exec(socket)
	}
	return socket, source, error
}

e2e_close_tcp :: proc(socket: net.TCP_Socket) {
	_ = net.shutdown(socket, .Send)
	net.close(socket)
}

@(test)
e2e_sockets_close_while_a_child_process_runs :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	listener, port := loopback_listener()
	defer net.close(listener)
	client, dial_error := e2e_dial_tcp({net.IP4_Loopback, port})
	assert(dial_error == nil)
	server, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == nil)
	defer net.close(server)
	child, started := os.process_start({command = {"/bin/sleep", "5"}})
	testing.expect_value(t, started, nil)
	net.close(client)
	_ = net.set_option(server, .Receive_Timeout, 2 * time.Second)
	buffer: [16]u8
	n, error := net.recv_tcp(server, buffer[:])
	testing.expectf(t, n == 0 && error == nil, "the peer read the close at once: %d octets, %v", n, error)
	if started == nil {
		_ = os.process_kill(child)
		_, _ = os.process_wait(child, 5 * time.Second)
	}
}

loopback_listener :: proc() -> (net.TCP_Socket, int) {
	listener, listen_error := e2e_listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	assert(endpoint_error == .None)
	return listener, endpoint.port
}

loopback_pair :: proc() -> (client, accepted: net.TCP_Socket) {
	listener, port := loopback_listener()
	defer net.close(listener)
	dial_error: net.Network_Error
	client, dial_error = e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(dial_error == nil)
	accept_error: net.Accept_Error
	accepted, _, accept_error = e2e_accept_tcp(listener)
	assert(accept_error == .None)
	return
}

test_payload :: proc(buffer: []u8) {
	for &c, i in buffer {
		c = u8(i % 251)
	}
}

blocking_tls_client :: proc(
	t: ^testing.T,
	client: net.TCP_Socket,
	payload: []u8,
	protocol: []u8,
	pause: time.Duration = 0,
) -> (
	protocol_size: int,
	echoed: int,
) {
	allocator := runtime.heap_allocator()
	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(roots)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	assert(net.set_option(client, .Send_Timeout, 5 * time.Second) == .None)

	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = client
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	config := tls.Config {
		server_name    = SERVER_NAME,
		root_cas       = roots.roots[:roots.count],
		next_protos    = ALPN_OFFER,
	}
	assert(tls.client(conn, net.tcp_connection(transport), config, allocator) == nil)
	defer tls.conn_close(conn)

	error := tls.handshake_until(conn, time.time_add(time.now(), 5 * time.Second))
	testing.expectf(t, error == nil, "client handshake: %v", error)
	if error != nil {
		return
	}
	protocol_size = copy(protocol, tls.connection_state(conn).negotiated_protocol)
	time.sleep(pause)

	written, write_error := tls.write(conn, payload)
	testing.expectf(t, write_error == nil && written == len(payload), "client write: %v", write_error)
	received := make([]u8, len(payload), allocator)
	defer delete(received, allocator)

	for echoed < len(payload) {
		n, read_error := tls.read(conn, received[echoed:])
		testing.expectf(t, read_error == nil && n > 0, "client read: %v", read_error)
		if read_error != nil || n <= 0 {
			return
		}
		echoed += n
	}
	for c, i in received {
		if c != payload[i] {
			testing.expectf(t, false, "echo differs at byte %d", i)
			return protocol_size, 0
		}
	}

	return
}

@(test)
stream_write_parts_echoes_over_tls :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	roots := new(async.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := async.cert_pool_parse(roots, ROOT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer async.cert_pool_destroy(roots)
	r: async.Runtime
	new_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	payload: [ECHO_BYTES]u8
	test_payload(payload[:])
	client := new(Peer, allocator)
	defer free(client, allocator)
	client.client, client.payload, client.parts = true, payload[:], true
	client.dial = {
		host = "127.0.0.1",
		port = port,
		tls = async.Dial_TLS{server_name = SERVER_NAME, root_cas = roots, next_protos = ALPN_OFFER},
	}
	peer_dial(client, &r)

	accepted, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role, server.parts = .Accept_TLS, true
	server.accept = {
		certificates = {store},
		next_protos  = ALPN_OFFER,
	}
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 10 * time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	peer_expect_no_error(t, "client", client)
	peer_expect_no_error(t, "server", server)
	testing.expect_value(t, client.received, ECHO_BYTES)
	testing.expect(t, client.back == payload)
	testing.expect_value(t, server.echoed, ECHO_BYTES)
	testing.expect(t, client.part_writes > 0 && server.part_writes > 0)
	testing.expect_value(t, client.part_deadline, async.General_Error.Invalid_Config)
	testing.expect(t, client.quiescent_at_done && server.quiescent_at_done)

	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil)
}

@(test)
stream_write_parts_echoes_over_tcp :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r: async.Runtime
	new_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	payload: [ECHO_BYTES]u8
	test_payload(payload[:])
	client := new(Peer, allocator)
	defer free(client, allocator)
	client.client, client.payload, client.parts = true, payload[:], true
	client.dial = {host = "127.0.0.1", port = port}
	peer_dial(client, &r)

	accepted, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role, server.parts = .Accept_TCP, true
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 10 * time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	peer_expect_no_error(t, "client", client)
	peer_expect_no_error(t, "server", server)
	testing.expect_value(t, client.received, ECHO_BYTES)
	testing.expect(t, client.back == payload)
	testing.expect_value(t, server.echoed, ECHO_BYTES)
	testing.expect(t, client.part_writes > 1 && server.part_writes > 0)
	testing.expect_value(t, client.part_deadline, async.General_Error.Invalid_Config)
	testing.expect(t, client.quiescent_at_done && server.quiescent_at_done)

	end_runtime(t, &r)
}

Parked_Writer :: struct {
	task:     async.Task,
	r:        ^async.Runtime,
	socket:   async.Socket,
	accept:   async.Accept_TLS_Config,
	stream:   async.Stream,
	step:     enum {
		Begin,
		Handshake,
		Write,
		Parked,
		Close,
		Quiesce,
		Finished,
	},
	written:  int,
	piece:    int,
	error:    async.Error,
	read_wait: async.Error,
	parked:   sync.Sema,
	released: bool,
	finished: sync.Sema,
}

PARKED_MESSAGE :: "the head, then a long wait"

parked_writer_fail :: proc(w: ^Parked_Writer, error: async.Error) -> async.Resume_Result {
	if w.error == nil {
		w.error = error
	}
	async.stream_abort(&w.stream)
	w.step = .Quiesce
	return .Yield
}

parked_writer_resume :: proc(data: rawptr) -> async.Resume_Result {
	w := cast(^Parked_Writer)data
	if w.step != .Begin && w.step != .Handshake && w.step != .Finished {
		if error := async.stream_drive(&w.stream); error != nil && w.step != .Quiesce {
			return parked_writer_fail(w, error)
		}
	}
	for {
		switch w.step {
		case .Begin:
			if error := async.accept_tls_begin(&w.stream, &w.task, w.socket, w.accept); error != nil {
				w.error = error
				_ = async.close(w.socket)
				w.step = .Finished
				continue
			}
			w.step = .Handshake
		case .Handshake:
			error := async.accept_tls_finish(&w.stream)
			if error == .Pending {
				switch waited := async.accept_tls_wait(&w.stream); waited {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				case:
					return parked_writer_fail(w, waited)
				}
			}
			if error != nil {
				return parked_writer_fail(w, error)
			}
			w.step = .Write
		case .Write:
			message := transmute([]u8)string(PARKED_MESSAGE)
			for w.written < len(message) {
				end := len(message)
				if w.piece > 0 {
					end = min(end, w.written + w.piece)
				}
				n, error := async.stream_write(&w.stream, message[w.written:end], {})
				w.written += n
				switch error {
				case nil:
					continue
				case .Pending:
					switch waited := async.stream_wait(&w.stream, false, true, {}); waited {
					case nil:
						return .Yield
					case .Pending:
						return .Waiting
					case:
						return parked_writer_fail(w, waited)
					}
				}
				return parked_writer_fail(w, error)
			}
			if w.piece == 0 {
				w.read_wait = async.stream_wait(&w.stream, true, false, {})
			}
			w.step = .Parked
			sync.post(&w.parked)
		case .Parked:
			if !sync.atomic_load(&w.released) {
				if async.sleep_until_earlier(w.r, async.deadline_after(w.r, 30 * time.Second)) == .Pending {
					return .Waiting
				}
				return .Yield
			}
			w.step = .Close
		case .Close:
			error := async.stream_close(&w.stream, async.deadline_after(w.r, 5 * time.Second))
			if error == .Pending {
				switch waited := async.stream_wait(&w.stream, false, false, {}); waited {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				}
				return .Yield
			}
			w.step = .Quiesce
		case .Quiesce:
			_ = async.stream_drive(&w.stream)
			if async.stream_quiescent(&w.stream) {
				async.stream_destroy(&w.stream)
				w.step = .Finished
				continue
			}
			if async.stream_wait(&w.stream, false, false, {}) == .Pending {
				return .Waiting
			}
			return .Yield
		case .Finished:
			return .Done
		}
	}
}

@(test)
stream_write_sends_a_tls_record_before_it_returns :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	parked_writer_run(t, 0)
}

@(test)
stream_write_sends_each_write_before_the_task_parks :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	parked_writer_run(t, len(PARKED_MESSAGE) / 2)
}

parked_writer_run :: proc(t: ^testing.T, piece: int) {
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()

	w := new(Parked_Writer, allocator)
	defer free(w, allocator)
	w.r = &r
	w.piece = piece
	w.accept = {certificates = {store}, next_protos = ALPN_OFFER}
	w.task = {
		data      = w,
		resume    = parked_writer_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			w := cast(^Parked_Writer)data
			if w.step == .Begin {
				_ = async.close(w.socket)
				return .Done
			}
			if w.step == .Finished {
				return .Done
			}
			async.stream_abort(&w.stream)
			w.step = .Quiesce
			return .Yield
		},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^Parked_Writer)data).finished)},
	}
	assert(async.register(&r, &w.task) == nil)
	adopted: async.Runtime_Error
	w.socket, adopted = async.adopt(&r, &w.task, accepted)
	assert(adopted == nil)
	assert(async.wake(&r, &w.task))

	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(roots)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	assert(net.set_option(client, .Send_Timeout, 5 * time.Second) == .None)
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = client
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	assert(tls.client(conn, net.tcp_connection(transport), {server_name = SERVER_NAME, root_cas = roots.roots[:roots.count], next_protos = ALPN_OFFER}, allocator) == nil)

	handshake := tls.handshake_until(conn, time.time_add(time.now(), 5 * time.Second))
	testing.expectf(t, handshake == nil, "client handshake: %v", handshake)
	parked := sync.sema_wait_with_timeout(&w.parked, 10 * time.Second)
	testing.expectf(t, parked, "the server wrote its message (%d bytes, %v)", w.written, w.error)
	if piece == 0 {
		testing.expect_value(t, w.read_wait, async.Error(.Pending))
	}
	if handshake == nil && parked {
		assert(tls.set_read_deadline(conn, time.time_add(time.now(), 5 * time.Second)) == nil)
		received: [len(PARKED_MESSAGE)]u8
		got := 0
		for got < len(received) {
			n, read_error := tls.read(conn, received[got:])
			if read_error != nil || n <= 0 {
				testing.expectf(t, false, "the client read %d of %d bytes while the server was parked: %v", got, len(received), read_error)
				break
			}
			got += n
		}
		testing.expect_value(t, string(received[:got]), PARKED_MESSAGE)
	}
	tls.conn_close(conn)

	sync.atomic_store(&w.released, true)
	_ = async.wake(&r, &w.task)
	testing.expect(t, sync.sema_wait_with_timeout(&w.finished, 10 * time.Second), "the server task finished")
	testing.expectf(t, w.error == nil, "server: %v", w.error)
	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil)
}

Handed_TLS :: struct {
	task:      async.Task,
	socket:    async.Socket,
	accept:    async.Accept_TLS_Config,
	stream:    async.Stream,
	step:      enum { Begin, Handshake, Read, Done },
	op:        net.Async_Operation,
	completed: bool,
	count:     int,
	held:      bool,
	finished:  sync.Sema,
	pool:      ^async.TLS_Record_Pool,
	records:   async.TLS_Record_Source,
}

handed_tls_read_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Handed_TLS)op.user_data
	s.completed, s.count = true, op.result.count
}

handed_tls_resume :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^Handed_TLS)data
	for {
		switch s.step {
		case .Begin:
			records := async.tls_record_source_init(&s.records, s.pool, {})
			assert(async.accept_tls_begin_records(&s.stream, &s.task, s.socket, s.accept, records) == nil)
			s.step = .Handshake
		case .Handshake:
			error := async.accept_tls_finish(&s.stream)
			if error == .Pending {
				switch async.accept_tls_wait(&s.stream) {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				}
				continue
			}
			assert(error == nil)
			connection, handed := async.stream_connection(&s.stream)
			assert(handed == nil)
			s.op = {callback = handed_tls_read_done, user_data = s}
			assert(net.async_read(connection, &s.op, nil) == nil)
			s.step = .Read
		case .Read:
			_ = async.stream_drive(&s.stream)
			if !s.completed {
				return .Waiting
			}
			s.held = s.stream._tls.staging != nil
			async.stream_abort(&s.stream)
			s.step = .Done
		case .Done:
			_ = async.stream_drive(&s.stream)
			if result := async.stream_teardown(&s.stream); result != .Done {
				return result
			}
			async.stream_destroy(&s.stream)
			sync.post(&s.finished)
			return .Done
		}
	}
}

tls_pool_test_begin :: proc(pool: ^async.TLS_Record_Pool, gauge: ^async.Load_Gauge, workers: int) -> []u8 {
	records := 8 * (workers + 1) * async.TLS_RECORD_STRIDE
	batches := 4 * (workers + 1) * async.TLS_BATCH_STRIDE
	region, error := mem.alloc_bytes(records + batches, async.BUDGET_BLOCK_ALIGNMENT, runtime.heap_allocator())
	assert(error == nil)
	initialized := async.tls_record_pool_init(
		pool,
		gauge,
		workers,
		region[:records],
		region[records:],
		runtime.heap_allocator(),
	)
	assert(initialized == nil)
	return region
}

free_pool_region :: proc(region: []u8) {
	sanitizer.address_unpoison(region)
	mem.free_bytes(region, runtime.heap_allocator())
}

@(test)
handed_tls_stream_reads_into_no_buffer_of_its_own :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	defer testing.expect(t, async.certificate_destroy(store) == nil)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()
	gauge: async.Load_Gauge
	pool: async.TLS_Record_Pool
	pool_region := tls_pool_test_begin(&pool, &gauge, 4)
	defer free_pool_region(pool_region)
	defer async.tls_record_pool_destroy(&pool)
	s := new(Handed_TLS, allocator)
	defer free(s, allocator)
	s.accept = {certificates = {store}}
	s.pool = &pool
	s.task = {data = s, resume = handed_tls_resume, on_cancel = proc(_: rawptr) -> async.Resume_Result {return .Done}}
	assert(async.register(&r, &s.task) == nil)
	adopted: async.Runtime_Error
	s.socket, adopted = async.adopt(&r, &s.task, accepted)
	assert(adopted == nil)
	assert(async.wake(&r, &s.task))

	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator)
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(roots)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = client
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	config := tls.Config{server_name = SERVER_NAME, root_cas = roots.roots[:roots.count]}
	assert(tls.client(conn, net.tcp_connection(transport), config, allocator) == nil)
	assert(tls.handshake_until(conn, time.time_add(time.now(), 5 * time.Second)) == nil)
	time.sleep(100 * time.Millisecond)
	_, _ = tls.write(conn, transmute([]u8)string("secret"))
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second))
	testing.expect(t, s.completed, "the read completed")
	testing.expect_value(t, s.count, 0)
	testing.expect(t, !s.held, "no staging taken")
	tls.conn_close(conn)
	end_runtime(t, &r)
}
