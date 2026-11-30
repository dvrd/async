package main

import "shared:async/tls"
import "core:crypto/x509"
import "core:fmt"
import "core:mem"
import "core:nbio"
import "core:net"
import "core:os"
import "core:sync"
import "core:time"
import async "shared:async"

Case :: struct {
	label, endpoint, hostname, selected: string,
	offers:                              []string,
	roots:                               []^x509.Certificate,
	failure, no_overlap:                 bool,
	owned_offer:                         []u8,
}

sync_case :: proc(c: Case) -> int {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	previous := context.allocator
	context.allocator = mem.tracking_allocator(&tracker)
	conn := new(tls.Conn)
	ep, valid := net.parse_endpoint(c.endpoint)
	assert(valid)
	socket, error := net.dial_tcp_until(ep, time.time_add(time.now(), time.Second))
	assert(error == nil)
	tcp := net.TCP_Connection {
		socket = socket,
	}
	assert(
		tls.client(
			conn,
			net.tcp_connection(&tcp),
			{server_name = c.hostname, root_cas = c.roots, alpn_protocols = c.offers},
		) ==
		nil,
	)
	assert(tls.connection_state(conn).negotiated_protocol == "")
	handshake_error := tls.handshake_until(conn, time.time_add(time.now(), 2 * time.Second))
	if c.failure {
		assert(handshake_error != nil)
		if c.no_overlap {
			assert(handshake_error == tls.Error(tls.Protocol_Error.No_Application_Protocol))
		}
		assert(tls.connection_state(conn).negotiated_protocol == "")
	} else {
		assert(handshake_error == nil)
		assert(tls.connection_state(conn).negotiated_protocol == c.selected)
		if len(c.owned_offer) > 0 {
			c.owned_offer[0] = 'x'
			assert(tls.connection_state(conn).negotiated_protocol == c.selected)
			c.owned_offer[0] = 'h'
		}
		assert(tls.set_deadline(conn, time.time_add(time.now(), time.Second)) == nil)
		count, write_error := tls.write(conn, transmute([]u8)string("ping\n"))
		assert(write_error == nil && count == 5)
		buffer: [5]u8
		used := 0
		for used <
		    len(
			    buffer,
		    ) {n, read_error := tls.read(conn, buffer[used:]); assert(read_error == nil && n > 0); used += n}
		assert(string(buffer[:]) == "ping\n")
	}
	assert(tls.abort(conn) == nil)
	assert(tls.connection_state(conn).negotiated_protocol == "")
	free(conn)
	context.allocator = previous
	assert(tracker.current_memory_allocated == 0)
	fmt.println("sync", c.label, "peak", tracker.peak_memory_allocated, "retained", tracker.current_memory_allocated)
	return int(tracker.peak_memory_allocated)
}

Completion :: struct {
	done:  bool,
	error: tls.Error,
}

handshake_done :: proc(op: ^tls.Async_Handshake_Operation) {
	state := cast(^Completion)op.user_data
	state.done = true
	state.error = tls.async_handshake_error(op)
}

IO_Completion :: struct {
	done:  bool,
	count: int,
	error: net.Network_Error,
}

io_done :: proc(op: ^net.Async_Operation) {
	state := cast(^IO_Completion)op.user_data
	state.done = true
	state.error = op.result.err
	state.count = op.result.count
}

async_case :: proc(c: Case) -> int {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	previous := context.allocator
	context.allocator = mem.tracking_allocator(&tracker)
	conn := new(tls.Async_Conn)
	ep, valid := net.parse_endpoint(c.endpoint)
	assert(valid)
	socket, error := net.dial_tcp_until(ep, time.time_add(time.now(), time.Second))
	assert(error == nil)
	tcp := new(nbio.TCP_Async_Connection)
	assert(nbio.tcp_async_connection_init(tcp, socket) == nil)
	assert(
		tls.async_client(
			conn,
			nbio.tcp_async_connection(tcp),
			nbio.async_executor(),
			{server_name = c.hostname, root_cas = c.roots, alpn_protocols = c.offers},
		) ==
		nil,
	)
	assert(tls.async_connection_state(conn).negotiated_protocol == "")
	state: Completion
	op := tls.Async_Handshake_Operation {
		callback  = handshake_done,
		user_data = &state,
	}
	assert(tls.async_handshake(conn, &op, time.time_add(time.now(), 2 * time.Second)) == nil)
	assert(tls.async_connection_state(conn).negotiated_protocol == "")
	assert(nbio.run() == nil && state.done)
	if c.failure {
		assert(state.error != nil)
		if c.no_overlap {
			assert(state.error == tls.Error(tls.Protocol_Error.No_Application_Protocol))
		}
		assert(tls.async_connection_state(conn).negotiated_protocol == "")
	} else {
		assert(state.error == nil)
		assert(tls.async_connection_state(conn).negotiated_protocol == c.selected)
		if len(c.owned_offer) > 0 {
			c.owned_offer[0] = 'x'
			assert(tls.async_connection_state(conn).negotiated_protocol == c.selected)
			c.owned_offer[0] = 'h'
		}
		// The shared server-flight buffer has already been freed by this point.
		written: IO_Completion
		write_op := net.Async_Operation {
			callback  = io_done,
			user_data = &written,
		}
		assert(
			net.async_write(tls.async_connection(conn), &write_op, transmute([]u8)string("ping\n"), time.tick_add(time.tick_now(), time.Second)) ==
			nil,
		)
		assert(nbio.run() == nil && written.done && written.error == nil && written.count == 5)
		buffer: [5]u8
		used := 0
		for used < len(buffer) {
			read: IO_Completion
			read_op := net.Async_Operation {
				callback  = io_done,
				user_data = &read,
			}
			assert(
				net.async_read(tls.async_connection(conn), &read_op, buffer[used:], time.tick_add(time.tick_now(), time.Second)) ==
				nil,
			)
			assert(nbio.run() == nil && read.done && read.error == nil && read.count > 0)
			used += read.count
		}
		assert(string(buffer[:]) == "ping\n")
	}
	closed: IO_Completion
	close_op := net.Async_Operation {
		callback  = io_done,
		user_data = &closed,
	}
	assert(net.async_close(tls.async_connection(conn), &close_op) == nil)
	assert(nbio.run() == nil && closed.done)
	assert(tls.async_connection_state(conn).negotiated_protocol == "")
	free(conn)
	free(tcp)
	context.allocator = previous
	assert(tracker.current_memory_allocated == 0)
	fmt.println("async", c.label, "peak", tracker.peak_memory_allocated, "retained", tracker.current_memory_allocated)
	return int(tracker.peak_memory_allocated)
}

main :: proc() {
	assert(len(os.args) == 5)
	ordered, none, incompatible, http1 := os.args[1], os.args[2], os.args[3], os.args[4]
	pool := new(tls.Root_Pool)
	defer free(pool)
	defer tls.root_pool_destroy(pool)
	assert(tls.root_pool_parse(pool, #load("../../../testdata/credentials/root.pem")) == nil)
	wrong_root, parse_error := x509.parse(#load("../../../testdata/tls/chain_ed_root.der"))
	assert(parse_error == .None)
	defer x509.destroy(&wrong_root)
	assert(nbio.acquire_thread_event_loop() == nil)
	defer nbio.release_thread_event_loop()
	mutable_offer := [2]u8{'h', '2'}
	cases := []Case {
		{label = "legacy-no-offer", endpoint = none, hostname = "localhost", roots = pool.roots[:pool.count]},
		{
			label = "server-preference",
			endpoint = ordered,
			hostname = "localhost",
			roots = pool.roots[:pool.count],
			offers = {"http/1.1", string(mutable_offer[:])},
			selected = "h2",
			owned_offer = mutable_offer[:],
		},
		{
			label = "http1",
			endpoint = http1,
			hostname = "localhost",
			roots = pool.roots[:pool.count],
			offers = {"http/1.1"},
			selected = "http/1.1",
		},
		{
			label = "missing-fallback",
			endpoint = none,
			hostname = "localhost",
			roots = pool.roots[:pool.count],
			offers = {"http/1.1"},
		},
		{
			label = "no-overlap",
			endpoint = incompatible,
			hostname = "localhost",
			roots = pool.roots[:pool.count],
			offers = {"private/client"},
			failure = true,
			no_overlap = true,
		},
		{
			label = "wrong-host",
			endpoint = ordered,
			hostname = "wrong.invalid",
			roots = pool.roots[:pool.count],
			offers = {"h2"},
			failure = true,
		},
		{
			label = "wrong-trust",
			endpoint = ordered,
			hostname = "localhost",
			roots = {&wrong_root},
			offers = {"h2"},
			failure = true,
		},
	}
	sync_baseline, async_baseline: int
	for c, i in cases {
		sync_peak := sync_case(c)
		async_peak := async_case(c)
		if i == 0 {
			sync_baseline = sync_peak
			async_baseline = async_peak
		}
		if i == 1 {
			assert(
				sync_peak == sync_baseline && async_peak == async_baseline,
				"ALPN added transfer heap beyond fixed connection storage",
			)
		}
	}
	// The unified Client offers ALPN from its protocols: http/1.1 alone, then
	// h2 and http/1.1. A server that picks http/1.1, and one that negotiates
	// nothing, are both spoken to as HTTP/1.1.
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 8, io_capacity = 32}).kind == .None)
	assert(async.start(&r).kind == .None)
	offers := [?]bit_set[async.Protocol]{{.HTTP1}, {.HTTP1, .H2}}
	for endpoint in ([?]string{http1, none}) {
		for protocols in offers {
			client_case(&r, endpoint, pool, protocols)
		}
	}
	assert(async.wait_idle(&r).kind == .None)
	async.shutdown(&r)
	assert(async.join(&r).kind == .None)
	assert(async.destroy(&r).kind == .None)
	fmt.println("14 sync/async native TLS +4 Client ALPN cases passed; h2 token is negotiation only")
}

// One GET through the unified Client on its own task.
Client_Run :: struct {
	r:        ^async.Runtime,
	task:     async.Task,
	client:   async.Client,
	config:   async.Client_Config,
	request:  async.HTTP_Request,
	x:        async.Client_Exchange,
	started:  bool,
	begun:    bool,
	sent:     bool,
	head:     bool,
	finished: bool,
	status:   int,
	protocol: async.Protocol,
	body:     [dynamic]u8,
	error:    async.Error,
	done:     sync.Sema,
}

client_run_end :: proc(run: ^Client_Run, error: async.Error) {
	run.error = error
	run.finished = true
	run.protocol, _ = async.client_exchange_protocol(&run.x)
	async.client_exchange_destroy(&run.x)
	_ = async.client_shutdown(&run.client, async.deadline_after(run.r, 2 * time.Second))
}

client_run_step :: proc(run: ^Client_Run) {
	if !run.begun {
		run.begun = true
		deadline := async.deadline_after(run.r, 4 * time.Second)
		if error := async.client_exchange_begin(&run.client, &run.x, &run.request, -1, deadline); error.kind != .None {
			client_run_end(run, error)
			return
		}
	}
	if !run.sent {
		error := async.client_exchange_finish(&run.x)
		if error.kind == .Pending {
			return
		}
		if error.kind != .None {
			client_run_end(run, error)
			return
		}
		run.sent = true
	}
	if !run.head {
		head, error := async.client_exchange_head(&run.x)
		if error.kind == .Pending {
			return
		}
		if error.kind != .None {
			client_run_end(run, error)
			return
		}
		run.head = true
		run.status = head.status
	}
	buffer: [64]u8
	for {
		n, error := async.client_exchange_read(&run.x, buffer[:])
		#partial switch error.kind {
		case .None:
			append(&run.body, ..buffer[:n])
			continue
		case .Pending:
			return
		case .Peer_Closed:
			client_run_end(run, {})
		case:
			client_run_end(run, error)
		}
		return
	}
}

client_run_resume :: proc(data: rawptr) -> async.Resume_Result {
	run := cast(^Client_Run)data
	if !run.started {
		run.started = true
		if error := async.client_begin(&run.client, &run.task, run.config); error.kind != .None {
			run.error = error
			return .Done
		}
	}
	if !run.finished {
		client_run_step(run)
	}
	return async.client_resume(&run.client)
}

client_case :: proc(r: ^async.Runtime, endpoint: string, roots: ^async.Root_Pool, protocols: bit_set[async.Protocol]) {
	address, valid := net.parse_endpoint(endpoint)
	assert(valid)
	run := new(Client_Run)
	run.r = r
	run.config = {
		dial      = {
			host = "127.0.0.1",
			port = address.port,
			tls  = async.Dial_TLS{server_name = "localhost", roots = roots},
		},
		protocols = protocols,
	}
	run.request = {
		method = .GET,
		url    = fmt.aprintf("https://localhost:%d/", address.port),
	}
	run.task = {
		data      = run,
		resume    = client_run_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.client_cancel(&(cast(^Client_Run)data).client)
		},
		on_done   = proc(data: rawptr) {
			run := cast(^Client_Run)data
			async.client_exchange_destroy(&run.x)
			async.client_destroy(&run.client)
			sync.post(&run.done)
		},
	}
	assert(async.spawn(r, &run.task).kind == .None)
	assert(sync.sema_wait_with_timeout(&run.done, 10 * time.Second))
	fmt.assertf(
		run.finished && run.error.kind == .None && run.status == 200 && string(run.body[:]) == "ok",
		"%s offering %v: %v %d %q",
		endpoint,
		protocols,
		run.error,
		run.status,
		string(run.body[:]),
	)
	fmt.assertf(run.protocol == .HTTP1, "%s offering %v: spoken as %v", endpoint, protocols, run.protocol)
	fmt.println("Client", endpoint, protocols, "passed")
	delete(run.request.url)
	delete(run.body)
	free(run)
}
