package http3
import "base:runtime"
import "shared:async/tls"
import "shared:async/quic"
import "core:crypto/x509"
import "core:log"
import "core:mem"
import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
h3_pool_rotates_before_lifetime_stream_exhaustion :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)

	for _ in 0 ..< 64 {
		result: Client_Result
		pool_exchange_request(
			&result,
			pool,
			{net.IP4_Loopback, port},
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)

		if !testing.expect_value(t, result.error, .None) {
			break
		}

		testing.expect_value(t, string(result.body[:result.body_len]), "retry-validated")
	}

	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	testing.expect_value(t, probe.calls, 64)
}

Capacity_Job :: struct {
	pool:     Pool,
	endpoint: net.Endpoint,
	roots:    []^x509.Certificate,
	result:   Client_Result,
}
capacity_job :: proc(j: ^Capacity_Job) {
	pool_exchange_request(
		&j.result,
		&j.pool,
		j.endpoint,
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		j.roots,
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
}
@(test)
h3_server_admits_more_than_eight_live_clients_with_explicit_bound :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		max_connections = 16,
		on_request      = retry_test_handler,
		on_request_user = &probe,
		idle            = {timeout = E2E_OUT_OF_REACH},
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	jobs := make([]Capacity_Job, 16)
	defer delete(jobs)

	for &j, i in jobs {
		j.endpoint = {net.IP4_Loopback, port}
		j.roots = roots.roots[:roots.count]
		assert(pool_init(&j.pool, {idle = {timeout = E2E_OUT_OF_REACH}}, context.allocator) == .None)
		capacity_job(&j)
		testing.expectf(t, j.result.error == .None, "client %d: %v %q", i, j.result.error, j.result.reason)
	}

	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	count := 0

	for p in server.listener.peers {
		if p != nil {
			count += 1
		}
	}

	testing.expect_value(t, count, 16)
	testing.expect_value(t, probe.calls, 16)

	for &j in jobs {
		pool_close(&j.pool)
	}
}

capacity_echo :: proc(data: rawptr, s: ^Connect_Stream) -> Duplex_Status {
	bytes: [64]u8
	n, e := connect_read(s, bytes[:])

	if e == .End {
		return .Done
	}

	if e == .Pending {
		return .Pending
	}

	if e != .None {
		return .Failed
	}

	wrote, we := connect_write(s, bytes[:n])

	if we != .None || wrote != n {
		return .Failed
	}

	return .Pending
}
capacity_ws_handler :: proc(data: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	if r.protocol == "websocket" {
		response^ = {
			status = .OK,
			duplex = {resume = capacity_echo},
		}
	} else {
		response^ = {
			status = .OK,
			body   = transmute([]u8)string("ok"),
		}
	}

	return .Ready
}
@(test)
h3_pinned_websocket_lane_serves_requests_past_the_old_stream_lifetime :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint                = {net.IP4_Loopback, 0},
		get_certificate             = h3_test_get_certificate,
		get_certificate_user = store,
		enable_connect_protocol = true,
		on_request              = capacity_ws_handler,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true); thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	assert(pool_init(pool, {max_lanes = 1}, context.allocator) == .None)
	tunnel: Client_Connect
	defer client_connect_abort(&tunnel)
	endpoint := net.Endpoint{net.IP4_Loopback, port}
	opened := pool_connect_open(
		pool,
		endpoint,
		"synthetic.invalid",
		{method = "CONNECT", protocol = "websocket", target = "/socket", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		&tunnel,
	)

	if !testing.expect_value(t, opened, .None) {
		return
	}; pinned := tunnel.owner
	for _ in 0 ..< 24 {
		result: Client_Result
		pool_exchange_request(
			&result,
			pool,
			endpoint,
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)

		if !testing.expect_value(t, result.error, .None) {
			return
		}
	}

	testing.expect(t, tunnel.owner == pinned && !tunnel.stream.cancelled)
	pool.config.max_lanes = 2

	for _ in 0 ..< 64 {
		result: Client_Result
		pool_exchange_request(
			&result,
			pool,
			endpoint,
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)

		if !testing.expect_value(t, result.error, .None) {
			return
		}
	}

	testing.expect(t, tunnel.owner == pinned && !tunnel.stream.cancelled)
	n, we := connect_write(&tunnel.stream, []u8{'p', 'i', 'n', 'g'})
	testing.expect(t, n == 4 && we == .None)
	got: [16]u8
	count := 0
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for count == 0 && time.diff(time.now(), deadline) > 0 {
		if e := client_connect_step(&tunnel, deadline); e != .None {
			break
		}; count, _ = connect_read(&tunnel.stream, got[:])
	}

	testing.expect_value(t, string(got[:count]), "ping")
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
}

@(test)
h3_server_overload_recovers_after_graceful_lane_retirement :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		max_connections = 1,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true); thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	first, other: Pool
	defer pool_close(&first)
	defer pool_close(&other)
	endpoint := net.Endpoint{net.IP4_Loopback, port}
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "synthetic.invalid",
	}

	ready: Client_Result
	pool_exchange_request(
		&ready,
		&first,
		endpoint,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	assert(ready.error == .None)
	denied: Client_Result
	pool_exchange_request(
		&denied,
		&other,
		endpoint,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect_value(t, denied.error, .None)
	testing.expect_value(t, server.listener.evicted_idle, u64(1))
	pool_drain(&first)
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for !client_retire_ready(first.slots[0].client) && time.diff(time.now(), deadline) > 0 {
		_ = pool_maintain(&first, deadline)
	}

	testing.expect(t, client_retire_ready(first.slots[0].client))
	waited := time.tick_now()
	read := false

	for !read && time.tick_since(waited) < READ_WAIT {
		read = batch_test_queued_units(server.listener.socket) == 0

		if !read {
			time.sleep(time.Millisecond)
		}
	}

	testing.expect(t, read, "the server read what first sent")
	recovered: Client_Result
	pool_exchange_request(
		&recovered,
		&other,
		endpoint,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect_value(t, recovered.error, .None)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	testing.expect_value(t, probe.calls, 3)
	testing.expect_value(t, len(server.listener.peers), 1)
}

@(test)
h3_fresh_connection_footprint_is_bounded_and_returned :: proc(t: ^testing.T) {
	FOOTPRINT_MAX :: 640 * 1024

	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = retry_test_handler,
		on_request_user      = &probe,
	}

	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	port := 0
	ok := false
	{
		context.allocator = mem.tracking_allocator(&tracker)
		port, ok = listener_listen(&server.listener)
	}
	assert(ok)
	closed := false
	defer if !closed {
		listener_close(&server.listener)
	}

	baseline := tracker.current_memory_allocated
	table := listener_table_bytes(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	joined := false
	defer if !joined {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}
	defer thread.destroy(worker)

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	pool_closed := false
	defer if !pool_closed {
		pool_close(pool)
	}

	result: Client_Result
	pool_exchange_request(
		&result,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect_value(t, result.error, .None)
	testing.expect_value(t, probe.calls, 1)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true

	testing.expect_value(t, listener_occupied(&server.listener), 1)
	testing.expect_value(t, server.listener.keys.count, 1)
	testing.expect(t, quic.ciphers_held(&pool.slots[0].client.transport) != nil, "the client expands its keys for each packet")
	footprint := tracker.current_memory_allocated - baseline - i64(listener_table_bytes(&server.listener) - table)
	testing.expectf(
		t,
		footprint <= FOOTPRINT_MAX,
		"one connection holds %d bytes, past %d",
		footprint,
		FOOTPRINT_MAX,
	)

	pool_close(pool)
	pool_closed = true
	started := time.tick_now()

	for tracker.current_memory_allocated > baseline + i64(listener_table_bytes(&server.listener) - table) &&
	    time.tick_since(started) < 5 * time.Second {
		listener_step(&server.listener)
	}

	testing.expect_value(t, listener_occupied(&server.listener), 0)
	testing.expect_value(t, tracker.current_memory_allocated, baseline + i64(listener_table_bytes(&server.listener) - table))
	listener_close(&server.listener)
	closed = true
	testing.expect_value(t, tracker.current_memory_allocated, i64(0))
}

CLIENT_THREAD_STACK :: 4 * 512 * 1024 when .Address in ODIN_SANITIZER_FLAGS else 512 * 1024

Client_Thread_Job :: struct {
	ctx:    runtime.Context,
	port:   int,
	roots:  []^x509.Certificate,
	pool:   ^Pool,
	result: Client_Error,
	done:   bool,
}

@(test)
h3_client_exchange_fits_a_default_thread_stack :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = retry_test_handler,
		on_request_user      = &probe,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	defer {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	job := Client_Thread_Job {
		ctx   = context,
		port  = port,
		roots = roots.roots[:roots.count],
		pool  = pool,
	}
	attributes: posix.pthread_attr_t
	testing.expect_value(t, posix.pthread_attr_init(&attributes), posix.Errno.NONE)
	defer posix.pthread_attr_destroy(&attributes)
	testing.expect_value(t, posix.pthread_attr_setstacksize(&attributes, CLIENT_THREAD_STACK), posix.Errno.NONE)
	client: posix.pthread_t
	started := posix.pthread_create(
		&client,
		&attributes,
		proc "c" (data: rawptr) -> rawptr {
			job := cast(^Client_Thread_Job)data
			context = job.ctx
			result := new(Client_Result)
			defer free(result)
			pool_exchange_request(
				result,
				job.pool,
				{net.IP4_Loopback, job.port},
				"synthetic.invalid",
				{method = "GET", target = "/", authority = "synthetic.invalid"},
				job.roots,
				time.time_add(time.now(), E2E_EXCHANGE_WAIT),
			)
			job.result = result.error
			quic.scratch_release()
			handshake_preview_release()
			job.done = true
			return nil
		},
		&job,
	)
	testing.expect_value(t, started, posix.Errno.NONE)
	posix.pthread_join(client, nil)
	testing.expect(t, job.done)
	testing.expect_value(t, job.result, Client_Error.None)
	testing.expect_value(t, probe.calls, 1)
}

Enobufs_Server :: struct {
	listener: Server,
	stop:     bool,
	starve:   bool,
	occupied: int,
	held:     int,
	write:    int,
}

@(test)
h3_server_waits_out_a_kernel_short_of_buffers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Enobufs_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = retry_test_handler,
		on_request_user      = &probe,
		idle                 = {timeout = time.Second},
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^Enobufs_Server) {
		send_fault, send_fault_sends = .Insufficient_Resources, 4
		starved := false

		for !sync.atomic_load(&s.stop) {
			if !starved && sync.atomic_load(&s.starve) {
				send_fault_sends = max(int) / 2
				starved = true
			}

			listener_step(&s.listener)
			sync.atomic_store(&s.occupied, listener_occupied(&s.listener))

			if starved {
				for c in s.listener.peers {
					if p := live_of(c); p != nil && p.pending_output.n > 0 {
						_, _, write := listener_next_due(&s.listener)
						sync.atomic_add(&s.held, 1)
						sync.atomic_add(&s.write, 1 if write else 0)
						break
					}
				}
			}

			thread.yield()
		}

		send_fault_sends = 0
	})
	defer thread.destroy(worker)
	defer {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "synthetic.invalid",
	}
	result: Client_Result
	pool_exchange_request(&result, pool, {net.IP4_Loopback, port}, "synthetic.invalid", request, roots.roots[:roots.count], time.time_add(time.now(), E2E_EXCHANGE_WAIT))
	testing.expect_value(t, result.error, Client_Error.None)
	testing.expect_value(t, probe.calls, 1)

	sync.atomic_store(&server.starve, true)
	Second_Request :: struct {
		pool:    ^Pool,
		port:    int,
		roots:   []^x509.Certificate,
		request: Client_Request,
	}
	second := Second_Request {
		pool    = pool,
		port    = port,
		roots   = roots.roots[:roots.count],
		request = request,
	}
	client := thread.create_and_start_with_poly_data(&second, proc(r: ^Second_Request) {
		result := new(Client_Result)
		defer free(result)
		pool_exchange_request(result, r.pool, {net.IP4_Loopback, r.port}, "synthetic.invalid", r.request, r.roots, time.time_add(time.now(), 8 * time.Second))
	})
	defer thread.destroy(client)
	started := time.tick_now()

	for sync.atomic_load(&server.occupied) > 0 && time.tick_since(started) < 6 * time.Second {
		time.sleep(10 * time.Millisecond)
	}

	held := time.tick_since(started)
	testing.expectf(t, sync.atomic_load(&server.occupied) == 0, "still held %v after the idle timeout", held)
	thread.join(client)
	testing.expect(t, sync.atomic_load(&server.held) > 0, "no datagram was ever held")
	testing.expect_value(t, sync.atomic_load(&server.write), 0)
}

H3_SCALE_TARGETS :: #config(H3_SCALE_TARGETS, false)

IDLE_CONNECTION_NOW :: 205_000 + 2_560

Scale_Server :: struct {
	listener:   Server,
	stop:       bool,
	measure:    bool,
	max_visits: int,
	steps:      int,
	max_serviced: int,
	max_uncalled: int,
}

scale_server_service :: proc(l: ^quic.Listener, complete: bool) {
	s := cast(^Scale_Server)l

	if !sync.atomic_load(&s.measure) {
		server_service(l, complete)
		return
	}

	queued := len(s.listener.ready)
	due := make([]i64, len(s.listener.due), runtime.heap_allocator())
	defer delete(due, runtime.heap_allocator())
	for entry, i in s.listener.due do due[i] = entry.at
	before := s.listener.visits
	server_service(l, complete)
	serviced := int(s.listener.visits - before)
	now := transport_now_us()
	called := queued

	for at in due {
		if at <= now do called += 1
	}

	sync.atomic_store(&s.max_serviced, max(sync.atomic_load(&s.max_serviced), serviced))
	sync.atomic_store(&s.max_uncalled, max(sync.atomic_load(&s.max_uncalled), serviced - called))
}

scale_server_worker :: proc(s: ^Scale_Server) {
	s.listener.hooks.service = scale_server_service

	for !sync.atomic_load(&s.stop) {
		quic.listener_table_visits = 0
		listener_step(&s.listener)

		if sync.atomic_load(&s.measure) {
			sync.atomic_store(&s.max_visits, max(sync.atomic_load(&s.max_visits), quic.listener_table_visits))
			sync.atomic_add(&s.steps, 1)
		}

		thread.yield()
	}
}

IDLE_TEST_CONNECTIONS :: 16

idle_test_connect :: proc(t: ^testing.T, port: int, roots: []^x509.Certificate, pools: []^Pool) {
	for &pool in pools {
		pool = new(Pool)
		pool.config.idle = {timeout = E2E_OUT_OF_REACH}
		result: Client_Result
		pool_exchange_request(
			&result,
			pool,
			{net.IP4_Loopback, port},
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			roots,
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)
		testing.expect_value(t, result.error, Client_Error.None)
	}
}

idle_test_settle :: proc(s: ^Server, wait: time.Duration) -> bool {
	until := time.tick_add(time.tick_now(), wait)

	for time.tick_diff(time.tick_now(), until) > 0 {
		listener_step(s)
		settled := len(s.ready) == 0

		for c in s.peers {
			if p := live_of(c); p != nil && (!p.quiet || p.due_at == 0) {
				settled = false
			}
		}

		if settled {
			return true
		}
	}

	return false
}

idle_test_close :: proc(pools: []^Pool) {
	for pool in pools {
		pool_close(pool)
		free(pool)
	}
}

@(test)
h3_idle_connection_memory_within_budget :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Scale_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = retry_test_handler,
		on_request_user      = &probe,
		idle                 = {timeout = E2E_OUT_OF_REACH},
	}
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	port := 0
	ok := false
	{
		context.allocator = mem.tracking_allocator(&tracker)
		port, ok = listener_listen(&server.listener)
	}
	assert(ok)
	defer listener_close(&server.listener)
	baseline := tracker.current_memory_allocated
	worker: ^thread.Thread
	{
		context.allocator = mem.tracking_allocator(&tracker)
		worker = thread.create_and_start_with_poly_data(server, scale_server_worker)
	}
	defer thread.destroy(worker)
	joined := false
	defer if !joined {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pools: [IDLE_TEST_CONNECTIONS]^Pool
	idle_test_connect(t, port, roots.roots[:roots.count], pools[:])
	defer idle_test_close(pools[:])
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	settled := idle_test_settle(&server.listener, E2E_EXCHANGE_WAIT)
	testing.expect(t, settled, "every connection was passed by as quiet")

	testing.expect_value(t, listener_occupied(&server.listener), IDLE_TEST_CONNECTIONS)
	per := int(tracker.current_memory_allocated - baseline) / IDLE_TEST_CONNECTIONS
	target := IDLE_CONNECTION_BYTES + IDLE_CONNECTION_TABLE_FACTOR * int(server.listener.config.qpack.table_capacity)
	log.infof("an idle connection holds %d bytes; the target is %d", per, target)

	when H3_SCALE_TARGETS {
		testing.expectf(t, per <= target, "an idle connection holds %d bytes, past %d", per, target)
	} else {
		testing.expectf(t, per <= IDLE_CONNECTION_NOW, "an idle connection holds %d bytes, past %d", per, IDLE_CONNECTION_NOW)
	}
}

@(test)
h3_turn_does_not_walk_the_table :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Scale_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = retry_test_handler,
		on_request_user      = &probe,
		max_connections      = MAX_LISTENER_CONNECTIONS,
		idle                 = {timeout = E2E_OUT_OF_REACH},
		handshake_timeout    = E2E_OUT_OF_REACH,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, scale_server_worker)
	defer thread.destroy(worker)
	defer {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pools: [IDLE_TEST_CONNECTIONS]^Pool
	idle_test_connect(t, port, roots.roots[:roots.count], pools[:])
	defer idle_test_close(pools[:])

	client, ce := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(ce == nil)
	defer net.close(client)

	for k in 0 ..< IDLE_TEST_CONNECTIONS {
		original := [8]u8{'h', 'a', 'n', 'd', 's', 'h', 'k', u8(k)}
		packet := auth_test_initial(t, .Client, original[:], transmute([]u8)string("clientid"), original[:])
		_, se := net.send_udp(client, packet[:], {net.IP4_Loopback, port})
		assert(se == nil)
	}

	until := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT)

	for quic.listener_occupied(&server.listener.ln) < 2 * IDLE_TEST_CONNECTIONS &&
	    time.tick_diff(time.tick_now(), until) > 0 {
		time.sleep(time.Millisecond)
	}

	testing.expect_value(t, quic.listener_occupied(&server.listener.ln), 2 * IDLE_TEST_CONNECTIONS)
	time.sleep(100 * time.Millisecond)
	sync.atomic_store(&server.measure, true)

	for _ in 0 ..< 8 {
		result: Client_Result
		pool_exchange_request(
			&result,
			pools[0],
			{net.IP4_Loopback, port},
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)
		testing.expect_value(t, result.error, Client_Error.None)
	}

	sync.atomic_store(&server.measure, false)
	visits := sync.atomic_load(&server.max_visits)
	serviced := sync.atomic_load(&server.max_serviced)
	uncalled := sync.atomic_load(&server.max_uncalled)
	ln := &server.listener.ln
	log.infof(
		"the index holds %d keys for %d connections: %d records of %d bytes in %d bytes of pages, %d entries of %d bytes; the table and schedule %d bytes over %d slots",
		quic.index_count(&ln.index),
		quic.listener_occupied(ln),
		ln.index.live,
		size_of(quic.Index_Record),
		quic.index_record_bytes(&ln.index),
		len(ln.index.current.entries) + len(ln.index.old.entries),
		size_of(quic.Index_Entry),
		listener_table_bytes(&server.listener),
		ln.table_size,
	)
	log.infof("the busiest of %d steps visited %d table slots; the busiest pass serviced %d connections, at most %d past what called for them, with %d held", sync.atomic_load(&server.steps), visits, serviced, uncalled, quic.listener_occupied(ln))

	testing.expect_value(t, visits, 0)
	testing.expectf(t, uncalled <= 0, "a pass serviced %d connections nothing called for", uncalled)
}

@(test)
h3_request_deadline_survives_a_wall_clock_step :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Scale_Server)
	defer free(server)
	called: int
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		request_timeout      = 10 * time.Minute,
		on_request           = proc(user: rawptr, _: ^Server_Request, _: ^Server_Response) -> Response_Status {
			sync.atomic_add(cast(^int)user, 1)
			return .Pending
		},
		on_request_user      = &called,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	worker := thread.create_and_start_with_poly_data(server, scale_server_worker)
	defer thread.destroy(worker)
	worker_stopped := false

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	Deadline_Exchange :: struct {
		port:  int,
		roots: []^x509.Certificate,
	}
	exchange := Deadline_Exchange{port = port, roots = roots.roots[:roots.count]}
	client := thread.create_and_start_with_poly_data(&exchange, proc(e: ^Deadline_Exchange) {
		pool := new(Pool)
		defer free(pool)
		defer pool_close(pool)
		result := new(Client_Result)
		defer free(result)
		pool_exchange_request(
			result,
			pool,
			{net.IP4_Loopback, e.port},
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			e.roots,
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)
	})
	defer {
		if !worker_stopped {
			sync.atomic_store(&server.stop, true)
			thread.join(worker)
		}

		listener_close(&server.listener)
		thread.join(client)
		thread.destroy(client)
	}
	until := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT)

	for sync.atomic_load(&called) == 0 && time.tick_diff(time.tick_now(), until) > 0 {
		time.sleep(time.Millisecond)
	}

	testing.expect(t, sync.atomic_load(&called) > 0, "the handler holds the request")
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	worker_stopped = true

	held: ^Live

	for c in server.listener.peers {
		p := live_of(c)

		if p == nil || !p.adopted {
			continue
		}

		for slot := p.requests.first; slot != nil; slot = slot.next {
			if slot.dispatched && !slot.ready && !slot.released {
				held = p
			}
		}
	}

	if !testing.expect(t, held != nil, "a connection holds the request") {
		return
	}

	tick := quic.turn_clock_tick()
	wall := quic.turn_clock_wall()
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	quic.turn_end(tick, wall)
	now := transport_now_us()
	before := live_held_due(held, now)
	quic.turn_end(tick, time.time_add(wall, time.Hour))
	after := live_held_due(held, now)
	quic.turn_end(tick, wall)
	testing.expect_value(t, after, before)
}
@(test)
h3_established_transport_holds_no_handshake_storage :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Scale_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = retry_test_handler,
		on_request_user      = &probe,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, scale_server_worker)
	defer thread.destroy(worker)
	stopped := false
	defer if !stopped {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pools: [1]^Pool
	idle_test_connect(t, port, roots.roots[:roots.count], pools[:])
	defer idle_test_close(pools[:])
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	stopped = true
	held := 0

	for c in server.listener.peers {
		if p := live_of(c); p != nil && p.adopted {
			held += 1
			testing.expect(t, p.handshake == nil, "the handshake state is freed")

			for &r in p.transport.hs.crypto {
				testing.expect(t, r.buf == nil, "a reassembly points at storage")
			}
		}
	}

	testing.expect_value(t, held, 1)
}

@(test)
h3_failed_adoption_releases_and_destroys_the_transport :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	roots: tls.Cert_Pool
	added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem"))
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(&roots)
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	tickets := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
	}
	probe: Retry_Probe
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = retry_test_handler,
		on_request_user      = &probe,
		tickets              = &tickets,
	}
	port, ok := live_listen(s)
	assert(ok)
	closed := false
	defer if !closed {
		live_close(s)
	}
	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {nonblocking = true}, context.allocator) == .None)
	defer pool_close(pool)
	holder := new(int)
	defer free(holder)
	request := Client_Request { method = "GET", target = "/", authority = "synthetic.invalid" }
	x: Pool_Exchange
	begun := pool_exchange_begin(pool, &x, {net.IP4_Loopback, port}, "synthetic.invalid", request, roots.roots[:roots.count], time.time_add(time.now(), E2E_EXCHANGE_WAIT), false, holder)
	assert(begun == .None)
	defer pool_exchange_end(&x)
	adopt_ticket_fault = .Capacity
	defer adopt_ticket_fault = .None
	started := time.tick_now()

	for !s.dead && time.tick_since(started) < E2E_EXCHANGE_WAIT {
		_, _, _ = pool_exchange_step(&x)
		_ = live_step(s)
	}

	testing.expectf(t, s.dead && s.reason == "ticket queue", "dead %v, %q, ticket octets %d", s.dead, s.reason, s.send_n[2])
	testing.expect(t, s.transport.initialized && !s.adopted, "the transport took the handshake, unadopted")
	live_release_application(s)
	testing.expect(t, s.handshake == nil, "the handshake state is freed")

	for &r in s.transport.hs.crypto {
		testing.expect(t, r.buf == nil, "a reassembly points into the freed state")
	}

	live_close(s)
	closed = true
	testing.expect(t, !s.transport.initialized, "the transport was destroyed")
}

@(test)
h3_adoption_without_a_ticket_buffer_sends_no_ticket :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	roots: tls.Cert_Pool
	added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem"))
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(&roots)
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	tickets := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
	}
	probe: Retry_Probe
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = retry_test_handler,
		on_request_user      = &probe,
		tickets              = &tickets,
	}
	port, ok := live_listen(s)
	assert(ok)
	closed := false
	defer if !closed {
		live_close(s)
	}
	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {nonblocking = true}, context.allocator) == .None)
	defer pool_close(pool)
	holder := new(int)
	defer free(holder)
	request := Client_Request { method = "GET", target = "/", authority = "synthetic.invalid" }
	x: Pool_Exchange
	begun := pool_exchange_begin(pool, &x, {net.IP4_Loopback, port}, "synthetic.invalid", request, roots.roots[:roots.count], time.time_add(time.now(), 5 * time.Second), false, holder)
	assert(begun == .None)
	defer pool_exchange_end(&x)
	adopt_ticket_fault = .Allocation
	defer adopt_ticket_fault = .None
	started := time.tick_now()

	for !s.dead && !s.adopted && time.tick_since(started) < 5 * time.Second {
		_, _, _ = pool_exchange_step(&x)
		_ = live_step(s)
	}

	testing.expect(t, s.adopted && !s.dead, "the connection is adopted without its tickets")
	testing.expect(t, s.send_n[2] > 0, "the handshake wrote a ticket")
	testing.expect(t, s.transport.post_handshake.buffers == nil, "no ticket is queued")
	testing.expect_value(t, s.transport.post_handshake.send_n, 0)
}
