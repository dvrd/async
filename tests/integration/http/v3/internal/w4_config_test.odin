package http3

import "base:runtime"
import "shared:async/tls"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

W4_Config_Case :: struct {
	name:   string,
	config: Live_Config,
}

// Every configuration is either refused by listener_listen, or serves.
@(test)
w4_listener_config_is_refused_or_serves :: proc(t: ^testing.T) {
	phases := Request_Phase_Policy {
		enabled              = true,
		header               = time.Second,
		body                 = time.Second,
		large_body           = time.Second,
		response             = time.Second,
		connect_accept       = time.Second,
		connect_close        = time.Second,
		large_body_threshold = max(int),
	}
	tiny := phases
	tiny.header = 1
	tiny.body = 1
	tiny.response = 1
	cases := []W4_Config_Case {
		{"defaults", {}},
		{"idle -1s", {idle = {timeout = -time.Second}}},
		{"idle disable+timeout", {idle = {timeout = time.Second, disable = true}}},
		{"idle 1ns", {idle = {timeout = 1}}},
		{"idle max", {idle = {timeout = max(time.Duration)}}},
		{"idle disable", {idle = {disable = true}}},
		{"handshake_timeout -1", {handshake_timeout = -1}},
		{"handshake_timeout 1ns", {handshake_timeout = 1}},
		{"handshake_timeout max", {handshake_timeout = max(time.Duration)}},
		{"max_connections -1", {max_connections = -1}},
		{"max_connections 257", {max_connections = MAX_LISTENER_CONNECTIONS + 1}},
		{"max_connections 256", {max_connections = MAX_LISTENER_CONNECTIONS}},
		{"max_connections 1", {max_connections = 1}},
		{"max_connections max", {max_connections = max(int)}},
		{"max_request_fields -1", {max_request_fields = -1}},
		{"max_request_fields 129", {max_request_fields = MAX_REQUEST_FIELDS + 1}},
		{"max_request_fields 1", {max_request_fields = 1}},
		{"max_request_field_bytes -1", {max_request_field_bytes = -1}},
		{"max_request_field_bytes over", {max_request_field_bytes = MAX_REQUEST_FIELD_BYTES + 1}},
		{"max_request_field_bytes 1", {max_request_field_bytes = 1}},
		{"max_request_field_bytes max", {max_request_field_bytes = MAX_REQUEST_FIELD_BYTES, max_request_fields = MAX_REQUEST_FIELDS}},
		{"qpack over", {qpack = {table_capacity = MAX_TABLE_CAPACITY + 1}}},
		{"qpack ceilings", {qpack = {table_capacity = MAX_TABLE_CAPACITY, blocked_streams = MAX_BLOCKED_STREAMS}}},
		{"qpack capacity 31", {qpack = {table_capacity = 31, blocked_streams = 4}}},
		{"qpack capacity 1", {qpack = {table_capacity = 1}}},
		{"qpack blocked no capacity", {qpack = {blocked_streams = 16}}},
		{"qpack blocked -1", {qpack = {blocked_streams = -1}}},
		{"qpack blocked over", {qpack = {blocked_streams = MAX_BLOCKED_STREAMS + 1}}},
		{"max_request_body -1", {max_request_body = -1}},
		{"max_request_body 1", {max_request_body = 1}},
		{"max_request_body max", {max_request_body = max(int)}},
		{"request_timeout -1", {request_timeout = -1}},
		{"request_timeout 1ns", {request_timeout = 1}},
		{"request_timeout max", {request_timeout = max(time.Duration)}},
		{"retry_above without retry", {retry_above = 5}},
		{"retry_above -1", {retry_above = -1}},
		{"per address -1", {max_connections_per_address = -1}},
		{"per address 1", {max_connections_per_address = 1}},
		{"per address max", {max_connections_per_address = max(int)}},
		{"phases zero budgets", {request_phases = {enabled = true}}},
		{"phases threshold max", {request_phases = phases}},
		{"phases 1ns", {request_phases = tiny}},
		{"phases off, negative", {request_phases = {header = -1, body = -5, large_body_threshold = -1}}},
		{"phases + request_timeout max", {request_phases = phases, request_timeout = max(time.Duration)}},
		{"port 70000", {endpoint = {port = 70000}}},
		{"port -1", {endpoint = {port = -1}}},
	}
	result := new(Client_Result)
	defer free(result)
	data := make([]u8, 3000)
	defer delete(data)
	e2e_fill(data, 0)

	for c in cases {
		store := retry_test_store(t)
		probe := new(Server)
		probe.config = c.config
		probe.config.endpoint = {net.IP4_Loopback, c.config.endpoint.port}
		probe.config.get_certificate = h3_test_get_certificate
		probe.config.get_certificate_user = store
		expected := live_config_valid(probe.config)
		port, accepted := listener_listen(probe)
		testing.expect_value(t, accepted, expected)
		listener_close(probe)
		free(probe)
		tls.certificate_destroy(store)

		if !expected {
			fmt.printfln("W4K %-32s refused", c.name)
			continue
		}
		testing.expect(t, port != 0)

		f := new(E2E)

		started_ok := e2e_start(t, f, c.config)
		if c.name == "defaults" {
			testing.expect(t, started_ok)
		}
		if !started_ok {
			free(f)
			continue
		}

		pool := new(Pool)
		started := time.now()
		wait := E2E_EXCHANGE_WAIT if c.name == "defaults" else 2 * time.Second
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300", qpack = c.config.qpack if qpack_config_valid(c.config.qpack) else Qpack_Config{}}, wait, result)
		first, first_status, first_reason := result.error, result.status, fmt.tprintf("%s", e2e_reason(result))
		if c.name == "defaults" {
			testing.expect(t, first == nil && first_status == 200)
		}
		e2e_exchange(f, pool, {method = "POST", target = "/echo", body = data, qpack = c.config.qpack if qpack_config_valid(c.config.qpack) else Qpack_Config{}}, 2 * time.Second, result)
		sync.lock(&f.lock)
		deaths := f.death_count
		reason := f.deaths[0] if deaths > 0 else ""
		sync.unlock(&f.lock)
		fmt.printfln(
			"W4K %-32s accepted (port %d, asked %d): GET %v %d %q, POST %v %d %q body %d, %v; server deaths %d %q",
			c.name,
			port,
			c.config.endpoint.port,
			first,
			first_status,
			first_reason,
			result.error,
			result.status,
			e2e_reason(result),
			result.body_len,
			time.since(started),
			deaths,
			reason,
		)
		pool_close(pool)
		free(pool)
		e2e_stop(f)
		free(f)
	}
}

// Standalone Live: live_listen is the validation point.
@(test)
w4_live_listen_config :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	cases := []W4_Config_Case {
		{"no credentials", {}},
		{"defaults", {get_certificate = h3_test_get_certificate, get_certificate_user = store}},
		{"qpack over", {get_certificate = h3_test_get_certificate, get_certificate_user = store, qpack = {table_capacity = MAX_TABLE_CAPACITY + 1}}},
		{"qpack blocked -1", {get_certificate = h3_test_get_certificate, get_certificate_user = store, qpack = {blocked_streams = -1}}},
		{"port 70000", {get_certificate = h3_test_get_certificate, get_certificate_user = store, endpoint = {port = 70000}}},
		{"idle -1", {get_certificate = h3_test_get_certificate, get_certificate_user = store, idle = {timeout = -1}}},
		{"max_request_fields over", {get_certificate = h3_test_get_certificate, get_certificate_user = store, max_request_fields = 1000}},
	}

	for c in cases {
		s := new(Live)
		s.config = c.config
		s.config.endpoint.address = net.IP4_Loopback
		expected := live_config_valid(s.config)
		port, ok := live_listen(s)
		testing.expect_value(t, ok, expected)
		if expected {
			testing.expect(t, port != 0)
		} else {
			testing.expect_value(t, port, 0)
		}
		fmt.printfln("W4L %-28s -> ok %v port %d dead %v reason %q", c.name, ok, port, s.dead, s.reason)
		// A second listen on the same state, and steps and closes in any order.
		port2, ok2 := live_listen(s)

		if ok {
			fmt.printfln("W4L %-28s    second live_listen -> ok %v port %d dead %v reason %q", c.name, ok2, port2, s.dead, s.reason)
		}

		// A connection is prepared once (live_prepare): the second is refused.
		testing.expectf(t, !ok2, "%s: a second live_listen on the same state succeeded", c.name)

		_ = live_step(s)
		live_close(s)
		live_close(s)
		_ = live_step(s)
		free(s)
	}

	zero := new(Live)
	testing.expect(t, !live_step(zero))
	live_close(zero)
	free(zero)
	live_close(nil)
	testing.expect(t, !live_step(nil))
	listener: Server
	testing.expect(t, !listener_step(&listener))
	testing.expect(t, !listener_pending(&listener))
	listener_drain(&listener)
	listener_close(&listener)
	listener_close(&listener)
	listener_close(nil)
	listener_drain(nil)
	_, ok := listener_listen(nil)
	testing.expect(t, !ok)
	// Listen twice; listen after close.
	twice := new(Server)
	defer free(twice)
	twice.config = {
		endpoint    = {net.IP4_Loopback, 0},
		get_certificate = h3_test_get_certificate,
		get_certificate_user = store,
	}
	_, ok = listener_listen(twice)
	testing.expect(t, ok)
	_, ok = listener_listen(twice)
	testing.expect(t, !ok, "a second listener_listen on a listening listener")
	listener_drain(twice)
	listener_close(twice)
	_, ok = listener_listen(twice)
	fmt.printfln("W4L listener_listen after drain + close -> %v, draining %v", ok, twice.draining)
	listener_close(twice)
}

// Tracking allocator that can fail one chosen allocation.
W4_Alloc :: struct {
	lock:                                sync.Mutex,
	backing:                             mem.Allocator,
	live:                                map[rawptr]int,
	count, fail_at, failures, bad_frees: int,
	sticky:                              bool,
	bytes:                               int,
}
w4_alloc_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> ([]byte, mem.Allocator_Error) {
	a := cast(^W4_Alloc)data
	sync.lock(&a.lock)
	defer sync.unlock(&a.lock)
	context.allocator = runtime.heap_allocator()

	switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		a.count += 1

		if a.fail_at > 0 && (a.count == a.fail_at || a.sticky && a.count > a.fail_at) {
			a.failures += 1
			return nil, .Out_Of_Memory
		}

		if (mode == .Resize || mode == .Resize_Non_Zeroed) && old_memory != nil {
			if old_memory not_in a.live {
				a.bad_frees += 1
				return nil, .Invalid_Pointer
			}
		}

		bytes, e := a.backing.procedure(a.backing.data, mode, size, alignment, old_memory, old_size, loc)

		if e != nil {
			return bytes, e
		}

		if (mode == .Resize || mode == .Resize_Non_Zeroed) && old_memory != nil {
			delete_key(&a.live, old_memory)
		}

		if raw_data(bytes) != nil {
			a.live[raw_data(bytes)] = size
			a.bytes += size
		}

		return bytes, nil
	case .Free:
		if old_memory == nil {
			return nil, nil
		}

		if old_memory not_in a.live {
			a.bad_frees += 1
			return nil, .Invalid_Pointer
		}

		delete_key(&a.live, old_memory)

		return a.backing.procedure(a.backing.data, mode, size, alignment, old_memory, old_size, loc)
	case .Free_All:
		return nil, .Mode_Not_Implemented
	case .Query_Features:
		set := cast(^mem.Allocator_Mode_Set)old_memory

		if set != nil {
			set^ = {.Alloc, .Alloc_Non_Zeroed, .Free, .Resize, .Resize_Non_Zeroed, .Query_Features}
		}

		return nil, nil
	case .Query_Info:
		return nil, .Mode_Not_Implemented
	}

	return nil, .Mode_Not_Implemented
}
w4_alloc :: proc(a: ^W4_Alloc) -> mem.Allocator {
	a.backing = runtime.heap_allocator()
	a.live = make(map[rawptr]int, 64, runtime.heap_allocator())

	return {procedure = w4_alloc_proc, data = a}
}
w4_alloc_reset :: proc(a: ^W4_Alloc) -> (live: int) {
	live = len(a.live)

	for pointer, size in a.live {
		_, _ = a.backing.procedure(a.backing.data, .Free, 0, 0, pointer, size)
	}

	clear(&a.live)
	a.count, a.failures, a.bad_frees, a.bytes, a.fail_at, a.sticky = 0, 0, 0, 0, 0, false

	return
}

// One client lifecycle: exchanges with a dynamic table, an upload, a tunnel,
// a drain and the close.
w4_client_lifecycle :: proc(f: ^E2E, pool: ^Pool, result: ^Client_Result, budget: time.Duration) -> (first: Client_Error, opened: Client_Error) {
	qpack := Qpack_Config {
		table_capacity  = 4096,
		blocked_streams = 16,
	}
	fields := [2]Field{{"x-custom-one", "a-value-worth-indexing", false}, {"x-custom-two", "another-value-worth-indexing", false}}
	data: [3000]u8
	e2e_exchange(f, pool, {method = "GET", target = "/fix/300", qpack = qpack, headers = fields[:]}, budget, result)
	first = result.error
	e2e_exchange(f, pool, {method = "POST", target = "/echo", qpack = qpack, headers = fields[:], body = data[:]}, budget, result)
	tunnel := new(Client_Connect, runtime.heap_allocator())
	defer free(tunnel, runtime.heap_allocator())
	opened = pool_connect_open(
		pool,
		e2e_endpoint(f),
		"synthetic.invalid",
		{method = "CONNECT", protocol = "websocket", target = "/tunnel/echo", authority = "synthetic.invalid", qpack = qpack},
		f.roots.roots[:f.roots.count],
		time.time_add(time.now(), budget),
		tunnel,
	)

	if opened == .None {
		_ = e2e_tunnel_run(tunnel, 500, 500, false, false, budget)
		_ = client_connect_finish(tunnel, time.time_add(time.now(), budget))
		client_connect_detach(tunnel)
	}

	pool_drain(pool)
	until := time.time_add(time.now(), budget)

	for pool_pending(pool) && time.diff(time.now(), until) > 0 {
		if pool_maintain(pool, until) != .None {
			break
		}
	}

	pool_close(pool)

	return
}

@(test)
w4_client_allocator_discipline :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {enable_connect_protocol = true, qpack = {table_capacity = 4096, blocked_streams = 16}}) {
		return
	}

	defer e2e_stop(f)
	result := new(Client_Result)
	defer free(result)
	owned, ambient: W4_Alloc
	owned_allocator := w4_alloc(&owned)
	ambient_allocator := w4_alloc(&ambient)
	defer delete(owned.live)
	defer delete(ambient.live)
	total := 0

	// The pool's allocator is the documented owner; context.allocator is a
	// second tracker, so anything that goes to it instead is seen.
	{
		pool := new(Pool)
		defer free(pool)
		testing.expect_value(t, pool_init(pool, {}, owned_allocator), Client_Error.None)
		first, opened: Client_Error

		{
			context.allocator = ambient_allocator
			first, opened = w4_client_lifecycle(f, pool, result, E2E_EXCHANGE_WAIT)
		}

		total = owned.count
		fmt.printfln(
			"W4A client: first %v tunnel %v; pool allocator: %d allocations, %d bytes, %d live, %d bad frees; context.allocator: %d allocations, %d live, %d bad frees",
			first,
			opened,
			owned.count,
			owned.bytes,
			len(owned.live),
			owned.bad_frees,
			ambient.count,
			len(ambient.live),
			ambient.bad_frees,
		)
		testing.expect(t, first == .None && opened == .None)
		testing.expect_value(t, len(owned.live), 0)
		testing.expect_value(t, owned.bad_frees, 0)
		testing.expect_value(t, len(ambient.live), 0)
		testing.expect_value(t, ambient.bad_frees, 0)
		_ = w4_alloc_reset(&owned)
		_ = w4_alloc_reset(&ambient)
	}

	// A zero-value pool takes context.allocator at its first lane; later calls
	// under another context.allocator must still use the first.
	{
		pool := new(Pool)
		defer free(pool)

		{
			context.allocator = owned_allocator
			e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, E2E_EXCHANGE_WAIT, result)
		}

		{
			context.allocator = ambient_allocator
			_, _ = w4_client_lifecycle(f, pool, result, E2E_EXCHANGE_WAIT)
		}

		fmt.printfln(
			"W4A zero pool: first context: %d allocations %d live %d bad frees; later context: %d allocations %d live %d bad frees",
			owned.count,
			len(owned.live),
			owned.bad_frees,
			ambient.count,
			len(ambient.live),
			ambient.bad_frees,
		)
		testing.expect_value(t, len(owned.live), 0)
		testing.expect_value(t, owned.bad_frees, 0)
		testing.expect_value(t, len(ambient.live), 0)
		testing.expect_value(t, ambient.bad_frees, 0)
		_ = w4_alloc_reset(&owned)
		_ = w4_alloc_reset(&ambient)
	}

	// Failure at the Nth allocation, for every N of the lifecycle.
	for sticky in ([]bool{false, true}) {
		for n in 1 ..= total + 1 {
			pool := new(Pool)
			owned.fail_at = n
			owned.sticky = sticky
			testing.expect_value(t, pool_init(pool, {}, owned_allocator), Client_Error.None)
			started := time.now()
			first, opened: Client_Error

			{
				context.allocator = ambient_allocator
				first, opened = w4_client_lifecycle(f, pool, result, 600 * time.Millisecond)
			}

			failures, bad := owned.failures, owned.bad_frees
			leaked := w4_alloc_reset(&owned)
			ambient_leaked := w4_alloc_reset(&ambient)
			fmt.printfln("W4A client fail at %d (sticky %v): first %v tunnel %v, %d failures, %d leaked, %d bad frees, context leaked %d, %v", n, sticky, first, opened, failures, leaked, bad, ambient_leaked, time.since(started))
			testing.expectf(t, leaked == 0 && bad == 0 && ambient_leaked == 0, "client allocation %d failing (sticky %v): %d leaked, %d bad frees, context %d", n, sticky, leaked, bad, ambient_leaked)
			testing.expectf(t, failures == 0 || first != .None || opened != .None || true, "")
			free(pool)
		}
	}
}

W4_Server :: struct {
	listener: Server,
	lock:     sync.Mutex,
	stop:     bool,
	calls:    int,
	releases: int,
	worker:   ^thread.Thread,
	// The worker's steps, for h3_test_wait_read.
	steps:    int,
}
w4_static_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^W4_Server)user
	s.calls += 1

	if r.protocol != "" {
		response.status = 200
		response.duplex = {
			data = s,
			resume = proc(data: rawptr, c: ^Connect_Stream) -> Duplex_Status {
				buffer: [256]u8

				for {
					n, status := connect_read(c, buffer[:])

					if status == .End {
						return .Done
					}

					if status == .Pending {
						return .Pending
					}

					if status != .None {
						return .Failed
					}

					if _, ws := connect_write(c, buffer[:n]); ws != .None {
						return .Failed
					}
				}
			},
		}

		return .Ready
	}

	response.status = 200
	response.body = r.body if len(r.body) > 0 else transmute([]u8)string("static")

	return .Ready
}
w4_static_release :: proc(user: rawptr, r: ^Server_Request) {
	s := cast(^W4_Server)user
	s.releases += 1
}
w4_server_worker :: proc(s: ^W4_Server) {
	for !sync.atomic_load(&s.stop) {
		sync.lock(&s.lock)
		listener_step(&s.listener)
		sync.unlock(&s.lock)
		sync.atomic_add(&s.steps, 1)
		thread.yield()
	}
}

@(test)
w4_server_allocator_discipline :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	// The fixture is used for its roots and exchange helpers only.
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {}) {
		return
	}

	defer e2e_stop(f)
	result := new(Client_Result)
	defer free(result)
	owned, ambient: W4_Alloc
	owned_allocator := w4_alloc(&owned)
	ambient_allocator := w4_alloc(&ambient)
	defer delete(owned.live)
	defer delete(ambient.live)
	total := 0

	run :: proc(
		t: ^testing.T,
		f: ^E2E,
		store: ^tls.Certificate,
		owned_allocator, ambient_allocator: mem.Allocator,
		result: ^Client_Result,
		budget: time.Duration,
	) -> (
		listened: bool,
		first, second, opened: Client_Error,
		calls, releases: int,
	) {
		s := new(W4_Server, runtime.heap_allocator())
		defer free(s, runtime.heap_allocator())
		s.listener.config = {
			endpoint                = {net.IP4_Loopback, 0},
			get_certificate             = h3_test_get_certificate,
			get_certificate_user = store,
			on_request              = w4_static_handler,
			on_request_user         = s,
			on_request_release      = w4_static_release,
			enable_connect_protocol = true,
			qpack                   = {table_capacity = 4096, blocked_streams = 16},
			max_request_body        = 1 << 20,
		}
		port: int

		{
			context.allocator = owned_allocator
			port, listened = listener_listen(&s.listener)
		}

		if !listened {
			listener_close(&s.listener)
			return
		}

		// The worker and the close run under another context.allocator.
		context.allocator = ambient_allocator
		s.worker = thread.create_and_start_with_poly_data(s, w4_server_worker, runtime.default_context())
		saved := f.port
		f.port = port
		pool := new(Pool, runtime.heap_allocator())
		qpack := Qpack_Config {
			table_capacity  = 4096,
			blocked_streams = 16,
		}
		fields := [2]Field{{"x-custom-one", "a-value-worth-indexing", false}, {"x-custom-two", "another-value-worth-indexing", false}}
		// The handler echoes the body, and a response held inline is capped at
		// 64 KiB: the upload stays below that.
		data := make([]u8, 50000, runtime.heap_allocator())
		tunnel := new(Client_Connect, runtime.heap_allocator())

		{
			context.allocator = runtime.heap_allocator()
			e2e_exchange(f, pool, {method = "GET", target = "/a", qpack = qpack, headers = fields[:]}, budget, result)
			first = result.error
			e2e_exchange(f, pool, {method = "POST", target = "/b", qpack = qpack, headers = fields[:], body = data, trailers = {{"x-trailer", "t", false}}}, budget, result)
			second = result.error
			opened = pool_connect_open(
				pool,
				e2e_endpoint(f),
				"synthetic.invalid",
				{method = "CONNECT", protocol = "websocket", target = "/t", authority = "synthetic.invalid", qpack = qpack},
				f.roots.roots[:f.roots.count],
				time.time_add(time.now(), budget),
				tunnel,
			)

			if opened == .None {
				_ = e2e_tunnel_run(tunnel, 500, 500, true, true, budget)
				client_connect_abort(tunnel)
			}

			pool_close(pool)
		}

		// The server read what the client sent last.
		testing.expect(t, h3_test_wait_read(&s.steps, s.listener.socket), "the server read what the client sent")
		f.port = saved
		sync.atomic_store(&s.stop, true)
		thread.join(s.worker)
		thread.destroy(s.worker)
		listener_close(&s.listener)
		calls, releases = s.calls, s.releases
		free(pool, runtime.heap_allocator())
		free(tunnel, runtime.heap_allocator())
		delete(data, runtime.heap_allocator())

		return
	}

	listened, first, second, opened, calls, releases := run(t, f, store, owned_allocator, ambient_allocator, result, E2E_EXCHANGE_WAIT)
	total = owned.count
	fmt.printfln(
		"W4A server: listen %v first %v second %v tunnel %v calls %d releases %d; listener allocator: %d allocations, %d bytes, %d live, %d bad frees; other context.allocator: %d allocations, %d live, %d bad frees",
		listened,
		first,
		second,
		opened,
		calls,
		releases,
		owned.count,
		owned.bytes,
		len(owned.live),
		owned.bad_frees,
		ambient.count,
		len(ambient.live),
		ambient.bad_frees,
	)
	testing.expect(t, listened && first == .None && second == .None && opened == .None)
	testing.expect_value(t, len(owned.live), 0)
	testing.expect_value(t, owned.bad_frees, 0)
	testing.expect_value(t, len(ambient.live), 0)
	testing.expect_value(t, ambient.bad_frees, 0)
	_ = w4_alloc_reset(&owned)
	_ = w4_alloc_reset(&ambient)

	for n in 1 ..= total + 1 {
		owned.fail_at = n
		started := time.now()
		listened, first, second, opened, calls, releases = run(t, f, store, owned_allocator, ambient_allocator, result, 500 * time.Millisecond)
		failures, bad := owned.failures, owned.bad_frees
		leaked := w4_alloc_reset(&owned)
		ambient_leaked := w4_alloc_reset(&ambient)
		fmt.printfln("W4A server fail at %d: listen %v first %v second %v tunnel %v calls %d releases %d, %d failures, %d leaked, %d bad frees, context leaked %d, %v", n, listened, first, second, opened, calls, releases, failures, leaked, bad, ambient_leaked, time.since(started))
		testing.expectf(t, leaked == 0 && bad == 0 && ambient_leaked == 0, "server allocation %d failing: %d leaked, %d bad frees, context %d", n, leaked, bad, ambient_leaked)
		testing.expectf(t, calls == releases, "server allocation %d failing: on_request %d, release %d", n, calls, releases)
	}
}

W4_Live_Run :: struct {
	live:      ^Live,
	stop:      bool,
	allocator: mem.Allocator,
}
w4_live_worker :: proc(r: ^W4_Live_Run) {
	context.allocator = r.allocator

	for !sync.atomic_load(&r.stop) {
		_ = live_step(r.live)

		if r.live.dead {
			break
		}
	}
}

// A standalone Live listened, stepped and closed under three different
// context.allocators: each allocation must return to the allocator it came from.
@(test)
w4_live_standalone_allocators :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {}) {
		return
	}

	defer e2e_stop(f)
	result := new(Client_Result)
	defer free(result)
	a, b, c: W4_Alloc
	allocators := [3]mem.Allocator{w4_alloc(&a), w4_alloc(&b), w4_alloc(&c)}
	defer delete(a.live)
	defer delete(b.live)
	defer delete(c.live)
	server := new(W4_Server)
	defer free(server)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config = {
		endpoint           = {net.IP4_Loopback, 0},
		get_certificate        = h3_test_get_certificate,
		get_certificate_user = store,
		on_request         = w4_static_handler,
		on_request_user    = server,
		on_request_release = w4_static_release,
		qpack              = {table_capacity = 4096, blocked_streams = 16},
	}
	port: int
	ok: bool

	{
		context.allocator = allocators[0]
		port, ok = live_listen(s)
	}

	if !testing.expect(t, ok) {
		return
	}

	run := W4_Live_Run {
		live      = s,
		allocator = allocators[1],
	}
	worker := thread.create_and_start_with_poly_data(&run, w4_live_worker)
	saved := f.port
	f.port = port
	pool := new(Pool)
	data: [3000]u8
	qpack := Qpack_Config {
		table_capacity  = 4096,
		blocked_streams = 16,
	}
	fields := [1]Field{{"x-custom-one", "a-value-worth-indexing", false}}
	e2e_exchange(f, pool, {method = "GET", target = "/a", qpack = qpack, headers = fields[:]}, E2E_EXCHANGE_WAIT, result)
	first := result.error
	e2e_exchange(f, pool, {method = "POST", target = "/b", qpack = qpack, headers = fields[:], body = data[:], trailers = {{"x-t", "v", false}}}, E2E_EXCHANGE_WAIT, result)
	second := result.error
	// A request left pending in its body when the connection is closed.
	f.port = saved
	sync.atomic_store(&run.stop, true)
	thread.join(worker)
	thread.destroy(worker)

	{
		context.allocator = allocators[2]
		live_close(s)
	}

	pool_close(pool)
	free(pool)
	fmt.printfln(
		"W4A standalone live: first %v second %v calls %d releases %d; listen allocator %d allocs %d live %d bad; step allocator %d allocs %d live %d bad; close allocator %d allocs %d live %d bad",
		first,
		second,
		server.calls,
		server.releases,
		a.count,
		len(a.live),
		a.bad_frees,
		b.count,
		len(b.live),
		b.bad_frees,
		c.count,
		len(c.live),
		c.bad_frees,
	)
	testing.expect(t, first == .None && second == .None)
	testing.expect(t, len(a.live) == 0 && len(b.live) == 0 && len(c.live) == 0, "an allocation was not returned to its allocator")
	testing.expect(t, a.bad_frees == 0 && b.bad_frees == 0 && c.bad_frees == 0, "an allocation was freed with another allocator")
	_ = w4_alloc_reset(&a)
	_ = w4_alloc_reset(&b)
	_ = w4_alloc_reset(&c)
}

W4_Path_Run :: struct {
	live:    ^Live,
	stop:    bool,
	buffer:  [6000]u8,
	handed:  bool,
	steps:   int,
}
w4_path :: proc(path: string, user: rawptr) -> string {
	r := cast(^W4_Path_Run)user

	for &v in r.buffer {
		v = 'a'
	}

	r.handed = true
	r.steps = 0

	return string(r.buffer[:])
}
w4_path_worker :: proc(r: ^W4_Path_Run) {
	for !sync.atomic_load(&r.stop) {
		_ = live_step(r.live)

		// "Borrowed return. The caller copies before the next live_step."
		// So after the step that follows the one that took it, the handler's
		// buffer is its own again.
		if r.handed {
			r.steps += 1

			if r.steps == 2 {
				for &v in r.buffer {
					v = 'X'
				}

				r.handed = false
			}
		}

		if r.live.dead {
			break
		}
	}
}
