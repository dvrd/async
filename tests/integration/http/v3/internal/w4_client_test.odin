package http3

import "shared:async/tls"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"

W4_Counts :: struct {
	cancels, reads, sinks, sink_bytes, finals: int,
	sent, total:                               int,
	pause:                                     time.Duration,
	sink_fail_at:                              int,
	after_fail:                                int,
	failed:                                    bool,
}
w4_cancel :: proc(data: rawptr) -> bool {
	p := cast(^W4_Counts)data
	p.cancels += 1
	return false
}
w4_read :: proc(data: rawptr, dst: []u8) -> (int, bool) {
	p := cast(^W4_Counts)data
	p.reads += 1

	if p.pause > 0 {
		time.sleep(p.pause)
	}

	count := min(len(dst), p.total - p.sent)
	e2e_fill(dst[:count], p.sent)
	p.sent += count

	return count, true
}
w4_sink :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, Body_Status) {
	p := cast(^W4_Counts)data
	p.sinks += 1

	if p.failed {
		p.after_fail += 1
	}

	if final {
		p.finals += 1
		return 0, .Ready
	}

	if p.sink_fail_at > 0 && p.sink_bytes + len(chunk) >= p.sink_fail_at {
		p.failed = true
		return 0, .Failed
	}

	p.sink_bytes += len(chunk)

	return len(chunk), .Ready
}
w4_at :: proc(f: ^E2E, pool: ^Pool, request: Client_Request, deadline: time.Time, result: ^Client_Result) {
	r := request

	if r.authority == "" {
		r.authority = "synthetic.invalid"
	}

	pool_exchange_request(result, pool, e2e_endpoint(f), "synthetic.invalid", r, f.roots.roots[:f.roots.count], deadline)
}

@(test)
w4_client_pool_lifecycle_misuse :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {enable_connect_protocol = true, max_request_body = 1 << 20}) {
		return
	}

	defer e2e_stop(f)
	result := new(Client_Result)
	defer free(result)
	get := Client_Request {
		method = "GET",
		target = "/fix/300",
	}

	// pool_init.
	{
		p := new(Pool)
		defer free(p)
		testing.expect_value(t, pool_init(nil), Client_Error.Invalid_Request)
		testing.expect_value(t, pool_init(p, {max_lanes = -1}), Client_Error.Invalid_Request)
		testing.expect_value(t, pool_init(p, {max_lanes = POOL_CAP + 1}), Client_Error.Invalid_Request)
		testing.expect_value(t, pool_init(p, {idle = {timeout = -1}}), Client_Error.Invalid_Request)
		testing.expect_value(t, pool_init(p, {idle = {timeout = time.Second, disable = true}}), Client_Error.Invalid_Request)
		testing.expect_value(t, pool_init(p, {}, mem.Allocator{}), Client_Error.Invalid_Request)
		testing.expect_value(t, pool_init(p), Client_Error.None)
		testing.expect_value(t, pool_init(p), Client_Error.Invalid_Request)
		pool_close(p)
		pool_close(p)
		fmt.printfln("W4C pool_init after pool_close -> %v", pool_init(p))
	}

	// Zero value pool calls.
	{
		p := new(Pool)
		defer free(p)
		pool_close(p)
		testing.expect(t, !pool_pending(p))
		testing.expect_value(t, pool_maintain(p, time.time_add(time.now(), time.Second)), Client_Error.None)
		testing.expect_value(t, pool_maintain(nil, time.time_add(time.now(), time.Second)), Client_Error.Invalid_Request)
		pool_close(nil)
		pool_drain(nil)
		testing.expect(t, !pool_pending(nil))
		p.config.max_lanes = 40
		e2e_exchange(f, p, get, E2E_EXCHANGE_WAIT, result)
		testing.expect_value(t, result.error, Client_Error.Invalid_Request)
		p.config.max_lanes = 0
		p.config.idle.timeout = -5
		e2e_exchange(f, p, get, E2E_EXCHANGE_WAIT, result)
		testing.expect_value(t, result.error, Client_Error.Invalid_Request)
		used, _ := e2e_lanes(p)
		testing.expect_value(t, used, 0)
		pool_exchange_request(result, nil, e2e_endpoint(f), "synthetic.invalid", {method = "GET", target = "/", authority = "a"}, nil, time.time_add(time.now(), time.Second))
		fmt.printfln("W4C nil pool -> %v %q", result.error, e2e_reason(result))
	}

	// Close, then use again; drain, then use again.
	{
		p := new(Pool)
		defer free(p)
		e2e_exchange(f, p, get, E2E_EXCHANGE_WAIT, result)
		testing.expect_value(t, result.error, Client_Error.None)
		pool_close(p)
		e2e_exchange(f, p, get, E2E_EXCHANGE_WAIT, result)
		fmt.printfln("W4C exchange after pool_close -> %v %q handshakes %d", result.error, e2e_reason(result), result.handshakes)
		pool_drain(p)
		started := time.now()
		e2e_exchange(f, p, get, E2E_EXCHANGE_WAIT, result)
		fmt.printfln("W4C exchange after pool_drain -> %v %q after %v", result.error, e2e_reason(result), time.since(started))
		testing.expect_value(t, result.error, Client_Error.Capacity)
		until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

		for pool_pending(p) && time.diff(time.now(), until) > 0 {
			_ = pool_maintain(p, until)
		}

		testing.expect(t, !pool_pending(p), "drain did not finish")
		pool_close(p)
		e2e_exchange(f, p, get, E2E_EXCHANGE_WAIT, result)
		fmt.printfln("W4C exchange after pool_drain + pool_close -> %v %q", result.error, e2e_reason(result))
		pool_close(p)
	}

	// Deadlines.
	{
		p := new(Pool)
		defer free(p)
		started := time.now()
		w4_at(f, p, get, {}, result)
		fmt.printfln("W4C zero deadline, new lane -> %v %q after %v", result.error, e2e_reason(result), time.since(started))
		testing.expect_value(t, result.error, Client_Error.Deadline)
		w4_at(f, p, get, time.time_add(time.now(), -time.Hour), result)
		testing.expect_value(t, result.error, Client_Error.Deadline)
		started = time.now()
		w4_at(f, p, get, time.Time{_nsec = max(i64)}, result)
		fmt.printfln("W4C far deadline, new lane -> %v %q after %v", result.error, e2e_reason(result), time.since(started))
		testing.expect_value(t, result.error, Client_Error.None)
		w4_at(f, p, get, {}, result)
		_, alive := e2e_lanes(p)
		fmt.printfln("W4C zero deadline, reused lane -> %v %q, lanes alive %d", result.error, e2e_reason(result), alive)
		testing.expect_value(t, result.error, Client_Error.Deadline)
		testing.expect_value(t, alive, 1)
		w4_at(f, p, get, time.Time{_nsec = max(i64)}, result)
		testing.expect_value(t, result.error, Client_Error.None)
		testing.expect_value(t, result.handshakes, 1)
		started = time.now()
		w4_at(f, p, {method = "GET", target = "/wait/300"}, time.Time{_nsec = min(i64)}, result)
		fmt.printfln("W4C min(i64) deadline -> %v %q after %v", result.error, e2e_reason(result), time.since(started))
		pool_close(p)
	}

	// Callbacks after the exchange returned.
	{
		p := new(Pool)
		defer free(p)
		counts := W4_Counts {
			total = 5000,
		}
		upload := Upload_Source {
			data           = &counts,
			read           = w4_read,
			content_length = 5000,
		}
		sink := Body_Sink {
			data  = &counts,
			write = w4_sink,
		}
		request := Client_Request {
			method      = "POST",
			target      = "/echo",
			upload      = &upload,
			body_sink   = &sink,
			cancel      = w4_cancel,
			cancel_data = &counts,
		}
		e2e_exchange(f, p, request, E2E_EXCHANGE_WAIT, result)
		testing.expect_value(t, result.error, Client_Error.None)
		testing.expect_value(t, counts.sink_bytes, 5000)
		testing.expect_value(t, counts.finals, 1)
		testing.expect_value(t, result.received_bytes, 5000)
		before := counts

		for _ in 0 ..< 10 {
			e2e_pump(p)
			_ = pool_maintain(p, time.time_add(time.now(), time.Second))
		}

		e2e_exchange(f, p, get, E2E_EXCHANGE_WAIT, result)
		testing.expect_value(t, result.error, Client_Error.None)
		testing.expectf(t, counts == before, "callbacks after a completed exchange: %v then %v", before, counts)
		// Deadline in the middle of the upload.
		slow := W4_Counts {
			total = 200000,
			pause = 20 * time.Millisecond,
		}
		upload = {
			data           = &slow,
			read           = w4_read,
			content_length = 200000,
		}
		request.cancel_data = &slow
		sink.data = &slow
		e2e_exchange(f, p, request, 300 * time.Millisecond, result)
		fmt.printfln("W4C deadline mid-upload -> %v %q sent %v status %d headers %d body %d", result.error, e2e_reason(result), result.sent, result.status, result.header_count, result.body_len)
		before = slow

		for _ in 0 ..< 10 {
			e2e_pump(p)
			_ = pool_maintain(p, time.time_add(time.now(), time.Second))
		}

		e2e_exchange(f, p, get, E2E_EXCHANGE_WAIT, result)
		fmt.printfln("W4C after deadline mid-upload -> %v %q handshakes %d", result.error, e2e_reason(result), result.handshakes)
		pool_drain(p)

		for _ in 0 ..< 50 {
			_ = pool_maintain(p, time.time_add(time.now(), time.Second))
		}

		testing.expectf(t, slow == before, "callbacks after a failed exchange: %v then %v", before, slow)
		pool_close(p)
		// A sink that fails is not called again.
		p2 := new(Pool)
		defer free(p2)
		failing := W4_Counts {
			sink_fail_at = 3000,
		}
		sink.data = &failing
		e2e_exchange(f, p2, {method = "GET", target = "/str/50000", body_sink = &sink}, E2E_EXCHANGE_WAIT, result)
		fmt.printfln("W4C failing sink -> %v %q received %d status %d; sink calls after its failure %d", result.error, e2e_reason(result), result.received_bytes, result.status, failing.after_fail)
		testing.expect_value(t, failing.after_fail, 0)
		e2e_exchange(f, p2, get, E2E_EXCHANGE_WAIT, result)
		testing.expect_value(t, failing.after_fail, 0)
		// What a result holds after an error must not be the previous exchange's.
		e2e_exchange(f, p2, {method = "GET", target = "/fix/2000/200/ta"}, E2E_EXCHANGE_WAIT, result)
		testing.expect(t, result.error == .None && result.trailer_count == 2 && result.altsvc_len > 0)
		e2e_exchange(f, p2, {method = "GET", target = "/fail"}, E2E_EXCHANGE_WAIT, result)
		fmt.printfln("W4C after /fail -> %v status %d headers %d trailers %d body %d altsvc %d received %d", result.error, result.status, result.header_count, result.trailer_count, result.body_len, result.altsvc_len, result.received_bytes)
		testing.expect(t, result.status == 0 && result.header_count == 0 && result.trailer_count == 0 && result.body_len == 0 && result.altsvc_len == 0)
		e2e_exchange(f, p2, {method = "GET", target = "/fix/2000/200/ta"}, E2E_EXCHANGE_WAIT, result)
		w4_at(f, p2, get, {}, result)
		testing.expect(t, result.status == 0 && result.header_count == 0 && result.trailer_count == 0 && result.body_len == 0 && result.altsvc_len == 0)
		pool_close(p2)
	}

	// Requests refused before a connection is involved.
	{
		p := new(Pool)
		defer free(p)
		many: [61]Field

		for &field in many {
			field = {"x-a", "b", false}
		}

		upload := Upload_Source {
			content_length = 4,
		}
		bad_sink: Body_Sink
		negative := Upload_Source {
			read           = w4_read,
			content_length = -1,
		}
		cases := []Client_Request {
			{target = "/"},
			{method = "GET"},
			{method = "GET", target = "x"},
			{method = "AAAAAAAAAAAAAAAAA", target = "/"},
			{method = "GET", target = "/", headers = many[:]},
			{method = "GET", target = "/", upload = &upload},
			{method = "GET", target = "/", upload = &negative},
			{method = "GET", target = "/", body_sink = &bad_sink},
			{method = "GET", target = "/", max_response_bytes = -1},
			{method = "GET", target = "/", qpack = {table_capacity = MAX_TABLE_CAPACITY + 1}},
			{method = "GET", target = "/", qpack = {blocked_streams = -1}},
			{method = "GET", target = "/", qpack = {blocked_streams = MAX_BLOCKED_STREAMS + 1}},
			{method = "GET", target = "/", headers = {{"Upper", "x", false}}},
			{method = "GET", target = "/", headers = {{"content-length", "5", false}}},
			{method = "GET", target = "/", headers = {{":path", "/x", false}}},
			{method = "GET", target = "/", trailers = {{"content-length", "5", false}}},
		}

		for request, index in cases {
			e2e_exchange(f, p, request, E2E_EXCHANGE_WAIT, result)
			testing.expectf(t, result.error == .Invalid_Request, "case %d: %v %q", index, result.error, e2e_reason(result))
		}

		used, _ := e2e_lanes(p)
		testing.expect_value(t, used, 0)
		pool_exchange_request(result, p, {net.IP4_Loopback, 0}, "synthetic.invalid", {method = "GET", target = "/", authority = "a"}, nil, time.time_add(time.now(), time.Second))
		fmt.printfln("W4C port 0 -> %v %q", result.error, e2e_reason(result))
		pool_exchange_request(result, p, e2e_endpoint(f), "", {method = "GET", target = "/", authority = "a"}, nil, time.time_add(time.now(), time.Second))
		fmt.printfln("W4C empty name -> %v %q", result.error, e2e_reason(result))
		// Qpack at its ceilings.
		e2e_exchange(f, p, {method = "GET", target = "/fix/300", qpack = {table_capacity = MAX_TABLE_CAPACITY, blocked_streams = MAX_BLOCKED_STREAMS}}, E2E_EXCHANGE_WAIT, result)
		fmt.printfln("W4C qpack ceilings -> %v %q", result.error, e2e_reason(result))
		e2e_exchange(f, p, {method = "GET", target = "/fix/300", qpack = {table_capacity = 1, blocked_streams = 3}}, E2E_EXCHANGE_WAIT, result)
		fmt.printfln("W4C qpack capacity 1 -> %v %q", result.error, e2e_reason(result))
		e2e_exchange(f, p, {method = "GET", target = "/fix/300", qpack = {table_capacity = 0, blocked_streams = 16}}, E2E_EXCHANGE_WAIT, result)
		fmt.printfln("W4C qpack blocked without capacity -> %v %q", result.error, e2e_reason(result))
		pool_close(p)
	}
}

@(test)
w4_client_tunnel_misuse :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {enable_connect_protocol = true}) {
		return
	}

	stopped := false
	defer if !stopped {
		e2e_stop(f)
	}
	result := new(Client_Result)
	defer free(result)
	p := new(Pool)
	defer free(p)
	testing.expect_value(t, pool_init(p, {max_lanes = 1, idle = {timeout = 700 * time.Millisecond}}), Client_Error.None)
	roots := f.roots.roots[:f.roots.count]
	connect := Client_Request {
		method    = "CONNECT",
		protocol  = "websocket",
		target    = "/tunnel/echo",
		authority = "synthetic.invalid",
	}
	soon := proc() -> time.Time {return time.time_add(time.now(), E2E_EXCHANGE_WAIT)}
	a := new(Client_Connect)
	defer free(a)
	testing.expect_value(t, pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", connect, roots, soon(), nil), Client_Error.Invalid_Request)
	bad := connect
	bad.method = "GET"
	testing.expect_value(t, pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", bad, roots, soon(), a), Client_Error.Invalid_Request)
	bad = connect
	bad.authority = ""
	fmt.printfln("W4T empty authority -> %v", pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", bad, roots, soon(), a))
	client_connect_abort(a)
	bad = connect
	bad.target = ""
	fmt.printfln("W4T empty target -> %v", pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", bad, roots, soon(), a))
	bad = connect
	bad.qpack = {
		table_capacity = MAX_TABLE_CAPACITY + 1,
	}
	started := time.now()
	fmt.printfln("W4T invalid qpack -> %v after %v", pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", bad, roots, soon(), a), time.since(started))
	used, alive := e2e_lanes(p)
	fmt.printfln("W4T lanes after refused opens: used %d alive %d owner %v", used, alive, a.owner != nil)
	client_connect_abort(a)
	bad = connect
	bad.body = transmute([]u8)string("ignored?")
	bad.trailers = {{"x-t", "v", false}}
	e := pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", bad, roots, soon(), a)
	fmt.printfln("W4T body and trailers on CONNECT -> %v", e)

	if e == .None {
		client_connect_abort(a)
	}

	// Deadline already past.
	started = time.now()
	e = pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", connect, roots, {}, a)
	fmt.printfln("W4T zero deadline -> %v after %v owner %v", e, time.since(started), a.owner != nil)
	testing.expect(t, a.owner == nil)
	testing.expect_value(t, pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", connect, roots, soon(), a), Client_Error.None)
	// The handle is in use.
	testing.expect_value(t, pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", connect, roots, soon(), a), Client_Error.Invalid_Request)
	r := e2e_tunnel_run(a, 200, 200, false, false, E2E_EXCHANGE_WAIT)
	testing.expect(t, r.received == 200 && r.bad_at < 0)
	// The lane's tunnel table fills; the pool has one lane.
	more: [CLIENT_TUNNELS]^Client_Connect

	for &m, index in more {
		m = new(Client_Connect)
		e = pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", connect, roots, time.time_add(time.now(), time.Second), m)
		fmt.printfln("W4T tunnel %d on one lane -> %v", index + 2, e)
	}

	e2e_exchange(f, p, {method = "GET", target = "/fix/300"}, E2E_EXCHANGE_WAIT, result)
	fmt.printfln("W4T request beside %d tunnels -> %v %q", CLIENT_TUNNELS, result.error, e2e_reason(result))
	r = e2e_tunnel_run(a, 200, 200, false, false, E2E_EXCHANGE_WAIT, 200, 200)
	testing.expect(t, r.received == 200 && r.bad_at < 0, "first tunnel broken by the refused ones")

	for m in more {
		client_connect_abort(m)
		client_connect_abort(m)
	}

	// Finish twice.
	testing.expect_value(t, client_connect_finish(a, soon()), Client_Error.None)
	fmt.printfln("W4T second finish -> %v", client_connect_finish(a, soon()))
	client_connect_detach(a)
	client_connect_detach(a)
	fmt.printfln("W4T finish after detach -> %v", client_connect_finish(a, soon()))
	// The lane dies under an open tunnel: the server goes away, the lane's
	// idle timeout ends it.
	a^ = {}
	testing.expect_value(t, pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", connect, roots, soon(), a), Client_Error.None)
	e2e_stop(f)
	stopped = true
	started = time.now()
	step := Client_Error.None

	for step == .None && time.since(started) < 5 * time.Second {
		step = client_connect_step(a, time.time_add(time.now(), 5 * time.Second))
	}

	fmt.printfln("W4T lane death -> step %v after %v, owner %v transport %v", step, time.since(started), a.owner != nil, a.stream.transport != nil)
	buffer: [8]u8
	_, read_status := connect_read(&a.stream, buffer[:])
	_, write_status := connect_write(&a.stream, buffer[:])
	fmt.printfln("W4T on the dead lane: read %v write %v finish %v step %v", read_status, write_status, connect_finish(&a.stream), client_connect_step(a, soon()))
	connect_reset(&a.stream)
	client_connect_abort(a)
	client_connect_abort(a)
	pool_close(p)
	_, read_status = connect_read(&a.stream, buffer[:])
	testing.expect_value(t, read_status, Connect_IO_Status.Cancelled)

	for m in more {
		free(m)
	}
}

// The early flags of a result describe its own exchange.
@(test)
w4_client_early_flags_per_exchange :: proc(t: ^testing.T) {
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	replay: tls.Anti_Replay
	assert(tls.anti_replay_init(&replay) == nil)
	defer tls.anti_replay_close(&replay)
	early := tls.Server_Early_Data_Config {
		replay  = &replay,
		max_age = 10 * time.Second,
	}
	tickets := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &early,
	}
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {tickets = &tickets, early_request_policy = e2e_early_policy, max_request_body = 1 << 20}) {
		return
	}

	defer e2e_stop(f)
	cache: tls.Session_Cache
	defer tls.session_cache_clear(&cache)
	result := new(Client_Result)
	defer free(result)
	first := new(Pool)
	defer free(first)
	e2e_exchange(f, first, {method = "GET", target = "/fix/300", session_cache = &cache, early_data = true}, E2E_EXCHANGE_WAIT, result)
	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for tls.session_cache_lookup(&cache, "synthetic.invalid", time.now()) == nil && time.diff(time.now(), until) > 0 {
		e2e_pump(first)
		time.sleep(2 * time.Millisecond)
	}

	pool_close(first)
	pool := new(Pool)
	defer free(pool)
	e2e_exchange(f, pool, {method = "GET", target = "/fix/300", session_cache = &cache, early_data = true}, E2E_EXCHANGE_WAIT, result)
	testing.expect(t, result.error == .None && result.early_sent && result.early_accepted)
	sync.lock(&f.lock)
	early_calls := f.early_calls
	sync.unlock(&f.lock)
	data: [2000]u8
	e2e_exchange(f, pool, {method = "POST", target = "/echo", body = data[:], session_cache = &cache}, E2E_EXCHANGE_WAIT, result)
	sync.lock(&f.lock)
	later := f.early_calls - early_calls
	sync.unlock(&f.lock)
	testing.expectf(t, !result.early_sent, "request 2 of the connection, sent after the handshake (server saw %d early): early_sent %v early_accepted %v", later, result.early_sent, result.early_accepted)
	// The connection that took 0-RTT confirmed it (live_early_confirm) and
	// let its handshake state go, the transport's reassemblies first.
	confirmed := 0
	sync.lock(&f.lock)

	for c in f.listener.peers {
		if peer := live_of(c); peer != nil && peer.early_confirmed {
			confirmed += 1
			testing.expect(t, peer.handshake == nil, "an early-confirmed connection freed its handshake state")

			for &r in peer.transport.hs.crypto {
				testing.expect(t, r.released && r.buf == nil, "a reassembly still points into the handshake state")
			}
		}
	}

	sync.unlock(&f.lock)
	testing.expect_value(t, confirmed, 1)
	pool_close(pool)
}

// An unsafe method waits for the handshake even when early data is asked for
// and the session allows it; a safe one goes out in 0-RTT.
@(test)
w4_client_early_data_carries_safe_methods_only :: proc(t: ^testing.T) {
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	replay: tls.Anti_Replay
	assert(tls.anti_replay_init(&replay) == nil)
	defer tls.anti_replay_close(&replay)
	early := tls.Server_Early_Data_Config {
		replay  = &replay,
		max_age = 10 * time.Second,
	}
	tickets := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &early,
	}
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {tickets = &tickets, early_request_policy = e2e_early_policy, max_request_body = 1 << 20}) {
		return
	}

	defer e2e_stop(f)
	cache: tls.Session_Cache
	defer tls.session_cache_clear(&cache)
	result := new(Client_Result)
	defer free(result)
	data: [2000]u8
	requests := [?]Client_Request {
		{method = "GET", target = "/fix/300", session_cache = &cache},
		{method = "POST", target = "/echo", body = data[:], session_cache = &cache, early_data = true},
		{method = "GET", target = "/fix/300", session_cache = &cache, early_data = true},
	}

	for request, index in requests {
		pool := new(Pool)
		e2e_exchange(f, pool, request, E2E_EXCHANGE_WAIT, result)
		testing.expectf(t, result.error == .None && result.status == 200, "request %d (%s): %v %q", index, request.method, result.error, e2e_reason(result))

		switch index {
		case 1:
			testing.expect(t, result.resumed, "the POST resumed")
			testing.expectf(t, !result.early_sent && !result.early_accepted, "the POST waited for the handshake: early_sent %v early_accepted %v", result.early_sent, result.early_accepted)
		case 2:
			testing.expectf(t, result.early_sent && result.early_accepted, "the GET went in 0-RTT: early_sent %v early_accepted %v", result.early_sent, result.early_accepted)
		}

		// The next connection resumes with a ticket this one received.
		until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

		for tls.session_cache_lookup(&cache, "synthetic.invalid", time.now()) == nil && time.diff(time.now(), until) > 0 {
			e2e_pump(pool)
			time.sleep(2 * time.Millisecond)
		}

		for _ in 0 ..< 20 {
			e2e_pump(pool)
			time.sleep(2 * time.Millisecond)
		}

		pool_close(pool)
		free(pool)
	}
}

// An exchange sent in 0-RTT and ended before the handshake completed closes
// its lane and tells the server, which drops the request: the handshake
// borrowed the exchange's roots and session cache, which its owner may free
// once it ended. The next exchange opens a lane of its own and gets its own
// response.
@(test)
w4_client_early_exchange_ended_before_the_handshake_closes_its_lane :: proc(t: ^testing.T) {
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	replay: tls.Anti_Replay
	assert(tls.anti_replay_init(&replay) == nil)
	defer tls.anti_replay_close(&replay)
	early := tls.Server_Early_Data_Config {
		replay  = &replay,
		max_age = 10 * time.Second,
	}
	tickets := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &early,
	}
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {tickets = &tickets, early_request_policy = e2e_early_policy, max_request_body = 1 << 20}) {
		return
	}

	defer e2e_stop(f)
	cache: tls.Session_Cache
	defer tls.session_cache_clear(&cache)
	result := new(Client_Result)
	defer free(result)
	first := new(Pool)
	defer free(first)
	e2e_exchange(f, first, {method = "GET", target = "/fix/300", session_cache = &cache}, E2E_EXCHANGE_WAIT, result)
	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for tls.session_cache_lookup(&cache, "synthetic.invalid", time.now()) == nil && time.diff(time.now(), until) > 0 {
		e2e_pump(first)
		time.sleep(2 * time.Millisecond)
	}

	pool_close(first)
	if !testing.expect(t, tls.session_cache_lookup(&cache, "synthetic.invalid", time.now()) != nil, "a ticket reached the cache") {
		return
	}

	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {nonblocking = true}, context.allocator) == .None)
	defer pool_close(pool)
	roots := f.roots.roots[:f.roots.count]
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	a: Pool_Exchange
	request := Client_Request {
		method        = "GET",
		target        = "/fix/300",
		authority     = "synthetic.invalid",
		session_cache = &cache,
		early_data    = true,
	}
	begun := pool_exchange_begin(pool, &a, e2e_endpoint(f), "synthetic.invalid", request, roots, deadline, false, nil)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	lane := a.client
	if !testing.expectf(t, lane.early_started && !lane.adopted, "the request went in 0-RTT before the handshake: early_started %v adopted %v", lane.early_started, lane.adopted) {
		pool_exchange_end(&a)
		return
	}
	pool_exchange_end(&a)
	testing.expectf(t, lane.dead && lane.err == .Cancelled, "the abandoned lane closed: %v %q", lane.err, string(lane.reason_buf[:lane.reason_len]))
	// The server is told (CONNECTION_CLOSE, APPLICATION_ERROR), so it drops
	// the 0-RTT request instead of answering it.
	// Well under the server's 30 s handshake deadline, which would let the
	// connection go without the close.
	told := false
	until = time.time_add(time.now(), 10 * time.Second)
	for !told && time.diff(time.now(), until) > 0 {
		sync.lock(&f.lock)
		told = true
		for c in f.listener.peers {
			if peer := live_of(c); peer != nil && !peer.dead && !peer.complete {
				told = false
			}
		}
		sync.unlock(&f.lock)
		time.sleep(2 * time.Millisecond)
	}
	testing.expect(t, told, "the server let the abandoned lane's connection go")

	b: Pool_Exchange
	request.target = "/fix/7"
	request.early_data = false
	begun = pool_exchange_begin(pool, &b, e2e_endpoint(f), "synthetic.invalid", request, roots, deadline, false, nil)
	if !testing.expectf(t, begun == .None, "second begin: %v", begun) {
		return
	}
	defer pool_exchange_end(&b)
	// The first lane is dead, so the second exchange runs on a lane of its
	// own (its memory may be the first's, freed and taken again).
	finished, error := nb_run(&b)
	testing.expectf(t, finished && error == .None, "second exchange: %v %v %q", finished, error, string(b.client.reason_buf[:b.client.reason_len]))
	testing.expect_value(t, b.client.body_len, 7)
}

// The blocking pool_connect_open stores and resumes sessions through the
// request's session_cache, as the other entry points do.
@(test)
w4_client_blocking_tunnel_resumes_with_the_session_cache :: proc(t: ^testing.T) {
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	tickets := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
	}
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {tickets = &tickets, enable_connect_protocol = true}) {
		return
	}

	defer e2e_stop(f)
	cache: tls.Session_Cache
	defer tls.session_cache_clear(&cache)
	roots := f.roots.roots[:f.roots.count]
	connect := Client_Request {
		method        = "CONNECT",
		protocol      = "websocket",
		target        = "/tunnel/echo",
		authority     = "synthetic.invalid",
		session_cache = &cache,
	}

	for round in 0 ..< 2 {
		pool := new(Pool)
		defer free(pool)
		testing.expect_value(t, pool_init(pool, {}), Client_Error.None)
		defer pool_close(pool)
		tunnel := new(Client_Connect)
		defer free(tunnel)
		opened := pool_connect_open(pool, e2e_endpoint(f), "synthetic.invalid", connect, roots, time.time_add(time.now(), E2E_EXCHANGE_WAIT), tunnel)
		if !testing.expectf(t, opened == .None, "round %d open: %v", round, opened) {
			return
		}
		defer client_connect_abort(tunnel)

		if round == 1 {
			testing.expect(t, tunnel.owner.transport.hs.resumed, "the second lane resumed")
			return
		}

		// The ticket follows the handshake.
		until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

		for tls.session_cache_lookup(&cache, "synthetic.invalid", time.now()) == nil && time.diff(time.now(), until) > 0 {
			e2e_pump(pool)
			time.sleep(2 * time.Millisecond)
		}

		if !testing.expect(t, tls.session_cache_lookup(&cache, "synthetic.invalid", time.now()) != nil, "a ticket reached the session cache") {
			return
		}
	}
}

w4_cancel_now :: proc(data: rawptr) -> bool {
	return true
}

// An open that is given up before anything was written for it (its deadline
// has passed, or its cancel callback already says so) must cost only itself.
@(test)
w4_client_tunnel_open_given_up_at_once_keeps_the_lane :: proc(t: ^testing.T) {

	for mode in 0 ..< 5 {
		f := new(E2E)

		if !e2e_start(t, f, {enable_connect_protocol = true}) {
			free(f)
			return
		}

		p := new(Pool)
		roots := f.roots.roots[:f.roots.count]
		connect := Client_Request {
			method    = "CONNECT",
			protocol  = "websocket",
			target    = "/tunnel/echo",
			authority = "synthetic.invalid",
		}
		a := new(Client_Connect)
		b := new(Client_Connect)
		testing.expect_value(t, pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", connect, roots, time.time_add(time.now(), E2E_EXCHANGE_WAIT), a), Client_Error.None)
		r := e2e_tunnel_run(a, 200, 200, false, false, E2E_EXCHANGE_WAIT)
		testing.expect(t, r.received == 200)
		given_up := connect
		deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

		if mode == 0 {
			deadline = {}
		} else if mode == 1 {
			given_up.cancel = w4_cancel_now
		}

		e := pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", given_up, roots, deadline, b)

		switch mode {
		case 2:
			// An established tunnel: reset, then close.
			connect_reset(&b.stream)
			client_connect_abort(b)
		case 3:
			// An established tunnel whose step meets its deadline, then close.
			e = client_connect_step(b, {})
			client_connect_abort(b)
		case 4:
			connect_reset(&b.stream)
			connect_reset(&b.stream)
			_ = client_connect_step(b, time.time_add(time.now(), time.Second))
			client_connect_abort(b)
		}

		r = e2e_tunnel_run(a, 200, 200, false, false, E2E_EXCHANGE_WAIT, 200, 200)
		_, alive := e2e_lanes(p)
		if c := p.slots[0].client; c != nil {
			fmt.printfln("W4T mode %d lane: dead %v err %v reason %q phase %v", mode, c.dead, c.err, string(c.reason_buf[:c.reason_len]), c.transport.phase)
		}
		sync.lock(&f.lock)
		deaths := f.death_count
		reason := f.deaths[0] if deaths > 0 else ""
		sync.unlock(&f.lock)
		testing.expectf(
			t,
			r.received == 200 && r.error == .None && alive == 1,
			"mode %d: open -> %v; the first tunnel then: received %d error %v read %v write %v; lanes alive %d; server deaths %d %q",
			mode,
			e,
			r.received,
			r.error,
			r.read_status,
			r.write_status,
			alive,
			deaths,
			reason,
		)
		client_connect_abort(a)
		pool_close(p)
		e2e_stop(f)
		free(a)
		free(b)
		free(p)
		free(f)
	}
}

// An exchange that ends before its lane's first handshake flight was
// answered closes the lane with CONNECTION_CLOSE in an Initial packet (RFC
// 9000 section 10.2.3), so the server frees the half-open connection at once
// instead of holding it to its 30 s handshake deadline.
@(test)
w4_client_abandoned_handshake_tells_the_server :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {nonblocking = true}, context.allocator) == .None)
	defer pool_close(pool)
	roots := f.roots.roots[:f.roots.count]
	request := Client_Request {
		method    = "GET",
		target    = "/fix/300",
		authority = "synthetic.invalid",
	}
	x: Pool_Exchange
	begun := pool_exchange_begin(pool, &x, e2e_endpoint(f), "synthetic.invalid", request, roots, time.time_add(time.now(), E2E_EXCHANGE_WAIT), false, nil)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}

	// The server takes the Initial and holds the half-open connection.
	admitted := false
	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	for !admitted && time.diff(time.now(), until) > 0 {
		sync.lock(&f.lock)
		admitted = f.listener.admitted > 0
		sync.unlock(&f.lock)
		time.sleep(time.Millisecond)
	}
	testing.expect(t, admitted, "the server admitted the connection")
	lane := x.client
	pool_exchange_end(&x)
	testing.expect(t, lane.dead, "the lane closed with its exchange")

	// Well under the server's 30 s handshake deadline.
	freed := false
	until = time.time_add(time.now(), 10 * time.Second)
	for !freed && time.diff(time.now(), until) > 0 {
		sync.lock(&f.lock)
		freed = true
		for c in f.listener.peers {
			if peer := live_of(c); peer != nil && !peer.dead {
				freed = false
			}
		}
		sync.unlock(&f.lock)
		time.sleep(2 * time.Millisecond)
	}
	testing.expect(t, freed, "the server freed the half-open connection")
}
