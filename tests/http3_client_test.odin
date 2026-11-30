package async

import "core:log"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import http "http"
import http3 "http/v3"

// h3_pool_init refuses what the capsule would, and makes a non-blocking pool.
@(test)
h3_pool_init_makes_a_nonblocking_pool :: proc(t: ^testing.T) {
	p := new(H3_Pool)
	defer free(p)
	testing.expect_value(t, h3_pool_init(p, {max_lanes = http3.POOL_CAP + 1}).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, h3_pool_init(p, {max_response_body_bytes = -1}).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, h3_pool_init(p, {max_response_body_bytes = http.MAX_BODY_SIZE + 1}).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, h3_pool_init(p, {max_decoded_bytes = -1}).kind, Error_Kind.Invalid_Config)
	resolved, valid := h3_pool_config_resolve({})
	testing.expect(t, valid && resolved.allocator.procedure != nil)
	testing.expect_value(t, resolved.max_response_body_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, resolved.max_decoded_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, H3_DEFAULT_LANES, 4)
	// The lanes' receive buffer takes the listener's values; zero is the
	// capsule's default.
	testing.expect_value(t, h3_pool_init(p, {receive_buffer_bytes = -2}).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, h3_pool_init(p, {receive_buffer_bytes = H3_MAX_RECEIVE_BUFFER_BYTES + 1}).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, resolved.receive_buffer_bytes, 0)
	testing.expect_value(t, h3_pool_init(p, {max_lanes = 2}).kind, Error_Kind.None)
	testing.expect(t, p._pool.config.nonblocking, "the capsule pool is non-blocking")
	testing.expect_value(t, p._pool.config.receive_buffer_bytes, 0)
	testing.expect_value(t, h3_pool_init(p, {}).kind, Error_Kind.Already_Initialized)
	h3_pool_destroy(p)
	testing.expect(t, p._self == nil, "closed")
	for setting in ([?]int{H3_RECEIVE_BUFFER_OFF, 1 << 20, H3_MAX_RECEIVE_BUFFER_BYTES}) {
		testing.expect_value(t, h3_pool_init(p, {receive_buffer_bytes = setting}).kind, Error_Kind.None)
		testing.expect_value(t, p._pool.config.receive_buffer_bytes, setting)
		h3_pool_destroy(p)
	}
}

// The request's fields: http.request_fields, accept-encoding for the codings
// the pool decodes, https only, a content-length only when one is declared.
@(test)
h3_exchange_fields_follow_request_fields :: proc(t: ^testing.T) {
	p := new(H3_Pool)
	defer free(p)
	assert(h3_pool_init(p, {decode = {.Gzip}}).kind == .None)
	defer h3_pool_destroy(p)

	x := new(H3_Exchange)
	defer free(x)
	x._pool = p
	x._target.name = "example.invalid"
	request := http.Request {
		method  = .POST,
		url     = "https://example.invalid:8443/upload?x=1",
		headers = {{"X-Token", "abc"}, {"Cookie", "a=b"}},
	}
	length, error := h3_exchange_fields(x, request, 12)
	testing.expect(t, error.kind == .None, "built")
	testing.expect_value(t, length, i64(12))
	target := &x._target
	testing.expect_value(t, target.method, "POST")
	testing.expect_value(t, target.path, "/upload?x=1")
	testing.expect_value(t, target.authority, "example.invalid:8443")
	testing.expect_value(t, target.name, "example.invalid")
	seen := map[string]string{}
	defer delete(seen)
	for field in target.fields {
		seen[field.name] = field.value
		if field.name == "cookie" {
			testing.expect(t, field.never_indexed, "a cookie is never indexed")
		}
	}
	testing.expect_value(t, seen["content-length"], "12")
	testing.expect_value(t, seen["accept-encoding"], "gzip")
	testing.expect_value(t, seen["x-token"], "abc")
	h3_target_free(&x._target, p._allocator)

	// No length: nothing announced.
	x._target.name = "example.invalid"
	length, error = h3_exchange_fields(x, request, -1)
	testing.expect(t, error.kind == .None && length == -1, "unknown length")
	for field in x._target.fields {
		testing.expect(t, field.name != "content-length", "no content-length")
	}
	h3_target_free(&x._target, p._allocator)

	// HTTP/3 is https only.
	x._target.name = "example.invalid"
	plain := request
	plain.url = "http://example.invalid/"
	_, error = h3_exchange_fields(x, plain, -1)
	testing.expect_value(t, error.kind, http.Error_Kind.Invalid_URL)
}

// The pushed upload and the response buffer the capsule's callbacks use.
@(test)
h3_exchange_buffers_feed_the_capsule :: proc(t: ^testing.T) {
	x := new(H3_Exchange)
	defer free(x)
	out: [8]u8
	input: [8]u8
	x._out = out[:]
	x._in = input[:]

	copy(x._out, "abcdef")
	x._out_n = 6
	dst: [4]u8
	n, status := h3_upload_next(x, dst[:])
	testing.expect(t, n == 4 && status == .Data && string(dst[:]) == "abcd", "the first bytes")
	n, status = h3_upload_next(x, dst[:])
	testing.expect(t, n == 2 && status == .Data && string(dst[:2]) == "ef", "the rest")
	n, status = h3_upload_next(x, dst[:])
	testing.expect(t, n == 0 && status == .Pending, "pending until finished")
	x._finished = true
	n, status = h3_upload_next(x, dst[:])
	testing.expect(t, n == 0 && status == .End, "the end")

	taken, body := h3_sink_write(x, transmute([]u8)string("0123456789"), false)
	testing.expect(t, taken == 8 && body == .Pending, "the buffer takes what fits")
	taken, body = h3_sink_write(x, nil, false)
	testing.expect(t, taken == 0 && body == .Pending, "still full")
	x._in_at = 3
	taken, body = h3_sink_write(x, nil, false)
	testing.expect(t, taken == 0 && body == .Ready, "room after a read")
	_, body = h3_sink_write(x, nil, true)
	testing.expect(t, body == .Ready && x._in_end, "the end of the body")
}

// The capsule's errors as the runtime's.
@(test)
h3_client_errors_map_to_runtime_errors :: proc(t: ^testing.T) {
	testing.expect_value(t, h3_client_error(.None).kind, Error_Kind.None)
	testing.expect_value(t, h3_client_error(.Deadline).kind, Error_Kind.Timeout)
	testing.expect_value(t, h3_client_error(.Invalid_Request).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, h3_client_error(.Cancelled).kind, Error_Kind.Cancelled)
	testing.expect_value(t, h3_client_error(.Capacity).kind, Error_Kind.Capacity)
	testing.expect_value(t, h3_client_error(.Request_Rejected).kind, Error_Kind.Peer_Reset)
	// A clean close before the response is the peer's orderly end (row 12).
	testing.expect_value(t, h3_client_error(.Peer_Closed), Error{kind = .Peer_Closed})
	testing.expect_value(t, h3_client_error(.Body_Limit).kind, Error_Kind.Capacity)
	// Every .Network_Error carries a cause (docs/errors.md, rows 17-21): the
	// capsule's .Source is the facade's own fault, not the caller's config.
	protocol := net.Network_Error(net.Connection_Error.Protocol_Failed)
	testing.expect_value(t, h3_client_error(.Certificate), Error{kind = .Network_Error, network_cause = protocol})
	testing.expect_value(t, h3_client_error(.Protocol), Error{kind = .Network_Error, network_cause = protocol})
	testing.expect_value(t, h3_client_error(.Source), Error{kind = .Network_Error, network_cause = net.Connection_Error.Invalid_Operation})
	testing.expect_value(t, h3_client_error(.Network), Error{kind = .Network_Error, network_cause = net.Connection_Error.Invalid_Connection})
}

// An exchange the server reset with H3_REQUEST_REJECTED fails .Peer_Reset, not
// processed, and its failure carries the peer's code (docs/errors.md row 11);
// a failure that is not a peer reset carries none.
@(test)
h3_exchange_rejected_keeps_the_peer_code :: proc(t: ^testing.T) {
	x: H3_Exchange
	h3_exchange_fail(&x, h3_client_error(.Request_Rejected), .Request_Rejected)
	testing.expect_value(t, x._error.kind, Error_Kind.Peer_Reset)
	testing.expect(t, x._failure.not_processed, "not processed")
	testing.expect_value(t, x._failure.peer_code, u64(http3.Error_Code.H3_Request_Rejected))

	y: H3_Exchange
	h3_exchange_fail(&y, h3_client_error(.Deadline), .Deadline)
	testing.expect_value(t, y._failure.peer_code, u64(0))
}

// A socket that cannot be duplicated reports the system's code, not a bare
// .System_Error (docs/errors.md, row 20).
@(test)
h3_duplicate_keeps_the_system_code :: proc(t: ^testing.T) {
	_, error := h3_duplicate(net.UDP_Socket(-1))
	when ODIN_OS == .Windows {
		testing.expect_value(t, error.kind, Error_Kind.Unsupported)
	} else {
		testing.expect_value(t, error.kind, Error_Kind.System_Error)
		testing.expect(t, error.system_code != 0, "the errno is kept")
	}
}

@(private = "file")
H3_Wait_Probe :: struct {
	r:       ^Runtime,
	task:    Task,
	start:   time.Tick,
	resumed: time.Tick,
	armed:   Resume_Result,
	done:    sync.Sema,
}

@(private = "file")
h3_wait_probe_resume :: proc(data: rawptr) -> Resume_Result {
	p := cast(^H3_Wait_Probe)data
	if p.start == {} {
		p.start = time.tick_now()
		// Another component of the task wants it back in 50 ms...
		if sleep_until(p.r, deadline_after(p.r, 50 * time.Millisecond)).kind != .Pending {
			return .Done
		}
		// ...then an exchange whose lane is not watched yet waits 500 ms.
		p.armed, _ = h3_wait(p.r, {}, false, 500 * time.Millisecond, true, false, {})
		return p.armed
	}
	p.resumed = time.tick_now()

	return .Done
}

// h3_wait before a lane's socket is watched keeps an earlier timer the task
// armed: the task still resumes at ~50 ms, not at the lane's 500 ms.
@(test)
h3_wait_keeps_an_earlier_timer :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 2, io_capacity = 2}).kind == .None)
	testing.expect(t, start(&r).kind == .None)
	p := new(H3_Wait_Probe)
	defer free(p)
	p.r = &r
	p.task = {
		data    = p,
		resume  = h3_wait_probe_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Wait_Probe)data).done)},
	}
	testing.expect(t, spawn(&r, &p.task).kind == .None)
	finished := sync.sema_wait_with_timeout(&p.done, 5 * time.Second)
	testing.expect(t, finished, "the task finished")
	testing.expect_value(t, p.armed, Resume_Result.Waiting)
	if finished {
		took := time.tick_diff(p.start, p.resumed)
		log.infof("a task with a 50 ms timer, then h3_wait for 500 ms, resumed after %v", took)
		testing.expectf(t, took >= 50 * time.Millisecond && took < 500 * time.Millisecond, "resumed after %v, before the 500 ms h3_wait ends", took)
	}
	testing.expect(t, wait_idle(&r).kind == .None)
	shutdown(&r)
	testing.expect(t, join(&r).kind == .None)
	testing.expect(t, destroy(&r).kind == .None)
}

@(private = "file")
H3_Begin_Probe :: struct {
	r:        ^Runtime,
	task:     Task,
	pool:     ^H3_Pool,
	begun:    Error,
	opened:   Error,
	exchange: H3_Failure,
	tunnel:   H3_Failure,
	// A wss URL's begin, which request_fields would map to https.
	ws_begun: Error,
	ws:       H3_Failure,
	done:     sync.Sema,
}

// h3_exchange_begin (an http or a wss URL) and h3_tunnel_open refused by the
// request's fields keep the http.Error that says why, as h1_exchange_begin does: the failure
// accessors return it although the exchange and the tunnel hold nothing.
@(test)
h3_begin_keeps_the_failure_it_recorded :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 2, io_capacity = 2}).kind == .None)
	testing.expect(t, start(&r).kind == .None)
	pool := new(H3_Pool)
	defer free(pool)
	testing.expect(t, h3_pool_init(pool, {}).kind == .None)
	p := new(H3_Begin_Probe)
	defer free(p)
	p.r, p.pool = &r, pool
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Begin_Probe)data
			dial := Dial_Config {
				host     = "127.0.0.1",
				port     = 443,
				deadline = deadline_after(p.r, 30 * time.Second),
				tls      = Dial_TLS{server_name = "example.invalid"},
			}
			x := new(H3_Exchange)
			defer free(x)
			// HTTP/3 is https only.
			request := http.Request {
				method = .GET,
				url    = "http://example.invalid/",
			}
			p.begun = h3_exchange_begin(p.pool, x, &p.task, &request, -1, dial)
			p.exchange = h3_exchange_failure(x)
			h3_exchange_destroy(x)

			// A WebSocket URL is no plain request (http.url_is_websocket).
			ws := new(H3_Exchange)
			defer free(ws)
			upgrade := http.Request {
				method = .GET,
				url    = "wss://example.invalid/chat",
			}
			p.ws_begun = h3_exchange_begin(p.pool, ws, &p.task, &upgrade, -1, dial)
			p.ws = h3_exchange_failure(ws)
			h3_exchange_destroy(ws)

			tunnel := new(H3_Client_Tunnel)
			defer free(tunnel)
			headers := []http.Header{{"x-bad", "a\r\nb"}}
			p.opened = h3_tunnel_open(p.pool, tunnel, &p.task, "example.invalid", "/chat", "websocket", headers, dial)
			p.tunnel = h3_tunnel_failure(tunnel)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Begin_Probe)data).done)},
	}
	testing.expect(t, spawn(&r, &p.task).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the task finished")
	testing.expect_value(t, p.begun.kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, p.exchange.http.kind, http.Error_Kind.Invalid_URL)
	// The failure of a failed begin carries its Error too (section 2).
	testing.expect_value(t, p.exchange.error.kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, p.ws_begun.kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, p.ws.http.kind, http.Error_Kind.Invalid_URL)
	testing.expect_value(t, p.ws.error.kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, p.opened.kind, Error_Kind.Invalid_Config)
	testing.expectf(t, p.tunnel.http.kind != .None, "the tunnel's failure: %v", p.tunnel.http)
	h3_pool_destroy(pool)
	testing.expect(t, wait_idle(&r).kind == .None)
	shutdown(&r)
	testing.expect(t, join(&r).kind == .None)
	testing.expect(t, destroy(&r).kind == .None)
}

@(private = "file")
H3_Close_Probe :: struct {
	r:            ^Runtime,
	task:         Task,
	pool:         ^H3_Pool,
	begun:        Error,
	opened:       Error,
	kept:         bool,
	kept_one:     bool,
	refused:      Error,
	after_one:    Error,
	tunnel_freed: bool,
	done:         sync.Sema,
}

// h3_pool_destroy refuses while an exchange or a tunnel is still on the pool,
// and leaves the pool (its mutex and lanes) as it was; once both ended it
// closes.
@(test)
h3_pool_destroy_refuses_live_users :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 2, io_capacity = 4}).kind == .None)
	testing.expect(t, start(&r).kind == .None)
	pool := new(H3_Pool)
	defer free(pool)
	testing.expect(t, h3_pool_init(pool, {}).kind == .None)
	p := new(H3_Close_Probe)
	defer free(p)
	p.r, p.pool = &r, pool
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Close_Probe)data
			dial := Dial_Config {
				host     = "127.0.0.1",
				port     = 443,
				deadline = deadline_after(p.r, 30 * time.Second),
				tls      = Dial_TLS{server_name = "example.invalid"},
			}
			x := new(H3_Exchange)
			defer free(x)
			request := http.Request {
				method = .GET,
				url    = "https://example.invalid/",
			}
			p.begun = h3_exchange_begin(p.pool, x, &p.task, &request, -1, dial)
			tunnel := new(H3_Client_Tunnel)
			defer free(tunnel)
			p.opened = h3_tunnel_open(p.pool, tunnel, &p.task, "example.invalid", "/chat", "websocket", nil, dial)

			p.refused = h3_pool_destroy(p.pool)
			p.kept = p.pool._self == p.pool
			h3_exchange_destroy(x)
			p.after_one = h3_pool_destroy(p.pool)
			p.kept_one = p.pool._self == p.pool
			// The task frees the tunnel it no longer wants; a second destroy
			// does nothing.
			h3_tunnel_destroy(tunnel)
			p.tunnel_freed = tunnel._self == nil
			h3_tunnel_destroy(tunnel)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Close_Probe)data).done)},
	}
	testing.expect(t, spawn(&r, &p.task).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the task finished")
	testing.expect_value(t, p.begun.kind, Error_Kind.None)
	testing.expect_value(t, p.opened.kind, Error_Kind.None)
	testing.expect(t, p.kept, "the pool stays while an exchange and a tunnel are on it")
	testing.expect(t, p.kept_one, "and while the tunnel is")
	testing.expect_value(t, p.refused.kind, Error_Kind.Task_Busy)
	testing.expect_value(t, p.after_one.kind, Error_Kind.Task_Busy)
	testing.expect(t, p.tunnel_freed, "h3_tunnel_destroy freed the open tunnel")
	testing.expect_value(t, h3_pool_destroy(pool).kind, Error_Kind.None)
	testing.expect(t, pool._self == nil, "closed once both ended")
	testing.expect(t, wait_idle(&r).kind == .None)
	shutdown(&r)
	testing.expect(t, join(&r).kind == .None)
	testing.expect(t, destroy(&r).kind == .None)
}

// h3_wait on a watched socket whose wait fails reports it instead of asking
// to run again.
@(test)
h3_wait_reports_a_failed_wait :: proc(t: ^testing.T) {
	yields, error, _ := run_on_task(t, proc(p: ^Wait_Probe) {
		result, error := h3_wait(&p.r, {}, true, time.Second, true, false, {})
		if result == .Yield {
			p.yields += 1
		}
		p.error = error
	})
	testing.expect_value(t, yields, 0)
	testing.expect(t, error.kind != .None, "the wait's error is returned")
}

@(private = "file")
H3_Foreign_Destroy_Probe :: struct {
	r:      ^Runtime,
	owner:  Task,
	other:  Task,
	pool:   ^H3_Pool,
	tunnel: ^H3_Client_Tunnel,
	opened: Error,
	kept:   bool,
	done:   sync.Sema,
}

// h3_tunnel_destroy from a task that does not own the tunnel is a programming
// error: it reaches wrong_task (a panic outside this test) and leaves the
// tunnel alone. Before, it returned silently and the tunnel, its lane and the
// pool's user count leaked, so h3_pool_destroy refused forever. From no task
// (here the test's thread, as from on_done) it frees the tunnel.
@(test)
h3_tunnel_destroy_from_another_task_is_refused :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 2, io_capacity = 4}).kind == .None)
	testing.expect(t, start(&r).kind == .None)
	pool := new(H3_Pool)
	defer free(pool)
	testing.expect(t, h3_pool_init(pool, {}).kind == .None)
	p := new(H3_Foreign_Destroy_Probe)
	defer free(p)
	p.r, p.pool = &r, pool
	p.tunnel = new(H3_Client_Tunnel)
	defer free(p.tunnel)
	p.owner = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Foreign_Destroy_Probe)data
			dial := Dial_Config {
				host     = "127.0.0.1",
				port     = 443,
				deadline = deadline_after(p.r, 30 * time.Second),
				tls      = Dial_TLS{server_name = "example.invalid"},
			}
			p.opened = h3_tunnel_open(p.pool, p.tunnel, &p.owner, "example.invalid", "/chat", "websocket", nil, dial)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Foreign_Destroy_Probe)data).done)},
	}
	p.other = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Foreign_Destroy_Probe)data
			h3_tunnel_destroy(p.tunnel)
			p.kept = p.tunnel._self == p.tunnel
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Foreign_Destroy_Probe)data).done)},
	}
	testing.expect(t, spawn(&r, &p.owner).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the owner ran")
	testing.expect_value(t, p.opened.kind, Error_Kind.None)

	wrong_task_observe_begin()
	testing.expect(t, spawn(&r, &p.other).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the other task ran")
	seen := wrong_task_observe_end()
	testing.expect_value(t, seen.calls, 1)
	testing.expect_value(t, seen.name, "h3_tunnel_destroy")
	testing.expect(t, p.kept, "the other task's destroy left the tunnel alone")

	h3_tunnel_destroy(p.tunnel)
	testing.expect(t, p.tunnel._self == nil, "destroyed from no task")
	testing.expect_value(t, h3_pool_destroy(pool).kind, Error_Kind.None)
	testing.expect(t, wait_idle(&r).kind == .None)
	shutdown(&r)
	testing.expect(t, join(&r).kind == .None)
	testing.expect(t, destroy(&r).kind == .None)
}
