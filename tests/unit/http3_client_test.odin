package async

import "core:log"
import "core:mem"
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
	testing.expect_value(t, h3_pool_init(p, {max_lanes = http3.POOL_CAP + 1}), General_Error.Invalid_Config)
	testing.expect_value(t, h3_pool_init(p, {max_response_body_bytes = -1}), General_Error.Invalid_Config)
	testing.expect_value(t, h3_pool_init(p, {max_response_body_bytes = http.MAX_BODY_SIZE + 1}), General_Error.Invalid_Config)
	testing.expect_value(t, h3_pool_init(p, {max_decoded_bytes = -1}), General_Error.Invalid_Config)
	// The response head bound: zero is the most, 64 KiB, and it may only be
	// lowered.
	testing.expect_value(t, H3_MAX_RESPONSE_HEAD_BYTES, 64 * 1024)
	testing.expect_value(t, h3_pool_init(p, {max_head_bytes = -1}), General_Error.Invalid_Config)
	testing.expect_value(t, h3_pool_init(p, {max_head_bytes = H3_MAX_RESPONSE_HEAD_BYTES + 1}), General_Error.Invalid_Config)
	request := http3.Client_Request{method = "GET", target = "/", authority = "example.invalid"}
	testing.expect_value(t, http3.client_head_bytes(request), H3_MAX_RESPONSE_HEAD_BYTES)
	request.max_head_bytes = 16 * 1024
	testing.expect(t, http3.client_request_valid(request))
	testing.expect_value(t, http3.client_head_bytes(request), 16 * 1024)
	request.max_head_bytes = H3_MAX_RESPONSE_HEAD_BYTES + 1
	testing.expect(t, !http3.client_request_valid(request))
	resolved, valid := h3_pool_config_resolve({})
	testing.expect(t, valid && resolved.allocator.procedure != nil)
	testing.expect_value(t, resolved.max_response_body_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, resolved.max_decoded_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, resolved.body_idle_timeout, CLIENT_DEFAULT_BODY_IDLE_TIMEOUT)
	// 1xx heads skipped: the HTTP/1.1 and HTTP/2 clients' knob, defaulting
	// to the capsule's bound; negative refused there and in the capsule.
	testing.expect_value(t, H3_DEFAULT_INFORMATIONAL, 16)
	testing.expect_value(t, resolved.max_informational, H3_DEFAULT_INFORMATIONAL)
	testing.expect_value(t, h3_pool_init(p, {max_informational = -1}), General_Error.Invalid_Config)
	request.max_head_bytes = 0
	request.max_informational = -1
	testing.expect(t, !http3.client_request_valid(request))
	request.max_informational = 2
	testing.expect(t, http3.client_request_valid(request))
	testing.expect_value(t, h3_pool_init(p, {body_idle_timeout = -time.Second}), General_Error.Invalid_Config)
	testing.expect_value(t, H3_DEFAULT_LANES, 4)
	// The lanes' receive buffer takes the listener's values; zero is the
	// capsule's default.
	testing.expect_value(t, h3_pool_init(p, {receive_buffer_bytes = -2}), General_Error.Invalid_Config)
	testing.expect_value(t, h3_pool_init(p, {receive_buffer_bytes = H3_MAX_RECEIVE_BUFFER_BYTES + 1}), General_Error.Invalid_Config)
	testing.expect_value(t, resolved.receive_buffer_bytes, 0)
	testing.expect_value(t, h3_pool_init(p, {max_lanes = 2}), nil)
	testing.expect(t, p._pool.config.nonblocking, "the capsule pool is non-blocking")
	testing.expect_value(t, p._pool.config.receive_buffer_bytes, 0)
	testing.expect_value(t, h3_pool_init(p, {}), General_Error.Already_Initialized)
	h3_pool_destroy(p)
	testing.expect(t, p._self == nil, "closed")
	for setting in ([?]int{H3_RECEIVE_BUFFER_OFF, 1 << 20, H3_MAX_RECEIVE_BUFFER_BYTES}) {
		testing.expect_value(t, h3_pool_init(p, {receive_buffer_bytes = setting}), nil)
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
	assert(h3_pool_init(p, {decode = {.Gzip}}) == nil)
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
	testing.expect(t, error == nil, "built")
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
	testing.expect(t, error == nil && length == -1, "unknown length")
	for field in x._target.fields {
		testing.expect(t, field.name != "content-length", "no content-length")
	}
	h3_target_free(&x._target, p._allocator)

	// A Range request offers identity alone, as over HTTP/1.1 and HTTP/2.
	x._target.name = "example.invalid"
	ranged := request
	ranged.headers = {{"Range", "bytes=0-99"}}
	_, error = h3_exchange_fields(x, ranged, -1)
	testing.expect(t, error == nil, "built")
	accept := ""
	for field in x._target.fields {
		if field.name == "accept-encoding" {
			accept = field.value
		}
	}
	testing.expect_value(t, accept, "identity")
	h3_target_free(&x._target, p._allocator)

	// HTTP/3 is https only.
	x._target.name = "example.invalid"
	plain := request
	plain.url = "http://example.invalid/"
	_, error = h3_exchange_fields(x, plain, -1)
	testing.expect_value(t, error, http.HTTP_Error.Invalid_URL)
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
	testing.expect_value(t, h3_client_error(.None), nil)
	testing.expect_value(t, h3_client_error(.Deadline), .Deadline_Exceeded)
	testing.expect_value(t, h3_client_error(.Invalid_Request), General_Error.Invalid_Config)
	testing.expect_value(t, h3_client_error(.Cancelled), .Host_Cancelled)
	testing.expect_value(t, h3_client_error(.Capacity), .Capacity)
	testing.expect_value(t, h3_client_error(.Request_Rejected), .Peer_Reset)
	// A clean close before the response is the peer's orderly end (row 12).
	testing.expect_value(t, h3_client_error(.Peer_Closed), .EOF)
	testing.expect_value(t, h3_client_error(.Body_Limit), .Capacity)
	// Every .Network_Error carries a cause (docs/errors.md, rows 17-21): the
	// capsule's .Source is the facade's own fault, not the caller's config.
	protocol := net.Connection_Error.Protocol_Failed
	testing.expect_value(t, h3_client_error(.Certificate), protocol)
	testing.expect_value(t, h3_client_error(.Protocol), protocol)
	testing.expect_value(t, h3_client_error(.Source), net.Connection_Error.Invalid_Operation)
	// A lane's transport failure is row 20 (a core:net cause), as HTTP/1.1
	// and HTTP/2 report a failed socket, never row 21's Invalid_Connection,
	// which docs/errors.md reserves for a contract fault inside async.
	testing.expect_value(t, h3_client_error(.Network), net.UDP_Recv_Error.Connection_Refused)
}

// An exchange the server reset with H3_REQUEST_REJECTED fails .Peer_Reset, not
// processed, and its failure carries the peer's code (docs/errors.md row 11);
// a failure that is not a peer reset carries none.
@(test)
h3_exchange_rejected_keeps_the_peer_code :: proc(t: ^testing.T) {
	x: H3_Exchange
	h3_exchange_fail(&x, h3_client_error(.Request_Rejected), .Request_Rejected)
	testing.expect_value(t, x._error, .Peer_Reset)
	testing.expect(t, x._failure.not_processed, "not processed")
	testing.expect_value(t, x._failure.peer_code, u64(http3.Error_Code.H3_Request_Rejected))

	y: H3_Exchange
	h3_exchange_fail(&y, h3_client_error(.Deadline), .Deadline)
	testing.expect_value(t, y._failure.peer_code, u64(0))
}

// A reset after a head, 1xx included, is no proof that the server did not
// process the request: H3_REQUEST_REJECTED then is not "not processed", so it
// is not sent again.
@(test)
h3_exchange_rejected_after_a_head_is_processed :: proc(t: ^testing.T) {
	x: H3_Exchange
	x._started = true
	h3_exchange_fail(&x, h3_client_error(.Request_Rejected), .Request_Rejected)
	testing.expect_value(t, x._error, .Peer_Reset)
	testing.expect(t, !x._failure.not_processed, "a request the server began to answer was marked not processed")

	y: H3_Exchange
	y._started = true
	h3_exchange_fail(&y, h3_client_error(.Network), .Network)
	testing.expect(t, !y._failure.not_processed, "a lost request not on the wire, after a head, was marked not processed")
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
		if sleep_until(p.r, deadline_after(p.r, 50 * time.Millisecond)) != .Pending {
			return .Done
		}
		// ...then an exchange whose lane is not watched yet waits 60 s.
		p.armed, _ = h3_wait(p.r, {}, false, 60 * time.Second, true, false, {})
		return p.armed
	}
	p.resumed = time.tick_now()

	return .Done
}

// h3_wait before a lane's socket is watched keeps an earlier timer the task
// armed: the task still resumes at its 50 ms, not at the lane's 60 s. The
// waits are hang guards: a task that resumed by the 60 s wait would not finish
// within them.
@(test)
h3_wait_keeps_an_earlier_timer :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 2, io_capacity = 2}) == nil)
	testing.expect(t, start(&r) == nil)
	p := new(H3_Wait_Probe)
	defer free(p)
	p.r = &r
	p.task = {
		data    = p,
		resume  = h3_wait_probe_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Wait_Probe)data).done)},
	}
	testing.expect(t, spawn(&r, &p.task) == nil)
	finished := sync.sema_wait_with_timeout(&p.done, 30 * time.Second)
	testing.expect(t, finished, "the task finished")
	testing.expect_value(t, p.armed, Resume_Result.Waiting)
	if finished {
		took := time.tick_diff(p.start, p.resumed)
		log.infof("a task with a 50 ms timer, then h3_wait for 60 s, resumed after %v", took)
		testing.expectf(t, took >= 50 * time.Millisecond && took < 30 * time.Second, "resumed after %v: by the 50 ms timer, not the 60 s h3_wait", took)
	}
	testing.expect(t, wait_idle(&r) == nil)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

@(private = "file")
H3_Begin_Probe :: struct {
	r:        ^Runtime,
	task:     Task,
	pool:     ^H3_Pool,
	begun:    Error,
	opened:   Error,
	exchange: Error,
	tunnel:   Error,
	// A wss URL's begin, which request_fields would map to https.
	ws_begun: Error,
	ws:       Error,
	done:     sync.Sema,
}

// h3_exchange_begin (an http or a wss URL) and h3_tunnel_open refused by the
// request's fields keep the http.Error that says why, as h1_exchange_begin does: the failure
// accessors return it although the exchange and the tunnel hold nothing.
@(test)
h3_begin_keeps_the_failure_it_recorded :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 2, io_capacity = 2}) == nil)
	testing.expect(t, start(&r) == nil)
	pool := new(H3_Pool)
	defer free(pool)
	testing.expect(t, h3_pool_init(pool, {}) == nil)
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
	testing.expect(t, spawn(&r, &p.task) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the task finished")
	testing.expect_value(t, p.begun, General_Error.Invalid_Config)
	// The failure of a failed begin is the cause behind its Error.
	testing.expect_value(t, p.exchange, HTTP_Error.Invalid_URL)
	testing.expect_value(t, p.ws_begun, General_Error.Invalid_Config)
	testing.expect_value(t, p.ws, HTTP_Error.Invalid_URL)
	testing.expect_value(t, p.opened, General_Error.Invalid_Config)
	_, refused_field := p.tunnel.(HTTP_Error)
	testing.expectf(t, refused_field, "the tunnel's failure: %v", p.tunnel)
	h3_pool_destroy(pool)
	testing.expect(t, wait_idle(&r) == nil)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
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
	testing.expect(t, error != nil, "the wait's error is returned")
}

// h3_exchange_finish copies trailer values as well as names: the capsule reads
// them on a later resume, after the caller may have reused what it passed.
@(test)
h3_exchange_finish_owns_its_trailer_values :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		x := new(H3_Exchange)
		defer free(x)
		x._self = x
		x._task = &p.task
		x._allocator = context.allocator
		x._content_length = -1
		value := make([]u8, 8)
		copy(value, "checksum")
		trailers := []http.Header{{"X-Digest", string(value)}}
		testing.expect_value(t, h3_exchange_finish(x, trailers), nil)
		copy(value, "XXXXXXXX")
		delete(value)
		fields := h3_upload_trailers(x)
		if testing.expect_value(t, len(fields), 1) {
			testing.expect_value(t, fields[0].name, "x-digest")
			testing.expect_value(t, fields[0].value, "checksum")
		}
		delete(x._request_trailers, x._allocator)
		delete(x._trailer_names, x._allocator)
	})
}

// h3_exchange_finish sends each trailer value without the SP and HTAB at
// either end, which would make it malformed (RFC 9114 section 4.2), and still
// refuses one with another control byte.
@(test)
h3_exchange_finish_trims_padded_trailer_values :: proc(t: ^testing.T) {
	run_on_task(t, proc(p: ^Wait_Probe) {
		t := p.t
		x := new(H3_Exchange)
		defer free(x)
		x._self = x
		x._task = &p.task
		x._allocator = context.allocator
		x._content_length = -1
		testing.expect_value(t, h3_exchange_finish(x, []http.Header{{"X-Bad", " a\x00 "}}), General_Error.Invalid_Config)
		testing.expect_value(t, h3_exchange_finish(x, []http.Header{{"X-Digest", " \tsum \t"}, {"X-Empty", " "}}), nil)
		fields := h3_upload_trailers(x)
		if testing.expect_value(t, len(fields), 2) {
			testing.expect_value(t, fields[0].value, "sum")
			testing.expect_value(t, fields[1].value, "")
		}
		delete(x._request_trailers, x._allocator)
		delete(x._trailer_names, x._allocator)
	})
}

@(private = "file")
H3_Open_Probe :: struct {
	r:       ^Runtime,
	task:    Task,
	pool:    ^H3_Pool,
	opened:  Error,
	failure: Error,
	freed:   bool,
	done:    sync.Sema,
}

// h3_tunnel_open whose name resolution cannot begin (a host longer than a DNS
// name, under a short TLS server name) frees the tunnel but keeps why:
// h3_tunnel_failure returns it, as after every other failed open.
@(test)
h3_tunnel_open_keeps_a_resolve_failure :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 2, io_capacity = 2}) == nil)
	testing.expect(t, start(&r) == nil)
	pool := new(H3_Pool)
	defer free(pool)
	testing.expect(t, h3_pool_init(pool, {}) == nil)
	p := new(H3_Open_Probe)
	defer free(p)
	p.r, p.pool = &r, pool
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Open_Probe)data
			host: [DIAL_HOST_MAX + 1]u8
			for &c in host {
				c = 'a'
			}
			dial := Dial_Config {
				host     = string(host[:]),
				port     = 443,
				deadline = deadline_after(p.r, 30 * time.Second),
				tls      = Dial_TLS{server_name = "example.invalid"},
			}
			tunnel := new(H3_Client_Tunnel)
			defer free(tunnel)
			p.opened = h3_tunnel_open(p.pool, tunnel, &p.task, "example.invalid", "/chat", "websocket", nil, dial)
			p.freed = tunnel._self == nil
			p.failure = h3_tunnel_failure(tunnel)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Open_Probe)data).done)},
	}
	testing.expect(t, spawn(&r, &p.task) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the task finished")
	testing.expect_value(t, p.opened, General_Error.Invalid_Config)
	testing.expect(t, p.freed, "the failed open freed the tunnel")
	testing.expect_value(t, p.failure, General_Error.Invalid_Config)
	testing.expect_value(t, h3_pool_destroy(pool), nil)
	testing.expect(t, wait_idle(&r) == nil)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

// h3_client_tunnel_attach sets _step_again so the first ready pass runs the
// step, but the step runs only once the tunnel is ready: before the CONNECT
// is answered the flag is no reason for another pass, or the task yields on
// every resume until the answer (one round trip, up to the deadline against a
// slow server) instead of waiting on the lane's socket. A lane with work
// left, or a read or write that wants another pass, still passes again.
@(test)
h3_tunnel_passes_again_for_an_attached_step_only_once_ready :: proc(t: ^testing.T) {
	testing.expect(t, !h3_tunnel_pass_again(false, true, true, false), "a step attached before the tunnel is ready waits")
	testing.expect(t, h3_tunnel_pass_again(true, true, true, false), "a ready tunnel runs the step")
	testing.expect(t, !h3_tunnel_pass_again(true, true, false, false), "nothing to do: wait")
	testing.expect(t, h3_tunnel_pass_again(false, false, false, false), "the lane has work left")
	testing.expect(t, h3_tunnel_pass_again(false, true, false, true), "a read or write wants another pass")
}

Roots_Load :: struct {
	calls:   int,
	added:   bool,
	failure: TLS_Error,
}

// h3_target_init calls the loader on the calling thread and each test runs on
// one thread, so the tests share no state.
@(thread_local)
roots_load: Roots_Load

roots_load_scripted :: proc(pool: ^Cert_Pool) -> (bool, TLS_Error) {
	roots_load.calls += 1
	return roots_load.added, roots_load.failure
}

// The target keeps the dial's runtime deadline: each capsule call converts it
// to wall time then, so a wall-clock step in between moves nothing.
@(test)
h3_target_keeps_the_runtime_deadline :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	pool := new(H3_Pool)
	defer free(pool)
	pool._load_system_roots = roots_load_scripted
	roots_load = {added = true}
	dial := Dial_Config {
		host     = "example.test",
		port     = 443,
		deadline = deadline_after(&r, time.Second),
	}
	target: H3_Target
	error, tls := h3_target_init(&target, pool, &r, dial)
	testing.expect(t, error == nil && tls == nil)
	testing.expect(t, target.deadline == dial.deadline)
}

// A dial without root_cas loads the system roots once for the pool. A store
// that cannot be read fails that dial before anything is sent, with
// .Invalid_Config and the store's error as the cause (as the TCP dial fails
// through the TLS capsule), and the next dial tries the store again; a
// store without a certificate fails the same way with Invalid_Trust_Roots.
// Before, the error was discarded, the dial went on with no roots and failed
// in the handshake as an untrusted certificate, and the store was re-read
// under the pool's mutex on every dial for good.
@(test)
h3_target_reports_a_trust_store_that_cannot_be_loaded_and_tries_again :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	pool := new(H3_Pool)
	defer free(pool)
	pool._load_system_roots = roots_load_scripted
	roots_load = {failure = TLS_Cert_Pool_Error.Bundle_Oversized}
	dial := Dial_Config {
		host     = "example.test",
		port     = 443,
		deadline = deadline_after(&r, time.Second),
	}
	for round in 1 ..= 2 {
		target: H3_Target
		error, tls := h3_target_init(&target, pool, &r, dial)
		testing.expect_value(t, error, General_Error.Invalid_Config)
		testing.expect_value(t, tls, TLS_Error(TLS_Cert_Pool_Error.Bundle_Oversized))
		testing.expect_value(t, roots_load.calls, round)
		testing.expect(t, !pool._have_system_roots && target.roots == nil)
	}

	// An empty store: no certificate to trust.
	roots_load = {calls = roots_load.calls}
	empty: H3_Target
	error, tls := h3_target_init(&empty, pool, &r, dial)
	testing.expect_value(t, error, General_Error.Invalid_Config)
	testing.expect_value(t, tls, TLS_Error(TLS_General_Error.Invalid_Trust_Roots))
	testing.expect_value(t, roots_load.calls, 3)

	// The store comes back: loaded once, kept for the next dials.
	roots_load = {calls = roots_load.calls, added = true}
	for _ in 0 ..< 2 {
		target: H3_Target
		error, tls = h3_target_init(&target, pool, &r, dial)
		testing.expect(t, error == nil && tls == nil, "the dial goes on with the roots")
		testing.expect(t, pool._have_system_roots)
	}
	testing.expect_value(t, roots_load.calls, 4)
	// The cause reaches h3_exchange_failure through the failure detail.
	testing.expect_value(
		t,
		h3_failure_cause({error = General_Error.Invalid_Config, tls = TLS_Cert_Pool_Error.Bundle_Oversized}),
		Error(TLS_Cert_Pool_Error.Bundle_Oversized),
	)
}

// The server name an HTTP/3 dial takes is bounded as the TCP dial bounds its
// host (DIAL_HOST_MAX, 253 octets, RFC 1035 section 2.3.4), so a name is
// refused or accepted the same whatever the protocol; before, HTTP/3 took up
// to 256.
@(test)
h3_target_bounds_the_name_as_the_tcp_dial_does :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	pool := new(H3_Pool)
	defer free(pool)
	// Caller's roots: the target takes them as given, no trust store is read.
	roots: Cert_Pool
	long: [DIAL_HOST_MAX + 1]u8
	for &b in long {
		b = 'a'
	}
	for size in ([]int{DIAL_HOST_MAX, DIAL_HOST_MAX + 1}) {
		target: H3_Target
		dial := Dial_Config {
			host     = string(long[:size]),
			port     = 443,
			deadline = deadline_after(&r, time.Second),
			tls      = Dial_TLS{root_cas = &roots},
		}
		error, _ := h3_target_init(&target, pool, &r, dial)
		if size > DIAL_HOST_MAX {
			testing.expect_value(t, error, General_Error.Invalid_Config)
		} else {
			testing.expectf(t, error == nil, "a %d-octet name: %v", size, error)
			testing.expect_value(t, len(target.name), DIAL_HOST_MAX)
		}
	}
}

// A lane lost under an exchange counts as lost before the server read the
// request only when it had served before, nothing of the response arrived (an
// interim head included) and the server acknowledged none of the request.
@(test)
h3_exchange_lane_lost_needs_a_reused_unacknowledged_lane :: proc(t: ^testing.T) {
	x: H3_Exchange
	c := new(http3.Client)
	defer free(c)
	c.lost = true
	c.requests = 2
	testing.expect(t, h3_exchange_lane_lost(&x, c), "a reused lane lost before an acknowledgement")

	c.request_acknowledged = true
	testing.expect(t, !h3_exchange_lane_lost(&x, c), "the server acknowledged the request")
	c.request_acknowledged = false

	c.received_bytes = 1
	testing.expect(t, !h3_exchange_lane_lost(&x, c), "a response octet arrived")
	c.received_bytes = 0

	// An interim head (100 or 103) shows the server read the request.
	c.informational = 1
	testing.expect(t, !h3_exchange_lane_lost(&x, c), "an interim response arrived")
	c.informational = 0

	x._head = true
	testing.expect(t, !h3_exchange_lane_lost(&x, c), "the head arrived")
	x._head = false

	c.requests = 1
	testing.expect(t, !h3_exchange_lane_lost(&x, c), "a new lane")

	c.requests = 2
	c.lost = false
	testing.expect(t, !h3_exchange_lane_lost(&x, c), "a lane that was not lost")
}

refuse_allocate :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	return nil, .Out_Of_Memory
}

// A response whose trailers cannot be copied fails with the allocation error;
// before, the exchange succeeded without them.
@(test)
h3_exchange_on_trailers_fails_the_exchange_when_the_copy_fails :: proc(t: ^testing.T) {
	c := new(http3.Client)
	defer free(c)
	testing.expect(t, http3.client_save_trailer(c, {name = "x-trailer", value = "1"}))
	x := new(H3_Exchange)
	defer free(x)
	x._allocator = {
		procedure = refuse_allocate,
	}
	h3_exchange_on_trailers(x, c)
	testing.expect_value(t, x._error, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, x._state, H3_Client_State.Done)
	testing.expect(t, x._trailers == nil)
}

// A tunnel whose response head cannot be copied records nothing: before, it
// kept a status with no headers and went on.
@(test)
h3_tunnel_head_records_nothing_when_the_copy_fails :: proc(t: ^testing.T) {
	connect := new(http3.Client_Connect)
	defer free(connect)
	connect.ready = true
	connect.status = 200
	connect.headers[0] = {name = "x-answer", value = "1"}
	connect.header_count = 1
	tunnel := new(H3_Client_Tunnel)
	defer free(tunnel)
	tunnel._connect = connect
	tunnel._allocator = {
		procedure = refuse_allocate,
	}
	testing.expect(t, !h3_tunnel_head(tunnel))
	testing.expect_value(t, tunnel._status, 0)
	testing.expect(t, tunnel._headers == nil)

	tunnel._allocator = context.allocator
	testing.expect(t, h3_tunnel_head(tunnel))
	testing.expect_value(t, tunnel._status, 200)
	testing.expect_value(t, len(tunnel._headers), 1)
	delete(tunnel._headers, context.allocator)
	delete(tunnel._header_storage, context.allocator)
}
