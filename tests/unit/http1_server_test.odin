package async

import "base:sanitizer"
import "core:mem"
import "core:sync"
import "core:thread"
import "core:testing"
import "core:time"
import "core:strings"
import "budget"
import "http"
import v1 "http/v1"
import "owned"

// max_requests counts the requests one connection serves; zero, the
// default, puts no limit on them.
@(test)
h1_server_more_requests_follows_max_requests :: proc(t: ^testing.T) {
	testing.expect(t, h1_server_more_requests(0, 1_000_000), "no limit")
	testing.expect(t, h1_server_more_requests(2, 1), "one left")
	testing.expect(t, !h1_server_more_requests(2, 2), "none left")
	testing.expect(t, !h1_server_more_requests(1, 1), "1 disables keep-alive")
}

@(test)
h1_server_config_defaults_and_bounds :: proc(t: ^testing.T) {
	resolved, valid := h1_server_config({})
	testing.expect(t, valid)
	testing.expect_value(t, resolved.max_head_bytes, H1_DEFAULT_HEAD_BYTES)
	testing.expect_value(t, resolved.max_headers, http.MAX_HEADERS)
	testing.expect_value(t, resolved.max_request_body_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, resolved.max_requests, 0)
	testing.expect_value(t, resolved.head_timeout, H1_DEFAULT_TIMEOUT)
	testing.expect_value(t, resolved.idle_timeout, H1_DEFAULT_TIMEOUT)
	testing.expect_value(t, resolved.body_timeout, H1_DEFAULT_TIMEOUT)
	testing.expect_value(t, resolved.write_timeout, H1_DEFAULT_TIMEOUT)
	testing.expect_value(t, resolved.request_bytes, H1_DEFAULT_REQUEST_BYTES)
	_, small := h1_server_config({request_bytes = REQUEST_BLOCK_BYTES - 1})
	testing.expect(t, !small, "a request cap below one block")

	// Configurable up to 64 KiB and 256 fields for sites with large heads.
	large, large_ok := h1_server_config({max_head_bytes = http.MAX_RECEIVED_HEADER_SIZE, max_headers = http.MAX_RECEIVED_HEADERS, max_header_value_bytes = 4096})
	testing.expect(t, large_ok && large.max_head_bytes == 64 * 1024 && large.max_headers == 256)

	inherited, _ := h1_server_config({head_timeout = 2 * time.Second})
	testing.expect_value(t, inherited.idle_timeout, 2 * time.Second)

	// The minimum-rate rule: zero is the default, a negative rate is off.
	testing.expect_value(t, resolved.min_transfer_rate, H1_DEFAULT_MIN_TRANSFER_RATE)
	off, off_ok := h1_server_config({min_transfer_rate = -1})
	testing.expect(t, off_ok, "a negative min_transfer_rate is accepted")
	testing.expect_value(t, off.min_transfer_rate, -1)

	// The drain bound: zero is the default, H1_DRAIN_OFF is off.
	testing.expect_value(t, resolved.max_drain_bytes, i64(H1_DEFAULT_MAX_DRAIN_BYTES))
	drain_off, drain_off_ok := h1_server_config({max_drain_bytes = H1_DRAIN_OFF})
	testing.expect(t, drain_off_ok, "H1_DRAIN_OFF is accepted")
	testing.expect_value(t, drain_off.max_drain_bytes, i64(H1_DRAIN_OFF))

	for config in ([]H1_Server_Config {
			{max_drain_bytes = -2},
			{max_drain_bytes = http.MAX_BODY_SIZE + 1},
			{max_head_bytes = http.MAX_RECEIVED_HEADER_SIZE + 1},
			{max_head_bytes = -1},
			{max_headers = http.MAX_RECEIVED_HEADERS + 1},
			{max_header_value_bytes = -1},
			{max_request_body_bytes = http.MAX_BODY_SIZE + 1},
			{max_requests = -1},
			{body_timeout = -time.Second},
			{write_timeout = 25 * time.Hour},
			{max_connection_duration = -time.Second},
		}) {
		_, ok := h1_server_config(config)
		testing.expectf(t, !ok, "%v accepted", config)
	}
}

@(test)
h1_server_request_helpers :: proc(t: ^testing.T) {
	Target :: struct {
		raw, path: string,
	}
	// An absolute-form target gives its path and query in origin-form (RFC
	// 9112 section 3.2.2), "/" when it has no path, as :path does.
	for sample in ([]Target {
			{"GET /a?b=c HTTP/1.1\r\nHost: x\r\n\r\n", "/a?b=c"},
			{"\r\nGET http://h/p HTTP/1.1\r\n\r\n", "/p"},
			{"GET http://h/admin?q HTTP/1.1\r\n\r\n", "/admin?q"},
			{"GET HTTPS://h:8443 HTTP/1.1\r\n\r\n", "/"},
			{"GET http://h?q=1 HTTP/1.1\r\n\r\n", "/?q=1"},
			{"OPTIONS * HTTP/1.1\r\n\r\n", "*"},
			{"GET //h/p HTTP/1.1\r\n\r\n", "//h/p"},
		}) {
		path, allocated, error := h1_request_target(sample.raw, context.temp_allocator)
		testing.expect_value(t, error, nil)
		testing.expect_value(t, path, sample.path)
		testing.expectf(t, allocated == (sample.path == "/?q=1"), "%q: allocated %v", sample.raw, allocated)
	}
	free_all(context.temp_allocator)

	// Empty lines before a request line, and the CR of one more, start no
	// head (RFC 9112 section 2.2).
	for raw in ([]string{"", "\r", "\r\n", "\r\n\r\n", "\r\n\r"}) {
		testing.expectf(t, h1_head_not_started(raw), "%q started a head", raw)
	}
	for raw in ([]string{"G", "\r\nG", "\n", "\r\r", "\r\n\n", " "}) {
		testing.expectf(t, !h1_head_not_started(raw), "%q started no head", raw)
	}

	close_cases := []struct {
		version: string,
		headers: []http.Header,
		close:   bool,
	} {
		{"HTTP/1.1", nil, false},
		{"HTTP/1.0", nil, true},
		{"HTTP/1.1", {{"Connection", "keep-alive"}}, false},
		{"HTTP/1.1", {{"connection", "Keep-Alive, Close"}}, true},
		// Empty members are ignored (RFC 9110 section 5.6.1); a member that is
		// not a token closes.
		{"HTTP/1.1", {{"Connection", ""}}, false},
		{"HTTP/1.1", {{"Connection", "upgrade,"}}, false},
		{"HTTP/1.1", {{"Connection", " , ,upgrade, ,"}}, false},
		{"HTTP/1.1", {{"Connection", "a b"}}, true},
		{"HTTP/1.1", {{"Connection", "jndi{ldap127"}}, true},
		{"HTTP/1.1", {{"Connection", ",close,"}}, true},
		// HTTP/1.0 persists only when it asks to (RFC 9112 Appendix C.2.2).
		{"HTTP/1.0", {{"Connection", "keep-alive"}}, false},
		{"HTTP/1.0", {{"connection", "Upgrade, Keep-Alive"}}, false},
		{"HTTP/1.0", {{"Connection", "keep-alive, close"}}, true},
		{"HTTP/1.0", {{"Connection", "keep-alive,"}}, false},
		{"HTTP/1.0", {{"Connection", "upgrade"}}, true},
		{"HTTP/1.0", {{"Keep-Alive", "timeout=5"}}, true},
	}
	for test in close_cases {
		request := H1_Request {
			version = test.version,
			headers = test.headers,
		}
		testing.expectf(t, h1_request_wants_close(&request) == test.close, "%v %v", test.version, test.headers)
	}

	offered := []http.Header{{"Upgrade", "websocket"}, {"Connection", "keep-alive, Upgrade"}}
	testing.expect_value(t, h1_request_upgrade("HTTP/1.1", offered), "websocket")
	testing.expect_value(t, h1_request_upgrade("HTTP/1.1", {{"Upgrade", "websocket"}}), "")
	testing.expect_value(t, h1_request_upgrade("HTTP/1.1", {{"Connection", "upgrade"}}), "")
	// RFC 9110 section 7.8: an HTTP/1.0 request's Upgrade field is ignored.
	testing.expect_value(t, h1_request_upgrade("HTTP/1.0", offered), "")
}

// Which unread request bodies the connection drains after the response
// (max_drain_bytes): a declared remainder within the bound, any chunked body
// (its end is checked as it is read), never with draining off, after a body
// failure, or while the client waits for a 100 Continue it was not sent.
@(test)
h1_drain_allowed_follows_the_bound_and_the_client :: proc(t: ^testing.T) {
	c: H1_Server
	c._config.max_drain_bytes = 16
	c._framing = .Length
	c._remaining = 16
	testing.expect(t, h1_drain_allowed(&c), "a remainder at the bound")
	c._remaining = 17
	testing.expect(t, !h1_drain_allowed(&c), "a remainder over the bound")
	c._framing = .Chunked
	testing.expect(t, h1_drain_allowed(&c), "a chunked body")

	c._awaiting = true
	testing.expect(t, !h1_drain_allowed(&c), "a client waiting for its 100 Continue")
	c._continue_sent = 3
	testing.expect(t, h1_drain_allowed(&c), "a 100 Continue that began")
	c._awaiting, c._continue_sent = false, 0

	c._body_error = .Deadline_Exceeded
	testing.expect(t, !h1_drain_allowed(&c), "a body that failed")
	c._body_error = nil
	c._config.max_drain_bytes = H1_DRAIN_OFF
	testing.expect(t, !h1_drain_allowed(&c), "draining off")
}

// The HTTP/1.1 transfer over its rate account (http.Rate_Account): what is
// left after 10 GB at 1 MiB a second is the stall window, never negative, and
// octets counted in floating point never overflow it.
@(test)
h1_transfer_neither_overflows_nor_banks_more_than_a_grace :: proc(t: ^testing.T) {
	grace := time.Second
	rate := i64(1 << 20)
	transfer: H1_Transfer
	h1_transfer_begin(&transfer, grace)
	h1_transfer_progress(&transfer, 10_000_000_000, rate)
	testing.expect_value(t, transfer.account.debt, -grace)
	testing.expect_value(t, h1_transfer_left(&transfer, rate), grace)
	testing.expect(t, !h1_transfer_expired(&transfer, rate), "a transfer past 9.2e9 octets is not expired")
}

// A write that waits for the server's own TLS records (plan 148, 4.4) is not
// the peer's: however long it lasts, the write's stall window is not
// charged. Once the Stream waits on the peer again, the window runs out as
// before. The runtime's clock moves only when the test moves it.
@(test)
h1_transfer_never_charges_a_wait_for_records :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	stream: Stream
	stream._allocator = context.allocator
	stream._config.staging_bytes = 16
	testing.expect_value(t, stream_tls_new(&stream), nil)
	defer stream_tls_free(stream._tls, context.allocator)
	c: H1_Server
	c._runtime, c._stream = &r, &stream
	h1_transfer_begin(&c._write, 3 * time.Second)

	stream._tls.outgoing_waits = true
	for _ in 0 ..< 60 {
		_ = h1_transfer_wait(&c, &c._write, 0)
		r.started._nsec -= i64(time.Second)
		h1_transfer_resume(&c, &c._write)
	}
	testing.expect(t, !h1_transfer_expired(&c._write, 0), "a minute's wait for records expired the write")

	stream._tls.outgoing_waits = false
	ticks := 0
	for ticks < 10 && !h1_transfer_expired(&c._write, 0) {
		_ = h1_transfer_wait(&c, &c._write, 0)
		r.started._nsec -= i64(time.Second)
		h1_transfer_resume(&c, &c._write)
		ticks += 1
	}
	testing.expect_value(t, ticks, 3)
}

// h1_server_stats is safe from another thread: it reads the counters the
// task adds to atomically, and h1_server_destroy waits for a read in progress
// before it zeroes them. After the destroy it returns zero.
@(test)
h1_server_stats_from_another_thread :: proc(t: ^testing.T) {
	Probe :: struct {
		c:         H1_Server,
		destroyed: bool,
	}
	p := new(Probe)
	defer free(p)
	p.c._self = &p.c
	p.c._stats = {requests = 3, bytes_received = 120, bytes_sent = 480}
	testing.expect_value(t, h1_server_stats(&p.c), H1_Server_Stats{requests = 3, bytes_received = 120, bytes_sent = 480})

	// A reader between its gate and its loads.
	testing.expect(t, any_thread_enter(&p.c._gate))
	destroyer := thread.create_and_start_with_poly_data(p, proc(p: ^Probe) {
		h1_server_destroy(&p.c)
		sync.atomic_store(&p.destroyed, true)
	})
	for start := time.tick_now(); !sync.atomic_load(&p.c._gate.closed) && time.tick_since(start) < 2 * time.Second; {
	}
	testing.expect(t, sync.atomic_load(&p.c._gate.closed), "destroy did not reach the gate")
	// The destroy is in the gate: one that did not wait would finish now. While
	// the reader holds the gate the record is intact.
	time.sleep(GATE_OBSERVATION)
	testing.expect(t, !sync.atomic_load(&p.destroyed), "the destroy waited for the read in progress")
	testing.expect_value(t, p.c._stats.requests, u64(3))
	any_thread_leave(&p.c._gate)
	thread.join(destroyer)
	thread.destroy(destroyer)
	testing.expect(t, sync.atomic_load(&p.destroyed))
	testing.expect_value(t, h1_server_stats(&p.c), H1_Server_Stats{})
}

// A 100 Continue the Stream took only part of is finished ahead of the final
// response committed after it, whether the handler's (h1_respond, a 101) or
// the connection's error answer, and the interim's write wait ends with it.
@(test)
h1_server_finishes_a_partial_continue_before_the_response :: proc(t: ^testing.T) {
	interim := v1.RESPONSE_CONTINUE
	Commit :: enum {
		Respond,
		Upgrade,
		Answer,
	}
	for commit in Commit {
		c := new(H1_Server)
		defer free(c)
		c._self = c
		c._out = make([]u8, http.MAX_HEADER_SIZE + len(interim))
		defer delete(c._out)
		c._phase = .Request
		c._request = {method = "PUT", version = "HTTP/1.1", upgrade = "websocket"}
		c._body_done = true
		c._keep_alive = true
		c._continue = true
		c._continue_sent = 7
		c._continue_blocked = true

		x: Exchange_Body
		switch commit {
		case .Respond:
			testing.expect_value(t, exchange_init(&x, .PUT), nil)
			testing.expect_value(t, exchange_respond(&x, {status = 413, content_length = 0}), nil)
			testing.expect_value(t, h1_respond(c, &x), nil)
		case .Upgrade:
			testing.expect_value(t, h1_respond_upgrade(c, {{"Upgrade", "websocket"}}), nil)
		case .Answer:
			h1_answer(c, .Content_Too_Large, .Capacity, .Body_Oversized)
		}
		wire := string(c._out[c._out_at:c._out_used])
		testing.expectf(t, strings.has_prefix(wire, interim[7:]), "%v: %q", commit, wire)
		testing.expectf(t, strings.has_prefix(wire[len(interim) - 7:], "HTTP/1.1 "), "%v: %q", commit, wire)
		testing.expectf(t, !c._continue && !c._continue_blocked, "%v: the interim's wait ended", commit)
		if commit == .Respond {
			exchange_destroy(&x)
		}
	}

	// Nothing of it written: the final response goes alone.
	c := new(H1_Server)
	defer free(c)
	c._self = c
	c._out = make([]u8, http.MAX_HEADER_SIZE + len(interim))
	defer delete(c._out)
	c._phase = .Request
	c._continue = true
	h1_answer(c, .Request_Timeout, .Deadline_Exceeded, .Deadline_Failed)
	testing.expect(t, strings.has_prefix(string(c._out[:c._out_used]), "HTTP/1.1 408"))
}

// Two first calls of h1_server_shutdown at once: one call's deadline stands
// whole, never the instant of one with the epoch of the other.
@(test)
h1_server_shutdown_first_deadline_stands_whole :: proc(t: ^testing.T) {
	Race :: struct {
		c:     H1_Server,
		ready: sync.Barrier,
	}
	race := new(Race)
	defer free(race)
	mixed := 0
	for _ in 0 ..< 2000 {
		race.c = {}
		race.c._self = &race.c
		sync.barrier_init(&race.ready, 2)
		other := thread.create_and_start_with_poly_data(race, proc(race: ^Race) {
			sync.barrier_wait(&race.ready)
			h1_server_shutdown(&race.c, {at = 2, epoch = 2})
		})
		sync.barrier_wait(&race.ready)
		h1_server_shutdown(&race.c, {at = 1, epoch = 1})
		thread.join(other)
		thread.destroy(other)
		stop := h1_server_stop(&race.c)
		if u64(stop.at) != stop.epoch {
			mixed += 1
		}
	}
	testing.expect_value(t, mixed, 0)
}

// A 101 answers the request itself (RFC 9110 sections 7.8 and 15.2.2): once
// a final response began there is nothing left to switch, and without the
// client's Upgrade field there is nothing to switch to.
@(test)
h1_respond_upgrade_needs_an_open_upgrade_request :: proc(t: ^testing.T) {
	for case_ in ([]enum {
			After_Response,
			No_Upgrade_Asked,
		}{.After_Response, .No_Upgrade_Asked}) {
		c := new(H1_Server)
		defer free(c)
		c._self = c
		c._out = make([]u8, http.MAX_HEADER_SIZE)
		defer delete(c._out)
		c._phase = .Request
		c._request = {method = "GET", version = "HTTP/1.1", upgrade = "websocket"}
		c._body_done = true
		c._keep_alive = true
		x: Exchange_Body
		if case_ == .After_Response {
			testing.expect_value(t, exchange_init(&x, .GET), nil)
			testing.expect_value(t, exchange_respond(&x, {status = 200, content_length = 0}), nil)
			testing.expect_value(t, h1_respond(c, &x), nil)
		} else {
			c._request.upgrade = ""
		}
		before := string(c._out[c._out_at:c._out_used])
		testing.expect_value(t, h1_respond_upgrade(c, {{"Upgrade", "websocket"}}), Error(.Wrong_Phase))
		testing.expect_value(t, string(c._out[c._out_at:c._out_used]), before)
		testing.expect(t, c._phase == .Request, "the connection did not switch")
		if case_ == .After_Response {
			testing.expectf(t, strings.has_prefix(before, "HTTP/1.1 200 OK\r\n"), "%q", before)
			exchange_destroy(&x)
		}
	}
}

// A handler that gives up its committed response takes its exchange back
// whole: the connection keeps no pointer into it or its body. Without a
// response in flight there is nothing to give up.
@(test)
h1_respond_abandon_drops_the_exchange :: proc(t: ^testing.T) {
	c := new(H1_Server)
	defer free(c)
	c._self = c
	c._out = make([]u8, http.MAX_HEADER_SIZE)
	defer delete(c._out)
	c._phase = .Request
	c._request = {method = "GET", version = "HTTP/1.1"}
	c._body_done = true
	c._keep_alive = true
	testing.expect_value(t, h1_respond_abandon(c), Error(.Wrong_Phase))

	x: Exchange_Body
	testing.expect_value(t, exchange_init(&x, .GET), nil)
	defer exchange_destroy(&x)
	testing.expect_value(t, exchange_respond(&x, {status = 200, content_length = 100}), nil)
	testing.expect_value(t, h1_respond(c, &x), nil)
	body := []u8{'h', 'e', 'l', 'l', 'o'}
	c._view, c._view_at = body, 2
	testing.expect_value(t, h1_respond_abandon(c), nil)
	testing.expect(t, c._exchange == nil, "the connection let go of the exchange")
	testing.expect(t, c._view == nil && c._view_at == 0, "the connection let go of the body bytes")
	testing.expect(t, c._out_at == 0 && c._out_used == 0, "nothing of the response is left to write")
	testing.expect_value(t, h1_respond_abandon(c), Error(.Wrong_Phase))
}

// A head the exchange accepts whose field lines, with the status line and the
// framing fields the connection adds, pass http.MAX_HEADER_SIZE is a bound
// reached: .Capacity, and nothing is committed.
@(test)
h1_respond_refuses_a_head_past_the_wire_bound :: proc(t: ^testing.T) {
	c := new(H1_Server)
	defer free(c)
	c._self = c
	c._out = make([]u8, http.MAX_HEADER_SIZE + len(v1.RESPONSE_CONTINUE))
	defer delete(c._out)
	c._phase = .Request
	c._request = {method = "GET", version = "HTTP/1.1"}
	c._body_done = true
	c._keep_alive = true
	value := strings.repeat("v", http.MAX_HEADER_SIZE - len("x-big") - 4)
	defer delete(value)

	x: Exchange_Body
	testing.expect_value(t, exchange_init(&x, .GET), nil)
	defer exchange_destroy(&x)
	testing.expect_value(t, exchange_respond(&x, {status = 200, headers = {{"x-big", value}}, content_length = 0}), nil)
	testing.expect_value(t, h1_respond(c, &x), Error(.Capacity))
	testing.expect(t, !c._responded && c._exchange == nil, "nothing was committed")
	testing.expect(t, c._out_used == 0, "nothing is left to write")
}

// A response head past the buffer the connection keeps between requests grows
// it to H1_OUT_BYTES, a slot of the grown buffers' pool, and is written
// whole; one the start buffer holds leaves it as it is. A pool whose
// allocator refuses the slot fails h1_respond with its error and commits
// nothing.
@(test)
h1_respond_grows_the_head_buffer_for_a_long_head :: proc(t: ^testing.T) {
	value := strings.repeat("v", 3000)
	defer delete(value)
	Case :: struct {
		headers: []http.Header,
		size:    int,
	}
	for test in ([]Case{{nil, H1_OUT_START_BYTES}, {{{"x-big", value}}, H1_OUT_BYTES}}) {
		c := new(H1_Server)
		defer free(c)
		buffers: budget.Block_Pool
		h1_test_buffers(c, &buffers, context.allocator)
		defer budget.block_pool_destroy(&buffers)
		head := make([]u8, REQUEST_BLOCK_BYTES)
		defer delete(head)
		c._self = c
		c._allocator = context.allocator
		c._head_block = raw_data(head)
		c._out = head[H1_HEAD_START_BYTES:][:H1_OUT_START_BYTES]
		defer h1_buffer_drop(c, &c._out)
		c._phase = .Request
		c._request = {method = "GET", version = "HTTP/1.1"}
		c._body_done = true
		c._keep_alive = true

		x: Exchange_Body
		testing.expect_value(t, exchange_init(&x, .GET), nil)
		defer exchange_destroy(&x)
		testing.expect_value(t, exchange_respond(&x, {status = 200, headers = test.headers, content_length = 0}), nil)
		testing.expect_value(t, h1_respond(c, &x), nil)
		testing.expect_value(t, len(c._out), test.size)
		wire := string(c._out[:c._out_used])
		testing.expectf(t, strings.has_prefix(wire, "HTTP/1.1 200 OK\r\n"), "%q", wire[:min(len(wire), 64)])
		testing.expect(t, strings.has_suffix(wire, "\r\n\r\n"))
		testing.expect_value(t, strings.contains(wire, value), len(test.headers) > 0)
	}

	refusing := mem.Allocator {
		procedure = proc(
			_: rawptr,
			mode: mem.Allocator_Mode,
			_, _: int,
			_: rawptr,
			_: int,
			_ := #caller_location,
		) -> (
			[]byte,
			mem.Allocator_Error,
		) {
			if mode == .Free {
				return nil, nil
			}
			return nil, .Out_Of_Memory
		},
	}
	c := new(H1_Server)
	defer free(c)
	buffers: budget.Block_Pool
	h1_test_buffers(c, &buffers, refusing)
	defer budget.block_pool_destroy(&buffers)
	head := make([]u8, REQUEST_BLOCK_BYTES)
	defer delete(head)
	c._self = c
	c._allocator = refusing
	c._head_block = raw_data(head)
	c._out = head[H1_HEAD_START_BYTES:][:H1_OUT_START_BYTES]
	c._phase = .Request
	c._request = {method = "GET", version = "HTTP/1.1"}
	c._body_done = true
	c._keep_alive = true

	x: Exchange_Body
	testing.expect_value(t, exchange_init(&x, .GET), nil)
	defer exchange_destroy(&x)
	testing.expect_value(t, exchange_respond(&x, {status = 200, headers = {{"x-big", value}}, content_length = 0}), nil)
	testing.expect_value(t, h1_respond(c, &x), Error(mem.Allocator_Error.Out_Of_Memory))
	testing.expect(t, !c._responded && c._exchange == nil, "nothing was committed")
	testing.expect_value(t, len(c._out), H1_OUT_START_BYTES)
}

// Between requests the head buffer returns to its start region of the block
// when what it holds of the next request fits, keeping those octets, and the
// response head buffer to its own; the block stays for the next request.
// h1_head_close, when the connection is about to wait, gives it back.
@(test)
h1_buffers_shrink_to_their_start_sizes :: proc(t: ^testing.T) {
	pool: budget.Block_Pool
	testing.expect_value(t, budget.block_pool_init(&pool, {block_bytes = REQUEST_BLOCK_BYTES, keep = 4, backing = context.allocator}), budget.Allocator_Error.None)
	defer budget.block_pool_destroy(&pool)
	Case :: struct {
		used, size: int,
	}
	for test in ([]Case{{0, H1_HEAD_START_BYTES}, {100, H1_HEAD_START_BYTES}, {H1_HEAD_START_BYTES, H1_HEAD_START_BYTES}, {H1_HEAD_START_BYTES + 1, 8 * 1024}}) {
		c := new(H1_Server)
		defer free(c)
		buffers: budget.Block_Pool
		h1_test_buffers(c, &buffers, context.allocator)
		defer budget.block_pool_destroy(&buffers)
		c._allocator = context.allocator
		c._blocks = &pool
		c._config.max_head_bytes = H1_DEFAULT_HEAD_BYTES
		c._input = h1_test_slot(c, 8 * 1024)
		for i in 0 ..< test.used {
			c._input[i] = u8('a' + i % 26)
		}
		c._used = test.used
		c._out = h1_test_slot(c, H1_OUT_BYTES)
		h1_buffers_shrink(c)
		testing.expectf(t, len(c._input) == test.size, "%d held: %d", test.used, len(c._input))
		testing.expect_value(t, len(c._out), H1_OUT_START_BYTES)
		testing.expect(t, c._head_block != nil, "the block stays")
		for i in 0 ..< test.used {
			if c._input[i] != u8('a' + i % 26) {
				testing.expectf(t, false, "%d held: octet %d lost", test.used, i)
				break
			}
		}
		c._at, c._used = 0, 0
		h1_head_close(c)
		testing.expect(t, c._input == nil && c._out == nil && c._head_block == nil, "all given back")
		testing.expect_value(t, budget.block_pool_out(&buffers), 0)
	}
	testing.expect_value(t, budget.block_pool_out(&pool), 0)

	// A limit below the start size is the head buffer's size throughout.
	c := new(H1_Server)
	defer free(c)
	c._allocator = context.allocator
	c._blocks = &pool
	c._config.max_head_bytes = 1024
	testing.expect_value(t, h1_head_open(c), nil)
	testing.expect_value(t, len(c._input), 1024)
	testing.expect_value(t, len(c._out), H1_OUT_START_BYTES)
	h1_head_close(c)
}

// The start buffers are taken from the pool when a request is about to be
// read and given back when the connection waits, zeroed as far as anything
// was written: the octets of a request and of a response never reach the
// next connection that takes the block, and what was never written is not
// zeroed again.
@(test)
h1_head_block_goes_back_zeroed :: proc(t: ^testing.T) {
	pool: budget.Block_Pool
	testing.expect_value(t, budget.block_pool_init(&pool, {block_bytes = REQUEST_BLOCK_BYTES, keep = 4, backing = context.allocator}), budget.Allocator_Error.None)
	defer budget.block_pool_destroy(&pool)
	c := new(H1_Server)
	defer free(c)
	c._allocator = context.allocator
	c._blocks = &pool
	c._config.max_head_bytes = H1_DEFAULT_HEAD_BYTES
	testing.expect_value(t, h1_head_open(c), nil)
	block := c._head_block
	testing.expect(t, block != nil, "taken")
	// A fresh block holds whatever its backing left: start from zero.
	mem.zero(block, REQUEST_BLOCK_BYTES)
	request := "GET /secret HTTP/1.1\r\nAuthorization: Bearer s3cr3t\r\n\r\n"
	c._used = copy(c._input, request)
	c._out_used = copy(c._out, "HTTP/1.1 200 OK\r\nSet-Cookie: session=1\r\n\r\n")
	c._at, c._out_at = c._used, c._out_used
	// Past what was written: a mark the give back must leave alone.
	block[REQUEST_BLOCK_BYTES - 1] = 0x5a
	h1_head_close(c)
	testing.expect_value(t, budget.block_pool_out(&pool), 0)
	// The pool poisons a block given back; the test reads what it left.
	sanitizer.address_unpoison(block[:REQUEST_BLOCK_BYTES])
	zero := 0
	for i in 0 ..< REQUEST_BLOCK_BYTES - 1 {
		zero += int(block[i] == 0)
	}
	testing.expect_value(t, zero, REQUEST_BLOCK_BYTES - 1)
	testing.expect_value(t, block[REQUEST_BLOCK_BYTES - 1], 0x5a)
	block[REQUEST_BLOCK_BYTES - 1] = 0
	testing.expect_value(t, h1_head_open(c), nil)
	testing.expect(t, c._head_block == block, "the spare is reused")
	h1_head_close(c)
}

// h1_response_take puts a chunk's size line behind what c._out still holds,
// so both leave in one write, but takes nothing while the line does not fit:
// what c._out holds goes out first. A finishing response with no chunk left
// gets its last chunk; a chunk of a response that may carry no body is
// released untaken.
@(test)
h1_response_take_frames_the_next_chunk_behind_the_head :: proc(t: ^testing.T) {
	c := new(H1_Server)
	defer free(c)
	c._out = make([]u8, 32)
	defer delete(c._out)
	c._chunked, c._body_allowed = true, true

	x: Exchange_Body
	testing.expect_value(t, exchange_init(&x, .GET), nil)
	defer exchange_destroy(&x)
	testing.expect_value(t, exchange_respond(&x, {status = 200, content_length = -1}), nil)
	chunk, copied := owned.copy_bounded(transmute([]u8)string("hello"), 5)
	testing.expect_value(t, copied, nil)
	testing.expect_value(t, exchange_submit(&x, &chunk), Exchange_Submit_Result.Accepted)

	// 20 octets of head still to write leave 12, short of a size line.
	c._out_at, c._out_used = 4, 20
	taken, skipped := h1_response_take(c, &x)
	testing.expect(t, !taken && !skipped, "nothing taken without room for the size line")
	testing.expect(t, c._view == nil && c._out_used == 20)

	c._out_used = 8
	taken, skipped = h1_response_take(c, &x)
	testing.expect(t, taken && !skipped)
	testing.expect_value(t, string(c._out[8:c._out_used]), "5\r\n")
	testing.expect_value(t, string(c._view), "hello")

	// The chunk written: released, then the last chunk once it finishes.
	c._view = nil
	testing.expect(t, exchange_release_body(&x))
	testing.expect_value(t, exchange_finish(&x), nil)
	c._out_at, c._out_used = 0, 0
	taken, skipped = h1_response_take(c, &x)
	testing.expect(t, taken && !skipped && c._terminal)
	testing.expect_value(t, string(c._out[:c._out_used]), "0\r\n\r\n")

	// A HEAD answer carries no body, even from an exchange begun for GET:
	// its chunk is released, not taken.
	h := new(H1_Server)
	defer free(h)
	h._out = make([]u8, 32)
	defer delete(h._out)
	y: Exchange_Body
	testing.expect_value(t, exchange_init(&y, .GET), nil)
	defer exchange_destroy(&y)
	testing.expect_value(t, exchange_respond(&y, {status = 200, content_length = 5}), nil)
	body, body_copied := owned.copy_bounded(transmute([]u8)string("hello"), 5)
	testing.expect_value(t, body_copied, nil)
	testing.expect_value(t, exchange_submit(&y, &body), Exchange_Submit_Result.Accepted)
	taken, skipped = h1_response_take(h, &y)
	testing.expect(t, !taken && skipped && h._view == nil)
	_, queued := exchange_body(&y)
	testing.expect(t, !queued, "the chunk was released")
}

// The requests of a connection with no request_limits share one arena on the
// connection's scope, reset after each; with request_limits each request
// opens an arena on its own scope and destroys it at the end.
@(test)
h1_request_arenas_follow_the_request_limits :: proc(t: ^testing.T) {
	root, created := budget.create_root({bytes = 1 << 20, streams = 8, jobs = 8})
	assert(created == .None)
	defer budget.release_scope(&root)
	for limits in ([2]Budget_Limits{{}, {bytes = 8192, streams = 1, jobs = 1}}) {
		c: H1_Server
		c._self = &c
		c._config.request_limits = limits
		c._backing = context.allocator
		assert(h1_server_open_connection(&c._tree, root, {}) == .None)
		testing.expect_value(t, h1_arena_begin(&c), nil)
		testing.expect(t, c._blocks == &c._own_blocks)
		shared := limits == {}
		testing.expect_value(t, c._arena.pool != nil, shared)
		for _ in 0 ..< 3 {
			assert(h1_request_arena(&c) == .None)
			c._request_live = true
			// The handler's Binding opens on its first request for it.
			testing.expect_value(t, c._tree.binding._state, nil)
			request := h1_request_storage_allocator(&c)
			testing.expect(t, budget.is_managed_allocator(request))
			testing.expect(t, h1_request_storage_allocator(&c) == request)
			bound, _ := budget.allocator_scope(request)
			testing.expect_value(t, budget.same_scope(bound, root), shared)
			charged, is_arena := budget.arena_allocator_scope(budget.arena_allocator(&c._arena))
			testing.expect(t, is_arena)
			testing.expect_value(t, budget.same_scope(charged, root), shared)
			_, allocated := make([]u8, 100, budget.arena_allocator(&c._arena))
			assert(allocated == nil)
			view, _ := budget.snapshot(root)
			testing.expect(t, view.used.bytes >= u64(REQUEST_BLOCK_BYTES))
			h1_arena_end(&c)
			budget.scope_tree_close_operation(&c._tree)
			c._request_allocator, c._request_live = {}, false
			view, _ = budget.snapshot(root)
			// Either way the block went back to the pool: an idle connection
			// holds none.
			testing.expect_value(t, view.used.bytes, u64(0))
			testing.expect_value(t, c._arena.stats.blocks, 0)
		}

		h1_server_free(&c)
		view, _ := budget.snapshot(root)
		testing.expect_value(t, view.used.bytes, u64(0))
	}
}

H1_Allocator_Racer :: struct {
	c:      ^H1_Server,
	start:  ^sync.Sema,
	result: mem.Allocator,
}

// Threads racing the first h1_request_storage_allocator call of a request open one
// Binding between them and all get its allocator, with request_limits or
// without.
@(test)
h1_request_storage_allocator_opens_once_for_racing_threads :: proc(t: ^testing.T) {
	root, created := budget.create_root({bytes = 1 << 20, streams = 64, jobs = 64})
	assert(created == .None)
	defer budget.release_scope(&root)
	for limits in ([2]Budget_Limits{{}, {bytes = 8192, streams = 1, jobs = 1}}) {
		c: H1_Server
		c._self = &c
		c._config.request_limits = limits
		c._backing = context.allocator
		assert(h1_server_open_connection(&c._tree, root, {}) == .None)
		assert(h1_arena_begin(&c) == nil)
		for _ in 0 ..< 20 {
			assert(h1_request_arena(&c) == .None)
			c._request_live = true
			start: sync.Sema
			racers: [16]H1_Allocator_Racer
			threads: [16]^thread.Thread
			for &racer, i in racers {
				racer = {c = &c, start = &start}
				threads[i] = thread.create_and_start_with_poly_data(&racer, proc(racer: ^H1_Allocator_Racer) {
					sync.wait(racer.start)
					racer.result = h1_request_storage_allocator(racer.c)
				})
			}
			for _ in threads do sync.post(&start)
			for handle in threads {
				thread.join(handle)
				thread.destroy(handle)
			}
			testing.expect(t, budget.is_managed_allocator(racers[0].result))
			testing.expect_value(t, racers[0].result.data, rawptr(c._tree.binding._state))
			for racer in racers do testing.expect(t, racer.result == racers[0].result)
			testing.expect_value(t, c._request_refusal, budget.Scope_Error.None)
			h1_arena_end(&c)
			c._request_live, c._request_allocator = false, {}
			budget.scope_tree_close_operation(&c._tree)
		}

		h1_server_free(&c)
		view, _ := budget.snapshot(root)
		testing.expect_value(t, view.used.bytes, u64(0))
	}
}

// A call that comes after its request ended leaves the connection's scopes
// alone, so the next request opens its own, and refuses every allocation.
@(test)
h1_request_storage_allocator_after_the_request_refuses_and_opens_nothing :: proc(t: ^testing.T) {
	root, created := budget.create_root({bytes = 1 << 20, streams = 64, jobs = 64})
	assert(created == .None)
	defer budget.release_scope(&root)
	c: H1_Server
	c._self = &c
	c._backing = context.allocator
	assert(h1_server_open_connection(&c._tree, root, {}) == .None)
	assert(h1_arena_begin(&c) == nil)
	// No request in progress: the stale caller of a request that ended.
	stale := h1_request_storage_allocator(&c)
	testing.expect(t, !budget.managed(c._tree.operation))
	testing.expect_value(t, c._tree.binding._state, nil)
	_, refused := mem.alloc(16, allocator = stale)
	testing.expect_value(t, refused, mem.Allocator_Error.Out_Of_Memory)
	// The next request opens its Binding as usual.
	assert(h1_request_arena(&c) == .None)
	c._request_live = true
	testing.expect(t, budget.is_managed_allocator(h1_request_storage_allocator(&c)))
	h1_arena_end(&c)
	c._request_live, c._request_allocator = false, {}
	budget.scope_tree_close_operation(&c._tree)
	h1_server_free(&c)
}

// A call racing h1_server_destroy goes through the gate: once it is closed,
// the call opens nothing, even for a request that was in progress.
@(test)
h1_request_storage_allocator_refuses_once_the_gate_is_closed :: proc(t: ^testing.T) {
	root, created := budget.create_root({bytes = 1 << 20, streams = 64, jobs = 64})
	assert(created == .None)
	defer budget.release_scope(&root)
	c: H1_Server
	c._self = &c
	c._backing = context.allocator
	assert(h1_server_open_connection(&c._tree, root, {}) == .None)
	assert(h1_arena_begin(&c) == nil)
	assert(h1_request_arena(&c) == .None)
	c._request_live = true
	any_thread_close(&c._gate)
	allocator := h1_request_storage_allocator(&c)
	testing.expect(t, !budget.is_managed_allocator(allocator))
	testing.expect_value(t, c._tree.binding._state, nil)
	h1_arena_end(&c)
	c._request_live = false
	h1_server_free(&c)
}

// An upgraded connection keeps its head buffer and block for the request's
// strings, which stay valid with nothing copied or allocated; a grown
// response head's slot goes back. h1_server_free gives the rest back.
@(test)
h1_server_release_buffers_keeps_the_head_for_the_requests_strings :: proc(t: ^testing.T) {
	pool: budget.Block_Pool
	testing.expect_value(t, budget.block_pool_init(&pool, {block_bytes = REQUEST_BLOCK_BYTES, keep = 4, backing = context.allocator}), budget.Allocator_Error.None)
	defer budget.block_pool_destroy(&pool)
	c := new(H1_Server)
	defer free(c)
	buffers: budget.Block_Pool
	h1_test_buffers(c, &buffers, context.allocator)
	defer budget.block_pool_destroy(&buffers)
	c._self = c
	c._allocator = context.allocator
	c._blocks = &pool
	c._config.max_head_bytes = H1_DEFAULT_HEAD_BYTES
	testing.expect_value(t, h1_head_open(c), nil)
	block := c._head_block
	c._used = copy(c._input, "GET /chat HTTP/1.1\r\nUpgrade: websocket\r\n\r\n")
	c._at = c._used
	head := string(c._input[:c._at])
	headers := []http.Header{{name = head[20:27], value = head[29:38]}}
	c._request = {
		method  = head[:3],
		path    = head[4:9],
		version = head[10:18],
		upgrade = head[29:38],
		headers = headers,
	}
	cause, _, _ := h1_buffer_resize(c, &c._out, H1_OUT_BYTES, 0)
	testing.expect_value(t, cause, nil)
	c._upgraded, c._taken = true, true
	c._allocator = h1_refusing_allocator()
	testing.expect_value(t, h1_server_release_buffers(c), nil)
	testing.expect(t, c._head_block == block && c._input != nil, "the head is kept")
	testing.expect(t, c._out == nil, "the grown response head went back")
	testing.expect_value(t, budget.block_pool_out(&buffers), 0)
	testing.expect_value(t, c._request.path, "/chat")
	testing.expect_value(t, c._request.upgrade, "websocket")
	testing.expect_value(t, c._request.headers[0].name, "Upgrade")
	c._allocator = context.allocator
	h1_server_free(c)
	testing.expect_value(t, budget.block_pool_out(&pool), 0)
}

// The refusing allocator gave nothing: freeing anything but nil through it
// is an error, not a silent leak.
@(test)
h1_refusing_allocator_reports_a_foreign_free :: proc(t: ^testing.T) {
	refusing := h1_refusing_allocator()
	_, refused := mem.alloc(8, allocator = refusing)
	testing.expect_value(t, refused, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, mem.free(nil, refusing), nil)
	other, _ := mem.alloc(8)
	defer mem.free(other)
	testing.expect_value(t, mem.free(other, refusing), mem.Allocator_Error.Invalid_Pointer)
}

// After an upgrade was detached and its prefetched bytes copied, the
// connection keeps the head the request's strings point into, so the
// unified server's handler reads them until the session ended, with nothing
// copied or allocated; prefetched is gone. Before the detach nothing
// changes. The block goes back zeroed with the connection (h1_server_free).
@(test)
h1_server_release_buffers_keeps_the_strings_after_a_detach :: proc(t: ^testing.T) {
	pool: budget.Block_Pool
	testing.expect_value(t, budget.block_pool_init(&pool, {block_bytes = REQUEST_BLOCK_BYTES, keep = 4, backing = context.allocator}), budget.Allocator_Error.None)
	defer budget.block_pool_destroy(&pool)
	c := new(H1_Server)
	defer free(c)
	c._self = c
	c._allocator = context.allocator
	c._blocks = &pool
	c._config.max_head_bytes = H1_DEFAULT_HEAD_BYTES
	testing.expect_value(t, h1_head_open(c), nil)
	block := c._head_block
	mem.zero(block, REQUEST_BLOCK_BYTES)
	c._used = copy(c._input, "GET /chat HTTP/1.1\r\nAuthorization: Bearer s3cr3t\r\n\r\nframe")
	c._at = c._used - len("frame")
	c._prefetched = c._input[c._at:c._used]
	head := string(c._input[:c._at])
	headers := []http.Header{{name = head[20:33], value = head[35:48]}}
	c._request = {
		method    = head[:3],
		path      = head[4:9],
		version   = head[10:18],
		scheme    = "http",
		headers   = headers,
	}
	testing.expect_value(t, h1_server_release_buffers(c), nil)
	testing.expect(t, c._head_block == block, "nothing released before the detach")
	c._upgraded, c._taken = true, true
	testing.expect_value(t, h1_server_release_buffers(c), nil)
	testing.expect(t, c._head_block == block && c._input != nil && c._prefetched == nil, "the head kept")
	testing.expect_value(t, c._request.method, "GET")
	testing.expect_value(t, c._request.path, "/chat")
	testing.expect_value(t, c._request.version, "HTTP/1.1")
	testing.expect_value(t, c._request.headers[0].name, "Authorization")
	testing.expect_value(t, c._request.headers[0].value, "Bearer s3cr3t")
	testing.expect_value(t, budget.block_pool_out(&pool), 1)
	h1_server_free(c)
	testing.expect_value(t, budget.block_pool_out(&pool), 0)
	// The pool poisons a block given back; the test reads what it left.
	sanitizer.address_unpoison(block[:REQUEST_BLOCK_BYTES])
	left := 0
	for i in size_of(budget.Block_Link) ..< REQUEST_BLOCK_BYTES {
		left += int(block[i] != 0)
	}
	testing.expect_value(t, left, 0)
}

// Under a managed scope the start buffers are charged once: the lease
// charges them, min(H1_HEAD_START_BYTES, max_head_bytes) and
// H1_OUT_START_BYTES, and the pool's gauge leaves out what of the held
// block the lease charges. A head that outgrows its start buffer is charged
// by its allocation alone, the lease dropping that buffer's share, and
// takes it back when the head returns to the block.
@(test)
h1_head_buffers_are_charged_once :: proc(t: ^testing.T) {
	scope, created := budget.create_root({bytes = 1 << 20})
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	gauge: i64
	pool: budget.Block_Pool
	testing.expect_value(t, budget.block_pool_init(&pool, {block_bytes = REQUEST_BLOCK_BYTES, keep = 4, backing = context.allocator, gauge = &gauge}), budget.Allocator_Error.None)
	defer budget.block_pool_destroy(&pool)
	used :: proc(scope: budget.Scope) -> int {
		view, _ := budget.snapshot(scope)
		return int(view.used.bytes)
	}

	c := new(H1_Server)
	defer free(c)
	c._self = c
	// The grown buffers come from an allocator no scope charges: the scope
	// then holds the lease alone.
	buffers: budget.Block_Pool
	h1_test_buffers(c, &buffers, context.allocator)
	defer budget.block_pool_destroy(&buffers)
	c._allocator = context.allocator
	c._blocks = &pool
	c._tree.connection = scope
	c._head_managed = true
	c._config.max_head_bytes = 1024
	testing.expect_value(t, h1_head_charge(c, h1_head_need(c)), budget.Scope_Error.None)
	testing.expect_value(t, used(scope), 1024 + H1_OUT_START_BYTES)

	c._config.max_head_bytes = H1_DEFAULT_HEAD_BYTES
	testing.expect_value(t, h1_head_charge(c, h1_head_need(c)), budget.Scope_Error.None)
	start := H1_HEAD_START_BYTES + H1_OUT_START_BYTES
	testing.expect_value(t, used(scope), start)
	testing.expect_value(t, h1_head_open(c), nil)
	testing.expect_value(t, int(gauge), REQUEST_BLOCK_BYTES - start)

	c._used = len(c._input)
	cause, _, _ := h1_buffer_resize(c, &c._input, 4096, c._used)
	testing.expect_value(t, cause, nil)
	testing.expect_value(t, used(scope), H1_OUT_START_BYTES)
	testing.expect_value(t, int(gauge), REQUEST_BLOCK_BYTES - H1_OUT_START_BYTES)

	c._at, c._used = 0, 10
	h1_buffers_shrink(c)
	testing.expect(t, h1_in_head_block(c, c._input), "back in the block")
	testing.expect_value(t, used(scope), start)
	testing.expect_value(t, int(gauge), REQUEST_BLOCK_BYTES - start)

	c._used = 0
	h1_head_close(c)
	testing.expect_value(t, used(scope), start)
	testing.expect_value(t, int(gauge), REQUEST_BLOCK_BYTES)
	budget.release(&c._head_lease)
}

// Over an empty fixed pool the start buffers are .Exhausted, and nothing is
// taken or charged: the connection waits for a block (h1_head_starved).
@(test)
h1_head_open_is_exhausted_over_an_empty_fixed_pool :: proc(t: ^testing.T) {
	overflow: budget.Block_Overflow
	testing.expect_value(t, budget.block_overflow_init(&overflow, nil, REQUEST_BLOCK_BYTES), budget.Allocator_Error.None)
	pool: budget.Block_Pool
	testing.expect_value(t, budget.block_pool_init_fixed(&pool, nil, REQUEST_BLOCK_BYTES, 0, &overflow), budget.Allocator_Error.None)
	defer budget.block_pool_destroy(&pool)
	c := new(H1_Server)
	defer free(c)
	c._allocator = context.allocator
	c._blocks = &pool
	c._config.max_head_bytes = H1_DEFAULT_HEAD_BYTES
	testing.expect_value(t, h1_head_open(c), budget.Error(budget.Allocator_Error.Exhausted))
	testing.expect(t, c._head_block == nil && c._input == nil && c._out == nil, "nothing taken")
	testing.expect_value(t, pool.stats.exhausted, 1)
}

// A test waiter's wake, which only counts.
h1_test_wakes: int

h1_test_waiter :: proc(w: ^budget.Block_Waiter) {
	w^ = {}
	w.wake = proc(user: rawptr) -> bool {
		h1_test_wakes += 1
		return true
	}
}

// A connection that waited for its blocks leaves the queue as soon as it has
// them, however it got them: here two waiters ahead were woken for the two
// blocks, and the connection took them first. Left queued, it would take a
// later block's wake from a connection that still waits.
@(test)
h1_head_acquire_ends_the_wait_however_the_blocks_came :: proc(t: ^testing.T) {
	region := make([]u8, 2 * REQUEST_BLOCK_BYTES + budget.BLOCK_ALIGNMENT)
	defer {
		sanitizer.address_unpoison(region)
		delete(region)
	}
	aligned := mem.align_forward_uint(uint(uintptr(raw_data(region))), budget.BLOCK_ALIGNMENT)
	slots := ([^]u8)(uintptr(aligned))[:2 * REQUEST_BLOCK_BYTES]
	overflow: budget.Block_Overflow
	testing.expect_value(t, budget.block_overflow_init(&overflow, nil, REQUEST_BLOCK_BYTES), budget.Allocator_Error.None)
	pool: budget.Block_Pool
	testing.expect_value(t, budget.block_pool_init_fixed(&pool, nil, REQUEST_BLOCK_BYTES, 0, &overflow), budget.Allocator_Error.None)
	overflow.pools = ([^]budget.Block_Pool)(&pool)[:1]
	c := new(H1_Server)
	defer free(c)
	c._allocator = context.allocator
	c._blocks = &pool
	c._config.max_head_bytes = H1_DEFAULT_HEAD_BYTES
	ahead: [2]budget.Block_Waiter
	for &w in ahead {
		h1_test_waiter(&w)
		testing.expect(t, budget.block_pool_wait(&pool, &w, 2), "queued")
	}
	h1_test_waiter(&c._waiter)
	c._starving = true
	testing.expect(t, budget.block_pool_wait(&pool, &c._waiter, 2), "queued")
	h1_test_wakes = 0
	link, _ := budget.block_slots_thread(slots, REQUEST_BLOCK_BYTES)
	budget.block_overflow_put(&overflow, link, link.next, 2)
	testing.expect_value(t, h1_test_wakes, 2)
	testing.expect(t, c._waiter.queued, "not woken")
	testing.expect_value(t, h1_head_acquire(c), nil)
	testing.expect(t, !c._waiter.queued, "out of the queue")
	testing.expect_value(t, c._waiter.ticket, u64(0))
	testing.expect(t, !c._starving, "no longer waiting")
	testing.expect_value(t, pool.waiting, 0)
	testing.expect(t, c._head_block != nil && c._seed_block != nil, "both blocks")
	h1_head_close(c)
	for &w in ahead do budget.block_pool_wait_end(&pool, &w)
	budget.block_pool_destroy(&pool)
}

// A request that ends while its connection keeps the head block (a request
// pipelined, or read already) hands its arena's first block back to the
// connection, not the pool: the next request, too, has its arena's first
// block before its head is read, however empty the pool.
@(test)
h1_arena_end_keeps_the_seed_beside_a_kept_head_block :: proc(t: ^testing.T) {
	region := make([]u8, 4 * REQUEST_BLOCK_BYTES + budget.BLOCK_ALIGNMENT)
	defer {
		sanitizer.address_unpoison(region)
		delete(region)
	}
	aligned := mem.align_forward_uint(uint(uintptr(raw_data(region))), budget.BLOCK_ALIGNMENT)
	slots := ([^]u8)(uintptr(aligned))[:4 * REQUEST_BLOCK_BYTES]
	pool: budget.Block_Pool
	testing.expect_value(t, budget.block_pool_init_fixed(&pool, slots, REQUEST_BLOCK_BYTES, 4, nil), budget.Allocator_Error.None)
	c := new(H1_Server)
	defer free(c)
	c._allocator = context.allocator
	c._config.blocks = &pool
	c._config.max_head_bytes = H1_DEFAULT_HEAD_BYTES
	testing.expect_value(t, h1_arena_begin(c), nil)
	testing.expect_value(t, h1_head_acquire(c), nil)
	seed := c._seed_block
	testing.expect(t, seed != nil, "taken with the head block")
	h1_request_seed(c)
	testing.expect(t, c._seed_block == nil, "seeded")
	_, allocated := budget.arena_alloc(&c._arena, 100)
	testing.expect_value(t, allocated, nil)
	testing.expect_value(t, budget.block_pool_out(&pool), 2)
	// The request ends; the head block stays for the pipelined next one.
	h1_arena_end(c)
	testing.expect(t, c._seed_block == seed, "the first block kept as the next seed")
	testing.expect_value(t, budget.block_pool_out(&pool), 2)
	testing.expect(t, c._arena.first == nil, "the arena holds none")
	// The next request seeds from it, with the pool's other two taken.
	other: [2][^]u8
	for &block in other do block, _ = budget.block_take(&pool)
	testing.expect_value(t, h1_head_acquire(c), nil)
	h1_request_seed(c)
	testing.expect(t, rawptr(c._arena.first) == rawptr(seed), "the kept block")
	h1_arena_end(c)
	h1_head_close(c)
	testing.expect(t, c._seed_block == nil && c._head_block == nil, "both back")
	for block in other do budget.block_give(&pool, block)
	testing.expect_value(t, budget.block_pool_out(&pool), 0)
	budget.arena_destroy(&c._arena)
	budget.block_pool_destroy(&pool)
}

// Gives c a grown buffers' pool over backing that keeps no spare, as a
// connection with no config.buffers has (h1_arena_begin).
h1_test_buffers :: proc(c: ^H1_Server, pool: ^budget.Block_Pool, backing: mem.Allocator) {
	config := budget.Block_Pool_Config {
		block_bytes = h1_buffer_bytes(H1_DEFAULT_HEAD_BYTES),
		backing     = backing,
	}
	assert(budget.block_pool_init(pool, config) == .None)
	c._buffers = pool
}

// n octets of a slot of c's grown buffers' pool.
h1_test_slot :: proc(c: ^H1_Server, n: int) -> []u8 {
	slot, error := budget.block_take(c._buffers)
	assert(error == nil)
	return slot[:n]
}

// A grown buffer's slot covers the longest head, staging or response head,
// aligned to a block.
@(test)
h1_buffer_bytes_holds_every_grown_buffer :: proc(t: ^testing.T) {
	for head in ([]int{1024, H1_DEFAULT_HEAD_BYTES, http.MAX_RECEIVED_HEADER_SIZE}) {
		bytes := h1_buffer_bytes(head)
		testing.expect(t, bytes >= head, "a head")
		testing.expect(t, bytes >= H1_OUT_BYTES, "a response head")
		testing.expect_value(t, bytes % budget.BLOCK_ALIGNMENT, 0)
		testing.expect(t, bytes - max(head, H1_OUT_BYTES) < budget.BLOCK_ALIGNMENT, "no more")
	}
	config := H1_Server_Config{max_head_bytes = 32 * 1024}
	small: budget.Block_Pool
	small.block_bytes = h1_buffer_bytes(H1_DEFAULT_HEAD_BYTES)
	config.buffers = &small
	_, valid := h1_server_config(config)
	testing.expect(t, !valid, "a pool too small for max_head_bytes")
	config.max_head_bytes = 0
	_, valid = h1_server_config(config)
	testing.expect(t, valid, "the default head fits")
}

// From a fixed pool (the unified Server's h1.buffer) a grown buffer's slot
// is charged by the buffer lease while held under a managed scope, beside
// the head lease's start buffers, and the pool's gauge leaves it out
// meanwhile. With no slot left the buffer is
// refused, .Capacity, with nothing charged or taken (plan 148, 4.4: the
// head is answered 503); given back, the slot is taken again.
@(test)
h1_grown_buffers_from_a_fixed_pool_are_charged_and_refused_at_exhaustion :: proc(t: ^testing.T) {
	scope, created := budget.create_root({bytes = 1 << 20})
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	used :: proc(scope: budget.Scope) -> int {
		view, _ := budget.snapshot(scope)
		return int(view.used.bytes)
	}
	stride := h1_buffer_bytes(H1_DEFAULT_HEAD_BYTES)
	region, allocated := mem.alloc_bytes(stride, budget.BLOCK_ALIGNMENT)
	assert(allocated == nil)
	defer pool_region_free(region)
	gauge: i64
	buffers: budget.Block_Pool
	testing.expect_value(t, budget.block_pool_init_fixed(&buffers, region, stride, 1, nil), budget.Allocator_Error.None)
	buffers.gauge = &gauge
	defer budget.block_pool_destroy(&buffers)

	head := make([]u8, REQUEST_BLOCK_BYTES)
	defer delete(head)
	c := new(H1_Server)
	defer free(c)
	c._self = c
	c._allocator = context.allocator
	c._buffers = &buffers
	c._tree.connection = scope
	c._head_managed = true
	c._config.max_head_bytes = H1_DEFAULT_HEAD_BYTES
	c._head_block = raw_data(head)
	c._input = head[:H1_HEAD_START_BYTES]
	c._out = head[H1_HEAD_START_BYTES:][:H1_OUT_START_BYTES]
	c._used = len(c._input)

	cause, failure, _ := h1_buffer_resize(c, &c._input, H1_DEFAULT_HEAD_BYTES, c._used)
	testing.expect_value(t, cause, nil)
	testing.expect_value(t, failure, nil)
	testing.expect_value(t, len(c._input), H1_DEFAULT_HEAD_BYTES)
	testing.expect_value(t, used(scope), c._head_charged + H1_DEFAULT_HEAD_BYTES)
	testing.expect_value(t, int(gauge), -H1_DEFAULT_HEAD_BYTES)

	cause, failure, _ = h1_buffer_resize(c, &c._out, H1_OUT_BYTES, 0)
	testing.expect_value(t, cause, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, failure, Error(.Capacity))
	testing.expect(t, h1_in_head_block(c, c._out), "the response head kept")
	testing.expect_value(t, used(scope), c._head_charged + H1_DEFAULT_HEAD_BYTES)
	testing.expect_value(t, buffers.stats.exhausted, 1)

	h1_buffer_drop(c, &c._input)
	testing.expect_value(t, used(scope), c._head_charged)
	testing.expect_value(t, int(gauge), 0)
	cause, _, _ = h1_buffer_resize(c, &c._out, H1_OUT_BYTES, 0)
	testing.expect_value(t, cause, nil)
	testing.expect_value(t, used(scope), c._head_charged + H1_OUT_BYTES)
	h1_buffer_drop(c, &c._out)
	testing.expect_value(t, budget.block_pool_out(&buffers), 0)
	testing.expect(t, c._buffer_lease == {}, "the lease released")
	budget.release(&c._head_lease)
}
