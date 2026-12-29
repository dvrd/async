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
	testing.expect_value(t, resolved.write_timeout, H1_DEFAULT_WRITE_TIMEOUT)
	testing.expect_value(t, H1_DEFAULT_WRITE_TIMEOUT, 60 * time.Second)
	testing.expect_value(t, resolved.request_bytes, H1_DEFAULT_REQUEST_BYTES)
	_, small := h1_server_config({request_bytes = REQUEST_BLOCK_BYTES - 1})
	testing.expect(t, !small, "a request cap below one block")

	large, large_ok := h1_server_config({max_head_bytes = http.MAX_RECEIVED_HEADER_SIZE, max_headers = http.MAX_RECEIVED_HEADERS, max_header_value_bytes = 4096})
	testing.expect(t, large_ok && large.max_head_bytes == 64 * 1024 && large.max_headers == 256)

	inherited, _ := h1_server_config({head_timeout = 2 * time.Second})
	testing.expect_value(t, inherited.idle_timeout, 2 * time.Second)

	testing.expect_value(t, resolved.min_transfer_rate, H1_DEFAULT_MIN_TRANSFER_RATE)
	off, off_ok := h1_server_config({min_transfer_rate = -1})
	testing.expect(t, off_ok, "a negative min_transfer_rate is accepted")
	testing.expect_value(t, off.min_transfer_rate, -1)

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
		line, path: string,
	}
	for sample in ([]Target {
			{"GET /a?b=c HTTP/1.1", "/a?b=c"},
			{"GET /a? HTTP/1.1", "/a?"},
			{"GET http://h/p HTTP/1.1", "/p"},
			{"GET http://h/admin?q HTTP/1.1", "/admin?q"},
			{"GET HTTPS://h:8443 HTTP/1.1", "/"},
			{"GET http://h?q=1 HTTP/1.1", "/?q=1"},
			{"OPTIONS * HTTP/1.1", "*"},
			{"GET //h/p HTTP/1.1", "//h/p"},
		}) {
		head: v1.Request_Head
		testing.expect_value(t, v1.request_line_decode(sample.line, &head), http.HTTP_Status.None)
		path, error := h1_request_target(head.target, context.temp_allocator)
		testing.expect_value(t, error, nil)
		testing.expect_value(t, path, sample.path)
		inside := raw_data(path) >= raw_data(sample.line) && raw_data(path) < raw_data(sample.line[len(sample.line):])
		testing.expectf(t, inside == (head.target != "" && head.target[0] != '?'), "%q: a copy was made", sample.line)
	}
	free_all(context.temp_allocator)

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
		{"HTTP/1.1", {{"Connection", ""}}, false},
		{"HTTP/1.1", {{"Connection", "upgrade,"}}, false},
		{"HTTP/1.1", {{"Connection", " , ,upgrade, ,"}}, false},
		{"HTTP/1.1", {{"Connection", "a b"}}, true},
		{"HTTP/1.1", {{"Connection", "jndi{ldap127"}}, true},
		{"HTTP/1.1", {{"Connection", ",close,"}}, true},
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
	testing.expect_value(t, h1_request_upgrade("HTTP/1.0", offered), "")
}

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

	testing.expect(t, any_thread_enter(&p.c._gate))
	destroyer := thread.create_and_start_with_poly_data(p, proc(p: ^Probe) {
		h1_server_destroy(&p.c)
		sync.atomic_store(&p.destroyed, true)
	})
	for start := time.tick_now(); !sync.atomic_load(&p.c._gate.closed) && time.tick_since(start) < 2 * time.Second; {
	}
	testing.expect(t, sync.atomic_load(&p.c._gate.closed), "destroy did not reach the gate")
	time.sleep(GATE_OBSERVATION)
	testing.expect(t, !sync.atomic_load(&p.destroyed), "the destroy waited for the read in progress")
	testing.expect_value(t, p.c._stats.requests, u64(3))
	any_thread_leave(&p.c._gate)
	thread.join(destroyer)
	thread.destroy(destroyer)
	testing.expect(t, sync.atomic_load(&p.destroyed))
	testing.expect_value(t, h1_server_stats(&p.c), H1_Server_Stats{})
}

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
		h1_test_arena(c)
		defer h1_server_free(c)
		stream: Stream
		c._stream = &stream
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
			testing.expect_value(t, exchange_respond(&x, {status = .Content_Too_Large, content_length = 0}), nil)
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
			h1_unanswer(c)
			exchange_destroy(&x)
		}
	}

	c := new(H1_Server)
	defer free(c)
	stream: Stream
	c._self, c._stream = c, &stream
	c._out = make([]u8, http.MAX_HEADER_SIZE + len(interim))
	defer delete(c._out)
	c._phase = .Request
	c._continue = true
	h1_answer(c, .Request_Timeout, .Deadline_Exceeded, .Deadline_Failed)
	testing.expect(t, strings.has_prefix(string(c._out[:c._out_used]), "HTTP/1.1 408"))
}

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

@(test)
h1_server_stop_reaches_an_answer_that_is_still_leaving :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	tls := Stream_TLS{write_started = true}
	stream := Stream{kind = .TLS_Server, _tls = &tls}
	c := new(H1_Server)
	defer free(c)
	c._self, c._runtime, c._stream = c, &r, &stream
	c._phase, c._handler_done, c._response_done = .Request, true, true
	h1_server_shutdown(c, deadline_after(&r, time.Second))
	testing.expect(t, !h1_server_stop_passed(c), "stopped before its deadline")
	r.started._nsec -= i64(2 * time.Second)
	testing.expect(t, h1_server_stop_passed(c), "the end of an answer outlasts the deadline")
	tls.write_done = true
	testing.expect(t, !h1_server_stop_passed(c), "a request that ended was stopped")
}

@(test)
h1_a_connection_over_its_share_has_a_second_to_finish :: proc(t: ^testing.T) {
	BLOCKS :: 160
	HELD :: 24
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	region, allocated := mem.alloc_bytes(BLOCKS * REQUEST_BLOCK_BYTES, budget.BLOCK_ALIGNMENT)
	assert(allocated == nil)
	defer pool_region_free(region)
	pool: budget.Block_Pool
	assert(budget.block_pool_init_fixed(&pool, region, REQUEST_BLOCK_BYTES, BLOCKS, nil) == .None)
	defer budget.block_pool_destroy(&pool)
	c := new(H1_Server)
	defer free(c)
	c._runtime, c._config.blocks = &r, &pool
	h1_test_arena(c)
	defer h1_server_free(c)
	others: budget.Arena
	assert(budget.arena_init(&others, &pool) == .None)
	defer budget.arena_destroy(&others)

	take :: proc(arena: ^budget.Arena, count: int) {
		for _ in 0 ..< count {
			_, failed := budget.arena_alloc(arena, 4000)
			assert(failed == nil)
		}
	}

	take(&c._arena, HELD)
	testing.expect_value(t, c._tally.blocks, HELD)
	testing.expect(t, !h1_server_over_share(c), "there is memory enough for all")
	most := budget.block_tally_left(&pool) - HELD
	take(&others, most)
	testing.expect(t, !h1_server_over_share(c), "as much is left as it holds")
	testing.expect_value(t, c._over_until, Deadline{})

	take(&others, 1)
	testing.expect(t, !h1_server_over_share(c), "it has a second to finish")
	r.started._nsec -= i64(H1_FIT_PERIOD) - i64(time.Millisecond)
	testing.expect(t, !h1_server_over_share(c), "its second is not over yet")
	r.started._nsec -= i64(time.Millisecond)
	testing.expect(t, h1_server_over_share(c), "it kept more than is left")

	budget.arena_clear(&others)
	testing.expect(t, !h1_server_over_share(c), "there is memory again")
	take(&others, most + 1)
	testing.expect(t, !h1_server_over_share(c), "its second began before it held too much")
	r.started._nsec -= i64(H1_FIT_PERIOD)
	testing.expect(t, h1_server_over_share(c))

	budget.arena_clear(&c._arena)
	take(&c._arena, budget.BLOCK_TALLY_KEPT.blocks)
	take(&others, budget.block_pool_reach(&pool))
	testing.expect(t, !h1_server_over_share(c))
	r.started._nsec -= i64(H1_FIT_PERIOD)
	testing.expect(t, !h1_server_over_share(c), "nobody takes its guaranteed part")
}

@(test)
h1_a_connection_that_holds_much_looks_again_every_second :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	c := new(H1_Server)
	defer free(c)
	c._self, c._runtime = c, &r
	kept := budget.BLOCK_TALLY_KEPT
	soon, late := deadline_after(&r, 0), deadline_after(&r, time.Hour)

	for tally in ([4]budget.Block_Tally{ kept, {}, { blocks = kept.blocks + 1 }, { large = kept.large + 1 } }) {
		c._tally = tally
		testing.expect_value(t, h1_server_wake(c, soon), soon)

		if !budget.block_tally_above_kept(tally) {
			testing.expect_value(t, h1_server_wake(c, {}), Deadline{})
			testing.expect_value(t, h1_server_wake(c, late), late)
			continue
		}

		for deadline in ([2]Deadline{ {}, late }) {
			least := deadline_after(&r, H1_FIT_PERIOD)
			wake := h1_server_wake(c, deadline)
			most := deadline_after(&r, H1_FIT_PERIOD)
			testing.expectf(t, least.at <= wake.at && wake.at <= most.at, "%v: not a second ahead", tally)
			testing.expect_value(t, wake.epoch, least.epoch)
		}
	}

	c._tally = {}
	c._phase = .Request
	h1_server_shutdown(c, soon)
	testing.expect_value(t, h1_server_wake(c, {}), soon)
	testing.expect_value(t, h1_server_wake(c, late), soon)
	c._phase = .Head
	testing.expect_value(t, h1_server_wake(c, late), late)
}

@(test)
h1_server_limits_the_time_the_end_of_an_answer_takes :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	tls := Stream_TLS{write_started = true}
	stream := Stream{kind = .TLS_Server, _tls = &tls}
	c := new(H1_Server)
	defer free(c)
	c._self, c._runtime, c._stream = c, &r, &stream
	c._phase, c._handler_done, c._response_done = .Request, true, true
	c._config.write_timeout, c._config.min_transfer_rate = 3 * time.Second, 500
	h1_write_begin(c)

	for second in 1 ..= 3 {
		c._error = nil
		h1_request_end(c)
		testing.expectf(t, error_is(c._error, .Not_Initialized), "second %d did not wait: %v", second, c._error)
		r.started._nsec -= i64(time.Second)
	}
	c._error = nil
	h1_request_end(c)
	testing.expect_value(t, c._error, Error(.Deadline_Exceeded))
	testing.expect_value(t, c._requests, 0)
}

@(test)
h1_respond_upgrade_needs_an_open_upgrade_request :: proc(t: ^testing.T) {
	for case_ in ([]enum {
			After_Response,
			No_Upgrade_Asked,
		}{.After_Response, .No_Upgrade_Asked}) {
		c := new(H1_Server)
		defer free(c)
		h1_test_arena(c)
		defer h1_server_free(c)
		stream: Stream
		c._stream = &stream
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
			testing.expect_value(t, exchange_respond(&x, {status = .OK, content_length = 0}), nil)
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
			h1_unanswer(c)
			exchange_destroy(&x)
		}
	}
}

h1_test_arena :: proc(c: ^H1_Server) {
	c._backing = context.allocator
	assert(h1_arena_begin(c) == nil)
}

h1_test_submit :: proc(x: ^Exchange_Body, body: string) {
	chunk, copied := owned.copy_bounded(transmute([]u8)body, len(body))
	assert(copied == nil)
	assert(exchange_submit(x, &chunk) == .Accepted)
}

@(test)
h1_respond_abandon_drops_the_exchange :: proc(t: ^testing.T) {
	c := new(H1_Server)
	defer free(c)
	h1_test_arena(c)
	defer h1_server_free(c)
	stream: Stream
	c._stream = &stream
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
	testing.expect_value(t, exchange_respond(&x, {status = .OK, content_length = 100}), nil)
	testing.expect_value(t, h1_respond(c, &x), nil)
	h1_test_submit(&x, "hello")
	testing.expect(t, h1_response_take(c, &x), "the body was announced")
	testing.expect_value(t, c._sending, 5)
	testing.expect_value(t, c._tally.blocks, 2)
	testing.expect_value(t, h1_respond(c, &x), Error(.Wrong_Phase))
	testing.expect_value(t, h1_respond_abandon(c), nil)
	testing.expect(t, c._exchange == nil, "the connection let go of the exchange")
	testing.expect(t, c._store == nil && c._sending == 0, "the connection let go of the body bytes")
	testing.expect_value(t, c._tally.blocks, 1)
	testing.expect(t, c._out_at == 0 && c._out_used == 0, "nothing of the response is left to write")
	testing.expect_value(t, h1_respond_abandon(c), Error(.Wrong_Phase))
}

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
	testing.expect_value(t, exchange_respond(&x, {status = .OK, headers = {{"x-big", value}}, content_length = 0}), nil)
	testing.expect_value(t, h1_respond(c, &x), Error(.Capacity))
	testing.expect(t, !c._responded && c._exchange == nil, "nothing was committed")
	testing.expect(t, c._out_used == 0, "nothing is left to write")
}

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
		blocks: budget.Block_Pool
		pool := budget.Block_Pool_Config{block_bytes = REQUEST_BLOCK_BYTES, keep = 1, backing = context.allocator}
		assert(budget.block_pool_init(&blocks, pool) == .None)
		defer budget.block_pool_destroy(&blocks)
		assert(budget.arena_init(&c._arena, &blocks) == .None)
		defer budget.arena_destroy(&c._arena)
		stream: Stream
		c._stream = &stream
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
		testing.expect_value(t, exchange_respond(&x, {status = .OK, headers = test.headers, content_length = 0}), nil)
		testing.expect_value(t, h1_respond(c, &x), nil)
		testing.expect_value(t, len(c._out), test.size)
		wire := string(c._out[:c._out_used])
		testing.expectf(t, strings.has_prefix(wire, "HTTP/1.1 200 OK\r\n"), "%q", wire[:min(len(wire), 64)])
		testing.expect(t, strings.has_suffix(wire, "\r\n\r\n"))
		testing.expect_value(t, strings.contains(wire, value), len(test.headers) > 0)
		h1_unanswer(c)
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
	testing.expect_value(t, exchange_respond(&x, {status = .OK, headers = {{"x-big", value}}, content_length = 0}), nil)
	testing.expect_value(t, h1_respond(c, &x), Error(mem.Allocator_Error.Out_Of_Memory))
	testing.expect(t, !c._responded && c._exchange == nil, "nothing was committed")
	testing.expect_value(t, len(c._out), H1_OUT_START_BYTES)
}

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
	mem.zero(block, REQUEST_BLOCK_BYTES)
	request := "GET /secret HTTP/1.1\r\nAuthorization: Bearer s3cr3t\r\n\r\n"
	c._used = copy(c._input, request)
	c._out_used = copy(c._out, "HTTP/1.1 200 OK\r\nSet-Cookie: session=1\r\n\r\n")
	c._at, c._out_at = c._used, c._out_used
	block[REQUEST_BLOCK_BYTES - 1] = 0x5a
	h1_head_close(c)
	testing.expect_value(t, budget.block_pool_out(&pool), 0)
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

h1_test_bind :: proc(c: ^H1_Server, x: ^Exchange_Body) {
	store, refused := exchange_store_make(x, &c._arena)
	assert(refused == nil)
	c._exchange, c._store = x, store
	exchange_bind(x, store)
}

@(test)
h1_response_take_frames_what_waits_behind_the_head :: proc(t: ^testing.T) {
	c := new(H1_Server)
	defer free(c)
	h1_test_arena(c)
	defer h1_server_free(c)
	stream: Stream
	c._stream = &stream
	c._out = make([]u8, 32)
	defer delete(c._out)
	c._chunked, c._body_allowed = true, true

	x: Exchange_Body
	testing.expect_value(t, exchange_init(&x, .GET), nil)
	defer exchange_destroy(&x)
	testing.expect_value(t, exchange_respond(&x, {status = .OK, content_length = -1}), nil)
	h1_test_submit(&x, "hello")
	h1_test_bind(c, &x)
	defer h1_unanswer(c)
	h1_test_submit(&x, " world")

	c._out_at, c._out_used = 4, 20
	testing.expect(t, !h1_response_take(c, &x), "nothing taken without room for the size line")
	testing.expect(t, c._sending == 0 && c._out_used == 20)

	c._out_used = 8
	testing.expect(t, h1_response_take(c, &x))
	testing.expect_value(t, string(c._out[8:c._out_used]), "b\r\n")
	testing.expect_value(t, c._sending, 11)

	h1_test_submit(&x, "!")
	parts: [8][]u8
	testing.expect_value(t, h1_output_parts(c, parts[:]), 3)
	testing.expect_value(t, string(parts[1]), "hello")
	testing.expect_value(t, string(parts[2]), " world")
	h1_output_advance(c, len(parts[0]) + 8)
	testing.expect(t, c._out_at == c._out_used && c._sending == 3)
	testing.expect_value(t, h1_output_parts(c, parts[:]), 1)
	testing.expect_value(t, string(parts[0]), "rld")
	h1_output_advance(c, 3)
	testing.expect(t, c._sending == 0 && c._store.waits == 1, "the later octet needs its own line")

	testing.expect_value(t, exchange_finish(&x), nil)
	c._out_at, c._out_used = 0, 0
	testing.expect(t, h1_response_take(c, &x) && !c._terminal)
	testing.expect_value(t, string(c._out[:c._out_used]), "1\r\n")
	h1_output_advance(c, c._out_used + 1)
	c._out_at, c._out_used = 0, 0
	testing.expect(t, h1_response_take(c, &x) && c._terminal)
	testing.expect_value(t, string(c._out[:c._out_used]), "0\r\n\r\n")
}

@(test)
h1_output_parts_gathers_what_one_write_can_take :: proc(t: ^testing.T) {
	Case :: struct {
		kind:   Stream_Kind,
		octets: int,
	}
	BODY :: 2 * STREAM_TLS_WRITE_BYTES
	HEAD :: 20

	for expected in ([2]Case{{.TCP, HEAD + BODY}, {.TLS_Server, STREAM_TLS_WRITE_BYTES}}) {
		c := new(H1_Server)
		defer free(c)
		h1_test_arena(c)
		defer h1_server_free(c)
		c._out = make([]u8, HEAD)
		defer delete(c._out)
		c._out_used = HEAD
		stream := Stream{kind = expected.kind}
		c._stream = &stream
		body := make([]u8, BODY)
		defer delete(body)
		stored: budget.Error
		c._pieces, stored = budget.arena_store(&c._arena, body)
		testing.expect_value(t, stored, nil)
		parts: [WRITE_PARTS_MAX][]u8
		octets := 0
		for part in parts[:h1_output_parts(c, parts[:])] do octets += len(part)
		testing.expect_value(t, octets, expected.octets)
	}
}

@(test)
h1_response_take_drops_a_body_the_answer_may_not_have :: proc(t: ^testing.T) {
	c := new(H1_Server)
	defer free(c)
	h1_test_arena(c)
	defer h1_server_free(c)
	stream: Stream
	c._stream = &stream
	c._out = make([]u8, 32)
	defer delete(c._out)

	x: Exchange_Body
	testing.expect_value(t, exchange_init(&x, .GET), nil)
	defer exchange_destroy(&x)
	testing.expect_value(t, exchange_respond(&x, {status = .OK, content_length = 5}), nil)
	h1_test_submit(&x, "hello")
	h1_test_bind(c, &x)
	defer h1_unanswer(c)
	testing.expect(t, h1_response_take(c, &x), "the handler has room again")
	testing.expect(t, c._sending == 0 && c._store.held == 0, "the octets were dropped")
	parts: [2][]u8
	testing.expect_value(t, h1_output_parts(c, parts[:]), 0)
	exchange_store_heard(c._store)
	testing.expect(t, !h1_response_take(c, &x), "nothing moved since")
}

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
		testing.expect(t, c._own_blocks != nil && c._blocks == c._own_blocks)
		shared := limits == {}
		testing.expect_value(t, c._arena.pool != nil, shared)
		for _ in 0 ..< 3 {
			assert(h1_request_arena(&c) == .None)
			c._request_live = true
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
	stale := h1_request_storage_allocator(&c)
	testing.expect(t, !budget.managed(c._tree.operation))
	testing.expect_value(t, c._tree.binding._state, nil)
	_, refused := mem.alloc(16, allocator = stale)
	testing.expect_value(t, refused, mem.Allocator_Error.Out_Of_Memory)
	assert(h1_request_arena(&c) == .None)
	c._request_live = true
	testing.expect(t, budget.is_managed_allocator(h1_request_storage_allocator(&c)))
	h1_arena_end(&c)
	c._request_live, c._request_allocator = false, {}
	budget.scope_tree_close_operation(&c._tree)
	h1_server_free(&c)
}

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
	sanitizer.address_unpoison(block[:REQUEST_BLOCK_BYTES])
	left := 0
	for i in size_of(budget.Block_Link) ..< REQUEST_BLOCK_BYTES {
		left += int(block[i] != 0)
	}
	testing.expect_value(t, left, 0)
}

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

h1_test_wakes: int

h1_test_waiter :: proc(w: ^budget.Block_Waiter) {
	w^ = {}
	w.wake = proc(user: rawptr) -> bool {
		h1_test_wakes += 1
		return true
	}
}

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
	h1_arena_end(c)
	testing.expect(t, c._seed_block == seed, "the first block kept as the next seed")
	testing.expect_value(t, budget.block_pool_out(&pool), 2)
	testing.expect(t, c._arena.first == nil, "the arena holds none")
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
	budget.block_pool_release(&c._own_buffers, c._backing)
	budget.block_pool_destroy(&pool)
}

h1_test_buffers :: proc(c: ^H1_Server, pool: ^budget.Block_Pool, backing: mem.Allocator) {
	config := budget.Block_Pool_Config {
		block_bytes = h1_buffer_bytes(H1_DEFAULT_HEAD_BYTES),
		backing     = backing,
	}
	assert(budget.block_pool_init(pool, config) == .None)
	c._buffers = pool
}

h1_test_slot :: proc(c: ^H1_Server, n: int) -> []u8 {
	slot, error := budget.block_take(c._buffers)
	assert(error == nil)
	return slot[:n]
}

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

@(test)
h1_cut_answer_looks_whole_only_if_the_connection_ends_it :: proc(t: ^testing.T) {
	tls: Stream_TLS
	stream := Stream{kind = .TLS_Server, _tls = &tls}
	c := H1_Server{_stream = &stream}
	testing.expect(t, !h1_cut_answer_looks_whole(&c), "a length or the last chunk tells the end")
	c._until_close = true
	testing.expect(t, h1_cut_answer_looks_whole(&c), "the handler has more to send")
	c._response_done = true
	testing.expect(t, !h1_cut_answer_looks_whole(&c), "all of it left")
	tls.write_started = true
	testing.expect(t, h1_cut_answer_looks_whole(&c), "its last octets still wait")
}

@(test)
h1_server_cuts_a_silent_client_sooner_while_the_server_is_pressed :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	Case :: struct {
		pressed_from, took, cut: int,
	}

	for the_case in ([]Case{{1000, 0, 60}, {0, 0, 5}, {3, 0, 5}, {20, 0, 20}, {0, 100, 7}, {1000, 2000, 0}, {0, 2000, 0}}) {
		tls := Stream_TLS{write_started = true}
		stream := Stream{kind = .TLS_Server, _tls = &tls}
		c := new(H1_Server)
		defer free(c)
		config, valid := h1_server_config({pressed = proc(user: rawptr) -> bool { return (cast(^bool)user)^ }})
		testing.expect(t, valid)
		pressed := false
		c._self, c._runtime, c._stream, c._config, c._user = c, &r, &stream, config, &pressed
		h1_write_begin(c)
		cut := 0

		for second in 1 ..= 100 {
			pressed = second >= the_case.pressed_from
			_ = h1_transfer_wait(c, &c._write, h1_transfer_rate(c, c._write_rate))
			r.started._nsec -= i64(time.Second)
			stream._sent += the_case.took
			h1_transfer_resume(c, &c._write)
			if h1_write_refused(c, .Pending) != .Pending {
				cut = second
				break
			}
		}

		testing.expectf(t, cut == the_case.cut, "%v: cut in second %d", the_case, cut)
	}
}

@(test)
h1_server_write_limit_counts_what_the_socket_took :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	tls := Stream_TLS{write_started = true}
	stream := Stream{kind = .TLS_Server, _tls = &tls}
	c := new(H1_Server)
	defer free(c)
	c._self, c._runtime, c._stream = c, &r, &stream
	c._config.write_timeout, c._config.min_transfer_rate = 3 * time.Second, 500
	second :: proc(c: ^H1_Server, took: int) -> Error {
		_ = h1_transfer_wait(c, &c._write, h1_transfer_rate(c, c._write_rate))
		c._runtime.started._nsec -= i64(time.Second)
		c._stream._sent += took
		h1_transfer_resume(c, &c._write)
		return h1_write_refused(c, .Pending)
	}
	until_refused :: proc(c: ^H1_Server, took: int) -> int {
		for count in 1 ..= 100 {
			if second(c, took) != .Pending do return count
		}
		return 0
	}

	h1_write_begin(c)
	for i in 0 ..< 100 {
		if !testing.expect_value(t, second(c, 2000 if i % 2 == 1 else 0), Error(.Pending)) do break
	}
	testing.expect_value(t, until_refused(c, 0), 3)

	h1_write_begin(c)
	slow := until_refused(c, 100)
	testing.expectf(t, slow == 4, "100 octets a second lasted %d s", slow)

	stream._sent += 1 << 20
	h1_write_begin(c)
	testing.expect_value(t, until_refused(c, 0), 3)
}
