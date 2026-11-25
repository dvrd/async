package http3

import "base:runtime"
import "core:fmt"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

// Ledger of every server callback, kept per request, with the invariants of
// the callback contract checked as the callbacks arrive.
W4_Entry :: struct {
	w:                                                         ^W4,
	request:                                                   ^Server_Request,
	id:                                                        u64,
	target:                                                    string,
	sum:                                                       u64,
	calls, releases, nexts, resumes, stream_drops, duplex_drops: int,
	ready, failed:                                             bool,
	stream_set, duplex_set:                                    bool,
	inner_stream:                                              Response_Stream,
	inner_duplex:                                              Duplex_Handler,
	mode:                                                      string,
	step, at:                                                  int,
}
W4 :: struct {
	f:               ^E2E,
	entries:         [dynamic]^W4_Entry,
	depth:           int,
	faults:          [dynamic]string,
	orphan_releases: int,
	trigger:         int, // 1 close, 2 drain; applied by the hook once a /wait request is pending
	fired:           bool,
}

w4_fault :: proc(w: ^W4, format: string, args: ..any) {
	context.allocator = runtime.heap_allocator()
	append(&w.faults, fmt.aprintf(format, ..args))
}
w4_sum :: proc(r: ^Server_Request) -> u64 {
	h := e2e_sum(transmute([]u8)r.method)
	h = e2e_sum(transmute([]u8)r.target, h)
	h = e2e_sum(transmute([]u8)r.authority, h)
	h = e2e_sum(transmute([]u8)r.protocol, h)

	for field in r.headers {
		h = e2e_sum(transmute([]u8)field.name, h)
		h = e2e_sum(transmute([]u8)field.value, h)
	}

	for field in r.trailers {
		h = e2e_sum(transmute([]u8)field.name, h)
		h = e2e_sum(transmute([]u8)field.value, h)
	}

	h = e2e_sum(r.body, h)

	return h
}
w4_find :: proc(w: ^W4, r: ^Server_Request) -> ^W4_Entry {
	for e in w.entries {
		if e.releases == 0 && e.request == r {
			return e
		}
	}

	return nil
}
w4_enter :: proc(w: ^W4, what: string) {
	if w.depth != 0 {
		w4_fault(w, "%s entered re-entrantly (depth %d)", what, w.depth)
	}

	w.depth += 1
}
w4_check :: proc(e: ^W4_Entry, what: string) {
	if e.releases > 0 {
		w4_fault(e.w, "%s: %s after release", e.target, what)
		return
	}

	if e.request.id != e.id || w4_sum(e.request) != e.sum {
		w4_fault(e.w, "%s: request views changed before %s", e.target, what)
	}
}

w4_special_next :: proc(data: rawptr, dst: []u8) -> (int, Stream_Status) {
	e := cast(^W4_Entry)data

	switch e.mode {
	case "over":
		return len(dst) + 1, .Chunk
	case "neg":
		return -1, .Chunk
	case "zero":
		return 0, .Chunk
	case "pendn":
		return 5, .Pending
	}

	total := 3000

	if e.at >= total {
		return 0, .Done
	}

	count := min(len(dst), total - e.at)
	e2e_fill(dst[:count], e.at)
	e.at += count

	return count, .Chunk
}
w4_special_drop :: proc(data: rawptr) {}
w4_special_resume :: proc(data: rawptr, s: ^Connect_Stream) -> Duplex_Status {
	e := cast(^W4_Entry)data

	switch e.mode {
	case "tfail":
		return .Failed
	case "tdone":
		return .Done
	}

	scratch: [512]u8

	for {
		n, status := connect_read(s, scratch[:])

		if status == .End {
			return .Done
		}

		if status == .Pending {
			return .Pending
		}

		if status != .None {
			return .Failed
		}

		_ = n
	}
}
w4_special :: proc(e: ^W4_Entry, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	e.mode = e2e_segment(r.target, 1)
	e.step += 1
	producer := Response_Stream {
		data = e,
		next = w4_special_next,
		drop = w4_special_drop,
	}
	duplex := Duplex_Handler {
		data   = e,
		resume = w4_special_resume,
		drop   = w4_special_drop,
	}
	response.status = 200

	switch e.mode {
	case "badstatus":
		response.status = 99
		response.stream = producer
	case "over", "neg", "zero", "pendn", "ok":
		response.stream = producer
	case "pendstream":
		response.stream = producer

		if e.step <= 3 {
			return .Pending
		}
	case "pendfail":
		response.stream = producer

		if e.step <= 2 {
			return .Pending
		}

		return .Failed
	case "dupnon":
		response.duplex = duplex
		response.body = transmute([]u8)string("x")
	case "refusedup":
		response.status = 403
		response.duplex = duplex
	case "tfail", "tdone", "tread":
		response.duplex = duplex
	case "tpend":
		if e.step <= 3 {
			return .Pending
		}

		response.duplex = duplex
	}

	return .Ready
}

w4_next :: proc(data: rawptr, dst: []u8) -> (int, Stream_Status) {
	context.allocator = runtime.heap_allocator()
	e := cast(^W4_Entry)data
	w4_enter(e.w, "stream.next")
	defer e.w.depth -= 1

	if e.stream_drops > 0 {
		w4_fault(e.w, "%s: stream.next after drop", e.target)
	}

	w4_check(e, "stream.next")
	e.nexts += 1

	return e.inner_stream.next(e.inner_stream.data, dst)
}
w4_drop :: proc(data: rawptr) {
	context.allocator = runtime.heap_allocator()
	e := cast(^W4_Entry)data
	w4_enter(e.w, "stream.drop")
	defer e.w.depth -= 1
	w4_check(e, "stream.drop")
	e.stream_drops += 1

	if e.inner_stream.drop != nil {
		e.inner_stream.drop(e.inner_stream.data)
	}
}
w4_resume :: proc(data: rawptr, s: ^Connect_Stream) -> Duplex_Status {
	context.allocator = runtime.heap_allocator()
	e := cast(^W4_Entry)data
	w4_enter(e.w, "duplex.resume")
	defer e.w.depth -= 1

	if e.duplex_drops > 0 {
		w4_fault(e.w, "%s: duplex.resume after drop", e.target)
	}

	w4_check(e, "duplex.resume")

	if e.releases == 0 && s != e.request.connect {
		w4_fault(e.w, "%s: duplex.resume with a stream that is not the request's", e.target)
	}

	e.resumes += 1

	return e.inner_duplex.resume(e.inner_duplex.data, s)
}
w4_duplex_drop :: proc(data: rawptr) {
	context.allocator = runtime.heap_allocator()
	e := cast(^W4_Entry)data
	w4_enter(e.w, "duplex.drop")
	defer e.w.depth -= 1
	w4_check(e, "duplex.drop")
	e.duplex_drops += 1

	if e.inner_duplex.drop != nil {
		e.inner_duplex.drop(e.inner_duplex.data)
	}
}
w4_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	context.allocator = runtime.heap_allocator()
	w := cast(^W4)user
	w4_enter(w, "on_request")
	defer w.depth -= 1
	e := w4_find(w, r)

	if e == nil {
		e = new(W4_Entry)
		e.w = w
		e.request = r
		e.id = r.id
		e.target = strings.clone(r.target)
		e.sum = w4_sum(r)
		append(&w.entries, e)
	} else {
		w4_check(e, "on_request")

		if e.ready || e.failed {
			w4_fault(w, "%s: on_request after it returned Ready or Failed", e.target)
		}
	}

	e.calls += 1
	status: Response_Status

	if e2e_segment(r.target, 0) == "w4" {
		status = w4_special(e, r, response)
	} else {
		status = e2e_handler(w.f, r, response)
	}

	if (response.stream.next != nil || response.stream.drop != nil) && response.stream.data != rawptr(e) || response.stream.next != nil && response.stream.next != w4_next {
		e.inner_stream = response.stream
		e.stream_set = true
		response.stream = {
			data = e,
			next = w4_next if e.inner_stream.next != nil else nil,
			drop = w4_drop,
		}
	}

	if (response.duplex.resume != nil || response.duplex.drop != nil) && response.duplex.resume != w4_resume {
		e.inner_duplex = response.duplex
		e.duplex_set = true
		response.duplex = {
			data   = e,
			resume = w4_resume if e.inner_duplex.resume != nil else nil,
			drop   = w4_duplex_drop,
		}
	}

	e.ready = status == .Ready
	e.failed = status == .Failed

	return status
}
w4_release :: proc(user: rawptr, r: ^Server_Request) {
	context.allocator = runtime.heap_allocator()
	w := cast(^W4)user
	w4_enter(w, "on_request_release")
	defer w.depth -= 1
	e := w4_find(w, r)

	if e == nil {
		w.orphan_releases += 1
		w4_fault(w, "on_request_release for a request on_request never saw (id %d target %q)", r.id, r.target)
	} else {
		w4_check(e, "on_request_release")
		e.releases += 1
	}

	e2e_release(w.f, r)
}
w4_hook :: proc(f: ^E2E) {
	w := cast(^W4)f.hook_data

	if w.fired || sync.atomic_load(&w.trigger) == 0 {
		return
	}

	for e in w.entries {
		if e.releases == 0 && !e.ready && strings.has_prefix(e.target, "/wait") {
			w.fired = true

			if w.trigger == 1 {
				listener_close(&f.listener)
			} else {
				listener_drain(&f.listener)
			}

			return
		}
	}
}

w4_start :: proc(t: ^testing.T, w: ^W4, f: ^E2E, config: Live_Config = {}) -> bool {
	w.f = f
	c := config
	c.on_request = w4_handler
	c.on_request_user = w
	c.on_request_release = w4_release
	c.enable_connect_protocol = true
	f.hook = w4_hook
	f.hook_data = w

	return e2e_start(t, f, c)
}
// Stops the fixture and checks the ledger: every request released exactly
// once, every producer and duplex handler dropped exactly once.
w4_finish_quiet :: proc(t: ^testing.T, w: ^W4, f: ^E2E, what: string) {
	w4_finish(t, w, f, what, true)
}
w4_finish :: proc(t: ^testing.T, w: ^W4, f: ^E2E, what: string, quiet: bool = false) {
	e2e_stop(f)
	context.allocator = runtime.heap_allocator()

	for e in w.entries {
		if e.releases != 1 {
			w4_fault(w, "%s: on_request called %d times, released %d times", e.target, e.calls, e.releases)
		}

		if e.stream_set && e.stream_drops != 1 {
			w4_fault(w, "%s: producer set (ready %v failed %v), dropped %d times", e.target, e.ready, e.failed, e.stream_drops)
		}

		if e.duplex_set && e.duplex_drops != 1 {
			w4_fault(w, "%s: duplex set (ready %v failed %v), dropped %d times, resumed %d", e.target, e.ready, e.failed, e.duplex_drops, e.resumes)
		}
	}

	for fault in w.faults {
		testing.expectf(t, false, "%s: %s", what, fault)
		delete(fault)
	}

	fmt.printfln("W4 %s: %d requests, %d faults", what, len(w.entries), len(w.faults))

	for e in w.entries {
		if !quiet do fmt.printfln("W4   %s calls %d rel %d next %d sdrop %d resume %d ddrop %d ready %v failed %v", e.target, e.calls, e.releases, e.nexts, e.stream_drops, e.resumes, e.duplex_drops, e.ready, e.failed)
		delete(e.target)
		free(e)
	}

	delete(w.entries)
	delete(w.faults)
}
w4_get :: proc(f: ^E2E, pool: ^Pool, result: ^Client_Result, target: string, budget: time.Duration = 4 * time.Second, method: string = "GET") {
	e2e_exchange(f, pool, {method = method, target = target}, budget, result)
}

W4_Unit :: struct {
	calls, releases: [2]int,
}
w4_unit_handler :: proc(user: rawptr, r: ^Server_Request, _: ^Server_Response) -> Response_Status {
	p := cast(^W4_Unit)user
	p.calls[r.id / 4] += 1
	return .Pending
}
w4_unit_release :: proc(user: rawptr, r: ^Server_Request) {
	p := cast(^W4_Unit)user
	p.releases[r.id / 4] += 1
}

// One request outlives request_timeout in its handler in the step in which a
// second request of the connection became complete. The second is released
// although its handler never ran.
@(test)
w4_release_without_on_request :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	probe: W4_Unit
	s.on_request = w4_unit_handler
	s.on_request_user = &probe
	s.on_request_release = w4_unit_release
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	a := &s.in_streams[0]
	a.used = true
	a.opened = true
	a.msg.class = .Request
	a.dispatched = true
	a.request.method = "GET"
	a.request.target = "/a"
	a.request.deadline = time.time_add(time.now(), time.Second)
	live_send_application(s)
	testing.expect_value(t, probe.calls[0], 1)
	b := &s.in_streams[1]
	b.used = true
	b.id = 4
	b.opened = true
	b.msg.class = .Request
	b.dispatched = true
	// As the request path leaves it: complete, its handler not yet run.
	b.unhandled = true
	b.request.id = 4
	b.request.method = "GET"
	b.request.target = "/b"
	b.request.deadline = time.time_add(time.now(), 30 * time.Second)
	a.request.deadline = time.time_add(time.now(), -time.Second)
	live_send_application(s)
	live_close(s)
	testing.expect_value(t, probe.releases[0], 1)
	testing.expectf(t, probe.calls[1] > 0 || probe.releases[1] == 0, "request b: on_request %d, on_request_release %d", probe.calls[1], probe.releases[1])
}

@(test)
w4_callbacks_normal_and_handler_statuses :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)
	w: W4

	if !w4_start(t, &w, f) {
		return
	}

	pool: Pool
	result := new(Client_Result)
	defer free(result)

	for target in ([]string {
			"/fix/3000",
			"/str/5000/200/t",
			"/pend/5",
			"/fail",
			"/pfail/2000",
			"/w4/ok",
			"/w4/badstatus",
			"/w4/over",
			"/w4/neg",
			"/w4/zero",
			"/w4/pendn",
			"/w4/pendstream",
			"/w4/pendfail",
			"/w4/dupnon",
			"/fix/10",
		}) {
		w4_get(f, &pool, result, target)
		fmt.printfln("W4 %s -> error %v status %d reason %q body %d", target, result.error, result.status, e2e_reason(result), result.body_len)
	}

	w4_get(f, &pool, result, "/str/4000", method = "HEAD")
	testing.expect(t, result.error == .None && result.body_len == 0)
	// Client ends: response cap, sink failure, cancel, deadline.
	e2e_exchange(f, &pool, {method = "GET", target = "/str/200000", max_response_bytes = 1000}, 4 * time.Second, result)
	testing.expect_value(t, result.error, Client_Error.Body_Limit)
	w4_get(f, &pool, result, "/wait/3000", 300 * time.Millisecond)
	testing.expect_value(t, result.error, Client_Error.Deadline)
	w4_get(f, &pool, result, "/slow/100000/40", 300 * time.Millisecond)
	fmt.printfln("W4 slow deadline -> %v", result.error)
	w4_get(f, &pool, result, "/fix/10")
	testing.expect_value(t, result.error, Client_Error.None)
	_ = e2e_settle(f, &pool)
	pool_close(&pool)
	time.sleep(200 * time.Millisecond)
	w4_finish(t, &w, f, "statuses")
}

@(test)
w4_callbacks_tunnels :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)
	w: W4

	if !w4_start(t, &w, f) {
		return
	}

	pool: Pool
	result := new(Client_Result)
	defer free(result)
	tunnel := new(Client_Connect)
	defer free(tunnel)

	for target in ([]string{"/tunnel/echo", "/tunnel/close/100", "/tunnel/reset/100", "/tunnel/refuse", "/w4/refusedup", "/w4/tfail", "/w4/tdone", "/w4/tpend", "/w4/tread"}) {
		tunnel^ = {}
		e := e2e_tunnel_open(f, &pool, target, tunnel)
		fmt.printfln("W4 tunnel %s -> open %v status %d", target, e, tunnel.status)

		if e != .None {
			continue
		}

		r := e2e_tunnel_run(tunnel, 300, 300, true, true, 2 * time.Second)
		fmt.printfln("W4   run sent %d recv %d ended %v error %v read %v write %v", r.sent, r.received, r.ended, r.error, r.read_status, r.write_status)
		client_connect_abort(tunnel)
		client_connect_abort(tunnel)
	}

	// A tunnel the client resets while the handler is reading.
	tunnel^ = {}

	if e2e_tunnel_open(f, &pool, "/tunnel/echo", tunnel) == .None {
		_ = e2e_tunnel_run(tunnel, 100, 100, false, false, 2 * time.Second)
		client_connect_abort(tunnel)
	}

	w4_get(f, &pool, result, "/fix/10")
	testing.expect_value(t, result.error, Client_Error.None)
	// A tunnel open when the pool is closed.
	tunnel^ = {}
	testing.expect_value(t, e2e_tunnel_open(f, &pool, "/tunnel/echo", tunnel), Client_Error.None)
	_ = e2e_tunnel_run(tunnel, 100, 100, false, false, 2 * time.Second)
	pool_close(&pool)
	// Every call on the detached tunnel reports it, none touches the lane.
	buffer: [16]u8
	_, read_status := connect_read(&tunnel.stream, buffer[:])
	_, write_status := connect_write(&tunnel.stream, buffer[:])
	testing.expect_value(t, read_status, Connect_IO_Status.Cancelled)
	testing.expect_value(t, write_status, Connect_IO_Status.Cancelled)
	testing.expect_value(t, connect_finish(&tunnel.stream), Connect_IO_Status.Cancelled)
	connect_reset(&tunnel.stream)
	testing.expect_value(t, client_connect_step(tunnel, time.time_add(time.now(), time.Second)), Client_Error.Cancelled)
	testing.expect_value(t, client_connect_finish(tunnel, time.time_add(time.now(), time.Second)), Client_Error.Cancelled)
	client_connect_abort(tunnel)
	client_connect_detach(tunnel)
	pool_close(&pool)
	time.sleep(300 * time.Millisecond)
	w4_finish(t, &w, f, "tunnels")
}

@(test)
w4_callbacks_listener_close_and_drain :: proc(t: ^testing.T) {
	for mode in 1 ..= 2 {
		f := new(E2E)
		w: W4

		if !w4_start(t, &w, f) {
			free(f)
			return
		}

		pool: Pool
		result := new(Client_Result)
		tunnel := new(Client_Connect)
		testing.expect_value(t, e2e_tunnel_open(f, &pool, "/tunnel/echo", tunnel), Client_Error.None)
		sync.atomic_store(&w.trigger, mode)
		started := time.now()
		w4_get(f, &pool, result, "/wait/600", 1500 * time.Millisecond)
		fmt.printfln("W4 mode %d: in-flight request -> %v status %d reason %q after %v", mode, result.error, result.status, e2e_reason(result), time.since(started))
		step := client_connect_step(tunnel, time.time_add(time.now(), 300 * time.Millisecond))
		buffer: [16]u8
		_, write_status := connect_write(&tunnel.stream, buffer[:])
		fmt.printfln("W4 mode %d: tunnel step %v write %v owner %v", mode, step, write_status, tunnel.owner != nil)
		w4_get(f, &pool, result, "/fix/10", 700 * time.Millisecond)
		fmt.printfln("W4 mode %d: next request -> %v reason %q", mode, result.error, e2e_reason(result))
		client_connect_abort(tunnel)
		pool_close(&pool)
		time.sleep(200 * time.Millisecond)
		w4_finish(t, &w, f, "close" if mode == 1 else "drain")
		free(tunnel)
		free(result)
		free(f)
	}
}

@(test)
w4_callbacks_phases_and_refusals :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)
	w: W4
	config := Live_Config {
		request_timeout = 300 * time.Millisecond,
		max_request_fields = 6,
		request_phases = {
			enabled = true,
			header = time.Second,
			body = time.Second,
			large_body = time.Second,
			response = 300 * time.Millisecond,
			connect_accept = 300 * time.Millisecond,
			connect_close = 300 * time.Millisecond,
			large_body_threshold = 4096,
		},
	}

	if !w4_start(t, &w, f, config) {
		return
	}

	pool: Pool
	result := new(Client_Result)
	defer free(result)
	tunnel := new(Client_Connect)
	defer free(tunnel)
	w4_get(f, &pool, result, "/wait/5000", 3 * time.Second)
	fmt.printfln("W4 phase handler -> %v status %d reason %q", result.error, result.status, e2e_reason(result))
	w4_get(f, &pool, result, "/slow/100000/50", 3 * time.Second)
	fmt.printfln("W4 phase response -> %v status %d reason %q", result.error, result.status, e2e_reason(result))
	fields: [10]Field

	for &field in fields {
		field = {"x-many", "v", false}
	}

	e2e_exchange(f, &pool, {method = "GET", target = "/fix/10", headers = fields[:]}, 3 * time.Second, result)
	fmt.printfln("W4 too many fields -> %v status %d", result.error, result.status)
	testing.expect_value(t, result.status, 431)
	e := e2e_tunnel_open(f, &pool, "/w4/tpend", tunnel)
	fmt.printfln("W4 phase tunnel pend -> %v", e)

	if e == .None {
		// The handler finishes at once; the client never ends its side.
		client_connect_abort(tunnel)
	}

	tunnel^ = {}
	e = e2e_tunnel_open(f, &pool, "/tunnel/close/0", tunnel)

	if e == .None {
		// Connect_Closing expires: the client keeps its direction open.
		until := time.time_add(time.now(), 900 * time.Millisecond)

		for time.diff(time.now(), until) > 0 {
			if client_connect_step(tunnel, until) != .None {
				break
			}
		}

		client_connect_abort(tunnel)
	}

	w4_get(f, &pool, result, "/fix/10")
	testing.expect_value(t, result.error, Client_Error.None)
	_ = e2e_settle(f, &pool)
	pool_close(&pool)
	time.sleep(200 * time.Millisecond)
	w4_finish(t, &w, f, "phases")
}

// Slots are recycled under handlers that still hold their requests: tunnels
// and a pending request stay open while more requests than the connection has
// slots come and go.
@(test)
w4_callbacks_slot_recycling_under_live_handlers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	f := new(E2E)
	defer free(f)
	w: W4

	if !w4_start(t, &w, f) {
		return
	}

	pool: Pool
	testing.expect_value(t, pool_init(&pool, {max_lanes = 1}), Client_Error.None)
	result := new(Client_Result)
	defer free(result)
	tunnels: [3]^Client_Connect

	for &tunnel, index in tunnels {
		tunnel = new(Client_Connect)
		testing.expect_value(t, e2e_tunnel_open(f, &pool, "/tunnel/echo", tunnel), Client_Error.None)
		r := e2e_tunnel_run(tunnel, 100, 100, false, false, 2 * time.Second)
		testing.expectf(t, r.received == 100, "tunnel %d", index)
	}

	failed := 0

	for round in 0 ..< 120 {
		target := "/fix/700"

		switch round % 6 {
		case 1:
			target = "/str/3000/200/t"
		case 2:
			target = "/pend/3"
		case 3:
			target = "/fail"
		case 4:
			target = "/pfail/500"
		case 5:
			target = "/wait/30"
		}

		budget := 3 * time.Second

		if round % 12 == 5 {
			budget = 10 * time.Millisecond
		}

		e2e_exchange(f, &pool, {method = "POST", target = target, body = transmute([]u8)string("some request content")}, budget, result)

		if result.error != .None {
			failed += 1
		}

		if round % 10 == 0 {
			tunnel := tunnels[round / 10 % len(tunnels)]
			r := e2e_tunnel_run(tunnel, 50, 50, false, false, 2 * time.Second, tunnel.stream.id == 0 ? 0 : 0, 0)
			_ = r
		}
	}

	_, alive := e2e_lanes(&pool)
	fmt.printfln("W4 recycling: %d of 120 exchanges failed (40 are meant to), lanes alive %d, handshakes %d", failed, alive, result.handshakes)

	for tunnel in tunnels {
		client_connect_abort(tunnel)
		free(tunnel)
	}

	_ = e2e_settle(f, &pool)
	pool_close(&pool)
	time.sleep(200 * time.Millisecond)
	entries := len(w.entries)
	w4_finish_quiet(t, &w, f, "recycling")
	testing.expect(t, entries >= 100)
}
