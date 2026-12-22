package http3

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/tls"

nb_run :: proc(x: ^Pool_Exchange, budget: time.Duration = E2E_EXCHANGE_WAIT) -> (bool, Client_Error) {
	until := time.time_add(time.now(), budget)
	for time.diff(time.now(), until) > 0 {
		done, idle, error := pool_exchange_step(x)
		if done {
			return true, error
		}
		if idle {
			time.sleep(time.Millisecond)
		}
	}

	return false, .Deadline
}

nb_header :: proc(c: ^Client, name: string) -> string {
	for i := 0; ; i += 1 {
		field, ok := client_response_field(c, i)
		if !ok {
			return ""
		}
		if field.name == name {
			return field.value
		}
	}
}

@(test)
nonblocking_pool_exchanges_without_waiting_and_reuses_its_lane :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)
	if !e2e_start(t, f) {
		return
	}
	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {max_lanes = 2, nonblocking = true}, context.allocator) == .None)
	defer pool_close(pool)
	roots := f.roots.roots[:f.roots.count]
	request := Client_Request {
		method    = "GET",
		target    = "/fix/1000",
		authority = "synthetic.invalid",
	}
	holder := new(int)
	defer free(holder)

	result := new(Client_Result)
	defer free(result)
	e2e_exchange(f, pool, request, result = result)
	testing.expect_value(t, result.error, Client_Error.Invalid_Request)

	x: Pool_Exchange
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	begun := pool_exchange_begin(pool, &x, e2e_endpoint(f), "synthetic.invalid", request, roots, deadline, false, holder)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	c := x.client
	testing.expect(t, c.nonblocking, "the lane is non-blocking")
	socket, have := client_socket(c)
	testing.expect(t, have && socket != {}, "the lane has a socket")
	wait, armed, _ := client_next_wait(c)
	testing.expectf(t, armed && wait <= CLIENT_HANDSHAKE_WAIT, "a handshake waits at most %v: %v", CLIENT_HANDSHAKE_WAIT, wait)
	testing.expect_value(t, x.slot.holds, 1)
	testing.expect(t, x.slot.holder == holder, "the exchange holds its lane")
	testing.expect(t, !pool_lookup(pool, "synthetic.invalid", e2e_endpoint(f).port, request, roots), "a held lane is not looked up")

	started := time.tick_now()
	finished, error := nb_run(&x)
	testing.expectf(t, finished && error == .None, "exchange: %v %v %q", finished, error, string(c.reason_buf[:c.reason_len]))
	status, ready := client_response_status(c)
	testing.expect(t, ready && status == .OK, "status 200")
	testing.expect_value(t, nb_header(c, "x-method"), "GET")
	testing.expect_value(t, c.body_len, 1000)
	testing.expectf(t, time.tick_since(started) < E2E_PROMPT, "took %v", time.tick_since(started))
	slot := x.slot
	pool_exchange_end(&x)
	testing.expect_value(t, slot.holds, 0)
	testing.expect(t, slot.holder == nil, "the lane is released")
	wait, armed, _ = client_next_wait(c)
	testing.expectf(t, armed && wait <= CLIENT_MAX_WAIT, "an adopted lane waits at most %v: %v", CLIENT_MAX_WAIT, wait)

	testing.expect(t, pool_lookup(pool, "synthetic.invalid", e2e_endpoint(f).port, request, roots), "the lane is found again")
	handshakes := c.handshakes
	begun = pool_exchange_begin(pool, &x, {port = e2e_endpoint(f).port}, "synthetic.invalid", request, roots, deadline, true, holder)
	testing.expectf(t, begun == .None && x.client == c, "reused: %v", begun)
	finished, error = nb_run(&x)
	testing.expectf(t, finished && error == .None, "reused exchange: %v %v", finished, error)
	testing.expect_value(t, c.handshakes, handshakes)

	other := new(int)
	defer free(other)
	y: Pool_Exchange
	begun = pool_exchange_begin(pool, &y, e2e_endpoint(f), "synthetic.invalid", request, roots, deadline, false, other)
	testing.expectf(t, begun == .None && y.client != c, "another lane for another holder: %v", begun)
	finished, error = nb_run(&y)
	testing.expectf(t, finished && error == .None, "second lane: %v %v", finished, error)
	pool_exchange_end(&y)
	pool_exchange_end(&x)
}

Nb_Upload :: struct {
	data:   []u8,
	at:     int,
	calls:  int,
	end:    bool,
	fields: [1]Field,
}

nb_upload_next :: proc(data: rawptr, dst: []u8) -> (int, Upload_Status) {
	u := cast(^Nb_Upload)data
	u.calls += 1
	if u.calls % 2 == 0 {
		return 0, .Pending
	}
	if u.at == len(u.data) {
		u.end = true
		return 0, .End
	}
	n := copy(dst, u.data[u.at:min(len(u.data), u.at + 700)])
	u.at += n

	return n, .Data
}

nb_upload_trailers :: proc(data: rawptr) -> []Field {
	u := cast(^Nb_Upload)data
	u.fields[0] = {"x-checked", "yes", false}

	return u.fields[:]
}

@(test)
nonblocking_pool_pushes_an_upload_of_unknown_length :: proc(t: ^testing.T) {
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

	body := make([]u8, 20000)
	defer delete(body)
	e2e_fill(body, 0)
	u := Nb_Upload {
		data = body,
	}
	upload := Upload_Source {
		data           = &u,
		content_length = -1,
		next           = nb_upload_next,
		trailers       = nb_upload_trailers,
	}
	request := Client_Request {
		method    = "POST",
		target    = "/echo",
		authority = "synthetic.invalid",
		upload    = &upload,
	}
	x: Pool_Exchange
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	begun := pool_exchange_begin(pool, &x, e2e_endpoint(f), "synthetic.invalid", request, f.roots.roots[:f.roots.count], deadline, false, nil)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	finished, error := nb_run(&x)
	c := x.client
	testing.expectf(t, finished && error == .None, "exchange: %v %v %q", finished, error, string(c.reason_buf[:c.reason_len]))
	testing.expect(t, u.end, "the source ended")
	testing.expect_value(t, nb_header(c, "x-len"), "20000")
	testing.expect_value(t, f.last_len, 20000)
	testing.expect_value(t, f.last_sum, e2e_sum(body))
	testing.expect_value(t, f.last_trailers, 1)
	pool_exchange_end(&x)

	short := Nb_Upload {
		data = body[:100],
	}
	upload = {
		data           = &short,
		content_length = 200,
		next           = nb_upload_next,
	}
	begun = pool_exchange_begin(pool, &x, e2e_endpoint(f), "synthetic.invalid", request, f.roots.roots[:f.roots.count], deadline, false, nil)
	testing.expectf(t, begun == .None, "begin: %v", begun)
	finished, error = nb_run(&x)
	testing.expectf(t, finished && error == .Source, "a short source: %v %v", finished, error)
	testing.expect(t, !x.client.dead, "the lane lives on")
	pool_exchange_end(&x)
}

@(test)
nonblocking_pool_reuse_only_sends_nothing_for_a_dead_lane :: proc(t: ^testing.T) {
	sink, made := net.make_bound_udp_socket(net.IP4_Any, 0)
	if !testing.expect(t, made == nil, "sink socket") {
		return
	}
	defer net.close(sink)
	assert(net.set_blocking(sink, false) == nil)
	bound, _ := net.bound_endpoint(sink)
	port := bound.port

	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {nonblocking = true}, context.allocator) == .None)
	defer pool_close(pool)
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "sink.invalid",
	}
	slot := &pool.slots[0]
	slot.used = true
	slot.port = port
	slot.origin_len = copy(slot.origin[:], "sink.invalid")
	slot.host_len = copy(slot.host[:], "sink.invalid")
	slot.roots_identity = tls.quic_roots_identity(nil)
	slot.client = new(Client, pool_allocator(pool))
	slot.client.dead = true
	testing.expect(t, !pool_lookup(pool, "sink.invalid", port, request, nil), "a dead lane is not found")

	nothing := net.Endpoint{net.IP4_Any, port}
	deadline := time.time_add(time.now(), 5 * time.Second)
	x: Pool_Exchange
	begun := pool_exchange_begin(pool, &x, nothing, "sink.invalid", request, nil, deadline, true, nil)
	testing.expect_value(t, begun, Client_Error.Capacity)
	testing.expect(t, slot.client.dead && !slot.client.have_socket, "the lane was not restarted")
	marker, marker_error := net.make_unbound_udp_socket(.IP4)
	assert(marker_error == nil)
	defer net.close(marker)
	_, sent := net.send_udp(marker, transmute([]u8)string("marker"), {net.IP4_Loopback, port})
	assert(sent == nil)
	buffer: [2048]u8
	first := 0
	received := net.UDP_Recv_Error.Would_Block
	waited := time.tick_now()
	for received == .Would_Block && time.tick_since(waited) < READ_WAIT {
		first, _, received = net.recv_udp(sink, buffer[:])
		if received == .Would_Block {
			time.sleep(time.Millisecond)
		}
	}
	testing.expectf(t, received == nil && string(buffer[:first]) == "marker", "nothing reached %v before the marker: %v %q", nothing, received, string(buffer[:first]))

	begun = pool_exchange_begin(pool, &x, nothing, "sink.invalid", request, nil, deadline, false, nil)
	if begun == .Network {
		c := slot.client
		testing.expectf(t, string(c.reason_buf[:c.reason_len]) == "send", "the dial failed sending: %q", string(c.reason_buf[:c.reason_len]))
		return
	}
	testing.expect_value(t, begun, Client_Error.None)
	got := net.UDP_Recv_Error.Would_Block
	n := 0
	dialed := time.tick_now()
	for got == .Would_Block && time.tick_since(dialed) < READ_WAIT {
		n, _, got = net.recv_udp(sink, buffer[:])
		if got == .Would_Block {
			time.sleep(time.Millisecond)
		}
	}
	testing.expectf(t, got == nil && n >= 1200, "the dialed address got an Initial: %v %d", got, n)
	pool_exchange_end(&x)
}

@(test)
nonblocking_pool_closes_the_socket_of_a_lane_dead_before_adoption :: proc(t: ^testing.T) {
	sink, made := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	if !testing.expect(t, made == nil, "sink socket") {
		return
	}
	defer net.close(sink)
	bound, _ := net.bound_endpoint(sink)

	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {nonblocking = true}, context.allocator) == .None)
	defer pool_close(pool)
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "sink.invalid",
	}
	deadline := time.time_add(time.now(), 5 * time.Second)
	x: Pool_Exchange
	begun := pool_exchange_begin(pool, &x, bound, "sink.invalid", request, nil, deadline, false, nil)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	lane := x.client
	_, _, _ = pool_exchange_step(&x)
	testing.expect(t, lane.have_socket && !lane.adopted, "the lane waits for its handshake")
	_ = client_fail(lane, .Network, "test")
	pool_exchange_end(&x)

	testing.expect_value(t, pool_maintain(pool, deadline), Client_Error.None)
	testing.expect(t, !lane.have_socket, "the dead lane's socket is closed")
}

@(test)
nonblocking_pool_never_frees_a_lane_under_an_unended_exchange :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)
	if !e2e_start(t, f) {
		return
	}
	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {max_lanes = 1, nonblocking = true}, context.allocator) == .None)
	defer pool_close(pool)
	roots := f.roots.roots[:f.roots.count]
	request := Client_Request {
		method    = "GET",
		target    = "/fix/10",
		authority = "synthetic.invalid",
	}
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	a: Pool_Exchange
	begun := pool_exchange_begin(pool, &a, e2e_endpoint(f), "synthetic.invalid", request, roots, deadline, false, nil)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	finished, error := nb_run(&a)
	if !testing.expectf(t, finished && error == .None, "exchange: %v %v", finished, error) {
		pool_exchange_end(&a)
		return
	}
	lane := a.client
	_ = client_fail(lane, .Network, "test")

	other := request
	other.authority = "other.invalid"
	b: Pool_Exchange
	begun = pool_exchange_begin(pool, &b, e2e_endpoint(f), "other.invalid", other, roots, deadline, false, nil)
	kept := a.slot.client == lane
	testing.expect(t, kept, "the lane under an unended exchange is kept")
	testing.expect_value(t, begun, Client_Error.Capacity)
	if begun == .None {
		pool_exchange_end(&b)
	}
	if !kept {
		a = {}
		return
	}

	pool_exchange_end(&a)
	begun = pool_exchange_begin(pool, &b, e2e_endpoint(f), "other.invalid", other, roots, deadline, false, nil)
	testing.expectf(t, begun == .None, "the released dead lane is recycled: %v", begun)
	if begun == .None {
		pool_exchange_end(&b)
	}
}

nb_never_cancel :: proc(data: rawptr) -> bool {
	return false
}

@(test)
nonblocking_pool_maintain_keeps_an_exchange_deadline_and_cancel :: proc(t: ^testing.T) {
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
		target    = "/wait/5000",
		authority = "synthetic.invalid",
		cancel    = nb_never_cancel,
	}
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	a: Pool_Exchange
	begun := pool_exchange_begin(pool, &a, e2e_endpoint(f), "synthetic.invalid", request, roots, deadline, false, nil)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	defer pool_exchange_end(&a)

	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	for a.phase != EXCHANGE_REQUEST && time.diff(time.now(), until) > 0 {
		done, idle, error := pool_exchange_step(&a)
		if !testing.expectf(t, !done, "the exchange ended early: %v", error) {
			return
		}
		if idle {
			time.sleep(time.Millisecond)
		}
	}
	if !testing.expect(t, a.client.authed && a.client.request_queued, "the request is queued") {
		return
	}

	want := a.client.deadline
	client_begin_shutdown(a.client)
	testing.expect_value(t, pool_maintain(pool, time.time_add(time.now(), time.Minute)), Client_Error.None)
	testing.expect(t, a.client.deadline == want, "the exchange keeps its deadline")
	testing.expect(t, a.client.request.cancel != nil, "the exchange keeps its cancel callback")
}

@(test)
pool_maintain_closes_a_lane_whose_drain_the_peer_never_finishes :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)
	if !e2e_start(t, f) {
		return
	}
	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {max_lanes = 1, nonblocking = true}, context.allocator) == .None)
	defer pool_close(pool)
	roots := f.roots.roots[:f.roots.count]
	request := Client_Request {
		method    = "GET",
		target    = "/fix/10",
		authority = "synthetic.invalid",
	}
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	a: Pool_Exchange
	begun := pool_exchange_begin(pool, &a, e2e_endpoint(f), "synthetic.invalid", request, roots, deadline, false, nil)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	finished, error := nb_run(&a)
	lane := a.client
	pool_exchange_end(&a)
	if !testing.expectf(t, finished && error == .None, "exchange: %v %v", finished, error) {
		return
	}

	sync.atomic_store(&f.stop, true)
	thread.join(f.worker)
	thread.destroy(f.worker)
	f.worker = nil

	client_begin_shutdown(lane)
	testing.expect_value(t, pool_maintain(pool, deadline), Client_Error.None)
	testing.expect(t, !lane.dead && !lane.shutdown.close_started, "the lane waits for the peer inside the patience")
	index, _ := pool_pick(pool, "other.invalid", f.port)
	testing.expect_value(t, index, -1)

	lane.drain_started = time.tick_add(lane.drain_started, -POOL_DRAIN_PATIENCE)
	testing.expect_value(t, pool_maintain(pool, deadline), Client_Error.None)
	testing.expect(t, lane.shutdown.close_started, "a drain past the patience is closed whatever the lane retains")
	testing.expect(t, client_retire_ready(lane), "the closed lane gives its slot back")
	index, _ = pool_pick(pool, "other.invalid", f.port)
	testing.expect_value(t, index, 0)
}
