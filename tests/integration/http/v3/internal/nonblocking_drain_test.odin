package http3

// A non-blocking lane takes in every datagram waiting on its socket before it
// drives again, and acknowledges them together; it reports more to do when
// its pushed upload ran dry on a step, so its owner can refill it; and a
// pump returns within its span however long its turns take.

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Nb_Trickle :: struct {
	give, at: int,
}

// Hands out give octets, then Pending until the test gives more.
nb_trickle_next :: proc(data: rawptr, dst: []u8) -> (int, Upload_Status) {
	u := cast(^Nb_Trickle)data
	if u.give == 0 {
		return 0, .Pending
	}
	n := min(u.give, len(dst))
	u.give -= n
	u.at += n

	return n, .Data
}

// Steps x until its request is on the wire and a step finds the lane idle.
nb_settle :: proc(x: ^Pool_Exchange, budget: time.Duration = E2E_EXCHANGE_WAIT) -> bool {
	until := time.time_add(time.now(), budget)
	for time.diff(time.now(), until) > 0 {
		done, idle, _ := pool_exchange_step(x)
		if done {
			return false
		}
		if idle && x.client.request_on_wire {
			return true
		}
		if idle {
			time.sleep(time.Millisecond)
		}
	}

	return false
}

// The step that drains the pushed source is not idle: the source is refilled
// by the owner, which runs only after the step returns, and the socket may stay
// silent while it waits.
@(test)
nonblocking_lane_is_not_idle_when_its_upload_ran_dry :: proc(t: ^testing.T) {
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
	source := Nb_Trickle {
		give = 100,
	}
	upload := Upload_Source {
		data           = &source,
		next           = nb_trickle_next,
		content_length = -1,
	}
	request := Client_Request {
		method    = "POST",
		target    = "/echo",
		authority = "synthetic.invalid",
		upload    = &upload,
	}
	x: Pool_Exchange
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	roots := f.roots.roots[:f.roots.count]
	begun := pool_exchange_begin(pool, &x, e2e_endpoint(f), "synthetic.invalid", request, roots, deadline, false, nil)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	defer pool_exchange_end(&x)
	if !testing.expect(t, nb_settle(&x), "the request went out and the lane went idle") {
		return
	}
	testing.expect_value(t, source.at, 100)

	source.give = 2000
	done, idle, error := pool_exchange_step(&x)
	testing.expect(t, !done && error == .None)
	testing.expect_value(t, source.at, 2100)
	testing.expect(t, !idle, "the step that drained the upload is idle")

	// With nothing more given, the lane goes idle again.
	testing.expect(t, nb_settle(&x), "the lane went idle with nothing to send")
}

// Datagrams that wait on the lane's socket are taken in on one pump, and the
// drive that follows acknowledges them together: a drive per datagram sent an
// ACK for each.
@(test)
nonblocking_lane_takes_in_waiting_datagrams_together :: proc(t: ^testing.T) {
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
	request := Client_Request {
		method    = "GET",
		target    = "/fix/1000000",
		authority = "synthetic.invalid",
	}
	x: Pool_Exchange
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	roots := f.roots.roots[:f.roots.count]
	begun := pool_exchange_begin(pool, &x, e2e_endpoint(f), "synthetic.invalid", request, roots, deadline, false, nil)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	defer pool_exchange_end(&x)
	c := x.client
	for !c.request_on_wire && !c.dead {
		done, _, _ := pool_exchange_step(&x)
		if done {
			break
		}
	}
	if !testing.expect(t, c.request_on_wire && !c.dead, "the request went out") {
		return
	}

	// The server's flight waits on the socket: the server has sent at least
	// two more 1-RTT packets than when the request went out (its congestion
	// window allows ten before any ACK), and the client's socket holds them.
	// A fixed 100 ms was not always enough for the server's thread to run.
	// The server's 1-RTT packets so far, and its octets in flight: the client
	// acknowledges nothing until it is pumped again, so what the server sent
	// since only adds to them.
	server_sent :: proc(f: ^E2E) -> (packets: u64, octets: int) {
		sync.lock(&f.lock)
		defer sync.unlock(&f.lock)

		for peer in f.listener.peers {
			if peer != nil && !peer.dead {
				packets = max(packets, peer.transport.model.spaces[2].next_send)
				octets = max(octets, peer.transport.model.bytes_in_flight)
			}
		}

		return
	}

	sent_before, octets_before := server_sent(f)
	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	// Sent is not yet in the client's socket: macOS hands a loopback
	// datagram to the receiving socket from its own input thread, which a
	// loaded host runs late, so the pump below found nothing (0 taken, 1 of
	// 100 at load 300, on develop too). The socket's queue is waited for as
	// well, until it counts as many octets as the server has in flight. The
	// kernel counts each datagram's address and control data with its octets
	// (batch_test_queue_settled), so that does not prove every datagram
	// arrived; it proves more than one did once the flight is two datagrams
	// of hundreds of octets, which is all the pump below needs.
	for time.diff(time.now(), until) > 0 {
		sent, octets := server_sent(f)
		if sent >= sent_before + 2 && batch_test_queued_units(c.socket) >= octets - octets_before {
			break
		}
		time.sleep(time.Millisecond)
	}

	sent_after, octets_after := server_sent(f)
	testing.expectf(t, sent_after >= sent_before + 2, "the server sent %d packets of its flight", sent_after - sent_before)
	testing.expectf(t, batch_test_queued_units(c.socket) >= octets_after - octets_before, "the client's socket holds what the server sent")
	before_in := c.datagrams_in
	before_sent := c.transport.model.spaces[2].next_send
	testing.expect(t, client_pump(c) && !c.dead)
	taken := c.datagrams_in - before_in
	testing.expectf(t, taken > 1, "%d datagrams taken in on one pump", taken)
	testing.expect(t, client_pump(c) && !c.dead)
	acks := c.transport.model.spaces[2].next_send - before_sent
	testing.expectf(t, acks >= 1 && acks < taken, "%d packets sent for %d datagrams taken in", acks, taken)
}

// Sends the lane junk 1-RTT datagrams until stopped: its connection ID, then
// octets that change from one to the next, so each fails authentication only
// once the lane decrypted all of it.
Nb_Flood :: struct {
	to:   net.Endpoint,
	cid:  []u8,
	stop: bool,
	sent: int,
}

nb_flood :: proc(f: ^Nb_Flood) {
	socket, error := net.make_unbound_udp_socket(.IP4)
	if error != nil {
		return
	}
	defer net.close(socket)
	junk: [1200]u8
	junk[0] = 0x41
	copy(junk[1:], f.cid)
	for !sync.atomic_load(&f.stop) {
		junk[len(f.cid) + 1] = u8(f.sent)
		junk[len(f.cid) + 2] = u8(f.sent >> 8)
		if _, send_error := net.send_udp(socket, junk[:], f.to); send_error == nil {
			sync.atomic_add(&f.sent, 1)
		}
	}
}

// A lane under a flood of junk: one pump takes turns for CLIENT_PUMP_SPAN at
// most, not CLIENT_PUMP_TURNS whatever they cost. Its owner checks its clocks between pumps, each check charging
// at most a tick (http.RATE_TICK), so a pump must end well inside one: under
// the address sanitizer the 32 turns took 1.6 s, and the facade's body idle
// bound counted each such pump as one second.
@(test)
nonblocking_lane_pump_ends_within_its_span_under_a_flood :: proc(t: ^testing.T) {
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
	request := Client_Request {
		method    = "GET",
		target    = "/wait/30000",
		authority = "synthetic.invalid",
	}
	x: Pool_Exchange
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	roots := f.roots.roots[:f.roots.count]
	begun := pool_exchange_begin(pool, &x, e2e_endpoint(f), "synthetic.invalid", request, roots, deadline, false, nil)
	if !testing.expectf(t, begun == .None, "begin: %v", begun) {
		return
	}
	defer pool_exchange_end(&x)
	if !testing.expect(t, nb_settle(&x), "the request went out and the lane went idle") {
		return
	}
	c := x.client
	local, endpoint_error := net.bound_endpoint(c.socket)
	assert(endpoint_error == nil)

	flood := new(Nb_Flood)
	defer free(flood)
	flood.to = {net.IP4_Loopback, local.port}
	flood.cid = c.scid[:c.scid_len]
	worker := thread.create_and_start_with_poly_data(flood, nb_flood)
	// The flood is under way: junk waits on the socket.
	waited := time.tick_now()
	for batch_test_queued_units(c.socket) < 64 * 1200 && time.tick_since(waited) < E2E_EXCHANGE_WAIT {
		time.sleep(time.Millisecond)
	}
	testing.expect(t, batch_test_queued_units(c.socket) >= 64 * 1200, "the flood was under way before the pump")
	began := time.tick_now()
	alive, _ := client_pump_once(c)
	took := time.tick_since(began)
	sync.atomic_store(&flood.stop, true)
	thread.join(worker)
	thread.destroy(worker)

	testing.expect(t, alive, "the flooded lane lives")
	// A hang guard: the pump's own bounds are CLIENT_PUMP_SPAN and
	// CLIENT_PUMP_TURNS. A pump that drained until the socket was empty would
	// not end under a flood that never stops; whether junk is left when it
	// ends depends on how fast the flood's thread runs, so that is not asserted.
	testing.expectf(t, took < 30 * time.Second, "one pump took %v (%d junk datagrams sent)", took, flood.sent)
}
