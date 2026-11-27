package http3

// A non-blocking lane takes in every datagram waiting on its socket before it
// drives again, and acknowledges them together; and it reports more to do
// when its pushed upload ran dry on a step, so its owner can refill it.

import "core:testing"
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
nb_settle :: proc(x: ^Pool_Exchange, budget: time.Duration = 5 * time.Second) -> bool {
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
	testing.set_fail_timeout(t, 60 * time.Second)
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
	deadline := time.time_add(time.now(), 10 * time.Second)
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
	testing.set_fail_timeout(t, 60 * time.Second)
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
	deadline := time.time_add(time.now(), 10 * time.Second)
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

	// The server's flight waits on the socket.
	time.sleep(100 * time.Millisecond)
	before_in := c.datagrams_in
	before_sent := c.transport.model.spaces[2].next_send
	testing.expect(t, client_pump(c) && !c.dead)
	taken := c.datagrams_in - before_in
	testing.expectf(t, taken > 1, "%d datagrams taken in on one pump", taken)
	testing.expect(t, client_pump(c) && !c.dead)
	acks := c.transport.model.spaces[2].next_send - before_sent
	testing.expectf(t, acks >= 1 && acks < taken, "%d packets sent for %d datagrams taken in", acks, taken)
}
