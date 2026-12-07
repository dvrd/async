package http3

import "core:fmt"
import "core:sync"
import "core:testing"
import "core:time"
import "shared:async/quic"

E2E_Tunnel_Fixture :: struct {
	f:      ^E2E,
	pool:   ^Pool,
	result: ^Client_Result,
}
e2e_tunnel_fixture :: proc(t: ^testing.T, x: ^E2E_Tunnel_Fixture, lanes: int = 1) -> bool {
	x.f = new(E2E)

	if !e2e_start(t, x.f, {enable_connect_protocol = true, max_request_body = 1 << 20}) {
		free(x.f)
		return false
	}

	x.pool = new(Pool)
	assert(pool_init(x.pool, {max_lanes = lanes}, context.allocator) == .None)
	x.result = new(Client_Result)

	return true
}
e2e_tunnel_fixture_end :: proc(x: ^E2E_Tunnel_Fixture) {
	pool_close(x.pool)
	e2e_stop(x.f)
	free(x.result)
	free(x.pool)
	free(x.f)
}
e2e_tunnel_request :: proc(t: ^testing.T, x: ^E2E_Tunnel_Fixture, what: string, size: int = 300) -> bool {
	sink_state := e2e_sink()
	sink := Body_Sink {
		data  = &sink_state,
		write = e2e_sink_write,
	}
	e2e_exchange(x.f, x.pool, {method = "GET", target = fmt.tprintf("/fix/%d", size), body_sink = &sink, max_response_bytes = 1 << 20}, result = x.result)
	ok := testing.expectf(t, x.result.error == .None && x.result.status == 200 && sink_state.bytes == size && sink_state.bad_at < 0, "request %s: %v %q status %d body %d bad at %d", what, x.result.error, e2e_reason(x.result), x.result.status, sink_state.bytes, sink_state.bad_at)
	ok &= testing.expectf(t, x.result.handshakes == 1, "request %s: the lane was replaced (handshakes %d)", what, x.result.handshakes)

	return ok
}

// Scenario 8a: echo in both directions at every size boundary, across the
// 8192-octet tunnel queues, with ordinary requests between.
@(test)
e2e_tunnel_echo_at_size_boundaries :: proc(t: ^testing.T) {
	x: E2E_Tunnel_Fixture

	if !e2e_tunnel_fixture(t, &x) {
		return
	}

	defer e2e_tunnel_fixture_end(&x)
	tunnel := new(Client_Connect)
	defer free(tunnel)
	defer client_connect_abort(tunnel)

	if !testing.expect_value(t, e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", tunnel), Client_Error.None) {
		return
	}

	testing.expect_value(t, tunnel.status, 200)
	position := 0

	for size in ([?]int{1, 255, 256, 257, 1023, 1024, 1025, 4095, 4096, 4097, 8187, 8188, 8189, 8191, 8192, 8193, 16384, 65535, 65536, 65537, 200000}) {
		for chunk in ([?]int{4096, 1, 1000}) {
			if chunk == 1 && size > 2000 {
				continue
			}

			r := e2e_tunnel_run(tunnel, size, size, false, false, E2E_EXCHANGE_WAIT, position, position, chunk)

			if !testing.expectf(t, r.error == .None && r.sent == size && r.received == size && r.bad_at < 0, "echo of %d in chunks of %d: %v sent %d received %d bad at %d (read %v write %v)", size, chunk, r.error, r.sent, r.received, r.bad_at, r.read_status, r.write_status) {
				return
			}

			position += size
		}

		if size == 8193 || size == 65537 {
			e2e_tunnel_request(t, &x, "between echoes", 70000)
		}
	}

	// Echo left unread while an ordinary exchange runs on the lane.
	wrote := 0
	out: [1024]u8

	for wrote < 6000 {
		e2e_fill(out[:], position + wrote)
		n, status := connect_write(&tunnel.stream, out[:min(len(out), 6000 - wrote)])

		if status != .None || n == 0 {
			break
		}

		wrote += n
	}

	testing.expect_value(t, wrote, 6000)
	e2e_tunnel_request(t, &x, "with unread echo", 100000)
	r := e2e_tunnel_run(tunnel, 0, 6000, false, false, E2E_EXCHANGE_WAIT, 0, position)
	testing.expectf(t, r.error == .None && r.received == 6000 && r.bad_at < 0, "unread echo: %v received %d bad at %d", r.error, r.received, r.bad_at)
	position += 6000
	finished := e2e_tunnel_run(tunnel, 0, 0, true, true, E2E_EXCHANGE_WAIT)
	testing.expectf(t, finished.error == .None && finished.ended && finished.received == 0, "close: %v ended %v received %d", finished.error, finished.ended, finished.received)
	client_connect_detach(tunnel)
	e2e_tunnel_request(t, &x, "after the tunnel")
	e2e_expect_idle(t, x.f, x.pool, "after echo")
	testing.expect_value(t, x.f.tunnel_seen, position)
	testing.expect_value(t, x.f.tunnel_drops, 1)
	testing.expect_value(t, x.f.listener.admitted, u64(1))
	testing.expectf(t, x.f.death_count == 0, "the server ended a connection: %v", x.f.deaths[:x.f.death_count])
}

// Scenario 8b: half-close in each direction and reset in each direction.
@(test)
e2e_tunnel_half_close_and_reset_each_way :: proc(t: ^testing.T) {
	x: E2E_Tunnel_Fixture

	if !e2e_tunnel_fixture(t, &x) {
		return
	}

	defer e2e_tunnel_fixture_end(&x)
	tunnel := new(Client_Connect)
	defer free(tunnel)
	defer client_connect_abort(tunnel)
	opened := 0

	// The client ends first; the server answers afterwards and ends.
	for size in ([?]int{0, 1, 1024, 8192, 8193, 70000}) {
		if !testing.expect_value(t, e2e_tunnel_open(x.f, x.pool, "/tunnel/count", tunnel), Client_Error.None) {
			return
		}

		opened += 1
		r := e2e_tunnel_run(tunnel, size, 0, true, true, E2E_EXCHANGE_WAIT)
		testing.expectf(t, r.error == .None && r.ended && r.received == size % 1000 + 1 && r.bad_at < 0, "client half-close after %d: %v ended %v received %d bad at %d (failed %v cancelled %v)", size, r.error, r.ended, r.received, r.bad_at, tunnel.stream.failed, tunnel.stream.cancelled)
		client_connect_detach(tunnel)
		e2e_tunnel_request(t, &x, "after a client half-close")
	}

	e2e_expect_idle(t, x.f, x.pool, "after client half-closes")

	// The server ends first, after echoing; the client then ends.
	for size in ([?]int{0, 1, 1024, 8192, 8193, 70000}) {
		if !testing.expect_value(t, e2e_tunnel_open(x.f, x.pool, fmt.tprintf("/tunnel/close/%d", size), tunnel), Client_Error.None) {
			return
		}

		opened += 1
		r := e2e_tunnel_run(tunnel, size, 0, false, true, E2E_EXCHANGE_WAIT)
		testing.expectf(t, r.error == .None && r.ended && r.received == size && r.bad_at < 0, "server half-close after %d: %v ended %v received %d bad at %d", size, r.error, r.ended, r.received, r.bad_at)
		testing.expect_value(t, client_connect_finish(tunnel, time.time_add(time.now(), E2E_EXCHANGE_WAIT)), Client_Error.None)
		client_connect_detach(tunnel)
		e2e_tunnel_request(t, &x, "after a server half-close")
	}

	e2e_expect_idle(t, x.f, x.pool, "after server half-closes")

	// The server sends without reading and ends.
	for size in ([?]int{1, 8192, 8193, 100000}) {
		if !testing.expect_value(t, e2e_tunnel_open(x.f, x.pool, fmt.tprintf("/tunnel/source/%d", size), tunnel), Client_Error.None) {
			return
		}

		opened += 1
		r := e2e_tunnel_run(tunnel, 0, 0, false, true, E2E_EXCHANGE_WAIT)
		testing.expectf(t, r.error == .None && r.ended && r.received == size && r.bad_at < 0, "server source of %d: %v ended %v received %d bad at %d", size, r.error, r.ended, r.received, r.bad_at)
		testing.expect_value(t, client_connect_finish(tunnel, time.time_add(time.now(), E2E_EXCHANGE_WAIT)), Client_Error.None)
		client_connect_detach(tunnel)
	}

	e2e_tunnel_request(t, &x, "after server sources")
	e2e_expect_idle(t, x.f, x.pool, "after server sources")

	// The server resets after echoing.
	for size in ([?]int{0, 1, 3000, 20000}) {
		reset_open := e2e_tunnel_open(x.f, x.pool, fmt.tprintf("/tunnel/reset/%d", size), tunnel)
		opened += 1

		// A handler that fails at once may have its reset overtake the 200.
		if size == 0 && reset_open == .Cancelled {
			e2e_tunnel_request(t, &x, "after an immediate server reset")
			continue
		}

		if !testing.expect_value(t, reset_open, Client_Error.None) {
			return
		}

		r := e2e_tunnel_run(tunnel, size + 5000, 0, false, true, E2E_EXCHANGE_WAIT)
		// While the client is still writing, the reset surfaces as the failed
		// write (Protocol); otherwise as Cancelled. Either ends only the tunnel.
		testing.expectf(t, !r.timed_out && (r.error == .Cancelled || r.error == .Protocol || r.read_status == .Cancelled || r.write_status == .Cancelled), "server reset after %d: error %v read %v write %v received %d ended %v", size, r.error, r.read_status, r.write_status, r.received, r.ended)
		testing.expectf(t, r.received <= size && r.bad_at < 0 && !r.ended, "server reset after %d: received %d bad at %d ended %v", size, r.received, r.bad_at, r.ended)
		if r.read_status == .Cancelled && !tunnel.stream.failed {
			// The read saw the peer's reset: its code stays on the stream.
			code, reset := tunnel.stream.reset_code.?
			testing.expectf(t, reset && code == u64(Error_Code.H3_Request_Cancelled), "server reset after %d: reset code %v", size, tunnel.stream.reset_code)
		}
		client_connect_abort(tunnel)
		e2e_tunnel_request(t, &x, "after a server reset")
	}

	e2e_expect_idle(t, x.f, x.pool, "after server resets")

	// The client resets, with echo in flight.
	for size in ([?]int{0, 1, 5000, 60000}) {
		if !testing.expect_value(t, e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", tunnel), Client_Error.None) {
			return
		}

		opened += 1
		r := e2e_tunnel_run(tunnel, size, size / 2, false, false, E2E_EXCHANGE_WAIT)
		testing.expectf(t, r.error == .None && r.bad_at < 0, "before a client reset at %d: %v", size, r.error)
		client_connect_abort(tunnel)
		e2e_tunnel_request(t, &x, "after a client reset")
	}

	e2e_expect_idle(t, x.f, x.pool, "after client resets")

	// The server's side of a tunnel keeps the code the client reset it with
	// (H3_REQUEST_INCOMPLETE: not the H3_REQUEST_CANCELLED the server's own
	// reset would carry), as the client's side keeps the server's.
	if !testing.expect_value(t, e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", tunnel), Client_Error.None) {
		return
	}

	opened += 1
	sync.lock(&x.f.lock)
	x.f.tunnel_reset_code = nil
	sync.unlock(&x.f.lock)
	coded := e2e_tunnel_run(tunnel, 5000, 2500, false, false, E2E_EXCHANGE_WAIT)
	testing.expectf(t, coded.error == .None && coded.bad_at < 0, "before a coded client reset: %v", coded.error)
	connect_reset_code(&tunnel.stream, u64(Error_Code.H3_Request_Incomplete))
	client_connect_detach(tunnel)
	e2e_tunnel_request(t, &x, "after a coded client reset")
	e2e_expect_idle(t, x.f, x.pool, "after a coded client reset")
	sync.lock(&x.f.lock)
	testing.expectf(t, x.f.tunnel_reset_code == u64(Error_Code.H3_Request_Incomplete), "the server tunnel's reset code: %v", x.f.tunnel_reset_code)
	sync.unlock(&x.f.lock)

	// A client's reset sends STOP_SENDING and RESET_STREAM with one code, and
	// the STOP_SENDING can arrive in a datagram of its own first: the server
	// ends the tunnel on it, and its code is the one the tunnel keeps. Here
	// the client sends the STOP_SENDING alone, then more tunnel data, whose
	// echo the server can no longer write, and its RESET_STREAM only once the
	// server kept the code.
	if !testing.expect_value(t, e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", tunnel), Client_Error.None) {
		return
	}

	opened += 1
	sync.lock(&x.f.lock)
	x.f.tunnel_reset_code = nil
	sync.unlock(&x.f.lock)
	stopped := e2e_tunnel_run(tunnel, 5000, 2500, false, false, E2E_EXCHANGE_WAIT)
	testing.expectf(t, stopped.error == .None && stopped.bad_at < 0, "before a client STOP_SENDING: %v", stopped.error)
	testing.expect_value(t, quic.stop_sending_with_error(tunnel.stream.transport, tunnel.stream.id, u64(Error_Code.H3_Request_Incomplete)), quic.Connection_Error.None)
	_ = e2e_tunnel_run(tunnel, 1000, 0, false, false, 2 * time.Second, 5000)
	stop_code: Maybe(u64)
	for waited := time.now(); time.since(waited) < 5 * time.Second; {
		e2e_tunnel_request(t, &x, "after a client STOP_SENDING")
		sync.lock(&x.f.lock)
		stop_code = x.f.tunnel_reset_code
		sync.unlock(&x.f.lock)
		if stop_code != nil {
			break
		}
	}
	testing.expectf(t, stop_code == u64(Error_Code.H3_Request_Incomplete), "the server tunnel's code after a STOP_SENDING alone: %v", stop_code)
	connect_reset_code(&tunnel.stream, u64(Error_Code.H3_Request_Incomplete))
	client_connect_detach(tunnel)
	e2e_tunnel_request(t, &x, "after the reset that follows a STOP_SENDING")
	e2e_expect_idle(t, x.f, x.pool, "after a client STOP_SENDING and reset")

	// A tunnel the server refuses.
	refused := e2e_tunnel_open(x.f, x.pool, "/tunnel/refuse", tunnel)
	testing.expect_value(t, refused, Client_Error.Protocol)
	testing.expect_value(t, tunnel.status, 403)
	testing.expect(t, tunnel.owner == nil)
	e2e_tunnel_request(t, &x, "after a refused tunnel")
	e2e_expect_idle(t, x.f, x.pool, "after a refused tunnel")
	sync.lock(&x.f.lock)
	testing.expect_value(t, x.f.tunnel_drops, opened)
	sync.unlock(&x.f.lock)
	testing.expect_value(t, x.f.listener.admitted, u64(1))
	testing.expectf(t, x.f.death_count == 0, "the server ended a connection: %v", x.f.deaths[:x.f.death_count])
}

// Scenario 8c: four tunnels on one lane (the table size), all carrying data
// with ordinary requests between, then a fifth.
@(test)
e2e_four_tunnels_then_a_fifth :: proc(t: ^testing.T) {

	for lanes in ([?]int{1, 2}) {
		x: E2E_Tunnel_Fixture

		if !e2e_tunnel_fixture(t, &x, lanes) {
			return
		}

		tunnels := new([6]Client_Connect)
		positions: [6]int

		for &tunnel, index in tunnels[:4] {
			if !testing.expectf(t, e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", &tunnel) == .None, "tunnel %d did not open", index) {
				break
			}
		}

		testing.expect(t, tunnels[0].owner != nil && tunnels[0].owner == tunnels[3].owner, "four tunnels did not share a lane")

		for round in 0 ..< 3 {
			for &tunnel, index in tunnels[:4] {
				size := 3000 + 2500 * index + 9000 * round
				r := e2e_tunnel_run(&tunnel, size, size, false, false, E2E_EXCHANGE_WAIT, positions[index], positions[index])
				testing.expectf(t, r.error == .None && r.received == size && r.bad_at < 0, "lanes %d round %d tunnel %d: %v received %d of %d bad at %d", lanes, round, index, r.error, r.received, size, r.bad_at)
				positions[index] += size
			}

			e2e_tunnel_request(t, &x, "among four tunnels", 20000)
		}

		started := time.now()
		fifth := e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", &tunnels[4])
		fmt.eprintfln("lanes %d: fifth tunnel: %v after %v (same lane %v)", lanes, fifth, time.since(started), tunnels[4].owner == tunnels[0].owner)

		if lanes == 1 {
			testing.expectf(t, fifth == .Capacity, "a fifth tunnel on a one-lane pool: %v, want Capacity", fifth)
		} else {
			testing.expectf(t, fifth == .None, "a fifth tunnel with a second lane free: %v", fifth)
		}

		testing.expectf(t, time.since(started) < E2E_PROMPT, "the fifth tunnel took %v", time.since(started))

		// The four are unharmed by the fifth.
		for &tunnel, index in tunnels[:4] {
			r := e2e_tunnel_run(&tunnel, 2000, 2000, false, false, E2E_EXCHANGE_WAIT, positions[index], positions[index])
			testing.expectf(t, r.error == .None && r.received == 2000 && r.bad_at < 0, "lanes %d tunnel %d after the fifth: %v received %d bad at %d (cancelled %v)", lanes, index, r.error, r.received, r.bad_at, tunnel.stream.cancelled)
			positions[index] += 2000
		}

		e2e_exchange(x.f, x.pool, {method = "GET", target = "/fix/300"}, result = x.result)
		testing.expectf(t, x.result.error == .None && x.result.body_len == 300, "lanes %d request after the fifth: %v %q", lanes, x.result.error, e2e_reason(x.result))

		// One closes; its place is free for another.
		finished := e2e_tunnel_run(&tunnels[1], 0, 0, true, true, E2E_EXCHANGE_WAIT)
		testing.expectf(t, finished.error == .None && finished.ended, "lanes %d: closing tunnel 1: %v", lanes, finished.error)
		client_connect_detach(&tunnels[1])
		again := e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", &tunnels[5], 3 * time.Second)
		testing.expectf(t, again == .None, "lanes %d: a tunnel after one closed: %v", lanes, again)

		if again == .None {
			r := e2e_tunnel_run(&tunnels[5], 9000, 9000, false, false, E2E_EXCHANGE_WAIT)
			testing.expectf(t, r.error == .None && r.received == 9000 && r.bad_at < 0, "lanes %d replacement tunnel: %v received %d", lanes, r.error, r.received)
		}

		for &tunnel in tunnels {
			client_connect_abort(&tunnel)
		}

		e2e_exchange(x.f, x.pool, {method = "GET", target = "/fix/300"}, result = x.result)
		testing.expectf(t, x.result.error == .None && x.result.body_len == 300, "lanes %d request after all tunnels: %v %q", lanes, x.result.error, e2e_reason(x.result))
		e2e_expect_idle(t, x.f, x.pool, "after four tunnels")
		testing.expectf(t, x.f.death_count == 0, "the server ended a connection: %v", x.f.deaths[:x.f.death_count])
		free(tunnels)
		e2e_tunnel_fixture_end(&x)
	}
}

// A lane that carries only tunnels has no request deadline of its own: while
// it is driven for them, its deadline is a placeholder a second ahead
// (client_connect_lane_timer, client_connect_poll, pool_maintain), set
// before each pass. A pass the host stalls for more than that second, as a
// loaded host does, leaves the placeholder behind. Before, the next turn
// took it for the request deadline and closed the lane ("deadline"), so
// every tunnel on it failed with Deadline (as h3_tunnel_echoes_256_kib_without_polling
// did at 3.5 s under load). The test leaves the lane in that state, the
// placeholder past, and turns it: the lane and its tunnel live on.
@(test)
e2e_tunnel_lane_outlives_a_stalled_pass :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {enable_connect_protocol = true}) {
		return
	}

	defer e2e_stop(f)
	p := new(Pool)
	defer free(p)
	defer pool_close(p)
	testing.expect_value(t, pool_init(p, {max_lanes = 1}), Client_Error.None)
	connect := Client_Request {
		method    = "CONNECT",
		protocol  = "websocket",
		target    = "/tunnel/echo",
		authority = "synthetic.invalid",
	}
	tunnel := new(Client_Connect)
	defer free(tunnel)
	opened := pool_connect_open(p, e2e_endpoint(f), "synthetic.invalid", connect, f.roots.roots[:f.roots.count], time.time_add(time.now(), E2E_EXCHANGE_WAIT), tunnel)
	if !testing.expectf(t, opened == .None, "open: %v", opened) {
		return
	}
	defer client_connect_abort(tunnel)
	first := e2e_tunnel_run(tunnel, 200, 200, false, false)
	testing.expect(t, first.received == 200 && first.bad_at < 0, "the tunnel echoed")

	c := tunnel.owner
	if !testing.expect(t, c != nil && !c.request_queued, "the lane carries the tunnel alone") {
		return
	}
	// The pass that set the placeholder was held past it.
	client_connect_lane_timer(c)
	c.deadline = time.tick_add(time.tick_now(), -time.Millisecond)
	alive := client_pump(c)
	testing.expectf(t, alive && !c.dead, "the lane closed: %s", string(c.reason_buf[:c.reason_len]))
	after := e2e_tunnel_run(tunnel, 200, 200, false, false, sent_base = 200, received_base = 200)
	testing.expect(t, after.received == 200 && after.bad_at < 0, "the tunnel echoes after the stalled pass")
}

// Closes every established connection of the listener cleanly, once one of
// them has sent the FIN of a request stream whole.
e2e_close_after_fin_hook :: proc(f: ^E2E) {
	closed := cast(^bool)f.hook_data
	fin_sent := false

	for c in f.listener.peers {
		p := live_of(c)

		if p == nil || !p.adopted || p.dead {
			continue
		}

		for &b in p.transport.bufs {
			if b.used && b.id & 3 == 0 && b.fin && b.sent >= b.n {
				fin_sent = true
			}
		}
	}

	if !fin_sent {
		return
	}

	for c in f.listener.peers {
		p := live_of(c)

		if p == nil || !p.adopted || p.dead {
			continue
		}

		live_close_notify(p, .H3_No_Error)
		_ = udp_flush(p.socket, &p.pending_output)
	}

	sync.atomic_store(closed, true)
	f.hook = nil
}

// The server ends a tunnel with its FIN, then closes the connection cleanly,
// both before the client turns again (as a draining server does once its FIN
// is acknowledged, and the acknowledgement and the close can meet in one
// client pass): one pass takes in the FIN and the close, and the tunnel
// reports its End, not the close.
@(test)
e2e_tunnel_end_survives_a_clean_close_in_the_same_pass :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	x: E2E_Tunnel_Fixture

	if !e2e_tunnel_fixture(t, &x) {
		return
	}

	defer e2e_tunnel_fixture_end(&x)
	tunnel := new(Client_Connect)
	defer free(tunnel)

	if !testing.expect_value(t, e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", tunnel), Client_Error.None) {
		return
	}

	echoed := e2e_tunnel_run(tunnel, 200, 200, false, false)
	testing.expect(t, echoed.received == 200 && echoed.bad_at < 0, "the tunnel echoed")

	closed := false
	sync.lock(&x.f.lock)
	x.f.hook, x.f.hook_data = e2e_close_after_fin_hook, &closed
	sync.unlock(&x.f.lock)
	finished := client_connect_finish(tunnel, time.time_add(time.now(), E2E_EXCHANGE_WAIT))
	testing.expect_value(t, finished, Client_Error.None)

	// A hang guard: the server's FIN and close follow the client's FIN.
	began := time.tick_now()

	for !sync.atomic_load(&closed) && time.tick_since(began) < E2E_EXCHANGE_WAIT {
		time.sleep(time.Millisecond)
	}

	testing.expect(t, sync.atomic_load(&closed), "the server closed after its FIN")

	ended := e2e_tunnel_run(tunnel, 0, 0, false, true)
	testing.expectf(t, ended.error == .None && ended.ended && ended.received == 0, "the tunnel's end: %v ended %v read %v", ended.error, ended.ended, ended.read_status)
	client_connect_detach(tunnel)
}
