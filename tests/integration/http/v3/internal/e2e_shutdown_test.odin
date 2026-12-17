package http3

import "shared:async/quic"
import "core:fmt"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:time"

E2E_Shutdown_Mode :: enum {
	Peer_Goaway,
	Listener_Drain,
}
E2E_Shutdown_Hook :: struct {
	mode:      E2E_Shutdown_Mode,
	at_calls:  int,
	armed:     bool,
	fired:     bool,
}
e2e_shutdown_hook :: proc(f: ^E2E) {
	h := cast(^E2E_Shutdown_Hook)f.hook_data

	if h == nil || !h.armed || h.fired || f.calls < h.at_calls {
		return
	}

	h.fired = true

	switch h.mode {
	case .Peer_Goaway:
		for c in f.listener.peers {
			if peer := live_of(c); peer != nil {
				_ = live_begin_shutdown(peer)
			}
		}
	case .Listener_Drain:
		listener_drain(&f.listener)
	}
}

e2e_shutdown_holds :: proc(peer: ^Live) -> bool {
	return !peer.dead && peer.transport.phase != .Draining && peer.transport.phase != .Closed
}
e2e_shutdown_held :: proc(s: ^Server) -> int {
	count := 0

	for c in s.peers {
		if peer := live_of(c); peer != nil && e2e_shutdown_holds(peer) {
			count += 1
		}
	}

	return count
}

e2e_shutdown_case :: proc(t: ^testing.T, mode: E2E_Shutdown_Mode, in_flight: bool) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {max_request_body = 1 << 20}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	what := fmt.tprintf("%v in_flight %v", mode, in_flight)
	e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)

	if !testing.expectf(t, result.error == .None, "%s: warm-up %v", what, result.error) {
		return
	}

	hook := E2E_Shutdown_Hook {
		mode     = mode,
		at_calls = 2,
	}
	sync.lock(&f.lock)
	f.hook = e2e_shutdown_hook
	f.hook_data = &hook

	if in_flight {
		hook.armed = true
	} else {
		hook.at_calls = 0
		hook.armed = true
	}

	sync.unlock(&f.lock)
	started := time.now()

	if in_flight {
		sink_state := e2e_sink()
		sink := Body_Sink {
			data  = &sink_state,
			write = e2e_sink_write,
		}
		e2e_exchange(f, pool, {method = "POST", target = "/wait/200", body = make([]u8, 5000, context.temp_allocator)}, result = result)
		testing.expectf(t, result.error == .None && result.status == .OK && string(result.body[:result.body_len]) == "late", "%s: the request in flight: %v %q status %d after %v", what, result.error, e2e_reason(result), result.status, time.since(started))
		testing.expectf(t, result.handshakes == 1, "%s: the request in flight changed connection", what)
		_ = sink

		started = time.now()
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
	} else {
		until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

		for !e2e_goaway_received(pool) && time.diff(time.now(), until) > 0 {
			e2e_pump(pool)
			time.sleep(2 * time.Millisecond)
		}

		sync.lock(&f.lock)
		fired := hook.fired
		sync.unlock(&f.lock)

		if !testing.expectf(t, e2e_goaway_received(pool), "%s: the idle client never took in the GOAWAY (shutdown ran %v)", what, fired) {
			return
		}

		started = time.now()
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
	}

	testing.expectf(t, hook.fired, "%s: the shutdown never ran", what)
	took := time.since(started)

	for attempt := 0; result.error == .Request_Rejected && attempt < 2; attempt += 1 {
		started = time.now()
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
		took = time.since(started)
	}

	switch mode {
	case .Peer_Goaway:
		testing.expectf(t, result.error == .None && result.status == .OK && result.body_len == 300, "%s: the request after GOAWAY: %v %q status %d (handshakes %d)", what, result.error, e2e_reason(result), result.status, result.handshakes)
		sync.lock(&f.lock)
		testing.expectf(t, f.listener.admitted == 2, "%s: %d connections admitted, want 2", what, f.listener.admitted)
		sync.unlock(&f.lock)
	case .Listener_Drain:
		fmt.eprintfln("%s: request to a draining listener: %v %q after %v", what, result.error, e2e_reason(result), took)
		testing.expectf(t, result.error != .None && result.error != .Protocol, "%s: the request to a draining listener: %v %q", what, result.error, e2e_reason(result))
		testing.expectf(t, result.error != .Deadline, "%s: the request to a draining listener waited out its deadline (%v)", what, took)
	}

	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	want := 1 if mode == .Peer_Goaway else 0

	for time.diff(time.now(), until) > 0 {
		_ = pool_maintain(pool, time.time_add(time.now(), 50 * time.Millisecond))
		e2e_pump(pool)
		sync.lock(&f.lock)
		pending := listener_pending(&f.listener)
		peers := e2e_shutdown_held(&f.listener)
		sync.unlock(&f.lock)

		if !pending && peers <= want {
			break
		}

		time.sleep(5 * time.Millisecond)
	}

	sync.lock(&f.lock)
	peers := e2e_shutdown_held(&f.listener)
	draining := 0

	for c in f.listener.peers {
		peer := live_of(c)
		if peer == nil || !e2e_shutdown_holds(peer) {
			continue
		}

		if peer.draining {
			draining += 1
			fmt.eprintfln("%s: drained connection still open: goaway sent %v pending %v close_started %v phase %v", what, peer.shutdown.sent, peer.shutdown.pending, peer.shutdown.close_started, peer.transport.phase)
		}
	}

	testing.expectf(t, draining == 0, "%s: %d drained connections are still held by the server", what, draining)
	testing.expectf(t, peers == want, "%s: the server holds %d connections after the drain", what, peers)
	testing.expectf(t, f.live == 0, "%s: %d handler calls unreleased", what, f.live)
	testing.expectf(t, f.death_count == 0, "%s: the server ended a connection: %v", what, f.deaths[:f.death_count])
	sync.unlock(&f.lock)
}

e2e_goaway_received :: proc(pool: ^Pool) -> bool {
	for slot in pool.slots {
		if slot.client != nil && slot.client.shutdown.received {
			return true
		}
	}

	return false
}

@(test)
e2e_server_goaway_idle_and_in_flight :: proc(t: ^testing.T) {

	for mode in E2E_Shutdown_Mode {
		for in_flight in ([?]bool{false, true}) {
			e2e_shutdown_case(t, mode, in_flight)
		}
	}
}

E2E_Drain_Cancel :: struct {
	pool:  ^Pool,
	sink:  ^E2E_Sink,
	fired: bool,
}
e2e_drain_cancel :: proc(data: rawptr) -> bool {
	d := cast(^E2E_Drain_Cancel)data

	if !d.fired && d.sink.bytes >= 20000 {
		d.fired = true
		pool_drain(d.pool)
	}

	return false
}

@(test)
e2e_pool_drain_and_close_with_work_open :: proc(t: ^testing.T) {
	x: E2E_Tunnel_Fixture

	if !e2e_tunnel_fixture(t, &x, 2) {
		return
	}

	defer e2e_tunnel_fixture_end(&x)
	tunnels := new([2]Client_Connect)
	defer free(tunnels)

	for &tunnel in tunnels {
		if !testing.expect_value(t, e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", &tunnel), Client_Error.None) {
			return
		}
	}

	sink_state := e2e_sink()
	sink := Body_Sink {
		data  = &sink_state,
		write = e2e_sink_write,
	}
	drain := E2E_Drain_Cancel {
		pool = x.pool,
		sink = &sink_state,
	}
	e2e_exchange(x.f, x.pool, {method = "GET", target = "/fix/100000", body_sink = &sink, max_response_bytes = 1 << 20, cancel = e2e_drain_cancel, cancel_data = &drain}, result = x.result)
	testing.expect(t, drain.fired, "the drain never began")
	testing.expectf(t, x.result.error == .None && sink_state.bytes == 100000 && sink_state.bad_at < 0 && sink_state.finals == 1, "exchange across pool_drain: %v %q %d bytes", x.result.error, e2e_reason(x.result), sink_state.bytes)

	sync.lock(&x.f.lock)
	admitted := x.f.listener.admitted
	sync.unlock(&x.f.lock)
	e2e_exchange(x.f, x.pool, {method = "GET", target = "/fix/300"}, result = x.result)
	testing.expectf(t, x.result.error == .Capacity || x.result.error == .Request_Rejected, "request on a draining pool: %v %q", x.result.error, e2e_reason(x.result))
	sync.lock(&x.f.lock)
	testing.expectf(t, x.f.listener.admitted == admitted, "a request on a draining pool opened a connection (%d admitted, %d before)", x.f.listener.admitted, admitted)
	sync.unlock(&x.f.lock)
	extra := new(Client_Connect)
	defer free(extra)
	refused := e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", extra)
	testing.expectf(t, refused == .Capacity || refused == .Request_Rejected, "tunnel on a draining pool: %v", refused)

	for &tunnel, index in tunnels {
		_ = pool_maintain(x.pool, time.time_add(time.now(), 100 * time.Millisecond))
		r := e2e_tunnel_run(&tunnel, 20000, 20000, false, false, E2E_EXCHANGE_WAIT)
		testing.expectf(t, r.error == .None && r.received == 20000 && r.bad_at < 0, "tunnel %d during the drain: %v received %d (cancelled %v failed %v)", index, r.error, r.received, tunnel.stream.cancelled, tunnel.stream.failed)
	}

	testing.expect(t, pool_pending(x.pool), "a draining pool with tunnels reports nothing pending")

	for &tunnel, index in tunnels {
		r := e2e_tunnel_run(&tunnel, 0, 0, true, true, E2E_EXCHANGE_WAIT)
		testing.expectf(
			t,
			r.error == .None && r.ended,
			"tunnel %d close during the drain: %v ended %v (%s)",
			index,
			r.error,
			r.ended,
			e2e_tunnel_report(x.pool, &tunnel),
		)
		client_connect_detach(&tunnel)
	}

	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	maintain := Client_Error.None

	for time.diff(time.now(), until) > 0 {
		maintain = pool_maintain(x.pool, time.time_add(time.now(), 100 * time.Millisecond))
		sync.lock(&x.f.lock)
		peers := listener_occupied(&x.f.listener)
		sync.unlock(&x.f.lock)

		if maintain != .None || !pool_pending(x.pool) && peers == 0 {
			break
		}

		time.sleep(2 * time.Millisecond)
	}

	testing.expect_value(t, maintain, Client_Error.None)
	testing.expect(t, !pool_pending(x.pool), "the drained pool still reports work pending")
	sync.lock(&x.f.lock)
	testing.expectf(t, listener_occupied(&x.f.listener) == 0, "the server holds %d connections after the pool drained", listener_occupied(&x.f.listener))
	testing.expect_value(t, x.f.tunnel_drops, 2)
	testing.expectf(t, x.f.live == 0, "%d handler calls unreleased", x.f.live)
	testing.expectf(t, x.f.death_count == 0, "the server ended a connection: %v", x.f.deaths[:x.f.death_count])
	sync.unlock(&x.f.lock)
}

e2e_server_drained :: proc(f: ^E2E) -> bool {
	sync.lock(&f.lock)
	defer sync.unlock(&f.lock)

	for c in f.listener.peers {
		if p := live_of(c); p != nil && p.draining && p.shutdown.sent {
			return true
		}
	}

	return false
}

e2e_server_fin_sent :: proc(f: ^E2E, id: u64) -> bool {
	sync.lock(&f.lock)
	defer sync.unlock(&f.lock)

	for c in f.listener.peers {
		if p := live_of(c); p != nil {
			if b := quic.find_buf(&p.transport, id); b != nil && b.fin_sent {
				return true
			}
		}
	}

	return false
}

@(test)
e2e_tunnel_end_read_when_the_drain_close_follows_it :: proc(t: ^testing.T) {
	x: E2E_Tunnel_Fixture

	if !e2e_tunnel_fixture(t, &x) {
		return
	}

	defer e2e_tunnel_fixture_end(&x)
	tunnel := new(Client_Connect)
	defer free(tunnel)
	defer client_connect_detach(tunnel)

	if !testing.expect_value(t, e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", tunnel), Client_Error.None) {
		return
	}

	if !e2e_tunnel_request(t, &x, "beside the tunnel") {
		return
	}

	pool_drain(x.pool)
	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for !e2e_server_drained(x.f) {
		if !testing.expect(t, time.diff(time.now(), until) > 0, "the server never drained") {
			return
		}

		if e := client_connect_step(tunnel, until); !testing.expect_value(t, e, Client_Error.None) {
			return
		}
	}

	_ = connect_finish(&tunnel.stream)
	sync.lock(&x.f.lock)
	stepped := client_connect_step(tunnel, until)
	sync.unlock(&x.f.lock)

	if !testing.expectf(t, stepped == .None && tunnel.stream.fin_sent && !tunnel.stream.remote_fin, "the FIN step: %v fin_sent %v remote_fin %v", stepped, tunnel.stream.fin_sent, tunnel.stream.remote_fin) {
		return
	}

	waiting := [1]posix.pollfd{{fd = posix.FD(tunnel.owner.socket), events = {.IN}}}

	for !e2e_server_fin_sent(x.f, tunnel.stream.id) || posix.poll(&waiting[0], 1, 0) <= 0 {
		if !testing.expect(t, time.diff(time.now(), until) > 0, "the server never sent its FIN") {
			return
		}

		time.sleep(time.Millisecond)
	}

	r := e2e_tunnel_run(tunnel, 0, 0, true, true, E2E_EXCHANGE_WAIT)
	testing.expectf(t, r.error == .None && r.ended, "the tunnel's end before the close: %v ended %v (%s)", r.error, r.ended, e2e_tunnel_report(x.pool, tunnel))
	sync.lock(&x.f.lock)
	testing.expectf(t, x.f.death_count == 0, "the server ended a connection: %v", x.f.deaths[:x.f.death_count])
	sync.unlock(&x.f.lock)
}

@(test)
e2e_pool_close_with_tunnels_open_releases_the_server :: proc(t: ^testing.T) {
	x: E2E_Tunnel_Fixture

	if !e2e_tunnel_fixture(t, &x, 2) {
		return
	}

	defer e2e_tunnel_fixture_end(&x)
	tunnels := new([2]Client_Connect)
	defer free(tunnels)

	for &tunnel in tunnels {
		if !testing.expect_value(t, e2e_tunnel_open(x.f, x.pool, "/tunnel/echo", &tunnel), Client_Error.None) {
			return
		}

		r := e2e_tunnel_run(&tunnel, 5000, 5000, false, false, E2E_EXCHANGE_WAIT)
		testing.expect(t, r.error == .None && r.received == 5000)
	}

	e2e_tunnel_request(t, &x, "before pool_close")
	pool_close(x.pool)

	for &tunnel, index in tunnels {
		testing.expectf(t, tunnel.owner == nil && tunnel.stream.cancelled, "tunnel %d after pool_close: owner %v cancelled %v", index, tunnel.owner != nil, tunnel.stream.cancelled)
		into: [16]u8
		_, status := connect_read(&tunnel.stream, into[:])
		testing.expect_value(t, status, Connect_IO_Status.Cancelled)
		testing.expect_value(t, client_connect_step(&tunnel, time.time_add(time.now(), time.Second)), Client_Error.Cancelled)
		client_connect_abort(&tunnel)
	}

	e2e_exchange(x.f, x.pool, {method = "GET", target = "/fix/300"}, result = x.result)
	testing.expectf(t, x.result.error == .None && x.result.body_len == 300, "request after pool_close: %v %q", x.result.error, e2e_reason(x.result))

	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for time.diff(time.now(), until) > 0 {
		sync.lock(&x.f.lock)
		peers, drops := listener_occupied(&x.f.listener), x.f.tunnel_drops
		sync.unlock(&x.f.lock)

		if peers <= 1 && drops == 2 {
			break
		}

		time.sleep(5 * time.Millisecond)
	}

	sync.lock(&x.f.lock)
	testing.expectf(t, listener_occupied(&x.f.listener) <= 1, "the server holds %d connections after pool_close (the closed one is not released before its idle timeout)", listener_occupied(&x.f.listener))
	testing.expectf(t, x.f.tunnel_drops == 2, "the server dropped %d of 2 tunnels after pool_close", x.f.tunnel_drops)
	sync.unlock(&x.f.lock)
}

E2E_Close_Begin :: enum {
	Hook,
	Records,
}

E2E_Close_Watch :: struct {
	begin:          E2E_Close_Begin,
	begun:          bool,
	streams:        int,
	unwritten:      int,
	draining_seen:  bool,
	first_unwritten: bool,
	second_at:      i64,
	second_pto:     time.Duration,
	closed_at:      i64,
	closed:         bool,
}

e2e_close_watch :: proc(f: ^E2E) {
	w := cast(^E2E_Close_Watch)f.hook_data

	for c in f.listener.peers {
		peer := live_of(c)

		if peer == nil || peer.dead {
			continue
		}

		if !w.begun {
			w.begun = true

			switch w.begin {
			case .Hook:
				_ = live_begin_shutdown(peer)
			case .Records:
				m := &peer.transport.model
				w.streams = m.live_streams
				m.live_streams = m.streams_limit - 4
				listener_mark(&f.listener, peer.serial)
			}

			continue
		}

		if w.begin == .Records && peer.shutdown.local_draining && !w.draining_seen {
			w.draining_seen = true
			w.first_unwritten = peer.shutdown.pending
			peer.transport.model.live_streams = w.streams
		}

		if peer.shutdown.pending && !peer.shutdown.close_started {
			w.unwritten += 1
		}

		if peer.draining && !peer.shutdown.pending && w.second_at == 0 {
			pto := quic.recovery_base_pto(&peer.transport.model)
			w.second_at = peer.shutdown.close_at - pto
			w.second_pto = time.Duration(pto) * time.Microsecond
		}

		if peer.shutdown.close_started && !w.closed {
			w.closed = true
			w.closed_at = transport_now_us()
		}
	}
}

e2e_close_run :: proc(t: ^testing.T, begin: E2E_Close_Begin, pumped: bool) -> (watch: E2E_Close_Watch, ok: bool) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)

	if !testing.expectf(t, result.error == .None, "warm-up: %v", result.error) {
		return
	}

	if !e2e_expect_idle(t, f, pool, "after the warm-up") {
		return
	}

	watch.begin = begin
	sync.lock(&f.lock)
	f.hook_data = &watch
	f.hook = e2e_close_watch
	sync.unlock(&f.lock)
	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for time.diff(time.now(), until) > 0 {
		if pumped {
			e2e_pump(pool)
		}

		sync.lock(&f.lock)
		closed := watch.closed
		sync.unlock(&f.lock)

		if closed {
			break
		}

		time.sleep(2 * time.Millisecond)
	}

	sync.lock(&f.lock)
	f.hook = nil
	result_watch := watch
	sync.unlock(&f.lock)
	testing.expect(t, result_watch.closed, "the connection closed")

	return result_watch, result_watch.closed
}

@(test)
e2e_server_writes_its_second_goaway_in_the_step_it_falls_due :: proc(t: ^testing.T) {
	watch, closed := e2e_close_run(t, .Hook, true)

	if closed {
		testing.expectf(t, watch.unwritten <= 1, "%d listener steps ended with a GOAWAY queued and not written", watch.unwritten)
	}
}

@(test)
e2e_server_writes_its_first_goaway_in_the_step_it_begins :: proc(t: ^testing.T) {
	watch, closed := e2e_close_run(t, .Records, true)

	if closed {
		testing.expect(t, watch.draining_seen, "the connection began its shutdown")
		testing.expect(t, !watch.first_unwritten, "the step that began the shutdown left its first GOAWAY unwritten")
		testing.expectf(t, watch.unwritten == 0, "%d listener steps ended with a GOAWAY queued and not written", watch.unwritten)
	}
}

@(test)
e2e_server_closes_a_pto_after_an_unacknowledged_second_goaway :: proc(t: ^testing.T) {
	watch, closed := e2e_close_run(t, .Hook, false)

	if closed {
		testing.expect(t, watch.second_at != 0, "the second GOAWAY went out")
		waited := time.Duration(watch.closed_at - watch.second_at) * time.Microsecond
		testing.expectf(t, waited >= watch.second_pto, "the close came %v after the second GOAWAY, its PTO %v", waited, watch.second_pto)
	}
}

@(test)
e2e_client_sends_its_close_in_the_call_that_starts_it :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)

	if !testing.expectf(t, result.error == .None, "warm-up: %v", result.error) {
		return
	}

	pool_drain(pool)
	unsent := 0
	closed := false
	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for !closed && time.diff(time.now(), until) > 0 {
		_ = pool_maintain(pool, time.time_add(time.now(), 50 * time.Millisecond))

		for slot in pool.slots {
			c := slot.client

			if c == nil || !c.shutdown.close_started {
				continue
			}

			closed = true

			if !c.dead && c.transport.phase == .Established && c.pending_output.n == 0 {
				unsent += 1
			}
		}

		time.sleep(2 * time.Millisecond)
	}

	testing.expect(t, closed, "the lane began its close")
	testing.expectf(t, unsent == 0, "%d pool_maintain calls ended with the close started and not sent", unsent)
}
