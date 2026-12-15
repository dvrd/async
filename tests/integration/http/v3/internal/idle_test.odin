package http3
import "shared:async/tls"
import "core:net"
import "shared:async/quic"
import "core:testing"
import "core:time"

@(test)
h3_idle_unauthenticated_initial_does_not_refresh_and_release_is_once :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer assert(tls.certificate_destroy(identity) == nil)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	releases := 0
	s.config = {
		endpoint = {net.IP4_Loopback, 0},
		get_certificate = h3_test_get_certificate,
		get_certificate_user = identity,
		on_request = proc(_: rawptr, _: ^Server_Request, _: ^Server_Response) -> Response_Status {return .Pending},
		on_request_release = proc(data: rawptr, _: ^Server_Request) {(cast(^int)data)^ += 1},
		on_request_user = &releases,
	}

	_, ready := live_listen(s)
	assert(ready)
	defer live_close(s)
	peer, pe := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(pe == nil)
	defer net.close(peer)
	endpoint, ee := net.bound_endpoint(peer)
	assert(ee == .None)
	s.have_peer = true
	s.peer = endpoint
	original := transmute([]u8)string("original")
	packet := auth_test_initial(t, .Client, original, transmute([]u8)string("clientid"), original)
	live_ingest(s, packet[:])
	assert(!s.dead && s.installed && s.idle.initialized)
	s.idle.last_activity = transport_now() - 100
	before := s.idle.last_activity
	bad := packet
	bad[len(bad) - 1] ~= 1
	live_ingest(s, bad[:])
	testing.expect(t, s.idle.last_activity == before && !s.dead)
	// Explicitly owned producer state is released exactly once by quiet expiry.
	_ = live_in_stream(s, 0)
	live_slot(s, 0).dispatched = true
	s.idle.last_activity = transport_now() - 40000
	testing.expect(t, !live_timing_tick(s) && s.dead && !s.have_socket && releases == 1)
	live_close(s)
	testing.expect(t, releases == 1)
}

@(test)
h3_server_request_budget_is_not_connection_idle_and_handshake_closes :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer assert(tls.certificate_destroy(identity) == nil)
	listener := new(Server)
	defer free(listener)
	listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = identity,
		max_connections = 1,
		request_timeout = time.Millisecond,
	}

	port, ready := listener_listen(listener)
	assert(ready)
	defer listener_close(listener)
	peer, pe := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(pe == nil)
	defer net.close(peer)
	assert(net.set_option(peer, .Receive_Timeout, 100 * time.Millisecond) == nil)
	original := transmute([]u8)string("original")
	packet := auth_test_initial(t, .Client, original, transmute([]u8)string("clientid"), original)
	_, se := net.send_udp(peer, packet[:], {net.IP4_Loopback, port})
	assert(se == nil)
	until := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT)

	for (len(listener.peers) == 0 || listener.peers[0] == nil) &&
	    time.tick_diff(time.tick_now(), until) > 0 {
		assert(listener_step(listener))
		time.sleep(time.Millisecond)
	}

	assert(len(listener.peers) > 0 && listener.peers[0] != nil)
	listener.touched[0] = time.tick_add(time.tick_now(), -time.Second)
	assert(listener_step(listener))
	testing.expect(t, listener.peers[0] != nil && !listener.peers[0].dead)
	s := live_of(listener.peers[0])
	// The deadline moved by hand: the connection is due now, as its due
	// time and entry would make it when the real deadline came.
	s.handshake_deadline = transport_now() - 1
	s.next_due_us = transport_us(s.handshake_deadline)
	server_ready_enter(s)
	assert(listener_step(listener))
	testing.expect(t, s.timeout_closing && s.timeout_sent && !s.dead && live_of(listener.peers[0]) == s)
	// The local handshake deadline emits protected Initial CONNECTION_CLOSE,
	// rather than silently abandoning before the advertised idle commitment.
	h: quic.Handshake
	memory: [3][64]u8
	assert(quic.handshake_init(&h, .Client, []string{"h3"}, memory[0][:], memory[1][:], memory[2][:]) == .None)
	defer quic.handshake_fail(&h)
	_, ie := quic.handshake_install_initial(&h, original)
	assert(ie == .None)
	have_close := false

	for _ in 0 ..< 3 {
		bytes: [1200]u8
		n, _, e := net.recv_udp(peer, bytes[:])

		if e != nil {
			break
		}

		assert(quic.handshake_header_protection_remove(&h, bytes[:n], .Initial) == .None)
		view, _, de := quic.packet_decode_v1(bytes[:n])
		assert(de == .None)
		fields, fe := quic.unprotected_fields_decode(view, bytes[:n])
		assert(fe == .None)
		pn, re := quic.handshake_reconstruct_pn(
			&h,
			.Initial,
			u64(fields.packet_number),
			fields.packet_number_length * 8,
		)
		assert(re == .None)
		at := view.packet_number_offset + fields.packet_number_length
		plain: [1200]u8
		got, oe := quic.handshake_payload_open(&h, plain[:], bytes[:at], bytes[at:n], .Initial, pn)
		assert(oe == .None && got > 0)

		if plain[0] == 0x1c {
			testing.expect(t, plain[1] == 0x0c)
			have_close = true
			break
		}
	}

	testing.expect(t, have_close)
	s.timeout_until = transport_now() - 1
	assert(listener_step(listener))
	testing.expect(t, listener.peers[0] == nil)
}

// A handshake whose client went silent ends at its idle timeout, though the
// listener passes it by until it is due: the idle timer is one of its due
// times, which the listener wakes for on its own. Before, a handshake passed
// by waited for its handshake deadline (here 20 s) instead.
@(test)
h3_silent_handshake_ends_at_its_idle_timeout :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer assert(tls.certificate_destroy(identity) == nil)
	listener := new(Server)
	defer free(listener)
	listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = identity,
		idle                 = {timeout = 300 * time.Millisecond},
		handshake_timeout    = 20 * time.Second,
	}

	port, ready := listener_listen(listener)
	assert(ready)
	defer listener_close(listener)
	peer, pe := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(pe == nil)
	defer net.close(peer)
	original := transmute([]u8)string("silently")
	packet := auth_test_initial(t, .Client, original, transmute([]u8)string("clientid"), original)
	_, se := net.send_udp(peer, packet[:], {net.IP4_Loopback, port})
	assert(se == nil)
	until := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT)

	for listener.admitted == 0 && time.tick_diff(time.tick_now(), until) > 0 {
		assert(listener_step(listener))
		time.sleep(time.Millisecond)
	}

	assert(listener.admitted == 1)
	started := time.tick_now()

	// The listener runs as a host runs it: a step, then a wait until its
	// next due time.
	for listener_occupied(listener) > 0 && time.tick_since(started) < 8 * time.Second {
		assert(listener_step(listener))
		due, armed, _ := listener_next_due(listener)
		wait := 10 * time.Millisecond

		if armed {
			wait = min(wait, time.Duration(max(due - transport_now_us(), 0)) * time.Microsecond)
		}

		time.sleep(wait)
	}

	// The idle period is at least three probe timeouts (RFC 9000 section
	// 10.1): about 3 s before the first RTT sample.
	testing.expectf(t, listener_occupied(listener) == 0, "the handshake held its slot %v", time.tick_since(started))
}
