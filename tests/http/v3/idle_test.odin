package http3
import clock "shared:async/quic/idle"
import store "shared:async/tls/credentials/store"
import "core:net"
import "shared:async/quic"
import "core:testing"
import "core:time"

@(test)
h3_idle_parameters_are_truthful_and_config_is_explicit :: proc(t: ^testing.T) {
	testing.expect(
		t,
		idle_config_ms({}) == 30000 &&
		idle_config_ms({disable = true}) == 0 &&
		idle_config_ms({timeout = 1234 * time.Millisecond}) == 1234,
	)
	testing.expect(
		t,
		!idle_config_valid({timeout = -1}) && !idle_config_valid({disable = true, timeout = time.Second}),
	)

	for value in ([]u64{0, 1234, 30000}) {
		bytes: [256]u8
		n := client_transport_parameters(bytes[:], []u8{1, 2}, value)
		found := false
		at := 0

		for at < n {
			id, ok := live_read_var(bytes[:n], &at)
			assert(ok)
			size, valid := live_read_var(bytes[:n], &at)
			assert(valid)

			if id == 1 {
				got, _, e := quic.varint_decode(bytes[at:at + int(size)])
				assert(e == .None)
				testing.expect(t, got == value)
				found = true
			}

			at += int(size)
		}

		testing.expect(t, found)
	}
}

@(test)
h3_idle_unauthenticated_initial_does_not_refresh_and_release_is_once :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer assert(store.destroy(&identity).kind == .None)
	s := new(Live)
	defer free(s)
	releases := 0
	s.config = {
		endpoint = {net.IP4_Loopback, 0},
		credentials = identity,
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
	s.in_streams[0].used = true
	s.in_streams[0].dispatched = true
	s.idle.last_activity = transport_now() - 40000
	testing.expect(t, !live_timing_tick(s) && s.dead && !s.have_socket && releases == 1)
	live_close(s)
	testing.expect(t, releases == 1)
}

@(test)
h3_listener_request_budget_is_not_connection_idle_and_handshake_closes :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer assert(store.destroy(&identity).kind == .None)
	listener := new(Listener)
	defer free(listener)
	listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = identity,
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
	until := time.tick_add(time.tick_now(), time.Second)

	for listener.peers[0] == nil && time.tick_diff(time.tick_now(), until) > 0 {
		assert(listener_step(listener))
		time.sleep(time.Millisecond)
	}

	assert(listener.peers[0] != nil)
	listener.touched[0] = time.time_add(time.now(), -time.Second)
	assert(listener_step(listener))
	testing.expect(t, listener.peers[0] != nil && !listener.peers[0].dead)
	s := listener.peers[0]
	s.handshake_deadline = transport_now() - 1
	assert(listener_step(listener))
	testing.expect(t, s.timeout_closing && s.timeout_sent && !s.dead && listener.peers[0] == s)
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

@(test)
h3_pending_udp_failure_does_not_confirm_activity :: proc(t: ^testing.T) {
	// The pending layer may retain bytes without sending them; a failed write
	// must not report that as activity to the associated Core owner.
	c := new(Client)
	defer free(c)
	assert(clock.configure(&c.transport.idle, 30000, 0, 10))
	pending := Pending_Datagram {
		n         = 1,
		transport = &c.transport,
		eliciting = true,
	}

	testing.expect(
		t,
		!udp_flush(net.UDP_Socket(-1), &pending) && pending.n == 1 && c.transport.idle.last_activity == 10,
	)
}
