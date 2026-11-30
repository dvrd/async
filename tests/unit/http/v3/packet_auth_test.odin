package http3

import "shared:async/quic"
import "core:crypto/aes"
import "core:testing"
import "shared:async/tls"
import credential_store "shared:async/tls/credentials/store"
import "core:net"
import "core:sync"
import "core:thread"
import "core:time"

// Authenticated PING/PADDING avoids depending on a TLS peer. This exercises the
// exact ingress path before any handshake state or connection ID is accepted.
auth_test_initial :: proc(
	t: ^testing.T,
	role: quic.Role,
	dst, source, original: []u8,
	reserved: bool = false,
	token: []u8 = nil,
	payload: []u8 = nil,
) -> [1200]u8 {
	h: quic.Handshake
	buffers: [3][64]u8
	assert(quic.handshake_init(&h, role, []string{"h3"}, buffers[0][:], buffers[1][:], buffers[2][:]) == .None)
	defer quic.handshake_fail(&h)
	p, e := quic.handshake_install_initial(&h, original)
	assert(p == .None && e == .None)
	packet: [1200]u8
	token_width, _ := quic.varint_size(u64(len(token)))
	hn, _, he := quic.long_header_encode_v1(
		packet[:],
		{
			kind = .Initial,
			destination_id = dst,
			source_id = source,
			packet_number = 0,
			packet_number_length = 2,
			ciphertext_length = u64(1200 - (7 + len(dst) + len(source) + token_width + len(token) + 2 + 2)),
			length_width = 2,
			token_length_width = token_width,
			token = token,
		},
	)
	assert(he == .None)
	if reserved {
		packet[0] |= 4
	}
	plain: [1200]u8
	plain[0] = 1
	if len(payload) > 0 {
		copy(plain[:], payload)
	}
	if reserved {
		// Production seal rejects reserved bits; craft the invalid peer packet with
		// raw GCM so its tag still authenticates the deliberately invalid header.
		keys := &h.initial.client

		if role == .Server {
			keys = &h.initial.server
		}

		nonce, ne := quic.initial_nonce(keys, 0)
		assert(ne == .None)
		gcm: aes.Context_GCM
		aes.init_gcm(&gcm, keys.key[:])
		defer aes.reset_gcm(&gcm)
		aes.seal_gcm(&gcm, packet[hn:1184], packet[1184:], nonce[:], packet[:hn], plain[:1184 - hn])
	} else {
		n, se := quic.handshake_payload_seal(&h, packet[hn:], packet[:hn], plain[:1200 - hn - 16], .Initial, 0)
		assert(se == .None && n + hn == 1200)
	}
	assert(quic.handshake_header_protection_apply(&h, packet[:], .Initial) == .None)
	return packet
}

@(test)
h3_unauthenticated_initial_does_not_poison_client :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.scid_len = 8
	copy(c.scid[:], "clientid")
	c.odcid_len = 8
	copy(c.odcid[:], "original")
	assert(
		quic.handshake_init(
			&c.hs,
			.Client,
			[]string{"h3"},
			c.crypto_buf[0][:],
			c.crypto_buf[1][:],
			c.crypto_buf[2][:],
		) ==
		.None,
	)
	defer quic.handshake_fail(&c.hs)
	_, e := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(e == .None)
	packet := auth_test_initial(
		t,
		.Server,
		c.scid[:c.scid_len],
		transmute([]u8)string("serverid"),
		c.odcid[:c.odcid_len],
	)
	bad := packet
	bad[len(bad) - 1] ~= 1
	testing.expect(t, client_ingest(c, bad[:]))
	testing.expect(t, !c.dead && !c.have_dcid && !c.hs.have_largest[0] && !c.ack_dirty[0])
	testing.expect(t, client_ingest(c, packet[:]))
	testing.expect(t, !c.dead && c.have_dcid && c.hs.have_largest[0])
	testing.expect_value(t, string(c.dcid[:c.dcid_len]), "serverid")
	// A valid Initial from a different server CID cannot replace the accepted CID.
	other := auth_test_initial(
		t,
		.Server,
		c.scid[:c.scid_len],
		transmute([]u8)string("attacker"),
		c.odcid[:c.odcid_len],
	)
	testing.expect(t, client_ingest(c, other[:]))
	testing.expect_value(t, string(c.dcid[:c.dcid_len]), "serverid")
}

@(test)
h3_unauthenticated_initial_does_not_install_server_keys :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	assert(
		quic.handshake_init(
			&s.hs,
			.Server,
			[]string{"h3"},
			s.initial_mem[0][:],
			s.initial_mem[1][:],
			s.initial_mem[2][:],
		) ==
		.None,
	)
	defer quic.handshake_fail(&s.hs)
	original := transmute([]u8)string("original")
	packet := auth_test_initial(t, .Client, original, transmute([]u8)string("clientid"), original)
	bad := packet
	bad[len(bad) - 1] ~= 1
	live_ingest(s, bad[:])
	testing.expect(t, !s.dead && !s.installed && !s.hs.have_initial && s.odcid_len == 0 && s.client_scid_len == 0)
	live_ingest(s, packet[:])
	testing.expect(t, !s.dead && s.installed && s.hs.have_initial && s.hs.have_largest[0])
	testing.expect_value(t, string(s.odcid[:s.odcid_len]), "original")
	testing.expect_value(t, string(s.client_scid[:s.client_scid_len]), "clientid")
}

@(test)
h3_reserved_bits_checked_only_after_authentication :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.scid_len = 8
	copy(c.scid[:], "clientid")
	c.odcid_len = 8
	copy(c.odcid[:], "original")
	assert(
		quic.handshake_init(
			&c.hs,
			.Client,
			[]string{"h3"},
			c.crypto_buf[0][:],
			c.crypto_buf[1][:],
			c.crypto_buf[2][:],
		) ==
		.None,
	)
	defer quic.handshake_fail(&c.hs)
	_, e := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(e == .None)
	packet := auth_test_initial(
		t,
		.Server,
		c.scid[:c.scid_len],
		transmute([]u8)string("serverid"),
		c.odcid[:c.odcid_len],
		true,
	)
	bad := packet
	bad[len(bad) - 1] ~= 1
	testing.expect(t, client_ingest(c, bad[:]) && !c.dead)
	testing.expect(t, !client_ingest(c, packet[:]) && c.dead)
}

Auth_Relay :: struct {
	socket:                                    net.UDP_Socket,
	server, client:                            net.Endpoint,
	stop, have_client, bad_client, bad_server: bool,
}

@(test)
h3_forged_initials_on_real_udp_do_not_abort_exchange :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 12 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	server := new(Retry_Server)
	defer free(server)
	probe: Retry_Probe
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&server.listener)

	if !testing.expect(t, ok) {
		return
	}

	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^Retry_Server) {
		for !sync.atomic_load(&s.stop) {
			listener_step(&s.listener)
			thread.yield()
		}
	})
	defer thread.destroy(worker)
	socket, socket_error := net.make_unbound_udp_socket(.IP4)
	assert(socket_error == nil)
	defer net.close(socket)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(socket, .Receive_Timeout, 10 * time.Millisecond) == nil)
	relay: Auth_Relay
	relay.socket = socket
	relay.server = {net.IP4_Loopback, port}
	relay_worker := thread.create_and_start_with_poly_data(&relay, proc(r: ^Auth_Relay) {
		for !sync.atomic_load(&r.stop) {
			buffer: [4096]u8
			n, from, receive_error := net.recv_udp(r.socket, buffer[:])

			if receive_error != nil || n <= 0 {
				continue
			}

			view, _, decode_error := quic.packet_decode_v1(buffer[:n], CLIENT_CID)
			to := r.server

			if from == r.server {
				if !r.have_client {
					continue
				}

				to = r.client
			} else {
				r.client = from
				r.have_client = true
			}

			if decode_error == .None && view.kind == .Initial {
				inject := !r.bad_client

				if from == r.server {
					inject = !r.bad_server
					r.bad_server = true
				} else {
					r.bad_client = true
				}

				if inject {
					forged := buffer
					forged[n - 1] ~= 1
					_, _ = net.send_udp(r.socket, forged[:n], to)
				}
			}

			_, _ = net.send_udp(r.socket, buffer[:n], to)
		}
	})
	defer thread.destroy(relay_worker)
	roots: tls.Root_Pool
	assert(tls.root_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&roots)
	endpoint, _ := net.bound_endpoint(socket)
	result := client_exchange_request(
		endpoint,
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)
	sync.atomic_store(&relay.stop, true)
	thread.join(relay_worker)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	testing.expect(t, relay.bad_client && relay.bad_server)
	testing.expect_value(t, result.error, .None)
	testing.expect_value(t, result.status, 200)
	testing.expect_value(t, string(result.body[:result.body_len]), "retry-validated")
	testing.expect_value(t, probe.calls, 1)
}
