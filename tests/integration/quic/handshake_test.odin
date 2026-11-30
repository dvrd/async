package tests

import "core:bytes"
import "core:crypto/ed25519"
import "core:crypto/sha2"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:testing"
import "core:time"
import "shared:async/quic"
import "shared:async/quic/conn"
import "shared:async/tls"
import credentials "shared:async/tls/credentials"
import credential_store "shared:async/tls/credentials/store"

@(test)
handshake_mutual_authentication_retains_variable_client_flight :: proc(t: ^testing.T) {
	params := [?]u8{1, 2, 3}
	ch_storage, sh_storage: [128]u8
	ch := protect_client_hello(ch_storage[:], []string{"h3"}, params[:], true, nil)
	sh := protect_server_hello(sh_storage[:])
	shared: [32]u8
	shared[0] = 0x42
	hs, he := tls.quic_handshake_secrets(shared, ch, sh, params[:])
	assert(he == nil)
	defer tls.quic_handshake_keys_clear(&hs)
	ee_storage: [64]u8
	ee := protect_extensions(ee_storage[:], 8, params[:], nil)
	request := [?]u8{13, 0, 0, 15, 0, 0, 12, 0, 13, 0, 8, 0, 6, 8, 4, 4, 3, 8, 7}
	cert_storage: [1024]u8
	cert := protect_certificate_message(cert_storage[:])
	cv_storage: [80]u8
	cv := protect_sign_verify(cv_storage[:], protect_hash(ch, sh, ee, request[:], cert))
	finished: [tls.FINISHED_MESSAGE_SIZE]u8
	_, fe := tls.finished_encode(finished[:], hs.server.secret, protect_hash(ch, sh, ee, request[:], cert, cv))
	assert(fe == .None)
	server_flight: [2048]u8
	at := 0
	for part in ([][]u8{ee, request[:], cert, cv, finished[:]}) {at += copy(server_flight[at:], part)}
	pool: tls.Root_Pool
	roots := protect_roots(&pool)
	defer tls.root_pool_destroy(&pool)
	identity, ie := credentials.create(
		#load("../../testdata/mtls/client.pem"),
		#load("../../testdata/mtls/client-key.pem"),
		{},
		context.allocator,
	); assert(ie == .None)
	store, se := credential_store.create({}, context.allocator)
	assert(se.kind == .None)
	defer credential_store.destroy(&store)
	assert(credential_store.replace(store, &identity).kind == .None)
	for empty in ([]bool{false, true}) {
		buffers: [3][2048]u8
		h: quic.Handshake
		assert(quic.handshake_init(&h, .Client, []string{"h3"}, buffers[0][:], buffers[1][:], buffers[2][:]) == .None)
		assert(quic.handshake_accept_client_hello(&h, shared, ch, sh, params[:]) == nil)
		selected := store
		if empty {
			selected = nil
		}
		e := quic.handshake_authenticate_server(
			&h,
			ch,
			sh,
			server_flight[:at],
			"localhost",
			roots,
			time.unix(1893456000, 0),
			params[:],
			selected,
			context.allocator,
		)
		testing.expect_value(t, e, nil)
		flight, re := quic.handshake_client_finished(&h)
		assert(re == .None)
		testing.expect(t, len(flight) > tls.FINISHED_MESSAGE_SIZE && flight[0] == 11)
		before_finished := flight[:len(flight) - tls.FINISHED_MESSAGE_SIZE]
		testing.expect_value(
			t,
			tls.finished_verify(
				flight[len(before_finished):],
				hs.client.secret,
				protect_hash(ch, sh, server_flight[:at], before_finished),
			),
			nil,
		)
		expected := make([]u8, len(flight))
		copy(expected, flight)
		assert(quic.handshake_note_finished_sent(&h) == .None)
		// Authenticated adoption moves every retained certificate/signature byte,
		// including flights larger than the old fixed36-byte Finished array.
		c: conn.Connection
		assert(
			conn.adopt_established(
				&c,
				&h,
				{
					role = .Client,
					local_cid = []u8{1, 2, 3, 4},
					peer_cid = []u8{4, 3, 2, 1},
					limits = {
						max_data = 8192,
						max_stream_data = 256,
						max_streams = 32,
						recv_max_data = 8192,
						recv_max_stream_data = 256,
						recv_max_streams = 32,
					},
					max_datagram = 1200,
				},
			) ==
			.None,
		)
		testing.expect(t, h.client_auth_flight == nil)
		adopted, ae := quic.handshake_client_finished(&c.hs)
		assert(ae == .None)
		testing.expect(t, bytes.equal(adopted, expected))
		packet: [1200]u8
		emitted := 0
		for c.fin_off < len(expected) {n, e := conn.pump(&c, 0, packet[:]); assert(e == .None && n > 0); emitted += 1}
		testing.expect(t, emitted > 0 && c.fin_off == len(expected))
		timer := conn.timer(&c, 0)
		assert(timer.armed)
		n, te := conn.on_timeout(&c, timer.at, packet[:])
		assert(te == .None && n > 0)
		testing.expect(t, c.fin_off > 0 && c.fin_off <= len(expected))
		retained, _ := quic.handshake_client_finished(&c.hs)
		testing.expect(t, bytes.equal(retained, expected))
		// A real protected HANDSHAKE_DONE may arrive during replay. It retires
		// the full owned flight and must let subsequent application output run.
		c.fin_off = 0
		done: [64]u8
		hn, _, de := quic.short_header_encode_v1(
			done[:],
			{destination_id = c.local_cid[:c.local_cid_len], packet_number = 0, packet_number_length = 1},
		); assert(de == .None)
		sn, pe := quic.payload_seal(done[hn:], done[:hn], []u8{0x1e, 0, 0, 0}, &c.hs.one_rtt_read, 0)
		assert(pe == .None)
		assert(quic.header_protection_apply(done[:hn + sn], &c.hs.one_rtt_read, .One_RTT, c.local_cid_len) == .None)
		testing.expect_value(t, conn.ingest(&c, timer.at + 1, 0, done[:hn + sn]), .None)
		testing.expect(t, c.seen_done && c.hs.handshake_discarded && c.hs.client_auth_flight == nil)
		wrote, we := conn.write(&c, 0, []u8{'a', 'f', 't', 'e', 'r'}, true)
		assert(we == .None && wrote == 5)
		pn, pump_error := conn.pump(&c, timer.at + 1, packet[:])
		testing.expect(t, pump_error == .None && pn > 0 && packet[0] & 0x80 == 0)
		conn.destroy(&c)
		testing.expect(t, c.hs.client_auth_flight == nil)
		delete(expected)
	}
}

protect_put_u16 :: proc(dst: []u8, v: int) {
	dst[0] = u8(v >> 8)
	dst[1] = u8(v)
}

protect_put_u24 :: proc(dst: []u8, v: int) {
	dst[0] = u8(v >> 16)
	dst[1] = u8(v >> 8)
	dst[2] = u8(v)
}

protect_client_hello :: proc(dst: []u8, protocols: []string, params: []u8, include_params: bool, extra: []u8) -> []u8 {
	names := 0
	for protocol in protocols {
		names += 1 + len(protocol)
	}
	ext_len := len(extra)
	if len(protocols) > 0 {
		ext_len += 4 + 2 + names
	}
	if include_params {
		ext_len += 4 + len(params)
	}
	body := 43 + ext_len
	if len(dst) < 4 + body {
		return nil
	}
	dst[0] = 1
	protect_put_u24(dst[1:], body)
	dst[4], dst[5] = 3, 3
	for i in 6 ..< 38 {
		dst[i] = 0x11
	}
	dst[38] = 0
	dst[39], dst[40] = 0, 2
	dst[41], dst[42] = 0x13, 0x01
	dst[43], dst[44] = 1, 0
	protect_put_u16(dst[45:], ext_len)
	at := 47
	if len(protocols) > 0 {
		protect_put_u16(dst[at:], 16)
		protect_put_u16(dst[at + 2:], 2 + names)
		protect_put_u16(dst[at + 4:], names)
		at += 6
		for protocol in protocols {
			dst[at] = u8(len(protocol))
			at += 1
			for b in protocol {
				dst[at] = u8(b)
				at += 1
			}
		}
	}
	if include_params {
		protect_put_u16(dst[at:], 0x0039)
		protect_put_u16(dst[at + 2:], len(params))
		at += 4
		at += copy(dst[at:], params)
	}
	at += copy(dst[at:], extra)
	return dst[:at]
}

protect_server_hello :: proc(dst: []u8) -> []u8 {
	if len(dst) < 90 {
		return nil
	}
	dst[0] = 2
	protect_put_u24(dst[1:], 86)
	dst[4], dst[5] = 3, 3
	for i in 6 ..< 38 {
		dst[i] = 0x11
	}
	dst[38] = 0
	dst[39], dst[40] = 0x13, 0x01
	dst[41] = 0
	dst[42], dst[43] = 0x00, 0x2e
	prefix := [?]u8{0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20}
	copy(dst[44:], prefix[:])
	for i in 52 ..< 84 {
		dst[i] = 0x22
	}
	versions := [?]u8{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
	copy(dst[84:], versions[:])
	return dst[:90]
}

protect_extensions :: proc(dst: []u8, message_type: u8, params, extra: []u8) -> []u8 {
	alpn := [?]u8{0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 0x68, 0x33}
	ext_len := len(alpn) + 4 + len(params) + len(extra)
	body := 2 + ext_len
	if len(dst) < 4 + body {
		return nil
	}
	dst[0] = message_type
	protect_put_u24(dst[1:], body)
	protect_put_u16(dst[4:], ext_len)
	at := 6
	at += copy(dst[at:], alpn[:])
	protect_put_u16(dst[at:], 0x0039)
	protect_put_u16(dst[at + 2:], len(params))
	at += 4
	at += copy(dst[at:], params)
	at += copy(dst[at:], extra)
	return dst[:at]
}

protect_certificate_message :: proc(dst: []u8) -> []u8 {
	block, _, decode_error := pem.decode(#load("../../testdata/credentials/leaf.pem"))
	if decode_error != nil || block == nil {
		return nil
	}
	defer pem.block_delete(block)
	der := pem.block_bytes(block)
	size := 13 + len(der)
	if len(dst) < size {
		return nil
	}
	dst[0] = 11
	protect_put_u24(dst[1:], size - 4)
	dst[4] = 0
	protect_put_u24(dst[5:], len(der) + 5)
	protect_put_u24(dst[8:], len(der))
	copy(dst[11:], der)
	dst[size - 2], dst[size - 1] = 0, 0
	return dst[:size]
}

protect_hash :: proc(parts: ..[]u8) -> [32]u8 {
	t: sha2.Context_256
	sha2.init_256(&t)
	for part in parts {
		sha2.update(&t, part)
	}
	out: [32]u8
	sha2.final(&t, out[:])
	return out
}

protect_sign_verify :: proc(dst: []u8, transcript: [32]u8) -> []u8 {
	if len(dst) < 8 + ed25519.SIGNATURE_SIZE {
		return nil
	}
	seed: [32]u8
	seed[0] = 1
	key: ed25519.Private_Key
	if !ed25519.private_key_set_bytes(&key, seed[:]) {
		return nil
	}
	defer ed25519.private_key_clear(&key)
	CONTEXT :: tls.SERVER_CERTIFICATE_VERIFY_CONTEXT
	context_string := CONTEXT
	signed: [64 + len(CONTEXT) + 1 + 32]u8
	for i in 0 ..< 64 {
		signed[i] = 0x20
	}
	copy(signed[64:], transmute([]u8)context_string)
	digest := transcript
	copy(signed[len(signed) - 32:], digest[:])
	dst[0] = 15
	protect_put_u24(dst[1:], 68)
	dst[4], dst[5] = 0x08, 0x07
	dst[6], dst[7] = 0, 64
	ed25519.sign(&key, signed[:], dst[8:8 + ed25519.SIGNATURE_SIZE])
	return dst[:8 + ed25519.SIGNATURE_SIZE]
}

protect_roots :: proc(pool: ^tls.Root_Pool) -> []^x509.Certificate {
	if tls.root_pool_parse(pool, #load("../../testdata/credentials/root.pem")) != nil {
		return nil
	}
	return pool.roots[:pool.count]
}
