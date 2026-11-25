package tests

import "core:bytes"
import "core:crypto"
import "core:testing"
import "core:time"
import "shared:async/quic"
import "shared:async/quic/conn"
import "shared:async/tls"
import credentials "shared:async/tls/credentials"
import credential_store "shared:async/tls/credentials/store"

@(private)
tp_put :: proc(dst: []u8, at: ^int, id: u64, value: []u8) {
	n, e := quic.varint_encode(dst[at^:], id)
	assert(e == .None)
	at^ += n
	n, e = quic.varint_encode(dst[at^:], u64(len(value)))
	assert(e == .None)
	at^ += n
	at^ += copy(dst[at^:], value)
}

@(private)
tp_source := [?]u8{1, 2, 3, 4, 5, 6, 7, 8}

@(private)
tp_original := [?]u8{9, 9, 9, 9, 9, 9, 9, 9}

@(private)
tp_context :: proc(sender: quic.Role) -> quic.Transport_Parameter_Context {
	return {sender = sender, initial_source_id = tp_source[:], original_destination_id = tp_original[:]}
}

@(private)
tp_base :: proc(dst: []u8, ctx: quic.Transport_Parameter_Context) -> int {
	at := 0
	if ctx.sender == .Server {
		tp_put(dst, &at, 0, ctx.original_destination_id)
	}
	tp_put(dst, &at, 0x0f, ctx.initial_source_id)
	return at
}

@(test)
transport_parameters_require_cid_presence_role_and_retry_binding :: proc(t: ^testing.T) {
	for role in ([]quic.Role{.Client, .Server}) {
		ctx := tp_context(role)
		bytes: [1024]u8
		n := tp_base(bytes[:], ctx)
		testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .None)
		testing.expect_value(t, quic.transport_parameters_validate(nil, ctx), .Missing)
		bytes[n - 1] ~= 1
		testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .CID_Mismatch)
	}
	ctx := tp_context(.Server)
	ctx.retry_used = true
	ctx.retry_source_id = []u8{3, 4, 5}
	bytes: [1024]u8
	n := tp_base(bytes[:], ctx)
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .Missing)
	tp_put(bytes[:], &n, 0x10, ctx.retry_source_id)
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .None)
	bytes[n - 1] ~= 1
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .CID_Mismatch)
	ctx.retry_used = false
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .Role)
	for id in ([]u64{0, 2, 0x0d, 0x10}) {
		client := tp_context(.Client)
		n = tp_base(bytes[:], client)
		tp_put(bytes[:], &n, id, nil)
		testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], client), .Role)
	}
}

@(test)
transport_parameters_duplicate_unknown_and_nonminimal_ids_are_rejected :: proc(t: ^testing.T) {
	ctx := tp_context(.Client)
	bytes: [1024]u8
	n := tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 27, []u8{1, 2, 3})
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .None)
	// Alternate-width encodings still identify the same parameter.
	bytes[n] = 0x40
	bytes[n + 1] = 27
	bytes[n + 2] = 0
	n += 3
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .Duplicate)
	n = tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 0x0f, ctx.initial_source_id)
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .Duplicate)
}

@(test)
transport_parameters_full_numeric_consumption_and_defined_ranges :: proc(t: ^testing.T) {
	ctx := tp_context(.Client)
	bytes: [1024]u8
	value: [8]u8
	for id in ([]u64{1, 3, 4, 5, 6, 7, 8, 9, 0x0a, 0x0b, 0x0e}) {
		for invalid in ([][]u8{nil, []u8{0x40}, []u8{0, 0}}) {
			n := tp_base(bytes[:], ctx)
			tp_put(bytes[:], &n, id, invalid)
			testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .Malformed)
		}
	}
	cases := [][3]u64 {
		{3, 1199, 1200},
		{8, (u64(1) << 60) + 1, u64(1) << 60},
		{9, (u64(1) << 60) + 1, u64(1) << 60},
		{0x0a, 21, 20},
		{0x0b, u64(1) << 14, (u64(1) << 14) - 1},
		{0x0e, 1, 2},
	}
	for item in cases {
		n := tp_base(bytes[:], ctx)
		vn, e := quic.varint_encode(value[:], item[1])
		assert(e == .None)
		tp_put(bytes[:], &n, item[0], value[:vn])
		testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .Range)
		n = tp_base(bytes[:], ctx)
		vn, e = quic.varint_encode(value[:], item[2])
		assert(e == .None)
		tp_put(bytes[:], &n, item[0], value[:vn])
		testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .None)
	}
}

@(test)
transport_parameters_malformed_bounds_and_unknown_capacity :: proc(t: ^testing.T) {
	ctx := tp_context(.Client)
	for bytes in ([][]u8 {
			[]u8{0x0f},
			[]u8{0x0f, 0x40},
			[]u8{0x0f, 0xff, 255, 255, 255, 255, 255, 255, 255},
			[]u8{0x0f, 8, 1},
		}) {
		testing.expect_value(t, quic.transport_parameters_validate(bytes, ctx), .Malformed)
	}
	oversized: [quic.TRANSPORT_PARAMETERS_MAX + 1]u8
	testing.expect_value(t, quic.transport_parameters_validate(oversized[:], ctx), .Limit)
	// A dense unknown-parameter flight has bounded work and no allocation.
	bytes: [quic.TRANSPORT_PARAMETERS_MAX]u8
	n := tp_base(bytes[:], ctx)
	for id in 128 ..< 380 {tp_put(bytes[:], &n, u64(id), nil)}
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .None)
}

@(test)
transport_parameters_fixed_fields_zero_cid_and_preferred_address :: proc(t: ^testing.T) {
	ctx := tp_context(.Server)
	bytes: [1024]u8
	n := tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 0x0c, []u8{0})
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .Malformed)
	token: [16]u8
	n = tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 2, token[:15])
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .Range)
	n = tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 2, token[:])
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .None)
	preferred: [42]u8
	preferred[24] = 1
	preferred[25] = 42
	n = tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 0x0d, preferred[:])
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .None)
	preferred[24] = 0
	n = tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 0x0d, preferred[:])
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .Malformed)
	ctx.initial_source_id = nil
	n = tp_base(bytes[:], ctx)
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .None)
	tp_put(bytes[:], &n, 2, token[:])
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .Range)
}

@(test)
transport_parameters_preferred_cid_and_reset_token_are_distinct_order_independently :: proc(t: ^testing.T) {
	ctx := tp_context(.Server)
	bytes: [1024]u8
	preferred: [49]u8
	preferred[24] = 8
	copy(preferred[25:], ctx.initial_source_id)
	n := tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 0x0d, preferred[:])
	testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .CID_Mismatch)
	preferred[25] ~= 1
	token := [16]u8 {
		0 = 42,
	}
	copy(preferred[33:], token[:])
	for pref_first in ([]bool{false, true}) {
		n = tp_base(bytes[:], ctx)
		if pref_first {
			tp_put(bytes[:], &n, 0x0d, preferred[:])
			tp_put(bytes[:], &n, 2, token[:])
		} else {
			tp_put(bytes[:], &n, 2, token[:])
			tp_put(bytes[:], &n, 0x0d, preferred[:])
		}
		testing.expect_value(t, quic.transport_parameters_validate(bytes[:n], ctx), .CID_Mismatch)
	}
}

early_allow_get :: proc(method: string) -> bool {
	return method == "GET"
}

@(private)
early_test_nst :: proc(dst: []u8, ticket: []u8) -> []u8 {
	body := 4 + 4 + 1 + 1 + 2 + len(ticket) + 2 + 8
	if len(dst) < 4 + body || len(ticket) != 4 {
		return nil
	}
	for i in 0 ..< 4 + body {
		dst[i] = 0
	}
	dst[0] = 4
	dst[3] = u8(body)
	dst[7] = 100
	dst[11] = 9
	dst[12] = 1
	dst[13] = 7
	dst[14] = 0
	dst[15] = 4
	copy(dst[16:], ticket)
	at := 20
	dst[at], dst[at + 1] = 0, 8
	dst[at + 2], dst[at + 3], dst[at + 4], dst[at + 5] = 0x00, 0x2a, 0x00, 0x04
	dst[at + 6], dst[at + 7], dst[at + 8], dst[at + 9] = 0, 0, 0x10, 0
	return dst[:at + 10]
}

@(test)
zero_rtt_install_requires_policy :: proc(t: ^testing.T) {
	initial, handshake_buf, app: [64]u8
	h: quic.Handshake
	defer quic.handshake_fail(&h)
	testing.expect_value(t, quic.handshake_init(&h, .Client, []string{"h3"}, initial[:], handshake_buf[:], app[:]), .None)

	master: [32]u8
	master[0] = 0x42
	defer crypto.zero_explicit(&master, size_of(master))
	nst_buf: [64]u8
	nst := early_test_nst(nst_buf[:], []u8{1, 2, 3, 4})
	testing.expect(t, nst != nil)
	session: tls.Session
	defer tls.session_clear(&session)
	testing.expect(t, tls.session_remember(&session, master, nst, "example.com", time.now()))

	conn := new(tls.Conn)
	defer free(conn)
	conn.phase = .Handshake_Pending
	conn.config.server_name = "example.com"
	conn.config.session = &session
	testing.expect_value(t, tls.client_hello_prepare(conn), nil)
	testing.expect(t, conn.psk_offered && !conn.early_offered)
	default_buf: [tls.MAX_CLIENT_HELLO_SIZE]u8
	default_n := copy(default_buf[:], conn.client_hello[:conn.client_hello_size])

	secret, ok := tls.session_early_secret(&session)
	defer crypto.zero_explicit(&secret, size_of(secret))
	testing.expect(t, ok)
	testing.expect_value(t, quic.handshake_install_zero_rtt(&h, secret[:]), .Zero_RTT_Disabled)
	testing.expect(t, !h.have_zero_rtt && !h.zero_rtt_write.initialized && !h.have_one_rtt)

	policy := tls.Early_Data_Policy {
		allow = early_allow_get,
	}
	// Default resumption hello has no early_data, so a policy still does not install.
	testing.expect_value(t, quic.handshake_install_zero_rtt(&h, secret[:], &policy, default_buf[:default_n]), .Zero_RTT_Disabled)
	testing.expect(t, !h.have_zero_rtt)

	conn.config.early_data = &policy
	conn.phase = .Handshake_Pending
	testing.expect_value(t, tls.client_hello_prepare(conn), nil)
	testing.expect(t, conn.early_offered)
	early_hello := conn.client_hello[:conn.client_hello_size]
	// Opt-in unset on the install call still refuses, even if the hello offered early data.
	testing.expect_value(t, quic.handshake_install_zero_rtt(&h, secret[:], nil, early_hello), .Zero_RTT_Disabled)

	testing.expect_value(t, quic.handshake_install_zero_rtt(&h, secret[:], &policy, early_hello), .None)
	testing.expect(t, h.have_zero_rtt && h.zero_rtt_write.initialized && !h.have_one_rtt)
	testing.expect(t, crypto.is_zero_constant_time(h.zero_rtt_write.key[:16]) == 0)
	keys, err := tls.session_early_keys(&session, &policy, early_hello)
	defer tls.quic_direction_keys_clear(&keys)
	testing.expect_value(t, err.kind, .None)
	installed_key: [16]u8
	copy(installed_key[:], h.zero_rtt_write.key[:16])
	testing.expect(t, keys.secret == h.zero_rtt_write.secret && keys.key == installed_key)

	quic.handshake_fail(&h)
	testing.expect(t, !h.have_zero_rtt && !h.zero_rtt_write.initialized)
}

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
		#load("../../tls/testdata/mtls/client.pem"),
		#load("../../tls/testdata/mtls/client-key.pem"),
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
