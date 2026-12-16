package quic

import "core:bytes"
import "core:crypto"
import "core:crypto/ed25519"
import "core:crypto/sha2"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:testing"
import "core:time"
import "shared:async/tls"

tp_put :: proc(dst: []u8, at: ^int, id: u64, value: []u8) {
	n, e := varint_encode(dst[at^:], id)
	assert(e == .None)
	at^ += n
	n, e = varint_encode(dst[at^:], u64(len(value)))
	assert(e == .None)
	at^ += n
	at^ += copy(dst[at^:], value)
}

tp_source := [?]u8{1, 2, 3, 4, 5, 6, 7, 8}

tp_original := [?]u8{9, 9, 9, 9, 9, 9, 9, 9}

tp_context :: proc(sender: Role) -> Transport_Parameter_Context {
	return {sender = sender, initial_source_id = tp_source[:], original_destination_id = tp_original[:]}
}

tp_base :: proc(dst: []u8, ctx: Transport_Parameter_Context) -> int {
	at := 0
	if ctx.sender == .Server {
		tp_put(dst, &at, 0, ctx.original_destination_id)
	}
	tp_put(dst, &at, 0x0f, ctx.initial_source_id)
	return at
}

@(test)
transport_parameters_require_cid_presence_role_and_retry_binding :: proc(t: ^testing.T) {
	for role in ([]Role{.Client, .Server}) {
		ctx := tp_context(role)
		bytes: [1024]u8
		n := tp_base(bytes[:], ctx)
		testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .None)
		testing.expect_value(t, transport_parameters_validate(nil, ctx), .Missing)
		bytes[n - 1] ~= 1
		testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .CID_Mismatch)
	}
	ctx := tp_context(.Server)
	ctx.retry_used = true
	ctx.retry_source_id = []u8{3, 4, 5}
	bytes: [1024]u8
	n := tp_base(bytes[:], ctx)
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .Missing)
	tp_put(bytes[:], &n, 0x10, ctx.retry_source_id)
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .None)
	bytes[n - 1] ~= 1
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .CID_Mismatch)
	ctx.retry_used = false
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .Role)
	for id in ([]u64{0, 2, 0x0d, 0x10}) {
		client := tp_context(.Client)
		n = tp_base(bytes[:], client)
		tp_put(bytes[:], &n, id, nil)
		testing.expect_value(t, transport_parameters_validate(bytes[:n], client), .Role)
	}
}

@(test)
transport_parameters_duplicate_unknown_and_nonminimal_ids_are_rejected :: proc(t: ^testing.T) {
	ctx := tp_context(.Client)
	bytes: [1024]u8
	n := tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 27, []u8{1, 2, 3})
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .None)
	// Alternate-width encodings still identify the same parameter.
	bytes[n] = 0x40
	bytes[n + 1] = 27
	bytes[n + 2] = 0
	n += 3
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .Duplicate)
	n = tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 0x0f, ctx.initial_source_id)
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .Duplicate)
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
			testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .Malformed)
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
		vn, e := varint_encode(value[:], item[1])
		assert(e == .None)
		tp_put(bytes[:], &n, item[0], value[:vn])
		testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .Range)
		n = tp_base(bytes[:], ctx)
		vn, e = varint_encode(value[:], item[2])
		assert(e == .None)
		tp_put(bytes[:], &n, item[0], value[:vn])
		testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .None)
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
		testing.expect_value(t, transport_parameters_validate(bytes, ctx), .Malformed)
	}
	oversized: [TRANSPORT_PARAMETERS_MAX + 1]u8
	testing.expect_value(t, transport_parameters_validate(oversized[:], ctx), .Limit)
	// A dense unknown-parameter flight has bounded work and no allocation.
	bytes: [TRANSPORT_PARAMETERS_MAX]u8
	n := tp_base(bytes[:], ctx)
	for id in 128 ..< 380 {tp_put(bytes[:], &n, u64(id), nil)}
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .None)
}

@(test)
transport_parameters_fixed_fields_zero_cid_and_preferred_address :: proc(t: ^testing.T) {
	ctx := tp_context(.Server)
	bytes: [1024]u8
	n := tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 0x0c, []u8{0})
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .Malformed)
	token: [16]u8
	n = tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 2, token[:15])
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .Range)
	n = tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 2, token[:])
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .None)
	preferred: [42]u8
	preferred[24] = 1
	preferred[25] = 42
	n = tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 0x0d, preferred[:])
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .None)
	preferred[24] = 0
	n = tp_base(bytes[:], ctx)
	tp_put(bytes[:], &n, 0x0d, preferred[:])
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .Malformed)
	ctx.initial_source_id = nil
	n = tp_base(bytes[:], ctx)
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .None)
	tp_put(bytes[:], &n, 2, token[:])
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .Range)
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
	testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .CID_Mismatch)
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
		testing.expect_value(t, transport_parameters_validate(bytes[:n], ctx), .CID_Mismatch)
	}
}

early_allow_get :: proc(method: string) -> bool {
	return method == "GET"
}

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
	h: Handshake
	defer handshake_fail(&h)
	testing.expect_value(t, handshake_init(&h, .Client, []string{"h3"}, initial[:], handshake_buf[:], app[:]), .None)

	master: [32]u8
	master[0] = 0x42
	defer crypto.zero_explicit(&master, size_of(master))
	nst_buf: [64]u8
	nst := early_test_nst(nst_buf[:], []u8{1, 2, 3, 4})
	testing.expect(t, nst != nil)
	session: tls.Session
	defer tls.session_clear(&session)
	testing.expect(t, tls.session_remember(&session, master, nst, "example.com", time.now()))
	// As a connection that verified the server's chain marks it.
	session.verified = true
	session.peer_not_after = time.time_add(time.now(), time.Hour)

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
	testing.expect_value(t, handshake_install_zero_rtt(&h, secret[:]), .Zero_RTT_Disabled)
	testing.expect(t, !h.have_zero_rtt && !h.zero_rtt_write.initialized && !h.have_one_rtt)

	policy := tls.Early_Data_Policy {
		allow = early_allow_get,
	}
	// Default resumption hello has no early_data, so a policy still does not install.
	testing.expect_value(t, handshake_install_zero_rtt(&h, secret[:], &policy, default_buf[:default_n]), .Zero_RTT_Disabled)
	testing.expect(t, !h.have_zero_rtt)

	conn.config.early_data = &policy
	conn.phase = .Handshake_Pending
	testing.expect_value(t, tls.client_hello_prepare(conn), nil)
	testing.expect(t, conn.early_offered)
	early_hello := conn.client_hello[:conn.client_hello_size]
	// Opt-in unset on the install call still refuses, even if the hello offered early data.
	testing.expect_value(t, handshake_install_zero_rtt(&h, secret[:], nil, early_hello), .Zero_RTT_Disabled)

	testing.expect_value(t, handshake_install_zero_rtt(&h, secret[:], &policy, early_hello), .None)
	testing.expect(t, h.have_zero_rtt && h.zero_rtt_write.initialized && !h.have_one_rtt)
	testing.expect(t, crypto.is_zero_constant_time(h.zero_rtt_write.key[:16]) == 0)
	keys, err := tls.session_early_keys(&session, &policy, early_hello)
	defer tls.quic_direction_keys_clear(&keys)
	testing.expect_value(t, err, nil)
	installed_key: [16]u8
	copy(installed_key[:], h.zero_rtt_write.key[:16])
	testing.expect(t, keys.secret == h.zero_rtt_write.secret && keys.key == installed_key)

	handshake_fail(&h)
	testing.expect(t, !h.have_zero_rtt && !h.zero_rtt_write.initialized)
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
	block, _, decode_error := pem.decode(#load("../../tests/testdata/credentials/leaf.pem"))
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

protect_roots :: proc(pool: ^tls.Cert_Pool) -> []^x509.Certificate {
	if added, roots_error := tls.cert_pool_parse(pool, #load("../../tests/testdata/credentials/root.pem")); !added || roots_error != nil {
		return nil
	}
	return pool.roots[:pool.count]
}

protect_expect_zero_keys :: proc(t: ^testing.T, h: ^Handshake) {
	testing.expect(t, !h.initial.client.initialized && !h.initial.server.initialized)
	testing.expect(t, crypto.is_zero_constant_time(h.initial.client.key[:]) == 1)
	testing.expect(t, crypto.is_zero_constant_time(h.handshake_secret[:]) == 1)
	testing.expect(t, !h.handshake_read.initialized && !h.handshake_write.initialized)
	testing.expect(t, !h.one_rtt_read.initialized && !h.one_rtt_write.initialized)
	testing.expect(t, h.failed)
}

@(test)
crypto_reassembly_bounds_overlap_and_frames :: proc(t: ^testing.T) {
	storage: [16]u8
	r: Crypto_Reassembly
	testing.expect_value(t, crypto_reassembly_init(&r, storage[:]), .None)
	testing.expect_value(t, crypto_reassembly_write(&r, 3, []u8{4, 5, 6}), .None)
	got, ge := crypto_reassembly_bytes(&r)
	testing.expect(t, ge == .None && len(got) == 0)
	testing.expect_value(t, crypto_reassembly_write(&r, 0, []u8{1, 2, 3}), .None)
	got, ge = crypto_reassembly_bytes(&r)
	testing.expect(t, ge == .None && bytes.equal(got, []u8{1, 2, 3, 4, 5, 6}))
	testing.expect_value(t, crypto_reassembly_write(&r, 2, []u8{3, 4}), .None)
	testing.expect_value(t, crypto_reassembly_write(&r, len(storage), nil), .None)
	testing.expect_value(t, crypto_reassembly_write(&r, u64(len(storage)) + 1, nil), .Cap_Overflow)
	testing.expect(t, r.discarded && crypto.is_zero_constant_time(storage[:]) == 1)
	testing.expect_value(t, crypto_reassembly_write(&r, 0, []u8{1}), .Discarded)

	storage2: [8]u8
	r2: Crypto_Reassembly
	crypto_reassembly_init(&r2, storage2[:])
	testing.expect_value(t, crypto_reassembly_write(&r2, 0, []u8{1, 2, 3, 4}), .None)
	testing.expect_value(t, crypto_reassembly_write(&r2, 1, []u8{9, 9}), .Overlap_Mismatch)
	testing.expect(t, r2.discarded && crypto.is_zero_constant_time(storage2[:]) == 1)

	wide: [128]u8
	r3: Crypto_Reassembly
	crypto_reassembly_init(&r3, wide[:])
	one := [?]u8{0xab}
	for i in 0 ..< CRYPTO_SPAN_CAP {
		testing.expect_value(t, crypto_reassembly_write(&r3, u64(i * 2), one[:]), .None)
	}
	testing.expect_value(t, crypto_reassembly_write(&r3, 80, one[:]), .None)
	testing.expect(t, !r3.discarded && r3.span_count == 33)
    testing.expect_value(t,crypto_reassembly_write(&r3,128,one[:]),.Cap_Overflow)
    testing.expect(t,r3.discarded)

	frame_storage: [8]u8
	frame := hex(frame_storage[:], "060003010203")
	offset, data, consumed, fe := crypto_frame_decode(frame)
	testing.expect(t, fe == .None && offset == 0 && consumed == 6 && bytes.equal(data, []u8{1, 2, 3}))
	nonminimal := hex(frame_storage[:], "06400001aa")
	offset, data, consumed, fe = crypto_frame_decode(nonminimal)
	testing.expect(t, fe == .None && offset == 0 && consumed == 5 && bytes.equal(data, []u8{0xaa}))
	_, _, _, fe = crypto_frame_decode([]u8{0x01})
	testing.expect_value(t, fe, .Invalid_Input)
	_, _, _, fe = crypto_frame_decode([]u8{0x06, 0x00, 0x05, 0x01})
	testing.expect_value(t, fe, .Truncated)
}

@(test)
quic_transcript_authentication_discards_keys :: proc(t: ^testing.T) {
	params := [?]u8{1, 2, 3}
	ch_storage, sh_storage: [128]u8
	ch := protect_client_hello(ch_storage[:], []string{"h3"}, params[:], true, nil)
	sh := protect_server_hello(sh_storage[:])
	testing.expect(t, len(ch) == 63 && len(sh) == 90)
	shared: [32]u8
	shared[0] = 0x42
	hs, he := tls.quic_handshake_secrets(shared, ch, sh, params[:])
	defer tls.quic_handshake_keys_clear(&hs)
	testing.expect_value(t, he, nil)
	testing.expect(t, crypto.is_zero_constant_time(hs.handshake_secret[:]) == 0)

	zero: [32]u8
	_, zero_err := tls.quic_handshake_secrets(zero, ch, sh, params[:])
	testing.expect_value(t, zero_err, tls.Error(tls.Protocol_Error.Internal_Error))
	_, mismatch := tls.quic_handshake_secrets(shared, ch, sh, []u8{1, 2, 4})
	testing.expect_value(t, mismatch, tls.Error(tls.Protocol_Error.Illegal_Parameter))
	alt: [256]u8
	_, missing := tls.quic_handshake_secrets(shared, protect_client_hello(alt[:], []string{"h3"}, nil, false, nil), sh, nil)
	testing.expect_value(t, missing, tls.Error(tls.Protocol_Error.Missing_Extension))
	bad_alpn := protect_client_hello(alt[:], []string{"h2"}, params[:], true, nil)
	_, alpn_err := tls.quic_handshake_secrets(shared, bad_alpn, sh, params[:])
	testing.expect_value(t, alpn_err, tls.Error(tls.General_Error.Invalid_Config))
	two := protect_client_hello(alt[:], []string{"h3", "h3"}, params[:], true, nil)
	_, two_err := tls.quic_handshake_secrets(shared, two, sh, params[:])
	testing.expect_value(t, two_err, tls.Error(tls.General_Error.Invalid_Config))
	early_ch := protect_client_hello(alt[:], []string{"h3"}, params[:], true, []u8{0x00, 0x2a, 0x00, 0x00})
	_, early_err := tls.quic_handshake_secrets(shared, early_ch, sh, params[:])
	testing.expect_value(t, early_err, tls.Error(tls.General_Error.Early_Data_Rejected))
	big: [1025]u8
	_, big_err := tls.quic_handshake_secrets(shared, ch, sh, big[:])
	testing.expect_value(t, big_err, tls.Error(tls.General_Error.Limit_Exceeded))

	ee_storage: [64]u8
	groups := [?]u8{0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d}
	ee := protect_extensions(ee_storage[:], 8, params[:], groups[:])
	cert_storage: [1024]u8
	cert := protect_certificate_message(cert_storage[:])
	testing.expect(t, len(cert) > 13)
	through_cert := protect_hash(ch, sh, ee, cert)
	cv_storage: [80]u8
	cv := protect_sign_verify(cv_storage[:], through_cert)
	through_cv := protect_hash(ch, sh, ee, cert, cv)
	server_finished: [tls.FINISHED_MESSAGE_SIZE]u8
	fn, ferr := tls.finished_encode(server_finished[:], hs.server.secret, through_cv)
	testing.expect(t, ferr == nil && fn == len(server_finished))
	flight_storage: [2048]u8
	at := 0
	at += copy(flight_storage[at:], ee)
	at += copy(flight_storage[at:], cert)
	at += copy(flight_storage[at:], cv)
	at += copy(flight_storage[at:], server_finished[:])
	good_flight: [2048]u8
	flight := good_flight[:copy(good_flight[:], flight_storage[:at])]

	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	roots := protect_roots(pool)
	now := time.unix(1893456000, 0)
	app, client_finished, ae := tls.quic_application_secrets(hs.handshake_secret, ch, sh, flight, "localhost", roots, now, params[:], params[:])
	defer tls.quic_application_keys_clear(&app)
	testing.expect_value(t, ae, nil)
	expect_finished := protect_hash(ch, sh, ee, cert, cv, server_finished[:])
	encoded: [tls.FINISHED_MESSAGE_SIZE]u8
	en, ee2 := tls.finished_encode(encoded[:], hs.client.secret, expect_finished)
	testing.expect(t, ee2 == nil && en == len(encoded) && bytes.equal(encoded[:], client_finished[:]))
	testing.expect(t, crypto.is_zero_constant_time(app.client.key[:]) == 0)
	// The resumption master secret is derived, and is the one the variant
	// for client authentication derives from the same flight.
	testing.expect(t, crypto.is_zero_constant_time(app.resumption_master[:]) == 0)
	// The verified leaf's expiry comes back for the tickets to carry.
	testing.expect(t, time.to_unix_nanoseconds(app.peer_not_after) > time.to_unix_nanoseconds(now))
	mutual, mutual_flight, me := tls.quic_application_secrets_mutual(hs.handshake_secret, ch, sh, flight, "localhost", roots, now, params[:], params[:], nil, context.allocator)
	defer tls.quic_application_keys_clear(&mutual)
	defer delete(mutual_flight)
	testing.expect_value(t, me, nil)
	testing.expect(t, bytes.equal(mutual_flight, client_finished[:]))
	testing.expect(t, mutual.resumption_master == app.resumption_master)
	testing.expect(t, mutual.peer_not_after == app.peer_not_after)

	_, _, wrong_params := tls.quic_application_secrets(hs.handshake_secret, ch, sh, flight, "localhost", roots, now, params[:], []u8{9, 9, 9})
	testing.expect_value(t, wrong_params, tls.Error(tls.Protocol_Error.Illegal_Parameter))
	_, _, wrong_name := tls.quic_application_secrets(hs.handshake_secret, ch, sh, flight, "wrong.example", roots, now, params[:], params[:])
	testing.expect_value(t, wrong_name, tls.Error(tls.Protocol_Error.Bad_Certificate))
	cv[8] ~= 1
	at = 0
	at += copy(flight_storage[at:], ee)
	at += copy(flight_storage[at:], cert)
	at += copy(flight_storage[at:], cv)
	at += copy(flight_storage[at:], server_finished[:])
	_, _, bad_sig := tls.quic_application_secrets(hs.handshake_secret, ch, sh, flight_storage[:at], "localhost", roots, now, params[:], params[:])
	testing.expect_value(t, bad_sig, tls.Error(tls.Protocol_Error.Decrypt_Error))
	empty_cert := [?]u8{0x0b, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00}
	at = 0
	at += copy(flight_storage[at:], ee)
	at += copy(flight_storage[at:], empty_cert[:])
	at += copy(flight_storage[at:], cv)
	at += copy(flight_storage[at:], server_finished[:])
	_, _, empty := tls.quic_application_secrets(hs.handshake_secret, ch, sh, flight_storage[:at], "wrong.example", roots, now, params[:], params[:])
	testing.expect_value(t, empty, tls.Error(tls.Protocol_Error.Illegal_Parameter))
	early_ee := protect_extensions(ee_storage[:], 8, params[:], []u8{0x00, 0x2a, 0x00, 0x00})
	at = 0
	at += copy(flight_storage[at:], early_ee)
	at += copy(flight_storage[at:], cert)
	at += copy(flight_storage[at:], cv)
	at += copy(flight_storage[at:], server_finished[:])
	_, _, early_ext := tls.quic_application_secrets(hs.handshake_secret, ch, sh, flight_storage[:at], "localhost", roots, now, params[:], params[:])
	testing.expect_value(t, early_ext, tls.Error(tls.General_Error.Early_Data_Rejected))

	initial_buf, handshake_buf, app_buf: [64]u8
	h: Handshake
	defer handshake_fail(&h)
	testing.expect_value(t, handshake_init(&h, .Client, []string{"h3"}, initial_buf[:], handshake_buf[:], app_buf[:]), .None)
	cid_storage: [8]u8
	cid := hex(cid_storage[:], "8394c8f03e515708")
	_, ie := handshake_install_initial(&h, cid)
	testing.expect_value(t, ie, .None)
	initial_packet: [64]u8
	ihl, _, ihe := long_header_encode_v1(initial_packet[:], {
		kind = .Initial,
		destination_id = cid,
		packet_number_length = 1,
		ciphertext_length = 20,
	})
	testing.expect_value(t, ihe, .None)
	initial_plain := [?]u8{9, 8, 7, 6}
	sealed_initial, ise := handshake_payload_seal(&h, initial_packet[ihl:], initial_packet[:ihl], initial_plain[:], .Initial, 0)
	testing.expect(t, ise == .None && sealed_initial == 20)
	initial_out: [4]u8
	opened_initial, ioe := initial_payload_open(initial_out[:], initial_packet[:ihl], initial_packet[ihl:ihl + sealed_initial], &h.initial.client, 0)
	testing.expect(t, ioe == .None && opened_initial == 4 && bytes.equal(initial_out[:], initial_plain[:]))
	testing.expect_value(t, handshake_install_zero_rtt(&h, []u8{1, 2, 3, 4}), .Zero_RTT_Disabled)
	testing.expect(t, !h.have_one_rtt && !h.one_rtt_write.initialized)
	testing.expect_value(t, handshake_accept_client_hello(&h, shared, ch, sh, params[:]), nil)
	testing.expect(t, h.have_handshake && !h.peer_authenticated && !h.initial_discarded)
	testing.expect_value(t, handshake_note_handshake_packet(&h, true), .None)
	testing.expect(t, h.initial_discarded && !h.initial.client.initialized && h.have_handshake)
	testing.expect_value(t, handshake_confirm(&h), .Unauthenticated)
	testing.expect(t, h.have_handshake)
	header: [32]u8
	hn, _, he2 := short_header_encode_v1(header[:], {packet_number_length = 1})
	testing.expect_value(t, he2, .None)
	_, unauth := handshake_payload_seal(&h, header[hn:], header[:hn], []u8{1, 2, 3, 4}, .One_RTT, 0)
	testing.expect_value(t, unauth, .Unauthenticated)
	testing.expect_value(t, handshake_authenticate_server(&h, ch, sh, flight, "localhost", roots, now, params[:]), nil)
	testing.expect(t, h.peer_authenticated && h.have_one_rtt && !h.handshake_complete)
	testing.expect(t, h.peer_not_after == app.peer_not_after)
	_, still := handshake_payload_seal(&h, header[hn:], header[:hn], []u8{1, 2, 3, 4}, .One_RTT, 0)
	testing.expect_value(t, still, .Unauthenticated)
	finished_view, fe := handshake_client_finished(&h)
	testing.expect(t, fe == .None && bytes.equal(finished_view, client_finished[:]))
	testing.expect_value(t, handshake_advance_one_rtt(&h), .Unauthenticated)
	testing.expect(t, h.one_rtt_write.phase == 0 && !h.one_rtt_write.update_pending)
	testing.expect_value(t, handshake_note_finished_sent(&h), .None)
	testing.expect(t, h.handshake_complete)
	testing.expect_value(t, handshake_confirm_one_rtt(&h), .Invalid_State)
	one_rtt_plain := [?]u8{1, 2, 3, 4}
	sealed, seal_err := handshake_payload_seal(&h, header[hn:], header[:hn], one_rtt_plain[:], .One_RTT, 0)
	testing.expect(t, seal_err == .None && sealed == 20)
	one_rtt_out: [4]u8
	one_rtt_n, one_rtt_open := payload_open(one_rtt_out[:], header[:hn], header[hn:hn + sealed], &h.one_rtt_write, 0)
	testing.expect(t, one_rtt_open == .None && one_rtt_n == 4 && bytes.equal(one_rtt_out[:], one_rtt_plain[:]))
	testing.expect_value(t, handshake_confirm(&h), .None)
	testing.expect(t, h.handshake_discarded && !h.handshake_read.initialized && h.have_one_rtt)
	testing.expect(t, crypto.is_zero_constant_time(h.handshake_secret[:]) == 1)
	_, after := handshake_payload_seal(&h, header[hn:], header[:hn], one_rtt_plain[:], .Handshake, 0)
	testing.expect_value(t, after, .Invalid_Keys)
	_, still_rtt := handshake_payload_seal(&h, header[hn:], header[:hn], one_rtt_plain[:], .One_RTT, 0)
	testing.expect_value(t, still_rtt, .None)
	read_secret := h.one_rtt_read.secret
	testing.expect_value(t, handshake_advance_one_rtt(&h), .None)
	testing.expect(t, h.one_rtt_write.phase == 1 && h.one_rtt_write.update_pending)
	testing.expect(t, h.one_rtt_read.phase == 0 && !h.one_rtt_read.update_pending && h.one_rtt_read.secret == read_secret)
	testing.expect_value(t, handshake_advance_one_rtt(&h), .Invalid_State)
	testing.expect(t, h.one_rtt_write.phase == 1 && h.one_rtt_write.update_pending)
	testing.expect_value(t, handshake_confirm_one_rtt(&h), .None)
	testing.expect(t, h.one_rtt_write.phase == 1 && !h.one_rtt_write.update_pending)
	phase_header: [32]u8
	ph, _, phe := short_header_encode_v1(phase_header[:], {packet_number = 1, packet_number_length = 1, key_phase = true})
	testing.expect_value(t, phe, .None)
	phase_sealed, phase_se := handshake_payload_seal(&h, phase_header[ph:], phase_header[:ph], one_rtt_plain[:], .One_RTT, 1)
	testing.expect(t, phase_se == .None && phase_sealed == 20)
	phase_out: [4]u8
	phase_n, phase_oe := payload_open(phase_out[:], phase_header[:ph], phase_header[ph:ph + phase_sealed], &h.one_rtt_write, 1)
	testing.expect(t, phase_oe == .None && phase_n == 4 && bytes.equal(phase_out[:], one_rtt_plain[:]))
	testing.expect(t, h.one_rtt_write.phase == 1 && !h.one_rtt_write.update_pending)

	testing.expect_value(t, handshake_ingest_crypto(&h, .One_RTT, 2, []u8{'c'}), .None)
	testing.expect_value(t, handshake_ingest_crypto(&h, .One_RTT, 0, []u8{'a', 'b'}), .None)
	stream, stream_err := handshake_crypto_bytes(&h, .One_RTT)
	testing.expect(t, stream_err == .None && bytes.equal(stream, []u8{'a', 'b', 'c'}))
	testing.expect_value(t, handshake_ingest_crypto(&h, .One_RTT, 0, []u8{'z'}), .Overlap_Mismatch)
	protect_expect_zero_keys(t, &h)
}

@(test)
handshake_discard_directions_and_alpn :: proc(t: ^testing.T) {
	cbufs, sbufs: [3][8]u8
	client, server: Handshake
	defer handshake_fail(&client)
	defer handshake_fail(&server)
	testing.expect_value(t, handshake_init(&client, .Client, []string{"h3"}, cbufs[0][:], cbufs[1][:], cbufs[2][:]), .None)
	testing.expect_value(t, handshake_init(&server, .Server, []string{"h3"}, sbufs[0][:], sbufs[1][:], sbufs[2][:]), .None)
	cid := [?]u8{1, 2, 3, 4}
	_, ce := handshake_install_initial(&client, cid[:])
	_, se := handshake_install_initial(&server, cid[:])
	testing.expect(t, ce == .None && se == .None)
	testing.expect_value(t, handshake_note_handshake_packet(&client, false), .None)
	testing.expect(t, client.have_initial)
	testing.expect_value(t, handshake_note_handshake_packet(&server, true), .None)
	testing.expect(t, server.have_initial)
	testing.expect_value(t, handshake_note_handshake_packet(&server, false), .None)
	testing.expect(t, server.initial_discarded && !server.initial.server.initialized)

	rejected: Handshake
	testing.expect_value(t, handshake_init(&rejected, .Client, []string{"h2"}, cbufs[0][:], cbufs[1][:], cbufs[2][:]), .Invalid_ALPN)
	testing.expect(t, rejected.failed && rejected.crypto[0].buf == nil)
	testing.expect_value(t, handshake_init(&rejected, .Client, []string{"h3", "h3"}, nil, nil, nil), .Invalid_ALPN)
	testing.expect_value(t, handshake_init(&rejected, .Client, nil, nil, nil, nil), .Invalid_ALPN)

	small: [4]u8
	bounded: Handshake
	defer handshake_fail(&bounded)
	testing.expect_value(t, handshake_init(&bounded, .Client, []string{"h3"}, small[:], small[:], small[:]), .None)
	_, be := handshake_install_initial(&bounded, cid[:])
	testing.expect_value(t, be, .None)
	testing.expect_value(t, handshake_ingest_crypto(&bounded, .Initial, 0, []u8{1, 2, 3, 4, 5}), .Cap_Overflow)
	protect_expect_zero_keys(t, &bounded)

	space: Handshake
	level_buf: [32]u8
	defer handshake_fail(&space)
	handshake_init(&space, .Client, []string{"h3"}, level_buf[:], level_buf[:], level_buf[:])
	testing.expect_value(t, handshake_note_authenticated_pn(&space, .One_RTT, 0xa82f30ea), .None)
	got, ge := handshake_reconstruct_pn(&space, .One_RTT, 0x9b32, 16)
	testing.expect(t, ge == .None && got == 0xa82f9b32)
	handshake_fail(&space)
	_, failed := handshake_reconstruct_pn(&space, .One_RTT, 0x9b32, 16)
	testing.expect_value(t, failed, .Invalid_Keys)
}

crypto_owner_unchanged :: proc(a, b: ^Crypto_Reassembly) -> bool {
	return raw_data(a.buf) == raw_data(b.buf) &&
		len(a.buf) == len(b.buf) &&
		a.span_count == b.span_count &&
		a.contiguous == b.contiguous &&
		a.received_bytes == b.received_bytes &&
		a.discarded == b.discarded &&
		raw_data(a._external_coverage) == raw_data(b._external_coverage) &&
		len(a._external_coverage) == len(b._external_coverage) &&
		a._inline_coverage == b._inline_coverage
}

@(test)
crypto_minimum_sparse_bytes_bridge_and_overlap_without_allocation :: proc(t: ^testing.T) {
	storage: [16384]u8
	// A window past the inline coverage brings its own.
	coverage: [16384 / 8]u8
	r: Crypto_Reassembly
	one := [1]u8{0xab}
	prefix: [4096]u8
	for &b in prefix {b = 0xab}
	saved := context.allocator
	context.allocator = mem.panic_allocator()
	defer {context.allocator = saved}
	assert(crypto_reassembly_init(&r, storage[:], coverage[:]) == .None)
	// An odd permutation visits every one of4096 nonadjacent offsets. The old
	// span table failed on byte33, although every offset is within this window.
	for i in 0 ..< 4096 {
		slot := (i * 2053) % 4096
		assert(crypto_reassembly_write(&r, u64(4096 + slot * 2), one[:]) == .None)
	}
	assert(r.received_bytes == 4096 && r.span_count == 4096 && r.contiguous == 0)
	for i in 0 ..< 4095 {assert(crypto_reassembly_write(&r, u64(4097 + i * 2), one[:]) == .None)}
	assert(r.received_bytes == 8191 && r.span_count == 1 && r.contiguous == 0)
	assert(crypto_reassembly_write(&r, 0, prefix[:]) == .None)
	assert(r.contiguous == 12287 && r.span_count == 1 && r.received_bytes == 12287)
	assert(crypto_reassembly_write(&r, 4096, prefix[:]) == .None && r.received_bytes == 12287)
	assert(crypto_reassembly_write(&r, 7000, []u8{0xcd}) == .Overlap_Mismatch)
	assert(r.discarded && crypto.is_zero_constant_time(storage[:]) == 1)
	context.allocator = saved
	testing.expect_value(t, len(r.buf), len(storage))
}

@(test)
crypto_coverage_init_failure_is_atomic_and_large_windows_are_explicit :: proc(t: ^testing.T) {
	small: [16]u8
	r: Crypto_Reassembly
	assert(crypto_reassembly_init(&r, small[:]) == .None)
	assert(crypto_reassembly_write(&r, 0, []u8{42}) == .None)
	before := r
	large := make([]u8, CRYPTO_INLINE_WINDOW_MAX + 8193)
	defer delete(large)
	required := crypto_reassembly_coverage_size(len(large))
	coverage := make([]u8, required + 8)
	defer delete(coverage)
	for &b in coverage {b = 0x77}; large[0] = 0x66
	testing.expect_value(t, crypto_reassembly_init(&r, large), .Coverage_Required)
	testing.expect(t, crypto_owner_unchanged(&r, &before))
	testing.expect_value(t, crypto_reassembly_init(&r, large, coverage[:required - 1]), .Coverage_Required)
	testing.expect(t, crypto_owner_unchanged(&r, &before))
	testing.expect_value(t, coverage[0], u8(0x77))
	testing.expect_value(t, large[0], u8(0x66))
	testing.expect_value(t, crypto_reassembly_init(&r, large, large[:required]), .Invalid_Input)
	testing.expect(t, crypto_owner_unchanged(&r, &before))
	testing.expect_value(t, large[0], u8(0x66))
	testing.expect_value(t, crypto_reassembly_init(&r, small[:], r._inline_coverage[:2]), .Invalid_Input)
	testing.expect(t, crypto_owner_unchanged(&r, &before))
	testing.expect_value(t, crypto_reassembly_init(&r, r._inline_coverage[:16]), .Invalid_Input)
	testing.expect(t, crypto_owner_unchanged(&r, &before))
	testing.expect_value(t, crypto_reassembly_init(&r, large, coverage), .None)
	testing.expect_value(t, len(r.buf), len(large))
	testing.expect_value(t, coverage[0], u8(0))
	testing.expect_value(t, coverage[required], u8(0x77))
	testing.expect_value(t, crypto_reassembly_write(&r, u64(len(large) - 1), []u8{0xab}), .None)
	testing.expect_value(t, r.received_bytes, 1)
	testing.expect_value(t, r.span_count, 1)
	crypto_reassembly_discard(&r)
	testing.expect(
		t,
		r.discarded &&
		crypto.is_zero_constant_time(large) == 1 &&
		crypto.is_zero_constant_time(coverage[:required]) == 1,
	)
	testing.expect_value(t, coverage[required], u8(0x77))
}

@(test)
crypto_external_coverage_preview_clone_is_independent_and_rejects_aliases :: proc(t: ^testing.T) {
	size := CRYPTO_INLINE_WINDOW_MAX + 17
	data := make([]u8, size)
	defer delete(data)
	bits := make([]u8, crypto_reassembly_coverage_size(size))
	defer delete(bits)
	scratch := make([]u8, size)
	defer delete(scratch)
	scratch_bits := make([]u8, len(bits))
	defer delete(scratch_bits)
	source, preview: Crypto_Reassembly
	assert(crypto_reassembly_init(&source, data, bits) == .None)
	assert(crypto_reassembly_write(&source, u64(size - 1), []u8{42}) == .None)
	testing.expect_value(t, crypto_reassembly_clone(&preview, &source, scratch), .Coverage_Required)
	testing.expect_value(t, crypto_reassembly_clone(&preview, &source, scratch, scratch_bits), .None)
	assert(crypto_reassembly_write(&preview, 0, []u8{17}) == .None)
	testing.expect(t, preview.contiguous == 1 && source.contiguous == 0 && source.received_bytes == 1)
	testing.expect_value(t, data[0], u8(0))
	testing.expect_value(t, bits[0], u8(0))
	testing.expect_value(t, scratch[0], u8(17))
	before := preview
	testing.expect_value(t, crypto_reassembly_clone(&preview, &source, data, scratch_bits), .Invalid_Input)
	testing.expect(t, crypto_owner_unchanged(&preview, &before))
	testing.expect_value(t, data[size - 1], u8(42))
	testing.expect_value(t, crypto_reassembly_clone(&preview, &source, scratch, bits), .Invalid_Input)
	testing.expect(t, crypto_owner_unchanged(&preview, &before))
	testing.expect_value(t, bits[0], u8(0))
	testing.expect_value(t, scratch[0], u8(17))
	testing.expect_value(t, crypto_reassembly_clone(&source, &source, scratch, scratch_bits), .Invalid_Input)
	crypto_reassembly_discard(&preview)
	testing.expect(t, crypto.is_zero_constant_time(scratch) == 1 && crypto.is_zero_constant_time(scratch_bits) == 1)
	testing.expect_value(t, data[size - 1], u8(42))
	testing.expect_value(t, source.received_bytes, 1)
	crypto_reassembly_discard(&source)
}

@(test)
crypto_inline_clone_owns_external_source_metadata_and_aliasing_payload_is_memmove_safe :: proc(t: ^testing.T) {
	data: [128]u8
	bits: [16]u8
	scratch: [128]u8
	source, preview: Crypto_Reassembly
	assert(crypto_reassembly_init(&source, data[:], bits[:]) == .None)
	assert(crypto_reassembly_write(&source, 2, []u8{1, 2, 3}) == .None)
	testing.expect_value(t, crypto_reassembly_clone(&preview, &source, scratch[:]), .None)
	assert(crypto_reassembly_write(&preview, 0, []u8{9}) == .None)
	testing.expect_value(t, bits[0], u8(0x1c))
	testing.expect_value(t, source.contiguous, 0)
	// Copying an overlapping unreceived source range must snapshot its bytes
	// before coverage updates; the direct write has the same memmove semantics.
	assert(crypto_reassembly_write(&source, 0, data[2:4]) == .None)
	testing.expect_value(t, data[0], u8(1))
	testing.expect_value(t, data[1], u8(2))
	testing.expect_value(t, source.contiguous, 5)
	crypto_reassembly_discard(&source)
	crypto_reassembly_discard(&preview)
}

@(test)
crypto_handshake_larger_explicit_coverage_and_size_accounting :: proc(t: ^testing.T) {
	window := make([]u8, CRYPTO_INLINE_WINDOW_MAX + 1)
	defer delete(window)
	coverage := make([]u8, crypto_reassembly_coverage_size(len(window)))
	defer delete(coverage)
	h: Handshake
	testing.expect_value(
		t,
		handshake_init(&h, .Client, []string{"h3"}, window, nil, nil, {coverage, nil, nil}),
		.None,
	)
	testing.expect_value(t, len(h.crypto[0].buf), len(window))
	testing.expect_value(t, handshake_ingest_crypto(&h, .Initial, u64(len(window) - 1), []u8{42}), .None)
	testing.expect_value(t, h.crypto[0].received_bytes, 1)
	handshake_fail(&h)
	testing.expect(t, crypto.is_zero_constant_time(window) == 1 && crypto.is_zero_constant_time(coverage) == 1)
	testing.expect_value(t, CRYPTO_INLINE_COVERAGE_BYTES, 512)
	// What an established connection keeps of its handshake (the transport's
	// copy): no coverage for windows it does not have. It was 27,088 bytes.
	testing.expectf(t, size_of(Handshake) < 4096, "a Handshake is %d bytes", size_of(Handshake))
	fmt.printf(
		"CRYPTO bitmap metadata=%d owner=%d Handshake=%d external_74753_window_metadata=%d no-frame-allocation\n",
		CRYPTO_INLINE_COVERAGE_BYTES,
		size_of(Crypto_Reassembly),
		size_of(Handshake),
		crypto_reassembly_coverage_size(74753),
	)
}

// Fixed seed, bounded rounds: transport parameters for a client and a server
// (the required connection ids plus a random subset of valid numeric
// parameters, an unknown one and a retry binding), then flipped, overwritten,
// truncated and noise copies. The validator must return an error value
// without panicking or reading outside the input; the unmutated seed must
// validate.
@(test)
transport_parameters_validate_survives_mutated_and_random_parameters :: proc(t: ^testing.T) {
	state := u64(0xff51afd7ed558ccd)
	accepted := 0
	for _ in 0 ..< FUZZ_ROUNDS {
		ctx := tp_context(Role(fuzz_next(&state) % 2))
		if ctx.sender == .Server && fuzz_next(&state) % 3 == 0 {
			ctx.retry_used = true
			ctx.retry_source_id = tp_source[:3]
		}
		storage: [256]u8
		at := tp_base(storage[:], ctx)
		if ctx.retry_used do tp_put(storage[:], &at, 0x10, ctx.retry_source_id)
		numeric := [?]struct {
			id:    u64,
			limit: u64,
			base:  u64,
		}{{1, 100_000, 0}, {3, 60_000, 1200}, {4, 1 << 20, 0}, {5, 1 << 20, 0}, {6, 1 << 20, 0}, {7, 1 << 20, 0}, {8, 1000, 0}, {9, 1000, 0}, {0x0a, 20, 0}, {0x0b, 16_000, 0}, {0x0e, 60, 2}}
		for parameter in numeric {
			if fuzz_next(&state) % 2 == 0 do continue
			value: [8]u8
			n, _ := varint_encode(value[:], parameter.base + fuzz_next(&state) % (parameter.limit + 1))
			tp_put(storage[:], &at, parameter.id, value[:n])
		}
		if fuzz_next(&state) % 2 == 0 do tp_put(storage[:], &at, 0x0c, nil)
		if fuzz_next(&state) % 2 == 0 do tp_put(storage[:], &at, 0x2ab2, []u8{1, 2, 3})
		input, mutated := fuzz_mutate_bytes(&state, storage[:at])
		result := transport_parameters_validate(input, ctx)
		if !mutated do testing.expect_value(t, result, Transport_Parameter_Error.None)
		if result == .None do accepted += 1
		other := ctx
		other.sender = .Client if ctx.sender == .Server else .Server
		_ = transport_parameters_validate(input, other)
	}
	log.infof("transport_parameters_validate: %d of %d rounds accepted", accepted, FUZZ_ROUNDS)
}

// Seals a 1-RTT packet numbered pn into packet under keys, with cipher when
// given, and protects its header. Returns its length and its header's.
one_rtt_seal :: proc(
	t: ^testing.T,
	packet: []u8,
	keys: ^Packet_Keys,
	cipher: ^Packet_Cipher,
	pn: u64,
	phase: bool,
) -> (n, hn: int) {
	plain: [24]u8

	for &b, i in plain {
		b = u8(i) ~ u8(pn)
	}

	header := Short_Header {
		packet_number        = u32(pn),
		packet_number_length = 2,
		key_phase            = phase,
	}
	he: Error
	hn, _, he = short_header_encode_v1(packet, header)
	testing.expect_value(t, he, Error.None)
	sealed, se := payload_seal(packet[hn:], packet[:hn], plain[:], keys, pn, cipher = cipher)
	testing.expect_value(t, se, Protection_Error.None)
	n = hn + sealed
	applied := header_protection_apply(packet[:n], keys, .One_RTT, cipher = cipher)
	testing.expect_value(t, applied, Protection_Error.None)
	return
}

// Removes the header protection of a packet one_rtt_seal made and opens it
// under h's read keys, with ciphers when given. Returns the AES keys expanded
// on the way and how the open ended.
one_rtt_open :: proc(
	t: ^testing.T,
	h: ^Handshake,
	ciphers: ^One_RTT_Ciphers,
	packet: []u8,
	n, hn: int,
	pn: u64,
) -> (keyings: int, e: Protection_Error) {
	before := aes_keyings
	removed := handshake_header_protection_remove(h, packet[:n], .One_RTT, ciphers = ciphers)
	testing.expect_value(t, removed, Protection_Error.None)
	opened: [24]u8
	_, e = handshake_payload_open(
		h,
		opened[:],
		packet[:hn],
		packet[hn:n],
		.One_RTT,
		pn,
		ciphers = ciphers,
	)

	return aes_keyings - before, e
}

// Seals pn under h's write keys and opens it under its read keys, with
// ciphers; returns the keyings of both and how the open ended.
one_rtt_round_trip :: proc(
	t: ^testing.T,
	h: ^Handshake,
	ciphers: ^One_RTT_Ciphers,
	pn: u64,
	phase: bool,
) -> (int, Protection_Error) {
	packet: [64]u8
	write := &ciphers.write if ciphers != nil else nil
	before := aes_keyings
	n, hn := one_rtt_seal(t, packet[:], &h.one_rtt_write, write, pn, phase)
	sealing := aes_keyings - before
	opening, e := one_rtt_open(t, h, ciphers, packet[:], n, hn, pn)
	return sealing + opening, e
}

// The AES-128-GCM 1-RTT keys are keyed once, when installed and at each key
// update, never for a packet: sealing, protecting headers and opening with
// their contexts keys nothing, whichever path an open takes: the current
// keys, the trial of the next keys, the previous keys for a packet reordered
// across an update, or the refusal of a second update (RFC 9001 sections 6.3
// and 9.5: the time an open takes must not tell the key phase). Without the
// contexts every packet keys both keys both ways.
@(test)
one_rtt_packets_key_no_aes :: proc(t: ^testing.T) {
	h: Handshake
	defer handshake_fail(&h)
	ciphers: One_RTT_Ciphers
	defer one_rtt_ciphers_wipe(&ciphers)
	key, hp: [16]u8
	iv: [12]u8
	secret: [32]u8

	for i in 0 ..< 16 {
		key[i] = u8(i + 1)
		hp[i] = u8(0x40 + i)
	}

	for i in 0 ..< 32 {
		secret[i] = u8(0x80 + i)
	}

	for keys in ([?]^Packet_Keys{&h.one_rtt_write, &h.one_rtt_read}) {
		e := packet_keys_set_aes(keys, key[:], iv[:], hp[:], secret[:], true)
		testing.expect_value(t, e, Protection_Error.None)
	}

	h.have_one_rtt = true
	h.handshake_complete = true
	keyed, opened := one_rtt_round_trip(t, &h, nil, 0, false)
	testing.expect(t, keyed == 4 && opened == .None)
	stale := aes_stale_keyings
	before := aes_keyings
	one_rtt_ciphers_key(&ciphers, &h)
	// GCM and header protection ECB each way, and the read keys' next
	// generation's GCM.
	testing.expect_value(t, aes_keyings - before, 5)

	for pn in u64(1) ..< 8 {
		keyed, opened = one_rtt_round_trip(t, &h, &ciphers, pn, false)
		testing.expect(t, keyed == 0 && opened == .None)
	}

	// A forged packet of the other phase fails the trial of the next keys,
	// with a context keyed ahead.
	forged := h.one_rtt_write
	forged.key[0] ~= 0xff
	forged.phase = 1
	packet: [64]u8
	n, hn := one_rtt_seal(t, packet[:], &forged, nil, 8, true)
	keyed, opened = one_rtt_open(t, &h, &ciphers, packet[:], n, hn, 8)
	testing.expect(t, keyed == 0 && opened == .Authentication_Failed)
	old := h.one_rtt_write
	// An update keys the write keys' contexts once (connection's
	// advance_write_keys). The reader's first packet of the new phase opens
	// with the next generation's context, which becomes the current one; the
	// generation after it is keyed, once.
	before = aes_keyings
	testing.expect_value(t, handshake_advance_one_rtt(&h), Session_Error.None)
	packet_cipher_key(&ciphers.write, &h.one_rtt_write)
	testing.expect_value(t, aes_keyings - before, 2)
	keyed, opened = one_rtt_round_trip(t, &h, &ciphers, 9, true)
	testing.expect(t, keyed == 1 && opened == .None)
	testing.expect(t, h.one_rtt_read.phase == 1 && h.one_rtt_read.update_pending)
	// A packet of the old phase reordered across the update opens with the
	// previous generation's context.
	n, hn = one_rtt_seal(t, packet[:], &old, nil, 6, false)
	keyed, opened = one_rtt_open(t, &h, &ciphers, packet[:], n, hn, 6)
	testing.expect(t, keyed == 0 && opened == .None)
	// One of the old phase numbered after the update is a second update
	// before the first is confirmed: refused after an open with a context
	// keyed ahead.
	n, hn = one_rtt_seal(t, packet[:], &old, nil, 10, false)
	keyed, opened = one_rtt_open(t, &h, &ciphers, packet[:], n, hn, 10)
	testing.expect(t, keyed == 0 && opened == .Key_Update_Disabled)

	for pn in u64(11) ..< 16 {
		keyed, opened = one_rtt_round_trip(t, &h, &ciphers, pn, true)
		testing.expect(t, keyed == 0 && opened == .None)
	}

	testing.expect_value(t, aes_stale_keyings, stale)
	// Keys changed behind the contexts' back are caught, and keyed again.
	h.one_rtt_write.key[0] ~= 1
	h.one_rtt_read.key[0] ~= 1
	keyed, opened = one_rtt_round_trip(t, &h, &ciphers, 16, true)
	testing.expect(t, keyed == 4 && opened == .None)
	testing.expect_value(t, aes_stale_keyings - stale, 2)
	keyed, opened = one_rtt_round_trip(t, &h, &ciphers, 17, true)
	testing.expect(t, keyed == 0 && opened == .None)
	one_rtt_ciphers_wipe(&ciphers)
	testing.expect(t, !ciphers.read.keyed && !ciphers.write.keyed)
	testing.expect(t, !ciphers.read_generations.has_next && !ciphers.read_generations.has_previous)
	testing.expect(t, crypto.is_zero_constant_time(ciphers.write.key[:]) == 1)
	testing.expect(t, crypto.is_zero_constant_time(ciphers.read_generations.next_key[:]) == 1)
}
