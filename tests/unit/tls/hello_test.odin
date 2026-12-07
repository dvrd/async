package tls

import "core:bytes"
import "core:crypto/x509"
import "core:log"
import "core:mem"
import "core:net"
import "core:testing"
import "core:time"

@(private)
layout_test_hello :: proc(conn: ^Conn, extended: bool) -> int {
	hello := Client_Hello {
		server_name    = "fixture.example",
		alpn_protocols = {"http/1.1"},
	}
	for &value, i in hello.random {value = byte(i)}
	size, error := engine_client_hello_encode(conn.client_hello[:], hello)
	assert(error == nil)
	if extended {
		// Insert two legacy suites into the offered cipher vector, preserving
		// every extension. This is a layout fixture, not a shipped dual offer.
		copy(conn.client_hello[47:size + 4], conn.client_hello[43:size])
		conn.client_hello[39], conn.client_hello[40] = 0, 6
		conn.client_hello[43], conn.client_hello[44] = 0xc0, 0x2f
		conn.client_hello[45], conn.client_hello[46] = 0xc0, 0x2b
		size += 4
		retry_put_u24(conn.client_hello[:], 1, size - 4)
	}
	conn.client_hello_size = size
	return size
}

@(private)
layout_test_outputs_seed :: proc(conn: ^Conn) {
	for &value in conn.retry_client_hello {value = 0xa5}
	for &value in conn.retry_transcript {value = 0xb6}
	conn.retry_client_hello_size = 7
}

@(private)
layout_test_reject_preserves :: proc(t: ^testing.T, conn: ^Conn, retry, cookie: []byte, expected: Error) {
	first := conn.client_hello
	hello_output, transcript_output := conn.retry_client_hello, conn.retry_transcript
	hello_size, transcript_size := conn.retry_client_hello_size, conn.retry_transcript_size
	phase := conn.phase
	previous := context.allocator
	context.allocator = mem.panic_allocator()
	result := client_hello_retry_prepare(conn, retry, cookie)
	context.allocator = previous
	testing.expect_value(t, result, expected)
	testing.expect_value(t, conn.client_hello, first)
	testing.expect_value(t, conn.retry_client_hello, hello_output)
	testing.expect_value(t, conn.retry_transcript, transcript_output)
	testing.expect_value(t, conn.retry_client_hello_size, hello_size)
	testing.expect_value(t, conn.retry_transcript_size, transcript_size)
	testing.expect_value(t, conn.phase, phase)
}

@(test)
client_hello_layout_checks_all_prefixes_and_variable_vectors :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	for extended in ([2]bool{false, true}) {
		size := layout_test_hello(conn, extended)
		before := conn.client_hello
		layout, valid := client_hello_layout_decode(conn.client_hello[:size])
		testing.expect(t, valid)
		testing.expect_value(t, layout.cipher_size, extended ? 6 : 2)
		testing.expect_value(t, layout.extensions_length_offset, extended ? 49 : 45)
		for split in 0 ..< size {
			_, short_valid := client_hello_layout_decode(conn.client_hello[:split])
			testing.expect(t, !short_valid)
		}
		testing.expect_value(t, conn.client_hello, before)
	}
	// A session ID is structurally valid, while our no-resumption retry profile
	// still requires the empty ID. The parser must locate all later vectors.
	size := layout_test_hello(conn, false)
	copy(conn.client_hello[40:size + 1], conn.client_hello[39:size])
	conn.client_hello[38], conn.client_hello[39] = 1, 0x7e
	size += 1
	retry_put_u24(conn.client_hello[:], 1, size - 4)
	conn.client_hello_size = size
	layout, valid := client_hello_layout_decode(conn.client_hello[:size])
	testing.expect(t, valid)
	testing.expect_value(t, layout.session_size, 1)
	testing.expect_value(t, layout.extensions_length_offset, 46)
	layout_test_outputs_seed(conn)
	layout_test_reject_preserves(t, conn, nil, []byte{1}, .Invalid_Retry_Client_Hello)
}

ALPN_Bind_Probe :: struct {
	writes: int,
}

alpn_bind_read :: proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {
	_ = data
	_ = dst
	return 0, net.Connection_Error.Peer_Closed
}

alpn_bind_write :: proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
	_ = src
	(cast(^ALPN_Bind_Probe)data).writes += 1
	return 0, net.Connection_Error.Peer_Closed
}

alpn_bind_close :: proc(data: rawptr) -> net.Network_Error {
	_ = data
	return {}
}

alpn_bind_submit :: proc(
	data: rawptr,
	op: ^net.Async_Operation,
	kind: net.Async_Operation_Kind,
	buffer: []u8,
	deadline: time.Tick,
) -> net.Network_Error {
	_ = op
	_ = kind
	_ = buffer
	_ = deadline
	(cast(^ALPN_Bind_Probe)data).writes += 1
	return net.Connection_Error.Invalid_Connection
}

alpn_bind_cancel :: proc(data: rawptr, op: ^net.Async_Operation) -> net.Network_Error {
	_ = data
	_ = op
	return {}
}

alpn_bind_schedule :: proc(data: rawptr, callback: proc(rawptr), user_data: rawptr) {
	_ = data
	_ = callback
	_ = user_data
}

@(test)
alpn_transport_tcp_and_quic_offers_do_not_share_a_stack :: proc(t: ^testing.T) {
	testing.expect_value(t, engine_alpn_transport_offers(.TCP, nil), .None)
	for protocols in ([?][]string{{"http/1.1"}, {"h2"}, {"http/1.1", "h2"}, {"h2", "http/1.1"}}) {
		testing.expect_value(t, engine_alpn_transport_offers(.TCP, protocols), .None)
	}
	for protocols in ([?][]string {
			{"h3"},
			{"http/1.1", "h3"},
			{"h2", "h3"},
			{""},
			{"http/2"},
			{"H3"},
			{"private/client"},
		}) {
		testing.expect_value(t, engine_alpn_transport_offers(.TCP, protocols), .Invalid_ALPN)
	}
	h3 := [1]string{ALPN_H3}
	testing.expect_value(t, engine_alpn_transport_offers(.QUIC, h3[:]), .None)
	testing.expect_value(t, engine_alpn_transport_offers(.QUIC, nil), .Invalid_ALPN)
	for protocols in ([?][]string{{"h2"}, {"http/1.1"}, {"h3", "h3"}, {"H3"}, {"h3", "http/1.1"}}) {
		testing.expect_value(t, engine_alpn_transport_offers(.QUIC, protocols), .Invalid_ALPN)
	}
	// The codec stays opaque. Refusal is the TCP entry, not a replaced handshake.
	wire: [MAX_CLIENT_HELLO_SIZE]u8
	n, encode_error := engine_client_hello_encode(wire[:], {server_name = "localhost", alpn_protocols = h3[:]})
	testing.expect_value(t, encode_error, nil)
	testing.expect(t, n > 0)

	root: x509.Certificate
	base := Config {
		server_name = "localhost",
		root_cas    = {&root},
	}
	testing.expect_value(t, engine_config_validate(base), .None)
	h3_config := base
	h3_config.next_protos = h3[:]
	testing.expect_value(t, engine_config_validate(h3_config), .None)

	probe: ALPN_Bind_Probe
	transport := net.Connection {
		data  = &probe,
		read  = alpn_bind_read,
		write = alpn_bind_write,
		close = alpn_bind_close,
	}
	conn := new(Conn)
	defer free(conn)
	testing.expect_value(t, engine_client(conn, transport, h3_config), .Invalid_ALPN)
	testing.expect_value(t, probe.writes, 0)
	testing.expect_value(t, conn.phase, .Uninitialized)

	mixed := [2]string{"http/1.1", "h3"}
	mixed_config := base
	mixed_config.next_protos = mixed[:]
	testing.expect_value(t, engine_client(conn, transport, mixed_config), .Invalid_ALPN)
	testing.expect_value(t, probe.writes, 0)

	h2 := [2]string{"http/1.1", "h2"}
	h2_config := base
	h2_config.next_protos = h2[:]
	testing.expect_value(t, engine_client(conn, transport, h2_config), .None)
	testing.expect_value(t, probe.writes, 0)
	testing.expect_value(t, len(conn.config.next_protos), 2)
	testing.expect_value(t, conn.config.next_protos[0], ALPN_HTTP11)
	testing.expect_value(t, conn.config.next_protos[1], ALPN_H2)
	conn^ = {}
	testing.expect_value(t, engine_client(conn, transport, base), .None)
	testing.expect_value(t, len(conn.config.next_protos), 0)
	testing.expect_value(t, probe.writes, 0)

	dial_conn := new(Conn)
	defer free(dial_conn)
	// Port 1 would be a TCP failure if this check regressed past dial_tcp.
	dialed := engine_dial(dial_conn, "127.0.0.1", 1, h3_config)
	testing.expect_value(t, dialed, Error(Client_Error.Invalid_ALPN))
	testing.expect_value(t, dial_conn.phase, .Uninitialized)
	testing.expect_value(t, probe.writes, 0)

	async_conn := new(Async_Conn)
	defer free(async_conn)
	underlying := net.Async_Connection {
		data   = &probe,
		submit = alpn_bind_submit,
		cancel = alpn_bind_cancel,
	}
	executor := net.Async_Executor {
		schedule = alpn_bind_schedule,
	}
	testing.expect_value(t, engine_async_client(async_conn, underlying, executor, h3_config), .Invalid_ALPN)
	testing.expect_value(t, probe.writes, 0)
	testing.expect(t, !async_conn.initialized)
}

// Without TLS 1.2 the Compatible hello offers TLS 1.3 alone: one suite, one
// version, and none of the TLS 1.2 extensions.
@(test)
compatible_hello_without_tls12_offers_tls13_alone :: proc(t: ^testing.T) {
	hello := Client_Hello {
		server_name    = "fixture.example",
		alpn_protocols = {"http/1.1"},
	}
	for tls12 in ([]bool{true, false}) {
		storage: [1024]u8
		size, error := compatible_client_hello_encode(storage[:], hello, tls12)
		testing.expect_value(t, error, nil)
		wire := storage[:size]
		testing.expect_value(t, 4 + handshake_body_size(wire), size)
		layout, valid := client_hello_layout_decode(wire)
		testing.expect(t, valid)
		testing.expect(t, client_hello_layout_has_cipher(wire, layout, u16(Cipher_Suite.TLS_AES_128_GCM_SHA256)))
		testing.expect_value(t, client_hello_layout_has_cipher(wire, layout, 0xc02f), tls12)
		testing.expect_value(t, client_hello_layout_has_cipher(wire, layout, 0xc02b), tls12)
		versions := resumption_extension_offset(wire, u16(Extension_Type.Supported_Versions))
		testing.expect(t, versions > 0)
		testing.expect_value(t, int(hello_u16(wire, versions + 2)), 5 if tls12 else 3)
		testing.expect_value(t, hello_u16(wire, versions + 5), VERSION_TLS_1_3)
		for kind in ([]u16{u16(Extension_Type.Ec_Point_Formats), u16(EXTENSION_EXTENDED_MASTER_SECRET), u16(Extension_Type.Renegotiaton_Info)}) {
			testing.expect_value(t, resumption_extension_offset(wire, kind) > 0, tls12)
		}
		testing.expect(t, resumption_extension_offset(wire, u16(Extension_Type.Key_Share)) > 0)
		testing.expect(t, resumption_extension_offset(wire, u16(Extension_Type.Application_Layer_Protocol_Negotiation)) > 0)
	}
}

// A TLS 1.3 ServerHello with an empty session id: suite, an X25519 share
// unless share is false, and a pre_shared_key selecting psk_index when it is
// not negative.
sh_test_server_hello :: proc(dst: []u8, suite: u16 = 0x1301, share := true, psk_index := -1) -> []u8 {
	at := 4
	hello_put_u16(dst, &at, 0x0303)
	for i in 0 ..< 32 {dst[at + i] = u8(i + 1)}; at += 32
	dst[at] = 0; at += 1
	hello_put_u16(dst, &at, suite)
	dst[at] = 0; at += 1
	extensions_at := at
	at += 2
	hello_put_u16(dst, &at, 43)
	hello_put_u16(dst, &at, 2)
	hello_put_u16(dst, &at, 0x0304)
	if share {
		hello_put_u16(dst, &at, 51)
		hello_put_u16(dst, &at, 36)
		hello_put_u16(dst, &at, u16(Named_Group.X25519))
		hello_put_u16(dst, &at, 32)
		for i in 0 ..< 32 {dst[at + i] = 9}; at += 32
	}
	if psk_index >= 0 {
		hello_put_u16(dst, &at, 41)
		hello_put_u16(dst, &at, 2)
		hello_put_u16(dst, &at, u16(psk_index))
	}
	retry_put_u16(dst, extensions_at, u16(at - extensions_at - 2))
	dst[0] = 2
	retry_put_u24(dst, 1, at - 4)
	return dst[:at]
}

// RFC 8446 §4.2.11: the server selects one of the identities the client
// offered, and the client offers one; a PSK in psk_dhe_ke mode still carries
// the server's key_share (§4.2.9).
@(test)
server_hello_pre_shared_key_selection_checks :: proc(t: ^testing.T) {
	storage: [128]u8
	hello, err := engine_server_hello_decode(sh_test_server_hello(storage[:], psk_index = 0), true)
	testing.expect_value(t, err, nil)
	testing.expect(t, hello.psk_selected)
	_, err = engine_server_hello_decode(sh_test_server_hello(storage[:], psk_index = 1), true)
	testing.expect_value(t, err, Error(.Unsolicited_Extension))
	_, err = engine_server_hello_decode(sh_test_server_hello(storage[:], psk_index = 0), false)
	testing.expect_value(t, err, Error(.Unsolicited_Extension))
	_, err = engine_server_hello_decode(sh_test_server_hello(storage[:], share = false, psk_index = 0), true)
	testing.expect_value(t, err, Error(.Missing_Key_Share))
}

// The server_name a ClientHello carries, or "" without the extension.
sni_test_name :: proc(wire: []u8) -> string {
	at := resumption_extension_offset(wire, u16(Extension_Type.Server_Name))
	if at < 0 do return ""
	// extension type, size, list size, name type, name size, name.
	assert(wire[at + 6] == 0)
	return string(wire[at + 9:][:hello_u16(wire, at + 7)])
}

// RFC 6066 section 3: HostName is a fully qualified name without the
// trailing dot. A server name written with one is sent without it, by the
// Compatible and the Upstream offers alike.
@(test)
client_hello_sends_a_trailing_dot_name_without_the_dot :: proc(t: ^testing.T) {
	storage: [1024]u8
	size, error := engine_client_hello_encode(storage[:], {server_name = "example.com."})
	testing.expect_value(t, error, nil)
	testing.expect_value(t, sni_test_name(storage[:size]), "example.com")
	for offer in ([]Client_Offer{.Compatible, .Upstream}) {
		conn := new(Conn)
		defer free(conn)
		defer handshake_keys_clear(conn)
		conn.phase = .Handshake_Pending
		conn.config = {server_name = "example.com.", offer = offer}
		testing.expect_value(t, engine_client_hello_prepare(conn), nil)
		testing.expectf(t, sni_test_name(conn.client_hello[:conn.client_hello_size]) == "example.com", "%v: SNI %q", offer, sni_test_name(conn.client_hello[:conn.client_hello_size]))
	}
}

// A host named with '_' (RFC 2181 section 11 lets a DNS label hold any byte)
// can be dialed: the name goes into SNI and is verified against the
// certificate. A space, an empty label or a bracketed address cannot.
@(test)
client_server_name_accepts_an_underscore :: proc(t: ^testing.T) {
	for name in ([]string{"my_host.internal", "_srv.example", "a_b", "localhost", "127.0.0.1", "::1"}) {
		testing.expectf(t, server_name_valid(name), "%q", name)
	}
	for name in ([]string{"", "a b", "a..b", "-a.b", "[::1]", "a:b"}) {
		testing.expectf(t, !server_name_valid(name), "%q", name)
	}
}

// The Compatible hello of every dial offers what Go's client offers for
// the server's certificate and key exchange (RFC 8446 sections 4.2.3 and
// 4.2.7): ECDSA P-256 and P-384, RSA-PSS-RSAE and PKCS#1 v1.5 with SHA-256,
// SHA-384 and SHA-512, Ed25519, and the groups X25519, P-256 and P-384, still
// with one X25519 share. A server with a P-384 or PSS-SHA384 key, or one that
// takes only P-384, could not answer the narrower lists. The legacy session
// id is the one given (middlebox compatibility mode, appendix D.4).
@(test)
compatible_hello_offers_the_wider_lists :: proc(t: ^testing.T) {
	hello := Client_Hello {
		server_name = "fixture.example",
	}
	session_id: [32]u8
	for &b, i in session_id {b = u8(0xa0 + i)}
	for tls12 in ([]bool{true, false}) {
		storage: [1024]u8
		size, error := compatible_client_hello_encode(storage[:], hello, tls12, session_id[:])
		testing.expect_value(t, error, nil)
		wire := storage[:size]
		testing.expect_value(t, 4 + handshake_body_size(wire), size)
		layout, valid := client_hello_layout_decode(wire)
		testing.expect(t, valid)
		testing.expect_value(t, layout.session_size, 32)
		testing.expect(t, bytes.equal(wire[39:71], session_id[:]))

		list :: proc(wire: []u8, kind: u16) -> []u8 {
			at := resumption_extension_offset(wire, kind)
			if at < 0 {return nil}
			return wire[at + 6:][:int(hello_u16(wire, at + 4))]
		}
		for kind in ([]u16{u16(Extension_Type.Signature_Algorithms), u16(Extension_Type.Signature_Algorithms_Cert)}) {
			schemes := list(wire, kind)
			testing.expect_value(t, len(schemes), 2 * len(COMPATIBLE_HELLO_SIGNATURE_SCHEMES))
			for scheme in ([]Signature_Scheme{.Ecdsa_Secp384r1_Sha384, .Rsa_Pss_Rsae_Sha384, .Rsa_Pss_Rsae_Sha512, .Rsa_Pkcs1_Sha384, .Rsa_Pkcs1_Sha512, .Ecdsa_Secp256r1_Sha256, .Rsa_Pss_Rsae_Sha256, .Rsa_Pkcs1_Sha256, .Ed25519}) {
				found := false
				for i := 0; i + 1 < len(schemes); i += 2 {
					found ||= Signature_Scheme(hello_u16(schemes, i)) == scheme
				}
				testing.expectf(t, found, "%v in extension %d", scheme, kind)
			}
		}
		groups := list(wire, u16(Extension_Type.Supported_Groups))
		testing.expect(t, bytes.equal(groups, []u8{0, 29, 0, 23, 0, 24}))
		shares := list(wire, u16(Extension_Type.Key_Share))
		testing.expect_value(t, len(shares), 4 + 32)
		testing.expect_value(t, hello_u16(shares, 0), u16(Named_Group.X25519))
	}
	// The QUIC profile verifies the same schemes.
	storage: [1024]u8
	size, error := engine_client_hello_encode(storage[:], hello)
	testing.expect_value(t, error, nil)
	at := resumption_extension_offset(storage[:size], u16(Extension_Type.Signature_Algorithms))
	testing.expect_value(t, int(hello_u16(storage[:], at + 4)), 2 * len(COMPATIBLE_SIGNATURE_SCHEMES))
}

// Fixed seed, bounded rounds: TLS 1.3 ServerHellos from sh_test_server_hello
// (suite, share and pre_shared_key vary), then flipped, overwritten,
// truncated and noise copies. The decoder must return an error, or a hello
// whose suite is compatible, whose key share fits its storage and whose PSK
// flag only appears when allowed; the unmutated seed must decode.
@(test)
engine_server_hello_decode_survives_mutated_and_random_hellos :: proc(t: ^testing.T) {
	state := u64(0xd1b54a32d192ed03)
	accepted := 0
	for _ in 0 ..< FUZZ_ROUNDS {
		storage: [128]u8
		suite := u16(0x1301)
		if fuzz_next(&state) % 4 == 0 do suite = u16(fuzz_next(&state))
		psk_index := int(fuzz_next(&state) % 3) - 1
		allow_psk := fuzz_next(&state) % 2 == 0
		wire := sh_test_server_hello(storage[:], suite, true, psk_index)
		input, mutated := fuzz_mutate_bytes(&state, wire)
		hello, err := engine_server_hello_decode(input, allow_psk)
		if !mutated && suite == 0x1301 && (psk_index < 0 || (psk_index == 0 && allow_psk)) {
			testing.expect_value(t, err, nil)
		}
		if err != nil do continue
		accepted += 1
		suite_ok := false
		for compatible in COMPATIBLE_CIPHER_SUITES {
			suite_ok ||= hello.cipher_suite == compatible
		}
		testing.expect(t, suite_ok)
		testing.expect(t, hello.key_share_size >= 0 && hello.key_share_size <= MAX_KEY_SHARE_SIZE)
		testing.expect(t, allow_psk || !hello.psk_selected)
	}
	log.infof("engine_server_hello_decode: %d of %d rounds accepted", accepted, FUZZ_ROUNDS)
}

// Fixed seed, bounded rounds: ClientHellos written by engine_client_hello_encode
// (with and without the two extra legacy suites), then mutated copies. The
// layout decoder must report invalid, or offsets that lie inside the wire in
// order; the unmutated seed must be valid.
@(test)
client_hello_layout_decode_survives_mutated_and_random_hellos :: proc(t: ^testing.T) {
	state := u64(0xa0761d6478bd642f)
	accepted := 0
	conn := new(Conn)
	defer free(conn)
	for _ in 0 ..< FUZZ_ROUNDS {
		size := layout_test_hello(conn, fuzz_next(&state) % 2 == 0)
		input, mutated := fuzz_mutate_bytes(&state, conn.client_hello[:size])
		layout, valid := client_hello_layout_decode(input)
		if !mutated do testing.expect(t, valid)
		if !valid do continue
		accepted += 1
		n := len(input)
		testing.expect(t, layout.session_size >= 0 && layout.session_size <= 32)
		testing.expect(t, layout.cipher_offset >= 0 && layout.cipher_offset + layout.cipher_size <= n)
		testing.expect(t, layout.extensions_length_offset >= layout.cipher_offset + layout.cipher_size)
		testing.expect(t, layout.extensions_offset >= layout.extensions_length_offset)
		testing.expect(t, layout.extensions_offset + layout.extensions_size <= n)
	}
	log.infof("client_hello_layout_decode: %d of %d rounds accepted", accepted, FUZZ_ROUNDS)
}

// The extensions length of a ServerHello is the rest of the message, and the
// supported_versions extension is two octets.
@(test)
server_hello_decode_reports_extension_length_mismatch :: proc(t: ^testing.T) {
	storage: [128]u8
	wire := sh_test_server_hello(storage[:])
	extensions_length_at :: 42
	retry_put_u16(wire, extensions_length_at, retry_u16(wire, extensions_length_at) + 1)
	_, err := engine_server_hello_decode(wire, false)
	testing.expect_value(t, err, Error(Hello_Error.Extension_Length_Mismatch))

	wire = sh_test_server_hello(storage[:])
	supported_versions_size_at :: 46
	retry_put_u16(wire, supported_versions_size_at, 3)
	_, err = engine_server_hello_decode(wire, false)
	testing.expect_value(t, err, Error(Hello_Error.Extension_Length_Mismatch))
}
