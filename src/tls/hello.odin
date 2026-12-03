package tls

import "core:bytes"
import "core:crypto/aes"
import "core:crypto/ecdh"
import "core:crypto/mlkem"
import "core:net"
import "core:strings"

// ClientHello wire format

// Handshake_Type, Extension_Type, Cipher_Suite, Named_Group and
// Signature_Scheme are the declarations in internal.odin. The values below are the ones this client needs that
// those enumerations do not name.

// extended_master_secret, RFC 7627. Offered only for the TLS 1.2 fallback.
@(private)
EXTENSION_EXTENDED_MASTER_SECRET :: Extension_Type(23)

@(private)
VERSION_TLS_1_3 :: cast(u16)0x0304
MAX_SERVER_NAME_SIZE :: 253
// Includes the four-byte handshake header; excludes the record header.
// The extra 32 bytes cover the dual TLS 1.3/1.2 offer used by the live
// handshake. client_hello_encode itself stays the TLS 1.3-only profile.
// MAX_RESUMPTION_EXTENSION fits one psk_dhe_ke offer and no early_data.
// The extra 4 bytes are the empty early_data extension used only when opted in.
// The Upstream offer replaces the fixed 139-byte TLS 1.3 part by
// MAX_UPSTREAM_OFFER_SIZE: three suites, every upstream signature scheme and
// a key share for each of the five groups.
MAX_CLIENT_HELLO_SIZE :: MAX_UPSTREAM_OFFER_SIZE + MAX_SERVER_NAME_SIZE + 6 + MAX_ALPN_OFFER_BYTES + 32 + MAX_RESUMPTION_EXTENSION + 4

// Header, version, random, session id, suites, compression, extension
// length, supported_versions, server_name framing, signature_algorithms,
// supported_groups, key_share, renegotiation_info and ec_point_formats for
// the Upstream offer.
MAX_UPSTREAM_OFFER_SIZE :: 4 + 2 + 32 + 1 + LEGACY_SESSION_ID_SIZE + 2 + 2 * 3 + 2 + 2 + 7 + 9 + 6 + 2 * 16 + 6 + 2 * 5 + 6 + 5 * 4 + 1216 + 56 + 97 + 32 + 65 + 5 + 6

Client_Hello :: struct {
	server_name:       string,
	random:            [32]u8,
	x25519_public_key: [32]u8,
	alpn_protocols:    []string,
}

// Accept IP literals for certificate verification, but omit them from SNI.
// DNS names must already be ASCII (use IDNA conversion before configuring).
// A label may hold '_' as well as letters, digits and '-': hosts named
// with one exist, and RFC 2181 section 11 lets a DNS label hold any byte.
@(private)
server_name_valid :: proc(server_name: string) -> bool {
	name := server_name

	if len(name) == 0 do return false

	if strings.contains(name, ":") {
		// Accept bare IPv6, excluding bracketed endpoints and IPv4:port.
		_, valid_ipv6 := net.parse_ip6_address(name)

		return valid_ipv6 && name[0] != '['
	}

	if net.parse_address(name) != nil do return true

	name = strings.trim_suffix(name, ".")
	if len(name) == 0 || len(name) > MAX_SERVER_NAME_SIZE {
		return false
	}

	label_size := 0

	for c, i in name {
		if c == '.' {
			if label_size == 0 || name[i - 1] == '-' {
				return false
			}

			label_size = 0
			continue
		}

		if !((c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}

		if label_size == 0 && c == '-' do return false

		label_size += 1
		if label_size > 63 do return false
	}

	return label_size > 0 && name[len(name) - 1] != '-'
}

// RFC 8446 sections 4.1.2 and 4.2. Pure encoding: randomness and key generation
// belong to the connection. This initial profile has no resumption or
// middlebox compatibility session ID. dst must not alias the hello fields.
@(private)
engine_client_hello_encode :: proc(
	dst: []u8,
	hello: Client_Hello,
) -> (
	written: int,
	err: Error,
) {
	if !server_name_valid(hello.server_name) {
		return 0, .Invalid_Server_Name
	}

	alpn_size, alpn_valid := alpn_protocols_size(hello.alpn_protocols)

	if !alpn_valid { return 0,.Invalid_ALPN }

	name := strings.trim_suffix(hello.server_name, ".")

	if net.parse_address(hello.server_name) != nil {
		name = ""
	}

	sni_size := 0

	if len(name) > 0 do sni_size = 9 + len(name)

	// supported_versions, groups, signatures, certificate signatures, key_share.
	extensions_size := sni_size + 7 + 6 + 2 * len(COMPATIBLE_GROUPS_LISTED) + 6 + 2 * len(COMPATIBLE_SIGNATURE_SCHEMES) + 6 + 2 * len(COMPATIBLE_HELLO_SIGNATURE_SCHEMES) + 42

	if alpn_size > 0 { extensions_size += 6 + alpn_size }
	body_size := 43 + extensions_size

	if len(dst) < 4 + body_size {
		return 0, .Destination_Undersized
	}

	dst[0] = cast(u8)Handshake_Type.Client_Hello
	dst[1] = cast(u8)(body_size >> 16)
	dst[2] = cast(u8)(body_size >> 8)
	dst[3] = cast(u8)body_size
	written = 4
	hello_put_u16(dst, &written, cast(u16)LEGACY_TLS_1_2)
	for value, i in hello.random do dst[written + i] = value
	written += 32
	dst[written] = 0 // Empty legacy_session_id.
	written += 1
	hello_put_u16(dst, &written, 2)
	hello_put_u16(dst, &written, cast(u16)Cipher_Suite.TLS_AES_128_GCM_SHA256)
	dst[written] = 1 // One legacy compression method: null.
	dst[written + 1] = 0
	written += 2
	hello_put_u16(dst, &written, cast(u16)extensions_size)

	if len(name) > 0 {
		hello_put_extension(dst, &written, .Server_Name, 5 + len(name))
		hello_put_u16(dst, &written, cast(u16)(3 + len(name)))
		dst[written] = u8(Name_Type.Host_Name)
		written += 1
		hello_put_u16(dst, &written, cast(u16)len(name))
		copy(dst[written:][:len(name)], transmute([]u8)name)
		written += len(name)
	}

	client_hello_extensions_encode(dst, hello, &written)
	if alpn_size > 0 {
		hello_put_extension(dst, &written, .Application_Layer_Protocol_Negotiation, 2 + alpn_size)
		hello_put_u16(dst, &written, u16(alpn_size))
		for protocol in hello.alpn_protocols {
			dst[written] = u8(len(protocol))
			written += 1
			copy(dst[written:][:len(protocol)], transmute([]u8)protocol)
			written += len(protocol)
		}
	}

	return written, nil
}

@(private)
client_hello_extensions_encode :: proc(dst: []u8, hello: Client_Hello, at: ^int) {
	hello_put_extension(dst, at, .Supported_Versions, 3)
	dst[at^] = 2
	at^ += 1
	hello_put_u16(dst, at, VERSION_TLS_1_3)
	// The groups of the TCP offer, with one X25519 share: a server that takes
	// another asks for its share with a HelloRetryRequest.
	hello_put_extension(dst, at, .Supported_Groups, 2 + 2 * len(COMPATIBLE_GROUPS_LISTED))
	hello_put_u16(dst, at, u16(2 * len(COMPATIBLE_GROUPS_LISTED)))
	for group in COMPATIBLE_GROUPS_LISTED do hello_put_u16(dst, at, u16(group))

	// PKCS#1 is allowed for certificate signatures, but not CertificateVerify.
	signature_extensions := [?]Extension_Type{ .Signature_Algorithms, .Signature_Algorithms_Cert }

	for extension in signature_extensions {
		schemes := COMPATIBLE_SIGNATURE_SCHEMES

		if extension == .Signature_Algorithms_Cert {
			schemes = COMPATIBLE_HELLO_SIGNATURE_SCHEMES
		}

		hello_put_extension(dst, at, extension, 2 + 2 * len(schemes))
		hello_put_u16(dst, at, cast(u16)(2 * len(schemes)))
		for scheme in schemes do hello_put_u16(dst, at, cast(u16)scheme)
	}

	hello_put_extension(dst, at, .Key_Share, 38)
	hello_put_u16(dst, at, 36)
	hello_put_u16(dst, at, cast(u16)Named_Group.X25519)
	hello_put_u16(dst, at, 32)
	for value, i in hello.x25519_public_key do dst[at^ + i] = value
	at^ += 32
}

// First flight for the live client. TLS 1.3 stays preferred: supported_versions
// lists 1.3 before 1.2, and the only key share is X25519; COMPATIBLE_GROUPS_LISTED
// names the groups a HelloRetryRequest may ask a share for. TLS 1.2 is the
// same connection when the peer selects one of the two AES-128-GCM ECDHE
// suites. Without tls12 the hello offers TLS 1.3 alone: no TLS 1.2 suite,
// version or extension (ec_point_formats, extended_master_secret,
// renegotiation_info). session_id is the legacy session id (RFC 8446
// appendix D.4, middlebox compatibility mode), at most 32 bytes. A resumption
// PSK is appended later, without early_data. client_hello_encode is unchanged.
@(private)
compatible_client_hello_encode :: proc(
	dst: []u8,
	hello: Client_Hello,
	tls12 := true,
	session_id: []u8 = nil,
) -> (
	written: int,
	err: Error,
) {
	if !server_name_valid(hello.server_name) {
		return 0, .Invalid_Server_Name
	}

	alpn_size, alpn_valid := alpn_protocols_size(hello.alpn_protocols)

	if !alpn_valid {
		return 0, .Invalid_ALPN
	}

	name := strings.trim_suffix(hello.server_name, ".")

	if net.parse_address(hello.server_name) != nil {
		name = ""
	}

	sni_size := 0

	if len(name) > 0 {
		sni_size = 9 + len(name)
	}

	if len(session_id) > LEGACY_SESSION_ID_SIZE {
		return 0, .Destination_Undersized
	}

	schemes := COMPATIBLE_HELLO_SIGNATURE_SCHEMES
	groups := COMPATIBLE_GROUPS_LISTED
	// versions, groups, points, signatures, certificate signatures, key share,
	// extended master secret, renegotiation info.
	signatures_size := 6 + 2 * len(schemes)
	extensions_size := sni_size + 9 + 6 + 2 * len(groups) + 6 + 2 * signatures_size + 42 + 4 + 5
	suites := 3

	if !tls12 {
		// One version, no points, extended master secret or renegotiation info.
		extensions_size -= 2 + 6 + 4 + 5
		suites = 1
	}

	if alpn_size > 0 {
		extensions_size += 6 + alpn_size
	}

	// version, random, session, the ciphers, null compression, extensions.
	body_size := 41 + len(session_id) + 2 * suites + extensions_size

	if len(dst) < 4+body_size {
		return 0, .Destination_Undersized
	}

	dst[0] = u8(Handshake_Type.Client_Hello)
	dst[1] = u8(body_size >> 16)
	dst[2] = u8(body_size >> 8)
	dst[3] = u8(body_size)
	at := 4
	hello_put_u16(dst, &at, u16(LEGACY_TLS_1_2))
	for value, i in hello.random {
		dst[at+i] = value
	}

	at += 32
	dst[at] = u8(len(session_id))
	at += 1
	copy(dst[at:], session_id)
	at += len(session_id)
	hello_put_u16(dst, &at, u16(2 * suites))
	hello_put_u16(dst, &at, u16(Cipher_Suite.TLS_AES_128_GCM_SHA256))
	if tls12 {
		hello_put_u16(dst, &at, u16(Tls12_Cipher_Suite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256))
		hello_put_u16(dst, &at, u16(Tls12_Cipher_Suite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256))
	}

	dst[at] = 1
	dst[at+1] = 0
	at += 2
	hello_put_u16(dst, &at, u16(extensions_size))
	if len(name) > 0 {
		hello_put_extension(dst, &at, .Server_Name, 5+len(name))
		hello_put_u16(dst, &at, u16(3+len(name)))
		dst[at] = 0
		at += 1
		hello_put_u16(dst, &at, u16(len(name)))
		copy(dst[at:][:len(name)], transmute([]u8)name)
		at += len(name)
	}

	versions := 2 if tls12 else 1
	hello_put_extension(dst, &at, .Supported_Versions, 1 + 2 * versions)
	dst[at] = u8(2 * versions)
	at += 1
	hello_put_u16(dst, &at, VERSION_TLS_1_3)
	if tls12 {
		hello_put_u16(dst, &at, TLS12_VERSION)
	}

	hello_put_extension(dst, &at, .Supported_Groups, 2 + 2 * len(groups))
	hello_put_u16(dst, &at, u16(2 * len(groups)))
	for group in groups {
		hello_put_u16(dst, &at, u16(group))
	}

	if tls12 {
		hello_put_extension(dst, &at, .Ec_Point_Formats, 2)
		dst[at] = 1
		at += 1
		dst[at] = 0
		at += 1
	}

	hello_put_extension(dst, &at, .Signature_Algorithms, 2+2*len(schemes))
	hello_put_u16(dst, &at, u16(2*len(schemes)))
	for scheme in schemes {
		hello_put_u16(dst, &at, u16(scheme))
	}

	hello_put_extension(dst, &at, .Signature_Algorithms_Cert, 2+2*len(schemes))
	hello_put_u16(dst, &at, u16(2*len(schemes)))
	for scheme in schemes {
		hello_put_u16(dst, &at, u16(scheme))
	}

	hello_put_extension(dst, &at, .Key_Share, 38)
	hello_put_u16(dst, &at, 36)
	hello_put_u16(dst, &at, u16(Named_Group.X25519))
	hello_put_u16(dst, &at, 32)
	for value, i in hello.x25519_public_key {
		dst[at+i] = value
	}

	at += 32
	if tls12 {
		hello_put_extension(dst, &at, EXTENSION_EXTENDED_MASTER_SECRET, 0)
		hello_put_extension(dst, &at, .Renegotiaton_Info, 1)
		dst[at] = 0
		at += 1
	}

	if alpn_size > 0 {
		hello_put_extension(dst, &at, .Application_Layer_Protocol_Negotiation, 2+alpn_size)
		hello_put_u16(dst, &at, u16(alpn_size))
		for protocol in hello.alpn_protocols {
			dst[at] = u8(len(protocol))
			at += 1
			copy(dst[at:][:len(protocol)], transmute([]u8)protocol)
			at += len(protocol)
		}
	}

	if at != 4+body_size {
		return 0, .Destination_Undersized
	}

	return at, nil
}

// First flight of the Upstream offer, laid out as upstream's ClientHello:
// session_id as the legacy session id (middlebox compatibility), suites in
// the given order, then supported_versions (1.3 only), server_name,
// SIGNATURE_SCHEMES, every group of keys, its key share, ALPN,
// renegotiation_info and ec_point_formats. hello.x25519_public_key is
// ignored: the shares come from keys.
//
// verbatim is how upstream's client treats its arguments: the name is sent
// as given unless it is an IP address (an empty name sends no server_name),
// and the number of ALPN names is not limited.
@(private)
upstream_client_hello_encode :: proc(
	dst: []u8,
	hello: Client_Hello,
	suites: []Cipher_Suite,
	keys: ^Ephemeral_Keys,
	session_id: []u8 = nil,
	verbatim: bool = false,
) -> (
	written: int,
	err: Error,
) {
	if !verbatim && !server_name_valid(hello.server_name) {
		return 0, .Invalid_Server_Name
	}

	if len(hello.server_name) > MAX_SERVER_NAME_SIZE || len(session_id) > LEGACY_SESSION_ID_SIZE {
		return 0, .Invalid_Server_Name
	}

	max_protocols := MAX_ALPN_PROTOCOLS

	if verbatim {
		max_protocols = max(int)
	}

	alpn_size, alpn_valid := alpn_protocols_size(hello.alpn_protocols, max_protocols)

	if !alpn_valid {
		return 0, .Invalid_ALPN
	}

	name := hello.server_name

	if !verbatim {
		name = strings.trim_suffix(name, ".")
	}

	if net.parse_address(hello.server_name) != nil {
		name = ""
	}

	groups := keys.supported_groups
	shares_size := 0

	for group in groups {
		shares_size += 4 + named_group_share_size(group, false)
	}

	extensions_size := 7 + 6 + 2 * len(SIGNATURE_SCHEMES) + 6 + 2 * len(groups) + 6 + shares_size + 5 + 6

	if len(name) > 0 {
		extensions_size += 9 + len(name)
	}

	if alpn_size > 0 {
		extensions_size += 6 + alpn_size
	}

	body_size := 2 + 32 + 1 + len(session_id) + 2 + 2 * len(suites) + 2 + 2 + extensions_size

	if len(dst) < 4 + body_size || extensions_size > 0xffff {
		return 0, .Destination_Undersized
	}

	at := 0
	dst[0] = u8(Handshake_Type.Client_Hello)
	dst[1] = u8(body_size >> 16)
	dst[2] = u8(body_size >> 8)
	dst[3] = u8(body_size)
	at = 4
	hello_put_u16(dst, &at, u16(LEGACY_TLS_1_2))
	random := hello.random
	at += copy(dst[at:], random[:])
	dst[at] = u8(len(session_id))
	at += 1
	at += copy(dst[at:], session_id)

	hello_put_u16(dst, &at, u16(2 * len(suites)))
	for suite in suites {
		hello_put_u16(dst, &at, u16(suite))
	}

	dst[at] = 1 // One legacy compression method: null.
	dst[at + 1] = 0
	at += 2
	hello_put_u16(dst, &at, u16(extensions_size))

	hello_put_extension(dst, &at, .Supported_Versions, 3)
	dst[at] = 2
	at += 1
	hello_put_u16(dst, &at, VERSION_TLS_1_3)

	if len(name) > 0 {
		hello_put_extension(dst, &at, .Server_Name, 5 + len(name))
		hello_put_u16(dst, &at, u16(3 + len(name)))
		dst[at] = u8(Name_Type.Host_Name)
		at += 1
		hello_put_u16(dst, &at, u16(len(name)))
		at += copy(dst[at:], name)
	}

	hello_put_extension(dst, &at, .Signature_Algorithms, 2 + 2 * len(SIGNATURE_SCHEMES))
	hello_put_u16(dst, &at, u16(2 * len(SIGNATURE_SCHEMES)))
	for scheme in SIGNATURE_SCHEMES {
		hello_put_u16(dst, &at, u16(scheme))
	}

	hello_put_extension(dst, &at, .Supported_Groups, 2 + 2 * len(groups))
	hello_put_u16(dst, &at, u16(2 * len(groups)))
	for group in groups {
		hello_put_u16(dst, &at, u16(group))
	}

	hello_put_extension(dst, &at, .Key_Share, 2 + shares_size)
	hello_put_u16(dst, &at, u16(shares_size))
	for group in groups {
		size := named_group_share_size(group, false)
		hello_put_u16(dst, &at, u16(group))
		hello_put_u16(dst, &at, u16(size))
		client_key_share_bytes(keys, group, dst[at:at + size])
		at += size
	}

	if alpn_size > 0 {
		hello_put_extension(dst, &at, .Application_Layer_Protocol_Negotiation, 2 + alpn_size)
		hello_put_u16(dst, &at, u16(alpn_size))
		for protocol in hello.alpn_protocols {
			dst[at] = u8(len(protocol))
			at += 1
			at += copy(dst[at:], protocol)
		}
	}

	// TLS 1.2 backward compatibility, as upstream sends it.
	hello_put_extension(dst, &at, .Renegotiaton_Info, 1)
	dst[at] = 0
	at += 1
	hello_put_extension(dst, &at, .Ec_Point_Formats, 2)
	dst[at] = 1
	dst[at + 1] = 0
	at += 2

	if at != 4 + body_size {
		return 0, .Destination_Undersized
	}

	return at, nil
}

@(private)
hello_put_u16 :: proc(dst: []u8, at: ^int, value: u16) {
	dst[at^] = cast(u8)(value >> 8)
	dst[at^ + 1] = cast(u8)value
	at^ += 2
}

@(private)
hello_put_extension :: proc(dst: []u8, at: ^int, extension: Extension_Type, size: int) {
	hello_put_u16(dst, at, cast(u16)extension)
	hello_put_u16(dst, at, cast(u16)size)
}

// Offset of ClientHello.random in the handshake message: header, legacy_version.
@(private)
CLIENT_HELLO_RANDOM_OFFSET :: 4 + 2

// ServerHello wire format

// Our offer has an empty session ID, one cipher, and one key share. A full
// handshake response is 90 bytes. Resumption adds a 6-byte pre_shared_key
// extension and no early_data, so the cap is 96 including the handshake header.
MAX_SERVER_HELLO_SIZE :: 96
// The Compatible offer over TCP: the echoed 32-byte session id and, after a
// HelloRetryRequest, a P-384 share (97 bytes) where X25519 has 32.
MAX_COMPATIBLE_SERVER_HELLO_SIZE :: MAX_SERVER_HELLO_SIZE + LEGACY_SESSION_ID_SIZE + 97 - 32
// The same message with the echoed session id and the largest key_share of
// the Upstream offer.
MAX_UPSTREAM_SERVER_HELLO_SIZE :: MAX_SERVER_HELLO_SIZE + LEGACY_SESSION_ID_SIZE - 32 + MAX_KEY_SHARE_SIZE

Server_Hello :: struct {
	random:            [32]u8,
	version:           u16,
	cipher_suite:      Cipher_Suite,
	// Set when the server selected X25519.
	x25519_public_key: [32]u8,
	// True only when decode was asked to allow resumption identity 0.
	psk_selected:      bool,
	// The selected group and the server's share for it.
	group:             Named_Group,
	key_share:         [MAX_KEY_SHARE_SIZE]u8,
	key_share_size:    int,
}

// RFC 8446 sections 4.1.3, 4.1.4, 4.2.1, and 4.2.8. Validates against the
// fixed offer in client_hello_encode. This does not authenticate the peer.
@(private)
engine_server_hello_decode :: proc(wire: []u8, allow_psk: bool = false) -> (hello: Server_Hello, err: Error) {
	return server_hello_decode_offered(wire, COMPATIBLE_CIPHER_SUITES, COMPATIBLE_GROUPS, allow_psk)
}

// The same validation against an offer: the suite and the group must be ones
// the client offered, the share must have the size of its group, and the
// legacy session id must echo session_id (empty for the Compatible offer).
@(private)
server_hello_decode_offered :: proc(
	wire: []u8,
	suites: []Cipher_Suite,
	groups: []Named_Group,
	allow_psk: bool = false,
	session_id: []u8 = nil,
) -> (
	hello: Server_Hello,
	err: Error,
) {
	if len(wire) < 4 do return {}, .Truncated

	if wire[0] != cast(u8)Handshake_Type.Server_Hello {
		return {}, .Not_A_Server_Hello
	}

	if handshake_body_size(wire) + 4 != len(wire) {
		return {}, .Length_Mismatch
	}

	if len(wire) < 44 + len(session_id) {
		return {}, .Truncated
	}

	if hello_u16(wire, 4) != cast(u16)LEGACY_TLS_1_2 {
		return {}, .Invalid_Legacy_Version
	}

	for i in 0 ..< 32 do hello.random[i] = wire[6 + i]

	if hello_is_retry(wire) {
		return {}, .Hello_Retry_Unsupported
	}

	if !hello_session_echoed(wire, session_id) {
		return {}, .Session_ID_Mismatch
	}

	at := 39 + len(session_id)
	suite := Cipher_Suite(hello_u16(wire, at))

	if !cipher_suite_offered(suites, suite) {
		return {}, .Unoffered_Cipher
	}

	if wire[at + 2] != 0 {
		return {}, .Invalid_Compression
	}

	if cast(int)hello_u16(wire, at + 3) != len(wire) - (at + 5) {
		return {}, .Extension_Length_Mismatch
	}

	hello.cipher_suite = suite
	return server_hello_extensions_decode(wire, &hello, allow_psk, groups, at + 5)
}

// Whether a ServerHello or HelloRetryRequest of at least 39 bytes carries
// exactly session_id as its legacy_session_id_echo.
@(private)
hello_session_echoed :: proc(wire: []u8, session_id: []u8) -> bool {
	if int(wire[38]) != len(session_id) || len(wire) < 39 + len(session_id) {
		return false
	}

	for value, i in session_id {
		if wire[39 + i] != value {
			return false
		}
	}

	return true
}

@(private)
server_hello_extensions_decode :: proc(
	wire: []u8,
	hello: ^Server_Hello,
	allow_psk: bool = false,
	groups: []Named_Group = COMPATIBLE_GROUPS,
	extensions_at: int = 44,
) -> (
	Server_Hello,
	Error,
) {
	version_seen, share_seen, psk_seen: bool
	at := extensions_at

	for at < len(wire) {
		if len(wire) - at < 4 do return {}, .Truncated

		extension := hello_u16(wire, at)
		size := cast(int)hello_u16(wire, at + 2)
		at += 4
		if size > len(wire) - at do return {}, .Truncated

		switch extension {
		case cast(u16)Extension_Type.Supported_Versions:
			if version_seen {
				return {}, .Repeated_Extension
			}

			version_seen = true

			if size != 2 {
				return {}, .Extension_Length_Mismatch
			}

			hello.version = hello_u16(wire, at)

			if hello.version != VERSION_TLS_1_3 {
				return {}, .Unsupported_TLS_Version
			}
		case cast(u16)Extension_Type.Key_Share:
			if share_seen do return {}, .Repeated_Extension

			share_seen = true

			if size < 4 || int(hello_u16(wire, at + 2)) != size - 4 {
				return {}, .Invalid_Key_Share_Length
			}

			group := Named_Group(hello_u16(wire, at))

			if !named_group_offered(groups, group) {
				return {}, .Unoffered_Group
			}

			share_size := named_group_share_size(group, true)

			if share_size == 0 || size != 4 + share_size {
				return {}, .Key_Share_Size_Mismatch
			}

			hello.group = group
			hello.key_share_size = copy(hello.key_share[:], wire[at + 4:at + 4 + share_size])
			if group == .X25519 {
				copy(hello.x25519_public_key[:], hello.key_share[:share_size])
			}
		case 41: // pre_shared_key, identity 0 only. Early data is not accepted here.
			if !allow_psk || psk_seen || size != 2 || hello_u16(wire, at) != 0 {
				return {}, .Unsolicited_Extension
			}

			psk_seen = true
			hello.psk_selected = true
		case 42:
			return {}, .Unsolicited_Extension
		case:
			return {}, .Unsolicited_Extension
		}

		at += size
	}

	if !version_seen {
		return {}, .Missing_Supported_Versions
	}

	if !share_seen do return {}, .Missing_Key_Share

	return hello^, nil
}

@(private)
handshake_body_size :: proc(wire: []u8) -> int {
	return cast(int)wire[1] << 16 | cast(int)wire[2] << 8 | cast(int)wire[3]
}

@(private)
hello_u16 :: proc(wire: []u8, at: int) -> u16 {
	return cast(u16)wire[at] << 8 | cast(u16)wire[at + 1]
}

// Structural locations only: this does not authorize a version, suite or group.
// Keep the public TLS1.3 encoder and its output unchanged. Future larger offers
// require a separate sizing decision before changing Conn's fixed capacities.
@(private)
Client_Hello_Layout :: struct {
	session_size:                                                 int,
	cipher_offset, cipher_size:                                   int,
	extensions_length_offset, extensions_offset, extensions_size: int,
	has_cookie:                                                   bool,
}

// Bounded, allocation-free and read-only. Session IDs are structurally bounded;
// callers still enforce the session policy of their particular handshake.
@(private)
client_hello_layout_decode :: proc(wire: []u8) -> (layout: Client_Hello_Layout, valid: bool) {
	if len(wire) < 47 || len(wire) > MAX_CLIENT_HELLO_SIZE do return
	if wire[0] != u8(Handshake_Type.Client_Hello) { return }
	if handshake_body_size(wire) + 4 != len(wire) { return }
	if hello_u16(wire, 4) != 0x0303 { return }

	layout.session_size = int(wire[38])
	if layout.session_size > 32 do return
	at := 39 + layout.session_size

	if len(wire) - at < 2 do return
	layout.cipher_size = int(hello_u16(wire, at))
	at += 2
	if layout.cipher_size == 0 || layout.cipher_size % 2 != 0 || layout.cipher_size > len(wire) - at {
		return
	}

	layout.cipher_offset = at
	at += layout.cipher_size
	// TLS1.3 permits only null compression. This is also the existing native
	// TLS1.2 compatibility profile; do not accept an unimplemented compressor.
	if len(wire) - at < 2 || wire[at] != 1 || wire[at + 1] != 0 do return
	at += 2
	if len(wire) - at < 2 do return
	layout.extensions_length_offset = at
	layout.extensions_size = int(hello_u16(wire, at))
	at += 2
	layout.extensions_offset = at
	if layout.extensions_size != len(wire) - at do return
	seen: [1024]u64
	for at < len(wire) {
		if len(wire) - at < 4 do return
		kind := int(hello_u16(wire, at))
		size := int(hello_u16(wire, at + 2))
		at += 4
		if size > len(wire) - at do return
		index, bit := kind / 64, u64(1) << uint(kind % 64)

		if seen[index] & bit != 0 do return
		seen[index] |= bit
		if kind == int(RETRY_COOKIE_EXTENSION) do layout.has_cookie = true
		at += size
	}

	return layout, true
}

@(private)
client_hello_layout_has_cipher :: proc(wire: []u8, layout: Client_Hello_Layout, suite: u16) -> bool {
	for at := layout.cipher_offset; at < layout.cipher_offset + layout.cipher_size; at += 2 {
		if hello_u16(wire, at) == suite do return true
	}

	return false
}

// Cookie may borrow HRR or CH1. Inputs may overlap each other, but neither may
// overlap either output range: output assembly would otherwise clobber a future
// read. Reject exact and partial overlap before any state or output mutation.
@(private)
client_hello_retry_inputs_disjoint :: proc(conn: ^Conn, retry, cookie: []u8, new_size: int) -> bool {
	hello := conn.retry_client_hello[:new_size]
	transcript := conn.retry_transcript[:MAX_MESSAGE_HASH_SIZE + len(retry)]

	return !bytes.alias(hello, retry) &&
		!bytes.alias(hello, cookie) &&
		!bytes.alias(transcript, retry) &&
		!bytes.alias(transcript, cookie)
}

// What a client offers in its first flight. One engine serves both; the
// offer only selects the ClientHello and the answers it accepts.
Client_Offer :: enum u8 {
	// TLS_AES_128_GCM_SHA256 over one X25519 share, with the TLS 1.2 ECDHE
	// AES-128-GCM fallback in the same hello. The zero value: the first
	// flight of every Conn and Async_Conn configured before offers existed.
	Compatible,
	// Upstream's client: its three suites in its hardware-dependent order,
	// a key share for each of SUPPORTED_GROUPS, SIGNATURE_SCHEMES, and
	// TLS 1.3 only. Socket uses this offer.
	Upstream,
}

@(rodata)
@(private)
COMPATIBLE_CIPHER_SUITES := []Cipher_Suite{ .TLS_AES_128_GCM_SHA256 }

// The groups the Compatible offer sends a share for.
@(rodata)
@(private)
COMPATIBLE_GROUPS := []Named_Group{ .X25519 }

// The groups its supported_groups lists: a server that takes none of the
// shared ones asks for a share of another with a HelloRetryRequest (RFC 8446
// section 4.1.4). P-384 is what some public CAs' servers use.
@(rodata)
@(private)
COMPATIBLE_GROUPS_LISTED := []Named_Group{ .X25519, .Secp256r1, .Secp384r1 }

// The schemes accepted in a CertificateVerify, as Go's client accepts them:
// ECDSA P-256 and P-384, RSA-PSS-RSAE with SHA-256/384/512 and Ed25519.
@(rodata)
@(private)
COMPATIBLE_SIGNATURE_SCHEMES := []Signature_Scheme {
	.Ecdsa_Secp256r1_Sha256,
	.Rsa_Pss_Rsae_Sha256,
	.Ed25519,
	.Ecdsa_Secp384r1_Sha384,
	.Rsa_Pss_Rsae_Sha384,
	.Rsa_Pss_Rsae_Sha512,
}

// signature_algorithms of the TCP hello and signature_algorithms_cert of
// both: those and PKCS#1 v1.5, which signs certificates (and a TLS 1.2
// ServerKeyExchange) but never a TLS 1.3 CertificateVerify.
@(rodata)
@(private)
COMPATIBLE_HELLO_SIGNATURE_SCHEMES := []Signature_Scheme {
	.Ecdsa_Secp256r1_Sha256,
	.Rsa_Pss_Rsae_Sha256,
	.Ed25519,
	.Rsa_Pkcs1_Sha256,
	.Ecdsa_Secp384r1_Sha384,
	.Rsa_Pss_Rsae_Sha384,
	.Rsa_Pss_Rsae_Sha512,
	.Rsa_Pkcs1_Sha384,
	.Rsa_Pkcs1_Sha512,
}

// The largest key_share a server returns: the X25519MLKEM768 ciphertext and
// X25519 public key.
MAX_KEY_SHARE_SIZE :: 1088 + 32

@(private)
client_offer_cipher_suites :: proc(offer: Client_Offer) -> []Cipher_Suite {
	if offer == .Compatible {
		return COMPATIBLE_CIPHER_SUITES
	}

	if aes.is_hardware_accelerated() {
		return CIPHER_SUITES_HW_AES
	}

	return CIPHER_SUITES
}

// The groups offered, each with a key share.
@(private)
client_offer_groups :: proc(offer: Client_Offer) -> []Named_Group {
	if offer == .Compatible {
		return COMPATIBLE_GROUPS
	}

	return SUPPORTED_GROUPS
}

// The schemes accepted in the server's CertificateVerify.
@(private)
client_offer_signature_schemes :: proc(offer: Client_Offer) -> []Signature_Scheme {
	if offer == .Compatible {
		return COMPATIBLE_SIGNATURE_SCHEMES
	}

	return SIGNATURE_SCHEMES
}

@(private)
cipher_suite_offered :: proc(suites: []Cipher_Suite, suite: Cipher_Suite) -> bool {
	for offered in suites {
		if offered == suite {
			return true
		}
	}

	return false
}

@(private)
named_group_offered :: proc(groups: []Named_Group, group: Named_Group) -> bool {
	for offered in groups {
		if offered == group {
			return true
		}
	}

	return false
}

@(private)
signature_scheme_offered :: proc(schemes: []Signature_Scheme, scheme: Signature_Scheme) -> bool {
	for offered in schemes {
		if offered == scheme {
			return true
		}
	}

	return false
}

// Size of a group's key_share: the client's share, or the server's answer.
// Zero for a group this package does not implement.
@(private)
named_group_share_size :: proc(group: Named_Group, server: bool) -> int {
	#partial switch group {
	case .X25519:
		return ecdh.PUBLIC_KEY_SIZES[.X25519]
	case .X448:
		return ecdh.PUBLIC_KEY_SIZES[.X448]
	case .Secp256r1:
		return ecdh.PUBLIC_KEY_SIZES[.SECP256R1]
	case .Secp384r1:
		return ecdh.PUBLIC_KEY_SIZES[.SECP384R1]
	case .X25519MLKEM768:
		if server {
			return mlkem.CIPHERTEXT_SIZES[.ML_KEM_768] + ecdh.PUBLIC_KEY_SIZES[.X25519]
		}

		return mlkem.ENCAPSULATION_KEY_SIZES[.ML_KEM_768] + ecdh.PUBLIC_KEY_SIZES[.X25519]
	}

	return 0
}

// Writes the client's key_share for group from its ephemeral keys; the
// result borrows dst, which must hold named_group_share_size(group, false).
@(private)
client_key_share_bytes :: proc(keys: ^Ephemeral_Keys, group: Named_Group, dst: []u8) -> []u8 {
	size := named_group_share_size(group, false)
	share := dst[:size]

	#partial switch group {
	case .X25519:
		ecdh.private_key_public_bytes(&keys.x25519_priv, share)
	case .X448:
		ecdh.private_key_public_bytes(&keys.x448_priv, share)
	case .Secp256r1:
		ecdh.private_key_public_bytes(&keys.secp256r1_priv, share)
	case .Secp384r1:
		ecdh.private_key_public_bytes(&keys.secp384r1_priv, share)
	case .X25519MLKEM768:
		kem_size := mlkem.ENCAPSULATION_KEY_SIZES[.ML_KEM_768]
		mlkem.decapsulation_key_encaps_bytes(&keys.pqt_x25519mlkem768_decaps, share[:kem_size])
		ecdh.private_key_public_bytes(&keys.pqt_x25519_priv, share[kem_size:])
	}

	return share
}

// What a server engine is willing to select.
Server_Offer :: enum u8 {
	// X25519 or P-256: the zero value. Over TCP any of the three TLS 1.3
	// suites; for a QUIC ClientHello TLS_AES_128_GCM_SHA256, what QUIC hosts
	// need (they derive AES-128-GCM packet keys from 32-byte secrets).
	Compatible,
	// Any of upstream's three suites over any of SUPPORTED_GROUPS.
	Upstream,
}

@(rodata)
@(private)
COMPATIBLE_SERVER_GROUPS := []Named_Group{ .X25519, .Secp256r1 }

@(private)
server_offer_groups :: proc(offer: Server_Offer) -> []Named_Group {
	if offer == .Compatible {
		return COMPATIBLE_SERVER_GROUPS
	}

	return SUPPORTED_GROUPS
}

@(private)
server_offer_cipher_suites :: proc(offer: Server_Offer) -> []Cipher_Suite {
	if offer == .Compatible {
		return COMPATIBLE_CIPHER_SUITES
	}

	return CIPHER_SUITES
}

// The suites conn offers: the offer's list, or the configured restriction.
@(private)
config_cipher_suites :: proc(config: ^Config) -> []Cipher_Suite {
	if config.offer == .Upstream && len(config._cipher_suites) > 0 {
		return config._cipher_suites
	}

	return client_offer_cipher_suites(config.offer)
}

@(private)
config_groups :: proc(config: ^Config) -> []Named_Group {
	if config.offer == .Upstream && len(config._groups) > 0 {
		return config._groups
	}

	return client_offer_groups(config.offer)
}

// A restriction is a duplicate-free subset of upstream's lists, and belongs
// to the Upstream offer: the Compatible first flight is fixed.
@(private)
config_offer_valid :: proc(config: Config) -> bool {
	if config.offer != .Upstream {
		return len(config._cipher_suites) == 0 && len(config._groups) == 0
	}

	for suite, i in config._cipher_suites {
		if !cipher_suite_offered(CIPHER_SUITES, suite) || cipher_suite_offered(config._cipher_suites[:i], suite) {
			return false
		}
	}

	for group, i in config._groups {
		if !named_group_offered(SUPPORTED_GROUPS, group) || named_group_offered(config._groups[:i], group) {
			return false
		}
	}

	return true
}

// A bounded client profile, below the RFC7301 wire vector limit. Names are
// opaque bytes; each length prefix and name counts toward the list-byte cap.
MAX_ALPN_PROTOCOLS :: 16
MAX_ALPN_PROTOCOL_SIZE :: 255
MAX_ALPN_OFFER_BYTES :: 1024

@(private)
alpn_protocols_size :: proc(protocols: []string, max_protocols: int = MAX_ALPN_PROTOCOLS) -> (int, bool) {
	if len(protocols) > max_protocols {
		return 0, false
	}

	size := 0

	for protocol in protocols {
		if len(protocol) == 0 || len(protocol) > MAX_ALPN_PROTOCOL_SIZE {
			return 0, false
		}

		if 1 + len(protocol) > MAX_ALPN_OFFER_BYTES - size {
			return 0, false
		}

		size += 1 + len(protocol)
	}

	return size, true
}

@(private)
alpn_selection_decode :: proc(data: []u8, offers: []string) -> ([]u8, Error) {
	if len(offers) == 0 {
		return nil, .Unexpected_Extension
	}

	if len(data) < 4 {
		return nil, .Malformed_Message
	}

	list_size := int(data[0]) << 8 | int(data[1])
	name_size := int(data[2])

	if list_size != len(data) - 2 || name_size == 0 || name_size != len(data) - 3 {
		return nil, .Malformed_Message
	}

	selected := data[3:]

	for offer in offers {
		if string(selected) == offer {
			return selected, {}
		}
	}

	return nil, .Unoffered_ALPN
}

@(private)
alpn_clear :: proc(conn: ^Conn) {
	conn.alpn_selected = {}
	conn.alpn_selected_size = 0
}

// Opaque HTTP tokens. Matching them does not implement HTTP/2 or HTTP/3.
@(private)
ALPN_HTTP11 :: "http/1.1"
@(private)
ALPN_H2 :: "h2"
ALPN_H3 :: "h3"

// TCP is the record stack. QUIC is offer policy only: no packets and no records.
ALPN_Transport :: enum {
	TCP,
	QUIC,
}

// No socket and no handshake. TCP allows a missing list (HTTP/1 fallback, with
// no implicit h2/h3) or only http/1.1 and h2. QUIC allows exactly one "h3".
@(private)
engine_alpn_transport_offers :: proc(transport: ALPN_Transport, protocols: []string) -> Client_Error {
	if _, valid := alpn_protocols_size(protocols); !valid {
		return .Invalid_ALPN
	}

	switch transport {
	case .TCP:
		for protocol in protocols {
			if protocol != ALPN_HTTP11 && protocol != ALPN_H2 {
				return .Invalid_ALPN
			}
		}

		return .None
	case .QUIC:
		if len(protocols) != 1 || protocols[0] != ALPN_H3 {
			return .Invalid_ALPN
		}

		return .None
	}

	unreachable()
}

// The QUIC token must not be written as TLS records. Other names stay opaque.
@(private)
alpn_tcp_rejects_h3 :: proc(protocols: []string) -> Client_Error {
	for protocol in protocols {
		if protocol == ALPN_H3 {
			return .Invalid_ALPN
		}
	}

	return .None
}
