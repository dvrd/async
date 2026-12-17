package tls

import "core:bytes"
import "core:crypto/aes"
import "core:crypto/ecdh"
import "core:crypto/mlkem"
import "core:net"
import "core:strings"

EXTENSION_EXTENDED_MASTER_SECRET :: Extension_Type(23)

VERSION_TLS_1_3 :: cast(u16)0x0304
MAX_SERVER_NAME_SIZE :: 253
MAX_CLIENT_HELLO_SIZE :: MAX_UPSTREAM_OFFER_SIZE +
	MAX_SERVER_NAME_SIZE +
	6 +
	MAX_ALPN_OFFER_BYTES +
	32 +
	MAX_RESUMPTION_EXTENSION +
	4

MAX_UPSTREAM_OFFER_SIZE :: 4 +
	2 +
	32 +
	1 +
	LEGACY_SESSION_ID_SIZE +
	2 +
	2 * 3 +
	2 +
	2 +
	7 +
	9 +
	6 +
	2 * 16 +
	6 +
	2 * 5 +
	6 +
	5 * 4 +
	1216 +
	56 +
	97 +
	32 +
	65 +
	5 +
	6

Client_Hello :: struct {
	server_name:       string,
	random:            [32]u8,
	x25519_public_key: [32]u8,
	alpn_protocols:    []string,
}

server_name_valid :: proc(server_name: string) -> bool {
	name := server_name

	if len(name) == 0 do return false

	if strings.contains(name, ":") {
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

		if !(
			(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') ||
				c == '-' ||
				c == '_'
		) {
			return false
		}

		if label_size == 0 && c == '-' do return false

		label_size += 1
		if label_size > 63 do return false
	}

	return label_size > 0 && name[len(name) - 1] != '-'
}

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

	extensions_size :=
		sni_size +
		7 +
		6 +
		2 * len(COMPATIBLE_GROUPS_LISTED) +
		6 +
		2 * len(COMPATIBLE_SIGNATURE_SCHEMES) +
		6 +
		2 * len(COMPATIBLE_HELLO_SIGNATURE_SCHEMES) +
		42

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
	dst[written] = 0
	written += 1
	hello_put_u16(dst, &written, 2)
	hello_put_u16(dst, &written, cast(u16)Cipher_Suite.TLS_AES_128_GCM_SHA256)
	dst[written] = 1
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

client_hello_extensions_encode :: proc(dst: []u8, hello: Client_Hello, at: ^int) {
	hello_put_extension(dst, at, .Supported_Versions, 3)
	dst[at^] = 2
	at^ += 1
	hello_put_u16(dst, at, VERSION_TLS_1_3)
	hello_put_extension(dst, at, .Supported_Groups, 2 + 2 * len(COMPATIBLE_GROUPS_LISTED))
	hello_put_u16(dst, at, u16(2 * len(COMPATIBLE_GROUPS_LISTED)))
	for group in COMPATIBLE_GROUPS_LISTED do hello_put_u16(dst, at, u16(group))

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
	signatures_size := 6 + 2 * len(schemes)
	extensions_size := sni_size + 9 + 6 + 2 * len(groups) + 6 + 2 * signatures_size + 42 + 4 + 5
	suites := 3

	if !tls12 {
		extensions_size -= 2 + 6 + 4 + 5
		suites = 1
	}

	if alpn_size > 0 {
		extensions_size += 6 + alpn_size
	}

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

	extensions_size :=
		7 +
		6 +
		2 * len(SIGNATURE_SCHEMES) +
		6 +
		2 * len(groups) +
		6 +
		shares_size +
		5 +
		6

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

	dst[at] = 1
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

hello_put_u16 :: proc(dst: []u8, at: ^int, value: u16) {
	dst[at^] = cast(u8)(value >> 8)
	dst[at^ + 1] = cast(u8)value
	at^ += 2
}

hello_put_extension :: proc(dst: []u8, at: ^int, extension: Extension_Type, size: int) {
	hello_put_u16(dst, at, cast(u16)extension)
	hello_put_u16(dst, at, cast(u16)size)
}

CLIENT_HELLO_RANDOM_OFFSET :: 4 + 2

MAX_SERVER_HELLO_SIZE :: 96
MAX_COMPATIBLE_SERVER_HELLO_SIZE :: MAX_SERVER_HELLO_SIZE + LEGACY_SESSION_ID_SIZE + 97 - 32
MAX_UPSTREAM_SERVER_HELLO_SIZE :: MAX_SERVER_HELLO_SIZE +
	LEGACY_SESSION_ID_SIZE -
	32 +
	MAX_KEY_SHARE_SIZE

Server_Hello :: struct {
	random:            [32]u8,
	version:           u16,
	cipher_suite:      Cipher_Suite,
	x25519_public_key: [32]u8,
	psk_selected:      bool,
	group:             Named_Group,
	key_share:         [MAX_KEY_SHARE_SIZE]u8,
	key_share_size:    int,
}

engine_server_hello_decode :: proc(
	wire: []u8,
	allow_psk: bool = false,
) -> (hello: Server_Hello, err: Error) {
	return server_hello_decode_offered(wire, COMPATIBLE_CIPHER_SUITES, COMPATIBLE_GROUPS, allow_psk)
}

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
		case 41:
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

handshake_body_size :: proc(wire: []u8) -> int {
	return cast(int)wire[1] << 16 | cast(int)wire[2] << 8 | cast(int)wire[3]
}

hello_u16 :: proc(wire: []u8, at: int) -> u16 {
	return cast(u16)wire[at] << 8 | cast(u16)wire[at + 1]
}

Client_Hello_Layout :: struct {
	session_size:                                                 int,
	cipher_offset, cipher_size:                                   int,
	extensions_length_offset, extensions_offset, extensions_size: int,
	has_cookie:                                                   bool,
}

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
	if layout.cipher_size == 0 { return }
	if layout.cipher_size % 2 != 0 { return }
	if layout.cipher_size > len(wire) - at { return }

	layout.cipher_offset = at
	at += layout.cipher_size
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

client_hello_layout_has_cipher :: proc(
	wire: []u8,
	layout: Client_Hello_Layout,
	suite: u16,
) -> bool {
	for at := layout.cipher_offset; at < layout.cipher_offset + layout.cipher_size; at += 2 {
		if hello_u16(wire, at) == suite do return true
	}

	return false
}

client_hello_retry_inputs_disjoint :: proc(
	conn: ^Conn,
	retry,
	cookie: []u8,
	new_size: int,
) -> bool {
	hello := conn.retry_client_hello[:new_size]
	transcript := conn.retry_transcript[:MAX_MESSAGE_HASH_SIZE + len(retry)]

	return !bytes.alias(hello, retry) &&
		!bytes.alias(hello, cookie) &&
		!bytes.alias(transcript, retry) &&
		!bytes.alias(transcript, cookie)
}

Client_Offer :: enum u8 {
	Compatible,
	Upstream,
}

@(rodata)
COMPATIBLE_CIPHER_SUITES := []Cipher_Suite{ .TLS_AES_128_GCM_SHA256 }

@(rodata)
COMPATIBLE_GROUPS := []Named_Group{ .X25519 }

@(rodata)
COMPATIBLE_GROUPS_LISTED := []Named_Group{ .X25519, .Secp256r1, .Secp384r1 }

@(rodata)
COMPATIBLE_SIGNATURE_SCHEMES := []Signature_Scheme {
	.Ecdsa_Secp256r1_Sha256,
	.Rsa_Pss_Rsae_Sha256,
	.Ed25519,
	.Ecdsa_Secp384r1_Sha384,
	.Rsa_Pss_Rsae_Sha384,
	.Rsa_Pss_Rsae_Sha512,
}

@(rodata)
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

MAX_KEY_SHARE_SIZE :: 1088 + 32

client_offer_cipher_suites :: proc(offer: Client_Offer) -> []Cipher_Suite {
	if offer == .Compatible {
		return COMPATIBLE_CIPHER_SUITES
	}

	if aes.is_hardware_accelerated() {
		return CIPHER_SUITES_HW_AES
	}

	return CIPHER_SUITES
}

client_offer_groups :: proc(offer: Client_Offer) -> []Named_Group {
	if offer == .Compatible {
		return COMPATIBLE_GROUPS
	}

	return SUPPORTED_GROUPS
}

client_offer_signature_schemes :: proc(offer: Client_Offer) -> []Signature_Scheme {
	if offer == .Compatible {
		return COMPATIBLE_SIGNATURE_SCHEMES
	}

	return SIGNATURE_SCHEMES
}

cipher_suite_offered :: proc(suites: []Cipher_Suite, suite: Cipher_Suite) -> bool {
	for offered in suites {
		if offered == suite {
			return true
		}
	}

	return false
}

named_group_offered :: proc(groups: []Named_Group, group: Named_Group) -> bool {
	for offered in groups {
		if offered == group {
			return true
		}
	}

	return false
}

signature_scheme_offered :: proc(schemes: []Signature_Scheme, scheme: Signature_Scheme) -> bool {
	for offered in schemes {
		if offered == scheme {
			return true
		}
	}

	return false
}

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

Server_Offer :: enum u8 {
	Compatible,
	Upstream,
}

@(rodata)
COMPATIBLE_SERVER_GROUPS := []Named_Group{ .X25519, .Secp256r1 }

server_offer_groups :: proc(offer: Server_Offer) -> []Named_Group {
	if offer == .Compatible {
		return COMPATIBLE_SERVER_GROUPS
	}

	return SUPPORTED_GROUPS
}

server_offer_cipher_suites :: proc(offer: Server_Offer) -> []Cipher_Suite {
	if offer == .Compatible {
		return COMPATIBLE_CIPHER_SUITES
	}

	return CIPHER_SUITES
}

config_cipher_suites :: proc(config: ^Config) -> []Cipher_Suite {
	if config.offer == .Upstream && len(config._cipher_suites) > 0 {
		return config._cipher_suites
	}

	return client_offer_cipher_suites(config.offer)
}

config_groups :: proc(config: ^Config) -> []Named_Group {
	if config.offer == .Upstream && len(config._groups) > 0 {
		return config._groups
	}

	return client_offer_groups(config.offer)
}

config_offer_valid :: proc(config: Config) -> bool {
	if config.offer != .Upstream {
		return len(config._cipher_suites) == 0 && len(config._groups) == 0
	}

	for suite, i in config._cipher_suites {
		if !cipher_suite_offered(CIPHER_SUITES, suite) { return false }
		if cipher_suite_offered(config._cipher_suites[:i], suite) { return false }
	}

	for group, i in config._groups {
		if !named_group_offered(SUPPORTED_GROUPS, group) { return false }
		if named_group_offered(config._groups[:i], group) { return false }
	}

	return true
}

MAX_ALPN_PROTOCOLS :: 16
MAX_ALPN_PROTOCOL_SIZE :: 255
MAX_ALPN_OFFER_BYTES :: 1024

alpn_protocols_size :: proc(
	protocols: []string,
	max_protocols: int = MAX_ALPN_PROTOCOLS,
) -> (int, bool) {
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

alpn_clear :: proc(conn: ^Conn) {
	conn.alpn_selected = {}
	conn.alpn_selected_size = 0
}

ALPN_HTTP11 :: "http/1.1"
ALPN_H2 :: "h2"
ALPN_H3 :: "h3"

ALPN_Transport :: enum {
	TCP,
	QUIC,
}

engine_alpn_transport_offers :: proc(
	transport: ALPN_Transport,
	protocols: []string,
) -> Client_Error {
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

alpn_tcp_rejects_h3 :: proc(protocols: []string) -> Client_Error {
	for protocol in protocols {
		if protocol == ALPN_H3 {
			return .Invalid_ALPN
		}
	}

	return .None
}
