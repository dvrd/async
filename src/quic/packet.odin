package quic

import "core:bytes"
import "core:crypto"
import "core:crypto/aes"
import "core:crypto/chacha20"
import "core:crypto/chacha20poly1305"
import "core:crypto/hkdf"
import "core:encoding/endian"
import "shared:async/tls"

Packet_Kind :: enum {
	Initial,
	Zero_RTT,
	Handshake,
	Retry,
	One_RTT,
	Version_Negotiation,
}

Invariant_View :: struct {
	first_byte:                u8,
	long_header:               bool,
	version:                   u32,
	destination_id, source_id: []u8,
	prefix_length:             int,
}

// All slices borrow src. Unknown versions permit invariant CID lengths through 255.
// Short CID length is external context, never inferred from the wire.
invariant_decode :: proc(
	src: []u8,
	short_destination_id_length: int = 0,
) -> (
	Invariant_View,
	Error,
) {
	if len(src) == 0 {
		return {}, .Truncated
	}

	v := Invariant_View {
		first_byte  = src[0],
		long_header = src[0] & 0x80 != 0,
	}

	if !v.long_header {
		if short_destination_id_length < 0 {
			return {}, .Invalid_Connection_ID
		}

		if short_destination_id_length > len(src) - 1 {
			return {}, .Truncated
		}

		v.destination_id = src[1:1 + short_destination_id_length]
		v.prefix_length = 1 + short_destination_id_length
		return v, .None
	}

	if len(src) < 6 {
		return {}, .Truncated
	}

	v.version = read_u32(src[1:5])
	p := 6
	n := int(src[5])

	if n > len(src) - p {
		return {}, .Truncated
	}

	v.destination_id = src[p:p + n]
	p += n
	if p == len(src) {
		return {}, .Truncated
	}

	n = int(src[p])
	p += 1
	if n > len(src) - p {
		return {}, .Truncated
	}

	v.source_id = src[p:p + n]
	v.prefix_length = p + n
	return v, .None
}

Packet_View :: struct {
	invariant:                  Invariant_View,
	kind:                       Packet_Kind,
	bytes:                      []u8,
	token, retry_tag, versions: []u8,
	// Protected PN plus ciphertext; PN length cannot be read before HP removal.
	protected_body:             []u8,
	packet_number_offset:       int,
}

// Structural prefix decode only: no AEAD, HP sample, Retry integrity, role/token,
// negotiation policy or 1200-byte Initial datagram validation is performed.
// On success consumed delimits a long protected packet; short/Retry/VN consume
// the remaining datagram. No protected PN/reserved/key-phase bits are interpreted.
packet_decode_v1 :: proc(
	src: []u8,
	short_destination_id_length: int = 0,
) -> (
	packet: Packet_View,
	consumed: int,
	err: Error,
) {
	inv, e := invariant_decode(src, short_destination_id_length)

	if e != .None {
		return {}, 0, e
	}

	v := Packet_View {
		invariant = inv,
	}

	p := inv.prefix_length

	if inv.long_header && inv.version == 0 {
		if len(src) - p == 0 || (len(src) - p) % 4 != 0 {
			return {}, 0, .Invalid_Version_List
		}

		v.kind = .Version_Negotiation
		v.versions = src[p:]
		v.bytes = src
		return v, len(src), .None
	}

	if inv.long_header && inv.version != 1 {
		return {}, 0, .Unsupported_Version
	}

	if len(inv.destination_id) > 20 || len(inv.source_id) > 20 {
		return {}, 0, .Invalid_Connection_ID
	}

	if inv.first_byte & 0x40 == 0 {
		return {}, 0, .Invalid_Fixed_Bit
	}

	if !inv.long_header {
		if p == len(src) {
			return {}, 0, .Truncated
		}

		v.kind = .One_RTT
		v.bytes = src
		v.packet_number_offset = p
		v.protected_body = src[p:]
		return v, len(src), .None
	}

	v.kind = Packet_Kind((inv.first_byte >> 4) & 3)
	if v.kind == .Retry {
		if len(src) - p < 17 {
			return {}, 0, .Invalid_Length
		}

		v.token = src[p:len(src) - 16]
		v.retry_tag = src[len(src) - 16:]
		v.bytes = src
		return v, len(src), .None
	}

	if v.kind == .Initial {
		n, w, ve := varint_decode(src[p:])

		if ve != .None {
			return {}, 0, ve
		}

		p += w
		if n > u64(len(src) - p) {
			return {}, 0, .Truncated
		}

		v.token = src[p:p + int(n)]
		p += int(n)
	}

	n, w, ve := varint_decode(src[p:])

	if ve != .None {
		return {}, 0, ve
	}

	p += w
	if n == 0 {
		return {}, 0, .Invalid_Length
	}

	if n > u64(len(src) - p) {
		return {}, 0, .Truncated
	}

	end := p + int(n)
	v.packet_number_offset = p
	v.protected_body = src[p:end]
	v.bytes = src[:end]
	return v, end, .None
}

version_at :: proc(packet: Packet_View, index: int) -> (u32, bool) {
	if packet.kind != .Version_Negotiation || index < 0 || index >= len(packet.versions) / 4 {
		return 0, false
	}

	return read_u32(packet.versions[index * 4:]), true
}

Unprotected_Fields :: struct {
	packet_number:        u32,
	packet_number_length: int,
	reserved_bits:        u8,
	key_phase:            bool,
}

// Caller MUST remove header protection first. Reserved bits are exposed, not
// validated: RFC 9000 permits validation only after packet authentication too.
// This truncated PN is not reconstructed and conveys no authentication claim.
unprotected_fields_decode :: proc(
	packet: Packet_View,
	unprotected_packet: []u8,
) -> (
	Unprotected_Fields,
	Error,
) {
	if packet.kind == .Retry || packet.kind == .Version_Negotiation {
		return {}, .Invalid_Input
	}

	p := packet.packet_number_offset

	if p < 1 || len(unprotected_packet) != len(packet.bytes) || p >= len(unprotected_packet) {
		return {}, .Invalid_Input
	}

	first := unprotected_packet[0]
	mask: u8 = 0xf0
	if packet.kind == .One_RTT {
		mask = 0xe0
	}

	if first & mask != packet.invariant.first_byte & mask {
		return {}, .Invalid_Input
	}

	n := int(first & 3) + 1

	if n > len(unprotected_packet) - p {
		return {}, .Truncated
	}

	f := Unprotected_Fields {
		packet_number_length = n,
	}

	if packet.kind == .One_RTT {
		f.reserved_bits = (first >> 3) & 3
		f.key_phase = first & 4 != 0
	} else {
		f.reserved_bits = (first >> 2) & 3
	}

	for b in unprotected_packet[p:p + n] {
		f.packet_number = (f.packet_number << 8) | u32(b)
	}

	return f, .None
}

read_u32 :: proc(s: []u8) -> u32 {
	return (u32(s[0]) << 24) | (u32(s[1]) << 16) | (u32(s[2]) << 8) | u32(s[3])
}

write_u32 :: proc(s: []u8, v: u32) {
	for i in 0 ..< 4 {
		s[i] = u8((v >> uint((3 - i) * 8)) & 255)
	}
}

// QUIC v1 wire primitives. All codecs borrow caller storage and allocate nothing.
MAX_VARINT :: (u64(1) << 62) - 1
Error :: enum {
	None,
	Truncated,
	Invalid_Input,
	Varint_Overflow,
	Destination_Undersized,
	Invalid_Length,
	Invalid_Connection_ID,
	Invalid_Fixed_Bit,
	Unsupported_Version,
	Invalid_Version_List,
	Invalid_Packet_Number,
	Overlapping_Buffers,
}

varint_size :: proc(value: u64, width: int = 0) -> (int, Error) {
	if value > MAX_VARINT {
		return 0, .Varint_Overflow
	}

	if width == 0 {
		if value < 64 {
			return 1, .None
		}

		if value < 16384 {
			return 2, .None
		}

		if value < (u64(1) << 30) {
			return 4, .None
		}

		return 8, .None
	}

	if width != 1 && width != 2 && width != 4 && width != 8 {
		return 0, .Invalid_Input
	}

	if value >= (u64(1) << uint(width * 8 - 2)) {
		return 0, .Varint_Overflow
	}

	return width, .None
}

// Nonminimal encodings are legal for general QUIC integers (RFC 9000 section 16).
varint_decode :: proc(src: []u8) -> (value: u64, consumed: int, err: Error) {
	if len(src) == 0 {
		return 0, 0, .Truncated
	}

	n := 1 << (src[0] >> 6)

	if len(src) < n {
		return 0, 0, .Truncated
	}

	value = u64(src[0] & 0x3f)
	for i in 1 ..< n { value = (value << 8) | u64(src[i]) }
	return value, n, .None
}

// Rejected encodes leave dst unchanged. width=0 selects the smallest encoding.
varint_encode :: proc(dst: []u8, value: u64, width: int = 0) -> (int, Error) {
	n, err := varint_size(value, width)

	if err != .None {
		return 0, err
	}

	if len(dst) < n {
		return 0, .Destination_Undersized
	}

	v := value

	for i := n - 1; i >= 0; i -= 1 {
		dst[i] = u8(v & 255)
		v >>= 8
	}

	prefix: u8
	switch n {case 2:
		prefix = 0x40
	case 4:
		prefix = 0x80
	case 8:
		prefix = 0xc0
	}

	dst[0] |= prefix
	return n, .None
}

Long_Header :: struct {
	kind:                             Packet_Kind,
	destination_id, source_id, token: []u8,
	packet_number:                    u32,
	packet_number_length:             int,
	// Ciphertext length including AEAD tag, excluding the PN encoded here.
	ciphertext_length:                u64,
	length_width, token_length_width: int,
}

Short_Header :: struct {
	destination_id:       []u8,
	packet_number:        u32,
	packet_number_length: int,
	spin, key_phase:      bool,
}

// Encodes an UNPROTECTED header only. Caller appends ciphertext and applies HP.
// All rejection paths leave dst unchanged; source buffers must not overlap the
// written prefix of dst. Nonminimal varint widths are explicitly supported.
long_header_encode_v1 :: proc(
	dst: []u8,
	h: Long_Header,
) -> (
	written, packet_number_offset: int,
	err: Error,
) {
	if h.kind != .Initial && h.kind != .Zero_RTT && h.kind != .Handshake {
		return 0, 0, .Invalid_Input
	}

	if len(h.destination_id) > 20 || len(h.source_id) > 20 {
		return 0, 0, .Invalid_Connection_ID
	}

	if !pn_fits(h.packet_number, h.packet_number_length) {
		return 0, 0, .Invalid_Packet_Number
	}

	if h.kind != .Initial && (len(h.token) != 0 || h.token_length_width != 0) {
		return 0, 0, .Invalid_Input
	}

	if h.ciphertext_length > MAX_VARINT - u64(h.packet_number_length) {
		return 0, 0, .Varint_Overflow
	}

	length := h.ciphertext_length + u64(h.packet_number_length)
	lw, e := varint_size(length, h.length_width)

	if e != .None {
		return 0, 0, e
	}

	tw := 0

	if h.kind == .Initial {
		tw, e = varint_size(u64(len(h.token)), h.token_length_width)
		if e != .None {
			return 0, 0, e
		}
	}

	base := 7 + len(h.destination_id) + len(h.source_id) + tw + lw + h.packet_number_length
	// Avoid signed addition overflow even for an arbitrary caller token slice.
	if len(h.token) > max(int) - base {
		return 0, 0, .Invalid_Length
	}

	need := base + len(h.token)

	if len(dst) < need {
		return 0, 0, .Destination_Undersized
	}

	out := dst[:need]

	if bytes.alias(out, h.destination_id) { return 0, 0, .Overlapping_Buffers }
	if bytes.alias(out, h.source_id) { return 0, 0, .Overlapping_Buffers }
	if bytes.alias(out, h.token) { return 0, 0, .Overlapping_Buffers }

	p := write_long_prefix(
		out,
		0xc0 | (u8(h.kind) << 4) | u8(h.packet_number_length - 1),
		1,
		h.destination_id,
		h.source_id,
	)
	if h.kind == .Initial {
		n, _ := varint_encode(out[p:], u64(len(h.token)), tw)
		p += n
		p += copy(out[p:], h.token)
	}

	n, _ := varint_encode(out[p:], length, lw)
	p += n
	write_pn(out[p:], h.packet_number, h.packet_number_length)
	return need, p, .None
}

short_header_encode_v1 :: proc(
	dst: []u8,
	h: Short_Header,
) -> (
	written, packet_number_offset: int,
	err: Error,
) {
	if len(h.destination_id) > 20 {
		return 0, 0, .Invalid_Connection_ID
	}

	if !pn_fits(h.packet_number, h.packet_number_length) {
		return 0, 0, .Invalid_Packet_Number
	}

	need := 1 + len(h.destination_id) + h.packet_number_length

	if len(dst) < need {
		return 0, 0, .Destination_Undersized
	}

	if bytes.alias(dst[:need], h.destination_id) {
		return 0, 0, .Overlapping_Buffers
	}

	first := u8(0x40) | u8(h.packet_number_length - 1)

	if h.spin {
		first |= 0x20
	}

	if h.key_phase {
		first |= 4
	}

	dst[0] = first
	copy(dst[1:], h.destination_id)
	p := 1 + len(h.destination_id)
	write_pn(dst[p:], h.packet_number, h.packet_number_length)
	return need, p, .None
}

// tag must contain the externally computed 16-byte Retry integrity tag. This
// codec neither computes nor verifies it. Low unused bits are caller-controlled.
retry_encode_v1 :: proc(
	dst, destination_id, source_id, token, tag: []u8,
	unused: u8 = 0,
) -> (
	int,
	Error,
) {
	if len(destination_id) > 20 || len(source_id) > 20 {
		return 0, .Invalid_Connection_ID
	}

	if len(token) == 0 || len(tag) != 16 || unused > 15 {
		return 0, .Invalid_Input
	}

	base := 7 + len(destination_id) + len(source_id) + 16

	if len(token) > max(int) - base {
		return 0, .Invalid_Length
	}

	need := base + len(token)

	if len(dst) < need {
		return 0, .Destination_Undersized
	}

	out := dst[:need]

	if bytes.alias(out, destination_id) { return 0, .Overlapping_Buffers }
	if bytes.alias(out, source_id) { return 0, .Overlapping_Buffers }
	if bytes.alias(out, token) { return 0, .Overlapping_Buffers }
	if bytes.alias(out, tag) { return 0, .Overlapping_Buffers }

	p := write_long_prefix(out, 0xf0 | unused, 1, destination_id, source_id)
	p += copy(out[p:], token)
	copy(out[p:], tag)
	return need, .None
}

// Version list policy (e.g. supported versions, grease, negotiation validity)
// belongs to the caller. Invariant CID lengths through 255 are preserved.
version_negotiation_encode :: proc(
	dst, destination_id, source_id: []u8,
	versions: []u32,
	unused: u8 = 0x40,
) -> (
	int,
	Error,
) {
	if len(destination_id) > 255 || len(source_id) > 255 {
		return 0, .Invalid_Connection_ID
	}

	if len(versions) == 0 || unused > 127 {
		return 0, .Invalid_Input
	}

	base := 7 + len(destination_id) + len(source_id)

	if len(versions) > (max(int) - base) / 4 {
		return 0, .Invalid_Length
	}

	need := base + len(versions) * 4

	if len(dst) < need {
		return 0, .Destination_Undersized
	}

	version_bytes := (cast([^]u8)raw_data(versions))[:len(versions) * 4]
	out := dst[:need]

	if bytes.alias(out, destination_id) { return 0, .Overlapping_Buffers }
	if bytes.alias(out, source_id) { return 0, .Overlapping_Buffers }
	if bytes.alias(out, version_bytes) { return 0, .Overlapping_Buffers }

	p := write_long_prefix(out, 0x80 | unused, 0, destination_id, source_id)

	for v in versions {
		write_u32(out[p:], v)
		p += 4
	}

	return need, .None
}

pn_fits :: proc(pn: u32, n: int) -> bool {
	if n < 1 || n > 4 {
		return false
	}

	return n == 4 || u64(pn) < (u64(1) << uint(n * 8))
}

write_pn :: proc(dst: []u8, pn: u32, n: int) {
	for i in 0 ..< n {
		dst[i] = u8((pn >> uint((n - 1 - i) * 8)) & 255)
	}
}

write_long_prefix :: proc(dst: []u8, first: u8, version: u32, dcid, scid: []u8) -> int {
	dst[0] = first
	write_u32(dst[1:], version)
	dst[5] = u8(len(dcid))
	p := 6
	p += copy(dst[p:], dcid)
	dst[p] = u8(len(scid))
	p += 1
	p += copy(dst[p:], scid)
	return p
}

Aead :: enum {
	AES_128_GCM,
	ChaCha20_Poly1305,
}

// Packet protection keys for Handshake or 1-RTT. Initial keys stay Initial_Keys.
// ChaCha is only for the published RFC 9001 A.5 vector; native TLS installs AES.
// 1-RTT key update replaces secret, key, and IV. Header protection key stays.
Packet_Keys :: struct {
	aead:           Aead,
	key:            [32]u8,
	iv:             [12]u8,
	hp:             [32]u8,
	secret:         [32]u8,
	key_len:        u8,
	hp_len:         u8,
	phase:          u8,
	update_pending: bool,
	has_secret:     bool,
	one_rtt:        bool,
 zero_rtt:bool,
	initialized:    bool,
	// The next 1-RTT generation, derived when the current one is installed
	// and kept until it is installed in turn (RFC 9001 section 6.3), so a
	// packet with the other key phase costs one AEAD open and no HKDF.
	next_secret:    [32]u8,
	next_key:       [32]u8,
	next_iv:        [12]u8,
	has_next:       bool,
	// The previous 1-RTT generation's packet key and IV, kept by read keys
	// after a key update for packets reordered across it (RFC 9001 section
	// 6.5): a packet with the other key phase and a packet number below
	// phase_from, the lowest opened under the current keys, is opened with
	// them. packet_keys_discard_previous drops them; the connection does so
	// three PTOs after the update, and the next update replaces them.
	prev_key:       [32]u8,
	prev_iv:        [12]u8,
	has_prev:       bool,
	phase_from:     u64,
}

packet_keys_clear :: proc(keys: ^Packet_Keys) {
	if keys != nil {
		crypto.zero_explicit(keys, size_of(Packet_Keys))
	}
}

// The AES contexts of an AES-128-GCM packet key and its header protection
// key, keyed when the key is installed or updated rather than for every
// packet: keying GCM derives the GHASH key and its powers. key is the packet
// key the contexts were keyed with.
Packet_Cipher :: struct {
	gcm:            aes.Context_GCM,
	hp:             aes.Context_ECB,
	key:            [16]u8,
	hp_key:         [16]u8,
	implementation: aes.Implementation,
	keyed:          bool,
}

// Keys cipher with keys' current packet key and header protection key, or
// wipes it when keys are not AES-128-GCM.
packet_cipher_key :: proc(
	cipher: ^Packet_Cipher,
	keys: ^Packet_Keys,
	implementation := aes.DEFAULT_IMPLEMENTATION,
) {
	packet_cipher_wipe(cipher)

	if !keys.initialized || keys.aead != .AES_128_GCM {
		return
	}

	aes_keyed(2)
	aes.init_gcm(&cipher.gcm, keys.key[:16], implementation)
	aes.init_ecb(&cipher.hp, keys.hp[:16], implementation)
	copy(cipher.key[:], keys.key[:16])
	copy(cipher.hp_key[:], keys.hp[:16])
	cipher.implementation = implementation
	cipher.keyed = true
}

packet_cipher_wipe :: proc(cipher: ^Packet_Cipher) {
	if cipher.keyed {
		aes.reset_gcm(&cipher.gcm)
		aes.reset_ecb(&cipher.hp)
	}

	crypto.zero_explicit(cipher, size_of(Packet_Cipher))
}

// The cipher keyed for keys' current keys and implementation, keyed again
// first if keys changed since (a restored snapshot of a Handshake carries its
// ciphers with it, so that is rare), or nil when there is no cipher or keys
// are not AES-128-GCM.
packet_cipher_ready :: proc(
	cipher: ^Packet_Cipher,
	keys: ^Packet_Keys,
	implementation: aes.Implementation,
) -> ^Packet_Cipher {
	if cipher == nil || keys.aead != .AES_128_GCM {
		return nil
	}

	current :=
		cipher.keyed &&
		cipher.implementation == implementation &&
		bytes.equal(cipher.key[:], keys.key[:16]) &&
		bytes.equal(cipher.hp_key[:], keys.hp[:16])

	if !current {
		aes_stale_keyed()
		packet_cipher_key(cipher, keys, implementation)
	}

	return cipher
}

// cipher's GCM context, ready for keys (packet_cipher_ready), or nil.
packet_cipher_context :: proc(
	cipher: ^Packet_Cipher,
	keys: ^Packet_Keys,
	implementation: aes.Implementation,
) -> ^aes.Context_GCM {
	if ready := packet_cipher_ready(cipher, keys, implementation); ready != nil {
		return &ready.gcm
	}

	return nil
}

// A read key's AES-GCM contexts for the generations beside the current one:
// the next, prepared when the current is installed (RFC 9001 section 6.3),
// and the previous, kept after an update for packets reordered across it
// (section 6.5). With them a packet of the other key phase opens with a
// context keyed ahead, as one of the current phase does, whichever path it
// takes (the next keys' trial, the previous keys, the refusal of a second
// update), so the time an open takes tells an observer nothing about the
// key phase (sections 6.3 and 9.5). next_key and previous_key are the keys
// the contexts were keyed with.
Packet_Generations :: struct {
	next, previous:         aes.Context_GCM,
	next_key, previous_key: [16]u8,
	implementation:         aes.Implementation,
	has_next, has_previous: bool,
}

// Keys g's contexts for keys' next and previous generations, as keys holds
// them; a generation keys does not hold is wiped.
packet_generations_key :: proc(
	g: ^Packet_Generations,
	keys: ^Packet_Keys,
	implementation := aes.DEFAULT_IMPLEMENTATION,
) {
	packet_generations_wipe(g)

	if !keys.initialized || keys.aead != .AES_128_GCM {
		return
	}

	g.implementation = implementation

	if keys.has_next {
		generation_key(&g.next, &g.next_key, &g.has_next, keys.next_key[:16], implementation)
	}

	if keys.has_prev {
		generation_key(
			&g.previous,
			&g.previous_key,
			&g.has_previous,
			keys.prev_key[:16],
			implementation,
		)
	}
}

generation_key :: proc(
	ctx: ^aes.Context_GCM,
	copy_of: ^[16]u8,
	has: ^bool,
	key: []u8,
	implementation: aes.Implementation,
) {
	aes_keyed()
	aes.init_gcm(ctx, key, implementation)
	copy(copy_of[:], key)
	has^ = true
}

packet_generations_wipe :: proc(g: ^Packet_Generations) {
	if g.has_next {
		aes.reset_gcm(&g.next)
	}

	if g.has_previous {
		aes.reset_gcm(&g.previous)
	}

	crypto.zero_explicit(g, size_of(Packet_Generations))
}

// Drops the previous generation's context, with the keys
// (packet_keys_discard_previous).
packet_generations_discard_previous :: proc(g: ^Packet_Generations) {
	if g.has_previous {
		aes.reset_gcm(&g.previous)
	}

	crypto.zero_explicit(&g.previous, size_of(g.previous))
	crypto.zero_explicit(&g.previous_key, size_of(g.previous_key))
	g.has_previous = false
}

// The context of keys' next generation (previous when previous), keyed
// first if g does not hold it for those keys, or nil without g.
packet_generation_ready :: proc(
	g: ^Packet_Generations,
	keys: ^Packet_Keys,
	implementation: aes.Implementation,
	previous: bool,
) -> ^aes.Context_GCM {
	if g == nil || keys.aead != .AES_128_GCM {
		return nil
	}

	ctx, copy_of, has := &g.next, &g.next_key, &g.has_next
	key := keys.next_key[:16]

	if previous {
		ctx, copy_of, has, key = &g.previous, &g.previous_key, &g.has_previous, keys.prev_key[:16]
	}

	if !has^ || g.implementation != implementation || !bytes.equal(copy_of[:], key) {
		aes_stale_keyed()

		if has^ {
			aes.reset_gcm(ctx)
		}

		g.implementation = implementation
		generation_key(ctx, copy_of, has, key, implementation)
	}

	return ctx
}

// The read keys moved to their next generation (packet_keys_install_next,
// retaining the previous): the current context becomes the previous, the
// next becomes the current, and the new next generation is keyed, once.
packet_generations_advance :: proc(
	g: ^Packet_Generations,
	cipher: ^Packet_Cipher,
	keys: ^Packet_Keys,
	implementation: aes.Implementation,
) {
	swappable :=
		cipher.keyed &&
		g.has_next &&
		cipher.implementation == implementation &&
		g.implementation == implementation &&
		bytes.equal(g.next_key[:], keys.key[:16]) &&
		bytes.equal(cipher.key[:], keys.prev_key[:16])

	if !swappable {
		aes_stale_keyed()
		packet_cipher_key(cipher, keys, implementation)
		packet_generations_key(g, keys, implementation)
		return
	}

	if g.has_previous {
		aes.reset_gcm(&g.previous)
	}

	g.previous, g.previous_key, g.has_previous = cipher.gcm, cipher.key, true
	cipher.gcm, cipher.key = g.next, g.next_key
	crypto.zero_explicit(&g.next, size_of(g.next))
	g.has_next = false

	if keys.has_next {
		generation_key(&g.next, &g.next_key, &g.has_next, keys.next_key[:16], implementation)
	}
}

when ODIN_TEST {
	// The AES keys this thread expanded for packet protection: tests check
	// that a packet costs none once its keys are installed.
	@(thread_local)
	aes_keyings: int
}

aes_keyed :: #force_inline proc(n := 1) {
	when ODIN_TEST {
		aes_keyings += n
	}
}

when ODIN_TEST {
	// The keyings of a cipher or generation found not keyed for its keys
	// when a packet needed it: every keying should happen where the keys are
	// installed or change, so tests expect none.
	@(thread_local)
	aes_stale_keyings: int
}

aes_stale_keyed :: #force_inline proc() {
	when ODIN_TEST {
		aes_stale_keyings += 1
	}
}

packet_keys_from_tls :: proc(
	dst: ^Packet_Keys,
	secret: [32]u8,
	level: tls.Quic_Secret_Level,
) -> Protection_Error {
	keys, e := tls.quic_packet_keys_derive(secret, level)
	defer tls.quic_direction_keys_clear(&keys)
	if e != nil || dst == nil {
		return .Invalid_Keys
	}

	return packet_keys_set_aes(
		dst,
		keys.key[:],
		keys.iv[:],
		keys.hp[:],
		keys.secret[:],
		level == .Application,
	)
}

packet_keys_set_aes :: proc(
	dst: ^Packet_Keys,
	key,
	iv,
	hp,
	secret: []u8,
	one_rtt: bool,
) -> Protection_Error {
	if dst == nil || len(key) != 16 || len(iv) != 12 || len(hp) != 16 || len(secret) != 32 {
		return .Invalid_Keys
	}

	packet_keys_clear(dst)
	copy(dst.key[:], key)
	copy(dst.iv[:], iv)
	copy(dst.hp[:], hp)
	copy(dst.secret[:], secret)
	dst.key_len = 16
	dst.hp_len = 16
	dst.aead = .AES_128_GCM
	dst.has_secret = true
	dst.one_rtt = one_rtt
	dst.initialized = true
	if one_rtt {
		return packet_keys_prepare_next(dst)
	}

	return .None
}

// RFC 9001 Appendix A.5 lengths. Not installed by the TLS seam.
packet_keys_chacha :: proc(dst: ^Packet_Keys, secret: []u8) -> Protection_Error {
	if dst == nil || len(secret) != 32 {
		return .Invalid_Keys
	}

	key, hp: [32]u8
	iv: [12]u8
	defer crypto.zero_explicit(&key, size_of(key))
	defer crypto.zero_explicit(&hp, size_of(hp))
	defer crypto.zero_explicit(&iv, size_of(iv))
	if tls.hkdf_expand_label(secret, "quic key", nil, key[:]) != nil { return .Invalid_Keys }
	if tls.hkdf_expand_label(secret, "quic iv", nil, iv[:]) != nil { return .Invalid_Keys }
	if tls.hkdf_expand_label(secret, "quic hp", nil, hp[:]) != nil { return .Invalid_Keys }

	packet_keys_clear(dst)
	dst.key = key
	dst.hp = hp
	dst.iv = iv
	copy(dst.secret[:], secret)
	dst.key_len = 32
	dst.hp_len = 32
	dst.aead = .ChaCha20_Poly1305
	dst.has_secret = true
	dst.one_rtt = true
	dst.initialized = true
	return packet_keys_prepare_next(dst)
}

// RFC 9001 §5.4 and §6. secret_n+1 = HKDF-Expand-Label(secret_n, "quic ku", "", 32).
// The next packet key and IV come from that secret. quic hp stays the connection key
// so the key-phase bit can be read with the installed header protection key.
// One unconfirmed generation at a time. A second update is Key_Update_Disabled.
packet_keys_advance :: proc(keys: ^Packet_Keys) -> Protection_Error {
	if keys == nil { return .Key_Update_Disabled }
	if !keys.initialized { return .Key_Update_Disabled }
	if !keys.has_secret { return .Key_Update_Disabled }
	if !keys.one_rtt { return .Key_Update_Disabled }
	if keys.update_pending { return .Key_Update_Disabled }

	if e := packet_keys_prepare_next(keys); e != .None {
		return e
	}

	packet_keys_install_next(keys, false)
	return .None
}

// Derives the next 1-RTT generation into keys' next fields, unless they
// already hold it.
packet_keys_prepare_next :: proc(keys: ^Packet_Keys) -> Protection_Error {
	if keys.has_next {
		return .None
	}

	if e := packet_keys_next(keys, &keys.next_secret, &keys.next_key, &keys.next_iv); e != .None {
		crypto.zero_explicit(&keys.next_secret, size_of(keys.next_secret))
		crypto.zero_explicit(&keys.next_key, size_of(keys.next_key))
		crypto.zero_explicit(&keys.next_iv, size_of(keys.next_iv))
		return e
	}

	keys.has_next = true
	return .None
}

// Makes the prepared next generation current, flips the key phase and
// prepares the generation after it. Read keys retain the generation they
// replace for reordered packets; write keys have no use for it.
packet_keys_install_next :: proc(keys: ^Packet_Keys, retain_previous: bool) {
	if retain_previous {
		keys.prev_key = keys.key
		keys.prev_iv = keys.iv
		keys.has_prev = true
	} else {
		packet_keys_discard_previous(keys)
	}

	keys.secret = keys.next_secret
	keys.key = keys.next_key
	keys.iv = keys.next_iv
	keys.phase ~= 1
	keys.update_pending = true
	keys.has_next = false
	crypto.zero_explicit(&keys.next_secret, size_of(keys.next_secret))
	crypto.zero_explicit(&keys.next_key, size_of(keys.next_key))
	crypto.zero_explicit(&keys.next_iv, size_of(keys.next_iv))
	_ = packet_keys_prepare_next(keys)
}

// Drops the previous generation's read keys (RFC 9001 section 6.5: old read
// keys are discarded after three PTOs). A packet of the old key phase is then
// tried against the next generation, as any other flipped packet.
packet_keys_discard_previous :: proc(keys: ^Packet_Keys) {
	if keys == nil {
		return
	}

	crypto.zero_explicit(&keys.prev_key, size_of(keys.prev_key))
	crypto.zero_explicit(&keys.prev_iv, size_of(keys.prev_iv))
	keys.has_prev = false
}

// Clears the one-update gate. This is not an ACK.
packet_keys_confirm_update :: proc(keys: ^Packet_Keys) -> Protection_Error {
	if keys == nil { return .Key_Update_Disabled }
	if !keys.initialized { return .Key_Update_Disabled }
	if !keys.has_secret { return .Key_Update_Disabled }
	if !keys.one_rtt { return .Key_Update_Disabled }
	if !keys.update_pending { return .Key_Update_Disabled }

	keys.update_pending = false
	return .None
}

packet_keys_next :: proc(
	keys: ^Packet_Keys,
	secret: ^[32]u8,
	key: ^[32]u8,
	iv: ^[12]u8,
) -> Protection_Error {
	if keys == nil || secret == nil || key == nil || iv == nil || !keys.has_secret {
		return .Invalid_Keys
	}

	if keys.key_len != 16 && keys.key_len != 32 {
		return .Invalid_Keys
	}

	current := keys.secret
	defer crypto.zero_explicit(&current, size_of(current))
	if tls.hkdf_expand_label(current[:], "quic ku", nil, secret[:]) != nil {
		return .Invalid_Keys
	}

	if tls.hkdf_expand_label(secret[:], "quic key", nil, key[:int(keys.key_len)]) != nil {
		return .Invalid_Keys
	}

	if tls.hkdf_expand_label(secret[:], "quic iv", nil, iv[:]) != nil { return .Invalid_Keys }

	return .None
}

packet_nonce :: proc(keys: ^Packet_Keys, full_packet_number: u64) -> ([12]u8, Protection_Error) {
	if keys == nil || !keys.initialized {
		return {}, .Invalid_Keys
	}

	return nonce_from_iv(keys.iv, full_packet_number)
}

nonce_from_iv :: proc(iv: [12]u8, full_packet_number: u64) -> ([12]u8, Protection_Error) {
	if full_packet_number > MAX_VARINT {
		return {}, .Invalid_Packet_Number
	}

	nonce := iv

	for i in 0 ..< 8 {
		nonce[11 - i] ~= u8((full_packet_number >> uint(i * 8)) & 255)
	}

	return nonce, .None
}

// RFC 9000 Appendix A.3. has_largest false means no packet has been authenticated
// yet, so the next expected packet number is 0.
packet_number_reconstruct :: proc(
	has_largest: bool,
	largest, truncated: u64,
	pn_nbits: int,
) -> (
	u64,
	Protection_Error,
) {
	if pn_nbits != 8 && pn_nbits != 16 && pn_nbits != 24 && pn_nbits != 32 {
		return 0, .Invalid_Packet_Number
	}

	pn_win := u64(1) << uint(pn_nbits)

	if truncated >= pn_win {
		return 0, .Invalid_Packet_Number
	}

	expected: u64
	if has_largest {
		if largest >= (u64(1) << 62) - 1 {
			return 0, .Invalid_Packet_Number
		}

		expected = largest + 1
	}

	pn_hwin := pn_win / 2
	pn_mask := pn_win - 1
	candidate := (expected & ~pn_mask) | truncated
	limit := (u64(1) << 62) - pn_win

	if expected >= pn_hwin && candidate <= expected - pn_hwin && candidate < limit {
		candidate += pn_win
	} else if expected <= max(u64) - pn_hwin &&
	          candidate > expected + pn_hwin &&
	          candidate >= pn_win {
		candidate -= pn_win
	}

	if candidate >= u64(1) << 62 {
		return 0, .Invalid_Packet_Number
	}

	return candidate, .None
}

// header is the complete unprotected header through the packet number.
// Handshake long headers and 1-RTT short headers only. 0-RTT is refused.
// cipher, when given, holds keys' AES contexts (packet_cipher_ready).
payload_seal :: proc(
	dst, header, plaintext: []u8,
	keys: ^Packet_Keys,
	full_packet_number: u64,
	implementation := aes.DEFAULT_IMPLEMENTATION,
	cipher: ^Packet_Cipher = nil,
) -> (
	int,
	Protection_Error,
) {
	return payload_aead(
		dst,
		header,
		plaintext,
		keys,
		full_packet_number,
		implementation,
		true,
		cipher,
		nil,
	)
}

// generations, when given, holds the read keys' other generations'
// contexts (Packet_Generations).
payload_open :: proc(
	dst, header, ciphertext_and_tag: []u8,
	keys: ^Packet_Keys,
	full_packet_number: u64,
	implementation := aes.DEFAULT_IMPLEMENTATION,
	cipher: ^Packet_Cipher = nil,
	generations: ^Packet_Generations = nil,
) -> (
	int,
	Protection_Error,
) {
	return payload_aead(
		dst,
		header,
		ciphertext_and_tag,
		keys,
		full_packet_number,
		implementation,
		false,
		cipher,
		generations,
	)
}

// dcid_len is the short-header Destination Connection ID length. Long headers
// parse it. One packet only. The fixed bit is not masked; PN length is.
header_protection_apply :: proc(
	packet: []u8,
	keys: ^Packet_Keys,
	kind: Packet_Kind,
	destination_id_len: int = 0,
	implementation := aes.DEFAULT_IMPLEMENTATION,
	cipher: ^Packet_Cipher = nil,
) -> Protection_Error {
	return header_protection(packet, keys, kind, destination_id_len, false, implementation, cipher)
}

header_protection_remove :: proc(
	packet: []u8,
	keys: ^Packet_Keys,
	kind: Packet_Kind,
	destination_id_len: int = 0,
	implementation := aes.DEFAULT_IMPLEMENTATION,
	cipher: ^Packet_Cipher = nil,
) -> Protection_Error {
	return header_protection(packet, keys, kind, destination_id_len, true, implementation, cipher)
}

payload_aead :: proc(
	dst, header, text: []u8,
	keys: ^Packet_Keys,
	full_packet_number: u64,
	implementation: aes.Implementation,
	seal: bool,
	cipher: ^Packet_Cipher,
	generations: ^Packet_Generations,
) -> (
	int,
	Protection_Error,
) {
	if keys == nil || !keys.initialized {
		return 0, .Invalid_Keys
	}

	if keys.aead == .AES_128_GCM && implementation != .Portable && implementation != .Hardware {
		return 0, .Invalid_Implementation
	}

	nonce, e := packet_nonce(keys, full_packet_number)

	if e != .None {
		return 0, e
	}

	defer crypto.zero_explicit(&nonce, size_of(nonce))
	plain_len := len(text)

	if !seal {
		if len(text) < 16 {
			return 0, .Invalid_Length
		}

		plain_len = len(text) - 16
	}

	if u64(plain_len) > u64(0xfffffffe0) || plain_len > max(int) - 16 {
		return 0, .Invalid_Length
	}

	aead_len := u64(plain_len + 16)
	kind, header_error := protected_header_kind(header, full_packet_number, seal, aead_len)

	if header_error != .None {
		return 0, header_error
	}

	if kind == .Zero_RTT && !keys.zero_rtt { return 0,.Zero_RTT_Disabled }
 if keys.zero_rtt&&kind!=.Zero_RTT { return 0,.Invalid_Keys }
	if seal && kind == .One_RTT {
		header_phase: u8
		if header[0] & 4 != 0 {
			header_phase = 1
		}

		if !keys.one_rtt || header_phase != keys.phase {
			return 0, .Key_Update_Disabled
		}
	}

	need := plain_len

	if seal {
		need = plain_len + 16
	}

	if len(dst) < need {
		return 0, .Destination_Undersized
	}

	out := dst[:need]

	if bytes.alias(out, header) || bytes.alias(out, packet_key_storage(keys)) {
		return 0, .Overlapping_Buffers
	}

	if seal {
		if bytes.alias_inexactly(out[:plain_len], text) || bytes.alias(out[plain_len:], text) {
			return 0, .Overlapping_Buffers
		}

		if seal_error := aead_seal(
			keys,
			out[:plain_len],
			out[plain_len:],
			nonce[:],
			header,
			text,
			implementation,
			cipher,
		);
		   seal_error != .None {
			return 0, seal_error
		}

		return need, .None
	}

	ciphertext := text[:plain_len]
	tag := text[plain_len:]

	if bytes.alias(out, tag) || bytes.alias_inexactly(out, ciphertext) {
		return 0, .Overlapping_Buffers
	}

	if kind == .One_RTT {
		header_phase: u8
		if header[0] & 4 != 0 {
			header_phase = 1
		}

		if header_phase != keys.phase {
			if !keys.one_rtt || !keys.has_secret {
				crypto.zero_explicit(raw_data(out), len(out))
				return 0, .Key_Update_Disabled
			}

			if keys.has_prev && full_packet_number < keys.phase_from {
				// Sent before the update and reordered across it: the
				// previous generation (RFC 9001 section 6.5). A packet
				// numbered above the current phase's lowest is never tried
				// with old keys (section 6.4).
				return payload_open_previous(
					out,
					header,
					ciphertext,
					tag,
					keys,
					full_packet_number,
					implementation,
					packet_generation_ready(generations, keys, implementation, true),
				)
			}

			if keys.update_pending {
				// A second update before the first is confirmed is refused,
				// after an AEAD open that takes as long as a trial of the next
				// keys, so it tells nothing about the key phase bit (RFC 9001
				// section 6.3): with the next generation's context keyed ahead
				// when there is one, else with a random key keyed now, as the
				// trial then keys too. What it opens is discarded.
				next := packet_generation_ready(generations, keys, implementation, false)
				decoy: [32]u8
				defer crypto.zero_explicit(&decoy, size_of(decoy))

				if next == nil {
					crypto.rand_bytes(decoy[:])
				}

				_ = aead_open(
					keys.aead,
					decoy[:int(keys.key_len)],
					out,
					nonce[:],
					header,
					ciphertext,
					tag,
					implementation,
					next,
				)
				crypto.zero_explicit(raw_data(out), len(out))
				return 0, .Key_Update_Disabled
			}

			return payload_open_next(
				out,
				header,
				ciphertext,
				tag,
				keys,
				full_packet_number,
				implementation,
				cipher,
				generations,
			)
		}
	}

	if open_error := aead_open(
		keys.aead,
		keys.key[:int(keys.key_len)],
		out,
		nonce[:],
		header,
		ciphertext,
		tag,
		implementation,
		packet_cipher_context(cipher, keys, implementation),
	);
	   open_error != .None {
		return 0, open_error
	}

	if reserved_rejected(header, kind) {
		crypto.zero_explicit(raw_data(out), len(out))
		return 0, .Invalid_Header
	}

	if kind == .One_RTT && full_packet_number < keys.phase_from {
		keys.phase_from = full_packet_number
	}

	return need, .None
}

// Opens a packet of the previous key phase, reordered across a key update,
// with the retained previous generation. Nothing about the keys changes.
payload_open_previous :: proc(
	dst, header, ciphertext, tag: []u8,
	keys: ^Packet_Keys,
	full_packet_number: u64,
	implementation: aes.Implementation,
	ctx: ^aes.Context_GCM,
) -> (
	int,
	Protection_Error,
) {
	nonce, ne := nonce_from_iv(keys.prev_iv, full_packet_number)

	if ne != .None {
		return 0, ne
	}

	defer crypto.zero_explicit(&nonce, size_of(nonce))
	if e := aead_open(
		keys.aead,
		keys.prev_key[:int(keys.key_len)],
		dst,
		nonce[:],
		header,
		ciphertext,
		tag,
		implementation,
		ctx,
	);
	   e != .None {
		return 0, e
	}

	if reserved_rejected(header, .One_RTT) {
		crypto.zero_explicit(raw_data(dst), len(dst))
		return 0, .Invalid_Header
	}

	return len(dst), .None
}

// Trial-opens the immediate next 1-RTT generation, prepared ahead. Installs it
// only after AEAD success. A failure keeps the prepared generation (RFC 9001
// section 6.3: once generated, the next keys are retained) and leaves the
// current one, including its header protection key, unchanged.
payload_open_next :: proc(
	dst, header, ciphertext, tag: []u8,
	keys: ^Packet_Keys,
	full_packet_number: u64,
	implementation: aes.Implementation,
	cipher: ^Packet_Cipher,
	generations: ^Packet_Generations,
) -> (
	int,
	Protection_Error,
) {
	if e := packet_keys_prepare_next(keys); e != .None {
		return 0, e
	}

	next := packet_generation_ready(generations, keys, implementation, false)

	nonce, ne := nonce_from_iv(keys.next_iv, full_packet_number)

	if ne != .None {
		return 0, ne
	}

	defer crypto.zero_explicit(&nonce, size_of(nonce))
	if e := aead_open(
		keys.aead,
		keys.next_key[:int(keys.key_len)],
		dst,
		nonce[:],
		header,
		ciphertext,
		tag,
		implementation,
		next,
	);
	   e != .None {
		return 0, e
	}

	if reserved_rejected(header, .One_RTT) {
		crypto.zero_explicit(raw_data(dst), len(dst))
		return 0, .Invalid_Header
	}

	packet_keys_install_next(keys, true)
	keys.phase_from = full_packet_number

	if cipher != nil && generations != nil && keys.aead == .AES_128_GCM {
		packet_generations_advance(generations, cipher, keys, implementation)
	} else if cipher != nil {
		packet_cipher_key(cipher, keys, implementation)
	}

	return len(dst), .None
}

reserved_rejected :: proc(header: []u8, kind: Packet_Kind) -> bool {
	if len(header) == 0 {
		return true
	}

	if kind == .One_RTT {
		return header[0] & 0x18 != 0
	}

	return header[0] & 0x0c != 0
}

protected_header_kind :: proc(
	header: []u8,
	pn: u64,
	sending: bool,
	aead_len: u64,
) -> (
	Packet_Kind,
	Protection_Error,
) {
	if len(header) == 0 {
		return {}, .Invalid_Header
	}

	if header[0] & 0x80 == 0 {
		if header[0] & 0x40 == 0 {
			return {}, .Invalid_Header
		}

		pn_len := int(header[0] & 3) + 1

		if len(header) < 1 + pn_len {
			return {}, .Invalid_Header
		}

		dcid_len := len(header) - 1 - pn_len

		if dcid_len > 20 {
			return {}, .Invalid_Header
		}

		if sending && header[0] & 0x18 != 0 {
			return {}, .Invalid_Header
		}

		for i in 0 ..< pn_len {
			if header[1 + dcid_len + i] != u8((pn >> uint((pn_len - 1 - i) * 8)) & 255) {
				return {}, .Invalid_Packet_Number
			}
		}

		return .One_RTT, .None
	}

	inv, e := invariant_decode(header)

	if e != .None { return {}, .Invalid_Header }
	if !inv.long_header { return {}, .Invalid_Header }
	if inv.version != 1 { return {}, .Invalid_Header }
	if len(inv.destination_id) > 20 { return {}, .Invalid_Header }
	if len(inv.source_id) > 20 { return {}, .Invalid_Header }

	kind := Packet_Kind((inv.first_byte >> 4) & 3)

	if kind != .Handshake && kind != .Zero_RTT {
		return {}, .Invalid_Header
	}

	if sending && inv.first_byte & 0x0c != 0 {
		return {}, .Invalid_Header
	}

	p := inv.prefix_length
	declared, lw, le := varint_decode(header[p:])

	if le != .None {
		return {}, .Invalid_Header
	}

	p += lw
	pn_len := int(inv.first_byte & 3) + 1

	if len(header) - p != pn_len {
		return {}, .Invalid_Header
	}

	for i in 0 ..< pn_len {
		if header[p + i] != u8((pn >> uint((pn_len - 1 - i) * 8)) & 255) {
			return {}, .Invalid_Packet_Number
		}
	}

	if declared != u64(pn_len) + aead_len {
		return {}, .Invalid_Length
	}

	return kind, .None
}

aead_seal :: proc(
	keys: ^Packet_Keys,
	dst, tag, nonce, aad, plaintext: []u8,
	implementation: aes.Implementation,
	cipher: ^Packet_Cipher,
) -> Protection_Error {
	switch keys.aead {
	case .AES_128_GCM:
		if keyed := packet_cipher_ready(cipher, keys, implementation); keyed != nil {
			aes.seal_gcm(&keyed.gcm, dst, tag, nonce, aad, plaintext)
			break
		}

		aes_keyed()
		ctx: aes.Context_GCM
		aes.init_gcm(&ctx, keys.key[:16], implementation)
		defer aes.reset_gcm(&ctx)
		aes.seal_gcm(&ctx, dst, tag, nonce, aad, plaintext)
	case .ChaCha20_Poly1305:
		ctx: chacha20poly1305.Context
		chacha20poly1305.init(&ctx, keys.key[:32])
		defer crypto.zero_explicit(&ctx, size_of(ctx))
		chacha20poly1305.seal(&ctx, dst, tag, nonce, aad, plaintext)
	}

	return .None
}

// ctx, when given, is an AES-GCM context keyed with key ahead, which opens
// in its place.
aead_open :: proc(
	aead: Aead,
	key, dst, nonce, aad, ciphertext, tag: []u8,
	implementation: aes.Implementation,
	ctx: ^aes.Context_GCM = nil,
) -> Protection_Error {
	ok := false

	switch aead {
	case .AES_128_GCM:
		if len(key) != 16 {
			return .Invalid_Keys
		}

		if ctx != nil {
			ok = aes.open_gcm(ctx, dst, nonce, aad, ciphertext, tag)
			break
		}

		aes_keyed()
		keyed: aes.Context_GCM
		aes.init_gcm(&keyed, key, implementation)
		defer aes.reset_gcm(&keyed)
		ok = aes.open_gcm(&keyed, dst, nonce, aad, ciphertext, tag)
	case .ChaCha20_Poly1305:
		if len(key) != 32 {
			return .Invalid_Keys
		}

		chacha: chacha20poly1305.Context
		chacha20poly1305.init(&chacha, key)
		defer crypto.zero_explicit(&chacha, size_of(chacha))
		ok = chacha20poly1305.open(&chacha, dst, nonce, aad, ciphertext, tag)
	}

	if !ok {
		return .Authentication_Failed
	}

	return .None
}

packet_key_storage :: proc(keys: ^Packet_Keys) -> []u8 {
	return (cast([^]u8)keys)[:size_of(Packet_Keys)]
}

header_protection :: proc(
	packet: []u8,
	keys: ^Packet_Keys,
	kind: Packet_Kind,
	destination_id_len: int,
	remove: bool,
	implementation: aes.Implementation,
	cipher: ^Packet_Cipher,
) -> Protection_Error {
	if keys == nil || !keys.initialized {
		return .Invalid_Keys
	}

	if kind == .Zero_RTT && !keys.zero_rtt { return .Zero_RTT_Disabled }
 if keys.zero_rtt&&kind!=.Zero_RTT { return .Invalid_Keys }
	if kind != .Handshake && kind != .One_RTT && kind != .Zero_RTT {
		return .Invalid_Header
	}

	if keys.aead == .AES_128_GCM && implementation != .Portable && implementation != .Hardware {
		return .Invalid_Implementation
	}

	pn_offset := 0
	mask_bits: u8 = 0x0f
	if kind == .One_RTT {
		if destination_id_len < 0 || destination_id_len > 20 {
			return .Invalid_Connection_ID
		}

		pn_offset = 1 + destination_id_len
		mask_bits = 0x1f
	} else {
		view, consumed, e := packet_decode_v1(packet)

		if e != .None || view.kind != kind || consumed != len(packet) {
			return .Invalid_Header
		}

		pn_offset = view.packet_number_offset
	}

	if pn_offset < 1 || len(packet) - pn_offset < 20 {
		return .Sample_Too_Short
	}

	if bytes.alias(packet, packet_key_storage(keys)) {
		return .Overlapping_Buffers
	}

	sample := packet[pn_offset + 4:pn_offset + 20]
	mask, me := header_protection_mask(keys, sample, implementation, cipher)

	if me != .None {
		return me
	}

	defer crypto.zero_explicit(&mask, size_of(mask))
	first := packet[0]

	if remove {
		first ~= mask[0] & mask_bits
	}

	if kind == .One_RTT && (first & 0x80 != 0 || first & 0x40 == 0) {
		return .Invalid_Header
	}

	n := int(first & 3) + 1
	packet[0] ~= mask[0] & mask_bits
	for i in 0 ..< n {
		packet[pn_offset + i] ~= mask[1 + i]
	}

	return .None
}

header_protection_mask :: proc(
	keys: ^Packet_Keys,
	sample: []u8,
	implementation: aes.Implementation,
	cipher: ^Packet_Cipher = nil,
) -> (
	[5]u8,
	Protection_Error,
) {
	if len(sample) != 16 {
		return {}, .Sample_Too_Short
	}

	mask: [5]u8
	switch keys.aead {
	case .AES_128_GCM:
		block: [16]u8
		defer crypto.zero_explicit(&block, size_of(block))

		if keyed := packet_cipher_ready(cipher, keys, implementation); keyed != nil {
			aes.encrypt_ecb(&keyed.hp, block[:], sample)
		} else {
			aes_keyed()
			ctx: aes.Context_ECB
			aes.init_ecb(&ctx, keys.hp[:16], implementation)
			defer aes.reset_ecb(&ctx)
			aes.encrypt_ecb(&ctx, block[:], sample)
		}

		copy(mask[:], block[:5])
	case .ChaCha20_Poly1305:
		// The first four sample bytes are the block counter, the rest the
		// nonce (RFC 9001 section 5.4.4); every counter value is a valid
		// block, the last one included.
		counter := endian.unchecked_get_u32le(sample[:4])
		ctx: chacha20.Context
		chacha20.init(&ctx, keys.hp[:32], sample[4:16])
		defer chacha20.reset(&ctx)
		chacha20.seek(&ctx, u64(counter))
		zeros: [5]u8
		chacha20.xor_bytes(&ctx, mask[:], zeros[:])
	}

	return mask, .None
}

Protection_Error :: enum {
	None,
	Invalid_Connection_ID,
	Invalid_Keys,
	Invalid_Packet_Number,
	Invalid_Header,
	Invalid_Length,
	Destination_Undersized,
	Overlapping_Buffers,
	Sample_Too_Short,
	Authentication_Failed,
	Invalid_Implementation,
	Zero_RTT_Disabled,
	Key_Update_Disabled,
	Header_Protection_Failed,
	Unauthenticated,
}

// Caller owns this key material. Copies create additional secrets that the
// caller must erase separately. Initial keys do not authenticate a peer.
Initial_Keys :: struct {
	secret:      [32]u8,
	key:         [16]u8,
	iv:          [12]u8,
	hp:          [16]u8,
	initialized: bool,
}

Initial_Key_Pair :: struct {
	client, server: Initial_Keys,
}

initial_keys_derive_v1 :: proc(
	client_destination_id: []u8,
) -> (
	Initial_Key_Pair,
	Protection_Error,
) {
	if len(client_destination_id) > 20 {
		return {}, .Invalid_Connection_ID
	}

	salt := [20]u8 {
		0x38,
		0x76,
		0x2c,
		0xf7,
		0xf5,
		0x59,
		0x34,
		0xb3,
		0x4d,
		0x17,
		0x9a,
		0xe6,
		0xa4,
		0xc8,
		0x0c,
		0xad,
		0xcc,
		0xbb,
		0x7f,
		0x0a,
	}

	initial_secret: [32]u8
	defer crypto.zero_explicit(&initial_secret, size_of(initial_secret))
	hkdf.extract(.SHA256, salt[:], client_destination_id, initial_secret[:])
	pair: Initial_Key_Pair
	// Explicit returns copy the value before deferred local erasure.
	defer initial_key_pair_clear(&pair)
	expand_initial_label(pair.client.secret[:], initial_secret[:], "client in")
	expand_initial_label(pair.server.secret[:], initial_secret[:], "server in")
	for keys in ([]^Initial_Keys{ &pair.client, &pair.server }) {
		expand_initial_label(keys.key[:], keys.secret[:], "quic key")
		expand_initial_label(keys.iv[:], keys.secret[:], "quic iv")
		expand_initial_label(keys.hp[:], keys.secret[:], "quic hp")
		keys.initialized = true
	}

	return pair, .None
}

initial_keys_clear :: proc(keys: ^Initial_Keys) {
	if keys != nil {
		crypto.zero_explicit(keys, size_of(Initial_Keys))
	}
}

initial_key_pair_clear :: proc(keys: ^Initial_Key_Pair) {
	if keys != nil {
		crypto.zero_explicit(keys, size_of(Initial_Key_Pair))
	}
}

initial_nonce :: proc(keys: ^Initial_Keys, full_packet_number: u64) -> ([12]u8, Protection_Error) {
	if keys == nil || !keys.initialized {
		return {}, .Invalid_Keys
	}

	if full_packet_number > MAX_VARINT {
		return {}, .Invalid_Packet_Number
	}

	nonce := keys.iv

	for i in 0 ..< 8 { nonce[11 - i] ~= u8((full_packet_number >> uint(i * 8)) & 255) }
	return nonce, .None
}

// Encrypts payload+tag into dst. Header is the complete UNPROTECTED Initial
// header through PN. Its declared Length must agree with payload+tag+PN and its
// truncated PN must agree with full_packet_number. Caller enforces PN uniqueness.
// Input may alias dst exactly at plaintext start; other overlap is rejected.
// Bounds/header/alias failures leave dst unchanged. No allocation/retention.
initial_payload_seal :: proc(
	dst, header, plaintext: []u8,
	keys: ^Initial_Keys,
	full_packet_number: u64,
	implementation := aes.DEFAULT_IMPLEMENTATION,
) -> (
	int,
	Protection_Error,
) {
	if implementation != .Portable && implementation != .Hardware {
		return 0, .Invalid_Implementation
	}

	nonce, e := initial_nonce(keys, full_packet_number)

	if e != .None {
		return 0, e
	}

	defer crypto.zero_explicit(&nonce, size_of(nonce))
	if u64(len(plaintext)) > INITIAL_GCM_TEXT_MAX || len(plaintext) > max(int) - 16 {
		return 0, .Invalid_Length
	}

	need := len(plaintext) + 16

	if header_error := initial_header_check(header, u64(need), full_packet_number, true);
	   header_error != .None {
		return 0, header_error
	}

	if len(dst) < need {
		return 0, .Destination_Undersized
	}

	out := dst[:need]

	if bytes.alias(out, header) { return 0, .Overlapping_Buffers }
	if bytes.alias(out, initial_key_storage(keys)) { return 0, .Overlapping_Buffers }
	if bytes.alias_inexactly(out[:len(plaintext)], plaintext) { return 0, .Overlapping_Buffers }
	if bytes.alias(out[len(plaintext):], plaintext) { return 0, .Overlapping_Buffers }

	aes_keyed()
	ctx: aes.Context_GCM
	aes.init_gcm(&ctx, keys.key[:], implementation)
	defer aes.reset_gcm(&ctx)
	aes.seal_gcm(&ctx, out[:len(plaintext)], out[len(plaintext):], nonce[:], header, plaintext)
	return need, .None
}

// Requires already unmasked header and caller-reconstructed full PN. Success
// verifies the GCM tag only, not peer identity, reserved bits or connection state.
// On authentication failure produced plaintext is zeroed and written=0. On
// preflight failure dst is unchanged. Exact ciphertext-start in-place open is
// supported and invalidates that ciphertext even on authentication failure.
initial_payload_open :: proc(
	dst, header, ciphertext_and_tag: []u8,
	keys: ^Initial_Keys,
	full_packet_number: u64,
	implementation := aes.DEFAULT_IMPLEMENTATION,
) -> (
	int,
	Protection_Error,
) {
	if implementation != .Portable && implementation != .Hardware {
		return 0, .Invalid_Implementation
	}

	nonce, e := initial_nonce(keys, full_packet_number)

	if e != .None {
		return 0, e
	}

	defer crypto.zero_explicit(&nonce, size_of(nonce))
	if len(ciphertext_and_tag) < 16 || u64(len(ciphertext_and_tag) - 16) > INITIAL_GCM_TEXT_MAX {
		return 0, .Invalid_Length
	}

	need := len(ciphertext_and_tag) - 16

	if header_error := initial_header_check(
		header,
		u64(len(ciphertext_and_tag)),
		full_packet_number,
		false,
	);
	   header_error != .None {
		return 0, header_error
	}

	if len(dst) < need {
		return 0, .Destination_Undersized
	}

	out := dst[:need]
	ciphertext := ciphertext_and_tag[:need]
	tag := ciphertext_and_tag[need:]

	if bytes.alias(out, header) { return 0, .Overlapping_Buffers }
	if bytes.alias(out, tag) { return 0, .Overlapping_Buffers }
	if bytes.alias(out, initial_key_storage(keys)) { return 0, .Overlapping_Buffers }
	if bytes.alias_inexactly(out, ciphertext) { return 0, .Overlapping_Buffers }

	aes_keyed()
	ctx: aes.Context_GCM
	aes.init_gcm(&ctx, keys.key[:], implementation)
	defer aes.reset_gcm(&ctx)
	if !aes.open_gcm(&ctx, out, nonce[:], header, ciphertext, tag) {
		return 0, .Authentication_Failed
	}

	return need, .None
}

// Operates on exactly one Initial packet, after payload encryption. Packet must
// include the 16-byte sample at PN offset+4. Does not allocate or retain keys.
// Applying twice is not defined as an undo; use the explicit remove procedure.
initial_header_protection_apply :: proc(
	packet: []u8,
	keys: ^Initial_Keys,
	implementation := aes.DEFAULT_IMPLEMENTATION,
) -> Protection_Error {
	return initial_header_protection(packet, keys, false, implementation)
}

// Removes HP in place; resulting header/PN remain unauthenticated until payload
// open succeeds. Validate all structural/sample bounds before changing packet.
initial_header_protection_remove :: proc(
	packet: []u8,
	keys: ^Initial_Keys,
	implementation := aes.DEFAULT_IMPLEMENTATION,
) -> Protection_Error {
	return initial_header_protection(packet, keys, true, implementation)
}

INITIAL_GCM_TEXT_MAX :: u64(0xfffffffe0)
initial_key_storage :: proc(keys: ^Initial_Keys) -> []u8 {
	return (cast([^]u8)keys)[:size_of(Initial_Keys)]
}

expand_initial_label :: proc(dst, secret: []u8, label: string) {
	err := tls.hkdf_expand_label(secret, label, nil, dst)
	assert(err == nil, "quic: Initial HKDF-Expand-Label failed")
}

initial_header_check :: proc(
	header: []u8,
	ciphertext_length: u64,
	pn: u64,
	sending: bool,
) -> Protection_Error {
	if u64(len(header)) > max(u64) / 8 {
		return .Invalid_Length
	}

	inv, e := invariant_decode(header)

	if e != .None { return .Invalid_Header }
	if !inv.long_header { return .Invalid_Header }
	if inv.version != 1 { return .Invalid_Header }
	if inv.first_byte & 0xf0 != 0xc0 { return .Invalid_Header }
	if len(inv.destination_id) > 20 { return .Invalid_Header }
	if len(inv.source_id) > 20 { return .Invalid_Header }

	if sending && inv.first_byte & 0x0c != 0 {
		return .Invalid_Header
	}

	p := inv.prefix_length
	token, w, ve := varint_decode(header[p:])

	if ve != .None {
		return .Invalid_Header
	}

	p += w
	if token > u64(len(header) - p) {
		return .Invalid_Header
	}

	p += int(token)
	declared, lw, le := varint_decode(header[p:])

	if le != .None {
		return .Invalid_Header
	}

	p += lw
	pn_length := int(inv.first_byte & 3) + 1

	if len(header) - p != pn_length {
		return .Invalid_Header
	}

	if ciphertext_length > MAX_VARINT - u64(pn_length) { return .Invalid_Length }
	if declared != ciphertext_length + u64(pn_length) { return .Invalid_Length }

	for i in 0 ..< pn_length {
		if header[p + i] != u8((pn >> uint((pn_length - 1 - i) * 8)) & 255) {
			return .Invalid_Packet_Number
		}
	}

	return .None
}

initial_header_protection :: proc(
	packet: []u8,
	keys: ^Initial_Keys,
	remove: bool,
	implementation: aes.Implementation,
) -> Protection_Error {
	if keys == nil || !keys.initialized {
		return .Invalid_Keys
	}

	if implementation != .Portable && implementation != .Hardware {
		return .Invalid_Implementation
	}

	view, consumed, e := packet_decode_v1(packet)

	if e != .None || view.kind != .Initial || consumed != len(packet) {
		return .Invalid_Header
	}

	p := view.packet_number_offset

	if len(packet) - p < 20 {
		return .Sample_Too_Short
	}

	if bytes.alias(packet, initial_key_storage(keys)) {
		return .Overlapping_Buffers
	}

	aes_keyed()
	ctx: aes.Context_ECB
	aes.init_ecb(&ctx, keys.hp[:], implementation)
	defer aes.reset_ecb(&ctx)
	mask: [16]u8
	defer crypto.zero_explicit(&mask, size_of(mask))
	aes.encrypt_ecb(&ctx, mask[:], packet[p + 4:p + 20])
	first := packet[0]

	if remove {
		first ~= mask[0] & 15
	}

	n := int(first & 3) + 1
	// The complete sample already guarantees space for every possible PN length.
	packet[0] ~= mask[0] & 15
	for i in 0 ..< n { packet[p + i] ~= mask[1 + i] }
	return .None
}
