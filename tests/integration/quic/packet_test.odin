package tests

import "core:bytes"
import "core:crypto"
import "core:crypto/aes"
import "core:crypto/ed25519"
import "core:crypto/sha2"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:fmt"
import "core:mem"
import "core:testing"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

hex :: proc(dst: []u8, s: string) -> []u8 {
	n := 0
	high := true
	v: u8
	for c in s {
		x: u8
		if c >= '0' && c <= '9' {
			x = u8(c - '0')
		} else if c >= 'a' && c <= 'f' {
			x = u8(c - 'a' + 10)
		} else {
			continue
		}
		if high {
			v = x << 4
		} else {
			dst[n] = v | x
			n += 1
		}
		high = !high
	}
	return dst[:n]
}

@(test)
rfc9000_varints :: proc(t: ^testing.T) {
	// RFC 9000 Appendix A.1, including legal nonminimal 37.
	values := [?]u64{37, 15293, 494878333, 151288809941952652, 37}
	wires := [?]string{"25", "7bbd", "9d7f3e7d", "c2197c5eff14e88c", "4025"}
	for value, i in values {
		b: [8]u8
		wire := hex(b[:], wires[i])
		v, n, e := quic.varint_decode(wire)
		testing.expect(t, e == .None && v == value && n == len(wire))
		encoded: [8]u8
		written, ee := quic.varint_encode(encoded[:], value, len(wire))
		testing.expect(
			t,
			ee == .None && written == len(wire) && bytes.equal(encoded[:written], wire),
		)
		for end in 0 ..< len(wire) {
			_, used, err := quic.varint_decode(wire[:end])
			testing.expect(t, err == .Truncated && used == 0)
		}
	}
	boundaries := [?]u64{0, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, quic.MAX_VARINT}
	for value in boundaries {
		b: [8]u8
		n, e := quic.varint_encode(b[:], value)
		v, m, d := quic.varint_decode(b[:n])
		testing.expect(t, e == .None && d == .None && v == value && m == n)
	}
}

@(test)
rejected_encoders_are_transactional :: proc(t: ^testing.T) {
	dst: [64]u8
	for &b in dst[:] {b = 0xa5}
	before := dst
	_, e := quic.varint_encode(dst[:], quic.MAX_VARINT + 1)
	testing.expect_value(t, e, .Varint_Overflow)
	_, e = quic.varint_encode(dst[:], 64, 1)
	testing.expect_value(t, e, .Varint_Overflow)
	_, e = quic.varint_encode(dst[:], 1, 3)
	testing.expect_value(t, e, .Invalid_Input)
	_, e = quic.varint_encode(dst[:0], 1)
	testing.expect_value(t, e, .Destination_Undersized)
	_, _, e = quic.long_header_encode_v1(
		dst[:],
		{kind = .Initial, packet_number_length = 1, packet_number = 256},
	)
	testing.expect_value(t, e, .Invalid_Packet_Number)
	_, _, e = quic.long_header_encode_v1(
		dst[:],
		{kind = .Initial, packet_number_length = 4, ciphertext_length = quic.MAX_VARINT},
	)
	testing.expect_value(t, e, .Varint_Overflow)
	_, _, e = quic.long_header_encode_v1(
		dst[:],
		{kind = .Handshake, packet_number_length = 1, token = []u8{1}},
	)
	testing.expect_value(t, e, .Invalid_Input)
	_, _, e = quic.short_header_encode_v1(
		dst[:],
		{packet_number_length = 1, destination_id = dst[40:41]},
	)
	testing.expect_value(t, e, .None) // outside written prefix is allowed
	dst = before
	_, _, e = quic.short_header_encode_v1(
		dst[:],
		{packet_number_length = 1, destination_id = dst[:1]},
	)
	testing.expect_value(t, e, .Overlapping_Buffers)
	testing.expect(t, dst == before)
}

@(test)
rfc9001_initial_headers :: proc(t: ^testing.T) {
	dcid: [8]u8
	hex(dcid[:], "8394c8f03e515708")
	dst: [1200]u8
	n, p, e := quic.long_header_encode_v1(
		dst[:],
		{
			kind = .Initial,
			destination_id = dcid[:],
			packet_number_length = 4,
			packet_number = 2,
			ciphertext_length = 1178,
		},
	)
	expected: [22]u8
	want := hex(expected[:], "c300000001088394c8f03e5157080000449e00000002")
	testing.expect(t, e == .None && n == 22 && p == 18 && bytes.equal(dst[:n], want))
	// A protected header from RFC9001 A.2: protected PN length bits differ.
	hex(dst[:], "c000000001088394c8f03e5157080000449e7b9aec34")
	packet, used, de := quic.packet_decode_v1(dst[:])
	testing.expect(
		t,
		de == .None &&
		used == 1200 &&
		packet.packet_number_offset == 18 &&
		len(packet.protected_body) == 1182,
	)
	testing.expect(
		t,
		packet.kind == .Initial && bytes.equal(packet.invariant.destination_id, dcid[:]),
	)
	// Explicitly remove HP only for this field-codec test; no AEAD claim.
	copy(dst[:22], want)
	fields, fe := quic.unprotected_fields_decode(packet, dst[:])
	testing.expect(
		t,
		fe == .None &&
		fields.packet_number == 2 &&
		fields.packet_number_length == 4 &&
		fields.reserved_bits == 0,
	)
	for end in 0 ..< len(dst) {
		_, consumed, err := quic.packet_decode_v1(dst[:end])
		testing.expect(t, err != .None && consumed == 0)
	}
	// Server A.3 header has zero DCID and a fresh SCID.
	server: [135]u8
	hex(server[:], "cf000000010008f067a5502a4262b5004075c0d9")
	sp, sn, se := quic.packet_decode_v1(server[:])
	testing.expect(
		t,
		se == .None &&
		sn == 135 &&
		sp.packet_number_offset == 18 &&
		len(sp.invariant.source_id) == 8,
	)
}

@(test)
rfc9001_retry :: proc(t: ^testing.T) {
	wire: [36]u8
	src := hex(wire[:], "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
	packet, n, e := quic.packet_decode_v1(src)
	testing.expect(
		t,
		e == .None &&
		n == len(src) &&
		packet.kind == .Retry &&
		string(packet.token) == "token" &&
		len(packet.retry_tag) == 16,
	)
	out: [64]u8
	written, ee := quic.retry_encode_v1(
		out[:],
		packet.invariant.destination_id,
		packet.invariant.source_id,
		packet.token,
		packet.retry_tag,
		15,
	)
	testing.expect(t, ee == .None && bytes.equal(out[:written], src))
	_, _, bad := quic.packet_decode_v1(src[:15 + 16])
	testing.expect_value(t, bad, .Invalid_Length)
	_, fe := quic.unprotected_fields_decode(packet, src)
	testing.expect_value(t, fe, .Invalid_Input)
}

@(test)
invariant_versions_and_cid_boundaries :: proc(t: ^testing.T) {
	cid: [255]u8
	out: [540]u8
	versions := []u32{1, 0x6b3343cf, 0x0a0a0a0a}
	n, e := quic.version_negotiation_encode(out[:], cid[:], cid[:], versions, 0)
	testing.expect_value(t, e, .None)
	packet, used, pe := quic.packet_decode_v1(out[:n])
	testing.expect(t, pe == .None && used == n && len(packet.invariant.destination_id) == 255)
	v, ok := quic.version_at(packet, 1)
	testing.expect(t, ok && v == 0x6b3343cf)
	_, ok = quic.version_at(packet, -1)
	testing.expect(t, !ok)
	_, ok = quic.version_at(packet, 3)
	testing.expect(t, !ok)
	// Unknown-version invariants do not assume v1 type or fixed bit/CID bounds.
	out[4] = 2
	inv, ie := quic.invariant_decode(out[:n])
	testing.expect(t, ie == .None && inv.version == 2 && len(inv.source_id) == 255)
	_, _, ve := quic.packet_decode_v1(out[:n])
	testing.expect_value(t, ve, .Unsupported_Version)
	out[4] = 1
	_, _, ce := quic.packet_decode_v1(out[:n])
	testing.expect_value(t, ce, .Invalid_Connection_ID)
	out[4] = 0
	for cut in 0 ..< n {
		_, _, err := quic.packet_decode_v1(out[:cut])
		if cut < 517 || (cut - 517) % 4 != 0 {
			testing.expect(t, err != .None)
		}
	}
	_, _, err := quic.packet_decode_v1(out[:517])
	testing.expect_value(t, err, .Invalid_Version_List)
	short: [257]u8
	short[0] = 0x40
	si, se := quic.invariant_decode(short[:], 255)
	testing.expect(t, se == .None && len(si.destination_id) == 255)
	_, _, se = quic.packet_decode_v1(short[:], 255)
	testing.expect_value(t, se, .Invalid_Connection_ID)
	_, se = quic.invariant_decode(short[:], -1)
	testing.expect_value(t, se, .Invalid_Connection_ID)
}

@(test)
coalescing_and_protected_fields :: proc(t: ^testing.T) {
	data: [128]u8
	offset := 0
	for kind in ([]quic.Packet_Kind{.Initial, .Zero_RTT, .Handshake}) {
		n, p, e := quic.long_header_encode_v1(
			data[offset:],
			{
				kind = kind,
				packet_number_length = 1,
				packet_number = 7,
				ciphertext_length = 3,
				length_width = 2,
			},
		)
		testing.expect_value(t, e, .None)
		testing.expect_value(t, p, n - 1)
		data[offset] = data[offset] | 0x0f // protected low bits must not affect prefix decode
		offset += n + 3
	}
	n, _, e := quic.short_header_encode_v1(data[offset:], {packet_number_length = 1})
	testing.expect_value(t, e, .None)
	offset += n + 4
	cursor := 0
	for kind in ([]quic.Packet_Kind{.Initial, .Zero_RTT, .Handshake, .One_RTT}) {
		packet, used, err := quic.packet_decode_v1(data[cursor:offset])
		testing.expect(t, err == .None && packet.kind == kind && used > 0)
		testing.expect(t, raw_data(packet.bytes) == raw_data(data[cursor:]))
		cursor += used
	}
	testing.expect_value(t, cursor, offset)
	// Structurally delimited but crypto-incomplete one-byte protected body.
	minimal := []u8{0xc3, 0, 0, 0, 1, 0, 0, 0, 1, 0}
	packet, used, err := quic.packet_decode_v1(minimal)
	testing.expect(t, err == .None && used == len(minimal) && len(packet.protected_body) == 1)
	_, err = quic.unprotected_fields_decode(packet, minimal)
	testing.expect_value(t, err, .Truncated)
	// Reserved bits are not rejected before authenticated packet processing.
	short := []u8{0x5c, 9}
	sp, _, serr := quic.packet_decode_v1(short)
	f, fe := quic.unprotected_fields_decode(sp, short)
	testing.expect(
		t,
		serr == .None &&
		fe == .None &&
		f.reserved_bits == 3 &&
		f.key_phase &&
		f.packet_number == 9,
	)
}

@(test)
header_encoder_bounds_and_roundtrips :: proc(t: ^testing.T) {
	cid: [21]u8
	dst: [128]u8
	for width in 1 ..= 4 {
		for kind in ([]quic.Packet_Kind{.Initial, .Zero_RTT, .Handshake}) {
			h := quic.Long_Header {
				kind                 = kind,
				destination_id       = cid[:20],
				source_id            = cid[:20],
				packet_number_length = width,
				packet_number        = 15,
				ciphertext_length    = 16,
			}
			if kind == .Initial {
				h.token = []u8{1, 2, 3}
				h.token_length_width = 8
			}
			n, p, e := quic.long_header_encode_v1(dst[:], h)
			testing.expect_value(t, e, .None)
			packet, used, de := quic.packet_decode_v1(dst[:n + 16])
			f, fe := quic.unprotected_fields_decode(packet, dst[:n + 16])
			testing.expect(
				t,
				de == .None &&
				used == n + 16 &&
				fe == .None &&
				f.packet_number == 15 &&
				f.packet_number_length == width &&
				p == n - width,
			)
			before := dst
			for cut in 0 ..< n {
				_, _, err := quic.long_header_encode_v1(dst[:cut], h)
				testing.expect(t, err == .Destination_Undersized && dst == before)
			}
		}
	}
	_, _, err := quic.short_header_encode_v1(
		dst[:],
		{destination_id = cid[:], packet_number_length = 1},
	)
	testing.expect_value(t, err, .Invalid_Connection_ID)
	_, _, err = quic.packet_decode_v1([]u8{0x00, 1})
	testing.expect_value(t, err, .Invalid_Fixed_Bit)
	// Length=0 cannot contain a PN, and oversized token/lengths fail boundedly.
	for wire in ([]string {
			"c00000000100000000",
			"c00000000100003f",
			"e0000000010000ffffffffffffffff",
		}) {
		encoded: [32]u8
		b := hex(encoded[:], wire)
		_, _, e := quic.packet_decode_v1(b)
		testing.expect(t, e != .None)
	}
}

@(test)
seeded_bounded_prefix_inputs_allocate_nothing :: proc(t: ^testing.T) {
	context.allocator = mem.nil_allocator()
	context.temp_allocator = mem.nil_allocator()
	state: u64 = 0x9e3779b97f4a7c15
	storage: [512]u8
	for iteration in 0 ..< 20000 {
		state = state * 6364136223846793005 + 1442695040888963407
		length := int(state % 513)
		for &b in storage[:length] {
			state = state * 6364136223846793005 + 1442695040888963407
			b = u8(state >> 56)
		}
		// Exercise known-version type-specific paths as well as random invariants.
		if length >= 10 && iteration % 3 == 0 {
			storage[0] = 0xc0 | u8((iteration % 4) << 4) | (storage[0] & 15)
			storage[1] = 0
			storage[2] = 0
			storage[3] = 0
			storage[4] = 1
			storage[5] = 0
			storage[6] = 0
		}
		cidlen := int((state >> 32) % 260) - 2
		inv, ie := quic.invariant_decode(storage[:length], cidlen)
		if ie == .None {
			testing.expect(t, inv.prefix_length > 0 && inv.prefix_length <= length)
		}
		packet, consumed, e := quic.packet_decode_v1(storage[:length], cidlen)
		if e == .None {
			testing.expect(t, consumed > 0 && consumed <= length && len(packet.bytes) == consumed)
			if packet.kind != .Retry && packet.kind != .Version_Negotiation {
				_, _ = quic.unprotected_fields_decode(packet, packet.bytes)
			}
		} else {
			testing.expect_value(t, consumed, 0)
		}
		_, n, ve := quic.varint_decode(storage[:length])
		testing.expect(t, (ve == .None && n > 0 && n <= length) || (ve != .None && n == 0))
	}
}

@(test)
all_packet_encoders_validate_before_writing :: proc(t: ^testing.T) {
	dst: [128]u8
	for &b in dst[:] {b = 0xa5}
	initial := dst
	cid := []u8{1, 2, 3}
	token := []u8{9}
	tag: [16]u8
	versions := []u32{1, 0x6b3343cf}
	for cut in 0 ..< 27 {
		_, e := quic.retry_encode_v1(dst[:cut], cid, nil, token, tag[:])
		testing.expect(t, e == .Destination_Undersized && dst == initial)
	}
	for cut in 0 ..< 18 {
		_, e := quic.version_negotiation_encode(dst[:cut], cid, nil, versions)
		testing.expect(t, e == .Destination_Undersized && dst == initial)
	}
	for cut in 0 ..< 8 {
		_, _, e := quic.short_header_encode_v1(
			dst[:cut],
			{destination_id = cid, packet_number_length = 4},
		)
		testing.expect(t, e == .Destination_Undersized && dst == initial)
	}
	_, e := quic.retry_encode_v1(dst[:], cid, nil, nil, tag[:])
	testing.expect_value(t, e, .Invalid_Input)
	_, e = quic.retry_encode_v1(dst[:], cid, nil, token, tag[:15])
	testing.expect_value(t, e, .Invalid_Input)
	_, e = quic.retry_encode_v1(dst[:], cid, nil, token, tag[:], 16)
	testing.expect_value(t, e, .Invalid_Input)
	_, e = quic.retry_encode_v1(dst[:], cid, nil, dst[:1], tag[:])
	testing.expect_value(t, e, .Overlapping_Buffers)
	_, e = quic.version_negotiation_encode(dst[:], cid, nil, nil)
	testing.expect_value(t, e, .Invalid_Input)
	_, e = quic.version_negotiation_encode(dst[:], cid, nil, versions, 128)
	testing.expect_value(t, e, .Invalid_Input)
	_, e = quic.version_negotiation_encode(dst[:], dst[:1], nil, versions)
	testing.expect_value(t, e, .Overlapping_Buffers)
	_, _, e = quic.long_header_encode_v1(
		dst[:],
		{kind = .Initial, destination_id = dst[:1], packet_number_length = 1},
	)
	testing.expect_value(t, e, .Overlapping_Buffers)
	testing.expect(t, dst == initial)
	oversized: [256]u8
	_, e = quic.version_negotiation_encode(dst[:], oversized[:], nil, versions)
	testing.expect_value(t, e, .Invalid_Connection_ID)
	_, _, e = quic.long_header_encode_v1(
		dst[:],
		{kind = .Handshake, destination_id = oversized[:21], packet_number_length = 1},
	)
	testing.expect_value(t, e, .Invalid_Connection_ID)
	// All writers succeed with an allocator that cannot allocate.
	context.allocator = mem.nil_allocator()
	context.temp_allocator = mem.nil_allocator()
	_, e = quic.varint_encode(dst[:], quic.MAX_VARINT)
	testing.expect_value(t, e, .None)
	_, _, e = quic.long_header_encode_v1(dst[:], {kind = .Initial, packet_number_length = 1})
	testing.expect_value(t, e, .None)
	_, _, e = quic.short_header_encode_v1(dst[:], {packet_number_length = 1})
	testing.expect_value(t, e, .None)
	_, e = quic.retry_encode_v1(dst[:], cid, nil, token, tag[:])
	testing.expect_value(t, e, .None)
	_, e = quic.version_negotiation_encode(dst[:], cid, nil, versions)
	testing.expect_value(t, e, .None)
}

// Published RFC9001 Appendix A.2/A.3 packet protection vectors, not generated
// expected values. Whitespace is ignored by the test-only hex decoder.
CLIENT_HEADER :: "c300000001088394c8f03e5157080000449e00000002"
CLIENT_CRYPTO :: `
060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868
04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578
616d706c652e636f6dff01000100000a00080006001d00170018001000070005
04616c706e000500050100000000003300260024001d00209370b2c9caa47fba
baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400
0d0010000e0403050306030203080408050806002d00020101001c0002400100
3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000
75300901100f088394c8f03e51570806048000ffff`
CLIENT_PACKET :: `
c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11
d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399
1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c
8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212
30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5
457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208
4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec
4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3
485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db
059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c
7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8
9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556
be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74
68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a
c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00
f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632
291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964
25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd
14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff
ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198
e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd
c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73
203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f
cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e
fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade
a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047
90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2
162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4
40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0
6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e
8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0
be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400
54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab
760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9
f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4
056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064
7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241
e221af44860018ab0856972e194cd934`
SERVER_HEADER :: "c1000000010008f067a5502a4262b50040750001"
SERVER_PAYLOAD :: `
02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739
88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94
0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00
020304`
SERVER_PACKET :: `
cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a
5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3
dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84
022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4
2158407dd074ee`

vector_pair :: proc() -> quic.Initial_Key_Pair {
	cid: [8]u8
	hex(cid[:], "8394c8f03e515708")
	pair, e := quic.initial_keys_derive_v1(cid[:])
	assert(e == .None)
	return pair
}

@(test)
rfc9001_initial_key_vectors :: proc(t: ^testing.T) {
	pair := vector_pair()
	defer quic.initial_key_pair_clear(&pair)
	expected: [32]u8
	testing.expect(
		t,
		bytes.equal(
			pair.client.secret[:],
			hex(expected[:], "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"),
		),
	)
	testing.expect(
		t,
		bytes.equal(pair.client.key[:], hex(expected[:], "1f369613dd76d5467730efcbe3b1a22d")),
	)
	testing.expect(t, bytes.equal(pair.client.iv[:], hex(expected[:], "fa044b2f42a3fd3b46fb255c")))
	testing.expect(
		t,
		bytes.equal(pair.client.hp[:], hex(expected[:], "9f50449e04a0e810283a1e9933adedd2")),
	)
	testing.expect(
		t,
		bytes.equal(
			pair.server.secret[:],
			hex(expected[:], "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"),
		),
	)
	testing.expect(
		t,
		bytes.equal(pair.server.key[:], hex(expected[:], "cf3a5331653c364c88f0f379b6067e37")),
	)
	testing.expect(t, bytes.equal(pair.server.iv[:], hex(expected[:], "0ac1493ca1905853b0bba03e")))
	testing.expect(
		t,
		bytes.equal(pair.server.hp[:], hex(expected[:], "c206b8d9b9f0f37644430b490eeaa314")),
	)
	nonce, e := quic.initial_nonce(&pair.client, 2)
	testing.expect(
		t,
		e == .None && bytes.equal(nonce[:], hex(expected[:], "fa044b2f42a3fd3b46fb255e")),
	)
}

@(test)
rfc9001_full_initial_packets_both_aes_backends :: proc(t: ^testing.T) {
	pair := vector_pair()
	defer quic.initial_key_pair_clear(&pair)
	for implementation in ([?]aes.Implementation{.Portable, .Hardware}) {
		for server in ([?]bool{false, true}) {
			header_storage: [22]u8
			payload: [1162]u8
			expected_storage: [1200]u8
			header := hex(header_storage[:], CLIENT_HEADER)
			plaintext := payload[:]
			hex(payload[:], CLIENT_CRYPTO)
			expected := hex(expected_storage[:], CLIENT_PACKET)
			keys := &pair.client
			pn: u64 = 2
			if server {
				header = hex(header_storage[:], SERVER_HEADER)
				plaintext = hex(payload[:], SERVER_PAYLOAD)
				expected = hex(expected_storage[:], SERVER_PACKET)
				keys = &pair.server
				pn = 1
			}
			packet_storage: [1200]u8
			copy(packet_storage[:], header)
			n, e := quic.initial_payload_seal(
				packet_storage[len(header):],
				header,
				plaintext,
				keys,
				pn,
				implementation,
			)
			testing.expect(t, e == .None && n == len(plaintext) + 16)
			packet := packet_storage[:len(header) + n]
			hp := quic.initial_header_protection_apply(packet, keys, implementation)
			testing.expect(
				t,
				hp == .None && bytes.equal(packet, expected),
				"full published protected packet",
			)
			// Open the independent published bytes, not merely our own generated output.
			view, _, ve := quic.packet_decode_v1(expected)
			testing.expect_value(t, ve, .None)
			testing.expect_value(t, view.packet_number_offset, 18)
			remove := quic.initial_header_protection_remove(expected, keys, implementation)
			testing.expect(t, remove == .None && bytes.equal(expected[:len(header)], header))
			out: [1162]u8
			opened, oe := quic.initial_payload_open(
				out[:],
				expected[:len(header)],
				expected[len(header):],
				keys,
				pn,
				implementation,
			)
			testing.expect(
				t,
				oe == .None && opened == len(plaintext) && bytes.equal(out[:opened], plaintext),
			)
		}
	}
}

@(test)
initial_authentication_failures_zero_only_produced_plaintext :: proc(t: ^testing.T) {
	pair := vector_pair()
	defer quic.initial_key_pair_clear(&pair)
	for implementation in ([?]aes.Implementation{.Portable, .Hardware}) {
		original: [1200]u8
		packet := hex(original[:], CLIENT_PACKET)
		testing.expect_value(
			t,
			quic.initial_header_protection_remove(packet, &pair.client, implementation),
			.None,
		)
		// Every protected byte (ciphertext or tag) is authenticated.
		for index in 22 ..< len(packet) {
			altered := original
			altered[index] ~= 1
			out: [1164]u8
			for &b in out[:] {b = 0xa5}
			n, e := quic.initial_payload_open(
				out[:],
				altered[:22],
				altered[22:],
				&pair.client,
				2,
				implementation,
			)
			testing.expect(t, n == 0 && e == .Authentication_Failed)
			for b in out[:1162] {testing.expect_value(t, b, u8(0))}
			testing.expect(t, out[1162] == 0xa5 && out[1163] == 0xa5)
		}
		// Each header byte is either structurally rejected before decryption or
		// rejected by the GCM tag; no altered header produces usable plaintext.
		for index in 0 ..< 22 {
			altered := original
			altered[index] ~= 1
			out: [1162]u8
			for &b in out[:] {b = 0xa5}
			n, e := quic.initial_payload_open(
				out[:],
				altered[:22],
				altered[22:],
				&pair.client,
				2,
				implementation,
			)
			testing.expect(t, n == 0 && e != .None)
			want: u8 = 0xa5
			if e == .Authentication_Failed {
				want = 0
			}
			for b in out {testing.expect_value(t, b, want)}
		}
		out: [1162]u8
		// Same truncated32-bit PN, wrong reconstructed high bits: AEAD must fail.
		_, e := quic.initial_payload_open(
			out[:],
			packet[:22],
			packet[22:],
			&pair.client,
			(u64(1) << 32) + 2,
			implementation,
		)
		testing.expect_value(t, e, .Authentication_Failed)
		for b in out {testing.expect_value(t, b, u8(0))}
		_, e = quic.initial_payload_open(
			out[:],
			packet[:22],
			packet[22:],
			&pair.server,
			2,
			implementation,
		)
		testing.expect_value(t, e, .Authentication_Failed)
	}
}

@(test)
initial_preflight_truncation_and_alias_failures_preserve_storage :: proc(t: ^testing.T) {
	pair := vector_pair()
	defer quic.initial_key_pair_clear(&pair)
	packet_storage: [1200]u8
	packet := hex(packet_storage[:], CLIENT_PACKET)
	testing.expect_value(t, quic.initial_header_protection_remove(packet, &pair.client), .None)
	header := packet[:22]
	ciphertext := packet[22:]
	out: [1180]u8
	for &b in out[:] {b = 0xa5}
	initial := out
	for cut in 0 ..< 22 {
		n, e := quic.initial_payload_open(out[:], header[:cut], ciphertext, &pair.client, 2)
		testing.expect(t, n == 0 && e != .None && out == initial)
	}
	for cut in 0 ..< len(ciphertext) {
		n, e := quic.initial_payload_open(out[:], header, ciphertext[:cut], &pair.client, 2)
		testing.expect(t, n == 0 && e == .Invalid_Length && out == initial)
	}
	_, e := quic.initial_payload_open(out[:1161], header, ciphertext, &pair.client, 2)
	testing.expect(t, e == .Destination_Undersized && out == initial)
	_, e = quic.initial_payload_seal(out[:1177], header, initial[:1162], &pair.client, 2)
	testing.expect(t, e == .Destination_Undersized && out == initial)
	_, e = quic.initial_payload_open(out[:], header, ciphertext, &pair.client, 3)
	testing.expect(t, e == .Invalid_Packet_Number && out == initial)
	_, e = quic.initial_payload_open(out[:], header, ciphertext, &pair.client, quic.MAX_VARINT + 1)
	testing.expect(t, e == .Invalid_Packet_Number && out == initial)
	before := packet_storage
	_, e = quic.initial_payload_open(packet[1:], header, ciphertext, &pair.client, 2)
	testing.expect(t, e == .Overlapping_Buffers && packet_storage == before)
	_, e = quic.initial_payload_open(packet[23:], header, ciphertext, &pair.client, 2)
	testing.expect(t, e == .Overlapping_Buffers && packet_storage == before)
	_, e = quic.initial_payload_seal(out[:], header, out[1:1163], &pair.client, 2)
	testing.expect(t, e == .Overlapping_Buffers && out == initial)
	_, e = quic.initial_payload_seal(out[:], header, out[16:1178], &pair.client, 2)
	testing.expect(t, e == .Overlapping_Buffers && out == initial)
	// Dest overlapping live keys must never erase or encrypt those keys.
	key_before := pair.client
	key_bytes := (cast([^]u8)&pair.client)[:size_of(quic.Initial_Keys)]
	tiny_header: [32]u8
	hn, _, he := quic.long_header_encode_v1(
		tiny_header[:],
		{kind = .Initial, packet_number_length = 4, ciphertext_length = 16},
	)
	testing.expect_value(t, he, .None)
	_, e = quic.initial_payload_seal(key_bytes, tiny_header[:hn], nil, &pair.client, 0)
	testing.expect(t, e == .Overlapping_Buffers && pair.client == key_before)
}

@(test)
initial_hp_sample_boundaries_and_offset_are_explicit :: proc(t: ^testing.T) {
	pair := vector_pair()
	defer quic.initial_key_pair_clear(&pair)
	original: [1200]u8
	full := hex(original[:], CLIENT_PACKET)
	for cut in 0 ..< len(full) {
		candidate := original
		before := candidate
		e := quic.initial_header_protection_remove(candidate[:cut], &pair.client)
		testing.expect(t, e != .None && candidate == before)
	}
	// Make validly delimited packets whose sample is either one byte short or
	// exactly at the boundary. Structural Length, not trailing bytes, bounds HP.
	for pnlen in 1 ..= 4 {
		for bodylen in 19 ..= 20 {
			packet: [64]u8
			n, p, e := quic.long_header_encode_v1(
				packet[:],
				{
					kind = .Initial,
					packet_number_length = pnlen,
					ciphertext_length = u64(bodylen - pnlen),
				},
			)
			testing.expect_value(t, e, .None)
			end := n + bodylen - pnlen
			before := packet
			hp := quic.initial_header_protection_apply(packet[:end], &pair.client)
			if bodylen == 19 {
				testing.expect(t, hp == .Sample_Too_Short && packet == before)
			} else {
				testing.expect_value(t, hp, .None)
				testing.expect_value(
					t,
					quic.initial_header_protection_remove(packet[:end], &pair.client),
					.None,
				)
				testing.expect(t, packet == before && p == n - pnlen)
			}
		}
	}
	// Token and longer CIDs move the sample. Roundtrip must use decoded PN offset.
	cid: [20]u8
	token := []u8{4, 3, 2, 1, 0}
	packet: [128]u8
	n, p, e := quic.long_header_encode_v1(
		packet[:],
		{
			kind = .Initial,
			destination_id = cid[:],
			source_id = cid[:],
			token = token,
			token_length_width = 2,
			length_width = 4,
			packet_number_length = 2,
			packet_number = 17,
			ciphertext_length = 32,
		},
	)
	testing.expect_value(t, e, .None)
	testing.expect(t, p != 18)
	before := packet
	testing.expect_value(
		t,
		quic.initial_header_protection_apply(packet[:n + 32], &pair.client),
		.None,
	)
	testing.expect_value(
		t,
		quic.initial_header_protection_remove(packet[:n + 32], &pair.client),
		.None,
	)
	testing.expect(t, packet == before)
	// Coalesced tails are rejected by this single-packet API without mutation.
	testing.expect_value(
		t,
		quic.initial_header_protection_apply(packet[:n + 33], &pair.client),
		.Invalid_Header,
	)
	testing.expect(t, packet == before)
}

@(test)
initial_in_place_zero_length_and_key_erase_without_allocations :: proc(t: ^testing.T) {
	context.allocator = mem.nil_allocator()
	context.temp_allocator = mem.nil_allocator()
	pair := vector_pair()
	// Exact in-place seal/open retain caller storage without heap metadata.
	header_storage: [22]u8
	header := hex(header_storage[:], CLIENT_HEADER)
	data: [1178]u8
	hex(data[:], CLIENT_CRYPTO)
	expected: [1162]u8
	copy(expected[:], data[:1162])
	n, e := quic.initial_payload_seal(data[:], header, data[:1162], &pair.client, 2)
	testing.expect(t, e == .None && n == 1178)
	n, e = quic.initial_payload_open(data[:], header, data[:], &pair.client, 2)
	testing.expect(t, e == .None && n == 1162 && bytes.equal(data[:n], expected[:]))
	// Empty payloads still carry/verify a tag; PN4 allows HP's full sample.
	empty_header: [32]u8
	hn, _, he := quic.long_header_encode_v1(
		empty_header[:],
		{kind = .Initial, packet_number_length = 4, ciphertext_length = 16},
	)
	testing.expect_value(t, he, .None)
	tag: [16]u8
	n, e = quic.initial_payload_seal(tag[:], empty_header[:hn], nil, &pair.client, 0)
	testing.expect(t, e == .None && n == 16)
	n, e = quic.initial_payload_open(nil, empty_header[:hn], tag[:], &pair.client, 0)
	testing.expect(t, e == .None && n == 0)
	_, e = quic.initial_nonce(&pair.client, quic.MAX_VARINT)
	testing.expect_value(t, e, .None)
	quic.initial_keys_clear(&pair.client)
	testing.expect(t, pair.client == quic.Initial_Keys{} && pair.server.initialized)
	_, e = quic.initial_nonce(&pair.client, 0)
	testing.expect_value(t, e, .Invalid_Keys)
	_, e = quic.initial_payload_seal(tag[:], empty_header[:hn], nil, &pair.client, 0)
	testing.expect_value(t, e, .Invalid_Keys)
	quic.initial_key_pair_clear(&pair)
	quic.initial_key_pair_clear(&pair)
	testing.expect(t, pair == quic.Initial_Key_Pair{})
	cid: [21]u8
	_, e = quic.initial_keys_derive_v1(cid[:])
	testing.expect_value(t, e, .Invalid_Connection_ID)
	zero_cid, ze := quic.initial_keys_derive_v1(nil)
	testing.expect(t, ze == .None && zero_cid.client.initialized)
	quic.initial_key_pair_clear(&zero_cid)
}

@(test)
initial_invalid_backend_and_failed_in_place_open_are_safe :: proc(t: ^testing.T) {
	pair := vector_pair()
	defer quic.initial_key_pair_clear(&pair)
	raw: [1200]u8
	packet := hex(raw[:], CLIENT_PACKET)
	before := raw
	testing.expect_value(
		t,
		quic.initial_header_protection_remove(packet, &pair.client, aes.Implementation(9)),
		.Invalid_Implementation,
	)
	testing.expect(t, raw == before)
	testing.expect_value(t, quic.initial_header_protection_remove(packet, &pair.client), .None)
	before = raw
	_, e := quic.initial_payload_open(
		packet[22:],
		packet[:22],
		packet[22:],
		&pair.client,
		2,
		aes.Implementation(9),
	)
	testing.expect(t, e == .Invalid_Implementation && raw == before)
	packet[len(packet) - 1] ~= 1
	n, oe := quic.initial_payload_open(packet[22:], packet[:22], packet[22:], &pair.client, 2)
	testing.expect(t, oe == .Authentication_Failed && n == 0)
	testing.expect(t, bytes.equal(packet[:22], before[:22]))
	for b in packet[22:1184] {testing.expect_value(t, b, u8(0))}
	testing.expect(t, bytes.equal(packet[1184:1199], before[1184:1199]))
	testing.expect_value(t, packet[1199], before[1199] ~ u8(1))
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

protect_expect_zero_keys :: proc(t: ^testing.T, h: ^quic.Handshake) {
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
	r: quic.Crypto_Reassembly
	testing.expect_value(t, quic.crypto_reassembly_init(&r, storage[:]), .None)
	testing.expect_value(t, quic.crypto_reassembly_write(&r, 3, []u8{4, 5, 6}), .None)
	got, ge := quic.crypto_reassembly_bytes(&r)
	testing.expect(t, ge == .None && len(got) == 0)
	testing.expect_value(t, quic.crypto_reassembly_write(&r, 0, []u8{1, 2, 3}), .None)
	got, ge = quic.crypto_reassembly_bytes(&r)
	testing.expect(t, ge == .None && bytes.equal(got, []u8{1, 2, 3, 4, 5, 6}))
	testing.expect_value(t, quic.crypto_reassembly_write(&r, 2, []u8{3, 4}), .None)
	testing.expect_value(t, quic.crypto_reassembly_write(&r, len(storage), nil), .None)
	testing.expect_value(t, quic.crypto_reassembly_write(&r, u64(len(storage)) + 1, nil), .Cap_Overflow)
	testing.expect(t, r.discarded && crypto.is_zero_constant_time(storage[:]) == 1)
	testing.expect_value(t, quic.crypto_reassembly_write(&r, 0, []u8{1}), .Discarded)

	storage2: [8]u8
	r2: quic.Crypto_Reassembly
	quic.crypto_reassembly_init(&r2, storage2[:])
	testing.expect_value(t, quic.crypto_reassembly_write(&r2, 0, []u8{1, 2, 3, 4}), .None)
	testing.expect_value(t, quic.crypto_reassembly_write(&r2, 1, []u8{9, 9}), .Overlap_Mismatch)
	testing.expect(t, r2.discarded && crypto.is_zero_constant_time(storage2[:]) == 1)

	wide: [128]u8
	r3: quic.Crypto_Reassembly
	quic.crypto_reassembly_init(&r3, wide[:])
	one := [?]u8{0xab}
	for i in 0 ..< quic.CRYPTO_SPAN_CAP {
		testing.expect_value(t, quic.crypto_reassembly_write(&r3, u64(i * 2), one[:]), .None)
	}
	testing.expect_value(t, quic.crypto_reassembly_write(&r3, 80, one[:]), .None)
	testing.expect(t, !r3.discarded && r3.span_count == 33)
    testing.expect_value(t,quic.crypto_reassembly_write(&r3,128,one[:]),.Cap_Overflow)
    testing.expect(t,r3.discarded)

	frame_storage: [8]u8
	frame := hex(frame_storage[:], "060003010203")
	offset, data, consumed, fe := quic.crypto_frame_decode(frame)
	testing.expect(t, fe == .None && offset == 0 && consumed == 6 && bytes.equal(data, []u8{1, 2, 3}))
	nonminimal := hex(frame_storage[:], "06400001aa")
	offset, data, consumed, fe = quic.crypto_frame_decode(nonminimal)
	testing.expect(t, fe == .None && offset == 0 && consumed == 5 && bytes.equal(data, []u8{0xaa}))
	_, _, _, fe = quic.crypto_frame_decode([]u8{0x01})
	testing.expect_value(t, fe, .Invalid_Input)
	_, _, _, fe = quic.crypto_frame_decode([]u8{0x06, 0x00, 0x05, 0x01})
	testing.expect_value(t, fe, .Truncated)
}

@(test)
rfc9001_retry_and_packet_number_and_a5 :: proc(t: ^testing.T) {
	packet_storage: [36]u8
	packet := hex(packet_storage[:], "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
	odcid_storage: [8]u8
	odcid := hex(odcid_storage[:], "8394c8f03e515708")
	for impl in ([?]aes.Implementation{.Portable, .Hardware}) {
		testing.expect_value(t, quic.retry_integrity_verify(odcid, packet, impl), .None)
		tag: [16]u8
		testing.expect_value(t, quic.retry_integrity_tag(tag[:], odcid, packet[:len(packet) - 16], impl), .None)
		testing.expect(t, bytes.equal(tag[:], packet[len(packet) - 16:]))
	}
	tampered := packet_storage
	tampered[len(packet) - 1] ~= 1
	testing.expect_value(t, quic.retry_integrity_verify(odcid, tampered[:]), .Authentication_Failed)
	long_id: [21]u8
	testing.expect_value(t, quic.retry_integrity_verify(long_id[:], packet), .Invalid_Connection_ID)

	full, pe := quic.packet_number_reconstruct(true, 0xa82f30ea, 0x9b32, 16)
	testing.expect(t, pe == .None && full == 0xa82f9b32)
	cold, ce := quic.packet_number_reconstruct(false, 0, 0xbff4, 24)
	testing.expect(t, ce == .None && cold == 0xbff4)

	secret_storage: [32]u8
	secret := hex(secret_storage[:], "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
	keys: quic.Packet_Keys
	testing.expect_value(t, quic.packet_keys_chacha(&keys, secret), .None)
	defer quic.packet_keys_clear(&keys)
	expect_storage: [32]u8
	testing.expect(t, bytes.equal(keys.key[:], hex(expect_storage[:], "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8")))
	testing.expect(t, bytes.equal(keys.iv[:], hex(expect_storage[:], "e0459b3474bdd0e44a41c144")))
	testing.expect(t, bytes.equal(keys.hp[:], hex(expect_storage[:], "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")))
	ku: [32]u8
	testing.expect_value(t, tls.hkdf_expand_label(secret, "quic ku", nil, ku[:]), nil)
	testing.expect(t, bytes.equal(ku[:], hex(expect_storage[:], "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")))
	testing.expect(t, !bytes.equal(keys.key[:], ku[:]))

	published_storage: [21]u8
	published := hex(published_storage[:], "4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
	wire_storage := published_storage
	testing.expect_value(t, quic.header_protection_remove(wire_storage[:], &keys, .One_RTT, 0), .None)
	testing.expect(t, bytes.equal(wire_storage[:4], []u8{0x42, 0x00, 0xbf, 0xf4}))
	pn, re := quic.packet_number_reconstruct(true, 654360563, 0xbff4, 24)
	testing.expect(t, re == .None && pn == 654360564)
	plain: [1]u8
	n, oe := quic.payload_open(plain[:], wire_storage[:4], wire_storage[4:], &keys, pn)
	testing.expect(t, oe == .None && n == 1 && plain[0] == 1)

	again := wire_storage
	testing.expect_value(t, quic.header_protection_apply(again[:], &keys, .One_RTT, 0), .None)
	testing.expect(t, bytes.equal(again[:], published))

	sample_bomb: [21]u8
	sample_bomb[0] = 0x42
	for i in 5 ..< 9 {
		sample_bomb[i] = 0xff
	}
	before := sample_bomb
	testing.expect_value(t, quic.header_protection_remove(sample_bomb[:], &keys, .One_RTT, 0), .Header_Protection_Failed)
	testing.expect(t, bytes.equal(sample_bomb[:], before[:]))
}

@(test)
aes_handshake_and_one_rtt_from_tls_labels :: proc(t: ^testing.T) {
	secret_storage: [32]u8
	secret_bytes := hex(secret_storage[:], "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
	secret: [32]u8
	copy(secret[:], secret_bytes)
	for level in ([?]tls.Quic_Secret_Level{.Handshake, .Application}) {
		keys: quic.Packet_Keys
		testing.expect_value(t, quic.packet_keys_from_tls(&keys, secret, level), .None)
		expect_storage: [16]u8
		testing.expect(t, bytes.equal(keys.key[:16], hex(expect_storage[:], "1f369613dd76d5467730efcbe3b1a22d")))
		testing.expect(t, bytes.equal(keys.iv[:], hex(expect_storage[:], "fa044b2f42a3fd3b46fb255c")))
		testing.expect(t, bytes.equal(keys.hp[:16], hex(expect_storage[:], "9f50449e04a0e810283a1e9933adedd2")))
		plain := [?]u8{1, 2, 3, 4}
		for impl in ([?]aes.Implementation{.Portable, .Hardware}) {
			packet: [64]u8
			header_len := 0
			kind := quic.Packet_Kind.Handshake
			if level == .Handshake {
				n, _, e := quic.long_header_encode_v1(packet[:], {
					kind = .Handshake,
					packet_number = 7,
					packet_number_length = 1,
					ciphertext_length = 20,
				})
				testing.expect_value(t, e, .None)
				header_len = n
			} else {
				kind = .One_RTT
				n, _, e := quic.short_header_encode_v1(packet[:], {packet_number = 7, packet_number_length = 1})
				testing.expect_value(t, e, .None)
				header_len = n
			}
			sealed, se := quic.payload_seal(packet[header_len:], packet[:header_len], plain[:], &keys, 7, impl)
			testing.expect(t, se == .None && sealed == 20)
			whole := packet[:header_len + sealed]
			saved: [64]u8
			copy(saved[:], whole)
			testing.expect_value(t, quic.header_protection_apply(whole, &keys, kind, 0, impl), .None)
			mask: u8 = 0x0f
			if kind == .One_RTT {
				mask = 0x1f
			}
			testing.expect(t, (whole[0] ~ saved[0]) & ~mask == 0)
			testing.expect_value(t, quic.header_protection_remove(whole, &keys, kind, 0, impl), .None)
			testing.expect(t, bytes.equal(whole[:header_len], saved[:header_len]))
			out: [4]u8
			opened, oe := quic.payload_open(out[:], whole[:header_len], whole[header_len:], &keys, 7, impl)
			testing.expect(t, oe == .None && opened == 4 && bytes.equal(out[:], plain[:]))
		}
		phase: [8]u8
		pn, _, pe := quic.short_header_encode_v1(phase[:], {packet_number = 0, packet_number_length = 1, key_phase = true})
		testing.expect_value(t, pe, .None)
		_, phase_err := quic.payload_seal(phase[pn:], phase[:pn], plain[:], &keys, 0)
		testing.expect_value(t, phase_err, .Key_Update_Disabled)
		reserved := phase
		rn, _, re := quic.short_header_encode_v1(reserved[:], {packet_number = 0, packet_number_length = 1})
		testing.expect_value(t,re,.None)
		reserved[0] |= 0x08
		_, reserved_err := quic.payload_seal(reserved[rn:], reserved[:rn], plain[:], &keys, 0)
		testing.expect_value(t, reserved_err, .Invalid_Header)

		header := [?]u8{0x44, 0x00}
		boxed: [20]u8
		nonce, ne := quic.packet_nonce(&keys, 0)
		testing.expect_value(t, ne, .None)
		ctx: aes.Context_GCM
		aes.init_gcm(&ctx, keys.key[:16], .Portable)
		aes.seal_gcm(&ctx, boxed[:4], boxed[4:], nonce[:], header[:], plain[:])
		aes.reset_gcm(&ctx)
		opened_phase: [4]u8
		opened_phase[0] = 9
		_, open_phase := quic.payload_open(opened_phase[:], header[:], boxed[:], &keys, 0, .Portable)
		if level == .Handshake {
			testing.expect_value(t, open_phase, .Key_Update_Disabled)
		} else {
			testing.expect_value(t, open_phase, .Authentication_Failed)
		}
		testing.expect(t, crypto.is_zero_constant_time(opened_phase[:]) == 1)
		testing.expect(t, keys.phase == 0 && !keys.update_pending)
		if level == .Application {
			testing.expect(t, bytes.equal(keys.secret[:], secret[:]))
		}
		quic.packet_keys_clear(&keys)
	}
	early, ee := tls.quic_early_packet_keys(secret)
	defer tls.quic_direction_keys_clear(&early)
	testing.expect_value(t, ee, tls.Error(tls.General_Error.Early_Data_Rejected))
	testing.expect(t, crypto.is_zero_constant_time(early.key[:]) == 1)

	zero_rtt: [32]u8
	zn, _, ze := quic.long_header_encode_v1(zero_rtt[:], {
		kind = .Zero_RTT,
		packet_number_length = 1,
		ciphertext_length = 20,
	})
	testing.expect_value(t, ze, .None)
	keys: quic.Packet_Keys
	quic.packet_keys_from_tls(&keys, secret, .Handshake)
	defer quic.packet_keys_clear(&keys)
	_, zerr := quic.payload_seal(zero_rtt[zn:], zero_rtt[:zn], []u8{1, 2, 3, 4}, &keys, 0)
	testing.expect_value(t, zerr, .Zero_RTT_Disabled)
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
	groups := [?]u8{0x00, 0x0a, 0x00, 0x02, 0x00, 0x1d}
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
	testing.expect(t, ferr == .None && fn == len(server_finished))
	flight_storage: [2048]u8
	at := 0
	at += copy(flight_storage[at:], ee)
	at += copy(flight_storage[at:], cert)
	at += copy(flight_storage[at:], cv)
	at += copy(flight_storage[at:], server_finished[:])
	good_flight: [2048]u8
	flight := good_flight[:copy(good_flight[:], flight_storage[:at])]

	pool := new(tls.Root_Pool)
	defer free(pool)
	defer tls.root_pool_destroy(pool)
	roots := protect_roots(pool)
	now := time.unix(1893456000, 0)
	app, client_finished, ae := tls.quic_application_secrets(hs.handshake_secret, ch, sh, flight, "localhost", roots, now, params[:], params[:])
	defer tls.quic_application_keys_clear(&app)
	testing.expect_value(t, ae, nil)
	expect_finished := protect_hash(ch, sh, ee, cert, cv, server_finished[:])
	encoded: [tls.FINISHED_MESSAGE_SIZE]u8
	en, ee2 := tls.finished_encode(encoded[:], hs.client.secret, expect_finished)
	testing.expect(t, ee2 == .None && en == len(encoded) && bytes.equal(encoded[:], client_finished[:]))
	testing.expect(t, crypto.is_zero_constant_time(app.client.key[:]) == 0)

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
	h: quic.Handshake
	defer quic.handshake_fail(&h)
	testing.expect_value(t, quic.handshake_init(&h, .Client, []string{"h3"}, initial_buf[:], handshake_buf[:], app_buf[:]), .None)
	cid_storage: [8]u8
	cid := hex(cid_storage[:], "8394c8f03e515708")
	_, ie := quic.handshake_install_initial(&h, cid)
	testing.expect_value(t, ie, .None)
	initial_packet: [64]u8
	ihl, _, ihe := quic.long_header_encode_v1(initial_packet[:], {
		kind = .Initial,
		destination_id = cid,
		packet_number_length = 1,
		ciphertext_length = 20,
	})
	testing.expect_value(t, ihe, .None)
	initial_plain := [?]u8{9, 8, 7, 6}
	sealed_initial, ise := quic.handshake_payload_seal(&h, initial_packet[ihl:], initial_packet[:ihl], initial_plain[:], .Initial, 0)
	testing.expect(t, ise == .None && sealed_initial == 20)
	initial_out: [4]u8
	opened_initial, ioe := quic.initial_payload_open(initial_out[:], initial_packet[:ihl], initial_packet[ihl:ihl + sealed_initial], &h.initial.client, 0)
	testing.expect(t, ioe == .None && opened_initial == 4 && bytes.equal(initial_out[:], initial_plain[:]))
	testing.expect_value(t, quic.handshake_install_zero_rtt(&h, []u8{1, 2, 3, 4}), .Zero_RTT_Disabled)
	testing.expect(t, !h.have_one_rtt && !h.one_rtt_write.initialized)
	testing.expect_value(t, quic.handshake_accept_client_hello(&h, shared, ch, sh, params[:]), nil)
	testing.expect(t, h.have_handshake && !h.peer_authenticated && !h.initial_discarded)
	testing.expect_value(t, quic.handshake_note_handshake_packet(&h, true), .None)
	testing.expect(t, h.initial_discarded && !h.initial.client.initialized && h.have_handshake)
	testing.expect_value(t, quic.handshake_confirm(&h), .Unauthenticated)
	testing.expect(t, h.have_handshake)
	header: [32]u8
	hn, _, he2 := quic.short_header_encode_v1(header[:], {packet_number_length = 1})
	testing.expect_value(t, he2, .None)
	_, unauth := quic.handshake_payload_seal(&h, header[hn:], header[:hn], []u8{1, 2, 3, 4}, .One_RTT, 0)
	testing.expect_value(t, unauth, .Unauthenticated)
	testing.expect_value(t, quic.handshake_authenticate_server(&h, ch, sh, flight, "localhost", roots, now, params[:]), nil)
	testing.expect(t, h.peer_authenticated && h.have_one_rtt && !h.handshake_complete)
	_, still := quic.handshake_payload_seal(&h, header[hn:], header[:hn], []u8{1, 2, 3, 4}, .One_RTT, 0)
	testing.expect_value(t, still, .Unauthenticated)
	finished_view, fe := quic.handshake_client_finished(&h)
	testing.expect(t, fe == .None && bytes.equal(finished_view, client_finished[:]))
	testing.expect_value(t, quic.handshake_advance_one_rtt(&h), .Unauthenticated)
	testing.expect(t, h.one_rtt_write.phase == 0 && !h.one_rtt_write.update_pending)
	testing.expect_value(t, quic.handshake_note_finished_sent(&h), .None)
	testing.expect(t, h.handshake_complete)
	testing.expect_value(t, quic.handshake_confirm_one_rtt(&h), .Invalid_State)
	one_rtt_plain := [?]u8{1, 2, 3, 4}
	sealed, seal_err := quic.handshake_payload_seal(&h, header[hn:], header[:hn], one_rtt_plain[:], .One_RTT, 0)
	testing.expect(t, seal_err == .None && sealed == 20)
	one_rtt_out: [4]u8
	one_rtt_n, one_rtt_open := quic.payload_open(one_rtt_out[:], header[:hn], header[hn:hn + sealed], &h.one_rtt_write, 0)
	testing.expect(t, one_rtt_open == .None && one_rtt_n == 4 && bytes.equal(one_rtt_out[:], one_rtt_plain[:]))
	testing.expect_value(t, quic.handshake_confirm(&h), .None)
	testing.expect(t, h.handshake_discarded && !h.handshake_read.initialized && h.have_one_rtt)
	testing.expect(t, crypto.is_zero_constant_time(h.handshake_secret[:]) == 1)
	_, after := quic.handshake_payload_seal(&h, header[hn:], header[:hn], one_rtt_plain[:], .Handshake, 0)
	testing.expect_value(t, after, .Invalid_Keys)
	_, still_rtt := quic.handshake_payload_seal(&h, header[hn:], header[:hn], one_rtt_plain[:], .One_RTT, 0)
	testing.expect_value(t, still_rtt, .None)
	read_secret := h.one_rtt_read.secret
	testing.expect_value(t, quic.handshake_advance_one_rtt(&h), .None)
	testing.expect(t, h.one_rtt_write.phase == 1 && h.one_rtt_write.update_pending)
	testing.expect(t, h.one_rtt_read.phase == 0 && !h.one_rtt_read.update_pending && h.one_rtt_read.secret == read_secret)
	testing.expect_value(t, quic.handshake_advance_one_rtt(&h), .Invalid_State)
	testing.expect(t, h.one_rtt_write.phase == 1 && h.one_rtt_write.update_pending)
	testing.expect_value(t, quic.handshake_confirm_one_rtt(&h), .None)
	testing.expect(t, h.one_rtt_write.phase == 1 && !h.one_rtt_write.update_pending)
	phase_header: [32]u8
	ph, _, phe := quic.short_header_encode_v1(phase_header[:], {packet_number = 1, packet_number_length = 1, key_phase = true})
	testing.expect_value(t, phe, .None)
	phase_sealed, phase_se := quic.handshake_payload_seal(&h, phase_header[ph:], phase_header[:ph], one_rtt_plain[:], .One_RTT, 1)
	testing.expect(t, phase_se == .None && phase_sealed == 20)
	phase_out: [4]u8
	phase_n, phase_oe := quic.payload_open(phase_out[:], phase_header[:ph], phase_header[ph:ph + phase_sealed], &h.one_rtt_write, 1)
	testing.expect(t, phase_oe == .None && phase_n == 4 && bytes.equal(phase_out[:], one_rtt_plain[:]))
	testing.expect(t, h.one_rtt_write.phase == 1 && !h.one_rtt_write.update_pending)

	testing.expect_value(t, quic.handshake_ingest_crypto(&h, .One_RTT, 2, []u8{'c'}), .None)
	testing.expect_value(t, quic.handshake_ingest_crypto(&h, .One_RTT, 0, []u8{'a', 'b'}), .None)
	stream, stream_err := quic.handshake_crypto_bytes(&h, .One_RTT)
	testing.expect(t, stream_err == .None && bytes.equal(stream, []u8{'a', 'b', 'c'}))
	testing.expect_value(t, quic.handshake_ingest_crypto(&h, .One_RTT, 0, []u8{'z'}), .Overlap_Mismatch)
	protect_expect_zero_keys(t, &h)
}

@(test)
handshake_discard_directions_and_alpn :: proc(t: ^testing.T) {
	cbufs, sbufs: [3][8]u8
	client, server: quic.Handshake
	defer quic.handshake_fail(&client)
	defer quic.handshake_fail(&server)
	testing.expect_value(t, quic.handshake_init(&client, .Client, []string{"h3"}, cbufs[0][:], cbufs[1][:], cbufs[2][:]), .None)
	testing.expect_value(t, quic.handshake_init(&server, .Server, []string{"h3"}, sbufs[0][:], sbufs[1][:], sbufs[2][:]), .None)
	cid := [?]u8{1, 2, 3, 4}
	_, ce := quic.handshake_install_initial(&client, cid[:])
	_, se := quic.handshake_install_initial(&server, cid[:])
	testing.expect(t, ce == .None && se == .None)
	testing.expect_value(t, quic.handshake_note_handshake_packet(&client, false), .None)
	testing.expect(t, client.have_initial)
	testing.expect_value(t, quic.handshake_note_handshake_packet(&server, true), .None)
	testing.expect(t, server.have_initial)
	testing.expect_value(t, quic.handshake_note_handshake_packet(&server, false), .None)
	testing.expect(t, server.initial_discarded && !server.initial.server.initialized)

	rejected: quic.Handshake
	testing.expect_value(t, quic.handshake_init(&rejected, .Client, []string{"h2"}, cbufs[0][:], cbufs[1][:], cbufs[2][:]), .Invalid_ALPN)
	testing.expect(t, rejected.failed && rejected.crypto[0].buf == nil)
	testing.expect_value(t, quic.handshake_init(&rejected, .Client, []string{"h3", "h3"}, nil, nil, nil), .Invalid_ALPN)
	testing.expect_value(t, quic.handshake_init(&rejected, .Client, nil, nil, nil, nil), .Invalid_ALPN)

	small: [4]u8
	bounded: quic.Handshake
	defer quic.handshake_fail(&bounded)
	testing.expect_value(t, quic.handshake_init(&bounded, .Client, []string{"h3"}, small[:], small[:], small[:]), .None)
	_, be := quic.handshake_install_initial(&bounded, cid[:])
	testing.expect_value(t, be, .None)
	testing.expect_value(t, quic.handshake_ingest_crypto(&bounded, .Initial, 0, []u8{1, 2, 3, 4, 5}), .Cap_Overflow)
	protect_expect_zero_keys(t, &bounded)

	space: quic.Handshake
	level_buf: [32]u8
	defer quic.handshake_fail(&space)
	quic.handshake_init(&space, .Client, []string{"h3"}, level_buf[:], level_buf[:], level_buf[:])
	testing.expect_value(t, quic.handshake_note_authenticated_pn(&space, .One_RTT, 0xa82f30ea), .None)
	got, ge := quic.handshake_reconstruct_pn(&space, .One_RTT, 0x9b32, 16)
	testing.expect(t, ge == .None && got == 0xa82f9b32)
	quic.handshake_fail(&space)
	_, failed := quic.handshake_reconstruct_pn(&space, .One_RTT, 0x9b32, 16)
	testing.expect_value(t, failed, .Invalid_Keys)
}

@(test)
one_rtt_key_update :: proc(t: ^testing.T) {
	plain := [?]u8{1, 2, 3, 4}
	secret_storage: [32]u8
	secret_bytes := hex(secret_storage[:], "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
	traffic: [32]u8
	copy(traffic[:], secret_bytes)

	for impl in ([?]aes.Implementation{.Portable, .Hardware}) {
		write, read: quic.Packet_Keys
		defer quic.packet_keys_clear(&write)
		defer quic.packet_keys_clear(&read)
		testing.expect_value(t, quic.packet_keys_from_tls(&write, traffic, .Application), .None)
		read = write
		hp := write.hp
		generation := write.secret
		testing.expect_value(t, quic.packet_keys_advance(&write), .None)
		testing.expect(t, write.phase == 1 && write.update_pending && write.hp == hp && write.secret != generation)
		testing.expect_value(t, quic.packet_keys_advance(&write), .Key_Update_Disabled)
		testing.expect(t, write.phase == 1 && write.update_pending && write.secret != generation && write.hp == hp)

		packet: [64]u8
		hn, _, he := quic.short_header_encode_v1(packet[:], {packet_number = 0, packet_number_length = 1, key_phase = true})
		testing.expect_value(t, he, .None)
		sealed, se := quic.payload_seal(packet[hn:], packet[:hn], plain[:], &write, 0, impl)
		testing.expect(t, se == .None && sealed == 20)
		testing.expect_value(t, quic.header_protection_apply(packet[:hn + sealed], &write, .One_RTT, 0, impl), .None)
		testing.expect_value(t, quic.header_protection_remove(packet[:hn + sealed], &read, .One_RTT, 0, impl), .None)
		out: [4]u8
		n, oe := quic.payload_open(out[:], packet[:hn], packet[hn:hn + sealed], &read, 0, impl)
		testing.expect(t, oe == .None && n == 4 && bytes.equal(out[:], plain[:]))
		testing.expect(t, read.phase == 1 && read.update_pending && read.secret == write.secret && read.hp == hp)
		testing.expect(t, bytes.equal(read.key[:16], write.key[:16]) && read.iv == write.iv)

		skip: [32]u8
		sn, _, ske := quic.short_header_encode_v1(skip[:], {packet_number = 1, packet_number_length = 1})
		testing.expect_value(t, ske, .None)
		bogus: [20]u8
		bogus[0] = 9
		skipped: [4]u8
		skipped[0] = 9
		saved_secret := read.secret
		saved_key := read.key
		saved_iv := read.iv
		_, skip_err := quic.payload_open(skipped[:], skip[:sn], bogus[:], &read, 1, impl)
		testing.expect_value(t, skip_err, .Key_Update_Disabled)
		testing.expect(t, crypto.is_zero_constant_time(skipped[:]) == 1)
		testing.expect(t, read.phase == 1 && read.update_pending && read.secret == saved_secret && read.key == saved_key && read.iv == saved_iv && read.hp == hp)

		testing.expect_value(t, quic.packet_keys_confirm_update(&read), .None)
		testing.expect(t, read.phase == 1 && !read.update_pending && read.secret == saved_secret)
		stale_header := [?]u8{0x40, 0x01}
		stale_box: [20]u8
		stale_nonce, sne := quic.packet_nonce(&write, 1)
		testing.expect_value(t, sne, .None)
		ctx: aes.Context_GCM
		aes.init_gcm(&ctx, write.key[:16], impl)
		aes.seal_gcm(&ctx, stale_box[:4], stale_box[4:], stale_nonce[:], stale_header[:], plain[:])
		aes.reset_gcm(&ctx)
		stale_out: [4]u8
		stale_out[0] = 9
		_, stale_err := quic.payload_open(stale_out[:], stale_header[:], stale_box[:], &read, 1, impl)
		testing.expect_value(t, stale_err, .Authentication_Failed)
		testing.expect(t, crypto.is_zero_constant_time(stale_out[:]) == 1)
		testing.expect(t, read.phase == 1 && !read.update_pending && read.secret == saved_secret && read.key == saved_key && read.iv == saved_iv)

		testing.expect_value(t, quic.packet_keys_confirm_update(&write), .None)
		testing.expect_value(t, quic.packet_keys_advance(&write), .None)
		testing.expect(t, write.phase == 0 && write.update_pending && write.hp == hp && write.secret != saved_secret)
		testing.expect_value(t, quic.packet_keys_confirm_update(&write), .None)
		testing.expect_value(t, quic.packet_keys_confirm_update(&write), .Key_Update_Disabled)
	}

	handshake_keys: quic.Packet_Keys
	defer quic.packet_keys_clear(&handshake_keys)
	testing.expect_value(t, quic.packet_keys_from_tls(&handshake_keys, traffic, .Handshake), .None)
	testing.expect_value(t, quic.packet_keys_advance(&handshake_keys), .Key_Update_Disabled)
	testing.expect(t, handshake_keys.phase == 0 && !handshake_keys.update_pending)
	bare: quic.Packet_Keys
	testing.expect_value(t, quic.packet_keys_advance(&bare), .Key_Update_Disabled)
	testing.expect_value(t, quic.packet_keys_confirm_update(&bare), .Key_Update_Disabled)

	a5_storage: [32]u8
	a5 := hex(a5_storage[:], "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
	chacha: quic.Packet_Keys
	defer quic.packet_keys_clear(&chacha)
	testing.expect_value(t, quic.packet_keys_chacha(&chacha, a5), .None)
	a5_hp := chacha.hp
	a5_key := chacha.key
	testing.expect_value(t, quic.packet_keys_advance(&chacha), .None)
	expect_storage: [32]u8
	ku := hex(expect_storage[:], "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")
	testing.expect(t, bytes.equal(chacha.secret[:], ku))
	testing.expect(t, chacha.hp == a5_hp && chacha.phase == 1 && chacha.update_pending)
	testing.expect(t, chacha.key != a5_key)
	ku_key, ku_hp: [32]u8
	ku_iv: [12]u8
	testing.expect_value(t, tls.hkdf_expand_label(chacha.secret[:], "quic key", nil, ku_key[:]), nil)
	testing.expect_value(t, tls.hkdf_expand_label(chacha.secret[:], "quic iv", nil, ku_iv[:]), nil)
	testing.expect_value(t, tls.hkdf_expand_label(chacha.secret[:], "quic hp", nil, ku_hp[:]), nil)
	testing.expect(t, bytes.equal(chacha.key[:], ku_key[:]) && chacha.iv == ku_iv)
	testing.expect(t, !bytes.equal(chacha.hp[:], ku_hp[:]))
	testing.expect_value(t, quic.packet_keys_advance(&chacha), .Key_Update_Disabled)
	testing.expect(t, bytes.equal(chacha.secret[:], ku) && chacha.phase == 1 && chacha.hp == a5_hp)
	testing.expect_value(t, quic.packet_keys_confirm_update(&chacha), .None)
	testing.expect_value(t, quic.packet_keys_advance(&chacha), .None)
	testing.expect(t, chacha.phase == 0 && chacha.update_pending && chacha.hp == a5_hp && !bytes.equal(chacha.secret[:], ku))
}

@(private)
crypto_owner_unchanged :: proc(a, b: ^quic.Crypto_Reassembly) -> bool {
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
	r: quic.Crypto_Reassembly
	one := [1]u8{0xab}
	prefix: [4096]u8
	for &b in prefix {b = 0xab}
	saved := context.allocator
	context.allocator = mem.panic_allocator()
	defer {context.allocator = saved}
	assert(quic.crypto_reassembly_init(&r, storage[:]) == .None)
	// An odd permutation visits every one of4096 nonadjacent offsets. The old
	// span table failed on byte33, although every offset is within this window.
	for i in 0 ..< 4096 {
		slot := (i * 2053) % 4096
		assert(quic.crypto_reassembly_write(&r, u64(4096 + slot * 2), one[:]) == .None)
	}
	assert(r.received_bytes == 4096 && r.span_count == 4096 && r.contiguous == 0)
	for i in 0 ..< 4095 {assert(quic.crypto_reassembly_write(&r, u64(4097 + i * 2), one[:]) == .None)}
	assert(r.received_bytes == 8191 && r.span_count == 1 && r.contiguous == 0)
	assert(quic.crypto_reassembly_write(&r, 0, prefix[:]) == .None)
	assert(r.contiguous == 12287 && r.span_count == 1 && r.received_bytes == 12287)
	assert(quic.crypto_reassembly_write(&r, 4096, prefix[:]) == .None && r.received_bytes == 12287)
	assert(quic.crypto_reassembly_write(&r, 7000, []u8{0xcd}) == .Overlap_Mismatch)
	assert(r.discarded && crypto.is_zero_constant_time(storage[:]) == 1)
	context.allocator = saved
	testing.expect_value(t, len(r.buf), len(storage))
}

@(test)
crypto_coverage_init_failure_is_atomic_and_large_windows_are_explicit :: proc(t: ^testing.T) {
	small: [16]u8
	r: quic.Crypto_Reassembly
	assert(quic.crypto_reassembly_init(&r, small[:]) == .None)
	assert(quic.crypto_reassembly_write(&r, 0, []u8{42}) == .None)
	before := r
	large := make([]u8, quic.CRYPTO_INLINE_WINDOW_MAX + 8193)
	defer delete(large)
	required := quic.crypto_reassembly_coverage_size(len(large))
	coverage := make([]u8, required + 8)
	defer delete(coverage)
	for &b in coverage {b = 0x77}; large[0] = 0x66
	testing.expect_value(t, quic.crypto_reassembly_init(&r, large), .Coverage_Required)
	testing.expect(t, crypto_owner_unchanged(&r, &before))
	testing.expect_value(t, quic.crypto_reassembly_init(&r, large, coverage[:required - 1]), .Coverage_Required)
	testing.expect(t, crypto_owner_unchanged(&r, &before))
	testing.expect_value(t, coverage[0], u8(0x77))
	testing.expect_value(t, large[0], u8(0x66))
	testing.expect_value(t, quic.crypto_reassembly_init(&r, large, large[:required]), .Invalid_Input)
	testing.expect(t, crypto_owner_unchanged(&r, &before))
	testing.expect_value(t, large[0], u8(0x66))
	testing.expect_value(t, quic.crypto_reassembly_init(&r, small[:], r._inline_coverage[:2]), .Invalid_Input)
	testing.expect(t, crypto_owner_unchanged(&r, &before))
	testing.expect_value(t, quic.crypto_reassembly_init(&r, r._inline_coverage[:16]), .Invalid_Input)
	testing.expect(t, crypto_owner_unchanged(&r, &before))
	testing.expect_value(t, quic.crypto_reassembly_init(&r, large, coverage), .None)
	testing.expect_value(t, len(r.buf), len(large))
	testing.expect_value(t, coverage[0], u8(0))
	testing.expect_value(t, coverage[required], u8(0x77))
	testing.expect_value(t, quic.crypto_reassembly_write(&r, u64(len(large) - 1), []u8{0xab}), .None)
	testing.expect_value(t, r.received_bytes, 1)
	testing.expect_value(t, r.span_count, 1)
	quic.crypto_reassembly_discard(&r)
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
	size := quic.CRYPTO_INLINE_WINDOW_MAX + 17
	data := make([]u8, size)
	defer delete(data)
	bits := make([]u8, quic.crypto_reassembly_coverage_size(size))
	defer delete(bits)
	scratch := make([]u8, size)
	defer delete(scratch)
	scratch_bits := make([]u8, len(bits))
	defer delete(scratch_bits)
	source, preview: quic.Crypto_Reassembly
	assert(quic.crypto_reassembly_init(&source, data, bits) == .None)
	assert(quic.crypto_reassembly_write(&source, u64(size - 1), []u8{42}) == .None)
	testing.expect_value(t, quic.crypto_reassembly_clone(&preview, &source, scratch), .Coverage_Required)
	testing.expect_value(t, quic.crypto_reassembly_clone(&preview, &source, scratch, scratch_bits), .None)
	assert(quic.crypto_reassembly_write(&preview, 0, []u8{17}) == .None)
	testing.expect(t, preview.contiguous == 1 && source.contiguous == 0 && source.received_bytes == 1)
	testing.expect_value(t, data[0], u8(0))
	testing.expect_value(t, bits[0], u8(0))
	testing.expect_value(t, scratch[0], u8(17))
	before := preview
	testing.expect_value(t, quic.crypto_reassembly_clone(&preview, &source, data, scratch_bits), .Invalid_Input)
	testing.expect(t, crypto_owner_unchanged(&preview, &before))
	testing.expect_value(t, data[size - 1], u8(42))
	testing.expect_value(t, quic.crypto_reassembly_clone(&preview, &source, scratch, bits), .Invalid_Input)
	testing.expect(t, crypto_owner_unchanged(&preview, &before))
	testing.expect_value(t, bits[0], u8(0))
	testing.expect_value(t, scratch[0], u8(17))
	testing.expect_value(t, quic.crypto_reassembly_clone(&source, &source, scratch, scratch_bits), .Invalid_Input)
	quic.crypto_reassembly_discard(&preview)
	testing.expect(t, crypto.is_zero_constant_time(scratch) == 1 && crypto.is_zero_constant_time(scratch_bits) == 1)
	testing.expect_value(t, data[size - 1], u8(42))
	testing.expect_value(t, source.received_bytes, 1)
	quic.crypto_reassembly_discard(&source)
}

@(test)
crypto_inline_clone_owns_external_source_metadata_and_aliasing_payload_is_memmove_safe :: proc(t: ^testing.T) {
	data: [128]u8
	bits: [16]u8
	scratch: [128]u8
	source, preview: quic.Crypto_Reassembly
	assert(quic.crypto_reassembly_init(&source, data[:], bits[:]) == .None)
	assert(quic.crypto_reassembly_write(&source, 2, []u8{1, 2, 3}) == .None)
	testing.expect_value(t, quic.crypto_reassembly_clone(&preview, &source, scratch[:]), .None)
	assert(quic.crypto_reassembly_write(&preview, 0, []u8{9}) == .None)
	testing.expect_value(t, bits[0], u8(0x1c))
	testing.expect_value(t, source.contiguous, 0)
	// Copying an overlapping unreceived source range must snapshot its bytes
	// before coverage updates; the direct write has the same memmove semantics.
	assert(quic.crypto_reassembly_write(&source, 0, data[2:4]) == .None)
	testing.expect_value(t, data[0], u8(1))
	testing.expect_value(t, data[1], u8(2))
	testing.expect_value(t, source.contiguous, 5)
	quic.crypto_reassembly_discard(&source)
	quic.crypto_reassembly_discard(&preview)
}

@(test)
crypto_handshake_larger_explicit_coverage_and_size_accounting :: proc(t: ^testing.T) {
	window := make([]u8, quic.CRYPTO_INLINE_WINDOW_MAX + 1)
	defer delete(window)
	coverage := make([]u8, quic.crypto_reassembly_coverage_size(len(window)))
	defer delete(coverage)
	h: quic.Handshake
	testing.expect_value(
		t,
		quic.handshake_init(&h, .Client, []string{"h3"}, window, nil, nil, {coverage, nil, nil}),
		.None,
	)
	testing.expect_value(t, len(h.crypto[0].buf), len(window))
	testing.expect_value(t, quic.handshake_ingest_crypto(&h, .Initial, u64(len(window) - 1), []u8{42}), .None)
	testing.expect_value(t, h.crypto[0].received_bytes, 1)
	quic.handshake_fail(&h)
	testing.expect(t, crypto.is_zero_constant_time(window) == 1 && crypto.is_zero_constant_time(coverage) == 1)
	testing.expect_value(t, quic.CRYPTO_INLINE_COVERAGE_BYTES, 8320)
	fmt.printf(
		"CRYPTO bitmap metadata=%d owner=%d Handshake=%d external_74753_window_metadata=%d no-frame-allocation\n",
		quic.CRYPTO_INLINE_COVERAGE_BYTES,
		size_of(quic.Crypto_Reassembly),
		size_of(quic.Handshake),
		quic.crypto_reassembly_coverage_size(74753),
	)
}
