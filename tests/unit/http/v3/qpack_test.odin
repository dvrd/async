package http3

import "core:encoding/hex"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:testing"
import "shared:async/http/hpack"

qpack_open :: proc(
	enc: ^Encoder,
	dec: ^Decoder,
	ee: []Entry,
	es: []u8,
	er: []Section_Ref,
	de: []Entry,
	ds: []u8,
	db: []Blocked_Stream,
	capacity: u32,
	blocked: int,
) -> Error {
	if error := encoder_init(enc, ee, es, er, capacity, blocked, DEFAULT_LIMITS); error != nil {
		return error
	}
	return decoder_init(dec, de, ds, db, capacity, nil, DEFAULT_LIMITS)
}

qpack_feed :: proc(table: ^Table, src, scratch: []u8, limits: Limits) -> Error {
	rest := src

	for len(rest) > 0 {
		n, decoded, _ := encoder_stream_decode(table, rest, scratch, limits, true)
		if decoded != nil {
			return decoded
		}
		if n <= 0 {
			return Error_Code.Qpack_Encoder_Stream_Error
		}
		rest = rest[n:]
	}

	return {}
}

tables_match :: proc(t: ^testing.T, a, b: ^Table) {
	testing.expect_value(t, a.capacity, b.capacity)
	testing.expect_value(t, a.size, b.size)
	testing.expect_value(t, a.live, b.live)
	testing.expect_value(t, a.insert_count, b.insert_count)
	if a.live != b.live {
		return
	}

	for nth in 0 ..< a.live {
		absolute := a.insert_count - u64(a.live) + u64(nth)
		an, av, aok := table_field(a, absolute)
		bn, bv, bok := table_field(b, absolute)
		testing.expect(t, aok && bok && an == bn && av == bv)
	}
}

@(test)
h3_static_table :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()
	testing.expect_value(t, STATIC_COUNT, 99)
	authority, ok := static_get(0)
	testing.expect(t, ok && authority.name == ":authority" && authority.value == "")
	method, mok := static_get(17)
	testing.expect(t, mok && method.name == ":method" && method.value == "GET")
	status, sok := static_get(25)
	testing.expect(t, sok && status.name == ":status" && status.value == "200")
	frame, fok := static_get(98)
	testing.expect(t, fok && frame.name == "x-frame-options" && frame.value == "sameorigin")
	_, missing := static_get(99)
	testing.expect(t, !missing)
}

@(test)
h3_huffman_string :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()
	raw: [16]u8
	want := codec_hex("8cf1e3c2e5f23a6ba0ab90f4ff", raw[:])
	dst: [32]u8
	for &b in dst {
		b = 0xa5
	}
	size, encoded := string_encode(dst[:], "www.example.com", 7, 0, true, DEFAULT_LIMITS)
	testing.expect(t, encoded == nil && string(dst[:size]) == string(want))
	back: [32]u8
	value, consumed, decoded := string_decode(back[:], dst[:size], 7, DEFAULT_LIMITS)
	testing.expect(t, decoded == nil && consumed == size && value == "www.example.com")
	for &b in dst {
		b = 0xa5
	}
	before := dst
	_, rejected := string_encode(dst[:4], "www.example.com", 7, 0, false, DEFAULT_LIMITS)
	testing.expect(t, rejected == .Destination_Undersized && dst == before)
	overlap: [8]u8 = {1, 2, 3, 4, 5, 6, 7, 8}
	saved := overlap
	_, rejected = string_encode(overlap[:], string(overlap[:4]), 7, 0, false, DEFAULT_LIMITS)
	testing.expect(t, rejected == .Overlapping_Buffers && overlap == saved)
}

@(test)
h3_qpack_required_insert :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()
	valid := [?]struct {
		required, entries, total: u64,
	} {
		{0, 0, 0},
		{0, 100, 0},
		{0, 100, 500},
		{15, 100, 25},
		{20, 100, 10},
		{90, 100, 110},
		{234, 100, 180},
		{5678, 100, 5701},
		{401, 100, 500},
		{600, 100, 500},
	}

	for item in valid {
		capacity := u32(item.entries * 32)
		encoded, encode_error := qpack_encode_required(item.required, u64(capacity))
		testing.expect(t, encode_error == nil)
		decoded, decode_error, _ := qpack_decode_required(encoded, item.total, capacity)
		testing.expect(t, decode_error == nil && decoded == item.required)
	}

	hard := [?]struct {
		encoded, entries, total, want: u64,
	}{{16, 100, 25, 15}, {35, 100, 180, 234}, {79, 100, 5701, 5678}, {2, 100, 500, 401}, {1, 100, 500, 600}}
	for item in hard {
		decoded, decode_error, _ := qpack_decode_required(item.encoded, item.total, u32(item.entries * 32))
		testing.expect(t, decode_error == nil && decoded == item.want)
	}

	wide, wide_error := qpack_encode_required(u64(1) << 33 + 5, u64(1) << 40)
	testing.expect(t, wide_error == nil && wide == u64(1) << 33 + 6)

	rfc, rfc_error, _ := qpack_decode_required(4, 10, 100)
	testing.expect(t, rfc_error == nil && rfc == 9)
	invalid := [?]struct {
		encoded, entries, total: u64,
	}{{1, 0, 0}, {9, 0, 0}, {1, 10, 2}, {18, 10, 2}, {400, 100, 500}, {601, 100, 500}}
	for item in invalid {
		_, decode_error, _ := qpack_decode_required(item.encoded, item.total, u32(item.entries * 32))
		testing.expect(t, decode_error == Error_Code.Qpack_Decompression_Failed)
	}
}

@(test)
h3_qpack_appendix_b :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [8]Section_Ref
	db: [4]Blocked_Stream
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 220, 4) == nil)
	scratch: [256]u8
	wire: [64]u8

	b1 := [?]Field{{":path", "/index.html", false}}
	n, encoded := block_encode(&enc, 0, wire[:], b1[:])
	testing.expect(t, encoded == nil)
	raw: [32]u8
	want := codec_hex("0000510b2f696e6465782e68746d6c", raw[:])
	testing.expect(t, string(wire[:n]) == string(want))
	fields: [8]Field
	storage: [128]u8
	count, _, consumed, ack, decoded, _ := block_decode(&dec, 0, wire[:n], fields[:], storage[:], true)
	testing.expect(t, decoded == nil && count == 1 && consumed == n && !ack)
	testing.expect(t, fields[0].name == ":path" && fields[0].value == "/index.html")
	_, _, consumed, _, decoded, _ = block_decode(&dec, 0, wire[:n], fields[:], storage[:], false)
	testing.expect(t, decoded == .Need_Input && consumed == 0)

	for &b in wire {
		b = 0xa5
	}
	before := wire
	n, encoded = encoder_set_capacity(&enc, wire[:1], 220)
	testing.expect(t, n == 0 && encoded == .Destination_Undersized && enc.table.capacity == 0 && wire == before)
	n, encoded = encoder_set_capacity(&enc, wire[:], 220)
	testing.expect(t, encoded == nil)
	cap_raw: [4]u8
	cap_want := codec_hex("3fbd01", cap_raw[:])
	testing.expect(t, string(wire[:n]) == string(cap_want))
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	tables_match(t, &enc.table, &dec.table)

	n, encoded = encoder_insert(&enc, wire[:], scratch[:], ":authority", "www.example.com")
	testing.expect(t, encoded == nil)
	ins_raw: [32]u8
	ins_want := codec_hex("c00f7777772e6578616d706c652e636f6d", ins_raw[:])
	testing.expect(t, string(wire[:n]) == string(ins_want))
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	n, encoded = encoder_insert(&enc, wire[:], scratch[:], ":path", "/sample/path")
	testing.expect(t, encoded == nil)
	path_raw: [32]u8
	path_want := codec_hex("c10c2f73616d706c652f70617468", path_raw[:])
	testing.expect(t, string(wire[:n]) == string(path_want))
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	testing.expect_value(t, enc.table.size, u32(106))
	tables_match(t, &enc.table, &dec.table)

	b2 := [?]Field{{":authority", "www.example.com", false}, {":path", "/sample/path", false}}
	n, encoded = block_encode(&enc, 4, wire[:], b2[:])
	testing.expect(
		t,
		encoded == nil && n >= 2 && enc.outstanding[0].used && enc.outstanding[0].required_insert == 2,
	)
	post_raw: [8]u8
	post := codec_hex("03811011", post_raw[:])
	count, _, consumed, ack, decoded, _ = block_decode(&dec, 4, post, fields[:], storage[:], true)
	testing.expect(t, decoded == nil && count == 2 && consumed == len(post) && ack)
	testing.expect(t, fields[0].name == ":authority" && fields[0].value == "www.example.com")
	testing.expect(t, fields[1].name == ":path" && fields[1].value == "/sample/path")
	count, _, consumed, ack, decoded, _ = block_decode(&dec, 4, wire[:n], fields[:], storage[:], true)
	testing.expect(t, decoded == nil && count == 2 && consumed == n && ack)

	ack_raw: [2]u8
	ack_wire := codec_hex("84", ack_raw[:])
	an, aerr := ack_encode(ack_raw[:], 4)
	testing.expect(t, aerr == nil && string(ack_raw[:an]) == string(ack_wire))
	dn, derr, _ := decoder_instruction(&enc, ack_wire, true)
	testing.expect(t, derr == nil && dn == 1 && enc.known_received == 2 && !enc.outstanding[0].used)

	n, encoded = encoder_insert(&enc, wire[:], scratch[:], "custom-key", "custom-value")
	testing.expect(t, encoded == nil)
	lit_raw: [40]u8
	lit_want := codec_hex("4a637573746f6d2d6b65790c637573746f6d2d76616c7565", lit_raw[:])
	testing.expect(t, string(wire[:n]) == string(lit_want))
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	testing.expect_value(t, enc.table.size, u32(160))
	inc: [1]u8
	inc_n, ierr := increment_encode(inc[:], 1)
	testing.expect(t, ierr == nil && inc[0] == 0x01)
	dn, derr, _ = decoder_instruction(&enc, inc[:inc_n], true)
	testing.expect(t, derr == nil && enc.known_received == 3)

	n, encoded = encoder_duplicate(&enc, wire[:], scratch[:], 0)
	testing.expect(t, encoded == nil && n == 1 && wire[0] == 0x02)
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	testing.expect_value(t, enc.table.size, u32(217))
	tables_match(t, &enc.table, &dec.table)

	b4 := [?]Field {
		{":authority", "www.example.com", false},
		{":path", "/", false},
		{"custom-key", "custom-value", false},
	}

	n, encoded = block_encode(&enc, 8, wire[:], b4[:])
	testing.expect(t, encoded == nil)
	b4_raw: [8]u8
	b4_want := codec_hex("050080c181", b4_raw[:])
	testing.expect(t, string(wire[:n]) == string(b4_want))
	count, _, _, ack, decoded, _ = block_decode(&dec, 8, wire[:n], fields[:], storage[:], true)
	testing.expect(t, decoded == nil && count == 3 && ack)
	testing.expect(t, fields[2].name == "custom-key" && fields[2].value == "custom-value")

	cancel: [1]u8
	cn, cerr := cancel_encode(cancel[:], 8)
	testing.expect(t, cerr == nil && cancel[0] == 0x48)
	known := enc.known_received
	dn, derr, _ = decoder_instruction(&enc, cancel[:cn], true)
	testing.expect(t, derr == nil && enc.known_received == known)
	for ref in enc.outstanding {
		testing.expect(t, !ref.used || ref.stream_id != 8)
	}

	n, encoded = encoder_insert(&enc, wire[:], scratch[:], "custom-key", "custom-value2")
	testing.expect(t, encoded == nil)
	evict_raw: [24]u8
	evict_want := codec_hex("810d637573746f6d2d76616c756532", evict_raw[:])
	testing.expect(t, string(wire[:n]) == string(evict_want))
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	testing.expect_value(t, enc.table.size, u32(215))
	testing.expect_value(t, enc.table.insert_count, u64(5))
	testing.expect_value(t, enc.table.live, 4)
	name, value, ok := table_field(&enc.table, 0)
	testing.expect(t, !ok && name == "" && value == "")
	name, value, ok = table_field(&enc.table, 4)
	testing.expect(t, ok && name == "custom-key" && value == "custom-value2")
	name, value, ok = table_field(&enc.table, 1)
	testing.expect(t, ok && name == ":path" && value == "/sample/path")
	tables_match(t, &enc.table, &dec.table)
}

@(test)
h3_qpack_representations :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [4]Section_Ref
	db: [4]Blocked_Stream
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 220, 1) == nil)
	scratch: [128]u8
	wire: [64]u8
	n: int
	_, encoded := encoder_set_capacity(&enc, wire[:], 220)
	testing.expect(t, encoded == nil)
	testing.expect(t, qpack_feed(&dec.table, wire[:3], scratch[:], dec.limits) == nil)
	n, encoded = encoder_insert(&enc, wire[:], scratch[:], "custom-key", "custom-value")
	testing.expect(t, encoded == nil)
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)

	dyn_raw: [8]u8
	dyn := codec_hex("0200400176", dyn_raw[:])
	fields: [4]Field
	storage: [64]u8
	count, _, consumed, ack, decoded, _ := block_decode(&dec, 3, dyn, fields[:], storage[:], true)
	testing.expect(t, decoded == nil && count == 1 && consumed == len(dyn) && ack)
	testing.expect(t, fields[0].name == "custom-key" && fields[0].value == "v" && !fields[0].never_indexed)

	post_raw: [8]u8
	post := codec_hex("028008017a", post_raw[:])
	count, _, consumed, ack, decoded, _ = block_decode(&dec, 3, post, fields[:], storage[:], true)
	testing.expect(t, decoded == nil && count == 1 && consumed == len(post) && ack)
	testing.expect(t, fields[0].name == "custom-key" && fields[0].value == "z" && fields[0].never_indexed)

	indexed := [?]Field{{":status", "200", false}}
	n, encoded, _ = headers_encode(&enc, 1, wire[:], indexed[:], .Response)
	testing.expect(t, encoded == nil && string(wire[:n]) == "\x00\x00\xd9")
	count, _, _, ack, decoded, _ = headers_decode(&dec, 1, wire[:n], fields[:], storage[:], .Response, true)
	testing.expect(t, decoded == nil && count == 1 && !ack && fields[0].value == "200")
}

@(test)
h3_qpack_blocked_and_errors :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()

	entries: [8]Entry
	storage: [256]u8
	blocked: [1]Blocked_Stream
	dec: Decoder
	testing.expect(t, decoder_init(&dec, entries[:], storage[:], blocked[:], 220, nil, DEFAULT_LIMITS) == nil)
	block_raw: [4]u8
	block := codec_hex("0200", block_raw[:])
	fields: [4]Field
	field_storage: [64]u8

	for _ in 0 ..< 8 {
		_, _, consumed, _, decoded, decoded_scope := block_decode(&dec, 7, block, fields[:], field_storage[:], true)
		testing.expect(
			t,
			decoded == .Blocked && decoded_scope == .Stream && error_code(decoded, decoded_scope) == .None && consumed == 0,
		)
	}

	testing.expect(t, blocked[0].used && blocked[0].id == 7)
	_, _, consumed, _, decoded, _ := block_decode(&dec, 8, block, fields[:], field_storage[:], true)
	testing.expect(t, decoded == Error_Code.Qpack_Decompression_Failed && consumed == 0 && blocked[0].id == 7)
	cancel: [4]u8
	for &b in cancel {
		b = 0xa5
	}
	saved := cancel
	_, rejected := decoder_cancel(&dec, cancel[:0], 7)
	testing.expect(t, rejected == .Destination_Undersized && cancel == saved && blocked[0].used)
	n, cerr := decoder_cancel(&dec, cancel[:], 7)
	testing.expect(t, cerr == nil && n == 1 && cancel[0] == 0x47 && !blocked[0].used)
	_, _, _, _, decoded, _ = block_decode(&dec, 8, block, fields[:], field_storage[:], true)
	testing.expect(t, decoded == .Blocked && blocked[0].id == 8)

	scratch: [128]u8
	inst: [32]u8
	enc: Encoder
	ee: [8]Entry
	es: [256]u8
	refs: [4]Section_Ref
	testing.expect(t, encoder_init(&enc, ee[:], es[:], refs[:], 220, 1, DEFAULT_LIMITS) == nil)
	cn, cset := encoder_set_capacity(&enc, inst[:], 220)
	testing.expect(t, cset == nil)
	testing.expect(t, qpack_feed(&dec.table, inst[:cn], scratch[:], dec.limits) == nil)
	ins_n, ierr := encoder_insert(&enc, inst[:], scratch[:], "a", "b")
	testing.expect(t, ierr == nil)
	testing.expect(t, qpack_feed(&dec.table, inst[:ins_n], scratch[:], dec.limits) == nil)
	count: int
	ack: bool
	count, _, consumed, ack, decoded, _ = block_decode(&dec, 8, block, fields[:], field_storage[:], true)
	testing.expect(t, decoded == nil && count == 0 && consumed == len(block) && ack && !blocked[0].used)

	empty: [0]Blocked_Stream
	none: Decoder
	testing.expect(t, decoder_init(&none, entries[:], storage[:], empty[:], 220, nil, DEFAULT_LIMITS) == nil)

	for _ in 0 ..< 3 {
		_, _, consumed, _, decoded, _ = block_decode(&none, 1, block, fields[:], field_storage[:], true)
		testing.expect(t, decoded == Error_Code.Qpack_Decompression_Failed && decoded != .Blocked && consumed == 0)
	}

	bad_raw: [8]u8
	bad := codec_hex("0000ff8901", bad_raw[:])
	_, _, consumed, _, decoded, _ = block_decode(&dec, 1, bad, fields[:], field_storage[:], true)
	testing.expect(t, decoded == Error_Code.Qpack_Decompression_Failed && consumed == 0)
	huff_raw: [8]u8
	huff := codec_hex("000029ff00", huff_raw[:])
	_, _, consumed, _, decoded, _ = block_decode(&dec, 1, huff, fields[:], field_storage[:], true)
	testing.expect(t, decoded == Error_Code.Qpack_Decompression_Failed && consumed == 0)
	trunc := [3]u8{0x00, 0x00, 0x51}
	_, _, consumed, _, decoded, _ = block_decode(&dec, 1, trunc[:], fields[:], field_storage[:], true)
	testing.expect(t, decoded == Error_Code.Qpack_Decompression_Failed && consumed == 0)
	_, _, consumed, _, decoded, _ = block_decode(&dec, 1, trunc[:], fields[:], field_storage[:], false)
	testing.expect(t, decoded == .Need_Input && consumed == 0)

	partial := [1]u8{0x3f}
	table_before := dec.table.capacity
	_, serr, _ := encoder_stream_decode(&dec.table, partial[:], scratch[:], dec.limits, false)
	testing.expect(t, serr == .Need_Input && dec.table.capacity == table_before)
	_, serr, _ = encoder_stream_decode(&dec.table, partial[:], scratch[:], dec.limits, true)
	testing.expect(t, serr == Error_Code.Qpack_Encoder_Stream_Error && dec.table.capacity == table_before)
	high_raw: [4]u8
	high := codec_hex("3fbe01", high_raw[:])
	_, serr, _ = encoder_stream_decode(&dec.table, high, scratch[:], dec.limits, true)
	testing.expect(t, serr == Error_Code.Qpack_Encoder_Stream_Error && dec.table.capacity == 220)

	_, derr, _ := decoder_instruction(&enc, []u8{0x84}, true)
	testing.expect(t, derr == Error_Code.Qpack_Decoder_Stream_Error && enc.known_received == 0)
	_, derr, _ = decoder_instruction(&enc, []u8{0x00}, true)
	testing.expect(t, derr == Error_Code.Qpack_Decoder_Stream_Error && enc.known_received == 0)
	_, ierr = increment_encode(inst[:1], 0)
	testing.expect(t, ierr == .Invalid_Input)

	marks: [4]Field
	for &field in marks {
		field.name = "sentinel"
	}
	for &b in field_storage {
		b = 0xa5
	}
	store_before := field_storage
	_, _, consumed, _, decoded, _ = block_decode(&dec, 1, bad, marks[:], field_storage[:], true)
	testing.expect(
		t,
		decoded != nil && consumed == 0 && marks[0].name == "sentinel" && field_storage == store_before,
	)
}

@(test)
h3_header_sections :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()
	enc: Encoder
	dec: Decoder
	ee, de: [4]Entry
	es, ds: [64]u8
	er: [2]Section_Ref
	db: [1]Blocked_Stream
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 0, 0) == nil)
	wire: [128]u8
	fields: [8]Field
	storage: [256]u8
	get := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example", false},
		{":path", "/index.html", false},
		{"te", "trailers", false},
	}

	n, encoded, _ := headers_encode(&enc, 0, wire[:], get[:], .Request)
	testing.expect(t, encoded == nil)
	count, _, consumed, ack, decoded, _ := headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Request, true)
	testing.expect(t, decoded == nil && count == 5 && consumed == n && !ack && fields[4].value == "trailers")

	connect := [?]Field{{":method", "CONNECT", false}, {":authority", "example:443", false}}
	n, encoded, _ = headers_encode(&enc, 0, wire[:], connect[:], .Request)
	testing.expect(t, encoded == nil)
	count, _, _, _, decoded, _ = headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Request, true)
	testing.expect(t, decoded == nil && count == 2)

	bad_connect := [?]Field{{":method", "CONNECT", false}, {":authority", "example", false}, {":path", "/", false}}
	for &b in wire {
		b = 0xa5
	}
	before := wire
	_, encoded, _ = headers_encode(&enc, 0, wire[:], bad_connect[:], .Request)
	testing.expect(t, encoded == Error_Code.H3_Message_Error && wire == before)

	options := [?]Field {
		{":method", "OPTIONS", false},
		{":scheme", "https", false},
		{":authority", "example", false},
		{":path", "*", false},
	}
	n, encoded, _ = headers_encode(&enc, 0, wire[:], options[:], .Request)
	testing.expect(t, encoded == nil)
	star := [?]Field{{":method", "GET", false}, {":scheme", "https", false}, {":path", "*", false}}
	_, encoded, _ = headers_encode(&enc, 0, wire[:], star[:], .Request)
	testing.expect(t, encoded == Error_Code.H3_Message_Error)

	upper := [?]Field{{"Content-Type", "text/plain", false}}
	n, encoded = block_encode(&enc, 0, wire[:], upper[:])
	testing.expect(t, encoded == nil)
	decoded_scope: Error_Scope
	count, _, consumed, ack, decoded, decoded_scope = headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Request, true)
	testing.expect(
		t,
		decoded == Error_Code.H3_Message_Error && decoded_scope == .Stream && count == 1 && consumed == n && !ack,
	)

	chunked := [?]Field{{"transfer-encoding", "chunked", false}}
	n, encoded = block_encode(&enc, 0, wire[:], chunked[:])
	count, _, consumed, ack, decoded, _ = headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Trailer, true)
	testing.expect(t, decoded == Error_Code.H3_Message_Error && consumed == n && !ack)

	ordered := [?]Field{{"host", "example", false}, {":method", "GET", false}}
	n, encoded = block_encode(&enc, 0, wire[:], ordered[:])
	_, _, consumed, _, decoded, _ = headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Request, true)
	testing.expect(t, decoded == Error_Code.H3_Message_Error && consumed == n)

	missing := [?]Field{{":scheme", "https", false}, {":path", "/", false}}
	n, encoded = block_encode(&enc, 0, wire[:], missing[:])
	_, _, consumed, _, decoded, _ = headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Request, true)
	testing.expect(t, decoded == Error_Code.H3_Message_Error && consumed == n)

	nul := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example", false},
		{":path", "/", false},
		{"x", "a\x00b", false},
	}

	_, encoded, _ = headers_encode(&enc, 0, wire[:], nul[:], .Request)
	testing.expect(t, encoded == Error_Code.H3_Message_Error)
	proto := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example", false},
		{":path", "/", false},
		{":protocol", "webtransport", false},
	}

	_, encoded, _ = headers_encode(&enc, 0, wire[:], proto[:], .Request)
	testing.expect(t, encoded == Error_Code.H3_Message_Error)
	trailer := [?]Field{{":status", "200", false}}
	_, encoded, _ = headers_encode(&enc, 0, wire[:], trailer[:], .Trailer)
	testing.expect(t, encoded == Error_Code.H3_Message_Error)
	te := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example", false},
		{":path", "/", false},
		{"te", "gzip", false},
	}

	_, encoded, _ = headers_encode(&enc, 0, wire[:], te[:], .Request)
	testing.expect(t, encoded == Error_Code.H3_Message_Error)
}

@(test)
h3_block_encode_beyond_rep_cache :: proc(t: ^testing.T) {
	limits := DEFAULT_LIMITS
	limits.max_fields = 300
	limits.max_field_section_size = 1 << 20
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [8]Section_Ref
	db: [4]Blocked_Stream
	testing.expect_value(t, encoder_init(&enc, ee[:], es[:], er[:], 220, 4, limits), nil)
	testing.expect_value(t, decoder_init(&dec, de[:], ds[:], db[:], 220, nil, limits), nil)

	fields: [260]Field

	for i in 0 ..< len(fields) {
		switch i % 4 {
		case 0:
			fields[i] = {":method", "GET", false}
		case 1:
			fields[i] = {"accept-encoding", "gzip, deflate", false}
		case 2:
			fields[i] = {"x-custom", "value", false}
		case:
			fields[i] = {":status", "200", false}
		}
	}

	wire: [4096]u8
	n, encoded := block_encode(&enc, 0, wire[:], fields[:])
	testing.expect_value(t, encoded, nil)

	decoded_fields: [300]Field
	storage: [4096]u8
	count, _, consumed, _, decoded, _ := block_decode(&dec, 0, wire[:n], decoded_fields[:], storage[:], true)
	testing.expect(t, decoded == nil && count == len(fields) && consumed == n)

	for i in 0 ..< len(fields) {
		testing.expect(t, decoded_fields[i].name == fields[i].name && decoded_fields[i].value == fields[i].value)
	}

	_, small := block_encode(&enc, 4, wire[:8], fields[:])
	testing.expect_value(t, small, HTTP3_Error.Destination_Undersized)
}

@(test)
qpack_integer_wire_matches_hpack :: proc(t: ^testing.T) {
	state := u64(0x9e3779b97f4a7c15)
	buffer: [16]u8
	reference: [16]u8

	for round in 0 ..< 4000 {
		state = state * 6364136223846793005 + 1442695040888963407
		value := state >> u64(round % 64)

		if value > MAX_VARINT {
			value &= MAX_VARINT
		}

		prefix := u8(round % 8) + 1
		size, size_error := integer_encoded_size(value, prefix)
		want_size, _ := hpack.integer_encoded_size(value, prefix)
		testing.expect(t, size_error == nil && size == want_size)

		written, error := integer_encode(buffer[:], value, prefix, 0)
		want_written, _ := hpack.integer_encode(reference[:], value, prefix, 0)
		testing.expect(t, error == nil && written == want_written)
		testing.expect(t, string(buffer[:written]) == string(reference[:written]))

		decoded, consumed, decode_error := integer_decode(buffer[:written], prefix, MAX_VARINT, MAX_INTEGER_OCTETS)
		testing.expect(t, decode_error == nil && consumed == written && decoded == value)

		for cut in 0 ..< written {
			_, short_consumed, short := integer_decode(buffer[:cut], prefix, MAX_VARINT, MAX_INTEGER_OCTETS)
			testing.expect(t, short == .Need_Input && short_consumed == 0)
		}
	}
}

@(test)
qpack_integer_error_kinds :: proc(t: ^testing.T) {
	dst: [16]u8

	_, size_error := integer_encoded_size(MAX_VARINT + 1, 5)
	testing.expect_value(t, size_error, HTTP3_Error.Integer_Overflow)
	_, encode_error := integer_encode(dst[:], MAX_VARINT + 1, 5, 0)
	testing.expect_value(t, encode_error, HTTP3_Error.Integer_Overflow)
	_, bad_prefix := integer_encoded_size(1, 9)
	testing.expect_value(t, bad_prefix, HTTP3_Error.Invalid_Config)
	_, bad_leading := integer_encode(dst[:], 1, 5, 0x01)
	testing.expect_value(t, bad_leading, HTTP3_Error.Invalid_Config)
	_, undersized := integer_encode(dst[:1], 1000, 5, 0)
	testing.expect_value(t, undersized, HTTP3_Error.Destination_Undersized)

	size, _ := hpack.integer_encode(dst[:], MAX_VARINT + 1, 8, 0)
	_, consumed, above := integer_decode(dst[:size], 8, MAX_VARINT, MAX_INTEGER_OCTETS)
	testing.expect(t, above == .Limit_Exceeded && consumed == 0)
	overlong := [11]u8{0xff, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f}
	_, _, overflow := integer_decode(overlong[:], 8, MAX_VARINT, MAX_INTEGER_OCTETS)
	testing.expect_value(t, overflow, HTTP3_Error.Integer_Overflow)

	_, _, wide := integer_decode(dst[:1], 8, MAX_VARINT + 1, MAX_INTEGER_OCTETS)
	testing.expect_value(t, wide, HTTP3_Error.Invalid_Config)
	_, _, octets := integer_decode(dst[:1], 8, MAX_VARINT, MAX_INTEGER_OCTETS + 1)
	testing.expect_value(t, octets, HTTP3_Error.Invalid_Config)
	value, _, many := integer_decode({0x05}, 8, MAX_VARINT, MAX_INTEGER_OCTETS)
	testing.expect(t, many == nil && value == 5)
}

QPACK_FUZZ_ROUNDS :: 40_000

@(test)
qpack_decoders_survive_mutated_and_random_input :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()

	state := u64(0x2545f4914f6cdd1d)
	names := [?]string{":path", ":authority", "content-type", "x-custom", "cookie", "accept-encoding", "x-a"}
	values := [?]string{"/", "/index.html", "www.example.com", "text/html", "a=b", "gzip, br", "0123456789abcdef", ""}

	scratch: [256]u8
	stream: [256]u8
	mutated: [320]u8
	accepted_sections, accepted_instructions := 0, 0

	for round in 0 ..< QPACK_FUZZ_ROUNDS {
		enc: Encoder
		dec, peer: Decoder
		ee, de, pe: [8]Entry
		es, ds, ps: [512]u8
		er: [8]Section_Ref
		db, pb: [4]Blocked_Stream
		testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 220, 4) == nil)
		testing.expect(t, decoder_init(&peer, pe[:], ps[:], pb[:], 220, nil, DEFAULT_LIMITS) == nil)

		used := 0
		n, error := encoder_set_capacity(&enc, stream[used:], 220)
		testing.expect_value(t, error, nil)
		used += n

		for _ in 0 ..< int(fuzz_next(&state) % 4) {
			name := names[fuzz_next(&state) % u64(len(names))]
			value := values[fuzz_next(&state) % u64(len(values))]
			n, error = encoder_insert(&enc, stream[used:], scratch[:], name, value)
			if error == nil {
				used += n
			}
		}
		testing.expect(t, qpack_feed(&dec.table, stream[:used], scratch[:], dec.limits) == nil)

		fields: [6]Field
		count := int(fuzz_next(&state) % u64(len(fields) + 1))
		for i in 0 ..< count {
			fields[i] = {
				name          = names[fuzz_next(&state) % u64(len(names))],
				value         = values[fuzz_next(&state) % u64(len(values))],
				never_indexed = fuzz_next(&state) % 8 == 0,
			}
		}
		section: [256]u8
		size, encoded := block_encode(&enc, u64(round % 4), section[:], fields[:count])
		testing.expect_value(t, encoded, nil)

		wire := fuzz_mutate(&state, section[:size], mutated[:])
		decoded_fields: [8]Field
		storage: [192]u8
		got, stored, consumed, _, decoded, _ := block_decode(
			&dec,
			u64(round % 4),
			wire,
			decoded_fields[:],
			storage[:],
			fuzz_next(&state) % 8 != 0,
		)

		if decoded == nil {
			accepted_sections += 1
			testing.expect(t, consumed == len(wire), "a section was accepted without being consumed")
			testing.expect(t, got <= len(decoded_fields) && stored <= len(storage), "outside the supplied buffers")
		} else {
			testing.expect_value(t, consumed, 0)
		}

		instructions := fuzz_mutate(&state, stream[:used], mutated[:])
		rest := instructions
		for len(rest) > 0 {
			taken, applied, _ := encoder_stream_decode(&peer.table, rest, scratch[:], peer.limits, true)
			testing.expect(t, taken >= 0 && taken <= len(rest), "consumed outside the instruction")
			if applied != nil || taken == 0 {
				break
			}
			accepted_instructions += 1
			rest = rest[taken:]
		}

		ack: [16]u8
		ack_size, _ := ack_encode(ack[:], u64(round % 4))
		if round % 3 == 1 {
			ack_size, _ = increment_encode(ack[:], 1 + fuzz_next(&state) % 4)
		} else if round % 3 == 2 {
			ack_size, _ = cancel_encode(ack[:], u64(round % 4))
		}
		feedback := fuzz_mutate(&state, ack[:ack_size], mutated[:])
		taken, applied, _ := decoder_instruction(&enc, feedback, true)
		testing.expect(t, taken >= 0 && taken <= len(feedback), "consumed outside the instruction")
		testing.expect(t, applied == nil || taken == 0, "an error that consumed input")
	}

	testing.expectf(
		t,
		accepted_sections > QPACK_FUZZ_ROUNDS / 10 && accepted_instructions > QPACK_FUZZ_ROUNDS / 10,
		"the mutations should keep some input valid: %d sections, %d instructions",
		accepted_sections,
		accepted_instructions,
	)
}

@(test)
qpack_section_acknowledgments_follow_section_order_after_slot_reuse :: proc(t: ^testing.T) {
	enc: Encoder
	entries: [128]Entry
	storage: [4096]u8
	refs: [4]Section_Ref
	assert(encoder_init(&enc, entries[:], storage[:], refs[:], 4096, 4, DEFAULT_LIMITS) == nil)
	wire: [4096]u8
	scratch: [4096]u8
	block: [1024]u8
	ack: [16]u8
	_, e := encoder_set_capacity(&enc, wire[:], 4096)
	assert(e == nil)
	names := []string{"x-first", "x-second", "x-final"}
	statuses := []string{"103", "103", "200"}

	for i in 0 ..< 3 {
		_, e = encoder_insert(&enc, wire[:], scratch[:], names[i], "value")
		assert(e == nil)
		fields := []Field{{":status", statuses[i], false}, {names[i], "value", false}}
		_, e, _ = headers_encode(&enc, 0, block[:], fields, .Response)
		assert(e == nil)

		if i == 1 {
			ack_n, ack_error := ack_encode(ack[:], 0)
			assert(ack_error == nil)
			_, ack_error, _ = decoder_instruction(&enc, ack[:ack_n], true)
			assert(ack_error == nil)
			testing.expect_value(t, enc.known_received, 1)
		}
	}

	n, e2 := ack_encode(ack[:], 0)
	assert(e2 == nil)
	_, e2, _ = decoder_instruction(&enc, ack[:n], true)
	assert(e2 == nil)
	testing.expect_value(t, enc.known_received, 2)
	live := 0

	for ref in refs {
		if ref.used {
			live += 1
			testing.expect_value(t, ref.required_insert, 3)
		}
	}

	testing.expect_value(t, live, 1)
	testing.expect(t, !entry_evictable(2, enc.known_received, refs[:]), "third section lost its table pin")
	_, e2, _ = decoder_instruction(&enc, ack[:n], true)
	assert(e2 == nil)
	testing.expect_value(t, enc.known_received, 3)

	for ref in refs {
		testing.expect(t, !ref.used)
	}
}

@(test)
qpack_transport_negotiation_blocking_feedback_and_cancellation :: proc(t: ^testing.T) {
	sender, receiver: Qpack_Transport
	enc, unused_encoder: Encoder
	dec, unused_decoder: Decoder
	testing.expect_value(
		t,
		qpack_transport_init(&sender, &enc, &unused_decoder, {table_capacity = 256, blocked_streams = 2}),
		nil,
	)
	defer qpack_transport_destroy(&sender)
	testing.expect_value(
		t,
		qpack_transport_init(&receiver, &unused_encoder, &dec, {table_capacity = 4096, blocked_streams = 2}),
		nil,
	)
	defer qpack_transport_destroy(&receiver)
	instructions, feedback: Out_Stream
	defer out_release(&sender, &instructions)
	defer out_release(&receiver, &feedback)
	testing.expect_value(
		t,
		test_error(qpack_peer_settings(&sender, &enc, &instructions, {qpack_max_table = 4096, qpack_blocked_streams = 2})),
		nil,
	)
	fields := []Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "fixture.invalid", false},
		{":path", "/", false},
		{"x-repeat", "same-value", false},
		{"authorization", "Bearer synthetic", false},
		{"cookie", "session=synthetic", false},
	}

	testing.expect_value(t, qpack_prepare_fields(&sender, &enc, &instructions, fields), nil)
	testing.expect(t, fields[5].never_indexed && fields[6].never_indexed)
	_, _, secret, _ := table_find(&enc.table, "authorization", "Bearer synthetic")
	testing.expect(t, !secret)
	block: [1024]u8
	n, e, _ := headers_encode(&enc, 0, block[:], fields, .Request)
	testing.expect_value(t, e, nil)
	decoded: [16]Field
	storage: [1024]u8
	_, _, _, _, blocked, _ := headers_decode(&dec, 0, block[:n], decoded[:], storage[:], .Request, true)
	testing.expect_value(t, blocked, HTTP3_Error.Blocked)
	for b in out_waiting(&instructions, OUT_MOST) {
		fragment := [1]u8{b}
		used, feed_error, _ := qpack_feed_encoder(&receiver, &dec, &feedback, fragment[:])
		testing.expect(t, feed_error == nil && used == 1)
	}

	count, _, _, ack, decoded_error, _ := headers_decode(&dec, 0, block[:n], decoded[:], storage[:], .Request, true)
	testing.expect(t, decoded_error == nil && count == len(fields) && ack)
	testing.expect_value(t, qpack_ack_section(&receiver, &feedback, 0), nil)
	_, e, _ = qpack_feed_decoder(&sender, &enc, out_waiting(&feedback, OUT_MOST))
	testing.expect_value(t, e, nil)

	for ref in enc.outstanding {
		testing.expect(t, !ref.used)
	}

	testing.expect_value(t, enc.known_received, enc.table.insert_count)
	_, e, _ = headers_encode(&enc, 4, block[:], fields, .Request)
	testing.expect_value(t, e, nil)
	feedback.n = 0
	feedback.sent = 0
	testing.expect_value(t, qpack_cancel_section(&receiver, &dec, &feedback, 4), nil)
	_, e, _ = qpack_feed_decoder(&sender, &enc, out_waiting(&feedback, OUT_MOST))
	testing.expect_value(t, e, nil)

	for ref in enc.outstanding {
		testing.expect(t, !ref.used)
	}
}

@(test)
qpack_transport_peer_maximum_is_distinct_from_local_encoder_budget :: proc(t: ^testing.T) {
	sender, receiver: Qpack_Transport
	enc, unused_enc: Encoder
	dec, unused_dec: Decoder
	assert(qpack_transport_init(&sender, &enc, &unused_dec, {table_capacity = 128, blocked_streams = 1}) == nil)
	defer qpack_transport_destroy(&sender)
	assert(
		qpack_transport_init(&receiver, &unused_enc, &dec, {table_capacity = 4096, blocked_streams = 1}) == nil,
	)
	defer qpack_transport_destroy(&receiver)
	instructions, feedback: Out_Stream
	defer out_release(&sender, &instructions)
	defer out_release(&receiver, &feedback)
	assert(
		test_error(qpack_peer_settings(&sender, &enc, &instructions, {qpack_max_table = 4096, qpack_blocked_streams = 1})) ==
		nil,
	)

	for i in 0 ..< 12 {
		value := fmt.tprintf("value-%d", i)
		fields := []Field{{"x-repeat", value, false}}
		assert(qpack_prepare_fields(&sender, &enc, &instructions, fields) == nil)
		_, e, _ := qpack_feed_encoder(&receiver, &dec, &feedback, out_waiting(&instructions, OUT_MOST))
		assert(e == nil)
		instructions.n = 0
		instructions.sent = 0
		_, e, _ = qpack_feed_decoder(&sender, &enc, out_waiting(&feedback, OUT_MOST))
		assert(e == nil)
		feedback.n = 0
		feedback.sent = 0
	}

	testing.expect(t, enc.table.insert_count >= 12 && enc.table.capacity == 128 && enc.peer_max_capacity == 4096)
	fields := []Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example", false},
		{":path", "/", false},
		{"x-repeat", "value-11", false},
	}

	wire: [512]u8
	n, e, _ := headers_encode(&enc, 0, wire[:], fields, .Request)
	testing.expect_value(t, e, nil)
	result: [8]Field
	strings: [512]u8
	count, _, _, ack, decode_error, _ := headers_decode(&dec, 0, wire[:n], result[:], strings[:], .Request, true)
	testing.expect(t, decode_error == nil && ack && count == 5)

	if count == 5 {
		testing.expect_value(t, result[4].value, "value-11")
	}
}

@(test)
qpack_transport_feedback_backpressure_preserves_unconsumed_bytes :: proc(t: ^testing.T) {
	q: Qpack_Transport
	enc: Encoder
	dec: Decoder
	assert(qpack_transport_init(&q, &enc, &dec, {table_capacity = 4096, blocked_streams = 1}) == nil)
	defer qpack_transport_destroy(&q)
	feedback: Out_Stream
	defer out_release(&q, &feedback)
	out_fill(&q, &feedback)
	instruction := [1]u8{0x20}
	used, e, _ := qpack_feed_encoder(&q, &dec, &feedback, instruction[:])
	testing.expect(t, e == nil && used == 0 && len(q.encoder_input) == 0)
	feedback.sent = feedback.n
	used, e, _ = qpack_feed_encoder(&q, &dec, &feedback, instruction[:])
	testing.expect(t, e == nil && used == 1 && len(q.encoder_input) == 0)
}

@(test)
h3_a_control_buffer_takes_a_block_only_while_more_waits :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	q := Qpack_Transport { allocator = mem.tracking_allocator(&track) }
	out: Out_Stream

	for i in 0 ..< OUT_SMALL {
		out.small[i] = u8(i)
	}

	out.n = OUT_SMALL - 16
	testing.expect(t, qpack_out_room(&q, &out, 16) && out.block == nil, "16 octets fit beside what waits")
	testing.expect(t, qpack_out_room(&q, &out, 17) && len(out.block) == OUT_MOST)
	testing.expect(t, !qpack_out_room(&q, &out, OUT_MOST - out.n + 1), "a block has an end")
	testing.expect(t, qpack_out_room(&q, &out, OUT_MOST - out.n))
	waiting := out_waiting(&out, OUT_MOST)
	testing.expect_value(t, len(waiting), OUT_SMALL - 16)

	for octet, i in waiting {
		testing.expect_value(t, octet, u8(i))
	}

	out_advance(&q, &out, 10)
	testing.expect(t, out.block != nil && out_waiting(&out, 1)[0] == 10, "the rest still waits")
	testing.expect(t, qpack_out_room(&q, &out, OUT_MOST - len(waiting) + 10) && out_waiting(&out, 1)[0] == 10)
	out_advance(&q, &out, out.n)
	testing.expect(t, out.block == nil && out.n == 0 && out.sent == 0 && out.opened)
	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect(t, !qpack_out_room(&q, &out, OUT_MOST + 1) && out.block == nil)
	q.allocator = {procedure = proc(_: rawptr, _: mem.Allocator_Mode, _, _: int, _: rawptr, _: int, _ := #caller_location) -> ([]byte, mem.Allocator_Error) {
		return nil, .Out_Of_Memory
	}}
	testing.expect(t, !qpack_out_room(&q, &out, OUT_SMALL + 1), "there is no memory for a block")
	testing.expect(t, qpack_out_room(&q, &out, OUT_SMALL), "the small part is always there")
}

@(test)
h3_a_burst_of_section_acknowledgements_waits_for_no_round_trip :: proc(t: ^testing.T) {
	q: Qpack_Transport
	enc: Encoder
	dec: Decoder
	assert(qpack_transport_init(&q, &enc, &dec, {table_capacity = 4096, blocked_streams = 1}) == nil)
	defer qpack_transport_destroy(&q)
	out: Out_Stream
	defer out_release(&q, &out)

	for i in 0 ..< u64(MAX_REQUEST_STREAMS) {
		if !testing.expect_value(t, qpack_ack_section(&q, &out, 4 * i), nil) {
			break
		}
	}

	testing.expect_value(t, q.stats.section_acks, MAX_REQUEST_STREAMS)
}

@(test)
h3_the_longest_settings_fit_a_control_buffer :: proc(t: ^testing.T) {
	settings := [?]Setting {
		{SETTING_QPACK_MAX_TABLE_CAPACITY, MAX_VARINT},
		{SETTING_QPACK_BLOCKED_STREAMS, MAX_VARINT},
		{SETTING_MAX_FIELD_SECTION_SIZE, MAX_VARINT},
		{SETTING_ENABLE_CONNECT_PROTOCOL, 1},
	}
	out: Out_Stream
	n, e, _ := encode_control(out.small[:], settings[:])
	testing.expect_value(t, e, nil)
	out.n = n
	state := Goaway_State { pending = true, pending_id = GOAWAY_SERVER_MAX }
	testing.expect(t, goaway_write_pending(&state, .Server, &out) && !state.pending, "a GOAWAY fits behind them")
}

@(test)
qpack_set_capacity_instructions_take_no_field_scratch :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	context.allocator = mem.tracking_allocator(&track)

	q: Qpack_Transport
	enc: Encoder
	dec: Decoder
	assert(qpack_transport_init(&q, &enc, &dec, {table_capacity = 4096, blocked_streams = 1}) == nil)
	defer qpack_transport_destroy(&q)
	feedback: Out_Stream
	before := track.total_memory_allocated
	ROUNDS :: 64
	instruction := [1]u8{0x20}

	for _ in 0 ..< ROUNDS {
		used, e, _ := qpack_feed_encoder(&q, &dec, &feedback, instruction[:])
		testing.expect(t, e == nil && used == 1 && len(q.encoder_input) == 0)
		testing.expect(t, q.scratch == nil)
	}

	spent := int(track.total_memory_allocated - before)
	testing.expectf(
		t,
		spent < q.pending_limit,
		"%d instructions that stage no field allocated %d bytes, a scratch is %d",
		ROUNDS,
		spent,
		q.pending_limit,
	)

	capacity := [?]u8{0x3f, 0xe1, 0x1f}
	used, e, _ := qpack_feed_encoder(&q, &dec, &feedback, capacity[:])
	testing.expect(t, e == nil && used == len(capacity) && dec.table.capacity == 4096)
	testing.expect(t, int(track.total_memory_allocated - before) < q.pending_limit)

	insert := [?]u8{0x41, 'a', 0x01, 'b'}
	before = track.total_memory_allocated
	used, e, _ = qpack_feed_encoder(&q, &dec, &feedback, insert[:])
	testing.expect(t, e == nil && used == len(insert) && dec.table.insert_count == 1)
	testing.expect(t, int(track.total_memory_allocated - before) >= q.pending_limit)
	testing.expect(t, q.scratch == nil, "the scratch an insert staged its field in is wiped and given back")
}

@(test)
h3_qpack_encoder_takes_the_configured_field_count :: proc(t: ^testing.T) {
	FIELDS :: 200
	q: Qpack_Transport
	enc: Encoder
	dec: Decoder
	assert(qpack_transport_init(&q, &enc, &dec, {table_capacity = 4096}, 8192, 0, FIELDS) == nil)
	defer qpack_transport_destroy(&q)
	fields: [FIELDS + 1]Field

	for &field in fields {
		field = {"x-n", "v", false}
	}

	wire := make([]u8, 16 * 1024)
	defer delete(wire)
	_, encoded := block_encode(&enc, 0, wire, fields[:FIELDS])
	testing.expect_value(t, encoded, nil)
	_, encoded = block_encode(&enc, 0, wire, fields[:])
	testing.expect_value(t, encoded, Error(.Limit_Exceeded))
	instructions := new(Out_Stream)
	defer free(instructions)
	defer out_release(&q, instructions)
	testing.expect_value(t, test_error(qpack_peer_settings(&q, &enc, instructions, {qpack_max_table = 4096, qpack_blocked_streams = 2})), nil)
	_, encoded = block_encode(&enc, 4, wire, fields[:FIELDS])
	testing.expect_value(t, encoded, nil)
	_, encoded = block_encode(&enc, 4, wire, fields[:])
	testing.expect_value(t, encoded, Error(.Limit_Exceeded))
}

@(test)
h3_qpack_peer_settings_above_local_ceilings :: proc(t: ^testing.T) {
	sender: Qpack_Transport
	enc: Encoder
	unused: Decoder
	assert(qpack_transport_init(&sender, &enc, &unused, {table_capacity = 256, blocked_streams = 2}) == nil)
	defer qpack_transport_destroy(&sender)
	instructions: Out_Stream
	defer out_release(&sender, &instructions)
	peer := Peer_Settings {
		qpack_max_table       = u64(MAX_TABLE_CAPACITY) * 4,
		qpack_blocked_streams = u32(MAX_BLOCKED_STREAMS),
	}

	testing.expect_value(t, test_error(qpack_peer_settings(&sender, &enc, &instructions, peer)), nil)
	testing.expect_value(t, enc.peer_max_capacity, u64(MAX_TABLE_CAPACITY) * 4)
	fields := []Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.com", false},
		{":path", "/", false},
		{"x-repeat", "same-value", false},
	}
	testing.expect_value(t, qpack_prepare_fields(&sender, &enc, &instructions, fields), nil)
	block: [256]u8
	_, e, _ := headers_encode(&enc, 0, block[:], fields, .Request)
	testing.expect_value(t, e, nil)

	wide_sender: Qpack_Transport
	wide_enc: Encoder
	wide_unused: Decoder
	assert(qpack_transport_init(&wide_sender, &wide_enc, &wide_unused, {table_capacity = 256, blocked_streams = 2}) == nil)
	defer qpack_transport_destroy(&wide_sender)
	wide_instructions: Out_Stream
	defer out_release(&wide_sender, &wide_instructions)
	peer.qpack_max_table = u64(1) << 40
	testing.expect_value(t, test_error(qpack_peer_settings(&wide_sender, &wide_enc, &wide_instructions, peer)), nil)
	testing.expect_value(t, wide_enc.peer_max_capacity, u64(1) << 40)
	testing.expect_value(t, qpack_prepare_fields(&wide_sender, &wide_enc, &wide_instructions, fields), nil)
	_, e, _ = headers_encode(&wide_enc, 0, block[:], fields, .Request)
	testing.expect_value(t, e, nil)
}

@(test)
h3_string_entry_points_validate_limits :: proc(t: ^testing.T) {
	bad := DEFAULT_LIMITS
	bad.max_string_bytes = 0
	dst: [32]u8
	wire := [?]u8{0x01, 'a'}

	_, size_error := string_size("a", 7, false, bad)
	testing.expect_value(t, size_error, HTTP3_Error.Invalid_Config)
	_, encode_error := string_encode(dst[:], "a", 7, 0, false, bad)
	testing.expect_value(t, encode_error, HTTP3_Error.Invalid_Config)
	_, _, measure_error := string_measure(wire[:], 7, bad)
	testing.expect_value(t, measure_error, HTTP3_Error.Invalid_Config)
	_, _, decode_error := string_decode(dst[:], wire[:], 7, bad)
	testing.expect_value(t, decode_error, HTTP3_Error.Invalid_Config)
	_, _, _, _, parse_error := string_parse(wire[:], 7, bad)
	testing.expect_value(t, parse_error, HTTP3_Error.Invalid_Config)

	value, consumed, ok := string_decode(dst[:], wire[:], 7, DEFAULT_LIMITS)
	testing.expect(t, ok == nil && value == "a" && consumed == 2)
}

codec_hex :: proc(text: string, dst: []u8) -> []u8 {
	decoded, ok := hex.decode_into_buffer(transmute([]u8)text, dst)
	assert(ok)

	return decoded
}

codec_guard :: proc() -> mem.Allocator {
	return mem.panic_allocator()
}

@(test)
h3_qpack_encoder_stream_takes_inserts_up_to_the_configured_field_bytes :: proc(t: ^testing.T) {
	FIELD :: 48 * 1024
	q: Qpack_Transport
	enc: Encoder
	dec: Decoder
	assert(qpack_transport_init(&q, &enc, &dec, {table_capacity = 128 * 1024}, 128 * 1024, FIELD) == nil)
	defer qpack_transport_destroy(&q)
	wire := make([]u8, FIELD + 64)
	defer delete(wire)
	at := 0
	n, _ := integer_encode(wire[at:], 128 * 1024, 5, 0x20)
	at += n
	n, _ = integer_encode(wire[at:], 5, 5, 0x40)
	at += n
	at += copy(wire[at:], "x-big")
	n, _ = integer_encode(wire[at:], FIELD, 7, 0x00)
	at += n

	for i in 0 ..< FIELD {
		wire[at + i] = 'v'
	}

	at += FIELD
	feedback := new(Out_Stream)
	defer free(feedback)
	defer out_release(&q, feedback)
	taken := 0

	for taken < at {
		feedback.n, feedback.sent = 0, 0
		used, e, _ := qpack_feed_encoder(&q, &dec, feedback, wire[taken:min(at, taken + 4096)])
		testing.expectf(t, e == nil, "fed %d of %d: %v", taken, at, e)

		if e != nil || used == 0 {
			return
		}

		taken += used
	}

	feedback.n, feedback.sent = 0, 0
	_, e, _ := qpack_feed_encoder(&q, &dec, feedback, nil)
	testing.expect(t, e == nil)
	testing.expect_value(t, dec.table.insert_count, 1)
}

@(test)
qpack_invalid_references_name_their_error :: proc(t: ^testing.T) {
	entries: [8]Entry
	storage: [256]u8
	blocked: [1]Blocked_Stream
	dec: Decoder
	testing.expect(t, decoder_init(&dec, entries[:], storage[:], blocked[:], 220, nil, DEFAULT_LIMITS) == nil)
	scratch: [256]u8
	raw: [16]u8
	testing.expect(t, qpack_feed(&dec.table, codec_hex("3fbd01", raw[:]), scratch[:], dec.limits) == nil)

	for _ in 0 ..< 7 {
		testing.expect(t, qpack_feed(&dec.table, []u8{0x41, 'a', 0x01, 'b'}, scratch[:], dec.limits) == nil)
	}

	testing.expect(t, dec.table.insert_count == 7 && dec.table.live == 6)
	sections := [?]string {
		"0800" + "86",
		"0300" + "10",
		"0381" + "12",
		"0300" + "82",
		"0802" + "80",
		"0382",
		"0887",
	}
	fields: [4]Field
	field_storage: [64]u8

	for hex in sections {
		before := table_state(&dec.table)
		section := codec_hex(hex, raw[:])
		_, _, _, _, decoded, scope := block_decode(&dec, 4, section, fields[:], field_storage[:], true)
		testing.expectf(t, error_code(decoded, scope) == .Qpack_Decompression_Failed && scope == .Connection, "section %s: %v %v", hex, decoded, scope)
		testing.expectf(t, table_state(&dec.table) == before, "section %s changed the table", hex)
	}

	long: [208]u8
	long[0], long[1], long[2], long[3], long[4] = 0x41, 'a', 0x7f, 0x49, 'v'
	instructions := [?][]u8 {
		{0xff, 0x24, 0x01, 'b'},
		{0x86, 0x01, 'b'},
		{0x06},
		long[:],
	}

	for instruction, i in instructions {
		before := table_state(&dec.table)
		_, streamed, scope := encoder_stream_decode(&dec.table, instruction, scratch[:], dec.limits, true)
		testing.expectf(t, error_code(streamed, scope) == .Qpack_Encoder_Stream_Error && scope == .Connection, "instruction %d: %v %v", i, streamed, scope)
		testing.expectf(t, table_state(&dec.table) == before, "instruction %d changed the table", i)
	}

	enc: Encoder
	ee: [8]Entry
	es: [256]u8
	refs: [4]Section_Ref
	testing.expect(t, encoder_init(&enc, ee[:], es[:], refs[:], 220, 1, DEFAULT_LIMITS) == nil)
	inst: [32]u8
	n, set := encoder_set_capacity(&enc, inst[:], 220)
	testing.expect(t, set == nil && n > 0)
	n, set = encoder_insert(&enc, inst[:], scratch[:], "a", "b")
	testing.expect(t, set == nil && n > 0)
	_, increment, scope := decoder_instruction(&enc, []u8{0x02}, true)
	testing.expectf(t, error_code(increment, scope) == .Qpack_Decoder_Stream_Error && enc.known_received == 0, "increment past the inserts: %v %v", increment, scope)
	_, increment, scope = decoder_instruction(&enc, []u8{0x01}, true)
	testing.expect(t, increment == nil && enc.known_received == 1)
}

table_state :: proc(table: ^Table) -> [6]u64 {
	return {table.insert_count, u64(table.live), u64(table.size), u64(table.capacity), u64(table.oldest), u64(table.used)}
}

Qifs_Run :: struct {
	name:     string,
	wire:     []u8,
	capacity: u32,
	blocked:  int,
}

QIFS_DIR :: "../../../tests/testdata/qpack/qifs/"

qifs_lists :: proc(text: string) -> [dynamic][dynamic]Field {
	lists: [dynamic][dynamic]Field
	current: [dynamic]Field
	rest := text

	for line in strings.split_lines_iterator(&rest) {
		if strings.has_prefix(line, "#") {
			continue
		}

		if len(line) == 0 {
			if len(current) > 0 {
				append(&lists, current)
				current = nil
			}

			continue
		}

		tab := strings.index_byte(line, '\t')
		assert(tab > 0)
		append(&current, Field{line[:tab], line[tab + 1:], false})
	}

	if len(current) > 0 {
		append(&lists, current)
	}

	return lists
}

qifs_big_endian :: proc(src: []u8) -> u64 {
	value: u64

	for octet in src {
		value = value << 8 | u64(octet)
	}

	return value
}

qifs_decode :: proc(t: ^testing.T, run: Qifs_Run, lists: [][dynamic]Field) {
	entries := make([]Entry, run.capacity / 32 + 1)
	defer delete(entries)
	storage := make([]u8, max(run.capacity, 1))
	defer delete(storage)
	blocked := make([]Blocked_Stream, run.blocked)
	defer delete(blocked)
	limits := DEFAULT_LIMITS
	limits.max_blocked_streams = max(limits.max_blocked_streams, run.blocked)
	dec: Decoder

	if !testing.expectf(t, decoder_init(&dec, entries, storage, blocked, run.capacity, nil, limits) == nil, "%s: decoder", run.name) {
		return
	}

	Pending :: struct {
		id:      u64,
		section: []u8,
	}
	pending: [dynamic]Pending
	defer delete(pending)
	instructions: [dynamic]u8
	defer delete(instructions)
	scratch := make([]u8, 32 * 1024)
	defer delete(scratch)
	fields: [128]Field
	field_storage := make([]u8, 64 * 1024)
	defer delete(field_storage)
	decoded := 0

	attempt :: proc(t: ^testing.T, run: Qifs_Run, dec: ^Decoder, lists: [][dynamic]Field, fields: []Field, field_storage: []u8, id: u64, section: []u8, decoded: ^int) -> bool {
		count, _, consumed, _, error, _ := block_decode(dec, id, section, fields, field_storage, true)

		if error == .Blocked {
			return false
		}

		decoded^ += 1

		if !testing.expectf(t, error == nil && consumed == len(section), "%s: stream %d: %v", run.name, id, error) {
			return true
		}

		if !testing.expectf(t, id >= 1 && int(id) <= len(lists), "%s: stream %d past the %d header lists", run.name, id, len(lists)) {
			return true
		}

		want := lists[id - 1][:]

		if !testing.expectf(t, count == len(want), "%s: stream %d: %d fields, want %d", run.name, id, count, len(want)) {
			return true
		}

		for field, i in fields[:count] {
			testing.expectf(
				t,
				field.name == want[i].name && field.value == want[i].value,
				"%s: stream %d field %d: %q: %q, want %q: %q",
				run.name,
				id,
				i,
				field.name,
				field.value,
				want[i].name,
				want[i].value,
			)
		}

		return true
	}

	if run.capacity > 0 {
		set: [8]u8
		n, encoded := integer_encode(set[:], u64(run.capacity), 5, 0x20)
		assert(encoded == nil)
		testing.expect(t, qpack_feed(&dec.table, set[:n], scratch, dec.limits) == nil)
	}

	wire := run.wire

	for len(wire) > 0 {
		if !testing.expectf(t, len(wire) >= 12, "%s: %d octets after the last record", run.name, len(wire)) {
			return
		}

		id := qifs_big_endian(wire[:8])
		length := int(qifs_big_endian(wire[8:12]))

		if !testing.expectf(t, len(wire) - 12 >= length, "%s: record of %d octets cut short", run.name, length) {
			return
		}

		data := wire[12:12 + length]
		wire = wire[12 + length:]

		if id != 0 {
			if !attempt(t, run, &dec, lists, fields[:], field_storage, id, data, &decoded) {
				testing.expectf(t, run.blocked > 0, "%s: stream %d blocked with no blocked streams allowed", run.name, id)
				append(&pending, Pending{id, data})
			}

			continue
		}

		append(&instructions, ..data)
		used := 0

		for used < len(instructions) {
			n, error, _ := encoder_stream_decode(&dec.table, instructions[used:], scratch, dec.limits, false)

			if error == .Need_Input {
				break
			}

			if !testing.expectf(t, error == nil && n > 0, "%s: encoder stream: %v", run.name, error) {
				return
			}

			used += n
		}

		remove_range(&instructions, 0, used)

		for i := 0; i < len(pending); {
			if attempt(t, run, &dec, lists, fields[:], field_storage, pending[i].id, pending[i].section, &decoded) {
				ordered_remove(&pending, i)
			} else {
				i += 1
			}
		}
	}

	testing.expectf(t, len(pending) == 0 && len(instructions) == 0, "%s: %d sections still blocked, %d encoder octets left", run.name, len(pending), len(instructions))
	testing.expectf(t, decoded == len(lists), "%s: %d sections decoded, want %d", run.name, decoded, len(lists))
}

@(test)
qpack_decodes_the_qifs_corpus :: proc(t: ^testing.T) {
	lists := qifs_lists(#load(QIFS_DIR + "netbsd.qif", string))
	defer {
		for list in lists {
			delete(list)
		}

		delete(lists)
	}
	testing.expect(t, len(lists) > 0)
	runs := [?]Qifs_Run {
		{"f5.netbsd.out.256.0.0", #load(QIFS_DIR + "f5.netbsd.out.256.0.0"), 256, 0},
		{"f5.netbsd.out.4096.100.0", #load(QIFS_DIR + "f5.netbsd.out.4096.100.0"), 4096, 100},
		{"f5.netbsd.out.4096.100.1", #load(QIFS_DIR + "f5.netbsd.out.4096.100.1"), 4096, 100},
		{"ls-qpack.netbsd.out.0.0.0", #load(QIFS_DIR + "ls-qpack.netbsd.out.0.0.0"), 0, 0},
		{"ls-qpack.netbsd.out.256.0.0", #load(QIFS_DIR + "ls-qpack.netbsd.out.256.0.0"), 256, 0},
		{"ls-qpack.netbsd.out.4096.100.0", #load(QIFS_DIR + "ls-qpack.netbsd.out.4096.100.0"), 4096, 100},
		{"ls-qpack.netbsd.out.4096.100.1", #load(QIFS_DIR + "ls-qpack.netbsd.out.4096.100.1"), 4096, 100},
		{"nghttp3.netbsd.out.0.0.0", #load(QIFS_DIR + "nghttp3.netbsd.out.0.0.0"), 0, 0},
		{"nghttp3.netbsd.out.256.0.0", #load(QIFS_DIR + "nghttp3.netbsd.out.256.0.0"), 256, 0},
		{"nghttp3.netbsd.out.4096.100.0", #load(QIFS_DIR + "nghttp3.netbsd.out.4096.100.0"), 4096, 100},
		{"nghttp3.netbsd.out.4096.100.1", #load(QIFS_DIR + "nghttp3.netbsd.out.4096.100.1"), 4096, 100},
		{"proxygen.netbsd.out.256.0.0", #load(QIFS_DIR + "proxygen.netbsd.out.256.0.0"), 256, 0},
		{"proxygen.netbsd.out.4096.100.0", #load(QIFS_DIR + "proxygen.netbsd.out.4096.100.0"), 4096, 100},
		{"proxygen.netbsd.out.4096.100.1", #load(QIFS_DIR + "proxygen.netbsd.out.4096.100.1"), 4096, 100},
		{"qthingey.netbsd.out.0.0.0", #load(QIFS_DIR + "qthingey.netbsd.out.0.0.0"), 0, 0},
		{"qthingey.netbsd.out.256.0.0", #load(QIFS_DIR + "qthingey.netbsd.out.256.0.0"), 256, 0},
		{"qthingey.netbsd.out.4096.100.0", #load(QIFS_DIR + "qthingey.netbsd.out.4096.100.0"), 4096, 100},
		{"qthingey.netbsd.out.4096.100.1", #load(QIFS_DIR + "qthingey.netbsd.out.4096.100.1"), 4096, 100},
		{"quinn.netbsd.out.0.0.0", #load(QIFS_DIR + "quinn.netbsd.out.0.0.0"), 0, 0},
		{"quinn.netbsd.out.256.0.0", #load(QIFS_DIR + "quinn.netbsd.out.256.0.0"), 256, 0},
		{"quinn.netbsd.out.4096.100.0", #load(QIFS_DIR + "quinn.netbsd.out.4096.100.0"), 4096, 100},
		{"quinn.netbsd.out.4096.100.1", #load(QIFS_DIR + "quinn.netbsd.out.4096.100.1"), 4096, 100},
	}

	for run in runs {
		qifs_decode(t, run, lists[:])
	}
}

@(test)
string_decode_measured_writes_the_measured_string :: proc(t: ^testing.T) {
	wire: [32]u8
	size, encoded := string_encode(wire[:], "www.example.com", 7, 0, true, DEFAULT_LIMITS)
	testing.expect(t, encoded == nil)
	plain, measured_n, measured := string_measure_valid(wire[:size], 7, DEFAULT_LIMITS)
	testing.expect(t, measured == nil && measured_n == size && plain == 15)
	back: [32]u8
	value, consumed, decoded := string_decode_measured(back[:plain], wire[:size], 7, DEFAULT_LIMITS)
	testing.expect(t, decoded == nil && consumed == size && value == "www.example.com")

	size, encoded = string_encode(wire[:], "plain", 7, 0, false, DEFAULT_LIMITS)
	testing.expect(t, encoded == nil)
	value, consumed, decoded = string_decode_measured(back[:5], wire[:size], 7, DEFAULT_LIMITS)
	testing.expect(t, decoded == nil && value == "plain")
	short: [4]u8
	_, _, decoded = string_decode_measured(short[:], wire[:size], 7, DEFAULT_LIMITS)
	testing.expect_value(t, decoded, Error(.Destination_Undersized))
	testing.expect(t, short == {}, "nothing written")
}

@(test)
qpack_transport_keeps_input_only_while_an_instruction_straddles :: proc(t: ^testing.T) {
	q: Qpack_Transport
	enc: Encoder
	dec: Decoder
	assert(qpack_transport_init(&q, &enc, &dec, {}) == nil)
	defer qpack_transport_destroy(&q)
	testing.expect(t, q.scratch == nil, "no scratch at init")
	testing.expect_value(t, cap(q.encoder_input), 0)
	testing.expect_value(t, cap(q.decoder_input), 0)

	_, e, _ := qpack_feed_decoder(&q, &enc, []u8{0x7f})
	testing.expect(t, e == nil)
	testing.expect_value(t, len(q.decoder_input), 1)
	_, e, _ = qpack_feed_decoder(&q, &enc, []u8{0x05})
	testing.expect(t, e == nil)
	testing.expect_value(t, cap(q.decoder_input), 0)
}

@(test)
qpack_transport_wipes_what_it_frees :: proc(t: ^testing.T) {
	value := strings.repeat("S", 200)
	defer delete(value)
	instructions := make([dynamic]u8)
	defer delete(instructions)
	append(&instructions, 0x3f, 0xe1, 0x1f)
	append(&instructions, 0x40 | 13)
	append(&instructions, "authorization")
	append(&instructions, 0x7f, u8(200 - 127))
	append(&instructions, value)
	check := Wipe_Check { backing = context.allocator }
	q: Qpack_Transport
	enc: Encoder
	dec: Decoder
	{
		context.allocator = wipe_check_allocator(&check)
		assert(qpack_transport_init(&q, &enc, &dec, {table_capacity = 4096, blocked_streams = 1}) == nil)
	}
	feedback: Out_Stream
	grown := 0

	for at := 0; at < len(instructions); at += 10 {
		before := cap(q.encoder_input)
		used, e, _ := qpack_feed_encoder(&q, &dec, &feedback, instructions[at:min(at + 10, len(instructions))])
		testing.expect(t, e == nil && used == min(10, len(instructions) - at))
		grown += int(cap(q.encoder_input) > before && before > 0)
	}

	testing.expect(t, grown > 0, "the input grew while the insert straddled")
	testing.expect_value(t, dec.table.insert_count, 1)
	testing.expect_value(t, cap(q.encoder_input), 0)
	qpack_transport_destroy(&q)
	testing.expectf(t, check.unwiped == 0, "%d of %d blocks went back holding octets", check.unwiped, check.given)
}

@(test)
qpack_static_lookups_match_a_scan_of_the_table :: proc(t: ^testing.T) {
	scan :: proc(name, value: string) -> (full, name_only: int) {
		full, name_only = -1, -1
		for entry, index in STATIC_TABLE {
			if entry.name != name {
				continue
			}
			if name_only < 0 {
				name_only = index
			}
			if entry.value == value {
				return index, name_only
			}
		}
		return
	}

	for entry in STATIC_TABLE {
		for value in ([]string{entry.value, "", "zz", "200"}) {
			full, name_only := static_find(entry.name, value)
			want_full, want_name := scan(entry.name, value)
			testing.expectf(t, full == want_full && name_only == want_name, "%q %q", entry.name, value)
		}
	}

	for name in ([]string{"", ":", ":Status", "Content-Type", "x-unknown", "content-type ", "dat", "etag2"}) {
		full, name_only := static_find(name, "")
		testing.expectf(t, full == -1 && name_only == -1, "%q", name)
	}
}

@(test)
qpack_sensitive_names_whatever_their_case :: proc(t: ^testing.T) {
	for name in ([]string{"cookie", "Cookie", "SET-COOKIE", "authorization", "Proxy-Authorization"}) {
		testing.expectf(t, qpack_sensitive(name), "%q", name)
	}
	for name in ([]string{"", "cookies", "set-cookie2", "authorisation", "proxy-authorization ", "date"}) {
		testing.expectf(t, !qpack_sensitive(name), "%q", name)
	}
}

@(test)
qpack_static_fields_are_borrowed_and_charged :: proc(t: ^testing.T) {
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [4]Section_Ref
	db: [4]Blocked_Stream
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 0, 0) == nil)
	block := []u8{0x00, 0x00, 0xd1, 0xc1, 0x50, 0x03, 'a', '.', 'b'}
	fields: [4]Field
	storage: [64]u8
	count, stored, consumed, _, decoded, _ := block_decode(&dec, 0, block, fields[:], storage[:], true)
	testing.expect_value(t, decoded, nil)
	testing.expect_value(t, count, 3)
	testing.expect_value(t, consumed, len(block))
	testing.expect_value(t, stored, len(":methodGET:path/:authoritya.b"))
	testing.expect(t, raw_data(fields[0].name) == raw_data(STATIC_TABLE[17].name))
	testing.expect(t, raw_data(fields[0].value) == raw_data(STATIC_TABLE[17].value))
	testing.expect(t, raw_data(fields[1].value) == raw_data(STATIC_TABLE[1].value))
	testing.expect(t, raw_data(fields[2].name) == raw_data(STATIC_TABLE[0].name))
	testing.expect_value(t, fields[2].value, "a.b")
	testing.expect(t, raw_data(fields[2].value) == &storage[stored - 3], "a literal is decoded into storage")
	nothing: [64]u8
	testing.expect(t, mem.compare(storage[:stored - 3], nothing[:stored - 3]) == 0, "no static string copied")

	_, _, _, _, decoded, _ = block_decode(&dec, 0, block, fields[:], storage[:stored - 1], true)
	testing.expect_value(t, decoded, Error(.Destination_Undersized))
	_, _, _, _, decoded, _ = block_decode(&dec, 0, block, fields[:2], storage[:], true)
	testing.expect_value(t, decoded, Error(.Destination_Undersized))
}

@(test)
qpack_static_tokens_are_the_hpack_tokens_of_their_names :: proc(t: ^testing.T) {
	for entry, i in STATIC_TABLE {
		testing.expectf(t, STATIC_TOKENS[i] == hpack.field_token(entry.name), "token of %d", i)
	}
}

@(test)
qpack_dynamic_entries_carry_their_facts :: proc(t: ^testing.T) {
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [4]Section_Ref
	db: [4]Blocked_Stream
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 220, 1) == nil)
	scratch: [128]u8
	wire: [64]u8
	n, encoded := encoder_set_capacity(&enc, wire[:], 220)
	testing.expect(t, encoded == nil)
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	for pair in ([][2]string{{"content-length", "5"}, {"x-bad", "a\x01b"}}) {
		n, encoded = encoder_insert(&enc, wire[:], scratch[:], pair[0], pair[1])
		testing.expect(t, encoded == nil)
		testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	}
	_, _, facts, ok := table_entry(&dec.table, 0)
	testing.expect(t, ok && facts == {token = 28, name_valid = true, value_valid = true})
	_, _, facts, ok = table_entry(&dec.table, 1)
	testing.expect(t, ok && facts == {token = hpack.FIELD_TOKEN_NONE, name_valid = true, value_valid = false})
	_, _, facts, _ = table_entry(&enc.table, 0)
	testing.expect(t, facts == {}, "an encoder's table checks nothing")

	good := []u8{0x03, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, 'a', 0x81}
	fields: [8]Field
	tokens: [8]u8
	storage: [64]u8
	section, decoded, _ := section_decode(&dec, 0, good, fields[:], tokens[:], storage[:], true)
	testing.expect_value(t, decoded, nil)
	testing.expect(t, section.count == 5 && section.well_formed)
	testing.expect_value(t, tokens[4], 28)
	testing.expect_value(t, fields[4], Field{"content-length", "5", false})
	summary, checked, _ := section_validate(fields[:5], tokens[:5], true, .Request)
	testing.expect_value(t, checked, nil)
	testing.expect_value(t, summary.content_length, 5)

	bad := []u8{0x03, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, 'a', 0x80}
	section, decoded, _ = section_decode(&dec, 0, bad, fields[:], tokens[:], storage[:], true)
	testing.expect_value(t, decoded, nil)
	testing.expect(t, section.count == 5 && !section.well_formed)
	_, _, _, _, malformed, scope := headers_decode(&dec, 0, bad, fields[:], storage[:], .Request, true)
	testing.expect(t, malformed == Error_Code.H3_Message_Error && scope == .Stream)
}

@(test)
qpack_undersized_sections_are_checked_to_their_end :: proc(t: ^testing.T) {
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [4]Section_Ref
	db: [4]Blocked_Stream
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 0, 0) == nil)
	huffman: [16]u8
	value := codec_hex("8cf1e3c2e5f23a6ba0ab90f4ff", huffman[:])
	wire: [64]u8
	at := copy(wire[:], []u8{0x00, 0x00, 0x50})
	at += copy(wire[at:], value)
	tail := at
	at += copy(wire[at:], []u8{0x21, 'x', 0x01, 'y'})
	block := wire[:at]
	fields: [4]Field
	storage: [64]u8
	count, stored, _, _, decoded, _ := block_decode(&dec, 0, block, fields[:], storage[:], true)
	testing.expect(t, decoded == nil && count == 2)
	testing.expect_value(t, fields[0].value, "www.example.com")
	testing.expect_value(t, stored, len(":authoritywww.example.comxy"))

	for &octet in storage {
		octet = 0
	}
	count, stored, _, _, decoded, _ = block_decode(&dec, 0, block, fields[:], storage[:16], true)
	testing.expect_value(t, decoded, Error(.Destination_Undersized))
	testing.expect_value(t, count, 0)
	testing.expect_value(t, stored, 16)
	testing.expect_value(t, string(storage[len(":authority"):16]), "www.ex")

	last := 3 + len(value) - 1
	saved := wire[last]
	wire[last] = 0x00
	for &octet in storage {
		octet = 0
	}
	_, stored, _, _, decoded, _ = block_decode(&dec, 0, block, fields[:], storage[:], true)
	testing.expect_value(t, decoded, Error(Error_Code.Qpack_Decompression_Failed))
	testing.expect_value(t, stored, len(":authority") + (len(value) - 1) * 8 / 5)
	testing.expect_value(t, string(storage[len(":authority"):16]), "www.ex")
	wire[last] = saved

	wire[tail] = 0x29
	wire[tail + 1] = 0xff
	for room in ([]int{0, 16, 64}) {
		_, _, _, _, decoded, scope := block_decode(&dec, 0, block, fields[:], storage[:room], true)
		testing.expectf(t, decoded == Error_Code.Qpack_Decompression_Failed && scope == .Connection, "room %d: %v", room, decoded)
	}
}

@(test)
qpack_failed_sections_leave_no_fields :: proc(t: ^testing.T) {
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [4]Section_Ref
	db: [4]Blocked_Stream
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 0, 0) == nil)
	cases := []struct {
		block:   []u8,
		storage: int,
	} {
		{{0x00, 0x00, 0xd1, 0xc1, 0x29, 0xff}, 64},
		{{0x00, 0x00, 0xd1, 0xc1, 0x50, 0x03, 'a', '.', 'b'}, 12},
	}
	for c in cases {
		fields: [4]Field
		storage: [64]u8
		count, _, _, _, decoded, _ := block_decode(&dec, 0, c.block, fields[:], storage[:c.storage], true)
		testing.expect(t, decoded != nil && count == 0)
		testing.expectf(t, fields == {}, "fields left: %v", fields)
	}
}

@(test)
qpack_literal_values_after_dynamic_names_are_checked :: proc(t: ^testing.T) {
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [4]Section_Ref
	db: [4]Blocked_Stream
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 220, 1) == nil)
	scratch: [128]u8
	wire: [64]u8
	n, encoded := encoder_set_capacity(&enc, wire[:], 220)
	testing.expect(t, encoded == nil)
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	n, encoded = encoder_insert(&enc, wire[:], scratch[:], "content-length", "0")
	testing.expect(t, encoded == nil)
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	fields: [8]Field
	tokens: [8]u8
	storage: [64]u8
	for value, i in ([]string{"7", "7\x01"}) {
		block: [32]u8
		at := copy(block[:], []u8{0x02, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, 'a', 0x40, u8(len(value))})
		at += copy(block[at:], value)
		section, decoded, _ := section_decode(&dec, 0, block[:at], fields[:], tokens[:], storage[:], true)
		testing.expect_value(t, decoded, nil)
		testing.expect_value(t, section.count, 5)
		testing.expect_value(t, tokens[4], 28)
		testing.expect_value(t, fields[4], Field{"content-length", value, false})
		testing.expect_value(t, section.well_formed, i == 0)
		summary, checked, _ := section_validate(fields[:5], tokens[:5], section.well_formed, .Request)
		if i == 0 {
			testing.expect(t, checked == nil && summary.content_length == 7)
		} else {
			testing.expect_value(t, checked, Error_Code.H3_Message_Error)
		}
	}
}

@(test)
qpack_blocked_sections_resume_with_their_entries_facts :: proc(t: ^testing.T) {
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [4]Section_Ref
	db: [4]Blocked_Stream
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 220, 1) == nil)
	scratch: [128]u8
	wire: [64]u8
	n, encoded := encoder_set_capacity(&enc, wire[:], 220)
	testing.expect(t, encoded == nil)
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	block := []u8{0x03, 0x00, 0xd1, 0xd7, 0xc1, 0x81, 0x80}
	fields: [8]Field
	tokens: [8]u8
	storage: [64]u8
	_, decoded, scope := section_decode(&dec, 4, block, fields[:], tokens[:], storage[:], true)
	testing.expect(t, decoded == Error(.Blocked) && scope == .Stream)
	for pair in ([][2]string{{":authority", "a.b"}, {"x-bad", "a\x01b"}}) {
		n, encoded = encoder_insert(&enc, wire[:], scratch[:], pair[0], pair[1])
		testing.expect(t, encoded == nil)
		testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits) == nil)
	}
	section: Section_Decoded
	section, decoded, _ = section_decode(&dec, 4, block, fields[:], tokens[:], storage[:], true)
	testing.expect_value(t, decoded, nil)
	testing.expect(t, section.count == 5 && section.acknowledge && !section.well_formed)
	testing.expect_value(t, fields[3], Field{":authority", "a.b", false})
	testing.expect_value(t, tokens[3], 1)
	testing.expect_value(t, tokens[4], hpack.FIELD_TOKEN_NONE)
	testing.expect_value(t, blocked_find(dec.blocked, 4), -1)
	_, _, _, _, malformed, _ := headers_decode(&dec, 4, block, fields[:], storage[:], .Request, true)
	testing.expect_value(t, malformed, Error_Code.H3_Message_Error)
}

@(test)
qpack_transport_without_a_dynamic_table_allocates_nothing :: proc(t: ^testing.T) {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	context.allocator = mem.tracking_allocator(&tracker)
	q: Qpack_Transport
	enc: Encoder
	dec: Decoder
	testing.expect_value(t, qpack_transport_init(&q, &enc, &dec, {}), nil)
	testing.expect_value(t, len(tracker.allocation_map), 0)
	testing.expect(t, q.refs == nil, "no section is tracked without a table")
	qpack_transport_destroy(&q)
	dynamic_q: Qpack_Transport
	config := Qpack_Config{table_capacity = 4096, blocked_streams = 16}
	testing.expect_value(t, qpack_transport_init(&dynamic_q, &enc, &dec, config), nil)
	testing.expect_value(t, len(dynamic_q.refs), QPACK_SECTION_REFS)
	qpack_transport_destroy(&dynamic_q)
	testing.expect_value(t, len(tracker.allocation_map), 0)
}

Section_Pieces :: struct {
	memory:             []u8,
	least, at, taken:   int,
	asked_stored:       int,
	pieces:             [16][]u8,
}

section_pieces_more :: proc(user: rawptr, stored, least: int) -> []u8 {
	source := cast(^Section_Pieces)user
	source.asked_stored = stored
	size := max(least, source.least)
	if source.at + size + 1 > len(source.memory) || source.taken == len(source.pieces) do return nil
	piece := source.memory[source.at:][:size]
	source.pieces[source.taken] = piece
	source.at += size + 1
	source.taken += 1
	return piece
}

@(test)
qpack_a_section_continues_in_the_storage_it_is_given :: proc(t: ^testing.T) {
	GUARD :: 0xee
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [4]Section_Ref
	db: [4]Blocked_Stream
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 220, 1) == nil)
	scratch: [128]u8
	insert: [64]u8
	n, encoded := encoder_set_capacity(&enc, insert[:], 220)
	assert(encoded == nil && qpack_feed(&dec.table, insert[:n], scratch[:], dec.limits) == nil)

	for pair in ([][2]string{{"content-length", "5"}, {"x-dynamic", "0123456789abcdef"}}) {
		n, encoded = encoder_insert(&enc, insert[:], scratch[:], pair[0], pair[1])
		assert(encoded == nil && qpack_feed(&dec.table, insert[:n], scratch[:], dec.limits) == nil)
	}

	huffman: [16]u8
	host := codec_hex("8cf1e3c2e5f23a6ba0ab90f4ff", huffman[:])
	block: [96]u8
	at := copy(block[:], []u8{0x03, 0x00, 0xd1, 0xd7, 0xc1, 0x50})
	at += copy(block[at:], host)
	at += copy(block[at:], []u8{0x80, 0x81, 0x23, 'x', '-', 'a', 0x05, 'v', 'a', 'l', 'u', 'e', 0x31, 'y', 0x00})
	whole: [8]Field
	whole_tokens: [8]u8
	storage: [256]u8
	want, decoded, _ := section_decode(&dec, 0, block[:at], whole[:], whole_tokens[:], storage[:], true)
	assert(decoded == nil && want.count == 8 && want.well_formed)
	testing.expect_value(t, whole[3], Field{":authority", "www.example.com", false})
	testing.expect_value(t, whole[4], Field{"x-dynamic", "0123456789abcdef", false})

	for least in 0 ..= 100 {
		memory: [512]u8
		mem.set(&memory, GUARD, len(memory))
		source := Section_Pieces { memory = memory[:], least = least }
		fields: [8]Field
		tokens: [8]u8
		first := memory[len(memory) - min(least, 40):]
		section, failed, _ := section_decode(
			&dec,
			0,
			block[:at],
			fields[:],
			tokens[:],
			first,
			true,
			{ section_pieces_more, &source },
		)
		testing.expectf(t, failed == nil, "pieces of %d: %v", least, failed)
		testing.expectf(t, section == want, "pieces of %d: %v, not %v", least, section, want)
		testing.expectf(t, fields == whole && tokens == whole_tokens, "pieces of %d: %v", least, fields)

		for piece in source.pieces[:source.taken] {
			testing.expectf(t, raw_data(piece)[len(piece)] == GUARD, "pieces of %d: written past its end", least)
		}
	}

	source := Section_Pieces { memory = storage[:] }
	_, decoded, _ = section_decode(
		&dec,
		0,
		block[:at],
		whole[:],
		whole_tokens[:],
		storage[:want.stored],
		true,
		{ section_pieces_more, &source },
	)
	testing.expect(t, decoded == nil && source.taken == 0, "a section that fits asks for nothing")
}

@(test)
qpack_a_section_refused_more_storage_is_checked_to_its_end :: proc(t: ^testing.T) {
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [4]Section_Ref
	db: [4]Blocked_Stream
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 0, 0) == nil)
	block := []u8{0x00, 0x00, 0xd1, 0xc1, 0x50, 0x03, 'a', '.', 'b', 0x21, 'x', 0x01, 'y'}
	broken := []u8{0x00, 0x00, 0xd1, 0xc1, 0x50, 0x03, 'a', '.', 'b', 0x29, 0xff, 0x01, 'y'}
	fields: [4]Field
	tokens: [4]u8
	storage: [16]u8
	source: Section_Pieces
	further := Section_Storage { section_pieces_more, &source }
	_, decoded, scope := section_decode(&dec, 0, block, fields[:], tokens[:], storage[:], true, further)
	testing.expect(t, decoded == Error(.Destination_Undersized) && scope == .None)
	testing.expect_value(t, source.asked_stored, len(":methodGET:path/"))
	testing.expect_value(t, fields, [4]Field{})
	_, decoded, scope = section_decode(&dec, 0, broken, fields[:], tokens[:], storage[:], true, further)
	testing.expect(t, decoded == Error_Code.Qpack_Decompression_Failed && scope == .Connection)
}
