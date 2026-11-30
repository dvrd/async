package http3

import "core:encoding/hex"
import "core:fmt"
import "core:mem"
import "core:testing"
import "shared:async/http/hpack"

@(private)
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
	if error := encoder_init(enc, ee, es, er, capacity, blocked, DEFAULT_LIMITS); error.kind != .None {
		return error
	}
	return decoder_init(dec, de, ds, db, capacity, nil, DEFAULT_LIMITS)
}

@(private)
qpack_feed :: proc(table: ^Table, src, scratch: []u8, limits: Limits) -> Error {
	rest := src

	for len(rest) > 0 {
		n, decoded := encoder_stream_decode(table, rest, scratch, limits, true)
		if decoded.kind != .None {
			return decoded
		}
		if n <= 0 {
			return connection_error(.Qpack_Encoder_Stream_Error)
		}
		rest = rest[n:]
	}

	return {}
}

@(private)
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
	testing.expect(t, encoded.kind == .None && string(dst[:size]) == string(want))
	back: [32]u8
	value, consumed, decoded := string_decode(back[:], dst[:size], 7, DEFAULT_LIMITS)
	testing.expect(t, decoded.kind == .None && consumed == size && value == "www.example.com")
	for &b in dst {
		b = 0xa5
	}
	before := dst
	_, rejected := string_encode(dst[:4], "www.example.com", 7, 0, false, DEFAULT_LIMITS)
	testing.expect(t, rejected.kind == .Destination_Undersized && dst == before)
	overlap: [8]u8 = {1, 2, 3, 4, 5, 6, 7, 8}
	saved := overlap
	_, rejected = string_encode(overlap[:], string(overlap[:4]), 7, 0, false, DEFAULT_LIMITS)
	testing.expect(t, rejected.kind == .Overlapping_Buffers && overlap == saved)
}

@(test)
h3_qpack_required_insert :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()
	// Quiche kTestData is Required Insert Count, max entries, total inserts.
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
		encoded, encode_error := qpack_encode_required(item.required, capacity)
		testing.expect(t, encode_error.kind == .None)
		decoded, decode_error := qpack_decode_required(encoded, item.total, capacity)
		testing.expect(t, decode_error.kind == .None && decoded == item.required)
	}

	hard := [?]struct {
		encoded, entries, total, want: u64,
	}{{16, 100, 25, 15}, {35, 100, 180, 234}, {79, 100, 5701, 5678}, {2, 100, 500, 401}, {1, 100, 500, 600}}
	for item in hard {
		decoded, decode_error := qpack_decode_required(item.encoded, item.total, u32(item.entries * 32))
		testing.expect(t, decode_error.kind == .None && decoded == item.want)
	}

	rfc, rfc_error := qpack_decode_required(4, 10, 100)
	testing.expect(t, rfc_error.kind == .None && rfc == 9)
	invalid := [?]struct {
		encoded, entries, total: u64,
	}{{1, 0, 0}, {9, 0, 0}, {1, 10, 2}, {18, 10, 2}, {400, 100, 500}, {601, 100, 500}}
	for item in invalid {
		_, decode_error := qpack_decode_required(item.encoded, item.total, u32(item.entries * 32))
		testing.expect(t, decode_error.code == .Qpack_Decompression_Failed)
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
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 220, 4).kind == .None)
	scratch: [256]u8
	wire: [64]u8

	b1 := [?]Field{{":path", "/index.html", false}}
	n, encoded := block_encode(&enc, 0, wire[:], b1[:])
	testing.expect(t, encoded.kind == .None)
	raw: [32]u8
	want := codec_hex("0000510b2f696e6465782e68746d6c", raw[:])
	testing.expect(t, string(wire[:n]) == string(want))
	fields: [8]Field
	storage: [128]u8
	count, _, consumed, ack, decoded := block_decode(&dec, 0, wire[:n], fields[:], storage[:], true)
	testing.expect(t, decoded.kind == .None && count == 1 && consumed == n && !ack)
	testing.expect(t, fields[0].name == ":path" && fields[0].value == "/index.html")
	_, _, consumed, _, decoded = block_decode(&dec, 0, wire[:n], fields[:], storage[:], false)
	testing.expect(t, decoded.kind == .Need_Input && consumed == 0)

	for &b in wire {
		b = 0xa5
	}
	before := wire
	n, encoded = encoder_set_capacity(&enc, wire[:1], 220)
	testing.expect(t, n == 0 && encoded.kind == .Destination_Undersized && enc.table.capacity == 0 && wire == before)
	n, encoded = encoder_set_capacity(&enc, wire[:], 220)
	testing.expect(t, encoded.kind == .None)
	cap_raw: [4]u8
	cap_want := codec_hex("3fbd01", cap_raw[:])
	testing.expect(t, string(wire[:n]) == string(cap_want))
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits).kind == .None)
	tables_match(t, &enc.table, &dec.table)

	n, encoded = encoder_insert(&enc, wire[:], scratch[:], ":authority", "www.example.com")
	testing.expect(t, encoded.kind == .None)
	ins_raw: [32]u8
	ins_want := codec_hex("c00f7777772e6578616d706c652e636f6d", ins_raw[:])
	testing.expect(t, string(wire[:n]) == string(ins_want))
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits).kind == .None)
	n, encoded = encoder_insert(&enc, wire[:], scratch[:], ":path", "/sample/path")
	testing.expect(t, encoded.kind == .None)
	path_raw: [32]u8
	path_want := codec_hex("c10c2f73616d706c652f70617468", path_raw[:])
	testing.expect(t, string(wire[:n]) == string(path_want))
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits).kind == .None)
	testing.expect_value(t, enc.table.size, u32(106))
	tables_match(t, &enc.table, &dec.table)

	b2 := [?]Field{{":authority", "www.example.com", false}, {":path", "/sample/path", false}}
	n, encoded = block_encode(&enc, 4, wire[:], b2[:])
	testing.expect(
		t,
		encoded.kind == .None && n >= 2 && enc.outstanding[0].used && enc.outstanding[0].required_insert == 2,
	)
	post_raw: [8]u8
	post := codec_hex("03811011", post_raw[:])
	count, _, consumed, ack, decoded = block_decode(&dec, 4, post, fields[:], storage[:], true)
	testing.expect(t, decoded.kind == .None && count == 2 && consumed == len(post) && ack)
	testing.expect(t, fields[0].name == ":authority" && fields[0].value == "www.example.com")
	testing.expect(t, fields[1].name == ":path" && fields[1].value == "/sample/path")
	count, _, consumed, ack, decoded = block_decode(&dec, 4, wire[:n], fields[:], storage[:], true)
	testing.expect(t, decoded.kind == .None && count == 2 && consumed == n && ack)

	ack_raw: [2]u8
	ack_wire := codec_hex("84", ack_raw[:])
	an, aerr := ack_encode(ack_raw[:], 4)
	testing.expect(t, aerr.kind == .None && string(ack_raw[:an]) == string(ack_wire))
	dn, derr := decoder_instruction(&enc, ack_wire, true)
	testing.expect(t, derr.kind == .None && dn == 1 && enc.known_received == 2 && !enc.outstanding[0].used)

	n, encoded = encoder_insert(&enc, wire[:], scratch[:], "custom-key", "custom-value")
	testing.expect(t, encoded.kind == .None)
	lit_raw: [40]u8
	lit_want := codec_hex("4a637573746f6d2d6b65790c637573746f6d2d76616c7565", lit_raw[:])
	testing.expect(t, string(wire[:n]) == string(lit_want))
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits).kind == .None)
	testing.expect_value(t, enc.table.size, u32(160))
	inc: [1]u8
	inc_n, ierr := increment_encode(inc[:], 1)
	testing.expect(t, ierr.kind == .None && inc[0] == 0x01)
	dn, derr = decoder_instruction(&enc, inc[:inc_n], true)
	testing.expect(t, derr.kind == .None && enc.known_received == 3)

	n, encoded = encoder_duplicate(&enc, wire[:], scratch[:], 0)
	testing.expect(t, encoded.kind == .None && n == 1 && wire[0] == 0x02)
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits).kind == .None)
	testing.expect_value(t, enc.table.size, u32(217))
	tables_match(t, &enc.table, &dec.table)

	b4 := [?]Field {
		{":authority", "www.example.com", false},
		{":path", "/", false},
		{"custom-key", "custom-value", false},
	}

	n, encoded = block_encode(&enc, 8, wire[:], b4[:])
	testing.expect(t, encoded.kind == .None)
	b4_raw: [8]u8
	b4_want := codec_hex("050080c181", b4_raw[:])
	testing.expect(t, string(wire[:n]) == string(b4_want))
	count, _, _, ack, decoded = block_decode(&dec, 8, wire[:n], fields[:], storage[:], true)
	testing.expect(t, decoded.kind == .None && count == 3 && ack)
	testing.expect(t, fields[2].name == "custom-key" && fields[2].value == "custom-value")

	cancel: [1]u8
	cn, cerr := cancel_encode(cancel[:], 8)
	testing.expect(t, cerr.kind == .None && cancel[0] == 0x48)
	known := enc.known_received
	dn, derr = decoder_instruction(&enc, cancel[:cn], true)
	testing.expect(t, derr.kind == .None && enc.known_received == known)
	for ref in enc.outstanding {
		testing.expect(t, !ref.used || ref.stream_id != 8)
	}

	n, encoded = encoder_insert(&enc, wire[:], scratch[:], "custom-key", "custom-value2")
	testing.expect(t, encoded.kind == .None)
	evict_raw: [24]u8
	evict_want := codec_hex("810d637573746f6d2d76616c756532", evict_raw[:])
	testing.expect(t, string(wire[:n]) == string(evict_want))
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits).kind == .None)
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
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 220, 1).kind == .None)
	scratch: [128]u8
	wire: [64]u8
	n: int
	_, encoded := encoder_set_capacity(&enc, wire[:], 220)
	testing.expect(t, encoded.kind == .None)
	testing.expect(t, qpack_feed(&dec.table, wire[:3], scratch[:], dec.limits).kind == .None)
	n, encoded = encoder_insert(&enc, wire[:], scratch[:], "custom-key", "custom-value")
	testing.expect(t, encoded.kind == .None)
	testing.expect(t, qpack_feed(&dec.table, wire[:n], scratch[:], dec.limits).kind == .None)

	// Literal name reference, dynamic, N=0, relative 0. RIC 1, Base 1.
	dyn_raw: [8]u8
	dyn := codec_hex("0200400176", dyn_raw[:])
	fields: [4]Field
	storage: [64]u8
	count, _, consumed, ack, decoded := block_decode(&dec, 3, dyn, fields[:], storage[:], true)
	testing.expect(t, decoded.kind == .None && count == 1 && consumed == len(dyn) && ack)
	testing.expect(t, fields[0].name == "custom-key" && fields[0].value == "v" && !fields[0].never_indexed)

	// Literal post-base name, N=1, index 0, value z. RIC 1, Base 0.
	post_raw: [8]u8
	post := codec_hex("028008017a", post_raw[:])
	count, _, consumed, ack, decoded = block_decode(&dec, 3, post, fields[:], storage[:], true)
	testing.expect(t, decoded.kind == .None && count == 1 && consumed == len(post) && ack)
	testing.expect(t, fields[0].name == "custom-key" && fields[0].value == "z" && fields[0].never_indexed)

	indexed := [?]Field{{":status", "200", false}}
	n, encoded = headers_encode(&enc, 1, wire[:], indexed[:], .Response)
	testing.expect(t, encoded.kind == .None && string(wire[:n]) == "\x00\x00\xd9")
	count, _, _, ack, decoded = headers_decode(&dec, 1, wire[:n], fields[:], storage[:], .Response, true)
	testing.expect(t, decoded.kind == .None && count == 1 && !ack && fields[0].value == "200")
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
	testing.expect(t, decoder_init(&dec, entries[:], storage[:], blocked[:], 220, nil, DEFAULT_LIMITS).kind == .None)
	block_raw: [4]u8
	block := codec_hex("0200", block_raw[:])
	fields: [4]Field
	field_storage: [64]u8

	for _ in 0 ..< 8 {
		_, _, consumed, _, decoded := block_decode(&dec, 7, block, fields[:], field_storage[:], true)
		testing.expect(
			t,
			decoded.kind == .Blocked && decoded.scope == .Stream && decoded.code == .None && consumed == 0,
		)
	}

	testing.expect(t, blocked[0].used && blocked[0].id == 7)
	_, _, consumed, _, decoded := block_decode(&dec, 8, block, fields[:], field_storage[:], true)
	testing.expect(t, decoded.code == .Qpack_Decompression_Failed && consumed == 0 && blocked[0].id == 7)
	cancel: [4]u8
	for &b in cancel {
		b = 0xa5
	}
	saved := cancel
	_, rejected := decoder_cancel(&dec, cancel[:0], 7)
	testing.expect(t, rejected.kind == .Destination_Undersized && cancel == saved && blocked[0].used)
	n, cerr := decoder_cancel(&dec, cancel[:], 7)
	testing.expect(t, cerr.kind == .None && n == 1 && cancel[0] == 0x47 && !blocked[0].used)
	_, _, _, _, decoded = block_decode(&dec, 8, block, fields[:], field_storage[:], true)
	testing.expect(t, decoded.kind == .Blocked && blocked[0].id == 8)

	scratch: [128]u8
	inst: [32]u8
	enc: Encoder
	ee: [8]Entry
	es: [256]u8
	refs: [4]Section_Ref
	testing.expect(t, encoder_init(&enc, ee[:], es[:], refs[:], 220, 1, DEFAULT_LIMITS).kind == .None)
	cn, cset := encoder_set_capacity(&enc, inst[:], 220)
	testing.expect(t, cset.kind == .None)
	testing.expect(t, qpack_feed(&dec.table, inst[:cn], scratch[:], dec.limits).kind == .None)
	ins_n, ierr := encoder_insert(&enc, inst[:], scratch[:], "a", "b")
	testing.expect(t, ierr.kind == .None)
	testing.expect(t, qpack_feed(&dec.table, inst[:ins_n], scratch[:], dec.limits).kind == .None)
	count: int
	ack: bool
	count, _, consumed, ack, decoded = block_decode(&dec, 8, block, fields[:], field_storage[:], true)
	testing.expect(t, decoded.kind == .None && count == 0 && consumed == len(block) && ack && !blocked[0].used)

	empty: [0]Blocked_Stream
	none: Decoder
	testing.expect(t, decoder_init(&none, entries[:], storage[:], empty[:], 220, nil, DEFAULT_LIMITS).kind == .None)

	for _ in 0 ..< 3 {
		_, _, consumed, _, decoded = block_decode(&none, 1, block, fields[:], field_storage[:], true)
		testing.expect(t, decoded.code == .Qpack_Decompression_Failed && decoded.kind != .Blocked && consumed == 0)
	}

	bad_raw: [8]u8
	bad := codec_hex("0000ff8901", bad_raw[:])
	_, _, consumed, _, decoded = block_decode(&dec, 1, bad, fields[:], field_storage[:], true)
	testing.expect(t, decoded.code == .Qpack_Decompression_Failed && consumed == 0)
	huff_raw: [8]u8
	huff := codec_hex("000029ff00", huff_raw[:])
	_, _, consumed, _, decoded = block_decode(&dec, 1, huff, fields[:], field_storage[:], true)
	testing.expect(t, decoded.code == .Qpack_Decompression_Failed && consumed == 0)
	trunc := [3]u8{0x00, 0x00, 0x51}
	_, _, consumed, _, decoded = block_decode(&dec, 1, trunc[:], fields[:], field_storage[:], true)
	testing.expect(t, decoded.code == .Qpack_Decompression_Failed && consumed == 0)
	_, _, consumed, _, decoded = block_decode(&dec, 1, trunc[:], fields[:], field_storage[:], false)
	testing.expect(t, decoded.kind == .Need_Input && consumed == 0)

	partial := [1]u8{0x3f}
	table_before := dec.table.capacity
	_, serr := encoder_stream_decode(&dec.table, partial[:], scratch[:], dec.limits, false)
	testing.expect(t, serr.kind == .Need_Input && dec.table.capacity == table_before)
	_, serr = encoder_stream_decode(&dec.table, partial[:], scratch[:], dec.limits, true)
	testing.expect(t, serr.code == .Qpack_Encoder_Stream_Error && dec.table.capacity == table_before)
	high_raw: [4]u8
	high := codec_hex("3fbe01", high_raw[:])
	_, serr = encoder_stream_decode(&dec.table, high, scratch[:], dec.limits, true)
	testing.expect(t, serr.code == .Qpack_Encoder_Stream_Error && dec.table.capacity == 220)

	_, derr := decoder_instruction(&enc, []u8{0x84}, true)
	testing.expect(t, derr.code == .Qpack_Decoder_Stream_Error && enc.known_received == 0)
	_, derr = decoder_instruction(&enc, []u8{0x00}, true)
	testing.expect(t, derr.code == .Qpack_Decoder_Stream_Error && enc.known_received == 0)
	_, ierr = increment_encode(inst[:1], 0)
	testing.expect(t, ierr.kind == .Invalid_Input)

	marks: [4]Field
	for &field in marks {
		field.name = "sentinel"
	}
	for &b in field_storage {
		b = 0xa5
	}
	store_before := field_storage
	_, _, consumed, _, decoded = block_decode(&dec, 1, bad, marks[:], field_storage[:], true)
	testing.expect(
		t,
		decoded.kind != .None && consumed == 0 && marks[0].name == "sentinel" && field_storage == store_before,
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
	testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 0, 0).kind == .None)
	wire: [128]u8
	fields: [8]Field
	storage: [256]u8
	get := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/index.html", false},
		{"te", "trailers", false},
	}

	n, encoded := headers_encode(&enc, 0, wire[:], get[:], .Request)
	testing.expect(t, encoded.kind == .None)
	count, _, consumed, ack, decoded := headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Request, true)
	testing.expect(t, decoded.kind == .None && count == 4 && consumed == n && !ack && fields[3].value == "trailers")

	connect := [?]Field{{":method", "CONNECT", false}, {":authority", "example", false}}
	n, encoded = headers_encode(&enc, 0, wire[:], connect[:], .Request)
	testing.expect(t, encoded.kind == .None)
	count, _, _, _, decoded = headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Request, true)
	testing.expect(t, decoded.kind == .None && count == 2)

	bad_connect := [?]Field{{":method", "CONNECT", false}, {":authority", "example", false}, {":path", "/", false}}
	for &b in wire {
		b = 0xa5
	}
	before := wire
	_, encoded = headers_encode(&enc, 0, wire[:], bad_connect[:], .Request)
	testing.expect(t, encoded.code == .H3_Message_Error && wire == before)

	options := [?]Field{{":method", "OPTIONS", false}, {":scheme", "https", false}, {":path", "*", false}}
	n, encoded = headers_encode(&enc, 0, wire[:], options[:], .Request)
	testing.expect(t, encoded.kind == .None)
	star := [?]Field{{":method", "GET", false}, {":scheme", "https", false}, {":path", "*", false}}
	_, encoded = headers_encode(&enc, 0, wire[:], star[:], .Request)
	testing.expect(t, encoded.code == .H3_Message_Error)

	upper := [?]Field{{"Content-Type", "text/plain", false}}
	n, encoded = block_encode(&enc, 0, wire[:], upper[:])
	testing.expect(t, encoded.kind == .None)
	count, _, consumed, ack, decoded = headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Request, true)
	testing.expect(
		t,
		decoded.code == .H3_Message_Error && decoded.scope == .Stream && count == 1 && consumed == n && !ack,
	)

	chunked := [?]Field{{"transfer-encoding", "chunked", false}}
	n, encoded = block_encode(&enc, 0, wire[:], chunked[:])
	count, _, consumed, ack, decoded = headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Trailer, true)
	testing.expect(t, decoded.code == .H3_Message_Error && consumed == n && !ack)

	ordered := [?]Field{{"host", "example", false}, {":method", "GET", false}}
	n, encoded = block_encode(&enc, 0, wire[:], ordered[:])
	_, _, consumed, _, decoded = headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Request, true)
	testing.expect(t, decoded.code == .H3_Message_Error && consumed == n)

	missing := [?]Field{{":scheme", "https", false}, {":path", "/", false}}
	n, encoded = block_encode(&enc, 0, wire[:], missing[:])
	_, _, consumed, _, decoded = headers_decode(&dec, 0, wire[:n], fields[:], storage[:], .Request, true)
	testing.expect(t, decoded.code == .H3_Message_Error && consumed == n)

	nul := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/", false},
		{"x", "a\x00b", false},
	}

	_, encoded = headers_encode(&enc, 0, wire[:], nul[:], .Request)
	testing.expect(t, encoded.code == .H3_Message_Error)
	proto := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/", false},
		{":protocol", "webtransport", false},
	}

	_, encoded = headers_encode(&enc, 0, wire[:], proto[:], .Request)
	testing.expect(t, encoded.code == .H3_Message_Error)
	trailer := [?]Field{{":status", "200", false}}
	_, encoded = headers_encode(&enc, 0, wire[:], trailer[:], .Trailer)
	testing.expect(t, encoded.code == .H3_Message_Error)
	te := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/", false},
		{"te", "gzip", false},
	}

	_, encoded = headers_encode(&enc, 0, wire[:], te[:], .Request)
	testing.expect(t, encoded.code == .H3_Message_Error)
}

// More fields than BLOCK_REP_CACHE: the fields past the cache are rechosen in
// each pass and must encode exactly as the cached ones do.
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
	testing.expect_value(t, encoder_init(&enc, ee[:], es[:], er[:], 220, 4, limits).kind, Error_Kind.None)
	testing.expect_value(t, decoder_init(&dec, de[:], ds[:], db[:], 220, nil, limits).kind, Error_Kind.None)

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
	testing.expect_value(t, encoded.kind, Error_Kind.None)

	decoded_fields: [300]Field
	storage: [4096]u8
	count, _, consumed, _, decoded := block_decode(&dec, 0, wire[:n], decoded_fields[:], storage[:], true)
	testing.expect(t, decoded.kind == .None && count == len(fields) && consumed == n)

	for i in 0 ..< len(fields) {
		testing.expect(t, decoded_fields[i].name == fields[i].name && decoded_fields[i].value == fields[i].value)
	}

	// An undersized destination reports the same error for cached and uncached.
	_, small := block_encode(&enc, 4, wire[:8], fields[:])
	testing.expect_value(t, small.kind, Error_Kind.Destination_Undersized)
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
		testing.expect(t, size_error.kind == .None && size == want_size)

		written, error := integer_encode(buffer[:], value, prefix, 0)
		want_written, _ := hpack.integer_encode(reference[:], value, prefix, 0)
		testing.expect(t, error.kind == .None && written == want_written)
		testing.expect(t, string(buffer[:written]) == string(reference[:written]))

		decoded, consumed, decode_error := integer_decode(buffer[:written], prefix, MAX_VARINT, MAX_INTEGER_OCTETS)
		testing.expect(t, decode_error.kind == .None && consumed == written && decoded == value)

		for cut in 0 ..< written {
			_, short_consumed, short := integer_decode(buffer[:cut], prefix, MAX_VARINT, MAX_INTEGER_OCTETS)
			testing.expect(t, short.kind == .Need_Input && short_consumed == 0)
		}
	}
}

@(test)
qpack_integer_error_kinds :: proc(t: ^testing.T) {
	dst: [16]u8

	_, size_error := integer_encoded_size(MAX_VARINT + 1, 5)
	testing.expect_value(t, size_error.kind, Error_Kind.Integer_Overflow)
	_, encode_error := integer_encode(dst[:], MAX_VARINT + 1, 5, 0)
	testing.expect_value(t, encode_error.kind, Error_Kind.Integer_Overflow)
	_, bad_prefix := integer_encoded_size(1, 9)
	testing.expect_value(t, bad_prefix.kind, Error_Kind.Invalid_Config)
	_, bad_leading := integer_encode(dst[:], 1, 5, 0x01)
	testing.expect_value(t, bad_leading.kind, Error_Kind.Invalid_Config)
	_, undersized := integer_encode(dst[:1], 1000, 5, 0)
	testing.expect_value(t, undersized.kind, Error_Kind.Destination_Undersized)

	// 2^62 is one past the QPACK bound: it exceeds max_value, so it reports
	// Limit_Exceeded, and only a true 64-bit overflow reports Integer_Overflow.
	size, _ := hpack.integer_encode(dst[:], MAX_VARINT + 1, 8, 0)
	_, consumed, above := integer_decode(dst[:size], 8, MAX_VARINT, MAX_INTEGER_OCTETS)
	testing.expect(t, above.kind == .Limit_Exceeded && consumed == 0)
	overlong := [11]u8{0xff, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f}
	_, _, overflow := integer_decode(overlong[:], 8, MAX_VARINT, MAX_INTEGER_OCTETS)
	testing.expect_value(t, overflow.kind, Error_Kind.Integer_Overflow)

	_, _, wide := integer_decode(dst[:1], 8, MAX_VARINT + 1, MAX_INTEGER_OCTETS)
	testing.expect_value(t, wide.kind, Error_Kind.Invalid_Config)
	_, _, octets := integer_decode(dst[:1], 8, MAX_VARINT, MAX_INTEGER_OCTETS + 1)
	testing.expect_value(t, octets.kind, Error_Kind.Invalid_Config)
	value, _, many := integer_decode({0x05}, 8, MAX_VARINT, MAX_INTEGER_OCTETS)
	testing.expect(t, many.kind == .None && value == 5)
}

// Fixed seed, bounded rounds: field sections, encoder-stream instructions and
// decoder-stream instructions from the matching QPACK encoder, then flipped,
// inserted, overwritten and truncated copies, and raw noise. The decoders must
// return an error or a result within the supplied buffers, consume at most
// what they were given, and allocate nothing.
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
		testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 220, 4).kind == .None)
		testing.expect(t, decoder_init(&peer, pe[:], ps[:], pb[:], 220, nil, DEFAULT_LIMITS).kind == .None)

		// The encoder stream: capacity, then inserts, applied to the first
		// decoder as written.
		used := 0
		n, error := encoder_set_capacity(&enc, stream[used:], 220)
		testing.expect_value(t, error.kind, Error_Kind.None)
		used += n

		for _ in 0 ..< int(fuzz_next(&state) % 4) {
			name := names[fuzz_next(&state) % u64(len(names))]
			value := values[fuzz_next(&state) % u64(len(values))]
			n, error = encoder_insert(&enc, stream[used:], scratch[:], name, value)
			if error.kind == .None {
				used += n
			}
		}
		testing.expect(t, qpack_feed(&dec.table, stream[:used], scratch[:], dec.limits).kind == .None)

		// A field section against that table.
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
		testing.expect_value(t, encoded.kind, Error_Kind.None)

		wire := fuzz_mutate(&state, section[:size], mutated[:])
		decoded_fields: [8]Field
		storage: [192]u8
		got, stored, consumed, _, decoded := block_decode(
			&dec,
			u64(round % 4),
			wire,
			decoded_fields[:],
			storage[:],
			fuzz_next(&state) % 8 != 0,
		)

		if decoded.kind == .None {
			accepted_sections += 1
			testing.expect(t, consumed == len(wire), "a section was accepted without being consumed")
			testing.expect(t, got <= len(decoded_fields) && stored <= len(storage), "outside the supplied buffers")
		} else {
			testing.expect_value(t, consumed, 0)
		}

		// Mutated encoder-stream instructions against an independent table.
		instructions := fuzz_mutate(&state, stream[:used], mutated[:])
		rest := instructions
		for len(rest) > 0 {
			taken, applied := encoder_stream_decode(&peer.table, rest, scratch[:], peer.limits, true)
			testing.expect(t, taken >= 0 && taken <= len(rest), "consumed outside the instruction")
			if applied.kind != .None || taken == 0 {
				break
			}
			accepted_instructions += 1
			rest = rest[taken:]
		}

		// Mutated decoder-stream instructions against the encoder.
		ack: [16]u8
		ack_size, _ := ack_encode(ack[:], u64(round % 4))
		if round % 3 == 1 {
			ack_size, _ = increment_encode(ack[:], 1 + fuzz_next(&state) % 4)
		} else if round % 3 == 2 {
			ack_size, _ = cancel_encode(ack[:], u64(round % 4))
		}
		feedback := fuzz_mutate(&state, ack[:ack_size], mutated[:])
		taken, applied := decoder_instruction(&enc, feedback, true)
		testing.expect(t, taken >= 0 && taken <= len(feedback), "consumed outside the instruction")
		testing.expect(t, applied.kind == .None || taken == 0, "an error that consumed input")
	}

	testing.expectf(
		t,
		accepted_sections > QPACK_FUZZ_ROUNDS / 10 && accepted_instructions > QPACK_FUZZ_ROUNDS / 10,
		"the mutations should keep some input valid: %d sections, %d instructions",
		accepted_sections,
		accepted_instructions,
	)
}

// Section acknowledgments identify a stream, not a section number. Reusing a
// free array slot must therefore preserve FIFO section order on that stream.
@(test)
qpack_section_acknowledgments_follow_section_order_after_slot_reuse :: proc(t: ^testing.T) {
	enc: Encoder
	entries: [128]Entry
	storage: [4096]u8
	refs: [4]Section_Ref
	assert(encoder_init(&enc, entries[:], storage[:], refs[:], 4096, 4, DEFAULT_LIMITS).kind == .None)
	wire: [4096]u8
	scratch: [4096]u8
	block: [1024]u8
	ack: [16]u8
	_, e := encoder_set_capacity(&enc, wire[:], 4096)
	assert(e.kind == .None)
	names := []string{"x-first", "x-second", "x-final"}
	statuses := []string{"103", "103", "200"}

	for i in 0 ..< 3 {
		_, e = encoder_insert(&enc, wire[:], scratch[:], names[i], "value")
		assert(e.kind == .None)
		fields := []Field{{":status", statuses[i], false}, {names[i], "value", false}}
		_, e = headers_encode(&enc, 0, block[:], fields, .Response)
		assert(e.kind == .None)

		if i == 1 {
			ack_n, ack_error := ack_encode(ack[:], 0)
			assert(ack_error.kind == .None)
			_, ack_error = decoder_instruction(&enc, ack[:ack_n], true)
			assert(ack_error.kind == .None)
			testing.expect_value(t, enc.known_received, 1)
		}
	}

	n, e2 := ack_encode(ack[:], 0)
	assert(e2.kind == .None)
	_, e2 = decoder_instruction(&enc, ack[:n], true)
	assert(e2.kind == .None)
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
	_, e2 = decoder_instruction(&enc, ack[:n], true)
	assert(e2.kind == .None)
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
		qpack_transport_init(&sender, &enc, &unused_decoder, {table_capacity = 256, blocked_streams = 2}).kind,
		.None,
	)
	defer qpack_transport_destroy(&sender)
	testing.expect_value(
		t,
		qpack_transport_init(&receiver, &unused_encoder, &dec, {table_capacity = 4096, blocked_streams = 2}).kind,
		.None,
	)
	defer qpack_transport_destroy(&receiver)
	instructions, feedback: Out_Stream
	testing.expect_value(
		t,
		qpack_peer_settings(&sender, &enc, &instructions, {qpack_max_table = 4096, qpack_blocked_streams = 2}).kind,
		.None,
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

	testing.expect_value(t, qpack_prepare_fields(&sender, &enc, &instructions, fields).kind, .None)
	testing.expect(t, fields[5].never_indexed && fields[6].never_indexed)
	_, _, secret, _ := table_find(&enc.table, "authorization", "Bearer synthetic")
	testing.expect(t, !secret)
	block: [1024]u8
	n, e := headers_encode(&enc, 0, block[:], fields, .Request)
	testing.expect_value(t, e.kind, .None)
	decoded: [16]Field
	storage: [1024]u8
	_, _, _, _, blocked := headers_decode(&dec, 0, block[:n], decoded[:], storage[:], .Request, true)
	testing.expect_value(t, blocked.kind, .Blocked)
	// Every byte boundary is legal. Capacity and insert instructions accumulate
	// across fragments while feedback is produced on the independent stream.
	for b in instructions.data[:instructions.n] {
		fragment := [1]u8{b}
		used, feed_error := qpack_feed_encoder(&receiver, &dec, &feedback, fragment[:])
		testing.expect(t, feed_error.kind == .None && used == 1)
	}

	count, _, _, ack, decoded_error := headers_decode(&dec, 0, block[:n], decoded[:], storage[:], .Request, true)
	testing.expect(t, decoded_error.kind == .None && count == len(fields) && ack)
	testing.expect_value(t, qpack_ack_section(&receiver, &feedback, 0).kind, .None)
	_, e = qpack_feed_decoder(&sender, &enc, feedback.data[:feedback.n])
	testing.expect_value(t, e.kind, .None)

	for ref in enc.outstanding {
		testing.expect(t, !ref.used)
	}

	testing.expect_value(t, enc.known_received, enc.table.insert_count)
	// A second retained section can be cancelled without leaking table references.
	_, e = headers_encode(&enc, 4, block[:], fields, .Request)
	testing.expect_value(t, e.kind, .None)
	feedback.n = 0
	feedback.sent = 0
	testing.expect_value(t, qpack_cancel_section(&receiver, &dec, &feedback, 4).kind, .None)
	_, e = qpack_feed_decoder(&sender, &enc, feedback.data[:feedback.n])
	testing.expect_value(t, e.kind, .None)

	for ref in enc.outstanding {
		testing.expect(t, !ref.used)
	}
}

@(test)
qpack_transport_peer_maximum_is_distinct_from_local_encoder_budget :: proc(t: ^testing.T) {
	sender, receiver: Qpack_Transport
	enc, unused_enc: Encoder
	dec, unused_dec: Decoder
	assert(qpack_transport_init(&sender, &enc, &unused_dec, {table_capacity = 128, blocked_streams = 1}).kind == .None)
	defer qpack_transport_destroy(&sender)
	assert(
		qpack_transport_init(&receiver, &unused_enc, &dec, {table_capacity = 4096, blocked_streams = 1}).kind == .None,
	)
	defer qpack_transport_destroy(&receiver)
	instructions, feedback: Out_Stream
	assert(
		qpack_peer_settings(&sender, &enc, &instructions, {qpack_max_table = 4096, qpack_blocked_streams = 1}).kind ==
		.None,
	)

	for i in 0 ..< 12 {
		value := fmt.tprintf("value-%d", i)
		fields := []Field{{"x-repeat", value, false}}
		assert(qpack_prepare_fields(&sender, &enc, &instructions, fields).kind == .None)
		_, e := qpack_feed_encoder(&receiver, &dec, &feedback, instructions.data[:instructions.n])
		assert(e.kind == .None)
		instructions.n = 0
		instructions.sent = 0
		_, e = qpack_feed_decoder(&sender, &enc, feedback.data[:feedback.n])
		assert(e.kind == .None)
		feedback.n = 0
		feedback.sent = 0
	}

	testing.expect(t, enc.table.insert_count >= 12 && enc.table.capacity == 128 && enc.peer_max_capacity == 4096)
	fields := []Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/", false},
		{"x-repeat", "value-11", false},
	}

	wire: [512]u8
	n, e := headers_encode(&enc, 0, wire[:], fields, .Request)
	testing.expect_value(t, e.kind, .None)
	result: [8]Field
	strings: [512]u8
	count, _, _, ack, decode_error := headers_decode(&dec, 0, wire[:n], result[:], strings[:], .Request, true)
	testing.expect(t, decode_error.kind == .None && ack && count == 4)

	if count == 4 {
		testing.expect_value(t, result[3].value, "value-11")
	}
}

@(test)
qpack_transport_feedback_backpressure_preserves_unconsumed_bytes :: proc(t: ^testing.T) {
	q: Qpack_Transport
	enc: Encoder
	dec: Decoder
	assert(qpack_transport_init(&q, &enc, &dec, {table_capacity = 4096, blocked_streams = 1}).kind == .None)
	defer qpack_transport_destroy(&q)
	feedback: Out_Stream
	feedback.n = len(feedback.data)
	instruction := [1]u8{0x20} // Set capacity0, not a table insertion.
	used, e := qpack_feed_encoder(&q, &dec, &feedback, instruction[:])
	testing.expect(t, e.kind == .None && used == 0 && len(q.encoder_input) == 0)
	feedback.sent = feedback.n
	used, e = qpack_feed_encoder(&q, &dec, &feedback, instruction[:])
	testing.expect(t, e.kind == .None && used == 1 && len(q.encoder_input) == 0)
}

// A peer may advertise a larger table and blocked allowance than this
// endpoint ever uses: the encoder takes its own capacity and keeps the
// advertised maximum, which Required Insert Counts are encoded against.
@(test)
h3_qpack_peer_settings_above_local_ceilings :: proc(t: ^testing.T) {
	sender: Qpack_Transport
	enc: Encoder
	unused: Decoder
	assert(qpack_transport_init(&sender, &enc, &unused, {table_capacity = 256, blocked_streams = 2}).kind == .None)
	defer qpack_transport_destroy(&sender)
	instructions: Out_Stream
	peer := Peer_Settings {
		qpack_max_table       = MAX_TABLE_CAPACITY * 4,
		qpack_blocked_streams = u32(MAX_BLOCKED_STREAMS),
	}

	testing.expect_value(t, qpack_peer_settings(&sender, &enc, &instructions, peer).kind, .None)
	testing.expect_value(t, enc.peer_max_capacity, MAX_TABLE_CAPACITY * 4)
	fields := []Field{{":method", "GET", false}, {":scheme", "https", false}, {":path", "/", false}, {"x-repeat", "same-value", false}}
	testing.expect_value(t, qpack_prepare_fields(&sender, &enc, &instructions, fields).kind, .None)
	block: [256]u8
	_, e := headers_encode(&enc, 0, block[:], fields, .Request)
	testing.expect_value(t, e.kind, .None)
}

@(test)
h3_string_entry_points_validate_limits :: proc(t: ^testing.T) {
	bad := DEFAULT_LIMITS
	bad.max_string_bytes = 0
	dst: [32]u8
	wire := [?]u8{0x01, 'a'}

	_, size_error := string_size("a", 7, false, bad)
	testing.expect_value(t, size_error.kind, Error_Kind.Invalid_Config)
	_, encode_error := string_encode(dst[:], "a", 7, 0, false, bad)
	testing.expect_value(t, encode_error.kind, Error_Kind.Invalid_Config)
	_, _, measure_error := string_measure(wire[:], 7, bad)
	testing.expect_value(t, measure_error.kind, Error_Kind.Invalid_Config)
	_, _, decode_error := string_decode(dst[:], wire[:], 7, bad)
	testing.expect_value(t, decode_error.kind, Error_Kind.Invalid_Config)
	_, _, _, _, parse_error := string_parse(wire[:], 7, bad)
	testing.expect_value(t, parse_error.kind, Error_Kind.Invalid_Config)

	value, consumed, ok := string_decode(dst[:], wire[:], 7, DEFAULT_LIMITS)
	testing.expect(t, ok.kind == .None && value == "a" && consumed == 2)
}

@(private)
codec_hex :: proc(text: string, dst: []u8) -> []u8 {
	decoded, ok := hex.decode_into_buffer(transmute([]u8)text, dst)
	assert(ok)

	return decoded
}

@(private)
codec_guard :: proc() -> mem.Allocator {
	return mem.panic_allocator()
}
