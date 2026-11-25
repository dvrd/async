package http3

import "core:testing"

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
