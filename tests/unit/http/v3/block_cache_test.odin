package http3

import "core:testing"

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
