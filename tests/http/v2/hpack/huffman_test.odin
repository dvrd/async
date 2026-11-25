package hpack

import "core:testing"

// Bit-at-a-time reference decoder: the original trie walk, kept as the oracle
// for the byte-table decoder. It shares only the generated HUFFMAN_NODES trie.
huffman_reference :: proc(src: []u8, limit: u32, out: []u8) -> (count: int, kind: Error_Kind) {
	node := i16(0)
	decoded := 0
	tail_bits := 0

	for octet in src {
		for bit_index in 0 ..< 8 {
			bit := (octet >> uint(7 - bit_index)) & 1
			node = HUFFMAN_NODES[node].child[bit]

			if node < 0 {
				return 0, .Invalid_Huffman
			}

			tail_bits += 1
			symbol := HUFFMAN_NODES[node].symbol

			if symbol < 0 {
				continue
			}

			if symbol == 256 {
				return 0, .Invalid_Huffman
			}

			if decoded < len(out) {
				out[decoded] = u8(symbol)
			}

			decoded += 1

			if u64(decoded) > u64(limit) {
				return 0, .Limit_Exceeded
			}

			node = 0
			tail_bits = 0
		}
	}

	if tail_bits > 7 {
		return 0, .Invalid_Huffman
	}

	if tail_bits > 0 {
		padding := (u8(1) << uint(tail_bits)) - 1

		if src[len(src) - 1] & padding != padding {
			return 0, .Invalid_Huffman
		}
	}

	return decoded, .None
}

huffman_compare :: proc(t: ^testing.T, src: []u8, limits: []u32) -> bool {
	reference: [512]u8
	actual: [512]u8

	for limit in limits {
		want_count, want_kind := huffman_reference(src, limit, reference[:])
		got_count, got_error := huffman_decoded_size(src, limit)

		if want_count != got_count || want_kind != got_error.kind {
			testing.expectf(
				t,
				false,
				"size mismatch src=%v limit=%d want=(%d,%v) got=(%d,%v)",
				src,
				limit,
				want_count,
				want_kind,
				got_count,
				got_error.kind,
			)
			return false
		}

		if want_kind == .None {
			huffman_decode_write(actual[:want_count], src)

			if string(actual[:want_count]) != string(reference[:want_count]) {
				testing.expectf(t, false, "write mismatch src=%v", src)
				return false
			}
		}
	}

	return true
}

@(test)
huffman_fast_table_matches_codes :: proc(t: ^testing.T) {
	for peek in 0 ..< 256 {
		entry := HUFFMAN_FAST[peek]
		matched := -1

		for code, symbol in HUFFMAN_CODES {
			if code.width <= 8 && peek >> uint(8 - code.width) == int(code.bits) {
				testing.expect(t, matched < 0)
				matched = symbol
				testing.expect_value(t, entry.width, code.width)
			}
		}

		if matched >= 0 {
			testing.expect_value(t, int(entry.symbol), matched)
		} else {
			node := i16(0)

			for bit in 0 ..< 8 {
				node = HUFFMAN_NODES[node].child[(peek >> uint(7 - bit)) & 1]
			}

			testing.expect(t, entry.width == 0 && entry.node == node && HUFFMAN_NODES[node].symbol < 0)
		}
	}
}

@(test)
huffman_decoder_matches_bitwise_reference_exhaustive_short :: proc(t: ^testing.T) {
	limits := [?]u32{0, 1, 2, 3, MAX_STRING_BYTES}
	src: [3]u8

	for a in 0 ..< 256 {
		src[0] = u8(a)
		if !huffman_compare(t, src[:1], limits[:]) {
			return
		}

		for b in 0 ..< 256 {
			src[1] = u8(b)
			if !huffman_compare(t, src[:2], limits[:]) {
				return
			}
		}
	}

	// Three octets: every first octet against a dense sample of the rest.
	for a in 0 ..< 256 {
		for b := 0; b < 256; b += 1 {
			for c := 0; c < 256; c += 7 {
				src = {u8(a), u8(b), u8(c)}
				if !huffman_compare(t, src[:], limits[:]) {
					return
				}
			}
		}
	}

	src = {0xff, 0xff, 0xff}
	huffman_compare(t, src[:], limits[:])
}

@(test)
huffman_decoder_matches_bitwise_reference_random_and_adversarial :: proc(t: ^testing.T) {
	state := u64(0x2545f4914f6cdd1d)
	next :: proc(state: ^u64) -> u64 {
		state^ ~= state^ << 13
		state^ ~= state^ >> 7
		state^ ~= state^ << 17
		return state^
	}

	src: [96]u8
	encoded: [256]u8
	plain: [64]u8

	for round in 0 ..< 200_000 {
		length := int(next(&state) % 40)
		mode := round % 5

		switch mode {
		case 0:
			// Uniform random octets.
			for i in 0 ..< length {
				src[i] = u8(next(&state))
			}
		case 1:
			// Mostly ones: padding, EOS prefixes and long codes.
			for i in 0 ..< length {
				src[i] = 0xff if next(&state) % 8 != 0 else u8(next(&state))
			}
		case 2:
			// Valid encodings of random strings, then mutated.
			count := int(next(&state) % 30)

			for i in 0 ..< count {
				plain[i] = u8(next(&state))
			}

			size, _ := huffman_encoded_size(plain[:count], MAX_STRING_BYTES)
			huffman_encode_write(encoded[:size], plain[:count])
			length = size
			copy(src[:], encoded[:size])

			if length > 0 && next(&state) % 2 == 0 {
				src[next(&state) % u64(length)] ~= u8(1) << (next(&state) % 8)
			}

			if next(&state) % 4 == 0 && length > 0 {
				length -= 1
			}
		case 3:
			// Valid prefix followed by arbitrary padding bits.
			count := int(next(&state) % 20)

			for i in 0 ..< count {
				plain[i] = u8(32 + next(&state) % 90)
			}

			size, _ := huffman_encoded_size(plain[:count], MAX_STRING_BYTES)
			huffman_encode_write(encoded[:size], plain[:count])
			copy(src[:], encoded[:size])
			length = size

			if length < len(src) {
				src[length] = u8(next(&state))
				length += 1
			}
		case:
			// Runs of one repeated octet.
			octet := u8(next(&state))

			for i in 0 ..< length {
				src[i] = octet
			}
		}

		reference: [512]u8
		count, kind := huffman_reference(src[:length], MAX_STRING_BYTES, reference[:])
		limits := [?]u32{0, 1, u32(max(count - 1, 0)), u32(count), u32(count + 1), MAX_STRING_BYTES}
		if !huffman_compare(t, src[:length], limits[:]) {
			return
		}
		_ = kind
	}
}

@(test)
huffman_decode_round_trips_every_octet :: proc(t: ^testing.T) {
	plain: [256]u8
	encoded: [1024]u8
	decoded: [256]u8

	for i in 0 ..< 256 {
		plain[i] = u8(i)
	}

	size, size_error := huffman_encoded_size(plain[:], MAX_STRING_BYTES)
	testing.expect_value(t, size_error.kind, Error_Kind.None)
	written, encode_error := huffman_encode(encoded[:size], plain[:], MAX_STRING_BYTES)
	testing.expect(t, encode_error.kind == .None && written == size)
	count, decode_error := huffman_decode(decoded[:], encoded[:size], MAX_STRING_BYTES)
	testing.expect(t, decode_error.kind == .None && count == 256)
	testing.expect(t, string(decoded[:]) == string(plain[:]))
}
