package hpack

import "core:testing"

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
huffman_codes_are_a_complete_prefix_code :: proc(t: ^testing.T) {
	// RFC 7541 Appendix B: widths 5 to 30, EOS (256) is thirty ones, and the
	// lengths fill the code space exactly (Kraft equality), so every bit
	// string is a code, a prefix of one, or padding.
	space: u64
	for code, symbol in HUFFMAN_CODES {
		testing.expectf(t, code.width >= 5 && code.width <= 30, "symbol %d width %d", symbol, code.width)
		testing.expectf(t, u64(code.bits) < u64(1) << code.width, "symbol %d bits exceed its width", symbol)
		space += u64(1) << (30 - code.width)
	}
	testing.expect_value(t, space, u64(1) << 30)
	testing.expect_value(t, HUFFMAN_CODES[256], Huffman_Code{0x3fffffff, 30})
}

@(test)
huffman_trie_leads_each_code_to_its_symbol :: proc(t: ^testing.T) {
	leaves := 0
	for node in HUFFMAN_NODES {
		if node.symbol >= 0 {
			leaves += 1
			testing.expect(t, node.child == {-1, -1})
		} else {
			testing.expect(t, node.child[0] > 0 && node.child[1] > 0)
		}
	}
	testing.expect_value(t, leaves, len(HUFFMAN_CODES))

	for code, symbol in HUFFMAN_CODES {
		node := i16(0)
		for bit in 0 ..< int(code.width) {
			testing.expectf(t, HUFFMAN_NODES[node].symbol < 0, "symbol %d ends early at bit %d", symbol, bit)
			node = HUFFMAN_NODES[node].child[(code.bits >> uint(int(code.width) - 1 - bit)) & 1]
		}
		testing.expect_value(t, int(HUFFMAN_NODES[node].symbol), symbol)
	}
}
