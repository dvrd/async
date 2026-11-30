package compress_brotli

import "core:testing"

// Word id of the first word of each length, and the byte where the words of
// that length start, from DICTIONARY_SIZE_BITS alone (RFC 7932 section 8).
@(private = "file")
index_layout :: proc() -> (first: [DICTIONARY_WORD_MAX + 2]int, offset: [DICTIONARY_WORD_MAX + 2]int) {
	for size in DICTIONARY_WORD_MIN ..= DICTIONARY_WORD_MAX {
		count := 1 << DICTIONARY_SIZE_BITS[size]
		first[size + 1] = first[size] + count
		offset[size + 1] = offset[size] + size * count
	}

	for size in 0 ..< DICTIONARY_WORD_MIN {
		first[size] = 0
		offset[size] = 0
	}

	return
}

@(test)
dictionary_index_counts_every_word_of_the_static_dictionary :: proc(t: ^testing.T) {
	first, offset := index_layout()
	testing.expect_value(t, first[DICTIONARY_WORD_MAX + 1], DICTIONARY_WORDS)
	testing.expect_value(t, offset[DICTIONARY_WORD_MAX + 1], len(DICTIONARY))
	testing.expect_value(t, len(WORD_HEAD), 1 << DICTIONARY_HASH_BITS)
	testing.expect_value(t, len(WORD_NEXT), DICTIONARY_WORDS)
	testing.expect_value(t, len(WORD_LENGTH), DICTIONARY_WORDS)

	// Word ids run by length, then by index within the length.
	for size in DICTIONARY_WORD_MIN ..= DICTIONARY_WORD_MAX {
		for id in first[size] ..< first[size + 1] {
			if int(WORD_LENGTH[id]) != size {
				testing.expectf(t, false, "word %d: length %d, want %d", id, WORD_LENGTH[id], size)
				return
			}
		}
	}
}

@(test)
dictionary_index_chains_reach_each_word_once_under_its_hash :: proc(t: ^testing.T) {
	first, offset := index_layout()
	seen := make([]bool, DICTIONARY_WORDS)
	defer delete(seen)
	reached := 0

	for head, hash in WORD_HEAD {
		previous := DICTIONARY_WORDS

		for word := head; word != DICTIONARY_NONE; word = WORD_NEXT[word] {
			id := int(word)

			if id >= DICTIONARY_WORDS || seen[id] {
				testing.expectf(t, false, "hash %d: word %d out of range or chained twice", hash, id)
				return
			}

			seen[id] = true
			reached += 1
			// A chain runs from the highest word id down: each word was
			// entered at the head, in word id order.
			testing.expectf(t, id < previous, "hash %d: word %d after %d", hash, id, previous)
			previous = id

			size := int(WORD_LENGTH[id])
			start := offset[size] + (id - first[size]) * size
			// The chain is the one of the word's first four bytes, as hash4 has it.
			testing.expect_value(t, int(hash4(DICTIONARY[start:], 0) >> (32 - DICTIONARY_HASH_BITS)), hash)
		}
	}

	testing.expect_value(t, reached, DICTIONARY_WORDS)
}

@(test)
dictionary_index_agrees_with_the_match_finder_tables :: proc(t: ^testing.T) {
	first, offset := index_layout()

	for size in DICTIONARY_WORD_MIN ..= DICTIONARY_WORD_MAX {
		testing.expect_value(t, int(DICTIONARY_FIRST[size]), first[size])
		testing.expect_value(t, int(DICTIONARY_OFFSET[size]), offset[size])
	}
}
