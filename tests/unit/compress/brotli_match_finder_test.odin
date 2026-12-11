package async_compress

import "base:runtime"
import "core:mem"
import "core:testing"
import "core:time"

@(test)
match_score_prefers_longer_and_nearer_copies :: proc(t: ^testing.T) {
	// Four bytes below 2^15 beat SCORE_MIN; more than that is needed beyond.
	testing.expect(t, match_score(4, 1) > SCORE_MIN)
	testing.expect(t, match_score(4, 1 << 14) > SCORE_MIN)
	testing.expect(t, match_score(4, 1 << 15) <= SCORE_MIN)
	testing.expect(t, match_score(5, 1 << 15) > SCORE_MIN)

	for length in 4 ..< 64 {
		for distance := 1; distance < 1 << 24; distance *= 3 {
			testing.expect(t, match_score(length + 1, distance) > match_score(length, distance))
			testing.expect(t, match_score(length, distance * 2) < match_score(length, distance))
		}
	}

	// Only the bit length of the distance counts.
	testing.expect_value(t, match_score(10, 8), match_score(10, 15))
}

// Decodes a static dictionary reference the way a decoder would: the word
// index and transform behind `distance` past `reach`.
dictionary_reference :: proc(m: Match, reach: int) -> (word: []u8, omit: int, ok: bool) {
	size := m.length + m.omit

	if size < DICTIONARY_WORD_MIN || size > DICTIONARY_WORD_MAX || m.omit > 9 {
		return
	}

	beyond := m.distance - reach - 1
	transform := beyond >> DICTIONARY_SIZE_BITS[size]
	index := beyond & (1 << DICTIONARY_SIZE_BITS[size] - 1)

	if transform != int(OMIT_LAST_TRANSFORM[m.omit]) {
		return
	}

	start := int(DICTIONARY_OFFSET[size]) + index * size
	return DICTIONARY[start:][:size], m.omit, true
}

@(test)
dictionary_match_finds_whole_words_and_names_them :: proc(t: ^testing.T) {
	reach := 1000
	found, words := 0, 0
	// The word, then bytes no word has, then the padding the finder may read.
	src: [DICTIONARY_WORD_MAX + 16]u8

	for size in 5 ..= DICTIONARY_WORD_MAX {
		for index in 0 ..< 1 << DICTIONARY_SIZE_BITS[size] {
			start := int(DICTIONARY_OFFSET[size]) + index * size
			word := DICTIONARY[start:][:size]
			copy(src[:], word)
			for &b in src[size:] {
				b = 0
			}
			words += 1

			m := dictionary_match(src[:], 0, size, reach)

			if m.length == 0 {
				continue
			}

			// Whatever it found, the reference spells a prefix of the text.
			spelled, omit, ok := dictionary_reference(m, reach)
			if !testing.expectf(t, ok, "size %d index %d: reference %v does not decode", size, index, m) {
				return
			}
			testing.expect_value(t, string(spelled[:len(spelled) - omit]), string(src[:m.length]))
			testing.expect_value(t, m.score, match_score(m.length, m.distance))
			testing.expect(t, m.length <= size)

			if m.length == size {
				found += 1
			}
		}
	}

	// The chains are cut after 64 words, so a word behind a long chain may
	// be missed, but nearly every word is found whole.
	testing.expectf(t, found * 100 >= words * 95, "found %d of %d words whole", found, words)
}

@(test)
dictionary_match_drops_trailing_bytes_of_a_word :: proc(t: ^testing.T) {
	reach := 1 << 16
	src: [64]u8
	// "information" is a word of 11 bytes; "informat" drops three.
	text := "informat\x00\x00\x00"
	copy(src[:], text)

	m := dictionary_match(src[:], 0, len(text), reach)
	testing.expect(t, m.length >= 8)
	spelled, omit, ok := dictionary_reference(m, reach)
	testing.expect(t, ok)
	testing.expect_value(t, string(spelled[:len(spelled) - omit]), "informat")
}

@(test)
dictionary_match_needs_four_bytes_within_the_limit :: proc(t: ^testing.T) {
	src: [64]u8
	text := "information about the"
	copy(src[:], text)

	whole := dictionary_match(src[:], 0, len(text), 100)
	testing.expect(t, whole.length >= 4)

	// Fewer than four bytes allowed: no word, the score floor unchanged.
	for limit in 0 ..< 4 {
		m := dictionary_match(src[:], 0, limit, 100)
		testing.expect_value(t, m, Match{score = SCORE_MIN})
	}

	// Within the limit only.
	limited := dictionary_match(src[:], 0, 6, 100)
	testing.expect(t, limited.length <= 6)

	// Text that no word starts with has no match. The dictionary holds binary
	// words (a run of zero bytes among them), so look for four bytes no word
	// starts with.
	starts_a_word :: proc(lead: [4]u8) -> bool {
		lead := lead
		for size in DICTIONARY_WORD_MIN ..= DICTIONARY_WORD_MAX {
			for index in 0 ..< 1 << DICTIONARY_SIZE_BITS[size] {
				start := int(DICTIONARY_OFFSET[size]) + index * size
				if string(DICTIONARY[start:][:4]) == string(lead[:]) {
					return true
				}
			}
		}
		return false
	}

	absent := 0
	for candidate in ([][4]u8{{0x01, 0x02, 0x03, 0x04}, {'q', 'x', 'z', 'j'}, {0xfe, 0x01, 0xfe, 0x01}, {'Z', 'Q', '~', 0x05}}) {
		if starts_a_word(candidate) {
			continue
		}
		absent += 1
		text: [64]u8
		for &b, i in text {
			b = candidate[i % 4]
		}
		testing.expect_value(t, dictionary_match(text[:], 0, 32, 100), Match{score = SCORE_MIN})
	}
	testing.expect(t, absent > 0)
}

match_test_refuse :: proc(
	data: rawptr,
	mode: runtime.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	runtime.Allocator_Error,
) {
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		return nil, .Out_Of_Memory
	}
	return nil, nil
}

@(test)
match_finder_tables_are_sized_from_the_input :: proc(t: ^testing.T) {
	testing.expect_value(t, fast_table_bits(0, 0), BUCKET_BITS_MIN)
	testing.expect_value(t, fast_table_bits(1 << 12, 0), 13)
	testing.expect_value(t, fast_table_bits(1 << 30, 0), BUCKET_BITS_MAX)
	testing.expect_value(t, fast_table_bits(1 << 30, 2), BUCKET_BITS_MAX + 2)
	testing.expect_value(t, lazy_bucket_bits(0), BUCKET_BITS_MIN)
	testing.expect_value(t, lazy_bucket_bits(1 << 12), 12)
	testing.expect_value(t, lazy_bucket_bits(max(int)), LAZY_BUCKET_BITS_MAX)
	testing.expect_value(t, fast_record_count(0, FAST_MATCH_MIN), 1)
	testing.expect_value(t, fast_record_count(60, 6), 11)

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)

	for size in ([]int{0, 100, 1 << 16, 1 << 22}) {
		f: Finder
		testing.expect_value(t, finder_make(&f, size, 4, allocator), nil)
		bucket_bits := 32 - int(f.bucket_shift)
		testing.expect(t, bucket_bits >= BUCKET_BITS_MIN && bucket_bits <= DEEP_BUCKET_BITS_MAX)
		testing.expect_value(t, len(f.counts), 1 << uint(bucket_bits))
		testing.expect_value(t, len(f.short), 1 << SHORT_BITS)
		testing.expect_value(t, len(f.buckets), (1 << uint(bucket_bits)) << 4)
		finder_destroy(&f, allocator)

		fast: Finder
		testing.expect_value(t, fast_finder_make(&fast, size, 1, allocator), nil)
		testing.expect_value(t, len(fast.buckets), 1 << uint(fast_table_bits(size, 1)))
		delete(fast.buckets, allocator)

		records, records_error := fast_records_make(size, FAST_MATCH_MIN, allocator)
		testing.expect_value(t, records_error, nil)
		testing.expect_value(t, len(records), fast_record_count(size, FAST_MATCH_MIN))
		delete(records, allocator)
	}

	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect_value(t, len(track.bad_free_array), 0)

	// A refused allocation is reported, not hidden.
	refusing := runtime.Allocator{procedure = match_test_refuse}
	f: Finder
	testing.expect_value(t, finder_make(&f, 1 << 16, 4, refusing), runtime.Allocator_Error.Out_Of_Memory)
	fast: Finder
	testing.expect_value(t, fast_finder_make(&fast, 1 << 16, 0, refusing), runtime.Allocator_Error.Out_Of_Memory)
	_, records_error := fast_records_make(1 << 16, FAST_MATCH_MIN, refusing)
	testing.expect_value(t, records_error, runtime.Allocator_Error.Out_Of_Memory)
}

@(test)
match_text_helpers :: proc(t: ^testing.T) {
	for c in 0 ..< 256 {
		b := u8(c)
		testing.expect_value(t, is_upper(b), b >= 'A' && b <= 'Z')
		testing.expect_value(t, is_lower(b), b >= 'a' && b <= 'z')
		testing.expect_value(t, to_lower(b), b + 32 if is_upper(b) else b)
	}

	// cased shows a lower-case word byte as the transform spells it.
	testing.expect_value(t, cased('a', 0, .Plain), 'a')
	testing.expect_value(t, cased('a', 0, .Capital), 'A')
	testing.expect_value(t, cased('a', 1, .Capital), 'a')
	testing.expect_value(t, cased('a', 5, .Upper), 'A')
	testing.expect_value(t, cased('1', 0, .Upper), '1')

	src := transmute([]u8)string("the quick brown fox")
	testing.expect(t, starts_with(src, 4, len(src) - 4, "quick"))
	testing.expect(t, !starts_with(src, 4, 4, "quick"))
	testing.expect(t, !starts_with(src, 0, len(src), "they"))
	testing.expect(t, starts_with(src, 0, 0, ""))

	a := "abcdefghijklmnopqrstuvwxyz0123456789"
	b := "abcdefghijklmnopqrstuvwXyz0123456789"
	testing.expect_value(t, shared_length(raw_data(a), raw_data(b), len(a)), 23)
	testing.expect_value(t, shared_length(raw_data(a), raw_data(b), 10), 10)
	testing.expect_value(t, shared_length(raw_data(a), raw_data(a), len(a)), len(a))
	testing.expect_value(t, shared_length(raw_data(a), raw_data(b), 0), 0)

	testing.expect_value(t, zero_bytes(0), 0xff)
	testing.expect_value(t, zero_bytes(max(u64)), 0)
	testing.expect_value(t, zero_bytes(0x00ff_00ff_00ff_00ff), 0b1010_1010)
	testing.expect_value(t, zero_bytes(0x0100_0000_0000_0080), 0b0111_1110)
}

long_copy_bytes :: proc(state: ^u64, out: []u8) {
	for &b in out {
		state^ ~= state^ << 13
		state^ ~= state^ >> 7
		state^ ~= state^ << 17
		b = u8(state^)
	}
}

// Random bytes, then `n` random bytes s, three copies of s with a byte
// flipped every 300 (so no cached match is longer than OPTIMAL_LONG), and s
// again at a recent distance: a copy of n bytes that only the recent-distance
// path finds whole. With `decoys` false the copies are fresh random bytes.
long_copy_input :: proc(n: int, decoys: bool) -> []u8 {
	state := u64(0x9e3779b97f4a7c15)
	data := make([]u8, 4096 + 6 * n + 400)
	at := 0
	long_copy_bytes(&state, data[:4096 + 200 + n])
	marker := data[4096:][:200]
	s := data[4096 + 200:][:n]
	at = 4096 + 200 + n
	for i in 0 ..< 3 {
		d := data[at:][:n]
		if decoys {
			copy(d, s)
			for j := 100 * i; j < n; j += 300 {
				d[j] ~= 0xff
			}
		} else {
			long_copy_bytes(&state, d)
		}
		at += n
	}
	copy(data[at:], marker)
	data[at + 199] ~= 0xff
	at += 200
	copy(data[at:], s)
	return data[:at + n]
}

// A long copy found only at a recent distance is taken whole, as a long
// cached match is: measuring it again at every node inside it took time
// quadratic in its length (an 816 KB input took 20 s instead of under one).
// The input with the long copy must not cost much more than one of the same
// size without it.
@(test)
optimal_parse_takes_a_long_recent_copy_whole :: proc(t: ^testing.T) {
	timed :: proc(t: ^testing.T, input: []u8) -> time.Duration {
		out: [dynamic]u8
		defer delete(out)
		start := time.tick_now()
		testing.expect_value(t, brotli_compress_to_dynamic(&out, input, .Optimal), nil)
		return time.tick_since(start)
	}

	long := long_copy_input(12_000, true)
	defer delete(long)
	control := long_copy_input(12_000, false)
	defer delete(control)

	// Each kind's fastest of three, taken in turn: a burst of load from the
	// tests running beside this one, or from the host, slows one run of a
	// kind, not every run of one kind and none of the other.
	long_time, control_time := max(time.Duration), max(time.Duration)
	for _ in 0 ..< 3 {
		long_time = min(long_time, timed(t, long))
		control_time = min(control_time, timed(t, control))
	}
	testing.expectf(t, long_time < 2 * control_time, "long copy %v, control %v", long_time, control_time)
}

// Collects the matches of `data`, one sub-block, and checks the bounds of the
// cache; returns the most matches a position kept.
collect_matches_expect_caps :: proc(t: ^testing.T, data: []u8, name: string) -> (widest: int) {
	assert(len(data) <= OPTIMAL_BLOCK)
	e: Brotli_Encoder
	brotli_encoder_begin(&e, data, .Optimal)
	e.allocator = context.allocator

	o, make_error := optimal_make(&e, len(data), context.allocator)
	defer optimal_destroy(o, context.allocator)

	testing.expect_value(t, make_error, nil)
	testing.expect_value(t, collect_matches(&e, o, 0, len(data)), nil)

	budget := OPTIMAL_MATCHES_PER_BYTE * len(data) + OPTIMAL_MATCHES_PER_POSITION
	testing.expectf(t, len(o.matches) <= budget, "%s: %d matches for %d bytes", name, len(o.matches), len(data))

	for position in 0 ..< len(data) {
		list := o.matches[o.match_start[position]:o.match_start[position + 1]]
		widest = max(widest, len(list))

		testing.expectf(t, len(list) <= OPTIMAL_MATCHES_PER_POSITION, "%s: %d matches at %d", name, len(list), position)

		for index in 1 ..< len(list) {
			testing.expectf(t, list[index].length > list[index - 1].length, "%s: matches at %d out of order", name, position)
		}
	}

	return
}

@(test)
collect_matches_stays_within_its_caps :: proc(t: ^testing.T) {
	adversarial := brotli_adversarial_sample(1 << 18)
	defer delete(adversarial)

	// The adversarial input reaches the cap of a position.
	testing.expect_value(t, collect_matches_expect_caps(t, adversarial, "adversarial"), OPTIMAL_MATCHES_PER_POSITION)
	collect_matches_expect_caps(t, BROTLI_CORPUS[len(BROTLI_CORPUS) - 1].data[:OPTIMAL_BLOCK], "corpus")
}
