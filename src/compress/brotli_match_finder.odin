package async_compress

import "base:intrinsics"
import "base:runtime"
import "core:math"
import "core:math/bits"

// Match finders and parsers for levels 0..9. Levels 5..9: every hash bucket
// keeps its newest positions in a ring, searched newest first after the
// recent distances; their finder and parser come last. The levels below have
// tables of their own.

Finder :: struct {
	// Positions ever entered per bucket of the levels 5..9.
	counts:       []u16,
	// Newest position per hash of four bytes, levels 5..9.
	short:        []u32,
	buckets:      []u32,
	bucket_shift: u32,
	block_bits:   uint,
	// Static dictionary probes and hits; the dictionary is dropped when it
	// stops paying.
	lookups:      int,
	hits:         int,
}

Match :: struct {
	// Bytes covered; a dictionary word shortened by `omit` covers fewer bytes
	// than the copy length that names it.
	length:   int,
	distance: int,
	score:    int,
	omit:     int,
}

BUCKET_BITS_MIN :: 8
BUCKET_BITS_MAX :: 15

// A copy must beat this: four bytes at a distance below 2^15, more beyond.
SCORE_MIN :: 2020

// Transform that drops the last k bytes of a dictionary word, k = 0..9.
@(rodata)
OMIT_LAST_TRANSFORM := [10]u8{ 0, 12, 27, 23, 42, 63, 56, 48, 59, 64 }

// Recent distance candidates in probe order: ring entry and offset.
@(rodata)
CACHE_INDEX := [16]u8{ 0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1 }

@(rodata)
CACHE_OFFSET := [16]i8{ 0, 0, 0, 0, -1, 1, -2, 2, -3, 3, -1, 1, -2, 2, -3, 3 }

// Tables of the levels 5..9: 2^block_bits positions per bucket in a ring and
// the number of positions ever entered beside it, and the newest position
// per four bytes. Slots are only read up to their bucket's count: no need to
// clear them.
finder_make :: proc(
	f: ^Finder,
	size: int,
	block_bits: uint,
	allocator: runtime.Allocator,
) -> runtime.Allocator_Error {
	bucket_bits := clamp(
		bits.len_u32(u32(min(size, 1 << 30))) - 1,
		BUCKET_BITS_MIN,
		DEEP_BUCKET_BITS_MAX,
	)
	f.bucket_shift = u32(32 - bucket_bits)
	f.block_bits = block_bits
	f.counts = make([]u16, 1 << uint(bucket_bits), allocator) or_return
	f.short = make([]u32, 1 << SHORT_BITS, allocator) or_return
	slots, slots_error := runtime.mem_alloc_non_zeroed(
		(4 << uint(bucket_bits)) << block_bits,
		64,
		allocator,
	)

	if slots_error != nil {
		return slots_error
	}

	f.buckets = ([^]u32)(raw_data(slots))[:(1 << uint(bucket_bits)) << block_bits]

	return nil
}

finder_destroy :: proc(f: ^Finder, allocator: runtime.Allocator) {
	delete(f.counts, allocator)
	delete(f.short, allocator)
	delete(f.buckets, allocator)
}

match_score :: #force_inline proc(length, distance: int) -> int {
	return 1920 + 135 * length - 30 * (bits.len_u32(u32(distance)) - 1)
}

// ---------------------------------------------------------- static dictionary

// Start of the words of each length in DICTIONARY.
@(rodata)
DICTIONARY_OFFSET := [DICTIONARY_WORD_MAX + 1]u32 {
	0, 0, 0, 0, 0, 4096, 9216, 21504, 35840, 44032, 53248, 63488, 74752, 87040, 93696, 100864,
		104704, 106752, 108928,
	113536, 115968, 118528, 119872, 121280, 122016,
}

// First word id of each length.
@(rodata)
DICTIONARY_FIRST := [DICTIONARY_WORD_MAX + 1]u16 {
	0, 0, 0, 0, 0, 1024, 2048, 4096, 6144, 7168, 8192, 9216, 10240, 11264, 11776, 12288, 12544,
		12672, 12800, 13056,
	13184, 13312, 13376, 13440, 13472,
}

// Bits of the hash of four bytes that tell whether a word may start with
// them: most bytes start none, and the table that says so is small enough to
// stay at hand, which the words and their chains are not.
DICTIONARY_FILTER_BITS :: 16

DICTIONARY_FILTER: [1 << DICTIONARY_FILTER_BITS / 64]u64

@(init)
fill_dictionary_filter :: proc "contextless" () #no_bounds_check {
	for size in DICTIONARY_WORD_MIN ..= DICTIONARY_WORD_MAX {
		for index in 0 ..< 1 << DICTIONARY_SIZE_BITS[size] {
			start := DICTIONARY[int(DICTIONARY_OFFSET[size]) + index * size:]
			value := u32(start[0]) | u32(start[1]) << 8 | u32(start[2]) << 16 | u32(start[3]) << 24
			// As hash4 has it.
			filter := value * 0x1e35a7bd >> (32 - DICTIONARY_FILTER_BITS)
			DICTIONARY_FILTER[filter >> 6] |= 1 << (filter & 63)
		}
	}
}

// Best static dictionary word, whole or with up to nine trailing bytes
// dropped, that src[position:] starts with.
dictionary_match :: proc(src: []u8, position, limit, reach: int) -> Match #no_bounds_check {
	best := Match{ score = SCORE_MIN }
	hash := hash4(src, position)
	filter := hash >> (32 - DICTIONARY_FILTER_BITS)

	if DICTIONARY_FILTER[filter >> 6] & (1 << (filter & 63)) == 0 {
		return best
	}

	word := WORD_HEAD[hash >> (32 - DICTIONARY_HASH_BITS)]

	for steps := 0; word != DICTIONARY_NONE && steps < 64; steps += 1 {
		size := int(WORD_LENGTH[word])
		index := int(word) - int(DICTIONARY_FIRST[size])
		offset := int(DICTIONARY_OFFSET[size]) + index * size
		word = WORD_NEXT[word]
		matched := 0

		for matched < min(size, limit) && src[position + matched] == DICTIONARY[offset + matched] {
			matched += 1
		}

		omit := size - matched

		if matched < 4 || omit > 9 {
			continue
		}

		distance := reach + 1 + index + int(OMIT_LAST_TRANSFORM[omit]) << DICTIONARY_SIZE_BITS[size]
		score := match_score(matched, distance)

		if score > best.score {
			best = { matched, distance, score, omit }
		}
	}

	return best
}

// -------------------------------------------------------------------- parsing

// Misses before the step between probed positions grows by one, log2.
FAST_PATIENCE :: 5

// Shortest copy the fast levels take, and the bytes their hash covers: text
// packs better without the copies of four and five bytes, which cost about
// what they save, and there are fewer commands to find and write.
FAST_MATCH_MIN :: 6

#assert(FAST_MATCH_MIN <= size_of(u64))

// Most hash slots a fast level looks at per position.
FAST_SLOTS_MAX :: 2

// A command of the levels without modelling with its symbols worked out: the
// parser has time for that while it waits on memory, the writer has not.
Fast_Record :: struct {
	insert_length:   u32,
	copy_length:     u32,
	distance_extra:  u32,
	symbol:          u16,
	// Distance symbol plus one; zero when the command symbol stands for the
	// last distance.
	distance_symbol: u8,
	distance_bits:   u8,
}

Fast_Histograms :: struct {
	literal:  [LITERAL_ALPHABET]u32,
	command:  [COMMAND_ALPHABET]u32,
	distance: [PLAIN_DISTANCE_ALPHABET]u32,
}

// What is known about a position before it is looked at: its bytes, and the
// table's candidates with theirs.
Fast_Look :: struct {
	word:       u64,
	candidates: [FAST_SLOTS_MAX]int,
	words:      [FAST_SLOTS_MAX]u64,
}

// Table of the fast levels: a position per slot and no counts, about a slot
// per input byte up to 2^(15 + extra_bits). Zeroed, so that every slot
// points into the data from the start.
fast_finder_make :: proc(
	f: ^Finder,
	size: int,
	extra_bits: uint,
	allocator: runtime.Allocator,
) -> runtime.Allocator_Error {
	table_bits := fast_table_bits(size, extra_bits)
	f.bucket_shift = u32(32 - table_bits)
	f.buckets = make([]u32, 1 << uint(table_bits), allocator) or_return

	return nil
}

// log2 of the slots of the fast table for `size` bytes of input.
fast_table_bits :: proc(size: int, extra_bits: uint) -> int {
	return clamp(
		bits.len_u32(u32(min(size, 1 << 30))),
		BUCKET_BITS_MIN,
		BUCKET_BITS_MAX + int(extra_bits),
	)
}

// Records a block of `length` bytes can make when its copies are at least
// `shortest` long.
fast_record_count :: proc(length, shortest: int) -> int {
	return length / shortest + 1
}

// Room for the records of one block of `length` bytes whose copies are at
// least `shortest` long; they are written before they are read.
fast_records_make :: proc(
	length,
	shortest: int,
	allocator: runtime.Allocator,
) -> ([]Fast_Record, runtime.Allocator_Error) {
	count := fast_record_count(length, shortest)
	memory, memory_error := runtime.mem_alloc_non_zeroed(
		count * size_of(Fast_Record),
		align_of(Fast_Record),
		allocator,
	)

	if memory_error != nil {
		return nil, memory_error
	}

	return ([^]Fast_Record)(raw_data(memory))[:count], nil
}

fast_word :: #force_inline proc(src: []u8, position: int) -> u64 #no_bounds_check {
	return u64(intrinsics.unaligned_load((^u64le)(&src[position])))
}

fast_hash :: #force_inline proc(word: u64, shift: u32) -> u32 {
	return u32((word << (64 - 8 * FAST_MATCH_MIN)) * 0x1e35a7bd1e35a7bd >> (32 + shift))
}

// True when the two words start with the same FAST_MATCH_MIN bytes.
fast_same :: #force_inline proc(a, b: u64) -> bool {
	return (a ~ b) << (64 - 8 * FAST_MATCH_MIN) == 0
}

fast_slot :: #force_inline proc(word: u64, position: int, shift, mask: u32, $SLOTS: u32) -> u32 {
	return (fast_hash(word, shift) + u32(position >> 3) & (SLOTS - 1)) & mask
}

// Reads what the table holds for `position` and enters the position.
fast_look :: #force_inline proc(
	src: []u8,
	table: [^]u32,
	position: int,
	shift,
	mask: u32,
	$SLOTS: u32,
) -> (look: Fast_Look) #no_bounds_check {
	look.word = fast_word(src, position)
	key := fast_hash(look.word, shift)

	for slot in 0 ..< SLOTS {
		look.candidates[slot] = int(table[(key + slot) & mask])
		look.words[slot] = fast_word(src, look.candidates[slot])
	}

	table[fast_slot(look.word, position, shift, mask, SLOTS)] = u32(position)

	return
}

// Parses src[start:end] into `records`, counts their symbols and returns how
// many there are and how many literals follow the last copy. Levels 0 and 1:
// the last distance and one or two hash slots, copies of six bytes or more,
// positions inside copies mostly left out of the table, and ever longer
// steps while nothing matches.
//
// After a copy nothing can go on before the table and the candidate of the
// next position have been read, so those reads are started first and the
// bookkeeping of the copy is done while they are under way.
parse_fast :: proc(
	e: ^Brotli_Encoder,
	start, end: int,
	records: []Fast_Record,
	histograms: ^Fast_Histograms,
	$SLOTS: u32,
) -> (
	total: int,
	trailing: int,
) #no_bounds_check {
	// Level 0 gives up on unmatched data sooner, enters fewer positions of a
	// copy and takes the last distance whenever it matches; level 1 keeps
	// looking unless it matches well.
	PATIENCE :: FAST_PATIENCE when SLOTS == 1 else FAST_PATIENCE + 1
	GOOD :: FAST_MATCH_MIN when SLOTS == 1 else 16
	TAIL :: 2 when SLOTS == 1 else 4

	src := e.src
	table := raw_data(e.finder.buckets)
	shift := e.finder.bucket_shift
	mask := u32(len(e.finder.buckets) - 1)
	window := uint(e.window_max)
	// A word is read at every position looked at.
	last := min(end - FAST_MATCH_MIN, len(src) - size_of(u64))
	position := start
	literal_start := start
	misses := 0
	last_distance := int(e.ring[0])
	look: Fast_Look

	if position <= last {
		look = fast_look(src, table, position, shift, mask, SLOTS)
	}

	for position <= last {
		length := 0
		distance := last_distance

		if distance <= position && fast_same(fast_word(src, position - distance), look.word) {
			length = common_length(src, position - distance, position, end - position)
		}

		if length < GOOD {
			for slot in 0 ..< SLOTS {
				candidate := look.candidates[slot]

				// An empty slot holds position zero, which is as good a
				// candidate as any other.
				if !fast_same(look.words[slot], look.word) { continue }
				if uint(position - candidate - 1) >= window { continue }

				found := common_length(src, candidate, position, end - position)

				// A new distance has to pay for itself.
				if found > length + (1 if length > 0 else 0) {
					length = found
					distance = position - candidate
				}
			}
		}

		if length == 0 {
			position += 1 + misses >> PATIENCE
			misses += 1

			if position <= last {
				look = fast_look(src, table, position, shift, mask, SLOTS)
			}

			continue
		}

		next := position + length

		if next <= last {
			for back in 1 ..= TAIL {
				table[fast_slot(fast_word(src, next - back), next -
					back, shift, mask, SLOTS)] = u32(next -
					back)
			}

			look = fast_look(src, table, next, shift, mask, SLOTS)
		}

		// Only the last distance gets a short code here: the other fifteen
		// cost more to look for than they save at this level.
		insert_length := position - literal_start
		repeated := distance == last_distance
		symbol := command_symbol(insert_code(insert_length), copy_code(length), repeated)
		histograms.command[symbol] += 1

		for value in src[literal_start:position] {
			histograms.literal[value] += 1
		}

		record := Fast_Record {
			insert_length = u32(insert_length),
			copy_length   = u32(length),
			symbol        = u16(symbol),
		}

		if !repeated {
			prefix, extra_bits, extra := distance_prefix(u32(distance) + 15, 0, 0)
			record.distance_symbol = u8(prefix) + 1
			record.distance_bits = extra_bits
			record.distance_extra = extra
		} else if !distance_is_implicit(u16(symbol)) {
			record.distance_symbol = 1
		}

		if record.distance_symbol != 0 {
			histograms.distance[record.distance_symbol - 1] += 1
		}

		records[total] = record
		total += 1
		last_distance = distance
		misses = 0
		position = next
		literal_start = next
	}

	e.ring[0] = i32(last_distance)

	return total, end - literal_start
}

// ---------------------------------------------------------------- lazy levels

// Bytes the hash of the lazy levels covers, and so their shortest copy at a
// new distance: a copy of four bytes costs about what it saves on text and
// more than that on digits, and a longer hash keeps the buckets apart.
LAZY_HASH_BYTES :: 5

// The word of the next position is the word of this one shifted by a byte.
#assert(LAZY_HASH_BYTES < size_of(u64))

// Shortest copy of the lazy levels: two bytes at one of the last two
// distances.
LAZY_MATCH_MIN :: 2

// Most buckets of the lazy levels, log2.
LAZY_BUCKET_BITS_MAX :: 16

// A copy of LAZY_HASH_BYTES has to come from within 2^LAZY_SHORT_REACH_BITS:
// from further away its distance costs more than the literals would.
LAZY_SHORT_REACH_BITS :: 16

// Positions without a copy before the lazy levels look at fewer of them.
LAZY_SPREE :: 64

// A later start has to score this much more to be taken instead.
LAZY_GAIN :: 175

// Table of the lazy levels: 2^slot_bits positions per bucket, newest first,
// in 64-bit words so that a bucket is read and shifted along two positions at
// a time, and on cache lines of its own. Zeroed, so that every slot points
// into the data from the start.
lazy_finder_make :: proc(
	f: ^Finder,
	size: int,
	slot_bits: uint,
	allocator: runtime.Allocator,
) -> runtime.Allocator_Error {
	assert(slot_bits >= 1)

	bucket_bits := lazy_bucket_bits(size)
	f.bucket_shift = u32(32 - bucket_bits)
	slots, slots_error := runtime.mem_alloc((4 << uint(bucket_bits)) << slot_bits, 64, allocator)

	if slots_error != nil {
		return slots_error
	}

	f.buckets = ([^]u32)(raw_data(slots))[:(1 << uint(bucket_bits)) << slot_bits]

	return nil
}

// log2 of the buckets of the lazy table for `size` bytes of input.
lazy_bucket_bits :: proc(size: int) -> int {
	return clamp(bits.len_u32(u32(min(size, 1 << 30))) - 1, BUCKET_BITS_MIN, LAZY_BUCKET_BITS_MAX)
}

// Index of the first word of the bucket of `word` in a table of SLOTS
// positions per bucket.
lazy_bucket :: #force_inline proc(word: u64, shift: u32, $SLOTS: int) -> int {
	return int(
		(word << (64 - 8 * LAZY_HASH_BYTES)) * 0x1e35a7bd1e35a7bd >> (32 + shift),
	) * (SLOTS / 2)
}

// True when the two words start with the same LAZY_HASH_BYTES bytes.
lazy_same :: #force_inline proc(a, b: u64) -> bool {
	return (a ~ b) << (64 - 8 * LAZY_HASH_BYTES) == 0
}

// Enters `position` at the head of the bucket of `word`, from which the
// oldest position drops out, and returns what the bucket held, newest first.
lazy_enter :: #force_inline proc(
	table: [^]u64,
	word: u64,
	position: int,
	shift: u32,
	$SLOTS: int,
) -> (candidates: [SLOTS]u32) #no_bounds_check {
	bucket := table[lazy_bucket(word, shift, SLOTS):]
	carry := u64(u32(position))

	for index in 0 ..< SLOTS / 2 {
		pair := bucket[index]
		bucket[index] = pair << 32 | carry
		carry = pair >> 32
		candidates[2 * index] = u32(pair)
		candidates[2 * index + 1] = u32(pair >> 32)
	}

	return
}

// Starts reading the bytes at the newest position the table has for `word`:
// they are compared as soon as its position is looked at.
lazy_prefetch :: #force_inline proc(
	src: []u8,
	table: [^]u64,
	word: u64,
	shift: u32,
	$SLOTS: int,
) #no_bounds_check {
	intrinsics.prefetch_read_data(&src[u32(table[lazy_bucket(word, shift, SLOTS)])], 3)
}

// Best copy for `position` that ends by `end` among the CACHE last distances
// and the bucket; score SCORE_MIN when nothing is worth it. A word is read at
// `position`, which is entered. `floor`, less than the bytes left, spares
// most candidates that are no longer than that their comparison.
lazy_find :: #force_inline proc(
	src: []u8,
	table: [^]u64,
	ring: ^Ring,
	position, end, window: int,
	shift: u32,
	floor: int,
	$SLOTS: int,
	$CACHE: int,
) -> (
	best: Match,
) #no_bounds_check {
	#assert(CACHE <= len(Ring))

	limit := end - position
	reach := min(position, window)
	word := fast_word(src, position)
	best = { length = floor, score = SCORE_MIN }

	for index in 0 ..< CACHE {
		distance := int(ring[index])
		// Two bytes are enough at the last two distances, three at the others.
		shortest := 2 if index < 2 else 3

		if distance > reach { continue }
		if (fast_word(src, position - distance) ~ word) << uint(64 - 8 * shortest) != 0 { continue }

		if best.length >= limit { continue }
		if src[position + best.length] != src[position - distance + best.length] { continue }

		length := common_length(src, position - distance, position, limit)
		score := 135 * length + 1935

		if index != 0 {
			score -= 39 + (0x1ca10 >> uint(index & 0xe)) & 0xe
		}

		if score > best.score {
			best = { length, distance, score, 0 }
		}
	}

	candidates := lazy_enter(table, word, position, shift, SLOTS)
	lazy_prefetch(src, table, word >> 8, shift, SLOTS)

	for slot in 0 ..< SLOTS {
		candidate := int(candidates[slot])
		distance := position - candidate

		// An empty slot holds position zero, which is as good a candidate as
		// any other.
		if uint(distance - 1) >= uint(reach) || !lazy_same(fast_word(src, candidate), word) {
			continue
		}

		if best.length >= limit || src[candidate + best.length] != src[position + best.length] {
			continue
		}

		length :=
			LAZY_HASH_BYTES +
			common_length(
				src,
				candidate + LAZY_HASH_BYTES,
				position + LAZY_HASH_BYTES,
				limit - LAZY_HASH_BYTES,
			)

		if length == LAZY_HASH_BYTES && distance >> LAZY_SHORT_REACH_BITS != 0 {
			continue
		}

		score := match_score(length, distance)

		if score > best.score {
			best = { length, distance, score, 0 }
		}
	}

	return best
}

// Parses src[start:end] into `records`, counts their symbols and returns how
// many there are and how many literals follow the last copy. Levels 2 to 4:
// the last CACHE distances and SLOTS positions per bucket, a copy given up
// for a clearly better one starting later, every position of a copy entered.
parse_lazy :: proc(
	e: ^Brotli_Encoder,
	start, end: int,
	records: []Fast_Record,
	histograms: ^Fast_Histograms,
	$SLOTS: int,
	$CACHE: int,
) -> (
	total: int,
	trailing: int,
) #no_bounds_check {
	src := e.src
	table := ([^]u64)(raw_data(e.finder.buckets))
	shift := e.finder.bucket_shift
	window := e.window_max
	ring := e.ring
	// A word is read at every position looked at.
	last := min(end - LAZY_HASH_BYTES, len(src) - size_of(u64))
	position := start
	literal_start := start
	sparse_after := position + LAZY_SPREE

	for position <= last {
		match := lazy_find(src, table, &ring, position, end, window, shift, 0, SLOTS, CACHE)

		if match.score == SCORE_MIN {
			position += 1

			// After a long run without matches the data is probably
			// incompressible: look at fewer positions.
			if position > sparse_after {
				step := 4 if position > sparse_after + 4 * LAZY_SPREE else 2
				stop := min(position + 4 * step, last)

				for ; position < stop; position += step {
					_ = lazy_enter(table, fast_word(src, position), position, shift, SLOTS)
				}
			}

			continue
		}

		// Give up to four literals when a later start scores clearly better.
		// That takes a copy about as long as this one: shorter candidates
		// are not compared in full.
		for _ in 0 ..< 4 {
			if position + 1 > last || position + match.length >= end {
				break
			}

			next := lazy_find(
				src,
				table,
				&ring,
				position + 1,
				end,
				window,
				shift,
				match.length - 1,
				SLOTS,
				CACHE,
			)

			if next.score < match.score + LAZY_GAIN {
				break
			}

			position += 1
			match = next
		}

		// Entered so far: the positions up to the one last looked at.
		first := position + 2

		// The copy may have begun among the literals before it, where the
		// table no longer or not yet had its source.
		for position > literal_start &&
		    match.distance < position &&
		    src[position - 1] == src[position - 1 - match.distance] {
			position -= 1
			match.length += 1
		}

		next := position + match.length

		if next <= last {
			lazy_prefetch(src, table, fast_word(src, next), shift, SLOTS)
		}

		// Index the copied bytes; of a short-period repeat only the tail, so
		// that its buckets do not fill with one pattern.
		stop := min(next, last + 1)

		if match.distance < match.length >> 2 {
			first = max(first, next - match.distance << 2)
		}

		for covered in first ..< stop {
			_ = lazy_enter(table, fast_word(src, covered), covered, shift, SLOTS)
		}

		insert_length := position - literal_start
		code := distance_code(&ring, match.distance)
		symbol := command_symbol(insert_code(insert_length), copy_code(match.length), code == 0)
		histograms.command[symbol] += 1

		for value in src[literal_start:position] {
			histograms.literal[value] += 1
		}

		record := Fast_Record {
			insert_length = u32(insert_length),
			copy_length   = u32(match.length),
			symbol        = u16(symbol),
		}

		if code != 0 {
			ring_push(&ring, match.distance)
		}

		if code != 0 || !distance_is_implicit(u16(symbol)) {
			prefix, extra_bits, extra := distance_prefix(code, 0, 0)
			record.distance_symbol = u8(prefix) + 1
			record.distance_bits = extra_bits
			record.distance_extra = extra
			histograms.distance[prefix] += 1
		}

		records[total] = record
		total += 1
		sparse_after = position + 2 * match.length + LAZY_SPREE
		position = next
		literal_start = next
	}

	e.ring = ring

	return total, end - literal_start
}

// ---------------------------------------------------------------- deep levels

// Bytes the hash of the deep levels covers, as that of the lazy levels.
DEEP_HASH_BYTES :: LAZY_HASH_BYTES

// Most buckets of the deep levels, log2: with fewer of them the positions
// they hold are told apart by reading their bytes, which takes longer than a
// larger table does.
DEEP_BUCKET_BITS_MAX :: 16

// Slots of the table of four bytes, log2: it tells of the short copies the
// buckets cannot see, and of them only the nearest is cheap enough to take.
SHORT_BITS :: 16

// A copy found by its first four bytes has to come from within this.
SHORT_REACH :: 1 << 10

// Lookups the static dictionary is given before it has to pay, and the
// lookups a hit pays for, log2: walking its chains costs several times what
// a bucket does.
DICTIONARY_TRIAL :: 512
DICTIONARY_HIT_BITS :: 5

// A word has to beat the literals by this much: its distance is costlier
// than its score tells.
DICTIONARY_MARGIN :: 135

// The tables of a Finder as the parser of the deep levels keeps them at hand.
Deep_Table :: struct {
	counts:     [^]u16,
	short:      [^]u32,
	buckets:    [^]u32,
	shift:      u32,
	block_bits: uint,
}

deep_table :: proc(f: ^Finder) -> Deep_Table {
	return {
		raw_data(f.counts),
		raw_data(f.short),
		raw_data(f.buckets),
		f.bucket_shift,
		f.block_bits,
	}
}

deep_key :: #force_inline proc(word: u64, shift: u32) -> int {
	return int((word << (64 - 8 * DEEP_HASH_BYTES)) * 0x1e35a7bd1e35a7bd >> (32 + shift))
}

short_key :: #force_inline proc(word: u64) -> u32 {
	return u32(word) * 0x1e35a7bd >> (32 - SHORT_BITS)
}

// Enters `position` in the bucket of `word`, where it takes the place of the
// oldest position, and as the newest position of its first four bytes.
deep_enter :: #force_inline proc(t: Deep_Table, word: u64, position: int) #no_bounds_check {
	key := deep_key(word, t.shift)
	count := t.counts[key]
	t.buckets[key << t.block_bits + int(count & (1 << t.block_bits - 1))] = u32(position)
	t.counts[key] = count + 1
	t.short[short_key(word)] = u32(position)
}

// Starts reading the newest positions of the bucket of `word`: the cache
// line of the newest one and, in a bucket of more than one, the line before.
deep_prefetch :: #force_inline proc(t: Deep_Table, word: u64) #no_bounds_check {
	LINE :: 64 / size_of(u32)

	key := deep_key(word, t.shift)
	newest := t.counts[key] - 1
	mask := u16(1) << t.block_bits - 1
	intrinsics.prefetch_read_data(&t.buckets[key << t.block_bits + int(newest & mask)], 3)
	intrinsics.prefetch_read_data(&t.buckets[key << t.block_bits + int((newest - LINE) & mask)], 3)
}

// Best copy for `position` that ends by `end` among the CACHE recent
// distances, the bucket, the nearest position with the same four bytes and,
// when nothing else is found, the static dictionary; score SCORE_MIN when
// nothing is worth it. A word is read at `position`, which is entered.
// `floor`, less than the bytes left, spares most candidates that are no
// longer than that their comparison.
deep_find :: #force_inline proc(
	f: ^Finder,
	t: Deep_Table,
	src: []u8,
	ring: ^Ring,
	position, end, window: int,
	floor: int,
	$CACHE: int,
) -> (
	best: Match,
) #no_bounds_check {
	#assert(CACHE <= len(CACHE_INDEX))

	limit := end - position
	reach := min(position, window)
	word := fast_word(src, position)
	best = { length = floor, score = SCORE_MIN }

	for index in 0 ..< CACHE {
		distance := int(ring[CACHE_INDEX[index]]) + int(CACHE_OFFSET[index])
		// Two bytes are enough at the last two distances, three at the others.
		shortest := 2 if index < 2 else 3

		if uint(distance - 1) >= uint(reach) { continue }
		if (fast_word(src, position - distance) ~ word) << uint(64 - 8 * shortest) != 0 { continue }

		if best.length >= limit { continue }
		if src[position + best.length] != src[position - distance + best.length] { continue }

		length := common_length(src, position - distance, position, limit)
		score := 135 * length + 1935

		if index != 0 {
			score -= 39 + (0x1ca10 >> uint(index & 0xe)) & 0xe
		}

		if score > best.score {
			best = { length, distance, score, 0 }
		}
	}

	key := deep_key(word, t.shift)
	count := t.counts[key]
	mask := u16(1) << t.block_bits - 1
	bucket := t.buckets[key << t.block_bits:]
	deep_prefetch(t, word >> 8)

	// Nothing is longer than a copy to the end.
	held := min(int(count), 1 << t.block_bits) if best.length < limit else 0

	for back in 1 ..= held {
		candidate := int(bucket[(count - u16(back)) & mask])
		distance := position - candidate

		// The older positions are further away still.
		if distance > reach {
			break
		}

		// Most candidates are told by one byte: where a longer copy has to
		// go on. Whether the bytes of the hash match is seen with the rest.
		if src[candidate + best.length] != src[position + best.length] {
			continue
		}

		length := common_length(src, candidate, position, limit)

		if length < DEEP_HASH_BYTES { continue }
		if length == DEEP_HASH_BYTES && distance >> LAZY_SHORT_REACH_BITS != 0 { continue }

		score := match_score(length, distance)

		if score > best.score {
			best = { length, distance, score, 0 }

			// There is no byte after the end to tell a longer copy by.
			if length == limit {
				break
			}
		}
	}

	bucket[count & mask] = u32(position)
	t.counts[key] = count + 1
	near := &t.short[short_key(word)]

	if best.length < size_of(u32) {
		candidate := int(near^)
		distance := position - candidate

		// An empty slot holds position zero, which is as good a candidate as
		// any other.
		if uint(distance - 1) < uint(min(reach, SHORT_REACH)) &&
		   u32(fast_word(src, candidate)) == u32(word) {
			length := common_length(src, candidate, position, limit)
			score := match_score(length, distance)

			if score > best.score {
				best = { length, distance, score, 0 }
			}
		}
	}

	near^ = u32(position)

	if best.score == SCORE_MIN && f.hits << DICTIONARY_HIT_BITS + DICTIONARY_TRIAL >= f.lookups {
		f.lookups += 1
		entry := dictionary_match(src, position, limit, reach)

		if entry.score > best.score + DICTIONARY_MARGIN {
			best = entry
			f.hits += 1
		}
	}

	return best
}

// Parses src[start:end] into e.commands. Levels 5 to 9: the CACHE recent
// distances, a bucket of positions and the static dictionary, a copy given up
// for a clearly better one starting later, every position of a copy entered.
parse_deep :: proc(
	e: ^Brotli_Encoder,
	start,
	end: int,
	$CACHE: int,
) -> runtime.Allocator_Error #no_bounds_check {
	f := &e.finder
	t := deep_table(f)
	src := e.src
	window := e.window_max
	ring := e.ring
	// A word is read at every position looked at.
	last := min(end - DEEP_HASH_BYTES, len(src) - size_of(u64))
	position := start
	literal_start := start
	spree := 512 if e.level >= .Best else LAZY_SPREE
	sparse_after := position + spree

	for position <= last {
		match := deep_find(f, t, src, &ring, position, end, window, 0, CACHE)

		if match.score == SCORE_MIN {
			position += 1

			// After a long run without matches the data is probably
			// incompressible: look at fewer positions.
			if position > sparse_after {
				step := 4 if position > sparse_after + 4 * spree else 2
				stop := min(position + 4 * step, last)

				for ; position < stop; position += step {
					deep_enter(t, fast_word(src, position), position)
				}
			}

			continue
		}

		// Give up to four literals when a later start scores clearly better.
		// That takes a copy about as long as this one: shorter candidates
		// are not compared in full.
		for _ in 0 ..< 4 {
			if position + 1 > last || position + match.length >= end {
				break
			}

			next := deep_find(f, t, src, &ring, position + 1, end, window, match.length - 1, CACHE)

			if next.score < match.score + LAZY_GAIN {
				break
			}

			position += 1
			match = next
		}

		// Entered so far: the positions up to the one last looked at.
		first := position + 2
		// A dictionary word lies past the window.
		inside := match.distance <= min(position, window)

		// The copy may have begun among the literals before it, where the
		// table no longer or not yet had its source.
		for inside &&
		    position > literal_start &&
		    match.distance < position &&
		    src[position - 1] == src[position - 1 - match.distance] {
			position -= 1
			match.length += 1
		}

		next := position + match.length

		if next <= last {
			deep_prefetch(t, fast_word(src, next))
		}

		// Index the copied bytes; of a short-period repeat only the tail, so
		// that its buckets do not fill with one pattern.
		stop := min(next, last + 1)

		if match.distance < match.length >> 2 {
			first = max(first, next - match.distance << 2)
		}

		for covered in first ..< stop {
			deep_enter(t, fast_word(src, covered), covered)
		}

		if len(e.commands) == cap(e.commands) {
			reserve(&e.commands, 2 * cap(e.commands) + 16) or_return
		}

		// Room is there: the command goes in without a call.
		commands := (^runtime.Raw_Dynamic_Array)(&e.commands)
		([^]Command)(commands.data)[commands.len] = command_make(
			&ring,
			position - literal_start,
			match.length + match.omit,
			match.distance,
			match.omit,
			inside,
		)
		commands.len += 1

		sparse_after = position + 2 * match.length + spree
		position = next
		literal_start = next
	}

	if literal_start < end {
		append(&e.commands, command_make(&ring, end - literal_start, 0, 0, 0, false)) or_return
	}

	e.ring = ring

	return nil
}

// Insert and copy extra bits of every command symbol together.
COMMAND_EXTRA: [COMMAND_ALPHABET]u8

@(init)
fill_command_extra :: proc "contextless" () {
	for &extra, symbol in COMMAND_EXTRA {
		cell := symbol >> 6
		extra =
			INSERT_EXTRA[int(COMMAND_INSERT_CELL[cell]) + symbol >> 3 & 7] +
			COPY_EXTRA[int(COMMAND_COPY_CELL[cell]) + symbol & 7]
	}
}

// Pending output bits of the fast writer, which knows the size of what it
// writes beforehand and has the room reserved.
Fast_Bits :: struct {
	accumulator: u64,
	count:       uint,
	out:         uintptr,
}

// At most 56 bits may be pending after this. The counts are masked to what
// they can be, which spares the shifts their check for 64 and more.
fast_put :: #force_inline proc(b: ^Fast_Bits, value: u64, width: uint) {
	b.accumulator |= value << (b.count & 63)
	b.count += width
}

// Stores the whole bytes; up to 7 bits stay pending.
fast_flush :: #force_inline proc(b: ^Fast_Bits) {
	intrinsics.unaligned_store((^u64le)(rawptr(b.out)), u64le(b.accumulator))
	b.out += uintptr(b.count >> 3)
	b.accumulator >>= b.count & 56
	b.count &= 7
}

// Command symbol with its insert and copy extra bits, then the literals.
fast_command :: #force_inline proc(
	b: ^Fast_Bits,
	commands: ^[COMMAND_ALPHABET]u32,
	literals: ^[LITERAL_ALPHABET]u32,
	inserted: []u8,
	copy_length: u32,
	symbol: int,
) #no_bounds_check {
	cell := symbol >> 6
	insert := int(COMMAND_INSERT_CELL[cell]) + symbol >> 3 & 7
	copy := int(COMMAND_COPY_CELL[cell]) + symbol & 7
	entry := commands[symbol]
	fast_put(b, u64(entry & 0xffff), uint(entry >> 16))
	fast_put(b, u64(u32(len(inserted)) - INSERT_BASE[insert]), uint(INSERT_EXTRA[insert]))

	// Only the longest lengths have more extra bits than fit at once.
	if insert > 20 || copy > 20 {
		fast_flush(b)
	}

	fast_put(b, u64(copy_length - COPY_BASE[copy]), uint(COPY_EXTRA[copy]))
	fast_flush(b)
	index := 0

	// Three codes, 45 bits at most, are put together apart from the pending
	// bits: those are then held up once per three literals, not per literal.
	for ; index + 3 <= len(inserted); index += 3 {
		first := literals[inserted[index]]
		second := literals[inserted[index + 1]]
		third := literals[inserted[index + 2]]
		two := first >> 16 + second >> 16
		joined :=
			u64(first & 0xffff) |
			u64(second & 0xffff) << (first >> 16) |
			u64(third & 0xffff) << two
		fast_put(b, joined, uint(two + third >> 16))
		fast_flush(b)
	}

	if index < len(inserted) {
		for value in inserted[index:] {
			entry = literals[value]
			fast_put(b, u64(entry & 0xffff), uint(entry >> 16))
		}

		fast_flush(b)
	}
}

// Parses src[start:end] and writes it as a meta-block with one prefix code
// per alphabet and no context modelling, or as stored bytes when smaller.
write_fast_meta_block :: proc(
	e: ^Brotli_Encoder,
	records: []Fast_Record,
	start,
	end: int,
	last: bool,
) -> runtime.Allocator_Error #no_bounds_check {
	w := &e.writer
	src := e.src
	mark_size := len(w.out)
	mark_accumulator := w.accumulator
	mark_count := w.count
	ring := e.ring

	histograms: Fast_Histograms
	total, trailing: int

	#partial switch e.level {
	case Brotli_Level(0):
		total, trailing = parse_fast(e, start, end, records, &histograms, 1)
	case Brotli_Level(1):
		total, trailing = parse_fast(e, start, end, records, &histograms, 2)
	case Brotli_Level(2):
		total, trailing = parse_lazy(e, start, end, records, &histograms, 2, 1)
	case Brotli_Level(3):
		total, trailing = parse_lazy(e, start, end, records, &histograms, 4, 2)
	case:
		total, trailing = parse_lazy(e, start, end, records, &histograms, 8, 2)
	}

	// The literals after the last copy: a command whose copy is never read.
	trailing_symbol := command_symbol(insert_code(trailing), 0, true)

	if trailing > 0 {
		histograms.command[trailing_symbol] += 1

		for value in src[end - trailing:end] {
			histograms.literal[value] += 1
		}
	}

	// The codes may be built from counts evened out; the sizes come from
	// the true ones.
	counted := &histograms
	evened: Fast_Histograms = ---
	built := counted

	if e.level >= SMOOTH_LEVEL_MIN {
		evened = histograms
		built = &evened
		smooth_for_rle(evened.literal[:])
		smooth_for_rle(evened.command[:])
		smooth_for_rle(evened.distance[:])
	}

	write_plain_header(w, end - start, last)

	// Every length and code is written by the builder, every table entry below.
	literal_lengths: [LITERAL_ALPHABET]u8 = ---
	literal_codes: [LITERAL_ALPHABET]u16 = ---
	command_lengths: [COMMAND_ALPHABET]u8 = ---
	command_codes: [COMMAND_ALPHABET]u16 = ---
	distance_lengths: [PLAIN_DISTANCE_ALPHABET]u8 = ---
	distance_codes: [PLAIN_DISTANCE_ALPHABET]u16 = ---
	build_and_write_code(e, built.literal[:], literal_lengths[:], literal_codes[:], true)
	build_and_write_code(e, built.command[:], command_lengths[:], command_codes[:], true)
	build_and_write_code(e, built.distance[:], distance_lengths[:], distance_codes[:], true)

	// The counts and the codes give the exact size: data that does not
	// shrink is stored without being coded first.
	literal_table: [LITERAL_ALPHABET]u32 = ---
	command_table: [COMMAND_ALPHABET]u32 = ---
	coded := (len(w.out) - mark_size) * 8 + int(w.count) - int(mark_count)

	for &entry, value in literal_table {
		entry = u32(literal_codes[value]) | u32(literal_lengths[value]) << 16
		coded += int(counted.literal[value]) * int(literal_lengths[value])
	}

	for &entry, symbol in command_table {
		entry = u32(command_codes[symbol]) | u32(command_lengths[symbol]) << 16
		coded += int(counted.command[symbol]) * int(command_lengths[symbol] + COMMAND_EXTRA[symbol])
	}

	for count, symbol in counted.distance {
		extra := (symbol - 14) >> 1 if symbol >= 16 else 0
		coded += int(count) * (int(distance_lengths[symbol]) + extra)
	}

	raw := (^runtime.Raw_Dynamic_Array)(&w.out)

	if coded > (end - start + 4) * 8 {
		e.ring = ring
		raw.len = mark_size
		w.accumulator = mark_accumulator
		w.count = mark_count

		return write_stored_meta_block(w, src[start:end], last)
	}

	if raw.len + coded / 8 + 16 > raw.cap {
		reserve(&w.out, max(raw.cap * 2, raw.len + coded / 8 + 16)) or_return
	}

	b := Fast_Bits{ w.accumulator, w.count, uintptr(raw.data) + uintptr(raw.len) }
	fast_flush(&b)
	position := start

	for record in records[:total] {
		fast_command(
			&b,
			&command_table,
			&literal_table,
			src[position:][:record.insert_length],
			record.copy_length,
			int(record.symbol),
		)

		if record.distance_symbol != 0 {
			prefix := record.distance_symbol - 1
			fast_put(&b, u64(distance_codes[prefix]), uint(distance_lengths[prefix]))
			fast_put(&b, u64(record.distance_extra), uint(record.distance_bits))
			fast_flush(&b)
		}

		position += int(record.insert_length) + int(record.copy_length)
	}

	if trailing > 0 {
		fast_command(&b, &command_table, &literal_table, src[position:end], 2, trailing_symbol)
	}

	raw.len = int(b.out - uintptr(raw.data))
	w.accumulator = b.accumulator
	w.count = b.count
	assert((len(w.out) - mark_size) * 8 + int(w.count) - int(mark_count) == coded)

	return nil
}

// Levels 10 and 11: every match of a block is cached once, then the block is
// parsed as a shortest path under a bit-cost model taken from the previous
// parse, a few times over.

Cached_Match :: struct {
	// Bytes covered, and the copy length that codes them: they differ for a
	// transformed static dictionary word.
	length:      u32,
	copy_length: u32,
	distance:    u32,
}

// The cheapest command that ends at a position.
Node :: struct {
	insert:      u32,
	length:      u32,
	copy_length: u32,
	distance:    u32,
	// Recent distances after that command.
	ring:        Ring,
}

// A position commands may start from: the end of a cheap command.
Start :: struct {
	position: int,
	// Cost of its node less the literal cost of everything before it.
	relative: f64,
	ring:     Ring,
}

Model :: struct {
	command:     [COMMAND_ALPHABET]f32,
	// Cheapest command symbol.
	command_min: f32,
	// Command symbol and copy extra bits by insert and copy code, and the same
	// for the symbols that stand for the last distance as well.
	pair:        [INSERT_CODES][COPY_CODES]f32,
	implicit:    [IMPLICIT_INSERT_CODES][IMPLICIT_COPY_CODES]f32,
	distance:    [DISTANCE_CONTEXTS][DISTANCE_ALPHABET]f32,
	postfix:     uint,
	direct:      uint,
}

Word_Class :: enum u8 {
	Plain,
	Capital,
	Upper,
}

// Dictionary transforms that share a prefix and a letter case.
Transform_Group :: struct {
	prefix: string,
	class:  Word_Class,
	first:  u8,
	count:  u8,
}

// Literal estimates run low: they come from histograms that the next parse
// thins out. Measured on text, markup, JSON and binaries.
LITERAL_BIAS :: 1.1
TREE_BUCKET_BITS :: 17
TREE_DEPTH :: 64
// Trees order positions by their next TREE_COMPARE bytes.
TREE_COMPARE :: 128
// Positions before the current one scanned for two and three byte matches.
NEAR_RANGE :: 64
// Starts tried with the recent distances, and with the cached matches.
STARTS_RECENT :: 5
STARTS_MATCHED :: 2
INSERT_CODES :: 24
COPY_CODES :: 24
// Codes below these share symbols that carry the last distance.
IMPLICIT_INSERT_CODES :: 8
IMPLICIT_COPY_CODES :: 16
COPY_CODE_TABLE :: 2120
// Longest text a transformed dictionary word can cover.
DICTIONARY_COVER_MAX :: 37
// The matches cached for a block are bounded. A position keeps its
// OPTIMAL_MATCHES_PER_POSITION longest; once the block's cache holds more than
// OPTIMAL_MATCHES_PER_BYTE per position so far, plus one position's worth, a
// position keeps only its longest. Text and binaries never reach either (their
// outputs are unchanged); the cache of a block of n bytes then holds at most
// OPTIMAL_MATCHES_PER_BYTE * n + OPTIMAL_MATCHES_PER_POSITION matches, and
// OPTIMAL_MATCHES_FOUND more while one position's are trimmed.
OPTIMAL_MATCHES_PER_POSITION :: 32
OPTIMAL_MATCHES_PER_BYTE :: 4
// The most matches one position finds: near ones, the tree's, dictionary words.
OPTIMAL_MATCHES_FOUND :: 2 + TREE_DEPTH + DICTIONARY_COVER_MAX + 1

Optimal :: struct {
	nodes:        []Node,
	// costs[i]: cost of the cheapest command that ends at i, infinite when
	// none does. Kept apart from the nodes: it is read far more than they are.
	costs:        []f64,
	scanned:      Scanned,
	matches:      [dynamic]Cached_Match,
	match_start:  []u32,
	literal_cost: []f32,
	// literal_sum[i]: cost of the first i literals of the block.
	literal_sum:  []f64,
	// Ends of the commands on the cheapest path, last first.
	path:         [dynamic]u32,
	model:        Model,
	tree_cost:    [LITERAL_CONTEXTS][LITERAL_ALPHABET]f32,
	// Binary trees of positions, one per hash bucket; forest holds the two
	// children of every window position.
	roots:        []u32,
	forest:       []u32,
	forest_mask:  int,
	copy_codes:   [COPY_CODE_TABLE]u8,
	groups:       [TRANSFORM_COUNT]Transform_Group,
	members:      [TRANSFORM_COUNT]u8,
	group_count:  int,
	// Per byte, the groups whose prefix may start with it, as bits.
	group_leads:  [256]u16,
	// The longest copy at a recent distance that relax offered from the
	// current node when it is longer than OPTIMAL_LONG, zero otherwise.
	recent_long:  int,
}

optimal_make :: proc(
	e: ^Brotli_Encoder,
	block_max: int,
	allocator: runtime.Allocator,
) -> (o: ^Optimal, err: runtime.Allocator_Error) {
	o = new(Optimal, allocator) or_return

	defer if err != nil {
		optimal_destroy(o, allocator)
		o = nil
	}

	window := 1 << BROTLI_WINDOW_BITS_MIN

	for window < min(len(e.src), e.window_max + 1) {
		window <<= 1
	}

	o.forest_mask = window - 1
	o.forest = make([]u32, 2 * window, allocator) or_return
	o.roots = make([]u32, 1 << TREE_BUCKET_BITS, allocator) or_return

	for &root in o.roots {
		root = NIL
	}

	o.nodes = make([]Node, block_max + 1, allocator) or_return
	o.costs = make([]f64, block_max + 1, allocator) or_return
	o.match_start = make([]u32, block_max + 1, allocator) or_return
	o.literal_cost = make([]f32, block_max, allocator) or_return
	o.literal_sum = make([]f64, block_max + 1, allocator) or_return
	o.matches = make([dynamic]Cached_Match, allocator) or_return
	o.path = make([dynamic]u32, allocator) or_return

	for length in 0 ..< COPY_CODE_TABLE {
		o.copy_codes[length] = u8(copy_code(max(length, 2)))
	}

	group_transforms(o)

	return o, nil
}

optimal_destroy :: proc(o: ^Optimal, allocator: runtime.Allocator) {
	if o == nil {
		return
	}

	delete(o.forest, allocator)
	delete(o.roots, allocator)
	delete(o.nodes, allocator)
	delete(o.costs, allocator)
	delete(o.match_start, allocator)
	delete(o.literal_cost, allocator)
	delete(o.literal_sum, allocator)
	delete(o.matches)
	delete(o.path)
	free(o, allocator)
}

// Groups the transforms that keep a whole word by prefix and letter case.
group_transforms :: proc(o: ^Optimal) {
	grouped: [TRANSFORM_COUNT]bool
	members := 0

	for transform, id in TRANSFORMS {
		class, whole := word_class(transform.kind)

		if !whole || grouped[id] {
			continue
		}

		group := Transform_Group{ transform.prefix, class, u8(members), 0 }

		for other, other_id in TRANSFORMS[id:] {
			other_class, other_whole := word_class(other.kind)

			if other_whole && other_class == class && other.prefix == transform.prefix {
				grouped[id + other_id] = true
				o.members[members] = u8(id + other_id)
				members += 1
				group.count += 1
			}
		}

		o.groups[o.group_count] = group
		o.group_count += 1
	}

	assert(o.group_count <= 16)

	for &leads, value in o.group_leads {
		for group, index in o.groups[:o.group_count] {
			if len(group.prefix) == 0 || group.prefix[0] == u8(value) {
				leads |= 1 << uint(index)
			}
		}
	}
}

word_class :: proc(kind: u8) -> (class: Word_Class, whole: bool) {
	switch Transform_Kind(kind) {
	case .Identity:
		return .Plain, true
	case .Uppercase_First:
		return .Capital, true
	case .Uppercase_All:
		return .Upper, true
	case .Omit_Last_1, .Omit_Last_9, .Omit_First_1, .Omit_First_9:
	}

	return .Plain, false
}

// Parses src[start:end] into e.commands.
parse_optimal :: proc(
	e: ^Brotli_Encoder,
	o: ^Optimal,
	block: ^Meta_Block,
	start,
	end: int,
) -> runtime.Allocator_Error {
	ring := e.ring
	collect_matches(e, o, start, end) or_return

	// First model: every byte as a literal, flat command and distance costs.
	push_command(e, end, end - start, 0, 0, 0) or_return
	gather(e, block, start, end, false) or_return
	set_model(e, o, block, start, end, true)
	iterations := OPTIMAL_ITERATIONS if e.level >= .Optimal else OPTIMAL_ITERATIONS - 1

	for iteration in 0 ..< iterations {
		clear(&e.commands)
		e.ring = ring
		shortest_path(e, o, start, end) or_return

		// The caller models the final parse together with its neighbours.
		if iteration + 1 < iterations {
			gather(e, block, start, end, false) or_return
			set_model(e, o, block, start, end, false)
		}
	}

	return nil
}

// ------------------------------------------------------------- match finding

is_upper :: #force_inline proc(value: u8) -> bool {
	return value >= 'A' && value <= 'Z'
}

is_lower :: #force_inline proc(value: u8) -> bool {
	return value >= 'a' && value <= 'z'
}

to_lower :: #force_inline proc(value: u8) -> u8 {
	return value | 0x20 if is_upper(value) else value
}

// Byte `index` of a dictionary word as text of the given case shows it.
cased :: #force_inline proc(value: u8, index: int, class: Word_Class) -> u8 {
	if is_lower(value) && (class == .Upper || class == .Capital && index == 0) {
		return value ~ 0x20
	}

	return value
}

starts_with :: #force_inline proc(
	src: []u8,
	position,
	limit: int,
	text: string,
) -> bool #no_bounds_check {
	if len(text) > limit {
		return false
	}

	for index in 0 ..< len(text) {
		if src[position + index] != text[index] {
			return false
		}
	}

	return true
}

// Words found per covered length, and the lengths that have one.
Found_Words :: struct {
	lengths: u64,
	words:   [DICTIONARY_COVER_MAX + 1]Cached_Match,
}

// Bytes two texts start with alike, `limit` at most.
shared_length :: #force_inline proc(a, b: [^]u8, limit: int) -> int #no_bounds_check {
	length := 0

	when ODIN_ENDIAN == .Little {
		for length + 8 <= limit {
			difference :=
				intrinsics.unaligned_load((^u64)(&a[length])) ~
				intrinsics.unaligned_load((^u64)(&b[length]))

			if difference != 0 {
				return length + int(intrinsics.count_trailing_zeros(difference)) >> 3
			}

			length += 8
		}
	}

	for length < limit && a[length] == b[length] {
		length += 1
	}

	return length
}

offer_word :: #force_inline proc(found: ^Found_Words, covered, size, distance: int) {
	slot := &found.words[covered]
	had := found.lengths & (1 << uint(covered)) != 0

	if !had || u32(distance) < slot.distance {
		slot^ = { u32(covered), u32(size), u32(distance) }
		found.lengths |= 1 << uint(covered)
	}
}

// Every way a static dictionary word, transformed or not, spells the text at
// `position`: the cheapest reference for each covered length.
dictionary_matches :: proc(
	o: ^Optimal,
	src: []u8,
	position,
	limit,
	reach: int,
	found: ^Found_Words,
) #no_bounds_check {
	for leads := o.group_leads[src[position]]; leads != 0; leads &= leads - 1 {
		group := o.groups[intrinsics.count_trailing_zeros(leads)]
		lead := len(group.prefix)

		if lead + 4 > limit || !starts_with(src, position, limit, group.prefix) {
			continue
		}

		at := position + lead
		room := limit - lead

		if group.class != .Plain && !is_upper(src[at]) {
			continue
		}

		key: u32

		for index in 0 ..< 4 {
			value := src[at + index]

			if group.class == .Upper || group.class == .Capital && index == 0 {
				value = to_lower(value)
			}

			key |= u32(value) << uint(8 * index)
		}

		hash := key * 0x1e35a7bd
		filter := hash >> (32 - DICTIONARY_FILTER_BITS)

		// Text as it stands is what a word has to start with, and most
		// of it starts none. A change of case can meet a word the filter
		// does not know under these four bytes: those go and look.
		if group.class == .Plain && DICTIONARY_FILTER[filter >> 6] & (1 << (filter & 63)) == 0 {
			continue
		}

		word := WORD_HEAD[hash >> (32 - DICTIONARY_HASH_BITS)]

		for steps := 0; word != DICTIONARY_NONE && steps < 64; steps += 1 {
			size := int(WORD_LENGTH[word])
			index := int(word) - int(DICTIONARY_FIRST[size])
			offset := int(DICTIONARY_OFFSET[size]) + index * size
			word = WORD_NEXT[word]
			matched := 0

			// A word as it stands goes by eight bytes at a time.
			if group.class == .Plain {
				matched = shared_length(
					raw_data(src)[at:],
					raw_data(DICTIONARY)[offset:],
					min(size, room),
				)
			}

			for group.class != .Plain && matched < min(size, room) {
				value := DICTIONARY[offset + matched]

				// Bytes from 0xc0 up make the uppercase transforms touch
				// their neighbours: leave those words to the plain form.
				if group.class != .Plain && value >= 0xc0 { break }
				if src[at + matched] != cased(value, matched, group.class) { break }

				matched += 1
			}

			base := reach + 1 + index
			omit := size - matched

			if lead == 0 && group.class == .Plain && omit >= 1 && omit <= 9 && matched >= 4 {
				offer_word(
					found,
					matched,
					size,
					base + int(OMIT_LAST_TRANSFORM[omit]) << DICTIONARY_SIZE_BITS[size],
				)
			}

			if omit != 0 {
				continue
			}

			for id in o.members[group.first:][:group.count] {
				suffix := TRANSFORMS[id].suffix

				if starts_with(src, at + size, room - size, suffix) {
					offer_word(
						found,
						lead + size + len(suffix),
						size,
						base + int(id) << DICTIONARY_SIZE_BITS[size],
					)
				}
			}
		}
	}
}

// Stores `position` in its tree and, when `collect`, appends the matches
// longer than `best` met on the way down, nearest first per length.
tree_search :: proc(
	e: ^Brotli_Encoder,
	o: ^Optimal,
	position,
	limit,
	best: int,
	collect: bool,
) -> (longest: int, err: runtime.Allocator_Error) #no_bounds_check {
	src := e.src
	longest = best
	reach := min(position, e.window_max)
	compare := min(limit, TREE_COMPARE)
	// Only positions with a full comparison length enter the trees.
	store := limit >= TREE_COMPARE
	key := hash4(src, position) >> (32 - TREE_BUCKET_BITS)
	candidate := o.roots[key]
	left := 2 * (position & o.forest_mask)
	right := left + 1
	left_length := 0
	right_length := 0

	if store {
		o.roots[key] = u32(position)
	}

	for depth := TREE_DEPTH; ; depth -= 1 {
		distance := position - int(candidate)

		if candidate == NIL || distance <= 0 || distance > reach || depth == 0 {
			if store {
				o.forest[left] = NIL
				o.forest[right] = NIL
			}

			break
		}

		other := int(candidate)
		children := 2 * (other & o.forest_mask)

		length := min(left_length, right_length)
		length += common_length(src, other + length, position + length, limit - length)

		if collect && length > longest {
			longest = length
			append(&o.matches, Cached_Match{ u32(length), u32(length), u32(distance) }) or_return
		}

		if length >= compare {
			if store {
				o.forest[left] = o.forest[children]
				o.forest[right] = o.forest[children + 1]
			}

			break
		}

		if src[position + length] > src[other + length] {
			left_length = length

			if store {
				o.forest[left] = candidate
			}

			left = children + 1
			candidate = o.forest[left]
		} else {
			right_length = length

			if store {
				o.forest[right] = candidate
			}

			right = children
			candidate = o.forest[right]
		}
	}

	return
}

// Appends the nearest match of two bytes and the nearest longer one within
// NEAR_RANGE of `position`, and returns the length of the longer, 1 for none.
near_matches :: proc(
	o: ^Optimal,
	src: []u8,
	position,
	limit: int,
) -> (best: int, err: runtime.Allocator_Error) #no_bounds_check {
	best = 1
	distance := 1

	when ODIN_ENDIAN == .Little {
		// Eight distances at a time while the words stay inside the text:
		// byte k of them belongs to distance + 7 - k.
		if position >= NEAR_RANGE {
			first := u64(src[position]) * BYTE_ONES
			second := u64(src[position + 1]) * BYTE_ONES

			for ; distance <= NEAR_RANGE && best <= 2; distance += 8 {
				before := intrinsics.unaligned_load((^u64)(&src[position - distance - 7]))
				after := intrinsics.unaligned_load((^u64)(&src[position - distance - 6]))
				pairs := zero_bytes(before ~ first) & zero_bytes(after ~ second)

				for pairs != 0 && best <= 2 {
					slot := bits.len(uint(pairs)) - 1
					pairs &~= 1 << uint(slot)
					near := distance + 7 - slot
					length := common_length(src, position - near, position, limit)

					if length > best {
						best = length
						append(
							&o.matches,
							Cached_Match{ u32(length), u32(length), u32(near) },
						) or_return
					}
				}
			}

			return
		}
	}

	for ; distance <= min(position, NEAR_RANGE) && best <= 2; distance += 1 {
		other := position - distance

		if src[other] != src[position] || src[other + 1] != src[position + 1] {
			continue
		}

		length := common_length(src, other, position, limit)

		if length > best {
			best = length
			append(&o.matches, Cached_Match{ u32(length), u32(length), u32(distance) }) or_return
		}
	}

	return
}

// Caches, per position, its matches by increasing length: the nearest two and
// three byte ones, the tree's, then static dictionary words longer than those.
collect_matches :: proc(
	e: ^Brotli_Encoder,
	o: ^Optimal,
	start,
	end: int,
) -> runtime.Allocator_Error #no_bounds_check {
	src := e.src
	clear(&o.matches)
	reserve(
		&o.matches,
		OPTIMAL_MATCHES_PER_BYTE * (end - start) +
			OPTIMAL_MATCHES_PER_POSITION +
			OPTIMAL_MATCHES_FOUND,
	) or_return

	for position := start; position < end; position += 1 {
		o.match_start[position - start] = u32(len(o.matches))
		limit := end - position

		if limit < 4 {
			continue
		}

		reach := min(position, e.window_max)
		first := len(o.matches)
		best := near_matches(o, src, position, limit) or_return

		if best < limit {
			best = tree_search(e, o, position, limit, best, true) or_return
		}

		if best <= OPTIMAL_LONG {
			found: Found_Words = ---
			found.lengths = 0
			dictionary_matches(o, src, position, limit, reach, &found)
			shortest := uint(min(max(best + 1, 4), len(found.words)))

			for lengths := found.lengths >> shortest << shortest;
			    lengths != 0;
			    lengths &= lengths - 1 {
				append(&o.matches, found.words[intrinsics.count_trailing_zeros(lengths)]) or_return
			}

			kept := len(o.matches) - first

			if kept > OPTIMAL_MATCHES_PER_POSITION {
				copy(o.matches[first:], o.matches[len(o.matches) - OPTIMAL_MATCHES_PER_POSITION:])
				kept = OPTIMAL_MATCHES_PER_POSITION
			}

			if kept > 1 &&
			   first + kept >
			       OPTIMAL_MATCHES_PER_BYTE * (position - start + 1) +
			           OPTIMAL_MATCHES_PER_POSITION {
				o.matches[first] = o.matches[first + kept - 1]
				kept = 1
			}

			resize(&o.matches, first + kept) or_return

			continue
		}

		// A long match is taken whole: keep it alone and only index its tail.
		o.matches[first] = o.matches[len(o.matches) - 1]
		resize(&o.matches, first + 1) or_return
		stop := position + best
		tail := max(position + 1, stop - TREE_COMPARE / 2)

		for position += 1; position < stop; position += 1 {
			o.match_start[position - start] = u32(len(o.matches))

			if position >= tail && end - position >= TREE_COMPARE {
				tree_search(e, o, position, end - position, 0, false) or_return
			}
		}

		position -= 1
	}

	o.match_start[end - start] = u32(len(o.matches))

	return nil
}

// ---------------------------------------------------------------- cost model

symbol_costs :: proc(histogram: []u32, costs: []f32, fallback: f32) {
	total: u64

	for frequency in histogram {
		total += u64(frequency)
	}

	if total == 0 {
		for &cost in costs {
			cost = fallback
		}

		return
	}

	scale := math.log2(f64(total))
	missing := f32(scale + 1.5)

	for frequency, symbol in histogram {
		costs[symbol] = missing if frequency == 0 else f32(scale - math.log2(f64(frequency)))
	}
}

set_model :: proc(
	e: ^Brotli_Encoder,
	o: ^Optimal,
	block: ^Meta_Block,
	start,
	end: int,
	flat: bool,
) {
	src := e.src

	for tree in 0 ..< block.literal_trees {
		symbol_costs(
			block.literal_histogram[tree * LITERAL_ALPHABET:][:LITERAL_ALPHABET],
			o.tree_cost[tree][:],
			8,
		)
	}

	for position in start ..< end {
		tree := block.literal_map[literal_context(src, position, block.mode)]
		o.literal_cost[position - start] = o.tree_cost[tree][src[position]] * LITERAL_BIAS
		o.literal_sum[position - start + 1] =
			o.literal_sum[position - start] +
			f64(o.literal_cost[position - start])
	}

	o.model.postfix = block.postfix
	o.model.direct = block.direct

	if flat {
		for &cost, symbol in o.model.command {
			cost = 5.5 if symbol < 128 else 7
		}

		o.model.command_min = 5.5

		for &costs in o.model.distance {
			for &cost, symbol in costs {
				cost = 4 if symbol < 16 else 4.5
			}
		}

		pair_costs(&o.model)

		return
	}

	symbol_costs(block.command_histogram[:COMMAND_ALPHABET], o.model.command[:], 8)
	o.model.command_min = math.INF_F32

	for cost in o.model.command {
		o.model.command_min = min(o.model.command_min, cost)
	}

	for &costs, slot in o.model.distance {
		symbol_costs(
			block.distance_histogram[int(block.distance_map[slot]) *
				DISTANCE_ALPHABET:][:DISTANCE_ALPHABET],
			costs[:],
			6,
		)
	}

	pair_costs(&o.model)
}

// Tabulates the command costs the shortest path asks for per copy length.
pair_costs :: proc(model: ^Model) {
	for insert in 0 ..< INSERT_CODES {
		for copy in 0 ..< COPY_CODES {
			model.pair[insert][copy] = command_cost(model, insert, copy, false)
		}
	}

	for insert in 0 ..< IMPLICIT_INSERT_CODES {
		for copy in 0 ..< IMPLICIT_COPY_CODES {
			model.implicit[insert][copy] = command_cost(model, insert, copy, true)
		}
	}
}

// ------------------------------------------------------------- shortest path

// Bits of the command symbol and the copy length's extra bits.
command_cost :: proc(model: ^Model, insert, copy: int, implicit: bool) -> f32 {
	cell := COMMAND_CELLS[insert >> 3][copy >> 3]

	if implicit {
		cell -= 2
	}

	return model.command[cell << 6 | (insert & 7) << 3 | copy & 7] + f32(COPY_EXTRA[copy])
}

copy_code_of :: #force_inline proc(o: ^Optimal, length: int) -> int #no_bounds_check {
	return int(o.copy_codes[length]) if length < COPY_CODE_TABLE else 23
}

// Longest copy of a copy code.
copy_code_last :: #force_inline proc(copy: int) -> int #no_bounds_check {
	return int(COPY_BASE[copy]) + 1 << COPY_EXTRA[copy] - 1
}

// Offers the nodes that copies of first..=last bytes from `at` reach a command
// of `cost` bits: one copy code, so one cost, for all of them. `omit` is what a
// dictionary word's copy length has over the bytes it covers.
offer_sizes :: #force_inline proc(
	o: ^Optimal,
	at,
	first,
	last: int,
	cost: f64,
	run,
	distance,
	omit: int,
	ring: Ring,
) #no_bounds_check {
	for size in first ..= last {
		if cost < o.costs[at + size] {
			o.costs[at + size] = cost
			o.nodes[at + size] = { u32(run), u32(size), u32(size + omit), u32(distance), ring }
		}
	}
}

// Keeps the cheapest starts, as many as `starts` holds, cheapest first and
// the older first among equals.
push_start :: #force_inline proc(starts: []Start, count: ^int, start: Start) #no_bounds_check {
	slot := count^

	if slot == len(starts) {
		// Full: only a start cheaper than the dearest enters, in its place.
		slot -= 1

		if starts[slot].relative <= start.relative {
			return
		}

	} else {
		count^ += 1
	}

	for slot > 0 && starts[slot - 1].relative > start.relative {
		starts[slot] = starts[slot - 1]
		slot -= 1
	}

	starts[slot] = start
}

BYTE_ONES :: 0x0101010101010101
BYTE_LOWS :: 0x7f7f7f7f7f7f7f7f
RECENT_ALL :: 0xffff

// Recent-distance candidates of the seven bytes around the newest distance,
// farthest first, as bits by candidate number.
RECENT_ORDER: [128]u16

@(init)
fill_recent_order :: proc "contextless" () {
	for set in 0 ..< len(RECENT_ORDER) {
		for candidate in 0 ..< 16 {
			slot := 3 - int(CACHE_OFFSET[candidate])

			if CACHE_INDEX[candidate] == 0 && set & (1 << uint(slot)) != 0 {
				RECENT_ORDER[set] |= 1 << uint(candidate)
			}
		}
	}
}

// One bit per byte of `word` that is zero, the first byte lowest.
zero_bytes :: #force_inline proc(word: u64) -> int {
	flags := ~((word & BYTE_LOWS + BYTE_LOWS) | word | BYTE_LOWS)

	return int((flags >> 7) * 0x0102040810204080 >> 56)
}

// The recent-distance candidates, as bits by number, that have `best` bytes
// in the byte the text has there: only those can go past `best`. Sixteen
// candidates are seven bytes around each of the two newest distances and one
// at each of the older two, so two words and two bytes answer for all. Every
// candidate when a word would reach outside the text.
recent_candidates :: #force_inline proc(
	src: []u8,
	ring: ^Ring,
	position,
	best: int,
) -> int #no_bounds_check {
	when ODIN_ENDIAN == .Little {
		first := int(ring[0])
		second := int(ring[1])
		third := int(ring[2])
		fourth := int(ring[3])

		if first < 5 || first + 3 > position || second < 5 || second + 3 > position {
			return RECENT_ALL
		}

		if third < 1 || third > position || fourth < 1 || fourth > position {
			return RECENT_ALL
		}

		at := position + best
		value := src[at]
		spread := u64(value) * BYTE_ONES
		near := int(
			RECENT_ORDER[zero_bytes(intrinsics.unaligned_load((^u64)(&src[at - first - 3])) ~
				spread) &
				127],
		)
		far := int(
			RECENT_ORDER[zero_bytes(intrinsics.unaligned_load((^u64)(&src[at - second - 3])) ~
				spread) &
				127],
		)
		// The second newest distance has candidate 1 and, for its
		// neighbours, 10 to 15 where the newest has 4 to 9.
		set := near | (far & 1) << 1 | (far >> 4) << 10

		if src[at - third] == value {
			set |= 1 << 2
		}

		if src[at - fourth] == value {
			set |= 1 << 3
		}

		return set
	} else {
		return RECENT_ALL
	}
}

// What the copies offered from one start at one node have in common.
Offer :: struct {
	at:       int,
	position: int,
	limit:    int,
	reach:    int,
	run:      int,
	insert:   int,
	// Cost up to the copy: the start, the literals and their extra bits.
	base:     f64,
	ring:     Ring,
}

// Offers the copies at the recent distances that are longer than `best`.
recent_copies :: #force_inline proc(
	src: []u8,
	o: ^Optimal,
	offer: ^Offer,
	best: int,
) #no_bounds_check {
	best := best
	model := &o.model
	at := offer.at
	position := offer.position
	limit := offer.limit
	insert := offer.insert
	pair := &model.pair[insert]

	if best >= limit {
		return
	}

	candidates := recent_candidates(src, &offer.ring, position, best)

	for candidates != 0 {
		index := int(intrinsics.count_trailing_zeros(candidates))
		candidates &= candidates - 1
		distance := int(offer.ring[CACHE_INDEX[index]]) + int(CACHE_OFFSET[index])

		if distance <= 0 || distance > offer.reach || index != 0 && distance == int(offer.ring[0]) {
			continue
		}

		if src[position + best] != src[position - distance + best] {
			continue
		}

		length := common_length(src, position - distance, position, limit)
		ring := offer.ring

		if index != 0 {
			ring_push(&ring, distance)
		}

		size := best + 1
		last_distance := index == 0 && insert < IMPLICIT_INSERT_CODES

		if length > OPTIMAL_LONG {
			size = length
			o.recent_long = max(o.recent_long, length)
		}

		for size <= length {
			copy := copy_code_of(o, size)
			last := min(length, copy_code_last(copy))
			cost := offer.base

			if last_distance && copy < IMPLICIT_COPY_CODES {
				cost += f64(model.implicit[insert][copy])
			} else {
				cost += f64(pair[copy])
				cost += f64(model.distance[distance_context(u32(size))][index])
			}

			offer_sizes(o, at, size, last, cost, offer.run, distance, 0, ring)
			size = last + 1
		}

		if length <= best {
			continue
		}

		best = length

		if best >= limit {
			break
		}

		// Later candidates have to pass at the new length.
		candidates &= recent_candidates(src, &offer.ring, position, best)
	}
}

// Offers the cached matches of the node at their lengths from `shortest` up.
cached_copies :: #force_inline proc(
	o: ^Optimal,
	offer: ^Offer,
	shortest: int,
	cached: []Cached_Match,
) #no_bounds_check {
	model := &o.model
	pair := &model.pair[offer.insert]
	size := shortest

	for match in cached {
		top := int(match.length)

		// Nothing left to offer: the lengths it has are taken or ruled out.
		if top < size {
			continue
		}

		distance := int(match.distance)
		word := distance > offer.reach
		symbol, extra_bits, _ := distance_prefix(u32(distance) + 15, model.postfix, model.direct)
		ring := offer.ring

		if !word {
			ring_push(&ring, distance)
		}

		if size < top && (word || top > OPTIMAL_LONG) {
			size = top
		}

		// A word is one copy, whose length says which word.
		omit := int(match.copy_length) - top if word else 0

		for size <= top {
			coded := size + omit
			copy := copy_code_of(o, coded)
			last := top if word else min(top, copy_code_last(copy))
			cost :=
				offer.base +
				f64(pair[copy]) +
				f64(model.distance[distance_context(u32(coded))][symbol]) +
				f64(extra_bits)
			offer_sizes(o, offer.at, size, last, cost, offer.run, distance, omit, ring)
			size = last + 1
		}
	}
}

// The scan for the shortest copy from a node that could still beat what
// already reaches the nodes ahead: lengths below `shortest` cannot. The bound
// is the cheapest command, one more bit per length-code bucket.
Scan :: struct {
	shortest:   int,
	bucket:     int,
	bucket_end: int,
	// Bits the bound has gained so far.
	raises:     int,
}

// The scan of the cheapest start at the node before, kept to go on from.
Scanned :: struct {
	at:       int,
	// Its bound for the shortest copies.
	floor:    f64,
	shortest: int,
}

scan_raise :: #force_inline proc(scan: ^Scan, floor: ^f64) {
	floor^ += 1
	scan.raises += 1
	scan.bucket_end += scan.bucket
	scan.bucket *= 2
}

// Starts the scan at node `at` from what the node before found, when the
// bound has not come down since: a node that was within the bound one byte
// further from there is within it now, costs only ever falling, unless it
// was the first of its bucket then, where the bound had one bit more. Those
// few are looked at; the scan goes on after the last node known.
scan_resume :: #force_inline proc(o: ^Optimal, scan: ^Scan, at: int, floor: ^f64) #no_bounds_check {
	if o.scanned.at + 1 != at || floor^ < o.scanned.floor {
		return
	}

	known := max(o.scanned.shortest - 1, scan.shortest)

	for scan.bucket_end <= known {
		if o.costs[at + scan.bucket_end - 1] > floor^ {
			known = scan.bucket_end - 1

			break
		}

		scan_raise(scan, floor)
	}

	scan.shortest = known
}

// Offers, from every start, the copies that begin at node `at`.
relax :: proc(
	e: ^Brotli_Encoder,
	o: ^Optimal,
	starts: []Start,
	at,
	position,
	limit: int,
	cached: []Cached_Match,
) #no_bounds_check {
	costs := o.costs

	// Below the top level only the cheapest start is extended.
	matched := STARTS_MATCHED if e.level >= .Optimal else 1

	// The starts come cheapest first, so no start's bound lies below that of
	// the one before it and each scan goes on where the last one stopped.
	scan := Scan{ 2, 4, 10, 0 }

	for start, rank in starts {
		run := at - start.position
		insert := insert_code(run)
		arrival := start.relative + o.literal_sum[at]
		lowest := arrival + f64(o.model.command_min)
		floor := lowest

		// One at a time, as the scan itself adds them: the sums must agree.
		for _ in 0 ..< scan.raises {
			floor += 1
		}

		if rank == 0 {
			scan_resume(o, &scan, at, &floor)
		}

		for scan.shortest <= limit && costs[at + scan.shortest] <= floor {
			scan.shortest += 1

			if scan.shortest == scan.bucket_end {
				scan_raise(&scan, &floor)
			}
		}

		if rank == 0 {
			o.scanned = { at, lowest, scan.shortest }
		}

		offer := Offer{
			at,
			position,
			limit,
			min(position, e.window_max),
			run,
			insert,
			arrival + f64(INSERT_EXTRA[insert]),
			start.ring,
		}

		recent_copies(e.src, o, &offer, scan.shortest - 1)

		if rank < matched {
			cached_copies(o, &offer, scan.shortest, cached)
		}
	}
}

shortest_path :: proc(
	e: ^Brotli_Encoder,
	o: ^Optimal,
	start,
	end: int,
) -> runtime.Allocator_Error #no_bounds_check {
	count := end - start
	nodes := o.nodes[:count + 1]
	costs := o.costs[:count + 1]

	for &cost in costs {
		cost = math.INF_F64
	}

	costs[0] = 0
	nodes[0] = { ring = e.ring }
	o.scanned = { at = -2 }
	// Below the top level only the cheapest start is extended.
	starts: [STARTS_RECENT]Start
	kept := STARTS_RECENT if e.level >= .Optimal else 1
	started := 0
	skip := 0

	for at in 0 ..< count {
		// Only ends of commands that beat plain literals are worth starting from.
		if costs[at] <= o.literal_sum[at] {
			push_start(
				starts[:kept],
				&started,
				{ at, costs[at] - o.literal_sum[at], nodes[at].ring },
			)
		}

		if skip > 0 {
			skip -= 1
			continue
		}

		limit := count - at

		if limit < 2 {
			continue
		}

		cached := o.matches[o.match_start[at]:o.match_start[at + 1]]
		o.recent_long = 0
		relax(e, o, starts[:started], at, start + at, limit, cached)

		// A long match is taken whole: nothing inside it starts a copy. That
		// holds for a long copy at a recent distance too, which the match
		// cache may not hold: measuring it again at every node inside it
		// would cost time quadratic in its length.
		if len(cached) == 1 && int(cached[0].length) > OPTIMAL_LONG {
			skip = int(cached[0].length) - 1
		}

		if o.recent_long > 0 {
			skip = max(skip, o.recent_long - 1)
		}
	}

	// The block ends with whatever literals follow the cheapest last command.
	last := 0
	cheapest := math.INF_F64

	for cost, at in costs {
		total := cost + o.literal_sum[count] - o.literal_sum[at]

		if total <= cheapest {
			cheapest = total
			last = at
		}
	}

	clear(&o.path)

	for at := last; at > 0; {
		append(&o.path, u32(at)) or_return
		at -= int(nodes[at].length) + int(nodes[at].insert)
	}

	for index := len(o.path) - 1; index >= 0; index -= 1 {
		at := int(o.path[index])
		node := nodes[at]
		position := start + at - int(node.length)
		omit := int(node.copy_length) - int(node.length)
		push_command(
			e,
			position,
			int(node.insert),
			int(node.copy_length),
			int(node.distance),
			omit,
		) or_return
	}

	if last < count {
		push_command(e, end, count - last, 0, 0, 0) or_return
	}

	return nil
}
