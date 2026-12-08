package async_compress

import "base:intrinsics"
import "base:runtime"
import "core:compress"
import "core:math"
import "core:math/bits"
import "core:slice"

// Brotli (RFC 7932) encoder for input held in memory.
//
// The input is parsed into insert-and-copy commands against a sliding window
// and the static dictionary, then each meta-block stores its literals under
// context-clustered prefix codes, its commands under one code and its
// distances under copy-length contexts.

// Levels 0..11 follow the qualities of the reference encoder; any value in
// that range is valid, the names mark the usual choices.
Brotli_Level :: enum u8 {
	Fastest = 0,
	Fast    = 2,
	Default = 6,
	Best    = 9,
	// Iterated shortest-path parse; for data compressed once and served often.
	Optimal = 11,
}

OPTIMAL_BLOCK :: 1 << 20
// Levels up to here parse with a single probe per position.
FAST_LEVEL_MAX :: Brotli_Level(1)
// Levels up to here write meta-blocks without context modelling, from
// records their parser makes.
PLAIN_LEVEL_MAX :: Brotli_Level(4)
// Levels from here on parse optimally.
OPTIMAL_LEVEL_MIN :: Brotli_Level(10)
OPTIMAL_ITERATIONS :: 3
// Matches this long are taken whole instead of being explored byte by byte.
OPTIMAL_LONG :: 325
BROTLI_WINDOW_BITS_MIN :: 10
BROTLI_WINDOW_BITS_MAX :: 24
META_BLOCK_MAX :: 1 << 24
// 16 + NDIRECT + (48 << NPOSTFIX) at its largest.
DISTANCE_ALPHABET :: 520
LITERAL_CONTEXTS :: 64
DISTANCE_CONTEXTS :: 4
CONTEXT_MODE_UTF8 :: 2
CONTEXT_MODE_SIGNED :: 3
NIL :: max(u32)

Command :: struct {
	insert_length: u32,
	// Zero only for the trailing literals of a meta-block.
	copy_length:   u32,
	// Value the decoder reconstructs: a backward distance, or past the window
	// for a static dictionary word.
	distance:      u32,
	// 0..15 for a recent-distance code, else distance + 15. Fixed when the
	// command is created because it depends on the ring at that point.
	code:          u32,
	// Command alphabet symbol and the insert and copy length codes behind it.
	symbol:        u16,
	insert_code:   u8,
	copy_code:     u8,
	// Bytes of the copy length a dictionary transform does not produce (or,
	// negative, adds): the copy covers copy_length - omit.
	omit:          i8,
}

Ring :: [4]i32

Brotli_Parameters :: struct {
	// log2 of the positions kept per hash bucket.
	block_bits: uint,
	// Recent distances probed before the bucket: 4, 10 or 16 from level 5 on.
	cache_size: int,
	// Static dictionary matching and literal context modelling.
	modelled:   bool,
	// Block splitting: of commands and distances at level 9, of literals as
	// well above it.
	split:      bool,
}

// One row per level 0..11, as the qualities of the reference encoder; the
// rows up to PLAIN_LEVEL_MAX only size their table with block_bits, the rest
// being compiled into their parsers, the last two parse optimally and only
// use the modelling flags.
@(rodata)
BROTLI_PARAMETERS := [12]Brotli_Parameters {
	{ 0, 4, false, false },
	{ 2, 4, false, false },
	{ 1, 1, false, false },
	{ 2, 2, false, false },
	{ 3, 2, false, false },
	{ 4, 4, true, false },
	{ 5, 4, true, false },
	{ 6, 10, true, false },
	{ 7, 10, true, false },
	{ 8, 16, true, true },
	{ 0, 0, true, true },
	{ 0, 0, true, true },
}

Bit_Writer :: struct {
	out:         [dynamic]u8,
	accumulator: u64,
	count:       uint,
	err:         runtime.Allocator_Error,
}

Brotli_Encoder :: struct {
	src:           []u8,
	writer:        Bit_Writer,
	window_max:    int,
	parameters:    Brotli_Parameters,
	level:         Brotli_Level,
	ring:          Ring,
	commands:      [dynamic]Command,
	huffman:       ^Huffman_Scratch,
	allocator:     runtime.Allocator,
	finder:        Finder,
}

// Working memory of `brotli_compress_to_slice`, owned by the caller: the match table,
// the records of a block and the prefix code scratch of the levels 0..4. It
// needs no initialisation and may be reused, by one call at a time. About
// 4.6 MiB: allocate it, do not declare it on the stack.
Brotli :: struct #align(64) {
	table:   [PLAIN_TABLE_SLOTS_MAX]u32,
	records: [PLAIN_BLOCK / LAZY_MATCH_MIN + 1]Fast_Record,
	huffman: Huffman_Scratch,
}

// Slots of the largest table of the levels 0..4: level 4 on a large input.
PLAIN_TABLE_SLOTS_MAX :: 1 << (LAZY_BUCKET_BITS_MAX + 3)

#assert(BUCKET_BITS_MAX + 2 <= LAZY_BUCKET_BITS_MAX + 3)
#assert(FAST_MATCH_MIN >= LAZY_MATCH_MIN)

// Bytes a meta-block may add to the data it holds: one that does not shrink
// is stored behind a header of at most 28 bits, byte aligned.
BROTLI_COMPRESS_BLOCK_OVERHEAD :: 5

// Room `brotli_compress_to_slice` needs past the stream itself: the prefix codes of
// a meta-block are written before it is known whether it shrinks, and whole
// words are stored at the end of the output.
BROTLI_COMPRESS_SLACK :: 1024

// Positions in the input are 32-bit.
when size_of(int) == 8 {
	BROTLI_COMPRESS_INPUT_MAX :: 1 << 32 - 2
} else {
	BROTLI_COMPRESS_INPUT_MAX :: max(int) / 2
}

brotli_compress :: proc{ brotli_compress_to_slice, brotli_compress_to_dynamic }

// Size of the output `brotli_compress_to_slice` asks for to compress `length` bytes,
// which no stream of `brotli_compress` at any level exceeds; -1 when `length` is
// negative or more than `BROTLI_COMPRESS_INPUT_MAX`.
brotli_compress_bound :: proc(length: int) -> int {
	if length < 0 || length > BROTLI_COMPRESS_INPUT_MAX {
		return -1
	}

	return length +
		BROTLI_COMPRESS_BLOCK_OVERHEAD * (length / BLOCK_CHUNK + 1) +
		BROTLI_COMPRESS_SLACK
}

// Compresses `input` into `output`, which is overwritten and grown as needed,
// as a complete Brotli stream. The working memory of the encoder comes from
// `allocator` and is freed before returning; `output` is left empty on error.
brotli_compress_to_dynamic :: proc(
	output: ^[dynamic]u8,
	input: []u8,
	level := Brotli_Level.Default,
	allocator := context.allocator,
) -> (err: Error) {
	return compress_meta_blocks(output, input, level, META_BLOCK_MAX, allocator)
}

// Compresses `input` into `output` as a complete Brotli stream, the same
// bytes `brotli_compress_to_dynamic` gives for `level`, and returns its size.
// `output` must hold at least `brotli_compress_bound(len(input))` bytes.
//
// Levels 0..4 allocate nothing: their tables are those of `s` and the stream
// is written straight into `output`. Levels 5..11 size their tables and their
// model by the input and cannot work from a fixed state: they take their
// working memory and a temporary copy of the stream from `context.allocator`,
// free both before returning, and leave `s` untouched.
brotli_compress_to_slice :: proc(
	s: ^Brotli,
	output,
	input: []u8,
	level := Brotli_Level.Default,
) -> (written: int, err: Error) {
	bound := brotli_compress_bound(len(input))

	if s == nil || bound < 0 {
		return 0, E_General.Incompatible_Options
	}

	if len(output) < bound {
		return 0, E_General.Output_Too_Short
	}

	if level > PLAIN_LEVEL_MAX {
		packed: [dynamic]u8
		defer delete(packed)

		brotli_compress_to_dynamic(&packed, input, level) or_return

		return copy(output, packed[:]), nil
	}

	e: Brotli_Encoder
	window_bits := brotli_encoder_begin(&e, input, level)
	e.huffman = &s.huffman
	e.writer.out = fixed_buffer(output)

	records: []Fast_Record

	if e.level <= FAST_LEVEL_MAX {
		table_bits := fast_table_bits(len(input), e.parameters.block_bits)
		e.finder.bucket_shift = u32(32 - table_bits)
		e.finder.buckets = s.table[:1 << uint(table_bits)]
		records = s.records[:fast_record_count(min(len(input), PLAIN_BLOCK), FAST_MATCH_MIN)]
	} else {
		bucket_bits := lazy_bucket_bits(len(input))
		e.finder.bucket_shift = u32(32 - bucket_bits)
		e.finder.buckets = s.table[:(1 << uint(bucket_bits)) << e.parameters.block_bits]
		records = s.records[:fast_record_count(min(len(input), PLAIN_BLOCK), LAZY_MATCH_MIN)]
	}

	// Every slot points into the data from the start.
	slice.zero(e.finder.buckets)

	stream_error := encode_stream(&e, nil, nil, nil, records, window_bits, META_BLOCK_MAX)

	// Only a stream past the bound would not fit.
	if stream_error != nil || e.writer.err != nil {
		return 0, E_General.Output_Too_Short
	}

	return len(e.writer.out), nil
}

// `brotli_compress_to_dynamic` with at most `meta_block_max` input bytes per
// meta-block; smaller meta-blocks adapt their prefix codes sooner and cost
// more headers, beyond what `brotli_compress_bound` allows for.
compress_meta_blocks :: proc(
	output: ^[dynamic]u8,
	input: []u8,
	level: Brotli_Level,
	meta_block_max: int,
	allocator := context.allocator,
) -> (err: Error) {
	assert(meta_block_max > 0 && meta_block_max <= META_BLOCK_MAX)

	context.allocator = allocator
	bound := brotli_compress_bound(len(input))

	if output == nil || bound < 0 {
		return E_General.Incompatible_Options
	}

	if bound > compress.COMPRESS_OUTPUT_ALLOCATE_MAX {
		return E_General.Output_Too_Short
	}

	e := new(Brotli_Encoder, allocator) or_return
	defer free(e, allocator)

	window_bits := brotli_encoder_begin(e, input, level)
	e.allocator = allocator

	clear(output)
	non_zero_reserve(output, len(input) / 3 + 64) or_return

	// The writer grows the caller's array; it is handed back whatever happens.
	e.writer.out = output^
	defer output^ = e.writer.out
	defer if err != nil {
		clear(&e.writer.out)
	}

	e.commands = make([dynamic]Command, 0, len(input) / 16 + 16, allocator) or_return
	defer delete(e.commands)

	// The scratch is written before it is read: skip clearing its half megabyte.
	scratch := runtime.mem_alloc_non_zeroed(
		size_of(Huffman_Scratch),
		align_of(Huffman_Scratch),
		allocator,
	) or_return
	e.huffman = (^Huffman_Scratch)(raw_data(scratch))
	defer free(e.huffman, allocator)

	block := block_make(allocator) or_return
	defer block_destroy(block, allocator)

	optimal: ^Optimal
	parsed: [dynamic]Command
	records: []Fast_Record

	defer optimal_destroy(optimal, allocator)
	defer delete(parsed)
	defer finder_destroy(&e.finder, allocator)
	defer delete(records, allocator)

	switch {
	case e.level >= OPTIMAL_LEVEL_MIN:
		optimal = optimal_make(e, min(len(input), OPTIMAL_BLOCK), allocator) or_return
		parsed = make([dynamic]Command, allocator) or_return
	case e.level <= FAST_LEVEL_MAX:
		fast_finder_make(&e.finder, len(input), e.parameters.block_bits, allocator) or_return
		records = fast_records_make(
			min(len(input), PLAIN_BLOCK),
			FAST_MATCH_MIN,
			allocator,
		) or_return
	case e.level <= PLAIN_LEVEL_MAX:
		lazy_finder_make(&e.finder, len(input), e.parameters.block_bits, allocator) or_return
		records = fast_records_make(
			min(len(input), PLAIN_BLOCK),
			LAZY_MATCH_MIN,
			allocator,
		) or_return
	case:
		finder_make(&e.finder, len(input), e.parameters.block_bits, allocator) or_return
	}

	encode_stream(e, block, optimal, &parsed, records, window_bits, meta_block_max) or_return

	return e.writer.err
}

// Readies `e` to encode `src` at `level`; returns the window bits of the
// stream.
brotli_encoder_begin :: proc(
	e: ^Brotli_Encoder,
	src: []u8,
	level: Brotli_Level,
) -> (window_bits: int) {
	e.src = src
	e.ring = { 4, 11, 15, 16 }
	e.level = Brotli_Level(min(int(level), len(BROTLI_PARAMETERS) - 1))
	e.parameters = BROTLI_PARAMETERS[e.level]
	window_bits = clamp(
		bits.len_u32(u32(min(len(src) + 15, 1 << 30))),
		BROTLI_WINDOW_BITS_MIN,
		BROTLI_WINDOW_BITS_MAX,
	)
	e.window_max = 1 << uint(window_bits) - 16

	return
}

// Allocator of a buffer that cannot grow: every request fails.
fixed_allocator_proc :: proc(
	allocator_data: rawptr,
	mode: runtime.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> ([]byte, runtime.Allocator_Error) {
	return nil, .Out_Of_Memory
}

// An empty dynamic array over `backing` that reports an error instead of
// growing past it.
fixed_buffer :: proc(backing: []u8) -> [dynamic]u8 {
	return transmute([dynamic]u8)runtime.Raw_Dynamic_Array{
		raw_data(backing),
		0,
		len(backing),
		{ fixed_allocator_proc, nil },
	}
}

// Writes the whole stream for e.src to e.writer, at most `meta_block_max`
// input bytes per meta-block. `block` is the model of the levels above
// PLAIN_LEVEL_MAX, `optimal` and `parsed` the state of the optimal ones,
// `records` the room of the others.
encode_stream :: proc(
	e: ^Brotli_Encoder,
	block: ^Meta_Block,
	optimal: ^Optimal,
	parsed: ^[dynamic]Command,
	records: []Fast_Record,
	window_bits, meta_block_max: int,
) -> runtime.Allocator_Error {
	src := e.src
	w := &e.writer

	switch {
	case window_bits == 16:
		write_bits(w, 0, 1)
	case window_bits == 17:
		write_bits(w, 1, 7)
	case window_bits > 17:
		write_bits(w, u64(1 | (window_bits - 17) << 1), 4)
	case:
		write_bits(w, u64(1 | (window_bits - 8) << 4), 7)
	}

	if len(src) == 0 {
		write_bits(w, 3, 2)
	}

	for start := 0; start < len(src); {
		end := min(
			start + (meta_block_max if e.parameters.modelled else min(meta_block_max, PLAIN_BLOCK)),
			len(src),
		)
		ring := e.ring
		clear(&e.commands)

		// The levels that parse as they go end a meta-block where the data
		// changes: its codes then fit what it holds.
		if optimal == nil && e.parameters.modelled {
			end = block_end(src, start, end)
		}

		if optimal != nil {
			// Parsed a block at a time, modelled and coded as one meta-block.
			clear(parsed)

			for from := start; from < end; from += OPTIMAL_BLOCK {
				clear(&e.commands)
				parse_optimal(e, optimal, block, from, min(from + OPTIMAL_BLOCK, end)) or_return
				join_commands(parsed, e.commands[:]) or_return
			}

			e.commands, parsed^ = parsed^, e.commands
		} else if e.level <= PLAIN_LEVEL_MAX {
			write_fast_meta_block(e, records, start, end, end == len(src)) or_return
			start = end

			continue
		} else {
			switch e.parameters.cache_size {
			case 4:
				parse_deep(e, start, end, 4) or_return
			case 10:
				parse_deep(e, start, end, 10) or_return
			case:
				parse_deep(e, start, end, 16) or_return
			}
		}

		gather(e, block, start, end, e.parameters.split) or_return
		write_meta_block(e, block, start, end, end == len(src), ring) or_return

		start = end
	}

	flush_bits(w)

	return nil
}

// Bytes looked at together when the end of a meta-block is chosen.
BLOCK_CHUNK :: 1 << 15

// Bits per byte of a chunk that coding it together with the bytes before it
// may cost, going by the counts of their bytes: beyond that it starts a
// meta-block. Less cuts text that only drifts, more keeps unlike data together.
BLOCK_LOSS_MAX :: 0.25

// Counts the bytes of `data`, four at a time into tables of their own: a
// count is not held up by the one before it.
byte_histogram :: proc(data: []u8) -> (histogram: [256]u32) #no_bounds_check {
	parts: [3][256]u32
	index := 0

	for ; index + 4 <= len(data); index += 4 {
		histogram[data[index]] += 1
		parts[0][data[index + 1]] += 1
		parts[1][data[index + 2]] += 1
		parts[2][data[index + 3]] += 1
	}

	for ; index < len(data); index += 1 {
		histogram[data[index]] += 1
	}

	for &count, value in histogram {
		count += parts[0][value] + parts[1][value] + parts[2][value]
	}

	return
}

// Where the meta-block that starts at `start` should end, `limit` at most:
// before the first chunk whose bytes are too unlike those before it.
block_end :: proc(src: []u8, start, limit: int) -> int {
	if limit - start < 2 * BLOCK_CHUNK {
		return limit
	}

	total := byte_histogram(src[start:][:BLOCK_CHUNK])
	end := start + BLOCK_CHUNK

	for end < limit {
		next_end := end + BLOCK_CHUNK

		// A short rest is not worth codes of its own.
		if limit - next_end < BLOCK_CHUNK / 2 {
			next_end = limit
		}

		next := byte_histogram(src[end:next_end])
		merged := total

		for count, value in next {
			merged[value] += count
		}

		_, _, merged_bits := entropy_bits(merged[:])
		_, _, total_bits := entropy_bits(total[:])
		_, _, next_bits := entropy_bits(next[:])

		if merged_bits - total_bits - next_bits > BLOCK_LOSS_MAX * f64(next_end - end) {
			return end
		}

		total = merged
		end = next_end
	}

	return limit
}

// ----------------------------------------------------------------- bit output

// At most 32 bits per call: the accumulator holds up to 31 pending ones.
write_bits :: #force_inline proc(w: ^Bit_Writer, value: u64, count: uint) {
	w.accumulator |= value << w.count
	w.count += count

	if w.count >= 32 {
		flush_word(w)
	}
}

// Writes a run of literals under one prefix code; `table` holds each code
// with its length above bit 16. Room for the whole run is made once, and the
// loop stores whole words, keeping the bytes that are complete.
write_literals :: proc(
	w: ^Bit_Writer,
	literals: []u8,
	table: ^[LITERAL_ALPHABET]u32,
) -> runtime.Allocator_Error #no_bounds_check {
	raw := (^runtime.Raw_Dynamic_Array)(&w.out)
	// Codes are at most 15 bits; slack for the pending bits and a word store.
	needed := raw.len + 2 * len(literals) + 16

	if needed > raw.cap {
		reserve(&w.out, max(raw.cap * 2, needed)) or_return
	}

	accumulator := w.accumulator
	count := w.count
	out := uintptr(raw.data) + uintptr(raw.len)
	start := out
	index := 0

	// 31 pending bits and two codes fit the accumulator.
	for ; index + 2 <= len(literals); index += 2 {
		first := table[literals[index]]
		second := table[literals[index + 1]]
		accumulator |= u64(first & 0xffff) << count
		count += uint(first >> 16)
		accumulator |= u64(second & 0xffff) << count
		count += uint(second >> 16)
		intrinsics.unaligned_store((^u64le)(rawptr(out)), u64le(accumulator))
		out += uintptr(count >> 3)
		accumulator >>= count & ~uint(7)
		count &= 7
	}

	if index < len(literals) {
		entry := table[literals[index]]
		accumulator |= u64(entry & 0xffff) << count
		count += uint(entry >> 16)
		intrinsics.unaligned_store((^u64le)(rawptr(out)), u64le(accumulator))
		out += uintptr(count >> 3)
		accumulator >>= count & ~uint(7)
		count &= 7
	}

	raw.len += int(out - start)
	w.accumulator = accumulator
	w.count = count

	return nil
}

// Moves the low 32 bits of the accumulator to the output.
flush_word :: proc(w: ^Bit_Writer) {
	raw := (^runtime.Raw_Dynamic_Array)(&w.out)

	if raw.len + 4 > raw.cap {
		reserve_error := reserve(&w.out, max(raw.cap * 2, 64))

		if reserve_error != nil {
			w.err = reserve_error
		}
	}

	if raw.len + 4 <= raw.cap {
		intrinsics.unaligned_store(
			(^u32le)(rawptr(uintptr(raw.data) + uintptr(raw.len))),
			u32le(w.accumulator),
		)
		raw.len += 4
	}

	w.accumulator >>= 32
	w.count -= 32
}

flush_bits :: proc(w: ^Bit_Writer) {
	for w.count > 0 {
		_, append_error := append(&w.out, u8(w.accumulator))

		if append_error != nil {
			w.err = append_error
		}

		w.accumulator >>= 8
		w.count -= min(w.count, 8)
	}
}

// --------------------------------------------------------------- symbol codes

insert_code :: #force_inline proc(length: int) -> int {
	value := u32(length)

	switch {
	case value < 6:
		return length
	case value < 130:
		width := u32(bits.len_u32(value - 2)) - 2

		return int(width << 1 + (value - 2) >> width + 2)
	case value < 2114:
		return bits.len_u32(value - 66) + 9
	case value < 6210:
		return 21
	case value < 22594:
		return 22
	}

	return 23
}

copy_code :: #force_inline proc(length: int) -> int {
	value := u32(length)

	switch {
	case value < 10:
		return length - 2
	case value < 134:
		width := u32(bits.len_u32(value - 6)) - 2

		return int(width << 1 + (value - 6) >> width + 4)
	case value < 2118:
		return bits.len_u32(value - 70) + 11
	}

	return 23
}

COMMAND_CELLS := [3][3]int{{ 2, 3, 6 }, { 4, 5, 8 }, { 7, 9, 10 }}

// Symbol of the 704-symbol command alphabet for an insert and a copy code.
command_symbol :: proc(insert, copy: int, implicit_distance: bool) -> int {
	cell := COMMAND_CELLS[insert >> 3][copy >> 3]

	if implicit_distance && insert < 8 && copy < 16 {
		cell -= 2
	}

	return cell << 6 | (insert & 7) << 3 | copy & 7
}

// Distance code for `distance` given the recent-distance ring: the two most
// recent distances, then those within three of either, then the older two.
distance_code :: proc(ring: ^Ring, distance: int) -> u32 {
	if distance == int(ring[0]) {
		return 0
	}

	if distance == int(ring[1]) {
		return 1
	}

	for base in 0 ..< 2 {
		offset := distance - int(ring[base])

		if offset >= -3 && offset <= 3 {
			step := abs(offset)

			return u32(4 + base * 6 + (step - 1) * 2 + (1 if offset > 0 else 0))
		}
	}

	if distance == int(ring[2]) {
		return 2
	}

	if distance == int(ring[3]) {
		return 3
	}

	return u32(distance) + 15
}

// Symbol and extra bits of a distance code under NPOSTFIX and NDIRECT.
distance_prefix :: #force_inline proc(
	code: u32,
	postfix,
	direct: uint,
) -> (symbol: u16, extra_bits: u8, extra: u32) {
	if code < 16 + u32(direct) {
		return u16(code), 0, 0
	}

	value := 1 << (postfix + 2) + code - 16 - u32(direct)
	bucket := uint(bits.len_u32(value)) - 2
	half := (value >> bucket) & 1
	width := bucket - postfix
	low := value & (1 << postfix - 1)
	offset := (2 + half) << bucket

	return u16(
		16 + u32(direct) + (2 * (u32(width) - 1) + half) << postfix + low,
	), u8(width), (value - offset) >> postfix
}

ring_push :: #force_inline proc(ring: ^Ring, distance: int) {
	ring[3] = ring[2]
	ring[2] = ring[1]
	ring[1] = ring[0]
	ring[0] = i32(distance)
}

// --------------------------------------------------------------- match finder

hash4 :: #force_inline proc(src: []u8, position: int) -> u32 {
	value := intrinsics.unaligned_load((^u32)(&src[position]))

	when ODIN_ENDIAN == .Big {
		value = intrinsics.byte_swap(value)
	}

	return value * 0x1e35a7bd
}

common_length :: #force_inline proc(src: []u8, a, b, limit: int) -> int {
	length := 0

	when ODIN_ENDIAN == .Little {
		for length + 8 <= limit {
			difference :=
				intrinsics.unaligned_load((^u64)(&src[a + length])) ~
					intrinsics.unaligned_load((^u64)(&src[b + length]))

			if difference != 0 {
				return length + int(intrinsics.count_trailing_zeros(difference)) >> 3
			}

			length += 8
		}
	}

	for length < limit && src[a + length] == src[b + length] {
		length += 1
	}

	return length
}

// -------------------------------------------------------------------- parsing

// Appends `commands`; literals left over at the end of `list` move into the
// insert of the first one, since only a meta-block's last command may lack a
// copy.
join_commands :: proc(list: ^[dynamic]Command, commands: []Command) -> runtime.Allocator_Error {
	carried := 0

	if len(list) > 0 && list[len(list) - 1].copy_length == 0 {
		carried = int(pop(list).insert_length)
	}

	first := len(list)
	append(list, ..commands) or_return

	if carried > 0 && len(commands) > 0 {
		command := &list[first]
		command.insert_length += u32(carried)
		insert := insert_code(int(command.insert_length))
		command.insert_code = u8(insert)
		command.symbol = u16(
			command_symbol(
				insert,
				int(command.copy_code),
				command.copy_length == 0 || command.code == 0,
			),
		)
	}

	return nil
}

push_command :: proc(
	e: ^Brotli_Encoder,
	position,
	insert_length,
	copy_length,
	distance,
	omit: int,
) -> runtime.Allocator_Error {
	_, append_error := append(
		&e.commands,
		command_make(
			&e.ring,
			insert_length,
			copy_length,
			distance,
			omit,
			distance <= min(position, e.window_max),
		),
	)

	return append_error
}

// Command for `insert_length` literals and a copy, none when `copy_length` is
// zero; the distance enters `ring` when it is new and `inside` the window,
// which a dictionary reference is not.
command_make :: #force_inline proc(
	ring: ^Ring,
	insert_length,
	copy_length,
	distance,
	omit: int,
	inside: bool,
) -> Command {
	command := Command {
		insert_length = u32(insert_length),
		copy_length   = u32(copy_length),
		distance      = u32(distance),
		omit          = i8(omit),
	}

	if copy_length > 0 {
		command.code = distance_code(ring, distance)

		if command.code != 0 && inside {
			ring_push(ring, distance)
		}
	}

	insert := insert_code(insert_length)
	copy := copy_code(max(copy_length, 2))
	command.insert_code = u8(insert)
	command.copy_code = u8(copy)
	command.symbol = u16(command_symbol(insert, copy, copy_length == 0 || command.code == 0))

	return command
}

// --------------------------------------------------------------- prefix codes

write_variable_byte :: proc(w: ^Bit_Writer, value: int) {
	if value == 0 {
		write_bits(w, 0, 1)
		return
	}

	width := uint(bits.len_u32(u32(value)) - 1)
	write_bits(w, 1, 1)
	write_bits(w, u64(width), 3)
	write_bits(w, u64(value - 1 << width), width)
}

// Context map as move-to-front indices with runs of zeros coded by length.
write_context_map :: proc(e: ^Brotli_Encoder, mapping: []u8, trees: int) {
	w := &e.writer
	write_variable_byte(w, trees - 1)

	if trees < 2 {
		return
	}

	order: [256]u8
	moved: [256 * LITERAL_CONTEXTS]u8

	for index in 0 ..< 256 {
		order[index] = u8(index)
	}

	longest := 0
	run := 0

	for tree, index in mapping {
		at := 0

		for order[at] != tree {
			at += 1
		}

		for slot := at; slot > 0; slot -= 1 {
			order[slot] = order[slot - 1]
		}

		order[0] = tree
		moved[index] = u8(at)
		run = run + 1 if at == 0 else 0
		longest = max(longest, run)
	}

	run_max := min(bits.len_u32(u32(longest)) - 1, 6) if longest > 0 else 0
	symbols: [256 * LITERAL_CONTEXTS]u16
	extras: [256 * LITERAL_CONTEXTS]u16
	total := 0

	for index := 0; index < len(mapping); {
		if moved[index] != 0 {
			symbols[total] = u16(int(moved[index]) + run_max)
			total += 1
			index += 1
			continue
		}

		zeros := 1

		for index + zeros < len(mapping) && moved[index + zeros] == 0 {
			zeros += 1
		}

		index += zeros

		for zeros > 0 {
			if zeros < 2 << uint(run_max) {
				width := bits.len_u32(u32(zeros)) - 1
				symbols[total] = u16(width)
				extras[total] = u16(zeros - 1 << uint(width))
				zeros = 0
			} else {
				symbols[total] = u16(run_max)
				extras[total] = u16(1 << uint(run_max) - 1)
				zeros -= 2 << uint(run_max) - 1
			}

			total += 1
		}
	}

	write_bits(w, 1 if run_max > 0 else 0, 1)

	if run_max > 0 {
		write_bits(w, u64(run_max - 1), 4)
	}

	alphabet := trees + run_max
	histogram: [256 + 16]u32
	lengths: [256 + 16]u8
	codes: [256 + 16]u16

	for symbol in symbols[:total] {
		histogram[symbol] += 1
	}

	build_and_write_code(e, histogram[:alphabet], lengths[:alphabet], codes[:alphabet])

	for symbol, index in symbols[:total] {
		write_bits(w, u64(codes[symbol]), uint(lengths[symbol]))

		if int(symbol) > 0 && int(symbol) <= run_max {
			write_bits(w, u64(extras[index]), uint(symbol))
		}
	}

	write_bits(w, 1, 1)
}

// Code lengths of at most `limit`, and their canonical codes, for the
// `symbols` of `frequencies` that occur, two or more and in order: a plain
// Huffman tree, built again with the rarest counts raised while it comes out
// too deep. Rarely worse than the package merge and several times quicker,
// which is what the fast levels need. Only the symbols that occur are gone
// through: a small block has few of its alphabet.
quick_code :: proc(
	frequencies: []u32,
	symbols: []u16,
	limit: u16,
	lengths: []u8,
	codes: []u16,
) #no_bounds_check {
	// Leaves in order of weight, then the inner nodes in the order made.
	gathered: [ALPHABET_MAX]u64 = ---
	spare: [ALPHABET_MAX]u64 = ---
	weights: [2 * ALPHABET_MAX]u64 = ---
	parents: [2 * ALPHABET_MAX]u16 = ---
	depths: [2 * ALPHABET_MAX]u16 = ---
	used := len(symbols)
	highest := u32(0)

	for symbol, index in symbols {
		frequency := frequencies[symbol]
		gathered[index] = u64(frequency) << 16 | u64(symbol)
		highest = max(highest, frequency)
	}

	keys := sort_by_count(gathered[:used], spare[:used], highest)

	for floor := u64(1);; floor *= 2 {
		for key, index in keys {
			weights[index] = max(key >> 16, floor)
		}

		// Both queues are sorted: the two lightest nodes are at their heads.
		leaf := 0
		inner := used
		root := 2 * used - 2

		for node in used ..= root {
			weight := u64(0)

			for _ in 0 ..< 2 {
				if leaf < used && (inner == node || weights[leaf] <= weights[inner]) {
					weight += weights[leaf]
					parents[leaf] = u16(node)
					leaf += 1
				} else {
					weight += weights[inner]
					parents[inner] = u16(node)
					inner += 1
				}
			}

			weights[node] = weight
		}

		depths[root] = 0

		for node := root - 1; node >= 0; node -= 1 {
			depths[node] = depths[parents[node]] + 1
		}

		// The lightest leaf is the deepest.
		if depths[0] <= limit {
			break
		}
	}

	counts: [BROTLI_CODE_LENGTH_MAX + 1]u32
	first: [BROTLI_CODE_LENGTH_MAX + 1]u32
	slice.zero(lengths)
	slice.zero(codes)

	for key, index in keys {
		lengths[key & 0xffff] = u8(depths[index])
		counts[depths[index]] += 1
	}

	code: u32

	for length in 1 ..= BROTLI_CODE_LENGTH_MAX {
		code = (code + counts[length - 1]) << 1
		first[length] = code
	}

	for symbol in symbols {
		length := lengths[symbol]
		codes[symbol] = u16(bits.reverse_bits(first[length]) >> (32 - u32(length)))
		first[length] += 1
	}
}

SORT_BY_INSERTION_MAX :: 16

// Sorts keys of a count above a 16-bit symbol that come in order of symbol:
// a stable pass per byte of the largest count orders them by count and leaves
// equal counts by symbol, in a few hundred steps where a comparison sort of
// a small block's symbols takes thousands. Returns whichever of the two
// slices ends up holding them.
sort_by_count :: proc(keys, spare: []u64, highest: u32) -> []u64 #no_bounds_check {
	// A handful is in place sooner than the passes are set up; no two keys
	// are equal, so the order is the same.
	if len(keys) <= SORT_BY_INSERTION_MAX {
		for key, index in keys {
			slot := index

			for slot > 0 && keys[slot - 1] > key {
				keys[slot] = keys[slot - 1]
				slot -= 1
			}

			keys[slot] = key
		}

		return keys
	}

	from := keys
	to := spare

	for shift := uint(16); highest >> (shift - 16) != 0; shift += 8 {
		starts: [257]u32

		for key in from {
			starts[(key >> shift) & 0xff + 1] += 1
		}

		for digit in 1 ..< 256 {
			starts[digit] += starts[digit - 1]
		}

		for key in from {
			digit := (key >> shift) & 0xff
			to[starts[digit]] = key
			starts[digit] += 1
		}

		from, to = to, from
	}

	return from
}

// Canonical codes for `lengths`, bit-reversed for the LSB-first bit order and
// zero where there is no code. The symbols without one are passed over
// without being counted: each count waits on the one before it.
canonical_codes :: proc(lengths: []u8, codes: []u16) #no_bounds_check {
	counts: [BROTLI_CODE_LENGTH_MAX + 1]u32
	first: [BROTLI_CODE_LENGTH_MAX + 1]u32

	for length in lengths {
		if length != 0 {
			counts[length] += 1
		}
	}

	code: u32

	for length in 1 ..= BROTLI_CODE_LENGTH_MAX {
		code = (code + counts[length - 1]) << 1
		first[length] = code
	}

	for length, symbol in lengths {
		if length == 0 {
			codes[symbol] = 0

			continue
		}

		codes[symbol] = u16(bits.reverse_bits(first[length]) >> (32 - u32(length)))
		first[length] += 1
	}
}

// Builds the length-limited code for `histogram`, writes its description and
// leaves `lengths`/`codes` ready for writing symbols. `quick` trades a little
// of the code's quality for the time to build it.
build_and_write_code :: proc(
	e: ^Brotli_Encoder,
	histogram: []u32,
	lengths: []u8,
	codes: []u16,
	quick := false,
) {
	w := &e.writer
	alphabet := len(histogram)
	// The symbols that occur, in order: a slot is kept only when its symbol
	// does.
	symbols: [ALPHABET_MAX]u16 = ---
	used: [4]int
	used_count := 0

	#no_bounds_check for base := 0; base < alphabet; base += 4 {
		group := histogram[base:min(base + 4, alphabet)]

		// Most of a small block's alphabet goes unused, four counts at a time.
		if len(group) == 4 &&
		   intrinsics.unaligned_load((^u64)(&group[0])) |
		       intrinsics.unaligned_load((^u64)(&group[2])) == 0 {
			continue
		}

		for frequency, offset in group {
			symbols[used_count] = u16(base + offset)
			used_count += int(frequency != 0)
		}
	}

	for index in 0 ..< min(used_count, len(used)) {
		used[index] = int(symbols[index])
	}

	width := uint(bits.len_u32(u32(alphabet - 1)))

	if used_count <= 1 {
		// A lone symbol costs zero bits per occurrence. The codes are cleared
		// as well: a stale one would still be or-ed into the output.
		for &length in lengths {
			length = 0
		}

		for &code in codes {
			code = 0
		}

		write_bits(w, 1, 4)
		write_bits(w, u64(used[0]), width)

		return
	}

	if quick {
		quick_code(histogram, symbols[:used_count], BROTLI_CODE_LENGTH_MAX, lengths, codes)
	} else {
		huffman_lengths(e.huffman, histogram, BROTLI_CODE_LENGTH_MAX, lengths)
		canonical_codes(lengths, codes)
	}

	if used_count <= 4 {
		// Simple code: symbols in order of (length, value).
		for index in 1 ..< used_count {
			value := used[index]
			at := index

			for at > 0 && lengths[used[at - 1]] > lengths[value] {
				used[at] = used[at - 1]
				at -= 1
			}

			used[at] = value
		}

		write_bits(w, 1, 2)
		write_bits(w, u64(used_count - 1), 2)

		for index in 0 ..< used_count {
			write_bits(w, u64(used[index]), width)
		}

		if used_count == 4 {
			write_bits(w, 0 if lengths[used[0]] == 2 else 1, 1)
		}

		return
	}

	write_complex_code(e, lengths)
}

// How many of the first bytes of `data`, which is not empty, are the same:
// the runs of symbols without a code are long, and go by eight at a time.
run_length :: proc(data: []u8) -> int #no_bounds_check {
	value := data[0]
	run := 1

	when ODIN_ENDIAN == .Little {
		same := u64(value) * 0x0101010101010101

		for run + 8 <= len(data) {
			difference := intrinsics.unaligned_load((^u64)(&data[run])) ~ same

			if difference != 0 {
				return run + int(intrinsics.count_trailing_zeros(difference)) >> 3
			}

			run += 8
		}
	}

	for run < len(data) && data[run] == value {
		run += 1
	}

	return run
}

write_complex_code :: proc(e: ^Brotli_Encoder, lengths: []u8) {
	w := &e.writer
	size := len(lengths)

	for size >= 8 && intrinsics.unaligned_load((^u64)(&lengths[size - 8])) == 0 {
		size -= 8
	}

	for size > 0 && lengths[size - 1] == 0 {
		size -= 1
	}

	// Run-length encode with 16 (repeat previous non-zero) and 17 (zeros);
	// consecutive repeat symbols extend one run in base 4 or base 8.
	// Written up to `total` before they are read.
	symbols: [ALPHABET_MAX + 8]u8 = ---
	extras: [ALPHABET_MAX + 8]u8 = ---
	total := 0
	previous: u8 = 8

	for index := 0; index < size; {
		value := lengths[index]
		run := run_length(lengths[index:size])
		index += run

		if value == 0 {
			if run < 3 {
				for _ in 0 ..< run {
					symbols[total] = 0
					total += 1
				}

			} else {
				total = push_repeat(symbols[:], extras[:], total, 17, run, 3)
			}

			continue
		}

		if value != previous {
			symbols[total] = value
			total += 1
			run -= 1
			previous = value
		}

		if run < 3 {
			for _ in 0 ..< run {
				symbols[total] = value
				total += 1
			}

		} else {
			total = push_repeat(symbols[:], extras[:], total, 16, run, 2)
		}
	}

	histogram: [18]u32
	meta_lengths: [18]u8
	meta_codes: [18]u16

	for index in 0 ..< total {
		histogram[symbols[index]] += 1
	}

	used := 0

	for frequency in histogram {
		if frequency != 0 {
			used += 1
		}
	}

	if used == 1 {
		for frequency, symbol in histogram {
			if frequency != 0 {
				meta_lengths[symbol] = 3
			}
		}

	} else {
		huffman_lengths(e.huffman, histogram[:], 5, meta_lengths[:])
		canonical_codes(meta_lengths[:], meta_codes[:])
	}

	skip := 0

	if meta_lengths[CODE_LENGTH_ORDER[0]] == 0 && meta_lengths[CODE_LENGTH_ORDER[1]] == 0 {
		skip = 2

		if meta_lengths[CODE_LENGTH_ORDER[2]] == 0 {
			skip = 3
		}
	}

	write_bits(w, u64(skip), 2)

	// Fixed variable-length code for the lengths 0..5 of the code-length code.
	fixed_values := [6]u64{ 0, 7, 3, 2, 1, 15 }
	fixed_widths := [6]uint{ 2, 4, 3, 2, 2, 4 }
	space := 32

	for index := skip; index < 18; index += 1 {
		length := meta_lengths[CODE_LENGTH_ORDER[index]]
		write_bits(w, fixed_values[length], fixed_widths[length])

		if length != 0 {
			space -= 32 >> length

			if space <= 0 && used != 1 {
				break
			}
		}
	}

	// A code and its extra bits are 8 bits at most: they are gathered and
	// handed over three symbols at a time, the writer being slow to take them.
	pending: u64
	width: uint

	for index in 0 ..< total {
		symbol := symbols[index]

		if used != 1 {
			pending |= u64(meta_codes[symbol]) << width
			width += uint(meta_lengths[symbol])
		}

		switch symbol {
		case 16:
			pending |= u64(extras[index]) << width
			width += 2
		case 17:
			pending |= u64(extras[index]) << width
			width += 3
		}

		if width > 24 {
			write_bits(w, pending, width)
			pending = 0
			width = 0
		}
	}

	write_bits(w, pending, width)
}

// Appends `symbol` repeated so that the decoder accumulates exactly `run`:
// each further occurrence multiplies the count so far by 2^width.
push_repeat :: proc(symbols, extras: []u8, total: int, symbol: u8, run: int, width: uint) -> int {
	digits: [16]u8
	count := 0
	remaining := run - 3

	for {
		digits[count] = u8(remaining & (1 << width - 1))
		count += 1
		remaining >>= width

		if remaining == 0 {
			break
		}

		remaining -= 1
	}

	next := total

	for index := count - 1; index >= 0; index -= 1 {
		symbols[next] = symbol
		extras[next] = digits[index]
		next += 1
	}

	return next
}

// Meta-block size of the levels without modelling: small blocks keep their
// single prefix codes close to the data.
PLAIN_BLOCK :: 1 << 18

// Distance symbols without postfix or direct codes.
PLAIN_DISTANCE_ALPHABET :: 64

// Writes e.commands for src[start:end] as a meta-block with one prefix code
// per alphabet and no context modelling, or as stored bytes when smaller.
// `ring` is the recent-distance state before these commands.
write_plain_meta_block :: proc(
	e: ^Brotli_Encoder,
	start,
	end: int,
	last: bool,
	ring: Ring,
) -> runtime.Allocator_Error #no_bounds_check {
	w := &e.writer
	src := e.src
	length := end - start
	mark_size := len(w.out)
	mark_accumulator := w.accumulator
	mark_count := w.count

	literal_histogram: [LITERAL_ALPHABET]u32
	command_histogram: [COMMAND_ALPHABET]u32
	distance_histogram: [PLAIN_DISTANCE_ALPHABET]u32
	position := start

	for &command in e.commands {
		command_histogram[command.symbol] += 1

		for value in src[position:][:command.insert_length] {
			literal_histogram[value] += 1
		}

		if command.copy_length > 0 && !distance_is_implicit(command.symbol) {
			// From here on `code` is the distance symbol with the number of
			// extra bits above it, and `distance` those bits: the second
			// pass writes them without deriving them again.
			prefix, extra_bits, extra := distance_prefix(command.code, 0, 0)
			distance_histogram[prefix] += 1
			command.code = u32(prefix) | u32(extra_bits) << 16
			command.distance = extra
		}

		position += int(command.insert_length) + int(command.copy_length) - int(command.omit)
	}

	if e.level >= SMOOTH_LEVEL_MIN {
		smooth_for_rle(literal_histogram[:])
		smooth_for_rle(command_histogram[:])
		smooth_for_rle(distance_histogram[:])
	}

	write_plain_header(w, length, last)

	literal_lengths: [LITERAL_ALPHABET]u8
	literal_codes: [LITERAL_ALPHABET]u16
	command_lengths: [COMMAND_ALPHABET]u8
	command_codes: [COMMAND_ALPHABET]u16
	distance_lengths: [PLAIN_DISTANCE_ALPHABET]u8
	distance_codes: [PLAIN_DISTANCE_ALPHABET]u16
	build_and_write_code(e, literal_histogram[:], literal_lengths[:], literal_codes[:])
	build_and_write_code(e, command_histogram[:], command_lengths[:], command_codes[:])
	build_and_write_code(e, distance_histogram[:], distance_lengths[:], distance_codes[:])
	literal_table: [LITERAL_ALPHABET]u32

	for &entry, value in literal_table {
		entry = u32(literal_codes[value]) | u32(literal_lengths[value]) << 16
	}

	position = start

	for command in e.commands {
		insert := command.insert_code
		copy := command.copy_code
		write_bits(w, u64(command_codes[command.symbol]), uint(command_lengths[command.symbol]))
		write_bits(w, u64(command.insert_length - INSERT_BASE[insert]), uint(INSERT_EXTRA[insert]))
		write_bits(w, u64(max(command.copy_length, 2) - COPY_BASE[copy]), uint(COPY_EXTRA[copy]))

		write_literals(w, src[position:][:command.insert_length], &literal_table) or_return

		if command.copy_length > 0 && !distance_is_implicit(command.symbol) {
			prefix := command.code & 0xffff
			write_bits(w, u64(distance_codes[prefix]), uint(distance_lengths[prefix]))
			write_bits(w, u64(command.distance), uint(command.code >> 16))
		}

		position += int(command.insert_length) + int(command.copy_length) - int(command.omit)
	}

	coded := (len(w.out) - mark_size) * 8 + int(w.count) - int(mark_count)

	if coded <= (length + 4) * 8 {
		return nil
	}

	(^runtime.Raw_Dynamic_Array)(&w.out).len = mark_size
	w.accumulator = mark_accumulator
	w.count = mark_count
	e.ring = ring

	return write_stored_meta_block(w, src[start:end], last)
}

meta_block_nibbles :: proc(length: int) -> int {
	return 6 if length > 1 << 20 else 5 if length > 1 << 16 else 4
}

// Header of a meta-block of `length` bytes without block splits or context
// modelling, up to where its three prefix codes follow.
write_plain_header :: proc(w: ^Bit_Writer, length: int, last: bool) {
	nibbles := meta_block_nibbles(length)
	write_bits(w, 1 if last else 0, 1)

	if last {
		write_bits(w, 0, 1)
	}

	write_bits(w, u64(nibbles - 4), 2)
	write_bits(w, u64(length - 1), uint(nibbles * 4))

	if !last {
		write_bits(w, 0, 1)
	}

	// One block type per category; NPOSTFIX and NDIRECT zero; a context
	// mode; one literal and one distance tree.
	write_bits(w, 0, 3 + 6 + 2 + 2)
}

// Stored meta-block; it cannot be the last one, so an empty one follows.
write_stored_meta_block :: proc(w: ^Bit_Writer, data: []u8, last: bool) -> runtime.Allocator_Error {
	nibbles := meta_block_nibbles(len(data))
	write_bits(w, 0, 1)
	write_bits(w, u64(nibbles - 4), 2)
	write_bits(w, u64(len(data) - 1), uint(nibbles * 4))
	write_bits(w, 1, 1)
	flush_bits(w)
	append(&w.out, ..data) or_return

	if last {
		write_bits(w, 3, 2)
	}

	return nil
}

// Optimal length-limited prefix codes by package-merge, and canonical code
// assignment, for every prefix code the encoder emits.

HUFFMAN_NODES_MAX :: 24000
HUFFMAN_SYMBOLS_MAX :: 704

Huffman_Node :: struct {
	weight: u64,
	left:   i32,
	right:  i32,
	symbol: i32,
}

Huffman_Scratch :: struct {
	nodes:      [HUFFMAN_NODES_MAX]Huffman_Node,
	list_a:     [HUFFMAN_SYMBOLS_MAX * 2]i32,
	list_b:     [HUFFMAN_SYMBOLS_MAX * 2]i32,
	order:      [HUFFMAN_SYMBOLS_MAX]i32,
	node_count: int,
}

// Fills `lengths` so that no code is longer than `limit` and the weighted
// length sum is minimal. Unused symbols get length 0. A single used symbol gets
// length 1, so callers that need a complete code must give it a partner.
huffman_lengths :: proc(scratch: ^Huffman_Scratch, frequencies: []u32, limit: int, lengths: []u8) {
	assert(len(frequencies) == len(lengths))
	assert(len(frequencies) <= HUFFMAN_SYMBOLS_MAX)

	for index in 0 ..< len(lengths) {
		lengths[index] = 0
	}

	used := 0

	for frequency, symbol in frequencies {
		if frequency != 0 {
			scratch.order[used] = i32(symbol)
			used += 1
		}
	}

	if used == 0 {
		return
	}

	if used == 1 {
		lengths[scratch.order[0]] = 1
		return
	}

	assert(used <= 1 << uint(limit))

	order := scratch.order[:used]
	sort_symbols(order, frequencies)

	scratch.node_count = 0

	for symbol in order {
		scratch.nodes[scratch.node_count] = {
			weight = u64(frequencies[symbol]),
			left   = -1,
			right  = -1,
			symbol = symbol,
		}

		scratch.node_count += 1
	}

	current := scratch.list_a[:used]

	for index in 0 ..< used {
		current[index] = i32(index)
	}

	current_count := used
	use_a := true

	for _ in 1 ..< limit {
		next := scratch.list_b[:] if use_a else scratch.list_a[:]
		next_count := 0
		package_index := 0
		leaf_index := 0
		package_total := current_count / 2

		// Merge the original leaves with the packages built from `current`.
		package_first := scratch.node_count

		for pair in 0 ..< package_total {
			left := current[pair * 2]
			right := current[pair * 2 + 1]
			scratch.nodes[scratch.node_count] = {
				weight = scratch.nodes[left].weight + scratch.nodes[right].weight,
				left   = left,
				right  = right,
				symbol = -1,
			}

			scratch.node_count += 1
		}

		for leaf_index < used || package_index < package_total {
			take_leaf := false

			if leaf_index < used && package_index < package_total {
				take_leaf =
					scratch.nodes[leaf_index].weight <=
					scratch.nodes[package_first + package_index].weight
			} else if leaf_index < used {
				take_leaf = true
			}

			if take_leaf {
				next[next_count] = i32(leaf_index)
				leaf_index += 1
			} else {
				next[next_count] = i32(package_first + package_index)
				package_index += 1
			}

			next_count += 1
		}

		current = next[:next_count]
		current_count = next_count
		use_a = !use_a
	}

	selected := 2 * used - 2

	for index in 0 ..< selected {
		count_leaves(scratch, current[index], lengths)
	}
}

count_leaves :: proc(scratch: ^Huffman_Scratch, index: i32, lengths: []u8) {
	node := scratch.nodes[index]

	if node.symbol >= 0 {
		lengths[node.symbol] += 1
		return
	}

	count_leaves(scratch, node.left, lengths)
	count_leaves(scratch, node.right, lengths)
}

// Insertion sort by (frequency, symbol); alphabets here have at most ~300 entries.
sort_symbols :: proc(order: []i32, frequencies: []u32) {
	for index in 1 ..< len(order) {
		value := order[index]
		position := index

		for position > 0 {
			other := order[position - 1]

			if frequencies[other] < frequencies[value] { break }
			if frequencies[other] == frequencies[value] && other < value { break }

			order[position] = other
			position -= 1
		}

		order[position] = value
	}
}

// A meta-block: the commands of e.commands split into block types per
// category, their histograms clustered into prefix codes, and the bit stream.

Category :: enum {
	Literal,
	Command,
	Distance,
}

// Consecutive runs of symbols of one category and the block type of each.
Split :: struct {
	types:   [dynamic]u8,
	lengths: [dynamic]u32,
	count:   int,
}

Cursor :: struct {
	index:     int,
	type:      int,
	remaining: u32,
	// Block type history for the switch code.
	last:      int,
	second:    int,
}

BLOCK_TYPE_ALPHABET :: 258

Meta_Block :: struct {
	// Literal context mode and distance parameters.
	mode:               int,
	postfix:            uint,
	direct:             uint,
	splits:             [Category]Split,
	streams:            [Category][dynamic]u16,
	// One histogram per (block type, context) until clustered; then one per tree.
	literal_histogram:  [dynamic]u32,
	command_histogram:  [dynamic]u32,
	distance_histogram: [dynamic]u32,
	literal_map:        [dynamic]u8,
	distance_map:       [dynamic]u8,
	literal_trees:      int,
	distance_trees:     int,
	literal_lengths:    [dynamic]u8,
	literal_codes:      [dynamic]u16,
	// Code and length of every literal of every tree, for the writer.
	literal_table:      [dynamic]u32,
	command_lengths:    [dynamic]u8,
	command_codes:      [dynamic]u16,
	distance_lengths:   [dynamic]u8,
	distance_codes:     [dynamic]u16,
	type_lengths:       [Category][BLOCK_TYPE_ALPHABET]u8,
	type_codes:         [Category][BLOCK_TYPE_ALPHABET]u16,
	count_lengths:      [Category][BLOCK_COUNT_ALPHABET]u8,
	count_codes:        [Category][BLOCK_COUNT_ALPHABET]u16,
}

block_make :: proc(
	allocator: runtime.Allocator,
) -> (block: ^Meta_Block, err: runtime.Allocator_Error) {
	block = new(Meta_Block, allocator) or_return

	for &split in block.splits {
		split.types = make([dynamic]u8, allocator) or_return
		split.lengths = make([dynamic]u32, allocator) or_return
	}

	for &stream in block.streams {
		stream = make([dynamic]u16, allocator) or_return
	}

	block.literal_histogram = make([dynamic]u32, allocator) or_return
	block.command_histogram = make([dynamic]u32, allocator) or_return
	block.distance_histogram = make([dynamic]u32, allocator) or_return
	block.literal_map = make([dynamic]u8, allocator) or_return
	block.distance_map = make([dynamic]u8, allocator) or_return
	block.literal_lengths = make([dynamic]u8, allocator) or_return
	block.literal_codes = make([dynamic]u16, allocator) or_return
	block.literal_table = make([dynamic]u32, allocator) or_return
	block.command_lengths = make([dynamic]u8, allocator) or_return
	block.command_codes = make([dynamic]u16, allocator) or_return
	block.distance_lengths = make([dynamic]u8, allocator) or_return
	block.distance_codes = make([dynamic]u16, allocator) or_return

	return block, nil
}

block_destroy :: proc(block: ^Meta_Block, allocator: runtime.Allocator) {
	if block == nil {
		return
	}

	for &split in block.splits {
		delete(split.types)
		delete(split.lengths)
	}

	for &stream in block.streams {
		delete(stream)
	}

	delete(block.literal_histogram)
	delete(block.command_histogram)
	delete(block.distance_histogram)
	delete(block.literal_map)
	delete(block.distance_map)
	delete(block.literal_lengths)
	delete(block.literal_codes)
	delete(block.literal_table)
	delete(block.command_lengths)
	delete(block.command_codes)
	delete(block.distance_lengths)
	delete(block.distance_codes)
	free(block, allocator)
}

literal_context :: #force_inline proc(src: []u8, position, mode: int) -> int {
	p1 := int(src[position - 1]) if position > 0 else 0
	p2 := int(src[position - 2]) if position > 1 else 0

	return int(CONTEXT_LOOKUP[mode * 512 + p1] | CONTEXT_LOOKUP[mode * 512 + 256 + p2])
}

// Whether at least three quarters of `data` is well-formed UTF-8.
mostly_utf8 :: proc(data: []u8) -> bool {
	valid := 0

	for index := 0; index < len(data); {
		// The rest cannot change the answer any more.
		if valid * 4 >= len(data) * 3 {
			return true
		}

		if (index - valid) * 4 > len(data) {
			return false
		}

		// Plain text goes by eight bytes at a time.
		if index + 8 <= len(data) &&
		   intrinsics.unaligned_load((^u64)(&data[index])) & 0x8080808080808080 == 0 {
			valid += 8
			index += 8
			continue
		}

		lead := data[index]
		size := 1

		switch {
		case lead < 0x80:
		case lead >= 0xc2 && lead < 0xe0:
			size = 2
		case lead >= 0xe0 && lead < 0xf0:
			size = 3
		case lead >= 0xf0 && lead < 0xf5:
			size = 4
		case:
			index += 1
			continue
		}

		whole := index + size <= len(data)

		for tail := 1; whole && tail < size; tail += 1 {
			whole = data[index + tail] & 0xc0 == 0x80
		}

		if whole {
			valid += size
			index += size
		} else {
			index += 1
		}
	}

	return valid * 4 >= len(data) * 3
}

distance_context :: #force_inline proc(copy_length: u32) -> int {
	return 3 if copy_length > 4 else int(copy_length) - 2
}

// True when the command's distance is carried by the command symbol itself.
distance_is_implicit :: #force_inline proc(symbol: u16) -> bool {
	return symbol < 128
}

cursor_start :: proc(split: ^Split) -> Cursor {
	return { type = int(split.types[0]), remaining = split.lengths[0], second = 1 }
}

// Consumes one symbol; true when it is the first of a new block.
cursor_step :: #force_inline proc(split: ^Split, cursor: ^Cursor) -> bool {
	switched := false

	if cursor.remaining == 0 {
		cursor.index += 1
		cursor.type = int(split.types[cursor.index])
		cursor.remaining = split.lengths[cursor.index]
		switched = true
	}

	cursor.remaining -= 1

	return switched
}

// Bytes that tell the literal context mode of a meta-block below the optimal
// levels, and commands that tell its distance parameters.
MODE_SAMPLE :: 1 << 13
DISTANCE_SAMPLE :: 1 << 10

// Fills the histograms of e.commands over src[start:end], splitting each
// category into block types when `split` is set, and clusters them into trees.
gather :: proc(
	e: ^Brotli_Encoder,
	block: ^Meta_Block,
	start,
	end: int,
	split: bool,
) -> runtime.Allocator_Error {
	src := e.src
	block.mode = CONTEXT_MODE_UTF8
	block.postfix = 0
	block.direct = 0

	sample := src[start:end]

	// Below the optimal levels the middle of the block answers for all of it:
	// a meta-block ends where the data changes.
	if e.level < OPTIMAL_LEVEL_MIN && len(sample) > MODE_SAMPLE {
		sample = sample[(len(sample) - MODE_SAMPLE) / 2:][:MODE_SAMPLE]
	}

	if e.parameters.modelled && !mostly_utf8(sample) {
		block.mode = CONTEXT_MODE_SIGNED
	}

	// Text seldom gains from them: below level 9 only other data is tried.
	if e.level >= .Best || block.mode == CONTEXT_MODE_SIGNED {
		choose_distance_parameters(e, block)
	}

	if split {
		gather_splits(e, block, start, end) or_return
	} else {
		// One block per category: only the number of its symbols matters.
		totals := [Category]int{ .Literal = 0, .Command = len(e.commands), .Distance = 0 }

		for command in e.commands {
			totals[.Literal] += int(command.insert_length)

			if command.copy_length > 0 && !distance_is_implicit(command.symbol) {
				totals[.Distance] += 1
			}
		}

		for category in Category {
			split_whole(&block.splits[category], totals[category]) or_return
		}
	}

	distance_rows := block.splits[.Distance].count * DISTANCE_CONTEXTS
	command_rows := block.splits[.Command].count

	reset(&block.command_histogram, command_rows * COMMAND_ALPHABET) or_return
	reset(&block.distance_histogram, distance_rows * DISTANCE_ALPHABET) or_return
	resize(&block.distance_map, distance_rows) or_return

	commands := cursor_start(&block.splits[.Command])
	distances := cursor_start(&block.splits[.Distance])

	for command in e.commands {
		cursor_step(&block.splits[.Command], &commands)
		block.command_histogram[commands.type * COMMAND_ALPHABET + int(command.symbol)] += 1

		if command.copy_length > 0 && !distance_is_implicit(command.symbol) {
			cursor_step(&block.splits[.Distance], &distances)
			prefix, _, _ := distance_prefix(command.code, block.postfix, block.direct)
			row := distances.type * DISTANCE_CONTEXTS + distance_context(command.copy_length)
			block.distance_histogram[row * DISTANCE_ALPHABET + int(prefix)] += 1
		}
	}

	block.distance_trees = cluster(
		e,
		block.distance_histogram[:],
		DISTANCE_ALPHABET,
		distance_rows,
		block.distance_map[:],
		e.parameters.modelled,
	) or_return

	// Literal block types and literal contexts compete for the same
	// statistics: keep the split only when its trees are cheaper overall.
	split_cost := gather_literals(e, block, start) or_return

	if block.splits[.Literal].count > 1 {
		// Model the literals unsplit as well and keep the cheaper. `other`
		// holds the model the block does not, and is freed here on error too.
		other: Split
		other_histogram: [dynamic]u32
		other_map: [dynamic]u8

		defer {
			delete(other.types)
			delete(other.lengths)
			delete(other_histogram)
			delete(other_map)
		}

		other.types = make([dynamic]u8, e.allocator) or_return
		other.lengths = make([dynamic]u32, e.allocator) or_return
		other_histogram = make([dynamic]u32, e.allocator) or_return
		other_map = make([dynamic]u8, e.allocator) or_return
		split_whole(&other, len(block.streams[.Literal])) or_return

		split_trees := block.literal_trees
		other, block.splits[.Literal] = block.splits[.Literal], other
		other_histogram, block.literal_histogram = block.literal_histogram, other_histogram
		other_map, block.literal_map = block.literal_map, other_map

		flat_cost := gather_literals(e, block, start) or_return

		if split_cost + f64(len(other.types)) * SWITCH_BITS < flat_cost {
			other, block.splits[.Literal] = block.splits[.Literal], other
			other_histogram, block.literal_histogram = block.literal_histogram, other_histogram
			other_map, block.literal_map = block.literal_map, other_map
			block.literal_trees = split_trees
		}
	}

	return nil
}

// Splits the symbols of e.commands over src[start:end] into block types, each
// category by itself. Below the optimal levels the literals stay whole: their
// contexts and the ends of the meta-blocks do for them what a split would,
// and they are most of the symbols to go through.
gather_splits :: proc(
	e: ^Brotli_Encoder,
	block: ^Meta_Block,
	start,
	end: int,
) -> runtime.Allocator_Error {
	src := e.src
	split_literals := e.level >= OPTIMAL_LEVEL_MIN
	literals := 0

	for &stream in block.streams {
		clear(&stream)
	}

	position := start

	for command in e.commands {
		append(&block.streams[.Command], command.symbol) or_return
		literals += int(command.insert_length)

		for _ in 0 ..< (command.insert_length if split_literals else 0) {
			append(&block.streams[.Literal], u16(src[position])) or_return
			position += 1
		}

		if !split_literals {
			position += int(command.insert_length)
		}

		if command.copy_length > 0 && !distance_is_implicit(command.symbol) {
			prefix, _, _ := distance_prefix(command.code, block.postfix, block.direct)
			append(&block.streams[.Distance], prefix) or_return
		}

		position += int(command.copy_length) - int(command.omit)
	}

	assert(position == end)

	distance_alphabet := 16 + int(block.direct) + 48 << block.postfix
	alphabets := [Category]int{
		.Literal = LITERAL_ALPHABET,
		.Command = COMMAND_ALPHABET,
		.Distance = distance_alphabet,
	}

	for category in Category {
		if category == .Literal && !split_literals {
			split_whole(&block.splits[category], literals) or_return
		} else {
			split_stream(
				e,
				block.streams[category][:],
				alphabets[category],
				category,
				&block.splits[category],
			) or_return
		}
	}

	return nil
}

// A split that is none: `length` symbols in one block.
split_whole :: proc(split: ^Split, length: int) -> runtime.Allocator_Error {
	clear(&split.types)
	clear(&split.lengths)
	split.count = 1
	append(&split.types, 0) or_return
	append(&split.lengths, u32(length)) or_return

	return nil
}

// Rough price of one block switch: a type code and a count code with extra bits.
SWITCH_BITS :: 14

// Literal histograms per (block type, context) for the current literal split,
// clustered into trees. Returns the estimated bits of all literals and trees.
gather_literals :: proc(
	e: ^Brotli_Encoder,
	block: ^Meta_Block,
	start: int,
) -> (cost: f64, err: runtime.Allocator_Error) {
	src := e.src
	rows := block.splits[.Literal].count * LITERAL_CONTEXTS
	reset(&block.literal_histogram, rows * LITERAL_ALPHABET) or_return
	resize(&block.literal_map, rows) or_return

	literals := cursor_start(&block.splits[.Literal])
	position := start

	if block.splits[.Literal].count == 1 {
		count_literals(e, block, start)
	} else {
		for command in e.commands {
			for _ in 0 ..< command.insert_length {
				cursor_step(&block.splits[.Literal], &literals)
				row := literals.type * LITERAL_CONTEXTS + literal_context(src, position, block.mode)
				block.literal_histogram[row * LITERAL_ALPHABET + int(src[position])] += 1
				position += 1
			}

			position += int(command.copy_length) - int(command.omit)
		}
	}

	block.literal_trees = cluster(
		e,
		block.literal_histogram[:],
		LITERAL_ALPHABET,
		rows,
		block.literal_map[:],
		e.parameters.modelled,
	) or_return

	for tree in 0 ..< block.literal_trees {
		cost += histogram_cost(block.literal_histogram[tree * LITERAL_ALPHABET:][:LITERAL_ALPHABET])
	}

	return cost, nil
}

// The two bytes before `position`, nearest first; zero before the start.
literal_previous :: #force_inline proc(src: []u8, position: int) -> (p1, p2: int) {
	p1 = int(src[position - 1]) if position > 0 else 0
	p2 = int(src[position - 2]) if position > 1 else 0

	return
}

// Counts the literals of e.commands per context into the histograms of a
// single block type.
count_literals :: proc(e: ^Brotli_Encoder, block: ^Meta_Block, start: int) #no_bounds_check {
	src := e.src
	lookup := CONTEXT_LOOKUP[block.mode * 512:]
	histogram := raw_data(block.literal_histogram)
	position := start

	for command in e.commands {
		p1, p2 := literal_previous(src, position)

		for value in src[position:][:command.insert_length] {
			histogram[int(lookup[p1] | lookup[256 + p2]) * LITERAL_ALPHABET + int(value)] += 1
			p2 = p1
			p1 = int(value)
		}

		position += int(command.insert_length) + int(command.copy_length) - int(command.omit)
	}
}

// Resizes `array` to `size` zeroed elements.
reset :: proc(array: ^[dynamic]$T, size: int) -> runtime.Allocator_Error {
	clear(array)

	return resize(array, size)
}

// Picks the NPOSTFIX and NDIRECT that code the explicit distances of
// e.commands in the fewest bits.
choose_distance_parameters :: proc(e: ^Brotli_Encoder, block: ^Meta_Block) {
	histogram: [DISTANCE_ALPHABET]u32
	best := max(f64)
	direct_high: uint
	// Below the optimal levels some of the commands answer for all of them.
	step := 1 if e.level >= OPTIMAL_LEVEL_MIN else max(1, len(e.commands) / DISTANCE_SAMPLE)

	for postfix in uint(0) ..= 3 {
		for ; direct_high < 16; direct_high += 1 {
			direct := direct_high << postfix
			histogram = {}
			extra: f64

			for index := 0; index < len(e.commands); index += step {
				command := e.commands[index]

				if command.copy_length > 0 && !distance_is_implicit(command.symbol) {
					prefix, extra_bits, _ := distance_prefix(command.code, postfix, direct)
					histogram[prefix] += 1
					extra += f64(extra_bits)
				}
			}

			cost := histogram_cost(histogram[:]) + extra

			if cost >= best {
				break
			}

			best = cost
			block.postfix = postfix
			block.direct = direct
		}

		if direct_high > 0 {
			direct_high -= 1
		}

		direct_high /= 2
	}
}

// --------------------------------------------------------------------- output

block_count_symbol :: #force_inline proc(length: u32) -> int {
	for symbol := BLOCK_COUNT_ALPHABET - 1; symbol > 0; symbol -= 1 {
		if length >= BLOCK_COUNT_BASE[symbol] {
			return symbol
		}
	}

	return 0
}

// Block type code relative to the two previous types of the category.
block_type_symbol :: #force_inline proc(cursor: ^Cursor) -> int {
	symbol := cursor.type + 2

	if cursor.type == cursor.last + 1 {
		symbol = 1
	} else if cursor.type == cursor.second {
		symbol = 0
	}

	cursor.second = cursor.last
	cursor.last = cursor.type

	return symbol
}

write_block_count :: proc(e: ^Brotli_Encoder, block: ^Meta_Block, category: Category, length: u32) {
	symbol := block_count_symbol(length)
	write_bits(
		&e.writer,
		u64(block.count_codes[category][symbol]),
		uint(block.count_lengths[category][symbol]),
	)
	write_bits(&e.writer, u64(length - BLOCK_COUNT_BASE[symbol]), uint(BLOCK_COUNT_EXTRA[symbol]))
}

// Block type count of a category, then the codes for its switch commands and
// the length of its first block.
write_split :: proc(e: ^Brotli_Encoder, block: ^Meta_Block, category: Category) {
	split := &block.splits[category]
	write_variable_byte(&e.writer, split.count - 1)

	if split.count < 2 {
		return
	}

	type_histogram: [BLOCK_TYPE_ALPHABET]u32
	count_histogram: [BLOCK_COUNT_ALPHABET]u32
	cursor := Cursor{ second = 1 }

	for type, index in split.types {
		count_histogram[block_count_symbol(split.lengths[index])] += 1

		if index > 0 {
			cursor.type = int(type)
			type_histogram[block_type_symbol(&cursor)] += 1
		}
	}

	alphabet := split.count + 2
	build_and_write_code(
		e,
		type_histogram[:alphabet],
		block.type_lengths[category][:alphabet],
		block.type_codes[category][:alphabet],
	)
	build_and_write_code(
		e,
		count_histogram[:],
		block.count_lengths[category][:],
		block.count_codes[category][:],
	)
	write_block_count(e, block, category, split.lengths[0])
}

write_switch :: #force_inline proc(
	e: ^Brotli_Encoder,
	block: ^Meta_Block,
	category: Category,
	cursor: ^Cursor,
) {
	if cursor_step(&block.splits[category], cursor) {
		symbol := block_type_symbol(cursor)
		write_bits(
			&e.writer,
			u64(block.type_codes[category][symbol]),
			uint(block.type_lengths[category][symbol]),
		)
		write_block_count(e, block, category, block.splits[category].lengths[cursor.index])
	}
}

SMOOTH_LEVEL_MIN :: Brotli_Level(4)

// Evens out neighbouring counts so that the code lengths built from them
// form runs, which the code-length code stores cheaply. Follows the
// reference encoder; arithmetic on averages is in 24.8 fixed point.
smooth_for_rle :: proc(counts: []u32) {
	STREAK_LIMIT :: 1240
	length := len(counts)
	nonzeros := 0
	smallest := u32(1 << 30)

	for length > 0 && counts[length - 1] == 0 {
		length -= 1
	}

	for count in counts[:length] {
		if count != 0 {
			nonzeros += 1
			smallest = min(smallest, count)
		}
	}

	if nonzeros < 16 {
		return
	}

	if smallest < 4 && length - nonzeros < 6 {
		for index in 1 ..< length - 1 {
			if counts[index - 1] != 0 && counts[index] == 0 && counts[index + 1] != 0 {
				counts[index] = 1
			}
		}
	}

	if nonzeros < 28 {
		return
	}

	// Runs that already code well are left alone: five zeros, seven equals.
	good: [ALPHABET_MAX]bool
	symbol := counts[0]
	step := 0

	for index in 0 ..= length {
		if index < length && counts[index] == symbol {
			step += 1
			continue
		}

		if symbol == 0 && step >= 5 || symbol != 0 && step >= 7 {
			for back in 1 ..= step {
				good[index - back] = true
			}
		}

		step = 1

		if index != length {
			symbol = counts[index]
		}
	}

	stride := u64(0)
	sum := u64(0)
	limit := 256 * (u64(counts[0]) + u64(counts[1]) + u64(counts[2])) / 3 + 420

	for index in 0 ..= length {
		// Unsigned wrap-around: true when the count is far from the limit.
		ends :=
			index == length ||
			good[index] ||
			index != 0 && good[index - 1] ||
			256 * u64(counts[index]) - limit + STREAK_LIMIT >= 2 * STREAK_LIMIT

		if ends {
			if stride >= 4 || stride >= 3 && sum == 0 {
				count := max((sum + stride / 2) / stride, 1)

				if sum == 0 {
					count = 0
				}

				for back in 1 ..= int(stride) {
					counts[index - back] = u32(count)
				}
			}

			stride = 0
			sum = 0

			switch {
			case index + 2 < length:
				limit =
					256 * (
						u64(counts[index]) + u64(counts[index + 1]) + u64(counts[index + 2])
					) / 3 +
					420
			case index < length:
				limit = 256 * u64(counts[index])
			case:
				limit = 0
			}
		}

		stride += 1

		if index != length {
			sum += u64(counts[index])

			if stride >= 4 {
				limit = (256 * sum + stride / 2) / stride
			}

			if stride == 4 {
				limit += 120
			}
		}
	}
}

// Builds and writes one prefix code per histogram row.
write_codes :: proc(
	e: ^Brotli_Encoder,
	histograms: []u32,
	stride, alphabet, rows: int,
	lengths: ^[dynamic]u8,
	codes: ^[dynamic]u16,
) -> runtime.Allocator_Error {
	resize(lengths, rows * stride) or_return
	resize(codes, rows * stride) or_return

	for row in 0 ..< rows {
		if e.level >= SMOOTH_LEVEL_MIN {
			smooth_for_rle(histograms[row * stride:][:alphabet])
		}

		build_and_write_code(
			e,
			histograms[row * stride:][:alphabet],
			lengths[row * stride:][:alphabet],
			codes[row * stride:][:alphabet],
			e.level < OPTIMAL_LEVEL_MIN,
		)
	}

	return nil
}

// Writes src[start:end] as one meta-block, stored when coding does not pay.
// `ring` is the recent-distance state from before the block was parsed.
write_meta_block :: proc(
	e: ^Brotli_Encoder,
	block: ^Meta_Block,
	start, end: int,
	last: bool,
	ring: Ring,
) -> runtime.Allocator_Error {
	w := &e.writer
	src := e.src
	length := end - start
	nibbles := 6 if length > 1 << 20 else 5 if length > 1 << 16 else 4
	mark_size := len(w.out)
	mark_accumulator := w.accumulator
	mark_count := w.count

	write_bits(w, 1 if last else 0, 1)

	if last {
		write_bits(w, 0, 1)
	}

	write_bits(w, u64(nibbles - 4), 2)
	write_bits(w, u64(length - 1), uint(nibbles * 4))

	if !last {
		write_bits(w, 0, 1)
	}

	for category in Category {
		write_split(e, block, category)
	}

	write_bits(w, u64(block.postfix), 2)
	write_bits(w, u64(block.direct >> block.postfix), 4)

	for _ in 0 ..< block.splits[.Literal].count {
		write_bits(w, u64(block.mode), 2)
	}

	write_context_map(e, block.literal_map[:], block.literal_trees)
	write_context_map(e, block.distance_map[:], block.distance_trees)

	distance_alphabet := 16 + int(block.direct) + 48 << block.postfix
	write_codes(
		e,
		block.literal_histogram[:],
		LITERAL_ALPHABET,
		LITERAL_ALPHABET,
		block.literal_trees,
		&block.literal_lengths,
		&block.literal_codes,
	) or_return
	write_codes(
		e,
		block.command_histogram[:],
		COMMAND_ALPHABET,
		COMMAND_ALPHABET,
		block.splits[.Command].count,
		&block.command_lengths,
		&block.command_codes,
	) or_return
	write_codes(
		e,
		block.distance_histogram[:],
		DISTANCE_ALPHABET,
		distance_alphabet,
		block.distance_trees,
		&block.distance_lengths,
		&block.distance_codes,
	) or_return

	if block.splits[.Literal].count == 1 &&
	   block.splits[.Command].count == 1 &&
	   block.splits[.Distance].count == 1 {
		write_unsplit_commands(e, block, start) or_return
	} else {
		write_split_commands(e, block, start) or_return
	}

	coded := (len(w.out) - mark_size) * 8 + int(w.count) - int(mark_count)

	if coded <= (length + 4) * 8 {
		return nil
	}

	// Stored meta-block; it cannot be the last one, so an empty one follows.
	resize(&w.out, mark_size) or_return
	w.accumulator = mark_accumulator
	w.count = mark_count
	e.ring = ring

	write_bits(w, 0, 1)
	write_bits(w, u64(nibbles - 4), 2)
	write_bits(w, u64(length - 1), uint(nibbles * 4))
	write_bits(w, 1, 1)
	flush_bits(w)
	append(&w.out, ..src[start:end]) or_return

	if last {
		write_bits(w, 3, 2)
	}

	return nil
}

// Writes e.commands for the bytes from `start` on under the codes of
// `block`, none of whose categories is split: no block switches, and the
// bits go out through a word of their own with room made once per command.
write_unsplit_commands :: proc(
	e: ^Brotli_Encoder,
	block: ^Meta_Block,
	start: int,
) -> runtime.Allocator_Error #no_bounds_check {
	w := &e.writer
	src := e.src
	raw := (^runtime.Raw_Dynamic_Array)(&w.out)
	lookup := CONTEXT_LOOKUP[block.mode * 512:]
	mapping := raw_data(block.literal_map)
	resize(&block.literal_table, block.literal_trees * LITERAL_ALPHABET) or_return
	literal_table := raw_data(block.literal_table)
	command_table: [COMMAND_ALPHABET]u32

	// Each code with its length above bit 16.
	for &entry, slot in block.literal_table {
		entry = u32(block.literal_codes[slot]) | u32(block.literal_lengths[slot]) << 16
	}

	for &entry, symbol in command_table {
		entry = u32(block.command_codes[symbol]) | u32(block.command_lengths[symbol]) << 16
	}

	b := Fast_Bits{ w.accumulator, w.count, 0 }
	position := start

	for command in e.commands {
		// A code and two lengths, a literal in two bytes at most, a distance,
		// the pending bits and a word store.
		needed := raw.len + 2 * int(command.insert_length) + 40

		if needed > raw.cap {
			reserve(&w.out, max(raw.cap * 2, needed)) or_return
		}

		b.out = uintptr(raw.data) + uintptr(raw.len)
		fast_flush(&b)

		insert := command.insert_code
		copy := command.copy_code
		entry := command_table[command.symbol]
		fast_put(&b, u64(entry & 0xffff), uint(entry >> 16))
		fast_put(&b, u64(command.insert_length - INSERT_BASE[insert]), uint(INSERT_EXTRA[insert]))
		fast_flush(&b)
		fast_put(&b, u64(max(command.copy_length, 2) - COPY_BASE[copy]), uint(COPY_EXTRA[copy]))
		fast_flush(&b)

		if command.insert_length > 0 {
			p1, p2 := literal_previous(src, position)

			for value in src[position:][:command.insert_length] {
				entry = literal_table[int(mapping[lookup[p1] | lookup[256 + p2]]) *
					LITERAL_ALPHABET +
					int(value)]
				fast_put(&b, u64(entry & 0xffff), uint(entry >> 16))
				fast_flush(&b)
				p2 = p1
				p1 = int(value)
			}
		}

		if command.copy_length > 0 && !distance_is_implicit(command.symbol) {
			prefix, extra_bits, extra := distance_prefix(command.code, block.postfix, block.direct)
			slot :=
				int(block.distance_map[distance_context(command.copy_length)]) * DISTANCE_ALPHABET +
				int(prefix)
			fast_put(&b, u64(block.distance_codes[slot]), uint(block.distance_lengths[slot]))
			fast_put(&b, u64(extra), uint(extra_bits))
			fast_flush(&b)
		}

		raw.len = int(b.out - uintptr(raw.data))
		position += int(command.insert_length) + int(command.copy_length) - int(command.omit)
	}

	w.accumulator = b.accumulator
	w.count = b.count

	return nil
}

// Writes e.commands for the bytes from `start` on under the codes of
// `block`, with the block switches of its categories.
write_split_commands :: proc(
	e: ^Brotli_Encoder,
	block: ^Meta_Block,
	start: int,
) -> runtime.Allocator_Error {
	w := &e.writer
	src := e.src
	literals := cursor_start(&block.splits[.Literal])
	commands := cursor_start(&block.splits[.Command])
	distances := cursor_start(&block.splits[.Distance])
	position := start
	// One literal block type for the whole meta-block: no switches, and the
	// codes of all trees in one table, each with its length above bit 16.
	unsplit_literals := block.splits[.Literal].count == 1

	if unsplit_literals {
		resize(&block.literal_table, block.literal_trees * LITERAL_ALPHABET) or_return

		for &entry, slot in block.literal_table {
			entry = u32(block.literal_codes[slot]) | u32(block.literal_lengths[slot]) << 16
		}
	}

	for command in e.commands {
		write_switch(e, block, .Command, &commands)

		slot := commands.type * COMMAND_ALPHABET + int(command.symbol)
		insert := command.insert_code
		copy := command.copy_code
		write_bits(w, u64(block.command_codes[slot]), uint(block.command_lengths[slot]))
		write_bits(w, u64(command.insert_length - INSERT_BASE[insert]), uint(INSERT_EXTRA[insert]))
		write_bits(w, u64(max(command.copy_length, 2) - COPY_BASE[copy]), uint(COPY_EXTRA[copy]))

		if unsplit_literals {
			write_modelled_literals(w, src, position, int(command.insert_length), block) or_return
			position += int(command.insert_length)
		}

		for _ in 0 ..< (0 if unsplit_literals else command.insert_length) {
			write_switch(e, block, .Literal, &literals)

			row := literals.type * LITERAL_CONTEXTS + literal_context(src, position, block.mode)
			slot = int(block.literal_map[row]) * LITERAL_ALPHABET + int(src[position])
			write_bits(w, u64(block.literal_codes[slot]), uint(block.literal_lengths[slot]))
			position += 1
		}

		if command.copy_length > 0 && !distance_is_implicit(command.symbol) {
			write_switch(e, block, .Distance, &distances)

			prefix, extra_bits, extra := distance_prefix(command.code, block.postfix, block.direct)
			row := distances.type * DISTANCE_CONTEXTS + distance_context(command.copy_length)
			slot = int(block.distance_map[row]) * DISTANCE_ALPHABET + int(prefix)
			write_bits(w, u64(block.distance_codes[slot]), uint(block.distance_lengths[slot]))
			write_bits(w, u64(extra), uint(extra_bits))
		}

		position += int(command.copy_length) - int(command.omit)
	}

	return nil
}

// Writes the `count` literals at `position` under the trees of their
// contexts, from the table of a meta-block with one literal block type. Room
// for the whole run is made once, and the loop stores whole words, keeping
// the bytes that are complete.
write_modelled_literals :: proc(
	w: ^Bit_Writer,
	src: []u8,
	position,
	count: int,
	block: ^Meta_Block,
) -> runtime.Allocator_Error #no_bounds_check {
	raw := (^runtime.Raw_Dynamic_Array)(&w.out)
	// Codes are at most 15 bits; slack for the pending bits and a word store.
	needed := raw.len + 2 * count + 16

	if needed > raw.cap {
		reserve(&w.out, max(raw.cap * 2, needed)) or_return
	}

	if count == 0 {
		return nil
	}

	lookup := CONTEXT_LOOKUP[block.mode * 512:]
	mapping := raw_data(block.literal_map)
	table := raw_data(block.literal_table)
	accumulator := w.accumulator
	pending := w.count
	out := uintptr(raw.data) + uintptr(raw.len)
	first := out
	p1, p2 := literal_previous(src, position)

	for value in src[position:][:count] {
		entry := table[int(mapping[lookup[p1] | lookup[256 + p2]]) * LITERAL_ALPHABET + int(value)]
		accumulator |= u64(entry & 0xffff) << pending
		pending += uint(entry >> 16)
		intrinsics.unaligned_store((^u64le)(rawptr(out)), u64le(accumulator))
		out += uintptr(pending >> 3)
		accumulator >>= pending & ~uint(7)
		pending &= 7
		p2 = p1
		p1 = int(value)
	}

	raw.len += int(out - first)
	w.accumulator = accumulator
	w.count = pending

	return nil
}

// ------------------------------------------------------------ histogram costs

entropy_bits :: proc(histogram: []u32) -> (total: u64, used: int, data_bits: f64) {
	weighted: f64

	for frequency in histogram {
		if frequency != 0 {
			total += u64(frequency)
			used += 1
			weighted += f64(frequency) * math.log2(f64(frequency))
		}
	}

	if total != 0 {
		data_bits = f64(total) * math.log2(f64(total)) - weighted
	}

	return
}

// Estimated bits to store a histogram's prefix code and all of its symbols.
histogram_cost :: proc(histogram: []u32) -> f64 {
	total, used, data_bits := entropy_bits(histogram)

	switch used {
	case 0:
		return 0
	case 1:
		return 12
	case 2:
		return 20 + f64(total)
	}

	// The code lengths themselves: an estimate of their run-length coded size.
	depths: [18]u32
	scale := math.log2(f64(total))
	deepest := 1
	zeros := 0

	for frequency in histogram {
		if frequency == 0 {
			zeros += 1
			continue
		}

		for zeros >= 3 {
			depths[17] += 1
			data_bits += 3
			zeros >>= 3
		}

		depths[0] += u32(zeros)
		zeros = 0

		depth := clamp(int(scale - math.log2(f64(frequency)) + 0.5), 1, BROTLI_CODE_LENGTH_MAX)
		depths[depth] += 1
		deepest = max(deepest, depth)
	}

	_, _, depth_bits := entropy_bits(depths[:])

	return data_bits + depth_bits + f64(18 + 2 * deepest)
}

// ----------------------------------------------------------------- clustering

CLUSTER_BATCH :: 64
// Above this many candidates the final pass is linear instead of pairwise.
CLUSTER_PAIRWISE_MAX :: 256
CLUSTER_MAX :: 256

// Merges `rows` histograms of `stride` counters while that saves bits; row `r`
// then uses cluster `mapping[r]`, and the first `clusters` rows hold the merged
// histograms. Without `modelled` all rows share one cluster.
cluster :: proc(
	e: ^Brotli_Encoder,
	histograms: []u32,
	stride, rows: int,
	mapping: []u8,
	modelled: bool,
) -> (
	clusters: int,
	err: runtime.Allocator_Error,
) {
	if rows == 0 {
		return 1, nil
	}

	if !modelled || rows == 1 {
		for row in 1 ..< rows {
			for symbol in 0 ..< stride {
				histograms[symbol] += histograms[row * stride + symbol]
			}
		}

		for &tree in mapping[:rows] {
			tree = 0
		}

		return 1, nil
	}

	cost := make([]f64, rows, e.allocator) or_return
	defer delete(cost, e.allocator)

	parent := make([]i32, rows, e.allocator) or_return
	defer delete(parent, e.allocator)

	stats := make([]Row_Stats, rows, e.allocator) or_return
	defer delete(stats, e.allocator)

	survivors := make([dynamic]i32, 0, rows, e.allocator) or_return
	defer delete(survivors)

	numbers := make([]i32, rows, e.allocator) or_return
	defer delete(numbers, e.allocator)

	for row in 0 ..< rows {
		stats[row] = row_stats(histograms[row * stride:][:stride])
		cost[row] = stats_cost(stats[row])
		parent[row] = i32(row)
	}

	if e.level < OPTIMAL_LEVEL_MIN {
		// One pass in which a row joins the cluster it fits best: a tenth
		// of the comparisons that trying every pair of rows takes, for
		// trees a few bytes larger. The clusters left are few enough for
		// every pair of them to be tried below.
		for row in 0 ..< rows {
			if cost[row] != 0 {
				append(&survivors, i32(row)) or_return
			}
		}

		merge_leaders(histograms, stride, survivors[:], cost, parent, stats)
		kept := 0

		for member in survivors {
			if parent[member] == member {
				survivors[kept] = member
				kept += 1
			}
		}

		resize(&survivors, kept) or_return
	} else {
		cluster_batches(e, histograms, stride, rows, cost, parent, stats, &survivors) or_return
	}

	if len(survivors) <= CLUSTER_PAIRWISE_MAX {
		merge_group(e, histograms, stride, survivors[:], cost, parent, stats) or_return
	} else {
		merge_leaders(histograms, stride, survivors[:], cost, parent, stats)
	}

	// Number the clusters in order of first use and move them to the front; a
	// cluster never moves to a later row.
	clusters = 0

	for row in 0 ..< rows {
		if parent[row] == i32(row) && cost[row] != 0 {
			copy(histograms[clusters * stride:][:stride], histograms[row * stride:][:stride])
			numbers[row] = i32(clusters)
			clusters += 1
		}
	}

	for row in 0 ..< rows {
		root := row

		for parent[root] != i32(root) {
			root = int(parent[root])
		}

		// Rows that never occur are their own empty root and may use any cluster.
		mapping[row] = u8(numbers[root])
	}

	if clusters == 0 {
		for symbol in 0 ..< stride {
			histograms[symbol] = 0
		}

		return 1, nil
	}

	return clusters, nil
}

// Merges the rows of each batch of CLUSTER_BATCH by trying every pair of
// them, and appends the rows that are left to `survivors`.
cluster_batches :: proc(
	e: ^Brotli_Encoder,
	histograms: []u32,
	stride, rows: int,
	cost: []f64,
	parent: []i32,
	stats: []Row_Stats,
	survivors: ^[dynamic]i32,
) -> runtime.Allocator_Error {
	members: [CLUSTER_BATCH]i32

	for first := 0; first < rows; first += CLUSTER_BATCH {
		count := 0

		for row in first ..< min(first + CLUSTER_BATCH, rows) {
			if cost[row] != 0 {
				members[count] = i32(row)
				count += 1
			}
		}

		merge_group(e, histograms, stride, members[:count], cost, parent, stats) or_return

		for member in members[:count] {
			if parent[member] == member {
				append(survivors, member) or_return
			}
		}
	}

	return nil
}

// What clustering needs of a histogram: symbol total, distinct symbols and
// the sum of n*log2(n) over its counters.
Row_Stats :: struct {
	total:    u64,
	used:     int,
	weighted: f64,
	// The symbols that occur, a bit each: two rows are compared only where
	// both have one.
	present:  [(ALPHABET_MAX + 63) / 64]u64,
}

LOG2_TABLE_SIZE :: 4096

LOG2_TABLE: [LOG2_TABLE_SIZE]f32

@(init)
fill_log2_table :: proc "contextless" () {
	for index in 1 ..< LOG2_TABLE_SIZE {
		LOG2_TABLE[index] = f32(math.log2(f64(index)))
	}
}

fast_log2 :: #force_inline proc(value: u64) -> f64 {
	return f64(LOG2_TABLE[value]) if value < LOG2_TABLE_SIZE else math.log2(f64(value))
}

row_stats :: proc(histogram: []u32) -> (stats: Row_Stats) {
	for frequency, symbol in histogram {
		if frequency != 0 {
			stats.total += u64(frequency)
			stats.used += 1
			stats.weighted += f64(frequency) * fast_log2(u64(frequency))
			stats.present[symbol >> 6] |= 1 << uint(symbol & 63)
		}
	}

	return
}

// Cheap estimate of a histogram's coded size for clustering decisions.
stats_cost :: #force_inline proc(stats: Row_Stats) -> f64 {
	if stats.used == 0 {
		return 0
	}

	if stats.used == 1 {
		return 12
	}

	return f64(stats.total) * fast_log2(stats.total) - stats.weighted + 20 + 5 * f64(stats.used)
}

// Cost of rows `a` and `b` as one histogram; only symbols both rows use need
// their logarithms recomputed.
merged_cost :: proc(
	histograms: []u32,
	stride: int,
	a,
	b: i32,
	stats: []Row_Stats,
) -> f64 #no_bounds_check {
	combined := Row_Stats {
		total    = stats[a].total + stats[b].total,
		used     = stats[a].used + stats[b].used,
		weighted = stats[a].weighted + stats[b].weighted,
	}

	first := histograms[int(a) * stride:][:stride]
	second := histograms[int(b) * stride:][:stride]

	for index in 0 ..< (stride + 63) >> 6 {
		for shared := stats[a].present[index] & stats[b].present[index];
		    shared != 0;
		    shared &= shared - 1 {
			symbol := index << 6 + int(intrinsics.count_trailing_zeros(shared))
			x := u64(first[symbol])
			y := u64(second[symbol])
			combined.used -= 1
			combined.weighted +=
				f64(x + y) * fast_log2(x + y) -
				f64(x) * fast_log2(x) -
				f64(y) * fast_log2(y)
		}
	}

	return stats_cost(combined)
}

merge_rows :: proc(
	histograms: []u32,
	stride: int,
	into,
	from: i32,
	cost: []f64,
	parent: []i32,
	stats: []Row_Stats,
) {
	for symbol in 0 ..< stride {
		histograms[int(into) * stride + symbol] += histograms[int(from) * stride + symbol]
	}

	parent[from] = into
	stats[into] = row_stats(histograms[int(into) * stride:][:stride])
	cost[into] = stats_cost(stats[into])
}

// Repeatedly merges the pair of `members` that saves the most bits.
merge_group :: proc(
	e: ^Brotli_Encoder,
	histograms: []u32,
	stride: int,
	members: []i32,
	cost: []f64,
	parent: []i32,
	stats: []Row_Stats,
) -> runtime.Allocator_Error {
	count := len(members)

	if count < 2 {
		return nil
	}

	gain := make([]f64, count * count, e.allocator) or_return
	defer delete(gain, e.allocator)

	alive := make([]bool, count, e.allocator) or_return
	defer delete(alive, e.allocator)

	for a in 0 ..< count {
		alive[a] = true

		for b in a + 1 ..< count {
			gain[a * count + b] =
				cost[members[a]] +
					cost[members[b]] -
					merged_cost(histograms, stride, members[a], members[b], stats)
		}
	}

	for {
		best: f64
		best_a, best_b := -1, -1

		for a in 0 ..< count {
			if !alive[a] {
				continue
			}

			for b in a + 1 ..< count {
				if alive[b] && gain[a * count + b] > best {
					best = gain[a * count + b]
					best_a, best_b = a, b
				}
			}
		}

		if best_a < 0 {
			return nil
		}

		merge_rows(histograms, stride, members[best_a], members[best_b], cost, parent, stats)
		alive[best_b] = false

		for other in 0 ..< count {
			if !alive[other] || other == best_a {
				continue
			}

			low, high := min(best_a, other), max(best_a, other)
			gain[low * count + high] =
				cost[members[low]] +
					cost[members[high]] -
					merged_cost(histograms, stride, members[low], members[high], stats)
		}
	}
}

// One pass for many candidates: each joins the kept cluster it saves the most
// bits with, or is kept itself while there is room.
merge_leaders :: proc(
	histograms: []u32,
	stride: int,
	members: []i32,
	cost: []f64,
	parent: []i32,
	stats: []Row_Stats,
) {
	kept: [CLUSTER_MAX]i32
	count := 0

	for member in members {
		best: f64 = 0 if count < CLUSTER_MAX else min(f64)
		target := -1

		for index in 0 ..< count {
			gain :=
				cost[kept[index]] +
				cost[member] -
				merged_cost(histograms, stride, kept[index], member, stats)

			if gain > best {
				best = gain
				target = index
			}
		}

		if target < 0 {
			kept[count] = member
			count += 1
			continue
		}

		merge_rows(histograms, stride, kept[target], member, cost, parent, stats)
	}
}

// ------------------------------------------------------------ block splitting

Split_Parameters :: struct {
	symbols_per_histogram: int,
	histograms_max:        int,
	stride:                int,
	switch_cost:           f32,
}

SPLIT_PARAMETERS := [Category]Split_Parameters {
	.Literal  = { 544, 100, 70, 28.1 },
	.Command  = { 530, 50, 40, 13.5 },
	.Distance = { 544, 50, 40, 14.6 },
}

SPLIT_LENGTH_MIN :: 128
SPLIT_HISTOGRAMS_FAST :: 8
// Symbols whose signals find_blocks holds at once, one bit per histogram each.
SPLIT_SIGNAL_WINDOW :: 1 << 16

// Splits `data` into blocks of similar statistics: a few sampled histograms
// are refined by assigning every symbol to the histogram that codes it most
// cheaply, with a price on switching, then similar histograms are merged.
split_stream :: proc(
	e: ^Brotli_Encoder,
	data: []u16,
	alphabet: int,
	category: Category,
	split: ^Split,
) -> runtime.Allocator_Error {
	parameters := SPLIT_PARAMETERS[category]
	count := min(len(data) / parameters.symbols_per_histogram + 1, parameters.histograms_max)

	// Below the optimal levels a coarser split keeps the cost in proportion.
	if e.level < OPTIMAL_LEVEL_MIN {
		count = min(count, SPLIT_HISTOGRAMS_FAST)
	}

	if len(data) < SPLIT_LENGTH_MIN || count < 2 {
		return split_whole(split, len(data))
	}

	clear(&split.types)
	clear(&split.lengths)

	size := len(data)
	histograms := make([]u32, count * alphabet, e.allocator) or_return
	defer delete(histograms, e.allocator)

	insert_cost := make([]f32, count * alphabet, e.allocator) or_return
	defer delete(insert_cost, e.allocator)

	cost := make([]f32, count, e.allocator) or_return
	defer delete(cost, e.allocator)

	signal_stride := (count + 7) >> 3
	signals := make([]u8, min(size, SPLIT_SIGNAL_WINDOW) * signal_stride, e.allocator) or_return
	defer delete(signals, e.allocator)

	ids := make([]u8, size, e.allocator) or_return
	defer delete(ids, e.allocator)

	renumbered := make([]i32, count, e.allocator) or_return
	defer delete(renumbered, e.allocator)

	// Initial histograms: one short sample per evenly spaced region.
	seed := u32(7)
	stride := parameters.stride
	region := size / count

	for index in 0 ..< count {
		position := size * index / count

		if index != 0 {
			seed *= 16807
			position += int(seed % u32(region))
		}

		position = min(position, size - stride - 1)

		for symbol in data[position:][:stride] {
			histograms[index * alphabet + int(symbol)] += 1
		}
	}

	samples := (2 * size / stride + 100 + count - 1) / count * count

	for sample in 0 ..< samples {
		seed *= 16807
		position := int(seed % u32(size - stride + 1))

		for symbol in data[position:][:stride] {
			histograms[(sample % count) * alphabet + int(symbol)] += 1
		}
	}

	iterations := 10 if e.level >= .Optimal else 2 if e.level >= OPTIMAL_LEVEL_MIN else 1

	for _ in 0 ..< iterations {
		find_blocks(
			data,
			alphabet,
			count,
			parameters.switch_cost,
			histograms,
			insert_cost,
			cost,
			signals,
			ids,
		)

		// Number the histograms still in use densely and rebuild them.
		for &slot in renumbered {
			slot = -1
		}

		used := 0

		for &id in ids {
			if renumbered[id] < 0 {
				renumbered[id] = i32(used)
				used += 1
			}

			id = u8(renumbered[id])
		}

		count = used

		for &counter in histograms[:count * alphabet] {
			counter = 0
		}

		for symbol, index in data {
			histograms[int(ids[index]) * alphabet + int(symbol)] += 1
		}
	}

	mapping := make([]u8, count, e.allocator) or_return
	defer delete(mapping, e.allocator)

	cluster(e, histograms, alphabet, count, mapping, true) or_return

	for &slot in renumbered {
		slot = -1
	}

	types := 0

	for index := 0; index < size; {
		id := mapping[ids[index]]
		run := 1

		for index + run < size && mapping[ids[index + run]] == id {
			run += 1
		}

		if renumbered[id] < 0 {
			renumbered[id] = i32(types)
			types += 1
		}

		append(&split.types, u8(renumbered[id])) or_return
		append(&split.lengths, u32(run)) or_return
		index += run
	}

	split.count = types

	return nil
}

// Assigns each symbol of `data` to one of `count` histograms: the cheapest
// path where changing histogram costs `switch_cost` bits.
find_blocks :: proc(
	data: []u16,
	alphabet, count: int,
	switch_cost: f32,
	histograms: []u32,
	insert_cost, cost: []f32,
	signals, ids: []u8,
) #no_bounds_check {
	if count < 2 {
		for &id in ids {
			id = 0
		}

		return
	}

	signal_stride := (count + 7) >> 3

	for index in 0 ..< count {
		total: u64

		for frequency in histograms[index * alphabet:][:alphabet] {
			total += u64(frequency)
		}

		scale := f32(math.log2(f64(max(total, 1))))

		for frequency, symbol in histograms[index * alphabet:][:alphabet] {
			insert_cost[symbol * count + index] =
				scale + 2 if frequency == 0 else scale - f32(math.log2(f64(frequency)))
		}

		cost[index] = 0
	}

	assert(len(signals) >= min(len(data), SPLIT_SIGNAL_WINDOW) * signal_stride)

	// The signals of a window trace its path back from the cheapest
	// histogram at its end, before the next window is seen: the path is
	// fixed there instead of at the end of the data, which costs a little
	// ratio and holds the signals of one window instead of every symbol's.
	// The costs carry over from one window to the next.
	for from := 0; from < len(data); from += SPLIT_SIGNAL_WINDOW {
		to := min(from + SPLIT_SIGNAL_WINDOW, len(data))

		for position in from ..< to {
			costs := insert_cost[int(data[position]) * count:][:count]
			// Separate simple loops so that each one vectorizes.
			for index in 0 ..< count {
				cost[index] += costs[index]
			}

			cheapest := cost[0]

			for index in 1 ..< count {
				cheapest = min(cheapest, cost[index])
			}

			choice := 0

			for cost[choice] != cheapest {
				choice += 1
			}

			ids[position] = u8(choice)
			price := switch_cost

			// Switching is cheaper while the histograms are still filling up.
			if position < 2000 {
				price *= 0.77 + 0.07 * f32(position) / 2000
			}

			row := signals[(position - from) * signal_stride:]

			// A byte of signals at a time, gathered before it is stored: the
			// costs are not held up by what the row holds.
			for base := 0; base < count; base += 8 {
				capped_set := u8(0)

				for index in base ..< min(base + 8, count) {
					value := cost[index] - cheapest
					capped := value >= price
					cost[index] = price if capped else value
					capped_set |= u8(capped) << uint(index - base)
				}

				row[base >> 3] = capped_set
			}
		}

		current := int(ids[to - 1])

		for position := to - 2; position >= from; position -= 1 {
			if signals[(position - from) * signal_stride + current >> 3] &
			   (1 << uint(current & 7)) != 0 {
				current = int(ids[position])
			}

			ids[position] = u8(current)
		}
	}
}
