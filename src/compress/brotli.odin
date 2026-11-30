/*
`Brotli` (RFC 7932) compression and decompression of data held in memory.

Example:
	package main

	import "core:bytes"
	import compress "shared:async/compress"
	import "core:fmt"

	main :: proc() {
		INPUT := "Brotli packs repeated text such as Brotli packs repeated text well."

		packed: [dynamic]u8
		defer delete(packed)

		compress_err := compress.brotli_compress(&packed, transmute([]u8)INPUT, .Default)

		if compress_err != nil {
			fmt.printf("\nCompress error: %v\n", compress_err)
			return
		}

		unpacked: [dynamic]u8
		defer delete(unpacked)

		decompress_err := compress.brotli_decompress(&unpacked, packed[:], expected_output_size = len(INPUT))

		if decompress_err != nil {
			fmt.printf("\nDecompress error: %v\n", decompress_err)
			return
		}

		fmt.printf("Input: %v bytes, packed: %v bytes, unpacked: %v bytes\n", len(INPUT), len(packed), len(unpacked))
		assert(bytes.equal(unpacked[:], transmute([]u8)INPUT))
	}
*/

package async_compress

import "base:runtime"
import "core:compress"
import "core:io"
import "core:math/bits"

/*
	Copyright 2021 Jeroen van Rijn <nom@duclavier.com>.
	Made available under Odin's license.

	List of contributors:
		Jeroen van Rijn: Initial implementation.

	Brotli decoder and encoder. `brotli_decompress` decodes, `brotli_compress`
	encodes, and `Brotli_Level` selects the speed/ratio trade-off of the encoder.
*/

/*
	This package implements the Brotli compressed data format,
	as specified in RFC 7932.

	Decoding reads from a `compress.Context`, writes to its `[dynamic]u8`
	output and reports `Brotli_Any_Error`.
*/


// What this package returns: the general errors every codec of `core:compress`
// shares, the ways a Brotli stream can be wrong, and failures of its reader or
// allocator. `core:compress` keeps its own `Error` for its own codecs.
Brotli_Any_Error :: union #shared_nil {
	compress.General_Error,
	Brotli_Error,
	io.Error,
	runtime.Allocator_Error,
}

Brotli_Error :: enum {
	None = 0,
	Invalid_Window_Size,
	Invalid_Meta_Block,
	Invalid_Prefix_Code,
	Invalid_Context_Map,
	Invalid_Block_Switch,
	Invalid_Command,
	Invalid_Distance,
	Invalid_Dictionary_Reference,
	Invalid_Padding,
	Trailing_Data,
	// The prefix codes a meta-block declares need more than `max_table_bytes`.
	Table_Limit,
}

E_General :: compress.General_Error
E_Brotli  :: Brotli_Error

@(rodata)
DICTIONARY := #load("dictionary.bin")

@(rodata)
DICTIONARY_SIZE_BITS := [25]u8{0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5}

DICTIONARY_WORD_MIN :: 4
DICTIONARY_WORD_MAX :: 24

@(rodata)
INSERT_BASE := [24]u32 {
	0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594,
}

@(rodata)
INSERT_EXTRA := [24]u8{0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24}

@(rodata)
COPY_BASE := [24]u32 {
	2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118,
}

@(rodata)
COPY_EXTRA := [24]u8{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24}

@(rodata)
BLOCK_COUNT_BASE := [26]u32 {
	1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113, 145, 177, 209, 241, 305, 369, 497, 753, 1265, 2289, 4337, 8433,
	16625,
}

@(rodata)
BLOCK_COUNT_EXTRA := [26]u8{2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24}

// Insert and copy code bases for each of the 11 cells of the command alphabet.
@(rodata)
COMMAND_INSERT_CELL := [11]u8{0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16}

@(rodata)
COMMAND_COPY_CELL := [11]u8{0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16}

@(rodata)
CODE_LENGTH_ORDER := [18]u8{1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15}

LITERAL_ALPHABET     :: 256
COMMAND_ALPHABET     :: 704
BLOCK_COUNT_ALPHABET :: 26
ALPHABET_MAX         :: 704
BROTLI_CODE_LENGTH_MAX      :: 15
ROOT_BITS            :: 8

// Entries a two-level table needs for a complete code over up to 256, 272
// (context maps, block types) and 704 symbols with an 8-bit root.
BROTLI_LITERAL_TABLE_SIZE :: 630
SMALL_TABLE_SIZE   :: 662
LARGE_TABLE_SIZE   :: 1080

// Default bound on the prefix-code tables of one meta-block. A meta-block may
// declare up to 256 trees of each kind, which would need about 2.9 MiB from a
// header of about 100 bytes.
BROTLI_DEFAULT_MAX_TABLE_BYTES :: 512 * 1024

// Default bound on the output of `brotli_decompress`.
BROTLI_DEFAULT_MAX_OUTPUT_SIZE :: 64 * 1024 * 1024

// Prefix code table entry. In the root table an entry with `bits` above
// ROOT_BITS points at a second-level table that starts at `value` and is
// indexed by the next `bits - ROOT_BITS` bits.
Brotli_Entry :: struct {
	bits:  u8,
	value: u16,
}

Block_State :: struct {
	type_count:  int,
	current:     int,
	previous:    int,
	remaining:   int,
	type_table:  [SMALL_TABLE_SIZE]Brotli_Entry,
	count_table: [SMALL_TABLE_SIZE]Brotli_Entry,
}

Command_Entry :: struct {
	insert_base:  u16,
	copy_base:    u16,
	insert_extra: u8,
	copy_extra:   u8,
}

Brotli_Load_Decoder :: struct {
	// Set when a read ran past the end of the input.
	short:         bool,
	// Most bytes the output may hold.
	limit:         int,
	// Most bytes the prefix-code tables of one meta-block may hold.
	table_limit:   int,
	literal:       Block_State,
	command:       Block_State,
	distance:      Block_State,
	scratch:       [SMALL_TABLE_SIZE]Brotli_Entry,
	context_modes: [256]u8,
	literal_map:   [256 * 64]u8,
	distance_map:  [256 * 4]u8,
	commands:      [COMMAND_ALPHABET]Command_Entry,
	tables:        [dynamic]Brotli_Entry,
}

// Insert and copy parameters of command alphabet symbol `symbol`.
command_entry :: proc(symbol: int) -> Command_Entry {
	cell   := symbol >> 6
	insert := int(COMMAND_INSERT_CELL[cell]) + symbol >> 3 & 7
	copy   := int(COMMAND_COPY_CELL[cell]) + symbol & 7

	return {u16(INSERT_BASE[insert]), u16(COPY_BASE[copy]), INSERT_EXTRA[insert], COPY_EXTRA[copy]}
}

brotli_decompress :: proc{brotli_decompress_from_bytes, brotli_decompress_from_context}

// Decodes the complete Brotli stream `input` into `output`, which is
// overwritten and grown as needed with `allocator`. The limits are those of
// `brotli_decompress_from_context`; the output is at most 64 MiB unless
// `max_output_size` says otherwise.
brotli_decompress_from_bytes :: proc(output: ^[dynamic]u8, input: []u8, expected_output_size := -1, max_output_size := BROTLI_DEFAULT_MAX_OUTPUT_SIZE, allocator := context.allocator, max_table_bytes := BROTLI_DEFAULT_MAX_TABLE_BYTES) -> (err: Brotli_Any_Error) {
	input := input
	ctx := compress.init_context_from_slice(&input, output = output)

	return brotli_decompress_from_context(&ctx, expected_output_size, max_output_size, allocator, max_table_bytes)
}

// Decodes one complete Brotli stream from `z` into `z.output`, which is
// overwritten. Bytes after the end of the stream are an error.
//
// The output never exceeds `max_output_size` (64 MiB unless given), nor
// `expected_output_size` (or `z.size_unpacked`) when that is positive: a
// stream that holds more fails with `.Output_Too_Short`. The output grows with the data decoded, not with
// the lengths the stream declares. What was decoded before an error stays in
// `z.output`.
//
// The prefix-code tables of one meta-block never exceed `max_table_bytes`: a
// meta-block that declares more trees fails with `.Table_Limit`.
brotli_decompress_from_context :: proc(z: ^compress.Context, expected_output_size := -1, max_output_size := BROTLI_DEFAULT_MAX_OUTPUT_SIZE, allocator := context.allocator, max_table_bytes := BROTLI_DEFAULT_MAX_TABLE_BYTES) -> (err: Brotli_Any_Error) {
	context.allocator = allocator

	if z.output == nil || max_output_size < 0 {
		return E_General.Incompatible_Options
	}

	expected := expected_output_size

	limit := max_output_size

	if expected > 0 {
		if expected > limit {
			return E_General.Output_Too_Short
		}

		limit = expected
	}

	z.bytes_written = 0
	z.num_bits = 0
	z.code_buffer = 0

	clear(z.output)
	defer non_zero_resize(z.output, int(z.bytes_written))

	d := new(Brotli_Load_Decoder) or_return
	defer free(d)
	defer delete(d.tables)

	d.limit = limit
	d.table_limit = max_table_bytes
	d.tables = make([dynamic]Brotli_Entry) or_return

	for &entry, symbol in d.commands {
		entry = command_entry(symbol)
	}

	non_zero_resize(z.output, min(compress.output_reservation(expected, -1, compress.input_size(z)), limit)) or_return

	return decode_stream(z, d)
}

// ------------------------------------------------------------------ bit input

// Makes more input available in `z.window`; false at the end of the input.
refill_input :: proc(z: ^compress.Context) -> bool {
	if compress.is_memory_context(z) {
		return false
	}

	return compress.refill_window(z, 1) == nil && len(z.window) > 0
}

// Tops the LSB-first bit buffer of `z` up to more than `width` bits while
// input remains.
refill_bits :: proc(z: ^compress.Context, width := u64(48)) {
	for z.num_bits <= width {
		if z.code_buffer == 0 && z.num_bits > 63 {
			z.num_bits = 0
		}

		if z.code_buffer >= 1 << uint(z.num_bits) {
			// Code buffer is malformed.
			z.num_bits = max(u64)
			return
		}

		if len(z.window) == 0 && !refill_input(z) {
			return
		}

		z.code_buffer |= u64(z.window[0]) << u8(z.num_bits)
		z.window = z.window[1:]
		z.num_bits += 8
	}
}

read_bits :: #force_inline proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, width: u8) -> u32 {
	if z.num_bits < u64(width) {
		refill_bits(z)

		if z.num_bits < u64(width) {
			d.short = true
			return 0
		}
	}

	value := u32(z.code_buffer & (u64(1) << width - 1))
	z.code_buffer >>= width
	z.num_bits -= u64(width)

	return value
}

// Discards the bits up to the next byte boundary; false if any was set.
align_to_byte :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder) -> bool {
	return read_bits(z, d, u8(z.num_bits & 7)) == 0
}

// Grows the output so that `extra` more bytes fit.
reserve_output :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, extra: int) -> Brotli_Any_Error {
	need := int(z.bytes_written) + extra

	if need <= len(z.output) {
		return nil
	}

	if need > d.limit {
		return E_General.Output_Too_Short
	}

	return non_zero_resize(z.output, compress.output_grow_capacity(len(z.output), need, d.limit))
}

// --------------------------------------------------------------- prefix codes

// Builds the two-level decoding table for the complete canonical code
// `lengths`; false if `table` is too small for it.
build_table :: proc(table: []Brotli_Entry, lengths: []u8) -> bool {
	counts: [BROTLI_CODE_LENGTH_MAX + 1]int
	offsets: [BROTLI_CODE_LENGTH_MAX + 2]int
	sorted: [ALPHABET_MAX]u16

	for length in lengths {
		counts[length] += 1
	}

	counts[0] = 0

	for length in 1 ..= BROTLI_CODE_LENGTH_MAX {
		offsets[length + 1] = offsets[length] + counts[length]
	}

	for length, symbol in lengths {
		if length != 0 {
			sorted[offsets[length]] = u16(symbol)
			offsets[length] += 1
		}
	}

	if len(table) < 1 << ROOT_BITS {
		return false
	}

	code: u32
	index := 0
	next := 1 << ROOT_BITS
	sub_size := 0
	sub_root := -1

	for length in 1 ..= BROTLI_CODE_LENGTH_MAX {
		for ; counts[length] > 0; counts[length] -= 1 {
			symbol := sorted[index]
			index += 1
			key := int(bits.reverse_bits(code) >> (32 - u32(length)))
			code += 1

			if length <= ROOT_BITS {
				for slot := key; slot < 1 << ROOT_BITS; slot += 1 << uint(length) {
					table[slot] = {u8(length), symbol}
				}

				continue
			}

			root := key & (1 << ROOT_BITS - 1)

			if root != sub_root {
				// Size the next second-level table from the codes still unassigned.
				next += sub_size
				longest := length
				left := 1 << uint(longest - ROOT_BITS)

				for longest < BROTLI_CODE_LENGTH_MAX {
					left -= counts[longest]

					if left <= 0 {
						break
					}

					longest += 1
					left <<= 1
				}

				sub_size = 1 << uint(longest - ROOT_BITS)
				sub_root = root

				if next + sub_size > len(table) {
					return false
				}

				table[root] = {u8(longest), u16(next)}
			}

			for slot := key >> ROOT_BITS; slot < sub_size; slot += 1 << uint(length - ROOT_BITS) {
				table[next + slot] = {u8(length - ROOT_BITS), symbol}
			}
		}

		code <<= 1
	}

	return true
}

// A code with one symbol takes no bits.
fill_table :: proc(table: []Brotli_Entry, symbol: int) {
	for &entry in table[:1 << ROOT_BITS] {
		entry = {0, u16(symbol)}
	}
}

read_symbol :: #force_inline proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, table: []Brotli_Entry) -> u32 #no_bounds_check {
	if z.num_bits < BROTLI_CODE_LENGTH_MAX {
		refill_bits(z)
	}

	entry := table[z.code_buffer & (1 << ROOT_BITS - 1)]
	used := u64(entry.bits)

	if entry.bits > ROOT_BITS {
		index := (z.code_buffer >> ROOT_BITS) & (u64(1) << (entry.bits - ROOT_BITS) - 1)
		entry = table[u64(entry.value) + index]
		used = ROOT_BITS + u64(entry.bits)
	}

	if used > z.num_bits {
		d.short = true
		return 0
	}

	z.code_buffer >>= used
	z.num_bits -= used

	return u32(entry.value)
}

read_prefix_code :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, table: []Brotli_Entry, alphabet: int) -> Brotli_Any_Error {
	lengths: [ALPHABET_MAX]u8
	skip := int(read_bits(z, d, 2))

	if skip == 1 {
		return read_simple_code(z, d, table, alphabet, lengths[:alphabet])
	}

	// Lengths of the code that encodes the symbol lengths.
	meta_lengths: [18]u8
	space := 32
	used := 0

	for index := skip; index < 18 && space > 0; index += 1 {
		if z.num_bits < 4 {
			refill_bits(z)
		}

		peek := z.code_buffer & 15
		length, width: u8

		switch {
		case peek & 3 == 0:
			length, width = 0, 2
		case peek & 3 == 1:
			length, width = 4, 2
		case peek & 3 == 2:
			length, width = 3, 2
		case peek & 7 == 3:
			length, width = 2, 3
		case peek == 7:
			length, width = 1, 4
		case:
			length, width = 5, 4
		}

		if u64(width) > z.num_bits {
			return E_General.Stream_Too_Short
		}

		z.code_buffer >>= width
		z.num_bits -= u64(width)
		meta_lengths[CODE_LENGTH_ORDER[index]] = length

		if length != 0 {
			space -= 32 >> length
			used += 1
		}
	}

	if used != 1 && space != 0 || used == 0 {
		return E_Brotli.Invalid_Prefix_Code
	}

	// The code-length code is at most 5 bits deep: a root table alone holds it.
	meta: [1 << ROOT_BITS]Brotli_Entry

	if used == 1 {
		for length, symbol in meta_lengths {
			if length != 0 {
				fill_table(meta[:], symbol)
			}
		}
	} else if !build_table(meta[:], meta_lengths[:]) {
		return E_Brotli.Invalid_Prefix_Code
	}

	symbol := 0
	previous: u8 = 8
	repeat := 0
	repeat_length: u8
	room := 32768

	for symbol < alphabet && room > 0 {
		value := u8(read_symbol(z, d, meta[:]))

		if d.short {
			return E_General.Stream_Too_Short
		}

		if value < 16 {
			lengths[symbol] = value
			symbol += 1
			repeat = 0

			if value != 0 {
				previous = value
				room -= 32768 >> value
			}

			continue
		}

		extra: u8 = 2 if value == 16 else 3
		fill: u8 = previous if value == 16 else 0

		if repeat_length != fill {
			repeat = 0
			repeat_length = fill
		}

		before := repeat

		if repeat > 0 {
			repeat = (repeat - 2) << extra
		}

		repeat += int(read_bits(z, d, extra)) + 3
		delta := repeat - before

		if symbol + delta > alphabet {
			return E_Brotli.Invalid_Prefix_Code
		}

		for _ in 0 ..< delta {
			lengths[symbol] = fill
			symbol += 1
		}

		if fill != 0 {
			room -= delta << (15 - fill)
		}
	}

	if room != 0 || !build_table(table, lengths[:alphabet]) {
		return E_Brotli.Invalid_Prefix_Code
	}

	return nil
}

read_simple_code :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, table: []Brotli_Entry, alphabet: int, lengths: []u8) -> Brotli_Any_Error {
	count := int(read_bits(z, d, 2)) + 1
	width := u8(bits.len_u32(u32(alphabet - 1)))
	symbols: [4]int

	for index in 0 ..< count {
		symbols[index] = int(read_bits(z, d, width))

		if symbols[index] >= alphabet {
			return E_Brotli.Invalid_Prefix_Code
		}

		for other in 0 ..< index {
			if symbols[other] == symbols[index] {
				return E_Brotli.Invalid_Prefix_Code
			}
		}
	}

	switch count {
	case 1:
		fill_table(table, symbols[0])
		return nil
	case 2:
		lengths[symbols[0]] = 1
		lengths[symbols[1]] = 1
	case 3:
		lengths[symbols[0]] = 1
		lengths[symbols[1]] = 2
		lengths[symbols[2]] = 2
	case 4:
		if read_bits(z, d, 1) == 0 {
			for index in 0 ..< 4 {
				lengths[symbols[index]] = 2
			}
		} else {
			lengths[symbols[0]] = 1
			lengths[symbols[1]] = 2
			lengths[symbols[2]] = 3
			lengths[symbols[3]] = 3
		}
	}

	if !build_table(table, lengths) {
		return E_Brotli.Invalid_Prefix_Code
	}

	return nil
}

// ---------------------------------------------------------------- block types

read_variable_byte :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder) -> int {
	if read_bits(z, d, 1) == 0 {
		return 0
	}

	width := u8(read_bits(z, d, 3))

	if width == 0 {
		return 1
	}

	return 1 << width + int(read_bits(z, d, width))
}

read_block_count :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, table: []Brotli_Entry) -> int {
	symbol := read_symbol(z, d, table)

	return int(BLOCK_COUNT_BASE[symbol] + read_bits(z, d, BLOCK_COUNT_EXTRA[symbol]))
}

read_block_state :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, state: ^Block_State) -> Brotli_Any_Error {
	state.type_count = read_variable_byte(z, d) + 1
	state.current = 0
	state.previous = 1
	state.remaining = 1 << 28

	if state.type_count < 2 {
		return nil
	}

	read_prefix_code(z, d, state.type_table[:], state.type_count + 2) or_return
	read_prefix_code(z, d, state.count_table[:], BLOCK_COUNT_ALPHABET) or_return
	state.remaining = read_block_count(z, d, state.count_table[:])

	return nil
}

switch_block :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, state: ^Block_State) {
	if state.type_count < 2 {
		state.remaining = 1 << 28
		return
	}

	symbol := int(read_symbol(z, d, state.type_table[:]))
	next: int

	switch symbol {
	case 0:
		next = state.previous
	case 1:
		next = state.current + 1
	case:
		next = symbol - 2
	}

	if next >= state.type_count {
		next -= state.type_count
	}

	state.previous = state.current
	state.current = next
	state.remaining = read_block_count(z, d, state.count_table[:])
}

read_context_map :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, values: []u8) -> (trees: int, err: Brotli_Any_Error) {
	trees = read_variable_byte(z, d) + 1

	for &value in values {
		value = 0
	}

	if trees < 2 {
		return trees, nil
	}

	run_max := 0

	if read_bits(z, d, 1) == 1 {
		run_max = int(read_bits(z, d, 4)) + 1
	}

	read_prefix_code(z, d, d.scratch[:], trees + run_max) or_return

	for index := 0; index < len(values); {
		symbol := int(read_symbol(z, d, d.scratch[:]))

		switch {
		case symbol == 0:
			index += 1
		case symbol <= run_max:
			run := 1 << uint(symbol) + int(read_bits(z, d, u8(symbol)))

			if index + run > len(values) {
				return trees, E_Brotli.Invalid_Context_Map
			}

			index += run
		case:
			values[index] = u8(symbol - run_max)
			index += 1
		}

		if d.short {
			return trees, E_General.Stream_Too_Short
		}
	}

	if read_bits(z, d, 1) == 1 {
		order: [256]u8

		for index in 0 ..< 256 {
			order[index] = u8(index)
		}

		for &value in values {
			at := value
			moved := order[at]
			value = moved

			for at > 0 {
				order[at] = order[at - 1]
				at -= 1
			}

			order[0] = moved
		}
	}

	return trees, nil
}

// --------------------------------------------------------------------- stream

decode_stream :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder) -> Brotli_Any_Error {
	window_bits := 16

	if read_bits(z, d, 1) == 1 {
		wide := int(read_bits(z, d, 3))

		if wide != 0 {
			window_bits = 17 + wide
		} else {
			narrow := int(read_bits(z, d, 3))

			switch narrow {
			case 0:
				window_bits = 17
			case 1:
				return E_Brotli.Invalid_Window_Size
			case:
				window_bits = 8 + narrow
			}
		}
	}

	window_max := 1 << uint(window_bits) - 16
	distances := [4]int{4, 11, 15, 16}
	dictionary_offsets: [DICTIONARY_WORD_MAX + 2]int

	for length in DICTIONARY_WORD_MIN ..= DICTIONARY_WORD_MAX {
		dictionary_offsets[length + 1] = dictionary_offsets[length] + length << DICTIONARY_SIZE_BITS[length]
	}

	for last := false; !last; {
		last = read_bits(z, d, 1) == 1

		if last && read_bits(z, d, 1) == 1 {
			break
		}

		nibbles := int(read_bits(z, d, 2))

		if nibbles == 3 {
			skip_metadata(z, d) or_return
			continue
		}

		nibbles += 4
		length := 0

		for index in 0 ..< nibbles {
			nibble := int(read_bits(z, d, 4))

			if index == nibbles - 1 && nibbles > 4 && nibble == 0 {
				return E_Brotli.Invalid_Meta_Block
			}

			length |= nibble << uint(4 * index)
		}

		length += 1
		stored := !last && read_bits(z, d, 1) == 1

		if d.short {
			return E_General.Stream_Too_Short
		}

		if stored {
			copy_stored(z, d, length) or_return
			continue
		}

		decode_meta_block(z, d, length, window_max, &distances, dictionary_offsets[:]) or_return
	}

	if d.short {
		return E_General.Stream_Too_Short
	}

	if !align_to_byte(z, d) {
		return E_Brotli.Invalid_Padding
	}

	refill_bits(z)

	if z.num_bits >= 8 {
		return E_Brotli.Trailing_Data
	}

	return nil
}

// Bytes of input known to remain; unbounded for streams.
input_remaining :: proc(z: ^compress.Context) -> int {
	if compress.is_memory_context(z) {
		return int(z.num_bits / 8) + len(z.window)
	}

	return max(int)
}

// Metadata meta-block: its bytes carry no output.
skip_metadata :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder) -> Brotli_Any_Error {
	if read_bits(z, d, 1) != 0 {
		return E_Brotli.Invalid_Meta_Block
	}

	size_bytes := u8(read_bits(z, d, 2))
	skip := 0

	if size_bytes > 0 {
		skip = int(read_bits(z, d, 8 * size_bytes)) + 1

		if size_bytes > 1 && skip - 1 < 1 << (8 * (size_bytes - 1)) {
			return E_Brotli.Invalid_Meta_Block
		}
	}

	if !align_to_byte(z, d) {
		return E_Brotli.Invalid_Meta_Block
	}

	if skip > input_remaining(z) {
		return E_General.Stream_Too_Short
	}

	for _ in 0 ..< skip {
		read_bits(z, d, 8)

		if d.short {
			return E_General.Stream_Too_Short
		}
	}

	return nil
}

copy_stored :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, length: int) -> Brotli_Any_Error {
	if !align_to_byte(z, d) {
		return E_Brotli.Invalid_Meta_Block
	}

	if length > input_remaining(z) {
		return E_General.Stream_Too_Short
	}

	reserve_output(z, d, length) or_return

	for _ in 0 ..< length {
		z.output[z.bytes_written] = u8(read_bits(z, d, 8))
		z.bytes_written += 1

		if d.short {
			return E_General.Stream_Too_Short
		}
	}

	return nil
}

decode_meta_block :: proc(
	z: ^compress.Context,
	d: ^Brotli_Load_Decoder,
	length, window_max: int,
	distances: ^[4]int,
	dictionary_offsets: []int,
) -> Brotli_Any_Error #no_bounds_check {
	read_block_state(z, d, &d.literal) or_return
	read_block_state(z, d, &d.command) or_return
	read_block_state(z, d, &d.distance) or_return

	postfix := u8(read_bits(z, d, 2))
	direct := int(read_bits(z, d, 4)) << postfix

	for index in 0 ..< d.literal.type_count {
		d.context_modes[index] = u8(read_bits(z, d, 2))
	}

	literal_trees := read_context_map(z, d, d.literal_map[:d.literal.type_count * 64]) or_return
	distance_trees := read_context_map(z, d, d.distance_map[:d.distance.type_count * 4]) or_return
	command_trees := d.command.type_count

	command_base := literal_trees * BROTLI_LITERAL_TABLE_SIZE
	distance_base := command_base + command_trees * LARGE_TABLE_SIZE
	total := distance_base + distance_trees * LARGE_TABLE_SIZE

	if total * size_of(Brotli_Entry) > d.table_limit {
		return E_Brotli.Table_Limit
	}

	resize(&d.tables, total) or_return

	tables := d.tables[:]
	distance_alphabet := 16 + direct + 48 << postfix

	for tree in 0 ..< literal_trees {
		read_prefix_code(z, d, tables[tree * BROTLI_LITERAL_TABLE_SIZE:][:BROTLI_LITERAL_TABLE_SIZE], LITERAL_ALPHABET) or_return
	}

	for tree in 0 ..< command_trees {
		read_prefix_code(z, d, tables[command_base + tree * LARGE_TABLE_SIZE:][:LARGE_TABLE_SIZE], COMMAND_ALPHABET) or_return
	}

	for tree in 0 ..< distance_trees {
		read_prefix_code(z, d, tables[distance_base + tree * LARGE_TABLE_SIZE:][:LARGE_TABLE_SIZE], distance_alphabet) or_return
	}

	if d.short {
		return E_General.Stream_Too_Short
	}

	out := z.output[:]
	position := int(z.bytes_written)
	defer z.bytes_written = i64(position)

	remaining := length
	postfix_mask := int(1) << postfix - 1
	contextual := literal_trees > 1
	literal_table := tables[:BROTLI_LITERAL_TABLE_SIZE]
	mode := int(d.context_modes[0]) * 512
	literal_map := d.literal_map[:64]

	for remaining > 0 {
		if d.short {
			return E_General.Stream_Too_Short
		}

		if d.command.remaining == 0 {
			switch_block(z, d, &d.command)
		}

		d.command.remaining -= 1

		symbol := int(read_symbol(z, d, tables[command_base + d.command.current * LARGE_TABLE_SIZE:][:LARGE_TABLE_SIZE]))
		command := d.commands[symbol]
		insert_length := int(command.insert_base) + int(read_bits(z, d, command.insert_extra))
		copy_length := int(command.copy_base) + int(read_bits(z, d, command.copy_extra))

		if insert_length > remaining {
			return E_Brotli.Invalid_Command
		}

		// Output grows with the commands decoded, not with the length the
		// header declares. The reservation covers the literals and any copy,
		// which must fit in the meta-block; a longer copy is rejected below.
		z.bytes_written = i64(position)
		reserve_output(z, d, min(insert_length + copy_length, remaining)) or_return
		out = z.output[:]

		remaining -= insert_length

		for insert_length > 0 {
			if d.literal.remaining == 0 {
				switch_block(z, d, &d.literal)
				mode = int(d.context_modes[d.literal.current]) * 512
				literal_map = d.literal_map[d.literal.current * 64:][:64]

				if !contextual {
					literal_table = tables[int(literal_map[0]) * BROTLI_LITERAL_TABLE_SIZE:][:BROTLI_LITERAL_TABLE_SIZE]
				}
			}

			run := min(insert_length, d.literal.remaining)
			d.literal.remaining -= run
			insert_length -= run

			if !contextual {
				for _ in 0 ..< run {
					out[position] = u8(read_symbol(z, d, literal_table))
					position += 1
				}

				continue
			}

			p1 := int(out[position - 1]) if position > 0 else 0
			p2 := int(out[position - 2]) if position > 1 else 0

			for _ in 0 ..< run {
				tree := int(literal_map[CONTEXT_LOOKUP[mode + p1] | CONTEXT_LOOKUP[mode + 256 + p2]])
				p2 = p1
				p1 = int(read_symbol(z, d, tables[tree * BROTLI_LITERAL_TABLE_SIZE:][:BROTLI_LITERAL_TABLE_SIZE]))
				out[position] = u8(p1)
				position += 1
			}
		}

		if remaining == 0 {
			break
		}

		distance: int
		push := true

		if symbol < 128 {
			distance = distances[0]
			push = false
		} else {
			if d.distance.remaining == 0 {
				switch_block(z, d, &d.distance)
			}

			d.distance.remaining -= 1

			slot := 3 if copy_length > 4 else copy_length - 2
			tree := int(d.distance_map[d.distance.current * 4 + slot])
			code := int(read_symbol(z, d, tables[distance_base + tree * LARGE_TABLE_SIZE:][:LARGE_TABLE_SIZE]))

			switch {
			case code == 0:
				distance = distances[0]
				push = false
			case code < 4:
				distance = distances[code]
			case code < 10:
				step := (code - 4) >> 1 + 1
				distance = distances[0] + (step if code & 1 == 1 else -step)
			case code < 16:
				step := (code - 10) >> 1 + 1
				distance = distances[1] + (step if code & 1 == 1 else -step)
			case code < 16 + direct:
				distance = code - 15
			case:
				value := code - direct - 16
				extra_bits := u8(1 + value >> (postfix + 1))
				high := value >> postfix
				low := value & postfix_mask
				offset := (2 + high & 1) << extra_bits - 4
				distance = (offset + int(read_bits(z, d, extra_bits))) << postfix + low + direct + 1
			}

			if distance <= 0 {
				return E_Brotli.Invalid_Distance
			}
		}

		reach := min(position, window_max)

		if distance > reach {
			if copy_length < DICTIONARY_WORD_MIN || copy_length > DICTIONARY_WORD_MAX {
				return E_Brotli.Invalid_Dictionary_Reference
			}

			size_bits := uint(DICTIONARY_SIZE_BITS[copy_length])
			word_id := distance - reach - 1
			transform := word_id >> size_bits
			index := word_id & (1 << size_bits - 1)

			if transform >= TRANSFORM_COUNT {
				return E_Brotli.Invalid_Dictionary_Reference
			}

			start := dictionary_offsets[copy_length] + index * copy_length
			word: [TRANSFORMED_WORD_MAX]u8
			produced := transform_word(word[:], DICTIONARY[start:][:copy_length], TRANSFORMS[transform])

			if produced > remaining {
				return E_Brotli.Invalid_Dictionary_Reference
			}

			// A transformed word can be longer than the copy length reserved above.
			z.bytes_written = i64(position)
			reserve_output(z, d, produced) or_return
			out = z.output[:]

			copy(out[position:], word[:produced])
			position += produced
			remaining -= produced

			continue
		}

		if push {
			distances[3] = distances[2]
			distances[2] = distances[1]
			distances[1] = distances[0]
			distances[0] = distance
		}

		if copy_length > remaining {
			return E_Brotli.Invalid_Command
		}

		if distance >= copy_length {
			copy(out[position:][:copy_length], out[position - distance:][:copy_length])
		} else {
			for index in 0 ..< copy_length {
				out[position + index] = out[position + index - distance]
			}
		}

		position += copy_length
		remaining -= copy_length
	}

	if d.short {
		return E_General.Stream_Too_Short
	}

	return nil
}

// Longest transform prefix and suffix are 5 and 8 bytes.
TRANSFORMED_WORD_MAX :: DICTIONARY_WORD_MAX + 16

// Writes `transform` applied to `word` into `out`; returns its length.
transform_word :: proc(out: []u8, word: []u8, transform: Transform) -> int {
	size := copy(out, transform.prefix)
	body := word
	kind := int(transform.kind)

	switch {
	case kind >= int(Transform_Kind.Omit_First_1) && kind <= int(Transform_Kind.Omit_First_9):
		body = body[min(kind - int(Transform_Kind.Omit_First_1) + 1, len(body)):]
	case kind >= int(Transform_Kind.Omit_Last_1) && kind <= int(Transform_Kind.Omit_Last_9):
		body = body[:max(len(body) - kind, 0)]
	}

	start := size
	size += copy(out[size:], body)

	switch Transform_Kind(kind) {
	case .Uppercase_First:
		uppercase(out[start:size])
	case .Uppercase_All:
		for at := start; at < size; {
			at += uppercase(out[at:size])
		}
	case .Identity, .Omit_Last_1, .Omit_Last_9, .Omit_First_1, .Omit_First_9:
	}

	size += copy(out[size:], transform.suffix)

	return size
}

// RFC 7932 "uppercase": flips one UTF-8 scalar and reports its byte length.
uppercase :: proc(text: []u8) -> int {
	if len(text) == 0 {
		return 1
	}

	if text[0] < 0xc0 {
		if text[0] >= 'a' && text[0] <= 'z' {
			text[0] ~= 32
		}

		return 1
	}

	if text[0] < 0xe0 {
		if len(text) > 1 {
			text[1] ~= 32
		}

		return 2
	}

	if len(text) > 2 {
		text[2] ~= 5
	}

	return 3
}

// RFC 7932 section 7.1 literal context lookup: for mode m, the context id of
// previous bytes p1 (last) and p2 is LOOKUP[m*512 + p1] | LOOKUP[m*512 + 256 + p2].
// Modes: 0 LSB6, 1 MSB6, 2 UTF8, 3 Signed.

@(rodata)
CONTEXT_LOOKUP := [2048]u8 {
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
	32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
	48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
	32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
	48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
	32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
	48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
	32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
	48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
	4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
	8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11,
	12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15,
	16, 16, 16, 16, 17, 17, 17, 17, 18, 18, 18, 18, 19, 19, 19, 19,
	20, 20, 20, 20, 21, 21, 21, 21, 22, 22, 22, 22, 23, 23, 23, 23,
	24, 24, 24, 24, 25, 25, 25, 25, 26, 26, 26, 26, 27, 27, 27, 27,
	28, 28, 28, 28, 29, 29, 29, 29, 30, 30, 30, 30, 31, 31, 31, 31,
	32, 32, 32, 32, 33, 33, 33, 33, 34, 34, 34, 34, 35, 35, 35, 35,
	36, 36, 36, 36, 37, 37, 37, 37, 38, 38, 38, 38, 39, 39, 39, 39,
	40, 40, 40, 40, 41, 41, 41, 41, 42, 42, 42, 42, 43, 43, 43, 43,
	44, 44, 44, 44, 45, 45, 45, 45, 46, 46, 46, 46, 47, 47, 47, 47,
	48, 48, 48, 48, 49, 49, 49, 49, 50, 50, 50, 50, 51, 51, 51, 51,
	52, 52, 52, 52, 53, 53, 53, 53, 54, 54, 54, 54, 55, 55, 55, 55,
	56, 56, 56, 56, 57, 57, 57, 57, 58, 58, 58, 58, 59, 59, 59, 59,
	60, 60, 60, 60, 61, 61, 61, 61, 62, 62, 62, 62, 63, 63, 63, 63,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 4, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	8, 12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12,
	44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 32, 32, 24, 40, 28, 12,
	12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48,
	52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12,
	12, 56, 60, 60, 60, 56, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56,
	60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0,
	0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
	0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
	0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
	0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
	2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
	2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
	2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
	2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1,
	1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1,
	1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
	3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	0, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
	16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
	16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
	16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
	24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
	24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
	24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
	24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
	32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32,
	32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32,
	32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32,
	32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32,
	40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40,
	40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40,
	40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40,
	48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 56,
	0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
	3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
	3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
	3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
	4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
	4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
	4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
	4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
	5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
	5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
	5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
	6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7,
}

// RFC 7932 Appendix B: the 121 word transforms applied to static dictionary
// words, as (prefix, operation, suffix).

Transform_Kind :: enum u8 {
	Identity        = 0,
	Omit_Last_1     = 1,
	Omit_Last_9     = 9,
	Uppercase_First = 10,
	Uppercase_All   = 11,
	Omit_First_1    = 12,
	Omit_First_9    = 20,
}

Transform :: struct {
	prefix: string,
	kind:   u8,
	suffix: string,
}

TRANSFORM_COUNT :: 121

@(rodata)
TRANSFORMS := [TRANSFORM_COUNT]Transform {
	{"", 0, ""},
	{"", 0, " "},
	{" ", 0, " "},
	{"", 12, ""},
	{"", 10, " "},
	{"", 0, " the "},
	{" ", 0, ""},
	{"s ", 0, " "},
	{"", 0, " of "},
	{"", 10, ""},
	{"", 0, " and "},
	{"", 13, ""},
	{"", 1, ""},
	{", ", 0, " "},
	{"", 0, ", "},
	{" ", 10, " "},
	{"", 0, " in "},
	{"", 0, " to "},
	{"e ", 0, " "},
	{"", 0, "\""},
	{"", 0, "."},
	{"", 0, "\">"},
	{"", 0, "\n"},
	{"", 3, ""},
	{"", 0, "]"},
	{"", 0, " for "},
	{"", 14, ""},
	{"", 2, ""},
	{"", 0, " a "},
	{"", 0, " that "},
	{" ", 10, ""},
	{"", 0, ". "},
	{".", 0, ""},
	{" ", 0, ", "},
	{"", 15, ""},
	{"", 0, " with "},
	{"", 0, "'"},
	{"", 0, " from "},
	{"", 0, " by "},
	{"", 16, ""},
	{"", 17, ""},
	{" the ", 0, ""},
	{"", 4, ""},
	{"", 0, ". The "},
	{"", 11, ""},
	{"", 0, " on "},
	{"", 0, " as "},
	{"", 0, " is "},
	{"", 7, ""},
	{"", 1, "ing "},
	{"", 0, "\n\t"},
	{"", 0, ":"},
	{" ", 0, ". "},
	{"", 0, "ed "},
	{"", 20, ""},
	{"", 18, ""},
	{"", 6, ""},
	{"", 0, "("},
	{"", 10, ", "},
	{"", 8, ""},
	{"", 0, " at "},
	{"", 0, "ly "},
	{" the ", 0, " of "},
	{"", 5, ""},
	{"", 9, ""},
	{" ", 10, ", "},
	{"", 10, "\""},
	{".", 0, "("},
	{"", 11, " "},
	{"", 10, "\">"},
	{"", 0, "=\""},
	{" ", 0, "."},
	{".com/", 0, ""},
	{" the ", 0, " of the "},
	{"", 10, "'"},
	{"", 0, ". This "},
	{"", 0, ","},
	{".", 0, " "},
	{"", 10, "("},
	{"", 10, "."},
	{"", 0, " not "},
	{" ", 0, "=\""},
	{"", 0, "er "},
	{" ", 11, " "},
	{"", 0, "al "},
	{" ", 11, ""},
	{"", 0, "='"},
	{"", 11, "\""},
	{"", 10, ". "},
	{" ", 0, "("},
	{"", 0, "ful "},
	{" ", 10, ". "},
	{"", 0, "ive "},
	{"", 0, "less "},
	{"", 11, "'"},
	{"", 0, "est "},
	{" ", 10, "."},
	{"", 11, "\">"},
	{" ", 0, "='"},
	{"", 10, ","},
	{"", 0, "ize "},
	{"", 11, "."},
	{"\xc2\xa0", 0, ""},
	{" ", 0, ","},
	{"", 10, "=\""},
	{"", 11, "=\""},
	{"", 0, "ous "},
	{"", 11, ", "},
	{"", 10, "='"},
	{" ", 10, ","},
	{" ", 11, "=\""},
	{" ", 11, ", "},
	{"", 11, ","},
	{"", 11, "("},
	{"", 11, ". "},
	{" ", 11, "."},
	{"", 11, "='"},
	{" ", 11, ". "},
	{" ", 10, "=\""},
	{" ", 11, "='"},
	{" ", 10, "='"},
}

// Bounded streaming encoder: fixed memory, no allocation, any partition of
// the input. Each BROTLI_STREAM_BLOCK of input becomes one meta-block with its own
// prefix codes, matched against the last BROTLI_STREAM_WINDOW bytes. For a better
// ratio on data held in memory use `brotli_compress`.

BROTLI_STREAM_WINDOW_BITS :: 16
BROTLI_STREAM_WINDOW :: 1 << BROTLI_STREAM_WINDOW_BITS
BROTLI_STREAM_BLOCK :: 1 << 14
BROTLI_STREAM_HASH_BITS :: 13
// Copies are at least four bytes; the trailing literals take one more command.
BROTLI_STREAM_COMMANDS_MAX :: BROTLI_STREAM_BLOCK / 4 + 1
// A coded block stays below 18 bits per input byte plus its prefix codes.
BROTLI_STREAM_OUTPUT_MAX :: 3 * BROTLI_STREAM_BLOCK

Brotli_Stream_Encoder :: struct {
	// History followed by the block being filled.
	data:        [BROTLI_STREAM_WINDOW + BROTLI_STREAM_BLOCK]u8,
	head:        [1 << BROTLI_STREAM_HASH_BITS]u32,
	commands:    [BROTLI_STREAM_COMMANDS_MAX]Command,
	out:         [BROTLI_STREAM_OUTPUT_MAX]u8,
	scratch:     Huffman_Scratch,
	accumulator: u64,
	count:       uint,
	out_len:     int,
	out_off:     int,
	block_start: int,
	filled:      int,
	produced:    int,
	max_output:  int,
	ring:        Ring,
	opened:      bool,
	finished:    bool,
	overflow:    bool,
}

// Upper bound of the stream for `n` bytes of input.
brotli_stream_bound :: proc(n: int) -> int {
	if n < 0 {
		return 0
	}

	return n + 5 * (n / BROTLI_STREAM_BLOCK + 1) + 2
}

// Readies `e` for a new stream; `max_output` > 0 caps the stream size.
brotli_stream_reset :: proc(e: ^Brotli_Stream_Encoder, max_output := 0) {
	e.accumulator = 0
	e.count = 0
	e.out_len = 0
	e.out_off = 0
	e.block_start = 0
	e.filled = 0
	e.produced = 0
	e.max_output = max_output
	e.ring = {4, 11, 15, 16}
	e.opened = false
	e.finished = false
	e.overflow = false

	for &slot in e.head {
		slot = NIL
	}
}

// A fixed-capacity dynamic array over `backing`; it must never grow.
brotli_stream_buffer :: proc(backing: []$T, length: int) -> [dynamic]T {
	return transmute([dynamic]T)runtime.Raw_Dynamic_Array{raw_data(backing), length, len(backing), runtime.panic_allocator()}
}

// Drops the history that fell out of the window to make room for a block.
brotli_stream_slide :: proc(e: ^Brotli_Stream_Encoder) {
	shift := e.block_start - BROTLI_STREAM_WINDOW

	if shift <= 0 {
		return
	}

	copy(e.data[:], e.data[shift:e.filled])
	e.block_start -= shift
	e.filled -= shift

	for &slot in e.head {
		slot = slot - u32(shift) if slot != NIL && slot >= u32(shift) else NIL
	}
}

// Greedy parse of the pending block into x.commands.
brotli_stream_parse :: proc(e: ^Brotli_Stream_Encoder, x: ^Brotli_Encoder, start, end: int) #no_bounds_check {
	src := x.src
	literal_start := start

	for position := start; position + 4 <= end; {
		limit := end - position
		slot := hash4(src, position) >> (32 - BROTLI_STREAM_HASH_BITS)
		candidate := e.head[slot]
		e.head[slot] = u32(position)
		length := 0
		distance := int(x.ring[0])

		if distance <= position {
			length = common_length(src, position - distance, position, limit)
		}

		if length < 4 && candidate != NIL && position - int(candidate) <= x.window_max {
			distance = position - int(candidate)
			length = common_length(src, int(candidate), position, limit)
		}

		if length < 4 {
			position += 1
			continue
		}

		// Cannot fail: the command buffer holds the worst case.
		_ = push_command(x, position, position - literal_start, length, distance, 0)

		for covered := position + 1; covered < position + length && covered + 4 <= end; covered += 1 {
			e.head[hash4(src, covered) >> (32 - BROTLI_STREAM_HASH_BITS)] = u32(covered)
		}

		position += length
		literal_start = position
	}

	if literal_start < end {
		_ = push_command(x, end, end - literal_start, 0, 0, 0)
	}
}

// Codes the pending block into e.out, which must be empty.
brotli_stream_emit :: proc(e: ^Brotli_Stream_Encoder) {
	start := e.block_start
	end := e.filled
	length := end - start

	x: Brotli_Encoder
	x.src = e.data[:end]
	x.ring = e.ring
	x.window_max = BROTLI_STREAM_WINDOW - 16
	x.huffman = &e.scratch
	x.commands = brotli_stream_buffer(e.commands[:], 0)
	x.writer = {brotli_stream_buffer(e.out[:], e.out_len), e.accumulator, e.count, nil}
	w := &x.writer

	if !e.opened {
		// WBITS 16.
		write_bits(w, 0, 1)
		e.opened = true
	}

	if length > 0 {
		ring := x.ring
		brotli_stream_parse(e, &x, start, end)
		// Cannot fail: the output buffer holds the worst case.
		_ = write_plain_meta_block(&x, start, end, false, ring)
		e.ring = x.ring
	}

	e.accumulator = w.accumulator
	e.count = w.count
	brotli_stream_account(e, len(w.out))
	e.block_start = end
}

brotli_stream_account :: proc(e: ^Brotli_Stream_Encoder, out_len: int) {
	e.produced += out_len - e.out_len
	e.out_len = out_len

	if e.max_output > 0 && e.produced > e.max_output {
		e.overflow = true
	}
}

// Takes bytes of `src` into the stream and returns how many; fewer than
// len(src) means the output must be pulled first.
brotli_stream_write :: proc(e: ^Brotli_Stream_Encoder, src: []u8) -> int {
	if e.finished || e.overflow {
		return 0
	}

	consumed := 0

	for consumed < len(src) {
		if e.filled - e.block_start == BROTLI_STREAM_BLOCK {
			if e.out_len != e.out_off {
				break
			}

			brotli_stream_emit(e)

			if e.overflow {
				return 0
			}
		}

		brotli_stream_slide(e)
		count := min(len(src) - consumed, e.block_start + BROTLI_STREAM_BLOCK - e.filled)
		copy(e.data[e.filled:][:count], src[consumed:][:count])
		e.filled += count
		consumed += count
	}

	return consumed
}

// Ends the stream; false while pending output must be pulled first, or after
// an overflow.
brotli_stream_finish :: proc(e: ^Brotli_Stream_Encoder) -> bool {
	if e.finished {
		return true
	}

	if e.overflow || e.out_len != e.out_off {
		return false
	}

	brotli_stream_emit(e)

	// An empty last meta-block.
	w := Bit_Writer{brotli_stream_buffer(e.out[:], e.out_len), e.accumulator, e.count, nil}
	write_bits(&w, 3, 2)
	flush_bits(&w)
	e.accumulator = 0
	e.count = 0
	brotli_stream_account(e, len(w.out))
	e.finished = !e.overflow

	return e.finished
}

// Moves pending output into `dst` and returns how many bytes.
brotli_stream_pull :: proc(e: ^Brotli_Stream_Encoder, dst: []u8) -> int {
	count := min(len(dst), e.out_len - e.out_off)

	if count <= 0 {
		return 0
	}

	copy(dst[:count], e.out[e.out_off:][:count])
	e.out_off += count

	if e.out_off == e.out_len {
		e.out_off = 0
		e.out_len = 0
	}

	return count
}

// Bytes of output waiting for brotli_stream_pull.
brotli_stream_pending :: proc(e: ^Brotli_Stream_Encoder) -> int {
	return e.out_len - e.out_off
}

// The stream has been finished; its last output may still be pending.
brotli_stream_finished :: proc(e: ^Brotli_Stream_Encoder) -> bool {
	return e.finished
}

// The stream would have passed `max_output`. The encoder has failed: it takes
// no more input and never finishes until brotli_stream_reset.
brotli_stream_overflow :: proc(e: ^Brotli_Stream_Encoder) -> bool {
	return e.overflow
}

// Encodes all of `src` as a complete stream into `dst`.
brotli_stream_encode_into :: proc(e: ^Brotli_Stream_Encoder, src, dst: []u8) -> (written: int, ok: bool) {
	offset := 0

	for !e.finished {
		if e.overflow {
			return 0, false
		}

		if e.out_len != e.out_off {
			count := brotli_stream_pull(e, dst[written:])

			if count == 0 {
				return 0, false
			}

			written += count
			continue
		}

		if offset < len(src) {
			offset += brotli_stream_write(e, src[offset:])

			if offset < len(src) {
				continue
			}
		}

		brotli_stream_finish(e)
	}

	for e.out_len != e.out_off {
		count := brotli_stream_pull(e, dst[written:])

		if count == 0 {
			return 0, false
		}

		written += count
	}

	return written, !e.overflow
}
