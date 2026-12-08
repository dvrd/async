package async_compress

import "core:compress"
import "core:math/bits"

/*
	Copyright 2021 Jeroen van Rijn <nom@duclavier.com>.
	Made available under Odin's license.

	List of contributors:
		Jeroen van Rijn: Initial implementation.
*/

/*
	This package implements the Brotli compressed data format,
	as specified in RFC 7932.

	Decoding reads from a `compress.Context`, writes to its `[dynamic]u8`
	output and reports `Error`. Input that ends before the stream does is
	`General_Error.Stream_Too_Short` wherever it ends: a read past the end
	yields zero bits and sets `short`, and every check that could take that
	zero for a format error tests `short` first, so the one-shot decoder and
	brotli_decoder_step (`.Truncated`) name the same cause.
*/

// Default bound on the output of `brotli_decompress`.
BROTLI_DEFAULT_MAX_OUTPUT_SIZE :: 64 * 1024 * 1024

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

brotli_decompress :: proc{ brotli_decompress_from_bytes, brotli_decompress_from_context }

// Decodes the complete Brotli stream `input` into `output`, which is
// overwritten and grown as needed with `allocator`. The limits are those of
// `brotli_decompress_from_context`; the output is at most 64 MiB unless a
// positive `max_output_size` says otherwise.
brotli_decompress_from_bytes :: proc(
	output: ^[dynamic]u8,
	input: []u8,
	expected_output_size := -1,
	max_output_size := BROTLI_DEFAULT_MAX_OUTPUT_SIZE,
	allocator := context.allocator,
	max_table_bytes := BROTLI_DEFAULT_MAX_TABLE_BYTES,
) -> (err: Error) {
	input := input
	ctx := compress.init_context_from_slice(&input, output = output)

	return brotli_decompress_from_context(
		&ctx,
		expected_output_size,
		max_output_size,
		allocator,
		max_table_bytes,
	)
}

// Decodes one complete Brotli stream from `z` into `z.output`, which is
// overwritten. Bytes after the end of the stream are an error.
//
// The output never exceeds `max_output_size` (64 MiB unless given; zero
// means that default, as an `Options` zero does in core:compress, and a
// negative size is `.Incompatible_Options`), nor `expected_output_size` when
// that is positive: a stream that holds more fails with `.Output_Too_Short`.
// The output grows with the data decoded, not with the lengths the stream
// declares. What was decoded before an error stays in `z.output`.
//
// The prefix-code tables of one meta-block never exceed `max_table_bytes`
// (zero is BROTLI_DEFAULT_MAX_TABLE_BYTES, a negative value is
// `.Incompatible_Options`): a meta-block that declares more trees fails with
// `.Table_Limit`.
brotli_decompress_from_context :: proc(
	z: ^compress.Context,
	expected_output_size := -1,
	max_output_size := BROTLI_DEFAULT_MAX_OUTPUT_SIZE,
	allocator := context.allocator,
	max_table_bytes := BROTLI_DEFAULT_MAX_TABLE_BYTES,
) -> (err: Error) {
	context.allocator = allocator

	if z.output == nil || max_output_size < 0 || max_table_bytes < 0 {
		return E_General.Incompatible_Options
	}

	expected := expected_output_size

	limit := max_output_size if max_output_size > 0 else BROTLI_DEFAULT_MAX_OUTPUT_SIZE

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
	d.table_limit = max_table_bytes if max_table_bytes > 0 else BROTLI_DEFAULT_MAX_TABLE_BYTES
	d.tables = make([dynamic]Brotli_Entry) or_return

	for &entry, symbol in d.commands {
		entry = command_entry(symbol)
	}

	non_zero_resize(
		z.output,
		min(compress.output_reservation(expected, -1, compress.input_size(z)), limit),
	) or_return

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
reserve_output :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, extra: int) -> Error {
	need := int(z.bytes_written) + extra

	if need <= len(z.output) {
		return nil
	}

	if need > d.limit {
		return E_General.Output_Too_Short
	}

	return non_zero_resize(z.output, compress.output_grow_capacity(len(z.output), need, d.limit))
}

read_symbol :: #force_inline proc(
	z: ^compress.Context,
	d: ^Brotli_Load_Decoder,
	table: []Brotli_Entry,
) -> u32 #no_bounds_check {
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

read_prefix_code :: proc(
	z: ^compress.Context,
	d: ^Brotli_Load_Decoder,
	table: []Brotli_Entry,
	alphabet: int,
) -> Error {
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

		if d.short {
			return E_General.Stream_Too_Short
		}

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

	if d.short {
		return E_General.Stream_Too_Short
	}

	if room != 0 || !build_table(table, lengths[:alphabet]) {
		return E_Brotli.Invalid_Prefix_Code
	}

	return nil
}

read_simple_code :: proc(
	z: ^compress.Context,
	d: ^Brotli_Load_Decoder,
	table: []Brotli_Entry,
	alphabet: int,
	lengths: []u8,
) -> Error {
	count := int(read_bits(z, d, 2)) + 1
	width := u8(bits.len_u32(u32(alphabet - 1)))
	symbols: [4]int

	for index in 0 ..< count {
		symbols[index] = int(read_bits(z, d, width))

		if d.short {
			return E_General.Stream_Too_Short
		}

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

read_block_count :: proc(
	z: ^compress.Context,
	d: ^Brotli_Load_Decoder,
	table: []Brotli_Entry,
) -> int {
	symbol := read_symbol(z, d, table)

	return int(BLOCK_COUNT_BASE[symbol] + read_bits(z, d, BLOCK_COUNT_EXTRA[symbol]))
}

read_block_state :: proc(
	z: ^compress.Context,
	d: ^Brotli_Load_Decoder,
	state: ^Block_State,
) -> Error {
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

read_context_map :: proc(
	z: ^compress.Context,
	d: ^Brotli_Load_Decoder,
	values: []u8,
) -> (trees: int, err: Error) {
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

			if d.short {
				return trees, E_General.Stream_Too_Short
			}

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

decode_stream :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder) -> Error {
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
	distances := [4]int{ 4, 11, 15, 16 }
	dictionary_offsets: [DICTIONARY_WORD_MAX + 2]int

	for length in DICTIONARY_WORD_MIN ..= DICTIONARY_WORD_MAX {
		dictionary_offsets[length + 1] =
			dictionary_offsets[length] +
			length << DICTIONARY_SIZE_BITS[length]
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

			if d.short {
				return E_General.Stream_Too_Short
			}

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
skip_metadata :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder) -> Error {
	if read_bits(z, d, 1) != 0 {
		return E_Brotli.Invalid_Meta_Block
	}

	size_bytes := u8(read_bits(z, d, 2))
	skip := 0

	if size_bytes > 0 {
		skip = int(read_bits(z, d, 8 * size_bytes)) + 1

		if d.short {
			return E_General.Stream_Too_Short
		}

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

copy_stored :: proc(z: ^compress.Context, d: ^Brotli_Load_Decoder, length: int) -> Error {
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
) -> Error #no_bounds_check {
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
		read_prefix_code(
			z,
			d,
			tables[tree * BROTLI_LITERAL_TABLE_SIZE:][:BROTLI_LITERAL_TABLE_SIZE],
			LITERAL_ALPHABET,
		) or_return
	}

	for tree in 0 ..< command_trees {
		read_prefix_code(
			z,
			d,
			tables[command_base + tree * LARGE_TABLE_SIZE:][:LARGE_TABLE_SIZE],
			COMMAND_ALPHABET,
		) or_return
	}

	for tree in 0 ..< distance_trees {
		read_prefix_code(
			z,
			d,
			tables[distance_base + tree * LARGE_TABLE_SIZE:][:LARGE_TABLE_SIZE],
			distance_alphabet,
		) or_return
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

		symbol := int(
			read_symbol(
				z,
				d,
				tables[command_base + d.command.current * LARGE_TABLE_SIZE:][:LARGE_TABLE_SIZE],
			),
		)
		command := d.commands[symbol]
		insert_length := int(command.insert_base) + int(read_bits(z, d, command.insert_extra))
		copy_length := int(command.copy_base) + int(read_bits(z, d, command.copy_extra))

		// A length or distance read past the end is a zero that the checks
		// below would take for a format error: the stream is short first.
		if d.short {
			return E_General.Stream_Too_Short
		}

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
					literal_table = tables[int(literal_map[0]) *
						BROTLI_LITERAL_TABLE_SIZE:][:BROTLI_LITERAL_TABLE_SIZE]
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
				tree := int(
					literal_map[CONTEXT_LOOKUP[mode + p1] | CONTEXT_LOOKUP[mode + 256 + p2]],
				)
				p2 = p1
				p1 = int(
					read_symbol(
						z,
						d,
						tables[tree * BROTLI_LITERAL_TABLE_SIZE:][:BROTLI_LITERAL_TABLE_SIZE],
					),
				)
				out[position] = u8(p1)
				position += 1
			}
		}

		// Literals read past the end are zeros: short before the copy is judged.
		if d.short {
			return E_General.Stream_Too_Short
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
			code := int(
				read_symbol(
					z,
					d,
					tables[distance_base + tree * LARGE_TABLE_SIZE:][:LARGE_TABLE_SIZE],
				),
			)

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

			if d.short {
				return E_General.Stream_Too_Short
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
			produced := transform_word(
				word[:],
				DICTIONARY[start:][:copy_length],
				TRANSFORMS[transform],
			)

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
