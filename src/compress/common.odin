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

		decompress_err := compress.brotli_decompress(
			&unpacked,
			packed[:],
			expected_output_size = len(INPUT),
		)

		if decompress_err != nil {
			fmt.printf("\nDecompress error: %v\n", decompress_err)
			return
		}

		fmt.printf(
			"Input: %v bytes, packed: %v bytes, unpacked: %v bytes\n",
			len(INPUT),
			len(packed),
			len(unpacked),
		)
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

// The package's error, named as `core:compress` names its own: the general
// errors every codec of `core:compress` shares, the ways a Brotli stream can be
// wrong, and failures of its reader or allocator. The step codecs
// (inflate_decoder.odin, gzip_decoder.odin, brotli_decoder.odin) report a
// Decode_Error alone.
Error :: union #shared_nil {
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
INSERT_BASE := [24]u32 {
	0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210,
		22594,
}

@(rodata)
INSERT_EXTRA := [24]u8{ 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24 }

@(rodata)
COPY_BASE := [24]u32 {
	2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118,
}

@(rodata)
COPY_EXTRA := [24]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24 }

@(rodata)
BLOCK_COUNT_BASE := [26]u32 {
	1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113, 145, 177, 209, 241, 305, 369, 497, 753, 1265,
		2289, 4337, 8433,
	16625,
}

@(rodata)
BLOCK_COUNT_EXTRA := [26]u8{
	2,
	2,
	2,
	2,
	3,
	3,
	3,
	3,
	4,
	4,
	4,
	4,
	5,
	5,
	5,
	5,
	6,
	6,
	7,
	8,
	9,
	10,
	11,
	12,
	13,
	24,
}

// Insert and copy code bases for each of the 11 cells of the command alphabet.
@(rodata)
COMMAND_INSERT_CELL := [11]u8{ 0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16 }

@(rodata)
COMMAND_COPY_CELL := [11]u8{ 0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16 }

@(rodata)
CODE_LENGTH_ORDER := [18]u8{ 1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15 }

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

// The most trees of one kind (literal, command, distance) a meta-block can
// declare: NTREESL, NBLTYPESI and NTREESD are each 1 to 256 (RFC 7932 sections
// 7.3 and 9.2).
BROTLI_TREES_MAX :: 256

// Default bound on the prefix-code tables of one meta-block, in bytes: the
// tables of 256 trees of each kind, the most a meta-block can declare, so that
// every conforming stream decodes. The reference encoder declares that many
// on a few megabytes of mixed input, and a header of about 100 bytes can ask
// for it all; the storage is allocated once per decoder and kept across
// meta-blocks. A caller that must spend less lowers the bound and refuses
// such streams.
BROTLI_DEFAULT_MAX_TABLE_BYTES :: BROTLI_TREES_MAX *
	(BROTLI_LITERAL_TABLE_SIZE + 2 * LARGE_TABLE_SIZE) *
	size_of(Brotli_Entry)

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

// Insert and copy parameters of command alphabet symbol `symbol`.
command_entry :: proc(symbol: int) -> Command_Entry {
	cell   := symbol >> 6
	insert := int(COMMAND_INSERT_CELL[cell]) + symbol >> 3 & 7
	copy   := int(COMMAND_COPY_CELL[cell]) + symbol & 7

	return {
		u16(INSERT_BASE[insert]),
		u16(COPY_BASE[copy]),
		INSERT_EXTRA[insert],
		COPY_EXTRA[copy],
	}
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
					table[slot] = { u8(length), symbol }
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

				table[root] = { u8(longest), u16(next) }
			}

			for slot := key >> ROOT_BITS; slot < sub_size; slot += 1 << uint(length - ROOT_BITS) {
				table[next + slot] = { u8(length - ROOT_BITS), symbol }
			}
		}

		code <<= 1
	}

	return true
}

// A code with one symbol takes no bits.
fill_table :: proc(table: []Brotli_Entry, symbol: int) {
	for &entry in table[:1 << ROOT_BITS] {
		entry = { 0, u16(symbol) }
	}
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

/*
Step-driven decoding for callers that cannot block or allocate: an event loop
task that gets its input a packet at a time.

A decoder here is a fixed-size value. Each step is given an input slice and an
output slice, uses what it can of both within a work budget, and returns; it
keeps neither slice. `core:compress/deflate` and the other codecs of
`core:compress` pull their input through a blocking reader and are the simpler
choice when the whole input is already in memory.
*/

// A step retains no input or output slices. Bytes produced before Done are
// provisional: a later trailer or framing error can invalidate the stream.
Decode_Status :: enum { Need_Input, Need_Output, Progress, Done }
Decode_Error :: enum {
	None,
	Invalid_State,
	Invalid_Config,
	Overlapping_Buffers,
	Malformed,
	Truncated,
	Checksum_Mismatch,
	Size_Mismatch,
	Encoded_Limit,
	Decoded_Limit,
	Metadata_Limit,
	Member_Limit,
	Trailing_Data,
	Allocation_Failed,
	Memory_Limit,
}

Decode_Result :: struct {
	consumed, produced, work: int,
	status: Decode_Status,
	err: Decode_Error,
}

// One work unit is a bounded parser action, symbol, output byte, or Huffman
// table construction phase (at most two tables of at most 288 symbols each).
// No step accepts an unbounded work budget.
DECODE_MAX_WORK :: 65536

// Empty slices never overlap. Neither buffer is retained by a decoder.
decode_buffers_overlap :: proc(input, output: []u8) -> bool {
	if len(input) == 0 || len(output) == 0 { return false }

	a, b := uintptr(raw_data(input)), uintptr(raw_data(output))

	if a <= b { return b-a < uintptr(len(input)) }

	return a-b < uintptr(len(output))
}
