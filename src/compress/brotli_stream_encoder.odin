package async_compress

import "base:runtime"

BROTLI_STREAM_WINDOW_BITS :: 16
BROTLI_STREAM_WINDOW :: 1 << BROTLI_STREAM_WINDOW_BITS
BROTLI_STREAM_BLOCK :: 1 << 14
BROTLI_STREAM_HASH_BITS :: 13
BROTLI_STREAM_COMMANDS_MAX :: BROTLI_STREAM_BLOCK / 4 + 1
BROTLI_STREAM_OUTPUT_MAX :: 3 * BROTLI_STREAM_BLOCK

Brotli_Stream_Encoder :: struct {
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

brotli_stream_bound :: proc(n: int) -> int {
	if n < 0 {
		return 0
	}

	return n + 5 * (n / BROTLI_STREAM_BLOCK + 1) + 2
}

brotli_stream_reset :: proc(e: ^Brotli_Stream_Encoder, max_output := 0) {
	e.accumulator = 0
	e.count = 0
	e.out_len = 0
	e.out_off = 0
	e.block_start = 0
	e.filled = 0
	e.produced = 0
	e.max_output = max_output
	e.ring = { 4, 11, 15, 16 }
	e.opened = false
	e.finished = false
	e.overflow = false

	for &slot in e.head {
		slot = NIL
	}
}

brotli_stream_buffer :: proc(backing: []$T, length: int) -> [dynamic]T {
	return transmute([dynamic]T)runtime.Raw_Dynamic_Array{
		raw_data(backing),
		length,
		len(backing),
		runtime.panic_allocator(),
	}
}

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

brotli_stream_parse :: proc(
	e: ^Brotli_Stream_Encoder,
	x: ^Brotli_Encoder,
	start,
	end: int,
) #no_bounds_check {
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

		_ = push_command(x, position, position - literal_start, length, distance, 0)

		for covered := position + 1;
		    covered < position + length && covered + 4 <= end;
		    covered += 1 {
			e.head[hash4(src, covered) >> (32 - BROTLI_STREAM_HASH_BITS)] = u32(covered)
		}

		position += length
		literal_start = position
	}

	if literal_start < end {
		_ = push_command(x, end, end - literal_start, 0, 0, 0)
	}
}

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
	x.writer = { brotli_stream_buffer(e.out[:], e.out_len), e.accumulator, e.count, nil }
	w := &x.writer

	if !e.opened {
		write_bits(w, 0, 1)
		e.opened = true
	}

	if length > 0 {
		ring := x.ring
		brotli_stream_parse(e, &x, start, end)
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
		e.out_len = 0
		e.out_off = 0
	}
}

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

brotli_stream_finish :: proc(e: ^Brotli_Stream_Encoder) -> bool {
	if e.finished {
		return true
	}

	if e.overflow || e.out_len != e.out_off {
		return false
	}

	brotli_stream_emit(e)

	w := Bit_Writer{ brotli_stream_buffer(e.out[:], e.out_len), e.accumulator, e.count, nil }
	write_bits(&w, 3, 2)
	flush_bits(&w)
	e.accumulator = 0
	e.count = 0
	brotli_stream_account(e, len(w.out))
	e.finished = !e.overflow

	return e.finished
}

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

brotli_stream_pending :: proc(e: ^Brotli_Stream_Encoder) -> int {
	return e.out_len - e.out_off
}

brotli_stream_finished :: proc(e: ^Brotli_Stream_Encoder) -> bool {
	return e.finished
}

brotli_stream_overflow :: proc(e: ^Brotli_Stream_Encoder) -> bool {
	return e.overflow
}

brotli_stream_encode_into :: proc(
	e: ^Brotli_Stream_Encoder,
	src,
	dst: []u8,
) -> (written: int, ok: bool) {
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
