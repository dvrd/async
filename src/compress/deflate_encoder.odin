package async_compress

import "base:runtime"
import "core:compress/deflate"
import "core:io"
import "core:mem"

DEFLATE_ENCODER_WRITE_MAX :: deflate.DEFLATE_BLOCK_MAX

Deflate_Encoder :: struct {
	writer:     deflate.Writer,
	memory:     []u8,
	state:      []u8,
	window:     []u8,
	sink:       []u8,
	arena:      mem.Arena,
	head, tail: int,
	produced:   i64,
	max_output: i64,
	err:        deflate.Error,
	allocator:  runtime.Allocator,
	finished:   bool,
	overflow:   bool,
}

deflate_encoder_init :: proc(
	e: ^Deflate_Encoder,
	format: deflate.Format,
	level := deflate.Deflate_Level.Default,
	max_output := 0,
	allocator := context.allocator,
) -> (err: deflate.Error) {
	e^ = {}
	if format == .Raw64 {
		return deflate.General_Error.Incompatible_Options
	}

	block := deflate.compress_gzip_bound(deflate.DEFLATE_BLOCK_MAX)
	state := size_of(deflate.Deflate) + block + 256
	window := 2 * deflate.DEFLATE_WINDOW_SIZE + 2 * deflate.DEFLATE_BLOCK_MAX + 4096
	sink := 2 * block + 64

	e.memory = make([]u8, state + window + sink, allocator) or_return
	e.state = e.memory[:state]
	e.window = e.memory[state:][:window]
	e.sink = e.memory[state + window:]
	e.allocator = allocator
	return deflate_encoder_reset(e, format, level, max_output)
}

deflate_encoder_reset :: proc(
	e: ^Deflate_Encoder,
	format: deflate.Format,
	level := deflate.Deflate_Level.Default,
	max_output := 0,
) -> (err: deflate.Error) {
	e.head, e.tail = 0, 0
	e.produced = 0
	e.max_output = i64(max_output)
	e.finished = false
	e.overflow = false
	if e.memory == nil || format == .Raw64 || max_output < 0 {
		e.err = deflate.General_Error.Incompatible_Options
		return e.err
	}

	mem.arena_init(&e.arena, e.state)
	sink := io.Stream{ procedure = deflate_encoder_sink, data = e }
	e.err = deflate.writer_init(
		&e.writer,
		sink,
		format,
		level,
		{ buffer = e.window },
		allocator = mem.arena_allocator(&e.arena),
	)
	return e.err
}

deflate_encoder_destroy :: proc(e: ^Deflate_Encoder) {
	delete(e.memory, e.allocator)
	e^ = {}
}

deflate_encoder_write :: proc(e: ^Deflate_Encoder, input: []u8) -> (consumed: int) {
	if !deflate_encoder_accepts_input(e) {
		return 0
	}

	consumed, e.err = deflate.writer_write(
		&e.writer,
		input[:min(len(input), DEFLATE_ENCODER_WRITE_MAX)],
	)
	return
}

deflate_encoder_flush :: proc(e: ^Deflate_Encoder) -> (flushed: bool) {
	if !deflate_encoder_accepts_input(e) {
		return false
	}

	e.err = deflate.writer_flush(&e.writer)
	return e.err == nil
}

deflate_encoder_finish :: proc(e: ^Deflate_Encoder) -> (finished: bool) {
	if e.finished {
		return true
	}

	if e.err != nil || e.head != e.tail {
		return false
	}

	e.err = deflate.writer_finish(&e.writer)
	e.finished = e.err == nil
	return e.finished
}

deflate_encoder_pull :: proc(e: ^Deflate_Encoder, output: []u8) -> (count: int) {
	count = copy(output, e.sink[e.head:e.tail])
	e.head += count
	if e.head == e.tail {
		e.head, e.tail = 0, 0
	}

	return
}

deflate_encoder_pending :: proc(e: ^Deflate_Encoder) -> int {
	return e.tail - e.head
}

deflate_encoder_accepts_input :: proc(e: ^Deflate_Encoder) -> bool {
	return e.err == nil && !e.finished && e.head == e.tail && e.memory != nil
}

deflate_encoder_error :: proc(e: ^Deflate_Encoder) -> deflate.Error {
	return e.err
}

deflate_encoder_finished :: proc(e: ^Deflate_Encoder) -> bool {
	return e.finished
}

deflate_encoder_overflow :: proc(e: ^Deflate_Encoder) -> bool {
	return e.overflow
}

deflate_encoder_sink :: proc(
	stream_data: rawptr,
	mode: io.Stream_Mode,
	p: []byte,
	offset: i64,
	whence: io.Seek_From,
) -> (n: i64, err: io.Error) {
	e := (^Deflate_Encoder)(stream_data)
	#partial switch mode {
	case .Write:
		if e.max_output > 0 && e.produced + i64(len(p)) > e.max_output {
			e.overflow = true
			return 0, .Short_Write
		}

		if len(p) > len(e.sink) - e.tail {
			return 0, .Short_Write
		}

		copy(e.sink[e.tail:], p)
		e.tail += len(p)
		e.produced += i64(len(p))
		return i64(len(p)), nil
	case .Query:
		return io.query_utility({ .Write, .Query })
	}

	return 0, .Empty
}
