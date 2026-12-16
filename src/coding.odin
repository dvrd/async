package async

import "base:runtime"
import "core:compress/deflate"
import "core:mem"
import "core:net"
import "core:sync"
import compress_api "compress"
import http_api "http"

CODING_ONE_SHOT_MAX_INPUT :: 1 << 20

CODING_BROTLI_QUICK :: compress_api.Brotli_Level(4)
CODING_BROTLI_BEST :: compress_api.Brotli_Level(11)
CODING_GZIP_QUICK :: deflate.Deflate_Level.Level_4
CODING_GZIP_BEST :: deflate.Deflate_Level.Best

CODING_MAX_CALL_BYTES :: 16 * mem.Megabyte

CODING_BROTLI_BEST_MAX_INPUT :: 112 * mem.Kilobyte

coding_negotiate :: proc(
	accept_encoding: string,
	offered := bit_set[Coding]{ .Gzip, .Brotli },
) -> Coding {
	return http_api.accept_encoding_negotiate(
		http_api.accept_encoding_from_value(accept_encoding),
		offered,
	)
}

coding_encode_smaller :: proc(
	coding: Coding,
	input: []u8,
	allocator: mem.Allocator,
	best := false,
	limit: ^Coding_Limit = nil,
) -> (encoded: []u8, error: Error) {
	if allocator.procedure == nil {
		return nil, General_Error.Invalid_Config
	}

	if len(input) == 0 || len(input) > CODING_ONE_SHOT_MAX_INPUT || coding == .Identity {
		return nil, nil
	}

	held := coding_limit_resolve(limit)

	if acquired := coding_limit_acquire(held); acquired != nil {
		return nil, acquired
	}

	defer coding_limit_release(held)
	scratch := allocator
	packed: [dynamic]u8
	defer delete(packed)
	switch coding {
	case .Brotli:
		level := CODING_BROTLI_QUICK

		if best && len(input) <= CODING_BROTLI_BEST_MAX_INPUT {
			level = CODING_BROTLI_BEST
		}

		if failure := compress_api.brotli_compress(&packed, input, level, scratch); failure != nil {
			if allocation, refused := failure.(runtime.Allocator_Error); refused {
				return nil, allocation
			}

			return nil, net.Connection_Error.Invalid_Operation
		}
	case .Gzip:
		level := CODING_GZIP_BEST if best else CODING_GZIP_QUICK

		if failure := deflate.compress_gzip(&packed, input, level, allocator = scratch);
		   failure != nil {
			if allocation, refused := failure.(runtime.Allocator_Error); refused {
				return nil, allocation
			}

			return nil, net.Connection_Error.Invalid_Operation
		}
	case .Identity:
		return nil, nil
	}

	if len(packed) == 0 || len(packed) >= len(input) {
		return nil, nil
	}

	result, allocation := make([]u8, len(packed), allocator)

	if allocation != nil {
		return nil, allocation
	}

	if raw_data(result) == nil {
		return nil, mem.Allocator_Error.Out_Of_Memory
	}

	copy(result, packed[:])
	return result, nil
}

CODING_DEFAULT_MAX_ENCODERS :: 16

Coding_Limit :: struct {
	max_encoders: int,
	_active:      int,
	_held:        int,
}

@(thread_local)
coding_server_limit: ^Coding_Limit

coding_limit_resolve :: proc(l: ^Coding_Limit) -> ^Coding_Limit {
	return l if l != nil else coding_server_limit
}

coding_limit_active :: proc(l: ^Coding_Limit) -> int {
	if l == nil {
		return 0
	}

	return sync.atomic_load(&l._active)
}

coding_limit_acquire :: proc(l: ^Coding_Limit) -> Error {
	if l == nil {
		return nil
	}

	if l.max_encoders < 0 {
		return General_Error.Invalid_Config
	}

	most := l.max_encoders if l.max_encoders > 0 else CODING_DEFAULT_MAX_ENCODERS

	if sync.atomic_add(&l._active, 1) >= most {
		sync.atomic_sub(&l._active, 1)
		return .Capacity
	}

	return nil
}

coding_limit_release :: proc(l: ^Coding_Limit) {
	if l == nil {
		return
	}

	left := sync.atomic_sub(&l._active, 1)
	assert(left > 0)
}

coding_limit_hold :: proc(l: ^Coding_Limit) -> ^Coding_Limit {
	if l != nil {
		sync.atomic_add(&l._held, 1)
	}

	return l
}

coding_limit_drop :: proc(l: ^Coding_Limit) {
	if l == nil {
		return
	}

	left := sync.atomic_sub(&l._held, 1)
	assert(left > 0)
}

coding_limit_busy :: proc(l: ^Coding_Limit) -> bool {
	return sync.atomic_load(&l._held) > 0 || sync.atomic_load(&l._active) > 0
}

CODING_DEFAULT_GZIP_LEVEL :: 6

Body_Encoder_Config :: struct {
	coding:     Coding,
	gzip_level: int,
	max_output: int,
	allocator:  mem.Allocator,
	limit:      ^Coding_Limit,
}

Body_Encoder :: struct {
	_coding:    Coding,
	_gzip:      ^compress_api.Deflate_Encoder,
	_brotli:    ^compress_api.Brotli_Stream_Encoder,
	_allocator: mem.Allocator,
	_limit:     ^Coding_Limit,
}

body_encoder_init :: proc(e: ^Body_Encoder, config: Body_Encoder_Config) -> Error {
	if e == nil {
		return General_Error.Invalid_Config
	}

	if e._gzip != nil || e._brotli != nil {
		return General_Error.Already_Initialized
	}

	if config.max_output < 0 { return General_Error.Invalid_Config }
	if config.gzip_level < 0 { return General_Error.Invalid_Config }
	if config.gzip_level > 10 { return General_Error.Invalid_Config }
	if config.coding == .Identity { return General_Error.Invalid_Config }

	e^ = {}
	limit := coding_limit_resolve(config.limit)

	if error := coding_limit_acquire(limit); error != nil {
		return error
	}

	allocator := config.allocator

	if allocator.procedure == nil {
		allocator = runtime.heap_allocator()
	}

	if error := body_encoder_state(e, config, allocator); error != nil {
		coding_limit_release(limit)
		return error
	}

	e._coding, e._allocator, e._limit = config.coding, allocator, limit
	return {}
}

body_encoder_state :: proc(
	e: ^Body_Encoder,
	config: Body_Encoder_Config,
	allocator: mem.Allocator,
) -> Error {
	switch config.coding {
	case .Gzip:
		encoder, allocation := new(compress_api.Deflate_Encoder, allocator)

		if allocation != nil || encoder == nil {
			return allocation if allocation != nil else mem.Allocator_Error.Out_Of_Memory
		}

		level := deflate.Deflate_Level(CODING_DEFAULT_GZIP_LEVEL)

		if config.gzip_level > 0 {
			level = deflate.Deflate_Level(config.gzip_level)
		}

		if failure := compress_api.deflate_encoder_init(
			encoder,
			.Gzip,
			level,
			config.max_output,
			allocator,
		);
		   failure != nil {
			compress_api.deflate_encoder_destroy(encoder)
			free(encoder, allocator)
			return coding_deflate_error(failure)
		}

		e._gzip = encoder
	case .Brotli:
		encoder, allocation := new(compress_api.Brotli_Stream_Encoder, allocator)

		if allocation != nil || encoder == nil {
			return allocation if allocation != nil else mem.Allocator_Error.Out_Of_Memory
		}

		compress_api.brotli_stream_reset(encoder, config.max_output)
		e._brotli = encoder
	case .Identity:
		return General_Error.Invalid_Config
	}

	return {}
}

body_encoder_write :: proc(e: ^Body_Encoder, input: []u8) -> int {
	if e == nil {
		return 0
	}

	switch {
	case e._gzip != nil:
		return compress_api.deflate_encoder_write(e._gzip, input)
	case e._brotli != nil:
		return compress_api.brotli_stream_write(e._brotli, input)
	}

	return 0
}

body_encoder_pull :: proc(e: ^Body_Encoder, output: []u8) -> int {
	if e == nil {
		return 0
	}

	switch {
	case e._gzip != nil:
		return compress_api.deflate_encoder_pull(e._gzip, output)
	case e._brotli != nil:
		return compress_api.brotli_stream_pull(e._brotli, output)
	}

	return 0
}

body_encoder_pending :: proc(e: ^Body_Encoder) -> int {
	if e == nil {
		return 0
	}

	switch {
	case e._gzip != nil:
		return compress_api.deflate_encoder_pending(e._gzip)
	case e._brotli != nil:
		return compress_api.brotli_stream_pending(e._brotli)
	}

	return 0
}

body_encoder_finish :: proc(e: ^Body_Encoder) -> Error {
	if e == nil || (e._gzip == nil && e._brotli == nil) {
		return .Not_Initialized
	}

	finished := false

	switch {
	case e._gzip != nil:
		finished = compress_api.deflate_encoder_finish(e._gzip)
	case e._brotli != nil:
		finished = compress_api.brotli_stream_finish(e._brotli)
	}

	if finished {
		return {}
	}

	if failure := body_encoder_failure(e); failure != nil {
		return failure
	}

	return .Pending
}

body_encoder_finished :: proc(e: ^Body_Encoder) -> bool {
	if e == nil {
		return false
	}

	switch {
	case e._gzip != nil:
		return compress_api.deflate_encoder_finished(e._gzip)
	case e._brotli != nil:
		return compress_api.brotli_stream_finished(e._brotli)
	}

	return false
}

body_encoder_failure :: proc(e: ^Body_Encoder) -> Error {
	if e == nil || (e._gzip == nil && e._brotli == nil) {
		return .Not_Initialized
	}

	switch {
	case e._gzip != nil:
		if compress_api.deflate_encoder_overflow(e._gzip) {
			return .Capacity
		}

		if failure := compress_api.deflate_encoder_error(e._gzip); failure != nil {
			return coding_deflate_error(failure)
		}
	case e._brotli != nil:
		if compress_api.brotli_stream_overflow(e._brotli) {
			return .Capacity
		}
	}

	return {}
}

coding_deflate_error :: proc(failure: deflate.Error) -> Error {
	if allocation, ok := failure.(runtime.Allocator_Error); ok {
		return allocation
	}

	return internal_fault()
}

body_encoder_destroy :: proc(e: ^Body_Encoder) {
	if e == nil {
		return
	}

	if e._gzip != nil {
		compress_api.deflate_encoder_destroy(e._gzip)
		free(e._gzip, e._allocator)
	}

	if e._brotli != nil {
		free(e._brotli, e._allocator)
	}

	if e._gzip != nil || e._brotli != nil {
		coding_limit_release(e._limit)
	}

	e^ = {}
}

BODY_DECODER_DEFAULT_LIMIT :: 64 << 20
BODY_DECODER_GZIP_MEMBERS :: compress_api.GZIP_DECODER_MEMBERS_MAX
BODY_DECODER_DEFAULT_BROTLI_WINDOW :: 1 << 23 - 16
BODY_DECODER_MAX_BROTLI_WINDOW :: compress_api.BROTLI_DECODER_WINDOW_MAX
BODY_DECODER_DEFAULT_BROTLI_TABLE_BYTES :: compress_api.BROTLI_DEFAULT_MAX_TABLE_BYTES

Body_Decoder_Config :: struct {
	coding:            Coding,
	max_encoded_bytes: i64,
	max_decoded_bytes: i64,
	brotli_window:     int,
	max_table_bytes:   int,
	allocator:         mem.Allocator,
	limit:             ^Coding_Limit,
	uncounted:         bool,
}

Body_Decoder :: struct {
	_coding:             Coding,
	_gzip:               ^compress_api.Gzip_Decoder,
	_brotli:             ^compress_api.Brotli_Decoder,
	_window:             []u8,
	_window_max:         int,
	_max_table:          int,
	_allocator:          mem.Allocator,
	_limit:              ^Coding_Limit,
	_max_encoded:        u64,
	_max_decoded:        u64,
	_decoded:            u64,
	_error:              Coding_Decode_Error,
	_done, _initialized: bool,
}

body_decoder_init :: proc(d: ^Body_Decoder, config: Body_Decoder_Config) -> Error {
	if d == nil {
		return General_Error.Invalid_Config
	}

	if d._initialized {
		return General_Error.Already_Initialized
	}

	if config.max_encoded_bytes < 0 || config.max_decoded_bytes < 0 || config.max_table_bytes < 0 {
		return General_Error.Invalid_Config
	}

	if config.uncounted && config.limit != nil {
		return General_Error.Invalid_Config
	}

	d^ = {}
	window := config.brotli_window

	if window == 0 {
		window = BODY_DECODER_DEFAULT_BROTLI_WINDOW
	}

	table := config.max_table_bytes

	if table == 0 {
		table = BODY_DECODER_DEFAULT_BROTLI_TABLE_BYTES
	}

	if config.coding == .Brotli &&
	   (
	       window < compress_api.BROTLI_DECODER_WINDOW_MIN ||
	           window > compress_api.BROTLI_DECODER_WINDOW_MAX
	   ) {
		return General_Error.Invalid_Config
	}

	allocator := config.allocator

	if allocator.procedure == nil {
		allocator = runtime.heap_allocator()
	}

	max_encoded, max_decoded := u64(config.max_encoded_bytes), u64(config.max_decoded_bytes)

	if max_encoded == 0 {
		max_encoded = BODY_DECODER_DEFAULT_LIMIT
	}

	if max_decoded == 0 {
		max_decoded = BODY_DECODER_DEFAULT_LIMIT
	}

	switch config.coding {
	case .Gzip:
		decoder, allocation := new(compress_api.Gzip_Decoder, allocator)

		if allocation != nil || decoder == nil {
			return allocation if allocation != nil else mem.Allocator_Error.Out_Of_Memory
		}

		gzip := compress_api.GZIP_DECODER_DEFAULT_CONFIG
		gzip.max_encoded_bytes, gzip.max_decoded_bytes = max_encoded, max_decoded
		gzip.max_members = BODY_DECODER_GZIP_MEMBERS
		if failure := compress_api.inflate_gzip_decoder_init(decoder, gzip); failure != .None {
			free(decoder, allocator)
			return General_Error.Invalid_Config
		}

		d._gzip = decoder
	case .Brotli:
		limit := nil if config.uncounted else coding_limit_resolve(config.limit)

		if error := coding_limit_acquire(limit); error != nil {
			return error
		}

		decoder, allocation := new(compress_api.Brotli_Decoder, allocator)

		if allocation != nil || decoder == nil {
			coding_limit_release(limit)
			return allocation if allocation != nil else mem.Allocator_Error.Out_Of_Memory
		}

		d._brotli, d._window_max, d._limit = decoder, window, limit
	case .Identity:
	}

	d._coding, d._allocator = config.coding, allocator
	d._max_encoded, d._max_decoded, d._max_table = max_encoded, max_decoded, table
	d._initialized = true
	return {}
}

body_decoder_step :: proc(
	d: ^Body_Decoder,
	input, output: []u8,
	final_input: bool,
	work_limit := 4096,
) -> Coding_Decode_Result {
	if d == nil || !d._initialized {
		return { err = .Invalid_State }
	}

	switch {
	case d._gzip != nil:
		return compress_api.inflate_gzip_decoder_step(
			d._gzip,
			input,
			output,
			final_input,
			work_limit,
		)
	case d._brotli != nil:
		if d._window == nil {
			if d._error != .None {
				return { err = d._error }
			}

			if len(input) == 0 && !final_input {
				return { status = .Need_Input }
			}

			if error := body_decoder_brotli_begin(d, input); error != .None {
				d._error = error
				return { err = error }
			}
		}

		return compress_api.brotli_decoder_step(d._brotli, input, output, final_input, work_limit)
	}

	return body_decoder_identity(d, input, output, final_input, work_limit)
}

body_decoder_destroy :: proc(d: ^Body_Decoder) {
	if d == nil {
		return
	}

	if d._gzip != nil {
		free(d._gzip, d._allocator)
	}

	if d._brotli != nil {
		compress_api.brotli_decoder_destroy(d._brotli)
		free(d._brotli, d._allocator)
		coding_limit_release(d._limit)
	}

	if d._window != nil {
		delete(d._window, d._allocator)
	}

	d^ = {}
}

body_decoder_brotli_begin :: proc(d: ^Body_Decoder, input: []u8) -> Coding_Decode_Error {
	bits := 0

	if len(input) > 0 {
		b := input[0]

		switch {
		case b & 1 == 0:
			bits = 16
		case (b >> 1) & 7 != 0:
			bits = 17 + int((b >> 1) & 7)
		case (b >> 4) & 7 == 0:
			bits = 17
		case (b >> 4) & 7 != 1:
			bits = 8 + int((b >> 4) & 7)
		}
	}

	size := compress_api.BROTLI_DECODER_WINDOW_MIN

	if bits > 0 {
		size = 1 << uint(bits) - 16
	}

	if size > d._window_max {
		return .Invalid_Config
	}

	if d._limit != nil &&
	   size + d._max_table + size_of(compress_api.Brotli_Decoder) > CODING_MAX_CALL_BYTES {
		return .Memory_Limit
	}

	history, refused := make([]u8, size, d._allocator)

	if refused != nil || raw_data(history) == nil {
		return .Allocation_Failed
	}

	if failure := compress_api.brotli_decoder_init(
		d._brotli,
		history,
		d._max_encoded,
		d._max_decoded,
		d._allocator,
		d._max_table,
	);
	   failure != .None {
		delete(history, d._allocator)
		return failure
	}

	d._window = history
	return .None
}

body_decoder_identity :: proc(
	d: ^Body_Decoder,
	input, output: []u8,
	final_input: bool,
	work_limit: int,
) -> (
	r: Coding_Decode_Result,
) {
	r.status = .Progress
	if work_limit <= 0 || work_limit > compress_api.DECODE_MAX_WORK {
		r.err = .Invalid_Config
		return
	}

	if d._error != .None {
		r.err = d._error
		return
	}

	if compress_api.decode_buffers_overlap(input, output) {
		r.err = .Overlapping_Buffers
		return
	}

	if d._done {
		r.status = .Done
		if len(input) > 0 {
			r.err = .Trailing_Data
			d._error = r.err
		}

		return
	}

	limit, limit_error := d._max_decoded, Coding_Decode_Error.Decoded_Limit

	if d._max_encoded < limit {
		limit, limit_error = d._max_encoded, .Encoded_Limit
	}

	room := limit - d._decoded
	count := min(len(input), len(output))

	if u64(count) > room {
		count = int(room)
	}

	copy(output[:count], input[:count])
	d._decoded += u64(count)
	r.consumed, r.produced, r.work = count, count, 1
	switch {
	case count < len(input) && count < len(output):
		r.err = limit_error
		d._error = r.err
	case count == len(input) && final_input:
		d._done = true
		r.status = .Done
	case count < len(input):
		r.status = .Need_Output
	case:
		r.status = .Need_Input
	}

	return
}
