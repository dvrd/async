package async

// Content codings for HTTP bodies: negotiation, one-shot encoding, and
// streaming encoders and decoders that a task drives step by step. The
// encoders and decoders never block and never read a codec's fields: a host
// writes input, pulls output and asks the accessors below.

import "base:runtime"
import "core:compress/deflate"
import "core:mem"
import "core:net"
import "core:sync"
import compress_api "compress"
import http_api "http"

// The largest input coding_encode_smaller compresses; larger bodies go through
// a Body_Encoder, which bounds the work of each step.
CODING_ONE_SHOT_MAX_INPUT :: 1 << 20

// Brotli levels for coding_encode_smaller: quick for a response compressed per
// request, best for an asset compressed once.
CODING_BROTLI_QUICK :: compress_api.Brotli_Level(4)
CODING_BROTLI_BEST :: compress_api.Brotli_Level(11)
CODING_GZIP_QUICK :: deflate.Deflate_Level.Level_4
CODING_GZIP_BEST :: deflate.Deflate_Level.Best

// The most memory one codec takes at its defaults: a coding_encode_smaller
// call (its scratch and output together), a Body_Encoder or a Body_Decoder.
// Measured peaks of a call at CODING_ONE_SHOT_MAX_INPUT (1 MiB): gzip
// 1,518,743 bytes, Brotli quick 6,710,989 on text and 8,546,188 on
// incompressible input, where the output grows past the input. The next power
// of two above the largest is 16 MiB. A Body_Encoder holds about 0.8 MiB, and
// a Body_Decoder at its default window 11,284,560 bytes
// (BODY_DECODER_DEFAULT_BROTLI_WINDOW).
CODING_MAX_CALL_BYTES :: 16 * mem.Megabyte

// The largest input coding_encode_smaller compresses at CODING_BROTLI_BEST;
// a larger one takes CODING_BROTLI_QUICK. The optimal parse needs about 107
// bytes per input byte: measured on incompressible input, its worst case,
// 15,943,719 bytes at 112 KiB, within CODING_MAX_CALL_BYTES, 16,818,898 at
// 120 KiB and 124,872,025 at 1 MiB. Encode a larger asset once at the best
// level off the request path with compress.brotli_compress.
CODING_BROTLI_BEST_MAX_INPUT :: 112 * mem.Kilobyte

// The coding to answer a request with, given its Accept-Encoding value (empty
// when the request had none) and the codings the response may use. The highest
// q-value wins and Brotli wins a tie; Identity when the field is absent,
// malformed or accepts none of offered. A server that negotiates also adds
// "Vary: Accept-Encoding", unless the value was malformed.
coding_negotiate :: proc(
	accept_encoding: string,
	offered := bit_set[Coding]{ .Gzip, .Brotli },
) -> Coding {
	return http_api.accept_encoding_negotiate(
		http_api.accept_encoding_from_value(accept_encoding),
		offered,
	)
}

// Encodes input whole with coding and returns the result in allocator, only if
// it is smaller than input. Three outcomes: (encoded, nil) when it is smaller;
// (nil, nil) when there is nothing to send encoded, for Identity, an empty
// input, an input over CODING_ONE_SHOT_MAX_INPUT or a result that is not
// smaller, so the body goes out as it is; (nil, error) when it could not try:
// General_Error.Invalid_Config for a zero allocator, .Capacity when limit is
// full, the allocator's error when it refused the codec's scratch or the
// result, net.Connection_Error.Invalid_Operation for a codec fault. best
// selects the strongest level (for assets encoded once) over a quick one (per
// request); Brotli takes it up to CODING_BROTLI_BEST_MAX_INPUT and the quick
// level above, so a call takes at most CODING_MAX_CALL_BYTES. The codec's
// scratch comes from allocator as well and is freed before the call returns,
// so a gauged or budgeted allocator, such as request_allocator, counts the
// whole encoding. An arena keeps the scratch until it is reset. The call
// holds a place in limit while it encodes; a nil limit is
// coding_server_limit, so a handler's call counts against its server's
// max_encoders.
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
	// A codec's allocator refusal is the allocator's own error (a budgeted
	// scratch allocator refusing is the common case); any other codec error is
	// a fault.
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

// The encoders a Coding_Limit admits at once when max_encoders is zero.
CODING_DEFAULT_MAX_ENCODERS :: 16

// Caps how many heavy codecs run at once: each Body_Encoder from init to
// destroy, each coding_encode_smaller call while it encodes and each Brotli
// Body_Decoder from init to destroy. A gzip or identity Body_Decoder (about
// 46 KiB) is not counted. Each counted codec takes at most
// CODING_MAX_CALL_BYTES (a Brotli decoder's window and tables are held to
// it), so CODING_DEFAULT_MAX_ENCODERS of them hold at most 16 x 16 MiB =
// 256 MiB. Share one among every task and worker that encodes, such as one
// per server, and do not move it while a codec holds it.
Coding_Limit :: struct {
	// Negative is refused. Zero is CODING_DEFAULT_MAX_ENCODERS.
	max_encoders: int,
	_active:      int,
	// Leases (coding_limit_hold): borrowers that keep the pointer between
	// codecs. Atomic.
	_held:        int,
}

// The limit a codec created with a nil limit counts against on this thread:
// the server's (request_coding_limit) while the server runs one of its
// handlers, its offload_submit_scoped coding_limit while an offload worker runs
// a job, nil, no cap, elsewhere.
@(thread_local)
coding_server_limit: ^Coding_Limit

coding_limit_resolve :: proc(l: ^Coding_Limit) -> ^Coding_Limit {
	return l if l != nil else coding_server_limit
}

// The encoders that hold a place in l now.
coding_limit_active :: proc(l: ^Coding_Limit) -> int {
	if l == nil {
		return 0
	}

	return sync.atomic_load(&l._active)
}

// Takes a place in l: .Capacity when it is full, .Invalid_Config for a
// negative maximum. A nil l admits everything.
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

// Takes a lease on l for a borrower that keeps the pointer between codecs:
// the owner of l (a server, for request_coding_limit) does not end while a
// lease is held, so l stays valid for every codec the borrower creates with
// it. The offload pool takes one for offload_submit_scoped's coding_limit
// and drops it at the job's disposal, on every path: a host offloading coding
// passes the limit there and pairs nothing itself. Returns l; a nil l takes
// nothing.
coding_limit_hold :: proc(l: ^Coding_Limit) -> ^Coding_Limit {
	if l != nil {
		sync.atomic_add(&l._held, 1)
	}

	return l
}

// Gives back a lease coding_limit_hold took. l must not be used after it.
coding_limit_drop :: proc(l: ^Coding_Limit) {
	if l == nil {
		return
	}

	left := sync.atomic_sub(&l._held, 1)
	assert(left > 0)
}

// Whether a codec holds a place in l or a borrower a lease on it: its owner
// must not end yet. The leases are read first: a borrower takes its places
// under its lease, so once no lease is held no new place is taken.
coding_limit_busy :: proc(l: ^Coding_Limit) -> bool {
	return sync.atomic_load(&l._held) > 0 || sync.atomic_load(&l._active) > 0
}

// The gzip level a Body_Encoder_Config takes when it leaves gzip_level zero.
CODING_DEFAULT_GZIP_LEVEL :: 6

Body_Encoder_Config :: struct {
	// .Gzip or .Brotli.
	coding:     Coding,
	// 1 (fastest) to 10 (best). Brotli's stream encoder has one level and
	// ignores it. Zero is CODING_DEFAULT_GZIP_LEVEL.
	gzip_level: int,
	// A ceiling on the whole encoded body: passing it fails the encoder with
	// .Capacity (body_encoder_failure). Zero is unlimited, the one size limit
	// whose zero is (docs/configs.md R1): the output is bounded by the input
	// the caller supplies.
	max_output: int,
	// Holds the encoder's state, which stays allocated until
	// body_encoder_destroy. Zero is the process heap (not context.allocator:
	// an encoder may be created on one task and stepped from an offload
	// worker).
	allocator:  mem.Allocator,
	// The cap the encoder counts against, borrowed: it holds a place from
	// init to destroy, and init returns .Capacity when the cap is full. Nil
	// is coding_server_limit: the server's in a handler, no cap elsewhere.
	// Destroy the encoder before the server whose limit it holds.
	limit:      ^Coding_Limit,
}

// A streaming gzip or brotli encoder. Write input, pull output, finish:
//
//     for consumed < len(input) {
//         consumed += body_encoder_write(&e, input[consumed:])
//         n := body_encoder_pull(&e, buffer[:]) // send buffer[:n]
//         if body_encoder_failure(&e) != nil do break
//     }
//     for body_encoder_finish(&e) == .Pending { pull }
//     for body_encoder_pending(&e) > 0 { pull }
//
// A write takes nothing while output waits to be pulled. Not thread-safe; one
// task drives it.
Body_Encoder :: struct {
	_coding:    Coding,
	_gzip:      ^compress_api.Deflate_Encoder,
	_brotli:    ^compress_api.Brotli_Stream_Encoder,
	_allocator: mem.Allocator,
	_limit:     ^Coding_Limit,
}

// .Already_Initialized for an encoder not destroyed since its last init, which
// is left as it was; .Invalid_Config for Identity, a negative max_output, a
// gzip_level outside 0-10 or a limit with a negative maximum; .Capacity when
// the limit is full; the allocator's mem.Allocator_Error (.Out_Of_Memory when
// it gave none) when the state cannot be allocated. Any other failure leaves
// e zero.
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

// Takes a prefix of input and returns how many bytes. Zero while output waits
// to be pulled, after body_encoder_finish and once the encoder has failed.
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

// Moves pending output into output and returns how many bytes.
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

// Bytes of output waiting for body_encoder_pull.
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

// Ends the body: .None once ended (output can still be pending), .Pending
// while output must be pulled first (pull and call again), the encoder's
// failure once it failed (body_encoder_failure), .Not_Initialized for an
// encoder that was never initialized.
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

// body_encoder_finish has succeeded; output may still be pending.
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

// Why the encoder can make no more progress, zero while it can: .Capacity
// once the body passed max_output, the allocator's mem.Allocator_Error when
// the codec could not allocate, .Not_Initialized for an encoder that was never
// initialized.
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
		// The stream encoder's only failure is its max_output.
		if compress_api.brotli_stream_overflow(e._brotli) {
			return .Capacity
		}
	}

	return {}
}

// A deflate failure as the runtime's Error: an allocation's cause, or a fault
// in how the encoder was set up (docs/errors.md, row 21).
coding_deflate_error :: proc(failure: deflate.Error) -> Error {
	if allocation, ok := failure.(runtime.Allocator_Error); ok {
		return allocation
	}

	return internal_fault()
}

// Frees the encoder's state and leaves e zero. Idempotent.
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

// The size limit a Body_Decoder_Config takes when it leaves one zero.
BODY_DECODER_DEFAULT_LIMIT :: 64 << 20
// The gzip members a Body_Decoder takes in one body (RFC 1952 section 2.2: a
// gzip file is a series of members, as `cat a.gz b.gz` and pigz write). The
// encoded and decoded limits count every member together and nothing is
// allocated per member, so the count only bounds header parsing; a next
// member past it fails with .Member_Limit.
BODY_DECODER_GZIP_MEMBERS :: compress_api.GZIP_DECODER_MEMBERS_MAX
// The most brotli history a Body_Decoder takes when Body_Decoder_Config
// leaves brotli_window zero: the window of WBITS 23, the largest whose
// decoder fits CODING_MAX_CALL_BYTES. The decoder allocates what a stream
// declares in its first byte, (1 << WBITS) - 16 bytes, and at most
// BODY_DECODER_DEFAULT_BROTLI_TABLE_BYTES of tables besides its state:
// 8,388,592 + 2,856,960 + 39,008 = 11,284,560 bytes for 23 bits, where 24 bits
// (16,777,200 of window) would take 19,673,168. The reference encoder writes
// 22 bits by default, coding_encode_smaller at most 21 (its 1 MiB input) and
// a Body_Encoder 16. A stream that
// declares 24 bits fails with .Invalid_Config unless brotli_window is
// BODY_DECODER_MAX_BROTLI_WINDOW, as the clients set it for responses.
BODY_DECODER_DEFAULT_BROTLI_WINDOW :: 1 << 23 - 16
// The window of WBITS 24, the largest RFC 7932 section 9.1 defines: a decoder
// with it takes every conforming stream (section 1.4).
BODY_DECODER_MAX_BROTLI_WINDOW :: compress_api.BROTLI_DECODER_WINDOW_MAX
// The most the prefix-code tables of one brotli meta-block may take when
// Body_Decoder_Config leaves max_table_bytes zero: the tables of 256 trees of
// each kind, the most a meta-block can declare (RFC 7932 sections 7.3 and
// 9.2), so every conforming stream decodes. The reference encoder declares
// that many on a few megabytes of mixed input. The decoder allocates the
// tables a stream declares, at most this, once and keeps them until
// body_decoder_destroy.
BODY_DECODER_DEFAULT_BROTLI_TABLE_BYTES :: compress_api.BROTLI_DEFAULT_MAX_TABLE_BYTES

Body_Decoder_Config :: struct {
	// .Identity copies the body through the same limits.
	coding:            Coding,
	// Bounds on the encoded and the decoded body. Passing either fails the
	// step with .Encoded_Limit or .Decoded_Limit. max_decoded_bytes is the
	// guard against a decompression bomb: a small body that inflates past it
	// fails as soon as the output crosses it, so it bounds the memory and the
	// work one body costs exactly, whatever the compression ratio. No ratio
	// limit is applied: a body that stays under max_decoded_bytes is decoded
	// however far it inflates, so a host that decodes request bodies sets
	// max_decoded_bytes to the most it will spend on one (docs/configs.md).
	// Negative is refused. Zero is BODY_DECODER_DEFAULT_LIMIT.
	max_encoded_bytes: i64,
	max_decoded_bytes: i64,
	// The most brotli history a stream may declare, from
	// compress.BROTLI_DECODER_WINDOW_MIN (1008) to
	// BODY_DECODER_MAX_BROTLI_WINDOW. The decoder allocates the window the
	// stream declares at its first step with input, and fails with
	// .Invalid_Config, allocating nothing, when that is larger. Zero is
	// BODY_DECODER_DEFAULT_BROTLI_WINDOW.
	brotli_window:     int,
	// The most the prefix-code tables of one brotli meta-block may take, in
	// bytes. A meta-block that declares more trees fails the step with
	// .Memory_Limit before anything is allocated for them. Gzip and identity
	// ignore it. Negative is refused. Zero is BODY_DECODER_DEFAULT_BROTLI_TABLE_BYTES.
	max_table_bytes:   int,
	// Holds the decoder's state and window until body_decoder_destroy. Zero is
	// the process heap, as for Body_Encoder_Config.
	allocator:         mem.Allocator,
	// The cap a Brotli decoder counts against, borrowed, as
	// Body_Encoder_Config.limit: it holds a place from init to destroy, and
	// init returns .Capacity when the cap is full. A counted decoder takes
	// at most CODING_MAX_CALL_BYTES: a stream whose window, with
	// max_table_bytes and the decoder's state, passes it fails its first step
	// with .Memory_Limit. Nil is coding_server_limit; destroy the decoder
	// before the server whose limit it holds. Gzip and identity ignore it.
	limit:             ^Coding_Limit,
	// Counts the decoder against no limit, not even coding_server_limit: its
	// memory is bounded by its owner instead, as each client bounds its
	// responses by its own request limits. A limit with it is
	// .Invalid_Config. With BODY_DECODER_MAX_BROTLI_WINDOW it is how a
	// handler takes a request body of a 24-bit window, which a counted
	// decoder refuses. Encoders have no such setting: each fits
	// CODING_MAX_CALL_BYTES whatever its options, so counting never refuses
	// one for its size, and this library encodes nothing on a handler's
	// thread for its own sake.
	uncounted:         bool,
}

// A streaming decoder for a gzip, brotli or identity body. Each step takes
// what it can of input and output within a work budget and keeps neither.
// Errors are sticky. Bytes produced before .Done are provisional: a later
// framing or checksum error invalidates the body. Not thread-safe.
Body_Decoder :: struct {
	_coding:             Coding,
	_gzip:               ^compress_api.Gzip_Decoder,
	_brotli:             ^compress_api.Brotli_Decoder,
	// The brotli history, allocated at the first step to the size the stream
	// declares, at most _window_max.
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

// .Already_Initialized for a decoder not destroyed since its last init, which
// is left as it was; .Invalid_Config for a brotli_window outside its range or
// a negative limit; .Capacity when a Brotli decoder's limit is full; the
// allocator's mem.Allocator_Error (.Out_Of_Memory when it gave none) when the
// state cannot be allocated. Any other failure leaves d zero.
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

		// The window waits for the stream's first byte (body_decoder_brotli_begin).
		d._brotli, d._window_max, d._limit = decoder, window, limit
	case .Identity:
	}

	d._coding, d._allocator = config.coding, allocator
	d._max_encoded, d._max_decoded, d._max_table = max_encoded, max_decoded, table
	d._initialized = true
	return {}
}

// Decodes from input into output. final_input says input holds the rest of
// the body; without it the decoder never reports .Done. work_limit bounds the
// step, from 1 to compress.DECODE_MAX_WORK. The result says how much of each
// buffer was used and whether the body needs more input, more output, or is
// done.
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

// Frees the decoder's state and leaves d zero. Idempotent.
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

// Allocates the brotli history the stream declares in its first byte (WBITS,
// RFC 7932 section 9.1) and starts the decoder over it. A first byte that
// declares no valid window, or no byte at all, gets the smallest history:
// the decoder then reports the stream's own error.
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

	// A counted decoder keeps the cap max_encoders x CODING_MAX_CALL_BYTES
	// true: its window and the tables it may take must fit one call.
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

// Identity: a bounded copy. Encoded and decoded bytes are the same bytes, so
// the smaller limit applies and names the error.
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
