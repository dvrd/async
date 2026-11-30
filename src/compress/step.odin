/*
Step-driven decoding for callers that cannot block or allocate: an event loop
task that gets its input a packet at a time.

A decoder here is a fixed-size value. Each step is given an input slice and an
output slice, uses what it can of both within a work budget, and returns; it
keeps neither slice. `core:compress/deflate` and the other codecs of
`core:compress` pull their input through a blocking reader and are the simpler
choice when the whole input is already in memory.
*/

package async_compress

import "base:intrinsics"
import "base:runtime"
import "core:compress/deflate"
import "core:hash"
import "core:io"
import "core:mem"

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

/*
Pull-style DEFLATE, zlib and gzip encoding for a caller that produces a body in
pieces and sends it as the socket takes it.

The compression is `deflate.Writer`: its match finder, its block splitter and its
Huffman coder, reached through its public procedures only. The writer pushes what
it produces into a buffer held here, and the caller drains that buffer with
`deflate_encoder_pull` whenever it can send. Encoding never waits for anything, so
no call blocks.

	e: Deflate_Encoder
	deflate_encoder_init(&e, .Gzip, .Level_6) or_return
	defer deflate_encoder_destroy(&e)
	for each piece {
		for len(piece) > 0 {
			piece = piece[deflate_encoder_write(&e, piece):]
			send(buffer[:deflate_encoder_pull(&e, buffer[:])])
		}
	}
	for !deflate_encoder_finish(&e) {
		send(buffer[:deflate_encoder_pull(&e, buffer[:])])
	}
	for deflate_encoder_pending(&e) > 0 {
		send(buffer[:deflate_encoder_pull(&e, buffer[:])])
	}

All memory is taken once, in `deflate_encoder_init`; `deflate_encoder_reset` starts
another stream in the same memory. An encoder holds pointers into itself: do not
copy or move it between init and destroy.
*/

// The most input one `deflate_encoder_write` takes. The writer then emits at most
// one block, which is what bounds the buffer between writer and caller.
DEFLATE_ENCODER_WRITE_MAX :: deflate.DEFLATE_BLOCK_MAX

Deflate_Encoder :: struct {
	writer:     deflate.Writer,
	// One allocation: the writer's state and block buffer, its window, and the
	// output waiting to be pulled.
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
	// The stream would have passed `max_output`. The encoder has failed.
	overflow:   bool,
}

// `format` is .Raw, .Zlib or .Gzip. A `max_output` above zero is a ceiling on the
// whole encoded stream; passing it fails the encoder, see `overflow`.
deflate_encoder_init :: proc(e: ^Deflate_Encoder, format: deflate.Format, level := deflate.Deflate_Level.Default, max_output := 0, allocator := context.allocator) -> (err: deflate.Error) {
	e^ = {}
	if format == .Raw64 {
		return deflate.General_Error.Incompatible_Options
	}
	block := deflate.compress_gzip_bound(deflate.DEFLATE_BLOCK_MAX)
	// The writer's state and its one-block output buffer, with room for alignment.
	state := size_of(deflate.Deflate) + block + 256
	// History, a block being gathered, a block of new input, and lookahead.
	window := 2 * deflate.DEFLATE_WINDOW_SIZE + 2 * deflate.DEFLATE_BLOCK_MAX + 4096
	// A flush or a finish emits what is gathered: under two blocks and a trailer.
	sink := 2 * block + 64

	e.memory = make([]u8, state + window + sink, allocator) or_return
	e.state = e.memory[:state]
	e.window = e.memory[state:][:window]
	e.sink = e.memory[state + window:]
	e.allocator = allocator
	return deflate_encoder_reset(e, format, level, max_output)
}

// Starts another stream in the memory of an initialized encoder.
deflate_encoder_reset :: proc(e: ^Deflate_Encoder, format: deflate.Format, level := deflate.Deflate_Level.Default, max_output := 0) -> (err: deflate.Error) {
	e.head, e.tail = 0, 0
	e.produced = 0
	e.max_output = i64(max_output)
	e.finished = false
	e.overflow = false
	if e.memory == nil || format == .Raw64 || max_output < 0 {
		e.err = deflate.General_Error.Incompatible_Options
		return e.err
	}
	// The writer allocates its state from this arena, so a reset allocates nothing.
	mem.arena_init(&e.arena, e.state)
	sink := io.Stream{procedure = deflate_encoder_sink, data = e}
	e.err = deflate.writer_init(&e.writer, sink, format, level, {buffer = e.window}, mem.arena_allocator(&e.arena))
	return e.err
}

deflate_encoder_destroy :: proc(e: ^Deflate_Encoder) {
	delete(e.memory, e.allocator)
	e^ = {}
}

// Takes a prefix of `input`. Zero while output waits to be pulled, after
// `deflate_encoder_finish`, and once the encoder has failed.
deflate_encoder_write :: proc(e: ^Deflate_Encoder, input: []u8) -> (consumed: int) {
	if !deflate_encoder_accepts_input(e) {
		return 0
	}
	consumed, e.err = deflate.writer_write(&e.writer, input[:min(len(input), DEFLATE_ENCODER_WRITE_MAX)])
	return
}

// Ends the current block on a byte boundary, so that everything written so far
// can be decoded from the output. False while output must be pulled first, and
// once the encoder has failed.
deflate_encoder_flush :: proc(e: ^Deflate_Encoder) -> (flushed: bool) {
	if !deflate_encoder_accepts_input(e) {
		return false
	}
	e.err = deflate.writer_flush(&e.writer)
	return e.err == nil
}

// Ends the stream. False while output must be pulled first; call again after
// pulling. Output can still be pending when it returns true.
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

// nil, or why the encoder stopped. A failed encoder takes no input and never finishes.
deflate_encoder_error :: proc(e: ^Deflate_Encoder) -> deflate.Error {
	return e.err
}

// The stream has been finished; its last output may still be pending.
deflate_encoder_finished :: proc(e: ^Deflate_Encoder) -> bool {
	return e.finished
}

// The stream would have passed `max_output`. The encoder has failed.
deflate_encoder_overflow :: proc(e: ^Deflate_Encoder) -> bool {
	return e.overflow
}

@(private)
deflate_encoder_sink :: proc(stream_data: rawptr, mode: io.Stream_Mode, p: []byte, offset: i64, whence: io.Seek_From) -> (n: i64, err: io.Error) {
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
		return io.query_utility({.Write, .Query})
	}
	return 0, .Empty
}

/*
Resumable gzip decoding on top of `Inflate_Decoder`, with the same stepping rules:
`consumed` advances the input, `produced` the output, both slices are borrowed for
the call only and may not overlap. `Need_Input` asks for more encoded bytes,
`Need_Output` for output room, `Progress` yields at the work budget; continue from
the unconsumed suffix in every case.

Every encoded byte and every decoded byte is checked against the aggregate ceilings
of the `Gzip_Decoder_Config` before it is consumed or published; the ceilings cover
all concatenated members and their metadata, and never come from the untrusted
ISIZE. Optional header fields are skipped without being stored, FHCRC is verified,
and each member gets a fresh history, CRC-32 and ISIZE check.

Output is provisional until `Done`: a later checksum, truncation, framing or limit
failure invalidates what earlier steps produced. `Done` needs `final_input` and the
complete, validated trailer of every member. A next gzip magic past the member
ceiling fails `Member_Limit`, any other trailing byte `Trailing_Data` (zero padding
included), and a next member cut off inside its header `Truncated`.
*/

GZIP_DECODER_HEADER_BYTES_MIN :: size_of(deflate.Gzip_Header)
GZIP_DECODER_HEADER_BYTES_MAX :: 1 << 20
GZIP_DECODER_MEMBERS_MAX      :: 1024

// All limits are explicit finite values. Encoded/decoded totals include all
// members. The header limit includes the fixed header, optional fields and FHCRC
// bytes of one member. Empty members remain valid with a zero decoded limit.
Gzip_Decoder_Config :: struct {
	max_encoded_bytes: u64,
	max_decoded_bytes: u64,
	max_header_bytes:  u32,
	max_members:       u32,
}

GZIP_DECODER_DEFAULT_CONFIG :: Gzip_Decoder_Config{
	max_encoded_bytes = 64 << 20,
	max_decoded_bytes = 64 << 20,
	max_header_bytes  = 8192,
	max_members       = 1,
}

Gzip_Decoder_Phase :: enum {
	Uninitialized,
	Header,
	Extra_Length,
	Extra,
	Name,
	Comment,
	Header_CRC,
	Payload,
	Trailer,
	Between,
	End,
	Failed,
}

// State has fixed size and owns no allocator or borrowed slices. Allocate it
// through the caller's bounded allocator; releasing that allocation needs no
// destructor. Initialize before use; reinitialize to start another stream.
Gzip_Decoder :: struct {
	config:          Gzip_Decoder_Config,
	phase:           Gzip_Decoder_Phase,
	error:           Decode_Error,
	encoded_bytes:   u64,
	decoded_bytes:   u64,
	members:         u32,
	final_declared:  bool,
	inflate:         Inflate_Decoder,
	header:          [size_of(deflate.Gzip_Header)]u8,
	trailer:         [size_of(deflate.Gzip_Trailer)]u8,
	index:           int,
	flags:           deflate.Gzip_Header_Flags,
	header_bytes:    u32,
	header_crc:      u32,
	payload_crc:     u32,
	member_size:     u32,
	extra_remaining: u32,
	field:           u32,
}

inflate_gzip_decoder_init :: proc(d: ^Gzip_Decoder, config := GZIP_DECODER_DEFAULT_CONFIG) -> Decode_Error {
	if d == nil {
		return .Invalid_State
	}

	if config.max_header_bytes < GZIP_DECODER_HEADER_BYTES_MIN || config.max_header_bytes > GZIP_DECODER_HEADER_BYTES_MAX {
		return .Invalid_Config
	}

	if config.max_members == 0 || config.max_members > GZIP_DECODER_MEMBERS_MAX {
		return .Invalid_Config
	}

	d^ = Gzip_Decoder{config = config, phase = .Header}

	return .None
}

// final_input declares the end of the complete encoded entity, not the end of
// this network packet. Keep it true when resubmitting unconsumed suffixes after
// Need_Output/Progress. Once declared it cannot be withdrawn. All decoding errors
// are sticky until init; invalid arguments and overlapping buffers do not mutate
// state/output. On an error, discard this call's provisional output.
inflate_gzip_decoder_step :: proc(d: ^Gzip_Decoder, input, output: []u8, final_input: bool, work_limit := 4096) -> (r: Decode_Result) {
	r.status = .Progress

	if d == nil || d.phase == .Uninitialized {
		r.err = .Invalid_State
		return
	}

	if work_limit <= 0 || work_limit > DECODE_MAX_WORK {
		r.err = .Invalid_Config
		return
	}

	if decode_buffers_overlap(input, output) {
		r.err = .Overlapping_Buffers
		return
	}

	if d.phase == .Failed {
		r.err = d.error
		return
	}

	if d.final_declared && !final_input {
		r.err = .Invalid_State
		return
	}

	if d.phase == .End {
		if len(input) != 0 {
			r.err = .Trailing_Data
			d.error = r.err
			d.phase = .Failed
		} else {
			r.status = .Done
		}

		return
	}

	d.final_declared = final_input

	for r.work < work_limit {
		if d.phase == .Payload {
			if inflate_gzip_decoder_payload(d, input, output, final_input, work_limit, &r) {
				continue
			}

			return
		}

		r.work += 1
		need_input := false

		#partial switch d.phase {
		case .Header:
			need_input = inflate_gzip_decoder_header(d, input, &r)
		case .Extra_Length:
			value, ok := inflate_gzip_decoder_byte(d, input, &r, true, true)

			if !ok {
				need_input = true
				break
			}

			d.field |= u32(value) << uint(d.index * 8)
			d.index += 1

			if d.index == 2 {
				d.extra_remaining = d.field
				d.phase = .Extra
			}
		case .Extra:
			if d.extra_remaining == 0 {
				inflate_gzip_decoder_next_field(d)
				break
			}

			_, ok := inflate_gzip_decoder_byte(d, input, &r, true, true)

			if !ok {
				need_input = true
				break
			}

			d.extra_remaining -= 1
		case .Name, .Comment:
			value, ok := inflate_gzip_decoder_byte(d, input, &r, true, true)

			if !ok {
				need_input = true
				break
			}

			if value == 0 {
				inflate_gzip_decoder_next_field(d)
			}
		case .Header_CRC:
			value, ok := inflate_gzip_decoder_byte(d, input, &r, true, false)

			if !ok {
				need_input = true
				break
			}

			d.field |= u32(value) << uint(d.index * 8)
			d.index += 1

			if d.index == 2 {
				if d.field != d.header_crc & 0xffff {
					r.err = .Checksum_Mismatch
					break
				}

				inflate_gzip_decoder_next_field(d)
			}
		case .Trailer:
			need_input = inflate_gzip_decoder_trailer(d, input, &r)
		case .Between:
			if r.consumed == len(input) {
				if final_input {
					d.phase = .End
					r.status = .Done
				} else {
					r.status = .Need_Input
				}

				return
			}

			d.phase = .Header
			d.index = 0
			d.header_bytes = 0
			d.header_crc = 0
		case:
			r.err = .Invalid_State
		}

		if r.err != .None {
			d.error = r.err
			d.phase = .Failed
			return
		}

		if need_input {
			if final_input {
				r.err = .Truncated
				d.error = r.err
				d.phase = .Failed
			} else {
				r.status = .Need_Input
			}

			return
		}
	}

	return
}

// Runs the raw decoder on the member's payload. Returns true when the payload
// ended and the step goes on with the trailer.
@(private)
inflate_gzip_decoder_payload :: proc(d: ^Gzip_Decoder, input, output: []u8, final_input: bool, work_limit: int, r: ^Decode_Result) -> (ended: bool) {
	p := inflate_decoder_step(&d.inflate, input[r.consumed:], output[r.produced:], final_input, work_limit - r.work)

	if p.produced > 0 {
		d.payload_crc = hash.crc32(output[r.produced:][:p.produced], d.payload_crc)
		d.member_size += u32(p.produced)
	}

	r.consumed += p.consumed
	r.produced += p.produced
	r.work += p.work
	d.encoded_bytes += u64(p.consumed)
	d.decoded_bytes += u64(p.produced)

	if p.err != .None {
		r.err = p.err
		d.error = r.err
		d.phase = .Failed
		return false
	}

	if p.status == .Done {
		d.phase = .Trailer
		d.index = 0
		return true
	}

	r.status = p.status

	return false
}

// Reads one byte of the fixed header. Returns true when it needs more input.
@(private)
inflate_gzip_decoder_header :: proc(d: ^Gzip_Decoder, input: []u8, r: ^Decode_Result) -> (need_input: bool) {
	value, ok := inflate_gzip_decoder_byte(d, input, r, true, true)

	if !ok {
		return true
	}

	d.header[d.index] = value
	d.index += 1

	// Anything but a gzip magic after a complete member is trailing data.
	not_gzip := Decode_Error.Trailing_Data if d.members != 0 else Decode_Error.Malformed

	if d.index == 1 && value != 0x1f {
		r.err = not_gzip
		return false
	}

	if d.index == 2 {
		if value != 0x8b {
			r.err = not_gzip
			return false
		}

		if d.members == d.config.max_members {
			r.err = .Member_Limit
			return false
		}
	}

	if d.index != len(d.header) {
		return false
	}

	header := (^deflate.Gzip_Header)(&d.header)^

	if header.compression_method != .DEFLATE || header.flags & {.reserved_1, .reserved_2, .reserved_3} != {} {
		r.err = .Malformed
		return false
	}

	d.flags = header.flags
	inflate_gzip_decoder_next_field(d)

	return false
}

// Reads one byte of the trailer and validates it once complete. Returns true when
// it needs more input.
@(private)
inflate_gzip_decoder_trailer :: proc(d: ^Gzip_Decoder, input: []u8, r: ^Decode_Result) -> (need_input: bool) {
	value, ok := inflate_gzip_decoder_byte(d, input, r, false, false)

	if !ok {
		return true
	}

	d.trailer[d.index] = value
	d.index += 1

	if d.index != len(d.trailer) {
		return false
	}

	trailer := (^deflate.Gzip_Trailer)(&d.trailer)^

	if u32(trailer.crc32) != d.payload_crc {
		r.err = .Checksum_Mismatch
		return false
	}

	if u32(trailer.size) != d.member_size {
		r.err = .Size_Mismatch
		return false
	}

	d.members += 1
	d.phase = .Between

	return false
}

// Moves on to the next optional header field the flags announce, or to the payload.
@(private)
inflate_gzip_decoder_next_field :: proc(d: ^Gzip_Decoder) {
	d.index = 0
	d.field = 0

	switch {
	case .extra in d.flags:
		d.flags -= {.extra}
		d.phase = .Extra_Length
	case .name in d.flags:
		d.flags -= {.name}
		d.phase = .Name
	case .comment in d.flags:
		d.flags -= {.comment}
		d.phase = .Comment
	case .header_crc in d.flags:
		d.flags -= {.header_crc}
		d.phase = .Header_CRC
	case:
		inflate_decoder_init(&d.inflate, d.config.max_encoded_bytes - d.encoded_bytes, d.config.max_decoded_bytes - d.decoded_bytes)
		d.payload_crc = 0
		d.member_size = 0
		d.phase = .Payload
	}
}

@(private)
inflate_gzip_decoder_byte :: proc(d: ^Gzip_Decoder, input: []u8, r: ^Decode_Result, header, crc: bool) -> (value: u8, ok: bool) {
	if r.consumed == len(input) {
		return 0, false
	}

	if d.encoded_bytes == d.config.max_encoded_bytes {
		r.err = .Encoded_Limit
		return 0, false
	}

	if header && d.header_bytes == d.config.max_header_bytes {
		r.err = .Metadata_Limit
		return 0, false
	}

	value = input[r.consumed]
	r.consumed += 1
	d.encoded_bytes += 1

	if header {
		d.header_bytes += 1
	}

	if crc {
		b := [1]u8{value}
		d.header_crc = hash.crc32(b[:], d.header_crc)
	}

	return value, true
}

/*
Resumable raw DEFLATE decoding for input that arrives in pieces.

An `Inflate_Decoder` has fixed size, allocates nothing and keeps no slice between
calls: each `inflate_decoder_step` consumes a prefix of `input`, appends to `output`
and stops when it needs more of either or has spent its work budget. Encoded and
decoded totals are checked against explicit ceilings before a byte is consumed or
published.

Two paths decode the same stream. While a step has plenty of input, output room and
work budget, a fast loop reads eight input bytes at a time, decodes whole symbols
from two-level tables and copies matches in blocks. Near the end of either buffer
the careful path takes over: it pulls one input byte only when the operation in
hand cannot finish without it, so a step never reads past the last bit of the
stream and can stop between any two operations. The fast loop hands back every
whole byte it read ahead before it returns.

It uses nothing of `core:compress/deflate`; it is the decoder for callers that
cannot block or allocate. With the whole input in memory, `deflate.decompress_raw`
is the simpler call.
*/

INFLATE_WINDOW_SIZE :: 32768

@(private)
WINDOW_MASK :: INFLATE_WINDOW_SIZE - 1

@(private)
LITERAL_SYMBOLS :: 288
@(private)
DISTANCE_SYMBOLS :: 32
@(private)
PRECODE_SYMBOLS :: 19
@(private)
MATCH_MAX :: 258
@(private)
INFLATE_CODE_LENGTH_MAX :: 15

// Bits that index the first level of each table. A longer code continues in a
// second level of its own, sized for the longest code that shares its prefix.
@(private)
LITERAL_ROOT :: 10
@(private)
DISTANCE_ROOT :: 8
@(private)
PRECODE_ROOT :: 7

// A complete code leaves every prefix with a full subtree, and a full subtree of
// depth d has at least d+1 leaves. The second levels are largest when every long
// code sits in a subtree of the greatest depth: 288/6 subtrees of 32 entries for
// literals, 30/8 of 128 for distances.
@(private)
INFLATE_LITERAL_TABLE_SIZE :: 1 << LITERAL_ROOT + 1536
@(private)
DISTANCE_TABLE_SIZE :: 1 << DISTANCE_ROOT + 512
@(private)
PRECODE_TABLE_SIZE :: 1 << PRECODE_ROOT

// A table entry: the bits it consumes in the low byte, extra bits to read next,
// what it is, and its value (a literal, a base length or distance, a code length
// or the offset of a second level).
@(private)
Inflate_Entry :: u32

@(private)
Inflate_Entry_Kind :: enum u32 {
	Invalid,
	Literal,
	Length,
	End,
	Sub,
	Distance,
	Code_Length,
}

@(private)
inflate_entry :: #force_inline proc "contextless" (kind: Inflate_Entry_Kind, value: u32, extra: u32 = 0) -> Inflate_Entry {
	return value << 16 | u32(kind) << 12 | extra << 8
}
@(private)
inflate_entry_bits :: #force_inline proc "contextless" (e: Inflate_Entry) -> u8 {return u8(e)}
@(private)
inflate_entry_extra :: #force_inline proc "contextless" (e: Inflate_Entry) -> u8 {return u8(e >> 8) & 0xf}
@(private)
inflate_entry_kind :: #force_inline proc "contextless" (e: Inflate_Entry) -> Inflate_Entry_Kind {return Inflate_Entry_Kind(e >> 12 & 0xf)}
@(private)
inflate_entry_value :: #force_inline proc "contextless" (e: Inflate_Entry) -> int {return int(e >> 16)}

@(private, rodata)
LENGTH_BASE := [29]u16{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258}
@(private, rodata)
LENGTH_EXTRA := [29]u8{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
@(private, rodata)
DISTANCE_BASE := [30]u16{1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577}
@(private, rodata)
DISTANCE_EXTRA := [30]u8{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
@(private, rodata)
PRECODE_ORDER := [PRECODE_SYMBOLS]u8{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

Inflate_Decoder_Phase :: enum u8 {
	Uninitialized,
	Block,
	Stored_Length,
	Stored_Copy,
	Dynamic_Header,
	Precode_Lengths,
	Build_Precode,
	Code_Lengths,
	Repeat_Lengths,
	Build_Tables,
	Build_Fixed,
	Symbol,
	Literal,
	Length_Extra,
	Distance,
	Distance_Extra,
	Copy,
	End,
	Failed,
}

@(private)
Alphabet :: enum u8 {
	Precode,
	Literal,
	Distance,
}

// Fixed storage: no allocator, borrowed input, or complete-output buffer. History
// and parsing state belong exclusively to the caller, including between steps.
Inflate_Decoder :: struct {
	phase:             Inflate_Decoder_Phase,
	error:             Decode_Error,
	final_declared:    bool,
	last_block:        bool,
	// The tables hold the fixed codes.
	fixed_loaded:      bool,
	bit_count:         u8,
	// Bits to read after the code in hand, and the byte waiting for output room.
	extra_bits:        u8,
	literal:           u8,
	repeat_symbol:     u8,
	bit_buffer:        u64,
	encoded_bytes:     u64,
	decoded_bytes:     u64,
	max_encoded_bytes: u64,
	max_decoded_bytes: u64,
	literal_count:     int,
	distance_count:    int,
	precode_count:     int,
	index:             int,
	// Bytes left of a stored block or a match, and the match distance.
	remaining:         int,
	distance:          int,
	// The last bytes produced by earlier steps, as a ring. A step reads its own
	// output from `output` and adds it here when it returns.
	history_at:        int,
	history_size:      int,
	history:           [INFLATE_WINDOW_SIZE]u8,
	literals:          [INFLATE_LITERAL_TABLE_SIZE]Inflate_Entry,
	distances:         [DISTANCE_TABLE_SIZE]Inflate_Entry,
	precodes:          [PRECODE_TABLE_SIZE]Inflate_Entry,
	lengths:           [LITERAL_SYMBOLS + DISTANCE_SYMBOLS]u8,
	precode_lengths:   [PRECODE_SYMBOLS]u8,
}

// Initialization also resets a terminal decoder. Zero byte ceilings are valid
// (notably for an empty member after an aggregate decoded budget is exhausted).
inflate_decoder_init :: proc(d: ^Inflate_Decoder, max_encoded_bytes, max_decoded_bytes: u64) -> Decode_Error {
	if d == nil {
		return .Invalid_State
	}
	// Only the scalars need a value: the history is read through `history_size`
	// and every table is built before it is read.
	d.phase = .Block
	d.error = .None
	d.final_declared = false
	d.last_block = false
	d.fixed_loaded = false
	d.bit_count = 0
	d.extra_bits = 0
	d.literal = 0
	d.repeat_symbol = 0
	d.bit_buffer = 0
	d.encoded_bytes = 0
	d.decoded_bytes = 0
	d.max_encoded_bytes = max_encoded_bytes
	d.max_decoded_bytes = max_decoded_bytes
	d.literal_count = 0
	d.distance_count = 0
	d.precode_count = 0
	d.index = 0
	d.remaining = 0
	d.distance = 0
	d.history_at = 0
	d.history_size = 0
	return .None
}

// Raw DEFLATE stops exactly at its final block, leaving following bytes
// unconsumed. Done does not require final_input (envelope decoders need the
// trailer). final_input means this slice contains all remaining input; callers
// resubmit its unconsumed suffix with final_input=true after backpressure/work
// yields. Once declared, final_input cannot be withdrawn. Errors are terminal;
// invalid arguments/overlap are rejected without changing state or buffers.
//
// One work unit is a bounded parser action, a decoded symbol, an output byte or
// a table construction phase; `work_limit` must be 1 through `DECODE_MAX_WORK`.
// A larger budget lets the fast loop run longer between returns.
inflate_decoder_step :: proc(d: ^Inflate_Decoder, input, output: []u8, final_input: bool, work_limit := 4096) -> (r: Decode_Result) {
	r.status = .Progress

	if d == nil || d.phase == .Uninitialized {
		r.err = .Invalid_State
		return
	}
	if work_limit <= 0 || work_limit > DECODE_MAX_WORK {
		r.err = .Invalid_Config
		return
	}
	if decode_buffers_overlap(input, output) {
		r.err = .Overlapping_Buffers
		return
	}
	if d.phase == .Failed {
		r.err = d.error
		return
	}
	if d.final_declared && !final_input {
		r.err = .Invalid_State
		return
	}
	if d.phase == .End {
		r.status = .Done
		return
	}
	d.final_declared = final_input

	inflate_run(d, input, output, final_input, work_limit, &r)
	inflate_remember(d, output[:r.produced])
	return
}

@(private)
inflate_run :: proc(d: ^Inflate_Decoder, input, output: []u8, final_input: bool, work_limit: int, r: ^Decode_Result) {
	for r.work < work_limit {
		if d.phase == .Symbol {
			inflate_fast(d, input, output, work_limit, r)
			if r.err != .None {
				inflate_fail(d, r)
				return
			}
			if d.phase == .End {
				r.status = .Done
				return
			}
			if r.work >= work_limit {
				return
			}
		}

		r.work += 1
		need_input := false

		#partial switch d.phase {
		case .Block:
			value, ok := inflate_bits(d, input, r, 3)
			if !ok {
				need_input = true
				break
			}
			d.last_block = value & 1 != 0
			switch value >> 1 {
			case 0:
				// A stored block starts at the next byte boundary.
				d.bit_buffer = 0
				d.bit_count = 0
				d.phase = .Stored_Length
			case 1:
				d.phase = .Symbol if d.fixed_loaded else .Build_Fixed
			case 2:
				d.phase = .Dynamic_Header
			case 3:
				r.err = .Malformed
			}
		case .Stored_Length:
			value, ok := inflate_bits(d, input, r, 32)
			if !ok {
				need_input = true
				break
			}
			if u16(value) != ~u16(value >> 16) {
				r.err = .Malformed
				break
			}
			d.remaining = int(value & 0xffff)
			d.phase = .Stored_Copy
		case .Stored_Copy:
			if d.remaining == 0 {
				d.phase = .End if d.last_block else .Block
				break
			}
			if d.decoded_bytes == d.max_decoded_bytes {
				r.err = .Decoded_Limit
				break
			}
			if r.produced == len(output) {
				r.status = .Need_Output
				return
			}
			if r.consumed == len(input) {
				need_input = true
				break
			}
			if d.encoded_bytes == d.max_encoded_bytes {
				r.err = .Encoded_Limit
				break
			}
			n := min(d.remaining, len(input) - r.consumed, len(output) - r.produced, work_limit - r.work + 1)
			n = int(min(u64(n), d.max_encoded_bytes - d.encoded_bytes, d.max_decoded_bytes - d.decoded_bytes))
			copy(output[r.produced:][:n], input[r.consumed:][:n])
			r.consumed += n; r.produced += n; r.work += n - 1
			d.encoded_bytes += u64(n); d.decoded_bytes += u64(n)
			d.remaining -= n
		case .Dynamic_Header:
			value, ok := inflate_bits(d, input, r, 14)
			if !ok {
				need_input = true
				break
			}
			d.literal_count = int(value & 31) + 257
			d.distance_count = int(value >> 5 & 31) + 1
			d.precode_count = int(value >> 10 & 15) + 4
			if d.literal_count > 286 || d.distance_count > 30 {
				r.err = .Malformed
				break
			}
			d.precode_lengths = {}
			d.index = 0
			d.phase = .Precode_Lengths
		case .Precode_Lengths:
			if d.index == d.precode_count {
				d.phase = .Build_Precode
				break
			}
			value, ok := inflate_bits(d, input, r, 3)
			if !ok {
				need_input = true
				break
			}
			d.precode_lengths[PRECODE_ORDER[d.index]] = u8(value)
			d.index += 1
		case .Build_Precode:
			if !inflate_build(d.precodes[:], d.precode_lengths[:], PRECODE_ROOT, .Precode) {
				r.err = .Malformed
				break
			}
			d.index = 0
			d.phase = .Code_Lengths
		case .Code_Lengths:
			if d.index == d.literal_count + d.distance_count {
				d.phase = .Build_Tables
				break
			}
			e, ok := inflate_code(d, d.precodes[:], PRECODE_ROOT, input, r)
			if !ok {
				need_input = r.err == .None
				break
			}
			if inflate_entry_kind(e) != .Code_Length {
				r.err = .Malformed
				break
			}
			symbol := inflate_entry_value(e)
			if symbol < 16 {
				d.lengths[d.index] = u8(symbol)
				d.index += 1
				break
			}
			if symbol == 16 && d.index == 0 {
				r.err = .Malformed
				break
			}
			d.repeat_symbol = u8(symbol)
			d.phase = .Repeat_Lengths
		case .Repeat_Lengths:
			width: u8 = 2
			base := 3
			switch d.repeat_symbol {
			case 17: width = 3
			case 18: width = 7; base = 11
			}
			value, ok := inflate_bits(d, input, r, width)
			if !ok {
				need_input = true
				break
			}
			count := int(value) + base
			if count > d.literal_count + d.distance_count - d.index {
				r.err = .Malformed
				break
			}
			length := d.lengths[d.index - 1] if d.repeat_symbol == 16 else 0
			for i in 0 ..< count {
				d.lengths[d.index + i] = length
			}
			d.index += count
			d.phase = .Code_Lengths
		case .Build_Tables:
			// A block that cannot end is not a block.
			if d.lengths[256] == 0 ||
			   !inflate_build(d.literals[:], d.lengths[:d.literal_count], LITERAL_ROOT, .Literal) ||
			   !inflate_build(d.distances[:], d.lengths[d.literal_count:][:d.distance_count], DISTANCE_ROOT, .Distance) {
				r.err = .Malformed
				break
			}
			d.fixed_loaded = false
			d.phase = .Symbol
		case .Build_Fixed:
			for i in 0 ..< 144 {d.lengths[i] = 8}
			for i in 144 ..< 256 {d.lengths[i] = 9}
			for i in 256 ..< 280 {d.lengths[i] = 7}
			for i in 280 ..< 288 {d.lengths[i] = 8}
			for i in 288 ..< 320 {d.lengths[i] = 5}
			_ = inflate_build(d.literals[:], d.lengths[:288], LITERAL_ROOT, .Literal)
			_ = inflate_build(d.distances[:], d.lengths[288:320], DISTANCE_ROOT, .Distance)
			d.fixed_loaded = true
			d.phase = .Symbol
		case .Symbol:
			e, ok := inflate_code(d, d.literals[:], LITERAL_ROOT, input, r)
			if !ok {
				need_input = r.err == .None
				break
			}
			#partial switch inflate_entry_kind(e) {
			case .Literal:
				d.literal = u8(inflate_entry_value(e))
				d.phase = .Literal
			case .End:
				d.phase = .End if d.last_block else .Block
			case .Length:
				d.remaining = inflate_entry_value(e)
				d.extra_bits = inflate_entry_extra(e)
				d.phase = .Length_Extra
			case:
				r.err = .Malformed
			}
		case .Literal:
			if d.decoded_bytes == d.max_decoded_bytes {
				r.err = .Decoded_Limit
				break
			}
			if r.produced == len(output) {
				r.status = .Need_Output
				return
			}
			output[r.produced] = d.literal
			r.produced += 1
			d.decoded_bytes += 1
			d.phase = .Symbol
		case .Length_Extra:
			value, ok := inflate_bits(d, input, r, d.extra_bits)
			if !ok {
				need_input = true
				break
			}
			d.remaining += int(value)
			d.phase = .Distance
		case .Distance:
			e, ok := inflate_code(d, d.distances[:], DISTANCE_ROOT, input, r)
			if !ok {
				need_input = r.err == .None
				break
			}
			if inflate_entry_kind(e) != .Distance {
				r.err = .Malformed
				break
			}
			d.distance = inflate_entry_value(e)
			d.extra_bits = inflate_entry_extra(e)
			d.phase = .Distance_Extra
		case .Distance_Extra:
			value, ok := inflate_bits(d, input, r, d.extra_bits)
			if !ok {
				need_input = true
				break
			}
			d.distance += int(value)
			if d.distance > d.history_size + r.produced {
				r.err = .Malformed
				break
			}
			d.phase = .Copy
		case .Copy:
			if d.remaining == 0 {
				d.phase = .Symbol
				break
			}
			if d.decoded_bytes == d.max_decoded_bytes {
				r.err = .Decoded_Limit
				break
			}
			if r.produced == len(output) {
				r.status = .Need_Output
				return
			}
			n := min(d.remaining, len(output) - r.produced, work_limit - r.work + 1)
			n = int(min(u64(n), d.max_decoded_bytes - d.decoded_bytes))
			inflate_copy(d, output, r.produced, d.distance, n)
			r.produced += n; r.work += n - 1
			d.decoded_bytes += u64(n)
			d.remaining -= n
		}

		if r.err != .None {
			inflate_fail(d, r)
			return
		}
		if need_input {
			if final_input {
				r.err = .Truncated
				inflate_fail(d, r)
			} else {
				r.status = .Need_Input
			}
			return
		}
		if d.phase == .End {
			r.status = .Done
			return
		}
	}
}

@(private)
inflate_fail :: proc(d: ^Inflate_Decoder, r: ^Decode_Result) {
	d.error = r.err
	d.phase = .Failed
}

// Adds what this step produced to the history later steps copy from.
@(private)
inflate_remember :: proc(d: ^Inflate_Decoder, produced: []u8) {
	n := len(produced)
	if n == 0 {
		return
	}
	if n >= INFLATE_WINDOW_SIZE {
		copy(d.history[:], produced[n - INFLATE_WINDOW_SIZE:])
		d.history_at = 0
		d.history_size = INFLATE_WINDOW_SIZE
		return
	}
	first := min(n, INFLATE_WINDOW_SIZE - d.history_at)
	copy(d.history[d.history_at:], produced[:first])
	copy(d.history[:], produced[first:])
	d.history_at = (d.history_at + n) & WINDOW_MASK
	d.history_size = min(d.history_size + n, INFLATE_WINDOW_SIZE)
}

// Copies `count` bytes of a match to output[at:]. Its source starts `distance`
// bytes back: in the history while that reaches before this step's output, then
// in the output itself. The caller has checked the distance and the room.
@(private)
inflate_copy :: proc(d: ^Inflate_Decoder, output: []u8, at, distance, count: int) #no_bounds_check {
	done := 0
	if distance > at {
		before := distance - at
		from := d.history_at - before
		done = min(count, before)
		for i in 0 ..< done {
			output[at + i] = d.history[(from + i) & WINDOW_MASK]
		}
	}
	// The rest overlaps what is being written whenever distance < count.
	for i in done ..< count {
		output[at + i] = output[at + i - distance]
	}
}

// Moves the next input byte into the bit buffer, if there is one within the encoded ceiling.
@(private)
inflate_pull :: #force_inline proc(d: ^Inflate_Decoder, input: []u8, r: ^Decode_Result) -> bool {
	if r.consumed == len(input) {
		return false
	}
	if d.encoded_bytes == d.max_encoded_bytes {
		r.err = .Encoded_Limit
		return false
	}
	d.bit_buffer |= u64(input[r.consumed]) << d.bit_count
	d.bit_count += 8
	r.consumed += 1
	d.encoded_bytes += 1
	return true
}

// Takes `count` bits, pulling a byte only while there are too few. Fewer than
// eight bits are left behind, so nothing past this value has been read.
@(private)
inflate_bits :: proc(d: ^Inflate_Decoder, input: []u8, r: ^Decode_Result, count: u8) -> (value: u32, ok: bool) {
	for d.bit_count < count {
		if !inflate_pull(d, input, r) {
			return 0, false
		}
	}
	value = u32(d.bit_buffer & (u64(1) << count - 1))
	d.bit_buffer >>= count
	d.bit_count -= count
	return value, true
}

// Decodes one code. The bits in hand, padded with zeros, index the table: the
// entry found is the code they begin, and it is the code once it needs no more
// bits than are in hand. Only then is another byte left unread, so a code is
// never read past its last bit. Not ok with no error set means more input.
@(private)
inflate_code :: proc(d: ^Inflate_Decoder, table: []Inflate_Entry, $ROOT: uint, input: []u8, r: ^Decode_Result) -> (e: Inflate_Entry, ok: bool) #no_bounds_check {
	for {
		e = table[d.bit_buffer & (1 << ROOT - 1)]
		need := inflate_entry_bits(e)
		if inflate_entry_kind(e) == .Sub {
			e = table[inflate_entry_value(e) + int(d.bit_buffer >> ROOT & (u64(1) << inflate_entry_extra(e) - 1))]
			need = u8(ROOT) + inflate_entry_bits(e)
		}
		if need <= d.bit_count {
			d.bit_buffer >>= need
			d.bit_count -= need
			return e, true
		}
		if !inflate_pull(d, input, r) {
			return 0, false
		}
	}
}

// Decodes symbols for as long as a whole match fits the input in hand, the output
// room and the work budget, and leaves the rest to the careful path. It reads up
// to eight bytes ahead and returns every whole byte it did not use.
@(private)
inflate_fast :: proc(d: ^Inflate_Decoder, input, output: []u8, work_limit: int, r: ^Decode_Result) #no_bounds_check {
	// Neither ceiling can be crossed: the loop only sees what is left of them.
	in_end := int(min(u64(len(input) - r.consumed), d.max_encoded_bytes - d.encoded_bytes)) + r.consumed
	out_end := int(min(u64(len(output) - r.produced), d.max_decoded_bytes - d.decoded_bytes)) + r.produced
	// A refill loads eight bytes; a match writes up to MATCH_MAX bytes in blocks of eight.
	if in_end - r.consumed < 8 || out_end - r.produced < MATCH_MAX + 8 || work_limit - r.work < MATCH_MAX + 1 {
		return
	}

	ip, op, work := r.consumed, r.produced, r.work
	bits := d.bit_buffer
	count := u64(d.bit_count)
	source := raw_data(input)
	target := raw_data(output)
	literals := &d.literals
	distances := &d.distances
	available := d.history_size

	loop: for in_end - ip >= 8 && out_end - op >= MATCH_MAX + 8 && work_limit - work >= MATCH_MAX + 1 {
		// Top up to at least 56 bits. The eighth byte may be loaded without being
		// counted; the next refill loads it again in the same place.
		bits |= u64(intrinsics.unaligned_load((^u64le)(&source[ip]))) << count
		ip += int((63 - count) >> 3)
		count |= 56

		e := literals[bits & (1 << LITERAL_ROOT - 1)]
		if inflate_entry_kind(e) == .Sub {
			bits >>= LITERAL_ROOT; count -= LITERAL_ROOT
			e = literals[inflate_entry_value(e) + int(bits & (u64(1) << inflate_entry_extra(e) - 1))]
		}
		bits >>= inflate_entry_bits(e); count -= u64(inflate_entry_bits(e))

		if inflate_entry_kind(e) == .Literal {
			target[op] = u8(e >> 16)
			op += 1; work += 1
			// A literal took at most 15 of at least 56 bits: two more fit.
			for _ in 0 ..< 2 {
				e = literals[bits & (1 << LITERAL_ROOT - 1)]
				if inflate_entry_kind(e) != .Literal {
					break
				}
				bits >>= inflate_entry_bits(e); count -= u64(inflate_entry_bits(e))
				target[op] = u8(e >> 16)
				op += 1; work += 1
			}
			continue
		}
		if inflate_entry_kind(e) == .End {
			d.phase = .End if d.last_block else .Block
			break
		}
		if inflate_entry_kind(e) != .Length {
			r.err = .Malformed
			break
		}
		length := inflate_entry_value(e) + int(bits & (u64(1) << inflate_entry_extra(e) - 1))
		bits >>= inflate_entry_extra(e); count -= u64(inflate_entry_extra(e))

		e = distances[bits & (1 << DISTANCE_ROOT - 1)]
		if inflate_entry_kind(e) == .Sub {
			bits >>= DISTANCE_ROOT; count -= DISTANCE_ROOT
			e = distances[inflate_entry_value(e) + int(bits & (u64(1) << inflate_entry_extra(e) - 1))]
		}
		bits >>= inflate_entry_bits(e); count -= u64(inflate_entry_bits(e))
		if inflate_entry_kind(e) != .Distance {
			r.err = .Malformed
			break
		}
		distance := inflate_entry_value(e) + int(bits & (u64(1) << inflate_entry_extra(e) - 1))
		bits >>= inflate_entry_extra(e); count -= u64(inflate_entry_extra(e))

		if distance > available + op {
			r.err = .Malformed
			break
		}
		if distance >= 8 && distance <= op {
			// Blocks of eight may overlap their own output only behind the read.
			from := op - distance
			for i := 0; i < length; i += 8 {
				intrinsics.unaligned_store((^u64)(&target[op + i]), intrinsics.unaligned_load((^u64)(&target[from + i])))
			}
		} else {
			inflate_copy(d, output, op, distance, length)
		}
		op += length; work += length + 1
	}

	// Whole bytes still in the buffer were all loaded by this call: what the
	// careful path left behind was part of a code longer than those bits, and the
	// first symbol decoded here consumed it.
	ip -= int(count >> 3)
	count &= 7
	d.bit_buffer = bits & (u64(1) << count - 1)
	d.bit_count = u8(count)
	d.encoded_bytes += u64(ip - r.consumed)
	d.decoded_bytes += u64(op - r.produced)
	r.consumed, r.produced, r.work = ip, op, work
}

// Builds a two-level decoding table for a canonical Huffman code. The code must
// be complete; a literal or distance code may instead be a single code of one
// bit, and a distance code may be empty for a block of literals only.
@(private)
inflate_build :: proc(table: []Inflate_Entry, lengths: []u8, $ROOT: uint, alphabet: Alphabet) -> bool #no_bounds_check {
	counts: [INFLATE_CODE_LENGTH_MAX + 1]int
	for length in lengths {
		counts[length] += 1
	}
	// A hole is known to be one only with all the bits of its level in hand.
	for &e in table[:1 << ROOT] {
		e = inflate_entry(.Invalid, 0) | Inflate_Entry(ROOT)
	}
	if counts[0] == len(lengths) {
		return alphabet == .Distance
	}

	left, longest := 1, 0
	for length in 1 ..= INFLATE_CODE_LENGTH_MAX {
		left = left << 1 - counts[length]
		if left < 0 {
			return false
		}
		if counts[length] > 0 {
			longest = length
		}
	}
	if left > 0 && (alphabet == .Precode || longest != 1) {
		return false
	}

	next: [INFLATE_CODE_LENGTH_MAX + 1]u32
	code := u32(0)
	for length in 1 ..= INFLATE_CODE_LENGTH_MAX {
		code = (code + u32(counts[length - 1] if length > 1 else 0)) << 1
		next[length] = code
	}
	// Codes are read low bit first.
	reversed: [LITERAL_SYMBOLS]u16
	for length, symbol in lengths {
		if length != 0 {
			reversed[symbol] = intrinsics.reverse_bits(u16(next[length])) >> (16 - uint(length))
			next[length] += 1
		}
	}

	depth: [1 << ROOT]u8
	start: [1 << ROOT]u16
	if longest > int(ROOT) {
		for length, symbol in lengths {
			if uint(length) > ROOT {
				prefix := reversed[symbol] & u16(1 << ROOT - 1)
				depth[prefix] = max(depth[prefix], length - u8(ROOT))
			}
		}
		free := 1 << ROOT
		for prefix in 0 ..< 1 << ROOT {
			if depth[prefix] == 0 {
				continue
			}
			size := 1 << depth[prefix]
			if free + size > len(table) {
				return false
			}
			for &e in table[free:][:size] {
				e = inflate_entry(.Invalid, 0) | Inflate_Entry(depth[prefix])
			}
			table[prefix] = inflate_entry(.Sub, u32(free), u32(depth[prefix])) | Inflate_Entry(ROOT)
			start[prefix] = u16(free)
			free += size
		}
	}

	for length, symbol in lengths {
		if length == 0 {
			continue
		}
		e: Inflate_Entry
		switch alphabet {
		case .Precode:
			e = inflate_entry(.Code_Length, u32(symbol))
		case .Literal:
			switch {
			case symbol < 256:
				e = inflate_entry(.Literal, u32(symbol))
			case symbol == 256:
				e = inflate_entry(.End, 0)
			case symbol < 257 + len(LENGTH_BASE):
				e = inflate_entry(.Length, u32(LENGTH_BASE[symbol - 257]), u32(LENGTH_EXTRA[symbol - 257]))
			case:
				e = inflate_entry(.Invalid, 0)
			}
		case .Distance:
			if symbol < len(DISTANCE_BASE) {
				e = inflate_entry(.Distance, u32(DISTANCE_BASE[symbol]), u32(DISTANCE_EXTRA[symbol]))
			} else {
				e = inflate_entry(.Invalid, 0)
			}
		}
		if uint(length) <= ROOT {
			e |= Inflate_Entry(length)
			for i := int(reversed[symbol]); i < 1 << ROOT; i += 1 << uint(length) {
				table[i] = e
			}
		} else {
			prefix := reversed[symbol] & u16(1 << ROOT - 1)
			e |= Inflate_Entry(length) - Inflate_Entry(ROOT)
			for i := int(reversed[symbol] >> ROOT); i < 1 << depth[prefix]; i += 1 << (uint(length) - ROOT) {
				table[int(start[prefix]) + i] = e
			}
		}
	}
	return true
}
