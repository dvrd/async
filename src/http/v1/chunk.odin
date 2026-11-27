package v1

import http "shared:async/http"
import "core:strings"
import "core:strconv"
import "core:bytes"

@(private)
is_token_byte :: proc(c: u8) -> bool {
	switch c {
	case '0' ..=
	     '9',
	     'a' ..=
	     'z',
	     'A' ..=
	     'Z',
	     '!',
	     '#',
	     '$',
	     '%',
	     '&',
	     '\'',
	     '*',
	     '+',
	     '-',
	     '.',
	     '^',
	     '_',
	     '`',
	     '|',
	     '~':
		return true
	}

	return false
}

chunk_size_decode :: proc(line: string) -> (u64, http.Error) {
	at := 0
	size: u64

	for at < len(line) && http.hex_digit(line[at]) >= 0 {
		v := cast(u64)http.hex_digit(line[at])

		if size > (max(u64) - v) / 16 {
			return 0, {kind = .Invalid_Chunk}
		}

		size = size * 16 + v
		at += 1
	}

	if at == 0 {
		return 0, {kind = .Invalid_Chunk}
	}

	// RFC9112 chunk-ext = *(BWS ';' BWS token [BWS '=' BWS (token/quoted)]).
	for at < len(line) {
		for at < len(line) && is_blank(line[at]) {
			at += 1
		}

		if at == len(line) || line[at] != ';' {
			return 0, {kind = .Invalid_Chunk}
		}

		at += 1

		for at < len(line) && is_blank(line[at]) {
			at += 1
		}

		start := at

		for at < len(line) && is_token_byte(line[at]) {
			at += 1
		}

		if start == at {
			return 0, {kind = .Invalid_Chunk}
		}

		for at < len(line) && is_blank(line[at]) {
			at += 1
		}

		if at < len(line) && line[at] == '=' {
			at += 1

			for at < len(line) && is_blank(line[at]) {
				at += 1
			}

			if at < len(line) && line[at] == '"' {
				at += 1
				closed := false

				for at < len(line) {
					c := line[at]
					at += 1

					if c == '"' {
						closed = true
						break
					}

					if c == '\\' {
						if at == len(line) {
							return 0, {kind = .Invalid_Chunk}
						}

						c = line[at]
						at += 1
					}

					if c < 32 && c != 9 || c == 127 {
						return 0, {kind = .Invalid_Chunk}
					}
				}

				if !closed {
					return 0, {kind = .Invalid_Chunk}
				}
			} else {
				start = at

				for at < len(line) && is_token_byte(line[at]) {
					at += 1
				}

				if at == start {
					return 0, {kind = .Invalid_Chunk}
				}
			}
		}
	}

	return size, {}
}
forbidden_trailer :: proc(name: string) -> bool {
	for forbidden in ([?]string {
			"Content-Length",
			"Transfer-Encoding",
			"Host",
			"Connection",
			"Trailer",
			"Content-Encoding",
			"Content-Type",
			"Location",
			"Authorization",
			"Cookie",
			"Set-Cookie",
		}) {
		if strings.equal_fold(forbidden, name) {
			return true
		}
	}

	return false
}

CHUNK_LINE_LIMIT :: 1024 // Includes CRLF; also bounds extension parsing.
// Chunk framing is bounded in proportion to the content it carries, so that
// a body within its size limit is never refused for being cut into ordinary
// chunks, while one cut into tiny chunks to spend parsing work is. A base
// allowance covers short bodies; beyond it a chunk is expected to average
// CHUNK_FAIR_SIZE octets, with its framing a sixteenth of that.
CHUNK_COUNT_LIMIT :: 4096
CHUNK_METADATA_LIMIT :: 64 * 1024
CHUNK_FAIR_SIZE :: 256
CHUNK_TRAILER_LIMIT :: 8192
CHUNK_TRAILER_COUNT_LIMIT :: 32

@(private)
Chunk_Phase :: enum {
	Size,
	Data,
	Data_CR,
	Data_LF,
	Trailers,
	Done,
	Failed,
}

// One serial, caller-owned decoder. No borrowed input survives feed. Destination
// bytes are caller-owned; only expose them after Done. Trailers are validated and
// discarded, never merged into request headers. Initialize before each message.
Chunk_Decoder :: struct {
	phase:                                                Chunk_Phase,
	initialized:                                          bool,
	limit, total, remaining:                              u64,
	line:                                                 [CHUNK_LINE_LIMIT]u8,
	line_used, chunks, metadata, trailer_bytes, trailers: int,
	failure:                                              http.Error,
}

chunk_decoder_init :: proc(state: ^Chunk_Decoder, body_limit: u64) -> http.Error {
	if state == nil {
		return {kind = .Invalid_Config}
	}

	state^ = {}

	if body_limit > http.MAX_BODY_SIZE {
		return {kind = .Invalid_Config}
	}

	state.initialized = true
	state.limit = body_limit

	return {}
}

@(private)
chunk_fail :: proc(state: ^Chunk_Decoder, kind: http.Error_Kind) -> http.Error {
	state.phase = .Failed
	state.failure = {
		kind = kind,
	}

	return state.failure
}

// Returns exact accepted wire prefix and decoded output count. Stop at the final
// trailer CRLF, leaving a coalesced next request untouched. A full destination
// may return without consuming data: supply another destination before retrying.
// src/dst must not overlap. Errors are sticky until reinitialization.
chunk_decoder_feed :: proc(
	state: ^Chunk_Decoder,
	src, dst: []u8,
) -> (
	consumed, written: int,
	done: bool,
	error: http.Error,
) {
	if state == nil || !state.initialized {
		return 0, 0, false, {kind = .Invalid_Config}
	}
	if state.phase == .Failed {
		return 0, 0, false, state.failure
	}
	if state.phase == .Done {
		return 0, 0, true, {}
	}
	if bytes.alias(src, dst) {
		return 0, 0, false, chunk_fail(state, .Overlapping_Buffers)
	}
	for consumed < len(src) {
		if state.phase == .Data {
			count := int(min(state.remaining, u64(len(src) - consumed), u64(len(dst) - written)))
			if count == 0 {
				break
			}
			copy(dst[written:written + count], src[consumed:consumed + count])
			consumed += count
			written += count
			state.total += u64(count)
			state.remaining -= u64(count)
			if state.remaining == 0 {
				state.phase = .Data_CR
			}
			continue
		}

		c := src[consumed]
		consumed += 1
		state.metadata += 1
		if u64(state.metadata) > CHUNK_METADATA_LIMIT + state.total / 16 {
			return consumed, written, false, chunk_fail(state, .Header_Oversized)
		}
		#partial switch state.phase {
		case .Data_CR:
			if c != 13 {
				return consumed, written, false, chunk_fail(state, .Invalid_Chunk)
			}
			state.phase = .Data_LF
		case .Data_LF:
			if c != 10 {
				return consumed, written, false, chunk_fail(state, .Invalid_Chunk)
			}
			state.phase = .Size
		case .Size, .Trailers:
			if state.phase == .Trailers {
				state.trailer_bytes += 1
				if state.trailer_bytes > CHUNK_TRAILER_LIMIT {
					return consumed, written, false, chunk_fail(state, .Header_Oversized)
				}
			}
			if state.line_used == len(state.line) {
				return consumed, written, false, chunk_fail(state, .Header_Oversized)
			}
			state.line[state.line_used] = c
			state.line_used += 1
			if c != 10 {
				continue
			}
			if state.line_used < 2 || state.line[state.line_used - 2] != 13 {
				return consumed, written, false, chunk_fail(state, .Invalid_Chunk)
			}
			line := string(state.line[:state.line_used - 2])
			state.line_used = 0
			if state.phase == .Size {
				size, err := chunk_size_decode(line)
				if err.kind != .None {
					return consumed, written, false, chunk_fail(state, err.kind)
				}
				if size > state.limit - state.total {
					return consumed, written, false, chunk_fail(state, .Body_Oversized)
				}
				state.remaining = size

				if size == 0 {
					state.phase = .Trailers
				} else {
					state.chunks += 1
					if u64(state.chunks) > CHUNK_COUNT_LIMIT + state.total / CHUNK_FAIR_SIZE {
						return consumed, written, false, chunk_fail(state, .Header_Limit)
					}
					state.phase = .Data
				}
			} else {
				if len(line) == 0 {
					state.phase = .Done
					return consumed, written, true, {}
				}

				state.trailers += 1
				if state.trailers > CHUNK_TRAILER_COUNT_LIMIT {
					return consumed, written, false, chunk_fail(state, .Header_Limit)
				}
				field, err := header_line_decode(line)
				if err.kind != .None || forbidden_trailer(field.name) {
					return consumed, written, false, chunk_fail(state, .Invalid_Trailer)
				}
			}
		case:
			return consumed, written, false, chunk_fail(state, .Invalid_Config)
		}
	}
	return consumed, written, false, {}
}

chunk_decoder_finish :: proc(state: ^Chunk_Decoder) -> http.Error {
	if state == nil || !state.initialized {
		return {kind = .Invalid_Config}
	}
	if state.phase == .Failed {
		return state.failure
	}
	if state.phase != .Done {
		return chunk_fail(state, .Unexpected_EOF)
	}

	return {}
}

// Exact non-overreading read bound for blocking adapters without persistent
// scratch storage. Buffered/async adapters should feed larger borrowed spans.
chunk_decoder_read_limit :: proc(state: ^Chunk_Decoder, maximum: int) -> int {
	if state == nil || !state.initialized || maximum <= 0 || state.phase == .Done || state.phase == .Failed {
		return 0
	}
	if state.phase == .Data {
		return int(min(state.remaining, u64(maximum)))
	}

	return 1
}

// The longest line chunk_size_encode writes: 16 hex digits and CRLF.
CHUNK_SIZE_LINE_MAX :: 18

// Writes the line that opens a chunk of size data octets: the size in
// lowercase hex and CRLF (RFC 9112 section 7.1). The data and a CRLF follow
// it. A zero size is .Invalid_Config (chunk_last_encode ends the body); a dst
// too short for the line is .Destination_Undersized.
chunk_size_encode :: proc(dst: []u8, size: u64) -> (int, http.Error) {
	if size == 0 {
		return 0, {kind = .Invalid_Config}
	}
	digits: [16]u8
	text := strconv.write_uint(digits[:], size, 16)
	if len(dst) < len(text) + 2 {
		return 0, {kind = .Destination_Undersized}
	}
	n := copy(dst, text)
	n += copy(dst[n:], "\r\n")

	return n, {}
}

// Checks request trailers as chunk_last_encode sends them, with the bounds
// the chunk decoder applies on the other side: every name and value valid as
// a header field (.Invalid_Header); none of the fields forbidden_trailer
// names, which frame, route or authenticate the message (.Reserved_Header,
// as for a reserved header); at most CHUNK_TRAILER_COUNT_LIMIT of them
// (.Header_Limit), each field line at most CHUNK_LINE_LIMIT bytes and the
// trailer section, its closing CRLF included, at most CHUNK_TRAILER_LIMIT
// (.Header_Oversized).
request_trailers_validate :: proc(trailers: []http.Header) -> http.Error {
	if len(trailers) > CHUNK_TRAILER_COUNT_LIMIT {
		return {kind = .Header_Limit}
	}
	section := 2
	for field in trailers {
		if !http.header_name_valid(field.name) || !http.header_value_valid(field.value) {
			return {kind = .Invalid_Header}
		}
		if forbidden_trailer(field.name) {
			return {kind = .Reserved_Header}
		}
		line := len(field.name) + len(field.value) + 4
		section += line
		if line > CHUNK_LINE_LIMIT || section > CHUNK_TRAILER_LIMIT {
			return {kind = .Header_Oversized}
		}
	}

	return {}
}

// The bytes chunk_last_encode writes for trailers, which request_trailers_validate
// accepted.
chunk_last_size :: proc(trailers: []http.Header) -> int {
	n := len("0\r\n\r\n")
	for field in trailers {
		n += len(field.name) + len(field.value) + 4
	}

	return n
}

// Writes the end of a chunked body: the last chunk ("0" CRLF), the trailer
// fields and the CRLF that closes them (RFC 9112 section 7.1.2). Trailers
// request_trailers_validate refuses are refused with its error; a dst shorter
// than chunk_last_size is .Destination_Undersized.
chunk_last_encode :: proc(dst: []u8, trailers: []http.Header = nil) -> (int, http.Error) {
	if error := request_trailers_validate(trailers); error.kind != .None {
		return 0, error
	}
	if len(dst) < chunk_last_size(trailers) {
		return 0, {kind = .Destination_Undersized}
	}
	n := copy(dst, "0\r\n")
	for field in trailers {
		n += copy(dst[n:], field.name)
		n += copy(dst[n:], ": ")
		n += copy(dst[n:], field.value)
		n += copy(dst[n:], "\r\n")
	}
	n += copy(dst[n:], "\r\n")

	return n, {}
}
