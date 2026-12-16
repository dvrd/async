package v1

import http "shared:async/http"
import "core:strconv"
import "core:bytes"

chunk_size_decode :: proc(line: string) -> (u64, http.Error) {
	at := 0
	size: u64

	for at < len(line) && http.hex_digit(line[at]) >= 0 {
		v := cast(u64)http.hex_digit(line[at])

		if size > (max(u64) - v) / 16 {
			return 0, .Invalid_Chunk
		}

		size = size * 16 + v
		at += 1
	}

	if at == 0 {
		return 0, .Invalid_Chunk
	}

	for at < len(line) {
		for at < len(line) && http.is_blank(line[at]) {
			at += 1
		}

		if at == len(line) || line[at] != ';' {
			return 0, .Invalid_Chunk
		}

		at += 1

		for at < len(line) && http.is_blank(line[at]) {
			at += 1
		}

		start := at

		for at < len(line) && http.is_token_char(rune(line[at])) {
			at += 1
		}

		if start == at {
			return 0, .Invalid_Chunk
		}

		for at < len(line) && http.is_blank(line[at]) {
			at += 1
		}

		if at < len(line) && line[at] == '=' {
			at += 1

			for at < len(line) && http.is_blank(line[at]) {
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
							return 0, .Invalid_Chunk
						}

						c = line[at]
						at += 1
					}

					if c < 32 && c != 9 || c == 127 {
						return 0, .Invalid_Chunk
					}
				}

				if !closed {
					return 0, .Invalid_Chunk
				}

			} else {
				start = at

				for at < len(line) && http.is_token_char(rune(line[at])) {
					at += 1
				}

				if at == start {
					return 0, .Invalid_Chunk
				}
			}
		}
	}

	return size, {}
}

forbidden_trailer :: proc(name: string) -> bool {
	return http.trailer_field_forbidden(name)
}

CHUNK_LINE_LIMIT :: 1024
CHUNK_COUNT_LIMIT :: 4096
CHUNK_METADATA_LIMIT :: 64 * 1024
CHUNK_FAIR_SIZE :: 256
CHUNK_TRAILER_LIMIT :: 8192
CHUNK_TRAILER_COUNT_LIMIT :: 32

Chunk_Phase :: enum {
	Size,
	Data,
	Data_CR,
	Data_LF,
	Trailers,
	Done,
	Failed,
}

Chunk_Decoder :: struct {
	phase:                                                Chunk_Phase,
	initialized:                                          bool,
	limit, total, remaining:                              u64,
	line:                                                 [CHUNK_LINE_LIMIT]u8,
	line_used, chunks, metadata, trailer_bytes, trailers: int,
	failure:                                              http.Error,
	trailer_limit, trailer_count:                         int,
	trailers_oversized:                                   bool,
	trailer_value, trailer_cr:                            bool,
}

chunk_decoder_init :: proc(
	state: ^Chunk_Decoder,
	body_limit: u64,
	trailer_bytes := CHUNK_TRAILER_LIMIT,
	trailer_fields := CHUNK_TRAILER_COUNT_LIMIT,
) -> http.Error {
	if state == nil {
		return .Invalid_Config
	}

	state^ = {}

	if body_limit > http.MAX_BODY_SIZE { return .Invalid_Config }
	if trailer_bytes <= 0 { return .Invalid_Config }
	if trailer_bytes > http.MAX_RECEIVED_HEADER_SIZE { return .Invalid_Config }
	if trailer_fields <= 0 { return .Invalid_Config }
	if trailer_fields > http.MAX_RECEIVED_HEADERS { return .Invalid_Config }

	state.initialized = true
	state.limit = body_limit
	state.trailer_limit, state.trailer_count = trailer_bytes, trailer_fields

	return {}
}

chunk_trailer_octet :: proc(state: ^Chunk_Decoder, c: u8) -> (done: bool, error: http.Error) {
	state.trailer_bytes += 1
	if state.trailer_bytes > state.trailer_limit {
		state.trailers_oversized = true
		return false, chunk_fail(state, .Header_Oversized)
	}

	if state.trailer_cr {
		if c != 10 {
			return false, chunk_fail(state, .Invalid_Chunk)
		}

		state.trailer_cr = false
		if !state.trailer_value {
			if state.line_used != 0 {
				return false, chunk_fail(state, .Invalid_Trailer)
			}

			state.phase = .Done
			return true, {}
		}

		state.trailer_value = false
		state.line_used = 0
		return false, {}
	}

	switch {
	case c == 13:
		state.trailer_cr = true
	case c == 10:
		return false, chunk_fail(state, .Invalid_Chunk)
	case state.trailer_value:
		if c < 32 && c != 9 || c == 127 {
			return false, chunk_fail(state, .Invalid_Trailer)
		}
	case state.line_used == 0 && (c == ' ' || c == 9):
		if state.trailers == 0 {
			return false, chunk_fail(state, .Invalid_Trailer)
		}

		state.trailer_value = true
	case c == ':':
		name := string(state.line[:state.line_used])

		if name == "" || !http.header_name_valid(name) || forbidden_trailer(name) {
			return false, chunk_fail(state, .Invalid_Trailer)
		}

		state.trailers += 1
		if state.trailers > state.trailer_count {
			state.trailers_oversized = true
			return false, chunk_fail(state, .Header_Limit)
		}

		state.trailer_value = true
	case:
		if state.line_used == len(state.line) {
			return false, chunk_fail(state, .Invalid_Trailer)
		}

		state.line[state.line_used] = c
		state.line_used += 1
	}

	return false, {}
}

chunk_fail :: proc(state: ^Chunk_Decoder, cause: http.Error) -> http.Error {
	state.phase = .Failed
	state.failure = cause

	return state.failure
}

chunk_decoder_feed :: proc(
	state: ^Chunk_Decoder,
	src, dst: []u8,
) -> (
	consumed, written: int,
	done: bool,
	error: http.Error,
) {
	if state == nil || !state.initialized {
		return 0, 0, false, .Invalid_Config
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
		if state.phase == .Trailers {
			ended, failed := chunk_trailer_octet(state, c)

			if failed != nil || ended {
				return consumed, written, ended, failed
			}

			continue
		}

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
		case .Size:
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
			size, err := chunk_size_decode(line)

			if err != nil {
				return consumed, written, false, chunk_fail(state, err)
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
		case:
			return consumed, written, false, chunk_fail(state, .Invalid_Config)
		}
	}

	return consumed, written, false, {}
}

chunk_decoder_finish :: proc(state: ^Chunk_Decoder) -> http.Error {
	if state == nil || !state.initialized {
		return .Invalid_Config
	}

	if state.phase == .Failed {
		return state.failure
	}

	if state.phase != .Done {
		return chunk_fail(state, .Unexpected_EOF)
	}

	return {}
}

CHUNK_SIZE_LINE_MAX :: 18

chunk_size_encode :: proc(dst: []u8, size: u64) -> (int, http.Error) {
	if size == 0 {
		return 0, .Invalid_Config
	}

	digits: [16]u8
	text := strconv.write_uint(digits[:], size, 16)

	if len(dst) < len(text) + 2 {
		return 0, .Destination_Undersized
	}

	n := copy(dst, text)
	n += copy(dst[n:], "\r\n")

	return n, {}
}

request_trailers_validate :: proc(trailers: []http.Header) -> http.Error {
	if len(trailers) > CHUNK_TRAILER_COUNT_LIMIT {
		return .Header_Limit
	}

	section := 2

	for field in trailers {
		value := http.header_value_trim(field.value)

		if !http.header_name_valid(field.name) || !http.header_value_valid(value) {
			return .Invalid_Header
		}

		if forbidden_trailer(field.name) {
			return .Reserved_Header
		}

		line := len(field.name) + len(value) + 4
		section += line
		if line > CHUNK_LINE_LIMIT || section > CHUNK_TRAILER_LIMIT {
			return .Header_Oversized
		}
	}

	return {}
}

chunk_last_size :: proc(trailers: []http.Header) -> int {
	n := len("0\r\n\r\n")

	for field in trailers {
		n += len(field.name) + len(http.header_value_trim(field.value)) + 4
	}

	return n
}

chunk_last_encode :: proc(dst: []u8, trailers: []http.Header = nil) -> (int, http.Error) {
	if error := request_trailers_validate(trailers); error != nil {
		return 0, error
	}

	if len(dst) < chunk_last_size(trailers) {
		return 0, .Destination_Undersized
	}

	n := copy(dst, "0\r\n")

	for field in trailers {
		n += copy(dst[n:], field.name)
		n += copy(dst[n:], ": ")
		n += copy(dst[n:], http.header_value_trim(field.value))
		n += copy(dst[n:], "\r\n")
	}

	n += copy(dst[n:], "\r\n")

	return n, {}
}
