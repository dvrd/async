package v1

import http "shared:async/http"
import "core:testing"

// Fixed seed, bounded rounds: valid heads and chunked bodies, then flipped,
// inserted, overwritten and truncated copies. The decoders must return an
// error or a value within their bounds, and never consume more than they were
// given. The request corpus doubles as the valid seeds.
FUZZ_ROUNDS :: 300_000

@(private)
fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

@(private)
fuzz_mutate :: proc(state: ^u64, wire: string, storage: []u8) -> []u8 {
	length := min(len(wire), len(storage))
	copy(storage[:length], wire[:length])

	// A third of the rounds stay valid, so the later phases of each parser run too.
	if fuzz_next(state) % 3 == 0 {
		return storage[:length]
	}

	for _ in 0 ..< 1 + int(fuzz_next(state) % 4) {
		switch fuzz_next(state) % 5 {
		case 0:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] ~= u8(1) << (fuzz_next(state) % 8)
			}
		case 1:
			if length < len(storage) {
				at := int(fuzz_next(state) % u64(length + 1))
				copy(storage[at + 1:length + 1], storage[at:length])
				storage[at] = u8(fuzz_next(state))
				length += 1
			}
		case 2:
			if length > 0 {
				length -= 1 + int(fuzz_next(state) % u64(min(length, 8)))
			}
		case 3:
			if length > 0 {
				special := [8]u8{'\r', '\n', ' ', ':', ';', ',', '\t', 0}
				storage[fuzz_next(state) % u64(length)] = special[fuzz_next(state) % 8]
			}
		case:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] = u8(fuzz_next(state))
			}
		}
	}

	return storage[:length]
}

@(test)
request_head_decoder_survives_mutated_requests :: proc(t: ^testing.T) {
	state := u64(0x2545f4914f6cdd1d)
	corpus := REQUESTS
	storage: [768]u8
	headers: [http.MAX_HEADERS]http.Header
	accepted := 0

	for round in 0 ..< FUZZ_ROUNDS {
		wire := fuzz_mutate(&state, corpus[round % len(corpus)].wire, storage[:])
		head, status := request_head_decode(string(wire), headers[:])

		if status == .None {
			accepted += 1
			testing.expect(t, len(head.headers) <= len(headers), "more headers than the storage holds")
			testing.expect(t, head.content_length >= 0, "negative content length")
		}
	}

	testing.expectf(t, accepted > FUZZ_ROUNDS / 20, "too few mutated requests stayed valid: %d", accepted)
}

@(test)
response_head_decoder_survives_mutated_responses :: proc(t: ^testing.T) {
	state := u64(0x9e3779b97f4a7c15)
	seeds := [?]string {
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n",
		"HTTP/1.1 204 No Content\r\nDate: Tue, 15 Nov 1994 08:12:31 GMT\r\n\r\n",
		"HTTP/1.1 301 Moved\r\nLocation: https://example.com/\r\nSet-Cookie: a=b\r\nSet-Cookie: c=d\r\n\r\n",
		"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
	}
	storage: [512]u8
	accepted := 0

	for round in 0 ..< FUZZ_ROUNDS {
		wire := fuzz_mutate(&state, seeds[round % len(seeds)], storage[:])
		head, consumed, err := response_header_decode(wire)

		if err.kind == .None {
			accepted += 1
			testing.expect(t, consumed > 0 && consumed <= len(wire), "consumed outside the input")
			testing.expect(t, head.header_count <= http.MAX_HEADERS, "more headers than the head holds")
		}
	}

	testing.expectf(t, accepted > FUZZ_ROUNDS / 20, "too few mutated responses stayed valid: %d", accepted)
}

@(test)
chunk_decoder_survives_mutated_bodies :: proc(t: ^testing.T) {
	state := u64(0xd1b54a32d192ed03)
	seeds := [?]string {
		"5\r\nhello\r\n0\r\n\r\n",
		"3;ext=1\r\nabc\r\n4\r\nwxyz\r\n0\r\nTrailer-A: b\r\n\r\n",
		"a\r\n0123456789\r\n0\r\n\r\nGET / HTTP/1.1\r\n",
		"1\r\nx\r\n1\r\ny\r\n1\r\nz\r\n0\r\n\r\n",
		"0\r\n\r\n",
	}
	storage: [256]u8
	output: [64]u8
	finished := 0

	for round in 0 ..< FUZZ_ROUNDS {
		wire := fuzz_mutate(&state, seeds[round % len(seeds)], storage[:])
		decoder: Chunk_Decoder
		limit := u64(1 + fuzz_next(&state) % 48)
		testing.expect_value(t, chunk_decoder_init(&decoder, limit).kind, http.Error_Kind.None)

		// Feed in random fragments with a destination of random size.
		at, written := 0, 0
		for step in 0 ..< 512 {
			fragment := min(len(wire) - at, 1 + int(fuzz_next(&state) % 12))
			room := min(len(output) - written, int(fuzz_next(&state) % 8))
			consumed, count, done, err := chunk_decoder_feed(&decoder, wire[at:at + fragment], output[written:written + room])

			testing.expect(t, consumed >= 0 && consumed <= fragment, "consumed outside the fragment")
			testing.expect(t, count >= 0 && count <= room, "wrote outside the destination")
			at += consumed
			written += count

			if err.kind != .None {
				break
			}
			if done {
				finished += 1
				testing.expect(t, u64(written) <= limit, "decoded more than the body limit")
				break
			}
			if consumed == 0 && count == 0 && (room > 0 || fragment == 0) {
				break
			}
			if at >= len(wire) && fragment == 0 {
				break
			}
		}

		testing.expect(t, u64(written) <= limit, "decoded more than the body limit")
	}

	testing.expectf(t, finished > FUZZ_ROUNDS / 20, "too few mutated bodies finished: %d", finished)
}
