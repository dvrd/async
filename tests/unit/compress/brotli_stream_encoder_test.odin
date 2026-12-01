package async_compress

import "core:bytes"
import "core:testing"

@(test)
brotli_stream_encoder_round_trips :: proc(t: ^testing.T) {
	e := new(Brotli_Stream_Encoder)
	defer free(e)

	sizes := [?]int{0, 1, 5, 4096, BROTLI_STREAM_BLOCK, BROTLI_STREAM_BLOCK + 1, 200_000}
	chunks := [?]int{1, 7, 4096, 1 << 20}

	for kind in 0 ..< 3 {
		for size in sizes {
			sample := deflate_sample(kind, size)
			defer delete(sample)

			packed := make([]u8, brotli_stream_bound(size))
			defer delete(packed)

			brotli_stream_reset(e)
			written, ok := brotli_stream_encode_into(e, sample, packed)
			testing.expectf(t, ok, "stream encode failed: kind %d size %d", kind, size)

			unpacked, err := brotli_decode(packed[:written])
			defer delete(unpacked)

			testing.expectf(t, err == nil, "stream decode failed: kind %d size %d: %v", kind, size, err)
			testing.expectf(t, bytes.equal(unpacked, sample), "stream mismatch: kind %d size %d", kind, size)

			// Any partition of input and output yields the same stream.
			for chunk in chunks {
				if size > 20_000 && chunk == 1 {
					continue
				}

				pieces := make([dynamic]u8)
				defer delete(pieces)

				scratch: [97]u8
				brotli_stream_reset(e)

				for offset := 0; offset < size; {
					offset += brotli_stream_write(e, sample[offset:min(offset + chunk, size)])

					for count := brotli_stream_pull(e, scratch[:]); count > 0; count = brotli_stream_pull(e, scratch[:]) {
						append(&pieces, ..scratch[:count])
					}
				}

				for !brotli_stream_finish(e) {
					count := brotli_stream_pull(e, scratch[:])
					testing.expect(t, count > 0, "stream finish stalled")
					append(&pieces, ..scratch[:count])

					if count == 0 {
						break
					}
				}

				for count := brotli_stream_pull(e, scratch[:]); count > 0; count = brotli_stream_pull(e, scratch[:]) {
					append(&pieces, ..scratch[:count])
				}

				testing.expectf(t, bytes.equal(pieces[:], packed[:written]), "partition changed the stream: size %d chunk %d", size, chunk)
			}
		}
	}
}

@(test)
brotli_stream_encoder_respects_output_limit :: proc(t: ^testing.T) {
	e := new(Brotli_Stream_Encoder)
	defer free(e)

	sample := deflate_sample(2, 100_000)
	defer delete(sample)

	packed := make([]u8, brotli_stream_bound(len(sample)))
	defer delete(packed)

	brotli_stream_reset(e)
	written, ok := brotli_stream_encode_into(e, sample, packed)
	testing.expect(t, ok)

	brotli_stream_reset(e, written)
	_, ok = brotli_stream_encode_into(e, sample, packed)
	testing.expect(t, ok, "exact limit must fit")

	brotli_stream_reset(e, written - 1)
	_, ok = brotli_stream_encode_into(e, sample, packed)
	testing.expect(t, !ok, "limit below the stream size must fail")

	_, ok = brotli_stream_encode_into(e, sample, packed[:written - 1])
	testing.expect(t, !ok, "short destination must fail")
}

@(test)
brotli_stream_encoder_reports_pending_finished_and_overflow :: proc(t: ^testing.T) {
	e := new(Brotli_Stream_Encoder)
	defer free(e)

	sample := deflate_sample(1, 3 * BROTLI_STREAM_BLOCK)
	defer delete(sample)

	brotli_stream_reset(e)
	testing.expect_value(t, brotli_stream_pending(e), 0)
	testing.expect(t, !brotli_stream_finished(e) && !brotli_stream_overflow(e))

	packed := make([dynamic]u8)
	defer delete(packed)
	scratch: [97]u8
	saw_pending := false
	for offset := 0; offset < len(sample); {
		offset += brotli_stream_write(e, sample[offset:])
		pending := brotli_stream_pending(e)
		saw_pending ||= pending > 0
		count := brotli_stream_pull(e, scratch[:])
		testing.expect_value(t, count, min(pending, len(scratch)))
		testing.expect_value(t, brotli_stream_pending(e), pending - count)
		append(&packed, ..scratch[:count])
	}
	testing.expect(t, saw_pending, "full blocks produce output before finish")
	testing.expect(t, !brotli_stream_finished(e))
	for !brotli_stream_finish(e) {
		testing.expect(t, brotli_stream_pending(e) > 0, "finish waits only for pending output")
		append(&packed, ..scratch[:brotli_stream_pull(e, scratch[:])])
	}
	// The last meta-block is pending after a successful finish.
	testing.expect(t, brotli_stream_finished(e) && !brotli_stream_overflow(e))
	testing.expect(t, brotli_stream_pending(e) > 0)
	for brotli_stream_pending(e) > 0 {
		append(&packed, ..scratch[:brotli_stream_pull(e, scratch[:])])
	}
	unpacked, err := brotli_decode(packed[:])
	defer delete(unpacked)
	testing.expect(t, err == nil && bytes.equal(unpacked, sample))

	// A ceiling below the stream's size fails it until the next reset.
	brotli_stream_reset(e, 8)
	output := make([]u8, brotli_stream_bound(len(sample)))
	defer delete(output)
	_, ok := brotli_stream_encode_into(e, sample, output)
	testing.expect(t, !ok)
	testing.expect(t, brotli_stream_overflow(e) && !brotli_stream_finished(e))
	testing.expect(t, !brotli_stream_finish(e) && brotli_stream_write(e, sample) == 0)
	brotli_stream_reset(e)
	testing.expect(t, !brotli_stream_overflow(e) && !brotli_stream_finished(e))
	testing.expect_value(t, brotli_stream_pending(e), 0)
}

@(test)
brotli_stream_encoder_never_hands_out_bytes_past_the_limit :: proc(t: ^testing.T) {
	e := new(Brotli_Stream_Encoder)
	defer free(e)

	for kind in 0 ..< 3 {
		sample := deflate_sample(kind, 4 * BROTLI_STREAM_BLOCK)
		defer delete(sample)

		full := make([]u8, brotli_stream_bound(len(sample)))
		defer delete(full)
		brotli_stream_reset(e)
		size, ok := brotli_stream_encode_into(e, sample, full)
		testing.expect(t, ok)

		for limit in ([]int{1, 100, size / 2, size - 1}) {
			if limit >= size {
				continue
			}

			brotli_stream_reset(e, limit)
			pulled := 0
			scratch: [97]u8

			drain :: proc(e: ^Brotli_Stream_Encoder, scratch: []u8, pulled: ^int) {
				for count := brotli_stream_pull(e, scratch); count > 0; count = brotli_stream_pull(e, scratch) {
					pulled^ += count
				}
			}

			for offset := 0; offset < len(sample) && !brotli_stream_overflow(e); {
				offset += brotli_stream_write(e, sample[offset:])
				drain(e, scratch[:], &pulled)
			}
			for !brotli_stream_overflow(e) && !brotli_stream_finish(e) {
				drain(e, scratch[:], &pulled)
			}
			drain(e, scratch[:], &pulled)

			testing.expectf(t, brotli_stream_overflow(e), "kind %d limit %d of %d must overflow", kind, limit, size)
			testing.expectf(t, pulled <= limit, "kind %d: %d bytes handed out past the limit %d", kind, pulled, limit)
			testing.expect_value(t, brotli_stream_pending(e), 0)
		}
	}
}
