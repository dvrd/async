package quic

import "core:log"
import "core:math/bits"
import "core:mem"
import "core:math/rand"
import "core:testing"

// An ACK frame carries the delay it is given, and the parser hands it back
// unscaled beside the range.
@(test)
ack_frame_carries_the_ack_delay :: proc(t: ^testing.T) {
	frame: [32]u8
	n, ok := encode_ack(frame[:], 0, 900, 880, ack_delay_field(12 * MICROS))
	testing.expect(t, ok)
	parsed, pok := parse_frames(frame[:n])
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_largest, u64(900))
	testing.expect_value(t, parsed.ack_smallest, u64(880))
	testing.expect_value(t, parsed.ack_delay, u64(1500))
	testing.expect_value(t, ack_delay_micros(parsed.ack_delay, K_ACK_DELAY_EXPONENT), 12 * MICROS)

	n, ok = encode_ack(frame[:], 0, 7, 7)
	testing.expect(t, ok)
	parsed, pok = parse_frames(frame[:n])
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_delay, u64(0))
}

// encode_ack writes further ranges as gap and length pairs below the first
// (RFC 9000 section 19.3.1), and refuses ranges that overlap, touch or climb.
@(test)
ack_frame_carries_further_ranges :: proc(t: ^testing.T) {
	frame: [32]u8
	ranges := [?][2]u64{{15, 12}, {5, 5}}
	n, ok := encode_ack(frame[:], 0, 30, 20, 0, ranges[:])
	testing.expect(t, ok)
	// Type, largest, delay, count 2, first 10, gap 3 length 3, gap 5 length 0.
	want := [?]u8{0x02, 30, 0, 2, 10, 3, 3, 5, 0}
	testing.expect_value(t, n, len(want))
	for b, i in want {
		testing.expect_value(t, frame[i], b)
	}
	parsed, pok := parse_frames(frame[:n])
	testing.expect(t, pok && parsed.ack_n == 3)
	testing.expect_value(t, parsed.ack_ranges[1], [2]u64{12, 15})
	testing.expect_value(t, parsed.ack_ranges[2], [2]u64{5, 5})
	bad := [?][2]u64{{19, 18}}
	_, ok = encode_ack(frame[:], 0, 30, 20, 0, bad[:])
	testing.expect(t, !ok) // no packet between the ranges
	bad = {{12, 15}}
	_, ok = encode_ack(frame[:], 0, 30, 20, 0, bad[:])
	testing.expect(t, !ok) // smallest above largest
}

// A packet may carry any number of ACK frames (RFC 9000 section 12.4), and
// each acknowledgement counts: the ranges of every frame are merged into one
// descending, disjoint list, the frame with the largest acknowledged packet
// lends its ACK Delay (the delay of that packet's RTT sample, RFC 9002 section
// 5.1), and ECN counts survive a later frame without them.
@(test)
every_ack_frame_of_a_packet_is_kept :: proc(t: ^testing.T) {
	payload: [128]u8
	n, ok := encode_ack(payload[:], 0, 120, 118, ack_delay_field(3 * MICROS))
	testing.expect(t, ok)
	n, ok = encode_ack(payload[:], n, 110, 100, ack_delay_field(9 * MICROS))
	testing.expect(t, ok)
	parsed, pok := parse_frames(payload[:n])
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_n, 2)
	testing.expect_value(t, parsed.ack_ranges[0], [2]u64{118, 120})
	testing.expect_value(t, parsed.ack_ranges[1], [2]u64{100, 110})
	testing.expect_value(t, parsed.ack_largest, u64(120))
	testing.expect_value(t, parsed.ack_smallest, u64(118))
	testing.expect_value(t, ack_delay_micros(parsed.ack_delay, K_ACK_DELAY_EXPONENT), 3 * MICROS)

	// The frame order does not matter, and runs that overlap or touch merge.
	n, ok = encode_ack(payload[:], 0, 110, 100, ack_delay_field(9 * MICROS))
	testing.expect(t, ok)
	n, ok = encode_ack(payload[:], n, 120, 111, ack_delay_field(3 * MICROS))
	testing.expect(t, ok)
	parsed, pok = parse_frames(payload[:n])
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_n, 1)
	testing.expect_value(t, parsed.ack_ranges[0], [2]u64{100, 120})
	testing.expect_value(t, parsed.ack_largest, u64(120))
	testing.expect_value(t, ack_delay_micros(parsed.ack_delay, K_ACK_DELAY_EXPONENT), 3 * MICROS)

	// A run between kept ones, one bridging two of them, and one below them.
	ranges := [?][2]u64{{90, 80}, {60, 50}}
	n, ok = encode_ack(payload[:], 0, 120, 100, 0, ranges[:])
	testing.expect(t, ok)
	n, ok = encode_ack(payload[:], n, 95, 93)
	testing.expect(t, ok)
	n, ok = encode_ack(payload[:], n, 79, 61)
	testing.expect(t, ok)
	n, ok = encode_ack(payload[:], n, 10, 10)
	testing.expect(t, ok)
	parsed, pok = parse_frames(payload[:n])
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_n, 4)
	testing.expect_value(t, parsed.ack_ranges[0], [2]u64{100, 120})
	testing.expect_value(t, parsed.ack_ranges[1], [2]u64{93, 95})
	testing.expect_value(t, parsed.ack_ranges[2], [2]u64{50, 90})
	testing.expect_value(t, parsed.ack_ranges[3], [2]u64{10, 10})

	// ACK_ECN before a plain ACK that acknowledges further: the counts stay.
	n, ok = encode_ack(payload[:], 0, 50, 50)
	testing.expect(t, ok)
	payload[0] = 0x03
	n, ok = put_varint(payload[:], n, 7)
	testing.expect(t, ok)
	n, ok = put_varint(payload[:], n, 0)
	testing.expect(t, ok)
	n, ok = put_varint(payload[:], n, 1)
	testing.expect(t, ok)
	n, ok = encode_ack(payload[:], n, 60, 60)
	testing.expect(t, ok)
	parsed, pok = parse_frames(payload[:n])
	testing.expect(t, pok && parsed.ack && parsed.ack_ecn)
	testing.expect_value(t, parsed.ack_largest, u64(60))
	testing.expect_value(t, parsed.ecn_counts, ECN_Counts{ect0 = 7, ect1 = 0, ce = 1})

	// A full list keeps the highest runs: a run below every kept one is
	// validated and dropped, one above them pushes the lowest out.
	full: Parsed
	for i in 0 ..< len(full.ack_ranges) {
		top := u64(1000 - 3 * i)
		ack_range_add(&full, top - 1, top)
	}
	testing.expect_value(t, full.ack_n, len(full.ack_ranges))
	lowest := full.ack_ranges[full.ack_n - 1]
	ack_range_add(&full, 2, 3)
	testing.expect_value(t, full.ack_n, len(full.ack_ranges))
	testing.expect_value(t, full.ack_ranges[full.ack_n - 1], lowest)
	ack_range_add(&full, 2000, 2000)
	testing.expect_value(t, full.ack_n, len(full.ack_ranges))
	testing.expect_value(t, full.ack_ranges[0], [2]u64{2000, 2000})
	testing.expect(t, full.ack_ranges[full.ack_n - 1] != lowest)
}

@(test)
encode_close_writes_the_error_code :: proc(t: ^testing.T) {
	buf: [8]u8
	n, ok := encode_close(buf[:], 0, 0x7)
	testing.expect(t, ok)
	testing.expect_value(t, n, 4)
	want := [4]u8{0x1c, 0x07, 0x00, 0x00}
	testing.expect_value(t, [4]u8{buf[0], buf[1], buf[2], buf[3]}, want)
}

@(test)
close_frame_keeps_the_error_code :: proc(t: ^testing.T) {
	// Application close, H3_NO_ERROR (0x100), no reason.
	parsed, ok := parse_frames([]u8{0x1d, 0x41, 0x00, 0x00})
	testing.expect(t, ok)
	testing.expect(t, parsed.close && parsed.close_application)
	testing.expect_value(t, parsed.close_error, u64(0x100))
	// Transport close: error 7, frame type 0, no reason. encode_close writes this.
	parsed, ok = parse_frames([]u8{0x1c, 0x07, 0x00, 0x00})
	testing.expect(t, ok)
	testing.expect(t, parsed.close && !parsed.close_application)
	testing.expect_value(t, parsed.close_error, u64(7))
}

@(test)
path_frames_parse_all_nonces_and_reject_invalid_ids :: proc(t: ^testing.T) {
	frame := [18]u8{0x1a, 1, 2, 3, 4, 5, 6, 7, 8, 0x1b, 8, 7, 6, 5, 4, 3, 2, 1}
	p, ok := parse_frames(frame[:])
	testing.expect(t, ok)
	testing.expect_value(t, p.path_n, 2)
	testing.expect(t, !p.paths[0].response && p.paths[1].response)
	_, ok = parse_frames([]u8{0x18, 0, 1, 1, 9})
	testing.expect(t, !ok)
	_, ok = parse_frames([]u8{0x18, 0, 0, 0})
	testing.expect(t, !ok)
}

// A NEW_TOKEN frame with an empty token is a FRAME_ENCODING_ERROR (RFC 9000
// section 19.7).
@(test)
parse_rejects_an_empty_new_token :: proc(t: ^testing.T) {
	_, ok := parse_frames([]u8{0x07, 0x00})
	testing.expect(t, !ok)
	p: Parsed
	p, ok = parse_frames([]u8{0x07, 0x01, 0xaa})
	testing.expect(t, ok && p.new_token)
}

@(test)
parse_accepts_two_crypto_frames :: proc(t: ^testing.T) {
	frame: [32]u8
	at := 0
	ok: bool
	frame[at] = 0x06
	at += 1
	at, _ = put_varint(frame[:], at, 0)
	at, _ = put_varint(frame[:], at, 5)
	copy(frame[at:], []u8{1, 2, 3, 4, 5})
	at += 5
	frame[at] = 0x06
	at += 1
	at, _ = put_varint(frame[:], at, 5)
	at, _ = put_varint(frame[:], at, 3)
	copy(frame[at:], []u8{6, 7, 8})
	at += 3
	p: Parsed
	p, ok = parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.crypto_n, 2)
}

@(test)
parse_accepts_two_reset_stream_frames :: proc(t: ^testing.T) {
	frame: [32]u8
	at := 0
	for id in ([2]u64{0, 4}) {
		frame[at] = 0x04
		at += 1
		at, _ = put_varint(frame[:], at, id)
		at, _ = put_varint(frame[:], at, 0)
		at, _ = put_varint(frame[:], at, 0)
	}
	p, ok := parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.reset_n, 2)
}

@(test)
parse_accepts_two_stop_sending_frames :: proc(t: ^testing.T) {
	frame: [32]u8
	at := 0
	for id in ([2]u64{0, 4}) {
		frame[at] = 0x05
		at += 1
		at, _ = put_varint(frame[:], at, id)
		at, _ = put_varint(frame[:], at, 0)
	}
	p, ok := parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.stop_n, 2)
}

@(test)
parse_accepts_two_max_data_frames :: proc(t: ^testing.T) {
	frame: [32]u8
	at := 0
	for value in ([2]u64{1000, 2000}) {
		frame[at] = 0x10
		at += 1
		at, _ = put_varint(frame[:], at, value)
	}
	p, ok := parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.max_data_v, 2000)
}

@(test)
parse_accepts_two_ack_frames :: proc(t: ^testing.T) {
	frame: [32]u8
	at := 0
	for _ in 0 ..< 2 {
		frame[at] = 0x02
		at += 1
		at, _ = put_varint(frame[:], at, 10)
		at, _ = put_varint(frame[:], at, 0)
		at, _ = put_varint(frame[:], at, 0)
		at, _ = put_varint(frame[:], at, 0)
	}
	p, ok := parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.ack_largest, 10)
}

@(test)
parse_accepts_an_ack_with_70_ranges :: proc(t: ^testing.T) {
	frame: [256]u8
	at := 0
	frame[at] = 0x02
	at += 1
	at, _ = put_varint(frame[:], at, 1000)
	at, _ = put_varint(frame[:], at, 0)
	at, _ = put_varint(frame[:], at, 70)
	at, _ = put_varint(frame[:], at, 0)
	for _ in 0 ..< 70 {
		at, _ = put_varint(frame[:], at, 0)
		at, _ = put_varint(frame[:], at, 0)
	}
	p, ok := parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.ack_n, 65)
	testing.expect_value(t, p.ack_largest, 1000)
}

@(test)
stream_pool_blocks_follow_buffered_bytes :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	windows := Stream_Windows {
		send      = 4096,
		recv      = 4096,
		send_pool = 4096,
		recv_pool = 4096,
		allocator = context.allocator,
	}
	testing.expect_value(t, pool_setup(c, windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	p := &c.streams
	testing.expect(t, p.block == POOL_BLOCK && p.quota[.Recv] == 5 && p.slots[.Recv] == 5)

	// Out-of-order bytes take only the blocks they touch, at any base offset.
	a := &c.bufs[3]
	a.used = true
	a.recv_base = 900
	testing.expect_value(t, win_missing(c, a, .Recv, 1000, 3000), 3)
	testing.expect(t, win_reserve(c, a, .Recv, 1000, 3000) && p.held[.Recv] == 3)
	data: [2000]u8
	for &v, i in data {v = u8(i * 7)}
	win_write(c, a, .Recv, 1000, data[:])
	testing.expect_value(t, win_set(c, a, .Recv, PRESENT, 1000, 2000, true), 2000)
	testing.expect_value(t, win_set(c, a, .Recv, PRESENT, 1000, 2000, true), 0)
	testing.expect_value(t, win_run(c, a, .Recv, PRESENT, 900, 4096, false), 100)
	testing.expect_value(t, win_run(c, a, .Recv, PRESENT, 1000, 3996, true), 2000)
	testing.expect(t, win_bit(c, a, .Recv, PRESENT, 2999) && !win_bit(c, a, .Recv, PRESENT, 3000))
	got: [2000]u8
	win_read(c, a, .Recv, 1000, got[:])
	testing.expect(t, got == data)

	// Moving the base returns whole blocks; the survivors keep their bytes.
	win_advance(c, a, .Recv, 2100)
	a.recv_base = 2100
	testing.expect_value(t, p.held[.Recv], 1)
	win_read(c, a, .Recv, 2100, got[:900])
	testing.expect(t, got[0] == data[1100] && got[899] == data[1999])
	// The window reaches base + 4096 and wraps around the ring.
	testing.expect(t, win_reserve(c, a, .Recv, 2100, 2100 + 4096) && p.held[.Recv] == 5)
	testing.expect_value(t, win_missing(c, a, .Recv, 2100, 2100 + 4096), 0)

	// The pool is shared: a second record finds it empty until the first lets go.
	b := &c.bufs[4]
	b.used = true
	testing.expect_value(t, win_missing(c, b, .Recv, 0, 10), 1)
	testing.expect(t, !win_reserve(c, b, .Recv, 0, 10) && pool_room(c, .Recv) == 0)
	// Receive blocks do not come out of the send quota.
	testing.expect(t, win_reserve(c, b, .Send, 0, 10) && p.held[.Send] == 1)
	win_clear(c, a, .Recv)
	testing.expect(t, p.held[.Recv] == 0 && win_reserve(c, b, .Recv, 0, 10))
	// A returned block comes back zeroed, bitmaps included.
	testing.expect(t, !win_bit(c, b, .Recv, PRESENT, 5))
	win_read(c, b, .Recv, 0, got[:10])
	for v in got[:10] {testing.expect_value(t, v, u8(0))}
}

@(test)
stream_pool_acknowledgment_and_retry_bits_stay_disjoint :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	p := &c.streams
	testing.expect(t, p.block == SMALL_BLOCK && p.window[.Send] == CONNECTION_STREAM_BYTES && p.quota[.Send] == CONNECTION_STREAMS * SMALL_SLOTS)
	b := &c.bufs[0]
	b.used = true
	b.send_base = 1000
	b.n = 256
	testing.expect(t, win_reserve(c, b, .Send, 1000, 1256))
	win_retry(c, b, 1100, 50)
	testing.expect(t, b.retry_pending)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1000, 256, false), 100)
	// Acknowledging clears the retry mark, and an acknowledged byte is not marked again.
	testing.expect_value(t, send_ack(c, b, 1090, 30), 30)
	testing.expect_value(t, send_ack(c, b, 1090, 40), 10)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1000, 256, false), 130)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1130, 126, true), 20)
	win_retry(c, b, 1000, 256)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1000, 256, true), 90)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1090, 166, false), 40)
	// Compaction releases the acknowledged prefix and an idle stream holds nothing.
	testing.expect_value(t, send_ack(c, b, 1000, 256), 216)
	testing.expect(t, b.n == 0 && b.send_base == 1256 && p.held[.Send] == 0)
	// Every record can hold a full default window in both directions at once.
	for &r in c.bufs {
		r = {
			used      = true,
			send_base = 77,
			recv_base = 131,
		}
		testing.expect(t, win_reserve(c, &r, .Send, 77, 77 + CONNECTION_STREAM_BYTES))
		testing.expect(t, win_reserve(c, &r, .Recv, 131, 131 + CONNECTION_STREAM_BYTES))
	}
	pool_reset(c)
	testing.expect(t, p.held[.Send] == 0 && p.held[.Recv] == 0)
}

// Data past a known final size, or a changed final size, closes the
// connection with FINAL_SIZE_ERROR (RFC 9000 section 4.5); STREAM on a stream
// this endpoint only sends on, with STREAM_STATE_ERROR (section 19.8).
@(test)
receive_stream_fails_final_size_and_state_violations :: proc(t: ^testing.T) {
	data := [5]u8{1, 2, 3, 4, 5}
	for reset in ([2]bool{false, true}) {
		c := new(Connection)
		defer free(c)
		cid_fixture(c)
		pool_small(c, context.allocator)
		defer pool_release(c)
		c.recv_streams = {4, 4}
		b, _, e := peer_record(c, 1)
		testing.expect_value(t, e, Connection_Error.None)
		b.recv_fin = !reset
		b.recv_reset = reset
		b.recv_final = 3
		testing.expect_value(t, receive_stream(c, {stream_id = 1, stream_data = data[:]}), Connection_Error.Protocol)
		testing.expect_value(t, c.phase, Connection_Phase.Failed)
		testing.expect_value(t, c.fail_code, u64(0x6))
	}
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	// The fixture is a client: 2 is its own unidirectional stream.
	_, oe := open_local(c, 2)
	testing.expect_value(t, oe, Connection_Error.None)
	testing.expect_value(t, receive_stream(c, {stream_id = 2, stream_data = data[:]}), Connection_Error.Protocol)
	testing.expect_value(t, c.fail_code, u64(0x5))
	// A stream of this endpoint it has not opened yet.
	d := new(Connection)
	defer free(d)
	cid_fixture(d)
	pool_small(d, context.allocator)
	defer pool_release(d)
	testing.expect_value(t, receive_stream(d, {stream_id = 4, stream_data = data[:]}), Connection_Error.Protocol)
	testing.expect_value(t, d.fail_code, u64(0x5))
}

// RFC 9000 sections 19.11 and 19.14: a MAX_STREAMS or STREAMS_BLOCKED value
// above 2^60 cannot name a stream and is a frame encoding error. 2^60 itself
// is the largest valid one.
@(test)
parse_rejects_stream_counts_past_2_60 :: proc(t: ^testing.T) {
	for kind in ([]u8{0x12, 0x13, 0x16, 0x17}) {
		frame: [16]u8
		frame[0] = kind
		n, ok := put_varint(frame[:], 1, u64(1) << 60)
		testing.expect(t, ok)
		_, pok := parse_frames(frame[:n])
		testing.expect(t, pok, "2^60 is a valid stream count")
		n, ok = put_varint(frame[:], 1, u64(1) << 60 + 1)
		testing.expect(t, ok)
		_, pok = parse_frames(frame[:n])
		testing.expect(t, !pok, "a stream count past 2^60")
	}
}

// STREAM_DATA_BLOCKED keeps the stream it names, so the connection can check
// that stream's state (RFC 9000 section 19.13). DATA_BLOCKED and
// STREAMS_BLOCKED are advisory and only elicit an acknowledgment.
@(test)
parse_keeps_the_stream_of_stream_data_blocked :: proc(t: ^testing.T) {
	p, ok := parse_frames([]u8{0x15, 0x04, 0x0a, 0x15, 0x09, 0x00, 0x14, 0x05, 0x16, 0x02})
	testing.expect(t, ok)
	testing.expect(t, p.control_eliciting)
	testing.expect_value(t, p.data_blocked_n, 2)
	testing.expect_value(t, p.data_blocked[0], u64(4))
	testing.expect_value(t, p.data_blocked[1], u64(9))
	testing.expect(t, p.data_blocked_frame)
	testing.expect(t, p.streams_blocked_frame)
	_, ok = parse_frames([]u8{0x15, 0x04})
	testing.expect(t, !ok, "STREAM_DATA_BLOCKED without its limit")
}

// RFC 9000 section 19.3.1: ACK ranges are computed downward from the largest
// acknowledged; a range or gap that would make a packet number negative is
// FRAME_ENCODING_ERROR, as is a frame that ends inside a field.
@(test)
parse_rejects_bad_ack_ranges_and_truncation :: proc(t: ^testing.T) {
	// Largest 10, delay 0, one more range, first range 2: [8, 10]; gap 1,
	// range 3: [2, 5].
	valid := []u8{0x02, 10, 0, 1, 2, 1, 3}
	p, ok := parse_frames(valid)
	testing.expect(t, ok && p.ack)
	testing.expect_value(t, p.ack_n, 2)
	testing.expect_value(t, p.ack_ranges[0], [2]u64{8, 10})
	testing.expect_value(t, p.ack_ranges[1], [2]u64{2, 5})
	for i in 1 ..< len(valid) {
		_, ok = parse_frames(valid[:i])
		testing.expect(t, !ok, "an ACK frame cut inside a field")
	}
	// The gap reaches packet 0 exactly, with a range of one packet.
	p, ok = parse_frames([]u8{0x02, 10, 0, 1, 2, 6, 0})
	testing.expect(t, ok)
	testing.expect_value(t, p.ack_ranges[1], [2]u64{0, 0})
	cases := [?][]u8 {
		{0x02, 5, 0, 0, 6}, // first range past the largest
		{0x02, 10, 0, 1, 2, 7, 0}, // gap below packet 0
		{0x02, 10, 0, 1, 2, 1, 6}, // range below packet 0
		{0x02, 1, 0, 1, 0, 0, 0}, // no room for any gap under packet 1
	}
	for c in cases {
		_, ok = parse_frames(c)
		testing.expect(t, !ok, "an ACK range below packet 0")
	}
	// ACK_ECN carries three counts after the ranges; each must be present.
	ecn := []u8{0x03, 10, 0, 0, 2, 1, 2, 3}
	p, ok = parse_frames(ecn)
	testing.expect(t, ok && p.ack_ecn)
	testing.expect_value(t, p.ecn_counts, ECN_Counts{ect0 = 1, ect1 = 2, ce = 3})
	for i in 5 ..< len(ecn) {
		_, ok = parse_frames(ecn[:i])
		testing.expect(t, !ok, "an ACK_ECN frame without all three counts")
	}
}

// RFC 9000 section 13.3: a lost BLOCKED frame is sent again only while the
// limit it reported still holds; once the peer raised it there is nothing
// to report.
@(test)
lost_blocked_frames_are_due_only_while_the_limit_holds :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.role = .Client
	c.model.max_data = 1000
	c.data_blocked = true
	c.data_blocked_at = 1000
	mark_retry(c, {data_blocked = true})
	testing.expect(t, c.data_blocked_dirty)
	c.data_blocked_dirty = false
	c.model.max_data = 2000
	mark_retry(c, {data_blocked = true})
	testing.expect(t, !c.data_blocked_dirty)

	c.peer_bidi_streams = 2
	c.streams_blocked[0] = true
	c.streams_blocked_at[0] = streams_limit(c, 0)
	testing.expect_value(t, c.streams_blocked_at[0], u64(2))
	mark_retry(c, {streams_blocked = {true, false}})
	testing.expect(t, c.streams_blocked_dirty == [2]bool{true, false})
	c.streams_blocked_dirty = {}
	c.peer_bidi_streams = 3
	mark_retry(c, {streams_blocked = {true, false}})
	testing.expect(t, c.streams_blocked_dirty == [2]bool{})

	buf, oe := open_local(c, 0)
	testing.expect_value(t, oe, Connection_Error.None)
	if buf == nil {
		return
	}
	buf.send_limit = 600
	buf.blocked = true
	buf.blocked_at = stream_send_limit(c, buf)
	testing.expect_value(t, buf.blocked_at, u64(600))
	mark_retry(c, {id = 0, stream_blocked = true})
	testing.expect(t, buf.blocked_dirty)
	buf.blocked_dirty = false
	buf.send_limit = 900
	mark_retry(c, {id = 0, stream_blocked = true})
	testing.expect(t, !buf.blocked_dirty)
	// A packet that carried a BLOCKED frame and MAX_DATA still resends MAX_DATA.
	mark_retry(c, {data_blocked = true, max_data = true})
	testing.expect(t, c.max_data_dirty && !c.data_blocked_dirty)
}

// The journal takes the lowest free entry, counts the entries in use, and
// its walks end at the last entry in use; a full journal refuses.
@(test)
journal_keeps_its_entries_low_and_counted :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)

	for pn in 0 ..< 3 {
		testing.expect(t, record_tx(c, {pn = u64(pn)}))
	}

	testing.expect_value(t, c.tx_end, 3)
	journal_drop(c, &c.tx[1])
	journal_drop(c, &c.tx[2])
	journal_trim(c)
	testing.expect_value(t, c.tx_end, 1)
	testing.expect_value(t, c.tx_used, 1)
	testing.expect_value(t, journal_free(c), TX_FRAMES - 1)

	for pn in 3 ..< u64(TX_FRAMES + 2) {
		_ = record_tx(c, {pn = pn})
	}

	testing.expect_value(t, c.tx_used, TX_FRAMES)
	testing.expect_value(t, c.tx_end, TX_FRAMES)
	testing.expect(t, !record_tx(c, {pn = 99}))
	journal_clear(c)
	testing.expect(t, c.tx_end == 0 && c.tx_used == 0 && len(journal(c)) == 0)
}

// A probe timeout sends again every frame of the oldest packet, which may
// carry several streams' frames, and nothing of later packets.
@(test)
retry_oldest_marks_every_frame_of_the_oldest_packet :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.role = .Client
	c.model.max_data = 1000
	c.data_blocked = true
	c.data_blocked_at = 1000
	c.peer_bidi_streams = 2
	c.streams_blocked[0] = true
	c.streams_blocked_at[0] = streams_limit(c, 0)
	// Packets are numbered in the order they are sent, but the journal
	// reuses its lowest free entry: the oldest packet is not the first entry.
	testing.expect(t, record_tx(c, {pn = 3}))
	testing.expect(t, record_tx(c, {pn = 5, data_blocked = true}))
	testing.expect(t, record_tx(c, {pn = 5, streams_blocked = {true, false}}))
	journal_drop(c, &c.tx[0])
	journal_trim(c)
	testing.expect(t, record_tx(c, {pn = 9, done = true}))
	testing.expect_value(t, c.tx[0].pn, 9)
	c.done_sent = true

	retry_oldest(c)
	testing.expect(t, c.data_blocked_dirty, "the first frame was not marked")
	testing.expect(t, c.streams_blocked_dirty[0], "the second frame was not marked")
	testing.expect(t, c.done_sent, "a later packet was marked")
}

// RFC 9000 section 12.4 puts no limit on how many frames of one kind a packet
// carries. Frames past a full list stay in the payload, and the walk reads
// every one of them in order.
@(test)
parse_accepts_more_frames_than_one_list_holds :: proc(t: ^testing.T) {
	frame: [2048]u8
	at := 0
	ok: bool
	for i in 0 ..< 100 {
		at, ok = encode_stream(frame[:], at, 4, u64(i), []u8{u8(i)}, false)
		testing.expect(t, ok)
		if i < 40 {
			frame[at] = 0x11
			at, _ = put_varint(frame[:], at + 1, 0)
			at, _ = put_varint(frame[:], at, u64(1000 + i))
		}
		if i < 33 {
			at, ok = encode_crypto(frame[:], at, u64(i), []u8{u8(i)})
			testing.expect(t, ok)
			at, ok = encode_reset(frame[:], at, u64(4 * i), u64(i), u64(i))
			testing.expect(t, ok)
			frame[at] = 0x05
			at, _ = put_varint(frame[:], at + 1, u64(4 * i))
			at, _ = put_varint(frame[:], at, u64(i))
			frame[at] = 0x15
			at, _ = put_varint(frame[:], at + 1, u64(4 * i))
			at, _ = put_varint(frame[:], at, u64(i))
		}
		if i < 17 {
			frame[at] = 0x19
			at, _ = put_varint(frame[:], at + 1, u64(i))
			frame[at] = 0x1a if i % 2 == 0 else 0x1b
			for b in 0 ..< 8 {
				frame[at + 1 + b] = u8(i)
			}
			at += 9
			frame[at] = 0x18
			at, _ = put_varint(frame[:], at + 1, u64(i))
			at, _ = put_varint(frame[:], at, 0)
			frame[at] = 8
			for b in 0 ..< 8 + 16 {
				frame[at + 1 + b] = u8(i)
			}
			at += 1 + 8 + 16
		}
	}
	p: Parsed
	p, ok = parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.stream_n, len(p.streams))
	testing.expect_value(t, p.credit_n, len(p.credits))
	testing.expect_value(t, p.retire_id_n, len(p.retire_ids))

	n := 0
	streams := Parsed_Walk {
		chunk = &p,
	}
	for f in walk_streams(&streams) {
		testing.expect(t, f.id == 4 && f.offset == u64(n) && len(f.data) == 1 && f.data[0] == u8(n))
		n += 1
	}
	testing.expect_value(t, n, 100)
	n = 0
	credits := Parsed_Walk {
		chunk = &p,
	}
	for f in walk_credits(&credits) {
		testing.expect_value(t, f.value, u64(1000 + n))
		n += 1
	}
	testing.expect_value(t, n, 40)
	n = 0
	cryptos := Parsed_Walk {
		chunk = &p,
	}
	for f in walk_cryptos(&cryptos) {
		testing.expect(t, f.off == u64(n) && f.data[0] == u8(n))
		n += 1
	}
	testing.expect_value(t, n, 33)
	n = 0
	resets := Parsed_Walk {
		chunk = &p,
	}
	for f in walk_resets(&resets) {
		testing.expect(t, f.id == u64(4 * n) && f.final == u64(n) && f.error == u64(n))
		n += 1
	}
	testing.expect_value(t, n, 33)
	n = 0
	stops := Parsed_Walk {
		chunk = &p,
	}
	for f in walk_stops(&stops) {
		testing.expect(t, f.id == u64(4 * n) && f.error == u64(n))
		n += 1
	}
	testing.expect_value(t, n, 33)
	n = 0
	blocked := Parsed_Walk {
		chunk = &p,
	}
	for id in walk_data_blocked(&blocked) {
		testing.expect_value(t, id, u64(4 * n))
		n += 1
	}
	testing.expect_value(t, n, 33)
	n = 0
	retires := Parsed_Walk {
		chunk = &p,
	}
	for sequence in walk_retire_ids(&retires) {
		testing.expect_value(t, sequence, u64(n))
		n += 1
	}
	testing.expect_value(t, n, 17)
	n = 0
	paths := Parsed_Walk {
		chunk = &p,
	}
	for f in walk_paths(&paths) {
		testing.expect(t, f.response == (n % 2 == 1) && f.token[7] == u8(n))
		n += 1
	}
	testing.expect_value(t, n, 17)
	n = 0
	ids := Parsed_Walk {
		chunk = &p,
	}
	for f in walk_new_ids(&ids) {
		testing.expect(t, f.sequence == u64(n) && len(f.id) == 8 && f.id[0] == u8(n) && f.token[15] == u8(n))
		n += 1
	}
	testing.expect_value(t, n, 17)

	// A frame with a real encoding error past a full list still fails the
	// whole payload.
	frame[at] = 0x11
	_, ok = parse_frames(frame[:at + 1])
	testing.expect(t, !ok)
}

// Every frame a 1-RTT packet may carry, encoded whole, parses; each proper
// prefix of it is a frame cut short, a FRAME_ENCODING_ERROR (RFC 9000
// section 12.4). Each encoding names its length, so no prefix is a frame.
@(test)
parse_frames_rejects_every_truncation_and_bad_field :: proc(t: ^testing.T) {
	cid_frame: [1 + 1 + 1 + 1 + 8 + 16]u8
	cid_frame[0] = 0x18
	cid_frame[1] = 1
	cid_frame[2] = 0
	cid_frame[3] = 8
	for i in 4 ..< len(cid_frame) {
		cid_frame[i] = u8(i)
	}
	frames := [?][]u8 {
		{0x01},
		{0x02, 0x0a, 0x00, 0x01, 0x00, 0x01, 0x02},
		{0x03, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03},
		{0x04, 0x04, 0x01, 0x02},
		{0x05, 0x04, 0x01},
		{0x06, 0x00, 0x02, 0xaa, 0xbb},
		{0x07, 0x02, 0xaa, 0xbb},
		{0x0e, 0x04, 0x01, 0x02, 0xaa, 0xbb},
		{0x0f, 0x04, 0x01, 0x02, 0xaa, 0xbb},
		{0x0a, 0x04, 0x02, 0xaa, 0xbb},
		{0x10, 0x44, 0x00},
		{0x11, 0x04, 0x44, 0x00},
		{0x12, 0x05},
		{0x13, 0x05},
		{0x14, 0x05},
		{0x15, 0x04, 0x05},
		{0x16, 0x05},
		{0x17, 0x05},
		cid_frame[:],
		{0x19, 0x01},
		{0x1a, 1, 2, 3, 4, 5, 6, 7, 8},
		{0x1b, 1, 2, 3, 4, 5, 6, 7, 8},
		{0x1c, 0x01, 0x00, 0x02, 'h', 'i'},
		{0x1d, 0x01, 0x02, 'h', 'i'},
		{0x1e},
	}
	for frame in frames {
		_, ok := parse_frames(frame)
		testing.expectf(t, ok, "frame %x whole", frame)
		for n in 1 ..< len(frame) {
			_, ok = parse_frames(frame[:n])
			testing.expectf(t, !ok, "frame %x cut at %d", frame, n)
		}
	}

	bad := [?][]u8 {
		// ACK: a first range larger than the largest acknowledged.
		{0x02, 0x05, 0x00, 0x00, 0x06},
		// ACK: a gap below packet number 0.
		{0x02, 0x05, 0x00, 0x01, 0x04, 0x00, 0x00},
		// ACK: a range below packet number 0.
		{0x02, 0x05, 0x00, 0x01, 0x00, 0x00, 0x04},
		// Frame types this endpoint does not know, and a two-byte encoding of
		// PING (frame types are minimally encoded).
		{0x1f},
		{0x21},
		{0x40, 0x01},
		// STREAM data past the end of the packet.
		{0x0e, 0x04, 0x00, 0x05, 0xaa},
		// CRYPTO data past the end of the packet.
		{0x06, 0x00, 0x03, 0xaa},
		// NEW_CONNECTION_ID with a 21-byte connection ID, and with Retire Prior
		// To past its Sequence Number.
		{0x18, 0x01, 0x00, 21},
		{0x18, 0x01, 0x02, 0x01, 0xaa},
		// MAX_STREAMS above 2^60.
		{0x12, 0xd0, 0, 0, 0, 0, 0, 0, 1},
		{0x13, 0xd0, 0, 0, 0, 0, 0, 0, 1},
		// A close reason past the end of the packet.
		{0x1c, 0x01, 0x00, 0x03, 'h', 'i'},
	}
	for frame in bad {
		_, ok := parse_frames(frame)
		testing.expectf(t, !ok, "frame %x", frame)
	}
	p, ok := parse_frames([]u8{0x12, 0xd0, 0, 0, 0, 0, 0, 0, 0})
	testing.expect(t, ok && p.max_streams_bidi && p.max_streams_bidi_value == u64(1) << 60)
}

// DATA_BLOCKED, STREAM_DATA_BLOCKED and STREAMS_BLOCKED are advisory: they
// parse, change nothing, and make the packet ack-eliciting.
@(test)
parse_accepts_and_ignores_blocked_frames :: proc(t: ^testing.T) {
	for frame in ([?][]u8{{0x14, 0x05}, {0x15, 0x04, 0x05}, {0x16, 0x05}, {0x17, 0x05}}) {
		p, ok := parse_frames(frame)
		testing.expect(t, ok)
		testing.expect(t, p.control_eliciting)
		testing.expect(t, !p.max_data && !p.max_stream_data && !p.max_streams_bidi && !p.max_streams_uni)
	}
}

// send_acknowledged reports a stream's acknowledged prefix and FIN, and says
// when the connection holds no record of the stream to tell from.
@(test)
send_acknowledged_reports_the_acknowledged_prefix_and_fin :: proc(t: ^testing.T) {
	c: Connection
	acknowledged, known := send_acknowledged(&c, 4)
	testing.expect(t, !acknowledged && !known, "a stream without a record is unknown")

	new_record(&c, 4)^ = {
		used = true,
		id   = 4,
		n    = 30,
	}
	acknowledged, known = send_acknowledged(&c, 4)
	testing.expect(t, !acknowledged && known, "nothing acknowledged yet")

	c.bufs[0].send_base = 1
	acknowledged, known = send_acknowledged(&c, 4)
	testing.expect(t, acknowledged && known, "the first octet was acknowledged")

	c.bufs[0].send_base = 0
	c.bufs[0].fin_acked = true
	acknowledged, known = send_acknowledged(&c, 4)
	testing.expect(t, acknowledged && known, "the FIN was acknowledged")

	acknowledged, known = send_acknowledged(&c, 8)
	testing.expect(t, !acknowledged && !known, "another stream is unknown")
}

// Fixed seed, bounded rounds: packet payloads of one to six frames chosen
// from every frame type parse_frames reads (ACK from encode_ack, the rest
// written as literal bytes), then flipped, overwritten, truncated and noise
// copies. The parser must return false, or counts within their arrays, the
// payload it was given and data slices inside it; the unmutated seed must
// parse.
@(test)
parse_frames_survives_mutated_and_random_payloads :: proc(t: ^testing.T) {
	state := u64(0x2545f4914f6cdd1d)
	accepted := 0
	frames := [?][]u8 {
		{0x00},
		{0x01},
		{0x04, 4, 0, 10},
		{0x05, 4, 0},
		{0x06, 0, 3, 1, 2, 3},
		{0x07, 3, 1, 2, 3},
		{0x08, 4, 7, 7},
		{0x0f, 4, 2, 2, 9, 9},
		{0x0a, 8, 1, 2},
		{0x10, 20},
		{0x11, 4, 20},
		{0x12, 5},
		{0x13, 5},
		{0x14, 50},
		{0x15, 4, 50},
		{0x16, 5},
		{0x17, 5},
		{0x18, 1, 0, 4, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		{0x19, 1},
		{0x1a, 1, 2, 3, 4, 5, 6, 7, 8},
		{0x1b, 1, 2, 3, 4, 5, 6, 7, 8},
		{0x1c, 0, 0, 0},
		{0x1d, 0, 0},
		{0x1e},
	}
	for _ in 0 ..< FUZZ_ROUNDS {
		storage: [256]u8
		at := 0
		for _ in 0 ..< 1 + fuzz_next(&state) % 6 {
			choice := fuzz_next(&state) % (len(frames) + 1)
			if choice == len(frames) {
				written, ok := encode_ack(storage[at:], 0, 100 + fuzz_next(&state) % 100, 90, ack_delay_field(i64(fuzz_next(&state) % 20) * MICROS))
				testing.expect(t, ok)
				at += written
			} else {
				at += copy(storage[at:], frames[choice])
			}
		}
		input, mutated := fuzz_mutate_bytes(&state, storage[:at])
		parsed, ok := parse_frames(input)
		if !mutated && at > 0 do testing.expect(t, ok)
		if !ok do continue
		accepted += 1
		testing.expect(t, raw_data(parsed.payload) == raw_data(input) && len(parsed.payload) == len(input))
		testing.expect(t, parsed.new_id_n <= len(parsed.new_ids))
		testing.expect(t, parsed.retire_id_n <= len(parsed.retire_ids))
		testing.expect(t, parsed.path_n <= len(parsed.paths))
		testing.expect(t, parsed.stream_n <= len(parsed.streams))
		testing.expect(t, parsed.credit_n <= len(parsed.credits))
		testing.expect(t, parsed.crypto_n <= len(parsed.cryptos))
		testing.expect(t, parsed.reset_n <= len(parsed.resets))
		testing.expect(t, parsed.stop_n <= len(parsed.stops))
		testing.expect(t, parsed.data_blocked_n <= len(parsed.data_blocked))
		testing.expect(t, parsed.ack_n <= len(parsed.ack_ranges))
		for i in 0 ..< parsed.new_id_n do testing.expect(t, fuzz_inside(parsed.new_ids[i].id, input))
		for i in 0 ..< parsed.stream_n do testing.expect(t, fuzz_inside(parsed.streams[i].data, input))
		for i in 0 ..< parsed.crypto_n do testing.expect(t, fuzz_inside(parsed.cryptos[i].data, input))
		testing.expect(t, fuzz_inside(parsed.crypto_data, input))
		testing.expect(t, fuzz_inside(parsed.stream_data, input))
		for rest in parsed.rest do testing.expect(t, rest >= 0 && rest <= len(input))
	}
	log.infof("parse_frames: %d of %d rounds accepted", accepted, FUZZ_ROUNDS)
}

// The set holds the packet numbers added, nearby and far apart, and no other.
@(test)
packet_set_holds_what_was_added :: proc(t: ^testing.T) {
	set: Packet_Set
	numbers := [?]u64{0, 1, 2, 63, 64, 1000, 1 << 40, (1 << 62) - 1}

	for pn in numbers {
		packet_set_add(&set, pn)
	}

	packet_set_add(&set, 2)

	for pn in numbers {
		testing.expectf(t, packet_set_has(&set, pn), "%d is held", pn)
	}

	testing.expect(t, !packet_set_has(&set, 3), "3 is not")
	testing.expect(t, !packet_set_has(&set, 65), "65 is not")
}

// readable_ids lists, in ascending order, the records with bytes, an end or
// a reset to read, as next_readable gives them one at a time.
@(test)
readable_ids_lists_what_next_readable_gives :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	ids := [?]u64{40, 4, 9, 0, 13, 22}

	for id in ids {
		_ = new_record(c, id)
	}

	find_buf(c, 40).recv_n = 3
	find_buf(c, 4).recv_fin = true
	find_buf(c, 13).recv_reset = true
	find_buf(c, 0).recv_n = 1

	dst: [CONNECTION_STREAMS]u64
	listed := readable_ids(c, dst[:])
	testing.expect(t, len(listed) == 4, "four readable")

	after: Maybe(u64)
	for id in listed {
		next, ok := next_readable(c, after)
		testing.expect(t, ok && next == id, "in next_readable's order")
		testing.expect(t, stream_readable(c, id), "readable")
		after = id
	}

	testing.expect(t, !stream_readable(c, 9) && !stream_readable(c, 7), "9 and 7 are not")
	release_record(c, find_buf(c, 4))
	testing.expect(t, find_buf(c, 4) == nil && find_buf(c, 40) != nil, "4 released")
}

// bit_bytes walks a bit range in pieces: a word from the range's first byte
// wherever eight bytes fit in the bitmap, whatever the alignment, else a byte,
// each with the mask of the range's bits in it.
@(test)
bit_bytes_masks_each_touched_piece :: proc(t: ^testing.T) {
	Want :: struct {
		k:     int,
		mask:  u64,
		width: int,
	}

	cases := [?]struct {
		at, count, size: int,
		want:            []Want,
	} {
		{0, 0, 32, {}},
		{0, 8, 32, {{0, 0xff, 8}}},
		{3, 2, 32, {{0, 0x18, 8}}},
		{5, 12, 32, {{0, 0x1ffe0, 8}}},
		{16, 9, 32, {{2, 0x1ff, 8}}},
		{8, 64, 32, {{1, max(u64), 8}}},
		{4, 140, 32, {{0, max(u64) &~ 0xf, 8}, {8, max(u64), 8}, {16, 0xffff, 8}}},
		// Near the bitmap's end a word would not fit: bytes.
		{5, 12, 3, {{0, 0xe0, 1}, {1, 0xff, 1}, {2, 0x01, 1}}},
		{60, 20, 10, {{7, 0xf0, 1}, {8, 0xff, 1}, {9, 0xff, 1}}},
		{4, 70, 10, {{0, max(u64) &~ 0xf, 8}, {8, 0xff, 1}, {9, 0x03, 1}}},
	}

	for c in cases {
		span := bit_bytes(c.at, c.count, c.size)
		got := 0

		for k, mask, width in bit_bytes_next(&span) {
			ok := got < len(c.want) && c.want[got] == {k, mask, width}
			testing.expectf(t, ok, "[%d, +%d) step %d: %d %x %d", c.at, c.count, got, k, mask, width)
			got += 1
		}

		testing.expect_value(t, got, len(c.want))
	}
}

// Random marks of received bytes, and acknowledgments and retries of sent
// ones, over windows that span blocks agree, bit for bit and in the counts
// they return, with a model of one bool per byte.
@(test)
window_bitmaps_agree_with_a_byte_model :: proc(t: ^testing.T) {
	SPAN :: CONNECTION_STREAM_BYTES
	BASE :: 999

	c := new(Connection)
	defer free(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	b := new_record(c, 0)
	b.send_base = BASE
	b.recv_base = BASE
	b.n = SPAN
	testing.expect(t, win_reserve(c, b, .Send, BASE, BASE + SPAN))
	testing.expect(t, win_reserve(c, b, .Recv, BASE, BASE + SPAN))
	present, acked, retry: [SPAN]bool
	state := rand.create(9114)
	context.random_generator = rand.default_random_generator(&state)

	for _ in 0 ..< 4000 {
		at := rand.int_max(SPAN)
		n := rand.int_max(SPAN - at + 1)
		off := u64(BASE + at)

		switch rand.int_max(4) {
		case 0, 1:
			value := rand.int_max(2) == 0
			want := 0

			for i in at ..< at + n {
				if present[i] != value {
					present[i] = value
					want += 1
				}
			}

			testing.expect_value(t, win_set(c, b, .Recv, PRESENT, off, n, value), want)
		case 2:
			want := 0

			for i in at ..< at + n {
				if !acked[i] {
					acked[i] = true
					retry[i] = false
					want += 1
				}
			}

			testing.expect_value(t, win_ack(c, b, off, n), want)
		case 3:
			for i in at ..< at + n {
				retry[i] = retry[i] || !acked[i]
			}

			win_retry(c, b, off, n)
		}
	}

	// win_run counts the leading bits equal to value.
	for _ in 0 ..< 2000 {
		at := rand.int_max(SPAN)
		n := rand.int_max(SPAN - at + 1)
		value := rand.int_max(2) == 0
		want := 0

		for want < n && present[at + want] == value {
			want += 1
		}

		got := win_run(c, b, .Recv, PRESENT, u64(BASE + at), n, value)
		testing.expectf(t, got == want, "run [%d, +%d) of %v: %d, not %d", at, n, value, got, want)
	}

	for i in 0 ..< SPAN {
		off := u64(BASE + i)
		testing.expect_value(t, win_bit(c, b, .Recv, PRESENT, off), present[i])
		testing.expect_value(t, win_bit(c, b, .Send, .Acked, off), acked[i])
		testing.expect_value(t, win_bit(c, b, .Send, .Retry, off), retry[i])
	}
}

// A record counts the blocks its rings hold through reserve, advance and
// clear, and the pool's count agrees.
@(test)
record_counts_the_blocks_it_holds :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	b := new_record(c, 0)
	testing.expect(t, win_reserve(c, b, .Send, 0, CONNECTION_STREAM_BYTES))
	testing.expect(t, win_reserve(c, b, .Recv, 0, 1))
	testing.expect_value(t, b.held[.Send], CONNECTION_STREAM_BYTES / SMALL_BLOCK)
	testing.expect_value(t, b.held[.Recv], 1)
	win_advance(c, b, .Send, SMALL_BLOCK)
	testing.expect_value(t, b.held[.Send], CONNECTION_STREAM_BYTES / SMALL_BLOCK - 1)
	testing.expect_value(t, c.streams.held[.Send], b.held[.Send])
	win_clear(c, b, .Send)
	win_clear(c, b, .Recv)
	testing.expect(t, b.held == {} && c.streams.held[.Send] == 0 && c.streams.held[.Recv] == 0)
	release_record(c, b)
}

// A walk reads the parsed payload in place and goes on past a full list:
// every frame of the kind comes out once, in order, and the parsed payload
// it started from is left as it was.
@(test)
parsed_walk_reads_past_a_full_list_in_place :: proc(t: ^testing.T) {
	FRAMES :: 40
	payload: [2 * FRAMES]u8

	for i in 0 ..< FRAMES {
		payload[2 * i] = 0x19
		payload[2 * i + 1] = u8(i)
	}

	parsed, ok := parse_frames(payload[:])
	testing.expect(t, ok && parsed.retire_id_n == len(parsed.retire_ids))
	listed := parsed.retire_id_n
	walk: Parsed_Walk = ---
	walk_start(&walk, &parsed)
	seen := 0

	for id in walk_retire_ids(&walk) {
		testing.expect_value(t, id, u64(seen))
		seen += 1
	}

	testing.expect_value(t, seen, FRAMES)
	testing.expect_value(t, parsed.retire_id_n, listed)
	testing.expect_value(t, parsed.retire_ids[0], u64(0))
}

// A STREAM frame written as its header and then its data in place is the
// frame encode_stream writes whole; a header with no room for its data is
// refused.
@(test)
encode_stream_header_leaves_room_for_the_data :: proc(t: ^testing.T) {
	data := [?]u8{1, 2, 3, 4, 5}
	whole: [64]u8
	n, ok := encode_stream(whole[:], 2, 8, 1000, data[:], true)
	testing.expect(t, ok)

	split: [64]u8
	at, hok := encode_stream_header(split[:], 2, 8, 1000, len(data), true)
	testing.expect(t, hok)
	copy(split[at:], data[:])
	testing.expect_value(t, at + len(data), n)
	testing.expect(t, string(split[:n]) == string(whole[:n]), "the same frame")

	short: [10]u8
	_, sok := encode_stream_header(short[:], 0, 8, 1000, 8, false)
	testing.expect(t, !sok, "no room for the data")
}

// A stream's send blocks are one run from the block its base is in: writes
// append, compaction frees from the base. win_missing counts what a range
// needs beyond that run without walking it (a test build checks it against
// the walk), through writes, compaction and a reset.
@(test)
send_blocks_are_one_run_from_the_base :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	windows := Stream_Windows {
		send      = 8 * POOL_BLOCK,
		recv      = 4096,
		send_pool = 8 * POOL_BLOCK,
		recv_pool = 4096,
		allocator = context.allocator,
	}
	testing.expect_value(t, pool_setup(c, windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	block := u64(POOL_BLOCK)
	b := &c.bufs[2]
	b.used = true
	b.send_base = 3 * block + 100

	testing.expect_value(t, win_missing(c, b, .Send, b.send_base, b.send_base + 2 * block), 3)
	testing.expect(t, win_reserve(c, b, .Send, b.send_base, b.send_base + 2 * block))
	testing.expect_value(t, b.held[.Send], 3)
	lo, hi := win_send_held(c, b)
	testing.expect(t, lo == 3 && hi == 6, "blocks 3, 4 and 5")

	// The next write needs only the blocks past the run.
	testing.expect_value(t, win_missing(c, b, .Send, b.send_base + block, b.send_base + 4 * block), 2)
	testing.expect(t, win_reserve(c, b, .Send, b.send_base + block, b.send_base + 4 * block))
	testing.expect_value(t, b.held[.Send], 5)

	// Compaction frees the run's first blocks; the run starts at the new base.
	to := b.send_base + 2 * block
	win_advance(c, b, .Send, to)
	b.send_base = to
	testing.expect_value(t, b.held[.Send], 3)
	lo, hi = win_send_held(c, b)
	testing.expect(t, lo == 5 && hi == 8, "blocks 5, 6 and 7")
	testing.expect_value(t, win_missing(c, b, .Send, to, to + 3 * block), 1)

	win_clear(c, b, .Send)
	testing.expect_value(t, win_missing(c, b, .Send, to, to + block), 2)
}

// A packet the property test sent: up to three frames, of streams of its
// own choosing.
Ack_Model_Packet :: struct {
	pn:      u64,
	count:   int,
	streams: [3]int,
	offsets: [3]u64,
	sizes:   [3]int,
	// Acknowledged, or declared lost: either way gone from the journal.
	gone:    bool,
}

ACK_MODEL_STREAMS :: 3
ACK_MODEL_WINDOW :: 4096
ACK_MODEL_BYTES :: 1 << 15

// One stream of the model: one bool per byte ever written.
Ack_Model_Stream :: struct {
	written:      int,
	acked, retry: [ACK_MODEL_BYTES]bool,
	// The first byte not acknowledged: the frontier compaction keeps.
	base:         int,
}

// Random writes, sends (fresh bytes and retransmissions), acknowledgments
// and losses over three streams agree with a model of one bool per byte:
// the acknowledged frontier (send_base), the bitmaps above it, the count of
// bytes acknowledged out of order and the bytes marked for retry are what
// marking every acknowledgment bit by bit, as the bitmaps alone did, gives.
// ACKs carry random ranges, added in any order, overlapping, repeating
// packets acknowledged or lost before, and spanning retransmissions;
// acknowledge_tx checks its journal search against a full scan and send_ack
// its count against the bitmaps on every call (ODIN_TEST).
@(test)
acknowledgment_frontier_agrees_with_a_byte_model :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	windows := Stream_Windows {
		send      = ACK_MODEL_WINDOW,
		recv      = 256,
		send_pool = ACK_MODEL_STREAMS * ACK_MODEL_WINDOW,
		allocator = context.allocator,
	}
	testing.expect_value(t, pool_setup(c, windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	model := new([ACK_MODEL_STREAMS]Ack_Model_Stream)
	defer free(model)
	ids: [ACK_MODEL_STREAMS]u64

	for i in 0 ..< ACK_MODEL_STREAMS {
		ids[i] = u64(4 * i)
		testing.expect(t, new_record(c, ids[i]) != nil)
	}

	packets := make([dynamic]Ack_Model_Packet, 0, 4096)
	defer delete(packets)
	next_pn: u64 = 0
	state := rand.create(20261212)
	context.random_generator = rand.default_random_generator(&state)

	for step in 0 ..< 20000 {
		switch rand.int_max(10) {
		case 0, 1:
			// Write: the application hands a stream more bytes.
			s := rand.int_max(ACK_MODEL_STREAMS)
			b := find_buf(c, ids[s])
			k := min(1 + rand.int_max(3000), ACK_MODEL_WINDOW - b.n, ACK_MODEL_BYTES - model[s].written)

			if k > 0 && win_reserve(c, b, .Send, b.send_base + u64(b.n), b.send_base + u64(b.n + k)) {
				b.n += k
				model[s].written += k
			}
		case 2, 3, 4:
			// Send: a packet takes what streams have due, retries first, as
			// send_owned_stream does.
			if c.tx_used + 3 > len(c.tx) {
				continue
			}

			pkt := Ack_Model_Packet {
				pn = next_pn,
			}

			for s in 0 ..< ACK_MODEL_STREAMS {
				if rand.int_max(2) == 0 {
					continue
				}

				b := find_buf(c, ids[s])
				off, n, _, _, due := stream_next_frame(c, b)

				if !due || n == 0 {
					continue
				}

				n = min(n, 1 + rand.int_max(1400))
				offset := b.send_base + u64(off)
				testing.expect(t, record_tx(c, {pn = next_pn, id = b.id, offset = offset, n = u16(n)}))
				win_set(c, b, .Send, .Retry, offset, n, false)
				b.sent = max(b.sent, off + n)

				for i in int(offset) ..< int(offset) + n {
					model[s].retry[i] = false
				}

				pkt.streams[pkt.count] = s
				pkt.offsets[pkt.count] = offset
				pkt.sizes[pkt.count] = n
				pkt.count += 1
			}

			if pkt.count > 0 {
				append(&packets, pkt)
				next_pn += 1
			}
		case 5, 6, 7:
			// Acknowledge: random ranges over the packets sent so far, some
			// of them acknowledged or lost already.
			if next_pn == 0 {
				continue
			}

			parsed := Parsed {
				ack = true,
			}

			for _ in 0 ..< 1 + rand.int_max(6) {
				lo := u64(rand.int_max(int(next_pn)))
				hi := min(lo + u64(rand.int_max(8)), next_pn - 1)
				ack_range_add(&parsed, lo, hi)
			}

			acknowledge_tx(c, parsed)

			for &pkt in packets {
				if pkt.gone || !acked_number(parsed, pkt.pn) {
					continue
				}

				pkt.gone = true

				for f in 0 ..< pkt.count {
					m := &model[pkt.streams[f]]

					for i in int(pkt.offsets[f]) ..< int(pkt.offsets[f]) + pkt.sizes[f] {
						m.acked[i] = true
						m.retry[i] = false
					}
				}
			}
		case 8, 9:
			// Lose: one packet in flight is declared lost, as sync_tx does.
			alive := 0

			for pkt in packets {
				alive += 0 if pkt.gone else 1
			}

			if alive == 0 {
				continue
			}

			pick := rand.int_max(alive)

			for &pkt in packets {
				if pkt.gone {
					continue
				}

				if pick > 0 {
					pick -= 1
					continue
				}

				for &entry in journal(c) {
					if entry.active && entry.pn == pkt.pn {
						mark_retry(c, entry)
						journal_drop(c, &entry)
					}
				}

				journal_trim(c)
				pkt.gone = true

				for f in 0 ..< pkt.count {
					m := &model[pkt.streams[f]]

					for i in max(int(pkt.offsets[f]), m.base) ..< int(pkt.offsets[f]) + pkt.sizes[f] {
						m.retry[i] = m.retry[i] || !m.acked[i]
					}
				}

				break
			}
		}

		for s in 0 ..< ACK_MODEL_STREAMS {
			m := &model[s]

			for m.base < m.written && m.acked[m.base] {
				m.base += 1
			}

			b := find_buf(c, ids[s])
			out_of_order := 0

			for i in m.base ..< m.written {
				if m.acked[i] {
					out_of_order += 1
				}
			}

			if b.send_base != u64(m.base) || b.n != m.written - m.base || b.send_acked != out_of_order {
				testing.expectf(
					t,
					false,
					"step %d stream %d: base %d n %d out of order %d, model %d, %d, %d",
					step,
					s,
					b.send_base,
					b.n,
					b.send_acked,
					m.base,
					m.written - m.base,
					out_of_order,
				)
				return
			}

			for i in m.base ..< m.written {
				acked := win_bit(c, b, .Send, .Acked, u64(i))
				retry := win_bit(c, b, .Send, .Retry, u64(i))

				if acked != m.acked[i] || retry != m.retry[i] {
					testing.expectf(t, false, "step %d stream %d byte %d: acked %v retry %v, model %v %v", step, s, i, acked, retry, m.acked[i], m.retry[i])
					return
				}
			}
		}
	}

	for s in 0 ..< ACK_MODEL_STREAMS {
		testing.expectf(t, model[s].base > ACK_MODEL_BYTES / 4, "stream %d moved only %d bytes", s, model[s].base)
	}
}

// The peer chooses an ACK's ranges. However it splits them, an ACK costs a
// search per range and a step per journal entry it walks, within TX_ORDER
// plus a search per range, and takes no memory: here a journal full of
// one-frame packets, half of them lost out of order, and an ACK of the
// largest number of ranges, every other packet.
@(test)
acknowledgment_work_is_bounded_under_fragmented_ranges :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	b := new_record(c, 0)
	testing.expect(t, win_reserve(c, b, .Send, 0, u64(CONNECTION_STREAM_BYTES)))
	b.n = CONNECTION_STREAM_BYTES
	pn: u64 = 0

	// Many rounds of sends and losses leave the order full of entries that
	// are no longer live, which it squeezes out as it goes.
	for round in 0 ..< 8 {
		for c.tx_used < len(c.tx) {
			testing.expect(t, record_tx(c, {pn = pn, id = 0, offset = 0, n = 1}))
			pn += 1
		}

		if round < 7 {
			for &entry in journal(c) {
				if entry.active && entry.pn % 2 == u64(round % 2) {
					journal_drop(c, &entry)
				}
			}

			journal_trim(c)
		}
	}

	parsed := Parsed {
		ack = true,
	}

	for k := pn - 1; parsed.ack_n < len(parsed.ack_ranges) && k >= 2; k -= 2 {
		ack_range_add(&parsed, k, k)
	}

	testing.expect_value(t, parsed.ack_n, len(parsed.ack_ranges))
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	before := c.tx_used
	ack_steps = 0
	{
		context.allocator = mem.tracking_allocator(&tracker)
		acknowledge_tx(c, parsed)
	}

	testing.expect_value(t, before - c.tx_used, len(parsed.ack_ranges))
	searches := len(parsed.ack_ranges) * (int(bits.log2(uint(TX_ORDER))) + 1)
	log.infof("an ACK of %d ranges took %d steps", len(parsed.ack_ranges), ack_steps)
	testing.expectf(t, ack_steps <= TX_ORDER + searches, "%d steps", ack_steps)
	testing.expect_value(t, tracker.total_allocation_count, 0)
}

// An ACK of one range costs a search and a step per entry the range holds,
// however full the journal: here ten of TX_FRAMES one-frame packets, where
// the scan it replaced compared every entry.
@(test)
acknowledgment_of_one_range_walks_only_its_entries :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)

	for pn in 0 ..< u64(TX_FRAMES) {
		testing.expect(t, record_tx(c, {pn = pn, done = true}))
	}

	parsed := Parsed {
		ack = true,
	}
	ack_range_add(&parsed, 100, 109)
	ack_steps = 0
	acknowledge_tx(c, parsed)
	testing.expect_value(t, c.tx_used, TX_FRAMES - 10)
	search := int(bits.log2(uint(TX_ORDER))) + 1
	testing.expectf(t, ack_steps <= search + 10, "%d steps", ack_steps)

	for k in 0 ..< TX_FRAMES {
		testing.expect_value(t, c.tx[k].active, k < 100 || k >= 110)
	}
}

// The journal's order holds every entry in use exactly once, by packet
// number, through random sends of one to PACKET_STREAM_FRAMES frames,
// acknowledgments and losses in any order: it stays within TX_ORDER by
// squeezing out the entries no longer live, starts at a live entry after
// every trim, and empties with the journal.
@(test)
journal_order_holds_every_entry_in_use_by_number :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	state := rand.create(20261215)
	context.random_generator = rand.default_random_generator(&state)
	pn: u64 = 0
	squeezed := 0

	for step in 0 ..< 20000 {
		n_before := c.tx_order_n

		if rand.int_max(2) == 0 {
			frames := 1 + rand.int_max(PACKET_STREAM_FRAMES)

			if journal_free(c) < frames {
				continue
			}

			for _ in 0 ..< frames {
				testing.expect(t, record_tx(c, {pn = pn, done = true}))
			}

			pn += 1
		} else {
			for &entry in journal(c) {
				if entry.active && rand.int_max(4) == 0 {
					journal_drop(c, &entry)
				}
			}

			journal_trim(c)
		}

		if c.tx_order_n < n_before && c.tx_used > 0 {
			squeezed += 1
		}

		lo, n := c.tx_order_lo, c.tx_order_n
		ok := lo <= n && n <= TX_ORDER
		ok = ok && (lo == n || journal_order_live(c, lo))
		live := 0

		for k in lo ..< n {
			ok = ok && (k == lo || c.tx_order_pn[k - 1] <= c.tx_order_pn[k])
			live += 1 if journal_order_live(c, k) else 0
		}

		if !ok || live != c.tx_used {
			testing.expectf(t, false, "step %d: order [%d, %d), %d live of %d", step, lo, n, live, c.tx_used)
			return
		}
	}

	testing.expect(t, squeezed > 0, "the order never filled")
	journal_clear(c)
	testing.expect(t, c.tx_order_lo == 0 && c.tx_order_n == 0)
}

// send_ack takes an acknowledgment at the frontier, with nothing
// acknowledged above it, by moving the frontier alone. One above the
// frontier marks its bits and counts them (send_acked), and the one that
// closes the gap compacts the prefix at once, so the byte at the frontier is
// never acknowledged: send_acknowledged need not look.
@(test)
send_ack_moves_the_frontier_and_counts_what_is_acknowledged_above_it :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	b := new_record(c, 0)
	testing.expect(t, win_reserve(c, b, .Send, 0, 256))
	b.n = 256
	b.sent = 256

	// In order: the frontier moves and the block wholly below it goes back.
	testing.expect_value(t, send_ack(c, b, 0, 130), 130)
	testing.expect(t, b.send_base == 130 && b.n == 126 && b.sent == 126 && b.send_acked == 0)
	testing.expect_value(t, b.held[.Send], 1)
	testing.expect_value(t, win_count(c, b, .Send, .Acked, 130, 126), 0)

	// Above the frontier: marked and counted once each.
	testing.expect_value(t, send_ack(c, b, 200, 20), 20)
	testing.expect_value(t, send_ack(c, b, 210, 20), 10)
	testing.expect_value(t, send_ack(c, b, 240, 5), 5)
	testing.expect(t, b.send_base == 130 && b.send_acked == 35)
	testing.expect(t, send_frontier_open(c, b))

	// Part of the gap: the frontier moves to the next unacknowledged byte.
	testing.expect_value(t, send_ack(c, b, 130, 70), 70)
	testing.expect(t, b.send_base == 230 && b.n == 26 && b.send_acked == 5)

	// The rest, overlapping what was acknowledged: the stream holds nothing.
	testing.expect_value(t, send_ack(c, b, 230, 26), 21)
	testing.expect(t, b.send_base == 256 && b.n == 0 && b.send_acked == 0 && b.held[.Send] == 0)

	// A stream whose first byte is not acknowledged is not known to be read,
	// whatever is acknowledged after it.
	d := new_record(c, 4)
	testing.expect(t, win_reserve(c, d, .Send, 0, 100))
	d.n = 100
	testing.expect_value(t, send_ack(c, d, 10, 10), 10)
	acknowledged, known := send_acknowledged(c, 4)
	testing.expect(t, !acknowledged && known)
	testing.expect_value(t, send_ack(c, d, 0, 10), 10)
	testing.expect(t, d.send_base == 20 && d.send_acked == 0)
	acknowledged, known = send_acknowledged(c, 4)
	testing.expect(t, acknowledged && known)
}

// win_count counts the set bits of a range across blocks; bytes without a
// block have none.
@(test)
win_count_counts_set_bits_across_blocks :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	b := new_record(c, 0)
	testing.expect(t, win_reserve(c, b, .Send, 0, 2 * SMALL_BLOCK))
	b.n = 2 * SMALL_BLOCK
	testing.expect_value(t, win_ack(c, b, SMALL_BLOCK - 8, 16), 16)
	testing.expect_value(t, win_ack(c, b, 3, 1), 1)
	testing.expect_value(t, win_count(c, b, .Send, .Acked, 0, 2 * SMALL_BLOCK), 17)
	testing.expect_value(t, win_count(c, b, .Send, .Acked, SMALL_BLOCK, SMALL_BLOCK), 8)
	testing.expect_value(t, win_count(c, b, .Send, .Acked, 4, SMALL_BLOCK - 12), 0)
	testing.expect_value(t, win_count(c, b, .Send, .Retry, 0, 2 * SMALL_BLOCK), 0)
	testing.expect_value(t, win_count(c, b, .Send, .Acked, 2 * SMALL_BLOCK, SMALL_BLOCK), 0)
}

// An acknowledged RESET_STREAM gives the retained bytes up, the count of
// those acknowledged out of order with them, and a later acknowledgment of
// data the reset abandoned changes nothing.
@(test)
acknowledged_reset_drops_the_out_of_order_count :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	b := new_record(c, 0)
	testing.expect(t, win_reserve(c, b, .Send, 0, 200))
	b.n = 200
	b.sent = 200
	b.reset = true
	b.reset_final = 200
	testing.expect(t, record_tx(c, {pn = 0, id = 0, offset = 0, n = 100}))
	testing.expect(t, record_tx(c, {pn = 1, id = 0, offset = 100, n = 100}))
	testing.expect(t, record_tx(c, {pn = 2, id = 0, offset = 200, reset = true}))

	ack := Parsed {
		ack = true,
	}
	ack_range_add(&ack, 1, 1)
	acknowledge_tx(c, ack)
	testing.expect(t, b.send_base == 0 && b.send_acked == 100)

	ack = { ack = true }
	ack_range_add(&ack, 2, 2)
	acknowledge_tx(c, ack)
	testing.expect(t, b.reset_acked && b.send_base == 200 && b.n == 0 && b.send_acked == 0)
	testing.expect_value(t, b.held[.Send], 0)

	ack = { ack = true }
	ack_range_add(&ack, 0, 0)
	acknowledge_tx(c, ack)
	testing.expect(t, b.send_base == 200 && b.n == 0 && b.send_acked == 0)
	testing.expect_value(t, c.tx_used, 0)
}

// The journal's order holds every entry in use exactly once, by number:
// [lo, n) sorted, starting at a live entry, as many live entries as in use.
journal_order_valid :: proc(c: ^Connection) -> bool {
	lo, n := c.tx_order_lo, c.tx_order_n
	ok := lo <= n && n <= TX_ORDER
	ok = ok && (lo == n || journal_order_live(c, lo))
	live := 0

	for k in lo ..< n {
		ok = ok && (k == lo || c.tx_order_pn[k - 1] <= c.tx_order_pn[k])
		live += 1 if journal_order_live(c, k) else 0
	}

	return ok && live == c.tx_used
}

// Sends one packet of JOURNAL_PACKET_FRAMES journal entries, held by the
// model in app_pkts slot.
journal_send_held :: proc(t: ^testing.T, c: ^Connection, slot: int, pn: u64) {
	for _ in 0 ..< JOURNAL_PACKET_FRAMES {
		testing.expect(t, record_tx(c, {pn = pn, done = true}))
	}

	c.app_pkts[slot] = {active = true, number = pn, stream_slot = -1}
}

// Drops the entries of every other packet in app_pkts, as an ACK does.
journal_acknowledge_every_other :: proc(c: ^Connection) {
	for &p, slot in c.app_pkts {
		if !p.active || slot % 2 == 0 {
			continue
		}

		for &entry in journal(c) {
			if entry.active && entry.pn == p.number {
				journal_drop(c, &entry)
			}
		}

		p = {}
	}

	journal_trim(c)
}

// A journal whose order is full, TX_ORDER entries of which half are no
// longer live, with CONNECTION_PACKETS packets of JOURNAL_PACKET_FRAMES
// entries each in flight, held by the model in app_pkts.
journal_order_full_fixture :: proc(t: ^testing.T, c: ^Connection) -> (next: u64) {
	for slot in 0 ..< CONNECTION_PACKETS {
		journal_send_held(t, c, slot, next)
		next += 1
	}

	for _ in 0 ..< 2 {
		journal_acknowledge_every_other(c)

		for slot in 0 ..< CONNECTION_PACKETS {
			if !c.app_pkts[slot].active {
				journal_send_held(t, c, slot, next)
				next += 1
			}
		}
	}

	testing.expect_value(t, c.tx_order_n, TX_ORDER)
	testing.expect_value(t, c.tx_used, len(c.tx))
	testing.expect(t, journal_order_valid(c))
	return next
}

// With the journal's order full, the packets an ACK shows lost
// (journal_lost) and those a sweep finds gone from the model (sync_tx) have
// their entries retried and dropped; the order stays valid without a
// squeeze, and squeezes once the next packet is recorded.
@(test)
journal_retry_finds_lost_entries_with_the_order_full :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	next := journal_order_full_fixture(t, c)
	lost: [8]u64
	n := 0

	for &p in c.app_pkts {
		if n == len(lost) {
			break
		}

		lost[n] = p.number
		n += 1
		p = {}
	}

	c.done_sent = true
	journal_lost(c, lost[:])
	testing.expect(t, !c.done_sent)
	testing.expect_value(t, c.tx_used, len(c.tx) - len(lost) * JOURNAL_PACKET_FRAMES)
	testing.expect_value(t, c.tx_order_n, TX_ORDER)
	testing.expect(t, journal_order_valid(c))

	for &p in c.app_pkts[CONNECTION_PACKETS - 8:] {
		p = {}
	}

	sync_tx(c)
	testing.expect_value(t, c.tx_used, len(c.tx) - 16 * JOURNAL_PACKET_FRAMES)
	testing.expect_value(t, c.tx_order_n, TX_ORDER)
	testing.expect(t, journal_order_valid(c))
	testing.expect_value(t, journal_unheld(c), 0)
	// A lost packet already retried, or never in the journal, changes nothing.
	journal_lost(c, []u64{lost[0], next + 10})
	testing.expect_value(t, c.tx_used, len(c.tx) - 16 * JOURNAL_PACKET_FRAMES)
	journal_send_held(t, c, 0, next)
	testing.expect_value(t, c.tx_order_lo, 0)
	testing.expect_value(t, c.tx_order_n, c.tx_used)
	testing.expect(t, journal_order_valid(c))
}

// A rejected 0-RTT attempt (confirm_early) retires every early packet in
// the model and clears the journal and its order, full as it may be: the
// rejected packets' numbers then find nothing, by ACK or by loss, and the
// numbers after them go on in a fresh order.
@(test)
journal_clear_after_a_rejected_0rtt_forgets_every_entry :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.model.initialized = true
	c.model.packets[int(Space.Application)] = c.app_pkts[:]
	next := journal_order_full_fixture(t, c)
	order_injected(&c.model, int(Space.Application))
	testing.expect_value(t, recovery_reject_early_packets(&c.model), Recovery_Error.None)
	journal_clear(c)
	testing.expect(t, c.tx_used == 0 && c.tx_end == 0 && len(journal(c)) == 0)
	testing.expect(t, c.tx_order_lo == 0 && c.tx_order_n == 0)

	for p in c.app_pkts {
		testing.expect(t, !p.active)
	}

	testing.expect_value(t, c.model.order_n[int(Space.Application)], 0)
	parsed := Parsed {
		ack = true,
	}
	ack_range_add(&parsed, 0, next - 1)
	acknowledge_tx(c, parsed)
	journal_lost(c, []u64{0, next - 1})
	testing.expect_value(t, c.tx_used, 0)
	journal_send_held(t, c, 0, next)
	testing.expect_value(t, c.tx_order_n, JOURNAL_PACKET_FRAMES)
	testing.expect(t, journal_order_valid(c))
}

// The peer chooses how many runs an ACK frame lists. Whatever it sends, the
// parse takes a step per run of a frame and keeps the highest ACK_RANGES:
// here the largest datagram, one ACK frame of runs of a single packet with a
// single packet between them, two octets each.
@(test)
ack_frame_of_tiny_ranges_parses_in_a_step_each :: proc(t: ^testing.T) {
	datagram := make([]u8, K_MAX_DATAGRAM)
	defer delete(datagram)
	count := u64((K_MAX_DATAGRAM - 20) / 2)
	largest := 2 * count + 10
	at := 0
	ok: bool
	datagram[at] = 0x02
	at += 1

	for v in ([4]u64{largest, 0, count, 0}) {
		at, ok = put_varint(datagram, at, v)
		testing.expect(t, ok)
	}

	for _ in 0 ..< count {
		datagram[at] = 0 // gap
		datagram[at + 1] = 0 // length
		at += 2
	}

	ack_steps = 0
	parsed, pok := parse_frames(datagram[:at])
	testing.expect(t, pok && parsed.ack)
	log.infof("an ACK frame of %d ranges parsed in %d steps", count + 1, ack_steps)
	testing.expect_value(t, parsed.ack_n, ACK_RANGES)
	testing.expect_value(t, parsed.ack_largest, largest)

	for r, i in parsed.ack_ranges {
		pn := largest - 2 * u64(i)
		testing.expect_value(t, r, [2]u64{pn, pn})
	}

	// A step for each run.
	testing.expectf(t, ack_steps <= int(count) + 1, "%d steps", ack_steps)

	// Against the packets held, as ingest parses, the runs kept are the
	// highest and every one that acknowledges a packet held, here 64 spread
	// over the frame (its work is bounded with the others', ack_work_per_
	// octet_is_bounded).
	c := new(Connection)
	defer free(c)
	pns: [CONNECTION_PACKETS]u64

	for &pn, i in pns {
		pn = largest - 2 * 500 * u64(CONNECTION_PACKETS - 1 - i)
	}

	ack_drop_fixture(t, c, pns[:], largest + 1)
	parsed, pok = parse_frames(datagram[:at], &c.model, int(Space.Application))
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_n, CONNECTION_PACKETS)
	testing.expect_value(t, parsed.ack_ranges[0], [2]u64{largest, largest})

	for i in 1 ..< CONNECTION_PACKETS {
		pn := pns[CONNECTION_PACKETS - 1 - i]
		testing.expect_value(t, parsed.ack_ranges[i], [2]u64{pn, pn})
	}
}

// The largest datagram of ACK frames: the first acknowledges ACK_RANGES runs
// of one packet, every fourth number from 260 down; the others, five octets
// each, acknowledge one packet between two of those runs, 258, 254, ..., 6,
// over and over. Returns its length and how many one-run frames it holds.
ack_frames_between_runs :: proc(datagram: []u8) -> (at, frames: int) {
	top := u64(4 * ACK_RANGES)
	datagram[at] = 0x02
	at += 1

	for v in ([4]u64{top, 0, ACK_RANGES - 1, 0}) {
		at, _ = put_varint(datagram, at, v)
	}

	for _ in 1 ..< ACK_RANGES {
		at, _ = put_varint(datagram, at, 2) // gap: three packets between
		at, _ = put_varint(datagram, at, 0)
	}

	for at + 5 <= len(datagram) {
		pn := top - 4 * u64(frames % (ACK_RANGES - 1)) - 2
		datagram[at] = 0x02
		at += 1

		for v in ([4]u64{pn, 0, 0, 0}) {
			at, _ = put_varint(datagram, at, v)
		}

		frames += 1
	}

	return
}

// Without the packets held, runs of later ACK frames of the same packet are
// placed among the kept ones by search, moving the runs below, ACK_RANGES of
// them a packet; past that a run placed gives up every run below it.
//
// The first frame keeps 260, 256, ..., 4. The next 64 place 258, 254, ...,
// 6, each giving up the lowest kept run, and the 65th, 258 again, merges.
// From then on a placed run gives up the runs below it, and the runs after
// it are appended below, a step each: the last time round, 258 gives up all
// but 260, and the frames after it append 254 down to 210.
@(test)
ack_frames_of_one_packet_place_a_bounded_number_of_runs :: proc(t: ^testing.T) {
	datagram := make([]u8, K_MAX_DATAGRAM)
	defer delete(datagram)
	at, frames := ack_frames_between_runs(datagram)
	ack_steps = 0
	parsed, pok := parse_frames(datagram[:at])
	testing.expect(t, pok && parsed.ack)
	log.infof("%d ACK frames parsed in %d steps", frames + 1, ack_steps)
	testing.expect_value(t, parsed.ack_placed, ACK_RANGES)
	testing.expect_value(t, parsed.ack_n, 14)
	testing.expect_value(t, parsed.ack_ranges[0], [2]u64{260, 260})
	testing.expect_value(t, parsed.ack_ranges[1], [2]u64{258, 258})

	for i in 2 ..< parsed.ack_n {
		pn := 254 - 4 * u64(i - 2)
		testing.expect_value(t, parsed.ack_ranges[i], [2]u64{pn, pn})
	}

	// A step per run, and for each run placed a search and the runs it moves.
	search := int(bits.log2(uint(ACK_RANGES))) + 1
	bound := ACK_RANGES + frames + ACK_RANGES * (search + ACK_RANGES)
	testing.expectf(t, ack_steps <= bound, "%d steps, bound %d", ack_steps, bound)
}

// Given the packets held, as ingest parses, the same frames keep every run
// that acknowledges a packet held and the highest, and give up only runs
// that hold none: here the 64 packets between the first frame's runs, 258
// down to 6 (its work is bounded with the others', ack_work_per_octet_is_
// bounded).
@(test)
ack_frames_of_one_packet_keep_every_run_that_holds_a_packet :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	pns: [CONNECTION_PACKETS]u64

	for &pn, i in pns {
		pn = 6 + 4 * u64(i)
	}

	ack_drop_fixture(t, c, pns[:], 261)
	datagram := make([]u8, K_MAX_DATAGRAM)
	defer delete(datagram)
	at, frames := ack_frames_between_runs(datagram)
	parsed, pok := parse_frames(datagram[:at], &c.model, int(Space.Application))
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, frames, 11341)
	testing.expect_value(t, parsed.ack_n, ACK_RANGES)
	testing.expect_value(t, parsed.ack_ranges[0], [2]u64{260, 260})

	for i in 1 ..< ACK_RANGES {
		pn := 262 - 4 * u64(i)
		testing.expect_value(t, parsed.ack_ranges[i], [2]u64{pn, pn})
	}
}

// ECN counts are cumulative, so a packet keeps those of any ACK_ECN frame it
// carries, even one below a plain ACK frame that acknowledges further.
@(test)
ack_ecn_counts_of_a_lower_frame_are_kept :: proc(t: ^testing.T) {
	payload: [64]u8
	n, ok := encode_ack(payload[:], 0, 20, 20)
	testing.expect(t, ok)
	ecn_at := n
	n, ok = encode_ack(payload[:], n, 10, 10)
	testing.expect(t, ok)
	payload[ecn_at] = 0x03

	for v in ([3]u64{4, 0, 1}) {
		n, ok = put_varint(payload[:], n, v)
		testing.expect(t, ok)
	}

	parsed, pok := parse_frames(payload[:n])
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_largest, u64(20))
	testing.expect(t, parsed.ack_ecn)
	testing.expect_value(t, parsed.ecn_counts, ECN_Counts{ect0 = 4, ce = 1})
}

// The send path's walk of the stream records from a start slot (used_step)
// visits the used slots in round-robin order, each once, as the walk of
// every slot did, for random sets of used records and starts, the empty and
// the full set among them.
@(test)
used_step_walks_the_used_records_in_round_robin_order :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	state := rand.create(20261216)
	context.random_generator = rand.default_random_generator(&state)
	n := len(c.bufs)

	for round in 0 ..< 400 {
		c.used_mask = {}
		density := rand.int_max(5)

		for i in 0 ..< n {
			used := round == 1 || round > 1 && rand.int_max(4) < density
			c.bufs[i].used = used
			used_mark(c, i, used)
		}

		start := rand.int_max(n)
		at := rand.int_max(n)
		expected: [CONNECTION_STREAMS]int
		count := 0

		for k in at ..< n {
			if c.bufs[(start + k) % n].used {
				expected[count] = k
				count += 1
			}
		}

		walked := 0

		for k := used_step(c, start, at); k < n; k = used_step(c, start, k + 1) {
			if walked == count || expected[walked] != k {
				testing.expectf(t, false, "round %d: step %d is k %d", round, walked, k)
				return
			}

			walked += 1
		}

		testing.expect_value(t, walked, count)
	}
}
