package quic

import "base:sanitizer"
import "core:log"
import "core:math/bits"
import "core:mem"
import "core:math/rand"
import "core:slice"
import "core:testing"
import "shared:async/budget"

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

@(test)
ack_frame_carries_further_ranges :: proc(t: ^testing.T) {
	frame: [32]u8
	ranges := [?][2]u64{{15, 12}, {5, 5}}
	n, ok := encode_ack(frame[:], 0, 30, 20, 0, ranges[:])
	testing.expect(t, ok)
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
	testing.expect(t, !ok)
	bad = {{12, 15}}
	_, ok = encode_ack(frame[:], 0, 30, 20, 0, bad[:])
	testing.expect(t, !ok)
}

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
	parsed, ok := parse_frames([]u8{0x1d, 0x41, 0x00, 0x00})
	testing.expect(t, ok)
	testing.expect(t, parsed.close && parsed.close_application)
	testing.expect_value(t, parsed.close_error, u64(0x100))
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

	win_advance(c, a, .Recv, 2100)
	a.recv_base = 2100
	testing.expect_value(t, p.held[.Recv], 1)
	win_read(c, a, .Recv, 2100, got[:900])
	testing.expect(t, got[0] == data[1100] && got[899] == data[1999])
	testing.expect(t, win_reserve(c, a, .Recv, 2100, 2100 + 4096) && p.held[.Recv] == 5)
	testing.expect_value(t, win_missing(c, a, .Recv, 2100, 2100 + 4096), 0)

	b := &c.bufs[4]
	b.used = true
	testing.expect_value(t, win_missing(c, b, .Recv, 0, 10), 1)
	testing.expect(t, !win_reserve(c, b, .Recv, 0, 10) && pool_room(c, .Recv) == 0)
	testing.expect(t, win_reserve(c, b, .Send, 0, 10) && p.held[.Send] == 1)
	win_clear(c, a, .Recv)
	testing.expect(t, p.held[.Recv] == 0 && win_reserve(c, b, .Recv, 0, 10))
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
	testing.expect_value(t, send_ack(c, b, 1090, 30), 30)
	testing.expect_value(t, send_ack(c, b, 1090, 40), 10)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1000, 256, false), 130)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1130, 126, true), 20)
	win_retry(c, b, 1000, 256)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1000, 256, true), 90)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1090, 166, false), 40)
	testing.expect_value(t, send_ack(c, b, 1000, 256), 216)
	testing.expect(t, b.n == 0 && b.send_base == 1256 && p.held[.Send] == 0)
	testing.expect(t, stream_extension_take(c))

	for record in 0 ..< buf_slots(c) {
		r := buf_at(c, record)
		r^ = {
			used      = true,
			send_base = 77,
			recv_base = 131,
		}
		testing.expect(t, win_reserve(c, r, .Send, 77, 77 + CONNECTION_STREAM_BYTES))
		testing.expect(t, win_reserve(c, r, .Recv, 131, 131 + CONNECTION_STREAM_BYTES))
	}
	pool_reset(c)
	testing.expect(t, p.held[.Send] == 0 && p.held[.Recv] == 0)
}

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
		testing.expect_value(t, receive_stream(c, {id = 1, data = data[:]}), Connection_Error.Protocol)
		testing.expect_value(t, c.phase, Connection_Phase.Failed)
		testing.expect_value(t, c.fail_code, u64(0x6))
	}
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	_, oe := open_local(c, 2)
	testing.expect_value(t, oe, Connection_Error.None)
	testing.expect_value(t, receive_stream(c, {id = 2, data = data[:]}), Connection_Error.Protocol)
	testing.expect_value(t, c.fail_code, u64(0x5))
	d := new(Connection)
	defer free(d)
	cid_fixture(d)
	pool_small(d, context.allocator)
	defer pool_release(d)
	testing.expect_value(t, receive_stream(d, {id = 4, data = data[:]}), Connection_Error.Protocol)
	testing.expect_value(t, d.fail_code, u64(0x5))
}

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

@(test)
parse_rejects_bad_ack_ranges_and_truncation :: proc(t: ^testing.T) {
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
	p, ok = parse_frames([]u8{0x02, 10, 0, 1, 2, 6, 0})
	testing.expect(t, ok)
	testing.expect_value(t, p.ack_ranges[1], [2]u64{0, 0})
	cases := [?][]u8 {
		{0x02, 5, 0, 0, 6},
		{0x02, 10, 0, 1, 2, 7, 0},
		{0x02, 10, 0, 1, 2, 1, 6},
		{0x02, 1, 0, 1, 0, 0, 0},
	}
	for c in cases {
		_, ok = parse_frames(c)
		testing.expect(t, !ok, "an ACK range below packet 0")
	}
	ecn := []u8{0x03, 10, 0, 0, 2, 1, 2, 3}
	p, ok = parse_frames(ecn)
	testing.expect(t, ok && p.ack_ecn)
	testing.expect_value(t, p.ecn_counts, ECN_Counts{ect0 = 1, ect1 = 2, ce = 3})
	for i in 5 ..< len(ecn) {
		_, ok = parse_frames(ecn[:i])
		testing.expect(t, !ok, "an ACK_ECN frame without all three counts")
	}
}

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
	mark_retry(c, {data_blocked = true, max_data = true})
	testing.expect(t, c.max_data_dirty && !c.data_blocked_dirty)
}

test_flight_take :: proc(c: ^Connection) -> bool {
	if c.tx == nil {
		flight_wire(c)
	}

	return flight_claim(c)
}

test_flight_give :: proc(c: ^Connection) {
	recovery_destroy(&c.model)
	flight_give(c)
}

@(test)
flight_take_moves_the_floor_to_the_same_indices :: proc(t: ^testing.T) {
	APP :: int(Space.Application)
	c := new(Connection)
	defer free(c)
	flight_wire(c)
	defer test_flight_give(c)
	testing.expect(t, c.flight == nil)
	testing.expect_value(t, len(c.tx), FLOOR_FRAMES)
	testing.expect_value(t, len(c.tx_order_pn), FLOOR_ORDER)
	testing.expect_value(t, len(c.model.packets[APP]), FLOOR_PACKETS)
	testing.expect_value(t, journal_free(c), FLOOR_FRAMES)

	for slot in 0 ..< FLOOR_PACKETS {
		c.floor.app_pkts[slot] = {active = true, number = 100 + u64(slot), stream_slot = -1}
		c.model.packet_active[APP] |= u64(1) << uint(slot)
		c.model.order_slot[APP][slot] = u8(slot)
	}

	c.model.order_n[APP] = FLOOR_PACKETS

	for k in 0 ..< u64(FLOOR_FRAMES) {
		testing.expect(t, record_tx(c, {pn = 100 + k / JOURNAL_PACKET_FRAMES, id = k}))
	}

	testing.expect(t, c.flight == nil, "the journal left the floor with room in it")
	testing.expect_value(t, journal_free(c), 0)
	testing.expect(t, raw_data(c.tx) == raw_data(c.floor.tx[:]))
	entries := c.floor.tx
	order_pn := c.floor.tx_order_pn
	order_slot := c.floor.tx_order_slot
	testing.expect(t, !journal_room(c), "a peer that acknowledged nothing was given a flight")
	testing.expect(t, !record_tx(c, {pn = 110, id = 999}))
	testing.expect(t, c.flight == nil && c.tx_used == FLOOR_FRAMES)
	testing.expect_value(t, c.floor.tx, entries)
	c.model.spaces[APP].has_largest_acked = true
	c.model.spaces[APP].largest_acked = 99
	testing.expect(t, !flight_earned(c), "an acknowledgment of no ack-eliciting packet earned a flight")
	c.model.spaces[APP].next_send = 111
	c.model.spaces[APP].acked_eliciting_end = 100
	testing.expect(t, flight_earned(c))
	c.flight_earn_from = 100
	testing.expect(t, !flight_earned(c), "a packet sent before the flight went back earned it again")
	c.flight_earn_from = 99
	testing.expect(t, flight_earned(c))
	testing.expect(t, record_tx(c, {pn = 110, id = 999}))
	testing.expect(t, c.flight != nil, "a full floor did not take a flight")
	testing.expect_value(t, len(c.tx), TX_FRAMES)
	testing.expect_value(t, len(c.tx_order_pn), TX_ORDER)
	testing.expect_value(t, len(c.model.packets[APP]), CONNECTION_PACKETS)
	testing.expect_value(t, c.tx_used, FLOOR_FRAMES + 1)
	testing.expect_value(t, c.tx_end, FLOOR_FRAMES + 1)
	testing.expect_value(t, c.tx_order_n, FLOOR_FRAMES + 1)
	testing.expect_value(t, c.tx[FLOOR_FRAMES].id, 999)

	for entry, i in entries {
		testing.expect_value(t, c.tx[i], entry)
		testing.expect_value(t, c.tx_order_pn[i], order_pn[i])
		testing.expect_value(t, c.tx_order_slot[i], order_slot[i])
		testing.expect(t, journal_order_live(c, i))
	}

	for slot in 0 ..< FLOOR_PACKETS {
		held := c.model.packets[APP][slot]
		testing.expect(t, held.active && held.number == 100 + u64(slot))
		testing.expect_value(t, recovery_find_packet(&c.model, APP, held.number), slot)
	}

	for p in c.model.packets[APP][FLOOR_PACKETS:] {
		testing.expect(t, !p.active && p.stream_slot == -1)
	}

	for p in c.floor.app_pkts {
		testing.expect(t, !p.active && p.stream_slot == -1)
	}

	testing.expect_value(t, c.floor.tx, [FLOOR_FRAMES]Tx_Packet{})
	testing.expect_value(t, journal_unheld(c), 1)
	journal_lost(c, []u64{100, 110})
	testing.expect_value(t, c.tx_used, FLOOR_FRAMES - JOURNAL_PACKET_FRAMES)
	testing.expect_value(t, journal_unheld(c), 0)
}

@(test)
floor_holds_the_initial_window_in_3280_bytes :: proc(t: ^testing.T) {
	testing.expect_value(t, FLOOR_PACKETS, K_INITIAL_WINDOW_PACKETS)
	testing.expect_value(t, FLOOR_FRAMES, 40)
	testing.expect_value(t, size_of(Connection_Floor), 3280)
	testing.expect_value(t, size_of(Connection_Flight), 20992)
	testing.expect(t, FLOOR_PACKETS * K_MIN_INITIAL_DATAGRAM >= initial_window(K_MIN_INITIAL_DATAGRAM))
}

@(test)
flight_give_returns_the_journal_to_the_floor :: proc(t: ^testing.T) {
	APP :: int(Space.Application)
	c := new(Connection)
	defer free(c)
	flight_wire(c)
	defer test_flight_give(c)
	c.model.spaces[APP].next_send = 1
	c.model.spaces[APP].acked_eliciting_end = 1

	for k in 0 ..= u64(FLOOR_FRAMES) {
		testing.expect(t, record_tx(c, {pn = k}))
	}

	testing.expect(t, c.flight != nil)
	flight_settle(c)
	testing.expect(t, c.flight != nil, "a flight with entries in use was given back")

	for &entry in journal(c) {
		journal_drop(c, &entry)
	}

	journal_trim(c)
	flight_settle(c)
	testing.expect(t, c.flight == nil, "an empty flight was kept")
	testing.expect(t, raw_data(c.tx) == raw_data(c.floor.tx[:]))
	testing.expect(t, raw_data(c.tx_order_pn) == raw_data(c.floor.tx_order_pn[:]))
	testing.expect(t, raw_data(c.tx_order_slot) == raw_data(c.floor.tx_order_slot[:]))
	testing.expect(t, raw_data(c.model.packets[APP]) == raw_data(c.floor.app_pkts[:]))
	testing.expect_value(t, journal_free(c), FLOOR_FRAMES)
	testing.expect(t, c.tx_end == 0 && c.tx_order_lo == 0 && c.tx_order_n == 0)
	testing.expect(t, record_tx(c, {pn = 500}))
	testing.expect(t, c.flight == nil && c.floor.tx[0].active && c.floor.tx[0].pn == 500)
}

test_journal_full :: proc(t: ^testing.T, c: ^Connection) {
	APP :: int(Space.Application)
	flight_wire(c)
	c.model.spaces[APP].next_send = 1
	c.model.spaces[APP].acked_eliciting_end = 1
	c.model.max_datagram_size = K_MIN_INITIAL_DATAGRAM
	c.model.congestion_window = initial_window(K_MIN_INITIAL_DATAGRAM)

	for k in 0 ..< u64(FLOOR_FRAMES) {
		testing.expect(t, record_tx(c, {pn = k / JOURNAL_PACKET_FRAMES}))
	}

	testing.expect(t, flight_earned(c))
	testing.expect_value(t, journal_free(c), 0)
	testing.expect(t, c.flight == nil)
}

@(test)
journal_claim_with_a_full_window_is_not_demand :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	test_journal_full(t, c)
	defer test_flight_give(c)
	window := c.model.congestion_window
	c.model.bytes_in_flight = window
	testing.expect(t, !journal_reserve(c, 1), "a full window was given a journal entry")
	testing.expect(t, c.flight == nil, "a connection that may send nothing took a flight")
	c.model.bytes_in_flight = window - K_MIN_INITIAL_DATAGRAM + 1
	testing.expect(t, !journal_reserve(c, 2))
	testing.expect(t, c.flight == nil, "a window without room for a datagram took a flight")
	testing.expect(t, !record_tx(c, {pn = 99}))
	testing.expect_value(t, c.tx_used, FLOOR_FRAMES)
	c.model.bytes_in_flight = window - K_MIN_INITIAL_DATAGRAM
	testing.expect(t, journal_reserve(c, 2), "a window with room for a datagram took no flight")
	testing.expect(t, c.flight != nil)
	testing.expect_value(t, journal_free(c), TX_FRAMES - FLOOR_FRAMES)
}

@(test)
journal_claim_of_a_probe_does_not_wait_for_the_window :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	test_journal_full(t, c)
	defer test_flight_give(c)
	c.model.bytes_in_flight = 2 * c.model.congestion_window
	testing.expect(t, !journal_reserve(c, 1))
	testing.expect(t, c.flight == nil)
	c.force_probe = true
	testing.expect(t, journal_reserve(c, 1), "a probe waited for the congestion window")
	testing.expect(t, c.flight != nil)
}

@(test)
journal_keeps_its_entries_low_and_counted :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)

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

@(test)
retry_oldest_marks_every_frame_of_the_oldest_packet :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	cid_fixture(c)
	c.role = .Client
	c.model.max_data = 1000
	c.data_blocked = true
	c.data_blocked_at = 1000
	c.peer_bidi_streams = 2
	c.streams_blocked[0] = true
	c.streams_blocked_at[0] = streams_limit(c, 0)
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

	frame[at] = 0x11
	_, ok = parse_frames(frame[:at + 1])
	testing.expect(t, !ok)
}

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
		{0x02, 0x05, 0x00, 0x00, 0x06},
		{0x02, 0x05, 0x00, 0x01, 0x04, 0x00, 0x00},
		{0x02, 0x05, 0x00, 0x01, 0x00, 0x00, 0x04},
		{0x1f},
		{0x21},
		{0x40, 0x01},
		{0x0e, 0x04, 0x00, 0x05, 0xaa},
		{0x06, 0x00, 0x03, 0xaa},
		{0x18, 0x01, 0x00, 21},
		{0x18, 0x01, 0x02, 0x01, 0xaa},
		{0x12, 0xd0, 0, 0, 0, 0, 0, 0, 1},
		{0x13, 0xd0, 0, 0, 0, 0, 0, 0, 1},
		{0x1c, 0x01, 0x00, 0x03, 'h', 'i'},
	}
	for frame in bad {
		_, ok := parse_frames(frame)
		testing.expectf(t, !ok, "frame %x", frame)
	}
	p, ok := parse_frames([]u8{0x12, 0xd0, 0, 0, 0, 0, 0, 0, 0})
	testing.expect(t, ok && p.max_streams_bidi && p.max_streams_bidi_value == u64(1) << 60)
}

@(test)
parse_accepts_and_ignores_blocked_frames :: proc(t: ^testing.T) {
	for frame in ([?][]u8{{0x14, 0x05}, {0x15, 0x04, 0x05}, {0x16, 0x05}, {0x17, 0x05}}) {
		p, ok := parse_frames(frame)
		testing.expect(t, ok)
		testing.expect(t, p.control_eliciting)
		testing.expect(t, !p.max_data && !p.max_stream_data && !p.max_streams_bidi && !p.max_streams_uni)
	}
}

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

@(test)
unsettled_ids_leave_out_streams_read_to_their_end :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	ids := [?]u64{40, 4, 9, 0, 13, 22, 8, 12}

	for id in ids {
		_ = new_record(c, id)
	}

	find_buf(c, 40).recv_n = 3
	find_buf(c, 4).recv_fin = true
	find_buf(c, 13).recv_reset = true
	find_buf(c, 0).recv_n = 1
	find_buf(c, 0).recv_fin = true
	find_buf(c, 0).fin_read = true
	find_buf(c, 9).recv_fin = true
	find_buf(c, 9).fin_read = true
	find_buf(c, 22).recv_reset = true
	find_buf(c, 22).reset_read = true
	find_buf(c, 8).recv_fin = true
	find_buf(c, 8).fin_read = true
	find_buf(c, 8).stop = true

	dst: [CONNECTION_STREAMS]u64
	listed := unsettled_ids(c, dst[:])
	want := [?]u64{0, 4, 8, 13, 40}
	testing.expectf(t, slice.equal(listed, want[:]), "unsettled %v", listed)

	readable := readable_ids(c, dst[:])
	testing.expect(t, len(readable) == 7, "the settled streams stay readable")
}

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

frame_walk_count :: proc(parsed: ^Parsed, list: Parsed_List) -> (seen: int) {
	walk: Parsed_Walk = ---
	walk_start(&walk, parsed)

	switch list {
	case .New_ID:
		for _ in walk_new_ids(&walk) {
			seen += 1
		}
	case .Retire_ID:
		for _ in walk_retire_ids(&walk) {
			seen += 1
		}
	case .Path:
		for _ in walk_paths(&walk) {
			seen += 1
		}
	case .Stream:
		for _ in walk_streams(&walk) {
			seen += 1
		}
	case .Credit:
		for _ in walk_credits(&walk) {
			seen += 1
		}
	case .Crypto:
		for _ in walk_cryptos(&walk) {
			seen += 1
		}
	case .Reset:
		for _ in walk_resets(&walk) {
			seen += 1
		}
	case .Stop:
		for _ in walk_stops(&walk) {
			seen += 1
		}
	case .Data_Blocked:
		for _ in walk_data_blocked(&walk) {
			seen += 1
		}
	}

	return seen
}

Frame_Work_Shape :: struct {
	name:  string,
	frame: []u8,
	lists: []Parsed_List,
}

@(test)
frame_walk_work_per_octet_is_bounded :: proc(t: ^testing.T) {
	shapes := [?]Frame_Work_Shape {
		{"empty STREAM", {0x0a, 0x00, 0x00}, {.Stream}},
		{"RETIRE_CONNECTION_ID", {0x19, 0x01}, {.Retire_ID}},
		{"MAX_STREAM_DATA", {0x11, 0x00, 0x00}, {.Credit}},
		{"STREAM_DATA_BLOCKED", {0x15, 0x00, 0x00}, {.Data_Blocked}},
		{"STOP_SENDING", {0x05, 0x00, 0x00}, {.Stop}},
		{"RESET_STREAM", {0x04, 0x00, 0x00, 0x00}, {.Reset}},
		{"empty CRYPTO", {0x06, 0x00, 0x00}, {.Crypto}},
		{"PATH_RESPONSE", {0x1b, 1, 2, 3, 4, 5, 6, 7, 8}, {.Path}},
		{
			"mixed",
			{0x19, 0x01, 0x02, 0x05, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x01, 0x11, 0x00, 0x00},
			{.Retire_ID, .Stream, .Credit},
		},
	}

	payload: [CONNECTION_MAX_RECEIVE]u8

	for shape in shapes {
		frames := len(payload) / len(shape.frame)
		octets := frames * len(shape.frame)

		for i in 0 ..< frames {
			copy(payload[i * len(shape.frame):], shape.frame)
		}

		frame_steps = 0
		parsed, ok := parse_frames(payload[:octets])
		testing.expectf(t, ok, "%s: parse", shape.name)
		testing.expectf(t, frame_steps <= octets, "%s: parse %d steps", shape.name, frame_steps)

		for list in shape.lists {
			frame_steps = 0
			seen := frame_walk_count(&parsed, list)
			testing.expectf(t, seen == frames, "%s: %v walked %d of %d", shape.name, list, seen, frames)
			testing.expectf(
				t,
				frame_steps <= octets,
				"%s: %v walk of %d octets took %d steps",
				shape.name,
				list,
				octets,
				frame_steps,
			)
		}
	}
}

@(test)
parsed_walk_keeps_each_frame_once_across_chunks :: proc(t: ^testing.T) {
	FRAMES :: 1000
	payload: [4 * FRAMES]u8

	for i in 0 ..< FRAMES {
		payload[4 * i] = 0x11
		payload[4 * i + 1] = u8(i % 64)
		payload[4 * i + 2] = 0x40 | u8(i >> 8)
		payload[4 * i + 3] = u8(i)
	}

	parsed, ok := parse_frames(payload[:])
	testing.expect(t, ok)
	walk: Parsed_Walk = ---
	walk_start(&walk, &parsed)
	seen := 0

	for f in walk_credits(&walk) {
		testing.expect_value(t, f.id, u64(seen % 64))
		testing.expect_value(t, f.value, u64(seen))
		seen += 1
	}

	testing.expect_value(t, seen, FRAMES)
}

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

	testing.expect_value(t, win_missing(c, b, .Send, b.send_base + block, b.send_base + 4 * block), 2)
	testing.expect(t, win_reserve(c, b, .Send, b.send_base + block, b.send_base + 4 * block))
	testing.expect_value(t, b.held[.Send], 5)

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

Ack_Model_Packet :: struct {
	pn:      u64,
	count:   int,
	streams: [3]int,
	offsets: [3]u64,
	sizes:   [3]int,
	gone:    bool,
}

ACK_MODEL_STREAMS :: 3
ACK_MODEL_WINDOW :: 4096
ACK_MODEL_BYTES :: 1 << 15

Ack_Model_Stream :: struct {
	written:      int,
	acked, retry: [ACK_MODEL_BYTES]bool,
	base:         int,
}

@(test)
acknowledgment_frontier_agrees_with_a_byte_model :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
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
			s := rand.int_max(ACK_MODEL_STREAMS)
			b := find_buf(c, ids[s])
			k := min(1 + rand.int_max(3000), ACK_MODEL_WINDOW - b.n, ACK_MODEL_BYTES - model[s].written)

			if k > 0 && win_reserve(c, b, .Send, b.send_base + u64(b.n), b.send_base + u64(b.n + k)) {
				b.n += k
				model[s].written += k
			}
		case 2, 3, 4:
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

@(test)
acknowledgment_work_is_bounded_under_fragmented_ranges :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	b := new_record(c, 0)
	testing.expect(t, win_reserve(c, b, .Send, 0, u64(CONNECTION_STREAM_BYTES)))
	b.n = CONNECTION_STREAM_BYTES
	pn: u64 = 0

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

@(test)
acknowledgment_of_one_range_walks_only_its_entries :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)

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

@(test)
journal_order_holds_every_entry_in_use_by_number :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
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

	testing.expect_value(t, send_ack(c, b, 0, 130), 130)
	testing.expect(t, b.send_base == 130 && b.n == 126 && b.sent == 126 && b.send_acked == 0)
	testing.expect_value(t, b.held[.Send], 1)
	testing.expect_value(t, win_count(c, b, .Send, .Acked, 130, 126), 0)

	testing.expect_value(t, send_ack(c, b, 200, 20), 20)
	testing.expect_value(t, send_ack(c, b, 210, 20), 10)
	testing.expect_value(t, send_ack(c, b, 240, 5), 5)
	testing.expect(t, b.send_base == 130 && b.send_acked == 35)
	testing.expect(t, send_frontier_open(c, b))

	testing.expect_value(t, send_ack(c, b, 130, 70), 70)
	testing.expect(t, b.send_base == 230 && b.n == 26 && b.send_acked == 5)

	testing.expect_value(t, send_ack(c, b, 230, 26), 21)
	testing.expect(t, b.send_base == 256 && b.n == 0 && b.send_acked == 0 && b.held[.Send] == 0)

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

@(test)
acknowledged_reset_drops_the_out_of_order_count :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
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

journal_send_held :: proc(t: ^testing.T, c: ^Connection, slot: int, pn: u64) {
	for _ in 0 ..< JOURNAL_PACKET_FRAMES {
		testing.expect(t, record_tx(c, {pn = pn, done = true}))
	}

	c.flight.app_pkts[slot] = {active = true, number = pn, stream_slot = -1}
}

journal_acknowledge_every_other :: proc(c: ^Connection) {
	for &p, slot in c.flight.app_pkts {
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

journal_order_full_fixture :: proc(t: ^testing.T, c: ^Connection) -> (next: u64) {
	for slot in 0 ..< CONNECTION_PACKETS {
		journal_send_held(t, c, slot, next)
		next += 1
	}

	for _ in 0 ..< 2 {
		journal_acknowledge_every_other(c)

		for slot in 0 ..< CONNECTION_PACKETS {
			if !c.flight.app_pkts[slot].active {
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

@(test)
journal_retry_finds_lost_entries_with_the_order_full :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	next := journal_order_full_fixture(t, c)
	lost: [8]u64
	n := 0

	for &p in c.flight.app_pkts {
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

	for &p in c.flight.app_pkts[CONNECTION_PACKETS - 8:] {
		p = {}
	}

	sync_tx(c)
	testing.expect_value(t, c.tx_used, len(c.tx) - 16 * JOURNAL_PACKET_FRAMES)
	testing.expect_value(t, c.tx_order_n, TX_ORDER)
	testing.expect(t, journal_order_valid(c))
	testing.expect_value(t, journal_unheld(c), 0)
	journal_lost(c, []u64{lost[0], next + 10})
	testing.expect_value(t, c.tx_used, len(c.tx) - 16 * JOURNAL_PACKET_FRAMES)
	journal_send_held(t, c, 0, next)
	testing.expect_value(t, c.tx_order_lo, 0)
	testing.expect_value(t, c.tx_order_n, c.tx_used)
	testing.expect(t, journal_order_valid(c))
}

@(test)
journal_clear_after_a_rejected_0rtt_forgets_every_entry :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	c.model.initialized = true
	c.model.packets[int(Space.Application)] = c.flight.app_pkts[:]
	next := journal_order_full_fixture(t, c)
	order_injected(&c.model, int(Space.Application))
	testing.expect_value(t, recovery_reject_early_packets(&c.model), Recovery_Error.None)
	journal_clear(c)
	testing.expect(t, c.tx_used == 0 && c.tx_end == 0 && len(journal(c)) == 0)
	testing.expect(t, c.tx_order_lo == 0 && c.tx_order_n == 0)

	for p in c.flight.app_pkts {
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
		datagram[at] = 0
		datagram[at + 1] = 0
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

	testing.expectf(t, ack_steps <= int(count) + 1, "%d steps", ack_steps)

	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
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

ack_frames_between_runs :: proc(datagram: []u8) -> (at, frames: int) {
	top := u64(4 * ACK_RANGES)
	datagram[at] = 0x02
	at += 1

	for v in ([4]u64{top, 0, ACK_RANGES - 1, 0}) {
		at, _ = put_varint(datagram, at, v)
	}

	for _ in 1 ..< ACK_RANGES {
		at, _ = put_varint(datagram, at, 2)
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

	search := int(bits.log2(uint(ACK_RANGES))) + 1
	bound := ACK_RANGES + frames + ACK_RANGES * (search + ACK_RANGES)
	testing.expectf(t, ack_steps <= bound, "%d steps, bound %d", ack_steps, bound)
}

@(test)
ack_frames_of_one_packet_keep_every_run_that_holds_a_packet :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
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

@(test)
used_step_walks_the_used_records_in_round_robin_order :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	state := rand.create(20261216)
	context.random_generator = rand.default_random_generator(&state)
	c.streams.allocator = context.allocator
	testing.expect(t, stream_extension_take(c))
	defer stream_extension_give(c)
	n := CONNECTION_STREAMS

	for round in 0 ..< 400 {
		c.used_mask = {}
		density := rand.int_max(5)

		for i in 0 ..< n {
			used := round == 1 || round > 1 && rand.int_max(4) < density
			buf_at(c, i).used = used
			used_mark(c, i, used)
		}

		start := rand.int_max(n)
		at := rand.int_max(n)
		expected: [CONNECTION_STREAMS]int
		count := 0

		for k in at ..< n {
			if buf_at(c, (start + k) % n).used {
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

@(test)
journal_bits_follow_the_entries :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	seed := u64(0x9e3779b97f4a7c15)
	pn := u64(0)

	for step in 0 ..< 5_000 {
		seed = seed * 6364136223846793005 + 1442695040888963407
		roll := seed >> 33

		if roll % 3 != 0 && c.tx_used < len(c.tx) {
			expected := -1
			for e, i in c.tx {
				if !e.active {
					expected = i
					break
				}
			}
			testing.expect(t, record_tx(c, {pn = pn}))
			if !testing.expectf(t, c.tx[expected].active && c.tx[expected].pn == pn, "step %d: not entry %d", step, expected) {
				return
			}
			pn += 1
		} else if c.tx_used > 0 {
			at := int(roll / 3) % len(c.tx)
			for !c.tx[at].active {
				at = (at + 1) % len(c.tx)
			}
			journal_drop(c, &c.tx[at])
		}

		for e, i in c.tx {
			bit := c.tx_active[i / 64] & (u64(1) << uint(i % 64)) != 0
			if !testing.expectf(t, bit == e.active, "step %d: entry %d", step, i) {
				return
			}
		}
	}

	journal_clear(c)
	testing.expect(t, c.tx_active == {}, "a bit left by journal_clear")
}

@(test)
stream_pool_rings_come_from_the_store_and_go_back :: proc(t: ^testing.T) {
	BLOCKS :: 32
	RINGS :: 2
	windows := Stream_Windows {
		send      = 4096,
		recv      = 4096,
		allocator = mem.panic_allocator(),
	}
	ring_bytes := stream_ring_bytes(windows.send, windows.recv)
	region, failed := mem.alloc_bytes(BLOCKS * STREAM_STORE_STRIDE, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	rings_region, rings_failed := mem.alloc_bytes(RINGS * ring_bytes, budget.BLOCK_ALIGNMENT)
	assert(rings_failed == nil)
	defer {
		sanitizer.address_unpoison(region)
		sanitizer.address_unpoison(rings_region)
		_ = mem.free_bytes(region)
		_ = mem.free_bytes(rings_region)
	}
	blocks, rings: budget.Block_Pool
	assert(budget.block_pool_init_fixed(&blocks, region, STREAM_STORE_STRIDE, BLOCKS, nil) == .None)
	assert(budget.block_pool_init_fixed(&rings, rings_region, ring_bytes, RINGS, nil) == .None)
	defer budget.block_pool_destroy(&blocks)
	defer budget.block_pool_destroy(&rings)
	windows.store = { pool = &blocks, base = raw_data(region), blocks = BLOCKS, rings = &rings }

	conns: [3]Connection
	testing.expect_value(t, pool_setup(&conns[0], windows, 1 << 20), Connection_Error.None)
	testing.expect_value(t, pool_setup(&conns[1], windows, 1 << 20), Connection_Error.None)
	testing.expect_value(t, budget.block_pool_out(&rings), RINGS)
	testing.expect_value(t, pool_setup(&conns[2], windows, 1 << 20), Connection_Error.Capacity)
	testing.expect_value(t, budget.block_pool_out(&blocks), 2 * STREAM_FLOOR_BLOCKS)

	c := &conns[0]
	p := &c.streams
	a := &c.bufs[3]
	b := &c.bufs[POOL_RING_RECORDS + 1]
	a.used, b.used = true, true
	testing.expect(t, win_reserve(c, a, .Recv, 0, 2000), "the spare ring took the first group")
	testing.expect(t, p.rings[0] != nil && p.ring_spare == nil)
	testing.expect(t, !win_reserve(c, b, .Recv, 0, 2000), "a second group with no ring left")
	testing.expect(t, p.rings[1] == nil && b.held[.Recv] == 0)
	testing.expect_value(t, budget.block_pool_out(&rings), RINGS)

	win_clear(c, a, .Recv)
	testing.expect(t, p.rings[0] == nil && p.ring_spare != nil, "an empty group became the spare")
	testing.expect(t, win_reserve(c, b, .Recv, 0, 2000), "the spare went to the second group")
	testing.expect(t, p.rings[1] != nil && b.held[.Recv] == 2)

	pool_release(c)
	pool_release(&conns[1])
	testing.expect_value(t, budget.block_pool_out(&rings), 0)
	testing.expect_value(t, budget.block_pool_out(&blocks), 0)
}

Resident_Store :: struct {
	blocks, rings, extensions:               budget.Block_Pool,
	region, rings_region, extensions_region: []u8,
}

resident_store_init :: proc(
	store: ^Resident_Store,
	windows: ^Stream_Windows,
	blocks, rings, extensions: int,
) {
	ring_bytes := stream_ring_bytes(windows.send, windows.recv)
	extension_bytes := (size_of(Stream_Extension) + budget.BLOCK_ALIGNMENT - 1) / budget.BLOCK_ALIGNMENT
	extension_bytes *= budget.BLOCK_ALIGNMENT
	failed: mem.Allocator_Error
	store.region, failed = mem.alloc_bytes(blocks * STREAM_STORE_STRIDE, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	store.rings_region, failed = mem.alloc_bytes(rings * ring_bytes, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	assert(budget.block_pool_init_fixed(&store.blocks, store.region, STREAM_STORE_STRIDE, blocks, nil) == .None)
	assert(budget.block_pool_init_fixed(&store.rings, store.rings_region, ring_bytes, rings, nil) == .None)
	windows.store = {
		pool   = &store.blocks,
		base   = raw_data(store.region),
		blocks = blocks,
		rings  = &store.rings,
	}
	if extensions == 0 {
		return
	}
	store.extensions_region, failed = mem.alloc_bytes(extensions * extension_bytes, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	made := budget.block_pool_init_fixed(&store.extensions, store.extensions_region, extension_bytes, extensions, nil)
	assert(made == .None)
	windows.store.extensions = &store.extensions
}

resident_store_destroy :: proc(store: ^Resident_Store) {
	budget.block_pool_destroy(&store.blocks)
	budget.block_pool_destroy(&store.rings)
	sanitizer.address_unpoison(store.region)
	sanitizer.address_unpoison(store.rings_region)
	_ = mem.free_bytes(store.region)
	_ = mem.free_bytes(store.rings_region)
	if store.extensions_region == nil {
		return
	}
	budget.block_pool_destroy(&store.extensions)
	sanitizer.address_unpoison(store.extensions_region)
	_ = mem.free_bytes(store.extensions_region)
}

resident_memory :: proc(windows: ^Stream_Windows) -> []u8 {
	bytes := stream_resident_bytes(windows.resident, windows.send, windows.recv)
	memory, failed := mem.alloc_bytes(bytes, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	windows.resident_memory = raw_data(memory)
	windows.resident_bytes = len(memory)

	return memory
}

resident_memory_set :: proc(windows: ^Stream_Windows, memory: []u8) {
	windows.resident_memory = raw_data(memory)
	windows.resident_bytes = len(memory)
}

@(test)
a_server_erases_its_handshake_keys_when_the_connection_is_established :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	owner := server_handshake_with_every_key()
	cfg := Adopt_Config {
		role         = .Server,
		local_cid    = []u8{1, 2, 3, 4, 5, 6, 7, 8},
		peer_cid     = []u8{8, 7, 6, 5, 4, 3, 2, 1},
		max_datagram = 1200,
		limits       = {
			max_data             = 8192,
			max_stream_data      = 256,
			max_streams          = 16,
			recv_max_data        = 8192,
			recv_max_stream_data = 256,
			recv_max_streams     = 16,
		},
	}
	testing.expect_value(t, adopt_established(c, &owner, cfg), .None)
	defer connection_destroy(c)
	testing.expect(t, mem.check_zero_ptr(&owner, size_of(owner)), "the handshake moved into the connection")
	expect_handshake_keys_erased(t, &c.hs)
}

@(test)
a_connection_writes_to_no_more_of_its_own_blocks_than_it_fills :: proc(t: ^testing.T) {
	RESIDENT :: Stream_Resident{blocks = 14, ring_groups = 2}
	WINDOW :: 4096
	STREAMS :: [2]u64{1, 4}
	FILLED :: 3
	windows := Stream_Windows {
		send      = 4096,
		recv      = 4096,
		allocator = mem.panic_allocator(),
		resident  = RESIDENT,
	}
	store: Resident_Store
	resident_store_init(&store, &windows, 8, 3, 0)
	defer resident_store_destroy(&store)
	memory := resident_memory(&windows)
	defer mem.free_bytes(memory)
	resident_memory_set(&windows, memory)
	c: Connection
	testing.expect_value(t, pool_setup(&c, windows, WINDOW, STREAMS), Connection_Error.None)
	testing.expect_value(t, c.streams.reserve_n, RESIDENT.blocks)
	testing.expect(t, mem.check_zero(memory), "a connection that received nothing wrote to its blocks")
	stream := &c.bufs[1]
	stream.used = true
	untouched := memory[FILLED * STREAM_STORE_STRIDE:RESIDENT.blocks * STREAM_STORE_STRIDE]

	for round in 0 ..< 2 * RESIDENT.blocks {
		testing.expect(t, win_reserve(&c, stream, .Recv, 0, FILLED * POOL_BLOCK, true), "three blocks of its own")
		testing.expect_value(t, c.streams.reserve_n, RESIDENT.blocks - FILLED)
		win_clear(&c, stream, .Recv)
		testing.expect_value(t, c.streams.reserve_n, RESIDENT.blocks)
		testing.expectf(t, mem.check_zero(untouched), "round %d: a fourth block was written to", round)
	}

	testing.expect(t, win_reserve(&c, stream, .Recv, 0, 4 * POOL_BLOCK, true), "a fourth when it is needed")
	win_clear(&c, stream, .Recv)
	pool_release(&c)
	testing.expect(t, mem.check_zero(memory), "the part came back with octets in it")
}

@(test)
stream_pool_keeps_its_resident_part_in_its_own_memory :: proc(t: ^testing.T) {
	BLOCKS :: 48
	RINGS :: 3
	RESIDENT :: Stream_Resident{blocks = 14, ring_groups = 2}
	WINDOW :: 4096
	STREAMS :: [2]u64{1, 4}
	windows := Stream_Windows {
		send      = 4096,
		recv      = 4096,
		allocator = mem.panic_allocator(),
		resident  = RESIDENT,
	}
	store: Resident_Store
	resident_store_init(&store, &windows, BLOCKS, RINGS, 0)
	defer resident_store_destroy(&store)
	blocks, ring_groups := stream_store_floor(RESIDENT)
	testing.expect(t, blocks == 0 && ring_groups == 0, "a resident part takes no floor from the store")
	blocks, ring_groups = stream_store_floor({})
	testing.expect(t, blocks == STREAM_FLOOR_BLOCKS && ring_groups == 1)
	ring_bytes := stream_ring_bytes(windows.send, windows.recv)
	testing.expect_value(
		t,
		stream_resident_bytes(RESIDENT, windows.send, windows.recv),
		RESIDENT.blocks * STREAM_STORE_STRIDE + RESIDENT.ring_groups * ring_bytes,
	)
	testing.expect_value(t, stream_resident_bytes({}, windows.send, windows.recv), 0)

	conns: [4]Connection
	memories: [4][]u8

	for &memory in memories {
		memory = resident_memory(&windows)
	}

	defer for memory in memories {
		_ = mem.free_bytes(memory)
	}

	for &c, index in conns[:3] {
		resident_memory_set(&windows, memories[index])
		testing.expect_value(t, pool_setup(&c, windows, WINDOW, STREAMS), Connection_Error.None)
		testing.expect_value(t, c.streams.reserve_n, RESIDENT.blocks)
		testing.expect(t, c.streams.rings[0] != nil && c.streams.rings[1] != nil)
		testing.expect(t, c.streams.rings[2] == nil && c.streams.ring_spare == nil)
	}

	testing.expect_value(t, budget.block_pool_out(&store.blocks), 0)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 0)

	c := &conns[0]
	p := &c.streams
	a := &c.bufs[1]
	b := &c.bufs[POOL_RING_RECORDS + 2]
	a.used, b.used = true, true
	testing.expect(t, win_reserve(c, a, .Recv, 0, 4000, true), "four blocks of its own")
	testing.expect_value(t, p.reserve_n, RESIDENT.blocks - 4)
	testing.expect(t, !win_reserve(c, b, .Recv, 0, 3000), "the receive side took from the store")
	testing.expect(t, win_reserve(c, b, .Send, 0, 3000), "three blocks of the store to send from")
	testing.expect_value(t, p.reserve_n, RESIDENT.blocks - 4)
	testing.expect_value(t, budget.block_pool_out(&store.blocks), 3)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 0)
	win_clear(c, b, .Send)
	testing.expect_value(t, p.reserve_n, RESIDENT.blocks - 4)
	testing.expect_value(t, budget.block_pool_out(&store.blocks), 0)
	d := &c.bufs[POOL_RING_RECORDS]
	last := &c.bufs[0]
	d.used, last.used = true, true
	testing.expect(t, win_reserve(c, b, .Recv, 0, 5 * POOL_BLOCK, true), "five more of its own")
	testing.expect(t, win_reserve(c, d, .Recv, 0, 5 * POOL_BLOCK, true), "the last five of its own")
	testing.expect_value(t, p.reserve_n, 0)
	testing.expect(t, !win_reserve(c, last, .Recv, 0, 1, true), "a block it does not own")
	testing.expect_value(t, budget.block_pool_out(&store.blocks), 0)
	win_clear(c, d, .Recv)
	win_clear(c, b, .Recv)
	win_clear(c, a, .Recv)
	testing.expect_value(t, p.reserve_n, RESIDENT.blocks)
	testing.expect(t, p.rings[0] != nil && p.rings[1] != nil, "its own ring groups went away")

	held: [BLOCKS][^]u8
	testing.expect(t, budget.block_take_all(&store.blocks, held[:]) == nil)
	resident_memory_set(&windows, memories[3])
	testing.expect_value(t, pool_setup(&conns[3], windows, WINDOW, STREAMS), Connection_Error.None)
	testing.expect(t, win_reserve(&conns[3], &conns[3].bufs[0], .Recv, 0, 4000, true))
	win_clear(&conns[3], &conns[3].bufs[0], .Recv)
	budget.block_give_all(&store.blocks, held[:])

	for &conn in conns {
		pool_release(&conn)
	}

	for memory in memories {
		testing.expect(t, mem.check_zero(memory), "a resident part came back with octets in it")
	}

	testing.expect_value(t, budget.block_pool_out(&store.blocks), 0)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 0)
	resident_memory_set(&windows, memories[0])
	testing.expect_value(t, pool_setup(c, windows, WINDOW, STREAMS), Connection_Error.None)
	pool_release(c)
}

@(test)
a_closed_connection_that_releases_its_streams_holds_no_shared_part :: proc(t: ^testing.T) {
	windows := Stream_Windows {
		send      = 4096,
		recv      = 4096,
		allocator = mem.panic_allocator(),
	}
	store: Resident_Store
	resident_store_init(&store, &windows, STREAM_STORE_SHARE * (STREAM_FLOOR_BLOCKS + 8), 2, 1)
	defer resident_store_destroy(&store)
	c := new(Connection)
	defer free(c)
	testing.expect_value(t, pool_setup(c, windows, 4096), Connection_Error.None)
	testing.expect_value(t, budget.block_pool_out(&store.blocks), STREAM_FLOOR_BLOCKS)
	testing.expect(t, stream_extension_take(c))
	octets: [3000]u8 = 0xa5

	for slot in ([2]int{0, CONNECTION_STREAMS - 1}) {
		b := buf_at(c, slot)
		b.used = true
		used_mark(c, slot, true)
		c.used_count += 1
		testing.expect(t, win_reserve(c, b, .Send, 0, u64(len(octets))))
		win_write(c, b, .Send, 0, octets[:])
	}

	testing.expect(t, budget.block_pool_out(&store.blocks) > STREAM_FLOOR_BLOCKS)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 2)
	testing.expect_value(t, budget.block_pool_out(&store.extensions), 1)
	release_all(&c.model)

	for _ in 0 ..< 2 {
		connection_release_streams(c)
		testing.expect_value(t, budget.block_pool_out(&store.blocks), 0)
		testing.expect_value(t, budget.block_pool_out(&store.rings), 0)
		testing.expect_value(t, budget.block_pool_out(&store.extensions), 0)
		testing.expect(t, c.extension == nil && c.used_count == 0 && c.used_mask == {})
		testing.expect(t, !c.bufs[0].used, "a record outlived its blocks")
	}

	pool_release(c)
}

@(test)
stream_pool_holds_the_extension_its_resident_rings_reach :: proc(t: ^testing.T) {
	GROUPS :: STREAM_RESIDENT / POOL_RING_RECORDS + 1
	windows := Stream_Windows {
		send      = 4096,
		recv      = 4096,
		allocator = mem.panic_allocator(),
		resident  = {blocks = 8, ring_groups = GROUPS},
	}
	store: Resident_Store
	resident_store_init(&store, &windows, 16, 2, 0)
	defer resident_store_destroy(&store)
	testing.expect(t, stream_resident_extension(windows.resident))
	within := Stream_Resident{blocks = 8, ring_groups = GROUPS - 1}
	testing.expect(t, !stream_resident_extension(within), "sixteen records are in the connection")
	ring_bytes := stream_ring_bytes(windows.send, windows.recv)
	testing.expect_value(
		t,
		stream_resident_bytes(windows.resident, windows.send, windows.recv),
		8 * STREAM_STORE_STRIDE + GROUPS * ring_bytes + stream_extension_bytes(),
	)
	memory := resident_memory(&windows)
	defer _ = mem.free_bytes(memory)

	c := new(Connection)
	defer free(c)
	testing.expect_value(t, pool_setup(c, windows, 4096, {1, 1}), Connection_Error.None)
	testing.expect(t, c.extension != nil && buf_slots(c) == CONNECTION_STREAMS)
	inside := uintptr(c.extension) - uintptr(raw_data(memory))
	testing.expect(t, inside < uintptr(len(memory)), "the extension is not its own")
	testing.expect(t, c.streams.rings[GROUPS - 1] != nil && c.streams.rings[GROUPS] == nil)
	stream_extension_settle(c)
	testing.expect(t, c.extension != nil, "an unused resident extension went back")
	last := buf_at(c, CONNECTION_STREAMS - 1)
	last.used = true
	last.id = 77
	pool_release(c)
	testing.expect(t, c.extension == nil)
	testing.expect(t, mem.check_zero(memory), "the extension kept its records")
	testing.expect_value(t, budget.block_pool_out(&store.blocks), 0)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 0)
}

@(test)
stream_pool_refuses_a_resident_part_it_cannot_hold :: proc(t: ^testing.T) {
	windows := Stream_Windows {
		send      = 4096,
		recv      = 4096,
		allocator = mem.panic_allocator(),
		resident  = {blocks = 8, ring_groups = POOL_RING_GROUPS},
	}
	store: Resident_Store
	resident_store_init(&store, &windows, 16, 4, 0)
	defer resident_store_destroy(&store)
	memory := resident_memory(&windows)
	defer _ = mem.free_bytes(memory)
	c := new(Connection)
	defer free(c)

	for resident in ([]Stream_Resident {
		{blocks = 8},
		{ring_groups = 2},
		{blocks = -1, ring_groups = 2},
		{blocks = 8, ring_groups = POOL_RING_GROUPS + 1},
	}) {
		windows.resident = resident
		testing.expect_value(t, pool_setup(c, windows, 4096, {1, 1}), Connection_Error.Invalid)
	}

	windows.resident = {blocks = 8, ring_groups = 2}
	enough := stream_resident_bytes(windows.resident, windows.send, windows.recv)
	short := windows
	short.resident_bytes = enough - 1
	testing.expect_value(t, pool_setup(c, short, 4096, {1, 1}), Connection_Error.Invalid)
	absent := windows
	absent.resident_memory = nil
	testing.expect_value(t, pool_setup(c, absent, 4096, {1, 1}), Connection_Error.Invalid)
	askew := windows
	resident_memory_set(&askew, memory[8:])
	testing.expect_value(t, pool_setup(c, askew, 4096, {1, 1}), Connection_Error.Invalid)
	unringed := windows
	unringed.store.rings = nil
	testing.expect_value(t, pool_setup(c, unringed, 4096, {1, 1}), Connection_Error.Invalid)
	heap := windows
	heap.store = {}
	heap.allocator = context.allocator
	testing.expect_value(t, pool_setup(c, heap, 4096, {1, 1}), Connection_Error.Invalid)
	small := windows
	small.send, small.recv = CONNECTION_STREAM_BYTES, CONNECTION_STREAM_BYTES
	testing.expect_value(t, pool_setup(c, small, 4096, {1, 1}), Connection_Error.Invalid)
	testing.expect(t, mem.check_zero(memory), "a refused setup wrote to the memory")
	testing.expect_value(t, pool_setup(c, windows, 4096, {1, 1}), Connection_Error.None)
	pool_release(c)
}

@(test)
stream_ring_need_counts_each_group_without_a_ring_once :: proc(t: ^testing.T) {
	BLOCKS :: 32
	RINGS :: 3
	windows := Stream_Windows {
		send      = 4096,
		recv      = 4096,
		allocator = mem.panic_allocator(),
	}
	ring_bytes := stream_ring_bytes(windows.send, windows.recv)
	region, failed := mem.alloc_bytes(BLOCKS * STREAM_STORE_STRIDE, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	rings_region, rings_failed := mem.alloc_bytes(RINGS * ring_bytes, budget.BLOCK_ALIGNMENT)
	assert(rings_failed == nil)
	defer {
		sanitizer.address_unpoison(region)
		sanitizer.address_unpoison(rings_region)
		_ = mem.free_bytes(region)
		_ = mem.free_bytes(rings_region)
	}
	blocks, rings: budget.Block_Pool
	assert(budget.block_pool_init_fixed(&blocks, region, STREAM_STORE_STRIDE, BLOCKS, nil) == .None)
	assert(budget.block_pool_init_fixed(&rings, rings_region, ring_bytes, RINGS, nil) == .None)
	defer budget.block_pool_destroy(&blocks)
	defer budget.block_pool_destroy(&rings)
	windows.store = { pool = &blocks, base = raw_data(region), blocks = BLOCKS, rings = &rings }

	c := new(Connection)
	defer free(c)
	testing.expect_value(t, pool_setup(c, windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	a := &c.bufs[0]
	b := &c.bufs[1]
	d := &c.bufs[POOL_RING_RECORDS]
	a.used, b.used, d.used = true, true, true

	need: Ring_Need
	ring_need_note(c, a, &need)
	ring_need_note(c, b, &need)
	testing.expect_value(t, need.count, 1)
	ring_need_note(c, d, &need)
	testing.expect_value(t, need.count, 2)
	testing.expect(t, pool_rings_has(c, 3), "the spare and the two rings of the store")
	testing.expect(t, !pool_rings_has(c, 4))

	testing.expect(t, win_reserve(c, a, .Recv, 0, 2000))
	held: Ring_Need
	ring_need_note(c, b, &held)
	testing.expect_value(t, held.count, 0)
	testing.expect(t, pool_rings_has(c, 2), "the spare is gone and the store has two")
	testing.expect(t, !pool_rings_has(c, 3))
	win_clear(c, a, .Recv)

	plain := new(Connection)
	defer free(plain)
	pool_small(plain, context.allocator)
	defer pool_release(plain)
	unpooled: Ring_Need
	ring_need_note(plain, nil, &unpooled)
	testing.expect_value(t, unpooled.count, 0)
	testing.expect(t, pool_rings_has(plain, 1), "rings outside a store are not counted")
}

ring_need_frame :: proc(c: ^Connection, id: u64, need: ^Ring_Need) {
	ring_need_open(c, id, need)
	ring_need_note(c, nil, need)
}

@(test)
stream_ring_need_counts_the_groups_a_packet_s_new_streams_land_in :: proc(t: ^testing.T) {
	BLOCKS :: 32
	RINGS :: 8
	STREAMS :: 16
	windows := Stream_Windows {
		send      = 4096,
		recv      = 4096,
		allocator = mem.panic_allocator(),
	}
	store: Resident_Store
	resident_store_init(&store, &windows, BLOCKS, RINGS, 0)
	defer resident_store_destroy(&store)

	c := new(Connection)
	defer free(c)
	testing.expect_value(t, pool_setup(c, windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	c.recv_streams = { 100, 100 }

	opened: Ring_Need

	for stream in 0 ..< STREAMS {
		ring_need_frame(c, u64(stream) << 2 | 1, &opened)
	}

	testing.expect_value(t, opened.records, STREAMS)
	testing.expect_value(t, opened.count, STREAMS / POOL_RING_RECORDS)
	testing.expect(t, pool_rings_has(c, opened.count), "sixteen streams fit four groups")

	twice: Ring_Need
	ring_need_frame(c, 1, &twice)
	ring_need_frame(c, 1, &twice)
	testing.expect_value(t, twice.count, 1)

	skipped: Ring_Need
	ring_need_frame(c, 15 << 2 | 1, &skipped)
	testing.expect_value(t, skipped.records, 16)
	testing.expect_value(t, skipped.count, 1)

	empty: Ring_Need
	ring_need_open(c, 15 << 2 | 1, &empty)
	testing.expect_value(t, empty.count, 0)

	limited: Ring_Need
	ring_need_frame(c, 100 << 2 | 1, &limited)
	ring_need_frame(c, 4, &limited)
	testing.expect_value(t, limited.records, 0)
	testing.expect_value(t, limited.count, 0)

	for local in 0 ..< 3 {
		testing.expect(t, new_record(c, u64(local) << 2) != nil)
	}

	spread: Ring_Need

	for stream in 0 ..< POOL_RING_RECORDS {
		ring_need_frame(c, u64(stream) << 2 | 1, &spread)
	}

	testing.expect_value(t, spread.count, 2)

	shared: Ring_Need
	ring_need_note(c, &c.bufs[0], &shared)
	testing.expect_value(t, shared.count, 1)
	ring_need_frame(c, 1, &shared)
	testing.expect_value(t, shared.count, 1)
	ring_need_frame(c, 5, &shared)
	testing.expect_value(t, shared.count, 2)

	late: Ring_Need
	ring_need_frame(c, 1, &late)
	testing.expect_value(t, late.count, 1)
	ring_need_note(c, &c.bufs[0], &late)
	testing.expect_value(t, late.count, 1)

	testing.expect(t, win_reserve(c, &c.bufs[0], .Recv, 0, 2000))
	ringed: Ring_Need
	ring_need_frame(c, 1, &ringed)
	testing.expect_value(t, ringed.count, 0)
	ring_need_frame(c, 5, &ringed)
	testing.expect_value(t, ringed.count, 1)
	win_clear(c, &c.bufs[0], .Recv)
}

@(test)
stream_pool_spares_count_what_the_shared_part_of_the_store_holds :: proc(t: ^testing.T) {
	BLOCKS :: 400
	LEFT :: budget.BLOCK_STEAL_BATCH
	windows := Stream_Windows {
		send      = 128 * POOL_BLOCK,
		recv      = 128 * POOL_BLOCK,
		allocator = context.allocator,
	}
	region, failed := mem.alloc_bytes(BLOCKS * STREAM_STORE_STRIDE, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	defer {
		sanitizer.address_unpoison(region)
		_ = mem.free_bytes(region)
	}
	pools: [2]budget.Block_Pool
	sharded: budget.Sharded_Pool
	assert(budget.sharded_pool_init(&sharded, region, STREAM_STORE_STRIDE, pools[:]) == .None)
	defer budget.sharded_pool_destroy(&sharded)
	windows.store = { pool = &pools[0], base = raw_data(region), blocks = BLOCKS }

	c := new(Connection)
	defer free(c)
	testing.expect_value(t, pool_setup(c, windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	share := budget.block_pool_capacity(&pools[0]) / STREAM_STORE_SHARE
	testing.expect_value(t, pool_room(c, .Send), share)
	testing.expect(t, pools[0].spares < share, "the worker's own cache holds less than a connection may take")
	testing.expect_value(t, pool_spares(c, .Send), share)

	elsewhere: [BLOCKS][^]u8
	taken := 0
	for sharded.overflow.spares > LEFT {
		block, error := budget.block_take(&pools[1])
		assert(error == nil)
		elsewhere[taken] = block
		taken += 1
	}
	defer for block in elsewhere[:taken] do budget.block_give(&pools[1], block)

	reach := pools[0].spares + LEFT
	testing.expect_value(t, pool_spares(c, .Send), reach)
	b := &c.bufs[3]
	b.used = true
	more := u64(reach + 1) * POOL_BLOCK
	testing.expect(t, !win_reserve(c, b, .Send, 0, more), "a block more than the store could give")
	testing.expect(t, win_reserve(c, b, .Send, 0, u64(reach) * POOL_BLOCK), "the spares that were counted")
	testing.expect_value(t, pool_spares(c, .Send), 0)
}

@(test)
stream_blocks_are_wiped_up_to_their_highest_write :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	windows := Stream_Windows {
		send      = 4 * POOL_BLOCK,
		recv      = 4 * POOL_BLOCK,
		send_pool = 4 * POOL_BLOCK,
		recv_pool = 4 * POOL_BLOCK,
		allocator = context.allocator,
	}
	testing.expect_value(t, pool_setup(c, windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	b := &c.bufs[3]
	b.used = true
	block := u64(POOL_BLOCK)
	data: [300]u8
	for &v, i in data {
		v = u8(i % 251 + 1)
	}

	testing.expect(t, win_reserve(c, b, .Recv, 0, 2 * block))
	lo := block + 400
	win_write(c, b, .Recv, lo, data[:])
	win_set(c, b, .Recv, PRESENT, lo, len(data), true)
	win_write(c, b, .Recv, 10, data[:20])
	win_set(c, b, .Recv, PRESENT, 10, 20, true)
	entries: [2]u32
	ring := win_ring(c, b, .Recv)
	copy(entries[:], ring[:2])
	win_clear(c, b, .Recv)

	for entry in entries {
		raw := pool_block(&c.streams, entry)
		testing.expect(t, mem.check_zero(raw[4:]), "a block given back keeps none of its octets")
	}

	testing.expect(t, win_reserve(c, b, .Send, 0, block))
	win_write(c, b, .Send, 0, data[:100])
	b.n = 100
	win_set(c, b, .Send, .Retry, 0, 100, true)
	send := win_ring(c, b, .Send)[0]
	send_advance(c, b, 100)
	testing.expect(t, mem.check_zero(pool_block(&c.streams, send)[4:]), "the send block is wiped")
}

@(test)
stream_pool_share_is_a_quarter_of_what_its_worker_reaches :: proc(t: ^testing.T) {
	COUNT :: 900
	WINDOW :: 1 << 30
	STREAMS :: [2]u64{100, 16}

	Cut :: struct {
		pools, keep_each: int,
		reach:            int,
	}

	windows := Stream_Windows {
		send      = 256 << 10,
		recv      = 256 << 10,
		allocator = mem.panic_allocator(),
	}
	store: Resident_Store
	resident_store_init(&store, &windows, COUNT, 2, 0)
	defer resident_store_destroy(&store)
	c: Connection
	testing.expect_value(t, budget.block_pool_capacity(&store.blocks), COUNT)
	testing.expect_value(t, pool_setup(&c, windows, WINDOW, STREAMS), Connection_Error.None)
	testing.expect_value(t, c.streams.quota, [Direction]int{.Send = COUNT / 4, .Recv = COUNT / 4})
	pool_release(&c)
	budget.block_pool_destroy(&store.blocks)

	for cut in ([]Cut{{1, COUNT, 900}, {4, COUNT, 360}, {8, COUNT, 200}, {8, 0, 676}, {8, 1, 893}}) {
		pools: [8]budget.Block_Pool
		sharded: budget.Sharded_Pool
		sanitizer.address_unpoison(store.region)
		made := budget.sharded_pool_init(
			&sharded,
			store.region,
			STREAM_STORE_STRIDE,
			pools[:cut.pools],
			cut.keep_each,
		)
		assert(made == .None)
		windows.store.pool = &pools[cut.pools - 1]
		testing.expect_value(t, budget.block_pool_capacity(windows.store.pool), cut.reach)
		testing.expect_value(t, pool_setup(&c, windows, WINDOW, STREAMS), Connection_Error.None)
		testing.expectf(
			t,
			c.streams.quota == [Direction]int{.Send = cut.reach / 4, .Recv = cut.reach / 4},
			"%v: a connection may hold %v of the %d blocks its worker reaches",
			cut,
			c.streams.quota,
			cut.reach,
		)
		pool_release(&c)
		testing.expect_value(t, budget.block_pool_out(windows.store.pool), 0)
		budget.sharded_pool_destroy(&sharded)
	}

	sanitizer.address_unpoison(store.region)
	again := budget.block_pool_init_fixed(&store.blocks, store.region, STREAM_STORE_STRIDE, COUNT, nil)
	assert(again == .None)
}

@(test)
stream_pool_sends_from_blocks_of_its_own_before_the_store :: proc(t: ^testing.T) {
	BLOCKS :: 32
	RINGS :: 3
	WINDOW :: 4096
	STREAMS :: [2]u64{1, 4}

	for floor in ([]int{0, 1, 4, 7}) {
		for backed in ([]bool{true, false}) {
			resident := Stream_Resident{send_blocks = floor}

			if backed {
				resident.blocks, resident.ring_groups = 14, 2
			}

			windows := Stream_Windows {
				send      = 16 * 1024,
				recv      = 4096,
				allocator = mem.panic_allocator(),
				resident  = resident,
			}
			store: Resident_Store
			resident_store_init(&store, &windows, BLOCKS, RINGS, 0)
			memory := resident_memory(&windows)
			testing.expect_value(t, len(memory) > 0, backed || floor > 0)
			c: Connection
			testing.expect_value(t, pool_setup(&c, windows, WINDOW, STREAMS), Connection_Error.None)
			p := &c.streams
			floor_blocks, floor_rings := stream_store_floor(resident)
			testing.expect_value(t, floor_blocks, 0 if backed else STREAM_FLOOR_BLOCKS)
			testing.expect_value(t, floor_rings, 0 if backed else 1)
			testing.expect_value(t, credit_backed(&c), backed)
			testing.expect_value(t, p.send_n, floor)
			testing.expect_value(t, p.reserve_n, 14 if backed else STREAM_FLOOR_BLOCKS)
			testing.expect_value(t, budget.block_pool_out(&store.blocks), floor_blocks)
			testing.expect_value(t, budget.block_pool_out(&store.rings), floor_rings)
			testing.expect_value(t, p.quota[.Send], BLOCKS / STREAM_STORE_SHARE + floor)
			testing.expect_value(t, pool_spares(&c, .Send), BLOCKS / STREAM_STORE_SHARE + floor)

			a := &c.bufs[0]
			b := &c.bufs[1]
			a.used, b.used = true, true
			testing.expect(t, win_reserve(&c, a, .Send, 0, u64(floor) * POOL_BLOCK), "its own blocks")
			testing.expect_value(t, p.send_n, 0)
			testing.expect_value(t, p.held[.Send], floor)
			testing.expect_value(t, budget.block_pool_out(&store.blocks), floor_blocks)
			testing.expect(t, win_reserve(&c, b, .Send, 0, 2 * POOL_BLOCK), "two more of the store's")
			testing.expect_value(t, budget.block_pool_out(&store.blocks), floor_blocks + 2)
			testing.expect_value(t, p.reserve_n, 14 if backed else STREAM_FLOOR_BLOCKS)
			win_clear(&c, a, .Send)
			win_clear(&c, b, .Send)
			testing.expect_value(t, p.send_n, floor)
			testing.expect_value(t, p.held[.Send], 0)
			testing.expect_value(t, budget.block_pool_out(&store.blocks), floor_blocks)

			held: [BLOCKS][^]u8
			left := BLOCKS - floor_blocks
			testing.expect(t, budget.block_take_all(&store.blocks, held[:left]) == nil)
			testing.expect_value(t, pool_spares(&c, .Send), floor)
			testing.expect_value(t, pool_has(&c, .Send, floor), true)
			testing.expect_value(t, pool_has(&c, .Send, floor + 1), false)
			testing.expect_value(
				t,
				win_reserve(&c, a, .Send, 0, POOL_BLOCK),
				floor > 0,
			)
			testing.expect(t, !win_reserve(&c, b, .Send, 0, u64(floor) * POOL_BLOCK + 1), "past its own blocks")
			rest := u64(max(floor - 1, 0))
			testing.expect(t, win_reserve(&c, b, .Send, 0, rest * POOL_BLOCK), "the rest of its own blocks")
			testing.expect_value(t, p.send_n, 0)
			testing.expect(t, !win_reserve(&c, b, .Send, 0, (rest + 1) * POOL_BLOCK), "one more than it owns")

			if backed {
				d := &c.bufs[2]
				d.used = true
				testing.expect(t, win_reserve(&c, d, .Recv, 0, 4 * POOL_BLOCK, true), "its receive blocks")
				testing.expect_value(t, p.reserve_n, 10)
				win_clear(&c, d, .Recv)
				testing.expect_value(t, p.reserve_n, 14)
			}

			win_clear(&c, a, .Send)
			win_clear(&c, b, .Send)
			testing.expect_value(t, p.send_n, floor)
			testing.expect_value(t, p.lease_n, 0)
			budget.block_give_all(&store.blocks, held[:left])
			pool_release(&c)
			testing.expect(t, mem.check_zero(memory), "its own blocks came back with octets in them")
			testing.expect_value(t, budget.block_pool_out(&store.blocks), 0)
			testing.expect_value(t, budget.block_pool_out(&store.rings), 0)
			resident_store_destroy(&store)
			_ = mem.free_bytes(memory)
		}
	}
}

@(test)
stream_pool_refuses_blocks_of_its_own_that_cannot_work :: proc(t: ^testing.T) {
	BLOCKS :: 32
	windows := Stream_Windows {
		send      = 16 * 1024,
		recv      = 4096,
		allocator = mem.panic_allocator(),
		resident  = {send_blocks = 4},
	}
	store: Resident_Store
	resident_store_init(&store, &windows, BLOCKS, 2, 0)
	defer resident_store_destroy(&store)
	memory := resident_memory(&windows)
	defer _ = mem.free_bytes(memory)
	c: Connection
	valid := windows
	testing.expect_value(t, pool_setup(&c, valid, 4096, {1, 4}), Connection_Error.None)
	pool_release(&c)

	Case :: struct {
		resident: Stream_Resident,
		why:      string,
	}

	for bad in ([]Case {
		{{send_blocks = -1}, "a negative number of send blocks"},
		{{send_blocks = CONNECTION_STREAMS * 17 + 1}, "more send blocks than a connection sends from"},
		{{ring_groups = 1, send_blocks = 4}, "ring groups without receive blocks"},
		{{blocks = -1, send_blocks = 4}, "a negative number of receive blocks"},
	}) {
		windows.resident = bad.resident
		testing.expect_value(t, pool_setup(&c, windows, 4096, {1, 4}), Connection_Error.Invalid)
	}

	windows = valid
	windows.resident_bytes -= 1
	testing.expect_value(t, pool_setup(&c, windows, 4096, {1, 4}), Connection_Error.Invalid)
	windows = valid
	windows.store = {}
	testing.expect_value(t, pool_setup(&c, windows, 4096, {1, 4}), Connection_Error.Invalid)
	small := Stream_Windows{resident = {send_blocks = 1}}
	testing.expect_value(t, pool_setup(&c, small, 4096, {1, 4}), Connection_Error.Invalid)
}

@(test)
stream_credit_packet_carries_the_connection_limit_once :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.credit.floor.window = 4096
	c.credit.window = 4096
	c.model.recv_max_data = 4096
	testing.expect(t, !credit_carries_data(c, false), "the peer already holds this limit")
	c.model.recv_max_data = 5000
	testing.expect(t, credit_carries_data(c, false))
	testing.expect(t, credit_carries_data(c, true))
	c.max_data_dirty = true
	testing.expect(t, credit_carries_data(c, false), "limits that stay behind leave the frame to the credit")
	testing.expect(t, !credit_carries_data(c, true), "the limits already put MAX_DATA in this packet")
	c.max_data_dirty = false
	c.max_data_sent = 5000
	testing.expect(t, !credit_carries_data(c, false), "a limit already sent is not sent again")

	frame: [32]u8
	at, ok := encode_credit(frame[:], 0, 8, 300, 5000)
	testing.expect(t, ok)
	testing.expect_value(t, at, 7)
	testing.expect_value(t, frame[0], u8(0x10))
	testing.expect_value(t, frame[3], u8(0x11))
	at, ok = encode_credit(frame[:], 0, 8, 300, 5000, false)
	testing.expect(t, ok)
	testing.expect_value(t, at, 4)
	testing.expect_value(t, frame[0], u8(0x11))
	testing.expect_value(t, frame[1], u8(8))
}

@(test)
stream_lost_limits_are_due_again_as_the_packet_carried_them :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.role = .Client
	open, open_error := open_local(c, 0)
	ended, ended_error := open_local(c, 4)
	testing.expect(t, open_error == .None && ended_error == .None)

	if open == nil || ended == nil {
		return
	}

	ended.recv_fin = true

	Case :: struct {
		lost:     Tx_Packet,
		data:     bool,
		requests: bool,
		stream:   bool,
		why:      string,
	}

	for item in ([]Case {
		{{credit = true}, false, false, true, "a stream's limit"},
		{{credit = true, max_data = true}, true, false, true, "a stream's limit and the connection's"},
		{{id = 4, credit = true, max_data = true}, true, false, false, "both, and the stream ended"},
		{{id = 4, credit = true}, false, false, false, "the limit of a stream that ended"},
		{{id = 8, credit = true, max_data = true}, true, false, false, "both, and the stream is gone"},
		{{max_data = true}, true, false, false, "the connection's limit"},
		{{max_streams = {true, false}}, false, true, false, "the number of streams"},
	}) {
		c.max_data_dirty = false
		c.max_streams_dirty = {}
		open.credit_dirty, ended.credit_dirty = false, false
		mark_retry(c, item.lost)
		testing.expectf(t, c.max_data_dirty == item.data, "%s: the connection", item.why)
		testing.expectf(t, c.max_streams_dirty == {item.requests, false}, "%s: the streams", item.why)
		testing.expectf(t, open.credit_dirty == item.stream, "%s: the stream", item.why)
		testing.expectf(t, !ended.credit_dirty, "%s: a stream that ended needs none", item.why)
	}
}

@(test)
stream_connection_limit_is_announced_once_half_a_window_was_read :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.credit.floor.window = 4096
	c.credit.window = 4096
	c.model.recv_max_data = 4096
	max_data_owe(c)
	testing.expect(t, !c.max_data_dirty, "the peer holds this limit from the handshake")
	c.model.recv_max_data = 4096 + 2047
	max_data_mark(c)
	testing.expect(t, !c.max_data_dirty, "the peer still holds more than half a window")
	max_data_owe(c)
	testing.expect(t, c.max_data_dirty, "credit a reaped stream gave back is announced at once")
	c.max_data_dirty = false
	c.model.recv_max_data = 4096 + 2048
	max_data_mark(c)
	testing.expect(t, c.max_data_dirty)
	c.max_data_dirty = false
	c.max_data_sent = 4096 + 2048
	max_data_mark(c)
	max_data_owe(c)
	testing.expect(t, !c.max_data_dirty, "a limit already sent is not marked again")
}

@(test)
stream_credit_is_announced_when_a_read_crosses_half_a_stream_window :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.model.max_stream_data_recv = 1000
	testing.expect(t, !stream_credit_due(c, 1000 + 499, 499))
	testing.expect(t, stream_credit_due(c, 1000 + 500, 500))
	testing.expect(t, !stream_credit_due(c, 1000 + 900, 400))
	testing.expect(t, stream_credit_due(c, 1000 + 1001, 101))
	testing.expect(t, stream_credit_due(c, 1000 + 2500, 2500))
	c.model.max_stream_data_recv = 0
	testing.expect(t, stream_credit_due(c, 1, 1))
}
