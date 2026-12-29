package quic

import "base:sanitizer"
import "core:log"
import "core:math/bits"
import "core:mem"
import "core:math/rand"
import "core:slice"
import "core:testing"
import "shared:async/budget"

frames_parsed :: proc(
	src: []u8,
	held: ^Recovery = nil,
	space := 0,
	refuse: [2]u64 = {},
) -> (
	parsed: Parsed,
	ok: bool,
) {
	ok = parse_frames(&parsed, src, held, space, refuse)

	return
}

@(test)
ack_frame_carries_the_ack_delay :: proc(t: ^testing.T) {
	frame: [32]u8
	n, ok := encode_ack(frame[:], 0, 900, 880, ack_delay_field(12 * MICROS))
	testing.expect(t, ok)
	parsed, pok := frames_parsed(frame[:n])
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_largest, u64(900))
	testing.expect_value(t, parsed.ack_ranges[0], [2]u64{880, 900})
	testing.expect_value(t, parsed.ack_delay, u64(1500))
	testing.expect_value(t, ack_delay_micros(parsed.ack_delay, K_ACK_DELAY_EXPONENT), 12 * MICROS)

	n, ok = encode_ack(frame[:], 0, 7, 7)
	testing.expect(t, ok)
	parsed, pok = frames_parsed(frame[:n])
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
	parsed, pok := frames_parsed(frame[:n])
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
	parsed, pok := frames_parsed(payload[:n])
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_n, 2)
	testing.expect_value(t, parsed.ack_ranges[0], [2]u64{118, 120})
	testing.expect_value(t, parsed.ack_ranges[1], [2]u64{100, 110})
	testing.expect_value(t, parsed.ack_largest, u64(120))
	testing.expect_value(t, ack_delay_micros(parsed.ack_delay, K_ACK_DELAY_EXPONENT), 3 * MICROS)

	n, ok = encode_ack(payload[:], 0, 110, 100, ack_delay_field(9 * MICROS))
	testing.expect(t, ok)
	n, ok = encode_ack(payload[:], n, 120, 111, ack_delay_field(3 * MICROS))
	testing.expect(t, ok)
	parsed, pok = frames_parsed(payload[:n])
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
	parsed, pok = frames_parsed(payload[:n])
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
	parsed, pok = frames_parsed(payload[:n])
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
	parsed, ok := frames_parsed([]u8{0x1d, 0x41, 0x00, 0x00})
	testing.expect(t, ok)
	testing.expect(t, parsed.close && parsed.close_application)
	testing.expect_value(t, parsed.close_error, u64(0x100))
	parsed, ok = frames_parsed([]u8{0x1c, 0x07, 0x00, 0x00})
	testing.expect(t, ok)
	testing.expect(t, parsed.close && !parsed.close_application)
	testing.expect_value(t, parsed.close_error, u64(7))
}

@(test)
path_frames_parse_all_nonces_and_reject_invalid_ids :: proc(t: ^testing.T) {
	frame := [18]u8{0x1a, 1, 2, 3, 4, 5, 6, 7, 8, 0x1b, 8, 7, 6, 5, 4, 3, 2, 1}
	p, ok := frames_parsed(frame[:])
	testing.expect(t, ok)
	testing.expect_value(t, p.path_n, 2)
	testing.expect(t, !p.paths[0].response && p.paths[1].response)
	_, ok = frames_parsed([]u8{0x18, 0, 1, 1, 9})
	testing.expect(t, !ok)
	_, ok = frames_parsed([]u8{0x18, 0, 0, 0})
	testing.expect(t, !ok)
}

@(test)
parse_rejects_an_empty_new_token :: proc(t: ^testing.T) {
	_, ok := frames_parsed([]u8{0x07, 0x00})
	testing.expect(t, !ok)
	p: Parsed
	p, ok = frames_parsed([]u8{0x07, 0x01, 0xaa})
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
	p, ok = frames_parsed(frame[:at])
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
	p, ok := frames_parsed(frame[:at])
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
	p, ok := frames_parsed(frame[:at])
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
	p, ok := frames_parsed(frame[:at])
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
	p, ok := frames_parsed(frame[:at])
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
	p, ok := frames_parsed(frame[:at])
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
	testing.expect(t, !win_reserve(c, b, .Recv, 0, 10) && pool_room(p, .Recv) == 0)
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
	testing.expect(t, stream_pages_take(c, CONNECTION_STREAMS))

	for record in 0 ..< buf_slots(c) {
		r := buf_at(c, record)
		r^ = {
			used      = true,
			slot      = u8(record),
			send_base = 77,
			recv_base = 131,
		}
		testing.expect(t, win_reserve(c, r, .Send, 77, 77 + CONNECTION_STREAM_BYTES))
		testing.expect(t, win_reserve(c, r, .Recv, 131, 131 + CONNECTION_STREAM_BYTES))
	}
	windows_clear(c)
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
		_, pok := frames_parsed(frame[:n])
		testing.expect(t, pok, "2^60 is a valid stream count")
		n, ok = put_varint(frame[:], 1, u64(1) << 60 + 1)
		testing.expect(t, ok)
		_, pok = frames_parsed(frame[:n])
		testing.expect(t, !pok, "a stream count past 2^60")
	}
}

@(test)
parse_keeps_the_stream_of_stream_data_blocked :: proc(t: ^testing.T) {
	p, ok := frames_parsed([]u8{0x15, 0x04, 0x0a, 0x15, 0x09, 0x00, 0x14, 0x05, 0x16, 0x02})
	testing.expect(t, ok)
	testing.expect_value(t, p.data_blocked_n, 2)
	testing.expect_value(t, p.data_blocked[0], u64(4))
	testing.expect_value(t, p.data_blocked[1], u64(9))
	testing.expect(t, p.data_blocked_frame)
	_, ok = frames_parsed([]u8{0x15, 0x04})
	testing.expect(t, !ok, "STREAM_DATA_BLOCKED without its limit")
}

@(test)
parse_rejects_bad_ack_ranges_and_truncation :: proc(t: ^testing.T) {
	valid := []u8{0x02, 10, 0, 1, 2, 1, 3}
	p, ok := frames_parsed(valid)
	testing.expect(t, ok && p.ack)
	testing.expect_value(t, p.ack_n, 2)
	testing.expect_value(t, p.ack_ranges[0], [2]u64{8, 10})
	testing.expect_value(t, p.ack_ranges[1], [2]u64{2, 5})
	for i in 1 ..< len(valid) {
		_, ok = frames_parsed(valid[:i])
		testing.expect(t, !ok, "an ACK frame cut inside a field")
	}
	p, ok = frames_parsed([]u8{0x02, 10, 0, 1, 2, 6, 0})
	testing.expect(t, ok)
	testing.expect_value(t, p.ack_ranges[1], [2]u64{0, 0})
	cases := [?][]u8 {
		{0x02, 5, 0, 0, 6},
		{0x02, 10, 0, 1, 2, 7, 0},
		{0x02, 10, 0, 1, 2, 1, 6},
		{0x02, 1, 0, 1, 0, 0, 0},
	}
	for c in cases {
		_, ok = frames_parsed(c)
		testing.expect(t, !ok, "an ACK range below packet 0")
	}
	ecn := []u8{0x03, 10, 0, 0, 2, 1, 2, 3}
	p, ok = frames_parsed(ecn)
	testing.expect(t, ok && p.ack_ecn)
	testing.expect_value(t, p.ecn_counts, ECN_Counts{ect0 = 1, ect1 = 2, ce = 3})
	for i in 5 ..< len(ecn) {
		_, ok = frames_parsed(ecn[:i])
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
		c.floor.app_pkts[slot] = {active = true, number = 100 + u64(slot)}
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
		testing.expect(t, !p.active)
	}

	for p in c.floor.app_pkts {
		testing.expect(t, !p.active)
	}

	testing.expect_value(t, c.floor.tx, [FLOOR_FRAMES]Tx_Packet{})
	testing.expect_value(t, journal_unheld(c), 1)
	journal_lost(c, []u64{100, 110})
	testing.expect_value(t, c.tx_used, FLOOR_FRAMES - JOURNAL_PACKET_FRAMES)
	testing.expect_value(t, journal_unheld(c), 0)
}

@(test)
floor_holds_the_initial_window_in_2560_bytes :: proc(t: ^testing.T) {
	testing.expect_value(t, FLOOR_PACKETS, K_INITIAL_WINDOW_PACKETS)
	testing.expect_value(t, FLOOR_FRAMES, 40)
	testing.expect_value(t, size_of(Connection_Floor), 2560)
	testing.expect_value(t, size_of(Connection_Flight), 18944)
	testing.expect(t, FLOOR_PACKETS * K_MIN_INITIAL_DATAGRAM >= initial_window(K_MIN_INITIAL_DATAGRAM))
}

@(test)
floor_keeps_the_order_of_its_entries_as_they_come_and_go :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	flight_wire(c)
	defer test_flight_give(c)
	pn := u64(0)

	for ; pn < u64(FLOOR_FRAMES); pn += 1 {
		testing.expect(t, record_tx(c, {pn = pn}))
	}

	seed := u64(0x9e3779b97f4a7c15)

	for step in 0 ..< 1_000 {
		seed = seed * 6364136223846793005 + 1442695040888963407

		for k in 0 ..< int(seed >> 33) % 3 + 1 {
			slot := (int(seed >> 40) + 7 * k) % FLOOR_FRAMES
			if c.tx[slot].active do journal_drop(c, &c.tx[slot])
		}

		journal_trim(c)

		for journal_free(c) > 0 {
			testing.expect(t, record_tx(c, {pn = pn}))
			pn += 1
		}

		held, last := 0, u64(0)

		for k in c.tx_order_lo ..< c.tx_order_n {
			if !journal_order_live(c, k) do continue
			testing.expect(t, held == 0 || c.tx_order_pn[k] > last)
			last = c.tx_order_pn[k]
			held += 1
		}

		if !testing.expectf(t, held == FLOOR_FRAMES && c.flight == nil, "step %d: %d entries in order", step, held) {
			return
		}
	}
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
	p, ok = frames_parsed(frame[:at])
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
	_, ok = frames_parsed(frame[:at + 1])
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
		_, ok := frames_parsed(frame)
		testing.expectf(t, ok, "frame %x whole", frame)
		for n in 1 ..< len(frame) {
			_, ok = frames_parsed(frame[:n])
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
		_, ok := frames_parsed(frame)
		testing.expectf(t, !ok, "frame %x", frame)
	}
	p, ok := frames_parsed([]u8{0x12, 0xd0, 0, 0, 0, 0, 0, 0, 0})
	testing.expect(t, ok && p.max_streams_bidi && p.max_streams_bidi_value == u64(1) << 60)
}

@(test)
frame_traits_are_those_of_rfc_9000_table_3 :: proc(t: ^testing.T) {
	Row :: struct {
		frame:    []u8,
		handshake: bool,
		quiet:    bool,
		probing:  bool,
	}

	id := [?]u8{0x18, 0x02, 0x00, 0x01, 0xaa, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	rows := [?]Row {
		{{0x00}, true, true, true},
		{{0x01}, true, false, false},
		{{0x02, 5, 0, 0, 0}, true, true, false},
		{{0x03, 5, 0, 0, 0, 1, 2, 3}, true, true, false},
		{{0x04, 4, 0, 0}, false, false, false},
		{{0x05, 4, 0}, false, false, false},
		{{0x06, 0, 1, 7}, true, false, false},
		{{0x07, 1, 9}, false, false, false},
		{{0x08, 4, 1}, false, false, false},
		{{0x0f, 4, 1, 1, 7}, false, false, false},
		{{0x10, 9}, false, false, false},
		{{0x11, 4, 9}, false, false, false},
		{{0x12, 9}, false, false, false},
		{{0x13, 9}, false, false, false},
		{{0x14, 9}, false, false, false},
		{{0x15, 4, 9}, false, false, false},
		{{0x16, 9}, false, false, false},
		{{0x17, 9}, false, false, false},
		{id[:], false, false, true},
		{{0x19, 1}, false, false, false},
		{{0x1a, 1, 2, 3, 4, 5, 6, 7, 8}, false, false, true},
		{{0x1b, 1, 2, 3, 4, 5, 6, 7, 8}, false, false, true},
		{{0x1c, 0x0a, 0, 0}, true, true, false},
		{{0x1d, 0x0a, 0}, false, true, false},
		{{0x1e}, false, false, false},
	}

	for row in rows {
		p, ok := frames_parsed(row.frame)
		testing.expectf(t, ok, "%x is refused", row.frame)
		testing.expectf(t, (.Eliciting in p.traits) == !row.quiet, "%x asks for an ACK: %v", row.frame, p.traits)
		testing.expectf(t, (.Nonprobing in p.traits) == !row.probing, "%x moves a connection: %v", row.frame, p.traits)

		for level in ([]Encryption_Level{.Initial, .Handshake}) {
			testing.expectf(t, level_permits_frames(level, p) == row.handshake, "%x at %v", row.frame, level)
		}

		testing.expectf(t, level_permits_frames(.One_RTT, p), "%x", row.frame)
	}

	p, ok := frames_parsed([]u8{0x02, 5, 0, 0, 0, 0x00, 0x1a, 1, 2, 3, 4, 5, 6, 7, 8, 0x00})
	testing.expect(t, ok)
	testing.expect_value(t, p.traits, Frame_Traits{.Eliciting, .Nonprobing, .One_RTT_Only})
}

@(test)
parse_accepts_and_ignores_blocked_frames :: proc(t: ^testing.T) {
	for frame in ([?][]u8{{0x14, 0x05}, {0x15, 0x04, 0x05}, {0x16, 0x05}, {0x17, 0x05}}) {
		p, ok := frames_parsed(frame)
		testing.expect(t, ok)
		testing.expect_value(t, p.data_blocked_frame, frame[0] == 0x14)
		testing.expect(t, !p.max_data && p.credit_n == 0 && !p.max_streams_bidi && !p.max_streams_uni)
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
		parsed, ok := frames_parsed(input)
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

	parsed, ok := frames_parsed(payload[:])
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
		parsed, ok := frames_parsed(payload[:octets])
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

	parsed, ok := frames_parsed(payload[:])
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

	c.flight.app_pkts[slot] = {active = true, number = pn}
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
	parsed, pok := frames_parsed(datagram[:at])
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
	parsed, pok = frames_parsed(datagram[:at], &c.model, int(Space.Application))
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
	parsed, pok := frames_parsed(datagram[:at])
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
	parsed, pok := frames_parsed(datagram[:at], &c.model, int(Space.Application))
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

	parsed, pok := frames_parsed(payload[:n])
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
	testing.expect(t, stream_pages_take(c, CONNECTION_STREAMS))
	defer stream_pages_give(c)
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

Store_Fixture :: struct {
	blocks, pages:             budget.Block_Pool,
	region, pages_region, own: []u8,
	windows:                   Stream_Windows,
	refused:                   u64,
	c:                         ^Connection,
}

STORE_WINDOW :: 64 * POOL_BLOCK

store_fixture :: proc(f: ^Store_Fixture, blocks: int, pages := 0) {
	f.region = store_fixture_region(blocks * STREAM_STORE_STRIDE)
	f.own = store_fixture_region(STREAM_STORE_STRIDE)
	made := budget.block_pool_init_fixed(&f.blocks, f.region, STREAM_STORE_STRIDE, blocks, nil)
	assert(made == .None)
	f.windows = {
		send      = STORE_WINDOW,
		recv      = STORE_WINDOW,
		allocator = mem.panic_allocator(),
		store     = {pool = &f.blocks, base = raw_data(f.region), blocks = blocks},
		own       = raw_data(f.own),
	}
	f.c = new(Connection)

	if pages == 0 {
		return
	}

	stride := stream_page_bytes()
	f.pages_region = store_fixture_region(pages * stride)
	made = budget.block_pool_init_fixed(&f.pages, f.pages_region, stride, pages, nil)
	assert(made == .None)
	f.windows.store.pages = &f.pages
}

store_fixture_region :: proc(bytes: int) -> []u8 {
	region, failed := mem.alloc_bytes(bytes, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)

	return region
}

store_fixture_destroy :: proc(f: ^Store_Fixture) {
	free(f.c)
	budget.block_pool_destroy(&f.blocks)

	if f.pages_region != nil {
		budget.block_pool_destroy(&f.pages)
	}

	for region in ([3][]u8{f.region, f.own, f.pages_region}) {
		sanitizer.address_unpoison(region)
		_ = mem.free_bytes(region)
	}
}

@(test)
stream_tables_come_from_the_store_and_go_back :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 40 * STREAM_STORE_SHARE)
	defer store_fixture_destroy(&f)
	c := f.c
	testing.expect_value(t, pool_setup(c, f.windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	octets: [4 * POOL_BLOCK]u8

	for &octet, at in octets {
		octet = u8(at * 7 + 1)
	}

	for d in Direction {
		b := &c.bufs[3]
		b^ = { used = true }
		base, _ := &b.recv_base, &b.recv_head

		if d == .Send {
			base = &b.send_base
			b.n = len(octets)
		}

		testing.expect(t, win_reserve(c, b, d, 0, u64(len(octets))))
		win_write(c, b, d, 0, octets[:])
		testing.expect(t, b.table[d] == nil && b.held[d] == STREAM_NEAR_BLOCKS)
		testing.expect_value(t, budget.block_pool_out(&f.blocks), STREAM_NEAR_BLOCKS)

		to := u64(2 * POOL_BLOCK + 100)
		win_advance(c, b, d, to)
		base^ = to
		if d == .Send do b.n -= int(to)
		testing.expect_value(t, budget.block_pool_out(&f.blocks), 2)
		testing.expect_value(t, win_need(c, b, d, 4 * POOL_BLOCK, 6 * POOL_BLOCK), 2)
		testing.expect(t, win_reserve(c, b, d, 4 * POOL_BLOCK, 6 * POOL_BLOCK))
		testing.expect(t, b.table[d] == nil, "four blocks from the base need no table")

		testing.expect_value(t, win_need(c, b, d, 6 * POOL_BLOCK, 7 * POOL_BLOCK), 2)
		testing.expect(t, win_reserve(c, b, d, 6 * POOL_BLOCK, 7 * POOL_BLOCK))
		testing.expect(t, b.table[d] != nil && b.near[d] == {}, "the fifth needs one")
		testing.expect_value(t, b.held[d], 5)
		testing.expect_value(t, budget.block_pool_out(&f.blocks), 6)
		testing.expect_value(t, c.streams.held[d], 6)
		got: [2 * POOL_BLOCK - 100]u8
		win_read(c, b, d, to, got[:])
		testing.expect(t, string(got[:]) == string(octets[to:]), "the blocks kept their order")

		last := to + STORE_WINDOW
		testing.expect(t, win_reserve(c, b, d, last - 1, last) || d == .Send, "to the end of the window")
		win_clear(c, b, d)
		testing.expect(t, b.table[d] == nil && b.held[d] == 0)
		testing.expect_value(t, budget.block_pool_out(&f.blocks), 0)
		testing.expect_value(t, c.streams.held[d], 0)
	}
}

@(test)
stream_tables_without_a_store_leave_the_pool_to_the_octets :: proc(t: ^testing.T) {
	BLOCKS :: STREAM_TABLE_BLOCKS + 8
	windows := Stream_Windows {
		send      = BLOCKS * POOL_BLOCK,
		recv      = BLOCKS * POOL_BLOCK,
		send_pool = BLOCKS * POOL_BLOCK,
		allocator = context.allocator,
	}
	c := new(Connection)
	defer free(c)
	testing.expect_value(t, pool_setup(c, windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	b := &c.bufs[0]
	b.used = true
	testing.expect_value(t, win_need(c, b, .Send, 0, BLOCKS * POOL_BLOCK), BLOCKS)
	testing.expect(t, win_reserve(c, b, .Send, 0, BLOCKS * POOL_BLOCK), "a window past one table block")
	testing.expect_value(t, c.streams.held[.Send], BLOCKS)
	testing.expect_value(t, pool_room(&c.streams, .Send), 1)
}

@(test)
stream_pool_sends_from_its_own_block_when_the_store_lends_none :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 2 * STREAM_STORE_SHARE)
	defer store_fixture_destroy(&f)
	c := f.c
	testing.expect_value(t, pool_setup(c, f.windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	p := &c.streams
	a, b := &c.bufs[0], &c.bufs[1]
	a.used, b.used = true, true
	testing.expect_value(t, pool_spares(c, .Send), 2 + 1)
	testing.expect_value(t, pool_spares(c, .Recv), 2)

	testing.expect(t, win_reserve(c, a, .Send, 0, 1), "the store lends the first")
	testing.expect(t, !p.own_used)
	testing.expect_value(t, budget.block_pool_out(&f.blocks), 1)
	testing.expect_value(t, pool_spares(c, .Send), 1)
	testing.expect(t, !win_reserve(c, b, .Send, 0, POOL_BLOCK + 1), "two blocks are one too many")
	testing.expect_value(t, budget.block_pool_out(&f.blocks), 1)

	testing.expect(t, win_reserve(c, b, .Send, 0, 1), "its own block is left")
	testing.expect(t, p.own_used && p.held[.Send] == 2)
	testing.expect_value(t, budget.block_pool_out(&f.blocks), 1)
	octets := [3]u8{1, 2, 3}
	win_write(c, b, .Send, 0, octets[:])
	testing.expect(t, f.own[0] == 1 && f.own[2] == 3, "the octets are in the connection's own memory")
	testing.expect_value(t, pool_spares(c, .Send), 0)
	testing.expect(t, !win_reserve(c, a, .Send, POOL_BLOCK, POOL_BLOCK + 1), "nothing is left")

	b.n = 3
	win_clear(c, b, .Send)
	testing.expect(t, !p.own_used && mem.check_zero(f.own), "it came back empty")
	testing.expect_value(t, pool_spares(c, .Send), 1)
	win_clear(c, a, .Send)
	testing.expect_value(t, budget.block_pool_out(&f.blocks), 0)

	blocks: [2 * STREAM_STORE_SHARE][^]u8

	for &block in blocks {
		failed: budget.Error
		block, failed = budget.block_take(&f.blocks)
		testing.expect(t, failed == nil)
	}

	testing.expect(t, !win_reserve(c, a, .Recv, 0, 1), "the receive side cannot have it")
	testing.expect(t, win_reserve(c, a, .Send, 0, 1), "an empty store leaves a block to send from")

	for block in blocks {
		budget.block_give(&f.blocks, block)
	}
}

@(test)
stream_pool_lends_a_sixteenth_of_what_is_free :: proc(t: ^testing.T) {
	COUNT :: 900

	Cut :: struct {
		pools, keep_each: int,
		reach:            int,
		lent:             int,
	}

	f: Store_Fixture
	store_fixture(&f, COUNT)
	defer store_fixture_destroy(&f)
	c := f.c
	budget.block_pool_destroy(&f.blocks)

	for cut in ([]Cut {
		{1, COUNT, 900, 53},
		{4, COUNT, 360, 21},
		{8, COUNT, 200, 11},
		{8, 0, 676, 39},
		{8, 1, 893, 52},
	}) {
		pools: [8]budget.Block_Pool
		sharded: budget.Sharded_Pool
		sanitizer.address_unpoison(f.region)
		made := budget.sharded_pool_init(
			&sharded,
			f.region,
			STREAM_STORE_STRIDE,
			pools[:cut.pools],
			cut.keep_each,
		)
		assert(made == .None)
		store := &pools[cut.pools - 1]
		f.windows.store.pool = store
		testing.expect_value(t, budget.block_pool_capacity(store), cut.reach)
		testing.expect_value(t, pool_setup(c, f.windows, 1 << 20), Connection_Error.None)
		testing.expect_value(t, budget.block_pool_out(store), 0)

		for d in Direction {
			testing.expect_value(t, pool_room(&c.streams, d), cut.reach / STREAM_STORE_SHARE)
			taken: [COUNT]u32
			count := 0

			for has, _ := pool_has(c, d, 1); has; has, _ = pool_has(c, d, 1) {
				if pool_room(&c.streams, d) == 0 {
					break
				}

				taken[count] = pool_take(&c.streams, d)
				assert(taken[count] != 0)
				count += 1
			}

			testing.expectf(t, count == cut.lent, "%v: %v took %d blocks", cut, d, count)
			free := cut.reach - count
			testing.expect(t, count >= free / STREAM_STORE_SHARE && count - 1 < (free + 1) / STREAM_STORE_SHARE)

			for entry in taken[:count] {
				pool_give(&c.streams, d, entry, 0)
			}
		}

		pool_release(c)
		testing.expect_value(t, budget.block_pool_out(store), 0)
		budget.sharded_pool_destroy(&sharded)
	}

	sanitizer.address_unpoison(f.region)
	again := budget.block_pool_init_fixed(&f.blocks, f.region, STREAM_STORE_STRIDE, COUNT, nil)
	assert(again == .None)
}

@(test)
stream_pool_refuses_a_store_and_a_block_that_cannot_work :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 16, 1)
	defer store_fixture_destroy(&f)
	testing.expect_value(t, pool_setup(f.c, f.windows, 1 << 20), Connection_Error.None)
	pool_release(f.c)

	refused :: proc(t: ^testing.T, f: ^Store_Fixture, windows: Stream_Windows, why: string) {
		e := pool_setup(f.c, windows, 1 << 20)
		testing.expectf(t, e == .Invalid, "%s: %v", why, e)
		testing.expect_value(t, budget.block_pool_out(&f.blocks), 0)
	}

	windows := f.windows
	windows.store = {}
	refused(t, &f, windows, "a block of its own without a store")
	windows = f.windows
	windows.own = windows.own[1:]
	refused(t, &f, windows, "a block out of line")
	windows = f.windows
	windows.send, windows.recv = 0, 0
	refused(t, &f, windows, "a store for windows of 256 octets")
	windows = f.windows
	windows.recv = STREAM_STORE_WINDOW_MAX + 1
	refused(t, &f, windows, "a window whose table does not fit a block")
	windows.recv = STREAM_STORE_WINDOW_MAX
	testing.expect_value(t, pool_setup(f.c, windows, 1 << 20), Connection_Error.None)
	pool_release(f.c)
	windows = f.windows
	windows.store.base = nil
	refused(t, &f, windows, "a store without its memory")
	windows = f.windows
	windows.store.pages = &f.blocks
	refused(t, &f, windows, "pages that hold no records")
}

@(test)
stream_need_counts_the_blocks_and_the_table_a_frame_takes :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 40 * STREAM_STORE_SHARE)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, pool_setup(c, f.windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	c.recv_streams = {4, 4}
	octets: [1200]u8

	need :: proc(c: ^Connection, id, offset: u64, data: []u8) -> int {
		blocks, fits := stream_need(c, {id = id, offset = offset, data = data})

		return blocks if fits else -1
	}

	testing.expect_value(t, need(c, 0, 0, octets[:]), 2)
	testing.expect_value(t, need(c, 0, 3 * POOL_BLOCK, octets[:1]), 1)
	testing.expect_value(t, need(c, 0, 4 * POOL_BLOCK, octets[:1]), 2)
	testing.expect_value(t, need(c, 0, STORE_WINDOW - 1, octets[:1]), 2)
	testing.expect_value(t, need(c, 0, STORE_WINDOW, octets[:1]), -1)
	testing.expect_value(t, need(c, 0, 0, nil), 0)
	testing.expect_value(t, need(c, 3, 0, octets[:1]), 0)

	b := new_record(c, 0)
	c.opened[0] = 1
	b.recv_base = 100
	testing.expect_value(t, need(c, 0, 0, octets[:100]), 0)
	testing.expect_value(t, need(c, 0, 0, octets[:101]), 1)
	testing.expect_value(t, need(c, 0, STORE_WINDOW + 99, octets[:1]), 2)
	testing.expect_value(t, need(c, 0, STORE_WINDOW + 100, octets[:1]), -1)
	testing.expect(t, win_reserve(c, b, .Recv, 5 * POOL_BLOCK, 6 * POOL_BLOCK))
	testing.expect(t, b.table[.Recv] != nil)
	testing.expect_value(t, need(c, 0, 5 * POOL_BLOCK, octets[:]), 1)
	testing.expect_value(t, need(c, 0, 5 * POOL_BLOCK, octets[:POOL_BLOCK]), 0)
	b.recv_reset = true
	testing.expect_value(t, need(c, 0, 9 * POOL_BLOCK, octets[:]), 0)
}

@(test)
a_closed_connection_that_releases_its_streams_holds_no_shared_part :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 40 * STREAM_STORE_SHARE, STREAM_PAGES)
	defer store_fixture_destroy(&f)
	c := f.c
	testing.expect_value(t, pool_setup(c, f.windows, 4096), Connection_Error.None)
	testing.expect_value(t, budget.block_pool_out(&f.blocks), 0)
	testing.expect(t, stream_pages_take(c, CONNECTION_STREAMS))
	octets: [6000]u8 = 0xa5

	for slot in ([2]int{0, CONNECTION_STREAMS - 1}) {
		b := buf_at(c, slot)
		b.used = true
		used_mark(c, slot, true)
		c.used_count += 1
		testing.expect(t, win_reserve(c, b, .Send, 0, u64(len(octets))))
		win_write(c, b, .Send, 0, octets[:])
		b.n = len(octets)
	}

	testing.expect_value(t, budget.block_pool_out(&f.blocks), 2 * (6 + 1))
	testing.expect_value(t, budget.block_pool_out(&f.pages), STREAM_PAGES)
	release_all(&c.model)

	for _ in 0 ..< 2 {
		connection_release_streams(c)
		testing.expect_value(t, budget.block_pool_out(&f.blocks), 0)
		testing.expect_value(t, budget.block_pool_out(&f.pages), 0)
		testing.expect(t, c.page_count == 0 && c.used_count == 0 && c.used_mask == {})
		testing.expect(t, !c.bufs[0].used, "a record outlived its blocks")
	}

	pool_release(c)
}

@(test)
stream_pool_spares_count_what_the_shared_part_of_the_store_holds :: proc(t: ^testing.T) {
	BLOCKS :: 40 * STREAM_STORE_SHARE
	KEEP :: 10 * STREAM_STORE_SHARE
	f: Store_Fixture
	store_fixture(&f, BLOCKS)
	defer store_fixture_destroy(&f)
	budget.block_pool_destroy(&f.blocks)
	sanitizer.address_unpoison(f.region)
	pools: [2]budget.Block_Pool
	sharded: budget.Sharded_Pool
	made := budget.sharded_pool_init(&sharded, f.region, STREAM_STORE_STRIDE, pools[:], KEEP)
	assert(made == .None)
	f.windows.store.pool = &pools[0]
	c := f.c
	testing.expect_value(t, pool_setup(c, f.windows, 1 << 20), Connection_Error.None)
	own, shared := pools[0].spares, sharded.overflow.spares
	testing.expect_value(t, pool_room(&c.streams, .Send), (own + shared) / STREAM_STORE_SHARE)
	testing.expect_value(t, pool_spares(c, .Send), (own + shared) / STREAM_STORE_SHARE + 1)

	elsewhere: [BLOCKS][^]u8
	taken := 0

	for budget.block_pool_reach(&pools[1]) > 0 {
		block, error := budget.block_take(&pools[1])
		assert(error == nil)
		elsewhere[taken] = block
		taken += 1
	}

	testing.expect_value(t, sharded.overflow.spares, 0)
	testing.expect_value(t, pool_spares(c, .Send), own / STREAM_STORE_SHARE + 1)
	b := &c.bufs[3]
	b.used = true
	blocks := own / STREAM_STORE_SHARE
	testing.expect(t, blocks > STREAM_NEAR_BLOCKS)
	testing.expect(t, !win_reserve(c, b, .Send, 0, u64(blocks + 1) * POOL_BLOCK), "the table is one of them")
	testing.expect(t, win_reserve(c, b, .Send, 0, u64(blocks) * POOL_BLOCK), "the spares that were counted")
	testing.expect(t, c.streams.own_used)

	for block in elsewhere[:taken] {
		budget.block_give(&pools[1], block)
	}

	pool_release(c)
	budget.sharded_pool_destroy(&sharded)
	sanitizer.address_unpoison(f.region)
	again := budget.block_pool_init_fixed(&f.blocks, f.region, STREAM_STORE_STRIDE, BLOCKS, nil)
	assert(again == .None)
}

@(test)
a_server_erases_its_handshake_keys_when_the_connection_is_established :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	levels: Handshake_Levels
	owner := server_handshake_with_every_key(&levels)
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
	expect_handshake_keys_erased(t, &c.hs, &levels)
}

@(test)
stream_unique_counts_what_is_new_and_compares_what_is_held :: proc(t: ^testing.T) {
	SPAN :: 3 * POOL_BLOCK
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
	b.used, b.slot = true, 3
	state := rand.create(5521)
	context.random_generator = rand.default_random_generator(&state)
	data: [SPAN]u8
	held: [SPAN]bool

	for &octet in data {
		octet = u8(rand.int_max(256))
	}

	for round in 0 ..< 400 {
		at := rand.int_max(SPAN)
		n := rand.int_max(min(SPAN - at, 1300) + 1)
		octets := data[at:][:n]
		new_ones := 0

		for known in held[at:][:n] {
			new_ones += 0 if known else 1
		}

		unique, same := stream_unique(c, b, u64(at), octets)
		testing.expectf(t, same && unique == new_ones, "round %d: %d new, counted %d", round, new_ones, unique)

		if n > 0 {
			changed := rand.int_max(n)
			octets[changed] ~= 0x40
			_, same = stream_unique(c, b, u64(at), octets)
			testing.expectf(t, same != held[at + changed], "round %d: octet %d", round, changed)
			octets[changed] ~= 0x40
		}

		if round % 3 == 0 && n > 0 && new_ones > n / 2 {
			testing.expect(t, win_fill(c, b, .Recv, u64(at), u64(at + n)))
			win_write(c, b, .Recv, u64(at), octets)

			if at > b.recv_n {
				win_set(c, b, .Recv, PRESENT, u64(at), n, true)
			}

			for &known in held[at:][:n] {
				known = true
			}

			b.recv_held += new_ones

			for b.recv_n < SPAN && held[b.recv_n] {
				b.recv_n += 1
			}
		}
	}

	whole := 0

	for known in held {
		whole += 1 if known else 0
	}

	testing.expect(t, whole > SPAN / 2, "too little was held to compare anything")
}

@(test)
receive_stream_joins_pieces_in_any_order_and_refuses_changed_octets :: proc(t: ^testing.T) {
	SPAN :: 24 * POOL_BLOCK
	PIECE :: 3 * POOL_BLOCK
	c := new(Connection)
	defer free(c)
	c.role = .Server
	c.initialized = true
	c.phase = .Established
	made := recovery_init(
		&c.model,
		.Server,
		[]u8{1},
		[]u8{2},
		nil,
		nil,
		c.floor.app_pkts[:],
		c.model_streams[:],
		1200,
	)
	testing.expect_value(t, made, Recovery_Error.None)
	defer recovery_destroy(&c.model)
	windows := Stream_Windows {
		send      = 8 * POOL_BLOCK,
		recv      = 8 * POOL_BLOCK,
		send_pool = 8 * POOL_BLOCK,
		recv_pool = 9 * POOL_BLOCK,
		allocator = context.allocator,
	}
	testing.expect_value(t, pool_setup(c, windows, 1 << 20), Connection_Error.None)
	defer pool_release(c)
	c.recv_streams = {4, 4}
	c.model.max_streams_recv = 4
	c.model.recv_max_data = SPAN
	c.model.max_stream_data_recv = SPAN
	state := rand.create(9127)
	context.random_generator = rand.default_random_generator(&state)
	data := make([]u8, SPAN)
	defer delete(data)
	held := make([]bool, SPAN)
	defer delete(held)

	for &octet in data {
		octet = u8(rand.int_max(256))
	}

	taken, refused, late := 0, 0, 0

	for round := 0; taken < SPAN && round < 20_000; round += 1 {
		at := max(taken + rand.int_max(windows.recv) - PIECE / 2, 0)
		n := min(rand.int_max(PIECE) + 1, taken + windows.recv - at, SPAN - at)

		if n <= 0 {
			continue
		}

		frame := Stream_Frame {
			offset = u64(at),
			data   = data[at:][:n],
			fin    = at + n == SPAN,
		}
		changed := at + rand.int_max(n)

		if changed >= taken && held[changed] {
			data[changed] ~= 0x40
			testing.expect_value(t, receive_stream(c, frame), Connection_Error.Protocol)
			data[changed] ~= 0x40
			refused += 1
		}

		b := find_buf(c, 0)
		late += 1 if b != nil && at > taken + b.recv_n else 0
		testing.expect_value(t, receive_stream(c, frame), Connection_Error.None)

		for &known in held[at:][:n] {
			known = true
		}

		b = find_buf(c, 0)
		ready, all := 0, 0

		for taken + ready < SPAN && held[taken + ready] {
			ready += 1
		}

		for known in held[taken:] {
			all += 1 if known else 0
		}

		testing.expectf(t, b.recv_n == ready, "round %d: %d octets to read, not %d", round, b.recv_n, ready)
		testing.expectf(t, b.recv_held == all, "round %d: %d octets held, not %d", round, b.recv_held, all)

		if rand.int_max(3) == 0 {
			out: [PIECE]u8
			got, _, e := read(c, 0, out[:rand.int_max(PIECE) + 1])
			testing.expect_value(t, e, Connection_Error.None)
			testing.expect(t, slice.equal(out[:got], data[taken:][:got]), "an octet was read that was not sent")
			taken += got
		}

		if testing.failed(t) {
			return
		}
	}

	testing.expect_value(t, taken, SPAN)
	testing.expectf(t, refused > 20 && late > 20, "%d changed and %d early pieces prove little", refused, late)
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
	b.used, b.slot = true, 3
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
stream_credit_packet_carries_the_connection_limit_once :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.credit.start.window = 4096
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
	stopped, stopped_error := open_local(c, 8)
	testing.expect(t, open_error == .None && ended_error == .None && stopped_error == .None)

	if open == nil || ended == nil || stopped == nil {
		return
	}

	ended.recv_fin = true
	stopped.want_stop = true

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
		{{id = 8, credit = true, max_data = true}, true, false, false, "both, and the stream was stopped"},
		{{id = 12, credit = true, max_data = true}, true, false, false, "both, and the stream is gone"},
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
		testing.expectf(t, !stopped.credit_dirty, "%s: a stream that was stopped gets none", item.why)
	}
}

@(test)
stream_connection_limit_is_announced_once_half_a_window_was_read :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.credit.start.window = 4096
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
