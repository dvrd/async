package http3

import "core:fmt"
import "core:strings"
import "core:testing"
import "core:time"
import "shared:async/budget"
import "shared:async/http"
import "shared:async/quic"

BODY_HEAD := []Field {
	{ ":method", "POST", false },
	{ ":scheme", "https", false },
	{ ":authority", "example.org", false },
	{ ":path", "/upload", false },
}

body_bench :: proc(extra: ..Field) -> (b: ^Request_Bench, slot: ^In_Stream) {
	b = bench_open()
	fields: [dynamic]Field
	defer delete(fields)
	append(&fields, ..BODY_HEAD)
	append(&fields, ..extra)
	head := bench_wire(b, { { type = FRAME_HEADERS, fields = fields[:] } })
	defer delete(head)
	slot = live_in_stream(b.s, 0)
	assert(live_request_buffer(b.s, slot))
	assert(bench_octets(b.s, slot, head[:]) == len(head))
	assert(live_request_frames(b.s, slot))

	return b, slot
}

body_octets :: proc(b: ^Request_Bench, slot: ^In_Stream, frames: []Wire_Frame) {
	wire := bench_wire(b, frames)
	defer delete(wire)
	assert(bench_octets(b.s, slot, wire[:]) == len(wire))
}

@(test)
h3_request_starts_at_its_headers_and_reads_its_body_as_it_comes :: proc(t: ^testing.T) {
	b, slot := body_bench()
	defer bench_close(b, slot)
	r := &slot.request
	octets: [8]u8
	testing.expect(t, slot.dispatched && !slot.fin, "the handler did not start at the headers")

	taken, status := request_body_read(r, octets[:])
	testing.expect(t, taken == 0 && status == .Pending)

	body_octets(b, slot, { { type = FRAME_DATA, payload = "abc" } })
	taken, status = request_body_read(r, nil)
	testing.expect(t, taken == 0 && status == .Chunk, "octets that wait were not told")
	taken, status = request_body_read(r, octets[:2])
	testing.expect(t, string(octets[:taken]) == "ab" && status == .Chunk)
	taken, status = request_body_read(r, octets[:])
	testing.expect(t, string(octets[:taken]) == "c" && status == .Chunk)
	taken, status = request_body_read(r, octets[:])
	testing.expect(t, taken == 0 && status == .Pending)

	slot.fin = true

	for _ in 0 ..< 2 {
		taken, status = request_body_read(r, octets[:])
		testing.expect(t, taken == 0 && status == .Done)
	}

	testing.expect(t, !b.s.dead && !slot.released)
}

Body_Seed :: struct {
	state: u64,
}

body_seed_next :: proc(seed: ^Body_Seed, bound: int) -> int {
	seed.state = seed.state * 6364136223846793005 + 1442695040888963407

	return int((seed.state >> 33) % u64(bound))
}

@(test)
h3_request_body_is_the_same_in_whatever_pieces_it_comes :: proc(t: ^testing.T) {
	seed := Body_Seed { 0x9e3779b97f4a7c15 }
	trailers := []Field{{ "x-checksum", "abc", false }}

	for round in 0 ..< 600 {
		b, slot := body_bench()
		defer bench_close(b, slot)
		want: strings.Builder
		defer strings.builder_destroy(&want)
		frames: [dynamic]Wire_Frame
		defer delete(frames)
		parts: [6][3000]u8

		for part in 0 ..< body_seed_next(&seed, len(parts) + 1) {
			octets := parts[part][:body_seed_next(&seed, len(parts[part]))]

			if body_seed_next(&seed, 8) == 0 {
				octets = nil
			}

			for &octet in octets {
				octet = u8(body_seed_next(&seed, 256))
			}

			if body_seed_next(&seed, 3) == 0 {
				append(&frames, Wire_Frame { type = 0x21, length = body_seed_next(&seed, 5000) })
			}

			strings.write_string(&want, string(octets))
			append(&frames, Wire_Frame { type = FRAME_DATA, payload = string(octets) })
		}

		trailing := body_seed_next(&seed, 2) == 0

		if trailing {
			append(&frames, Wire_Frame { type = FRAME_HEADERS, fields = trailers })
		}

		wire := bench_wire(b, frames[:])
		defer delete(wire)
		at := 0

		for {
			part := wire[at:min(len(wire), at + 1 + body_seed_next(&seed, 2000))]
			at += bench_octets(b.s, slot, part)
			slot.fin = at == len(wire)
			bench_read(b, slot, 1 + body_seed_next(&seed, 1024))

			if b.status != .Pending {
				break
			}

			if !testing.expectf(t, !slot.fin, "round %d: a whole body still waits", round) {
				return
			}
		}

		testing.expectf(t, b.status == .Done, "round %d: ended as %v", round, b.status)
		testing.expectf(t, string(b.body[:]) == strings.to_string(want), "round %d: other octets", round)
		testing.expect_value(t, len(slot.request.trailers), 1 if trailing else 0)
		testing.expect_value(t, slot.request_body.taken, i64(strings.builder_len(want)))
		testing.expect(t, live_body_settle(b.s, slot) && !slot.released)
	}
}

@(test)
h3_request_body_must_match_its_content_length :: proc(t: ^testing.T) {
	Case :: struct {
		lengths: []string,
		body:    string,
		valid:   bool,
	}

	for sample in ([]Case {
			{ { "5" }, "abcd", false },
			{ { "5" }, "abcdef", false },
			{ { "5" }, "", false },
			{ { "0" }, "a", false },
			{ { "5", "6" }, "abcde", false },
			{ { "5" }, "abcde", true },
			{ { "0" }, "", true },
			{ { "5", "5" }, "abcde", false },
		}) {
		b := bench_open()
		fields: [dynamic]Field
		defer delete(fields)
		append(&fields, ..BODY_HEAD)

		for length in sample.lengths {
			append(&fields, Field { "content-length", length, false })
		}

		half := len(sample.body) / 2
		wire := bench_wire(
			b,
			{
				{ type = FRAME_HEADERS, fields = fields[:] },
				{ type = FRAME_DATA, payload = sample.body[:half] },
				{ type = FRAME_DATA, payload = sample.body[half:] },
			},
		)
		defer delete(wire)
		slot := bench_feed(b, 0, wire[:], len(wire))
		defer bench_close(b, slot)
		label := fmt.tprintf("%v %q", sample.lengths, sample.body)
		testing.expectf(t, !b.s.dead, "%s: closed for %q", label, b.s.reason)
		testing.expectf(t, slot.discard == !sample.valid, "%s: discarded %v", label, slot.discard)

		if sample.valid {
			testing.expectf(t, b.status == .Done, "%s: ended as %v", label, b.status)
			testing.expect_value(t, string(b.body[:]), sample.body)
		} else {
			testing.expectf(t, slot.released, "%s: not ended", label)
			testing.expect_value(t, slot.request.release_reason, Release_Reason.Malformed)
			testing.expect(t, len(b.body) <= len(sample.body))
		}
	}
}

@(test)
h3_request_body_past_its_limit_is_refused_and_not_held :: proc(t: ^testing.T) {
	LIMIT :: 10

	for size in ([]int{ LIMIT, LIMIT + 1 }) {
		b, slot := body_bench()
		defer bench_close(b, slot)
		b.s.config.max_request_body = LIMIT
		octets := "0123456789a"
		body := octets[:size]
		body_octets(
			b,
			slot,
			{ { type = FRAME_DATA, payload = body[:6] }, { type = FRAME_DATA, payload = body[6:] } },
		)
		slot.fin = true
		bench_read(b, slot)
		testing.expect(t, live_body_settle(b.s, slot) && !slot.released, "the handler is to answer")

		if size > LIMIT {
			testing.expect_value(t, b.status, Request_Body_Status.Refused)
			testing.expect_value(t, slot.request.refusal, http.HTTP_Status.Content_Too_Large)
			testing.expect_value(t, string(b.body[:]), body[:6])
		} else {
			testing.expect_value(t, b.status, Request_Body_Status.Done)
			testing.expect_value(t, string(b.body[:]), body)
		}
	}

	b := bench_open()
	b.s.config.max_request_body = LIMIT
	fields: [5]Field
	copy(fields[:], BODY_HEAD)
	fields[4] = { "content-length", "11", false }
	wire := bench_wire(b, { { type = FRAME_HEADERS, fields = fields[:] } })
	defer delete(wire)
	declared := bench_feed(b, 0, wire[:], len(wire))
	defer bench_close(b, declared)
	testing.expect(t, !declared.dispatched && declared.refused == 413, "a declared size over the limit started the handler")
	b.s.config.max_request_body = 0
	testing.expect_value(t, live_request_body_limit(b.s), http.DEFAULT_MAX_BODY_SIZE)
}

@(test)
h3_request_body_refused_after_the_answer_began_ends_its_request :: proc(t: ^testing.T) {
	b, slot := body_bench()
	defer bench_close(b, slot)
	b.s.config.max_request_body = 1
	slot.ready = true
	body_octets(b, slot, { { type = FRAME_DATA, payload = "ab" } })
	bench_read(b, slot)
	testing.expect_value(t, b.status, Request_Body_Status.Failed)
	testing.expect(t, !slot.released, "the reader ended the request inside its call")
	testing.expect(t, live_body_settle(b.s, slot) && slot.released && !b.s.dead)
	testing.expect_value(t, slot.request.release_reason, Release_Reason.Rejected)
}

@(test)
h3_request_body_that_breaks_the_framing_closes_the_connection_after_the_read :: proc(t: ^testing.T) {
	Case :: struct {
		label, reason: string,
		wire:          []u8,
		fin:           bool,
	}

	for sample in ([]Case {
			{ "end inside a DATA frame", "H3_Frame_Error", { 0x00, 0x05, 'a', 'b' }, true },
			{ "end inside a frame header", "H3_Frame_Error", { 0x00 }, true },
			{ "end inside an unknown frame", "H3_Frame_Error", { 0x21, 0x05, 1 }, true },
			{ "SETTINGS", "H3_Frame_Unexpected", { 0x04, 0x00 }, false },
			{ "PUSH_PROMISE", "H3_Frame_Unexpected", { 0x05, 0x00 }, false },
			{ "a reserved HTTP/2 frame", "H3_Frame_Unexpected", { 0x06, 0x00 }, false },
		}) {
		b, slot := body_bench()
		defer bench_close(b, slot)
		assert(bench_octets(b.s, slot, sample.wire) == len(sample.wire))
		slot.fin = sample.fin
		bench_read(b, slot)
		testing.expectf(t, b.status == .Failed, "%s: read as %v", sample.label, b.status)
		testing.expectf(t, !b.s.dead, "%s: the reader closed the connection inside its call", sample.label)
		testing.expectf(t, !live_body_settle(b.s, slot) && b.s.dead, "%s: not closed", sample.label)
		testing.expectf(t, strings.contains(b.s.reason, sample.reason), "%s: closed for %q", sample.label, b.s.reason)
	}
}

@(test)
h3_request_body_after_its_trailers_is_unexpected :: proc(t: ^testing.T) {
	trailers := []Field{{ "x-checksum", "abc", false }}

	for late in ([]Wire_Frame {
			{ type = FRAME_DATA, payload = "b" },
			{ type = FRAME_HEADERS, fields = trailers },
		}) {
		b, slot := body_bench()
		defer bench_close(b, slot)
		body_octets(
			b,
			slot,
			{ { type = FRAME_DATA, payload = "a" }, { type = FRAME_HEADERS, fields = trailers }, late },
		)
		bench_read(b, slot)
		testing.expect_value(t, b.status, Request_Body_Status.Failed)
		testing.expect(t, !live_body_settle(b.s, slot) && b.s.dead)
		testing.expectf(t, strings.contains(b.s.reason, "H3_Frame_Unexpected"), "closed for %q", b.s.reason)
	}
}

@(test)
h3_request_with_a_bad_trailer_section_fails_its_stream :: proc(t: ^testing.T) {
	many: [33]Field
	names: [33]string

	for i in 0 ..< len(many) {
		names[i] = fmt.aprintf("x-t%d", i)
		many[i] = { names[i], "v", false }
	}

	defer for name in names {
		delete(name)
	}

	long := strings.repeat("a", 2100)
	defer delete(long)
	Case :: struct {
		label:    string,
		trailers: []Field,
		status:   Request_Body_Status,
		bounded:  bool,
	}

	for sample in ([]Case {
			{ "valid", { { "x-checksum", "abc", false } }, .Done, false },
			{ "DEL in value", { { "x-checksum", "abc\x7fxyz", false } }, .Failed, false },
			{ "empty name", { { "", "abc", false } }, .Failed, false },
			{ "uppercase name", { { "KEY1", "abc", false } }, .Failed, false },
			{ "pseudo-header", { { ":path", "/", false } }, .Failed, false },
			{ "content-length", { { "content-length", "1", false } }, .Failed, false },
			{ "host", { { "host", "example.org", false } }, .Failed, false },
			{ "33 fields", many[:], .Refused, true },
			{ "over 4096 octets", { { "x-a", long, false }, { "x-b", long, false } }, .Refused, true },
			{ "33 fields, default bounds", many[:], .Done, false },
			{ "over 4096 octets, default bounds", { { "x-a", long, false }, { "x-b", long, false } }, .Done, false },
		}) {
		b := bench_open()

		if sample.bounded {
			b.s.config.max_request_fields = 32
			b.s.config.max_request_field_bytes = 4096
		}

		wire := bench_wire(
			b,
			{
				{ type = FRAME_HEADERS, fields = BODY_HEAD },
				{ type = FRAME_DATA, payload = "a" },
				{ type = FRAME_HEADERS, fields = sample.trailers },
			},
		)
		defer delete(wire)
		slot := bench_feed(b, 0, wire[:], len(wire))
		defer bench_close(b, slot)
		testing.expectf(t, !b.s.dead, "%s: closed for %q", sample.label, b.s.reason)
		testing.expectf(t, b.status == sample.status, "%s: ended as %v", sample.label, b.status)
		testing.expectf(t, slot.released == (sample.status == .Failed), "%s: released %v", sample.label, slot.released)
		testing.expect_value(t, string(b.body[:]), "a")

		#partial switch sample.status {
		case .Refused:
			testing.expect_value(t, slot.request.refusal, http.HTTP_Status.Request_Header_Fields_Too_Large)
		case .Failed:
			testing.expect_value(t, slot.request.release_reason, Release_Reason.Malformed)
		case .Done:
			testing.expectf(t, len(slot.request.trailers) == len(sample.trailers), "%s: %d trailers", sample.label, len(slot.request.trailers))
		}

		if sample.label == "valid" && len(slot.request.trailers) == 1 {
			testing.expect_value(t, slot.request.trailers[0].name, "x-checksum")
			testing.expect_value(t, slot.request.trailers[0].value, "abc")
		}
	}
}

@(test)
h3_request_body_waits_for_the_table_entries_its_trailers_name :: proc(t: ^testing.T) {
	b, slot := body_bench()
	defer bench_close(b, slot)
	s := b.s
	qpack_transport_destroy(&s.qpack)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, { table_capacity = 220, blocked_streams = 1 }) == nil)
	sender: Encoder
	entries: [8]Entry
	storage: [256]u8
	references: [4]Section_Ref
	assert(encoder_init(&sender, entries[:], storage[:], references[:], 220, 1, DEFAULT_LIMITS) == nil)
	instructions, scratch: [128]u8
	set, set_error := encoder_set_capacity(&sender, instructions[:], 220)
	assert(set_error == nil)
	inserted, insert_error := encoder_insert(&sender, instructions[set:], scratch[:], "a", "b")
	assert(insert_error == nil)

	assert(bench_octets(b.s, slot, { 0x00, 0x01, 'x', 0x01, 0x03, 0x02, 0x00, 0x80 }) == 8)
	slot.fin = true
	bench_read(b, slot)
	testing.expect_value(t, b.status, Request_Body_Status.Pending)
	testing.expect(t, slot.qpack_waiting && len(slot.request.trailers) == 0)
	slot.request_body.moved = false

	for _ in 0 ..< 3 {
		live_body_unblock(s, slot)
		testing.expect(t, slot.qpack_waiting && !slot.request_body.moved, "a section that still waits woke its reader")
	}

	testing.expect_value(t, s.qpack.stats.blocked_sections, 1)
	_, fed, _ := qpack_feed_encoder(&s.qpack, &s.dec, &s.decoder, instructions[:set + inserted])
	assert(fed == nil)
	live_body_unblock(s, slot)
	testing.expect(t, !slot.qpack_waiting && request_body_ready(&slot.request), "the reader was not woken")
	bench_read(b, slot)
	testing.expect_value(t, b.status, Request_Body_Status.Done)
	testing.expect_value(t, string(b.body[:]), "x")

	if testing.expect_value(t, len(slot.request.trailers), 1) {
		testing.expect_value(t, slot.request.trailers[0].name, "a")
		testing.expect_value(t, slot.request.trailers[0].value, "b")
	}

	testing.expect_value(t, s.qpack.stats.section_acks, 1)
}

@(test)
h3_request_timeout_starts_again_with_the_octets_a_handler_takes :: proc(t: ^testing.T) {
	b, slot := body_bench()
	defer bench_close(b, slot)
	b.s.config.request_timeout = time.Minute
	slot.deadline_us, slot.request.deadline = 1, {}
	bench_read(b, slot)
	testing.expect_value(t, b.status, Request_Body_Status.Pending)
	testing.expect_value(t, slot.deadline_us, 1)

	body_octets(b, slot, { { type = 0x21, length = 10 } })
	bench_read(b, slot)
	testing.expect(t, slot.deadline_us == 1, "a frame that carries no body bought time")

	body_octets(b, slot, { { type = FRAME_DATA, payload = "a" } })
	before := transport_now_us()
	bench_read(b, slot)
	testing.expect(t, slot.deadline_us >= before + duration_us(time.Minute))
	testing.expect(t, time.diff(time.now(), slot.request.deadline) > 50 * time.Second)
}

@(test)
h3_request_body_phase_runs_only_while_the_handler_waits_for_the_client :: proc(t: ^testing.T) {
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	pass :: proc(ms: i64) {
		quic.turn_tick = time.tick_add(quic.turn_tick, time.Duration(ms) * time.Millisecond)
	}

	BUDGET :: 10_000
	HANDLER :: 30_000
	b := bench_open()
	s := b.s
	s.config.request_timeout = HANDLER * time.Millisecond
	s.config.request_phases = phase_test_policy()
	s.config.request_phases.body = BUDGET * time.Millisecond
	wire := bench_wire(b, { { type = FRAME_HEADERS, fields = BODY_HEAD } })
	defer delete(wire)
	slot := live_in_stream(s, 0)
	defer bench_close(b, slot)
	assert(live_request_buffer(s, slot))
	assert(bench_octets(b.s, slot, wire[:]) == len(wire))
	assert(live_request_frames(s, slot))
	testing.expect(t, slot.dispatched && slot.phase == .Body)
	testing.expect_value(t, slot.phase_until, transport_now() + HANDLER)

	pass(5000)
	bench_read(b, slot)
	testing.expect_value(t, b.status, Request_Body_Status.Pending)
	testing.expect_value(t, slot.phase_until, transport_now() + BUDGET)

	pass(4000)
	body_octets(b, slot, { { type = FRAME_DATA, payload = "abc" } })
	live_body_arrived(s, slot)
	testing.expect_value(t, slot.phase_until, transport_now() + HANDLER)

	pass(2 * BUDGET)
	testing.expect(t, request_phase_tick_slot_at(s, slot, transport_now()) && !slot.released, "the client paid for the handler")
	bench_read(b, slot)
	testing.expect_value(t, string(b.body[:]), "abc")
	testing.expect_value(t, slot.phase_until, transport_now() + BUDGET - 4000)

	pass(BUDGET - 4000 - 1)
	testing.expect(t, request_phase_tick_slot_at(s, slot, transport_now()) && !slot.released)
	pass(1)
	testing.expect(t, request_phase_tick_slot_at(s, slot, transport_now()) && slot.released, "the client kept its request past its budget")
	testing.expect_value(t, slot.request.release_reason, Release_Reason.Deadline)
}

@(test)
h3_request_body_phase_ends_a_handler_that_never_reads :: proc(t: ^testing.T) {
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	b := bench_open()
	s := b.s
	s.config.request_timeout = time.Second
	s.config.request_phases = phase_test_policy()
	wire := bench_wire(b, { { type = FRAME_HEADERS, fields = BODY_HEAD } })
	defer delete(wire)
	slot := live_in_stream(s, 0)
	defer bench_close(b, slot)
	assert(live_request_buffer(s, slot))
	assert(bench_octets(b.s, slot, wire[:]) == len(wire))
	assert(live_request_frames(s, slot))

	for _ in 0 ..< 2 {
		live_body_arrived(s, slot)
		quic.turn_tick = time.tick_add(quic.turn_tick, 500 * time.Millisecond)
	}

	testing.expect(t, request_phase_tick_slot_at(s, slot, transport_now()) && slot.released, "octets nobody reads bought time")
}

@(test)
h3_request_body_phase_starts_again_with_the_octets_a_handler_takes :: proc(t: ^testing.T) {
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	b := bench_open()
	s := b.s
	s.config.request_timeout = time.Second
	s.config.request_phases = phase_test_policy()
	wire := bench_wire(b, { { type = FRAME_HEADERS, fields = BODY_HEAD } })
	defer delete(wire)
	slot := live_in_stream(s, 0)
	defer bench_close(b, slot)
	assert(live_request_buffer(s, slot))
	assert(bench_octets(b.s, slot, wire[:]) == len(wire))
	assert(live_request_frames(s, slot))
	body_octets(b, slot, { { type = FRAME_DATA, payload = "abcdef" } })
	live_body_arrived(s, slot)
	octet: [1]u8

	for _ in 0 ..< 5 {
		quic.turn_tick = time.tick_add(quic.turn_tick, 600 * time.Millisecond)
		testing.expect(t, request_phase_tick_slot_at(s, slot, transport_now()))

		if !testing.expect(t, !slot.released, "a handler that takes octets was cut") {
			return
		}

		taken, status := request_body_read(&slot.request, octet[:])
		testing.expect(t, taken == 1 && status == .Chunk)
	}

	quic.turn_tick = time.tick_add(quic.turn_tick, time.Second)
	testing.expect(t, request_phase_tick_slot_at(s, slot, transport_now()) && slot.released, "a handler that stopped was not cut")
}

@(test)
h3_request_body_arrivals_are_told_to_a_host_that_knows_the_request :: proc(t: ^testing.T) {
	b, slot := body_bench()
	defer bench_close(b, slot)
	told: [dynamic]^Server_Request
	defer delete(told)
	b.s.config.on_request_user = &told
	b.s.config.on_request_body = proc(user: rawptr, r: ^Server_Request) {
		append(cast(^[dynamic]^Server_Request)user, r)
	}

	testing.expect(t, slot.unhandled)
	live_body_arrived(b.s, slot)
	testing.expect(t, request_body_ready(&slot.request) && len(told) == 0, "a request nobody handled was told")

	slot.unhandled = false
	live_body_arrived(b.s, slot)
	testing.expect(t, len(told) == 1 && told[0] == &slot.request, "an arrival was not told")
}

body_seconds_until_cut :: proc(
	t: ^testing.T,
	config: Live_Config,
	taken: i64,
	waiting := true,
	override := 0,
	parked := u64(0),
) -> int {
	b, slot := body_bench()
	defer bench_close(b, slot)
	s := b.s
	s.config^ = config
	s.transport.credit.window = 16 * 1024
	s.transport.credit.start.window = 16 * 1024
	s.transport.model.recv_data = parked
	slot.request.body_min_rate = override
	slot.request_body.taken = taken

	for second in 0 ..= 120 {
		slot.request_body.waiting = waiting
		testing.expect(t, live_body_rate(s, slot, i64(1 + second) * 1000), "the connection failed")

		if slot.released {
			testing.expect_value(t, slot.request.release_reason, Release_Reason.Deadline)
			return second
		}
	}

	return -1
}

@(test)
h3_request_body_rate_charges_only_while_the_handler_waits_for_the_client :: proc(t: ^testing.T) {
	grace := int(BODY_RATE_GRACE / time.Second)
	covered := i64(BODY_MIN_RATE * grace)
	testing.expect_value(t, body_seconds_until_cut(t, {}, 0), grace + 1)
	testing.expect_value(t, body_seconds_until_cut(t, {}, covered / 2), grace + grace / 2 + 1)
	testing.expect_value(t, body_seconds_until_cut(t, {}, 100 * covered), 2 * grace + 1)
	testing.expect_value(t, body_seconds_until_cut(t, { body_rate_grace = 5 * time.Second }, 0), 6)
	testing.expect_value(t, body_seconds_until_cut(t, { body_min_rate = 1000 }, 10_000), grace + 10 + 1)
	testing.expect_value(t, body_seconds_until_cut(t, {}, 10_000, override = 1000), grace + 10 + 1)
	testing.expect_value(t, body_seconds_until_cut(t, {}, 0, waiting = false), -1)
	testing.expect_value(t, body_seconds_until_cut(t, { body_min_rate = -1 }, 0), -1)
	testing.expect_value(t, body_seconds_until_cut(t, {}, 0, override = -1), -1)
	testing.expect_value(t, body_seconds_until_cut(t, {}, 0, parked = 16 * 1024), -1)
}

@(test)
h3_request_body_rate_judges_arrived_octets_once_they_are_read :: proc(t: ^testing.T) {
	b, slot := body_bench()
	defer bench_close(b, slot)
	s := b.s
	bench_read(b, slot)
	testing.expect(t, live_body_rate(s, slot, 1000))
	testing.expect_value(t, s.rate_waiting, 1)
	slot.request_body.rate.debt = BODY_RATE_GRACE
	body_octets(b, slot, { { type = FRAME_DATA, payload = strings.repeat("a", 1000, context.temp_allocator) } })
	slot.request_body.moved = true
	testing.expect(t, live_body_rate(s, slot, 2000) && !slot.released, "cut with its octets in hand")
	testing.expect_value(t, s.rate_waiting, 0)
	bench_read(b, slot)
	testing.expect(t, live_body_rate(s, slot, 9000) && !slot.released, "charged for the handler's delay")
	testing.expect_value(t, slot.request_body.rate.debt, BODY_RATE_GRACE - time.Second)
	slot.fin = true
	bench_read(b, slot)
	testing.expect(t, live_body_rate(s, slot, 10_000))
	testing.expect_value(t, s.rate_waiting, 0)
}

@(test)
h3_request_body_asks_for_the_body_with_the_first_read_that_waits :: proc(t: ^testing.T) {
	expect := Field { "expect", "100-continue", false }

	for arrived in ([]bool{ false, true }) {
		b, slot := body_bench(expect)
		defer bench_close(b, slot)
		body := &slot.request_body
		testing.expect(t, body.owes_continue && !body.sends_continue, "asked before the handler read")

		if arrived {
			body_octets(b, slot, { { type = FRAME_DATA, payload = "a" } })
		}

		bench_read(b, slot)
		testing.expect_value(t, body.sends_continue, !arrived)
		body.sends_continue = false
		bench_read(b, slot)
		testing.expect(t, !body.sends_continue, "asked twice")
	}
}

Body_Pair :: struct {
	live: ^Live,
	pair: ^Pair,
	peer: Qpack_Transport,
	enc:  Encoder,
	dec:  Decoder,
}

body_pair_open :: proc(t: ^testing.T, p: ^Body_Pair) {
	p.live = live_alone()
	p.pair = open_live_pair(t, p.live)
	assert(qpack_transport_init(&p.live.qpack, &p.live.enc, &p.live.dec, {}) == nil)
	assert(qpack_transport_init(&p.peer, &p.enc, &p.dec, {}) == nil)
}

body_pair_close :: proc(p: ^Body_Pair) {
	qpack_transport_destroy(&p.peer)
	qpack_transport_destroy(&p.live.qpack)
	live_slots_free(p.live)
	close_live_pair(p.pair)
	free(p.live)
}

body_pair_head :: proc(t: ^testing.T, p: ^Body_Pair, id: u64, body: int) {
	block: [256]u8
	n, encoded := block_encode(&p.enc, id, block[:], BODY_HEAD)
	assert(encoded == nil)
	wire: [quic.CONNECTION_STREAM_BYTES]u8
	head, framed := frame_encode(wire[:], FRAME_HEADERS, block[:n])
	assert(framed == nil)
	data, data_error := frame_header_encode(wire[head:], FRAME_DATA, u64(body))
	assert(data_error == nil)
	written, failed := quic.write(p.pair.client, id, wire[:head + data], false)
	assert(failed == .None && written == head + data)
	pair_settle(t, p.pair)
}

body_pair_send :: proc(t: ^testing.T, p: ^Body_Pair, id: u64, octets: []u8, fin: bool) {
	written, failed := quic.write(p.pair.client, id, octets, fin)
	assert(failed == .None && written == len(octets))
	pair_settle(t, p.pair)
}

@(test)
h3_request_answered_before_its_body_ended_stops_the_client :: proc(t: ^testing.T) {
	octets: [200]u8

	for finished in ([]bool{ false, true }) {
		p: Body_Pair
		body_pair_open(t, &p)
		defer body_pair_close(&p)
		s := p.live
		body_pair_head(t, &p, 0, len(octets) if finished else 2 * len(octets))
		live_receive_application(s)
		slot := live_slot_find(s, 0)

		if !testing.expect(t, slot != nil && slot.dispatched, "the handler did not start at the headers") {
			return
		}

		body_pair_send(t, &p, 0, octets[:], finished)
		live_receive_application(s)
		testing.expect(t, request_body_ready(&slot.request), "the handler was not told of its octets")
		testing.expect_value(t, quic.find_buf(&s.transport, 0).recv_n, len(octets))
		slot.ready = true
		live_response_sent(s, slot)
		testing.expect(t, slot.released && slot.request.completed && !s.dead)
		testing.expect_value(t, slot.request.release_reason, Release_Reason.Completed)
		testing.expect_value(t, s.qpack.stats.cancellations, 1)
		buffer := quic.find_buf(&s.transport, 0)

		if testing.expect(t, buffer != nil) {
			testing.expect_value(t, buffer.recv_n, 0)
			testing.expect_value(t, buffer.stop_error, u64(Error_Code.H3_No_Error))
			testing.expect_value(t, buffer.want_stop && !buffer.stop_acked, !finished)
		}
	}
}

@(test)
h3_request_body_is_read_from_the_stream_it_waits_in :: proc(t: ^testing.T) {
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	octets: [200]u8

	for &octet, i in octets {
		octet = u8(i)
	}

	body_pair_head(t, &p, 0, 5 * len(octets))
	live_receive_application(s)
	slot := live_slot_find(s, 0)
	want := 0

	for part in 0 ..< 5 {
		body_pair_send(t, &p, 0, octets[:], part == 4)
		live_receive_application(s)
		testing.expect_value(t, quic.find_buf(&s.transport, 0).recv_n, len(octets))
		read: [77]u8

		for {
			taken, status := request_body_read(&slot.request, read[:])

			for octet in read[:taken] {
				testing.expect_value(t, octet, u8(want % len(octets)))
				want += 1
			}

			if status != .Chunk {
				testing.expect_value(t, status, Request_Body_Status.Done if part == 4 else .Pending)
				break
			}
		}
	}

	testing.expect_value(t, want, 5 * len(octets))
	testing.expect_value(t, s.transport.model.recv_max_data, 1 << 20 + s.transport.model.recv_data)
	testing.expect(t, live_body_settle(s, slot) && !slot.released)
}

@(test)
h3_a_request_says_what_its_body_still_brings :: proc(t: ^testing.T) {
	DATA :: "0123456789"
	octets: [4]u8
	framed :: proc(rest: u64) -> u64 {
		return rest + rest / BODY_FRAME_LEAST * BODY_FRAME_HEADER + BODY_FRAME_HEADER_MOST
	}

	for length in ([]int{-1, 0, len(DATA), 3 * len(DATA), 1 << 20}) {
		text: [16]u8
		declared := []Field{{"content-length", fmt.bprintf(text[:], "%d", length), false}}
		b, slot := body_bench(..declared[:1 if length >= 0 else 0])
		defer bench_close(b, slot)

		if length <= 0 {
			testing.expect_value(t, live_body_rest(slot), quic.STREAM_REST_UNKNOWN)
			continue
		}

		testing.expect_value(t, live_body_rest(slot), framed(u64(length)))
		body_octets(b, slot, {{type = FRAME_DATA, payload = DATA}})

		for left := len(DATA); left > 0; {
			taken, status := request_body_read(&slot.request, octets[:])
			testing.expect(t, taken == min(left, len(octets)) && status == .Chunk)
			left -= taken
			rest := u64(length - len(DATA) + left)
			expected := framed(rest)

			if rest == 0 {
				expected = quic.STREAM_REST_UNKNOWN
			} else if length == len(DATA) {
				expected = rest
			}

			testing.expectf(t, live_body_rest(slot) == expected, "%d of %d: %d", rest, length, live_body_rest(slot))
		}
	}

	b, slot := body_bench(Field{"content-length", "10", false})
	defer bench_close(b, slot)
	slot.dispatched = false
	testing.expect_value(t, live_body_rest(slot), quic.STREAM_REST_UNKNOWN)
	slot.dispatched = true
	slot.extended = true
	testing.expect_value(t, live_body_rest(slot), quic.STREAM_REST_UNKNOWN)
	slot.extended = false
}

@(test)
h3_a_body_waits_in_the_buffer_of_its_request_before_the_store :: proc(t: ^testing.T) {
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.transport.reader = { take = live_stream_take, user = s }
	octets: [200]u8

	for &octet, i in octets {
		octet = u8(i)
	}

	PARTS :: 5
	body_pair_head(t, &p, 0, PARTS * len(octets))
	live_receive_application(s)
	slot := live_slot_find(s, 0)

	if !testing.expect(t, slot != nil && slot.dispatched, "the handler did not start at the headers") {
		return
	}

	live_slot_compact(slot)
	room := slot.buf
	defer slot.buf = room
	slot.buf = room[:slot.contig + 2 * len(octets) + 50]
	in_store := [PARTS]int{ 0, 0, 150, 350, 550 }

	for part in 0 ..< PARTS {
		body_pair_send(t, &p, 0, octets[:] if part < 3 else octets[:50], false)
		live_receive_application(s)
		testing.expect(t, request_body_ready(&slot.request), "the handler was not told of its octets")
		buffer := quic.find_buf(&s.transport, 0)
		waits := in_store[part] if part < 3 else 150 + 50 * (part - 2)
		testing.expect_value(t, buffer.recv_n, waits)
	}

	want := 0
	read: [77]u8

	for {
		taken, status := request_body_read(&slot.request, read[:])

		for octet in read[:taken] {
			expected := u8(want % len(octets)) if want < 3 * len(octets) else u8(want % 50)
			testing.expect_value(t, octet, expected)
			want += 1
		}

		if status != .Chunk {
			testing.expect_value(t, status, Request_Body_Status.Pending)
			break
		}
	}

	testing.expect_value(t, want, 3 * len(octets) + 2 * 50)
	testing.expect_value(t, s.transport.model.recv_max_data, 1 << 20 + s.transport.model.recv_data)
}

@(test)
h3_trailers_larger_than_the_buffer_are_read_or_fail_their_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	long := strings.repeat("a", 2100)
	defer delete(long)
	trailers := []Field{ { "x-a", long, false }, { "x-b", long, false } }

	for large in 0 ..= 1 {
		pool: Request_Test_Pool
		request_test_pool(&pool, 4, large)
		defer request_test_pool_destroy(&pool)
		defer request_test_pool_expect_wiped(t, &pool)
		p: Body_Pair
		body_pair_open(t, &p)
		defer body_pair_close(&p)
		s := p.live
		s.config.request_pool = &pool.pool
		body_pair_head(t, &p, 0, 1)
		live_receive_scarce(s)
		slot := live_slot_find(s, 0)
		assert(slot != nil && slot.dispatched)
		block, wire: [5000]u8
		n, encoded := block_encode(&p.enc, 0, block[:], trailers)
		assert(encoded == nil)
		wire[0] = 'x'
		framed, frame_error := frame_encode(wire[1:], FRAME_HEADERS, block[:n])
		assert(frame_error == nil)
		status := Request_Body_Status.Pending
		body: [8]u8
		got := 0

		for at := 0; at < 1 + framed && status != .Failed; {
			next := min(1 + framed, at + quic.CONNECTION_STREAM_BYTES)
			body_pair_send(t, &p, 0, wire[at:next], next == 1 + framed)
			at = next
			live_receive_application(s)

			for {
				taken: int
				taken, status = request_body_read(&slot.request, body[got:])
				got += taken
				if status != .Chunk do break
			}

			growing := at > REQUEST_BUFFER + 1 && at < 1 + framed && large == 1
			testing.expect_value(t, slot.grown != nil, growing)
		}

		testing.expect(t, got == 1 && body[0] == 'x')

		if large == 1 {
			testing.expect_value(t, status, Request_Body_Status.Done)
			testing.expect(t, live_body_settle(s, slot) && !slot.released && slot.grown == nil)
			testing.expect_value(t, budget.block_pool_out(&pool.large), 0)

			if testing.expect_value(t, len(slot.request.trailers), 2) {
				testing.expect(t, slot.request.trailers[0] == trailers[0] && slot.request.trailers[1] == trailers[1])
			}
		} else {
			testing.expect_value(t, status, Request_Body_Status.Failed)
			testing.expect(t, live_body_settle(s, slot) && slot.released && !s.dead, s.reason)
			testing.expect_value(t, slot.request.release_reason, Release_Reason.Local)
			buffer := quic.find_buf(&s.transport, 0)
			testing.expect(t, buffer.reset && buffer.reset_error == u64(Error_Code.H3_Internal_Error))
		}
	}
}

SCARCE_BODY :: 700
SCARCE_ANSWER :: 3000

Scarce_Shape :: struct {
	head, trailer: int,
	body:          bool,
}

scarce_answer: [SCARCE_ANSWER]u8

scarce_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	chunk: [97]u8

	for {
		_, status := request_body_read(r, chunk[:])

		switch status {
		case .Chunk:
			continue
		case .Pending:
			return .Pending
		case .Done:
			response^ = { status = .OK, body = scarce_answer[:] }
			return .Ready
		case .Refused, .Failed:
			return .Failed
		}
	}
}

scarce_section :: proc(wire: ^[dynamic]u8, start: []u8, size: int) {
	LINE :: 104
	section := make([dynamic]u8, context.temp_allocator)
	append(&section, 0, 0)
	append(&section, ..start)

	for len(section) + LINE <= size {
		append(&section, 0x21, 'x', LINE - 3)

		for _ in 0 ..< LINE - 3 {
			append(&section, 'v')
		}
	}

	header: [16]u8
	n, encoded := frame_header_encode(header[:], FRAME_HEADERS, u64(len(section)))
	assert(encoded == nil)
	append(wire, ..header[:n])
	append(wire, ..section[:])
}

scarce_serve :: proc(t: ^testing.T, shape: Scarce_Shape, blocks, large: int) -> (reason: Release_Reason) {
	pool: Request_Test_Pool
	request_test_pool(&pool, blocks, large)
	defer request_test_pool_destroy(&pool)
	defer request_test_pool_expect_wiped(t, &pool)
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.adopted = true
	s.config.request_pool = &pool.pool
	s.transport.reader = { take = live_stream_take, user = s }
	s.on_request = scarce_handler
	wire := make([dynamic]u8, context.temp_allocator)
	scarce_section(&wire, { 0xd4, 0xd7, 0xc1, 0x50, 3, 'a', '.', 'b' }, shape.head)

	if shape.body {
		header: [16]u8
		n, encoded := frame_header_encode(header[:], FRAME_DATA, SCARCE_BODY)
		assert(encoded == nil)
		append(&wire, ..header[:n])

		for _ in 0 ..< SCARCE_BODY {
			append(&wire, 'b')
		}
	}

	if shape.trailer > 0 {
		scarce_section(&wire, {}, shape.trailer)
	}

	at := 0

	for _ in 0 ..< 1000 {
		if at < len(wire) {
			end := min(len(wire), at + quic.CONNECTION_STREAM_BYTES)
			written, failed := quic.write(p.pair.client, 0, wire[at:end], end == len(wire))
			assert(failed == .None || failed == .Capacity || failed == .Flow_Control)
			at += written
		}

		scarce_exchange(t, p.pair)
		live_receive_scarce(s)
		slot := live_slot_find(s, 0)

		if !s.dead && slot != nil && !slot.released && live_prepare_response(s, slot) {
			live_write_response(s, slot)
			_ = live_body_settle(s, slot)
		}

		if !testing.expectf(t, !s.dead, "%v with %d and %d blocks ended the connection: %s", shape, blocks, large, s.reason) {
			return .Connection
		}

		if slot != nil && slot.released {
			return slot.request.release_reason
		}

		if stream := quic.find_buf(&s.transport, 0); slot == nil && stream != nil && stream.reset {
			testing.expect_value(t, stream.reset_error, u64(Error_Code.H3_Request_Rejected))
			return .Rejected
		}

		scarce_exchange(t, p.pair)
		received: [1024]u8
		_, _, _ = quic.read(p.pair.client, 0, received[:])
		p.pair.link.now += 1000
	}

	testing.expectf(t, false, "%v with %d and %d blocks was left waiting", shape, blocks, large)

	return .Connection
}

scarce_exchange :: proc(t: ^testing.T, p: ^Pair) {
	for c in ([2]^quic.Connection{ p.client, p.server }) {
		_, error := pair_post(p, c)
		testing.expect(t, error == .None || error == .Congestion, c.reason)
	}

	testing.expect_value(t, pair_deliver(p), quic.Connection_Error.None)
}

@(test)
h3_a_request_of_any_shape_ends_alone_when_memory_is_short :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)

	for head in ([]int{ 100, 2000, 4028, 4132, 9000, 16_000 }) {
		for trailer in ([]int{ 0, 4500 }) {
			for body in ([]bool{ false, true }) {
				shape := Scarce_Shape { head, trailer, body }
				served := 0

				for blocks in 0 ..= 6 {
					for large in 0 ..= 2 {
						reason := scarce_serve(t, shape, blocks, large)
						served += int(reason == .Completed)
						free_all(context.temp_allocator)
					}
				}

				testing.expectf(t, served > 0, "%v was never served", shape)
			}
		}
	}
}
