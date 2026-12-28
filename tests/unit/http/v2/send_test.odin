package http2

import rt "base:runtime"
import "shared:async/owned"
import "core:testing"
import "shared:async/http/hpack"
import "core:mem"
import "shared:async/budget"
import "core:fmt"
import "core:slice"
import "core:bytes"

Sv :: struct {
	c:        Connection,
	inbox:    [dynamic]u8,
	at:       int,
	out:      [dynamic]u8,
	parsed:   int,
	frames:   [10]int,
	rst:      [8]int,
	data:     [8]int,
	updates:  [8]int,
	credit:   [8]int,
	order:    [dynamic]u16,
	stream:   [8]Stream_Handle,
	sink:     [16384]u8,
	got:      int,
	ack:      int,
	recorder: Event_Recorder,
}

sv_frame :: proc(s: ^Sv, kind: u8, flags: u8, stream: u32, payload: []u8) {
	n := len(payload)
	header := [9]u8{u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream)}
	append(&s.inbox, ..header[:])
	append(&s.inbox, ..payload)
}

sv_take :: proc(s: ^Sv) {
	for {
		view, ok := connection_output_front(&s.c)
		if !ok {
			break
		}
		append(&s.out, ..view.bytes)
		assert(connection_output_advance(&s.c, view.token, len(view.bytes)) == nil)
	}
	for s.parsed + 9 <= len(s.out) {
		b := s.out[s.parsed:]
		n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
		if s.parsed + 9 + n > len(s.out) {
			break
		}
		id := (u32(b[5]) << 24 | u32(b[6]) << 16 | u32(b[7]) << 8 | u32(b[8])) & 0x7fffffff
		if b[3] < 10 {
			s.frames[b[3]] += 1
		}
		if id < 8 {
			switch b[3] {
			case 0:
				s.data[id] += 1
			case 3:
				s.rst[id] += 1
			case 8:
				s.updates[id] += 1
				s.credit[id] += int(u32(b[9]) << 24 | u32(b[10]) << 16 | u32(b[11]) << 8 | u32(b[12]))
			}
		}
		if b[3] == 6 && b[4] & 1 != 0 {
			s.ack += 1
		}
		append(&s.order, u16(b[3]) << 8 | u16(id & 0xff) | (u16(b[4] & 1) << 15))
		s.parsed += 9 + n
	}
}

sv_events :: proc(s: ^Sv) {
	for {
		payload, ok := recorder_next(&s.recorder)
		if !ok {
			break
		}
		#partial switch event in payload {
		case Headers_Event:
			s.stream[event.wire_stream_id] = event.stream
		case Data_Event:
			n, read := connection_read(&s.c, event.stream, s.sink[:])
			for n > 0 {
				assert(read == nil)
				s.got += n
				n, read = connection_read(&s.c, event.stream, s.sink[:])
			}
		case Terminal_Event:
			assert(false)
		}
	}
}

sv_round :: proc(s: ^Sv) {
	sv_take(s)
	for s.at < len(s.inbox) {
		result := connection_feed(&s.c, s.inbox[s.at:], 10000)
		assert(result.error == nil)
		s.at += result.consumed
		sv_events(s)
		sv_take(s)
		if result.consumed == 0 {
			break
		}
	}
	idle := connection_feed(&s.c, nil, 10000)
	assert(idle.error == nil)
	sv_events(s)
	assert(connection_flush(&s.c, 10000).error == nil)
	assert(connection_lifecycle(&s.c, 10000).error == nil)
	sv_take(s)
}

sv_start :: proc(s: ^Sv, control_frames: int) {
	heap := rt.heap_allocator()
	s.inbox.allocator = heap
	s.out.allocator = heap
	s.order.allocator = heap
	limits := DEFAULT_LIMITS
	limits.control_frames = control_frames
	limits.receive_window_bytes = 65535
	assert(connection_init(&s.c, {role = .Server, limits = limits}, {}, heap) == nil)
	recorder_attach(&s.c, &s.recorder)
	append(&s.inbox, CLIENT_PREFACE)
	sv_frame(s, 4, 0, 0, nil)
	for _ in 0 ..< 20 {
		sv_round(s)
	}
	assert(s.frames[4] >= 1)
	sv_frame(s, 4, 1, 0, nil)
	block := [6]u8{0x83, 0x87, 0x84, 0x41, 0x01, 'a'}
	sv_frame(s, 1, 4, 1, block[:])
	sv_frame(s, 1, 4, 3, block[:])
	sv_frame(s, 1, 4, 5, block[:])
	sv_frame(s, 1, 4, 7, block[:])
	for _ in 0 ..< 20 {
		sv_round(s)
	}
	assert(s.stream[1] != (Stream_Handle{}) && s.stream[3] != (Stream_Handle{}) && s.stream[7] != (Stream_Handle{}))
	assert(s.at == len(s.inbox))
}

sv_finish :: proc(s: ^Sv) {
	_ = connection_abort(&s.c)
	for _ in 0 ..< 200 {
		_ = connection_lifecycle(&s.c, 1000)
	}
	_ = connection_destroy(&s.c)
	recorder_destroy(&s.recorder)
	delete(s.inbox)
	delete(s.out)
	delete(s.order)
}

sv_data :: proc(s: ^Sv, stream: u32) {
	octets: [SV_DATA]u8
	sv_frame(s, 0, 0, stream, octets[:])
}

SV_DATA :: 1024

sv_credited :: proc(s: ^Sv, stream: u32) -> int {
	if stream == 0 {
		return s.credit[0] + int(s.c._state._inbound._receive_held)
	}
	runtime := receive_runtime(s.c._state, s.stream[stream])
	held := 0 if runtime == nil else int(runtime._receive_held)

	return s.credit[stream] + held
}

SV_ROUNDS :: #config(SV_ROUNDS, 400)

SV_TRACE :: #config(SV_TRACE, false)

SV_BOUND :: 8

Sv_Case :: struct {
	slots:     int,
	warm:      int,
	resets:    int,
	shutdown:  bool,
	own_data:  bool,
	peer_ping: bool,
}

sv_starve :: proc(t: ^testing.T, k: Sv_Case) {
	s := new(Sv, rt.heap_allocator())
	defer free(s, rt.heap_allocator())
	sv_start(s, k.slots)

	if k.own_data {
		fields := [1]hpack.Field{{":status", "200", false}}
		assert(connection_send_headers(&s.c, s.stream[1], fields[:], false) == nil)
		for _ in 0 ..< 20 {
			sv_round(s)
		}
		assert(s.frames[1] == 1)
	}

	for _ in 0 ..< k.warm {
		sv_data(s, 1)
		sv_round(s)
	}

	for i in 0 ..< k.resets {
		assert(connection_reset(&s.c, s.stream[3 + 2 * i], .Cancel) == nil)
	}
	if k.shutdown {
		assert(connection_shutdown_begin(&s.c) == nil)
	}
	if k.own_data {
		chunk, failure := owned.allocate(5, rt.heap_allocator())
		assert(failure == nil)
		assert(connection_send_data(&s.c, s.stream[1], &chunk, false) == nil)
	}

	from := len(s.order)
	credited := [2]int{sv_credited(s, 0), sv_credited(s, 1)}
	rst_round, data_round, goaway_round, ack_round := -1, -1, -1, -1
	lag := 0
	for round in 0 ..< SV_ROUNDS {
		sv_data(s, 1)
		if k.peer_ping && round == 2 {
			opaque := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
			sv_frame(s, 6, 0, 0, opaque[:])
		}
		sv_round(s)
		if rst_round < 0 && s.rst[3] + s.rst[5] + s.rst[7] == k.resets {
			rst_round = round
		}
		if data_round < 0 && s.data[1] > 0 {
			data_round = round
		}
		if goaway_round < 0 && s.frames[7] > 0 {
			goaway_round = round
		}
		if ack_round < 0 && s.ack > 0 {
			ack_round = round
		}
		for id, i in ([2]u32{0, 1}) {
			lag = max(lag, (round + 1) - (sv_credited(s, id) - credited[i]) / SV_DATA)
		}
	}
	when SV_TRACE {
		for entry, i in s.order[from:] {
			if i >= 30 {
				break
			}
		}
	}
	for _ in 0 ..< 50 {
		sv_round(s)
	}

	if k.resets > 0 {
		testing.expectf(t, rst_round >= 0 && rst_round < SV_BOUND, "every RST_STREAM written by round %d of %d", rst_round, SV_ROUNDS)
		for i in 0 ..< k.resets {
			testing.expect_value(t, s.rst[3 + 2 * i], 1)
		}
	}
	if k.shutdown {
		testing.expectf(t, goaway_round >= 0 && goaway_round < SV_BOUND, "GOAWAY written in round %d of %d", goaway_round, SV_ROUNDS)
	}
	if k.own_data {
		testing.expectf(t, data_round >= 0 && data_round < 3 * SV_BOUND, "own DATA written in round %d of %d", data_round, SV_ROUNDS)
	}
	if k.peer_ping {
		testing.expectf(t, ack_round >= 0 && ack_round < 3 * SV_BOUND, "PING ACK written in round %d", ack_round)
	}
	if k.peer_ping && k.resets > 0 {
		rst_at, ack_at := -1, -1
		for entry, i in s.order[from:] {
			if entry >> 8 == 3 {
				rst_at = i
			}
			if entry == u16(6) << 8 | 1 << 15 && ack_at < 0 {
				ack_at = i
			}
		}
		testing.expectf(t, rst_at >= 0 && rst_at < ack_at, "last RST_STREAM is frame %d, PING ACK is frame %d", rst_at, ack_at)
	}
	testing.expectf(t, lag <= SV_BOUND, "credit fell %d frames behind", lag)
	consumed := (k.warm + SV_ROUNDS) * SV_DATA
	testing.expect_value(t, s.got, consumed)
	testing.expect_value(t, s.at, len(s.inbox))
	for id in ([2]u32{0, 1}) {
		testing.expect_value(t, sv_credited(s, id), consumed)
		testing.expectf(t, s.updates[id] > 0 && s.credit[id] / s.updates[id] >= 65535 / 2, "stream %d: %d WINDOW_UPDATEs for %d octets", id, s.updates[id], s.credit[id])
		testing.expect(t, consumed - s.credit[id] < 65535 / 2)
	}
	testing.expect_value(t, s.updates[3], 0)
	sv_finish(s)
}

@(test)
zz_starve_reset_single_slot :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, resets = 1})
}

@(test)
zz_starve_resets_single_slot :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, resets = 3})
}

@(test)
zz_starve_data_behind_reset :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, resets = 1, own_data = true})
}

@(test)
zz_starve_data_behind_credit :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, own_data = true})
}

@(test)
zz_starve_data_behind_credit_two_slots :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 2, warm = 5, own_data = true})
}

@(test)
zz_starve_peer_ping_after_reset :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, resets = 2, peer_ping = true})
}

@(test)
zz_starve_shutdown_single_slot :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, shutdown = true})
}

@(test)
zz_starve_everything_single_slot :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, resets = 3, own_data = true, peer_ping = true})
}

@(test)
zz_starve_everything_two_slots :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 2, warm = 5, resets = 3, own_data = true, peer_ping = true})
}

@(test)
zz_starve_everything_default_slots :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 32, warm = 5, resets = 3, own_data = true, peer_ping = true})
}

@(test)
zz_starve_cold_reset_single_slot :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, resets = 1})
}

connect_test_fields :: proc() -> [6]hpack.Field {
	return {
		{":method", "CONNECT", false},
		{":protocol", "websocket", false},
		{":scheme", "https", false},
		{":authority", "example.test", false},
		{":path", "/socket", false},
		{"sec-websocket-version", "13", false},
	}
}

@(test)
h2_extended_connect_waits_for_directional_peer_permission :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	defer assert(connection_destroy(&c) == nil)
	fields := connect_test_fields()
	test_send_start(t, &c, .Client)
	_, blocked := connection_open(&c, fields[:], false)
	testing.expect_value(t, blocked, HTTP2_Error.Invalid_Input)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, 0, 0, []u8{0, 8, 0, 0, 0, 1})
	capture: Test_Receive_Capture
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error, nil)
	send, receive, valid := connection_connect_protocol(&c)
	testing.expect(t, valid && send && !receive)
	stream, opened := connection_open(&c, fields[:], false)
	testing.expect(t, opened == nil && stream.stream_id == 1)
}

Foundation_Wire_Disposal :: struct {
	c:        ^Connection,
	a:        mem.Allocator,
	scope:    budget.Scope,
	expected: u64,
	calls:    int,
}

foundation_wire_dispose :: proc(storage: []u8, user: rawptr) {
	d := cast(^Foundation_Wire_Disposal)user
	d.calls += 1
	before, _ := budget.snapshot(d.scope)
	assert(before.used.streams == d.expected)
	c := d.c
	d.c = nil
	assert(connection_destroy(c) == nil)
	free(c, d.a)
	after, _ := budget.snapshot(d.scope)
	assert(after.used.streams == d.expected)
	delete(storage, d.a)
}

@(test)
h2_related_output_ownership :: proc(t: ^testing.T) {
	for shared in ([]bool{false, true}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		a := mem.tracking_allocator(&track)
		root, re := budget.create_root({bytes = 4_000_000, streams = 2}, a)
		assert(re == .None)
		config := test_receive_config(.Client)
		config.scope = root
		c := new(Connection, a)
		assert(connection_init(c, config, {}, a) == nil)
		recorder: Event_Recorder
		recorder_attach(c, &recorder)
		defer recorder_destroy(&recorder)
		test_send_start(t, c, .Client)
		test_local_ack(t, c)
		fields := test_send_fields()
		primary_handle, opened := connection_open(c, fields[:], true)
		assert(opened == nil)
		tape: Test_Send_Tape
		test_send_output(t, c, &tape)
		related_handle := primary_handle

		if !shared {
			next, error := connection_open(c, fields[:], true)
			assert(error == nil)
			related_handle = next
			test_send_output(t, c, &tape)
		}

		primary, retained := stream_lifetime_retain(connection_runtime(c._state, primary_handle.slot)._lifetime)
		assert(retained == nil)
		related, retained2 := stream_lifetime_retain(connection_runtime(c._state, related_handle.slot)._lifetime)
		assert(retained2 == nil)
		d := Foundation_Wire_Disposal{c, a, root, 1 if shared else 2, 0}
		storage := make([]u8, 17, a)
		storage[2] = 8
		storage[3] = 6

		for i in 9 ..< 17 {
			storage[i] = u8(i)
		}

		chunk, created := owned.take_custom(&storage, 17, foundation_wire_dispose, &d)
		assert(created == nil)
		lease, previous, admitted := owned_chunk_admit(root, &chunk, {release_frees_storage = true})
		assert(admitted == nil && previous == {})
		backing := Owned_Buffer {
			chunk  = chunk,
			_lease = lease,
		}
		reservation, error := output_group_preflight(c._state, primary_handle, 17)
		assert(error == nil)
		before := track.total_allocation_count
		output_group_publish(c._state, reservation, &backing, 17, &primary, false, related_handle, &related)
		testing.expect(
			t,
			primary == nil && related == nil && backing.chunk.storage == nil && track.total_allocation_count == before,
		)
		first, ready := connection_output_front(c)
		assert(ready)
		testing.expect(t, connection_destroy(c) != nil)
		assert(connection_output_advance(c, first.token, 1) == nil)
		testing.expect(t, connection_output_advance(c, first.token, 0) != nil && d.calls == 0)
		rest, more := connection_output_front(c)
		assert(more && len(rest.bytes) == 16)
		assert(connection_output_advance(c, rest.token, 0) == nil)
		last, pending := connection_output_front(c)
		assert(pending)
		assert(connection_output_advance(c, last.token, len(last.bytes)) == nil)
		testing.expect(t, d.c == nil && d.calls == 1)
		view, _ := budget.snapshot(root)
		testing.expect_value(t, view.used, budget.Usage{})
		budget.release_scope(&root)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
h2_mandatory_control :: proc(t: ^testing.T) {
	for disabled in ([]bool{false, true}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		a := mem.tracking_allocator(&track)
		config := test_receive_config(.Client)

		if disabled {
			limits, _ := config.limits.?
			limits.pending_pings = 0
			config.limits = limits
		}

		c: Connection
		assert(connection_init(&c, config, {}, a) == nil)
		recorder: Event_Recorder
		recorder_attach(&c, &recorder)
		defer recorder_destroy(&recorder)
		test_send_start(t, &c, .Client)
		test_local_ack(t, &c)
		s := c._state
		old: Ping_Token

		if !disabled {
			token, error := connection_submit_ping(&c)
			assert(error == nil)
			old = token
		}

		tape: Test_Send_Tape
		test_send_output(t, &c, &tape)
		opaque := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
		assert(control_enqueue_state(s, {kind = .Ping, length = 8}, opaque[:]) == nil)
		command := s._output._group
		test_send_output(t, &c, &tape)

		if !disabled {
			assert(test_ping_ack(t, &c, old.opaque) == 1)
			testing.expect(t, !control_checkpoint_after(s, command))
		}

		count := track.total_allocation_count
		assert(control_mandatory_acquire(s) == nil)
		testing.expect(t, output_control_pending(s) && !output_control_pending(s, false))
		_, app_ping := connection_submit_ping(&c)
		_, app_settings := connection_submit_settings(&c, nil)
		testing.expect(t, app_ping != nil && app_settings != nil)
		barrier: Control_Barrier
		fresh: Ping_Token
		token, pe := control_submit_ping_state(s, true)

		if disabled {
			testing.expect(t, pe == HTTP2_Error.Limit_Exceeded)
			b, se := control_submit_settings_state(s, nil, nil, true)
			assert(se == nil)
			barrier = b
		} else {
			assert(pe == nil)
			fresh = token
			barrier = token.barrier
		}

		testing.expect(t, track.total_allocation_count == count && !control_checkpoint_after(s, command))
		control_mandatory_release(s)
		testing.expect(t, !output_control_pending(s) && s._send.wake)
		test_send_output(t, &c, &tape)

		if disabled {
			test_local_ack(t, &c)
		} else {
			assert(test_ping_ack(t, &c, fresh.opaque) == 1)
		}

		observed, oe := connection_barrier_observed(&c, barrier)
		testing.expect(t, oe == nil && observed && control_checkpoint_after(s, command))
		assert(control_mandatory_acquire(s) == nil)
		s._output._reserved = 1
		_, hard_ping := control_submit_ping_state(s, true)
		_, hard_settings := control_submit_settings_state(s, nil, nil, true)
		testing.expect(t, hard_ping != nil && hard_settings != nil)
		s._output._reserved = 0
		control_mandatory_release(s)
		assert(connection_destroy(&c) == nil)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
		mem.tracking_allocator_destroy(&track)
	}
}

Test_Gather_Probe :: struct {
	tape:     ^Test_Send_Tape,
	releases: int,
	at:       int,
	advanced: int,
	last_n:   int,
}

test_gather_output :: proc(
	t: ^testing.T,
	c: ^Connection,
	tape: ^Test_Send_Tape,
	schedule: []int,
	probe: ^Test_Gather_Probe = nil,
) -> bool {
	progress := false

	for _ in 0 ..< 100_000 {
		parts: [8][]u8
		token, count := connection_output_gather(c, parts[:])

		if count == 0 {
			return progress
		}

		again: [8][]u8
		repeated, same := connection_output_gather(c, again[:])
		assert(repeated == token && same == count)
		lent := 0
		for part, i in parts[:count] {
			assert(len(part) > 0 && raw_data(part) == raw_data(again[i]) && len(part) == len(again[i]))
			lent += len(part)
		}
		testing.expect_value(t, connection_output_advance(c, token, lent + 1), HTTP2_Error.Invalid_Input)
		want := schedule[tape.turn % len(schedule)]
		n := lent if want == 0 else min(want, lent)
		tape.turn += 1
		assert(tape.n + n <= len(tape.bytes))
		left := n
		for part in parts[:count] {
			k := min(left, len(part))
			tape.n += copy(tape.bytes[tape.n:], part[:k])
			left -= k
		}
		if probe != nil {
			probe.last_n = n
		}
		assert(connection_output_advance(c, token, n) == nil)
		testing.expect_value(t, connection_output_advance(c, token, 0), HTTP2_Error.Invalid_State)
		progress = true
	}

	assert(false, "gathered output fixture exceeded bound")

	return progress
}

@(test)
h2_stream_output_counts_chunks_and_frames :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_gather_start(t, &c, &recorder, 40000, rt.heap_allocator())
	output, ok := connection_stream_output(&c, stream)
	testing.expect(t, ok && output.chunks == 0 && !output.end && output.frames == 0 && output.room && output.lookahead)
	source, allocation := owned_send_fixture(40000)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	output, ok = connection_stream_output(&c, stream)
	testing.expect(t, ok && output.chunks == 1 && output.frames == 0 && output.data_sent == 0)
	pending, known := connection_stream_output_pending(&c, stream)
	testing.expect(t, known && pending)
	assert(connection_flush(&c, 1 << 20).error == nil)
	output, ok = connection_stream_output(&c, stream)
	testing.expectf(t, ok && output.chunks == 0 && !output.end && output.frames == 3 && output.data_sent == 40000, "%v", output)
	pending, known = connection_stream_output_pending(&c, stream)
	testing.expect(t, known && pending)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_gather_output(t, &c, tape, {0})
	output, ok = connection_stream_output(&c, stream)
	testing.expect(t, ok && output.chunks == 0 && !output.end && output.frames == 0 && output.room && output.lookahead)
	pending, known = connection_stream_output_pending(&c, stream)
	testing.expect(t, known && !pending)
	_, unknown := connection_stream_output(&c, {})
	testing.expect(t, !unknown)
	assert(connection_destroy(&c) == nil)
}

test_output_newest :: proc(c: ^Connection) -> ^Output_Entry {
	walk := output_walk_back(&c._state._output)
	entry, queued := output_walk_previous(&walk)
	assert(queued)

	return entry
}

test_output_walk :: proc(c: ^Connection, handle: Stream_Handle) -> int {
	frames := 0
	walk := output_walk(&c._state._output)

	for entry in output_walk_next(&walk) {
		if entry.stream == handle || entry.related_stream == handle {
			frames += 1
		}
	}

	return frames
}

@(test)
h2_stream_output_frames_follow_the_queue :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_gather_start(t, &c, &recorder, 40000, rt.heap_allocator())
	source, allocation := owned_send_fixture(40000)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	assert(connection_flush(&c, 1 << 20).error == nil)
	output, _ := connection_stream_output(&c, stream)
	testing.expect_value(t, output.frames, 3)
	testing.expect_value(t, output.frames, test_output_walk(&c, stream))

	view, borrowed := connection_output_front(&c)
	assert(borrowed && len(view.bytes) == FRAME_HEADER_SIZE)
	assert(connection_output_advance(&c, view.token, 4) == nil)
	output, _ = connection_stream_output(&c, stream)
	testing.expect_value(t, output.frames, 3)
	testing.expect_value(t, output.frames, test_output_walk(&c, stream))
	for want in ([?]int{3, 2}) {
		view, borrowed = connection_output_front(&c)
		assert(borrowed)
		assert(connection_output_advance(&c, view.token, len(view.bytes)) == nil)
		output, _ = connection_stream_output(&c, stream)
		testing.expect_value(t, output.frames, want)
		testing.expect_value(t, output.frames, test_output_walk(&c, stream))
	}

	assert(connection_reset(&c, stream) == nil)
	known: bool
	output, known = connection_stream_output(&c, stream)
	if known {
		testing.expect_value(t, output.frames, test_output_walk(&c, stream))
	}
	pending, _ := connection_stream_output_pending(&c, stream)
	testing.expect_value(t, pending, known && test_output_walk(&c, stream) > 0)

	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_gather_output(t, &c, tape, {0})
	output, known = connection_stream_output(&c, stream)
	testing.expect(t, !known || output.frames == 0, "frames left once all was written")
	assert(connection_destroy(&c) == nil)
}

Test_Watch :: struct {
	calls:  int,
	stream: Stream_Handle,
	other:  int,
}

test_watch_note :: proc(user: rawptr, stream: Stream_Handle) {
	w := cast(^Test_Watch)user
	if stream == w.stream {
		w.calls += 1
	} else {
		w.other += 1
	}
}

@(test)
h2_output_watch_hears_each_move :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_gather_start(t, &c, &recorder, 80000, rt.heap_allocator())
	w := Test_Watch{stream = stream}
	testing.expect_value(t, connection_output_watch(&c, test_watch_note, &w), nil)
	source, allocation := owned_send_fixture(40000)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, false) == nil)
	testing.expect_value(t, w.calls, 0)
	assert(connection_flush(&c, 1 << 20).error == nil)
	output, _ := connection_stream_output(&c, stream)
	testing.expect_value(t, output.frames, 3)
	testing.expect_value(t, w.calls, 3)

	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	parts: [8][]u8
	token, count := connection_output_gather(&c, parts[:])
	assert(count > 0)
	assert(connection_output_advance(&c, token, 5) == nil)
	testing.expect_value(t, w.calls, 3)
	test_gather_output(t, &c, tape, {0})
	testing.expect_value(t, w.calls, 6)
	testing.expect_value(t, w.other, 0)

	testing.expect_value(t, connection_output_watch(&c, nil, nil), nil)
	source, allocation = owned_send_fixture(40000)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	assert(connection_flush(&c, 1 << 20).error == nil)
	test_gather_output(t, &c, tape, {0})
	testing.expect_value(t, w.calls, 6)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_output_watch_hears_credit_to_a_stream :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_gather_start(t, &c, &recorder, 15, rt.heap_allocator())
	output, ok := connection_stream_output(&c, stream)
	testing.expect(t, ok)
	testing.expect_value(t, output.window, i64(0x7fffffff))
	testing.expect_value(t, output.connection_window, i64(65535 + 0x100000))
	w := Test_Watch{stream = stream}
	testing.expect_value(t, connection_output_watch(&c, test_watch_note, &w), nil)
	id := stream.stream_id
	capture: Test_Receive_Capture

	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, 0, 0, []u8{0, 4, 0, 0, 0, 0})
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
	output, _ = connection_stream_output(&c, stream)
	testing.expect_value(t, output.window, i64(0))
	testing.expect_value(t, w.calls, 0)

	wire = {}
	test_receive_frame(&wire, 8, 0, id, []u8{0, 0, 0, 10})
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
	output, _ = connection_stream_output(&c, stream)
	testing.expect_value(t, output.window, i64(10))
	testing.expect_value(t, w.calls, 1)
	wire = {}
	test_receive_frame(&wire, 8, 0, id, []u8{0, 0, 0, 5})
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
	output, _ = connection_stream_output(&c, stream)
	testing.expect_value(t, output.window, i64(15))
	testing.expect_value(t, w.calls, 2)

	source, allocation := owned_send_fixture(15)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, false) == nil)
	assert(connection_flush(&c, 1 << 20).error == nil)
	_ = test_receive_output(&c, &capture)
	output, _ = connection_stream_output(&c, stream)
	testing.expect_value(t, output.window, i64(0))
	testing.expect_value(t, output.connection_window, i64(65535 + 0x100000 - 15))
	w.calls = 0

	wire = {}
	test_receive_frame(&wire, 8, 0, 0, []u8{0, 0, 0, 20})
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
	output, _ = connection_stream_output(&c, stream)
	testing.expect_value(t, output.connection_window, i64(65535 + 0x100000 + 5))
	testing.expect_value(t, w.calls, 0)

	wire = {}
	test_receive_frame(&wire, 4, 0, 0, []u8{0, 4, 0, 0, 0, 100})
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
	output, _ = connection_stream_output(&c, stream)
	testing.expect_value(t, output.window, i64(100))
	testing.expect_value(t, w.calls, 1)
	testing.expect_value(t, w.other, 0)
	assert(connection_destroy(&c) == nil)
}

owned_send_fixture :: proc(n: int) -> (owned.Chunk, bool) {
	chunk, error := owned.allocate(n, rt.heap_allocator())

	for &b in chunk.data {
		b = 'a'
	}

	return chunk, error == nil
}

Test_Send_Tape :: struct {
	bytes: [131072]u8,
	n:     int,
	turn:  int,
}

Test_Send_Frame :: struct {
	kind, flags: u8,
	id:          u32,
	payload:     []u8,
}

test_send_frame :: proc(tape: ^Test_Send_Tape, at: ^int) -> (Test_Send_Frame, bool) {
	if at^ == tape.n {
		return {}, false
	}

	assert(at^ >= 0 && tape.n - at^ >= 9)
	b := tape.bytes[at^:tape.n]
	n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
	assert(n <= len(b) - 9)
	frame := Test_Send_Frame{b[3], b[4], u32(b[5]) << 24 | u32(b[6]) << 16 | u32(b[7]) << 8 | u32(b[8]), b[9:9 + n]}
	at^ += 9 + n

	return frame, true
}

test_send_output :: proc(t: ^testing.T, c: ^Connection, tape: ^Test_Send_Tape) -> bool {
	progress := false

	for _ in 0 ..< 100_000 {
		view, ok := connection_output_front(c)

		if !ok {
			return progress
		}

		repeated, same := connection_output_front(c)
		assert(same && repeated.token == view.token)
		schedule := [4]int{1, 2, 3, 5}
		n := min(schedule[tape.turn % 4], len(view.bytes))
		tape.turn += 1
		assert(n > 0 && tape.n + n <= len(tape.bytes))
		tape.n += copy(tape.bytes[tape.n:], view.bytes[:n])
		assert(connection_output_advance(c, view.token, n) == nil)
		testing.expect(t, connection_output_advance(c, view.token, 0) != nil)
		progress = true
	}

	assert(false, "output fixture exceeded bound")

	return progress
}

test_send_drain :: proc(t: ^testing.T, c: ^Connection, tape: ^Test_Send_Tape, work: u32 = 1) -> Flush_Result {
	for _ in 0 ..< 32768 {
		result := connection_flush(c, work)
		testing.expect(t, result.work_used <= work && result.error == nil)
		output := test_send_output(t, c, tape)

		if !output && result.status == .Ready {
			return result
		}

		if !output && result.status == .Backpressure && result.reason == .Window {
			return result
		}
	}

	assert(false, "flush fixture exceeded bound")

	return {}
}

test_send_data_bytes :: proc(tape: ^Test_Send_Tape, id: u32) -> int {
	at := 0
	n := 0

	for {
		frame, ok := test_send_frame(tape, &at)

		if !ok {
			break
		}

		if frame.kind == 0 && frame.id == id {
			n += len(frame.payload)
		}
	}

	return n
}

@(test)
h2_send_window_wakeup :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client, []u8{0, 4, 0, 0, 0, 0})
	fields := test_send_fields("CUSTOM", "1")
	streams: [2]Stream_Handle
	tape: Test_Send_Tape

	for &stream in streams {
		handle, error := connection_open(&c, fields[:], false)
		assert(error == nil)
		stream = handle
		test_send_output(t, &c, &tape)
		source, allocation := owned_send_fixture(1)
		assert(allocation)
		assert(connection_send_data(&c, stream, &source, true) == nil)
	}

	settled := false

	for _ in 0 ..< 16 {
		idle := connection_feed(&c, nil, 1)
		assert(idle.error == nil)
		flushed := connection_flush(&c, 1)
		assert(flushed.error == nil)
		test_send_output(t, &c, &tape)

		if flushed.status == .Backpressure && flushed.reason == .Window {
			settled = true
			break
		}
	}

	testing.expect(t, settled, "idle Feed prevented bounded blocked-window settlement")
	blocked := test_send_drain(t, &c, &tape)
	testing.expect(t, blocked.status == .Backpressure && blocked.reason == .Window)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 8, 0, streams[0].stream_id, []u8{0, 0, 0, 1})
	capture: Test_Receive_Capture
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(result.error == nil)
	test_send_drain(t, &c, &tape)
	testing.expect_value(t, test_send_data_bytes(&tape, streams[0].stream_id), 1)
	testing.expect_value(t, test_send_data_bytes(&tape, streams[1].stream_id), 0)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_send_empty_end_debt :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client, []u8{0, 4, 0, 0, 0, 1})
	fields := test_send_fields("CUSTOM", "1")
	stream, error := connection_open(&c, fields[:], false)
	assert(error == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	first, first_ok := owned_send_fixture(1)
	assert(first_ok)
	assert(connection_send_data(&c, stream, &first, false) == nil)
	test_send_drain(t, &c, &tape)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, 0, 0, []u8{0, 4, 0, 0, 0, 0})
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error == nil)
	testing.expect_value(t, connection_runtime(c._state, stream.slot)._send_window, i64(-1))
	source, allocation := owned_send_fixture(0)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	test_send_drain(t, &c, &tape)
	at := 0
	ends := 0

	for {
		frame, ok := test_send_frame(&tape, &at)

		if !ok {
			break
		}

		if frame.kind == 0 && frame.flags & 1 != 0 {
			testing.expect(t, len(frame.payload) == 0); ends += 1
		}
	}

	testing.expect_value(t, ends, 1)
	assert(connection_destroy(&c) == nil)
}

test_send_body_frames :: proc(
	t: ^testing.T,
	body: int,
	settings: []u8,
	window: u32,
	sizes: []int,
) -> (
	count: int,
	blocked: bool,
) {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.retained_body_bytes = 1 << 20
	config.limits = limits
	c: Connection
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	defer assert(connection_destroy(&c) == nil)
	test_send_start(t, &c, .Client, settings)
	if window > 0 {
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 8, 0, 0, []u8{u8(window >> 24), u8(window >> 16), u8(window >> 8), u8(window)})
		capture: Test_Receive_Capture
		assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
	}
	length: [16]u8
	fields := test_send_fields("CUSTOM", fmt.bprint(length[:], body))
	stream, error := connection_open(&c, fields[:], false)
	assert(error == nil)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_send_output(t, &c, tape)
	source, allocation := owned_send_fixture(body)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	result := test_send_drain(t, &c, tape, 1 << 20)
	blocked = result.status == .Backpressure && result.reason == .Window
	count = test_send_data_sizes(tape, stream.stream_id, sizes)

	return
}

@(test)
h2_data_frames_fill_the_default_frame_size :: proc(t: ^testing.T) {
	sizes: [8]int
	count, blocked := test_send_body_frames(t, 40000, TEST_SEND_WIDE, 1 << 20, sizes[:])
	testing.expect(t, !blocked)
	testing.expect_value(t, count, 3)
	testing.expectf(t, slice.equal(sizes[:3], []int{16384, 16384, 7232}), "DATA frames: %v", sizes[:count])
}

@(test)
h2_data_frames_grow_to_a_larger_peer_frame_size :: proc(t: ^testing.T) {
	settings := []u8{0, 4, 0x7f, 0xff, 0xff, 0xff, 0, 5, 0, 1, 0, 0}
	sizes: [8]int
	count, blocked := test_send_body_frames(t, 98304, settings, 1 << 20, sizes[:])
	testing.expect(t, !blocked)
	testing.expect_value(t, count, 2)
	testing.expectf(t, slice.equal(sizes[:2], []int{65536, 32768}), "DATA frames: %v", sizes[:count])
}

@(test)
h2_data_frames_stop_at_a_small_window :: proc(t: ^testing.T) {
	sizes: [8]int
	count, blocked := test_send_body_frames(t, 40000, []u8{0, 4, 0, 0, 0x07, 0xd0}, 1 << 20, sizes[:])
	testing.expect(t, blocked, "the stream waits for its window")
	testing.expect_value(t, count, 1)
	testing.expect_value(t, sizes[0], 2000)
	count, blocked = test_send_body_frames(t, 70000, TEST_SEND_WIDE, 0, sizes[:])
	testing.expect(t, blocked, "the connection waits for its window")
	testing.expect_value(t, count, 4)
	testing.expectf(t, slice.equal(sizes[:4], []int{16384, 16384, 16384, 16383}), "DATA frames: %v", sizes[:count])
}

Test_Pieces :: struct {
	c:        Connection,
	recorder: Event_Recorder,
	tape:     ^Test_Send_Tape,
	stream:   Stream_Handle,
	octets:   []u8,
	pieces:   [6]budget.Arena_Piece,
	releases: int,
}

test_pieces_start :: proc(t: ^testing.T, p: ^Test_Pieces, settings: []u8, length: int, retained := 1 << 20) {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.retained_body_bytes = retained
	limits.data_frame_min_bytes = 1
	config.limits = limits
	assert(connection_init(&p.c, config, {}, rt.heap_allocator()) == nil)
	recorder_attach(&p.c, &p.recorder)
	test_send_start(t, &p.c, .Client, settings)
	text: [16]u8
	fields := test_send_fields("CUSTOM", fmt.bprint(text[:], length))
	stream, error := connection_open(&p.c, fields[:], false)
	assert(error == nil)
	p.stream = stream
	p.tape = new(Test_Send_Tape, rt.heap_allocator())
	test_send_output(t, &p.c, p.tape)
	p.octets = make([]u8, length, rt.heap_allocator())
	for &octet, i in p.octets do octet = u8(i * 7 + i / 251)
}

test_pieces_finish :: proc(p: ^Test_Pieces) {
	recorder_destroy(&p.recorder)
	free(p.tape, rt.heap_allocator())
	delete(p.octets, rt.heap_allocator())
}

test_pieces_chunk :: proc(p: ^Test_Pieces, octets, piece: int) -> (owned.Chunk, Data_Rest) {
	left := p.octets[:octets]
	count := 0

	for len(left) > 0 {
		n := min(piece, len(left))
		p.pieces[count] = { data = left[:n] }
		if count > 0 do p.pieces[count - 1].next = &p.pieces[count]
		left = left[n:]
		count += 1
	}

	first := p.pieces[0].data
	chunk := owned.Chunk {
		data      = first,
		storage   = first,
		release   = test_send_count_release,
		user_data = &p.releases,
	}

	return chunk, { p.pieces[0].next, octets - len(first) }
}

test_pieces_sent :: proc(p: ^Test_Pieces, sizes: []int) -> (count, octets: int, same: bool) {
	at := 0
	same = true

	for {
		frame, ok := test_send_frame(p.tape, &at)

		if !ok do return
		if frame.kind != 0 || frame.id != p.stream.stream_id do continue
		end := octets + len(frame.payload)
		same = same && string(frame.payload) == string(p.octets[octets:end])
		same = same && (frame.flags & 1 != 0) == (end == len(p.octets))
		if count < len(sizes) do sizes[count] = len(frame.payload)
		count += 1
		octets = end
	}
}

@(test)
h2_a_data_frame_carries_the_pieces_of_a_body :: proc(t: ^testing.T) {
	Case :: struct {
		piece:  int,
		window: u32,
		frames: []int,
	}
	cases := []Case {
		{4008, 1 << 20, []int{16384, 3616}},
		{5000, 1 << 20, []int{16384, 3616}},
		{16384, 1 << 20, []int{16384, 3616}},
		{4008, 9000, []int{9000, 9000, 2000}},
		{4008, 4008, []int{4008, 4008, 4008, 4008, 3968}},
		{4008, 4007, []int{4007, 4007, 4007, 4007, 3972}},
	}

	for c in cases {
		p: Test_Pieces
		w := c.window
		test_pieces_start(t, &p, []u8{0, 4, u8(w >> 24), u8(w >> 16), u8(w >> 8), u8(w)}, 20_000)
		defer test_pieces_finish(&p)
		chunk, rest := test_pieces_chunk(&p, 20_000, c.piece)
		testing.expect_value(t, connection_send_data(&p.c, p.stream, &chunk, true, { release_frees_storage = true }, rest), nil)
		held, _ := connection_send_stats(&p.c)
		testing.expect_value(t, held.retained_bytes, 20_000)
		test_send_drain(t, &p.c, p.tape, 1 << 20)

		for _ in 1 ..< len(c.frames) {
			testing.expect_value(t, p.releases, 0 if int(w) < 20_000 else 1)
			if int(w) < 20_000 do test_send_grant(t, &p.c, p.tape, p.stream.stream_id, w)
		}

		sizes: [8]int
		count, octets, same := test_pieces_sent(&p, sizes[:])
		testing.expectf(t, slice.equal(sizes[:count], c.frames), "%d, %d: frames %v", c.piece, w, sizes[:count])
		testing.expectf(t, octets == 20_000 && same, "%d, %d: %d octets, same %v", c.piece, w, octets, same)
		testing.expect_value(t, p.releases, 1)
		held, _ = connection_send_stats(&p.c)
		testing.expect_value(t, held.retained_bytes, 0)
		assert(connection_destroy(&p.c) == nil)
		testing.expect_value(t, p.releases, 1)
	}
}

@(test)
h2_a_reset_body_in_pieces_is_released_after_its_last_frame :: proc(t: ^testing.T) {
	for written in ([3]int{0, 5, 6000}) {
		p: Test_Pieces
		test_pieces_start(t, &p, []u8{0, 4, 0, 0, 0x27, 0x10}, 20_000)
		defer test_pieces_finish(&p)
		chunk, rest := test_pieces_chunk(&p, 20_000, 4008)
		assert(connection_send_data(&p.c, p.stream, &chunk, true, { release_frees_storage = true }, rest) == nil)
		assert(connection_flush(&p.c, 1 << 20).error == nil)
		output, _ := connection_stream_output(&p.c, p.stream)
		testing.expect(t, output.frames == 1 && output.chunks == 1, "part of the body is in a frame")

		for left := written; left > 0; {
			view, front := connection_output_front(&p.c)
			assert(front)
			n := min(left, len(view.bytes))
			p.tape.n += copy(p.tape.bytes[p.tape.n:], view.bytes[:n])
			assert(connection_output_advance(&p.c, view.token, n) == nil)
			left -= n
		}

		assert(connection_reset(&p.c, p.stream, .Cancel) == nil)
		for _ in 0 ..< 4 do assert(connection_flush(&p.c, 1 << 20).error == nil)
		testing.expectf(t, p.releases == 0, "after %d octets the body of an unwritten frame was released", written)

		for _ in 0 ..< 16 {
			assert(connection_flush(&p.c, 1 << 20).error == nil)
			assert(connection_lifecycle(&p.c, 64).error == nil)
			if !test_send_output(t, &p.c, p.tape) do break
		}

		testing.expect_value(t, p.releases, 1)
		count, octets, same := test_pieces_sent(&p, nil)
		testing.expectf(t, count == 1 && octets == 10_000 && same, "%d frames, %d octets, same %v", count, octets, same)
		assert(connection_destroy(&p.c) == nil)
		testing.expect_value(t, p.releases, 1)
	}
}

@(test)
h2_a_body_in_pieces_waits_alone_and_within_the_retained_octets :: proc(t: ^testing.T) {
	p: Test_Pieces
	test_pieces_start(t, &p, TEST_SEND_WIDE, 20_000, 8000)
	defer test_pieces_finish(&p)
	backing := Chunk_Backing{ release_frees_storage = true }
	chunk, rest := test_pieces_chunk(&p, 8001, 4008)
	testing.expect_value(t, connection_send_data(&p.c, p.stream, &chunk, false, backing, rest), HTTP2_Error.Limit_Exceeded)
	none := owned.Chunk{ release = test_send_count_release, user_data = &p.releases, data = p.octets[:0], storage = p.octets[:0] }

	for wrong in ([3]Data_Rest{{ rest.piece, 0 }, { nil, 100 }, { rest.piece, -1 }}) {
		testing.expect_value(t, connection_send_data(&p.c, p.stream, &chunk, false, backing, wrong), HTTP2_Error.Invalid_Input)
	}

	testing.expect_value(t, connection_send_data(&p.c, p.stream, &none, false, backing, rest), HTTP2_Error.Invalid_Input)
	plain, allocated := owned_send_fixture(10)
	assert(allocated)
	copy(plain.data, p.octets[:10])
	assert(connection_send_data(&p.c, p.stream, &plain, false) == nil)
	chunk, rest = test_pieces_chunk(&p, 5000, 4008)
	testing.expect_value(t, connection_send_data(&p.c, p.stream, &chunk, false, backing, rest), HTTP2_Error.Invalid_State)
	testing.expect_value(t, p.releases, 0)
	test_send_drain(t, &p.c, p.tape, 1 << 20)
	p.octets = p.octets[10:]
	chunk, rest = test_pieces_chunk(&p, 5000, 4008)
	testing.expect_value(t, connection_send_data(&p.c, p.stream, &chunk, false, backing, rest), nil)
	behind, made := owned_send_fixture(2990)
	assert(made)
	copy(behind.data, p.octets[5000:][:2990])
	testing.expect_value(t, connection_send_data(&p.c, p.stream, &behind, false), nil)
	p.octets = (raw_data(p.octets)[-10:])[:20_000]
	test_send_drain(t, &p.c, p.tape, 1 << 20)
	count, octets, same := test_pieces_sent(&p, nil)
	testing.expectf(t, count == 3 && octets == 8000 && same, "%d frames, %d octets, same %v", count, octets, same)
	testing.expect_value(t, p.releases, 1)
	assert(connection_destroy(&p.c) == nil)
}

@(test)
h2_data_frames_hold_only_their_own_stream_chunk :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.control_frames, limits.body_chunks, limits.retained_body_bytes = 8, 4, 1024
	limits.data_frame_min_bytes = 1
	config.limits = limits
	c: Connection
	assert(connection_init(&c, config, {}, allocator) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client, []u8{0, 4, 0, 0, 0, 4})
	short, long := test_send_fields("CUSTOM", "4"), test_send_fields("CUSTOM", "8")
	first, first_error := connection_open(&c, short[:], false)
	assert(first_error == nil)
	second, second_error := connection_open(&c, long[:], false)
	assert(second_error == nil)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_send_output(t, &c, tape)

	buffer := make([]u8, 8, rt.heap_allocator())
	defer delete(buffer, rt.heap_allocator())
	copy(buffer, "01234567")
	releases := 0
	whole, prefix := buffer[:], buffer[:4]
	long_chunk, long_made := owned.take_custom(&whole, 8, test_send_count_release, &releases)
	assert(long_made == nil)
	assert(connection_send_data(&c, second, &long_chunk, true) == nil)
	assert(connection_flush(&c, 1 << 20).error == nil)
	short_chunk, short_made := owned.take_custom(&prefix, 4, test_send_count_release, &releases)
	assert(short_made == nil)
	assert(connection_send_data(&c, first, &short_chunk, true) == nil)
	assert(connection_flush(&c, 1 << 20).error == nil)
	testing.expect_value(t, releases, 0)

	assert(connection_reset(&c, second, .Cancel) == nil)
	for _ in 0 ..< 16 {
		flushed := connection_flush(&c, 1 << 20)
		assert(flushed.error == nil)
		life := connection_lifecycle(&c, 64)
		assert(life.error == nil)
		if !test_send_output(t, &c, tape) && flushed.status != .Yield && life.status != .Yield {
			break
		}
	}
	testing.expect_value(t, releases, 2)
	at := 0
	sent: [2]string
	for {
		frame, ok := test_send_frame(tape, &at)
		if !ok {
			break
		}
		if frame.kind == 0 && len(frame.payload) > 0 {
			sent[0 if frame.id == first.stream_id else 1] = string(frame.payload)
		}
	}
	testing.expect_value(t, sent[0], "0123")
	testing.expect_value(t, sent[1], "0123")
	assert(connection_destroy(&c) == nil)
	testing.expect_value(t, releases, 2)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

test_send_dribble_start :: proc(
	t: ^testing.T,
	c: ^Connection,
	recorder: ^Event_Recorder,
	body: int,
	min: int = 0,
) -> Stream_Handle {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.retained_body_bytes = 1 << 20
	limits.data_frame_min_bytes = min
	config.limits = limits
	assert(connection_init(c, config, {}, rt.heap_allocator()) == nil)
	recorder_attach(c, recorder)
	test_send_start(t, c, .Client, []u8{0, 4, 0, 0, 0, 0})
	length: [16]u8
	fields := test_send_fields("CUSTOM", fmt.bprint(length[:], body))
	stream, error := connection_open(c, fields[:], false)
	assert(error == nil)
	source, allocation := owned_send_fixture(body)
	assert(allocation)
	assert(connection_send_data(c, stream, &source, true) == nil)
	return stream
}

test_send_grant :: proc(t: ^testing.T, c: ^Connection, tape: ^Test_Send_Tape, id: u32, increment: u32, count: int = 1) {
	for _ in 0 ..< count {
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 8, 0, id, []u8{u8(increment >> 24), u8(increment >> 16), u8(increment >> 8), u8(increment)})
		capture: Test_Receive_Capture
		assert(test_receive_drive(t, c, &capture, wire.bytes[:wire.n]).error == nil)
		test_send_drain(t, c, tape, 1 << 20)
	}
}

@(test)
h2_data_frames_wait_for_a_window_of_the_minimum_size :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_send_dribble_start(t, &c, &recorder, 1500)
	defer assert(connection_destroy(&c) == nil)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_send_drain(t, &c, tape, 1 << 20)

	test_send_grant(t, &c, tape, stream.stream_id, 1, 100)
	sizes: [8]int
	testing.expect_value(t, test_send_data_sizes(tape, stream.stream_id, sizes[:]), 0)
	output, _ := connection_stream_output(&c, stream)
	testing.expect_value(t, output.data_sent, 0)
	testing.expect_value(t, output.connection_data_sent, 0)

	test_send_grant(t, &c, tape, stream.stream_id, 924)
	testing.expect_value(t, test_send_data_sizes(tape, stream.stream_id, sizes[:]), 1)
	testing.expect_value(t, sizes[0], 1024)

	test_send_grant(t, &c, tape, stream.stream_id, 1, 100)
	testing.expect_value(t, test_send_data_sizes(tape, stream.stream_id, sizes[:]), 1)
	test_send_grant(t, &c, tape, stream.stream_id, 376)
	count := test_send_data_sizes(tape, stream.stream_id, sizes[:])
	testing.expectf(t, count == 2 && sizes[1] == 476, "DATA frames: %v", sizes[:count])
	ended := false
	at := 0
	for frame in test_send_frame(tape, &at) {
		if frame.kind == 0 && frame.id == stream.stream_id && frame.flags & FLAG_END_STREAM != 0 {
			ended = len(frame.payload) == 476
		}
	}
	testing.expect(t, ended, "the tail carried END_STREAM")
	output, _ = connection_stream_output(&c, stream)
	testing.expect_value(t, output.data_sent, 1500)
	testing.expect_value(t, output.connection_data_sent, 1500)
}

@(test)
h2_data_frames_below_the_minimum_carry_a_short_body_or_follow_the_setting :: proc(t: ^testing.T) {
	sizes: [8]int
	{
		c: Connection
		recorder: Event_Recorder
		defer recorder_destroy(&recorder)
		stream := test_send_dribble_start(t, &c, &recorder, 10)
		tape := new(Test_Send_Tape, rt.heap_allocator())
		test_send_drain(t, &c, tape, 1 << 20)
		test_send_grant(t, &c, tape, stream.stream_id, 9)
		testing.expect_value(t, test_send_data_sizes(tape, stream.stream_id, sizes[:]), 0)
		test_send_grant(t, &c, tape, stream.stream_id, 1)
		count := test_send_data_sizes(tape, stream.stream_id, sizes[:])
		testing.expectf(t, count == 1 && sizes[0] == 10, "DATA frames: %v", sizes[:count])
		free(tape, rt.heap_allocator())
		assert(connection_destroy(&c) == nil)
	}
	{
		c: Connection
		recorder_2: Event_Recorder
		defer recorder_destroy(&recorder_2)
		stream := test_send_dribble_start(t, &c, &recorder_2, 1500, 1)
		tape := new(Test_Send_Tape, rt.heap_allocator())
		test_send_drain(t, &c, tape, 1 << 20)
		test_send_grant(t, &c, tape, stream.stream_id, 1, 3)
		count := test_send_data_sizes(tape, stream.stream_id, sizes[:])
		testing.expectf(t, count == 3 && sizes[0] == 1 && sizes[2] == 1, "DATA frames: %v", sizes[:count])
		free(tape, rt.heap_allocator())
		assert(connection_destroy(&c) == nil)
	}
}

test_receive_config :: proc(role: Role) -> Config {
	config := connection_fixture_config(role)
	limits, _ := config.limits.?
	limits.header_block_bytes, limits.header_list_bytes, limits.header_fields = 512, 512, 8
	limits.control_frames = 1
	config.limits = limits

	return config
}

test_send_fields :: proc(method: string = "CUSTOM", length: string = "0") -> [5]hpack.Field {
	return {
		{":method", method, false},
		{":scheme", "https", false},
		{":authority", "example.test", true},
		{":path", "/", false},
		{"content-length", length, false},
	}
}

test_send_start :: proc(t: ^testing.T, c: ^Connection, role: Role, settings: []u8 = nil) {
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, role, settings)
	result := test_receive_drive(t, c, &capture, wire.bytes[:wire.n])
	assert(result.error == nil && capture.ready == 1)
}

@(test)
h2_send_engine :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client)
	method := [8]u8{'O', 'R', 'I', 'G', 'I', 'N', 'A', 'L'}
	fields := test_send_fields(string(method[:]))
	stream, error := connection_open(&c, fields[:], true, {use_huffman = false, indexing = .Without})
	testing.expect(t, error == nil && stream.stream_id == 1)

	for &b in method {
		b = 'X'
	}

	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	at := 0
	frame, ok := test_send_frame(&tape, &at)
	testing.expect(t, ok && frame.kind == 1 && frame.flags == 5 && frame.id == 1 && at == tape.n)
	testing.expect(t, bytes.contains(frame.payload, transmute([]u8)string("ORIGINAL")))
	testing.expect(t, !bytes.contains(frame.payload, transmute([]u8)string("XXXXXXXX")))
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 5, 1, []u8{0x88, 0x0f, 0x0d, 1, '0'})
	capture: Test_Receive_Capture
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(
		t,
		result.error == nil && capture.headers == 1 && capture.ends == 1 && capture.terminals == 0,
	)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_send_rejection :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	fields := test_send_fields()
	_, error := connection_open(&c, fields[:], true)
	testing.expect(t, error != nil)
	stats, _ := stream_map_stats(&c._state._streams)
	testing.expect_value(t, stats.last_local_id, u32(0))
	test_send_start(t, &c, .Client)
	invalid := fields
	invalid[4].name = "Content-Length"
	_, error = connection_open(&c, invalid[:], true)
	testing.expect(t, error != nil)
	first, accepted := connection_open(&c, fields[:], true)
	testing.expect(t, accepted == nil && first.stream_id == 1)
	_, error = connection_open(&c, fields[:], true)
	testing.expect(t, error != nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	second, accepted2 := connection_open(&c, fields[:], true)
	testing.expect(t, accepted2 == nil && second.stream_id == 3)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_send_oversized_section_is_not_a_full_queue :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client, []u8{0, 6, 0, 0, 0, 200})
	fields := test_send_fields()
	_, oversized := connection_open(&c, fields[:], true)
	testing.expect_value(t, oversized, Error(HTTP2_Error.Header_Section_Oversized))

	stream, opened := connection_open(&c, fields[:4], false)
	assert(opened == nil)
	_, full := connection_open(&c, fields[:4], false)
	testing.expect_value(t, full, Error(HTTP2_Error.Limit_Exceeded))
	value: [200]u8
	for &b in value {
		b = 'v'
	}
	large := [1]hpack.Field{{"x-trailer", string(value[:]), false}}
	small := [1]hpack.Field{{"x-trailer", "v", false}}
	testing.expect_value(t, connection_send_trailers(&c, stream, large[:]), Error(HTTP2_Error.Header_Section_Oversized))
	testing.expect_value(t, connection_send_trailers(&c, stream, small[:]), Error(HTTP2_Error.Limit_Exceeded))
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	testing.expect_value(t, connection_send_trailers(&c, stream, large[:]), Error(HTTP2_Error.Header_Section_Oversized))
	testing.expect_value(t, connection_send_trailers(&c, stream, small[:]), nil)
	assert(connection_destroy(&c) == nil)

	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.header_block_bytes = 64
	config.limits = limits
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	recorder_2: Event_Recorder
	recorder_attach(&c, &recorder_2)
	defer recorder_destroy(&recorder_2)
	test_send_start(t, &c, .Client)
	padded := [5]hpack.Field{fields[0], fields[1], fields[2], fields[3], {"x-value", string(value[:100]), false}}
	_, encoded := connection_open(&c, padded[:], true, {use_huffman = false, indexing = .Without})
	testing.expect_value(t, encoded, Error(HTTP2_Error.Header_Section_Oversized))
	stats, _ := stream_map_stats(&c._state._streams)
	testing.expect_value(t, stats.last_local_id, u32(0))
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_send_aggregate_body :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	config := test_receive_config(.Client)
	c: Connection
	assert(connection_init(&c, config, {}, allocator) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client)
	fields := test_send_fields("CUSTOM", "3")
	first, error := connection_open(&c, fields[:], false)
	assert(error == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	second, error2 := connection_open(&c, fields[:], false)
	assert(error2 == nil)
	test_send_output(t, &c, &tape)
	one, allocation := owned.allocate(80, allocator)
	assert(allocation == nil)
	one.data = one.data[:3]
	copy(one.data, []u8{'a', 'b', 'c'})
	two, allocation2 := owned.allocate(80, allocator)
	assert(allocation2 == nil)
	two.data = two.data[:3]
	copy(two.data, []u8{'d', 'e', 'f'})
	assert(connection_send_data(&c, first, &one, true) == nil)
	testing.expect(t, one.storage == nil && one.allocator.procedure == nil)
	before := raw_data(two.storage)
	denied := connection_send_data(&c, second, &two, true)
	testing.expect(t, denied != nil && raw_data(two.storage) == before && len(two.storage) == 80)
	retained, valid := connection_send_stats(&c)
	testing.expect(
		t,
		valid && retained.retained_chunks == 1 && retained.retained_bytes == 80 && retained.byte_limit == 128,
	)
	owned.destroy(&two)
	test_send_drain(t, &c, &tape)
	retained, valid = connection_send_stats(&c)
	testing.expect(t, valid && retained.retained_chunks == 0 && retained.retained_bytes == 0)
	retry, allocation3 := owned.copy_bounded([]u8{'d', 'e', 'f'}, 3, allocator)
	assert(allocation3 == nil)
	assert(connection_send_data(&c, second, &retry, true) == nil)
	test_send_drain(t, &c, &tape)
	testing.expect_value(t, test_send_data_bytes(&tape, first.stream_id), 3)
	testing.expect_value(t, test_send_data_bytes(&tape, second.stream_id), 3)
	assert(connection_destroy(&c) == nil)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_send_physical_callback :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	root, error := budget.create_root({bytes = 4_000_000, streams = 1}, allocator)
	assert(error == .None)
	config := test_receive_config(.Client)
	config.scope = root
	c := new(Connection, allocator)
	assert(connection_init(c, config, {}, allocator) == nil)
	recorder: Event_Recorder
	recorder_attach(c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, c, .Client)
	fields := test_send_fields("CUSTOM", "3")
	stream, opened := connection_open(c, fields[:], false)
	assert(opened == nil)
	tape: Test_Send_Tape
	test_send_output(t, c, &tape)
	storage := make([]u8, 80, allocator)
	copy(storage, []u8{'a', 'b', 'c'})
	probe := Test_Send_Reentry {
		c         = c,
		allocator = allocator,
		scope     = root,
	}

	source, created := owned.take_custom(&storage, 3, test_send_release_connection, &probe)
	assert(created == nil)
	assert(connection_send_data(c, stream, &source, true, {release_frees_storage = true}) == nil)
	result := connection_flush(c, 128)
	testing.expect(t, result.error == nil && probe.c != nil && probe.calls == 0)
	for probe.c != nil {
		view, borrowed := connection_output_front(c)
		if !testing.expect(t, borrowed, "the DATA frame is queued") {
			break
		}
		assert(connection_output_advance(c, view.token, len(view.bytes)) == nil)
	}
	testing.expect(t, probe.c == nil && probe.calls == 1)
	testing.expect(t, probe.inside_streams == 1 && probe.inside_bytes == 80)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_send_server_sequences :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Server), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Server)
	wire: Test_Receive_Wire
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 5, 1, block[:n])
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error == nil && capture.headers == 1)
	stream, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	info := [1]hpack.Field{{":status", "103", false}}
	final := [2]hpack.Field{{":status", "200", false}, {"content-length", "3", false}}
	trailer := [1]hpack.Field{{"x-finish", "yes", true}}
	tape: Test_Send_Tape
	assert(connection_send_headers(&c, stream, info[:], false) == nil)
	test_send_output(t, &c, &tape)
	assert(connection_send_headers(&c, stream, final[:], false) == nil)
	test_send_output(t, &c, &tape)
	source, allocation := owned.copy_bounded([]u8{'a', 'b', 'c'}, 3, rt.heap_allocator())
	assert(allocation == nil)
	assert(connection_send_data(&c, stream, &source, false) == nil)
	testing.expect(t, connection_send_trailers(&c, stream, trailer[:]) != nil)
	test_send_drain(t, &c, &tape)
	assert(connection_send_trailers(&c, stream, trailer[:]) == nil)
	test_send_output(t, &c, &tape)
	at := 0
	headers, ends := 0, 0

	for {
		frame, pending := test_send_frame(&tape, &at)

		if !pending {
			break
		}

		if frame.kind == 1 {
			headers += 1
		}

		if frame.flags & 1 != 0 {
			ends += 1; testing.expect(t, frame.kind == 1)
		}
	}

	testing.expect(t, headers == 3 && ends == 1 && test_send_data_bytes(&tape, 1) == 3)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_send_reset_retention :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	root, error := budget.create_root({bytes = 4_000_000, streams = 1}, allocator)
	assert(error == .None)
	config := test_receive_config(.Client)
	config.scope = root
	c: Connection
	assert(connection_init(&c, config, {}, allocator) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client)
	fields := test_send_fields("CUSTOM", "3")
	stream, opened := connection_open(&c, fields[:], false)
	assert(opened == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	source, allocated := owned.allocate(80, allocator)
	assert(allocated == nil)
	source.data = source.data[:3]
	assert(connection_send_data(&c, stream, &source, true) == nil)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 3, 0, 1, []u8{0, 0, 0, 8})
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error == nil && capture.resets == 1)
	held, _ := budget.snapshot(root)
	testing.expect_value(t, held.used.streams, u64(1))
	send, ok := connection_send_stats(&c)
	testing.expect(t, ok && send.retained_bytes == 80)
	flushed := connection_flush(&c, 1)
	testing.expect(t, flushed.error == nil)
	held, _ = budget.snapshot(root)
	testing.expect_value(t, held.used.streams, u64(0))
	send, ok = connection_send_stats(&c)
	testing.expect(t, ok && send.retained_bytes == 0 && send.retained_chunks == 0)
	test_send_output(t, &c, &tape)
	testing.expect_value(t, test_send_data_bytes(&tape, 1), 0)
	assert(connection_destroy(&c) == nil)
	held, _ = budget.snapshot(root)
	testing.expect_value(t, held.used, budget.Usage{})
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_send_goaway_cutoff :: proc(t: ^testing.T) {
	for cutoff in ([]u8{0, 1}) {
		c: Connection
		assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
		recorder: Event_Recorder
		recorder_attach(&c, &recorder)
		defer recorder_destroy(&recorder)
		test_send_start(t, &c, .Client)
		fields := test_send_fields("CUSTOM", "3")
		stream, opened := connection_open(&c, fields[:], false)
		assert(opened == nil)
		tape: Test_Send_Tape
		test_send_output(t, &c, &tape)
		queued, allocation := owned.copy_bounded([]u8{'a', 'b', 'c'}, 3, rt.heap_allocator())
		assert(allocation == nil)
		assert(connection_send_data(&c, stream, &queued, false) == nil)
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 7, 0, 0, []u8{0, 0, 0, cutoff, 0, 0, 0, 0})
		capture: Test_Receive_Capture
		received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		assert(received.error == nil && capture.goaways == 1 && capture.last_cutoff == u32(cutoff))
		ending, empty := owned.allocate(0, rt.heap_allocator())
		assert(empty == nil)
		denied := connection_send_data(&c, stream, &ending, true)

		if cutoff == 0 {
			testing.expect(t, denied == HTTP2_Error.Closed && owned.valid(&ending))
		} else {
			testing.expect(t, denied == nil && !owned.valid(&ending))
		}

		owned.destroy(&ending)
		trailers := [1]hpack.Field{{"x-finish", "yes", true}}

		if cutoff == 0 {
			testing.expect_value(t, connection_send_trailers(&c, stream, trailers[:]), HTTP2_Error.Closed)
		}

		test_send_drain(t, &c, &tape)
		testing.expect_value(t, test_send_data_bytes(&tape, stream.stream_id), 0 if cutoff == 0 else 3)
		retained, ok := connection_send_stats(&c)
		testing.expect(t, ok && retained.retained_bytes == 0 && retained.retained_chunks == 0)
		assert(connection_destroy(&c) == nil)
	}

	c: Connection
	assert(connection_init(&c, test_receive_config(.Server), {}, rt.heap_allocator()) == nil)
	recorder_2: Event_Recorder
	recorder_attach(&c, &recorder_2)
	defer recorder_destroy(&recorder_2)
	test_send_start(t, &c, .Server)
	wire: Test_Receive_Wire
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 5, 1, block[:n])
	test_receive_frame(&wire, 7, 0, 0, []u8{0, 0, 0, 0, 0, 0, 0, 0})
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error == nil && capture.headers == 1 && capture.goaways == 1)
	stream, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	response := [2]hpack.Field{{":status", "200", false}, {"content-length", "0", false}}
	testing.expect_value(t, connection_send_headers(&c, stream, response[:], true), nil)
	assert(connection_destroy(&c) == nil)
}

@(test)
send_empty_final_counts_as_pending_output :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client, []u8{0, 4, 0, 0, 0, 1})
	fields := test_send_fields("CUSTOM", "0")
	stream, error := connection_open(&c, fields[:], false)
	assert(error == nil)
	tape: Test_Send_Tape
	test_send_drain(t, &c, &tape)
	pending, ok := connection_stream_output_pending(&c, stream)
	testing.expect(t, ok && !pending, "nothing queued after the head left")
	source, allocation := owned_send_fixture(0)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	pending, ok = connection_stream_output_pending(&c, stream)
	testing.expect(t, ok && pending, "the END_STREAM marker is pending before a flush")
	test_send_drain(t, &c, &tape)
	pending, ok = connection_stream_output_pending(&c, stream)
	testing.expect(t, ok && !pending, "nothing pending once the END_STREAM left")
	assert(connection_destroy(&c) == nil)
}

test_control_start :: proc(
	t: ^testing.T,
	c: ^Connection,
	recorder: ^Event_Recorder,
	role: Role,
	config: Config,
) {
	assert(connection_init(c, config, {}, rt.heap_allocator()) == nil)
	recorder_attach(c, recorder)
	test_send_start(t, c, role)
	test_local_ack(t, c)
}

@(test)
h2_local_settings :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_control_start(t, &c, &recorder, .Client, test_receive_config(.Client))
	entries := [3]Setting{{.Header_Table_Size, 0}, {Setting_ID(65000), 0xdeadbeef}, {.Header_Table_Size, 128}}
	first, error := connection_submit_settings(&c, entries[:])
	assert(error == nil)

	for &entry in entries {
		entry.value = 0
	}

	observed, observation := connection_barrier_observed(&c, first)
	testing.expect(t, observation == nil && !observed)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	at := 0
	frame, ok := test_send_frame(&tape, &at)
	assert(ok)
	expected := [18]u8{0, 1, 0, 0, 0, 0, 0xfd, 0xe8, 0xde, 0xad, 0xbe, 0xef, 0, 1, 0, 0, 0, 128}
	testing.expect(t, frame.kind == 4 && frame.flags == 0 && frame.id == 0 && len(frame.payload) == 18 && at == tape.n)

	for b, i in frame.payload {
		testing.expect_value(t, b, expected[i])
	}

	second_entries := [1]Setting{{.Header_Table_Size, 64}}
	second, error2 := connection_submit_settings(&c, second_entries[:])
	assert(error2 == nil)
	test_send_output(t, &c, &tape)
	before, _ := connection_control_stats(&c)
	_, full := connection_submit_settings(&c, nil)
	testing.expect(t, full != nil)
	after, _ := connection_control_stats(&c)
	testing.expect(t, before.last_issued == after.last_issued && after.settings_pending == 2)
	test_local_ack(t, &c)
	after, _ = connection_control_stats(&c)
	testing.expect(
		t,
		after.settings_pending == 1 &&
		after.acknowledged.header_table_size == 128 &&
		after.advertised.header_table_size == 64,
	)
	observed, observation = connection_barrier_observed(&c, first)
	testing.expect(t, observation == nil && observed)
	observed, observation = connection_barrier_observed(&c, second)
	testing.expect(t, observation == nil && !observed)
	test_local_ack(t, &c)
	after, _ = connection_control_stats(&c)
	testing.expect(t, after.settings_pending == 0 && after.acknowledged.header_table_size == 64)
	observed, observation = connection_barrier_observed(&c, second)
	testing.expect(t, observation == nil && observed)
	checkpoint, seen := connection_peer_checkpoint(&c)
	testing.expect(t, seen && checkpoint.generation == second.generation)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_local_settings_rejection :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_control_start(t, &c, &recorder, .Server, test_receive_config(.Server))
	before, _ := connection_control_stats(&c)

	for entry in ([]Setting {
			{.Enable_Push, 1},
			{.Max_Frame_Size, 32768},
			{.Header_Table_Size, 8192},
			{.Initial_Window_Size, 0x80000000},
		}) {
		values := [1]Setting{entry}
		_, error := connection_submit_settings(&c, values[:])
		testing.expect(t, error != nil)
		after, _ := connection_control_stats(&c)
		testing.expect(t, after.last_issued == before.last_issued && after.settings_pending == 0)
		_, wire := connection_output_front(&c)
		testing.expect(t, !wire)
	}

	valid := [4]Setting {
		{.Enable_Push, 0},
		{.Initial_Window_Size, 0},
		{.Max_Concurrent_Streams, 0},
		{.Max_Header_List_Size, 0},
	}

	_, accepted := connection_submit_settings(&c, valid[:])
	assert(accepted == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	test_local_ack(t, &c)
	after, _ := connection_control_stats(&c)
	testing.expect(t, after.acknowledged.initial_window_size == 0 && after.settings_pending == 0)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_local_settings_hpack :: proc(t: ^testing.T) {
	for mode in ([]u8{0, 1, 2}) {
		config := test_receive_config(.Server)
		limits, _ := config.limits.?
		limits.streams = 4
		config.limits = limits
		config.initial_stream_capacity = 4
		c: Connection
		recorder: Event_Recorder
		defer recorder_destroy(&recorder)
		test_control_start(t, &c, &recorder, .Server, config)
		values := [2]Setting{{.Header_Table_Size, 0}, {.Header_Table_Size, 128}}
		_, submitted := connection_submit_settings(&c, values[:])
		assert(submitted == nil)
		tape: Test_Send_Tape
		test_send_output(t, &c, &tape)
		block: [128]u8
		n := test_receive_request(block[:], '0')
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 1, 5, 1, block[:n])
		capture: Test_Receive_Capture
		old := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		assert(old.error == nil && capture.headers == 1)
		test_local_ack(t, &c)
		wire = {}
		at := 0

		if mode == 1 {
			block[0] = 0x3f
			block[1] = 0x61
			at = 2
		}

		if mode == 2 {
			block[0] = 0x20
			at = 1
		}
		n = test_receive_request(block[at:], '0')
		test_receive_frame(&wire, 1, 5, 3, block[:at + n])
		capture = {}
		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])

		if mode == 2 {
			testing.expect(t, result.error == nil && capture.headers == 1)
		} else {
			testing.expect(
				t,
				result.scope == .Connection && result.error == Error_Code.Compression_Error && capture.terminals == 1,
			)
		}

		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_local_settings_frame_policy :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.frame_payload_bytes = 32768
	config.limits = limits
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_control_start(t, &c, &recorder, .Server, config)
	reduced := [1]Setting{{.Max_Frame_Size, 16384}}
	_, submitted := connection_submit_settings(&c, reduced[:])
	assert(submitted == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	large := make([]u8, 20009, rt.heap_allocator())
	defer delete(large, rt.heap_allocator())
	large[1] = 0x4e
	large[2] = 0x20
	large[3] = 0xfe
	capture: Test_Receive_Capture
	old := test_receive_drive(t, &c, &capture, large, 64)
	testing.expect(t, old.error == nil && capture.terminals == 0)
	test_local_ack(t, &c)
	capture = {}
	now := test_receive_drive(t, &c, &capture, large, 64)
	testing.expect(t, now.scope == .Connection && now.error == Error_Code.Frame_Size_Error && capture.terminals == 1)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_local_settings_split_credit :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_control_start(t, &c, &recorder, .Server, test_receive_config(.Server))
	wire: Test_Receive_Wire
	block: [128]u8
	n := test_receive_request(block[:])
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	test_receive_frame(&wire, 0, 0, 1, []u8{'a', 'b', 'c'})
	capture := Test_Receive_Capture {
		hold_data = true,
	}

	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error == nil && capture.data == 1)
	values := [1]Setting{{.Initial_Window_Size, 0}}
	barrier, submitted := connection_submit_settings(&c, values[:])
	assert(submitted == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	batch := control_credit_threshold(control_connection_window(c._state))
	c._state._inbound._receive_held = batch - 3
	assert(connection_read_advance(&c, capture.data_stream, 3) == nil)
	held: Output_View
	has_held := false

	for _ in 0 ..< 128 {
		result := connection_feed(&c, nil, 1)
		assert(result.error == nil)
		view, ready := connection_output_front(&c)

		if ready {
			held = view
			has_held = true
			break
		}
	}

	assert(has_held && len(held.bytes) == 13 && held.bytes[3] == 8 && held.bytes[8] == 0)
	saved: [13]u8
	copy(saved[:], held.bytes)
	ack: Test_Receive_Wire
	test_receive_frame(&ack, 4, 1, 0, nil)
	at := 0
	applied := false

	for _ in 0 ..< 512 {
		result := connection_feed(&c, ack.bytes[at:ack.n], 1)
		assert(result.error == nil)
		at += result.consumed
		state, _ := connection_control_stats(&c)

		if at == ack.n && state.settings_pending == 0 {
			applied = true
			break
		}
	}

	testing.expect(t, applied)
	current, borrowed := connection_output_front(&c)
	testing.expect(t, borrowed && current.token == held.token)

	for b, i in current.bytes {
		testing.expect_value(t, b, saved[i])
	}

	handle, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	testing.expect_value(t, connection_runtime(c._state, handle.slot)._receive_window, i64(-3))
	observed, checked := connection_barrier_observed(&c, barrier)
	testing.expect(t, checked == nil && observed)
	tape.n += copy(tape.bytes[tape.n:], held.bytes)
	assert(connection_output_advance(&c, held.token, len(held.bytes)) == nil)
	more: Test_Receive_Capture
	finished := test_receive_drive(t, &c, &more, nil)
	assert(finished.error == nil)
	tape.n += copy(tape.bytes[tape.n:], more.output[:more.output_n])
	credits: Test_Receive_Capture
	credits.output_n = copy(credits.output[:], tape.bytes[:tape.n])
	testing.expect_value(t, test_receive_window_total(&credits, .Server, 0), u64(batch))
	testing.expect_value(t, test_receive_window_total(&credits, .Server, 1), u64(3))
	testing.expect_value(t, connection_runtime(c._state, handle.slot)._receive_window, i64(0))
	testing.expect(t, connection_read_advance(&c, capture.data_stream, 1) != nil)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_local_settings_concurrency :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.streams = 4
	config.limits = limits
	config.initial_stream_capacity = 4
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_control_start(t, &c, &recorder, .Server, config)
	values := [1]Setting{{.Max_Concurrent_Streams, 1}}
	_, submitted := connection_submit_settings(&c, values[:])
	assert(submitted == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 5, 1, block[:n])
	test_receive_frame(&wire, 1, 5, 3, block[:n])
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error == nil && capture.headers == 2 && capture.resets == 0)
	test_local_ack(t, &c)
	wire = {}
	test_receive_frame(&wire, 1, 5, 5, block[:n])
	capture = {}
	received = test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(
		t,
		received.error == nil &&
		capture.headers == 0 &&
		capture.resets == 0 &&
		test_rst_code(&capture, 5) == int(Error_Code.Refused_Stream),
	)
	stats, _ := stream_map_stats(&c._state._streams)
	testing.expect(t, stats.active == 2 && stats.last_remote_id == 5)
	response := [2]hpack.Field{{":status", "200", false}, {"content-length", "0", false}}

	for id in ([]u32{1, 3}) {
		handle, found := stream_map_find(&c._state._streams, id)
		assert(found)
		assert(connection_send_headers(&c, handle, response[:], true) == nil)
		test_send_output(t, &c, &tape)
	}

	wire = {}
	test_receive_frame(&wire, 1, 5, 7, block[:n])
	capture = {}
	received = test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(t, received.error == nil && capture.headers == 1 && capture.resets == 0)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_local_control_generation :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_control_start(t, &c, &recorder, .Client, test_receive_config(.Client))
	before, _ := connection_control_stats(&c)
	c._state._output._submission.last_issued = max(u64)
	_, ping := connection_submit_ping(&c)
	_, settings := connection_submit_settings(&c, nil)
	testing.expect(t, ping != nil && settings != nil)
	stats, _ := connection_control_stats(&c)
	testing.expect(t, stats.last_issued == max(u64) && stats.settings_pending == 0 && stats.pings_pending == 0)
	_, output := connection_output_front(&c)
	testing.expect(t, !output)
	c._state._output._submission.last_issued = before.last_issued
	c._state._output._group = max(u64)
	_, ping = connection_submit_ping(&c)
	_, settings = connection_submit_settings(&c, nil)
	testing.expect(t, ping != nil && settings != nil)
	stats, _ = connection_control_stats(&c)
	testing.expect(
		t,
		stats.last_issued == before.last_issued && stats.settings_pending == 0 && stats.pings_pending == 0,
	)
	_, output = connection_output_front(&c)
	testing.expect(t, !output)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_local_settings_preface_frame_limit :: proc(t: ^testing.T) {
	for role in Role {
		for acknowledge in ([]bool{false, true}) {
			config := test_receive_config(role)
			limits, _ := config.limits.?
			limits.frame_payload_bytes = 32768
			config.limits = limits
			c: Connection
			assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
			recorder: Event_Recorder
			recorder_attach(&c, &recorder)
			defer recorder_destroy(&recorder)
			prefix := 24 if role == .Server else 0
			wire := make([]u8, prefix + 9 + 18000, rt.heap_allocator())

			if role == .Server {
				copy(wire, transmute([]u8)string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
			}

			wire[prefix + 1] = 0x46
			wire[prefix + 2] = 0x50
			wire[prefix + 3] = 4

			for at := prefix + 9; at < len(wire); at += 6 {
				wire[at] = 0xfd
				wire[at + 1] = 0xe8
			}

			capture: Test_Receive_Capture
			received := test_receive_drive(t, &c, &capture, wire, 64)
			delete(wire, rt.heap_allocator())
			testing.expect(
				t,
				received.error == nil && capture.settings == 1 && capture.ready == 1 && capture.terminals == 0,
			)

			if acknowledge {
				test_local_ack(t, &c)
			}

			large := make([]u8, 20009, rt.heap_allocator())
			large[1] = 0x4e
			large[2] = 0x20
			large[3] = 0xfe
			capture = {}
			result := test_receive_drive(t, &c, &capture, large, 64)
			delete(large, rt.heap_allocator())

			if acknowledge {
				testing.expect(t, result.error == nil && capture.terminals == 0)
			} else {
				testing.expect(
					t,
					result.scope == .Connection &&
					result.error == Error_Code.Frame_Size_Error &&
					capture.terminals == 1,
				)
			}

			assert(connection_destroy(&c) == nil)
		}
	}
}

@(test)
h2_send_sections_over_the_peer_header_list_size_are_refused :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	defer assert(connection_destroy(&c) == nil)
	test_send_start(t, &c, .Client, []u8{0, 6, 0, 0, 0, 200, 0, 4, 0x7f, 0xff, 0xff, 0xff})
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_send_output(t, &c, tape)
	tape.n = 0

	fields := [5]hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.test", false},
		{":path", "/", false},
		{"x", "0123456789", false},
	}
	_, error := connection_open(&c, fields[:], true)
	testing.expect(t, error != nil, "a 221 octet head went out to a peer that takes 200")
	stats, _ := stream_map_stats(&c._state._streams)
	testing.expect_value(t, stats.last_local_id, u32(0))
	test_send_output(t, &c, tape)
	testing.expect_value(t, tape.n, 0)

	fields[0].value = "POST"
	stream, opened := connection_open(&c, fields[:4], false)
	testing.expect(t, opened == nil && stream.stream_id == 1, "a 179 octet head was refused")
	test_send_output(t, &c, tape)

	trailers := [2]hpack.Field{{"x-checksum", "0123456789abcdef0123456789abcdef", false}, {"x-more", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false}}
	testing.expect(t, connection_send_trailers(&c, stream, trailers[:]) != nil, "a 208 octet trailer section went out")
	testing.expect_value(t, connection_send_trailers(&c, stream, trailers[:1]), nil)
	test_send_drain(t, &c, tape)
	at := 0
	headers, ends := 0, 0
	for {
		frame, ok := test_send_frame(tape, &at)
		if !ok {
			break
		}
		if frame.kind == 1 && frame.id == 1 {
			headers += 1
			if frame.flags & 1 != 0 {
				ends += 1
			}
		}
	}
	testing.expect(t, headers == 2 && ends == 1, "the head and the trailers that fit went out")
}

@(test)
h2_send_encoder_follows_the_peer_header_table_size :: proc(t: ^testing.T) {
	Case :: struct {
		settings: []u8,
		prefix:   []u8,
	}
	cases := [2]Case {
		{[]u8{0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0x20, 0}, []u8{0x20, 0x3f, 0xe1, 0x1f}},
		{[]u8{0, 1, 0, 1, 0, 0}, nil},
	}
	for sample in cases {
		config := test_receive_config(.Client)
		limits, _ := config.limits.?
		testing.expect_value(t, limits.hpack_table_bytes, 4096)
		c: Connection
		assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
		recorder: Event_Recorder
		recorder_attach(&c, &recorder)
		defer recorder_destroy(&recorder)
		test_send_start(t, &c, .Client, sample.settings)
		tape := new(Test_Send_Tape, rt.heap_allocator())
		test_send_output(t, &c, tape)
		tape.n = 0
		fields := test_send_fields("GET")
		_, error := connection_open(&c, fields[:], true)
		assert(error == nil)
		test_send_output(t, &c, tape)
		at := 0
		frame, ok := test_send_frame(tape, &at)
		if testing.expect(t, ok && frame.kind == 1, "a HEADERS frame went out") {
			if sample.prefix != nil {
				testing.expectf(
					t,
					len(frame.payload) > len(sample.prefix) && slice.equal(frame.payload[:len(sample.prefix)], sample.prefix),
					"block starts %x",
					frame.payload[:min(len(frame.payload), 4)],
				)
			} else {
				testing.expectf(t, frame.payload[0] & 0xe0 != 0x20, "a size update was signalled: %x", frame.payload[0])
			}
		}
		testing.expect(t, c._state._encoder._table._maximum <= 4096, "the encoder grew past hpack_table_bytes")
		free(tape, rt.heap_allocator())
		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_send_body_past_its_content_length_is_refused :: proc(t: ^testing.T) {
	for split in ([2]bool{false, true}) {
		config := test_receive_config(.Client)
		limits, _ := config.limits.?
		limits.retained_body_bytes = 1 << 16
		config.limits = limits
		c: Connection
		assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
		recorder: Event_Recorder
		recorder_attach(&c, &recorder)
		defer recorder_destroy(&recorder)
		test_send_start(t, &c, .Client, TEST_SEND_WIDE)
		fields := test_send_fields("POST", "3")
		stream, error := connection_open(&c, fields[:], false)
		assert(error == nil)
		tape := new(Test_Send_Tape, rt.heap_allocator())
		test_send_output(t, &c, tape)
		if split {
			first, _ := owned_send_fixture(2)
			assert(connection_send_data(&c, stream, &first, false) == nil)
			second, _ := owned_send_fixture(2)
			refused := connection_send_data(&c, stream, &second, false)
			testing.expectf(t, refused != nil, "split: 4 octets went out under content-length 3")
			if refused != nil {
				owned.destroy(&second)
			}
		} else {
			chunk, _ := owned_send_fixture(4)
			refused := connection_send_data(&c, stream, &chunk, true)
			testing.expectf(t, refused != nil, "4 octets went out under content-length 3")
			if refused != nil {
				owned.destroy(&chunk)
			}
		}
		test_send_drain(t, &c, tape)
		sent := test_send_data_bytes(tape, stream.stream_id)
		testing.expectf(t, sent == (2 if split else 0), "split %v: %d octets of DATA", split, sent)
		free(tape, rt.heap_allocator())
		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_send_data_round_robin_across_streams :: proc(t: ^testing.T) {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.streams = 4
	limits.retained_body_bytes = 1 << 20
	limits.body_chunks = 8
	config.limits = limits
	config.initial_stream_capacity = 4
	c: Connection
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	defer assert(connection_destroy(&c) == nil)
	test_send_start(t, &c, .Client, TEST_SEND_WIDE)
	test_local_ack(t, &c)
	credit: Test_Receive_Wire
	test_receive_frame(&credit, 8, 0, 0, []u8{0, 0x10, 0, 0})
	capture: Test_Receive_Capture
	assert(test_receive_drive(t, &c, &capture, credit.bytes[:credit.n]).error == nil)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())

	streams: [4]Stream_Handle
	for i in 0 ..< 4 {
		length: [16]u8
		fields := test_send_fields("POST", fmt.bprint(length[:], 16384 * (i + 1)))
		stream, error := connection_open(&c, fields[:], false)
		assert(error == nil)
		streams[i] = stream
		test_send_output(t, &c, tape)
	}
	for i in 0 ..< 4 {
		chunk, allocated := owned_send_fixture(16384 * (i + 1))
		assert(allocated)
		assert(connection_send_data(&c, streams[i], &chunk, true) == nil)
	}

	order: [16]u32
	count := 0
	for _ in 0 ..< 1000 {
		tape.n = 0
		result := connection_flush(&c, 1)
		assert(result.error == nil)
		output := test_send_output(t, &c, tape)
		at := 0
		for {
			frame, ok := test_send_frame(tape, &at)
			if !ok {
				break
			}
			if frame.kind == 0 {
				if count < len(order) {
					order[count] = frame.id
				}
				count += 1
			}
		}
		if !output && result.status == .Ready {
			break
		}
	}
	want := []u32{1, 3, 5, 7, 3, 5, 7, 5, 7, 7}
	testing.expectf(t, count == len(want) && slice.equal(order[:len(want)], want), "DATA order: %v", order[:min(count, len(order))])
}

@(test)
h2_send_header_block_takes_what_its_fields_need :: proc(t: ^testing.T) {
	for huffman in ([]bool{false, true}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		defer mem.tracking_allocator_destroy(&track)
		a := mem.tracking_allocator(&track)
		config := connection_fixture_config(.Client)
		limits, _ := config.limits.?
		limits.header_block_bytes, limits.header_list_bytes, limits.header_fields = 16384, 65536, 8
		config.limits = limits
		c := new(Connection, a)
		defer free(c, a)
		assert(connection_init(c, config, {}, a) == nil)
		recorder: Event_Recorder
		recorder_attach(c, &recorder)
		defer recorder_destroy(&recorder)
		test_send_start(t, c, .Client)
		fields := test_send_fields()
		before := track.current_memory_allocated
		_, opened := connection_open(c, fields[:], true, {use_huffman = huffman, indexing = .Incremental})
		testing.expect_value(t, opened, nil)
		stats, _ := hpack.table_stats(&c._state._encoder._table)
		table := i64(stats.reserved_bytes)
		testing.expect(t, table <= 4096 + 128 * size_of(hpack.Table_Entry), "the table is within its size")
		held := track.current_memory_allocated - before - table
		testing.expectf(t, held < 1024, "huffman %v: %d octets held for one header block", huffman, held)
		tape: Test_Send_Tape
		test_send_output(t, c, &tape)

		long := make([]u8, 30000)
		defer delete(long)
		for &b in long {
			b = 'a'
		}
		base := test_send_fields()
		oversized: [6]hpack.Field
		copy(oversized[:], base[:])
		oversized[5] = {"x-long", string(long), false}
		_, refused := connection_open(c, oversized[:], true, {use_huffman = huffman, indexing = .Without})
		testing.expect_value(t, refused, Error(HTTP2_Error.Header_Section_Oversized))
		assert(connection_destroy(c) == nil)
	}
}

Test_Reentry :: struct {
	c:       ^Connection,
	calls:   int,
	refused: int,
}

test_watch_reenter :: proc(user: rawptr, stream: Stream_Handle) {
	w := cast(^Test_Reentry)user
	w.calls += 1
	if connection_flush(w.c, 1 << 20).error == .Invalid_State {
		w.refused += 1
	}
}

@(test)
h2_output_watch_cannot_reenter_the_connection :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_gather_start(t, &c, &recorder, 40000, rt.heap_allocator())
	w := Test_Reentry{c = &c}
	testing.expect_value(t, connection_output_watch(&c, test_watch_reenter, &w), nil)
	source, allocation := owned_send_fixture(40000)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	assert(connection_flush(&c, 1 << 20).error == nil)
	cut := w.calls
	testing.expect_value(t, cut, 3)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_gather_output(t, &c, tape, {0})
	testing.expectf(t, w.calls > cut, "the write told the watch nothing (%d calls)", w.calls)
	testing.expect_value(t, w.refused, w.calls)
	testing.expect_value(t, connection_output_watch(&c, nil, nil), nil)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_small_head_is_encoded_in_its_entry_slot :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, mem.tracking_allocator(&track)) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	defer connection_destroy(&c)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	get := [6]u8{0x82, 0x87, 0x84, 0x01, 1, 'h'}
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, get[:])
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 3, get[:])
	consumed, fed := crossing_feed(&c, &capture, wire.bytes[:wire.n], 20)
	assert(consumed == wire.n && fed.error == nil)
	capture.output_n = 0

	small, _ := stream_map_find(&c._state._streams, 1)
	head := [1]hpack.Field{{name = ":status", value = "200"}}
	before := track.total_allocation_count
	testing.expect_value(t, connection_send_headers(&c, small, head[:], true), nil)
	testing.expect_value(t, track.total_allocation_count, before)
	entry := test_output_newest(&c)
	testing.expect(t, entry.backing.chunk.allocator.procedure == nil, "no storage of its own")
	testing.expect_value(t, entry.wire[3], u8(Frame_Type.Headers))
	testing.expect_value(t, entry.wire[4], FLAG_END_HEADERS | FLAG_END_STREAM)

	large, _ := stream_map_find(&c._state._streams, 3)
	value: [400]u8
	for &octet in value {
		octet = 'v'
	}
	big := [2]hpack.Field{{name = ":status", value = "200"}, {name = "x-big", value = string(value[:])}}
	testing.expect_value(t, connection_send_headers(&c, large, big[:], true), nil)
	entry = test_output_newest(&c)
	testing.expect(t, entry.backing.chunk.allocator.procedure != nil, "storage of its own size")

	for _ in 0 ..< 4 {
		_ = connection_flush(&c, 64)
		_ = test_receive_output(&c, &capture)
	}
	frames, at := 0, 0
	for at < capture.output_n {
		b := capture.output[at:capture.output_n]
		n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
		if b[3] == 1 {
			frames += 1
		}
		at += 9 + n
	}
	testing.expect_value(t, frames, 2)
	testing.expect_value(t, at, capture.output_n)
}

Head_Peer :: struct {
	c:        Connection,
	recorder: Event_Recorder,
	d:        hpack.Decoder,
	section:  hpack.Field_Section,
	block:    [dynamic]u8,
	tape:     Test_Send_Tape,
}

head_peer_start :: proc(t: ^testing.T, p: ^Head_Peer, block_bytes: int, options := Engine_Options{}) {
	heap := rt.heap_allocator()
	limits := DEFAULT_LIMITS
	limits.header_block_bytes, limits.header_list_bytes = block_bytes, 65536
	config := Config{ role = .Client, limits = limits, initial_stream_capacity = 64 }
	assert(connection_init(&p.c, config, options, heap) == nil)
	recorder_attach(&p.c, &p.recorder)
	test_send_start(t, &p.c, .Client)
	assert(hpack.decoder_init(&p.d, hpack.DEFAULT_LIMITS, 4096, heap) == nil)
	assert(hpack.section_init(&p.section, hpack.DEFAULT_LIMITS, heap) == nil)
	p.block.allocator = heap
}

head_peer_stop :: proc(p: ^Head_Peer) {
	delete(p.block)
	hpack.section_destroy(&p.section)
	hpack.decoder_destroy(&p.d)
	recorder_destroy(&p.recorder)
	assert(connection_destroy(&p.c) == nil)
	p^ = {}
}

head_peer_reads :: proc(t: ^testing.T, p: ^Head_Peer) -> (last: hpack.Field, wire: int) {
	p.tape.n = 0
	test_send_output(t, &p.c, &p.tape)
	clear(&p.block)
	at := 0
	for {
		frame, more := test_send_frame(&p.tape, &at)
		if !more do break
		testing.expect(t, frame.kind == 1 || frame.kind == 9, "only one header block was sent")
		append(&p.block, ..frame.payload)
	}
	assert(hpack.section_reset(&p.section) == nil && hpack.decoder_begin(&p.d, &p.section) == nil)
	read := hpack.decoder_feed(&p.d, p.block[:], true, 1 << 20)
	testing.expect_value(t, read.error, nil)
	fields, _ := hpack.section_fields(&p.section)
	return fields[len(fields) - 1], p.tape.n
}

@(test)
h2_a_header_block_takes_the_memory_it_needs :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	value := make([]u8, 16000, heap)
	defer delete(value, heap)
	p := new(Head_Peer, heap)
	defer free(p, heap)

	for symbol in ([2]u8{ 'e', '\\' }) {
		for &octet in value do octet = symbol
		memory: Ring_Budget
		mem.tracking_allocator_init(&memory.track, heap, heap)
		defer mem.tracking_allocator_destroy(&memory.track)
		head_peer_start(t, p, 65536, { stream_allocator = ring_budget_allocator(&memory) })
		defer head_peer_stop(p)

		for octets, i in ([]int{ 100, 200, 240, 300, 1500, 3000, 3900, 4100, 16000 }) {
			for huffman in ([2]bool{ false, true }) {
				base := test_send_fields()
				name := "x-odd" if i % 2 == 1 else "x-even"
				fields := [7]hpack.Field{ base[0], base[1], base[2], base[3], base[4], {name = "x-mark", value = name}, {name = name, value = string(value[:octets]), never_indexed = true} }
				send := Send_Header_Options{ use_huffman = huffman }
				memory.refuse = true
				_, error := connection_open(&p.c, fields[:], true, send)
				before := memory.track.total_memory_allocated
				if error != nil {
					testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
					memory.refuse = false
					_, error = connection_open(&p.c, fields[:], true, send)
				}
				testing.expect_value(t, error, nil)
				taken := int(memory.track.total_memory_allocated - before)
				last, wire := head_peer_reads(t, p)
				testing.expect(t, last.name == name && last.value == string(value[:octets]), "the peer read another head")

				switch {
				case wire <= p.c._state._output._slot_bytes:
					testing.expect_value(t, taken, 0)
				case wire <= FRAME_HEADER_SIZE + SEND_HEADER_STAGE:
					testing.expect_value(t, taken, wire)
				case:
					testing.expectf(t, taken >= wire && taken < wire + 200, "%d octets took %d", wire, taken)
				}
			}
		}
	}
}

@(test)
h2_a_head_sent_again_takes_an_octet_for_each_field :: proc(t: ^testing.T) {
	p := new(Head_Peer, rt.heap_allocator())
	defer free(p, rt.heap_allocator())
	head_peer_start(t, p, 65536)
	defer head_peer_stop(p)
	fields := [5]hpack.Field{ {name = ":method", value = "GET"}, {name = ":scheme", value = "https"}, {name = ":authority", value = "example.test"}, {name = ":path", value = "/"}, {name = "x-mark", value = "again"} }

	for n in 0 ..< 3 {
		_, error := connection_open(&p.c, fields[:], true)
		testing.expect_value(t, error, nil)
		last, wire := head_peer_reads(t, p)
		testing.expect_value(t, last.value, "again")
		testing.expect(t, (wire == FRAME_HEADER_SIZE + len(fields)) == (n > 0), "the table of the encoder")
	}
}

@(test)
h2_the_largest_head_has_room_for_its_frames :: proc(t: ^testing.T) {
	LARGEST :: 24000
	heap := rt.heap_allocator()
	value := make([]u8, LARGEST, heap)
	defer delete(value, heap)
	for &octet in value do octet = 'e'
	p := new(Head_Peer, heap)
	defer free(p, heap)
	head_peer_start(t, p, LARGEST)
	defer head_peer_stop(p)
	base := test_send_fields()
	half := hpack.Field{ name = "x-half", value = string(value[:LARGEST / 2]), never_indexed = true }
	largest := 0

	for octets in LARGEST / 2 - 100 ..< LARGEST / 2 {
		fields := [7]hpack.Field{ base[0], base[1], base[2], base[3], base[4], half, {name = "x-rest", value = string(value[:octets]), never_indexed = true} }
		if _, error := connection_open(&p.c, fields[:], true, {}); error != nil do break
		last, wire := head_peer_reads(t, p)
		testing.expect_value(t, len(last.value), octets)
		largest = wire
	}
	testing.expect_value(t, largest, LARGEST + 2 * FRAME_HEADER_SIZE)
}

@(test)
h2_flush_cuts_every_queued_body_in_one_call :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_gather_start(t, &c, &recorder, 40000, rt.heap_allocator())

	for end in ([2]bool{ false, true }) {
		source, allocation := owned_send_fixture(20000)
		assert(allocation)
		assert(connection_send_data(&c, stream, &source, end) == nil)
	}

	flushed := connection_flush(&c, 1 << 20)
	testing.expect_value(t, flushed.error, nil)
	output, ok := connection_stream_output(&c, stream)
	testing.expectf(t, ok && output.chunks == 0 && output.frames == 4 && output.data_sent == 40000, "%v", output)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_gather_output(t, &c, tape, {0})
	testing.expect_value(t, test_send_data_bytes(tape, stream.stream_id), 40000)
	assert(connection_destroy(&c) == nil)
}
