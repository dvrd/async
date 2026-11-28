package http2

// One control output slot, a peer that keeps sending DATA, and a local reset.
//
// The server engine is driven the way a transport loop drives it: move output,
// feed what arrived, hand the events to the application (which consumes the
// DATA, so flow-control credit is due), feed once more without input, flush,
// run the lifecycle, move output. The peer is a hand-written byte stream: one
// DATA frame per round on stream 1, whatever the server answers.
//
// The receiver returns credit in batches, a WINDOW_UPDATE pair once half a
// window (32767 octets here) was consumed, so the peer's DATA frames carry
// SV_DATA octets: a pair is due every 32 frames, and the window of 64 frames
// leaves the credit room to lag.
//
// Without a fairness rule the WINDOW_UPDATE pairs take the only slot before
// anything else may use it: the RST_STREAM of a reset
// requested in that steady state is never written, nor is the GOAWAY of a
// shutdown, and the server's own DATA waits for as long as the peer sends.
// With output_turn the slot alternates between a credit transaction and one
// frame of whoever else waits.
//
// Not covered: connection_submit_ping / connection_submit_settings answer
// Limit_Exceeded while credit is due. That is a refusal, not a queued frame;
// with one slot and this round order the application never finds an opening.
//
//   task test -- --package v2 --internal-only -- -define:ODIN_TEST_NAMES=http2.zz_starve_reset_single_slot

import rt "base:runtime"
import "shared:async/owned"
import "core:testing"
import "shared:async/http/hpack"

@(private = "file")
Sv :: struct {
	c:       Connection,
	inbox:   [dynamic]u8, // what the peer has sent
	at:      int,
	out:     [dynamic]u8, // what the server has written
	parsed:  int,
	frames:  [10]int, // written frames by type
	rst:     [8]int, // RST_STREAM frames by stream id
	data:    [8]int, // DATA frames by stream id
	updates: [8]int, // WINDOW_UPDATE frames by stream id
	credit:  [8]int, // WINDOW_UPDATE increments by stream id
	order:   [dynamic]u16, // type << 8 | stream, in wire order
	stream:  [8]Stream_Handle,
	sink:    [16384]u8, // where received DATA is read into
	got:     int, // DATA octets handed to the application
	ack:     int, // PING acknowledgements written
}

@(private = "file")
sv_frame :: proc(s: ^Sv, kind: u8, flags: u8, stream: u32, payload: []u8) {
	n := len(payload)
	header := [9]u8{u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream)}
	append(&s.inbox, ..header[:])
	append(&s.inbox, ..payload)
}
@(private = "file")
sv_take :: proc(s: ^Sv) {
	for {
		view, ok := connection_output_front(&s.c)
		if !ok {
			break
		}
		append(&s.out, ..view.bytes)
		assert(connection_output_advance(&s.c, view.token, len(view.bytes)).kind == .None)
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
@(private = "file")
sv_events :: proc(s: ^Sv) {
	for {
		view, ok := connection_poll(&s.c)
		if !ok {
			break
		}
		#partial switch event in view.payload {
		case Headers_Event:
			s.stream[event.wire_stream_id] = event.stream
		case Data_Event:
			n, read := connection_read(&s.c, event.stream, s.sink[:])
			for n > 0 {
				assert(read.kind == .None)
				s.got += n
				n, read = connection_read(&s.c, event.stream, s.sink[:])
			}
		case Terminal_Event:
			assert(false)
		}
		assert(connection_event_release(&s.c, view.token).kind == .None)
	}
}
// One turn of a transport loop.
@(private = "file")
sv_round :: proc(s: ^Sv) {
	sv_take(s)
	for s.at < len(s.inbox) {
		result := connection_feed(&s.c, s.inbox[s.at:], 10000)
		assert(result.error.kind == .None)
		s.at += result.consumed
		sv_events(s)
		sv_take(s)
		if result.consumed == 0 {
			break
		}
	}
	idle := connection_feed(&s.c, nil, 10000)
	assert(idle.error.kind == .None)
	sv_events(s)
	assert(connection_flush(&s.c, 10000).error.kind == .None)
	assert(connection_lifecycle(&s.c, 10000).error.kind == .None)
	sv_take(s)
}
@(private = "file")
sv_start :: proc(s: ^Sv, control_frames: int) {
	heap := rt.heap_allocator()
	s.inbox.allocator = heap
	s.out.allocator = heap
	s.order.allocator = heap
	limits := DEFAULT_LIMITS
	limits.control_frames = control_frames
	limits.receive_window_bytes = 65535
	assert(connection_init(&s.c, {role = .Server, limits = limits}, {}, heap).kind == .None)
	append(&s.inbox, CLIENT_PREFACE)
	sv_frame(s, 4, 0, 0, nil)
	for _ in 0 ..< 20 {
		sv_round(s)
	}
	assert(s.frames[4] >= 1)
	sv_frame(s, 4, 1, 0, nil) // acknowledge the server's SETTINGS
	// POST https://a/ on streams 1 and 3, neither ended.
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
@(private = "file")
sv_finish :: proc(s: ^Sv) {
	_ = connection_abort(&s.c)
	for _ in 0 ..< 200 {
		_ = connection_lifecycle(&s.c, 1000)
		for {
			view, ok := connection_poll(&s.c)
			if !ok {
				break
			}
			_ = connection_event_release(&s.c, view.token)
		}
	}
	_ = connection_destroy(&s.c)
	delete(s.inbox)
	delete(s.out)
	delete(s.order)
}
@(private = "file")
sv_data :: proc(s: ^Sv, stream: u32) {
	octets: [SV_DATA]u8
	sv_frame(s, 0, 0, stream, octets[:])
}

// The octets of each DATA frame the peer sends.
SV_DATA :: 1024

// The credit of a window the server has handled: returned in WINDOW_UPDATEs
// or held until it reaches the threshold.
@(private = "file")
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
// Rounds within which a waiting frame must be written.
SV_BOUND :: 8

@(private = "file")
Sv_Case :: struct {
	slots:     int,
	warm:      int, // rounds of DATA before the application acts
	resets:    int, // streams 3, 5, 7 reset at once
	shutdown:  bool, // connection_shutdown_begin
	own_data:  bool, // the server has DATA queued on stream 1
	peer_ping: bool, // a peer PING arrives two rounds after the reset
}

@(private = "file")
sv_starve :: proc(t: ^testing.T, k: Sv_Case) {
	s := new(Sv, rt.heap_allocator())
	defer free(s, rt.heap_allocator())
	sv_start(s, k.slots)

	if k.own_data {
		fields := [1]hpack.Field{{":status", "200", false}}
		assert(connection_send_headers(&s.c, s.stream[1], fields[:], false).kind == .None)
		for _ in 0 ..< 20 {
			sv_round(s)
		}
		assert(s.frames[1] == 1)
	}

	// Steady state first: credit is in flight when the application acts.
	for _ in 0 ..< k.warm {
		sv_data(s, 1)
		sv_round(s)
	}

	for i in 0 ..< k.resets {
		assert(connection_reset(&s.c, s.stream[3 + 2 * i], .Cancel).kind == .None)
	}
	if k.shutdown {
		assert(connection_shutdown_begin(&s.c).kind == .None)
	}
	if k.own_data {
		chunk, failure := owned.allocate(5, rt.heap_allocator())
		assert(failure.kind == .None)
		assert(connection_send_data(&s.c, s.stream[1], &chunk, false).kind == .None)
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
		// A frame's credit is due per round on both windows; how many
		// frames is credit behind?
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
	// Let everything drain without more DATA.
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
		// The resets were requested before the PING arrived.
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
	// Credit is not starved either: it never falls more than a few frames
	// behind, every consumed octet is refunded on both windows or held below
	// the threshold, and the refunds went out as WINDOW_UPDATEs of at least
	// the threshold each.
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

// The minimal case: DATA on stream 1 every round, connection_reset(stream 3).
@(test)
zz_starve_reset_single_slot :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, resets = 1})
}
// Three resets at once: one command frame per credit transaction.
@(test)
zz_starve_resets_single_slot :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, resets = 3})
}
// The reset's hold keeps the server's own DATA back until its checkpoint is queued.
@(test)
zz_starve_data_behind_reset :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, resets = 1, own_data = true})
}
// No reset at all: the DATA sweep against credit alone.
@(test)
zz_starve_data_behind_credit :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, own_data = true})
}
// Two slots are exactly one WINDOW_UPDATE pair: the sweep finds the queue full.
@(test)
zz_starve_data_behind_credit_two_slots :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 2, warm = 5, own_data = true})
}
// A peer PING arrives while the reset still waits: RST_STREAM, then the ACK.
@(test)
zz_starve_peer_ping_after_reset :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, warm = 5, resets = 2, peer_ping = true})
}
// A graceful shutdown: its GOAWAY must not wait for the peer to stop sending.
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
// Nothing is in flight when the application resets: never starved.
@(test)
zz_starve_cold_reset_single_slot :: proc(t: ^testing.T) {
	sv_starve(t, {slots = 1, resets = 1})
}
