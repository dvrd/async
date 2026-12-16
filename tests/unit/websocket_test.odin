package async

// The session engine (src/websocket.odin) over a private in-memory tunnel:
// what the peer sends is queued in inbound, what the session writes lands in
// outbound, and each step is driven by hand.

import "base:builtin"
import "core:log"
import "core:net"
import "core:testing"
import "core:time"
import budget "budget"
import websocket "websocket"

WS_Memory :: struct {
	inbound:     [dynamic]u8,
	in_at:       int,
	// The peer ended its side after inbound.
	inbound_end: bool,
	// Bytes a read returns at most; zero returns everything queued.
	read_limit:  int,
	outbound:    [dynamic]u8,
	out_at:      int,
	// Bytes a write takes at most; zero takes everything.
	write_limit: int,
	// Bytes the tunnel takes in all before it reports .Pending; zero is
	// unbounded.
	write_budget: int,
	// No write is taken.
	blocked:     bool,
	finished:    bool,
	aborted:     bool,
	armed:       Deadline,
	armed_read:  bool,
	// What the callbacks saw.
	writable:    int,
	messages:    [dynamic]WS_Message,
	payloads:    [dynamic][]u8,
	close:       WS_Close,
	closes:      int,
	// Echo every message back.
	echo:        bool,
}

WS_MEMORY_OPS :: WS_Ops {
	read = proc(s: ^WS_Session, buffer: []u8) -> (int, Error) {
		m := cast(^WS_Memory)s._ops_user
		if m.in_at == len(m.inbound) {
			if m.inbound_end {
				return 0, .EOF
			}
			return 0, .Pending
		}
		available := m.inbound[m.in_at:]
		if m.read_limit > 0 && len(available) > m.read_limit {
			available = available[:m.read_limit]
		}
		n := copy(buffer, available)
		m.in_at += n
		return n, {}
	},
	write = proc(s: ^WS_Session, data: []u8) -> (int, Error) {
		m := cast(^WS_Memory)s._ops_user
		if m.blocked {
			return 0, .Pending
		}
		n := len(data)
		if m.write_limit > 0 {
			n = min(n, m.write_limit)
		}
		if m.write_budget > 0 {
			room := m.write_budget - len(m.outbound)
			if room <= 0 {
				return 0, .Pending
			}
			n = min(n, room)
		}
		append(&m.outbound, ..data[:n])
		return n, {}
	},
	finish = proc(s: ^WS_Session) -> Error {
		(cast(^WS_Memory)s._ops_user).finished = true
		return {}
	},
	abort = proc(s: ^WS_Session) {
		(cast(^WS_Memory)s._ops_user).aborted = true
	},
	quiescent = proc(s: ^WS_Session) -> bool {
		return true
	},
	arm_wake = proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result {
		m := cast(^WS_Memory)s._ops_user
		m.armed, m.armed_read = deadline, read
		return .Waiting
	},
}

ws_memory_events :: proc(m: ^WS_Memory) -> WS_Events {
	return {
		on_message = proc(s: ^WS_Session, message: ^WS_Message, user: rawptr) {
			m := cast(^WS_Memory)user
			payload := make([]u8, len(message.payload))
			copy(payload, message.payload)
			append(&m.payloads, payload)
			append(&m.messages, WS_Message{message.kind, payload})
			if m.echo {
				_ = ws_session_message_send(s, message.kind, message.payload)
			}
		},
		on_close = proc(s: ^WS_Session, close: ^WS_Close, user: rawptr) {
			m := cast(^WS_Memory)user
			m.close = close^
			m.closes += 1
		},
		user = m,
	}
}

ws_memory_free :: proc(m: ^WS_Memory) {
	delete(m.inbound)
	delete(m.outbound)
	for payload in m.payloads {
		delete(payload)
	}
	delete(m.payloads)
	delete(m.messages)
}

// A session of role over m, bound to a runtime that only keeps time.
ws_memory_session :: proc(t: ^testing.T, s: ^WS_Session, r: ^Runtime, m: ^WS_Memory, role: WS_Role, config: WS_Session_Config) {
	config := config
	if config.events == {} {
		config.events = ws_memory_events(m)
	}
	testing.expect_value(t, ws_session_init(s, role, config), nil)
	testing.expect_value(t, ws_session_bind_ops(s, WS_MEMORY_OPS, m, r, .Custom, nil), nil)
}

// Queues one frame from the peer: masked when the peer is a client; version
// is the peer's, for the Close codes it may send.
ws_memory_send :: proc(m: ^WS_Memory, fin: bool, opcode: websocket.Opcode, payload: []u8, masked := true, version := websocket.VERSION_RFC) {
	wire: [256]u8
	n, error := websocket.frame_encode(wire[:], fin, opcode, payload, {1, 2, 3, 4}, masked, version)
	assert(error == .None)
	append(&m.inbound, ..wire[:n])
}

// The next frame the session wrote, unmasked.
ws_memory_next :: proc(m: ^WS_Memory, masked := false) -> (header: websocket.Frame_Header, payload: []u8, ok: bool) {
	available := m.outbound[m.out_at:]
	decoded, consumed, error := websocket.frame_header_decode(available[:], masked)
	if error != .None || u64(len(available) - consumed) < decoded.payload_length {
		return {}, nil, false
	}
	payload = available[consumed:][:decoded.payload_length]
	if masked {
		websocket.mask_payload(payload, decoded.masking_key)
	}
	m.out_at += consumed + int(decoded.payload_length)

	return decoded, payload, true
}

ws_test_runtime :: proc(t: ^testing.T, r: ^Runtime) {
	testing.expect(t, init(r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
}

// A session whose transport went with its connection forgets it: no task
// owns it any more, it is finished, and its destroy, from any caller,
// touches only its own storage.
@(test)
ws_session_orphan_forgets_the_transport :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer testing.expect(t, destroy(&r) == nil)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {})
	testing.expect_value(t, s._transport, WS_Transport.Custom)
	ws_session_orphan(&s)
	testing.expect_value(t, s._transport, WS_Transport.None)
	testing.expect(t, ws_owner_task(&s) == nil, "a task owns the orphan")
	testing.expect_value(t, s._phase, WS_Phase.Finished)
	ws_session_destroy(&s)
	testing.expect(t, !ws_session_valid(&s), "the orphan was destroyed")
}

// What the peer sends while the session drains its side lands in the
// input as any read does: the input's high-water mark covers it, so the
// destroy's wipe reaches those octets too.
@(test)
ws_drain_raises_the_inputs_high_water_mark :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer testing.expect(t, destroy(&r) == nil)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {})
	defer ws_session_destroy(&s)
	for i in 0 ..< 300 {
		append(&m.inbound, u8(i))
	}
	m.inbound_end = true
	testing.expect_value(t, s._in_high, 0)
	testing.expect(t, ws_drain(&s), "the drain read the peer's octets")
	testing.expect_value(t, s._in_high, min(300, len(s._in)))
}

@(test)
ws_config_defaults_and_bounds :: proc(t: ^testing.T) {
	config, valid := ws_session_config_resolve({})
	testing.expect(t, valid)
	testing.expect_value(t, config.max_frame_bytes, WS_DEFAULT_FRAME_BYTES)
	testing.expect_value(t, config.max_message_bytes, WS_DEFAULT_MESSAGE_BYTES)
	testing.expect_value(t, config.max_output_bytes, WS_DEFAULT_MESSAGE_BYTES)
	testing.expect_value(t, config.max_output_messages, WS_DEFAULT_OUTPUT_MESSAGES)
	testing.expect_value(t, config.max_fragments, 1024)
	testing.expect_value(t, config.idle_timeout, 60 * time.Second)
	testing.expect_value(t, config.frame_timeout, 5 * time.Second)
	testing.expect_value(t, config.message_timeout, 30 * time.Second)
	testing.expect_value(t, config.write_timeout, 5 * time.Second)
	testing.expect_value(t, config.close_timeout, time.Second)
	testing.expect_value(t, config.ping_interval, 30 * time.Second)
	testing.expect(t, config.allocator.procedure != nil)

	for broken in ([]WS_Session_Config {
			{max_frame_bytes = WS_MAX_MESSAGE_BYTES + 1},
			{max_message_bytes = -1},
			{max_output_bytes = WS_MAX_MESSAGE_BYTES + 1},
			// A message the queue could never hold.
			{max_message_bytes = 4096, max_output_bytes = 1024},
			{max_output_messages = -1},
			{max_output_messages = WS_MAX_OUTPUT_MESSAGES + 1},
			{max_message_bytes = 16, max_fragments = 65537},
			{max_fragments = WS_DEFAULT_MESSAGE_BYTES + 1},
			{max_message_bytes = 16 * 1024 * 1024, max_fragments = 16 * 1024 * 1024 + 1},
			{max_fragments = -1},
			{idle_timeout = -time.Second},
			{close_timeout = 25 * time.Hour},
			{ping_interval = 25 * time.Hour},
		}) {
		_, ok := ws_session_config_resolve(broken)
		testing.expectf(t, !ok, "%v is invalid", broken)
	}
	disabled, ok := ws_session_config_resolve({ping_interval = -1})
	testing.expect(t, ok && disabled.ping_interval < 0)

	// max_fragments reaches max(65536, max_message_bytes).
	for fine in ([]WS_Session_Config {
			{max_fragments = 65536},
			{max_fragments = 65537},
			{max_fragments = WS_DEFAULT_MESSAGE_BYTES},
			{max_message_bytes = 16, max_fragments = 65536},
			{max_message_bytes = 16 * 1024 * 1024, max_output_bytes = 16 * 1024 * 1024, max_fragments = 70_000},
			{max_message_bytes = 16 * 1024 * 1024, max_output_bytes = 16 * 1024 * 1024, max_fragments = 16 * 1024 * 1024},
		}) {
		_, fine_ok := ws_session_config_resolve(fine)
		testing.expectf(t, fine_ok, "%v is valid", fine)
	}
}

// A 4 MiB message in 64-byte fragments, as Autobahn 9.3.1 sends it, then an
// empty last one: 65,537 frames, past the old ceiling of 65536. With
// max_fragments raised it arrives whole; with the default 1024 the session
// closes with 1009 at the 1025th.
@(test)
ws_session_many_fragments :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	FRAGMENT :: 64
	MESSAGE :: 4 * 1024 * 1024
	chunk: [FRAGMENT]u8
	for &b, i in chunk {
		b = u8(i)
	}
	for raised in ([]bool{true, false}) {
		config := WS_Session_Config{max_message_bytes = 16 * 1024 * 1024, max_output_bytes = 16 * 1024 * 1024}
		if raised {
			config.max_fragments = 70_000
		}
		m: WS_Memory
		s: WS_Session
		ws_memory_session(t, &s, &r, &m, .Server, config)
		builtin.reserve(&m.inbound, (MESSAGE / FRAGMENT + 1) * (FRAGMENT + 8))
		for i in 0 ..< MESSAGE / FRAGMENT {
			ws_memory_send(&m, false, .Binary if i == 0 else .Continuation, chunk[:])
		}
		ws_memory_send(&m, true, .Continuation, nil)
		for _ in 0 ..< 100_000 {
			if len(m.messages) > 0 || m.closes > 0 || len(m.outbound) > 0 {
				break
			}
			_ = ws_session_resume(&s)
		}
		if raised {
			testing.expect_value(t, m.in_at, len(m.inbound))
			testing.expect_value(t, len(m.messages), 1)
			testing.expect_value(t, len(m.outbound), 0)
			if len(m.messages) == 1 {
				message := m.messages[0]
				testing.expect_value(t, message.kind, WS_Message_Kind.Binary)
				testing.expect_value(t, len(message.payload), MESSAGE)
				same := true
				for b, i in message.payload {
					if b != u8(i % FRAGMENT) {
						same = false
						break
					}
				}
				testing.expect(t, same)
			}
		} else {
			ws_expect_close_code(t, &m, 1009)
			testing.expect_value(t, len(m.messages), 0)
			ws_memory_send(&m, true, .Close, nil)
			m.inbound_end = true
			_ = ws_session_resume(&s)
			closed, done := ws_session_closed(&s)
			testing.expectf(t, done && closed.reason == .Too_Big && closed.error == .Capacity, "%v", closed)
		}
		ws_session_destroy(&s)
		ws_memory_free(&m)
	}
}

// A fragmented text message arrives whole; a long message is written in
// frames of max_frame_bytes.
@(test)
ws_session_fragments_both_ways :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {max_frame_bytes = 4})
	defer ws_session_destroy(&s)

	ws_memory_send(&m, false, .Text, transmute([]u8)string("Hel"))
	ws_memory_send(&m, false, .Continuation, transmute([]u8)string("l"))
	ws_memory_send(&m, true, .Continuation, transmute([]u8)string("o!"))
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	testing.expect_value(t, len(m.messages), 1)
	if len(m.messages) == 1 {
		testing.expect_value(t, m.messages[0].kind, WS_Message_Kind.Text)
		testing.expect_value(t, string(m.messages[0].payload), "Hello!")
	}
	testing.expect(t, m.armed_read, "the step waits for more input")

	testing.expect_value(t, ws_session_message_send(&s, .Binary, transmute([]u8)string("abcdefghij")), nil)
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	want := []struct {
		fin:    bool,
		opcode: websocket.Opcode,
		data:   string,
	}{{false, .Binary, "abcd"}, {false, .Continuation, "efgh"}, {true, .Continuation, "ij"}}
	for w, i in want {
		header, payload, ok := ws_memory_next(&m)
		testing.expectf(t, ok, "frame %d was written", i)
		testing.expectf(t, header.fin == w.fin && header.opcode == w.opcode && string(payload) == w.data, "frame %d: %v %q", i, header, string(payload))
		testing.expect(t, !header.masked, "a server never masks")
	}
	stats := ws_session_stats(&s)
	testing.expect_value(t, stats.messages_in, 1)
	testing.expect_value(t, stats.messages_out, 1)
	testing.expect_value(t, stats.frames_in, 3)
	testing.expect_value(t, stats.frames_out, 3)

	// A text message must be UTF-8, and one above the limit is refused.
	testing.expect_value(t, ws_session_message_send(&s, .Text, []u8{0xff}), General_Error.Invalid_Config)
}

// A Ping is answered with its payload; ws_session_ping sends one, written at
// once outside a step; a client masks.
@(test)
ws_session_answers_pings :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Client, {})
	defer ws_session_destroy(&s)

	ws_memory_send(&m, true, .Ping, transmute([]u8)string("abc"), false)
	ws_memory_send(&m, true, .Pong, nil, false)
	_ = ws_session_resume(&s)
	testing.expect_value(t, ws_session_ping(&s, transmute([]u8)string("hi")), nil)
	pong, pong_payload, pong_ok := ws_memory_next(&m, true)
	testing.expect(t, pong_ok && pong.opcode == .Pong && pong.masked && string(pong_payload) == "abc", "the pong echoes the ping")
	ping, ping_payload, ping_ok := ws_memory_next(&m, true)
	testing.expect(t, ping_ok && ping.opcode == .Ping && string(ping_payload) == "hi", "ws_session_ping sent its ping")
	big: [126]u8
	testing.expect_value(t, ws_session_ping(&s, big[:]), General_Error.Invalid_Config)
}

// A Ping between the fragments of a message is answered at once and does not
// break the message (RFC 6455 §5.4, §5.5); the same holds when the input
// arrives one byte per read.
@(test)
ws_session_ping_between_fragments :: proc(t: ^testing.T) {
	for read_limit in ([]int{0, 1}) {
		r: Runtime
		ws_test_runtime(t, &r)
		m := WS_Memory {
			read_limit = read_limit,
		}
		s: WS_Session
		ws_memory_session(t, &s, &r, &m, .Server, {})

		ws_memory_send(&m, false, .Text, transmute([]u8)string("Hel"))
		ws_memory_send(&m, true, .Ping, transmute([]u8)string("x"))
		ws_memory_send(&m, true, .Continuation, transmute([]u8)string("lo"))
		// One byte per read can take more than one step's rounds.
		for _ in 0 ..< len(m.inbound) + 1 {
			testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
			if m.in_at == len(m.inbound) && len(m.messages) == 1 {
				break
			}
		}
		testing.expectf(t, m.in_at == len(m.inbound), "read_limit %d: all input was read", read_limit)
		testing.expectf(t, len(m.messages) == 1, "read_limit %d: %d messages", read_limit, len(m.messages))
		if len(m.messages) == 1 {
			testing.expect_value(t, m.messages[0].kind, WS_Message_Kind.Text)
			testing.expect_value(t, string(m.messages[0].payload), "Hello")
		}
		pong, payload, ok := ws_memory_next(&m)
		testing.expectf(t, ok && pong.opcode == .Pong && pong.fin && string(payload) == "x", "read_limit %d: one Pong echoes the Ping", read_limit)
		_, _, more := ws_memory_next(&m)
		testing.expectf(t, !more, "read_limit %d: nothing but the Pong was written", read_limit)
		testing.expect_value(t, m.closes, 0)

		ws_session_destroy(&s)
		ws_memory_free(&m)
		destroy(&r)
	}
}

// ws_session_close sends Close after queued messages; the peer's Close finishes the
// handshake, the transport is finished and on_close reports a clean close.
@(test)
ws_session_close_handshake :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {})
	defer ws_session_destroy(&s)

	testing.expect_value(t, ws_session_message_send(&s, .Text, transmute([]u8)string("last")), nil)
	testing.expect_value(t, ws_session_close(&s, 1000, "bye"), nil)
	testing.expect_value(t, ws_session_close(&s, 1005, ""), General_Error.Invalid_Config)
	testing.expect_value(t, ws_session_message_send(&s, .Text, transmute([]u8)string("late")), .Handle_Closed)
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	text, text_payload, _ := ws_memory_next(&m)
	testing.expect(t, text.opcode == .Text && string(text_payload) == "last", "queued messages go first")
	close, close_payload, close_ok := ws_memory_next(&m)
	testing.expect(t, close_ok && close.opcode == .Close, "then the Close")
	if close_ok && len(close_payload) == 5 {
		testing.expect_value(t, u16(close_payload[0]) << 8 | u16(close_payload[1]), 1000)
		testing.expect_value(t, string(close_payload[2:]), "bye")
	}
	testing.expect_value(t, m.closes, 0)

	// Data after the Close is dropped; the peer's Close ends the session.
	ws_memory_send(&m, true, .Text, transmute([]u8)string("dropped"))
	ws_memory_send(&m, true, .Close, []u8{0x03, 0xe8})
	m.inbound_end = true
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	testing.expect_value(t, len(m.messages), 0)
	testing.expect(t, m.finished && !m.aborted, "the transport was finished, not aborted")
	testing.expect_value(t, m.closes, 1)
	testing.expect_value(t, m.close.reason, WS_Close_Reason.Local_Close)
	testing.expect(t, m.close.clean)
	testing.expect_value(t, m.close.code, 1000)
	testing.expect_value(t, m.close.peer_code, 1000)
	reported, done := ws_session_closed(&s)
	testing.expect(t, done && reported == m.close)
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	testing.expect_value(t, m.closes, 1)
}

// The peer closes first: its code is echoed.
@(test)
ws_session_echoes_the_peers_close :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {})
	defer ws_session_destroy(&s)

	ws_memory_send(&m, true, .Close, []u8{0x03, 0xe9, 'g', 'o'})
	m.inbound_end = true
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	close, payload, ok := ws_memory_next(&m)
	testing.expect(t, ok && close.opcode == .Close && len(payload) == 2, "the code is echoed")
	if ok && len(payload) == 2 {
		testing.expect_value(t, u16(payload[0]) << 8 | u16(payload[1]), 1001)
	}
	testing.expect_value(t, m.close.reason, WS_Close_Reason.Peer_Close)
	testing.expect(t, m.close.clean)
	testing.expect_value(t, m.close.peer_code, 1001)
}

// A Ping that arrives with the peer's Close, read in one pass, is answered
// before the Close is echoed (RFC 6455 section 5.5.2: a Ping received before
// the Close gets its Pong). The Close went first and the Pong was lost: a
// pull-mode server that held a message read the client's Ping only once the
// client's Close had arrived behind it.
@(test)
ws_session_answers_a_ping_that_arrived_with_the_close :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {})
	defer ws_session_destroy(&s)

	ws_memory_send(&m, true, .Ping, transmute([]u8)string("p1"))
	ws_memory_send(&m, true, .Close, []u8{0x03, 0xe8})
	m.inbound_end = true
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	pong, pong_payload, pong_ok := ws_memory_next(&m)
	testing.expect(t, pong_ok && pong.opcode == .Pong && string(pong_payload) == "p1", "the Ping is answered first")
	close, _, close_ok := ws_memory_next(&m)
	testing.expect(t, close_ok && close.opcode == .Close, "then the Close is echoed")
	testing.expect(t, m.close.clean, "the close is clean")
}

ws_expect_close_code :: proc(t: ^testing.T, m: ^WS_Memory, code: u16, loc := #caller_location) {
	for {
		header, payload, ok := ws_memory_next(m)
		if !ok {
			testing.expect(t, false, "a Close was written", loc = loc)
			return
		}
		if header.opcode != .Close {
			continue
		}
		testing.expect(t, len(payload) >= 2, "the Close carries a code", loc = loc)
		if len(payload) >= 2 {
			testing.expect_value(t, u16(payload[0]) << 8 | u16(payload[1]), code, loc = loc)
		}
		return
	}
}

// Text that is not UTF-8 closes with 1007.
@(test)
ws_session_invalid_utf8_closes_1007 :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {})
	defer ws_session_destroy(&s)

	ws_memory_send(&m, true, .Text, []u8{'o', 'k', 0xc3, 0x28})
	_ = ws_session_resume(&s)
	ws_expect_close_code(t, &m, 1007)
	testing.expect_value(t, len(m.messages), 0)
	ws_memory_send(&m, true, .Close, []u8{0x03, 0xef})
	m.inbound_end = true
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	testing.expect_value(t, m.close.reason, WS_Close_Reason.Invalid_Data)
	testing.expect_value(t, m.close.message, websocket.Message_Error.Invalid_UTF8)
	testing.expect_value(t, m.close.code, 1007)
}

// A first Text fragment that holds an ill-formed byte closes with 1007 at
// once, before any continuation arrives (RFC 6455 §8.1, D16).
@(test)
ws_session_invalid_utf8_fragment_closes_1007 :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {})
	defer ws_session_destroy(&s)

	ws_memory_send(&m, false, .Text, []u8{'o', 'k', 0xed, 0xa0, 0x80})
	_ = ws_session_resume(&s)
	ws_expect_close_code(t, &m, 1007)
	testing.expect_value(t, len(m.messages), 0)
	ws_memory_send(&m, true, .Close, []u8{0x03, 0xef})
	m.inbound_end = true
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	testing.expect_value(t, m.close.reason, WS_Close_Reason.Invalid_Data)
	testing.expect_value(t, m.close.message, websocket.Message_Error.Invalid_UTF8)
	testing.expect_value(t, m.close.code, 1007)
}

// A message above max_message_bytes, a frame above max_frame_bytes and too
// many fragments each close with 1009.
@(test)
ws_session_oversize_closes_1009 :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	payload: [40]u8
	cases := []struct {
		config: WS_Session_Config,
		frames: int,
	}{{{max_message_bytes = 16}, 1}, {{max_frame_bytes = 16}, 1}, {{max_fragments = 2}, 3}}
	for c, i in cases {
		m: WS_Memory
		s: WS_Session
		ws_memory_session(t, &s, &r, &m, .Server, c.config)
		if c.frames == 1 {
			ws_memory_send(&m, true, .Binary, payload[:20])
		} else {
			ws_memory_send(&m, false, .Binary, payload[:1])
			ws_memory_send(&m, false, .Continuation, payload[:1])
			ws_memory_send(&m, true, .Continuation, payload[:1])
		}
		_ = ws_session_resume(&s)
		ws_expect_close_code(t, &m, 1009)
		ws_memory_send(&m, true, .Close, nil)
		m.inbound_end = true
		_ = ws_session_resume(&s)
		closed, done := ws_session_closed(&s)
		testing.expectf(t, done && closed.reason == .Too_Big, "case %d: %v", i, closed)
		// A limit reached is .Capacity (docs/errors.md, row 7), not a bare
		// Too_Big with no Error.
		testing.expectf(t, closed.error == .Capacity, "case %d: error %v", i, closed.error)
		testing.expectf(t, len(m.messages) == 0, "case %d delivered nothing", i)
		ws_session_destroy(&s)
		ws_memory_free(&m)
	}
}

// A server reads masked frames only: an unmasked one closes with 1002, and
// nothing after it is parsed.
@(test)
ws_session_protocol_error_closes_1002 :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {})
	defer ws_session_destroy(&s)

	ws_memory_send(&m, true, .Text, transmute([]u8)string("plain"), false)
	m.inbound_end = true
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	ws_expect_close_code(t, &m, 1002)
	testing.expect_value(t, m.close.reason, WS_Close_Reason.Protocol_Error)
	testing.expect_value(t, m.close.frame, websocket.Frame_Error.Unexpected_Masking)
	testing.expect(t, !m.close.clean)
}

// A client fails the connection on a masked frame (RFC 6455 section 5.1: "A
// client MUST close a connection if it detects a masked frame"): Close 1002,
// masked as every frame a client writes.
@(test)
ws_session_client_refuses_a_masked_frame :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Client, {})
	defer ws_session_destroy(&s)

	ws_memory_send(&m, true, .Text, transmute([]u8)string("masked"), true)
	m.inbound_end = true
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	testing.expect_value(t, len(m.messages), 0)
	header, payload, ok := ws_memory_next(&m, true)
	testing.expect(t, ok && header.opcode == .Close && header.masked, "a masked Close was written")
	testing.expect(t, len(payload) >= 2 && u16(payload[0]) << 8 | u16(payload[1]) == 1002, "the Close carries 1002")
	testing.expect_value(t, m.close.reason, WS_Close_Reason.Protocol_Error)
	testing.expect_value(t, m.close.frame, websocket.Frame_Error.Unexpected_Masking)
	testing.expect(t, !m.close.clean)
}

// A session a server accepted at version 8 or 7 (the hybi drafts) speaks
// their close codes: a frame too big closes with 1004 in place of 1009, a
// version 7 peer's invalid UTF-8 with 1002 in place of 1007, and a peer's
// 1004 is a valid Close, echoed and reported as its code. WS_Close.code is
// the code sent on the wire.
@(test)
ws_draft_session_speaks_the_drafts_close_codes :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)

	// Too big, to a version 8 peer.
	{
		m: WS_Memory
		defer ws_memory_free(&m)
		s: WS_Session
		ws_memory_session(t, &s, &r, &m, .Server, {max_frame_bytes = 8})
		defer ws_session_destroy(&s)
		s._version = websocket.VERSION_DRAFT_8
		ws_memory_send(&m, true, .Binary, make([]u8, 16, context.temp_allocator))
		_ = ws_session_resume(&s)
		ws_expect_close_code(t, &m, 1004)
		testing.expect_value(t, s._close.reason, WS_Close_Reason.Too_Big)
		testing.expect_value(t, s._sent_code, 1004)
	}
	// Invalid UTF-8, to a version 7 peer.
	{
		m: WS_Memory
		defer ws_memory_free(&m)
		s: WS_Session
		ws_memory_session(t, &s, &r, &m, .Server, {})
		defer ws_session_destroy(&s)
		s._version = websocket.VERSION_DRAFT_7
		ws_memory_send(&m, true, .Text, []u8{0xff, 0xfe})
		_ = ws_session_resume(&s)
		ws_expect_close_code(t, &m, 1002)
		testing.expect_value(t, s._close.reason, WS_Close_Reason.Invalid_Data)
	}
	// A version 8 peer's 1004 is a valid Close; a version 13 peer's is not.
	for version in ([]int{websocket.VERSION_DRAFT_8, websocket.VERSION_RFC}) {
		m: WS_Memory
		defer ws_memory_free(&m)
		s: WS_Session
		ws_memory_session(t, &s, &r, &m, .Server, {})
		defer ws_session_destroy(&s)
		s._version = version
		// The peer's Close 1004, as a draft peer frames it.
		ws_memory_send(&m, true, .Close, []u8{0x03, 0xec}, true, websocket.VERSION_DRAFT_8)
		m.inbound_end = true
		for _ in 0 ..< 8 {
			if ws_session_resume(&s) == .Done {
				break
			}
		}
		if version == websocket.VERSION_RFC {
			ws_expect_close_code(t, &m, 1002)
			testing.expect_value(t, m.close.reason, WS_Close_Reason.Protocol_Error)
			testing.expect_value(t, m.close.frame, websocket.Frame_Error.Invalid_Close_Code)
			continue
		}
		ws_expect_close_code(t, &m, 1004)
		testing.expect_value(t, m.close.reason, WS_Close_Reason.Peer_Close)
		testing.expect(t, m.close.clean)
		testing.expect_value(t, m.close.code, 1004)
		testing.expect_value(t, m.close.peer_code, 1004)
	}
}

// on_close may destroy the session: the step returns .Done and touches it no
// more. The run loop used to go on with the zeroed session, find it not
// closed, and call its nil arm_wake.
@(test)
ws_session_destroy_in_on_close :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	events := ws_memory_events(&m)
	events.on_close = proc(s: ^WS_Session, close: ^WS_Close, user: rawptr) {
		m := cast(^WS_Memory)user
		m.close = close^
		m.closes += 1
		ws_session_destroy(s)
	}
	ws_memory_session(t, &s, &r, &m, .Server, {events = events})

	ws_memory_send(&m, true, .Close, []u8{0x03, 0xe8})
	m.inbound_end = true
	result: Resume_Result
	for _ in 0 ..< 8 {
		result = ws_session_resume(&s)
		if result == .Done {
			break
		}
	}
	testing.expect_value(t, result, Resume_Result.Done)
	testing.expect_value(t, m.closes, 1)
	testing.expect(t, m.close.clean)
	testing.expect(t, s._self == nil, "the session was destroyed in on_close")
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	// A second destroy is harmless.
	ws_session_destroy(&s)
}

// Pull mode: a message waits for ws_session_message_next and holds reading back.
@(test)
ws_session_pull_mode :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {events = {user = &m}})
	defer ws_session_destroy(&s)

	ws_memory_send(&m, true, .Text, transmute([]u8)string("one"))
	ws_memory_send(&m, true, .Binary, transmute([]u8)string("two"))
	_ = ws_session_resume(&s)
	message: WS_Message
	testing.expect_value(t, ws_session_message_next(&s, &message), nil)
	testing.expect(t, message.kind == .Text && string(message.payload) == "one")
	testing.expect_value(t, ws_session_message_next(&s, &message), .Pending)
	_ = ws_session_resume(&s)
	testing.expect_value(t, ws_session_message_next(&s, &message), nil)
	testing.expect(t, message.kind == .Binary && string(message.payload) == "two")

	// Once the peer closed and nothing is left, ws_session_message_next says how the
	// session ended instead of a false that looked like "nothing yet".
	ws_memory_send(&m, true, .Close, []u8{0x03, 0xe8})
	m.inbound_end = true
	for _ in 0 ..< 8 {
		if ws_session_resume(&s) == .Done {
			break
		}
	}
	testing.expect_value(t, ws_session_message_next(&s, &message), .EOF)
}

// Pull mode: the time the application holds a message, when the session reads
// nothing, does not count against the peer's idle timeout; taking it starts
// that timeout again. The step that holds the message arms nothing and
// returns .Yield once, so the application's next resume can take it; a step
// with the message still held waits.
@(test)
ws_session_pull_hold_is_not_idle :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {events = {user = &m}, idle_timeout = 60 * time.Second, ping_interval = -1})
	defer ws_session_destroy(&s)

	ws_memory_send(&m, true, .Text, transmute([]u8)string("one"))
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Yield)
	testing.expect(t, s._held)
	testing.expect_value(t, m.armed, Deadline{})
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	testing.expect(t, s._held)
	// The timeout is far away and the test passes the deadline by hand, so no
	// assertion depends on how fast the machine runs.
	s._idle = Deadline{at = 1, epoch = r.epoch}
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	testing.expect_value(t, len(m.outbound), 0)
	testing.expect_value(t, s._phase, WS_Phase.Open)

	message: WS_Message
	testing.expect_value(t, ws_session_message_next(&s, &message), nil)
	testing.expect(t, string(message.payload) == "one")
	testing.expect(t, !deadline_expired(&r, s._idle), "taking the message starts the idle timeout again")
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	testing.expect_value(t, m.armed, s._idle)
	// Without a message held, silence is idle again.
	s._idle = Deadline{at = 1, epoch = r.epoch}
	_ = ws_session_resume(&s)
	ws_expect_close_code(t, &m, 1001)
}

// A message sent from on_writable, which a flush outside a step fired (here a
// Ping's), queues for the pump that is running: a nested pump framed it, the
// tunnel took part of the frame, and the outer pump's bookkeeping lost the
// frame's kind, so the message stayed queued and an empty FIN Continuation
// went out for it afterwards.
@(test)
ws_on_writable_send_outside_a_step_joins_the_running_pump :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	events := ws_memory_events(&m)
	events.on_writable = proc(s: ^WS_Session, user: rawptr) {
		m := cast(^WS_Memory)user
		m.writable += 1
		_ = ws_session_message_send(s, .Text, transmute([]u8)string("second"))
	}
	ws_memory_session(t, &s, &r, &m, .Server, {max_output_bytes = 8, max_message_bytes = 8, events = events})
	defer ws_session_destroy(&s)

	// The first message is framed but the tunnel takes nothing yet; the
	// second has no room in the queue.
	m.blocked = true
	testing.expect_value(t, ws_session_message_send(&s, .Text, transmute([]u8)string("first")), nil)
	testing.expect_value(t, ws_session_message_send(&s, .Text, transmute([]u8)string("second")), .Pending)
	// The Ping flushes outside a step: the tunnel takes the first frame (7
	// bytes), the Ping (2) and 3 bytes of the second message's frame, then
	// stalls.
	m.blocked = false
	m.write_budget = 7 + 2 + 3
	testing.expect_value(t, ws_session_ping(&s, nil), nil)
	testing.expect_value(t, m.writable, 1)
	m.write_budget = 0
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)

	header, payload, ok := ws_memory_next(&m)
	testing.expect(t, ok && header.opcode == .Text && header.fin && string(payload) == "first", "the first message")
	header, payload, ok = ws_memory_next(&m)
	testing.expect(t, ok && header.opcode == .Ping, "the Ping")
	header, payload, ok = ws_memory_next(&m)
	testing.expect(t, ok && header.opcode == .Text && header.fin && string(payload) == "second", "the second message, whole")
	_, _, ok = ws_memory_next(&m)
	testing.expect(t, !ok, "nothing follows the second message")
	testing.expect_value(t, s._output_count, 0)
	testing.expect_value(t, s._queued, 0)
	testing.expect_value(t, s._stats.messages_out, 2)
}

// Empty messages cost no queued byte, so max_output_bytes alone let a sender
// grow the queue without bound while the tunnel took nothing (an echo handler
// answering a flood of empty frames). max_output_messages bounds its entries:
// past it the send is .Pending, as for a full byte queue, and on_writable
// fires once one was written. The queue is a ring: it keeps the order across
// its wrap and writes every message once.
@(test)
ws_output_queue_bounds_its_messages :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	events := ws_memory_events(&m)
	events.on_writable = proc(s: ^WS_Session, user: rawptr) {
		m := cast(^WS_Memory)user
		m.writable += 1
	}
	ws_memory_session(t, &s, &r, &m, .Server, {max_output_messages = 3, events = events})
	defer ws_session_destroy(&s)
	testing.expect_value(t, len(s._outputs), 3)

	m.blocked = true
	for _ in 0 ..< 3 {
		testing.expect_value(t, ws_session_message_send(&s, .Text, nil), nil)
	}
	testing.expect_value(t, ws_session_message_send(&s, .Text, nil), .Pending)
	testing.expect_value(t, ws_session_message_send(&s, .Binary, []u8{1}), .Pending)
	testing.expect_value(t, s._output_count, 3)
	testing.expect_value(t, s._queued, 0)

	// The tunnel takes the first two empty frames (2 bytes each): room for
	// two more, which wrap around the ring's end.
	m.blocked = false
	m.write_budget = 2 * 2
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	testing.expect_value(t, m.writable, 1)
	testing.expect_value(t, s._output_count, 1)
	testing.expect_value(t, ws_session_message_send(&s, .Text, transmute([]u8)string("a")), nil)
	testing.expect_value(t, ws_session_message_send(&s, .Text, transmute([]u8)string("b")), nil)
	testing.expect_value(t, ws_session_message_send(&s, .Text, nil), .Pending)

	m.write_budget = 0
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	want := [?]string{"", "", "", "a", "b"}
	for text, i in want {
		header, payload, ok := ws_memory_next(&m)
		testing.expectf(t, ok && header.opcode == .Text && header.fin && string(payload) == text, "message %d is %q: %q", i, text, string(payload))
	}
	_, _, ok := ws_memory_next(&m)
	testing.expect(t, !ok, "nothing follows")
	testing.expect_value(t, s._output_count, 0)
	testing.expect_value(t, s._stats.messages_out, 5)
}

// The same with a close from on_writable: a nested pump framed the Close, the
// tunnel took part of it, and the outer pump never recorded it as sent, so a
// second Close followed.
@(test)
ws_on_writable_close_outside_a_step_sends_one_close :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	events := ws_memory_events(&m)
	events.on_writable = proc(s: ^WS_Session, user: rawptr) {
		_ = ws_session_close(s, 1000, "")
	}
	ws_memory_session(t, &s, &r, &m, .Server, {max_output_bytes = 8, max_message_bytes = 8, events = events})
	defer ws_session_destroy(&s)

	m.blocked = true
	testing.expect_value(t, ws_session_message_send(&s, .Text, transmute([]u8)string("first")), nil)
	testing.expect_value(t, ws_session_message_send(&s, .Text, transmute([]u8)string("second")), .Pending)
	// The first frame (7 bytes) and half of the 4-byte Close.
	m.blocked = false
	m.write_budget = 7 + 2
	testing.expect_value(t, ws_session_ping(&s, nil), nil)
	testing.expect_value(t, s._phase, WS_Phase.Closing)
	m.write_budget = 0
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	testing.expect(t, s._close_sent)

	header, payload, ok := ws_memory_next(&m)
	testing.expect(t, ok && header.opcode == .Text && string(payload) == "first", "the first message")
	ws_expect_close_code(t, &m, 1000)
	_, _, ok = ws_memory_next(&m)
	testing.expect(t, !ok, "one Close and nothing after it")
}

// A message above max_message_bytes is a bound reached (.Capacity), not the
// caller's configuration; a full queue is .Pending, with on_writable as its
// wake (docs/errors.md, rows 7 and 10).
@(test)
ws_message_send_kinds :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {max_message_bytes = 8})
	defer ws_session_destroy(&s)
	payload: [16]u8
	testing.expect_value(t, ws_session_message_send(&s, .Binary, payload[:]), .Capacity)
	testing.expect_value(t, ws_session_message_send(&s, .Text, []u8{0xff}), General_Error.Invalid_Config)
	testing.expect_value(t, ws_session_ping(&s, make([]u8, 126, context.temp_allocator)), General_Error.Invalid_Config)
}

// With no traffic the step arms the idle deadline; once it passed, the next
// step closes with 1001 and on_close reports a timeout.
@(test)
ws_session_idle_timeout_via_wake :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {idle_timeout = 60 * time.Second, ping_interval = -1, close_timeout = 60 * time.Second})
	defer ws_session_destroy(&s)

	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	testing.expect_value(t, m.armed, s._idle)
	testing.expect(t, m.armed != {})
	s._idle = Deadline{at = 1, epoch = r.epoch}
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	ws_expect_close_code(t, &m, 1001)
	testing.expect_value(t, m.armed, s._close_deadline)
	// The peer never answers: the close timeout aborts the transport.
	s._close_deadline = Deadline{at = 1, epoch = r.epoch}
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	testing.expect(t, m.aborted)
	testing.expect_value(t, m.close.reason, WS_Close_Reason.Timeout)
	testing.expect_value(t, m.close.peer_code, 1006)
	testing.expect(t, !m.close.clean)
}

// The close timeout measures the peer's Close after ours, so it runs from the
// moment the Close frame was written, not from ws_session_close, which writes
// the queued messages first: a queue the tunnel drained slowly was aborted
// before the Close ever went out. When the peer never answers, on_close
// reports .Timeout as the reason, as the write timeout does, with
// .Deadline_Exceeded as the error.
@(test)
ws_close_timeout_runs_from_the_close_frame :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {ping_interval = -1, close_timeout = 10 * time.Second, write_timeout = time.Hour})
	defer ws_session_destroy(&s)

	// A message queued and a close asked for while the tunnel takes nothing.
	m.blocked = true
	testing.expect_value(t, ws_session_message_send(&s, .Text, transmute([]u8)string("queued")), nil)
	testing.expect_value(t, ws_session_close(&s, 1000, "bye"), nil)
	testing.expect_value(t, s._phase, WS_Phase.Closing)
	// Twice the close timeout passes while the queue drains: a timer started at
	// ws_session_close would have fired.
	r.started._nsec -= i64(20 * time.Second)
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	testing.expect(t, !m.aborted, "the queue is still draining: no close timeout runs yet")
	testing.expect_value(t, s._phase, WS_Phase.Closing)

	// The tunnel takes everything: the message, then the Close, which starts
	// the timeout.
	m.blocked = false
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	header, payload, ok := ws_memory_next(&m)
	testing.expect(t, ok && header.opcode == .Text && string(payload) == "queued", "the queued message went first")
	ws_expect_close_code(t, &m, 1000)
	testing.expect(t, s._close_sent)
	testing.expect(t, !deadline_expired(&r, s._close_deadline), "the close timeout runs from the Close frame")
	testing.expect_value(t, m.armed, s._close_deadline)
	r.started._nsec -= i64(20 * time.Second)
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	testing.expect(t, m.aborted)
	testing.expect_value(t, m.close.reason, WS_Close_Reason.Timeout)
	testing.expect_value(t, m.close.error, .Deadline_Exceeded)
	testing.expect_value(t, m.close.code, 1000)
	testing.expect_value(t, m.close.peer_code, 1006)
	testing.expect(t, !m.close.clean)
}

// The peer's Close that came while the task was not running is read before
// the close deadline is judged: a step that runs only after the deadline
// passed ends the session cleanly, not with .Timeout.
@(test)
ws_close_timeout_spares_a_close_that_waited_for_the_step :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {ping_interval = -1, close_timeout = 60 * time.Second})
	defer ws_session_destroy(&s)

	testing.expect_value(t, ws_session_close(&s, 1000, "bye"), nil)
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	ws_expect_close_code(t, &m, 1000)
	testing.expect(t, s._close_sent)

	close: [2]u8 = {0x03, 0xe8}
	ws_memory_send(&m, true, .Close, close[:])
	m.inbound_end = true
	s._close_deadline = Deadline{at = 1, epoch = r.epoch}
	for _ in 0 ..< 4 {
		if ws_session_resume(&s) == .Done {
			break
		}
	}
	testing.expect_value(t, m.closes, 1)
	testing.expect_value(t, m.close.reason, WS_Close_Reason.Local_Close)
	testing.expect_value(t, m.close.error, nil)
	testing.expect_value(t, m.close.peer_code, 1000)
	testing.expect(t, m.close.clean)
}

// Every received byte starts the idle timeout again, a byte that does not
// yet complete a frame included: input at half the timeout keeps the session
// open past the first deadline, and silence after it closes with 1001. The
// test moves the runtime's clock, so no assertion depends on how fast the
// machine runs.
@(test)
ws_session_idle_timeout_restarts_on_input :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	// The frame timeout, which the octet below starts, is far away too.
	ws_memory_session(t, &s, &r, &m, .Server, {idle_timeout = 60 * time.Second, frame_timeout = time.Hour, ping_interval = -1})
	defer ws_session_destroy(&s)

	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	first := m.armed
	testing.expect(t, first != {} && first == s._idle)
	r.started._nsec -= i64(30 * time.Second)
	// One octet of a Ping frame's header.
	at := len(m.inbound)
	ws_memory_send(&m, true, .Ping, transmute([]u8)string("x"))
	resize(&m.inbound, at + 1)
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	second := s._idle
	testing.expect(t, second.at > first.at, "the octet moved the idle deadline")
	testing.expect_value(t, m.armed, second)

	// Past the first deadline, within the second.
	r.started._nsec -= i64(40 * time.Second)
	testing.expect(t, deadline_expired(&r, first), "the first deadline passed")
	testing.expect(t, !deadline_expired(&r, second), "the second deadline did not")
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	testing.expect_value(t, len(m.outbound), 0)
	testing.expect_value(t, s._phase, WS_Phase.Open)

	// Silence past the second deadline closes with 1001.
	r.started._nsec -= i64(60 * time.Second)
	testing.expect(t, deadline_expired(&r, second), "the second deadline passed")
	_ = ws_session_resume(&s)
	ws_expect_close_code(t, &m, 1001)
}

// Input already queued is read before the idle deadline is judged: a session
// whose task ran only after its deadline passed, while the peer's octet waited
// in the tunnel, takes the octet in and stays open, as the handshake and
// HTTP/3 deadlines do (docs/configs.md). Silence past the deadline still
// closes with 1001.
@(test)
ws_session_reads_queued_input_before_its_idle_deadline :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {idle_timeout = 60 * time.Second, ping_interval = -1})
	defer ws_session_destroy(&s)

	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	// One octet of a Ping frame's header waits, and the deadline passed before
	// the session's task ran again.
	at := len(m.inbound)
	ws_memory_send(&m, true, .Ping, transmute([]u8)string("x"))
	resize(&m.inbound, at + 1)
	passed := Deadline{at = 1, epoch = r.epoch}
	s._idle = passed
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Waiting)
	testing.expect_value(t, len(m.outbound), 0)
	testing.expect_value(t, s._phase, WS_Phase.Open)
	testing.expect(t, !deadline_expired(&r, s._idle), "the octet started the idle deadline again")

	// Nothing more comes: the passed deadline closes with 1001.
	s._idle = passed
	_ = ws_session_resume(&s)
	ws_expect_close_code(t, &m, 1001)
}

// A ping interval sends a Ping when nothing arrived for that long.
@(test)
ws_session_pings_a_quiet_peer :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {ping_interval = 30 * time.Second})
	defer ws_session_destroy(&s)

	_ = ws_session_resume(&s)
	testing.expect_value(t, m.armed, s._ping_at)
	s._ping_at = Deadline{at = 1, epoch = r.epoch}
	_ = ws_session_resume(&s)
	header, _, ok := ws_memory_next(&m)
	testing.expect(t, ok && header.opcode == .Ping, "a Ping went out")
}

// A peer that never answers the Pings: they keep going out while it stays
// silent, and the idle deadline (a Ping sent does not move it) ends the
// session with Close 1001; when the peer never answers that either, the close
// timeout aborts the transport and on_close reports .Timeout as both the
// reason and the error (docs/errors.md row 15).
@(test)
ws_session_ends_a_peer_that_answers_no_ping :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	// The timeouts are far away and the test passes each deadline by hand, so
	// no assertion depends on how fast the machine runs.
	ws_memory_session(t, &s, &r, &m, .Server, {idle_timeout = 60 * time.Second, ping_interval = 30 * time.Second, close_timeout = 60 * time.Second})
	defer ws_session_destroy(&s)

	_ = ws_session_resume(&s)
	idle := s._idle
	expired := Deadline{at = 1, epoch = r.epoch}
	for _ in 0..<2 {
		s._ping_at = expired
		_ = ws_session_resume(&s)
		header, _, ok := ws_memory_next(&m)
		testing.expect(t, ok && header.opcode == .Ping, "a Ping went out to the silent peer")
		testing.expect(t, !m.aborted && !m.finished, "the session is still open")
		testing.expect_value(t, s._phase, WS_Phase.Open)
		testing.expect_value(t, s._idle, idle)
	}

	s._idle = expired
	_ = ws_session_resume(&s)
	ws_expect_close_code(t, &m, 1001)
	s._close_deadline = expired
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	testing.expect(t, m.aborted)
	testing.expect_value(t, m.close.reason, WS_Close_Reason.Timeout)
	testing.expect_value(t, m.close.error, .Deadline_Exceeded)
	testing.expect(t, !m.close.clean)
}

// A write that takes nothing arms the write deadline and waits for room;
// one byte at a time still gets the frame out.
@(test)
ws_session_waits_for_write_room :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {max_output_bytes = 8, max_message_bytes = 8})
	defer ws_session_destroy(&s)

	m.blocked = true
	testing.expect_value(t, ws_session_message_send(&s, .Binary, transmute([]u8)string("12345")), nil)
	testing.expect_value(t, ws_session_message_send(&s, .Binary, transmute([]u8)string("67890")), .Pending)
	_ = ws_session_resume(&s)
	testing.expect(t, s._write_deadline != {} && m.armed == s._write_deadline, "the write deadline is armed")
	m.blocked, m.write_limit = false, 1
	_ = ws_session_resume(&s)
	header, payload, ok := ws_memory_next(&m)
	testing.expect(t, ok && header.opcode == .Binary && string(payload) == "12345")
	testing.expect_value(t, s._write_deadline, Deadline{})
	testing.expect_value(t, ws_session_message_send(&s, .Binary, transmute([]u8)string("67890")), nil)
}

// Calls on a session that was never initialised or bound fail without
// touching anything.
@(test)
ws_calls_on_an_unbound_session_fail :: proc(t: ^testing.T) {
	s: WS_Session
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	testing.expect_value(t, ws_session_cancel(&s), Resume_Result.Done)
	testing.expect_value(t, ws_session_message_send(&s, .Text, nil), .Not_Initialized)
	testing.expect_value(t, ws_session_close(&s, 1000, ""), .Not_Initialized)
	message: WS_Message
	testing.expect_value(t, ws_session_message_next(&s, &message), .Not_Initialized)
	testing.expect_value(t, ws_session_protocol(&s), "")
	ws_session_destroy(&s)

	testing.expect_value(t, ws_session_init(&s, .Server, {}), nil)
	testing.expect_value(t, ws_session_init(&s, .Server, {}), General_Error.Already_Initialized)
	testing.expect_value(t, ws_session_resume(&s), Resume_Result.Done)
	testing.expect_value(t, ws_session_message_send(&s, .Text, nil), .Wrong_Phase)
	testing.expect_value(t, ws_session_bind(&s, H1_Upgrade{}), .Not_Initialized)
	ws_session_destroy(&s)
	testing.expect(t, s._self == nil)
}

@(test)
ws_session_cancel_aborts_a_live_session :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {})
	defer ws_session_destroy(&s)

	_ = ws_session_resume(&s)
	testing.expect_value(t, s._phase, WS_Phase.Open)
	testing.expect_value(t, ws_session_message_send(&s, .Binary, transmute([]u8)string("payload")), nil)

	result := ws_session_cancel(&s)
	for resumes := 0; result == .Waiting && resumes < 5; resumes += 1 {
		result = ws_session_resume(&s)
	}
	testing.expect_value(t, result, Resume_Result.Done)
	testing.expect_value(t, s._close.reason, WS_Close_Reason.Cancelled)
	testing.expect_value(t, s._close.error, .Host_Cancelled)
	testing.expect_value(t, s._phase, WS_Phase.Finished)
	testing.expect_value(t, ws_session_message_send(&s, .Binary, transmute([]u8)string("after cancel")), .Handle_Closed)
	testing.expect(t, m.aborted, "the memory transport was aborted")
}

// A valid 101 whose exchange will not hand its Stream over (here a body that
// has not ended): ws_dial_finish fails as an internal fault and leaves the
// session alone. Before, it ignored h1_exchange_detach's answer and bound the
// session to a zero H1_Upgrade, which surfaced as .Invalid_Config, a caller's
// configuration error.
@(test)
ws_dial_finish_checks_the_detach :: proc(t: ^testing.T) {
	r: Runtime
	stream: Stream
	stream._self = &stream
	stream._runtime = &r
	d := new(WS_Dial)
	defer free(d)
	d._self = d
	d._stream = &stream
	d._phase = .Exchanging
	d._key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	accept := websocket.upgrade_accept(d._key)
	headers := []HTTP_Header{{"Upgrade", "websocket"}, {"Connection", "Upgrade"}, {"Sec-WebSocket-Accept", string(accept[:])}}
	x := &d._exchange
	x._self = x
	x._stream = &stream
	x._have_head = true
	x._response = {status = 101, headers = headers}
	out: WS_Session

	error := ws_dial_finish(d, &out)
	testing.expect_value(t, error, net.Connection_Error.Invalid_Operation)
	testing.expect(t, out._self == nil, "no session was left initialised")
	testing.expect_value(t, d._phase, WS_Dial_Phase.Failed)
}

// A negative ping_interval other than WS_PING_OFF is refused.
@(test)
ws_config_refuses_other_negative_ping_intervals :: proc(t: ^testing.T) {
	_, ok := ws_session_config_resolve({ping_interval = -2 * time.Second})
	testing.expect(t, !ok, "a negative interval that is not WS_PING_OFF")
	off, off_ok := ws_session_config_resolve({ping_interval = time.Duration(-1)})
	testing.expect(t, off_ok && off.ping_interval == time.Duration(-1))
}

// The upgrade offers ALPN http/1.1 itself: a dial configuration that names
// its own ALPN list is refused before anything is dialed (docs/configs.md
// section 4).
@(test)
ws_dial_refuses_a_dial_alpn :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	task := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Done},
	}
	testing.expect(t, register(&r, &task) == nil)
	d: WS_Dial
	s: Stream
	alpn := []string{ALPN_H2}
	config := WS_Dial_Config {
		dial = Dial_Config {
			host = "127.0.0.1",
			port = 443,
			deadline = deadline_after(&r, time.Second),
			tls = Dial_TLS{server_name = "example.test", next_protos = alpn},
		},
		options = {authority = "example.test"},
	}
	testing.expect_value(t, ws_dial_begin(&d, &task, &s, config), General_Error.Invalid_Config)
	testing.expect(t, d._self == nil, "nothing begun")
	// The same dial without an ALPN list gets past the configuration check.
	plain := config
	plain_dial := config.dial.?
	plain_tls := plain_dial.tls.?
	plain_tls.next_protos = nil
	plain_dial.tls = plain_tls
	plain.dial = plain_dial
	other := ws_dial_begin(&d, &task, &s, plain)
	testing.expectf(t, other != General_Error.Invalid_Config, "without ALPN: %v", other)
	ws_dial_destroy(&d)
}

// The HTTP/2 and HTTP/3 entry points check the caller's task before they read
// the request or touch the session: a call from another task is .Wrong_Task
// and leaves s as it was (never initialised here, so still not a session).
@(test)
ws_tunnel_entry_points_check_the_task_first :: proc(t: ^testing.T) {
	other: Task
	request := H2_Request{method = "CONNECT", protocol = "websocket", authority = "example.com", path = "/"}

	server: H2_Server
	server._driver.task = &other
	s: WS_Session
	_, accepted := ws_accept_h2(&server, &request, {}, &s, {})
	testing.expect_value(t, accepted, .Wrong_Task)
	testing.expect(t, s._self == nil, "ws_accept_h2 left the session alone")

	l: H3_Server
	l._task = &other
	h3_request := H3_Request{method = "CONNECT", protocol = "websocket", authority = "example.com", path = "/"}
	_, accepted = ws_accept_h3(&l, &h3_request, {}, &s, {})
	testing.expect_value(t, accepted, .Wrong_Task)
	testing.expect(t, s._self == nil, "ws_accept_h3 left the session alone")

	c: H2_Client
	c._driver.task = &other
	x: H2_Exchange
	testing.expect_value(t, ws_connect_h2(&c, &x, {authority = "example.com", path = "/"}, &s, {}), .Wrong_Task)
	testing.expect(t, s._self == nil, "ws_connect_h2 left the session alone")
}

// A send the session's budget refuses is .Capacity, and WS_Close.budget names
// the scope's reason (docs/errors.md row 8); the session goes on.
@(test)
ws_session_message_send_names_a_budget_refusal :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	scope, created := budget.create_root({bytes = 64 * 1024, streams = 4, jobs = 4})
	testing.expect_value(t, created, Budget_Scope_Error.None)
	defer budget.release_scope(&scope)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {scope = scope, max_frame_bytes = 4096, max_message_bytes = 1 << 20, max_output_bytes = 1 << 20})
	defer ws_session_destroy(&s)
	closed, _ := ws_session_closed(&s)
	testing.expect_value(t, closed.budget, Budget_Scope_Error.None)
	payload := make([]u8, 200 * 1024)
	defer delete(payload)
	testing.expect_value(t, ws_session_message_send(&s, .Binary, payload), .Capacity)
	closed, _ = ws_session_closed(&s)
	testing.expect_value(t, closed.budget, Budget_Scope_Error.Limit_Exceeded)
}

// The accept policy's refusals (RFC 6455 section 4.2.1): an Origin the policy
// rejects, or any Origin without an origin callback, is 403; a subprotocol
// choice that refuses, or names a subprotocol the client did not offer, is
// 400. A request without Origin passes without a callback, and the choice
// returned is the offered string.
@(test)
ws_policy_apply_refusals :: proc(t: ^testing.T) {
	loopback :: proc(origin: string, user: rawptr) -> bool {
		return origin == "http://127.0.0.1"
	}
	refuse :: proc(offered: []string, user: rawptr) -> (string, bool) {
		return "", false
	}
	unoffered :: proc(offered: []string, user: rawptr) -> (string, bool) {
		return "mqtt", true
	}
	first :: proc(offered: []string, user: rawptr) -> (string, bool) {
		return "chat", true
	}
	offered := []string{"chat", "superchat"}
	rows := []struct {
		policy:  WS_Accept_Policy,
		request: websocket.Upgrade_Request,
		status:  int,
		upgrade: websocket.Upgrade_Error,
		chosen:  string,
	} {
		{{origin = loopback}, {origin = "http://evil.example", has_origin = true}, 403, .Invalid_Origin, ""},
		{{}, {origin = "http://127.0.0.1", has_origin = true}, 403, .Invalid_Origin, ""},
		{{}, {}, 0, .None, ""},
		{{origin = loopback}, {origin = "http://127.0.0.1", has_origin = true}, 0, .None, ""},
		{{choose_subprotocol = refuse}, {subprotocols = offered}, 400, .Unoffered_Subprotocol, ""},
		{{choose_subprotocol = unoffered}, {subprotocols = offered}, 400, .Unoffered_Subprotocol, ""},
		{{choose_subprotocol = first}, {subprotocols = offered}, 0, .None, "chat"},
	}
	for row, i in rows {
		chosen, refusal := ws_policy_apply(row.policy, row.request)
		testing.expectf(t, refusal.status == row.status && refusal.upgrade == row.upgrade, "row %d: %d %v", i, refusal.status, refusal.upgrade)
		testing.expectf(t, chosen == row.chosen, "row %d: chose %q", i, chosen)
		if row.chosen != "" {
			testing.expectf(t, raw_data(chosen) == raw_data(offered[0]), "row %d: the choice is the offered string", i)
		}
	}
}

// A Text frame whose first bytes are not UTF-8 closes with 1007 as soon as
// they arrive, while the rest of its payload is still on the wire (RFC 6455
// §8.1, Autobahn 6.4.3 and 6.4.4).
@(test)
ws_session_invalid_utf8_fails_mid_frame :: proc(t: ^testing.T) {
	r: Runtime
	ws_test_runtime(t, &r)
	defer destroy(&r)
	m: WS_Memory
	defer ws_memory_free(&m)
	s: WS_Session
	ws_memory_session(t, &s, &r, &m, .Server, {})
	defer ws_session_destroy(&s)

	payload: [64]u8
	for &b in payload {
		b = 'a'
	}
	payload[2] = 0xc0
	wire: [128]u8
	n, error := websocket.frame_encode(wire[:], true, .Text, payload[:], {1, 2, 3, 4}, true)
	testing.expect_value(t, error, websocket.Frame_Error.None)
	// The header (2 bytes + 4 of mask) and the first 8 payload bytes only.
	testing.expect(t, n > 14)
	append(&m.inbound, ..wire[:14])
	_ = ws_session_resume(&s)
	ws_expect_close_code(t, &m, 1007)
	testing.expect_value(t, len(m.messages), 0)
	testing.expect_value(t, s._close.message, websocket.Message_Error.Invalid_UTF8)
}

// The Error each way a session can end maps to, from its WS_Close alone: the
// recorded Error first, else the reason's, else .Handle_Closed.
@(test)
ws_end_error_maps_each_reason :: proc(t: ^testing.T) {
	Row :: struct {
		close: WS_Close,
		want:  Error,
	}
	rows := []Row {
		{{reason = .Peer_Close, clean = true}, .EOF},
		{{reason = .Refused}, .Policy_Refused},
		{{reason = .Protocol_Error}, protocol_failed()},
		{{reason = .Invalid_Data}, protocol_failed()},
		{{reason = .Too_Big}, .Capacity},
		{{reason = .Timeout}, .Deadline_Exceeded},
		{{reason = .Cancelled}, .Host_Cancelled},
		{{reason = .Transport, error = .Peer_Reset}, .Peer_Reset},
		{{reason = .Peer_Close, error = .Deadline_Exceeded}, .Deadline_Exceeded},
		{{reason = .Local_Close, clean = true}, .Handle_Closed},
		{{}, .Handle_Closed},
	}
	for row in rows {
		testing.expectf(t, ws_end_error(row.close) == row.want, "%v: %v, want %v", row.close.reason, ws_end_error(row.close), row.want)
	}
	session: WS_Session
	session._close = {reason = .Too_Big}
	testing.expect_value(t, ws_session_end_error(&session), Error(.Capacity))
}
