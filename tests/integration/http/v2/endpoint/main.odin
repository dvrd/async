package main
import h2 "shared:async/http/v2"
import hp "shared:async/http/hpack"
import rt "base:runtime"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "shared:async/owned"
import "shared:async/budget"
import "core:strconv"
import "core:strings"
import "core:time"

// One program plays either side of the interop suite: the server curl drives,
// or the client of the nghttp2 peer. The suite builds it once per role.
ROLE :: h2.Role.Client when #config(HTTP2_CLIENT, false) else h2.Role.Server
Record :: struct {
	handle:       h2.Stream_Handle,
	method:       [64]u8,
	method_n:     int,
	path:         [128]u8,
	path_n:       int,
	opened,
	headers_sent,
	request_done,
	done,
	trailers_sent,
	trailer_seen,
	request_trailer,
	cancel,
	reset_sent:   bool,
	body_total,
	body_at,
	received,
	target:       int,
	// Body octets received and not read yet (they wait in the engine), and
	// all that arrived.
	unread,
	arrived:      int,
	chunk:        owned.Chunk,
	held:         bool,
	hold_once:    bool,
	ended:        bool,
	hold_started: time.Tick,
	held_amount:  u32,
	large:        int,
	done_ms:      i64,
}
State :: struct {
	c:                                                                   h2.Connection,
	socket:                                                              net.TCP_Socket,
	allocator:                                                           mem.Allocator,
	scope:                                                               budget.Scope,
	records:                                                             [32]Record,
	count, expected, completed, headers_started:                         int,
	input:                                                               [65536]u8,
	input_at, input_n:                                                   int,
	ready, tuned, ping_sent, shutdown, remote_eof:                       bool,
	scratch:                                                             [16384]u8,
	ping:                                                                h2.Ping_Token,
	settings_updates, ping_acks, resets, goaways, window_blocks, writes: int,
	started:                                                             time.Tick,
	large:                                                               []u8,
	held_release_ms:                                                     i64,
	// Stream 3 was done while stream 1's window was still held.
	cheap_done_in_hold:                                                  bool,
	cheap_done_ms:                                                       i64,
	diagnostic_ms:                                                       i64,
}
method :: proc(r: ^Record) -> string {return string(r.method[:r.method_n])}
path :: proc(r: ^Record) -> string {return string(r.path[:r.path_n])}
// The ?bytes= of a path, as the nghttp2 peer reads it, or fallback.
query_bytes :: proc(p: string, fallback: int) -> int {
	at := strings.index(p, "bytes=")
	if at < 0 {
		return fallback
	}
	n, ok := strconv.parse_int(p[at + 6:])
	return n if ok else fallback
}
set_request :: proc(r: ^Record, m, p: string, body, target: int, cancel: bool = false) {
	assert(len(m) <= len(r.method) && len(p) <= len(r.path))
	r.method_n = copy(r.method[:], transmute([]u8)m)
	r.path_n = copy(r.path[:], transmute([]u8)p)
	r.body_total = body
	r.target = target
	r.cancel = cancel
}
elapsed :: proc(s: ^State) -> i64 {return i64(time.tick_since(s.started) / time.Millisecond)}
lookup :: proc(s: ^State, handle: h2.Stream_Handle) -> ^Record {
	for &r in s.records[:s.count] {
		if r.handle == handle {
			return &r
		}
	}

	return nil
}
finish_record :: proc(s: ^State, r: ^Record) {
	if r.done {
		return
	}; r.done = true; r.done_ms = elapsed(s); s.completed += 1
	fmt.printf(
		"{{\"event\":\"stream_done\",\"role\":\"%s\",\"stream\":%d,\"received\":%d,\"sent\":%d,\"reset\":%v,\"ms\":%d}}\n",
		ROLE,
		r.handle.stream_id,
		r.received,
		r.body_at,
		r.reset_sent,
		r.done_ms,
	)

	when ROLE == .Client {
		if r.handle.stream_id == 3 {
			s.cheap_done_ms = r.done_ms
		}
	}
}
// stream_gone reports a send refused because the peer already ended the
// stream: curl resets a stream at --max-filesize, so a send racing that reset
// finds the stream closed. The Reset_Event follows and finds the record done.
// Only the server meets it: the nghttp2 peer never resets a stream mid-body.
stream_gone :: proc(error: h2.Error) -> bool {
	return ROLE == .Server && (error == h2.HTTP2_Error.Closed || error == .Invalid_State || error == .Invalid_Input)
}
// abandon_record drops what a record still holds once its stream is gone.
abandon_record :: proc(s: ^State, r: ^Record) {
	r.reset_sent = true
	owned.destroy(&r.chunk)
	_ = h2.connection_read_drop(&s.c, r.handle)
	finish_record(s, r)
}
// Reads what a client record's stream holds, unless it is held, checking
// the body's pattern.
read_record :: proc(s: ^State, r: ^Record) {
	when ROLE == .Client {
		for !r.held {
			n, read := h2.connection_read(&s.c, r.handle, s.scratch[:])
			assert(read == nil)
			if n == 0 {
				break
			}
			for byte, i in s.scratch[:n] {assert(byte == u8('a' + (r.received + i) % 23))}
			r.received += n
		}
	}
}
// Finishes a client record whose stream ended, once all of it was read.
end_record :: proc(s: ^State, r: ^Record) {
	when ROLE == .Client {
		if !r.ended || r.held || r.cancel || r.done {
			return
		}
		read_record(s, r)
		assert(r.received == r.target && r.arrived == r.target && r.headers_sent && r.trailer_seen)
		finish_record(s, r)
	}
}
poll_events :: proc(s: ^State) -> bool {
	progress := false

	for {
		event, ok := h2.connection_poll(&s.c)

		if !ok {
			break
		}

		progress = true
		taken := false

		switch value in event.payload {
		case h2.Ready_Event:
			s.ready = true
		case h2.Peer_Settings_Event:
			s.settings_updates += 1
		case h2.Ping_Ack_Event:
			s.ping_acks += 1
		case h2.Headers_Event:
			r := lookup(s, value.stream)

			when ROLE == .Server {
				if value.kind != .Trailers && r == nil {
					assert(s.count < len(s.records))
					r = &s.records[s.count]
					s.count += 1
					s.headers_started += 1
					r.handle = value.stream
					r.opened = true
					set_request(r, value.summary.method, value.summary.path, 0, 0)
					p := path(r)

					if strings.starts_with(p, "/stream") {
						r.target = query_bytes(p, 262144)
					}

					if strings.starts_with(p, "/cancel") {
						r.target = 8 * 1024 * 1024
						r.cancel = true
					}

					if strings.starts_with(p, "/headers") {
						r.large = 50000
					}

					if method(r) == "HEAD" {
						r.target = 0
					}

					fmt.printf(
						"{{\"event\":\"request\",\"stream\":%d,\"method\":\"%s\",\"path\":\"%s\"}}\n",
						value.wire_stream_id,
						method(r),
						path(r),
					)
				}
			}

			assert(r != nil)

			if value.kind == .Trailers {
				r.trailer_seen = true
			} else {
				when ROLE == .Client {
					assert(value.summary.status == 200)
					r.headers_sent = true
				}
			}

			for field in value.summary.fields {
				if field.name == "x-peer-large" {
					r.large = len(field.value)
				}

				if field.name == "x-native-trailer" && field.value == "done" {
					r.request_trailer = true
				}

				when ROLE == .Client {
					if field.name == "x-peer-trailer" && field.value == "done" {
						r.trailer_seen = true
					}

					if field.name == "x-seen-trailer" && field.value == "done" {
						r.request_trailer = true
					}
				}
			}
		case h2.Data_Event:
			r := lookup(s, value.stream)
			assert(r != nil)

			when ROLE == .Client {
				r.arrived += int(value.octets)

				// Stream 1's first DATA starts a hold: nothing of the stream is
				// read, so its credit stays with this side, for 200 ms.
				if r.handle.stream_id == 1 && !r.hold_once {
					r.hold_once = true
					r.held = true
					r.hold_started = time.tick_now()
					r.held_amount = value.octets
					fmt.printf(
						"{{\"event\":\"window_hold\",\"stream\":1,\"bytes\":%d,\"ms\":%d}}\n",
						r.held_amount,
						elapsed(s),
					)
				}
				read_record(s, r)

				if r.cancel && !r.reset_sent {
					error := h2.connection_reset(&s.c, r.handle, .Cancel)
					assert(error == nil)
					r.reset_sent = true
				}
			} else {
				r.unread += int(value.octets)
				r.received += int(value.octets)
			}
		case h2.Stream_End_Event:
			r := lookup(s, value.stream)
			assert(r != nil)

			when ROLE == .Client {
				r.ended = true
				end_record(s, r)
			} else {
				r.request_done = true
			}
		case h2.Reset_Event:
			s.resets += 1
			r := lookup(s, value.stream)

			if r != nil {
				r.reset_sent = true
				owned.destroy(&r.chunk)
				r.unread = 0
				finish_record(s, r)
			}
		case h2.Goaway_Event:
			s.goaways += 1
		case h2.Not_Processed_Event:
			assert(false, "independent peer did not process request")
		case h2.Promise_Event:
			assert(false, "push not requested by this transport fixture")
		case h2.Terminal_Event:
			fmt.eprintf("terminal %v\n", value.error); assert(false)
		}

		if !taken {
			assert(h2.connection_event_release(&s.c, event.token) == nil)
		}
	}

	return progress
}
client_open :: proc(s: ^State, r: ^Record) -> bool {
	number: [32]u8
	length := fmt.bprintf(number[:], "%d", r.body_total)
	fields := [7]hp.Field {
		{":method", method(r), false},
		{":scheme", "https", false},
		{":authority", "localhost", false},
		{":path", path(r), false},
		{"content-length", length, false},
		{"x-native", "codec", false},
		{"trailer", "x-native-trailer", false},
	}

	n := 6

	if r.body_total > 0 {
		n = 7
	}

	handle, error := h2.connection_open(&s.c, fields[:n], r.body_total == 0)

	if error == h2.HTTP2_Error.Limit_Exceeded {
		return false
	}; assert(error == nil); r.handle = handle; r.opened = true; return true
}
server_headers :: proc(s: ^State, r: ^Record) -> bool {
	fields := [9]hp.Field {
		{":status", "200", false},
		{"content-type", "application/octet-stream", false},
		{"x-peer-protocol", "HTTP/2.0", false},
		{"x-peer-method", method(r), false},
		{"x-repeated", "one", false},
		{"x-repeated", "two", false},
		{"trailer", "x-peer-trailer, x-peer-bytes, x-seen-trailer", false},
		{"x-peer-large", string(s.large), false},
		{"content-length", "", false},
	}

	n := 7

	if r.large > 0 {
		n = 8
	}

	number: [32]u8

	if r.target > 0 {
		fields[n] = {"content-length", fmt.bprintf(number[:], "%d", r.target), false}
		n += 1
	}

	error := h2.connection_send_headers(&s.c, r.handle, fields[:n], false)

	if error == h2.HTTP2_Error.Limit_Exceeded {
		return false
	}

	if stream_gone(error) {
		abandon_record(s, r)
		return true
	}; assert(error == nil); r.headers_sent = true; return true
}
submit_chunk :: proc(s: ^State, r: ^Record, amount: int) -> bool {
	if len(r.chunk.storage) == 0 {
		chunk, error := owned.allocate(amount, s.allocator)
		assert(error == nil)
		r.chunk = chunk
		for &b, i in r.chunk.data {b = u8('a' + (r.body_at + i) % 23)}
	}

	error := h2.connection_send_data(&s.c, r.handle, &r.chunk, false)

	if error == h2.HTTP2_Error.Limit_Exceeded {
		return false
	}

	if stream_gone(error) {
		abandon_record(s, r)
		return true
	}; assert(error == nil); r.body_at += amount; return true
}
app_step :: proc(s: ^State) -> bool {
	progress := false

	for &r in s.records[:s.count] {
		if r.done {
			continue
		}

		when ROLE == .Client {
			if !r.opened {
				if client_open(s, &r) {
					progress = true
				}; continue
			}

			// The hold lasts until the sibling stream 3 is done, or 30 s (a
			// hang guard): a held window that stalled the siblings ends at
			// the guard with stream 3 not done. It was 200 ms, and on a
			// loaded host stream 3 took 435 ms beside an unstalled hold.
			if r.held && (s.cheap_done_ms > 0 || time.tick_since(r.hold_started) >= 30 * time.Second) {
				r.held = false
				s.cheap_done_in_hold = s.cheap_done_ms > 0
				read_record(s, &r)
				end_record(s, &r)
				s.held_release_ms = elapsed(s)
				progress = true
				fmt.printf("{{\"event\":\"window_release\",\"stream\":1,\"ms\":%d}}\n", s.held_release_ms)
			}

			if r.cancel || r.body_total == 0 {
				continue
			}

			if r.body_at < r.body_total {
				if submit_chunk(s, &r, min(4096, r.body_total - r.body_at)) {
					progress = true
				}; continue
			}

			if !r.trailers_sent {
				fields := [1]hp.Field{{"x-native-trailer", "done", false}}
				error := h2.connection_send_trailers(&s.c, r.handle, fields[:])

				if error == h2.HTTP2_Error.Limit_Exceeded {
					continue
				}

				assert(error == nil)
				r.trailers_sent = true
				progress = true
			}
		} else {
			if !r.headers_sent {
				if server_headers(s, &r) {
					progress = true
				}; continue
			}

			// A chunk kept after .Limit_Exceeded is the echo's only when this
			// record echoes (target 0); a download keeps its own and sends below.
			if r.unread > 0 || r.target == 0 && len(r.chunk.storage) > 0 {
				if strings.contains(path(&r), "delay=200") && elapsed(s) < 250 {
					continue
				}

				if r.target == 0 {
					if len(r.chunk.storage) == 0 {
						size := min(r.unread, len(s.scratch))
						chunk, error := owned.allocate(size, s.allocator); assert(error == nil)
						n, read := h2.connection_read(&s.c, r.handle, chunk.data); assert(read == nil && n == size)
						r.unread -= n; r.chunk = chunk
					}

					n := len(r.chunk.data)
					error := h2.connection_send_data(&s.c, r.handle, &r.chunk, false)

					if error == h2.HTTP2_Error.Limit_Exceeded {
						continue
					}

					if stream_gone(error) {
						abandon_record(s, &r)
						progress = true
						continue
					}

					assert(error == nil)
					r.body_at += n
				}

				// A body the server does not echo is read and dropped.
				for r.target != 0 && r.unread > 0 {
					n, read := h2.connection_read(&s.c, r.handle, s.scratch[:]); assert(read == nil && n > 0)
					r.unread -= n
				}
				progress = true
				continue
			}

			if r.target > 0 && r.body_at < r.target {
				if submit_chunk(s, &r, min(4096, r.target - r.body_at)) {
					progress = true
				}; continue
			}

			if r.request_done && !r.trailers_sent {
				number: [32]u8
				fields := [3]hp.Field {
					{"x-peer-trailer", "done", false},
					{"x-peer-bytes", fmt.bprintf(number[:], "%d", r.body_at), false},
					{"x-seen-trailer", "", false},
				}

				if r.request_trailer {
					fields[2].value = "done"
				}

				error := h2.connection_send_trailers(&s.c, r.handle, fields[:])

				if error == h2.HTTP2_Error.Limit_Exceeded {
					continue
				}

				if stream_gone(error) {
					abandon_record(s, &r)
					progress = true
					continue
				}

				assert(error == nil)
				r.trailers_sent = true
				finish_record(s, &r)
				progress = true
			}
		}
	}

	return progress
}
write_output :: proc(s: ^State) -> bool {
	progress := false
	widths := [3]int{997, 4093, 257}

	for _ in 0 ..< 64 {
		view, ok := h2.connection_output_front(&s.c)

		if !ok {
			break
		}

		n, error := net.send_tcp(s.socket, view.bytes[:min(len(view.bytes), widths[s.writes % 3])])

		// A partial write reports its octets with .Would_Block: advance by
		// them, or the engine hands them out again and the wire repeats them.
		if error == .Would_Block {
			assert(h2.connection_output_advance(&s.c, view.token, max(n, 0)) == nil)
			break
		}

		if error != .None {
			assert(h2.connection_output_advance(&s.c, view.token, max(n, 0)) == nil); s.remote_eof = true; break
		}; assert(n > 0); assert(h2.connection_output_advance(&s.c, view.token, n) == nil); s.writes += 1
		progress = true
	}

	return progress
}
run :: proc(socket: net.TCP_Socket, expected: int, allocator: mem.Allocator) -> bool {
	scope, error := budget.create_root({bytes = 64_000_000, streams = 32}, allocator)
	assert(error == .None)
	s := new(State, allocator)
	s.socket = socket
	s.allocator = allocator
	s.scope = scope
	s.expected = expected
	s.started = time.tick_now()
	s.large = make([]u8, 50000, allocator)
	for &b, i in s.large {b = u8('a' + i % 23)}
	limits := h2.DEFAULT_LIMITS
	limits.streams = 32
	limits.reserved_streams = 0
	limits.events = 16
	limits.control_frames = 8
	limits.pending_settings = 4
	limits.pending_pings = 4
	limits.frame_payload_bytes = 16384
	limits.header_block_bytes = 131072
	limits.header_list_bytes = 131072
	limits.header_fields = 64
	limits.body_chunks = 64
	limits.retained_body_bytes = 2_000_000
	limits.work_per_feed = 4096
	assert(
		h2.connection_init(&s.c, {role = ROLE, scope = scope, limits = limits, initial_stream_capacity = 32}, {header_sections = 8, control_frame_bytes = 16384, enable_push = false}, allocator) ==
		nil,
	)
	assert(net.set_blocking(socket, false) == .None)

	when ROLE == .Client {
		s.count = 6
		s.expected = 6
		// Large enough both ways for the receivers' batched WINDOW_UPDATEs
		// (half a 1 MiB window) to go out several times.
		set_request(&s.records[0], "GET", "/stream?bytes=8388608", 0, 8388608)
		set_request(&s.records[1], "GET", "/echo", 0, 0)
		set_request(&s.records[2], "CUSTOM", "/echo?delay=200", 1048576, 1048576)
		set_request(&s.records[3], "GET", "/headers", 0, 0)
		set_request(&s.records[4], "POST", "/echo", 8193, 8193)
		set_request(&s.records[5], "GET", "/cancel?bytes=8388608", 0, 0, true)
	}

	successful := false

	for time.tick_since(s.started) < 40 * time.Second {
		progress := false

		if s.input_at == s.input_n && !s.remote_eof {
			n, e := net.recv_tcp(socket, s.input[:])

			if e == .None {
				if n == 0 {
					s.remote_eof = true
				} else {
					s.input_at = 0; s.input_n = n; progress = true
				}
			} else {
				assert(e == .Would_Block || e == .Interrupted || e == .Connection_Closed); if e == .Connection_Closed {
					s.remote_eof = true
				}
			}
		}

		if !s.remote_eof || s.input_at < s.input_n {
			previous := s.input_at
			received := h2.connection_feed(&s.c, s.input[s.input_at:s.input_n], 4096)
			assert(received.error == nil)
			s.input_at += received.consumed
			for &b in s.input[previous:s.input_at] {b = 0xdd}
			progress = progress || received.work_used > 0 || received.consumed > 0
		}

		progress = poll_events(s) || progress
		control, ok := h2.connection_control_stats(&s.c)
		assert(ok)

		if s.ready && !s.tuned && control.settings_pending == 0 {
			entries := [2]h2.Setting {
				{.Initial_Window_Size, 1024 if ROLE == .Client else 32768},
				{.Max_Header_List_Size, 131072},
			}

			_, e := h2.connection_submit_settings(&s.c, entries[:])

			if e == nil {
				s.tuned = true; progress = true
			} else {
				assert(e == h2.HTTP2_Error.Limit_Exceeded)
			}
		}

		if s.tuned && control.settings_pending == 0 && !s.ping_sent {
			token, e := h2.connection_submit_ping(&s.c)

			if e == nil {
				s.ping = token; s.ping_sent = true; progress = true
			} else {
				assert(e == h2.HTTP2_Error.Limit_Exceeded)
			}
		}

		when ROLE == .Server {
			if s.ready {
				progress = app_step(s) || progress
			}
		} else {
			if s.tuned && control.settings_pending == 0 {
				progress = app_step(s) || progress
			}
		}

		when ROLE == .Server {
			if !s.shutdown && s.headers_started >= s.expected {
				e := h2.connection_shutdown_begin(&s.c)

				if e == nil {
					s.shutdown = true; progress = true
				} else {
					assert(e == h2.HTTP2_Error.Limit_Exceeded)
				}
			}
		} else {
			if !s.shutdown && s.completed == s.expected {
				e := h2.connection_shutdown_begin(&s.c)

				if e == nil {
					s.shutdown = true; progress = true
				} else {
					assert(e == h2.HTTP2_Error.Limit_Exceeded)
				}
			}
		}

		flushed := h2.connection_flush(&s.c, 16384)
		assert(flushed.error == nil)

		if flushed.reason == .Window {
			s.window_blocks += 1
		}

		progress = progress || flushed.work_used > 0
		life := h2.connection_lifecycle(&s.c, 32)
		assert(life.error == nil)
		progress = progress || life.work_used > 0
		progress = poll_events(s) || progress
		progress = write_output(s) || progress

		if elapsed(s) - s.diagnostic_ms >= 1000 {
			s.diagnostic_ms = elapsed(s)
			stats, _ := h2.connection_stats(&s.c)
			fmt.eprintf(
				"diag role=%v ms=%d count=%d done=%d input=%d/%d pendingSettings=%d eventBorrow=%v r0_pending=%v r0_headers=%v r0_rx=%d r0_tx=%d flush=%v/%v life=%v/%v\n",
				ROLE,
				s.diagnostic_ms,
				s.count,
				s.completed,
				s.input_at,
				s.input_n,
				control.settings_pending,
				stats.event_borrowed,
				s.records[0].unread > 0,
				s.records[0].headers_sent,
				s.records[0].received,
				s.records[0].body_at,
				flushed.status,
				flushed.reason,
				life.status,
				life.reason,
			)
		}

		shutdown, sh := h2.connection_shutdown_status(&s.c)
		assert(sh)

		if s.completed == s.expected && (shutdown.phase == .Complete || s.remote_eof) {
			successful = true
			break
		}

		if s.remote_eof && s.completed < s.expected {
			fmt.eprintf("early EOF role=%v complete=%d/%d\n", ROLE, s.completed, s.expected)
			break
		}

		if !progress {
			time.sleep(time.Millisecond)
		}
	}

	max_large := 0
	for r in s.records[:s.count] {max_large = max(max_large, r.large)}
	fmt.printf(
		"{{\"event\":\"result\",\"role\":\"%s\",\"success\":%v,\"completed\":%d,\"expected\":%d,\"settings\":%d,\"ping_acks\":%d,\"resets\":%d,\"goaways\":%d,\"send_window_blocks\":%d,\"window_release_ms\":%d,\"cheap_done_ms\":%d,\"large_header\":%d}}\n",
		ROLE,
		successful,
		s.completed,
		s.expected,
		s.settings_updates,
		s.ping_acks,
		s.resets,
		s.goaways,
		s.window_blocks,
		s.held_release_ms,
		s.cheap_done_ms,
		max_large,
	)

	when ROLE == .Client {
		assert(s.records[3].large >= 50000)
		assert(s.records[4].request_trailer)
		assert(s.held_release_ms > 0 && s.cheap_done_ms > 0 && s.cheap_done_in_hold)
		assert(s.window_blocks > 0 && s.ping_acks > 0)
	}

	assert(h2.connection_destroy(&s.c) == nil)
	for &r in s.records {owned.destroy(&r.chunk)}
	delete(s.large, allocator)
	snapshot, se := budget.snapshot(scope)
	assert(se == .None && snapshot.used == budget.Usage{})
	budget.release_scope(&scope)
	free(s, allocator)

	return successful
}
main :: proc() {
	assert(len(os.args) >= 3)
	port, parsed := strconv.parse_int(os.args[1])
	assert(parsed)
	expected := 1

	if len(os.args) > 3 {
		n, ok := strconv.parse_int(os.args[3]); assert(ok); expected = n
	}

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	socket: net.TCP_Socket

	when ROLE == .Server {
		listener, e := net.listen_tcp({net.IP4_Loopback, port})
		assert(e == nil)
		endpoint, be := net.bound_endpoint(listener)
		assert(be == .None)
		fmt.printf("{{\"event\":\"ready\",\"role\":\"server\",\"address\":\"127.0.0.1:%d\"}}\n", endpoint.port)
		accepted, _, ae := net.accept_tcp(listener)
		assert(ae == .None)
		socket = accepted
	} else {
		connected, e := net.dial_tcp(net.IP4_Loopback, port)
		assert(e == nil)
		socket = connected
	}

	success := run(socket, expected, allocator)
	net.close(socket)
	when ROLE == .Server {net.close(listener)}
	assert(track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
	mem.tracking_allocator_destroy(&track)
	fmt.printf("{{\"event\":\"cleanup\",\"success\":%v,\"heap\":0,\"scope\":0}}\n", success)
	assert(success)
}
