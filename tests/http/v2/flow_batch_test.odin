package http2

// The receiver returns flow-control credit in batches: a WINDOW_UPDATE once
// the credit a window has not returned reaches half its size
// (control_credit_threshold), not one per DATA frame. A peer that obeys the
// windows is driven against a server engine; it sends whenever both windows
// allow and must never be left waiting for credit the engine holds.

import rt "base:runtime"
import "core:log"
import "shared:async/budget"
import "core:testing"

// A server engine and a peer that keeps its send windows from what it reads.
@(private = "file")
Fb :: struct {
	c:            Connection,
	inbox:        [dynamic]u8,
	at:           int,
	out:          [dynamic]u8,
	parsed:       int,
	// The peer's send windows: the connection's and each stream's.
	conn_avail:   i64,
	stream_avail: [64]i64,
	peer_iw:      i64,
	// WINDOW_UPDATE frames and their increments by stream id, the first
	// connection update (the raise past 65535) apart.
	updates:      [64]int,
	credit:       [64]i64,
	raise:        i64,
	// DATA octets the peer sent (frame lengths, padding included), per stream.
	sent:         [64]i64,
	// DATA octets the application was handed.
	got:          int,
	// The application takes DATA and does not consume it: all of it, or
	// that of the streams marked unread.
	pause:        bool,
	unread:       [64]bool,
	// Events the application saw, per stream: HEADERS (requests and
	// trailers) and resets; and PING acknowledgements the server wrote.
	headers:      [64]int,
	resets:       [64]int,
	ping_acks:    int,
	// RST_STREAM frames the server wrote, and the last code, per stream.
	rsts:         [64]int,
	rst_code:     [64]u32,
	// Octets of each stream the application left unread (pause, unread).
	held:         [64]int,
	scratch:      [16384]u8,
	settings:     int,
	// Above zero: the application consumes each DATA frame in reads of this
	// many octets.
	piece:        int,
	reads:        int,
}

@(private = "file")
fb_frame :: proc(f: ^Fb, kind: u8, flags: u8, stream: u32, payload: []u8) {
	n := len(payload)
	header := [9]u8{u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream)}
	append(&f.inbox, ..header[:])
	append(&f.inbox, ..payload)
}

@(private = "file")
fb_get32 :: proc(b: []u8) -> u32 {
	return u32(b[0]) << 24 | u32(b[1]) << 16 | u32(b[2]) << 8 | u32(b[3])
}

// Reads what the server wrote: WINDOW_UPDATEs widen the peer's windows, a
// SETTINGS changes its stream windows and is acknowledged.
@(private = "file")
fb_take :: proc(f: ^Fb) -> bool {
	progress := false
	for {
		parts: [8][]u8
		token, count := connection_output_gather(&f.c, parts[:])
		if count == 0 {
			break
		}
		n := 0
		for part in parts[:count] {
			append(&f.out, ..part)
			n += len(part)
		}
		assert(connection_output_advance(&f.c, token, n).kind == .None)
		progress = true
	}
	for f.parsed + 9 <= len(f.out) {
		b := f.out[f.parsed:]
		n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
		if f.parsed + 9 + n > len(f.out) {
			break
		}
		id := fb_get32(b[5:9]) & 0x7fffffff
		payload := b[9:9 + n]
		switch b[3] {
		case 8:
			increment := i64(fb_get32(payload) & 0x7fffffff)
			assert(increment >= 1, "a WINDOW_UPDATE increments by at least 1")
			if id == 0 {
				if f.raise == 0 && f.updates[0] == 0 && f.credit[0] == 0 && f.got == 0 {
					f.raise = increment
				} else {
					f.updates[0] += 1
					f.credit[0] += increment
				}
				f.conn_avail += increment
			} else if id < len(f.stream_avail) {
				f.updates[id] += 1
				f.credit[id] += increment
				f.stream_avail[id] += increment
			}
		case 6:
			if b[4] & 1 != 0 {
				f.ping_acks += 1
			}
		case 3:
			if id < len(f.rsts) {
				f.rsts[id] += 1
				f.rst_code[id] = fb_get32(payload)
			}
		case 4:
			if b[4] & 1 == 0 {
				f.settings += 1
				for i := 0; i + 6 <= n; i += 6 {
					if u16(payload[i]) << 8 | u16(payload[i + 1]) == 4 {
						iw := i64(fb_get32(payload[i + 2:i + 6]))
						for &avail in f.stream_avail {
							avail += iw - f.peer_iw
						}
						f.peer_iw = iw
					}
				}
				fb_frame(f, 4, 1, 0, nil)
			}
		}
		f.parsed += 9 + n
	}
	return progress
}

// Serves the engine's credit and writes without new input.
@(private = "file")
fb_serve :: proc(f: ^Fb) {
	for _ in 0 ..< 16 {
		idle := connection_feed(&f.c, nil, 1 << 20)
		assert(idle.error.kind == .None)
		if !fb_take(f) && idle.status != .Yield {
			return
		}
	}
}

// One turn of a transport loop; true on progress.
@(private = "file")
fb_round :: proc(f: ^Fb) -> bool {
	progress := fb_take(f)
	if f.at < len(f.inbox) {
		result := connection_feed(&f.c, f.inbox[f.at:], 1 << 20)
		assert(result.error.kind == .None)
		f.at += result.consumed
		progress = progress || result.consumed > 0
		// More streams than the engine's first metadata slots, as a facade
		// grows them (h2_driver_grow).
		if result.status == .Backpressure && result.reason == .Metadata {
			stats, _ := connection_stats(&f.c)
			if stats.metadata_capacity < stats.max_stream_capacity {
				assert(connection_reserve_streams(&f.c, min(stats.max_stream_capacity, 2 * stats.metadata_capacity)).kind == .None)
				progress = true
			}
		}
	}
	for {
		view, ok := connection_poll(&f.c)
		if !ok {
			break
		}
		progress = true
		#partial switch event in view.payload {
		case Headers_Event:
			if int(event.wire_stream_id) < len(f.headers) {
				f.headers[event.wire_stream_id] += 1
			}
		case Reset_Event:
			if int(event.wire_stream_id) < len(f.resets) {
				f.resets[event.wire_stream_id] += 1
			}
		}
		if event, is_data := view.payload.(Data_Event); is_data {
			f.got += int(event.octets)
			assert(connection_event_release(&f.c, view.token).kind == .None)
			if f.pause || int(event.wire_stream_id) < len(f.unread) && f.unread[event.wire_stream_id] {
				f.held[event.wire_stream_id] += int(event.octets)
				continue
			}
			// The stream's octets come out in arrival order: reading as many as
			// this event brought leaves what was held unread.
			piece := f.piece if f.piece > 0 else len(f.scratch)
			for left := int(event.octets); left > 0; {
				n, read := connection_read(&f.c, event.stream, f.scratch[:min(piece, left)])
				assert(read.kind == .None && n > 0)
				left -= n
				if f.piece > 0 {
					f.reads += 1
					// Each read is its own turn of the loop: the credit it
					// returns is served before the next read.
					fb_serve(f)
				}
			}
			continue
		}
		assert(connection_event_release(&f.c, view.token).kind == .None)
	}
	idle := connection_feed(&f.c, nil, 1 << 20)
	assert(idle.error.kind == .None)
	flushed := connection_flush(&f.c, 1 << 20)
	assert(flushed.error.kind == .None)
	life := connection_lifecycle(&f.c, 1 << 20)
	assert(life.error.kind == .None)
	if idle.status == .Yield || flushed.status == .Yield || life.status == .Yield {
		progress = true
	}
	return fb_take(f) || progress
}

@(private = "file")
fb_settle :: proc(f: ^Fb) {
	for _ in 0 ..< 1000 {
		if !fb_round(f) {
			return
		}
	}
	assert(false, "the engine did not settle")
}

// A server whose connection window is window octets (65535 or more), past
// the opening exchange. Its stream windows are as large, or stream_window
// octets when that is not negative (zero: the engine's default, a quarter of
// the connection's).
@(private = "file")
fb_start :: proc(f: ^Fb, window: int, stream_window := -1, scope: budget.Scope = {}) {
	heap := rt.heap_allocator()
	f.inbox.allocator, f.out.allocator = heap, heap
	limits := DEFAULT_LIMITS
	limits.receive_window_bytes = window
	limits.stream_receive_window_bytes = window if stream_window < 0 else stream_window
	limits.retained_body_bytes = max(window, 1 << 16)
	limits.body_chunks = 256
	limits.control_frames = 8
	assert(connection_init(&f.c, {role = .Server, limits = limits, scope = scope}, {}, heap).kind == .None)
	f.conn_avail, f.peer_iw = INITIAL_WINDOW_SIZE, INITIAL_WINDOW_SIZE
	for &avail in f.stream_avail {
		avail = INITIAL_WINDOW_SIZE
	}
	append(&f.inbox, CLIENT_PREFACE)
	fb_frame(f, 4, 0, 0, nil)
	fb_settle(f)
	assert(f.settings == 1)
	fb_settle(f)
}

// Opens stream id with a POST (no content-length).
@(private = "file")
fb_open :: proc(f: ^Fb, id: u32) {
	block := [6]u8{0x83, 0x87, 0x84, 0x41, 0x01, 'a'}
	fb_frame(f, 1, FLAG_END_HEADERS, id, block[:])
	fb_settle(f)
}

// Sends up to n octets of DATA on id as the windows allow, in frames of at
// most frame octets; returns how many went.
@(private = "file")
fb_send :: proc(f: ^Fb, id: u32, n: i64, frame: i64 = 16384, end := false) -> i64 {
	sent := i64(0)
	payload: [16384]u8
	for sent < n {
		size := min(n - sent, frame, f.conn_avail, f.stream_avail[id])
		if size <= 0 {
			break
		}
		last := end && sent + size == n
		fb_frame(f, 0, FLAG_END_STREAM if last else 0, id, payload[:int(size)])
		f.conn_avail -= size
		f.stream_avail[id] -= size
		f.sent[id] += size
		sent += size
	}
	return sent
}

// Sends n octets on id, driving the engine whenever the windows are spent;
// false when the peer was left waiting with nothing to wake it.
@(private = "file")
fb_transfer :: proc(f: ^Fb, id: u32, n: i64, frame: i64 = 16384, end := false) -> bool {
	left := n
	for _ in 0 ..< 1 << 20 {
		k := fb_send(f, id, left, frame, end)
		left -= k
		progress := fb_round(f)
		if left == 0 {
			fb_settle(f)
			return true
		}
		if k == 0 && !progress {
			return false
		}
	}
	return false
}

// The credit the engine has handled on a window: returned, or held.
@(private = "file")
fb_credited :: proc(f: ^Fb, id: u32) -> i64 {
	if id == 0 {
		return f.credit[0] + f.c._state._inbound._receive_held
	}
	handle, found := stream_map_find(&f.c._state._streams, id)
	held := i64(0)
	if found {
		if runtime := receive_runtime(f.c._state, handle); runtime != nil {
			held = runtime._receive_held
		}
	}
	return f.credit[id] + held
}

@(private = "file")
fb_finish :: proc(f: ^Fb) {
	_ = connection_abort(&f.c)
	for _ in 0 ..< 200 {
		_ = connection_lifecycle(&f.c, 1000)
		for {
			view, ok := connection_poll(&f.c)
			if !ok {
				break
			}
			_ = connection_event_release(&f.c, view.token)
		}
		fb_take(f)
	}
	assert(connection_destroy(&f.c).kind == .None)
	delete(f.inbox)
	delete(f.out)
}

// 1 MiB over 1 MiB windows in 16384-octet frames: credit goes back in a few
// large WINDOW_UPDATEs, at most three per window, where one per DATA frame on
// each window made 128. The peer here sends all its window at once, so the
// window is crowded with DATA not yet read when the reads begin, and the last
// batches go back before reaching half the window (control_credit_due).
@(test)
h2_flow_credit_returns_in_batches :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	WINDOW :: 1 << 20
	fb_start(f, WINDOW)
	testing.expect_value(t, f.raise, i64(WINDOW - INITIAL_WINDOW_SIZE))
	testing.expect_value(t, f.peer_iw, i64(WINDOW))
	fb_open(f, 1)
	testing.expect(t, fb_transfer(f, 1, 1 << 20), "the sender was left waiting")
	testing.expect_value(t, f.got, 1 << 20)
	log.infof("1 MiB received: %d connection and %d stream WINDOW_UPDATEs", f.updates[0], f.updates[1])
	for id in ([2]u32{0, 1}) {
		testing.expectf(t, f.updates[id] >= 1 && f.updates[id] <= 3, "window %d: %d WINDOW_UPDATEs", id, f.updates[id])
		testing.expect_value(t, fb_credited(f, id), i64(1 << 20))
	}
	fb_finish(f)
}

// A stream window smaller than one frame (SETTINGS_INITIAL_WINDOW_SIZE 1000,
// then 1): every frame the window allows is credited back once it reaches
// half that window, so the sender never waits for credit held back.
@(test)
h2_flow_credit_with_a_window_below_one_frame :: proc(t: ^testing.T) {
	for window in ([2]u32{1000, 1}) {
		total := 10000 if window > 1 else 2000
		f := new(Fb, rt.heap_allocator())
		fb_start(f, 1 << 16)
		values := [1]Setting{{.Initial_Window_Size, window}}
		_, submitted := connection_submit_settings(&f.c, values[:])
		assert(submitted.kind == .None)
		fb_settle(f)
		testing.expect_value(t, f.peer_iw, i64(window))
		fb_open(f, 1)
		testing.expectf(t, fb_transfer(f, 1, i64(total)), "window %d: the sender was left waiting", window)
		testing.expect_value(t, f.got, total)
		testing.expect_value(t, fb_credited(f, 1), i64(total))
		// Each frame fills the window and is at least half of it.
		testing.expect(t, f.updates[1] >= total / int(window) - 1)
		fb_finish(f)
		free(f, rt.heap_allocator())
	}
}

// SETTINGS_INITIAL_WINDOW_SIZE shrinks while a stream holds credit below
// half its old window but above half the new one: the held credit goes out
// at once, so the sender, whose window the shrink made negative, is not
// stranded; then the window grows and the transfer goes on.
@(test)
h2_flow_credit_follows_a_window_that_shrinks_and_grows :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, 1 << 16)
	fb_open(f, 1)
	testing.expect(t, fb_transfer(f, 1, 20000))
	runtime := receive_runtime(f.c._state, stream_map_find(&f.c._state._streams, 1) or_else {})
	testing.expect_value(t, runtime._receive_held, i64(20000))
	testing.expect_value(t, f.updates[1], 0)

	shrink := [1]Setting{{.Initial_Window_Size, 16384}}
	_, submitted := connection_submit_settings(&f.c, shrink[:])
	assert(submitted.kind == .None)
	fb_settle(f)
	testing.expect_value(t, f.peer_iw, i64(16384))
	testing.expect_value(t, f.updates[1], 1)
	testing.expect_value(t, f.credit[1], i64(20000))
	testing.expect_value(t, runtime._receive_held, i64(0))
	testing.expect_value(t, f.stream_avail[1], i64(16384))
	testing.expect(t, fb_transfer(f, 1, 100000), "after the shrink the sender was left waiting")

	grow := [1]Setting{{.Initial_Window_Size, 1 << 20}}
	_, submitted = connection_submit_settings(&f.c, grow[:])
	assert(submitted.kind == .None)
	fb_settle(f)
	testing.expect_value(t, f.peer_iw, i64(1 << 20))
	testing.expect(t, fb_transfer(f, 1, 300000), "after the growth the sender was left waiting")
	testing.expect_value(t, f.got, 420000)
	testing.expect_value(t, fb_credited(f, 1), i64(420000))
	testing.expect_value(t, fb_credited(f, 0), i64(420000))
	fb_finish(f)
}

// A stream that ends needs no stream credit back, but its connection credit
// is never lost: held below the threshold, it goes out with the credit of
// the next stream's DATA, in the same WINDOW_UPDATE.
@(test)
h2_flow_credit_of_an_ended_stream_stays_with_the_connection :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, 1 << 16)
	fb_open(f, 1)
	testing.expect(t, fb_transfer(f, 1, 1000, end = true))
	testing.expect_value(t, f.updates[1], 0)
	testing.expect_value(t, f.updates[0], 0)
	testing.expect_value(t, f.c._state._inbound._receive_held, i64(1000))
	fb_open(f, 3)
	testing.expect(t, fb_transfer(f, 3, 40000))
	testing.expect(t, f.updates[0] >= 1)
	testing.expect_value(t, fb_credited(f, 0), i64(41000))
	testing.expect(t, f.c._state._inbound._receive_held < 32767)
	testing.expect_value(t, f.updates[1], 0)
	fb_finish(f)
}

// Padding and the DATA of a stream this side reset are charged to the
// connection window and credited back to it like any other DATA.
@(test)
h2_flow_credit_counts_padding_and_discarded_data :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, 1 << 16)
	fb_open(f, 1)
	padded: [1001]u8
	padded[0] = 200 // pad length: 200 octets of padding after 800 of data
	for _ in 0 ..< 10 {
		fb_frame(f, 0, 0x8, 1, padded[:])
		f.conn_avail -= i64(len(padded))
		f.stream_avail[1] -= i64(len(padded))
		f.sent[1] += i64(len(padded))
	}
	fb_settle(f)
	testing.expect_value(t, f.got, 8000)
	testing.expect_value(t, fb_credited(f, 0), i64(10010))
	testing.expect_value(t, fb_credited(f, 1), i64(10010))
	handle, found := stream_map_find(&f.c._state._streams, 1)
	assert(found)
	assert(connection_reset(&f.c, handle, .Cancel).kind == .None)
	fb_settle(f)
	// The peer has not seen the reset yet: its DATA is discarded on arrival.
	testing.expect_value(t, fb_send(f, 1, 30000), i64(30000))
	fb_settle(f)
	testing.expect_value(t, f.got, 8000)
	testing.expect_value(t, fb_credited(f, 0), i64(40010))
	testing.expect(t, f.updates[0] >= 1)
	fb_finish(f)
}

// An application that does not consume holds its window: no credit goes back
// while it reads nothing and the sender waits, as flow control intends; once
// it consumes, the credit returns and the sender goes on.
@(test)
h2_flow_credit_waits_for_the_application :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, 1 << 16)
	fb_open(f, 1)
	f.pause = true
	testing.expect(t, !fb_transfer(f, 1, 100000), "the sender waits while the application reads nothing")
	testing.expect_value(t, f.updates[0] + f.updates[1], 0)
	testing.expect_value(t, f.c._state._inbound._receive_held, i64(0))
	testing.expect_value(t, f.sent[1], i64(1 << 16))
	f.pause = false
	fb_read_held(f, 1)
	fb_settle(f)
	testing.expect(t, f.updates[0] >= 1 && f.updates[1] >= 1)
	testing.expect(t, fb_transfer(f, 1, 100000 - f.sent[1]))
	testing.expect_value(t, fb_credited(f, 0), i64(100000))
	fb_finish(f)
}

// Unread DATA on stream 3 takes more than half the connection window (and up
// to all but 1000 octets of it) while the application reads stream 1: the
// credit stream 1's reads return goes back once the peer's window runs low,
// not only at half the window, so stream 1 keeps receiving. With the window's
// half as the only rule the peer ran out of window with the credit held.
// Windows: 64 KiB, the client facade's 256 KiB and the server facade's 1 MiB.
@(test)
h2_flow_credit_returns_when_unread_data_crowds_the_connection :: proc(t: ^testing.T) {
	for window in ([3]i64{1 << 16, 256 << 10, 1 << 20}) {
		for unread in ([2]i64{window * 3 / 5, window - 1000}) {
			f := new(Fb, rt.heap_allocator())
			fb_start(f, int(window))
			fb_open(f, 1)
			fb_open(f, 3)
			f.pause = true
			testing.expect_value(t, fb_send(f, 3, unread), unread)
			fb_settle(f)
			f.pause = false
			ok := fb_transfer(f, 1, 2 * window)
			testing.expectf(
				t,
				ok && f.sent[1] == 2 * window,
				"window %d, %d unread: stream 1 got %d of %d (connection window left %d, held %d)",
				window,
				unread,
				f.sent[1],
				2 * window,
				f.conn_avail,
				f.c._state._inbound._receive_held,
			)
			fb_finish(f)
			free(f, rt.heap_allocator())
		}
	}
}

// The same within one stream: the application holds more than half the
// stream's window unread, then reads what follows as it comes. The stream's
// credit goes back once its window runs low, so the stream keeps receiving.
@(test)
h2_flow_credit_returns_when_unread_data_crowds_the_stream :: proc(t: ^testing.T) {
	for window in ([3]i64{1 << 16, 256 << 10, 1 << 20}) {
		f := new(Fb, rt.heap_allocator())
		fb_start(f, int(window))
		fb_open(f, 1)
		f.pause = true
		testing.expect_value(t, fb_send(f, 1, window * 3 / 5), window * 3 / 5)
		fb_settle(f)
		f.pause = false
		ok := fb_transfer(f, 1, 2 * window)
		testing.expectf(t, ok, "window %d: stream 1 got %d (its window left %d)", window, f.sent[1], f.stream_avail[1])
		fb_finish(f)
		free(f, rt.heap_allocator())
	}
}

// Tiny reads into a crowded window: stream 3 leaves 4096 octets of a 64 KiB
// window, and the application reads stream 1 a hundred octets at a time.
// Every WINDOW_UPDATE increments by at least 1 (fb_take checks), and there is
// never more than one per read: credit goes back a frame at a time while the
// window has room, and only once the peer's window is spent does each read
// return what it read, the rate an immediate return had for every read.
@(test)
h2_flow_credit_with_tiny_reads_into_a_crowded_window :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, 1 << 16)
	fb_open(f, 1)
	fb_open(f, 3)
	f.pause = true
	testing.expect_value(t, fb_send(f, 3, (1 << 16) - 4096), i64((1 << 16) - 4096))
	fb_settle(f)
	f.pause = false
	f.piece = 100
	testing.expect(t, fb_transfer(f, 1, 50000), "stream 1 stalled")
	log.infof("tiny reads: %d reads, %d connection and %d stream WINDOW_UPDATEs", f.reads, f.updates[0], f.updates[1])
	testing.expect(t, f.updates[0] >= 1 && f.updates[0] <= f.reads)
	testing.expect(t, f.updates[1] <= f.reads)
	testing.expect_value(t, fb_credited(f, 1), i64(50000))
	fb_finish(f)
}

// Sends up to n octets on id while the windows allow, letting the engine
// serve its credit between rounds; returns how many went.
@(private = "file")
fb_fill :: proc(f: ^Fb, id: u32, n: i64) -> i64 {
	sent := i64(0)
	for sent < n {
		k := fb_send(f, id, n - sent)
		fb_settle(f)
		if k == 0 {
			break
		}
		sent += k
	}
	return sent
}

// The handle of stream id.
@(private = "file")
fb_handle :: proc(f: ^Fb, id: u32) -> Stream_Handle {
	handle, found := stream_map_find(&f.c._state._streams, id)
	assert(found)
	return handle
}

// Drops what the application left unread of stream id
// (connection_read_drop), as a facade does for a stream that was reset or
// cancelled: its connection credit goes back.
@(private = "file")
fb_drop :: proc(f: ^Fb, id: u32) {
	if handle, found := stream_map_find(&f.c._state._streams, id); found {
		_ = connection_read_drop(&f.c, handle)
	}
	f.held[id] = 0
}

// Reads what the application left unread of stream id.
@(private = "file")
fb_read_held :: proc(f: ^Fb, id: u32) {
	handle := fb_handle(f, id)
	for f.held[id] > 0 {
		n, read := connection_read(&f.c, handle, f.scratch[:min(len(f.scratch), f.held[id])])
		assert(read.kind == .None && n > 0)
		f.held[id] -= n
	}
}

// The received DATA the streams hold unread now, in octets, and what their
// buffers allocated for it.
@(private = "file")
fb_held_bytes :: proc(f: ^Fb) -> (unread, allocated: int) {
	for id in 1 ..< u32(len(f.held)) {
		if handle, found := stream_map_find(&f.c._state._streams, id); found {
			receive, _ := connection_stream_receive(&f.c, handle)
			unread += receive.unread
			allocated += receive.allocated
		}
	}
	return
}

// The stream window defaults to 64 KiB and its maximum to a quarter of the
// connection budget; both stay within the budget, and the maximum is never
// below the window.
@(test)
h2_stream_receive_window_effective_bounds :: proc(t: ^testing.T) {
	limits := DEFAULT_LIMITS
	testing.expect_value(t, stream_receive_window_effective(limits), i64(65536))
	testing.expect_value(t, stream_receive_window_max_effective(limits), i64(1 << 18))
	limits.stream_receive_window_bytes = 1 << 19
	limits.stream_receive_window_max_bytes = 1 << 18
	testing.expect_value(t, stream_receive_window_effective(limits), i64(1 << 19))
	testing.expect_value(t, stream_receive_window_max_effective(limits), i64(1 << 19))
	limits.stream_receive_window_bytes = 1 << 21
	limits.stream_receive_window_max_bytes = 1 << 22
	testing.expect_value(t, stream_receive_window_effective(limits), i64(1 << 20))
	testing.expect_value(t, stream_receive_window_max_effective(limits), i64(1 << 20))
	limits.stream_receive_window_bytes = 100
	testing.expect_value(t, stream_receive_window_effective(limits), i64(100))
	limits.stream_receive_window_bytes = 0
	limits.stream_receive_window_max_bytes = 0
	limits.receive_window_bytes = 0
	testing.expect_value(t, stream_receive_window_effective(limits), i64(65535))
	testing.expect_value(t, stream_receive_window_max_effective(limits), i64(65535))
	for field in ([2]^int{&limits.stream_receive_window_bytes, &limits.stream_receive_window_max_bytes}) {
		for bad in ([2]int{-1, int(MAX_WINDOW_SIZE) + 1}) {
			saved := field^
			field^ = bad
			testing.expect_value(t, limits_validate(limits).kind, Error_Kind.Invalid_Config)
			field^ = saved
		}
	}
}

// The default server limits advertise a 64 KiB stream window and keep a
// 1 MiB connection budget.
FB_BUDGET :: 1 << 20
FB_STREAM :: 65536

// What the streams hold unread never passes the connection budget, and what
// their buffers allocate passes the unread octets by at most
// receive_buffer_slack.
@(private = "file")
fb_expect_bounded :: proc(t: ^testing.T, f: ^Fb, streams: int, loc := #caller_location) {
	unread, allocated := fb_held_bytes(f)
	testing.expectf(t, unread <= FB_BUDGET, "unread %d over the budget", unread, loc = loc)
	slack := receive_buffer_slack(unread, streams)
	testing.expectf(t, allocated <= unread + slack, "allocated %d for %d unread, over the slack %d", allocated, unread, slack, loc = loc)
}

// One stream left unread holds its 64 KiB window however much its peer
// has to send, while a stream being read takes 4 MiB to its end. Then the
// unread one is read and finishes.
@(test)
h2_flow_an_unread_stream_takes_only_its_window :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, FB_BUDGET, 0)
	testing.expect_value(t, f.peer_iw, i64(FB_STREAM))
	fb_open(f, 1)
	fb_open(f, 3)
	f.unread[1] = true
	testing.expect_value(t, fb_send(f, 1, 2 << 20), i64(FB_STREAM))
	fb_settle(f)
	unread, _ := fb_held_bytes(f)
	testing.expect_value(t, unread, FB_STREAM)
	testing.expect(t, fb_transfer(f, 3, 4 << 20, end = true), "the read stream was left waiting")
	testing.expect_value(t, f.sent[3], i64(4 << 20))
	fb_expect_bounded(t, f, 2)
	f.unread[1] = false
	fb_read_held(f, 1)
	testing.expect(t, fb_transfer(f, 1, (2 << 20) - FB_STREAM, end = true), "the unread stream did not finish once read")
	testing.expect_value(t, f.sent[1], i64(2 << 20))
	fb_finish(f)
}

// 15 unread streams leave a reader room; 16 fill the connection budget
// (16 x 64 KiB), so the reader's DATA waits, as flow control means.
// Nothing else waits: a request without a body, a PING, trailers and a reset
// on other streams are all delivered. Reading one unread stream, or the reset
// of another (its octets are dropped and their connection credit returned),
// lets the reader go on.
@(test)
h2_flow_unread_streams_fill_the_connection_budget_together :: proc(t: ^testing.T) {
	for count in ([2]int{15, 16}) {
		f := new(Fb, rt.heap_allocator())
		root, refused := budget.create_root({bytes = 64 << 20, streams = 64}, rt.heap_allocator())
		assert(refused == .None)
		fb_start(f, FB_BUDGET, 0, root)
		reader := u32(2 * count + 1)
		for i in 0 ..< count {
			fb_open(f, u32(2 * i + 1))
		}
		fb_open(f, reader)
		// The streams' metadata is allocated by now: what the scope grows by
		// from here is the octets held.
		before, _ := budget.snapshot(root)
		for i in 0 ..< count {
			id := u32(2 * i + 1)
			f.unread[id] = true
			fb_fill(f, id, 2 << 20)
		}
		fb_expect_bounded(t, f, count)
		after, _ := budget.snapshot(root)
		grown := int(after.used.bytes) - int(before.used.bytes)
		unread, _ := fb_held_bytes(f)
		testing.expectf(t, grown <= FB_BUDGET + FB_BUDGET / 16, "%d unread: the scope grew by %d", count, grown)
		if count == 15 {
			testing.expect_value(t, unread, 15 * FB_STREAM)
			testing.expect(t, fb_transfer(f, reader, 4 << 20, end = true), "15 unread: the reader was left waiting")
		} else {
			testing.expect_value(t, unread, FB_BUDGET)
			testing.expect_value(t, f.conn_avail, i64(0))
			testing.expect_value(t, fb_send(f, reader, 1 << 20), i64(0))

			// Behind the unread DATA: a GET without a body, a PING, trailers
			// ending stream 3 and a reset of stream 5.
			get := [6]u8{0x82, 0x87, 0x84, 0x41, 0x01, 'a'}
			fb_frame(f, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 61, get[:])
			ping := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
			fb_frame(f, 6, 0, 0, ping[:])
			trailers := [7]u8{0x00, 0x03, 'x', '-', 't', 0x01, '1'}
			fb_frame(f, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 3, trailers[:])
			cancel := [4]u8{0, 0, 0, 8}
			fb_frame(f, 3, 0, 5, cancel[:])
			fb_settle(f)
			testing.expect_value(t, f.headers[61], 1)
			testing.expect_value(t, f.headers[3], 2)
			testing.expect_value(t, f.resets[5], 1)
			testing.expect_value(t, f.ping_acks, 1)

			// The reset stream's octets are dropped by the engine and their
			// connection credit returned; reading stream 1 returns more.
			f.held[5] = 0
			fb_settle(f)
			testing.expectf(t, f.conn_avail >= FB_STREAM, "the reset returned %d", f.conn_avail)
			f.unread[1] = false
			fb_read_held(f, 1)
			testing.expect(t, fb_transfer(f, reader, 1 << 20, end = true), "16 unread: the reader was left waiting")
			testing.expect_value(t, f.sent[reader], i64(1 << 20))
		}
		fb_expect_bounded(t, f, count)
		fb_finish(f)
		free(f, rt.heap_allocator())
		budget.release_scope(&root)
	}
}

// A peer sending one-octet DATA frames, hundreds per stream on several
// unread streams: no frame count limits anything, the reader finishes, and
// memory stays within the budget (plan 077's frame-slot case: 64 DATA owners
// per connection, whatever their size).
@(test)
h2_flow_tiny_frames_take_no_slots :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, FB_BUDGET, 0)
	for id in ([4]u32{1, 3, 5, 7}) {
		fb_open(f, id)
		f.unread[id] = true
		testing.expect_value(t, fb_send(f, id, 500, frame = 1), i64(500))
		fb_settle(f)
	}
	fb_open(f, 9)
	testing.expect(t, fb_transfer(f, 9, 300000, frame = 1, end = true), "the reader of tiny frames was left waiting")
	unread, allocated := fb_held_bytes(f)
	testing.expect_value(t, unread, 4 * 500)
	testing.expectf(t, allocated <= 4 * (RECEIVE_CHUNK_MIN + size_of(Receive_Chunk)), "4 x 500 octets in %d", allocated)
	fb_expect_bounded(t, f, 5)
	fb_finish(f)
}

// A stream being read grows to its maximum (a quarter of the budget, 256
// KiB); one never read keeps 64 KiB; one read and then abandoned holds what
// it was granted and gets no more.
@(test)
h2_flow_a_stream_grows_while_read :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, FB_BUDGET, 0)
	MAX :: FB_BUDGET / 4
	fb_open(f, 1)
	fb_open(f, 3)
	fb_open(f, 5)
	f.unread[3] = true
	testing.expect(t, fb_transfer(f, 1, 2 << 20), "the read stream was left waiting")
	receive, _ := connection_stream_receive(&f.c, fb_handle(f, 1))
	testing.expect_value(t, receive.size, i64(MAX))
	testing.expect(t, f.stream_avail[1] + f.sent[1] - (2 << 20) <= MAX, "the peer was granted more than the maximum")
	fb_fill(f, 3, 1 << 20)
	receive, _ = connection_stream_receive(&f.c, fb_handle(f, 3))
	testing.expect_value(t, receive.size, i64(FB_STREAM))
	testing.expect_value(t, f.sent[3], i64(FB_STREAM))
	// Stream 5 reads 100 KiB, then stops: its window grew by what it read
	// and grows no more; the peer may fill it (credit owed for what was read
	// still goes back) and gets nothing beyond.
	testing.expect(t, fb_transfer(f, 5, 100 << 10), "stream 5 was left waiting")
	f.unread[5] = true
	receive, _ = connection_stream_receive(&f.c, fb_handle(f, 5))
	grown := receive.size
	testing.expect(t, grown > FB_STREAM && grown <= MAX, "stream 5 did not grow while read")
	fb_fill(f, 5, 4 << 20)
	receive, _ = connection_stream_receive(&f.c, fb_handle(f, 5))
	testing.expect_value(t, receive.size, grown)
	testing.expect(t, i64(receive.unread) <= grown, "the abandoned stream holds more than its window")
	testing.expect_value(t, f.stream_avail[5], i64(0))
	fb_settle(f)
	testing.expect_value(t, f.stream_avail[5], i64(0))
	fb_expect_bounded(t, f, 3)
	fb_finish(f)
}

// A peer that sends past a stream's window gets FLOW_CONTROL_ERROR for that
// stream, and the octets of its other streams stay within the budget.
@(test)
h2_flow_an_overrun_stream_is_reset :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, FB_BUDGET, 0)
	fb_open(f, 1)
	fb_open(f, 3)
	f.unread[1] = true
	f.unread[3] = true
	fb_send(f, 3, 1 << 20)
	testing.expect_value(t, fb_send(f, 1, 1 << 20), i64(FB_STREAM))
	// 100 octets past stream 1's window.
	payload: [100]u8
	fb_frame(f, 0, 0, 1, payload[:])
	fb_settle(f)
	testing.expect_value(t, f.rsts[1], 1)
	testing.expect_value(t, f.rst_code[1], u32(Error_Code.Flow_Control_Error))
	fb_expect_bounded(t, f, 2)
	fb_finish(f)
}

// An application raises SETTINGS_INITIAL_WINDOW_SIZE near 2^31-1: reads grow
// a stream only as far as MAX_WINDOW_SIZE allows, and the connection goes on;
// once a stream grew, a raise its growth would push past the maximum is
// refused (Invalid_Input) instead of ending the connection.
@(test)
h2_flow_growth_stays_below_the_maximum_window :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, FB_BUDGET, 0)
	near := [1]Setting{{.Initial_Window_Size, u32(MAX_WINDOW_SIZE) - 1000}}
	_, submitted := connection_submit_settings(&f.c, near[:])
	testing.expect_value(t, submitted.kind, Error_Kind.None)
	fb_settle(f)
	fb_open(f, 1)
	testing.expect(t, fb_transfer(f, 1, 2 << 20), "the stream was left waiting")
	receive, _ := connection_stream_receive(&f.c, fb_handle(f, 1))
	testing.expect(t, receive.size <= MAX_WINDOW_SIZE, "the stream window passed the maximum")
	testing.expect_value(t, receive.size, MAX_WINDOW_SIZE)
	testing.expect(t, f.c._state._inbound._terminal.kind == .None, "the connection ended")

	g := new(Fb, rt.heap_allocator())
	defer free(g, rt.heap_allocator())
	fb_start(g, FB_BUDGET, 0)
	fb_open(g, 1)
	testing.expect(t, fb_transfer(g, 1, 1 << 20), "the stream was left waiting")
	grown := g.c._state._runtime[fb_handle(g, 1).slot]._receive_grown
	testing.expect(t, grown > 0, "the stream did not grow")
	raise := [1]Setting{{.Initial_Window_Size, u32(MAX_WINDOW_SIZE - grown + 1)}}
	_, refused := connection_submit_settings(&g.c, raise[:])
	testing.expect_value(t, refused.kind, Error_Kind.Invalid_Input)
	fine := [1]Setting{{.Initial_Window_Size, u32(MAX_WINDOW_SIZE - grown)}}
	_, accepted := connection_submit_settings(&g.c, fine[:])
	testing.expect_value(t, accepted.kind, Error_Kind.None)
	fb_settle(g)
	testing.expect(t, g.c._state._inbound._terminal.kind == .None, "the connection ended")
	fb_finish(g)
	fb_finish(f)
}
