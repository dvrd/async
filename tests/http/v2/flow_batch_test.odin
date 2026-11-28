package http2

// The receiver returns flow-control credit in batches: a WINDOW_UPDATE once
// the credit a window has not returned reaches half its size
// (control_credit_threshold), not one per DATA frame. A peer that obeys the
// windows is driven against a server engine; it sends whenever both windows
// allow and must never be left waiting for credit the engine holds.

import rt "base:runtime"
import "core:log"
import "core:testing"

@(private = "file")
Fb_Owned :: struct {
	owner: Incoming_Data,
	flow:  u32,
}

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
	stream_avail: [16]i64,
	peer_iw:      i64,
	// WINDOW_UPDATE frames and their increments by stream id, the first
	// connection update (the raise past 65535) apart.
	updates:      [16]int,
	credit:       [16]i64,
	raise:        i64,
	// DATA octets the peer sent (frame lengths, padding included), per stream.
	sent:         [16]i64,
	// DATA octets the application was handed.
	got:          int,
	// The application takes DATA and does not consume it.
	pause:        bool,
	owned:        [dynamic]Fb_Owned,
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
	}
	for {
		view, ok := connection_poll(&f.c)
		if !ok {
			break
		}
		progress = true
		if event, is_data := view.payload.(Data_Event); is_data {
			f.got += len(event.data)
			if f.pause {
				owned: Fb_Owned
				owned.flow = event.flow_bytes
				assert(connection_data_take(&f.c, view.token, &owned.owner).kind == .None)
				append(&f.owned, owned)
				continue
			}
			if f.piece > 0 {
				owner: Incoming_Data
				assert(connection_data_take(&f.c, view.token, &owner).kind == .None)
				for at := 0; at < int(event.flow_bytes); at += f.piece {
					n := min(f.piece, int(event.flow_bytes) - at)
					assert(connection_consume(&f.c, owner.consumption, u32(n)).kind == .None)
					f.reads += 1
					// Each read is its own turn of the loop: the credit it
					// returns is served before the next read.
					fb_serve(f)
				}
				incoming_data_destroy(&owner)
				continue
			}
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

// A server whose connection and stream windows are window octets (65535 or
// more), past the opening exchange.
@(private = "file")
fb_start :: proc(f: ^Fb, window: int) {
	heap := rt.heap_allocator()
	f.inbox.allocator, f.out.allocator, f.owned.allocator = heap, heap, heap
	limits := DEFAULT_LIMITS
	limits.receive_window_bytes = window
	limits.retained_body_bytes = max(window, 1 << 16)
	limits.body_chunks = 256
	limits.control_frames = 8
	assert(connection_init(&f.c, {role = .Server, limits = limits}, {}, heap).kind == .None)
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
	for &owned in f.owned {
		incoming_data_destroy(&owned.owner)
	}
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
	delete(f.owned)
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
	for &owned in f.owned {
		assert(connection_consume(&f.c, owned.owner.consumption, owned.flow).kind == .None)
		incoming_data_destroy(&owned.owner)
	}
	clear(&f.owned)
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
