package http2

// connection_receive_progress (plan 082): whether the peer has begun a frame,
// or a header block, that has not all arrived, and the frames it completed.
// A host bounds the first by its frame-read deadline; a DATA payload is the
// body's and does not count.

import rt "base:runtime"
import "core:testing"

@(private = "file")
rp_frame :: proc(kind: u8, flags: u8, stream: u32, payload: []u8) -> [dynamic]u8 {
	n := len(payload)
	frame := make([dynamic]u8, rt.heap_allocator())
	append(&frame, u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream))
	append(&frame, ..payload)
	return frame
}

// Feeds bytes whole, then releases every event and drops the output.
@(private = "file")
rp_feed :: proc(c: ^Connection, bytes: []u8) {
	result := connection_feed(c, bytes, 1 << 20)
	assert(result.error.kind == .None)
	assert(result.consumed == len(bytes))
	for {
		view, ok := connection_poll(c)
		if !ok {
			break
		}
		assert(connection_event_release(c, view.token).kind == .None)
	}
	for {
		parts: [8][]u8
		token, count := connection_output_gather(c, parts[:])
		if count == 0 {
			break
		}
		n := 0
		for part in parts[:count] {
			n += len(part)
		}
		assert(connection_output_advance(c, token, n).kind == .None)
	}
}

@(private = "file")
rp_expect :: proc(t: ^testing.T, c: ^Connection, receiving: bool, frames: u64, loc := #caller_location) {
	progress, ok := connection_receive_progress(c)
	testing.expect(t, ok, "the progress was read", loc = loc)
	testing.expect_value(t, progress.receiving, receiving, loc = loc)
	testing.expect_value(t, progress.frames, frames, loc = loc)
}

@(test)
receive_progress_tracks_partial_frames_and_header_blocks :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	assert(connection_init(&c, {role = .Server, limits = DEFAULT_LIMITS}, {}, heap).kind == .None)
	rp_expect(t, &c, false, 0)

	// The preface, in two parts.
	preface := transmute([]u8)string(CLIENT_PREFACE)
	rp_feed(&c, preface[:10])
	rp_expect(t, &c, true, 0)
	rp_feed(&c, preface[10:])
	rp_expect(t, &c, false, 0)

	settings := rp_frame(4, 0, 0, nil)
	defer delete(settings)
	rp_feed(&c, settings[:])
	rp_expect(t, &c, false, 1)

	// A PING: its header, then the rest.
	payload := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
	ping := rp_frame(6, 0, 0, payload[:])
	defer delete(ping)
	rp_feed(&c, ping[:4])
	rp_expect(t, &c, true, 1)
	rp_feed(&c, ping[4:12])
	rp_expect(t, &c, true, 1)
	rp_feed(&c, ping[12:])
	rp_expect(t, &c, false, 2)

	// An unknown frame type: its payload counts.
	unknown := rp_frame(0xfa, 0, 0, payload[:])
	defer delete(unknown)
	rp_feed(&c, unknown[:12])
	rp_expect(t, &c, true, 2)
	rp_feed(&c, unknown[12:])
	rp_expect(t, &c, false, 3)

	// A header block in two frames: open until its CONTINUATION ends it, and
	// counted once.
	block := [6]u8{0x83, 0x87, 0x84, 0x41, 0x01, 'a'}
	headers := rp_frame(1, 0, 1, block[:3])
	defer delete(headers)
	continuation := rp_frame(9, FLAG_END_HEADERS, 1, block[3:])
	defer delete(continuation)
	rp_feed(&c, headers[:])
	rp_expect(t, &c, true, 3)
	rp_feed(&c, continuation[:])
	rp_expect(t, &c, false, 4)

	// A DATA frame: its header counts, its payload does not.
	body := [10]u8{}
	data := rp_frame(0, 0, 1, body[:])
	defer delete(data)
	rp_feed(&c, data[:5])
	rp_expect(t, &c, true, 4)
	rp_feed(&c, data[5:12])
	rp_expect(t, &c, false, 4)
	rp_feed(&c, data[12:])
	rp_expect(t, &c, false, 5)

	_ = connection_abort(&c)
	for _ in 0 ..< 100 {
		_ = connection_lifecycle(&c, 1000)
		for {
			view, ok := connection_poll(&c)
			if !ok {
				break
			}
			_ = connection_event_release(&c, view.token)
		}
		for {
			parts: [8][]u8
			token, count := connection_output_gather(&c, parts[:])
			if count == 0 {
				break
			}
			_ = connection_output_advance(&c, token, 0)
			break
		}
	}
	testing.expect_value(t, connection_destroy(&c).kind, Error_Kind.None)
}
