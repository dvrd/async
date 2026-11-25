package http3

import "core:testing"

@(private = "file")
tunnel_state_slot :: proc(s: ^Live) -> ^In_Stream {
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.extended = true
	slot.dispatched = true
	slot.msg.class = .Request
	tunnel := new(Connect_Stream)
	tunnel.transport = &s.transport
	tunnel.accepted = true
	slot.connect = tunnel
	slot.request.connect = tunnel
	assert(live_slot_buffer(s, slot))
	return slot
}

Tunnel_State_Half :: struct {
	read, drops, resumes: int,
	end:                  bool,
}

// A handler that ended its own direction and still reads the peer's, one
// octet per resume, keeps the tunnel until it is done: nothing unread is lost.
@(test)
h3_server_tunnel_stays_open_until_the_handler_is_done :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	slot := tunnel_state_slot(s)
	state: Tunnel_State_Half
	slot.ready = true
	slot.response.status = 200
	slot.response.duplex = {
		data = &state,
		resume = proc(data: rawptr, c: ^Connect_Stream) -> Duplex_Status {
			st := (^Tunnel_State_Half)(data)
			st.resumes += 1
			one: [1]u8
			n, e := connect_read(c, one[:])
			st.read += n

			if e == .End {
				st.end = true
				return .Done
			}

			return .Pending
		},
		drop = proc(data: rawptr) {
			(^Tunnel_State_Half)(data).drops += 1
		},
	}
	// handler already half-closed and the FIN went out
	slot.connect.local_fin = true
	slot.connect.fin_sent = true
	// peer: one DATA frame of 50 octets and FIN in the same pass
	slot.buf[0], slot.buf[1] = 0x00, 50
	slot.contig = 2 + 50
	slot.fin = true
	testing.expect(t, live_request_frames(s, slot) && !s.dead)
	testing.expect(t, slot.connect.remote_fin && slot.connect.input_n == 50)

	for _ in 0 ..< 100 {
		live_write_response(s, slot)
	}

	testing.expectf(
		t,
		state.read == 50 && state.end,
		"released %v dead %v: handler read %v of 50, saw End %v, resumes %v, drops %v",
		slot.released,
		s.dead,
		state.read,
		state.end,
		state.resumes,
		state.drops,
	)
	live_release(s, slot)
	live_slot_free(s, slot)
}

// After the handler is done, more content than the tunnel queue holds still
// arrives: it is skipped, and the peer's end of the stream is reached.
@(test)
h3_server_tunnel_reaches_the_peers_end_after_the_handler_is_done :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	slot := tunnel_state_slot(s)
	slot.connect.app_done = true
	slot.connect.local_fin = true
	slot.connect.fin_sent = true
	slot.buf[0], slot.buf[1], slot.buf[2] = 0, 0x60, 0x64 // 8292
	slot.contig = 3 + 8292
	slot.fin = true
	testing.expect(t, live_request_frames(s, slot) && !s.dead)

	for _ in 0 ..< 10 {
		testing.expect(t, live_h3_stream(s, slot))
	}

	testing.expectf(
		t,
		slot.connect.remote_fin,
		"peer FIN unobservable after Done: backpressure %v parsed %v of %v",
		slot.connect_backpressure,
		slot.parsed,
		slot.contig,
	)
	live_release(s, slot)
	live_slot_free(s, slot)
}

// Room for a frame header alone holds nothing of the content: the write waits
// instead of queueing an empty frame and reporting no progress as success.
@(test)
h3_tunnel_write_without_room_for_content_waits :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	c := Connect_Stream {
		transport = &s.transport,
	}
	c.output_n = CONNECT_BUFFER - 4
	n, st := connect_write(&c, []u8{1, 2, 3})
	testing.expectf(t, !(n == 0 && st == .None), "n %v status %v output grew by %v", n, st, c.output_n - (CONNECT_BUFFER - 4))
}
