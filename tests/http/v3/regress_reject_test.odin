package http3

import "shared:async/quic"
import "shared:async/quic/conn"
import "shared:async/quic/sim"
import "core:testing"
import "core:time"
import "core:fmt"

Probe_Calls :: struct {
	calls: int,
}

probe_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	(^Probe_Calls)(user).calls += 1
	response.status = 200
	return .Ready
}

@(test)
probe_rejected_stream_is_adopted_later :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	s := new(Live)
	defer free(s)
	p := new(Pair)
	defer free(p)
	p.flight = build_flight(t)
	defer free_flight(p.flight)
	p.client = new(conn.Connection)
	defer free(p.client)
	p.server = &s.transport
	local := [?]u8{1, 2, 3, 4, 5, 6, 7, 8}
	peer := [?]u8{8, 7, 6, 5, 4, 3, 2, 1}
	assert(conn.init(p.client, {role = quic.Role.Client, local_cid = local[:], peer_cid = peer[:], material = material_of(p.flight), limits = wide_limits(), max_datagram = 1200}) == .None)
	assert(conn.init(p.server, {role = quic.Role.Server, local_cid = peer[:], peer_cid = local[:], material = material_of(p.flight), limits = wide_limits(), max_datagram = 1200}) == .None)
	defer conn.destroy(p.client)
	defer conn.destroy(p.server)
	_ = conn.refuse_zero_rtt(p.client)
	_ = conn.refuse_zero_rtt(p.server)
	p.slots = make([]sim.Packet_Slot, 64)
	p.payloads = make([]u8, 64 * 1200)
	p.timers = make([]sim.Timer_Slot, 16)
	defer delete(p.slots)
	defer delete(p.payloads)
	defer delete(p.timers)
	assert(sim.init(&p.link, p.slots, p.payloads, 1200, p.timers) == .None)
	defer sim.destroy(&p.link)
	pair_settle(t, p)
	testing.expect(t, conn.established(p.server))

	s.adopted = true
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	calls: Probe_Calls
	s.on_request = probe_handler
	s.on_request_user = &calls

	// Every slot is held: cancelled requests whose QPACK cancellation waits.
	for &slot, i in s.in_streams {
		slot.used = true
		slot.id = u64(4000 + 4 * i)
		slot.released = true
		slot.cancel_pending = true
	}

	client: Endpoint
	cee, cde: [8]Entry
	ces, cds: [256]u8
	cer: [4]Section_Ref
	cdb: [1]Blocked_Stream
	assert(open_endpoint(&client, p.client, .Client, cee[:], ces[:], cer[:], cde[:], cds[:], cdb[:]).kind == .None)
	fields := [?]Field{{":method", "POST", false}, {":scheme", "https", false}, {":path", "/pay", false}, {":authority", "localhost", false}}
	encoded: [STREAM_CAP]u8
	n, err := encode_message(&client, 0, encoded[:], fields[:], nil, .Request)
	assert(err.kind == .None)
	wn, qerr := write_stream(&client, 0, encoded[:n], true)
	assert(qerr == .None && wn == n)
	// Only the client's packet reaches the server.
	_, _ = pair_post(p, p.client)
	assert(pair_deliver(p) == .None)

	live_receive_application(s)
	testing.expect(t, !s.dead, "died on a full table")
	rejected := false

	for b in s.transport.bufs {
		if b.used && b.id == 0 {
			rejected = b.reset && b.want_stop
		}
	}

	testing.expect(t, rejected, "stream 0 was not refused")
	testing.expect_value(t, calls.calls, 0)

	// One cancellation is written; its slot is free on the next pass, before
	// the peer has acknowledged or answered the refusal.
	s.in_streams[5].cancel_pending = false
	live_receive_application(s)
	slot: ^In_Stream

	for &candidate in s.in_streams {
		if candidate.used && candidate.id == 0 {
			slot = &candidate
		}
	}

	testing.expect(t, slot == nil, "the refused stream was given a slot")

	if slot != nil {
		fmt.printfln("PROBE slot dispatched=%v method=%q", slot.dispatched, slot.request.method)
		_ = live_prepare_response(s, slot)
		live_write_response(s, slot)
		fmt.printfln("PROBE handler calls=%d dead=%v reason=%q", calls.calls, s.dead, s.reason)
		testing.expect_value(t, calls.calls, 0)
		testing.expect(t, !s.dead, "connection died")
		live_release(s, slot)
		live_slot_free(s, slot)
	}
}
