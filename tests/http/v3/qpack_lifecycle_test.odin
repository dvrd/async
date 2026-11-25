package http3

import "core:testing"
import "core:time"

// Section acknowledgments identify a stream, not a section number. Reusing a
// free array slot must therefore preserve FIFO section order on that stream.
@(test)
qpack_section_acknowledgments_follow_section_order_after_slot_reuse :: proc(t: ^testing.T) {
	enc: Encoder
	entries: [128]Entry
	storage: [4096]u8
	refs: [4]Section_Ref
	assert(encoder_init(&enc, entries[:], storage[:], refs[:], 4096, 4, DEFAULT_LIMITS).kind == .None)
	wire: [4096]u8
	scratch: [4096]u8
	block: [1024]u8
	ack: [16]u8
	_, e := encoder_set_capacity(&enc, wire[:], 4096)
	assert(e.kind == .None)
	names := []string{"x-first", "x-second", "x-final"}
	statuses := []string{"103", "103", "200"}

	for i in 0 ..< 3 {
		_, e = encoder_insert(&enc, wire[:], scratch[:], names[i], "value")
		assert(e.kind == .None)
		fields := []Field{{":status", statuses[i], false}, {names[i], "value", false}}
		_, e = headers_encode(&enc, 0, block[:], fields, .Response)
		assert(e.kind == .None)

		if i == 1 {
			ack_n, ack_error := ack_encode(ack[:], 0)
			assert(ack_error.kind == .None)
			_, ack_error = decoder_instruction(&enc, ack[:ack_n], true)
			assert(ack_error.kind == .None)
			testing.expect_value(t, enc.known_received, 1)
		}
	}

	n, e2 := ack_encode(ack[:], 0)
	assert(e2.kind == .None)
	_, e2 = decoder_instruction(&enc, ack[:n], true)
	assert(e2.kind == .None)
	testing.expect_value(t, enc.known_received, 2)
	live := 0

	for ref in refs {
		if ref.used {
			live += 1
			testing.expect_value(t, ref.required_insert, 3)
		}
	}

	testing.expect_value(t, live, 1)
	testing.expect(t, !entry_evictable(2, enc.known_received, refs[:]), "third section lost its table pin")
	_, e2 = decoder_instruction(&enc, ack[:n], true)
	assert(e2.kind == .None)
	testing.expect_value(t, enc.known_received, 3)

	for ref in refs {
		testing.expect(t, !ref.used)
	}
}

// Focused HTTP input-state tests inject the terminal state already produced by
// Core's authenticated RESET_STREAM path. They do not replace the wire fixtures.
@(test)
qpack_only_known_critical_stream_resets_are_connection_errors :: proc(t: ^testing.T) {
	classes := []Stream_Class{.Request, .Grease, .Control, .Encoder, .Decoder}

	for class, i in classes {
		server := new(Live)
		assert(qpack_transport_init(&server.qpack, &server.enc, &server.dec, {}).kind == .None)
		server.transport.initialized = true
		server.transport.bufs[0] = {
			used       = true,
			id         = 2,
			recv_reset = true,
		}

		server.in_streams[0] = {
			used   = true,
			id     = 2,
			opened = i != 0,
			class  = class,
		}

		live_receive_application(server)
		critical := i >= 2
		testing.expect_value(t, server.dead, critical)

		if !critical {
			testing.expect(t, server.in_streams[0].released && server.in_streams[0].discard)
		}

		qpack_transport_destroy(&server.qpack)
		free(server)

		client := new(Client)
		assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}).kind == .None)
		client.transport.initialized = true
		client.transport.bufs[0] = {
			used       = true,
			id         = 3,
			recv_reset = true,
		}

		client.streams[0] = {
			used   = true,
			id     = 3,
			opened = i != 0,
			class  = class,
		}

		accepted := client_application_receive(client)
		testing.expect_value(t, accepted, !critical)
		testing.expect_value(t, client.dead, critical)

		if !critical {
			testing.expect(t, client.streams[0].discard)
		}

		qpack_transport_destroy(&client.qpack)
		free(client)
	}
}

Qpack_Cancel_Probe :: struct {
	released, dropped, handled: int,
}
@(private)
qpack_cancel_probe_release :: proc(data: rawptr, r: ^Server_Request) {
	probe := cast(^Qpack_Cancel_Probe)data

	if r.id == 0 {
		probe.released += 1
	}
}
@(private)
qpack_cancel_probe_drop :: proc(data: rawptr) {
	probe := cast(^Qpack_Cancel_Probe)data
	probe.dropped += 1
}
@(private)
qpack_cancel_probe_handler :: proc(data: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	probe := cast(^Qpack_Cancel_Probe)data
	probe.handled += 1
	response^ = {
		status = 200,
		body   = transmute([]u8)string("unrelated request survives"),
	}

	return .Ready
}
@(test)
qpack_cancel_feedback_backpressure_releases_application_and_preserves_other_requests :: proc(t: ^testing.T) {
	server := new(Live)
	defer free(server)
	assert(qpack_transport_init(&server.qpack, &server.enc, &server.dec, {}).kind == .None)
	defer qpack_transport_destroy(&server.qpack)
	probe: Qpack_Cancel_Probe
	server.on_request = qpack_cancel_probe_handler
	server.on_request_user = &probe
	server.on_request_release = qpack_cancel_probe_release
	server.transport.initialized = true
	server.transport.bufs[0] = {
		used       = true,
		id         = 0,
		recv_reset = true,
	}

	cancelled := &server.in_streams[0]
	cancelled^ = {
		used = true,
		id = 0,
		opened = true,
		dispatched = true,
		request = {id = 0},
		response = {stream = {data = &probe, drop = qpack_cancel_probe_drop}},
	}

	append(&cancelled.request_body, ..transmute([]u8)string("owned cancelled request"))
	server.decoder.n = len(server.decoder.data)
	live_receive_application(server)
	testing.expect(t, !server.dead && cancelled.cancel_pending && cancelled.released)
	testing.expect(t, cancelled.request_body == nil)
	testing.expect_value(t, probe.released, 1)
	testing.expect_value(t, probe.dropped, 1)
	// Repeated terminal observation cannot repeat application destruction.
	live_receive_application(server)
	testing.expect_value(t, probe.released, 1)
	testing.expect_value(t, probe.dropped, 1)
	unrelated := &server.in_streams[1]
	unrelated^ = {
		used = true,
		id = 4,
		opened = true,
		dispatched = true,
		request = {id = 4, method = "GET", target = "/unrelated", deadline = time.time_add(time.now(), time.Second)},
	}

	testing.expect(t, live_prepare_response(server, unrelated))
	testing.expect(t, unrelated.ready && !server.dead)
	testing.expect_value(t, string(unrelated.response.body), "unrelated request survives")
	testing.expect_value(t, probe.handled, 1)
	live_release(server, unrelated)
	listener := Listener {
		peers = []^Live{server},
	}

	// The full feedback prefix was accepted by Core; the cancellation is still
	// pending and independently keeps drain alive after both applications retire.
	server.decoder.sent = server.decoder.n
	testing.expect(t, listener_pending(&listener))
	testing.expect(t, live_cancel_request(server, cancelled))
	testing.expect(t, !server.dead && !cancelled.cancel_pending)
	testing.expect_value(t, server.qpack.stats.cancellations, 1)
	testing.expect_value(t, probe.released, 1)
	testing.expect_value(t, probe.dropped, 1)
	testing.expect(t, listener_pending(&listener), "queued feedback was omitted from drain ownership")
	// Queued protocol output transfers to Core independently of request memory.
	server.decoder.sent = server.decoder.n
	testing.expect(t, !listener_pending(&listener))
}
