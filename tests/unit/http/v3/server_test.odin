package http3

import "base:runtime"
import "base:sanitizer"
import "core:bytes"
import "core:mem"
import "core:net"
import "core:strings"
import "core:testing"
import "core:time"
import "shared:async/budget"
import "shared:async/quic"
import "shared:async/tls"

field_is :: proc(fields: []Field, name, value: string) -> bool {
	for field in fields {
		if field.name == name && field.value == value {
			return true
		}
	}

	return false
}

@(test)
h3_quic_stream_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 15 * time.Second)
	p := open_pair(t)
	defer close_pair(p)

	client: Endpoint
	server: Endpoint
	cee, see, cde, sde: [8]Entry
	ces, ses, cds, sds: [256]u8
	cer, ser: [4]Section_Ref
	cdb, sdb: [1]Blocked_Stream
	testing.expect(
		t,
		open_endpoint(&client, p.client, .Client, cee[:], ces[:], cer[:], cde[:], cds[:], cdb[:]) == nil,
	)
	testing.expect(
		t,
		open_endpoint(&server, p.server, .Server, see[:], ses[:], ser[:], sde[:], sds[:], sdb[:]) == nil,
	)

	control: [32]u8
	settings := [?]Setting{{SETTING_QPACK_MAX_TABLE_CAPACITY, 220}}
	cn, cerr, _ := encode_control(control[:], settings[:])
	testing.expect(t, cerr == nil && cn > 0)
	uni, uni_ok := local_uni(.Client, 0)
	testing.expect(t, uni_ok && uni == 2)
	wn, qerr := write_stream(&client, uni, control[:cn], false)
	testing.expect(t, qerr == .None && wn > 0)
	enc_id, enc_ok := local_uni(.Client, 1)
	dec_id, dec_ok := local_uni(.Client, 2)
	testing.expect(t, enc_ok && dec_ok && enc_id == 6 && dec_id == 10)
	type_buf: [4]u8
	tn, terr := varint_encode(type_buf[:], STREAM_ENCODER)
	testing.expect(t, terr == nil && tn > 0)
	wn, qerr = write_stream(&client, enc_id, type_buf[:tn], false)
	testing.expect(t, qerr == .None && wn > 0)
	tn, terr = varint_encode(type_buf[:], STREAM_DECODER)
	testing.expect(t, terr == nil && tn > 0)
	wn, qerr = write_stream(&client, dec_id, type_buf[:tn], false)
	testing.expect(t, qerr == .None && wn > 0)
	srv_uni, srv_ok := local_uni(.Server, 0)
	testing.expect(t, srv_ok && srv_uni == 3)
	wn, qerr = write_stream(&server, srv_uni, control[:cn], false)
	testing.expect(t, qerr == .None && wn > 0)
	wn, qerr = write_stream(&server, 0, control[:1], false)
	testing.expect(t, qerr == .Protocol && wn == 0)

	pair_settle(t, p)
	testing.expect(t, quic.established(p.client) && quic.established(p.server), p.client.reason)

	request_id, id_ok := local_bidi(.Client, 0)
	testing.expect(t, id_ok && request_id == 0)
	fields := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/", false},
		{":authority", "localhost", false},
	}

	body := [?]u8{'o', 'k'}
	encoded: [STREAM_CAP]u8
	n, err, _ := encode_message(&client, request_id, encoded[:], fields[:], body[:], .Request)
	testing.expect(t, err == nil && n > 1)
	wn, qerr = write_stream(&client, request_id, encoded[:1], false)
	testing.expect(t, qerr == .None && wn == 1)
	pair_settle(t, p)

	got: [8]Field
	storage: [256]u8
	data: [8]u8
	scratch: [128]u8
	settings_dst: [4]Setting
	partial, pq := accept_frame(
		&server,
		request_id,
		got[:],
		storage[:],
		data[:],
		settings_dst[:],
		scratch[:],
		.Request,
	)
	testing.expect(t, pq == .None && partial.error == .Need_Input && partial.consumed == 0)
	held, parsed, _, ok := stream_state(&server, request_id)
	testing.expect(t, ok && held == 1 && parsed == 0)

	wn, qerr = write_stream(&client, request_id, encoded[1:n], true)
	testing.expect(t, qerr == .None && wn == n - 1)
	pair_settle(t, p)

	saw_headers, saw_body, saw_fin := false, false, false

	for _ in 0 ..< 4 {
		inb, aq := accept_frame(
			&server,
			request_id,
			got[:],
			storage[:],
			data[:],
			settings_dst[:],
			scratch[:],
			.Request,
		)
		testing.expect(t, aq == .None)
		if inb.error == .Need_Input {
			break
		}
		testing.expect(t, inb.error == nil && inb.consumed > 0)

		if inb.headers > 0 {
			saw_headers = true
			testing.expect(t, inb.headers == 4 && !inb.acknowledge)
			testing.expect(t, field_is(got[:inb.headers], ":method", "GET"))
			testing.expect(t, field_is(got[:inb.headers], ":scheme", "https"))
			testing.expect(t, field_is(got[:inb.headers], ":path", "/"))
			testing.expect(t, field_is(got[:inb.headers], ":authority", "localhost"))
		}

		if inb.data > 0 {
			saw_body = true
			testing.expect(t, inb.type == FRAME_DATA && string(data[:inb.data]) == "ok")
		}

		if inb.fin {
			saw_fin = true
		}
		if saw_headers && saw_body && saw_fin {
			break
		}
	}

	testing.expect(t, saw_headers && saw_body && saw_fin)

	cap_buf: [8]u8
	_, cap_err := encoder_set_capacity(&client.enc, cap_buf[:], 220)
	testing.expect(t, cap_err == nil)
	ins_buf: [32]u8
	_, ins_err := encoder_insert(&client.enc, ins_buf[:], scratch[:], "x", "1")
	testing.expect(t, ins_err == nil)
	blocked_fields := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example", false},
		{":path", "/", false},
		{"x", "1", false},
	}

	blocked_id, blocked_ok := local_bidi(.Client, 1)
	testing.expect(t, blocked_ok && blocked_id == 4)
	bn, berr, _ := encode_message(&client, blocked_id, encoded[:], blocked_fields[:], nil, .Request)
	testing.expect(t, berr == nil && bn > 0)
	wn, qerr = write_stream(&client, blocked_id, encoded[:bn], true)
	testing.expect(t, qerr == .None && wn == bn)
	pair_settle(t, p)
	blocked, bq := accept_frame(
		&server,
		blocked_id,
		got[:],
		storage[:],
		data[:],
		settings_dst[:],
		scratch[:],
		.Request,
	)
	testing.expect(
		t,
		bq == .None && blocked.error == .Blocked && blocked.scope == .Stream && blocked.consumed == 0,
	)
	snapshot := stream_bytes(&server, blocked_id)
	testing.expect(t, len(snapshot) == bn)
	saved: [STREAM_CAP]u8
	copy(saved[:len(snapshot)], snapshot)
	again, aq := accept_frame(&server, blocked_id, got[:], storage[:], data[:], settings_dst[:], scratch[:], .Request)
	testing.expect(t, aq == .None && again.error == .Blocked && again.consumed == 0)
	testing.expect(t, bytes.equal(stream_bytes(&server, blocked_id), saved[:len(snapshot)]))
	_, parsed, _, ok = stream_state(&server, blocked_id)
	testing.expect(t, ok && parsed == 0 && sdb[0].used && sdb[0].id == blocked_id)

	bad_id, bad_ok := local_bidi(.Client, 2)
	testing.expect(t, bad_ok && bad_id == 8)
	fn, ferr, fq := write_frame(&client, bad_id, FRAME_DATA, body[:], true)
	testing.expect(t, ferr == nil && fq == .None && fn == len(body) + 2)
	pair_settle(t, p)
	bad, dq := accept_frame(&server, bad_id, got[:], storage[:], data[:], settings_dst[:], scratch[:], .Request)
	testing.expect(t, dq == .None && bad.error == Error_Code.H3_Frame_Unexpected && bad.consumed == 0)
	_, parsed, _, ok = stream_state(&server, bad_id)
	testing.expect(t, ok && parsed == 0)

	response := [?]Field{{":status", "200", false}}
	rn, rerr, rq := write_message(&server, request_id, encoded[:], response[:], nil, .Response, true)
	testing.expect(t, rerr == nil && rq == .None && rn > 0)
	pair_settle(t, p)
	reply, reply_error := accept_frame(
		&client,
		request_id,
		got[:],
		storage[:],
		data[:],
		settings_dst[:],
		scratch[:],
		.Response,
	)
	testing.expect(t, reply_error == .None && reply.error == nil && reply.headers == 1 && reply.fin)
	testing.expect(t, field_is(got[:reply.headers], ":status", "200"))
}

handshake_admit_no :: proc(_: rawptr) -> quic.Handshake_Admission {
	return .Refused
}

handshake_admit_later :: proc(_: rawptr) -> quic.Handshake_Admission {
	return .Deferred
}

handshake_admit_yes :: proc(_: rawptr) -> quic.Handshake_Admission {
	return .Admitted
}

handshake_release_count :: proc(user: rawptr) {
	if n := cast(^int)user; n != nil {
		n^ += 1
	}
}

@(test)
listener_handshake_admit_is_optional :: proc(t: ^testing.T) {
	s: Server
	reserved := false
	testing.expect_value(t, listener_may_admit(&s, &reserved), quic.Handshake_Admission.Admitted)
	testing.expect(t, !reserved, "no hook reserves nothing")
	s.config.handshake_admit = handshake_admit_no
	testing.expect_value(t, listener_may_admit(&s, &reserved), quic.Handshake_Admission.Refused)
	testing.expect(t, !reserved, "a refusal reserves nothing")
	s.config.handshake_admit = handshake_admit_later
	testing.expect_value(t, listener_may_admit(&s, &reserved), quic.Handshake_Admission.Deferred)
	testing.expect(t, !reserved, "a deferral reserves nothing")
	s.config.handshake_admit = handshake_admit_yes
	testing.expect_value(t, listener_may_admit(&s, &reserved), quic.Handshake_Admission.Admitted)
	testing.expect(t, reserved, "an allowance reserves")
}

@(test)
live_close_releases_a_handshake_once :: proc(t: ^testing.T) {
	calls := 0
	state := new(Live)
	defer free(state)
	defer live_slots_free(state)
	state.handshake_held = true
	state.config.handshake_release = handshake_release_count
	state.config.handshake_user = &calls
	live_handshake_release(state)
	testing.expect_value(t, calls, 1)
	live_handshake_release(state)
	testing.expect_value(t, calls, 1)

	state.handshake_held = true
	live_close(state)
	testing.expect_value(t, calls, 2)
	live_close(state)
	testing.expect_value(t, calls, 2)
}

@(test)
h3_coalesced_bad_initial_does_not_hide_later_packet :: proc(t: ^testing.T) {
	original := transmute([]u8)string("original")
	client := transmute([]u8)string("clientid")
	packet := auth_test_initial(t, .Client, original, client, original)
	damaged := packet
	damaged[len(damaged) - 1] ~= 1
	datagram: [2400]u8
	copy(datagram[:], damaged[:])
	copy(datagram[1200:], packet[:])
	view, admitted := initial_datagram_authenticated(datagram[:])
	testing.expect(t, admitted)
	testing.expect_value(t, string(view.invariant.destination_id), "original")
	s := new(Live)
	assert(live_handshake_claim(s))
	defer free(s)
	defer live_handshake_free(s)
	assert(
		quic.handshake_init(
			&s.hs,
			.Server,
			[]string{"h3"},
			s.initial_mem[0][:],
			s.initial_mem[1][:],
			s.initial_mem[2][:],
		) ==
		.None,
	)
	defer quic.handshake_fail(&s.hs)
	live_ingest(s, datagram[:])
	testing.expect(t, !s.dead && s.installed && s.hs.have_largest[0])
	other := auth_test_initial(
		t,
		.Client,
		transmute([]u8)string("other-id"),
		client,
		transmute([]u8)string("other-id"),
	)
	other[len(other) - 1] ~= 1
	copy(datagram[:], other[:])
	copy(datagram[1200:], packet[:])
	_, wrong := initial_datagram_authenticated(datagram[:])
	testing.expect(t, !wrong)
}

@(test)
h3_initial_authentication_tries_a_bounded_number_of_packets :: proc(t: ^testing.T) {
	original := transmute([]u8)string("original")
	client := transmute([]u8)string("clientid")
	packet := auth_test_initial(t, .Client, original, client, original)
	damaged := packet
	damaged[len(damaged) - 1] ~= 1
	datagram: [3600]u8
	copy(datagram[:], damaged[:])
	copy(datagram[1200:], damaged[:])
	copy(datagram[2400:], packet[:])
	_, admitted := initial_datagram_authenticated(datagram[:])
	testing.expect(t, !admitted, "the third Initial packet is not tried")
	short := [?]u8{0xc0, 0, 0, 0, 1, 8, 'o', 'r', 'i', 'g', 'i', 'n', 'a', 'l', 0, 0, 1, 0}
	testing.expect(t, !initial_packet_authenticated(short[:], 1200), "too short to sample")
	flood: [1206]u8

	for at := 0; at < len(flood); at += len(short) {
		copy(flood[at:], short[:])
	}

	_, flooded := initial_datagram_authenticated(flood[:])
	testing.expect(t, !flooded)
}

@(test)
h3_server_discards_changed_initial_source_before_frame_effects :: proc(t: ^testing.T) {
	s := new(Live)
	assert(live_handshake_claim(s))
	defer free(s)
	defer live_handshake_free(s)
	assert(
		quic.handshake_init(
			&s.hs,
			.Server,
			[]string{"h3"},
			s.initial_mem[0][:],
			s.initial_mem[1][:],
			s.initial_mem[2][:],
		) ==
		.None,
	)
	defer quic.handshake_fail(&s.hs)
	original := transmute([]u8)string("original")
	first := auth_test_initial(t, .Client, original, transmute([]u8)string("clientid"), original)
	live_ingest(s, first[:])
	assert(s.installed && !s.dead)
	poison := auth_test_initial(
		t,
		.Client,
		original,
		transmute([]u8)string("changed!"),
		original,
		false,
		nil,
		[]u8{0x1e},
	)
	live_ingest(s, poison[:])
	testing.expect(t, !s.dead)
	testing.expect_value(t, string(s.client_scid[:s.client_scid_len]), "clientid")
}

@(test)
h3_unauthenticated_initial_does_not_install_server_keys :: proc(t: ^testing.T) {
	s := new(Live)
	assert(live_handshake_claim(s))
	defer free(s)
	defer live_handshake_free(s)
	assert(
		quic.handshake_init(
			&s.hs,
			.Server,
			[]string{"h3"},
			s.initial_mem[0][:],
			s.initial_mem[1][:],
			s.initial_mem[2][:],
		) ==
		.None,
	)
	defer quic.handshake_fail(&s.hs)
	original := transmute([]u8)string("original")
	packet := auth_test_initial(t, .Client, original, transmute([]u8)string("clientid"), original)
	bad := packet
	bad[len(bad) - 1] ~= 1
	live_ingest(s, bad[:])
	testing.expect(t, !s.dead && !s.installed && !s.hs.have_initial && s.odcid_len == 0 && s.client_scid_len == 0)
	live_ingest(s, packet[:])
	testing.expect(t, !s.dead && s.installed && s.hs.have_initial && s.hs.have_largest[0])
	testing.expect_value(t, string(s.odcid[:s.odcid_len]), "original")
	testing.expect_value(t, string(s.client_scid[:s.client_scid_len]), "clientid")
}

@(test)
h3_request_field_limits_are_validated_and_advertised :: proc(t: ^testing.T) {
	testing.expect(t, request_field_limits_valid({}))
	testing.expect(t, !request_field_limits_valid({max_request_fields = -1}))
	testing.expect(t, !request_field_limits_valid({max_request_fields = MAX_REQUEST_FIELDS + 1}))
	testing.expect(t, !request_field_limits_valid({max_request_field_bytes = MAX_REQUEST_FIELD_BYTES + 1}))
	testing.expect_value(t, request_field_limit({}), 128)
	testing.expect_value(t, request_field_bytes({}), 16 * 1024)
	testing.expect_value(t, request_section_size({}), u64(16 * 1024 + 32 * 128))
	testing.expect_value(t, request_section_size({max_request_fields = 8, max_request_field_bytes = 1024}), u64(1280))
	testing.expect(t, stream_buffer_size({}) >= 16 * 1024 + 128 * 16)
}

@(test)
h3_request_stream_limit_is_configured_and_advertised :: proc(t: ^testing.T) {
	advertised :: proc(params: []u8, id: u64) -> (u64, bool) {
		at := 0
		for at < len(params) {
			key, kn, ke := varint_decode(params[at:])
			assert(ke == nil)
			at += kn
			length, ln, le := varint_decode(params[at:])
			assert(le == nil)
			at += ln
			if key == id {
				value, _, ve := varint_decode(params[at:at + int(length)])
				assert(ve == nil)
				return value, true
			}
			at += int(length)
		}
		return 0, false
	}

	testing.expect_value(t, request_stream_limit({}), 100)
	testing.expect_value(t, request_stream_limit(listener_config_default()), 100)
	testing.expect_value(t, request_stream_limit({max_request_streams = 7}), 7)
	config := listener_config_default()
	config.endpoint = {net.IP4_Loopback, 0}
	config.get_certificate = proc(_: ^tls.Client_Hello_Info, _: rawptr) -> ^tls.Certificate {
		return nil
	}
	testing.expect(t, live_config_valid(config))
	config.max_request_streams = MAX_REQUEST_STREAMS
	testing.expect(t, live_config_valid(config))
	config.max_request_streams = MAX_REQUEST_STREAMS + 1
	testing.expect(t, !live_config_valid(config))
	config.max_request_streams = -1
	testing.expect(t, !live_config_valid(config))
	testing.expect(t, LIVE_STREAMS >= MAX_REQUEST_STREAMS + PEER_UNI_STREAMS)

	params: [256]u8
	n := live_transport_parameters(params[:], []u8{1}, []u8{2})
	bidi, has_bidi := advertised(params[:n], 0x08)
	uni, has_uni := advertised(params[:n], 0x09)
	testing.expect(t, has_bidi && bidi == 100, "default initial_max_streams_bidi")
	testing.expect(t, has_uni && uni == PEER_UNI_STREAMS, "initial_max_streams_uni")
	n = live_transport_parameters(params[:], []u8{1}, []u8{2}, 30000, 7)
	bidi, has_bidi = advertised(params[:n], 0x08)
	testing.expect(t, has_bidi && bidi == 7, "configured initial_max_streams_bidi")
}

@(test)
h3_full_table_keeps_a_validated_handshake_in_progress :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	quic.listener_table_init(&s.ln)
	defer quic.listener_table_destroy(&s.ln)
	peers := [2]^Live{new(Live), new(Live)}
	defer free(peers[0])
	defer free(peers[1])

	for p, i in peers {
		p.conn.scid[0] = u8(i + 1)
		at := quic.listener_slot_take(&s.ln)
		assert(at == i)
		quic.listener_slot_fill(&s.ln, at, &p.conn)
		s.touched[i] = time.tick_now()
	}

	peers[0].retry.validated = true
	peers[1].validated = true
	quic.listener_slot_update(&s.ln, 0)
	quic.listener_slot_update(&s.ln, 1)
	testing.expect_value(t, listener_evict_candidate(s), -1)
	s.touched[0] = time.tick_add(time.tick_now(), -2 * LISTENER_EVICT_QUIET)
	testing.expect_value(t, listener_evict_candidate(s), 0)
	peers[1].validated = false
	quic.listener_slot_update(&s.ln, 1)
	testing.expect_value(t, listener_evict_candidate(s), 1)
}

@(test)
h3_server_control_stream_skips_large_unknown_frames :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 2)
	assert(live_slot_buffer(s, slot))
	defer live_slot_free(s, slot)
	size := 4 * len(slot.buf)
	at := copy(slot.buf, []u8{u8(STREAM_CONTROL), 0x04, 0x00})
	n, _ := varint_encode(slot.buf[at:], 0x21)
	at += n
	n, _ = varint_encode(slot.buf[at:], u64(size))
	at += n
	slot.contig = at
	testing.expect(t, live_h3_stream(s, slot) && !s.dead && slot.parsed == slot.contig)
	left := size

	for left > 0 {
		slot.parsed = 0
		slot.contig = min(left, len(slot.buf))
		testing.expect(t, live_h3_stream(s, slot) && !s.dead)

		if s.dead || slot.parsed != slot.contig {
			return
		}

		left -= slot.contig
	}

	slot.parsed = 0
	slot.contig = copy(slot.buf, []u8{0x0d, 0x01, 0x05})
	testing.expect(t, live_h3_stream(s, slot) && !s.dead)
	slot.parsed = 0
	slot.contig = copy(slot.buf, []u8{0x0d, 0x01, 0x03})
	testing.expect(t, !live_h3_stream(s, slot) && s.dead)
	testing.expectf(t, strings.contains(s.reason, "H3_Id_Error"), "closed for %q", s.reason)
}

@(test)
h3_server_critical_stream_closed_with_fin :: proc(t: ^testing.T) {
	Case :: struct {
		wire:     []u8,
		critical: bool,
	}

	for sample in ([]Case {
			{{u8(STREAM_CONTROL)}, true},
			{{u8(STREAM_CONTROL), 0x04, 0x00}, true},
			{{u8(STREAM_ENCODER)}, true},
			{{u8(STREAM_ENCODER), 0x20}, true},
			{{u8(STREAM_DECODER)}, true},
			{{u8(STREAM_DECODER), 0x40}, true},
			{{0x21}, false},
			{{0x21, 0x01, 0x02}, false},
		}) {
		s := new(Live)
		assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
		slot := live_in_stream(s, 2)
		assert(live_slot_buffer(s, slot))
		slot.contig = copy(slot.buf, sample.wire)
		slot.fin = true
		live_h3_stream(s, slot)
		testing.expectf(t, s.dead == sample.critical, "% x: dead %v (%q)", sample.wire, s.dead, s.reason)

		if sample.critical {
			testing.expectf(t, strings.contains(s.reason, "H3_Closed_Critical_Stream"), "% x: closed for %q", sample.wire, s.reason)
		} else {
			testing.expect(t, slot.discard && slot.parsed == slot.contig)
		}

		live_slot_free(s, slot)
		qpack_transport_destroy(&s.qpack)
		free(s)
	}
}

@(test)
h3_live_step_takes_would_block_as_an_idle_receive :: proc(t: ^testing.T) {
	testing.expect(t, receive_idle(net.UDP_Recv_Error.Timeout))
	testing.expect(t, receive_idle(net.UDP_Recv_Error.Would_Block))
	testing.expect(t, receive_idle(net.UDP_Recv_Error.Interrupted))
	testing.expect(t, !receive_idle(nil))
	testing.expect(t, !receive_idle(net.UDP_Recv_Error.Invalid_Argument))
}

@(test)
h3_endpoint_rejects_frames_over_its_buffer_and_client_push :: proc(t: ^testing.T) {
	ep := new(Endpoint)
	defer free(ep)
	ep.role = .Server
	ep.limits = DEFAULT_LIMITS
	slot := drive_slot(ep, 0, true)
	length := STREAM_CAP + 44
	slot.n = copy(slot.raw[:], []u8{0x01, 0x40 | u8(length >> 8), u8(length)})
	slot.n = STREAM_CAP
	inbound := decode_one(ep, 0, nil, nil, nil, nil, nil, .Request)
	testing.expectf(t, inbound.error == .Limit_Exceeded && inbound.scope == .Connection, "got %v", inbound.error)

	push := drive_slot(ep, 2, true)
	push.n = copy(push.raw[:], []u8{u8(STREAM_PUSH), 0x00})
	inbound = decode_one(ep, 2, nil, nil, nil, nil, nil, .Request)
	testing.expect(t, inbound.error == Error_Code.H3_Stream_Creation_Error && inbound.scope == .Connection)
}

@(test)
h3_server_ignores_retry_and_version_negotiation :: proc(t: ^testing.T) {
	scid := "serverid-16bytes"
	client := "clientid"
	retry: [64]u8
	at := copy(retry[:], []u8{0xf0, 0, 0, 0, 1})
	retry[at] = u8(len(scid))
	at += 1
	at += copy(retry[at:], scid)
	retry[at] = u8(len(client))
	at += 1
	at += copy(retry[at:], client)
	at += copy(retry[at:], "token")
	at += 16
	retry_n := at
	version_negotiation: [64]u8
	at = copy(version_negotiation[:], []u8{0x80, 0, 0, 0, 0})
	version_negotiation[at] = u8(len(scid))
	at += 1
	at += copy(version_negotiation[at:], scid)
	version_negotiation[at] = u8(len(client))
	at += 1
	at += copy(version_negotiation[at:], client)
	at += copy(version_negotiation[at:], []u8{0, 0, 0, 1})
	version_negotiation_n := at

	for adopted in ([2]bool{false, true}) {
		s := new(Live)
		defer free(s)
		defer live_slots_free(s)
		copy(s.scid[:], scid)
		s.client_scid_len = copy(s.client_scid[:], client)
		s.installed = true
		s.adopted = adopted
		s.next_pn = {2, 3, 4}
		live_ingest(s, retry[:retry_n])
		live_ingest(s, version_negotiation[:version_negotiation_n])
		testing.expectf(t, !s.dead, "adopted %v: died: %s", adopted, s.reason)
		testing.expect(t, s.next_pn == {2, 3, 4} && s.ack_dirty == {})
		testing.expect(t, !s.validated && !s.handshake_seen && !s.have_peer)
		testing.expect_value(t, s.bytes_out, 0)
	}
}

@(test)
h3_live_server_refuses_a_client_push_stream :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	slot := live_in_stream(s, 2)
	assert(live_slot_buffer(s, slot))
	defer live_slot_free(s, slot)
	slot.contig = copy(slot.buf, []u8{u8(STREAM_PUSH), 0x00})
	testing.expect(t, !live_h3_stream(s, slot) && s.dead)
	testing.expectf(t, strings.contains(s.reason, "H3_Stream_Creation_Error"), "closed for %q", s.reason)
}

@(test)
h3_deadline_closed_connection_answers_datagrams_with_its_close :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	p := open_live_pair(t, s)
	defer close_live_pair(p)
	live_deadline_close(s)
	assert(s.timeout_closing && !s.dead)
	packet: [1200]u8
	n, pe := quic.pump(&s.transport, transport_now_us(), packet[:])
	assert(pe == .None && n > 0)
	assert(s.transport.phase == .Draining && s.transport.closing_len > 0)
	datagram := [?]u8{0x40, 1, 2, 3, 4, 5, 6, 7}
	live_ingest(s, datagram[:])
	testing.expect_value(t, s.transport.closing_received, 1)
	testing.expect(t, !s.transport.closing_due, "the close owed for the datagram was not written again")
	testing.expect(t, !s.dead && s.timeout_closing, s.reason)
}

no_certificate :: proc(hello: ^tls.Client_Hello_Info, user: rawptr) -> ^tls.Certificate {
	return nil
}

Test_Server :: struct {
	server: Server,
	peers:  [8]^quic.Server_Conn,
}

test_server_open :: proc() -> ^Test_Server {
	ts := new(Test_Server)
	ts.server.config = listener_config_default()
	ts.server.config.get_certificate = no_certificate
	ts.server.peers = ts.peers[:]

	return ts
}

test_server_close :: proc(ts: ^Test_Server) {
	for c in ts.peers {
		if p := live_of(c); p != nil {
			live_close(p)
			free(p)
		}
	}

	free(ts)
}

@(test)
h3_live_slot_index_agrees_with_the_scan :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	ids: [4 * 100]u64

	for &id, i in ids {
		id = u64(i / 4 * 4 + i % 4)
	}

	state := u64(0x9e3779b97f4a7c15)
	roll :: proc(state: ^u64, n: int) -> int {
		state^ = state^ * 6364136223846793005 + 1442695040888963407
		return int((state^ >> 33) % u64(n))
	}

	full := false

	for step in 0 ..< 6000 {
		id := ids[roll(&state, len(ids))]
		opens := 3 if step < 3000 else 1

		kind := roll(&state, 5)

		if kind < opens {
			if live_in_stream(s, id) == nil {
				full = true
			}
		} else if kind == 3 {
			if slot := live_in_stream_scan(s, id); slot != nil {
				live_release(s, slot, .Completed)
			}
		} else if slot := live_in_stream_scan(s, id); slot != nil {
			live_slot_free(s, slot)
			live_slot_clear(s, slot)
		}

		testing.expect(t, live_slot_find(s, id) == live_in_stream_scan(s, id), "the index and the scan disagree")
		open := 0

		for slot_at in 0 ..< LIVE_STREAMS {
			slot := live_slot_at(s, slot_at) or_continue
			open += int(live_slot_open(slot))
		}

		testing.expectf(t, s.open_requests == open, "step %d: %d open, counted %d", step, open, s.open_requests)

		if step % 16 == 0 {
			for other in ids {
				testing.expectf(t, live_slot_find(s, other) == live_in_stream_scan(s, other), "step %d: id %d", step, other)
			}
		}
	}

	testing.expect(t, full, "the table filled")

	for id in ids {
		if slot := live_in_stream_scan(s, id); slot != nil {
			live_slot_free(s, slot)
			live_slot_clear(s, slot)
		}

		for other in ids {
			testing.expectf(t, live_slot_find(s, other) == live_in_stream_scan(s, other), "draining: id %d", other)
		}
	}

	for entry in s.slot_index {
		testing.expect(t, entry.slot == 0, "the emptied table indexes nothing")
	}
}

@(test)
h3_live_next_due_is_the_earliest_timer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	p := open_live_pair(t, s)
	defer close_live_pair(p)
	s.adopted = true
	s.complete = true
	s.config = listener_config_default()
	s.config.request_idle_timeout = -1
	now := transport_now_us()
	ms := transport_now()
	U :: quic.MICROS
	transport := max(i64)

	if at, armed := transport_timer_us(&s.transport); armed {
		transport = at
	}

	testing.expect(t, transport > now + 100 * U, "the transport's own timer is far")
	testing.expect_value(t, live_next_due(s, now), transport)

	s.complete = false
	s.idle.initialized = true
	s.handshake_deadline = ms + 7
	testing.expect_value(t, live_next_due(s, now), (ms + 7) * U)
	s.complete = true
	s.idle.initialized = false

	s.config.request_idle_timeout = 5 * time.Millisecond
	s.request_quiet_at = ms
	testing.expect_value(t, live_next_due(s, now), (ms + 5) * U)
	s.request_idle_closing = true
	testing.expect_value(t, live_next_due(s, now), (ms + 10) * U)
	s.request_idle_closing = false
	s.config.request_idle_timeout = -1

	s.config.max_connection_duration = 40 * time.Millisecond
	s.admitted_us = now
	due := live_next_due(s, now)
	testing.expectf(t, due > now && due <= now + 40 * U, "the duration limit: %d after now", due - now)
	s.duration_closing = true
	testing.expect_value(t, live_next_due(s, now), transport)
	s.duration_closing = false
	s.config.max_connection_duration = 0

	s.config.request_phases = {
		enabled        = true,
		header         = time.Second,
		body           = time.Second,
		large_body     = time.Second,
		response       = time.Second,
		connect_accept = time.Second,
		connect_close  = time.Second,
	}
	slot := live_in_stream(s, 0)
	slot.phase = .Header
	slot.phase_until = ms + 3
	testing.expect_value(t, live_next_due(s, now), (ms + 3) * U)
	slot.phase = .Tunnel
	testing.expect_value(t, live_next_due(s, now), transport)
	slot.phase = .Body
	live_release(s, slot, .Completed)
	testing.expect_value(t, live_next_due(s, now), transport)
}

H3_SERVICE_FAR :: max(i64) - 1

@(test)
h3_server_service_passes_by_a_quiet_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	ts := test_server_open()
	defer test_server_close(ts)
	s := &ts.server
	p := new(Live)
	defer free(p)
	defer live_slots_free(p)
	pair := open_live_pair(t, p)
	defer close_live_pair(pair)
	p.adopted = true
	p.complete = true
	p.have_peer = true
	p.config = s.config
	ts.peers[0] = &p.conn
	defer ts.peers[0] = nil

	server_service(&s.ln, true)
	testing.expect(t, p.quiet, "nothing in flight")
	testing.expect(t, p.next_due_us > transport_now_us(), "nothing due")

	serviced :: proc(t: ^testing.T, s: ^Server, p: ^Live, want: bool, label: string) {
		p.next_due_us = H3_SERVICE_FAR
		server_service(&s.ln, true)
		testing.expectf(t, (p.next_due_us != H3_SERVICE_FAR) == want, "%s: serviced %v", label, p.next_due_us != H3_SERVICE_FAR)
	}

	serviced(t, s, p, false, "quiet")
	p.bytes_in += 100
	serviced(t, s, p, true, "a datagram")
	serviced(t, s, p, false, "answered by the pass that serviced it")

	p.next_due_us = transport_now_us()
	server_service(&s.ln, true)
	testing.expect(t, p.next_due_us > transport_now_us(), "a due timer was serviced")

	p.control.n = 1
	serviced(t, s, p, true, "control octets")
	p.control.n = 0
	p.shutdown.local_draining = true
	serviced(t, s, p, true, "a shutdown")
	p.shutdown.local_draining = false
	p.shutdown.received = true
	serviced(t, s, p, true, "a GOAWAY from the peer")
	p.shutdown = {}
	serviced(t, s, p, false, "quiet again")
	p.shutdown.have_admitted = true
	p.shutdown.highest_admitted = 8
	serviced(t, s, p, false, "quiet after admitting requests")
	p.shutdown = {}

	_ = live_in_stream(p, 0)
	p.bytes_in += 100
	server_service(&s.ln, true)
	testing.expect(t, !p.quiet, "a request is in flight")
	p.sent_bytes_in = p.bytes_in
	testing.expect(t, !live_service_skips(p, transport_now_us()), "an open request is serviced")
}

@(test)
h3_listener_next_wait_reads_a_quiet_connection_from_its_due_time :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	ts := test_server_open()
	defer test_server_close(ts)
	s := &ts.server
	s.have_socket = true
	p := new(Live)
	defer free(p)
	defer live_slots_free(p)
	pair := open_live_pair(t, p)
	defer close_live_pair(pair)
	p.adopted = true
	p.complete = true
	p.have_peer = true
	p.config = s.config
	ts.peers[0] = &p.conn
	defer ts.peers[0] = nil

	server_service(&s.ln, true)
	testing.expect(t, live_service_skips(p, transport_now_us()), "a quiet connection is passed by")

	p.next_due_us = transport_now_us() + 5 * quic.MICROS
	wait, armed, write := listener_next_wait(s)
	testing.expectf(t, armed && !write && wait <= 5 * time.Millisecond, "the recorded due time: %v %v %v", wait, armed, write)

	p.bytes_in += 100
	wait, armed, _ = listener_next_wait(s)
	testing.expectf(t, armed && wait > 5 * time.Millisecond, "its own timers: %v %v", wait, armed)
}

held_live_open :: proc(t: ^testing.T, s: ^Server, ts: ^Test_Server) -> (^Live, ^Pair) {
	p := new(Live)
	pair := open_live_pair(t, p)
	p.adopted = true
	p.complete = true
	p.have_peer = true
	p.serial = 7
	p.config = s.config
	p.config.marks_changes = true
	slot := live_in_stream(p, 0)
	slot.opened = true
	slot.request.deadline = time.time_add(time.now(), time.Hour)
	slot.deadline_us = transport_now_us() + duration_us(time.Hour)
	ts.peers[0] = &p.conn

	return p, pair
}

held_serviced :: proc(s: ^Server, p: ^Live) -> bool {
	p.next_due_us = H3_SERVICE_FAR
	server_service(&s.ln, true)

	return p.next_due_us != H3_SERVICE_FAR
}

@(test)
h3_server_service_passes_by_a_held_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	ts := test_server_open()
	defer test_server_close(ts)
	s := &ts.server
	p, pair := held_live_open(t, s, ts)
	defer free(p)
	defer close_live_pair(pair)
	defer ts.peers[0] = nil

	p.bytes_in += 100
	testing.expect(t, held_serviced(s, p), "a datagram")
	testing.expect(t, !p.quiet, "a request is in flight")
	testing.expect(t, !p.marked, "the service left nothing to the next pass")
	testing.expect(t, !held_serviced(s, p), "held, nothing changed")

	server_service(&s.ln, true)
	p.next_due_us = transport_now_us()
	testing.expect(t, !live_service_skips(p, transport_now_us()), "a due timer")
	server_service(&s.ln, true)
	testing.expect(t, p.next_due_us > transport_now_us(), "the due timer was serviced")
	testing.expect(t, live_service_skips(p, transport_now_us()), "and then passed by")

	listener_mark(s, p.serial)
	testing.expect(t, held_serviced(s, p), "its mark")
	testing.expect(t, !held_serviced(s, p), "the mark is taken by one service")
	listener_mark(s, p.serial + 1)
	testing.expect(t, !held_serviced(s, p), "another connection's mark")
	listener_mark_all(s)
	testing.expect(t, held_serviced(s, p), "every connection's mark")
	testing.expect(t, !held_serviced(s, p), "taken")

	listener_mark(s, p.serial)
	p.next_due_us = H3_SERVICE_FAR
	server_service(&s.ln, false)
	testing.expect(t, p.marked, "kept while not serviced")

	p.config.marks_changes = false
	testing.expect(t, !live_service_skips(p, transport_now_us()), "an application that waits to be polled")
	server_service(&s.ln, true)
	testing.expect(t, !live_service_skips(p, transport_now_us()), "on every pass")
	p.config.marks_changes = true
	testing.expect(t, !held_serviced(s, p), "marks again")

	p.complete = false
	testing.expect(t, held_serviced(s, p), "a handshake not complete")
	p.complete = true
	p.early_started = true
	testing.expect(t, held_serviced(s, p), "early data not confirmed")
	p.early_started = false
	testing.expect(t, !held_serviced(s, p), "complete")
}

@(test)
h3_live_held_due_counts_every_held_timer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	p := new(Live)
	defer free(p)
	defer live_slots_free(p)
	defer live_slots_free(p)
	p.config = listener_config_default()
	now := i64(1_000_000_250)
	tick := i64(1_001_000_000)
	testing.expect_value(t, live_held_due(p, now), tick)

	slot := live_in_stream(p, 0)
	slot.opened = true
	slot.deadline_us = now + 300_000
	testing.expectf(t, live_held_due(p, now) <= now + 300_000, "a request not finished: %d", live_held_due(p, now) - now)
	slot.discard = true
	testing.expect_value(t, live_held_due(p, now), tick)
	slot.discard = false

	slot.dispatched = true
	testing.expect(t, live_held_due(p, now) <= now + 300_000, "a request not answered")
	slot.ready = true
	testing.expect_value(t, live_held_due(p, now), tick)
	slot.ready = false
	slot.extended = true
	testing.expect_value(t, live_held_due(p, now), tick)
	slot.extended = false
	slot.cancel_pending = true
	testing.expect_value(t, live_held_due(p, now), tick)
	slot.cancel_pending = false

	slot.deadline_us = now - 1_000_000
	testing.expectf(t, live_held_due(p, now) <= now - 999_000, "a passed deadline keeps its time: %d", live_held_due(p, now) - now)
	p.config.request_phases.enabled = true
	testing.expect_value(t, live_held_due(p, now), tick)
	p.config.request_phases.enabled = false
	live_release(p, slot, .Completed)
	testing.expect_value(t, live_held_due(p, now), tick)

	tunnel := live_in_stream(p, 4)
	tunnel.opened = true
	tunnel.extended = true
	tunnel.dispatched = true
	tunnel.ready = true
	tunnel.connect = new(Connect_Stream)
	tunnel.connect.closing_us = now + 300_000
	testing.expect_value(t, live_held_due(p, now), tick)
	tunnel.connect.app_done = true
	testing.expect(t, live_held_due(p, now) <= now + 300_000, "a done tunnel closing")
}

@(test)
h3_live_service_unfinished_names_the_work_left :: proc(t: ^testing.T) {
	p := new(Live)
	defer free(p)
	defer live_slots_free(p)
	testing.expect(t, !live_service_unfinished(p))

	slot := live_in_stream(p, 0)
	slot.opened = true
	testing.expect(t, !live_service_unfinished(p), "a request in flight")
	slot.qpack_waiting = true
	testing.expect(t, live_service_unfinished(p), "a request waiting for the encoder stream")
	slot.qpack_waiting = false
	slot.released = true
	slot.cancel_pending = true
	testing.expect(t, live_service_unfinished(p), "a cancellation waiting for room")
	slot.cancel_pending = false
	testing.expect(t, !live_service_unfinished(p), "released")

	uni := live_in_stream(p, 2)
	uni.opened = true
	uni.contig = 4
	testing.expect(t, live_service_unfinished(p), "octets not parsed")
	uni.parsed = 4
	testing.expect(t, !live_service_unfinished(p), "parsed")
}

@(test)
h3_server_service_keeps_unfinished_work_serviced :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	ts := test_server_open()
	defer test_server_close(ts)
	s := &ts.server
	p, pair := held_live_open(t, s, ts)
	defer free(p)
	defer close_live_pair(pair)
	defer ts.peers[0] = nil

	uni := live_in_stream(p, 2)
	uni.opened = true
	uni.contig = 4
	uni.parsed = 4
	p.bytes_in += 100
	testing.expect(t, held_serviced(s, p), "a datagram")
	testing.expect(t, !held_serviced(s, p), "nothing left")

	uni.parsed = 0
	listener_mark(s, p.serial)
	testing.expect(t, held_serviced(s, p), "marked")
	testing.expect(t, p.marked, "octets the pass left are a mark")
	testing.expect(t, held_serviced(s, p), "serviced again")
}

@(test)
h3_listener_next_wait_reads_a_held_connection_from_its_due_time :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	ts := test_server_open()
	defer test_server_close(ts)
	s := &ts.server
	s.have_socket = true
	p, pair := held_live_open(t, s, ts)
	defer free(p)
	defer close_live_pair(pair)
	defer ts.peers[0] = nil

	p.bytes_in += 100
	server_service(&s.ln, true)
	testing.expect(t, live_service_skips(p, transport_now_us()), "a held connection is passed by")
	wait, armed, _ := listener_next_wait(s)
	testing.expectf(t, armed && wait <= LISTENER_MAX_WAIT, "the response tick at the latest: %v %v", wait, armed)

	p.next_due_us = transport_now_us() + 5 * quic.MICROS
	wait, armed, _ = listener_next_wait(s)
	testing.expectf(t, armed && wait <= 5 * time.Millisecond, "the recorded due time: %v %v", wait, armed)

	listener_mark(s, p.serial)
	testing.expect(t, !live_service_skips(p, transport_now_us()), "marked")
}

@(test)
h3_server_service_within_a_burst_takes_only_what_is_due :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	ts := test_server_open()
	defer test_server_close(ts)
	s := &ts.server
	established := new(Live)
	defer free(established)
	defer live_slots_free(established)
	pair := open_live_pair(t, established)
	defer close_live_pair(pair)
	established.adopted = true
	established.complete = true
	established.have_peer = true
	established.config = s.config
	ts.peers[0] = &established.conn
	defer ts.peers[0] = nil

	established.next_due_us = H3_SERVICE_FAR
	established.bytes_in += 100
	server_service(&s.ln, false)
	testing.expect(t, established.next_due_us == H3_SERVICE_FAR, "left to the complete pass")
	testing.expect(t, established.sent_bytes_in != established.bytes_in, "its datagram not answered yet")
	server_service(&s.ln, true)
	testing.expect(t, established.next_due_us != H3_SERVICE_FAR, "the complete pass services it")
	testing.expect_value(t, established.sent_bytes_in, established.bytes_in)
}

@(test)
h3_open_requests_count_follows_the_slots :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	a := live_in_stream(s, 0)
	b := live_in_stream(s, 4)
	control := live_in_stream(s, 2)
	testing.expect(t, live_in_stream(s, 4) == b, "a claimed slot is found, not claimed again")
	testing.expect_value(t, s.open_requests, 2)
	testing.expect(t, live_requests_in_flight(s))
	live_release(s, a, .Completed)
	live_release(s, a, .Completed)
	testing.expect_value(t, s.open_requests, 1)
	live_slot_clear(s, a)
	live_slot_clear(s, control)
	testing.expect_value(t, s.open_requests, 1)
	live_slot_clear(s, b)
	testing.expect_value(t, s.open_requests, 0)
	testing.expect(t, !live_requests_in_flight(s))
}

@(test)
h3_finished_request_block_serves_the_next_request :: proc(t: ^testing.T) {
	pool := request_test_pool(2)
	defer request_test_pool_destroy(&pool)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config = listener_config_default()
	s.config.request_pool = &pool.pool
	s.allocator = mem.panic_allocator()
	first := live_in_stream(s, 0)
	assert(live_slot_buffer(s, first))
	testing.expect(t, first.block != nil, "a block taken")
	testing.expect_value(t, len(first.buf), stream_buffer_size(s.config))
	testing.expect_value(t, len(first.request_fields), request_field_limit(s.config))
	testing.expect_value(t, len(first.request_storage), request_field_bytes(s.config))
	testing.expect_value(t, len(first.response_wire), RESPONSE_WIRE)
	assert(live_slot_fields(s, first, false) && live_slot_response_wire(s, first))
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 1)
	block := first.block
	live_release(s, first, .Completed)
	testing.expect(t, first.response_wire != nil, "the block stays until the slot is reused")
	live_slot_free(s, first)
	live_slot_clear(s, first)
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0)

	next := live_in_stream(s, 4)
	assert(live_slot_buffer(s, next))
	testing.expect(t, next.block == block, "the last block given back is the next taken")
	other := live_in_stream(s, 8)
	assert(live_slot_buffer(s, other))
	refused := live_in_stream(s, 12)
	testing.expect(t, !live_slot_buffer(s, refused), "the pool is empty")
	testing.expect(t, refused.buf == nil && refused.block == nil)
	testing.expect_value(t, pool.pool.stats.exhausted, 1)

	for slot in ([3]^In_Stream{next, other, refused}) {
		live_slot_free(s, slot)
		live_slot_clear(s, slot)
	}

	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0)
}

@(test)
h3_reused_request_block_holds_none_of_the_last_request :: proc(t: ^testing.T) {
	pool := request_test_pool(1)
	defer request_test_pool_destroy(&pool)
	peers := [2]^Live{new(Live), new(Live)}
	defer for p in peers do free(p)

	for p in peers {
		p.config = listener_config_default()
		p.config.request_pool = &pool.pool
	}

	first := live_in_stream(peers[0], 0)
	assert(live_slot_buffer(peers[0], first))
	request_block_write(first)
	block := first.block
	live_slot_free(peers[0], first)
	live_slot_clear(peers[0], first)

	next := live_in_stream(peers[1], 0)
	assert(live_slot_buffer(peers[1], next))
	testing.expect(t, next.block == block, "the one block, reused")
	testing.expect(t, mem.check_zero(next.buf[:REQUEST_TEST_OCTETS]), "the stream's octets wiped")
	testing.expect(t, mem.check_zero(next.request_storage[:64]), "the head's octets wiped")
	testing.expect(t, mem.check_zero(next.response_wire[:64]), "the response's octets wiped")
	testing.expect_value(t, next.request_fields[0], Field{})
	testing.expect_value(t, next.request_fields[1], Field{})
	testing.expect(t, next.buf_used == 0 && next.wire_used == 0, "nothing written yet")
	live_slot_free(peers[1], next)
	live_slot_clear(peers[1], next)
}

@(test)
h3_slot_page_from_a_dirty_pool_is_empty :: proc(t: ^testing.T) {
	region, failed := mem.alloc_bytes(SLOT_PAGE_BYTES, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	defer mem.free_bytes(region)
	defer sanitizer.address_unpoison(region)
	mem.set(raw_data(region), 0xa5, len(region))
	pages: budget.Block_Pool
	assert(budget.block_pool_init_fixed(&pages, region, SLOT_PAGE_BYTES, 1, nil) == .None)
	defer budget.block_pool_destroy(&pages)
	s := new(Live)
	defer free(s)
	s.config.page_pool = &pages
	page := live_slot_page_take(s)

	if !testing.expect(t, page != nil, "a page taken") do return
	testing.expect(t, mem.check_zero(mem.ptr_to_bytes(page)), "the page is all zero")
	for slot in page do testing.expect(t, !slot.used && slot.block == nil && slot.buf == nil)
	testing.expect(t, live_slot_page_take(s) == nil, "one page in the pool")
	live_slot_page_give(s, page)
	testing.expect_value(t, budget.block_pool_out(&pages), 0)
}

@(test)
h3_slot_claim_tells_an_empty_page_pool :: proc(t: ^testing.T) {
	pages: budget.Block_Pool
	assert(budget.block_pool_init_fixed(&pages, nil, SLOT_PAGE_BYTES, 0, nil) == .None)
	defer budget.block_pool_destroy(&pages)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config.page_pool = &pages

	for i in 0 ..< LIVE_SLOT_PAGE {
		slot, exhausted := live_slot_claim(s, u64(4 * i))
		testing.expect(t, slot != nil && !exhausted)
	}

	slot, exhausted := live_slot_claim(s, u64(4 * LIVE_SLOT_PAGE))
	testing.expect(t, slot == nil, "no page for the next slot")
	testing.expect(t, exhausted, "the page pool was empty")
	testing.expect_value(t, pages.stats.exhausted, 1)
}

Request_Test_Pool :: struct {
	pool:   budget.Block_Pool,
	region: []u8,
}

request_test_pool :: proc(count: int) -> Request_Test_Pool {
	stride := request_block_bytes(listener_config_default())
	region, failed := mem.alloc_bytes(count * stride, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	pool := Request_Test_Pool { region = region }
	assert(budget.block_pool_init_fixed(&pool.pool, region, stride, count, nil) == .None)
	return pool
}

request_test_pool_destroy :: proc(pool: ^Request_Test_Pool) {
	budget.block_pool_destroy(&pool.pool)
	sanitizer.address_unpoison(pool.region)
	_ = mem.free_bytes(pool.region)
}

REQUEST_TEST_OCTETS :: 300

request_block_write :: proc(slot: ^In_Stream) {
	mem.set(raw_data(slot.buf), 0xa5, REQUEST_TEST_OCTETS)
	used_mark(&slot.buf_used, REQUEST_TEST_OCTETS)
	mem.set(raw_data(slot.request_storage), 0xb6, 64)
	used_mark(&slot.storage_used, 64)
	slot.request_fields[0] = { name = "authorization", value = "Bearer synthetic" }
	slot.request_fields[1] = { name = ":path", value = "/private" }
	used_mark(&slot.fields_used, 2)
	mem.set(raw_data(slot.response_wire), 0xc7, 64)
	used_mark(&slot.wire_used, 64)
}

pace_one_millisecond :: proc(
	t: ^testing.T,
	m: ^quic.Recovery,
	wait_of: proc(user: rawptr) -> (time.Duration, bool),
	user: rawptr,
) -> int {
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	start := quic.turn_clock_tick()
	m.smoothed_rtt = 100
	m.congestion_window = m.max_datagram_size
	m.pacer_tokens = 0
	m.pacer_at = transport_now_us()
	m.pacer_blocked = true
	sent := 0
	elapsed: time.Duration

	for elapsed < time.Millisecond {
		quic.turn_end(time.tick_add(start, elapsed), outer_wall)
		quic.pacer_refill(m, transport_now_us())

		for m.pacer_tokens >= m.max_datagram_size {
			m.pacer_tokens -= m.max_datagram_size
			sent += 1
		}

		m.pacer_blocked = true
		wait, armed := wait_of(user)

		if !testing.expectf(t, armed && wait > 0 && wait < time.Millisecond, "woken after %v", wait) {
			return sent
		}

		elapsed += wait
	}

	return sent
}

@(test)
h3_listener_wakes_a_paced_connection_within_the_millisecond :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	ts := test_server_open()
	defer test_server_close(ts)
	s := &ts.server
	s.have_socket = true
	p := new(Live)
	defer free(p)
	defer live_slots_free(p)
	pair := open_live_pair(t, p)
	defer close_live_pair(pair)
	p.adopted = true
	p.complete = true
	p.have_peer = true
	p.config = s.config
	ts.peers[0] = &p.conn
	defer ts.peers[0] = nil

	wait_of :: proc(user: rawptr) -> (time.Duration, bool) {
		wait, armed, _ := listener_next_wait((^Server)(user))
		return wait, armed
	}

	sent := pace_one_millisecond(t, &p.transport.model, wait_of, s)
	testing.expectf(t, sent >= 12, "sent %d datagrams in 1 ms, want 12", sent)
}

@(test)
h3_deadlines_are_rounded_up_to_the_microsecond :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	wall := quic.turn_clock_wall()
	quic.turn_end(time.Tick{ _nsec = 5 * i64(time.Second) }, wall)
	now := transport_now_us()
	away := 300 * time.Millisecond + 500

	ts := test_server_open()
	defer test_server_close(ts)
	s := &ts.server
	s.have_socket = true
	p := new(Live)
	defer free(p)
	defer live_slots_free(p)
	defer live_slots_free(p)
	p.config = s.config
	p.config.request_idle_timeout = -1
	p.adopted = true
	p.complete = true
	p.transport.initialized = true
	p.transport.phase = .Established

	slot := live_in_stream(p, 0)
	slot.opened = true
	slot.deadline_us = now + duration_us(away)
	testing.expect_value(t, live_held_due(p, now), now + 300_001)

	ts.peers[0] = &p.conn
	defer ts.peers[0] = nil
	wait, armed, _ := listener_next_wait(s)
	testing.expect(t, armed)
	testing.expect_value(t, wait, 300_001 * time.Microsecond)
	live_release(p, slot, .Completed)

	p.config.max_connection_duration = away
	p.admitted_us = now
	testing.expect_value(t, live_next_due(p, now), now + 300_001)
}

@(test)
h3_passed_deadline_keeps_its_due_time :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	wall := quic.turn_clock_wall()
	start := time.Tick{ _nsec = 5 * i64(time.Second) }
	quic.turn_end(start, wall)
	now := transport_now_us()

	ts := test_server_open()
	defer test_server_close(ts)
	s := &ts.server
	s.have_socket = true
	p := new(Live)
	defer free(p)
	defer live_slots_free(p)
	defer live_slots_free(p)
	p.config = s.config
	p.config.request_idle_timeout = -1
	p.adopted = true
	p.complete = true
	p.transport.initialized = true
	p.transport.phase = .Established
	slot := live_in_stream(p, 0)
	slot.opened = true
	slot.deadline_us = now - 300_000
	testing.expect_value(t, live_held_due(p, now), now - 300_000)

	ts.peers[0] = &p.conn
	defer ts.peers[0] = nil
	due, armed, _ := listener_next_due(s)
	testing.expect(t, armed)
	testing.expect_value(t, due, now - 300_000)

	quic.turn_end(time.tick_add(start, time.Millisecond), time.time_add(wall, time.Millisecond))
	due, armed, _ = listener_next_due(s)
	testing.expect_value(t, due, now - 300_000)
	live_release(p, slot, .Completed)
}

@(test)
listener_pending_ends_when_the_connection_closed :: proc(t: ^testing.T) {
	state := new(Live)
	defer free(state)
	defer live_slots_free(state)
	state.adopted = true
	state.shutdown.local_draining = true
	state.shutdown.sent = true
	state.transport.initialized = true
	state.transport.phase = .Established
	quic.new_record(&state.transport, 3)^ = {
		used = true,
		id   = 3,
		n    = 9,
	}
	state.conn.user = state
	listener: Server
	listener.peers = []^quic.Server_Conn{&state.conn}
	testing.expect(t, listener_pending(&listener), "data not yet acknowledged on an open connection")

	state.shutdown.close_started = true
	state.transport.phase = .Draining
	testing.expect(t, !listener_pending(&listener), "a closed connection's unacknowledged data")
	state.transport.phase = .Closed
	testing.expect(t, !listener_pending(&listener), "a connection past its closing period")
	state.transport.phase = .Failed
	state.transport.fail_close_pending = true
	testing.expect(t, listener_pending(&listener), "a failed connection with its CONNECTION_CLOSE to send")
	state.transport.fail_close_pending = false
	testing.expect(t, !listener_pending(&listener), "a failed connection that sent its CONNECTION_CLOSE")
}

@(test)
h3_due_heap_holds_one_entry_per_waiting_connection :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	quic.listener_table_init(&s.ln)
	defer quic.listener_table_destroy(&s.ln)
	s.scheduled = true
	s.ready = make([dynamic]i32)
	s.serving = make([dynamic]i32)
	s.due = make([dynamic]Server_Due)
	s.by_serial = make(map[u64]int)
	defer {
		delete(s.ready)
		delete(s.serving)
		delete(s.queued)
		delete(s.due)
		delete(s.by_serial)
	}
	assert(server_grow(s, 16))
	p := new(Live)
	defer free(p)
	defer live_slots_free(p)
	p.conn.user = p
	p.server = s
	at := quic.listener_slot_take(&s.ln)
	quic.listener_slot_fill(&s.ln, at, &p.conn)
	defer quic.listener_slot_leave(&s.ln, at)

	for round in 0 ..< 1000 {
		p.next_due_us = i64(round)
		server_ready_leave(s, p)

		if !testing.expectf(t, len(s.due) == 1, "round %d: %d entries for one connection", round, len(s.due)) {
			break
		}

		server_ready_enter(p)
	}

	testing.expect_value(t, len(s.due), 0)
}

@(test)
h3_due_heap_keeps_order_and_places_after_a_removal :: proc(t: ^testing.T) {
	COUNT :: 15
	s := new(Server)
	defer free(s)
	quic.listener_table_init(&s.ln)
	defer quic.listener_table_destroy(&s.ln)
	s.scheduled = true
	s.ready = make([dynamic]i32)
	s.serving = make([dynamic]i32)
	s.due = make([dynamic]Server_Due)
	s.by_serial = make(map[u64]int)
	defer {
		delete(s.ready)
		delete(s.serving)
		delete(s.queued)
		delete(s.due)
		delete(s.by_serial)
	}
	assert(server_grow(s, 16))
	lives: [COUNT]^Live

	for &p, i in lives {
		p = new(Live)
		p.conn.user = p
		p.conn.scid[0] = u8(i + 1)
		p.server = s
		at := quic.listener_slot_take(&s.ln)
		quic.listener_slot_fill(&s.ln, at, &p.conn)
		p.next_due_us = i64((i * 7) % COUNT)
		server_due_push(s, p)
	}

	defer for p in lives {
		quic.listener_slot_leave(&s.ln, p.conn.index)
		free(p)
	}

	check :: proc(t: ^testing.T, s: ^Server) {
		for e, i in s.due {
			if i > 0 {
				testing.expectf(t, s.due[(i - 1) / 2].at <= e.at, "entry %d is earlier than its parent", i)
			}

			testing.expect_value(t, live_of(s.peers[e.index]).due_at, i + 1)
		}
	}

	check(t, s)

	for place in ([3]int{COUNT / 2, 0, len(s.due) - 3}) {
		server_ready_enter(live_of(s.peers[s.due[place].index]))
		check(t, s)
	}

	testing.expect_value(t, len(s.due), COUNT - 3)
}

@(test)
h3_stream_slot_pages_come_and_go_with_streams :: proc(t: ^testing.T) {
	p := new(Live)
	defer free(p)
	defer live_slots_free(p)
	slots: [LIVE_SLOT_PAGE + 4]^In_Stream

	for &slot, i in slots {
		slot = live_in_stream(p, u64(4 * i))
		testing.expect(t, slot != nil)
	}

	testing.expect(t, p.in_pages[1] != nil, "a second page for the ninth stream")

	for slot in slots[LIVE_SLOT_PAGE:] {
		live_slot_clear(p, slot)
	}

	live_slot_pages_settle(p)
	testing.expect(t, p.in_pages[1] == nil, "the second page given back")
	testing.expect(t, live_slot(p, 0).used, "the first page's streams kept")
	testing.expect(t, live_slot(p, LIVE_SLOT_PAGE) == nil, "no slot without its page")
	testing.expect(t, size_of(Live) < 200 * 1024, "a Live holds one page of slots in place")
}

@(test)
h3_idle_peer_streams_give_their_buffers_back :: proc(t: ^testing.T) {
	p := new(Live)
	defer free(p)
	defer live_slots_free(p)
	control := live_in_stream(p, 2)
	encoder := live_in_stream(p, 6)
	request := live_in_stream(p, 0)

	for slot in ([3]^In_Stream{control, encoder, request}) {
		assert(live_slot_buffer(p, slot))
	}

	encoder.contig = 3
	live_slot_buffers_settle(p)
	testing.expect(t, control.buf == nil, "the drained control stream gave its buffer back")
	testing.expect(t, encoder.buf != nil, "a stream holding a partial frame keeps its buffer")
	testing.expect(t, request.buf != nil, "a request stream keeps its buffer")
	assert(live_slot_buffer(p, control))
	testing.expect(t, control.buf != nil, "the next octets take a buffer again")
}

Wipe_Check :: struct {
	backing:  mem.Allocator,
	given:    int,
	unwiped:  int,
}

wipe_check_allocator :: proc(check: ^Wipe_Check) -> mem.Allocator {
	return { procedure = wipe_check_proc, data = check }
}

wipe_check_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> ([]byte, mem.Allocator_Error) {
	check := cast(^Wipe_Check)data
	gives := mode == .Free || mode == .Resize || mode == .Resize_Non_Zeroed
	mode := mode
	if mode == .Alloc_Non_Zeroed do mode = .Alloc

	if gives && old_memory != nil && old_size > 0 {
		check.given += 1

		for b in (cast([^]u8)old_memory)[:old_size] {
			if b != 0 {
				check.unwiped += 1
				break
			}
		}
	}

	return check.backing.procedure(check.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h3_request_storage_is_wiped_when_given_back :: proc(t: ^testing.T) {
	check := Wipe_Check { backing = context.allocator }
	p := new(Live)
	defer free(p)
	p.allocator = wipe_check_allocator(&check)
	slots: [LIVE_SLOT_PAGE + 4]^In_Stream

	for &slot, i in slots {
		slot = live_in_stream(p, u64(4 * i))
		assert(slot != nil && live_slot_buffer(p, slot))
		request_block_write(slot)
	}

	body: [300]u8
	mem.set(&body, 0xd8, len(body))
	slot := slots[0]
	slot.request_body = make([dynamic]u8, p.allocator)

	for at := 0; at < len(body); at += 30 {
		testing.expect(t, wiped_append(&slot.request_body, body[at:at + 30]))
	}

	testing.expect_value(t, len(slot.request_body), len(body))
	wiped_delete_dynamic(&slot.request_body)

	for slot in slots[1:6] {
		live_slot_free(p, slot)
	}

	control := live_in_stream(p, 2)
	assert(live_slot_buffer(p, control))
	mem.set(raw_data(control.buf), 0xe9, len(control.buf))
	live_slot_buffers_settle(p)
	testing.expect(t, control.buf == nil)
	live_slot_clear(p, control)

	for slot in slots[LIVE_SLOT_PAGE:] {
		live_slot_free(p, slot)
		live_slot_clear(p, slot)
	}

	live_slot_pages_settle(p)
	testing.expect(t, p.in_pages[1] == nil, "the second page given back")
	live_slots_free(p)
	testing.expect(t, check.given > LIVE_SLOT_PAGE, "storage was given back")
	testing.expectf(t, check.unwiped == 0, "%d of %d blocks went back holding octets", check.unwiped, check.given)
}

@(test)
h3_live_slot_index_runs_are_short_for_consecutive_ids :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)

	for base in ([]u64{0, 4 * 1000, 4 * 100_000}) {
		for i in 0 ..< u64(MAX_REQUEST_STREAMS) {
			testing.expect(t, live_in_stream(s, base + 4 * i) != nil)
		}
		for i in 0 ..< u64(PEER_UNI_STREAMS) {
			testing.expect(t, live_in_stream(s, 2 + 4 * i) != nil)
		}

		longest, run := 0, 0
		for i in 0 ..< 2 * LIVE_SLOT_INDEX {
			if s.slot_index[i % LIVE_SLOT_INDEX].slot == 0 {
				run = 0
				continue
			}
			run += 1
			longest = max(longest, run)
		}
		testing.expectf(t, longest <= 16, "base %d: a run of %d entries", base, longest)

		for i in 0 ..< LIVE_STREAMS {
			slot := live_slot_at(s, i) or_continue
			if slot.used {
				live_slot_free(s, slot)
				live_slot_clear(s, slot)
			}
		}
	}
}

@(test)
h3_slot_claim_takes_the_lowest_free_slot_by_the_pages_bits :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	seed := u64(0x2545f4914f6cdd1d)
	next :: proc(seed: ^u64) -> u64 {
		seed^ = seed^ * 6364136223846793005 + 1442695040888963407
		return seed^ >> 33
	}
	next_request, next_uni := u64(0), u64(2)
	claimed: [dynamic]u64
	defer delete(claimed)

	for step in 0 ..< 5_000 {
		if next(&seed) % 3 != 0 && len(claimed) < 48 {
			id := next_request
			if next(&seed) % 4 == 0 {
				id = next_uni
				next_uni += 4
			} else {
				next_request += 4
			}
			expected := -1
			for index in 0 ..< LIVE_STREAMS {
				at, held := live_slot_at(s, index)
				if !held {
					if expected < 0 { expected = index }
					continue
				}
				if !at.used {
					expected = index
					break
				}
			}
			slot, _ := live_slot_claim(s, id)
			if !testing.expect(t, slot != nil, "a slot") { return }
			if !testing.expectf(t, slot == live_slot(s, expected), "step %d: not slot %d", step, expected) {
				return
			}
			append(&claimed, id)
		} else if len(claimed) > 0 {
			at := int(next(&seed) % u64(len(claimed)))
			live_slot_clear(s, live_slot_find(s, claimed[at]))
			unordered_remove(&claimed, at)
		}

		for index in 0 ..< LIVE_STREAMS {
			bit := s.slot_used[index / LIVE_SLOT_PAGE] & (1 << u8(index % LIVE_SLOT_PAGE)) != 0
			slot, held := live_slot_at(s, index)
			used := held && slot.used
			if !testing.expectf(t, bit == used, "step %d: slot %d: bit %v, used %v", step, index, bit, used) {
				return
			}
		}
	}
}

@(test)
h3_held_request_block_outlives_its_slot :: proc(t: ^testing.T) {
	pool := request_test_pool(1)
	defer request_test_pool_destroy(&pool)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config = listener_config_default()
	s.config.request_pool = &pool.pool

	slot := live_in_stream(s, 0)
	assert(live_slot_buffer(s, slot))
	request_block_write(slot)
	block := slot.block
	storage := slot.request_storage
	hold: Held_Block
	held_block_take(&hold, &slot.request)
	live_slot_free(s, slot)
	live_slot_clear(s, slot)
	testing.expect(t, hold.request == nil && hold.block == block, "the block went to its holder")
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 1)
	testing.expect_value(t, storage[0], u8(0xb6))
	testing.expect_value(t, storage[63], u8(0xb6))
	held_block_give(&hold)
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0)
	testing.expect(t, hold == Held_Block{}, "the hold is over")

	next := live_in_stream(s, 4)
	assert(live_slot_buffer(s, next))
	testing.expect(t, next.block == block, "the one block, reused")
	testing.expect(t, mem.check_zero(next.buf[:REQUEST_TEST_OCTETS]), "the stream's octets wiped")
	testing.expect(t, mem.check_zero(next.request_storage[:64]), "the head's octets wiped")
	testing.expect(t, mem.check_zero(next.response_wire[:64]), "the response's octets wiped")
	testing.expect_value(t, next.request_fields[0], Field{})
	testing.expect_value(t, next.request_fields[1], Field{})
	request_block_write(next)

	held_block_take(&hold, &next.request)
	held_block_give(&hold)
	testing.expect(t, next.request.hold == nil, "the slot no longer names the hold")
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 1)
	live_slot_free(s, next)
	live_slot_clear(s, next)
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0)
}

@(test)
h3_closing_connections_wait_for_their_drain_off_the_ready_set :: proc(t: ^testing.T) {
	COUNT :: 32
	s := new(Server)
	defer free(s)
	s.ln.allocator = context.allocator
	quic.listener_table_init(&s.ln)
	defer quic.listener_table_destroy(&s.ln)
	s.scheduled = true
	s.ready = make([dynamic]i32)
	s.serving = make([dynamic]i32)
	s.due = make([dynamic]Server_Due)
	s.by_serial = make(map[u64]int)
	defer {
		delete(s.ready)
		delete(s.serving)
		delete(s.queued)
		delete(s.due)
		delete(s.by_serial)
	}
	assert(server_grow(s, COUNT))
	drained := transport_now_us() + 10 * 1_000_000
	lives: [COUNT]^Live

	for &p, i in lives {
		p = new(Live)
		p.conn.user = p
		p.conn.scid[0] = u8(i + 1)
		p.server = s
		p.dead = true
		p.adopted = true
		p.transport.initialized = true
		p.transport.phase = .Draining
		p.transport.draining_until = drained
		at := quic.listener_slot_take(&s.ln)
		quic.listener_slot_fill(&s.ln, at, &p.conn)
		server_ready_enter(p)
	}

	testing.expect_value(t, len(s.ready), COUNT)
	server_service(&s.ln, false)
	testing.expect_value(t, len(s.ready), 0)
	testing.expect_value(t, len(s.due), COUNT)

	for p in lives {
		testing.expect(t, p.due_at != 0, "a closing connection waits on the due heap")
		testing.expect_value(t, p.next_due_us, drained)
		testing.expect_value(t, s.ln.slots[p.conn.index].class, quic.Slot_Class.Dead)
	}

	visits := s.visits
	server_service(&s.ln, false)
	testing.expect_value(t, s.visits, visits)
	lives[0].bytes_in += 1
	server_ready_enter(lives[0])
	server_service(&s.ln, false)
	testing.expect_value(t, s.visits, visits + 1)
	testing.expect_value(t, len(s.ready), 0)
	testing.expect(t, lives[0].due_at != 0, "a datagram in the drain is answered, then it waits again")

	for p in lives {
		p.transport.draining_until = transport_now_us() - 1
		server_ready_enter(p)
	}

	server_service(&s.ln, false)
	testing.expect_value(t, len(s.due), 0)
	testing.expect_value(t, len(s.ready), 0)

	for c in s.peers {
		testing.expect(t, c == nil, "every drained connection is retired")
	}
}

scheduled_server_open :: proc(connections: int) -> ^Server {
	s := new(Server)
	quic.listener_table_init(&s.ln)
	s.scheduled = true
	s.ready = make([dynamic]i32)
	s.serving = make([dynamic]i32)
	s.due = make([dynamic]Server_Due)
	s.by_serial = make(map[u64]int)
	assert(server_grow(s, connections))

	return s
}

scheduled_server_close :: proc(s: ^Server) {
	for c, i in s.peers {
		if p := live_of(c); p != nil {
			server_ready_forget(s, p)
			quic.listener_slot_leave(&s.ln, i)
			live_close(p)
			free(p)
		}
	}

	delete(s.ready)
	delete(s.serving)
	delete(s.queued)
	delete(s.due)
	delete(s.by_serial)
	quic.listener_table_destroy(&s.ln)
	free(s)
}

scheduled_live_open :: proc(s: ^Server, idle_ms: u64) -> ^Live {
	p := new(Live)
	p.conn.user = p
	p.conn.scid[0] = 1
	p.server = s
	p.adopted = true
	p.complete = true
	p.have_peer = true
	p.peer = {net.IP4_Loopback, 4433}
	p.transport.initialized = true
	p.transport.phase = .Established
	p.transport.role = .Server
	p.transport.model.handshake_confirmed = true
	clock: quic.Idle_State
	assert(quic.idle_configure(&clock, idle_ms, 0, 0))
	p.transport.idle = quic.idle_rescaled(clock, quic.MICROS)
	at := quic.listener_slot_take(&s.ln)
	quic.listener_slot_fill(&s.ln, at, &p.conn)
	server_ready_enter(p)

	return p
}

turn_at :: proc(us: i64) {
	quic.turn_tick = {_nsec = us * i64(time.Microsecond)}
}

@(test)
h3_pass_that_holds_the_idle_timers_files_the_acknowledgment_deadline :: proc(t: ^testing.T) {
	U :: quic.MICROS
	IDLE :: 30_000
	SENT :: 1_000 * U
	RECEIVED :: 11_000 * U
	SERVICED :: 12_000 * U
	DEADLINE :: SENT + IDLE * U
	tick, wall := quic.turn_begin()
	defer quic.turn_end(tick, wall)
	s := scheduled_server_open(1)
	defer scheduled_server_close(s)
	p := scheduled_live_open(s, IDLE)
	unacknowledged := [1]quic.Recovery_Packet {
		{active = true, number = 1, sent_at = SENT, ack_eliciting = true},
	}
	application := int(quic.Space.Application)
	p.transport.model.packets[application] = unacknowledged[:]
	p.transport.model.order_n[application] = 1
	quic.idle_received(&p.transport.idle, RECEIVED)

	turn_at(SERVICED)
	server_received(s, true)
	server_service(&s.ln, true)
	testing.expect(t, p.due_at != 0, "a quiet connection waits for its due time")
	testing.expect(t, !p.transport.idle_hold, "a waiting connection holds no timer")
	testing.expect_value(t, p.next_due_us, DEADLINE)
	testing.expect_value(t, s.due[0].at, DEADLINE)

	turn_at(DEADLINE - 1)
	server_received(s, false)
	server_service(&s.ln, true)
	testing.expect(t, live_of(s.peers[0]) == p, "the connection lives until its deadline")

	turn_at(DEADLINE)
	server_service(&s.ln, true)
	testing.expect(t, s.peers[0] == nil, "the connection expired at its acknowledgment deadline")
}

@(test)
h3_connection_closed_outside_a_pass_is_filed_from_the_ready_set :: proc(t: ^testing.T) {
	U :: quic.MICROS
	IDLE :: 3_000
	SERVICED :: 100 * U
	CLOSED :: 200 * U
	STEPPED :: 300 * U

	for drained in ([2]i64{2_000 * U, 4_000 * U}) {
		tick, wall := quic.turn_begin()
		defer quic.turn_end(tick, wall)
		s := scheduled_server_open(1)
		defer scheduled_server_close(s)
		p := scheduled_live_open(s, IDLE)

		turn_at(SERVICED)
		server_service(&s.ln, true)
		testing.expect(t, p.due_at != 0, "a quiet connection waits for its due time")
		testing.expect_value(t, p.next_due_us, IDLE * U)
		testing.expect_value(t, s.ln.slots[0].class, quic.Slot_Class.Idle)
		testing.expect_value(t, listener_occupied(s), 1)

		turn_at(CLOSED)
		server_ready_enter(p)
		p.dead = true
		p.transport.phase = .Draining
		p.transport.draining_until = drained

		turn_at(STEPPED)
		server_service(&s.ln, true)
		testing.expect_value(t, s.ln.slots[0].class, quic.Slot_Class.Dead)
		testing.expect_value(t, listener_occupied(s), 0)
		testing.expect(t, p.due_at != 0, "a closing connection waits for its drain")
		testing.expect_value(t, p.next_due_us, drained)

		turn_at(drained)
		server_service(&s.ln, true)
		testing.expect(t, s.peers[0] == nil, "the drained connection is retired")
	}
}

@(test)
h3_clock_read_again_during_a_pass_leaves_an_ended_drain_to_the_next_pass :: proc(t: ^testing.T) {
	U :: quic.MICROS
	IDLE :: 30_000
	CLOSED :: 100 * U
	BEGAN :: 300 * U
	DRAINED :: 400 * U
	READ_AGAIN :: 500 * U
	tick, wall := quic.turn_begin()
	defer quic.turn_end(tick, wall)
	s := scheduled_server_open(1)
	defer scheduled_server_close(s)
	p := scheduled_live_open(s, IDLE)

	turn_at(CLOSED)
	p.dead = true
	p.transport.phase = .Draining
	p.transport.draining_until = DRAINED
	server_service(&s.ln, true)
	testing.expect(t, p.due_at != 0, "a closing connection waits for its drain")
	testing.expect_value(t, p.next_due_us, DRAINED)

	turn_at(BEGAN)
	server_service(&s.ln, true)
	turn_at(READ_AGAIN)
	server_ready_check(s, BEGAN)
	testing.expect(t, live_of(s.peers[0]) == p, "a pass that began before the drain ended keeps it")

	server_service(&s.ln, true)
	testing.expect(t, s.peers[0] == nil, "the next pass retires the drained connection")
}

request_in_flight_open :: proc(s: ^Server, idle_ms: u64, released: ^Expired_Release) -> ^Live {
	p := scheduled_live_open(s, idle_ms)
	p.release_reason = .Connection
	p.on_request_release = expired_release_note
	p.on_request_user = released
	request := live_in_stream(p, 0)
	request.opened = true
	request.msg.class = .Request
	request.dispatched = true
	request.deadline_us = duration_us(time.Hour)

	return p
}

@(test)
h3_pass_that_only_probes_ends_the_requests_of_an_expired_connection_as_its_idle_timeout :: proc(
	t: ^testing.T,
) {
	U :: quic.MICROS
	IDLE :: 3_000
	EXPIRED :: IDLE * U

	for backlog in ([2]bool{false, true}) {
		tick, wall := quic.turn_begin()
		defer quic.turn_end(tick, wall)
		s := scheduled_server_open(1)
		defer scheduled_server_close(s)
		released: Expired_Release
		p := request_in_flight_open(s, IDLE, &released)
		turn_at(EXPIRED)

		if backlog {
			for _ in 0 ..= PHASE_RECEIVE_BACKLOG {
				server_received(s, true)
			}

			testing.expect(t, !s.hold, "a receive backlog lets a pass judge the idle timers")
		} else {
			s.have_socket = true
			_, _, _ = listener_next_due(s)
			s.have_socket = false
			testing.expect(t, p.transport.idle_expired, "a timer read expires the connection")
			server_received(s, true)
			testing.expect(t, s.hold, "a pass that read a datagram holds the idle timers")
		}

		server_service(&s.ln, false)
		testing.expect(t, s.peers[0] == nil, "the pass retires the expired connection")
		testing.expect_value(t, released.count, 1)
		testing.expectf(
			t,
			released.reason == .Deadline,
			"a pass that only probes (behind a receive backlog: %v) released the request as %v",
			backlog,
			released.reason,
		)
	}
}

@(test)
h3_timer_read_that_expires_a_connection_arms_the_listener_to_pass_at_once :: proc(t: ^testing.T) {
	U :: quic.MICROS
	IDLE :: 3_000
	EXPIRED :: IDLE * U
	tick, wall := quic.turn_begin()
	defer quic.turn_end(tick, wall)
	s := scheduled_server_open(1)
	defer scheduled_server_close(s)
	released: Expired_Release
	p := request_in_flight_open(s, IDLE, &released)
	s.have_socket = true
	defer s.have_socket = false

	turn_at(EXPIRED - 1)
	wait, armed, _ := listener_next_wait(s)
	testing.expect(t, armed && !p.transport.idle_expired, "the connection lives until its deadline")
	testing.expect_value(t, wait, time.Microsecond)

	turn_at(EXPIRED)
	wait, armed, _ = listener_next_wait(s)
	testing.expect(t, armed && p.transport.idle_expired, "the timer read expires the connection")
	testing.expect_value(t, wait, 0)

	server_received(s, false)
	server_service(&s.ln, true)
	testing.expect(t, s.peers[0] == nil, "the pass retires the expired connection")
	testing.expect_value(t, released.reason, Release_Reason.Deadline)
}

@(test)
h3_planned_listener_admits_connections_up_to_its_plan_without_allocating :: proc(t: ^testing.T) {
	COUNT :: 600
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	context.allocator = mem.tracking_allocator(&tracker)
	s := new(Server)
	defer free(s)
	s.ln.max_connections = COUNT
	quic.listener_table_init(&s.ln)
	defer quic.listener_table_destroy(&s.ln)
	s.ln.hooks = { user = s, grow = server_grow }
	s.scheduled = true
	s.ready = make([dynamic]i32)
	s.serving = make([dynamic]i32)
	s.due = make([dynamic]Server_Due)
	s.by_serial = make(map[u64]int)
	defer {
		delete(s.ready)
		delete(s.serving)
		delete(s.queued)
		delete(s.due)
		delete(s.by_serial)
	}
	testing.expect(t, listener_reserve(s, COUNT))
	reserved := listener_table_bytes(s)
	testing.expectf(t, reserved <= listener_reserve_bytes(COUNT), "%d reserved, %d planned", reserved, listener_reserve_bytes(COUNT))
	allocations := tracker.total_allocation_count
	lives: [COUNT]^Live

	for &p, i in lives {
		p = new(Live, runtime.heap_allocator())
		p.conn.user = p
		p.server = s
		p.serial = u64(i + 1)
		p.conn.scid[0] = u8(i)
		p.conn.scid[1] = u8(i >> 8)
		at := quic.listener_slot_take(&s.ln)
		testing.expect(t, at >= 0)
		quic.listener_slot_fill(&s.ln, at, &p.conn)
		_, error := map_insert(&s.by_serial, p.serial, at)
		testing.expect_value(t, error, nil)
		server_ready_enter(p)
	}

	testing.expect_value(t, tracker.total_allocation_count, allocations)
	testing.expect_value(t, listener_table_bytes(s), reserved)

	for p in lives {
		server_ready_forget(s, p)
		quic.listener_slot_leave(&s.ln, p.conn.index)
		free(p, runtime.heap_allocator())
	}

	testing.expect_value(t, tracker.total_allocation_count, allocations)
}

credit_advertised :: proc(params: []u8, id: u64) -> u64 {
	at := 0

	for at < len(params) {
		key, key_bytes, key_error := varint_decode(params[at:])
		assert(key_error == nil)
		at += key_bytes
		length, length_bytes, length_error := varint_decode(params[at:])
		assert(length_error == nil)
		at += length_bytes

		if key == id {
			value, _, value_error := varint_decode(params[at:at + int(length)])
			assert(value_error == nil)
			return value
		}

		at += int(length)
	}

	return max(u64)
}

credit_config :: proc(pools: ^[4]budget.Block_Pool, window, requests, uni: int) -> Live_Config {
	config := listener_config_default()
	config.endpoint = {net.IP4_Loopback, 0}
	config.get_certificate = proc(_: ^tls.Client_Hello_Info, _: rawptr) -> ^tls.Certificate {
		return nil
	}
	config.resident_window_bytes = window
	config.resident_request_streams = requests
	config.resident_uni_streams = uni
	pools[0].block_bytes = quic.STREAM_STORE_STRIDE
	pools[1].block_bytes = quic.stream_ring_bytes(SEND_STREAM_WINDOW, RECEIVE_STREAM_WINDOW)
	pools[2].block_bytes = live_slot_bytes(live_credit(config).resident)
	pools[3].block_bytes = size_of(quic.Stream_Extension)
	config.stream_store = {pool = &pools[0], rings = &pools[1], extensions = &pools[3]}
	config.connection_pool = &pools[2]
	return config
}

@(test)
h3_credit_is_the_resident_part_or_what_was_always_advertised :: proc(t: ^testing.T) {
	today := live_credit(listener_config_default())
	testing.expect_value(t, today.window, u64(RECEIVE_CONNECTION_WINDOW))
	testing.expect_value(t, today.request_streams, u64(REQUEST_STREAMS))
	testing.expect_value(t, today.uni_streams, u64(PEER_UNI_STREAMS))
	testing.expect_value(t, today.resident, quic.Stream_Resident{})
	testing.expect_value(t, today.lease, quic.Credit_Limits{})
	testing.expect_value(t, live_credit({max_request_streams = 7}).request_streams, u64(7))
	testing.expect_value(t, live_slot_bytes(today.resident), live_record_bytes())

	Shape :: struct {
		window, requests, uni: int,
		resident:              quic.Stream_Resident,
		added:                 int,
	}

	for shape in ([]Shape {
		{4 * 1024, 1, 4, {blocks = 14, ring_groups = 2}, 34_432},
		{15 * 1024, 9, 4, {blocks = 41, ring_groups = 4}, 85_504},
		{256 * 1024, 100, 16, {blocks = 488, ring_groups = 30}, 918_016},
	}) {
		pools: [4]budget.Block_Pool
		config := credit_config(&pools, shape.window, shape.requests, shape.uni)
		credit := live_credit(config)
		testing.expect_value(t, credit.lease, quic.Credit_Limits{0, {REQUEST_STREAMS, 0}})
		config.max_window_bytes = 4 << 20
		config.max_request_streams = shape.requests
		leased := live_credit(config)
		testing.expect_value(t, leased.lease, quic.Credit_Limits{4 << 20, {u64(shape.requests), 0}})
		testing.expectf(t, live_config_valid(config), "%v with a lease", shape)
		config.max_window_bytes = 0
		config.max_request_streams = 0
		testing.expect_value(t, credit.window, u64(shape.window))
		testing.expect_value(t, credit.request_streams, u64(shape.requests))
		testing.expect_value(t, credit.uni_streams, u64(shape.uni))
		testing.expect_value(t, credit.resident, shape.resident)
		testing.expect_value(t, live_slot_bytes(credit.resident) - live_record_bytes(), shape.added)
		testing.expectf(t, live_config_valid(config), "%v", shape)

		params: [256]u8
		n := live_transport_parameters(
			params[:],
			[]u8{1},
			[]u8{2},
			30000,
			credit.request_streams,
			credit.window,
			credit.uni_streams,
		)
		testing.expect_value(t, credit_advertised(params[:n], 0x04), u64(shape.window))
		testing.expect_value(t, credit_advertised(params[:n], 0x08), u64(shape.requests))
		testing.expect_value(t, credit_advertised(params[:n], 0x09), u64(shape.uni))
		testing.expect_value(t, credit_advertised(params[:n], 0x05), u64(RECEIVE_STREAM_WINDOW))
	}

	params: [256]u8
	n := live_transport_parameters(params[:], []u8{1}, []u8{2})
	testing.expect_value(t, credit_advertised(params[:n], 0x04), u64(RECEIVE_CONNECTION_WINDOW))
	testing.expect_value(t, credit_advertised(params[:n], 0x09), u64(PEER_UNI_STREAMS))
}

@(test)
h3_credit_refuses_a_resident_part_that_cannot_work :: proc(t: ^testing.T) {
	pools: [4]budget.Block_Pool
	valid := credit_config(&pools, 15 * 1024, 9, 4)
	testing.expect(t, live_config_valid(valid))
	leased := valid
	leased.max_window_bytes = 15 * 1024
	testing.expect(t, live_config_valid(leased), "a largest window that is the resident one")
	leased.max_window_bytes = MAX_RESIDENT_WINDOW
	testing.expect(t, live_config_valid(leased), "the largest window there is")
	leased.max_window_bytes = 15 * 1024 - 1
	testing.expect(t, !live_config_valid(leased), "a largest window under the resident one")
	leased.max_window_bytes = MAX_RESIDENT_WINDOW + 1
	testing.expect(t, !live_config_valid(leased), "a largest window past the largest")
	leased.max_window_bytes = -1
	testing.expect(t, !live_config_valid(leased), "a negative largest window")
	alone := listener_config_default()
	alone.endpoint = valid.endpoint
	alone.get_certificate = valid.get_certificate
	testing.expect(t, live_config_valid(alone))
	alone.max_window_bytes = 4 << 20
	testing.expect(t, !live_config_valid(alone), "a largest window without a resident part")

	Case :: struct {
		window, requests, uni: int,
		why:                   string,
	}

	for c in ([]Case {
		{15 * 1024, 0, 0, "a window without streams"},
		{0, 9, 4, "streams without a window"},
		{0, 0, 4, "unidirectional streams alone"},
		{15 * 1024, 9, 0, "no unidirectional streams"},
		{15 * 1024, 0, 4, "no request stream"},
		{1023, 9, 4, "a window under one block"},
		{-1, 9, 4, "a negative window"},
		{MAX_RESIDENT_WINDOW + 1, 9, 4, "a window past the largest"},
		{15 * 1024, 9, MIN_PEER_UNI_STREAMS - 1, "fewer unidirectional streams than HTTP/3 needs"},
		{15 * 1024, 9, PEER_UNI_STREAMS + 1, "more unidirectional streams than the listener grants"},
		{15 * 1024, REQUEST_STREAMS + 1, 4, "more request streams than the listener grants"},
		{15 * 1024, -1, 4, "negative request streams"},
	}) {
		config := valid
		config.resident_window_bytes = c.window
		config.resident_request_streams = c.requests
		config.resident_uni_streams = c.uni
		testing.expect(t, !live_config_valid(config), c.why)
	}

	raised := valid
	raised.max_request_streams = 8
	testing.expect(t, !live_config_valid(raised), "more resident request streams than max_request_streams")
	storeless := valid
	storeless.stream_store = {}
	testing.expect(t, live_config_valid(storeless) && !live_resident_housed(storeless), "a resident part without a stream store")
	ringless := valid
	ringless.stream_store.rings = nil
	testing.expect(t, live_config_valid(ringless) && !live_resident_housed(ringless), "a resident part without ring groups in the store")
	unextended := valid
	unextended.stream_store.extensions = nil
	testing.expect(t, live_config_valid(unextended) && !live_resident_housed(unextended), "a resident part without record extensions in the store")
	slotless := valid
	slotless.connection_pool = nil
	testing.expect(t, live_config_valid(slotless) && !live_resident_housed(slotless), "a resident part without a connection slot")
	short: [4]budget.Block_Pool
	cramped := credit_config(&short, 15 * 1024, 9, 4)
	short[2].block_bytes -= budget.BLOCK_ALIGNMENT
	testing.expect(t, !live_config_valid(cramped), "a connection slot too small for the resident part")
}

@(test)
h3_send_floor_is_blocks_in_the_connection_s_slot :: proc(t: ^testing.T) {
	for floor in ([]int{0, 1, 4, 9}) {
		pools: [4]budget.Block_Pool
		alone := credit_config(&pools, 0, 0, 0)
		alone.send_floor_blocks = floor
		pools[2].block_bytes = live_slot_bytes(live_credit(alone).resident)
		credit := live_credit(alone)
		testing.expect_value(t, credit.window, u64(RECEIVE_CONNECTION_WINDOW))
		testing.expect_value(t, credit.request_streams, u64(REQUEST_STREAMS))
		testing.expect_value(t, credit.uni_streams, u64(PEER_UNI_STREAMS))
		testing.expect_value(t, credit.resident, quic.Stream_Resident{send_blocks = floor})
		testing.expect_value(t, credit.lease, quic.Credit_Limits{})
		testing.expect_value(t, quic.stream_resident_backs(credit.resident), false)
		testing.expect_value(
			t,
			live_slot_bytes(credit.resident) - live_record_bytes(),
			floor * quic.STREAM_STORE_STRIDE,
		)
		testing.expectf(t, live_config_valid(alone), "a send floor of %d alone", floor)

		shaped: [4]budget.Block_Pool
		backed := credit_config(&shaped, 15 * 1024, 9, 4)
		backed.send_floor_blocks = floor
		shaped[2].block_bytes = live_slot_bytes(live_credit(backed).resident)
		credit = live_credit(backed)
		resident := quic.Stream_Resident{blocks = 41, ring_groups = 4, send_blocks = floor}
		testing.expect_value(t, credit.resident, resident)
		testing.expect_value(t, quic.stream_resident_backs(credit.resident), true)
		testing.expect_value(
			t,
			live_slot_bytes(credit.resident) - live_record_bytes(),
			85_504 + floor * quic.STREAM_STORE_STRIDE,
		)
		testing.expectf(t, live_config_valid(backed), "a send floor of %d with a resident part", floor)
	}

	pools: [4]budget.Block_Pool
	valid := credit_config(&pools, 0, 0, 0)
	valid.send_floor_blocks = 4
	pools[2].block_bytes = live_slot_bytes(live_credit(valid).resident)
	testing.expect(t, live_config_valid(valid))
	negative := valid
	negative.send_floor_blocks = -1
	testing.expect(t, !live_config_valid(negative), "a negative send floor")
	most := valid
	most.send_floor_blocks = MAX_SEND_FLOOR_BLOCKS
	pools[2].block_bytes = live_slot_bytes(live_credit(most).resident)
	testing.expect(t, live_config_valid(most), "the largest send floor")
	most.send_floor_blocks = MAX_SEND_FLOOR_BLOCKS + 1
	pools[2].block_bytes = live_slot_bytes(live_credit(most).resident)
	testing.expect(t, !live_config_valid(most), "a send floor past what a connection sends from")
	pools[2].block_bytes = live_slot_bytes(live_credit(valid).resident)
	storeless := valid
	storeless.stream_store = {}
	testing.expect(t, live_config_valid(storeless) && !live_resident_housed(storeless), "a send floor without a stream store")
	slotless := valid
	slotless.connection_pool = nil
	testing.expect(t, live_config_valid(slotless) && !live_resident_housed(slotless), "a send floor without a connection slot")
	cramped := valid
	pools[2].block_bytes -= budget.BLOCK_ALIGNMENT
	testing.expect(t, !live_config_valid(cramped), "a connection slot too small for the send floor")
	ringless := valid
	pools[2].block_bytes += budget.BLOCK_ALIGNMENT
	ringless.stream_store.rings = nil
	ringless.stream_store.extensions = nil
	testing.expect(t, live_config_valid(ringless), "a send floor alone needs no ring groups of its own")
	testing.expect(t, live_resident_housed(ringless), "a send floor alone needs no ring groups of its own")
	testing.expect(t, live_resident_housed(valid), "a send floor with its store and its slot")
	testing.expect(t, live_resident_housed(Live_Config{}), "nothing resident needs no pool")
}
