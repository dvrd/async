package http3

import "base:runtime"
import "base:sanitizer"
import "core:bytes"
import "core:fmt"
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

Live_Alone :: struct {
	using live: Live,
	settings:   Live_Config,
}

live_alone :: proc() -> ^Live {
	alone := new(Live_Alone)
	alone.config = &alone.settings

	return &alone.live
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
	state := live_alone()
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
	s := live_alone()
	assert(live_handshake_claim(s))
	defer free(s)
	defer live_handshake_free(s)
	assert(
		quic.handshake_init(
			&s.hs,
			&s.levels,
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
	s := live_alone()
	assert(live_handshake_claim(s))
	defer free(s)
	defer live_handshake_free(s)
	assert(
		quic.handshake_init(
			&s.hs,
			&s.levels,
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
	s := live_alone()
	assert(live_handshake_claim(s))
	defer free(s)
	defer live_handshake_free(s)
	assert(
		quic.handshake_init(
			&s.hs,
			&s.levels,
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

	params: [256]u8
	n := live_transport_parameters(params[:], []u8{1}, []u8{2}, 30000, live_credit({}).start)
	bidi, has_bidi := advertised(params[:n], 0x08)
	uni, has_uni := advertised(params[:n], 0x09)
	testing.expect(t, has_bidi && bidi == 100, "default initial_max_streams_bidi")
	testing.expect(t, has_uni && uni == PEER_UNI_STREAMS, "initial_max_streams_uni")
	seven := live_credit({}).start
	seven.streams[0] = 7
	n = live_transport_parameters(params[:], []u8{1}, []u8{2}, 30000, seven)
	bidi, has_bidi = advertised(params[:n], 0x08)
	testing.expect(t, has_bidi && bidi == 7, "configured initial_max_streams_bidi")
}

@(test)
h3_full_table_keeps_a_validated_handshake_in_progress :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	quic.listener_table_init(&s.ln)
	defer quic.listener_table_destroy(&s.ln)
	peers := [2]^Live{live_alone(), live_alone()}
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
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	stream := live_uni_claim(s, 2)
	assert(live_uni_buffer(s, stream))
	size := 4 * len(stream.buf)
	at := copy(stream.buf, []u8{u8(STREAM_CONTROL), 0x04, 0x00})
	n, _ := varint_encode(stream.buf[at:], 0x21)
	at += n
	n, _ = varint_encode(stream.buf[at:], u64(size))
	at += n
	stream.contig = at
	testing.expect(t, live_uni_advance(s, stream) && !s.dead && stream.parsed == stream.contig)
	left := size

	for left > 0 {
		stream.parsed = 0
		stream.contig = min(left, len(stream.buf))
		testing.expect(t, live_uni_advance(s, stream) && !s.dead)

		if s.dead || stream.parsed != stream.contig {
			return
		}

		left -= stream.contig
	}

	stream.parsed = 0
	stream.contig = copy(stream.buf, []u8{0x0d, 0x01, 0x05})
	testing.expect(t, live_uni_advance(s, stream) && !s.dead)
	stream.parsed = 0
	stream.contig = copy(stream.buf, []u8{0x0d, 0x01, 0x03})
	testing.expect(t, !live_uni_advance(s, stream) && s.dead)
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
		s := live_alone()
		assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
		stream := live_uni_claim(s, 2)
		assert(live_uni_buffer(s, stream))
		stream.contig = copy(stream.buf, sample.wire)
		stream.fin = true
		live_uni_advance(s, stream)
		testing.expectf(t, s.dead == sample.critical, "% x: dead %v (%q)", sample.wire, s.dead, s.reason)

		if sample.critical {
			testing.expectf(t, strings.contains(s.reason, "H3_Closed_Critical_Stream"), "% x: closed for %q", sample.wire, s.reason)
		} else {
			testing.expect(t, stream.discard && stream.parsed == stream.contig)
		}

		live_slots_free(s)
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
		s := live_alone()
		defer free(s)
		defer live_slots_free(s)
		copy(s.scid[:], scid)
		s.client_scid_len = copy(s.client_scid[:], client)
		s.installed = true
		s.adopted = adopted

		if !adopted {
			assert(live_handshake_claim(s))
			s.next_pn = {2, 3, 4}
		}

		defer live_handshake_free(s)
		live_ingest(s, retry[:retry_n])
		live_ingest(s, version_negotiation[:version_negotiation_n])
		testing.expectf(t, !s.dead, "adopted %v: died: %s", adopted, s.reason)
		testing.expect(t, adopted || s.next_pn == {2, 3, 4} && s.ack_dirty == {})
		testing.expect(t, !s.validated && !s.handshake_seen && !s.have_peer)
		testing.expect_value(t, s.bytes_out, 0)
	}
}

@(test)
h3_live_server_refuses_a_client_push_stream :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	stream := live_uni_claim(s, 2)
	assert(live_uni_buffer(s, stream))
	stream.contig = copy(stream.buf, []u8{u8(STREAM_PUSH), 0x00})
	testing.expect(t, !live_uni_advance(s, stream) && s.dead)
	testing.expectf(t, strings.contains(s.reason, "H3_Stream_Creation_Error"), "closed for %q", s.reason)
}

@(test)
h3_deadline_closed_connection_answers_datagrams_with_its_close :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	s := live_alone()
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

live_in_stream :: proc(s: ^Live, id: u64) -> ^In_Stream {
	for slot := s.requests.first; slot != nil; slot = slot.next {
		if slot.id == id do return slot
	}

	return live_slot_claim(s, id)
}

live_slot_fill :: proc(slot: ^In_Stream, value: In_Stream) {
	prev, next, id := slot.prev, slot.next, slot.id
	slot^ = value
	slot.prev, slot.next, slot.id = prev, next, id
}

requests_match :: proc(t: ^testing.T, s: ^Live, held, open: []bool) -> bool {
	before: ^In_Stream
	slot := s.requests.first
	unreleased := 0

	for has_record, at in held {
		if !has_record do continue

		if !testing.expectf(t, slot != nil && slot.id == u64(4 * at), "request %d is not the next in the list", at) {
			return false
		}

		testing.expectf(t, slot.prev == before, "request %d does not point back", at)
		testing.expectf(t, slot.released != open[at], "request %d released %v", at, slot.released)
		testing.expectf(t, live_slot_find(s, slot.id) == slot, "request %d is not found by its id", at)
		unreleased += int(open[at])
		before, slot = slot, slot.next
	}

	if !testing.expect(t, slot == nil && s.requests.last == before, "the list ends with the last request") {
		return false
	}

	return testing.expect_value(t, s.open_requests, unreleased)
}

@(test)
h3_requests_stay_in_the_order_of_their_ids_and_are_found_by_id :: proc(t: ^testing.T) {
	REQUESTS :: 100
	s := live_alone()
	defer free(s)
	defer quic.stream_pages_give(&s.transport)
	defer live_slots_free(s)
	s.transport.streams.allocator = context.allocator
	held, open: [REQUESTS]bool
	state := u64(0x9e3779b97f4a7c15)
	roll :: proc(state: ^u64, n: int) -> int {
		state^ = state^ * 6364136223846793005 + 1442695040888963407
		return int((state^ >> 33) % u64(n))
	}

	for _ in 0 ..< 6000 {
		at := roll(&state, REQUESTS)
		id := u64(4 * at)
		slot := live_slot_find(s, id)

		if !testing.expect_value(t, slot != nil, held[at]) do return

		switch roll(&state, 4) {
		case 0, 1:
			if slot == nil do assert(quic.new_record(&s.transport, id) != nil)
			claimed := live_slot_claim(s, id)
			testing.expect(t, slot == nil || claimed == slot, "a request was given a second record")
			if slot == nil do held[at], open[at] = true, true
		case 2:
			if slot != nil do live_release(s, slot, .Completed)
			open[at] = false
		case 3:
			if slot == nil do continue
			live_slot_clear(s, slot)
			quic.release_record(&s.transport, quic.find_buf(&s.transport, id))
			held[at], open[at] = false, false
		}

		if !requests_match(t, s, held[:], open[:]) do return
	}
}

@(test)
h3_a_client_has_four_one_way_streams_with_a_record_each :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	streams: [PEER_UNI_STREAMS]^Uni_Stream

	for &stream, i in streams {
		stream = live_uni_claim(s, u64(4 * i + 2))
		if !testing.expectf(t, stream != nil, "no record for one-way stream %d", i) do return
	}

	for stream, i in streams {
		id := u64(4 * i + 2)
		testing.expectf(t, stream.id == id && live_uni_find(s, id) == stream, "one-way stream %d is not found", i)
		testing.expect(t, live_uni_claim(s, id) == stream, "a one-way stream was given a second record")
	}

	LAST :: 4 * PEER_UNI_STREAMS + 2
	testing.expect(t, live_uni_find(s, LAST) == nil && live_uni_claim(s, LAST) == nil, "a record beyond the four")
	assert(live_uni_buffer(s, streams[1]))
	live_uni_free(s, streams[1])
	next := live_uni_claim(s, LAST)
	testing.expect(t, next == streams[1] && next.id == LAST, "the record given back serves the next stream")
	testing.expect(t, next.buf == nil && next.contig == 0 && !next.opened, "it kept what the last stream left")
	testing.expect_value(t, s.open_requests, 0)
}

@(test)
h3_live_next_due_is_the_earliest_timer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	p := open_live_pair(t, s)
	defer close_live_pair(p)
	s.adopted = true
	s.complete = true
	s.config^ = listener_config_default()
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
	p := live_alone()
	defer free(p)
	defer live_slots_free(p)
	pair := open_live_pair(t, p)
	defer close_live_pair(pair)
	p.adopted = true
	p.complete = true
	p.have_peer = true
	p.config^ = s.config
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
	control := live_uni_claim(p, 2)
	assert(live_uni_buffer(p, control))
	p.bytes_in += 100
	serviced(t, s, p, true, "a datagram")
	testing.expect(t, control.buf == nil, "a quiet connection kept the buffer of a one-way stream")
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
	p := live_alone()
	defer free(p)
	defer live_slots_free(p)
	pair := open_live_pair(t, p)
	defer close_live_pair(pair)
	p.adopted = true
	p.complete = true
	p.have_peer = true
	p.config^ = s.config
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
	p := live_alone()
	pair := open_live_pair(t, p)
	p.adopted = true
	p.complete = true
	p.have_peer = true
	p.serial = 7
	p.config^ = s.config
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
	defer live_slots_free(p)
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
	p := live_alone()
	defer free(p)
	defer live_slots_free(p)
	defer live_slots_free(p)
	p.config^ = listener_config_default()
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
	testing.expect_value(t, live_held_due(p, now), tick)
	tunnel.connect.app_done = true
	tunnel.connect.closing_us = now + 300_000
	testing.expect(t, live_held_due(p, now) <= now + 300_000, "a done tunnel closing")
}

@(test)
h3_a_request_is_busy_until_its_release :: proc(t: ^testing.T) {
	Row :: struct {
		timed, opened, released: bool,
		phase:                   Request_Phase,
		busy:                    bool,
	}

	for row in ([]Row {
		{},
		{opened = true, busy = true},
		{opened = true, released = true},
		{phase = .Header},
		{timed = true},
		{timed = true, phase = .Header, busy = true},
		{timed = true, phase = .Header, released = true},
	}) {
		p := live_alone()
		defer free(p)
		defer live_slots_free(p)
		p.config.request_phases.enabled = row.timed
		slot := live_in_stream(p, 0)
		slot.opened, slot.phase = row.opened, row.phase
		if row.released do live_release(p, slot, .Completed)
		testing.expectf(t, live_slot_busy(p, slot) == row.busy, "%v", row)
	}
}

@(test)
h3_live_service_unfinished_names_the_work_left :: proc(t: ^testing.T) {
	p := live_alone()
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

	uni := live_uni_claim(p, 2)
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
	defer live_slots_free(p)
	defer close_live_pair(pair)
	defer ts.peers[0] = nil

	uni := live_uni_claim(p, 2)
	assert(live_uni_buffer(p, uni))
	uni.opened = true
	uni.msg.class = .Control
	uni.contig = copy(uni.buf, []u8{u8(FRAME_MAX_PUSH_ID), 0x08, 0x00, 0x00})
	uni.parsed = uni.contig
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
	defer live_slots_free(p)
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
	established := live_alone()
	defer free(established)
	defer live_slots_free(established)
	pair := open_live_pair(t, established)
	defer close_live_pair(pair)
	established.adopted = true
	established.complete = true
	established.have_peer = true
	established.config^ = s.config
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
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	a := live_in_stream(s, 0)
	b := live_in_stream(s, 4)
	control := live_uni_claim(s, 2)
	testing.expect_value(t, s.open_requests, 2)
	testing.expect(t, live_requests_in_flight(s))
	live_release(s, a, .Completed)
	live_release(s, a, .Completed)
	testing.expect_value(t, s.open_requests, 1)
	live_slot_clear(s, a)
	live_uni_free(s, control)
	testing.expect_value(t, s.open_requests, 1)
	live_slot_clear(s, b)
	testing.expect_value(t, s.open_requests, 0)
	testing.expect(t, !live_requests_in_flight(s))
}

@(test)
h3_a_finished_requests_block_serves_the_next_request :: proc(t: ^testing.T) {
	pool: Request_Test_Pool
	request_test_pool(&pool, 2)
	defer request_test_pool_destroy(&pool)
	records := record_test_pool(3)
	defer record_test_pool_destroy(&records)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config^ = listener_config_default()
	s.config.request_pool = &pool.pool
	s.config.record_pool = &records.pool
	s.allocator = mem.panic_allocator()
	first := live_in_stream(s, 0)
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0)
	assert(live_request_buffer(s, first))
	testing.expect_value(t, len(first.buf), REQUEST_BLOCK - budget.ARENA_BLOCK_HEADER)
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 1)
	block := first.memory.first
	live_release(s, first, .Completed)
	testing.expect(t, first.buf != nil, "the block stays until the slot is freed")
	live_slot_free(s, first)
	testing.expect(t, first.buf == nil && first.response_wire == nil && first.memory == {})
	live_slot_clear(s, first)
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0)

	next := live_in_stream(s, 4)
	assert(live_request_buffer(s, next))
	testing.expect(t, next.memory.first == block, "the last block given back is the next taken")
	other := live_in_stream(s, 8)
	assert(live_request_buffer(s, other))
	refused := live_in_stream(s, 12)
	testing.expect(t, !live_request_buffer(s, refused), "the pool is empty")
	testing.expect(t, refused.buf == nil && refused.memory.first == nil)
	testing.expect_value(t, pool.pool.stats.exhausted, 1)

	for slot in ([3]^In_Stream{next, other, refused}) {
		live_slot_free(s, slot)
		live_slot_clear(s, slot)
	}

	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0)
}

@(test)
h3_a_reused_block_holds_none_of_the_last_request :: proc(t: ^testing.T) {
	pool: Request_Test_Pool
	request_test_pool(&pool, 1, 1)
	defer request_test_pool_destroy(&pool)
	peers := [2]^Live{live_alone(), live_alone()}
	defer for p in peers do free(p)

	for p in peers {
		p.config^ = listener_config_default()
		p.config.request_pool = &pool.pool
	}

	first := live_in_stream(peers[0], 0)
	assert(live_request_buffer(peers[0], first))
	request_memory_write(peers[0], first)
	block := first.memory.first
	live_slot_free(peers[0], first)
	live_slot_clear(peers[0], first)
	request_test_pool_expect_wiped(t, &pool)

	next := live_in_stream(peers[1], 0)
	assert(live_request_buffer(peers[1], next))
	testing.expect(t, next.memory.first == block, "the one block, reused")
	testing.expect(t, mem.check_zero(next.buf), "the last request's octets wiped")
	live_slot_free(peers[1], next)
	live_slot_clear(peers[1], next)
}

@(test)
h3_a_request_pool_serves_the_largest_head_or_is_refused :: proc(t: ^testing.T) {
	config := listener_config_default()
	certificate: tls.Certificate
	config.certificates = { &certificate }
	testing.expect(t, live_config_valid(config), "a connection may make its own")
	need := request_large_bytes(config)
	testing.expect(t, need >= size_of(Grown_Frame) + stream_buffer_size(config) && need % REQUEST_BLOCK == 0)
	testing.expect(t, need >= RESPONSE_BLOCK_BYTES + request_field_bytes(config) / 2)
	heap: budget.Block_Pool
	assert(budget.block_pool_init(&heap, { block_bytes = REQUEST_BLOCK, backing = context.allocator }) == .None)
	defer budget.block_pool_destroy(&heap)
	config.request_pool = &heap
	testing.expect(t, request_pool_valid(config), "the heap gives blocks of any size")

	Case :: struct {
		block, count, large: int,
		valid:               bool,
	}

	samples := []Case {
		{ REQUEST_BLOCK, REQUEST_BLOCKS, need, true },
		{ REQUEST_BLOCK, REQUEST_BLOCKS, 0, false },
		{ REQUEST_BLOCK, REQUEST_BLOCKS, need - REQUEST_BLOCK, false },
		{ REQUEST_BLOCK / 2, REQUEST_BLOCKS, need, false },
		{ REQUEST_BLOCK, REQUEST_BLOCKS - 1, need, false },
	}

	for sample in samples {
		small := sample.block * sample.count
		region, failed := mem.alloc_bytes(small + sample.large, budget.BLOCK_ALIGNMENT)
		assert(failed == nil)
		defer _ = mem.free_bytes(region)
		defer sanitizer.address_unpoison(region)
		pool, large: budget.Block_Pool
		assert(budget.block_pool_init_fixed(&pool, region[:small], sample.block, sample.count, nil) == .None)
		defer budget.block_pool_destroy(&pool)

		if sample.large > 0 {
			assert(budget.block_pool_init_fixed(&large, region[small:], sample.large, 1, nil) == .None)
			pool.large = &large
		}

		defer if sample.large > 0 do budget.block_pool_destroy(&large)
		config.request_pool = &pool
		testing.expectf(t, request_pool_valid(config) == sample.valid, "%v", sample)
		testing.expect_value(t, live_config_valid(config), sample.valid)
	}
}

@(test)
h3_a_connection_without_a_pool_makes_its_own_and_ends_it :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	testing.expect(t, s.blocks == nil)
	slots: [3]^In_Stream

	for &slot, i in slots {
		slot = live_in_stream(s, u64(4 * i))
		testing.expect(t, live_request_buffer(s, slot))
	}

	testing.expect(t, s.blocks != nil && s.blocks.block_bytes == REQUEST_BLOCK)
	testing.expect_value(t, budget.block_pool_out(s.blocks), len(slots))
	live_slot_free(s, slots[1])
	testing.expect_value(t, budget.block_pool_out(s.blocks), len(slots) - 1)
	live_slots_free(s)
	testing.expect(t, s.blocks == nil)
}

Record_Test_Pool :: struct {
	pool:   budget.Block_Pool,
	region: []u8,
}

record_test_pool :: proc(count: int) -> Record_Test_Pool {
	region, failed := mem.alloc_bytes(count * STREAM_RECORD_BYTES, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	mem.set(raw_data(region), 0xa5, len(region))
	pool := Record_Test_Pool { region = region }
	assert(budget.block_pool_init_fixed(&pool.pool, region, STREAM_RECORD_BYTES, count, nil) == .None)
	return pool
}

record_test_pool_destroy :: proc(pool: ^Record_Test_Pool) {
	budget.block_pool_destroy(&pool.pool)
	sanitizer.address_unpoison(pool.region)
	_ = mem.free_bytes(pool.region)
}

@(test)
h3_a_requests_record_is_empty_when_taken_and_wiped_when_given_back :: proc(t: ^testing.T) {
	records := record_test_pool(1)
	defer record_test_pool_destroy(&records)
	s := live_alone()
	defer free(s)
	s.config.record_pool = &records.pool
	record := live_record_take(s)

	if !testing.expect(t, record != nil, "a record taken") do return
	testing.expect(t, mem.check_zero(mem.ptr_to_bytes(record)), "the record is all zero")
	testing.expect(t, live_record_take(s) == nil, "one record in the pool")
	mem.set(record, 0xd8, size_of(In_Stream))
	live_record_give(s, record)
	testing.expect_value(t, budget.block_pool_out(&records.pool), 0)
	sanitizer.address_unpoison(records.region)
	link := size_of(budget.Block_Link)
	testing.expect(t, mem.check_zero(records.region[link:size_of(In_Stream)]), "the record went back with what it held")
}

@(test)
h3_a_request_holds_a_record_of_the_pool_only_while_it_has_one :: proc(t: ^testing.T) {
	RECORDS :: 3
	records := record_test_pool(RECORDS)
	defer record_test_pool_destroy(&records)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.record_pool = &records.pool

	for i in 0 ..< RECORDS {
		testing.expect(t, live_slot_claim(s, u64(4 * i)) != nil)
		testing.expect_value(t, budget.block_pool_out(&records.pool), i + 1)
	}

	LAST :: 4 * RECORDS
	testing.expect(t, live_slot_claim(s, LAST) == nil, "no record for the next request")
	testing.expect_value(t, records.pool.stats.exhausted, 1)
	testing.expect_value(t, s.open_requests, RECORDS)
	live_slot_clear(s, live_in_stream(s, 4))
	testing.expect_value(t, budget.block_pool_out(&records.pool), RECORDS - 1)
	testing.expect(t, live_slot_claim(s, LAST) != nil, "the record given back serves the next request")
	live_slots_free(s)
	testing.expect_value(t, budget.block_pool_out(&records.pool), 0)
	testing.expect_value(t, s.open_requests, 0)
}

Request_Test_Pool :: struct {
	pool, large:          budget.Block_Pool,
	region, large_region: []u8,
}

request_test_pool :: proc(pool: ^Request_Test_Pool, count: int, large := 0) {
	failed: mem.Allocator_Error
	pool.region, failed = mem.alloc_bytes(count * REQUEST_BLOCK, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	assert(budget.block_pool_init_fixed(&pool.pool, pool.region, REQUEST_BLOCK, count, nil) == .None)

	if large > 0 {
		stride := request_large_bytes(listener_config_default())
		pool.large_region, failed = mem.alloc_bytes(large * stride, budget.BLOCK_ALIGNMENT)
		assert(failed == nil)
		assert(budget.block_pool_init_fixed(&pool.large, pool.large_region, stride, large, nil) == .None)
		pool.pool.large = &pool.large
	}
}

request_test_pool_destroy :: proc(pool: ^Request_Test_Pool) {
	budget.block_pool_destroy(&pool.pool)
	sanitizer.address_unpoison(pool.region)
	_ = mem.free_bytes(pool.region)

	if pool.large_region != nil {
		budget.block_pool_destroy(&pool.large)
		sanitizer.address_unpoison(pool.large_region)
		_ = mem.free_bytes(pool.large_region)
	}
}

request_test_pool_expect_wiped :: proc(t: ^testing.T, pool: ^Request_Test_Pool, loc := #caller_location) {
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0, loc)
	sanitizer.address_unpoison(pool.region)

	for at := 0; at < len(pool.region); at += REQUEST_BLOCK {
		octets := pool.region[at:][budget.ARENA_BLOCK_HEADER:REQUEST_BLOCK]
		testing.expectf(t, mem.check_zero(octets), "block %d went back holding octets", at / REQUEST_BLOCK, loc = loc)
	}

	if pool.large_region == nil do return
	testing.expect_value(t, budget.block_pool_out(&pool.large), 0, loc)
	sanitizer.address_unpoison(pool.large_region)
	stride := pool.large.block_bytes

	for at := 0; at < len(pool.large_region); at += stride {
		octets := pool.large_region[at:][budget.ARENA_BLOCK_HEADER:stride]
		testing.expectf(t, mem.check_zero(octets), "large block %d went back holding octets", at / stride, loc = loc)
	}
}

REQUEST_TEST_OCTETS :: 300

request_memory_write :: proc(s: ^Live, slot: ^In_Stream) {
	mem.set(raw_data(slot.buf), 0xa5, len(slot.buf))
	slot.contig = REQUEST_TEST_OCTETS
	live_buffer_trim(slot)
	assert(len(slot.buf) == REQUEST_BUFFER)
	strings, failed := budget.arena_alloc(&slot.memory, 64, 1, false)
	assert(failed == nil)
	mem.set(raw_data(strings), 0xb6, len(strings))
	fields: []u8
	fields, failed = budget.arena_alloc(&slot.memory, 2 * size_of(Field), align_of(Field), false)
	assert(failed == nil)
	slot.request.headers = (cast([^]Field)raw_data(fields))[:2]
	slot.request.headers[0] = { name = "authorization", value = string(strings) }
	slot.request.headers[1] = { name = ":path", value = "/private" }
	assert(live_response_room(s, slot, RESPONSE_PIECE))
	mem.set(raw_data(slot.response_wire), 0xc7, len(slot.response_wire))
	assert(budget.arena_room(&slot.memory) == 0)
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
	p := live_alone()
	defer free(p)
	defer live_slots_free(p)
	pair := open_live_pair(t, p)
	defer close_live_pair(pair)
	p.adopted = true
	p.complete = true
	p.have_peer = true
	p.config^ = s.config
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
	p := live_alone()
	defer free(p)
	defer live_slots_free(p)
	defer live_slots_free(p)
	p.config^ = s.config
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
	p := live_alone()
	defer free(p)
	defer live_slots_free(p)
	defer live_slots_free(p)
	p.config^ = s.config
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
listener_wakes_up_for_clients_that_wait_for_a_handshake :: proc(t: ^testing.T) {
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	ts := test_server_open()
	defer test_server_close(ts)
	s := &ts.server
	s.have_socket = true
	s.capacity = 1
	s.allocator = context.allocator
	datagram: [4]u8
	assert(quic.listener_line_join(&s.ln, datagram[:], {}, nil, {}))
	due, armed, _ := listener_next_due(s)
	testing.expect(t, armed)
	testing.expect_value(t, due, transport_now_us())

	retry := i64(quic.LISTENER_LINE_RETRY / time.Microsecond)
	s.line.deferred_at = quic.turn_clock_tick()
	due, armed, _ = listener_next_due(s)
	testing.expect(t, armed)
	testing.expect_value(t, due, transport_now_us() + retry)

	state := live_alone()
	defer free(state)
	defer live_slots_free(state)
	state.server = s
	state.handshake_held = true
	live_handshake_release(state)
	due, armed, _ = listener_next_due(s)
	testing.expect(t, armed)
	testing.expect_value(t, due, transport_now_us())

	listener_drain(s)
	testing.expect_value(t, s.line, quic.Listener_Line{})
}

@(test)
listener_pending_ends_when_the_connection_closed :: proc(t: ^testing.T) {
	state := live_alone()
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
	p := live_alone()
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
		p = live_alone()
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
h3_idle_one_way_streams_give_their_buffers_back :: proc(t: ^testing.T) {
	p := live_alone()
	defer free(p)
	defer live_slots_free(p)
	control := live_uni_claim(p, 2)
	encoder := live_uni_claim(p, 6)
	request := live_in_stream(p, 0)
	assert(live_uni_buffer(p, control))
	assert(live_uni_buffer(p, encoder))
	assert(live_request_buffer(p, request))
	testing.expect_value(t, len(control.buf), int(uni_stream_window(p.config^)))
	control.contig, control.parsed = 5, 5
	encoder.contig = 3
	live_uni_buffers_settle(p)
	testing.expect(t, control.buf == nil, "the drained control stream gave its buffer back")
	testing.expect(t, control.used && control.id == 2, "it is still the control stream")
	testing.expect_value(t, control.contig, 0)
	testing.expect_value(t, control.parsed, 0)
	testing.expect(t, encoder.buf != nil, "a stream holding a partial instruction keeps its buffer")
	testing.expect(t, request.buf != nil, "a request keeps its buffer")
	assert(live_uni_buffer(p, control))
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
	slots: [12]^In_Stream
	pool: Request_Test_Pool
	request_test_pool(&pool, 8 * len(slots))
	defer request_test_pool_destroy(&pool)
	p := live_alone()
	defer free(p)
	p.config.request_pool = &pool.pool
	p.allocator = wipe_check_allocator(&check)

	for &slot, i in slots {
		slot = live_in_stream(p, u64(4 * i))
		assert(slot != nil && live_request_buffer(p, slot))
		request_memory_write(p, slot)
	}

	body: [300]u8
	mem.set(&body, 0xd8, len(body))
	input := make([dynamic]u8, p.allocator)

	for at := 0; at < len(body); at += 30 {
		testing.expect(t, wiped_append(&input, body[at:at + 30]))
	}

	testing.expect_value(t, len(input), len(body))
	wiped_delete_dynamic(&input)

	for slot in slots[1:6] {
		live_slot_free(p, slot)
	}

	control := live_uni_claim(p, 2)
	encoder := live_uni_claim(p, 6)

	for stream in ([2]^Uni_Stream{control, encoder}) {
		assert(live_uni_buffer(p, stream))
		mem.set(raw_data(stream.buf), 0xe9, len(stream.buf))
	}

	encoder.contig = 3
	live_uni_buffers_settle(p)
	testing.expect(t, control.buf == nil && encoder.buf != nil)

	for slot in slots[8:] {
		live_slot_clear(p, slot)
	}

	live_slots_free(p)
	testing.expect(t, p.requests == {}, "no request left")
	testing.expect(t, check.given >= 3, "storage was given back")
	testing.expectf(t, check.unwiped == 0, "%d of %d blocks went back holding octets", check.unwiped, check.given)
	request_test_pool_expect_wiped(t, &pool)
}

@(test)
h3_held_request_memory_outlives_its_slot :: proc(t: ^testing.T) {
	pool: Request_Test_Pool
	request_test_pool(&pool, 1)
	defer request_test_pool_destroy(&pool)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config^ = listener_config_default()
	s.config.request_pool = &pool.pool

	slot := live_in_stream(s, 0)
	assert(live_request_buffer(s, slot))
	request_memory_write(s, slot)
	block := slot.memory.first
	held := slot.request.headers[0].value
	hold: Held_Memory
	held_memory_take(&hold, &slot.request)
	live_slot_free(s, slot)
	live_slot_clear(s, slot)
	testing.expect(t, hold.request == nil && hold.arena.first == block, "the block went to its holder")
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 1)
	testing.expect(t, held[0] == 0xb6 && held[63] == 0xb6, "the head's octets changed while they were held")
	held_memory_give(&hold)
	testing.expect(t, hold == Held_Memory{}, "the hold is over")
	request_test_pool_expect_wiped(t, &pool)

	next := live_in_stream(s, 4)
	assert(live_request_buffer(s, next))
	testing.expect(t, next.memory.first == block, "the one block, reused")
	request_memory_write(s, next)
	held_memory_take(&hold, &next.request)
	held_memory_give(&hold)
	testing.expect(t, next.request.hold == nil, "the slot no longer names the hold")
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 1)
	live_slot_free(s, next)
	live_slot_clear(s, next)
	request_test_pool_expect_wiped(t, &pool)
}

live_receive_scarce :: proc(s: ^Live) {
	live_receive_application(s)

	if s.wait_until != 0 {
		s.wait_until = transport_now()
		live_receive_application(s)
	}
}

request_test_hold :: proc(others: ^budget.Arena, pool: ^Request_Test_Pool, left: int) {
	if others.pool == nil {
		assert(budget.arena_init(others, &pool.pool) == .None)
	}

	for budget.block_pool_reach(&pool.pool) > left {
		_, failed := budget.arena_alloc(others, REQUEST_BLOCK - 64)
		assert(failed == nil)
	}
}

request_test_seen :: proc(s: ^Live, slot: ^In_Stream) {
	assert(slot.dispatched && slot.unhandled)
	slot.unhandled = false
	live_request_unfresh(s)
}

request_test_fill :: proc(s: ^Live, most: int, handled: bool) -> int {
	for i in 0 ..< most {
		slot := live_in_stream(s, u64(4 * i))
		assert(slot.memory.pool == nil)

		if !live_request_buffer(s, slot) {
			live_slot_clear(s, slot)
			return i
		}

		slot.dispatched = handled
	}

	return most
}

@(test)
h3_a_connection_takes_no_more_than_half_of_the_request_memory_that_is_left :: proc(t: ^testing.T) {
	pool: Request_Test_Pool
	request_test_pool(&pool, 128)
	defer request_test_pool_destroy(&pool)
	peers: [4]^Live

	for &peer in peers {
		peer = live_alone()
		peer.config.request_pool = &pool.pool
	}

	kept := budget.BLOCK_TALLY_KEPT.blocks

	for want, i in ([4]int{ 40, 27, kept, kept }) {
		testing.expect_value(t, request_test_fill(peers[i], 200, true), want)
		testing.expect_value(t, peers[i].request_tally, budget.Block_Tally{ blocks = want })
	}

	for peer in peers {
		live_slots_free(peer)
		free(peer)
	}

	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0)
}

@(test)
h3_a_request_begins_only_when_it_and_those_before_it_will_find_memory :: proc(t: ^testing.T) {
	pool: Request_Test_Pool
	request_test_pool(&pool, 128)
	defer request_test_pool_destroy(&pool)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_pool = &pool.pool
	left := budget.block_tally_left(&pool.pool)
	begun := 0

	for ; live_request_fits(s, REQUEST_BLOCKS); begun += 1 {
		slot := live_in_stream(s, u64(4 * begun))
		assert(slot != nil && live_request_buffer(s, slot))
	}

	testing.expect_value(t, s.fresh_requests, begun)
	testing.expect(t, begun >= 2, "a request leaves room for a second one")
	testing.expect(t, begun + REQUEST_BLOCKS * (begun + 1) > (left - begun) / 2, "there was room for one more")
	testing.expect(t, live_request_fits(s, 1), "a request that waited long enough needs one block")

	first := live_in_stream(s, 0)
	first.dispatched, first.unhandled = true, false
	live_request_unfresh(s)
	testing.expect(t, live_request_fits(s, REQUEST_BLOCKS), "a handler has seen the first one")
}

@(test)
h3_the_longest_close_reason_a_client_may_give_is_kept_whole :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	TEXT :: 80
	frame: [128]u8
	at := 0

	for value in ([]u64{ quic.MAX_VARINT, 0, TEXT }) {
		written, encoded := varint_encode(frame[at:], value)
		assert(encoded == nil)
		at += written
	}

	mem.set(&frame[at], 'r', TEXT)
	live_close_reason(s, frame[:at + TEXT], false)
	want := fmt.tprintf("peer close %d %s", quic.MAX_VARINT, string(frame[at:at + TEXT]))
	testing.expect_value(t, s.reason, want)
	testing.expect(t, s.dead && !s.graceful)
}

@(test)
h3_a_request_counts_as_fresh_until_its_handler_sees_it :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	slots: [4]^In_Stream

	for &slot, i in slots {
		slot = live_in_stream(s, u64(4 * i))
		slot.fin = true
	}

	testing.expect_value(t, s.fresh_requests, 4)
	s.on_request = proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
		return .Pending
	}
	slots[0].dispatched, slots[0].unhandled = true, true

	for _ in 0 ..< 2 {
		testing.expect(t, live_prepare_response(s, slots[0]))
		testing.expect_value(t, s.fresh_requests, 3)
	}

	live_release(s, slots[0], .Completed)
	testing.expect_value(t, s.fresh_requests, 3)
	live_release(s, slots[1], .Peer_Reset)
	live_release(s, slots[1], .Peer_Reset)
	testing.expect_value(t, s.fresh_requests, 2)
	live_slot_clear(s, slots[1])
	testing.expect_value(t, s.fresh_requests, 2)
	live_slot_clear(s, slots[2])
	testing.expect_value(t, s.fresh_requests, 1)
	testing.expect_value(t, s.open_requests, 1)
}

@(test)
h3_memory_a_handler_keeps_counts_until_it_goes_back :: proc(t: ^testing.T) {
	pool: Request_Test_Pool
	request_test_pool(&pool, 32)
	defer request_test_pool_destroy(&pool)
	s := live_alone()
	defer free(s)
	s.config.request_pool = &pool.pool
	holds: [4]Held_Memory
	records: [4]budget.Arena

	for &hold, i in holds {
		slot := live_in_stream(s, u64(4 * i))
		assert(live_request_buffer(s, slot))
		assert(live_request_arena(s, &records[i]))
		_, failed := budget.arena_alloc(&records[i], 1000)
		assert(failed == nil)
		held_memory_take(&hold, &slot.request, &records[i])
		live_slot_clear(s, slot)
		testing.expect(t, hold.live == s && s.held == &hold, "the connection does not know what it left behind")
	}

	testing.expect_value(t, s.open_requests, 0)
	testing.expect_value(t, s.request_tally, budget.Block_Tally{ blocks = 8 })

	for i in ([2]int{ 1, 3 }) {
		held_memory_give(&holds[i])
		budget.arena_destroy(&records[i])
	}

	testing.expect_value(t, s.request_tally, budget.Block_Tally{ blocks = 4 })
	testing.expect(t, s.held == &holds[2] && holds[2].next == &holds[0] && holds[0].prev == &holds[2])
	live_slots_free(s)
	testing.expect(t, s.held == nil && s.request_tally == {}, "a connection that is over still counts")
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 4)

	for i in ([2]int{ 0, 2 }) {
		testing.expect(t, holds[i].live == nil && holds[i].arena.tally == nil && records[i].tally == nil)
		_, failed := budget.arena_alloc(&records[i], 4000)
		testing.expect_value(t, failed, nil)
		held_memory_give(&holds[i])
		budget.arena_destroy(&records[i])
	}

	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0)
}

record_test_hold :: proc(others: ^[dynamic][^]u8, records: ^Record_Test_Pool, left: int) {
	for budget.block_pool_reach(&records.pool) > 0 && budget.block_tally_left(&records.pool) > left {
		record, failed := budget.block_take(&records.pool)
		assert(failed == nil)
		append(others, record)
	}
}

record_test_release :: proc(others: ^[dynamic][^]u8, records: ^Record_Test_Pool) {
	for record in others {
		budget.block_give(&records.pool, record)
	}

	delete(others^)
	others^ = nil
}

@(test)
h3_past_its_first_requests_a_connection_takes_no_more_than_half_of_the_records_left :: proc(t: ^testing.T) {
	records := record_test_pool(96)
	defer record_test_pool_destroy(&records)
	peers: [7]^Live
	most := START_REQUEST_STREAMS

	for want, i in ([len(peers)]int{ 30, 20, 13, most, most, most, 6 }) {
		peers[i] = live_alone()
		peers[i].config.record_pool = &records.pool

		for peers[i].requests.count < 200 {
			if live_request_open(peers[i], u64(4 * peers[i].requests.count), 1) == nil {
				break
			}
		}

		testing.expect_value(t, peers[i].requests.count, want)
	}

	live_slot_clear(peers[0], peers[0].requests.last)
	testing.expect_value(t, peers[0].requests.count, 29)
	testing.expect(t, live_request_open(peers[0], 400, 1) == nil, "it holds far more than is left")
	live_release(peers[3], peers[3].requests.first, .Completed)
	testing.expect(t, live_request_open(peers[3], 400, 1) == nil, "an answered request still holds its record")
	testing.expect(t, live_request_open(peers[6], 400, 1) != nil, "the first requests of a connection may use the rest")

	for peer in peers {
		live_slots_free(peer)
		testing.expect_value(t, peer.requests, Request_List{})
		free(peer)
	}

	testing.expect_value(t, budget.block_pool_out(&records.pool), 0)
}

@(test)
h3_a_connection_over_its_share_of_records_loses_what_no_handler_needs :: proc(t: ^testing.T) {
	OPEN :: 24
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	records := record_test_pool(96)
	defer record_test_pool_destroy(&records)
	others: [dynamic][^]u8
	defer record_test_release(&others, &records)
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.config.record_pool = &records.pool

	for i in 0 ..< OPEN {
		body_pair_head(t, &p, u64(4 * i), 100)
		live_receive_application(s)
		slot := live_slot_find(s, u64(4 * i))

		if i % 3 != 1 {
			request_test_seen(s, slot)
		}

		if i % 3 == 2 {
			live_response_sent(s, slot)
		}
	}

	testing.expect_value(t, s.requests.count, OPEN)
	record_test_hold(&others, &records, OPEN)
	testing.expect(t, live_requests_fit(s) && s.over_until == 0, "it holds as much as is left")
	record_test_hold(&others, &records, OPEN - 6)

	for pause in ([]time.Duration{ 0, REQUEST_FIT_PERIOD - time.Millisecond }) {
		quic.turn_tick = time.tick_add(quic.turn_tick, pause)
		testing.expect(t, live_requests_fit(s) && s.over_until != 0)
		testing.expect_value(t, s.requests.count, OPEN)
	}

	quic.turn_tick = time.tick_add(quic.turn_tick, time.Millisecond)
	testing.expect(t, live_requests_fit(s) && !s.dead, s.reason)
	testing.expect_value(t, s.requests.count, OPEN - 3)
	testing.expect_value(t, budget.block_tally_left(&records.pool), OPEN - 3)

	for i in 0 ..< OPEN {
		buffer := quic.find_buf(&s.transport, u64(4 * i))
		lost := i == 20 || i == 22 || i == 23
		testing.expectf(t, (live_slot_find(s, u64(4 * i)) == nil) == lost, "request %d", i)
		testing.expectf(t, buffer.reset == (i == 22), "request %d: reset %v", i, buffer.reset)
		testing.expect(t, i != 22 || buffer.reset_error == u64(Error_Code.H3_Request_Rejected))
	}

	testing.expect(t, s.over_until == 0, "a second for each time")
	record_test_hold(&others, &records, min(int))
	testing.expect(t, live_requests_fit(s) && s.requests.count == OPEN - 3)
	quic.turn_tick = time.tick_add(quic.turn_tick, REQUEST_FIT_PERIOD)
	testing.expect(t, live_requests_fit(s) && !s.dead, s.reason)
	testing.expect_value(t, s.requests.count, START_REQUEST_STREAMS)
	testing.expect(t, live_slot_find(s, 4) != nil, "the first nine requests are safe")
	testing.expect_value(t, s.open_requests, START_REQUEST_STREAMS)

	octets: [100]u8
	body_pair_send(t, &p, 4 * 22, octets[:], true)

	for _ in 0 ..< 2 {
		live_receive_application(s)
		testing.expect(t, !s.dead && live_slot_find(s, 4 * 22) == nil, s.reason)
		pair_settle(t, p.pair)
	}

	testing.expect(t, quic.find_buf(&s.transport, 4 * 22) == nil, "the stream of a request without a record ends")
}

@(test)
h3_a_request_whose_cancellation_waits_keeps_its_record_and_costs_no_other :: proc(t: ^testing.T) {
	OPEN :: 14
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	records := record_test_pool(96)
	defer record_test_pool_destroy(&records)
	others: [dynamic][^]u8
	defer record_test_release(&others, &records)
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.config.record_pool = &records.pool

	for i in 0 ..< OPEN {
		body_pair_head(t, &p, u64(4 * i), 100)
		live_receive_application(s)
	}

	record_test_hold(&others, &records, OPEN - 4)
	out_fill(&s.qpack, &s.decoder)
	defer out_release(&s.qpack, &s.decoder)

	for _ in 0 ..< 3 {
		assert(live_requests_fit(s))
		quic.turn_tick = time.tick_add(quic.turn_tick, REQUEST_FIT_PERIOD)
		testing.expect(t, live_requests_fit(s) && !s.dead, s.reason)
		testing.expect_value(t, s.open_requests, OPEN - 2)
		testing.expect_value(t, s.requests.count, OPEN)
	}

	s.decoder.sent = s.decoder.n

	for id in ([]u64{ 4 * (OPEN - 1), 4 * (OPEN - 2) }) {
		slot := live_slot_find(s, id)
		testing.expect(t, slot.released && slot.cancel_pending)
		testing.expect(t, live_cancel_request(s, slot, .Rejected) && !slot.cancel_pending)
	}

	assert(live_requests_fit(s))
	quic.turn_tick = time.tick_add(quic.turn_tick, REQUEST_FIT_PERIOD)
	testing.expect(t, live_requests_fit(s) && !s.dead, s.reason)
	testing.expect_value(t, s.requests.count, OPEN - 2)
	testing.expect_value(t, s.open_requests, OPEN - 2)
}

@(test)
h3_a_connection_that_holds_more_than_is_left_loses_its_newest_requests :: proc(t: ^testing.T) {
	OPEN :: 24
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	pool: Request_Test_Pool
	request_test_pool(&pool, 160)
	defer request_test_pool_destroy(&pool)
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.config.request_pool = &pool.pool

	for i in 0 ..< OPEN {
		body_pair_head(t, &p, u64(4 * i), 100)
		live_receive_application(s)

		if i < OPEN - 1 {
			request_test_seen(s, live_slot_find(s, u64(4 * i)))
		}
	}

	testing.expect_value(t, s.open_requests, OPEN)
	testing.expect_value(t, s.request_tally, budget.Block_Tally{ blocks = OPEN })

	others: budget.Arena
	assert(budget.arena_init(&others, &pool.pool) == .None)
	defer budget.arena_destroy(&others)

	for budget.block_tally_left(&pool.pool) > OPEN {
		_, failed := budget.arena_alloc(&others, 4000)
		assert(failed == nil)
	}

	testing.expect(t, live_requests_fit(s) && s.over_until == 0)
	testing.expect_value(t, s.open_requests, OPEN)

	for round in 0 ..< 2 {
		passing: budget.Arena
		assert(budget.arena_init(&passing, &pool.pool) == .None)
		defer budget.arena_destroy(&passing)

		for _ in 0 ..< 6 {
			_, failed := budget.arena_alloc(&passing if round == 0 else &others, 4000)
			assert(failed == nil)
		}

		testing.expect(t, live_requests_fit(s))
		testing.expect_value(t, s.over_until, transport_now() + i64(REQUEST_FIT_PERIOD / time.Millisecond))
		quic.turn_tick = time.tick_add(quic.turn_tick, REQUEST_FIT_PERIOD - time.Millisecond)
		testing.expect(t, live_requests_fit(s))
		testing.expect_value(t, s.open_requests, OPEN)
		budget.arena_destroy(&passing)
		testing.expect(t, live_requests_fit(s) && (s.over_until == 0) == (round == 0), "a second for each time")
		quic.turn_tick = time.tick_add(quic.turn_tick, time.Millisecond)
	}

	testing.expect(t, live_requests_fit(s) && !s.dead, s.reason)
	testing.expect_value(t, s.open_requests, OPEN - 3)
	testing.expect_value(t, s.request_tally, budget.Block_Tally{ blocks = OPEN - 3 })
	testing.expect_value(t, budget.block_tally_left(&pool.pool), OPEN - 3)

	for i in 0 ..< OPEN {
		buffer := quic.find_buf(&s.transport, u64(4 * i))
		lost := i >= OPEN - 3
		code := Error_Code.H3_Request_Rejected if i == OPEN - 1 else .H3_Request_Cancelled
		testing.expectf(t, buffer.reset == lost, "request %d: reset %v", i, buffer.reset)
		testing.expectf(t, !lost || buffer.reset_error == u64(code), "request %d: %x", i, buffer.reset_error)
	}

	for budget.block_pool_reach(&pool.pool) > 0 {
		_, failed := budget.arena_alloc(&others, 4000)
		assert(failed == nil)
	}

	testing.expect(t, live_requests_fit(s) && s.open_requests == OPEN - 3)
	quic.turn_tick = time.tick_add(quic.turn_tick, REQUEST_FIT_PERIOD)
	testing.expect(t, live_requests_fit(s) && !s.dead, s.reason)
	testing.expect_value(t, s.open_requests, budget.BLOCK_TALLY_KEPT.blocks)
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
		p = live_alone()
		p.conn.user = p
		p.conn.scid[0] = u8(i + 1)
		p.server = s
		p.dead = true
		p.adopted = true
		p.transport.initialized = true
		p.transport.phase = .Draining
		p.transport.model.closed = true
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
	p := live_alone()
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
		p.transport.model.closed = true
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
	p.transport.model.closed = true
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
h3_pass_between_datagrams_visits_only_when_something_cannot_wait :: proc(t: ^testing.T) {
	U :: quic.MICROS
	NOW :: 1_000 * U
	tick, wall := quic.turn_begin()
	defer quic.turn_end(tick, wall)
	turn_at(NOW)
	s := scheduled_server_open(1)
	defer scheduled_server_close(s)
	p := scheduled_live_open(s, 30_000)
	p.bytes_in += 100
	p.next_due_us = NOW + 1

	between :: proc(s: ^Server) -> int {
		before := s.visits
		server_service(&s.ln, false)

		return int(s.visits - before)
	}

	testing.expect_value(t, between(s), 0)
	testing.expect_value(t, len(s.ready), 1)
	testing.expect(t, p.sent_bytes_in != p.bytes_in, "its datagram waits for the end of the turn")

	p.next_due_us = NOW
	testing.expect_value(t, between(s), 1)
	testing.expect_value(t, len(s.ready), 1)

	p.next_due_us = NOW + 1
	p.adopted = false
	testing.expect(t, server_ready_urgent(s, NOW), "a handshake is answered at once")
	p.adopted = true
	p.dead = true
	testing.expect(t, server_ready_urgent(s, NOW), "a dead connection is retired at once")
	p.dead = false
	p.transport.idle_expired = true
	testing.expect(t, server_ready_urgent(s, NOW), "so is an expired one")
	p.transport.idle_expired = false
	testing.expect(t, !server_ready_urgent(s, NOW), "nothing is left that cannot wait")

	before := s.visits
	server_service(&s.ln, true)
	testing.expect_value(t, int(s.visits - before), 1)
	testing.expect_value(t, p.sent_bytes_in, p.bytes_in)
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

credit_config :: proc(pools: ^[2]budget.Block_Pool) -> Live_Config {
	config := listener_config_default()
	config.endpoint = {net.IP4_Loopback, 0}
	config.get_certificate = proc(_: ^tls.Client_Hello_Info, _: rawptr) -> ^tls.Certificate {
		return nil
	}
	pools[0].block_bytes = quic.STREAM_STORE_STRIDE
	pools[1].block_bytes = live_slot_bytes()
	config.stream_store = {pool = &pools[0]}
	config.connection_pool = &pools[1]
	return config
}

@(test)
h3_a_one_way_stream_s_window_is_twice_the_largest_piece :: proc(t: ^testing.T) {
	control := 2 * (MAX_CONTROL_FRAME_PAYLOAD + UNI_PIECE_HEADER)
	testing.expect_value(t, uni_stream_window(listener_config_default()), control)

	for item in ([][2]u64 {
		{0, control},
		{4096, control},
		{4097, control + 2},
		{16 << 10, 32 << 10 + 2 * UNI_PIECE_HEADER},
		{u64(MAX_TABLE_CAPACITY), STREAM_WINDOW_START},
	}) {
		config := listener_config_default()
		config.qpack.table_capacity = u32(item[0])
		testing.expect_value(t, uni_stream_window(config), item[1])
	}
}

@(test)
h3_credit_starts_small_on_a_store_and_grows_to_the_most :: proc(t: ^testing.T) {
	uni := u64(PEER_UNI_STREAMS)

	Shape :: struct {
		stored:           bool,
		window, requests: int,
		start, most:      u64,
		opens, allows:    [2]u64,
	}

	for shape in ([]Shape {
		{false, 0, 0, 4 << 20, 4 << 20, {100, uni}, {100, uni}},
		{false, 32 << 10, 7, 32 << 10, 32 << 10, {7, uni}, {7, uni}},
		{true, 0, 0, 64 << 10, 1 << 20, {9, uni}, {100, uni}},
		{true, 32 << 10, 0, 32 << 10, 32 << 10, {9, uni}, {100, uni}},
		{true, 4 << 20, 128, 64 << 10, 4 << 20, {9, uni}, {128, uni}},
		{true, 0, 7, 64 << 10, 1 << 20, {7, uni}, {7, uni}},
		{true, quic.POOL_BLOCK, 1, 1 << 10, 1 << 10, {1, uni}, {1, uni}},
	}) {
		pools: [2]budget.Block_Pool
		config := credit_config(&pools)
		config.max_window_bytes = shape.window
		config.max_request_streams = shape.requests

		if !shape.stored {
			config.stream_store = {}
		}

		credit := live_credit(config)
		held := u64(STREAM_WINDOW_START)
		most := u64(RECEIVE_STREAM_WINDOW)
		one_way := uni_stream_window(config)
		testing.expectf(t, live_config_valid(config), "%v", shape)
		testing.expect_value(t, credit.start, quic.Credit_Limits{shape.start, held, one_way, shape.opens})
		testing.expect_value(t, credit.most, quic.Credit_Limits{shape.most, most, one_way, shape.allows})

		params: [256]u8
		n := live_transport_parameters(params[:], []u8{1}, []u8{2}, 30000, credit.start)
		testing.expect_value(t, credit_advertised(params[:n], 0x04), shape.start)
		testing.expect_value(t, credit_advertised(params[:n], 0x05), held)
		testing.expect_value(t, credit_advertised(params[:n], 0x06), held)
		testing.expect_value(t, credit_advertised(params[:n], 0x07), one_way)
		testing.expect_value(t, credit_advertised(params[:n], 0x08), shape.opens[0])
		testing.expect_value(t, credit_advertised(params[:n], 0x09), shape.opens[1])
	}
}

@(test)
h3_a_stream_may_fill_the_buffer_of_its_request_at_once :: proc(t: ^testing.T) {
	Case :: struct {
		fields, bytes: int,
	}

	for item in ([]Case{{0, 0}, {1, 1}, {MAX_REQUEST_FIELDS, MAX_REQUEST_FIELD_BYTES}}) {
		config := listener_config_default()
		config.max_request_fields = item.fields
		config.max_request_field_bytes = item.bytes
		start := live_credit(config).start.stream_window
		testing.expect(t, start >= u64(stream_buffer_size(config)), "a request head does not fit the first window")
		testing.expect(t, start <= RECEIVE_STREAM_WINDOW, "a stream starts past its largest window")
	}
}

@(test)
h3_the_largest_window_is_checked :: proc(t: ^testing.T) {
	Case :: struct {
		window: int,
		valid:  bool,
	}

	for stored in ([]bool{false, true}) {
		pools: [2]budget.Block_Pool
		config := credit_config(&pools)

		if !stored {
			config.stream_store = {}
		}

		for c in ([]Case {
			{-1, false},
			{0, true},
			{quic.POOL_BLOCK - 1, false},
			{quic.POOL_BLOCK, true},
			{WINDOW_START - 1, true},
			{MAX_WINDOW, true},
			{MAX_WINDOW + 1, false},
		}) {
			config.max_window_bytes = c.window
			testing.expectf(t, live_config_valid(config) == c.valid, "stored %v, %v", stored, c)
		}
	}
}

@(test)
h3_a_slot_ends_in_the_block_its_connection_sends_from :: proc(t: ^testing.T) {
	pools: [2]budget.Block_Pool
	config := credit_config(&pools)
	testing.expect(t, live_config_valid(config))
	testing.expect_value(t, live_slot_bytes(), live_record_bytes() + quic.STREAM_STORE_STRIDE)
	testing.expect_value(t, live_slot_bytes() % budget.BLOCK_ALIGNMENT, 0)

	pools[1].block_bytes -= budget.BLOCK_ALIGNMENT
	testing.expect(t, !live_config_valid(config), "a slot without room for the block")
	pools[1].block_bytes += budget.BLOCK_ALIGNMENT

	slot, failed := mem.alloc_bytes(live_slot_bytes(), budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	defer mem.free_bytes(slot)
	p := (^Live)(raw_data(slot))
	p.config = &config
	testing.expect(t, live_slot_own_block(p) == nil, "a connection outside a slot has a block")
	p.home = &pools[1]
	own := uintptr(live_slot_own_block(p))
	testing.expect_value(t, own - uintptr(p), uintptr(live_record_bytes()))
	testing.expect_value(t, own % budget.BLOCK_ALIGNMENT, 0)
	p.config.stream_store = {}
	testing.expect(t, live_slot_own_block(p) == nil, "a connection without a store has a block")
}

@(test)
h3_a_connection_reads_its_servers_settings_and_retries_with_its_own_tokens :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s.allocator = context.allocator
	s.config = listener_config_default()
	s.config.get_certificate = proc(_: ^tls.Client_Hello_Info, _: rawptr) -> ^tls.Certificate {
		return nil
	}
	configured: quic.Retry_Tokens
	Case :: struct {
		config:             ^quic.Retry_Tokens,
		validated, relaxed: bool,
		want:               ^quic.Retry_Tokens,
	}
	cases := []Case {
		{nil, false, false, nil},
		{nil, true, false, &s.auto_retry},
		{nil, true, true, nil},
		{&configured, false, false, &configured},
		{&configured, true, false, &configured},
		{&configured, false, true, nil},
	}

	for c, i in cases {
		s.config.retry = c.config
		conn := server_accept(s, {validated = c.validated}, c.relaxed, false)
		testing.expectf(t, conn != nil, "case %d: refused", i)

		if conn == nil do continue
		p := live_of(conn)
		testing.expect(t, p.config == &s.config, "a connection holds a copy of the settings")
		testing.expectf(t, p.retry_tokens == c.want, "case %d: other tokens", i)
		testing.expect_value(t, s.config.retry, c.config)
		live_close(p)
		live_free(p)
	}
}
