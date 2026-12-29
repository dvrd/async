package http3

import "base:sanitizer"
import "core:crypto/ed25519"
import "core:crypto/sha2"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:testing"
import "core:time"
import "shared:async/budget"
import "shared:async/http"
import "shared:async/quic"
import sim "../../../tests/support/quic_sim"
import "shared:async/tls"

@(test)
h3_glitch_budget_refills_and_closes_with_excessive_load :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.unproductive_frames = 3
	s.config.unproductive_refill = 10
	for _ in 0 ..< 3 {
		testing.expect(t, live_unproductive_spend(s))
	}
	s.unproductive_at -= 200
	testing.expect(t, live_unproductive_spend(s))
	testing.expect(t, live_unproductive_spend(s))
	testing.expect(t, !live_unproductive_spend(s))
	testing.expect(t, s.dead)
	testing.expectf(t, strings.contains(s.reason, "H3_Excessive_Load"), "closed for %q", s.reason)
	off := live_alone()
	defer free(off)
	defer live_slots_free(off)
	off.config.unproductive_frames = -1
	for _ in 0 ..< 10000 {
		if !live_unproductive_spend(off) {
			testing.fail_now(t, "the budget is off")
		}
	}
	testing.expect(t, !off.dead)
	bad := listener_config_default()
	bad.certificates = {(^tls.Certificate)(uintptr(8))}
	bad.unproductive_refill = MAX_UNPRODUCTIVE_REFILL + 1
	testing.expect(t, !live_config_valid(bad), "a refill past MAX_UNPRODUCTIVE_REFILL")
	bad.unproductive_refill = 0
	testing.expect(t, live_config_valid(bad), "the default refill")
	bad.max_connection_duration = -time.Second
	testing.expect(t, !live_config_valid(bad), "a negative max_connection_duration")
}

@(test)
h3_response_writer_fills_the_stream_on_one_drive :: proc(t: ^testing.T) {
	p := open_pair(t)
	defer close_pair(p)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	original := p.server
	p.server = &s.transport
	defer {
		p.server = original
	}

	assert(
		quic.connection_init(
			&s.transport,
			{
				role = .Server,
				local_cid = []u8{8, 7, 6, 5, 4, 3, 2, 1},
				peer_cid = []u8{1, 2, 3, 4, 5, 6, 7, 8},
				material = material_of(p.flight),
				limits = wide_limits(),
				windows = {send = 1 << 20, recv = 1 << 20, allocator = context.allocator},
				max_datagram = 1200,
			},
		) ==
		.None,
	)
	defer quic.connection_destroy(&s.transport)
	pair_settle(t, p)
	n, e := quic.write(p.client, 0, []u8{1}, true)
	assert(n == 1 && e == .None)
	pair_settle(t, p)
	s.adopted = true
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)

	body := make([]u8, 256 * 1024)
	defer delete(body)
	slot := live_in_stream(s, 0)
	defer live_slot_free(s, slot)
	slot.ready = true
	slot.dispatched = true
	slot.response.status = .OK
	slot.response.body = body
	live_write_response(s, slot)
	testing.expect(t, !s.dead && !slot.released)
	testing.expectf(t, slot.body_at > 32 * 1024, "%d body bytes taken on one drive", slot.body_at)
}

@(test)
h3_a_write_takes_nearly_all_there_is_room_for :: proc(t: ^testing.T) {
	Limit :: enum {
		Window,
		Stream,
		Connection,
	}

	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	p := open_live_pair(t, s)
	defer close_live_pair(p)
	data: [1027]u8
	id := u64(1)

	for limit in Limit {
		for room in ([]int{0, 1, 2, 67, 200, quic.CONNECTION_STREAM_BYTES}) {
			c := &s.transport
			c.model.max_data = c.model.data_sent + 5000
			c.model.max_stream_data_send = 5000

			switch limit {
			case .Window:
				_, filled := quic.write(c, id, data[:quic.CONNECTION_STREAM_BYTES - room], false)
				testing.expect_value(t, filled, quic.Connection_Error.None)
			case .Stream:
				c.model.max_stream_data_send = u64(room)
			case .Connection:
				c.model.max_data = c.model.data_sent + u64(room)
			}

			before := c.model.data_sent
			n, e := bounded_stream_write(c, id, data[:], true)
			testing.expectf(t, n <= room && n >= room - 8 && (n > 0) == (room > 0), "%v: %d of %d", limit, n, room)
			testing.expectf(t, u64(n) == c.model.data_sent - before, "%v %d: another amount was written", limit, room)
			testing.expectf(t, (e == .None) == (room > 0) && (room > 0 || stream_write_wait(e)), "%v %d: %v", limit, room, e)
			buf := quic.find_buf(c, id)
			testing.expectf(t, buf == nil || !buf.fin, "%v %d: ended with octets left", limit, room)
			testing.expect_value(t, quic.reset_stream_with_error(c, id, 0), quic.Connection_Error.None)
			id += 4
		}
	}
}

@(test)
h3_streams_that_are_over_give_their_records_back :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.adopted = true
	closed := live_uni_claim(s, 2)
	open := live_uni_claim(s, 10)
	assert(quic.new_record(&s.transport, 10) != nil)
	assert(quic.new_record(&s.transport, 8) != nil)

	for id in ([]u64{0, 4, 8, 12}) {
		assert(live_slot_claim(s, id) != nil)
	}

	live_release(s, live_in_stream(s, 4), .Completed)
	live_release(s, live_in_stream(s, 8), .Completed)
	live_release(s, live_in_stream(s, 12), .Completed)
	live_in_stream(s, 12).cancel_pending = true
	live_recycle_streams(s)
	testing.expect(t, !closed.used, "a closed one-way stream kept its record")
	testing.expect(t, open.used && open.id == 10, "an open one-way stream lost its record")
	left: [4]u64
	n := 0

	for slot := s.requests.first; slot != nil && n < len(left); slot = slot.next {
		left[n] = slot.id
		n += 1
	}

	testing.expectf(
		t,
		n == 3 && left[0] == 0 && left[1] == 8 && left[2] == 12,
		"the requests left are %v, not the open one, the one whose stream is open and the one to cancel",
		left[:n],
	)
}

@(test)
h3_request_section_within_the_advertised_size_is_accepted :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	assert(
		qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}, request_section_size(s.config^), request_field_bytes(s.config^)) ==
		nil,
	)
	defer qpack_transport_destroy(&s.qpack)
	sender: Qpack_Transport
	enc: Encoder
	unused: Decoder
	assert(qpack_transport_init(&sender, &enc, &unused, {}) == nil)
	defer qpack_transport_destroy(&sender)
	cookie := make([]u8, 9000)
	defer delete(cookie)

	for &octet in cookie {
		octet = 'a'
	}

	fields := [5]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.invalid", false},
		{":path", "/", false},
		{"cookie", string(cookie), false},
	}

	slot := live_in_stream(s, 0)
	assert(live_request_buffer(s, slot))
	defer live_slot_free(s, slot)
	block := make([]u8, 16000)
	defer delete(block)
	bn, be, _ := headers_encode(&enc, 0, block, fields[:], .Request)
	assert(be == nil)
	wire := make([]u8, len(block))
	defer delete(wire)
	fn, fe := frame_encode(wire, FRAME_HEADERS, block[:bn])
	assert(fe == nil)

	for at := 0; at < fn; {
		at += bench_octets(s, slot, wire[at:fn])
	}

	slot.fin = true
	_ = live_request_frames(s, slot)
	testing.expect_value(t, slot.refused, 0)
	testing.expect_value(t, slot.request.method, "GET")
	live_release(s, slot, .Connection)
}

@(test)
h3_plain_connect_is_answered_501 :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	assert(
		qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}, request_section_size(s.config^), request_field_bytes(s.config^)) ==
		nil,
	)
	defer qpack_transport_destroy(&s.qpack)
	sender: Qpack_Transport
	enc: Encoder
	unused: Decoder
	assert(qpack_transport_init(&sender, &enc, &unused, {}) == nil)
	defer qpack_transport_destroy(&sender)

	fields := [2]Field{{":method", "CONNECT", false}, {":authority", "example.invalid:443", false}}
	slot := live_in_stream(s, 0)
	assert(live_request_buffer(s, slot))
	defer live_slot_free(s, slot)
	block: [256]u8
	bn, be, _ := headers_encode(&enc, 0, block[:], fields[:], .Request)
	assert(be == nil)
	fn, fe := frame_encode(slot.buf, FRAME_HEADERS, block[:bn])
	assert(fe == nil)
	slot.contig = fn
	_ = live_request_frames(s, slot)
	testing.expect_value(t, slot.refused, 501)
	testing.expect(t, !slot.dispatched && !slot.extended, "a plain CONNECT was dispatched")
	live_release(s, slot, .Connection)
}

@(test)
h3_quic_clock_uses_monotonic_milliseconds :: proc(t: ^testing.T) {
	bracket := time.tick_now()
	before := transport_now()
	time.sleep(20 * time.Millisecond)
	after := transport_now()
	elapsed_ms := i64(time.tick_since(bracket)) / i64(time.Millisecond)
	testing.expect(t, after > before && after - before <= max(i64(1), elapsed_ms) * 4 + 10)
}

Flight :: struct {
	ch, sh:               [128]u8,
	flight:               [2048]u8,
	ch_n, sh_n, flight_n: int,
	params:               [3]u8,
	shared:               [32]u8,
	pool:                 tls.Cert_Pool,
	roots:                []^x509.Certificate,
	now:                  time.Time,
}

put_u16 :: proc(dst: []u8, v: int) {
	dst[0] = u8(v >> 8)
	dst[1] = u8(v)
}

put_u24 :: proc(dst: []u8, v: int) {
	dst[0] = u8(v >> 16)
	dst[1] = u8(v >> 8)
	dst[2] = u8(v)
}

flight_client_hello :: proc(dst: []u8, params: []u8) -> []u8 {
	names := 1 + len("h3")
	ext_len := 4 + 2 + names + 4 + len(params)
	body := 43 + ext_len
	if len(dst) < 4 + body {
		return nil
	}
	dst[0] = 1
	put_u24(dst[1:], body)
	dst[4], dst[5] = 3, 3
	for i in 6 ..< 38 {
		dst[i] = 0x11
	}
	dst[38] = 0
	dst[39], dst[40] = 0, 2
	dst[41], dst[42] = 0x13, 0x01
	dst[43], dst[44] = 1, 0
	put_u16(dst[45:], ext_len)
	at := 47
	put_u16(dst[at:], 16)
	put_u16(dst[at + 2:], 2 + names)
	put_u16(dst[at + 4:], names)
	at += 6
	dst[at] = u8(len("h3"))
	at += 1
	dst[at] = 'h'
	dst[at + 1] = '3'
	at += 2
	put_u16(dst[at:], 0x0039)
	put_u16(dst[at + 2:], len(params))
	at += 4
	at += copy(dst[at:], params)

	return dst[:at]
}

flight_server_hello :: proc(dst: []u8) -> []u8 {
	if len(dst) < 90 {
		return nil
	}
	dst[0] = 2
	put_u24(dst[1:], 86)
	dst[4], dst[5] = 3, 3
	for i in 6 ..< 38 {
		dst[i] = 0x11
	}
	dst[38] = 0
	dst[39], dst[40] = 0x13, 0x01
	dst[41] = 0
	dst[42], dst[43] = 0x00, 0x2e
	prefix := [?]u8{0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20}
	copy(dst[44:], prefix[:])
	for i in 52 ..< 84 {
		dst[i] = 0x22
	}
	versions := [?]u8{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
	copy(dst[84:], versions[:])

	return dst[:90]
}

flight_extensions :: proc(dst: []u8, params, extra: []u8) -> []u8 {
	alpn := [?]u8{0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 0x68, 0x33}
	ext_len := len(alpn) + 4 + len(params) + len(extra)
	body := 2 + ext_len
	if len(dst) < 4 + body {
		return nil
	}
	dst[0] = 8
	put_u24(dst[1:], body)
	put_u16(dst[4:], ext_len)
	at := 6
	at += copy(dst[at:], alpn[:])
	put_u16(dst[at:], 0x0039)
	put_u16(dst[at + 2:], len(params))
	at += 4
	at += copy(dst[at:], params)
	at += copy(dst[at:], extra)

	return dst[:at]
}

flight_certificate :: proc(dst: []u8) -> []u8 {
	block, _, decode_error := pem.decode(#load("../../../tests/testdata/credentials/leaf.pem"))
	if decode_error != nil || block == nil {
		return nil
	}
	defer pem.block_delete(block)
	der := pem.block_bytes(block)
	size := 13 + len(der)
	if len(dst) < size {
		return nil
	}
	dst[0] = 11
	put_u24(dst[1:], size - 4)
	dst[4] = 0
	put_u24(dst[5:], len(der) + 5)
	put_u24(dst[8:], len(der))
	copy(dst[11:], der)
	dst[size - 2], dst[size - 1] = 0, 0

	return dst[:size]
}

flight_hash :: proc(parts: ..[]u8) -> [32]u8 {
	t: sha2.Context_256
	sha2.init_256(&t)
	for part in parts {
		sha2.update(&t, part)
	}
	out: [32]u8
	sha2.final(&t, out[:])

	return out
}

flight_sign :: proc(dst: []u8, transcript: [32]u8) -> []u8 {
	if len(dst) < 8 + ed25519.SIGNATURE_SIZE {
		return nil
	}
	seed: [32]u8
	seed[0] = 1
	key: ed25519.Private_Key
	if !ed25519.private_key_set_bytes(&key, seed[:]) {
		return nil
	}
	defer ed25519.private_key_clear(&key)
	CONTEXT :: tls.SERVER_CERTIFICATE_VERIFY_CONTEXT
	context_string := CONTEXT
	signed: [64 + len(CONTEXT) + 1 + 32]u8
	for i in 0 ..< 64 {
		signed[i] = 0x20
	}
	copy(signed[64:], transmute([]u8)context_string)
	digest := transcript
	copy(signed[len(signed) - 32:], digest[:])
	dst[0] = 15
	put_u24(dst[1:], 68)
	dst[4], dst[5] = 0x08, 0x07
	dst[6], dst[7] = 0, 64
	ed25519.sign(&key, signed[:], dst[8:8 + ed25519.SIGNATURE_SIZE])

	return dst[:8 + ed25519.SIGNATURE_SIZE]
}

build_flight :: proc(t: ^testing.T) -> ^Flight {
	f := new(Flight)
	f.params = {1, 2, 3}
	f.shared[0] = 0x42
	f.now = time.unix(1893456000, 0)
	ch := flight_client_hello(f.ch[:], f.params[:])
	sh := flight_server_hello(f.sh[:])
	testing.expect(t, len(ch) == 63 && len(sh) == 90)
	f.ch_n = len(ch)
	f.sh_n = len(sh)
	hs, he := tls.quic_handshake_secrets(f.shared, f.ch[:f.ch_n], f.sh[:f.sh_n], f.params[:])
	defer tls.quic_handshake_keys_clear(&hs)
	testing.expect(t, he == nil)
	ee_storage: [64]u8
	groups := [?]u8{0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d}
	ee := flight_extensions(ee_storage[:], f.params[:], groups[:])
	cert_storage: [1024]u8
	cert := flight_certificate(cert_storage[:])
	testing.expect(t, len(cert) > 13)
	through_cert := flight_hash(f.ch[:f.ch_n], f.sh[:f.sh_n], ee, cert)
	cv_storage: [80]u8
	cv := flight_sign(cv_storage[:], through_cert)
	through_cv := flight_hash(f.ch[:f.ch_n], f.sh[:f.sh_n], ee, cert, cv)
	server_finished: [tls.FINISHED_MESSAGE_SIZE]u8
	fn, ferr := tls.finished_encode(server_finished[:], hs.server.secret, through_cv)
	testing.expect(t, ferr == nil && fn == len(server_finished))
	at := 0
	at += copy(f.flight[at:], ee)
	at += copy(f.flight[at:], cert)
	at += copy(f.flight[at:], cv)
	at += copy(f.flight[at:], server_finished[:])
	f.flight_n = at

	if added, roots_error := tls.cert_pool_parse(&f.pool, #load("../../../tests/testdata/credentials/root.pem")); !added || roots_error != nil {
		testing.expect(t, false)
		return f
	}

	f.roots = f.pool.roots[:f.pool.count]

	return f
}

free_flight :: proc(f: ^Flight) {
	if f == nil {
		return
	}
	tls.cert_pool_destroy(&f.pool)
	free(f)
}

wide_limits :: proc() -> quic.Recovery_Limits {
	return {
		max_data = 1 << 20,
		max_stream_data = 1 << 20,
		max_streams = 32,
		recv_max_data = 1 << 20,
		recv_max_stream_data = 1 << 20,
		recv_max_streams = 32,
	}
}

material_of :: proc(f: ^Flight) -> quic.Connection_Material {
	return {
		shared = f.shared,
		client_hello = f.ch[:f.ch_n],
		server_hello = f.sh[:f.sh_n],
		server_flight = f.flight[:f.flight_n],
		params = f.params[:],
		server_name = "localhost",
		roots = f.roots,
		now = f.now,
	}
}

Pair :: struct {
	client, server: ^quic.Connection,
	link:           sim.Link,
	slots:          []sim.Packet_Slot,
	payloads:       []u8,
	timers:         []sim.Timer_Slot,
	flight:         ^Flight,
}

open_pair :: proc(t: ^testing.T) -> ^Pair {
	p := new(Pair)
	p.flight = build_flight(t)
	p.client = new(quic.Connection)
	p.server = new(quic.Connection)
	local := [?]u8{1, 2, 3, 4, 5, 6, 7, 8}
	peer := [?]u8{8, 7, 6, 5, 4, 3, 2, 1}
	testing.expect_value(
		t,
		quic.connection_init(
			p.client,
			{
				role = quic.Role.Client,
				local_cid = local[:],
				peer_cid = peer[:],
				material = material_of(p.flight),
				limits = wide_limits(),
				max_datagram = 1200,
			},
		),
		.None,
	)
	testing.expect_value(
		t,
		quic.connection_init(
			p.server,
			{
				role = quic.Role.Server,
				local_cid = peer[:],
				peer_cid = local[:],
				material = material_of(p.flight),
				limits = wide_limits(),
				max_datagram = 1200,
			},
		),
		.None,
	)
	testing.expect_value(t, quic.refuse_zero_rtt(p.client), .None)
	testing.expect_value(t, quic.refuse_zero_rtt(p.server), .None)
	p.slots = make([]sim.Packet_Slot, 64)
	p.payloads = make([]u8, 64 * 1200)
	p.timers = make([]sim.Timer_Slot, 16)
	testing.expect_value(t, sim.init(&p.link, p.slots, p.payloads, 1200, p.timers), .None)

	return p
}

close_pair :: proc(p: ^Pair) {
	if p == nil {
		return
	}
	sim.destroy(&p.link)
	delete(p.slots)
	delete(p.payloads)
	delete(p.timers)
	quic.connection_destroy(p.client)
	quic.connection_destroy(p.server)
	free(p.client)
	free(p.server)
	free_flight(p.flight)
	free(p)
}

pair_ends :: proc(c: ^quic.Connection, p: ^Pair) -> (sim.Address, sim.Address) {
	if c == p.client {
		return {peer = 1, path = 1}, {peer = 2, path = 2}
	}

	return {peer = 2, path = 2}, {peer = 1, path = 1}
}

pair_post :: proc(p: ^Pair, c: ^quic.Connection) -> (int, quic.Connection_Error) {
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, err := quic.pump(c, i64(p.link.now), buf[:])
	if err != .None || n == 0 {
		return n, err
	}
	src, dst := pair_ends(c, p)
	if sim.send(&p.link, src, dst, buf[:n], {}) != .None {
		return n, .Failed
	}

	return n, .None
}

pair_deliver :: proc(p: ^Pair) -> quic.Connection_Error {
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8

	for {
		ev, ok, err := sim.step(&p.link, p.link.now, buf[:])
		if err != .None {
			return .Failed
		}
		if !ok {
			return .None
		}
		if ev.kind != .Datagram {
			continue
		}
		target := p.server if ev.destination.peer == 2 else p.client
		e := quic.ingest(target, i64(ev.at), ev.source.path, buf[:ev.size])
		if e != .None && e != .Discarded {
			return e
		}
	}
}

pair_settle :: proc(t: ^testing.T, p: ^Pair) {
	for _ in 0 ..< 64 {
		cn, ce := pair_post(p, p.client)
		sn, se := pair_post(p, p.server)

		if ce != .None || se != .None {
			testing.expect(t, false, p.client.reason)
			return
		}

		if de := pair_deliver(p); de != .None {
			testing.expect(t, false, p.server.reason)
			return
		}

		if quic.established(p.client) &&
		   quic.established(p.server) &&
		   p.link.stats.packets == 0 &&
		   cn == 0 &&
		   sn == 0 {
			return
		}
	}

	testing.expect(t, false, "settle")
}

open_endpoint :: proc(
	ep: ^Endpoint,
	connection: ^quic.Connection,
	role: Role,
	enc_e: []Entry,
	enc_s: []u8,
	refs: []Section_Ref,
	dec_e: []Entry,
	dec_s: []u8,
	blocked: []Blocked_Stream,
) -> Error {
	return endpoint_init(ep, connection, role, enc_e, enc_s, refs, dec_e, dec_s, blocked, 220, 1, DEFAULT_LIMITS)
}

@(test)
h3_server_shutdown_sends_two_goaway_frames :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.adopted = true
	server_request_admitted(s, 8)
	testing.expect(t, live_begin_shutdown(s))
	testing.expect(t, s.shutdown.pending && s.shutdown.pending_id == GOAWAY_SERVER_MAX)
	testing.expect(t, !s.draining, "new requests are still taken after the first GOAWAY")
	testing.expect(t, goaway_write_pending(&s.shutdown, .Server, &s.control))
	testing.expect(t, s.shutdown.sent && s.shutdown.sent_id == GOAWAY_SERVER_MAX)
	first := s.control.n

	server_request_admitted(s, 12)
	at := s.shutdown.final_at
	testing.expect(t, live_goaway_tick(s, at - 1))
	testing.expect(t, !s.draining && !s.shutdown.pending, "the second GOAWAY waits a PTO")
	testing.expect(t, live_goaway_tick(s, at))
	testing.expect(t, s.draining, "requests after the second GOAWAY are refused")
	testing.expect(t, s.shutdown.pending && s.shutdown.pending_id == 16)
	testing.expect(t, goaway_write_pending(&s.shutdown, .Server, &s.control))
	id, e, _ := goaway_decode(out_waiting(&s.control, OUT_MOST)[first + 2:], .Server)
	testing.expect(t, e == nil && id == 16)
	testing.expect(t, live_goaway_tick(s, at + 1000))
	testing.expect_value(t, s.shutdown.sent_id, u64(16))

	testing.expect(t, live_begin_shutdown(s))
	testing.expect(t, !s.shutdown.pending && s.shutdown.sent_id == 16)
}

@(test)
goaway_role_ids_monotonic_and_exact_payload :: proc(t: ^testing.T) {
	state: Goaway_State
	raw: [8]u8
	n, _ := varint_encode(raw[:], GOAWAY_SERVER_MAX)
	testing.expect_value(t, test_error(goaway_receive(&state, .Server, raw[:n])), nil)
	n, _ = varint_encode(raw[:], 8)
	testing.expect_value(t, test_error(goaway_receive(&state, .Server, raw[:n])), nil)
	testing.expect_value(t, test_error(goaway_receive(&state, .Server, raw[:n])), nil)
	n, _ = varint_encode(raw[:], 12)
	testing.expect_value(t, test_error(goaway_receive(&state, .Server, raw[:n])), Error_Code.H3_Id_Error)
	testing.expect_value(t, state.received_id, u64(8))
	n, _ = varint_encode(raw[:], 1)
	_, e, _ := goaway_decode(raw[:n], .Server)
	testing.expect_value(t, e, Error_Code.H3_Id_Error)
	_, e, _ = goaway_decode(raw[:n], .Client)
	testing.expect_value(t, e, nil)
	_, e, _ = goaway_decode(nil, .Client)
	testing.expect_value(t, e, Error_Code.H3_Frame_Error)
	raw[0] = 0
	raw[1] = 0
	_, e, _ = goaway_decode(raw[:2], .Client)
	testing.expect_value(t, e, Error_Code.H3_Frame_Error)
}
@(test)
goaway_queue_survives_output_pressure_without_overwrite :: proc(t: ^testing.T) {
	state: Goaway_State
	out: Out_Stream
	mem.set(&out.small, 77, OUT_SMALL)
	out.n = OUT_SMALL
	testing.expect_value(t, test_error(goaway_queue(&state, .Server, 8)), nil)
	testing.expect(t, goaway_write_pending(&state, .Server, &out) && state.pending && out.small[0] == 77)
	out.sent = out.n
	testing.expect(
		t,
		goaway_write_pending(&state, .Server, &out) && !state.pending && state.sent && state.sent_id == 8,
	)
	f, n, e, _ := frame_decode(out_waiting(&out, OUT_MOST), 64)
	testing.expect(t, e == nil && n == out.n && f.type == FRAME_GOAWAY)
	id, de, _ := goaway_decode(f.payload, .Server)
	testing.expect(t, de == nil && id == 8)
	testing.expect_value(t, test_error(goaway_queue(&state, .Server, 12)), Error_Code.H3_Id_Error)
	testing.expect_value(t, test_error(goaway_queue(&state, .Server, 0)), nil)
}

@(test)
h3_every_critical_stream_is_written_after_one_gave_its_block_back :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	p := open_live_pair(t, s)
	defer close_live_pair(p)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)

	for out, i in ([3]^Out_Stream{&s.control, &s.encoder, &s.decoder}) {
		out.id = u64(3 + 4 * i)
		assert(out_grow(&s.qpack, out))
		out.n = 200
	}

	live_write_critical(s)
	testing.expect(t, !s.dead, s.reason)

	for out in ([3]^Out_Stream{&s.control, &s.encoder, &s.decoder}) {
		b := quic.find_buf(&s.transport, out.id)
		testing.expectf(t, b != nil && b.n == 200, "stream %d was not written", out.id)
		testing.expect(t, out.block == nil && out.n == 0 && out.sent == 0 && out.opened)
	}

	testing.expect(t, live_streams_sent(s))
}

@(test)
qpack_only_known_critical_stream_resets_are_connection_errors :: proc(t: ^testing.T) {
	classes := []Stream_Class{.Request, .Grease, .Control, .Encoder, .Decoder}

	for class, i in classes {
		server := live_alone()
		assert(qpack_transport_init(&server.qpack, &server.enc, &server.dec, {}) == nil)
		server.transport.initialized = true
		quic.new_record(&server.transport, 2)^ = {
			used       = true,
			id         = 2,
			recv_reset = true,
		}

		stream := live_uni_claim(server, 2)
		stream.opened = i != 0
		stream.msg.class = class
		live_receive_application(server)
		critical := i >= 2
		testing.expect_value(t, server.dead, critical)

		if !critical {
			testing.expect(t, stream.discard)
		}

		qpack_transport_destroy(&server.qpack)
		free(server)

		client := new(Client)
		assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
		client.transport.initialized = true
		quic.new_record(&client.transport, 3)^ = {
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

@(test)
h3_peer_stop_sending_on_a_local_critical_stream_is_a_connection_error :: proc(t: ^testing.T) {
	Case :: struct {
		server_id, client_id: u64,
		critical:             bool,
	}

	for sample in ([]Case{{3, 2, true}, {7, 6, true}, {11, 10, true}, {0, 0, false}}) {
		server := live_alone()
		assert(qpack_transport_init(&server.qpack, &server.enc, &server.dec, {}) == nil)
		server.transport.initialized = true
		server.control.id = 3
		server.encoder.id = 7
		server.decoder.id = 11
		quic.new_record(&server.transport, sample.server_id)^ = {
			used                = true,
			id                  = sample.server_id,
			stop                = true,
			received_stop_error = u64(Error_Code.H3_Request_Cancelled),
		}

		if !sample.critical {
			live_in_stream(server, 0).opened = true
		}

		live_receive_application(server)
		testing.expectf(t, server.dead == sample.critical, "server stream %d: dead %v (%q)", sample.server_id, server.dead, server.reason)

		if sample.critical {
			testing.expectf(t, strings.contains(server.reason, "H3_Closed_Critical_Stream"), "server stream %d: %q", sample.server_id, server.reason)
		}

		live_slots_free(server)
		qpack_transport_destroy(&server.qpack)
		free(server)

		client := new(Client)
		assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
		client.transport.initialized = true
		client.control.id = 2
		client.encoder_out.id = 6
		client.decoder_out.id = 10
		quic.new_record(&client.transport, sample.client_id)^ = {
			used                = true,
			id                  = sample.client_id,
			stop                = true,
			received_stop_error = u64(Error_Code.H3_Request_Cancelled),
		}
		accepted := client_application_receive(client)
		reason := string(client.reason_buf[:client.reason_len])

		if sample.critical {
			testing.expectf(t, !accepted && client.dead && reason == "critical stream stopped", "client stream %d: %v %q", sample.client_id, client.dead, reason)
		}

		qpack_transport_destroy(&client.qpack)
		free(client)
	}
}

@(test)
h3_client_refuses_server_bidirectional_and_push_streams :: proc(t: ^testing.T) {
	c := new(Client)
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}) == nil)
	c.transport.initialized = true
	quic.new_record(&c.transport, 1)^ = {
		used     = true,
		id       = 1,
		recv_fin = true,
	}
	testing.expect(t, !client_application_receive(c) && c.dead)
	testing.expect_value(t, string(c.reason_buf[:c.reason_len]), "server bidirectional stream")
	qpack_transport_destroy(&c.qpack)
	free(c)

	c = new(Client)
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}) == nil)
	stream := client_stream(c, 3)
	assert(stream != nil)
	stream.n = copy(stream.buf[:], []u8{u8(STREAM_PUSH), 0x00})
	testing.expect(t, !client_application_uni(c, stream) && c.dead)
	testing.expect_value(t, string(c.reason_buf[:c.reason_len]), "push without grant")
	qpack_transport_destroy(&c.qpack)
	free(c)
}

@(test)
h3_client_critical_stream_closed_with_fin :: proc(t: ^testing.T) {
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
		c := new(Client)
		assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}) == nil)
		stream := &c.streams[0]
		stream^ = {
			used = true,
			id   = 3,
			fin  = true,
		}
		stream.n = copy(stream.buf[:], sample.wire)
		accepted := client_application_uni(c, stream)
		reason := string(c.reason_buf[:c.reason_len])
		testing.expectf(t, accepted != sample.critical && c.dead == sample.critical, "% x: dead %v (%q)", sample.wire, c.dead, reason)

		if sample.critical {
			testing.expectf(t, c.err == .Protocol && reason == "critical stream closed", "% x: %v %q", sample.wire, c.err, reason)
		} else {
			testing.expect(t, stream.discard && stream.parsed == stream.n)
		}

		qpack_transport_destroy(&c.qpack)
		free(c)
	}
}

Qpack_Cancel_Probe :: struct {
	released, dropped, handled: int,
	reason:                     Release_Reason,
}
qpack_cancel_probe_release :: proc(data: rawptr, r: ^Server_Request) {
	probe := cast(^Qpack_Cancel_Probe)data

	if r.id == 0 {
		probe.released += 1
		probe.reason = r.release_reason
	}
}
qpack_cancel_probe_drop :: proc(data: rawptr) {
	probe := cast(^Qpack_Cancel_Probe)data
	probe.dropped += 1
}
qpack_cancel_probe_handler :: proc(data: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	probe := cast(^Qpack_Cancel_Probe)data
	probe.handled += 1
	response^ = {
		status = .OK,
		body   = transmute([]u8)string("unrelated request survives"),
	}

	return .Ready
}

out_fill :: proc(q: ^Qpack_Transport, out: ^Out_Stream) {
	assert(out_grow(q, out))
	out.n = OUT_MOST
}

@(test)
qpack_cancel_feedback_backpressure_releases_application_and_preserves_other_requests :: proc(t: ^testing.T) {
	server := live_alone()
	defer free(server)
	defer live_slots_free(server)
	assert(qpack_transport_init(&server.qpack, &server.enc, &server.dec, {}) == nil)
	defer qpack_transport_destroy(&server.qpack)
	probe: Qpack_Cancel_Probe
	server.on_request = qpack_cancel_probe_handler
	server.on_request_user = &probe
	server.on_request_release = qpack_cancel_probe_release
	server.transport.initialized = true
	quic.new_record(&server.transport, 0)^ = {
		used       = true,
		id         = 0,
		recv_reset = true,
	}

	cancelled := live_in_stream(server, 0)
	live_slot_fill(cancelled, {
		opened = true,
		dispatched = true,
		request = {id = 0},
		response = {stream = {data = &probe, drop = qpack_cancel_probe_drop}},
	})

	out_fill(&server.qpack, &server.decoder)
	defer out_release(&server.qpack, &server.decoder)
	live_receive_application(server)
	testing.expect(t, !server.dead && cancelled.cancel_pending && cancelled.released)
	testing.expect_value(t, probe.released, 1)
	testing.expect_value(t, probe.dropped, 1)
	testing.expect_value(t, probe.reason, Release_Reason.Peer_Reset)
	live_receive_application(server)
	testing.expect_value(t, probe.released, 1)
	testing.expect_value(t, probe.dropped, 1)
	unrelated := live_in_stream(server, 4)
	live_slot_fill(unrelated, {
		opened = true,
		dispatched = true,
		request = {id = 4, method = "GET", target = "/unrelated", deadline = time.time_add(time.now(), time.Second)},
		deadline_us = transport_now_us() + duration_us(time.Second),
	})

	testing.expect(t, live_prepare_response(server, unrelated))
	testing.expect(t, unrelated.ready && !server.dead)
	testing.expect_value(t, string(unrelated.response.body), "unrelated request survives")
	testing.expect_value(t, probe.handled, 1)
	live_release(server, unrelated, .Connection)
	server.conn.user = server
	listener: Server
	listener.peers = []^quic.Server_Conn{&server.conn}

	server.decoder.sent = server.decoder.n
	testing.expect(t, listener_pending(&listener))
	testing.expect(t, live_cancel_request(server, cancelled, .Peer_Reset))
	testing.expect(t, !server.dead && !cancelled.cancel_pending)
	testing.expect_value(t, server.qpack.stats.cancellations, 1)
	testing.expect_value(t, probe.released, 1)
	testing.expect_value(t, probe.dropped, 1)
	testing.expect(t, listener_pending(&listener), "queued feedback was omitted from drain ownership")
	server.decoder.sent = server.decoder.n
	testing.expect(t, !listener_pending(&listener))
}

Probe_Calls :: struct {
	calls: int,
}

probe_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	(^Probe_Calls)(user).calls += 1
	response.status = .OK
	return .Ready
}

@(test)
probe_rejected_stream_is_adopted_later :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	p := new(Pair)
	defer free(p)
	p.flight = build_flight(t)
	defer free_flight(p.flight)
	p.client = new(quic.Connection)
	defer free(p.client)
	p.server = &s.transport
	local := [?]u8{1, 2, 3, 4, 5, 6, 7, 8}
	peer := [?]u8{8, 7, 6, 5, 4, 3, 2, 1}
	assert(quic.connection_init(p.client, {role = quic.Role.Client, local_cid = local[:], peer_cid = peer[:], material = material_of(p.flight), limits = wide_limits(), max_datagram = 1200}) == .None)
	assert(quic.connection_init(p.server, {role = quic.Role.Server, local_cid = peer[:], peer_cid = local[:], material = material_of(p.flight), limits = wide_limits(), max_datagram = 1200}) == .None)
	defer quic.connection_destroy(p.client)
	defer quic.connection_destroy(p.server)
	_ = quic.refuse_zero_rtt(p.client)
	_ = quic.refuse_zero_rtt(p.server)
	p.slots = make([]sim.Packet_Slot, 64)
	p.payloads = make([]u8, 64 * 1200)
	p.timers = make([]sim.Timer_Slot, 16)
	defer delete(p.slots)
	defer delete(p.payloads)
	defer delete(p.timers)
	assert(sim.init(&p.link, p.slots, p.payloads, 1200, p.timers) == .None)
	defer sim.destroy(&p.link)
	pair_settle(t, p)
	testing.expect(t, quic.established(p.server))

	s.adopted = true
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	calls: Probe_Calls
	s.on_request = probe_handler
	s.on_request_user = &calls

	records := record_test_pool(1)
	defer record_test_pool_destroy(&records)
	s.config.record_pool = &records.pool
	taken, empty := budget.block_take(&records.pool)
	assert(empty == nil)
	client: Endpoint
	cee, cde: [8]Entry
	ces, cds: [256]u8
	cer: [4]Section_Ref
	cdb: [1]Blocked_Stream
	assert(open_endpoint(&client, p.client, .Client, cee[:], ces[:], cer[:], cde[:], cds[:], cdb[:]) == nil)
	fields := [?]Field{{":method", "POST", false}, {":scheme", "https", false}, {":path", "/pay", false}, {":authority", "localhost", false}}
	encoded: [STREAM_CAP]u8
	n, err, _ := encode_message(&client, 0, encoded[:], fields[:], nil, .Request)
	assert(err == nil)
	wn, qerr := write_stream(&client, 0, encoded[:n], true)
	assert(qerr == .None && wn == n)
	_, _ = pair_post(p, p.client)
	assert(pair_deliver(p) == .None)

	live_receive_scarce(s)
	testing.expect(t, !s.dead, "a request without a record ended the connection")
	refused := quic.find_buf(&s.transport, 0)
	testing.expect(t, refused != nil && refused.reset && refused.want_stop, "stream 0 was not refused")
	testing.expect_value(t, calls.calls, 0)
	budget.block_give(&records.pool, taken)
	live_receive_application(s)
	testing.expect(t, !s.dead, s.reason)
	testing.expect(t, s.requests.first == nil, "the refused stream was given a record")
	testing.expect_value(t, calls.calls, 0)
}

@(test)
h3_phase_partial_receive_is_released_without_dispatch :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.request.deadline = time.time_add(time.now(), -time.Second)
	slot.deadline_us = transport_now_us() + duration_us(-time.Second)
	slot.phase = .Header
	slot.phase_until = 10
	assert(request_phase_tick_at(s, 10))
	testing.expect(t, slot.released && !s.dead && !s.timeout_closing)
}

@(test)
h3_phase_ready_blocked_response_releases_without_connection_close :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.dispatched = true
	slot.ready = true
	slot.request.deadline = time.time_add(time.now(), -time.Second)
	slot.deadline_us = transport_now_us() + duration_us(-time.Second)
	slot.phase = .Response
	slot.phase_until = 10
	assert(request_phase_tick_at(s, 10))
	testing.expect(t, slot.released && !s.dead && !s.timeout_closing)
}

phase_test_policy :: proc() -> Request_Phase_Policy {
	return {
		enabled = true,
		header = 10 * time.Millisecond,
		body = 20 * time.Millisecond,
		large_body = 30 * time.Millisecond,
		response = 40 * time.Millisecond,
		connect_accept = 50 * time.Millisecond,
		connect_close = 60 * time.Millisecond,
		large_body_threshold = 4096,
	}
}

phase_test_open :: proc(s: ^Live, now: i64) -> ^In_Stream {
	quic.new_record(&s.transport, 0)^ = {
		used = true,
		id   = 0,
	}

	s.transport.opened[0] = 1
	live_requests_open(s, now)

	return live_slot_find(s, 0)
}

@(test)
h3_phase_policy_requires_explicit_bounded_values_and_legacy_is_unset :: proc(t: ^testing.T) {
	policy := phase_test_policy()
	testing.expect(t, request_phases_valid(policy) && request_phases_valid({}))
	policy.body = 0
	testing.expect(t, !request_phases_valid(policy))
	policy.body = -1
	testing.expect(t, !request_phases_valid(policy))
	policy.body = 25 * time.Hour
	testing.expect(t, !request_phases_valid(policy))
	policy = phase_test_policy()
	policy.large_body_threshold = -1
	testing.expect(t, !request_phases_valid(policy))
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	_ = quic.new_record(&s.transport, 0)
	slot := live_in_stream(s, 0)
	assert(request_phase_tick_at(s, max(i64)))
	testing.expect(t, !slot.released && slot.phase == .None)
}

@(test)
h3_phase_deadline_waits_while_the_socket_holds_input :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := phase_test_open(s, 100)
	testing.expect(t, slot.phase == .Header && slot.phase_until == 110)
	s.phase_hold = true
	assert(request_phase_tick_at(s, 500))
	testing.expect(t, !slot.released && slot.phase == .Header)
	s.phase_hold = false
	assert(request_phase_tick_at(s, 500))
	testing.expect(t, slot.released && !s.dead)
}

@(test)
h3_phase_sparse_header_observation_is_not_readability_and_does_not_refresh :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := phase_test_open(s, 100)
	testing.expect(t, slot.phase == .Header && slot.phase_until == 110 && slot.handler_until == 0)
	request_phase_handler_start(s, slot, 30 * time.Second, 105)
	testing.expect(t, slot.phase_until == 110 && slot.handler_until == 30105)
	assert(request_phase_tick_at(s, 109))
	testing.expect(t, !slot.released && slot.phase_until == 110)
	assert(request_phase_tick_at(s, 110))
	testing.expect(t, slot.released && !s.dead)
	assert(request_phase_tick_at(s, 1000))
	testing.expect(t, slot.released)
}

@(test)
h3_phase_body_size_selection_and_progress_do_not_renew_budget :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)

	slots: [3]^In_Stream

	for length, i in ([]string{"4096", "4097", ""}) {
		slot := live_in_stream(s, u64(i * 4))
		slots[i] = slot
		slot.phase = .Header
		headers := [1]Field{{"content-length", length, false}}

		if length != "" {
			slot.request.headers = headers[:]
		}

		assert(request_phase_headers(s, slot, 100))
		expected := i64(130) if i == 1 else 120
		testing.expect_value(t, slot.phase_until, expected)
		slot.contig = 1
		assert(request_phase_tick_at(s, 119))
		testing.expect_value(t, slot.phase_until, expected)
	}

	assert(request_phase_tick_at(s, 120))
	testing.expect(t, slots[0].released && !slots[1].released && slots[2].released)
}

@(test)
h3_phase_expiry_releases_once_while_healthy_handler_continues :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	probe: Qpack_Cancel_Probe
	s.on_request_user = &probe
	s.on_request_release = qpack_cancel_probe_release
	s.on_request = qpack_cancel_probe_handler
	expired := live_in_stream(s, 0)
	expired.dispatched = true
	expired.phase = .Response
	expired.phase_until = 100
	expired.response.stream = {
		data = &probe,
		drop = qpack_cancel_probe_drop,
	}

	healthy := live_in_stream(s, 4)
	healthy.dispatched = true
	healthy.phase = .Handler
	healthy.phase_until = transport_now() + 10000
	assert(request_phase_tick_at(s, 100))
	assert(live_prepare_response(s, healthy))
	assert(request_phase_tick_at(s, 101))
	testing.expect_value(t, probe.reason, Release_Reason.Deadline)
	live_release(s, expired, .Connection)
	testing.expect(
		t,
		probe.released == 1 &&
		probe.dropped == 1 &&
		probe.handled == 1 &&
		healthy.ready &&
		!healthy.released &&
		!s.timeout_closing &&
		!s.dead,
	)
	live_release(s, healthy, .Connection)
}

@(test)
h3_phase_connect_tunnel_has_no_ordinary_lifetime_and_close_is_finite :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	slot.extended = true
	request_phase_begin(s, slot, .Connect_Accept, 50 * time.Millisecond, 100)
	assert(request_phase_tick_at(s, 149))
	testing.expect(t, !slot.released)
	slot.phase = .Tunnel
	slot.phase_until = 0
	assert(request_phase_tick_at(s, 1000000))
	testing.expect(t, !slot.released)
	request_phase_begin(s, slot, .Connect_Closing, 60 * time.Millisecond, 1000000)
	assert(request_phase_tick_at(s, 1000059))
	testing.expect(t, !slot.released)
	assert(request_phase_tick_at(s, 1000060))
	testing.expect(t, slot.released && !s.dead)
}

@(test)
h3_phase_parser_waits_for_complete_headers_then_arms_body_until_fin :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	s.config.request_phases.header = time.Second
	observed := transport_now() - 50
	slot := phase_test_open(s, observed)
	header_until := slot.phase_until
	testing.expect(t, slot.handler_until == 0 && header_until == observed + 1000)
	fields := []Field {
		{":method", "POST", false},
		{":scheme", "https", false},
		{":authority", "fixture.invalid", false},
		{":path", "/", false},
		{"content-length", "0", false},
	}

	block: [512]u8
	bn, e, _ := headers_encode(&s.enc, 0, block[:], fields, .Request)
	assert(e == nil)
	assert(live_request_buffer(s, slot))
	defer live_slot_free(s, slot)
	n, fe := frame_encode(slot.buf[:], FRAME_HEADERS, block[:bn])
	assert(fe == nil)
	slot.contig = n - 1
	parse_before := transport_now()
	assert(live_request_frames(s, slot))
	parse_after := transport_now()
	testing.expect(t, slot.phase == .Header && !slot.dispatched && slot.phase_until == header_until)
	testing.expect(
		t,
		slot.handler_until >= parse_before + 30000 &&
		slot.handler_until <= parse_after + 30000 &&
		slot.handler_until > observed + 30000,
	)
	slot.contig = n
	assert(live_request_frames(s, slot))
	testing.expect(t, slot.phase == .Body && slot.dispatched && slot.phase_until == slot.handler_until)
	s.transport.initialized = true
	waited_from := transport_now()
	_, status := request_body_read(&slot.request, nil)
	body_ms := i64(s.config.request_phases.body / time.Millisecond)
	body_until := slot.phase_until
	testing.expect(t, status == .Pending && slot.phase == .Body)
	testing.expect(t, body_until >= parse_after + body_ms && body_until <= transport_now() + body_ms)
	testing.expect(t, body_until <= waited_from + body_ms + 1)
	slot.fin = true
	_, status = request_body_read(&slot.request, nil)
	testing.expect(
		t,
		status == .Done &&
		slot.phase == .Handler &&
		slot.phase_until == slot.handler_until &&
		body_until != slot.phase_until,
	)
	slot.phase = .Response
	slot.phase_until = 12345
	_, status = request_body_read(&slot.request, nil)
	testing.expect(t, status == .Done && slot.phase == .Response && slot.phase_until == 12345)
	live_release(s, slot, .Connection)
}

@(test)
h3_phase_qpack_feedback_backpressure_cannot_retain_application_ownership :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := phase_test_open(s, 100)
	slot.qpack_waiting = true
	out_fill(&s.qpack, &s.decoder)
	defer out_release(&s.qpack, &s.decoder)
	assert(request_phase_tick_at(s, 110))
	testing.expect(t, slot.released && slot.cancel_pending && !s.dead)
	s.decoder.sent = s.decoder.n
	assert(live_cancel_request(s, slot, .Peer_Reset))
	assert(request_phase_tick_at(s, 111))
	testing.expect(t, !slot.cancel_pending && s.qpack.stats.cancellations == 1)
}

@(test)
h3_phase_disabled_resets_only_the_pending_request_at_its_deadline :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	late := live_in_stream(s, 0)
	late.dispatched = true
	late.request.deadline = time.time_add(time.now(), -time.Second)
	late.deadline_us = transport_now_us() + duration_us(-time.Second)
	other := live_in_stream(s, 4)
	other.dispatched = true
	other.request.deadline = time.time_add(time.now(), time.Hour)
	other.deadline_us = transport_now_us() + duration_us(time.Hour)
	testing.expect(t, live_prepare_response(s, late), "the connection goes on")
	testing.expect(t, late.released && late.discard, "the late request is released")
	testing.expect(t, !s.timeout_closing && !s.draining && !s.dead, "no connection close")
	testing.expect(t, live_prepare_response(s, other) && !other.released, "the other request is untouched")
	live_release(s, other, .Connection)
}

@(test)
h3_phase_native_exact_credit_blocks_headers_body_and_connect_but_not_empty_fin :: proc(t: ^testing.T) {
	p := open_pair(t)
	defer close_pair(p)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	original := p.server
	p.server = &s.transport
	defer {
		p.server = original
	}

	assert(
		quic.connection_init(
			&s.transport,
			{
				role = .Server,
				local_cid = []u8{8, 7, 6, 5, 4, 3, 2, 1},
				peer_cid = []u8{1, 2, 3, 4, 5, 6, 7, 8},
				material = material_of(p.flight),
				limits = wide_limits(),
				max_datagram = 1200,
			},
		) ==
		.None,
	)
	defer quic.connection_destroy(&s.transport)
	pair_settle(t, p)

	for id in ([]u64{0, 4, 8, 12, 16, 20}) {
		n, e := quic.write(p.client, id, []u8{1}, true)
		assert(n == 1 && e == .None)
	}

	pair_settle(t, p)
	s.transport.directional_limits = true
	s.transport.peer_bidi_local = 0
	s.config.request_phases = phase_test_policy()
	s.adopted = true
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)

	for id, i in ([]u64{0, 4}) {
		slot := live_in_stream(s, id)
		slot.ready = true
		slot.dispatched = true
		slot.phase = .Response
		slot.phase_until = 100

		if i == 0 {
			assert(live_response_room(s, slot, 1))
			slot.response_n = 1
		} else {
			slot.response.body = []u8{1}
		}

		live_write_response(s, slot)
		testing.expect(t, !s.dead && !slot.released && !slot.sent && slot.response_at == 0)
	}

	endpoint := Connect_Stream {
		transport = &s.transport,
		id        = 8,
		output_n  = 1,
	}

	testing.expect(t, connect_flush(&endpoint) && !endpoint.failed && endpoint.output_at == 0)
	fin := live_in_stream(s, 12)
	fin.ready = true
	fin.phase = .Response
	fin.phase_until = 100
	live_write_response(s, fin)
	testing.expect(t, fin.released && fin.sent && fin.request.completed && !s.dead)

	if !request_phase_tick_at(s, 100) {
		testing.expect(t, false, "stream-only expiration failed")
		return
	}

	testing.expect(t, live_in_stream(s, 0).released && live_in_stream(s, 4).released && !s.dead && !s.timeout_closing)
	s.config.request_phases = {}
	legacy := live_in_stream(s, 16)
	live_slot_fill(legacy, { ready = true })
	assert(live_response_room(s, legacy, 1))
	legacy.response_n = 1

	live_write_response(s, legacy)
	assert(request_phase_tick_at(s, max(i64)))
	testing.expect(t, !s.dead && !legacy.released && legacy.phase == .None)

	for record in 0 ..< quic.buf_slots(&s.transport) {
		buffer := quic.buf_at(&s.transport, record)
		if buffer.id == 16 || buffer.id == 8 {
			buffer.send_limit = 16
		}
	}

	live_write_response(s, legacy)
	testing.expect(t, legacy.released && legacy.request.completed && !s.dead)
	testing.expect(t, connect_flush(&endpoint) && !endpoint.failed && endpoint.output_n == 0)
	testing.expect(
		t,
		stream_write_wait(.Capacity) &&
		stream_write_wait(.Flow_Control) &&
		!stream_write_wait(.Protocol) &&
		!stream_write_wait(.Failed),
	)
	s.config.request_phases = phase_test_policy()
	closing := live_in_stream(s, 20)
	live_slot_fill(closing, { ready = true, extended = true, phase = .Connect_Accept })

	closing.connect = new(Connect_Stream)
	defer live_slot_free(s, closing)
	closing.connect.transport = &s.transport
	closing.connect.id = 20
	closing.request.connect = closing.connect
	closing.response.duplex.resume = proc(_: rawptr, _: ^Connect_Stream) -> Duplex_Status {return .Done}
	live_write_response(s, closing)
	testing.expect(t, closing.phase == .Connect_Closing && closing.connect.app_done && !closing.released)
	end := closing.phase_until
	assert(request_phase_tick_at(s, end - 1))
	testing.expect(t, !closing.released)
	assert(request_phase_tick_at(s, end))
	testing.expect(t, closing.released && !s.dead && !s.timeout_closing)
}

@(test)
h3_phase_transport_blocked_qpack_feedback_retires_once_and_sibling_completes :: proc(t: ^testing.T) {
	p := open_pair(t)
	defer close_pair(p)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	original := p.server
	p.server = &s.transport
	defer {
		p.server = original
	}

	assert(
		quic.connection_init(
			&s.transport,
			{
				role = .Server,
				local_cid = []u8{8, 7, 6, 5, 4, 3, 2, 1},
				peer_cid = []u8{1, 2, 3, 4, 5, 6, 7, 8},
				material = material_of(p.flight),
				limits = wide_limits(),
				max_datagram = 1200,
			},
		) ==
		.None,
	)
	defer quic.connection_destroy(&s.transport); pair_settle(t, p)

	for id in ([]u64{0, 4, 8}) {
		n, e := quic.write(p.client, id, []u8{1}, true)
		assert(n == 1 && e == .None)
	}

	pair_settle(t, p)
	s.adopted = true
	s.transport.directional_limits = true
	s.transport.peer_uni = 0
	s.transport.peer_uni_streams = 32
	s.transport.peer_bidi_local = 4096
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	probe: Qpack_Cancel_Probe
	s.on_request_user = &probe
	s.on_request_release = qpack_cancel_probe_release
	s.on_request = qpack_cancel_probe_handler
	cancelled := live_in_stream(s, 0)
	cancelled.dispatched = true
	cancelled.phase = .Response
	cancelled.phase_until = 100
	cancelled.response.stream = {
		data = &probe,
		drop = qpack_cancel_probe_drop,
	}

	healthy := live_in_stream(s, 4)
	healthy.dispatched = true
	healthy.request.id = 4
	healthy.phase = .Handler
	healthy.phase_until = transport_now() + 10000
	s.decoder.id = 3
	out_fill(&s.qpack, &s.decoder)
	defer out_release(&s.qpack, &s.decoder)
	assert(request_phase_tick_at(s, 100))
	testing.expect(t, cancelled.released && cancelled.cancel_pending && probe.dropped == 1 && probe.released == 1)
	live_write_out(s, &s.decoder)
	testing.expect(t, !s.dead && s.decoder.sent == 0)

	if s.dead {
		return
	}

	assert(live_prepare_response(s, healthy))
	live_write_response(s, healthy)
	testing.expect(t, healthy.request.completed && healthy.released && !s.dead && cancelled.cancel_pending)
	s.transport.peer_uni = 17
	live_write_out(s, &s.decoder)
	testing.expect(t, s.decoder.sent > 0 && s.decoder.sent <= 17 && !s.dead)
	assert(live_cancel_request(s, cancelled, .Peer_Reset))
	assert(request_phase_tick_at(s, 101))
	testing.expect(
		t,
		!cancelled.cancel_pending && probe.dropped == 1 && probe.released == 1 && s.qpack.stats.cancellations == 1,
	)
	producer := live_in_stream(s, 8)
	producer.ready = true
	producer.dispatched = true
	producer.phase = .Response
	producer.phase_until = transport_now() + 10000
	producer.response.stream = {
		data = &probe,
		drop = qpack_cancel_probe_drop,
		next = proc(_: rawptr, _: []u8) -> (int, Stream_Status) {return 0, .Failed},
	}

	live_write_response(s, producer)
	testing.expect(t, producer.released && !s.dead && probe.dropped == 2)
	reset_seen := false

	for record in 0 ..< quic.buf_slots(&s.transport) {
		buffer := quic.buf_at(&s.transport, record)^
		if buffer.used && buffer.id == 8 {
			reset_seen =
				buffer.reset &&
				buffer.want_stop &&
				buffer.reset_error == u64(Error_Code.H3_Internal_Error) &&
				buffer.stop_error == u64(Error_Code.H3_Internal_Error)
		}
	}

	testing.expect(t, reset_seen)
	live_release(s, producer, .Connection)
	testing.expect_value(t, probe.dropped, 2)
	s.transport.phase = .Failed
	live_write_out(s, &s.decoder)
	testing.expect(t, s.dead)
}

@(test)
h3_phase_explicit_response_budget_is_finite_total_and_invalid_releases_once :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	s.config.request_phases.response = 10 * time.Second
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	probe: Qpack_Cancel_Probe
	s.on_request_user = &probe
	s.on_request_release = qpack_cancel_probe_release
	s.on_request = proc(data: rawptr, r: ^Server_Request, out: ^Server_Response) -> Response_Status {
		budget := 60 * time.Second

		if r.id == 4 {
			budget = 0
		}; if r.id == 8 {
			budget = -1
		}; if r.id == 12 {
			budget = 25 * time.Hour
		}

		out^ = {
			status = .OK,
			response_timeout = budget,
			stream = {data = data, drop = qpack_cancel_probe_drop},
		}

		return .Ready
	}

	before := transport_now()

	for id in ([]u64{0, 4, 8, 12}) {
		slot := live_in_stream(s, id)
		slot.dispatched = true
		slot.request.id = id
		slot.phase = .Handler
		slot.phase_until = before + 100000
		assert(live_prepare_response(s, slot))
	}

	explicit := live_in_stream(s, 0)
	ordinary := live_in_stream(s, 4)
	testing.expect(t, explicit.phase == .Response && explicit.phase_until >= before + 60000)
	testing.expect(
		t,
		ordinary.phase == .Response && ordinary.phase_until >= before + 10000 && ordinary.phase_until < before + 11000,
	)
	testing.expect(t, live_in_stream(s, 8).released && live_in_stream(s, 12).released && !s.dead)
	testing.expect_value(t, probe.dropped, 2)
	assert(request_phase_tick_at(s, before + 11000))
	testing.expect(t, !explicit.released && ordinary.released)
	end := explicit.phase_until
	assert(request_phase_tick_at(s, end))
	assert(request_phase_tick_at(s, end + 1))
	live_release(s, explicit, .Connection)
	testing.expect(t, explicit.released && probe.released == 1 && !s.dead && !s.timeout_closing)
	testing.expect_value(t, probe.dropped, 4)
	s.config.request_phases = {}
	legacy := live_in_stream(s, 16)
	legacy.dispatched = true
	legacy.request.id = 16
	legacy.request.deadline = time.time_add(time.now(), 30 * time.Second)
	legacy.deadline_us = transport_now_us() + duration_us(30 * time.Second)
	assert(live_prepare_response(s, legacy))
	assert(request_phase_tick_at(s, max(i64)))
	testing.expect(t, !legacy.released && legacy.phase == .None)
	live_release(s, legacy, .Connection)
}

producer_failure_case :: proc(t: ^testing.T, phases: bool) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)

	if phases {
		s.config.request_phases = phase_test_policy()
	}

	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	probe: Qpack_Cancel_Probe
	s.on_request_user = &probe
	s.on_request_release = qpack_cancel_probe_release
	s.on_request = qpack_cancel_probe_handler
	failed := live_in_stream(s, 0)
	failed.dispatched = true
	failed.ready = true
	failed.phase = .Response
	failed.phase_until = transport_now() + 1
	failed.response.stream = {
		data = &probe,
		drop = qpack_cancel_probe_drop,
		next = proc(_: rawptr, _: []u8) -> (int, Stream_Status) {return 0, .Failed},
	}

	defer live_release(s, failed, .Connection)
	live_write_response(s, failed)
	testing.expect(t, failed.released && !s.dead && !s.timeout_closing && probe.dropped == 1 && probe.released == 1)
	testing.expect_value(t, probe.reason, Release_Reason.Handler)

	if s.dead {
		return
	}

	healthy := live_in_stream(s, 4)
	healthy.dispatched = true
	healthy.request.id = 4
	healthy.phase = .Handler
	healthy.phase_until = transport_now() + 10000
	healthy.request.deadline = time.time_add(time.now(), 10 * time.Second)
	healthy.deadline_us = transport_now_us() + duration_us(10 * time.Second)
	assert(live_prepare_response(s, healthy))
	testing.expect(t, healthy.ready && !healthy.released)
	live_release(s, failed, .Connection)
	testing.expect(t, probe.dropped == 1 && probe.released == 1)
	live_release(s, healthy, .Connection)
}

@(test)
h3_response_producer_failure_is_stream_local_with_both_phase_policies :: proc(t: ^testing.T) {
	producer_failure_case(t, false)
	producer_failure_case(t, true)
}

handler_failure_case :: proc(t: ^testing.T, phases: bool) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)

	if phases {
		s.config.request_phases = phase_test_policy()
	}

	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	probe: Qpack_Cancel_Probe
	s.on_request_user = &probe
	s.on_request_release = qpack_cancel_probe_release
	s.on_request = proc(data: rawptr, r: ^Server_Request, out: ^Server_Response) -> Response_Status {
		if r.id == 0 {
			out.stream = {
				data = data,
				drop = qpack_cancel_probe_drop,
			}

			return .Failed
		}

		out^ = {
			status = .OK,
			body   = transmute([]u8)string("healthy"),
		}

		return .Ready
	}

	failed := live_in_stream(s, 0)
	failed.dispatched = true
	failed.phase = .Handler
	failed.phase_until = transport_now() + 10000
	failed.request.deadline = time.time_add(time.now(), 10 * time.Second)
	failed.deadline_us = transport_now_us() + duration_us(10 * time.Second)
	defer live_release(s, failed, .Connection)
	alive := live_prepare_response(s, failed)
	testing.expect(
		t,
		alive && failed.released && !s.dead && !s.timeout_closing && probe.released == 1 && probe.dropped == 1,
	)

	if s.dead {
		return
	}

	healthy := live_in_stream(s, 4)
	healthy.dispatched = true
	healthy.request.id = 4
	healthy.phase = .Handler
	healthy.phase_until = transport_now() + 10000
	healthy.request.deadline = time.time_add(time.now(), 10 * time.Second)
	healthy.deadline_us = transport_now_us() + duration_us(10 * time.Second)
	assert(live_prepare_response(s, healthy))
	testing.expect(t, healthy.ready && !s.dead)
	live_release(s, failed, .Connection)
	live_release(s, healthy, .Connection)
	testing.expect(t, probe.dropped == 1 && probe.released == 1)
}

@(test)
h3_handler_failed_is_stream_local_with_both_phase_policies :: proc(t: ^testing.T) {
	handler_failure_case(t, false)
	handler_failure_case(t, true)
}

Late_Upload_Probe :: struct {
	calls, released: int,
}

@(test)
h3_phase_handler_budget_starts_when_the_request_is_complete :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	probe: Late_Upload_Probe
	s.on_request_user = &probe
	s.on_request = proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
		(cast(^Late_Upload_Probe)user).calls += 1
		return .Pending
	}
	s.on_request_release = proc(user: rawptr, r: ^Server_Request) {
		(cast(^Late_Upload_Probe)user).released += 1
	}
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.request.method = "POST"
	slot.request.target = "/"
	now := transport_now()
	slot.handler_until = now - 10000
	slot.phase = .Body
	slot.phase_until = now + 60000
	slot.fin = true
	live_body_begin(s, slot, -1)
	testing.expect(t, slot.dispatched && slot.phase == .Handler && slot.phase_until >= now + 30000)
	assert(live_prepare_response(s, slot))
	testing.expect(t, !slot.released && !s.dead)
	testing.expect_value(t, probe.calls, 1)
	testing.expect_value(t, probe.released, 0)
	live_release(s, slot, .Connection)
}

fault_many: [64]Field
fault_large: [7001]u8
fault_one: [3][1]Field

fault_handler :: proc(data: rawptr, r: ^Server_Request, out: ^Server_Response) -> Response_Status {
	out^ = {
		status = .OK,
	}

	switch r.id {
	case 0:
		out.status = http.HTTP_Status(99)
	case 4:
		out.status = http.HTTP_Status(600)
	case 8:
		out.headers = fault_many[:]
	case 12:
		out.headers = fault_one[0][:]
	case 16:
		out.headers = fault_one[1][:]
	case 20:
		out.headers = fault_one[2][:]
	}

	return .Ready
}

@(test)
h3_invalid_response_fails_only_its_stream :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)

	for &field in fault_many {
		field = {"x-many", "1", false}
	}

	for &octet in fault_large {
		octet = 'a'
	}

	fault_one[0][0] = {"x-bad", "line\nbreak", false}
	fault_one[1][0] = {"Upper", "case", false}
	fault_one[2][0] = {"x-large", string(fault_large[:]), false}
	released := 0
	s.on_request_user = &released
	s.on_request_release = proc(data: rawptr, _: ^Server_Request) {
		(cast(^int)data)^ += 1
	}
	s.on_request = fault_handler

	for id in ([]u64{0, 4, 8, 12, 16, 20, 24}) {
		slot := live_in_stream(s, id)
		slot.dispatched = true
		slot.request.id = id
		slot.request.deadline = time.time_add(time.now(), 30 * time.Second)
		slot.deadline_us = transport_now_us() + duration_us(30 * time.Second)
		testing.expectf(t, live_prepare_response(s, slot), "stream %d ended the connection", id)

		if id == 24 {
			testing.expect(t, slot.ready && !slot.released && slot.response_n > 0)
		} else {
			testing.expectf(t, slot.released && !slot.ready && slot.discard, "stream %d was not failed", id)
		}
	}

	testing.expect(t, !s.dead && s.reason == "")
	testing.expect_value(t, released, 6)
	live_release(s, live_in_stream(s, 24), .Connection)
	testing.expect_value(t, released, 7)
}

@(test)
h3_unfinished_request_is_cancelled_at_its_deadline :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	now := time.now()

	stalled := live_in_stream(s, 0)
	stalled.opened = true
	stalled.request.deadline = time.time_add(now, -time.Second)
	stalled.deadline_us = transport_now_us() + duration_us(-time.Second)

	waiting := live_in_stream(s, 4)
	waiting.opened = true
	waiting.request.deadline = time.time_add(now, 30 * time.Second)
	waiting.deadline_us = transport_now_us() + duration_us(30 * time.Second)

	for id in ([]u64{0, 4}) {
		testing.expect(t, live_prepare_response(s, live_in_stream(s, id)))
	}

	testing.expect(t, stalled.released && stalled.discard)
	testing.expect(t, !waiting.released && !waiting.discard)
	testing.expect(t, !s.dead && !s.timeout_closing)
	testing.expect_value(t, s.qpack.stats.cancellations, 1)

	phased := live_alone()
	defer free(phased)
	defer live_slots_free(phased)
	phased.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&phased.qpack, &phased.enc, &phased.dec, {}) == nil)
	defer qpack_transport_destroy(&phased.qpack)
	slot := live_in_stream(phased, 0)
	slot.opened = true
	slot.request.deadline = time.time_add(now, -time.Second)
	slot.deadline_us = transport_now_us() + duration_us(-time.Second)
	testing.expect(t, live_prepare_response(phased, slot) && !slot.released)
}

@(test)
h3_server_tunnel_truncated_in_a_frame_header_is_a_frame_error :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.dispatched = true
	slot.extended = true
	tunnel := new(Connect_Stream)
	tunnel.transport = &s.transport
	tunnel.accepted = true
	slot.connect = tunnel
	assert(live_request_buffer(s, slot))
	slot.buf[0] = 0x00
	slot.contig = 1
	slot.fin = true
	testing.expect(t, !live_request_frames(s, slot) && s.dead)

	s.dead = false
	slot.buf[0], slot.buf[1] = 0x00, 0x40
	slot.buf[2] = 100
	slot.contig = 3 + 50
	slot.parsed = 0
	slot.fin = false
	tunnel.frame_remaining = 0
	testing.expect(t, live_request_frames(s, slot) && !s.dead && slot.parsed == slot.contig)
	slot.fin = true
	testing.expect(t, !live_request_frames(s, slot) && s.dead)
	live_release(s, slot, .Connection)
	live_slot_free(s, slot)
}

@(test)
h3_server_tunnel_resumes_after_input_backpressure :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.extended = true
	slot.dispatched = true
	slot.request.method = "CONNECT"
	slot.request.protocol = "websocket"
	slot.connect = new(Connect_Stream)
	slot.connect.transport = &s.transport
	slot.request.connect = slot.connect
	assert(live_request_buffer(s, slot))
	tunnel_state_input(s, slot, 8292)
	testing.expect(t, slot.connect_backpressure && slot.parsed < slot.contig)
	sink: [CONNECT_BUFFER]u8

	for slot.connect.input_n > 0 {
		_, _ = connect_read(slot.connect, sink[:])
	}

	live_send_application(s)
	testing.expect(t, !slot.connect_backpressure)
	testing.expect_value(t, slot.parsed, slot.contig)
	testing.expect_value(t, slot.connect.input_n, 100)
	live_release(s, slot, .Connection)
	live_slot_free(s, slot)
}

@(test)
h3_late_reset_of_retired_response_does_not_fail_next_exchange :: proc(t: ^testing.T) {
	client := new(Client)
	defer free(client)
	assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
	defer qpack_transport_destroy(&client.qpack)
	client.transport.initialized = true
	quic.new_record(&client.transport, 0)^ = {
		used       = true,
		id         = 0,
		recv_reset = true,
	}

	client.want_id = 4
	client.next_bidi = 8
	testing.expect(t, client_application_receive(client))
	testing.expect_value(t, client.err, .None)
	testing.expect(t, !client.response_ready && !client.dead)
}

tunnel_state_slot :: proc(s: ^Live) -> ^In_Stream {
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.extended = true
	slot.dispatched = true
	tunnel := new(Connect_Stream)
	tunnel.transport = &s.transport
	tunnel.accepted = true
	slot.connect = tunnel
	slot.request.connect = tunnel
	assert(live_request_buffer(s, slot))
	return slot
}

tunnel_state_input :: proc(s: ^Live, slot: ^In_Stream, length: int) {
	wire := make([]u8, 8 + length)
	defer delete(wire)
	header, encoded := frame_header_encode(wire, FRAME_DATA, u64(length))
	assert(encoded == nil)

	for at := 0; at < header + length; {
		at += bench_octets(s, slot, wire[at:header + length])
		assert(live_request_frames(s, slot))
	}
}

Tunnel_State_Half :: struct {
	read, drops, resumes: int,
	end:                  bool,
}

@(test)
h3_server_tunnel_stays_open_until_the_handler_is_done :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	slot := tunnel_state_slot(s)
	state: Tunnel_State_Half
	slot.ready = true
	slot.response.status = .OK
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
	slot.connect.local_fin = true
	slot.connect.fin_sent = true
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
	live_release(s, slot, .Connection)
	live_slot_free(s, slot)
}

@(test)
h3_server_tunnel_reaches_the_peers_end_after_the_handler_is_done :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	slot := tunnel_state_slot(s)
	slot.connect.app_done = true
	slot.connect.local_fin = true
	slot.connect.fin_sent = true
	tunnel_state_input(s, slot, 8292)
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
	live_release(s, slot, .Connection)
	live_slot_free(s, slot)
}

W4_Unit :: struct {
	calls, releases: [2]int,
}
w4_unit_handler :: proc(user: rawptr, r: ^Server_Request, _: ^Server_Response) -> Response_Status {
	p := cast(^W4_Unit)user
	p.calls[r.id / 4] += 1
	return .Pending
}
w4_unit_release :: proc(user: rawptr, r: ^Server_Request) {
	p := cast(^W4_Unit)user
	p.releases[r.id / 4] += 1
}

@(test)
w4_release_without_on_request :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	probe: W4_Unit
	s.on_request = w4_unit_handler
	s.on_request_user = &probe
	s.on_request_release = w4_unit_release
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	a := live_in_stream(s, 0)
	a.opened = true
	a.dispatched = true
	a.request.method = "GET"
	a.request.target = "/a"
	a.request.deadline = time.time_add(time.now(), time.Second)
	a.deadline_us = transport_now_us() + duration_us(time.Second)
	live_send_application(s)
	testing.expect_value(t, probe.calls[0], 1)
	b := live_in_stream(s, 4)
	b.opened = true
	b.dispatched = true
	b.unhandled = true
	b.request.id = 4
	b.request.method = "GET"
	b.request.target = "/b"
	b.request.deadline = time.time_add(time.now(), 30 * time.Second)
	b.deadline_us = transport_now_us() + duration_us(30 * time.Second)
	a.request.deadline = time.time_add(time.now(), -time.Second)
	a.deadline_us = transport_now_us() + duration_us(-time.Second)
	live_send_application(s)
	live_close(s)
	testing.expect_value(t, probe.releases[0], 1)
	testing.expectf(t, probe.calls[1] > 0 || probe.releases[1] == 0, "request b: on_request %d, on_request_release %d", probe.calls[1], probe.releases[1])
}

@(test)
h3_request_authority_comes_from_host_without_authority :: proc(t: ^testing.T) {
	Case :: struct {
		fields:    []Field,
		authority: string,
	}

	for sample in ([]Case {
			{{{":method", "GET", false}, {":scheme", "https", false}, {":path", "/", false}, {"host", "example.org", false}}, "example.org"},
			{{{":method", "GET", false}, {":scheme", "https", false}, {":authority", "example.org:443", false}, {":path", "/", false}, {"host", "example.org", false}}, "example.org:443"},
			{{{":method", "GET", false}, {":scheme", "https", false}, {":authority", "example.com", false}, {":path", "/", false}}, "example.com"},
		}) {
		s := live_alone()
		assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
		peer: Qpack_Transport
		peer_enc: Encoder
		peer_dec: Decoder
		assert(qpack_transport_init(&peer, &peer_enc, &peer_dec, {}) == nil)
		block: [256]u8
		n, encoded := block_encode(&peer_enc, 0, block[:], sample.fields)
		assert(encoded == nil)
		slot := live_in_stream(s, 0)
		assert(live_request_buffer(s, slot))
		at, framed := frame_encode(slot.buf, FRAME_HEADERS, block[:n])
		assert(framed == nil)
		slot.contig = at
		slot.fin = true
		live_request_frames(s, slot)
		testing.expectf(t, !s.dead && slot.dispatched, "%v: dead %v (%q), dispatched %v", sample.fields, s.dead, s.reason, slot.dispatched)
		testing.expect_value(t, slot.request.authority, sample.authority)
		live_release(s, slot, .Connection)
		live_slots_free(s)
		qpack_transport_destroy(&peer)
		qpack_transport_destroy(&s.qpack)
		free(s)
	}
}

@(test)
h3_request_ending_inside_a_frame_is_a_frame_error :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	assert(live_request_buffer(s, slot))
	defer live_slot_free(s, slot)
	slot.contig = copy(slot.buf, []u8{0x21, 0x0a, 1, 2})
	slot.fin = true
	testing.expect(t, !live_request_frames(s, slot) && s.dead)
	testing.expectf(t, strings.contains(s.reason, "H3_Frame_Error"), "closed for %q", s.reason)
	live_release(s, slot, .Connection)
}

@(test)
h3_request_stream_settings_frame_is_unexpected_before_its_payload :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	assert(live_request_buffer(s, slot))
	defer live_slot_free(s, slot)
	slot.contig = copy(slot.buf, []u8{0x04, 0x04, 0x01, 0x01, 0x01, 0x02})
	testing.expect(t, !live_request_frames(s, slot) && s.dead)
	testing.expectf(t, strings.contains(s.reason, "H3_Frame_Unexpected"), "closed for %q", s.reason)
	live_release(s, slot, .Connection)
}

@(test)
h3_client_returns_the_slot_of_an_ended_unknown_stream :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	s := client_stream(c, 3)
	assert(s != nil)
	s.n = copy(s.buf[:], []u8{0x21, 1, 2, 3})
	testing.expect(t, client_application_uni(c, s) && !c.dead)
	testing.expect(t, s.discard && s.parsed == s.n)
	s.fin = true
	other := client_stream(c, 7)
	testing.expect(t, other != nil)

	for slot in c.streams {
		testing.expect(t, !(slot.used && slot.id == 3), "the ended unknown stream kept its slot")
	}
}

@(test)
h3_request_expects_continue_matches_the_one_expectation :: proc(t: ^testing.T) {
	testing.expect(t, request_expects_continue({{"accept", "*/*", false}, {"expect", "100-continue", false}}))
	testing.expect(t, request_expects_continue({{"expect", "100-Continue", false}}))
	testing.expect(t, !request_expects_continue({{"expect", "100-continued", false}}))
	testing.expect(t, !request_expects_continue({{"expect", "200-ok", false}}))
	testing.expect(t, !request_expects_continue({{"x-expect", "100-continue", false}}))
	testing.expect(t, !request_expects_continue(nil))
}

@(test)
h3_live_owes_continue_unless_turned_off :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	slot := new(In_Stream)
	defer free(slot)
	expect := []Field{{"expect", "100-continue", false}}
	slot.request.headers = expect
	testing.expect(t, live_owes_continue(s, slot), "a request that waits for 100")

	s.config.no_continue = true
	testing.expect(t, !live_owes_continue(s, slot), "no_continue")
	s.config.no_continue = false

	slot.fin = true
	testing.expect(t, !live_owes_continue(s, slot), "a body that ended with the head")
	slot.fin = false
	slot.request.protocol = "websocket"
	testing.expect(t, !live_owes_continue(s, slot), "a tunnel")
	slot.request.protocol = ""
	slot.request.headers = nil
	testing.expect(t, !live_owes_continue(s, slot), "no expectation")
}

Request_Bench :: struct {
	s:        ^Live,
	peer:     Qpack_Transport,
	peer_enc: Encoder,
	peer_dec: Decoder,
	body:     [dynamic]u8,
	status:   Request_Body_Status,
}

bench_open :: proc() -> ^Request_Bench {
	b := new(Request_Bench)
	b.s = live_alone()
	assert(qpack_transport_init(&b.s.qpack, &b.s.enc, &b.s.dec, {}) == nil)
	assert(qpack_transport_init(&b.peer, &b.peer_enc, &b.peer_dec, {}) == nil)

	return b
}

bench_limits :: proc(b: ^Request_Bench) {
	s := b.s
	qpack_transport_destroy(&s.qpack)
	section, octets := request_section_size(s.config^), request_field_bytes(s.config^)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}, section, octets) == nil)
}

bench_close :: proc(b: ^Request_Bench, slot: ^In_Stream) {
	if slot != nil {
		live_release(b.s, slot, .Connection)
	}

	live_slots_free(b.s)
	qpack_transport_destroy(&b.peer)
	qpack_transport_destroy(&b.s.qpack)
	delete(b.body)
	free(b.s)
	free(b)
}

Wire_Frame :: struct {
	type:    u64,
	fields:  []Field,
	payload: string,
	length:  int,
}

bench_wire :: proc(b: ^Request_Bench, frames: []Wire_Frame) -> [dynamic]u8 {
	wire: [dynamic]u8
	varint :: proc(wire: ^[dynamic]u8, value: u64) {
		octets: [8]u8
		n, e := varint_encode(octets[:], value)
		assert(e == nil)
		append(wire, ..octets[:n])
	}

	for frame in frames {
		payload: []u8
		block: [16 * 1024]u8
		zeros: []u8
		defer delete(zeros)

		switch frame.type {
		case FRAME_HEADERS:
			n, encoded := block_encode(&b.peer_enc, 0, block[:], frame.fields)
			assert(encoded == nil)
			payload = block[:n]
		case FRAME_DATA:
			payload = transmute([]u8)frame.payload
		case:
			zeros = make([]u8, frame.length)
			payload = zeros
		}

		varint(&wire, frame.type)
		varint(&wire, u64(len(payload)))
		append(&wire, ..payload)
	}

	return wire
}

bench_octets :: proc(s: ^Live, slot: ^In_Stream, octets: []u8) -> int {
	live_slot_compact(slot)

	if slot.contig == len(slot.buf) && len(octets) > 0 {
		assert(live_frame_grow(s, slot))
	}

	taken := copy(slot.buf[slot.contig:], octets)
	slot.contig += taken

	return taken
}

bench_read :: proc(b: ^Request_Bench, slot: ^In_Stream, step := 1024) {
	chunk: [1024]u8

	for {
		taken, status := request_body_read(&slot.request, chunk[:step])
		append(&b.body, ..chunk[:taken])
		b.status = status

		if status != .Chunk {
			return
		}
	}
}

bench_feed :: proc(b: ^Request_Bench, id: u64, wire: []u8, chunk: int) -> ^In_Stream {
	s := b.s
	slot := live_in_stream(s, id)
	assert(live_request_buffer(s, slot))
	at := 0

	for !s.dead && !slot.discard && !slot.released {
		n := bench_octets(s, slot, wire[at:min(len(wire), at + chunk)])
		at += n
		slot.fin = at == len(wire)

		if !live_request_frames(s, slot) {
			break
		}

		if live_body_open(slot) {
			bench_read(b, slot)

			if !live_body_settle(s, slot) {
				break
			}
		}

		if slot.fin || n == 0 {
			break
		}
	}

	return slot
}

@(test)
h3_request_stream_ignores_unknown_frames_anywhere :: proc(t: ^testing.T) {
	head := []Field {
		{":method", "POST", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/upload", false},
	}
	tail := []Field{{"x-checksum", "abc", false}}
	Placement :: enum {
		Before_Headers,
		After_Headers,
		After_Data,
		After_Trailers,
		Before_Trailers,
		Between_Data,
		After_Data_Then_Trailers,
	}

	for type in ([]u64{0x21, 0x1f * 1000 + 0x21, 0x1f * (u64(1) << 40) + 0x21}) {
		for placement in Placement {
			for length in ([]int{0, 7, 100000}) {
				unknown := Wire_Frame {
					type   = type,
					length = length,
				}
				frames: [dynamic]Wire_Frame
				defer delete(frames)
				body := "ab"
				trailers := false

				switch placement {
				case .Before_Headers:
					append(&frames, unknown, Wire_Frame{type = FRAME_HEADERS, fields = head}, Wire_Frame{type = FRAME_DATA, payload = "ab"})
				case .After_Headers:
					append(&frames, Wire_Frame{type = FRAME_HEADERS, fields = head}, unknown, Wire_Frame{type = FRAME_DATA, payload = "ab"})
				case .After_Data:
					append(&frames, Wire_Frame{type = FRAME_HEADERS, fields = head}, Wire_Frame{type = FRAME_DATA, payload = "ab"}, unknown)
				case .After_Trailers:
					trailers = true
					append(&frames, Wire_Frame{type = FRAME_HEADERS, fields = head}, Wire_Frame{type = FRAME_HEADERS, fields = tail}, unknown)
					body = ""
				case .Before_Trailers:
					trailers = true
					append(&frames, Wire_Frame{type = FRAME_HEADERS, fields = head}, Wire_Frame{type = FRAME_DATA, payload = "ab"}, unknown, Wire_Frame{type = FRAME_HEADERS, fields = tail})
				case .Between_Data:
					append(&frames, Wire_Frame{type = FRAME_HEADERS, fields = head}, Wire_Frame{type = FRAME_DATA, payload = "a"}, unknown, Wire_Frame{type = FRAME_DATA, payload = "b"})
				case .After_Data_Then_Trailers:
					trailers = true
					append(&frames, Wire_Frame{type = FRAME_HEADERS, fields = head}, Wire_Frame{type = FRAME_DATA, payload = "ab"}, Wire_Frame{type = FRAME_HEADERS, fields = tail}, unknown)
				}

				b := bench_open()
				wire := bench_wire(b, frames[:])
				slot := bench_feed(b, 0, wire[:], 1000)
				label := fmt.tprintf("type %x %v length %d", type, placement, length)
				testing.expectf(t, !b.s.dead, "%s: closed for %q", label, b.s.reason)
				testing.expectf(t, slot.dispatched && !slot.discard && b.status == .Done, "%s: dispatched %v discarded %v, read to %v", label, slot.dispatched, slot.discard, b.status)
				testing.expectf(t, slot.request.method == "POST" && string(b.body[:]) == body, "%s: %q %q", label, slot.request.method, string(b.body[:]))
				testing.expectf(t, (len(slot.request.trailers) == 1) == trailers, "%s: %d trailers", label, len(slot.request.trailers))
				delete(wire)
				bench_close(b, slot)
			}
		}
	}
}

@(test)
h3_request_stream_ending_without_headers_is_incomplete :: proc(t: ^testing.T) {
	for wire in ([][]u8{{}, {0x21, 0x00}, {0x21, 0x02, 0x01, 0x02, 0x22, 0x00}}) {
		b := bench_open()
		b.s.adopted = true
		b.s.transport.initialized = true
		quic.new_record(&b.s.transport, 0)^ = {
			used = true,
			id   = 0,
		}
		slot := bench_feed(b, 0, wire, len(wire) + 1)
		testing.expectf(t, !b.s.dead, "% x: closed for %q", wire, b.s.reason)
		testing.expectf(t, !slot.dispatched && slot.discard, "% x: dispatched %v discarded %v", wire, slot.dispatched, slot.discard)
		record := b.s.transport.bufs[0]
		testing.expectf(t, record.reset && record.reset_error == u64(Error_Code.H3_Request_Incomplete), "% x: reset %v code %x", wire, record.reset, record.reset_error)
		testing.expectf(t, record.want_stop && record.stop_error == u64(Error_Code.H3_Request_Incomplete), "% x: stop %v code %x", wire, record.want_stop, record.stop_error)
		bench_close(b, slot)
	}
}

@(test)
h3_request_with_an_empty_headers_frame_closes_the_connection :: proc(t: ^testing.T) {
	b := bench_open()
	slot := bench_feed(b, 0, []u8{0x01, 0x00}, 2)
	testing.expect(t, b.s.dead && !slot.dispatched)
	testing.expectf(t, strings.contains(b.s.reason, "Qpack_Decompression_Failed"), "closed for %q", b.s.reason)
	bench_close(b, slot)
}

@(test)
h3_request_stream_goaway_and_max_push_id_are_unexpected :: proc(t: ^testing.T) {
	head := []Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
	}

	for type in ([]u64{FRAME_GOAWAY, FRAME_MAX_PUSH_ID}) {
		for after_headers in ([]bool{false, true}) {
			b := bench_open()
			frames: [dynamic]Wire_Frame
			defer delete(frames)

			if after_headers {
				append(&frames, Wire_Frame{type = FRAME_HEADERS, fields = head})
			}

			append(&frames, Wire_Frame{type = type, length = 1})
			wire := bench_wire(b, frames[:])
			slot := bench_feed(b, 0, wire[:], len(wire))
			testing.expectf(t, b.s.dead && strings.contains(b.s.reason, "H3_Frame_Unexpected"), "type %x after headers %v: closed for %q", type, after_headers, b.s.reason)
			delete(wire)
			bench_close(b, slot)
		}
	}
}

@(test)
h3_request_after_shutdown_began_is_rejected :: proc(t: ^testing.T) {
	head := []Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
	}
	b := bench_open()
	b.s.draining = true
	b.s.adopted = true
	b.s.transport.initialized = true
	quic.new_record(&b.s.transport, 0)^ = {
		used = true,
		id   = 0,
	}
	wire := bench_wire(b, {{type = FRAME_HEADERS, fields = head}})
	defer delete(wire)
	slot := bench_feed(b, 0, wire[:], len(wire))
	testing.expectf(t, !b.s.dead, "closed for %q", b.s.reason)
	testing.expect(t, !slot.dispatched && slot.discard && slot.released)
	record := b.s.transport.bufs[0]
	testing.expectf(t, record.reset && record.reset_error == u64(Error_Code.H3_Request_Rejected), "reset %v code %x", record.reset, record.reset_error)
	testing.expectf(t, record.want_stop && record.stop_error == u64(Error_Code.H3_Request_Rejected), "stop %v code %x", record.want_stop, record.stop_error)
	bench_close(b, slot)
}

open_live_pair :: proc(t: ^testing.T, s: ^Live) -> ^Pair {
	p := new(Pair)
	p.flight = build_flight(t)
	p.client = new(quic.Connection)
	p.server = &s.transport
	local := [?]u8{1, 2, 3, 4, 5, 6, 7, 8}
	peer := [?]u8{8, 7, 6, 5, 4, 3, 2, 1}
	assert(
		quic.connection_init(
			p.client,
			{
				role = quic.Role.Client,
				local_cid = local[:],
				peer_cid = peer[:],
				material = material_of(p.flight),
				limits = wide_limits(),
				max_datagram = 1200,
			},
		) ==
		.None,
	)
	assert(
		quic.connection_init(
			p.server,
			{
				role = quic.Role.Server,
				local_cid = peer[:],
				peer_cid = local[:],
				material = material_of(p.flight),
				limits = wide_limits(),
				max_datagram = 1200,
			},
		) ==
		.None,
	)
	_ = quic.refuse_zero_rtt(p.client)
	_ = quic.refuse_zero_rtt(p.server)
	p.slots = make([]sim.Packet_Slot, 64)
	p.payloads = make([]u8, 64 * 1200)
	p.timers = make([]sim.Timer_Slot, 16)
	assert(sim.init(&p.link, p.slots, p.payloads, 1200, p.timers) == .None)
	pair_settle(t, p)
	assert(quic.established(p.server))
	s.adopted = true

	return p
}

close_live_pair :: proc(p: ^Pair) {
	sim.destroy(&p.link)
	delete(p.slots)
	delete(p.payloads)
	delete(p.timers)
	quic.connection_destroy(p.client)
	quic.connection_destroy(p.server)
	free(p.client)
	free_flight(p.flight)
	free(p)
}

@(test)
h3_response_rate_resets_a_stalled_tail_whose_fin_left :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.adopted = true
	s.transport.initialized = true
	s.transport.phase = .Established
	quic.new_record(&s.transport, 0)^ = {
		used     = true,
		id       = 0,
		fin      = true,
		fin_sent = true,
	}
	slot := live_in_stream(s, 0)
	slot.ready = true
	live_release(s, slot, .Completed)
	slot.sent = true
	slot.rate.debt = RESPONSE_RATE_GRACE
	slot.rate.last = 1000 * i64(time.Millisecond)
	slot.rate.waiting = true
	s.rate_waiting = 1
	testing.expect(t, live_response_rate(s, slot, 2000), "the connection failed")
	testing.expect(t, !s.timeout_closing && !s.dead, "one stalled tail closed the connection")
	testing.expect(t, s.transport.bufs[0].reset && !slot.sent, "the tail was not reset")
}

@(test)
h3_response_rate_leaves_a_stream_whose_reset_is_unacknowledged :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.adopted = true
	s.transport.initialized = true
	s.transport.phase = .Established
	quic.new_record(&s.transport, 0)^ = {
		used       = true,
		id         = 0,
		n          = 100,
		reset      = true,
		reset_sent = true,
	}
	slot := live_in_stream(s, 0)
	slot.ready = true
	live_release(s, slot, .Peer_Reset)
	slot.sent = true
	slot.rate.debt = RESPONSE_RATE_GRACE
	slot.rate.last = 1000 * i64(time.Millisecond)
	slot.rate.waiting = true
	s.rate_waiting = 1
	testing.expect(t, live_response_rate(s, slot, 2000), "the connection failed")
	testing.expect(t, !s.timeout_closing && !s.dead, "a cancelled request closed the connection")
}

@(test)
h3_response_rate_releases_an_unfinished_response_as_a_deadline :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.adopted = true
	s.transport.initialized = true
	s.transport.phase = .Established
	quic.new_record(&s.transport, 0)^ = {
		used = true,
		id   = 0,
	}
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	probe: Qpack_Cancel_Probe
	s.on_request_user = &probe
	s.on_request_release = qpack_cancel_probe_release
	slot := live_in_stream(s, 0)
	slot.dispatched = true
	slot.ready = true
	slot.rate_blocked = true
	slot.rate.debt = RESPONSE_RATE_GRACE
	slot.rate.last = 1000 * i64(time.Millisecond)
	slot.rate.waiting = true
	s.rate_waiting = 1
	testing.expect(t, live_response_rate(s, slot, 2000), "the connection failed")
	testing.expect(t, slot.released && !s.dead, "the response was not released alone")
	testing.expect_value(t, probe.released, 1)
	testing.expect_value(t, probe.reason, Release_Reason.Deadline)
}

rate_seconds_until_reset :: proc(t: ^testing.T, taken: u64, finished: bool) -> int {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.adopted = true
	s.transport.initialized = true
	s.transport.phase = .Established
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	buf := quic.new_record(&s.transport, 0)
	buf^ = {
		used      = true,
		id        = 0,
		send_base = taken,
		fin       = finished,
		fin_sent  = finished,
	}
	slot := live_in_stream(s, 0)
	slot.dispatched = true
	slot.ready = true

	if finished {
		live_release(s, slot, .Completed)
		slot.sent = true
	}

	for second in 0 ..= 120 {
		slot.rate_blocked = true
		testing.expect(t, live_response_rate(s, slot, i64(1 + second) * 1000), "the connection failed")

		if buf.reset {
			return second
		}
	}

	return -1
}

@(test)
h3_response_rate_credits_a_reader_for_all_it_acknowledged :: proc(t: ^testing.T) {
	grace := int(RESPONSE_RATE_GRACE / time.Second)
	covered := u64(RESPONSE_MIN_RATE * grace)

	for finished in ([]bool{false, true}) {
		testing.expect_value(t, rate_seconds_until_reset(t, 0, finished), grace + 1)
		testing.expect_value(t, rate_seconds_until_reset(t, covered / 2, finished), grace + grace / 2 + 1)
		testing.expect_value(t, rate_seconds_until_reset(t, covered, finished), 2 * grace + 1)
		testing.expect_value(t, rate_seconds_until_reset(t, 256 * 1024, finished), 2 * grace + 1)
	}
}

@(test)
h3_send_pass_starts_no_handler_once_the_receive_pass_ended_the_connection :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.adopted = true
	s.transport.initialized = true
	s.transport.phase = .Failed
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	calls: Probe_Calls
	s.on_request = probe_handler
	s.on_request_user = &calls
	waiting := live_in_stream(s, 4)
	waiting.opened = true
	waiting.dispatched = true
	expired := live_in_stream(s, 8)
	expired.opened = true
	expired.phase = .Header
	expired.phase_until = 0
	live_send_application(s)
	testing.expect(t, s.dead, "the expired request did not end the connection")
	testing.expect_value(t, calls.calls, 0)
}

@(test)
h3_a_request_has_its_time_from_the_moment_its_stream_is_opened :: proc(t: ^testing.T) {
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	pass :: proc(us: i64) {
		quic.turn_tick = time.tick_add(quic.turn_tick, time.Duration(us) * time.Microsecond)
	}

	LAST :: 8
	TIMEOUT :: 250_000
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.adopted = true
	s.config.request_timeout = TIMEOUT * time.Microsecond
	_, closed, failed := quic.peer_record(&s.transport, LAST)
	assert(!closed && failed == .None)
	opened := transport_now_us()
	live_receive_application(s)
	testing.expect_value(t, s.open_requests, LAST / 4 + 1)
	testing.expect(t, live_requests_in_flight(s))

	for id := u64(0); id <= LAST; id += 4 {
		slot := live_slot_find(s, id)

		if !testing.expectf(t, slot != nil, "stream %d has no slot", id) {
			return
		}

		testing.expectf(t, !slot.opened && slot.buf != nil, "stream %d has no memory for its octets", id)
		testing.expectf(t, live_slot_due(s, slot) == opened + TIMEOUT, "stream %d is due at %d", id, live_slot_due(s, slot) - opened)
	}

	pass(TIMEOUT / 2)
	body_pair_head(t, &p, 0, 1)
	live_receive_application(s)
	testing.expect(t, live_slot_find(s, 0).dispatched, "a request that came late was not started")
	testing.expect_value(t, live_slot_due(s, live_slot_find(s, 0)), opened + TIMEOUT / 2 + TIMEOUT)

	for expired in ([]bool{false, true}) {
		pass(TIMEOUT / 2 - 1 if !expired else 1)

		for id := u64(0); id <= LAST; id += 4 {
			slot := live_slot_find(s, id)
			testing.expect(t, live_prepare_response(s, slot))
			testing.expectf(t, slot.released == (expired && id > 0), "stream %d, expired %v: released %v", id, expired, slot.released)
		}
	}

	testing.expect_value(t, s.open_requests, 1)
	testing.expect(t, !s.dead && !s.draining, s.reason)

	for id := u64(4); id <= LAST; id += 4 {
		testing.expect_value(t, live_slot_find(s, id).request.release_reason, Release_Reason.Deadline)
		buffer := quic.find_buf(&s.transport, id)
		testing.expect(t, buffer.reset && buffer.reset_error == u64(Error_Code.H3_Request_Cancelled))
		testing.expect(t, buffer.want_stop && buffer.stop_error == u64(Error_Code.H3_Request_Cancelled))
	}
}

@(test)
h3_a_request_with_no_record_to_be_had_waits_and_is_refused_after_two_seconds :: proc(t: ^testing.T) {
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	RECORDS :: 8
	LAST :: 4 * RECORDS
	records := record_test_pool(RECORDS)
	defer record_test_pool_destroy(&records)
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.config.record_pool = &records.pool
	_, _, failed := quic.peer_record(&s.transport, LAST)
	assert(failed == .None)
	buffer := quic.find_buf(&s.transport, LAST)

	for pause in ([]time.Duration{ 0, REQUEST_WAIT - time.Millisecond }) {
		quic.turn_tick = time.tick_add(quic.turn_tick, pause)
		live_receive_application(s)
		testing.expect(t, !s.dead, s.reason)
		testing.expect_value(t, s.open_requests, RECORDS)
		testing.expect_value(t, s.requests_seen, LAST / 4)
		testing.expect(t, live_slot_find(s, LAST) == nil && !buffer.reset && s.wait_until != 0, "it waits")
	}

	quic.turn_tick = time.tick_add(quic.turn_tick, time.Millisecond)
	live_receive_application(s)
	testing.expect(t, !s.dead && live_slot_find(s, LAST) == nil && s.wait_until == 0, s.reason)
	testing.expect(t, buffer.reset && buffer.reset_error == u64(Error_Code.H3_Request_Rejected))
	testing.expect(t, buffer.want_stop && buffer.stop_error == u64(Error_Code.H3_Request_Rejected))
	live_receive_application(s)
	testing.expect_value(t, s.requests_seen, LAST / 4 + 1)
	testing.expect_value(t, s.open_requests, RECORDS)
}

@(test)
h3_a_rejected_request_frees_the_table_entries_it_named :: proc(t: ^testing.T) {
	Rejection :: enum {
		No_Memory,
		No_Record,
		Draining,
	}
	ID :: 4

	for kind in Rejection {
		pool: Request_Test_Pool
		request_test_pool(&pool, 1)
		defer request_test_pool_destroy(&pool)
		records := record_test_pool(1)
		defer record_test_pool_destroy(&records)
		p: Body_Pair
		body_pair_open(t, &p)
		defer body_pair_close(&p)
		s := p.live

		if kind == .No_Memory {
			s.config.request_pool = &pool.pool
		} else if kind == .No_Record {
			s.config.record_pool = &records.pool
		}

		body_pair_head(t, &p, 0, 100)
		live_receive_scarce(s)
		served := live_slot_find(s, 0)
		testing.expectf(t, served != nil && served.dispatched, "%v: the first request was not served", kind)
		testing.expect_value(t, s.decoder.n, 0)
		s.draining = kind == .Draining
		body_pair_head(t, &p, ID, 0)
		live_receive_scarce(s)
		testing.expectf(t, !s.dead && !served.released, "%v: %s", kind, s.reason)
		buffer := quic.find_buf(&s.transport, ID)
		testing.expectf(
			t,
			buffer.reset && buffer.reset_error == u64(Error_Code.H3_Request_Rejected),
			"%v: reset %v with %x",
			kind,
			buffer.reset,
			buffer.reset_error,
		)
		want: [8]u8
		size, encoded := cancel_encode(want[:], ID)
		assert(encoded == nil)
		sent := s.decoder.small[:s.decoder.n]
		testing.expectf(t, string(sent) == string(want[:size]), "%v: the client was told % x", kind, sent)
	}
}

@(test)
h3_a_client_that_reads_no_cancellations_loses_its_connection :: proc(t: ^testing.T) {
	records := record_test_pool(1)
	defer record_test_pool_destroy(&records)
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	defer out_release(&s.qpack, &s.decoder)
	s.config.record_pool = &records.pool
	body_pair_head(t, &p, 0, 100)
	live_receive_application(s)
	testing.expect(t, !s.dead && s.open_requests == 1, s.reason)

	for qpack_out_room(&s.qpack, &s.decoder, 16) {
		s.decoder.n += 16
	}

	body_pair_head(t, &p, 4, 0)
	live_receive_scarce(s)
	testing.expect(t, s.dead, "a cancellation was lost")
	testing.expectf(t, strings.contains(s.reason, "H3_Excessive_Load"), "closed for %q", s.reason)
}

@(test)
h3_a_one_way_stream_of_an_unknown_type_is_stopped_and_not_kept :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	p := open_live_pair(t, s)
	defer close_live_pair(p)
	s.transport.reader = {take = live_stream_take, user = s}
	grease := [?]u8{0x21, 0x00}

	for round in 0 ..< 3 {
		n, we := quic.write(p.client, 2, grease[:], false)
		assert(we == .None && n == len(grease))
		_, _ = pair_post(p, p.client)
		assert(pair_deliver(p) == .None)
		live_receive_application(s)
		testing.expect(t, !s.dead, s.reason)
		buffer := quic.find_buf(&s.transport, 2)
		testing.expect(t, buffer.want_stop, "stream 2 was not asked to stop")
		testing.expect_value(t, buffer.stop_error, u64(Error_Code.H3_Stream_Creation_Error))
		testing.expect_value(t, buffer.recv_n, 0)
		stream := live_uni_find(s, 2)
		testing.expectf(t, stream != nil && stream.discard, "round %d: the stream is read again", round)
		if stream == nil do return
		testing.expect_value(t, stream.contig, 0)
		live_uni_buffers_settle(s)
		testing.expect(t, stream.buf == nil, "a stopped stream kept its buffer")
	}

	testing.expect(t, !s.unproductive_ready, "octets on their way were charged to the client")
}

@(test)
h3_a_frame_that_fills_the_stream_buffer_whole_is_parsed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	p := open_live_pair(t, s)
	defer close_live_pair(p)
	s.transport.reader = {take = live_stream_take, user = s}
	_, _, unopened := quic.peer_record(&s.transport, 0)
	assert(unopened == .None)
	slot := live_in_stream(s, 0)
	assert(live_request_buffer(s, slot))
	defer live_slot_free(s, slot)
	UNKNOWN :: 0x21
	HEAD :: 3
	head, encoded := frame_header_encode(slot.buf, UNKNOWN, u64(len(slot.buf) - HEAD))
	assert(encoded == nil && head == HEAD)
	slot.contig = len(slot.buf)
	octet := [?]u8{0x00}
	n, we := quic.write(p.client, 0, octet[:], false)
	assert(we == .None && n == 1)
	_, _ = pair_post(p, p.client)
	assert(pair_deliver(p) == .None)
	testing.expect_value(t, quic.find_buf(&s.transport, 0).recv_n, 1)
	live_receive_application(s)
	testing.expect(t, !s.dead, s.reason)
	testing.expect_value(t, quic.find_buf(&s.transport, 0).recv_n, 0)
	testing.expect_value(t, slot.contig - slot.parsed, 1)
}

@(test)
h3_a_request_with_no_memory_waits_with_its_octets_until_there_is_some :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)

	for has_octets in ([]bool{ true, false }) {
		pool: Request_Test_Pool
		request_test_pool(&pool, 64)
		defer request_test_pool_destroy(&pool)
		others: budget.Arena
		request_test_hold(&others, &pool, REQUEST_BLOCKS - 1)
		p: Body_Pair
		body_pair_open(t, &p)
		defer body_pair_close(&p)
		s := p.live
		s.config.request_pool = &pool.pool
		s.transport.reader = { take = live_stream_take, user = s }

		if has_octets {
			body_pair_head(t, &p, 0, 100)
		} else {
			_, _, failed := quic.peer_record(&s.transport, 0)
			assert(failed == .None)
		}

		buffer := quic.find_buf(&s.transport, 0)
		octets := buffer.recv_n
		testing.expect(t, (octets > 0) == has_octets && live_slot_find(s, 0) == nil, "its octets stay in the transport")

		for _ in 0 ..< 2 {
			live_receive_application(s)
			testing.expect(t, !s.dead && live_slot_find(s, 0) == nil && !buffer.reset, s.reason)
			testing.expect_value(t, buffer.recv_n, octets)
			testing.expect_value(t, s.wait_until, transport_now() + i64(REQUEST_WAIT / time.Millisecond))
			testing.expect(t, live_requests_in_flight(s), "a request that waits is in flight")
		}

		budget.arena_destroy(&others)
		live_receive_application(s)
		slot := live_slot_find(s, 0)
		testing.expect(t, slot != nil && slot.dispatched == has_octets && !slot.released, "there was memory")
		testing.expect(t, buffer.recv_n == 0 && s.wait_until == 0, "nothing waits any more")
	}
}

@(test)
h3_requests_that_wait_keep_their_order_and_have_two_seconds_each :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	pool: Request_Test_Pool
	request_test_pool(&pool, 64)
	defer request_test_pool_destroy(&pool)
	others, spare: budget.Arena
	request_test_hold(&others, &pool, 2 * REQUEST_BLOCKS - 1)
	defer budget.arena_destroy(&others)
	request_test_hold(&spare, &pool, REQUEST_BLOCKS - 1)
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.config.request_pool = &pool.pool
	s.transport.reader = { take = live_stream_take, user = s }
	wait := i64(REQUEST_WAIT / time.Millisecond)

	for id in ([]u64{ 0, 4, 8 }) {
		body_pair_head(t, &p, id, 100)
	}

	live_receive_application(s)
	quic.turn_tick = time.tick_add(quic.turn_tick, REQUEST_WAIT - time.Millisecond)
	live_receive_application(s)
	testing.expect(t, s.requests == {} && s.wait_until == transport_now() + 1, "all three wait")

	budget.arena_destroy(&spare)
	body_pair_head(t, &p, 12, 100)
	testing.expect(t, s.requests == {}, "a newcomer passed those who wait")
	live_receive_application(s)
	first := live_slot_find(s, 0)
	testing.expect(t, first != nil && first.dispatched && live_slot_find(s, 4) == nil, "room for the first one")
	testing.expect(t, live_slot_find(s, 8) == nil && s.requests_seen == 1, "nobody passes the second one")
	testing.expect_value(t, s.wait_until, transport_now() + wait)

	request_test_seen(s, first)
	live_receive_application(s)
	second := live_slot_find(s, 4)
	testing.expect(t, second != nil && second.dispatched && live_slot_find(s, 8) == nil, "room for the second one")

	quic.turn_tick = time.tick_add(quic.turn_tick, REQUEST_WAIT)
	live_receive_application(s)

	for id in ([]u64{ 8, 12 }) {
		late := live_slot_find(s, id)
		testing.expect(t, late != nil && late.dispatched, "after its wait a request takes what there is")
	}

	testing.expect(t, s.wait_until == 0 && !s.dead, s.reason)

	request_test_hold(&others, &pool, 0)
	body_pair_head(t, &p, 16, 100)
	live_receive_application(s)
	buffer := quic.find_buf(&s.transport, 16)
	testing.expect(t, !buffer.reset && s.wait_until == transport_now() + wait, "the last one waits too")
	quic.turn_tick = time.tick_add(quic.turn_tick, REQUEST_WAIT)
	live_receive_application(s)
	testing.expect(t, live_slot_find(s, 16) == nil && !s.dead, s.reason)
	testing.expect(t, buffer.reset && buffer.reset_error == u64(Error_Code.H3_Request_Rejected))
	testing.expect(t, buffer.recv_n == 0 && s.wait_until == 0, "its octets are gone")
}

@(test)
h3_a_request_whose_memory_the_allocator_refuses_keeps_no_record :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	records := record_test_pool(2)
	defer record_test_pool_destroy(&records)
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.config.record_pool = &records.pool
	allocator := s.allocator
	s.allocator = {
		procedure = proc(_: rawptr, _: mem.Allocator_Mode, _, _: int, _: rawptr, _: int, _ := #caller_location) -> ([]byte, mem.Allocator_Error) {
			return nil, .Out_Of_Memory
		},
	}
	body_pair_head(t, &p, 0, 100)
	live_receive_application(s)
	testing.expect(t, s.wait_until != 0 && s.requests == {} && !s.dead, s.reason)
	testing.expect(t, s.open_requests == 0 && s.fresh_requests == 0)
	testing.expect_value(t, budget.block_pool_out(&records.pool), 0)
	s.allocator = allocator
	live_receive_application(s)
	slot := live_slot_find(s, 0)
	testing.expect(t, slot != nil && slot.dispatched && !slot.released, "there was memory")
}

@(test)
h3_the_end_of_an_empty_request_is_not_lost_while_it_waits :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	for waits in ([]bool{ false, true }) {
		pool: Request_Test_Pool
		request_test_pool(&pool, 64)
		defer request_test_pool_destroy(&pool)
		others: budget.Arena
		request_test_hold(&others, &pool, REQUEST_BLOCKS - int(waits))
		defer budget.arena_destroy(&others)
		p: Body_Pair
		body_pair_open(t, &p)
		defer body_pair_close(&p)
		s := p.live
		s.config.request_pool = &pool.pool
		s.transport.reader = { take = live_stream_take, user = s }
		body_pair_send(t, &p, 0, nil, true)

		if waits {
			live_receive_application(s)
			testing.expect(t, s.wait_until != 0 && s.requests == {}, "it does not wait")
			budget.arena_destroy(&others)
		}

		live_receive_application(s)
		slot := live_slot_find(s, 0)

		if testing.expectf(t, slot != nil && slot.released && !s.dead, "waited %v: left open", waits) {
			buffer := quic.find_buf(&s.transport, 0)
			testing.expect_value(t, buffer.reset_error, u64(Error_Code.H3_Request_Incomplete))
		}
	}
}

@(test)
h3_a_connection_with_a_waiting_request_looks_again_every_tenth_of_a_second :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	pool: Request_Test_Pool
	request_test_pool(&pool, 64)
	defer request_test_pool_destroy(&pool)
	others: budget.Arena
	request_test_hold(&others, &pool, REQUEST_BLOCKS)
	defer budget.arena_destroy(&others)
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.adopted = true
	s.config.request_pool = &pool.pool
	s.transport.reader = { take = live_stream_take, user = s }

	for id in ([]u64{ 0, 4 }) {
		body_pair_head(t, &p, id, 100)
	}

	due :: proc(t: ^testing.T, s: ^Live, want: i64, loc := #caller_location) {
		now := transport_now_us()
		testing.expect_value(t, live_wait_due(s), want, loc = loc)
		testing.expect(t, live_due(s, now) <= want && live_held_due(s, now) <= want, "it sleeps too long", loc = loc)
	}

	retry := i64(REQUEST_RETRY / time.Millisecond)
	testing.expect_value(t, live_wait_due(s), max(i64))
	live_receive_application(s)
	first := live_slot_find(s, 0)
	testing.expect(t, first != nil && live_slot_find(s, 4) == nil, "room for one")
	due(t, s, transport_us(transport_now()))

	for _ in 0 ..< 3 {
		live_receive_application(s)
		due(t, s, transport_us(transport_now() + retry))
		quic.turn_tick = time.tick_add(quic.turn_tick, REQUEST_RETRY)
	}

	live_receive_application(s)
	live_release(s, first, .Completed)
	live_slot_free(s, first)
	testing.expect(t, live_wait_due(s) <= transport_now_us(), "it gave memory back itself")
	live_receive_application(s)
	testing.expect(t, live_slot_find(s, 4) != nil && live_wait_due(s) == max(i64), "the second one began")

	s.wait_until, s.wait_next = transport_now() + 1, transport_now()
	s.timeout_closing = true
	testing.expect_value(t, live_wait_due(s), max(i64))
	s.timeout_closing, s.adopted = false, false
	testing.expect_value(t, live_wait_due(s), max(i64))
	s.wait_until = 0
}

@(test)
h3_a_crowd_of_waiting_connections_is_looked_at_less_often :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	pool: Request_Test_Pool
	request_test_pool(&pool, 64)
	defer request_test_pool_destroy(&pool)
	others: budget.Arena
	request_test_hold(&others, &pool, REQUEST_BLOCKS - 1)
	defer budget.arena_destroy(&others)
	server: Server
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.server = &server
	s.config.request_pool = &pool.pool
	s.transport.reader = { take = live_stream_take, user = s }
	body_pair_head(t, &p, 0, 100)
	testing.expect_value(t, server.waiting, 0)

	for _ in 0 ..< 2 {
		live_receive_application(s)
		testing.expect_value(t, server.waiting, 1)
	}

	Case :: struct {
		waiting, looks: int,
	}

	for sample in ([]Case{ { REQUEST_RETRY_CROWD - 1, 1 }, { REQUEST_RETRY_CROWD, 2 }, { 2 * REQUEST_RETRY_CROWD + 1, 3 } }) {
		server.waiting = sample.waiting
		live_receive_application(s)
		pause := i64(REQUEST_RETRY / time.Millisecond) * i64(sample.looks)
		testing.expectf(t, s.wait_next == transport_now() + pause, "%v: in %d ms", sample, s.wait_next - transport_now())
	}

	server.waiting = 100 * REQUEST_RETRY_CROWD
	live_receive_application(s)
	testing.expect_value(t, s.wait_next, s.wait_until)

	server.waiting = 1
	quic.turn_tick = time.tick_add(quic.turn_tick, REQUEST_WAIT)
	live_receive_application(s)
	testing.expect(t, live_slot_find(s, 0) != nil, "after its wait a request takes what there is")
	testing.expect_value(t, server.waiting, 0)

	body_pair_head(t, &p, 4, 100)
	live_receive_application(s)
	testing.expect_value(t, server.waiting, 1)

	for _ in 0 ..< 2 {
		live_release_application(s)
		testing.expect(t, server.waiting == 0 && s.wait_until == 0, "a connection that ended still waits")
	}
}

@(test)
h3_a_waiting_request_is_refused_when_its_client_gives_it_up_or_the_connection_drains :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	End :: enum {
		Reset,
		Stopped,
		Draining,
	}

	for end in End {
		pool: Request_Test_Pool
		request_test_pool(&pool, 64)
		defer request_test_pool_destroy(&pool)
		others: budget.Arena
		request_test_hold(&others, &pool, REQUEST_BLOCKS - 1)
		p: Body_Pair
		body_pair_open(t, &p)
		defer body_pair_close(&p)
		s := p.live
		s.config.request_pool = &pool.pool
		s.transport.reader = { take = live_stream_take, user = s }
		body_pair_head(t, &p, 0, 100)
		live_receive_application(s)
		buffer := quic.find_buf(&s.transport, 0)
		testing.expect(t, s.wait_until != 0 && !buffer.reset && !s.unproductive_ready)
		code := u64(Error_Code.H3_Request_Cancelled)

		switch end {
		case .Reset:
			assert(quic.reset_stream_with_error(p.pair.client, 0, code) == .None)
			budget.arena_destroy(&others)
		case .Stopped:
			assert(quic.stop_sending_with_error(p.pair.client, 0, code) == .None)
			budget.arena_destroy(&others)
		case .Draining:
			s.draining = true
		}

		pair_settle(t, p.pair)
		live_receive_application(s)
		testing.expectf(t, !s.dead && s.requests == {} && s.wait_until == 0, "%v: %s", end, s.reason)
		testing.expectf(t, buffer.reset && buffer.recv_n == 0, "%v: the stream is still open", end)
		testing.expectf(t, s.unproductive_ready == (end != .Draining), "%v: charged %v", end, s.unproductive_ready)

		if end == .Draining {
			budget.arena_destroy(&others)
		}
	}
}

@(test)
h3_a_connection_that_closes_takes_no_request_in :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	octets: [3]u8
	s.timeout_closing = true
	testing.expect_value(t, live_stream_take(s, 0, octets[:]), len(octets))
	s.timeout_closing = false
	s.dead = true
	testing.expect_value(t, live_stream_take(s, 0, octets[:]), len(octets))
	testing.expect(t, live_slot_find(s, 0) == nil)
}

@(test)
h3_a_one_way_stream_that_cannot_be_parsed_waits_at_its_window :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	NO_CAPACITY :: 0x20
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	p := open_live_pair(t, s)
	defer close_live_pair(p)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	s.transport.reader = {take = live_stream_take, user = s, holds = true}
	out_fill(&s.qpack, &s.decoder)
	defer out_release(&s.qpack, &s.decoder)
	octets: [quic.CONNECTION_STREAM_BYTES]u8
	mem.set(&octets, NO_CAPACITY, len(octets))
	octets[0] = u8(STREAM_ENCODER)
	window := int(uni_stream_window(s.config^))
	sent := 0

	for _ in 0 ..< 1000 {
		if left := min(len(octets), 1 + window - sent); left > 0 {
			n, we := quic.write(p.client, 2, octets[:left], false)
			testing.expectf(t, we == .None || we == .Capacity, "%v: %s", we, p.client.reason)
			sent += n
			octets[0] = NO_CAPACITY if sent > 0 else octets[0]
		}

		for c in ([2]^quic.Connection{p.client, p.server}) {
			_, pe := pair_post(p, c)
			testing.expect(t, pe == .None || pe == .Congestion, c.reason)
		}

		testing.expect_value(t, pair_deliver(p), quic.Connection_Error.None)
		live_receive_application(s)
		stream := live_uni_find(s, 2)

		if s.dead || stream != nil && stream.contig - stream.parsed == window {
			break
		}

		p.link.now += 1000
	}

	stream := live_uni_find(s, 2)
	testing.expect(t, !s.dead && stream != nil, s.reason)
	if stream == nil do return
	testing.expect_value(t, sent, 1 + window)
	testing.expect_value(t, stream.contig - stream.parsed, window)
	live_receive_application(s)
	testing.expect(t, !s.dead, s.reason)
	testing.expect(t, live_service_unfinished(s), "instructions that wait are forgotten")
	s.decoder.n = 0
	testing.expect(t, live_uni_advance(s, stream), s.reason)
	testing.expect_value(t, stream.contig - stream.parsed, 0)
	testing.expect(t, !live_service_unfinished(s))
}

@(test)
live_release_names_a_clean_peer_close :: proc(t: ^testing.T) {
	Row :: struct {
		reason:      Release_Reason,
		closed:      bool,
		application: bool,
		code:        u64,
		want:        Release_Reason,
	}
	rows := [?]Row {
		{reason = .Connection, closed = true, application = true, code = u64(Error_Code.H3_No_Error), want = .Peer_Closed},
		{reason = .Connection, closed = true, code = 0, want = .Peer_Closed},
		{reason = .Connection, closed = true, application = true, code = u64(Error_Code.H3_Internal_Error), want = .Connection},
		{reason = .Connection, closed = true, code = 0x0a, want = .Connection},
		{reason = .Connection, want = .Connection},
		{reason = .Deadline, closed = true, application = true, code = u64(Error_Code.H3_No_Error), want = .Deadline},
		{reason = .Rejected, want = .Rejected},
	}
	for row, i in rows {
		server := live_alone()
		defer free(server)
		defer live_slots_free(server)
		assert(qpack_transport_init(&server.qpack, &server.enc, &server.dec, {}) == nil)
		defer qpack_transport_destroy(&server.qpack)
		probe: Qpack_Cancel_Probe
		server.on_request_release = qpack_cancel_probe_release
		server.on_request_user = &probe
		server.transport.initialized = true
		server.transport.peer_closed = row.closed
		server.transport.peer_close_application = row.application
		server.transport.peer_close_error = row.code
		slot := live_in_stream(server, 0)
		live_slot_fill(slot, { opened = true, dispatched = true, request = {id = 0} })

		live_release(server, slot, row.reason)
		testing.expectf(t, probe.released == 1, "row %d: released once", i)
		testing.expectf(t, probe.reason == row.want, "row %d: %v, want %v", i, probe.reason, row.want)
	}
}

@(test)
transport_clock_hands_connections_microseconds :: proc(t: ^testing.T) {
	before := transport_now()
	us := transport_now_us()
	after := transport_now()
	testing.expectf(t, us / quic.MICROS >= before && us / quic.MICROS <= after, "%d us between %d and %d ms", us, before, after)
	testing.expect_value(t, transport_ms(0), i64(0))
	testing.expect_value(t, transport_ms(1), i64(1))
	testing.expect_value(t, transport_ms(1000), i64(1))
	testing.expect_value(t, transport_ms(1001), i64(2))
	testing.expect_value(t, transport_ms(-5), i64(0))
	testing.expect_value(t, transport_ms(max(i64)), max(i64) / quic.MICROS)
}

@(test)
duration_us_rounds_up_to_the_microsecond :: proc(t: ^testing.T) {
	testing.expect_value(t, duration_us(0), i64(0))
	testing.expect_value(t, duration_us(1), i64(1))
	testing.expect_value(t, duration_us(time.Microsecond), i64(1))
	testing.expect_value(t, duration_us(300 * time.Millisecond + 500), i64(300_001))
	testing.expect_value(t, duration_us(-1), i64(0))
	testing.expect_value(t, duration_us(-time.Microsecond - 1), i64(-1))
}

Wipe_Block_Answer :: enum {
	Head,
	Body,
	Trailers,
	Streamed,
}

Wipe_Block_Probe :: struct {
	calls:    int,
	answer:   Wipe_Block_Answer,
	streamed: int,
}

wipe_block_body: [300]u8
wipe_block_trailer: [600]u8

wipe_block_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	probe := cast(^Wipe_Block_Probe)user
	probe.calls += 1
	@(static) headers := [1]Field{{"x-answer", "synthetic-answer", false}}
	@(static) trailers: [1]Field
	trailers[0] = {"x-digest", string(wipe_block_trailer[:]), false}
	response.status = .OK
	response.headers = headers[:]
	if probe.answer == .Body || probe.answer == .Trailers do response.body = wipe_block_body[:]
	if probe.answer == .Trailers do response.trailers = trailers[:]
	if probe.answer == .Streamed do response.stream = { data = probe, next = wipe_block_scribble }
	return .Ready
}

wipe_block_scribble :: proc(data: rawptr, dst: []u8) -> (int, Stream_Status) {
	probe := cast(^Wipe_Block_Probe)data
	mem.set(raw_data(dst), 'S', len(dst))
	probe.streamed += 1
	if probe.streamed > 3 do return 0, .Done
	return 1, .Chunk
}

wipe_block_scribble_pending :: proc(data: rawptr, dst: []u8) -> (int, Stream_Status) {
	mem.set(raw_data(dst), 'S', len(dst))
	return 0, .Pending
}

@(test)
h3_producer_scratch_in_the_wire_is_wiped :: proc(t: ^testing.T) {
	pool: Request_Test_Pool
	request_test_pool(&pool, 1)
	defer request_test_pool_destroy(&pool)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config^ = listener_config_default()
	s.config.request_pool = &pool.pool
	slot := live_slot_claim(s, 0)
	slot.response.stream = { next = wipe_block_scribble_pending }
	testing.expect_value(t, live_response_fill(s, slot), Response_Fill.Held)
	testing.expect_value(t, slot.response_wire[RESPONSE_PIECE_HEADER], u8('S'))
	live_slot_free(s, slot)
	live_slot_clear(s, slot)
	request_test_pool_expect_wiped(t, &pool)
}

@(test)
h3_request_block_is_wiped_after_a_served_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	mem.set(&wipe_block_body, 'b', len(wipe_block_body))
	mem.set(&wipe_block_trailer, 't', len(wipe_block_trailer))

	for answer in Wipe_Block_Answer {
		wipe_block_serve(t, answer)
	}
}

wipe_block_serve :: proc(t: ^testing.T, answer: Wipe_Block_Answer) {
	pool: Request_Test_Pool
	request_test_pool(&pool, 1)
	defer request_test_pool_destroy(&pool)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config^ = listener_config_default()
	s.config.request_pool = &pool.pool
	p := new(Pair)
	defer free(p)
	p.flight = build_flight(t)
	defer free_flight(p.flight)
	p.client = new(quic.Connection)
	defer free(p.client)
	p.server = &s.transport
	local := [?]u8{1, 2, 3, 4, 5, 6, 7, 8}
	peer := [?]u8{8, 7, 6, 5, 4, 3, 2, 1}
	assert(quic.connection_init(p.client, {role = quic.Role.Client, local_cid = local[:], peer_cid = peer[:], material = material_of(p.flight), limits = wide_limits(), max_datagram = 1200}) == .None)
	assert(quic.connection_init(p.server, {role = quic.Role.Server, local_cid = peer[:], peer_cid = local[:], material = material_of(p.flight), limits = wide_limits(), max_datagram = 1200}) == .None)
	defer quic.connection_destroy(p.client)
	defer quic.connection_destroy(p.server)
	_ = quic.refuse_zero_rtt(p.client)
	_ = quic.refuse_zero_rtt(p.server)
	p.slots = make([]sim.Packet_Slot, 64)
	p.payloads = make([]u8, 64 * 1200)
	p.timers = make([]sim.Timer_Slot, 16)
	defer delete(p.slots)
	defer delete(p.payloads)
	defer delete(p.timers)
	assert(sim.init(&p.link, p.slots, p.payloads, 1200, p.timers) == .None)
	defer sim.destroy(&p.link)
	pair_settle(t, p)
	testing.expect(t, quic.established(p.server))
	s.adopted = true
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	probe := Wipe_Block_Probe { answer = answer }
	s.on_request = wipe_block_handler
	s.on_request_user = &probe

	client: Endpoint
	cee, cde: [8]Entry
	ces, cds: [256]u8
	cer: [4]Section_Ref
	cdb: [1]Blocked_Stream
	assert(open_endpoint(&client, p.client, .Client, cee[:], ces[:], cer[:], cde[:], cds[:], cdb[:]) == nil)
	fields := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/private", false},
		{":authority", "localhost", false},
		{"authorization", "Bearer synthetic-secret", false},
	}
	encoded: [STREAM_CAP]u8
	n, err, _ := encode_message(&client, 0, encoded[:], fields[:], nil, .Request)
	assert(err == nil)
	wn, qerr := write_stream(&client, 0, encoded[:n], true)
	assert(qerr == .None && wn == n)

	got: [2048]u8
	got_n := 0
	fin := false
	for _ in 0 ..< 64 {
		if fin do break
		_, _ = pair_post(p, p.client)
		_, _ = pair_post(p, p.server)
		assert(pair_deliver(p) == .None)
		live_receive_scarce(s)
		if slot := live_slot_find(s, 0); slot != nil && !slot.released {
			if !slot.ready do _ = live_prepare_response(s, slot)
			live_write_response(s, slot)
		}
		for {
			r, end, e := quic.read(p.client, 0, got[got_n:])
			got_n += r
			fin = fin || end
			if e != .None || r == 0 || end do break
		}
	}

	testing.expectf(t, fin, "%v: the response was not received whole", answer)
	testing.expect_value(t, probe.calls, 1)
	slot := live_slot_find(s, 0)
	if !testing.expectf(t, slot != nil && slot.memory.first != nil, "%v: no block held", answer) do return
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 1)
	secret := slot.request.headers[0].value
	testing.expect_value(t, secret, "Bearer synthetic-secret")
	inside := uintptr(raw_data(secret)) - uintptr(raw_data(pool.region))
	testing.expectf(t, inside < REQUEST_BLOCK, "%v: the header is not in the request's block", answer)

	live_release(s, slot, .Completed)
	live_slot_free(s, slot)
	live_slot_clear(s, slot)
	request_test_pool_expect_wiped(t, &pool)
}

@(test)
h3_rate_walk_at_the_same_millisecond_changes_nothing :: proc(t: ^testing.T) {
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	REQUESTS :: 8
	ACCOUNTS :: 2 * REQUESTS
	slots: [REQUESTS]^In_Stream
	accounts: [ACCOUNTS]^http.Rate_Account
	shadow: [ACCOUNTS]http.Rate_Account

	for i in 0 ..< REQUESTS {
		slot := live_slot_claim(s, u64(4 * i))
		assert(slot != nil)
		slots[i] = slot
		accounts[2 * i] = &slot.rate
		accounts[2 * i + 1] = &slot.request_body.rate
	}

	seed := u64(0x9e3779b97f4a7c15)
	next :: proc(seed: ^u64) -> u64 {
		seed^ = seed^ * 6364136223846793005 + 1442695040888963407
		return seed^ >> 33
	}

	now := i64(1000)
	skipped := 0
	next_id := u64(4 * REQUESTS)

	for _ in 0 ..< 40_000 {
		switch next(&seed) % 7 {
		case 0:
			before := now
			switch next(&seed) % 3 {
			case 0:
			case 1:
				now += 1
			case 2:
				now += 2 + i64(next(&seed) % 2000)
			}
			testing.expect(t, now >= before)
		case 1, 2:
			skip := next(&seed) % 2 == 1
			walked := s.rate_walked && s.rate_walked_ms == now
			if walked { skipped += 1 }
			live_rate_accounts(s, now, skip)

			for &account in shadow {
				if skip {
					http.rate_skip(&account, now * i64(time.Millisecond))
				} else {
					http.rate_tick(&account, now * i64(time.Millisecond), account.waiting)
				}
			}
		case 3:
			i := int(next(&seed) % ACCOUNTS)
			blocked := next(&seed) % 2 == 1
			accounts[i].rate, shadow[i].rate = 1000, 1000
			accounts[i].grace, shadow[i].grace = time.Second, time.Second
			live_rate_tick(s, accounts[i], now * i64(time.Millisecond), blocked)
			http.rate_tick(&shadow[i], now * i64(time.Millisecond), blocked)
			octets := i64(next(&seed) % 3000)
			http.rate_pay(accounts[i], octets)
			http.rate_pay(&shadow[i], octets)
		case 4:
			i := int(next(&seed) % ACCOUNTS)
			live_rate_clear(s, accounts[i])
			shadow[i] = {}
		case 5:
			i := int(next(&seed) % REQUESTS)
			live_slot_clear(s, slots[i])
			slot := live_slot_claim(s, next_id)
			assert(slot != nil)
			next_id += 4
			slots[i] = slot
			accounts[2 * i], accounts[2 * i + 1] = &slot.rate, &slot.request_body.rate
			shadow[2 * i], shadow[2 * i + 1] = {}, {}
		case 6:
			i := int(next(&seed) % ACCOUNTS)
			live_rate_tick(s, accounts[i], now * i64(time.Millisecond), false)
			http.rate_tick(&shadow[i], now * i64(time.Millisecond), false)
		}

		waiting := 0
		for account in accounts {
			waiting += int(account.waiting)
		}
		if !testing.expect_value(t, s.rate_waiting, waiting) {
			return
		}

		for account, i in accounts {
			if !rate_accounts_alike(account^, shadow[i]) {
				testing.expect_value(t, account^, shadow[i])
				return
			}
		}
	}

	testing.expect(t, skipped > 1000, "the run never repeated a millisecond")
}

rate_accounts_alike :: proc(a, b: http.Rate_Account) -> bool {
	if a.rate != b.rate { return false }
	if a.grace != b.grace { return false }
	if a.debt != b.debt { return false }
	if a.charged != b.charged { return false }
	if a.waiting != b.waiting { return false }

	return !a.waiting || a.last == b.last
}

@(test)
h3_response_head_body_and_end_leave_in_one_write :: proc(t: ^testing.T) {
	for size in ([]int{13, 100}) {
		p := open_pair(t)
		s := live_alone()
		original := p.server
		p.server = &s.transport
		assert(
			quic.connection_init(
				&s.transport,
				{
					role = .Server,
					local_cid = []u8{8, 7, 6, 5, 4, 3, 2, 1},
					peer_cid = []u8{1, 2, 3, 4, 5, 6, 7, 8},
					material = material_of(p.flight),
					limits = wide_limits(),
					windows = {send = 1 << 20, recv = 1 << 20, allocator = context.allocator},
					max_datagram = 1200,
				},
			) ==
			.None,
		)
		pair_settle(t, p)
		n, e := quic.write(p.client, 0, []u8{1}, true)
		assert(n == 1 && e == .None)
		pair_settle(t, p)
		s.adopted = true
		assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)

		body := make([]u8, size)
		for &b, i in body {
			b = u8('a' + i % 26)
		}
		slot := live_in_stream(s, 0)
		slot.ready = true
		slot.dispatched = true
		slot.response.status = .OK
		slot.response.body = body
		assert(live_response_room(s, slot, RESPONSE_PIECE_HEADER + RESPONSE_PIECE))
		head := []u8{0x01, 0x02, 0x00, 0x00}
		copy(slot.response_wire, head)
		slot.response_n = len(head)

		testing.expect_value(t, live_response_fill(s, slot), Response_Fill.More)
		length := 1 if size < 64 else 2
		frame := len(head) + 1 + length + size
		testing.expect_value(t, slot.response_n, frame)
		testing.expect_value(t, u64(slot.response_wire[len(head)]), FRAME_DATA)
		testing.expect(
			t,
			string(slot.response_wire[len(head) + 1 + length:frame]) == string(body),
			"the body follows its DATA header",
		)
		testing.expect_value(t, live_response_fill(s, slot), Response_Fill.More)
		testing.expect(t, slot.stream_done && live_response_ended(slot), "the body is done")
		testing.expect_value(t, live_response_fill(s, slot), Response_Fill.Held)

		live_write_response(s, slot)
		testing.expect(t, !s.dead && slot.released && slot.sent, "the response went out whole")
		buffer := quic.find_buf(&s.transport, 0)
		testing.expect(t, buffer != nil && buffer.fin, "the end went with the octets")
		if buffer != nil {
			testing.expect_value(t, buffer.n, frame)
		}

		live_slot_free(s, slot)
		qpack_transport_destroy(&s.qpack)
		live_slots_free(s)
		quic.connection_destroy(&s.transport)
		free(s)
		delete(body)
		p.server = original
		close_pair(p)
	}
}

clock_probe_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	(cast(^int)user)^ += 1
	return .Pending
}

@(test)
h3_handler_refreshes_the_clock_only_for_a_waiting_account :: proc(t: ^testing.T) {
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	calls := 0
	s.on_request = clock_probe_handler
	s.on_request_user = &calls
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.dispatched = true
	slot.deadline_us = max(i64)

	testing.expect(t, live_prepare_response(s, slot))
	testing.expect_value(t, calls, 1)
	testing.expect(t, !quic.turn_stale, "the clock was to be read again with no account waiting")

	other := live_in_stream(s, 4)
	live_rate_tick(s, &other.rate, transport_now() * i64(time.Millisecond), true)
	testing.expect_value(t, s.rate_waiting, 1)
	testing.expect(t, live_prepare_response(s, slot))
	testing.expect_value(t, calls, 2)
	testing.expect(t, quic.turn_stale, "the clock was not to be read again with an account waiting")

	live_slot_clear(s, other)
	testing.expect_value(t, s.rate_waiting, 0)
}

ready_probe_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	response.status = .OK
	return .Ready
}

@(test)
h3_response_head_is_encoded_in_the_wire :: proc(t: ^testing.T) {
	outer_tick, outer_wall := quic.turn_begin()
	defer quic.turn_end(outer_tick, outer_wall)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	s.on_request = ready_probe_handler
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.dispatched = true
	slot.deadline_us = max(i64)

	testing.expect(t, live_prepare_response(s, slot))
	testing.expect(t, slot.ready, "no response built")
	kind, length, header, he := normal_frame_header(slot.response_wire[:slot.response_n])
	testing.expect_value(t, he, nil)
	testing.expect_value(t, kind, FRAME_HEADERS)
	testing.expect_value(t, header + int(length), slot.response_n)

	fields: [8]Field
	storage: [256]u8
	dec: Decoder
	entries: [8]Entry
	table: [256]u8
	blocked: [1]Blocked_Stream
	assert(decoder_init(&dec, entries[:], table[:], blocked[:], 0, nil, DEFAULT_LIMITS) == nil)
	count, _, _, _, de, _ := block_decode(
		&dec,
		0,
		slot.response_wire[header:slot.response_n],
		fields[:],
		storage[:],
		true,
	)
	testing.expect_value(t, de, nil)
	testing.expect(t, count >= 2, "the section does not decode")
	testing.expect_value(t, fields[0].name, ":status")
	testing.expect_value(t, fields[0].value, "200")
}

@(test)
h3_early_data_without_the_anti_replay_table_requires_a_request_policy :: proc(t: ^testing.T) {
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	replay: tls.Anti_Replay
	assert(tls.anti_replay_init(&replay, 1) == nil)
	defer tls.anti_replay_close(&replay)
	early := tls.Server_Early_Data_Config {
		no_anti_replay = true,
		max_age        = 10 * time.Second,
	}
	tickets := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &early,
	}
	policy := proc(_: rawptr, _: ^Server_Request) -> bool {
		return true
	}
	testing.expect(t, live_early_policy_valid(&tickets, policy))
	testing.expect(t, !live_early_policy_valid(&tickets, nil), "no table and no policy")
	early.replay = &replay
	testing.expect(t, !live_early_policy_valid(&tickets, policy), "a table that is turned off")
	early.no_anti_replay = false
	testing.expect(t, live_early_policy_valid(&tickets, policy))
	testing.expect(t, live_early_policy_valid(&tickets, nil), "a table without a policy serves no early data")
	early = {}
	testing.expect(t, !live_early_policy_valid(&tickets, policy), "a zero config")
	early = {
		no_anti_replay = true,
		max_age        = 10 * time.Second,
	}
	s := live_alone()
	defer free(s)
	s.config.tickets = &tickets
	assert(live_handshake_claim(s))
	defer live_handshake_free(s)
	configured := live_early_configure(s)
	testing.expect(t, configured != nil && configured.early_data == nil, "no policy leaves the tickets without early data")
	s.config.early_request_policy = policy
	configured = live_early_configure(s)
	testing.expect(t, configured.early_data != nil && configured.early_data.no_anti_replay && configured.early_data.replay == nil)
}

BROWSER_HEAD := []Field {
	{ ":method", "GET", false },
	{ ":authority", "www.example.com", false },
	{ ":scheme", "https", false },
	{ ":path", "/assets/application-7f3c1d9e.js", false },
	{ "sec-ch-ua-platform", "\"macOS\"", false },
	{
		"user-agent",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		false,
	},
	{ "sec-ch-ua", "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"", false },
	{ "sec-ch-ua-mobile", "?0", false },
	{ "accept", "*/*", false },
	{ "sec-fetch-site", "same-origin", false },
	{ "sec-fetch-mode", "no-cors", false },
	{ "sec-fetch-dest", "script", false },
	{ "referer", "https://www.example.com/products/list?page=2", false },
	{ "accept-encoding", "gzip, deflate, br, zstd", false },
	{ "accept-language", "en-US,en;q=0.9,es;q=0.8", false },
	{ "cookie", "session=5b0c7e2e9a1f4c3d8e6b7a9c0d1e2f3a; theme=dark; consent=1", false },
	{ "priority", "u=1", false },
}

prepared_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	response^ = (cast(^Server_Response)user)^
	return .Ready
}

@(test)
h3_a_browsers_request_and_its_answer_take_one_block :: proc(t: ^testing.T) {
	pool: Request_Test_Pool
	request_test_pool(&pool, 4, 1)
	defer request_test_pool_destroy(&pool)
	defer request_test_pool_expect_wiped(t, &pool)
	b := bench_open()
	s := b.s
	s.config.request_pool = &pool.pool
	body: [3000]u8
	mem.set(&body, 'b', len(body))
	answer := Server_Response {
		status  = .OK,
		headers = { { "content-type", "text/javascript; charset=utf-8", false }, { "etag", "\"7f3c1d9e\"", false } },
		body    = body[:],
	}
	s.on_request, s.on_request_user = prepared_handler, &answer
	wire := bench_wire(b, { { type = FRAME_HEADERS, fields = BROWSER_HEAD } })
	defer delete(wire)
	slot := bench_feed(b, 0, wire[:], 700)
	defer bench_close(b, slot)
	testing.expect(t, slot.dispatched && !s.dead, s.reason)
	testing.expect_value(t, len(slot.buf), len(wire))
	testing.expect_value(t, len(slot.request.headers), len(BROWSER_HEAD) - 4)
	testing.expect(t, live_prepare_response(s, slot) && slot.ready)

	for slot.body_at < len(body) {
		switch live_response_fill(s, slot) {
		case .More:
		case .Full:
			slot.response_n = 0
		case .Held, .Failed:
			testing.fail_now(t, "the body did not go on")
		}
	}

	testing.expect_value(t, budget.block_pool_out(&pool.pool), 1)
	testing.expect_value(t, pool.large.peak, 0)
}

@(test)
h3_a_head_larger_than_a_block_takes_a_large_one_only_while_it_arrives :: proc(t: ^testing.T) {
	HEADERS :: 24
	value := strings.repeat("v", 200)
	defer delete(value)
	names: [HEADERS][4]u8
	fields: [4 + HEADERS]Field
	assert(copy(fields[:], BODY_HEAD) == 4)

	for &name, i in names {
		name = { 'x', '-', u8('a' + i / 10), u8('0' + i % 10) }
		fields[4 + i] = { string(name[:]), value, false }
	}

	for chunk in ([]int{ 1, 700, 4032, 4033, 100_000 }) {
		pool: Request_Test_Pool
		request_test_pool(&pool, 4, 1)
		defer request_test_pool_destroy(&pool)
		defer request_test_pool_expect_wiped(t, &pool)
		b := bench_open()
		s := b.s
		s.config.request_pool = &pool.pool
		frames := []Wire_Frame {
			{ type = FRAME_HEADERS, fields = fields[:] },
			{ type = FRAME_DATA, payload = "body" },
		}
		wire := bench_wire(b, frames)
		defer delete(wire)
		head := bench_wire(b, frames[:1])
		defer delete(head)
		assert(len(head) > REQUEST_BLOCK && len(wire) == len(head) + 6)
		slot := live_in_stream(s, 0)
		defer bench_close(b, slot)
		assert(live_request_buffer(s, slot))

		for at := 0; at < len(wire); {
			at += bench_octets(s, slot, wire[at:min(len(wire), at + chunk)])
			testing.expect(t, live_request_frames(s, slot) && !slot.released, s.reason)
			growing := at > REQUEST_BLOCK - budget.ARENA_BLOCK_HEADER && at < len(head)
			testing.expect_value(t, slot.grown != nil, growing)
			testing.expect_value(t, budget.block_pool_out(&pool.large), 1 if growing else 0)
		}

		testing.expectf(t, slot.dispatched, "in chunks of %d: not dispatched", chunk)
		testing.expect_value(t, len(slot.buf), REQUEST_BUFFER)
		testing.expect_value(t, budget.block_pool_out(&pool.pool), 2)

		if testing.expect_value(t, len(slot.request.headers), HEADERS) {
			for header, i in slot.request.headers {
				testing.expect_value(t, header, fields[4 + i])
			}
		}

		slot.fin = true
		bench_read(b, slot)
		testing.expectf(t, b.status == .Done, "in chunks of %d: ended as %v", chunk, b.status)
		testing.expect_value(t, string(b.body[:]), "body")
	}
}

@(test)
h3_a_value_larger_than_a_block_is_kept_in_a_large_one_or_refused :: proc(t: ^testing.T) {
	cookie := strings.repeat("c", 9000)
	defer delete(cookie)
	fields: [5]Field
	assert(copy(fields[:], BODY_HEAD) == 4)
	fields[4] = { "cookie", cookie, false }

	for large in 1 ..= 2 {
		pool: Request_Test_Pool
		request_test_pool(&pool, 4, large)
		defer request_test_pool_destroy(&pool)
		defer request_test_pool_expect_wiped(t, &pool)
		b := bench_open()
		b.s.config.request_pool = &pool.pool
		bench_limits(b)
		wire := bench_wire(b, { { type = FRAME_HEADERS, fields = fields[:] } })
		defer delete(wire)
		slot := bench_feed(b, 0, wire[:], 1200)
		defer bench_close(b, slot)
		testing.expect(t, !b.s.dead, b.s.reason)

		if large == 2 {
			testing.expect(t, slot.dispatched && slot.grown == nil)
			testing.expect_value(t, budget.block_pool_out(&pool.large), 1)
			testing.expect(t, len(slot.request.headers) == 1 && slot.request.headers[0].value == cookie)
		} else {
			testing.expect(t, slot.released && !slot.dispatched, "a request without memory for its head went on")
			testing.expect_value(t, slot.request.release_reason, Release_Reason.Rejected)
			testing.expect_value(t, slot.refused, 0)
		}
	}
}

@(test)
h3_a_head_that_waits_for_the_table_takes_no_more_memory_with_each_try :: proc(t: ^testing.T) {
	pool: Request_Test_Pool
	request_test_pool(&pool, 1)
	defer request_test_pool_destroy(&pool)
	defer request_test_pool_expect_wiped(t, &pool)
	b := bench_open()
	s := b.s
	s.config.request_pool = &pool.pool
	qpack_transport_destroy(&s.qpack)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, { table_capacity = 220, blocked_streams = 1 }) == nil)
	sender: Encoder
	entries: [8]Entry
	storage: [256]u8
	references: [4]Section_Ref
	assert(encoder_init(&sender, entries[:], storage[:], references[:], 220, 1, DEFAULT_LIMITS) == nil)
	instructions, scratch: [128]u8
	set, set_error := encoder_set_capacity(&sender, instructions[:], 220)
	assert(set_error == nil)
	inserted, insert_error := encoder_insert(&sender, instructions[set:], scratch[:], ":authority", "a.b")
	assert(insert_error == nil)
	slot := live_in_stream(s, 0)
	defer bench_close(b, slot)
	assert(live_request_buffer(s, slot))
	assert(bench_octets(s, slot, { 0x01, 0x06, 0x02, 0x00, 0xd1, 0xd7, 0xc1, 0x80 }) == 8)
	slot.fin = true
	testing.expect(t, live_request_frames(s, slot) && slot.qpack_waiting)
	offset := slot.memory.offset

	for _ in 0 ..< 100 {
		testing.expect(t, live_request_frames(s, slot) && slot.qpack_waiting && !slot.dispatched)
	}

	testing.expect_value(t, slot.memory.offset, offset)
	_, fed, _ := qpack_feed_encoder(&s.qpack, &s.dec, &s.decoder, instructions[:set + inserted])
	assert(fed == nil)
	testing.expect(t, live_request_frames(s, slot) && slot.dispatched, s.reason)
	testing.expect_value(t, slot.request.authority, "a.b")
}

@(test)
h3_a_request_freed_while_its_head_arrives_gives_back_both_blocks :: proc(t: ^testing.T) {
	pool: Request_Test_Pool
	request_test_pool(&pool, 1, 1)
	defer request_test_pool_destroy(&pool)
	s := live_alone()
	defer free(s)
	defer live_slots_free(s)
	s.config.request_pool = &pool.pool
	slot := live_in_stream(s, 0)
	assert(live_request_buffer(s, slot))
	octets: [5000]u8
	mem.set(&octets, 0xa5, len(octets))
	octets[0], octets[1], octets[2] = u8(FRAME_HEADERS), 0x40 | 6000 >> 8, 6000 & 0xff
	taken := bench_octets(s, slot, octets[:])
	taken += bench_octets(s, slot, octets[taken:])
	testing.expect(t, taken == len(octets) && slot.grown != nil)
	testing.expect_value(t, len(slot.buf), 3 + 6000)
	testing.expect(t, mem.compare(slot.buf[:taken], octets[:]) == 0, "the octets did not move with the frame")
	live_slot_free(s, slot)
	testing.expect(t, slot.grown == nil && slot.buf == nil)
	request_test_pool_expect_wiped(t, &pool)
}

@(test)
h3_a_head_with_no_room_to_grow_is_refused_alone :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	pool: Request_Test_Pool
	request_test_pool(&pool, 2)
	defer request_test_pool_destroy(&pool)
	defer request_test_pool_expect_wiped(t, &pool)
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.config.request_pool = &pool.pool
	octets: [quic.CONNECTION_STREAM_BYTES]u8
	octets[0], octets[1], octets[2] = u8(FRAME_HEADERS), 0x40 | 6000 >> 8, 6000 & 0xff

	slot: ^In_Stream
	sent := 0

	for slot == nil || !slot.released {
		body_pair_send(t, &p, 0, octets[:], false)
		live_receive_scarce(s)
		octets[0], octets[1], octets[2] = 0, 0, 0
		slot = live_slot_find(s, 0)
		sent += len(octets)

		if !testing.expect(t, sent < 6000 && slot != nil && !s.dead, s.reason) {
			return
		}
	}

	testing.expect_value(t, sent, REQUEST_BLOCK)
	testing.expect_value(t, slot.request.release_reason, Release_Reason.Rejected)
	buffer := quic.find_buf(&s.transport, 0)
	testing.expect(t, buffer.reset && buffer.reset_error == u64(Error_Code.H3_Request_Rejected))
	testing.expect(t, buffer.want_stop && buffer.stop_error == u64(Error_Code.H3_Request_Rejected))
	body_pair_head(t, &p, 4, 100)
	live_receive_scarce(s)
	next := live_slot_find(s, 4)
	testing.expect(t, next != nil && next.dispatched && !next.released, "the next request was not served")
}

@(test)
h3_a_head_with_no_room_to_be_decoded_is_refused_alone :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	LINES :: 24
	VALUE :: 200
	LINE :: 4 + VALUE
	SIZE :: 2 + LINES * LINE
	pool: Request_Test_Pool
	request_test_pool(&pool, 1, 1)
	defer request_test_pool_destroy(&pool)
	defer request_test_pool_expect_wiped(t, &pool)
	p: Body_Pair
	body_pair_open(t, &p)
	defer body_pair_close(&p)
	s := p.live
	s.config.request_pool = &pool.pool
	s.transport.reader = { take = live_stream_take, user = s }
	line: [LINE]u8
	mem.set(&line, 'v', len(line))
	copy(line[:], []u8{ 0x21, 'x', 0x7f, VALUE - 0x7f })
	octets: [3 + SIZE]u8
	copy(octets[:], []u8{ u8(FRAME_HEADERS), 0x40 | SIZE >> 8, SIZE & 0xff })

	for i in 0 ..< LINES {
		copy(octets[5 + i * LINE:], line[:])
	}

	for at := 0; at < len(octets); at += quic.CONNECTION_STREAM_BYTES {
		body_pair_send(t, &p, 0, octets[at:min(len(octets), at + quic.CONNECTION_STREAM_BYTES)], false)
		live_receive_scarce(s)
	}

	slot := live_slot_find(s, 0)

	if !testing.expect(t, slot != nil && slot.released && !s.dead, s.reason) {
		return
	}

	testing.expect_value(t, slot.request.release_reason, Release_Reason.Rejected)
	testing.expect_value(t, quic.find_buf(&s.transport, 0).reset_error, u64(Error_Code.H3_Request_Rejected))
	live_slot_free(s, slot)
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0)
	testing.expect_value(t, budget.block_pool_out(&pool.large), 0)
	body_pair_head(t, &p, 4, 100)
	live_receive_scarce(s)
	next := live_slot_find(s, 4)
	testing.expect(t, next != nil && next.dispatched && !next.released, "the next request was not served")
}

@(test)
h3_an_answer_without_a_body_takes_what_is_left_of_the_block :: proc(t: ^testing.T) {
	LEFT :: 300
	pool: Request_Test_Pool
	request_test_pool(&pool, 4)
	defer request_test_pool_destroy(&pool)
	defer request_test_pool_expect_wiped(t, &pool)
	b := bench_open()
	s := b.s
	s.config.request_pool = &pool.pool
	answer := Server_Response { status = .Not_Modified, headers = { { "etag", "\"7f3c1d9e\"", false } } }
	s.on_request, s.on_request_user = prepared_handler, &answer
	wire := bench_wire(b, { { type = FRAME_HEADERS, fields = BROWSER_HEAD } })
	defer delete(wire)
	slot := bench_feed(b, 0, wire[:], len(wire))
	defer bench_close(b, slot)
	_, failed := budget.arena_alloc(&slot.memory, budget.arena_room(&slot.memory, 1) - LEFT, 1)
	assert(failed == nil && budget.arena_room(&slot.memory, 1) == LEFT && LEFT < RESPONSE_PIECE)
	testing.expect(t, live_prepare_response(s, slot) && slot.ready && !s.dead, s.reason)
	testing.expect(t, slot.response_n > 0)
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 1)
}

@(test)
h3_an_answer_takes_the_room_its_head_and_trailers_need :: proc(t: ^testing.T) {
	Case :: struct {
		head, trailer, blocks, large: int,
	}

	for sample in ([]Case{ { 5000, 10, 1, 1 }, { 5000, 3000, 1, 1 }, { 10, 3000, 2, 0 }, { 2500, 10, 2, 0 }, { 10, 10, 1, 0 } }) {
		pool: Request_Test_Pool
		request_test_pool(&pool, 4, 2)
		defer request_test_pool_destroy(&pool)
		defer request_test_pool_expect_wiped(t, &pool)
		b := bench_open()
		s := b.s
		s.config.request_pool = &pool.pool
		policy, digest := strings.repeat("p", sample.head), strings.repeat("d", sample.trailer)
		defer delete(policy)
		defer delete(digest)
		answer := Server_Response {
			status   = .OK,
			headers  = { { "content-security-policy", policy, false } },
			body     = transmute([]u8)string("abc"),
			trailers = { { "x-digest", digest, false } },
		}
		s.on_request, s.on_request_user = prepared_handler, &answer
		wire := bench_wire(b, { { type = FRAME_HEADERS, fields = BROWSER_HEAD } })
		defer delete(wire)
		slot := bench_feed(b, 0, wire[:], len(wire))
		defer bench_close(b, slot)
		testing.expect(t, live_prepare_response(s, slot) && slot.ready && !s.dead, s.reason)
		sent: [dynamic]u8
		defer delete(sent)

		for !live_response_ended(slot) || slot.response_n > 0 {
			filled := live_response_fill(s, slot)

			if !testing.expect(t, filled != .Failed && !s.dead, s.reason) {
				return
			}

			if filled != .More {
				append(&sent, ..slot.response_wire[:slot.response_n])
				slot.response_n = 0
			}
		}

		testing.expectf(
			t,
			budget.block_pool_out(&pool.pool) == sample.blocks && budget.block_pool_out(&pool.large) == sample.large,
			"%v: %d blocks and %d large ones",
			sample,
			budget.block_pool_out(&pool.pool),
			budget.block_pool_out(&pool.large),
		)
		at := 0

		for want, i in ([]u64{ FRAME_HEADERS, FRAME_DATA, FRAME_HEADERS }) {
			frame, consumed, failed, _ := frame_decode(sent[at:], MAX_FRAME_PAYLOAD)

			if !testing.expect(t, failed == nil && frame.type == want) {
				return
			}

			at += consumed

			if want == FRAME_DATA {
				testing.expect_value(t, string(frame.payload), "abc")
				continue
			}

			fields: [8]Field
			storage: [8000]u8
			count, _, _, _, decoded, _ := block_decode(&b.peer_dec, 0, frame.payload, fields[:], storage[:], true)
			testing.expect_value(t, decoded, nil)
			testing.expect_value(t, count, 3 if i == 0 else 1)
			testing.expect(t, fields[1 if i == 0 else 0].value == (policy if i == 0 else digest))
		}

		testing.expect_value(t, at, len(sent))
	}
}
