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

// The glitch budget spends a token per glitch, refills at its rate up to the
// burst, and closes the connection with H3_EXCESSIVE_LOAD once spent; a
// negative burst turns it off.
@(test)
h3_glitch_budget_refills_and_closes_with_excessive_load :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config.unproductive_frames = 3
	s.config.unproductive_refill = 10
	for _ in 0 ..< 3 {
		testing.expect(t, live_unproductive_spend(s))
	}
	// 200 ms at 10 a second earns 2 tokens.
	s.unproductive_at -= 200
	testing.expect(t, live_unproductive_spend(s))
	testing.expect(t, live_unproductive_spend(s))
	testing.expect(t, !live_unproductive_spend(s))
	testing.expect(t, s.dead)
	testing.expectf(t, strings.contains(s.reason, "H3_Excessive_Load"), "closed for %q", s.reason)
	off := new(Live)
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

// One drive of a response writes as much of the body as the stream takes, a
// quic.CONNECTION_STREAM_BYTES piece after another, so the drive's pump sends full
// packets. A writer that stopped once a DATA frame was not yet whole took one
// piece a drive, and the pump sent a packet per piece.
@(test)
h3_response_writer_fills_the_stream_on_one_drive :: proc(t: ^testing.T) {
	p := open_pair(t)
	defer close_pair(p)
	s := new(Live)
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

	// More than one drive writes: the rest waits for the next.
	body := make([]u8, 256 * 1024)
	defer delete(body)
	slot := live_in_stream(s, 0)
	// No live_close runs on this bare Live: the slot's buffers (the response
	// wire among them) are freed here.
	defer live_slot_free(s, slot)
	slot.ready = true
	slot.dispatched = true
	slot.response.status = 200
	slot.response.body = body
	live_write_response(s, slot)
	testing.expect(t, !s.dead && !slot.released)
	testing.expectf(t, slot.body_at > 32 * 1024, "%d body bytes taken on one drive", slot.body_at)
}

// A closed unidirectional stream of the peer gives its slot back: the
// transport raises that stream limit as such streams close, so slots kept
// for them would run the table out. Other slots wait for their own release.
@(test)
h3_closed_peer_unidirectional_streams_return_their_slots :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.adopted = true

	for id in ([]u64{2, 6, 0, 4, 3}) {
		_ = live_in_stream(s, id)
	}

	// Stream 6 is still among the transport's records; request 4 was released.
	_ = quic.new_record(&s.transport, 6)
	live_release(s, live_slot(s, 3), .Completed)
	live_recycle_streams(s)
	testing.expect(t, !live_slot(s, 0).used, "closed unidirectional stream kept its slot")
	testing.expect(t, live_slot(s, 1).used, "open unidirectional stream lost its slot")
	testing.expect(t, live_slot(s, 2).used, "unreleased request lost its slot")
	testing.expect(t, !live_slot(s, 3).used, "released request kept its slot")
	testing.expect(t, live_slot(s, 4).used, "local unidirectional stream lost its slot")
}

// A request whose field section is within the advertised
// SETTINGS_MAX_FIELD_SECTION_SIZE and the configured field octets is decoded,
// whatever the QPACK decoder's own default ceiling is.
@(test)
h3_request_section_within_the_advertised_size_is_accepted :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	assert(
		qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}, request_section_size(s.config), request_field_bytes(s.config)) ==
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
	assert(live_slot_buffer(s, slot))
	defer live_slot_free(s, slot)
	block := make([]u8, 16000)
	defer delete(block)
	bn, be, _ := headers_encode(&enc, 0, block, fields[:], .Request)
	assert(be == nil)
	fn, fe := frame_encode(slot.buf, FRAME_HEADERS, block[:bn])
	assert(fe == nil)
	slot.contig = fn
	slot.fin = true
	_ = live_request_frames(s, slot)
	testing.expect_value(t, slot.refused, 0)
	testing.expect_value(t, slot.request.method, "GET")
	live_release(s, slot, .Connection)
}

// A plain CONNECT (no :protocol) asks for a TCP tunnel, which no handler
// can open: it is answered 501 (Not Implemented) as soon as its head is
// decoded, before any FIN (a tunnel client sends none), never dispatched, as
// the HTTP/1.1 and HTTP/2 servers answer it. Before, it reached the handler
// with the authority as its target once the stream ended.
@(test)
h3_plain_connect_is_answered_501 :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	assert(
		qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}, request_section_size(s.config), request_field_bytes(s.config)) ==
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
	assert(live_slot_buffer(s, slot))
	defer live_slot_free(s, slot)
	block: [256]u8
	bn, be, _ := headers_encode(&enc, 0, block[:], fields[:], .Request)
	assert(be == nil)
	fn, fe := frame_encode(slot.buf, FRAME_HEADERS, block[:bn])
	assert(fe == nil)
	slot.contig = fn
	// No FIN: a tunnel client waits for the 2xx before it sends anything.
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
	// The driver interval is inside this monotonic bracket. Allow scheduler and
	// rounding slack, but never the million-fold nanosecond/millisecond mismatch.
	testing.expect(t, after > before && after - before <= max(i64(1), elapsed_ms) * 4 + 10)
}

// Two conn endpoints on the sim carry HTTP/3 bytes through quic.write,
// quic.pump, quic.ingest and quic.read. This is not an independent HTTP/3
// peer. Linux is not run from this suite.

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

// A graceful shutdown takes two GOAWAY frames (RFC 9114 section 5.2): the
// first names the largest request stream ID, so the requests a client sent
// before it arrived are served, and new requests are still taken; one PTO
// after it went out the second names the first stream not admitted, and
// requests after that are refused.
@(test)
h3_server_shutdown_sends_two_goaway_frames :: proc(t: ^testing.T) {
	s := new(Live)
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

	// A request the client sent before it saw the GOAWAY is admitted.
	server_request_admitted(s, 12)
	at := s.shutdown.final_at
	testing.expect(t, live_goaway_tick(s, at - 1))
	testing.expect(t, !s.draining && !s.shutdown.pending, "the second GOAWAY waits a PTO")
	testing.expect(t, live_goaway_tick(s, at))
	testing.expect(t, s.draining, "requests after the second GOAWAY are refused")
	testing.expect(t, s.shutdown.pending && s.shutdown.pending_id == 16)
	testing.expect(t, goaway_write_pending(&s.shutdown, .Server, &s.control))
	id, e, _ := goaway_decode(s.control.data[first + 2:s.control.n], .Server)
	testing.expect(t, e == nil && id == 16)
	testing.expect(t, live_goaway_tick(s, at + 1000))
	testing.expect_value(t, s.shutdown.sent_id, u64(16))

	// Begun again, the shutdown keeps its course.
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
	for &b in out.data {b = 77}; out.n = len(out.data)
	testing.expect_value(t, test_error(goaway_queue(&state, .Server, 8)), nil)
	testing.expect(t, goaway_write_pending(&state, .Server, &out) && state.pending && out.data[0] == 77)
	out.sent = out.n
	testing.expect(
		t,
		goaway_write_pending(&state, .Server, &out) && !state.pending && state.sent && state.sent_id == 8,
	)
	f, n, e, _ := frame_decode(out.data[:out.n], 64)
	testing.expect(t, e == nil && n == out.n && f.type == FRAME_GOAWAY)
	id, de, _ := goaway_decode(f.payload, .Server)
	testing.expect(t, de == nil && id == 8)
	testing.expect_value(t, test_error(goaway_queue(&state, .Server, 12)), Error_Code.H3_Id_Error)
	testing.expect_value(t, test_error(goaway_queue(&state, .Server, 0)), nil)
}

// Focused HTTP input-state tests inject the terminal state already produced by
// Core's authenticated RESET_STREAM path. They do not replace the wire fixtures.
@(test)
qpack_only_known_critical_stream_resets_are_connection_errors :: proc(t: ^testing.T) {
	classes := []Stream_Class{.Request, .Grease, .Control, .Encoder, .Decoder}

	for class, i in classes {
		server := new(Live)
		assert(qpack_transport_init(&server.qpack, &server.enc, &server.dec, {}) == nil)
		server.transport.initialized = true
		quic.new_record(&server.transport, 2)^ = {
			used       = true,
			id         = 2,
			recv_reset = true,
		}

		live_in_stream(server, 2)^ = {
			used   = true,
			id     = 2,
			opened = i != 0,
			class  = class,
		}

		live_receive_application(server)
		critical := i >= 2
		testing.expect_value(t, server.dead, critical)

		if !critical {
			testing.expect(t, live_slot(server, 0).released && live_slot(server, 0).discard)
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

// A STOP_SENDING for this endpoint's own control, QPACK encoder or QPACK
// decoder stream closes the connection with H3_CLOSED_CRITICAL_STREAM at the
// next receive turn, though nothing more is written on it (RFC 9114 section
// 6.2.1, RFC 9204 section 4.2). One for a request stream is that request's
// cancellation alone.
@(test)
h3_peer_stop_sending_on_a_local_critical_stream_is_a_connection_error :: proc(t: ^testing.T) {
	Case :: struct {
		server_id, client_id: u64,
		critical:             bool,
	}

	for sample in ([]Case{{3, 2, true}, {7, 6, true}, {11, 10, true}, {0, 0, false}}) {
		server := new(Live)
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
			live_in_stream(server, 0)^ = {
				used   = true,
				id     = 0,
				opened = true,
				class  = .Request,
			}
		}

		live_receive_application(server)
		testing.expectf(t, server.dead == sample.critical, "server stream %d: dead %v (%q)", sample.server_id, server.dead, server.reason)

		if sample.critical {
			testing.expectf(t, strings.contains(server.reason, "H3_Closed_Critical_Stream"), "server stream %d: %q", sample.server_id, server.reason)
		}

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

// The client admits only the streams a server may open: a server-initiated
// bidirectional stream is H3_STREAM_CREATION_ERROR (RFC 9114 section 6.1),
// and a push stream, for which this client never granted a push ID, is
// H3_ID_ERROR (section 6.2.2). Each closes the connection.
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

// A control, QPACK encoder or QPACK decoder stream the server ends with FIN
// fails the client's connection as H3_CLOSED_CRITICAL_STREAM (RFC 9114
// section 6.2.1, RFC 9204 section 4.2); a reserved (grease) stream that ends
// is dropped quietly.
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
		status = 200,
		body   = transmute([]u8)string("unrelated request survives"),
	}

	return .Ready
}
@(test)
qpack_cancel_feedback_backpressure_releases_application_and_preserves_other_requests :: proc(t: ^testing.T) {
	server := new(Live)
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
	testing.expect_value(t, probe.reason, Release_Reason.Peer_Reset)
	// Repeated terminal observation cannot repeat application destruction.
	live_receive_application(server)
	testing.expect_value(t, probe.released, 1)
	testing.expect_value(t, probe.dropped, 1)
	unrelated := live_in_stream(server, 4)
	unrelated^ = {
		used = true,
		id = 4,
		opened = true,
		dispatched = true,
		request = {id = 4, method = "GET", target = "/unrelated", deadline = time.time_add(time.now(), time.Second)},
		deadline_us = transport_now_us() + duration_us(time.Second),
	}

	testing.expect(t, live_prepare_response(server, unrelated))
	testing.expect(t, unrelated.ready && !server.dead)
	testing.expect_value(t, string(unrelated.response.body), "unrelated request survives")
	testing.expect_value(t, probe.handled, 1)
	live_release(server, unrelated, .Connection)
	server.conn.user = server
	listener: Server
	listener.peers = []^quic.Server_Conn{&server.conn}

	// The full feedback prefix was accepted by Core; the cancellation is still
	// pending and independently keeps drain alive after both applications retire.
	server.decoder.sent = server.decoder.n
	testing.expect(t, listener_pending(&listener))
	testing.expect(t, live_cancel_request(server, cancelled, .Peer_Reset))
	testing.expect(t, !server.dead && !cancelled.cancel_pending)
	testing.expect_value(t, server.qpack.stats.cancellations, 1)
	testing.expect_value(t, probe.released, 1)
	testing.expect_value(t, probe.dropped, 1)
	testing.expect(t, listener_pending(&listener), "queued feedback was omitted from drain ownership")
	// Queued protocol output transfers to Core independently of request memory.
	server.decoder.sent = server.decoder.n
	testing.expect(t, !listener_pending(&listener))
}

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

	// Every slot is held: cancelled requests whose QPACK cancellation waits.
	for i in 0 ..< LIVE_STREAMS {
		slot := live_in_stream(s, u64(4000 + 4 * i))
		live_release(s, slot, .Local)
		slot.cancel_pending = true
	}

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
	live_slot(s, 5).cancel_pending = false
	live_receive_application(s)
	slot: ^In_Stream

	for i in 0 ..< LIVE_STREAMS {
		if candidate := live_slot(s, i); candidate != nil && candidate.used && candidate.id == 0 {
			slot = candidate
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
		live_release(s, slot, .Connection)
		live_slot_free(s, slot)
	}
}

@(test)
h3_phase_partial_receive_is_released_without_dispatch :: proc(t: ^testing.T) {
	s := new(Live)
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
	s := new(Live)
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
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	_ = quic.new_record(&s.transport, 0)
	_ = live_in_stream(s, 0)
	assert(request_phase_tick_at(s, max(i64)))
	testing.expect(t, !live_slot(s, 0).released && live_slot(s, 0).phase == .None)
}

// A deadline that passes while the socket may still hold the peer's octets
// (Live.phase_hold) waits until they are taken in.
@(test)
h3_phase_deadline_waits_while_the_socket_holds_input :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	quic.new_record(&s.transport, 0)^ = {
		used = true,
		id   = 0,
	}

	assert(request_phase_tick_at(s, 100))
	slot := live_slot(s, 0)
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
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	quic.new_record(&s.transport, 0)^ = {
		used = true,
		id   = 0,
	}

	// A stream record with nothing readable: the transport holds sparse bytes
	// in its own block pool, so only the record is visible here.
	assert(request_phase_tick_at(s, 100))
	slot := live_slot(s, 0)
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
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)

	for length, i in ([]string{"4096", "4097", ""}) {
		slot := live_in_stream(s, u64(i * 4))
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
	testing.expect(t, live_slot(s, 0).released && !live_slot(s, 1).released && live_slot(s, 2).released)
}

@(test)
h3_phase_expiry_releases_once_while_healthy_handler_continues :: proc(t: ^testing.T) {
	s := new(Live)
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
	s := new(Live)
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
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	s.config.request_phases.header = time.Second
	observed := transport_now() - 50
	quic.new_record(&s.transport, 0)^ = {
		used = true,
		id   = 0,
	}

	assert(request_phase_tick_at(s, observed))
	slot := live_slot(s, 0)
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
	assert(live_slot_buffer(s, slot))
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
	testing.expect(t, slot.phase == .Body && !slot.dispatched)
	body_until := slot.phase_until
	slot.fin = true
	assert(live_request_frames(s, slot))
	testing.expect(
		t,
		slot.dispatched &&
		slot.phase == .Handler &&
		slot.phase_until == slot.handler_until &&
		body_until != slot.phase_until,
	)
	slot.phase = .Response
	slot.phase_until = 12345
	assert(live_request_frames(s, slot))
	testing.expect(t, slot.phase == .Response && slot.phase_until == 12345)
	live_release(s, slot, .Connection)
}

@(test)
h3_phase_qpack_feedback_backpressure_cannot_retain_application_ownership :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config.request_phases = phase_test_policy()
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	quic.new_record(&s.transport, 0)^ = {
		used = true,
		id   = 0,
	}

	assert(request_phase_tick_at(s, 100))
	slot := live_slot(s, 0)
	slot.qpack_waiting = true
	append(&slot.request_body, ..[]u8{1, 2, 3})
	s.decoder.n = len(s.decoder.data)
	assert(request_phase_tick_at(s, 110))
	testing.expect(t, slot.released && slot.cancel_pending && slot.request_body == nil && !s.dead)
	s.decoder.sent = s.decoder.n
	assert(live_cancel_request(s, slot, .Peer_Reset))
	assert(request_phase_tick_at(s, 111))
	testing.expect(t, !slot.cancel_pending && s.qpack.stats.cancellations == 1)
}

@(test)
// With request phases off, a dispatched request whose handler has not
// answered by request_timeout is reset alone (H3_REQUEST_CANCELLED) and
// released, as HTTP/2's response_timeout resets only its stream; the
// connection and the other requests on it go on. It closed the whole
// connection before.
h3_phase_disabled_resets_only_the_pending_request_at_its_deadline :: proc(t: ^testing.T) {
	s := new(Live)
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
	s := new(Live)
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
	// Actual authenticated Core owners and incoming request streams. Zero peer
	// send credit is finite transport backpressure, not a mock error return.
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

	testing.expect(t, live_slot(s, 0).released && live_slot(s, 1).released && !s.dead && !s.timeout_closing)
	// Disabled policy also waits, adds no deadline and resumes on real credit.
	s.config.request_phases = {}
	legacy := live_in_stream(s, 16)
	legacy^ = {
		used       = true,
		id         = 16,
		ready      = true,
		response_n = 1,
	}

	live_write_response(s, legacy)
	assert(request_phase_tick_at(s, max(i64)))
	testing.expect(t, !s.dead && !legacy.released && legacy.phase == .None)

	for &buffer in s.transport.bufs {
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
	closing^ = {
		used     = true,
		id       = 20,
		ready    = true,
		extended = true,
		phase    = .Connect_Accept,
	}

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
	s := new(Live)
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
	// The transport opens local streams in order, and this fixture opens only
	// one: the decoder stream takes the first server unidirectional ID.
	s.decoder.id = 3
	s.decoder.n = len(s.decoder.data)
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
	// Resume actual uni-stream credit by a small finite prefix, independently
	// of application feedback-buffer capacity. Cancellation can now be queued.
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

	for buffer in s.transport.bufs {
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
	s := new(Live)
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
			status = 200,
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
	s := new(Live)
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
	s := new(Live)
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
			status = 200,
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

// An upload its body phase allows may outlast request_timeout. The handler's
// budget starts when the request is complete, so the handler still runs.
@(test)
h3_phase_handler_budget_starts_when_the_request_is_complete :: proc(t: ^testing.T) {
	s := new(Live)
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
	slot.msg.class = .Request
	slot.request.method = "POST"
	slot.request.target = "/"
	now := transport_now()
	// Opened 40 seconds ago under the default 30 second request_timeout, with
	// a body phase that still has time left.
	slot.handler_until = now - 10000
	slot.phase = .Body
	slot.phase_until = now + 60000
	slot.fin = true
	assert(live_request_frames(s, slot))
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
		status = 200,
	}

	switch r.id {
	case 0:
		out.status = 99
	case 4:
		out.status = 600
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

// A response the handler built wrongly resets its own stream. The connection
// and the requests beside it are unaffected.
@(test)
h3_invalid_response_fails_only_its_stream :: proc(t: ^testing.T) {
	s := new(Live)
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

// With phases off, the request deadline also bounds a request stream the
// peer opened and never finished, and cancels that stream alone.
@(test)
h3_unfinished_request_is_cancelled_at_its_deadline :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	now := time.now()

	stalled := live_in_stream(s, 0)
	stalled.opened = true
	stalled.request.deadline = time.time_add(now, -time.Second)
	stalled.deadline_us = transport_now_us() + duration_us(-time.Second)
	append(&stalled.request_body, 1, 2, 3)

	waiting := live_in_stream(s, 4)
	waiting.opened = true
	waiting.request.deadline = time.time_add(now, 30 * time.Second)
	waiting.deadline_us = transport_now_us() + duration_us(30 * time.Second)

	// Never a request stream: a unidirectional stream carries no deadline.
	control := live_in_stream(s, 2)
	control.opened = true

	for id in ([]u64{0, 4, 2}) {
		testing.expect(t, live_prepare_response(s, live_in_stream(s, id)))
	}

	testing.expect(t, stalled.released && stalled.discard && stalled.request_body == nil)
	testing.expect(t, !waiting.released && !waiting.discard && !control.released && !control.discard)
	testing.expect(t, !s.dead && !s.timeout_closing)
	testing.expect_value(t, s.qpack.stats.cancellations, 1)

	// Phases own the deadline when enabled.
	phased := new(Live)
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

// A tunnel stream that ends cleanly inside a frame header carries a truncated
// frame: a connection error (RFC 9114 section 7.1), not a wait for octets that
// never come.
@(test)
h3_server_tunnel_truncated_in_a_frame_header_is_a_frame_error :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.extended = true
	slot.msg.class = .Request
	tunnel := new(Connect_Stream)
	tunnel.transport = &s.transport
	tunnel.accepted = true
	slot.connect = tunnel
	assert(live_slot_buffer(s, slot))
	// A DATA type whose length never arrives.
	slot.buf[0] = 0x00
	slot.contig = 1
	slot.fin = true
	testing.expect(t, !live_request_frames(s, slot) && s.dead)

	// The end may also arrive on its own, after part of a frame's content.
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

// Octets left in the slot behind a full tunnel queue are delivered once the
// handler has read, without waiting for more to arrive on the stream.
@(test)
h3_server_tunnel_resumes_after_input_backpressure :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.msg.class = .Request
	slot.extended = true
	slot.dispatched = true
	slot.request.method = "CONNECT"
	slot.request.protocol = "websocket"
	slot.connect = new(Connect_Stream)
	slot.connect.transport = &s.transport
	slot.request.connect = slot.connect
	assert(live_slot_buffer(s, slot))
	// One DATA frame of 8292 octets: 100 more than the tunnel queue holds.
	slot.buf[0], slot.buf[1], slot.buf[2] = 0, 0x60, 0x64
	slot.contig = 3 + 8292
	assert(live_request_frames(s, slot))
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
	defer live_slots_free(s)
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
	live_release(s, slot, .Connection)
	live_slot_free(s, slot)
}

// After the handler is done, more content than the tunnel queue holds still
// arrives: it is skipped, and the peer's end of the stream is reached.
@(test)
h3_server_tunnel_reaches_the_peers_end_after_the_handler_is_done :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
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

// One request outlives request_timeout in its handler in the step in which a
// second request of the connection became complete. The second is released
// although its handler never ran.
@(test)
w4_release_without_on_request :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	probe: W4_Unit
	s.on_request = w4_unit_handler
	s.on_request_user = &probe
	s.on_request_release = w4_unit_release
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	a := live_in_stream(s, 0)
	a.opened = true
	a.msg.class = .Request
	a.dispatched = true
	a.request.method = "GET"
	a.request.target = "/a"
	a.request.deadline = time.time_add(time.now(), time.Second)
	a.deadline_us = transport_now_us() + duration_us(time.Second)
	live_send_application(s)
	testing.expect_value(t, probe.calls[0], 1)
	b := live_in_stream(s, 4)
	b.opened = true
	b.msg.class = .Request
	b.dispatched = true
	// As the request path leaves it: complete, its handler not yet run.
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


// A request whose content is shorter or longer than its Content-Length is
// malformed (RFC 9114 section 4.1.2): its stream fails with H3_MESSAGE_ERROR,
// it is never dispatched, and the connection lives on. So is a length repeated
// in two fields, even the same one: Content-Length is one field line, as on
// HTTP/1 and HTTP/2.
@(test)
h3_request_body_must_match_its_content_length :: proc(t: ^testing.T) {
	Case :: struct {
		lengths: []string,
		body:    string,
		valid:   bool,
	}

	for sample in ([]Case {
			{{"5"}, "abcd", false},
			{{"5"}, "abcdef", false},
			{{"5"}, "", false},
			{{"0"}, "a", false},
			{{"5", "6"}, "abcde", false},
			{{"5"}, "abcde", true},
			{{"5", "5"}, "abcde", false},
		}) {
		s := new(Live)
		assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
		peer: Qpack_Transport
		peer_enc: Encoder
		peer_dec: Decoder
		assert(qpack_transport_init(&peer, &peer_enc, &peer_dec, {}) == nil)
		fields := [6]Field {
			0 = {":method", "POST", false},
			1 = {":scheme", "https", false},
			2 = {":authority", "example.org", false},
			3 = {":path", "/upload", false},
		}
		count := 4

		for length in sample.lengths {
			fields[count] = {"content-length", length, false}
			count += 1
		}

		// Encoded without the sender's own check, which refuses a repeated
		// length before it is sent.
		block: [256]u8
		n, encoded := block_encode(&peer_enc, 0, block[:], fields[:count])
		assert(encoded == nil)
		slot := live_in_stream(s, 0)
		assert(live_slot_buffer(s, slot))
		at, framed := frame_encode(slot.buf, FRAME_HEADERS, block[:n])
		assert(framed == nil)

		// The body in two DATA frames, so a longer body passes its length
		// within the second.
		half := len(sample.body) / 2

		for part in ([2]string{sample.body[:half], sample.body[half:]}) {
			if len(part) > 0 {
				written, data_error := frame_encode(slot.buf[at:], FRAME_DATA, transmute([]u8)part)
				assert(data_error == nil)
				at += written
			}
		}

		slot.contig = at
		slot.fin = true
		live_request_frames(s, slot)
		testing.expectf(t, !s.dead, "%v %q: closed for %q", sample.lengths, sample.body, s.reason)
		testing.expectf(t, slot.dispatched == sample.valid, "%v %q: dispatched %v", sample.lengths, sample.body, slot.dispatched)
		testing.expectf(t, slot.discard == !sample.valid, "%v %q: discarded %v", sample.lengths, sample.body, slot.discard)

		if sample.valid {
			testing.expect_value(t, string(slot.request.body), sample.body)
		}

		live_release(s, slot, .Connection)
		live_slot_free(s, slot)
		qpack_transport_destroy(&peer)
		qpack_transport_destroy(&s.qpack)
		free(s)
	}
}

// A request that names its authority in Host alone hands the handler that
// authority, as one carrying :authority does (RFC 9114 section 4.3.1).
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
		s := new(Live)
		assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
		peer: Qpack_Transport
		peer_enc: Encoder
		peer_dec: Decoder
		assert(qpack_transport_init(&peer, &peer_enc, &peer_dec, {}) == nil)
		block: [256]u8
		n, encoded := block_encode(&peer_enc, 0, block[:], sample.fields)
		assert(encoded == nil)
		slot := live_in_stream(s, 0)
		assert(live_slot_buffer(s, slot))
		at, framed := frame_encode(slot.buf, FRAME_HEADERS, block[:n])
		assert(framed == nil)
		slot.contig = at
		slot.fin = true
		live_request_frames(s, slot)
		testing.expectf(t, !s.dead && slot.dispatched, "%v: dead %v (%q), dispatched %v", sample.fields, s.dead, s.reason, slot.dispatched)
		testing.expect_value(t, slot.request.authority, sample.authority)
		live_release(s, slot, .Connection)
		live_slot_free(s, slot)
		qpack_transport_destroy(&peer)
		qpack_transport_destroy(&s.qpack)
		free(s)
	}
}

// A request whose trailer section is malformed (RFC 9114 section 4.1.2)
// fails its own stream with H3_MESSAGE_ERROR; one over the configured head
// bounds (here 32 fields and 4096 octets) is answered 431, as an oversized
// head is and as HTTP/1.1 and HTTP/2 answer it. Either way it is never
// dispatched, and the connection lives on. A valid trailer reaches the
// request; with the default bounds (128 fields, 16 KiB) the larger sections
// are valid too.
@(test)
h3_request_with_a_bad_trailer_section_fails_its_stream :: proc(t: ^testing.T) {
	many: [33]Field
	names: [33]string

	for i in 0 ..< len(many) {
		names[i] = fmt.aprintf("x-t%d", i)
		many[i] = {names[i], "v", false}
	}

	defer for name in names {
		delete(name)
	}

	long := strings.repeat("a", 2100)
	defer delete(long)
	Case :: struct {
		label:    string,
		trailers: []Field,
		valid:    bool,
		bounded:  bool,
	}

	for sample in ([]Case {
			{"valid", {{"x-checksum", "abc", false}}, true, false},
			{"DEL in value", {{"x-checksum", "abc\x7fxyz", false}}, false, false},
			{"empty name", {{"", "abc", false}}, false, false},
			{"uppercase name", {{"KEY1", "abc", false}}, false, false},
			{"pseudo-header", {{":path", "/", false}}, false, false},
			{"content-length", {{"content-length", "1", false}}, false, false},
			{"host", {{"host", "example.org", false}}, false, false},
			{"33 fields", many[:], false, true},
			{"over 4096 octets", {{"x-a", long, false}, {"x-b", long, false}}, false, true},
			{"33 fields, default bounds", many[:], true, false},
			{"over 4096 octets, default bounds", {{"x-a", long, false}, {"x-b", long, false}}, true, false},
		}) {
		s := new(Live)
		if sample.bounded {
			s.config.max_request_fields = 32
			s.config.max_request_field_bytes = 4096
		}
		assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
		peer: Qpack_Transport
		peer_enc: Encoder
		peer_dec: Decoder
		assert(qpack_transport_init(&peer, &peer_enc, &peer_dec, {}) == nil)
		head := []Field {
			{":method", "POST", false},
			{":scheme", "https", false},
			{":authority", "example.org", false},
			{":path", "/upload", false},
		}
		block: [8192]u8
		n, encoded := block_encode(&peer_enc, 0, block[:], head)
		assert(encoded == nil)
		slot := live_in_stream(s, 0)
		assert(live_slot_buffer(s, slot))
		at, framed := frame_encode(slot.buf, FRAME_HEADERS, block[:n])
		assert(framed == nil)
		written, data_error := frame_encode(slot.buf[at:], FRAME_DATA, []u8{'a'})
		assert(data_error == nil)
		at += written
		// Encoded without the sender's own check, which refuses these
		// trailers before they are sent.
		n, encoded = block_encode(&peer_enc, 0, block[:], sample.trailers)
		testing.expectf(t, encoded == nil, "%s: encoded %v", sample.label, encoded)
		written, framed = frame_encode(slot.buf[at:], FRAME_HEADERS, block[:n])
		assert(framed == nil)
		at += written
		slot.contig = at
		slot.fin = true
		live_request_frames(s, slot)
		testing.expectf(t, !s.dead, "%s: closed for %q", sample.label, s.reason)
		testing.expectf(t, slot.dispatched == sample.valid, "%s: dispatched %v", sample.label, slot.dispatched)
		testing.expectf(t, slot.discard == !sample.valid, "%s: discarded %v", sample.label, slot.discard)
		testing.expectf(t, slot.refused == (431 if sample.bounded else 0), "%s: refused %d", sample.label, slot.refused)

		if sample.valid && len(sample.trailers) == 1 {
			testing.expect_value(t, len(slot.request.trailers), 1)
			testing.expect_value(t, string(slot.request.body), "a")

			if len(slot.request.trailers) == 1 {
				testing.expect_value(t, slot.request.trailers[0].name, "x-checksum")
				testing.expect_value(t, slot.request.trailers[0].value, "abc")
			}
		}

		live_release(s, slot, .Connection)
		live_slot_free(s, slot)
		qpack_transport_destroy(&peer)
		qpack_transport_destroy(&s.qpack)
		free(s)
	}
}

// A request stream that ends inside a frame is H3_FRAME_ERROR (RFC 9114
// section 7.1), not an internal error.
@(test)
h3_request_ending_inside_a_frame_is_a_frame_error :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	assert(live_slot_buffer(s, slot))
	defer live_slot_free(s, slot)
	// An unknown frame of 10 octets of which 2 arrive before the end.
	slot.contig = copy(slot.buf, []u8{0x21, 0x0a, 1, 2})
	slot.fin = true
	testing.expect(t, !live_request_frames(s, slot) && s.dead)
	testing.expectf(t, strings.contains(s.reason, "H3_Frame_Error"), "closed for %q", s.reason)
	live_release(s, slot, .Connection)
}

// SETTINGS on a request stream is H3_FRAME_UNEXPECTED, even when its payload
// is malformed: the type is admitted before the payload is validated.
@(test)
h3_request_stream_settings_frame_is_unexpected_before_its_payload :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}) == nil)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	assert(live_slot_buffer(s, slot))
	defer live_slot_free(s, slot)
	slot.contig = copy(slot.buf, []u8{0x04, 0x04, 0x01, 0x01, 0x01, 0x02})
	testing.expect(t, !live_request_frames(s, slot) && s.dead)
	testing.expectf(t, strings.contains(s.reason, "H3_Frame_Unexpected"), "closed for %q", s.reason)
	live_release(s, slot, .Connection)
}

// A server unidirectional stream of unknown type is discarded, and its slot
// comes back once it ends.
@(test)
h3_client_returns_the_slot_of_an_ended_unknown_stream :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	s := client_stream(c, 3)
	assert(s != nil)
	// Grease stream type 0x21 and some octets.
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

// expect: 100-continue asks for a 100 (Continue), its value compared without
// case (RFC 9110 section 10.1.1); any other expectation, or none, does not.
@(test)
h3_request_expects_continue_matches_the_one_expectation :: proc(t: ^testing.T) {
	testing.expect(t, request_expects_continue({{"accept", "*/*", false}, {"expect", "100-continue", false}}))
	testing.expect(t, request_expects_continue({{"expect", "100-Continue", false}}))
	testing.expect(t, !request_expects_continue({{"expect", "100-continued", false}}))
	testing.expect(t, !request_expects_continue({{"expect", "200-ok", false}}))
	testing.expect(t, !request_expects_continue({{"x-expect", "100-continue", false}}))
	testing.expect(t, !request_expects_continue(nil))
}

// A request whose head carries expect: 100-continue gets a 100 (Continue)
// unless the listener's no_continue is set, its body ended with the head, or
// it opens a tunnel.
@(test)
h3_live_owes_continue_unless_turned_off :: proc(t: ^testing.T) {
	s := new(Live)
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

// A server and the QPACK state of the client that talks to it, for tests
// that feed one request stream by hand.
Request_Bench :: struct {
	s:        ^Live,
	peer:     Qpack_Transport,
	peer_enc: Encoder,
	peer_dec: Decoder,
}

bench_open :: proc() -> ^Request_Bench {
	b := new(Request_Bench)
	b.s = new(Live)
	assert(qpack_transport_init(&b.s.qpack, &b.s.enc, &b.s.dec, {}) == nil)
	assert(qpack_transport_init(&b.peer, &b.peer_enc, &b.peer_dec, {}) == nil)

	return b
}

bench_close :: proc(b: ^Request_Bench, slot: ^In_Stream) {
	if slot != nil {
		live_release(b.s, slot, .Connection)
		live_slot_free(b.s, slot)
	}

	qpack_transport_destroy(&b.peer)
	qpack_transport_destroy(&b.s.qpack)
	free(b.s)
	free(b)
}

// One frame a test client sends on a request stream: a field section when
// type is FRAME_HEADERS, payload for DATA, length zero octets for a frame of
// any other type.
Wire_Frame :: struct {
	type:    u64,
	fields:  []Field,
	payload: string,
	length:  int,
}

// The frames as a client would send them, the field sections encoded
// without the sender's own checks.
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
		block: [4096]u8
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

// Feeds wire to a new request slot chunk octets at a time, as the receive
// loop does, the last octet with the stream's end.
bench_feed :: proc(b: ^Request_Bench, id: u64, wire: []u8, chunk: int) -> ^In_Stream {
	s := b.s
	slot := live_in_stream(s, id)
	assert(live_slot_buffer(s, slot))
	at := 0

	for !s.dead && !slot.discard && !slot.released {
		if slot.parsed > 0 {
			copy(slot.buf[:], slot.buf[slot.parsed:slot.contig])
			slot.contig -= slot.parsed
			slot.parsed = 0
		}

		n := copy(slot.buf[slot.contig:], wire[at:min(len(wire), at + chunk)])
		at += n
		slot.contig += n
		slot.fin = at == len(wire)

		if !live_request_frames(s, slot) || slot.fin || n == 0 {
			break
		}
	}

	return slot
}

// Frames of unknown and reserved types (RFC 9114 sections 7.2.8 and 9) are
// skipped wherever they fall on a request stream: before HEADERS, between
// HEADERS and DATA, between DATA frames, around the trailers, and one of
// 100000 octets that arrives over many reads. The request reaches the handler
// as it would without them.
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
				testing.expectf(t, slot.dispatched && !slot.discard, "%s: dispatched %v discarded %v", label, slot.dispatched, slot.discard)
				testing.expectf(t, slot.request.method == "POST" && string(slot.request.body) == body, "%s: %q %q", label, slot.request.method, string(slot.request.body))
				testing.expectf(t, (len(slot.request.trailers) == 1) == trailers, "%s: %d trailers", label, len(slot.request.trailers))
				delete(wire)
				bench_close(b, slot)
			}
		}
	}
}

// A request stream that ends before a whole HEADERS frame arrived, empty or
// holding only unknown frames, fails alone with H3_REQUEST_INCOMPLETE (RFC
// 9114 section 4.1): the handler never runs and the connection lives on.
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

// A HEADERS frame with no payload holds no field section prefix: the request
// stream cannot be decoded and the connection closes with
// QPACK_DECOMPRESSION_FAILED (RFC 9204 section 2.2; RFC 9114 section 7.1 would
// name it H3_FRAME_ERROR, also a connection error).
@(test)
h3_request_with_an_empty_headers_frame_closes_the_connection :: proc(t: ^testing.T) {
	b := bench_open()
	slot := bench_feed(b, 0, []u8{0x01, 0x00}, 2)
	testing.expect(t, b.s.dead && !slot.dispatched)
	testing.expectf(t, strings.contains(b.s.reason, "Qpack_Decompression_Failed"), "closed for %q", b.s.reason)
	bench_close(b, slot)
}

// GOAWAY and MAX_PUSH_ID belong to the control stream: on a request stream
// either is H3_FRAME_UNEXPECTED (RFC 9114 sections 7.2.6 and 7.2.7), before
// or after the request's HEADERS.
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

// A request stream the client opens after the server began its graceful
// shutdown is turned away with H3_REQUEST_REJECTED in both directions (RFC
// 9114 section 5.2): the handler never sees it and the connection lives on.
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

// A settled QUIC connection whose server end is s.transport: s is then an
// adopted Live over the simulated link, and the client end writes to it.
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

// Frees what open_live_pair made. The Live owns its transport.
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

// A released response's tail whose FIN already left but was not acknowledged
// is reset when the minimum-progress rule runs out, not the connection:
// RESET_STREAM abandons a stream in Data Sent (RFC 9000 section 3.1), and the
// transport takes it until every octet is acknowledged.
@(test)
h3_response_rate_resets_a_stalled_tail_whose_fin_left :: proc(t: ^testing.T) {
	s := new(Live)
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
	slot.rate_tail = true
	// A full grace already charged, the transport refusing at the last tick
	// (1 s): the tick at 2 s passes it.
	slot.rate.debt = RESPONSE_RATE_GRACE
	slot.rate.last = 1000 * i64(time.Millisecond)
	slot.rate.waiting = true
	testing.expect(t, live_response_rate(s, slot, 2000), "the connection failed")
	testing.expect(t, !s.timeout_closing && !s.dead, "one stalled tail closed the connection")
	testing.expect(t, s.transport.bufs[0].reset && !slot.sent, "the tail was not reset")
}

// A response that is still being written and falls under the minimum rate is
// reset and released to the application as a deadline of this side.
@(test)
h3_response_rate_releases_an_unfinished_response_as_a_deadline :: proc(t: ^testing.T) {
	s := new(Live)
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
	slot.rate_started = true
	slot.rate.debt = RESPONSE_RATE_GRACE
	slot.rate.last = 1000 * i64(time.Millisecond)
	slot.rate.waiting = true
	testing.expect(t, live_response_rate(s, slot, 2000), "the connection failed")
	testing.expect(t, slot.released && !s.dead, "the response was not released alone")
	testing.expect_value(t, probe.released, 1)
	testing.expect_value(t, probe.reason, Release_Reason.Deadline)
}

// A receive pass that ended the connection leaves the send pass nothing to
// do: no handler is called for a request on a connection the peer will hear
// nothing more from.
@(test)
h3_send_pass_starts_no_handler_once_the_receive_pass_ended_the_connection :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.adopted = true
	s.transport.initialized = true
	// A failed transport refuses the reset the phase deadline asks for, which
	// ends the connection inside the receive pass.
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

// Every slot held by a cancelled request whose QPACK cancellation still waits
// (reachable at max_request_streams 128): a unidirectional stream that finds
// no slot is turned away like a request, within the glitch budget, and the
// connection goes on. H3_INTERNAL_ERROR is for this stack's own faults.
@(test)
h3_full_table_turns_a_unidirectional_stream_away_within_the_glitch_budget :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	p := open_live_pair(t, s)
	defer close_live_pair(p)

	for i in 0 ..< LIVE_STREAMS {
		slot := live_in_stream(s, u64(4000 + 4 * i))
		live_release(s, slot, .Local)
		slot.cancel_pending = true
	}

	grease := [?]u8{0x21, 0x00}
	n, we := quic.write(p.client, 2, grease[:], false)
	assert(we == .None && n == len(grease))
	_, _ = pair_post(p, p.client)
	assert(pair_deliver(p) == .None)
	live_receive_application(s)
	testing.expect(t, !s.dead, s.reason)
	stopped := false

	for b in s.transport.bufs {
		if b.used && b.id == 2 {
			stopped = b.want_stop
		}
	}

	testing.expect(t, stopped, "stream 2 was not asked to stop")
	testing.expect_value(t, s.unproductive_left, UNPRODUCTIVE_FRAMES - 1)
	testing.expect(t, live_stream_abandoned(s, 2), "stream 2 would get a slot later")
}

// A stream buffer the parser could not consume at all is a bound of this
// endpoint the peer's input passed: the connection closes with
// H3_EXCESSIVE_LOAD (RFC 9114 section 8.1), not H3_INTERNAL_ERROR.
@(test)
h3_unparsable_full_stream_buffer_closes_with_excessive_load :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	p := open_live_pair(t, s)
	defer close_live_pair(p)
	slot := live_in_stream(s, 0)
	assert(live_slot_buffer(s, slot))
	defer live_slot_free(s, slot)
	slot.contig = len(slot.buf)
	octet := [?]u8{0x00}
	n, we := quic.write(p.client, 0, octet[:], false)
	assert(we == .None && n == 1)
	_, _ = pair_post(p, p.client)
	assert(pair_deliver(p) == .None)
	live_receive_application(s)
	testing.expect(t, s.dead && strings.has_prefix(s.reason, "frame limit"), s.reason)
	testing.expect_value(t, s.transport.close_error, u64(Error_Code.H3_Excessive_Load))
}

// A request the connection ended under is released for why it ended: a clean
// CONNECTION_CLOSE from the peer (H3_NO_ERROR, or the transport's NO_ERROR) is
// .Peer_Closed; a close with an error, or no close from the peer, stays
// .Connection; a reason other than .Connection is kept.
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
		server := new(Live)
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
		slot^ = {
			used       = true,
			id         = 0,
			opened     = true,
			dispatched = true,
			request    = {id = 0},
		}

		live_release(server, slot, row.reason)
		testing.expectf(t, probe.released == 1, "row %d: released once", i)
		testing.expectf(t, probe.reason == row.want, "row %d: %v, want %v", i, probe.reason, row.want)
	}
}

// A connection is handed the monotonic clock in microseconds, and its times
// come back on transport_now's milliseconds rounded up, so a wait for one
// never ends early.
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

// A duration becomes microseconds rounded up, so a deadline is never early.
@(test)
duration_us_rounds_up_to_the_microsecond :: proc(t: ^testing.T) {
	testing.expect_value(t, duration_us(0), i64(0))
	testing.expect_value(t, duration_us(1), i64(1))
	testing.expect_value(t, duration_us(time.Microsecond), i64(1))
	testing.expect_value(t, duration_us(300 * time.Millisecond + 500), i64(300_001))
	testing.expect_value(t, duration_us(-1), i64(0))
	testing.expect_value(t, duration_us(-time.Microsecond - 1), i64(-1))
}

// What wipe_block_handler answers: a head alone, a head and a body, or a
// head, a body and trailers. Each part is longer than the frame written into
// the response wire before it, so each answer's last write to the wire
// reaches furthest, and its used mark alone covers it.
Wipe_Block_Answer :: enum {
	Head,
	Body,
	Trailers,
	// A producer that writes all of its destination and reports less.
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
	response.status = 200
	response.headers = headers[:]
	if probe.answer == .Body || probe.answer == .Trailers do response.body = wipe_block_body[:]
	if probe.answer == .Trailers do response.trailers = trailers[:]
	if probe.answer == .Streamed do response.stream = { data = probe, next = wipe_block_scribble }
	return .Ready
}

// Writes all of dst, then reports one octet a call, three calls, then Done.
wipe_block_scribble :: proc(data: rawptr, dst: []u8) -> (int, Stream_Status) {
	probe := cast(^Wipe_Block_Probe)data
	mem.set(raw_data(dst), 'S', len(dst))
	probe.streamed += 1
	if probe.streamed > 3 do return 0, .Done
	return 1, .Chunk
}

// Writes all of dst and reports nothing yet.
wipe_block_scribble_pending :: proc(data: rawptr, dst: []u8) -> (int, Stream_Status) {
	mem.set(raw_data(dst), 'S', len(dst))
	return 0, .Pending
}

// A producer may write anywhere in the destination it is given, whatever it
// reports: what it wrote past its count, here all of it with .Pending and a
// count of 0, is wiped when the block goes back.
@(test)
h3_producer_scratch_in_the_wire_is_wiped :: proc(t: ^testing.T) {
	pool := request_test_pool(1)
	defer request_test_pool_destroy(&pool)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config = listener_config_default()
	s.config.request_pool = &pool.pool
	slot, _ := live_slot_claim(s, 0)
	assert(live_slot_response_wire(s, slot))
	slot.response.stream = { next = wipe_block_scribble_pending }
	testing.expect_value(t, live_response_fill(s, slot), Response_Fill.Held)
	live_slot_free(s, slot)
	live_slot_clear(s, slot)
	sanitizer.address_unpoison(pool.region)
	link := size_of(budget.Block_Link)
	testing.expect(t, mem.check_zero(pool.region[link:]), "the producer's octets went back with the block")
}

// A request served on the real paths (its stream read into the buffer, its
// head decoded into the field table and octets, its response head, body and
// trailers framed into the wire) gives its request block back wiped: every
// octet it wrote is zero, only the pool's link word may not be. Each used
// mark the paths keep is needed: without the read's, the decode's, or the
// wire's for a head, a body or trailers (each the furthest write of one
// answer), the next request would find this one's octets, its Authorization
// among them.
@(test)
h3_request_block_is_wiped_after_a_served_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	mem.set(&wipe_block_body, 'b', len(wipe_block_body))
	mem.set(&wipe_block_trailer, 't', len(wipe_block_trailer))
	wire := [Wipe_Block_Answer]int{}

	for answer in Wipe_Block_Answer {
		wire[answer] = wipe_block_serve(t, answer)
	}

	testing.expect(t, wire[.Head] < wire[.Body], "the body reaches past the head")
	testing.expect(t, wire[.Body] < wire[.Trailers], "the trailers reach past the body")
}

// Serves one request answered so on a connection whose request pool holds
// one block, checks the block is wiped once given back, and returns how far
// the response wrote into its wire.
wipe_block_serve :: proc(t: ^testing.T, answer: Wipe_Block_Answer) -> int {
	pool := request_test_pool(1)
	defer request_test_pool_destroy(&pool)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config = listener_config_default()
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
		// The application's passes without a socket: the transport's packets
		// go through the pair.
		live_receive_application(s)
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
	if !testing.expectf(t, slot != nil && slot.block != nil, "%v: no block held", answer) do return 0
	testing.expect(t, slot.buf_used > 0 && slot.fields_used > 0 && slot.storage_used > 0, "read and decoded")
	wire := slot.wire_used

	live_release(s, slot, .Completed)
	live_slot_free(s, slot)
	live_slot_clear(s, slot)
	testing.expect_value(t, budget.block_pool_out(&pool.pool), 0)
	// The block is the pool's again, poisoned under the sanitizer: read it as
	// its owner would.
	sanitizer.address_unpoison(pool.region)
	link := size_of(budget.Block_Link)
	testing.expectf(t, mem.check_zero(pool.region[link:]), "%v: the block went back holding the request's octets", answer)
	return wire
}

// The walk over the response accounts that a handler's run brackets
// (live_rate_accounts) is left out when it is at the millisecond of the last
// one: a run of passes, handlers, per-response ticks and payments, accounts
// emptied, slots cleared and claimed again, in random order, over a clock that
// stands, steps a millisecond or jumps but never goes back, leaves every
// account charging as a walk made each time leaves it (rate_accounts_alike).
@(test)
h3_rate_walk_at_the_same_millisecond_changes_nothing :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	slots: [LIVE_SLOT_PAGE]^In_Stream
	shadow: [LIVE_SLOT_PAGE]http.Rate_Account

	for i in 0 ..< LIVE_SLOT_PAGE {
		slot, exhausted := live_slot_claim(s, u64(4 * i))
		testing.expect(t, slot != nil && !exhausted)
		slots[i] = slot
	}

	seed := u64(0x9e3779b97f4a7c15)
	next :: proc(seed: ^u64) -> u64 {
		seed^ = seed^ * 6364136223846793005 + 1442695040888963407
		return seed^ >> 33
	}

	now := i64(1000)
	skipped := 0
	next_id := u64(4 * LIVE_SLOT_PAGE)

	for _ in 0 ..< 40_000 {
		switch next(&seed) % 7 {
		case 0:
			// The clock stands, steps a millisecond, or jumps (a stalled
			// turn); it never goes back, which the walk's argument needs.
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
			// A handler's run: ticked before, skipped after.
			skip := next(&seed) % 2 == 1
			walked := s.rate_walked && s.rate_walked_ms == now
			if walked { skipped += 1 }
			live_rate_accounts(s, now, skip)

			for slot, i in slots {
				if !slot.rate_started { continue }
				if skip {
					http.rate_skip(&shadow[i], now * i64(time.Millisecond))
				} else {
					http.rate_tick(&shadow[i], now * i64(time.Millisecond), shadow[i].waiting)
				}
			}
		case 3:
			// A response's own tick (live_response_rate): a refused write
			// starts its account, as live_write_response does, then the
			// octets taken pay it down at its rate.
			i := int(next(&seed) % LIVE_SLOT_PAGE)
			blocked := next(&seed) % 2 == 1
			if blocked { slots[i].rate_started = true }
			slots[i].rate.rate, shadow[i].rate = 1000, 1000
			slots[i].rate.grace, shadow[i].grace = time.Second, time.Second
			http.rate_tick(&slots[i].rate, now * i64(time.Millisecond), blocked)
			http.rate_tick(&shadow[i], now * i64(time.Millisecond), blocked)
			octets := i64(next(&seed) % 3000)
			http.rate_pay(&slots[i].rate, octets)
			http.rate_pay(&shadow[i], octets)
		case 4:
			// The rule turned off for a response (a negative rate): its
			// account is emptied, as live_response_rate does.
			i := int(next(&seed) % LIVE_SLOT_PAGE)
			slots[i].rate = {}
			shadow[i] = {}
		case 5:
			// A slot cleared and claimed again for the next stream: the
			// lowest free slot, the same one, with an empty account.
			i := int(next(&seed) % LIVE_SLOT_PAGE)
			live_slot_clear(s, slots[i])
			slot, exhausted := live_slot_claim(s, next_id)
			next_id += 4
			testing.expect(t, slot == slots[i] && !exhausted, "not the slot cleared")
			shadow[i] = {}
		case 6:
			// Another account's tick at the same time, refused or not.
			i := int(next(&seed) % LIVE_SLOT_PAGE)
			http.rate_tick(&slots[i].rate, now * i64(time.Millisecond), slots[i].rate_blocked)
			http.rate_tick(&shadow[i], now * i64(time.Millisecond), slots[i].rate_blocked)
		}

		for slot, i in slots {
			if !rate_accounts_alike(slot.rate, shadow[i]) {
				testing.expect_value(t, slot.rate, shadow[i])
				return
			}
		}
	}

	testing.expect(t, skipped > 1000, "the run never repeated a millisecond")
}

// Whether two accounts charge alike from here on: the same rate, grace, debt,
// charge and gate, and the same last tick while waiting. An account not
// waiting is charged nothing at its next tick whatever its last tick was, and
// the tick that starts a wait sets it.
rate_accounts_alike :: proc(a, b: http.Rate_Account) -> bool {
	if a.rate != b.rate { return false }
	if a.grace != b.grace { return false }
	if a.debt != b.debt { return false }
	if a.charged != b.charged { return false }
	if a.waiting != b.waiting { return false }

	return !a.waiting || a.last == b.last
}

// A response's head, its body's DATA frames and the stream's end go to the
// transport together: live_response_fill puts each frame behind the head on
// the wire (the body copied once, behind a header of its minimal length), and
// the write that takes the last octets carries the end, as nginx sends a
// response's header and body as one chain. Bodies of 13 octets (a one-octet
// DATA length) and 100 (two octets) are checked.
@(test)
h3_response_head_body_and_end_leave_in_one_write :: proc(t: ^testing.T) {
	for size in ([]int{13, 100}) {
		p := open_pair(t)
		s := new(Live)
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
		slot.response.status = 200
		slot.response.body = body
		assert(live_slot_response_wire(s, slot))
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
