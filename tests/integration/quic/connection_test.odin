package tests

import "core:bytes"
import "core:crypto"
import "core:crypto/aes"
import "core:crypto/ed25519"
import "core:crypto/sha2"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:fmt"
import "base:runtime"
import "core:mem"
import "core:net"
import "core:sys/posix"
import "core:strings"
import "core:testing"
import "core:time"
import "shared:async"
import rt "shared:async/runtime"
import "shared:async/quic"
import sim "../../support/quic_sim"
import "shared:async/tls"

// Two conn endpoints on the sim. This is not an independent QUIC peer.
// Linux is not run from this suite.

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
	block, _, decode_error := pem.decode(#load("../../testdata/credentials/leaf.pem"))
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
	testing.expect_value(t, he, nil)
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
	if added, roots_error := tls.cert_pool_parse(&f.pool, #load("../../testdata/credentials/root.pem")); !added || roots_error != nil {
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

open_pair :: proc(
	t: ^testing.T,
	limits: quic.Recovery_Limits,
	full_size: bool,
	windows: quic.Stream_Windows = {},
	raise_stream_limits := false,
	zero_client_cid := false,
) -> ^Pair {
	p := new(Pair)
	p.flight = build_flight(t)
	p.client = new(quic.Connection)
	p.server = new(quic.Connection)
	local_storage := [?]u8{1, 2, 3, 4, 5, 6, 7, 8}
	peer := [?]u8{8, 7, 6, 5, 4, 3, 2, 1}
	// A client may use zero-length connection IDs (RFC 9000 section 5.1).
	local := local_storage[:0] if zero_client_cid else local_storage[:]
	testing.expect_value(
		t,
		quic.connection_init(
			p.client,
			{
				role = .Client,
				local_cid = local[:],
				peer_cid = peer[:],
				material = material_of(p.flight),
				limits = limits,
				windows = windows,
				raise_stream_limits = raise_stream_limits,
				max_datagram = 1200,
				full_size = full_size,
			},
		),
		.None,
	)
	testing.expect_value(
		t,
		quic.connection_init(
			p.server,
			{
				role = .Server,
				local_cid = peer[:],
				peer_cid = local[:],
				material = material_of(p.flight),
				limits = limits,
				windows = windows,
				raise_stream_limits = raise_stream_limits,
				max_datagram = 1200,
				full_size = full_size,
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

endpoint :: proc(c: ^quic.Connection, p: ^Pair) -> (sim.Address, sim.Address) {
	if c == p.client {
		return {peer = 1, path = 1}, {peer = 2, path = 2}
	}
	return {peer = 2, path = 2}, {peer = 1, path = 1}
}

// The link counts milliseconds; a connection's clock counts microseconds.
us :: proc(tick: sim.Tick) -> i64 {
	return i64(tick) * quic.MICROS
}

// A connection's time on the link's clock, rounded up.
tick_of :: proc(at: i64) -> sim.Tick {
	return sim.Tick((at + quic.MICROS - 1) / quic.MICROS)
}

post :: proc(p: ^Pair, c: ^quic.Connection, plan: sim.Plan) -> (int, quic.Connection_Error) {
	// On the heap: small_stack_run drives a pair on a small stack.
	buf := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	defer delete(buf)
	n, err := quic.pump(c, us(p.link.now), buf[:])
	if err != .None || n == 0 {
		return n, err
	}
	src, dst := endpoint(c, p)
	if sim.send(&p.link, src, dst, buf[:n], plan) != .None {
		return n, .Failed
	}
	return n, .None
}

deliver :: proc(p: ^Pair, until: i64) -> quic.Connection_Error {
	// On the heap: small_stack_run drives a pair on a small stack.
	buf := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	defer delete(buf)
	for {
		ev, ok, err := sim.step(&p.link, sim.Tick(until), buf[:])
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
		e := quic.ingest(target, us(ev.at), ev.source.path, buf[:ev.size])
		if e != .None && e != .Discarded {
			return e
		}
	}
}

settle :: proc(t: ^testing.T, p: ^Pair) {
	// .Congestion: the pacer holds the rest back until its timer.
	sent_ok :: proc(e: quic.Connection_Error) -> bool {return e == .None || e == .Congestion}
	for _ in 0 ..< 256 {
		if quic.established(p.client) && quic.established(p.server) && p.link.stats.packets == 0 {
			cn, ce := post(p, p.client, {})
			sn, se := post(p, p.server, {})
			if !sent_ok(ce) || !sent_ok(se) {
				testing.expect(t, false, p.client.reason)
				return
			}
			if cn == 0 && sn == 0 && !pace(p) {
				return
			}
		} else {
			_, ce := post(p, p.client, {})
			_, se := post(p, p.server, {})
			if !sent_ok(ce) || !sent_ok(se) {
				testing.expect(t, false, p.client.reason)
				return
			}
		}
		de := deliver(p, i64(p.link.now))
		if de != .None {
			testing.expect(t, false, p.client.reason)
			return
		}
	}
	testing.expect(t, false, "settle")
}

// Moves the link's clock to the earliest pacing timer and lets that side send
// what its pacer held back. False when no pacer holds anything.
pace :: proc(p: ^Pair) -> bool {
	first: ^quic.Connection
	at: i64
	for c in ([2]^quic.Connection{p.client, p.server}) {
		timer := quic.connection_timer(c, us(p.link.now))
		if timer.armed && timer.kind == .Pacing && (first == nil || timer.at < at) {
			first = c
			at = timer.at
		}
	}
	if first == nil {
		return false
	}
	p.link.now = max(p.link.now, tick_of(at))
	// On the heap: small_stack_run drives a pair on a small stack.
	buf := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	defer delete(buf)
	n, e := quic.connection_on_timeout(first, us(p.link.now), buf[:])
	if e == .None && n > 0 {
		src, dst := endpoint(first, p)
		_ = sim.send(&p.link, src, dst, buf[:n], {})
	}
	return true
}

@(test)
conn_establishes_and_exchanges_streams :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	testing.expect(t, quic.established(p.client) && quic.established(p.server))
	payload := [?]u8{'p', 'i', 'n', 'g'}
	reply := [?]u8{'p', 'o', 'n', 'g'}
	n, we := quic.write(p.client, 0, payload[:], true)
	testing.expect(t, we == .None && n == len(payload))
	n, we = quic.write(p.server, 1, reply[:], true)
	testing.expect(t, we == .None && n == len(reply))
	settle(t, p)
	got: [8]u8
	rn, fin, re := quic.read(p.server, 0, got[:])
	testing.expect(t, re == .None && fin && rn == len(payload) && bytes.equal(got[:rn], payload[:]))
	rn, fin, re = quic.read(p.client, 1, got[:])
	testing.expect(t, re == .None && fin && rn == len(reply) && bytes.equal(got[:rn], reply[:]))
}

// RFC 9002 section 6.2.2.1: a client whose Initial was acknowledged has
// nothing ack-eliciting in flight, yet the server may be blocked on its
// anti-amplification limit. The client arms the PTO from the event that set
// the timer and sends a probe when it fires, after one PTO rather than at the
// idle timeout. Looking at the timer later must not push the deadline back.
@(test)
conn_client_sends_an_anti_deadlock_probe_after_one_pto :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	_, ce := post(p, p.client, {delay = 20})
	testing.expect_value(t, ce, .None)
	p.link.now = 20
	testing.expect_value(t, deliver(p, 20), .None)
	// The server's first datagram acknowledges the Initial; every later one
	// is lost, as if the server had reached its amplification limit.
	_, se := post(p, p.server, {delay = 20})
	testing.expect_value(t, se, .None)
	p.link.now = 40
	testing.expect_value(t, deliver(p, 40), .None)
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	for _ in 0 ..< 8 {
		n, e := quic.pump(p.client, 40, buf[:])
		testing.expect_value(t, e, .None)
		if n == 0 {
			break
		}
	}
	testing.expect(t, !quic.established(p.client))
	timer := quic.connection_timer(p.client, 40)
	testing.expect(t, timer.armed && !timer.idle, "the client arms a PTO, not only the idle timeout")
	testing.expect(
		t,
		timer.kind == .Anti_Deadlock_Initial || timer.kind == .Anti_Deadlock_Handshake,
		"nothing ack-eliciting is in flight",
	)
	at := timer.at
	testing.expect(t, at > 40)
	for now in ([]i64{41, at - 1, at, at + 500}) {
		later := quic.connection_timer(p.client, now)
		testing.expect(t, later.armed && !later.idle)
		testing.expect_value(t, later.at, at)
	}
	_, early := quic.connection_on_timeout(p.client, at - 1, buf[:])
	testing.expect_value(t, early, .Not_Ready)
	n, te := quic.connection_on_timeout(p.client, at, buf[:])
	testing.expect_value(t, te, .None)
	testing.expect(t, n > 0, "the anti-deadlock probe is sent")
	testing.expect_value(t, quic.connection_stats(p.client).pto_count, 1)
	// The next one is backed off and runs from this timeout.
	next := quic.connection_timer(p.client, at + 1)
	testing.expect(t, next.armed && !next.idle && next.at > at)
}

@(test)
conn_loss_duplicate_reorder_stall_and_timers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	// Drop the first ClientHello. The PTO resends it and the handshake completes.
	_, ce := post(p, p.client, {drop = true})
	testing.expect_value(t, ce, .None)
	timer := quic.connection_timer(p.client, us(p.link.now))
	testing.expect(t, timer.armed)
	early_buf: [1200]u8
	_, early := quic.connection_on_timeout(p.client, timer.at - 1, early_buf[:])
	testing.expect_value(t, early, .Not_Ready)
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, te := quic.connection_on_timeout(p.client, timer.at, buf[:])
	testing.expect(t, te == .None && n > 0)
	src, dst := endpoint(p.client, p)
	testing.expect_value(t, sim.send(&p.link, src, dst, buf[:n], {}), .None)
	p.link.now = tick_of(timer.at)
	for _ in 0 ..< 48 {
		if quic.established(p.client) && quic.established(p.server) {
			break
		}
		_, ce = post(p, p.client, {})
		_, se := post(p, p.server, {})
		testing.expect(t, ce == .None && se == .None, p.server.reason)
		testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	}
	testing.expect(t, quic.established(p.client) && quic.established(p.server), p.client.reason)
	settle(t, p)

	// The dropped ClientHello already entered recovery at this tick.
	// A later loss reduces the window only after that epoch.
	p.link.now += 1000
	before := quic.connection_stats(p.client)
	testing.expect_value(t, quic.queue_ping(p.client), .None)
	_, ce = post(p, p.client, {delay = 100000})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, quic.queue_ping(p.client), .None)
	_, ce = post(p, p.client, {})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	_, se := post(p, p.server, {})
	testing.expect_value(t, se, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	loss := quic.connection_timer(p.client, us(p.link.now))
	testing.expect(t, loss.armed && loss.kind == .Loss)
	_, early = quic.connection_on_timeout(p.client, loss.at - 1, buf[:])
	testing.expect_value(t, early, .Not_Ready)
	_, te = quic.connection_on_timeout(p.client, loss.at, buf[:])
	testing.expect_value(t, te, .None)
	after := quic.connection_stats(p.client)
	testing.expect(t, after.in_recovery && after.congestion_window < before.congestion_window)

	// Duplication counts both datagrams and does not double the stream bytes.
	wn, we := quic.write(p.client, 0, []u8{9, 9}, true)
	testing.expect(t, we == .None && wn == 2)
	received := quic.connection_stats(p.server).path_received
	_, ce = post(p, p.client, {duplicate = true, duplicate_delay = 0})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	got: [4]u8
	rn, fin, re := quic.read(p.server, 0, got[:])
	testing.expect(t, re == .None && fin && rn == 2 && got[0] == 9 && got[1] == 9)
	rn, _, re = quic.read(p.server, 0, got[:])
	testing.expect(t, re == .None && rn == 0)
	testing.expect(t, quic.connection_stats(p.server).path_received >= received + 2)

	// Reordering still produces one contiguous ACK range.
	testing.expect_value(t, quic.queue_ping(p.client), .None)
	_, ce = post(p, p.client, {delay = 30})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, quic.queue_ping(p.client), .None)
	_, ce = post(p, p.client, {delay = 5})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now) + 30), .None)
	lo, hi, ready := quic.connection_pending_ack(p.server, .Application)
	testing.expect(t, ready && hi >= lo && hi - lo >= 1)

	// A stalled peer arms a PTO probe.
	testing.expect_value(t, quic.queue_ping(p.server), .None)
	_, se = post(p, p.server, {drop = true})
	testing.expect_value(t, se, .None)
	pto := quic.connection_timer(p.server, us(p.link.now))
	testing.expect(t, pto.armed)
	model_timer := quic.recovery_loss_detection_timer(&p.server.model, us(p.link.now))
	testing.expect(t, model_timer.armed && model_timer.at == pto.at && model_timer.kind == pto.kind)
	_, te = quic.connection_on_timeout(p.server, pto.at, buf[:])
	testing.expect(t, te == .None && quic.connection_stats(p.server).pto_count >= 1)

	handle, serr := sim.schedule(&p.link, 1, p.link.now, 7)
	testing.expect_value(t, serr, .None)
	testing.expect(t, sim.cancel(&p.link, handle))
	_, bad := sim.schedule(&p.link, 1, p.link.now - 1, 0)
	testing.expect_value(t, bad, .Invalid_Time)
}

@(test)
conn_flow_reset_close_congestion_and_bounds :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	tight := wide_limits()
	tight.max_data = 4
	tight.max_stream_data = 4
	p := open_pair(t, tight, false)
	n, fe := quic.write(p.client, 0, []u8{1, 2, 3, 4, 5}, false)
	testing.expect(t, fe == .Flow_Control && n == 0 && quic.connection_stats(p.client).bytes_in_flight == 0)
	wn, we := quic.write(p.client, 0, []u8{1, 2, 3, 4}, false)
	testing.expect(t, we == .None && wn == 4)
	close_pair(p)

	p = open_pair(t, wide_limits(), false)
	settle(t, p)
	wn, we = quic.write(p.client, 0, []u8{'a', 'b'}, false)
	testing.expect(t, we == .None && wn == 2)
	settle(t, p)
	testing.expect_value(t, quic.reset_stream(p.client, 0), .None)
	settle(t, p)
	reset_buf: [8]u8
	_, _, re := quic.read(p.server, 0, reset_buf[:])
	testing.expect_value(t, re, .Protocol)
	testing.expect_value(t, quic.close(p.client), .None)
	_, ce := post(p, p.client, {})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	testing.expect(t, p.server.phase == .Draining)
	sn, se := post(p, p.server, {})
	testing.expect(t, se == .None && sn == 0)
	st := quic.connection_stats(p.server)
	testing.expect(t, st.closed && st.retained == 0)
	drain := quic.connection_timer(p.server, us(p.link.now))
	testing.expect(t, drain.armed)
	drain_buf: [8]u8
	_, se = quic.connection_on_timeout(p.server, drain.at - 1, drain_buf[:])
	testing.expect(t, se == .None && p.server.phase == .Draining)
	_, se = quic.connection_on_timeout(p.server, drain.at, drain_buf[:])
	testing.expect(t, se == .None && p.server.phase == .Closed)
	_, se = quic.pump(p.server, drain.at, drain_buf[:])
	testing.expect_value(t, se, .Closed)
	close_pair(p)

	p = open_pair(t, wide_limits(), true)
	settle(t, p)
	hit := false
	cwnd := quic.connection_stats(p.client).congestion_window
	for id: u64 = 0; id < 128; id += 4 {
		_, write_error := quic.write(p.client, id, []u8{1}, true)
		if write_error != .None {
			break
		}
		_, pe := post(p, p.client, {drop = true})
		if pe == .Congestion {
			hit = true
			break
		}
		testing.expect_value(t, pe, .None)
		flight := quic.connection_stats(p.client)
		testing.expect(t, flight.bytes_in_flight <= flight.congestion_window)
		if flight.bytes_in_flight > cwnd {
			cwnd = flight.congestion_window
		}
	}
	testing.expect(t, hit && quic.connection_stats(p.client).bytes_in_flight <= quic.connection_stats(p.client).congestion_window)
	close_pair(p)

	p = open_pair(t, wide_limits(), false)
	_, ce = post(p, p.client, {})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, 0), .None)
	testing.expect(t, !p.server.model.address_validated)
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	now: i64
	limited := false
	for _ in 0 ..< 24 {
		_, err := quic.pump(p.server, now, buf[:])
		if err == .Anti_Amplification {
			limited = true
			break
		}
		testing.expect_value(t, err, .None)
		timer := quic.connection_timer(p.server, now)
		if !timer.armed || timer.at <= now {
			now += 1
			continue
		}
		_, err = quic.connection_on_timeout(p.server, timer.at - 1, buf[:])
		testing.expect_value(t, err, .Not_Ready)
		_, err = quic.connection_on_timeout(p.server, timer.at, buf[:])
		now = timer.at
		if err == .Anti_Amplification {
			limited = true
			break
		}
		testing.expect_value(t, err, .None)
	}
	testing.expect(t, limited && !p.server.model.address_validated)
	testing.expect(t, p.server.model.path_sent <= 3 * p.server.model.path_received)

	big: [quic.CONNECTION_STREAM_BYTES + 1]u8
	werr: quic.Connection_Error
	wn, werr = quic.write(p.client, 0, big[:], false)
	testing.expect(t, werr == .Capacity && wn == 0)
	live := quic.connection_stats(p.client).live_packets
	testing.expect_value(t, quic.connection_inject_allocation_failure(p.client, 1), .None)
	due := quic.connection_timer(p.client, now)
	testing.expect(t, due.armed)
	fire_at := due.at if due.at > now else now
	_, aerr := quic.connection_on_timeout(p.client, fire_at, buf[:])
	testing.expect_value(t, aerr, .Allocation)
	testing.expect_value(t, quic.connection_stats(p.client).live_packets, live)

	prev := context.allocator
	context.allocator = mem.nil_allocator()
	_, werr = quic.write(p.client, 0, []u8{1, 2, 3}, false)
	testing.expect_value(t, werr, .None)
	rn, _, rerr := quic.read(p.client, 1, buf[:4])
	testing.expect(t, rerr == .None && rn == 0)
	context.allocator = prev
	close_pair(p)
}

@(test)
conn_cancel_version_path_and_key_update :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	saved: [1200]u8
	sn, se := quic.pump(p.client, us(p.link.now), saved[:])
	if se != .None || sn == 0 {
		testing.expect_value(t, quic.queue_ping(p.client), .None)
		sn, se = quic.pump(p.client, us(p.link.now), saved[:])
	}
	testing.expect(t, se == .None && sn > 0)
	phase := p.server.phase
	vn: [64]u8
	vn_n, ve := quic.version_negotiation_encode(
		vn[:],
		p.server.local_cid[:p.server.local_cid_len],
		p.client.local_cid[:p.client.local_cid_len],
		[]u32{0x00000001},
		0,
	)
	testing.expect_value(t, ve, .None)
	same := p.server.model.path
	testing.expect_value(t, quic.ingest(p.server, us(p.link.now), same, vn[:vn_n]), .Discarded)
	testing.expect(t, p.server.phase == phase)
	// Long header, version 2, current path. A short header has no version field.
	dcid := p.server.local_cid[:p.server.local_cid_len]
	scid := p.client.local_cid[:p.client.local_cid_len]
	v2: [40]u8
	v2[0] = 0xc0
	v2[1], v2[2], v2[3], v2[4] = 0, 0, 0, 2
	v2[5] = u8(len(dcid))
	copy(v2[6:], dcid)
	at := 6 + len(dcid)
	v2[at] = u8(len(scid))
	copy(v2[at + 1:], scid)
	v2n := at + 1 + len(scid)
	testing.expect_value(t, quic.ingest(p.server, us(p.link.now), same, v2[:v2n]), .Discarded)
	testing.expect(t, p.server.phase == phase && p.server.model.address_validated)

	validated := p.server.model.address_validated
	testing.expect(t, validated)
	testing.expect_value(t, quic.ingest(p.server, us(p.link.now), 99, saved[:sn]), .None)
	testing.expect(t, !p.server.model.address_validated)

	testing.expect_value(t, quic.update_keys(p.client), .None)
	testing.expect(t, p.client.hs.one_rtt_write.update_pending)
	testing.expect_value(t, quic.queue_ping(p.client), .None)
	_, ce := post(p, p.client, {})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	testing.expect(t, !p.server.hs.one_rtt_read.update_pending)
	_, se = post(p, p.server, {})
	testing.expect_value(t, se, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	testing.expect(t, !p.client.hs.one_rtt_write.update_pending)

	quic.cancel(p.client)
	_, ce = quic.pump(p.client, us(p.link.now), saved[:])
	testing.expect_value(t, ce, .Cancelled)
	_, _, re := quic.read(p.client, 0, saved[:1])
	testing.expect_value(t, re, .Cancelled)
}

// Moves one datagram from each endpoint in turn, starting with the first.
key_update_rounds :: proc(t: ^testing.T, p: ^Pair, first: ^quic.Connection, rounds: int) {
	from := first
	for _ in 0 ..< rounds {
		_, e := post(p, from, {})
		testing.expect_value(t, e, .None)
		testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
		from = p.server if from == p.client else p.client
	}
}

// Writes four bytes on a new stream each way and reads them back intact.
key_update_exchange :: proc(t: ^testing.T, p: ^Pair, client_id, server_id: u64) {
	payload := [?]u8{'p', 'i', 'n', 'g'}
	reply := [?]u8{'p', 'o', 'n', 'g'}
	n, we := quic.write(p.client, client_id, payload[:], true)
	testing.expect(t, we == .None && n == len(payload))
	n, we = quic.write(p.server, server_id, reply[:], true)
	testing.expect(t, we == .None && n == len(reply))
	settle(t, p)
	got: [8]u8
	rn, fin, re := quic.read(p.server, client_id, got[:])
	testing.expect(t, re == .None && fin && rn == len(payload) && bytes.equal(got[:rn], payload[:]))
	rn, fin, re = quic.read(p.client, server_id, got[:])
	testing.expect(t, re == .None && fin && rn == len(reply) && bytes.equal(got[:rn], reply[:]))
}

// The client starts a key update and the server must follow it with its send
// keys (RFC 9001 section 6.2).
peer_key_update :: proc(t: ^testing.T, p: ^Pair) {
	before := p.server.hs.one_rtt_write.phase
	testing.expect_value(t, quic.update_keys(p.client), .None)
	testing.expect_value(t, quic.queue_ping(p.client), .None)
	key_update_rounds(t, p, p.client, 3)
	testing.expect(t, p.server.hs.one_rtt_write.phase != before)
	testing.expect_value(t, p.server.hs.one_rtt_write.phase, p.client.hs.one_rtt_write.phase)
}

@(test)
peer_started_key_update_updates_both_directions :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	peer_key_update(t, p)
	key_update_exchange(t, p, 0, 1)
}

// Whether c's 1-RTT AES contexts hold no key: never keyed, or wiped.
ciphers_wiped :: proc(c: ^quic.Connection) -> bool {
	bytes_of := (cast([^]u8)&c.ciphers)[:size_of(c.ciphers)]

	return crypto.is_zero_constant_time(bytes_of) == 1
}

// Once established, a connection's packets key no AES: the 1-RTT keys'
// contexts were keyed when the keys were installed, and are keyed again only
// when they change. Across a key update each side keys its new write keys
// once (GCM and header protection), and its read keys' generation after the
// next once, the next having been keyed ahead. No context is ever found
// stale when a packet needs it (the install keyed it), and close and destroy
// wipe them.
@(test)
established_packets_key_no_aes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	stale := quic.aes_stale_keyings
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	testing.expect(t, ciphers_wiped(p.client) && ciphers_wiped(p.server))
	settle(t, p)
	testing.expect(t, p.client.ciphers.read.keyed && p.server.ciphers.write.keyed)
	testing.expect(t, p.client.ciphers.read_generations.has_next)
	before := quic.aes_keyings
	key_update_exchange(t, p, 0, 1)
	testing.expect_value(t, quic.aes_keyings - before, 0)
	before = quic.aes_keyings
	peer_key_update(t, p)
	testing.expect_value(t, quic.aes_keyings - before, 2 * 2 + 2)
	before = quic.aes_keyings
	key_update_exchange(t, p, 4, 5)
	testing.expect_value(t, quic.aes_keyings - before, 0)
	testing.expect_value(t, quic.aes_stale_keyings, stale)
	quic.cancel(p.client)
	testing.expect(t, ciphers_wiped(p.client))
	quic.connection_destroy(p.server)
	testing.expect(t, ciphers_wiped(p.server))
}

@(test)
follow_key_update_failure_closes_with_internal_error :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	testing.expect_value(t, quic.update_keys(p.client), .None)
	testing.expect_value(t, quic.queue_ping(p.client), .None)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, pe := quic.pump(p.client, us(p.link.now), packet[:])
	testing.expect(t, n > 0 && pe == .None)
	// The server cannot derive the keys it must follow the update with.
	p.server.hs.one_rtt_write.has_secret = false
	testing.expect_value(t, quic.ingest(p.server, us(p.link.now), p.server.model.path, packet[:n]), .Protocol)
	testing.expect_value(t, p.server.phase, .Failed)
	testing.expect_value(t, p.server.fail_code, u64(0x1))
	n, pe = quic.pump(p.server, us(p.link.now), packet[:])
	testing.expect(t, n > 0)
}

@(test)
peer_update_while_ours_is_pending_still_converges :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	peer_key_update(t, p)
	// The server's own update, made to follow the first one, still awaits its
	// acknowledgment when the client updates again (RFC 9001 section 6.5).
	testing.expect(t, p.server.hs.one_rtt_write.update_pending)
	testing.expect_value(t, quic.update_keys(p.client), .None)
	testing.expect_value(t, quic.queue_ping(p.client), .None)
	// The server's PING makes the client acknowledge a packet sent under the
	// server's pending keys, which confirms them and lets it follow again.
	testing.expect_value(t, quic.queue_ping(p.server), .None)
	key_update_rounds(t, p, p.client, 4)
	testing.expect_value(t, p.server.hs.one_rtt_write.phase, p.client.hs.one_rtt_write.phase)
	key_update_exchange(t, p, 0, 1)
}

// RFC 9002 section 6.2.4: a PTO sends an ack-eliciting probe. A client with
// as many packets in flight as its table holds (CONNECTION_PACKETS) whose
// acknowledgements were all lost still sends one: without it nothing reaches
// the server, whose next packets carry no ACK (it sent those already), and
// the connection waits out its idle timeout.
@(test)
conn_pto_probe_goes_out_with_every_packet_slot_in_flight :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	// Windows as HTTP/3 sizes them, wide enough to keep the table full.
	p := open_pair(t, wide_limits(), false, {send = 256 * 1024, recv = 1 << 20, allocator = context.allocator})
	defer close_pair(p)
	settle(t, p)
	data := make([]u8, 1 << 20)
	defer delete(data)
	written := 0
	now := us(p.link.now)
	// The paths the link gives each side's datagrams (endpoint).
	client, server := u32(1), u32(2)
	buf, reply: [quic.CONNECTION_MAX_DATAGRAM]u8
	// A congestion window wider than the table: the table is the limit. The
	// server takes every packet in; each of its ACKs is lost.
	p.client.model.congestion_window = 1 << 20
	full := false
	for _ in 0 ..< 10_000 {
		for written < len(data) {
			n, e := quic.write(p.client, 0, data[written:min(written + 1000, len(data))], false)
			if e != .None || n == 0 {
				break
			}
			written += n
		}
		n, e := quic.pump(p.client, now, buf[:])
		if e == .None && n > 0 {
			testing.expect_value(t, quic.ingest(p.server, now, client, buf[:n]), quic.Connection_Error.None)
			continue
		}
		if quic.connection_stats(p.client).live_packets >= quic.CONNECTION_PACKETS {
			full = true
			break
		}
		timer := quic.connection_timer(p.client, now)
		if !timer.armed || timer.kind != .Pacing {
			break
		}
		now = max(now, timer.at)
		if tn, te := quic.connection_on_timeout(p.client, now, buf[:]); te == .None && tn > 0 {
			testing.expect_value(t, quic.ingest(p.server, now, client, buf[:tn]), quic.Connection_Error.None)
		}
	}
	if !testing.expect(t, full, "the client's packet table fills") {
		return
	}
	// Every acknowledgement of those packets is lost.
	for {
		sn, se := quic.pump(p.server, now, reply[:])
		if se != .None || sn == 0 {
			break
		}
	}
	timer := quic.connection_timer(p.client, now)
	testing.expect(t, timer.armed && !timer.idle && timer.kind != .Loss, "a PTO is armed")
	probe, pe := quic.connection_on_timeout(p.client, max(now, timer.at), buf[:])
	testing.expect_value(t, pe, quic.Connection_Error.None)
	if !testing.expect(t, probe > 0, "the PTO sends a probe") {
		return
	}
	now = max(now, timer.at)
	testing.expect_value(t, quic.ingest(p.server, now, client, buf[:probe]), quic.Connection_Error.None)
	// The server acknowledges the probe, and with it the packets before it.
	acked := false
	for {
		sn, se := quic.pump(p.server, now + 30 * quic.MICROS, reply[:])
		if se != .None || sn == 0 {
			break
		}
		_ = quic.ingest(p.client, now + 30 * quic.MICROS, server, reply[:sn])
		acked = true
	}
	testing.expect(t, acked, "the server answers the probe")
	testing.expect(t, quic.connection_stats(p.client).live_packets < quic.CONNECTION_PACKETS / 2, "the ACK frees the client's packet table")
}

@(test)
review_stream_loss_must_retransmit_data :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	data := [?]u8{'l', 'o', 's', 't'}
	n, e := quic.write(p.client, 0, data[:], true)
	assert(n == 4 && e == .None)
	sent, se := post(p, p.client, {drop = true})
	assert(sent > 0 && se == .None)
	for _ in 0 ..< 8 {
		timer := quic.connection_timer(p.client, us(p.link.now))
		if !timer.armed {
			break
		}
		p.link.now = tick_of(timer.at)
		packet: [quic.CONNECTION_MAX_DATAGRAM]u8
		timeout_n, err := quic.connection_on_timeout(p.client, timer.at, packet[:])
		assert(err == .None)
		if timeout_n > 0 {
			src, dst := endpoint(p.client, p)
			assert(sim.send(&p.link, src, dst, packet[:timeout_n], {}) == .None)
		}
		assert(deliver(p, i64(p.link.now)) == .None)
		settle(t, p)
	}
	got: [8]u8
	rn, fin, re := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 4 && fin && re == .None, "lost STREAM must be retransmitted")
}

@(test)
review_stream_reordering_must_not_fail_connection :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	a := [?]u8{'a'}
	b := [?]u8{'b'}
	n, e := quic.write(p.client, 0, a[:], false)
	assert(n == 1 && e == .None)
	_, se := post(p, p.client, {delay = 100})
	assert(se == .None)
	n, e = quic.write(p.client, 0, b[:], true)
	assert(n == 1 && e == .None)
	_, se = post(p, p.client, {})
	assert(se == .None)
	re := deliver(p, i64(p.link.now))
	testing.expect_value(t, re, .None)
}

@(test)
review_stream_can_continue_after_ack_and_consume :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	a: [256]u8
	for &v in a {v = 'a'}
	n, e := quic.write(p.client, 0, a[:], false)
	assert(n == 256 && e == .None)
	settle(t, p)
	got: [256]u8
	rn, fin, re := quic.read(p.server, 0, got[:])
	assert(rn == 256 && !fin && re == .None)
	settle(t, p)
	b := [?]u8{'b'}
	n, e = quic.write(p.client, 0, b[:], true)
	testing.expect(t, n == 1 && e == .None, "acknowledged consumed stream must regain bounded buffer capacity")
}

@(test)
conn_incremental_sliding_credit_and_bidi_response :: proc(t: ^testing.T) {
	limits := wide_limits()
	limits.max_stream_data = 256
	limits.recv_max_stream_data = 256
	limits.max_data = 256
	limits.recv_max_data = 256
	p := open_pair(t, limits, false)
	defer close_pair(p)
	settle(t, p)
	data: [256]u8
	got: [256]u8
	for round in 0 ..< 16 {
		for &v, i in data {v = u8((round + i) % 251)}
		n, e := quic.write(p.client, 0, data[:], round == 15)
		testing.expect(t, n == 256 && e == .None)
		settle(t, p)
		rn, fin, re := quic.read(p.server, 0, got[:])
		testing.expect(t, rn == 256 && re == .None && fin == (round == 15))
		testing.expect(t, bytes.equal(data[:], got[:]))
		settle(t, p)
		testing.expect_value(t, quic.connection_stats(p.client).retained, 0)
		testing.expect_value(t, quic.connection_stats(p.server).retained, 0)
	}
	response := [?]u8{'o', 'k'}
	n, e := quic.write(p.server, 0, response[:], true)
	testing.expect(t, n == 2 && e == .None)
	settle(t, p)
	rn, fin, re := quic.read(p.client, 0, got[:])
	testing.expect(t, rn == 2 && fin && re == .None)
	// Uni streams use their own stream-ID kind and never permit reverse writes.
	n, e = quic.write(p.client, 2, response[:], true)
	testing.expect(t, n == 2 && e == .None)
	settle(t, p)
	rn, fin, re = quic.read(p.server, 2, got[:])
	testing.expect(t, rn == 2 && fin && re == .None)
	_, e = quic.write(p.server, 2, response[:], true)
	testing.expect_value(t, e, .Protocol)
}

@(test)
conn_reorder_duplicate_fin_and_reset_recovery :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	a := [?]u8{'a', 'b'}
	b := [?]u8{'c', 'd'}
	n, e := quic.write(p.client, 0, a[:], false)
	assert(n == 2 && e == .None)
	_, e = post(p, p.client, {delay = 100, duplicate = true, duplicate_delay = 150})
	assert(e == .None)
	n, e = quic.write(p.client, 0, b[:], true)
	assert(n == 2 && e == .None)
	_, e = post(p, p.client, {})
	assert(e == .None)
	assert(deliver(p, i64(p.link.now)) == .None)
	got: [8]u8
	rn, fin, re := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 0 && !fin && re == .None)
	p.link.now += 100
	assert(deliver(p, i64(p.link.now)) == .None)
	rn, fin, re = quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 4 && fin && re == .None)
	testing.expect(t, bytes.equal(got[:4], []u8{'a', 'b', 'c', 'd'}))
	p.link.now += 50
	assert(deliver(p, i64(p.link.now)) == .None)
	settle(t, p)
	rn, fin, re = quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 0 && fin && re == .None)
	// Lost empty FIN must retry even though it has no payload bytes.
	n, e = quic.write(p.client, 4, nil, true)
	assert(n == 0 && e == .None)
	_, e = post(p, p.client, {drop = true})
	assert(e == .None)
	due := quic.connection_timer(p.client, us(p.link.now))
	assert(due.armed)
	p.link.now = tick_of(due.at)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, e = quic.connection_on_timeout(p.client, due.at, packet[:])
	assert(e == .None)
	if n > 0 {
		src, dst := endpoint(p.client, p)
		assert(sim.send(&p.link, src, dst, packet[:n], {}) == .None)
	}
	assert(deliver(p, i64(p.link.now)) == .None)
	settle(t, p)
	rn, fin, re = quic.read(p.server, 4, got[:])
	testing.expect(t, rn == 0 && fin && re == .None)
	// Reset delivery and sender retention survive a dropped RESET packet.
	n, e = quic.write(p.client, 8, a[:], false)
	assert(n == 2 && e == .None)
	settle(t, p)
	assert(quic.reset_stream(p.client, 8) == .None)
	_, e = post(p, p.client, {drop = true})
	assert(e == .None)
	due = quic.connection_timer(p.client, us(p.link.now))
	assert(due.armed)
	p.link.now = tick_of(due.at)
	n, e = quic.connection_on_timeout(p.client, due.at, packet[:])
	assert(e == .None)
	if n > 0 {
		src, dst := endpoint(p.client, p)
		assert(sim.send(&p.link, src, dst, packet[:n], {}) == .None)
	}
	assert(deliver(p, i64(p.link.now)) == .None)
	settle(t, p)
	_, _, re = quic.read(p.server, 8, got[:])
	testing.expect_value(t, re, .Protocol)
	testing.expect_value(t, quic.connection_stats(p.client).retained, 0)
	quic.cancel(p.client)
	testing.expect_value(t, quic.connection_stats(p.client).retained, 0)
}

// Encode a real protected application packet with an independently selected
// set of frames. No transport model helper constructs or parses its payload.
raw_application_packet :: proc(t: ^testing.T, p: ^Pair, content: []u8, pn_length := 2) -> []u8 {
	packet := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	pn := p.client.model.spaces[2].next_send
	hn, _, he := quic.short_header_encode_v1(
		packet,
		{
			destination_id = p.server.local_cid[:p.server.local_cid_len],
			packet_number = u32(pn),
			packet_number_length = pn_length,
			key_phase = p.client.hs.one_rtt_write.phase != 0,
		},
	)
	assert(he == .None)
	n, e := quic.handshake_payload_seal(&p.client.hs, packet[hn:], packet[:hn], content, .One_RTT, pn)
	assert(e == .None)
	assert(
		quic.handshake_header_protection_apply(&p.client.hs, packet[:hn + n], .One_RTT, p.server.local_cid_len) ==
		.None,
	)
	return packet[:hn + n]
}

@(test)
conn_mixed_frames_reassemble_overlaps_and_preserve_credit :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	frame: [512]u8
	at, ok := quic.encode_ack(frame[:], 0, p.server.model.spaces[2].next_send - 1, 0)
	assert(ok)
	at, ok = quic.encode_stream(frame[:], at, 0, 1, []u8{'b', 'c'}, true)
	assert(ok)
	at, ok = quic.encode_stream(frame[:], at, 0, 0, []u8{'a', 'b'}, false)
	assert(ok)
	at, ok = quic.encode_stream(frame[:], at, 2, 0, []u8{'u'}, true)
	assert(ok)
	at, ok = quic.encode_credit(frame[:], at, 0, 7777, 9999)
	assert(ok)
	packet := raw_application_packet(t, p, frame[:at])
	defer delete(packet)
	testing.expect_value(t, quic.ingest(p.server, us(p.link.now), p.server.model.path, packet), .None)
	got: [8]u8
	rn, fin, e := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 3 && fin && e == .None)
	testing.expect(t, bytes.equal(got[:3], []u8{'a', 'b', 'c'}))
	rn, fin, e = quic.read(p.server, 2, got[:])
	testing.expect(t, rn == 1 && fin && e == .None && got[0] == 'u')
	testing.expect_value(t, quic.connection_stats(p.server).retained, 0)
}

@(test)
conn_adoption_rejects_oversized_window_without_moving_owner :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	candidate := new(quic.Connection)
	defer free(candidate)
	cfg := quic.Adopt_Config {
		role         = .Client,
		local_cid    = p.client.local_cid[:p.client.local_cid_len],
		peer_cid     = p.client.peer_cid[:p.client.peer_cid_len],
		limits       = wide_limits(),
		next_send_pn = p.client.model.spaces[2].next_send,
	}
	testing.expect_value(t, quic.adopt_established(candidate, &p.client.hs, cfg), .Invalid)
	testing.expect(t, p.client.hs.have_one_rtt && !candidate.initialized)
	cfg.limits.recv_max_stream_data = 256
	testing.expect_value(t, quic.adopt_established(candidate, &p.client.hs, cfg), .None)
	testing.expect(t, !p.client.hs.have_one_rtt && candidate.hs.have_one_rtt)
	defer quic.connection_destroy(candidate)
	// The moved connection uses the real transferred packet key and packet number.
	n, e := quic.write(candidate, 0, []u8{'m'}, true)
	testing.expect(t, n == 1 && e == .None)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	for _ in 0 ..< 3 {
		n, e = quic.pump(candidate, us(p.link.now), packet[:])
		testing.expect(t, n > 0 && e == .None)
		re := quic.ingest(p.server, us(p.link.now), p.server.model.path, packet[:n])
		testing.expect(t, re == .None || re == .Discarded)
		if re == .None {
			break
		}
	}
	got: [1]u8
	rn, fin, re := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 1 && fin && re == .None && got[0] == 'm')
}

@(test)
adopted_client_key_update_waits_for_handshake_done :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	half_handshake(t, p)
	_, ce := post(p, p.client, {})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	candidate := new(quic.Connection)
	defer free(candidate)
	cfg := quic.Adopt_Config {
		role         = .Client,
		local_cid    = p.client.local_cid[:p.client.local_cid_len],
		peer_cid     = p.client.peer_cid[:p.client.peer_cid_len],
		limits       = wide_limits(),
		next_send_pn = p.client.model.spaces[2].next_send,
	}
	cfg.limits.recv_max_stream_data = 256
	testing.expect_value(t, quic.adopt_established(candidate, &p.client.hs, cfg), .None)
	defer quic.connection_destroy(candidate)
	testing.expect(t, candidate.phase == .Established && !candidate.seen_done)
	testing.expect_value(t, quic.update_keys(candidate), .Not_Ready)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	for _ in 0 ..< 8 {
		if candidate.seen_done {
			break
		}
		n, se := quic.pump(p.server, us(p.link.now), packet[:])
		testing.expect(t, se == .None || se == .Congestion)
		if n == 0 {
			break
		}
		re := quic.ingest(candidate, us(p.link.now), p.server.model.path, packet[:n])
		testing.expect(t, re == .None || re == .Discarded)
	}
	testing.expect(t, candidate.seen_done)
	testing.expect_value(t, quic.update_keys(candidate), .None)
}

@(test)
conn_tiny_independent_ack_needs_no_shadow_padding :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	frame: [16]u8
	largest := p.server.model.spaces[2].next_send - 1
	n, ok := quic.encode_ack(frame[:], 0, largest, largest)
	assert(ok)
	packet := raw_application_packet(t, p, frame[:n])
	defer delete(packet)
	testing.expect_value(t, quic.ingest(p.server, us(p.link.now), p.server.model.path, packet), .None)
	testing.expect(t, p.server.phase != .Failed)
}

@(test)
conn_reset_ack_reclaims_retained_send_window :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	_, e := quic.write(p.server, 1, []u8{1, 2, 3}, false)
	assert(e == .None)
	migration_exchange(t, p, 4000, 20)
	testing.expect_value(t, quic.stop_sending_with_error(p.client, 1, 0x10c), .None)
	migration_exchange(t, p, 4000, 40)
	found := false
	for b in p.server.bufs {
		if b.used && b.id == 1 {
			found = true
			testing.expect(t, b.reset_acked)
			testing.expect_value(t, b.n, 0)
			testing.expect_value(t, b.send_base, b.reset_final)
		}
	}
	testing.expect(t, found)
}

@(test)
conn_capacity_query_does_not_allocate_or_recycle_closed_ids :: proc(t: ^testing.T) {
	limits := wide_limits()
	limits.max_streams = 2 * quic.CONNECTION_STREAMS
	p := open_pair(t, limits, false)
	defer close_pair(p)
	settle(t, p)
	before := quic.remaining_stream_records(p.client)
	testing.expect_value(t, quic.stream_admission(p.client, 0), .None)
	testing.expect_value(t, quic.remaining_stream_records(p.client), before)
	full := u64(4 * quic.CONNECTION_STREAMS)
	for id: u64 = 0; id < full; id += 4 {
		_, e := quic.write(p.client, id, nil, false)
		if e == .Capacity {
			break
		}
		testing.expect_value(t, e, .None)
	}
	testing.expect_value(t, quic.remaining_stream_records(p.client), 0)
	testing.expect_value(t, quic.stream_admission(p.client, full), .Capacity)
}

@(test)
conn_application_close_uses_available_1rtt_keys_before_handshake_done :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	p.client.model.handshake_confirmed = false
	testing.expect_value(t, quic.close_with_application_error(p.client, 0x100), .None)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, e := quic.pump(p.client, us(p.link.now), packet[:])
	testing.expect_value(t, e, .None)
	testing.expect(t, n > 0 && packet[0] & 0x80 == 0)
	testing.expect(t, !p.client.model.handshake_confirmed)
	testing.expect_value(t, p.client.phase, .Draining)
}

reserved_application_packet :: proc(p: ^Pair, bad_tag: bool) -> []u8 {
	packet := make([]u8, 64)
	pn := p.client.model.spaces[2].next_send
	hn, _, he := quic.short_header_encode_v1(
		packet,
		{
			destination_id = p.server.local_cid[:p.server.local_cid_len],
			packet_number = u32(pn),
			packet_number_length = 2,
		},
	)
	assert(he == .None)
	packet[0] |= 0x08
	keys := &p.client.hs.one_rtt_write
	assert(keys.aead == .AES_128_GCM)
	nonce, ne := quic.packet_nonce(keys, pn)
	assert(ne == .None)
	ctx: aes.Context_GCM
	aes.init_gcm(&ctx, keys.key[:16])
	defer aes.reset_gcm(&ctx)
	plaintext := [4]u8{1, 0, 0, 0}
	aes.seal_gcm(&ctx, packet[hn:hn + 4], packet[hn + 4:hn + 20], nonce[:], packet[:hn], plaintext[:])
	if bad_tag {
		packet[hn + 19] ~= 1
	}
	assert(
		quic.handshake_header_protection_apply(&p.client.hs, packet[:hn + 20], .One_RTT, p.server.local_cid_len) ==
		.None,
	)
	return packet[:hn + 20]
}

@(test)
conn_reserved_bits_only_fail_after_authentication :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	bad := reserved_application_packet(p, true)
	defer delete(bad)
	e := quic.ingest_from(p.server, us(p.link.now), {net.IP4_Loopback, 4000}, bad)
	testing.expect(t, e == .None || e == .Discarded)
	testing.expect(t, quic.established(p.server))
	valid := reserved_application_packet(p, false)
	defer delete(valid)
	testing.expect_value(t, quic.ingest_from(p.server, us(p.link.now), {net.IP4_Loopback, 4000}, valid), .Protocol)
	testing.expect_value(t, p.server.phase, .Failed)
}

@(test)
conn_short_malformed_active_cid_packets_preserve_connection :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	for size in 1 ..< 21 {
		packet: [32]u8
		packet[0] = 0x40
		copy(packet[1:], p.server.local_cid[:p.server.local_cid_len])
		e := quic.ingest_from(p.server, us(p.link.now), {net.IP4_Loopback, 4000}, packet[:size])
		testing.expect(t, e == .None || e == .Discarded)
	}
	_, we := quic.write(p.client, 0, []u8{1}, true)
	assert(we == .None)
	migration_exchange(t, p, 4000, 40)
	got: [4]u8
	n, fin, re := quic.read(p.server, 0, got[:])
	testing.expect_value(t, re, .None)
	testing.expect(t, n == 1 && fin)
}

@(test)
conn_idle_negotiated_timer_uses_peer_ack_delay_without_backoff :: proc(t: ^testing.T) {
	U :: quic.MICROS
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	c := p.server
	c.model.smoothed_rtt = 20 * U
	c.model.rttvar = 5 * U
	clock: quic.Idle_State
	assert(quic.idle_configure(&clock, 30000, 50, 1000))
	assert(quic.configure_timing(c, clock, 200) == .None)
	testing.expect(t, quic.recovery_base_pto(&c.model, .Initial) == 40 * U && quic.recovery_base_pto(&c.model, .Handshake) == 40 * U)
	stats := quic.timing_stats(c, 1000 * U)
	testing.expect(
		t,
		stats.negotiated_timeout_ms == 50 &&
		stats.base_pto_ms == 240 &&
		stats.effective_timeout_ms == 720 &&
		stats.remaining_ms == 720,
	)
	c.model.pto_count = 20
	testing.expect(t, quic.timing_stats(c, 1000 * U).base_pto_ms == 240)
	timer := quic.connection_timer(c, 1000 * U)
	testing.expect(t, timer.armed && timer.idle && timer.at == 1720 * U)
	testing.expect(t, quic.configure_timing(c, clock, 16384) == .Invalid && c.model.max_ack_delay == 200 * U)
	testing.expect(t, !quic.idle_tick(c, 1719 * U) && quic.idle_tick(c, 1720 * U))
	testing.expect(t, c.phase == .Closed && c.idle_expired && !c.hs.have_one_rtt && !c.model.initialized)
	packet: [1200]u8
	n, error := quic.pump(c, 1720 * U, packet[:])
	testing.expect(t, n == 0 && error == .Closed)
	testing.expect(t, quic.timing_stats(c, 1720 * U).expired)
}

@(test)
conn_idle_authenticated_receive_ignores_tampered_packet :: proc(t: ^testing.T) {
	U :: quic.MICROS
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	c := p.server
	c.model.smoothed_rtt = 20 * U
	c.model.rttvar = 5 * U
	clock: quic.Idle_State
	assert(quic.idle_configure(&clock, 1000, 0, 1000))
	assert(quic.configure_timing(c, clock, 25) == .None)
	_, e := quic.write(p.client, 0, []u8{1, 2, 3}, true)
	assert(e == .None)
	packet: [1200]u8
	n, pe := quic.pump(p.client, 1500 * U, packet[:])
	assert(pe == .None && n > 0)
	bad := packet
	bad[n - 1] ~= 1
	testing.expect(t, quic.ingest(c, 1500 * U, 1, bad[:n]) == .Discarded && c.idle.last_activity == 1000 * U)
	testing.expect(t, quic.ingest(c, 1600 * U, 1, packet[:n]) == .None && c.idle.last_activity == 1600 * U)
	testing.expect(t, !quic.idle_tick(c, 2599 * U) && quic.idle_tick(c, 2600 * U))
}

@(test)
conn_idle_output_preparation_is_not_successful_transmission :: proc(t: ^testing.T) {
	U :: quic.MICROS
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	c := p.client
	clock: quic.Idle_State
	assert(quic.idle_configure(&clock, 1000, 0, 1000))
	assert(quic.configure_timing(c, clock) == .None)
	_, e := quic.write(c, 0, []u8{1}, false)
	assert(e == .None)
	packet: [1200]u8
	n, pe := quic.pump(c, 1100 * U, packet[:])
	assert(pe == .None && n > 0)
	testing.expect(t, c.idle.last_activity == 1000 * U && quic.output_ack_eliciting(c))
	c.seen_done = false
	testing.expect(t, quic.connection_timer(c, 1100 * U).idle)
	c.seen_done = true
	testing.expect(t, !quic.connection_timer(c, 1100 * U).idle)
	quic.output_sent(c, 1200 * U, true)
	quic.output_sent(c, 1300 * U, true)
	quic.output_sent(c, 1400 * U, false)
	testing.expect(t, c.idle.last_activity == 1200 * U)
	quic.idle_received(&c.idle, 1500 * U)
	quic.output_sent(c, 1600 * U, false)
	testing.expect(t, c.idle.last_activity == 1500 * U)
	quic.output_sent(c, 1700 * U, true)
	testing.expect(t, c.idle.last_activity == 1700 * U)
	quic.output_sent(c, 6000 * U, true)
	testing.expect(t, c.idle_expired && c.phase == .Closed && c.idle.last_activity == 1700 * U)
}

Idle_UDP_Node :: struct {
	connection: ^quic.Connection,
	hold:       ^quic.Udp_Hold,
	socket:     async.Datagram_Socket,
	peer:       net.Endpoint,
	sent:       int,
	cause:      quic.Connection_Error,
}

@(test)
conn_idle_expired_pending_datagram_is_not_emitted_or_revived :: proc(t: ^testing.T) {
	U :: quic.MICROS
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	c := p.client
	c.model.smoothed_rtt = 20 * U
	c.model.rttvar = 0 * U
	clock: quic.Idle_State
	assert(quic.idle_configure(&clock, 100, 0, 1000))
	assert(quic.configure_timing(c, clock, 0) == .None)
	_, we := quic.write(c, 0, []u8{1, 2, 3}, true)
	assert(we == .None)
	packet: [1200]u8
	n, pe := quic.pump(c, 1050 * U, packet[:])
	assert(pe == .None && n > 0)
	receiver, re := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(re == nil)
	defer net.close(receiver)
	assert(net.set_option(receiver, .Receive_Timeout, 50 * time.Millisecond) == nil)
	target, te := net.bound_endpoint(receiver)
	assert(te == .None)
	hold: quic.Udp_Hold
	copy(hold.bytes[:], packet[:n])
	hold.len = n
	hold.peer = target
	hold.eliciting = quic.output_ack_eliciting(c)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	node := Idle_UDP_Node {
		connection = c,
		hold       = &hold,
		peer       = target,
	}
	owner := async.Task {
		data = &node,
		resume = proc(data: rawptr) -> async.Resume_Result {
			node := cast(^Idle_UDP_Node)data
			node.sent, _, node.cause = quic.exchange_udp(node.connection, node.hold, node.socket, node.peer, nil, nil, 1110 * quic.MICROS)
			return .Done
		},
	}
	assert(async.register(&r, &owner) == nil)
	socket, se := rt.bind_udp(&r, &owner, {net.IP4_Loopback, 0})
	assert(se == nil)
	node.socket = socket
	assert(async.wake(&r, &owner) && async.start(&r) == nil && async.wait_idle(&r) == nil)
	fmt.printf(
		"IDLE_PENDING sent=%d cause=%v expired=%v hold=%d activity=%d\n",
		node.sent,
		node.cause,
		c.idle_expired,
		hold.len,
		c.idle.last_activity,
	)
	testing.expect(t, node.sent == 0 && node.cause == .Closed && c.idle_expired && hold.len == 0)
	buffer: [1200]u8
	got, _, cause := net.recv_udp(receiver, buffer[:])
	testing.expect(
		t,
		got == 0 && (cause == .Would_Block || cause == .Timeout),
		"expired retained output reached the kernel",
	)
	assert(async.destroy(&r) == nil)
}

@(test)
conn_stateless_reset_unknown_prefix_releases_retained_owners_once :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	_, we := quic.write(p.client, 0, []u8{1, 2, 3}, false)
	assert(we == .None)
	token := [16]u8 {
		0  = 77,
		15 = 123,
	}
	p.client.migration.peer[0].token = token
	p.client.migration.peer[0].has_token = true
	packet: [21]u8
	packet[0] = 0x40
	copy(packet[5:], token[:])
	testing.expect(t, quic.observe_unrouted_reset(p.client, packet[:]))
	testing.expect(t, quic.was_stateless_reset(p.client))
	testing.expect_value(t, p.client.phase, .Closed)
	testing.expect_value(t, quic.connection_stats(p.client).retained, 0)
	testing.expect_value(t, quic.connection_stats(p.client).live_packets, 0)
	testing.expect(t, !quic.observe_unrouted_reset(p.client, packet[:]))
}

@(test)
conn_authentication_precedes_reset_suffix_matching :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	packet := raw_application_packet(t, p, []u8{1, 0, 0, 0})
	defer delete(packet)
	copy(p.server.migration.peer[0].token[:], packet[len(packet) - 16:])
	p.server.migration.peer[0].has_token = true
	testing.expect(t, !quic.observe_unrouted_reset(p.server, packet))
	testing.expect(t, quic.established(p.server))
	testing.expect_value(t, quic.ingest_from(p.server, us(p.link.now), {net.IP4_Loopback, 4000}, packet), .None)
	packet[len(packet) - 1] ~= 1
	copy(p.server.migration.peer[0].token[:], packet[len(packet) - 16:])
	testing.expect(t, quic.observe_unrouted_reset(p.server, packet))
	testing.expect(t, quic.was_stateless_reset(p.server))
}

@(test)
conn_stop_and_reset_application_codes_survive_loss :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	_, we := quic.write(p.client, 0, []u8{1}, false)
	assert(we == .None)
	migration_exchange(t, p, 4000, 20)
	testing.expect_value(t, quic.stop_sending_with_error(p.server, 0, 0x10c), .None)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, _, e := quic.pump_to(p.server, us(p.link.now), packet[:])
	assert(e == .None && n > 0)
	// Lose the first STOP and retransmit it through ordinary recovery.
	timer := quic.connection_timer(p.server, us(p.link.now))
	assert(timer.armed)
	n, e = quic.connection_on_timeout(p.server, timer.at, packet[:])
	assert(e == .None && n > 0)
	testing.expect_value(t, quic.ingest_from(p.client, timer.at, {net.IP4_Loopback, 4001}, packet[:n]), .None)
	code, found := quic.receive_stop_error(p.client, 0)
	testing.expect(t, found)
	testing.expect_value(t, code, 0x10c)
	n, _, e = quic.pump_to(p.client, timer.at + 1, packet[:])
	assert(e == .None && n > 0)
	// Lose the first RESET response too.
	timer = quic.connection_timer(p.client, timer.at + 1)
	assert(timer.armed)
	n, e = quic.connection_on_timeout(p.client, timer.at, packet[:])
	assert(e == .None && n > 0)
	testing.expect_value(t, quic.ingest_from(p.server, timer.at, {net.IP4_Loopback, 4000}, packet[:n]), .None)
	code, found = quic.receive_reset_error(p.server, 0)
	testing.expect(t, found)
	testing.expect_value(t, code, 0x10c)
}

// Protected native packet exchange with an intentionally dropped Application
// CRYPTO packet. This is a simulator regression, not independent-peer evidence.
@(test)
conn_post_handshake_crypto_loss_ack_and_no_duplicate_delivery :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	ticket := []u8{4, 0, 0, 3, 1, 2, 3}
	testing.expect_value(t, quic.queue_post_handshake(p.server, ticket), .None)
	dropped: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, e := quic.pump(p.server, us(p.link.now), dropped[:])
	testing.expect_value(t, e, .None)
	testing.expect(t, n > 0)
	testing.expect_value(t, len(quic.peek_post_handshake(p.client)), 0)
	timer := quic.connection_timer(p.server, us(p.link.now))
	testing.expect(t, timer.armed)
	replay: [quic.CONNECTION_MAX_DATAGRAM]u8
	rn, re := quic.connection_on_timeout(p.server, timer.at, replay[:])
	testing.expect_value(t, re, .None)
	testing.expect(t, rn > 0)
	testing.expect_value(t, quic.ingest(p.client, timer.at, 2, replay[:rn]), .None)
	testing.expect_value(t, string(quic.peek_post_handshake(p.client)), string(ticket))
	ack: [quic.CONNECTION_MAX_DATAGRAM]u8
	an, ae := quic.pump(p.client, timer.at, ack[:])
	testing.expect_value(t, ae, .None)
	testing.expect(t, an > 0)
	testing.expect_value(t, quic.ingest(p.server, timer.at, 1, ack[:an]), .None)
	// Full capacity becomes available only after actual protected ACK retirement.
	full: [quic.POST_HANDSHAKE_CAP]u8
	testing.expect_value(t, quic.queue_post_handshake(p.server, full[:]), .None)
	testing.expect_value(t, quic.consume_post_handshake(p.client, len(ticket)), .None)
	testing.expect_value(t, quic.ingest(p.client, timer.at, 2, dropped[:n]), .None)
	testing.expect_value(t, len(quic.peek_post_handshake(p.client)), 0)
}

migration_response_packet :: proc(p: ^Pair, dst: []u8, token: [8]u8, pn: u64, bad_tag: bool = false) -> int {
	plain: [9]u8
	plain[0] = 0x1b
	for byte, i in token {plain[i + 1] = byte}
	return migration_peer_packet(p, dst, plain[:], pn, bad_tag)
}

// The probe pump_to sends on a candidate path, the largest an ACK reports
// with a CE mark, and whether the mark is a congestion event of the active
// path (RFC 9000 sections 9.4 and 13.4.2).
migration_probe_ce_starts_event :: proc(t: ^testing.T, candidate: net.Endpoint) -> bool {
	p := migration_pair(t)
	defer close_pair(p)
	now := us(p.link.now)
	testing.expect_value(t, quic.migrate(p.client, now, candidate), .None)
	before := p.client.model.spaces[2].next_send
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, to, e := quic.pump_to(p.client, now, packet[:])
	testing.expect(t, e == .None && n > 0 && to == candidate)
	testing.expect_value(t, p.client.model.spaces[2].next_send, before + 1)
	events := p.client.model.ecn_congestion_events
	started := quic.recovery_ecn_congestion(&p.client.model, now + 1, 2, before)
	testing.expect_value(t, p.client.model.ecn_congestion_events, events + (1 if started else 0))
	return started
}

@(test)
conn_ce_on_a_probe_to_another_address_starts_no_event :: proc(t: ^testing.T) {
	testing.expect(t, !migration_probe_ce_starts_event(t, {net.IP4_Address{127, 0, 0, 2}, 4001}))
}

@(test)
conn_ce_on_a_probe_to_another_port_of_the_address_starts_an_event :: proc(t: ^testing.T) {
	testing.expect(t, migration_probe_ce_starts_event(t, {net.IP4_Loopback, 5001}))
}

@(test)
conn_encrypted_cross_path_response_validates_origin_and_preserves_cid_binding :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	old_cid := p.client.peer_cid
	old_n := p.client.peer_cid_len
	endpoint := net.Endpoint{net.IP4_Loopback, 5001}
	now := us(p.link.now)
	testing.expect_value(t, quic.migrate(p.client, now, endpoint), .None)
	candidate := -1
	for path, i in p.client.migration.paths {
		if path.used && path.endpoint == endpoint {
			candidate = i
		}
	}
	testing.expect(t, candidate >= 0)
	if candidate < 0 {
		return
	}
	path := p.client.migration.paths[candidate]
	testing.expect(t, path.owns_peer_id && path.has_peer_id)
	selected := -1
	for entry, i in p.client.migration.peer {
		if entry.used && entry.sequence == path.peer_sequence {
			selected = i
		}
	}
	testing.expect(t, selected >= 0)
	if selected < 0 {
		return
	}
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, to, e := quic.pump_to(p.client, now, packet[:])
	testing.expect_value(t, e, .None)
	testing.expect(t, n >= 1200)
	testing.expect_value(t, to, endpoint)
	view, _, ve := quic.packet_decode_v1(packet[:n], p.server.local_cid_len)
	testing.expect_value(t, ve, .None)
	reserved := p.client.migration.peer[selected]
	testing.expect_value(t, string(view.invariant.destination_id), string(reserved.id[:reserved.n]))
	testing.expect(t, string(view.invariant.destination_id) != string(old_cid[:old_n]))
	testing.expect_value(t, p.client.peer_cid, old_cid)
	token := p.client.migration.paths[candidate].challenge
	wrong := token
	wrong[0] ~= 1
	base := p.server.model.spaces[2].next_send + 8
	n = migration_response_packet(p, packet[:], wrong, base)
	testing.expect_value(t, quic.ingest_from(p.client, now + 1, {net.IP4_Loopback, 4001}, packet[:n]), .None)
	testing.expect(t, !p.client.migration.paths[candidate].validated)
	n = migration_response_packet(p, packet[:], token, base + 1, true)
	bad := quic.ingest_from(p.client, now + 2, {net.IP4_Loopback, 4001}, packet[:n])
	testing.expect(t, bad == .None || bad == .Discarded)
	testing.expect(t, !p.client.migration.paths[candidate].validated)
	n = migration_response_packet(p, packet[:], token, base + 2)
	testing.expect_value(t, quic.ingest_from(p.client, now + 3, {net.IP4_Loopback, 4001}, packet[:n]), .None)
	testing.expect(
		t,
		p.client.migration.paths[candidate].validated && !p.client.migration.paths[candidate].challenge_pending,
	)
	testing.expect_value(t, p.client.migration.active, candidate)
	testing.expect_value(t, p.client.migration.peer_sequence, reserved.sequence)
	testing.expect_value(t, p.client.peer_cid, reserved.id)
	// The exact packet replay from another endpoint cannot allocate/validate it.
	testing.expect_value(t, quic.ingest_from(p.client, now + 4, {net.IP4_Loopback, 6001}, packet[:n]), .None)
	for other in p.client.migration.paths {
		if other.endpoint.port == 6001 {
			testing.expect(t, !other.used && !other.validated)
		}
	}
	// Nor can the consumed token validate a different path with a fresh PN.
	n = migration_response_packet(p, packet[:], token, base + 3)
	testing.expect_value(t, quic.ingest_from(p.client, now + 5, {net.IP4_Loopback, 6001}, packet[:n]), .None)
	for other in p.client.migration.paths {
		if other.endpoint.port == 6001 {
			testing.expect(t, !other.validated)
		}
	}
	testing.expect_value(t, p.client.migration.active, candidate)
}

migration_peer_packet :: proc(p: ^Pair, dst, plain: []u8, pn: u64, bad_tag: bool = false) -> int {
	hn, _, he := quic.short_header_encode_v1(
		dst,
		{
			destination_id = p.client.local_cid[:p.client.local_cid_len],
			packet_number = u32(pn),
			packet_number_length = 4,
		},
	); assert(he == .None)
	n, e := quic.handshake_payload_seal(&p.server.hs, dst[hn:], dst[:hn], plain, .One_RTT, pn)
	assert(e == .None)
	if bad_tag {
		dst[hn + n - 1] ~= 1
	}
	assert(
		quic.handshake_header_protection_apply(&p.server.hs, dst[:hn + n], .One_RTT, p.client.local_cid_len) == .None,
	); return hn + n
}

@(test)
conn_withdrawn_current_cid_waits_for_fresh_credit_without_cross_path_reuse :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	now := us(p.link.now)
	for port in 5001 ..< 5004 {testing.expect_value(t, quic.migrate(p.client, now, {net.IP4_Loopback, port}), .None)}
	// Every other issued peer CID is already reserved for a distinct destination.
	highest := p.client.migration.peer[3]
	testing.expect(t, highest.used && highest.bound)
	frame: [28]u8
	frame[0] = 0x18
	frame[1] = u8(highest.sequence)
	frame[2] = 1
	frame[3] = u8(highest.n)
	copy(frame[4:], highest.id[:highest.n])
	copy(frame[4 + highest.n:], highest.token[:])
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	base := p.server.model.spaces[2].next_send + 8
	n := migration_peer_packet(p, packet[:], frame[:4 + highest.n + 16], base)
	testing.expect_value(t, quic.ingest_from(p.client, now, {net.IP4_Loopback, 4001}, packet[:n]), .None)
	testing.expect(t, p.client.migration.peer_blocked)
	payload := []u8{1, 2, 3}
	wn, we := quic.write(p.client, 0, payload, true)
	testing.expect_value(t, we, .None)
	testing.expect_value(t, wn, 3)
	before := p.client.model.spaces[2].next_send
	pe: quic.Connection_Error
	n, pe = quic.pump(p.client, now + 1, packet[:])
	testing.expect_value(t, pe, .Not_Ready)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, p.client.model.spaces[2].next_send, before)
	for b in p.client.bufs {
		if b.used && b.id == 0 {
			testing.expect(t, b.n == 3 && b.sent == 0 && !b.fin_sent)
		}
	}
	// Fresh peer credit unblocks the original destination, with a CID never
	// used on any of the pending candidate paths.
	frame[1] = 4
	frame[2] = 1
	frame[3] = 8
	for i in 4 ..< 28 {frame[i] = 44}
	n = migration_peer_packet(p, packet[:], frame[:], base + 1)
	testing.expect_value(t, quic.ingest_from(p.client, now + 2, {net.IP4_Loopback, 4001}, packet[:n]), .None)
	testing.expect(t, !p.client.migration.peer_blocked)
	testing.expect_value(t, p.client.peer_cid[0], u8(44))
	for _ in 0 ..< 8 {
		n, pe = quic.pump(p.client, now + 3, packet[:])
		testing.expect_value(t, pe, .None)
		if n == 0 {
			break
		}
		view, _, ve := quic.packet_decode_v1(packet[:n], 8)
		testing.expect_value(t, ve, .None)
		testing.expect_value(t, view.invariant.destination_id[0], u8(44))
	}
	for b in p.client.bufs {
		if b.used && b.id == 0 {
			testing.expect(t, b.sent == 3 && b.fin_sent)
		}
	}
}

@(test)
conn_authenticated_retirement_of_never_advertised_cid_is_rejected :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	testing.expect_value(t, quic.migration_enable(p.client, {net.IP4_Loopback, 4001}, 4), .None)
	testing.expect(t, p.client.migration.local[1].used && !p.client.migration.local[1].sent_once)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	n := migration_peer_packet(p, packet[:], []u8{0x19, 1}, p.server.model.spaces[2].next_send + 8)
	testing.expect_value(
		t,
		quic.ingest_from(p.client, us(p.link.now), {net.IP4_Loopback, 4001}, packet[:n]),
		.Protocol,
	)
	testing.expect_value(t, p.client.phase, .Failed)
	testing.expect(t, p.client.migration.local[1].used)
}

@(test)
failed_connection_sends_its_error_code :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	// 0x40 starts a two-byte frame type that never arrives: FRAME_ENCODING_ERROR.
	packet: [128]u8
	n := migration_peer_packet(p, packet[:], []u8{0x40}, p.server.model.spaces[2].next_send + 8)
	testing.expect_value(t, quic.ingest(p.client, us(p.link.now), 2, packet[:n]), .Protocol)
	testing.expect_value(t, p.client.phase, .Failed)
	out: [1500]u8
	m, e := quic.pump(p.client, us(p.link.now), out[:])
	testing.expect_value(t, e, .None)
	testing.expect(t, m > 0)
	if m > 0 {
		_ = quic.ingest(p.server, us(p.link.now), 1, out[:m])
		testing.expect_value(t, p.server.phase, .Draining)
	}
	m, e = quic.pump(p.client, us(p.link.now), out[:])
	testing.expect_value(t, m, 0)
	testing.expect_value(t, e, .Failed)
	testing.expect_value(t, p.client.phase, .Failed)
}

// Runs the handshake up to the client's receipt of the server's first flight:
// the client holds Handshake and 1-RTT keys but has seen no HANDSHAKE_DONE.
half_handshake :: proc(t: ^testing.T, p: ^Pair) {
	_, ce := post(p, p.client, {})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	for _ in 0 ..< 8 {
		n, se := post(p, p.server, {})
		testing.expect(t, se == .None || se == .Congestion)
		if n == 0 {
			break
		}
	}
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	testing.expect(t, !p.client.seen_done)
}

// Seals plain into a Handshake packet from the server to the client.
server_handshake_packet :: proc(p: ^Pair, dst, plain: []u8) -> int {
	pn := p.server.model.spaces[1].next_send
	hn, _, he := quic.long_header_encode_v1(
		dst,
		{
			kind = .Handshake,
			destination_id = p.client.local_cid[:p.client.local_cid_len],
			source_id = p.server.local_cid[:p.server.local_cid_len],
			packet_number = u32(pn),
			packet_number_length = 4,
			ciphertext_length = u64(len(plain) + 16),
			length_width = 2,
		},
	); assert(he == .None)
	n, e := quic.handshake_payload_seal(&p.server.hs, dst[hn:], dst[:hn], plain, .Handshake, pn)
	assert(e == .None)
	assert(quic.handshake_header_protection_apply(&p.server.hs, dst[:hn + n], .Handshake) == .None)
	return hn + n
}

// Packet numbers are per space (RFC 9000 section 12.3): a Handshake ACK of
// number 0 says nothing of the application packet numbered 0, such as one
// that carried 0-RTT data. Its stream frames stay unacknowledged, to be sent
// again if that packet is lost.
@(test)
conn_handshake_ack_leaves_application_frames_unacknowledged :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	half_handshake(t, p)
	_, ce := post(p, p.client, {drop = true})
	testing.expect_value(t, ce, .None)
	testing.expect(t, p.client.model.spaces[1].next_send > 0, "the client sent no Handshake packet")
	// Application packet 0, as the model holds one it sent: the journal keeps
	// only the frames of packets the model holds (sync_tx).
	testing.expect_value(t, p.client.model.spaces[2].next_send, 0)
	p.client.app_pkts[0] = {
		active      = true,
		number      = 0,
		stream_slot = -1,
	}
	testing.expect(t, quic.record_tx(p.client, {pn = 0, id = 0, n = 4, fin = true}))

	ack := []u8{0x02, 0, 0, 0, 0}
	packet: [256]u8
	n := server_handshake_packet(p, packet[:], ack)
	testing.expect_value(t, quic.ingest(p.client, us(p.link.now), 2, packet[:n]), .None)
	held := false

	for tx in p.client.tx {
		held = held || tx.active && tx.pn == 0 && tx.n == 4
	}

	testing.expect(t, held, "a Handshake ACK acknowledged an application packet")
}

// HANDSHAKE_DONE, NEW_TOKEN and an application CONNECTION_CLOSE (0x1d) may
// only appear in 1-RTT packets (RFC 9000 section 12.4, Table 3). In a
// Handshake packet each is a PROTOCOL_VIOLATION (section 12.5): the client
// fails at once instead of discarding its Handshake keys on a HANDSHAKE_DONE
// the server could not legitimately have sent yet, or reporting an
// application close the peer never made.
@(test)
one_rtt_frames_in_a_handshake_packet_are_a_protocol_violation :: proc(t: ^testing.T) {
	frames := [?][]u8 {
		{0x1e, 0, 0, 0},
		{0x07, 1, 9, 0},
		{0x1d, 0x40, 0x11, 0},
	}
	for plain in frames {
		p := open_pair(t, wide_limits(), false)
		defer close_pair(p)
		half_handshake(t, p)
		testing.expect(t, !p.client.hs.handshake_discarded)
		packet: [256]u8
		n := server_handshake_packet(p, packet[:], plain)
		testing.expect_value(t, quic.ingest(p.client, us(p.link.now), 2, packet[:n]), .Protocol)
		testing.expect_value(t, p.client.phase, .Failed)
		testing.expect_value(t, p.client.fail_code, u64(0xa))
		testing.expect(t, !p.client.seen_done && !p.client.peer_closed)
	}
	// A transport close (0x1c) in a Handshake packet is permitted and taken.
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	half_handshake(t, p)
	packet: [256]u8
	n := server_handshake_packet(p, packet[:], []u8{0x1c, 0x0a, 0, 0})
	testing.expect_value(t, quic.ingest(p.client, us(p.link.now), 2, packet[:n]), .None)
	testing.expect(t, p.client.peer_closed && !p.client.peer_close_application)
}

// A packet with two ACK frames acknowledging different packets acknowledges
// both (RFC 9000 section 12.4 allows any number of ACK frames; section 13.2.4
// lets a peer split its ranges over several). A packet acknowledged only by
// the second frame used to stay in flight and be declared lost later.
@(test)
every_ack_frame_in_a_packet_acknowledges :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	first := p.client.model.spaces[2].next_send
	held: [2][quic.CONNECTION_MAX_DATAGRAM]u8
	for &buf in held {
		testing.expect_value(t, quic.queue_ping(p.client), .None)
		n, e := quic.pump(p.client, us(p.link.now), buf[:])
		testing.expect(t, e == .None && n > 0)
	}
	testing.expect_value(t, p.client.model.spaces[2].next_send, first + 2)
	active :: proc(c: ^quic.Connection, pn: u64) -> bool {
		for packet in c.model.packets[2] {
			if packet.active && packet.number == pn {
				return true
			}
		}
		return false
	}
	testing.expect(t, active(p.client, first) && active(p.client, first + 1))
	// ACK{first + 1}, ACK{first}: the second frame alone names first.
	plain: [64]u8
	at, ok := quic.encode_ack(plain[:], 0, first + 1, first + 1)
	testing.expect(t, ok)
	at, ok = quic.encode_ack(plain[:], at, first, first)
	testing.expect(t, ok)
	packet: [256]u8
	n := migration_peer_packet(p, packet[:], plain[:at], p.server.model.spaces[2].next_send)
	testing.expect_value(t, quic.ingest(p.client, us(p.link.now), 2, packet[:n]), .None)
	testing.expect(t, !active(p.client, first + 1), "the first frame's packet is acknowledged")
	testing.expect(t, !active(p.client, first), "the second frame's packet is acknowledged")
}

// After the peer's key update, a packet it sent under the old keys that
// arrives after the first packet of the new phase is still read (RFC 9001
// section 6.5: old read keys are retained for three PTOs) instead of failing
// authentication and being dropped; after the three PTOs it is refused.
@(test)
peer_packets_reordered_across_a_key_update_are_read :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	held: [3][quic.CONNECTION_MAX_DATAGRAM]u8
	sizes: [3]int
	for i in 0 ..< 2 {
		testing.expect_value(t, quic.queue_ping(p.server), .None)
		n, e := quic.pump(p.server, us(p.link.now), held[i][:])
		testing.expect(t, e == .None && n > 0)
		sizes[i] = n
	}
	phase := p.server.hs.one_rtt_write.phase
	testing.expect_value(t, quic.update_keys(p.server), .None)
	testing.expect_value(t, quic.queue_ping(p.server), .None)
	n, e := quic.pump(p.server, us(p.link.now), held[2][:])
	testing.expect(t, e == .None && n > 0)
	sizes[2] = n
	now := us(p.link.now)
	testing.expect_value(t, quic.ingest(p.client, now, 2, held[2][:sizes[2]]), .None)
	testing.expect(t, p.client.hs.one_rtt_read.phase != phase)
	// The first old packet, reordered behind the update, is read.
	testing.expect_value(t, quic.ingest(p.client, now, 2, held[0][:sizes[0]]), .None)
	testing.expect_value(t, p.client.aead_failed, u64(0))
	testing.expect(t, p.client.hs.one_rtt_read.phase != phase, "the current phase is kept")
	// Past three PTOs the old keys are discarded and the second is refused.
	later := now + 3 * quic.recovery_base_pto(&p.client.model) + 1
	testing.expect_value(t, quic.ingest(p.client, later, 2, held[1][:sizes[1]]), .Discarded)
	testing.expect_value(t, p.client.aead_failed, u64(1))
}

// The ACK Delay of a Handshake-space ACK comes out of the RTT sample, as a
// 1-RTT one's does; RFC 9002 section 5.3 excuses only the Initial space. It
// used to be dropped, inflating the handshake's RTT estimate.
@(test)
handshake_ack_delay_adjusts_the_rtt_sample :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	half_handshake(t, p)
	// The client's Finished goes out now; the server's ACK for it arrives
	// 100 ms later, reporting that the server held it 40 ms.
	sent := us(p.link.now)
	pn := p.client.model.spaces[1].next_send
	_, ce := post(p, p.client, {})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, p.client.model.spaces[1].next_send, pn + 1)
	testing.expect(t, p.client.model.has_first_rtt)
	before := p.client.model.smoothed_rtt
	min_rtt := p.client.model.min_rtt
	plain: [32]u8
	at, ok := quic.encode_ack(plain[:], 0, pn, pn, quic.ack_delay_field(40 * quic.MICROS))
	testing.expect(t, ok)
	packet: [256]u8
	n := server_handshake_packet(p, packet[:], plain[:at])
	U :: quic.MICROS
	testing.expect_value(t, quic.ingest(p.client, sent + 100 * U, 2, packet[:n]), .None)
	testing.expect_value(t, p.client.model.latest_rtt, 100 * U)
	adjusted: i64 = 60 * U if 100 * U >= min_rtt + 40 * U else 100 * U
	testing.expect_value(t, p.client.model.smoothed_rtt, (7 * before + adjusted) / 8)
}

// A server that fails on the client's first flight, before it has Handshake
// keys, still sends a CONNECTION_CLOSE, in an Initial packet (RFC 9000 section
// 10.2.3), so the client learns why instead of retrying until its idle
// timeout. It used to close its model at once and send nothing.
@(test)
failure_before_handshake_keys_closes_in_the_initial_space :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	// The client's first Initial carries HANDSHAKE_DONE, which no Initial
	// packet may (section 12.4): PROTOCOL_VIOLATION before any key is armed.
	packet: [1200]u8
	pn := p.client.model.spaces[0].next_send
	header := quic.Long_Header {
		kind                 = .Initial,
		destination_id       = p.server.local_cid[:p.server.local_cid_len],
		source_id            = p.client.local_cid[:p.client.local_cid_len],
		packet_number        = u32(pn),
		packet_number_length = 4,
		length_width         = 2,
	}
	// The header's size does not depend on the length it carries.
	hn, _, he := quic.long_header_encode_v1(packet[:], header)
	testing.expect_value(t, he, .None)
	plain := make([]u8, len(packet) - hn - 16)
	defer delete(plain)
	plain[0] = 0x1e
	header.ciphertext_length = u64(len(plain) + 16)
	hn, _, he = quic.long_header_encode_v1(packet[:], header)
	testing.expect_value(t, he, .None)
	n, se := quic.handshake_payload_seal(&p.client.hs, packet[hn:], packet[:hn], plain, .Initial, pn)
	testing.expect_value(t, se, .None)
	testing.expect_value(t, hn + n, len(packet))
	testing.expect_value(t, quic.handshake_header_protection_apply(&p.client.hs, packet[:], .Initial), .None)
	testing.expect_value(t, quic.ingest(p.server, us(p.link.now), 1, packet[:]), .Protocol)
	testing.expect_value(t, p.server.phase, .Failed)
	testing.expect(t, !p.server.model.handshake_armed, "no Handshake keys yet")
	out: [1500]u8
	m, e := quic.pump(p.server, us(p.link.now), out[:])
	testing.expect_value(t, e, .None)
	testing.expect(t, m > 0, "a CONNECTION_CLOSE goes out")
	if m > 0 {
		testing.expect(t, out[0] & 0xf0 == 0xc0, "an Initial packet")
		testing.expect_value(t, quic.ingest(p.client, us(p.link.now), 2, out[:m]), .None)
		testing.expect_value(t, p.client.phase, .Draining)
		testing.expect(t, p.client.peer_closed && p.client.peer_close_error == 0xa)
	}
	m, e = quic.pump(p.server, us(p.link.now), out[:])
	testing.expect(t, m == 0 && e == .Failed)
}

@(test)
conn_local_migration_waits_for_client_handshake_confirmation :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	p.client.seen_done = false
	before := p.client.migration
	testing.expect_value(t, quic.migrate(p.client, us(p.link.now), {net.IP4_Loopback, 5001}), .Not_Ready)
	testing.expect_value(t, p.client.migration, before)
}

migration_pair :: proc(t: ^testing.T) -> ^Pair {
	p := open_pair(t, wide_limits(), false)
	settle(t, p)
	testing.expect_value(t, quic.migration_enable(p.client, {net.IP4_Loopback, 4001}, 4), .None)
	testing.expect_value(t, quic.migration_enable(p.server, {net.IP4_Loopback, 4000}, 4), .None)
	migration_exchange(t, p, 4000, 20)
	return p
}

migration_exchange :: proc(
	t: ^testing.T,
	p: ^Pair,
	client_port: int,
	rounds: int,
	client_address: net.IP4_Address = net.IP4_Loopback,
) {
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	for step in 0 ..< rounds {
		now := us(p.link.now) + i64(step) * quic.MICROS
		connections := [2]^quic.Connection{p.client, p.server}
		for c in connections {
			n, _, e := quic.pump_to(c, now, buf[:])
			testing.expect(t, e == .None || e == .Congestion || e == .Anti_Amplification)
			if n <= 0 {
				continue
			}
			target := p.server
			from := net.Endpoint{client_address, client_port}
			if c == p.server {
				target = p.client
				from = {net.IP4_Loopback, 4001}
			}
			testing.expect_value(t, quic.ingest_from(target, now, from, buf[:n]), .None)
		}
	}
}

@(test)
conn_cid_rotation_and_retirement_preserve_streams :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	original := p.client.peer_cid
	testing.expect_value(t, quic.rotate_peer_id(p.client), .None)
	testing.expect(t, original != p.client.peer_cid)
	payload := []u8{1, 2, 3}
	_, e := quic.write(p.client, 0, payload, true)
	testing.expect_value(t, e, .None)
	migration_exchange(t, p, 4000, 40)
	got: [8]u8
	n, fin, re := quic.read(p.server, 0, got[:])
	testing.expect_value(t, re, .None)
	testing.expect_value(t, n, 3)
	testing.expect(t, fin)
	count := 0
	for entry in p.server.migration.local {
		if entry.used {
			count += 1
		}
	}
	testing.expect_value(t, count, 4)
}

@(test)
conn_nat_rebinding_requires_endpoint_bound_response :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	// An authenticated packet from a new port must not immediately change output.
	testing.expect_value(t, quic.migrate(p.client, us(p.link.now), {net.IP4_Loopback, 4001}), .None)
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, _, e := quic.pump_to(p.client, us(p.link.now), buf[:])
	testing.expect_value(t, e, .None)
	testing.expect_value(t, quic.ingest_from(p.server, us(p.link.now), {net.IP4_Loopback, 5000}, buf[:n]), .None)
	testing.expect_value(t, p.server.migration.active, 0)
	migration_exchange(t, p, 5000, 40)
	active := p.server.migration.active
	testing.expect(t, active != 0)
	testing.expect_value(t, p.server.migration.paths[active].endpoint.port, 5000)
	testing.expect(t, p.server.migration.paths[active].validated)
}

@(test)
conn_migration_unauthenticated_candidate_cannot_consume_slots_or_recovery :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	before := p.server.model
	forged: [48]u8
	forged[0] = 0x40
	copy(forged[1:], p.server.local_cid[:p.server.local_cid_len])
	for port in 6000 ..< 6040 {_ = quic.ingest_from(p.server, 100, {net.IP4_Loopback, port}, forged[:])}
	testing.expect_value(t, p.server.model.path, before.path)
	testing.expect_value(t, p.server.model.path_received, before.path_received)
	testing.expect_value(t, p.server.model.congestion_window, before.congestion_window)
	used := 0
	for path in p.server.migration.paths {
		if path.used {
			used += 1
		}
	}
	testing.expect_value(t, used, 1)
}

@(test)
conn_migration_probe_loss_and_repeated_rebinding_recover :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	now := us(p.link.now)
	testing.expect_value(t, quic.migrate(p.client, now, {net.IP4_Loopback, 4001}), .None)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	dropped, _, e := quic.pump_to(p.client, now, packet[:])
	testing.expect_value(t, e, .None)
	testing.expect(t, dropped >= 1200)
	// The challenge is retransmitted independently of application stream output.
	p.link.now += 1000
	n, _, pe := quic.pump_to(p.client, us(p.link.now), packet[:])
	testing.expect_value(t, pe, .None)
	testing.expect(t, n >= 1200)
	testing.expect_value(t, quic.ingest_from(p.server, us(p.link.now), {net.IP4_Loopback, 5000}, packet[:n]), .None)
	// Lose the first PATH_RESPONSE too; the peer's own challenge still validates
	// its path and the retained original challenge can be retried later.
	n, _, pe = quic.pump_to(p.server, us(p.link.now), packet[:])
	testing.expect_value(t, pe, .None)
	testing.expect(t, n > 0)
	migration_exchange(t, p, 5000, 60)
	testing.expect_value(t, quic.active_endpoint(p.server).port, 5000)
	for port in 5001 ..< 5010 {
		p.link.now += 1000
		testing.expect_value(t, quic.migrate(p.client, us(p.link.now), {net.IP4_Loopback, 4001}), .None)
		migration_exchange(t, p, port, 60)
		testing.expect_value(t, quic.active_endpoint(p.server).port, port)
	}
	testing.expect(t, quic.established(p.client) && quic.established(p.server))
}

@(test)
conn_network_migration_starts_new_recovery_epoch_old_ack_cannot_tune :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	old_epoch := p.server.model.path_epoch
	_, we := quic.write(p.server, 1, []u8{8}, true)
	assert(we == .None)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	pn := p.server.model.spaces[2].next_send
	n, _, pe := quic.pump_to(p.server, us(p.link.now), packet[:])
	assert(pe == .None && n > 0)
	// Retain the old network's packet in flight while validating another address.
	testing.expect_value(t, quic.migrate(p.client, us(p.link.now), {net.IP4_Loopback, 4001}), .None)
	migration_exchange(t, p, 5000, 40, net.IP4_Address{127, 0, 0, 2})
	testing.expect_value(t, p.server.model.path_epoch, old_epoch + 1)
	before := p.server.model
	_, ae := quic.recovery_acknowledge(&p.server.model, us(p.link.now) + 100, .Application, pn, pn, 0, false, 0, nil)
	testing.expect_value(t, ae, .None)
	testing.expect_value(t, p.server.model.congestion_window, before.congestion_window)
	testing.expect_value(t, p.server.model.smoothed_rtt, before.smoothed_rtt)
}

@(test)
conn_candidate_probe_respects_its_own_amplification_budget :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	assert(quic.queue_ping(p.client) == .None)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, _, e := quic.pump_to(p.client, us(p.link.now), packet[:])
	assert(e == .None && n > 0 && n < 1200)
	testing.expect_value(t, quic.ingest_from(p.server, us(p.link.now), {net.IP4_Loopback, 5000}, packet[:n]), .None)
	probe, endpoint, pe := quic.pump_to(p.server, us(p.link.now), packet[:])
	testing.expect_value(t, pe, .None)
	testing.expect_value(t, endpoint.port, 5000)
	testing.expect(t, probe > 0 && probe <= 3 * n, "candidate exceeded 3x authenticated input")
	testing.expect_value(t, quic.active_endpoint(p.server).port, 4000)
}

@(test)
conn_early_stream_confirmation_rejection_and_shared_packet_numbers :: proc(t: ^testing.T) {
	for accepted in ([]bool{true, false}) {
		p := open_pair(t, wide_limits(), false)
		settle(t, p)
		client, server := new(quic.Connection), new(quic.Connection)
		client_early := quic.Handshake {
			role          = .Client,
			have_zero_rtt = true,
		}
		server_early := quic.Handshake {
			role          = .Server,
			have_zero_rtt = true,
		}
		secret: [32]u8
		secret[0] = 42
		keys, e := tls.quic_packet_keys_derive(secret, .Application)
		assert(e == nil)
		assert(
			quic.packet_keys_set_aes(
				&client_early.zero_rtt_write,
				keys.key[:],
				keys.iv[:],
				keys.hp[:],
				keys.secret[:],
				false,
			) ==
			.None,
		)
		assert(
			quic.packet_keys_set_aes(
				&server_early.zero_rtt_read,
				keys.key[:],
				keys.iv[:],
				keys.hp[:],
				keys.secret[:],
				false,
			) ==
			.None,
		); client_early.zero_rtt_write.zero_rtt = true; server_early.zero_rtt_read.zero_rtt = true
		tls.quic_direction_keys_clear(&keys)
		crypto.zero_explicit(&secret, size_of(secret))
		limits := wide_limits()
		limits.recv_max_stream_data = quic.CONNECTION_STREAM_BYTES
		ccfg := quic.Adopt_Config {
			role         = .Client,
			local_cid    = p.client.local_cid[:p.client.local_cid_len],
			peer_cid     = p.server.local_cid[:p.server.local_cid_len],
			limits       = limits,
			max_datagram = 1200,
		}
		scfg := quic.Adopt_Config {
			role         = .Server,
			local_cid    = p.server.local_cid[:p.server.local_cid_len],
			peer_cid     = p.client.local_cid[:p.client.local_cid_len],
			limits       = limits,
			max_datagram = 1200,
		}
		testing.expect_value(t, quic.adopt_early(client, &client_early, ccfg), .None)
		if accepted {
			testing.expect_value(t, quic.adopt_early(server, &server_early, scfg), .None)
		}
		testing.expect(t, !quic.established(client) && quic.early(client))
		payload := []u8{1, 2, 3, 4}
		written, we := quic.write(client, 0, payload, true)
		testing.expect_value(t, we, .None)
		testing.expect_value(t, written, 4)
		clock := i64(100)
		packet: [quic.CONNECTION_MAX_DATAGRAM]u8
		n, pe := quic.pump(client, clock, packet[:])
		testing.expect_value(t, pe, .None)
		testing.expect(t, n > 0)
		view, _, ve := quic.packet_decode_v1(packet[:n], 8)
		testing.expect_value(t, ve, .None)
		testing.expect_value(t, view.kind, .Zero_RTT)
		original := packet
		original_n := n
		if accepted {
			// Application PTO is forbidden until actual handshake confirmation.
			// The external handshake driver owns Initial/Handshake retransmission.
			timer := quic.connection_timer(client, clock)
			testing.expect(t, !timer.armed)
			testing.expect_value(t, quic.ingest(server, clock + 1, 1, packet[:n]), .None)
			output: [16]u8
			rn, fin, re := quic.read(server, 0, output[:])
			testing.expect_value(t, re, .None)
			testing.expect_value(t, rn, 4)
			testing.expect(t, fin && string(output[:rn]) == string(payload))
			sn, se := quic.pump(server, clock + 1, packet[n:])
			testing.expect_value(t, se, .None)
			testing.expect_value(t, sn, 0)
		}
		early_next := client.model.spaces[2].next_send
		ccfg.next_send_pn = max(early_next, p.client.model.spaces[2].next_send)
		scfg.next_send_pn = p.server.model.spaces[2].next_send
		testing.expect_value(t, quic.confirm_early(client, &p.client.hs, ccfg, accepted, clock + 10), .None)
		if accepted {
			testing.expect_value(t, quic.confirm_early(server, &p.server.hs, scfg, true, clock + 10), .None)
		} else {
			testing.expect_value(t, quic.adopt_established(server, &p.server.hs, scfg), .None)
		}
		if accepted {
			testing.expect_value(t, quic.ingest(server, clock + 11, 1, original[:original_n]), .None)
			no_duplicate: [16]u8
			again, _, read_error := quic.read(server, 0, no_duplicate[:])
			testing.expect_value(t, read_error, .None)
			testing.expect_value(t, again, 0)
		}
		testing.expect(t, quic.established(client) && !quic.early(client))
		testing.expect(t, client.model.spaces[2].next_send >= early_next)
		if !accepted {
			n, pe = quic.pump(client, clock + 11, packet[:])
			testing.expect_value(t, pe, .None)
			testing.expect(t, n > 0)
			view, _, ve = quic.packet_decode_v1(packet[:n], 8)
			testing.expect_value(t, ve, .None)
			testing.expect_value(t, view.kind, .One_RTT)
			testing.expect_value(t, quic.ingest(server, clock + 11, 1, packet[:n]), .None)
			output: [16]u8
			rn, fin, re := quic.read(server, 0, output[:])
			testing.expect_value(t, re, .None)
			testing.expect_value(t, rn, 4)
			testing.expect(t, fin && string(output[:rn]) == string(payload))
		}
		quic.connection_destroy(client)
		quic.connection_destroy(server)
		free(client)
		free(server)
		quic.handshake_fail(&client_early)
		quic.handshake_fail(&server_early)
		close_pair(p)
	}
}

@(test)
conn_authenticated_ecn_ce_feedback_reduces_congestion_once :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	now := us(p.link.now)
	quic.ecn_enable(p.client, true, now)
	quic.ecn_enable(p.server, true, now)
	payload := []u8{1, 2, 3}
	_, we := quic.write(p.client, 0, payload, true)
	assert(we == .None)
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, _, e := quic.pump_to(p.client, now, buf[:])
	testing.expect_value(t, e, .None)
	testing.expect_value(t, quic.output_ecn(p.client), .ECT_0)
	testing.expect_value(
		t,
		quic.ingest_from_ecn(p.server, now + 1, {net.IP4_Loopback, 4000}, buf[:n], .CE, true),
		.None,
	)
	testing.expect_value(t, p.server.ecn.received[2].ce, 1)
	before := p.client.model.congestion_window
	count, _, se := quic.pump_to(p.server, now + 2, buf[:])
	testing.expect_value(t, se, .None)
	testing.expect(t, count > 0)
	testing.expect_value(
		t,
		quic.ingest_from_ecn(p.client, now + 3, {net.IP4_Loopback, 4001}, buf[:count], .ECT_0, true),
		.None,
	)
	testing.expect_value(t, p.client.ecn.sender.state, .Capable)
	after := p.client.model.congestion_window
	testing.expect(t, after < before)
	testing.expect_value(
		t,
		quic.ingest_from_ecn(p.client, now + 4, {net.IP4_Loopback, 4001}, buf[:count], .ECT_0, true),
		.None,
	)
	testing.expect_value(t, p.client.model.congestion_window, after)
	got: [8]u8
	received, fin, re := quic.read(p.server, 0, got[:])
	testing.expect_value(t, re, .None)
	testing.expect(t, received == 3 && fin)
}

@(test)
conn_invalid_ecn_feedback_disables_marks_preserves_streams :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	now := us(p.link.now)
	quic.ecn_enable(p.client, true, now)
	quic.ecn_enable(p.server, true, now)
	_, we := quic.write(p.client, 0, []u8{1}, true)
	assert(we == .None)
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, _, e := quic.pump_to(p.client, now, buf[:])
	assert(e == .None && n > 0)
	testing.expect_value(
		t,
		quic.ingest_from_ecn(p.server, now + 1, {net.IP4_Loopback, 4000}, buf[:n], .Not_ECT, true),
		.None,
	)
	n, _, e = quic.pump_to(p.server, now + 2, buf[:])
	assert(e == .None && n > 0)
	testing.expect_value(
		t,
		quic.ingest_from_ecn(p.client, now + 3, {net.IP4_Loopback, 4001}, buf[:n], .Not_ECT, true),
		.None,
	)
	testing.expect_value(t, p.client.ecn.sender.state, .Failed)
	_, we = quic.write(p.client, 4, []u8{2}, true)
	assert(we == .None)
	n, _, e = quic.pump_to(p.client, now + 4, buf[:])
	assert(e == .None && n > 0)
	testing.expect_value(t, quic.output_ecn(p.client), .Not_ECT)
	testing.expect_value(
		t,
		quic.ingest_from_ecn(p.server, now + 5, {net.IP4_Loopback, 4000}, buf[:n], .Not_ECT, true),
		.None,
	)
	got: [8]u8
	received, fin, re := quic.read(p.server, 4, got[:])
	testing.expect_value(t, re, .None)
	testing.expect(t, received == 1 && fin && got[0] == 2)
}

// An ACK reports how long its sender held the largest packet, and the
// receiver takes that time out of its RTT sample (RFC 9002 section 5.3): an
// ACK sent 20 ms after the packet arrived over a zero-delay link gives a 20 ms
// latest_rtt but does not raise smoothed_rtt.
@(test)
conn_ack_delay_is_taken_out_of_the_rtt :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	testing.expect(t, quic.established(p.client) && quic.established(p.server))
	before := quic.connection_stats(p.client)
	now := us(p.link.now)
	payload := [?]u8{'d', 'e', 'l', 'a', 'y'}
	_, we := quic.write(p.client, 0, payload[:], true)
	testing.expect_value(t, we, quic.Connection_Error.None)
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, pe := quic.pump(p.client, now, buf[:])
	testing.expect(t, pe == .None && n > 0)
	testing.expect_value(t, quic.ingest(p.server, now, 1, buf[:n]), quic.Connection_Error.None)
	testing.expect_value(t, quic.recovery_pending_ack_delay(&p.server.model, .Application, now + 20 * quic.MICROS), 20 * quic.MICROS)
	n, pe = quic.pump(p.server, now + 20 * quic.MICROS, buf[:])
	testing.expect(t, pe == .None && n > 0)
	testing.expect_value(t, quic.ingest(p.client, now + 20 * quic.MICROS, 2, buf[:n]), quic.Connection_Error.None)
	after := quic.connection_stats(p.client)
	testing.expect_value(t, after.latest_rtt, 20 * quic.MICROS)
	testing.expectf(
		t,
		after.smoothed_rtt <= before.smoothed_rtt,
		"smoothed_rtt %d -> %d",
		before.smoothed_rtt,
		after.smoothed_rtt,
	)
	got: [8]u8
	rn, fin, re := quic.read(p.server, 0, got[:])
	testing.expect(t, re == .None && fin && rn == len(payload))
}

// A pair whose server advertises 300 bytes for the connection and 256 for
// each stream, and frames the client never sent injected into the server.
flow_pair :: proc(t: ^testing.T) -> ^Pair {
	limits := wide_limits()
	limits.recv_max_data = 300
	limits.recv_max_stream_data = 256
	p := open_pair(t, limits, false)
	settle(t, p)
	return p
}

inject_stream :: proc(t: ^testing.T, p: ^Pair, id, offset: u64, data: []u8, fin: bool) -> quic.Connection_Error {
	frame: [512]u8
	at, ok := quic.encode_stream(frame[:], 0, id, offset, data, fin)
	assert(ok)
	return inject_from_client(t, p, frame[:at])
}

inject_reset :: proc(t: ^testing.T, p: ^Pair, id, final_size: u64) -> quic.Connection_Error {
	frame: [64]u8
	at, ok := quic.encode_reset(frame[:], 0, id, final_size, 9)
	assert(ok)
	return inject_from_client(t, p, frame[:at])
}

// RFC 9000 section 4.1: "A receiver MUST close the connection with an error
// of type FLOW_CONTROL_ERROR if the sender violates the advertised connection
// or stream data limits". Two streams within their own credit together pass
// the connection's.
@(test)
conn_data_past_max_data_across_streams_is_flow_control_error :: proc(t: ^testing.T) {
	p := flow_pair(t)
	defer close_pair(p)
	data: [200]u8
	testing.expect_value(t, inject_stream(t, p, 0, 0, data[:], false), quic.Connection_Error.None)
	testing.expect(t, p.server.phase != .Failed)
	testing.expect(t, inject_stream(t, p, 4, 0, data[:], false) != .None)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0x3))
}

// RFC 9000 section 4.5: the final size of RESET_STREAM counts against the
// connection's flow control as if every byte up to it had been received.
@(test)
conn_reset_final_size_past_max_data_is_flow_control_error :: proc(t: ^testing.T) {
	p := flow_pair(t)
	defer close_pair(p)
	data: [200]u8
	testing.expect_value(t, inject_stream(t, p, 0, 0, data[:], false), quic.Connection_Error.None)
	testing.expect(t, inject_reset(t, p, 4, 200) != .None)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0x3))
}

// RFC 9000 section 4.5: a FIN at a final size below bytes already received
// is FINAL_SIZE_ERROR.
@(test)
conn_fin_below_received_data_is_final_size_error :: proc(t: ^testing.T) {
	p := flow_pair(t)
	defer close_pair(p)
	data: [10]u8
	testing.expect_value(t, inject_stream(t, p, 0, 0, data[:], false), quic.Connection_Error.None)
	testing.expect(t, inject_stream(t, p, 0, 0, data[:5], true) != .None)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0x6))
}

// RFC 9000 section 19.8: an offset plus length past 2^62-1 may be closed
// with FRAME_ENCODING_ERROR or FLOW_CONTROL_ERROR. It is past any credit
// this endpoint grants, so it is the latter.
@(test)
conn_stream_offset_past_2_62_is_rejected :: proc(t: ^testing.T) {
	p := flow_pair(t)
	defer close_pair(p)
	data: [4]u8
	testing.expect(t, inject_stream(t, p, 0, u64(1) << 62 - 2, data[:], false) != .None)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0x3))
}

// After RESET_STREAM the final size is fixed (RFC 9000 section 4.5): data
// within it is a late retransmission and is ignored, data past it is
// FINAL_SIZE_ERROR.
@(test)
conn_data_after_reset_within_final_size_is_ignored :: proc(t: ^testing.T) {
	p := flow_pair(t)
	defer close_pair(p)
	data: [10]u8
	testing.expect_value(t, inject_reset(t, p, 0, 10), quic.Connection_Error.None)
	testing.expect(t, quic.receive_reset(p.server, 0))
	testing.expect_value(t, inject_stream(t, p, 0, 0, data[:], false), quic.Connection_Error.None)
	testing.expect_value(t, inject_stream(t, p, 0, 0, data[:], true), quic.Connection_Error.None)
	testing.expect(t, p.server.phase != .Failed)
	testing.expect(t, inject_stream(t, p, 0, 5, data[:], false) != .None)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0x6))
}

// RFC 9000 section 13.1: "An endpoint SHOULD treat receipt of an
// acknowledgment for a packet it did not send as a connection error of type
// PROTOCOL_VIOLATION".
@(test)
conn_ack_of_unsent_packet_is_protocol_violation :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	frame: [32]u8
	at, ok := quic.encode_ack(frame[:], 0, p.server.model.spaces[2].next_send + 5, 0)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.Protocol)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0xa))
}

// RFC 9221 section 3: a DATAGRAM frame received by an endpoint that did not
// send max_datagram_frame_size is a PROTOCOL_VIOLATION. This endpoint never
// sends it, so both DATAGRAM types close with 0xa; an unknown frame type
// stays a FRAME_ENCODING_ERROR (RFC 9000 section 12.4).
@(test)
conn_datagram_frame_is_protocol_violation :: proc(t: ^testing.T) {
	frames := [?][]u8{{0x30, 'h', 'i'}, {0x31, 0x02, 'h', 'i'}}
	for frame in frames {
		p := open_pair(t, wide_limits(), false)
		settle(t, p)
		testing.expect_value(t, inject_from_client(t, p, frame), quic.Connection_Error.Protocol)
		testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
		testing.expect_value(t, p.server.fail_code, u64(0xa))
		close_pair(p)
	}
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	testing.expect_value(t, inject_from_client(t, p, []u8{0x32, 0x00}), quic.Connection_Error.Protocol)
	testing.expect_value(t, p.server.fail_code, u64(0x7))
}

// RFC 9000 section 7.5: an endpoint that cannot buffer the CRYPTO data it is
// sent "MUST close the connection with a CRYPTO_BUFFER_EXCEEDED error code".
// After the handshake this endpoint holds POST_HANDSHAKE_CAP bytes.
@(test)
conn_post_handshake_crypto_past_the_cap_is_crypto_buffer_exceeded :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	frame: [32]u8
	at, ok := quic.encode_crypto(frame[:], 0, quic.POST_HANDSHAKE_CAP - 1, []u8{1})
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.None)
	testing.expect(t, p.server.phase != .Failed)
	at, ok = quic.encode_crypto(frame[:], 0, quic.POST_HANDSHAKE_CAP, []u8{1})
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.Capacity)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0xd))
}

// A stream reset before it sent a byte still has a receive half (RFC 9000
// section 3.2): once the peer acknowledged the RESET_STREAM, the peer's own
// RESET_STREAM, or its data, on that stream is taken, not refused as a frame
// for a stream that was never opened.
@(test)
conn_stream_reset_before_any_data_still_receives :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 0, 0x10c), quic.Connection_Error.None)
	settle(t, p)
	code, found := quic.receive_reset_error(p.server, 0)
	testing.expect(t, found && code == 0x10c)
	testing.expect_value(t, quic.reset_stream_with_error(p.server, 0, 0x10d), quic.Connection_Error.None)
	settle(t, p)
	testing.expect(t, p.client.phase != .Failed, p.client.reason)
	code, found = quic.receive_reset_error(p.client, 0)
	testing.expect(t, found && code == 0x10d)
}

// RFC 9000 section 3.1: an application can abandon a stream from Data Sent,
// where its FIN is on the wire but unacknowledged. The RESET_STREAM goes out
// in place of the lost data, which is not sent again, and the peer sees the
// reset with no byte of the stream. A stream whose data and FIN are all
// acknowledged (Data Recvd) has nothing left to reset.
@(test)
conn_reset_after_unacknowledged_fin_replaces_the_data :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	n, e := quic.write(p.client, 0, []u8{1, 2, 3}, true)
	testing.expect(t, n == 3 && e == .None)
	// The packet with the data and the FIN is lost.
	lost: [quic.CONNECTION_MAX_DATAGRAM]u8
	ln, pe := quic.pump(p.client, us(p.link.now), lost[:])
	testing.expect(t, ln > 0 && pe == .None)
	for b in p.client.bufs {
		if b.used && b.id == 0 {
			testing.expect(t, b.fin_sent && !b.fin_acked)
		}
	}
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 0, 0x10c), quic.Connection_Error.None)
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 0, 0x10c), quic.Connection_Error.Protocol)
	settle(t, p)
	code, found := quic.receive_reset_error(p.server, 0)
	testing.expect(t, found)
	testing.expect_value(t, code, 0x10c)
	got: [4]u8
	rn, _, _ := quic.read(p.server, 0, got[:])
	testing.expect_value(t, rn, 0)
	testing.expect(t, p.server.phase != .Failed, p.server.reason)

	// Data Recvd: every byte and the FIN acknowledged.
	n, e = quic.write(p.client, 4, []u8{4}, true)
	testing.expect(t, n == 1 && e == .None)
	settle(t, p)
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 4, 0x10c), quic.Connection_Error.Protocol)
}

// reset_stream_with_error refuses what RESET_STREAM cannot carry: an error
// code past 2^62-1 (RFC 9000 section 16) and a stream this endpoint only
// receives on, whose RESET_STREAM the peer would close the connection over
// (section 19.4). Neither sends anything.
@(test)
conn_reset_refuses_bad_codes_and_receive_only_streams :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	n, e := quic.write(p.client, 0, []u8{1, 2}, false)
	testing.expect(t, n == 2 && e == .None)
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 0, u64(1) << 62), quic.Connection_Error.Invalid)
	// The server's unidirectional stream 3 is receive-only at the client.
	n, e = quic.write(p.server, 3, []u8{'u'}, false)
	testing.expect(t, n == 1 && e == .None)
	settle(t, p)
	got: [4]u8
	rn, _, re := quic.read(p.client, 3, got[:])
	testing.expect(t, rn == 1 && re == .None)
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 3, 5), quic.Connection_Error.Protocol)
	settle(t, p)
	testing.expect(t, p.server.phase != .Failed, p.server.reason)
	testing.expect(t, p.client.phase != .Failed, p.client.reason)
	_, reset := quic.receive_reset_error(p.server, 3)
	testing.expect(t, !reset)
	// Stream 0 was not reset by the refused call: its bytes arrive.
	rn, _, re = quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 2 && re == .None)
	_, reset = quic.receive_reset_error(p.server, 0)
	testing.expect(t, !reset)
}

// A stream waiting for flow-control credit can still be reset. Its final
// size is every byte the application wrote, all of them within the credit
// the peer granted (write refuses the rest), so the peer's flow control
// accounts for each (RFC 9000 section 4.5).
@(test)
conn_reset_of_a_flow_blocked_stream_carries_the_written_size :: proc(t: ^testing.T) {
	tight := wide_limits()
	tight.max_stream_data = 4
	tight.recv_max_stream_data = 4
	p := open_pair(t, tight, false)
	defer close_pair(p)
	settle(t, p)
	n, e := quic.write(p.client, 0, []u8{1, 2, 3, 4}, false)
	testing.expect(t, n == 4 && e == .None)
	n, e = quic.write(p.client, 0, []u8{5}, false)
	testing.expect(t, n == 0 && e == .Flow_Control)
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 0, 7), quic.Connection_Error.None)
	settle(t, p)
	code, reset := quic.receive_reset_error(p.server, 0)
	testing.expect(t, reset && code == 7)
	testing.expect(t, p.server.phase != .Failed, p.server.reason)

	// Written but never sent: the final size still counts them.
	q := open_pair(t, wide_limits(), false)
	defer close_pair(q)
	settle(t, q)
	data: [100]u8
	n, e = quic.write(q.client, 0, data[:], false)
	testing.expect(t, n == 100 && e == .None)
	testing.expect_value(t, quic.reset_stream_with_error(q.client, 0, 7), quic.Connection_Error.None)
	settle(t, q)
	code, reset = quic.receive_reset_error(q.server, 0)
	testing.expect(t, reset && code == 7)
	final: u64
	for b in q.server.bufs {
		if b.used && b.id == 0 {
			final = b.recv_final
		}
	}
	testing.expect_value(t, final, u64(100))
}

// Feeds one datagram of the server to the client count times and records
// after which arrivals the client answered.
closing_replies :: proc(t: ^testing.T, p: ^Pair, datagram: []u8, count: int, replies: ^[dynamic]int, last: []u8) -> int {
	out: [quic.CONNECTION_MAX_DATAGRAM]u8
	last_n := 0
	for i in 1 ..= count {
		e := quic.ingest(p.client, us(p.link.now), 2, datagram)
		testing.expect(t, e == .None || e == .Failed, "a closing endpoint takes packets in")
		n, _ := quic.pump(p.client, us(p.link.now), out[:])
		if n > 0 {
			append(replies, i)
			last_n = copy(last, out[:n])
		}
	}
	return last_n
}

// RFC 9000 section 10.2.1: "An endpoint in the closing state sends a packet
// containing a CONNECTION_CLOSE frame in response to any incoming packet that
// it attributes to the connection", and "SHOULD limit the rate at which it
// generates packets in the closing state". A client whose only
// CONNECTION_CLOSE is lost sends it again when the server's next packet
// arrives, then on the 2nd, 4th, 8th and 16th, until the closing period of
// three PTOs ends.
@(test)
conn_lost_close_is_resent_on_peer_packets :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	testing.expect_value(t, quic.close_with_application_error(p.client, 0x10c), quic.Connection_Error.None)
	sent, se := post(p, p.client, {drop = true})
	testing.expect(t, sent > 0 && se == .None)
	testing.expect_value(t, p.client.phase, quic.Connection_Phase.Draining)
	testing.expect_value(t, quic.queue_ping(p.server), quic.Connection_Error.None)
	ping: [quic.CONNECTION_MAX_DATAGRAM]u8
	pn, pe := quic.pump(p.server, us(p.link.now), ping[:])
	testing.expect(t, pn > 0 && pe == .None)
	replies: [dynamic]int
	defer delete(replies)
	again: [quic.CONNECTION_MAX_DATAGRAM]u8
	an := closing_replies(t, p, ping[:pn], 20, &replies, again[:])
	testing.expect_value(t, len(replies), 5)
	if len(replies) == 5 {
		testing.expect_value(t, [5]int{replies[0], replies[1], replies[2], replies[3], replies[4]}, [5]int{1, 2, 4, 8, 16})
	}
	// The repeat is the close the server never saw.
	testing.expect(t, an > 0)
	_ = quic.ingest(p.server, us(p.link.now), 1, again[:an])
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Draining)
	code, application, closed := quic.peer_close(p.server)
	testing.expect(t, closed && application && code == 0x10c)
	// The closing period is three PTOs, max_ack_delay included (RFC 9000
	// section 10.2); past it the client answers nothing.
	timer := quic.connection_timer(p.client, us(p.link.now))
	testing.expect(t, timer.armed)
	testing.expect(t, timer.at >= us(p.link.now) + 3 * quic.recovery_base_pto(&p.client.model, .Application) - 1)
	out: [quic.CONNECTION_MAX_DATAGRAM]u8
	_, te := quic.connection_on_timeout(p.client, timer.at, out[:])
	testing.expect_value(t, te, quic.Connection_Error.None)
	testing.expect_value(t, p.client.phase, quic.Connection_Phase.Closed)
	testing.expect_value(t, quic.ingest(p.client, timer.at, 2, ping[:pn]), quic.Connection_Error.Closed)
	n, e := quic.pump(p.client, timer.at, out[:])
	testing.expect(t, n == 0 && e == .Closed)
}

// A connection that fails with a transport error enters the same closing
// state after its one CONNECTION_CLOSE (RFC 9000 section 10.2): it keeps the
// close and answers the peer's packets until the closing period ends, and
// tells its owner the state may not be dropped before then.
@(test)
conn_failed_connection_resends_its_lost_close :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	// 0x40 starts a two-byte frame type that never arrives: FRAME_ENCODING_ERROR.
	bad: [128]u8
	bn := migration_peer_packet(p, bad[:], []u8{0x40}, p.server.model.spaces[2].next_send + 8)
	testing.expect_value(t, quic.ingest(p.client, us(p.link.now), 2, bad[:bn]), quic.Connection_Error.Protocol)
	testing.expect_value(t, p.client.phase, quic.Connection_Phase.Failed)
	sent, se := post(p, p.client, {drop = true})
	testing.expect(t, sent > 0 && se == .None)
	now := us(p.link.now)
	testing.expect(t, !quic.drain_complete(p.client, now))
	timer := quic.connection_timer(p.client, now)
	testing.expect(t, timer.armed && timer.at >= now + 3 * quic.recovery_base_pto(&p.client.model, .Application) - 1)
	testing.expect_value(t, quic.queue_ping(p.server), quic.Connection_Error.None)
	ping: [quic.CONNECTION_MAX_DATAGRAM]u8
	pn, pe := quic.pump(p.server, now, ping[:])
	testing.expect(t, pn > 0 && pe == .None)
	replies: [dynamic]int
	defer delete(replies)
	again: [quic.CONNECTION_MAX_DATAGRAM]u8
	an := closing_replies(t, p, ping[:pn], 4, &replies, again[:])
	testing.expect_value(t, len(replies), 3)
	testing.expect(t, an > 0)
	_ = quic.ingest(p.server, now, 1, again[:an])
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Draining)
	code, application, closed := quic.peer_close(p.server)
	testing.expect(t, closed && !application && code == 0x7)
	// The phase and the errors the owner sees stay those of a failed connection.
	testing.expect_value(t, p.client.phase, quic.Connection_Phase.Failed)
	out: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, e := quic.pump(p.client, now, out[:])
	testing.expect(t, n == 0 && e == .Failed)
	_, te := quic.connection_on_timeout(p.client, timer.at, out[:])
	testing.expect_value(t, te, quic.Connection_Error.Failed)
	testing.expect(t, quic.drain_complete(p.client, timer.at))
	testing.expect(t, !quic.connection_timer(p.client, timer.at).armed)
	testing.expect_value(t, quic.ingest(p.client, timer.at, 2, ping[:pn]), quic.Connection_Error.Failed)
	n, e = quic.pump(p.client, timer.at, out[:])
	testing.expect(t, n == 0 && e == .Failed)
}

// RFC 9002 section 7.7: "Senders MUST either use pacing or limit such bursts.
// Senders SHOULD limit bursts to the initial congestion window". With a
// window far past the initial one and plenty of data, the client sends ten
// full datagrams at once, then one more each time its pacing timer fires.
@(test)
conn_burst_is_limited_to_the_initial_window :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), true, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	m := &p.client.model
	m.congestion_window = 64 * 1200
	m.ssthresh = i64(m.congestion_window)
	// Idle for a while: the bucket is full again.
	p.link.now += 5000
	data: [32 * 1024]u8
	n, e := quic.write(p.client, 0, data[:], false)
	testing.expect(t, n == len(data) && e == .None)
	now := us(p.link.now)
	out: [quic.CONNECTION_MAX_DATAGRAM]u8
	burst := 0
	for _ in 0 ..< 64 {
		sn, se := quic.pump(p.client, now, out[:])
		if se != .None || sn == 0 {
			testing.expect_value(t, se, quic.Connection_Error.Congestion)
			break
		}
		testing.expect_value(t, sn, 1200)
		burst += 1
	}
	testing.expect_value(t, burst, 10)
	testing.expect(t, quic.connection_stats(p.client).bytes_in_flight < m.congestion_window)
	timer := quic.connection_timer(p.client, now)
	testing.expect(t, timer.armed && timer.kind == .Pacing)
	testing.expect(t, timer.at > now && timer.at <= now + max(m.smoothed_rtt, 1))
	sn, se := quic.pump(p.client, timer.at - 1, out[:])
	testing.expect(t, sn == 0 && se == .Congestion)
	sn, se = quic.connection_on_timeout(p.client, timer.at, out[:])
	testing.expect(t, sn == 1200 && se == .None)
	// The timer let one packet go; it neither probed nor declared a loss.
	testing.expect_value(t, m.pto_count, 0)
	testing.expect(t, !p.client.force_probe)
}

Blocked_Frames :: struct {
	data:    [dynamic]u64,
	streams: [dynamic][2]u64, // kind (0 bidirectional, 1 unidirectional), limit
	stream:  [dynamic][2]u64, // stream ID, limit
}

blocked_frames_destroy :: proc(b: ^Blocked_Frames) {
	delete(b.data)
	delete(b.streams)
	delete(b.stream)
}

// Opens a 1-RTT datagram of the client with the server's keys and collects
// its BLOCKED frames. Only the frames a control packet of this library
// carries are walked: PADDING, PING, ACK, MAX_* and *_BLOCKED.
collect_blocked :: proc(t: ^testing.T, p: ^Pair, datagram: []u8, into: ^Blocked_Frames) {
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	n := copy(packet[:], datagram)
	dcid := p.server.local_cid_len
	if quic.handshake_header_protection_remove(&p.server.hs, packet[:n], .One_RTT, dcid) != .None {
		testing.expect(t, false, "header protection")
		return
	}
	view, _, verr := quic.packet_decode_v1(packet[:n], dcid)
	fields, ferr := quic.unprotected_fields_decode(view, packet[:n])
	if verr != .None || ferr != .None {
		testing.expect(t, false, "packet header")
		return
	}
	sp := p.server.model.spaces[2]
	full, _ := quic.pn_decode(sp.has_largest_recv, sp.largest_recv, u64(fields.packet_number), fields.packet_number_length * 8)
	header := view.packet_number_offset + fields.packet_number_length
	plain: [quic.CONNECTION_MAX_DATAGRAM]u8
	pn, oerr := quic.handshake_payload_open(&p.server.hs, plain[:], packet[:header], packet[header:n], .One_RTT, full)
	if oerr != .None {
		testing.expect(t, false, "packet protection")
		return
	}
	src := plain[:pn]
	next :: proc(src: []u8, at: ^int) -> u64 {
		v, used, err := quic.varint_decode(src[at^:])
		assert(err == .None)
		at^ += used
		return v
	}
	at := 0
	for at < len(src) {
		kind := src[at]
		at += 1
		switch kind {
		case 0x00, 0x01:
		case 0x02:
			_ = next(src, &at)
			_ = next(src, &at)
			count := next(src, &at)
			_ = next(src, &at)
			for _ in 0 ..< count {
				_ = next(src, &at)
				_ = next(src, &at)
			}
		case 0x10, 0x12, 0x13:
			_ = next(src, &at)
		case 0x11:
			_ = next(src, &at)
			_ = next(src, &at)
		case 0x14:
			append(&into.data, next(src, &at))
		case 0x15:
			id := next(src, &at)
			append(&into.stream, [2]u64{id, next(src, &at)})
		case 0x16, 0x17:
			append(&into.streams, [2]u64{u64(kind - 0x16), next(src, &at)})
		case:
			// A STREAM or other frame: no BLOCKED frame shares its packet.
			return
		}
	}
}

// Pumps the client until it has nothing to send, collecting its BLOCKED
// frames, and hands every datagram to the server unless drop is set.
drain_blocked :: proc(t: ^testing.T, p: ^Pair, into: ^Blocked_Frames, drop := false) {
	out: [quic.CONNECTION_MAX_DATAGRAM]u8
	for _ in 0 ..< 32 {
		n, e := quic.pump(p.client, us(p.link.now), out[:])
		if n == 0 || e != .None {
			return
		}
		collect_blocked(t, p, out[:n], into)
		if !drop {
			_ = quic.ingest(p.server, us(p.link.now), 1, out[:n])
			server_answers(p)
		}
	}
}

// Hands everything the server has to send (its ACKs) to the client.
server_answers :: proc(p: ^Pair) {
	out: [quic.CONNECTION_MAX_DATAGRAM]u8
	for _ in 0 ..< 32 {
		n, e := quic.pump(p.server, us(p.link.now), out[:])
		if n == 0 || e != .None {
			return
		}
		_ = quic.ingest(p.client, us(p.link.now), 2, out[:n])
	}
}

// RFC 9000 section 4.1: "A sender SHOULD send a STREAM_DATA_BLOCKED or
// DATA_BLOCKED frame to indicate to the receiver that it has data to write
// but is blocked by flow control limits", and section 19.14: "A sender
// SHOULD send a STREAMS_BLOCKED frame (type=0x16 or 0x17) when it wishes to
// open a stream but is unable to do so due to the maximum stream limit".
// One frame goes out per limit value; a lost one is sent again only while
// that limit still holds.
@(test)
conn_flow_blocked_sender_reports_blocked :: proc(t: ^testing.T) {
	limits := wide_limits()
	limits.max_data = 1000
	limits.max_stream_data = 600
	limits.max_streams = 2
	p := open_pair(t, limits, false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	seen: Blocked_Frames
	defer blocked_frames_destroy(&seen)
	data: [600]u8
	n, e := quic.write(p.client, 0, data[:], false)
	testing.expect(t, n == 600 && e == .None)
	n, e = quic.write(p.client, 0, data[:1], false)
	testing.expect(t, n == 0 && e == .Flow_Control)
	drain_blocked(t, p, &seen)
	testing.expect_value(t, len(seen.stream), 1)
	if len(seen.stream) == 1 {
		testing.expect_value(t, seen.stream[0], [2]u64{0, 600})
	}
	testing.expect(t, len(seen.data) == 0 && len(seen.streams) == 0)
	// Refused again at the same limit: no second frame.
	n, e = quic.write(p.client, 0, data[:1], false)
	testing.expect(t, n == 0 && e == .Flow_Control)
	drain_blocked(t, p, &seen)
	testing.expect_value(t, len(seen.stream), 1)

	// Stream 4 runs into the connection's limit, not its own.
	n, e = quic.write(p.client, 4, data[:400], false)
	testing.expect(t, n == 400 && e == .None)
	n, e = quic.write(p.client, 4, data[:1], false)
	testing.expect(t, n == 0 && e == .Flow_Control)
	// A third bidirectional stream is past the peer's limit of two.
	testing.expect_value(t, quic.stream_admission(p.client, 8), quic.Connection_Error.Flow_Control)
	n, e = quic.write(p.client, 8, data[:1], false)
	testing.expect(t, n == 0 && e == .Flow_Control)
	// The first DATA_BLOCKED and STREAMS_BLOCKED are lost.
	drain_blocked(t, p, &seen, drop = true)
	testing.expect_value(t, len(seen.data), 1)
	testing.expect_value(t, len(seen.streams), 1)
	if len(seen.data) == 1 && len(seen.streams) == 1 {
		testing.expect_value(t, seen.data[0], u64(1000))
		testing.expect_value(t, seen.streams[0], [2]u64{0, 2})
	}
	testing.expect_value(t, len(seen.stream), 1)
	// Each PTO probes with whatever is due; the lost frames go again.
	out: [quic.CONNECTION_MAX_DATAGRAM]u8
	for round := 0; round < 8 && (len(seen.data) < 2 || len(seen.streams) < 2); round += 1 {
		timer := quic.connection_timer(p.client, us(p.link.now))
		if !timer.armed || timer.idle {
			break
		}
		p.link.now = max(p.link.now, tick_of(timer.at))
		tn, te := quic.connection_on_timeout(p.client, us(p.link.now), out[:])
		if te == .None && tn > 0 {
			collect_blocked(t, p, out[:tn], &seen)
			_ = quic.ingest(p.server, us(p.link.now), 1, out[:tn])
			server_answers(p)
		}
		drain_blocked(t, p, &seen)
	}
	// The probe and the later loss of the first copy may each send it.
	testing.expect(t, len(seen.data) >= 2 && len(seen.streams) >= 2)
	for v in seen.data {
		testing.expect_value(t, v, u64(1000))
	}
	for v in seen.streams {
		testing.expect_value(t, v, [2]u64{0, 2})
	}
	// STREAM_DATA_BLOCKED was acknowledged and is not sent again.
	testing.expect_value(t, len(seen.stream), 1)
}

// One authenticated packet carrying 100 STREAM frames (fragments of one
// stream) and 40 MAX_STREAM_DATA frames is processed whole: RFC 9000 section
// 12.4 sets no limit on frames of one kind in a packet.
@(test)
conn_packet_with_many_frames_of_one_kind_is_processed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	frame: [1100]u8
	at := 0
	ok: bool
	for i in 0 ..< 100 {
		at, ok = quic.encode_stream(frame[:], at, 0, u64(i), []u8{u8(i)}, i == 99)
		assert(ok)
	}
	for i in 0 ..< 40 {
		frame[at] = 0x11
		at, ok = quic.put_varint(frame[:], at + 1, 0)
		assert(ok)
		at, ok = quic.put_varint(frame[:], at, u64(2000 + i))
		assert(ok)
	}
	packet := raw_application_packet(t, p, frame[:at])
	defer delete(packet)
	testing.expect_value(t, quic.ingest(p.server, us(p.link.now), p.server.model.path, packet), .None)
	testing.expect(t, quic.established(p.server), p.server.reason)
	got: [128]u8
	rn, fin, e := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 100 && fin && e == .None)
	for i in 0 ..< rn {
		testing.expect_value(t, got[i], u8(i))
	}
	limit: u64
	for b in p.server.bufs {
		if b.used && b.id == 0 {
			limit = b.send_limit
		}
	}
	testing.expect_value(t, limit, u64(2039))
}

// An authenticated 1-RTT packet with no frames at all is a PROTOCOL_VIOLATION
// (RFC 9000 section 12.4). A 4-byte packet number leaves room for the header
// protection sample with an empty payload.
@(test)
conn_empty_one_rtt_payload_is_a_protocol_violation :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	packet := raw_application_packet(t, p, nil, 4)
	defer delete(packet)
	testing.expect_value(t, quic.ingest(p.server, us(p.link.now), p.server.model.path, packet), quic.Connection_Error.Protocol)
	testing.expect_value(t, p.server.fail_code, u64(0xa))
	testing.expect_value(t, p.server.reason, "packet without frames")
}

// A client that refuses the server's certificate closes with CRYPTO_ERROR,
// 0x0100 plus the TLS alert (RFC 9001 section 4.8), in a packet the server
// can read, so the server learns why instead of timing out.
@(test)
conn_refused_server_certificate_is_closed_with_crypto_error :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	other: tls.Cert_Pool
	defer tls.cert_pool_destroy(&other)
	if added, roots_error := tls.cert_pool_parse(&other, #load("../../testdata/mtls/root.pem")); !added || roots_error != nil {
		testing.expect(t, false, "the other roots did not load")
		return
	}
	p.client.material.roots = other.roots[:other.count]
	for _ in 0 ..< 16 {
		if p.client.phase == .Failed {
			break
		}
		_, _ = post(p, p.client, {})
		_, _ = post(p, p.server, {})
		_ = deliver(p, i64(p.link.now))
	}
	testing.expect_value(t, p.client.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.client.reason, "authenticate")
	testing.expect_value(t, p.client.fail_code, u64(0x100 + 48))
	out: [1500]u8
	m, e := quic.pump(p.client, us(p.link.now), out[:])
	testing.expect_value(t, e, quic.Connection_Error.None)
	if testing.expect(t, m > 0) {
		_ = quic.ingest(p.server, us(p.link.now), 1, out[:m])
		code, application, closed := quic.peer_close(p.server)
		testing.expect(t, closed && !application)
		testing.expect_value(t, code, u64(0x100 + 48))
	}
}

// RFC 9000 section 13.3: a RETIRE_CONNECTION_ID is sent again when the packet
// that carried it is lost, until one is acknowledged, and then never again.
@(test)
conn_lost_retirement_is_sent_again_until_acknowledged :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	testing.expect_value(t, quic.rotate_peer_id(p.client), .None)
	retiring := -1
	for entry, i in p.client.migration.retire {
		if entry.used {
			retiring = i
		}
	}
	if !testing.expect(t, retiring >= 0, "rotation queued no retirement") {
		return
	}
	sequence := p.client.migration.retire[retiring].sequence
	sends, dropped := 0, false
	last_pn: u64 = max(u64)
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	now := us(p.link.now)
	for _ in 0 ..< 400 {
		now += 10 * quic.MICROS
		for c in ([2]^quic.Connection{p.client, p.server}) {
			n, _, e := quic.pump_to(c, now, buf[:])
			testing.expect(t, e == .None || e == .Congestion || e == .Anti_Amplification)
			if n <= 0 {
				// A probe timeout sends a probe; its acknowledgement declares
				// the dropped packet lost.
				if timer := quic.connection_timer(c, now); timer.armed && now >= timer.at {
					n, _ = quic.connection_on_timeout(c, now, buf[:])
				}
			}
			if n <= 0 {
				continue
			}
			if c == p.client {
				entry := p.client.migration.retire[retiring]
				if entry.used && entry.sequence == sequence && entry.in_flight && entry.pn != last_pn {
					last_pn = entry.pn
					sends += 1
					if !dropped {
						// The first packet with the retirement is lost.
						dropped = true
						continue
					}
				}
				_ = quic.ingest_from(p.server, now, {net.IP4_Loopback, 4000}, buf[:n])
			} else {
				_ = quic.ingest_from(p.client, now, {net.IP4_Loopback, 4001}, buf[:n])
			}
		}
	}
	testing.expectf(t, sends >= 2, "the retirement was sent %d times", sends)
	testing.expect(t, !p.client.migration.retire[retiring].used || p.client.migration.retire[retiring].sequence != sequence)
	for entry in p.server.migration.local {
		testing.expect(t, !entry.used || entry.sequence != sequence)
	}
}

// RFC 9000 section 10.3.1: a client that uses zero-length connection IDs still
// recognises a stateless reset by the token the server gave it, in the
// trailing 16 bytes of a datagram it cannot process.
@(test)
conn_stateless_reset_with_a_zero_length_local_cid :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false, zero_client_cid = true)
	defer close_pair(p)
	settle(t, p)
	if !testing.expect(t, quic.established(p.client) && p.client.local_cid_len == 0) {
		return
	}
	token := [16]u8 {
		0  = 91,
		15 = 19,
	}
	testing.expect_value(t, quic.migration_enable(p.client, {net.IP4_Loopback, 4001}, 4, false, nil, token[:]), .None)
	_, we := quic.write(p.client, 0, []u8{1, 2, 3}, false)
	assert(we == .None)
	packet: [24]u8
	packet[0] = 0x40
	packet[3] = 0x5a
	copy(packet[len(packet) - 16:], token[:])
	other := packet
	other[len(other) - 1] ~= 1
	testing.expect(t, !quic.observe_unrouted_reset(p.client, other[:]), "a datagram without the token was taken as a reset")
	testing.expect(t, quic.observe_unrouted_reset(p.client, packet[:]))
	testing.expect(t, quic.was_stateless_reset(p.client))
	testing.expect_value(t, p.client.phase, quic.Connection_Phase.Closed)
	testing.expect_value(t, quic.connection_stats(p.client).retained, 0)
	testing.expect(t, !quic.observe_unrouted_reset(p.client, packet[:]))
}

// Sends what c has, dropping a datagram the link is too small for as a path
// that refuses it would. A probe is the only datagram that can be too large.
pmtu_post :: proc(t: ^testing.T, p: ^Pair, c: ^quic.Connection, silent := false) -> int {
	// On the heap: small_stack_run drives a pair on a small stack.
	buf := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	defer delete(buf)
	n, err := quic.pump(c, us(p.link.now), buf[:])

	if err != .None || n == 0 {
		return 0
	}

	src, dst := endpoint(c, p)
	sent := sim.send(&p.link, src, dst, buf[:n], {})
	testing.expect(t, silent || sent == .None || quic.output_mtu_probe(c), "only a probe is too large")
	return n
}

// Runs both sides until nothing is sent, then fires the earliest timer, for
// rounds rounds.
// With silent, a datagram larger than the link carries is lost without a
// word, as over a path whose ICMP messages are filtered.
pmtu_drive :: proc(t: ^testing.T, p: ^Pair, rounds: int, silent := false) {
	// On the heap: small_stack_run drives a pair on a small stack.
	buf := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	defer delete(buf)

	for _ in 0 ..< rounds {
		sent := pmtu_post(t, p, p.client, silent) + pmtu_post(t, p, p.server, silent)
		testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)

		if sent > 0 || p.link.stats.packets > 0 {
			continue
		}

		first: ^quic.Connection
		at: i64

		for c in ([2]^quic.Connection{p.client, p.server}) {
			timer := quic.connection_timer(c, us(p.link.now))

			if timer.armed && (first == nil || timer.at < at) {
				first, at = c, timer.at
			}
		}

		if first == nil {
			return
		}

		p.link.now = max(p.link.now, tick_of(at))
		n, e := quic.connection_on_timeout(first, us(p.link.now), buf[:])

		if e == .None && n > 0 {
			src, dst := endpoint(first, p)
			_ = sim.send(&p.link, src, dst, buf[:n], {})
		}
	}
}

// Opens a pair over a link that carries datagrams of up to mtu bytes, with
// both sides searching toward 65527, their congestion windows and stream
// windows wide enough for a few datagrams that large.
pmtu_pair :: proc(t: ^testing.T, mtu: int) -> ^Pair {
	windows := quic.Stream_Windows {
		send      = 4 * quic.CONNECTION_MAX_DATAGRAM,
		recv      = 4 * quic.CONNECTION_MAX_DATAGRAM,
		allocator = context.allocator,
	}
	p := open_pair(t, wide_limits(), false, windows)
	settle(t, p)
	sim.destroy(&p.link)
	delete(p.payloads)
	p.payloads = make([]u8, len(p.slots) * mtu)
	testing.expect_value(t, sim.init(&p.link, p.slots, p.payloads, mtu, p.timers), sim.Error.None)
	quic.pmtu_configure(p.client, 65527)
	quic.pmtu_configure(p.server, 65527)
	p.client.model.congestion_window = 4 * quic.CONNECTION_MAX_DATAGRAM
	p.server.model.congestion_window = 4 * quic.CONNECTION_MAX_DATAGRAM
	return p
}

// The stack a thread is given for small_stack_run: well under the 512 KiB
// of a macOS secondary thread, which the buffers of the largest datagram
// (64 KiB each) used to fill on the send path alone. The address sanitizer
// pads every frame with redzones, so a sanitized build gets four times as
// much.
SMALL_STACK :: 4 * 256 * 1024 when .Address in ODIN_SANITIZER_FLAGS else 256 * 1024

Small_Stack_Job :: struct {
	ctx:  runtime.Context,
	work: proc(job: ^Small_Stack_Job),
	t:    ^testing.T,
	done: bool,
}

// Runs job.work on a thread whose stack is SMALL_STACK bytes: a path that
// needs more overflows it, and the test crashes.
small_stack_run :: proc(t: ^testing.T, job: ^Small_Stack_Job) {
	job.ctx = context
	job.t = t
	attributes: posix.pthread_attr_t
	testing.expect_value(t, posix.pthread_attr_init(&attributes), posix.Errno.NONE)
	defer posix.pthread_attr_destroy(&attributes)
	testing.expect_value(t, posix.pthread_attr_setstacksize(&attributes, SMALL_STACK), posix.Errno.NONE)
	thread: posix.pthread_t
	started := posix.pthread_create(
		&thread,
		&attributes,
		proc "c" (data: rawptr) -> rawptr {
			job := cast(^Small_Stack_Job)data
			context = job.ctx
			job.work(job)
			// Not a thread of core:thread: its scratch is freed here.
			quic.scratch_release()
			job.done = true
			return nil
		},
		job,
	)
	testing.expect_value(t, started, posix.Errno.NONE)
	posix.pthread_join(thread, nil)
	testing.expect(t, job.done)
}

// A pair raises its datagrams to the largest, carries data in them and
// acknowledges it, all on a thread with a small stack: building, sealing
// and opening a datagram take their buffers from the thread's scratch, not
// from the stack.
@(test)
conn_largest_datagrams_fit_a_small_stack :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	job := Small_Stack_Job {
		work = proc(job: ^Small_Stack_Job) {
			t := job.t
			p := pmtu_pair(t, quic.CONNECTION_MAX_DATAGRAM)
			defer close_pair(p)
			pmtu_drive(t, p, 64)
			testing.expect_value(t, p.client.max_datagram, quic.CONNECTION_MAX_DATAGRAM)
			body := make([]u8, 3 * quic.CONNECTION_MAX_DATAGRAM)
			defer delete(body)

			for &octet, i in body {
				octet = u8(i * 7)
			}

			n, we := quic.write(p.client, 0, body, true)
			testing.expect(t, we == .None && n == len(body))
			pmtu_drive(t, p, 400)
			got := make([]u8, len(body) + 1)
			defer delete(got)
			read, fin, re := quic.read(p.server, 0, got)
			testing.expect(t, re == .None && fin && read == len(body))
			testing.expect(t, string(got[:read]) == string(body))
		},
	}
	small_stack_run(t, &job)
}

// A probe is no larger than the congestion window has room for: with the
// initial window, the first probe is the window's size, not the ceiling.
@(test)
conn_pmtu_probe_fits_the_congestion_window :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	p := pmtu_pair(t, quic.CONNECTION_MAX_DATAGRAM)
	defer close_pair(p)
	p.client.model.congestion_window = 12000
	// A sender that paused: its bucket is full.
	p.client.model.pacer_tokens = quic.initial_window(p.client.model.max_datagram_size)
	room := p.client.model.congestion_window - p.client.model.bytes_in_flight
	testing.expect(t, room > quic.K_MIN_INITIAL_DATAGRAM + quic.PMTU_STEP)
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8 = ---
	size, e := quic.pump(p.client, us(p.link.now), buf[:])
	testing.expect_value(t, e, quic.Connection_Error.None)
	testing.expect(t, quic.output_mtu_probe(p.client), "a probe")
	testing.expect_value(t, size, room)
	testing.expect_value(t, p.client.pmtu.probe, room)
}

// Over a link that carries the largest datagram, one acknowledged probe
// raises both sides to it, and data then goes out in datagrams that large.
@(test)
conn_pmtu_raises_to_what_the_link_carries :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	p := pmtu_pair(t, quic.CONNECTION_MAX_DATAGRAM)
	defer close_pair(p)
	pmtu_drive(t, p, 64)
	testing.expect_value(t, p.client.max_datagram, quic.CONNECTION_MAX_DATAGRAM)
	testing.expect_value(t, p.server.max_datagram, quic.CONNECTION_MAX_DATAGRAM)

	body: [3 * quic.CONNECTION_MAX_DATAGRAM]u8
	n, we := quic.write(p.client, 0, body[:], true)
	testing.expect(t, we == .None && n == len(body))
	// Written after a pause of an RTT, which refills the pacer's bucket.
	p.link.now += tick_of(p.client.model.smoothed_rtt) + 1
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	size, _ := quic.pump(p.client, us(p.link.now), buf[:])
	// Frame headers can leave a few bytes of the datagram unused.
	testing.expectf(t, size > quic.CONNECTION_MAX_DATAGRAM - 16, "a datagram of %d", size)
}

// A path MTU probe waits for a pause that fills the pacer's bucket, and
// meanwhile holds nothing back: a sender with data and a bucket short of
// full sends its data, and the pacer then waits for the data's tokens, not
// for the probe's 65527.
@(test)
conn_pmtu_probe_waits_without_holding_data :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	p := pmtu_pair(t, quic.CONNECTION_MAX_DATAGRAM)
	defer close_pair(p)
	testing.expect_value(t, quic.pmtu_next(p.client), quic.CONNECTION_MAX_DATAGRAM)
	body: [20000]u8
	n, we := quic.write(p.client, 0, body[:], true)
	testing.expect(t, we == .None && n == len(body))
	p.client.model.congestion_window = 1 << 20
	p.client.model.pacer_at = us(p.link.now)
	p.client.model.pacer_tokens = quic.initial_window(p.client.model.max_datagram_size) - 1
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8 = ---
	sent := 0

	for {
		size, e := quic.pump(p.client, us(p.link.now), buf[:])

		if e == .Congestion || size == 0 {
			break
		}

		testing.expect_value(t, e, quic.Connection_Error.None)
		testing.expect(t, size <= p.client.max_datagram, "no probe")
		sent += 1
	}

	testing.expect(t, sent > 0, "the data went")
	testing.expect_value(t, p.client.pmtu.probe, 0)
	testing.expect(t, p.client.model.pacer_blocked)
	testing.expectf(t, p.client.model.pacer_need <= quic.PACER_BATCH * p.client.max_datagram, "waits for %d bytes", p.client.model.pacer_need)
}

// A connection that pads its 1-RTT packets to max_datagram (full_size) still
// sends its CONNECTION_CLOSE at its natural size, which the closing state
// keeps to send again (CLOSING_DATAGRAM_MAX), whatever the path carries.
@(test)
conn_full_size_close_is_not_padded :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	p := open_pair(t, wide_limits(), true)
	defer close_pair(p)
	settle(t, p)
	testing.expect_value(t, quic.close(p.client), quic.Connection_Error.None)
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8 = ---
	size, e := quic.pump(p.client, us(p.link.now), buf[:])
	testing.expect_value(t, e, quic.Connection_Error.None)
	testing.expectf(t, size > 0 && size < p.client.max_datagram, "a close of %d bytes", size)
	testing.expect_value(t, p.client.closing_len, size)
}

// A packet the recovery model holds back is never sealed, a cost that grows
// with the datagram: with the congestion window full the pump reports
// congestion before it touches the keys, which here could not seal.
@(test)
conn_refused_packet_is_not_sealed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	body: [4000]u8
	n, we := quic.write(p.client, 0, body[:], false)
	testing.expect(t, we == .None && n > 0)
	window := p.client.model.congestion_window
	p.client.model.congestion_window = p.client.model.bytes_in_flight
	p.client.hs.failed = true
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8 = ---
	size, e := quic.pump(p.client, us(p.link.now), buf[:])
	p.client.hs.failed = false
	p.client.model.congestion_window = window
	testing.expect_value(t, e, quic.Connection_Error.Congestion)
	testing.expect_value(t, size, 0)
	testing.expect_value(t, p.client.phase, quic.Connection_Phase.Established)
}

// Over a link of 1500 bytes the probes above it are lost without shrinking
// the congestion window, and the search settles within PMTU_STEP below it.
@(test)
conn_pmtu_settles_below_a_narrower_link :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	p := pmtu_pair(t, 1500)
	defer close_pair(p)
	window := p.server.model.congestion_window
	pmtu_drive(t, p, 4000)

	for c in ([2]^quic.Connection{p.client, p.server}) {
		testing.expectf(t, c.max_datagram <= 1500 && 1500 - c.max_datagram <= quic.PMTU_STEP, "settled at %d", c.max_datagram)
		testing.expect(t, quic.pmtu_next(c) == 0, "the search ended")
	}

	testing.expect(t, p.server.model.congestion_window >= window, "a lost probe is no congestion")
	testing.expect(t, quic.established(p.client) && quic.established(p.server))
}

// A path that shrinks after the search raised max_datagram, its ICMP
// messages filtered: the larger datagrams and their retransmissions are lost
// without a word. The connection takes the path for a black hole, falls
// back to the floor, sends the data again in datagrams the path carries,
// and searches again below the size lost.
@(test)
conn_pmtu_falls_back_over_a_black_hole :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	p := pmtu_pair(t, quic.CONNECTION_MAX_DATAGRAM)
	defer close_pair(p)
	pmtu_drive(t, p, 64)
	testing.expect_value(t, p.client.max_datagram, quic.CONNECTION_MAX_DATAGRAM)

	sim.destroy(&p.link)
	delete(p.payloads)
	p.payloads = make([]u8, len(p.slots) * 1500)
	testing.expect_value(t, sim.init(&p.link, p.slots, p.payloads, 1500, p.timers), sim.Error.None)
	body: [3 * quic.CONNECTION_MAX_DATAGRAM]u8

	for &octet, i in body {
		octet = u8(i * 7)
	}

	n, we := quic.write(p.client, 0, body[:], true)
	testing.expect(t, we == .None && n == len(body))
	pmtu_drive(t, p, 4000, silent = true)

	got: [len(body) + 1]u8
	read, fin, re := quic.read(p.server, 0, got[:])
	testing.expectf(t, re == .None && fin && read == len(body), "%d of %d delivered", read, len(body))
	testing.expect(t, string(got[:read]) == string(body[:read]), "other bytes")
	testing.expectf(t, p.client.max_datagram <= 1500, "still at %d", p.client.max_datagram)
	testing.expect(t, quic.established(p.client) && quic.established(p.server))
}

// Frames of several streams in one packet: the client's packet that carries
// the ends of four streams is lost and the next, of two more, arrives after
// a third one. Every stream's bytes and FIN arrive once and in order, each
// acknowledgement is credited to its own stream, and the journal empties.
@(test)
conn_multi_stream_packets_survive_loss_and_reordering :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	ids := [?]u64{0, 4, 8, 12, 16, 20, 24, 28}
	sizes := [?]int{300, 41, 700, 5, 200, 999, 64, 1}
	data: [len(ids)][1000]u8

	for &d, s in data {
		for &octet, k in d {
			octet = u8(s * 31 + k)
		}
	}

	shared_pn :: proc(c: ^quic.Connection) -> (pn: u64, frames: int) {
		for tx in c.tx {
			if tx.active && tx.pn >= pn {
				if tx.pn > pn {
					frames = 0
				}

				pn = tx.pn
				frames += 1
			}
		}

		return
	}

	write_all :: proc(p: ^Pair, ids: []u64, sizes: []int, data: [][1000]u8, first, last: int) {
		for s in first ..< last {
			n, e := quic.write(p.client, ids[s], data[s][:sizes[s]], true)
			assert(n == sizes[s] && e == .None)
		}
	}

	// Four streams in one lost packet.
	write_all(p, ids[:], sizes[:], data[:], 0, 4)
	sent, se := post(p, p.client, {drop = true})
	assert(sent > 0 && se == .None)
	_, frames := shared_pn(p.client)
	testing.expect_value(t, frames, 4)

	// Two more delayed behind the two after them.
	write_all(p, ids[:], sizes[:], data[:], 4, 6)
	_, se = post(p, p.client, {delay = 40})
	assert(se == .None)
	_, frames = shared_pn(p.client)
	testing.expect_value(t, frames, 2)
	write_all(p, ids[:], sizes[:], data[:], 6, 8)
	_, se = post(p, p.client, {})
	assert(se == .None)
	assert(deliver(p, i64(p.link.now) + 100) == .None)

	for _ in 0 ..< 16 {
		settle(t, p)
		timer := quic.connection_timer(p.client, us(p.link.now))

		if !timer.armed || timer.kind == .None {
			break
		}

		p.link.now = max(p.link.now, tick_of(timer.at))
		packet: [quic.CONNECTION_MAX_DATAGRAM]u8
		n, err := quic.connection_on_timeout(p.client, timer.at, packet[:])
		assert(err == .None)

		if n > 0 {
			src, dst := endpoint(p.client, p)
			assert(sim.send(&p.link, src, dst, packet[:n], {}) == .None)
		}

		assert(deliver(p, i64(p.link.now)) == .None)
	}

	settle(t, p)

	for id, s in ids {
		got: [1100]u8
		n, fin, e := quic.read(p.server, id, got[:])
		testing.expectf(t, e == .None && fin && n == sizes[s], "stream %d: %d of %d, fin %v", id, n, sizes[s], fin)
		testing.expectf(t, string(got[:n]) == string(data[s][:sizes[s]]), "stream %d: other bytes", id)
		b := quic.find_buf(p.client, id)
		testing.expectf(t, b == nil || b.fin_acked && b.n == 0, "stream %d: not acknowledged", id)
	}

	for tx in p.client.tx {
		testing.expect(t, !tx.active, "the journal still holds a frame")
	}
}

// FIN frames without data from several streams share a packet: that packet
// is lost, and each stream's FIN is sent again and acknowledged for that
// stream alone, with no byte delivered twice.
@(test)
conn_multi_stream_fins_survive_loss :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	ids := [?]u64{0, 4, 8}
	body := [?]u8{1, 2, 3, 4, 5, 6, 7, 8, 9}

	for id in ids {
		n, e := quic.write(p.client, id, body[:], false)
		assert(n == len(body) && e == .None)
	}

	settle(t, p)

	for id in ids {
		n, e := quic.write(p.client, id, nil, true)
		assert(n == 0 && e == .None)
	}

	_, se := post(p, p.client, {drop = true})
	assert(se == .None)
	frames := 0

	for tx in p.client.tx {
		frames += int(tx.active && tx.fin && tx.n == 0)
	}

	testing.expect_value(t, frames, len(ids))

	for _ in 0 ..< 16 {
		settle(t, p)
		timer := quic.connection_timer(p.client, us(p.link.now))

		if !timer.armed || timer.kind == .None {
			break
		}

		p.link.now = max(p.link.now, tick_of(timer.at))
		packet: [quic.CONNECTION_MAX_DATAGRAM]u8
		n, err := quic.connection_on_timeout(p.client, timer.at, packet[:])
		assert(err == .None)

		if n > 0 {
			src, dst := endpoint(p.client, p)
			assert(sim.send(&p.link, src, dst, packet[:n], {}) == .None)
		}

		assert(deliver(p, i64(p.link.now)) == .None)
	}

	settle(t, p)

	for id in ids {
		got: [32]u8
		n, fin, e := quic.read(p.server, id, got[:])
		testing.expectf(t, e == .None && fin && n == len(body), "stream %d: %d bytes, fin %v", id, n, fin)
		b := quic.find_buf(p.client, id)
		testing.expectf(t, b == nil || b.fin_acked, "stream %d: FIN not acknowledged", id)
	}
}

// Small responses of many streams fill packets with several frames each: the
// journal, one entry per frame, holds JOURNAL_PACKET_FRAMES per packet in
// flight on average, more than a hundred responses take, so the window, not
// the journal, decides what goes out before an ACK.
@(test)
conn_journal_holds_the_frames_of_every_packet_in_flight :: proc(t: ^testing.T) {
	limits := wide_limits()
	limits.max_streams = 128
	limits.recv_max_streams = 128
	p := open_pair(t, limits, false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	STREAMS :: 100
	body: [40]u8

	for s in 0 ..< STREAMS {
		n, e := quic.write(p.client, u64(4 * s), body[:], true)
		testing.expect(t, n == len(body) && e == .None)
	}

	window := p.client.model.congestion_window - p.client.model.bytes_in_flight
	testing.expectf(t, window > STREAMS * (len(body) + 8), "a window of %d", window)

	for _ in 0 ..< 64 {
		sent, e := post(p, p.client, {drop = true})
		testing.expect(t, e == .None || e == .Congestion)

		if sent == 0 {
			break
		}
	}

	waiting := 0

	for s in 0 ..< STREAMS {
		if b := quic.find_buf(p.client, u64(4 * s)); b != nil && !b.fin_sent {
			waiting += 1
		}
	}

	testing.expectf(t, waiting == 0, "%d streams wait for an ACK", waiting)
}

// A packet carries the frames of eight small responses, and a ninth waits
// for the next packet (PACKET_STREAM_FRAMES, chosen by measurement: plans,
// h3frames).
@(test)
conn_packet_carries_eight_streams :: proc(t: ^testing.T) {
	limits := wide_limits()
	limits.max_streams = 128
	limits.recv_max_streams = 128
	p := open_pair(t, limits, false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	STREAMS :: 9
	body: [8]u8

	for s in 0 ..< STREAMS {
		n, e := quic.write(p.client, u64(4 * s), body[:], true)
		testing.expect(t, n == len(body) && e == .None)
	}

	used := p.client.tx_used
	sent, e := post(p, p.client, {drop = true})
	testing.expect(t, sent > 0 && e == .None)
	testing.expect_value(t, p.client.tx_used - used, 8)
	waiting := 0

	for s in 0 ..< STREAMS {
		if b := quic.find_buf(p.client, u64(4 * s)); b != nil && !b.fin_sent {
			waiting += 1
		}
	}

	testing.expect_value(t, waiting, 1)
}

// The journal is sized for JOURNAL_PACKET_FRAMES frames per packet in
// flight, not PACKET_STREAM_FRAMES: when packets of many small frames fill
// it, a packet takes only as many frames as it has free, the stream data
// after waits, and the connection goes on. Rounds of 99 streams leave the
// journal's free entries off the multiples of a full packet, so the packet
// that fills it has fewer entries free (2) than streams due. Once the peer's
// ACKs free the entries, every byte arrives.
@(test)
conn_full_journal_holds_stream_data_back :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	limits := wide_limits()
	limits.max_streams = 128
	limits.recv_max_streams = 128
	p := open_pair(t, limits, false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	STREAMS :: 99
	ROUNDS :: 2 * quic.TX_FRAMES / STREAMS + 1
	body: [4]u8
	full := false
	capped := false

	for round in 0 ..< ROUNDS {
		for s in 0 ..< STREAMS {
			for &b, i in body {
				b = u8(round * 7 + s + i)
			}

			n, e := quic.write(p.client, u64(4 * s), body[:], round == ROUNDS - 1)
			testing.expect(t, n == len(body) && e == .None)
		}

		for _ in 0 ..< 64 {
			free := len(p.client.tx) - p.client.tx_used
			used := p.client.tx_used
			sent, e := post(p, p.client, {drop = true})
			testing.expect(t, e == .None || e == .Congestion)
			recorded := p.client.tx_used - used
			testing.expectf(t, recorded <= free, "%d entries recorded, %d free", recorded, free)
			full = full || p.client.tx_used == len(p.client.tx)
			capped = capped || recorded > 0 && recorded == free && free % 8 != 0

			if sent == 0 {
				break
			}
		}
	}

	testing.expect(t, full, "the journal never filled")
	testing.expect(t, capped, "no packet was held to the entries free")
	testing.expect_value(t, p.client.phase, quic.Connection_Phase.Established)

	for _ in 0 ..< 64 {
		settle(t, p)
		timer := quic.connection_timer(p.client, us(p.link.now))

		if !timer.armed || timer.kind == .None {
			break
		}

		p.link.now = max(p.link.now, tick_of(timer.at))
		packet: [quic.CONNECTION_MAX_DATAGRAM]u8
		n, err := quic.connection_on_timeout(p.client, timer.at, packet[:])
		testing.expect_value(t, err, quic.Connection_Error.None)

		if n > 0 {
			src, dst := endpoint(p.client, p)
			testing.expect(t, sim.send(&p.link, src, dst, packet[:n], {}) == .None)
		}

		testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	}

	settle(t, p)

	for s in 0 ..< STREAMS {
		got: [ROUNDS * len(body) + 1]u8
		n, fin, e := quic.read(p.server, u64(4 * s), got[:])
		testing.expectf(t, e == .None && fin && n == ROUNDS * len(body), "stream %d: %d bytes", s, n)

		for round in 0 ..< ROUNDS {
			for i in 0 ..< len(body) {
				testing.expect_value(t, got[round * len(body) + i], u8(round * 7 + s + i))
			}
		}
	}
}

// A packet that took the last frames of every stream with data leaves the
// sender application-limited (RFC 9002 section 7.8), even when it carries as
// many frames as a packet may; one that left a stream with data due does not.
@(test)
conn_full_packet_of_every_stream_is_application_limited :: proc(t: ^testing.T) {
	for streams in ([]int{quic.PACKET_STREAM_FRAMES, quic.PACKET_STREAM_FRAMES + 1}) {
		p := open_pair(t, wide_limits(), false, bulk_windows())
		defer close_pair(p)
		settle(t, p)
		body: [40]u8

		for s in 0 ..< streams {
			n, e := quic.write(p.client, u64(4 * s), body[:], true)
			testing.expect(t, n == len(body) && e == .None)
		}

		p.client.model.app_limited = false
		sent, e := post(p, p.client, {drop = true})
		testing.expect(t, sent > 0 && e == .None)
		limited := streams == quic.PACKET_STREAM_FRAMES
		testing.expectf(t, p.client.model.app_limited == limited, "%d streams: application-limited %v", streams, p.client.model.app_limited)
	}
}

// A PTO that has come due is served even when the pacer's time came first:
// after a slow turn both are past, connection_timer reports the PTO,
// pacer_wake declines, and connection_on_timeout counts the PTO and sends its
// probe before any paced data goes (RFC 9002 section 6.2).
@(test)
conn_due_pto_is_served_before_a_paced_release :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)

	// As much as the stream's send window takes.
	chunk: [1000]u8
	written := 0
	for _ in 0 ..< 256 {
		wn, we := quic.write(p.client, 0, chunk[:], false)
		if we != .None {
			break
		}
		written += wn
	}
	testing.expect(t, written >= 64000, "data written")

	// Everything the window and the pacer let out is lost.
	sent := 0
	for _ in 0 ..< 256 {
		n, e := post(p, p.client, {drop = true})
		if e != .None || n == 0 {
			break
		}
		sent += 1
	}
	testing.expect(t, sent > 0, "data went out")
	testing.expect(t, p.client.model.pacer_blocked, "the pacer holds the rest")

	now := us(p.link.now)
	pto := quic.recovery_loss_detection_timer(&p.client.model, now)
	pacing, paced := quic.recovery_pacing_timer(&p.client.model)
	testing.expect(t, pto.armed && paced && pacing < pto.at, "the pacer's time comes first")

	// A slow turn: both have passed.
	late := pto.at + 1000
	timer := quic.connection_timer(p.client, late)
	testing.expect(t, timer.armed && timer.kind != .Pacing, "the PTO is reported")
	testing.expect_value(t, timer.at, pto.at)
	testing.expect(t, !quic.pacer_wake(p.client, late), "the pacer declines")

	before := quic.connection_stats(p.client).pto_count
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	n, te := quic.connection_on_timeout(p.client, late, buf[:])
	testing.expect_value(t, te, quic.Connection_Error.None)
	testing.expect(t, n > 0, "a probe is sent")
	testing.expect_value(t, quic.connection_stats(p.client).pto_count, before + 1)
}

// The buffers a thread seals and opens packets in stay the thread's, held on
// the heap: no plaintext is left in them once a packet is sealed or opened.
@(test)
conn_scratch_keeps_no_plaintext :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	MARKER :: "plaintext-marker-that-must-not-linger"
	n, we := quic.write(p.client, 0, transmute([]u8)string(MARKER), true)
	testing.expect(t, we == .None && n == len(MARKER))
	// One packet sealed with it and opened, nothing else in between.
	sent, pe := post(p, p.client, {})
	testing.expect(t, pe == .None && sent > 0)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	got: [64]u8
	read, _, re := quic.read(p.server, 0, got[:])
	testing.expect(t, re == .None && string(got[:read]) == MARKER, "the marker went through")

	for buffer in quic.thread_scratch.buffers {
		if buffer != nil {
			testing.expect(t, !strings.contains(string(buffer), MARKER), "plaintext left in a scratch buffer")
		}
	}
}

// The connection's limits ride in a stream packet: the server's MAX_STREAMS
// and MAX_DATA, when due, go in the packet that carries its responses, as nginx queues MAX_STREAMS with the STREAM
// frames, not in a packet and a datagram of their own before it.
@(test)
conn_limits_ride_in_the_stream_packet :: proc(t: ^testing.T) {
	limits := wide_limits()
	limits.max_streams = 128
	limits.recv_max_streams = 128
	p := open_pair(t, limits, false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	STREAMS :: 4
	body: [8]u8

	for s in 0 ..< STREAMS {
		n, e := quic.write(p.client, u64(4 * s), body[:], true)
		testing.expect(t, n == len(body) && e == .None)
	}

	settle(t, p)
	scratch: [16]u8

	for s in 0 ..< STREAMS {
		n, fin, e := quic.read(p.server, u64(4 * s), scratch[:])
		testing.expect(t, n == len(body) && fin && e == .None)
		n, e = quic.write(p.server, u64(4 * s), body[:], true)
		testing.expect(t, n == len(body) && e == .None)
	}

	// The limits wait as reap and read leave them: MAX_STREAMS once a stream
	// closes, MAX_DATA once read released enough credit.
	p.server.max_streams_dirty[0] = true
	p.server.max_data_dirty = true
	tx := p.server.tx_used
	sent, e := post(p, p.server, {})
	testing.expect(t, sent > 0 && e == .None)
	testing.expect(t, p.server.max_streams_dirty == {}, "the limit waits for a packet of its own")
	testing.expect(t, !p.server.max_data_dirty, "MAX_DATA waits for a packet of its own")
	// One journal entry for the limits, one for each response.
	testing.expect_value(t, p.server.tx_used - tx, STREAMS + 1)

	for s in 0 ..< STREAMS {
		b := quic.find_buf(p.server, u64(4 * s))
		testing.expect(t, b != nil && b.fin_sent, "a response was not in the packet")
	}
}

// When the congestion window refuses the stream packet the limits would ride
// in, the limits still go, alone, in a packet small enough for what the
// window has left: what unblocks the peer is never held back behind stream
// data, as it was not when the limits always went alone first.
@(test)
conn_limits_go_alone_when_the_window_refuses_the_stream_packet :: proc(t: ^testing.T) {
	limits := wide_limits()
	p := open_pair(t, limits, false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	body: [4000]u8
	n, e := quic.write(p.server, 1, body[:], false)
	testing.expect(t, n == len(body) && e == .None)
	p.server.max_data_dirty = true
	// Room for a small packet, not for a full one.
	p.server.model.congestion_window = p.server.model.bytes_in_flight + 200
	sent, pe := post(p, p.server, {})
	testing.expect(t, sent > 0 && sent < 200 && pe == .None, "no packet within the window")
	testing.expect(t, !p.server.max_data_dirty, "MAX_DATA waited behind the stream data")
	b := quic.find_buf(p.server, 1)
	testing.expect(t, b != nil && b.sent == 0, "the stream packet went past the window")
}
