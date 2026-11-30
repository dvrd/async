package tests

import "core:bytes"
import "core:crypto"
import "core:crypto/aes"
import "core:crypto/ed25519"
import "core:crypto/sha2"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:testing"
import "core:time"
import "shared:async"
import rt "shared:async/runtime"
import "shared:async/quic"
import "shared:async/quic/conn"
import "shared:async/quic/harness"
import "shared:async/quic/idle"
import "shared:async/quic/sim"
import "shared:async/tls"

// Two conn endpoints on the sim. This is not an independent QUIC peer.
// Linux is not run from this suite.

Flight :: struct {
	ch, sh:               [128]u8,
	flight:               [2048]u8,
	ch_n, sh_n, flight_n: int,
	params:               [3]u8,
	shared:               [32]u8,
	pool:                 tls.Root_Pool,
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
	block, _, decode_error := pem.decode(#load("../../../testdata/credentials/leaf.pem"))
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
	groups := [?]u8{0x00, 0x0a, 0x00, 0x02, 0x00, 0x1d}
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
	testing.expect(t, ferr == .None && fn == len(server_finished))
	at := 0
	at += copy(f.flight[at:], ee)
	at += copy(f.flight[at:], cert)
	at += copy(f.flight[at:], cv)
	at += copy(f.flight[at:], server_finished[:])
	f.flight_n = at
	if tls.root_pool_parse(&f.pool, #load("../../../testdata/credentials/root.pem")) != nil {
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
	tls.root_pool_destroy(&f.pool)
	free(f)
}

wide_limits :: proc() -> harness.Limits {
	return {
		max_data = 1 << 20,
		max_stream_data = 1 << 20,
		max_streams = 32,
		recv_max_data = 1 << 20,
		recv_max_stream_data = 1 << 20,
		recv_max_streams = 32,
	}
}

material_of :: proc(f: ^Flight) -> conn.Material {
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
	client, server: ^conn.Connection,
	link:           sim.Link,
	slots:          []sim.Packet_Slot,
	payloads:       []u8,
	timers:         []sim.Timer_Slot,
	flight:         ^Flight,
}

open_pair :: proc(
	t: ^testing.T,
	limits: harness.Limits,
	full_size: bool,
	windows: conn.Stream_Windows = {},
	raise_stream_limits := false,
) -> ^Pair {
	p := new(Pair)
	p.flight = build_flight(t)
	p.client = new(conn.Connection)
	p.server = new(conn.Connection)
	local := [?]u8{1, 2, 3, 4, 5, 6, 7, 8}
	peer := [?]u8{8, 7, 6, 5, 4, 3, 2, 1}
	testing.expect_value(
		t,
		conn.init(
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
		conn.init(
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
	testing.expect_value(t, conn.refuse_zero_rtt(p.client), .None)
	testing.expect_value(t, conn.refuse_zero_rtt(p.server), .None)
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
	conn.destroy(p.client)
	conn.destroy(p.server)
	free(p.client)
	free(p.server)
	free_flight(p.flight)
	free(p)
}

endpoint :: proc(c: ^conn.Connection, p: ^Pair) -> (sim.Address, sim.Address) {
	if c == p.client {
		return {peer = 1, path = 1}, {peer = 2, path = 2}
	}
	return {peer = 2, path = 2}, {peer = 1, path = 1}
}

post :: proc(p: ^Pair, c: ^conn.Connection, plan: sim.Plan) -> (int, conn.Error) {
	buf: [conn.MAX_DATAGRAM]u8
	n, err := conn.pump(c, i64(p.link.now), buf[:])
	if err != .None || n == 0 {
		return n, err
	}
	src, dst := endpoint(c, p)
	if sim.send(&p.link, src, dst, buf[:n], plan) != .None {
		return n, .Failed
	}
	return n, .None
}

deliver :: proc(p: ^Pair, until: i64) -> conn.Error {
	buf: [conn.MAX_DATAGRAM]u8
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
		e := conn.ingest(target, i64(ev.at), ev.source.path, buf[:ev.size])
		if e != .None && e != .Discarded {
			return e
		}
	}
}

settle :: proc(t: ^testing.T, p: ^Pair) {
	for _ in 0 ..< 48 {
		if conn.established(p.client) && conn.established(p.server) && p.link.stats.packets == 0 {
			cn, ce := post(p, p.client, {})
			sn, se := post(p, p.server, {})
			if ce != .None || se != .None {
				testing.expect(t, false, p.client.reason)
				return
			}
			if cn == 0 && sn == 0 {
				return
			}
		} else {
			_, ce := post(p, p.client, {})
			_, se := post(p, p.server, {})
			if ce != .None || se != .None {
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

@(test)
conn_establishes_and_exchanges_streams :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	testing.expect(t, conn.established(p.client) && conn.established(p.server))
	payload := [?]u8{'p', 'i', 'n', 'g'}
	reply := [?]u8{'p', 'o', 'n', 'g'}
	n, we := conn.write(p.client, 0, payload[:], true)
	testing.expect(t, we == .None && n == len(payload))
	n, we = conn.write(p.server, 1, reply[:], true)
	testing.expect(t, we == .None && n == len(reply))
	settle(t, p)
	got: [8]u8
	rn, fin, re := conn.read(p.server, 0, got[:])
	testing.expect(t, re == .None && fin && rn == len(payload) && bytes.equal(got[:rn], payload[:]))
	rn, fin, re = conn.read(p.client, 1, got[:])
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
	buf: [conn.MAX_DATAGRAM]u8
	for _ in 0 ..< 8 {
		n, e := conn.pump(p.client, 40, buf[:])
		testing.expect_value(t, e, .None)
		if n == 0 {
			break
		}
	}
	testing.expect(t, !conn.established(p.client))
	timer := conn.timer(p.client, 40)
	testing.expect(t, timer.armed && !timer.idle, "the client arms a PTO, not only the idle timeout")
	testing.expect(
		t,
		timer.kind == .Anti_Deadlock_Initial || timer.kind == .Anti_Deadlock_Handshake,
		"nothing ack-eliciting is in flight",
	)
	at := timer.at
	testing.expect(t, at > 40)
	for now in ([]i64{41, at - 1, at, at + 500}) {
		later := conn.timer(p.client, now)
		testing.expect(t, later.armed && !later.idle)
		testing.expect_value(t, later.at, at)
	}
	_, early := conn.on_timeout(p.client, at - 1, buf[:])
	testing.expect_value(t, early, .Not_Ready)
	n, te := conn.on_timeout(p.client, at, buf[:])
	testing.expect_value(t, te, .None)
	testing.expect(t, n > 0, "the anti-deadlock probe is sent")
	testing.expect_value(t, conn.stats(p.client).pto_count, 1)
	// The next one is backed off and runs from this timeout.
	next := conn.timer(p.client, at + 1)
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
	timer := conn.timer(p.client, i64(p.link.now))
	testing.expect(t, timer.armed)
	early_buf: [1200]u8
	_, early := conn.on_timeout(p.client, timer.at - 1, early_buf[:])
	testing.expect_value(t, early, .Not_Ready)
	buf: [conn.MAX_DATAGRAM]u8
	n, te := conn.on_timeout(p.client, timer.at, buf[:])
	testing.expect(t, te == .None && n > 0)
	src, dst := endpoint(p.client, p)
	testing.expect_value(t, sim.send(&p.link, src, dst, buf[:n], {}), .None)
	p.link.now = sim.Tick(timer.at)
	for _ in 0 ..< 48 {
		if conn.established(p.client) && conn.established(p.server) {
			break
		}
		_, ce = post(p, p.client, {})
		_, se := post(p, p.server, {})
		testing.expect(t, ce == .None && se == .None, p.server.reason)
		testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	}
	testing.expect(t, conn.established(p.client) && conn.established(p.server), p.client.reason)
	settle(t, p)

	// The dropped ClientHello already entered recovery at this tick.
	// A later loss reduces the window only after that epoch.
	p.link.now += 1000
	before := conn.stats(p.client)
	testing.expect_value(t, conn.queue_ping(p.client), .None)
	_, ce = post(p, p.client, {delay = 100000})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, conn.queue_ping(p.client), .None)
	_, ce = post(p, p.client, {})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	_, se := post(p, p.server, {})
	testing.expect_value(t, se, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	loss := conn.timer(p.client, i64(p.link.now))
	testing.expect(t, loss.armed && loss.kind == .Loss)
	_, early = conn.on_timeout(p.client, loss.at - 1, buf[:])
	testing.expect_value(t, early, .Not_Ready)
	_, te = conn.on_timeout(p.client, loss.at, buf[:])
	testing.expect_value(t, te, .None)
	after := conn.stats(p.client)
	testing.expect(t, after.in_recovery && after.congestion_window < before.congestion_window)

	// Duplication counts both datagrams and does not double the stream bytes.
	wn, we := conn.write(p.client, 0, []u8{9, 9}, true)
	testing.expect(t, we == .None && wn == 2)
	received := conn.stats(p.server).path_received
	_, ce = post(p, p.client, {duplicate = true, duplicate_delay = 0})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	got: [4]u8
	rn, fin, re := conn.read(p.server, 0, got[:])
	testing.expect(t, re == .None && fin && rn == 2 && got[0] == 9 && got[1] == 9)
	rn, _, re = conn.read(p.server, 0, got[:])
	testing.expect(t, re == .None && rn == 0)
	testing.expect(t, conn.stats(p.server).path_received >= received + 2)

	// Reordering still produces one contiguous ACK range.
	testing.expect_value(t, conn.queue_ping(p.client), .None)
	_, ce = post(p, p.client, {delay = 30})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, conn.queue_ping(p.client), .None)
	_, ce = post(p, p.client, {delay = 5})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now) + 30), .None)
	lo, hi, ready := conn.pending_ack(p.server, .Application)
	testing.expect(t, ready && hi >= lo && hi - lo >= 1)

	// A stalled peer arms a PTO probe.
	testing.expect_value(t, conn.queue_ping(p.server), .None)
	_, se = post(p, p.server, {drop = true})
	testing.expect_value(t, se, .None)
	pto := conn.timer(p.server, i64(p.link.now))
	testing.expect(t, pto.armed)
	model_timer := harness.loss_detection_timer(&p.server.model, i64(p.link.now))
	testing.expect(t, model_timer.armed && model_timer.at == pto.at && model_timer.kind == pto.kind)
	_, te = conn.on_timeout(p.server, pto.at, buf[:])
	testing.expect(t, te == .None && conn.stats(p.server).pto_count >= 1)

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
	n, fe := conn.write(p.client, 0, []u8{1, 2, 3, 4, 5}, false)
	testing.expect(t, fe == .Flow_Control && n == 0 && conn.stats(p.client).bytes_in_flight == 0)
	wn, we := conn.write(p.client, 0, []u8{1, 2, 3, 4}, false)
	testing.expect(t, we == .None && wn == 4)
	close_pair(p)

	p = open_pair(t, wide_limits(), false)
	settle(t, p)
	wn, we = conn.write(p.client, 0, []u8{'a', 'b'}, false)
	testing.expect(t, we == .None && wn == 2)
	settle(t, p)
	testing.expect_value(t, conn.reset_stream(p.client, 0), .None)
	settle(t, p)
	reset_buf: [8]u8
	_, _, re := conn.read(p.server, 0, reset_buf[:])
	testing.expect_value(t, re, .Protocol)
	testing.expect_value(t, conn.close(p.client), .None)
	_, ce := post(p, p.client, {})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	testing.expect(t, p.server.phase == .Draining)
	sn, se := post(p, p.server, {})
	testing.expect(t, se == .None && sn == 0)
	st := conn.stats(p.server)
	testing.expect(t, st.closed && st.retained == 0)
	drain := conn.timer(p.server, i64(p.link.now))
	testing.expect(t, drain.armed)
	drain_buf: [8]u8
	_, se = conn.on_timeout(p.server, drain.at - 1, drain_buf[:])
	testing.expect(t, se == .None && p.server.phase == .Draining)
	_, se = conn.on_timeout(p.server, drain.at, drain_buf[:])
	testing.expect(t, se == .None && p.server.phase == .Closed)
	_, se = conn.pump(p.server, drain.at, drain_buf[:])
	testing.expect_value(t, se, .Closed)
	close_pair(p)

	p = open_pair(t, wide_limits(), true)
	settle(t, p)
	hit := false
	cwnd := conn.stats(p.client).congestion_window
	for id: u64 = 0; id < 128; id += 4 {
		_, write_error := conn.write(p.client, id, []u8{1}, true)
		if write_error != .None {
			break
		}
		_, pe := post(p, p.client, {drop = true})
		if pe == .Congestion {
			hit = true
			break
		}
		testing.expect_value(t, pe, .None)
		flight := conn.stats(p.client)
		testing.expect(t, flight.bytes_in_flight <= flight.congestion_window)
		if flight.bytes_in_flight > cwnd {
			cwnd = flight.congestion_window
		}
	}
	testing.expect(t, hit && conn.stats(p.client).bytes_in_flight <= conn.stats(p.client).congestion_window)
	close_pair(p)

	p = open_pair(t, wide_limits(), false)
	_, ce = post(p, p.client, {})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, 0), .None)
	testing.expect(t, !p.server.model.address_validated)
	buf: [conn.MAX_DATAGRAM]u8
	now: i64
	limited := false
	for _ in 0 ..< 24 {
		_, err := conn.pump(p.server, now, buf[:])
		if err == .Anti_Amplification {
			limited = true
			break
		}
		testing.expect_value(t, err, .None)
		timer := conn.timer(p.server, now)
		if !timer.armed || timer.at <= now {
			now += 1
			continue
		}
		_, err = conn.on_timeout(p.server, timer.at - 1, buf[:])
		testing.expect_value(t, err, .Not_Ready)
		_, err = conn.on_timeout(p.server, timer.at, buf[:])
		now = timer.at
		if err == .Anti_Amplification {
			limited = true
			break
		}
		testing.expect_value(t, err, .None)
	}
	testing.expect(t, limited && !p.server.model.address_validated)
	testing.expect(t, p.server.model.path_sent <= 3 * p.server.model.path_received)

	big: [conn.STREAM_BYTES + 1]u8
	werr: conn.Error
	wn, werr = conn.write(p.client, 0, big[:], false)
	testing.expect(t, werr == .Capacity && wn == 0)
	live := conn.stats(p.client).live_packets
	testing.expect_value(t, conn.inject_allocation_failure(p.client, 1), .None)
	due := conn.timer(p.client, now)
	testing.expect(t, due.armed)
	fire_at := due.at if due.at > now else now
	_, aerr := conn.on_timeout(p.client, fire_at, buf[:])
	testing.expect_value(t, aerr, .Allocation)
	testing.expect_value(t, conn.stats(p.client).live_packets, live)

	prev := context.allocator
	context.allocator = mem.nil_allocator()
	_, werr = conn.write(p.client, 0, []u8{1, 2, 3}, false)
	testing.expect_value(t, werr, .None)
	rn, _, rerr := conn.read(p.client, 1, buf[:4])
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
	sn, se := conn.pump(p.client, i64(p.link.now), saved[:])
	if se != .None || sn == 0 {
		testing.expect_value(t, conn.queue_ping(p.client), .None)
		sn, se = conn.pump(p.client, i64(p.link.now), saved[:])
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
	testing.expect_value(t, conn.ingest(p.server, i64(p.link.now), same, vn[:vn_n]), .Discarded)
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
	testing.expect_value(t, conn.ingest(p.server, i64(p.link.now), same, v2[:v2n]), .Discarded)
	testing.expect(t, p.server.phase == phase && p.server.model.address_validated)

	validated := p.server.model.address_validated
	testing.expect(t, validated)
	testing.expect_value(t, conn.ingest(p.server, i64(p.link.now), 99, saved[:sn]), .None)
	testing.expect(t, !p.server.model.address_validated)

	testing.expect_value(t, conn.update_keys(p.client), .None)
	testing.expect(t, p.client.hs.one_rtt_write.update_pending)
	testing.expect_value(t, conn.queue_ping(p.client), .None)
	_, ce := post(p, p.client, {})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	testing.expect(t, !p.server.hs.one_rtt_read.update_pending)
	_, se = post(p, p.server, {})
	testing.expect_value(t, se, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
	testing.expect(t, !p.client.hs.one_rtt_write.update_pending)

	conn.cancel(p.client)
	_, ce = conn.pump(p.client, i64(p.link.now), saved[:])
	testing.expect_value(t, ce, .Cancelled)
	_, _, re := conn.read(p.client, 0, saved[:1])
	testing.expect_value(t, re, .Cancelled)
}

// Moves one datagram from each endpoint in turn, starting with the first.
key_update_rounds :: proc(t: ^testing.T, p: ^Pair, first: ^conn.Connection, rounds: int) {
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
	n, we := conn.write(p.client, client_id, payload[:], true)
	testing.expect(t, we == .None && n == len(payload))
	n, we = conn.write(p.server, server_id, reply[:], true)
	testing.expect(t, we == .None && n == len(reply))
	settle(t, p)
	got: [8]u8
	rn, fin, re := conn.read(p.server, client_id, got[:])
	testing.expect(t, re == .None && fin && rn == len(payload) && bytes.equal(got[:rn], payload[:]))
	rn, fin, re = conn.read(p.client, server_id, got[:])
	testing.expect(t, re == .None && fin && rn == len(reply) && bytes.equal(got[:rn], reply[:]))
}

// The client starts a key update and the server must follow it with its send
// keys (RFC 9001 section 6.2).
peer_key_update :: proc(t: ^testing.T, p: ^Pair) {
	before := p.server.hs.one_rtt_write.phase
	testing.expect_value(t, conn.update_keys(p.client), .None)
	testing.expect_value(t, conn.queue_ping(p.client), .None)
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
	testing.expect_value(t, conn.update_keys(p.client), .None)
	testing.expect_value(t, conn.queue_ping(p.client), .None)
	// The server's PING makes the client acknowledge a packet sent under the
	// server's pending keys, which confirms them and lets it follow again.
	testing.expect_value(t, conn.queue_ping(p.server), .None)
	key_update_rounds(t, p, p.client, 4)
	testing.expect_value(t, p.server.hs.one_rtt_write.phase, p.client.hs.one_rtt_write.phase)
	key_update_exchange(t, p, 0, 1)
}

@(test)
review_stream_loss_must_retransmit_data :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	data := [?]u8{'l', 'o', 's', 't'}
	n, e := conn.write(p.client, 0, data[:], true)
	assert(n == 4 && e == .None)
	sent, se := post(p, p.client, {drop = true})
	assert(sent > 0 && se == .None)
	for _ in 0 ..< 8 {
		timer := conn.timer(p.client, i64(p.link.now))
		if !timer.armed {
			break
		}
		p.link.now = sim.Tick(timer.at)
		packet: [conn.MAX_DATAGRAM]u8
		timeout_n, err := conn.on_timeout(p.client, timer.at, packet[:])
		assert(err == .None)
		if timeout_n > 0 {
			src, dst := endpoint(p.client, p)
			assert(sim.send(&p.link, src, dst, packet[:timeout_n], {}) == .None)
		}
		assert(deliver(p, i64(p.link.now)) == .None)
		settle(t, p)
	}
	got: [8]u8
	rn, fin, re := conn.read(p.server, 0, got[:])
	testing.expect(t, rn == 4 && fin && re == .None, "lost STREAM must be retransmitted")
}

@(test)
review_stream_reordering_must_not_fail_connection :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	a := [?]u8{'a'}
	b := [?]u8{'b'}
	n, e := conn.write(p.client, 0, a[:], false)
	assert(n == 1 && e == .None)
	_, se := post(p, p.client, {delay = 100})
	assert(se == .None)
	n, e = conn.write(p.client, 0, b[:], true)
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
	n, e := conn.write(p.client, 0, a[:], false)
	assert(n == 256 && e == .None)
	settle(t, p)
	got: [256]u8
	rn, fin, re := conn.read(p.server, 0, got[:])
	assert(rn == 256 && !fin && re == .None)
	settle(t, p)
	b := [?]u8{'b'}
	n, e = conn.write(p.client, 0, b[:], true)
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
		n, e := conn.write(p.client, 0, data[:], round == 15)
		testing.expect(t, n == 256 && e == .None)
		settle(t, p)
		rn, fin, re := conn.read(p.server, 0, got[:])
		testing.expect(t, rn == 256 && re == .None && fin == (round == 15))
		testing.expect(t, bytes.equal(data[:], got[:]))
		settle(t, p)
		testing.expect_value(t, conn.stats(p.client).retained, 0)
		testing.expect_value(t, conn.stats(p.server).retained, 0)
	}
	response := [?]u8{'o', 'k'}
	n, e := conn.write(p.server, 0, response[:], true)
	testing.expect(t, n == 2 && e == .None)
	settle(t, p)
	rn, fin, re := conn.read(p.client, 0, got[:])
	testing.expect(t, rn == 2 && fin && re == .None)
	// Uni streams use their own stream-ID kind and never permit reverse writes.
	n, e = conn.write(p.client, 2, response[:], true)
	testing.expect(t, n == 2 && e == .None)
	settle(t, p)
	rn, fin, re = conn.read(p.server, 2, got[:])
	testing.expect(t, rn == 2 && fin && re == .None)
	_, e = conn.write(p.server, 2, response[:], true)
	testing.expect_value(t, e, .Protocol)
}

@(test)
conn_reorder_duplicate_fin_and_reset_recovery :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	a := [?]u8{'a', 'b'}
	b := [?]u8{'c', 'd'}
	n, e := conn.write(p.client, 0, a[:], false)
	assert(n == 2 && e == .None)
	_, e = post(p, p.client, {delay = 100, duplicate = true, duplicate_delay = 150})
	assert(e == .None)
	n, e = conn.write(p.client, 0, b[:], true)
	assert(n == 2 && e == .None)
	_, e = post(p, p.client, {})
	assert(e == .None)
	assert(deliver(p, i64(p.link.now)) == .None)
	got: [8]u8
	rn, fin, re := conn.read(p.server, 0, got[:])
	testing.expect(t, rn == 0 && !fin && re == .None)
	p.link.now += 100
	assert(deliver(p, i64(p.link.now)) == .None)
	rn, fin, re = conn.read(p.server, 0, got[:])
	testing.expect(t, rn == 4 && fin && re == .None)
	testing.expect(t, bytes.equal(got[:4], []u8{'a', 'b', 'c', 'd'}))
	p.link.now += 50
	assert(deliver(p, i64(p.link.now)) == .None)
	settle(t, p)
	rn, fin, re = conn.read(p.server, 0, got[:])
	testing.expect(t, rn == 0 && fin && re == .None)
	// Lost empty FIN must retry even though it has no payload bytes.
	n, e = conn.write(p.client, 4, nil, true)
	assert(n == 0 && e == .None)
	_, e = post(p, p.client, {drop = true})
	assert(e == .None)
	due := conn.timer(p.client, i64(p.link.now))
	assert(due.armed)
	p.link.now = sim.Tick(due.at)
	packet: [conn.MAX_DATAGRAM]u8
	n, e = conn.on_timeout(p.client, due.at, packet[:])
	assert(e == .None)
	if n > 0 {
		src, dst := endpoint(p.client, p)
		assert(sim.send(&p.link, src, dst, packet[:n], {}) == .None)
	}
	assert(deliver(p, i64(p.link.now)) == .None)
	settle(t, p)
	rn, fin, re = conn.read(p.server, 4, got[:])
	testing.expect(t, rn == 0 && fin && re == .None)
	// Reset delivery and sender retention survive a dropped RESET packet.
	n, e = conn.write(p.client, 8, a[:], false)
	assert(n == 2 && e == .None)
	settle(t, p)
	assert(conn.reset_stream(p.client, 8) == .None)
	_, e = post(p, p.client, {drop = true})
	assert(e == .None)
	due = conn.timer(p.client, i64(p.link.now))
	assert(due.armed)
	p.link.now = sim.Tick(due.at)
	n, e = conn.on_timeout(p.client, due.at, packet[:])
	assert(e == .None)
	if n > 0 {
		src, dst := endpoint(p.client, p)
		assert(sim.send(&p.link, src, dst, packet[:n], {}) == .None)
	}
	assert(deliver(p, i64(p.link.now)) == .None)
	settle(t, p)
	_, _, re = conn.read(p.server, 8, got[:])
	testing.expect_value(t, re, .Protocol)
	testing.expect_value(t, conn.stats(p.client).retained, 0)
	conn.cancel(p.client)
	testing.expect_value(t, conn.stats(p.client).retained, 0)
}

// Encode a real protected application packet with an independently selected
// set of frames. No transport model helper constructs or parses its payload.
raw_application_packet :: proc(t: ^testing.T, p: ^Pair, content: []u8) -> []u8 {
	packet := make([]u8, conn.MAX_DATAGRAM)
	pn := p.client.model.spaces[2].next_send
	hn, _, he := quic.short_header_encode_v1(
		packet,
		{
			destination_id = p.server.local_cid[:p.server.local_cid_len],
			packet_number = u32(pn),
			packet_number_length = 2,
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
	at, ok := conn.encode_ack(frame[:], 0, p.server.model.spaces[2].next_send - 1, 0)
	assert(ok)
	at, ok = conn.encode_stream(frame[:], at, 0, 1, []u8{'b', 'c'}, true)
	assert(ok)
	at, ok = conn.encode_stream(frame[:], at, 0, 0, []u8{'a', 'b'}, false)
	assert(ok)
	at, ok = conn.encode_stream(frame[:], at, 2, 0, []u8{'u'}, true)
	assert(ok)
	at, ok = conn.encode_credit(frame[:], at, 0, 7777, 9999)
	assert(ok)
	packet := raw_application_packet(t, p, frame[:at])
	defer delete(packet)
	testing.expect_value(t, conn.ingest(p.server, i64(p.link.now), p.server.model.path, packet), .None)
	got: [8]u8
	rn, fin, e := conn.read(p.server, 0, got[:])
	testing.expect(t, rn == 3 && fin && e == .None)
	testing.expect(t, bytes.equal(got[:3], []u8{'a', 'b', 'c'}))
	rn, fin, e = conn.read(p.server, 2, got[:])
	testing.expect(t, rn == 1 && fin && e == .None && got[0] == 'u')
	testing.expect_value(t, conn.stats(p.server).retained, 0)
}

@(test)
conn_adoption_rejects_oversized_window_without_moving_owner :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	candidate := new(conn.Connection)
	defer free(candidate)
	cfg := conn.Adopt_Config {
		role         = .Client,
		local_cid    = p.client.local_cid[:p.client.local_cid_len],
		peer_cid     = p.client.peer_cid[:p.client.peer_cid_len],
		limits       = wide_limits(),
		next_send_pn = p.client.model.spaces[2].next_send,
	}
	testing.expect_value(t, conn.adopt_established(candidate, &p.client.hs, cfg), .Invalid)
	testing.expect(t, p.client.hs.have_one_rtt && !candidate.initialized)
	cfg.limits.recv_max_stream_data = 256
	testing.expect_value(t, conn.adopt_established(candidate, &p.client.hs, cfg), .None)
	testing.expect(t, !p.client.hs.have_one_rtt && candidate.hs.have_one_rtt)
	defer conn.destroy(candidate)
	// The moved connection uses the real transferred packet key and packet number.
	n, e := conn.write(candidate, 0, []u8{'m'}, true)
	testing.expect(t, n == 1 && e == .None)
	packet: [conn.MAX_DATAGRAM]u8
	for _ in 0 ..< 3 {
		n, e = conn.pump(candidate, i64(p.link.now), packet[:])
		testing.expect(t, n > 0 && e == .None)
		re := conn.ingest(p.server, i64(p.link.now), p.server.model.path, packet[:n])
		testing.expect(t, re == .None || re == .Discarded)
		if re == .None {
			break
		}
	}
	got: [1]u8
	rn, fin, re := conn.read(p.server, 0, got[:])
	testing.expect(t, rn == 1 && fin && re == .None && got[0] == 'm')
}

@(test)
conn_tiny_independent_ack_needs_no_shadow_padding :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	frame: [16]u8
	largest := p.server.model.spaces[2].next_send - 1
	n, ok := conn.encode_ack(frame[:], 0, largest, largest)
	assert(ok)
	packet := raw_application_packet(t, p, frame[:n])
	defer delete(packet)
	testing.expect_value(t, conn.ingest(p.server, i64(p.link.now), p.server.model.path, packet), .None)
	testing.expect(t, p.server.phase != .Failed)
}

@(test)
conn_reset_ack_reclaims_retained_send_window :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	_, e := conn.write(p.server, 1, []u8{1, 2, 3}, false)
	assert(e == .None)
	migration_exchange(t, p, 4000, 20)
	testing.expect_value(t, conn.stop_sending_with_error(p.client, 1, 0x10c), .None)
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
	limits.max_streams = 64
	p := open_pair(t, limits, false)
	defer close_pair(p)
	settle(t, p)
	before := conn.remaining_stream_records(p.client)
	testing.expect_value(t, conn.stream_admission(p.client, 0), .None)
	testing.expect_value(t, conn.remaining_stream_records(p.client), before)
	for id: u64 = 0; id < 128; id += 4 {
		_, e := conn.write(p.client, id, nil, false)
		if e == .Capacity {
			break
		}
		testing.expect_value(t, e, .None)
	}
	testing.expect_value(t, conn.remaining_stream_records(p.client), 0)
	testing.expect_value(t, conn.stream_admission(p.client, 128), .Capacity)
}

@(test)
conn_application_close_uses_available_1rtt_keys_before_handshake_done :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	p.client.model.handshake_confirmed = false
	testing.expect_value(t, conn.close_with_application_error(p.client, 0x100), .None)
	packet: [conn.MAX_DATAGRAM]u8
	n, e := conn.pump(p.client, i64(p.link.now), packet[:])
	testing.expect_value(t, e, .None)
	testing.expect(t, n > 0 && packet[0] & 0x80 == 0)
	testing.expect(t, !p.client.model.handshake_confirmed)
	testing.expect_value(t, p.client.phase, .Draining)
}

@(private)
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
	e := conn.ingest_from(p.server, i64(p.link.now), {net.IP4_Loopback, 4000}, bad)
	testing.expect(t, e == .None || e == .Discarded)
	testing.expect(t, conn.established(p.server))
	valid := reserved_application_packet(p, false)
	defer delete(valid)
	testing.expect_value(t, conn.ingest_from(p.server, i64(p.link.now), {net.IP4_Loopback, 4000}, valid), .Protocol)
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
		e := conn.ingest_from(p.server, i64(p.link.now), {net.IP4_Loopback, 4000}, packet[:size])
		testing.expect(t, e == .None || e == .Discarded)
	}
	_, we := conn.write(p.client, 0, []u8{1}, true)
	assert(we == .None)
	migration_exchange(t, p, 4000, 40)
	got: [4]u8
	n, fin, re := conn.read(p.server, 0, got[:])
	testing.expect_value(t, re, .None)
	testing.expect(t, n == 1 && fin)
}

@(test)
conn_idle_negotiated_timer_uses_peer_ack_delay_without_backoff :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	c := p.server
	c.model.smoothed_rtt = 20
	c.model.rttvar = 5
	clock: idle.State
	assert(idle.configure(&clock, 30000, 50, 1000))
	assert(conn.configure_timing(c, clock, 200) == .None)
	testing.expect(t, harness.base_pto(&c.model, .Initial) == 40 && harness.base_pto(&c.model, .Handshake) == 40)
	stats := conn.timing_stats(c, 1000)
	testing.expect(
		t,
		stats.negotiated_timeout_ms == 50 &&
		stats.base_pto_ms == 240 &&
		stats.effective_timeout_ms == 720 &&
		stats.remaining_ms == 720,
	)
	c.model.pto_count = 20
	testing.expect(t, conn.timing_stats(c, 1000).base_pto_ms == 240)
	timer := conn.timer(c, 1000)
	testing.expect(t, timer.armed && timer.idle && timer.at == 1720)
	testing.expect(t, conn.configure_timing(c, clock, 16384) == .Invalid && c.model.max_ack_delay == 200)
	testing.expect(t, !conn.idle_tick(c, 1719) && conn.idle_tick(c, 1720))
	testing.expect(t, c.phase == .Closed && c.idle_expired && !c.hs.have_one_rtt && !c.model.initialized)
	packet: [1200]u8
	n, error := conn.pump(c, 1720, packet[:])
	testing.expect(t, n == 0 && error == .Closed)
	testing.expect(t, conn.timing_stats(c, 1720).expired)
}

@(test)
conn_idle_authenticated_receive_ignores_tampered_packet :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	c := p.server
	c.model.smoothed_rtt = 20
	c.model.rttvar = 5
	clock: idle.State
	assert(idle.configure(&clock, 1000, 0, 1000))
	assert(conn.configure_timing(c, clock, 25) == .None)
	_, e := conn.write(p.client, 0, []u8{1, 2, 3}, true)
	assert(e == .None)
	packet: [1200]u8
	n, pe := conn.pump(p.client, 1500, packet[:])
	assert(pe == .None && n > 0)
	bad := packet
	bad[n - 1] ~= 1
	testing.expect(t, conn.ingest(c, 1500, 1, bad[:n]) == .Discarded && c.idle.last_activity == 1000)
	testing.expect(t, conn.ingest(c, 1600, 1, packet[:n]) == .None && c.idle.last_activity == 1600)
	testing.expect(t, !conn.idle_tick(c, 2599) && conn.idle_tick(c, 2600))
}

@(test)
conn_idle_output_preparation_is_not_successful_transmission :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	c := p.client
	clock: idle.State
	assert(idle.configure(&clock, 1000, 0, 1000))
	assert(conn.configure_timing(c, clock) == .None)
	_, e := conn.write(c, 0, []u8{1}, false)
	assert(e == .None)
	packet: [1200]u8
	n, pe := conn.pump(c, 1100, packet[:])
	assert(pe == .None && n > 0)
	testing.expect(t, c.idle.last_activity == 1000 && conn.output_ack_eliciting(c))
	c.seen_done = false
	testing.expect(t, conn.timer(c, 1100).idle)
	c.seen_done = true
	testing.expect(t, !conn.timer(c, 1100).idle)
	conn.output_sent(c, 1200, true)
	conn.output_sent(c, 1300, true)
	conn.output_sent(c, 1400, false)
	testing.expect(t, c.idle.last_activity == 1200)
	idle.received(&c.idle, 1500)
	conn.output_sent(c, 1600, false)
	testing.expect(t, c.idle.last_activity == 1500)
	conn.output_sent(c, 1700, true)
	testing.expect(t, c.idle.last_activity == 1700)
	conn.output_sent(c, 6000, true)
	testing.expect(t, c.idle_expired && c.phase == .Closed && c.idle.last_activity == 1700)
}

Idle_UDP_Node :: struct {
	connection: ^conn.Connection,
	socket:     async.Datagram_Socket,
	peer:       net.Endpoint,
	sent:       int,
	cause:      conn.Error,
}

@(test)
conn_idle_expired_pending_datagram_is_not_emitted_or_revived :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	c := p.client
	c.model.smoothed_rtt = 20
	c.model.rttvar = 0
	clock: idle.State
	assert(idle.configure(&clock, 100, 0, 1000))
	assert(conn.configure_timing(c, clock, 0) == .None)
	_, we := conn.write(c, 0, []u8{1, 2, 3}, true)
	assert(we == .None)
	packet: [1200]u8
	n, pe := conn.pump(c, 1050, packet[:])
	assert(pe == .None && n > 0)
	receiver, re := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(re == nil)
	defer net.close(receiver)
	assert(net.set_option(receiver, .Receive_Timeout, 50 * time.Millisecond) == nil)
	target, te := net.bound_endpoint(receiver)
	assert(te == .None)
	copy(c.udp_hold[:], packet[:n])
	c.udp_hold_len = n
	c.udp_hold_peer = target
	c.udp_hold_eliciting = conn.output_ack_eliciting(c)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	node := Idle_UDP_Node {
		connection = c,
		peer       = target,
	}
	owner := async.Task {
		data = &node,
		resume = proc(data: rawptr) -> async.Resume_Result {
			node := cast(^Idle_UDP_Node)data
			node.sent, _, node.cause = conn.exchange_udp(node.connection, node.socket, node.peer, nil, nil, 1110)
			return .Done
		},
	}
	assert(async.register(&r, &owner).kind == .None)
	socket, se := rt.bind_udp(&r, &owner, {net.IP4_Loopback, 0})
	assert(se.kind == .None)
	node.socket = socket
	assert(async.wake(&r, &owner) && async.start(&r).kind == .None && async.wait_idle(&r).kind == .None)
	fmt.printf(
		"IDLE_PENDING sent=%d cause=%v expired=%v hold=%d activity=%d\n",
		node.sent,
		node.cause,
		c.idle_expired,
		c.udp_hold_len,
		c.idle.last_activity,
	)
	testing.expect(t, node.sent == 0 && node.cause == .Closed && c.idle_expired && c.udp_hold_len == 0)
	buffer: [1200]u8
	got, _, cause := net.recv_udp(receiver, buffer[:])
	testing.expect(
		t,
		got == 0 && (cause == .Would_Block || cause == .Timeout),
		"expired retained output reached the kernel",
	)
	assert(async.destroy(&r).kind == .None)
}

@(test)
conn_stateless_reset_unknown_prefix_releases_retained_owners_once :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	_, we := conn.write(p.client, 0, []u8{1, 2, 3}, false)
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
	testing.expect(t, conn.observe_unrouted_reset(p.client, packet[:]))
	testing.expect(t, conn.was_stateless_reset(p.client))
	testing.expect_value(t, p.client.phase, .Closed)
	testing.expect_value(t, conn.stats(p.client).retained, 0)
	testing.expect_value(t, conn.stats(p.client).live_packets, 0)
	testing.expect(t, !conn.observe_unrouted_reset(p.client, packet[:]))
}

@(test)
conn_authentication_precedes_reset_suffix_matching :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	packet := raw_application_packet(t, p, []u8{1, 0, 0, 0})
	defer delete(packet)
	copy(p.server.migration.peer[0].token[:], packet[len(packet) - 16:])
	p.server.migration.peer[0].has_token = true
	testing.expect(t, !conn.observe_unrouted_reset(p.server, packet))
	testing.expect(t, conn.established(p.server))
	testing.expect_value(t, conn.ingest_from(p.server, i64(p.link.now), {net.IP4_Loopback, 4000}, packet), .None)
	packet[len(packet) - 1] ~= 1
	copy(p.server.migration.peer[0].token[:], packet[len(packet) - 16:])
	testing.expect(t, conn.observe_unrouted_reset(p.server, packet))
	testing.expect(t, conn.was_stateless_reset(p.server))
}

@(test)
conn_stop_and_reset_application_codes_survive_loss :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	_, we := conn.write(p.client, 0, []u8{1}, false)
	assert(we == .None)
	migration_exchange(t, p, 4000, 20)
	testing.expect_value(t, conn.stop_sending_with_error(p.server, 0, 0x10c), .None)
	packet: [conn.MAX_DATAGRAM]u8
	n, _, e := conn.pump_to(p.server, i64(p.link.now), packet[:])
	assert(e == .None && n > 0)
	// Lose the first STOP and retransmit it through ordinary recovery.
	timer := conn.timer(p.server, i64(p.link.now))
	assert(timer.armed)
	n, e = conn.on_timeout(p.server, timer.at, packet[:])
	assert(e == .None && n > 0)
	testing.expect_value(t, conn.ingest_from(p.client, timer.at, {net.IP4_Loopback, 4001}, packet[:n]), .None)
	code, found := conn.receive_stop_error(p.client, 0)
	testing.expect(t, found)
	testing.expect_value(t, code, 0x10c)
	n, _, e = conn.pump_to(p.client, timer.at + 1, packet[:])
	assert(e == .None && n > 0)
	// Lose the first RESET response too.
	timer = conn.timer(p.client, timer.at + 1)
	assert(timer.armed)
	n, e = conn.on_timeout(p.client, timer.at, packet[:])
	assert(e == .None && n > 0)
	testing.expect_value(t, conn.ingest_from(p.server, timer.at, {net.IP4_Loopback, 4000}, packet[:n]), .None)
	code, found = conn.receive_reset_error(p.server, 0)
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
	testing.expect_value(t, conn.queue_post_handshake(p.server, ticket), .None)
	dropped: [conn.MAX_DATAGRAM]u8
	n, e := conn.pump(p.server, i64(p.link.now), dropped[:])
	testing.expect_value(t, e, .None)
	testing.expect(t, n > 0)
	testing.expect_value(t, len(conn.peek_post_handshake(p.client)), 0)
	timer := conn.timer(p.server, i64(p.link.now))
	testing.expect(t, timer.armed)
	replay: [conn.MAX_DATAGRAM]u8
	rn, re := conn.on_timeout(p.server, timer.at, replay[:])
	testing.expect_value(t, re, .None)
	testing.expect(t, rn > 0)
	testing.expect_value(t, conn.ingest(p.client, timer.at, 2, replay[:rn]), .None)
	testing.expect_value(t, string(conn.peek_post_handshake(p.client)), string(ticket))
	ack: [conn.MAX_DATAGRAM]u8
	an, ae := conn.pump(p.client, timer.at, ack[:])
	testing.expect_value(t, ae, .None)
	testing.expect(t, an > 0)
	testing.expect_value(t, conn.ingest(p.server, timer.at, 1, ack[:an]), .None)
	// Full capacity becomes available only after actual protected ACK retirement.
	full: [conn.POST_HANDSHAKE_CAP]u8
	testing.expect_value(t, conn.queue_post_handshake(p.server, full[:]), .None)
	testing.expect_value(t, conn.consume_post_handshake(p.client, len(ticket)), .None)
	testing.expect_value(t, conn.ingest(p.client, timer.at, 2, dropped[:n]), .None)
	testing.expect_value(t, len(conn.peek_post_handshake(p.client)), 0)
}

@(private)
migration_response_packet :: proc(p: ^Pair, dst: []u8, token: [8]u8, pn: u64, bad_tag: bool = false) -> int {
	plain: [9]u8
	plain[0] = 0x1b
	for byte, i in token {plain[i + 1] = byte}
	return migration_peer_packet(p, dst, plain[:], pn, bad_tag)
}

@(test)
conn_encrypted_cross_path_response_validates_origin_and_preserves_cid_binding :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	old_cid := p.client.peer_cid
	old_n := p.client.peer_cid_len
	endpoint := net.Endpoint{net.IP4_Loopback, 5001}
	now := i64(p.link.now)
	testing.expect_value(t, conn.migrate(p.client, now, endpoint), .None)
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
	packet: [conn.MAX_DATAGRAM]u8
	n, to, e := conn.pump_to(p.client, now, packet[:])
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
	testing.expect_value(t, conn.ingest_from(p.client, now + 1, {net.IP4_Loopback, 4001}, packet[:n]), .None)
	testing.expect(t, !p.client.migration.paths[candidate].validated)
	n = migration_response_packet(p, packet[:], token, base + 1, true)
	bad := conn.ingest_from(p.client, now + 2, {net.IP4_Loopback, 4001}, packet[:n])
	testing.expect(t, bad == .None || bad == .Discarded)
	testing.expect(t, !p.client.migration.paths[candidate].validated)
	n = migration_response_packet(p, packet[:], token, base + 2)
	testing.expect_value(t, conn.ingest_from(p.client, now + 3, {net.IP4_Loopback, 4001}, packet[:n]), .None)
	testing.expect(
		t,
		p.client.migration.paths[candidate].validated && !p.client.migration.paths[candidate].challenge_pending,
	)
	testing.expect_value(t, p.client.migration.active, candidate)
	testing.expect_value(t, p.client.migration.peer_sequence, reserved.sequence)
	testing.expect_value(t, p.client.peer_cid, reserved.id)
	// The exact packet replay from another endpoint cannot allocate/validate it.
	testing.expect_value(t, conn.ingest_from(p.client, now + 4, {net.IP4_Loopback, 6001}, packet[:n]), .None)
	for other in p.client.migration.paths {
		if other.endpoint.port == 6001 {
			testing.expect(t, !other.used && !other.validated)
		}
	}
	// Nor can the consumed token validate a different path with a fresh PN.
	n = migration_response_packet(p, packet[:], token, base + 3)
	testing.expect_value(t, conn.ingest_from(p.client, now + 5, {net.IP4_Loopback, 6001}, packet[:n]), .None)
	for other in p.client.migration.paths {
		if other.endpoint.port == 6001 {
			testing.expect(t, !other.validated)
		}
	}
	testing.expect_value(t, p.client.migration.active, candidate)
}

@(private)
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
	now := i64(p.link.now)
	for port in 5001 ..< 5004 {testing.expect_value(t, conn.migrate(p.client, now, {net.IP4_Loopback, port}), .None)}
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
	packet: [conn.MAX_DATAGRAM]u8
	base := p.server.model.spaces[2].next_send + 8
	n := migration_peer_packet(p, packet[:], frame[:4 + highest.n + 16], base)
	testing.expect_value(t, conn.ingest_from(p.client, now, {net.IP4_Loopback, 4001}, packet[:n]), .None)
	testing.expect(t, p.client.migration.peer_blocked)
	payload := []u8{1, 2, 3}
	wn, we := conn.write(p.client, 0, payload, true)
	testing.expect_value(t, we, .None)
	testing.expect_value(t, wn, 3)
	before := p.client.model.spaces[2].next_send
	pe: conn.Error
	n, pe = conn.pump(p.client, now + 1, packet[:])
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
	testing.expect_value(t, conn.ingest_from(p.client, now + 2, {net.IP4_Loopback, 4001}, packet[:n]), .None)
	testing.expect(t, !p.client.migration.peer_blocked)
	testing.expect_value(t, p.client.peer_cid[0], u8(44))
	for _ in 0 ..< 8 {
		n, pe = conn.pump(p.client, now + 3, packet[:])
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
	testing.expect_value(t, conn.migration_enable(p.client, {net.IP4_Loopback, 4001}, 4), .None)
	testing.expect(t, p.client.migration.local[1].used && !p.client.migration.local[1].sent_once)
	packet: [conn.MAX_DATAGRAM]u8
	n := migration_peer_packet(p, packet[:], []u8{0x19, 1}, p.server.model.spaces[2].next_send + 8)
	testing.expect_value(
		t,
		conn.ingest_from(p.client, i64(p.link.now), {net.IP4_Loopback, 4001}, packet[:n]),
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
	testing.expect_value(t, conn.ingest(p.client, i64(p.link.now), 2, packet[:n]), .Protocol)
	testing.expect_value(t, p.client.phase, .Failed)
	out: [1500]u8
	m, e := conn.pump(p.client, i64(p.link.now), out[:])
	testing.expect_value(t, e, .None)
	testing.expect(t, m > 0)
	if m > 0 {
		_ = conn.ingest(p.server, i64(p.link.now), 1, out[:m])
		testing.expect_value(t, p.server.phase, .Draining)
	}
	m, e = conn.pump(p.client, i64(p.link.now), out[:])
	testing.expect_value(t, m, 0)
	testing.expect_value(t, e, .Failed)
	testing.expect_value(t, p.client.phase, .Failed)
}

@(test)
conn_local_migration_waits_for_client_handshake_confirmation :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	p.client.seen_done = false
	before := p.client.migration
	testing.expect_value(t, conn.migrate(p.client, i64(p.link.now), {net.IP4_Loopback, 5001}), .Not_Ready)
	testing.expect_value(t, p.client.migration, before)
}

@(private)
migration_pair :: proc(t: ^testing.T) -> ^Pair {
	p := open_pair(t, wide_limits(), false)
	settle(t, p)
	testing.expect_value(t, conn.migration_enable(p.client, {net.IP4_Loopback, 4001}, 4), .None)
	testing.expect_value(t, conn.migration_enable(p.server, {net.IP4_Loopback, 4000}, 4), .None)
	migration_exchange(t, p, 4000, 20)
	return p
}

@(private)
migration_exchange :: proc(
	t: ^testing.T,
	p: ^Pair,
	client_port: int,
	rounds: int,
	client_address: net.IP4_Address = net.IP4_Loopback,
) {
	buf: [conn.MAX_DATAGRAM]u8
	for step in 0 ..< rounds {
		now := i64(p.link.now) + i64(step)
		connections := [2]^conn.Connection{p.client, p.server}
		for c in connections {
			n, _, e := conn.pump_to(c, now, buf[:])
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
			testing.expect_value(t, conn.ingest_from(target, now, from, buf[:n]), .None)
		}
	}
}

@(test)
conn_cid_rotation_and_retirement_preserve_streams :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	original := p.client.peer_cid
	testing.expect_value(t, conn.rotate_peer_id(p.client), .None)
	testing.expect(t, original != p.client.peer_cid)
	payload := []u8{1, 2, 3}
	_, e := conn.write(p.client, 0, payload, true)
	testing.expect_value(t, e, .None)
	migration_exchange(t, p, 4000, 40)
	got: [8]u8
	n, fin, re := conn.read(p.server, 0, got[:])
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
	testing.expect_value(t, conn.migrate(p.client, i64(p.link.now), {net.IP4_Loopback, 4001}), .None)
	buf: [conn.MAX_DATAGRAM]u8
	n, _, e := conn.pump_to(p.client, i64(p.link.now), buf[:])
	testing.expect_value(t, e, .None)
	testing.expect_value(t, conn.ingest_from(p.server, i64(p.link.now), {net.IP4_Loopback, 5000}, buf[:n]), .None)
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
	for port in 6000 ..< 6040 {_ = conn.ingest_from(p.server, 100, {net.IP4_Loopback, port}, forged[:])}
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
	now := i64(p.link.now)
	testing.expect_value(t, conn.migrate(p.client, now, {net.IP4_Loopback, 4001}), .None)
	packet: [conn.MAX_DATAGRAM]u8
	dropped, _, e := conn.pump_to(p.client, now, packet[:])
	testing.expect_value(t, e, .None)
	testing.expect(t, dropped >= 1200)
	// The challenge is retransmitted independently of application stream output.
	p.link.now += 1000
	n, _, pe := conn.pump_to(p.client, i64(p.link.now), packet[:])
	testing.expect_value(t, pe, .None)
	testing.expect(t, n >= 1200)
	testing.expect_value(t, conn.ingest_from(p.server, i64(p.link.now), {net.IP4_Loopback, 5000}, packet[:n]), .None)
	// Lose the first PATH_RESPONSE too; the peer's own challenge still validates
	// its path and the retained original challenge can be retried later.
	n, _, pe = conn.pump_to(p.server, i64(p.link.now), packet[:])
	testing.expect_value(t, pe, .None)
	testing.expect(t, n > 0)
	migration_exchange(t, p, 5000, 60)
	testing.expect_value(t, conn.active_endpoint(p.server).port, 5000)
	for port in 5001 ..< 5010 {
		p.link.now += 1000
		testing.expect_value(t, conn.migrate(p.client, i64(p.link.now), {net.IP4_Loopback, 4001}), .None)
		migration_exchange(t, p, port, 60)
		testing.expect_value(t, conn.active_endpoint(p.server).port, port)
	}
	testing.expect(t, conn.established(p.client) && conn.established(p.server))
}

@(test)
conn_network_migration_starts_new_recovery_epoch_old_ack_cannot_tune :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	old_epoch := p.server.model.path_epoch
	_, we := conn.write(p.server, 1, []u8{8}, true)
	assert(we == .None)
	packet: [conn.MAX_DATAGRAM]u8
	pn := p.server.model.spaces[2].next_send
	n, _, pe := conn.pump_to(p.server, i64(p.link.now), packet[:])
	assert(pe == .None && n > 0)
	// Retain the old network's packet in flight while validating another address.
	testing.expect_value(t, conn.migrate(p.client, i64(p.link.now), {net.IP4_Loopback, 4001}), .None)
	migration_exchange(t, p, 5000, 40, net.IP4_Address{127, 0, 0, 2})
	testing.expect_value(t, p.server.model.path_epoch, old_epoch + 1)
	before := p.server.model
	_, ae := harness.acknowledge(&p.server.model, i64(p.link.now) + 100, .Application, pn, pn, 0, false, 0, nil)
	testing.expect_value(t, ae, .None)
	testing.expect_value(t, p.server.model.congestion_window, before.congestion_window)
	testing.expect_value(t, p.server.model.smoothed_rtt, before.smoothed_rtt)
}

@(test)
conn_candidate_probe_respects_its_own_amplification_budget :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	assert(conn.queue_ping(p.client) == .None)
	packet: [conn.MAX_DATAGRAM]u8
	n, _, e := conn.pump_to(p.client, i64(p.link.now), packet[:])
	assert(e == .None && n > 0 && n < 1200)
	testing.expect_value(t, conn.ingest_from(p.server, i64(p.link.now), {net.IP4_Loopback, 5000}, packet[:n]), .None)
	probe, endpoint, pe := conn.pump_to(p.server, i64(p.link.now), packet[:])
	testing.expect_value(t, pe, .None)
	testing.expect_value(t, endpoint.port, 5000)
	testing.expect(t, probe > 0 && probe <= 3 * n, "candidate exceeded 3x authenticated input")
	testing.expect_value(t, conn.active_endpoint(p.server).port, 4000)
}

@(test)
conn_early_stream_confirmation_rejection_and_shared_packet_numbers :: proc(t: ^testing.T) {
	for accepted in ([]bool{true, false}) {
		p := open_pair(t, wide_limits(), false)
		settle(t, p)
		client, server := new(conn.Connection), new(conn.Connection)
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
		limits.recv_max_stream_data = conn.STREAM_BYTES
		ccfg := conn.Adopt_Config {
			role         = .Client,
			local_cid    = p.client.local_cid[:p.client.local_cid_len],
			peer_cid     = p.server.local_cid[:p.server.local_cid_len],
			limits       = limits,
			max_datagram = 1200,
		}
		scfg := conn.Adopt_Config {
			role         = .Server,
			local_cid    = p.server.local_cid[:p.server.local_cid_len],
			peer_cid     = p.client.local_cid[:p.client.local_cid_len],
			limits       = limits,
			max_datagram = 1200,
		}
		testing.expect_value(t, conn.adopt_early(client, &client_early, ccfg), .None)
		if accepted {
			testing.expect_value(t, conn.adopt_early(server, &server_early, scfg), .None)
		}
		testing.expect(t, !conn.established(client) && conn.early(client))
		payload := []u8{1, 2, 3, 4}
		written, we := conn.write(client, 0, payload, true)
		testing.expect_value(t, we, .None)
		testing.expect_value(t, written, 4)
		clock := i64(100)
		packet: [conn.MAX_DATAGRAM]u8
		n, pe := conn.pump(client, clock, packet[:])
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
			timer := conn.timer(client, clock)
			testing.expect(t, !timer.armed)
			testing.expect_value(t, conn.ingest(server, clock + 1, 1, packet[:n]), .None)
			output: [16]u8
			rn, fin, re := conn.read(server, 0, output[:])
			testing.expect_value(t, re, .None)
			testing.expect_value(t, rn, 4)
			testing.expect(t, fin && string(output[:rn]) == string(payload))
			sn, se := conn.pump(server, clock + 1, packet[n:])
			testing.expect_value(t, se, .None)
			testing.expect_value(t, sn, 0)
		}
		early_next := client.model.spaces[2].next_send
		ccfg.next_send_pn = max(early_next, p.client.model.spaces[2].next_send)
		scfg.next_send_pn = p.server.model.spaces[2].next_send
		testing.expect_value(t, conn.confirm_early(client, &p.client.hs, ccfg, accepted, clock + 10), .None)
		if accepted {
			testing.expect_value(t, conn.confirm_early(server, &p.server.hs, scfg, true, clock + 10), .None)
		} else {
			testing.expect_value(t, conn.adopt_established(server, &p.server.hs, scfg), .None)
		}
		if accepted {
			testing.expect_value(t, conn.ingest(server, clock + 11, 1, original[:original_n]), .None)
			no_duplicate: [16]u8
			again, _, read_error := conn.read(server, 0, no_duplicate[:])
			testing.expect_value(t, read_error, .None)
			testing.expect_value(t, again, 0)
		}
		testing.expect(t, conn.established(client) && !conn.early(client))
		testing.expect(t, client.model.spaces[2].next_send >= early_next)
		if !accepted {
			n, pe = conn.pump(client, clock + 11, packet[:])
			testing.expect_value(t, pe, .None)
			testing.expect(t, n > 0)
			view, _, ve = quic.packet_decode_v1(packet[:n], 8)
			testing.expect_value(t, ve, .None)
			testing.expect_value(t, view.kind, .One_RTT)
			testing.expect_value(t, conn.ingest(server, clock + 11, 1, packet[:n]), .None)
			output: [16]u8
			rn, fin, re := conn.read(server, 0, output[:])
			testing.expect_value(t, re, .None)
			testing.expect_value(t, rn, 4)
			testing.expect(t, fin && string(output[:rn]) == string(payload))
		}
		conn.destroy(client)
		conn.destroy(server)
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
	now := i64(p.link.now)
	conn.ecn_enable(p.client, true, now)
	conn.ecn_enable(p.server, true, now)
	payload := []u8{1, 2, 3}
	_, we := conn.write(p.client, 0, payload, true)
	assert(we == .None)
	buf: [conn.MAX_DATAGRAM]u8
	n, _, e := conn.pump_to(p.client, now, buf[:])
	testing.expect_value(t, e, .None)
	testing.expect_value(t, conn.output_ecn(p.client), .ECT_0)
	testing.expect_value(
		t,
		conn.ingest_from_ecn(p.server, now + 1, {net.IP4_Loopback, 4000}, buf[:n], .CE, true),
		.None,
	)
	testing.expect_value(t, p.server.ecn.received[2].ce, 1)
	before := p.client.model.congestion_window
	count, _, se := conn.pump_to(p.server, now + 2, buf[:])
	testing.expect_value(t, se, .None)
	testing.expect(t, count > 0)
	testing.expect_value(
		t,
		conn.ingest_from_ecn(p.client, now + 3, {net.IP4_Loopback, 4001}, buf[:count], .ECT_0, true),
		.None,
	)
	testing.expect_value(t, p.client.ecn.sender.state, .Capable)
	after := p.client.model.congestion_window
	testing.expect(t, after < before)
	testing.expect_value(
		t,
		conn.ingest_from_ecn(p.client, now + 4, {net.IP4_Loopback, 4001}, buf[:count], .ECT_0, true),
		.None,
	)
	testing.expect_value(t, p.client.model.congestion_window, after)
	got: [8]u8
	received, fin, re := conn.read(p.server, 0, got[:])
	testing.expect_value(t, re, .None)
	testing.expect(t, received == 3 && fin)
}

@(test)
conn_invalid_ecn_feedback_disables_marks_preserves_streams :: proc(t: ^testing.T) {
	p := migration_pair(t)
	defer close_pair(p)
	now := i64(p.link.now)
	conn.ecn_enable(p.client, true, now)
	conn.ecn_enable(p.server, true, now)
	_, we := conn.write(p.client, 0, []u8{1}, true)
	assert(we == .None)
	buf: [conn.MAX_DATAGRAM]u8
	n, _, e := conn.pump_to(p.client, now, buf[:])
	assert(e == .None && n > 0)
	testing.expect_value(
		t,
		conn.ingest_from_ecn(p.server, now + 1, {net.IP4_Loopback, 4000}, buf[:n], .Not_ECT, true),
		.None,
	)
	n, _, e = conn.pump_to(p.server, now + 2, buf[:])
	assert(e == .None && n > 0)
	testing.expect_value(
		t,
		conn.ingest_from_ecn(p.client, now + 3, {net.IP4_Loopback, 4001}, buf[:n], .Not_ECT, true),
		.None,
	)
	testing.expect_value(t, p.client.ecn.sender.state, .Failed)
	_, we = conn.write(p.client, 4, []u8{2}, true)
	assert(we == .None)
	n, _, e = conn.pump_to(p.client, now + 4, buf[:])
	assert(e == .None && n > 0)
	testing.expect_value(t, conn.output_ecn(p.client), .Not_ECT)
	testing.expect_value(
		t,
		conn.ingest_from_ecn(p.server, now + 5, {net.IP4_Loopback, 4000}, buf[:n], .Not_ECT, true),
		.None,
	)
	got: [8]u8
	received, fin, re := conn.read(p.server, 4, got[:])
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
	testing.expect(t, conn.established(p.client) && conn.established(p.server))
	before := conn.stats(p.client)
	now := i64(p.link.now)
	payload := [?]u8{'d', 'e', 'l', 'a', 'y'}
	_, we := conn.write(p.client, 0, payload[:], true)
	testing.expect_value(t, we, conn.Error.None)
	buf: [conn.MAX_DATAGRAM]u8
	n, pe := conn.pump(p.client, now, buf[:])
	testing.expect(t, pe == .None && n > 0)
	testing.expect_value(t, conn.ingest(p.server, now, 1, buf[:n]), conn.Error.None)
	testing.expect_value(t, harness.pending_ack_delay(&p.server.model, .Application, now + 20), i64(20))
	n, pe = conn.pump(p.server, now + 20, buf[:])
	testing.expect(t, pe == .None && n > 0)
	testing.expect_value(t, conn.ingest(p.client, now + 20, 2, buf[:n]), conn.Error.None)
	after := conn.stats(p.client)
	testing.expect_value(t, after.latest_rtt, i64(20))
	testing.expectf(
		t,
		after.smoothed_rtt <= before.smoothed_rtt,
		"smoothed_rtt %d -> %d",
		before.smoothed_rtt,
		after.smoothed_rtt,
	)
	got: [8]u8
	rn, fin, re := conn.read(p.server, 0, got[:])
	testing.expect(t, re == .None && fin && rn == len(payload))
}
