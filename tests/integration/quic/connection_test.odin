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
	keys:           quic.Key_Cache,
	key_slots:      [2]quic.Key_Slot,
}

open_pair :: proc(
	t: ^testing.T,
	limits: quic.Recovery_Limits,
	full_size: bool,
	windows: quic.Stream_Windows = {},
	raise_stream_limits := false,
	zero_client_cid := false,
	server_windows: ^quic.Stream_Windows = nil,
	server_streams := [2]u64{},
	server_most := quic.Credit_Limits{},
	server_refused: ^u64 = nil,
) -> ^Pair {
	p := new(Pair)
	p.flight = build_flight(t)
	p.client = new(quic.Connection)
	p.server = new(quic.Connection)

	for &slot in p.key_slots {
		quic.key_cache_add(&p.keys, &slot)
	}

	local_storage := [?]u8{1, 2, 3, 4, 5, 6, 7, 8}
	peer := [?]u8{8, 7, 6, 5, 4, 3, 2, 1}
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
				keys = &p.keys,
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
				windows = windows if server_windows == nil else server_windows^,
				raise_stream_limits = raise_stream_limits,
				recv_streams = server_streams,
				most = server_most,
				refused_packets = server_refused,
				max_datagram = 1200,
				full_size = full_size,
				keys = &p.keys,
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

us :: proc(tick: sim.Tick) -> i64 {
	return i64(tick) * quic.MICROS
}

tick_of :: proc(at: i64) -> sim.Tick {
	return sim.Tick((at + quic.MICROS - 1) / quic.MICROS)
}

post :: proc(p: ^Pair, c: ^quic.Connection, plan: sim.Plan) -> (int, quic.Connection_Error) {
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
	sent_ok :: proc(e: quic.Connection_Error) -> bool {
		return e == .None || e == .Congestion || e == .Capacity
	}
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

flight_earn :: proc(t: ^testing.T, p: ^Pair, c: ^quic.Connection) {
	testing.expect_value(t, quic.queue_ping(c), quic.Connection_Error.None)
	settle(t, p)
	testing.expect(t, quic.flight_earned(c), "an acknowledged PING earned no flight")
	testing.expect(t, c.flight == nil)
}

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

@(test)
conn_client_sends_an_anti_deadlock_probe_after_one_pto :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	_, ce := post(p, p.client, {delay = 20})
	testing.expect_value(t, ce, .None)
	p.link.now = 20
	testing.expect_value(t, deliver(p, 20), .None)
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
	next := quic.connection_timer(p.client, at + 1)
	testing.expect(t, next.armed && !next.idle && next.at > at)
}

@(test)
conn_loss_duplicate_reorder_stall_and_timers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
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

	testing.expect_value(t, quic.queue_ping(p.client), .None)
	_, ce = post(p, p.client, {delay = 30})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, quic.queue_ping(p.client), .None)
	_, ce = post(p, p.client, {delay = 5})
	testing.expect_value(t, ce, .None)
	testing.expect_value(t, deliver(p, i64(p.link.now) + 30), .None)
	lo, hi, ready := quic.connection_pending_ack(p.server, .Application)
	testing.expect(t, ready && hi >= lo && hi - lo >= 1)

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

key_update_rounds :: proc(t: ^testing.T, p: ^Pair, first: ^quic.Connection, rounds: int) {
	from := first
	for _ in 0 ..< rounds {
		_, e := post(p, from, {})
		testing.expect_value(t, e, .None)
		testing.expect_value(t, deliver(p, i64(p.link.now)), .None)
		from = p.server if from == p.client else p.client
	}
}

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

key_slots_wiped :: proc(p: ^Pair) -> bool {
	for &slot in p.key_slots {
		if slot.holder != nil || !mem.check_zero(mem.ptr_to_bytes(&slot.ciphers)) {
			return false
		}
	}

	return true
}

@(test)
established_packets_key_no_aes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	stale := quic.aes_stale_keyings
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	testing.expect(t, key_slots_wiped(p), "a connection holds keys before its first packet")
	settle(t, p)
	client, server := quic.ciphers_held(p.client), quic.ciphers_held(p.server)
	testing.expect(t, client != nil && client.read.keyed && client.read_generations.has_next)
	testing.expect(t, server != nil && server.write.keyed)
	before := quic.aes_keyings
	key_update_exchange(t, p, 0, 1)
	testing.expect_value(t, quic.aes_keyings - before, 0)
	before = quic.aes_keyings
	peer_key_update(t, p)
	testing.expect_value(t, quic.aes_keyings - before, 2 * 2 + 2)
	before = quic.aes_keyings
	key_update_exchange(t, p, 4, 5)
	testing.expect(t, client.read_generations.has_previous && server.read_generations.has_previous)
	p.link.now += 5000
	key_update_exchange(t, p, 8, 9)
	testing.expect_value(t, quic.aes_keyings - before, 0)
	testing.expect(t, !client.read_generations.has_previous && !server.read_generations.has_previous)
	testing.expect(t, mem.check_zero(mem.ptr_to_bytes(&server.read_generations.previous)))
	testing.expect_value(t, quic.aes_stale_keyings, stale)
	quic.cancel(p.client)
	testing.expect(t, quic.ciphers_held(p.client) == nil && quic.ciphers_held(p.server) != nil)
	quic.connection_destroy(p.server)
	testing.expect(t, key_slots_wiped(p), "a connection that ended left its keys behind")
}

@(test)
connections_that_share_one_key_slot_update_their_keys :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	stale := quic.aes_stale_keyings
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	p.keys = {}
	quic.key_cache_add(&p.keys, &p.key_slots[0])
	settle(t, p)

	for round in u64(0) ..< 3 {
		before := quic.aes_keyings
		peer_key_update(t, p)
		testing.expect(t, quic.aes_keyings - before >= 3 * 5, "the two did not take turns")
		testing.expect(t, p.server.hs.one_rtt_read.has_prev && p.client.hs.one_rtt_read.has_prev)
		p.link.now += 5000
		key_update_exchange(t, p, 4 * round, 4 * round + 1)
		testing.expect(t, !p.server.hs.one_rtt_read.has_prev && !p.client.hs.one_rtt_read.has_prev)
	}

	testing.expect_value(t, quic.aes_stale_keyings, stale)
	testing.expect(t, quic.established(p.client) && quic.established(p.server))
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
	testing.expect(t, p.server.hs.one_rtt_write.update_pending)
	testing.expect_value(t, quic.update_keys(p.client), .None)
	testing.expect_value(t, quic.queue_ping(p.client), .None)
	testing.expect_value(t, quic.queue_ping(p.server), .None)
	key_update_rounds(t, p, p.client, 4)
	testing.expect_value(t, p.server.hs.one_rtt_write.phase, p.client.hs.one_rtt_write.phase)
	key_update_exchange(t, p, 0, 1)
}

@(test)
conn_pto_probe_goes_out_with_every_packet_slot_in_flight :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false, {send = 256 * 1024, recv = 1 << 20, allocator = context.allocator})
	defer close_pair(p)
	settle(t, p)
	flight_earn(t, p, p.client)
	data := make([]u8, 1 << 20)
	defer delete(data)
	written := 0
	now := us(p.link.now)
	client, server := u32(1), u32(2)
	buf, reply: [quic.CONNECTION_MAX_DATAGRAM]u8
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
packets_are_only_as_long_as_their_frames_or_a_reset :: proc(t: ^testing.T) {
	for zero_client_cid in ([]bool{false, true}) {
		p := open_pair(t, wide_limits(), false, zero_client_cid = zero_client_cid)
		defer close_pair(p)
		settle(t, p)

		for c in ([]^quic.Connection{p.client, p.server}) {
			sp := c.model.spaces[int(quic.Space.Application)]
			pn_len, _, numbered := quic.pn_wire_length(sp.next_send, sp.has_largest_acked, sp.largest_acked)
			testing.expect_value(t, numbered, quic.Recovery_Error.None)
			reset := quic.RESET_MARGIN + c.local_cid_len
			ping := 1 + c.peer_cid_len + pn_len + quic.PACKET_PLAIN_LEAST + 16
			testing.expect_value(t, quic.queue_ping(c), quic.Connection_Error.None)
			n, e := post(p, c, {})
			testing.expect_value(t, e, quic.Connection_Error.None)
			testing.expectf(t, n == max(reset, ping), "%d octets, not %d", n, max(reset, ping))
			settle(t, p)
		}
	}
}

@(test)
conn_leaves_no_octets_of_a_packet_it_did_not_send :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	body: [200]u8
	mem.set(&body, 0xab, len(body))
	n, e := quic.write(p.client, 0, body[:], false)
	testing.expect(t, n == len(body) && e == .None)
	packet := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	defer delete(packet)

	window := p.client.model.congestion_window
	p.client.model.congestion_window = p.client.model.bytes_in_flight
	n, _ = quic.pump(p.client, us(p.link.now), packet)
	testing.expect_value(t, n, 0)
	testing.expect(t, !bytes.contains(packet, body[:8]), "the octets of a packet that may not be sent are left in the open")
	p.client.model.congestion_window = window

	keys := p.client.hs.one_rtt_write
	p.client.hs.one_rtt_write.initialized = false
	n, e = quic.pump(p.client, us(p.link.now), packet)
	testing.expect(t, n == 0 && e == .Handshake)
	testing.expect_value(t, p.client.reason, "seal")
	testing.expect(t, !bytes.contains(packet, body[:8]), "the octets of the stream are left in the open")
	p.client.hs.one_rtt_write = keys
}

@(test)
conn_accepts_the_shortest_ack_another_implementation_sends :: proc(t: ^testing.T) {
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
	for record in 0 ..< quic.buf_slots(p.server) {
		b := quic.buf_at(p.server, record)^
		if b.used && b.id == 1 {
			found = true
			testing.expect(t, b.reset_acked)
			testing.expect_value(t, b.n, 0)
			testing.expect_value(t, b.send_base, 3)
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

silent_ping :: proc(t: ^testing.T, p: ^Pair, now: i64) {
	packet: [1200]u8
	testing.expect_value(t, quic.queue_ping(p.client), quic.Connection_Error.None)
	n, e := quic.pump(p.client, now, packet[:])
	testing.expect(t, n > 0 && e == .None, "the client sent no PING")
	testing.expect_value(t, quic.ingest(p.server, now, 1, packet[:n]), quic.Connection_Error.None)

	for _ in 0 ..< 8 {
		answer: [1200]u8
		an, ae := quic.pump(p.server, now, answer[:])

		if an == 0 || ae != .None {
			break
		}
	}
}

@(test)
conn_a_peer_that_sends_but_never_acknowledges_expires_like_a_silent_one :: proc(t: ^testing.T) {
	U :: quic.MICROS
	PERIOD :: 1000
	PING_EVERY :: 300
	store := test_stream_store(TEST_STORE)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	s := p.server
	start := i64(p.link.now) + 1
	clock: quic.Idle_State
	assert(quic.idle_configure(&clock, PERIOD, 0, start))
	assert(quic.configure_timing(s, clock) == .None)
	_, we := quic.write(s, 1, []u8{1, 2, 3}, true)
	testing.expect_value(t, we, quic.Connection_Error.None)
	packet: [1200]u8
	n, pe := quic.pump(s, start * U, packet[:])
	testing.expect(t, n > 0 && pe == .None)
	testing.expect(t, s.flight == nil, "a packet inside the floor took a flight")
	testing.expect_value(t, s.model.order_n[int(quic.Space.Application)], 1)
	deadline := (start + PERIOD) * U
	now := start * U
	ping_at := now + PING_EVERY * U
	probes := 0
	last: quic.Connection_Error

	for _ in 0 ..< 64 {
		if s.phase != .Established {
			break
		}

		timer := quic.connection_timer(s, now)
		testing.expect(t, timer.armed && timer.at <= deadline, "no timer by the acknowledgment deadline")
		testing.expect(t, timer.idle == (timer.at == deadline), "the deadline is an idle timer")

		if timer.at > ping_at {
			now = ping_at
			ping_at += PING_EVERY * U
			silent_ping(t, p, now)
			continue
		}

		now = max(now, timer.at)
		tn: int
		tn, last = quic.connection_on_timeout(s, now, packet[:])
		probes += 1 if tn > 0 else 0
	}

	testing.expect_value(t, last, quic.Connection_Error.Closed)
	testing.expect_value(t, s.phase, quic.Connection_Phase.Closed)
	testing.expect_value(t, s.reason, "no acknowledgment")
	testing.expect_value(t, now, deadline)
	testing.expect(t, s.idle_expired, "the connection ends as an idle one does")
	testing.expect(t, s.idle.last_activity > start * U, "the PINGs had restarted the idle timer")
	testing.expect(t, probes >= 2, "probes went out before the connection expired")
	testing.expect(t, s.flight == nil && p.client.flight == nil, "the floors held every packet")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
}

@(test)
conn_a_connection_that_gave_its_flight_back_expires_by_its_oldest_unacknowledged_packet :: proc(
	t: ^testing.T,
) {
	U :: quic.MICROS
	PERIOD :: 1000
	PING_EVERY :: 300
	APP :: int(quic.Space.Application)
	store := test_stream_store(TEST_STORE)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	s := p.server
	testing.expect(t, quic.flight_earned(s), "the acknowledged HANDSHAKE_DONE earned no flight")
	start := i64(p.link.now) + 1
	clock: quic.Idle_State
	assert(quic.idle_configure(&clock, PERIOD, 0, start))
	assert(quic.configure_timing(s, clock) == .None)
	packet: [1200]u8

	for k in 0 ..= quic.FLOOR_PACKETS {
		_, we := quic.write(s, 1, []u8{u8(k)}, false)
		testing.expect_value(t, we, quic.Connection_Error.None)
		n, pe := quic.pump(s, start * U, packet[:])
		testing.expect(t, n > 0 && pe == .None)
	}

	testing.expect(t, s.flight != nil, "a packet past the floor took no flight")
	testing.expect_value(t, s.model.order_n[APP], quic.FLOOR_PACKETS + 1)
	deadline := (start + PERIOD) * U
	now := start * U
	ping_at := now + PING_EVERY * U
	gave_back: i64
	last: quic.Connection_Error

	for _ in 0 ..< 256 {
		if s.phase != .Established {
			break
		}

		timer := quic.connection_timer(s, now)
		testing.expect(t, timer.armed && timer.at <= deadline, "no timer by the acknowledgment deadline")

		if timer.at > ping_at {
			now = ping_at
			ping_at += PING_EVERY * U
			silent_ping(t, p, now)
			continue
		}

		now = max(now, timer.at)
		_, last = quic.connection_on_timeout(s, now, packet[:])

		if gave_back == 0 && s.flight == nil && s.phase == .Established {
			gave_back = now
			testing.expect_value(t, s.model.pto_count, quic.K_PERSISTENT_CONGESTION_THRESHOLD)
			testing.expect(t, s.model.order_n[APP] >= 1, "nothing was sent again from the floor")
			held := s.model.packets[APP][s.model.order_slot[APP][0]]
			testing.expect(t, held.sent_at == now, "a packet sent before the flight went back is held")
			testing.expect(t, s.unacked_held && s.unacked_since == start * U)
		}
	}

	testing.expect(t, gave_back > start * U && gave_back < deadline, "the flight never went back")
	testing.expect_value(t, last, quic.Connection_Error.Closed)
	testing.expect_value(t, s.phase, quic.Connection_Phase.Closed)
	testing.expect_value(t, s.reason, "no acknowledgment")
	testing.expect_value(t, now, deadline)
	testing.expect(t, s.idle.last_activity > start * U, "the PINGs had restarted the idle timer")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
}

@(test)
conn_an_idle_connection_with_nothing_outstanding_has_no_acknowledgment_deadline :: proc(t: ^testing.T) {
	U :: quic.MICROS
	PERIOD :: 1000
	PING_EVERY :: 300
	store := test_stream_store(TEST_STORE)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	s := p.server
	start := i64(p.link.now) + 1
	clock: quic.Idle_State
	assert(quic.idle_configure(&clock, PERIOD, 0, start))
	assert(quic.configure_timing(s, clock) == .None)
	testing.expect(t, s.flight == nil, "nothing is outstanding")
	_, armed := quic.ack_deadline(s)
	testing.expect(t, !armed)
	now := start * U

	for _ in 0 ..< 3 * PERIOD / PING_EVERY {
		now += PING_EVERY * U
		silent_ping(t, p, now)
		timer := quic.connection_timer(s, now)
		testing.expect(t, timer.armed && timer.idle, "only the idle timer is armed")
		testing.expect_value(t, timer.at, now + PERIOD * U)
		testing.expect_value(t, s.phase, quic.Connection_Phase.Established)
	}

	close_pair(p)
}

@(test)
conn_an_acknowledged_packet_moves_the_acknowledgment_deadline :: proc(t: ^testing.T) {
	U :: quic.MICROS
	PERIOD :: 1000
	store := test_stream_store(TEST_STORE)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	s := p.server
	start := i64(p.link.now) + 1
	clock: quic.Idle_State
	assert(quic.idle_configure(&clock, PERIOD, 0, start))
	assert(quic.configure_timing(s, clock) == .None)
	packet: [1200]u8
	now := start * U

	for round in 0 ..< 4 {
		_, we := quic.write(s, 1, []u8{u8(round)}, false)
		testing.expect_value(t, we, quic.Connection_Error.None)
		n, pe := quic.pump(s, now, packet[:])
		testing.expect(t, n > 0 && pe == .None)
		at, armed := quic.ack_deadline(s)
		testing.expect(t, armed, "a packet in flight has a deadline")
		testing.expect_value(t, at, now + PERIOD * U)
		now += 5 * U
		testing.expect_value(t, quic.ingest(p.client, now, 2, packet[:n]), quic.Connection_Error.None)
		an, ae := quic.pump(p.client, now + 30 * U, packet[:])
		testing.expect(t, an > 0 && ae == .None, "the client acknowledges")
		now += 35 * U
		testing.expect_value(t, quic.ingest(s, now, 1, packet[:an]), quic.Connection_Error.None)
		_, armed = quic.ack_deadline(s)
		testing.expect(t, !armed, "an acknowledged packet leaves no deadline")
		now += (PERIOD - 100) * U
		testing.expect_value(t, quic.connection_timer(s, now).idle, true)
		testing.expect_value(t, s.phase, quic.Connection_Phase.Established)
	}

	testing.expect(t, now > (start + 3 * PERIOD) * U)
	close_pair(p)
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
conn_a_lost_server_hello_is_sent_again :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	_, ce := post(p, p.client, {})
	testing.expect_value(t, ce, quic.Connection_Error.None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	lost := 0

	for {
		n, se := post(p, p.server, {drop = true})
		if n == 0 || se != .None do break
		lost += 1
	}

	testing.expect(t, lost > 1 && !p.client.accepted, "the ServerHello and what follows it")
	now := us(p.link.now)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	ends := [2]^quic.Connection{p.client, p.server}

	for _ in 0 ..< 64 {
		if quic.established(p.client) && quic.established(p.server) do break
		sent := 0

		for c, i in ends {
			n, _ := quic.pump(c, now, packet[:])
			sent += n
			if n > 0 do _ = quic.ingest(ends[1 - i], now, u32(2 - i), packet[:n])
		}

		if sent > 0 do continue
		first := 0
		timers := [2]quic.Connection_Timer{quic.connection_timer(ends[0], now), quic.connection_timer(ends[1], now)}

		if timers[1].armed && (!timers[0].armed || timers[1].at < timers[0].at) {
			first = 1
		}

		testing.expect(t, timers[first].armed, "nobody sends again")
		now = max(now, timers[first].at)
		n, _ := quic.connection_on_timeout(ends[first], now, packet[:])
		if n > 0 do _ = quic.ingest(ends[1 - first], now, u32(2 - first), packet[:n])
	}

	testing.expect(t, p.client.accepted, "the ServerHello never arrived")
	testing.expect(t, quic.established(p.client) && quic.established(p.server))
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
	timer = quic.connection_timer(p.client, timer.at + 1)
	assert(timer.armed)
	n, e = quic.connection_on_timeout(p.client, timer.at, packet[:])
	assert(e == .None && n > 0)
	testing.expect_value(t, quic.ingest_from(p.server, timer.at, {net.IP4_Loopback, 4000}, packet[:n]), .None)
	code, found = quic.receive_reset_error(p.server, 0)
	testing.expect(t, found)
	testing.expect_value(t, code, 0x10c)
}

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
	testing.expect_value(t, quic.ingest_from(p.client, now + 4, {net.IP4_Loopback, 6001}, packet[:n]), .None)
	for other in p.client.migration.paths {
		if other.endpoint.port == 6001 {
			testing.expect(t, !other.used && !other.validated)
		}
	}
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
	for record in 0 ..< quic.buf_slots(p.client) {
		b := quic.buf_at(p.client, record)^
		if b.used && b.id == 0 {
			testing.expect(t, b.n == 3 && b.sent == 0 && !b.fin_sent)
		}
	}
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
	for record in 0 ..< quic.buf_slots(p.client) {
		b := quic.buf_at(p.client, record)^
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

@(test)
conn_handshake_ack_leaves_application_frames_unacknowledged :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	half_handshake(t, p)
	_, ce := post(p, p.client, {drop = true})
	testing.expect_value(t, ce, .None)
	testing.expect(t, p.client.model.spaces[1].next_send > 0, "the client sent no Handshake packet")
	testing.expect_value(t, p.client.model.spaces[2].next_send, 0)
	testing.expect(t, quic.flight_claim(p.client))
	p.client.flight.app_pkts[0] = {
		active      = true,
		number      = 0,
	}
	testing.expect(t, quic.record_tx(p.client, {pn = 0, id = 0, n = 4, fin = true}))

	ack := []u8{0x02, 0, 0, 0, 0}
	packet: [256]u8
	n := server_handshake_packet(p, packet[:], ack)
	testing.expect_value(t, quic.ingest(p.client, us(p.link.now), 2, packet[:n]), .None)
	held := false

	for tx in quic.journal(p.client) {
		held = held || tx.pn == 0 && tx.n == 4
	}

	testing.expect(t, held, "a Handshake ACK acknowledged an application packet")
}

@(test)
both_ends_erase_their_handshake_keys_once_it_is_confirmed :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Established)
	testing.expect(t, p.client.seen_done, "the client heard that the server confirmed")
	testing.expect(t, p.server.hs.levels == nil, "a server's connection has no use for the levels of its handshake")

	for c in ([]^quic.Connection{p.server, p.client}) {
		hs, levels := &c.hs, &c.spaces.levels
		testing.expectf(t, hs.initial_discarded && hs.handshake_discarded, "%v kept a level", hs.role)
		testing.expectf(t, !levels.handshake_read.initialized && !levels.handshake_write.initialized, "%v kept keys", hs.role)
		testing.expectf(t, levels.handshake_secret == {}, "%v kept the handshake secret", hs.role)
		testing.expectf(t, hs.one_rtt_read.initialized && hs.one_rtt_write.initialized, "%v lost its keys", hs.role)
	}
}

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
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	half_handshake(t, p)
	packet: [256]u8
	n := server_handshake_packet(p, packet[:], []u8{0x1c, 0x0a, 0, 0})
	testing.expect_value(t, quic.ingest(p.client, us(p.link.now), 2, packet[:n]), .None)
	testing.expect(t, p.client.peer_closed && !p.client.peer_close_application)
}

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
	testing.expect_value(t, quic.ingest(p.client, now, 2, held[0][:sizes[0]]), .None)
	testing.expect_value(t, p.client.aead_failed, u64(0))
	testing.expect(t, p.client.hs.one_rtt_read.phase != phase, "the current phase is kept")
	later := now + 3 * quic.recovery_base_pto(&p.client.model) + 1
	testing.expect_value(t, quic.ingest(p.client, later, 2, held[1][:sizes[1]]), .Discarded)
	testing.expect_value(t, p.client.aead_failed, u64(1))
}

@(test)
handshake_ack_delay_adjusts_the_rtt_sample :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	half_handshake(t, p)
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

@(test)
failure_before_handshake_keys_closes_in_the_initial_space :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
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
	p.link.now += 1000
	n, _, pe := quic.pump_to(p.client, us(p.link.now), packet[:])
	testing.expect_value(t, pe, .None)
	testing.expect(t, n >= 1200)
	testing.expect_value(t, quic.ingest_from(p.server, us(p.link.now), {net.IP4_Loopback, 5000}, packet[:n]), .None)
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
				&client_early.zero_rtt,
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
				&server_early.zero_rtt,
				keys.key[:],
				keys.iv[:],
				keys.hp[:],
				keys.secret[:],
				false,
			) ==
			.None,
		); client_early.zero_rtt.zero_rtt = true; server_early.zero_rtt.zero_rtt = true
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
		payload := transmute([]u8)string("early octets")
		written, we := quic.write(client, 0, payload, true)
		testing.expect_value(t, we, .None)
		testing.expect_value(t, written, len(payload))
		clock := i64(100)
		packet: [quic.CONNECTION_MAX_DATAGRAM]u8
		n, pe := quic.pump(client, clock, packet[:])
		testing.expect_value(t, pe, .None)
		testing.expect(t, n > 0)
		for buffer in quic.thread_scratch.buffers {
			testing.expect(t, !bytes.contains(buffer, payload), "early data left in a scratch buffer")
		}
		view, _, ve := quic.packet_decode_v1(packet[:n], 8)
		testing.expect_value(t, ve, .None)
		testing.expect_value(t, view.kind, .Zero_RTT)
		original := packet
		original_n := n
		if accepted {
			timer := quic.connection_timer(client, clock)
			testing.expect(t, !timer.armed)
			testing.expect_value(t, quic.ingest(server, clock + 1, 1, packet[:n]), .None)
			output: [16]u8
			rn, fin, re := quic.read(server, 0, output[:])
			testing.expect_value(t, re, .None)
			testing.expect_value(t, rn, len(payload))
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
			testing.expect_value(t, rn, len(payload))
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
conn_an_early_client_sends_its_finished_until_it_arrives :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)

	for _ in 0 ..< 16 {
		if p.client.authed do break
		_, _ = post(p, p.client, {})
		_, _ = post(p, p.server, {})
		_ = deliver(p, i64(p.link.now))
	}

	testing.expect(t, p.client.authed && !p.client.seen_done && !p.server.got_finished)
	provisional := quic.Handshake { role = .Client, have_zero_rtt = true }
	provisional.zero_rtt = p.client.hs.one_rtt_write
	provisional.zero_rtt.one_rtt, provisional.zero_rtt.zero_rtt = false, true
	limits := wide_limits()
	limits.recv_max_stream_data = quic.CONNECTION_STREAM_BYTES
	cfg := quic.Adopt_Config {
		role                   = .Client,
		local_cid              = p.client.local_cid[:p.client.local_cid_len],
		peer_cid               = p.server.local_cid[:p.server.local_cid_len],
		limits                 = limits,
		max_datagram           = 1200,
		next_handshake_send_pn = p.client.model.spaces[int(quic.Space.Handshake)].next_send,
	}
	client := new(quic.Connection)
	defer free(client)
	defer quic.connection_destroy(client)
	now := us(p.link.now)
	testing.expect_value(t, quic.adopt_early(client, &provisional, cfg), quic.Connection_Error.None)
	testing.expect(t, quic.handshake_note_finished_sent(&p.client.hs) == .None)

	{
		context.allocator = {procedure = proc(_: rawptr, _: mem.Allocator_Mode, _, _: int, _: rawptr, _: int, _ := #caller_location) -> ([]byte, mem.Allocator_Error) {
			return nil, .Out_Of_Memory
		}}
		testing.expect_value(t, quic.confirm_early(client, &p.client.hs, cfg, true, now), quic.Connection_Error.Allocation)
		testing.expect(t, quic.early(client) && p.client.hs.handshake_complete, "a refused confirmation changed the connection")
	}

	testing.expect_value(t, quic.confirm_early(client, &p.client.hs, cfg, true, now), quic.Connection_Error.None)

	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	_, we := quic.write(client, 0, []u8{1, 2, 3}, true)
	testing.expect_value(t, we, quic.Connection_Error.None)

	for kind in ([]quic.Packet_Kind{.Handshake, .One_RTT}) {
		n, e := quic.pump(client, now, packet[:])
		view, _, ve := quic.packet_decode_v1(packet[:n], p.server.local_cid_len)
		testing.expectf(t, e == .None && ve == .None && view.kind == kind, "%v: %v, %v", kind, e, view.kind)
	}

	for _ in 0 ..< 4 {
		if quic.established(p.server) do break
		timer := quic.connection_timer(client, now)
		testing.expect(t, timer.armed, "nothing sends the Finished again")
		now = max(now, timer.at)
		n, e := quic.connection_on_timeout(client, now, packet[:])
		testing.expect_value(t, e, quic.Connection_Error.None)

		if n > 0 {
			_ = quic.ingest(p.server, now, 1, packet[:n])
		}
	}

	testing.expect(t, quic.established(p.server), "the Finished never arrived")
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

@(test)
conn_a_unidirectional_stream_has_a_limit_of_its_own :: proc(t: ^testing.T) {
	Row :: struct {
		id, end:     u64,
		reset, fits: bool,
	}

	for row in ([]Row {
		{2, 64, false, true},
		{2, 65, false, false},
		{2, 64, true, true},
		{2, 65, true, false},
		{0, 256, false, true},
		{0, 257, false, false},
		{0, 256, true, true},
		{0, 257, true, false},
	}) {
		limits := wide_limits()
		limits.recv_max_stream_data = 256
		limits.recv_max_uni_stream_data = 64
		p := open_pair(t, limits, false)
		defer close_pair(p)
		settle(t, p)
		octet: [1]u8
		e := quic.Connection_Error.None

		if row.reset {
			e = inject_reset(t, p, row.id, row.end)
		} else {
			e = inject_stream(t, p, row.id, row.end - 1, octet[:], false)
		}

		testing.expectf(t, (e == .None) == row.fits, "%v: %v", row, e)
		testing.expectf(t, p.server.fail_code == u64(0 if row.fits else 0x3), "%v: %x", row, p.server.fail_code)
	}
}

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

@(test)
conn_stream_offset_past_2_62_is_rejected :: proc(t: ^testing.T) {
	p := flow_pair(t)
	defer close_pair(p)
	data: [4]u8
	testing.expect(t, inject_stream(t, p, 0, u64(1) << 62 - 2, data[:], false) != .None)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0x3))
}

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

@(test)
conn_post_handshake_crypto_past_the_cap_is_crypto_buffer_exceeded :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	frame: [32]u8
	at, ok := quic.encode_crypto(frame[:], 0, quic.POST_HANDSHAKE_CAP, []u8{1})
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.Capacity)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0xd))
	testing.expect(t, p.server.post_handshake.buffers == nil, "nothing is held for the frame")
}

@(test)
conn_post_handshake_crypto_from_a_client_is_unexpected_at_once :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	frame: [32]u8
	at, ok := quic.encode_crypto(frame[:], 0, quic.POST_HANDSHAKE_CAP - 1, []u8{1})
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.Handshake)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0x100 + 10))
	testing.expect(t, p.server.post_handshake.buffers == nil, "nothing is held for the frame")
}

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

@(test)
conn_reset_after_unacknowledged_fin_replaces_the_data :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	n, e := quic.write(p.client, 0, []u8{1, 2, 3}, true)
	testing.expect(t, n == 3 && e == .None)
	lost: [quic.CONNECTION_MAX_DATAGRAM]u8
	ln, pe := quic.pump(p.client, us(p.link.now), lost[:])
	testing.expect(t, ln > 0 && pe == .None)
	for record in 0 ..< quic.buf_slots(p.client) {
		b := quic.buf_at(p.client, record)^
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

	n, e = quic.write(p.client, 4, []u8{4}, true)
	testing.expect(t, n == 1 && e == .None)
	settle(t, p)
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 4, 0x10c), quic.Connection_Error.Protocol)
}

@(test)
conn_reset_refuses_bad_codes_and_receive_only_streams :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	n, e := quic.write(p.client, 0, []u8{1, 2}, false)
	testing.expect(t, n == 2 && e == .None)
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 0, u64(1) << 62), quic.Connection_Error.Invalid)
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
	rn, _, re = quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 2 && re == .None)
	_, reset = quic.receive_reset_error(p.server, 0)
	testing.expect(t, !reset)
}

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
	for record in 0 ..< quic.buf_slots(q.server) {
		b := quic.buf_at(q.server, record)^
		if b.used && b.id == 0 {
			final = b.recv_final
		}
	}
	testing.expect_value(t, final, u64(100))
}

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
	testing.expect(t, an > 0)
	_ = quic.ingest(p.server, us(p.link.now), 1, again[:an])
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Draining)
	code, application, closed := quic.peer_close(p.server)
	testing.expect(t, closed && application && code == 0x10c)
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

@(test)
conn_a_lost_close_is_resent_unchanged_at_every_level :: proc(t: ^testing.T) {
	for space in quic.Space {
		p := open_pair(t, wide_limits(), false)
		defer close_pair(p)

		switch space {
		case .Initial:
			_, e := post(p, p.client, {drop = true})
			testing.expect_value(t, e, quic.Connection_Error.None)
		case .Handshake:
			half_handshake(t, p)
		case .Application:
			settle(t, p)
		}

		testing.expect_value(t, quic.close(p.client), quic.Connection_Error.None)
		sent, again: [quic.CONNECTION_MAX_DATAGRAM]u8
		n, e := quic.pump(p.client, us(p.link.now), sent[:])
		testing.expect_value(t, e, quic.Connection_Error.None)
		testing.expect_value(t, p.client.phase, quic.Connection_Phase.Draining)
		testing.expectf(t, (n == 1200) == (space == .Initial), "a close of %d octets at %v", n, space)
		testing.expect(t, space == .Initial || n <= quic.CLOSING_PACKET_MAX)
		late := [?]u8{0x40, 1, 2, 3, 4, 5, 6, 7}
		testing.expect_value(t, quic.ingest(p.client, us(p.link.now), 2, late[:]), quic.Connection_Error.None)
		m, re := quic.pump(p.client, us(p.link.now), again[:])
		testing.expect_value(t, re, quic.Connection_Error.None)
		testing.expectf(t, m == n && sent == again, "%v: %d octets again for %d", space, m, n)
		quic.cancel(p.client)
		testing.expect(t, p.client.closing_packet == {}, "a cancelled connection kept its close")
		testing.expect(t, p.client.spaces.closing_packet == {}, "a cancelled connection kept its Initial close")
		testing.expect(t, p.client.spaces.material.shared == {}, "a cancelled connection kept its secret")
	}
}

@(test)
conn_failed_connection_resends_its_lost_close :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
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

@(test)
conn_burst_is_limited_to_the_initial_window :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), true, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	flight_earn(t, p, p.client)
	m := &p.client.model
	m.congestion_window = 64 * 1200
	m.ssthresh = i64(m.congestion_window)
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
	testing.expect_value(t, m.pto_count, 0)
	testing.expect(t, !p.client.force_probe)
}

Blocked_Frames :: struct {
	data:    [dynamic]u64,
	streams: [dynamic][2]u64,
	stream:  [dynamic][2]u64,
}

blocked_frames_destroy :: proc(b: ^Blocked_Frames) {
	delete(b.data)
	delete(b.streams)
	delete(b.stream)
}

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
			return
		}
	}
}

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
	n, e = quic.write(p.client, 0, data[:1], false)
	testing.expect(t, n == 0 && e == .Flow_Control)
	drain_blocked(t, p, &seen)
	testing.expect_value(t, len(seen.stream), 1)

	n, e = quic.write(p.client, 4, data[:400], false)
	testing.expect(t, n == 400 && e == .None)
	n, e = quic.write(p.client, 4, data[:1], false)
	testing.expect(t, n == 0 && e == .Flow_Control)
	testing.expect_value(t, quic.stream_admission(p.client, 8), quic.Connection_Error.Flow_Control)
	n, e = quic.write(p.client, 8, data[:1], false)
	testing.expect(t, n == 0 && e == .Flow_Control)
	drain_blocked(t, p, &seen, drop = true)
	testing.expect_value(t, len(seen.data), 1)
	testing.expect_value(t, len(seen.streams), 1)
	if len(seen.data) == 1 && len(seen.streams) == 1 {
		testing.expect_value(t, seen.data[0], u64(1000))
		testing.expect_value(t, seen.streams[0], [2]u64{0, 2})
	}
	testing.expect_value(t, len(seen.stream), 1)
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
	testing.expect(t, len(seen.data) >= 2 && len(seen.streams) >= 2)
	for v in seen.data {
		testing.expect_value(t, v, u64(1000))
	}
	for v in seen.streams {
		testing.expect_value(t, v, [2]u64{0, 2})
	}
	testing.expect_value(t, len(seen.stream), 1)
}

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
	for record in 0 ..< quic.buf_slots(p.server) {
		b := quic.buf_at(p.server, record)^
		if b.used && b.id == 0 {
			limit = b.send_limit
		}
	}
	testing.expect_value(t, limit, u64(2039))
}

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
	p.client.spaces.material.roots = other.roots[:other.count]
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

pmtu_post :: proc(t: ^testing.T, p: ^Pair, c: ^quic.Connection, silent := false) -> int {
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

pmtu_drive :: proc(t: ^testing.T, p: ^Pair, rounds: int, silent := false) {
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

SMALL_STACK :: 4 * 256 * 1024 when .Address in ODIN_SANITIZER_FLAGS else 256 * 1024

Small_Stack_Job :: struct {
	ctx:  runtime.Context,
	work: proc(job: ^Small_Stack_Job),
	t:    ^testing.T,
	done: bool,
}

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

@(test)
conn_pmtu_probe_fits_the_congestion_window :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	p := pmtu_pair(t, quic.CONNECTION_MAX_DATAGRAM)
	defer close_pair(p)
	p.client.model.congestion_window = 12000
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
	p.link.now += tick_of(p.client.model.smoothed_rtt) + 1
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	size, _ := quic.pump(p.client, us(p.link.now), buf[:])
	testing.expectf(t, size > quic.CONNECTION_MAX_DATAGRAM - 16, "a datagram of %d", size)
}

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
		for tx in quic.journal(c) {
			if tx.pn >= pn {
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

	write_all(p, ids[:], sizes[:], data[:], 0, 4)
	sent, se := post(p, p.client, {drop = true})
	assert(sent > 0 && se == .None)
	_, frames := shared_pn(p.client)
	testing.expect_value(t, frames, 4)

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

	testing.expect_value(t, len(quic.journal(p.client)), 0)
	testing.expect(t, p.client.flight == nil, "the acknowledged flight was given back")
}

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

	for tx in quic.journal(p.client) {
		frames += int(tx.fin && tx.n == 0)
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

@(test)
conn_journal_holds_the_frames_of_every_packet_in_flight :: proc(t: ^testing.T) {
	limits := wide_limits()
	limits.max_streams = 128
	limits.recv_max_streams = 128
	p := open_pair(t, limits, false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	flight_earn(t, p, p.client)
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

	used := len(quic.journal(p.client))
	sent, e := post(p, p.client, {drop = true})
	testing.expect(t, sent > 0 && e == .None)
	testing.expect_value(t, len(quic.journal(p.client)) - used, 8)
	waiting := 0

	for s in 0 ..< STREAMS {
		if b := quic.find_buf(p.client, u64(4 * s)); b != nil && !b.fin_sent {
			waiting += 1
		}
	}

	testing.expect_value(t, waiting, 1)
}

@(test)
conn_full_journal_holds_stream_data_back :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	limits := wide_limits()
	limits.max_streams = 128
	limits.recv_max_streams = 128
	p := open_pair(t, limits, false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	flight_earn(t, p, p.client)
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
			free := quic.TX_FRAMES - len(quic.journal(p.client))
			used := len(quic.journal(p.client))
			sent, e := post(p, p.client, {drop = true})
			testing.expect(t, e == .None || e == .Congestion)
			recorded := len(quic.journal(p.client)) - used
			testing.expectf(t, recorded <= free, "%d entries recorded, %d free", recorded, free)
			full = full || len(quic.journal(p.client)) == quic.TX_FRAMES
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

@(test)
conn_due_pto_is_served_before_a_paced_release :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)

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

@(test)
conn_scratch_keeps_no_plaintext :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	MARKER :: "plaintext-marker-that-must-not-linger"
	n, we := quic.write(p.client, 0, transmute([]u8)string(MARKER), true)
	testing.expect(t, we == .None && n == len(MARKER))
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

	pings := [?]u8{1, 1, 1, 1, 1, 1, 1, 1}
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	req := quic.Recovery_Emit{space = .Application, ping = true}
	sealed, e := quic.seal_and_emit(p.client, us(p.link.now), packet[:], req, pings[:])
	testing.expect(t, sealed > 0 && e == .None)
	testing.expect(t, mem.check_zero(pings[:]), "the frames of a sealed packet are left where they were written")
}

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

	p.server.max_streams_dirty[0] = true
	p.server.max_data_dirty = true
	tx := len(quic.journal(p.server))
	sent, e := post(p, p.server, {})
	testing.expect(t, sent > 0 && e == .None)
	testing.expect(t, p.server.max_streams_dirty == {}, "the limit waits for a packet of its own")
	testing.expect(t, !p.server.max_data_dirty, "MAX_DATA waits for a packet of its own")
	testing.expect_value(t, len(quic.journal(p.server)) - tx, STREAMS + 1)

	for s in 0 ..< STREAMS {
		b := quic.find_buf(p.server, u64(4 * s))
		testing.expect(t, b != nil && b.fin_sent, "a response was not in the packet")
	}
}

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
	p.server.model.congestion_window = p.server.model.bytes_in_flight + 200
	sent, pe := post(p, p.server, {})
	testing.expect(t, sent > 0 && sent < 200 && pe == .None, "no packet within the window")
	testing.expect(t, !p.server.max_data_dirty, "MAX_DATA waited behind the stream data")
	b := quic.find_buf(p.server, 1)
	testing.expect(t, b != nil && b.sent == 0, "the stream packet went past the window")
}

@(test)
conn_one_rtt_datagram_opens_in_place_and_stays_as_it_came :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	body := [?]u8{1, 2, 3, 4, 5, 6, 7, 8}
	n, e := quic.write(p.client, 0, body[:], true)
	testing.expect(t, n == len(body) && e == .None)
	datagram := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	defer delete(datagram)
	sent, pe := quic.pump(p.client, us(p.link.now), datagram)
	testing.expect(t, sent > 0 && pe == .None)
	before := make([]u8, sent)
	defer delete(before)
	copy(before, datagram[:sent])
	ie := quic.ingest(p.server, us(p.link.now), 0, datagram[:sent])
	testing.expect_value(t, ie, quic.Connection_Error.None)
	testing.expect(t, string(datagram[:sent]) == string(before), "the datagram changed")
	got: [16]u8
	r, fin, re := quic.read(p.server, 0, got[:])
	testing.expect(t, r == len(body) && fin && re == .None, "the frames did not arrive")
	testing.expect(t, string(got[:r]) == string(body[:]))
}
