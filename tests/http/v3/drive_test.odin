package http3

import "core:bytes"
import "core:crypto/ed25519"
import "core:crypto/sha2"
import "shared:async/tls"
import credentials "shared:async/tls/credentials"
import credential_store "shared:async/tls/credentials/store"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "shared:async/quic/conn"
import "shared:async/quic/harness"
import "shared:async/quic/sim"
import "core:os"
import "core:testing"
import "core:time"

// Two conn endpoints on the sim carry HTTP/3 bytes through conn.write,
// conn.pump, conn.ingest and conn.read. This is not an independent HTTP/3
// peer. Linux is not run from this suite.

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
	block, _, decode_error := pem.decode(#load("../../../tests/e2e/http/v3/testdata/leaf.pem"))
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

	if tls.root_pool_parse(&f.pool, #load("../../../tests/e2e/http/v3/testdata/root.pem")) != nil {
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

open_pair :: proc(t: ^testing.T) -> ^Pair {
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
		conn.init(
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

pair_ends :: proc(c: ^conn.Connection, p: ^Pair) -> (sim.Address, sim.Address) {
	if c == p.client {
		return {peer = 1, path = 1}, {peer = 2, path = 2}
	}

	return {peer = 2, path = 2}, {peer = 1, path = 1}
}

pair_post :: proc(p: ^Pair, c: ^conn.Connection) -> (int, conn.Error) {
	buf: [conn.MAX_DATAGRAM]u8
	n, err := conn.pump(c, i64(p.link.now), buf[:])
	if err != .None || n == 0 {
		return n, err
	}
	src, dst := pair_ends(c, p)
	if sim.send(&p.link, src, dst, buf[:n], {}) != .None {
		return n, .Failed
	}

	return n, .None
}

pair_deliver :: proc(p: ^Pair) -> conn.Error {
	buf: [conn.MAX_DATAGRAM]u8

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
		e := conn.ingest(target, i64(ev.at), ev.source.path, buf[:ev.size])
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

		if conn.established(p.client) &&
		   conn.established(p.server) &&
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
	connection: ^conn.Connection,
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
		open_endpoint(&client, p.client, .Client, cee[:], ces[:], cer[:], cde[:], cds[:], cdb[:]).kind == .None,
	)
	testing.expect(
		t,
		open_endpoint(&server, p.server, .Server, see[:], ses[:], ser[:], sde[:], sds[:], sdb[:]).kind == .None,
	)

	// Real stream ownership admits unidirectional control/QPACK streams.
	// A response stream remains unavailable before the peer opens its request.
	control: [32]u8
	settings := [?]Setting{{SETTING_QPACK_MAX_TABLE_CAPACITY, 220}}
	cn, cerr := encode_control(control[:], settings[:])
	testing.expect(t, cerr.kind == .None && cn > 0)
	uni, uni_ok := local_uni(.Client, 0)
	testing.expect(t, uni_ok && uni == 2)
	wn, qerr := write_stream(&client, uni, control[:cn], false)
	testing.expect(t, qerr == .None && wn > 0)
	enc_id, enc_ok := local_uni(.Client, 1)
	dec_id, dec_ok := local_uni(.Client, 2)
	testing.expect(t, enc_ok && dec_ok && enc_id == 6 && dec_id == 10)
	type_buf: [4]u8
	tn, terr := varint_encode(type_buf[:], STREAM_ENCODER)
	testing.expect(t, terr.kind == .None && tn > 0)
	wn, qerr = write_stream(&client, enc_id, type_buf[:tn], false)
	testing.expect(t, qerr == .None && wn > 0)
	tn, terr = varint_encode(type_buf[:], STREAM_DECODER)
	testing.expect(t, terr.kind == .None && tn > 0)
	wn, qerr = write_stream(&client, dec_id, type_buf[:tn], false)
	testing.expect(t, qerr == .None && wn > 0)
	srv_uni, srv_ok := local_uni(.Server, 0)
	testing.expect(t, srv_ok && srv_uni == 3)
	wn, qerr = write_stream(&server, srv_uni, control[:cn], false)
	testing.expect(t, qerr == .None && wn > 0)
	wn, qerr = write_stream(&server, 0, control[:1], false)
	testing.expect(t, qerr == .Protocol && wn == 0)

	pair_settle(t, p)
	testing.expect(t, conn.established(p.client) && conn.established(p.server), p.client.reason)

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
	n, err := encode_message(&client, request_id, encoded[:], fields[:], body[:], .Request)
	testing.expect(t, err.kind == .None && n > 1)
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
	testing.expect(t, pq == .None && partial.error.kind == .Need_Input && partial.consumed == 0)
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
		if inb.error.kind == .Need_Input {
			break
		}
		testing.expect(t, inb.error.kind == .None && inb.consumed > 0)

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

	// Dynamic reference with no encoder stream. The decoder's Required
	// Insert Count is not in the table, so accept_frame returns Blocked
	// and leaves the QUIC bytes unparsed.
	cap_buf: [8]u8
	_, cap_err := encoder_set_capacity(&client.enc, cap_buf[:], 220)
	testing.expect(t, cap_err.kind == .None)
	ins_buf: [32]u8
	_, ins_err := encoder_insert(&client.enc, ins_buf[:], scratch[:], "x", "1")
	testing.expect(t, ins_err.kind == .None)
	blocked_fields := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/", false},
		{"x", "1", false},
	}

	blocked_id, blocked_ok := local_bidi(.Client, 1)
	testing.expect(t, blocked_ok && blocked_id == 4)
	bn, berr := encode_message(&client, blocked_id, encoded[:], blocked_fields[:], nil, .Request)
	testing.expect(t, berr.kind == .None && bn > 0)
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
		bq == .None && blocked.error.kind == .Blocked && blocked.error.scope == .Stream && blocked.consumed == 0,
	)
	snapshot := stream_bytes(&server, blocked_id)
	testing.expect(t, len(snapshot) == bn)
	saved: [STREAM_CAP]u8
	copy(saved[:len(snapshot)], snapshot)
	again, aq := accept_frame(&server, blocked_id, got[:], storage[:], data[:], settings_dst[:], scratch[:], .Request)
	testing.expect(t, aq == .None && again.error.kind == .Blocked && again.consumed == 0)
	testing.expect(t, bytes.equal(stream_bytes(&server, blocked_id), saved[:len(snapshot)]))
	_, parsed, _, ok = stream_state(&server, blocked_id)
	testing.expect(t, ok && parsed == 0 && sdb[0].used && sdb[0].id == blocked_id)

	// DATA before HEADERS is a connection error and consumes nothing.
	bad_id, bad_ok := local_bidi(.Client, 2)
	testing.expect(t, bad_ok && bad_id == 8)
	fn, ferr, fq := write_frame(&client, bad_id, FRAME_DATA, body[:], true)
	testing.expect(t, ferr.kind == .None && fq == .None && fn == len(body) + 2)
	pair_settle(t, p)
	bad, dq := accept_frame(&server, bad_id, got[:], storage[:], data[:], settings_dst[:], scratch[:], .Request)
	testing.expect(t, dq == .None && bad.error.code == .H3_Frame_Unexpected && bad.consumed == 0)
	_, parsed, _, ok = stream_state(&server, bad_id)
	testing.expect(t, ok && parsed == 0)

	response := [?]Field{{":status", "200", false}}
	rn, rerr, rq := write_message(&server, request_id, encoded[:], response[:], nil, .Response, true)
	testing.expect(t, rerr.kind == .None && rq == .None && rn > 0)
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
	testing.expect(t, reply_error == .None && reply.error.kind == .None && reply.headers == 1 && reply.fin)
	testing.expect(t, field_is(got[:reply.headers], ":status", "200"))
}

curl_log_dir :: proc() -> string {
	return temp_path("webtools-h3-tests")
}

@(test)
h3_quic_curl_get :: proc(t: ^testing.T) {
	curl_get_fixture(t, false)
}

@(test)
h3_qpack_independent_curl_zero_capacity_fallback :: proc(t: ^testing.T) {
	curl_get_fixture(t, true)
}

curl_get_fixture :: proc(t: ^testing.T, use_qpack: bool) {
	testing.set_fail_timeout(t, 20 * time.Second)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	_ = os.make_directory(curl_log_dir())
	server := new(Live)
	defer free(server)
	defer live_close(server)
	cred, ce := credentials.create(
		#load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem"),
		#load("../../../tests/e2e/http/v3/testdata/rsa2048.pem"),
		{},
		context.allocator,
	)
	testing.expect_value(t, ce, .None)
	if ce != .None {
		return
	}
	store, se := credential_store.create({}, context.allocator)
	testing.expect_value(t, se.kind, .None)

	if se.kind != .None {
		credentials.destroy(&cred)
		return
	}

	defer {
		live_close(server)
		credential_store.destroy(&store)
	}

	re := credential_store.replace(store, &cred)
	testing.expect_value(t, re.kind, .None)

	if re.kind != .None {
		credentials.destroy(&cred)
		return
	}

	server.config = {
		endpoint    = {net.IP4_Loopback, 0},
		credentials = store,
	}

	response_fields := [2]Field{{"x-dynamic", "independent-peer", false}, {"set-cookie", "session=synthetic", false}}

	if use_qpack {
		server.config.qpack = {
			table_capacity  = 4096,
			blocked_streams = 4,
		}

		server.config.on_request_user = &response_fields
		server.config.on_request = proc(data: rawptr, r: ^Server_Request, out: ^Server_Response) -> Response_Status {
			fields := cast(^[2]Field)data
			out^ = {
				status  = 200,
				headers = fields[:],
				body    = transmute([]u8)string(CURL_BODY),
			}

			return .Ready
		}
	}

	port, ok := live_listen(server)
	testing.expect(t, ok, server.reason)
	if !ok {
		return
	}
	url: [80]u8
	target := fmt.bprintf(url[:], "https://127.0.0.1:%d/", port)
	command := [?]string{curl, "--http3-only", "-k", "--max-time", "5", "-sS", target}
	// Both curl cases and sanitizer processes can run concurrently. The bound
	// listener port distinguishes their live output files without shared truncation.
	output_path_buffer, error_path_buffer: [256]u8
	out_path := fmt.bprintf(output_path_buffer[:], "%s/h3-curl-%d-stdout.txt", curl_log_dir(), port)
	err_path := fmt.bprintf(error_path_buffer[:], "%s/h3-curl-%d-stderr.txt", curl_log_dir(), port)
	stdout, oerr := os.open(out_path, {.Read, .Write, .Create, .Trunc})
	testing.expect(t, oerr == nil)
	if oerr != nil {
		return
	}
	defer os.close(stdout)
	stderr, eerr := os.open(err_path, {.Read, .Write, .Create, .Trunc})
	testing.expect(t, eerr == nil)
	if eerr != nil {
		return
	}
	defer os.close(stderr)
	child, perr := os.process_start({command = command[:], stdout = stdout, stderr = stderr})
	testing.expect(t, perr == nil)
	if perr != nil {
		return
	}
	reaped := false
	defer {
		if !reaped {
			_ = os.process_kill(child)
			_, _ = os.process_wait(child)
		}
	}

	start := time.tick_now()
	state: os.Process_State

	for time.tick_since(start) < 8 * time.Second {
		st, werr := os.process_wait(child, 0)

		if werr == nil && st.exited {
			state = st
			reaped = true
			break
		}

		live_step(server)
	}

	if !reaped {
		_ = os.process_kill(child)
		state, _ = os.process_wait(child)
		reaped = true
	}

	body: [256]u8
	bn := 0

	if _, serr := os.seek(stdout, 0, .Start); serr == nil {
		bn, _ = os.read(stdout, body[:])
	}

	err_note: [1500]u8
	en := 0

	if _, serr := os.seek(stderr, 0, .Start); serr == nil {
		en, _ = os.read(stderr, err_note[:])
	}

	fmt.printf("curl-command")
	for arg in command {
		fmt.printf(" %s", arg)
	}
	fmt.printf(
		"\ncurl-exit %d complete %v request %v response %v\ncurl-body %s\n",
		state.exit_code,
		server.complete,
		server.request_decoded,
		server.response_built,
		string(body[:bn]),
	)
	if en > 0 {
		fmt.printf("curl-stderr %s\n", string(err_note[:en]))
	}
	testing.expect(t, server.installed, server.reason)
	testing.expect(t, server.complete, server.reason)
	testing.expect(t, server.request_decoded, server.reason)
	testing.expect(t, server.response_built, server.reason)
	testing.expect(t, !server.dead || server.graceful, server.reason)
	testing.expect_value(t, state.exit_code, 0)
	testing.expect(t, string(body[:bn]) == CURL_BODY, string(body[:bn]))

	if use_qpack {
		testing.expect(t, server.qpack.peer_settings)
		testing.expect_value(t, server.qpack.stats.encoded_inserts, u64(0))
	}
}
