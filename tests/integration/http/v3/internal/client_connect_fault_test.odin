package http3

// The HTTP/3 client's extended CONNECT against a server whose SETTINGS do
// not allow it: Saba's former http3_connect client cases no-connect and
// invalid-setting (an aioquic server whose SETTINGS left out, or set to 2,
// SETTINGS_ENABLE_CONNECT_PROTOCOL). The server is this package's listener,
// configured to accept CONNECT; before its control stream goes out, the test
// rewrites the SETTINGS frame there on the listener's thread, which the
// listener itself never sends so.
//
// no_connect: the tunnel fails without a CONNECT request reaching the server.
// invalid_setting: a value other than 0 or 1 is H3_SETTINGS_ERROR (RFC 9220
// section 3); the client closes the connection with it and sends no CONNECT.

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/tls"

Connect_Fault :: enum {
	No_Connect,
	Invalid_Setting,
}

Connect_Server :: struct {
	listener:  Server,
	stop:      bool,
	fault:     Connect_Fault,
	rewritten: int,
	connects:  int,
	requests:  int,
	// The worker's steps, for h3_test_wait_read.
	steps:     int,
}

connect_server_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Connect_Server)user

	if r.method == "CONNECT" {
		s.connects += 1
	} else {
		s.requests += 1
	}

	response^ = {
		status = 200,
		body   = transmute([]u8)string("http-ok"),
	}

	return .Ready
}

// Replaces the SETTINGS a connection is about to send.
connect_server_rewrite :: proc(s: ^Connect_Server, p: ^Live) {
	settings := [4]Setting {
		{SETTING_QPACK_MAX_TABLE_CAPACITY, u64(p.config.qpack.table_capacity)},
		{SETTING_QPACK_BLOCKED_STREAMS, u64(p.config.qpack.blocked_streams)},
		{SETTING_MAX_FIELD_SECTION_SIZE, request_section_size(p.config)},
		{SETTING_ENABLE_CONNECT_PROTOCOL, 2},
	}
	count := 4 if s.fault == .Invalid_Setting else 3
	// Encoded by hand: the library's encoder refuses the value 2.
	payload: [64]u8
	pn := 0

	for setting in settings[:count] {
		for value in ([2]u64{setting.id, setting.value}) {
			w, e := varint_encode(payload[pn:], value)
			assert(e == nil)
			pn += w
		}
	}

	n := copy(p.control.data[:], []u8{u8(STREAM_CONTROL), u8(FRAME_SETTINGS), u8(pn)})
	n += copy(p.control.data[n:], payload[:pn])
	p.control.n = n
	s.rewritten += 1
}

connect_server_run :: proc(s: ^Connect_Server) {
	seen: [dynamic]^Live
	defer delete(seen)

	for !sync.atomic_load(&s.stop) {
		listener_step(&s.listener)

		peers: for c in s.listener.peers {
			p := live_of(c)

			if p == nil || p.control.sent > 0 || p.control.n == 0 {
				continue
			}

			for q in seen {
				if q == p {
					continue peers
				}
			}

			append(&seen, p)
			connect_server_rewrite(s, p)
		}

		sync.atomic_add(&s.steps, 1)
		thread.yield()
	}
}

@(test)
h3_client_connect_needs_the_server_setting :: proc(t: ^testing.T) {

	for fault in Connect_Fault {
		s := new(Connect_Server)
		defer free(s)
		s.fault = fault
		store := retry_test_store(t)
		s.listener.config = {
			endpoint                = {net.IP4_Loopback, 0},
			get_certificate             = h3_test_get_certificate,
			get_certificate_user = store,
			on_request              = connect_server_handler,
			on_request_user         = s,
			enable_connect_protocol = true,
		}
		port, ok := listener_listen(&s.listener)
		assert(ok)
		worker := thread.create_and_start_with_poly_data(s, connect_server_run)
		roots: tls.Cert_Pool
		if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		pool := new(Pool)
		tunnel := new(Client_Connect)
		start := time.tick_now()
		error := pool_connect_open(
			pool,
			{net.IP4_Loopback, port},
			"synthetic.invalid",
			{method = "CONNECT", protocol = "websocket", target = "/socket", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
			tunnel,
		)
		elapsed := time.tick_since(start)
		code, application, closed := goaway_lane_close(pool)
		testing.expectf(t, error != .None, "%v: the tunnel opened", fault)
		testing.expectf(t, tunnel.owner == nil, "%v: the tunnel kept a lane", fault)
		testing.expectf(t, s.rewritten == 1, "%v: %d SETTINGS rewritten", fault, s.rewritten)
		testing.expectf(t, elapsed < E2E_PROMPT, "%v: took %v", fault, elapsed)

		if fault == .Invalid_Setting {
			testing.expectf(
				t,
				error == .Protocol && closed && application && code == 0x109,
				"%v: error=%v closed=%v application=%v code=0x%x",
				fault,
				error,
				closed,
				application,
				code,
			)
		} else {
			// The lane is healthy: an ordinary request on it is answered.
			result: Client_Result
			pool_exchange_request(
				&result,
				pool,
				{net.IP4_Loopback, port},
				"synthetic.invalid",
				{method = "GET", target = "/health", authority = "synthetic.invalid"},
				roots.roots[:roots.count],
				time.time_add(time.now(), E2E_EXCHANGE_WAIT),
			)
			testing.expectf(t, result.error == .None && result.status == 200, "%v: GET error=%v", fault, result.error)
		}

		// The server read what the client sent last: a CONNECT among it
		// would have reached the handler.
		testing.expectf(t, h3_test_wait_read(&s.steps, s.listener.socket), "%v: the server read what the client sent", fault)
		testing.expectf(t, s.connects == 0, "%v: %d CONNECT requests reached the server", fault, s.connects)
		pool_close(pool)
		free(tunnel)
		free(pool)
		tls.cert_pool_destroy(&roots)
		sync.atomic_store(&s.stop, true)
		thread.join(worker)
		thread.destroy(worker)
		listener_close(&s.listener)
		tls.certificate_destroy(store)
	}
}
