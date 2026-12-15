package http3

// The HTTP/3 client against a response whose trailers redefine
// content-length: Saba's former http3_trailers client case client-bad (an
// aioquic server that sent such a trailer). The listener refuses to encode
// that trailer, so the request handler, on the listener's thread, writes the
// response on the request stream as raw frames: HEADERS (:status 200,
// content-length 4), DATA "echo", HEADERS (content-length 4) and the end of
// the stream, its field sections QPACK-encoded by hand from the static table.
//
// The malformed response fails that request only (RFC 9114 section 4.1.2:
// a stream error); the connection stays up and the next request on it is
// answered.

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/tls"

Trailer_Server :: struct {
	listener: Server,
	stop:     bool,
	bad:      int,
	good:     int,
	failure:  string,
}

trailer_server_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Trailer_Server)user

	if r.target != "/bad" {
		s.good += 1
		response^ = {
			status = 200,
			body   = transmute([]u8)string("echo"),
		}

		return .Ready
	}

	if s.bad > 0 {
		// Written once; the stream is the test's from here on.
		return .Pending
	}

	s.bad += 1
	live: ^Live

	for p in s.listener.peers {
		if p != nil && uintptr(r) >= uintptr(p) && uintptr(r) < uintptr(p) + size_of(Live) {
			live = live_of(p)
		}
	}

	if live == nil {
		s.failure = "no connection for the request"
		return .Failed
	}

	// Required Insert Count 0, Base 0; :status 200 is static index 25,
	// content-length static name index 4 with a literal value.
	head := []u8{0x01, 6, 0x00, 0x00, 0xc0 | 25, 0x50 | 4, 0x01, '4'}
	data := []u8{0x00, 4, 'e', 'c', 'h', 'o'}
	trailer := []u8{0x01, 5, 0x00, 0x00, 0x50 | 4, 0x01, '4'}
	frames: [32]u8
	n := copy(frames[:], head)
	n += copy(frames[n:], data)
	n += copy(frames[n:], trailer)
	wrote, e := bounded_stream_write(&live.transport, r.id, frames[:n], false)
	_, fe := bounded_stream_write(&live.transport, r.id, nil, true)

	if wrote != n || e != .None || fe != .None {
		s.failure = "raw response write"
	}

	return .Pending
}

@(test)
h3_client_rejects_content_length_in_trailers :: proc(t: ^testing.T) {
	s := new(Trailer_Server)
	defer free(s)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	s.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = trailer_server_handler,
		on_request_user = s,
	}
	port, ok := listener_listen(&s.listener)
	assert(ok)
	defer listener_close(&s.listener)
	worker := thread.create_and_start_with_poly_data(s, proc(s: ^Trailer_Server) {
		for !sync.atomic_load(&s.stop) {
			listener_step(&s.listener)
			thread.yield()
		}
	})
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	endpoint := net.Endpoint{net.IP4_Loopback, port}
	start := time.tick_now()
	bad: Client_Result
	pool_exchange_request(
		&bad,
		pool,
		endpoint,
		"synthetic.invalid",
		{method = "GET", target = "/bad", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	elapsed := time.tick_since(start)
	testing.expectf(
		t,
		bad.error == .Protocol && string(bad.reason[:bad.reason_len]) == "response trailers" && bad.trailer_count == 0,
		"the malformed response: error=%v status=%d trailers=%d reason=%s",
		bad.error,
		bad.status,
		bad.trailer_count,
		string(bad.reason[:bad.reason_len]),
	)
	testing.expectf(t, elapsed < E2E_PROMPT, "took %v", elapsed)

	for _ in 0 ..< 2 {
		good: Client_Result
		pool_exchange_request(
			&good,
			pool,
			endpoint,
			"synthetic.invalid",
			{method = "GET", target = "/good", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)
		testing.expectf(
			t,
			good.error == .None && good.status == 200 && string(good.body[:good.body_len]) == "echo",
			"after the malformed response: error=%v status=%d",
			good.error,
			good.status,
		)
	}

	pool_close(pool)
	sync.atomic_store(&s.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	testing.expectf(t, s.failure == "", "server: %s", s.failure)
	testing.expect_value(t, s.bad, 1)
	testing.expect_value(t, s.good, 2)
	// The stream error left the connection up: one connection served all.
	testing.expect_value(t, s.listener.admitted, 1)
}
