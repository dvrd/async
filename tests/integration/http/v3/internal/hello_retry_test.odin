package http3

// A server that takes only P-256 or only P-384 answers the client's X25519
// share with a HelloRetryRequest (RFC 8446 section 4.1.4). The client sends a
// second ClientHello with a share of that group on the Initial CRYPTO stream
// (RFC 9001 section 4.1), derives its keys over the retry transcript, and the
// request completes.

import "core:crypto/ecdh"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/tls"

Retry_Run :: struct {
	live:    ^Live,
	stop:    bool,
	// The server sent a HelloRetryRequest: read while its TLS state lasts,
	// which is freed once the connection is established.
	retried: bool,
}

retry_worker :: proc(r: ^Retry_Run) {
	for !sync.atomic_load(&r.stop) && !r.live.dead {
		_ = live_step(r.live)

		if r.live.handshake != nil && r.live.owner._retried {
			r.retried = true
		}
	}
}

retry_ok :: proc(_: rawptr, _: ^Server_Request, response: ^Server_Response) -> Response_Status {
	response^ = {
		status = 200,
		body   = transmute([]u8)string("ok"),
	}
	return .Ready
}

@(test)
h3_client_answers_a_hello_retry_request :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	roots: tls.Cert_Pool
	added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem"))
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(&roots)

	for curve in ([?]ecdh.Curve{.SECP256R1, .SECP384R1}) {
		s := new(Live)
		defer free(s)
		defer live_slots_free(s)
		s.config = {
			endpoint             = {net.IP4_Loopback, 0},
			get_certificate      = h3_test_get_certificate,
			get_certificate_user = store,
			on_request           = retry_ok,
		}
		port, ok := live_listen(s)
		if !testing.expect(t, ok, s.reason) {
			return
		}
		defer live_close(s)
		// The server's key exchange takes this curve alone.
		preferences := [1]ecdh.Curve{curve}
		s.owner._config.curve_preferences = preferences[:]

		run := Retry_Run{live = s}
		worker := thread.create_and_start_with_poly_data(&run, retry_worker)
		endpoint := net.Endpoint{net.IP4_Loopback, port}
		result: Client_Result
		client_exchange_request(
			&result,
			endpoint,
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)
		sync.atomic_store(&run.stop, true)
		thread.join(worker)
		thread.destroy(worker)

		testing.expectf(t, result.error == .None, "%v: %v %s", curve, result.error, string(result.reason[:result.reason_len]))
		testing.expectf(t, result.status == 200, "%v: status %d", curve, result.status)
		testing.expectf(t, string(result.body[:result.body_len]) == "ok", "%v: body %q", curve, string(result.body[:result.body_len]))
		testing.expectf(t, run.retried, "%v: the server sent no HelloRetryRequest", curve)
	}
}
