package main

import "shared:async/tls"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "core:os"
import "core:time"
import http3 "shared:async/http/v3"

main :: proc() {
	assert(len(os.args) == 4)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_load_file(&roots, fmt.tprintf("%s/root.pem", os.args[1])); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	original, oe := net.parse_endpoint(os.args[2])
	assert(oe)
	candidate, ce := net.parse_endpoint(os.args[3])
	assert(ce)
	pool: http3.Pool
	defer http3.pool_close(&pool)
	request := http3.Client_Request {
		method    = "GET",
		target    = "/cross-path",
		authority = "localhost",
	}
	first: http3.Client_Result
	http3.pool_exchange_request(
		&first,
		&pool,
		original,
		"localhost",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)
	assert(first.error == .None && first.status == 200 && string(first.body[:first.body_len]) == "OK")
	c := pool.slots[0].client
	assert(c != nil && c.transport.seen_done && c.transport.migration.declined_preferred.used)
	for entry in c.transport.migration.peer {assert(!entry.used || entry.sequence != 1)}
	clock := http3.transport_now_us()
	assert(quic.migrate(&c.transport, clock, candidate) == .None)
	second: http3.Client_Result
	http3.pool_exchange_request(
		&second,
		&pool,
		original,
		"localhost",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)
	if second.error != .None {
		fmt.printf("FAIL %v %s\n", second.error, string(second.reason[:second.reason_len]))
	}
	assert(second.error == .None && second.status == 200 && string(second.body[:second.body_len]) == "OK")
	// The candidate path is validated when its PATH_RESPONSE arrives, which can
	// be after the second response: keep driving the connection with further
	// exchanges until it is, or the deadline passes.
	validated := false
	until := time.time_add(time.now(), 10 * time.Second)
	for {
		for path in c.transport.migration.paths {
			if path.used && path.endpoint == candidate {
				validated = path.validated && !path.challenge_pending
			}
		}
		if validated || time.diff(time.now(), until) <= 0 {
			break
		}
		time.sleep(20 * time.Millisecond)
		again: http3.Client_Result
		http3.pool_exchange_request(
			&again,
			&pool,
			original,
			"localhost",
			request,
			roots.roots[:roots.count],
			time.time_add(time.now(), 8 * time.Second),
		)
		assert(again.error == .None && again.status == 200)
	}
	assert(validated)
	assert(c.handshakes == 1)
	fmt.println("PASS cross-path authenticatedresponse/candidatevalidation/independentHTTP3")
}
