package async_e2e

import "core:log"
import "core:net"
import "core:testing"
import "core:time"
import async "shared:async"
import http3 "shared:async/http/v3"

h3r_unread_write :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, http3.Body_Status) {
	if final {
		return 0, .Ready
	}
	return 0, .Pending
}

@(test)
server_h3_response_min_rate_opt_out :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	us_runtime(&r)
	app: US_App
	config := async.Server_Config {
		tls       = us_tls(&app),
		protocols = {.HTTP3},
		http3     = {response_rate_grace = time.Second},
	}
	if us_start(t, &app, &r, config) {
		roots: async.Cert_Pool
		if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		pool := new(http3.Pool)
		assert(http3.pool_init(pool, {max_lanes = 1}, context.allocator) == .None)
		sink := http3.Body_Sink {
			write = h3r_unread_write,
		}
		budget := 6 * time.Second
		for target in ([]string{"/stream", "/stream?free"}) {
			began := time.now()
			result: http3.Client_Result
			http3.pool_exchange_request(
				&result,
				pool,
				{net.IP4_Loopback, app.quic_port},
				"synthetic.invalid",
				{method = "GET", target = target, authority = "synthetic.invalid", body_sink = &sink},
				roots.roots[:roots.count],
				time.time_add(began, budget),
			)
			took := time.since(began)
			log.infof("%s, never read: status %d, error %v, after %v", target, result.status, result.error, took)
			if target == "/stream" {
				testing.expectf(t, result.error != .None && result.error != .Deadline && took < budget, "the unread response was reset before the deadline: %v after %v", result.error, took)
				if us_wait_failure(t, &app, .HTTP3) {
					testing.expectf(t, app.failure[.HTTP3] == .Deadline_Exceeded, "request_failure after the response-rate reset: %v", app.failure[.HTTP3])
				}
			} else {
				testing.expectf(t, result.error == .Deadline && took >= budget - 100 * time.Millisecond, "the opted-out response was held until the client's deadline: %v after %v", result.error, took)
			}
		}
		http3.pool_close(pool)
		free(pool)
		async.cert_pool_destroy(&roots)
		us_stop(t, &app)
	}
	us_end(t, &app)
}

h3r_silent_next :: proc(data: rawptr, destination: []u8) -> (int, http3.Upload_Status) {
	sent := cast(^bool)data

	if sent^ {
		return 0, .Pending
	}

	sent^ = true

	return copy(destination, "abc"), .Data
}

@(test)
server_h3_body_min_rate_opt_out :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	us_runtime(&r)
	app: US_App
	config := async.Server_Config {
		tls       = us_tls(&app),
		protocols = {.HTTP3},
		http3     = {body_rate_grace = time.Second},
	}
	if us_start(t, &app, &r, config) {
		roots: async.Cert_Pool
		if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		pool := new(http3.Pool)
		assert(http3.pool_init(pool, {max_lanes = 1}, context.allocator) == .None)
		budget := 8 * time.Second
		for target in ([]string{"/echo", "/echo?free"}) {
			sent := false
			upload := http3.Upload_Source {
				data           = &sent,
				next           = h3r_silent_next,
				content_length = -1,
			}
			began := time.now()
			result: http3.Client_Result
			http3.pool_exchange_request(
				&result,
				pool,
				{net.IP4_Loopback, app.quic_port},
				"synthetic.invalid",
				{method = "POST", target = target, authority = "synthetic.invalid", upload = &upload},
				roots.roots[:roots.count],
				time.time_add(began, budget),
			)
			took := time.since(began)
			log.infof("%s, silent after three octets: status %d, error %v, after %v", target, result.status, result.error, took)
			if target == "/echo" {
				testing.expectf(t, result.error == .Peer_Reset && took >= time.Second && took < budget, "the silent upload was reset before the deadline: %v after %v", result.error, took)
				if us_wait_failure(t, &app, .HTTP3) {
					testing.expectf(t, app.failure[.HTTP3] == .Deadline_Exceeded, "request_failure after the body-rate reset: %v", app.failure[.HTTP3])
				}
			} else {
				testing.expectf(t, result.error == .Deadline && took >= budget - 100 * time.Millisecond, "the opted-out upload was held until the client's deadline: %v after %v", result.error, took)
			}
		}
		http3.pool_close(pool)
		free(pool)
		async.cert_pool_destroy(&roots)
		us_stop(t, &app)
	}
	us_end(t, &app)
}
