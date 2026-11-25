package http3

import "core:fmt"
import "core:testing"
import "core:time"

E2E_SIZES :: [?]int{0, 1, 255, 256, 257, 1023, 1024, 1025, 8191, 8192, 8193, 65535, 65536, 65537, 300000}

// Scenario 1a: several hundred requests on one pooled connection, more than
// any stream table and more than the initial MAX_STREAMS, with mixed methods
// and request body sizes.
@(test)
e2e_many_sequential_requests_share_one_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {max_request_body = 128 * 1024}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	upload := make([]u8, 70000)
	defer delete(upload)
	e2e_fill(upload, 0, 9)
	methods := [?]string{"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"}
	sizes := [?]int{0, 1, 100, 1024, 5000, 0, 16384, 3, 65536}
	handshakes := 0

	for index in 0 ..< 400 {
		method := methods[index % len(methods)]
		size := sizes[index % len(sizes)]

		if method == "GET" || method == "HEAD" || method == "OPTIONS" || method == "DELETE" {
			size = 0
		}

		e2e_exchange(f, pool, {method = method, target = "/echo", body = upload[:size]}, result = result)

		if !testing.expectf(
			t,
			result.error == .None && result.status == 200,
			"request %d %s %d: %v %q status %d",
			index,
			method,
			size,
			result.error,
			e2e_reason(result),
			result.status,
		) {
			break
		}

		want_len := size

		if method == "HEAD" {
			want_len = 0
		}

		ok := testing.expectf(t, result.body_len == want_len, "request %d %s: body %d want %d", index, method, result.body_len, want_len)
		ok &= testing.expectf(t, string(result.body[:result.body_len]) == string(upload[:want_len]), "request %d: body differs", index)
		seen, _ := e2e_header(result, "x-method")
		ok &= testing.expectf(t, seen == method, "request %d: x-method %q want %q", index, seen, method)
		length, _ := e2e_header(result, "x-len")
		buf: [24]u8
		ok &= testing.expectf(t, length == fmt.bprintf(buf[:], "%d", size), "request %d: x-len %q want %d", index, length, size)
		ok &= testing.expectf(t, result.requests == index + 1, "request %d: lane count %d", index, result.requests)
		handshakes = max(handshakes, result.handshakes)

		if !ok {
			break
		}
	}

	testing.expect_value(t, handshakes, 1)
	testing.expect_value(t, f.listener.admitted, u64(1))
	e2e_expect_idle(t, f, pool, "after 400 requests")
	testing.expect_value(t, f.calls, 400)
	testing.expect_value(t, f.releases, 400)
}

e2e_response_case :: proc(
	t: ^testing.T,
	f: ^E2E,
	pool: ^Pool,
	result: ^Client_Result,
	op: string,
	size, status: int,
	flags: string,
	method: string = "GET",
) -> bool {
	target_buf: [96]u8
	target := fmt.bprintf(target_buf[:], "/%s/%d/%d/%s", op, size, status, flags)
	sink_state := e2e_sink()
	sink := Body_Sink {
		data  = &sink_state,
		write = e2e_sink_write,
	}

	e2e_exchange(f, pool, {method = method, target = target, body_sink = &sink, max_response_bytes = 1 << 20}, result = result)
	bodiless := method == "HEAD" || status == 204 || status == 304
	want := size

	if bodiless {
		want = 0
	}

	ok := testing.expectf(t, result.error == .None, "%s %s: error %v %q", method, target, result.error, e2e_reason(result))

	if !ok {
		return false
	}

	ok &= testing.expectf(t, result.status == status, "%s %s: status %d", method, target, result.status)
	ok &= testing.expectf(t, sink_state.bytes == want, "%s %s: %d body bytes, want %d", method, target, sink_state.bytes, want)
	ok &= testing.expectf(t, int(result.received_bytes) == want, "%s %s: received_bytes %d, want %d", method, target, result.received_bytes, want)
	ok &= testing.expectf(t, sink_state.bad_at < 0, "%s %s: body corrupt at %d", method, target, sink_state.bad_at)
	ok &= testing.expectf(t, sink_state.finals == 1, "%s %s: sink finals %d", method, target, sink_state.finals)
	ok &= testing.expectf(t, result.body_len == 0, "%s %s: inline body %d with a sink", method, target, result.body_len)
	seen, _ := e2e_header(result, "x-method")
	ok &= testing.expectf(t, seen == method, "%s %s: x-method %q", method, target, seen)
	length, have_length := e2e_header(result, "content-length")
	buf: [24]u8

	if op == "fix" {
		ok &= testing.expectf(t, have_length && length == fmt.bprintf(buf[:], "%d", size), "%s %s: content-length %q", method, target, length)
	} else {
		ok &= testing.expectf(t, !have_length, "%s %s: unexpected content-length %q", method, target, length)
	}

	trailers := false

	for c in flags {
		trailers |= c == 't'
	}

	if trailers {
		ok &= testing.expectf(t, result.trailer_count == 2, "%s %s: %d trailers", method, target, result.trailer_count)

		if result.trailer_count == 2 {
			o := result.trailer_offsets[0]
			name := string(result.trailer_storage[o.name:o.name + o.length_name])
			value := string(result.trailer_storage[o.value:o.value + o.length_value])
			ok &= testing.expectf(t, name == "x-trailer" && value == "after-body", "%s %s: trailer %q=%q", method, target, name, value)
		}
	} else {
		ok &= testing.expectf(t, result.trailer_count == 0, "%s %s: stale trailers %d", method, target, result.trailer_count)
	}

	alt := false

	for c in flags {
		alt |= c == 'a'
	}

	if alt {
		ok &= testing.expectf(t, result.altsvc_len > 0, "%s %s: alt-svc missing", method, target)
	} else {
		ok &= testing.expectf(t, result.altsvc_len == 0, "%s %s: stale alt-svc %q", method, target, string(result.altsvc[:result.altsvc_len]))
	}

	return ok
}

// Scenario 1b: response bodies at every buffer boundary, fixed and produced,
// with and without trailers, all on one connection.
@(test)
e2e_response_sizes_fixed_and_streamed_with_and_without_trailers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	count := 0
	handshakes := 0
	failed := 0

	for _ in 0 ..< 2 {
		for size in E2E_SIZES {
			for op in ([?]string{"fix", "str"}) {
				for flags in ([?]string{"-", "t", "a", "ta"}) {
					if !e2e_response_case(t, f, pool, result, op, size, 200, flags) {
						failed += 1
					}

					count += 1
					handshakes = max(handshakes, result.handshakes)

					if failed > 5 {
						return
					}
				}
			}
		}
	}

	testing.expect_value(t, handshakes, 1)
	testing.expect_value(t, f.listener.admitted, u64(1))
	e2e_expect_idle(t, f, pool, "after sized responses")
	testing.expect_value(t, f.calls, count)
	testing.expect_value(t, f.releases, count)
}

// Scenario 1c: HEAD, 204 and 304 handlers that supply a body anyway.
@(test)
e2e_bodiless_responses_drop_a_body_the_handler_supplied :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	handshakes := 0
	count := 0

	for size in ([?]int{0, 1, 1024, 1025, 8193, 70000}) {
		for op in ([?]string{"fix", "str"}) {
			for flags in ([?]string{"-", "t"}) {
				e2e_response_case(t, f, pool, result, op, size, 200, flags, "HEAD")
				handshakes = max(handshakes, result.handshakes)
				e2e_response_case(t, f, pool, result, op, size, 204, flags)
				handshakes = max(handshakes, result.handshakes)
				e2e_response_case(t, f, pool, result, op, size, 304, flags)
				handshakes = max(handshakes, result.handshakes)
				// The lane must still frame the next ordinary response correctly.
				e2e_response_case(t, f, pool, result, "fix", 300, 200, "-")
				handshakes = max(handshakes, result.handshakes)
				count += 4
			}
		}
	}

	testing.expect_value(t, handshakes, 1)
	e2e_expect_idle(t, f, pool, "after bodiless responses")
	testing.expect_value(t, f.calls, count)
	testing.expect_value(t, f.releases, count)
	// Each produced response had its producer dropped exactly once.
	testing.expect_value(t, f.drops, count / 4 * 3 / 2)
}
