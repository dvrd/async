package http3

import "core:fmt"
import "core:sync"
import "core:testing"
import "core:time"

// Scenario 3a: request field count and field octets at the configured bounds.
// At and under the bound the request is served; one over is answered 431 on
// its own stream and the connection serves the next request.
@(test)
e2e_request_field_limits_at_the_exact_boundaries :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	FIELDS :: 40
	OCTETS :: 2048
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {max_request_fields = FIELDS, max_request_field_bytes = OCTETS}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	names: [64][8]u8
	fields: [64]Field
	// The client sends four pseudo-header fields and content-length itself.
	OWN :: 5
	own_octets := len(":method") + len("GET") + len(":scheme") + len("https") + len(":authority") + len("synthetic.invalid") + len(":path") + len("/sum") + len("content-length") + len("0")

	for delta in ([?]int{-1, 0, 1}) {
		count := FIELDS - OWN + delta

		for &field, index in fields[:count] {
			field = {fmt.bprintf(names[index][:], "x-%d", index), "1", false}
		}

		before := f.calls
		e2e_exchange(f, pool, {method = "GET", target = "/sum", headers = fields[:count]}, result = result)
		want := 200 if delta <= 0 else 431
		testing.expectf(t, result.error == .None && result.status == want, "%d fields (limit %d): %v %q status %d, want %d", count + OWN, FIELDS, result.error, e2e_reason(result), result.status, want)
		testing.expectf(t, f.calls == before + (1 if delta <= 0 else 0), "%d fields: handler calls moved by %d", count + OWN, f.calls - before)
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
		testing.expectf(t, result.error == .None && result.status == 200 && result.body_len == 300 && result.handshakes == 1, "after %d fields: %v status %d body %d handshakes %d", count + OWN, result.error, result.status, result.body_len, result.handshakes)
	}

	value := make([]u8, OCTETS + 64)
	defer delete(value)

	for &v, index in value {
		v = u8('a' + index % 26)
	}

	for delta in ([?]int{-64, -1, 0, 1, 64}) {
		// One field makes up the difference, name included.
		size := OCTETS + delta - own_octets - len("x-pad")
		before := f.calls
		e2e_exchange(f, pool, {method = "GET", target = "/sum", headers = {{"x-pad", string(value[:size]), false}}}, result = result)
		want := 200 if delta <= 0 else 431
		testing.expectf(t, result.error == .None && result.status == want, "%d field octets (limit %d): %v %q status %d, want %d", OCTETS + delta, OCTETS, result.error, e2e_reason(result), result.status, want)
		testing.expectf(t, f.calls == before + (1 if delta <= 0 else 0), "%d field octets: handler calls moved by %d", OCTETS + delta, f.calls - before)
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
		testing.expectf(t, result.error == .None && result.status == 200 && result.body_len == 300 && result.handshakes == 1, "after %d octets: %v status %d body %d handshakes %d", OCTETS + delta, result.error, result.status, result.body_len, result.handshakes)
	}

	e2e_expect_idle(t, f, pool, "after request limits")
	testing.expect_value(t, f.listener.admitted, u64(1))
	testing.expectf(t, f.death_count == 0, "the server ended a connection: %v", f.deaths[:f.death_count])
}

// Scenario 3b: the default bounds (128 fields) cannot be reached by this
// client, which sends at most 60 fields of the caller: the largest request it
// accepts is served, and a larger one is refused before a connection is used.
@(test)
e2e_largest_request_the_client_accepts_is_served :: proc(t: ^testing.T) {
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
	names: [64][8]u8
	fields: [64]Field

	for &field, index in fields {
		field = {fmt.bprintf(names[index][:], "x-%d", index), "1", false}
	}

	for count in ([?]int{59, 60}) {
		e2e_exchange(f, pool, {method = "GET", target = "/sum", headers = fields[:count]}, result = result)
		testing.expectf(t, result.error == .None && result.status == 200, "%d caller fields: %v %q status %d", count, result.error, e2e_reason(result), result.status)
	}

	e2e_exchange(f, pool, {method = "GET", target = "/sum", headers = fields[:61]}, result = result)
	testing.expect_value(t, result.error, Client_Error.Invalid_Request)
	value := make([]u8, 7000)
	defer delete(value)

	for &v, index in value {
		v = u8('a' + index % 26)
	}

	// client_request_valid: method + target + authority + 64, and 32 per field, at most 6500.
	base := len("GET") + len("/sum") + len("synthetic.invalid") + 64 + len("cookie") + 32

	for delta in ([?]int{-1, 0, 1}) {
		size := 6500 - base + delta
		e2e_exchange(f, pool, {method = "GET", target = "/sum", headers = {{"cookie", string(value[:size]), false}}}, result = result)

		if delta <= 0 {
			testing.expectf(t, result.error == .None && result.status == 200, "single value of %d: %v %q status %d", size, result.error, e2e_reason(result), result.status)
		} else {
			testing.expectf(t, result.error == .Invalid_Request, "single value of %d: %v", size, result.error)
		}
	}

	e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
	testing.expect(t, result.error == .None && result.body_len == 300 && result.handshakes == 1)
	e2e_expect_idle(t, f, pool, "after large requests")
	testing.expect_value(t, f.calls, 5)
}

// Scenario 3c: responses at the client's bounds of 64 fields and 8192 octets.
// Over either, the exchange fails and the next one on the lane works.
@(test)
e2e_response_field_limits_fail_only_the_exchange :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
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
	target_buf: [64]u8
	after :: proc(t: ^testing.T, f: ^E2E, pool: ^Pool, result: ^Client_Result, what: string, count, size: int) {
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300/200/a"}, budget = 3 * time.Second, result = result)
		testing.expectf(t, result.error == .None && result.status == 200 && result.body_len == 300, "after %s %d x %d: %v %q status %d body %d", what, count, size, result.error, e2e_reason(result), result.status, result.body_len)
		testing.expectf(t, result.handshakes == 1, "after %s %d x %d: the lane was replaced (handshakes %d)", what, count, size, result.handshakes)
		// Five of the handler's and the date every final response carries.
		testing.expectf(t, result.header_count == 6, "after %s %d x %d: %d headers reported, want 6", what, count, size, result.header_count)
	}

	// Field count: 63 fields of the handler's beside :status is the most the
	// server sends; it adds date to them (RFC 9110 section 6.6.1) while the
	// section stays within 64 fields, so 63 go out without it.
	for count in ([?]int{1, 62, 63, 64}) {
		e2e_exchange(f, pool, {method = "GET", target = fmt.bprintf(target_buf[:], "/hdr/%d/4", count)}, budget = 3 * time.Second, result = result)

		if count <= 63 {
			testing.expectf(t, result.error == .None && result.status == 200 && result.header_count == min(count + 1, 63), "%d response fields: %v %q status %d count %d", count, result.error, e2e_reason(result), result.status, result.header_count)

			for index in 0 ..< result.header_count {
				field, _ := client_result_header(result, index)

				if field.name == "date" {
					continue
				}
				if !testing.expectf(t, field.name == "x-f" && field.value == "eeee", "%d response fields: field %d is %q=%q", count, index, field.name, field.value) {
					break
				}
			}
		} else {
			testing.expectf(t, result.error == .Peer_Reset, "%d response fields: %v %q status %d", count, result.error, e2e_reason(result), result.status)
		}

		after(t, f, pool, result, "fields", count, 4)
	}

	// Field octets, one field and several.
	last_ok, first_bad := 0, 0

	for size in ([?]int{4096, 6900, 6960, 6970, 6975, 6980, 6982, 6984, 6985, 6986, 6987, 6988, 6989, 6990, 6992, 6995, 7000, 8000, 8115, 8116, 8192, 9000}) {
		e2e_exchange(f, pool, {method = "GET", target = fmt.bprintf(target_buf[:], "/hdr/1/%d", size)}, budget = 3 * time.Second, result = result)

		if result.error == .None {
			value, found := e2e_header(result, "x-f")
			testing.expectf(t, found && len(value) == size, "response value of %d: reported %d", size, len(value))
			testing.expectf(t, string(result.body[:result.body_len]) == "hdr", "response value of %d: body %q", size, string(result.body[:result.body_len]))
			testing.expectf(t, first_bad == 0, "response value of %d accepted after %d was refused", size, first_bad)
			last_ok = size
		} else {
			testing.expectf(t, result.error == .Peer_Reset, "response value of %d: %v %q", size, result.error, e2e_reason(result))

			if first_bad == 0 {
				first_bad = size
				fmt.eprintfln("response value: largest accepted %d, first refused %d (%q)", last_ok, first_bad, e2e_reason(result))
			}
		}

		after(t, f, pool, result, "value", 1, size)
	}

	testing.expectf(t, last_ok + len("x-f") <= 8192, "a response of %d field octets was accepted", last_ok + 3)
	testing.expectf(t, first_bad > 0, "no response value was refused")

	for count in ([?]int{6, 7, 8, 9, 20}) {
		e2e_exchange(f, pool, {method = "GET", target = fmt.bprintf(target_buf[:], "/hdr/%d/1000", count)}, budget = 3 * time.Second, result = result)
		// The server encodes a section into 7000 octets (application.odin, live_prepare_response).
		fits := count * 1003 <= 6900

		if fits {
			testing.expectf(t, result.error == .None && result.header_count == count + 1, "%d x 1000 response octets: %v %q count %d", count, result.error, e2e_reason(result), result.header_count)
		} else {
			testing.expectf(t, result.error == .Peer_Reset, "%d x 1000 response octets: %v %q", count, result.error, e2e_reason(result))
		}

		after(t, f, pool, result, "fields", count, 1000)
	}

	e2e_expect_idle(t, f, pool, "after response limits")
	testing.expect_value(t, f.listener.admitted, u64(1))
	sync.lock(&f.lock)
	testing.expectf(t, f.death_count == 0, "the server ended a connection: %v", f.deaths[:f.death_count])
	sync.unlock(&f.lock)
}
