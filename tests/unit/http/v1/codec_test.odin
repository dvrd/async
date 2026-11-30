package v1

import http "shared:async/http"
import rt "base:runtime"
import "core:mem"
import "core:strings"
import "core:testing"

@(test)
request_corpus_preserves_framing_and_host_rules :: proc(t: ^testing.T) {
	for item in REQUESTS {
		storage: [http.MAX_HEADERS]http.Header
		_, status := request_head_decode(item.wire, storage[:])
		testing.expectf(t, int(status) == item.status, "%s: %v, want %v", item.name, status, item.status)
	}
}

@(test)
request_head_reports_version_expectation_and_length :: proc(t: ^testing.T) {
	storage: [http.MAX_HEADERS]http.Header
	head, status := request_head_decode("POST /a HTTP/1.1\r\nHost: a.example\r\nexpect: 100-Continue\r\n\r\n", storage[:])
	testing.expect(t, status == .None && head.expect_continue && head.version == HTTP_VERSION)

	head, status = request_head_decode("POST /a HTTP/1.0\r\nExpect: 100-continue\r\n\r\n", storage[:])
	testing.expect(t, status == .None && !head.expect_continue && head.version == HTTP_VERSION_1_0)
	testing.expect_value(t, len(head.headers), 1)

	wire := "\r\n\r\nGET /b?c HTTP/1.1\r\nHost: a.example\r\n\r\nrest"
	head, status = request_head_decode(wire, storage[:])
	testing.expect(t, status == .None && head.method == "GET" && head.path == "/b" && head.query == "c")
	testing.expect_value(t, request_leading_empty(wire), 4)
	testing.expect_value(t, request_head_length(wire), len(wire) - len("rest"))
	testing.expect_value(t, request_head_length("\r\n\r\nGET / HTTP/1.1\r\n"), -1)
	testing.expect_value(t, request_head_length("\r\n\r\n"), -1)
	testing.expect_value(t, request_head_length(""), -1)

	// Empty lines count toward the head limit.
	tail := "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"
	lead := http.MAX_HEADER_SIZE - len(tail) + 2
	lead += lead & 1
	padded := make([]u8, lead + len(tail))
	defer delete(padded)
	for i := 0; i < lead; i += 2 {
		padded[i], padded[i + 1] = 13, 10
	}
	copy(padded[lead:], tail)
	testing.expect_value(t, request_head_length(string(padded)), len(padded))
	_, status = request_head_decode(string(padded), storage[:])
	testing.expect_value(t, status, http.HTTP_Status.Request_Header_Fields_Too_Large)
	testing.expect_value(t, RESPONSE_CONTINUE, "HTTP/1.1 100 Continue\r\n\r\n")
}

@(test)
native_methods_encode_with_explicit_body_policy :: proc(t: ^testing.T) {
	for method in ([]http.Method{.GET, .POST, .PATCH, .HEAD, .PUT, .DELETE, .OPTIONS}) {
		request := http.Request {
			method = method,
			url    = "https://example.com/resource",
		}

		storage: [http.MAX_HEADER_SIZE]u8
		count, err := request_encode(storage[:], request)
		testing.expectf(t, err.kind == .None, "%v: %v", method, err)
		wire := string(storage[:count])
		testing.expect(
			t,
			strings.has_prefix(wire, http.method_text(method)) &&
			strings.has_prefix(wire[len(http.method_text(method)):], " /resource HTTP/1.1\r\n"),
		)
		testing.expect_value(t, strings.contains(wire, "Content-Length: 0\r\n"), http.request_body_allowed(method))
		request.body = []u8{1, 2, 3}
		_, err = request_encode(storage[:], request)
		testing.expect_value(t, err.kind, http.request_body_allowed(method) ? .None : .Invalid_Method)
	}

	request := http.Request {
		method = cast(http.Method)999,
		url    = "https://example.com/",
	}

	storage: [http.MAX_HEADER_SIZE]u8
	_, err := request_encode(storage[:], request)
	testing.expect_value(t, err.kind, .Invalid_Method)
}

@(test)
head_and_status_rules_override_content_length_framing :: proc(t: ^testing.T) {
	head, _, err := response_header_decode(
		transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n"),
	)
	testing.expect_value(t, err.kind, .None)
	testing.expect_value(t, head.framing, .Length)
	response_apply_method(&head, .HEAD)
	testing.expect_value(t, head.framing, .None)
	testing.expect_value(t, head.content_length, u64(999999999999))

	for wire in ([]string {
			"HTTP/1.1 103 Early Hints\r\n\r\n",
			"HTTP/1.1 204 No Content\r\n\r\n",
			"HTTP/1.1 304 Not Modified\r\nContent-Length: 100\r\n\r\n",
		}) {
		parsed, _, e := response_header_decode(transmute([]u8)wire)
		testing.expect_value(t, e.kind, .None)
		testing.expect_value(t, parsed.framing, .None)
	}
}

@(test)
response_framing_rejects_ambiguity_and_preserves_partial_input :: proc(t: ^testing.T) {
	for sample in ([]struct {
			wire: string,
			kind: http.Error_Kind,
		} {
			{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n", .Conflicting_Framing},
			{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", .Conflicting_Framing},
			{"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", .Unsupported_Transfer_Encoding},
			{"HTTP/1.1 200 OK\r\n folded\r\n\r\n", .Invalid_Header},
			{"HTTP/1.1 200 OK\r\n", .Header_Incomplete},
		}) {
		_, _, e := response_header_decode(transmute([]u8)sample.wire)
		testing.expect_value(t, e.kind, sample.kind)
	}

	wire := "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"
	_, consumed, e := response_header_decode(transmute([]u8)wire)
	testing.expect_value(t, e.kind, .None)
	testing.expect_value(t, wire[consumed:], "body")
}

@(test)
chunk_extensions_remain_strict :: proc(t: ^testing.T) {
	for valid in ([]string{"0", "ff", "a;name=value", "A;name=\"quoted value\""}) {
		_, e := chunk_size_decode(valid)
		testing.expect_value(t, e.kind, .None)
	}

	for invalid in ([]string{"", "-1", "10000000000000000", "a;", "a;bad=\"unterminated", "a;name=bad value"}) {
		_, e := chunk_size_decode(invalid)
		testing.expect_value(t, e.kind, .Invalid_Chunk)
	}
}

@(test)
request_corpus_replays_under_allocator_lifecycle :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	previous := context
	context.allocator = mem.tracking_allocator(&track)
	context.temp_allocator = context.allocator
	defer context = previous

	for pass in 0 ..< 2 {
		for item in REQUESTS {
			storage: [http.MAX_HEADERS]http.Header
			_, status := request_head_decode(item.wire, storage[:])
			testing.expectf(
				t,
				int(status) == item.status,
				"replay %d %s: %v, want %v",
				pass,
				item.name,
				status,
				item.status,
			)
		}
	}

	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)

	oom: H1_Release_OOM
	context.allocator = mem.Allocator {
		procedure = h1_release_oom,
		data      = &oom,
	}

	context.temp_allocator = context.allocator

	for item in REQUESTS {
		storage: [http.MAX_HEADERS]http.Header
		_, status := request_head_decode(item.wire, storage[:])
		testing.expectf(t, int(status) == item.status, "oom %s: %v, want %v", item.name, status, item.status)
	}

	testing.expect_value(t, oom.calls, 0)
}

// RFC 9112 section 3.2: the absolute-form's authority replaces Host, and the
// asterisk-form of OPTIONS names no resource.
@(test)
request_target_forms :: proc(t: ^testing.T) {
	storage: [8]http.Header
	head, status := request_head_decode("GET http://a.example:8080/x/y?q=1 HTTP/1.1\r\nHost: b.example\r\n\r\n", storage[:])
	testing.expect_value(t, status, http.HTTP_Status.None)
	testing.expect(t, head.path == "/x/y" && head.query == "q=1" && head.authority == "a.example:8080")
	head, status = request_head_decode("GET http://a.example?q=1 HTTP/1.1\r\nHost: a.example\r\n\r\n", storage[:])
	testing.expect(t, status == .None && head.path == "/" && head.query == "q=1" && head.authority == "a.example")
	head, status = request_head_decode("GET http://a.example HTTP/1.0\r\n\r\n", storage[:])
	testing.expect(t, status == .None && head.path == "/" && head.query == "" && head.authority == "a.example")
	head, status = request_head_decode("OPTIONS * HTTP/1.1\r\nHost: a.example\r\n\r\n", storage[:])
	testing.expect(t, status == .None && head.path == "*" && head.query == "" && head.authority == "a.example")
	head, status = request_head_decode("GET /x HTTP/1.1\r\nhost: a.example\r\n\r\n", storage[:])
	testing.expect(t, status == .None && head.path == "/x" && head.authority == "a.example")
	head, status = request_head_decode("GET /x HTTP/1.0\r\n\r\n", storage[:])
	testing.expect(t, status == .None && head.authority == "")
}
