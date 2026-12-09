package v1

import http "shared:async/http"
import rt "base:runtime"
import "core:mem"
import "core:strings"
import "core:testing"
import "core:bytes"
import "core:strconv"
import "core:fmt"
import "core:os"

@(test)
request_corpus_preserves_framing_and_host_rules :: proc(t: ^testing.T) {
	for item in REQUESTS {
		storage: [http.MAX_HEADERS]http.Header
		_, status := request_head_decode(item.wire, storage[:])
		testing.expectf(t, int(status) == item.status, "%s: %v, want %v", item.name, status, item.status)
	}
}

// RFC 9112 section 6.3 item 4: a request whose final transfer coding is not
// chunked is a 400, and the connection closes; a list that ends in chunked
// after codings the server does not implement is a 501 (section 6.1).
@(test)
request_transfer_coding_must_end_in_chunked :: proc(t: ^testing.T) {
	for sample in ([]struct {
			coding:  string,
			status:  http.HTTP_Status,
			chunked: bool,
		} {
			{"chunked", .None, true},
			{"Chunked", .None, true},
			{"\tchunked", .None, true},
			{"chunked ", .None, true},
			{"gzip, chunked", .Not_Implemented, false},
			{"gzip,chunked", .Not_Implemented, false},
			{"chunked, gzip", .Bad_Request, false},
			{"gzip", .Bad_Request, false},
			{"identity", .Bad_Request, false},
			{"xchunked", .Bad_Request, false},
			{"chunked;x=1", .Bad_Request, false},
			{"", .Bad_Request, false},
			{",", .Bad_Request, false},
			{"chunked, chunked", .Bad_Request, false},
			{"chunked, gzip, chunked", .Bad_Request, false},
			// Codings compare under ASCII case folding only: U+212A KELVIN
			// SIGN folds to 'k' in Unicode, and a front proxy that compares
			// ASCII-only would frame this request differently.
			{"chun\u212Aed", .Bad_Request, false},
			{"gzip, chun\u212Aed", .Bad_Request, false},
			// U+00A0 is not OWS: the value is not "chunked" after trimming.
			{"chunked\u00A0", .Bad_Request, false},
		}) {
		wire := strings.concatenate(
			{"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: ", sample.coding, "\r\n\r\n"},
			context.temp_allocator,
		)
		storage: [http.MAX_HEADERS]http.Header
		head, status := request_head_decode_framed(wire, storage[:])
		testing.expectf(t, status == sample.status, "%q: %v, want %v", sample.coding, status, sample.status)
		testing.expectf(t, head.chunked == sample.chunked, "%q: chunked %v", sample.coding, head.chunked)

		// A decoder that frames no chunked body still answers 400 first.
		_, status = request_head_decode(wire, storage[:])
		want := sample.status == .Bad_Request ? http.HTTP_Status.Bad_Request : .Not_Implemented
		testing.expectf(t, status == want, "%q unframed: %v, want %v", sample.coding, status, want)
	}
	free_all(context.temp_allocator)
}

// A bare LF ends no line (RFC 9112 section 2.2 lets a recipient reject it):
// request_head_length ends a request head at the first one, so a server answers
// 400 at once instead of waiting for a blank line, and a response head fails
// as soon as one arrives, before or after its blank line would come.
@(test)
heads_reject_a_bare_lf_at_once :: proc(t: ^testing.T) {
	testing.expect_value(t, bare_lf_index(""), -1)
	testing.expect_value(t, bare_lf_index("a\r\nb\r\n"), -1)
	testing.expect_value(t, bare_lf_index("\n"), 0)
	testing.expect_value(t, bare_lf_index("a\r\nb\nc"), 4)
	testing.expect_value(t, bare_lf_index("\r\r\n\n"), 3)

	for sample in ([]struct {
			wire:   string,
			length: int,
			served: bool,
		} {
			{"GET / HTTP/1.1\nHost: a", len("GET / HTTP/1.1\n"), false},
			{"GET / HTTP/1.1\r\nHost: a\n", len("GET / HTTP/1.1\r\nHost: a\n"), false},
			{"\nGET", 1, false},
			{"\r\n\n", 3, false},
			{"GET / HTTP/1.1\r\nHost: a\r\nX: b\nc\r\n\r\n", len("GET / HTTP/1.1\r\nHost: a\r\nX: b\n"), false},
			// The body that follows a head is not part of it.
			{"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\n\n\n", len("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\n"), true},
			{"GET / HTTP/1.1\r\nHost: a\r\n", -1, false},
		}) {
		length := request_head_length(sample.wire)
		testing.expectf(t, length == sample.length, "%q: %d, want %d", sample.wire, length, sample.length)
		if length < 0 {
			continue
		}
		storage: [http.MAX_HEADERS]http.Header
		_, status := request_head_decode(sample.wire[:length], storage[:])
		want := http.HTTP_Status.None if sample.served else .Bad_Request
		testing.expectf(t, status == want, "%q: %v, want %v", sample.wire, status, want)
	}

	for sample in ([]struct {
			wire: string,
			kind: http.HTTP_Error,
		} {
			{"HTTP/1.1 200 OK\n", .Invalid_Status},
			{"HTTP/1.1 200 OK\nContent-Length: 0\n\n", .Invalid_Status},
			{"HTTP/1.1 200 OK\r\nContent-Length: 0\n", .Invalid_Header},
			{"HTTP/1.1 200 OK\r\nContent-Length: 0\n\r\n", .Invalid_Header},
			{"HTTP/1.1 200 OK\r\nX: a\nb\r\n\r\n", .Invalid_Header},
			{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\n", .Invalid_Header},
			{"\nHTTP/1.1 200 OK\r\n\r\n", .Invalid_Status},
			{"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\n\n", nil},
		}) {
		_, _, e := response_header_decode(transmute([]u8)sample.wire)
		testing.expectf(t, e == sample.kind, "%q: %v, want %v", sample.wire, e, sample.kind)
	}
}

// request_head_scan finds the end of a head in one pass over its line ends:
// on every string of CR, LF and one other octet up to eight long, it ends
// where the blank line after the empty lines that lead ends, or at the first
// bare LF, as a search for CRLFCRLF past the leading empty lines and
// bare_lf_index over what it found do.
@(test)
request_head_scan_matches_the_searches :: proc(t: ^testing.T) {
	alphabet := "\r\na"
	wire: [8]u8

	for size in 0 ..= len(wire) {
		combinations := 1
		for _ in 0 ..< size {
			combinations *= len(alphabet)
		}

		for n in 0 ..< combinations {
			rest := n
			for i in 0 ..< size {
				wire[i] = alphabet[rest % len(alphabet)]
				rest /= len(alphabet)
			}

			raw := string(wire[:size])
			skipped := request_leading_empty(raw)
			end := strings.index(raw[skipped:], HTTP_HEADERS_END)
			want := -1 if end < 0 else skipped + end + len(HTTP_HEADERS_END)
			bare := bare_lf_index(raw if want < 0 else raw[:want])
			if bare >= 0 {
				want = bare + 1
			}

			length, ended_bare := request_head_scan(raw)
			testing.expectf(t, length == want, "%q: %d, want %d", raw, length, want)
			testing.expectf(t, ended_bare == (bare >= 0), "%q: bare %v", raw, ended_bare)
		}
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
	lead := http.MAX_RECEIVED_HEADER_SIZE - len(tail) + 2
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
		testing.expectf(t, err == nil, "%v: %v", method, err)
		wire := string(storage[:count])
		testing.expect(
			t,
			strings.has_prefix(wire, http.method_text(method)) &&
			strings.has_prefix(wire[len(http.method_text(method)):], " /resource HTTP/1.1\r\n"),
		)
		testing.expect_value(t, strings.contains(wire, "Content-Length: 0\r\n"), http.request_body_allowed(method))
		request.body = []u8{1, 2, 3}
		_, err = request_encode(storage[:], request)
		testing.expect_value(t, err, http.request_body_allowed(method) ? http.HTTP_Error.None : .Invalid_Method)
	}

	request := http.Request {
		method = cast(http.Method)999,
		url    = "https://example.com/",
	}

	storage: [http.MAX_HEADER_SIZE]u8
	_, err := request_encode(storage[:], request)
	testing.expect_value(t, err, .Invalid_Method)
}

@(test)
head_and_status_rules_override_content_length_framing :: proc(t: ^testing.T) {
	head, _, err := response_header_decode(
		transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n"),
	)
	testing.expect_value(t, err, nil)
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
		testing.expect_value(t, e, nil)
		testing.expect_value(t, parsed.framing, .None)
	}
}

// A reason phrase may carry HTAB and obs-text (RFC 9112 section 4), and a
// field section holds at most http.MAX_HEADERS lines.
@(test)
response_reason_phrase_and_field_count :: proc(t: ^testing.T) {
	head, _, e := response_header_decode(transmute([]u8)string("HTTP/1.1 200 \tA \x80\xff\r\n\r\n"))
	testing.expect_value(t, e, nil)
	testing.expect_value(t, head.status, 200)

	for count in ([]int{http.MAX_HEADERS, http.MAX_HEADERS + 1}) {
		builder := strings.builder_make(context.temp_allocator)
		strings.write_string(&builder, "HTTP/1.1 204 No Content\r\n")
		for _ in 0 ..< count {
			strings.write_string(&builder, "X: v\r\n")
		}
		strings.write_string(&builder, "\r\n")
		wire := strings.to_string(builder)
		head, _, e = response_header_decode(transmute([]u8)wire)
		if count <= http.MAX_HEADERS {
			testing.expectf(t, e == nil && head.header_count == count, "%d fields: %v", count, e)
		} else {
			testing.expect_value(t, e, http.Error(.Header_Limit))
		}
	}
	free_all(context.temp_allocator)
}

// The request encoder refuses a field name that is no token (RFC 9110
// section 5.1), and writes a value that is empty, has inner SP and HTAB, or
// obs-text, as given (section 5.5). An IPv6 literal URL gives a bracketed
// Host (RFC 9112 section 3.2, RFC 3986 section 3.2.2).
@(test)
request_encoder_field_names_values_and_ipv6_host :: proc(t: ^testing.T) {
	storage: [512]u8
	for name in ([]string{"X\r\nY", "X\x00", "X Y", "X\"Y", "", "X:"}) {
		_, refused := request_encode(storage[:], {method = .GET, url = "http://example.test/", headers = {{name, "v"}}})
		testing.expectf(t, refused == http.HTTP_Error.Invalid_Header, "%q: %v", name, refused)
	}
	for value in ([]string{"", "a b\tc", "caf\xe9\x80"}) {
		n, error := request_encode(storage[:], {method = .GET, url = "http://example.test/", headers = {{"X-A", value}}})
		testing.expectf(t, error == nil, "%q: %v", value, error)
		line := strings.concatenate({"\r\nX-A: ", value, "\r\n"}, context.temp_allocator)
		testing.expectf(t, strings.contains(string(storage[:n]), line), "%q: %q", value, string(storage[:n]))
	}
	n, error := request_encode(storage[:], {method = .GET, url = "http://[::1]:8080/x"})
	testing.expect_value(t, error, nil)
	testing.expectf(t, strings.contains(string(storage[:n]), "\r\nHost: [::1]:8080\r\n"), "%q", string(storage[:n]))
	free_all(context.temp_allocator)
}

// RFC 9112 section 5.2: a user agent MUST replace each obs-fold in a response
// with SP before it reads the value. The decoder does so in its own buffer;
// a server's request decoder still refuses obs-fold.
@(test)
response_obs_fold_is_unfolded :: proc(t: ^testing.T) {
	Case :: struct {
		wire, name, value: string,
		length:            u64,
	}
	for sample in ([]Case {
			{"HTTP/1.1 200 OK\r\nX: a\r\n b\r\nY: c\r\n\r\n", "X", "a   b", 0},
			{"HTTP/1.1 200 OK\r\nX: a\r\n\t\tb\r\n c\r\n\r\n", "X", "a  \t\tb   c", 0},
			{"HTTP/1.1 200 OK\r\nX:\r\n a\r\n\r\n", "X", "a", 0},
			{"HTTP/1.1 200 OK\r\nContent-Length:\r\n 5\r\n\r\nhello", "Content-Length", "5", 5},
		}) {
		wire := make([]u8, len(sample.wire), context.temp_allocator)
		copy(wire, sample.wire)
		head, consumed, e := response_header_decode(wire)
		testing.expectf(t, e == nil, "%q: %v", sample.wire, e)
		testing.expectf(t, head.header_count >= 1 && head.headers[0].name == sample.name, "%q: %v", sample.wire, head.headers[0])
		testing.expectf(t, head.headers[0].value == sample.value, "%q: value %q", sample.wire, head.headers[0].value)
		testing.expectf(t, head.content_length == sample.length, "%q: length %d", sample.wire, head.content_length)
		testing.expectf(t, consumed == len(sample.wire) - int(sample.length), "%q: consumed %d", sample.wire, consumed)
	}
	free_all(context.temp_allocator)

	// The server still refuses an obs-fold in a request (RFC 9112 section 5.2).
	storage: [http.MAX_HEADERS]http.Header
	_, status := request_head_decode("GET / HTTP/1.1\r\nHost: a\r\nX: a\r\n b\r\n\r\n", storage[:])
	testing.expect_value(t, status, http.HTTP_Status.Bad_Request)
}

@(test)
response_framing_rejects_ambiguity_and_preserves_partial_input :: proc(t: ^testing.T) {
	for sample in ([]struct {
			wire: string,
			kind: http.HTTP_Error,
		} {
			{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n", .Conflicting_Framing},
			{"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", .Unsupported_Transfer_Encoding},
			// Field lines of one name combine into one list (RFC 9112
			// section 6.1); two Transfer-Encoding lines are refused.
			{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n", .Conflicting_Framing},
			// reason-phrase is HTAB, SP, VCHAR and obs-text (RFC 9112 section 4).
			{"HTTP/1.1 200 A\x01\r\n\r\n", .Invalid_Status},
			{"HTTP/1.1 200 A\x7f\r\n\r\n", .Invalid_Status},
			// ASCII case folding only (U+212A KELVIN SIGN is not 'k').
			{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chun\u212Aed\r\n\r\n", .Unsupported_Transfer_Encoding},
			// Whitespace right after the status line folds into no field.
			{"HTTP/1.1 200 OK\r\n folded\r\n\r\n", .Invalid_Header},
			{"HTTP/1.1 200 OK\r\n\tX: a\r\n\r\n", .Invalid_Header},
			{"HTTP/1.1 200 OK\r\n", .Header_Incomplete},
			// Content-Length is one decimal number: a list fails even when its
			// members agree (RFC 9112 section 6.3 item 5 allows the stricter rule).
			{"HTTP/1.1 200 OK\r\nContent-Length: 1, 1\r\n\r\n", .Invalid_Content_Length},
			{"HTTP/1.1 200 OK\r\nContent-Length: 1,1\r\n\r\n", .Invalid_Content_Length},
			{"HTTP/1.1 200 OK\r\nContent-Length: 1, 2\r\n\r\n", .Invalid_Content_Length},
		}) {
		_, _, e := response_header_decode(transmute([]u8)sample.wire)
		testing.expect_value(t, e, sample.kind)
	}

	wire := "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"
	_, consumed, e := response_header_decode(transmute([]u8)wire)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, wire[consumed:], "body")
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

// What the request corpus accepts reaches the caller as written: the method
// keeps its case (RFC 9110 section 9.1, methods are case-sensitive), a value
// loses only its surrounding OWS (RFC 9112 section 5.1) and keeps obs-text,
// and a Content-Length with leading zeros or trailing OWS reads as its number.
@(test)
request_fields_and_method_reach_the_caller_verbatim :: proc(t: ^testing.T) {
	storage: [8]http.Header
	for method in ([]string{"get", "PURGE", "PROPFIND", "Get"}) {
		wire := strings.concatenate({method, " /x HTTP/1.1\r\nHost: a.example\r\n\r\n"}, context.temp_allocator)
		head, status := request_head_decode(wire, storage[:])
		testing.expect_value(t, status, http.HTTP_Status.None)
		testing.expect_value(t, head.method, method)
	}

	head, status := request_head_decode(
		"GET / HTTP/1.1\r\nHost: a.example\r\nX-A: \t a b\tc \t\r\nX-B: caf\xe9\x80\xff\r\nX-C:\r\n\r\n",
		storage[:],
	)
	testing.expect_value(t, status, http.HTTP_Status.None)
	testing.expect_value(t, len(head.headers), 4)
	testing.expect_value(t, head.headers[1].value, "a b\tc")
	testing.expect_value(t, head.headers[2].value, "caf\xe9\x80\xff")
	testing.expect_value(t, head.headers[3].value, "")

	for sample in ([]struct {
			value:  string,
			length: int,
		}{{"6 ", 6}, {"007", 7}, {"\t0", 0}, {"00000000000000000000000000000001", 1}}) {
		wire := strings.concatenate(
			{"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: ", sample.value, "\r\n\r\n"},
			context.temp_allocator,
		)
		head, status = request_head_decode(wire, storage[:])
		testing.expectf(t, status == .None, "%q: %v", sample.value, status)
		testing.expectf(
			t,
			head.has_content_length && head.content_length == sample.length,
			"%q: %d",
			sample.value,
			head.content_length,
		)
	}
	free_all(context.temp_allocator)
}

// The response decoder applies the request's field-line and Content-Length
// rules (RFC 9112 sections 5 and 6.3, RFC 9110 section 8.6).
@(test)
response_fields_refuse_malformed_lines_and_lengths :: proc(t: ^testing.T) {
	for sample in ([]struct {
			fields: string,
			kind:   http.HTTP_Error,
		} {
			{"Foo\t: bar\r\n", .Invalid_Header},
			{"Fo o: bar\r\n", .Invalid_Header},
			{"Fo\"o: bar\r\n", .Invalid_Header},
			{"Fo\x00o: bar\r\n", .Invalid_Header},
			{"Fo\x80o: bar\r\n", .Invalid_Header},
			{": bar\r\n", .Invalid_Header},
			{"Foo bar\r\n", .Invalid_Header},
			{"X: a\x00b\r\n", .Invalid_Header},
			{"X: a\rb\r\n", .Invalid_Header},
			{"X: a\x7fb\r\n", .Invalid_Header},
			{"Content-Length: +1\r\n", .Invalid_Content_Length},
			{"Content-Length: 0x1\r\n", .Invalid_Content_Length},
			{"Content-Length: 1 2\r\n", .Invalid_Content_Length},
			{"Content-Length: 1.0\r\n", .Invalid_Content_Length},
			{"Content-Length: abc\r\n", .Invalid_Content_Length},
			{"Content-Length: -1\r\n", .Invalid_Content_Length},
			{"Content-Length:\r\n", .Invalid_Content_Length},
			{"Content-Length: 18446744073709551616\r\n", .Invalid_Content_Length},
		}) {
		wire := strings.concatenate({"HTTP/1.1 200 OK\r\n", sample.fields, "\r\n"}, context.temp_allocator)
		_, _, e := response_header_decode(transmute([]u8)wire)
		testing.expectf(t, e == sample.kind, "%q: %v, want %v", sample.fields, e, sample.kind)
	}

	for sample in ([]struct {
			fields: string,
			length: u64,
		}{{"Content-Length: 6 \r\n", 6}, {"Content-Length: 007\r\n", 7}, {"X: caf\xe9 a\tb\r\n", 0}}) {
		wire := strings.concatenate({"HTTP/1.1 200 OK\r\n", sample.fields, "\r\n"}, context.temp_allocator)
		head, _, e := response_header_decode(transmute([]u8)wire)
		testing.expectf(t, e == nil, "%q: %v", sample.fields, e)
		testing.expectf(t, head.content_length == sample.length, "%q: %d", sample.fields, head.content_length)
	}
	free_all(context.temp_allocator)
}

// A response with Transfer-Encoding: chunked and Content-Length is read as
// chunked, its Content-Length dropped (RFC 9112 section 6.3 item 3).
@(test)
response_transfer_encoding_overrides_length :: proc(t: ^testing.T) {
	for wire in ([]string {
			"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX: a\r\nTransfer-Encoding: chunked\r\n\r\n",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX: a\r\nContent-Length: 99\r\n\r\n",
		}) {
		head, consumed, error := response_header_decode(transmute([]u8)wire)
		testing.expectf(t, error == nil && consumed == len(wire), "%q: %v", wire, error)
		testing.expect(t, head.framing == .Chunked && head.content_length == 0)
		testing.expect(t, head.length_overridden, "the connection must close after it")
		testing.expect_value(t, head.header_count, 2)
		for field in head.headers[:head.header_count] {
			testing.expect(t, field.name != "Content-Length")
		}
	}

	wire := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	head, _, error := response_header_decode(transmute([]u8)wire)
	testing.expect_value(t, error, nil)
	testing.expect(t, !head.length_overridden, "chunked alone keeps its connection")
}

// Transfer-Encoding is a list (RFC 9110 section 5.6.1): empty elements are
// skipped, as the server does for a request, and chunked must be the only
// coding.
@(test)
response_transfer_encoding_is_read_as_a_list :: proc(t: ^testing.T) {
	for wire in ([]string {
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,\r\n\r\n",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: , chunked\r\n\r\n",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: ,\tChunked ,,\r\n\r\n",
		}) {
		head, consumed, error := response_header_decode(transmute([]u8)wire)
		testing.expectf(t, error == nil && consumed == len(wire), "%q: %v", wire, error)
		testing.expect_value(t, head.framing, Framing.Chunked)
	}

	for wire in ([]string {
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: ,\r\n\r\n",
		}) {
		_, _, error := response_header_decode(transmute([]u8)wire)
		testing.expectf(t, error == .Unsupported_Transfer_Encoding, "%q: %v", wire, error)
	}
}

// The request line alone settles whether a request can be served, so the
// server answers it at its CRLF.
@(test)
request_line_decode_alone :: proc(t: ^testing.T) {
	for item in ([]struct {
			line:   string,
			status: http.HTTP_Status,
		} {
			{"GET /a?b HTTP/1.1", .None},
			{"OPTIONS * HTTP/1.0", .None},
			{"GET http://a.example/x HTTP/1.1", .None},
			{"GARBAGE", .Bad_Request},
			{"GET /a\\b HTTP/1.1", .Bad_Request},
			{"GET * HTTP/1.1", .Bad_Request},
			{"GET / HTTP/2.0", .HTTP_Version_Not_Supported},
			{"CONNECT a:443 HTTP/1.1", .Not_Implemented},
		}) {
		head: Request_Head
		status := request_line_decode(item.line, &head)
		testing.expectf(t, status == item.status, "%q: %v", item.line, status)
	}
	head: Request_Head
	testing.expect_value(t, request_line_decode("GET http://a.example/x?y HTTP/1.1", &head), http.HTTP_Status.None)
	testing.expect(t, head.method == "GET" && head.path == "/x" && head.query == "y" && head.authority == "a.example")
}

// RFC 9110 section 2.5: a later HTTP/1.x request is processed as HTTP/1.1,
// its version kept as sent; a later HTTP/1.x response is read as HTTP/1.1.
@(test)
later_minor_version_is_served_as_1_1 :: proc(t: ^testing.T) {
	storage: [8]http.Header
	head, status := request_head_decode("GET / HTTP/1.2\r\nHost: a.example\r\n\r\n", storage[:])
	testing.expect_value(t, status, http.HTTP_Status.None)
	testing.expect_value(t, head.version, "HTTP/1.2")
	head, status = request_head_decode_framed("POST / HTTP/1.2\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n", storage[:])
	testing.expect(t, status == .None && head.chunked)

	wire := "HTTP/1.2 200 OK\r\nContent-Length: 2\r\n\r\nok"
	response, consumed, error := response_header_decode(transmute([]u8)wire)
	testing.expect(t, error == nil && consumed == len(wire) - 2 && response.status == 200)
	testing.expect_value(t, response.version, "HTTP/1.1")
	reusable, reuse_error := response_reuse_allowed(&response, "GET")
	testing.expect(t, reusable && reuse_error == nil)

	for bad in ([]string{"HTTP/2.0 200 OK\r\n\r\n", "HTTP/0.9 200 OK\r\n\r\n", "HTTP/1.x 200 OK\r\n\r\n"}) {
		_, _, bad_error := response_header_decode(transmute([]u8)bad)
		testing.expectf(t, bad_error == .Invalid_Status, "%q: %v", bad, bad_error)
	}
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
	// "//" starts a path in origin-form; the authority is Host's.
	head, status = request_head_decode("GET //user@host/is/a/path/ HTTP/1.1\r\nHost: a.example\r\n\r\n", storage[:])
	testing.expect(t, status == .None && head.path == "//user@host/is/a/path/" && head.authority == "a.example")
}

// CONNECT asks for a tunnel the server does not open: 501 Not Implemented
// (RFC 9110 sections 9.3.6 and 15.6.2), whatever its target or version, and
// never a 400 for an authority-form it does not parse. The method is
// case-sensitive: "connect" is another method, and its target is checked.
@(test)
request_connect_is_not_implemented :: proc(t: ^testing.T) {
	storage: [8]http.Header
	for wire in ([]string {
			"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
			"CONNECT example.com:443 HTTP/1.1\r\n\r\n",
			"CONNECT [::1]:8443 HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n",
			"CONNECT / HTTP/1.1\r\nHost: example.com\r\n\r\n",
			"CONNECT example.com:443 HTTP/1.0\r\n\r\n",
		}) {
		_, status := request_head_decode(wire, storage[:])
		testing.expectf(t, status == .Not_Implemented, "%q: %v", wire, status)
		_, status = request_head_decode_framed(wire, storage[:])
		testing.expectf(t, status == .Not_Implemented, "%q framed: %v", wire, status)
	}
	_, status := request_head_decode("connect example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n", storage[:])
	testing.expect_value(t, status, http.HTTP_Status.Bad_Request)
	// A version the server does not speak is still a 505 first.
	_, status = request_head_decode("CONNECT example.com:443 HTTP/2.0\r\n\r\n", storage[:])
	testing.expect_value(t, status, http.HTTP_Status.HTTP_Version_Not_Supported)
}

// A frame is accepted only when decode completes it. Truncation stays incomplete
// or fails closed; an oversize length is an error, never a successful head/chunk.
@(test)
h1_bounded_frame_gate :: proc(t: ^testing.T) {
	h1_gate_response_frames(t)
	h1_gate_request_frames(t)
	h1_gate_chunk_frames(t)
}

h1_gate_response_frames :: proc(t: ^testing.T) {
	partial := transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n")
	_, consumed, err := response_header_decode(partial)
	testing.expect(t, err == .Header_Incomplete && consumed == 0, "truncated response head accepted")

	// The decoder's ceiling is the largest head a client may be configured
	// to take (the exchange bounds it further).
	oversize: [http.MAX_RECEIVED_HEADER_SIZE + 1]u8
	for &c in oversize {
		c = 'x'
	}
	oversize[len(oversize) - 4] = '\r'
	oversize[len(oversize) - 3] = '\n'
	oversize[len(oversize) - 2] = '\r'
	oversize[len(oversize) - 1] = '\n'
	_, consumed, err = response_header_decode(oversize[:])
	testing.expect(t, err == .Header_Oversized && consumed == 0, "oversize response head accepted")

	open: [http.MAX_RECEIVED_HEADER_SIZE]u8
	for &c in open {
		c = 'y'
	}
	_, consumed, err = response_header_decode(open[:])
	testing.expect(t, err == .Header_Oversized && consumed == 0, "cap-sized unterminated response head accepted")

	malformed := transmute([]u8)string("HTTP/1.1 99 X\r\n\r\n")
	_, consumed, err = response_header_decode(malformed)
	testing.expect(t, err == .Invalid_Status && consumed == 0, "malformed status accepted")

	// An empty reason phrase, with or without its space (RFC 9112 section 4
	// requires the space; senders that drop it are common).
	for line in ([]string{"HTTP/1.1 200\r\n\r\n", "HTTP/1.1 200 \r\n\r\n"}) {
		bare, bare_consumed, bare_err := response_header_decode(transmute([]u8)line)
		testing.expectf(t, bare_err == nil && bare_consumed == len(line) && bare.status == 200, "%q: %v", line, bare_err)
	}
	// RFC 9110 section 15: 600-999 is a final response, treated as a 5xx and
	// handed over as sent; 000-099 and anything but three digits fail.
	for line in ([]string{"HTTP/1.1 600 Odd\r\nContent-Length: 2\r\n\r\n", "HTTP/1.1 999\r\nContent-Length: 2\r\n\r\n"}) {
		high, high_consumed, high_err := response_header_decode(transmute([]u8)line)
		testing.expectf(t, high_err == nil && high_consumed == len(line), "%q: %v", line, high_err)
		testing.expect(t, (high.status == 600 || high.status == 999) && high.framing == .Length && high.content_length == 2)
	}
	// D2-60: two SP after the version is no status line (RFC 9112 section 4
	// warns that leniency here enables response splitting); Go accepts it.
	_, _, spaced_err := response_header_decode(transmute([]u8)string("HTTP/1.1  200 OK\r\n\r\n"))
	testing.expect(t, spaced_err == .Invalid_Status, "two SP after the version")
	for line in ([]string{"HTTP/1.1 20\r\n\r\n", "HTTP/1.1 2000\r\n\r\n", "HTTP/1.1 200x\r\n\r\n", "HTTP/1.1 000\r\n\r\n", "HTTP/1.1 099\r\n\r\n", "HTTP/1.1 -10\r\n\r\n"}) {
		_, _, bad_err := response_header_decode(transmute([]u8)line)
		testing.expectf(t, bad_err == .Invalid_Status, "%q: %v", line, bad_err)
	}

	ok := transmute([]u8)string("HTTP/1.1 204 No Content\r\n\r\n")
	head: Response_Head
	head, consumed, err = response_header_decode(ok)
	testing.expect(t, err == nil && consumed == len(ok) && head.status == 204 && head.framing == .None)

	encoded: [128]u8
	for &b in encoded {
		b = 0xa5
	}
	n, encode_err := response_head_encode(encoded[:8], {status = 204, content_length = -1})
	testing.expect(t, encode_err == .Destination_Undersized && n == 0, "short response encode wrote bytes")
	n, encode_err = response_head_encode(encoded[:], {status = 204, content_length = -1})
	testing.expect(t, encode_err == nil && n > 0 && n <= len(encoded))

	huge_value: [http.MAX_HEADER_SIZE]u8
	for &c in huge_value {
		c = 'v'
	}
	huge := http.Response_Head {
		status         = 200,
		content_length = 0,
		headers        = []http.Header{{name = "X-Pad", value = string(huge_value[:])}},
	}

	scratch: [32]u8
	for &b in scratch {
		b = 0xa5
	}
	before := scratch
	n, encode_err = response_head_encode(scratch[:], huge)
	testing.expect(t, encode_err == .Header_Oversized && n == 0, "oversize response encode accepted")
	testing.expect_value(t, scratch, before)
}

h1_gate_request_frames :: proc(t: ^testing.T) {
	storage: [8]http.Header
	truncated := "GET / HTTP/1.1\r\nHost: example.test\r\n"
	head, status := request_head_decode(truncated, storage[:])
	testing.expect(t, status != .None && head.method == "", "truncated request head accepted")

	// A head that fills the octet bound without ending (RFC 9112 section 3):
	// no SP yet is a method longer than any served, 501; a request line that
	// long is a target longer than the server parses, 414; field lines past
	// the bound are 431. A complete head over the bound follows the same rule.
	raw: [http.MAX_RECEIVED_HEADER_SIZE + 64]u8
	for &c in raw {
		c = 'A'
	}
	head, status = request_head_decode(string(raw[:http.MAX_RECEIVED_HEADER_SIZE]), storage[:])
	testing.expect(t, status == .Not_Implemented && head.method == "", "oversize method accepted")
	copy(raw[:], "GET /")
	head, status = request_head_decode(string(raw[:http.MAX_RECEIVED_HEADER_SIZE]), storage[:])
	testing.expect(t, status == .URI_Too_Long && head.method == "", "oversize request line accepted")
	copy(raw[len(raw) - 13:], " HTTP/1.1\r\n\r\n")
	head, status = request_head_decode(string(raw[:]), storage[:])
	testing.expect(t, status == .URI_Too_Long && head.method == "", "oversize complete request line accepted")
	copy(raw[:], "GET / HTTP/1.1\r\nX: AAA")
	head, status = request_head_decode(string(raw[:http.MAX_RECEIVED_HEADER_SIZE]), storage[:])
	testing.expect(t, status == .Request_Header_Fields_Too_Large && head.method == "", "oversize fields accepted")
	copy(raw[len(raw) - 4:], "\r\n\r\n")
	head, status = request_head_decode(string(raw[:]), storage[:])
	testing.expect(t, status == .Request_Header_Fields_Too_Large && head.method == "", "oversize complete head accepted")

	head, status = request_head_decode("GET /index HTTP/1.1\r\nHost: example.test\r\n\r\n", storage[:])
	testing.expect(t, status == .None && head.method == "GET" && head.path == "/index" && !head.chunked)

	malformed, malformed_status := request_head_decode("GET / HTTP/1.x\r\nHost: example.test\r\n\r\n", storage[:])
	testing.expect(t, malformed_status != .None && malformed.method == "", "malformed request version accepted")

	request := http.Request {
		method = .GET,
		url    = "https://example.test/index",
	}

	dst: [http.MAX_HEADER_SIZE]u8
	for &b in dst {
		b = 0xa5
	}
	n, err := request_encode(dst[:16], request)
	testing.expect(t, err == .Destination_Undersized && n == 0, "short request encode wrote bytes")
	n, err = request_encode(dst[:], request)
	testing.expect(t, err == nil && n > 0 && n <= len(dst))

	pad: [http.MAX_HEADER_SIZE]u8
	for &c in pad {
		c = 'h'
	}
	request.headers = []http.Header{{name = "X-Pad", value = string(pad[:])}}
	small: [32]u8
	for &b in small {
		b = 0xa5
	}
	before := small
	n, err = request_encode(small[:], request)
	testing.expect(t, err == .Header_Oversized && n == 0, "oversize request encode accepted")
	testing.expect_value(t, small, before)
}

h1_gate_chunk_frames :: proc(t: ^testing.T) {
	state: Chunk_Decoder
	testing.expect_value(t, chunk_decoder_init(&state, http.MAX_BODY_SIZE + 1), .Invalid_Config)

	body: [8]u8
	for &b in body {
		b = 0xa5
	}
	before := body
	testing.expect_value(t, chunk_decoder_init(&state, 4), nil)
	consumed, written, done, err := chunk_decoder_feed(&state, transmute([]u8)string("5\r\nHELLO\r\n"), body[:])
	testing.expect(t, err == .Body_Oversized && !done && written == 0, "oversize chunk accepted")
	testing.expect(t, consumed > 0)
	testing.expect_value(t, body, before)

	testing.expect_value(t, chunk_decoder_init(&state, 8), nil)
	_, _, done, err = chunk_decoder_feed(&state, transmute([]u8)string("5\r\nab"), body[:])
	testing.expect(t, err == nil && !done, "truncated chunk completed")
	testing.expect_value(t, chunk_decoder_finish(&state), .Unexpected_EOF)

	line: [CHUNK_LINE_LIMIT + 1]u8
	for &c in line {
		c = '1'
	}
	testing.expect_value(t, chunk_decoder_init(&state, 8), nil)
	_, _, done, err = chunk_decoder_feed(&state, line[:], body[:])
	testing.expect(t, err == .Header_Oversized && !done, "oversize chunk-size line accepted")

	testing.expect_value(t, chunk_decoder_init(&state, 8), nil)
	_, _, done, err = chunk_decoder_feed(&state, transmute([]u8)string("zz\r\n"), body[:])
	testing.expect(t, err == .Invalid_Chunk && !done, "malformed chunk accepted")

	wire := transmute([]u8)string("4\r\nwiki\r\n0\r\n\r\nNEXT")
	testing.expect_value(t, chunk_decoder_init(&state, 4), nil)
	for &b in body {
		b = 0
	}
	consumed, written, done, err = chunk_decoder_feed(&state, wire, body[:])
	testing.expect(t, err == nil && done && written == 4 && string(body[:written]) == "wiki")
	testing.expect_value(t, string(wire[consumed:]), "NEXT")
	testing.expect_value(t, chunk_decoder_finish(&state), nil)
}

// A chunked request head carries Transfer-Encoding: chunked in place of
// Content-Length; a method without a body and a buffered body are refused.
@(test)
request_encode_chunked_writes_transfer_encoding :: proc(t: ^testing.T) {
	request := http.Request {
		method  = .POST,
		url     = "http://example.test/up",
		headers = {{"X-A", "b"}},
	}
	dst: [512]u8
	n, error := request_encode_chunked(dst[:], request, .Keep_Alive, {})
	testing.expect_value(t, error, nil)
	testing.expect_value(
		t,
		string(dst[:n]),
		"POST /up HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nAccept-Encoding: identity\r\n" +
		"Transfer-Encoding: chunked\r\nX-A: b\r\n\r\n",
	)

	// The size it reports to a short destination is the head's exact size.
	_, short := request_encode_chunked(dst[:n - 1], request, .Keep_Alive, {})
	testing.expect_value(t, short, http.HTTP_Error.Destination_Undersized)

	get := http.Request {
		method = .GET,
		url    = "http://example.test/",
	}
	_, refused := request_encode_chunked(dst[:], get, .Keep_Alive, {})
	testing.expect_value(t, refused, http.HTTP_Error.Invalid_Method)

	buffered := request
	buffered.body = {1}
	_, refused = request_encode_chunked(dst[:], buffered, .Keep_Alive, {})
	testing.expect_value(t, refused, http.HTTP_Error.Invalid_Content_Length)

	reserved := request
	reserved.headers = {{"Transfer-Encoding", "chunked"}}
	_, refused = request_encode_chunked(dst[:], reserved, .Keep_Alive, {})
	testing.expect_value(t, refused, http.HTTP_Error.Reserved_Header)

	// The head over MAX_HEADER_SIZE is refused once Transfer-Encoding is
	// counted: 121 bytes around the value with Content-Length: 0, 9 more with
	// Transfer-Encoding: chunked.
	long := request
	long.headers = {{"X-Long", strings.repeat("v", http.MAX_HEADER_SIZE - 125, context.temp_allocator)}}
	big := make([]u8, http.MAX_HEADER_SIZE + 64, context.temp_allocator)
	_, fixed := request_encode_profile(big, long, .Keep_Alive, {}, 0)
	_, oversized := request_encode_chunked(big, long, .Keep_Alive, {})
	testing.expect_value(t, fixed, nil)
	testing.expect_value(t, oversized, http.HTTP_Error.Header_Oversized)
}

@(test)
content_encoding_literal_wire_and_legacy :: proc(t: ^testing.T) {
	request := http.Request {
		method = .PUT,
		url    = "https://example.test/upload",
	}

	buffer: [256]u8
	n, error := request_encode_content(buffer[:], request, .Keep_Alive, .Gzip, 123)
	testing.expect_value(t, error, nil)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"PUT /upload HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\n" +
		"Accept-Encoding: gzip, identity\r\nContent-Length: 123\r\n\r\n",
	)

	for profile in ([2]Request_Profile{.Close, .Keep_Alive}) {
		legacy, explicit: [256]u8
		a, e := request_encode_content(legacy[:], request, profile, .Identity, 123)
		b, f := request_encode_content(explicit[:], request, profile, .Identity, 123)
		testing.expect_value(t, e, nil)
		testing.expect_value(t, f, nil)
		testing.expect(t, a == b && bytes.equal(legacy[:a], explicit[:b]))
	}

	previous := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	defer context = previous
	_, allocation_free := request_encode_content(buffer[:], request, .Close, .Gzip)
	testing.expect_value(t, allocation_free, nil)
}

@(test)
content_encoding_bounds_and_atomic_rejection :: proc(t: ^testing.T) {
	request := http.Request {
		url = "http://example.test",
	}

	buffer: [http.MAX_HEADER_SIZE]u8
	n, error := request_encode_content(buffer[:], request, .Keep_Alive, .Gzip)
	testing.expect_value(t, error, nil)
	exact, exact_error := request_encode_content(buffer[:n], request, .Keep_Alive, .Gzip)
	testing.expect(t, exact == n && exact_error == nil)

	for test in ([]struct {
			coding: Request_Accept_Encoding,
			size:   int,
			kind:   http.HTTP_Error,
		}{{.Gzip, n - 1, .Destination_Undersized}, {cast(Request_Accept_Encoding)99, len(buffer), .Invalid_Config}}) {
		for &b in buffer {
			b = 0xa5
		}
		before := buffer
		count, invalid := request_encode_content(buffer[:test.size], request, .Keep_Alive, test.coding)
		testing.expect_value(t, count, 0)
		testing.expect_value(t, invalid, test.kind)
		testing.expect(t, bytes.equal(buffer[:], before[:]))
	}

	// The longer coding field must count toward the total header cap too.
	value: [http.MAX_HEADER_SIZE]u8

	for &b in value {
		b = 'x'
	}

	request.headers = {{"X", string(value[:])}}
	_, oversized := request_encode_content(buffer[:], request, .Close, .Gzip)
	testing.expect_value(t, oversized, .Header_Oversized)
	request.headers = nil
	base, base_error := request_encode_content(buffer[:], request, .Close, .Identity)
	testing.expect_value(t, base_error, nil)
	request.headers = {{"X", string(value[:http.MAX_HEADER_SIZE - base - 5])}}
	full, fits := request_encode_content(buffer[:], request, .Close, .Identity)
	testing.expect(t, fits == nil && full == http.MAX_HEADER_SIZE)
	before := buffer
	count, coding_overflow := request_encode_content(buffer[:], request, .Close, .Gzip)
	testing.expect_value(t, count, 0)
	testing.expect_value(t, coding_overflow, .Header_Oversized)
	testing.expect(t, bytes.equal(buffer[:], before[:]))
}

// A caller's Accept-Encoding goes out as given, in place of the encoder's
// (the client then decodes nothing for that request).
@(test)
content_encoding_caller_accept_goes_out_as_given :: proc(t: ^testing.T) {
	buffer: [256]u8

	for name in ([]string{"Accept-Encoding", "accept-encoding"}) {
		n, error := request_encode_content(
			buffer[:],
			{url = "http://example.test", headers = {{name, "br"}}},
			.Close,
			.Gzip,
		)
		testing.expect_value(t, error, nil)
		testing.expect_value(
			t,
			string(buffer[:n]),
			fmt.tprintf("GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n%s: br\r\n\r\n", name),
		)
	}
}

// A Range request offers identity alone, whatever the client decodes: a
// range of a coded representation cannot be decoded on its own (D2-11).
@(test)
content_encoding_range_offers_identity :: proc(t: ^testing.T) {
	buffer: [256]u8
	n, error := request_encode_profile(buffer[:], {url = "http://example.test", headers = {{"Range", "bytes=0-9"}}}, .Close, {.Gzip, .Brotli})
	testing.expect_value(t, error, nil)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\nAccept-Encoding: identity\r\nRange: bytes=0-9\r\n\r\n",
	)
}

@(test)
content_encoding_reserved_headers_and_aliases :: proc(t: ^testing.T) {
	buffer: [256]u8

	url := "http://example.test"
	copy(buffer[:], transmute([]u8)url)
	before := buffer
	n, error := request_encode_content(buffer[:], {url = string(buffer[:len(url)])}, .Close, .Gzip)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, error, .Overlapping_Buffers)
	testing.expect(t, bytes.equal(buffer[:], before[:]))
}

// Fixed seed, bounded rounds: valid heads and chunked bodies, then flipped,
// inserted, overwritten and truncated copies. The decoders must return an
// error or a value within their bounds, and never consume more than they were
// given. The request corpus doubles as the valid seeds.
FUZZ_ROUNDS :: 300_000

fuzz_mutate :: proc(state: ^u64, wire: string, storage: []u8) -> []u8 {
	length := min(len(wire), len(storage))
	copy(storage[:length], wire[:length])

	// A third of the rounds stay valid, so the later phases of each parser run too.
	if fuzz_next(state) % 3 == 0 {
		return storage[:length]
	}

	for _ in 0 ..< 1 + int(fuzz_next(state) % 4) {
		switch fuzz_next(state) % 5 {
		case 0:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] ~= u8(1) << (fuzz_next(state) % 8)
			}
		case 1:
			if length < len(storage) {
				at := int(fuzz_next(state) % u64(length + 1))
				copy(storage[at + 1:length + 1], storage[at:length])
				storage[at] = u8(fuzz_next(state))
				length += 1
			}
		case 2:
			if length > 0 {
				length -= 1 + int(fuzz_next(state) % u64(min(length, 8)))
			}
		case 3:
			if length > 0 {
				special := [8]u8{'\r', '\n', ' ', ':', ';', ',', '\t', 0}
				storage[fuzz_next(state) % u64(length)] = special[fuzz_next(state) % 8]
			}
		case:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] = u8(fuzz_next(state))
			}
		}
	}

	return storage[:length]
}

@(test)
request_head_decoder_survives_mutated_requests :: proc(t: ^testing.T) {
	state := u64(0x2545f4914f6cdd1d)
	corpus := REQUESTS
	storage: [768]u8
	headers: [http.MAX_HEADERS]http.Header
	accepted := 0

	for round in 0 ..< FUZZ_ROUNDS {
		wire := fuzz_mutate(&state, corpus[round % len(corpus)].wire, storage[:])
		head, status := request_head_decode(string(wire), headers[:])

		if status == .None {
			accepted += 1
			testing.expect(t, len(head.headers) <= len(headers), "more headers than the storage holds")
			testing.expect(t, head.content_length >= 0, "negative content length")
		}
	}

	testing.expectf(t, accepted > FUZZ_ROUNDS / 20, "too few mutated requests stayed valid: %d", accepted)
}

@(test)
response_head_decoder_survives_mutated_responses :: proc(t: ^testing.T) {
	state := u64(0x9e3779b97f4a7c15)
	seeds := [?]string {
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n",
		"HTTP/1.1 204 No Content\r\nDate: Tue, 15 Nov 1994 08:12:31 GMT\r\n\r\n",
		"HTTP/1.1 301 Moved\r\nLocation: https://example.com/\r\nSet-Cookie: a=b\r\nSet-Cookie: c=d\r\n\r\n",
		"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
	}
	storage: [512]u8
	accepted := 0

	for round in 0 ..< FUZZ_ROUNDS {
		wire := fuzz_mutate(&state, seeds[round % len(seeds)], storage[:])
		head, consumed, err := response_header_decode(wire)

		if err == nil {
			accepted += 1
			testing.expect(t, consumed > 0 && consumed <= len(wire), "consumed outside the input")
			testing.expect(t, head.header_count <= http.MAX_HEADERS, "more headers than the head holds")
		}
	}

	testing.expectf(t, accepted > FUZZ_ROUNDS / 20, "too few mutated responses stayed valid: %d", accepted)
}

@(test)
persistence_request_literal_profiles_and_legacy :: proc(t: ^testing.T) {
	cases := []struct {
		request:        http.Request,
		length:         i64,
		prefix, suffix: string,
	} {
		{{method = .GET, url = "http://example.test"}, -1, "GET / HTTP/1.1\r\nHost: example.test\r\n", "\r\n"},
		{
			{method = .HEAD, url = "https://example.test/a?q=1"},
			-1,
			"HEAD /a?q=1 HTTP/1.1\r\nHost: example.test\r\n",
			"\r\n",
		},
		{
			{method = .POST, url = "http://example.test", body = []u8{'a', 'b', 'c'}},
			-1,
			"POST / HTTP/1.1\r\nHost: example.test\r\n",
			"Content-Length: 3\r\n\r\n",
		},
		{
			{method = .PUT, url = "http://example.test"},
			7,
			"PUT / HTTP/1.1\r\nHost: example.test\r\n",
			"Content-Length: 7\r\n\r\n",
		},
		{
			{method = .PATCH, url = "http://example.test"},
			0,
			"PATCH / HTTP/1.1\r\nHost: example.test\r\n",
			"Content-Length: 0\r\n\r\n",
		},
		{
			{method = .DELETE, url = "http://example.test"},
			-1,
			"DELETE / HTTP/1.1\r\nHost: example.test\r\n",
			"Content-Length: 0\r\n\r\n",
		},
		{
			{method = .OPTIONS, url = "http://example.test", headers = {{"X-Literal", "yes"}}},
			-1,
			"OPTIONS / HTTP/1.1\r\nHost: example.test\r\n",
			"Content-Length: 0\r\nX-Literal: yes\r\n\r\n",
		},
	}

	for sample in cases {
		for profile in ([2]Request_Profile{.Close, .Keep_Alive}) {
			wire, expected: [512]u8
			line := "Connection: close\r\nAccept-Encoding: identity\r\n"

			if profile == .Keep_Alive {
				line = "Connection: keep-alive\r\nAccept-Encoding: identity\r\n"
			}

			want := 0

			for part in ([3]string{sample.prefix, line, sample.suffix}) {
				want += copy(expected[want:], transmute([]u8)part)
			}

			n, error := request_encode_content(wire[:], sample.request, profile, .Identity, sample.length)
			testing.expect_value(t, error, nil)
			testing.expect_value(t, n, want)
			testing.expect(t, bytes.equal(wire[:n], expected[:want]))

			if profile == .Close {
				old: [512]u8
				count, legacy := request_encode(old[:], sample.request, sample.length)
				testing.expect_value(t, legacy, nil)
				testing.expect(t, count == want && bytes.equal(old[:count], expected[:want]))
			}
		}
	}
}

@(test)
persistence_request_rejections_are_atomic :: proc(t: ^testing.T) {
	cases := []struct {
		request: http.Request,
		profile: Request_Profile,
		length:  i64,
		kind:    http.HTTP_Error,
	} {
		{{method = .GET, url = "http://example.test"}, cast(Request_Profile)99, -1, .Invalid_Config},
		{{method = cast(http.Method)99, url = "http://example.test"}, .Keep_Alive, -1, .Invalid_Method},
		{{method = .POST, url = "http://example.test"}, .Keep_Alive, -2, .Invalid_Content_Length},
		{{method = .GET, url = "http://example.test"}, .Keep_Alive, 1, .Invalid_Method},
		{{method = .POST, url = "http://example.test", body = []u8{'x'}}, .Keep_Alive, 1, .Invalid_Content_Length},
		{
			{method = .GET, url = "http://example.test", headers = {{"Connection", "close"}}},
			.Keep_Alive,
			-1,
			.Reserved_Header,
		},
		{
			{method = .GET, url = "http://example.test", headers = {{"X", "one"}, {"x", "two"}}},
			.Keep_Alive,
			-1,
			.Invalid_Header,
		},
		{
			{method = .GET, url = "http://example.test", headers = {{"X", "bad\r\nvalue"}}},
			.Keep_Alive,
			-1,
			.Invalid_Header,
		},
	}

	for sample in cases {
		wire: [512]u8

		for &b in wire {
			b = 0xa5
		}

		before := wire
		n, error := request_encode_content(wire[:], sample.request, sample.profile, .Identity, sample.length)
		testing.expect_value(t, n, 0)
		testing.expect_value(t, error, sample.kind)
		testing.expect(t, bytes.equal(wire[:], before[:]))
	}

	for alias_kind in 0 ..< 4 {
		wire: [512]u8

		for &b in wire {
			b = 'x'
		}

		request := http.Request {
			method = .GET,
			url    = "http://example.test",
		}

		switch alias_kind {
		case 0:
			url := "http://example.test"; copy(wire[:], transmute([]u8)url); request.url = string(wire[:len(url)])
		case 1:
			request.headers = {{string(wire[:4]), "yes"}}
		case 2:
			request.headers = {{"X-Test", string(wire[:4])}}
		case 3:
			request.method = .POST; request.body = wire[:4]
		}

		before := wire
		n, error := request_encode_content(wire[:], request, .Keep_Alive, .Identity)
		testing.expect_value(t, n, 0)
		testing.expect_value(t, error, .Overlapping_Buffers)
		testing.expect(t, bytes.equal(wire[:], before[:]))
	}

	// Source descriptors are borrowed too: destination must not overwrite the
	// Header array before its names/values are serialized.
	descriptors: [32]http.Header
	descriptors[0] = {"X-Literal", "yes"}
	before_descriptors := descriptors
	aliased := mem.slice_to_bytes(descriptors[:])
	n, metadata_error := request_encode_content(
		aliased,
		{method = .GET, url = "http://example.test", headers = descriptors[:1]},
		.Keep_Alive,
		.Identity,
	)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, metadata_error, .Overlapping_Buffers)
	testing.expect(t, bytes.equal(aliased, mem.slice_to_bytes(before_descriptors[:])))
}

@(test)
persistence_request_exact_capacity_and_header_caps :: proc(t: ^testing.T) {
	request := http.Request {
		method = .GET,
		url    = "http://example.test",
	}

	wire: [http.MAX_HEADER_SIZE]u8
	n, error := request_encode_content(wire[:], request, .Keep_Alive, .Identity)
	testing.expect_value(t, error, nil)
	exact, e := request_encode_content(wire[:n], request, .Keep_Alive, .Identity)
	testing.expect(t, e == nil && exact == n)

	for &b in wire {
		b = 0xa5
	}

	before := wire
	count, e2 := request_encode_content(wire[:n - 1], request, .Keep_Alive, .Identity)
	testing.expect(t, count == 0 && e2 == .Destination_Undersized && bytes.equal(wire[:], before[:]))
	large: [http.MAX_HEADER_SIZE]u8

	for &b in large {
		b = 'x'
	}

	request.headers = {{"X", string(large[:])}}
	count, e2 = request_encode_content(wire[:], request, .Keep_Alive, .Identity)
	testing.expect(t, count == 0 && e2 == .Header_Oversized && bytes.equal(wire[:], before[:]))
	fields: [http.MAX_HEADERS - 4]http.Header
	names: [http.MAX_HEADERS - 4][8]u8

	for &field, index in fields {
		names[index][0] = 'X'
		digits := strconv.write_int(names[index][1:], i64(index), 10)
		field = {string(names[index][:len(digits) + 1]), "v"}
	}

	request.headers = fields[:http.MAX_HEADERS - 5]
	_, e = request_encode_content(wire[:], request, .Keep_Alive, .Identity)
	testing.expect_value(t, e, nil)

	for &b in wire {
		b = 0xa5
	}

	before = wire
	request.headers = fields[:]
	count, e2 = request_encode_content(wire[:], request, .Keep_Alive, .Identity)
	testing.expect(t, count == 0 && e2 == .Header_Limit && bytes.equal(wire[:], before[:]))
}

// Release-gate rows. A skipped or unsupported row is not a pass.
Gate_Outcome :: enum {
	Pass,
	Skipped,
	Unsupported,
}

H1_Release_OOM :: struct {
	calls: int,
}

h1_release_oom :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^H1_Release_OOM)data
	_ = loc
	if mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize {
		state.calls += 1
		return nil, .Out_Of_Memory
	}
	return nil, nil
}

h1_release_header_closed :: proc(src: []u8) -> bool {
	head, consumed, err := response_header_decode(src)

	if err != nil {
		return consumed == 0
	}

	return consumed > 0 && consumed <= len(src) && head.status >= 100 && head.status <= 599
}

h1_release_tally :: proc(rows: []Gate_Outcome) -> (pass, skipped, unsupported: int) {
	for row in rows {
		switch row {
		case .Pass:
			pass += 1
		case .Skipped:
			skipped += 1
		case .Unsupported:
			unsupported += 1
		}
	}

	return
}

@(test)
h1_release_gate :: proc(t: ^testing.T) {
	seed := transmute([]u8)string("HTTP/1.1 204 No Content\r\n\r\n")
	testing.expect(t, h1_release_header_closed(seed), "valid response head rejected")

	corpus_passes := 0
	frame: [96]u8
	copy(frame[:], seed)

	for index in 0 ..< len(seed) {
		saved := frame[index]

		for replacement in ([]u8{0x00, 0xff, ' ', '\n'}) {
			frame[index] = replacement
			testing.expect(t, h1_release_header_closed(frame[:len(seed)]), "mutated response head committed")
			corpus_passes += 1
		}

		frame[index] = saved
	}

	bad_length := transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: no\r\n\r\n")
	_, consumed, err := response_header_decode(bad_length)
	testing.expect(t, err == .Invalid_Content_Length && consumed == 0, "non-numeric content-length accepted")
	corpus_passes += 1

	preface := transmute([]u8)string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	_, consumed, err = response_header_decode(preface)
	testing.expect(t, err != nil && consumed == 0, "HTTP/2 preface accepted as HTTP/1")
	unsupported := Gate_Outcome.Unsupported if err != nil else .Pass

	oom: H1_Release_OOM
	allocator := mem.Allocator {
		procedure = h1_release_oom,
		data      = &oom,
	}

	previous := context
	context.allocator = allocator
	context.temp_allocator = allocator
	defer context = previous
	allocation_pass := h1_release_header_closed(seed) && h1_release_header_closed(bad_length)

	if oom.calls != 0 {
		allocation_pass = false
	}

	testing.expect(t, allocation_pass, "header decode consulted a failing allocator")
	context = previous

	state: Chunk_Decoder
	body: [8]u8
	testing.expect_value(t, chunk_decoder_init(&state, 8), nil)
	context.allocator = allocator
	context.temp_allocator = allocator
	_, written, done, chunk_err := chunk_decoder_feed(&state, transmute([]u8)string("zz\r\n"), body[:])
	testing.expect(t, chunk_err == .Invalid_Chunk && !done && written == 0)
	testing.expect_value(t, oom.calls, 0)
	context = previous

	linux := Gate_Outcome.Pass if ODIN_OS == .Linux else .Skipped
	peer_present := os.exists("/usr/lib/libcurl.4.dylib")
	peer := Gate_Outcome.Skipped
	testing.expect(t, !peer_present, "libcurl peer was not executed")
	rows := [?]Gate_Outcome{.Pass, .Pass, unsupported, linux, peer}
	pass, skipped, refused := h1_release_tally(rows[:])
	want_pass := 3 if linux == .Pass else 2
	testing.expect_value(t, pass, want_pass)
	testing.expect(t, skipped >= 1 && refused == 1)
	testing.expect(t, pass + skipped + refused == len(rows))
	testing.expect(t, corpus_passes == len(seed) * 4 + 1)
	testing.expect(t, linux != .Pass || ODIN_OS == .Linux)
	testing.expect(t, peer != .Pass)
	testing.expect(t, unsupported != .Pass)
}

Request_Case :: struct {
	name, wire: string,
	status:     int,
}

REQUESTS :: [?]Request_Case {
	{"valid", "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"absolute-form", "GET http://example.com/a?b=c HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"absolute-form https", "GET HTTPS://example.com:8443 HTTP/1.1\r\nHost: other.example\r\n\r\n", 0},
	{"absolute-form without Host", "GET http://example.com/ HTTP/1.1\r\n\r\n", 400},
	{"absolute-form userinfo", "GET http://user@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"absolute-form empty authority", "GET http:///a HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"absolute-form other scheme", "GET ftp://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"absolute-form fragment", "GET http://example.com/a#b HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"asterisk-form", "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"asterisk-form outside OPTIONS", "GET * HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"relative target", "GET a/b HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"query", "GET /a?b=c HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"missing Host", "GET / HTTP/1.1\r\n\r\n", 400},
	{"duplicate Host", "GET / HTTP/1.1\r\nHost: a.example\r\nHost: a.example\r\n\r\n", 400},
	{"mixed-case duplicate Host", "GET / HTTP/1.1\r\nHost: a.example\r\nhOsT: b.example\r\n\r\n", 400},
	{"userinfo Host", "GET / HTTP/1.1\r\nHost: user@example.com\r\n\r\n", 400},
	{"empty Host", "GET / HTTP/1.1\r\nHost: \r\n\r\n", 400},
	{"Host path", "GET / HTTP/1.1\r\nHost: example.com/path\r\n\r\n", 400},
	{"Host port overflow", "GET / HTTP/1.1\r\nHost: example.com:65536\r\n\r\n", 400},
	// An empty port and port 0 name no service: refused, as url_parse refuses
	// them in a URL (both share url_authority_parse).
	{"Host empty port", "GET / HTTP/1.1\r\nHost: example.com:\r\n\r\n", 400},
	{"Host port 0", "GET / HTTP/1.1\r\nHost: example.com:0\r\n\r\n", 400},
	{"IPv6 Host empty port", "GET / HTTP/1.1\r\nHost: [::1]:\r\n\r\n", 400},
	{"IPv6 Host port 0", "GET / HTTP/1.1\r\nHost: [::1]:0\r\n\r\n", 400},
	{"absolute-form empty port", "GET http://example.com:/ HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"absolute-form port 0", "GET http://example.com:0/ HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"root-dot Host", "GET / HTTP/1.1\r\nHost: example.com.:8080\r\n\r\n", 0},
	{"IPv6 Host", "GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n", 0},
	{"IPv6 Host with IPv4 tail", "GET / HTTP/1.1\r\nHost: [::ffff:10.0.0.255]\r\n\r\n", 0},
	{"IPv6 Host with short IPv4 tail", "GET / HTTP/1.1\r\nHost: [::10.0.255.]\r\n\r\n", 400},
	{"IPv6 Host with three-part IPv4 tail", "GET / HTTP/1.1\r\nHost: [::10.0.255]\r\n\r\n", 400},
	{"IPv6 target with short IPv4 tail", "GET http://[::10.0.255.]/ HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{
		"duplicate length",
		"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
		400,
	},
	{"TE CL", "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n", 400},
	{"chunked unsupported", "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n", 501},
	{"negative length", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: -1\r\n\r\n", 400},
	{
		"overflow length",
		"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 9999999999999999999999999999\r\n\r\n",
		400,
	},
	{"folded header", "GET / HTTP/1.1\r\nHost: example.com\r\n folded\r\n\r\n", 400},
	{"space before colon", "GET / HTTP/1.1\r\nHost : example.com\r\n\r\n", 400},
	{"bad field value", "GET / HTTP/1.1\r\nHost: example.com\r\nX-Value: bad\x01value\r\n\r\n", 400},
	{"expect continue", "POST / HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\n\r\n", 0},
	{"expect unsupported", "POST / HTTP/1.1\r\nHost: example.com\r\nExpect: 200-ok\r\n\r\n", 417},
	{"legacy expect ignored", "POST / HTTP/1.0\r\nExpect: 200-ok\r\n\r\n", 0},
	{"partial head", "GET / HTTP/1.1\r\nHost: example.com\r\n", 400},
	{"legacy version", "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n", 0},
	{"legacy version without Host", "GET / HTTP/1.0\r\n\r\n", 0},
	{"legacy duplicate Host", "GET / HTTP/1.0\r\nHost: a.example\r\nHost: a.example\r\n\r\n", 400},
	{"legacy transfer coding", "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", 400},
	{"unsupported version", "GET / HTTP/2.0\r\nHost: example.com\r\n\r\n", 505},
	{"later minor version", "GET / HTTP/1.2\r\nHost: example.com\r\n\r\n", 0},
	{"later minor version without Host", "GET / HTTP/1.9\r\n\r\n", 400},
	{"version 0.9", "GET / HTTP/0.9\r\nHost: example.com\r\n\r\n", 505},
	{"malformed version", "GET / HTTP/1.10\r\nHost: example.com\r\n\r\n", 400},
	// D2-60: the choices where Cowboy, Envoy or Go answer otherwise, kept
	// and pinned (each is RFC-permitted; the connection closes in every case).
	{"version with a zero too many", "GET / HTTP/1.00\r\nHost: example.com\r\n\r\n", 400},
	{"empty version", "GET / \r\nHost: example.com\r\n\r\n", 400},
	{"500-octet Host", "GET / HTTP/1.1\r\nHost: " + HOST_500 + "\r\n\r\n", 400},
	{"Transfer-Encoding over two lines", "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n", 400},
	{"lowercase version", "GET / http/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"leading empty line", "\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"leading empty lines", "\r\n\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"only empty lines", "\r\n\r\n", 400},
	{"leading bare LF", "\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"bare LF after leading CRLF", "\r\n\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"LF-only head", "GET / HTTP/1.1\nHost: example.com\n\n", 400},
	{"bare LF ends the request line", "GET / HTTP/1.1\nHost: example.com\r\n\r\n", 400},
	{"bare LF ends a field line", "GET / HTTP/1.1\r\nHost: example.com\nX: y\r\n\r\n", 400},
	{"bare LF ends the last field line", "GET / HTTP/1.1\r\nHost: example.com\n\r\n", 400},
	{"bare LF inside a value", "GET / HTTP/1.1\r\nHost: example.com\r\nX: a\nb\r\n\r\n", 400},
	{"bare LF blank line", "GET / HTTP/1.1\r\nHost: example.com\r\n\n", 400},
	{"CR LF LF ends the head", "GET / HTTP/1.1\r\nHost: example.com\r\n\n\r\n\r\n", 400},
	{"length list of equal values", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1, 1\r\n\r\n", 400},
	{"length list without OWS", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1,1\r\n\r\n", 400},
	{"length list of different values", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1, 2\r\n\r\n", 400},
	{
		"repeated equal length lines",
		"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
		400,
	},
	{"fragment target", "GET /#bad HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"backslash in path", "GET /a\\b HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"backslash in query", "GET /a?b=\\c HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"0x80 in path", "GET /caf\xc3\xa9 HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"0xff in query", "GET /?q=\xff HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"browser brackets and bar", "GET /a[]|b?a[]=1&q=a|b HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"printable ASCII outside RFC 3986", "GET /{x}^`\"<>?{y}^` HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"lone and malformed percent", "GET /100%/%GG?p=%Z HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"absolute-form backslash in path", "GET http://example.com/a\\b HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"name with HTAB before colon", "GET / HTTP/1.1\r\nHost: example.com\r\nFoo\t: bar\r\n\r\n", 400},
	{"name with SP inside", "GET / HTTP/1.1\r\nHost: example.com\r\nFo o: bar\r\n\r\n", 400},
	{"name with quote", "GET / HTTP/1.1\r\nHost: example.com\r\nFo\"o: bar\r\n\r\n", 400},
	{"name with NUL", "GET / HTTP/1.1\r\nHost: example.com\r\nFo\x00o: bar\r\n\r\n", 400},
	{"name with 0x80", "GET / HTTP/1.1\r\nHost: example.com\r\nFo\x80o: bar\r\n\r\n", 400},
	{"name with 0xff", "GET / HTTP/1.1\r\nHost: example.com\r\nFo\xffo: bar\r\n\r\n", 400},
	{"empty name", "GET / HTTP/1.1\r\nHost: example.com\r\n: bar\r\n\r\n", 400},
	{"field line without colon", "GET / HTTP/1.1\r\nHost: example.com\r\nFoo bar\r\n\r\n", 400},
	{"whitespace before the first field", "GET / HTTP/1.1\r\n Host: example.com\r\n\r\n", 400},
	{"tab before the first field", "GET / HTTP/1.1\r\n\tHost: example.com\r\n\r\n", 400},
	{"NUL in value", "GET / HTTP/1.1\r\nHost: example.com\r\nX: a\x00b\r\n\r\n", 400},
	{"bare CR in value", "GET / HTTP/1.1\r\nHost: example.com\r\nX: a\rb\r\n\r\n", 400},
	{"DEL in value", "GET / HTTP/1.1\r\nHost: example.com\r\nX: a\x7fb\r\n\r\n", 400},
	{"obs-text in value", "GET / HTTP/1.1\r\nHost: example.com\r\nX: caf\xe9 \x80\xff\r\n\r\n", 0},
	{"SP and HTAB inside value", "GET / HTTP/1.1\r\nHost: example.com\r\nX: a b\tc\r\n\r\n", 0},
	{"double SP after method", "GET  / HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"double SP before version", "GET /  HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"HTAB separators", "GET\t/\tHTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"HTAB after method", "GET\t/ HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"junk after version", "GET / HTTP/1.1 x\r\nHost: example.com\r\n\r\n", 400},
	{"trailing SP after version", "GET / HTTP/1.1 \r\nHost: example.com\r\n\r\n", 400},
	{"missing target", "GET HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"empty target", "GET  HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"empty method", " / HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"CR inside target", "GET /a\rb HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"CR inside method", "G\rET / HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"CR before version", "GET /\r HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"method with @", "G@T / HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"method with (", "GE(T / HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
	{"plus-signed length", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: +1\r\n\r\n", 400},
	{"hex length", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0x1\r\n\r\n", 400},
	{"length with inner SP", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1 2\r\n\r\n", 400},
	{"decimal-point length", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1.0\r\n\r\n", 400},
	{"alphabetic length", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: abc\r\n\r\n", 400},
	{"empty length", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: \r\n\r\n", 400},
	{"empty length then valid", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length:\r\nContent-Length: 1\r\n\r\n", 400},
	{"length with trailing OWS", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 6 \r\n\r\n", 0},
	{"length with leading zeros", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 007\r\n\r\n", 0},
	{"u64-max length", "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 18446744073709551615\r\n\r\n", 400},
	{"Host port with letters", "GET / HTTP/1.1\r\nHost: a:80abc\r\n\r\n", 400},
	{"IPv6 Host port without colon", "GET / HTTP/1.1\r\nHost: [::1]80\r\n\r\n", 400},
	{"Host with two ports", "GET / HTTP/1.1\r\nHost: a:80:80\r\n\r\n", 400},
	{"absolute-form port with letters", "GET http://a:80abc/ HTTP/1.1\r\nHost: a\r\n\r\n", 400},
	{"lowercase method", "get / HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"extension method", "PURGE / HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	{"WebDAV method", "PROPFIND / HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	// Host and authority edges (RFC 9112 section 3.2, RFC 3986 section 3.2).
	{"Host with port and no host", "GET / HTTP/1.1\r\nHost: :80\r\n\r\n", 400},
	{"Host port 1", "GET / HTTP/1.1\r\nHost: localhost:1\r\n\r\n", 0},
	{"Host port 65535", "GET / HTTP/1.1\r\nHost: localhost:65535\r\n\r\n", 0},
	{"uppercase absolute-form host", "GET http://LoCaLHOsT/ HTTP/1.1\r\nHost: LoCaLHOsT\r\n\r\n", 0},
	{"Host with pipes", "GET / HTTP/1.1\r\nHost: ho|st|\r\n\r\n", 400},
	{"63-octet label", "GET / HTTP/1.1\r\nHost: " + LABEL_63 + ".example\r\n\r\n", 0},
	{"64-octet label", "GET / HTTP/1.1\r\nHost: " + LABEL_63 + "a.example\r\n\r\n", 400},
	{"253-octet host", "GET / HTTP/1.1\r\nHost: " + HOST_253 + "\r\n\r\n", 0},
	{"254-octet host", "GET / HTTP/1.1\r\nHost: " + HOST_253 + "a\r\n\r\n", 400},
	{"absolute-form 64-octet label", "GET http://" + LABEL_63 + "a.example/ HTTP/1.1\r\nHost: a\r\n\r\n", 400},
	{"absolute-form 254-octet host", "GET http://" + HOST_253 + "a/ HTTP/1.1\r\nHost: a\r\n\r\n", 400},
	{"absolute-form 253-octet host", "GET http://" + HOST_253 + "/ HTTP/1.1\r\nHost: a\r\n\r\n", 0},
	// reg-name labels take '_' and '~' (RFC 3986 section 3.2.2); an empty
	// Host, an IPv6 zone ID and a port above 65535 stay refused.
	{"Host with underscore", "GET / HTTP/1.1\r\nHost: _dmarc.my_host.example\r\n\r\n", 0},
	{"Host with tilde", "GET / HTTP/1.1\r\nHost: a~b.example:8080\r\n\r\n", 0},
	{"absolute-form underscore", "GET http://a_b.example/ HTTP/1.1\r\nHost: a_b.example\r\n\r\n", 0},
	{"Host label starting with -", "GET / HTTP/1.1\r\nHost: -a.example\r\n\r\n", 400},
	{"Host zone ID", "GET / HTTP/1.1\r\nHost: [fe80::1%25eth0]\r\n\r\n", 400},
	{"Host port 65536 with leading zeros", "GET / HTTP/1.1\r\nHost: a:0065536\r\n\r\n", 400},
	{"Host port 99999", "GET / HTTP/1.1\r\nHost: a:99999\r\n\r\n", 400},
	// An origin-form path may start with "//": it is a path, never an
	// authority (RFC 9110 section 4.1, RFC 9112 section 3.2.1).
	{"origin-form starting with //", "GET //user@host/is/a/path/ HTTP/1.1\r\nHost: example.com\r\n\r\n", 0},
	// A field value may be empty (RFC 9110 section 5.5).
	{"empty field value", "GET / HTTP/1.1\r\nHost: example.com\r\nX:\r\n\r\n", 0},
}

// A 63-octet DNS label and a 253-octet name, the bounds RFC 1035 section
// 2.3.4 sets (a name is 255 octets on the wire, 253 as text).
LABEL_63 :: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
HOST_500 :: HOST_253 + "." + HOST_253[:246]
HOST_253 :: LABEL_63 + "." + LABEL_63 + "." + LABEL_63 + "." + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// The Upgrade profile writes the caller's Upgrade field and Connection: Upgrade.
@(test)
request_profile_upgrade_wire :: proc(t: ^testing.T) {
	request := http.Request {
		method  = .GET,
		url     = "http://example.test/chat",
		headers = {{"Upgrade", "websocket"}, {"Sec-WebSocket-Version", "13"}},
	}
	buffer: [512]u8
	n, error := request_encode_profile(buffer[:], request, .Upgrade, {})
	testing.expect_value(t, error, nil)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"GET /chat HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\n" +
		"Accept-Encoding: identity\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n",
	)

	// request_encode_content takes the same profile.
	m, content_error := request_encode_content(buffer[:], request, .Upgrade, .Identity)
	testing.expect_value(t, content_error, nil)
	testing.expect_value(t, m, n)
}

// Only the Upgrade profile admits Upgrade, it needs exactly one nonempty field,
// and every other reserved field stays refused under it.
@(test)
request_profile_upgrade_rules :: proc(t: ^testing.T) {
	cases := []struct {
		profile: Request_Profile,
		headers: []http.Header,
		kind:    http.HTTP_Error,
	} {
		{.Keep_Alive, {{"Upgrade", "h2c"}}, .Reserved_Header},
		{.Close, {{"upgrade", "h2c"}}, .Reserved_Header},
		{.Upgrade, nil, .Invalid_Header},
		{.Upgrade, {{"Upgrade", "  "}}, .Invalid_Header},
		{.Upgrade, {{"Upgrade", "h2c"}, {"upgrade", "websocket"}}, .Invalid_Header},
		{.Upgrade, {{"Upgrade", "h2c"}, {"Connection", "close"}}, .Reserved_Header},
		{.Upgrade, {{"Upgrade", "h2c"}, {"Transfer-Encoding", "chunked"}}, .Reserved_Header},
		{.Upgrade, {{"Upgrade", "h2c"}}, .None},
	}
	buffer: [512]u8

	for test in cases {
		for &b in buffer {
			b = 0xa5
		}
		before := buffer
		n, error := request_encode_profile(buffer[:], {url = "http://example.test", headers = test.headers}, test.profile, {})
		testing.expectf(t, error == test.kind, "%v %v: %v", test.profile, test.headers, error)
		if test.kind != .None {
			testing.expect_value(t, n, 0)
			testing.expect(t, bytes.equal(buffer[:], before[:]))
		}
	}

	// request_validate itself is unchanged: Upgrade is reserved.
	testing.expect_value(
		t,
		request_validate({url = "http://example.test", headers = {{"Upgrade", "h2c"}}}),
		http.HTTP_Error.Reserved_Header,
	)
}

// The connection-specific fields follow the rule HTTP/2 and HTTP/3 apply
// (RFC 9113 section 8.2.2, RFC 9114 section 4.2), so a request valid for one
// protocol is valid for the three: Keep-Alive and Proxy-Connection are
// reserved like Connection and Upgrade (RFC 9110 section 7.6.1 lists them);
// TE is admitted with the one value trailers, in any case (RFC 9112 section
// 7), and the encoder then lists TE in Connection (RFC 9110 section 10.1.4);
// Expect and Trailer are ordinary fields. Before, TE, Expect and Trailer were
// reserved and Keep-Alive and Proxy-Connection went out raw.
@(test)
request_validate_connection_specific_fields :: proc(t: ^testing.T) {
	for sample in ([]struct {
			header: http.Header,
			kind:   http.HTTP_Error,
		} {
			{{"TE", "trailers"}, .None},
			{{"te", "Trailers"}, .None},
			{{"TE", " trailers "}, .None},
			{{"TE", "gzip"}, .Reserved_Header},
			{{"TE", "trailers, gzip"}, .Reserved_Header},
			{{"Expect", "100-continue"}, .None},
			{{"Trailer", "X-Checksum"}, .None},
			{{"Keep-Alive", "timeout=5"}, .Reserved_Header},
			{{"Proxy-Connection", "keep-alive"}, .Reserved_Header},
			{{"Host", "example.test"}, .Reserved_Header},
			{{"Connection", "close"}, .Reserved_Header},
			{{"Upgrade", "h2c"}, .Reserved_Header},
			{{"Transfer-Encoding", "chunked"}, .Reserved_Header},
			{{"Content-Length", "0"}, .Reserved_Header},
		}) {
		error := request_validate({url = "http://example.test/", headers = {sample.header}})
		testing.expectf(t, error == sample.kind, "%v: %v, want %v", sample.header, error, sample.kind)
	}

	buffer: [512]u8
	request := http.Request {
		method  = .GET,
		url     = "http://example.test/",
		headers = {{"TE", "trailers"}, {"Expect", "100-continue"}},
	}
	n, error := request_encode_profile(buffer[:], request, .Keep_Alive, {})
	testing.expect_value(t, error, nil)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive, TE\r\n" +
		"Accept-Encoding: identity\r\nTE: trailers\r\nExpect: 100-continue\r\n\r\n",
	)
	n, error = request_encode_profile(buffer[:], request, .Close, {})
	testing.expect_value(t, error, nil)
	testing.expect(t, strings.contains(string(buffer[:n]), "\r\nConnection: close, TE\r\n"), "close lists TE")
	// Without TE the Connection field is as before.
	request.headers = {{"Expect", "100-continue"}}
	n, error = request_encode_profile(buffer[:], request, .Keep_Alive, {})
	testing.expect_value(t, error, nil)
	testing.expect(t, strings.contains(string(buffer[:n]), "\r\nConnection: keep-alive\r\n"), "no TE, no option")
}

// Accept-Encoding follows the coding set; identity is always listed, and the
// legacy enum forms write what they wrote before.
@(test)
request_profile_accept_encoding_set :: proc(t: ^testing.T) {
	testing.expect_value(t, request_accept_encoding_value({}), "identity")
	testing.expect_value(t, request_accept_encoding_value({.Identity}), "identity")
	testing.expect_value(t, request_accept_encoding_value({.Gzip}), "gzip, identity")
	testing.expect_value(t, request_accept_encoding_value({.Brotli}), "br, identity")
	testing.expect_value(t, request_accept_encoding_value({.Gzip, .Brotli, .Identity}), "gzip, br, identity")

	request := http.Request {
		method = .GET,
		url    = "https://example.test/",
	}
	a, b: [256]u8
	n, error := request_encode_profile(a[:], request, .Keep_Alive, {.Gzip, .Brotli})
	testing.expect_value(t, error, nil)
	testing.expect_value(
		t,
		string(a[:n]),
		"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nAccept-Encoding: gzip, br, identity\r\n\r\n",
	)

	for legacy in ([2]Request_Accept_Encoding{.Identity, .Gzip}) {
		set := bit_set[http.Content_Coding]{} if legacy == .Identity else {.Gzip}
		x, e := request_encode_content(a[:], request, .Close, legacy)
		y, f := request_encode_profile(b[:], request, .Close, set)
		testing.expect(t, e == nil && f == nil)
		testing.expect(t, x == y && bytes.equal(a[:x], b[:y]))
	}
}

// A padded value goes out trimmed, as from every other encoder of a field
// section (http.header_value_trim).
@(test)
response_head_encode_trims_field_values :: proc(t: ^testing.T) {
	buffer: [256]u8
	head := http.Response_Head {
		status         = 200,
		content_length = 0,
		headers        = []http.Header{{"X-Trace", " \tabc \t"}, {"X-Blank", "  "}},
	}
	n, error := response_head_encode(buffer[:], head)
	testing.expect_value(t, error, nil)
	testing.expect(t, strings.contains(string(buffer[:n]), "\r\nX-Trace: abc\r\nX-Blank: \r\n"), string(buffer[:n]))
	// The size pass counts the trimmed value: a destination of exactly that
	// size takes the head.
	exact := make([]u8, n, context.temp_allocator)
	again, exact_error := response_head_encode(exact, head)
	testing.expect(t, exact_error == nil && again == n)
	free_all(context.temp_allocator)
}

// Every head response_head_encode accepts is one the decoder reads: the field
// lines the encoder adds count toward the decoder's limit. (The profile
// encoders are bounded by octets only, by design.)
@(test)
response_head_encode_stays_within_the_decoders_field_limit :: proc(t: ^testing.T) {
	fields: [http.MAX_HEADERS]http.Header

	for &field in fields {
		field = {"x", "v"}
	}

	buffer: [4096]u8

	for count in ([]int{http.MAX_HEADERS - RESPONSE_GENERATED_FIELDS, http.MAX_HEADERS - RESPONSE_GENERATED_FIELDS + 1}) {
		accepted := count == http.MAX_HEADERS - RESPONSE_GENERATED_FIELDS
		head := http.Response_Head{status = 200, headers = fields[:count], content_length = 5}
		n, error := response_head_encode(buffer[:], head)
		testing.expect_value(t, error, http.HTTP_Error.None if accepted else http.HTTP_Error.Header_Limit)

		if accepted {
			_, _, decoded := response_header_decode(buffer[:n])
			testing.expect_value(t, decoded, nil)
		}
	}
}

@(test)
stream_length_override_encodes_without_buffering_body :: proc(t: ^testing.T) {
	buffer: [http.MAX_HEADER_SIZE]u8
	request := http.Request {
		method = .PUT,
		url    = "https://example.com/upload",
	}

	count, error := request_encode(buffer[:], request, 1099511627776)
	testing.expect_value(t, error, nil)
	testing.expect(t, strings.contains(string(buffer[:count]), "Content-Length: 1099511627776\r\n"))
	testing.expect(t, len(request.body) == 0)

	for method in ([]http.Method{.POST, .PATCH, .PUT, .DELETE, .OPTIONS}) {
		request.method = method
		_, error = request_encode(buffer[:], request, 0)
		testing.expect_value(t, error, nil)
	}
}

@(test)
stream_length_validation_never_creates_ambiguous_framing :: proc(t: ^testing.T) {
	buffer: [http.MAX_HEADER_SIZE]u8
	buffer[0] = 'x'

	for sample in ([]struct {
			request: http.Request,
			length:  i64,
			kind:    http.HTTP_Error,
		} {
			{{method = .PUT, url = "https://example.com/"}, -2, .Invalid_Content_Length},
			{{method = .PUT, url = "https://example.com/", body = []u8{'x'}}, 1, .Invalid_Content_Length},
			{{method = .POST, url = "https://example.com/", body = []u8{'x'}}, 0, .Invalid_Content_Length},
			{{method = .GET, url = "https://example.com/"}, 1, .Invalid_Method},
			{{method = .HEAD, url = "https://example.com/"}, 1, .Invalid_Method},
		}) {
		count, error := request_encode(buffer[:], sample.request, sample.length)
		testing.expect(t, count == 0 && error == sample.kind && buffer[0] == 'x')
	}
}

@(test)
buffered_default_keeps_existing_request_bytes :: proc(t: ^testing.T) {
	request := http.Request {
		method = .POST,
		url    = "https://example.com/upload",
		body   = []u8{'a', 'b'},
	}

	buffer, explicit: [http.MAX_HEADER_SIZE]u8
	count, error := request_encode(buffer[:], request)
	testing.expect_value(t, error, nil)
	explicit_count, explicit_error := request_encode(explicit[:], request, -1)
	testing.expect(t, explicit_error == nil && string(buffer[:count]) == string(explicit[:explicit_count]))
	testing.expect_value(
		t,
		string(buffer[:count]),
		"POST /upload HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Length: 2\r\n\r\n",
	)
	large := make([]u8, http.MAX_HEADER_SIZE + 1)
	defer delete(large)

	for &b in large {
		b = 'a'
	}

	request.body = nil
	request.headers = []http.Header{{string(large), "v"}}
	_, error = request_encode(buffer[:], request, 1)
	testing.expect_value(t, error, .Header_Oversized)
}

// SP and HTAB at either end of a field value are not part of it (RFC 9110
// section 5.5): the request encoder and the trailer encoder write each value
// without them, as HTTP/2 and HTTP/3 send it. Other control bytes stay refused.
@(test)
request_encoders_trim_padded_field_values :: proc(t: ^testing.T) {
	storage: [512]u8
	request := http.Request {
		method  = .GET,
		url     = "http://example.test/",
		headers = {{"X-A", " a"}, {"X-B", "b \t"}, {"X-C", "\t c d "}},
	}
	n, error := request_encode(storage[:], request)
	testing.expect_value(t, error, nil)
	wire := string(storage[:n])
	testing.expectf(t, strings.has_suffix(wire, "\r\nX-A: a\r\nX-B: b\r\nX-C: c d\r\n\r\n"), "%q", wire)
	// The encoded length is the trimmed one: it fits exactly.
	fit, fit_error := request_encode(storage[:n], request)
	testing.expect_value(t, fit_error, nil)
	testing.expect_value(t, fit, n)

	upgrade := http.Request {
		method  = .GET,
		url     = "http://example.test/",
		headers = {{"Upgrade", " websocket\t"}},
	}
	n, error = request_encode_profile(storage[:], upgrade, .Upgrade, {})
	testing.expect_value(t, error, nil)
	testing.expect(t, strings.contains(string(storage[:n]), "\r\nUpgrade: websocket\r\n"))

	for value in ([]string{" a\r\n", "\x00 ", " \x7f"}) {
		_, refused := request_encode(storage[:], {method = .GET, url = "http://example.test/", headers = {{"X-A", value}}})
		testing.expectf(t, refused == http.HTTP_Error.Invalid_Header, "%q: %v", value, refused)
	}
}
