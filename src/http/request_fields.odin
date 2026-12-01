package http

import "core:strconv"
import "core:strings"

// Maps request to the field section of an HTTP/2 or HTTP/3 request (RFC 9113
// section 8.3.1, RFC 9114 section 4.3.1) without allocating. out receives the
// fields in order:
//
// - :method, :scheme (the URL's scheme, lowercase; http is allowed for
//   cleartext with prior knowledge), :authority (the URL's authority) and
//   :path (the URL's target, "/" when empty, "/?x" for a bare "?x");
// - :protocol when protocol is not "": an extended CONNECT (RFC 8441). The
//   method is then CONNECT whatever request.method says, protocol must be a
//   token, and content_length must be -1;
// - content-length when content_length is above zero, or 0 when the method
//   allows a body (request_body_allowed); a positive length for GET or HEAD
//   is .Invalid_Content_Length;
// - the caller's headers, names validated and lowercased into scratch, host
//   and content-length dropped. A name response_header_forbidden_h2_h3
//   refuses is .Reserved_Header, except te with the value trailers
//   (RFC 9113 section 8.2.2). A value that starts or ends with SP or HTAB
//   would be malformed (RFC 9113 section 8.2.1, RFC 9114 section 4.2) and is
//   .Invalid_Header.
//
// Names, the content-length digits and a rewritten path live in scratch;
// values borrow request. request.body and request.trailers are ignored. Errors:
// .Invalid_URL, .Invalid_Method, .Invalid_Header, .Reserved_Header,
// .Invalid_Content_Length, .Header_Limit (out is too small) and
// .Destination_Undersized (scratch is too small).
//
// Lifted from surf's h2_fields, field_name_lower and h2_name_forbidden
// (src/http2.odin:1091-1152, 1185-1205, 1835-1850), which only allowed https
// and refused every te.
request_fields :: proc(
	request: Request,
	scratch: []u8,
	out: []Header,
	content_length: i64 = -1,
	protocol := "",
) -> (
	count: int,
	error: Error,
) {
	url, parsed := url_parse(request.url)
	if parsed != nil {
		return 0, .Invalid_URL
	}
	method := "CONNECT"
	if protocol == "" {
		method = method_text(request.method)
		if method == "" {
			return 0, .Invalid_Method
		}
	} else if !header_name_valid(protocol) {
		return 0, .Invalid_Header
	}
	if content_length < -1 || protocol != "" && content_length != -1 {
		return 0, .Invalid_Content_Length
	}
	body_allowed := protocol == "" && request_body_allowed(request.method)
	if content_length > 0 && !body_allowed {
		return 0, .Invalid_Content_Length
	}

	used := 0
	push :: proc(out: []Header, count: ^int, name, value: string) -> bool {
		if count^ >= len(out) {
			return false
		}
		out[count^] = {name, value}
		count^ += 1
		return true
	}
	stash :: proc(scratch: []u8, used: ^int, parts: ..string) -> (string, bool) {
		start := used^
		for part in parts {
			if len(part) > len(scratch) - used^ {
				return "", false
			}
			used^ += copy(scratch[used^:], part)
		}
		return string(scratch[start:used^]), true
	}

	scheme := "https" if url.secure else "http"
	path := url.target
	if path == "" {
		path = "/"
	} else if path[0] != '/' {
		rewritten, fits := stash(scratch, &used, "/", path)
		if !fits {
			return 0, .Destination_Undersized
		}
		path = rewritten
	}
	if !push(out, &count, ":method", method) ||
	   !push(out, &count, ":scheme", scheme) ||
	   !push(out, &count, ":authority", url.authority) ||
	   !push(out, &count, ":path", path) {
		return 0, .Header_Limit
	}
	if protocol != "" && !push(out, &count, ":protocol", protocol) {
		return 0, .Header_Limit
	}
	if content_length > 0 || content_length == 0 && body_allowed {
		digits: [20]u8
		text, fits := stash(scratch, &used, strconv.write_int(digits[:], content_length, 10))
		if !fits {
			return 0, .Destination_Undersized
		}
		if !push(out, &count, "content-length", text) {
			return 0, .Header_Limit
		}
	}

	for header in request.headers {
		if !header_name_valid(header.name) || !header_value_valid(header.value) || request_field_value_padded(header.value) {
			return 0, .Invalid_Header
		}
		if strings.equal_fold(header.name, "host") || strings.equal_fold(header.name, "content-length") {
			continue
		}
		if response_header_forbidden_h2_h3(header.name) &&
		   !(strings.equal_fold(header.name, "te") && strings.equal_fold(strings.trim(header.value, " \t"), "trailers")) {
			return 0, .Reserved_Header
		}
		if len(header.name) > len(scratch) - used {
			return 0, .Destination_Undersized
		}
		start := used
		for c in transmute([]u8)header.name {
			scratch[used] = c + 32 if c >= 'A' && c <= 'Z' else c
			used += 1
		}
		if !push(out, &count, string(scratch[start:used]), header.value) {
			return 0, .Header_Limit
		}
	}

	return count, {}
}

// True when value starts or ends with SP or HTAB, which an HTTP/2 or HTTP/3
// field value must not (RFC 9113 section 8.2.1, RFC 9114 section 4.2).
@(private)
request_field_value_padded :: proc(value: string) -> bool {
	if len(value) == 0 {
		return false
	}
	first, last := value[0], value[len(value) - 1]

	return first == ' ' || first == '\t' || last == ' ' || last == '\t'
}
