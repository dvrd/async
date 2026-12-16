package http

import "core:strconv"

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
		if method == "" || request.method == .CONNECT {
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

		out[count^] = { name, value }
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

	if !push(out, &count, ":method", method) { return 0, .Header_Limit }
	if !push(out, &count, ":scheme", scheme) { return 0, .Header_Limit }
	if !push(out, &count, ":authority", url.authority) { return 0, .Header_Limit }
	if !push(out, &count, ":path", path) { return 0, .Header_Limit }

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
		value := header_value_trim(header.value)

		if !header_name_valid(header.name) || !header_value_valid(value) {
			return 0, .Invalid_Header
		}

		if ascii_equal_fold(header.name, "host") { continue }
		if ascii_equal_fold(header.name, "content-length") { continue }

		if response_header_forbidden_h2_h3(header.name) &&
		   !(ascii_equal_fold(header.name, "te") && ascii_equal_fold(value, "trailers")) {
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

		if !push(out, &count, string(scratch[start:used]), value) {
			return 0, .Header_Limit
		}
	}

	return count, {}
}
