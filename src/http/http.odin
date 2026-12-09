package http

import "core:strings"
import "core:mem"
import "core:net"
import "core:time"

MAX_HEADER_SIZE :: 16384
MAX_HEADERS :: 128
// The most a received HTTP/1.1 field section (a request or response head, or
// a chunked body's trailers) may be configured to take in octets, and the
// most field lines a request head or a trailer section may be configured to
// take; a response head holds MAX_HEADERS field lines (v1.Response_Head).
// Real sites send Set-Cookie and CSP heads above MAX_HEADER_SIZE; Envoy's
// ceiling is about 60 KiB, Go's server default 1 MiB.
MAX_RECEIVED_HEADER_SIZE :: 64 * 1024
MAX_RECEIVED_HEADERS :: 256
MAX_BODY_SIZE :: 64 << 20
DEFAULT_MAX_BODY_SIZE :: 8 << 20
MAX_REDIRECTS :: 5

Method :: enum {
	GET,
	POST,
	PATCH,
	HEAD,
	PUT,
	DELETE,
	OPTIONS,
}

Header :: struct {
	name, value: string,
}

URL :: struct {
	// All strings borrow input. host excludes IPv6 brackets/port;
	// authority retains them for Host. Empty target means '/'.
	scheme, host, authority, target: string,
	port:                            int,
	secure:                          bool,
}

HTTP_Error :: enum {
	None,
	Invalid_URL,
	Insecure_URL,
	Invalid_Config,
	Invalid_Method,
	Invalid_Header,
	Reserved_Header,
	Header_Incomplete,
	Header_Oversized,
	Header_Limit,
	Invalid_Status,
	Conflicting_Framing,
	Unsupported_Transfer_Encoding,
	Invalid_Content_Length,
	Invalid_Chunk,
	Invalid_Trailer,
	Body_Oversized,
	Unexpected_EOF,
	No_Progress,
	Destination_Undersized,
	Overlapping_Buffers,
	IO_Failed,
	Deadline_Failed,
	Too_Many_Informational,
	Content_Decoding_Failed,
}

// Parse an If-None-Match field without allocation. Entity tags use weak
// comparison for GET/HEAD. A malformed field must not produce a partial match.
// Repeated field lines must be combined by the caller ("*" is only valid alone).
if_none_match :: proc(value, current: string) -> (matches, valid: bool) {
	trimmed := strings.trim(value, " \t")

	if trimmed == "*" {
		return true, true
	}

	remaining := trimmed
	seen := false
	// Weak comparison ignores the weakness indicator on both sides.
	opaque := strings.trim_prefix(current, "W/")

	for len(remaining) > 0 {
		remaining = strings.trim_left(remaining, " \t,")
		if len(remaining) == 0 {
			break
		}

		if strings.has_prefix(remaining, "W/") {
			remaining = remaining[2:]
		}

		if len(remaining) == 0 || remaining[0] != '"' {
			return false, false
		}

		end := 1

		for end < len(remaining) && remaining[end] != '"' {
			c := remaining[end]

			if !(c == 0x21 || (c >= 0x23 && c <= 0x7e) || c >= 0x80) {
				return false, false
			}

			end += 1
		}

		if end == len(remaining) {
			return false, false
		}

		seen = true
		matches = matches || remaining[:end + 1] == opaque
		remaining = strings.trim_left(remaining[end + 1:], " \t")
		if len(remaining) > 0 && remaining[0] != ',' {
			return false, false
		}
	}

	return matches, seen
}

header_name_valid :: proc(s: string) -> bool {
	if len(s) == 0 {
		return false
	}

	for i in 0 ..< len(s) {
		if !token_octets[s[i]] {
			return false
		}
	}

	return true
}

// True for a response field that HTTP/2 and HTTP/3 forbid (RFC 9113 section
// 8.2.2, RFC 9114 section 4.2): the connection-specific fields connection,
// proxy-connection, keep-alive, upgrade, transfer-encoding and te, in any case,
// and every name starting with ':', which only the adapter writes as a
// pseudo-header. content-length is not listed: each adapter decides itself
// whether it writes the field from the response head.
response_header_forbidden_h2_h3 :: proc(name: string) -> bool {
	if len(name) > 0 && name[0] == ':' {
		return true
	}

	for forbidden in (
		[?]string{
			"connection",
			"proxy-connection",
			"keep-alive",
			"upgrade",
			"transfer-encoding",
			"te",
		}

	) {
		if ascii_equal_fold(name, forbidden) {
			return true
		}
	}

	return false
}

// True for a field name that may not appear in a trailer section, sent or
// received, on HTTP/1.1, HTTP/2 and HTTP/3 alike: the fields that frame the
// message (content-length, transfer-encoding, trailer, te, connection,
// keep-alive, proxy-connection, upgrade, content-encoding, content-type,
// content-range), route it (host, location, max-forwards, cache-control,
// pragma), modify the request (expect, range, if-match, if-none-match,
// if-modified-since, if-unmodified-since, if-range), authenticate it
// (authorization, proxy-authorization, www-authenticate,
// proxy-authenticate) or carry cookies (cookie, set-cookie). RFC 9110
// section 6.5.1: a sender MUST NOT generate a trailer field whose definition
// does not permit it there, and names the kinds of field whose evaluation is
// necessary before the content is received (framing, routing,
// authentication, request modifiers, response controls, content format).
// Compared in any case.
trailer_field_forbidden :: proc(name: string) -> bool {
	for forbidden in ([?]string {
			"content-length",
			"transfer-encoding",
			"trailer",
			"te",
			"connection",
			"keep-alive",
			"proxy-connection",
			"upgrade",
			"content-encoding",
			"content-type",
			"content-range",
			"host",
			"location",
			"max-forwards",
			"cache-control",
			"pragma",
			"expect",
			"range",
			"if-match",
			"if-none-match",
			"if-modified-since",
			"if-unmodified-since",
			"if-range",
			"authorization",
			"proxy-authorization",
			"www-authenticate",
			"proxy-authenticate",
			"cookie",
			"set-cookie",
		}) {
		if ascii_equal_fold(name, forbidden) {
			return true
		}
	}

	return false
}

header_value_valid :: proc(s: string) -> bool {
	for i in 0 ..< len(s) {
		c := s[i]

		if c < 32 && c != 9 || c == 127 {
			return false
		}
	}

	return true
}

// value without the SP and HTAB at either end, which are optional whitespace
// around a field value and not part of it (RFC 9110 section 5.5). The result
// is a subslice of value: nothing is copied. Every encoder of an outgoing
// field section sends this form, so a padded value that a handler or a
// client sets goes out the same over HTTP/1.1, HTTP/2 and HTTP/3, where a
// padded value would be malformed (RFC 9113 section 8.2.1, RFC 9114 section
// 4.2). Other bytes are left for header_value_valid to judge.
header_value_trim :: proc(value: string) -> string {
	return trim_ows(value)
}

method_text :: proc(method: Method) -> string {
	switch method {
	case .GET:
		return "GET"
	case .POST:
		return "POST"
	case .PATCH:
		return "PATCH"
	case .HEAD:
		return "HEAD"
	case .PUT:
		return "PUT"
	case .DELETE:
		return "DELETE"
	case .OPTIONS:
		return "OPTIONS"
	}

	return ""
}

// This native client deliberately declines GET/HEAD request content.
request_body_allowed :: proc(method: Method) -> bool {
	return method != .GET && method != .HEAD
}

// HEAD advertises representation headers without transferring response bytes.
// A 304 can carry representation metadata but never message content.
response_body_allowed :: proc(status: int, request_method: string = "") -> bool {
	return request_method != "HEAD" && status >= 200 && status != 204 && status != 304
}

Byte_Range_Kind :: enum {
	Ignore,
	Partial,
	Unsatisfiable,
}

Byte_Range :: struct {
	kind:          Byte_Range_Kind,
	start, length: i64,
}

// Single byte range policy. Unknown units, malformed input and multi-ranges are
// ignored in their entirety (send the ordinary representation). Decimal values
// saturate instead of overflowing, including arbitrarily large suffix lengths.
byte_range :: proc(raw_value: string, size: i64) -> Byte_Range {
	if size < 0 || len(raw_value) > 1024 {
		return {}
	}

	value := strings.trim(raw_value, " \t")
	equal := strings.index_byte(value, '=')

	if equal < 0 || !ascii_equal_fold(value[:equal], "bytes") {
		return {}
	}

	spec := value[equal + 1:]
	dash := strings.index_byte(spec, '-')

	if dash < 0 {
		return {}
	}

	left, right := spec[:dash], spec[dash + 1:]

	if len(left) == 0 {
		suffix, ok := range_decimal(right)

		if !ok {
			return {}
		}

		if suffix == 0 || size == 0 {
			return { kind = .Unsatisfiable }
		}

		length := min(size, suffix)

		return { .Partial, size - length, length }
	}

	first, valid := range_decimal(left)

	if !valid {
		return {}
	}

	last := max(i64(0), size - 1)

	if len(right) > 0 {
		parsed, ok := range_decimal(right)

		if !ok || range_decimal_less(right, left) {
			return {}
		}

		last = min(last, parsed)
	}

	if first >= size {
		return { kind = .Unsatisfiable }
	}

	return { .Partial, first, last - first + 1 }
}

range_decimal :: proc(value: string) -> (i64, bool) {
	if len(value) == 0 {
		return 0, false
	}

	result: i64

	for c in value {
		if !is_digit(c) {
			return 0, false
		}

		digit := i64(c - '0')

		if result > (max(i64) - digit) / 10 {
			result = max(i64)
		} else {
			result = result * 10 + digit
		}
	}

	return result, true
}

range_decimal_less :: proc(left, right: string) -> bool {
	a := strings.trim_left(left, "0")
	b := strings.trim_left(right, "0")

	if len(a) != len(b) {
		return len(a) < len(b)
	}

	for i in 0 ..< len(a) {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}

	return false
}

// Semantic response metadata, independent of HTTP-version framing. -1 means
// unknown content length. HEAD/304 may describe representation length without
// carrying that content. Adapters own framing; callers cannot override it in
// headers. Header strings borrow their owner until an exchange snapshots them.
Response_Head :: struct {
	status:         int,
	headers:        []Header,
	content_length: i64,
}

// upgrade admits an Upgrade field: only an HTTP/1.1 adapter sets it, for the
// 426 response that must carry one (RFC 9110 section 15.5.22).
response_head_validate :: proc(
	head: Response_Head,
	max_bytes := MAX_HEADER_SIZE,
	max_headers := MAX_HEADERS,
	upgrade := false,
) -> Error {
	if head.status < 100 || head.status > 599 {
		return .Invalid_Status
	}

	if head.content_length < -1 {
		return .Invalid_Content_Length
	}

	// No content in a 1xx or 204 (RFC 9110 section 8.6), nor in a 205: "a
	// server MUST NOT generate content in a 205 response" (section 15.3.6).
	if (head.status < 200 || head.status == 204 || head.status == 205) && head.content_length > 0 {
		return .Invalid_Content_Length
	}

	if max_bytes < 0 { return .Invalid_Config }
	if max_bytes > MAX_HEADER_SIZE { return .Invalid_Config }
	if max_headers < 0 { return .Invalid_Config }
	if max_headers > MAX_HEADERS { return .Invalid_Config }

	if len(head.headers) > max_headers {
		return .Header_Limit
	}

	remaining := max_bytes

	for header in head.headers {
		if !header_name_valid(header.name) || !header_value_valid(header.value) {
			return .Invalid_Header
		}

		for name in ([?]string {
				"Content-Length",
				"Transfer-Encoding",
				"Connection",
				"Keep-Alive",
				"Proxy-Connection",
				"Upgrade",
				"Trailer",
				"TE",
			}) {
			if ascii_equal_fold(header.name, name) {
				if upgrade && name == "Upgrade" && trim_ows(header.value) != "" {
					continue
				}

				return .Reserved_Header
			}
		}

		// Check each subtraction before adding lengths; no untrusted sum can
		// overflow while determining metadata allocation or wire-size bounds.
		if len(header.name) > remaining {
			return .Header_Oversized
		}

		remaining -= len(header.name)

		if len(header.value) > remaining {
			return .Header_Oversized
		}

		remaining -= len(header.value)

		if remaining < 4 {
			return .Header_Oversized
		}

		remaining -= 4 // ': ' and CRLF on the HTTP/1 wire
	}

	return {}
}

HTTP_Status :: enum i32 {
	None                            = 0,
	Continue                        = 100,
	Switching_Protocols             = 101,
	Early_Hints                     = 103,
	OK                              = 200,
	Created                         = 201,
	Accepted                        = 202,
	No_Content                      = 204,
	Partial_Content                 = 206,
	Moved_Permanently               = 301,
	Found                           = 302,
	See_Other                       = 303,
	Not_Modified                    = 304,
	Temporary_Redirect              = 307,
	Permanent_Redirect              = 308,
	Bad_Request                     = 400,
	Unauthorized                    = 401,
	Forbidden                       = 403,
	Not_Found                       = 404,
	Method_Not_Allowed              = 405,
	Not_Acceptable                  = 406,
	Request_Timeout                 = 408,
	Conflict                        = 409,
	Gone                            = 410,
	Length_Required                 = 411,
	Precondition_Failed             = 412,
	Content_Too_Large               = 413,
	URI_Too_Long                    = 414,
	Unsupported_Media_Type          = 415,
	Range_Not_Satisfiable           = 416,
	Expectation_Failed              = 417,
	Unprocessable_Content           = 422,
	Upgrade_Required                = 426,
	Too_Many_Requests               = 429,
	Request_Header_Fields_Too_Large = 431,
	Internal_Server_Error           = 500,
	Not_Implemented                 = 501,
	Bad_Gateway                     = 502,
	Service_Unavailable             = 503,
	Gateway_Timeout                 = 504,
	HTTP_Version_Not_Supported      = 505,
}

status_text :: proc(status: HTTP_Status) -> string {
	switch status {
	case .None:
		return ""
	case .Continue:
		return "100 Continue"
	case .Switching_Protocols:
		return "101 Switching Protocols"
	case .Early_Hints:
		return "103 Early Hints"
	case .OK:
		return "200 OK"
	case .Created:
		return "201 Created"
	case .Accepted:
		return "202 Accepted"
	case .No_Content:
		return "204 No Content"
	case .Partial_Content:
		return "206 Partial Content"
	case .Moved_Permanently:
		return "301 Moved Permanently"
	case .Found:
		return "302 Found"
	case .See_Other:
		return "303 See Other"
	case .Not_Modified:
		return "304 Not Modified"
	case .Temporary_Redirect:
		return "307 Temporary Redirect"
	case .Permanent_Redirect:
		return "308 Permanent Redirect"
	case .Bad_Request:
		return "400 Bad Request"
	case .Unauthorized:
		return "401 Unauthorized"
	case .Forbidden:
		return "403 Forbidden"
	case .Not_Found:
		return "404 Not Found"
	case .Method_Not_Allowed:
		return "405 Method Not Allowed"
	case .Not_Acceptable:
		return "406 Not Acceptable"
	case .Request_Timeout:
		return "408 Request Timeout"
	case .Conflict:
		return "409 Conflict"
	case .Gone:
		return "410 Gone"
	case .Length_Required:
		return "411 Length Required"
	case .Precondition_Failed:
		return "412 Precondition Failed"
	case .Content_Too_Large:
		return "413 Content Too Large"
	case .URI_Too_Long:
		return "414 URI Too Long"
	case .Unsupported_Media_Type:
		return "415 Unsupported Media Type"
	case .Range_Not_Satisfiable:
		return "416 Range Not Satisfiable"
	case .Expectation_Failed:
		return "417 Expectation Failed"
	case .Unprocessable_Content:
		return "422 Unprocessable Content"
	case .Upgrade_Required:
		return "426 Upgrade Required"
	case .Too_Many_Requests:
		return "429 Too Many Requests"
	case .Request_Header_Fields_Too_Large:
		return "431 Request Header Fields Too Large"
	case .Internal_Server_Error:
		return "500 Internal Server Error"
	case .Not_Implemented:
		return "501 Not Implemented"
	case .Bad_Gateway:
		return "502 Bad Gateway"
	case .Service_Unavailable:
		return "503 Service Unavailable"
	case .Gateway_Timeout:
		return "504 Gateway Timeout"
	case .HTTP_Version_Not_Supported:
		return "505 HTTP Version Not Supported"
	}

	return ""
}

Request :: struct {
	method:   Method,
	url:      string,
	headers:  []Header,
	trailers: []Header,
	body:     []u8,
}

// Protocol diagnostics contain no connection, TLS or socket state.
// The package's error. An allocation that failed reports the allocator's own
// error; everything else is an HTTP_Error.
Error :: union #shared_nil {
	HTTP_Error,
	mem.Allocator_Error,
}

// Strict origin-form URL parser. The scheme is http (port 80), https (port
// 443), ws (port 80, a WebSocket URL as RFC 6455 section 3 names it) or wss
// (secure, port 443), compared case-insensitively and kept as written in
// URL.scheme. A ws or wss URL names the endpoint of an upgrade or extended
// CONNECT request, not a plain HTTP request: the clients refuse it
// (url_is_websocket).
// No userinfo, fragments, bare IPv6, control bytes, non-ASCII/IRI conversion
// or malformed percent escapes are accepted.
url_parse :: proc(src: string) -> (url: URL, err: Error) {
	if len(src) > MAX_HEADER_SIZE {
		return {}, .Invalid_URL
	}

	separator := strings.index(src, "://")

	if separator < 0 {
		return {}, .Invalid_URL
	}

	url.scheme = src[:separator]

	if ascii_equal_fold(url.scheme, "https") || ascii_equal_fold(url.scheme, "wss") {
		url.secure, url.port = true, 443
	} else if ascii_equal_fold(url.scheme, "http") || ascii_equal_fold(url.scheme, "ws") {
		url.port = 80
	} else {
		return {}, .Invalid_URL
	}

	rest := src[separator + 3:]
	end := strings.index_any(rest, "/?")

	if end < 0 {
		end = len(rest)
	}

	url.authority, url.target = rest[:end], rest[end:]

	if authority_error := url_authority_parse(&url); authority_error != nil {
		return {}, authority_error
	}

	if !url_target_valid(url.target) {
		return {}, .Invalid_URL
	}

	return url, {}
}

// Whether url is a WebSocket URL (scheme ws or wss, compared
// case-insensitively). url_parse accepts one, but it is no plain HTTP
// request: the unified, HTTP/1.1, HTTP/2 and HTTP/3 clients refuse it for a
// request with .Invalid_URL.
url_is_websocket :: proc(url: URL) -> bool {
	return ascii_equal_fold(url.scheme, "ws") || ascii_equal_fold(url.scheme, "wss")
}

// Exactly four dec-octets separated by dots (RFC 3986 IPv4address).
ipv4_tail_valid :: proc(text: string) -> bool {
	parts, digits, value := 0, 0, 0

	for i in 0 ..= len(text) {
		if i < len(text) && text[i] != '.' {
			c := text[i]

			// No digit follows a leading zero.
			if c < '0' || c > '9' || digits == 3 || digits > 0 && value == 0 {
				return false
			}

			value = value * 10 + int(c - '0')
			digits += 1
			continue
		}

		if digits == 0 || value > 255 {
			return false
		}

		parts += 1
		digits, value = 0, 0
	}

	return parts == 4
}

url_authority_parse :: proc(url: ^URL) -> Error {
	if len(url.authority) == 0 || len(url.authority) > 320 {
		return .Invalid_URL
	}

	// By octet: a non-ASCII one is forbidden, as any rune past ASCII is.
	for i in 0 ..< len(url.authority) {
		if is_authority_forbidden(rune(url.authority[i])) {
			return .Invalid_URL
		}
	}

	port_text := ""

	if url.authority[0] == '[' {
		closing := strings.index_byte(url.authority, ']')

		if closing < 0 {
			return .Invalid_URL
		}

		url.host = url.authority[1:closing]

		// The address parser reads an embedded IPv4 tail the way inet_aton
		// does (three parts, a trailing dot). RFC 3986 allows only four
		// dec-octets there, so the tail is checked first.
		if strings.contains_rune(url.host, '.') &&
		   !ipv4_tail_valid(url.host[strings.last_index_byte(url.host, ':') + 1:]) {
			return .Invalid_URL
		}

		if _, valid := net.parse_ip6_address(url.host); !valid {
			return .Invalid_URL
		}

		if closing + 1 < len(url.authority) {
			if url.authority[closing + 1] != ':' {
				return .Invalid_URL
			}

			port_text = url.authority[closing + 2:]

			if len(port_text) == 0 {
				return .Invalid_URL
			}
		}

	} else {
		colon := strings.index_byte(url.authority, ':')
		url.host = url.authority

		if colon >= 0 {
			url.host, port_text = url.authority[:colon], url.authority[colon + 1:]

			if len(port_text) == 0 {
				return .Invalid_URL
			}
		}

		if !url_hostname_valid(url.host) {
			return .Invalid_URL
		}
	}

	if len(port_text) > 0 {
		port := 0

		for i in 0 ..< len(port_text) {
			if !is_digit(port_text[i]) {
				return .Invalid_URL
			}

			port = port * 10 + int(port_text[i] - '0')

			if port > 65535 {
				return .Invalid_URL
			}
		}

		if port == 0 {
			return .Invalid_URL
		}

		url.port = port
	}

	return {}
}

url_hostname_valid :: proc(host: string) -> bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}

	label_start := 0

	// By octet: a label takes ASCII only, so a non-ASCII octet fails as any
	// rune past ASCII does.
	for i in 0 ..< len(host) {
		c := host[i]

		if c == '.' {
			if i == label_start || i - label_start > 63 || host[i - 1] == '-' {
				return false
			}

			label_start = i + 1
			continue
		}

		// Labels take letters, digits, '-' (not first or last), and '_' and
		// '~', which RFC 3986 reg-name allows and real names use ("_dmarc",
		// service labels): Go and Envoy accept them in Host too.
		if !(is_alphanumeric(c) || c == '-' || c == '_' || c == '~') { return false }
		if (i == label_start && c == '-') { return false }
	}

	if label_start == len(host) || len(host) - label_start > 63 || host[len(host) - 1] == '-' {
		return false
	}

	return true
}

// url_target_valid reports whether target, the path and query of a URL a
// client of this library sends, is a valid request-target by RFC 3986: no
// '\\', no '#', no control or non-ASCII octet, and every '%' followed by two
// hex digits. It is stricter than request_target_valid, the rule the three
// servers apply to what they receive, which lets a bare '%' and a '\\' in the
// query through because browsers send them (RFC 9110 section 2.2: be
// conservative in what is sent, liberal in what is accepted). A consumer that
// forwards a received target verbatim through the client percent-encodes
// those octets first.
url_target_valid :: proc(target: string) -> bool {
	for i := 0; i < len(target); i += 1 {
		c := target[i]

		if is_target_forbidden(c) {
			return false
		}

		if c == '%' {
			if i + 2 >= len(target) { return false }
			if hex_digit(target[i + 1]) < 0 { return false }
			if hex_digit(target[i + 2]) < 0 { return false }

			i += 2
		}
	}

	return true
}

// request_target_valid reports whether path_and_query, the path and query of
// a request target as HTTP/1.1's origin-form, HTTP/2's :path and HTTP/3's
// :path carry it (the scheme and authority already split off), holds only
// octets every party on a request chain reads the same way. One rule for the
// three protocols, permissive ASCII:
//
// - Printable ASCII 0x21-0x7E passes, '#' excepted: origin-form has no
//   fragment (RFC 9112 section 3.2, RFC 9113 section 8.3.1), and parties
//   disagree about whether it ends the path.
// - '\' passes only after the first '?'. In the path a browser reads it as
//   '/' and never sends it raw; in the query it is data.
// - SP, the control octets, DEL and any octet >= 0x80 never pass: they split
//   requests or have no agreed charset.
// - '%' is an octet like any other: "%GG" and a lone '%', which browsers send,
//   pass. The target stays undecoded, so "%00", "%2F" and "%2E" reach the
//   handler as written.
//
// Browsers and common clients send '[' ']' '|' '^' '`' '{' '}' '"' '<' '>'
// raw, so they pass although RFC 3986 would percent-encode them (RFC 9112
// section 3.2 asks for 400 with SHOULD, not MUST). The asterisk-form "*" is
// the caller's to recognise first. A refused target is 400 on HTTP/1.1,
// PROTOCOL_ERROR on HTTP/2 and H3_MESSAGE_ERROR on HTTP/3.
request_target_valid :: proc(path_and_query: string) -> bool {
	query := false

	for i in 0 ..< len(path_and_query) {
		c := path_and_query[i]

		if c < 0x21 || c > 0x7E || c == '#' || (c == '\\' && !query) {
			return false
		}

		if c == '?' {
			query = true
		}
	}

	return true
}

hex_digit :: proc(c: u8) -> int {
	switch c {
	case '0' ..= '9':
		return cast(int)(c - '0')
	case 'a' ..= 'f':
		return cast(int)(c - 'a') + 10
	case 'A' ..= 'F':
		return cast(int)(c - 'A') + 10
	}

	return -1
}

// The length of an IMF-fixdate, "Sun, 06 Nov 1994 08:49:37 GMT".
DATE_LENGTH :: 29

// Writes t as an IMF-fixdate (RFC 9110 section 5.6.7), the form of the Date
// field an origin server with a clock MUST send in every non-1xx response
// (section 6.6.1), into dst and returns it. dst holds at least DATE_LENGTH
// bytes, else the result is empty. A year past 9999 keeps its last four
// digits.
date_format :: proc(dst: []u8, t: time.Time) -> string {
	if len(dst) < DATE_LENGTH {
		return ""
	}

	DAYS :: [7]string{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" }
	MONTHS :: [12]string{
		"Jan",
		"Feb",
		"Mar",
		"Apr",
		"May",
		"Jun",
		"Jul",
		"Aug",
		"Sep",
		"Oct",
		"Nov",
		"Dec",
	}

	year, month, day := time.date(t)
	hour, minute, second := time.clock(t)
	days, months := DAYS, MONTHS
	two :: proc(dst: []u8, value: int) {
		dst[0] = u8('0' + value / 10 % 10)
		dst[1] = u8('0' + value % 10)
	}

	copy(dst[0:3], days[int(time.weekday(t))])
	copy(dst[3:5], ", ")
	two(dst[5:7], day)
	dst[7] = ' '
	copy(dst[8:11], months[int(month) - 1])
	dst[11] = ' '
	year = abs(year) % 10000
	two(dst[12:14], year / 100)
	two(dst[14:16], year)
	dst[16] = ' '
	two(dst[17:19], hour)
	dst[19] = ':'
	two(dst[20:22], minute)
	dst[22] = ':'
	two(dst[23:25], second)
	copy(dst[25:29], " GMT")

	return string(dst[:DATE_LENGTH])
}

// One thread's Date field: the IMF-fixdate of the second it was formatted for.
Date_Cache :: struct {
	second: i64,
	text:   [DATE_LENGTH]u8,
}

// Writes t as an IMF-fixdate into dst and returns it, as date_format does, but
// formats it into cache only when t falls in another second than the cached
// one: a server stamps every response, and the field changes once a second.
date_cached :: proc(dst: []u8, cache: ^Date_Cache, t: time.Time) -> string {
	if len(dst) < DATE_LENGTH {
		return ""
	}

	second := time.to_unix_seconds(t)

	if cache.text[0] == 0 || cache.second != second {
		date_format(cache.text[:], t)
		cache.second = second
	}

	copy(dst, cache.text[:])

	return string(dst[:DATE_LENGTH])
}
