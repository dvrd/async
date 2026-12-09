package v1

import http "shared:async/http"
import "core:bytes"
import "core:mem"
import "core:strconv"
import "core:strings"

Framing :: enum {
	None,
	Length,
	Chunked,
	EOF,
}

Response_Head :: struct {
	status:         int,
	headers:        [http.MAX_HEADERS]http.Header,
	header_count:   int,
	framing:        Framing,
	content_length: u64,
	// The message carried Content-Length and Transfer-Encoding; the connection
	// must close after it (RFC 9112 section 6.3).
	length_overridden: bool,
	// Borrows the validated status-line bytes, like header strings.
	version:        string,
}

// RFC 9112 sections 4-7. http.Header names/values borrow src. Ambiguous
// framing, duplicate Content-Length and unsupported transfer codings fail
// closed. An obs-fold inside the field section is unfolded in src itself:
// its CRLF becomes two SP octets, as a user agent MUST do before it reads
// the value (RFC 9112 section 5.2); a line that starts with whitespace right
// after the status line folds nothing and is refused. Trailing body bytes
// remain available at consumed. A head takes at most
// http.MAX_RECEIVED_HEADER_SIZE octets and http.MAX_HEADERS fields; the
// caller bounds it further.
response_header_decode :: proc(src: []u8) -> (head: Response_Head, consumed: int, err: http.Error) {
	end := bytes.index(src, []u8{ 13, 10, 13, 10 })

	// A bare LF ends no line here (bare_lf_index): a status line cut by one is
	// .Invalid_Status, a field line .Invalid_Header, and either fails at once
	// rather than waiting for a CRLF CRLF.
	if bare := bare_lf_index(cast(string)(src if end < 0 else src[:end + 4])); bare >= 0 {
		if bytes.index(src[:bare], []u8{ 13, 10 }) < 0 {
			return {}, 0, .Invalid_Status
		}

		return {}, 0, .Invalid_Header
	}

	if end < 0 {
		if len(src) >= http.MAX_RECEIVED_HEADER_SIZE {
			return {}, 0, .Header_Oversized
		}

		return {}, 0, .Header_Incomplete
	}

	consumed = end + 4

	if consumed > http.MAX_RECEIVED_HEADER_SIZE {
		return {}, 0, .Header_Oversized
	}

	line_end := bytes.index(src[:consumed], []u8{ 13, 10 })
	status, status_error := response_status_decode(cast(string)src[:line_end])

	if status_error != nil {
		return {}, 0, status_error
	}

	head.status = status
	head.version = cast(string)src[:8]
	// A later HTTP/1.x response is processed as HTTP/1.1 (RFC 9110 section
	// 2.5).
	if head.version != HTTP_VERSION && head.version != HTTP_VERSION_1_0 {
		head.version = HTTP_VERSION
	}

	for i := line_end + 2; i + 2 < consumed; i += 1 {
		if src[i] == 13 && src[i + 1] == 10 && (src[i + 2] == ' ' || src[i + 2] == '\t') {
			src[i], src[i + 1] = ' ', ' '
		}
	}

	if fields_error := response_fields_decode(&head, src[:consumed], line_end + 2);
	   fields_error != nil {
		return {}, 0, fields_error
	}

	if !http.response_body_allowed(head.status) {
		head.framing = .None
	}

	return head, consumed, {}
}

// status-line = HTTP-version SP status-code SP [ reason-phrase ] (RFC 9112
// section 4). A line that ends after the status code, without the second SP,
// is taken as an empty reason phrase, as most clients do.
// The status is 100-999.
response_status_decode :: proc(line: string) -> (int, http.Error) {
	if len(line) < 12 { return 0, .Invalid_Status }

	if (line[:8] != HTTP_VERSION_1_0 && !version_minor_above_0(line[:8])) {
		return 0, .Invalid_Status
	}

	if line[8] != ' ' { return 0, .Invalid_Status }

	if len(line) > 12 && line[12] != ' ' {
		return 0, .Invalid_Status
	}

	reason := line[13:] if len(line) > 13 else ""

	for c in line[9:12] {
		if !http.is_digit(c) {
			return 0, .Invalid_Status
		}
	}

	status :=
		cast(int)(line[9] - '0') * 100 +
		cast(int)(line[10] - '0') * 10 +
		cast(int)(line[11] - '0')

	// RFC 9110 section 15: a code outside 100..599 is invalid, and a client
	// SHOULD process it as a 5xx. A three-digit 600-999 is therefore a final
	// response, handed over as sent and framed like any 5xx; 000-099 has no
	// class to fall back on and fails.
	if status < 100 || !http.header_value_valid(reason) {
		return 0, .Invalid_Status
	}

	return status, {}
}

response_fields_decode :: proc(head: ^Response_Head, src: []u8, start: int) -> http.Error {
	at, consumed := start, len(src)
	has_length, has_transfer := false, false
	head.framing = .EOF

	for at < consumed - 2 {
		n := bytes.index(src[at:consumed], []u8{ 13, 10 })

		if n < 0 {
			return .Invalid_Header
		}

		h, e := header_line_decode(cast(string)src[at:at + n])

		if e != nil {
			return e
		}

		if head.header_count == http.MAX_HEADERS {
			return .Header_Limit
		}

		head.headers[head.header_count] = h
		head.header_count += 1
		at += n + 2

		if http.ascii_equal_fold(h.name, "Content-Length") {
			if has_length {
				return .Conflicting_Framing
			}

			has_length = true

			if len(h.value) == 0 {
				return .Invalid_Content_Length
			}

			for c in h.value {
				if !http.is_digit(c) {
					return .Invalid_Content_Length
				}
			}

			v, ok := strconv.parse_u64(h.value, 10)

			if !ok {
				return .Invalid_Content_Length
			}

			head.content_length, head.framing = v, .Length
		}

		if http.ascii_equal_fold(h.name, "Transfer-Encoding") {
			if has_transfer {
				return .Conflicting_Framing
			}

			has_transfer = true

			// The same list rule as a request's: chunked alone, empty
			// elements skipped (RFC 9110 section 5.6.1).
			if _, only_chunked := request_transfer_codings(h.value); !only_chunked {
				return .Unsupported_Transfer_Encoding
			}

			head.framing = .Chunked
		}
	}

	// Transfer-Encoding overrides Content-Length (RFC 9112 section 6.3 item
	// 3): the body is read as chunked and the Content-Length field is dropped,
	// as Go and Gun do, and the connection closes after it. The server side
	// keeps refusing a request with both, where the mismatch is a smuggling
	// attempt aimed at it.
	if has_length && has_transfer {
		head.framing, head.content_length = .Chunked, 0
		head.length_overridden = true
		kept := 0

		for field in head.headers[:head.header_count] {
			if !http.ascii_equal_fold(field.name, "Content-Length") {
				head.headers[kept] = field
				kept += 1
			}
		}

		head.header_count = kept
	}

	return {}
}

request_validate :: proc(request: http.Request) -> http.Error {
	return request_validate_profile(request, false)
}

// request_validate, with the Upgrade field of the Upgrade request profile
// admitted when upgrade is set: then exactly one nonempty Upgrade field is
// required (RFC 9110 section 7.8).
request_validate_profile :: proc(request: http.Request, upgrade: bool) -> http.Error {
	if len(request.trailers) > 0 {
		return .Invalid_Config
	}

	if http.method_text(request.method) == "" {
		return .Invalid_Method
	}

	if len(request.body) > http.MAX_BODY_SIZE {
		return .Body_Oversized
	}

	if !http.request_body_allowed(request.method) && len(request.body) > 0 {
		return .Invalid_Method
	}

	if len(request.headers) > http.MAX_HEADERS - 5 {
		return .Header_Limit
	}

	upgrades := 0

	for h, i in request.headers {
		if !http.header_name_valid(h.name) { return .Invalid_Header }
		if !http.header_value_valid(http.header_value_trim(h.value)) { return .Invalid_Header }

		if upgrade && http.ascii_equal_fold(h.name, "Upgrade") {
			if http.trim_ows(h.value) == "" {
				return .Invalid_Header
			}

			upgrades += 1
		} else if reserved_header(h.name) {
			return .Reserved_Header
		} else if http.ascii_equal_fold(h.name, "TE") &&
		          !http.ascii_equal_fold(http.trim_ows(h.value), "trailers") {
			// The one connection-specific field a request may carry, with
			// the one value HTTP/2 and HTTP/3 allow (RFC 9113 section 8.2.2,
			// RFC 9114 section 4.2), in any case (RFC 9112 section 7).
			return .Reserved_Header
		}

		for previous in request.headers[:i] {
			if http.ascii_equal_fold(previous.name, h.name) {
				return .Invalid_Header
			}
		}
	}

	if upgrade && upgrades != 1 {
		return .Invalid_Header
	}

	return {}
}

request_aliases :: proc(dst: []u8, request: http.Request) -> bool {
	headers := mem.byte_slice(
		raw_data(request.headers),
		len(request.headers) * size_of(http.Header),
	)

	if bytes.alias(dst, headers) {
		return true
	}

	if bytes.alias(dst, request.body) {
		return true
	}

	if bytes.alias(dst, transmute([]u8)request.url) {
		return true
	}

	for header in request.headers {
		if bytes.alias(dst, transmute([]u8)header.name) { return true }
		if bytes.alias(dst, transmute([]u8)header.value) { return true }
	}

	return false
}

// The octets of the request head request_encode_profile writes: an empty
// accept_encoding writes no Accept-Encoding field (the caller sent its own).
request_header_size_connection :: proc(
	request: http.Request,
	method, prefix, target, authority, length_text, connection: string,
	accept_encoding: string,
) -> int {
	required := 0

	for part in ([?]string {
			method,
			" ",
			prefix,
			target,
			" HTTP/1.1\r\nHost: ",
			authority,
			"\r\nConnection: ",
			connection,
			"\r\nAccept-Encoding: " if accept_encoding != "" else "",
			accept_encoding,
			"\r\n\r\n",
		}) {
		if len(part) > http.MAX_HEADER_SIZE - required {
			return http.MAX_HEADER_SIZE + 1
		}

		required += len(part)
	}

	if http.request_body_allowed(request.method) {
		for part in ([?]string{ "Content-Length: ", length_text, "\r\n" }) {
			if len(part) > http.MAX_HEADER_SIZE - required {
				return http.MAX_HEADER_SIZE + 1
			}

			required += len(part)
		}
	}

	for header in request.headers {
		for part in ([?]string{ header.name, ": ", http.header_value_trim(header.value), "\r\n" }) {
			if len(part) > http.MAX_HEADER_SIZE - required {
				return http.MAX_HEADER_SIZE + 1
			}

			required += len(part)
		}
	}

	return required
}

// content_length >= 0 declares a streamed body with an empty request.body.
// The driver must send exactly that many bytes; -1 preserves buffered behavior.
request_encode :: proc(
	dst: []u8,
	request: http.Request,
	content_length: i64 = -1,
) -> (written: int, err: http.Error) {
	return request_encode_content(dst, request, .Close, .Identity, content_length)
}

// Content coding is explicit; callers cannot inject an unvalidated header.
// Advertising Gzip also permits identity. This only serializes negotiation:
// the caller owns bounded decoding and must validate the response coding.
Request_Accept_Encoding :: enum {
	Identity,
	Gzip,
}

// Explicit persistence and content-coding opt-in; request_encode is the Close/Identity form.
// Sizing/validation are shared and rejected destination bytes are preserved.
request_encode_content :: proc(
	dst: []u8,
	request: http.Request,
	profile: Request_Profile,
	encoding: Request_Accept_Encoding,
	content_length: i64 = -1,
) -> (
	written: int,
	err: http.Error,
) {
	accept: bit_set[http.Content_Coding]
	switch encoding {
	case .Identity:
	case .Gzip:
		accept = { .Gzip }
	case:
		return 0, .Invalid_Config
	}

	return request_encode_profile(dst, request, profile, accept, content_length)
}

// The Accept-Encoding value advertising accept: its codings, then identity,
// which is always acceptable. The Identity member adds nothing.
request_accept_encoding_value :: proc(accept: bit_set[http.Content_Coding]) -> string {
	gzip, brotli := .Gzip in accept, .Brotli in accept

	if gzip && brotli {
		return "gzip, br, identity"
	}

	if gzip {
		return "gzip, identity"
	}

	if brotli {
		return "br, identity"
	}

	return "identity"
}

// request_encode_content with the content codings to advertise as a set, for
// every request profile. Under Upgrade the caller's headers carry exactly one
// nonempty Upgrade field, written as given, and the encoder writes
// "Connection: Upgrade": a 101 then takes the connection out of HTTP/1. Every
// other reserved field stays refused under every profile.
request_encode_profile :: proc(
	dst: []u8,
	request: http.Request,
	profile: Request_Profile,
	accept: bit_set[http.Content_Coding],
	content_length: i64 = -1,
) -> (
	written: int,
	err: http.Error,
) {
	return request_encode_framed(dst, request, profile, accept, content_length, false)
}

// request_encode_profile for a body of unknown length: the head carries
// "Transfer-Encoding: chunked" in place of Content-Length, and the caller
// frames the body it sends after it with chunk_size_encode and
// chunk_last_encode (RFC 9112 section 7.1). request.body must be empty
// (.Invalid_Content_Length otherwise) and the method must allow a body
// (.Invalid_Method otherwise: GET and HEAD send none). A client must not send
// chunked to a server it knows speaks HTTP/1.0 (RFC 9112 section 7.1); one on
// a fresh connection cannot know the server's version, so that is the
// caller's to avoid.
request_encode_chunked :: proc(
	dst: []u8,
	request: http.Request,
	profile: Request_Profile,
	accept: bit_set[http.Content_Coding],
) -> (
	written: int,
	err: http.Error,
) {
	return request_encode_framed(dst, request, profile, accept, 0, true)
}

// The framing field of request_encode_chunked's head, without its CRLF.
CHUNKED_FIELD :: "Transfer-Encoding: chunked"

// The head of request_encode_profile (content_length) or of
// request_encode_chunked (chunked).
request_encode_framed :: proc(
	dst: []u8,
	request: http.Request,
	profile: Request_Profile,
	accept: bit_set[http.Content_Coding],
	content_length: i64,
	chunked: bool,
) -> (
	written: int,
	err: http.Error,
) {
	// A caller's own Accept-Encoding goes out as given, in place of the
	// encoder's; a Range request offers identity alone (RFC 9110 section
	// 15.3.7: the range of a coded representation cannot be decoded alone).
	caller_accept, ranged := http.request_coding_fields(request.headers)
	accept_encoding := ""

	if !caller_accept {
		accept_encoding = request_accept_encoding_value({} if ranged else accept)
	}

	// A sender of TE lists it in Connection (RFC 9110 section 10.1.4).
	te := request_carries_te(request.headers)
	connection := ""

	switch profile {
	case .Close:
		connection = "close, TE" if te else "close"
	case .Keep_Alive:
		connection = "keep-alive, TE" if te else "keep-alive"
	case .Upgrade:
		connection = "Upgrade, TE" if te else "Upgrade"
	case:
		return 0, .Invalid_Config
	}

	u, e := http.url_parse(request.url)

	if e != nil {
		return 0, e
	}

	if validation_error := request_validate_profile(request, profile == .Upgrade);
	   validation_error != nil {
		return 0, validation_error
	}

	if content_length < -1 || (content_length >= 0 && len(request.body) != 0) {
		return 0, .Invalid_Content_Length
	}

	if chunked && len(request.body) != 0 {
		return 0, .Invalid_Content_Length
	}

	if (content_length > 0 || chunked) && !http.request_body_allowed(request.method) {
		return 0, .Invalid_Method
	}

	declared_length := content_length

	if declared_length < 0 {
		declared_length = i64(len(request.body))
	}

	method := http.method_text(request.method)

	target := u.target

	if target == "" {
		target = "/"
	}

	prefix := ""

	if target[0] == '?' {
		prefix = "/"
	}

	length: [32]u8
	length_text := strconv.write_int(length[:], declared_length, 10)
	required := request_header_size_connection(
		request,
		method,
		prefix,
		target,
		u.authority,
		length_text,
		connection,
		accept_encoding,
	)
	if chunked && required <= http.MAX_HEADER_SIZE {
		// Transfer-Encoding takes the place of the Content-Length field.
		required += len(CHUNKED_FIELD) - len("Content-Length: ") - len(length_text)
	}

	if required > http.MAX_HEADER_SIZE {
		return 0, .Header_Oversized
	}

	if len(dst) < required {
		return 0, .Destination_Undersized
	}

	if request_aliases(dst[:required], request) {
		return 0, .Overlapping_Buffers
	}

	for part in ([?]string {
			method,
			" ",
			prefix,
			target,
			" HTTP/1.1\r\nHost: ",
			u.authority,
			"\r\nConnection: ",
			connection,
			"\r\nAccept-Encoding: " if accept_encoding != "" else "",
			accept_encoding,
			"\r\n",
		}) {
		written += copy(dst[written:], part)
	}

	if chunked {
		written += copy(dst[written:], CHUNKED_FIELD)
		written += copy(dst[written:], []u8{ 13, 10 })
	} else if http.request_body_allowed(request.method) {
		written += copy(dst[written:], "Content-Length: ")
		written += copy(dst[written:], transmute([]u8)length_text)
		written += copy(dst[written:], []u8{ 13, 10 })
	}

	for h in request.headers {
		written += copy(dst[written:], transmute([]u8)h.name)
		written += copy(dst[written:], []u8{ ':', ' ' })
		written += copy(dst[written:], http.header_value_trim(h.value))
		written += copy(dst[written:], []u8{ 13, 10 })
	}

	written += copy(dst[written:], []u8{ 13, 10 })
	return written, {}
}

header_line_decode :: proc(line: string) -> (http.Header, http.Error) {
	colon := strings.index_byte(line, ':')

	if colon <= 0 || !http.header_name_valid(line[:colon]) {
		return {}, .Invalid_Header
	}

	value := http.trim_ows(line[colon + 1:])

	if !http.header_value_valid(value) {
		return {}, .Invalid_Header
	}

	return { line[:colon], value }, {}
}

// True for a request field the encoder writes itself (Host, Connection,
// Content-Length, Transfer-Encoding) or that HTTP/2 and HTTP/3 forbid as
// connection-specific (RFC 9113 section 8.2.2, RFC 9114 section 4.2: Upgrade,
// Keep-Alive, Proxy-Connection; Connection and Transfer-Encoding again), so
// that a request valid for one protocol is valid for the three. TE is not
// listed: request_validate_profile admits it with the one value trailers, as
// the other two protocols do. Expect and Trailer are ordinary fields.
reserved_header :: proc(s: string) -> bool {
	for name in ([?]string {
			"Host",
			"Connection",
			"Content-Length",
			"Transfer-Encoding",
			"Upgrade",
			"Keep-Alive",
			"Proxy-Connection",
		}) {
		if http.ascii_equal_fold(s, name) {
			return true
		}
	}

	return false
}

// True when the request carries a TE field: the encoder then lists TE in
// Connection (RFC 9110 section 10.1.4).
request_carries_te :: proc(headers: []http.Header) -> bool {
	for h in headers {
		if http.ascii_equal_fold(h.name, "TE") {
			return true
		}
	}

	return false
}

// The response header alone cannot identify a HEAD response. Apply the request
// method before body limits/reads; Content-Length is representation metadata.
response_apply_method :: proc(head: ^Response_Head, method: http.Method) {
	if !http.response_body_allowed(head.status, http.method_text(method)) {
		head.framing = .None
	}
}

CRLF :: "\r\n"
HTTP_HEADERS_END :: CRLF + CRLF
HTTP_VERSION :: "HTTP/1.1"

// Borrowed wire fields; caller owns raw bytes and header storage.
Request_Head :: struct {
	// version is "HTTP/1.0" or "HTTP/1.1", or a later HTTP/1.x as sent, which
	// is served as HTTP/1.1 (RFC 9110 section 2.5). A 1.0 peer understands neither
	// chunked framing nor interim responses and closes after one exchange
	// unless the driver implements its keep-alive extension.
	//
	// path is "*" for the asterisk-form of OPTIONS (RFC 9112 section 3.2.4).
	method, path, query, version: string,
	// The host the request is for: the authority of an absolute-form target,
	// which replaces Host (RFC 9112 section 3.2.2), and the Host field
	// otherwise. Empty only for an HTTP/1.0 request that names none.
	authority:                    string,
	headers:                      []http.Header,
	content_length:               int,
	has_content_length:           bool,
	chunked:                      bool,
	// The peer sent "Expect: 100-continue" and waits for RESPONSE_CONTINUE
	// (or a final status) before its body. Never set for HTTP/1.0.
	expect_continue:              bool,
}

HTTP_VERSION_1_0 :: "HTTP/1.0"
// Field lines a response encoder may add to the caller's: Connection, and
// Content-Length or Transfer-Encoding. One is kept in reserve.
RESPONSE_GENERATED_FIELDS :: 3
// The interim response that releases a body held back by Expect: 100-continue.
RESPONSE_CONTINUE :: "HTTP/1.1 100 Continue\r\n\r\n"

// Empty lines a peer may send before a request line (RFC 9112 section 2.2).
request_leading_empty :: proc(raw: string) -> int {
	skipped := 0

	for strings.has_prefix(raw[skipped:], CRLF) {
		skipped += len(CRLF)
	}

	return skipped
}

// Index of the first LF in s that does not end a CRLF, -1 when there is none.
// RFC 9112 section 2.2 lets a recipient reject a line that ends in a bare LF,
// and this library does in every head it reads: a request head is a 400 and a
// response head a protocol failure, so the two framings never disagree on
// where a line ends. An empty line before the request line is a CRLF too: a
// bare LF there is rejected like any other.
bare_lf_index :: proc(s: string) -> int {
	at := 0

	for {
		found := strings.index_byte(s[at:], '\n')

		if found < 0 {
			return -1
		}

		if at + found == 0 || s[at + found - 1] != '\r' {
			return at + found
		}

		at += found + 1
	}
}

// Length of the first request head in raw, from its first byte through the
// blank line, counting any empty lines before the request line. -1 while the
// head is incomplete. A bare LF ends the head at once, through that LF:
// request_head_decode rejects it with a 400 instead of waiting for a blank
// line that may never come.
request_head_length :: proc(raw: string) -> int {
	length, _ := request_head_scan(raw)

	return length
}

// request_head_length, and whether the head ended at a bare LF. One pass over
// the line ends (index_byte), which every request head takes.
request_head_scan :: proc(raw: string) -> (length: int, bare: bool) {
	line := 0
	leading := true

	for line < len(raw) {
		found := strings.index_byte(raw[line:], '\n')

		if found < 0 {
			return -1, false
		}

		end := line + found

		if end == 0 || raw[end - 1] != '\r' {
			return end + 1, true
		}

		empty := end - 1 == line
		line = end + 1

		if empty && !leading {
			return line, false
		}

		leading = leading && empty
	}

	return -1, false
}

// Whether version is HTTP/1.x with x >= 1, which a recipient processes as
// HTTP/1.1 (RFC 9110 section 2.5).
version_minor_above_0 :: proc(version: string) -> bool {
	return request_version_known(version) && version[5] == '1' && version[7] >= '1'
}

request_version_known :: proc(version: string) -> bool {
	return(
		len(version) == 8 &&
		version[:5] == "HTTP/" &&
		http.is_digit(version[5]) &&
		version[6] == '.' &&
		http.is_digit(version[7])
	)
}

// Decodes a request line (without its CRLF) into request's method, target
// and version. .None when the line is servable; otherwise the status a server
// answers it with: 400 for a malformed line or target, 505 for a version it
// does not speak, 501 for CONNECT. The line alone settles it, so a server can
// answer as soon as the line's CRLF arrives, before the fields (RFC 9112
// section 2.2).
request_line_decode :: proc(line: string, request: ^Request_Head) -> (status: http.HTTP_Status) {
	status = .Bad_Request
	first_space := strings.index(line, " ")
	last_space := strings.last_index(line, " ")

	if first_space <= 0 || last_space <= first_space + 1 {
		return
	}

	if !http.header_name_valid(line[:first_space]) {
		return
	}

	version := line[last_space + 1:]
	// HTTP/1.2 through HTTP/1.9 are served as HTTP/1.1, the highest minor
	// version of the major this server conforms to (RFC 9110 section 2.5); the
	// version string stays as sent.
	if version != HTTP_VERSION_1_0 && !version_minor_above_0(version) {
		if request_version_known(version) {
			status = .HTTP_Version_Not_Supported
		}

		return
	}

	// CONNECT asks for a tunnel, which no HTTP/1 server here opens: 501, the
	// status for a method the server does not support (RFC 9110 sections
	// 9.3.6 and 15.6.2), whatever its target. Its authority-form (RFC 9112
	// section 3.2.3) is not parsed.
	if line[:first_space] == "CONNECT" {
		status = .Not_Implemented
		return
	}

	// RFC 9112 section 3.2: origin-form, the absolute-form every server must
	// accept (3.2.2), and the asterisk-form of OPTIONS (3.2.4).
	target := line[first_space + 1:last_space]

	if target == "*" {
		if line[:first_space] != "OPTIONS" {
			return
		}

	} else if !strings.has_prefix(target, "/") {
		rest := ""

		for scheme in ([?]string{ "http://", "https://" }) {
			if len(target) > len(scheme) && http.ascii_equal_fold(target[:len(scheme)], scheme) {
				rest = target[len(scheme):]
			}
		}

		end := strings.index_any(rest, "/?")

		if end < 0 {
			end = len(rest)
		}

		named := false

		if end == 0 || !request_host_accept("Host", rest[:end], &named) {
			return
		}

		request.authority = rest[:end]
		target = rest[end:]
	}

	// One rule for the path and query on HTTP/1.1, HTTP/2 and HTTP/3.
	if target != "*" && !http.request_target_valid(target) {
		return
	}

	request.method = line[:first_space]
	request.path = target
	request.version = version

	if separator := strings.index(target, "?"); separator >= 0 {
		request.path = target[:separator]
		request.query = target[separator + 1:]
	}

	// An absolute-form target may stop at its authority or go straight to the
	// query: the path is then "/" (RFC 9110 section 4.2.3).
	if request.path == "" {
		request.path = "/"
	}

	return .None
}

// Parses headers only; handle_connection reads the body before calling the router.
// The caller owns both raw and header_storage for the lifetime of the request.
// A head takes at most http.MAX_RECEIVED_HEADER_SIZE octets and as many
// fields as header_storage holds, at most http.MAX_RECEIVED_HEADERS; past
// either the status is 431, except for a request line that alone fills the
// octet bound (request_head_oversized_status): 414, or 501 without a SP.
// Existing callers keep rejecting transfer-coded bodies until they opt into
// the framed parser and drive the bounded chunk decoder.
request_head_decode :: proc(
	raw: string,
	header_storage: []http.Header,
) -> (Request_Head, http.HTTP_Status) {
	return request_head_decode_framed(raw, header_storage, false)
}

request_head_decode_framed :: proc(
	raw: string,
	header_storage: []http.Header,
	allow_chunked := true,
) -> (
	request: Request_Head,
	status: http.HTTP_Status,
) {
	status = .Bad_Request
	// The size limits count the empty lines too, so they cannot pad a head.
	skipped := request_leading_empty(raw)
	length, bare := request_head_scan(raw)

	if bare {
		return
	}

	if length < 0 {
		if len(raw) >= http.MAX_RECEIVED_HEADER_SIZE {
			status = request_head_oversized_status(raw[skipped:])
		}

		return
	}

	if length > http.MAX_RECEIVED_HEADER_SIZE {
		status = request_head_oversized_status(raw[skipped:])
		return
	}

	// Every line of the head ends in CRLF: the scan found no bare LF.
	head := raw[skipped:length]
	line_end := strings.index_byte(head, '\n') - len("\r")
	line := head[:line_end]

	if status = request_line_decode(line, &request); status != .None {
		return
	}

	status = request_fields_decode_framed(
		&request,
		head[line_end + len(CRLF):len(head) - len(CRLF)],
		header_storage,
		allow_chunked,
	)
	return
}

// The status for a head past http.MAX_RECEIVED_HEADER_SIZE, head starting at
// its request line. Field lines past the bound are 431 (RFC 6585 section 5).
// A request line that does not end within it is a request-target longer than
// the server parses, 414 (RFC 9112 section 3), or, with no SP yet, a method
// longer than any the server implements, 501 (same section). The server
// facade applies the same rule to a full input buffer.
request_head_oversized_status :: proc(head: string) -> http.HTTP_Status {
	line_end := strings.index(head, CRLF)

	if line_end >= 0 && line_end + len(CRLF) <= http.MAX_RECEIVED_HEADER_SIZE {
		return .Request_Header_Fields_Too_Large
	}

	line := head if line_end < 0 else head[:line_end]

	if !strings.contains(line, " ") {
		return .Not_Implemented
	}

	return .URI_Too_Long
}

request_fields_decode_framed :: proc(
	request: ^Request_Head,
	raw: string,
	header_storage: []http.Header,
	allow_chunked: bool,
) -> http.HTTP_Status {
	status := http.HTTP_Status.Bad_Request
	has_host, has_transfer_encoding, has_expect := false, false, false
	legacy := request.version == HTTP_VERSION_1_0
	remaining := raw
	count := 0

	for len(remaining) > 0 {
		// raw is whole lines, each ending in CRLF (request_head_scan).
		end := strings.index_byte(remaining, '\n')
		header_line := remaining[:end - len("\r")]
		remaining = remaining[end + 1:]

		if header_line == "" {
			break
		}

		field, field_error := header_line_decode(header_line)

		if field_error != nil {
			return status
		}

		name, value := field.name, field.value

		if !request_host_accept(name, value, &has_host) {
			return status
		}

		// The authority of an absolute-form target replaces Host.
		if request.authority == "" && http.ascii_equal_fold(name, "Host") {
			request.authority = value
		}

		if count == len(header_storage) || count == http.MAX_RECEIVED_HEADERS {
			status = .Request_Header_Fields_Too_Large

			return status
		}

		header_storage[count] = { name, value }
		count += 1

		if http.ascii_equal_fold(name, "Content-Length") {
			if request.has_content_length || value == "" {
				return status
			}

			length, valid := request_content_length(value)

			if !valid {
				return status
			}

			request.content_length = length
			request.has_content_length = true
		}

		if http.ascii_equal_fold(name, "Transfer-Encoding") {
			if has_transfer_encoding {
				return status
			}

			has_transfer_encoding = true

			// RFC 9112 section 6.3 item 4: a request whose final transfer
			// coding is not chunked has no knowable length, which is a 400;
			// chunked applied twice breaks section 6.1. Only a list that ends
			// in chunked reaches the 501 below for the codings before it.
			final_chunked, only_chunked := request_transfer_codings(value)

			if !final_chunked {
				return status
			}

			request.chunked = only_chunked
		}

		// RFC 9110 section 10.1.1: 100-continue is the only defined expectation,
		// and one arriving in an HTTP/1.0 request is ignored.
		if http.ascii_equal_fold(name, "Expect") && value != "" && !legacy {
			if http.ascii_equal_fold(value, "100-continue") {
				request.expect_continue = true
			} else {
				has_expect = true
			}
		}
	}

	// HTTP/1.0 predates the Host requirement and transfer codings.
	if !has_host && !legacy {
		return status
	}

	if has_transfer_encoding {
		if request.has_content_length || legacy {
			return status
		}

		if !allow_chunked || !request.chunked {
			return .Not_Implemented
		}
	}

	if has_expect {
		status = .Expectation_Failed

		return status
	}

	request.headers = header_storage[:count]
	status = .None

	return status
}

// Reads a Transfer-Encoding list (RFC 9110 section 5.6.1, empty elements
// skipped) of a request or a response head. final_chunked: the last coding
// is chunked, compared case-insensitively, and no earlier one is.
// only_chunked: chunked is the sole coding.
request_transfer_codings :: proc(value: string) -> (final_chunked, only_chunked: bool) {
	remaining := value
	codings := 0
	last := ""

	for element in strings.split_iterator(&remaining, ",") {
		coding := strings.trim(element, " \t")

		if coding == "" {
			continue
		}

		if http.ascii_equal_fold(last, "chunked") {
			return false, false
		}

		last = coding
		codings += 1
	}

	final_chunked = http.ascii_equal_fold(last, "chunked")

	return final_chunked, final_chunked && codings == 1
}

// RFC 9112 section 3.2 requires exactly one Host field. Apply the same bounded
// ASCII DNS/IPv6 authority profile as outbound URLs; userinfo is never a host.
request_host_accept :: proc(name, value: string, present: ^bool) -> bool {
	if !http.ascii_equal_fold(name, "Host") {
		return true
	}

	if present^ || len(value) > 320 {
		return false
	}

	authority := http.URL {
		authority = value,
		port      = 80,
	}

	// A DNS root dot is valid in Host, including before an explicit port.
	// Normalize only for validation; preserve the original borrowed header value.
	normalized: [320]u8 = ---

	if len(value) > 0 && value[0] != '[' {
		end := strings.index_byte(value, ':')

		if end < 0 {
			end = len(value)
		}

		if end > 0 && value[end - 1] == '.' {
			count := copy(normalized[:], value[:end - 1])
			count += copy(normalized[count:], value[end:])
			authority.authority = string(normalized[:count])
		}
	}

	if error := http.url_authority_parse(&authority); error != nil {
		return false
	}

	present^ = true

	return true
}

request_content_length :: proc(value: string) -> (int, bool) {
	length := 0

	for character in value {
		if !http.is_digit(character) {
			return 0, false
		}

		digit := int(character - '0')

		if length > (max(int) - digit) / 10 {
			return 0, false
		}

		length = length * 10 + digit
	}

	return length, true
}

// Encode shared semantic metadata using the bounded HTTP/1.1 close-delimited
// server profile. Known length emits Content-Length; unknown length uses EOF.
// The driver must close after the response; this adds neither chunked streaming
// nor keep-alive. HEAD/304 may advertise representation length without a body.
response_head_encode :: proc(
	dst: []u8,
	head: http.Response_Head,
	method: http.Method = .GET,
) -> (
	written: int,
	error: http.Error,
) {
	if http.method_text(method) == "" {
		return 0, .Invalid_Method
	}

	if validation := http.response_head_validate(head, upgrade = head.status == 426);
	   validation != nil {
		return 0, validation
	}

	// The lines this encoder adds count toward what a decoder accepts: a head
	// it writes must be one response_header_decode reads.
	if len(head.headers) > http.MAX_HEADERS - RESPONSE_GENERATED_FIELDS {
		return 0, .Header_Limit
	}

	// A 426 must name the protocols it requires in Upgrade (RFC 9110 section
	// 15.5.22), and a sender of Upgrade lists it in Connection (section 7.8).
	connection := "\r\nConnection: close\r\n"

	if head.status == 426 {
		named := false

		for header in head.headers {
			named = named || http.ascii_equal_fold(header.name, "Upgrade")
		}

		if !named {
			return 0, .Invalid_Header
		}

		connection = "\r\nConnection: close, Upgrade\r\n"
	}

	status_buffer, length_buffer: [32]u8
	status_text := http.status_text(cast(http.HTTP_Status)head.status)
	extra_space := ""

	if status_text == "" {
		status_text = strconv.write_int(status_buffer[:], i64(head.status), 10)
		extra_space = " " // Empty reason phrase is permitted.
	}

	emit_length := head.content_length >= 0 && head.status >= 200 && head.status != 204
	length_text := ""

	if emit_length {
		length_text = strconv.write_int(length_buffer[:], head.content_length, 10)
	}

	required := len("HTTP/1.1 ") + len(status_text) + len(extra_space) + len(connection) + 2

	if emit_length {
		required += len("Content-Length: ") + len(length_text) + 2
	}

	for header in head.headers {
		required += len(header.name) + len(http.header_value_trim(header.value)) + 4
	}

	if required > http.MAX_HEADER_SIZE {
		return 0, .Header_Oversized
	}

	if len(dst) < required {
		return 0, .Destination_Undersized
	}

	for header in head.headers {
		if bytes.alias(dst[:required], transmute([]u8)header.name) {
			return 0, .Overlapping_Buffers
		}

		if bytes.alias(dst[:required], transmute([]u8)header.value) {
			return 0, .Overlapping_Buffers
		}
	}

	for part in ([?]string{ "HTTP/1.1 ", status_text, extra_space, connection }) {
		written += copy(dst[written:], part)
	}

	if emit_length {
		written += copy(dst[written:], "Content-Length: ")
		written += copy(dst[written:], length_text)
		written += copy(dst[written:], "\r\n")
	}

	for header in head.headers {
		written += copy(dst[written:], header.name)
		written += copy(dst[written:], ": ")
		// Padding around a value is not part of it (http.header_value_trim).
		written += copy(dst[written:], http.header_value_trim(header.value))
		written += copy(dst[written:], "\r\n")
	}

	written += copy(dst[written:], "\r\n")
	return written, {}
}
