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
	status:         http.HTTP_Status,
	headers:        [http.MAX_HEADERS]http.Header,
	header_count:   int,
	framing:        Framing,
	content_length: u64,
	length_overridden: bool,
	version:        string,
}

response_header_decode :: proc(src: []u8) -> (head: Response_Head, consumed: int, err: http.Error) {
	end := bytes.index(src, []u8{ 13, 10, 13, 10 })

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

response_status_decode :: proc(line: string) -> (http.HTTP_Status, http.Error) {
	if len(line) < 12 { return .None, .Invalid_Status }

	if (line[:8] != HTTP_VERSION_1_0 && !version_minor_above_0(line[:8])) {
		return .None, .Invalid_Status
	}

	if line[8] != ' ' { return .None, .Invalid_Status }

	if len(line) > 12 && line[12] != ' ' {
		return .None, .Invalid_Status
	}

	reason := line[13:] if len(line) > 13 else ""

	for c in line[9:12] {
		if !http.is_digit(c) {
			return .None, .Invalid_Status
		}
	}

	status :=
		cast(int)(line[9] - '0') * 100 +
		cast(int)(line[10] - '0') * 10 +
		cast(int)(line[11] - '0')

	if status < 100 || !http.header_value_valid(reason) {
		return .None, .Invalid_Status
	}

	return http.HTTP_Status(status), {}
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

			if _, only_chunked := request_transfer_codings(h.value); !only_chunked {
				return .Unsupported_Transfer_Encoding
			}

			head.framing = .Chunked
		}
	}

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

request_validate_profile :: proc(request: http.Request, upgrade: bool) -> http.Error {
	if len(request.trailers) > 0 {
		return .Invalid_Config
	}

	if http.method_text(request.method) == "" || request.method == .CONNECT {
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

request_encode :: proc(
	dst: []u8,
	request: http.Request,
	content_length: i64 = -1,
) -> (written: int, err: http.Error) {
	return request_encode_content(dst, request, .Close, .Identity, content_length)
}

Request_Accept_Encoding :: enum {
	Identity,
	Gzip,
}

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

CHUNKED_FIELD :: "Transfer-Encoding: chunked"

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
	caller_accept, ranged := http.request_coding_fields(request.headers)
	accept_encoding := ""

	if !caller_accept {
		accept_encoding = request_accept_encoding_value({} if ranged else accept)
	}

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

request_carries_te :: proc(headers: []http.Header) -> bool {
	for h in headers {
		if http.ascii_equal_fold(h.name, "TE") {
			return true
		}
	}

	return false
}

response_apply_method :: proc(head: ^Response_Head, method: http.Method) {
	if !http.response_body_allowed(head.status, http.method_text(method)) {
		head.framing = .None
	}
}

CRLF :: "\r\n"
HTTP_HEADERS_END :: CRLF + CRLF
HTTP_VERSION :: "HTTP/1.1"

Request_Head :: struct {
	method, path, query, version: string,
	target:                       string,
	authority:                    string,
	headers:                      []http.Header,
	content_length:               int,
	has_content_length:           bool,
	chunked:                      bool,
	expect_continue:              bool,
}

HTTP_VERSION_1_0 :: "HTTP/1.0"
RESPONSE_GENERATED_FIELDS :: 3
RESPONSE_CONTINUE :: "HTTP/1.1 100 Continue\r\n\r\n"

request_leading_empty :: proc(raw: string) -> int {
	skipped := 0

	for strings.has_prefix(raw[skipped:], CRLF) {
		skipped += len(CRLF)
	}

	return skipped
}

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

request_head_length :: proc(raw: string) -> int {
	length, _, _ := request_head_scan(raw)

	return length
}

request_head_scan :: proc(raw: string) -> (length, lines: int, bare: bool) {
	line := 0
	leading := true

	for line < len(raw) {
		found := strings.index_byte(raw[line:], '\n')

		if found < 0 {
			return -1, lines, false
		}

		lines += 1
		end := line + found

		if end == 0 || raw[end - 1] != '\r' {
			return end + 1, lines, true
		}

		empty := end - 1 == line
		line = end + 1

		if empty && !leading {
			return line, lines, false
		}

		leading = leading && empty
	}

	return -1, lines, false
}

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

request_line_decode :: proc(line: string, request: ^Request_Head) -> (status: http.HTTP_Status) {
	status = .Bad_Request
	first_space := strings.index_byte(line, ' ')
	last_space := strings.last_index_byte(line, ' ')

	if first_space <= 0 || last_space <= first_space + 1 {
		return
	}

	if !http.header_name_valid(line[:first_space]) {
		return
	}

	version := line[last_space + 1:]

	if version != HTTP_VERSION_1_0 && !version_minor_above_0(version) {
		if request_version_known(version) {
			status = .HTTP_Version_Not_Supported
		}

		return
	}

	if line[:first_space] == "CONNECT" {
		status = .Not_Implemented
		return
	}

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

	if target != "*" && !http.request_target_valid(target) {
		return
	}

	request.method = line[:first_space]
	request.target = target
	request.path = target
	request.version = version

	if separator := strings.index_byte(target, '?'); separator >= 0 {
		request.path = target[:separator]
		request.query = target[separator + 1:]
	}

	if request.path == "" {
		request.path = "/"
	}

	return .None
}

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
	length, _, bare := request_head_scan(raw)

	if length >= 0 {
		return request_head_decode_scanned(raw[:length], bare, header_storage, allow_chunked)
	}

	status = .Bad_Request

	if len(raw) >= http.MAX_RECEIVED_HEADER_SIZE {
		status = request_head_oversized_status(raw[request_leading_empty(raw):])
	}

	return
}

request_head_decode_scanned :: proc(
	raw: string,
	bare: bool,
	header_storage: []http.Header,
	allow_chunked := true,
) -> (
	request: Request_Head,
	status: http.HTTP_Status,
) {
	status = .Bad_Request

	if bare {
		return
	}

	head := raw[request_leading_empty(raw):]

	if len(raw) > http.MAX_RECEIVED_HEADER_SIZE {
		status = request_head_oversized_status(head)
		return
	}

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

			final_chunked, only_chunked := request_transfer_codings(value)

			if !final_chunked {
				return status
			}

			request.chunked = only_chunked
		}

		if http.ascii_equal_fold(name, "Expect") && value != "" && !legacy {
			if http.ascii_equal_fold(value, "100-continue") {
				request.expect_continue = true
			} else {
				has_expect = true
			}
		}
	}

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

	if validation := http.response_head_validate(head, upgrade = head.status == .Upgrade_Required);
	   validation != nil {
		return 0, validation
	}

	if len(head.headers) > http.MAX_HEADERS - RESPONSE_GENERATED_FIELDS {
		return 0, .Header_Limit
	}

	connection := "\r\nConnection: close\r\n"

	if head.status == .Upgrade_Required {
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
	status_text := http.status_text(head.status)
	extra_space := ""

	if status_text == "" {
		status_text = strconv.write_int(status_buffer[:], i64(head.status), 10)
		extra_space = " "
	}

	emit_length := head.content_length >= 0 && int(head.status) >= 200 && head.status != .No_Content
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
		written += copy(dst[written:], http.header_value_trim(header.value))
		written += copy(dst[written:], "\r\n")
	}

	written += copy(dst[written:], "\r\n")
	return written, {}
}
