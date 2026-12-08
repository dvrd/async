package v1

import http "shared:async/http"
import "core:strings"
import "core:bytes"
import "core:strconv"

// Upgrade asks to switch protocols (RFC 9110 section 7.8): the request names
// them in its own Upgrade field and the encoder writes "Connection: Upgrade".
Request_Profile :: enum {
	Close,
	Keep_Alive,
	Upgrade,
}

// Response metadata eligibility only. The caller must have requested persistence,
// finish the complete request/response framing, preserve any input suffix, and
// establish transport health/quiescence before reuse. This procedure neither
// drains bytes nor makes a stale socket safe, and never authorizes a replay.
// The decoded head (including version) borrows immutable response-head storage.
response_reuse_allowed :: proc(head: ^Response_Head, method: string) -> (bool, http.Error) {
	if head == nil {
		return false, .Invalid_Header
	}

	if head.version != "HTTP/1.1" && head.version != "HTTP/1.0" { return false, .Invalid_Status }
	if head.status < 100 { return false, .Invalid_Status }
	if head.status > 999 { return false, .Invalid_Status }

	if len(method) > http.MAX_HEADER_SIZE || !http.header_name_valid(method) {
		return false, .Invalid_Method
	}

	if head.header_count < 0 || head.header_count > http.MAX_HEADERS {
		return false, .Header_Limit
	}

	if head.framing < .None || head.framing > .EOF {
		return false, .Conflicting_Framing
	}

	close, keep_alive := false, false
	bytes := 0

	for header in head.headers[:head.header_count] {
		for size in ([2]int{ len(header.name), len(header.value) }) {
			if size > http.MAX_RECEIVED_HEADER_SIZE - bytes {
				return false, .Header_Oversized
			}

			bytes += size
		}

		if !http.header_name_valid(header.name) || !http.header_value_valid(header.value) {
			return false, .Invalid_Header
		}

		// An HTTP/1.0 message with Transfer-Encoding has faulty framing: the
		// connection closes after it (RFC 9112 section 6.1). The field is
		// checked itself, since HEAD and 304 carry it without chunked framing.
		if http.ascii_equal_fold(header.name, "Transfer-Encoding") && head.version != "HTTP/1.1" {
			close = true
		}

		if !http.ascii_equal_fold(header.name, "Connection") {
			continue
		}

		// RFC9110 5.6.1 recipients ignore empty #rule members. The aggregate head cap
		// bounds this scan. A nonempty member that is not a token is a
		// persistence signal that cannot be read: the response stands and the
		// connection closes after it, as Go and Gun do.
		start := 0

		for end in 0 ..= len(header.value) {
			if end != len(header.value) && header.value[end] != ',' {
				continue
			}

			token := strings.trim(header.value[start:end], " \t")
			start = end + 1

			if len(token) == 0 {
				continue
			}

			if !http.header_name_valid(token) {
				close = true
				continue
			}

			if http.ascii_equal_fold(token, "close") {
				close = true
			}

			if http.ascii_equal_fold(token, "keep-alive") {
				keep_alive = true
			}
		}
	}

	// An interim head is not a completed exchange. Switching protocols/tunneling
	// exits the HTTP/1 request-response pool even if its headers look persistent.
	if close || head.status < 200 || method == "CONNECT" && head.status < 300 {
		return false, {}
	}

	if head.length_overridden {
		return false, {}
	}

	persistent := head.version == "HTTP/1.1" || keep_alive

	if !persistent {
		return false, {}
	}

	if !http.response_body_allowed(head.status, method) {
		return true, {}
	}

	// No body-bearing EOF-delimited response can identify its end without closing.
	return head.framing == .Length || head.framing == .Chunked, {}
}

// HTTP/1 connection/framing choice owned by the server driver.
Response_Profile :: enum {
	Close,
	Keep_Alive,
	Upgrade,
}

// Bounded server head encoding. Custom fields precede generated framing fields,
// each value written without the SP and HTAB at either end (http.header_value_trim). Keep_Alive
// requires known length; 101 Upgrade needs a nonempty Upgrade field and may omit length; no profile
// permits caller-managed framing. Validation and alias checks finish before any destination write.
// Body-forbidden statuses omit Content-Length; HEAD keeps representation length.
// response_head_encode keeps its close-profile ordering. date, when not empty, is written as the
// Date field right after the status line of a non-1xx response that has no Date field of its own: a
// server passes http.date_format of the current time (RFC 9110 section 6.6.1).
response_head_encode_profile :: proc(
	dst: []u8,
	head: http.Response_Head,
	profile: Response_Profile,
	method: http.Method = .GET,
	max_bytes: int = http.MAX_HEADER_SIZE,
	date := "",
) -> (
	int,
	http.Error,
) {
	return response_profile_encode(dst, head, profile, method, max_bytes, false, date)
}

// Explicit streaming profile. Unknown-length content uses chunked framing;
// HEAD and body-forbidden statuses never emit chunked framing or body bytes.
// date is as for response_head_encode_profile.
response_stream_head_encode :: proc(
	dst: []u8,
	head: http.Response_Head,
	profile: Response_Profile,
	method: http.Method = .GET,
	max_bytes: int = http.MAX_HEADER_SIZE,
	date := "",
) -> (
	int,
	http.Error,
) {
	if head.status < 200 || profile == .Upgrade {
		return 0, .Invalid_Config
	}

	return response_profile_encode(dst, head, profile, method, max_bytes, true, date)
}

// Why the profile encoders refuse one caller field. The encoders report only
// Invalid_Header or Reserved_Header; this names the cause for a diagnostic.
Response_Field_Fault :: enum {
	None,
	Invalid_Name,
	Invalid_Value,
	// The encoder writes this framing or connection field itself.
	Reserved,
	// A Content-Length that is not the decimal form of the declared length.
	Content_Length_Mismatch,
	// Upgrade belongs to a 101 (the Upgrade profile) or a 426 response.
	Upgrade_Outside_101,
	Upgrade_Empty,
}

// The rule the profile encoders apply to each caller field, to its value
// without the SP and HTAB at either end (http.header_value_trim), which is the
// value they write (RFC 9110 section 5.5). content_length is
// the head's declared length (negative when unknown). A Content-Length field
// that restates it is accepted and not written twice.
//
// representation is set for a response that carries no body of its own but may
// state the selected representation's length: a 304, or the answer to HEAD
// (RFC 9110 section 8.6). There any decimal Content-Length is the handler's to
// give, and the encoder writes it in place of the declared length.
//
// status is the response status when known: a 426 names the protocols it
// requires in Upgrade (RFC 9110 section 15.5.22), under any profile.
response_field_fault :: proc(
	field: http.Header,
	profile: Response_Profile,
	content_length: i64,
	representation := false,
	status := 0,
) -> Response_Field_Fault {
	if !http.header_name_valid(field.name) {
		return .Invalid_Name
	}

	field_value := http.header_value_trim(field.value)

	if !http.header_value_valid(field_value) {
		return .Invalid_Value
	}

	if http.ascii_equal_fold(field.name, "Content-Length") {
		if (content_length < 0 && !representation) || len(field_value) == 0 {
			return .Content_Length_Mismatch
		}

		for character in transmute([]u8)field_value {
			if !http.is_digit(character) {
				return .Content_Length_Mismatch
			}
		}

		value, valid := strconv.parse_u64_of_base(field_value, 10)

		if !valid || (!representation && value != u64(content_length)) {
			return .Content_Length_Mismatch
		}

		return .None
	}

	for reserved in (
		[?]string{
			"Transfer-Encoding",
			"Connection",
			"Keep-Alive",
			"Proxy-Connection",
			"Trailer",
			"TE",
		}

	) {
		if http.ascii_equal_fold(field.name, reserved) {
			return .Reserved
		}
	}

	if http.ascii_equal_fold(field.name, "Upgrade") {
		if profile != .Upgrade && status != 426 {
			return .Upgrade_Outside_101
		}

		if http.trim_ows(field_value) == "" {
			return .Upgrade_Empty
		}
	}

	return .None
}

// Index and cause of the first field the profile encoders would refuse, or -1.
response_fields_fault :: proc(
	fields: []http.Header,
	profile: Response_Profile,
	content_length: i64,
	representation := false,
	status := 0,
) -> (
	int,
	Response_Field_Fault,
) {
	stated := false

	for field, index in fields {
		if fault := response_field_fault(field, profile, content_length, representation, status);
		   fault != .None {
			return index, fault
		}

		// A representation length is stated once.
		if representation && http.ascii_equal_fold(field.name, "Content-Length") {
			if stated {
				return index, .Content_Length_Mismatch
			}

			stated = true
		}
	}

	return -1, .None
}

response_profile_encode :: proc(
	dst: []u8,
	head: http.Response_Head,
	profile: Response_Profile,
	method: http.Method,
	max_bytes: int,
	streaming: bool,
	date := "",
) -> (
	written: int,
	error: http.Error,
) {
	if max_bytes < 0 || max_bytes > http.MAX_HEADER_SIZE {
		return 0, .Invalid_Config
	}

	if http.method_text(method) == "" {
		return 0, .Invalid_Method
	}

	if validation := http.response_head_validate(
		{ status = head.status, content_length = head.content_length },
	);
	   validation != nil {
		return 0, validation
	}

	connection: string
	switch profile {
	case .Close:
		if head.status == 101 {
			return 0, .Invalid_Config
		}

		connection = "close"
	case .Keep_Alive:
		if head.status == 101 || (head.content_length < 0 && !streaming) {
			return 0, .Invalid_Config
		}

		connection = "keep-alive"
	case .Upgrade:
		if head.status != 101 {
			return 0, .Invalid_Config
		}

		connection = "Upgrade"
	case:
		return 0, .Invalid_Config
	}

	// A 426 must name the protocols it requires in Upgrade (RFC 9110 section
	// 15.5.22), and a sender of Upgrade lists it in Connection (section 7.8).
	if head.status == 426 {
		named := false

		for field in head.headers {
			named = named || http.ascii_equal_fold(field.name, "Upgrade")
		}

		if !named {
			return 0, .Invalid_Header
		}

		connection = "close, Upgrade" if profile == .Close else "keep-alive, Upgrade"
	}

	status_buffer, length_buffer: [32]u8
	status := http.status_text(cast(http.HTTP_Status)head.status)
	extra_space := ""

	if status == "" {
		status = strconv.write_int(status_buffer[:], i64(head.status), 10)
		extra_space = " "
	}

	// A 304 or a HEAD answer may state the representation's length itself.
	representation :=
		head.status == 304 ||
		(method == .HEAD && http.response_body_allowed(head.status))
	stated := false

	if representation {
		for field in head.headers {
			if http.ascii_equal_fold(field.name, "Content-Length") {
				if stated {
					return 0, .Reserved_Header
				}

				stated = true
			}
		}
	}

	emit_length := head.content_length >= 0 && http.response_body_allowed(head.status) && !stated
	emit_chunked :=
		streaming &&
			head.content_length < 0 &&
			http.response_body_allowed(head.status, http.method_text(method))
	length := ""

	if emit_length {
		length = strconv.write_int(length_buffer[:], head.content_length, 10)
	}

	emit_date := date != "" && head.status >= 200

	if emit_date {
		if !http.header_value_valid(date) || http.header_value_trim(date) != date {
			return 0, .Invalid_Header
		}

		for field in head.headers {
			emit_date = emit_date && !http.ascii_equal_fold(field.name, "Date")
		}
	}

	required :=
		len("HTTP/1.1 ") +
		len(status) +
		len(extra_space) +
		2 +
		len("Connection: ") +
		len(connection) +
		4

	if emit_date {
		required += len("Date: ") + len(date) + 2
	}

	if emit_length {
		required += len("Content-Length: ") + len(length) + 2
	}

	if emit_chunked {
		required += len("Transfer-Encoding: chunked\r\n")
	}

	if required > max_bytes {
		return 0, .Header_Oversized
	}

	remaining := max_bytes - required
	upgrade_present := false

	for field in head.headers {
		#partial switch response_field_fault(
			field,
			profile,
			head.content_length,
			representation,
			head.status,
		) {
		case .None:
		case .Invalid_Name, .Invalid_Value, .Upgrade_Empty:
			return 0, .Invalid_Header
		case:
			return 0, .Reserved_Header
		}

		if !stated && http.ascii_equal_fold(field.name, "Content-Length") {
			continue
		}

		if http.ascii_equal_fold(field.name, "Upgrade") {
			upgrade_present = true
		}

		if len(field.name) > remaining {
			return 0, .Header_Oversized
		}

		remaining -= len(field.name)

		value := http.header_value_trim(field.value)

		if len(value) > remaining {
			return 0, .Header_Oversized
		}

		remaining -= len(value)

		if remaining < 4 {
			return 0, .Header_Oversized
		}

		remaining -= 4
	}

	if profile == .Upgrade && !upgrade_present {
		return 0, .Invalid_Header
	}

	required = max_bytes - remaining
	if len(dst) < required {
		return 0, .Destination_Undersized
	}

	for field in head.headers {
		if bytes.alias(dst[:required], transmute([]u8)field.name) { return 0, .Overlapping_Buffers }

		if bytes.alias(dst[:required], transmute([]u8)field.value) {
			return 0, .Overlapping_Buffers
		}
	}

	if emit_date && bytes.alias(dst[:required], transmute([]u8)date) {
		return 0, .Overlapping_Buffers
	}

	for part in ([?]string{ "HTTP/1.1 ", status, extra_space, "\r\n" }) {
		written += copy(dst[written:], part)
	}

	if emit_date {
		for part in ([?]string{ "Date: ", date, "\r\n" }) {
			written += copy(dst[written:], part)
		}
	}

	for field in head.headers {
		if !stated && http.ascii_equal_fold(field.name, "Content-Length") {
			continue
		}

		written += copy(dst[written:], field.name)
		written += copy(dst[written:], ": ")
		written += copy(dst[written:], http.header_value_trim(field.value))
		written += copy(dst[written:], "\r\n")
	}

	if emit_length {
		written += copy(dst[written:], "Content-Length: ")
		written += copy(dst[written:], length)
		written += copy(dst[written:], "\r\n")
	}

	if emit_chunked {
		written += copy(dst[written:], "Transfer-Encoding: chunked\r\n")
	}

	for part in ([?]string{ "Connection: ", connection, "\r\n\r\n" }) {
		written += copy(dst[written:], part)
	}

	return written, {}
}
