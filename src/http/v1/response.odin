package v1

import http "shared:async/http"
import "core:strings"
import "core:bytes"
import "core:strconv"

Request_Profile :: enum {
	Close,
	Keep_Alive,
	Upgrade,
}

response_reuse_allowed :: proc(head: ^Response_Head, method: string) -> (bool, http.Error) {
	if head == nil {
		return false, .Invalid_Header
	}

	if head.version != "HTTP/1.1" && head.version != "HTTP/1.0" { return false, .Invalid_Status }
	if int(head.status) < 100 { return false, .Invalid_Status }
	if int(head.status) > 999 { return false, .Invalid_Status }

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

		if http.ascii_equal_fold(header.name, "Transfer-Encoding") && head.version != "HTTP/1.1" {
			close = true
		}

		if !http.ascii_equal_fold(header.name, "Connection") {
			continue
		}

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

	if close || int(head.status) < 200 || method == "CONNECT" && int(head.status) < 300 {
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

	return head.framing == .Length || head.framing == .Chunked, {}
}

Response_Profile :: enum {
	Close,
	Keep_Alive,
	Upgrade,
}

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
	if int(head.status) < 200 || profile == .Upgrade {
		return 0, .Invalid_Config
	}

	return response_profile_encode(dst, head, profile, method, max_bytes, true, date)
}

Response_Field_Fault :: enum {
	None,
	Invalid_Name,
	Invalid_Value,
	Reserved,
	Content_Length_Mismatch,
	Upgrade_Outside_101,
	Upgrade_Empty,
}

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
		if head.status == .Switching_Protocols {
			return 0, .Invalid_Config
		}

		connection = "close"
	case .Keep_Alive:
		if head.status == .Switching_Protocols || (head.content_length < 0 && !streaming) {
			return 0, .Invalid_Config
		}

		connection = "keep-alive"
	case .Upgrade:
		if head.status != .Switching_Protocols {
			return 0, .Invalid_Config
		}

		connection = "Upgrade"
	case:
		return 0, .Invalid_Config
	}

	if head.status == .Upgrade_Required {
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
	status := http.status_text(head.status)
	extra_space := ""

	if status == "" {
		status = strconv.write_int(status_buffer[:], i64(head.status), 10)
		extra_space = " "
	}

	representation :=
		head.status == .Not_Modified ||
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

	emit_date := date != "" && int(head.status) >= 200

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
			int(head.status),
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
