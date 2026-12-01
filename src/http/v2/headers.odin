package http2

import "core:net"
import "shared:async/budget"
import "shared:async/http/hpack"

Header_Kind :: enum {
	Request,
	Response,
	Trailers,
}
Header_Options :: struct {
	max_fields:               int,
	max_list_bytes:           int,
	extended_connect_enabled: bool,
}
DEFAULT_HEADER_OPTIONS :: Header_Options {
	max_fields     = 128,
	max_list_bytes = 65536,
}
// All strings and fields borrow the input section and expire with that section.
// Validation never rewrites, combines, retains or allocates fields; forwarding
// must preserve never_indexed and handle cookie joining at its own boundary.
// Content-Length is one field line with one decimal value; a list or a
// repeated field line is malformed (headers_length).
Header_Summary :: struct {
	fields:                                    []hpack.Field,
	method, scheme, authority, path, protocol: string,
	// Presence is independent of a possibly empty generic URI authority.
	authority_present:                         bool,
	status:                                    u16,
	content_length:                            Maybe(u64),
	list_bytes:                                int,
}
// A malformed field section fails with Error_Code.Protocol_Error. It is always
// a stream error (RFC 9113 section 8.1.1), so headers_validate, message_headers
// and message_data return the Error alone; any other error is the caller's.
headers_validate :: proc(
	fields: []hpack.Field,
	kind: Header_Kind,
	options := DEFAULT_HEADER_OPTIONS,
) -> (
	Header_Summary,
	Error,
) {
	return headers_validate_internal(fields, kind, options, false)
}

@(private)
headers_protocol_error :: proc() -> Error {
	return Error_Code.Protocol_Error
}
// Whom an error of a procedure with one scope for all its violations ends:
// scope when the error is the peer's violation (an Error_Code), nobody when
// it is this side's own.
violation_scope :: proc(error: Error, scope: Error_Scope) -> Error_Scope {
	if _, violation := error.(Error_Code); violation {
		return scope
	}

	return .Local
}
@(private)
headers_token :: proc(s: string) -> bool {
	if len(s) == 0 {
		return false
	}

	for i in 0 ..< len(s) {
		c := s[i]

		if is_alphanumeric(c) {
			continue
		}

		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		case:
			return false
		}
	}

	return true
}
@(private)
headers_lower :: proc(c: u8) -> u8 {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}

	return c
}
@(private)
headers_equal_fold :: proc(a, b: string) -> bool {
	if len(a) != len(b) {
		return false
	}

	for i in 0 ..< len(a) {
		if headers_lower(a[i]) != headers_lower(b[i]) {
			return false
		}
	}

	return true
}
@(private)
headers_hex :: proc(c: u8) -> int {
	if is_digit(c) {
		return int(c - '0')
	}

	lower := headers_lower(c)

	if lower >= 'a' && lower <= 'f' {
		return int(lower - 'a') + 10
	}

	return -1
}
@(private)
headers_unreserved :: proc(c: u8) -> bool {
	return is_alphanumeric(c) || c == '-' || c == '.' || c == '_' || c == '~'
}
// Syntax only: scheme selection, DNS, port range and origin trust are host policy.
@(private)
headers_scheme :: proc(s: string) -> bool {
	if len(s) == 0 || !is_alpha(s[0]) {
		return false
	}

	for i in 1 ..< len(s) {
		c := s[i]

		if !(is_alphanumeric(c) || c == '+' || c == '-' || c == '.') {
			return false
		}
	}

	return true
}
@(private)
headers_uri_piece :: proc(s: string, path: bool, userinfo := false) -> bool {
	i := 0

	for i < len(s) {
		c := s[i]

		if c == '%' {
			if len(s) - i < 3 || headers_hex(s[i + 1]) < 0 || headers_hex(s[i + 2]) < 0 {
				return false
			}

			i += 3; continue
		}

		if headers_unreserved(c) {
			i += 1; continue
		}

		switch c {
		case '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=':
		case ':':
			if !path && !userinfo {
				return false
			}
		case '/', '?', '@':
			if !path {
				return false
			}

		case:
			return false
		}

		i += 1
	}

	return true
}
@(private)
Header_Authority :: struct {
	host, port, userinfo: string,
	explicit_port, ip6:   bool,
}
@(private)
headers_authority :: proc(
	s: string,
	require_port, allow_userinfo, allow_empty_host: bool,
) -> (
	Header_Authority,
	bool,
) {
	a: Header_Authority
	userinfo_seen := false
	if len(s) == 0 {
		return a, allow_empty_host && !require_port
	}
	rest := s
	for c, i in s {
		if c == '@' {
			if !allow_userinfo || userinfo_seen || !headers_uri_piece(s[:i], false, true) {
				return {}, false
			}

			a.userinfo = s[:i]; rest = s[i + 1:]; userinfo_seen = true
		}
	}
	if len(rest) == 0 {
		return a, allow_empty_host && !require_port
	}
	if rest[0] == '[' {
		close := -1

		for i in 1 ..< len(rest) {
			if rest[i] == ']' {
				close = i; break
			}
		}

		if close < 0 {
			return {}, false
		}

		a.host = rest[:close + 1]; a.ip6 = true
		_, valid := net.parse_ip6_address(a.host[1:len(a.host) - 1])
		// IPvFuture is a URI literal, independent of local IP support.
		if !valid {
			h := rest[1:close]

			if len(h) < 4 || headers_lower(h[0]) != 'v' {
				return {}, false
			}

			dot := -1

			for i in 1 ..< len(h) {
				if h[i] == '.' {
					dot = i; break
				}; if headers_hex(h[i]) < 0 {
					return {}, false
				}
			}

			if dot < 2 || dot == len(h) - 1 || !headers_uri_piece(h[dot + 1:], false, true) {
				return {}, false
			}

			for i in dot + 1 ..< len(h) {
				if h[i] == '%' {
					return {}, false
				}
			}
		}

		tail := rest[close + 1:]

		if len(tail) > 0 {
			if tail[0] != ':' {
				return {}, false
			}; a.explicit_port = true; a.port = tail[1:]
		}
	} else {
		colon := -1

		for i in 0 ..< len(rest) {
			if rest[i] == ':' {
				if colon >= 0 {
					return {}, false
				}; colon = i
			}
		}

		if colon >= 0 {
			a.host = rest[:colon]; a.port = rest[colon + 1:]; a.explicit_port = true
		} else {
			a.host = rest
		}

		if len(a.host) == 0 && !allow_empty_host || !headers_uri_piece(a.host, false) {
			return {}, false
		}
	}
	if require_port && (!a.explicit_port || len(a.port) == 0) {
		return {}, false
	}
	for i in 0 ..< len(a.port) {
		if !is_digit(a.port[i]) {
			return {}, false
		}
	}
	return a, true
}
@(private)
headers_normalized_byte :: proc(s: string, i: ^int) -> u8 {
	c := s[i^]; i^ += 1

	if c == '%' && len(s) - i^ >= 2 {
		decoded := u8(headers_hex(s[i^]) * 16 + headers_hex(s[i^ + 1]))

		if headers_unreserved(decoded) {
			i^ += 2; c = decoded
		}
	}

	return headers_lower(c)
}
@(private)
headers_host_equal :: proc(a, b: Header_Authority, scheme: string) -> bool {
	ha, hb := a.host, b.host

	if a.ip6 {
		ha = ha[1:len(ha) - 1]
	}

	if b.ip6 {
		hb = hb[1:len(hb) - 1]
	}

	ip_a, ok_a := net.parse_ip6_address(ha)
	ip_b, ok_b := net.parse_ip6_address(hb)

	if ok_a && ok_b {
		if ip_a != ip_b {
			return false
		}
	} else {
		i, j := 0, 0

		for i < len(a.host) && j < len(b.host) {
			if headers_normalized_byte(a.host, &i) != headers_normalized_byte(b.host, &j) {
				return false
			}
		}

		if i != len(a.host) || j != len(b.host) {
			return false
		}
	}

	return headers_port_normal(a.port, scheme) == headers_port_normal(b.port, scheme)
}
@(private)
headers_port_normal :: proc(port, scheme: string) -> string {
	p := port

	if len(p) == 0 {
		if headers_equal_fold(scheme, "http") {
			p = "80"
		}

		if headers_equal_fold(scheme, "https") {
			p = "443"
		}
	}

	for len(p) > 1 && p[0] == '0' {
		p = p[1:]
	}

	return p
}
// One Content-Length value: decimal digits, optionally between blanks. A
// list ("42, 42") or a second field line (prior present) is malformed, as on
// HTTP/1 and HTTP/3: the framing of a message has one length, so the
// identical-value lists RFC 9110 section 8.6 lets a recipient accept are
// refused rather than collapsed.
headers_length :: proc(s: string, prior: Maybe(u64)) -> (Maybe(u64), bool) {
	if prior != nil {
		return nil, false
	}

	i := 0

	for i < len(s) && is_blank(s[i]) {
		i += 1
	}

	start := i
	value := u64(0)

	for i < len(s) && is_digit(s[i]) {
		digit := u64(s[i] - '0')

		if value > (max(u64) - digit) / 10 {
			return nil, false
		}

		value = value * 10 + digit
		i += 1
	}

	if i == start {
		return nil, false
	}

	for i < len(s) && is_blank(s[i]) {
		i += 1
	}

	if i != len(s) {
		return nil, false
	}

	return value, true
}
@(private)
headers_validate_internal :: proc(
	fields: []hpack.Field,
	kind: Header_Kind,
	options: Header_Options,
	ignore_connect_framing: bool,
) -> (
	Header_Summary,
	Error,
) {
	list_bytes, error := headers_preflight(fields, kind, options)
	if error != nil {
		return {}, error
	}
	summary := Header_Summary {
		fields     = fields,
		list_bytes = list_bytes,
	}
	seen: u8
	regular := false
	host: string
	host_seen := false
	for field in fields {
		name, value := field.name, field.value

		if len(name) == 0 {
			return {}, headers_protocol_error()
		}

		pseudo := name[0] == ':'
		token := name

		if pseudo {
			token = name[1:]
		}

		if !headers_token(token) {
			return {}, headers_protocol_error()
		}

		for i in 0 ..< len(token) {
			if token[i] >= 'A' && token[i] <= 'Z' {
				return {}, headers_protocol_error()
			}
		}

		if len(value) > 0 && (is_blank(value[0]) || is_blank(value[len(value) - 1])) {
			return {}, headers_protocol_error()
		}

		for i in 0 ..< len(value) {
			if value[i] < 32 && value[i] != '\t' || value[i] == 127 {
				return {}, headers_protocol_error()
			}
		}

		if pseudo {
			if regular || kind == .Trailers {
				return {}, headers_protocol_error()
			}

			bit: u8

			switch name {
			case ":method":
				bit = 1
				summary.method = value
			case ":scheme":
				bit = 2
				summary.scheme = value
			case ":authority":
				bit = 4
				summary.authority = value
				summary.authority_present = true
			case ":path":
				bit = 8
				summary.path = value
			case ":status":
				bit = 16

				if len(value) != 3 || value[0] < '1' || value[0] > '5' || !is_digit(value[1]) || !is_digit(value[2]) {
					return {}, headers_protocol_error()
				}

				summary.status = u16(value[0] - '0') * 100 + u16(value[1] - '0') * 10 + u16(value[2] - '0')

				if summary.status == 101 {
					return {}, headers_protocol_error()
				}
			case ":protocol":
				bit = 32
				summary.protocol = value
			case:
				return {}, headers_protocol_error()
			}

			if seen & bit != 0 || kind == .Request && bit == 16 || kind == .Response && bit != 16 {
				return {}, headers_protocol_error()
			}

			seen |= bit
		} else {
			regular = true

			switch name {
			case "connection", "proxy-connection", "keep-alive", "upgrade":
				return {}, headers_protocol_error()
			case "transfer-encoding":
				if !ignore_connect_framing {
					return {}, headers_protocol_error()
				}
			case "te":
				if kind != .Request || !headers_equal_fold(value, "trailers") {
					return {}, headers_protocol_error()
				}
			case "host":
				if kind == .Trailers || host_seen {
					return {}, headers_protocol_error()
				}

				host = value
				host_seen = true
			case "content-length":
				if kind == .Trailers {
					return {}, headers_protocol_error()
				}

				if !ignore_connect_framing {
					length, ok := headers_length(value, summary.content_length)

					if !ok {
						return {}, headers_protocol_error()
					}

					summary.content_length = length
				}
			}
		}
	}
	if kind == .Request {
		if seen & 1 == 0 || !headers_token(summary.method) {
			return {}, headers_protocol_error()
		}

		connect := summary.method == "CONNECT"
		extended := seen & 32 != 0

		if extended && (!connect || !options.extended_connect_enabled || !headers_token(summary.protocol)) {
			return {}, headers_protocol_error()
		}

		if connect && !extended {
			if seen & 4 == 0 || seen & (2 | 8) != 0 {
				return {}, headers_protocol_error()
			}
		} else {
			if seen & (2 | 8) != (2 | 8) || !headers_scheme(summary.scheme) {
				return {}, headers_protocol_error()
			}

			if summary.path == "*" {
				if summary.method != "OPTIONS" {
					return {}, headers_protocol_error()
				}
			} else {
				if !headers_uri_piece(summary.path, true) ||
				   len(summary.path) > 0 && summary.path[0] != '/' && summary.path[0] != '?' {
					return {}, headers_protocol_error()
				}

				if headers_equal_fold(summary.scheme, "http") || headers_equal_fold(summary.scheme, "https") {
					if len(summary.path) == 0 || summary.path[0] != '/' {
						return {}, headers_protocol_error()
					}
				}
			}

			if extended && seen & 4 == 0 {
				return {}, headers_protocol_error()
			}
		}

		allow_userinfo :=
			!headers_equal_fold(summary.scheme, "http") && !headers_equal_fold(summary.scheme, "https") && !connect
		allow_empty_host :=
			!headers_equal_fold(summary.scheme, "http") &&
			!headers_equal_fold(summary.scheme, "https") &&
			!(connect && !extended)
		authority: Header_Authority

		if seen & 4 != 0 {
			valid: bool
			authority, valid = headers_authority(
				summary.authority,
				connect && !extended,
				allow_userinfo,
				allow_empty_host,
			)

			if !valid {
				return {}, headers_protocol_error()
			}
		}

		if host_seen {
			parsed, valid := headers_authority(host, false, false, allow_empty_host)

			if !valid || seen & 4 != 0 && !headers_host_equal(authority, parsed, summary.scheme) {
				return {}, headers_protocol_error()
			}
		}

		// HTTP(S) target URIs require a nonempty authority; Host fallback is
		// accepted for translated requests. Other schemes may have none.
		if (headers_equal_fold(summary.scheme, "http") || headers_equal_fold(summary.scheme, "https")) &&
		   seen & 4 == 0 &&
		   !host_seen {
			return {}, headers_protocol_error()
		}
	}
	if kind == .Response {
		if seen != 16 {
			return {}, headers_protocol_error()
		}

		if _, present := summary.content_length.?; present && (summary.status < 200 || summary.status == 204) {
			return {}, headers_protocol_error()
		}
	}
	return summary, {}
}

// Preflight caller-controlled counts/lengths before any semantic scan (including
// the CONNECT response status lookahead). Bounds are checked by subtraction.
@(private)
headers_preflight :: proc(fields: []hpack.Field, kind: Header_Kind, options: Header_Options) -> (int, Error) {
	if kind < .Request ||
	   kind > .Trailers ||
	   options.max_fields < 0 ||
	   options.max_fields > int(hpack.MAX_FIELDS) ||
	   options.max_list_bytes < 0 ||
	   options.max_list_bytes > int(hpack.MAX_DECODED_FIELD_BYTES) {
		return 0, HTTP2_Error.Invalid_Config
	}

	if len(fields) > options.max_fields {
		return 0, HTTP2_Error.Limit_Exceeded
	}

	total := 0

	for field in fields {
		remaining := options.max_list_bytes - total

		if remaining < 32 || len(field.name) > remaining - 32 || len(field.value) > remaining - 32 - len(field.name) {
			return 0, HTTP2_Error.Limit_Exceeded
		}

		total += len(field.name) + len(field.value) + 32
	}

	return total, {}
}

Promise_Policy :: enum {
	Decline,
	Offer,
}
Promise_Attestation :: struct {
	safe, cacheable, authoritative: bool,
}
Promise_Decision :: enum {
	Decline,
	Accept,
}
@(private)
Promise_Decision_State :: enum {
	None,
	Pending,
	Accepted,
	Declined,
}
@(private)
Promise_State :: struct {
	parent:                    Stream_Handle,
	decision:                  Promise_Decision_State,
	offered, response_started: bool,
}

@(private)
promise_attested :: proc(a: Promise_Attestation) -> bool {return a.safe && a.cacheable && a.authoritative}

// Parent ownership is established before child allocation or a caller yield.
// A valid observed child ID is never retried through admission on pressure.
@(private)
promise_receive_input :: proc(
	s: ^Connection_State,
	parent_id, promised_id: u32,
) -> (
	Header_Block_Input,
	Receive_Step,
) {
	input := Header_Block_Input {
		kind               = .Push_Promise,
		wire_stream_id     = parent_id,
		promised_stream_id = promised_id,
	}
	policy := s._local_settings._acknowledged
	if s._config.role != .Client || !policy.enable_push || parent_id & 1 == 0 {
		return {}, {work_used = 1, error = .Protocol_Error, scope = .Connection}
	}
	parent, found := stream_map_find(&s._streams, parent_id)
	if !found {
		return {}, {work_used = 1, error = .Protocol_Error, scope = .Connection}
	}
	info, _ := stream_map_get(&s._streams, parent)
	transition, error, scope := stream_transition(info.state, .Receive_Promise, false, info.close_reason, info.grace)
	if error != nil {
		// A promise on a parent that cannot carry one is a connection error
		// (RFC 9113 section 6.6). Failing only the stream would skip the field
		// block and leave the HPACK decoder out of step with the peer.
		if scope != .Connection {
			error, scope = flow_peer_error(.Protocol_Error, 0)
		}

		return {}, {work_used = 1, error = error, scope = scope}
	}
	if promised_id == 0 ||
	   promised_id > MAX_STREAM_ID ||
	   promised_id & 1 != 0 ||
	   promised_id <= s._streams._last_remote {
		return {}, {work_used = 1, error = .Protocol_Error, scope = .Connection}
	}
	input.related_stream = parent
	parent_runtime := receive_runtime(s, parent)
	if parent_runtime != nil {
		retained, retention := stream_lifetime_retain(parent_runtime._lifetime)

		if retention != nil {
			return {}, {work_used = 1, error = retention}
		}

		input.related_lifetime = retained
	}
	if transition.disposition != .Process || !lifecycle_remote_open_allowed(s, promised_id) {
		s._streams._last_remote = promised_id
		input.disposition = .Decode_And_Discard
		input.refusal = Error_Code.Cancel
		return input, {work_used = 1}
	}
	child, admission, _ := stream_map_remote(&s._streams, promised_id, true, false)
	if admission != nil {
		input.disposition = .Decode_And_Discard
		input.refusal = Error_Code.Refused_Stream
		return input, {work_used = 1}
	}
	runtime := s._runtime[child.slot]
	runtime._handle = child
	runtime._promise = {
		parent = parent,
	}
	runtime._send = {}
	runtime._send_message = {}
	runtime._receive_message = {}
	runtime._send_window = i64(s._peer.initial_window_size)
	runtime._receive_window = i64(policy.initial_window_size)
	runtime._receive_held = 0
	runtime._receive_grown = 0
	input.stream = child
	input.runtime = runtime
	cell, witness, created := stream_lifetime_create_tracked(&s._resources, false)
	if created != nil {
		input.disposition = .Decode_And_Discard
		input.refusal = Error_Code.Refused_Stream

		if created == budget.Scope_Error.Closed {
			// The scope closed: a local cause that ends the connection
			// without blaming the peer (GOAWAY NO_ERROR).
			lifecycle_defer_lifetime(s, &input.related_lifetime)
			return {}, {work_used = 1, error = created, scope = .Connection}
		}

		return input, {work_used = 1}
	}
	runtime._lifetime = cell
	runtime._lifecycle.retirement = witness
	retained, retention := stream_lifetime_retain(cell)
	assert(retention == nil)
	input.primary_lifetime = retained
	input.disposition = .Process
	return input, {work_used = 1}
}

@(private)
promise_receive_validate :: proc(
	s: ^Connection_State,
	fields: []hpack.Field,
) -> (
	Header_Summary,
	Message_State,
	Error,
) {
	request, _ := message_init(.Request, "", .Receive)
	summary, error := message_headers(&request, fields, true, send_header_limits(s, false))
	if error != nil {
		return {}, {}, error
	}
	if !summary.authority_present {
		return {}, {}, Error_Code.Protocol_Error
	}
	if length, present := summary.content_length.?; present && length != 0 {
		return {}, {}, Error_Code.Protocol_Error
	}
	response, association := message_init(.Response, summary.method, .Receive)
	if association != nil {
		return {}, {}, Error_Code.Protocol_Error
	}
	return summary, response, {}
}

@(private)
promise_receive_publish :: proc(
	s: ^Connection_State,
	input: ^Header_Block_Input,
	summary: Header_Summary,
	response: Message_State,
	owner: ^Headers_Owner,
) -> Receive_Step {
	runtime := input.runtime
	if runtime == nil || runtime._handle != input.stream {
		return {error = .Internal_Error, scope = .Connection}
	}
	if s._options.promise_policy == .Decline || runtime._promise.decision == .Declined {
		runtime._promise.decision = .Declined
		return lifecycle_stream_failure(s, input.stream, input.promised_stream_id, .Cancel)
	}
	if _, error := events_enqueue_index(&s._events); error != nil {
		return {status = .Backpressure, reason = .Events}
	}
	error := events_enqueue_headers(
		&s._events,
		Promise_Event {
			parent = input.related_stream,
			wire_stream_id = input.wire_stream_id,
			promised_stream_id = input.promised_stream_id,
			summary = summary,
		},
		owner,
		input.related_lifetime,
	)
	if error != nil {
		if error == HTTP2_Error.Limit_Exceeded {
			return {status = .Backpressure, reason = .Events}
		}

		return {work_used = 1, error = error}
	}
	runtime._receive_message = response
	runtime._promise.decision = .Pending
	runtime._promise.offered = true
	s._inbound._last_processed_remote = max(s._inbound._last_processed_remote, input.promised_stream_id)
	return {work_used = 1, status = .Ready, stop_input = true}
}

// This gate applies even when END_STREAM would make the final map state Closed.
@(private)
promise_activation_prepare :: proc(s: ^Connection_State, handle: Stream_Handle) -> (Stream_Activation, Error) {
	runtime := receive_runtime(s, handle)

	if runtime == nil || runtime._lifetime == nil {
		return {}, .Invalid_State
	}

	info, _ := stream_map_get(&s._streams, handle)
	if info.state != .Reserved_Local && info.state != .Reserved_Remote ||
	   runtime._promise.decision != .Accepted ||
	   runtime._promise.response_started {
		return {}, .Invalid_State
	}

	if s._streams._active >= s._streams._config.max_active {
		return {}, HTTP2_Error.Limit_Exceeded
	}

	directional, valid := stream_map_directional_stats(&s._streams)
	assert(valid)

	if info.state == .Reserved_Local {
		if s._config.role != .Server || send_peer_excluded(s, handle) {
			return {}, HTTP2_Error.Closed
		}

		if maximum, present := s._peer.max_concurrent_streams.?;
		   present && u64(directional.local_active) >= u64(maximum) {
			return {}, HTTP2_Error.Limit_Exceeded
		}
	} else {
		if s._config.role != .Client {
			return {}, .Invalid_State
		}

		if maximum, present := s._local_settings._acknowledged.max_concurrent_streams.?;
		   present && u64(directional.remote_active) >= u64(maximum) {
			return {}, HTTP2_Error.Limit_Exceeded
		}
	}

	return stream_lifetime_activation_prepare(runtime._lifetime)
}
@(private)
promise_activation_commit :: proc(s: ^Connection_State, handle: Stream_Handle, owner: ^Stream_Activation) {
	runtime := receive_runtime(s, handle)
	assert(runtime != nil && owner != nil && owner.active && owner.cell == runtime._lifetime)
	stream_lifetime_activation_commit(owner)
	runtime._promise.response_started = true
}

connection_promise_decide :: proc(
	c: ^Connection,
	parent: Stream_Handle,
	promised_id: u32,
	decision: Promise_Decision,
	attestation: Promise_Attestation = {},
) -> (
	Stream_Handle,
	Error,
) {
	if !connection_valid(c) || c._busy {
		return {}, .Invalid_State
	}
	s := c._state
	if s._config.role != .Client || decision != .Decline && decision != .Accept {
		return {}, .Invalid_Input
	}
	if error := send_mutation_check(s); error != nil {
		return {}, error
	}
	child, found := stream_map_find(&s._streams, promised_id)
	if !found {
		return {}, .Invalid_Input
	}
	runtime := receive_runtime(s, child)
	info, _ := stream_map_get(&s._streams, child)
	if runtime == nil ||
	   runtime._promise.parent != parent ||
	   parent.owner_id != s._streams._owner_id ||
	   info.state != .Reserved_Remote ||
	   runtime._promise.decision != .Pending ||
	   !runtime._promise.offered ||
	   runtime._promise.response_started {
		return {}, .Invalid_State
	}
	if decision == .Accept {
		if !promise_attested(attestation) {
			return {}, .Invalid_Input
		}

		runtime._promise.decision = .Accepted
		return child, {}
	}
	c._busy = true
	error, _ := lifecycle_reset_accept(s, child, .Cancel)
	if error == nil {
		runtime._promise.decision = .Declined
	}
	disposal := lifecycle_disposal_take(s)
	c._busy = false
	lifecycle_disposal_destroy(&disposal)
	if error != nil {
		return {}, error
	}
	return child, {}
}

@(private)
promise_frame :: proc(storage: []u8, encoded_len: int, parent_id, promised_id, peer_max: u32) -> int {
	assert(
		encoded_len >= 0 &&
		parent_id > 0 &&
		parent_id <= MAX_STREAM_ID &&
		promised_id > 0 &&
		promised_id <= MAX_STREAM_ID &&
		promised_id & 1 == 0,
	)
	assert(peer_max >= INITIAL_MAX_FRAME_SIZE && peer_max <= MAX_FRAME_SIZE)
	first := min(encoded_len, int(peer_max) - 4)
	frames := 1 + (encoded_len - first + int(peer_max) - 1) / int(peer_max)
	total := encoded_len + 4 + frames * FRAME_HEADER_SIZE
	assert(total <= len(storage))

	for number := frames - 1; number >= 0; number -= 1 {
		source := 0

		if number > 0 {
			source = first + (number - 1) * int(peer_max)
		}

		count := first

		if number > 0 {
			count = min(int(peer_max), encoded_len - source)
		}

		destination := source + 4 + (number + 1) * FRAME_HEADER_SIZE

		for at := count - 1; at >= 0; at -= 1 {
			storage[destination + at] = storage[source + at]
		}

		flags := u8(0)

		if number == frames - 1 {
			flags = FLAG_END_HEADERS
		}

		if number == 0 {
			output_header_write(storage[:9], u32(count + 4), .Push_Promise, flags, parent_id)
			frame_put_u32(storage, 9, promised_id)
		} else {
			output_header_write(storage[destination - 9:destination], u32(count), .Continuation, flags, parent_id)
		}
	}

	return total
}

@(private)
Promise_Cleanup :: struct {
	wire:                Owned_Buffer,
	parent, child, base: ^Stream_Lifetime,
	witness:             ^Stream_Retirement,
}
@(private)
promise_cleanup :: proc(owner: ^Promise_Cleanup) {
	local := owner^
	owner^ = {}
	owned_buffer_destroy(&local.wire)
	stream_lifetime_release(&local.parent)
	stream_lifetime_release(&local.child)
	stream_lifetime_release(&local.base)
	stream_retirement_release(&local.witness)
}

connection_promise :: proc(
	c: ^Connection,
	parent: Stream_Handle,
	fields: []hpack.Field,
	attestation: Promise_Attestation,
	options: Send_Header_Options = DEFAULT_SEND_HEADER_OPTIONS,
) -> (
	Stream_Handle,
	Error,
) {
	if !connection_valid(c) || c._busy {
		return {}, .Invalid_State
	}
	c._busy = true
	handle, error, cleanup := promise_send(c._state, parent, fields, attestation, options)
	c._busy = false
	promise_cleanup(&cleanup)
	return handle, error
}

@(private)
promise_send :: proc(
	s: ^Connection_State,
	parent: Stream_Handle,
	fields: []hpack.Field,
	attestation: Promise_Attestation,
	options: Send_Header_Options,
) -> (
	Stream_Handle,
	Error,
	Promise_Cleanup,
) {
	cleanup: Promise_Cleanup
	if s._config.role != .Server || !promise_attested(attestation) {
		return {}, .Invalid_Input, cleanup
	}
	if error := send_mutation_check(s); error != nil {
		return {}, error, cleanup
	}
	if error := lifecycle_local_open_allowed(s); error != nil {
		return {}, error, cleanup
	}
	if s._inbound._peer_goaway_seen || !s._peer.enable_push {
		return {}, HTTP2_Error.Closed, cleanup
	}
	runtime := receive_runtime(s, parent)
	if runtime == nil || parent.stream_id & 1 == 0 {
		return {}, .Invalid_Input, cleanup
	}
	info, _ := stream_map_get(&s._streams, parent)
	if _, error, scope := stream_transition(info.state, .Send_Promise, false, info.close_reason, info.grace);
	   error != nil {
		return {}, send_local_error(error, scope), cleanup
	}
	if options.indexing != .Incremental && options.indexing != .Without {
		return {}, HTTP2_Error.Invalid_Config, cleanup
	}
	request, _ := message_init(.Request, "", .Send)
	summary, semantic := message_headers(&request, fields, true, send_header_limits(s))
	if semantic != nil {
		return {}, send_local_error(semantic, violation_scope(semantic, .Stream)), cleanup
	}
	if !summary.authority_present {
		return {}, .Invalid_Input, cleanup
	}
	if length, present := summary.content_length.?; present && length != 0 {
		return {}, .Invalid_Input, cleanup
	}
	response, association := message_init(.Response, summary.method, .Send)
	if association != nil {
		return {}, send_local_error(association), cleanup
	}
	if s._streams._reserved >= s._streams._config.max_reserved {
		return {}, HTTP2_Error.Limit_Exceeded, cleanup
	}
	if !stream_map_slot_usable(&s._streams) {
		return {}, HTTP2_Error.Limit_Exceeded, cleanup
	}
	id := u32(2)
	if s._streams._last_local != 0 {
		if s._streams._last_local > MAX_STREAM_ID - 2 {
			return {}, HTTP2_Error.Limit_Exceeded, cleanup
		}

		id = s._streams._last_local + 2
	}
	maximum := s._config.limits.header_block_bytes
	frame_max := int(s._peer.max_frame_size)
	first := min(maximum, frame_max - 4)
	frames := 1 + (maximum - first + frame_max - 1) / frame_max
	if frames > max(int) / FRAME_HEADER_SIZE || maximum > max(int) - 4 - frames * FRAME_HEADER_SIZE {
		return {}, HTTP2_Error.Invalid_Config, cleanup
	}
	capacity := maximum + 4 + frames * FRAME_HEADER_SIZE
	reservation, available := output_group_preflight(s, parent, capacity)
	if available != nil {
		return {}, available, cleanup
	}
	parent_life, retained := stream_lifetime_retain(runtime._lifetime)
	if retained != nil {
		return {}, retained, cleanup
	}
	cleanup.parent = parent_life
	cell, witness, created := stream_lifetime_create_tracked(&s._resources, false)
	if created != nil {
		return {}, created, cleanup
	}
	cleanup.base = cell
	cleanup.witness = witness
	child_life, child_retained := stream_lifetime_retain(cell)
	if child_retained != nil {
		return {}, child_retained, cleanup
	}
	cleanup.child = child_life
	storage, allocation := connection_bytes(s, capacity, align_of(u8))
	if allocation != nil {
		return {}, allocation, cleanup
	}
	cleanup.wire = {
		chunk = {data = storage, storage = storage, allocator = s._allocator},
	}
	check, checked := output_group_preflight(s, parent, capacity)
	if checked != nil {
		return {}, checked, cleanup
	}
	if check != reservation {
		return {}, .Invalid_State, cleanup
	}
	encoded, error := hpack.encoder_encode(
		&s._encoder,
		storage[:maximum],
		fields,
		options.use_huffman,
		options.indexing,
	)
	if error != nil {
		return {}, send_encoding_error(error), cleanup
	}
	wire_len := promise_frame(storage, encoded, parent.stream_id, id, s._peer.max_frame_size)
	cleanup.wire.chunk.data = storage[:wire_len]
	child, admission := stream_map_local(&s._streams, true, false)
	assert(admission == nil && child.stream_id == id)
	target := s._runtime[child.slot]
	target._handle = child
	target._lifetime = cleanup.base
	cleanup.base = nil
	target._lifecycle.retirement = cleanup.witness
	cleanup.witness = nil
	target._promise = {
		parent   = parent,
		decision = .Accepted,
	}
	target._send = {}
	target._send_message = response
	target._receive_message = {}
	target._send_window = i64(s._peer.initial_window_size)
	target._receive_window = i64(s._local_settings._acknowledged.initial_window_size)
	target._receive_held = 0
	target._receive_grown = 0
	output_group_publish(s, reservation, &cleanup.wire, wire_len, &cleanup.parent, true, child, &cleanup.child)
	s._send.wake = true
	return child, {}, cleanup
}

Message_Direction :: enum {
	Receive,
	Send,
}
Message_Phase :: enum {
	Initial,
	Content,
	Ended,
}
// One direction of one HTTP message, independent of frame/stream state. No
// borrowed method/header bytes are retained. A request and response use separate
// states; the response initializer takes the associated request's raw method.
Message_State :: struct {
	kind:                          Header_Kind,
	direction:                     Message_Direction,
	phase:                         Message_Phase,
	initialized:                   bool,
	request_head, request_connect: bool,
	no_content, tunnel:            bool,
	status:                        u16,
	content_length:                Maybe(u64),
	content_bytes:                 u64,
}
message_init :: proc(
	kind: Header_Kind,
	request_method: string = "",
	direction: Message_Direction = .Receive,
) -> (
	Message_State,
	Error,
) {
	if kind != .Request && kind != .Response || direction != .Receive && direction != .Send {
		return {}, HTTP2_Error.Invalid_Config
	}
	if kind == .Response && !headers_token(request_method) || kind == .Request && len(request_method) > 0 {
		return {}, .Invalid_Input
	}
	return {
		kind = kind,
		direction = direction,
		initialized = true,
		request_head = request_method == "HEAD",
		request_connect = request_method == "CONNECT",
	}, {}
}
// A successful result borrows fields until the caller resets/releases their
// owning section. On every rejection both state and input remain unchanged.
// Resource failure does not imply HPACK synchronization: finish decoding or
// close the connection before discarding an oversized compressed field block.
message_headers :: proc(
	state: ^Message_State,
	fields: []hpack.Field,
	end_stream: bool,
	options := DEFAULT_HEADER_OPTIONS,
) -> (
	Header_Summary,
	Error,
) {
	if state == nil ||
	   !state.initialized ||
	   state.kind != .Request && state.kind != .Response ||
	   state.direction != .Receive && state.direction != .Send ||
	   state.phase < .Initial ||
	   state.phase > .Ended {
		return {}, .Invalid_State
	}
	if state.phase == .Ended || state.tunnel {
		return {}, headers_protocol_error()
	}
	next := state^
	kind := state.kind
	if state.phase == .Content {
		kind = .Trailers
	}
	ignore_connect_framing := false
	// headers_validate_internal preflights and reports any limit/config error
	// before this result is used; the count guard only bounds the lookahead.
	if kind == .Response && state.request_connect && state.direction == .Receive && len(fields) <= options.max_fields {
		// Only a fully validated 2xx response can take the receive exception.
		for field in fields {
			if field.name == ":status" &&
			   len(field.value) == 3 &&
			   field.value[0] == '2' &&
			   is_digit(field.value[1]) &&
			   is_digit(field.value[2]) {
				ignore_connect_framing = true
			}
		}
	}
	summary, error := headers_validate_internal(fields, kind, options, ignore_connect_framing)
	if error != nil {
		return {}, error
	}
	if kind == .Trailers {
		// RFC9110 15.3.5/15.4.5 explicitly prohibit trailers here.
		if !end_stream || state.tunnel || state.status == 204 || state.status == 304 {
			return {}, headers_protocol_error()
		}
	} else if kind == .Response && summary.status < 200 {
		if end_stream {
			return {}, headers_protocol_error()
		}

		return summary, {}
	} else {
		next.phase = .Content
		next.status = summary.status
		next.content_length = summary.content_length
		next.tunnel =
			kind == .Request && summary.method == "CONNECT" ||
			kind == .Response && state.request_connect && summary.status >= 200 && summary.status < 300
		// Any successful CONNECT (including204/205) becomes a tunnel, not
		// response content governed by the status-specific no-content rules.
		next.no_content =
			!next.tunnel && kind == .Response && (state.request_head || summary.status == 204 || summary.status == 304)

		if next.tunnel {
			if kind == .Response && state.direction == .Send {
				for field in fields {
					if field.name == "content-length" || field.name == "transfer-encoding" {
						return {}, headers_protocol_error()
					}
				}
			}

			next.content_length = nil
		}
	}
	if end_stream {
		if length, present := next.content_length.?;
		   present && !next.no_content && !next.tunnel && length != next.content_bytes {
			return {}, headers_protocol_error()
		}

		next.phase = .Ended
	}
	state^ = next
	return summary, {}
}
// content_bytes excludes PADDED's Pad Length byte and padding; frame flow
// accounting separately charges the complete DATA payload. Zero-byte DATA can
// carry END_STREAM even for a response that has no content.
message_data :: proc(state: ^Message_State, content_bytes: u64, end_stream: bool) -> Error {
	if state == nil ||
	   !state.initialized ||
	   state.kind != .Request && state.kind != .Response ||
	   state.direction != .Receive && state.direction != .Send ||
	   state.phase < .Initial ||
	   state.phase > .Ended {
		return .Invalid_State
	}

	if state.phase != .Content ||
	   (state.no_content || state.direction == .Send && state.status == 205 && !state.tunnel) && content_bytes != 0 {
		return headers_protocol_error()
	}

	if content_bytes > max(u64) - state.content_bytes {
		return headers_protocol_error()
	}

	next := state^
	next.content_bytes += content_bytes

	if length, present := next.content_length.?; present && !next.no_content && !next.tunnel {
		if next.content_bytes > length || end_stream && next.content_bytes != length {
			return headers_protocol_error()
		}
	}

	if end_stream {
		next.phase = .Ended
	}

	state^ = next

	return {}
}
