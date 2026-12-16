package http2

import "shared:async/budget"
import "shared:async/http"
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
	// The fields' name tokens (hpack.field_token), one each, when the
	// decoder gave them; empty otherwise.
	tokens:                                    []u8,
	method, scheme, authority, path, protocol: string,
	// Presence is independent of a possibly empty generic URI authority.
	authority_present:                         bool,
	// Validation filled the counts below. A summary built any other way
	// has them zero and unset (h2_server_copy_request counts them then).
	counted:                                   bool,
	status:                                    u16,
	content_length:                            Maybe(u64),
	list_bytes:                                int,
	// What a copy of the regular fields needs, counted as they were
	// validated: the fields that are no cookie and their name and value
	// octets, and the cookie fields with a value and those values' octets
	// joined with "; ". Each is at most max_list_bytes.
	regular_fields, regular_bytes:             u32,
	cookies, cookie_bytes:                     u32,
}

// What the HPACK decoder learnt of a field section as it read it: each
// field's name token (hpack.section_tokens), and whether every name and
// value holds only the octets HTTP/2 allows (hpack.section_well_formed).
// The zero value knows nothing: validation then looks at every field.
Header_Decoded :: struct {
	tokens:      []u8,
	well_formed: bool,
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
	return headers_validate_internal(fields, {}, kind, options, false)
}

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

headers_token :: proc(s: string) -> bool {
	return http.header_name_valid(s)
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

	for i < len(s) && http.is_blank(s[i]) {
		i += 1
	}

	start := i
	value := u64(0)

	for i < len(s) && http.is_digit(s[i]) {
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

	for i < len(s) && http.is_blank(s[i]) {
		i += 1
	}

	if i != len(s) {
		return nil, false
	}

	return value, true
}

// The tokens (hpack.Field.token) of the names validation looks for: their
// indices in the static table (RFC 7541 Appendix A).
HEADERS_TOKEN_AUTHORITY :: u8(1)
HEADERS_TOKEN_METHOD :: u8(2)
HEADERS_TOKEN_PATH :: u8(4)
HEADERS_TOKEN_SCHEME :: u8(6)
HEADERS_TOKEN_STATUS :: u8(8)
HEADERS_TOKEN_CONTENT_LENGTH :: u8(28)
HEADERS_TOKEN_COOKIE :: u8(32)
HEADERS_TOKEN_HOST :: u8(38)
HEADERS_TOKEN_TRANSFER_ENCODING :: u8(57)

// The token of a name validation was given none for (the send side,
// headers_validate): hpack.field_token's for the names validation looks for,
// and FIELD_TOKEN_NONE for every other, which the static table may have
// too. A switch on the few names, not a lookup in the whole static table.
headers_name_token :: proc(name: string) -> u8 {
	switch name {
	case ":authority":
		return HEADERS_TOKEN_AUTHORITY
	case ":method":
		return HEADERS_TOKEN_METHOD
	case ":path":
		return HEADERS_TOKEN_PATH
	case ":scheme":
		return HEADERS_TOKEN_SCHEME
	case ":status":
		return HEADERS_TOKEN_STATUS
	case "content-length":
		return HEADERS_TOKEN_CONTENT_LENGTH
	case "cookie":
		return HEADERS_TOKEN_COOKIE
	case "host":
		return HEADERS_TOKEN_HOST
	case "transfer-encoding":
		return HEADERS_TOKEN_TRANSFER_ENCODING
	}

	return hpack.FIELD_TOKEN_NONE
}

// A :status value (RFC 9113 section 8.3.2): three digits. RFC 9110 section
// 15 processes a status outside 100..599 like a 5xx, so any three digits
// from 100 to 999 pass; 101 does not, as HTTP/2 has no upgrade.
headers_status :: proc(value: string) -> (u16, bool) {
	if len(value) != 3 { return 0, false }
	if value[0] < '1' { return 0, false }
	if value[0] > '9' { return 0, false }
	if !http.is_digit(value[1]) { return 0, false }
	if !http.is_digit(value[2]) { return 0, false }

	status := u16(value[0] - '0') * 100 + u16(value[1] - '0') * 10 + u16(value[2] - '0')

	return status, status != 101
}

// decoded: what the decoder learnt of the fields, or zero to look at each
// name and value here.
headers_validate_internal :: proc(
	fields: []hpack.Field,
	decoded: Header_Decoded,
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

	tokens := decoded.tokens
	assert(len(tokens) == 0 || len(tokens) == len(fields))
	summary := Header_Summary {
		fields     = fields,
		tokens     = tokens,
		list_bytes = list_bytes,
		counted    = true,
	}

	seen: u8
	regular := false
	host: string
	host_seen := false

	for field, at in fields {
		name, value := field.name, field.value

		if len(name) == 0 {
			return {}, headers_protocol_error()
		}

		token := tokens[at] if len(tokens) > 0 else headers_name_token(name)
		pseudo := name[0] == ':'

		// The decoder checked every name and value as it read them, and
		// the facts of a table entry went with it to every field that
		// indexes it. Otherwise each is checked here.
		if !decoded.well_formed {
			if !hpack.field_name_valid(name) || !hpack.field_value_valid(value) {
				return {}, headers_protocol_error()
			}
		}

		if pseudo {
			if regular || kind == .Trailers {
				return {}, headers_protocol_error()
			}

			bit: u8

			switch token {
			case HEADERS_TOKEN_METHOD:
				bit = 1
				summary.method = value
			case HEADERS_TOKEN_SCHEME:
				bit = 2
				summary.scheme = value
			case HEADERS_TOKEN_AUTHORITY:
				bit = 4
				summary.authority = value
				summary.authority_present = true
			case HEADERS_TOKEN_PATH:
				bit = 8
				summary.path = value
			case HEADERS_TOKEN_STATUS:
				bit = 16
				status, valid := headers_status(value)

				if !valid {
					return {}, headers_protocol_error()
				}

				summary.status = status
			case hpack.FIELD_TOKEN_NONE:
				if name != ":protocol" {
					return {}, headers_protocol_error()
				}

				bit = 32
				summary.protocol = value
			case:
				unreachable()
			}

			if seen & bit != 0 || kind == .Request && bit == 16 || kind == .Response && bit != 16 {
				return {}, headers_protocol_error()
			}

			seen |= bit
			continue
		}

		regular = true

		if token != HEADERS_TOKEN_COOKIE {
			summary.regular_fields += 1
			summary.regular_bytes += u32(len(name) + len(value))
		} else if len(value) > 0 {
			// Joined with "; ", as request_cookies_size counts them.
			if summary.cookies > 0 {
				summary.cookie_bytes += 2
			}

			summary.cookies += 1
			summary.cookie_bytes += u32(len(value))
		}

		// RFC 9110 section 6.5.1: no field that frames, routes,
		// authenticates or carries cookies, in either direction (the
		// rule HTTP/1.1 and HTTP/3 share).
		if kind == .Trailers && http.trailer_field_forbidden(name) {
			return {}, headers_protocol_error()
		}

		switch token {
		case HEADERS_TOKEN_TRANSFER_ENCODING:
			if !ignore_connect_framing {
				return {}, headers_protocol_error()
			}
		case HEADERS_TOKEN_HOST:
			if kind == .Trailers || host_seen {
				return {}, headers_protocol_error()
			}

			host = value
			host_seen = true
		case HEADERS_TOKEN_CONTENT_LENGTH:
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
		case hpack.FIELD_TOKEN_NONE:
			switch name {
			case "connection", "proxy-connection", "keep-alive", "upgrade":
				return {}, headers_protocol_error()
			case "te":
				if kind != .Request || !http.ascii_equal_fold(value, "trailers") {
					return {}, headers_protocol_error()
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
		// An http or https target URI (RFC 9110 section 4.2).
		web :=
			http.ascii_equal_fold(summary.scheme, "http") ||
			http.ascii_equal_fold(summary.scheme, "https")

		if extended &&
		   (!connect || !options.extended_connect_enabled || !headers_token(summary.protocol)) {
			return {}, headers_protocol_error()
		}

		if connect && !extended {
			if seen & 4 == 0 || seen & (2 | 8) != 0 {
				return {}, headers_protocol_error()
			}

		} else {
			if seen & (2 | 8) != (2 | 8) || !http.field_scheme_valid(summary.scheme) {
				return {}, headers_protocol_error()
			}

			if summary.path == "*" {
				if summary.method != "OPTIONS" {
					return {}, headers_protocol_error()
				}

			} else {
				if !http.request_target_valid(summary.path) { return {}, headers_protocol_error() }

				if len(summary.path) > 0 && summary.path[0] != '/' && summary.path[0] != '?' {
					return {}, headers_protocol_error()
				}

				if web {
					if len(summary.path) == 0 || summary.path[0] != '/' {
						return {}, headers_protocol_error()
					}
				}
			}

			if extended && seen & 4 == 0 {
				return {}, headers_protocol_error()
			}
		}

		allow_userinfo := !web && !connect
		allow_empty_host := !web && !(connect && !extended)
		authority: http.Field_Authority

		if seen & 4 != 0 {
			valid: bool
			authority, valid = http.field_authority_parse(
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
			parsed, valid := http.field_authority_parse(host, false, false, allow_empty_host)

			if !valid { return {}, headers_protocol_error() }

			if seen & 4 != 0 && !http.field_authority_equal(authority, parsed, summary.scheme) {
				return {}, headers_protocol_error()
			}
		}

		// HTTP(S) target URIs require a nonempty authority; Host fallback is
		// accepted for translated requests. Other schemes may have none.
		if web && seen & 4 == 0 && !host_seen {
			return {}, headers_protocol_error()
		}
	}

	if kind == .Response && seen != 16 {
		return {}, headers_protocol_error()
	}

	return summary, {}
}

// Preflight caller-controlled counts/lengths before any semantic scan (including
// the CONNECT response status lookahead). Bounds are checked by subtraction.
headers_preflight :: proc(
	fields: []hpack.Field,
	kind: Header_Kind,
	options: Header_Options,
) -> (int, Error) {
	if kind < .Request { return 0, HTTP2_Error.Invalid_Config }
	if kind > .Trailers { return 0, HTTP2_Error.Invalid_Config }
	if options.max_fields < 0 { return 0, HTTP2_Error.Invalid_Config }
	if options.max_fields > int(hpack.MAX_FIELDS) { return 0, HTTP2_Error.Invalid_Config }
	if options.max_list_bytes < 0 { return 0, HTTP2_Error.Invalid_Config }

	if options.max_list_bytes > int(hpack.MAX_DECODED_FIELD_BYTES) {
		return 0, HTTP2_Error.Invalid_Config
	}

	if len(fields) > options.max_fields {
		return 0, HTTP2_Error.Header_Section_Oversized
	}

	total := 0

	for field in fields {
		remaining := options.max_list_bytes - total

		if remaining < 32 { return 0, HTTP2_Error.Header_Section_Oversized }
		if len(field.name) > remaining - 32 { return 0, HTTP2_Error.Header_Section_Oversized }

		if len(field.value) > remaining - 32 - len(field.name) {
			return 0, HTTP2_Error.Header_Section_Oversized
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

Promise_Decision_State :: enum {
	None,
	Pending,
	Accepted,
	Declined,
}

Promise_State :: struct {
	parent:                    Stream_Handle,
	decision:                  Promise_Decision_State,
	offered, response_started: bool,
}

promise_attested :: proc(
	a: Promise_Attestation,
) -> bool { return a.safe && a.cacheable && a.authoritative }

// Parent ownership is established before child allocation or a caller yield.
// A valid observed child ID is never retried through admission on pressure.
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
		return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
	}

	parent, found := stream_map_find(&s._streams, parent_id)

	if !found {
		return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
	}

	info, _ := stream_map_get(&s._streams, parent)
	transition, error, scope := stream_transition(
		info.state,
		.Receive_Promise,
		false,
		info.close_reason,
		info.grace,
	)

	if error != nil {
		// A promise on a parent that cannot carry one is a connection error
		// (RFC 9113 section 6.6). Failing only the stream would skip the field
		// block and leave the HPACK decoder out of step with the peer.
		if scope != .Connection {
			error, scope = flow_peer_error(.Protocol_Error, 0)
		}

		return {}, { work_used = 1, error = error, scope = scope }
	}

	if promised_id == 0 {
		return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
	}

	if promised_id > MAX_STREAM_ID {
		return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
	}

	if promised_id & 1 != 0 {
		return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
	}

	if promised_id <= s._streams._last_remote {
		return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
	}

	input.related_stream = parent
	parent_runtime := receive_runtime(s, parent)

	if parent_runtime != nil {
		retained, retention := stream_lifetime_retain(parent_runtime._lifetime)

		if retention != nil {
			return {}, { work_used = 1, error = retention }
		}

		input.related_lifetime = retained
	}

	if transition.disposition != .Process || !lifecycle_remote_open_allowed(s, promised_id) {
		stream_map_observe_remote(&s._streams, promised_id, true)
		input.disposition = .Decode_And_Discard
		input.refusal = Error_Code.Cancel
		return input, { work_used = 1 }
	}

	child, admission, _ := stream_map_remote(&s._streams, promised_id, true, false)

	if admission != nil {
		input.disposition = .Decode_And_Discard
		input.refusal = Error_Code.Refused_Stream
		return input, { work_used = 1 }
	}

	runtime := s._runtime[child.slot]
	runtime._handle = child
	runtime._output_frames = 0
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
			return {}, { work_used = 1, error = created, scope = .Connection }
		}

		return input, { work_used = 1 }
	}

	runtime._lifetime = cell
	runtime._lifecycle.retirement = witness
	retained, retention := stream_lifetime_retain(cell)
	assert(retention == nil)
	input.primary_lifetime = retained
	input.disposition = .Process
	return input, { work_used = 1 }
}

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

	// A promised request must be safe (RFC 9113 section 8.4.1): GET, HEAD,
	// OPTIONS or TRACE (RFC 9110 section 9.2.1).
	if summary.method != "GET" &&
	   summary.method != "HEAD" &&
	   summary.method != "OPTIONS" &&
	   summary.method != "TRACE" {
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

promise_receive_publish :: proc(
	s: ^Connection_State,
	input: ^Header_Block_Input,
	summary: Header_Summary,
	response: Message_State,
	owner: ^Headers_Owner,
) -> Receive_Step {
	runtime := input.runtime

	if runtime == nil || runtime._handle != input.stream {
		return { error = .Internal_Error, scope = .Connection }
	}

	if s._options.promise_policy == .Decline || runtime._promise.decision == .Declined {
		runtime._promise.decision = .Declined
		return lifecycle_stream_failure(s, input.stream, input.promised_stream_id, .Cancel)
	}

	if _, error := events_enqueue_index(&s._events); error != nil {
		return { status = .Backpressure, reason = .Events }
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
			return { status = .Backpressure, reason = .Events }
		}

		return { work_used = 1, error = error }
	}

	runtime._receive_message = response
	runtime._promise.decision = .Pending
	runtime._promise.offered = true
	s._inbound._last_processed_remote = max(
		s._inbound._last_processed_remote,
		input.promised_stream_id,
	)
	return { work_used = 1, status = .Ready, stop_input = true }
}

// This gate applies even when END_STREAM would make the final map state Closed.
promise_activation_prepare :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
) -> (Stream_Activation, Error) {
	runtime := receive_runtime(s, handle)

	if runtime == nil || runtime._lifetime == nil {
		return {}, .Invalid_State
	}

	info, _ := stream_map_get(&s._streams, handle)

	if info.state != .Reserved_Local && info.state != .Reserved_Remote { return {}, .Invalid_State }
	if runtime._promise.decision != .Accepted { return {}, .Invalid_State }
	if runtime._promise.response_started { return {}, .Invalid_State }

	// The reserved push already counts against reserved_streams, and stays
	// within it when it activates; only the peer's SETTINGS bound is checked.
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

promise_activation_commit :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	owner: ^Stream_Activation,
) {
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

	if runtime == nil { return {}, .Invalid_State }
	if runtime._promise.parent != parent { return {}, .Invalid_State }
	if parent.owner_id != s._streams._owner_id { return {}, .Invalid_State }
	if info.state != .Reserved_Remote { return {}, .Invalid_State }
	if runtime._promise.decision != .Pending { return {}, .Invalid_State }
	if !runtime._promise.offered { return {}, .Invalid_State }
	if runtime._promise.response_started { return {}, .Invalid_State }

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

	lifecycle_disposal_finish(c)
	if error != nil {
		return {}, error
	}

	return child, {}
}

promise_frame :: proc(
	storage: []u8,
	encoded_len: int,
	parent_id,
	promised_id,
	peer_max: u32,
) -> int {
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
			output_header_write(
				storage[destination - 9:destination],
				u32(count),
				.Continuation,
				flags,
				parent_id,
			)
		}
	}

	return total
}

Promise_Cleanup :: struct {
	wire:                Owned_Buffer,
	parent, child, base: ^Stream_Lifetime,
	witness:             ^Stream_Retirement,
}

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

	if _, error, scope := stream_transition(
		info.state,
		.Send_Promise,
		false,
		info.close_reason,
		info.grace,
	);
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

	// As send_header_group sizes a HEADERS block: what the fields can encode
	// into, never past header_block_bytes.
	maximum := min(s._config.limits.header_block_bytes, send_header_block_bound(fields, options))
	frame_max := int(s._peer.max_frame_size)
	first := min(maximum, frame_max - 4)
	frames := 1 + (maximum - first + frame_max - 1) / frame_max

	if frames > max(int) / FRAME_HEADER_SIZE { return {}, HTTP2_Error.Invalid_Config, cleanup }

	if maximum > max(int) - 4 - frames * FRAME_HEADER_SIZE {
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
		chunk = { data = storage, storage = storage, allocator = s._allocator },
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
	// The PUSH_PROMISE, published below, counts for it.
	target._output_frames = 0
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
	output_group_publish(
		s,
		reservation,
		&cleanup.wire,
		wire_len,
		&cleanup.parent,
		true,
		child,
		&cleanup.child,
	)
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

	if kind == .Response && !headers_token(request_method) { return {}, .Invalid_Input }
	if kind == .Request && len(request_method) > 0 { return {}, .Invalid_Input }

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
// decoded: what the decoder learnt of the fields, as headers_validate_internal
// takes it.
message_headers :: proc(
	state: ^Message_State,
	fields: []hpack.Field,
	end_stream: bool,
	options := DEFAULT_HEADER_OPTIONS,
	decoded := Header_Decoded{},
) -> (
	Header_Summary,
	Error,
) {
	if state == nil { return {}, .Invalid_State }
	if !state.initialized { return {}, .Invalid_State }
	if state.kind != .Request && state.kind != .Response { return {}, .Invalid_State }
	if state.direction != .Receive && state.direction != .Send { return {}, .Invalid_State }
	if state.phase < .Initial { return {}, .Invalid_State }
	if state.phase > .Ended { return {}, .Invalid_State }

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
	if kind == .Response &&
	   state.request_connect &&
	   state.direction == .Receive &&
	   len(fields) <= options.max_fields {
		// Only a fully validated 2xx response can take the receive exception.
		for field in fields {
			if field.name == ":status" &&
			   len(field.value) == 3 &&
			   field.value[0] == '2' &&
			   http.is_digit(field.value[1]) &&
			   http.is_digit(field.value[2]) {
				ignore_connect_framing = true
			}
		}
	}

	summary, error := headers_validate_internal(
		fields,
		decoded,
		kind,
		options,
		ignore_connect_framing,
	)

	if error != nil {
		return {}, error
	}

	// A server MUST NOT send Content-Length on a 1xx or 204 (RFC 9110 section
	// 8.6). Received, the field is tolerated as the HTTP/1.1 and HTTP/3
	// clients do: neither response has content for it to disagree with, and
	// servers that send content-length: 0 on a 204 are common.
	if kind == .Response &&
	   state.direction == .Send &&
	   (summary.status < 200 || summary.status == 204) {
		if _, present := summary.content_length.?; present {
			return {}, headers_protocol_error()
		}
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
			kind == .Response &&
				state.request_connect &&
				summary.status >= 200 &&
				summary.status < 300
		// Any successful CONNECT (including204/205) becomes a tunnel, not
		// response content governed by the status-specific no-content rules.
		next.no_content =
			!next.tunnel &&
				kind == .Response &&
				(state.request_head || summary.status == 204 || summary.status == 304)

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
	if state == nil { return .Invalid_State }
	if !state.initialized { return .Invalid_State }
	if state.kind != .Request && state.kind != .Response { return .Invalid_State }
	if state.direction != .Receive && state.direction != .Send { return .Invalid_State }
	if state.phase < .Initial { return .Invalid_State }
	if state.phase > .Ended { return .Invalid_State }

	if state.phase != .Content { return headers_protocol_error() }

	if (state.no_content || state.direction == .Send && state.status == 205 && !state.tunnel) &&
	   content_bytes != 0 {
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
