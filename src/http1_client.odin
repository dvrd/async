package async

import "budget"
import "core:mem"
import "core:strings"
import "core:time"
import "http"
import v1 "http/v1"

H1_DEFAULT_INFORMATIONAL :: 7

H1_Exchange_Config :: struct {
	scope:                   Budget_Scope,
	max_head_bytes:          int,
	max_response_body_bytes: i64,
	max_decoded_bytes:       i64,
	max_informational:       int,
	decode:                  bit_set[Coding],
	close:                   bool,
	max_drain_bytes:         i64,
	deadline:                Deadline,
	body_idle_timeout:       time.Duration,
	allocator:               mem.Allocator,
}

H1_Response :: struct {
	status:         HTTP_Status,
	version:        string,
	headers:        []http.Header,
	content_length: i64,
	coding:         Coding,
}

h1_failure_cause :: proc(
	error: Error,
	failure: http.Error,
	decode: Coding_Decode_Error,
	refusal: budget.Scope_Error,
) -> Error {
	if error == nil {
		return nil
	}

	if refusal != .None {
		return refusal
	}

	if decode != .None {
		return decode
	}

	if failure != nil && failure != .IO_Failed && failure != .Deadline_Failed {
		return http_cause(failure)
	}

	return error
}

H1_Exchange :: struct {
	_self:              ^H1_Exchange,
	_runtime:           ^Runtime,
	_task:              ^Task,
	_stream:            ^Stream,
	_config:            H1_Exchange_Config,
	_allocator:         mem.Allocator,
	_binding:           budget.Binding,
	_method:            http.Method,
	_upgrade_requested: bool,
	_deadline_head:     bool,
	_out:               []u8,
	_out_at:            int,
	_out_used:          int,
	_content_length:    i64,
	_body_sent:         i64,
	_chunked:           bool,
	_chunk_left:        u64,
	_ending:            bool,
	_request_finished:  bool,
	_request_bytes:     u64,
	_in:                []u8,
	_in_at:             int,
	_in_used:           int,
	_response_started:  bool,
	_informational:     int,
	_head_bytes:        []u8,
	_head:              v1.Response_Head,
	_response:          H1_Response,
	_have_head:         bool,
	_remaining:         u64,
	_received:          u64,
	_chunk:             v1.Chunk_Decoder,
	_body_done:         bool,
	_reuse:             bool,
	_early:             bool,
	_upgraded:          bool,
	_want_read:         bool,
	_want_write:        bool,
	_idle:              Idle_Clock,
	_decoding:          bool,
	_decoder:           Body_Decoder,
	_encoded:           []u8,
	_encoded_at:        int,
	_encoded_used:      int,
	_wire_done:         bool,
	_decoded_done:      bool,
	_coded_seen:        bool,
	_error:             Error,
	_failure:           http.Error,
	_decode_failure:    Coding_Decode_Error,
	_budget_failure:    budget.Scope_Error,
}

H1_ENCODED_BYTES :: 16 * mem.Kilobyte

h1_exchange_check :: proc(request: ^http.Request, content_length: i64) -> Error {
	if request == nil {
		return HTTP_Error.Invalid_Config
	}

	_, error := h1_request_encode(
		nil,
		request,
		h1_request_profile(request, false),
		{},
		content_length,
		content_length == -1 && len(request.body) == 0,
	)
	if error == nil || error == .Destination_Undersized {
		return nil
	}

	return http_cause(error)
}

h1_exchange_begin :: proc(
	x: ^H1_Exchange,
	task: ^Task,
	stream: ^Stream,
	request: ^http.Request,
	content_length: i64,
	config: H1_Exchange_Config,
) -> Error {
	if x == nil || task == nil || task.runtime == nil || request == nil {
		return General_Error.Invalid_Config
	}

	if x._self != nil {
		return General_Error.Already_Initialized
	}

	if !stream_valid(stream) || stream._handed {
		return .Not_Initialized
	}

	if stream._phase != .Open {
		return stream_phase_error(stream)
	}

	if content_length < -1 || len(request.body) > 0 || len(request.trailers) > 0 {
		return General_Error.Invalid_Config
	}

	if url, parsed := http.url_parse(request.url);
	   parsed == nil && http.url_is_websocket(url) {
		x^ = {
			_error = General_Error.Invalid_Config,
			_failure = .Invalid_URL,
		}

		return x._error
	}

	resolved, valid := h1_client_config(task.runtime, config)

	if !valid {
		return General_Error.Invalid_Config
	}

	if caller_accept, _ := http.request_coding_fields(request.headers); caller_accept {
		resolved.decode = {}
	}

	candidate := H1_Exchange {
		_runtime        = task.runtime,
		_task           = task,
		_stream         = stream,
		_config         = resolved,
		_allocator      = resolved.allocator,
		_method         = request.method,
		_content_length = content_length,
		_chunked        = content_length == -1,
	}

	if budget.managed(resolved.scope) {
		binding, error := budget.create(resolved.scope, { backing = resolved.allocator })

		if error != nil {
			x^ = {
				_error          = budget_allocator_failure(error),
				_budget_failure = error.(budget.Scope_Error) or_else .None,
			}

			return x._error
		}

		candidate._binding = binding
		candidate._allocator = budget.allocator(binding)
	}

	allocation: mem.Allocator_Error
	rejected := budget_rejections(candidate._allocator)
	candidate._out, allocation = make([]u8, http.MAX_HEADER_SIZE, candidate._allocator)
	if allocation == nil {
		candidate._in, allocation = make([]u8, resolved.max_head_bytes, candidate._allocator)
	}

	if allocation != nil {
		failure, refusal := allocation_failure_budget(candidate._allocator, allocation, rejected)
		h1_exchange_free(&candidate)
		x^ = {
			_error          = failure,
			_budget_failure = refusal,
		}

		return failure
	}

	candidate._upgrade_requested = h1_request_profile(request, false) == .Upgrade
	profile := h1_request_profile(request, resolved.close)
	n, encoded := h1_request_encode(
		candidate._out,
		request,
		profile,
		resolved.decode,
		content_length,
		candidate._chunked,
	)
	if encoded != nil {
		h1_exchange_free(&candidate)
		x^ = {
			_error = General_Error.Invalid_Config,
			_failure = encoded,
		}

		return x._error
	}

	candidate._out_used = n
	x^ = candidate
	x._self = x

	return {}
}

h1_exchange_write :: proc(x: ^H1_Exchange, data: []u8) -> (int, Error) {
	if !h1_exchange_valid(x) {
		return 0, .Not_Initialized
	}

	if error := task_check(x._task); error != nil {
		return 0, error
	}

	if x._request_finished || x._ending {
		return 0, .Wrong_Phase
	}

	_ = stream_drive(x._stream)
	if x._error != nil {
		return 0, x._error
	}

	if x._early || h1_exchange_probe(x) {
		return 0, .EOF
	}

	if x._error != nil {
		return 0, x._error
	}

	if !x._chunked && i64(len(data)) > x._content_length - x._body_sent {
		return 0, General_Error.Invalid_Config
	}

	if error := h1_exchange_flush(x); error != nil {
		return 0, error
	}

	if len(data) == 0 {
		return 0, {}
	}

	data := data

	if x._chunked {
		if x._chunk_left == 0 {
			size, encoded := v1.chunk_size_encode(h1_exchange_out_room(x), u64(len(data)))

			if encoded != nil {
				return 0, h1_exchange_fail(x, internal_fault(), encoded)
			}

			x._out_used += size
			x._chunk_left = u64(len(data))
			if error := h1_exchange_flush(x); error != nil {
				return 0, error
			}
		}

		if u64(len(data)) > x._chunk_left {
			data = data[:x._chunk_left]
		}
	}

	n, error := stream_write(x._stream, data, x._config.deadline)

	if n > 0 {
		x._body_sent += i64(n)
		x._request_bytes += u64(n)
		if x._chunked {
			x._chunk_left -= u64(n)
			if x._chunk_left == 0 {
				x._out_used += copy(h1_exchange_out_room(x), "\r\n")
			}
		}
	}

	switch error {
	case nil:
		return n, {}
	case .Pending:
		x._want_write = true
		if h1_exchange_early(x) {
			return 0, .EOF
		}

		return 0, error
	}

	if h1_exchange_early(x) {
		return 0, .EOF
	}

	return 0, h1_exchange_fail(x, error, h1_io_failure(error))
}

h1_exchange_finish :: proc(x: ^H1_Exchange, trailers: []http.Header = nil) -> Error {
	if !h1_exchange_valid(x) {
		return .Not_Initialized
	}

	if error := task_check(x._task); error != nil {
		return error
	}

	_ = stream_drive(x._stream)
	if len(trailers) > 0 && !x._chunked {
		return .Unsupported_Operation
	}

	if x._error != nil {
		return x._error
	}

	if x._early {
		return .EOF
	}

	if x._request_finished {
		return {}
	}

	if h1_exchange_probe(x) {
		return .EOF
	}

	if x._error != nil {
		return x._error
	}

	if x._chunked {
		if !x._ending {
			if x._chunk_left > 0 {
				return .Wrong_Phase
			}

			if invalid := v1.request_trailers_validate(trailers); invalid != nil {
				return General_Error.Invalid_Config
			}

			if error := h1_exchange_flush(x); error != nil {
				return error
			}

			last, encoded := v1.chunk_last_encode(h1_exchange_out_room(x), trailers)

			if encoded != nil {
				return h1_exchange_fail(x, internal_fault(), encoded)
			}

			x._out_used += last
			x._ending = true
		}

	} else if x._body_sent != x._content_length {
		return .Wrong_Phase
	}

	if error := h1_exchange_flush(x); error != nil {
		return error
	}

	x._request_finished = true

	return {}
}

h1_exchange_head :: proc(x: ^H1_Exchange) -> (H1_Response, Error) {
	if !h1_exchange_valid(x) {
		return {}, .Not_Initialized
	}

	if error := task_check(x._task); error != nil {
		return {}, error
	}

	_ = stream_drive(x._stream)
	if x._have_head {
		return x._response, {}
	}

	if x._error != nil {
		return {}, x._error
	}

	if !x._request_finished && !x._early {
		if x._chunked ? !x._ending : x._body_sent != x._content_length {
			_ = h1_exchange_flush(x)
			if !x._early {
				if x._error != nil {
					return {}, x._error
				}

				return {}, .Wrong_Phase
			}

		} else if error := h1_exchange_finish(x); error != nil {
			return {}, error
		}
	}

	for !x._have_head {
		decoded, error := h1_exchange_decode_head(x)

		if error != nil {
			return {}, error
		}

		if !decoded {
			x._want_read = true
			return {}, .Pending
		}
	}

	return x._response, {}
}

h1_exchange_read :: proc(x: ^H1_Exchange, buffer: []u8) -> (int, Error) {
	if !h1_exchange_valid(x) {
		return 0, .Not_Initialized
	}

	if error := task_check(x._task); error != nil {
		return 0, error
	}

	if !x._have_head {
		return 0, .Wrong_Phase
	}

	_ = stream_drive(x._stream)
	if x._error != nil {
		return 0, x._error
	}

	if x._decoding {
		if x._decoded_done {
			return 0, .EOF
		}

		if len(buffer) == 0 {
			return 0, {}
		}

		return h1_exchange_decode(x, buffer)
	}

	if x._body_done {
		return 0, .EOF
	}

	if len(buffer) == 0 {
		return 0, {}
	}

	return h1_exchange_wire(x, buffer)
}

h1_exchange_decode :: proc(x: ^H1_Exchange, buffer: []u8) -> (int, Error) {
	stalls := 0

	for {
		if x._encoded_at == x._encoded_used && !x._wire_done {
			n, error := h1_exchange_wire(x, x._encoded)

			switch error {
			case nil:
				x._encoded_at, x._encoded_used = 0, n
			case .EOF:
				x._wire_done = true
				x._encoded_at, x._encoded_used = 0, 0
			case:
				return 0, error
			}
		}

		input := x._encoded[x._encoded_at:x._encoded_used]

		if x._decoded_done {
			if len(input) > 0 {
				return 0, h1_exchange_decode_fail(x, .Trailing_Data)
			}

			if x._wire_done {
				return 0, .EOF
			}

			continue
		}

		if len(input) == 0 && x._wire_done && !x._coded_seen {
			x._decoded_done = true
			return 0, .EOF
		}

		if len(input) > 0 {
			x._coded_seen = true
		}

		result := body_decoder_step(&x._decoder, input, buffer, x._wire_done)
		x._encoded_at += result.consumed
		if result.err != .None {
			return 0, h1_exchange_decode_fail(x, result.err)
		}

		if result.status == .Done {
			x._decoded_done = true
		}

		if result.produced > 0 {
			return result.produced, {}
		}

		if x._decoded_done {
			continue
		}

		if result.consumed == 0 && x._wire_done && x._encoded_at == x._encoded_used {
			return 0, h1_exchange_decode_fail(x, .Truncated)
		}

		if result.consumed == 0 && len(input) > 0 {
			stalls += 1
			if stalls > H1_DECODE_STALLS {
				return 0, h1_exchange_decode_fail(x, .Invalid_State)
			}
		}
	}
}

H1_DECODE_STALLS :: 64

h1_exchange_decode_fail :: proc(x: ^H1_Exchange, failure: Coding_Decode_Error) -> Error {
	if x._decode_failure == .None {
		x._decode_failure = failure
	}

	return h1_exchange_fail(x, decode_failure(failure), .Content_Decoding_Failed)
}

h1_exchange_wire :: proc(x: ^H1_Exchange, buffer: []u8) -> (int, Error) {
	if x._body_done {
		return 0, .EOF
	}

	switch x._head.framing {
	case .None:
		h1_exchange_body_end(x)
		return 0, .EOF
	case .Length:
		want := int(min(u64(len(buffer)), x._remaining))
		n: int
		if x._in_at < x._in_used {
			n = copy(buffer[:want], x._in[x._in_at:x._in_used])
			x._in_at += n
		} else {
			count, error := h1_exchange_read_input(x, buffer[:want])

			if error == .EOF {
				return 0, h1_exchange_fail(x, protocol_failed(), .Unexpected_EOF)
			}

			if error != nil {
				return 0, error
			}

			n = count
		}

		x._remaining -= u64(n)
		x._received += u64(n)
		if x._remaining == 0 {
			h1_exchange_body_end(x)
		}

		return n, {}
	case .Chunked:
		for {
			if x._in_at == x._in_used {
				x._in_at, x._in_used = 0, 0
				count, error := h1_exchange_read_input(x, x._in)

				if error == .EOF {
					return 0, h1_exchange_fail(x, protocol_failed(), .Unexpected_EOF)
				}

				if error != nil {
					return 0, error
				}

				x._in_used = count
				if count == 0 {
					x._want_read = true
					return 0, .Pending
				}
			}

			consumed, written, done, failure := v1.chunk_decoder_feed(
				&x._chunk,
				x._in[x._in_at:x._in_used],
				buffer,
			)
			x._in_at += consumed
			x._received += u64(consumed)
			if failure != nil {
				if failure == .Body_Oversized {
					return 0, h1_exchange_fail(x, .Capacity, failure)
				}

				return 0, h1_exchange_fail(x, protocol_failed(), failure)
			}

			if done {
				h1_exchange_body_end(x)
			}

			if written > 0 {
				return written, {}
			}

			if done {
				return 0, .EOF
			}
		}
	case .EOF:
		n: int
		if x._in_at < x._in_used {
			n = copy(buffer, x._in[x._in_at:x._in_used])
			x._in_at += n
		} else {
			count, error := h1_exchange_read_input(x, buffer)

			if error == .EOF {
				h1_exchange_body_end(x)
				return 0, error
			}

			if error != nil {
				return 0, error
			}

			n = count
		}

		x._received += u64(n)
		if x._received > u64(x._config.max_response_body_bytes) {
			return 0, h1_exchange_fail(x, .Capacity, .Body_Oversized)
		}

		return n, {}
	}

	return 0, internal_fault()
}

h1_exchange_wait :: proc(x: ^H1_Exchange) -> Error {
	if !h1_exchange_valid(x) {
		return .Not_Initialized
	}

	if error := task_check(x._task); error != nil {
		return error
	}

	read, write := x._want_read, x._want_write

	if !read && !write {
		sending := !x._request_finished && !x._early

		if sending && x._out_at < x._out_used {
			flushed := h1_exchange_flush(x)

			if x._early || flushed == nil {
				return {}
			}

			if flushed != .Pending {
				return flushed
			}
		}

		write = sending && x._out_at < x._out_used
		read = (!sending && !x._have_head) || (!write && h1_exchange_body_pending(x))
	}

	if write && !x._have_head {
		read = true
	}

	x._want_read, x._want_write = false, false
	deadline := x._config.deadline

	if x._idle.armed {
		if idle_clock_expired(&x._idle, x._runtime) {
			return h1_exchange_fail(x, .Deadline_Exceeded, .Deadline_Failed)
		}

		deadline = h2_earlier(deadline, idle_clock_deadline(&x._idle, x._runtime))
	}

	error := stream_wait(x._stream, read, write, deadline)

	switch error {
	case nil:
		if read && !x._request_finished && !x._early {
			_ = h1_exchange_probe(x, idle = !write)
		}

		return error
	case .Pending:
		return error
	}

	return h1_exchange_fail(x, error, h1_io_failure(error))
}

h1_exchange_body_pending :: proc(x: ^H1_Exchange) -> bool {
	return !x._request_finished && !x._ending && (x._chunked || x._body_sent != x._content_length)
}

h1_exchange_reusable :: proc(x: ^H1_Exchange) -> bool {
	return h1_exchange_response_complete(x) && x._request_finished && x._reuse
}

h1_exchange_response_complete :: proc(x: ^H1_Exchange) -> bool {
	return(
		h1_exchange_valid(x) &&
		x._error == nil &&
		x._have_head &&
		x._body_done &&
		(!x._decoding || x._decoded_done) \
	)
}

h1_response_switches :: proc(headers: []http.Header) -> bool {
	upgrade, listed := false, false

	for field in headers {
		if http.ascii_equal_fold(field.name, "Upgrade") && http.trim_ows(field.value) != "" {
			upgrade = true
		}

		if !http.ascii_equal_fold(field.name, "Connection") {
			continue
		}

		remaining := field.value

		for token in strings.split_iterator(&remaining, ",") {
			listed = listed || http.ascii_equal_fold(http.trim_ows(token), "upgrade")
		}
	}

	return upgrade && listed
}

h1_exchange_drain :: proc(x: ^H1_Exchange) -> bool {
	if !h1_exchange_valid(x) { return false }
	if x._error != nil { return false }
	if !x._have_head { return false }
	if !x._request_finished { return false }
	if !x._reuse { return false }
	if x._config.max_drain_bytes <= 0 { return false }
	if x._head.framing == .EOF { return false }

	if x._head.framing == .Length && x._remaining > u64(x._config.max_drain_bytes) {
		return false
	}

	drained: i64
	scratch: [4096]u8
	for !x._body_done {
		n, error := h1_exchange_wire(x, scratch[:])
		drained += i64(n)
		if error == .EOF {
			break
		}

		if error != nil || drained > x._config.max_drain_bytes {
			return false
		}
	}

	x._decoded_done = true

	return h1_exchange_reusable(x)
}

h1_exchange_failure :: proc(x: ^H1_Exchange) -> Error {
	if x == nil {
		return nil
	}

	if !owner_or_idle(x._task, "h1_exchange_failure") {
		return nil
	}

	return h1_failure_cause(x._error, x._failure, x._decode_failure, x._budget_failure)
}

h1_exchange_sent :: proc(x: ^H1_Exchange) -> (on_wire: bool, response_started: bool) {
	if !h1_exchange_valid(x) {
		return false, false
	}

	if !owner_or_idle(x._task, "h1_exchange_sent") {
		return false, false
	}

	return x._request_bytes > 0, x._response_started
}

h1_exchange_detach :: proc(x: ^H1_Exchange) -> (H1_Upgrade, bool) {
	if !h1_exchange_valid(x) { return {}, false }
	if !x._have_head { return {}, false }
	if !x._body_done { return {}, false }
	if (x._decoding && !x._decoded_done) { return {}, false }

	if !owner_or_idle(x._task, "h1_exchange_detach") {
		return {}, false
	}

	return { stream = x._stream, prefetched = x._in[x._in_at:x._in_used] }, true
}

h1_exchange_cancel :: proc(x: ^H1_Exchange) {
	if !h1_exchange_valid(x) {
		return
	}

	if !owner_or_idle(x._task, "h1_exchange_cancel") {
		return
	}

	_ = h1_exchange_fail(x, .Host_Cancelled, {})
}

h1_exchange_destroy :: proc(x: ^H1_Exchange) {
	if x == nil {
		return
	}

	if x._self == x && !owner_or_idle(x._task, "h1_exchange_destroy") {
		return
	}

	if x._self == x {
		h1_exchange_free(x)
	}

	x^ = {}
}

h1_exchange_valid :: proc(x: ^H1_Exchange) -> bool {
	return x != nil && x._self == x
}

h1_client_config :: proc(r: ^Runtime, config: H1_Exchange_Config) -> (H1_Exchange_Config, bool) {
	result := config

	if result.max_head_bytes == 0 {
		result.max_head_bytes = http.MAX_RECEIVED_HEADER_SIZE
	}

	if result.max_response_body_bytes == 0 {
		result.max_response_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	}

	if result.max_decoded_bytes == 0 {
		result.max_decoded_bytes = result.max_response_body_bytes
	}

	if result.max_informational == 0 {
		result.max_informational = H1_DEFAULT_INFORMATIONAL
	}

	if result.max_drain_bytes == 0 {
		result.max_drain_bytes = H1_DEFAULT_MAX_DRAIN_BYTES
	}

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	result.decode -= { .Identity }
	idle, idle_valid := client_body_idle_resolve(result.body_idle_timeout)
	result.body_idle_timeout = idle

	return result,
		(idle_valid &&
			result.max_head_bytes > 0 &&
			result.max_head_bytes <= http.MAX_RECEIVED_HEADER_SIZE &&
			result.max_response_body_bytes > 0 &&
			result.max_response_body_bytes <= http.MAX_BODY_SIZE &&
			result.max_decoded_bytes > 0 &&
			result.max_decoded_bytes <= http.MAX_BODY_SIZE &&
			result.max_informational > 0 &&
			(result.max_drain_bytes == H1_DRAIN_OFF ||
					result.max_drain_bytes > 0 && result.max_drain_bytes <= http.MAX_BODY_SIZE) &&
			deadline_valid(r, result.deadline))
}

h1_request_profile :: proc(request: ^http.Request, close: bool) -> v1.Request_Profile {
	for header in request.headers {
		if http.ascii_equal_fold(header.name, "Upgrade") {
			return .Upgrade
		}
	}

	return .Close if close else .Keep_Alive
}

h1_exchange_flush :: proc(x: ^H1_Exchange) -> Error {
	for x._out_at < x._out_used {
		n, error := stream_write(x._stream, x._out[x._out_at:x._out_used], x._config.deadline)

		if n > 0 {
			x._out_at += n
			x._request_bytes += u64(n)
		}

		switch error {
		case nil:
			continue
		case .Pending:
			x._want_write = true
			return error
		}

		if h1_exchange_early(x) {
			return .EOF
		}

		return h1_exchange_fail(x, error, h1_io_failure(error))
	}

	return {}
}

h1_exchange_out_room :: proc(x: ^H1_Exchange) -> []u8 {
	if x._out_at > 0 {
		x._out_used = copy(x._out, x._out[x._out_at:x._out_used])
		x._out_at = 0
	}

	return x._out[x._out_used:]
}

h1_request_encode :: proc(
	dst: []u8,
	request: ^http.Request,
	profile: v1.Request_Profile,
	accept: bit_set[Coding],
	content_length: i64,
	chunked: bool,
) -> (
	int,
	http.Error,
) {
	if chunked {
		return v1.request_encode_chunked(dst, request^, profile, accept)
	}

	return v1.request_encode_profile(dst, request^, profile, accept, content_length)
}

h1_exchange_early :: proc(x: ^H1_Exchange) -> bool {
	if x._have_head {
		return x._early
	}

	decoded, error := h1_exchange_decode_head(x)

	if error != nil || !decoded {
		return false
	}

	x._early = true
	x._reuse = false

	return true
}

h1_exchange_probe :: proc(x: ^H1_Exchange, idle := false) -> bool {
	if x._have_head || x._request_bytes == 0 {
		return x._early
	}

	if x._out_at == x._out_used && x._body_sent == x._content_length {
		return false
	}

	s := x._stream

	if x._in_at == x._in_used && s.kind == .TCP && s._bridge == nil {
		probe, error := probe_stream(s._socket)

		if error == nil && probe == .Empty {
			return false
		}

		if (error != nil || probe != .Data) && !idle {
			return false
		}
	}

	want_read := x._want_read
	early := h1_exchange_early(x)
	x._want_read = want_read

	return early
}

h1_exchange_read_input :: proc(x: ^H1_Exchange, buffer: []u8) -> (int, Error) {
	n, error := stream_read(x._stream, buffer, x._config.deadline)

	if n > 0 {
		x._response_started = true
		idle_clock_stop(&x._idle)
	}

	switch error {
	case nil, .EOF:
		return n, error
	case .Pending:
		if x._have_head && x._config.body_idle_timeout > 0 {
			if !x._idle.armed {
				idle_clock_arm(&x._idle, x._runtime, x._config.body_idle_timeout)
			} else if idle_clock_expired(&x._idle, x._runtime) {
				return 0, h1_exchange_fail(x, .Deadline_Exceeded, .Deadline_Failed)
			}
		}

		x._want_read = true
		return 0, error
	}

	return 0, h1_exchange_fail(x, error, h1_io_failure(error))
}

h1_exchange_decode_head :: proc(x: ^H1_Exchange) -> (decoded: bool, error: Error) {
	for {
		available := x._in[x._in_at:x._in_used]
		head, consumed, failure := v1.response_header_decode(available)

		if failure == .Header_Incomplete {
			if len(available) >= x._config.max_head_bytes {
				return false, h1_exchange_fail(x, .Capacity, .Header_Oversized)
			}

			if x._in_at > 0 {
				x._in_used = copy(x._in, available)
				x._in_at = 0
			}

			n, read := h1_exchange_read_input(x, x._in[x._in_used:])

			if read == .Pending {
				return false, {}
			}

			if read == .EOF {
				return false, h1_exchange_fail(x, protocol_failed(), .Unexpected_EOF)
			}

			if read != nil {
				return false, read
			}

			x._in_used += n
			continue
		}

		if failure == .Header_Oversized {
			return false, h1_exchange_fail(x, .Capacity, .Header_Oversized)
		}

		if failure != nil {
			return false, h1_exchange_fail(x, protocol_failed(), failure)
		}

		if consumed > x._config.max_head_bytes {
			return false, h1_exchange_fail(x, .Capacity, .Header_Oversized)
		}

		switching := head.status == .Switching_Protocols && x._upgrade_requested

		if int(head.status) < 200 && !switching {
			if head.status == .Switching_Protocols {
				return false, h1_exchange_fail(x, protocol_failed(), .Invalid_Status)
			}

			x._informational += 1
			if x._informational > x._config.max_informational {
				return false, h1_exchange_fail(
					x,
					.Capacity,
					.Too_Many_Informational,
				)
			}

			x._in_at += consumed
			continue
		}

		return true, h1_exchange_final(x, available[:consumed])
	}
}

h1_exchange_final :: proc(x: ^H1_Exchange, raw: []u8) -> Error {
	rejected := budget_rejections(x._allocator)
	copied, allocation := make([]u8, len(raw), x._allocator)

	if allocation != nil {
		failure, refusal := allocation_failure_budget(x._allocator, allocation, rejected)
		h1_exchange_refused(x, refusal)
		return h1_exchange_fail(x, failure, allocation)
	}

	copy(copied, raw)
	x._head_bytes = copied
	x._in_at += len(raw)
	head, _, failure := v1.response_header_decode(copied)

	if failure != nil {
		return h1_exchange_fail(x, internal_fault(), failure)
	}

	x._head = head
	v1.response_apply_method(&x._head, x._method)
	reuse, refused := v1.response_reuse_allowed(&x._head, http.method_text(x._method))

	if refused != nil {
		return h1_exchange_fail(x, protocol_failed(), refused)
	}

	h := &x._head
	coding := Coding.Identity

	if h.status == .Switching_Protocols {
		if !h1_response_switches(h.headers[:h.header_count]) {
			return h1_exchange_fail(x, protocol_failed(), .Invalid_Header)
		}

		h.framing = .None
		x._upgraded = true
		reuse = false
	} else if h.framing != .None {
		if h.framing == .Length && h.content_length > u64(x._config.max_response_body_bytes) {
			return h1_exchange_fail(x, .Capacity, .Body_Oversized)
		}

		encodings := 0

		for field in h.headers[:h.header_count] {
			if !http.ascii_equal_fold(field.name, "Content-Encoding") {
				continue
			}

			encodings += 1
			parsed, known := http.content_encoding_parse(field.value)

			if known && parsed in x._config.decode {
				coding = parsed
			}
		}

		if encodings != 1 || h.status == .Partial_Content {
			coding = .Identity
		}

		if h.framing == .Chunked {
			if v1.chunk_decoder_init(
				&x._chunk,
				u64(x._config.max_response_body_bytes),
				x._config.max_head_bytes,
				http.MAX_HEADERS,
			) != nil {
				return h1_exchange_fail(x, internal_fault(), .Invalid_Config)
			}
		}

		if coding != .Identity {
			config := Body_Decoder_Config {
				coding            = coding,
				max_encoded_bytes = x._config.max_response_body_bytes,
				max_decoded_bytes = x._config.max_decoded_bytes,
				brotli_window     = BODY_DECODER_MAX_BROTLI_WINDOW,
				uncounted         = true,
				allocator         = x._allocator,
			}

			if error := body_decoder_init(&x._decoder, config); error != nil {
				detail: http.Error = .Content_Decoding_Failed
				if cause, failed := error.(mem.Allocator_Error); failed {
					detail = cause
				}

				return h1_exchange_fail(x, error, detail)
			}

			rejections := budget_rejections(x._allocator)
			encoded, refused := make([]u8, H1_ENCODED_BYTES, x._allocator)

			if refused != nil {
				body_decoder_destroy(&x._decoder)
				failure, refusal := allocation_failure_budget(x._allocator, refused, rejections)
				h1_exchange_refused(x, refusal)
				return h1_exchange_fail(x, failure, refused)
			}

			x._encoded = encoded
			x._decoding = true
		}
	}

	length: i64 = -1
	switch h.framing {
	case .None:
		length = 0
	case .Length:
		length = i64(h.content_length) if coding == .Identity else -1
		x._remaining = h.content_length
	case .Chunked, .EOF:
	}

	x._response = {
		status         = h.status,
		version        = h.version,
		headers        = h.headers[:h.header_count],
		content_length = length,
		coding         = coding,
	}

	x._reuse = reuse && !x._config.close && x._request_finished && !x._early
	x._have_head = true
	if x._deadline_head {
		x._config.deadline = {}
	}

	if h.framing == .None || (h.framing == .Length && h.content_length == 0) {
		h1_exchange_body_end(x)
	}

	return {}
}

h1_exchange_body_end :: proc(x: ^H1_Exchange) {
	x._body_done = true
	if x._in_at < x._in_used && !x._upgraded {
		x._reuse = false
	}
}

h1_exchange_refused :: proc(x: ^H1_Exchange, refusal: budget.Scope_Error) {
	if x._error == nil && x._budget_failure == .None {
		x._budget_failure = refusal
	}
}

h1_exchange_fail :: proc(x: ^H1_Exchange, error: Error, failure: http.Error) -> Error {
	if x._error == nil {
		x._error = error
	}

	if x._failure == nil {
		x._failure = failure
	}

	x._reuse = false

	return x._error
}

h1_io_failure :: proc(error: Error) -> http.Error {
	if is_timeout(error) {
		return .Deadline_Failed
	}

	return .IO_Failed
}

h1_exchange_free :: proc(x: ^H1_Exchange) {
	allocator := x._allocator

	if allocator.procedure != nil {
		delete(x._out, allocator)
		delete(x._in, allocator)
		delete(x._head_bytes, allocator)
		delete(x._encoded, allocator)
	}

	body_decoder_destroy(&x._decoder)
	x._out, x._in, x._head_bytes, x._encoded = nil, nil, nil, nil
	budget.binding_release(&x._binding)
}
