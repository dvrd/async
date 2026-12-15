package async

// The HTTP/1.1 client facade: one request and its response over a Stream,
// without blocking. The request head is encoded into the exchange's write
// buffer and written ahead of the body the caller pushes (h1_exchange_write),
// or by h1_exchange_wait and h1_exchange_head while the caller pushes none; the
// response head is parsed after any 1xx, and its body framed (Content-Length,
// chunked, or the close) and handed out de-chunked. The caller decides from
// h1_exchange_reusable whether the Stream takes another exchange.
//
// The head encode, the pushed upload and its stop on an early response, the
// head, the 1xx limit and reuse, and body framing and limits follow surf's
// async exchange, without surf's types.
// Pooling, redirects, retries, upload sources and response assembly stay
// surf's.
//
// Each call that returns .Pending wants h1_exchange_wait, which arms the
// Stream's wait; return .Waiting from the resume when it reports .Pending and
// .Yield when it reports .None. The calls that move bytes drive the Stream
// themselves (stream_drive); a caller that drives it first does no harm.

import "budget"
import "core:mem"
import "core:strings"
import "core:time"
import "http"
import v1 "http/v1"

// Informational responses skipped before a final one (surf
// MAX_INFORMATIONAL_RESPONSES).
H1_DEFAULT_INFORMATIONAL :: 7

// Settings of one exchange. Zero values select the defaults named.
H1_Exchange_Config :: struct {
	// Charges the exchange's buffers and its body decoder. Zero is unmanaged.
	scope:                   Budget_Scope,
	// The response head, 1xx heads each, and a chunked body's trailer
	// section, at most HTTP_MAX_RECEIVED_HEADER_SIZE. Zero is
	// HTTP_MAX_RECEIVED_HEADER_SIZE (64 KiB): real sites send Set-Cookie and
	// CSP heads above 16 KiB. The exchange's input buffer is this size.
	max_head_bytes:          int,
	// The response body as it travels, at most HTTP_MAX_BODY_SIZE. Zero is
	// HTTP_DEFAULT_MAX_BODY_SIZE.
	max_response_body_bytes: i64,
	// The body once decoded, at most HTTP_MAX_BODY_SIZE. Zero is
	// max_response_body_bytes.
	max_decoded_bytes:       i64,
	// 1xx responses skipped before the final one. Zero is
	// H1_DEFAULT_INFORMATIONAL.
	max_informational:       int,
	// Codings advertised in Accept-Encoding (identity always is) and decoded
	// from the response through a Body_Decoder. A body in any other coding,
	// or with more than one Content-Encoding field, passes through as sent
	// (H1_Response.coding .Identity). A request that carries its own
	// Accept-Encoding sends it in place of the advertised one and decodes
	// nothing. Zero decodes none.
	decode:                  bit_set[Coding],
	// Sends Connection: close; the exchange is never reusable.
	close:                   bool,
	// A response body the caller did not read to its end when it destroys the
	// exchange in the unified Client (client_exchange_destroy): the octets of
	// it that already arrived are read and discarded, up to this many, and
	// the connection is kept when the body ended within them, as Go's
	// transport does (maxPostCloseReadBytes). A Content-Length remainder over
	// it, a chunked body that does not end within it or within what arrived,
	// a body that ends at the close, a cancel or a failure closes the
	// connection instead. Zero is H1_DEFAULT_MAX_DRAIN_BYTES (256 KiB, the
	// server's own bound); H1_DRAIN_OFF never drains; any other negative
	// value, or one over HTTP_MAX_BODY_SIZE, is .Invalid_Config.
	max_drain_bytes:         i64,
	// Bounds the whole exchange. Zero is none.
	deadline:                Deadline,
	// Bounds the silence of the response body once its head arrived: a body
	// read that finds nothing starts the timer, and every body octet that
	// arrives stops it, so only time the caller waits on the server counts;
	// a caller that does not read is never the slow side (the server's
	// writes then stall on TCP's flow control). On expiry the exchange fails
	// with .Deadline_Exceeded and is not reusable. Zero is
	// CLIENT_DEFAULT_BODY_IDLE_TIMEOUT; CLIENT_BODY_IDLE_OFF turns it off; any
	// other negative value is .Invalid_Config.
	body_idle_timeout:       time.Duration,
	// The exchange's buffers. Zero is context.allocator at h1_exchange_begin.
	allocator:               mem.Allocator,
}

// The final response head. Strings and headers borrow the exchange until
// h1_exchange_destroy.
H1_Response :: struct {
	status:         int,
	version:        string,
	headers:        []http.Header,
	// The body's length: -1 when unknown (chunked, or until the close) or
	// when it is decoded (coding is not .Identity: Content-Length counts the
	// coded octets, not the ones h1_exchange_read returns), 0 for a response
	// that carries none (HEAD, 204, 304, 101). As H2_Response and H3_Response.
	content_length: i64,
	// The Content-Encoding h1_exchange_read decodes; .Identity when the body
	// arrives as sent.
	coding:         Coding,
}

// The most specific cause of an HTTP/1.1 exchange's or server connection's
// failure (docs/errors.md, section 2): the budget's refusal behind a
// .Capacity, the body decoder's error, the encoder's, framing or limit error
// (failure), else error, the Error the handle's calls return. failure's
// IO_Failed and Deadline_Failed only repeat error. nil while error is.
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

// One exchange. Never copy or move it after h1_exchange_begin.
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
	// _config.deadline bounds the exchange only until the final head arrived
	// (the unified client's default).
	_deadline_head:     bool,
	// The request head, then nothing: [_out_at, _out_used) is still to write.
	_out:               []u8,
	_out_at:            int,
	_out_used:          int,
	_content_length:    i64,
	_body_sent:         i64,
	// A chunked upload (content_length -1): _chunk_left data bytes of the
	// chunk on the wire are still to write; _ending: the last chunk is in _out.
	_chunked:           bool,
	_chunk_left:        u64,
	_ending:            bool,
	_request_finished:  bool,
	_request_bytes:     u64,
	// Response bytes read: [_in_at, _in_used) is unread.
	_in:                []u8,
	_in_at:             int,
	_in_used:           int,
	_response_started:  bool,
	_informational:     int,
	// The final head, copied out of _in so body reads can reuse it.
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
	// The body idle timer (body_idle_timeout, Idle_Clock): armed by a body
	// read that found nothing, stopped once a body octet arrived.
	_idle:              Idle_Clock,
	// A coded body: the decoder, and wire bytes in [_encoded_at,
	// _encoded_used) of _encoded waiting for it. _wire_done: the framing ended;
	// _decoded_done: the decoder reported the end of the body.
	_decoding:          bool,
	_decoder:           Body_Decoder,
	_encoded:           []u8,
	_encoded_at:        int,
	_encoded_used:      int,
	_wire_done:         bool,
	_decoded_done:      bool,
	// A coded body octet reached the decoder: a coded body that ends before
	// its first octet is an empty body, not a truncated one.
	_coded_seen:        bool,
	_error:             Error,
	_failure:           http.Error,
	_decode_failure:    Coding_Decode_Error,
	_budget_failure:    budget.Scope_Error,
}

// Bytes of coded body read from the wire per decoder step.
H1_ENCODED_BYTES :: 16 * mem.Kilobyte

// Checks request as h1_exchange_begin would encode it, without a buffer: the
// method, the URL, every field and the size of the whole head. content_length
// is the body's: -1 with an empty request.body is a chunked upload, as
// h1_exchange_begin sends it; -1 with a request.body is that body's own
// length. nil when it would encode; otherwise the HTTP_Error of the rule it
// broke (h1_exchange_begin returns .Invalid_Config for it).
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

// Begins an exchange on stream, which must be open, idle and driven by task
// (the running task). The request head is encoded into the exchange's write
// buffer and written by the calls that follow. request.body and
// request.trailers must be empty: the body, of exactly content_length bytes,
// is pushed with h1_exchange_write. content_length -1 is a body of unknown
// length, sent chunked (Transfer-Encoding: chunked, no Content-Length): each
// write is one chunk and h1_exchange_finish sends the last one. A method
// without a body (GET, HEAD) takes 0, not -1. A server known to speak
// HTTP/1.0 must not be sent chunked (RFC 9112 section 7.1), but a fresh
// connection cannot know the server's version: one that refuses chunked
// answers as it likes (often 411 Length Required, or 400) and the exchange
// reads that answer. A request with an Upgrade field asks to upgrade (Connection:
// Upgrade); a 101 then ends the exchange and h1_exchange_detach hands the
// Stream on. A request the encoder refuses, or a ws or wss URL
// (http.url_is_websocket: .Invalid_URL), is .Invalid_Config, and
// h1_exchange_failure says why; a failed begin keeps its failure until
// h1_exchange_destroy or the next begin.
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
		// A WebSocket URL parses, but it is not an HTTP request.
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
		// The caller chose the codings: the body is read as sent.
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

// Writes a prefix of data as request body and returns its length, the head
// first. .Pending: call h1_exchange_wait. More bytes than content_length left
// is .Invalid_Config; a write after h1_exchange_finish .Wrong_Phase. On a
// chunked upload each write opens a chunk of len(data) bytes (an empty write
// sends nothing); when the Stream takes only a prefix, the writes that follow
// complete that chunk first, from the start of their data, before the next
// one opens. A final
// response that arrives while the body is still being sent stops the upload:
// each write first checks, without blocking, whether one arrived, and then
// returns .EOF; the exchange is not reusable; read the response with
// h1_exchange_head.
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

	// Its own Stream errors surface through the reads and writes below.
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
			// The flush left _out empty: room for the size line.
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
				// The CRLF that closes the chunk goes out with what follows.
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

	// The peer may have answered and closed before the body was all sent.
	if h1_exchange_early(x) {
		return 0, .EOF
	}

	return 0, h1_exchange_fail(x, error, h1_io_failure(error))
}

// Ends the request once all of content_length was written, and flushes the
// head of a request without a body. A chunked upload ends with its last chunk
// and trailers after it (RFC 9112 section 7.1.2); nil for none. .Pending: call
// h1_exchange_wait, then call again (the trailers of the first call are the
// ones sent). Fewer bytes than content_length, or a chunk not yet written
// whole, is .Wrong_Phase. A trailer field that is not a valid header, one
// that frames, routes or authenticates the message (Content-Length,
// Transfer-Encoding, Host, Authorization, ...), or trailers past the chunk
// decoder's bounds are .Invalid_Config (v1.request_trailers_validate says
// which), and the exchange is not failed. Trailers on a Content-Length
// upload are .Unsupported_Operation: HTTP/2 and HTTP/3 carry trailers after any body,
// but an HTTP/1.1 body framed by its length has no place for them, so begin
// with content_length -1 to send trailers. After an early final response,
// .EOF.
h1_exchange_finish :: proc(x: ^H1_Exchange, trailers: []http.Header = nil) -> Error {
	if !h1_exchange_valid(x) {
		return .Not_Initialized
	}

	if error := task_check(x._task); error != nil {
		return error
	}

	// Its own Stream errors surface through the reads and writes below.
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

			// The head of an upload without a body may still be in _out: once
			// it left, validated trailers fit the MAX_HEADER_SIZE bytes.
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

// The final response head, after skipping up to max_informational 1xx heads.
// A 101 is final only when the request asked to upgrade. A request whose body
// is all written is finished first. .Pending: call h1_exchange_wait. A
// malformed head is { .Network_Error, Protocol_Failed }, a head over
// max_head_bytes or too many 1xx heads .Capacity; h1_exchange_failure says
// which. A coding outside decode passes through (coding .Identity). Asked
// before the body was all written, or on a chunked upload before
// h1_exchange_finish, it sends what is left of the request head and returns
// a final response that already arrived (an early one: the upload stops, its
// writes return .EOF); with none yet, .Wrong_Phase, and
// h1_exchange_wait waits for one.
h1_exchange_head :: proc(x: ^H1_Exchange) -> (H1_Response, Error) {
	if !h1_exchange_valid(x) {
		return {}, .Not_Initialized
	}

	if error := task_check(x._task); error != nil {
		return {}, error
	}

	// Its own Stream errors surface through the reads and writes below.
	_ = stream_drive(x._stream)
	if x._have_head {
		return x._response, {}
	}

	if x._error != nil {
		return {}, x._error
	}

	if !x._request_finished && !x._early {
		if x._chunked ? !x._ending : x._body_sent != x._content_length {
			// A chunked upload ends only at h1_exchange_finish. Until then
			// only an early final response answers: the head goes out so the
			// server can send one, and one that h1_exchange_wait (or a write)
			// saw arrive ends the upload. Looking here would cost a system
			// call per call on TCP.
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

// Reads de-chunked, decoded response body bytes into buffer. .Pending: call
// h1_exchange_wait. .EOF: the body ended. A framing or decoding
// failure is { .Network_Error, Protocol_Failed }, a body over its limit
// .Capacity; h1_exchange_failure says which (a decoding failure is
// Content_Decoding_Failed with the decoder's Coding_Decode_Error). Before the
// head: .Wrong_Phase.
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

	// Its own Stream errors surface through the reads and writes below.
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

// Decodes the coded body into buffer: wire bytes (de-chunked) go through the
// Body_Decoder, which bounds the decoded size by max_decoded_bytes. The body
// ends when the decoder and the framing both ended; bytes after the coded
// body are an error.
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
			// Content-Encoding on an empty body (Content-Length 0, an empty
			// chunked body, EOF right after the head): CDNs send it, and Go
			// reads it as empty rather than as a cut-off coded body.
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
			// The framing ended and the decoder wants more: a cut-off body.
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

// Steps in one read that may take no input and give no output before the
// decoder counts as stuck.
H1_DECODE_STALLS :: 64

h1_exchange_decode_fail :: proc(x: ^H1_Exchange, failure: Coding_Decode_Error) -> Error {
	if x._decode_failure == .None {
		x._decode_failure = failure
	}

	return h1_exchange_fail(x, decode_failure(failure), .Content_Decoding_Failed)
}

// Reads de-chunked body bytes as they travel into buffer.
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
				// The chunked body over its limit is a bound reached; anything
				// else the chunk decoder refuses is the peer's framing.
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

// Arms the Stream's wait for what the exchange needs next, with the
// exchange's deadline. .Pending: return .Waiting. .None: progress is possible
// now; return .Yield. Any other error is the Stream's, and fails the exchange.
// During an upload that waits for the caller's next write it sends what is
// left of the request head (.None once it went out), and then waits for an
// early final response, which h1_exchange_head then returns. Once the head
// arrived it waits for readable only after a read found nothing.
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
			// The head, and what else of the request is encoded, goes out
			// without waiting for the caller's next write. Once it left, the
			// Stream takes more: progress is possible, as when it waited for
			// writable.
			flushed := h1_exchange_flush(x)

			if x._early || flushed == nil {
				return {}
			}

			if flushed != .Pending {
				return flushed
			}
		}

		write = sending && x._out_at < x._out_used
		// An upload waiting for the caller's body: an early final response
		// is all there is to wait for.
		read = (!sending && !x._have_head) || (!write && h1_exchange_body_pending(x))
	}

	if write && !x._have_head {
		// While the request goes out, an early response wakes the task too.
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
			// The Stream may be readable during the upload: take a final head
			// that arrived, which ends it, so that h1_exchange_head returns it
			// even when the caller writes no more. On TCP this is one
			// recv(MSG_PEEK) per wake, not per resume; on TLS it takes what
			// the Stream staged, which would otherwise wake every resume.
			// With nothing to write (idle), an end or a reset with no answer
			// fails the exchange here: no write would see it.
			_ = h1_exchange_probe(x, idle = !write)
		}

		return error
	case .Pending:
		return error
	}

	return h1_exchange_fail(x, error, h1_io_failure(error))
}

// True while the request body is still to come from the caller: some of a
// Content-Length body, or a chunked body not yet ended.
h1_exchange_body_pending :: proc(x: ^H1_Exchange) -> bool {
	return !x._request_finished && !x._ending && (x._chunked || x._body_sent != x._content_length)
}

// True once the response ended and the Stream may carry another exchange: the
// request was sent whole, the response allowed persistence and was framed to
// its end, nothing followed it, and neither side asked to close.
h1_exchange_reusable :: proc(x: ^H1_Exchange) -> bool {
	return h1_exchange_response_complete(x) && x._request_finished && x._reuse
}

// True once the final response was read to its end (decoded to its end, when
// decoding) and the exchange did not fail: the request may still be going out
// (an early final response). What is left on the connection is then only what
// the client sent and the server has not read, which a graceful close
// protects; a response not read to its end is dropped by aborting instead.
h1_exchange_response_complete :: proc(x: ^H1_Exchange) -> bool {
	return(
		h1_exchange_valid(x) &&
		x._error == nil &&
		x._have_head &&
		x._body_done &&
		(!x._decoding || x._decoded_done) \
	)
}

// Whether a 101's fields switch protocols: a nonempty Upgrade field and a
// Connection field that lists "upgrade" (RFC 9110 section 7.8). Which
// protocol it names is the caller's to check.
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

// Reads and discards what already arrived of a response body the caller did
// not read to its end, up to max_drain_bytes, and true when the body ended
// within it: the connection may then carry another exchange. Never waits: a
// read that finds nothing ends the drain. A body that ends at the close, a
// failed or unfinished exchange, or one that cannot be reused is not drained.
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

	// The coded body was read as it travelled: nothing is left to decode.
	x._decoded_done = true

	return h1_exchange_reusable(x)
}

// Why the exchange failed, its most specific cause: the budget's refusal
// (Budget_Scope_Error), the body decoder's error (Coding_Decode_Error), the
// encoder's, framing or limit error (HTTP_Error), else the Error its calls
// return. nil while it has not failed; valid until h1_exchange_destroy, after
// a failed begin too.
h1_exchange_failure :: proc(x: ^H1_Exchange) -> Error {
	if x == nil {
		return nil
	}

	if !owner_or_idle(x._task, "h1_exchange_failure") {
		return nil
	}

	return h1_failure_cause(x._error, x._failure, x._decode_failure, x._budget_failure)
}

// on_wire: some of the request, head included, was written, so the server
// may have seen it (a failed exchange is then not safely retried).
// response_started: a response byte arrived.
h1_exchange_sent :: proc(x: ^H1_Exchange) -> (on_wire: bool, response_started: bool) {
	if !h1_exchange_valid(x) {
		return false, false
	}

	if !owner_or_idle(x._task, "h1_exchange_sent") {
		return false, false
	}

	return x._request_bytes > 0, x._response_started
}

// The Stream and the bytes read past the response, once the exchange is done
// (its body ended, or a 101 ended it). prefetched is owned by the exchange
// until h1_exchange_destroy; the Stream stays the caller's. False before that.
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

// Abandons the exchange: later calls fail with .Host_Cancelled and the exchange is
// not reusable. The caller then aborts the Stream (stream_abort): a
// stream_close would read and drop the rest of the response for up to a
// second while the server keeps sending. An exchange that already failed
// keeps its error. Destroy it afterwards as usual.
h1_exchange_cancel :: proc(x: ^H1_Exchange) {
	if !h1_exchange_valid(x) {
		return
	}

	if !owner_or_idle(x._task, "h1_exchange_cancel") {
		return
	}

	_ = h1_exchange_fail(x, .Host_Cancelled, {})
}

// Releases what the exchange owns and zeroes it. It never touches the Stream:
// one that is not reusable is closed by the caller, with stream_close when
// the response was read to its end and with stream_abort when it was not (a
// cancel, a failure), as client_exchange_destroy does.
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

// The profile a request is encoded with: Upgrade when it carries an Upgrade
// field, else close or keep-alive.
h1_request_profile :: proc(request: ^http.Request, close: bool) -> v1.Request_Profile {
	for header in request.headers {
		if http.ascii_equal_fold(header.name, "Upgrade") {
			return .Upgrade
		}
	}

	return .Close if close else .Keep_Alive
}

// Writes what is left of the request head. .Pending when the Stream took no
// more.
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

// The free tail of _out, after what is still to write moved to its start.
h1_exchange_out_room :: proc(x: ^H1_Exchange) -> []u8 {
	if x._out_at > 0 {
		x._out_used = copy(x._out, x._out[x._out_at:x._out_used])
		x._out_at = 0
	}

	return x._out[x._out_used:]
}

// Encodes request's head: with Content-Length (content_length; -1 is
// request.body's own length), or chunked for a body of unknown length.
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

// While the request is still going out: true once a final response head has
// arrived, which stops the upload.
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

// Before a write while the request is still going out: true once a final
// response head has arrived, so the server's early answer (a 413, a 401 with
// Connection: close) stops the upload even while the socket keeps taking
// bytes. Nothing is asked before the first request byte went out, nor once
// the whole request did (a response then is the normal one). It never blocks
// and keeps what it read in the exchange's input.
//
// On TCP, with no response byte buffered, it costs one recv(MSG_PEEK)
// (probe_stream), which arms nothing; only when a byte is there does it read
// the head. On TLS it takes what the Stream staged, or submits one read (no
// system call while one is in flight), as h1_exchange_wait does during an
// upload. A read interest the head read may arm is replaced by the next
// h1_exchange_wait, and the read wish it records is dropped, so that wait
// asks for what it asked before.
//
// idle: the caller has nothing queued to write (h1_exchange_wait during an
// upload waiting for its body), so no write will see a TCP end or failure:
// the head read takes it instead, and the exchange fails with
// { .Network_Error, Unexpected_EOF } or the read's error.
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
			// A closed or failed socket surfaces through the write.
			return false
		}

		// Data, or (idle) an end or a failure that no write will see: the
		// head read below takes it, and an end before a final head or a
		// failed read fails the exchange, as on TLS.
	}

	want_read := x._want_read
	early := h1_exchange_early(x)
	x._want_read = want_read

	return early
}

// Reads from the Stream into buffer, counting what arrived.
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
			// The caller waits on the server for the body: the idle timer
			// runs from the first read that found nothing.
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

// Decodes the next response head from what was read, reading more when it is
// incomplete. decoded: the final head is set. A 1xx is skipped.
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
			// Past http.MAX_RECEIVED_HEADER_SIZE, the most max_head_bytes can be.
			return false, h1_exchange_fail(x, .Capacity, .Header_Oversized)
		}

		if failure != nil {
			return false, h1_exchange_fail(x, protocol_failed(), failure)
		}

		if consumed > x._config.max_head_bytes {
			return false, h1_exchange_fail(x, .Capacity, .Header_Oversized)
		}

		if head.status < 200 && !(head.status == 101 && x._upgrade_requested) {
			if head.status == 101 {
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

// Takes the final head: a copy the response borrows, its framing, limits and
// coding, and whether the connection may be reused after it.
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
		// These bytes just decoded as a head: a fault, not the peer's.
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

	if h.status == 101 {
		// A server that switches protocols MUST send Upgrade and list
		// "upgrade" in Connection (RFC 9110 section 7.8); a 101 without them
		// names no protocol to switch to, as Gun refuses it.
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

		// Decoded only when exactly one Content-Encoding field names a known
		// coding in decode; any other body passes through as sent, as HTTP/2
		// and HTTP/3 do. The field stays in the headers either way.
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

		// A 206 carries a range of the coded representation, which cannot be
		// decoded on its own (RFC 9110 section 15.3.7): it passes through.
		if encodings != 1 || h.status == 206 {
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
				// A response may declare any window RFC 7932 defines. Its memory
				// is the client's, bounded by its own request limits, and never
				// counts against a server's, even when a handler drives it.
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
		// A decoded body's length is not known before it is decoded.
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

// The body ended. Bytes after it belong to no exchange: the Stream is not
// reused, unless a 101 handed them to the next protocol.
h1_exchange_body_end :: proc(x: ^H1_Exchange) {
	x._body_done = true
	if x._in_at < x._in_used && !x._upgraded {
		x._reuse = false
	}
}

// Records a failure: sticky, and the exchange is not reusable.
// Keeps the budget's reason for the exchange's first failure, if it is the
// one a refusal ends it with (h1_exchange_failure).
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
