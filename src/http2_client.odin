package async

import "core:mem"
import "core:time"
import http "http"
import hpack "http/hpack"
import http2 "http/v2"
import owned "owned"

H2_CLIENT_DEFAULT_LIMITS :: H2_Limits {
	frame_payload_bytes  = 16384,
	streams              = 8,
	reserved_streams     = 0,
	header_block_bytes   = 65536,
	header_list_bytes    = 65536,
	header_fields        = 128,
	hpack_table_bytes    = 4096,
	retained_body_bytes  = 16777216,
	body_chunks          = 64,
	control_frames       = 32,
	pending_settings     = 16,
	pending_pings        = 16,
	continuation_frames  = 32,
	work_per_feed        = 8192,
	unproductive_frames  = 256,
	unproductive_refund  = 4,
	receive_window_bytes = 16777216,
	stream_receive_window_max_bytes = 4194304,
}

H2_CLIENT_CLOSE_TIMEOUT :: 10 * time.Second
H2_CLIENT_URL_BYTES :: 2048

H2_Client_Config :: struct {
	limits:                  H2_Limits,
	scope:                   Budget_Scope,
	connection_limits:       Budget_Limits,
	ingress_bytes:           int,
	settings_timeout:        time.Duration,
	max_response_body_bytes: i64,
	max_decoded_bytes:       i64,
	max_informational:       int,
	body_idle_timeout:       time.Duration,
	decode:            bit_set[Coding],
	allocator:         mem.Allocator,
}

H2_Client :: struct {
	_driver:       H2_Driver,
	_self:         ^H2_Client,
	_config:       H2_Client_Config,
	_exchanges:    []^H2_Exchange,
	_headers:      []http.Header,
	_fields:       []hpack.Field,
	_names:        []u8,
	_url:          []u8,
	_accept:       string,
	_peer_streams: Maybe(u32),
	_failure:      H2_Failure_Detail,
	_drain:        Deadline,
	_ready:        bool,
	_goaway:       bool,
	_goaway_last:  u32,
	_goaway_debug: [http2.GOAWAY_DEBUG_BYTES]u8,
	_sent_code:    u32,
	_closing:      bool,
	_close_seen:   bool,
	_driven:       bool,
	_changed:      bool,
	_open_blocked: bool,
}

H2_Failure_Detail :: struct {
	error:         Error,
	http:          http.Error,
	decode:        Coding_Decode_Error,
	engine:        http2.Error,
	peer_code:     u32,
	peer_debug:    []u8,
	not_processed: bool,
	budget:        Budget_Scope_Error,
}

h2_failure_cause :: proc(f: H2_Failure_Detail) -> Error {
	if f.error == nil {
		return nil
	}

	if f.budget != .None {
		return f.budget
	}

	if f.decode != .None {
		return f.decode
	}

	if f.engine != nil {
		return http2_cause(f.engine)
	}

	if f.http != nil && f.http != .IO_Failed && f.http != .Deadline_Failed {
		return http_cause(f.http)
	}

	return f.error
}

H2_Response :: struct {
	status:         HTTP_Status,
	headers:        []http.Header,
	content_length: i64,
	coding:         Coding,
}

H2_Exchange :: struct {
	_self:            ^H2_Exchange,
	_client:          ^H2_Client,
	_allocator:       mem.Allocator,
	_handle:          http2.Stream_Handle,
	_method:          string,
	_deadline:        Deadline,
	_deadline_head:   bool,
	_idle:            Idle_Clock,
	_input:           H2_Input,
	_response:        H2_Response,
	_header_storage:  []u8,
	_trailers:        []http.Header,
	_trailer_storage: []u8,
	_tunnel:          ^H2_Tunnel_State,
	_decoder:         Body_Decoder,
	_received:        u64,
	_informational:   int,
	_error:           Error,
	_failure:         H2_Failure_Detail,
	_seen:            H2_Exchange_Readiness,
	_head:            bool,
	_finished:        bool,
	_body_left:       i64,
	_length_ended:    bool,
	_reset_sent:      bool,
	_closed:          bool,
	_on_wire:         bool,
	_started:         bool,
	_decoding:        bool,
	_decode_off:      bool,
	_decode_done:     bool,
	_coded_seen:      bool,
}

H2_Exchange_Readiness :: struct {
	bytes, informational:                      int,
	error:                                     Error,
	end, head, trailers, writable, closed:     bool,
}

h2_client_begin :: proc(
	c: ^H2_Client,
	task: ^Task,
	stream: ^Stream,
	config: H2_Client_Config,
) -> Error {
	if c == nil || task == nil || task.runtime == nil || stream == nil {
		return General_Error.Invalid_Config
	}

	if c._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	if !stream_valid(stream) || stream._handed {
		return .Not_Initialized
	}

	if stream._task != task {
		return .Wrong_Task
	}

	if stream.kind == .TLS_Server {
		return General_Error.Invalid_Config
	}

	if stream._phase != .Open {
		return stream_phase_error(stream)
	}

	if stream.kind == .TLS_Client && stream.protocol != ALPN_H2 {
		return .Unsupported_Operation
	}

	settings, limits, valid := h2_client_config_resolve(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	c^ = {}
	allocator := settings.allocator
	slots := max(2, 2 * limits.streams)

	if refused := h2_client_lists_init(c, limits, slots, allocator); refused != nil {
		return refused
	}

	capacity := max(limits.streams, 4)
	options := http2.Engine_Options {
		max_stream_capacity = capacity,
		header_sections     = 4,
		enable_push         = false,
		promise_policy      = .Decline,
	}

	driver := H2_Driver_Config {
		role             = .Client,
		limits           = limits,
		options          = options,
		scope            = settings.scope,
		scope_limits     = settings.connection_limits,
		ingress_bytes    = settings.ingress_bytes,
		settings_timeout = settings.settings_timeout,
		close_timeout    = H2_CLIENT_CLOSE_TIMEOUT,
		write_timeout    = H2_CLIENT_CLOSE_TIMEOUT,
		tunnels          = slots,
		allocator        = allocator,
	}

	hooks := H2_Driver_Hooks {
		owner   = c,
		event   = h2_client_event,
		tunnel  = h2_client_tunnel_changed,
		streams = h2_client_has_streams,
		unstored = h2_client_unstored,
	}

	if error := h2_driver_init(&c._driver, task, stream, driver, hooks); error != nil {
		h2_client_lists_free(c, allocator)
		c^ = {}
		return error
	}

	c._self = c
	c._config = settings
	c._accept = h2_accept_encoding(settings.decode)

	return {}
}

h2_client_lists_init :: proc(
	c: ^H2_Client,
	limits: H2_Limits,
	slots: int,
	allocator: mem.Allocator,
) -> mem.Allocator_Error {
	refused: [5]mem.Allocator_Error
	c._exchanges, refused[0] = make([]^H2_Exchange, slots, allocator)
	c._headers, refused[1] = make([]http.Header, limits.header_fields + 2, allocator)
	c._fields, refused[2] = make([]hpack.Field, limits.header_fields + 3, allocator)
	c._names, refused[3] = make([]u8, max(limits.header_list_bytes, 256), allocator)
	c._url, refused[4] = make([]u8, H2_CLIENT_URL_BYTES, allocator)

	for refusal in refused {
		if refusal != nil {
			h2_client_lists_free(c, allocator)
			return refusal
		}
	}

	return nil
}

h2_client_lists_free :: proc(c: ^H2_Client, allocator: mem.Allocator) {
	delete(c._exchanges, allocator)
	delete(c._headers, allocator)
	delete(c._fields, allocator)
	delete(c._names, allocator)
	delete(c._url, allocator)
	c._exchanges, c._headers, c._fields, c._names, c._url = nil, nil, nil, nil, nil
}

h2_client_resume :: proc(c: ^H2_Client) -> Resume_Result {
	if !h2_client_valid(c) {
		return .Done
	}

	if !owner_resume(c._driver.task, "h2_client_resume") {
		return .Done
	}

	d := &c._driver
	h2_client_enter(c)
	defer c._driven = false
	d.yield = false
	before := h2_client_can_open_now(c)

	for x in c._exchanges {
		if x != nil {
			x._seen = h2_exchange_readiness(c, x)
		}
	}

	progressed, moved := false, false

	engine_only := false

	for _ in 0 ..< H2_PASSES {
		d.fed_yield, d.engine_more = false, false
		progressed = h2_client_pass(c)
		progressed = h2_driver_more(d, progressed, &engine_only)
		moved = moved || progressed
		if d.closing {
			if result, finished := h2_client_close_step(c); finished {
				return result
			}

			progressed = false
			break
		}

		if !progressed || d.yield {
			break
		}
	}

	if progressed {
		d.yield = true
	}

	changed := c._changed || h2_client_can_open_now(c) != before
	c._changed = false
	if c._open_blocked && moved {
		c._open_blocked = false
		changed = true
	}

	for x in c._exchanges {
		if x != nil && h2_exchange_readiness(c, x) != x._seen {
			changed = true
		}
	}

	if d.yield || changed {
		return .Yield
	}

	if d.closing {
		return h2_driver_wait_closing(d, h2_client_next_deadline(c))
	}

	return h2_driver_wait(d, h2_client_next_deadline(c))
}

h2_client_cancel :: proc(c: ^H2_Client) -> Resume_Result {
	if !h2_client_valid(c) {
		return .Done
	}

	if !owner_resume(c._driver.task, "h2_client_cancel") {
		return .Done
	}

	d := &c._driver
	_ = stream_drive(d.stream)

	if !d.aborted {
		d.aborted, d.closing = true, true
		d.peer_gone = true
		h2_driver_record(d, .Host_Cancelled)
		stream_abort(d.stream)
		d.stream_closed = true
		for x in c._exchanges {
			if x != nil && !x._closed {
				h2_exchange_fail(x, .Host_Cancelled, {}, false)
			}
		}

		if d.engine_ready {
			_ = http2.connection_abort(&d.engine, http2.HTTP2_Error.Closed)
		}
	}

	return stream_teardown(d.stream)
}

h2_client_destroy :: proc(c: ^H2_Client) {
	if c == nil || c._self != c {
		return
	}

	if !owner_or_idle(c._driver.task, "h2_client_destroy") {
		return
	}

	d := &c._driver

	for &x in c._exchanges {
		if x == nil {
			continue
		}

		h2_input_discard(d, &x._input)
		if x._tunnel != nil {
			h2_tunnel_release(d, x._tunnel)
			x._tunnel = nil
		}

		if x._error == nil && !x._closed {
			x._error = .Handle_Closed
		}

		x._closed = true
		x._client = nil
		x = nil
	}

	allocator := c._config.allocator
	h2_driver_destroy(d)
	h2_client_lists_free(c, allocator)
	c^ = {}
}

h2_client_shutdown :: proc(c: ^H2_Client, deadline: Deadline) -> Error {
	if !h2_client_valid(c) {
		return .Not_Initialized
	}

	if !is_current_task(c._driver.task) {
		return .Wrong_Task
	}

	h2_client_enter(c)
	if !c._closing {
		c._closing = true
		c._drain = deadline
	}

	return {}
}

h2_client_can_open :: proc(c: ^H2_Client) -> bool {
	if !h2_client_valid(c) || !owner_or_idle(c._driver.task, "h2_client_can_open") {
		return false
	}

	return h2_client_can_open_now(c)
}

h2_client_failure :: proc(c: ^H2_Client) -> Error {
	if !h2_client_valid(c) {
		return nil
	}

	if !owner_or_idle(c._driver.task, "h2_client_failure") {
		return nil
	}

	failure := c._failure
	failure.error = c._driver.error
	if failure.error == nil && c._goaway && c._driver.closing {
		failure.error = .EOF
	}

	if c._driver.transport_failed && failure.http == nil {
		failure.http = .IO_Failed
	}

	return h2_failure_cause(failure)
}

h2_client_peer_code :: proc(c: ^H2_Client) -> u32 {
	if !h2_client_valid(c) || !owner_or_idle(c._driver.task, "h2_client_peer_code") {
		return 0
	}

	return c._failure.peer_code
}

h2_client_sent_code :: proc(c: ^H2_Client) -> u32 {
	if !h2_client_valid(c) || !owner_or_idle(c._driver.task, "h2_client_sent_code") {
		return 0
	}

	return c._sent_code
}

h2_client_peer_debug :: proc(c: ^H2_Client) -> []u8 {
	if !h2_client_valid(c) || !owner_or_idle(c._driver.task, "h2_client_peer_debug") {
		return nil
	}

	return c._failure.peer_debug
}

h2_exchange_begin :: proc(
	c: ^H2_Client,
	x: ^H2_Exchange,
	request: ^http.Request,
	content_length: i64 = -1,
	deadline: Deadline = {},
) -> Error {
	if x == nil || request == nil {
		return General_Error.Invalid_Config
	}

	if !h2_client_valid(c) {
		return .Not_Initialized
	}

	if !is_current_task(c._driver.task) {
		return .Wrong_Task
	}

	if x._self == x {
		return General_Error.Already_Initialized
	}

	h2_client_enter(c)
	if len(request.body) > 0 || len(request.trailers) > 0 {
		return General_Error.Invalid_Config
	}

	if url, parsed := http.url_parse(request.url); parsed == nil && http.url_is_websocket(url) {
		x._error = General_Error.Invalid_Config
		x._failure = { http = .Invalid_URL }
		return x._error
	}

	if !h2_client_open_allowed(c) {
		return h2_client_closed_error(c)
	}

	caller_accept, ranged := http.request_coding_fields(request.headers)
	accept := h2_request_accept(ranged, c._accept)
	count, mapped := h2_client_fields(
		c._fields,
		c._names,
		c._headers,
		request^,
		content_length,
		"",
		accept,
	)

	if mapped != nil {
		x._error = h2_fields_error(mapped)
		x._failure = { http = mapped }
		return x._error
	}

	end_stream := content_length == 0 || !http.request_body_allowed(request.method)
	opened := h2_client_open(
		c,
		x,
		c._fields[:count],
		end_stream,
		http.method_text(request.method),
		deadline,
	)

	if opened == nil {
		x._body_left = content_length if content_length > 0 && !end_stream else -1
		x._decode_off = caller_accept
	}

	return opened
}

h2_exchange_write :: proc(x: ^H2_Exchange, data: []u8) -> (int, Error) {
	c, error := h2_exchange_client(x)

	if error != nil {
		return 0, error
	}

	if x._error != nil {
		return 0, x._error
	}

	if x._tunnel != nil || x._finished {
		return 0, .Wrong_Phase
	}

	if x._input.end {
		return 0, .EOF
	}

	if x._closed {
		return 0, .Handle_Closed
	}

	if len(data) == 0 {
		return 0, {}
	}

	d := &c._driver
	output, ok := http2.connection_stream_output(&d.engine, x._handle)

	if !ok {
		return 0, .Handle_Closed
	}

	if !h2_output_writable(output) {
		return 0, .Pending
	}

	amount := min(len(data), d.limits.frame_payload_bytes)
	chunk, copied := owned.copy_bounded(data[:amount], amount, d.allocator)

	if copied != nil {
		cause, _ := copied.(mem.Allocator_Error)

		return 0, cause if cause != nil else mem.Allocator_Error.Out_Of_Memory
	}

	last := x._body_left >= 0 && i64(amount) == x._body_left
	sent := http2.connection_send_data(&d.engine, x._handle, &chunk, last)

	if sent != nil {
		owned.destroy(&chunk)
		if sent == http2.HTTP2_Error.Limit_Exceeded {
			return 0, .Pending
		}

		return 0, h2_engine_error(sent)
	}

	if x._body_left >= 0 {
		x._body_left = max(x._body_left - i64(amount), 0)
	}

	if last {
		x._finished, x._length_ended = true, true
	}

	return amount, {}
}

h2_exchange_finish :: proc(x: ^H2_Exchange, trailers: []http.Header = nil) -> Error {
	c, error := h2_exchange_client(x)

	if error != nil {
		return error
	}

	if x._error != nil {
		return x._error
	}

	if x._tunnel != nil {
		return .Wrong_Phase
	}

	if x._finished {
		if x._length_ended && len(trailers) > 0 {
			return .Unsupported_Operation
		}

		return {}
	}

	if x._closed {
		return .Handle_Closed
	}

	for field in trailers {
		if http.trailer_field_forbidden(field.name) {
			return http.HTTP_Error.Reserved_Header
		}
	}

	if sent := h2_exchange_end(c, x, trailers); sent != nil {
		return sent
	}

	return {}
}

h2_exchange_head :: proc(x: ^H2_Exchange) -> (H2_Response, Error) {
	_, error := h2_exchange_client(x)

	if error != nil {
		return {}, error
	}

	if x._head {
		return x._response, {}
	}

	if x._error != nil {
		return {}, x._error
	}

	if x._closed {
		return {}, .Handle_Closed
	}

	return {}, .Pending
}

h2_exchange_read :: proc(x: ^H2_Exchange, buffer: []u8) -> (int, Error) {
	c, error := h2_exchange_client(x)

	if error != nil {
		return 0, error
	}

	if x._tunnel != nil && !x._tunnel.refused {
		return 0, .Wrong_Phase
	}

	if x._error != nil {
		return 0, x._error
	}

	if !x._head {
		if x._closed {
			return 0, .Handle_Closed
		}

		return 0, .Pending
	}

	d := &c._driver

	if x._decoding {
		n, read := h2_exchange_decode(x, d, buffer)

		if read == .Pending {
			h2_exchange_idle_arm(c, x)
		}

		return n, read
	}

	n := h2_input_read(d, &x._input, buffer)

	if n > 0 {
		return n, {}
	}

	if len(buffer) == 0 && h2_input_bytes(d, &x._input) > 0 {
		return 0, {}
	}

	if x._input.end && h2_input_bytes(d, &x._input) == 0 {
		return 0, .EOF
	}

	if x._closed {
		return 0, .Handle_Closed
	}

	h2_exchange_idle_arm(c, x)

	return 0, .Pending
}

h2_exchange_idle_arm :: proc(c: ^H2_Client, x: ^H2_Exchange) {
	if !x._idle.armed && c._config.body_idle_timeout > 0 && !x._input.end {
		idle_clock_arm(&x._idle, c._driver.runtime, c._config.body_idle_timeout)
	}
}

h2_exchange_idle_check :: proc(c: ^H2_Client, x: ^H2_Exchange) -> bool {
	d := &c._driver

	if !x._idle.armed || x._input.end || !idle_clock_expired(&x._idle, d.runtime) {
		return true
	}

	if receive, ok := http2.connection_stream_receive(&d.engine, x._input.handle);
	   ok && (receive.window <= 0 || receive.connection_window <= 0) {
		idle_clock_stop(&x._idle)
		idle_clock_arm(&x._idle, d.runtime, c._config.body_idle_timeout)
		return true
	}

	return false
}

h2_exchange_trailers :: proc(x: ^H2_Exchange) -> []http.Header {
	if !h2_exchange_owner_or_idle(x, "h2_exchange_trailers") {
		return nil
	}

	if _, error := h2_exchange_client(x); error != nil {
		return nil
	}

	return x._trailers
}

h2_exchange_cancel :: proc(x: ^H2_Exchange) {
	if !h2_exchange_owner_or_idle(x, "h2_exchange_cancel") {
		return
	}

	if _, error := h2_exchange_client(x); error != nil {
		return
	}

	if x._closed {
		return
	}

	h2_exchange_fail(x, .Host_Cancelled, {}, true)
}

h2_exchange_destroy :: proc(x: ^H2_Exchange) {
	if x == nil || x._self != x {
		return
	}

	c := x._client

	if c != nil && c._self == c {
		if !owner_or_idle(c._driver.task, "h2_exchange_destroy") {
			return
		}

		d := &c._driver

		if state := x._tunnel;
		   !x._closed &&
		       state != nil &&
		       state.fin_sent &&
		       state.input.end &&
		       !state.remote_reset &&
		       !state.reset_sent {
			h2_exchange_close(x)
		}

		if !x._closed && x._error == nil && x._tunnel == nil && x._input.end {
			if !x._reset_sent && d.engine_ready && !d.aborted {
				_ = http2.connection_reset(&d.engine, x._handle, .No_Error)
				x._reset_sent = true
			}

			h2_exchange_close(x)
		}

		if !x._closed {
			h2_exchange_fail(x, .Host_Cancelled, {}, true)
		}

		h2_input_discard(d, &x._input)
		if x._tunnel != nil {
			h2_tunnel_release(d, x._tunnel)
			x._tunnel = nil
		}

		for &slot in c._exchanges {
			if slot == x {
				slot = nil
			}
		}

		h2_driver_remember(d, x._handle)
		c._changed = true
	}

	allocator := x._allocator
	h2_headers_free(&x._response.headers, &x._header_storage, allocator)
	h2_headers_free(&x._trailers, &x._trailer_storage, allocator)
	body_decoder_destroy(&x._decoder)
	x^ = {}
}

h2_exchange_sent :: proc(x: ^H2_Exchange) -> (on_wire: bool, response_started: bool) {
	if x == nil || x._self != x {
		return false, false
	}

	if c := x._client;
	   c != nil && c._self == c && !owner_or_idle(c._driver.task, "h2_exchange_sent") {
		return false, false
	}

	return x._on_wire, x._started
}

h2_exchange_failure :: proc(x: ^H2_Exchange) -> Error {
	return h2_failure_cause(h2_exchange_detail(x, "h2_exchange_failure"))
}

h2_exchange_peer_code :: proc(x: ^H2_Exchange) -> u32 {
	return h2_exchange_detail(x, "h2_exchange_peer_code").peer_code
}

h2_exchange_not_processed :: proc(x: ^H2_Exchange) -> bool {
	return h2_exchange_detail(x, "h2_exchange_not_processed").not_processed
}

h2_exchange_detail :: proc(x: ^H2_Exchange, name: string) -> H2_Failure_Detail {
	if x == nil {
		return {}
	}

	if x._self != x {
		failure := x._failure
		failure.error = x._error
		return failure
	}

	if c := x._client; c != nil && c._self == c && !owner_or_idle(c._driver.task, name) {
		return {}
	}

	failure := x._failure
	failure.error = x._error

	return failure
}

h2_tunnel_open :: proc(
	c: ^H2_Client,
	x: ^H2_Exchange,
	authority, path, protocol: string,
	headers: []http.Header,
	out: ^H2_Tunnel,
) -> Error {
	if x == nil || out == nil || protocol == "" {
		return General_Error.Invalid_Config
	}

	if !h2_client_valid(c) {
		return .Not_Initialized
	}

	if !is_current_task(c._driver.task) {
		return .Wrong_Task
	}

	if x._self == x {
		return General_Error.Already_Initialized
	}

	h2_client_enter(c)
	if !h2_client_open_allowed(c) {
		return h2_client_closed_error(c)
	}

	if !c._ready {
		c._open_blocked = true
		return .Pending
	}

	d := &c._driver
	send, _, known := http2.connection_connect_protocol(&d.engine)

	if !known {
		return internal_fault()
	}

	if !send {
		return .Unsupported_Operation
	}

	if path != "" && path[0] != '/' {
		return General_Error.Invalid_Config
	}

	room := len(d.tunnels) < d.tunnels_max

	for state in d.tunnels {
		if state == nil {
			room = true
			break
		}
	}

	if !room {
		c._open_blocked = true
		return .Pending
	}

	scheme := "https://" if d.stream.kind == .TLS_Client else "http://"
	url := c._url

	if len(scheme) + len(authority) + len(path) > len(url) {
		return .Capacity
	}

	at := copy(url, scheme)
	at += copy(url[at:], authority)
	at += copy(url[at:], path)
	request := http.Request {
		url     = string(url[:at]),
		headers = headers,
	}

	count, mapped := h2_client_fields(c._fields, c._names, c._headers, request, -1, protocol, "")

	if mapped != nil {
		x._error = h2_fields_error(mapped)
		x._failure = { http = mapped }
		return x._error
	}

	if error := h2_client_open(c, x, c._fields[:count], false, "CONNECT", {}); error != nil {
		return error
	}

	state, created := h2_tunnel_create(d, x._handle, x)

	if !created {
		h2_exchange_fail(x, mem.Allocator_Error.Out_Of_Memory, { http = .Out_Of_Memory }, true)
		failure, error := x._failure, x._error
		h2_exchange_destroy(x)
		x._error, x._failure = error, failure

		return error
	}

	state.head_pending = true
	x._tunnel = state
	out^ = state.view

	return {}
}

h2_client_valid :: proc(c: ^H2_Client) -> bool {
	return c != nil && c._self == c
}

h2_client_enter :: proc(c: ^H2_Client) {
	if c._driven {
		return
	}

	c._driven = true
	d := &c._driver

	if error := stream_drive(d.stream); error != nil && !d.closing {
		h2_driver_lost(d, error)
	}
}

h2_exchange_owner_or_idle :: proc(x: ^H2_Exchange, name: string) -> bool {
	if x == nil || x._self != x {
		return true
	}

	if c := x._client; c != nil && c._self == c {
		return owner_or_idle(c._driver.task, name)
	}

	return true
}

h2_client_closed_error :: proc(c: ^H2_Client) -> Error {
	d := &c._driver

	switch {
	case c._goaway:
		return .EOF
	case d.error != nil:
		return d.error
	}

	return .Handle_Closed
}

h2_fields_error :: proc(mapped: http.Error) -> Error {
	return General_Error.Invalid_Config
}

h2_client_config_resolve :: proc(config: H2_Client_Config) -> (H2_Client_Config, H2_Limits, bool) {
	result := config
	limits := config.limits if config.limits != {} else H2_CLIENT_DEFAULT_LIMITS

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	if result.ingress_bytes == 0 {
		result.ingress_bytes = H2_DEFAULT_INGRESS
	}

	if result.settings_timeout == 0 {
		result.settings_timeout = H2_DEFAULT_SETTINGS_TIMEOUT
	}

	if result.max_response_body_bytes == 0 {
		result.max_response_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	}

	if result.max_decoded_bytes == 0 {
		result.max_decoded_bytes = result.max_response_body_bytes
	}

	if result.max_informational == 0 {
		result.max_informational = H2_DEFAULT_INFORMATIONAL
	}

	idle, idle_valid := client_body_idle_resolve(result.body_idle_timeout)
	result.body_idle_timeout = idle
	if !idle_valid { return result, limits, false }
	if result.ingress_bytes < http2.FRAME_HEADER_SIZE { return result, limits, false }
	if result.settings_timeout < 0 { return result, limits, false }
	if result.max_informational < 0 { return result, limits, false }
	if result.max_response_body_bytes < 0 { return result, limits, false }
	if result.max_response_body_bytes > http.MAX_BODY_SIZE { return result, limits, false }
	if result.max_decoded_bytes < 0 { return result, limits, false }
	if result.max_decoded_bytes > http.MAX_BODY_SIZE { return result, limits, false }

	if streams, managed, ok := h2_scope_streams(config.scope, config.connection_limits); !ok {
		return result, limits, false
	} else if managed && streams < u64(limits.streams) {
		limits.streams = int(streams)
	}

	if limits.streams < 1 { return result, limits, false }
	if http2.limits_validate(limits) != nil { return result, limits, false }
	if !h2_limits_send_pool_valid(limits) { return result, limits, false }

	result.limits = limits

	return result, limits, true
}

h2_accept_encoding :: proc(decode: bit_set[Coding]) -> string {
	switch {
	case .Brotli in decode && .Gzip in decode:
		return "br, gzip"
	case .Brotli in decode:
		return "br"
	case .Gzip in decode:
		return "gzip"
	}

	return ""
}

h2_request_accept :: proc(ranged: bool, accept: string) -> string {
	return "identity" if ranged else accept
}

h2_client_fields :: proc(
	fields: []hpack.Field,
	names: []u8,
	headers: []http.Header,
	request: http.Request,
	content_length: i64,
	protocol: string,
	accept: string,
) -> (
	int,
	http.Error,
) {
	limit := min(len(fields), len(headers))

	if limit < 1 {
		return 0, .Header_Limit
	}

	count, error := http.request_fields(
		request,
		names,
		headers[:limit - 1],
		content_length,
		protocol,
	)

	if error != nil {
		return 0, error
	}

	if accept != "" {
		present := false

		for header in headers[:count] {
			if header.name == "accept-encoding" {
				present = true
				break
			}
		}

		if !present {
			headers[count] = { "accept-encoding", accept }
			count += 1
		}
	}

	for header, i in headers[:count] {
		name := header.name
		fields[i] = {
			name          = name,
			value         = header.value,
			never_indexed =
				name == "authorization" ||
				name == "proxy-authorization" ||
				name == "cookie" ||
				name == "set-cookie",
		}
	}

	return count, {}
}

h2_client_open_allowed :: proc(c: ^H2_Client) -> bool {
	d := &c._driver

	return !c._closing &&
		!c._goaway &&
		!d.closing &&
		!d.failed &&
		!d.peer_gone &&
		!d.write_failed &&
		!d.shutdown &&
		d.engine_ready
}

h2_client_open_count :: proc(c: ^H2_Client) -> int {
	count := 0

	for x in c._exchanges {
		if x != nil && !x._closed {
			count += 1
		}
	}

	return count
}

h2_client_can_open_now :: proc(c: ^H2_Client) -> bool {
	if !h2_client_open_allowed(c) {
		return false
	}

	open := h2_client_open_count(c)

	if open >= c._driver.limits.streams {
		return false
	}

	if peer, present := c._peer_streams.?; present && u64(open) >= u64(peer) {
		return false
	}

	for x in c._exchanges {
		if x == nil {
			return true
		}
	}

	return false
}

h2_client_open :: proc(
	c: ^H2_Client,
	x: ^H2_Exchange,
	fields: []hpack.Field,
	end_stream: bool,
	method: string,
	deadline: Deadline,
) -> Error {
	d := &c._driver
	slot := -1

	for registered, i in c._exchanges {
		if registered == nil {
			slot = i
			break
		}
	}

	busy := h2_client_open_count(c) > 0 || d.reap_count > 0 || !c._ready

	if slot < 0 {
		if busy {
			c._open_blocked = true
			return .Pending
		}

		return .Capacity
	}

	handle, opened := http2.connection_open(&d.engine, fields, end_stream)

	if opened == http2.HTTP2_Error.Limit_Exceeded && h2_driver_grow(d) {
		handle, opened = http2.connection_open(&d.engine, fields, end_stream)
	}

	if opened == http2.HTTP2_Error.Limit_Exceeded {
		if busy {
			c._open_blocked = true
			return .Pending
		}

		return .Capacity
	}

	if opened != nil {
		return h2_engine_error(opened)
	}

	x^ = {
		_self      = x,
		_client    = c,
		_allocator = c._config.allocator,
		_handle    = handle,
		_method    = method,
		_deadline  = deadline,
		_finished  = end_stream,
		_body_left = -1,
	}

	x._response.content_length = -1
	c._exchanges[slot] = x

	return {}
}

h2_exchange_client :: proc(x: ^H2_Exchange) -> (^H2_Client, Error) {
	if x == nil || x._self != x {
		return nil, .Not_Initialized
	}

	c := x._client

	if c == nil || c._self != c {
		return nil, .Handle_Closed
	}

	if !is_current_task(c._driver.task) {
		return nil, .Wrong_Task
	}

	h2_client_enter(c)

	return c, {}
}

h2_client_find :: proc(c: ^H2_Client, handle: http2.Stream_Handle) -> ^H2_Exchange {
	if handle.stream_id == 0 {
		return nil
	}

	for x in c._exchanges {
		if x != nil && x._handle == handle {
			return x
		}
	}

	return nil
}

h2_client_unstored :: proc(
	owner: rawptr,
	stream: http2.Stream_Handle,
	error: Error,
) -> http2.Error_Code {
	if x := h2_client_find(cast(^H2_Client)owner, stream); x != nil {
		h2_exchange_fail(x, error, { http = .Out_Of_Memory }, true)
	}

	return .Cancel
}

h2_client_has_streams :: proc(owner: rawptr) -> bool {
	return h2_client_open_count(cast(^H2_Client)owner) > 0
}

h2_client_tunnel_changed :: proc(owner: rawptr, state: ^H2_Tunnel_State) {
	c := cast(^H2_Client)owner
	c._changed = true
}

h2_exchange_close :: proc(x: ^H2_Exchange) {
	if x._closed {
		return
	}

	x._closed = true
	h2_driver_remember(&x._client._driver, x._handle)
}

h2_exchange_fail :: proc(x: ^H2_Exchange, error: Error, failure: H2_Failure_Detail, reset: bool) {
	if x._error != nil {
		return
	}

	d := &x._client._driver

	if reset && !x._closed && !x._reset_sent && d.engine_ready && !d.aborted {
		_ = http2.connection_reset(&d.engine, x._handle, .Cancel)
		x._reset_sent = true
	}

	x._error = error
	merged := failure

	if merged.http == nil {
		merged.http = x._failure.http
	}

	x._failure = merged
	h2_input_discard(d, &x._input)
	if state := x._tunnel; state != nil && !state.closed {
		state.closed = true
		if reset {
			state.reset_sent = true
		}

		h2_input_discard(d, &state.input)
		state.dirty = true
	}

	h2_exchange_close(x)
}

h2_exchange_readiness :: proc(c: ^H2_Client, x: ^H2_Exchange) -> H2_Exchange_Readiness {
	r := H2_Exchange_Readiness {
		bytes         = h2_input_bytes(&c._driver, &x._input),
		informational = x._informational,
		error         = x._error,
		end           = x._input.end,
		head          = x._head,
		trailers      = x._trailers != nil,
		closed        = x._closed,
	}

	d := &c._driver

	if x._tunnel == nil && !x._finished && !x._closed && x._error == nil && d.engine_ready {
		output, ok := http2.connection_stream_output(&d.engine, x._handle)
		r.writable = ok && h2_output_writable(output)
	}

	return r
}

h2_client_event :: proc(owner: rawptr, event: ^http2.Event_Payload) -> H2_Event_Outcome {
	c := cast(^H2_Client)owner
	d := &c._driver

	#partial switch value in event {
	case http2.Ready_Event:
		c._ready = true
	case http2.Peer_Settings_Event:
		c._peer_streams = value.settings.max_concurrent_streams
	case http2.Headers_Event:
		x := h2_client_find(c, value.stream)

		if x == nil || x._error != nil {
			break
		}

		#partial switch value.kind {
		case .Response:
			h2_client_head(c, x, value)
		case .Trailers:
			if x._trailers == nil {
				headers, storage, ok := h2_fields_clone(value.summary.fields, x._allocator)

				if !ok {
					h2_exchange_fail(
						x,
						mem.Allocator_Error.Out_Of_Memory,
						{ http = .Out_Of_Memory },
						true,
					)
					break
				}

				x._trailers, x._trailer_storage = headers, storage
			}

			x._input.end = true
		}
	case http2.Data_Event:
		x := h2_client_find(c, value.stream)

		if x == nil || x._error != nil {
			return .Release
		}

		if value.octets > 0 && !http.response_body_allowed(x._response.status, x._method) {
			h2_exchange_fail(x, protocol_failed(), { http = .Conflicting_Framing }, true)
			return .Release
		}

		if x._received + u64(value.octets) > u64(c._config.max_response_body_bytes) {
			h2_exchange_fail(x, .Capacity, { http = .Body_Oversized }, true)
			return .Release
		}

		h2_input_push(&x._input, value)
		x._received += u64(value.octets)
		if value.octets > 0 {
			idle_clock_stop(&x._idle)
		}

		return .Taken
	case http2.Stream_End_Event:
		if x := h2_client_find(c, value.stream); x != nil && x._error == nil {
			x._input.end = true
		}
	case http2.Reset_Event:
		x := h2_client_find(c, value.stream)

		if x == nil {
			h2_driver_remember(d, value.stream)
			break
		}

		if x._reset_sent || x._error != nil {
			break
		}

		if x._input.end && (value.code == .No_Error || x._head) {
			if value.code != .No_Error {
				x._failure.peer_code = u32(value.code)
			}

			x._finished = true
			h2_exchange_close(x)
			break
		}

		if x._head && x._method == "HEAD" && x._tunnel == nil {
			x._input.end, x._finished = true, true
			h2_exchange_close(x)
			break
		}

		if !value.remote {
			if value.code == .Enhance_Your_Calm {
				h2_exchange_fail(x, .Capacity, { http = .Header_Oversized }, false)
			} else {
				h2_exchange_fail(
					x,
					protocol_failed(),
					{ http = .Invalid_Header, engine = value.code },
					false,
				)
			}

			break
		}

		failure := H2_Failure_Detail {
			http          = .IO_Failed,
			peer_code     = u32(value.code),
			not_processed = !x._started && value.code == .Refused_Stream,
		}

		h2_exchange_fail(x, .Peer_Reset, failure, false)
	case http2.Not_Processed_Event:
		if x := h2_client_find(c, value.stream); x != nil && x._error == nil {
			failure := H2_Failure_Detail {
				http          = .IO_Failed,
				peer_code     = u32(value.code),
				not_processed = !x._started,
			}

			error := .Peer_Reset if value.reason == .Peer_Refused else General_Error.EOF
			h2_exchange_fail(x, error, failure, false)
		}

		h2_driver_remember(d, value.stream)
	case http2.Goaway_Event:
		if !c._goaway || value.last_stream_id < c._goaway_last {
			c._goaway_last = value.last_stream_id
		}

		c._goaway = true
		c._failure.peer_code = u32(value.code)
		c._failure.peer_debug = c._goaway_debug[:copy(c._goaway_debug[:], value.debug)]
		if !d.peer_gone && value.code != .No_Error {
			d.peer_gone, d.peer_goaway = true, true
		}

		h2_driver_shutdown(d)
	case http2.Terminal_Event:
		d.failed = true
		c._failure.engine = value.error
		c._sent_code = u32(value.code)
		h2_driver_record(d, h2_terminal_error(value.error))
	}

	return .Release
}

h2_client_head :: proc(c: ^H2_Client, x: ^H2_Exchange, value: http2.Headers_Event) {
	status := value.summary.status
	x._started = true
	if int(status) < 200 {
		x._informational += 1
		if x._informational > c._config.max_informational {
			h2_exchange_fail(x, .Capacity, { http = .Too_Many_Informational }, true)
		}

		return
	}

	if x._head {
		h2_exchange_fail(x, protocol_failed(), { http = .Invalid_Status }, true)
		return
	}

	headers, storage, ok := h2_fields_clone(value.summary.fields, x._allocator)

	if !ok {
		h2_exchange_fail(x, mem.Allocator_Error.Out_Of_Memory, { http = .Out_Of_Memory }, true)
		return
	}

	x._response = {
		status         = status,
		headers        = headers,
		content_length = -1,
	}

	x._header_storage = storage
	x._head = true
	if x._deadline_head {
		x._deadline = {}
	}

	if length, present := value.summary.content_length.?; present {
		if length > u64(c._config.max_response_body_bytes) &&
		   http.response_body_allowed(status, x._method) {
			h2_exchange_fail(x, .Capacity, { http = .Body_Oversized }, true)
			return
		}

		x._response.content_length = i64(length)
	}

	if value.end_stream {
		x._input.end = true
	}

	if state := x._tunnel; state != nil {
		h2_tunnel_head_received(state, status)
		if !state.refused {
			return
		}
	}

	if c._config.decode != {} &&
	   !x._decode_off &&
	   status != .Partial_Content &&
	   http.response_body_allowed(status, x._method) &&
	   h2_one_content_encoding(headers) {
		for header in headers {
			if header.name != "content-encoding" {
				continue
			}

			coding, known := http.content_encoding_parse(header.value)

			if !known || coding == .Identity || coding not_in c._config.decode {
				break
			}

			config := Body_Decoder_Config {
				coding            = coding,
				max_encoded_bytes = c._config.max_response_body_bytes,
				max_decoded_bytes = c._config.max_decoded_bytes,
				brotli_window     = BODY_DECODER_MAX_BROTLI_WINDOW,
				uncounted         = true,
				allocator         = x._allocator,
			}

			if error := body_decoder_init(&x._decoder, config); error != nil {
				detail: http.Error = .Content_Decoding_Failed
				if allocation, failed := error.(mem.Allocator_Error); failed {
					detail = allocation
				}

				h2_exchange_fail(x, error, { http = detail }, true)
				return
			}

			x._decoding = true
			x._response.coding = coding
			x._response.content_length = -1
			break
		}
	}
}

h2_one_content_encoding :: proc(headers: []http.Header) -> bool {
	count := 0

	for header in headers {
		if http.ascii_equal_fold(header.name, "content-encoding") {
			count += 1
		}
	}

	return count == 1
}

h2_fields_clone :: proc(
	fields: []hpack.Field,
	allocator: mem.Allocator,
) -> ([]http.Header, []u8, bool) {
	count, bytes := 0, 0

	for field in fields {
		if len(field.name) > 0 && field.name[0] != ':' {
			count += 1
			bytes += len(field.name) + len(field.value)
		}
	}

	if count == 0 {
		return nil, nil, true
	}

	storage, failed := make([]u8, max(bytes, 1), allocator)

	if failed != nil {
		return nil, nil, false
	}

	headers, failure := make([]http.Header, count, allocator)

	if failure != nil {
		delete(storage, allocator)
		return nil, nil, false
	}

	at, index := 0, 0

	for field in fields {
		if len(field.name) == 0 || field.name[0] == ':' {
			continue
		}

		name_at := at
		at += copy(storage[at:], field.name)
		value_at := at
		at += copy(storage[at:], field.value)
		headers[index] = { string(storage[name_at:value_at]), string(storage[value_at:at]) }
		index += 1
	}

	return headers, storage, true
}

h2_exchange_end :: proc(c: ^H2_Client, x: ^H2_Exchange, trailers: []http.Header) -> Error {
	d := &c._driver
	output, ok := http2.connection_stream_output(&d.engine, x._handle)

	if !ok {
		return .Handle_Closed
	}

	if !h2_output_room(output) {
		return .Pending
	}

	if len(trailers) > 0 {
		fields, built := h2_response_fields(c._fields, c._names, .None, trailers, -1, false)

		if !built {
			return .Capacity
		}

		sent := http2.connection_send_trailers(&d.engine, x._handle, fields)

		if sent == http2.HTTP2_Error.Limit_Exceeded {
			return .Pending
		}

		if sent != nil {
			return h2_engine_error(sent)
		}

	} else {
		empty: owned.Chunk
		empty, _ = owned.copy_bounded(nil, 0, d.allocator)
		sent := http2.connection_send_data(&d.engine, x._handle, &empty, true)

		if sent != nil {
			owned.destroy(&empty)
			if sent == http2.HTTP2_Error.Limit_Exceeded {
				return .Pending
			}

			return h2_engine_error(sent)
		}
	}

	x._finished = true

	return {}
}

h2_exchange_decode :: proc(x: ^H2_Exchange, d: ^H2_Driver, buffer: []u8) -> (int, Error) {
	input := &x._input
	read := 0
	decode_failed :: proc(x: ^H2_Exchange, failure: Coding_Decode_Error) -> (int, Error) {
		h2_exchange_fail(
			x,
			decode_failure(failure),
			{ http = .Content_Decoding_Failed, decode = failure },
			!x._input.end,
		)
		return 0, x._error
	}

	for read < len(buffer) && !x._decode_done {
		unread := h2_input_bytes(d, input)

		if unread == 0 {
			if !input.end {
				break
			}

			if !x._coded_seen {
				x._decode_done = true
				break
			}

			r := body_decoder_step(&x._decoder, nil, buffer[read:], true)

			if r.err != .None {
				return decode_failed(x, r.err)
			}

			read += r.produced
			if r.status == .Done {
				x._decode_done = true
			} else if r.produced == 0 {
				break
			}

			continue
		}

		x._coded_seen = true
		view, _ := http2.connection_read_view(&d.engine, input.handle)
		last := input.end && len(view) == unread
		r := body_decoder_step(&x._decoder, view, buffer[read:], last)

		if r.err != .None {
			return decode_failed(x, r.err)
		}

		if r.consumed > 0 {
			_ = http2.connection_read_advance(&d.engine, input.handle, r.consumed)
		}

		read += r.produced
		if r.consumed == 0 && r.produced == 0 {
			break
		}

		if r.status == .Done {
			x._decode_done = true
		}
	}

	if x._decode_done && h2_input_bytes(d, input) > 0 {
		return decode_failed(x, .Trailing_Data)
	}

	if read > 0 {
		return read, {}
	}

	if x._decode_done && input.end && h2_input_bytes(d, input) == 0 {
		return 0, .EOF
	}

	if len(buffer) == 0 {
		return 0, {}
	}

	if x._closed && !input.end {
		return 0, .Handle_Closed
	}

	return 0, .Pending
}

h2_client_exchanges :: proc(c: ^H2_Client) -> bool {
	d := &c._driver
	progress := false

	if (c._closing || c._goaway) && !d.shutdown {
		h2_driver_shutdown(d)
		if d.shutdown || !c._close_seen {
			progress = true
		}

		c._close_seen = true
	}

	drained := c._closing && c._drain != {} && deadline_expired(d.runtime, c._drain)

	if drained {
		c._drain = {}
	}

	for x in c._exchanges {
		if x == nil || x._closed {
			continue
		}

		if drained ||
		   (x._deadline != {} && deadline_expired(d.runtime, x._deadline)) ||
		   !h2_exchange_idle_check(c, x) {
			h2_exchange_fail(x, .Deadline_Exceeded, { http = .Deadline_Failed }, true)
			progress = true
			continue
		}

		if state := x._tunnel; state != nil && !state.refused {
			if state.closed {
				h2_exchange_close(x)
				progress = true
			}

			continue
		}

		if x._input.end && !x._finished && x._tunnel != nil {
			if h2_exchange_end(c, x, nil) == nil {
				progress = true
			}
		}

		if x._finished && x._input.end {
			h2_exchange_close(x)
			progress = true
		}
	}

	return progress
}

h2_client_close_all :: proc(c: ^H2_Client) {
	d := &c._driver

	for x in c._exchanges {
		if x == nil || x._closed {
			continue
		}

		if x._input.end && x._head && x._tunnel == nil {
			h2_exchange_close(x)
			continue
		}

		error := d.error

		if error == nil {
			error = .EOF if c._goaway else .Handle_Closed
		}

		failure := H2_Failure_Detail {
			http      = .IO_Failed,
			engine    = c._failure.engine,
			peer_code = c._failure.peer_code,
			not_processed = !x._started && c._goaway && x._handle.stream_id > c._goaway_last,
		}

		h2_exchange_fail(x, error, failure, false)
	}
}

h2_client_pass :: proc(c: ^H2_Client) -> bool {
	d := &c._driver
	progress := false

	if d.closing {
		return false
	}

	if h2_driver_read(d) {
		progress = true
	}

	if h2_driver_feed(d) {
		progress = true
	}

	if h2_driver_deadlines(d) {
		progress = true
	}

	if h2_client_exchanges(c) {
		progress = true
	}

	if h2_driver_tunnels(d) {
		progress = true
	}

	if h2_driver_reap(d) {
		progress = true
	}

	if h2_driver_engine(d) {
		progress = true
	}

	if h2_driver_write(d) {
		progress = true
		for x in c._exchanges {
			if x != nil {
				x._on_wire = true
			}
		}
	}

	if h2_driver_write_stall(d) {
		progress = true
	}

	if h2_driver_finished(d) {
		d.closing = true
		h2_client_close_all(c)
		progress = true
	}

	return progress
}

h2_client_close_step :: proc(c: ^H2_Client) -> (result: Resume_Result, finished: bool) {
	d := &c._driver

	if code, ended := http2.connection_terminal_code(&d.engine); ended && c._sent_code == 0 {
		c._sent_code = u32(code)
	}

	if !d.stream_closed {
		if h2_driver_abortive(d) {
			stream_abort(d.stream)
			d.stream_closed = true
		} else {
			deadline := d.close_deadline

			if deadline == {} {
				deadline = deadline_after(d.runtime, d.close_timeout)
				d.close_deadline = deadline
			}

			if stream_close(d.stream, deadline) != .Pending {
				d.stream_closed = true
			}
		}
	}

	if d.stream_closed && (d.stream_settled || stream_quiescent(d.stream)) {
		for x in c._exchanges {
			if x != nil {
				return .Waiting, false
			}
		}

		return .Done, true
	}

	return .Waiting, false
}

h2_client_next_deadline :: proc(c: ^H2_Client) -> Deadline {
	wake := c._drain if c._closing else {}

	for x in c._exchanges {
		if x != nil && !x._closed {
			wake = h2_earlier(wake, x._deadline)
			if !x._input.end {
				wake = h2_earlier(wake, idle_clock_deadline(&x._idle, c._driver.runtime))
			}
		}
	}

	return wake
}
