package async

import "base:intrinsics"
import "base:sanitizer"
import "core:crypto"
import "core:mem"
import "core:strconv"
import "core:time"
import budget "budget"
import http "http"
import hpack "http/hpack"
import http2 "http/v2"
import owned "owned"
import rt "runtime"

H2_SERVER_DEFAULT_LIMITS :: H2_Limits {
	frame_payload_bytes  = 16384,
	streams              = 100,
	reserved_streams     = 0,
	header_block_bytes   = 16384,
	header_list_bytes    = 16384,
	header_fields        = 128,
	hpack_table_bytes    = 4096,
	retained_body_bytes  = 1048576,
	body_chunks          = 64,
	control_frames       = 64,
	pending_settings     = 4,
	pending_pings        = 4,
	continuation_frames  = 8,
	work_per_feed        = 32768,
	unproductive_frames  = 200,
	unproductive_refund  = 4,
	receive_window_bytes = 1048576,
}

H2_HEAD_FIELDS :: 64
H2_HEAD_NAMES :: 2048
H2_HEAD_OWN_FIELDS :: 3
H2_HEAD_OWN_NAMES :: 3 + 20 + len(H2_DATE_SHAPE)
H2_REAP_INITIAL :: 4
H2_REQUESTS_INITIAL :: 4
H2_REQUESTS_KEPT :: 16
H2_STREAMS_INITIAL :: 2

H2_DEFAULT_INGRESS :: 16 * mem.Kilobyte
H2_DEFAULT_INFORMATIONAL :: 7
H2_DEFAULT_SETTINGS_TIMEOUT :: 10 * time.Second
H2_DEFAULT_IDLE_TIMEOUT :: 5 * time.Second
H2_DEFAULT_BODY_TIMEOUT :: 30 * time.Second
H2_DEFAULT_BODY_MIN_RATE :: 500
H2_DEFAULT_BODY_RATE_GRACE :: 20 * time.Second
H2_DEFAULT_WRITE_TIMEOUT :: 60 * time.Second
H2_DEFAULT_RESPONSE_RATE_GRACE :: 60 * time.Second
H2_DEFAULT_RESPONSE_TIMEOUT :: 5 * time.Second
H2_DEFAULT_RESPONSE_IDLE_TIMEOUT :: 5 * time.Minute

H2_Server_Config :: struct {
	limits:                  H2_Limits,
	scope:                   Budget_Scope,
	connection_limits:       Budget_Limits,
	request_limits:          Budget_Limits,
	max_request_body_bytes:  i64,
	enable_connect_protocol: bool,
	no_continue:             bool,
	ingress_bytes:           int,
	idle_timeout:            time.Duration,
	settings_timeout:        time.Duration,
	body_timeout:            time.Duration,
	body_min_rate:           int,
	body_rate_grace:         time.Duration,
	write_timeout:           time.Duration,
	response_min_rate:       int,
	response_rate_grace:     time.Duration,
	response_timeout:        time.Duration,
	response_idle_timeout:   time.Duration,
	max_connection_duration: time.Duration,
	request_bytes:           int,
	blocks:                  ^budget.Block_Pool,
	lifetime_pairs:          ^budget.Block_Pool,
	buffers:                 ^budget.Block_Pool,
	reserve_tables:          bool,
	heap:                    ^budget.Slot_Heap,
	pressed:                 proc(user: rawptr) -> bool,
	allocator:               mem.Allocator,
	request_allocator:       mem.Allocator,
}

H2_Server_Settings :: struct {
	request_limits:         Budget_Limits,
	max_request_body_bytes: i64,
	no_continue:            bool,
	body_timeout:           time.Duration,
	body_min_rate:          int,
	body_rate_grace:        time.Duration,
	response_min_rate:      int,
	response_timeout:       time.Duration,
	response_idle_timeout:  time.Duration,
	request_bytes:          int,
	heap:                   ^budget.Slot_Heap,
	pressed:                proc(user: rawptr) -> bool,
	allocator:              mem.Allocator,
	request_allocator:      mem.Allocator,
}

H2_Server :: struct {
	_driver:      H2_Driver,
	_self:        ^H2_Server,
	_config:      H2_Server_Settings,
	_handler:     H2_Handler,
	_user:        rawptr,
	_requests:    []^H2_Server_Stream,
	_requests_max: int,
	_high:        int,
	_slot_from:   int,
	_rated:       int,
	_blocks:      ^budget.Block_Pool,
	_own_blocks:  ^budget.Block_Pool,
	_tally:       budget.Block_Tally,
	_over_until:  Deadline,
	_fresh:       int,
	_pledged:     int,
	_starved:     bool,
	_dirty_head:  ^H2_Server_Stream,
	_dirty_tail:  ^H2_Server_Stream,
	_waits_output: bool,
	_passes:      u64,
	_deferred:    int,
	_ready_head:    ^H2_Server_Stream,
	_ready_tail:    ^H2_Server_Stream,
	_ready_count:   int,
	_pool_head:     ^H2_Server_Stream,
	_pool_tail:     ^H2_Server_Stream,
	_pool_count:    int,
	_pool_tickets:  u64,
	_pool_woken:    int,
	_pool_tunnels:  ^H2_Server_Stream,
	_credit_head:   ^H2_Server_Stream,
	_credit_tail:   ^H2_Server_Stream,
	_credit_count:  int,
	_credit_least:  i64,
	_due:           []^H2_Server_Stream,
	_due_count:     int,
	_due_clock:     Deadline,
	_by_slot:       []^H2_Server_Stream,
	_visits:        u64,
	_shutdown_at:    i64,
	_shutdown_epoch: u64,
	_stopping:       bool,
	_shutdown:       bool,
	_handling:    bool,
	_draining:    bool,
	_stop_seen:   bool,
	_drain:       Deadline,
	_aged_at:     Deadline,
	_stats:       H2_Server_Stats,
	_gate:        Any_Thread_Gate,
}

H2_Stream_Id :: struct {
	_handle: http2.Stream_Handle,
	_slot:   int,
}

H2_Request :: struct {
	id:             H2_Stream_Id,
	method:         string,
	scheme:         string,
	authority:      string,
	path:           string,
	protocol:       string,
	headers:        []http.Header,
	trailers:       []http.Header,
	content_length: i64,
	scope:          Budget_Scope,
	allocator:      mem.Allocator,
	user:           rawptr,
	closed:         bool,
	reset:          bool,
}

H2_Handler :: #type proc(server: ^H2_Server, request: ^H2_Request, user: rawptr) -> Resume_Result

H2_Server_Stats :: struct {
	resumes:       u64,
	passes:        u64,
	streams_open:  u64,
	streams_total: u64,
	bytes_sent:    u64,
	writes:        u64,
}

H2_Tunnel :: struct {
	_driver: ^H2_Driver,
	_state:  ^H2_Tunnel_State,
	_handle: http2.Stream_Handle,
}

H2_Tunnel_Step :: #type proc(t: ^H2_Tunnel, user: rawptr) -> Resume_Result

h2_server_begin :: proc(
	s: ^H2_Server,
	task: ^Task,
	stream: ^Stream,
	config: H2_Server_Config,
	handler: H2_Handler,
	user: rawptr,
) -> Error {
	if s == nil || task == nil || task.runtime == nil || stream == nil || handler == nil {
		return General_Error.Invalid_Config
	}

	if s._self != nil {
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

	if stream._phase != .Open {
		return stream_phase_error(stream)
	}

	settings, limits, valid := h2_server_config_resolve(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	s^ = {}
	slots := max(2, 2 * limits.streams)
	options := http2.Engine_Options {
		max_stream_capacity     = slots,
		control_frame_bytes     = 256,
		header_sections         = 1,
		enable_push             = false,
		promise_policy          = .Decline,
		enable_connect_protocol = settings.enable_connect_protocol,
		lifetime_pairs          = settings.lifetime_pairs,
		reserve_tables          = settings.reserve_tables,
		stream_allocator        = settings.request_allocator,
	}

	if settings.heap != nil {
		assert(settings.blocks != nil, "a heap of blocks needs their pool")
		options.stream_allocator = settings.allocator
		options.window = { size = h2_server_window_size, user = s }
		options.stream_gate = { admits = h2_server_admits, user = s }
	}

	driver := H2_Driver_Config {
		role             = .Server,
		limits           = limits,
		options          = options,
		scope            = settings.scope,
		scope_limits     = settings.connection_limits,
		ingress_bytes    = settings.ingress_bytes,
		idle_timeout     = settings.idle_timeout,
		settings_timeout = settings.settings_timeout,
		close_timeout    = settings.response_timeout,
		write_timeout    = settings.write_timeout,
		output_rate      = settings.response_min_rate,
		output_grace     = settings.response_rate_grace,
		tunnels          = slots,
		buffers          = settings.buffers,
		allocator        = settings.allocator,
		data_allocator   = settings.request_allocator,
	}

	hooks := H2_Driver_Hooks {
		owner   = s,
		event   = h2_server_event,
		tunnel  = h2_server_tunnel_changed,
		streams = h2_server_has_streams,
		rated   = h2_server_rated,
		busy    = h2_server_busy,
		pool_admit = h2_server_pool_admit,
		pool_took = h2_server_pool_took,
		unstored = h2_server_unstored,
		refuses = h2_server_refuses,
		pressed = h2_server_pressed,
	}

	if error := h2_driver_init(&s._driver, task, stream, driver, hooks); error != nil {
		s^ = {}
		return error
	}

	s._requests_max = slots

	if reserved := h2_server_lists_init(s, settings.allocator); reserved != nil {
		h2_driver_destroy(&s._driver)
		s^ = {}
		return reserved
	}

	s._self = s
	s._config = {
		request_limits         = settings.request_limits,
		max_request_body_bytes = settings.max_request_body_bytes,
		no_continue            = settings.no_continue,
		body_timeout           = settings.body_timeout,
		body_min_rate          = settings.body_min_rate,
		body_rate_grace        = settings.body_rate_grace,
		response_min_rate      = settings.response_min_rate,
		response_timeout       = settings.response_timeout,
		response_idle_timeout  = settings.response_idle_timeout,
		request_bytes          = settings.request_bytes,
		heap                   = settings.heap,
		pressed                = settings.pressed,
		allocator              = settings.allocator,
		request_allocator      = settings.request_allocator,
	}

	s._blocks = settings.blocks
	s._handler = handler
	s._user = user

	if settings.heap != nil {
		budget.slot_heap_join_tally(settings.heap, &s._tally)
	}

	if settings.max_connection_duration > 0 {
		s._aged_at = deadline_after(task.runtime, settings.max_connection_duration)
	}

	h2_server_schedule(s)
	return {}
}

h2_server_lists_init :: proc(s: ^H2_Server, allocator: mem.Allocator) -> mem.Allocator_Error {
	assert(s._requests_max > 0)

	for list in ([3]^[]^H2_Server_Stream{ &s._requests, &s._due, &s._by_slot }) {
		assert(len(list^) == 0)
		first, refused := make([]^H2_Server_Stream, h2_server_list_first(s), allocator)

		if refused != nil {
			h2_server_lists_free(s, allocator)
			return refused
		}

		list^ = first
	}

	return nil
}

h2_server_lists_free :: proc(s: ^H2_Server, allocator: mem.Allocator) {
	for list in ([3]^[]^H2_Server_Stream{ &s._requests, &s._due, &s._by_slot }) {
		delete(list^, allocator)
		list^ = nil
	}
}

h2_server_list_first :: proc(s: ^H2_Server) -> int {
	return min(H2_REQUESTS_INITIAL, s._requests_max)
}

h2_server_list_fit :: proc(s: ^H2_Server, list: ^[]^H2_Server_Stream, count: int) -> bool {
	assert(count > 0 && count <= s._requests_max)

	if count <= len(list^) {
		return true
	}

	grown := min(max(h2_server_list_first(s), 2 * len(list^), count), s._requests_max)

	return h2_grow(list, grown, s._config.allocator)
}

h2_server_schedule :: proc(s: ^H2_Server) {
	assert(s._driver.engine_ready)
	watched := http2.connection_output_watch(&s._driver.engine, h2_server_output_watch, s)
	assert(watched == nil)
}

h2_server_resume :: proc(s: ^H2_Server) -> Resume_Result {
	if !h2_server_valid(s) {
		return .Done
	}

	if !owner_resume(s._driver.task, "h2_server_resume") {
		return .Done
	}

	d := &s._driver
	intrinsics.atomic_add_explicit(&s._stats.resumes, 1, .Relaxed)

	if error := stream_drive(d.stream); error != nil && !d.closing {
		h2_driver_lost(d, error)
	}

	if d.engine_ready {
		http2.connection_window_ask(&d.engine)
	}

	d.passing = true
	defer d.passing, d.clock, d.clock_last = false, {}, {}

	for _ in 0 ..< H2_STEPS {
		result, more, finished := h2_server_step(s)

		if finished {
			return result
		}

		if !more {
			h2_server_publish_stats(s)
			return result
		}
	}

	h2_server_publish_stats(s)
	return .Yield
}

h2_server_step :: proc(s: ^H2_Server) -> (result: Resume_Result, more: bool, finished: bool) {
	d := &s._driver
	d.yield, d.fed_yield = false, false
	progressed := false

	engine_only := false

	for pass in 0 ..< H2_PASSES {
		d.clock, d.clock_last = {}, {}
		d.fed_yield, d.engine_more = false, false
		progressed = h2_server_pass(s, pass == H2_PASSES - 1)
		progressed = h2_driver_more(d, progressed, &engine_only)
		intrinsics.atomic_add_explicit(&s._stats.passes, 1, .Relaxed)
		if d.closing {
			if closed, done := h2_server_close_step(s); done {
				return closed, false, true
			}

			progressed = false
			break
		}

		if !progressed || d.yield {
			break
		}
	}

	if progressed || d.yield {
		return .Yield, false, false
	}

	if d.closing {
		return h2_driver_wait_closing(d, h2_server_next_deadline(s)), false, false
	}

	result, more = h2_driver_wait_step(d, h2_server_next_deadline(s))
	return result, more, false
}

h2_server_cancel :: proc(s: ^H2_Server) -> Resume_Result {
	if !h2_server_valid(s) {
		return .Done
	}

	if !owner_resume(s._driver.task, "h2_server_cancel") {
		return .Done
	}

	d := &s._driver
	_ = stream_drive(d.stream)

	if !d.aborted {
		d.aborted, d.closing = true, true
		d.peer_gone = true
		h2_driver_record(d, .Host_Cancelled)
		stream_abort(d.stream)
		if d.engine_ready {
			_ = http2.connection_abort(&d.engine, http2.HTTP2_Error.Closed)
		}
	}

	h2_server_close_all(s)
	_ = h2_server_run_handlers(s)
	h2_server_publish_stats(s)

	return stream_teardown(d.stream)
}

h2_server_destroy :: proc(s: ^H2_Server) {
	if s == nil || s._self != s {
		return
	}

	if !owner_or_idle(s._driver.task, "h2_server_destroy") {
		return
	}

	any_thread_close(&s._gate)
	d := &s._driver

	if d.engine_ready {
		_ = http2.connection_output_watch(&d.engine, nil, nil)
	}

	for &st in s._requests {
		if st != nil {
			h2_server_free_stream(s, st)
			st = nil
		}
	}

	s._dirty_head, s._dirty_tail = nil, nil
	s._ready_head, s._ready_tail, s._ready_count = nil, nil, 0
	s._due_count = 0
	allocator, heap := s._config.allocator, s._config.heap
	h2_driver_destroy(d)

	if heap != nil {
		budget.slot_heap_leave_tally(heap)
	}

	if s._pledged > 0 {
		budget.block_unpledge(s._blocks, s._pledged)
		s._pledged = 0
	}

	assert(s._tally == {}, "a connection is over and its requests hold memory")
	h2_server_blocks_destroy(s)
	h2_server_lists_free(s, allocator)
	any_thread_zero(s, offset_of(H2_Server, _gate))
}

h2_server_shutdown :: proc(s: ^H2_Server, deadline: Deadline) {
	if s == nil || !any_thread_enter(&s._gate) {
		return
	}

	defer any_thread_leave(&s._gate)
	if s._self != s {
		return
	}

	if _, claimed := intrinsics.atomic_compare_exchange_strong(&s._stopping, false, true); claimed {
		intrinsics.atomic_store_explicit(&s._shutdown_at, deadline.at, .Relaxed)
		intrinsics.atomic_store_explicit(&s._shutdown_epoch, deadline.epoch, .Relaxed)
		intrinsics.atomic_store_explicit(&s._shutdown, true, .Release)
	}

	_ = signal_wake(s._driver.signal)
}

h2_server_stats :: proc(s: ^H2_Server) -> H2_Server_Stats {
	if s == nil || !any_thread_enter(&s._gate) {
		return {}
	}

	defer any_thread_leave(&s._gate)
	if s._self != s {
		return {}
	}

	return {
		resumes = intrinsics.atomic_load_explicit(&s._stats.resumes, .Relaxed),
		passes = intrinsics.atomic_load_explicit(&s._stats.passes, .Relaxed),
		streams_open = intrinsics.atomic_load_explicit(&s._stats.streams_open, .Relaxed),
		streams_total = intrinsics.atomic_load_explicit(&s._stats.streams_total, .Relaxed),
		bytes_sent = intrinsics.atomic_load_explicit(&s._driver.bytes_sent, .Relaxed),
		writes = intrinsics.atomic_load_explicit(&s._driver.writes, .Relaxed),
	}
}

h2_server_failure :: proc(s: ^H2_Server) -> Error {
	if !h2_server_valid(s) {
		return nil
	}

	if !owner_or_idle(s._driver.task, "h2_server_failure") {
		return nil
	}

	d := &s._driver
	failure := H2_Failure_Detail {
		error     = d.error,
		engine    = d.engine_error,
		peer_code = d.goaway_code,
		budget    = d.budget_failure,
	}

	if d.transport_failed {
		failure.http = .IO_Failed
	}

	if failure.error == nil && failure.budget != .None {
		return failure.budget
	}

	return h2_failure_cause(failure)
}

h2_server_peer_code :: proc(s: ^H2_Server) -> u32 {
	if !h2_server_valid(s) || !owner_or_idle(s._driver.task, "h2_server_peer_code") {
		return 0
	}

	return s._driver.goaway_code
}

h2_tunnel_failure :: proc(t: ^H2_Tunnel) -> Error {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_failure") {
		return nil
	}

	state, error := h2_tunnel_get(t)

	if error != nil || !state.closed {
		return nil
	}

	if state.remote_reset {
		return .Peer_Reset
	}

	if state.reset_sent {
		return .Handle_Closed
	}

	return nil
}

h2_tunnel_peer_code :: proc(t: ^H2_Tunnel) -> u32 {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_peer_code") {
		return 0
	}

	state, error := h2_tunnel_get(t)

	if error != nil || !state.closed || !state.remote_reset {
		return 0
	}

	return state.reset_code
}

h2_request_read :: proc(s: ^H2_Server, id: H2_Stream_Id, buffer: []u8) -> (int, Error) {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return 0, error
	}

	if st.request.closed {
		return 0, h2_server_closed(st)
	}

	if st.tunnel != nil {
		return 0, .Wrong_Phase
	}

	if st.oversized {
		return 0, st.reason
	}

	if st.expects_continue && len(buffer) > 0 {
		if refused := h2_server_continue(s, st); refused != nil {
			return 0, refused
		}
	}

	n := h2_input_read(&s._driver, &st.input, buffer)

	if n > 0 {
		st.deadline = h2_server_stream_deadline(s, st)
		return n, {}
	}

	if len(buffer) == 0 && h2_input_bytes(&s._driver, &st.input) > 0 {
		return 0, {}
	}

	if st.input.end && h2_input_bytes(&s._driver, &st.input) == 0 {
		return 0, .EOF
	}

	return 0, .Pending
}

h2_request_body_min_rate :: proc(s: ^H2_Server, id: H2_Stream_Id, rate: int) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	st.rate_override = rate
	h2_server_ready(st)
	return {}
}

h2_response_min_rate :: proc(s: ^H2_Server, id: H2_Stream_Id, rate: int) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	st.response_rate = rate
	return {}
}

h2_response_deadline :: proc(s: ^H2_Server, id: H2_Stream_Id, deadline: Deadline) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	if st.tunnel != nil {
		return .Wrong_Phase
	}

	st.deadline_set, st.deadline_fixed = true, deadline
	st.deadline = h2_server_stream_deadline(s, st)
	h2_server_ready(st)
	return {}
}

h2_request_defer :: proc(s: ^H2_Server, id: H2_Stream_Id) -> (Deferred_Producer, Error) {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return {}, error
	}

	if st.request.closed {
		return {}, h2_server_closed(st)
	}

	if !st.deferred_begun {
		if begun := deferred_begin(&st.deferred, s._driver.runtime, s._driver.task); begun != nil {
			return {}, begun
		}

		st.deferred_begun = true
		s._deferred += 1
	}

	return deferred_producer(&st.deferred)
}

h2_respond :: proc(s: ^H2_Server, id: H2_Stream_Id, x: ^Exchange_Body) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	if x == nil {
		return General_Error.Invalid_Config
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	if st.oversized {
		return st.reason
	}

	if st.exchange != nil || st.tunnel != nil || st.answered || st.final_sent {
		return .Wrong_Phase
	}

	if !exchange_bindable(x) {
		return .Wrong_Phase
	}

	mark := budget.arena_mark(&st.arena)
	store, refused := exchange_store_make(x, &st.arena, st)

	if refused != nil {
		return .Capacity
	}

	if head, have := exchange_head(x); have {
		if !h2_server_send_head(s, st, head) {
			if checked := h2_response_head_check(&s._driver, head, st.request.method);
			   checked != nil {
				exchange_store_undo(store, &st.arena, mark)
				return checked
			}
		}
	}

	h2_server_answer(s, st, x, store)

	return {}
}

h2_server_send_head :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
	head: http.Response_Head,
	end := false,
) -> bool {
	d := &s._driver

	if !d.engine_ready || st.head_sent || st.answered {
		return false
	}

	lists: H2_Head = ---
	defer h2_head_destroy(&lists)
	fields, built := h2_driver_response_fields(
		d,
		&lists,
		head.status,
		head.headers,
		head.content_length,
		true,
		st.request.method,
		h2_driver_date(d),
	)

	if !built || http2.connection_send_headers(&d.engine, st.handle, fields, end) != nil {
		return false
	}

	st.head_sent, st.answered, st.final_sent = true, true, end
	return true
}

h2_respond_bytes :: proc(
	s: ^H2_Server,
	id: H2_Stream_Id,
	status: HTTP_Status,
	body: []u8,
	headers: []http.Header,
) -> Error {
	st, found := h2_server_stream(s, id)

	if found != nil {
		return found
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	if st.oversized {
		return st.reason
	}

	if st.exchange != nil || st.tunnel != nil || st.answered || st.final_sent {
		return .Wrong_Phase
	}

	if int(status) < 200 {
		return General_Error.Invalid_Config
	}

	head := http.Response_Head {
		status         = status,
		headers        = headers,
		content_length = i64(len(body)),
	}

	upgrade := status == .Upgrade_Required

	if invalid := http.response_head_validate(head, upgrade = upgrade); invalid != nil {
		return server_exchange_error(http_cause(invalid))
	}

	mark := budget.arena_mark(&st.arena)
	pieces: budget.Arena_Pieces

	if len(body) > 0 && http.response_body_allowed(status, st.request.method) {
		refused: budget.Error
		pieces, refused = budget.arena_store(&st.arena, body)

		if refused != nil {
			return .Capacity
		}
	}

	end := pieces.piece == nil && len(st.response_trailers) == 0

	if !h2_server_send_head(s, st, head, end) {
		if error := h2_server_keep_head(s, st, head); error != nil {
			budget.arena_rewind(&st.arena, mark)
			return error
		}
	}

	st.pieces = pieces

	if s._handling {
		st.deadline_pending = true
	} else {
		st.deadline = h2_server_stream_deadline(s, st)
	}

	h2_server_ready(st)
	return {}
}

h2_server_keep_head :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
	head: http.Response_Head,
) -> Error {
	if error := h2_response_head_check(&s._driver, head, st.request.method); error != nil {
		return error
	}

	allocator := budget.arena_allocator(&st.arena)
	kept, failed := new_clone(head, allocator)

	if failed != nil {
		return .Capacity
	}

	headers, _, cloned := h2_headers_clone(head.headers, allocator)

	if !cloned {
		return .Capacity
	}

	kept.headers = headers
	st.head, st.answered = kept, true
	return {}
}

h2_server_answer :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
	x: ^Exchange_Body,
	store: ^Exchange_Store,
) {
	assert(st.exchange == nil && x != nil)
	assert(st.store == nil && store.owner == st)
	st.exchange, st.store = x, store
	st.sent = 0

	if s._handling {
		st.deadline_pending = true
	} else {
		st.deadline = h2_server_stream_deadline(s, st)
	}

	h2_server_ready(st)
	exchange_notify_set(x, h2_server_exchange_moved, st)
	exchange_bind(x, store)
}

h2_server_unanswered :: proc(st: ^H2_Server_Stream) -> bool {
	return st.exchange == nil && !st.answered && !st.head_sent
}

h2_server_unanswer :: proc(st: ^H2_Server_Stream) {
	st.head, st.pieces = nil, {}

	if x := st.exchange; x != nil {
		exchange_notify_set(x, nil, nil)
		exchange_unbind(x)
		st.exchange = nil
	}

	exchange_store_end(st.store)
}

h2_server_exchange_moved :: proc(user: rawptr) {
	st := cast(^H2_Server_Stream)user
	assert(st.exchange != nil)
	h2_server_ready(st)

	if exchange_store_starved(st.store) {
		st.server._starved = true
	}
}

h2_response_head_check :: proc(d: ^H2_Driver, head: http.Response_Head, method: string) -> Error {
	lists: H2_Head = ---
	defer h2_head_destroy(&lists)
	fields, fits := h2_driver_response_fields(
		d,
		&lists,
		head.status,
		head.headers,
		head.content_length,
		true,
		method,
		H2_DATE_SHAPE,
	)

	if !fits {
		return .Capacity
	}

	limits := http2.Header_Options {
		max_fields     = d.limits.header_fields,
		max_list_bytes = d.limits.header_list_bytes,
	}

	_, measured := http2.headers_preflight(fields, .Response, limits)

	if measured == http2.HTTP2_Error.Header_Section_Oversized {
		return .Capacity
	}

	if measured != nil {
		return h2_engine_error(measured)
	}

	return {}
}

h2_respond_trailers :: proc(s: ^H2_Server, id: H2_Stream_Id, trailers: []http.Header) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	for field in trailers {
		if http.trailer_field_forbidden(field.name) {
			return http.HTTP_Error.Reserved_Header
		}
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	if st.final_sent || st.tunnel != nil {
		return .Wrong_Phase
	}

	rejected := budget_rejections(st.request.allocator)
	copied, storage, ok := h2_headers_clone(trailers, st.request.allocator)

	if !ok {
		refused, refusal := allocation_failure_budget(
			st.request.allocator,
			.Out_Of_Memory,
			rejected,
		)

		if refusal != .None {
			s._driver.budget_failure = refusal
		}

		return refused
	}

	h2_headers_free(&st.response_trailers, &st.response_trailer_storage, st.request.allocator)
	st.response_trailers, st.response_trailer_storage = copied, storage
	h2_server_ready(st)

	return {}
}

h2_tunnel_accept :: proc(
	s: ^H2_Server,
	id: H2_Stream_Id,
	status: HTTP_Status,
	headers: []http.Header,
	out: ^H2_Tunnel,
) -> Error {
	st, error := h2_server_stream(s, id)

	if error != nil {
		return error
	}

	if out == nil || int(status) < 200 || int(status) > 299 {
		return General_Error.Invalid_Config
	}

	if st.request.closed {
		return h2_server_closed(st)
	}

	if st.request.protocol == "" || st.tunnel != nil || !h2_server_unanswered(st) {
		return .Wrong_Phase
	}

	d := &s._driver
	lists: H2_Head = ---
	defer h2_head_destroy(&lists)
	fields, ok := h2_driver_response_fields(
		d,
		&lists,
		status,
		headers,
		-1,
		false,
		date = h2_driver_date(d),
	)

	if !ok {
		return .Capacity
	}

	sent := http2.connection_send_headers(&d.engine, st.handle, fields, false)

	if sent == http2.HTTP2_Error.Limit_Exceeded {
		h2_server_refused(st)
		return .Pending
	}

	if sent != nil {
		return h2_engine_error(sent)
	}

	state, created := h2_tunnel_create(d, st.handle, st)

	if !created {
		_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
		h2_server_close(s, st, true)
		return mem.Allocator_Error.Out_Of_Memory
	}

	state.input = st.input
	st.input = {}
	st.tunnel = state
	st.deadline, st.rate_check = {}, {}
	h2_server_due_remove(s, st)
	if st.rate_begun {
		st.rate_begun = false
		s._rated -= 1
		assert(s._rated >= 0)
	}

	out^ = state.view

	return {}
}

h2_tunnel_read :: proc(t: ^H2_Tunnel, buffer: []u8) -> (int, Error) {
	state, error := h2_tunnel_get(t)

	if error != nil {
		return 0, error
	}

	if state.remote_reset {
		return 0, .Peer_Reset
	}

	if state.head_pending {
		return 0, .Pending
	}

	n := h2_input_read(state.driver, &state.input, buffer)

	if n > 0 {
		state.readiness = h2_tunnel_readiness(state)
		return n, {}
	}

	if state.reset_sent { return 0, .Handle_Closed }

	if (state.closed && h2_input_bytes(state.driver, &state.input) == 0 && !state.input.end) {
		return 0, .Handle_Closed
	}

	if len(buffer) == 0 && h2_input_bytes(state.driver, &state.input) > 0 {
		return 0, {}
	}

	if state.input.end && h2_input_bytes(state.driver, &state.input) == 0 {
		return 0, .EOF
	}

	return 0, .Pending
}

h2_tunnel_write :: proc(t: ^H2_Tunnel, data: []u8) -> (int, Error) {
	state, error := h2_tunnel_get(t)

	if error != nil {
		return 0, error
	}

	if state.remote_reset {
		return 0, .Peer_Reset
	}

	if state.fin_sent {
		return 0, .Wrong_Phase
	}

	if state.closed || state.reset_sent {
		return 0, .Handle_Closed
	}

	if state.head_pending {
		return 0, .Pending
	}

	if len(data) == 0 {
		return 0, {}
	}

	d := state.driver
	state.write_need = len(data)
	room := h2_tunnel_room(state, true)

	if room == 0 {
		return 0, .Pending
	}

	amount := min(len(data), room)
	chunk, copied := owned.copy_bounded(data[:amount], amount, h2_driver_data_allocator(d))

	if copied != nil {
		cause, _ := copied.(mem.Allocator_Error)

		return 0, cause if cause != nil else mem.Allocator_Error.Out_Of_Memory
	}

	sent := http2.connection_send_data(&d.engine, state.handle, &chunk, false)

	if sent != nil {
		owned.destroy(&chunk)
		if sent == http2.HTTP2_Error.Limit_Exceeded {
			state.dirty = true
			return 0, .Pending
		}

		return 0, h2_engine_error(sent)
	}

	state.write_need = 0

	if d.hooks.pool_took != nil {
		d.hooks.pool_took(d.hooks.owner, state)
	}

	state.readiness = h2_tunnel_readiness(state)

	return amount, {}
}

h2_tunnel_finish :: proc(t: ^H2_Tunnel) -> Error {
	state, error := h2_tunnel_get(t)

	if error != nil {
		return error
	}

	if state.fin_sent {
		return {}
	}

	if state.remote_reset {
		return .Peer_Reset
	}

	if state.closed || state.reset_sent {
		return .Handle_Closed
	}

	if state.head_pending {
		return .Pending
	}

	d := state.driver
	empty: owned.Chunk
	empty, _ = owned.copy_bounded(nil, 0, h2_driver_data_allocator(d))
	sent := http2.connection_send_data(&d.engine, state.handle, &empty, true)

	if sent != nil {
		owned.destroy(&empty)
		if sent == http2.HTTP2_Error.Limit_Exceeded {
			state.dirty = true
			return .Pending
		}

		return h2_engine_error(sent)
	}

	state.fin_sent = true

	return {}
}

h2_tunnel_reset :: proc(t: ^H2_Tunnel, code: u32) {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_reset") {
		return
	}

	state, error := h2_tunnel_get(t)

	if error != nil || state.closed {
		return
	}

	d := state.driver
	_ = http2.connection_reset(&d.engine, state.handle, http2.Error_Code(code))
	state.reset_sent, state.closed = true, true
	h2_input_discard(d, &state.input)
}

h2_tunnel_readable :: proc(t: ^H2_Tunnel) -> (bytes: int, remote_fin: bool) {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_readable") {
		return 0, false
	}

	state, error := h2_tunnel_get(t)

	if error != nil {
		return 0, false
	}

	return h2_input_bytes(state.driver, &state.input), state.input.end
}

h2_tunnel_writable :: proc(t: ^H2_Tunnel) -> int {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_writable") {
		return 0
	}

	state, error := h2_tunnel_get(t)

	if error != nil {
		return 0
	}

	return h2_tunnel_room(state)
}

h2_tunnel_attach :: proc(t: ^H2_Tunnel, step: H2_Tunnel_Step, user: rawptr) {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_attach") {
		return
	}

	state, error := h2_tunnel_get(t)

	if error != nil {
		return
	}

	state.step, state.step_user = step, user
	state.dirty = true
	if step == nil {
		state.wake_at = {}
	}
}

h2_tunnel_wake_at :: proc(t: ^H2_Tunnel, deadline: Deadline) {
	if !h2_tunnel_owner_or_idle(t, "h2_tunnel_wake_at") {
		return
	}

	state, error := h2_tunnel_get(t)

	if error != nil {
		return
	}

	h2_tunnel_wake_set(state, deadline)
}

H2_PASSES :: 8
H2_STEPS :: 8
H2_OUTPUT_STEPS :: 3
H2_HANDLER_YIELDS :: 4
H2_SPARE_BLOCKS :: 4
H2_HELD_RESUMES :: 16
H2_BATCH_REQUESTS :: 32
H2_REFILL_TOKENS :: 50
H2_LIFECYCLE_WORK :: 32
H2_REAP_ROUNDS :: 8

H2_Event_Outcome :: enum {
	Release,
	Taken,
}

H2_Driver_Hooks :: struct {
	owner:   rawptr,
	event:   proc(owner: rawptr, event: ^http2.Event_Payload) -> H2_Event_Outcome,
	tunnel:  proc(owner: rawptr, state: ^H2_Tunnel_State),
	streams: proc(owner: rawptr) -> bool,
	rated:   proc(owner: rawptr) -> bool,
	busy:    proc(owner: rawptr) -> bool,
	pool_admit:   proc(owner: rawptr, state: ^H2_Tunnel_State, room, wants, blocked: bool) -> bool,
	pool_took:    proc(owner: rawptr, state: ^H2_Tunnel_State),
	unstored:     proc(
		owner: rawptr,
		stream: http2.Stream_Handle,
		error: Error,
	) -> http2.Error_Code,
	refuses:      proc(owner: rawptr) -> bool,
	pressed:      proc(owner: rawptr) -> bool,
}

H2_Driver_Config :: struct {
	role:                                     http2.Role,
	limits:                                   H2_Limits,
	options:                                  http2.Engine_Options,
	scope:                                    budget.Scope,
	scope_limits:                             budget.Limits,
	ingress_bytes:                            int,
	idle_timeout, settings_timeout:           time.Duration,
	close_timeout:                            time.Duration,
	write_timeout:                            time.Duration,
	output_rate:                              int,
	output_grace:                             time.Duration,
	tunnels:                                  int,
	buffers:                                  ^budget.Block_Pool,
	allocator:                                mem.Allocator,
	data_allocator:                           mem.Allocator,
}

H2_Driver :: struct {
	engine:                                     http2.Connection,
	role:                                       http2.Role,
	stream:                                     ^Stream,
	runtime:                                    ^Runtime,
	task:                                       ^Task,
	allocator:                                  mem.Allocator,
	data_allocator:                             mem.Allocator,
	limits:                                     H2_Limits,
	hooks:                                      H2_Driver_Hooks,
	signal:                                     Signal,
	ingress:                                    []u8,
	ingress_len:                                int,
	ingress_lazy:                               bool,
	ingress_waits:                              bool,
	ingress_kept:                               bool,
	buffers:                                    ^budget.Block_Pool,
	buffer:                                     []u8,
	buffer_waiter:                              budget.Block_Waiter,
	buffer_waits:                               bool,
	scratch_out, section_out:                   bool,
	scratch_written:                            int,
	ingress_lease:                              budget.Lease,
	ingress_bytes:                              int,
	ingress_seen:                               int,
	tunnels:                                    []^H2_Tunnel_State,
	tunnels_high:                               int,
	tunnels_max:                                int,
	tunnels_stepping:                           int,
	tunnels_released:                           ^H2_Tunnel_State,
	reap:                                       []u32,
	reap_count:                                 int,
	reap_max:                                   int,
	idle_timeout, settings_timeout:             time.Duration,
	close_timeout:                              time.Duration,
	write_timeout:                              time.Duration,
	refill_at:                                  Deadline,
	idle_deadline, settings_deadline:           Deadline,
	frame_deadline:                             Deadline,
	frames_seen:                                u64,
	close_deadline:                             Deadline,
	write_deadline:                             Deadline,
	stall:                                      http.Rate_Account,
	confirmed:                                  int,
	output_rate:                                i64,
	output_grace:                               time.Duration,
	output:                                     http.Rate_Account,
	output_blocked, delivered:                  bool,
	output_charged:                             bool,
	output_check:                               Deadline,
	engine_ready, failed, peer_gone, shutdown:  bool,
	transport_failed, closing, aborted:         bool,
	stream_closed:                              bool,
	error:                                      Error,
	engine_error:                               http2.Error,
	budget_failure:                             budget.Scope_Error,
	goaway_code:                                u32,
	stream_settled:                             bool,
	yield:                                      bool,
	engine_more:                                bool,
	fed_yield:                                  bool,
	request_waits, wait_over:                   bool,
	wait_until:                                 Deadline,
	held_resumes:                               int,
	scope:                                      budget.Scope,
	scope_owned:                                bool,
	fed:                                        bool,
	write_failed:                               bool,
	peer_goaway:                                bool,
	bytes_sent, writes:                         u64,
	clock:                                      Deadline,
	clock_last:                                 Deadline,
	passing:                                    bool,
	date:                                       HTTP_Date_Cache,
	date_until:                                 Deadline,
}

H2_Input :: struct {
	handle: http2.Stream_Handle,
	end:    bool,
}

H2_Tunnel_Readiness :: struct {
	bytes:                   int,
	end, writable, closed:   bool,
}

H2_Tunnel_State :: struct {
	view:                                       H2_Tunnel,
	driver:                                     ^H2_Driver,
	handle:                                     http2.Stream_Handle,
	owner:                                      rawptr,
	input:                                      H2_Input,
	step:                                       H2_Tunnel_Step,
	step_user:                                  rawptr,
	head_pending:                               bool,
	refused:                                    bool,
	remote_reset, fin_sent, reset_sent, closed: bool,
	reset_code:                                 u32,
	dirty:                                      bool,
	readiness:                                  H2_Tunnel_Readiness,
	wake_at:                                    Deadline,
	write_need:                                 int,
	released:                                   bool,
	released_next:                              ^H2_Tunnel_State,
}

h2_driver_init :: proc(
	d: ^H2_Driver,
	task: ^Task,
	stream: ^Stream,
	config: H2_Driver_Config,
	hooks: H2_Driver_Hooks,
) -> Error {
	allocator := config.allocator
	d^ = {
		role             = config.role,
		stream           = stream,
		runtime          = task.runtime,
		task             = task,
		allocator        = allocator,
		data_allocator   = config.data_allocator,
		limits           = config.limits,
		hooks            = hooks,
		idle_timeout     = config.idle_timeout,
		settings_timeout = config.settings_timeout,
		close_timeout    = config.close_timeout,
		write_timeout    = config.write_timeout,
		output_rate      = i64(max(config.output_rate, 0)),
		output_grace     = config.output_grace,
	}

	http.rate_begin(&d.output, d.output_rate, d.output_grace)
	d.scope = config.scope
	if budget.managed(config.scope) && config.scope_limits != {} {
		child, refused := budget.create_child(config.scope, config.scope_limits)

		if refused != .None {
			d^ = {}
			return budget_failure(refused)
		}

		d.scope, d.scope_owned = child, true
	}

	failed := false
	allocation: mem.Allocator_Error
	d.ingress_bytes = config.ingress_bytes
	d.ingress_lazy =
		stream._tls != nil &&
		tls_record_source(stream._tls.records) != nil &&
		config.ingress_bytes <= TLS_RECORD_BYTES
	if d.ingress_lazy && budget_charging_allocator(allocator) {
		scope, _ := budget.allocator_scope(allocator)
		refused: budget.Scope_Error
		cost := budget.Cost {
			bytes = u64(config.ingress_bytes),
		}

		d.ingress_lease, refused = budget.reserve(scope, cost)
		failed = failed || refused != .None
	}

	if !d.ingress_lazy {
		d.ingress, allocation = make([]u8, config.ingress_bytes, allocator)
		failed = failed || allocation != nil
	}

	d.tunnels_max = config.tunnels
	d.reap_max = max(2, 2 * config.limits.streams)
	d.reap, allocation = make([]u32, min(H2_REAP_INITIAL, d.reap_max), allocator)
	failed = failed || allocation != nil
	if failed {
		h2_driver_free(d)
		return mem.Allocator_Error.Out_Of_Memory
	}

	capacity := config.options.max_stream_capacity.? or_else max(2, 2 * config.limits.streams)
	engine := http2.Config {
		role                    = config.role,
		limits                  = config.limits,
		initial_stream_capacity = min(H2_STREAMS_INITIAL, capacity),
		scope                   = d.scope,
	}

	options := config.options
	d.buffers = config.buffers

	if d.buffers != nil {
		assert(d.buffers.block_bytes >= h2_buffer_bytes(config.limits))
		options.scratch = {
			take = h2_driver_scratch_take,
			give = h2_driver_scratch_give,
			user = d,
		}

		options.sections = {
			take = h2_driver_section_take,
			give = h2_driver_section_give,
			user = d,
		}

		d.buffer_waiter = { wake = h2_driver_buffer_wake, user = d }
	}

	if error := http2.connection_init(&d.engine, engine, options, allocator); error != nil {
		h2_driver_free(d)
		return h2_engine_error(error)
	}

	sunk := http2.connection_sink(&d.engine, h2_driver_sink, d)
	assert(sunk == nil)
	d.engine_ready = true
	signal_error: Error
	d.signal, signal_error = signal_create(d.runtime, task)
	if signal_error != nil {
		_ = http2.connection_destroy(&d.engine)
		h2_driver_free(d)
		return signal_error
	}

	now := h2_driver_after(d, 0)
	d.refill_at = now
	d.idle_deadline = h2_driver_idle(d)
	d.settings_deadline = h2_driver_after(d, d.settings_timeout)

	return {}
}

h2_driver_destroy :: proc(d: ^H2_Driver) {
	for &state in d.tunnels {
		if state != nil {
			h2_tunnel_release(d, state)
		}
	}

	if d.engine_ready {
		if view, borrowed := http2.connection_output_front(&d.engine); borrowed {
			_ = http2.connection_output_advance(&d.engine, view.token, 0)
		}

		_ = http2.connection_destroy(&d.engine)
		d.engine_ready = false
	}

	if d.signal != {} {
		signal_detach(d.signal)
		signal_release(&d.signal)
	}

	h2_driver_free(d)
}

h2_driver_free :: proc(d: ^H2_Driver) {
	allocator := d.allocator

	if d.ingress_lazy {
		h2_driver_ingress_give(d)
		budget.release(&d.ingress_lease)
	} else {
		delete(d.ingress, allocator)
	}

	h2_driver_buffer_end(d)
	delete(d.tunnels, allocator)
	delete(d.reap, allocator)
	d.ingress, d.tunnels, d.reap = nil, nil, nil
	if d.scope_owned {
		budget.release_scope(&d.scope)
		d.scope_owned = false
	}

	d.scope = {}
}

h2_limits_send_pool_valid :: proc(limits: H2_Limits) -> bool {
	return limits.retained_body_bytes >= limits.frame_payload_bytes
}

h2_scope_streams :: proc(
	scope: Budget_Scope,
	limits: Budget_Limits,
) -> (streams: u64, managed: bool, ok: bool) {
	if !budget.managed(scope) {
		return 0, false, true
	}

	if limits != {} {
		return limits.streams, true, true
	}

	view, error := budget.snapshot(scope)

	if error != .None {
		return 0, true, false
	}

	return view.limits.streams, true, true
}

h2_driver_fatal :: proc(error: http2.Error) -> bool {
	switch cause in error {
	case http2.HTTP2_Error:
		switch cause {
		case .None, .Limit_Exceeded, .Closed, .Header_Section_Oversized, .Buffer_Unavailable:
			return false
		case .Invalid_Config, .Invalid_State, .Invalid_Input, .Destination_Undersized,
			.Overlapping_Buffers:
			return true
		}
	case http2.Error_Code:
		return true
	case mem.Allocator_Error, budget.Scope_Error:
		return false
	}

	return false
}

h2_engine_error :: proc(error: http2.Error) -> Error {
	switch cause in error {
	case http2.HTTP2_Error:
		switch cause {
		case .None:
			return {}
		case .Closed:
			return .Handle_Closed
		case .Limit_Exceeded, .Header_Section_Oversized, .Buffer_Unavailable:
			return .Capacity
		case .Invalid_Config, .Invalid_Input:
			return General_Error.Invalid_Config
		case .Invalid_State:
			return .Wrong_Phase
		case .Destination_Undersized, .Overlapping_Buffers:
			return internal_fault()
		}
	case http2.Error_Code:
		return protocol_failed()
	case mem.Allocator_Error:
		return cause
	case budget.Scope_Error:
		return .Capacity
	}

	return {}
}

h2_terminal_error :: proc(error: http2.Error) -> Error {
	if mapped := h2_engine_error(error); mapped != nil && mapped != .Handle_Closed {
		return mapped
	}

	return protocol_failed()
}

h2_driver_record :: proc(d: ^H2_Driver, error: Error) {
	if d.error == nil {
		d.error = error
	}
}

h2_driver_lost :: proc(d: ^H2_Driver, error: Error) {
	d.peer_gone, d.transport_failed = true, true
	h2_driver_record(d, error)
}

h2_driver_now :: proc(d: ^H2_Driver) -> Deadline {
	if !d.passing {
		return deadline_after(d.runtime, 0)
	}

	if d.clock == {} {
		d.clock = deadline_after(d.runtime, 0)
		d.clock_last = d.clock
	}

	return d.clock
}

h2_driver_forget_clock :: proc(d: ^H2_Driver) {
	if d.passing {
		d.clock = {}
		rt.worker_clock_forget()
	}
}

h2_driver_after :: proc(d: ^H2_Driver, duration: time.Duration) -> Deadline {
	now := h2_driver_now(d)

	if duration <= 0 {
		return now
	}

	return { at = now.at + min(i64(duration), max(i64) - now.at), epoch = now.epoch }
}

h2_driver_expired :: proc(d: ^H2_Driver, deadline: Deadline) -> bool {
	if deadline == {} {
		return false
	}

	if d.runtime == nil || deadline.epoch != d.runtime.epoch {
		return true
	}

	return h2_driver_now(d).at >= deadline.at
}

h2_driver_date :: proc(d: ^H2_Driver) -> string {
	now := d.clock_last if d.passing && d.clock == {} && d.clock_last != {} else h2_driver_now(d)

	if d.date_until.epoch != now.epoch || now.at >= d.date_until.at {
		wall := server_date_clock()
		http.date_format(d.date.text[:], wall)
		d.date.second = time.to_unix_seconds(wall)
		into := wall._nsec %% i64(time.Second)
		d.date_until = { at = now.at + (i64(time.Second) - into), epoch = now.epoch }
	}

	assert(d.date.text[len(d.date.text) - 1] == 'T')
	return string(d.date.text[:])
}

H2_DATE_SHAPE :: "Thu, 01 Jan 1970 00:00:00 GMT"
#assert(len(H2_DATE_SHAPE) == http.DATE_LENGTH)

h2_driver_remember :: proc(d: ^H2_Driver, handle: http2.Stream_Handle) -> bool {
	if handle.stream_id == 0 {
		return false
	}

	for id in d.reap[:d.reap_count] {
		if id == handle.stream_id {
			return true
		}
	}

	if d.reap_count == len(d.reap) && len(d.reap) < d.reap_max {
		rejected := budget_rejections(d.allocator)

		if !h2_grow(&d.reap, min(max(H2_REAP_INITIAL, 2 * len(d.reap)), d.reap_max), d.allocator) {
			failure, refusal := allocation_failure_budget(d.allocator, .Out_Of_Memory, rejected)

			if refusal != .None && d.budget_failure == .None {
				d.budget_failure = refusal
			}

			d.failed = true
			h2_driver_record(d, failure)
			return false
		}
	}

	if d.reap_count < len(d.reap) {
		d.reap[d.reap_count] = handle.stream_id
		d.reap_count += 1
		return true
	}

	return false
}

h2_driver_reap :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready || d.failed {
		return false
	}

	progress := false

	for _ in 0 ..< H2_REAP_ROUNDS {
		kept := 0
		released := false

		for id in d.reap[:d.reap_count] {
			handle, open := http2.connection_stream_find(&d.engine, id)

			if open && http2.connection_reap(&d.engine, handle) == .Invalid_State {
				d.reap[kept] = id
				kept += 1
				continue
			}

			released = true
		}

		d.reap_count = kept
		if !released {
			break
		}

		progress = true
	}

	return progress
}

h2_driver_output_pending :: proc(d: ^H2_Driver) -> bool {
	status, ok := http2.connection_output_status(&d.engine)

	return ok && (status.count > 0 || status.borrowed)
}

h2_driver_output_held :: proc(d: ^H2_Driver) -> bool {
	return d.fed_yield && d.ingress_len > 0 && d.held_resumes < H2_HELD_RESUMES
}

h2_driver_write_due :: proc(d: ^H2_Driver, progress, ends: bool) -> bool {
	return(
		!progress ||
		ends && !h2_driver_output_held(d) ||
		h2_driver_output_full(d) ||
		h2_driver_output_control(d) \
	)
}

h2_driver_output_control :: proc(d: ^H2_Driver) -> bool {
	status, ok := http2.connection_output_status(&d.engine)

	return ok && status.control > 0
}

h2_driver_refuses :: proc(d: ^H2_Driver) -> bool {
	return http2.connection_frame_refused(&d.engine)
}

h2_driver_output_full :: proc(d: ^H2_Driver) -> bool {
	status, _ := http2.connection_output_status(&d.engine)

	return status.count >= min(status.limit, http2.OUTPUT_GATHER_PARTS / 2)
}

h2_driver_shutdown :: proc(d: ^H2_Driver, barrier := false) {
	if !d.engine_ready || d.shutdown || d.failed {
		return
	}

	error := http2.connection_shutdown_begin(&d.engine, barrier = barrier)

	if error == nil || error == http2.HTTP2_Error.Closed {
		d.shutdown = true
	}
}

h2_driver_ingress_take :: proc(d: ^H2_Driver) -> bool {
	if d.ingress != nil {
		return true
	}

	assert(!d.ingress_kept)

	buffer := tls_record_take_uncharged(d.stream._tls.records, TLS_RECORD_BYTES)

	if buffer == nil {
		return false
	}

	if d.ingress_waits {
		d.ingress_waits = false
		d.stream._tls.direct_dry = false
	}

	d.ingress, d.ingress_seen = buffer[:d.ingress_bytes], 0
	return true
}

h2_driver_data_allocator :: proc(d: ^H2_Driver) -> mem.Allocator {
	if d.data_allocator.procedure != nil {
		return d.data_allocator
	}

	return d.allocator
}

h2_driver_scratch_take :: proc(user: rawptr) -> []u8 {
	d := cast(^H2_Driver)user

	if d.buffer == nil || d.scratch_out {
		return nil
	}

	d.scratch_out = true
	return d.buffer[:h2_buffer_scratch_bytes(d.limits)]
}

h2_driver_scratch_give :: proc(user: rawptr, scratch: []u8, written: int) {
	d := cast(^H2_Driver)user
	assert(d.scratch_out && raw_data(scratch) == raw_data(d.buffer))
	d.scratch_written = max(d.scratch_written, written)
	d.scratch_out = false
}

h2_driver_section_take :: proc(user: rawptr) -> []u8 {
	d := cast(^H2_Driver)user

	if d.buffer == nil || d.section_out {
		return nil
	}

	d.section_out = true
	return d.buffer[h2_buffer_scratch_bytes(d.limits):]
}

h2_driver_section_give :: proc(user: rawptr, section: []u8, written: int) {
	d := cast(^H2_Driver)user
	assert(d.section_out)
	crypto.zero_explicit(raw_data(section), written)
	d.section_out = false
}

h2_driver_buffer_wake :: proc(user: rawptr) -> bool {
	d := cast(^H2_Driver)user

	return wake(d.runtime, d.task)
}

h2_driver_buffer_ready :: proc(d: ^H2_Driver) -> bool {
	if d.buffers == nil || d.buffer != nil {
		return true
	}

	for _ in 0 ..< 2 {
		if block, error := budget.block_take(d.buffers); error == nil {
			d.buffer = block[:d.buffers.block_bytes]
			d.buffer_waits = false
			budget.block_pool_wait_end(d.buffers, &d.buffer_waiter)
			return true
		}

		if budget.block_pool_wait(d.buffers, &d.buffer_waiter, 1) {
			d.buffer_waits = true
			return false
		}
	}

	d.buffer_waits = true
	return false
}

h2_driver_buffer_settle :: proc(d: ^H2_Driver) {
	waits := d.request_waits && d.wait_until != {}

	if d.buffer == nil || d.scratch_out || d.section_out || d.ingress_len > 0 && !waits {
		return
	}

	h2_driver_buffer_give(d)
}

h2_driver_buffer_give :: proc(d: ^H2_Driver) {
	block := raw_data(d.buffer)
	crypto.zero_explicit(block, d.scratch_written)
	d.buffer, d.scratch_written = nil, 0
	budget.block_give(d.buffers, block)
}

h2_driver_buffer_end :: proc(d: ^H2_Driver) {
	if d.buffers == nil {
		return
	}

	budget.block_pool_wait_end(d.buffers, &d.buffer_waiter)
	assert(!d.scratch_out && !d.section_out)

	if d.buffer != nil {
		h2_driver_buffer_give(d)
	}
}

h2_buffer_scratch_bytes :: proc(limits: H2_Limits) -> int {
	return (limits.frame_payload_bytes + BUDGET_BLOCK_ALIGNMENT - 1) &~ (BUDGET_BLOCK_ALIGNMENT - 1)
}

h2_buffer_bytes :: proc(limits: H2_Limits) -> int {
	section := hpack.Limits {
		decoded_field_bytes = u32(limits.header_list_bytes),
		fields              = u32(limits.header_fields),
	}

	bytes := h2_buffer_scratch_bytes(limits) + hpack.section_borrowed_bytes(section)

	return (bytes + BUDGET_BLOCK_ALIGNMENT - 1) &~ (BUDGET_BLOCK_ALIGNMENT - 1)
}

h2_server_buffer_bytes :: proc(config: H2_Server_Config) -> int {
	_, limits, _ := h2_server_config_resolve(config)

	return h2_buffer_bytes(limits)
}

h2_server_heap_bytes :: proc(config: H2_Server_Config, tls: bool) -> int {
	_, limits, valid := h2_server_config_resolve(config)

	if !valid {
		return 0
	}

	slots := max(2, 2 * limits.streams)
	engine := h2_engine_heap_bytes(limits, slots)
	driver := h2_heap_block(min(H2_REAP_INITIAL, slots) * size_of(u32))
	server := 3 * h2_heap_block(min(H2_REQUESTS_INITIAL, slots) * size_of(^H2_Server_Stream))
	ingress := 0

	if !tls {
		ingress = h2_heap_block(max(config.ingress_bytes, H2_DEFAULT_INGRESS))
	}

	bytes := engine + driver + server + ingress + H2_HEAP_HEADROOM

	return (bytes + BUDGET_BLOCK_ALIGNMENT - 1) &~ (BUDGET_BLOCK_ALIGNMENT - 1)
}

H2_HEAP_HEADROOM :: 2 * mem.Kilobyte

h2_heap_block :: proc(bytes: int) -> int {
	return budget.SLOT_HEAP_HEADER + budget.slot_heap_round(max(bytes, 1))
}

h2_engine_heap_bytes :: proc(limits: H2_Limits, slots: int) -> int {
	region, allocation := mem.alloc_bytes(
		H2_ENGINE_PROBE_BYTES,
		BUDGET_BLOCK_ALIGNMENT,
		context.allocator,
	)

	if allocation != nil {
		return 0
	}

	defer {
		sanitizer.address_unpoison(region)
		mem.free_bytes(region, context.allocator)
	}

	heap: budget.Slot_Heap
	budget.slot_heap_init(&heap, region)
	pairs: budget.Block_Pool
	source := http2.Buffer_Source {
		take = proc(user: rawptr) -> []u8 { return nil },
		give = proc(user: rawptr, buffer: []u8, written: int) {},
	}

	options := http2.Engine_Options {
		lifetime_pairs      = &pairs,
		scratch             = source,
		sections            = source,
		max_stream_capacity = slots,
		control_frame_bytes = 256,
		header_sections     = 1,
		enable_push         = false,
		promise_policy      = .Decline,
		reserve_tables      = true,
	}

	config := http2.Config {
		role                    = .Server,
		limits                  = limits,
		initial_stream_capacity = min(H2_STREAMS_INITIAL, slots),
	}

	engine: http2.Connection

	if http2.connection_init(&engine, config, options, budget.slot_heap_allocator(&heap)) != nil {
		return 0
	}

	_ = http2.connection_destroy(&engine)
	return heap.peak
}

H2_ENGINE_PROBE_BYTES :: 1 * mem.Megabyte

h2_driver_ingress_give :: proc(d: ^H2_Driver) {
	if d.ingress == nil {
		return
	}

	buffer, kept := d.ingress, d.ingress_kept
	crypto.zero_explicit(raw_data(buffer), max(d.ingress_seen, d.ingress_len))
	d.ingress, d.ingress_len, d.ingress_seen, d.ingress_kept = nil, 0, 0, false

	if kept {
		delete(buffer, d.allocator)
		return
	}

	tls_record_give_uncharged(d.stream._tls.records, raw_data(buffer), TLS_RECORD_BYTES)
}

h2_driver_ingress_keep :: proc(d: ^H2_Driver) -> bool {
	assert(d.ingress_len > 0, "there is no input to keep")

	if !d.ingress_lazy || d.ingress_kept {
		return true
	}

	kept, error := make([]u8, d.ingress_len, d.allocator)

	if error != nil {
		return false
	}

	copy(kept, d.ingress[:d.ingress_len])
	h2_driver_ingress_give(d)
	d.ingress, d.ingress_len, d.ingress_seen, d.ingress_kept = kept, len(kept), len(kept), true

	return true
}

h2_driver_ingress_wait :: proc(d: ^H2_Driver) -> bool {
	records := d.stream._tls.records

	if records.wait == nil {
		return false
	}

	waits, ok := h2_ingress_wait_rounds(records, h2_driver_ingress_take_user, d)
	d.ingress_waits = d.ingress_waits || waits

	return ok
}

h2_driver_ingress_take_user :: proc(user: rawptr) -> bool {
	return h2_driver_ingress_take(cast(^H2_Driver)user)
}

h2_ingress_wait_rounds :: proc(
	records: TLS_Records,
	take: proc(user: rawptr) -> bool,
	user: rawptr,
) -> (waits: bool, ok: bool) {
	for _ in 0 ..< H2_INGRESS_WAIT_ROUNDS {
		switch records.wait(records.user, TLS_RECORD_BYTES, 1) {
		case .Waiting:
			return true, true
		case .Retry:
			if take(user) {
				return false, true
			}
		case .Refused:
			return false, false
		}
	}

	return false, false
}

H2_INGRESS_WAIT_ROUNDS :: 16

h2_driver_read :: proc(d: ^H2_Driver) -> bool {
	if d.failed || d.peer_gone || d.closing || d.request_waits {
		return false
	}

	if !h2_driver_buffer_ready(d) {
		if d.ingress_lazy && d.ingress_len == 0 {
			h2_driver_ingress_give(d)
		}

		return false
	}

	if d.ingress_lazy && !h2_driver_ingress_take(d) {
		if !h2_driver_ingress_wait(d) {
			h2_driver_lost(d, mem.Allocator_Error.Out_Of_Memory)
		}

		return false
	}

	room := len(d.ingress) - d.ingress_len

	if room == 0 {
		return false
	}

	n, error := stream_read(d.stream, d.ingress[d.ingress_len:], {})

	if n > 0 {
		d.ingress_len += n
		d.ingress_seen = max(d.ingress_seen, d.ingress_len)
	}

	if d.ingress_lazy && d.ingress_len == 0 {
		h2_driver_ingress_give(d)
	}

	switch error {
	case nil, .Pending:
	case .EOF:
		d.peer_gone = true
		h2_driver_record(d, error)
	case:
		h2_driver_lost(d, error)
	}

	if error == nil && n == 0 && room > 0 {
		d.peer_gone = true
		h2_driver_record(d, .EOF)
	}

	return n > 0
}

h2_driver_feed :: proc(d: ^H2_Driver) -> bool {
	d.fed = false

	if !d.engine_ready || d.ingress_len > 0 && !h2_driver_buffer_ready(d) {
		return false
	}

	now := h2_driver_after(d, 0)

	if elapsed := now.at - d.refill_at.at; elapsed >= i64(time.Second) {
		seconds := elapsed / i64(time.Second)
		d.refill_at.at += seconds * i64(time.Second)
		tokens := min(seconds * H2_REFILL_TOKENS, i64(d.limits.unproductive_frames))
		_ = http2.connection_unproductive_refill(&d.engine, int(tokens))
	}

	work := u32(d.limits.work_per_feed)
	fed: http2.Feed_Result

	for fed.work_used < work {
		source := d.ingress[fed.consumed:d.ingress_len] if !d.failed else nil
		more := http2.connection_feed(&d.engine, source, work - fed.work_used)
		more.consumed += fed.consumed
		more.work_used += fed.work_used
		fed = more

		if fed.status != .Backpressure { break }

		room := false

		#partial switch fed.reason {
		case .Metadata: room = h2_driver_find_record(d)
		case .Control:  room = h2_driver_write(d)
		case .Streams:  room = d.hooks.refuses(d.hooks.owner)
		}

		if !room { break }
		if fed.reason == .Metadata && h2_driver_batch_taken(d) { break }
	}

	d.request_waits = fed.status == .Backpressure && fed.reason == .Streams

	if fed.consumed > 0 {
		copy(d.ingress[:], d.ingress[fed.consumed:d.ingress_len])
		d.ingress_len -= fed.consumed

		if d.ingress_lazy && d.ingress_len == 0 {
			h2_driver_ingress_give(d)
		}
	}

	if d.ingress_len == 0 {
		d.wait_over, d.wait_until = false, {}
	}

	if fed.error != nil && h2_driver_fatal(fed.error) {
		d.failed = true
		d.ingress_len = 0
		if d.ingress_lazy {
			h2_driver_ingress_give(d)
		}

		if d.engine_error == nil {
			d.engine_error = fed.error
		}

		h2_driver_record(d, h2_terminal_error(fed.error))
	}

	h2_driver_unstored(d, fed.error)

	if fed.status == .Yield {
		d.fed_yield = true
	}

	if fed.status == .Backpressure && fed.reason == .Buffer && d.buffer != nil {
		d.yield = true
	}

	d.fed = fed.work_used > 0 && (fed.consumed > 0 || fed.status != .Need_Input)
	h2_driver_frame_progress(d)

	return d.fed
}

h2_driver_find_record :: proc(d: ^H2_Driver) -> bool {
	if h2_driver_grow(d) { return true }
	if h2_driver_reap(d) { return true }

	return http2.connection_refuse_growth(&d.engine)
}

h2_driver_batch_taken :: proc(d: ^H2_Driver) -> bool {
	stats, _ := http2.connection_stats(&d.engine)

	return stats.metadata_free >= H2_BATCH_REQUESTS
}

h2_driver_unstored :: proc(d: ^H2_Driver, error: http2.Error) {
	#partial switch _ in error {
	case mem.Allocator_Error, budget.Scope_Error:
		stream, waits := http2.connection_receive_stream(&d.engine)

		if !waits {
			return
		}

		code := d.hooks.unstored(d.hooks.owner, stream, h2_engine_error(error))
		refused := http2.connection_refuse_data(&d.engine, code)
		assert(refused, "a stream that waits for memory cannot be refused")
	}
}

h2_driver_frame_progress :: proc(d: ^H2_Driver) {
	progress, ok := http2.connection_receive_progress(&d.engine)

	if !ok {
		return
	}

	if !progress.receiving || d.settings_timeout <= 0 {
		d.frame_deadline = {}
	} else if d.frame_deadline == {} || progress.frames != d.frames_seen {
		d.frame_deadline = h2_driver_after(d, d.settings_timeout)
	}

	d.frames_seen = progress.frames
}

h2_driver_grow :: proc(d: ^H2_Driver) -> bool {
	stats, ok := http2.connection_stats(&d.engine)

	if !ok || stats.metadata_free > 0 || stats.metadata_capacity >= stats.max_stream_capacity {
		return false
	}

	capacity := min(stats.max_stream_capacity, max(2 * stats.metadata_capacity, 1))

	reap := min(capacity, d.reap_max)

	if len(d.reap) < reap && !h2_grow(&d.reap, reap, d.allocator) {
		return false
	}

	return http2.connection_reserve_streams(&d.engine, capacity) == nil
}

h2_driver_trim :: proc(d: ^H2_Driver) {
	_ = http2.connection_trim(&d.engine)

	if d.reap_count == 0 && len(d.reap) > H2_REAP_INITIAL {
		delete(d.reap, d.allocator)
		d.reap, _ = make([]u32, min(H2_REAP_INITIAL, d.reap_max), d.allocator)
	}

	if d.tunnels_high == 0 && len(d.tunnels) > 0 {
		delete(d.tunnels, d.allocator)
		d.tunnels = nil
	}
}

h2_server_trim :: proc(s: ^H2_Server) {
	if s._high > 0 {
		return
	}

	h2_driver_trim(&s._driver)

	assert(s._due_count == 0, "a connection without requests waits for none")
	first := h2_server_list_first(s)

	for list in ([3]^[]^H2_Server_Stream{ &s._requests, &s._due, &s._by_slot }) {
		if len(list^) > H2_REQUESTS_KEPT {
			delete(list^, s._config.allocator)
			list^, _ = make([]^H2_Server_Stream, first, s._config.allocator)
		}
	}

	s._slot_from = 0
}

h2_driver_sink :: proc(user: rawptr, event: ^http2.Event_Payload) {
	d := cast(^H2_Driver)user
	d.delivered = true
	outcome := H2_Event_Outcome.Release

	if state := h2_driver_event_tunnel(d, event); state != nil {
		outcome = h2_tunnel_event(d, state, event)
	} else {
		outcome = d.hooks.event(d.hooks.owner, event)
	}

	if data, is_data := event.(http2.Data_Event); is_data && outcome == .Release {
		_ = http2.connection_read_drop(&d.engine, data.stream)
	}
}

h2_driver_event_tunnel :: proc(d: ^H2_Driver, event: ^http2.Event_Payload) -> ^H2_Tunnel_State {
	handle: http2.Stream_Handle
	#partial switch value in event {
	case http2.Data_Event:
		handle = value.stream
	case http2.Stream_End_Event:
		handle = value.stream
	case http2.Reset_Event:
		handle = value.stream
	case:
		return nil
	}

	if state := h2_tunnel_find(d, handle); state != nil && !state.refused {
		return state
	}

	return nil
}

h2_driver_engine :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready {
		return false
	}

	refused := h2_driver_refuses(d)
	d.delivered = false
	before, _ := http2.connection_output_status(&d.engine)
	settings_before, _ := http2.connection_settings_pending(&d.engine)
	phase_before, _ := http2.connection_shutdown_status(&d.engine)
	work := u32(d.limits.work_per_feed)
	flushed := http2.connection_flush(&d.engine, work)
	life := http2.connection_lifecycle(&d.engine, H2_LIFECYCLE_WORK)

	if h2_driver_fatal(flushed.error) || h2_driver_fatal(life.error) {
		d.failed = true
		h2_driver_record(
			d,
			h2_terminal_error(flushed.error if flushed.error != nil else life.error),
		)
	}

	d.engine_more = flushed.status == .Yield || life.status == .Yield

	after, _ := http2.connection_output_status(&d.engine)
	settings_after, _ := http2.connection_settings_pending(&d.engine)
	phase_after, _ := http2.connection_shutdown_status(&d.engine)
	progress :=
		after.count != before.count ||
		after.queued != before.queued ||
		settings_after != settings_before ||
		phase_after.phase != phase_before.phase ||
		refused && !h2_driver_refuses(d) ||
		d.delivered
	if (flushed.work_used > 0 || life.work_used > 0) && h2_driver_reap(d) {
		progress = true
	}

	return progress
}

h2_driver_more :: proc(d: ^H2_Driver, progressed: bool, engine_only: ^bool) -> bool {
	if progressed {
		engine_only^ = false
		return true
	}

	if !d.engine_more || d.yield || d.output_blocked {
		return false
	}

	if engine_only^ {
		d.yield = true
		return false
	}

	engine_only^ = true
	return true
}

h2_output_room :: proc(output: http2.Stream_Output) -> bool {
	return output.chunks == 0 &&
		!output.end &&
		(output.frames == 0 || output.frames == 1 && output.lookahead)
}

h2_output_writable :: proc(output: http2.Stream_Output) -> bool {
	return h2_output_room(output) && output.room
}

h2_driver_write :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready || d.closing {
		return false
	}

	progress := false
	h2_driver_output_tick(d)

	for !d.peer_gone && !d.write_failed {
		parts: [WRITE_PARTS_MAX][]u8 = ---
		token, count := http2.connection_output_gather(&d.engine, parts[:])

		if count == 0 {
			break
		}

		n, error := stream_write_parts(d.stream, parts[:count], {})

		if error == .Pending || (error == nil && n == 0) {
			_ = http2.connection_output_advance(&d.engine, token, 0)
			if stream_waits_for_records(d.stream) {
				if d.output_blocked {
					d.output_blocked = false
					h2_driver_output_tick(d)
				}

				break
			}

			if !d.output_blocked {
				d.output_blocked = true
				d.output_charged = d.hooks.rated != nil && d.hooks.rated(d.hooks.owner)
				h2_driver_output_tick(d)
			}

			break
		}

		if error != nil {
			_ = http2.connection_output_advance(&d.engine, token, 0)
			h2_driver_write_lost(d, error)
			break
		}

		if advanced := http2.connection_output_advance(&d.engine, token, n); advanced != nil {
			d.failed = true
			h2_driver_record(d, h2_terminal_error(advanced))
			break
		}

		if d.output_blocked {
			d.output_blocked = false
			h2_driver_output_tick(d)
		}

		intrinsics.atomic_add_explicit(&d.bytes_sent, u64(n), .Relaxed)
		intrinsics.atomic_add_explicit(&d.writes, 1, .Relaxed)
		progress = true
	}

	h2_driver_stall_watch(d)

	return progress
}

h2_driver_stall_watch :: proc(d: ^H2_Driver) {
	refused := h2_driver_output_pending(d) && !stream_waits_for_records(d.stream)

	if !refused && !stream_sending(d.stream) {
		d.write_deadline = {}
	} else if d.write_deadline == {} {
		h2_driver_stall_begin(d)
	}
}

h2_driver_stall_begin :: proc(d: ^H2_Driver) {
	http.rate_begin(&d.stall, 0, d.write_timeout)
	http.rate_tick(&d.stall, h2_driver_after(d, 0).at, true)
	d.write_deadline = h2_driver_after(d, min(d.write_timeout, http.RATE_TICK))
}

h2_driver_confirmed :: proc(d: ^H2_Driver) {
	confirmed := stream_confirmed(d.stream)

	if confirmed > d.confirmed {
		http.rate_pay(&d.output, i64(confirmed - d.confirmed))
		if d.write_deadline != {} {
			h2_driver_stall_begin(d)
		}
	}

	d.confirmed = confirmed
	pressed := d.hooks.pressed != nil && d.hooks.pressed(d.hooks.owner)
	http.rate_patience(&d.stall, d.write_timeout, pressed)
	http.rate_patience(&d.output, d.output_grace, pressed)
}

h2_driver_write_stall :: proc(d: ^H2_Driver) -> bool {
	h2_driver_stall_watch(d)

	if d.write_deadline == {} || d.peer_gone || !h2_driver_expired(d, d.write_deadline) {
		return false
	}

	http.rate_tick(&d.stall, h2_driver_after(d, 0).at, true)
	h2_driver_confirmed(d)
	left := d.stall.grace - d.stall.charged

	if left <= 0 {
		d.peer_gone = true
		h2_driver_record(d, .Deadline_Exceeded)
		return true
	}

	d.write_deadline = h2_driver_after(d, min(left, http.RATE_TICK))

	return false
}

h2_driver_output_rate :: proc(d: ^H2_Driver) -> bool {
	d.output_check = {}
	if d.output_rate <= 0 || d.peer_gone {
		return false
	}

	if d.hooks.busy == nil || !d.hooks.busy(d.hooks.owner) {
		http.rate_begin(&d.output, d.output_rate, d.output_grace)
		return false
	}

	if d.output_blocked && !d.output_charged && d.hooks.rated(d.hooks.owner) {
		d.output_charged = true
	}

	if !d.output.waiting && !(d.output_blocked && d.output_charged) {
		return false
	}

	now := h2_driver_output_tick(d)

	if http.rate_failed(d.output) {
		h2_driver_confirmed(d)
	}

	if http.rate_failed(d.output) {
		d.peer_gone = true
		h2_driver_record(d, .Deadline_Exceeded)
		return true
	}

	if next := http.rate_next(d.output, now); next != 0 {
		d.output_check = h2_driver_after(d, time.Duration(next - now))
	}

	return false
}

h2_driver_output_tick :: proc(d: ^H2_Driver) -> i64 {
	now := h2_driver_after(d, 0).at
	http.rate_tick(&d.output, now, d.output_blocked && d.output_charged)
	return now
}

h2_driver_write_lost :: proc(d: ^H2_Driver, error: Error) {
	if d.write_failed {
		return
	}

	#partial switch _ in error {
	case mem.Allocator_Error, budget.Scope_Error:
		h2_driver_lost(d, error)
		return
	}

	d.write_failed, d.transport_failed = true, true
	h2_driver_record(d, error)
	if d.close_deadline == {} {
		d.close_deadline = h2_driver_after(d, d.close_timeout)
	}
}

h2_driver_deadlines :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready {
		return false
	}

	streams := d.hooks.streams(d.hooks.owner)
	progress := false

	if d.settings_deadline != {} {
		stats, ok := http2.connection_stats(&d.engine)

		if ok && stats.local_settings_pending == 0 {
			d.settings_deadline = {}
		} else if h2_driver_expired(d, d.settings_deadline) {
			d.settings_deadline = {}
			h2_driver_record(d, .Deadline_Exceeded)
			if http2.connection_fail(&d.engine, .Settings_Timeout) == nil {
				progress = true
			}
		}
	}

	refused := stream_blocked(d.stream) && h2_driver_output_pending(d)
	sending := refused || stream_sending(d.stream)

	if (sending || d.request_waits) && !streams {
		d.idle_deadline = h2_driver_idle(d)
	}

	if d.close_deadline == {} &&
	   !streams &&
	   !sending &&
	   (d.shutdown || d.failed || h2_driver_expired(d, d.idle_deadline)) {
		d.close_deadline = h2_driver_after(d, d.close_timeout)
		progress = true
	}

	if d.close_deadline != {} {
		h2_driver_shutdown(d)
		if !d.peer_gone && h2_driver_expired(d, d.close_deadline) {
			d.peer_gone = true
			h2_driver_record(d, .Deadline_Exceeded)
			progress = true
		}
	}

	if d.frame_deadline != {} && !d.peer_gone && h2_driver_expired(d, d.frame_deadline) {
		d.frame_deadline = {}
		d.peer_gone = true
		h2_driver_record(d, .Deadline_Exceeded)
		progress = true
	}

	return progress
}

h2_driver_abortive :: proc(d: ^H2_Driver) -> bool {
	return (d.peer_gone && !d.peer_goaway) || d.transport_failed
}

h2_driver_finished :: proc(d: ^H2_Driver) -> bool {
	if !d.engine_ready {
		return true
	}

	if d.peer_gone {
		return d.failed || d.ingress_len == 0 || !d.fed
	}

	if d.write_failed {
		return false
	}

	if h2_driver_output_pending(d) {
		return false
	}

	if d.failed {
		return true
	}

	for id in d.reap[:d.reap_count] {
		handle, open := http2.connection_stream_find(&d.engine, id)

		if !open {
			continue
		}

		if pending, ok := http2.connection_stream_output_pending(&d.engine, handle); ok && pending {
			return false
		}
	}

	if d.hooks.streams(d.hooks.owner) || !d.shutdown {
		return false
	}

	stats, ok := http2.connection_shutdown_status(&d.engine)

	return ok && (stats.phase == .Draining || stats.phase == .Complete || stats.phase == .Aborted)
}

h2_driver_tunnels :: proc(d: ^H2_Driver) -> bool {
	progress := false

	d.tunnels_stepping += 1
	defer h2_driver_tunnels_stepped(d)

	for index := 0; index < d.tunnels_high; index += 1 {
		state := d.tunnels[index]

		if state == nil {
			continue
		}

		if state.wake_at != {} && h2_driver_expired(d, state.wake_at) {
			state.wake_at = {}
			state.dirty = true
		}

		if !state.closed {
			if state.remote_reset || state.reset_sent {
				state.closed = true
			} else if state.fin_sent && state.input.end && h2_input_bytes(d, &state.input) == 0 {
				pending, ok := http2.connection_stream_output_pending(&d.engine, state.handle)

				if !ok || !pending {
					state.closed = true
				}
			}
		}

		readiness := h2_tunnel_readiness(state)

		if readiness == state.readiness && !state.dirty {
			continue
		}

		state.readiness = readiness
		state.dirty = false
		progress = true

		if state.step == nil {
			d.hooks.tunnel(d.hooks.owner, state)
			continue
		}

		for call in 0 ..< H2_HANDLER_YIELDS {
			result := state.step(&state.view, state.step_user)

			if state.released {
				break
			}

			if result == .Done {
				state.step, state.step_user = nil, nil
				state.wake_at = {}
				break
			}

			if result == .Waiting {
				break
			}

			if call == H2_HANDLER_YIELDS - 1 {
				state.dirty = true
				d.yield = true
			}
		}

		if state.released {
			continue
		}

		if state.closed && state.step != nil {
			state.step, state.step_user = nil, nil
			state.wake_at = {}
		}

		state.readiness = h2_tunnel_readiness(state)
		if state.step == nil {
			d.hooks.tunnel(d.hooks.owner, state)
		}
	}

	return progress
}

h2_driver_tunnels_stepped :: proc(d: ^H2_Driver) {
	assert(d.tunnels_stepping > 0, "a tunnel step destroyed its own connection")
	d.tunnels_stepping -= 1
	if d.tunnels_stepping > 0 {
		return
	}

	for d.tunnels_released != nil {
		state := d.tunnels_released
		d.tunnels_released = state.released_next
		free(state, d.allocator)
	}
}

h2_driver_wait :: proc(d: ^H2_Driver, deadline: Deadline) -> Resume_Result {
	result, _ := h2_driver_wait_step(d, deadline)

	return result
}

h2_driver_check_refusal :: proc(d: ^H2_Driver) {
	refused := d.engine_ready && !d.failed && h2_driver_refuses(d)
	assert(!refused || h2_driver_output_pending(d), "frames are refused with nothing to write")
}

h2_driver_wants_input :: proc(d: ^H2_Driver) -> bool {
	if d.peer_gone || d.failed || d.buffer_waits || d.request_waits {
		return false
	}

	return d.ingress_len < len(d.ingress) || d.ingress_lazy && d.ingress == nil && !d.ingress_waits
}

h2_driver_wait_step :: proc(d: ^H2_Driver, deadline: Deadline) -> (Resume_Result, bool) {
	when ODIN_TEST {
		h2_driver_check_refusal(d)
	}

	read := h2_driver_wants_input(d)
	write := !d.peer_gone && !d.write_failed && h2_driver_output_pending(d)

	if read || write || d.stream._bridge != nil {
		error, progressed := stream_wait_progress(d.stream, read, write, {})

		switch error {
		case .Pending:
		case nil:
			return .Yield, progressed
		case:
			h2_driver_lost(d, error)
			return .Yield, false
		}
	}

	wake := h2_earlier(deadline, h2_driver_next_deadline(d))

	if wake != {} {
		if error := sleep_until_earlier(d.runtime, wake); error == nil {
			return .Yield, false
		}
	}

	return .Waiting, false
}

h2_driver_wait_closing :: proc(d: ^H2_Driver, deadline: Deadline) -> Resume_Result {
	if d.stream_closed && !d.stream_settled && !stream_quiescent(d.stream) {
		#partial switch stream_teardown(d.stream) {
		case .Done:
			d.stream_settled = true
			return .Yield
		case .Yield:
			return .Yield
		}

	} else if !d.stream_closed {
		error := stream_wait(d.stream, false, false, {})

		switch error {
		case .Pending:
		case nil:
			return .Yield
		case:
			h2_driver_lost(d, error)
			return .Yield
		}
	}

	if deadline != {} {
		if error := sleep_until_earlier(d.runtime, deadline); error == nil {
			return .Yield
		}
	}

	return .Waiting
}

h2_driver_next_deadline :: proc(d: ^H2_Driver) -> Deadline {
	wake := d.settings_deadline
	wake = h2_earlier(wake, d.close_deadline)
	wake = h2_earlier(wake, d.write_deadline)
	wake = h2_earlier(wake, d.frame_deadline)
	wake = h2_earlier(wake, d.output_check)
	if d.close_deadline == {} && !d.hooks.streams(d.hooks.owner) {
		wake = h2_earlier(wake, d.idle_deadline)
	}

	for state in h2_driver_tunnel_slots(d) {
		if state != nil && state.step != nil {
			wake = h2_earlier(wake, state.wake_at)
		}
	}

	return wake
}

h2_tunnel_wake_set :: proc(state: ^H2_Tunnel_State, deadline: Deadline) {
	if deadline != {} && h2_driver_expired(state.driver, deadline) {
		state.wake_at = {}
		state.dirty = true
		return
	}

	state.wake_at = deadline
}

h2_driver_idle :: proc(d: ^H2_Driver) -> Deadline {
	if d.idle_timeout <= 0 {
		return {}
	}

	return h2_driver_after(d, d.idle_timeout)
}

h2_earlier :: proc(a, b: Deadline) -> Deadline {
	if a == {} {
		return b
	}

	if b == {} || a.at <= b.at {
		return a
	}

	return b
}

h2_input_push :: proc(input: ^H2_Input, value: http2.Data_Event) {
	input.handle = value.stream
	if value.end_stream {
		input.end = true
	}
}

h2_input_bytes :: proc(d: ^H2_Driver, input: ^H2_Input) -> int {
	if !d.engine_ready || input.handle == {} {
		return 0
	}

	receive, ok := http2.connection_stream_receive(&d.engine, input.handle)

	return receive.unread if ok else 0
}

h2_input_read :: proc(d: ^H2_Driver, input: ^H2_Input, buffer: []u8) -> int {
	if !d.engine_ready || input.handle == {} {
		return 0
	}

	n, _ := http2.connection_read(&d.engine, input.handle, buffer)

	return n
}

h2_input_discard :: proc(d: ^H2_Driver, input: ^H2_Input) {
	if d.engine_ready && input.handle != {} {
		_ = http2.connection_read_drop(&d.engine, input.handle)
	}
}

h2_tunnel_create :: proc(
	d: ^H2_Driver,
	handle: http2.Stream_Handle,
	owner: rawptr,
) -> (^H2_Tunnel_State, bool) {
	slot := -1

	for state, i in d.tunnels {
		if state == nil {
			slot = i
			break
		}
	}

	if slot < 0 && len(d.tunnels) < d.tunnels_max {
		slot = len(d.tunnels)
		if !h2_grow(&d.tunnels, min(max(2, 2 * len(d.tunnels)), d.tunnels_max), d.allocator) {
			return nil, false
		}
	}

	if slot < 0 {
		return nil, false
	}

	state, allocation := new(H2_Tunnel_State, d.allocator)

	if allocation != nil {
		return nil, false
	}

	state.driver, state.handle, state.owner = d, handle, owner
	state.view = { d, state, handle }
	state.dirty = true
	d.tunnels[slot] = state
	d.tunnels_high = max(d.tunnels_high, slot + 1)

	return state, true
}

h2_tunnel_release :: proc(d: ^H2_Driver, state: ^H2_Tunnel_State) {
	h2_input_discard(d, &state.input)
	for &slot in h2_driver_tunnel_slots(d) {
		if slot == state {
			slot = nil
		}
	}

	for d.tunnels_high > 0 && d.tunnels[d.tunnels_high - 1] == nil {
		d.tunnels_high -= 1
	}

	h2_driver_remember(d, state.handle)
	if d.tunnels_stepping > 0 {
		assert(!state.released)
		state.released = true
		state.released_next = d.tunnels_released
		d.tunnels_released = state
		return
	}

	free(state, d.allocator)
}

h2_driver_tunnel_slots :: proc(d: ^H2_Driver) -> []^H2_Tunnel_State {
	return d.tunnels[:d.tunnels_high]
}

h2_tunnel_find :: proc(d: ^H2_Driver, handle: http2.Stream_Handle) -> ^H2_Tunnel_State {
	for state in h2_driver_tunnel_slots(d) {
		if state != nil && state.handle == handle {
			return state
		}
	}

	return nil
}

h2_tunnel_owner_or_idle :: proc(t: ^H2_Tunnel, name: string) -> bool {
	if t == nil || t._driver == nil {
		return true
	}

	return owner_or_idle(t._driver.task, name)
}

h2_tunnel_get :: proc(t: ^H2_Tunnel) -> (^H2_Tunnel_State, Error) {
	if t == nil || t._driver == nil || t._state == nil {
		return nil, .Not_Initialized
	}

	d := t._driver

	for state in h2_driver_tunnel_slots(d) {
		if state == t._state && state.handle == t._handle {
			if !is_current_task(d.task) {
				return nil, .Wrong_Task
			}

			return state, {}
		}
	}

	return nil, .Not_Initialized
}

h2_tunnel_server_draining :: proc(t: ^H2_Tunnel) -> bool {
	state, error := h2_tunnel_get(t)

	if error != nil || state.driver.role != .Server {
		return false
	}

	server := cast(^H2_Server)state.driver.hooks.owner

	return server != nil && server._draining
}

h2_tunnel_event :: proc(
	d: ^H2_Driver,
	state: ^H2_Tunnel_State,
	event: ^http2.Event_Payload,
) -> H2_Event_Outcome {
	#partial switch value in event {
	case http2.Data_Event:
		if state.closed {
			return .Release
		}

		h2_input_push(&state.input, value)
		return .Taken
	case http2.Stream_End_Event:
		state.input.end = true
	case http2.Reset_Event:
		state.remote_reset, state.closed = true, true
		state.reset_code = u32(value.code)
		h2_input_discard(d, &state.input)
	}

	return .Release
}

h2_tunnel_room :: proc(state: ^H2_Tunnel_State, wants := false) -> int {
	if state.closed { return 0 }
	if state.fin_sent { return 0 }
	if state.reset_sent { return 0 }
	if state.remote_reset { return 0 }
	if state.head_pending { return 0 }

	d := state.driver
	output, ok := http2.connection_stream_output(&d.engine, state.handle)

	if !ok {
		return 0
	}

	blocked := h2_tunnel_blocked(state, output)

	if d.hooks.pool_admit != nil {
		if !d.hooks.pool_admit(d.hooks.owner, state, output.room, wants, blocked) {
			return 0
		}

	} else if blocked || !output.room {
		return 0
	}

	assert(!blocked)
	open := min(output.window, output.connection_window)
	assert(open > 0)
	return int(min(i64(d.limits.frame_payload_bytes), open))
}

h2_tunnel_blocked :: proc(state: ^H2_Tunnel_State, output: http2.Stream_Output) -> bool {
	if !h2_output_room(output) {
		return true
	}

	return min(output.window, output.connection_window) < h2_tunnel_window_least(state)
}

h2_tunnel_window_least :: proc(state: ^H2_Tunnel_State) -> i64 {
	least := i64(http2.data_frame_min_effective(state.driver.limits))
	assert(least > 0)

	if state.write_need > 0 {
		least = min(least, i64(state.write_need))
	}

	return least
}

h2_tunnel_readiness :: proc(state: ^H2_Tunnel_State) -> H2_Tunnel_Readiness {
	return {
		bytes = h2_input_bytes(state.driver, &state.input),
		end = state.input.end,
		writable = h2_tunnel_room(state) > 0,
		closed = state.closed,
	}
}

h2_tunnel_head_received :: proc(state: ^H2_Tunnel_State, status: HTTP_Status) {
	state.head_pending = false
	if int(status) < 200 || int(status) > 299 {
		state.closed, state.refused = true, true
	}

	state.dirty = true
}

H2_Server_Stream :: struct {
	request:                  H2_Request,
	handle:                   http2.Stream_Handle,
	input:                    H2_Input,
	arena:                    budget.Arena,
	guard:                    budget.Arena_Guard,
	pins:                     int,
	head:                     ^http.Response_Head,
	pieces:                   budget.Arena_Pieces,
	trailer_storage:          []u8,
	binding:                  Budget_Binding,
	exchange:                 ^Exchange_Body,
	store:                    ^Exchange_Store,
	answered:                 bool,
	sent:                     i64,
	response_trailers:        []http.Header,
	response_trailer_storage: []u8,
	head_sent, final_sent:    bool,
	reset_sent:               bool,
	tunnel:                   ^H2_Tunnel_State,
	deadline:                 Deadline,
	deadline_checked:         Deadline,
	deadline_set:             bool,
	deadline_fixed:           Deadline,
	deadline_pending:         bool,
	remembered:               bool,
	output_held:              int,
	output_sent:              i64,
	rate:                     http.Rate_Account,
	rate_received:            i64,
	rate_begun:               bool,
	rate_check:               Deadline,
	rate_override:            int,
	response_rate:            int,
	dirty:                    bool,
	waits_output:             bool,
	queued:                   bool,
	dirty_next:               ^H2_Server_Stream,
	slot:                     int,
	visited:                  u64,
	server:                   ^H2_Server,
	ready:                    bool,
	ready_prev, ready_next:   ^H2_Server_Stream,
	pool_wait, pool_woken:    bool,
	pool_prev, pool_next:     ^H2_Server_Stream,
	pool_ticket:              u64,
	pool_kept:                bool,
	credit:                   H2_Server_Credit,
	credit_prev, credit_next: ^H2_Server_Stream,
	credit_least:             i64,
	credit_wait:              H2_Credit_Wait,
	due_at:                   int,
	due:                      Deadline,
	expects_continue:         bool,
	deferred:                 Deferred,
	deferred_begun:           bool,
	reason:                   Error,
	received:                 i64,
	oversized, unhandled:     bool,
	answer:                   int,
}

H2_Server_Credit :: enum u8 {
	None,
	Stream,
	Connection,
}

H2_Server_Wait :: enum u8 {
	None,
	Pool,
	Credit,
}

H2_Credit_Wait :: struct {
	parked_at:       i64,
	awaited:         H2_Server_Credit,
	waited:          time.Duration,
	waited_stream:   time.Duration,
	sent_stream:     i64,
	sent_connection: i64,
}

h2_credit_wait_park :: proc(
	w: ^H2_Credit_Wait,
	awaited: H2_Server_Credit,
	now, sent_stream, sent_connection: i64,
) {
	assert(awaited != .None, "a request waits for the window of its stream or of its connection")
	assert(w.parked_at == 0 && w.awaited == .None, "a request waits for one window at a time")
	assert(now >= 0 && sent_stream >= 0 && sent_connection >= sent_stream)

	if w.waited == 0 {
		w.sent_stream, w.sent_connection = sent_stream, sent_connection
	}

	w.parked_at, w.awaited = now, awaited
}

h2_credit_wait_leave :: proc(w: ^H2_Credit_Wait, now: i64) {
	assert(w.awaited != .None, "a request that waited knows which window it awaited")
	assert(now >= w.parked_at, "the clock went back under a credit wait")
	parked := time.Duration(now - w.parked_at)
	assert(w.waited <= max(time.Duration) - parked, "credit waits outlast the clock")
	w.waited += parked

	if w.awaited == .Stream {
		w.waited_stream += parked
	}

	w.parked_at, w.awaited = 0, .None
	assert(w.waited_stream >= 0 && w.waited_stream <= w.waited)
}

h2_credit_wait_paid :: proc(w: H2_Credit_Wait, rate, sent_stream, sent_connection: i64) -> bool {
	assert(rate > 0, "a request without a rate owes nothing for its credit waits")
	assert(w.waited_stream >= 0 && w.waited_stream <= w.waited)

	if w.waited == 0 {
		return true
	}

	own := sent_stream - w.sent_stream
	shared := sent_connection - w.sent_connection
	assert(own >= 0, "a request took octets back")
	assert(shared >= own, "a connection moved less than one of its requests")

	return h2_rate_covers(rate, own, w.waited_stream) && h2_rate_covers(rate, shared, w.waited)
}

h2_rate_covers :: proc(rate, octets: i64, waited: time.Duration) -> bool {
	assert(rate > 0 && octets >= 0 && waited >= 0)

	return i128(octets) * i128(time.Second) >= i128(rate) * i128(waited)
}

h2_server_config_resolve :: proc(config: H2_Server_Config) -> (H2_Server_Config, H2_Limits, bool) {
	result := config
	limits := config.limits if config.limits != {} else H2_SERVER_DEFAULT_LIMITS

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	if result.ingress_bytes == 0 {
		result.ingress_bytes = H2_DEFAULT_INGRESS
	}

	if result.idle_timeout == 0 {
		result.idle_timeout = H2_DEFAULT_IDLE_TIMEOUT
	}

	if result.settings_timeout == 0 {
		result.settings_timeout = H2_DEFAULT_SETTINGS_TIMEOUT
	}

	if result.body_timeout == 0 {
		result.body_timeout = H2_DEFAULT_BODY_TIMEOUT
	}

	if result.body_min_rate == 0 {
		result.body_min_rate = H2_DEFAULT_BODY_MIN_RATE
	}

	if result.body_rate_grace == 0 {
		result.body_rate_grace = H2_DEFAULT_BODY_RATE_GRACE
	}

	if result.write_timeout == 0 {
		result.write_timeout = H2_DEFAULT_WRITE_TIMEOUT
	}

	if result.response_min_rate == 0 {
		result.response_min_rate = H2_DEFAULT_BODY_MIN_RATE
	}

	if result.response_rate_grace == 0 {
		result.response_rate_grace = H2_DEFAULT_RESPONSE_RATE_GRACE
	}

	if result.response_timeout == 0 {
		result.response_timeout = H2_DEFAULT_RESPONSE_TIMEOUT
	}

	if result.response_idle_timeout == 0 {
		result.response_idle_timeout = H2_DEFAULT_RESPONSE_IDLE_TIMEOUT
	}

	if result.max_request_body_bytes == 0 {
		result.max_request_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	}

	if result.request_bytes == 0 {
		result.request_bytes = H1_DEFAULT_REQUEST_BYTES
	}

	if result.request_bytes < REQUEST_BLOCK_BYTES { return result, limits, false }
	if result.request_bytes > H1_MAX_REQUEST_BYTES { return result, limits, false }

	if result.max_request_body_bytes < 0 { return result, limits, false }
	if result.max_request_body_bytes > http.MAX_BODY_SIZE { return result, limits, false }
	if result.ingress_bytes < http2.FRAME_HEADER_SIZE { return result, limits, false }
	if result.idle_timeout < 0 { return result, limits, false }
	if result.settings_timeout < 0 { return result, limits, false }
	if result.body_timeout < 0 { return result, limits, false }
	if result.body_rate_grace < 0 { return result, limits, false }
	if result.write_timeout < 0 { return result, limits, false }
	if result.response_rate_grace < 0 { return result, limits, false }
	if result.response_timeout < 0 { return result, limits, false }
	if result.response_idle_timeout < 0 { return result, limits, false }
	if result.max_connection_duration < 0 { return result, limits, false }

	if streams, managed, ok := h2_scope_streams(config.scope, config.connection_limits); !ok {
		return result, limits, false
	} else if managed {
		if streams < u64(limits.streams) {
			limits.streams = int(streams)
		}

		limits.body_chunks = max(8, 2 * limits.streams)
		limits.retained_body_bytes = max(
			64 * mem.Kilobyte,
			2 * limits.streams * limits.frame_payload_bytes,
		)
	}

	if http2.limits_validate(limits) != nil || !h2_limits_send_pool_valid(limits) {
		return result, limits, false
	}

	result.limits = limits

	return result, limits, true
}

h2_server_valid :: proc(s: ^H2_Server) -> bool {
	return s != nil && s._self == s
}

h2_server_stream :: proc(s: ^H2_Server, id: H2_Stream_Id) -> (^H2_Server_Stream, Error) {
	if !h2_server_valid(s) {
		return nil, .Not_Initialized
	}

	if !is_current_task(s._driver.task) {
		return nil, .Wrong_Task
	}

	if st := h2_server_request(s, id); st != nil {
		return st, {}
	}

	return nil, .Not_Initialized
}

h2_server_request :: proc(s: ^H2_Server, id: H2_Stream_Id) -> ^H2_Server_Stream {
	if id._handle.stream_id == 0 || id._slot < 0 || id._slot >= len(s._requests) {
		return nil
	}

	if st := s._requests[id._slot]; st != nil && st.handle == id._handle {
		return st
	}

	return nil
}

h2_server_closed :: proc(st: ^H2_Server_Stream) -> Error {
	if st.reason != nil {
		return st.reason
	}

	return .Handle_Closed
}

h2_server_find :: proc(s: ^H2_Server, handle: http2.Stream_Handle) -> ^H2_Server_Stream {
	if handle.stream_id == 0 {
		return nil
	}

	slot := int(handle.slot)

	if slot >= len(s._by_slot) {
		return nil
	}

	if st := s._by_slot[slot]; st != nil && st.handle == handle {
		return st
	}

	return nil
}

h2_server_has_streams :: proc(owner: rawptr) -> bool {
	s := cast(^H2_Server)owner

	for st in h2_server_slots(s) {
		if st != nil && !st.request.closed {
			return true
		}
	}

	return false
}

h2_server_rated :: proc(owner: rawptr) -> bool {
	s := cast(^H2_Server)owner
	d := &s._driver

	for st in h2_server_slots(s) {
		if st == nil || st.request.closed || st.tunnel != nil || st.response_rate < 0 {
			continue
		}

		if output, ok := http2.connection_stream_output(&d.engine, st.handle);
		   ok && output.frames > 0 {
			return true
		}
	}

	return false
}

h2_server_busy :: proc(owner: rawptr) -> bool {
	s := cast(^H2_Server)owner
	d := &s._driver

	for st in h2_server_slots(s) {
		if st == nil || st.request.closed || st.tunnel != nil || st.response_rate < 0 {
			continue
		}

		if pending, ok := http2.connection_stream_output_pending(&d.engine, st.handle);
		   ok && pending {
			return true
		}

		if h2_server_body_waits(st) {
			return true
		}
	}

	return false
}

h2_server_any_request :: proc(s: ^H2_Server) -> bool {
	for st in h2_server_slots(s) {
		if st != nil {
			return true
		}
	}

	return false
}

h2_server_tunnel_changed :: proc(owner: rawptr, state: ^H2_Tunnel_State) {
	st := cast(^H2_Server_Stream)state.owner
	h2_server_mark(st)
}

h2_server_event :: proc(owner: rawptr, event: ^http2.Event_Payload) -> H2_Event_Outcome {
	s := cast(^H2_Server)owner
	d := &s._driver

	#partial switch value in event {
	case http2.Headers_Event:
		switch value.kind {
		case .Request:
			if !h2_server_open(s, value) {
				_ = http2.connection_reset(&d.engine, value.stream, .Refused_Stream)
				h2_driver_remember(d, value.stream)
			}
		case .Trailers:
			if st := h2_server_find(s, value.stream);
			   st != nil && !st.request.closed && value.oversized {
				h2_server_trailers_oversized(s, st)
			} else if st != nil && !st.request.closed && st.request.trailers == nil {
				rejected := budget_rejections(st.request.allocator)

				if !h2_server_trailers(st, value.summary.fields) {
					_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
					refusal: budget.Scope_Error
					st.reason, refusal = allocation_failure_budget(
						st.request.allocator,
						.Out_Of_Memory,
						rejected,
					)
					if refusal != .None {
						d.budget_failure = refusal
					}

					h2_server_close(s, st, true)
					break
				}

				st.input.end = true
				h2_server_mark(st)
			}
		case .Response:
		}
	case http2.Data_Event:
		st := h2_server_find(s, value.stream)

		if st == nil || st.request.closed || st.oversized {
			return .Release
		}

		if st.tunnel == nil && st.received + i64(value.octets) > s._config.max_request_body_bytes {
			h2_server_oversized(s, st)
			return .Release
		}

		h2_input_push(&st.input, value)
		st.received += i64(value.octets)
		h2_server_mark(st)
		if value.end_stream || h2_input_bytes(d, &st.input) <= int(value.octets) {
			if st.exchange == nil || !st.input.end {
				st.deadline = h2_server_stream_deadline(s, st)
			}
		}

		return .Taken
	case http2.Stream_End_Event:
		if st := h2_server_find(s, value.stream); st != nil && !st.request.closed {
			st.input.end = true
			h2_server_mark(st)
			st.deadline = h2_server_stream_deadline(s, st)
		}
	case http2.Reset_Event:
		if st := h2_server_find(s, value.stream); st != nil {
			if !st.request.closed {
				switch {
				case value.remote:
					st.reason = .Peer_Reset
				case value.code == .Enhance_Your_Calm:
					st.reason = .Capacity
				case:
					st.reason = protocol_failed()
				}
			}

			h2_server_close(s, st, true)
		}

		h2_driver_remember(d, value.stream)
	case http2.Goaway_Event:
		if !d.peer_gone && value.code != .No_Error {
			d.peer_gone, d.peer_goaway = true, true
		}

		d.goaway_code = u32(value.code)
		h2_driver_shutdown(d)
	case http2.Terminal_Event:
		d.failed = true
		d.engine_error = value.error
		h2_driver_record(d, h2_terminal_error(value.error))
	case http2.Not_Processed_Event:
		h2_driver_remember(d, value.stream)
	}

	return .Release
}

h2_server_open :: proc(s: ^H2_Server, event: http2.Headers_Event) -> bool {
	d := &s._driver

	if d.closing || d.failed {
		return false
	}

	slot := h2_server_free_slot(s)

	if slot < 0 {
		return false
	}

	if !h2_server_list_fit(s, &s._requests, slot + 1) { return false }
	if !h2_server_list_fit(s, &s._due, slot + 1) { return false }
	if !h2_server_list_fit(s, &s._by_slot, int(event.stream.slot) + 1) { return false }

	st := h2_server_stream_new(s)

	if st == nil {
		return false
	}

	summary := event.summary if !event.oversized else {}

	if !h2_server_resources(s, st) {
		h2_server_free_stream(s, st)
		return false
	}

	request_bytes := h2_server_request_bytes(s)
	copied := h2_server_copy_request(st, summary, request_bytes)
	oversized := event.oversized || copied == .Oversized

	if copied == .Oversized {
		summary = {}
		copied = h2_server_copy_request(st, summary, request_bytes)
	}

	if copied != .Copied {
		h2_server_free_stream(s, st)
		return false
	}

	st.server = s
	st.handle = event.stream
	st.request.id = { _handle = event.stream, _slot = slot }
	st.request.content_length = -1
	if length, present := summary.content_length.?; present && length <= u64(max(i64)) {
		st.request.content_length = i64(length)
	}

	st.input.end = event.end_stream
	st.expects_continue =
		!s._config.no_continue &&
			!event.end_stream &&
			st.request.protocol == "" &&
			h2_expects_continue(st.request.headers)
	h2_server_mark(st)
	st.deadline = h2_server_stream_deadline(s, st)
	if oversized {
		st.unhandled, st.answer = true, 431
		h2_server_oversized(s, st)
	} else if st.request.method == "CONNECT" && st.request.protocol == "" {
		st.unhandled, st.answer = true, 501
		h2_server_oversized(s, st)
	} else if st.request.content_length > s._config.max_request_body_bytes &&
	          st.request.protocol == "" {
		st.unhandled = true
		h2_server_oversized(s, st)
	}

	st.slot = slot
	s._requests[slot] = st
	s._fresh += 1
	s._high = max(s._high, slot + 1)
	s._slot_from = slot + 1
	h2_server_slot_set(s, st)

	intrinsics.atomic_add_explicit(&s._stats.streams_total, 1, .Relaxed)

	return true
}

h2_server_free_slot :: proc(s: ^H2_Server) -> int {
	assert(s._slot_from >= 0)

	for i in s._slot_from ..< len(s._requests) {
		if s._requests[i] == nil {
			return i
		}
	}

	return len(s._requests) if len(s._requests) < s._requests_max else -1
}

h2_server_request_allocator :: proc(s: ^H2_Server) -> mem.Allocator {
	if s._config.request_allocator.procedure != nil {
		return s._config.request_allocator
	}

	return s._config.allocator
}

h2_server_resources :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> bool {
	st.request.allocator = h2_server_request_allocator(s)

	if !budget.managed(st.request.scope) {
		return true
	}

	binding, error := budget.create(st.request.scope, { backing = h2_server_request_allocator(s) })

	if error != nil {
		return false
	}

	st.binding = binding
	st.request.allocator = budget.allocator(binding)

	return true
}

h2_expects_continue :: proc(headers: []http.Header) -> bool {
	for header in headers {
		if header.name == "expect" && http.ascii_equal_fold(header.value, "100-continue") {
			return true
		}
	}

	return false
}

h2_server_continue :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> Error {
	d := &s._driver

	arrived := st.input.end || h2_input_bytes(d, &st.input) > 0

	if arrived || !h2_server_unanswered(st) {
		st.expects_continue = false
		return nil
	}

	lists: H2_Head = ---
	defer h2_head_destroy(&lists)
	fields, ok := h2_driver_response_fields(d, &lists, .Continue, nil, -1, false)

	if !ok {
		st.expects_continue = false
		return nil
	}

	sent := http2.connection_send_headers(&d.engine, st.handle, fields, false)

	if sent == http2.HTTP2_Error.Limit_Exceeded {
		h2_server_refused(st)
		return .Pending
	}

	st.expects_continue = false
	if sent != nil {
		return h2_engine_error(sent)
	}

	return nil
}

request_cookies_size :: proc(fields: []$T) -> (count, joined: int) {
	for field in fields {
		if field.name == "cookie" && len(field.value) > 0 {
			if count > 0 {
				joined += 2
			}

			joined += len(field.value)
			count += 1
		}
	}

	return
}

request_cookies_join :: proc(storage: []u8, at: ^int, fields: []$T) -> string {
	start := at^
	first := true

	for field in fields {
		if field.name != "cookie" || len(field.value) == 0 {
			continue
		}

		if !first {
			at^ += copy(storage[at^:], "; ")
		}

		first = false
		at^ += copy(storage[at^:], field.value)
	}

	return string(storage[start:at^])
}

H2_Copy :: enum u8 {
	Copied,
	Oversized,
	Refused,
}

h2_server_copy_request :: proc(
	st: ^H2_Server_Stream,
	summary: http2.Header_Summary,
	request_bytes: int,
) -> H2_Copy {
	authority := summary.authority

	if len(authority) == 0 {
		for field in summary.fields {
			if field.name == "host" {
				authority = field.value
				break
			}
		}
	}

	regular_fields, regular_bytes := int(summary.regular_fields), int(summary.regular_bytes)
	cookies, cookie_bytes := int(summary.cookies), int(summary.cookie_bytes)

	if !summary.counted {
		regular_fields, regular_bytes = h2_request_regular_size(summary.fields)
		cookies, cookie_bytes = request_cookies_size(summary.fields)
	}

	count, bytes := regular_fields, regular_bytes

	if cookies > 0 {
		count += 1
		bytes += len("cookie") + cookie_bytes
	}

	pseudo := [5]string{
		summary.method,
		summary.scheme,
		authority,
		summary.path,
		summary.protocol,
	}

	for value in pseudo {
		bytes += len(value)
	}

	views := count * size_of(http.Header)

	if views + bytes > request_bytes - budget.ARENA_BLOCK_HEADER {
		return .Oversized
	}

	block, failed := budget.arena_alloc(&st.arena, views + bytes, align_of(http.Header), false)

	if failed != nil {
		return .Refused
	}

	headers := ([^]http.Header)(raw_data(block))[:count]
	storage := block[views:]
	at := 0
	clone :: proc(storage: []u8, at: ^int, value: string) -> string {
		start := at^
		at^ += copy(storage[start:], value)
		return string(storage[start:at^])
	}

	copies: [5]string
	for value, i in pseudo {
		copies[i] = clone(storage, &at, value)
	}

	index := 0
	cookie := false
	refused := false

	for field, i in summary.fields {
		if len(field.name) == 0 || field.name[0] == ':' {
			continue
		}

		token: u8

		if len(summary.tokens) == len(summary.fields) {
			token = summary.tokens[i]
		} else {
			token = http2.headers_name_token(field.name)
		}

		if token == http2.HEADERS_TOKEN_COOKIE {
			if cookie || cookies == 0 {
				continue
			}

			if index == count || len("cookie") + cookie_bytes > bytes - at {
				refused = true
				break
			}

			cookie = true
			name := clone(storage, &at, field.name)
			joined := request_cookies_join(storage, &at, summary.fields)

			if len(joined) != cookie_bytes {
				refused = true
				break
			}

			headers[index] = { name, joined }
			index += 1
			continue
		}

		if index == count || len(field.name) + len(field.value) > bytes - at {
			refused = true
			break
		}

		name := clone(storage, &at, field.name)
		value := clone(storage, &at, field.value)
		headers[index] = { name, value }
		index += 1
	}

	if refused || index != count || at != bytes {
		return .Refused
	}

	st.request.method, st.request.scheme, st.request.authority = copies[0], copies[1], copies[2]
	st.request.path, st.request.protocol = copies[3], copies[4]
	st.request.headers = headers if count > 0 else nil

	return .Copied
}

h2_request_regular_size :: proc(fields: []hpack.Field) -> (count, bytes: int) {
	for field in fields {
		if len(field.name) == 0 || field.name[0] == ':' || field.name == "cookie" {
			continue
		}

		count += 1
		bytes += len(field.name) + len(field.value)
	}

	return
}

h2_server_trailers :: proc(st: ^H2_Server_Stream, fields: []hpack.Field) -> bool {
	count, bytes := 0, 0

	for field in fields {
		if len(field.name) > 0 && field.name[0] != ':' {
			count += 1
			bytes += len(field.name) + len(field.value)
		}
	}

	if count == 0 {
		return true
	}

	allocator := st.request.allocator
	storage, failed := make([]u8, bytes, allocator)

	if failed != nil {
		return false
	}

	headers, failure := make([]http.Header, count, allocator)

	if failure != nil {
		delete(storage, allocator)
		return false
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

	st.request.trailers, st.trailer_storage = headers, storage

	return true
}

h2_headers_clone :: proc(
	headers: []http.Header,
	allocator: mem.Allocator,
) -> ([]http.Header, []u8, bool) {
	if len(headers) == 0 {
		return nil, nil, true
	}

	bytes := 0

	for header in headers {
		bytes += len(header.name) + len(header.value)
	}

	storage, failed := make([]u8, bytes, allocator)

	if failed != nil {
		return nil, nil, false
	}

	result, failure := make([]http.Header, len(headers), allocator)

	if failure != nil {
		delete(storage, allocator)
		return nil, nil, false
	}

	at := 0

	for header, i in headers {
		name_at := at
		at += copy(storage[at:], header.name)
		value_at := at
		at += copy(storage[at:], header.value)
		result[i] = { string(storage[name_at:value_at]), string(storage[value_at:at]) }
	}

	return result, storage, true
}

h2_headers_free :: proc(headers: ^[]http.Header, storage: ^[]u8, allocator: mem.Allocator) {
	if headers^ != nil {
		delete(headers^, allocator)
	}

	if storage^ != nil {
		delete(storage^, allocator)
	}

	headers^, storage^ = nil, nil
}

h2_server_stream_deadline :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> Deadline {
	if st.request.closed || st.tunnel != nil {
		return {}
	}

	d := &s._driver

	if !st.input.end && h2_server_unanswered(st) {
		return h2_driver_after(d, s._config.body_timeout)
	}

	if st.deadline_set {
		return st.deadline_fixed
	}

	if st.head_sent || st.answered {
		return h2_driver_after(d, s._config.response_idle_timeout)
	}

	return h2_driver_after(d, s._config.response_timeout)
}

h2_server_close :: proc(s: ^H2_Server, st: ^H2_Server_Stream, reset: bool) {
	if st.request.closed {
		return
	}

	d := &s._driver
	st.request.closed, st.request.reset = true, reset
	h2_server_mark(st)
	h2_server_unschedule(s, st)
	h2_server_unanswer(st)
	st.deadline = {}
	h2_input_discard(d, &st.input)
	if state := st.tunnel; state != nil && !state.closed {
		state.closed = true
		if reset && !state.remote_reset {
			state.reset_sent = true
		}

		h2_input_discard(d, &state.input)
	}

	st.remembered = h2_driver_remember(d, st.handle)
	d.idle_deadline = h2_driver_idle(d)
}

h2_server_tunnel_reason :: proc(st: ^H2_Server_Stream) {
	if t := st.tunnel; t != nil && t.remote_reset && st.reason == nil {
		st.reason = .Peer_Reset
	}
}

h2_server_close_all :: proc(s: ^H2_Server, fallback: Error = .Handle_Closed) {
	for st in h2_server_slots(s) {
		if st != nil && !st.request.closed {
			if t := st.tunnel; t != nil && t.closed && !t.remote_reset && !t.reset_sent {
				h2_server_close(s, st, false)
				continue
			}

			h2_server_tunnel_reason(st)
			if s._driver.engine_ready && !s._driver.aborted {
				_ = http2.connection_reset(&s._driver.engine, st.handle, .Cancel)
			}

			if st.reason == nil {
				st.reason = s._driver.error if s._driver.error != nil else fallback
			}

			h2_server_close(s, st, true)
		}
	}
}

h2_server_slots :: proc(s: ^H2_Server) -> []^H2_Server_Stream {
	return s._requests[:s._high]
}

h2_server_release :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	assert(s._requests[st.slot] == st)
	s._requests[st.slot] = nil
	s._slot_from = min(s._slot_from, st.slot)

	for s._high > 0 && s._requests[s._high - 1] == nil {
		s._high -= 1
	}

	if !st.remembered {
		h2_driver_remember(&s._driver, st.handle)
	}

	h2_server_free_stream(s, st)
}

h2_server_free_stream :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	d := &s._driver
	h2_server_unschedule(s, st)
	if slot := int(st.handle.slot); slot < len(s._by_slot) && s._by_slot[slot] == st {
		s._by_slot[slot] = nil
	}

	if st.rate_begun {
		s._rated -= 1
	}

	if st.deferred_begun {
		deferred_destroy(&st.deferred)
		st.deferred_begun = false
		s._deferred -= 1
	}

	h2_input_discard(d, &st.input)
	if st.tunnel != nil {
		h2_tunnel_release(d, st.tunnel)
		st.tunnel = nil
	}

	allocator := st.request.allocator
	st.request.headers = nil
	h2_server_unanswer(st)

	if allocator.procedure != nil {
		h2_headers_free(&st.request.trailers, &st.trailer_storage, allocator)
		h2_headers_free(&st.response_trailers, &st.response_trailer_storage, allocator)
	}

	budget.binding_release(&st.binding)
	if budget.managed(st.request.scope) {
		budget.release_scope(&st.request.scope)
	}

	h2_server_stream_unpin(st)
}

h2_server_blocks :: proc(s: ^H2_Server) -> ^budget.Block_Pool {
	if s._blocks != nil {
		return s._blocks
	}

	config := budget.Block_Pool_Config {
		block_bytes = REQUEST_BLOCK_BYTES,
		keep        = H2_SPARE_BLOCKS,
		backing     = s._driver.allocator,
	}

	error: budget.Allocator_Error
	s._own_blocks, error = budget.block_pool_create(config, s._driver.allocator)

	if error != .None {
		return nil
	}

	s._blocks = s._own_blocks
	return s._blocks
}

h2_server_blocks_destroy :: proc(s: ^H2_Server) {
	budget.block_pool_release(&s._own_blocks, s._driver.allocator)
	s._blocks = nil
}

h2_server_request_bytes :: proc(s: ^H2_Server) -> int {
	if s._config.request_bytes > 0 {
		return s._config.request_bytes
	}

	return H1_DEFAULT_REQUEST_BYTES
}

h2_server_stream_new :: proc(s: ^H2_Server) -> ^H2_Server_Stream {
	pool := h2_server_blocks(s)

	if pool == nil {
		return nil
	}

	assert(pool.block_bytes >= budget.ARENA_BLOCK_HEADER + size_of(H2_Server_Stream))
	scope, unscoped := h2_server_request_scope(s)

	if unscoped != .None {
		return nil
	}

	arena: budget.Arena
	limit := h2_server_request_bytes(s) + 2 * pool.block_bytes

	if budget.arena_init(&arena, pool, scope, limit, &s._tally) != .None {
		budget.release_scope(&scope)
		return nil
	}

	size, alignment := size_of(H2_Server_Stream), align_of(H2_Server_Stream)
	record, failed := budget.arena_alloc(&arena, size, alignment)

	if failed != nil {
		budget.arena_destroy(&arena)
		budget.release_scope(&scope)
		return nil
	}

	assert(rawptr(raw_data(record)) == rawptr(uintptr(arena.first) + budget.ARENA_BLOCK_HEADER))
	st := cast(^H2_Server_Stream)raw_data(record)
	st.arena = arena
	st.request.scope = scope
	st.pins = 1
	return st
}

h2_server_request_scope :: proc(s: ^H2_Server) -> (budget.Scope, budget.Scope_Error) {
	connection := s._driver.scope

	if !budget.managed(connection) {
		return {}, .None
	}

	if limits := s._config.request_limits; limits != {} {
		return budget.create_child(connection, limits)
	}

	return budget.retain_scope(connection)
}

h2_server_stream_pin :: proc(st: ^H2_Server_Stream) {
	assert(st.pins > 0)
	st.pins += 1
}

h2_server_stream_unpin :: proc(st: ^H2_Server_Stream) {
	if st.arena.pool == nil {
		return
	}

	assert(st.pins > 0)
	st.pins -= 1

	if st.pins > 0 {
		return
	}

	assert(st.store == nil || st.store.arena.pool == nil, "an answer outlives its request")
	arena := st.arena
	budget.arena_destroy(&arena)
}

h2_server_body_release :: proc(storage: []u8, user: rawptr) {
	h2_server_stream_unpin(cast(^H2_Server_Stream)user)
}

h2_server_frame_release :: proc(storage: []u8, user: rawptr) {
	piece := cast(^Exchange_Piece)user
	store := piece.store
	st := cast(^H2_Server_Stream)store.owner
	exchange_store_frame_left(piece)

	if store.room && st.exchange != nil {
		h2_server_wake(st)
	}

	h2_server_stream_unpin(st)
}

h2_request_allocator :: proc(request: ^H2_Request) -> mem.Allocator {
	st := container_of(request, H2_Server_Stream, "request")

	assert(st.server != nil)
	st.guard = { arena = &st.arena, check = h2_request_allocator_check, user = st.server }
	return budget.arena_guarded_allocator(&st.guard)
}

h2_request_allocator_check :: proc(guard: ^Budget_Arena_Guard) -> bool {
	s := cast(^H2_Server)guard.user

	ensure(is_current_task(s._driver.task), "async: request_allocator used off the request's task")
	return true
}

h2_request_storage :: proc(request: ^H2_Request, size, alignment: int) -> rawptr {
	st := container_of(request, H2_Server_Stream, "request")

	if st.arena.pool == nil {
		return nil
	}

	storage, failed := budget.arena_alloc(&st.arena, size, alignment, false)

	if failed != nil {
		return nil
	}

	return raw_data(storage)
}

h2_server_refused :: proc(st: ^H2_Server_Stream) {
	st.waits_output, st.server._waits_output = true, true
}

h2_server_refused_wake :: proc(s: ^H2_Server) {
	if !s._waits_output || h2_driver_refuses(&s._driver) {
		return
	}

	s._waits_output = false

	for st in h2_server_slots(s) {
		if st != nil && st.waits_output {
			h2_server_wake(st)
		}
	}
}

h2_server_mark :: proc(st: ^H2_Server_Stream) {
	h2_server_ready(st)
	h2_server_wake(st)
}

h2_server_wake :: proc(st: ^H2_Server_Stream) {
	st.dirty = true

	if st.queued {
		return
	}

	s := st.server
	st.queued = true
	st.dirty_next = nil

	if s._dirty_tail == nil {
		s._dirty_head = st
	} else {
		s._dirty_tail.dirty_next = st
	}

	s._dirty_tail = st
}

h2_server_unmark :: proc(s: ^H2_Server) -> ^H2_Server_Stream {
	st := s._dirty_head

	if st == nil {
		return nil
	}

	s._dirty_head = st.dirty_next

	if s._dirty_head == nil {
		s._dirty_tail = nil
	}

	st.queued, st.dirty_next = false, nil
	return st
}

h2_server_run_handlers :: proc(s: ^H2_Server) -> bool {
	progress := false
	s._fresh = 0

	if s._high == 0 {
		return false
	}

	h2_server_rate_accounts(s, false)
	defer {
		if progress {
			h2_driver_forget_clock(&s._driver)
		}

		h2_server_rate_accounts(s, true)
	}

	if s._deferred > 0 {
		for st in h2_server_slots(s) {
			if st != nil && st.deferred_begun && deferred_poll(&st.deferred) {
				h2_server_mark(st)
			}
		}
	}

	h2_server_refused_wake(s)
	s._passes += 1
	pass := s._passes
	later_head, later_tail: ^H2_Server_Stream

	for st := h2_server_unmark(s); st != nil; st = h2_server_unmark(s) {
		if st.visited == pass {
			if later_tail == nil {
				later_head = st
			} else {
				later_tail.dirty_next = st
			}

			later_tail = st
			st.queued = true
			continue
		}

		if st.unhandled {
			if st.request.closed {
				h2_server_release(s, st)
				progress = true
			}

			continue
		}

		if !st.dirty {
			continue
		}

		st.dirty, st.waits_output = false, false
		st.visited = pass
		progress = true
		if st.request.closed {
			h2_server_tunnel_closed_step(s, st)
		}

		released := false

		for call in 0 ..< H2_HANDLER_YIELDS {
			h2_driver_forget_clock(&s._driver)

			exchange_store_heard(st.store)
			s._handling = true
			result := s._handler(s, &st.request, s._user)
			s._handling = false

			if result == .Done {
				if !st.request.closed {
					st.exchange = nil
					if s._driver.engine_ready {
						_ = http2.connection_reset(&s._driver.engine, st.handle, .Cancel)
					}

					h2_server_close(s, st, true)
				}

				h2_server_dirty_remove(s, st)
				h2_server_release(s, st)
				released = true
				break
			}

			if result == .Waiting || st.waits_output {
				break
			}

			if call == H2_HANDLER_YIELDS - 1 {
				h2_server_wake(st)
				s._driver.yield = true
			}
		}

		if !released && (h2_server_exchange_ready(st) || h2_server_body_rated(s, st)) {
			h2_server_ready(st)
		}
	}

	if later_head != nil {
		later_tail.dirty_next = s._dirty_head
		s._dirty_head = later_head

		if s._dirty_tail == nil {
			s._dirty_tail = later_tail
		}
	}

	return progress
}

h2_server_dirty_remove :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	if !st.queued {
		return
	}

	prior: ^H2_Server_Stream

	for at := s._dirty_head; at != nil; at = at.dirty_next {
		if at == st {
			if prior == nil {
				s._dirty_head = at.dirty_next
			} else {
				prior.dirty_next = at.dirty_next
			}

			if s._dirty_tail == at {
				s._dirty_tail = prior
			}

			break
		}

		prior = at
	}

	st.queued, st.dirty_next = false, nil
}

h2_server_tunnel_closed_step :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	state := st.tunnel

	if state == nil || state.step == nil {
		return
	}

	for _ in 0 ..< H2_HANDLER_YIELDS {
		if state.step(&state.view, state.step_user) != .Yield {
			break
		}
	}

	state.step, state.step_user = nil, nil
	state.wake_at = {}
}

h2_server_outputs :: proc(s: ^H2_Server) -> bool {
	if s._high == 0 {
		return false
	}

	h2_server_due_take(s)
	h2_server_tunnels_poll(s)
	progress := h2_server_credit_wake(s)
	h2_server_pool_wake(s, true)
	count := s._ready_count

	for _ in 0 ..< count {
		st := h2_server_ready_take(s)

		if st == nil {
			break
		}

		if h2_server_visit(s, st) {
			progress = true
		}

		if st.tunnel == nil {
			h2_server_pool_unwake(s, st)
		}

		if !st.ready && !st.request.closed {
			h2_server_due_file(s, st)
		}
	}

	if h2_server_pool_wake(s, false) {
		progress = true
	}

	when ODIN_TEST {
		h2_server_ready_check(s)
	}

	return progress
}

h2_server_visit :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> bool {
	assert(!st.ready)
	d := &s._driver
	s._visits += 1

	if st.request.closed {
		return false
	}

	h2_server_credit_leave(s, st)

	if st.tunnel != nil {
		if !st.tunnel.closed {
			return false
		}

		h2_server_tunnel_reason(st)
		h2_server_close(s, st, st.tunnel.remote_reset || st.tunnel.reset_sent)
		return true
	}

	progress := false

	if !st.answered && !st.head_sent && st.exchange != nil {
		if _, have := exchange_head(st.exchange); have {
			st.answered = true
			st.deadline_pending = false
			st.deadline = h2_server_stream_deadline(s, st)
		}
	}

	if st.deadline_pending {
		st.deadline_pending = false
		st.deadline = h2_server_stream_deadline(s, st)
	}

	output, read := h2_server_output_moved(s, st)
	fixed := st.deadline_set && st.deadline == st.deadline_fixed
	rechecked := false

	if st.deadline != {} &&
	   st.deadline != st.deadline_checked &&
	   !fixed &&
	   h2_driver_expired(d, st.deadline) {
		st.deadline_checked = st.deadline
		rechecked = true
		progress = true
		h2_server_ready(st)
	}

	if !rechecked &&
	   st.deadline != {} &&
	   h2_driver_expired(d, st.deadline) &&
	   !st.input.end &&
	   h2_server_unanswered(st) &&
	   !st.oversized {
		st.answer = 408
		h2_server_oversized(s, st)
		st.reason = .Deadline_Exceeded
		st.deadline = h2_server_stream_deadline(s, st)
		progress = true
	}

	if !rechecked && st.deadline != {} && h2_driver_expired(d, st.deadline) ||
	   !h2_server_body_rate(s, st) {
		_ = http2.connection_reset(&d.engine, st.handle, .Cancel)
		st.reason = .Deadline_Exceeded
		h2_server_close(s, st, true)
		return true
	}

	if h2_server_body_rated(s, st) {
		h2_server_ready(st)
	}

	known := &output if read else nil

	for step in 0 ..< H2_OUTPUT_STEPS {
		wait := H2_Server_Wait.None
		stepped := h2_server_output(s, st, &wait, known)
		known = nil

		if stepped {
			progress = true
		}

		switch wait {
		case .None:
		case .Pool:
			h2_server_pool_park(s, st)
		case .Credit:
			h2_server_credit_park(s, st)
		}

		if !stepped || wait != .None || st.request.closed || st.final_sent {
			break
		}

		if step == H2_OUTPUT_STEPS - 1 {
			h2_server_ready(st)
		}
	}

	if read && !st.request.closed {
		h2_server_output_held(s, st, output)
	}

	return progress
}

h2_server_output_held :: proc(s: ^H2_Server, st: ^H2_Server_Stream, output: http2.Stream_Output) {
	assert(st.sent >= output.data_sent, "more of a response left than it queued")

	if st.credit_wait.awaited != .None { return }
	if st.sent == output.data_sent { return }

	h2_server_credit_awaits(s, st, .Connection, output)
}

h2_server_body_rated :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> bool {
	rate := s._config.body_min_rate if st.rate_override == 0 else st.rate_override

	return rate >= 0 && !st.input.end && st.tunnel == nil && !st.oversized
}

h2_server_exchange_ready :: proc(st: ^H2_Server_Stream) -> bool {
	if st.head != nil || st.pieces.piece != nil {
		return true
	}

	x := st.exchange

	if x == nil {
		return h2_server_trailers_wait(st)
	}

	if x.state != .Producing && x.state != .Finishing {
		return true
	}

	if !st.head_sent {
		_, have := exchange_head(x)

		return have
	}

	return exchange_store_waits(st.store) || x.state == .Finishing
}

h2_server_ready :: proc(st: ^H2_Server_Stream) {
	if st.request.closed || st.ready {
		return
	}

	s := st.server
	st.ready = true
	st.ready_prev, st.ready_next = s._ready_tail, nil

	if s._ready_tail == nil {
		s._ready_head = st
	} else {
		s._ready_tail.ready_next = st
	}

	s._ready_tail = st
	s._ready_count += 1
}

h2_server_unready :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	if !st.ready {
		return
	}

	assert(s._ready_count > 0)

	if st.ready_prev == nil {
		s._ready_head = st.ready_next
	} else {
		st.ready_prev.ready_next = st.ready_next
	}

	if st.ready_next == nil {
		s._ready_tail = st.ready_prev
	} else {
		st.ready_next.ready_prev = st.ready_prev
	}

	st.ready, st.ready_prev, st.ready_next = false, nil, nil
	s._ready_count -= 1
}

h2_server_ready_take :: proc(s: ^H2_Server) -> ^H2_Server_Stream {
	st := s._ready_head

	if st != nil {
		h2_server_unready(s, st)
	}

	return st
}

h2_server_unschedule :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	h2_server_unready(s, st)
	h2_server_due_remove(s, st)
	h2_server_pool_leave(s, st)
	h2_server_pool_unwake(s, st)
	h2_server_credit_leave(s, st)
}

h2_server_pool_park :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	assert(!st.request.closed)
	assert(st.credit == .None)
	kept := st.pool_woken || st.pool_kept
	h2_server_pool_unwake(s, st)

	if st.pool_wait {
		assert(!st.pool_kept)
		return
	}

	st.pool_wait = true
	st.pool_kept = false
	s._pool_count += 1

	if !kept {
		s._pool_tickets += 1
		st.pool_ticket = s._pool_tickets
		st.pool_prev, st.pool_next = s._pool_tail, nil

		if s._pool_tail == nil {
			s._pool_head = st
		} else {
			s._pool_tail.pool_next = st
		}

		s._pool_tail = st
		return
	}

	after: ^H2_Server_Stream
	at := s._pool_head

	for at != nil && at.pool_ticket < st.pool_ticket {
		after = at
		at = at.pool_next
	}

	st.pool_prev, st.pool_next = after, at

	if after == nil {
		s._pool_head = st
	} else {
		after.pool_next = st
	}

	if at == nil {
		s._pool_tail = st
	} else {
		at.pool_prev = st
	}
}

h2_server_pool_leave :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	if !st.pool_wait {
		return
	}

	assert(s._pool_count > 0)

	if st.pool_prev == nil {
		s._pool_head = st.pool_next
	} else {
		st.pool_prev.pool_next = st.pool_next
	}

	if st.pool_next == nil {
		s._pool_tail = st.pool_prev
	} else {
		st.pool_next.pool_prev = st.pool_prev
	}

	st.pool_wait, st.pool_prev, st.pool_next = false, nil, nil
	s._pool_count -= 1
}

h2_server_pool_wake :: proc(s: ^H2_Server, reclaim: bool) -> bool {
	if reclaim {
		for s._pool_tunnels != nil {
			h2_server_pool_unwake(s, s._pool_tunnels)
		}
	}

	head := s._pool_head

	if head == nil {
		return false
	}

	output, ok := http2.connection_stream_output(&s._driver.engine, head.handle)
	assert(ok, "a pool waiter's stream is gone from the engine")

	free := output.pool_free - s._pool_woken
	count := 0

	for free > 0 && s._pool_head != nil {
		st := s._pool_head

		if st.tunnel != nil && h2_server_pool_held(s, st) {
			h2_server_pool_hold(s, st, false)
			continue
		}

		h2_server_pool_leave(s, st)
		st.pool_woken = true
		s._pool_woken += 1
		free -= 1
		count += 1

		if st.tunnel == nil {
			h2_server_ready_woken(st)
			continue
		}

		st.pool_prev, st.pool_next = nil, s._pool_tunnels
		if s._pool_tunnels != nil {
			s._pool_tunnels.pool_prev = st
		}

		s._pool_tunnels = st
		st.tunnel.dirty = true
	}

	return count > 0
}

h2_server_pool_held :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> bool {
	assert(st.tunnel != nil)
	output, ok := http2.connection_stream_output(&s._driver.engine, st.handle)
	assert(ok, "a pool waiter's stream is gone from the engine")

	return h2_tunnel_blocked(st.tunnel, output)
}

h2_server_pool_unwake :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	if !st.pool_woken {
		return
	}

	st.pool_woken = false
	s._pool_woken -= 1
	assert(s._pool_woken >= 0)

	if st.tunnel == nil {
		return
	}

	if st.pool_prev == nil {
		s._pool_tunnels = st.pool_next
	} else {
		st.pool_prev.pool_next = st.pool_next
	}

	if st.pool_next != nil {
		st.pool_next.pool_prev = st.pool_prev
	}

	st.pool_prev, st.pool_next = nil, nil
}

h2_server_pool_barrier :: proc(s: ^H2_Server) -> bool {
	return s._pool_count > 0 || s._pool_woken > 0
}

h2_server_credit_park :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	assert(!st.request.closed)
	assert(st.tunnel == nil)
	assert(st.credit == .None)
	assert(st.credit_least > 0)
	output, ok := http2.connection_stream_output(&s._driver.engine, st.handle)
	assert(ok)
	assert(min(output.window, output.connection_window) < st.credit_least)

	if st.pool_wait || st.pool_woken {
		st.pool_kept = true
	}

	h2_server_pool_leave(s, st)
	h2_server_pool_unwake(s, st)

	if output.window < st.credit_least {
		st.credit = .Stream
		h2_server_credit_awaits(s, st, .Stream, output)
		return
	}

	h2_server_credit_awaits(s, st, .Connection, output)

	if s._credit_count == 0 || st.credit_least < s._credit_least {
		s._credit_least = st.credit_least
	}

	st.credit = .Connection
	st.credit_prev, st.credit_next = s._credit_tail, nil

	if s._credit_tail == nil {
		s._credit_head = st
	} else {
		s._credit_tail.credit_next = st
	}

	s._credit_tail = st
	s._credit_count += 1
}

h2_server_credit_leave :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	credit := st.credit
	st.credit = .None

	if st.credit_wait.awaited != .None {
		h2_credit_wait_leave(&st.credit_wait, h2_driver_now(&s._driver).at)
	}

	if credit != .Connection {
		assert(st.credit_prev == nil && st.credit_next == nil)
		return
	}

	assert(s._credit_count > 0)

	if st.credit_prev == nil {
		s._credit_head = st.credit_next
	} else {
		st.credit_prev.credit_next = st.credit_next
	}

	if st.credit_next == nil {
		s._credit_tail = st.credit_prev
	} else {
		st.credit_next.credit_prev = st.credit_prev
	}

	st.credit_prev, st.credit_next = nil, nil
	s._credit_count -= 1
}

h2_server_credit_wake :: proc(s: ^H2_Server) -> bool {
	head := s._credit_head

	if head == nil {
		return false
	}

	output, ok := http2.connection_stream_output(&s._driver.engine, head.handle)
	assert(ok)

	if output.connection_window < s._credit_least {
		return false
	}

	count := 0

	for s._credit_head != nil {
		st := s._credit_head
		assert(st.credit == .Connection)
		h2_server_credit_leave(s, st)
		h2_server_ready(st)
		count += 1
	}

	assert(s._credit_count == 0)
	return count > 0
}

h2_server_ready_woken :: proc(st: ^H2_Server_Stream) {
	assert(st.pool_woken && !st.pool_wait && !st.request.closed)
	s := st.server
	h2_server_unready(s, st)
	h2_server_due_remove(s, st)
	before: ^H2_Server_Stream
	at := s._ready_head

	for at != nil && at.pool_woken && at.pool_ticket < st.pool_ticket {
		before = at
		at = at.ready_next
	}

	st.ready = true
	st.ready_prev, st.ready_next = before, at

	if before == nil {
		s._ready_head = st
	} else {
		before.ready_next = st
	}

	if at == nil {
		s._ready_tail = st
	} else {
		at.ready_prev = st
	}

	s._ready_count += 1
}

h2_server_pool_admit :: proc(
	owner: rawptr,
	state: ^H2_Tunnel_State,
	room, wants, blocked: bool,
) -> bool {
	s := cast(^H2_Server)owner
	st := cast(^H2_Server_Stream)state.owner

	if st.request.closed {
		return room && !blocked
	}

	if blocked {
		h2_server_pool_hold(s, st, wants)
		return false
	}

	if room && (st.pool_woken || !h2_server_pool_barrier(s)) {
		return true
	}

	if wants || st.pool_kept {
		h2_server_pool_park(s, st)
	}

	return false
}

h2_server_pool_hold :: proc(s: ^H2_Server, st: ^H2_Server_Stream, wants: bool) {
	assert(st.tunnel != nil)
	assert(st.credit == .None)

	if st.pool_wait || st.pool_woken {
		st.pool_kept = true
	} else if wants && !st.pool_kept {
		s._pool_tickets += 1
		st.pool_ticket = s._pool_tickets
		st.pool_kept = true
	}

	h2_server_pool_leave(s, st)
	h2_server_pool_unwake(s, st)
}

h2_server_pool_took :: proc(owner: rawptr, state: ^H2_Tunnel_State) {
	st := cast(^H2_Server_Stream)state.owner
	h2_server_pool_unwake(cast(^H2_Server)owner, st)
	st.pool_kept = false
}

h2_server_output_watch :: proc(user: rawptr, stream: http2.Stream_Handle) {
	s := cast(^H2_Server)user
	slot := int(stream.slot)

	if slot >= len(s._by_slot) {
		return
	}

	if st := s._by_slot[slot]; st != nil && st.handle == stream {
		h2_server_ready(st)
	}
}

h2_server_tunnels_poll :: proc(s: ^H2_Server) {
	for state in h2_driver_tunnel_slots(&s._driver) {
		if state == nil || !state.closed {
			continue
		}

		if st := cast(^H2_Server_Stream)state.owner; st != nil && st.tunnel == state {
			h2_server_ready(st)
		}
	}
}

h2_server_slot_set :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	slot := int(st.handle.slot)
	assert(slot >= 0 && slot < len(s._by_slot))
	s._by_slot[slot] = st
}

h2_server_due_key :: proc(s: ^H2_Server, deadline: Deadline) -> i64 {
	if s._driver.runtime == nil || deadline.epoch != s._driver.runtime.epoch {
		return min(i64)
	}

	return deadline.at
}

h2_server_due_file :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	assert(!st.ready && !st.request.closed)
	due := h2_earlier(st.deadline, st.rate_check)

	if due == {} {
		h2_server_due_remove(s, st)
		return
	}

	if st.due_at != 0 {
		if st.due == due {
			return
		}

		later := h2_server_due_key(s, due) > h2_server_due_key(s, st.due)
		st.due = due

		if later {
			h2_server_due_down(s, st.due_at - 1)
		} else {
			h2_server_due_up(s, st.due_at - 1)
		}

		return
	}

	assert(s._due_count < len(s._due))
	st.due = due
	s._due[s._due_count] = st
	s._due_count += 1
	st.due_at = s._due_count
	h2_server_due_up(s, s._due_count - 1)
}

h2_server_due_remove :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	if st.due_at == 0 {
		return
	}

	i := st.due_at - 1
	assert(s._due[i] == st)
	st.due_at, st.due = 0, {}
	s._due_count -= 1
	last := s._due[s._due_count]
	s._due[s._due_count] = nil

	if i < s._due_count {
		h2_server_due_set(s, i, last)
		h2_server_due_up(s, i)
		h2_server_due_down(s, i)
	}
}

h2_server_due_set :: proc(s: ^H2_Server, i: int, st: ^H2_Server_Stream) {
	s._due[i] = st
	st.due_at = i + 1
}

h2_server_due_less :: proc(s: ^H2_Server, a, b: ^H2_Server_Stream) -> bool {
	return h2_server_due_key(s, a.due) < h2_server_due_key(s, b.due)
}

h2_server_due_up :: proc(s: ^H2_Server, at: int) {
	i := at

	for i > 0 {
		parent := (i - 1) / 2

		if !h2_server_due_less(s, s._due[i], s._due[parent]) {
			break
		}

		child := s._due[i]
		h2_server_due_set(s, i, s._due[parent])
		h2_server_due_set(s, parent, child)
		i = parent
	}
}

h2_server_due_down :: proc(s: ^H2_Server, at: int) {
	i := at

	for {
		least := i
		left, right := 2 * i + 1, 2 * i + 2

		if left < s._due_count && h2_server_due_less(s, s._due[left], s._due[least]) {
			least = left
		}

		if right < s._due_count && h2_server_due_less(s, s._due[right], s._due[least]) {
			least = right
		}

		if least == i {
			break
		}

		parent := s._due[i]
		h2_server_due_set(s, i, s._due[least])
		h2_server_due_set(s, least, parent)
		i = least
	}
}

h2_server_due_take :: proc(s: ^H2_Server) {
	d := &s._driver
	s._due_clock = h2_driver_now(d) if d.runtime != nil else {}

	for s._due_count > 0 && h2_driver_expired(d, s._due[0].due) {
		st := s._due[0]
		h2_server_due_remove(s, st)
		h2_server_ready(st)
	}
}

h2_server_ready_check :: proc(s: ^H2_Server) {
	d := &s._driver
	taken := s._due_clock
	on_list := 0

	for st in s._requests[:min(s._slot_from, len(s._requests))] {
		assert(st != nil, "every slot below _slot_from is in use")
	}

	for st, slot in h2_server_slots(s) {
		if st == nil {
			continue
		}

		assert(st.request.id._slot == slot || st.request.id == {}, "a request's id names its slot")
		if st.handle.stream_id != 0 && int(st.handle.slot) < len(s._by_slot) {
			entry := s._by_slot[st.handle.slot]

			if entry != st {
				assert(st.remembered, "a request is found by its stream")
				assert(entry == nil || entry.handle != st.handle, "a slot holds one stream")
			}
		}
	}

	for at := s._ready_head; at != nil; at = at.ready_next {
		assert(at.ready && !at.request.closed, "the ready list holds an open request")
		on_list += 1
	}

	assert(on_list == s._ready_count, "the ready list counts what it holds")
	assert(s._due_count <= len(s._due), "the deadline heap holds what fits")

	for i in 0 ..< s._due_count {
		st := s._due[i]
		assert(st != nil && st.due_at == i + 1, "a heap entry knows its place")
		assert(st.due != {}, "a heap entry has a time")
		assert(!st.request.closed, "a heap entry is an open request")
		if i > 0 {
			parent := s._due[(i - 1) / 2]
			assert(
				h2_server_due_key(s, parent.due) <= h2_server_due_key(s, st.due),
				"the deadline heap is in order",
			)
		}
	}

	for st in h2_server_slots(s) {
		if st == nil {
			continue
		}

		if st.due_at != 0 {
			assert(
				st.due_at <= s._due_count && s._due[st.due_at - 1] == st,
				"a request's heap place holds it",
			)
		} else {
			assert(st.due == {}, "a request without a heap entry keeps no time")
		}

		if st.ready || st.request.closed {
			continue
		}

		due := h2_earlier(st.deadline, st.rate_check)

		if due != {} {
			assert(st.due_at != 0, "a request with a deadline is off the ready list and the heap")
			assert(
				h2_server_due_key(s, st.due) <= h2_server_due_key(s, due),
				"a deadline comes before its entry in the heap",
			)
			assert(
				taken == {} || h2_server_due_key(s, st.due) > taken.at,
				"a request off the ready list is due",
			)
		}

		assert(!h2_server_body_rated(s, st), "a measured body is off the ready list")
		assert(st.tunnel == nil || !st.tunnel.closed, "a closed tunnel is off the ready list")

		output, ok := http2.connection_stream_output(&d.engine, st.handle)

		if !ok {
			assert(st.handle.owner_id == 0, "an open request's stream is gone from the engine")
			continue
		}

		if st.head_sent {
			held := output.chunks + output.frames
			assert(
				held >= st.output_held && output.data_sent <= st.output_sent,
				"a request whose output moved is off the ready list",
			)
		}

		if st.pool_wait && st.tunnel == nil {
			assert(
				st.head_sent && !st.final_sent && h2_server_exchange_ready(st),
				"a pool waiter has no body chunk to send",
			)
		}

		assert(st.tunnel == nil || !st.pool_wait || !st.tunnel.closed, "a closed tunnel waits")

		assert(
			st.credit_wait.awaited != .Stream || st.credit == .Stream,
			"a request is charged for a stream window it does not wait for",
		)

		switch st.credit {
		case .None:
		case .Stream:
			assert(output.window < st.credit_least, "a request waits for a stream window it has")
		case .Connection:
			assert(
				output.connection_window < st.credit_least,
				"a request waits for a connection window it has",
			)
		}

		if st.credit != .None {
			assert(st.tunnel == nil, "a tunnel waits for credit on the server's lists")
			assert(!st.pool_wait && !st.pool_woken, "a credit waiter waits for a chunk")
			assert(
				st.head_sent && !st.final_sent && h2_server_exchange_ready(st),
				"a credit waiter has no body chunk to send",
			)
		}

		own := output.frames > 0 || output.chunks > 0 || output.end
		steps := st.final_sent || st.oversized || h2_server_exchange_ready(st)
		assert(
			!steps || own || st.pool_wait || st.credit != .None,
			"a request with a step to take is off the ready list with nothing to bring it back",
		)
	}

	h2_server_pool_check(s)
	h2_server_credit_check(s)
}

h2_server_credit_check :: proc(s: ^H2_Server) {
	waiting := 0
	prior: ^H2_Server_Stream

	for at := s._credit_head; at != nil; at = at.credit_next {
		assert(at.credit == .Connection && !at.request.closed, "a credit waiter is an open request")
		assert(at.credit_prev == prior, "the credit waiters are linked both ways")
		assert(at.credit_least >= s._credit_least, "a credit waiter waits for less than counted")
		prior = at
		waiting += 1
	}

	assert(prior == s._credit_tail && waiting == s._credit_count, "the credit waiters are counted")

	if waiting == 0 {
		return
	}

	output, ok := http2.connection_stream_output(&s._driver.engine, s._credit_head.handle)
	assert(ok, "a credit waiter's stream is gone from the engine")
	assert(
		output.connection_window < s._credit_least,
		"the connection's window reached what requests wait for",
	)
}

h2_server_pool_check :: proc(s: ^H2_Server) {
	waiting := 0
	prior: ^H2_Server_Stream

	for at := s._pool_head; at != nil; at = at.pool_next {
		assert(at.pool_wait && !at.request.closed, "a pool waiter is an open request")
		assert(at.pool_prev == prior, "the pool waiters are linked both ways")
		prior = at
		waiting += 1
	}

	assert(prior == s._pool_tail && waiting == s._pool_count, "the pool waiters are counted")
	woken := 0

	for at := s._ready_head; at != nil; at = at.ready_next {
		if at.pool_woken && at.tunnel == nil {
			woken += 1
		}
	}

	for at := s._pool_tunnels; at != nil; at = at.pool_next {
		assert(at.pool_woken && at.tunnel != nil && !at.pool_wait, "a woken tunnel waits its turn")
		woken += 1
	}

	assert(woken == s._pool_woken, "the woken waiters are counted")

	if waiting == 0 {
		return
	}

	output, ok := http2.connection_stream_output(&s._driver.engine, s._pool_head.handle)
	assert(ok, "a pool waiter's stream is gone from the engine")
	assert(output.pool_free <= woken, "a free pool chunk is left while requests wait for one")
}

h2_server_output_pieces :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
	output: http2.Stream_Output,
	wait: ^H2_Server_Wait,
) -> bool {
	d := &s._driver
	frame := d.limits.frame_payload_bytes
	x := st.exchange
	pieces := st.pieces if x == nil else st.store.unsent
	left := budget.arena_pieces_left(pieces, frame + 1)
	assert(left > 0 && st.head_sent && !st.final_sent)
	open := min(output.window, output.connection_window)
	least := min(i64(http2.data_frame_min_effective(d.limits)), i64(left))

	if open < least {
		st.credit_least = least
		wait^ = .Credit
		return false
	}

	if !output.room || h2_server_pool_barrier(s) && !st.pool_woken {
		wait^ = .Pool
		return false
	}

	amount := min(left, frame, int(open))
	complete := x == nil || x.state == .Finishing
	last := amount == left && complete && len(st.response_trailers) == 0
	part := budget.arena_pieces_part(pieces)
	after := http2.Data_Rest{ pieces.piece.next, max(0, left - len(part)) }
	first, rest := http2.data_range(part, after, 0, amount)
	chunk := owned.Chunk {
		data      = first,
		storage   = first,
		release   = h2_server_body_release,
		user_data = st,
	}

	begins: ^Exchange_Piece

	if x != nil {
		begins = cast(^Exchange_Piece)pieces.piece
		begins.frames += 1
		chunk.release, chunk.user_data = h2_server_frame_release, begins
	}

	h2_server_stream_pin(st)
	sent := http2.connection_send_data(
		&d.engine,
		st.handle,
		&chunk,
		last,
		{ release_frees_storage = true },
		rest,
	)

	if sent != nil {
		st.pins -= 1
		assert(st.pins > 0)
		if begins != nil {
			begins.frames -= 1
		}

		if sent == http2.HTTP2_Error.Limit_Exceeded {
			d.yield = true
			wait^ = .Pool
			return false
		}

		_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
		h2_server_close(s, st, true)
		return true
	}

	h2_server_pool_unwake(s, st)
	st.pool_kept = false
	st.sent += i64(amount)
	st.final_sent = last

	if x == nil {
		budget.arena_pieces_skip(&st.pieces, amount)
	} else {
		exchange_store_skip(st.store, amount)
	}

	if x != nil && last {
		assert(st.sent == x.produced_bytes, "an answer ends with its last octet")
		_ = exchange_complete(x)
		h2_server_unanswer(st)
	}

	h2_server_response_moved(s, st, output)
	return true
}

h2_server_output_moved :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
) -> (
	output: http2.Stream_Output,
	read: bool,
) {
	if !st.head_sent {
		return {}, false
	}

	ok: bool
	output, ok = http2.connection_stream_output(&s._driver.engine, st.handle)

	if !ok {
		return {}, false
	}

	held := output.chunks + output.frames
	moved := held < st.output_held || output.data_sent > st.output_sent

	if moved && !st.deadline_set {
		h2_server_response_moved(s, st, output)
	}

	st.output_held = held
	st.output_sent = output.data_sent
	return output, true
}

h2_server_response_moved :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
	output: http2.Stream_Output,
) {
	assert(st.head_sent, "a response moved before its head")

	if h2_server_response_starved(s, st, output) {
		return
	}

	assert(st.credit_wait.awaited == .None, "a request that waits for credit made progress")
	st.credit_wait = {}
	st.deadline = h2_server_stream_deadline(s, st)
}

h2_server_response_starved :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
	output: http2.Stream_Output,
) -> bool {
	rate := h2_server_progress_rate(s, st)
	assert(st.sent >= output.data_sent, "more of a response left than it queued")

	if rate == 0 { return false }
	if st.deadline_set { return false }
	if !h2_server_body_waits(st) && st.sent == output.data_sent { return false }

	return !h2_credit_wait_paid(
		st.credit_wait,
		rate,
		output.data_sent,
		output.connection_data_sent,
	)
}

h2_server_credit_awaits :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
	awaited: H2_Server_Credit,
	output: http2.Stream_Output,
) {
	if h2_server_progress_rate(s, st) == 0 {
		return
	}

	h2_credit_wait_park(
		&st.credit_wait,
		awaited,
		h2_driver_now(&s._driver).at,
		output.data_sent,
		output.connection_data_sent,
	)
}

h2_server_progress_rate :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> i64 {
	rate := s._config.response_min_rate if st.response_rate == 0 else st.response_rate

	return i64(max(rate, 0))
}

h2_server_body_waits :: proc(st: ^H2_Server_Stream) -> bool {
	return st.pieces.piece != nil || exchange_store_waits(st.store)
}

h2_server_output_failed :: proc(s: ^H2_Server, st: ^H2_Server_Stream, sent: http2.Error) {
	if sent == http2.HTTP2_Error.Header_Section_Oversized {
		st.reason = .Capacity
	}

	_ = http2.connection_reset(&s._driver.engine, st.handle, .Internal_Error)
	h2_server_close(s, st, true)
}

h2_server_output :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
	wait: ^H2_Server_Wait,
	known: ^http2.Stream_Output = nil,
) -> bool {
	d := &s._driver
	output, ok := http2.Stream_Output{}, true

	if known != nil {
		output = known^
	} else {
		output, ok = http2.connection_stream_output(&d.engine, st.handle)
	}

	if !ok {
		h2_server_close(s, st, true)
		return true
	}

	if !h2_output_room(output) {
		return false
	}

	if st.final_sent {
		if output.frames > 0 {
			return false
		}

		if !st.input.end && !st.reset_sent {
			_ = http2.connection_reset(&d.engine, st.handle, .No_Error)
			st.reset_sent = true
		}

		h2_server_close(s, st, st.oversized)
		return true
	}

	if st.oversized {
		if h2_server_head_waits(d, st) { return false }

		status := st.answer if st.answer != 0 else 413
		lists: H2_Head = ---
		defer h2_head_destroy(&lists)
		fields, built := h2_driver_response_fields(
			d,
			&lists,
			HTTP_Status(status),
			nil,
			0,
			true,
			st.request.method,
			h2_driver_date(d),
		)
		sent: http2.Error = .Invalid_State
		if built {
			sent = http2.connection_send_headers(&d.engine, st.handle, fields, true)
		}

		if sent == http2.HTTP2_Error.Limit_Exceeded {
			h2_server_ready(st)
			return false
		}

		if sent != nil {
			_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
			h2_server_close(s, st, true)
			return true
		}

		st.head_sent, st.final_sent = true, true
		st.deadline = h2_server_stream_deadline(s, st)
		return true
	}

	if st.head != nil {
		end := st.pieces.piece == nil && len(st.response_trailers) == 0

		return h2_server_output_head(s, st, st.head^, end)
	}

	if st.pieces.piece != nil {
		return h2_server_output_pieces(s, st, output, wait)
	}

	x := st.exchange

	if x == nil {
		if !h2_server_trailers_wait(st) {
			return false
		}

		moved, sent := h2_server_output_trailers(s, st)

		if sent {
			st.final_sent = true
			st.deadline = h2_server_stream_deadline(s, st)
		}

		return moved
	}

	#partial switch x.state {
	case .Producing, .Finishing:
	case .Cancelled:
		_ = http2.connection_reset(&d.engine, st.handle, .Cancel)
		st.reason = .Host_Cancelled
		h2_server_close(s, st, true)
		return true
	case:
		_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
		st.reason = .Host_Cancelled
		h2_server_close(s, st, true)
		return true
	}

	method := st.request.method

	if !st.head_sent {
		head, have := exchange_head(x)

		if !have {
			return false
		}

		return h2_server_output_head(s, st, head, false)
	}

	if st.store.room {
		h2_server_wake(st)
	}

	if exchange_store_waits(st.store) {
		if method == "HEAD" {
			exchange_store_sent(st.store, st.store.waits)
			h2_server_wake(st)
			return true
		}

		return h2_server_output_pieces(s, st, output, wait)
	}

	if x.state != .Finishing {
		return false
	}

	if len(st.response_trailers) > 0 {
		if moved, sent := h2_server_output_trailers(s, st); !sent {
			return moved
		}

	} else {
		empty: owned.Chunk
		empty, _ = owned.copy_bounded(nil, 0, h2_driver_data_allocator(d))
		sent := http2.connection_send_data(&d.engine, st.handle, &empty, true)

		if sent != nil {
			owned.destroy(&empty)
			if sent == http2.HTTP2_Error.Limit_Exceeded {
				d.yield = true
				h2_server_ready(st)
				return false
			}

			_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
			h2_server_close(s, st, true)
			return true
		}
	}

	_ = exchange_complete(x)
	h2_server_unanswer(st)
	st.final_sent = true
	st.deadline = h2_server_stream_deadline(s, st)

	return true
}

h2_server_output_head :: proc(
	s: ^H2_Server,
	st: ^H2_Server_Stream,
	head: http.Response_Head,
	end: bool,
) -> bool {
	d := &s._driver
	assert(!st.head_sent && !st.final_sent)

	if h2_server_head_waits(d, st) { return false }

	lists: H2_Head = ---
	defer h2_head_destroy(&lists)
	fields, built := h2_driver_response_fields(
		d,
		&lists,
		head.status,
		head.headers,
		head.content_length,
		true,
		st.request.method,
		h2_driver_date(d),
	)

	if !built {
		_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
		h2_server_close(s, st, true)
		return true
	}

	sent := http2.connection_send_headers(&d.engine, st.handle, fields, end)

	if sent == http2.HTTP2_Error.Limit_Exceeded {
		h2_server_ready(st)
		return false
	}

	if sent != nil {
		h2_server_output_failed(s, st, sent)
		return true
	}

	st.head = nil
	st.head_sent, st.final_sent = true, end
	st.deadline = h2_server_stream_deadline(s, st)
	return true
}

h2_server_head_waits :: proc(d: ^H2_Driver, st: ^H2_Server_Stream) -> bool {
	if !h2_driver_refuses(d) { return false }

	h2_server_ready(st)

	return true
}

h2_server_trailers_wait :: proc(st: ^H2_Server_Stream) -> bool {
	return st.head_sent && !st.final_sent && len(st.response_trailers) > 0
}

h2_server_output_trailers :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> (moved, sent: bool) {
	d := &s._driver
	assert(st.head_sent && !st.final_sent)

	if h2_server_head_waits(d, st) { return false, false }

	lists: H2_Head = ---
	defer h2_head_destroy(&lists)
	fields, built := h2_driver_response_fields(d, &lists, .None, st.response_trailers, -1, false)

	if !built {
		_ = http2.connection_reset(&d.engine, st.handle, .Internal_Error)
		h2_server_close(s, st, true)
		return true, false
	}

	error := http2.connection_send_trailers(&d.engine, st.handle, fields)

	if error == http2.HTTP2_Error.Limit_Exceeded {
		h2_server_ready(st)
		return false, false
	}

	if error != nil {
		h2_server_output_failed(s, st, error)
		return true, false
	}

	return true, true
}

h2_response_fields :: proc(
	fields: []hpack.Field,
	names: []u8,
	status: HTTP_Status,
	headers: []http.Header,
	content_length: i64,
	with_length: bool,
	method := "",
	date := "",
) -> (
	[]hpack.Field,
	bool,
) {
	dated := false
	count, used := 0, 0

	if status != .None {
		if int(status) < 100 || int(status) > 999 || len(names) < 3 {
			return nil, false
		}

		names[0] = u8('0' + int(status) / 100)
		names[1] = u8('0' + int(status) / 10 % 10)
		names[2] = u8('0' + int(status) % 10)
		used = 3
		fields[0] = { ":status", string(names[:3]), false }
		count = 1
	}

	for header in headers {
		if count >= len(fields) - 2 || len(header.name) > len(names) - used {
			return nil, false
		}

		start := used

		for c in transmute([]u8)header.name {
			names[used] = c + 32 if c >= 'A' && c <= 'Z' else c
			used += 1
		}

		lower := string(names[start:used])

		if http.response_header_forbidden_h2_h3(lower) || lower == "content-length" {
			used = start
			continue
		}

		dated = dated || lower == "date"
		fields[count] = { lower, http.header_value_trim(header.value), false }
		count += 1
	}

	if with_length &&
	   content_length >= 0 &&
	   int(status) >= 200 &&
	   status != .No_Content &&
	   status != .Not_Modified &&
	   (http.response_body_allowed(status, method) || method == "HEAD") {
		if count >= len(fields) || len(names) - used < 20 {
			return nil, false
		}

		text := strconv.write_int(names[used:], content_length, 10)
		used += len(text)
		fields[count] = { "content-length", text, false }
		count += 1
	}

	if date != "" && int(status) >= 200 && !dated {
		assert(len(date) == http.DATE_LENGTH)
		if count >= len(fields) || len(names) - used < http.DATE_LENGTH {
			return nil, false
		}

		text := string(names[used:used + copy(names[used:], date)])
		used += len(text)
		fields[count] = { "date", text, false }
		count += 1
	}

	return fields[:count], true
}

H2_Head :: struct {
	fields:       []hpack.Field,
	names:        []u8,
	allocator:    mem.Allocator,
	first_fields: [H2_HEAD_FIELDS]hpack.Field,
	first_names:  [H2_HEAD_NAMES]u8,
}

h2_head_fit :: proc(
	head: ^H2_Head,
	headers: []http.Header,
	limits: H2_Limits,
	allocator: mem.Allocator,
) -> bool {
	head.fields, head.names = head.first_fields[:], head.first_names[:]
	head.allocator = allocator
	fields := min(len(headers), limits.header_fields) + H2_HEAD_OWN_FIELDS
	names := H2_HEAD_OWN_NAMES

	for header in headers {
		names += len(header.name)
	}

	refused: mem.Allocator_Error

	if fields > len(head.fields) {
		head.fields, refused = make([]hpack.Field, fields, allocator)
	}

	if names = min(names, limits.header_list_bytes); refused == nil && names > len(head.names) {
		head.names, refused = make([]u8, names, allocator)
	}

	return refused == nil
}

h2_head_destroy :: proc(head: ^H2_Head) {
	if len(head.fields) > len(head.first_fields) {
		delete(head.fields, head.allocator)
	}

	if len(head.names) > len(head.first_names) {
		delete(head.names, head.allocator)
	}

	head.fields, head.names = nil, nil
}

h2_driver_response_fields :: proc(
	d: ^H2_Driver,
	head: ^H2_Head,
	status: HTTP_Status,
	headers: []http.Header,
	content_length: i64,
	with_length: bool,
	method := "",
	date := "",
) -> (
	[]hpack.Field,
	bool,
) {
	if !h2_head_fit(head, headers, d.limits, d.allocator) {
		return nil, false
	}

	return h2_response_fields(
		head.fields,
		head.names,
		status,
		headers,
		content_length,
		with_length,
		method,
		date,
	)
}

h2_grow :: proc(slice: ^[]$T, n: int, allocator: mem.Allocator) -> bool {
	if n <= len(slice) {
		return false
	}

	next, allocation := make([]T, n, allocator)

	if allocation != nil {
		return false
	}

	copy(next, slice^)
	delete(slice^, allocator)
	slice^ = next
	return true
}

h2_server_pass :: proc(s: ^H2_Server, last: bool) -> bool {
	d := &s._driver
	progress := false

	if !d.closing {
		if h2_server_check_shutdown(s) {
			progress = true
		}

		if h2_driver_read(d) {
			progress = true
		}

		if h2_driver_feed(d) {
			progress = true
		}

		if h2_server_wait_begin(s) {
			progress = true
		}

		if h2_driver_deadlines(d) {
			progress = true
		}

		if h2_server_requests_fit(s) {
			progress = true
		}

		h2_server_starved_wake(s)
	}

	if h2_server_run_handlers(s) {
		progress = true
	}

	if !d.closing {
		if h2_server_outputs(s) {
			progress = true
		}

		if h2_driver_tunnels(d) {
			progress = true
		}

		if h2_server_run_handlers(s) {
			progress = true
		}

		if h2_driver_reap(d) {
			progress = true
		}

		if h2_driver_engine(d) {
			progress = true
		}

		ends := last || d.yield

		if h2_driver_write_due(d, progress, ends) {
			d.held_resumes = 0

			if h2_driver_write(d) {
				progress = true
			}

		} else if ends {
			d.held_resumes += 1
		}

		if h2_driver_write_stall(d) {
			progress = true
		}

		if h2_driver_output_rate(d) {
			progress = true
		}

		if h2_driver_finished(d) {
			d.closing = true
			h2_server_close_all(s)
			progress = true
		}
	}

	h2_driver_buffer_settle(d)
	h2_server_trim(s)
	return progress
}

h2_server_check_shutdown :: proc(s: ^H2_Server) -> bool {
	d := &s._driver

	if !s._stop_seen && intrinsics.atomic_load_explicit(&s._shutdown, .Acquire) {
		at := intrinsics.atomic_load_explicit(&s._shutdown_at, .Relaxed)
		epoch := intrinsics.atomic_load_explicit(&s._shutdown_epoch, .Relaxed)
		s._stop_seen = true
		s._drain = { at = at, epoch = epoch } if at != 0 else {}
		if s._draining {
			return true
		}
	}

	aged := s._aged_at != {} && h2_driver_expired(d, s._aged_at)

	if !s._draining {
		if !s._stop_seen && !aged {
			return false
		}

		s._draining = true
		h2_driver_shutdown(d, barrier = s._stop_seen)
		for state in h2_driver_tunnel_slots(d) {
			if state != nil {
				state.dirty = true
			}
		}

		return true
	}

	h2_driver_shutdown(d, barrier = s._stop_seen)
	if s._drain != {} && h2_driver_expired(d, s._drain) {
		s._drain = {}
		h2_server_close_all(s, .Host_Cancelled)

		if d.close_deadline == {} {
			d.close_deadline = h2_driver_after(d, d.close_timeout)
		}

		return true
	}

	return false
}

h2_server_close_step :: proc(s: ^H2_Server) -> (result: Resume_Result, finished: bool) {
	d := &s._driver
	_ = h2_server_run_handlers(s)

	if !d.stream_closed {
		if h2_driver_abortive(d) {
			stream_abort(d.stream)
			d.stream_closed = true
		} else {
			deadline := d.close_deadline

			if deadline == {} {
				deadline = h2_driver_after(d, d.close_timeout)
				d.close_deadline = deadline
			}

			if stream_close(d.stream, deadline) != .Pending {
				d.stream_closed = true
			}
		}
	}

	if d.stream_closed &&
	   (d.stream_settled || stream_quiescent(d.stream)) &&
	   !h2_server_any_request(s) {
		h2_server_publish_stats(s)
		return .Done, true
	}

	return .Waiting, false
}

h2_server_next_deadline :: proc(s: ^H2_Server) -> Deadline {
	wake := s._drain

	if !s._draining {
		wake = h2_earlier(wake, s._aged_at)
	}

	if s._due_count > 0 {
		wake = h2_earlier(wake, s._due[0].due)
	}

	for st := s._ready_head; st != nil; st = st.ready_next {
		wake = h2_earlier(wake, st.deadline)
		wake = h2_earlier(wake, st.rate_check)
	}

	above := budget.block_tally_above_kept(budget.block_tally_read(&s._tally))

	if above {
		wake = h2_earlier(wake, h2_server_next_tick(s, H2_FIT_PERIOD))
	}

	if s._driver.request_waits {
		wake = h2_earlier(wake, s._driver.wait_until)

		if !above {
			wake = h2_earlier(wake, h2_driver_after(&s._driver, EXCHANGE_STORE_RETRY))
		}
	}

	if s._starved || http2.connection_window_refused(&s._driver.engine) {
		wake = h2_earlier(wake, h2_server_next_tick(s, EXCHANGE_STORE_RETRY))
	}

	return wake
}

H2_FIT_PERIOD :: time.Second

h2_server_next_tick :: proc(s: ^H2_Server, period: time.Duration) -> Deadline {
	now := h2_driver_now(&s._driver)

	return { at = (now.at / i64(period) + 1) * i64(period), epoch = now.epoch }
}

h2_server_memory_left :: proc(s: ^H2_Server, blocks: int) -> bool {
	return budget.block_tally_may_take(budget.block_tally_read(&s._tally), s._blocks, blocks)
}

H2_REQUEST_WAIT :: 5 * time.Second
H2_ANSWER_BLOCKS :: 8
H2_REQUEST_BLOCKS :: 4 + H2_ANSWER_BLOCKS

#assert(H2_REQUEST_BLOCKS <= budget.BLOCK_TALLY_KEPT.blocks)

h2_server_admits :: proc(user: rawptr) -> bool {
	s := cast(^H2_Server)user
	d := &s._driver

	if h2_server_memory_left(s, H2_REQUEST_BLOCKS * (s._fresh + 1)) {
		d.wait_over, d.wait_until = false, {}
		return true
	}

	return d.wait_over
}

h2_server_pressed :: proc(owner: rawptr) -> bool {
	s := cast(^H2_Server)owner

	return s._config.pressed != nil && s._config.pressed(s._user)
}

h2_server_refuses :: proc(owner: rawptr) -> bool {
	s := cast(^H2_Server)owner
	d := &s._driver

	if s._fresh > 0 {
		return false
	}

	expired := d.wait_until != {} && h2_driver_expired(d, d.wait_until)

	if expired || h2_server_awaits_client(s) {
		d.wait_over = true
	}

	return d.wait_over
}

h2_server_wait_begin :: proc(s: ^H2_Server) -> bool {
	d := &s._driver
	begun := d.wait_until != {}

	if !d.request_waits || d.ingress_len == 0 || s._fresh > 0 || begun {
		return false
	}

	small := d.ingress_len <= budget.slot_heap_most(s._blocks)
	kept := small && h2_driver_ingress_keep(d)
	d.wait_until = h2_driver_after(d, H2_REQUEST_WAIT)
	d.wait_over = !kept && !h2_driver_records_ample(d)

	return d.wait_over
}

h2_server_awaits_client :: proc(s: ^H2_Server) -> bool {
	d := &s._driver
	least := i64(http2.data_frame_min_effective(d.limits))

	for st in h2_server_slots(s) {
		if st == nil || st.request.closed { continue }
		if !st.input.end || st.credit != .None { return true }

		output, _ := http2.connection_stream_output(&d.engine, st.handle)

		if output.chunks > 0 && min(output.window, output.connection_window) < least {
			return true
		}
	}

	return false
}

h2_driver_records_ample :: proc(d: ^H2_Driver) -> bool {
	if d.stream == nil || d.stream._tls == nil {
		return true
	}

	source := tls_record_source(d.stream._tls.records)

	return source == nil || tls_records_ample(source)
}

h2_server_starved_wake :: proc(s: ^H2_Server) {
	if !s._starved || !h2_server_memory_left(s, 1) {
		return
	}

	s._starved = false

	for st in h2_server_slots(s) {
		if st != nil && !st.request.closed && exchange_store_starved(st.store) {
			h2_server_wake(st)
		}
	}
}

h2_server_excess :: proc(s: ^H2_Server) -> budget.Block_Tally {
	held := budget.block_tally_read(&s._tally)

	if !budget.block_tally_above_kept(held) {
		return {}
	}

	return budget.block_tally_excess(held, s._blocks)
}

h2_server_requests_fit :: proc(s: ^H2_Server) -> bool {
	excess := h2_server_excess(s)

	if excess == {} {
		s._over_until = {}
		return false
	}

	if s._over_until == {} {
		s._over_until = h2_driver_after(&s._driver, H2_FIT_PERIOD)
	}

	if !h2_driver_expired(&s._driver, s._over_until) {
		return false
	}

	for st in h2_server_slots(s) {
		if st != nil && st.request.closed {
			excess = h2_excess_less(s, excess, st)
		}
	}

	shed := false

	for excess.blocks > 0 || excess.large > 0 {
		st := h2_server_newest(s)

		if st == nil {
			break
		}

		excess = h2_excess_less(s, excess, st)
		_ = http2.connection_reset(&s._driver.engine, st.handle, h2_server_shed_code(st))
		st.reason = mem.Allocator_Error.Out_Of_Memory
		h2_server_close(s, st, true)
		shed = true
	}

	return shed
}

h2_server_window_size :: proc(user: rawptr, least, most: i64) -> i64 {
	s := cast(^H2_Server)user
	start, block := i64(http2.INITIAL_WINDOW_SIZE), i64(http2.RECEIVE_CHUNK_MAX)
	assert(least >= start && least <= most)
	kept := int((least - start + block - 1) / block)
	wanted := int((most - start + block - 1) / block)
	s._pledged = budget.block_pledge(h2_server_blocks(s), s._pledged, kept, wanted)

	return min(start + i64(s._pledged) * block, most)
}

h2_excess_less :: proc(
	s: ^H2_Server,
	excess: budget.Block_Tally,
	st: ^H2_Server_Stream,
) -> budget.Block_Tally {
	held := budget.arena_held(&st.arena)

	if st.store != nil {
		held.blocks += budget.arena_held(&st.store.arena).blocks
	}

	if s._config.heap != nil {
		receive, _ := http2.connection_stream_receive(&s._driver.engine, st.handle)
		held.blocks += receive.allocated / REQUEST_BLOCK_BYTES
	}

	return { blocks = excess.blocks - held.blocks, large = excess.large - held.large }
}

h2_server_shed_code :: proc(st: ^H2_Server_Stream) -> http2.Error_Code {
	return .Cancel if st.visited != 0 else .Refused_Stream
}

h2_server_unstored :: proc(
	owner: rawptr,
	stream: http2.Stream_Handle,
	error: Error,
) -> http2.Error_Code {
	s := cast(^H2_Server)owner
	st := h2_server_find(s, stream)

	if st == nil || st.request.closed {
		return .Cancel
	}

	st.reason = error
	h2_server_close(s, st, true)
	return h2_server_shed_code(st)
}

h2_server_newest :: proc(s: ^H2_Server) -> ^H2_Server_Stream {
	newest: ^H2_Server_Stream

	for st in h2_server_slots(s) {
		if st == nil || st.request.closed {
			continue
		}

		if newest == nil || st.handle.stream_id > newest.handle.stream_id {
			newest = st
		}
	}

	return newest
}

h2_server_rate_accounts :: proc(s: ^H2_Server, skip: bool) {
	d := &s._driver
	now: i64
	read := false

	if d.output.waiting {
		now, read = h2_driver_after(d, 0).at, true
		h2_rate_step(&d.output, now, skip)
	}

	if s._rated == 0 {
		return
	}

	for st in h2_server_slots(s) {
		if st == nil || !st.rate_begun || !st.rate.waiting {
			continue
		}

		if !read {
			now, read = h2_driver_after(d, 0).at, true
		}

		h2_rate_step(&st.rate, now, skip)
	}
}

h2_rate_step :: proc(account: ^HTTP_Rate_Account, now: i64, skip: bool) {
	assert(account.waiting)

	if skip {
		http.rate_skip(account, now)
	} else {
		http.rate_tick(account, now, account.waiting)
	}
}

h2_server_body_rate :: proc(s: ^H2_Server, st: ^H2_Server_Stream) -> bool {
	config := &s._config
	st.rate_check = {}
	rate := i64(config.body_min_rate if st.rate_override == 0 else st.rate_override)

	if rate < 0 || st.input.end || st.tunnel != nil || st.oversized {
		return true
	}

	d := &s._driver

	if !st.rate_begun {
		st.rate_begun = true
		s._rated += 1
		http.rate_begin(&st.rate, rate, config.body_rate_grace)
	}

	st.rate.rate = rate
	receive, ok := http2.connection_stream_receive(&d.engine, st.handle)

	if !ok {
		return true
	}

	frame := i64(d.limits.frame_payload_bytes)
	stream_room := max(1, min(frame, rate, receive.size / 4))
	connection_room := max(1, min(frame, rate, receive.connection_size / 4))
	room :=
		!st.expects_continue &&
		receive.window >= stream_room &&
		receive.connection_window >= connection_room
	now := h2_driver_after(d, 0).at
	http.rate_tick(&st.rate, now, room)
	http.rate_pay(&st.rate, st.received - st.rate_received)
	st.rate_received = st.received
	if http.rate_failed(st.rate) {
		return false
	}

	if next := http.rate_next(st.rate, now); next != 0 {
		st.rate_check = h2_driver_after(d, time.Duration(next - now))
	}

	return true
}

h2_server_publish_stats :: proc(s: ^H2_Server) {
	open: u64
	for st in h2_server_slots(s) {
		if st != nil {
			open += 1
		}
	}

	intrinsics.atomic_store_explicit(&s._stats.streams_open, open, .Relaxed)
}

h2_server_trailers_oversized :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	d := &s._driver
	st.input.end = true
	if st.head_sent {
		h2_input_discard(d, &st.input)
		st.oversized = true
		_ = http2.connection_reset(&d.engine, st.handle, .Enhance_Your_Calm)
		st.reset_sent = true
		st.reason = .Capacity
		h2_server_close(s, st, true)
		return
	}

	st.answer = 431
	h2_server_oversized(s, st)
}

h2_server_oversized :: proc(s: ^H2_Server, st: ^H2_Server_Stream) {
	d := &s._driver
	st.oversized = true
	st.reason = .Capacity
	h2_input_discard(d, &st.input)
	h2_server_mark(st)
	if st.head_sent {
		_ = http2.connection_reset(&d.engine, st.handle, .Cancel)
		st.reset_sent = true
		h2_server_close(s, st, true)
		return
	}

	h2_server_unanswer(st)
}
