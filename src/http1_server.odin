package async

import "base:intrinsics"
import "core:mem"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:time"
import "budget"
import "http"
import v1 "http/v1"

H1_DEFAULT_HEAD_BYTES :: 16 * mem.Kilobyte
H1_HEAD_START_BYTES :: 2 * mem.Kilobyte
H1_OUT_START_BYTES :: 1 * mem.Kilobyte
H1_OUT_BYTES :: HTTP_MAX_HEADER_SIZE + len("HTTP/1.1 100 Continue\r\n\r\n")
H1_OUT_FIXED_BYTES :: 256

#assert(H1_OUT_BYTES == http.MAX_HEADER_SIZE + len(v1.RESPONSE_CONTINUE))
#assert(H1_OUT_BYTES <= http.MAX_RECEIVED_HEADER_SIZE)
#assert(H1_HEAD_START_BYTES <= H1_DEFAULT_HEAD_BYTES)
#assert(H1_OUT_START_BYTES >= H1_OUT_FIXED_BYTES)
#assert(H1_OUT_START_BYTES < H1_OUT_BYTES)
#assert(H1_HEAD_START_BYTES + H1_OUT_START_BYTES <= REQUEST_BLOCK_BYTES)
H1_CHUNK_LINE_BYTES :: 16 + len("\r\n")
H1_LAST_CHUNK :: "0\r\n\r\n"
H1_DEFAULT_TIMEOUT :: 5 * time.Second
H1_DEFAULT_WRITE_TIMEOUT :: 60 * time.Second
H1_DEFAULT_REQUEST_BYTES :: 64 * mem.Kilobyte
H1_MAX_REQUEST_BYTES :: 1 << 30
H1_HEAD_BLOCKS :: 2
H1_DEFAULT_MIN_TRANSFER_RATE :: 500
H1_DEFAULT_MAX_DRAIN_BYTES :: 256 * mem.Kilobyte
H1_DRAIN_OFF :: -1

H1_MAX_TIMEOUT :: 24 * time.Hour

H1_STEP_LIMIT :: 64

H1_Server_Config :: struct {
	scope:                              Budget_Scope,
	connection_limits, request_limits: Budget_Limits,
	max_head_bytes:                     int,
	max_headers:                        int,
	max_header_value_bytes:             int,
	max_request_body_bytes:             i64,
	max_drain_bytes:                    i64,
	max_requests:                       int,
	idle_timeout:                       time.Duration,
	max_connection_duration:            time.Duration,
	head_timeout:                       time.Duration,
	body_timeout, write_timeout:        time.Duration,
	min_transfer_rate:                  int,
	no_continue:                        bool,
	allocator:                          mem.Allocator,
	blocks:                             ^Budget_Block_Pool,
	request_bytes:                      int,
	buffers:                            ^Budget_Block_Pool,
	pressed:                            proc(user: rawptr) -> bool,
}

h1_buffer_bytes :: proc(max_head_bytes: int) -> int {
	bytes := max(max_head_bytes, H1_OUT_BYTES)
	align := BUDGET_BLOCK_ALIGNMENT

	return (bytes + align - 1) &~ (align - 1)
}

H1_Request :: struct {
	method, scheme, authority, path: string,
	headers:                         []http.Header,
	content_length:                  i64,
	version:                         string,
	expects_continue:                bool,
	upgrade:                         string,
	user:                            rawptr,
	closed, reset:                   bool,
}

H1_Handler :: #type proc(c: ^H1_Server, request: ^H1_Request, user: rawptr) -> Resume_Result

H1_Upgrade :: struct {
	stream:     ^Stream,
	prefetched: []u8,
}

H1_Server_Stats :: struct {
	requests, bytes_received, bytes_sent: u64,
	starved:                              u64,
}

H1_Server :: struct {
	_self:          ^H1_Server,
	_runtime:       ^Runtime,
	_task:          ^Task,
	_stream:        ^Stream,
	_config:        H1_Server_Config,
	_handler:       H1_Handler,
	_user:          rawptr,
	_tree:          budget.Scope_Tree,
	_allocator:     mem.Allocator,
	_backing:       mem.Allocator,
	_phase:         H1_Server_Phase,
	_input:         []u8,
	_at, _used:     int,
	_staging:       []u8,
	_staged_at:     int,
	_staged_used:   int,
	_out:           []u8,
	_out_at:        int,
	_out_used:      int,
	_head_block:    [^]u8,
	_seed_block:    [^]u8,
	_waiter:        budget.Block_Waiter,
	_starving:      bool,
	_head_managed:  bool,
	_head_lease:    budget.Lease,
	_head_charged:  int,
	_head_uncounted: int,
	_head_in_seen:  int,
	_head_out_seen: int,
	_request:       H1_Request,
	_headers:       []http.Header,
	_request_mu:        sync.Mutex,
	_request_live:      bool,
	_request_allocator: mem.Allocator,
	_handler_guards:    [2]Budget_Arena_Guard,
	_request_refusal:   budget.Scope_Error,
	_arena:         budget.Arena,
	_tally:         budget.Block_Tally,
	_arena_per_request: bool,
	_blocks:        ^budget.Block_Pool,
	_own_blocks:    ^budget.Block_Pool,
	_buffers:       ^budget.Block_Pool,
	_own_buffers:   ^budget.Block_Pool,
	_buffer_lease:  budget.Lease,
	_buffer_charged: int,
	_framing:       H1_Body_Framing,
	_remaining:     u64,
	_chunk:         ^v1.Chunk_Decoder,
	_body_done:     bool,
	_body_error:    Error,
	_body_status:   http.HTTP_Status,
	_continue:      bool,
	_continue_sent: int,
	_continue_blocked: bool,
	_continue_wait: H1_Transfer,
	_awaiting:      bool,
	_drained:       i64,
	_read:          H1_Transfer,
	_read_rate:     int,
	_write_rate:    int,
	_handler_done:  bool,
	_want_read:     bool,
	_keep_alive:    bool,
	_close_after:   bool,
	_responded:     bool,
	_response_done: bool,
	_exchange:      ^Exchange_Body,
	_inline:        bool,
	_pieces:        budget.Arena_Pieces,
	_body_allowed:  bool,
	_chunked:       bool,
	_until_close:   bool,
	_terminal:      bool,
	_store:         ^Exchange_Store,
	_sending:       int,
	_write:         H1_Transfer,
	_deadline:      Deadline,
	_watch_off:     bool,
	_requests:      int,
	_idle:          Deadline,
	_head:          Deadline,
	_aged_at:       Deadline,
	_over_until:    Deadline,
	_upgraded:      bool,
	_taken:         bool,
	_prefetched:    []u8,
	_stopping:      bool,
	_shutdown:      bool,
	_stop_at:       i64,
	_stop_epoch:    u64,
	_aborted:       bool,
	_deferred:      Deferred,
	_deferred_on:   bool,
	_error:         Error,
	_failure:       http.Error,
	_budget_failure: budget.Scope_Error,
	_stats:         H1_Server_Stats,
	_gate:          Any_Thread_Gate,
}

H1_Server_Phase :: enum u8 {
	Empty,
	Head,
	Request,
	Answer,
	Upgrade,
	Closed,
}

H1_Body_Framing :: enum u8 {
	None,
	Length,
	Chunked,
}

H1_Transfer :: struct {
	account:  http.Rate_Account,
	moved:    time.Duration,
	deadline: Deadline,
	looked:    time.Duration,
	confirmed: int,
}

h1_server_begin :: proc(
	c: ^H1_Server,
	task: ^Task,
	stream: ^Stream,
	config: H1_Server_Config,
	handler: H1_Handler,
	user: rawptr,
) -> Error {
	if c == nil || task == nil || task.runtime == nil || handler == nil {
		return General_Error.Invalid_Config
	}

	if c._self != nil {
		return General_Error.Already_Initialized
	}

	if !stream_valid(stream) || stream._handed {
		return .Not_Initialized
	}

	if stream._phase != .Open {
		return stream_phase_error(stream)
	}

	resolved, valid := h1_server_config(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	candidate := H1_Server {
		_runtime = task.runtime,
		_task    = task,
		_stream  = stream,
		_config  = resolved,
		_handler = handler,
		_user    = user,
		_backing = resolved.allocator,
	}

	if failure := h1_server_open_connection(
		&candidate._tree,
		resolved.scope,
		resolved.connection_limits,
	);
	   failure != .None {
		c^ = { _error = budget_failure(failure), _budget_failure = failure }
		return c._error
	}

	allocator, allocation := budget.scope_tree_connection_allocator(
		&candidate._tree,
		candidate._backing,
	)

	if allocation != nil {
		budget.scope_tree_close(&candidate._tree)
		c^ = {
			_error = budget_allocator_failure(allocation),
			_budget_failure = allocation.(budget.Scope_Error) or_else .None,
		}

		return c._error
	}

	candidate._allocator = allocator

	candidate._head_managed = budget.managed(candidate._tree.connection)

	if refused := h1_head_charge(&candidate, h1_head_need(&candidate)); refused != .None {
		h1_server_free(&candidate)
		c^ = { _error = budget_failure(refused), _budget_failure = refused }
		return c._error
	}

	c^ = candidate
	c._self = c
	if error := h1_arena_begin(c); error != nil {
		failure := budget_allocator_failure(error)
		h1_server_free(c)
		c^ = { _error = failure, _budget_failure = error.(budget.Scope_Error) or_else .None }
		return failure
	}

	c._phase = .Head
	c._idle = deadline_after(c._runtime, resolved.idle_timeout)
	if resolved.max_connection_duration > 0 {
		c._aged_at = deadline_after(c._runtime, resolved.max_connection_duration)
	}

	return {}
}

h1_server_resume :: proc(c: ^H1_Server) -> Resume_Result {
	if !h1_server_valid(c) || c._phase == .Closed {
		return .Done
	}

	if !owner_resume(c._task, "h1_server_resume") {
		return .Done
	}

	if error := stream_drive(c._stream); error != nil {
		return h1_server_fail(c, error)
	}

	for _ in 0 ..< H1_STEP_LIMIT {
		if h1_server_stop_passed(c) {
			h1_server_record(c, .Deadline_Exceeded, .Deadline_Failed)
			h1_server_abort(c)
			return .Done
		}

		if h1_server_over_share(c) {
			h1_server_record(c, .Capacity, .Out_Of_Memory)
			h1_server_abort(c)
			return .Done
		}

		result: Resume_Result
		more: bool

		switch c._phase {
		case .Empty, .Closed:
			return .Done
		case .Head:
			result, more = h1_head_step(c)
		case .Request:
			result, more = h1_request_step(c)
		case .Answer, .Upgrade:
			result, more = h1_final_step(c)
		}

		if !more {
			return result
		}
	}

	return .Yield
}

h1_request_read :: proc(c: ^H1_Server, buffer: []u8) -> (int, Error) {
	if !h1_server_valid(c) {
		return 0, .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return 0, error
	}

	if c._phase != .Request {
		return 0, .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	if c._body_error != nil {
		return 0, c._body_error
	}

	if c._body_done {
		return 0, .EOF
	}

	if len(buffer) == 0 {
		return 0, {}
	}

	if c._continue {
		if c._responded {
			c._continue = false
		} else if error := h1_continue_write(c); error != nil {
			return 0, error
		}
	}

	h1_transfer_resume(c, &c._read)

	switch c._framing {
	case .None:
		c._body_done = true
		return 0, .EOF
	case .Length:
		want := int(min(u64(len(buffer)), c._remaining))
		n: int
		if c._at < c._used {
			n = copy(buffer[:want], c._input[c._at:c._used])
			c._at += n
		} else {
			count, error := h1_body_read(c, buffer[:want])

			if error != nil {
				return 0, error
			}

			n = count
		}

		c._remaining -= u64(n)
		if c._remaining == 0 {
			c._body_done = true
		}

		return n, {}
	case .Chunked:
		for {
			source: []u8
			from_input := c._at < c._used

			if from_input {
				source = c._input[c._at:c._used]
			} else {
				if c._staged_at == c._staged_used {
					if c._staging == nil {
						if error := h1_staging_open(c); error != nil {
							return 0, error
						}
					}

					count, error := h1_body_read(c, c._staging)

					if error != nil {
						return 0, error
					}

					c._staged_at, c._staged_used = 0, count
				}

				source = c._staging[c._staged_at:c._staged_used]
			}

			if len(source) == 0 {
				return 0, h1_read_pending(c)
			}

			consumed, written, done, failure := v1.chunk_decoder_feed(c._chunk, source, buffer)

			if from_input {
				c._at += consumed
			} else {
				c._staged_at += consumed
			}

			if failure != nil {
				if failure == .Body_Oversized {
					return 0, h1_body_fail(c, .Capacity, .Content_Too_Large, failure)
				}

				if c._chunk.trailers_oversized {
					return 0, h1_body_fail(c, .Capacity, .Request_Header_Fields_Too_Large, failure)
				}

				return 0, h1_body_fail(c, protocol_failed(), .Bad_Request, failure)
			}

			if done {
				c._body_done = true
			}

			if written > 0 {
				return written, {}
			}

			if done {
				return 0, .EOF
			}
		}
	}

	return 0, internal_fault()
}

h1_respond :: proc(c: ^H1_Server, x: ^Exchange_Body) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if x == nil {
		return General_Error.Invalid_Config
	}

	if c._phase != .Request || c._responded {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	if !exchange_bindable(x) {
		return .Wrong_Phase
	}

	head, _ := exchange_head(x)

	if refused := h1_out_room(c, head.headers); refused != nil {
		return refused
	}

	n, close, error := h1_head_encode(c, head)

	assert(error != HTTP_Error.Destination_Undersized)
	if error != nil {
		return error
	}

	store, refused := exchange_store_make(x, &c._arena)

	if refused != nil {
		return .Capacity
	}

	h1_head_commit(c, head, n, close)
	c._exchange, c._store = x, store
	exchange_bind(x, store)

	return {}
}

h1_respond_bytes :: proc(
	c: ^H1_Server,
	status: HTTP_Status,
	headers: []http.Header,
	body: []u8,
) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if c._phase != .Request || c._responded {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	head := http.Response_Head {
		status         = status,
		headers        = headers,
		content_length = i64(len(body)),
	}

	upgrade := status == .Upgrade_Required

	if int(status) < 200 || http.response_head_validate(head, upgrade = upgrade) != nil {
		return General_Error.Invalid_Config
	}

	if refused := h1_out_room(c, headers); refused != nil {
		return refused
	}

	n, close, failure := h1_head_encode(c, head)

	assert(failure != HTTP_Error.Destination_Undersized)
	if failure != nil {
		return failure
	}

	send := body if http.response_body_allowed(status, c._request.method) else nil
	at := len(h1_continue_rest(c)) + n
	pieces: budget.Arena_Pieces

	if len(send) <= len(c._out) - at {
		n += copy(c._out[at:], send)
	} else {
		refused: budget.Error
		pieces, refused = budget.arena_store(&c._arena, send)

		if refused != nil {
			return .Capacity
		}
	}

	h1_head_commit(c, head, n, close)
	c._pieces, c._inline = pieces, true
	return {}
}

h1_head_encode :: proc(
	c: ^H1_Server,
	head: http.Response_Head,
) -> (
	n: int,
	close: bool,
	error: Error,
) {
	request := &c._request
	legacy := request.version == v1.HTTP_VERSION_1_0
	unframed :=
		legacy &&
		head.content_length < 0 &&
		http.response_body_allowed(head.status, request.method)
	close = !h1_server_reusable(c) || unframed || !c._body_done && !h1_drain_allowed(c)
	method := http.Method.HEAD if request.method == "HEAD" else .GET
	profile := v1.Response_Profile.Close if close else .Keep_Alive
	failure: http.Error

	interim := h1_continue_rest(c)
	date_buffer: [http.DATE_LENGTH]u8
	date := server_date(date_buffer[:])

	if unframed {
		n, failure = v1.response_head_encode_profile(
			c._out[len(interim):],
			head,
			.Close,
			method,
			date = date,
		)
	} else {
		n, failure = v1.response_stream_head_encode(
			c._out[len(interim):],
			head,
			profile,
			method,
			date = date,
		)
	}

	switch failure {
	case nil:
		return n, close, nil
	case .Header_Oversized:
		return 0, close, .Capacity
	case .Destination_Undersized:
		return 0, close, HTTP_Error.Destination_Undersized
	}

	return 0, close, General_Error.Invalid_Config
}

h1_head_commit :: proc(c: ^H1_Server, head: http.Response_Head, n: int, close: bool) {
	request := &c._request
	legacy := request.version == v1.HTTP_VERSION_1_0
	length := n + h1_continue_settle(c, h1_continue_rest(c))
	c._body_allowed = http.response_body_allowed(head.status, request.method)
	unknown_length := c._body_allowed && head.content_length < 0
	c._chunked = unknown_length && !legacy
	c._until_close = unknown_length && legacy
	c._close_after = close
	h1_out_mark(c)
	c._out_at, c._out_used = 0, length
	c._responded = true
	h1_write_begin(c)
}

h1_respond_abandon :: proc(c: ^H1_Server) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if c._phase != .Request || !c._responded || c._response_done || c._exchange == nil {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	c._exchange = nil
	h1_unanswer(c)
	h1_out_mark(c)
	c._out_at, c._out_used = 0, 0

	return {}
}

h1_unanswer :: proc(c: ^H1_Server) {
	if x := c._exchange; x != nil {
		exchange_unbind(x)
	}

	exchange_store_end(c._store)
	c._exchange, c._store, c._sending = nil, nil, 0
}

h1_request_body_min_rate :: proc(c: ^H1_Server, rate: int) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if c._phase != .Request {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	c._read_rate = rate

	return {}
}

h1_response_min_rate :: proc(c: ^H1_Server, rate: int) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if c._phase != .Request {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	c._write_rate = rate

	return {}
}

h1_response_deadline :: proc(c: ^H1_Server, deadline: Deadline) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if c._phase != .Request {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	if deadline != {} && !deadline_valid(c._runtime, deadline) {
		return General_Error.Invalid_Config
	}

	c._deadline = deadline

	return {}
}

h1_respond_upgrade :: proc(c: ^H1_Server, headers: []http.Header) -> Error {
	if !h1_server_valid(c) {
		return .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return error
	}

	if c._phase != .Request || c._responded {
		return .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	if c._request.upgrade == "" || !c._body_done {
		return .Wrong_Phase
	}

	if refused := h1_out_room(c, headers); refused != nil {
		return refused
	}

	interim := h1_continue_rest(c)
	n, failure := v1.response_head_encode_profile(
		c._out[len(interim):],
		{ status = .Switching_Protocols, headers = headers, content_length = -1 },
		.Upgrade,
	)

	assert(failure != .Destination_Undersized)
	if failure != nil {
		return General_Error.Invalid_Config
	}

	n += h1_continue_settle(c, interim)
	h1_out_mark(c)
	c._out_at, c._out_used = 0, n
	c._responded = true
	c._phase = .Upgrade
	h1_write_begin(c)

	return {}
}

h1_server_detach :: proc(c: ^H1_Server) -> (H1_Upgrade, bool) {
	if !h1_server_valid(c) || !c._upgraded || c._taken {
		return {}, false
	}

	if !owner_or_idle(c._task, "h1_server_detach") {
		return {}, false
	}

	c._taken = true

	return { stream = c._stream, prefetched = c._prefetched }, true
}

h1_server_shutdown :: proc(c: ^H1_Server, deadline: Deadline) {
	if c == nil || !any_thread_enter(&c._gate) {
		return
	}

	defer any_thread_leave(&c._gate)
	if c._self != c {
		return
	}

	if _, claimed := sync.atomic_compare_exchange_strong(&c._stopping, false, true); claimed {
		sync.atomic_store(&c._stop_at, deadline.at)
		sync.atomic_store(&c._stop_epoch, deadline.epoch)
		sync.atomic_store(&c._shutdown, true)
	}

	if c._runtime != nil {
		_ = wake(c._runtime, c._task)
	}
}

h1_server_cancel :: proc(c: ^H1_Server) -> Resume_Result {
	if !h1_server_valid(c) {
		return .Done
	}

	if !owner_resume(c._task, "h1_server_cancel") {
		return .Done
	}

	if c._taken {
		_ = h1_server_close(c)
		return .Done
	}

	h1_server_abort(c)

	return stream_teardown(c._stream)
}

h1_request_defer :: proc(c: ^H1_Server) -> (Deferred_Producer, Error) {
	if !h1_server_valid(c) {
		return {}, .Not_Initialized
	}

	if error := task_check(c._task); error != nil {
		return {}, error
	}

	if c._phase != .Request {
		return {}, .Handle_Closed if c._phase == .Closed else .Wrong_Phase
	}

	if !c._deferred_on {
		if begun := deferred_begin(&c._deferred, c._runtime, c._task); begun != nil {
			return {}, begun
		}

		c._deferred_on = true
	}

	return deferred_producer(&c._deferred)
}

h1_server_task :: proc(c: ^H1_Server) -> ^Task {
	if !h1_server_valid(c) {
		return nil
	}

	return c._task
}

h1_server_failure :: proc(c: ^H1_Server) -> Error {
	if c == nil {
		return nil
	}

	if !owner_or_idle(c._task, "h1_server_failure") {
		return nil
	}

	return h1_failure_cause(c._error, c._failure, .None, c._budget_failure)
}

h1_server_stats :: proc(c: ^H1_Server) -> H1_Server_Stats {
	if c == nil || !any_thread_enter(&c._gate) {
		return {}
	}

	defer any_thread_leave(&c._gate)
	if c._self != c {
		return {}
	}

	return {
		requests = intrinsics.atomic_load_explicit(&c._stats.requests, .Relaxed),
		bytes_received = intrinsics.atomic_load_explicit(&c._stats.bytes_received, .Relaxed),
		bytes_sent = intrinsics.atomic_load_explicit(&c._stats.bytes_sent, .Relaxed),
		starved = intrinsics.atomic_load_explicit(&c._stats.starved, .Relaxed),
	}
}

h1_server_destroy :: proc(c: ^H1_Server) {
	if c == nil || c._self != c {
		return
	}

	if !owner_or_idle(c._task, "h1_server_destroy") {
		return
	}

	any_thread_close(&c._gate)
	h1_request_release(c)
	h1_server_free(c)
	any_thread_zero(c, offset_of(H1_Server, _gate))
}

h1_server_valid :: proc(c: ^H1_Server) -> bool {
	return c != nil && c._self == c
}

h1_server_more_requests :: proc(max_requests, served: int) -> bool {
	return max_requests == 0 || served < max_requests
}

h1_server_config :: proc(config: H1_Server_Config) -> (H1_Server_Config, bool) {
	result := config

	if result.max_head_bytes == 0 {
		result.max_head_bytes = H1_DEFAULT_HEAD_BYTES
	}

	if result.max_headers == 0 {
		result.max_headers = http.MAX_HEADERS
	}

	if result.max_request_body_bytes == 0 {
		result.max_request_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	}

	if result.request_bytes == 0 {
		result.request_bytes = H1_DEFAULT_REQUEST_BYTES
	}

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	if result.head_timeout == 0 {
		result.head_timeout = H1_DEFAULT_TIMEOUT
	}

	if result.idle_timeout == 0 {
		result.idle_timeout = result.head_timeout
	}

	if result.body_timeout == 0 {
		result.body_timeout = H1_DEFAULT_TIMEOUT
	}

	if result.write_timeout == 0 {
		result.write_timeout = H1_DEFAULT_WRITE_TIMEOUT
	}

	if result.min_transfer_rate == 0 {
		result.min_transfer_rate = H1_DEFAULT_MIN_TRANSFER_RATE
	}

	if result.max_drain_bytes == 0 {
		result.max_drain_bytes = H1_DEFAULT_MAX_DRAIN_BYTES
	}

	valid :=
		result.max_head_bytes > 0 &&
		result.max_head_bytes <= http.MAX_RECEIVED_HEADER_SIZE &&
		result.max_headers > 0 &&
		result.max_headers <= http.MAX_RECEIVED_HEADERS &&
		result.max_header_value_bytes >= 0 &&
		result.max_request_body_bytes > 0 &&
		result.max_request_body_bytes <= http.MAX_BODY_SIZE &&
		result.max_requests >= 0 &&
		result.request_bytes >= REQUEST_BLOCK_BYTES &&
		result.request_bytes <= H1_MAX_REQUEST_BYTES &&
		(result.buffers == nil ||
				result.buffers.block_bytes >= h1_buffer_bytes(result.max_head_bytes)) &&
		result.max_connection_duration >= 0 &&
		(result.max_drain_bytes == H1_DRAIN_OFF ||
				result.max_drain_bytes > 0 && result.max_drain_bytes <= http.MAX_BODY_SIZE)

	for timeout in (
		[4]time.Duration{
			result.idle_timeout,
			result.head_timeout,
			result.body_timeout,
			result.write_timeout,
		}

	) {
		valid = valid && timeout > 0 && timeout <= H1_MAX_TIMEOUT
	}

	return result, valid
}

h1_head_step :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	if cause := h1_head_acquire(c); cause != nil {
		if cause == budget.Allocator_Error.Exhausted {
			return h1_head_starved(c)
		}

		return h1_server_fail(c, budget_allocator_failure(cause)), false
	}

	raw := string(c._input[:c._used])

	if length := v1.request_head_length(raw); length >= 0 {
		h1_request_begin(c, length)
		return .Yield, true
	}

	started := raw[v1.request_leading_empty(raw):]

	if end := strings.index(started, v1.CRLF); end >= 0 {
		probe: v1.Request_Head
		if status := v1.request_line_decode(started[:end], &probe); status != .None {
			h1_answer(c, status, protocol_failed(), http.HTTP_Error.Invalid_Header)
			return .Yield, true
		}
	}

	idle := h1_head_not_started(raw)

	if idle && (sync.atomic_load(&c._shutdown) || h1_server_aged(c)) {
		return h1_server_close(c), false
	}

	if c._used == len(c._input) && len(c._input) < c._config.max_head_bytes {
		size := c._config.max_head_bytes

		if cause, failure, refusal := h1_buffer_resize(c, &c._input, size, c._used); cause != nil {
			if c._budget_failure == .None {
				c._budget_failure = refusal
			}

			h1_answer(c, .Service_Unavailable, failure, cause)
			return .Yield, true
		}
	}

	if c._used == len(c._input) {
		line := raw[v1.request_leading_empty(raw):]
		status := http.HTTP_Status.Request_Header_Fields_Too_Large

		if len(line) > 0 && !strings.contains(line, v1.CRLF) {
			status = .URI_Too_Long
			if !strings.contains(line, " ") {
				status = .Not_Implemented
			}
		}

		h1_answer(c, status, .Capacity, .Header_Oversized)
		return .Yield, true
	}

	deadline := h1_head_deadline(c, idle)
	n, error := stream_read(c._stream, c._input[c._used:], deadline)

	switch {
	case error == nil:
		c._used += n
		intrinsics.atomic_add_explicit(&c._stats.bytes_received, u64(n), .Relaxed)
		return .Yield, true
	case error_is(error, .Pending):
		if c._used == 0 && c._out_at == c._out_used {
			h1_head_close(c)
		}

		if idle && c._idle == {} {
			c._idle = deadline_after(c._runtime, c._config.idle_timeout)
		} else if !idle && c._head == {} {
			c._head = deadline_after(c._runtime, c._config.head_timeout)
		}

		return h1_server_wait_step(c, true, false, h1_head_deadline(c, idle))
	case error_is(error, .Deadline_Exceeded):
		if idle {
			return h1_server_close(c), false
		}

		h1_answer(c, .Request_Timeout, .Deadline_Exceeded, .Deadline_Failed)
		return .Yield, true
	case error_is(error, .EOF):
		if !idle {
			h1_server_record(c, protocol_failed(), .Header_Incomplete)
		}

		return h1_server_close(c), false
	}

	return h1_server_fail(c, error), false
}

h1_head_starved :: proc(c: ^H1_Server) -> (Resume_Result, bool) {
	assert(c._blocks.fixed)

	if !c._starving {
		c._starving = true
		intrinsics.atomic_add_explicit(&c._stats.starved, 1, .Relaxed)
	}

	idle := c._used == 0

	if idle && (sync.atomic_load(&c._shutdown) || h1_server_aged(c)) {
		return h1_server_close(c), false
	}

	if idle && c._idle == {} {
		c._idle = deadline_after(c._runtime, c._config.idle_timeout)
	} else if !idle && c._head == {} {
		c._head = deadline_after(c._runtime, c._config.head_timeout)
	}

	limit := h1_head_deadline(c, idle)

	if deadline_expired(c._runtime, limit) {
		if !idle {
			h1_server_record(c, .Deadline_Exceeded, .Deadline_Failed)
		}

		return h1_server_close(c), false
	}

	c._waiter.wake, c._waiter.user = h1_head_wake, c
	if !budget.block_pool_wait(c._blocks, &c._waiter, h1_head_need_blocks(c)) {
		return .Yield, true
	}

	result, _ := h1_server_wait_step(c, false, false, limit)

	if result == .Done {
		h1_head_wait_end(c)
	}

	return result, false
}

h1_head_wake :: proc(user: rawptr) -> bool {
	c := cast(^H1_Server)user

	return wake(c._runtime, c._task)
}

h1_head_acquire :: proc(c: ^H1_Server) -> budget.Error {
	if cause := h1_head_open(c); cause != nil {
		return cause
	}

	h1_head_wait_end(c)
	return nil
}

h1_head_wait_end :: proc(c: ^H1_Server) {
	if !c._starving {
		return
	}

	budget.block_pool_wait_end(c._blocks, &c._waiter)
	c._starving = false
}

h1_head_need_blocks :: proc(c: ^H1_Server) -> int {
	need := 0

	if h1_head_block_wanted(c) {
		need += 1
	}

	if c._seed_block == nil {
		need += 1
	}

	return need
}

h1_head_block_wanted :: proc(c: ^H1_Server) -> bool {
	if c._head_block != nil {
		return false
	}

	return c._input == nil || c._out == nil
}

h1_head_deadline :: proc(c: ^H1_Server, idle: bool) -> Deadline {
	if idle {
		return h2_earlier(c._idle, c._aged_at)
	}

	return c._head
}

h1_head_not_started :: proc(raw: string) -> bool {
	rest := raw[v1.request_leading_empty(raw):]

	return rest == "" || rest == "\r"
}

h1_request_begin :: proc(c: ^H1_Server, length: int) {
	raw := string(c._input[:length])
	intrinsics.atomic_add_explicit(&c._stats.requests, 1, .Relaxed)
	allocation: budget.Error

	if refusal := h1_request_arena(c); refusal != .None {
		allocation = refusal
	}

	if allocation != nil {
		if c._budget_failure == .None {
			c._budget_failure = allocation.(budget.Scope_Error) or_else .None
		}

		h1_answer(
			c,
			.Service_Unavailable,
			budget_allocator_failure(allocation),
			allocation.(mem.Allocator_Error) or_else .Out_Of_Memory,
		)
		return
	}

	h1_request_seed(c)
	internal := budget.arena_allocator(&c._arena)
	count := min(strings.count(raw, "\n"), c._config.max_headers)
	rejected := budget_rejections(internal)
	storage, error := mem.alloc_bytes_non_zeroed(
		count * size_of(http.Header),
		align_of(http.Header),
		internal,
	)
	headers := (cast([^]http.Header)raw_data(storage))[:count] if error == nil else nil

	if error != nil {
		failure, refusal := allocation_failure_budget(internal, error, rejected)
		h1_arena_end(c)
		budget.scope_tree_close_operation(&c._tree)
		if c._budget_failure == .None {
			c._budget_failure = refusal
		}

		h1_answer(c, .Service_Unavailable, failure, error)
		return
	}

	c._headers = headers
	head, status := v1.request_head_decode_framed(raw, headers, true)

	if status == .None && c._config.max_header_value_bytes > 0 {
		for field in head.headers {
			if len(field.value) > c._config.max_header_value_bytes {
				status = .Request_Header_Fields_Too_Large
				break
			}
		}
	}

	if status != .None {
		if status == .Request_Header_Fields_Too_Large {
			h1_answer(c, status, .Capacity, http.HTTP_Error.Header_Limit)
		} else {
			h1_answer(c, status, protocol_failed(), http.HTTP_Error.Invalid_Header)
		}

		return
	}

	limit := c._config.max_request_body_bytes

	if head.content_length > 0 && i64(head.content_length) > limit {
		h1_answer(c, .Content_Too_Large, .Capacity, .Body_Oversized)
		return
	}

	path, _, path_error := h1_request_target(raw, internal)

	if path_error != nil {
		failure, refusal := allocation_failure_budget(internal, path_error, rejected)
		h1_arena_end(c)
		budget.scope_tree_close_operation(&c._tree)
		if c._budget_failure == .None {
			c._budget_failure = refusal
		}

		h1_answer(c, .Service_Unavailable, failure, path_error)
		return
	}

	c._request = {
		method           = head.method,
		path             = path,
		authority        = head.authority,
		scheme           = "https" if c._stream.kind != .TCP else "http",
		version          = head.version,
		headers          = head.headers,
		content_length   = i64(head.content_length),
		expects_continue = head.expect_continue,
		upgrade          = h1_request_upgrade(head.version, head.headers),
	}

	c._at = length
	sync.lock(&c._request_mu)
	c._request_live = true
	sync.unlock(&c._request_mu)
	c._body_done = false

	switch {
	case head.chunked:
		c._framing = .Chunked
		c._request.content_length = -1
		before := budget_rejections(internal)
		chunk, refused := new(v1.Chunk_Decoder, internal)

		if refused != nil {
			failure, refusal := allocation_failure_budget(internal, refused, before)

			if c._budget_failure == .None {
				c._budget_failure = refusal
			}

			h1_answer(c, .Service_Unavailable, failure, refused)
			return
		}

		c._chunk = chunk
		if v1.chunk_decoder_init(
			c._chunk,
			u64(limit),
			c._config.max_head_bytes,
			c._config.max_headers,
		) != nil {
			h1_answer(c, .Internal_Server_Error, internal_fault(), .Invalid_Config)
			return
		}
	case head.content_length > 0:
		c._framing = .Length
		c._remaining = u64(head.content_length)
	case:
		c._framing = .None
		c._body_done = true
	}

	c._keep_alive =
		!h1_request_wants_close(&c._request) &&
		h1_server_more_requests(c._config.max_requests, c._requests + 1) &&
		!sync.atomic_load(&c._shutdown) &&
		!h1_server_aged(c)
	c._awaiting = head.expect_continue && !c._body_done && c._used == length
	c._continue = c._awaiting && !c._config.no_continue
	c._continue_sent = 0
	h1_transfer_begin(&c._read, c._config.body_timeout)
	h1_transfer_begin(&c._continue_wait, c._config.write_timeout)
	c._continue_blocked = false
	c._phase = .Request
}

h1_request_step :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	if c._deadline != {} && !c._response_done && deadline_expired(c._runtime, c._deadline) {
		return h1_response_expired(c)
	}

	if h1_peer_watched(c) {
		if gone, error := h1_peer_left(c); gone {
			if error_is(error, .EOF) {
				c._watch_off = true
				c._close_after = true
			} else {
				h1_server_record(c, error, .Deadline_Failed if is_timeout(error) else .IO_Failed)
				h1_server_abort(c)
				return .Done, false
			}
		}
	}

	progress, error := h1_response_pump(c)

	if error != nil && !error_is(error, .Pending) {
		return h1_server_fail(c, error), false
	}

	called := false
	step := Resume_Result.Waiting

	if !c._handler_done {
		h1_transfer_resume(c, &c._read)
		c._want_read = false
		exchange_store_heard(c._store)
		step = c._handler(c, &c._request, c._user)
		called = true
		if c._phase != .Request {
			return .Yield, true
		}

		if step == .Done {
			c._handler_done = true
		}

		more_progress: bool
		more_progress, error = h1_response_pump(c)
		if error != nil && !error_is(error, .Pending) {
			return h1_server_fail(c, error), false
		}

		progress = progress || more_progress
	}

	if c._handler_done {
		if !c._responded {
			status := c._body_status if c._body_status != .None else .Internal_Server_Error
			cause := c._body_error if c._body_error != nil else Error(.Wrong_Phase)
			h1_answer(c, status, cause, c._failure if c._failure != nil else .Invalid_Config)
			return .Yield, true
		}

		if c._response_done {
			if !c._body_done && !c._close_after {
				return h1_drain_step(c)
			}

			return h1_request_end(c)
		}

		if c._exchange == nil && !c._inline {
			h1_server_record(c, .Host_Cancelled, .Unexpected_EOF)
			return h1_server_close(c), false
		}

		if c._exchange != nil &&
		   c._out_at == c._out_used &&
		   !exchange_store_waits(c._store) &&
		   c._exchange.state == .Producing {
			h1_server_record(c, .Wrong_Phase, .Unexpected_EOF)
			return h1_server_close(c), false
		}
	}

	if progress || (called && step == .Yield) || (called && step == .Done) {
		return .Yield, true
	}

	write := error_is(error, .Pending)
	deadline: Deadline
	if write {
		deadline = h1_transfer_wait(c, &c._write, h1_transfer_rate(c, c._write_rate))
	} else if c._continue_blocked {
		write = true
		deadline = h1_transfer_wait(c, &c._continue_wait, 0)
	} else if c._want_read {
		deadline = h1_transfer_wait(c, &c._read, h1_transfer_rate(c, c._read_rate))
	}

	if c._deadline != {} && (deadline == {} || c._deadline.at < deadline.at) {
		deadline = c._deadline
	}

	if exchange_store_starved(c._store) {
		retry := deadline_after(c._runtime, EXCHANGE_STORE_RETRY)

		if deadline == {} || retry.at < deadline.at {
			deadline = retry
		}
	}

	return h1_server_wait_step(c, c._want_read || h1_peer_watched(c), write, deadline)
}

h1_peer_watched :: proc(c: ^H1_Server) -> bool {
	return(
		c._phase == .Request &&
		!c._handler_done &&
		!c._response_done &&
		c._body_done &&
		!c._want_read &&
		!c._watch_off &&
		c._at == c._used &&
		c._staged_at == c._staged_used &&
		c._used < len(c._input)
	)
}

h1_peer_left :: proc(c: ^H1_Server) -> (bool, Error) {
	n, error := stream_read(c._stream, c._input[c._used:], {})

	if n > 0 {
		c._used += n
		c._watch_off = true
		intrinsics.atomic_add_explicit(&c._stats.bytes_received, u64(n), .Relaxed)
	}

	switch {
	case error == nil || error_is(error, .Pending):
		return false, nil
	}

	return true, error
}

h1_response_expired :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	if c._responded {
		h1_server_record(c, .Deadline_Exceeded, .Deadline_Failed)
		h1_server_abort(c)
		return .Done, false
	}

	holding := !c._handler_done
	h1_answer(c, .Service_Unavailable, .Deadline_Exceeded, .Deadline_Failed)
	if holding {
		c._handler_done = true
		c._request.closed, c._request.reset = true, true
		_ = c._handler(c, &c._request, c._user)
	}

	return .Yield, true
}

h1_send_step :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	h1_transfer_resume(c, &c._write)

	if error := h1_write_refused(c, .Pending); !error_is(error, .Pending) {
		return h1_server_fail(c, error), false
	}

	deadline := h1_transfer_wait(c, &c._write, h1_transfer_rate(c, c._write_rate))

	return h1_server_wait_step(c, false, true, deadline)
}

h1_final_step :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	h1_transfer_resume(c, &c._write)
	for c._out_at < c._out_used {
		n, error := stream_write(c._stream, c._out[c._out_at:c._out_used], {})

		if n > 0 {
			c._out_at += n
			h1_written(c, n)
		}

		switch {
		case error == nil:
			continue
		case error_is(error, .Pending):
			return h1_send_step(c)
		}

		return h1_server_fail(c, error), false
	}

	if c._phase == .Upgrade {
		if c._at < c._used {
			c._prefetched = c._input[c._at:c._used]
		} else if c._staged_at < c._staged_used {
			c._prefetched = c._staging[c._staged_at:c._staged_used]
		}

		c._upgraded = true
		c._requests += 1
	}

	return h1_server_close(c), false
}

h1_response_pump :: proc(c: ^H1_Server) -> (progress: bool, error: Error) {
	if !c._responded || c._response_done || (c._exchange == nil && !c._inline) {
		return
	}

	x := c._exchange
	h1_transfer_resume(c, &c._write)

	if c._sending > 0 && !exchange_serving(x) {
		c._sending = 0
		reason, _ := x.failure.(HTTP_Error)
		h1_server_record(c, .Host_Cancelled, reason if reason != .None else .Unexpected_EOF)
		return false, .Host_Cancelled
	}

	for {
		if c._sending == 0 && x != nil {
			if c._out_at == c._out_used {
				h1_out_mark(c)
				c._out_at, c._out_used = 0, 0
			}

			if h1_response_take(c, x) {
				progress = true
			}
		}

		parts: [WRITE_PARTS_MAX][]u8 = ---
		count := h1_output_parts(c, parts[:])

		if count == 0 {
			if c._inline {
				c._response_done = true
				return true, {}
			}

			#partial switch x.state {
			case .Producing:
				return
			case .Finishing:
				assert(!c._chunked || c._terminal)
				if failure := exchange_complete(x); failure != nil {
					h1_server_record(c, .Wrong_Phase, nil)
					return progress, .Wrong_Phase
				}

				h1_unanswer(c)
				c._response_done = true
				return true, {}
			case .Complete:
				h1_unanswer(c)
				c._response_done = true
				return true, {}
			}

			reason, _ := x.failure.(HTTP_Error)
			h1_server_record(c, .Host_Cancelled, reason if reason != .None else .Unexpected_EOF)
			return progress, .Host_Cancelled
		}

		n: int
		written: Error
		if count == 1 {
			n, written = stream_write(c._stream, parts[0], {})
		} else {
			n, written = stream_write_parts(c._stream, parts[:count], {})
		}

		sending := c._sending

		if n > 0 {
			h1_output_advance(c, n)
			progress = true
			h1_written(c, n)
		}

		if c._chunked && sending > 0 && c._sending == 0 {
			assert(c._out_at == c._out_used)
			h1_out_mark(c)
			c._out_at, c._out_used = 0, copy(c._out, v1.CRLF)
		}

		if written != nil {
			return progress, h1_write_refused(c, written)
		}
	}
}

h1_output_parts :: proc(c: ^H1_Server, parts: [][]u8) -> (count: int) {
	if c._out_at < c._out_used {
		parts[0] = c._out[c._out_at:c._out_used]
		count = 1
	}

	if c._store != nil {
		return count + budget.arena_pieces_parts(c._store.unsent, parts[count:], c._sending)
	}

	return count + budget.arena_pieces_parts(c._pieces, parts[count:])
}

h1_output_advance :: proc(c: ^H1_Server, octets: int) {
	from_out := min(octets, c._out_used - c._out_at)
	c._out_at += from_out

	if c._store != nil {
		c._sending -= octets - from_out
		exchange_store_sent(c._store, octets - from_out)
	} else {
		budget.arena_pieces_skip(&c._pieces, octets - from_out)
	}
}

h1_response_take :: proc(c: ^H1_Server, x: ^Exchange_Body) -> bool {
	assert(c._sending == 0)

	if !exchange_serving(x) {
		return false
	}

	if !c._body_allowed {
		exchange_store_sent(c._store, c._store.waits)
	}

	room := len(c._out) - c._out_used
	waits := c._store.waits

	if waits == 0 {
		if x.state == .Finishing && c._chunked && !c._terminal && room >= len(H1_LAST_CHUNK) {
			c._terminal = true
			c._out_used += copy(c._out[c._out_used:], H1_LAST_CHUNK)
			return true
		}

		return c._store.room
	}

	if c._chunked {
		if room < H1_CHUNK_LINE_BYTES {
			return false
		}

		size := strconv.write_uint(c._out[c._out_used:], u64(waits), 16)
		c._out_used += len(size)
		c._out_used += copy(c._out[c._out_used:], v1.CRLF)
	}

	c._sending = waits
	return true
}

h1_drain_allowed :: proc(c: ^H1_Server) -> bool {
	limit := c._config.max_drain_bytes

	if limit <= 0 || c._body_error != nil {
		return false
	}

	if c._awaiting && c._continue_sent == 0 {
		return false
	}

	return c._framing != .Length || c._remaining <= u64(limit)
}

h1_drain_step :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	if sync.atomic_load(&c._shutdown) || h1_server_aged(c) {
		return h1_request_end(c)
	}

	scratch: [4 * mem.Kilobyte]u8
	error, failure := c._error, c._failure
	n, read := h1_request_read(c, scratch[:])

	switch {
	case read == nil:
		c._drained += i64(n)
		if c._drained > c._config.max_drain_bytes {
			c._close_after = true
			return h1_request_end(c)
		}

		if c._body_done {
			return h1_request_end(c)
		}

		return .Yield, true
	case error_is(read, .EOF):
		return h1_request_end(c)
	case error_is(read, .Pending):
		deadline := h1_transfer_wait(c, &c._read, h1_transfer_rate(c, c._read_rate))

		return h1_server_wait_step(c, true, false, deadline)
	}

	c._error, c._failure = error, failure
	c._close_after = true

	return h1_request_end(c)
}

h1_request_end :: proc(c: ^H1_Server) -> (result: Resume_Result, more: bool) {
	if stream_sending(c._stream) {
		return h1_send_step(c)
	}

	c._requests += 1
	close :=
		c._close_after ||
		!c._keep_alive ||
		!c._body_done ||
		!h1_server_more_requests(c._config.max_requests, c._requests) ||
		sync.atomic_load(&c._shutdown) ||
		h1_server_aged(c)
	h1_request_release(c)
	c._phase = .Head
	if close {
		return h1_server_close(c), false
	}

	h1_in_mark(c)

	if c._at < c._used {
		assert(c._staged_at == c._staged_used)
		c._used = copy(c._input, c._input[c._at:c._used])
	} else if c._staged_at < c._staged_used {
		c._input, c._staging = c._staging, c._input
		c._used = copy(c._input, c._input[c._staged_at:c._staged_used])
	} else {
		c._used = 0
	}

	c._at, c._staged_at, c._staged_used = 0, 0, 0
	if c._staging != nil {
		h1_buffer_drop(c, &c._staging)
	}

	h1_buffers_shrink(c)
	c._idle, c._head = {}, {}

	return .Yield, true
}

h1_request_release :: proc(c: ^H1_Server) {
	if c._deferred_on {
		deferred_destroy(&c._deferred)
		c._deferred_on = false
	}

	c._exchange = nil
	h1_unanswer(c)
	h1_arena_end(c)
	sync.lock(&c._request_mu)
	c._request_live = false
	c._request_allocator = {}
	refusal := c._request_refusal
	c._request_refusal = .None
	sync.unlock(&c._request_mu)
	if c._budget_failure == .None {
		c._budget_failure = refusal
	}

	budget.scope_tree_close_operation(&c._tree)
	c._request = {}
	c._headers = nil
	c._framing = .None
	c._remaining = 0
	c._chunk = nil

	c._body_done = false
	c._body_error = {}
	c._body_status = .None
	c._continue = false
	c._continue_sent = 0
	c._read = {}
	c._read_rate, c._write_rate = 0, 0
	c._continue_wait, c._continue_blocked = {}, false
	c._awaiting, c._drained = false, 0
	c._handler_done = false
	c._want_read = false
	c._keep_alive = false
	c._close_after = false
	c._responded = false
	c._response_done = false
	c._inline, c._pieces = false, {}
	c._body_allowed = false
	c._chunked = false
	c._until_close = false
	c._terminal = false
	c._write = {}
	c._deadline, c._watch_off = {}, false
	h1_out_mark(c)
	c._out_at, c._out_used = 0, 0
}

h1_answer :: proc(c: ^H1_Server, status: http.HTTP_Status, error: Error, failure: http.Error) {
	h1_server_record(c, error, failure)
	if c._responded {
		c._phase = .Answer
		h1_out_mark(c)
		c._out_at, c._out_used = 0, 0
		return
	}

	interim := h1_continue_rest(c)
	date_buffer: [http.DATE_LENGTH]u8
	date := server_date(date_buffer[:])
	n, error := v1.response_head_encode_profile(
		c._out[len(interim):],
		{ status = status, content_length = 0 },
		.Close,
		date = date,
	)

	if error != nil {
		n = 0
	}

	n += h1_continue_settle(c, interim)
	h1_out_mark(c)
	c._out_at, c._out_used = 0, n
	c._responded = true
	c._phase = .Answer
	h1_write_begin(c)
}

h1_continue_rest :: proc(c: ^H1_Server) -> string {
	interim := v1.RESPONSE_CONTINUE

	if !c._continue || c._continue_sent <= 0 || c._continue_sent >= len(interim) {
		return ""
	}

	return interim[c._continue_sent:]
}

h1_continue_settle :: proc(c: ^H1_Server, rest: string) -> int {
	n := copy(c._out, rest)
	c._continue = false
	c._continue_blocked = false

	return n
}

h1_continue_write :: proc(c: ^H1_Server) -> Error {
	interim := v1.RESPONSE_CONTINUE

	h1_transfer_resume(c, &c._continue_wait)
	c._continue_blocked = false
	for c._continue_sent < len(interim) {
		n, error := stream_write(c._stream, transmute([]u8)interim[c._continue_sent:], {})

		if n > 0 {
			c._continue_sent += n
			intrinsics.atomic_add_explicit(&c._stats.bytes_sent, u64(n), .Relaxed)
			h1_transfer_progress(&c._continue_wait, n, 0)
		}

		switch {
		case error == nil:
			continue
		case error_is(error, .Pending):
			h1_write_patience(c, &c._continue_wait)
			if h1_transfer_expired(&c._continue_wait, 0) {
				return h1_body_fail(c, .Deadline_Exceeded, .Request_Timeout, .Deadline_Failed)
			}

			c._continue_blocked = true
			return error
		case error_is(error, .Deadline_Exceeded):
			return h1_body_fail(c, error, .Request_Timeout, .Deadline_Failed)
		}

		return h1_body_fail(c, error, .None, .IO_Failed)
	}

	c._continue = false

	return {}
}

h1_body_read :: proc(c: ^H1_Server, buffer: []u8) -> (int, Error) {
	n, error := stream_read(c._stream, buffer, {})

	if n > 0 {
		c._awaiting = false
		intrinsics.atomic_add_explicit(&c._stats.bytes_received, u64(n), .Relaxed)
		h1_transfer_progress(&c._read, n, h1_transfer_rate(c, c._read_rate))
	}

	switch {
	case error == nil:
		return n, {}
	case error_is(error, .Pending):
		return 0, h1_read_pending(c)
	case error_is(error, .Deadline_Exceeded):
		return 0, h1_body_fail(c, error, .Request_Timeout, .Deadline_Failed)
	case error_is(error, .EOF):
		return 0, h1_body_fail(c, protocol_failed(), .Bad_Request, .Unexpected_EOF)
	}

	return 0, h1_body_fail(c, error, .None, .IO_Failed)
}

h1_body_fail :: proc(
	c: ^H1_Server,
	error: Error,
	status: http.HTTP_Status,
	failure: http.Error,
) -> Error {
	c._body_error = error
	c._body_status = status
	c._close_after = true
	h1_server_record(c, error, failure)

	return error
}

h1_server_stop_passed :: proc(c: ^H1_Server) -> bool {
	if c._phase != .Request {
		return false
	}

	if c._handler_done && c._response_done && !stream_sending(c._stream) {
		return false
	}

	stop := h1_server_stop(c)

	return stop != {} && deadline_expired(c._runtime, stop)
}

H1_FIT_PERIOD :: time.Second

h1_server_over_share :: proc(c: ^H1_Server) -> bool {
	if budget.block_tally_excess(budget.block_tally_read(&c._tally), c._blocks) == {} {
		c._over_until = {}

		return false
	}

	if c._over_until == {} {
		c._over_until = deadline_after(c._runtime, H1_FIT_PERIOD)
	}

	return deadline_expired(c._runtime, c._over_until)
}

h1_server_wake :: proc(c: ^H1_Server, deadline: Deadline) -> Deadline {
	wake := deadline

	if c._phase == .Request {
		wake = h2_earlier(wake, h1_server_stop(c))
	}

	if budget.block_tally_above_kept(budget.block_tally_read(&c._tally)) {
		wake = h2_earlier(wake, deadline_after(c._runtime, H1_FIT_PERIOD))
	}

	return wake
}

h1_server_wait_step :: proc(
	c: ^H1_Server,
	read, write: bool,
	deadline: Deadline,
) -> (Resume_Result, bool) {
	wake := h1_server_wake(c, deadline)
	error, progressed := stream_wait_progress(c._stream, read, write, wake)

	switch {
	case error == nil:
		return .Yield, progressed
	case error_is(error, .Pending):
		return .Waiting, false
	}

	return h1_server_fail(c, error), false
}

h1_server_fail :: proc(c: ^H1_Server, error: Error) -> Resume_Result {
	h1_server_record(c, error, .Deadline_Failed if is_timeout(error) else .IO_Failed)

	if stream_blocked(c._stream) &&
	   h1_transfer_expired(&c._write, h1_transfer_rate(c, c._write_rate)) {
		h1_server_abort(c)
		return .Done
	}

	return h1_server_close(c)
}

h1_server_close :: proc(c: ^H1_Server) -> Resume_Result {
	h1_head_wait_end(c)
	holding := c._phase == .Request && !c._handler_done
	c._phase = .Closed
	h1_unanswer(c)
	if holding {
		c._handler_done = true
		c._request.closed, c._request.reset = true, true
		_ = c._handler(c, &c._request, c._user)
	}

	if h1_cut_answer_looks_whole(c) && !c._aborted {
		c._aborted = true
		stream_reset(c._stream)
	}

	return .Done
}

h1_cut_answer_looks_whole :: proc(c: ^H1_Server) -> bool {
	return c._until_close && (!c._response_done || stream_sending(c._stream))
}

h1_server_abort :: proc(c: ^H1_Server) {
	_ = h1_server_close(c)
	if !c._aborted && !c._taken {
		c._aborted = true
		stream_abort(c._stream)
	}
}

h1_server_stop :: proc(c: ^H1_Server) -> Deadline {
	if !sync.atomic_load(&c._shutdown) {
		return {}
	}

	return { at = sync.atomic_load(&c._stop_at), epoch = sync.atomic_load(&c._stop_epoch) }
}

h1_server_record :: proc(c: ^H1_Server, error: Error, failure: http.Error) {
	if c._error == nil {
		c._error = error
	}

	if c._failure == nil {
		c._failure = failure
	}
}

h1_written :: proc(c: ^H1_Server, n: int) {
	intrinsics.atomic_add_explicit(&c._stats.bytes_sent, u64(n), .Relaxed)
}

h1_write_begin :: proc(c: ^H1_Server) {
	h1_transfer_begin(&c._write, c._config.write_timeout)
	c._write.confirmed = stream_sent(c._stream)
}

h1_write_progress :: proc(c: ^H1_Server) {
	t, rate := &c._write, h1_transfer_rate(c, c._write_rate)

	if t.account.charged - t.looked < http.RATE_TICK && !h1_transfer_expired(t, rate) {
		return
	}

	confirmed := stream_confirmed(c._stream)
	h1_transfer_progress(t, confirmed - t.confirmed, rate)
	t.confirmed, t.looked = confirmed, t.account.charged
	h1_write_patience(c, t)
}

h1_write_patience :: proc(c: ^H1_Server, t: ^H1_Transfer) {
	pressed := c._config.pressed != nil && c._config.pressed(c._user)
	http.rate_patience(&t.account, c._config.write_timeout, pressed)
}

h1_server_reusable :: proc(c: ^H1_Server) -> bool {
	return c._keep_alive && !c._close_after && !sync.atomic_load(&c._shutdown) && !h1_server_aged(c)
}

h1_server_aged :: proc(c: ^H1_Server) -> bool {
	return c._aged_at != {} && deadline_expired(c._runtime, c._aged_at)
}

h1_server_free :: proc(c: ^H1_Server) {
	if c._head_block != nil {
		c._head_in_seen, c._head_out_seen = H1_HEAD_START_BYTES, H1_OUT_START_BYTES
	}

	if c._allocator.procedure != nil {
		h1_buffer_drop(c, &c._input)
		h1_buffer_drop(c, &c._staging)
		h1_buffer_drop(c, &c._out)
	}

	h1_head_wait_end(c)

	h1_head_block_give(c)
	h1_seed_give(c)
	budget.release(&c._head_lease)
	c._head_charged = 0
	c._input, c._staging, c._out, c._prefetched = nil, nil, nil, nil
	budget.arena_destroy(&c._arena)
	assert(c._tally == {}, "a connection is over and its request holds memory")
	c._arena_per_request = false
	budget.block_pool_release(&c._own_blocks, c._backing)
	c._blocks = nil
	assert(c._buffer_charged == 0)
	budget.release(&c._buffer_lease)
	budget.block_pool_release(&c._own_buffers, c._backing)
	c._buffers = nil
	budget.scope_tree_close(&c._tree)
}

h1_server_release_buffers :: proc(c: ^H1_Server) -> Error {
	if !h1_server_valid(c) || !c._taken {
		return nil
	}

	h1_buffer_drop(c, &c._staging)
	if !h1_in_head_block(c, c._out) {
		h1_buffer_drop(c, &c._out)
	}

	c._out_at, c._out_used, c._prefetched = 0, 0, nil
	c._staged_at, c._staged_used = 0, 0

	return nil
}

h1_arena_begin :: proc(c: ^H1_Server) -> budget.Error {
	c._buffers = c._config.buffers
	if c._buffers == nil {
		config := budget.Block_Pool_Config {
			block_bytes = h1_buffer_bytes(c._config.max_head_bytes),
			keep        = 0,
			backing     = c._allocator,
		}

		error: budget.Allocator_Error
		c._own_buffers, error = budget.block_pool_create(config, c._backing)

		if error != .None {
			return error
		}

		c._buffers = c._own_buffers
	}

	c._blocks = c._config.blocks
	if c._blocks == nil {
		config := budget.Block_Pool_Config {
			block_bytes = REQUEST_BLOCK_BYTES,
			keep        = 1,
			backing     = c._backing,
		}

		error: budget.Allocator_Error
		c._own_blocks, error = budget.block_pool_create(config, c._backing)

		if error != .None {
			return error
		}

		c._blocks = c._own_blocks
	}

	if c._config.request_limits != {} && budget.managed(c._tree.connection) {
		return nil
	}

	if error := budget.arena_init(
		&c._arena,
		c._blocks,
		c._tree.connection,
		c._config.request_bytes,
		&c._tally,
	); error != .None {
		return error
	}

	return nil
}

h1_request_arena :: proc(c: ^H1_Server) -> budget.Scope_Error {
	if c._arena.pool != nil {
		return .None
	}

	limits := c._config.request_limits

	if error := budget.scope_tree_open_operation_scope(&c._tree, limits); error != .None {
		return error
	}

	if error := budget.arena_init(
		&c._arena,
		c._blocks,
		c._tree.operation,
		c._config.request_bytes,
		&c._tally,
	); error != .None {
		budget.scope_tree_close_operation(&c._tree)
		return error
	}

	c._arena_per_request = true
	return .None
}

h1_request_allocator :: proc(c: ^H1_Server) -> mem.Allocator {
	guard := &c._handler_guards[c._requests % len(c._handler_guards)]
	guard^ = {
		arena  = &c._arena,
		check  = h1_handler_allocator_check,
		user   = c,
		serial = u64(c._requests),
	}

	return budget.arena_guarded_allocator(guard)
}

h1_handler_allocator_check :: proc(guard: ^Budget_Arena_Guard) -> bool {
	c := cast(^H1_Server)guard.user

	assert(c != nil)
	ensure(is_current_task(c._task), "async: request_allocator used off the request's task")
	if c._self != c || !c._request_live do return false
	return guard.serial == u64(c._requests)
}

h1_request_storage_allocator :: proc(c: ^H1_Server) -> mem.Allocator {
	if c == nil || !any_thread_enter(&c._gate) {
		return h1_refusing_allocator()
	}

	defer any_thread_leave(&c._gate)
	if c._self != c {
		return h1_refusing_allocator()
	}

	sync.lock(&c._request_mu)
	defer sync.unlock(&c._request_mu)
	if !c._request_live {
		return h1_refusing_allocator()
	}

	if c._request_allocator.procedure != nil {
		return c._request_allocator
	}

	allocator: mem.Allocator
	error: budget.Error
	if !budget.managed(c._tree.connection) {
		allocator = c._backing
	} else if budget.managed(c._tree.operation) {
		allocator, error = budget.scope_tree_bind_operation(&c._tree, c._backing)
	} else {
		allocator, error = budget.scope_tree_adopt_operation(
			&c._tree,
			c._tree.connection,
			c._backing,
		)
	}

	if error != nil {
		c._request_refusal = error.(budget.Scope_Error) or_else .None
		allocator = h1_refusing_allocator()
	}

	c._request_allocator = allocator
	return allocator
}

h1_refusing_allocator :: proc() -> mem.Allocator {
	return { h1_refusing_allocator_proc, nil }
}

h1_refusing_allocator_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	#partial switch mode {
	case .Free:
		return nil, nil if old_memory == nil else .Invalid_Pointer
	case .Free_All:
		return nil, nil
	case .Query_Features:
		return nil, .Mode_Not_Implemented
	}

	return nil, .Out_Of_Memory
}

h1_arena_end :: proc(c: ^H1_Server) {
	if h1_seed_kept(c) {
		c._seed_block = budget.arena_unseed(&c._arena)
	}

	if c._arena_per_request {
		budget.arena_destroy(&c._arena)
		c._arena_per_request = false
		return
	}

	budget.arena_clear(&c._arena)
	c._arena.limit_bytes = c._config.request_bytes
}

h1_seed_kept :: proc(c: ^H1_Server) -> bool {
	if c._blocks == nil || !c._blocks.fixed {
		return false
	}

	return c._head_block != nil && c._seed_block == nil
}

h1_buffer_resize :: proc(
	c: ^H1_Server,
	buffer: ^[]u8,
	size, keep: int,
) -> (
	cause: mem.Allocator_Error,
	failure: Error,
	refusal: budget.Scope_Error,
) {
	assert(size > 0)
	assert(size <= c._buffers.block_bytes)
	assert(keep >= 0)
	assert(keep <= size)
	assert(keep <= len(buffer^))

	charged := c._buffers.fixed && c._head_managed

	if charged {
		if refused := h1_buffer_charge(c, c._buffer_charged + size); refused != .None {
			return .Out_Of_Memory, .Capacity, refused
		}
	}

	rejected := budget_rejections(c._allocator)
	slot, taken := budget.block_take(c._buffers)

	if taken != nil {
		if charged {
			h1_buffer_charge(c, c._buffer_charged - size)
		}

		if lacking, allocator := taken.(mem.Allocator_Error); allocator {
			failure, refusal = allocation_failure_budget(c._allocator, lacking, rejected)
			return lacking, failure, refusal
		}

		return .Out_Of_Memory, budget_allocator_failure(taken), .None
	}

	next := slot[:size]
	copy(next, buffer[:keep])
	if buffer == &c._input {
		h1_in_mark(c)
	}

	h1_buffer_drop(c, buffer)
	buffer^ = next
	_ = h1_head_charge(c, h1_head_need(c))

	return
}

h1_buffer_drop :: proc(c: ^H1_Server, buffer: ^[]u8) {
	if buffer^ != nil && !h1_in_head_block(c, buffer^) {
		if c._buffers.fixed && c._head_managed {
			h1_buffer_charge(c, c._buffer_charged - len(buffer^))
		}

		mem.zero_explicit(raw_data(buffer^), len(buffer^))
		budget.block_give(c._buffers, raw_data(buffer^))
	}

	buffer^ = nil
}

h1_buffer_charge :: proc(c: ^H1_Server, bytes: int) -> budget.Scope_Error {
	assert(bytes >= 0)
	assert(c._head_managed)
	if bytes == c._buffer_charged {
		return .None
	}

	if bytes == 0 {
		budget.release(&c._buffer_lease)
	} else if c._buffer_lease == {} {
		lease, refused := budget.reserve(c._tree.connection, { bytes = u64(bytes) })

		if refused != .None {
			return refused
		}

		c._buffer_lease = lease
	} else {
		cost := budget.Cost {
			bytes = u64(bytes),
		}

		if refused := budget.replace(&c._buffer_lease, cost); refused != .None {
			return refused
		}
	}

	budget.gauge_add(c._buffers.gauge, i64(c._buffer_charged - bytes))
	c._buffer_charged = bytes
	return .None
}

h1_in_head_block :: proc(c: ^H1_Server, buffer: []u8) -> bool {
	base, at := uintptr(c._head_block), uintptr(raw_data(buffer))

	return c._head_block != nil && at >= base && at < base + REQUEST_BLOCK_BYTES
}

h1_head_open :: proc(c: ^H1_Server) -> budget.Error {
	if c._blocks.fixed {
		h1_head_blocks(c) or_return
	}

	if c._input != nil && c._out != nil {
		return nil
	}

	if c._head_block == nil {
		if refused := h1_head_charge(c, h1_head_need(c)); refused != .None {
			return refused
		}

		c._head_block = budget.block_take(c._blocks) or_return
		h1_head_gauge(c)
	}

	if c._input == nil {
		c._input = c._head_block[:min(H1_HEAD_START_BYTES, c._config.max_head_bytes)]
	}

	if c._out == nil {
		c._out = c._head_block[H1_HEAD_START_BYTES:][:H1_OUT_START_BYTES]
	}

	return nil
}

h1_head_blocks :: proc(c: ^H1_Server) -> budget.Error {
	need := h1_head_need_blocks(c)

	if need == 0 {
		return nil
	}

	if !budget.block_pool_ready(c._blocks, need) {
		return budget.Allocator_Error.Exhausted
	}

	if h1_head_block_wanted(c) {
		if refused := h1_head_charge(c, h1_head_need(c)); refused != .None {
			return refused
		}

		head, taken := budget.block_take(c._blocks)

		assert(taken == nil)
		c._head_block = head
		h1_head_gauge(c)
	}

	if c._seed_block == nil {
		seed, taken := budget.block_take(c._blocks)

		assert(taken == nil)
		c._seed_block = seed
	}

	return nil
}

h1_head_close :: proc(c: ^H1_Server) {
	assert(c._at == c._used && c._out_at == c._out_used && c._staging == nil)
	h1_in_mark(c)
	h1_out_mark(c)
	h1_buffer_drop(c, &c._input)
	h1_buffer_drop(c, &c._out)
	c._at, c._used, c._out_at, c._out_used = 0, 0, 0, 0
	h1_head_block_give(c)
	_ = h1_head_charge(c, h1_head_need(c))
}

h1_head_need :: proc(c: ^H1_Server) -> int {
	need := 0

	if c._input == nil || h1_in_head_block(c, c._input) {
		need += min(H1_HEAD_START_BYTES, c._config.max_head_bytes)
	}

	if c._out == nil || h1_in_head_block(c, c._out) {
		need += H1_OUT_START_BYTES
	}

	return need
}

h1_head_charge :: proc(c: ^H1_Server, bytes: int) -> budget.Scope_Error {
	if !c._head_managed || bytes == c._head_charged {
		return .None
	}

	if bytes == 0 {
		budget.release(&c._head_lease)
	} else if c._head_lease == {} {
		lease, refused := budget.reserve(c._tree.connection, { bytes = u64(bytes) })

		if refused != .None {
			return refused
		}

		c._head_lease = lease
	} else if refused := budget.replace(&c._head_lease, { bytes = u64(bytes) }); refused != .None {
		return refused
	}

	c._head_charged = bytes
	h1_head_gauge(c)
	return .None
}

h1_head_gauge :: proc(c: ^H1_Server) {
	want := 0

	if c._head_block != nil {
		want = c._head_charged
	}

	if c._blocks != nil {
		budget.gauge_add(c._blocks.gauge, i64(c._head_uncounted - want))
	}

	c._head_uncounted = want
}

h1_in_mark :: proc(c: ^H1_Server) {
	if h1_in_head_block(c, c._input) {
		c._head_in_seen = max(c._head_in_seen, c._used)
	}
}

h1_out_mark :: proc(c: ^H1_Server) {
	if h1_in_head_block(c, c._out) {
		c._head_out_seen = max(c._head_out_seen, c._out_used)
	}
}

h1_head_block_give :: proc(c: ^H1_Server) {
	if c._head_block == nil {
		return
	}

	mem.zero_explicit(c._head_block, c._head_in_seen)
	mem.zero_explicit(c._head_block[H1_HEAD_START_BYTES:], c._head_out_seen)
	c._head_in_seen, c._head_out_seen = 0, 0
	budget.block_give(c._blocks, c._head_block)
	c._head_block = nil
	h1_head_gauge(c)
	h1_seed_give(c)
}

h1_seed_give :: proc(c: ^H1_Server) {
	if c._seed_block == nil {
		return
	}

	budget.block_give(c._blocks, c._seed_block)
	c._seed_block = nil
}

h1_request_seed :: proc(c: ^H1_Server) {
	if c._seed_block == nil || c._arena.first != nil {
		return
	}

	if budget.arena_seed(&c._arena, c._seed_block) == .None {
		c._seed_block = nil
		return
	}

	h1_seed_give(c)
}

h1_staging_open :: proc(c: ^H1_Server) -> Error {
	assert(c._staging == nil)
	assert(c._framing == .Chunked)

	cause, failure, refusal := h1_buffer_resize(c, &c._staging, c._config.max_head_bytes, 0)

	if cause == nil {
		return nil
	}

	if c._budget_failure == .None {
		c._budget_failure = refusal
	}

	return h1_body_fail(c, failure, .Service_Unavailable, cause)
}

h1_buffers_shrink :: proc(c: ^H1_Server) {
	assert(c._at == 0)
	assert(c._staging == nil)

	start := min(H1_HEAD_START_BYTES, c._config.max_head_bytes)

	if len(c._input) > start && c._used <= start && !h1_in_head_block(c, c._input) {
		h1_shrink_block(c)

		if c._head_block != nil && h1_head_charge(c, h1_head_need(c) + start) == .None {
			region := c._head_block[:start]
			copy(region, c._input[:c._used])
			h1_buffer_drop(c, &c._input)
			c._input = region
		}
	}

	if len(c._out) > H1_OUT_START_BYTES && c._out_at == c._out_used {
		h1_shrink_block(c)

		if c._head_block != nil &&
		   h1_head_charge(c, h1_head_need(c) + H1_OUT_START_BYTES) == .None {
			h1_buffer_drop(c, &c._out)
			c._out = c._head_block[H1_HEAD_START_BYTES:][:H1_OUT_START_BYTES]
		}
	}
}

h1_shrink_block :: proc(c: ^H1_Server) {
	if c._head_block != nil {
		return
	}

	need := 1 if c._seed_block != nil else 2

	if c._blocks.fixed && !budget.block_pool_has(c._blocks, need) {
		return
	}

	c._head_block, _ = budget.block_take(c._blocks)
	h1_head_gauge(c)
	if c._blocks.fixed && c._seed_block == nil {
		seed, taken := budget.block_take(c._blocks)

		assert(taken == nil)
		c._seed_block = seed
	}
}

h1_out_room :: proc(c: ^H1_Server, fields: []http.Header) -> Error {
	assert(c._out_at == c._out_used)

	if len(c._out) >= H1_OUT_BYTES {
		return nil
	}

	if h1_out_bound(fields) <= len(c._out) {
		return nil
	}

	_, failure, _ := h1_buffer_resize(c, &c._out, H1_OUT_BYTES, 0)

	return failure
}

h1_out_bound :: proc(fields: []http.Header) -> int {
	bound := H1_OUT_FIXED_BYTES

	for field in fields {
		bound += len(field.name) + len(field.value) + len(": \r\n")
	}

	return bound
}

h1_transfer_begin :: proc(t: ^H1_Transfer, stall: time.Duration) {
	t^ = {}
	http.rate_begin(&t.account, 0, stall)
}

h1_transfer_rate :: proc(c: ^H1_Server, override: int) -> i64 {
	rate := override if override != 0 else c._config.min_transfer_rate

	return i64(max(rate, 0))
}

h1_transfer_progress :: proc(t: ^H1_Transfer, count: int, rate: i64) {
	t.account.rate = rate
	if count > 0 {
		t.moved = t.account.charged
		http.rate_pay(&t.account, i64(count))
	}
}

h1_transfer_resume :: proc(c: ^H1_Server, t: ^H1_Transfer) {
	if !t.account.waiting {
		return
	}

	http.rate_tick(&t.account, deadline_after(c._runtime, 0).at, false)
}

h1_transfer_left :: proc(t: ^H1_Transfer, rate: i64) -> time.Duration {
	left := t.account.grace - (t.account.charged - t.moved)

	if rate > 0 {
		left = min(left, t.account.grace - t.account.debt)
	}

	return left
}

h1_transfer_expired :: proc(t: ^H1_Transfer, rate: i64) -> bool {
	return h1_transfer_left(t, rate) <= 0
}

h1_read_pending :: proc(c: ^H1_Server) -> Error {
	if h1_transfer_expired(&c._read, h1_transfer_rate(c, c._read_rate)) {
		return h1_body_fail(c, .Deadline_Exceeded, .Request_Timeout, .Deadline_Failed)
	}

	c._want_read = true
	return .Pending
}

h1_write_refused :: proc(c: ^H1_Server, error: Error) -> Error {
	h1_write_progress(c)

	if error_is(error, .Pending) &&
	   h1_transfer_expired(&c._write, h1_transfer_rate(c, c._write_rate)) {
		return .Deadline_Exceeded
	}

	return error
}

h1_transfer_wait :: proc(c: ^H1_Server, t: ^H1_Transfer, rate: i64) -> Deadline {
	t.account.rate = rate
	peer := !stream_waits_for_records(c._stream)
	http.rate_tick(&t.account, deadline_after(c._runtime, 0).at, peer)
	wait := min(h1_transfer_left(t, rate), http.RATE_TICK)
	t.deadline = deadline_after(c._runtime, max(wait, time.Millisecond))
	return t.deadline
}

h1_request_target :: proc(
	raw: string,
	allocator := context.allocator,
) -> (path: string, allocated: bool, err: mem.Allocator_Error) {
	line := raw[v1.request_leading_empty(raw):]

	if end := strings.index_byte(line, '\r'); end >= 0 {
		line = line[:end]
	}

	first := strings.index_byte(line, ' ')
	last := strings.last_index_byte(line, ' ')

	if first < 0 || last <= first {
		return "", false, nil
	}

	target := line[first + 1:last]

	if target == "*" || strings.has_prefix(target, "/") {
		return target, false, nil
	}

	scheme := strings.index(target, "://")

	if scheme < 0 {
		return target, false, nil
	}

	rest := target[scheme + 3:]
	end := strings.index_any(rest, "/?")

	switch {
	case end < 0:
		return "/", false, nil
	case rest[end] == '/':
		return rest[end:], false, nil
	}

	path, err = strings.concatenate({ "/", rest[end:] }, allocator)

	return path, err == nil, err
}

h1_request_upgrade :: proc(version: string, headers: []http.Header) -> string {
	if version == v1.HTTP_VERSION_1_0 {
		return ""
	}

	listed := false
	value := ""

	for header in headers {
		if http.ascii_equal_fold(header.name, "Upgrade") {
			value = http.trim_ows(header.value)
		}

		if !http.ascii_equal_fold(header.name, "Connection") {
			continue
		}

		remaining := header.value

		for token in strings.split_iterator(&remaining, ",") {
			listed = listed || http.ascii_equal_fold(http.trim_ows(token), "upgrade")
		}
	}

	return value if listed else ""
}

h1_request_wants_close :: proc(request: ^H1_Request) -> bool {
	keep_alive := false

	for header in request.headers {
		if !http.ascii_equal_fold(header.name, "Connection") {
			continue
		}

		remaining := header.value

		for token in strings.split_iterator(&remaining, ",") {
			value := http.trim_ows(token)

			if value == "" {
				continue
			}

			if !http.header_name_valid(value) || http.ascii_equal_fold(value, "close") {
				return true
			}

			keep_alive = keep_alive || http.ascii_equal_fold(value, "keep-alive")
		}
	}

	return request.version == v1.HTTP_VERSION_1_0 && !keep_alive
}

h1_server_open_connection :: proc(
	tree: ^budget.Scope_Tree,
	server: Budget_Scope,
	limits: Budget_Limits,
) -> Budget_Scope_Error {
	if limits == {} {
		return budget.scope_tree_share_connection(tree, server)
	}

	return budget.scope_tree_open_connection(tree, server, limits)
}
