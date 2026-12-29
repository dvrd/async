package async

import "core:crypto"
import "core:mem"
import "core:net"
import "core:time"
import "core:unicode/utf8"
import budget "budget"
import http "http"
import rt "runtime"
import websocket "websocket"

WS_DEFAULT_FRAME_BYTES :: 64 * mem.Kilobyte
WS_DEFAULT_MESSAGE_BYTES :: 256 * mem.Kilobyte
WS_MAX_MESSAGE_BYTES :: 64 * mem.Megabyte
WS_DEFAULT_OUTPUT_BYTES :: WS_DEFAULT_MESSAGE_BYTES
WS_DEFAULT_OUTPUT_MESSAGES :: 256
WS_MAX_OUTPUT_MESSAGES :: 65536
WS_DEFAULT_FRAGMENTS :: 1024
WS_DEFAULT_IDLE_TIMEOUT :: 60 * time.Second
WS_DEFAULT_FRAME_TIMEOUT :: 5 * time.Second
WS_DEFAULT_MESSAGE_TIMEOUT :: 30 * time.Second
WS_DEFAULT_WRITE_TIMEOUT :: 5 * time.Second
WS_DEFAULT_CLOSE_TIMEOUT :: time.Second
WS_PING_OFF :: time.Duration(-1)

WS_MAX_TIMEOUT :: 24 * time.Hour
WS_READ_BYTES :: 16 * mem.Kilobyte
WS_STEP_LIMIT :: 64
WS_PUMP_ROUNDS :: 32
WS_CLOSE_NO_STATUS :: 1005
WS_CLOSE_ABNORMAL :: 1006
WS_H2_CANCEL :: 0x8
WS_H3_CANCEL :: 0x10c

WS_Role :: enum {
	Server,
	Client,
}

WS_Message_Kind :: enum {
	Text,
	Binary,
}

WS_Message :: struct {
	kind:    WS_Message_Kind,
	payload: []u8,
}

WS_Close_Reason :: enum {
	None,
	Refused,
	Peer_Close,
	Local_Close,
	Protocol_Error,
	Invalid_Data,
	Too_Big,
	Timeout,
	Transport,
	Cancelled,
}

WS_Close :: struct {
	reason:    WS_Close_Reason,
	clean:     bool,
	code:      u16,
	peer_code: u16,
	status:    HTTP_Status,
	error:     Error,
	frame:     websocket.Frame_Error,
	message:   websocket.Error,
	upgrade:   websocket.Upgrade_Error,
	budget:    Budget_Scope_Error,
}

WS_Events :: struct {
	on_message:  proc(s: ^WS_Session, message: ^WS_Message, user: rawptr),
	on_writable: proc(s: ^WS_Session, user: rawptr),
	on_close:    proc(s: ^WS_Session, close: ^WS_Close, user: rawptr),
	user:        rawptr,
}

WS_Session_Config :: struct {
	max_frame_bytes:     int,
	max_message_bytes:   int,
	max_output_bytes:    int,
	max_output_messages: int,
	max_fragments:       int,
	idle_timeout:        time.Duration,
	frame_timeout:       time.Duration,
	message_timeout:     time.Duration,
	write_timeout:       time.Duration,
	close_timeout:       time.Duration,
	ping_interval:       time.Duration,
	events:              WS_Events,
	scope:               Budget_Scope,
	allocator:           mem.Allocator,
	_slots:              ^Budget_Block_Pool,
}

WS_Slot_Layout :: struct {
	outputs, input, wire, payloads, message, bytes: int,
}

WS_Tunnel :: union {
	H1_Upgrade,
	H2_Tunnel,
	H3_Server_Tunnel,
	^H3_Client_Tunnel,
}

WS_Stats :: struct {
	frames_in, frames_out, messages_in, messages_out: u64,
}

WS_Session :: struct {
	_self:             ^WS_Session,
	_runtime:          ^Runtime,
	_config:           WS_Session_Config,
	_role:             WS_Role,
	_version:          int,
	_allocator:        mem.Allocator,
	_binding:          budget.Binding,
	_slot:             [^]u8,
	_slot_pool:        ^budget.Block_Pool,
	_layout:           WS_Slot_Layout,
	_ring:             []u8,
	_ring_start:       int,
	_ring_end:         int,
	_ring_wrap:        int,
	_ring_live:        int,
	_in_high, _wire_high, _ring_high, _message_high: int,
	_tunnel:           WS_Tunnel,
	_h2:               H2_Tunnel,
	_h3s:              H3_Server_Tunnel,
	_h3c:              ^H3_Client_Tunnel,
	_transport:        WS_Transport,
	_ops:              WS_Ops,
	_ops_user:         rawptr,
	_phase:            WS_Phase,
	_stepping:         bool,
	_in:               []u8,
	_in_at, _in_used:  int,
	_reading:          bool,
	_discard:          bool,
	_frame:            websocket.Frame_Header,
	_frame_left:       u64,
	_frame_offset:     u64,
	_frame_dst:        []u8,
	_control:          [125]u8,
	_message:          websocket.Message_State,
	_fragments:        int,
	_held, _taken:     bool,
	_held_unseen:      bool,
	_read_end:         bool,
	_read_stop:        bool,
	_outputs:          []WS_Output,
	_output_head:      int,
	_output_count:     int,
	_queued:           int,
	_writable_wanted:  bool,
	_wire:             []u8,
	_wire_at:          int,
	_wire_used:        int,
	_wire_what:        WS_Wire,
	_pong:             [125]u8,
	_pong_n:           int,
	_pong_pending:     bool,
	_ping:             [125]u8,
	_ping_n:           int,
	_ping_pending:     bool,
	_auto_ping:        bool,
	_close_payload:    [125]u8,
	_close_n:          int,
	_close_queued:     bool,
	_close_sent:       bool,
	_close_received:   bool,
	_drop_outputs:     bool,
	_sent_code:        u16,
	_peer_code:        u16,
	_aborted:          bool,
	_finished:         bool,
	_close:            WS_Close,
	_closed:           bool,
	_end_copy:         ^WS_Close,
	_owner_ref:        ^^WS_Session,
	_want_read:        bool,
	_want_write:       bool,
	_idle:             Deadline,
	_ping_at:          Deadline,
	_frame_deadline:   Deadline,
	_message_deadline: Deadline,
	_write_deadline:   Deadline,
	_write_blocked:    bool,
	_confirmed:        int,
	_close_deadline:   Deadline,
	_teardown:         Deadline,
	_h2_exchange:      ^H2_Exchange,
	_key:              [16]u8,
	_offered:          []string,
	_offered_storage:  []u8,
	_protocol:         [websocket.MAX_SUBPROTOCOL_SIZE]u8,
	_protocol_n:       int,
	_stats:            WS_Stats,
}

WS_Transport :: enum u8 {
	None,
	Stream,
	H2_Server,
	H2_Client,
	H3_Server,
	H3_Client,
	Custom,
}

WS_Phase :: enum u8 {
	Unbound,
	Opening,
	Open,
	Closing,
	Teardown,
	Finished,
}

WS_Wire :: enum u8 {
	None,
	Control,
	Close,
	Fragment,
	Final,
}

WS_Output :: struct {
	kind:    WS_Message_Kind,
	payload: []u8,
	offset:  int,
}

WS_Ops :: struct {
	read:      proc(s: ^WS_Session, buffer: []u8) -> (int, Error),
	write:     proc(s: ^WS_Session, data: []u8) -> (int, Error),
	finish:    proc(s: ^WS_Session) -> Error,
	abort:     proc(s: ^WS_Session),
	quiescent: proc(s: ^WS_Session) -> bool,
	arm_wake:  proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result,
}

ws_session_init :: proc(s: ^WS_Session, role: WS_Role, config: WS_Session_Config) -> Error {
	if s == nil {
		return General_Error.Invalid_Config
	}

	if s._self == s {
		return General_Error.Already_Initialized
	}

	resolved, valid := ws_session_config_resolve(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	candidate := WS_Session {
		_config    = resolved,
		_role      = role,
		_version   = websocket.VERSION_RFC,
		_allocator = resolved.allocator,
	}

	if resolved._slots != nil {
		return ws_session_init_slot(s, candidate)
	}

	if budget.managed(resolved.scope) {
		binding, error := budget.create(resolved.scope, { backing = resolved.allocator })

		if error != nil {
			return budget_allocator_failure(error)
		}

		candidate._binding = binding
		candidate._allocator = budget.allocator(binding)
	}

	rejected := budget_rejections(candidate._allocator)
	outputs, allocation := make([]WS_Output, resolved.max_output_messages, candidate._allocator)

	if allocation != nil {
		error := allocation_failure(candidate._allocator, allocation, rejected)
		budget.binding_release(&candidate._binding)
		return error
	}

	s^ = candidate
	s._self = s
	s._outputs = outputs

	return {}
}

ws_session_slot_layout :: proc(config: WS_Session_Config) -> WS_Slot_Layout {
	assert(config.max_output_messages > 0)
	assert(config.max_frame_bytes > 0)
	round :: proc(bytes: int) -> int {
		align := BUDGET_BLOCK_ALIGNMENT

		return (bytes + align - 1) &~ (align - 1)
	}

	layout: WS_Slot_Layout
	layout.input = round(config.max_output_messages * size_of(WS_Output))
	layout.wire = layout.input + round(WS_READ_BYTES)
	layout.payloads = layout.wire + round(config.max_frame_bytes + websocket.MAX_FRAME_HEADER_SIZE)
	layout.message = layout.payloads + round(config.max_output_bytes)
	layout.bytes = layout.message + round(config.max_message_bytes)
	return layout
}

ws_session_slot_bytes :: proc(config: WS_Session_Config) -> (int, bool) {
	resolved, valid := ws_session_config_resolve(config)

	if !valid {
		return 0, false
	}

	return ws_session_slot_layout(resolved).bytes, true
}

ws_session_init_slot :: proc(s: ^WS_Session, candidate: WS_Session) -> Error {
	pool := candidate._config._slots
	layout := ws_session_slot_layout(candidate._config)

	if layout.bytes > pool.block_bytes {
		return General_Error.Invalid_Config
	}

	slot, taken := budget.block_take(pool)

	if taken != nil {
		return budget_allocator_failure(taken)
	}

	s^ = candidate
	s._self = s
	s._slot, s._slot_pool, s._layout = slot, pool, layout
	count := s._config.max_output_messages
	s._outputs = (cast([^]WS_Output)slot)[:count]
	mem.zero_slice(s._outputs)
	s._ring = slot[layout.payloads:][:s._config.max_output_bytes]
	raw := (^mem.Raw_Dynamic_Array)(&s._message.message)
	raw^ = {
		data      = slot[layout.message:],
		len       = 0,
		cap       = s._config.max_message_bytes,
		allocator = mem.nil_allocator(),
	}

	return {}
}

ws_ring_take :: proc(s: ^WS_Session, n: int) -> (room: []u8, ok: bool) {
	assert(n > 0)
	capacity := len(s._ring)

	if s._ring_live == 0 {
		s._ring_start, s._ring_end, s._ring_wrap = 0, 0, 0
	}

	at := -1

	if s._ring_wrap == 0 {
		if s._ring_end + n <= capacity {
			at = s._ring_end
		} else if n <= s._ring_start {
			s._ring_wrap = s._ring_end
			at = 0
		}

	} else if s._ring_end + n <= s._ring_start {
		at = s._ring_end
	}

	if at < 0 {
		return nil, false
	}

	s._ring_end = at + n
	s._ring_high = max(s._ring_high, s._ring_end)
	s._ring_live += 1
	return s._ring[at:][:n], true
}

ws_ring_give :: proc(s: ^WS_Session, payload: []u8) {
	assert(len(payload) > 0)
	assert(s._ring_live > 0)
	at := int(uintptr(raw_data(payload)) - uintptr(raw_data(s._ring)))

	assert(at >= 0 && at + len(payload) <= len(s._ring))
	s._ring_live -= 1
	if s._ring_live == 0 {
		s._ring_start, s._ring_end, s._ring_wrap = 0, 0, 0
		return
	}

	s._ring_start = at + len(payload)
	if s._ring_wrap != 0 && s._ring_start == s._ring_wrap {
		s._ring_start, s._ring_wrap = 0, 0
	}
}

ws_payload_free :: proc(s: ^WS_Session, payload: []u8) {
	if len(payload) == 0 {
		return
	}

	if s._slot != nil {
		ws_ring_give(s, payload)
		return
	}

	delete(payload, s._allocator)
}

ws_session_bind :: proc(s: ^WS_Session, tunnel: WS_Tunnel) -> Error {
	if !ws_session_valid(s) {
		return .Not_Initialized
	}

	if s._phase != .Unbound {
		return .Wrong_Phase
	}

	switch t in tunnel {
	case H1_Upgrade:
		stream := t.stream

		if !stream_valid(stream) || stream._handed {
			return .Not_Initialized
		}

		if error := task_check(stream._task); error != nil {
			return error
		}

		if stream._phase != .Open {
			return stream_phase_error(stream)
		}

		s._tunnel = t
		return ws_session_bind_ops(s, WS_STREAM_OPS, nil, stream._runtime, .Stream, t.prefetched)
	case H2_Tunnel:
		return ws_session_bind_h2(s, t)
	case H3_Server_Tunnel:
		return ws_session_bind_h3_server(s, t)
	case ^H3_Client_Tunnel:
		return ws_session_bind_h3_client(s, t)
	}

	return General_Error.Invalid_Config
}

ws_session_resume :: proc(s: ^WS_Session) -> Resume_Result {
	if !ws_session_valid(s) || s._phase == .Unbound {
		return .Done
	}

	if !owner_resume(ws_owner_task(s), "ws_session_resume") {
		return .Done
	}

	if s._transport == .H3_Client {
		return ws_h3_client_resume(s)
	}

	if s._closed {
		return .Done
	}

	if s._stepping {
		return .Yield
	}

	return ws_session_run(s)
}

ws_session_run :: proc(s: ^WS_Session) -> Resume_Result {
	if !ws_session_valid(s) || s._closed {
		return .Done
	}

	s._stepping = true
	defer if ws_session_valid(s) {
		s._stepping = false
	}

	if s._transport == .Stream {
		if error := stream_drive(ws_stream(s)); error != nil {
			ws_fail(s, .Transport, error)
		}
	}

	ws_release_taken(s)

	for round in 0 ..< WS_STEP_LIMIT {
		s._want_read, s._want_write = false, false
		progress := ws_advance(s)

		if !ws_session_valid(s) || s._closed {
			return .Done
		}

		if !progress {
			break
		}

		if round == WS_STEP_LIMIT - 1 {
			return .Yield
		}
	}

	result := s._ops.arm_wake(s, s._want_read, s._want_write, ws_next_deadline(s))

	if s._held_unseen {
		s._held_unseen = false
		if result == .Waiting {
			return .Yield
		}
	}

	return result
}

ws_session_cancel :: proc(s: ^WS_Session) -> Resume_Result {
	if !ws_session_valid(s) || s._phase == .Unbound {
		return .Done
	}

	if !owner_resume(ws_owner_task(s), "ws_session_cancel") {
		return .Done
	}

	if s._transport == .Stream {
		_ = stream_drive(ws_stream(s))
	}

	if !s._closed {
		if s._close.reason == .None {
			s._close.reason = .Cancelled
			s._close.error = .Host_Cancelled
		}

		if !s._aborted && s._phase != .Finished {
			ws_abort(s)
		}

		s._phase = .Teardown
		if s._ops.quiescent(s) {
			ws_finish(s)
		}
	}

	switch s._transport {
	case .H2_Client:
		if c := ws_h2_client(s); c != nil {
			return h2_client_cancel(c)
		}
	case .Stream:
		if !s._closed {
			result := stream_teardown(ws_stream(s))

			if result != .Done {
				return result
			}

			ws_finish(s)
		}
	case .None, .H2_Server, .H3_Server, .H3_Client, .Custom:
	}

	return .Done
}

ws_session_message_send :: proc(s: ^WS_Session, kind: WS_Message_Kind, payload: []u8) -> Error {
	if !ws_session_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(ws_owner_task(s)); error != nil {
		return error
	}

	if s._phase == .Unbound {
		return .Wrong_Phase
	}

	if s._phase > .Open || s._close_queued {
		return .Handle_Closed
	}

	if len(payload) > s._config.max_message_bytes {
		return .Capacity
	}

	if kind == .Text && !utf8.valid_string(string(payload)) {
		return General_Error.Invalid_Config
	}

	if len(payload) > s._config.max_output_bytes - s._queued ||
	   s._output_count == len(s._outputs) {
		s._writable_wanted = true
		return .Pending
	}

	copied: []u8

	if len(payload) > 0 && s._slot != nil {
		room, ok := ws_ring_take(s, len(payload))

		if !ok {
			s._writable_wanted = true
			return .Pending
		}

		copied = room
	} else if len(payload) > 0 {
		rejected := budget_rejections(s._allocator)
		allocation: mem.Allocator_Error
		copied, allocation = make([]u8, len(payload), s._allocator)

		if allocation != nil {
			return ws_allocation_failure(s, allocation, rejected)
		}
	}

	copy(copied, payload)
	tail := (s._output_head + s._output_count) % len(s._outputs)
	s._outputs[tail] = { kind = kind, payload = copied }
	s._output_count += 1
	s._queued += len(payload)
	ws_flush_outside(s)

	return {}
}

ws_session_ping :: proc(s: ^WS_Session, payload: []u8) -> Error {
	if !ws_session_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(ws_owner_task(s)); error != nil {
		return error
	}

	if s._phase == .Unbound {
		return .Wrong_Phase
	}

	if len(payload) > len(s._ping) {
		return General_Error.Invalid_Config
	}

	if s._phase > .Open || s._close_queued {
		return .Handle_Closed
	}

	s._ping_n = copy(s._ping[:], payload)
	s._ping_pending = true
	ws_flush_outside(s)

	return {}
}

ws_session_message_next :: proc(s: ^WS_Session, out: ^WS_Message) -> Error {
	if out == nil {
		return General_Error.Invalid_Config
	}

	if !ws_session_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(ws_owner_task(s)); error != nil {
		return error
	}

	ws_release_taken(s)
	if !s._held {
		if s._closed {
			return ws_session_end_error(s)
		}

		return .Pending
	}

	out^ = {
		kind    = ws_message_kind(s._message.message_opcode),
		payload = s._message.message[:],
	}

	s._held, s._taken, s._held_unseen = false, true, false
	if s._phase == .Open && !s._close_queued {
		ws_activity(s)
	}

	ws_flush_outside(s)

	return {}
}

ws_session_end_error :: proc(s: ^WS_Session) -> Error {
	return ws_end_error(s._close)
}

ws_end_error :: proc(close: WS_Close) -> Error {
	if close.error != nil {
		return close.error
	}

	#partial switch close.reason {
	case .Peer_Close:
		return .EOF
	case .Refused:
		return .Policy_Refused
	case .Protocol_Error, .Invalid_Data:
		return protocol_failed()
	case .Too_Big:
		return .Capacity
	case .Timeout:
		return .Deadline_Exceeded
	case .Cancelled:
		return .Host_Cancelled
	}

	return .Handle_Closed
}

ws_session_close :: proc(s: ^WS_Session, code: u16, reason: string) -> Error {
	if !ws_session_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(ws_owner_task(s)); error != nil {
		return error
	}

	if s._phase == .Unbound {
		return .Wrong_Phase
	}

	if len(reason) > 123 {
		return General_Error.Invalid_Config
	}

	payload: [125]u8
	payload[0], payload[1] = u8(code >> 8), u8(code)
	n := 2 + copy(payload[2:], reason)

	if websocket.close_payload_validate(payload[:n], s._version) != .None {
		return General_Error.Invalid_Config
	}

	if s._phase > .Open || s._close_queued {
		return {}
	}

	if s._close.reason == .None {
		s._close.reason = .Local_Close
	}

	if s._phase == .Opening {
		ws_teardown_begin(s, true)
		return {}
	}

	ws_queue_close(s, payload[:n], false)
	ws_flush_outside(s)

	return {}
}

ws_session_protocol :: proc(s: ^WS_Session) -> string {
	if !ws_session_valid(s) {
		return ""
	}

	if !owner_or_idle(ws_owner_task(s), "ws_session_protocol") {
		return ""
	}

	return string(s._protocol[:s._protocol_n])
}

ws_allocation_failure :: proc(s: ^WS_Session, cause: mem.Allocator_Error, rejected: u64) -> Error {
	error, refusal := allocation_failure_budget(s._allocator, cause, rejected)

	if refusal != .None {
		s._close.budget = refusal
	}

	return error
}

ws_session_closed :: proc(s: ^WS_Session) -> (WS_Close, bool) {
	if !ws_session_valid(s) {
		return {}, false
	}

	if !owner_or_idle(ws_owner_task(s), "ws_session_closed") {
		return {}, false
	}

	return s._close, s._closed
}

ws_session_stats :: proc(s: ^WS_Session) -> WS_Stats {
	if !ws_session_valid(s) {
		return {}
	}

	if !owner_or_idle(ws_owner_task(s), "ws_session_stats") {
		return {}
	}

	return s._stats
}

ws_session_destroy :: proc(s: ^WS_Session) {
	if s == nil || s._self != s {
		return
	}

	if !ws_destroy_allowed(s) {
		return
	}

	if s._owner_ref != nil {
		s._owner_ref^ = nil
		s._owner_ref = nil
	}

	allocator := s._allocator
	ws_outputs_clear(s)
	if s._slot != nil {
		assert(s._ring_live == 0)
		layout := s._layout
		slot := s._slot
		mem.zero_explicit(slot, layout.input)
		mem.zero_explicit(slot[layout.input:], s._in_high)
		mem.zero_explicit(slot[layout.wire:], s._wire_high)
		mem.zero_explicit(slot[layout.payloads:], s._ring_high)
		mem.zero_explicit(slot[layout.message:], s._message_high)
		pool := s._slot_pool
		s^ = {}
		server_ws_slot_give(pool, slot)
		return
	}

	delete(s._outputs, allocator)
	websocket.message_release(&s._message)
	delete(s._in, allocator)
	delete(s._wire, allocator)
	delete(s._offered, allocator)
	delete(s._offered_storage, allocator)
	budget.binding_release(&s._binding)
	s^ = {}
}

ws_destroy_allowed :: proc(s: ^WS_Session) -> bool {
	owner := ws_owner_task(s)

	if !owner_or_idle(owner, "ws_session_destroy") {
		return false
	}

	if owner == nil || rt.task_caller(owner) != .None || rt.worker_thread_active() {
		return true
	}

	if !ws_task_live(owner) {
		return true
	}

	wrong_task("ws_session_destroy")
	return false
}

ws_task_live :: proc(task: ^Task) -> bool {
	r := task.runtime

	if r == nil || !r.scheduler.started || r.scheduler.stopping {
		return false
	}

	state, error := task_state(r, task)

	return error == nil && state != .Done
}

ws_session_orphan :: proc(s: ^WS_Session) {
	s._transport = .None
	s._tunnel = nil
	s._phase = .Finished
	s._end_copy = nil
	s._owner_ref = nil
}

ws_session_valid :: proc(s: ^WS_Session) -> bool {
	return s != nil && s._self == s
}

ws_session_config_resolve :: proc(config: WS_Session_Config) -> (WS_Session_Config, bool) {
	result := config

	if result.max_frame_bytes == 0 {
		result.max_frame_bytes = WS_DEFAULT_FRAME_BYTES
	}

	if result.max_message_bytes == 0 {
		result.max_message_bytes = WS_DEFAULT_MESSAGE_BYTES
	}

	if result.max_output_bytes == 0 {
		result.max_output_bytes = WS_DEFAULT_OUTPUT_BYTES
	}

	if result.max_output_messages == 0 {
		result.max_output_messages = WS_DEFAULT_OUTPUT_MESSAGES
	}

	if result.max_fragments == 0 {
		result.max_fragments = WS_DEFAULT_FRAGMENTS
	}

	if result.idle_timeout == 0 {
		result.idle_timeout = WS_DEFAULT_IDLE_TIMEOUT
	}

	if result.frame_timeout == 0 {
		result.frame_timeout = WS_DEFAULT_FRAME_TIMEOUT
	}

	if result.message_timeout == 0 {
		result.message_timeout = WS_DEFAULT_MESSAGE_TIMEOUT
	}

	if result.write_timeout == 0 {
		result.write_timeout = WS_DEFAULT_WRITE_TIMEOUT
	}

	if result.close_timeout == 0 {
		result.close_timeout = WS_DEFAULT_CLOSE_TIMEOUT
	}

	if result.ping_interval == 0 {
		result.ping_interval = result.idle_timeout / 2
	}

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	valid :=
		result.max_frame_bytes > 0 &&
		result.max_frame_bytes <= WS_MAX_MESSAGE_BYTES &&
		result.max_message_bytes > 0 &&
		result.max_message_bytes <= WS_MAX_MESSAGE_BYTES &&
		result.max_output_bytes > 0 &&
		result.max_output_bytes <= WS_MAX_MESSAGE_BYTES &&
		result.max_output_bytes >= result.max_message_bytes &&
		result.max_output_messages > 0 &&
		result.max_output_messages <= WS_MAX_OUTPUT_MESSAGES &&
		result.max_fragments > 0 &&
		result.max_fragments <= max(65536, result.max_message_bytes) &&
		(result.ping_interval >= 0 || result.ping_interval == WS_PING_OFF) &&
		result.ping_interval <= WS_MAX_TIMEOUT

	for timeout in ([5]time.Duration {
			result.idle_timeout,
			result.frame_timeout,
			result.message_timeout,
			result.write_timeout,
			result.close_timeout,
		}) {
		valid = valid && timeout > 0 && timeout <= WS_MAX_TIMEOUT
	}

	return result, valid
}

ws_session_bind_ops :: proc(
	s: ^WS_Session,
	ops: WS_Ops,
	user: rawptr,
	r: ^Runtime,
	transport: WS_Transport,
	prefetched: []u8,
) -> Error {
	if r == nil {
		return General_Error.Invalid_Config
	}

	input, wire: []u8

	if s._slot != nil {
		if len(prefetched) > WS_READ_BYTES {
			return .Capacity
		}

		layout := s._layout
		input = s._slot[layout.input:][:WS_READ_BYTES]
		wire = s._slot[layout.wire:][:s._config.max_frame_bytes + websocket.MAX_FRAME_HEADER_SIZE]
	} else {
		allocator := s._allocator
		allocation: mem.Allocator_Error
		input, allocation = make([]u8, max(WS_READ_BYTES, len(prefetched)), allocator)

		if allocation != nil {
			return allocation
		}

		wire, allocation = make(
			[]u8,
			s._config.max_frame_bytes + websocket.MAX_FRAME_HEADER_SIZE,
			allocator,
		)

		if allocation != nil {
			delete(input, allocator)
			return allocation
		}
	}

	s._in, s._wire = input, wire
	s._in_at, s._in_used = 0, copy(input, prefetched)
	s._in_high = s._in_used
	s._ops, s._ops_user = ops, user
	s._runtime = r
	s._transport = transport
	s._phase = .Open
	ws_activity(s)

	return {}
}

ws_advance :: proc(s: ^WS_Session) -> bool {
	progress := false

	if s._phase == .Opening {
		progress = ws_open_step(s)
	}

	if s._phase == .Open || s._phase == .Closing {
		if ws_read_pump(s) {
			progress = true
		}

		if ws_check_deadlines(s) {
			progress = true
		}
	}

	if s._phase == .Open || s._phase == .Closing {
		if ws_write_pump(s) {
			progress = true
		}

		if s._phase == .Closing &&
		   s._close_sent &&
		   (s._close_received || s._read_stop || s._read_end) {
			ws_teardown_begin(s, false)
			progress = true
		}
	}

	if s._phase == .Teardown {
		if ws_teardown_step(s) {
			progress = true
		}
	}

	if s._phase == .Finished && !s._closed {
		ws_finish(s)
		progress = true
	}

	return progress
}

ws_check_deadlines :: proc(s: ^WS_Session) -> bool {
	r := s._runtime

	if s._write_deadline != {} && deadline_expired(r, s._write_deadline) {
		if !ws_write_confirmed(s) {
			ws_fail(s, .Timeout, .Deadline_Exceeded)
			return true
		}

		s._write_deadline = deadline_after(r, s._config.write_timeout)
	}

	if s._phase == .Closing &&
	   s._close_sent &&
	   !s._close_received &&
	   deadline_expired(r, s._close_deadline) {
		ws_fail(s, .Timeout, .Deadline_Exceeded)
		return true
	}

	if s._phase != .Open {
		return false
	}

	paused := ws_idle_paused(s)

	if (!paused && deadline_expired(r, s._idle)) ||
	   deadline_expired(r, s._frame_deadline) ||
	   deadline_expired(r, s._message_deadline) {
		s._frame_deadline, s._message_deadline = {}, {}
		if s._close.error == nil {
			s._close.error = .Deadline_Exceeded
		}

		ws_protocol_close(s, 1001, .Timeout)
		return true
	}

	if !paused && s._ping_at != {} && deadline_expired(r, s._ping_at) {
		s._auto_ping = true
		s._ping_at = deadline_after(r, s._config.ping_interval)
		return true
	}

	return false
}

ws_next_deadline :: proc(s: ^WS_Session) -> Deadline {
	wake := s._write_deadline

	switch s._phase {
	case .Opening:
		wake = h2_earlier(wake, s._idle)
	case .Open:
		if !ws_idle_paused(s) {
			wake = h2_earlier(wake, s._idle)
			wake = h2_earlier(wake, s._ping_at)
		}

		wake = h2_earlier(wake, s._frame_deadline)
		wake = h2_earlier(wake, s._message_deadline)
	case .Closing:
		wake = h2_earlier(wake, s._close_deadline)
	case .Teardown:
		wake = {} if s._aborted else s._teardown
	case .Unbound, .Finished:
	}

	return wake
}

ws_idle_paused :: proc(s: ^WS_Session) -> bool {
	return s._held && !s._close_queued
}

ws_activity :: proc(s: ^WS_Session) {
	r := s._runtime
	s._idle = deadline_after(r, s._config.idle_timeout)
	if s._config.ping_interval > 0 {
		s._ping_at = deadline_after(r, s._config.ping_interval)
	}
}

ws_read_pump :: proc(s: ^WS_Session) -> bool {
	progress := false

	for _ in 0 ..< WS_PUMP_ROUNDS {
		if s._close_received || s._read_stop || s._read_end || s._phase > .Closing {
			return progress
		}

		if s._held && !s._close_queued {
			return progress
		}

		if !s._reading {
			available := s._in[s._in_at:s._in_used]

			if len(available) > 0 && s._frame_deadline == {} {
				s._frame_deadline = deadline_after(s._runtime, s._config.frame_timeout)
			}

			header, consumed, failure := websocket.frame_header_decode(
				available,
				s._role == .Server,
			)

			if failure == .Header_Incomplete {
				if !ws_fill(s) {
					return progress
				}

				progress = true
				continue
			}

			if failure != .None {
				s._close.frame = failure
				ws_protocol_close(s, 1002, .Protocol_Error)
				return true
			}

			s._in_at += consumed
			progress = true
			if !ws_frame_begin(s, header) {
				return true
			}
		}

		if s._frame_left > 0 {
			if s._in_at == s._in_used {
				if !ws_fill(s) {
					return progress
				}

				progress = true
			}

			n := int(min(s._frame_left, u64(s._in_used - s._in_at)))

			if !s._discard {
				dst := s._frame_dst[s._frame_offset:][:n]
				copy(dst, s._in[s._in_at:][:n])
				if s._frame.masked {
					websocket.mask_payload(dst, s._frame.masking_key, s._frame_offset)
				}

				if op := s._frame.opcode; op == .Text || op == .Binary || op == .Continuation {
					if failure := websocket.message_receive(&s._message, n); failure != nil {
						s._close.message = failure
						ws_protocol_close(s, 1007, .Invalid_Data)
						return true
					}
				}
			}

			s._in_at += n
			s._frame_offset += u64(n)
			s._frame_left -= u64(n)
			progress = true
		}

		if s._frame_left == 0 {
			ws_frame_end(s)
			progress = true
		}
	}

	return progress
}

ws_fill :: proc(s: ^WS_Session) -> bool {
	if s._in_at == s._in_used {
		s._in_at, s._in_used = 0, 0
	} else if s._in_used == len(s._in) {
		s._in_used = copy(s._in, s._in[s._in_at:s._in_used])
		s._in_at = 0
	}

	n, error := s._ops.read(s, s._in[s._in_used:])

	if n > 0 {
		s._in_used += n
		s._in_high = max(s._in_high, s._in_used)
		ws_activity(s)
	}

	switch error {
	case nil:
		return n > 0
	case .Pending:
		s._want_read = true
		return false
	case .EOF:
		s._read_end = true
		ws_peer_gone(s)
		return false
	}

	ws_fail(s, .Transport, error)

	return false
}

ws_peer_gone :: proc(s: ^WS_Session) {
	if s._close_received {
		return
	}

	if s._close.reason == .None {
		s._close.reason = .Transport
		s._close.error = .EOF
	}

	ws_teardown_begin(s, false)
}

ws_frame_begin :: proc(s: ^WS_Session, header: websocket.Frame_Header) -> bool {
	s._frame = header
	s._frame_left = header.payload_length
	s._frame_offset = 0
	s._frame_dst = nil
	s._discard = false

	#partial switch header.opcode {
	case .Close, .Ping, .Pong:
		s._frame_dst = s._control[:header.payload_length]
	case:
		if s._close_queued {
			s._discard = true
			break
		}

		if header.payload_length > u64(s._config.max_frame_bytes) {
			ws_close_error(s, .Capacity)
			ws_protocol_close(s, 1009, .Too_Big)
			return false
		}

		if header.opcode == .Continuation || !header.fin {
			s._fragments += 1
			if s._fragments > s._config.max_fragments {
				ws_close_error(s, .Capacity)
				ws_protocol_close(s, 1009, .Too_Big)
				return false
			}
		}

		rejected := budget_rejections(s._allocator)
		defer s._message_high = max(s._message_high, len(s._message.message))
		dst, failure := websocket.message_prepare(
			&s._message,
			header,
			s._config.max_message_bytes,
			s._allocator,
		)

		if failure != nil {
			s._close.message = failure
			allocation, allocation_failed := failure.(mem.Allocator_Error)

			if failure == .Message_Oversized || allocation_failed {
				error: Error = .Capacity
				if allocation_failed {
					error = ws_allocation_failure(s, allocation, rejected)
				}

				ws_close_error(s, error)
				ws_protocol_close(s, 1009, .Too_Big)
			} else {
				ws_protocol_close(s, 1002, .Protocol_Error)
			}

			return false
		}

		if header.opcode != .Continuation && !header.fin {
			s._message_deadline = deadline_after(s._runtime, s._config.message_timeout)
		}

		s._frame_dst = dst
	}

	s._reading = true

	return true
}

ws_frame_end :: proc(s: ^WS_Session) {
	s._reading = false
	s._frame_deadline = {}
	s._stats.frames_in += 1
	header := s._frame

	if s._discard {
		s._discard = false
		return
	}

	#partial switch header.opcode {
	case .Ping:
		if !s._close_queued {
			s._pong_n = copy(s._pong[:], s._control[:header.payload_length])
			s._pong_pending = true
		}
	case .Pong:
	case .Close:
		ws_peer_close(s, s._control[:header.payload_length])
	case:
		failure := websocket.message_finish(&s._message, header.fin)

		if failure != nil {
			s._close.message = failure
			ws_protocol_close(s, 1007, .Invalid_Data)
			return
		}

		if !header.fin {
			return
		}

		s._fragments = 0
		s._message_deadline = {}
		s._stats.messages_in += 1
		if on_message := s._config.events.on_message; on_message != nil {
			message := WS_Message {
				kind    = ws_message_kind(s._message.message_opcode),
				payload = s._message.message[:],
			}

			on_message(s, &message, s._config.events.user)
			ws_message_drop(s)
		} else {
			s._held, s._held_unseen = true, true
		}
	}
}

ws_peer_close :: proc(s: ^WS_Session, payload: []u8) {
	s._close_received = true
	s._peer_code = WS_CLOSE_NO_STATUS
	if len(payload) >= 2 {
		s._peer_code = u16(payload[0]) << 8 | u16(payload[1])
	}

	if failure := websocket.close_payload_validate(payload, s._version); failure != .None {
		s._close.frame = failure
		if failure == .Invalid_UTF8 {
			ws_protocol_close(s, 1007, .Invalid_Data)
		} else {
			ws_protocol_close(s, 1002, .Protocol_Error)
		}

		return
	}

	if s._close.reason == .None {
		s._close.reason = .Peer_Close
	}

	if s._close_queued {
		s._drop_outputs = true
		return
	}

	ws_queue_close(s, payload[:min(len(payload), 2)], true)
}

ws_protocol_close :: proc(s: ^WS_Session, code: u16, reason: WS_Close_Reason) {
	wire := websocket.close_code_for_version(code, s._version)

	if s._close.reason == .None ||
	   s._close.reason == .Peer_Close ||
	   s._close.reason == .Local_Close {
		s._close.reason = reason
	}

	if reason != .Timeout {
		s._read_stop = true
	}

	if s._held {
		s._held, s._held_unseen = false, false
		ws_message_drop(s)
	}

	if s._close_queued {
		s._drop_outputs = true
		return
	}

	payload := [2]u8{ u8(wire >> 8), u8(wire) }
	ws_queue_close(s, payload[:], true)
}

ws_queue_close :: proc(s: ^WS_Session, payload: []u8, drop: bool) {
	s._close_n = copy(s._close_payload[:], payload)
	s._close_queued = true
	s._drop_outputs = s._drop_outputs || drop
	s._sent_code = WS_CLOSE_NO_STATUS
	if len(payload) >= 2 {
		s._sent_code = u16(payload[0]) << 8 | u16(payload[1])
	}

	s._phase = .Closing
}

ws_fail :: proc(s: ^WS_Session, reason: WS_Close_Reason, error: Error) {
	if s._phase >= .Teardown {
		return
	}

	if s._close.reason == .None ||
	   s._close.reason == .Peer_Close ||
	   s._close.reason == .Local_Close {
		s._close.reason = reason
	}

	if s._close.error == nil {
		s._close.error = error
	}

	ws_teardown_begin(s, true)
}

ws_write_pump :: proc(s: ^WS_Session) -> bool {
	progress := false

	for _ in 0 ..< WS_PUMP_ROUNDS {
		if s._phase > .Closing || s._phase < .Open {
			return progress
		}

		if s._wire_at == s._wire_used {
			if !ws_next_frame(s) {
				return progress
			}

			progress = true
		}

		n, error := s._ops.write(s, s._wire[s._wire_at:s._wire_used])

		if n > 0 {
			s._wire_at += n
			s._write_deadline = deadline_after(s._runtime, s._config.write_timeout)
			s._write_blocked = false
			progress = true
		}

		switch error {
		case nil:
			if n == 0 {
				ws_write_refused(s)
				return progress
			}
		case .Pending:
			ws_write_refused(s)
			return progress
		case:
			ws_fail(s, .Transport, error)
			return true
		}

		if s._wire_at < s._wire_used {
			continue
		}

		s._wire_at, s._wire_used = 0, 0
		s._write_deadline = {}
		s._stats.frames_out += 1
		#partial switch s._wire_what {
		case .Close:
			s._close_sent = true
			s._close_deadline = deadline_after(s._runtime, s._config.close_timeout)
		case .Final:
			ws_output_done(s)
		}

		s._wire_what = .None
	}

	return progress
}

ws_write_refused :: proc(s: ^WS_Session) {
	s._want_write = true

	if !s._write_blocked {
		s._write_blocked = true
		_ = ws_write_confirmed(s)
	}
}

ws_write_confirmed :: proc(s: ^WS_Session) -> bool {
	if s._transport != .Stream {
		return false
	}

	confirmed := stream_confirmed(ws_stream(s))
	progress := confirmed > s._confirmed
	s._confirmed = confirmed

	return progress
}

ws_next_frame :: proc(s: ^WS_Session) -> bool {
	if s._close_sent {
		return false
	}

	if s._pong_pending && !s._read_stop {
		s._pong_pending = false
		ws_encode(s, true, .Pong, s._pong[:s._pong_n], .Control)
		return true
	}

	if s._close_queued && (s._drop_outputs || s._output_count == 0) {
		ws_outputs_clear(s)
		ws_encode(s, true, .Close, s._close_payload[:s._close_n], .Close)
		return true
	}

	if s._ping_pending {
		s._ping_pending = false
		ws_encode(s, true, .Ping, s._ping[:s._ping_n], .Control)
		return true
	}

	if s._auto_ping {
		s._auto_ping = false
		ws_encode(s, true, .Ping, nil, .Control)
		return true
	}

	if s._output_count == 0 {
		return false
	}

	output := &s._outputs[s._output_head]
	count := min(s._config.max_frame_bytes, len(output.payload) - output.offset)
	opcode := websocket.Opcode.Continuation

	if output.offset == 0 {
		opcode = .Text if output.kind == .Text else .Binary
	}

	final := output.offset + count == len(output.payload)
	ws_encode(
		s,
		final,
		opcode,
		output.payload[output.offset:][:count],
		.Final if final else .Fragment,
	)
	output.offset += count

	return true
}

ws_encode :: proc(
	s: ^WS_Session,
	fin: bool,
	opcode: websocket.Opcode,
	payload: []u8,
	what: WS_Wire,
) {
	mask: [4]u8
	masked := s._role == .Client

	if masked {
		crypto.rand_bytes(mask[:])
	}

	n, failure := websocket.frame_encode(s._wire, fin, opcode, payload, mask, masked, s._version)
	assert(failure == .None)
	s._wire_at, s._wire_used = 0, n
	s._wire_high = max(s._wire_high, n)
	s._wire_what = what
	s._write_deadline = deadline_after(s._runtime, s._config.write_timeout)
	s._write_blocked = false
}

ws_output_done :: proc(s: ^WS_Session) {
	if s._output_count == 0 {
		return
	}

	output := s._outputs[s._output_head]
	s._outputs[s._output_head] = {}
	s._output_head = (s._output_head + 1) % len(s._outputs)
	s._output_count -= 1
	s._queued -= len(output.payload)
	ws_payload_free(s, output.payload)
	s._stats.messages_out += 1
	if s._writable_wanted && s._queued < s._config.max_output_bytes {
		s._writable_wanted = false
		if on_writable := s._config.events.on_writable; on_writable != nil {
			on_writable(s, s._config.events.user)
		}
	}
}

ws_outputs_clear :: proc(s: ^WS_Session) {
	for i in 0 ..< s._output_count {
		output := &s._outputs[(s._output_head + i) % len(s._outputs)]
		ws_payload_free(s, output.payload)
		output^ = {}
	}

	s._output_head = 0
	s._output_count = 0
	s._queued = 0
}

ws_teardown_begin :: proc(s: ^WS_Session, abort: bool) {
	if s._phase >= .Teardown {
		return
	}

	s._phase = .Teardown
	s._teardown = deadline_after(s._runtime, s._config.close_timeout)
	s._write_deadline = {}
	if abort {
		ws_abort(s)
	}
}

ws_abort :: proc(s: ^WS_Session) {
	if !s._aborted {
		s._aborted = true
		stepping := s._stepping
		s._stepping = true
		s._ops.abort(s)
		s._stepping = stepping
	}
}

ws_teardown_step :: proc(s: ^WS_Session) -> bool {
	if s._aborted {
		if s._ops.quiescent(s) {
			s._phase = .Finished
			return true
		}

		return false
	}

	if deadline_expired(s._runtime, s._teardown) {
		ws_abort(s)
		return true
	}

	end_first := s._transport == .Stream && s._role == .Client

	if end_first && !s._read_end {
		return ws_drain(s)
	}

	if !s._finished {
		error := s._ops.finish(s)

		if error == .Pending {
			s._want_write = true
			return false
		}

		s._finished = true
		if error != nil && s._transport != .Stream {
			s._read_end = true
		}

		return true
	}

	if s._transport != .Stream && !s._read_end {
		return ws_drain(s)
	}

	if s._ops.quiescent(s) {
		s._phase = .Finished
		return true
	}

	return false
}

ws_drain :: proc(s: ^WS_Session) -> bool {
	progress := false

	for _ in 0 ..< WS_PUMP_ROUNDS {
		n, error := s._ops.read(s, s._in[:])
		s._in_high = max(s._in_high, n)

		switch error {
		case nil:
			if n == 0 {
				return progress
			}

			progress = true
			continue
		case .Pending:
			s._want_read = true
			return progress
		}

		s._read_end = true
		return true
	}

	return progress
}

ws_finish :: proc(s: ^WS_Session) {
	if s._closed {
		return
	}

	s._phase = .Finished
	s._closed = true
	close := &s._close
	close.clean = s._close_sent && s._close_received && close.frame == .None
	close.code = s._sent_code if s._close_sent else WS_CLOSE_ABNORMAL
	close.peer_code = s._peer_code if s._close_received else WS_CLOSE_ABNORMAL
	ws_outputs_clear(s)
	if s._end_copy != nil {
		s._end_copy^ = s._close
	}

	if on_close := s._config.events.on_close; on_close != nil {
		reported := s._close
		on_close(s, &reported, s._config.events.user)
	}
}

ws_release_taken :: proc(s: ^WS_Session) {
	if s._taken {
		s._taken = false
		ws_message_drop(s)
	}
}

ws_message_drop :: proc(s: ^WS_Session) {
	s._message.message_ready = false
	clear(&s._message.message)
}

ws_message_kind :: proc(opcode: websocket.Opcode) -> WS_Message_Kind {
	return .Text if opcode == .Text else .Binary
}

ws_flush_outside :: proc(s: ^WS_Session) {
	if s._stepping || s._phase < .Open || s._phase > .Closing || !ws_on_owner_task(s) {
		return
	}

	s._stepping = true
	_ = ws_write_pump(s)
	s._stepping = false
	ws_tunnel_wake(s, deadline_after(s._runtime, 0))
}

ws_owner_task :: proc(s: ^WS_Session) -> ^Task {
	switch s._transport {
	case .Stream:
		return ws_stream(s)._task
	case .H2_Server, .H2_Client:
		if t := s._tunnel.(H2_Tunnel); t._driver != nil {
			return t._driver.task
		}
	case .H3_Server:
		if s._h3s._listener != nil {
			return s._h3s._listener._task
		}
	case .H3_Client:
		if t := s._h3c; t != nil && t._self == t {
			return t._task
		}
	case .None, .Custom:
	}

	return nil
}

ws_on_owner_task :: proc(s: ^WS_Session) -> bool {
	switch s._transport {
	case .Stream:
		return is_current_task(ws_stream(s)._task)
	case .H2_Server, .H2_Client:
		t := s._tunnel.(H2_Tunnel)

		return t._driver != nil && is_current_task(t._driver.task)
	case .H3_Server:
		return s._h3s._listener != nil && is_current_task(s._h3s._listener._task)
	case .H3_Client:
		t := s._h3c

		return t != nil && t._self == t && is_current_task(t._task)
	case .Custom:
		return true
	case .None:
	}

	return false
}

WS_STREAM_OPS :: WS_Ops {
	read      = ws_stream_read,
	write     = ws_stream_write,
	finish    = ws_stream_finish,
	abort     = ws_stream_abort,
	quiescent = ws_stream_quiescent,
	arm_wake  = ws_stream_arm,
}

ws_stream :: proc(s: ^WS_Session) -> ^Stream {
	return s._tunnel.(H1_Upgrade).stream
}

ws_stream_read :: proc(s: ^WS_Session, buffer: []u8) -> (int, Error) {
	return stream_read(ws_stream(s), buffer, {})
}

ws_stream_write :: proc(s: ^WS_Session, data: []u8) -> (int, Error) {
	return stream_write(ws_stream(s), data, {})
}

ws_stream_finish :: proc(s: ^WS_Session) -> Error {
	return stream_close(ws_stream(s), s._teardown)
}

ws_stream_abort :: proc(s: ^WS_Session) {
	stream_abort(ws_stream(s))
}

ws_stream_quiescent :: proc(s: ^WS_Session) -> bool {
	return stream_quiescent(ws_stream(s))
}

ws_stream_arm :: proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result {
	stream := ws_stream(s)

	if read || write || stream._bridge != nil {
		error := stream_wait(stream, read, write, {})

		switch error {
		case .Pending:
		case nil:
			return .Yield
		case:
			ws_fail(s, .Transport, error)
			return .Yield
		}
	}

	if deadline != {} {
		if error := sleep_until_earlier(s._runtime, deadline); error == nil {
			return .Yield
		}
	}

	return .Waiting
}

WS_H2_SERVER_OPS :: WS_Ops {
	read      = ws_h2_read,
	write     = ws_h2_write,
	finish    = ws_h2_finish,
	abort     = ws_h2_abort,
	quiescent = ws_h2_quiescent,
	arm_wake  = ws_h2_server_arm,
}

WS_H2_CLIENT_OPS :: WS_Ops {
	read      = ws_h2_read,
	write     = ws_h2_write,
	finish    = ws_h2_finish,
	abort     = ws_h2_abort,
	quiescent = ws_h2_quiescent,
	arm_wake  = ws_h2_client_arm,
}

ws_session_bind_h2 :: proc(s: ^WS_Session, t: H2_Tunnel) -> Error {
	t := t
	state, error := h2_tunnel_get(&t)

	if error != nil {
		return error
	}

	if state.closed {
		return .Handle_Closed
	}

	d := state.driver
	client := d.hooks.tunnel == h2_client_tunnel_changed

	if client != (s._role == .Client) {
		return General_Error.Invalid_Config
	}

	s._tunnel, s._h2 = t, t
	if client {
		s._h2_exchange = cast(^H2_Exchange)state.owner
		if bound := ws_session_bind_ops(s, WS_H2_CLIENT_OPS, nil, d.runtime, .H2_Client, nil);
		   bound != nil {
			return bound
		}

		s._phase = .Opening
		return {}
	}

	if bound := ws_session_bind_ops(s, WS_H2_SERVER_OPS, nil, d.runtime, .H2_Server, nil);
	   bound != nil {
		return bound
	}

	h2_tunnel_attach(&s._h2, ws_h2_step, s)

	return {}
}

ws_h2_step :: proc(t: ^H2_Tunnel, user: rawptr) -> Resume_Result {
	s := cast(^WS_Session)user

	if h2_tunnel_server_draining(t) {
		_ = ws_session_close(s, 1001, "server shutdown")
	}

	return ws_session_resume(s)
}

ws_h2_client :: proc(s: ^WS_Session) -> ^H2_Client {
	if s._transport != .H2_Client { return nil }
	if s._h2_exchange == nil { return nil }
	if s._h2_exchange._self != s._h2_exchange { return nil }

	return s._h2_exchange._client
}

ws_tunnel_wake :: proc(s: ^WS_Session, deadline: Deadline) {
	#partial switch s._transport {
	case .H2_Server:
		h2_tunnel_wake_at(&s._h2, deadline)
	case .H3_Server:
		h3_tunnel_wake_at(&s._h3s, deadline)
	case .H3_Client:
		h3_tunnel_wake_at(s._h3c, deadline)
	}
}

ws_open_step :: proc(s: ^WS_Session) -> bool {
	if deadline_expired(s._runtime, s._idle) {
		ws_fail(s, .Timeout, .Deadline_Exceeded)
		return true
	}

	status: HTTP_Status
	headers: []http.Header
	error: Error
	if s._transport == .H3_Client {
		t := s._h3c
		status, headers = h3_tunnel_response(t)
		if status == .None {
			error = .Pending
			if t._self != t {
				error = t._error if t._error != nil else .Handle_Closed
			}
		}

	} else {
		response: H2_Response
		response, error = h2_exchange_head(s._h2_exchange)
		status, headers = response.status, response.headers
	}

	if error == .Pending {
		return false
	}

	if error != nil {
		ws_fail(s, .Transport, error)
		return true
	}

	upgrade, failure := websocket.upgrade_response_headers_validate(
		status,
		headers,
		s._key,
		s._offered,
		true,
	)

	if failure != .None {
		s._close.reason = .Refused
		s._close.status = status
		s._close.upgrade = failure
		ws_teardown_begin(s, true)
		return true
	}

	s._protocol_n = copy(s._protocol[:], upgrade.subprotocol)
	s._phase = .Open
	ws_activity(s)

	return true
}

ws_h2_read :: proc(s: ^WS_Session, buffer: []u8) -> (int, Error) {
	return h2_tunnel_read(&s._h2, buffer)
}

ws_h2_write :: proc(s: ^WS_Session, data: []u8) -> (int, Error) {
	return h2_tunnel_write(&s._h2, data)
}

ws_h2_finish :: proc(s: ^WS_Session) -> Error {
	return h2_tunnel_finish(&s._h2)
}

ws_h2_abort :: proc(s: ^WS_Session) {
	h2_tunnel_reset(&s._h2, WS_H2_CANCEL)
}

ws_h2_quiescent :: proc(s: ^WS_Session) -> bool {
	return true
}

ws_h2_server_arm :: proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result {
	h2_tunnel_wake_at(&s._h2, deadline)

	return .Waiting
}

ws_h2_client_arm :: proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result {
	c := ws_h2_client(s)

	if c == nil {
		ws_fail(s, .Transport, .Handle_Closed)
		return .Yield
	}

	yield := false

	if deadline != {} && sleep_until_earlier(s._runtime, deadline) == nil {
		yield = true
	}

	result := h2_client_resume(c)

	if yield || result != .Waiting {
		return .Yield
	}

	return .Waiting
}

WS_H3_SERVER_OPS :: WS_Ops {
	read      = ws_h3_server_read,
	write     = ws_h3_server_write,
	finish    = ws_h3_server_finish,
	abort     = ws_h3_server_abort,
	quiescent = ws_h2_quiescent,
	arm_wake  = ws_h3_arm,
}

WS_H3_CLIENT_OPS :: WS_Ops {
	read      = ws_h3_client_read,
	write     = ws_h3_client_write,
	finish    = ws_h3_client_finish,
	abort     = ws_h3_client_abort,
	quiescent = ws_h2_quiescent,
	arm_wake  = ws_h3_arm,
}

ws_session_bind_h3_server :: proc(s: ^WS_Session, t: H3_Server_Tunnel) -> Error {
	t := t
	rec, error := h3_tunnel_record(&t)

	if error != nil {
		return error
	}

	if s._role != .Server {
		return General_Error.Invalid_Config
	}

	s._tunnel, s._h3s = t, t
	if bound := ws_session_bind_ops(
		s,
		WS_H3_SERVER_OPS,
		nil,
		rec.listener._runtime,
		.H3_Server,
		nil,
	);
	   bound != nil {
		return bound
	}

	h3_tunnel_attach(&s._h3s, ws_h3_server_step, s)

	return {}
}

ws_session_bind_h3_client :: proc(s: ^WS_Session, t: ^H3_Client_Tunnel) -> Error {
	if t == nil || t._self != t {
		return .Not_Initialized
	}

	if !is_current_task(t._task) {
		return .Wrong_Task
	}

	if s._role != .Client {
		return General_Error.Invalid_Config
	}

	s._tunnel, s._h3c = t, t
	if bound := ws_session_bind_ops(s, WS_H3_CLIENT_OPS, nil, t._runtime, .H3_Client, nil);
	   bound != nil {
		return bound
	}

	s._phase = .Opening
	h3_tunnel_attach(t, ws_h3_client_step, s)

	return {}
}

ws_h3_server_step :: proc(t: ^H3_Server_Tunnel, user: rawptr) -> Resume_Result {
	s := cast(^WS_Session)user

	if s._stepping {
		return .Waiting
	}

	if h3_tunnel_listener_draining(t) {
		_ = ws_session_close(s, 1001, "server shutdown")
	}

	return ws_session_run(s)
}

ws_h3_client_step :: proc(t: ^H3_Client_Tunnel, user: rawptr) -> Resume_Result {
	s := cast(^WS_Session)user

	if s._stepping {
		return .Waiting
	}

	return ws_session_run(s)
}

ws_h3_client_resume :: proc(s: ^WS_Session) -> Resume_Result {
	t := s._h3c

	if t._self != t {
		for _ in 0 ..< 4 {
			if !ws_session_valid(s) || s._closed {
				break
			}

			_ = ws_session_run(s)
		}

		return .Done if !ws_session_valid(s) || s._closed else .Yield
	}

	result := h3_tunnel_resume(t)

	if result != .Done {
		return result
	}

	if ws_session_valid(s) && !s._closed {
		return .Yield
	}

	return .Done
}

ws_h3_server_read :: proc(s: ^WS_Session, buffer: []u8) -> (int, Error) {
	return h3_tunnel_read(&s._h3s, buffer)
}

ws_h3_server_write :: proc(s: ^WS_Session, data: []u8) -> (int, Error) {
	return h3_tunnel_write(&s._h3s, data)
}

ws_h3_server_finish :: proc(s: ^WS_Session) -> Error {
	return h3_tunnel_finish(&s._h3s)
}

ws_h3_server_abort :: proc(s: ^WS_Session) {
	h3_tunnel_reset(&s._h3s, WS_H3_CANCEL)
}

ws_h3_client_read :: proc(s: ^WS_Session, buffer: []u8) -> (int, Error) {
	return h3_tunnel_read(s._h3c, buffer)
}

ws_h3_client_write :: proc(s: ^WS_Session, data: []u8) -> (int, Error) {
	return h3_tunnel_write(s._h3c, data)
}

ws_h3_client_finish :: proc(s: ^WS_Session) -> Error {
	return h3_tunnel_finish(s._h3c)
}

ws_h3_client_abort :: proc(s: ^WS_Session) {
	h3_tunnel_reset(s._h3c, WS_H3_CANCEL)
}

ws_h3_arm :: proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result {
	ws_tunnel_wake(s, deadline)

	return .Waiting
}

WS_Accept_Policy :: struct {
	origin:             proc(origin: string, user: rawptr) -> bool,
	choose_subprotocol: proc(offered: []string, user: rawptr) -> (string, bool),
	user:               rawptr,
}

WS_Refusal :: struct {
	status:       HTTP_Status,
	upgrade:      websocket.Upgrade_Error,
	headers:      [2]http.Header,
	header_count: int,
}

ws_accept_h1 :: proc(
	c: ^H1_Server,
	request: ^H1_Request,
	policy: WS_Accept_Policy,
	s: ^WS_Session,
	config: WS_Session_Config,
) -> (
	WS_Refusal,
	Error,
) {
	if c == nil || request == nil || s == nil {
		return {}, General_Error.Invalid_Config
	}

	offered: [websocket.MAX_SUBPROTOCOLS]string
	upgrade, failure := websocket.upgrade_request_validate(
		request.method,
		request.version,
		request.headers,
		offered[:],
	)

	if failure == .None && request.content_length != 0 {
		failure = .Unexpected_Field
	}

	if failure != .None {
		return ws_refusal(failure, false), {}
	}

	protocol, refusal := ws_policy_apply(policy, upgrade)

	if refusal.status != .None {
		return refusal, {}
	}

	if error := ws_session_init(s, .Server, config); error != nil {
		return {}, error
	}

	s._version = upgrade.version
	s._protocol_n = copy(s._protocol[:], protocol)
	accept := websocket.upgrade_accept_encoded(upgrade.key)
	headers: [3]http.Header
	n := websocket.upgrade_response_headers(string(accept[:]), ws_session_protocol(s), headers[:])

	if error := h1_respond_upgrade(c, headers[:n]); error != nil {
		ws_session_destroy(s)
		return {}, error
	}

	return {}, {}
}

ws_accept_h2 :: proc(
	server: ^H2_Server,
	request: ^H2_Request,
	policy: WS_Accept_Policy,
	s: ^WS_Session,
	config: WS_Session_Config,
) -> (
	WS_Refusal,
	Error,
) {
	if server == nil || request == nil || s == nil {
		return {}, General_Error.Invalid_Config
	}

	if error := task_check(server._driver.task); error != nil {
		return {}, error
	}

	offered: [websocket.MAX_SUBPROTOCOLS]string
	upgrade, failure := websocket.extended_connect_validate(
		request.method,
		request.protocol,
		request.authority,
		request.path,
		request.headers,
		offered[:],
	)
	if failure != .None {
		return ws_refusal(failure, true), {}
	}

	protocol, refusal := ws_policy_apply(policy, upgrade)

	if refusal.status != .None {
		return refusal, {}
	}

	if s._self != s {
		if error := ws_session_init(s, .Server, config); error != nil {
			return {}, error
		}

	} else if s._role != .Server {
		return {}, General_Error.Invalid_Config
	} else if s._phase != .Unbound {
		return {}, .Wrong_Phase
	}

	s._version = upgrade.version
	s._protocol_n = copy(s._protocol[:], protocol)
	headers: [1]http.Header
	n := websocket.upgrade_response_headers("", ws_session_protocol(s), headers[:])
	tunnel: H2_Tunnel
	if error := h2_tunnel_accept(server, request.id, .OK, headers[:n], &tunnel); error != nil {
		if error != .Pending {
			ws_session_destroy(s)
		}

		return {}, error
	}

	if error := ws_session_bind(s, tunnel); error != nil {
		h2_tunnel_reset(&tunnel, WS_H2_CANCEL)
		ws_session_destroy(s)
		return {}, error
	}

	return {}, {}
}

ws_accept_h3 :: proc(
	l: ^H3_Server,
	request: ^H3_Request,
	policy: WS_Accept_Policy,
	s: ^WS_Session,
	config: WS_Session_Config,
) -> (
	WS_Refusal,
	Error,
) {
	if l == nil || request == nil || s == nil {
		return {}, General_Error.Invalid_Config
	}

	if error := task_check(l._task); error != nil {
		return {}, error
	}

	offered: [websocket.MAX_SUBPROTOCOLS]string
	upgrade, failure := websocket.extended_connect_validate(
		request.method,
		request.protocol,
		request.authority,
		request.path,
		request.headers,
		offered[:],
	)
	if failure != .None {
		return ws_refusal(failure, true), {}
	}

	protocol, refusal := ws_policy_apply(policy, upgrade)

	if refusal.status != .None {
		return refusal, {}
	}

	if error := ws_session_init(s, .Server, config); error != nil {
		return {}, error
	}

	s._version = upgrade.version
	s._protocol_n = copy(s._protocol[:], protocol)
	headers: [1]http.Header
	n := websocket.upgrade_response_headers("", ws_session_protocol(s), headers[:])
	tunnel: H3_Server_Tunnel
	if error := h3_tunnel_accept(l, request.id, .OK, headers[:n], &tunnel); error != nil {
		ws_session_destroy(s)
		return {}, error
	}

	if error := ws_session_bind(s, tunnel); error != nil {
		h3_tunnel_reset(&tunnel, WS_H3_CANCEL)
		ws_session_destroy(s)
		return {}, error
	}

	return {}, {}
}

ws_refusal :: proc(failure: websocket.Upgrade_Error, extended: bool) -> WS_Refusal {
	refusal := WS_Refusal {
		status  = websocket.upgrade_error_status(failure),
		upgrade = failure,
	}

	fields: [2]http.Header
	count := websocket.upgrade_refusal_headers(failure, fields[:])

	for field in fields[:count] {
		if extended && field.name == "Upgrade" {
			continue
		}

		refusal.headers[refusal.header_count] = field
		refusal.header_count += 1
	}

	return refusal
}

ws_policy_apply :: proc(
	policy: WS_Accept_Policy,
	upgrade: websocket.Upgrade_Request,
) -> (string, WS_Refusal) {
	if upgrade.has_origin && (policy.origin == nil || !policy.origin(upgrade.origin, policy.user)) {
		return "", { status = .Forbidden, upgrade = .Invalid_Origin }
	}

	if policy.choose_subprotocol == nil {
		return "", {}
	}

	selected, ok := policy.choose_subprotocol(upgrade.subprotocols, policy.user)

	if !ok {
		return "", { status = .Bad_Request, upgrade = .Unoffered_Subprotocol }
	}

	if selected == "" {
		return "", {}
	}

	for offered in upgrade.subprotocols {
		if offered == selected {
			return offered, {}
		}
	}

	return "", { status = .Bad_Request, upgrade = .Unoffered_Subprotocol }
}

WS_Client_Options :: struct {
	authority, path: string,
	origin:          string,
	subprotocols:    []string,
	headers:         []http.Header,
}

WS_Dial_Config :: struct {
	dial:     Maybe(Dial_Config),
	options:  WS_Client_Options,
	exchange: H1_Exchange_Config,
	session:  WS_Session_Config,
}

WS_Dial :: struct {
	_self:     ^WS_Dial,
	_task:     ^Task,
	_stream:   ^Stream,
	_exchange_config: H1_Exchange_Config,
	_session_config:  WS_Session_Config,
	_exchange: H1_Exchange,
	_key:      [16]u8,
	_storage:  []u8,
	_url:      string,
	_headers:  []http.Header,
	_offered:  []string,
	_phase:    WS_Dial_Phase,
	_error:    Error,
	_status:   HTTP_Status,
	_upgrade:  websocket.Upgrade_Error,
	_failure:  http.Error,
	_decode:   Coding_Decode_Error,
	_tls:      TLS_Error,
}

WS_Dial_Phase :: enum u8 {
	Dialing,
	Begin,
	Exchanging,
	Done,
	Failed,
}

ws_alpn := [1]string{ ALPN_HTTP1 }

ws_dial_begin :: proc(d: ^WS_Dial, task: ^Task, stream: ^Stream, config: WS_Dial_Config) -> Error {
	if d == nil || task == nil || stream == nil {
		return General_Error.Invalid_Config
	}

	if d._self == d {
		return General_Error.Already_Initialized
	}

	options := config.options
	path := options.path if options.path != "" else "/"

	if options.authority == "" || path[0] != '/' {
		return General_Error.Invalid_Config
	}

	if dial, dialing := config.dial.?; dialing {
		if tls, secure := dial.tls.?; secure && tls.next_protos != nil {
			return General_Error.Invalid_Config
		}
	}

	allocator := context.allocator

	if config.exchange.allocator.procedure != nil {
		allocator = config.exchange.allocator
	}

	scheme := "http://"
	protocols := 0

	for protocol, i in options.subprotocols {
		protocols += 2 * len(protocol) + (2 if i > 0 else 0)
	}

	size := len(scheme) + len(options.authority) + len(path) + len(options.origin) + 24 + protocols
	storage, allocation := make([]u8, size, allocator)

	if allocation != nil {
		return ws_dial_begin_failed(d, allocation, .None)
	}

	headers, refused := make([]http.Header, 5 + len(options.headers), allocator)
	offered, unmade := make([]string, len(options.subprotocols), allocator)

	if refused != nil || unmade != nil {
		delete(offered, allocator)
		delete(headers, allocator)
		delete(storage, allocator)
		cause := refused if refused != nil else unmade

		return ws_dial_begin_failed(d, cause, .None)
	}

	candidate := WS_Dial {
		_task            = task,
		_stream          = stream,
		_exchange_config = config.exchange,
		_session_config  = config.session,
		_storage         = storage,
		_headers         = headers,
		_offered         = offered,
		_phase           = .Begin,
	}

	candidate._exchange_config.allocator = allocator
	crypto.rand_bytes(candidate._key[:])
	at := copy(storage, scheme)
	at += copy(storage[at:], options.authority)
	at += copy(storage[at:], path)
	candidate._url = string(storage[:at])
	origin_at := at
	at += copy(storage[at:], options.origin)
	origin := string(storage[origin_at:at])

	for protocol, i in options.subprotocols {
		start := at
		at += copy(storage[at:], protocol)
		offered[i] = string(storage[start:at])
	}

	count, failure := websocket.upgrade_request_headers(
		candidate._key,
		origin,
		offered,
		false,
		storage[at:],
		headers,
	)

	if failure == .None {
		copy(headers[count:], options.headers)
		candidate._headers = headers[:count + len(options.headers)]
	}

	error: Error
	if failure != .None {
		error = General_Error.Invalid_Config
	} else if dial, ok := config.dial.?; ok {
		if tls, secure := dial.tls.?; secure {
			tls.next_protos = ws_alpn[:]
			dial.tls = tls
		}

		error = dial_begin(stream, task, dial)
		candidate._phase = .Dialing
	} else if !stream_valid(stream) {
		error = .Not_Initialized
	} else if stream._phase != .Open {
		error = stream_phase_error(stream)
	}

	if error != nil {
		delete(offered, allocator)
		delete(headers, allocator)
		delete(storage, allocator)
		return ws_dial_begin_failed(d, error, failure)
	}

	d^ = candidate
	d._self = d

	return {}
}

ws_dial_finish :: proc(d: ^WS_Dial, out: ^WS_Session) -> Error {
	if out == nil {
		return General_Error.Invalid_Config
	}

	if d == nil || d._self != d {
		return .Not_Initialized
	}

	if error := task_check(d._task); error != nil {
		return error
	}

	if d._phase == .Done {
		return {}
	}

	if d._phase == .Failed {
		return d._error
	}

	if error := stream_drive(d._stream); error != nil {
		return ws_dial_fail(d, error)
	}

	if d._phase == .Dialing {
		error := dial_finish(d._stream)

		if error == .Pending {
			return error
		}

		if error != nil {
			return ws_dial_fail(d, error)
		}

		d._phase = .Begin
	}

	if d._phase == .Begin {
		request := http.Request {
			method  = .GET,
			url     = d._url,
			headers = d._headers,
		}

		if error := h1_exchange_begin(
			&d._exchange,
			d._task,
			d._stream,
			&request,
			0,
			d._exchange_config,
		);
		   error != nil {
			d._failure, d._decode = d._exchange._failure, d._exchange._decode_failure
			return ws_dial_fail(d, error)
		}

		d._phase = .Exchanging
	}

	response, error := h1_exchange_head(&d._exchange)

	if error == .Pending {
		return error
	}

	if error != nil {
		d._failure, d._decode = d._exchange._failure, d._exchange._decode_failure
		return ws_dial_fail(d, error)
	}

	d._status = response.status
	upgrade, failure := websocket.upgrade_response_headers_validate(
		response.status,
		response.headers,
		d._key,
		d._offered,
		false,
	)
	if failure != .None {
		d._upgrade = failure
		if response.status != .Switching_Protocols {
			return ws_dial_fail(d, .Policy_Refused)
		}

		return ws_dial_fail(d, protocol_failed())
	}

	detached, ok := h1_exchange_detach(&d._exchange)

	if !ok {
		return ws_dial_fail(d, net.Connection_Error.Invalid_Operation)
	}

	if begun := ws_session_init(out, .Client, d._session_config); begun != nil {
		return ws_dial_fail(d, begun)
	}

	out._protocol_n = copy(out._protocol[:], upgrade.subprotocol)
	if bound := ws_session_bind(out, detached); bound != nil {
		ws_session_destroy(out)
		return ws_dial_fail(d, bound)
	}

	d._phase = .Done

	return {}
}

ws_dial_wait :: proc(d: ^WS_Dial) -> Error {
	if d == nil || d._self != d {
		return .Not_Initialized
	}

	if error := task_check(d._task); error != nil {
		return error
	}

	#partial switch d._phase {
	case .Dialing:
		return stream_wait(d._stream, false, false, {})
	case .Exchanging:
		return h1_exchange_wait(&d._exchange)
	}

	return {}
}

ws_dial_failure :: proc(d: ^WS_Dial) -> Error {
	if d == nil || (d._self == d && !owner_or_idle(d._task, "ws_dial_failure")) {
		return nil
	}

	if d._error == nil {
		return nil
	}

	if d._upgrade != .None {
		return d._upgrade
	}

	if d._decode != .None {
		return d._decode
	}

	if d._failure != nil && d._failure != .IO_Failed && d._failure != .Deadline_Failed {
		return http_cause(d._failure)
	}

	if d._tls != nil {
		return tls_cause(d._tls)
	}

	return d._error
}

ws_dial_status :: proc(d: ^WS_Dial) -> HTTP_Status {
	if d == nil || (d._self == d && !owner_or_idle(d._task, "ws_dial_status")) {
		return .None
	}

	return d._status
}

ws_dial_begin_failed :: proc(d: ^WS_Dial, error: Error, upgrade: websocket.Upgrade_Error) -> Error {
	d^ = { _phase = .Failed, _error = error, _upgrade = upgrade }

	return error
}

ws_dial_destroy :: proc(d: ^WS_Dial) {
	if d == nil || d._self != d {
		return
	}

	if !owner_or_idle(d._task, "ws_dial_destroy") {
		return
	}

	allocator := d._exchange_config.allocator
	h1_exchange_destroy(&d._exchange)
	delete(d._offered, allocator)
	delete(d._headers, allocator)
	delete(d._storage, allocator)
	d^ = {}
}

ws_dial_fail :: proc(d: ^WS_Dial, error: Error) -> Error {
	d._phase = .Failed
	d._error = error
	if d._tls == nil {
		d._tls = stream_tls_failure(d._stream)
	}

	return error
}

ws_close_error :: proc(s: ^WS_Session, error: Error) {
	if s._close.error == nil {
		s._close.error = error
	}
}

ws_connect_h2 :: proc(
	c: ^H2_Client,
	x: ^H2_Exchange,
	options: WS_Client_Options,
	s: ^WS_Session,
	config: WS_Session_Config,
) -> Error {
	if c == nil || x == nil || s == nil {
		return General_Error.Invalid_Config
	}

	if error := task_check(c._driver.task); error != nil {
		return error
	}

	if s._self != s {
		if error := ws_session_init(s, .Client, config); error != nil {
			return error
		}

	} else if s._role != .Client {
		return General_Error.Invalid_Config
	} else if s._phase != .Unbound {
		return .Wrong_Phase
	}

	allocator := s._allocator

	if s._offered == nil && len(options.subprotocols) > 0 {
		if error := ws_offer_copy(s, options.subprotocols); error != nil {
			ws_session_destroy(s)
			return error
		}
	}

	protocols := 0

	for protocol, i in options.subprotocols {
		protocols += len(protocol) + (2 if i > 0 else 0)
	}

	storage, allocation := make([]u8, protocols, allocator)
	headers, refused := make([]http.Header, 3 + len(options.headers), allocator)
	defer delete(storage, allocator)
	defer delete(headers, allocator)
	if allocation != nil || refused != nil {
		ws_session_destroy(s)
		cause := allocation if allocation != nil else refused

		return cause
	}

	count, failure := websocket.upgrade_request_headers(
		{},
		options.origin,
		options.subprotocols,
		true,
		storage,
		headers,
	)

	if failure != .None {
		ws_session_destroy(s)
		return General_Error.Invalid_Config
	}

	copy(headers[count:], options.headers)
	tunnel: H2_Tunnel
	opened := h2_tunnel_open(
		c,
		x,
		options.authority,
		options.path,
		"websocket",
		headers[:count + len(options.headers)],
		&tunnel,
	)

	if opened == .Pending {
		return opened
	}

	if opened != nil {
		ws_session_destroy(s)
		return opened
	}

	if error := ws_session_bind(s, tunnel); error != nil {
		ws_session_destroy(s)
		return error
	}

	return {}
}

ws_connect_h3 :: proc(
	p: ^H3_Pool,
	t: ^H3_Client_Tunnel,
	task: ^Task,
	options: WS_Client_Options,
	dial: Dial_Config,
	s: ^WS_Session,
	config: WS_Session_Config,
) -> Error {
	if p == nil || t == nil || task == nil || s == nil {
		return General_Error.Invalid_Config
	}

	if error := ws_session_init(s, .Client, config); error != nil {
		return error
	}

	allocator := s._allocator

	if len(options.subprotocols) > 0 {
		if error := ws_offer_copy(s, options.subprotocols); error != nil {
			ws_session_destroy(s)
			return error
		}
	}

	protocols := 0

	for protocol, i in options.subprotocols {
		protocols += len(protocol) + (2 if i > 0 else 0)
	}

	storage, allocation := make([]u8, protocols, allocator)
	headers, refused := make([]http.Header, 3 + len(options.headers), allocator)
	defer delete(storage, allocator)
	defer delete(headers, allocator)
	if allocation != nil || refused != nil {
		ws_session_destroy(s)
		cause := allocation if allocation != nil else refused

		return cause
	}

	count, failure := websocket.upgrade_request_headers(
		{},
		options.origin,
		options.subprotocols,
		true,
		storage,
		headers,
	)

	if failure != .None {
		ws_session_destroy(s)
		return General_Error.Invalid_Config
	}

	copy(headers[count:], options.headers)
	path := options.path if options.path != "" else "/"

	if error := h3_tunnel_open(
		p,
		t,
		task,
		options.authority,
		path,
		"websocket",
		headers[:count + len(options.headers)],
		dial,
	);
	   error != nil {
		ws_session_destroy(s)
		return error
	}

	if error := ws_session_bind(s, t); error != nil {
		h3_tunnel_reset(t, WS_H3_CANCEL)
		ws_session_destroy(s)
		return error
	}

	return {}
}

ws_offer_copy :: proc(s: ^WS_Session, subprotocols: []string) -> Error {
	bytes := 0

	for protocol in subprotocols {
		bytes += len(protocol)
	}

	allocator := s._allocator
	storage, allocation := make([]u8, bytes, allocator)

	if allocation != nil {
		return allocation
	}

	offered, refused := make([]string, len(subprotocols), allocator)

	if refused != nil {
		delete(storage, allocator)
		return refused
	}

	at := 0

	for protocol, i in subprotocols {
		start := at
		at += copy(storage[at:], protocol)
		offered[i] = string(storage[start:at])
	}

	s._offered, s._offered_storage = offered, storage

	return {}
}
