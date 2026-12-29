package http2

import "core:bytes"
import "core:mem"
import "shared:async/budget"
import "shared:async/owned"
import "shared:async/http/hpack"

Feed_Result :: struct {
	consumed:  int,
	work_used: u32,
	status:    Status,
	reason:    Backpressure_Reason,
	error:     Error,
	scope:     Error_Scope,
}

Receive_Step :: struct {
	work_used:  u32,
	status:     Status,
	reason:     Backpressure_Reason,
	error:      Error,
	scope:      Error_Scope,
	stop_input: bool,
}

Receive_Phase :: enum {
	Preface,
	Header,
	Payload,
	Dispatch,
	Header_Begin,
	Header_Fragment,
	Header_Publish,
	Data,
	Reset,
	Control,
	Terminal,
}

Receive_Reset :: struct {
	active, transitioned, queued: bool,
	stream:                       Stream_Handle,
	wire_id:                      u32,
	code:                         Error_Code,
}

Receive_State :: struct {
	_scratch:                             []u8,
	_scratch_written:                     int,
	_preface_at, _header_at, _payload_at: int,
	_header_bytes:                        [FRAME_HEADER_SIZE]u8,
	_header:                              Frame_Header,
	_phase:                               Receive_Phase,
	_first_settings_seen, _ready:         bool,
	_credit_defer_input:                  bool,
	_stream_waits:                        bool,
	_frame_connection_charged, _frame_stream_charged, _data_prepared, _data_committed: bool,
	_selected_handle:              Stream_Handle,
	_selected_runtime:             ^Stream_Runtime,
	_body_data:                    []u8,
	_body_end:                     bool,
	_body_flow:                    u32,
	_fragment:                     []u8,
	_fragment_at:                  int,
	_end_headers:                  bool,
	_header_input:                 Header_Block_Input,
	_header_input_owned:           bool,
	_block:                        Continuation_State,
	_settings:                     Settings_Transaction,
	_credit:                       Credit_Transaction,
	_receive_window, _send_window: i64,
	_discard_credit:               u64,
	_receive_held:                                                                     i64,
	_window:                                                                           i64,
	_window_asked, _window_refused:                                                    bool,
	_window_raise:                                                                     bool,
	_held_sweep:  bool,
	_reset:       Receive_Reset,
	_frame_error: Error,
	_frame_reset_accepted:                                                             bool,
	_peer_goaway_seen:                                                                 bool,
	_peer_goaway_cutoff, _last_processed_remote:                                       u32,
	_peer_goaway_debug:     [GOAWAY_DEBUG_BYTES]u8,
	_peer_goaway_debug_len: int,
	_terminal:              Error,
	_terminal_code:                                                                    Error_Code,
	_terminal_scope:                                                                   Error_Scope,
	_goaway_pending, _terminal_event_pending:                                          bool,
	_unproductive_left:                                                                int,
	_completed_seen:                                                                   u64,
	_priority_left:                                                                    int,
	_window_updates:                                                                   u64,
	_frames_received:                                                                  u64,
}

inbound_init :: proc(s: ^Connection_State) -> Error {
	r := &s._inbound

	if s._options.scratch.take == nil {
		storage, error := connection_bytes(s, s._config.limits.frame_payload_bytes, align_of(u8))

		if error != nil {
			return error
		}

		r._scratch = storage
	}

	r._receive_window = INITIAL_WINDOW_SIZE
	r._window = INITIAL_WINDOW_SIZE

	if s._options.window.size == nil {
		r._window = receive_window_effective(s._config.limits)
		r._discard_credit += u64(r._window - INITIAL_WINDOW_SIZE)
		r._window_raise = r._window > INITIAL_WINDOW_SIZE
	}

	r._send_window = INITIAL_WINDOW_SIZE
	r._peer_goaway_cutoff = MAX_STREAM_ID
	r._unproductive_left = s._config.limits.unproductive_frames
	r._priority_left = PRIORITY_UPDATE_INITIAL
	r._phase = .Preface if s._config.role == .Server else .Header

	return {}
}

inbound_destroy :: proc(s: ^Connection_State) {
	r := &s._inbound
	control_settings_cancel(s)
	continuation_abort(s)
	receive_header_input_drop(s)
	control_credit_cancel(s)

	if s._options.scratch.take != nil {
		inbound_scratch_give(s)
		return
	}

	storage := r._scratch
	r._scratch = nil

	if len(storage) > 0 {
		delete(storage, s._stream_allocator)
	}
}

inbound_scratch_take :: proc(s: ^Connection_State) -> Error {
	r := &s._inbound
	source := s._options.scratch

	if r._scratch != nil || source.take == nil {
		return {}
	}

	bytes := s._config.limits.frame_payload_bytes
	scratch := source.take(source.user)
	r._scratch_written = 0

	if scratch == nil {
		return HTTP2_Error.Buffer_Unavailable
	}

	assert(len(scratch) >= bytes)
	r._scratch = scratch[:bytes]
	return {}
}

inbound_scratch_give :: proc(s: ^Connection_State) {
	r := &s._inbound
	source := s._options.scratch

	if r._scratch == nil || source.give == nil {
		return
	}

	scratch, written := r._scratch, r._scratch_written
	r._scratch, r._scratch_written = nil, 0
	source.give(source.user, scratch, written)
}

connection_feed :: proc(c: ^Connection, src: []u8, work: u32 = 0) -> Feed_Result {
	if !connection_valid(c) || c._busy || !sink_ready(c) {
		return { error = .Invalid_State }
	}

	if work > MAX_LOCAL_ITEMS || len(src) > 0 && raw_data(src) == nil {
		return { error = .Invalid_Input }
	}

	s := c._state
	r := &s._inbound

	if bytes.alias(src, mem.byte_slice(c, size_of(Connection))) {
		return { error = .Overlapping_Buffers }
	}

	if bytes.alias(src, mem.byte_slice(s, size_of(Connection_State))) {
		return { error = .Overlapping_Buffers }
	}

	if bytes.alias(src, r._scratch) { return { error = .Overlapping_Buffers } }
	if output_alias(&s._output, src) { return { error = .Overlapping_Buffers } }

	budget := work

	if budget == 0 {
		budget = u32(s._config.limits.work_per_feed)
	}

	c._busy = true
	result := receive_feed(s, src, budget)

	for s._sink._pending != nil || lifecycle_disposal_pending(s) {
		lifecycle_disposal_finish(c)

		if s._sink._pending != nil {
			sink_deliver(c)
		}

		c._busy = true

		if result.error != nil { break }
		if result.work_used >= budget { break }
		if result.status == .Backpressure && result.reason != .Events { break }

		more := receive_feed(s, src[result.consumed:], budget - result.work_used)
		more.consumed += result.consumed
		more.work_used += result.work_used
		result = more
	}

	if result.consumed > 0 || result.work_used > 0 || result.error != nil {
		s._send.wake = true
	}

	if lifecycle_retire_closed(s) > 0 {
		s._send.wake = true
	}

	lifecycle_disposal_finish(c)

	when ODIN_TEST {
		lifecycle_check_settled(s)
	}

	return result
}

receive_stream_waits :: proc(s: ^Connection_State) -> bool {
	gate, header := s._options.stream_gate, s._inbound._header

	if gate.admits == nil || s._config.role != .Server { return false }
	if header.kind != .Headers || header.length == 0 { return false }
	if header.stream_id & 1 == 0 { return false }
	if header.stream_id <= s._streams._last_remote { return false }
	if !lifecycle_remote_open_allowed(s, header.stream_id) { return false }

	return !gate.admits(gate.user)
}

Stream_Receive :: struct {
	unread:    int,
	allocated: int,
	window:    i64,
	size:      i64,
	connection_window: i64,
	connection_size:   i64,
}

connection_stream_receive :: proc(c: ^Connection, handle: Stream_Handle) -> (Stream_Receive, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	s := c._state
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return {}, false
	}

	return {
			unread = runtime._receive_buffer._bytes,
			allocated = runtime._receive_buffer._allocated,
			window = runtime._receive_window,
			size = receive_stream_window(s, runtime),
			connection_window = s._inbound._receive_window,
			connection_size = s._inbound._window,
		},
		true
}

Receive_Progress :: struct {
	receiving: bool,
	frames:    u64,
}

connection_receive_progress :: proc(c: ^Connection) -> (Receive_Progress, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	r := &c._state._inbound
	open_block := r._block._active && !r._block._ready
	receiving := false
	#partial switch r._phase {
	case .Preface:
		receiving = r._preface_at > 0
	case .Header:
		receiving = r._header_at > 0 && !r._stream_waits || open_block
	case .Payload:
		borrowed := r._scratch != nil && c._state._options.scratch.take != nil
		receiving = r._header.kind != .Data || open_block || borrowed
	}

	return { receiving = receiving, frames = r._frames_received }, true
}

connection_read_view :: proc(c: ^Connection, handle: Stream_Handle) -> ([]u8, Error) {
	if !connection_valid(c) || c._busy {
		return nil, .Invalid_State
	}

	runtime := receive_runtime(c._state, handle)

	if runtime == nil {
		return nil, .Invalid_Input
	}

	return receive_buffer_front(&runtime._receive_buffer), {}
}

connection_read_advance :: proc(c: ^Connection, handle: Stream_Handle, octets: int) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	s := c._state
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return .Invalid_Input
	}

	if octets < 0 || octets > runtime._receive_buffer._bytes {
		return .Invalid_Input
	}

	if octets == 0 {
		return {}
	}

	receive_buffer_advance(s, &runtime._receive_buffer, octets)
	receive_buffer_settle(s, runtime)
	receive_credit_read(s, runtime, i64(octets))
	return {}
}

receive_buffer_settle :: proc(s: ^Connection_State, runtime: ^Stream_Runtime) {
	buffer := &runtime._receive_buffer

	if buffer._bytes > 0 || buffer._allocated == 0 {
		return
	}

	if info, found := stream_map_get(&s._streams, runtime._handle);
	   found && info.state != .Half_Closed_Remote && info.state != .Closed {
		return
	}

	receive_buffer_clear(s, buffer)
}

connection_read :: proc(c: ^Connection, handle: Stream_Handle, buffer: []u8) -> (int, Error) {
	if !connection_valid(c) || c._busy {
		return 0, .Invalid_State
	}

	s := c._state
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return 0, .Invalid_Input
	}

	read := 0

	for read < len(buffer) {
		front := receive_buffer_front(&runtime._receive_buffer)

		if len(front) == 0 {
			break
		}

		n := copy(buffer[read:], front)
		receive_buffer_advance(s, &runtime._receive_buffer, n)
		read += n
	}

	if read > 0 {
		receive_buffer_settle(s, runtime)
		receive_credit_read(s, runtime, i64(read))
	}

	return read, {}
}

connection_read_drop :: proc(c: ^Connection, handle: Stream_Handle) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	s := c._state
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return .Invalid_Input
	}

	error, _ := receive_buffer_drop(s, runtime)

	return error
}

receive_stream_window :: proc(s: ^Connection_State, runtime: ^Stream_Runtime) -> i64 {
	return i64(s._local_settings._acknowledged.initial_window_size) + runtime._receive_grown
}

receive_credit_read :: proc(s: ^Connection_State, runtime: ^Stream_Runtime, octets: i64) {
	limits := s._config.limits
	growth :=
		stream_receive_window_max_effective(limits) -
		stream_receive_window_effective(limits) -
		runtime._receive_grown
	growth = min(
		growth,
		MAX_WINDOW_SIZE - receive_initial_window_largest(s) - runtime._receive_grown,
	)
	extra := clamp(growth, 0, octets)
	runtime._receive_grown += extra
	runtime._receive_held += octets + extra
	s._inbound._receive_held += octets
	s._inbound._held_sweep = true
}

receive_initial_window_largest :: proc(s: ^Connection_State) -> i64 {
	pending := &s._local_settings

	return i64(
		max(pending._acknowledged.initial_window_size, pending._advertised.initial_window_size),
	)
}

receive_grown_largest :: proc(s: ^Connection_State) -> i64 {
	largest := i64(0)

	for number in s._streams._index[:s._streams._occupied] {
		largest = max(largest, connection_runtime(s, number)._receive_grown)
	}

	return largest
}

receive_buffer_drop :: proc(
	s: ^Connection_State,
	runtime: ^Stream_Runtime,
) -> (Error, Error_Scope) {
	unread := receive_buffer_clear(s, &runtime._receive_buffer)

	if unread > 0 {
		return control_discard_credit(s, u32(unread))
	}

	return {}, .Local
}

receive_feed :: proc(s: ^Connection_State, src: []u8, work: u32) -> Feed_Result {
	r := &s._inbound
	result := Feed_Result {
		status = .Yield,
	}

	credit_blocked := false

	for result.work_used < work {
		if lifecycle_disposal_pending(s) || s._sink._pending != nil {
			return result
		}

		remaining := work - result.work_used

		if r._phase == .Terminal {
			step := receive_terminal_step(s)
			result.work_used += step.work_used
			result.status, result.reason, result.error, result.scope = step.status, step.reason,
				r._terminal, r._terminal_scope
			return result
		}

		if control_settings_active(s) {
			step := control_settings_step(s, remaining)
			result.work_used += step.work_used

			if step.error != nil {
				receive_terminal(s, step.error, step.scope)
				continue
			}

			if step.status == .Backpressure {
				result.status, result.reason = step.status, step.reason
				return result
			}

			if step.status == .Ready {
				receive_finish_frame(s)
			}

			continue
		}

		if r._phase == .Header &&
		   r._header_at == 0 &&
		   result.consumed == len(src) &&
		   lifecycle_pending(s) {
			step := lifecycle_step(s, remaining)
			result.work_used += step.work_used

			if step.error != nil {
				result.error, result.scope = step.error, step.scope
				return result
			}

			if lifecycle_disposal_pending(s) {
				return result
			}

			if step.status == .Backpressure {
				result.status, result.reason = step.status, step.reason
				return result
			}

			if step.status == .Ready {
				result.status = .Need_Input
				return result
			}

			if step.work_used > 0 {
				continue
			}
		}

		if ((r._phase == .Header &&
			   r._header_at == 0 &&
			   (!r._credit_defer_input || result.consumed == len(src))) ||
		   r._phase == .Data ||
		   lifecycle_pending(s) &&
			   (r._phase == .Reset ||
				   r._phase == .Header_Publish ||
				   r._phase == .Control && r._header.kind == .Rst_Stream)) &&
		   !credit_blocked {
			step := control_credit_step(s, remaining)
			result.work_used += step.work_used
			if step.error != nil {
				receive_terminal(s, step.error, step.scope)
				continue
			}

			if step.status == .Backpressure {
				credit_blocked = true
				r._credit_defer_input = true

				if r._phase == .Data || result.consumed == len(src) {
					result.status, result.reason = step.status, step.reason
					return result
				}
			}

			if step.work_used > 0 {
				continue
			}
		}

		switch r._phase {
		case .Preface:
			if result.consumed == len(src) {
				result.status = .Need_Input
				return result
			}

			octet := src[result.consumed]
			result.consumed += 1
			result.work_used += 1
			preface := string(CLIENT_PREFACE)

			if octet != preface[r._preface_at] {
				receive_terminal(s, receive_connection_error(.Protocol_Error))
				continue
			}

			r._preface_at += 1

			if r._preface_at == len(CLIENT_PREFACE) {
				r._phase = .Header
			}
		case .Header:
			r._stream_waits = false

			if result.consumed == len(src) {
				result.status = .Need_Input
				return result
			}

			amount := min(
				len(src) - result.consumed,
				FRAME_HEADER_SIZE - r._header_at,
				int(remaining),
			)
			copy(r._header_bytes[r._header_at:], src[result.consumed:result.consumed + amount])
			r._header_at += amount
			result.consumed += amount
			result.work_used += u32(amount)

			if r._header_at == FRAME_HEADER_SIZE {
				frame_limit := min(
					s._local_settings._acknowledged.max_frame_size,
					u32(s._config.limits.frame_payload_bytes),
				)
				if !r._first_settings_seen {
					if r._header_bytes[3] != u8(Frame_Type.Settings) ||
					   r._header_bytes[4] & FLAG_ACK != 0 {
						receive_terminal(s, receive_connection_error(.Protocol_Error))
						continue
					}

					frame_limit = u32(s._config.limits.frame_payload_bytes)
				}

				header, decoded := frame_header_decode(r._header_bytes[:], frame_limit)

				if decoded.error != nil {
					if decoded.scope != .Stream {
						receive_terminal(s, decoded.error, decoded.scope)
						continue
					}

					header = {
						length    = u32(r._header_bytes[0]) <<
							16 | u32(r._header_bytes[1]) << 8 | u32(r._header_bytes[2]),
						kind      = Frame_Type(r._header_bytes[3]),
						flags     = r._header_bytes[4],
						stream_id = frame_u32(r._header_bytes[:], 5) & MAX_STREAM_ID,
					}

					r._frame_error = decoded.error
				}

				r._header = header

				if error, scope := continuation_frame_gate(&r._block, header); error != nil {
					receive_terminal(s, error, scope)
					continue
				}

				if receive_stream_waits(s) {
					r._stream_waits = true
					result.status, result.reason = .Backpressure, .Streams
					return result
				}

				if u8(header.kind) == FRAME_PRIORITY_UPDATE && r._priority_left > 0 {
					r._priority_left -= 1
				} else if r._first_settings_seen &&
				          receive_frame_unproductive(header) &&
				          receive_unproductive_spend(s) {
					receive_terminal(s, flow_peer_error(.Enhance_Your_Calm, 0))
					continue
				}

				r._phase = .Payload

				if header.length == 0 {
					r._phase = .Dispatch
				}
			}
		case .Payload:
			if result.consumed == len(src) {
				result.status = .Need_Input
				return result
			}

			if inbound_scratch_take(s) != nil {
				result.status, result.reason = .Backpressure, .Buffer
				return result
			}

			amount := min(
				len(src) - result.consumed,
				int(r._header.length) - r._payload_at,
				int(remaining),
			)
			if u8(r._header.kind) <= u8(Frame_Type.Continuation) && r._frame_error == nil {
				copy(r._scratch[r._payload_at:], src[result.consumed:result.consumed + amount])
				r._scratch_written = max(r._scratch_written, r._payload_at + amount)
			}

			r._payload_at += amount
			result.consumed += amount
			result.work_used += u32(amount)

			if r._payload_at == int(r._header.length) {
				r._phase = .Dispatch
			}
		case .Dispatch:
			step := receive_dispatch(s)
			result.work_used += step.work_used

			if step.error != nil {
				if step.scope == .Stream {
					if receive_unproductive_spend(s) {
						receive_terminal(s, flow_peer_error(.Enhance_Your_Calm, 0))
						continue
					}

					r._frame_error = step.error
					r._phase = .Reset
					continue
				}

				if step.scope == .Local && receive_resource_error(step.error) {
					result.error, result.scope = step.error, step.scope
					return result
				}

				receive_terminal(s, step.error, step.scope)
				continue
			}

			if step.status == .Backpressure {
				result.status, result.reason = step.status, step.reason
				return result
			}
		case .Header_Begin:
			step := continuation_begin(s, &r._header_input)
			result.work_used += step.work_used

			if step.error != nil {
				receive_terminal(s, step.error, step.scope)
				continue
			}

			if step.status == .Backpressure {
				result.status, result.reason = step.status, step.reason
				return result
			}

			if r._block._active {
				r._header_input_owned = false
				r._phase = .Header_Fragment
			}
		case .Header_Fragment:
			step := continuation_fragment(
				s,
				r._fragment[r._fragment_at:],
				r._end_headers,
				remaining,
			)
			r._fragment_at += step.consumed
			result.work_used += step.work_used

			if step.error != nil {
				receive_terminal(s, step.error, step.scope)
				continue
			}

			if step.status == .Backpressure {
				result.status, result.reason = step.status, step.reason
				return result
			}

			if r._block._ready {
				r._phase = .Header_Publish
			} else if step.status == .Need_Input {
				receive_finish_frame(s)
			}
		case .Header_Publish:
			step := continuation_publish(s, remaining)
			result.work_used += step.work_used

			if step.error != nil {
				receive_terminal(s, step.error, step.scope)
				continue
			}

			if step.status == .Backpressure {
				result.status, result.reason = step.status, step.reason
				return result
			}

			if !r._block._active {
				receive_finish_frame(s)
			}

			if step.stop_input {
				result.status = .Yield
				return result
			}
		case .Data:
			step := receive_data_step(s, remaining)
			result.work_used += step.work_used

			if step.error != nil {
				if step.scope == .Stream {
					if receive_unproductive_spend(s) {
						receive_terminal(s, flow_peer_error(.Enhance_Your_Calm, 0))
						continue
					}

					r._frame_error = step.error
					r._phase = .Reset
					continue
				}

				if step.error == budget.Scope_Error.Closed {
					receive_terminal(s, step.error, .Connection)
					continue
				}

				if receive_resource_error(step.error) {
					result.error, result.scope = step.error, step.scope
					return result
				}

				receive_terminal(s, step.error, step.scope)
				continue
			}

			if step.status == .Backpressure {
				result.status, result.reason = step.status, step.reason
				return result
			}
		case .Reset:
			handle, known := stream_map_find(&s._streams, r._header.stream_id)

			if !known && !r._reset.active {
				state, valid := stream_map_state(&s._streams, r._header.stream_id)

				if valid && state == .Idle {
					code := Error_Code.Protocol_Error

					if own, violation := r._frame_error.(Error_Code);
					   r._header.kind == .Priority && violation {
						code = own
					}

					receive_terminal(s, receive_connection_error(code))
					continue
				}

				if valid && state == .Closed {
					if r._header.kind == .Data && r._frame_connection_charged {
						if error, scope := control_discard_credit(s, r._header.length);
						   error != nil {
							receive_terminal(s, error, scope)
							continue
						}
					}

					receive_finish_frame(s)
					continue
				}
			}

			step := receive_stream_failure(
				s,
				handle,
				r._header.stream_id,
				r._frame_error.(Error_Code) or_else .No_Error,
			)
			result.work_used += step.work_used

			if step.error != nil {
				receive_terminal(s, step.error, step.scope)
				continue
			}

			if step.status == .Backpressure {
				result.status, result.reason = step.status, step.reason
				return result
			}

			if step.status == .Ready {
				if r._header.kind == .Data && r._frame_connection_charged {
					if error, scope := control_discard_credit(s, r._header.length); error != nil {
						receive_terminal(s, error, scope)
						continue
					}
				}

				receive_finish_frame(s)

				if info, valid := stream_map_get(&s._streams, handle);
				   valid && info.state == .Closed {
					lifecycle_stream_close_pending(s, handle)
				}
			}
		case .Control:
			step := receive_control(s)
			result.work_used += step.work_used

			if step.error != nil {
				if step.scope == .Stream {
					if receive_unproductive_spend(s) {
						receive_terminal(s, flow_peer_error(.Enhance_Your_Calm, 0))
						continue
					}

					r._frame_error = step.error
					r._phase = .Reset
					continue
				}

				receive_terminal(s, step.error, step.scope)
				continue
			}

			if step.status == .Backpressure {
				result.status, result.reason = step.status, step.reason
				return result
			}

			if step.status == .Ready {
				handle, _ := stream_map_find(&s._streams, r._header.stream_id)
				receive_finish_frame(s)

				if info, valid := stream_map_get(&s._streams, handle);
				   valid && info.state == .Closed {
					lifecycle_stream_close_pending(s, handle)
				}
			}
		case .Terminal:
		}
	}

	if r._phase == .Header &&
	   r._header_at == 0 &&
	   result.consumed == len(src) &&
	   !control_credit_active(s) &&
	   !control_settings_active(s) &&
	   !r._reset.active &&
	   !lifecycle_disposal_pending(s) &&
	   !lifecycle_pending(s) {
		result.status = .Ready
	}

	return result
}

receive_fragment_set :: proc(
	r: ^Receive_State,
	fragment: []u8,
	end_headers: bool,
	phase: Receive_Phase,
) {
	r._fragment = fragment
	r._fragment_at = 0
	r._end_headers = end_headers
	r._phase = phase
}

receive_dispatch :: proc(s: ^Connection_State) -> Receive_Step {
	r := &s._inbound
	frame := Frame_View{ r._header, r._scratch[:int(r._header.length)] }

	if r._frame_error != nil {
		if receive_priority_size_on_closed(s) {
			return { work_used = 1, error = .Frame_Size_Error, scope = .Connection }
		}

		if !receive_frame_unproductive(r._header) && receive_unproductive_spend(s) {
			return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
		}

		r._phase = .Reset
		return { work_used = 1, status = .Yield }
	}

	if u8(r._header.kind) > u8(Frame_Type.Continuation) {
		receive_finish_frame(s)
		return { work_used = 1 }
	}

	if error, scope := frame_payload_validate(frame); error != nil {
		return { work_used = 1, error = error, scope = scope }
	}

	switch r._header.kind {
	case .Headers:
		payload, _, _ := headers_payload_decode(frame)
		input, step := receive_headers_input(s, payload.end_stream)

		if step.error != nil || step.status == .Backpressure {
			return step
		}

		if input.disposition == .Decode_And_Discard && receive_unproductive_spend(s) {
			lifecycle_defer_lifetime(s, &input.primary_lifetime)
			lifecycle_defer_lifetime(s, &input.related_lifetime)
			return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
		}

		r._header_input = input
		r._header_input_owned = true
		receive_fragment_set(r, payload.fragment, payload.end_headers, .Header_Begin)
	case .Continuation:
		payload, _, _ := continuation_payload_decode(frame)
		receive_fragment_set(r, payload.fragment, payload.end_headers, .Header_Fragment)
	case .Push_Promise:
		payload, _, _ := push_promise_payload_decode(frame)
		input, step := promise_receive_input(s, r._header.stream_id, payload.promised_stream_id)

		if step.error != nil || step.status == .Backpressure {
			return step
		}

		r._header_input = input
		r._header_input_owned = true
		receive_fragment_set(r, payload.fragment, payload.end_headers, .Header_Begin)
	case .Data:
		r._phase = .Data
	case .Settings:
		payload, _, _ := settings_payload_decode(frame)

		if payload.ack {
			if error, scope := control_local_ack_begin(s); error != nil {
				return { work_used = 1, error = error, scope = scope }
			}

			return { work_used = 1, status = .Yield }
		}

		if !lifecycle_resets_before_ack(s) {
			return { status = .Backpressure, reason = .Control }
		}

		if error, scope := control_settings_begin(s, payload); error != nil {
			if error == HTTP2_Error.Limit_Exceeded {
				return { status = .Backpressure, reason = .Control }
			}

			return { work_used = 1, error = error, scope = scope }
		}

		r._first_settings_seen = true
	case .Priority:
		receive_finish_frame(s)
	case .Ping, .Goaway, .Rst_Stream, .Window_Update:
		r._phase = .Control
	}

	return { work_used = 1, status = .Yield }
}

receive_headers_input :: proc(
	s: ^Connection_State,
	end_stream: bool,
) -> (Header_Block_Input, Receive_Step) {
	id := s._inbound._header.stream_id
	input := Header_Block_Input {
		kind           = .Headers,
		wire_stream_id = id,
		end_stream     = end_stream,
	}

	handle, found := stream_map_find(&s._streams, id)

	if !found {
		state, _ := stream_map_state(&s._streams, id)

		if state == .Closed {
			switch stream_map_record(&s._streams, id) {
			case .Skipped:
				return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
			case .Opened:
				return {}, { work_used = 1, error = .Stream_Closed, scope = .Connection }
			case .Refused, .Unknown:
			}

			input.disposition = .Decode_And_Discard
			return input, {}
		}

		if s._config.role != .Server {
			return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
		}

		stats, _ := stream_map_stats(&s._streams)

		if id & 1 == 0 || id <= stats.last_remote_id {
			return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
		}

		if !lifecycle_remote_open_allowed(s, id) {
			stream_map_observe_remote(&s._streams, id, true)
			input.disposition = .Decode_And_Discard
			return input, {}
		}

		directional, _ := stream_map_directional_stats(&s._streams)

		if maximum, present := s._local_settings._acknowledged.max_concurrent_streams.?;
		   present && u64(directional.remote_active) >= u64(maximum) {
			stream_map_observe_remote(&s._streams, id, true)
			input.disposition = .Decode_And_Discard
			input.refusal = Error_Code.Refused_Stream
			return input, {}
		}

		reclaimable := stats.occupied > stats.active + stats.reserved
		growable := stats.capacity < s._options.max_stream_capacity

		if !stream_map_slot_usable(&s._streams) &&
		   !s._metadata_refused &&
		   (growable || reclaimable) &&
		   directional.remote_active < stats.max_active {
			return {}, { status = .Backpressure, reason = .Metadata }
		}

		s._metadata_refused = false
		created, error, scope := stream_map_remote(&s._streams, id, false, false)

		if error != nil {
			if scope == .Connection {
				return {}, { work_used = 1, error = error, scope = scope }
			}

			input.disposition = .Decode_And_Discard
			input.refusal = Error_Code.Refused_Stream
			return input, {}
		}

		handle = created
		s._inbound._priority_left = min(
			PRIORITY_UPDATE_LIMIT,
			s._inbound._priority_left + PRIORITY_UPDATE_PER_STREAM,
		)
		window := s._local_settings._acknowledged.initial_window_size
		runtime := connection_runtime_open(s, handle, window)
		runtime._receive_message, _ = message_init(.Request, "", .Receive)
		lifetime, witness, admission := connection_lifetime_create(s, true)

		if admission != nil {
			if admission == budget.Scope_Error.Closed {
				return {}, { work_used = 1, error = admission, scope = .Connection }
			}

			input.stream = handle
			input.runtime = runtime
			input.disposition = .Decode_And_Discard
			input.refusal = Error_Code.Refused_Stream
			return input, {}
		}

		runtime._lifetime = lifetime
		runtime._lifecycle.retirement = witness
	}

	input.stream = handle
	input.runtime = receive_runtime(s, handle)
	retained, failure := stream_lifetime_retain(input.runtime._lifetime)

	if failure != nil {
		return {}, { work_used = 1, error = failure }
	}

	input.primary_lifetime = retained
	info, _ := stream_map_get(&s._streams, handle)

	if info.state == .Reserved_Remote && input.runtime._promise.decision != .Accepted {
		input.runtime._promise.decision = .Declined
		input.disposition = .Decode_And_Discard
		input.refusal = Error_Code.Cancel
		return input, {}
	}

	transition, error, scope := stream_transition(
		info.state,
		.Receive_Headers,
		end_stream,
		info.close_reason,
		info.grace,
	)

	if error != nil {
		if scope == .Stream {
			input.disposition = .Decode_And_Discard
			input.refusal = error.(Error_Code) or_else .Stream_Closed
			return input, {}
		}

		lifecycle_defer_lifetime(s, &input.primary_lifetime)
		return {}, { work_used = 1, error = error, scope = scope }
	}

	input.disposition = transition.disposition

	return input, {}
}

receive_data_step :: proc(s: ^Connection_State, work: u32) -> Receive_Step {
	r := &s._inbound

	if !r._frame_connection_charged {
		next, error, scope := flow_receive_consume(r._receive_window, r._header.length, 0)

		if error != nil {
			return { work_used = 1, error = error, scope = scope }
		}

		r._receive_window = next
		r._frame_connection_charged = true
		if control_connection_due(s, r._receive_held) {
			r._held_sweep = true
		}

		return { work_used = 1, status = .Yield }
	}

	if !r._data_prepared {
		handle, found := stream_map_find(&s._streams, r._header.stream_id)

		if !found {
			state, _ := stream_map_state(&s._streams, r._header.stream_id)

			if state == .Closed {
				switch stream_map_record(&s._streams, r._header.stream_id) {
				case .Skipped:
					return { work_used = 1, error = .Protocol_Error, scope = .Connection }
				case .Opened:
					return { work_used = 1, error = .Stream_Closed, scope = .Connection }
				case .Refused, .Unknown:
				}

				if receive_unproductive_spend(s) {
					return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
				}

				if error, scope := control_discard_credit(s, r._header.length); error != nil {
					return { work_used = 1, error = error, scope = scope }
				}

				receive_finish_frame(s)
				return { work_used = 1 }
			}

			return { work_used = 1, error = .Protocol_Error, scope = .Connection }
		}

		info, _ := stream_map_get(&s._streams, handle)
		transition, error, scope := stream_transition(
			info.state,
			.Receive_Data,
			r._header.flags & FLAG_END_STREAM != 0,
			info.close_reason,
			info.grace,
		)

		if error != nil {
			return { work_used = 1, error = error, scope = scope }
		}

		if transition.disposition == .Ignore {
			if receive_unproductive_spend(s) {
				return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
			}

			if error, scope = control_discard_credit(s, r._header.length); error != nil {
				return { work_used = 1, error = error, scope = scope }
			}

			receive_finish_frame(s)
			return { work_used = 1 }
		}

		runtime := receive_runtime(s, handle)

		if runtime == nil {
			return { work_used = 1, error = .Internal_Error, scope = .Connection }
		}

		next, flow_error, flow_error_scope := flow_receive_consume(
			runtime._receive_window,
			r._header.length,
			r._header.stream_id,
		)

		if flow_error != nil {
			return { work_used = 1, error = flow_error, scope = flow_error_scope }
		}

		runtime._receive_window = next
		r._frame_stream_charged = true
		if runtime._receive_held > 0 && control_stream_due(s, runtime) {
			r._held_sweep = true
		}

		payload, _, _ := data_payload_decode({ r._header, r._scratch[:int(r._header.length)] })
		message := runtime._receive_message

		if error = message_data(&message, u64(len(payload.data)), payload.end_stream);
		   error != nil {
			return { work_used = 1, error = error, scope = violation_scope(error, .Stream) }
		}

		runtime._receive_message = message
		_, state_error, state_error_scope := stream_map_step(
			&s._streams,
			handle,
			.Receive_Data,
			payload.end_stream,
		)

		if state_error != nil {
			return { work_used = 1, error = state_error, scope = state_error_scope }
		}

		r._selected_handle = handle
		r._selected_runtime = runtime
		r._body_data = payload.data
		r._body_end = payload.end_stream
		r._body_flow = payload.flow_bytes
		r._data_prepared = true
		return { work_used = 1, status = .Yield }
	}

	if !r._data_committed {
		info, found := stream_map_get(&s._streams, r._selected_handle)

		if found && info.state == .Closed && info.close_reason != .End_Stream {
			if error, scope := control_discard_credit(s, r._header.length); error != nil {
				return { work_used = 1, error = error, scope = scope }
			}

			handle := r._selected_handle
			receive_finish_frame(s)
			lifecycle_stream_close_pending(s, handle)
			return { work_used = 1, status = .Yield }
		}
	}

	if len(r._body_data) == 0 {
		if !r._data_committed {
			if error, scope := control_padding_credit(
				s,
				r._selected_handle,
				r._header.stream_id,
				r._body_flow,
			);
			   error != nil {
				if error == HTTP2_Error.Limit_Exceeded {
					return { status = .Backpressure, reason = .Control }
				}

				return { work_used = 1, error = error, scope = scope }
			}

			r._data_committed = true

			if r._header.length > 0 &&
			   r._header.flags & FLAG_END_STREAM == 0 &&
			   receive_unproductive_spend(s) {
				return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
			}
		}

		return receive_data_end(s)
	}

	if r._data_committed {
		return receive_data_end(s)
	}

	if s._sink._pending != nil {
		return { status = .Backpressure, reason = .Events }
	}

	runtime := r._selected_runtime
	buffer := &runtime._receive_buffer

	if error := receive_buffer_reserve(s, buffer, len(r._body_data)); error != nil {
		return { work_used = 1, error = error }
	}

	receive_buffer_append(buffer, r._body_data)
	if padding := i64(r._body_flow) - i64(len(r._body_data)); padding > 0 {
		runtime._receive_held += padding
		r._receive_held += padding
		r._held_sweep = true
	}

	error := sink_publish(
		s,
		Data_Event{
			stream = r._selected_handle,
			wire_stream_id = r._header.stream_id,
			octets = u32(len(r._body_data)),
			end_stream = r._body_end,
		},
	)
	if error != nil {
		return { work_used = 1, error = .Internal_Error, scope = .Connection }
	}

	r._data_committed = true
	return { work_used = u32(min(max(1, len(r._body_data)), int(work))), status = .Yield }
}

connection_refuse_data :: proc(c: ^Connection, code: Error_Code) -> bool {
	if !connection_valid(c) || c._busy {
		return false
	}

	r := &c._state._inbound

	if r._phase != .Data || !r._data_prepared || r._data_committed {
		return false
	}

	r._frame_error = code
	r._phase = .Reset
	return true
}

connection_receive_stream :: proc(c: ^Connection) -> (Stream_Handle, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	r := &c._state._inbound

	return r._selected_handle, r._phase == .Data && r._data_prepared && !r._data_committed
}

receive_data_end :: proc(s: ^Connection_State) -> Receive_Step {
	r := &s._inbound
	info, valid := stream_map_get(&s._streams, r._selected_handle)
	reset := valid && info.state == .Closed && info.close_reason != .End_Stream

	if r._body_end && !reset {
		if error := sink_publish(
			s,
			Stream_End_Event{ stream = r._selected_handle, wire_stream_id = r._header.stream_id },
		); error != nil {
			return { status = .Backpressure, reason = .Events }
		}
	}

	handle := r._selected_handle
	receive_finish_frame(s)

	if valid && info.state == .Closed {
		lifecycle_stream_close_pending(s, handle)
	}

	return { work_used = 1 }
}

receive_control :: proc(s: ^Connection_State) -> Receive_Step {
	r := &s._inbound
	frame := Frame_View{ r._header, r._scratch[:int(r._header.length)] }
	#partial switch r._header.kind {
	case .Ping:
		payload, _, _ := ping_payload_decode(frame)

		if payload.ack {
			return control_ping_ack(s, payload.opaque)
		} else {
			if !lifecycle_resets_before_ack(s) {
				return { status = .Backpressure, reason = .Control }
			}

			header := r._header
			header.flags = FLAG_ACK

			if error := control_enqueue_state(s, header, frame.payload); error != nil {
				if error == HTTP2_Error.Limit_Exceeded {
					return { status = .Backpressure, reason = .Control }
				}

				return { work_used = 1, error = error }
			}
		}
	case .Goaway:
		payload, _, _ := goaway_payload_decode(frame)
		cutoff := min(r._peer_goaway_cutoff, payload.last_stream_id)
		r._peer_goaway_debug_len = copy(r._peer_goaway_debug[:], payload.debug)
		debug := r._peer_goaway_debug[:r._peer_goaway_debug_len]

		if error := sink_publish(s, Goaway_Event{ cutoff, payload.code, debug });
		   error != nil {
			return { status = .Backpressure, reason = .Events }
		}

		if error := lifecycle_peer_goaway(s, cutoff, payload.code); error != nil {
			return { work_used = 1, error = error }
		}

		r._peer_goaway_seen = true
		r._peer_goaway_cutoff = cutoff
	case .Rst_Stream:
		handle, found := stream_map_find(&s._streams, r._header.stream_id)

		if !found {
			return receive_unknown_stream(s, r._header.stream_id)
		}

		payload, _, _ := rst_stream_payload_decode(frame)

		return lifecycle_receive_reset(s, handle, payload.code)
	case .Window_Update:
		payload, error, scope := window_update_payload_decode(frame)

		if error != nil {
			return { work_used = 1, error = error, scope = scope }
		}

		if r._header.stream_id == 0 {
			if receive_window_update_spend(s) {
				return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
			}

			next, update_error, update_error_scope := flow_window_update(
				r._send_window,
				payload.increment,
				0,
			)

			if update_error != nil {
				return { work_used = 1, error = update_error, scope = update_error_scope }
			}

			r._send_window = next
		} else {
			handle, found := stream_map_find(&s._streams, r._header.stream_id)

			if !found {
				step := receive_unknown_stream(s, r._header.stream_id)

				if step.error == nil && receive_unproductive_spend(s) {
					return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
				}

				return step
			}

			disposition, step_error, step_error_scope := stream_map_step(
				&s._streams,
				handle,
				.Receive_Window_Update,
			)

			if step_error != nil {
				return { work_used = 1, error = step_error, scope = step_error_scope }
			}

			if disposition == .Ignore {
				if receive_unproductive_spend(s) {
					return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
				}

				return { work_used = 1 }
			}

			if receive_window_update_spend(s) {
				return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
			}

			runtime := receive_runtime(s, handle)
			next, window_error, window_error_scope := flow_window_update(
				runtime._send_window,
				payload.increment,
				r._header.stream_id,
			)

			if window_error != nil {
				return { work_used = 1, error = window_error, scope = window_error_scope }
			}

			before := runtime._send_window
			runtime._send_window = next
			send_window_credited(s, handle, before, next)
		}
	case:
		return { work_used = 1, error = .Internal_Error, scope = .Connection }
	}

	return { work_used = 1 }
}

receive_unknown_stream :: proc(s: ^Connection_State, id: u32) -> Receive_Step {
	state, _ := stream_map_state(&s._streams, id)

	if state == .Closed {
		return { work_used = 1 }
	}

	return { work_used = 1, error = .Protocol_Error, scope = .Connection }
}

receive_priority_size_on_closed :: proc(s: ^Connection_State) -> bool {
	r := &s._inbound
	own, violation := r._frame_error.(Error_Code)

	if r._header.kind != .Priority || !violation || own != .Frame_Size_Error {
		return false
	}

	state, valid := stream_map_state(&s._streams, r._header.stream_id)

	return valid && state == .Closed
}

receive_stream_failure :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	wire_id: u32,
	code: Error_Code,
) -> Receive_Step {
	if handle != (Stream_Handle{}) {
		return lifecycle_stream_failure(s, handle, wire_id, code)
	}

	r := &s._inbound
	reset := &r._reset

	if !reset.active {
		reset^ = {
			active  = true,
			wire_id = wire_id,
			code    = code,
		}
	}

	if reset.wire_id != wire_id || reset.code != code {
		return { status = .Backpressure, reason = .Control }
	}

	if !reset.queued {
		payload: [4]u8
		frame_put_u32(payload[:], 0, u32(code))
		if error := control_enqueue_state(
			s,
			{ length = 4, kind = .Rst_Stream, stream_id = wire_id },
			payload[:],
		);
		   error != nil {
			if error == HTTP2_Error.Limit_Exceeded {
				return { status = .Backpressure, reason = .Control }
			}

			return { work_used = 1, error = error }
		}

		reset.queued = true
		return { work_used = 1, status = .Yield }
	}

	reset^ = {}
	return { work_used = 1, status = .Ready }
}

receive_runtime :: proc(s: ^Connection_State, handle: Stream_Handle) -> ^Stream_Runtime {
	slot := stream_map_slot(&s._streams, handle)

	if slot == nil || slot.runtime._handle != handle {
		return nil
	}

	return &slot.runtime
}

receive_header_input_drop :: proc(s: ^Connection_State) {
	r := &s._inbound

	if !r._header_input_owned {
		return
	}

	input := r._header_input
	r._header_input = {}
	r._header_input_owned = false
	lifecycle_defer_lifetime(s, &input.primary_lifetime)
	lifecycle_defer_lifetime(s, &input.related_lifetime)
}

receive_finish_frame :: proc(s: ^Connection_State) {
	r := &s._inbound

	if !(r._block._active && !r._block._ready) {
		r._frames_received += 1
	}

	receive_header_input_drop(s)
	r._credit_defer_input = false
	r._phase = .Header
	r._header_at = 0
	r._payload_at = 0
	r._header = {}
	r._frame_error = {}
	r._frame_reset_accepted = false
	r._frame_connection_charged = false
	r._frame_stream_charged = false
	r._data_prepared = false
	r._data_committed = false
	r._selected_handle = {}
	r._selected_runtime = nil
	r._body_data = nil
	r._body_flow = 0
	r._body_end = false
	r._fragment = nil
	r._fragment_at = 0
	r._end_headers = false
	r._header_input = {}
	inbound_scratch_give(s)
}

FRAME_PRIORITY_UPDATE :: u8(0x10)
PRIORITY_UPDATE_INITIAL :: 64
PRIORITY_UPDATE_PER_STREAM :: 4
PRIORITY_UPDATE_LIMIT :: 1024

receive_frame_unproductive :: proc(header: Frame_Header) -> bool {
	#partial switch header.kind {
	case .Ping, .Settings:
		return header.flags & FLAG_ACK == 0
	case .Priority, .Rst_Stream:
		return true
	case .Data:
		return header.length == 0 && header.flags & FLAG_END_STREAM == 0
	}

	return u8(header.kind) > u8(Frame_Type.Continuation)
}

WINDOW_UPDATE_FREE :: 5
WINDOW_UPDATE_PER_STREAM :: 2
WINDOW_UPDATE_PER_DATA_FRAME :: 20

receive_window_update_free :: proc(s: ^Connection_State) -> u64 {
	return WINDOW_UPDATE_FREE +
		WINDOW_UPDATE_PER_STREAM * s._streams._opened +
		WINDOW_UPDATE_PER_DATA_FRAME * s._send.data_frames
}

receive_window_update_spend :: proc(s: ^Connection_State) -> bool {
	s._inbound._window_updates += 1

	if s._inbound._window_updates <= receive_window_update_free(s) {
		return false
	}

	return receive_unproductive_spend(s)
}

receive_unproductive_spend :: proc(s: ^Connection_State) -> bool {
	if s._config.limits.unproductive_frames == 0 {
		return false
	}

	receive_unproductive_settle(s)

	if s._inbound._unproductive_left == 0 {
		return true
	}

	s._inbound._unproductive_left -= 1

	return false
}

receive_unproductive_settle :: proc(s: ^Connection_State) {
	completed := s._streams._completed

	if completed == s._inbound._completed_seen {
		return
	}

	earned := (completed - s._inbound._completed_seen) * u64(s._config.limits.unproductive_refund)
	s._inbound._completed_seen = completed
	room := u64(s._config.limits.unproductive_frames - s._inbound._unproductive_left)
	s._inbound._unproductive_left += int(min(earned, room))
}

receive_connection_error :: proc(code: Error_Code) -> (Error, Error_Scope) {
	return code, .Connection
}

receive_resource_error :: proc(error: Error) -> bool {
	#partial switch _ in error {
	case mem.Allocator_Error, budget.Scope_Error:
		return true
	}

	return false
}

receive_terminal :: proc(s: ^Connection_State, error: Error, scope: Error_Scope) {
	r := &s._inbound

	if r._terminal == nil {
		r._terminal = error if error != nil else HTTP2_Error.Closed
		r._terminal_scope = .Connection
		r._terminal_code = .Internal_Error

		if scope == .Connection {
			r._terminal_code = error.(Error_Code) or_else .No_Error
		} else if _, violation := error.(Error_Code); violation {
			r._terminal = Error_Code.Internal_Error
		}

		r._goaway_pending = true
		r._terminal_event_pending = true
	}

	continuation_abort(s)
	receive_header_input_drop(s)
	control_settings_cancel(s)
	r._phase = .Terminal
}

receive_terminal_step :: proc(s: ^Connection_State) -> Receive_Step {
	r := &s._inbound

	if r._goaway_pending {
		payload: [8]u8
		frame_put_u32(payload[:], 0, r._last_processed_remote)
		frame_put_u32(payload[:], 4, u32(r._terminal_code))

		if error := control_enqueue_state(s, { length = 8, kind = .Goaway }, payload[:]);
		   error != nil {
			return { status = .Backpressure, reason = .Control }
		}

		r._goaway_pending = false
		return { work_used = 1, status = .Yield }
	}

	if r._terminal_event_pending {
		if error := sink_publish(s, Terminal_Event{ r._terminal, r._terminal_code });
		   error != nil {
			return { status = .Backpressure, reason = .Events }
		}

		r._terminal_event_pending = false
		return { work_used = 1, status = .Yield }
	}

	return { status = .Ready }
}

Output_Token :: struct {
	owner_id, generation: u64,
	slot:                 u32,
}

Output_View :: struct {
	token: Output_Token,
	bytes: []u8,
}

Output_Entry :: struct {
	wire:                  []u8,
	tail:                  []u8,
	rest:                  Data_Rest,
	header:                Frame_Header,
	payload:               []u8,
	backing:               Owned_Buffer,
	_lifetime:             ^Stream_Lifetime,
	related_lifetime:      ^Stream_Lifetime,
	offset:                int,
	group:                 u64,
	stream:                Stream_Handle,
	related_stream:        Stream_Handle,
	compression_committed: bool,
	control:               bool,
}

Output_Segment :: struct {
	previous, next: ^Output_Segment,
	entries:        [OUTPUT_SEGMENT_FRAMES]Output_Entry,
}

OUTPUT_SEGMENT_FRAMES :: 2

Output_State :: struct {
	_home, _spare:                    ^Output_Segment,
	_oldest, _newest:                 ^Output_Segment,
	_allocator:                       mem.Allocator,
	_head, _count, _places:           int,
	_slot_bytes:                      int,
	_reserved:                        int,
	_limit:                           int,
	_queued:                          u64,
	_control:                         int,
	_generation, _group:              u64,
	_borrowed, _generation_exhausted: bool,
	_token:                           Output_Token,
	_lent:                            int,
	_submission:                      Control_Submission_State,
}

control_init :: proc(
	output: ^Output_State,
	capacity,
	slot_bytes: int,
	allocator: mem.Allocator,
) -> Error {
	if output == nil { return HTTP2_Error.Invalid_Config }
	if capacity < 1 { return HTTP2_Error.Invalid_Config }
	if capacity > MAX_LOCAL_ITEMS { return HTTP2_Error.Invalid_Config }
	if slot_bytes < 69 { return HTTP2_Error.Invalid_Config }
	if slot_bytes > MAX_LOCAL_BYTES { return HTTP2_Error.Invalid_Config }

	output^ = { _slot_bytes = slot_bytes, _limit = capacity, _allocator = allocator }
	error := output_segment_add(output)
	output._home = output._newest

	return error
}

output_segment_words :: proc(output: ^Output_State) -> int {
	#assert(size_of(Output_Segment) % size_of(uintptr) == 0)
	#assert(align_of(Output_Segment) <= align_of(uintptr))
	bytes := size_of(Output_Segment) + OUTPUT_SEGMENT_FRAMES * output._slot_bytes

	return (bytes + size_of(uintptr) - 1) / size_of(uintptr)
}

output_segment_add :: proc(output: ^Output_State) -> Error {
	segment := output._spare
	output._spare = nil

	if segment == nil {
		grant, allocation := stream_metadata_allocate(
			uintptr,
			output_segment_words(output),
			output._allocator,
		)

		if allocation != nil {
			return allocation
		}

		segment = cast(^Output_Segment)raw_data(grant)
	}

	segment.previous, segment.next = output._newest, nil

	if output._newest == nil {
		output._oldest = segment
	} else {
		output._newest.next = segment
	}

	output._newest = segment
	output._places += OUTPUT_SEGMENT_FRAMES

	return {}
}

output_segment_leave :: proc(output: ^Output_State) {
	drained := output._oldest
	output._oldest = drained.next
	output._places -= OUTPUT_SEGMENT_FRAMES
	output._head = 0

	if output._oldest == nil {
		output._newest = nil
	} else {
		output._oldest.previous = nil
	}

	if drained == output._home {
		output._spare = drained
	} else {
		output_segment_free(output, drained)
	}
}

output_segment_free :: proc(output: ^Output_State, segment: ^Output_Segment) {
	delete(([^]uintptr)(segment)[:output_segment_words(output)], output._allocator)
}

output_make_room :: proc(output: ^Output_State) -> bool {
	if output._count == output._limit {
		return false
	}

	assert(output._head + output._count <= output._places)

	if output._head + output._count < output._places {
		return true
	}

	return output_segment_add(output) == nil
}

output_place :: proc(output: ^Output_State) -> (entry: ^Output_Entry, slot: []u8) {
	place := output._head + output._count
	assert(place >= output._places - OUTPUT_SEGMENT_FRAMES && place < output._places)
	at := place % OUTPUT_SEGMENT_FRAMES
	storage := ([^]u8)(output._newest)[size_of(Output_Segment):]

	return &output._newest.entries[at], storage[at * output._slot_bytes:][:output._slot_bytes]
}

output_front :: proc(output: ^Output_State) -> ^Output_Entry {
	assert(output._count > 0)
	return &output._oldest.entries[output._head]
}

output_drop :: proc(output: ^Output_State) {
	assert(!output._borrowed)
	front := output_front(output)

	if front.control {
		output._control -= 1
	}

	front^ = {}
	output._head += 1
	output._count -= 1

	if output._head == OUTPUT_SEGMENT_FRAMES && output._oldest.next != nil {
		output_segment_leave(output)
	}

	if output._count == 0 && output._reserved == 0 {
		output_rewind(output)
	}
}

output_rewind :: proc(output: ^Output_State) {
	assert(output._count == 0 && output._oldest == output._newest)
	output._head = 0

	if output._oldest == output._home {
		return
	}

	output_segment_leave(output)
	error := output_segment_add(output)
	assert(error == nil && output._oldest == output._home, "the queue's own segment was free")
}

Output_Walk :: struct {
	segment:  ^Output_Segment,
	at, left: int,
}

output_walk :: proc(output: ^Output_State) -> Output_Walk {
	return { output._oldest, output._head, output._count }
}

output_walk_back :: proc(output: ^Output_State) -> Output_Walk {
	last := output._head + output._count - 1
	segment := output._newest

	if last < output._places - OUTPUT_SEGMENT_FRAMES {
		segment = segment.previous
	}

	return { segment, last %% OUTPUT_SEGMENT_FRAMES, output._count }
}

output_walk_next :: proc(walk: ^Output_Walk) -> (entry: ^Output_Entry, more: bool) {
	if walk.left == 0 {
		return nil, false
	}

	entry = &walk.segment.entries[walk.at]
	walk.left -= 1
	walk.at += 1

	if walk.at == OUTPUT_SEGMENT_FRAMES {
		walk.segment, walk.at = walk.segment.next, 0
	}

	return entry, true
}

output_walk_previous :: proc(walk: ^Output_Walk) -> (entry: ^Output_Entry, more: bool) {
	if walk.left == 0 {
		return nil, false
	}

	entry = &walk.segment.entries[walk.at]
	walk.left -= 1
	walk.at -= 1

	if walk.at < 0 {
		walk.segment, walk.at = walk.segment.previous, OUTPUT_SEGMENT_FRAMES - 1
	}

	return entry, true
}

output_alias :: proc(output: ^Output_State, data: []u8) -> bool {
	size := output_segment_words(output) * size_of(uintptr)

	for segment := output._oldest; segment != nil; segment = segment.next {
		if bytes.alias(data, mem.byte_slice(segment, size)) {
			return true
		}
	}

	return false
}

control_initial :: proc(s: ^Connection_State) -> Error {
	if error := submission_init(s); error != nil {
		return error
	}

	entries := [7]Setting {
		{ .Header_Table_Size, u32(s._config.limits.hpack_table_bytes) },
		{ .Enable_Push, 1 if s._options.enable_push else 0 },
		{ .Max_Concurrent_Streams, u32(s._config.limits.streams) },
		{ .Initial_Window_Size, u32(stream_receive_window_effective(s._config.limits)) },
		{ .Max_Frame_Size, u32(s._config.limits.frame_payload_bytes) },
		{ .Max_Header_List_Size, u32(s._config.limits.header_list_bytes) },
		{},
	}

	count := 6

	if s._options.enable_connect_protocol {
		entries[count] = { .Enable_Connect_Protocol, 1 }
		count += 1
	}

	output := &s._output
	first, wire := output_place(output)
	at := 0

	if s._config.role == .Client {
		copy(wire, transmute([]u8)string(CLIENT_PREFACE))
		at = len(CLIENT_PREFACE)
	}

	n, error := settings_frame_encode(wire[at:], entries[:count])

	if error != nil {
		return error
	}

	if _, error = settings_pending_propose(&s._local_settings, entries[:count], count);
	   error != nil {
		return error
	}

	output._group = 1
	first^ = {
		wire = wire[:at + n],
		header = { kind = .Settings, length = u32(count * 6) },
		payload = wire[at + FRAME_HEADER_SIZE:at + n],
		group = 1,
		control = true,
	}

	output._count = 1
	output._control = 1
	output._queued += 1
	output._submission.settings_marks[0] = { 1, 1 }
	control_issue_commit(s, 1, 1)

	return {}
}

connection_output_front :: proc(c: ^Connection) -> (Output_View, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	output := &c._state._output

	if output._count == 0 {
		return {}, false
	}

	if !output._borrowed {
		if output._generation == max(u64) {
			output._generation_exhausted = true
			return {}, false
		}

		output._generation += 1
		output._borrowed = true
		output._token = { c._state._streams._owner_id, output._generation, u32(output._head) }
	}

	entry := output_front(output)
	view := output_entry_part(entry, entry.offset)
	output._lent = min(output._lent, len(view)) if output._lent > 0 else len(view)

	return { output._token, view }, true
}

Output_Status :: struct {
	count:    int,
	queued:   u64,
	borrowed: bool,
	limit:    int,
	control:  int,
}

connection_frame_refused :: proc(c: ^Connection) -> bool {
	if !connection_valid(c) || c._busy {
		return false
	}

	s := c._state

	return(
		s._inbound._terminal == nil &&
		(output_control_pending(s) || !output_make_room(&s._output)) \
	)
}

connection_output_status :: proc(c: ^Connection) -> (Output_Status, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	output := &c._state._output

	return { output._count, output._queued, output._borrowed, output._limit, output._control }, true
}

connection_settings_pending :: proc(c: ^Connection) -> (int, bool) {
	if !connection_valid(c) || c._busy {
		return 0, false
	}

	pending, ok := settings_pending_stats(&c._state._local_settings)

	return pending.count, ok
}

OUTPUT_GATHER_PARTS :: 128

connection_output_gather :: proc(c: ^Connection, parts: [][]u8) -> (Output_Token, int) {
	if !connection_valid(c) || c._busy || len(parts) == 0 {
		return {}, 0
	}

	output := &c._state._output

	if output._count == 0 {
		return {}, 0
	}

	limit := min(len(parts), OUTPUT_GATHER_PARTS)

	if output._borrowed {
		count, lent := output_gather_fill(output, parts[:limit], output._lent)
		output._lent = lent
		return output._token, count
	}

	if output._generation == max(u64) {
		output._generation_exhausted = true
		return {}, 0
	}

	output._generation += 1
	output._borrowed = true
	output._token = { c._state._streams._owner_id, output._generation, u32(output._head) }
	count, lent := output_gather_fill(output, parts[:limit], max(int))
	output._lent = lent

	return output._token, count
}

output_gather_fill :: proc(
	output: ^Output_State,
	parts: [][]u8,
	limit: int,
) -> (count, total: int) {
	walk := output_walk(output)

	for entry in output_walk_next(&walk) {
		size := output_entry_size(entry)

		for offset := entry.offset; offset < size; {
			if count == len(parts) || total == limit {
				return
			}

			part := output_entry_part(entry, offset)
			n := min(len(part), limit - total)
			parts[count] = part[:n]
			count += 1
			total += n
			offset += len(part)
		}
	}

	return
}

output_entry_size :: proc(entry: ^Output_Entry) -> int {
	return len(entry.wire) + len(entry.tail) + entry.rest.octets
}

output_entry_part :: proc(entry: ^Output_Entry, offset: int) -> []u8 {
	if offset < len(entry.wire) {
		return entry.wire[offset:]
	}

	size := output_entry_size(entry)
	part, _ := data_range(entry.tail, entry.rest, offset - len(entry.wire), size - offset)

	return part
}

output_hold_body :: proc(
	output: ^Output_State,
	stream: Stream_Handle,
	body: ^Owned_Buffer,
	framed: int,
) -> bool {
	if framed == 0 {
		return false
	}

	walk := output_walk_back(output)

	for entry in output_walk_previous(&walk) {
		if entry.header.kind != .Data || entry.stream != stream || len(entry.tail) == 0 {
			continue
		}

		if owned.valid(&entry.backing.chunk) {
			return false
		}

		entry.backing = body^
		body^ = {}
		return true
	}

	return false
}

Output_Disposal :: struct {
	backing:           Owned_Buffer,
	lifetime, related: ^Stream_Lifetime,
}

connection_output_advance :: proc(c: ^Connection, token: Output_Token, n: int) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	output := &c._state._output

	if !output._borrowed || token != output._token {
		return .Invalid_State
	}

	if n < 0 || n > output._lent {
		return .Invalid_Input
	}

	c._state._send.wake = true
	output._borrowed = false
	output._token = {}
	output._lent = 0
	done: [OUTPUT_GATHER_PARTS]Output_Disposal = ---
	completed := 0

	for left := n; left > 0; {
		front := output_front(output)
		rest := output_entry_size(front) - front.offset

		if left < rest {
			front.offset += left
			break
		}

		left -= rest
		output_entry_note(c._state, front, -1)
		done[completed] = { front.backing, front._lifetime, front.related_lifetime }
		completed += 1
		output_drop(output)
	}

	for &disposal in done[:completed] {
		owned_buffer_destroy(&disposal.backing)
		stream_lifetime_release(&disposal.lifetime)
		stream_lifetime_release(&disposal.related)
	}

	return {}
}

control_enqueue_state :: proc(s: ^Connection_State, header: Frame_Header, payload: []u8) -> Error {
	output := &s._output

	if int(header.length) != len(payload) { return .Invalid_Input }
	if header.kind == .Data { return .Invalid_Input }
	if header.kind == .Headers { return .Invalid_Input }
	if header.kind == .Continuation { return .Invalid_Input }
	if header.kind == .Push_Promise { return .Invalid_Input }

	if header.length > s._peer.max_frame_size {
		return HTTP2_Error.Limit_Exceeded
	}

	if error, _ := frame_payload_validate({ header, payload }); error != nil {
		return error
	}

	if output._reserved > 0 { return HTTP2_Error.Limit_Exceeded }
	if !output_make_room(output) { return HTTP2_Error.Limit_Exceeded }
	if len(payload) > output._slot_bytes - FRAME_HEADER_SIZE { return HTTP2_Error.Limit_Exceeded }
	if output._group == max(u64) { return HTTP2_Error.Limit_Exceeded }

	entry, wire := output_place(output)

	if output_alias(output, payload) { return .Overlapping_Buffers }

	if _, error := frame_header_encode(wire, header); error != nil {
		return error
	}

	copy(wire[FRAME_HEADER_SIZE:], payload)
	output._group += 1
	entry^ = {
		wire    = wire[:FRAME_HEADER_SIZE + len(payload)],
		header  = header,
		payload = wire[FRAME_HEADER_SIZE:FRAME_HEADER_SIZE + len(payload)],
		group   = output._group,
		control = true,
	}

	output._count += 1
	output._control += 1
	output._queued += 1

	return {}
}

control_destroy :: proc(output: ^Output_State) {
	gone := output^
	output^ = {}

	for segment := gone._oldest; segment != nil; {
		for &entry in segment.entries {
			owned_buffer_destroy(&entry.backing)
			stream_lifetime_release(&entry._lifetime)
			stream_lifetime_release(&entry.related_lifetime)
		}

		next := segment.next
		output_segment_free(&gone, segment)
		segment = next
	}

	if gone._spare != nil {
		output_segment_free(&gone, gone._spare)
	}

	submission_destroy(&gone._submission, gone._allocator)
}

Settings_Phase :: enum {
	Idle,
	Entries,
	Window_Preflight,
	Window_Apply,
	Commit,
	Notify,
}

Settings_Mode :: enum {
	Peer,
	Local_ACK,
	Ping_ACK,
}

Settings_Transaction :: struct {
	phase:                                           Settings_Phase,
	mode:                                            Settings_Mode,
	payload:                                         Settings_Payload,
	original:                                        Peer_Settings,
	preview:                                         Settings_Preview,
	sender:                                          Role,
	entry_at, runtime_at, settings_index, notify_at: int,
	reserved:                                        ^Output_Entry,
	startup:                                         bool,
}

control_settings_active :: proc(s: ^Connection_State) -> bool {
	return s._inbound._settings.phase != .Idle
}

control_settings_begin :: proc(
	s: ^Connection_State,
	payload: Settings_Payload,
) -> (Error, Error_Scope) {
	if control_settings_active(s) || payload.ack || len(payload.wire) % 6 != 0 {
		return .Invalid_State, .Local
	}

	output := &s._output

	if output._reserved != 0 || !output_make_room(output) {
		return HTTP2_Error.Limit_Exceeded, .Local
	}

	if output._group == max(u64) {
		return control_internal_error()
	}

	sender := Role.Server if s._config.role == .Client else Role.Client
	reserved, _ := output_place(output)
	output._reserved = 1
	s._inbound._settings = {
		phase = .Entries,
		payload = payload,
		original = s._peer,
		preview = { next = s._peer, min_header_table_size = s._peer.header_table_size },
		sender = sender,
		reserved = reserved,
		startup = !s._inbound._ready,
	}

	return {}, .Local
}

control_settings_cancel :: proc(s: ^Connection_State) {
	if control_settings_active(s) {
		s._output._reserved = 0
		s._inbound._settings = {}
	}
}

control_settings_step :: proc(s: ^Connection_State, work: u32) -> Receive_Step {
	if s._inbound._settings.mode == .Ping_ACK {
		return control_ping_step(s, work)
	}

	result := Receive_Step {
		status = .Ready,
	}

	tx := &s._inbound._settings

	for tx.phase != .Idle {
		if result.work_used == work {
			result.status = .Yield
			return result
		}

		result.work_used += 1

		switch tx.phase {
		case .Idle:
		case .Entries:
			if tx.entry_at == len(tx.payload.wire) / 6 {
				tx.phase = .Window_Preflight
				continue
			}

			entry, valid := settings_at(tx.payload, tx.entry_at)

			if !valid {
				result.error, result.scope = control_internal_error()
				return result
			}

			one := [1]Setting{ entry }
			next, error := settings_preview(tx.preview.next, tx.sender, one[:], 1)

			if error != nil {
				result.error, result.scope = error, violation_scope(error, .Connection)
				return result
			}

			tx.preview.next = next.next

			if entry.id == .Header_Table_Size {
				tx.preview.min_header_table_size = min(
					tx.preview.min_header_table_size,
					entry.value,
				)
				tx.preview.header_table_size_changed = true
			}

			delta := i64(tx.preview.next.initial_window_size) - i64(tx.original.initial_window_size)
			tx.preview.initial_window_delta = delta
			tx.preview.min_initial_window_delta = min(tx.preview.min_initial_window_delta, delta)
			tx.preview.max_initial_window_delta = max(tx.preview.max_initial_window_delta, delta)
			tx.entry_at += 1
		case .Window_Preflight, .Window_Apply:
			if tx.runtime_at == s._streams._occupied {
				tx.runtime_at = 0
				tx.phase = .Window_Apply if tx.phase == .Window_Preflight else .Commit
				continue
			}

			index := s._streams._index[tx.runtime_at]
			tx.runtime_at += 1
			runtime := connection_runtime(s, index)

			if runtime._handle == (Stream_Handle{}) {
				continue
			}

			info, valid := stream_map_get(&s._streams, runtime._handle)

			if !valid {
				continue
			}

			if tx.mode == .Local_ACK {
				if info.state != .Open &&
				   info.state != .Half_Closed_Local &&
				   info.state != .Reserved_Remote {
					continue
				}

			} else if info.state != .Open &&
			          info.state != .Half_Closed_Remote &&
			          info.state != .Reserved_Local {
				continue
			}

			window := runtime._send_window if tx.mode == .Peer else runtime._receive_window

			if tx.phase == .Window_Preflight {
				if !flow_window_valid(window, 1) ||
				   window + tx.preview.min_initial_window_delta < -MAX_WINDOW_SIZE {
					result.error, result.scope = control_internal_error()
					return result
				}

				if window + tx.preview.max_initial_window_delta > MAX_WINDOW_SIZE {
					if tx.mode == .Local_ACK {
						result.error, result.scope = control_internal_error()
					} else {
						result.error, result.scope = flow_peer_error(.Flow_Control_Error, 0)
					}

					return result
				}

				if tx.mode == .Local_ACK &&
				   (window > i64(tx.original.initial_window_size) + runtime._receive_grown ||
						   window < i64(tx.original.initial_window_size) - MAX_WINDOW_SIZE) {
					result.error, result.scope = control_internal_error()
					return result
				}

			} else {
				if tx.mode == .Local_ACK {
					runtime._receive_window += tx.preview.initial_window_delta
					if tx.preview.initial_window_delta < 0 && runtime._receive_held > 0 {
						s._inbound._held_sweep = true
					}

				} else {
					before := runtime._send_window
					runtime._send_window += tx.preview.initial_window_delta
					send_window_credited(s, runtime._handle, before, runtime._send_window)
				}
			}
		case .Commit:
			if tx.mode == .Local_ACK {
				pending := &s._local_settings

				if pending._count == 0 || pending._head != tx.settings_index {
					result.error, result.scope = control_internal_error()
					return result
				}

				if tx.preview.header_table_size_changed {
					if hpack.decoder_set_allowed(
						&s._decoder,
						tx.preview.min_header_table_size,
					) != nil ||
					   hpack.decoder_set_allowed(
						&s._decoder,
						tx.preview.next.header_table_size,
					) != nil {
						result.error, result.scope = control_internal_error(); return result
					}
				}

				mark := s._output._submission.settings_marks[pending._head]
				record, error := settings_pending_ack(pending)

				if error != nil || record != tx.preview {
					result.error, result.scope = control_internal_error()
					return result
				}

				s._output._submission.settings_marks[tx.settings_index] = {}
				control_observe(s, mark)
				tx^ = {}
				s._send.wake = true
				continue
			}

			output := &s._output
			reserved, _ := output_place(output)

			if output._reserved != 1 || reserved != tx.reserved {
				result.error, result.scope = control_internal_error()
				return result
			}

			if tx.preview.header_table_size_changed {
				target := u32(s._config.limits.hpack_table_bytes)

				if error := hpack.encoder_set_allowed(
					&s._encoder,
					min(target, tx.preview.min_header_table_size),
				);
				   error != nil {
					result.error, result.scope = control_internal_error()
					return result
				}

				if error := hpack.encoder_set_allowed(
					&s._encoder,
					min(target, tx.preview.next.header_table_size),
				);
				   error != nil {
					result.error, result.scope = control_internal_error()
					return result
				}
			}

			output._reserved = 0

			if error := control_enqueue_state(s, { kind = .Settings, flags = FLAG_ACK }, nil);
			   error != nil {
				result.error, result.scope = control_internal_error()
				return result
			}

			s._peer = tx.preview.next
			tx.phase = .Notify
		case .Notify:
			failure: Error

			if tx.notify_at == 0 {
				failure = sink_publish(s, Peer_Settings_Event{ settings = tx.preview.next })

				if failure == nil {
					tx.notify_at = 1
				}

			} else if tx.startup && tx.notify_at == 1 {
				failure = sink_publish(s, Ready_Event{})

				if failure == nil {
					s._inbound._ready = true
					tx.notify_at = 2
				}

			} else {
				tx^ = {}
				continue
			}

			if failure != nil {
				result.status = .Backpressure
				result.reason = .Events
				return result
			}
		}
	}

	return result
}

control_local_ack_begin :: proc(s: ^Connection_State) -> (Error, Error_Scope) {
	if control_settings_active(s) {
		return control_internal_error()
	}

	pending := &s._local_settings

	if pending._count == 0 {
		return flow_peer_error(.Protocol_Error, 0)
	}

	s._inbound._settings = {
		mode           = .Local_ACK,
		phase          = .Window_Preflight,
		original       = pending._acknowledged,
		preview        = pending._records[pending._head],
		settings_index = pending._head,
	}

	return {}, .Local
}

control_ping_begin_guard :: proc(s: ^Connection_State) -> (Error, Error_Scope) {
	if control_settings_active(s) {
		return control_internal_error()
	}

	s._inbound._settings = {
		mode  = .Ping_ACK,
		phase = .Commit,
	}

	return {}, .Local
}

control_ping_end_guard :: proc(s: ^Connection_State) {
	assert(s._inbound._settings.mode == .Ping_ACK)
	s._inbound._settings = {}
}

Credit_Source :: enum {
	Padding,
	Connection_Discard,
	Held,
}

Credit_Phase :: enum {
	Idle,
	Connection_Update,
	Stream_Update,
	Commit,
}

Credit_Transaction :: struct {
	phase:                  Credit_Phase,
	source:                 Credit_Source,
	stream:                 Stream_Handle,
	wire_stream_id, amount: u32,
	lifetime:               ^Stream_Lifetime,
	raise:                  bool,
}

control_credit_active :: proc(s: ^Connection_State) -> bool {
	return(
		s._inbound._credit.phase != .Idle ||
		s._inbound._discard_credit > 0 ||
		s._inbound._held_sweep \
	)
}

control_credit_threshold :: proc(window: i64) -> i64 {
	return max(1, window / 2)
}

control_connection_renewed :: proc(s: ^Connection_State, read: i64) -> i64 {
	r, source := &s._inbound, s._options.window

	if source.size == nil {
		return r._window
	}

	unread := r._window - r._receive_window - read
	assert(read >= 0 && unread >= 0)
	frame, wanted := control_credit_frame(s), control_streams_wanted(s)
	least := max(r._window - read, min(r._window, unread + frame), INITIAL_WINDOW_SIZE)
	frames := (unread + wanted + frame - 1) / frame + INITIAL_WINDOW_SIZE / frame
	most := min(frames * frame, receive_window_effective(s._config.limits))

	if r._window - unread >= wanted {
		most = min(most, r._window)
	}

	most = max(least, most)

	return clamp(source.size(source.user, least, most), least, most)
}

control_streams_wanted :: proc(s: ^Connection_State) -> i64 {
	total, window := i64(0), receive_initial_window_largest(s)
	registry := &s._streams

	for number in registry._index[:registry._occupied] {
		slot := registry._slots[number]
		state, runtime := slot.info.state, &slot.runtime

		if state != .Open && state != .Half_Closed_Local {
			continue
		}

		wanted := window + runtime._receive_grown - i64(runtime._receive_buffer._bytes)
		message := &runtime._receive_message

		if length, declared := message.content_length.?; declared {
			rest := min(length - message.content_bytes, u64(MAX_WINDOW_SIZE))
			wanted = min(wanted, i64(rest))
		}

		total += max(wanted, 0)
	}

	return total
}

control_connection_short :: proc(s: ^Connection_State) -> bool {
	r := &s._inbound

	if s._options.window.size == nil {
		return false
	}

	if r._window >= receive_window_effective(s._config.limits) {
		return false
	}

	return r._receive_window < control_streams_wanted(s)
}

control_connection_opened :: proc(s: ^Connection_State) {
	r := &s._inbound

	if !r._window_refused && control_connection_short(s) {
		r._window_asked, r._held_sweep = true, true
	}
}

connection_window_refused :: proc(c: ^Connection) -> bool {
	return connection_valid(c) && c._state._inbound._window_refused
}

connection_window_ask :: proc(c: ^Connection) {
	assert(connection_valid(c) && !c._busy)
	r := &c._state._inbound

	if r._window_refused && r._terminal == nil {
		r._window_refused = false
		r._window_asked, r._held_sweep = true, true
	}
}

control_credit_due :: proc(pending, remaining, window, frame: i64) -> bool {
	if pending <= 0 {
		return false
	}

	threshold := control_credit_threshold(window)

	if pending >= threshold {
		return true
	}

	return remaining < threshold && (pending >= min(threshold, frame) || remaining <= 0)
}

control_credit_frame :: proc(s: ^Connection_State) -> i64 {
	return i64(max(1, s._config.limits.frame_payload_bytes))
}

control_connection_due :: proc(s: ^Connection_State, read: i64) -> bool {
	r := &s._inbound

	if r._window_asked {
		return true
	}

	return control_credit_due(read, r._receive_window, r._window, control_credit_frame(s))
}

control_stream_due :: proc(s: ^Connection_State, runtime: ^Stream_Runtime) -> bool {
	window := receive_stream_window(s, runtime)

	return control_credit_due(
		runtime._receive_held,
		runtime._receive_window,
		window,
		control_credit_frame(s),
	)
}

control_held_stream :: proc(s: ^Connection_State) -> ^Stream_Runtime {
	for number in s._streams._index[:s._streams._occupied] {
		runtime := connection_runtime(s, number)

		if runtime._receive_held <= 0 || !control_stream_due(s, runtime) {
			continue
		}

		if control_credit_runtime(s, runtime._handle) != nil {
			return runtime
		}
	}

	return nil
}

control_discard_credit :: proc(s: ^Connection_State, octets: u32) -> (Error, Error_Scope) {
	if u64(octets) > max(u64) - s._inbound._discard_credit {
		return control_internal_error()
	}

	s._inbound._discard_credit += u64(octets)

	return {}, .Local
}

control_padding_credit :: proc(
	s: ^Connection_State,
	stream: Stream_Handle,
	wire_stream_id: u32,
	octets: u32,
) -> (Error, Error_Scope) {
	if octets == 0 {
		return {}, .Local
	}

	if s._inbound._credit.phase != .Idle || control_settings_active(s) {
		return HTTP2_Error.Limit_Exceeded, .Local
	}

	if octets > u32(MAX_WINDOW_SIZE) || wire_stream_id == 0 || wire_stream_id != stream.stream_id {
		return control_internal_error()
	}

	runtime := receive_runtime(s, stream)

	if runtime == nil {
		return control_internal_error()
	}

	lifetime, error := stream_lifetime_retain(runtime._lifetime)

	if error != nil {
		return error, .Local
	}

	s._inbound._credit = {
		phase          = .Connection_Update,
		source         = .Padding,
		stream         = stream,
		wire_stream_id = wire_stream_id,
		amount         = octets,
		lifetime       = lifetime,
	}

	return {}, .Local
}

control_credit_step :: proc(s: ^Connection_State, work: u32) -> Receive_Step {
	result := Receive_Step {
		status = .Ready,
	}

	if control_settings_active(s) {
		return { status = .Backpressure, reason = .Control }
	}

	tx := &s._inbound._credit

	for {
		if result.work_used == work {
			result.status = .Yield
			return result
		}

		if tx.phase == .Idle {
			if s._inbound._discard_credit > 0 {
				tx^ = {
					phase  = .Connection_Update,
					source = .Connection_Discard,
					amount = u32(min(s._inbound._discard_credit, u64(MAX_WINDOW_SIZE))),
					raise  = s._inbound._window_raise,
				}

			} else if s._inbound._held_sweep {
				if control_connection_due(s, s._inbound._receive_held) {
					tx^ = {
						phase  = .Connection_Update,
						source = .Held,
					}

				} else if runtime := control_held_stream(s); runtime != nil {
					granted := s._options.window.size != nil
					tx^ = {
						phase          = .Connection_Update if granted else .Stream_Update,
						source         = .Held,
						stream         = runtime._handle,
						wire_stream_id = runtime._handle.stream_id,
						raise          = granted,
					}

				} else {
					s._inbound._held_sweep = false
					return result
				}

			} else {
				return result
			}

			result.work_used += 1
			continue
		}

		result.work_used += 1

		switch tx.phase {
		case .Idle:
		case .Connection_Update:
			if s._lifecycle.credit_served && output_turn(s) {
				s._lifecycle.credit_served = false
				result.status = .Yield
				return result
			}

			r := &s._inbound
			pending := r._receive_held + i64(tx.amount)

			if r._receive_window > MAX_WINDOW_SIZE - pending {
				result.error, result.scope = control_internal_error()
				return result
			}

			if tx.raise || control_connection_due(s, pending) {
				renewed := control_connection_renewed(s, pending)
				credit := renewed - (r._window - pending)

				if credit > 0 && control_window_update(s, 0, credit) != nil {
					return control_credit_blocked(result)
				}

				r._receive_window += credit
				r._receive_held = 0
				r._window = renewed
				r._window_asked = false
				r._window_refused = control_connection_short(s)
			} else {
				r._receive_held = pending
			}

			tx.phase = .Stream_Update
		case .Stream_Update:
			runtime := control_credit_runtime(s, tx.stream)

			if tx.source != .Connection_Discard && runtime != nil {
				pending := runtime._receive_held + i64(tx.amount)

				if runtime._receive_window > MAX_WINDOW_SIZE - pending {
					result.error, result.scope = control_internal_error()
					return result
				}

				window := receive_stream_window(s, runtime)

				if runtime._receive_window + pending > window {
					result.error, result.scope = control_internal_error()
					return result
				}

				if control_credit_due(
					pending,
					runtime._receive_window,
					window,
					control_credit_frame(s),
				) {
					if control_window_update(s, tx.wire_stream_id, pending) != nil {
						return control_credit_blocked(result)
					}

					runtime._receive_window += pending
					runtime._receive_held = 0
				} else {
					runtime._receive_held = pending
				}
			}

			tx.phase = .Commit
		case .Commit:
			source, amount, lifetime := tx.source, tx.amount, tx.lifetime
			tx^ = {}
			s._lifecycle.credit_served = true
			if source == .Connection_Discard {
				s._inbound._discard_credit -= u64(amount)
				s._inbound._window_raise = false
			}

			stream_lifetime_release(&lifetime)
			return result
		}
	}
}

control_credit_blocked :: proc(tried: Receive_Step) -> Receive_Step {
	assert(tried.work_used > 0)
	return { work_used = tried.work_used - 1, status = .Backpressure, reason = .Control }
}

control_window_update :: proc(s: ^Connection_State, id: u32, octets: i64) -> Error {
	assert(octets > 0 && octets <= MAX_WINDOW_SIZE)
	payload: [4]u8
	frame_put_u32(payload[:], 0, u32(octets))

	return control_enqueue_state(
		s,
		{ kind = .Window_Update, length = 4, stream_id = id },
		payload[:],
	)
}

control_credit_runtime :: proc(s: ^Connection_State, handle: Stream_Handle) -> ^Stream_Runtime {
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return nil
	}

	info, valid := stream_map_get(&s._streams, handle)

	if !valid || (info.state != .Open && info.state != .Half_Closed_Local) {
		return nil
	}

	return runtime
}

control_credit_cancel :: proc(s: ^Connection_State) {
	lifetime := s._inbound._credit.lifetime
	s._inbound._credit = {}
	stream_lifetime_release(&lifetime)
}

control_internal_error :: proc() -> (Error, Error_Scope) {
	return Error_Code.Internal_Error, .Connection
}

Ping_Token :: struct {
	barrier: Control_Barrier,
	slot:    u32,
	opaque:  [8]u8,
}

Ping_Status :: enum {
	Pending,
	Acknowledged,
}

Ping_Record :: struct {
	generation, wire_watermark: u64,
	opaque:                     [8]u8,
	pending:                    bool,
}

Ping_State :: struct {
	_records:                  []Ping_Record,
	_free, _index:             []u32,
	_free_count, _count:       int,
	_allocator:                mem.Allocator,
	_ack_active, _ack_matched: bool,
	_ack_opaque:               [8]u8,
	_ack_slot:                 u32,
	_ack_at:                   int,
}

ping_init :: proc(p: ^Ping_State, capacity: int, allocator: mem.Allocator) -> Error {
	if p == nil || capacity < 0 || capacity > MAX_LOCAL_ITEMS {
		return HTTP2_Error.Invalid_Config
	}

	records, error := stream_metadata_allocate(Ping_Record, capacity, allocator)

	if error != nil {
		return error
	}

	free, free_error := stream_metadata_allocate(u32, capacity, allocator)

	if free_error != nil {
		delete(records, allocator)
		return free_error
	}

	index, index_error := stream_metadata_allocate(u32, capacity, allocator)

	if index_error != nil {
		delete(free, allocator)
		delete(records, allocator)
		return index_error
	}

	for i in 0 ..< capacity {
		free[i] = u32(capacity - 1 - i)
	}

	p^ = {
		_records    = records,
		_free       = free,
		_index      = index,
		_free_count = capacity,
		_allocator  = allocator,
	}

	return {}
}

ping_destroy :: proc(p: ^Ping_State) {
	records, free, index, allocator := p._records, p._free, p._index, p._allocator
	p^ = {}

	if len(index) > 0 {
		delete(index, allocator)
	}

	if len(free) > 0 {
		delete(free, allocator)
	}

	if len(records) > 0 {
		delete(records, allocator)
	}
}

connection_submit_ping :: proc(c: ^Connection) -> (Ping_Token, Error) {
	if !connection_valid(c) || c._busy {
		return {}, .Invalid_State
	}

	c._busy = true
	token, error := control_submit_ping_state(c._state)
	c._busy = false

	return token, error
}

control_submit_ping_state :: proc(
	s: ^Connection_State,
	priority: bool = false,
) -> (Ping_Token, Error) {
	if s == nil { return {}, .Invalid_State }
	if s._output._submission.owner_id == 0 { return {}, .Invalid_State }
	if s._output._submission.owner_id != s._streams._owner_id { return {}, .Invalid_State }

	if s._inbound._terminal != nil {
		return {}, HTTP2_Error.Closed
	}

	if output_control_pending(s, !priority) {
		return {}, HTTP2_Error.Limit_Exceeded
	}

	if !output_make_room(&s._output) || s._output._group == max(u64) {
		return {}, HTTP2_Error.Limit_Exceeded
	}

	generation, error := control_issue_preflight(s)

	if error != nil {
		return {}, error
	}

	p := &s._output._submission.ping

	if p._ack_active || p._free_count == 0 {
		return {}, HTTP2_Error.Limit_Exceeded
	}

	opaque: [8]u8

	for i in 0 ..< 8 {
		opaque[i] = u8(generation >> u32((7 - i) * 8))
	}

	error = control_enqueue_state(s, { kind = .Ping, length = 8 }, opaque[:])

	if error != nil {
		return {}, error
	}

	slot := p._free[p._free_count - 1]
	p._free_count -= 1
	watermark := s._output._group
	p._records[slot] = { generation, watermark, opaque, true }
	p._index[p._count] = slot
	p._count += 1
	control_issue_commit(s, generation, watermark)
	token := Ping_Token{{ s._output._submission.owner_id, generation }, slot, opaque}

	return token, {}
}

connection_ping_status :: proc(c: ^Connection, token: Ping_Token) -> (Ping_Status, Error) {
	if !connection_valid(c) || c._busy {
		return {}, .Invalid_State
	}

	state := &c._state._output._submission
	p := &state.ping

	if token.barrier.owner_id != state.owner_id { return {}, .Invalid_Input }
	if token.barrier.generation == 0 { return {}, .Invalid_Input }
	if u64(token.slot) >= u64(len(p._records)) { return {}, .Invalid_Input }

	record := p._records[token.slot]

	if record.generation != token.barrier.generation || record.opaque != token.opaque {
		return {}, .Invalid_Input
	}

	return .Pending if record.pending else .Acknowledged, {}
}

control_ping_ack :: proc(s: ^Connection_State, opaque: [8]u8) -> Receive_Step {
	p := &s._output._submission.ping
	generation: u64

	for octet in opaque {
		generation = (generation << 8) | u64(octet)
	}

	low, high := 0, p._count

	for low < high {
		middle := low + (high - low) / 2

		if p._records[p._index[middle]].generation < generation {
			low = middle + 1
		} else {
			high = middle
		}
	}

	matched := false
	slot: u32

	if low < p._count {
		slot = p._index[low]
		record := p._records[slot]
		matched = record.generation == generation && record.opaque == opaque
	}

	if !matched {
		if receive_unproductive_spend(s) {
			return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
		}

		return { work_used = 1 }
	}

	if s._sink._pending != nil {
		return { status = .Backpressure, reason = .Events }
	}

	if error, scope := control_ping_begin_guard(s); error != nil {
		return { work_used = 1, error = error, scope = scope }
	}

	p._ack_opaque = opaque
	p._ack_at = low
	p._ack_active = true
	p._ack_matched = true
	p._ack_slot = slot

	return { work_used = 1, status = .Yield }
}

control_ping_step :: proc(s: ^Connection_State, work: u32) -> Receive_Step {
	result := Receive_Step {
		status = .Ready,
	}

	p := &s._output._submission.ping
	assert(p._ack_active)

	for {
		if result.work_used == work {
			result.status = .Yield
			return result
		}

		result.work_used += 1

		if p._ack_matched && p._ack_at + 1 < p._count {
			p._index[p._ack_at] = p._index[p._ack_at + 1]
			p._ack_at += 1
			continue
		}

		error := sink_publish(s, Ping_Ack_Event{ p._ack_opaque })
		assert(error == nil)

		if p._ack_matched {
			record := &p._records[p._ack_slot]
			record.pending = false
			control_observe(s, { record.generation, record.wire_watermark })
			p._count -= 1
			p._index[p._count] = 0
			p._free[p._free_count] = p._ack_slot
			p._free_count += 1
		}

		p._ack_active = false
		p._ack_matched = false
		p._ack_slot = 0
		p._ack_at = 0
		p._ack_opaque = {}
		control_ping_end_guard(s)
		return result
	}
}
