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
	// Connection when error is why the connection ended (the Terminal_Event
	// carries the same error); Local when it is this call's own failure and
	// the connection goes on.
	scope:     Error_Scope,
}

Receive_Step :: struct {
	work_used:  u32,
	status:     Status,
	reason:     Backpressure_Reason,
	error:      Error,
	// Whom error ends (Error_Scope).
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
	_preface_at, _header_at, _payload_at: int,
	_header_bytes:                        [FRAME_HEADER_SIZE]u8,
	_header:                              Frame_Header,
	_phase:                               Receive_Phase,
	_first_settings_seen, _ready:         bool,
	_credit_defer_input:                  bool,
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
	// Consumed connection credit not yet returned in a WINDOW_UPDATE: it goes
	// out once it reaches half the connection's window (control_credit_step).
	_receive_held:                                                                     i64,
	// The raise of the connection window past 65535 at the start, which goes
	// out at once whatever its size.
	_window_raise:                                                                     bool,
	// Held credit may be due without new credit (control_credit_due): a
	// stream's window shrank (SETTINGS_INITIAL_WINDOW_SIZE), or DATA lowered
	// what the peer may still send. The windows whose credit is due return it.
	_held_sweep:  bool,
	_reset:       Receive_Reset,
	_frame_error: Error,
	// The frame being received is the one that reset its stream, and so the
	// one that carries that reset to completion (lifecycle_receive_reset).
	_frame_reset_accepted:                                                             bool,
	_peer_goaway_seen:                                                                 bool,
	_peer_goaway_cutoff, _last_processed_remote:                                       u32,
	// The last GOAWAY's debug data, cut to GOAWAY_DEBUG_BYTES (Goaway_Event).
	_peer_goaway_debug:     [GOAWAY_DEBUG_BYTES]u8,
	_peer_goaway_debug_len: int,
	_terminal:              Error,
	// The GOAWAY code that goes out for _terminal, and whether _terminal ended
	// the connection by the receive path (Connection) or by connection_abort
	// (Local, nothing sent).
	_terminal_code:                                                                    Error_Code,
	_terminal_scope:                                                                   Error_Scope,
	_goaway_pending, _terminal_event_pending:                                          bool,
	_unproductive_left:                                                                int,
	_completed_seen:                                                                   u64,
	_priority_left:                                                                    int,
	// WINDOW_UPDATEs received for stream 0 or an open stream
	// (receive_window_update_free).
	_window_updates:                                                                   u64,
	// Frames received whole, a header block once (connection_receive_progress).
	_frames_received:                                                                  u64,
}

inbound_init :: proc(s: ^Connection_State) -> Error {
	storage, error := connection_bytes(s, s._config.limits.frame_payload_bytes, align_of(u8))

	if error != nil {
		return error
	}

	r := &s._inbound
	r._scratch = storage
	r._receive_window = INITIAL_WINDOW_SIZE
	// The connection window starts at 65535 for both ends; the rest of a
	// larger window goes out as one stream-0 WINDOW_UPDATE once output has room.
	if w := receive_window_effective(s._config.limits); w > INITIAL_WINDOW_SIZE {
		r._discard_credit += u64(w - INITIAL_WINDOW_SIZE)
		r._window_raise = true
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
	// Clear exclusive decoder borrow BEFORE returning its stable pool section.
	continuation_abort(s)
	receive_header_input_drop(s)
	// Padding credit may own one existing lifetime independent of any receipt.
	control_credit_cancel(s)
	storage := r._scratch
	r._scratch = nil

	if len(storage) > 0 {
		delete(storage, s._allocator)
	}
}

// Source bytes are copied or discarded before consumed advances. Work units
// count octets and finite metadata/HPACK operations, not byte-linear CPU time.
connection_feed :: proc(c: ^Connection, src: []u8, work: u32 = 0) -> Feed_Result {
	if !connection_valid(c) || c._busy {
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
	if bytes.alias(src, s._output._storage) { return { error = .Overlapping_Buffers } }

	if bytes.alias(
		src,
		mem.byte_slice(
			raw_data(s._output._entries),
			len(s._output._entries) * size_of(Output_Entry),
		),
	) {
		return { error = .Overlapping_Buffers }
	}

	budget := work

	if budget == 0 {
		budget = u32(s._config.limits.work_per_feed)
	}

	c._busy = true
	result := receive_feed(s, src, budget)
	// Idle inbound polls cannot restart an unfinished bounded sender sweep.
	// Real bytes/control/window work and terminal transitions are sender wakes.
	if result.consumed > 0 || result.work_used > 0 || result.error != nil {
		s._send.wake = true
	}

	// A stream retired here released what it held: the output may have
	// room or frames to write again.
	if lifecycle_retire_closed(s, false) > 0 {
		s._send.wake = true
	}

	lifecycle_disposal_finish(c)

	when ODIN_TEST {
		lifecycle_check_settled(s)
	}

	return result
}

// --- Reading a stream's body ---
//
// Received DATA waits in the stream's receive buffer (Receive_Buffer) until
// the application reads it; a Data_Event says how many octets arrived.
// Reading returns the octets' flow-control credit: the connection's, and the
// stream's while the peer may still send on it, plus as many octets more of
// stream window while the stream is below its maximum
// (stream_receive_window_max_bytes). WINDOW_UPDATEs go out from the next
// connection_feed, in batches (control_credit_due).

// The stream's receive side: what it holds unread and what the peer may send.
Stream_Receive :: struct {
	// Body octets received and not read yet.
	unread:    int,
	// Octets the buffer allocated for them (Receive_Buffer).
	allocated: int,
	// What the peer may still send on the stream (its stream window), and
	// the stream's window now: SETTINGS_INITIAL_WINDOW_SIZE plus what reads
	// grew it by.
	window:    i64,
	size:      i64,
	// What the peer may still send on the connection, and the connection
	// budget (receive_window_effective).
	connection_window: i64,
	connection_size:   i64,
}

// Owner-serialized, read-only.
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
			connection_size = receive_window_effective(s._config.limits),
		},
		true
}

// What the peer has begun sending and not finished, for a host's frame-read
// deadline (the root's HTTP/2 facades bound it by settings_timeout).
Receive_Progress :: struct {
	// The peer began a frame, or a header block that awaits its CONTINUATION,
	// and not all of it has arrived. The payload of a DATA frame does not
	// count: its pace is the body's, which flow control and the application
	// bound.
	receiving: bool,
	// Frames received whole since the connection began; a header block counts
	// once, when its last frame arrived.
	frames:    u64,
}

// Owner-serialized, read-only.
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
		receiving = r._header_at > 0 || open_block
	case .Payload:
		receiving = r._header.kind != .Data || open_block
	}

	return { receiving = receiving, frames = r._frames_received }, true
}

// The unread octets at the front of the stream's buffer, contiguous; empty
// when it holds none. The view is valid until the next call on c that may
// receive or read (connection_feed, connection_read_advance and the like).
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

// Marks octets at the front of the stream's buffer read: they are freed and
// their credit returned.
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

// Frees the chunk an emptied buffer keeps for the next frame once the peer
// can send no more on the stream.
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

// Copies up to len(buffer) unread octets of the stream into buffer, returns
// how many, and returns their credit (connection_read_advance). Zero when the
// stream holds none.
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

// Drops everything the stream holds unread and returns its connection
// credit; the stream gets no credit back, so its peer is not invited to send
// more. For a stream the application abandons (it resets it, or stops
// reading); the engine drops a reset stream's octets itself, except a
// NO_ERROR reset after the peer's END_STREAM, whose message is kept until
// read.
connection_read_drop :: proc(c: ^Connection, handle: Stream_Handle) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	s := c._state
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return .Invalid_Input
	}

	// The caller is the application, not the receive path: an engine fault
	// (Internal_Error) comes back as the error alone.
	error, _ := receive_buffer_drop(s, runtime)

	return error
}

// The stream's receive window now: SETTINGS_INITIAL_WINDOW_SIZE plus what
// reads grew it by.
receive_stream_window :: proc(s: ^Connection_State, runtime: ^Stream_Runtime) -> i64 {
	return i64(s._local_settings._acknowledged.initial_window_size) + runtime._receive_grown
}

// Credit for octets the application read: the connection's and the stream's
// are held for control_credit_step, and while the stream's window is below
// its maximum it grows by as many octets (Cowboy's demand, inside the fixed
// connection budget): a stream read steadily reaches its maximum after it
// read the difference, one never read keeps its initial window, and one
// that stops being read gets nothing more.
// The growth is what stream_receive_window_max_bytes adds to
// stream_receive_window_bytes, whatever SETTINGS_INITIAL_WINDOW_SIZE the
// application later submits: a stream grows by at most that on top of it.
//
// The window never passes MAX_WINDOW_SIZE: the growth stops where the
// largest SETTINGS_INITIAL_WINDOW_SIZE acknowledged or submitted plus the
// growth would (an application may raise the initial window near 2^31-1
// with connection_submit_settings; control_settings_guard refuses a raise
// that a stream's growth would push past it).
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

// The largest SETTINGS_INITIAL_WINDOW_SIZE this side acknowledged or
// submitted: what any stream's window may be raised to.
receive_initial_window_largest :: proc(s: ^Connection_State) -> i64 {
	pending := &s._local_settings

	return i64(
		max(pending._acknowledged.initial_window_size, pending._advertised.initial_window_size),
	)
}

// The most window any stream gained by growth (receive_credit_read).
receive_grown_largest :: proc(s: ^Connection_State) -> i64 {
	largest := i64(0)

	for runtime in s._runtime {
		if runtime != nil {
			largest = max(largest, runtime._receive_grown)
		}
	}

	return largest
}

// Drops a stream's unread octets: the connection's credit for them comes
// back (Connection_Discard), the stream's does not.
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
		if lifecycle_disposal_pending(s) {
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

		// Pending commands may use idle input turns, but a full barrier ring must
		// not prevent parsing a later peer ACK. Pure normal-close scans remain an
		// explicit Lifecycle duty, preserving idle Feed's sender-sweep behavior.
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

			// Ready means the bounded lifecycle scan is quiescent (for example a
			// shutdown barrier awaiting its peer ACK). Do not rescan until Feed's
			// entire quota is consumed while the transport needs its owner turn.
			if step.status == .Ready {
				result.status = .Need_Input
				return result
			}

			if step.work_used > 0 {
				continue
			}
		}

		// Credit output pressure alone does not forbid receiving a peer reset.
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
				// The peer's preface is a SETTINGS frame, before its ACK of ours
				// (§3.4); any other first frame is an invalid preface, a
				// PROTOCOL_ERROR whatever its length says (bytes that are no
				// frame, such as an HTTP/1.1 answer, read as an oversized one).
				// The preface SETTINGS may already use our initially advertised
				// frame allowance (§4.2). This exception does not extend to
				// later frames or changed DATA policy.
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

				if u8(header.kind) == FRAME_PRIORITY_UPDATE && r._priority_left > 0 {
					r._priority_left -= 1
				} else if r._first_settings_seen &&
				          receive_frame_unproductive(header) &&
				          receive_unproductive_spend(s) {
					receive_terminal(s, flow_peer_error(.Enhance_Your_Calm, 0))
					continue
				}

				// A PRIORITY of another length than 5 for a closed stream is
				// no frame in flight but a broken peer, and no RST_STREAM can
				// answer it there: it is a connection error (section 5.4 lets
				// any stream error be one). Whether the stream had closed, or
				// was reaped, when it arrived is only the peer's timing.
				if receive_priority_size_on_closed(s) {
					receive_terminal(s, receive_connection_error(.Frame_Size_Error))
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

			amount := min(
				len(src) - result.consumed,
				int(r._header.length) - r._payload_at,
				int(remaining),
			)
			// Unknown extension payload and an already rejected PRIORITY need no copy.
			if u8(r._header.kind) <= u8(Frame_Type.Continuation) && r._frame_error == nil {
				copy(r._scratch[r._payload_at:], src[result.consumed:result.consumed + amount])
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
					// The scope closed: a local cause that ends the
					// connection without blaming the peer (GOAWAY NO_ERROR).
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

				// An idle stream cannot be reset (RFC 9113 section 6.4), so a
				// faulty frame on one is a connection error. PRIORITY may
				// name an idle stream (section 5.1): its own fault is the
				// one reported.
				if valid && state == .Idle {
					code := Error_Code.Protocol_Error

					if own, violation := r._frame_error.(Error_Code);
					   r._header.kind == .Priority && violation {
						code = own
					}

					receive_terminal(s, receive_connection_error(code))
					continue
				}

				// A stream no longer tracked was reset, refused or finished
				// and reaped. Nothing is left to reset, and a second
				// RST_STREAM would answer a frame that section 5.1 says to
				// ignore.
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
		// A frame charged when its header was read is not charged again.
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

		// A field block that is decoded only to be thrown away opens nothing:
		// the stream was refused, is already closed, or lies beyond a GOAWAY.
		if input.disposition == .Decode_And_Discard && receive_unproductive_spend(s) {
			// The input is not handed to the receive state, so the lifetime it
			// retained for a known stream is given back here.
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

		// The ACK slot is reserved here: pending resets go in front of it.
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
				// A new stream's identifier must be above every one the peer
				// used (RFC 9113 section 5.1.1): this one never opened.
				return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
			case .Opened:
				// HEADERS on a stream that closed and was reaped: STREAM_CLOSED
				// (section 5.1), as nghttp2 and Go answer it. A reaped stream
				// is past the grace of any reset of ours.
				return {}, { work_used = 1, error = .Stream_Closed, scope = .Connection }
			case .Refused, .Unknown:
			}

			// No retained slot does not mean no compression effects. A stream
			// refused or ignored untracked, or too old to be remembered,
			// stays closed; minimally process in-flight field blocks without
			// reopening a stream or sending another reset.
			input.disposition = .Decode_And_Discard
			return input, {}
		}

		if s._config.role != .Server {
			return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
		}

		stats, _ := stream_map_stats(&s._streams)
		// Peer ID rules precede local metadata availability. No legal growth can
		// make an even client-origin ID or reused peer ID acceptable.
		if id & 1 == 0 || id <= stats.last_remote_id {
			return {}, { work_used = 1, error = .Protocol_Error, scope = .Connection }
		}

		if !lifecycle_remote_open_allowed(s, id) {
			stream_map_observe_remote(&s._streams, id, true)
			input.disposition = .Decode_And_Discard
			return input, {}
		}

		directional, _ := stream_map_directional_stats(&s._streams)
		// The acknowledged SETTINGS bound and the map's own bound on the
		// peer's request streams (limits.streams, the value advertised) are
		// checked apart; neither counts this side's pushes, which have their
		// own bound (limits.reserved_streams), so a peer within the advertised
		// value is never refused for a push in flight.
		if maximum, present := s._local_settings._acknowledged.max_concurrent_streams.?;
		   present && u64(directional.remote_active) >= u64(maximum) {
			stream_map_observe_remote(&s._streams, id, true)
			input.disposition = .Decode_And_Discard
			input.refusal = Error_Code.Refused_Stream
			return input, {}
		}

		if s._streams._free_count == 0 &&
		   stats.capacity < s._options.max_stream_capacity &&
		   directional.remote_active < stats.max_active {
			return {}, { status = .Backpressure, reason = .Metadata }
		}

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
		// Each request a peer opens pays for the priority signals that go with it.
		s._inbound._priority_left = min(
			PRIORITY_UPDATE_LIMIT,
			s._inbound._priority_left + PRIORITY_UPDATE_PER_STREAM,
		)
		runtime := s._runtime[handle.slot]
		runtime._handle = handle
		runtime._output_frames = 0
		runtime._send_window = i64(s._peer.initial_window_size)
		runtime._receive_window = i64(s._local_settings._acknowledged.initial_window_size)
		runtime._receive_held = 0
		runtime._receive_grown = 0
		runtime._receive_message, _ = message_init(.Request, "", .Receive)
		lifetime, witness, admission := stream_lifetime_create_tracked(&s._resources, true)

		if admission != nil {
			if admission == budget.Scope_Error.Closed {
				// Scope closure is a permanent local cause ending this connection, not a
				// peer protocol violation or a retryable capacity wait: GOAWAY NO_ERROR.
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
		// Held credit may be due now that the peer's window is smaller.
		if control_connection_due(s) {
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
					// DATA on a stream that never opened (RFC 9113 section 5.1).
					return { work_used = 1, error = .Protocol_Error, scope = .Connection }
				case .Opened:
					// DATA on a stream that closed and was reaped, past the grace
					// of any reset of ours: STREAM_CLOSED (section 5.1).
					return { work_used = 1, error = .Stream_Closed, scope = .Connection }
				case .Refused, .Unknown:
				}

				// DATA for a stream that is gone advances nothing.
				if receive_unproductive_spend(s) {
					return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
				}

				// The full envelope was charged connection-first above. A refused old
				// ID has no stream owner/window to charge or resurrect.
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
			// Late DATA for a stream this endpoint closed is expected for a moment
			// and advances nothing however long it keeps coming.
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

			// DATA that is all padding carries nothing and ends nothing, like
			// an empty frame (which is charged when its header is read).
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

	// The payload goes into the stream's receive buffer in one step, the
	// frame's own size of work at most (as a DATA frame costs to send), and a
	// Data_Event says it arrived. Nothing waits for a frame slot: the
	// stream's window, and the connection's, bound what the buffer holds. An
	// event slot is all that may be missing, and only while the application
	// leaves events unpolled.
	if !events_data_room(&s._events, r._selected_handle, u32(len(r._body_data))) {
		return { status = .Backpressure, reason = .Events }
	}

	runtime := r._selected_runtime
	buffer := &runtime._receive_buffer

	if error := receive_buffer_reserve(s, buffer, len(r._body_data)); error != nil {
		return { work_used = 1, error = error }
	}

	receive_buffer_append(buffer, r._body_data)
	// Padding is credited back at once, the stream's and the connection's.
	if padding := i64(r._body_flow) - i64(len(r._body_data)); padding > 0 {
		runtime._receive_held += padding
		r._receive_held += padding
		r._held_sweep = true
	}

	error := events_enqueue_data(
		&s._events,
		{
			stream = r._selected_handle,
			wire_stream_id = r._header.stream_id,
			octets = u32(len(r._body_data)),
			end_stream = r._body_end,
		},
		runtime._lifetime,
	)
	if error != nil {
		return { work_used = 1, error = .Internal_Error, scope = .Connection }
	}

	r._data_committed = true
	return { work_used = u32(min(max(1, len(r._body_data)), int(work))), status = .Yield }
}

receive_data_end :: proc(s: ^Connection_State) -> Receive_Step {
	r := &s._inbound
	info, valid := stream_map_get(&s._streams, r._selected_handle)
	reset := valid && info.state == .Closed && info.close_reason != .End_Stream

	if r._body_end && !reset {
		if error := events_enqueue(
			&s._events,
			Stream_End_Event{ stream = r._selected_handle, wire_stream_id = r._header.stream_id },
			r._selected_runtime._lifetime,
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

		if error := events_enqueue(&s._events, Goaway_Event{ cutoff, payload.code, debug });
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

			// Credit for a closed stream advances nothing: one in flight
			// when the stream closed is legitimate (RFC 9113 section 5.1),
			// an endless run is not, so each spends a token.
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

// Whether the frame header read is a PRIORITY of another length than 5 for a
// closed stream, still tracked or reaped.
receive_priority_size_on_closed :: proc(s: ^Connection_State) -> bool {
	r := &s._inbound
	own, violation := r._frame_error.(Error_Code)

	if r._header.kind != .Priority || !violation || own != .Frame_Size_Error {
		return false
	}

	state, valid := stream_map_state(&s._streams, r._header.stream_id)

	return valid && state == .Closed
}

// A stream error on a frame. A tracked stream's reset is the lifecycle's
// (lifecycle_stream_failure). A stream that was never tracked (refused by
// max_concurrent_streams or admission, or a refused promise) gets only its
// RST_STREAM: the application never saw it, so no Reset_Event is published.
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
	if _, found := stream_map_get(&s._streams, handle); !found {
		return nil
	}

	if u64(handle.slot) >= u64(len(s._runtime)) {
		return nil
	}

	runtime := s._runtime[handle.slot]

	if runtime == nil || runtime._handle != handle {
		return nil
	}

	return runtime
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
}

// RFC 9218 PRIORITY_UPDATE is an extension frame this engine reads past, and
// one browsers send with their requests. It has an allowance of its own that
// each opened request stream extends, so a priority signal per request never
// touches the unproductive budget; a peer that sends them without requests
// exhausts the allowance and is then charged like any other ignored frame.
FRAME_PRIORITY_UPDATE :: u8(0x10)
PRIORITY_UPDATE_INITIAL :: 64
PRIORITY_UPDATE_PER_STREAM :: 4
PRIORITY_UPDATE_LIMIT :: 1024

// Frames a peer can send without limit and without advancing any request.
// PING and SETTINGS replies are already bounded by the control queue; this
// bounds the work of reading them. WINDOW_UPDATE is excluded: a receiver
// legitimately sends one per DATA frame it consumes, so it has an allowance
// of its own (receive_window_update_free).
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

// WINDOW_UPDATEs for stream 0 or an open stream a peer may send for free,
// as Envoy's max_inbound_window_update_frames_per_data_frame_sent rule:
// WINDOW_UPDATE_FREE, WINDOW_UPDATE_PER_STREAM for every stream opened, and
// WINDOW_UPDATE_PER_DATA_FRAME for every DATA frame this side sent (a frame
// over 16384 octets counts once per 16384, so a peer that allows large
// frames and returns credit in smaller steps is not taken for a flood). Past
// it each spends an unproductive token (Limits.unproductive_frames), so a
// peer that sends credit no DATA uses ends with ENHANCE_YOUR_CALM.
WINDOW_UPDATE_FREE :: 5
WINDOW_UPDATE_PER_STREAM :: 2
WINDOW_UPDATE_PER_DATA_FRAME :: 20

receive_window_update_free :: proc(s: ^Connection_State) -> u64 {
	return WINDOW_UPDATE_FREE +
		WINDOW_UPDATE_PER_STREAM * s._streams._opened +
		WINDOW_UPDATE_PER_DATA_FRAME * s._send.data_frames
}

// Counts a WINDOW_UPDATE for stream 0 or an open stream: true when it is past
// receive_window_update_free and the unproductive budget is exhausted.
receive_window_update_spend :: proc(s: ^Connection_State) -> bool {
	s._inbound._window_updates += 1

	if s._inbound._window_updates <= receive_window_update_free(s) {
		return false
	}

	return receive_unproductive_spend(s)
}

// True when Limits.unproductive_frames is enabled and exhausted.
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

// Adds the tokens earned by streams completed since the last call.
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

// Whether a receive step failed for want of memory or budget: the feed returns
// such an error to its caller and the connection goes on.
receive_resource_error :: proc(error: Error) -> bool {
	#partial switch _ in error {
	case mem.Allocator_Error, budget.Scope_Error:
		return true
	}

	return false
}

// Ends the connection, first cause wins. A connection-scoped error goes out
// with its own code (NO_ERROR when it is a local cause and not an Error_Code);
// any other error ending the connection is this side's fault: INTERNAL_ERROR.
receive_terminal :: proc(s: ^Connection_State, error: Error, scope: Error_Scope) {
	r := &s._inbound

	if r._terminal == nil {
		// connection_fail(.No_Error) ends the connection with no fault to
		// name: the cause is this side's close.
		r._terminal = error if error != nil else HTTP2_Error.Closed
		r._terminal_scope = .Connection
		r._terminal_code = .Internal_Error

		if scope == .Connection {
			r._terminal_code = error.(Error_Code) or_else .No_Error
		} else if _, violation := error.(Error_Code); violation {
			// A stream's violation that reached here could not be answered
			// on its stream: what ends the connection is the engine's fault.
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
		if error := events_enqueue(&s._events, Terminal_Event{ r._terminal, r._terminal_code });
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

// Immutable wire groups use fixed control workspace or owned header backing,
// with independently retained primary and optional related streams. A DATA
// frame keeps only its 9-byte header in the control workspace (wire) and sends
// its payload from the queued body chunk itself (tail, which payload equals):
// the bytes go out after wire, uncopied. The chunk stays in its send queue
// while frames are cut from it; once it leaves the queue the newest entry
// whose tail points into it owns it (backing) until that entry is written.
Output_Entry :: struct {
	wire:                  []u8,
	tail:                  []u8,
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
	// A control frame (control_enqueue_state, a SETTINGS): output_control
	// counts it while it is queued.
	control:               bool,
}

Output_State :: struct {
	_entries:                         []Output_Entry,
	_storage:                         []u8,
	_allocator:                       mem.Allocator,
	_head, _count, _slot_bytes:       int,
	_reserved:                        int,
	// The most frames the queue may hold (limits.control_frames): it starts
	// with OUTPUT_INITIAL_FRAMES of them and doubles while full
	// (output_make_room).
	_limit:                           int,
	// Frames queued, ever: with _count, what tells a caller that the queue
	// moved (connection_output_status).
	_queued:                          u64,
	// The control frames among the _count queued (Output_Entry.control).
	_control:                         int,
	_generation, _group:              u64,
	_borrowed, _generation_exhausted: bool,
	_token:                           Output_Token,
	// The bytes the live borrow lent, from the head entry on: the view of
	// connection_output_front, or every part of connection_output_gather.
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
	if capacity > max(int) / slot_bytes { return HTTP2_Error.Invalid_Config }

	initial := min(capacity, OUTPUT_INITIAL_FRAMES)
	entries, allocation := stream_metadata_allocate(Output_Entry, initial, allocator)

	if allocation != nil {
		return allocation
	}

	storage, storage_error := stream_metadata_allocate(u8, initial * slot_bytes, allocator)

	if storage_error != nil {
		delete(entries, allocator)
		return storage_error
	}

	output^ = {
		_entries    = entries,
		_storage    = storage,
		_slot_bytes = slot_bytes,
		_limit      = capacity,
		_allocator  = allocator,
	}

	return {}
}

// The frames an output queue holds before it grows: one response's few
// frames, a connection's control answers. A connection that answers many
// streams at once grows it to its limit, so their frames go out together.
OUTPUT_INITIAL_FRAMES :: 8

// Whether the output queue has a free slot, doubling it (up to its limit)
// when it is full. It grows only between writes and reservations: a borrow
// lends slices of its storage, and a reservation holds a slot index.
output_make_room :: proc(output: ^Output_State) -> bool {
	if output._count < len(output._entries) {
		return true
	}

	if output._borrowed || output._reserved != 0 || len(output._entries) >= output._limit {
		return false
	}

	return output_grow(output, min(output._limit, 2 * len(output._entries))) == nil
}

// Moves the queue into capacity slots, in order from slot 0: each frame
// keeps its bytes, and a frame written in its slot's storage moves with it.
output_grow :: proc(output: ^Output_State, capacity: int) -> Error {
	assert(capacity > len(output._entries) && !output._borrowed && output._reserved == 0)
	entries, allocation := stream_metadata_allocate(Output_Entry, capacity, output._allocator)

	if allocation != nil {
		return allocation
	}

	storage, storage_error := stream_metadata_allocate(
		u8,
		capacity * output._slot_bytes,
		output._allocator,
	)

	if storage_error != nil {
		delete(entries, output._allocator)
		return storage_error
	}

	old_storage := output._storage

	for i in 0 ..< output._count {
		from := (output._head + i) % len(output._entries)
		entry := output._entries[from]
		source := old_storage[from * output._slot_bytes:(from + 1) * output._slot_bytes]
		slot := storage[i * output._slot_bytes:(i + 1) * output._slot_bytes]
		copy(slot, source)
		entry.wire = output_slot_move(entry.wire, source, slot)
		entry.payload = output_slot_move(entry.payload, source, slot)
		entries[i] = entry
	}

	delete(output._entries, output._allocator)
	delete(old_storage, output._allocator)
	output._entries, output._storage, output._head = entries, storage, 0

	return {}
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
	wire := output._storage[:output._slot_bytes]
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
	output._entries[0] = {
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

// Repeated front while borrowed returns exactly the same immutable view/token.
// A view is contiguous wire bytes, not always a whole frame: a DATA frame is
// two views, its 9-byte header and then its payload. A new borrow consumes a
// never-wrapping generation, even after release without byte progress. Exhaustion is observable in
// connection_stats and stops output; the caller may release an existing borrow and destroy the
// connection safely.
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

	entry := &output._entries[output._head]
	// An advance takes at most the last view lent, this one, even after a
	// gather lent more under the same borrow.
	view := output_entry_rest(entry)
	output._lent = min(output._lent, len(view)) if output._lent > 0 else len(view)

	return { output._token, view }, true
}

// What the output queue holds: the frames queued and not yet written, the
// frames queued ever (with count, whether the queue moved), and whether a
// borrow is out. Constant time, unlike connection_stats, which sums the
// queued bytes.
Output_Status :: struct {
	count:    int,
	queued:   u64,
	borrowed: bool,
	// The most frames the queue holds (Limits.control_frames).
	limit:    int,
	// The control frames among count: WINDOW_UPDATE, SETTINGS, PING,
	// RST_STREAM, GOAWAY and the like, none of them a stream's HEADERS or
	// DATA.
	control:  int,
}

connection_output_status :: proc(c: ^Connection) -> (Output_Status, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	output := &c._state._output

	return { output._count, output._queued, output._borrowed, output._limit, output._control }, true
}

// bytes moved from the slot source to the slot target when it lies in source;
// otherwise (a DATA frame's payload, an owned header block) bytes as it is.
output_slot_move :: proc(bytes, source, target: []u8) -> []u8 {
	at := uintptr(raw_data(bytes))
	start := uintptr(raw_data(source))

	if len(bytes) == 0 || at < start || at >= start + uintptr(len(source)) {
		return bytes
	}

	offset := int(at - start)

	return target[offset:offset + len(bytes)]
}

// The local SETTINGS frames the peer has not acknowledged yet, in constant
// time.
connection_settings_pending :: proc(c: ^Connection) -> (int, bool) {
	if !connection_valid(c) || c._busy {
		return 0, false
	}

	pending, ok := settings_pending_stats(&c._state._local_settings)

	return pending.count, ok
}

// The most parts connection_output_gather lends at once; parts beyond it stay
// unfilled.
OUTPUT_GATHER_PARTS :: 128

// Lends the queued output as parts, in wire order across frames, so a caller
// can write several frames, and a DATA frame's header and payload, in one call
// (a vectored write, or one TLS record): each part is contiguous wire bytes, a
// whole control frame, a DATA frame's 9-byte header or its payload, or what is
// left of one after a partial write. It fills parts[0:count], at most
// OUTPUT_GATHER_PARTS of them, and returns the borrow's token and count; zero
// when nothing is queued, parts is empty or the generations are exhausted (as
// connection_output_front reports), and then nothing is borrowed.
//
// The borrow is the one connection_output_front takes: at most one at a time,
// a repeated gather (or front) while borrowed returns the same bytes and token
// (pass the same number of parts), and connection_output_advance ends it,
// taking n bytes across the parts. Frames queued after the borrow began are
// not lent until the next one. The parts point into the connection and its
// queued chunks: they are valid until that advance.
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
		// The same bytes, cut where the last view lent ended; an advance takes
		// at most what this call lends.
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

// Fills parts with the queued output from the head entry on, at most limit
// bytes (the last part is cut there); returns how many parts and bytes.
output_gather_fill :: proc(
	output: ^Output_State,
	parts: [][]u8,
	limit: int,
) -> (count, total: int) {
	for i in 0 ..< output._count {
		entry := &output._entries[(output._head + i) % len(output._entries)]
		pieces := [2][]u8{}

		if entry.offset < len(entry.wire) {
			pieces = { entry.wire[entry.offset:], entry.tail }
		} else {
			pieces[0] = entry.tail[entry.offset - len(entry.wire):]
		}

		for piece in pieces {
			if len(piece) == 0 {
				continue
			}

			if count == len(parts) || total == limit {
				return
			}

			n := min(len(piece), limit - total)
			parts[count] = piece[:n]
			count += 1
			total += n
		}
	}

	return
}

// The bytes of entry still to write, up to the end of its current part: the
// rest of wire, then the rest of tail.
output_entry_rest :: proc(entry: ^Output_Entry) -> []u8 {
	if entry.offset < len(entry.wire) {
		return entry.wire[entry.offset:]
	}

	return entry.tail[entry.offset - len(entry.wire):]
}

// Hands body, a chunk of stream that left its send queue, to the newest
// output entry that still sends from it: a DATA entry of the same stream whose
// tail lies inside the chunk and that holds no chunk yet. The chunk then lives
// until that frame is written or discarded. False when no entry qualifies; the
// caller disposes the chunk as before. A held chunk is never replaced, so
// chunks whose data overlap (which connection_send_data forbids) can at worst
// be released before a frame that still points into them, never leaked.
output_hold_body :: proc(
	output: ^Output_State,
	stream: Stream_Handle,
	body: ^Owned_Buffer,
) -> bool {
	data := body.chunk.data

	if len(data) == 0 {
		return false
	}

	start := uintptr(raw_data(data))
	end := start + uintptr(len(data))

	for i := output._count - 1; i >= 0; i -= 1 {
		entry := &output._entries[(output._head + i) % len(output._entries)]

		if entry.header.kind != .Data || entry.stream != stream || len(entry.tail) == 0 {
			continue
		}

		at := uintptr(raw_data(entry.tail))

		if at < start || at + uintptr(len(entry.tail)) > end {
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

// What a written entry still owns, disposed once the advance is done with the
// ring.
Output_Disposal :: struct {
	backing:           Owned_Buffer,
	lifetime, related: ^Stream_Lifetime,
}

// n denotes local transport acceptance, not remote processing: at most the
// bytes the borrow lent (the view of connection_output_front, or all the parts
// of connection_output_gather), so it may complete several frames. Every
// successful advance ends the borrow, including n0. Partial progress retains
// exact bytes; the next front or gather returns a fresh generation. Errors
// preserve the owner/view. The frames it completes are popped first and what
// they own (a chunk whose release callback may destroy the connection) is
// disposed last, in wire order.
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
	// A borrow lends parts of at most OUTPUT_GATHER_PARTS entries.
	done: [OUTPUT_GATHER_PARTS]Output_Disposal = ---
	completed := 0

	for left := n; left > 0; {
		entry := &output._entries[output._head]
		rest := len(entry.wire) + len(entry.tail) - entry.offset

		if left < rest {
			entry.offset += left
			break
		}

		left -= rest
		output_entry_note(c._state, entry, -1)
		if entry.control {
			output._control -= 1
		}

		done[completed] = { entry.backing, entry._lifetime, entry.related_lifetime }
		completed += 1
		entry^ = {}
		output._head = (output._head + 1) % len(output._entries)
		output._count -= 1
	}

	// A callback may destroy/free Connection and State. All remaining owners
	// are local, and no connection/ring access follows disposal.
	for &disposal in done[:completed] {
		owned_buffer_destroy(&disposal.backing)
		stream_lifetime_release(&disposal.lifetime)
		stream_lifetime_release(&disposal.related)
	}

	return {}
}

// A complete group is accepted once; no field block may be interleaved by caller.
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

	// A frame this side built and got wrong is its own bad input, whatever
	// the receive rules would call it.
	if error, _ := frame_payload_validate({ header, payload }); error != nil {
		return error
	}

	if output._reserved > 0 { return HTTP2_Error.Limit_Exceeded }
	if !output_make_room(output) { return HTTP2_Error.Limit_Exceeded }
	if len(payload) > output._slot_bytes - FRAME_HEADER_SIZE { return HTTP2_Error.Limit_Exceeded }
	if output._group == max(u64) { return HTTP2_Error.Limit_Exceeded }

	index := (output._head + output._count) % len(output._entries)
	wire := output._storage[index * output._slot_bytes:(index + 1) * output._slot_bytes]

	if bytes.alias(
		mem.byte_slice(raw_data(output._entries), len(output._entries) * size_of(Output_Entry)),
		payload,
	) {
		return .Overlapping_Buffers
	}

	if bytes.alias(wire[:FRAME_HEADER_SIZE + len(payload)], payload) { return .Overlapping_Buffers }

	if _, error := frame_header_encode(wire, header); error != nil {
		return error
	}

	copy(wire[FRAME_HEADER_SIZE:], payload)
	output._group += 1
	output._entries[index] = {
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
	entries, storage, allocator := output._entries, output._storage, output._allocator
	submission := output._submission
	output^ = {}

	for &entry in entries {
		owned_buffer_destroy(&entry.backing)
		stream_lifetime_release(&entry._lifetime)
		stream_lifetime_release(&entry.related_lifetime)
	}

	submission_destroy(&submission, allocator)

	if len(storage) > 0 {
		delete(storage, allocator)
	}

	if len(entries) > 0 {
		delete(entries, allocator)
	}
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
	entry_at, runtime_at, reserved_index, notify_at: int,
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
	output._reserved = 1
	s._inbound._settings = {
		phase = .Entries,
		payload = payload,
		original = s._peer,
		preview = { next = s._peer, min_header_table_size = s._peer.header_table_size },
		sender = sender,
		reserved_index = (output._head + output._count) % len(output._entries),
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
				// A peer's bad SETTINGS value is a connection error (RFC
				// 9113 section 6.5.2).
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
			runtime := s._runtime[index]

			if runtime._handle == (Stream_Handle{}) {
				continue
			}

			info, valid := stream_map_get(&s._streams, runtime._handle)

			if !valid {
				continue
			}

			// A reserved stream holds a window from its reservation on, in the
			// one direction it will carry content, and takes the same deltas
			// (RFC 9113 section 6.9.2).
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

				// A stream's window passes the initial size by what reads grew it
				// by (receive_stream_window), never more.
				if tx.mode == .Local_ACK &&
				   (window > i64(tx.original.initial_window_size) + runtime._receive_grown ||
						   window < i64(tx.original.initial_window_size) - MAX_WINDOW_SIZE) {
					result.error, result.scope = control_internal_error()
					return result
				}

			} else {
				if tx.mode == .Local_ACK {
					runtime._receive_window += tx.preview.initial_window_delta
					// A smaller window lowers the threshold the held credit
					// waits for: it may have reached it already.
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

				if pending._count == 0 || pending._head != tx.reserved_index {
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

				s._output._submission.settings_marks[tx.reserved_index] = {}
				control_observe(s, mark)
				tx^ = {}
				s._send.wake = true
				continue
			}

			output := &s._output

			if output._reserved != 1 ||
			   (output._head + output._count) % len(output._entries) != tx.reserved_index {
				result.error, result.scope = control_internal_error()
				return result
			}

			// All failure-capable checks precede guarded window application. These
			// initialized encoder calls cannot allocate, and the reserved ACK must fit.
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
				failure = events_enqueue(
					&s._events,
					Peer_Settings_Event{ settings = tx.preview.next },
				)

				if failure == nil {
					tx.notify_at = 1
				}

			} else if tx.startup && tx.notify_at == 1 {
				failure = events_enqueue(&s._events, Ready_Event{})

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
		reserved_index = pending._head,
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
	// No new credit: the connection or a stream returns what it holds
	// (_held_sweep).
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
	// The connection window's first raise: it goes out whatever its size.
	raise:                  bool,
}

control_credit_active :: proc(s: ^Connection_State) -> bool {
	return(
		s._inbound._credit.phase != .Idle ||
		s._inbound._discard_credit > 0 ||
		s._inbound._held_sweep \
	)
}

// The credit a window returns in one WINDOW_UPDATE: half its size, as
// nghttp2 does (nghttp2_should_send_window_update), and at least one octet.
// Consumed credit below it is held, unless unread DATA crowds the window
// (control_credit_due); a WINDOW_UPDATE per DATA frame made a sender whose
// receiver keeps up write one frame at a time.
control_credit_threshold :: proc(window: i64) -> i64 {
	return max(1, window / 2)
}

// The connection window this endpoint maintains, the one its WINDOW_UPDATEs
// return credit to.
control_connection_window :: proc(s: ^Connection_State) -> i64 {
	return receive_window_effective(s._config.limits)
}

// Whether a window returns the credit it holds (pending, consumed and not yet
// returned) now. remaining is what the peer may still send into it: the
// window less the DATA received and not yet credited back, which is the DATA
// the application has not consumed (unread) plus pending. window is the
// window's size, frame the largest DATA payload this endpoint accepts.
//
// The batch is half the window (control_credit_threshold). Alone that rule
// can strand a reader: when unread DATA, of other streams or of this one,
// takes more than half the window, the peer runs out of window while pending
// is still below half, and nothing is returned. So pending also goes back
// once remaining fell below the threshold and pending is at least one frame
// (or the threshold, if smaller), and whenever remaining reached 0. Tiny reads
// into a crowded window then return credit a frame at a time, not an octet at
// a time, and every increment is at least 1.
//
// Liveness: control_credit_step applies this when credit is consumed, and
// receive_data_step requests a sweep (_held_sweep) when DATA lowers remaining
// to where it applies, so a window whose remaining is 0 never keeps pending
// credit. Then remaining = window - unread, and while unread < window the peer
// may send: for any unread DATA short of the whole window, a reader makes
// progress. Only a window filled with DATA nobody consumes stops the peer, as
// flow control intends.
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

// The largest DATA payload this endpoint accepts, the unit control_credit_due
// returns crowded credit in.
control_credit_frame :: proc(s: ^Connection_State) -> i64 {
	return i64(max(1, s._config.limits.frame_payload_bytes))
}

// Whether the connection's held credit is due (control_credit_due).
control_connection_due :: proc(s: ^Connection_State) -> bool {
	r := &s._inbound

	return control_credit_due(
		r._receive_held,
		r._receive_window,
		control_connection_window(s),
		control_credit_frame(s),
	)
}

// Whether a stream's held credit is due (control_credit_due).
control_stream_due :: proc(s: ^Connection_State, runtime: ^Stream_Runtime) -> bool {
	window := receive_stream_window(s, runtime)

	return control_credit_due(
		runtime._receive_held,
		runtime._receive_window,
		window,
		control_credit_frame(s),
	)
}

// A stream whose held credit is due, after its window shrank or DATA
// crowded it; nil when none is.
control_held_stream :: proc(s: ^Connection_State) -> ^Stream_Runtime {
	for runtime in s._runtime {
		if runtime == nil || runtime._receive_held <= 0 || !control_stream_due(s, runtime) {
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
				if control_connection_due(s) {
					// The connection's held credit alone; no stream's.
					tx^ = {
						phase  = .Connection_Update,
						source = .Held,
					}

				} else if runtime := control_held_stream(s); runtime != nil {
					tx^ = {
						phase          = .Stream_Update,
						source         = .Held,
						stream         = runtime._handle,
						wire_stream_id = runtime._handle.stream_id,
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
			// Nothing of this transaction is written yet. After a written one,
			// another waiting writer gets the next slot (output_turn). The
			// turn may leave a disposal behind: the caller's loop yields to it.
			if s._lifecycle.credit_served && output_turn(s) {
				s._lifecycle.credit_served = false
				result.status = .Yield
				return result
			}

			// Held until it reaches the threshold; the increment returns all
			// of it at once (RFC 9113 section 6.9: 1 to 2^31-1).
			pending := s._inbound._receive_held + i64(tx.amount)

			if s._inbound._receive_window > MAX_WINDOW_SIZE - pending {
				result.error, result.scope = control_internal_error()
				return result
			}

			window, frame := control_connection_window(s), control_credit_frame(s)

			if pending > 0 &&
			   (
			       tx.raise ||
			           control_credit_due(pending, s._inbound._receive_window, window, frame)
			   ) {
				payload: [4]u8
				frame_put_u32(payload[:], 0, u32(pending))
				error := control_enqueue_state(s, { kind = .Window_Update, length = 4 }, payload[:])

				if error != nil {
					result.status = .Backpressure
					result.reason = .Control
					return result
				}

				s._inbound._receive_window += pending
				s._inbound._receive_held = 0
			} else {
				s._inbound._receive_held = pending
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

				// Credit only refunds charged DATA and the growth reads granted
				// (receive_stream_window). This stronger bound also protects every
				// ordered pending IW increase without scanning those records here.
				window := receive_stream_window(s, runtime)

				if runtime._receive_window + pending > window {
					result.error, result.scope = control_internal_error()
					return result
				}

				// Held until it reaches half the stream's window, or unread DATA
				// crowds it (control_credit_due). A stream that ended needs none
				// back: it no longer reaches this branch.
				if control_credit_due(
					pending,
					runtime._receive_window,
					window,
					control_credit_frame(s),
				) {
					payload: [4]u8
					frame_put_u32(payload[:], 0, u32(pending))
					error := control_enqueue_state(
						s,
						{ kind = .Window_Update, length = 4, stream_id = tx.wire_stream_id },
						payload[:],
					)

					if error != nil {
						result.status = .Backpressure
						result.reason = .Control
						return result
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
			// Clear transaction before lifetime callbacks can tear down owners.
			if source == .Connection_Discard {
				s._inbound._discard_credit -= u64(amount)
				s._inbound._window_raise = false
			}

			stream_lifetime_release(&lifetime)
			return result
		}
	}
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

// Internal caller already owns the mutation guard. No public-header access,
// recursive pumping or allocator call occurs in this commit path.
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

	// Generation is increasing: the sorted exact-opaque index appends without
	// relocation of any record. All fallible work precedes this commit.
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

// Reserve event capacity before any bounded removal work. The shared control
// transaction guard prevents another event producer from using this tail;
// consumers may pop earlier events without changing the reserved logical tail.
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

	// An ACK of no outstanding PING answers nothing: it is charged like any
	// other ignored frame, and the application, which sent no such PING,
	// gets no event for it.
	if !matched {
		if receive_unproductive_spend(s) {
			return { work_used = 1, error = .Enhance_Your_Calm, scope = .Connection }
		}

		return { work_used = 1 }
	}

	if _, error := events_enqueue_index(&s._events); error != nil {
		if error == HTTP2_Error.Limit_Exceeded {
			return { status = .Backpressure, reason = .Events }
		}

		return { work_used = 1, error = .Internal_Error, scope = .Connection }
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

		// Event tail and generation were preflighted before the guarded pass.
		error := events_enqueue(&s._events, Ping_Ack_Event{ p._ack_opaque })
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
