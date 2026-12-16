package http2

import "shared:async/owned"
import "core:mem"
import "core:sync"
import "shared:async/budget"
import "shared:async/http/hpack"

Lifecycle_Result :: struct {
	work_used: u32,
	status:    Status,
	reason:    Backpressure_Reason,
	error:     Error,
}

Shutdown_Phase :: enum {
	None,
	Initial,
	Barrier,
	Final,
	Draining,
	Complete,
	Aborted,
}

Shutdown_Stats :: struct {
	phase:                                        Shutdown_Phase,
	last_stream_id:                               u32,
	initial_wire_watermark, final_wire_watermark: u64,
}

Lifecycle_Reset :: struct {
	accepted, remote, wire_queued, event_queued, barrier_queued: bool,
	// after_end: the peer reset after its END_STREAM, so what it sent is a
	// complete message the stream keeps until read. RFC 9113 section 8.1
	// names NO_ERROR for that reset, but a CANCEL after END_STREAM cannot
	// take back a message that arrived whole either, so the code does not
	// matter (Go's transport keeps the body for any code).
	after_end:                                                   bool,
	code:                                                        Error_Code,
	wire_watermark:                                              u64,
}

Lifecycle_Outcome :: struct {
	pending, emitted: bool,
	reason:           Not_Processed_Reason,
	code:             Error_Code,
	cutoff:           u32,
}

Stream_Lifecycle :: struct {
	retirement:                                                   ^Stream_Retirement,
	command_lifetime:                                             ^Stream_Lifetime,
	reset:                                                        Lifecycle_Reset,
	outcome:                                                      Lifecycle_Outcome,
	// receipts_done: the stream holds no received DATA any more
	// (lifecycle_receipt_step).
	close_pending, mandatory_hold, receipts_done, active_command: bool,
	close_wire_watermark:                                         u64,
}

LIFECYCLE_DISPOSAL_LIFETIMES :: 64

Lifecycle_Disposal :: struct {
	headers:        Headers_Owner,
	body:           owned.Chunk,
	buffer:         Owned_Buffer,
	lifetimes:      [LIFECYCLE_DISPOSAL_LIFETIMES]^Stream_Lifetime,
	lifetime_count: int,
	retirement:     ^Stream_Retirement,
}

Lifecycle_State :: struct {
	disposal:                                            Lifecycle_Disposal,
	cursor_id, goaway_cursor:                            u32,
	goaway_pending:                                      bool,
	goaway_cutoff:                                       u32,
	goaway_code:                                         Error_Code,
	shutdown:                                            Shutdown_Stats,
	shutdown_hold, aborted, abort_done, sweep_quiescent: bool,
	// The shutdown sends the PING barrier (connection_shutdown_begin).
	shutdown_barrier:                                    bool,
	pending_commands:                                    int,
	abort_cause:                                         Error,
	// A local reset may still lack its RST_STREAM (lifecycle_resets_before_ack).
	reset_wire_pending:                                  bool,
	// Output fairness (output_turn). credit_served: a flow-control credit
	// transaction was written since the last turn of another writer, so the
	// next free output slot is offered to a waiting command or to the DATA
	// sweep first. credit_waived: set only while that offer is made; the
	// credit that waits behind it has written nothing yet and holds nobody back.
	credit_served, credit_waived:                        bool,
	// Fresh-list entries the inline retirement looked at, ever: one per
	// stream that closed by END_STREAM, whatever the number of calls
	// (lifecycle_retire_closed).
	retire_visits:                                       u64,
}

lifecycle_disposal_pending :: proc(s: ^Connection_State) -> bool {
	d := &s._lifecycle.disposal

	return(
		d.lifetime_count > 0 ||
		d.headers._pool != nil ||
		owned.valid(&d.body) ||
		owned.valid(&d.buffer.chunk) ||
		d.retirement != nil \
	)
}

// Whether the disposal cannot take another stream's release: a sweep step
// may defer two lifetimes and one of each single owner.
lifecycle_disposal_full :: proc(s: ^Connection_State) -> bool {
	d := &s._lifecycle.disposal

	return(
		d.lifetime_count > len(d.lifetimes) - 2 ||
		d.headers._pool != nil ||
		owned.valid(&d.body) ||
		owned.valid(&d.buffer.chunk) ||
		d.retirement != nil \
	)
}

// Moves what the connection deferred into d, which may be uninitialized:
// only the lifetimes in use are copied, and only those are read again.
lifecycle_disposal_take :: proc(s: ^Connection_State, d: ^Lifecycle_Disposal) {
	source := &s._lifecycle.disposal
	d.headers, d.body, d.buffer = source.headers, source.body, source.buffer
	d.retirement, d.lifetime_count = source.retirement, source.lifetime_count
	copy(d.lifetimes[:d.lifetime_count], source.lifetimes[:source.lifetime_count])
	source.headers, source.body, source.buffer = {}, {}, {}
	source.retirement, source.lifetime_count = nil, 0
}

lifecycle_disposal_destroy :: proc(d: ^Lifecycle_Disposal) {
	owned.destroy(&d.body)
	owned_buffer_destroy(&d.buffer)
	_ = headers_owner_destroy(&d.headers)

	for i in 0 ..< d.lifetime_count {
		stream_lifetime_release(&d.lifetimes[i])
	}

	d.lifetime_count = 0
	stream_retirement_release(&d.retirement)
}

// Ends a call on c: what the call deferred leaves the connection while it is
// still busy and is destroyed once it is not, since a release may call back
// into the connection.
lifecycle_disposal_finish :: proc(c: ^Connection) {
	s := c._state

	if !lifecycle_disposal_pending(s) {
		c._busy = false
		return
	}

	d: Lifecycle_Disposal = ---
	lifecycle_disposal_take(s, &d)
	c._busy = false
	lifecycle_disposal_destroy(&d)
}

lifecycle_defer_lifetime :: proc(s: ^Connection_State, owner: ^^Stream_Lifetime) {
	if owner == nil || owner^ == nil {
		return
	}

	d := &s._lifecycle.disposal
	assert(d.lifetime_count < len(d.lifetimes))
	d.lifetimes[d.lifetime_count] = owner^
	d.lifetime_count += 1
	owner^ = nil
}

lifecycle_defer_headers :: proc(s: ^Connection_State, owner: ^Headers_Owner) {
	if owner == nil || owner._pool == nil {
		return
	}

	assert(s._lifecycle.disposal.headers._pool == nil)
	s._lifecycle.disposal.headers = owner^
	owner^ = {}
}

lifecycle_defer_body :: proc(s: ^Connection_State, owner: ^Owned_Buffer) {
	if owner == nil || !owned.valid(&owner.chunk) {
		return
	}

	assert(!owned.valid(&s._lifecycle.disposal.buffer.chunk))
	s._lifecycle.disposal.buffer = owner^
	owner^ = {}
}

lifecycle_runtime_destroy :: proc(runtime: ^Stream_Runtime) {
	command, witness := runtime._lifecycle.command_lifetime, runtime._lifecycle.retirement
	runtime._lifecycle = {}
	runtime._promise = {}
	stream_lifetime_release(&command)
	stream_retirement_release(&witness)
}

lifecycle_state_destroy :: proc(s: ^Connection_State) {
	d: Lifecycle_Disposal = ---
	lifecycle_disposal_take(s, &d)
	lifecycle_disposal_destroy(&d)
}

lifecycle_local_open_allowed :: proc(s: ^Connection_State) -> Error {
	if s._lifecycle.aborted || s._lifecycle.shutdown.phase != .None {
		return HTTP2_Error.Closed
	}

	return {}
}

lifecycle_remote_open_allowed :: proc(s: ^Connection_State, wire_id: u32) -> bool {
	if s._lifecycle.aborted {
		return false
	}

	phase := s._lifecycle.shutdown.phase

	return (phase != .Draining && phase != .Complete) ||
		wire_id <= s._lifecycle.shutdown.last_stream_id
}

// One aggregate reference covers every not-yet-published fact for a runtime.
// It never survives solely to wait for the metadata grace checkpoint.
lifecycle_command_retain :: proc(runtime: ^Stream_Runtime) -> Error {
	if runtime._lifecycle.command_lifetime != nil {
		return {}
	}

	if runtime._lifetime == nil {
		return HTTP2_Error.Closed
	}

	reference, error := stream_lifetime_retain(runtime._lifetime)

	if error != nil {
		return error
	}

	runtime._lifecycle.command_lifetime = reference

	return {}
}

lifecycle_command_lifetime :: proc(runtime: ^Stream_Runtime) -> ^Stream_Lifetime {
	if runtime._lifecycle.command_lifetime != nil {
		return runtime._lifecycle.command_lifetime
	}

	return runtime._lifetime
}

lifecycle_hold :: proc(s: ^Connection_State, runtime: ^Stream_Runtime) -> Error {
	if runtime._lifecycle.mandatory_hold {
		return {}
	}

	if error := control_mandatory_acquire(s); error != nil {
		return error
	}

	runtime._lifecycle.mandatory_hold = true

	return {}
}

lifecycle_unhold :: proc(s: ^Connection_State, runtime: ^Stream_Runtime) {
	if runtime._lifecycle.mandatory_hold {
		runtime._lifecycle.mandatory_hold = false
		control_mandatory_release(s)
	}
}

lifecycle_reset_accept :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	code: Error_Code,
	remote: bool = false,
) -> (Error, Error_Scope) {
	if control_settings_active(s) {
		return HTTP2_Error.Limit_Exceeded, .Local
	}

	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return .Invalid_Input, .Local
	}

	life := &runtime._lifecycle

	if life.reset.accepted {
		if life.reset.code == code && life.reset.remote == remote {
			return {}, .Local
		}

		return .Invalid_State, .Local
	}

	info, _ := stream_map_get(&s._streams, handle)
	action := Stream_Action.Receive_Reset if remote else .Send_Reset
	transition, error, scope := stream_transition(
		info.state,
		action,
		false,
		info.close_reason,
		info.grace,
	)

	if error != nil {
		return error, scope
	}

	if transition.disposition == .Ignore {
		return {}, .Local
	}

	// Counter capacity is checked before retaining or changing protocol state.
	if !remote &&
	   !life.mandatory_hold &&
	   s._output._submission._mandatory_holds >= s._options.max_stream_capacity + 1 {
		return HTTP2_Error.Limit_Exceeded, .Local
	}

	if error = lifecycle_command_retain(runtime); error != nil {
		// A failed initial admission has metadata but deliberately has no lease.
		if runtime._lifetime != nil {
			return error, .Local
		}
	}

	if !remote {
		hold_error := lifecycle_hold(s, runtime)
		assert(hold_error == nil)
	}

	_, stepped, _ := stream_map_step(&s._streams, handle, action)
	assert(stepped == nil)
	if runtime._promise.decision == .Pending {
		runtime._promise.decision = .Declined
	}

	life.reset = {
		accepted       = true,
		remote         = remote,
		wire_queued    = remote,
		barrier_queued = remote,
		code           = code,
		after_end      = remote && info.state == .Half_Closed_Remote,
	}

	if !remote {
		s._lifecycle.reset_wire_pending = true
	}

	if !life.active_command {
		life.active_command = true
		s._lifecycle.pending_commands += 1
	}

	life.close_pending = true
	life.receipts_done = false
	s._send.wake = true
	if remote &&
	   code == .Refused_Stream &&
	   (handle.stream_id & 1 == 1) == (s._config.role == .Client) &&
	   !life.outcome.emitted {
		life.outcome = {
			pending = true,
			reason  = .Peer_Refused,
			code    = code,
		}
	}

	return {}, .Local
}

connection_reset :: proc(
	c: ^Connection,
	handle: Stream_Handle,
	code: Error_Code = .Cancel,
) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	if c._state._lifecycle.aborted || c._state._inbound._terminal != nil {
		return HTTP2_Error.Closed
	}

	c._busy = true
	// A local reset fails with this side's own error.
	error, _ := lifecycle_reset_accept(c._state, handle, code, false)
	c._busy = false

	return error
}

lifecycle_rst_enqueue :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	code: Error_Code,
	runtime: ^Stream_Runtime,
	ahead: bool = false,
) -> Error {
	// ahead: the frame goes in front of an acknowledgement the receive path is
	// about to write, so the transactions that acknowledgement waits behind
	// do not hold it back. A full or reserved queue still does.
	if !ahead && output_control_pending(s, false) {
		return HTTP2_Error.Limit_Exceeded
	}

	reference, error := stream_lifetime_retain(lifecycle_command_lifetime(runtime))

	if error != nil {
		return error
	}

	payload: [4]u8
	frame_put_u32(payload[:], 0, u32(code))
	error = control_enqueue_state(
		s,
		{ length = 4, kind = .Rst_Stream, stream_id = handle.stream_id },
		payload[:],
	)
	if error != nil {
		stream_lifetime_release(&reference)
		return error
	}

	at := (s._output._head + s._output._count - 1) % len(s._output._entries)
	s._output._entries[at].stream = handle
	s._output._entries[at]._lifetime = reference
	output_entry_note(s, &s._output._entries[at], 1)
	return {}
}

lifecycle_parser_uses :: proc(s: ^Connection_State, handle: Stream_Handle) -> bool {
	r := &s._inbound

	if r._block._active &&
	   (r._block._input.stream == handle || r._block._input.related_stream == handle) {
		return true
	}

	if r._header_input_owned &&
	   (r._header_input.stream == handle || r._header_input.related_stream == handle) {
		return true
	}

	return r._selected_handle == handle && r._phase == .Data
}

// What a closed stream still holds unread: a stream that ended cleanly, or
// that the peer reset with NO_ERROR after its END_STREAM, keeps its octets
// until the application reads them (it waits, .Events); any other reset, an
// outcome or an abort drops them and returns their connection credit
// (receive_buffer_drop). receipts_done records that it holds none.
lifecycle_receipt_step :: proc(s: ^Connection_State, runtime: ^Stream_Runtime) -> Receive_Step {
	life := &runtime._lifecycle

	if life.receipts_done {
		return {}
	}

	buffer := &runtime._receive_buffer

	if buffer._bytes > 0 || buffer._allocated > 0 {
		if buffer._bytes > 0 &&
		   (!life.reset.accepted || life.reset.after_end) &&
		   !life.outcome.pending &&
		   !life.outcome.emitted &&
		   !s._lifecycle.aborted {
			return { status = .Backpressure, reason = .Events }
		}

		if error, scope := receive_buffer_drop(s, runtime); error != nil {
			return { work_used = 1, error = error, scope = scope }
		}

		return { work_used = 1, status = .Yield }
	}

	if s._inbound._credit.phase != .Idle && s._inbound._credit.stream == runtime._handle {
		return { status = .Backpressure, reason = .Control }
	}

	// A final DATA frame closes its stream when it begins: a parser that
	// stopped inside it (the buffer was full) still has payload to commit,
	// which the application has yet to read.
	inbound := &s._inbound

	if !s._lifecycle.aborted &&
	   inbound._selected_handle == runtime._handle &&
	   inbound._phase == .Data {
		return {}
	}

	life.receipts_done = true

	return { work_used = 1 }
}

// Whether any stream holds received DATA the application has not read.
lifecycle_unread_any :: proc(s: ^Connection_State) -> bool {
	for runtime in s._runtime {
		if runtime != nil && runtime._receive_buffer._bytes > 0 {
			return true
		}
	}

	return false
}

// Whether a PING or SETTINGS queued after wire_watermark is still
// unanswered: its acknowledgement will be a checkpoint after the watermark,
// so a command waiting for one needs no barrier of its own. Generations and
// watermarks grow together, so the newest pending one of each is enough.
lifecycle_barrier_covers :: proc(s: ^Connection_State, wire_watermark: u64) -> bool {
	if wire_watermark == 0 {
		return false
	}

	p := &s._output._submission.ping

	if p._count > 0 && p._records[p._index[p._count - 1]].wire_watermark > wire_watermark {
		return true
	}

	pending := &s._local_settings

	if pending._count > 0 {
		last := (pending._head + pending._count - 1) % len(pending._records)

		if s._output._submission.settings_marks[last].wire_watermark > wire_watermark {
			return true
		}
	}

	return false
}

// A checkpoint after wire_watermark: an outstanding barrier that covers it,
// else a new one (lifecycle_barrier). Many resets queued together share one.
lifecycle_barrier_after :: proc(s: ^Connection_State, wire_watermark: u64) -> Error {
	if lifecycle_barrier_covers(s, wire_watermark) {
		return {}
	}

	return lifecycle_barrier(s)
}

lifecycle_barrier :: proc(s: ^Connection_State) -> Error {
	_, ping := control_submit_ping_state(s, true)

	if ping == nil {
		return {}
	}

	if ping != HTTP2_Error.Limit_Exceeded {
		return ping
	}

	_, settings := control_submit_settings_state(s, nil, nil, true)

	return settings
}

lifecycle_reset_wire :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	runtime: ^Stream_Runtime,
	ahead: bool = false,
) -> Error {
	life := &runtime._lifecycle

	if error := lifecycle_rst_enqueue(s, handle, life.reset.code, runtime, ahead); error != nil {
		return error
	}

	life.reset.wire_queued = true
	life.reset.wire_watermark = s._output._group
	life.close_wire_watermark = life.reset.wire_watermark

	return {}
}

// A PING or SETTINGS acknowledgement tells the peer that everything it sent
// before has been processed. A reset recorded by connection_reset closed its
// stream at once, so its RST_STREAM must reach the wire before such an
// acknowledgement does: the receive path calls this before it writes or
// reserves one. False means the output queue is full, which holds back the
// acknowledgement just as well; the caller reports the same back-pressure and
// the transport alone resolves it.
lifecycle_resets_before_ack :: proc(s: ^Connection_State) -> bool {
	if !s._lifecycle.reset_wire_pending || s._lifecycle.aborted || s._inbound._terminal != nil {
		return true
	}

	for i in 0 ..< s._streams._occupied {
		runtime := s._runtime[s._streams._index[i]]
		reset := &runtime._lifecycle.reset

		if runtime._handle == (Stream_Handle{}) { continue }
		if !reset.accepted { continue }
		if reset.remote { continue }
		if reset.wire_queued { continue }

		if error := lifecycle_reset_wire(s, runtime._handle, runtime, true); error != nil {
			if s._output._reserved != 0 || !output_make_room(&s._output) {
				return false
			}

			// Not a matter of queue space: the lifecycle step owns this reset.
		}
	}

	s._lifecycle.reset_wire_pending = false

	return true
}

// The commands' part of output_turn: queues at most one frame that a local
// command is waiting for. That is the next step of a graceful shutdown (GOAWAY,
// checkpoint, final GOAWAY), else the RST_STREAM of a recorded reset, else the
// checkpoint of a stream whose RST_STREAM or close is already queued. A
// checkpoint is only queued behind the RST_STREAM it covers, and a pending
// reset is still queued ahead of any acknowledgement by
// lifecycle_resets_before_ack. The caller has waived the waiting credit.
lifecycle_command_turn :: proc(s: ^Connection_State) -> bool {
	state := &s._lifecycle

	phase := state.shutdown.phase
	closing := phase == .Initial || phase == .Barrier || phase == .Final

	if s._output._submission._mandatory_holds == 0 && !closing {
		return false
	}

	group := s._output._group

	if closing {
		lifecycle_shutdown_step(s)

		if s._output._group != group {
			return true
		}
	}

	if s._output._submission._mandatory_holds == 0 {
		return false
	}

	for i in 0 ..< s._streams._occupied {
		runtime := s._runtime[s._streams._index[i]]
		life := &runtime._lifecycle

		if runtime._handle == (Stream_Handle{}) || !life.mandatory_hold {
			continue
		}

		reset := &life.reset

		if reset.accepted && !reset.wire_queued {
			if lifecycle_reset_wire(s, runtime._handle, runtime) == nil {
				return true
			}

			continue
		}

		if !reset.barrier_queued {
			if lifecycle_barrier_after(s, life.close_wire_watermark) == nil {
				reset.barrier_queued = true
				lifecycle_unhold(s, runtime)
				return true
			}

			// The RST_STREAM is queued, so live output can no longer overtake
			// it; only its checkpoint waits, for a barrier slot that an
			// acknowledgement frees. A hold kept until then would hold every
			// DATA frame back for as long as the peer does not answer. The
			// checkpoint is queued by lifecycle_reset_progress once a slot
			// is free.
			lifecycle_unhold(s, runtime)
		}
	}

	return false
}

lifecycle_reset_progress :: proc(s: ^Connection_State, handle: Stream_Handle) -> Receive_Step {
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return { work_used = 1, error = .Invalid_State }
	}

	life := &runtime._lifecycle
	reset := &life.reset

	if reset.accepted && !reset.wire_queued {
		if error := lifecycle_reset_wire(s, handle, runtime); error != nil {
			return { status = .Backpressure, reason = .Control }
		}

		return { work_used = 1, status = .Yield }
	}

	// Event pressure cannot hold live DATA behind a command whose wire and later
	// barrier can already be committed. If the barrier FIFO is full, facts and
	// physical cleanup still progress; its scalar metadata can wait without a cell.
	if reset.accepted && !reset.remote && !reset.barrier_queued {
		// A connection that has ended exchanges no more checkpoints: the
		// reset completes without one, so its event is still published and
		// the stream can be reaped.
		if s._inbound._terminal != nil {
			reset.barrier_queued = true
			lifecycle_unhold(s, runtime)
			return { work_used = 1, status = .Yield }
		}

		error := lifecycle_barrier_after(s, life.close_wire_watermark)

		if error == nil {
			reset.barrier_queued = true
			lifecycle_unhold(s, runtime)
			return { work_used = 1, status = .Yield }
		}

		if error != HTTP2_Error.Limit_Exceeded {
			return { work_used = 1, error = error }
		}
	}

	if reset.accepted && !reset.event_queued {
		error := events_enqueue(
			&s._events,
			Reset_Event{ handle, handle.stream_id, reset.code, reset.remote },
			lifecycle_command_lifetime(runtime),
		)

		if error != nil {
			return { status = .Backpressure, reason = .Events }
		}

		reset.event_queued = true
		return { work_used = 1, status = .Yield }
	}

	if life.outcome.pending && !life.outcome.emitted {
		outcome := life.outcome
		error := events_enqueue(
			&s._events,
			Not_Processed_Event{
				handle,
				handle.stream_id,
				outcome.reason,
				outcome.code,
				outcome.cutoff,
			},
			lifecycle_command_lifetime(runtime),
		)

		if error != nil {
			return { status = .Backpressure, reason = .Events }
		}

		life.outcome.emitted = true
		life.outcome.pending = false
		return { work_used = 1, status = .Yield }
	}

	if !life.receipts_done {
		step := lifecycle_receipt_step(s, runtime)

		if step.work_used > 0 || step.status == .Backpressure {
			if step.status == .Ready {
				step.status = .Yield
			}

			return step
		}
	}

	if lifecycle_parser_uses(s, handle) {
		return { status = .Ready }
	}

	info, _ := stream_map_get(&s._streams, handle)

	if runtime._lifetime != nil || life.command_lifetime != nil {
		lifecycle_defer_lifetime(s, &runtime._lifetime)
		lifecycle_defer_lifetime(s, &life.command_lifetime)

		if reset.barrier_queued || !info.grace {
			lifecycle_command_settle(s, runtime)
		}

		return { work_used = 1, status = .Ready }
	}

	// A local reset whose checkpoint could not be queued yet. Its RST_STREAM
	// is on the wire (the first step above), so no hold is kept without its
	// barrier, whether taken here or when the reset was recorded: that would
	// keep every DATA frame waiting for acknowledgements a peer may never
	// send.
	if info.grace && !reset.barrier_queued {
		if error := lifecycle_hold(s, runtime); error != nil {
			return { status = .Backpressure, reason = .Control }
		}

		if error := lifecycle_barrier_after(s, life.close_wire_watermark); error != nil {
			lifecycle_unhold(s, runtime)

			return { status = .Backpressure, reason = .Control }
		}

		reset.barrier_queued = true
		lifecycle_unhold(s, runtime)
		return { work_used = 1, status = .Yield }
	}

	lifecycle_command_settle(s, runtime)

	if life.close_wire_watermark > 0 && control_checkpoint_after(s, life.close_wire_watermark) {
		if info.grace {
			grace_error := stream_map_end_grace(&s._streams, handle)
			assert(grace_error == nil)
			return { work_used = 1 }
		}
	}

	return { status = .Ready }
}

lifecycle_receive_reset :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	code: Error_Code,
) -> Receive_Step {
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return { work_used = 1, error = .Invalid_State }
	}

	if !runtime._lifecycle.reset.accepted {
		info, _ := stream_map_get(&s._streams, handle)
		disposition, error, scope := stream_transition(
			info.state,
			.Receive_Reset,
			false,
			info.close_reason,
			info.grace,
		)

		if error != nil {
			return { work_used = 1, error = error, scope = scope }
		}

		if disposition.disposition == .Ignore {
			return { work_used = 1 }
		}

		if error, scope = lifecycle_reset_accept(s, handle, code, true); error != nil {
			return { work_used = 1, error = error, scope = scope }
		}

		s._inbound._frame_reset_accepted = true
		return { work_used = 1, status = .Yield }
	}

	// The stream was reset before this frame arrived: an RST_STREAM that
	// crosses it is ignored (RFC 9113 section 5.1). The earlier reset is
	// completed by the lifecycle, never by this frame. Its completion may wait
	// for acknowledgements that are behind this very frame in the input.
	if !s._inbound._frame_reset_accepted {
		return { work_used = 1 }
	}

	return lifecycle_reset_progress(s, handle)
}

lifecycle_stream_failure :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	wire_id: u32,
	code: Error_Code,
) -> Receive_Step {
	assert(handle != (Stream_Handle{}) && handle.stream_id == wire_id)
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return { work_used = 1, error = .Invalid_State }
	}

	if !runtime._lifecycle.reset.accepted {
		// A stream that finished and waits to be reaped has nothing left to
		// reset: the peer's faulty frame is dropped, not turned into a
		// connection failure.
		if info, found := stream_map_get(&s._streams, handle); found && info.state == .Closed {
			return { work_used = 1, status = .Ready }
		}

		if error, scope := lifecycle_reset_accept(s, handle, code, false); error != nil {
			return { work_used = 1, error = error, scope = scope }
		}

		s._inbound._frame_reset_accepted = true
		return { work_used = 1, status = .Yield }
	}

	// Already reset before this frame: its fault changes nothing, and the
	// earlier reset is the lifecycle's to complete.
	if !s._inbound._frame_reset_accepted {
		return { work_used = 1, status = .Ready }
	}

	return lifecycle_reset_progress(s, handle)
}

lifecycle_stream_close_pending :: proc(s: ^Connection_State, handle: Stream_Handle) {
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return
	}

	info, found := stream_map_get(&s._streams, handle)

	if !found || info.state != .Closed {
		return
	}

	runtime._lifecycle.close_pending = true

	if runtime._lifecycle.close_wire_watermark == 0 {
		runtime._lifecycle.close_wire_watermark = s._output._group
	}

	life := &runtime._lifecycle

	if life.reset.accepted &&
	   life.reset.event_queued &&
	   !life.outcome.pending &&
	   life.receipts_done &&
	   !lifecycle_parser_uses(s, handle) {
		needed := 0

		if runtime._lifetime != nil {
			needed += 1
		}

		if life.command_lifetime != nil {
			needed += 1
		}

		if needed > len(s._lifecycle.disposal.lifetimes) - s._lifecycle.disposal.lifetime_count {
			return
		}

		lifecycle_defer_lifetime(s, &runtime._lifetime)
		lifecycle_defer_lifetime(s, &life.command_lifetime)
		if life.reset.barrier_queued {
			lifecycle_command_settle(s, runtime)
		}
	}
}

// Whether a closed stream has nothing left for the lifecycle to do but its
// reap: its grace ended, its lifetimes went to disposal, no command, hold or
// retirement is pending, its receipts are done, its outcome and every step of
// a reset (wire, checkpoint, event) are queued, and the parser holds no block
// of it. Nothing that happens to a closed stream after that gives it a step,
// so the sweep stops visiting it (stream_map_settle); a test build checks
// that each settled stream stays so (lifecycle_check_settled). Each visit's
// quiescence checks (lifecycle_step) hold for a settled stream.
lifecycle_closed_settled :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	ignore_retirement := false,
) -> bool {
	info, found := stream_map_get(&s._streams, handle)
	runtime := receive_runtime(s, handle)

	if !found || runtime == nil || info.state != .Closed || info.grace {
		return false
	}

	life := &runtime._lifecycle
	reset := &life.reset

	if runtime._lifetime != nil || life.command_lifetime != nil {
		return false
	}

	if life.active_command || life.mandatory_hold || !life.receipts_done {
		return false
	}

	if !ignore_retirement &&
	   life.retirement != nil &&
	   !stream_retirement_retired(life.retirement) {
		return false
	}

	if life.outcome.pending && !life.outcome.emitted {
		return false
	}

	if reset.accepted &&
	   !(reset.wire_queued && reset.event_queued && (reset.remote || reset.barrier_queued)) {
		return false
	}

	return !lifecycle_parser_uses(s, handle)
}

// Retires inline the streams that closed by END_STREAM since the last call
// (the stream map's fresh list), each once, in the public call that closed
// it (the feed, the flush, the lifecycle). A clean stream (no reset, grace,
// outcome or command, its receipts done, the parser done with it) takes in
// one step what the sweep's visits would (lifecycle_stream_close_pending,
// lifecycle_reset_progress): its lifetimes go to the disposal, and it leaves
// the fresh list settled, or parked while its last frames are still to be
// written. Nothing visits a parked stream again: its reap checks the
// retirement (connection_reap), and so does the quiescence of a draining
// connection (lifecycle_quiescent). A stream that waits for anything else
// (the application's reads, the parser), or is not clean, joins the sweep.
// One that finds the disposal full waits on the fresh list for the next
// call. The caller holds the busy flag and finishes the disposal after.
lifecycle_retire_closed :: proc(s: ^Connection_State) -> u32 {
	registry := &s._streams

	if registry._fresh_count == 0 {
		return 0
	}

	// The sweep's own guards: it takes no step during a SETTINGS
	// transaction (the fresh list waits for the next call), and an aborted
	// connection's streams are lifecycle_abort_stream's, which visits every
	// stream whatever its place: a fresh one stays fresh until its reap.
	if control_settings_active(s) || s._lifecycle.aborted {
		return 0
	}

	taken := 0
	work: u32

	for handle in registry._fresh[:registry._fresh_count] {
		slot := stream_map_slot(registry, handle)

		// Reaped since it closed.
		if slot == nil {
			taken += 1
			s._lifecycle.retire_visits += 1
			continue
		}

		assert(slot.place == .Fresh)

		if lifecycle_disposal_full(s) {
			break
		}

		taken += 1
		s._lifecycle.retire_visits += 1
		work += 1
		runtime := receive_runtime(s, handle)

		if runtime == nil || !lifecycle_retire_clean(s, handle, runtime) {
			stream_map_sweep_join(registry, handle)
			continue
		}

		if runtime._lifecycle.retirement == nil {
			stream_map_settle(registry, handle)
		} else {
			stream_map_park(registry, handle)
		}
	}

	remaining := registry._fresh_count - taken
	copy(registry._fresh[:remaining], registry._fresh[taken:registry._fresh_count])
	registry._fresh_count = remaining

	return work
}

// The steps of a fresh stream that closed cleanly, taken at once: false, with
// nothing taken but its receipts, when it is not clean or still waits for the
// application or the parser, and is the sweep's.
lifecycle_retire_clean :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	runtime: ^Stream_Runtime,
) -> bool {
	life := &runtime._lifecycle

	if life.reset.accepted || life.outcome.pending || life.active_command || life.mandatory_hold {
		return false
	}

	// Received DATA the application has not read waits, and an empty buffer
	// still allocated is dropped, after which the receipts are done.
	for _ in 0 ..< 2 {
		if life.receipts_done {
			break
		}

		step := lifecycle_receipt_step(s, runtime)

		if step.error != nil || step.status == .Backpressure {
			return false
		}
	}

	if !life.receipts_done || lifecycle_parser_uses(s, handle) {
		return false
	}

	life.close_pending = true

	if life.close_wire_watermark == 0 {
		life.close_wire_watermark = s._output._group
	}

	lifecycle_defer_lifetime(s, &runtime._lifetime)
	lifecycle_defer_lifetime(s, &life.command_lifetime)

	return true
}

// lifecycle_closed_settled but for the stream's retirement, which only its
// last lifetime's release (its frames written) completes.
lifecycle_closed_parkable :: proc(s: ^Connection_State, handle: Stream_Handle) -> bool {
	runtime := receive_runtime(s, handle)

	if runtime == nil || runtime._lifecycle.retirement == nil {
		return false
	}

	return lifecycle_closed_settled(s, handle, ignore_retirement = true)
}

// Whether a closed stream holds nothing a graceful shutdown waits for: no
// lifetime, command or hold, no grace, and its retirement (if any) complete.
// What the sweep's visit checks on an open connection.
lifecycle_stream_quiescent :: proc(s: ^Connection_State, handle: Stream_Handle) -> bool {
	info, found := stream_map_get(&s._streams, handle)
	runtime := receive_runtime(s, handle)

	if !found || runtime == nil || info.state != .Closed || info.grace {
		return false
	}

	life := &runtime._lifecycle

	return(
		runtime._lifetime == nil &&
		life.command_lifetime == nil &&
		!life.active_command &&
		!life.mandatory_hold &&
		(life.retirement == nil || stream_retirement_retired(life.retirement)) \
	)
}

// The quiescence of an open (not aborted) connection, from the streams'
// state: no stream open, and every closed stream quiescent. A settled stream
// is (lifecycle_closed_settled), a parked one once its retirement completed,
// and a fresh one is not yet. Only a draining connection asks
// (lifecycle_step), so the walk over the streams costs nothing per request.
lifecycle_quiescent :: proc(s: ^Connection_State) -> bool {
	registry := &s._streams

	if registry._occupied > registry._closed_count {
		return false
	}

	for index in registry._index[:registry._occupied] {
		slot := registry._slots[index]
		handle := Stream_Handle{ registry._owner_id, index, slot.generation, slot.info.id }

		switch slot.place {
		case .Open, .Fresh:
			return false
		case .Settled:
		case .Sweep, .Parked:
			if !lifecycle_stream_quiescent(s, handle) {
				return false
			}
		}
	}

	return true
}

// Test builds, at the end of every public call that takes lifecycle steps:
// every closed stream has a place and every open one none; every settled
// stream is still settled and every parked one still parkable (a stream
// whose state changed after the sweep stopped visiting it would wait for a
// step nothing takes); the sweep's list holds exactly the streams placed on
// it, in id order; every fresh stream is on the fresh list; and the
// quiescence of an open connection is that of every stream.
lifecycle_check_settled :: proc(s: ^Connection_State) {
	registry := &s._streams
	closed := 0
	on_sweep := 0
	off_sweep := 0

	for index in registry._index[:registry._occupied] {
		slot := registry._slots[index]
		handle := Stream_Handle{ registry._owner_id, index, slot.generation, slot.info.id }
		assert((slot.info.state == .Closed) == (slot.place != .Open), "a stream out of place")

		if slot.info.state == .Closed {
			closed += 1
		}

		switch slot.place {
		case .Open:
		case .Fresh:
			listed := false

			for fresh in registry._fresh[:registry._fresh_count] {
				if fresh == handle {
					listed = true
					break
				}
			}

			assert(listed, "a fresh stream is not on the fresh list")
		case .Sweep:
			_, found := stream_map_sweep_position(registry, slot.info.id)
			assert(found, "a stream placed on the sweep's list is not on it")
			on_sweep += 1
		case .Parked:
			// An aborted connection's sweep visits every stream again
			// (lifecycle_abort_stream), whatever its place.
			if !s._lifecycle.aborted {
				assert(lifecycle_closed_parkable(s, handle), "a parked stream has a step again")
			}

			off_sweep += 1
		case .Settled:
			if !s._lifecycle.aborted {
				assert(lifecycle_closed_settled(s, handle), "a settled stream has a step again")
			}

			off_sweep += 1
		}
	}

	assert(closed == registry._closed_count)
	assert(on_sweep == registry._sweep_count, "the sweep's list holds other streams")
	assert(off_sweep == registry._off_sweep)

	for i in 1 ..< max(registry._sweep_count, 1) {
		previous := registry._slots[registry._sweep[i - 1]].info.id
		next := registry._slots[registry._sweep[i]].info.id
		assert(previous < next, "the sweep's list is out of order")
	}

	if !s._lifecycle.aborted {
		every := registry._occupied == registry._closed_count

		for index in registry._index[:registry._occupied] {
			slot := registry._slots[index]
			handle := Stream_Handle{ registry._owner_id, index, slot.generation, slot.info.id }

			if slot.place == .Fresh || !lifecycle_stream_quiescent(s, handle) {
				every = false
			}
		}

		assert(lifecycle_quiescent(s) == every, "quiescence disagrees with every stream's")
	}
}

lifecycle_command_settle :: proc(s: ^Connection_State, runtime: ^Stream_Runtime) {
	if runtime._lifecycle.active_command {
		assert(s._lifecycle.pending_commands > 0)
		runtime._lifecycle.active_command = false
		s._lifecycle.pending_commands -= 1
	}
}

lifecycle_pending :: proc(s: ^Connection_State) -> bool {
	phase := s._lifecycle.shutdown.phase

	return(
		s._lifecycle.pending_commands > 0 ||
		s._lifecycle.goaway_pending ||
		phase == .Initial ||
		phase == .Barrier ||
		phase == .Final ||
		s._lifecycle.aborted && !s._lifecycle.abort_done \
	)
}

lifecycle_peer_goaway :: proc(s: ^Connection_State, cutoff: u32, code: Error_Code) -> Error {
	if cutoff > MAX_STREAM_ID {
		return .Invalid_Input
	}

	state := &s._lifecycle

	if !state.goaway_pending || cutoff < state.goaway_cutoff {
		state.goaway_cursor = 0
	}

	state.goaway_pending = true
	state.goaway_cutoff = cutoff
	state.goaway_code = code

	return {}
}

// Returns the next occupied wire ID after cursor, without scanning capacity.
lifecycle_next :: proc(s: ^Connection_State, cursor: u32) -> (Stream_Handle, bool) {
	registry := &s._streams
	low, high := 0, registry._occupied

	for low < high {
		middle := low + (high - low) / 2

		if registry._slots[registry._index[middle]].info.id <= cursor {
			low = middle + 1
		} else {
			high = middle
		}
	}

	if low == registry._occupied {
		return {}, false
	}

	index := registry._index[low]
	slot := registry._slots[index]

	return { registry._owner_id, index, slot.generation, slot.info.id }, true
}

lifecycle_goaway_step :: proc(s: ^Connection_State) -> Receive_Step {
	state := &s._lifecycle
	handle, found := lifecycle_next(s, state.goaway_cursor)

	if !found {
		state.goaway_pending = false
		state.goaway_cursor = 0
		return { work_used = 1 }
	}

	runtime := receive_runtime(s, handle)
	info, _ := stream_map_get(&s._streams, handle)

	if handle.stream_id > state.goaway_cutoff &&
	   (handle.stream_id & 1 == 1) == (s._config.role == .Client) &&
	   info.state != .Closed &&
	   !runtime._lifecycle.outcome.emitted {
		if error := lifecycle_command_retain(runtime); error != nil {
			if runtime._lifetime != nil {
				return { work_used = 1, error = error }
			}
		}

		_, error, _ := stream_map_step(&s._streams, handle, .Receive_Reset)
		assert(error == nil)
		life := &runtime._lifecycle
		life.outcome = {
			pending = true,
			reason  = .Peer_Goaway,
			code    = state.goaway_code,
			cutoff  = state.goaway_cutoff,
		}

		life.close_pending = true
			life.receipts_done = false
		if !life.active_command {
			life.active_command = true
			state.pending_commands += 1
		}

		s._send.wake = true
	}

	state.goaway_cursor = handle.stream_id

	return { work_used = 1, status = .Yield }
}

// Begins a graceful shutdown: no new local stream opens, and the connection
// completes once the streams it keeps have ended. With barrier (RFC 9113 6.8)
// it sends GOAWAY with the largest stream ID, a PING, and once the peer
// answered it the final GOAWAY with the last stream it processed, so streams
// the peer opened meanwhile are not lost. Without barrier it sends the final
// GOAWAY at once: for an endpoint whose peer opens no streams, such as a
// client with push disabled, nothing can race it, and the shutdown does not
// wait on the peer's PING answer. A stream the peer opens after that GOAWAY is
// ignored, and the peer sees it as not processed. The HTTP/2 facades in
// shared:async use barrier = false, but for h2_server_shutdown.
connection_shutdown_begin :: proc(c: ^Connection, barrier := true) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	s := c._state

	if s._lifecycle.aborted || s._inbound._terminal != nil {
		return HTTP2_Error.Closed
	}

	if s._lifecycle.shutdown.phase != .None {
		return {}
	}

	if control_settings_active(s) {
		return HTTP2_Error.Limit_Exceeded
	}

	if error := control_mandatory_acquire(s); error != nil {
		return error
	}

	s._lifecycle.shutdown = {
		phase          = .Initial,
		last_stream_id = MAX_STREAM_ID,
	}

	s._lifecycle.shutdown_hold = true
	s._lifecycle.shutdown_barrier = barrier

	return {}
}

connection_shutdown_status :: proc(c: ^Connection) -> (Shutdown_Stats, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	return c._state._lifecycle.shutdown, true
}

// The error code of the GOAWAY this side queued when the connection ended
// (Terminal_Event.code: the peer's violation, or NO_ERROR for a local cause),
// and whether it ended. A role that stops polling events once the connection
// failed still learns what it told the peer.
connection_terminal_code :: proc(c: ^Connection) -> (code: Error_Code, ended: bool) {
	if !connection_valid(c) || c._busy {
		return .No_Error, false
	}

	if c._state._inbound._terminal == nil {
		return .No_Error, false
	}

	return c._state._inbound._terminal_code, true
}

lifecycle_goaway_enqueue :: proc(s: ^Connection_State, cutoff: u32) -> Error {
	if output_control_pending(s, false) {
		return HTTP2_Error.Limit_Exceeded
	}

	payload: [8]u8
	frame_put_u32(payload[:], 0, cutoff)

	return control_enqueue_state(s, { kind = .Goaway, length = 8 }, payload[:])
}

lifecycle_shutdown_step :: proc(s: ^Connection_State) -> Receive_Step {
	state := &s._lifecycle
	shutdown := &state.shutdown

	switch shutdown.phase {
	case .Initial:
		if !state.shutdown_barrier {
			// One GOAWAY with the last stream processed, then drain.
			cutoff := max(s._inbound._last_processed_remote, s._streams._last_remote)

			if error := lifecycle_goaway_enqueue(s, cutoff); error != nil {
				return { status = .Backpressure, reason = .Control }
			}

			if state.shutdown_hold {
				state.shutdown_hold = false
				control_mandatory_release(s)
			}

			shutdown.last_stream_id = cutoff
			shutdown.initial_wire_watermark = s._output._group
			shutdown.final_wire_watermark = s._output._group
			shutdown.phase = .Draining
			state.cursor_id = 0
			state.sweep_quiescent = false
			return { work_used = 1, status = .Yield }
		}

		if error := lifecycle_goaway_enqueue(s, MAX_STREAM_ID); error != nil {
			return { status = .Backpressure, reason = .Control }
		}

		shutdown.initial_wire_watermark = s._output._group
		shutdown.phase = .Barrier
		return { work_used = 1, status = .Yield }
	case .Barrier:
		if error := lifecycle_barrier(s); error != nil {
			return { status = .Backpressure, reason = .Control }
		}

		shutdown.phase = .Final

		if state.shutdown_hold {
			state.shutdown_hold = false
			control_mandatory_release(s)
		}

		return { work_used = 1, status = .Yield }
	case .Final:
		if !control_checkpoint_after(s, shutdown.initial_wire_watermark) {
			return { status = .Ready }
		}

		cutoff := max(s._inbound._last_processed_remote, s._streams._last_remote)

		if error := lifecycle_goaway_enqueue(s, cutoff); error != nil {
			return { status = .Backpressure, reason = .Control }
		}

		shutdown.last_stream_id = cutoff
		shutdown.final_wire_watermark = s._output._group
		shutdown.phase = .Draining
		state.cursor_id = 0
		state.sweep_quiescent = false
		return { work_used = 1, status = .Yield }
	case .None, .Draining, .Complete, .Aborted:
	}

	return { status = .Ready }
}

// Ends the connection as a connection error the driver decided on (for example
// its own rate policy). The engine queues GOAWAY with the last processed
// stream and code behind any frame already in its output, then publishes a
// Terminal_Event, exactly as for an error it detected itself. The driver
// keeps flushing output until it is empty and then closes the transport.
// connection_abort, by contrast, writes nothing further. The Terminal_Event
// carries code as its error and its GOAWAY code; for No_Error, which names no
// fault, the error is HTTP2_Error.Closed.
connection_fail :: proc(c: ^Connection, code: Error_Code) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	s := c._state

	if s._lifecycle.aborted || s._inbound._terminal != nil {
		return HTTP2_Error.Closed
	}

	c._busy = true
	// Every stream the application was shown may have been acted on, so the
	// peer must not be told it can retry any of them.
	s._inbound._last_processed_remote = max(
		s._inbound._last_processed_remote,
		s._streams._last_remote,
	)
	receive_terminal(s, flow_peer_error(code, 0))

	// Queue what fits now; a full control queue or event ring is retried by
	// the next connection_feed.
	for _ in 0 ..< 2 {
		if step := receive_terminal_step(s); step.status != .Yield {
			break
		}
	}

	s._send.wake = true
	lifecycle_disposal_finish(c)

	return {}
}

// Restores up to tokens of the Limits.unproductive_frames budget, never above
// the limit. The driver calls this from its own clock.
connection_unproductive_refill :: proc(c: ^Connection, tokens: int) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	if tokens < 0 {
		return .Invalid_Input
	}

	r := &c._state._inbound
	limit := c._state._config.limits.unproductive_frames
	r._unproductive_left =
		limit if tokens > limit - r._unproductive_left else r._unproductive_left + tokens

	return {}
}

connection_abort :: proc(c: ^Connection, cause: Error = HTTP2_Error.Closed) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	if cause == nil {
		return .Invalid_Input
	}

	s := c._state

	if s._lifecycle.aborted {
		return {}
	}

	c._busy = true
	state := &s._lifecycle
	state.aborted = true
	state.abort_cause = cause
	state.shutdown.phase = .Aborted

	if state.shutdown_hold {
		state.shutdown_hold = false
		control_mandatory_release(s)
	}

	state.cursor_id = 0
	state.sweep_quiescent = false
	// Stop decoder borrows before moving their pool owners into deferred cleanup.
	continuation_abort(s)
	lifecycle_defer_lifetime(s, &s._inbound._header_input.primary_lifetime)
	lifecycle_defer_lifetime(s, &s._inbound._header_input.related_lifetime)
	s._inbound._header_input = {}
	control_settings_cancel(s)

	if s._inbound._credit.lifetime != nil {
		lifecycle_defer_lifetime(s, &s._inbound._credit.lifetime)
	}

	s._inbound._credit = {}
	s._inbound._discard_credit = 0
	s._inbound._held_sweep = false
	s._inbound._terminal = cause
	s._inbound._terminal_code = .No_Error
	s._inbound._terminal_scope = .Local
	s._inbound._goaway_pending = false
	s._inbound._terminal_event_pending = true
	s._inbound._phase = .Terminal
	s._send.wake = true
	lifecycle_disposal_finish(c)

	return {}
}

lifecycle_abort_output :: proc(s: ^Connection_State) -> Receive_Step {
	output := &s._output

	if output._count == 0 {
		return {}
	}

	if output._borrowed {
		return { status = .Backpressure, reason = .Output }
	}

	entry := output._entries[output._head]
	output_entry_note(s, &entry, -1)
	if entry.control {
		output._control -= 1
	}

	output._entries[output._head] = {}
	output._head = (output._head + 1) % len(output._entries)
	output._count -= 1
	lifecycle_defer_body(s, &entry.backing)
	lifecycle_defer_lifetime(s, &entry._lifetime)
	lifecycle_defer_lifetime(s, &entry.related_lifetime)

	return { work_used = 1, status = .Yield }
}

lifecycle_abort_stream :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	runtime: ^Stream_Runtime,
) -> Receive_Step {
	info, _ := stream_map_get(&s._streams, handle)
	life := &runtime._lifecycle

	if runtime._promise.decision == .Pending {
		runtime._promise.decision = .Declined
	}

	if life.mandatory_hold {
		lifecycle_unhold(s, runtime)
		return { work_used = 1, status = .Yield }
	}

	if info.state != .Closed {
		if runtime._lifetime != nil {
			if error := lifecycle_command_retain(runtime); error != nil {
				return { work_used = 1, error = error }
			}
		}

		_, error, _ := stream_map_step(&s._streams, handle, .Receive_Reset)
		assert(error == nil)
			life.receipts_done = false
		life.close_pending = true
		lifecycle_unhold(s, runtime)
		return { work_used = 1, status = .Yield }
	}

	if !life.receipts_done {
		// The connection is aborted: no credit goes back.
		_ = receive_buffer_clear(s, &runtime._receive_buffer)
		life.receipts_done = true
		return { work_used = 1, status = .Yield }
	}

	if runtime._lifetime != nil || life.command_lifetime != nil {
		lifecycle_defer_lifetime(s, &runtime._lifetime)
		lifecycle_defer_lifetime(s, &life.command_lifetime)
		lifecycle_command_settle(s, runtime)
		lifecycle_unhold(s, runtime)
		return { work_used = 1, status = .Yield }
	}

	life.outcome.pending = false
	lifecycle_command_settle(s, runtime)

	return { status = .Ready }
}

// Explicit calls may discover normal closed streams. Idle Feed uses pending()
// and therefore never creates a metadata sweep just to poll for input.
lifecycle_step :: proc(s: ^Connection_State, work: u32) -> Receive_Step {
	result := Receive_Step {
		status = .Ready,
	}

	if lifecycle_disposal_pending(s) {
		return { status = .Yield }
	}

	for result.work_used < work {
		remaining := work - result.work_used

		if control_settings_active(s) {
			result.status = .Backpressure
			result.reason = .Control
			return result
		}

		if !s._lifecycle.aborted && control_credit_active(s) {
			step := control_credit_step(s, remaining)
			result.work_used += step.work_used

			if step.error != nil || step.status == .Backpressure {
				result.error, result.scope = step.error, step.scope
				result.status = step.status
				result.reason = step.reason
				return result
			}

			if step.work_used > 0 {
				result.status = .Yield
				return result
			}
		}

		if s._lifecycle.aborted && s._output._count > 0 {
			step := lifecycle_abort_output(s)
			result.work_used += step.work_used
			result.status = step.status
			result.reason = step.reason
			return result
		}

		if s._lifecycle.goaway_pending && !s._lifecycle.aborted {
			step := lifecycle_goaway_step(s)
			result.work_used += step.work_used

			if step.error != nil {
				result.error, result.scope = step.error, step.scope
				return result
			}

			continue
		}

		step := lifecycle_shutdown_step(s)

		if step.work_used > 0 || step.status == .Backpressure || step.error != nil {
			result.work_used += step.work_used
			result.status = step.status
			result.reason = step.reason
			result.error, result.scope = step.error, step.scope
			return result
		}

		// An abort ends every stream; otherwise only a closed stream has a
		// step to take, and the sweep walks those alone: those it has not
		// settled (lifecycle_closed_settled), not the ones that only wait
		// for their reap.
		handle: Stream_Handle
		found: bool

		if s._lifecycle.aborted {
			handle, found = lifecycle_next(s, s._lifecycle.cursor_id)
		} else {
			handle, found = stream_map_sweep_after(&s._streams, s._lifecycle.cursor_id)
		}

		if !found {
			s._lifecycle.cursor_id = 0

			if s._streams._occupied == 0 {
				s._lifecycle.sweep_quiescent = true
			}

			// An open connection's quiescence is taken from the streams'
			// state, not from this pass's visits: the settled and parked
			// streams are off the sweep's list, and a stream may close
			// behind the cursor while a pass spans several calls. Only a
			// draining connection reads it.
			if !s._lifecycle.aborted {
				s._lifecycle.sweep_quiescent =
					s._lifecycle.shutdown.phase == .Draining && lifecycle_quiescent(s)
			}

			if s._lifecycle.aborted {
				// Terminal Flush owns the same bounded, callback-safe source disposal.
				flushed, dispose, has_dispose := output_flush(s, remaining)
				result.work_used += flushed.work_used

				if has_dispose {
					lifecycle_defer_body(s, &dispose)
					result.status = .Yield
					return result
				}

				s._lifecycle.abort_done =
					s._lifecycle.sweep_quiescent &&
					s._lifecycle.pending_commands == 0 &&
					(flushed.status == .Ready || flushed.error != nil)

				if !s._lifecycle.abort_done {
					result.status = .Yield
				}

			} else if s._lifecycle.shutdown.phase == .Draining &&
			   s._lifecycle.sweep_quiescent &&
			   s._streams._active == 0 &&
			   s._streams._reserved == 0 &&
			   s._output._count == 0 &&
			   s._events._count == 0 &&
			   !lifecycle_unread_any(s) &&
			   !s._inbound._block._active {
				s._lifecycle.shutdown.phase = .Complete
			}

			// A command whose stream has a field block in flight waits for
			// the peer's CONTINUATION: a reset, or the close of a stream
			// that ended while a block the peer may not send was still
			// being read. Once every step it can take without that is
			// taken, more turns would do nothing for it, and it alone is no
			// reason to ask for another. The block of a PUSH_PROMISE is in
			// flight for two streams: the promised one and its parent.
			waiting := 0

			if block := &s._inbound._block; block._active {
				candidates := [2]Stream_Handle{ block._input.stream, block._input.related_stream }

				for candidate, i in candidates {
					if candidate == (Stream_Handle{}) || i == 1 && candidate == candidates[0] {
						continue
					}

					runtime := receive_runtime(s, candidate)

					if runtime == nil {
						continue
					}

					life := &runtime._lifecycle
					settled := life.receipts_done

					if life.reset.accepted {
						settled =
							life.reset.wire_queued &&
							(life.reset.remote || life.reset.barrier_queued) &&
							life.reset.event_queued
					}

					if life.active_command &&
					   settled &&
					   !(life.outcome.pending && !life.outcome.emitted) &&
					   lifecycle_parser_uses(s, candidate) {
						waiting += 1
					}
				}
			}

			if s._lifecycle.pending_commands > waiting || s._lifecycle.goaway_pending {
				result.status = .Yield
			}

			return result
		}

		if s._lifecycle.cursor_id == 0 {
			s._lifecycle.sweep_quiescent = true
		}

		s._lifecycle.cursor_id = handle.stream_id
		runtime := receive_runtime(s, handle)
		info, _ := stream_map_get(&s._streams, handle)

		if s._lifecycle.aborted {
			step = lifecycle_abort_stream(s, handle, runtime)
		} else if info.state == .Closed {
			// A closed stream is a pending command until its checkpoint is
			// queued (grace) and its lifetimes are released.
			life := &runtime._lifecycle
			unsettled :=
				info.grace && !life.reset.barrier_queued ||
					runtime._lifetime != nil ||
					life.command_lifetime != nil
			if unsettled && !life.active_command {
				runtime._lifecycle.active_command = true
				s._lifecycle.pending_commands += 1
			}

			lifecycle_stream_close_pending(s, handle)

			if lifecycle_disposal_full(s) {
				result.work_used += 1
				result.status = .Yield
				return result
			}

			step = lifecycle_reset_progress(s, handle)
		} else {
			step = {}
		}

		current, _ := stream_map_get(&s._streams, handle)

		if current.state != .Closed ||
		   runtime._lifetime != nil ||
		   runtime._lifecycle.command_lifetime != nil ||
		   runtime._lifecycle.active_command ||
		   runtime._lifecycle.mandatory_hold {
			s._lifecycle.sweep_quiescent = false
		}

		if !s._lifecycle.aborted &&
		   (current.grace ||
				runtime._lifecycle.retirement != nil &&
					!stream_retirement_retired(runtime._lifecycle.retirement)) {
			s._lifecycle.sweep_quiescent = false
		}

		if s._lifecycle.aborted && !runtime._lifecycle.receipts_done {
			s._lifecycle.sweep_quiescent = false
		}

		if !s._lifecycle.aborted && step.error == nil && lifecycle_closed_settled(s, handle) {
			stream_map_settle(&s._streams, handle)
		}

		result.work_used += max(u32(1), step.work_used)

		if step.error != nil {
			result.error, result.scope = step.error, step.scope
			return result
		}

		if lifecycle_disposal_full(s) {
			result.status = .Yield
			return result
		}

		if step.status == .Backpressure {
			result.status = step.status
			result.reason = step.reason
			return result
		}
	}

	result.status = .Yield

	return result
}

connection_lifecycle :: proc(c: ^Connection, work: u32 = 0) -> Lifecycle_Result {
	if !connection_valid(c) || c._busy {
		return { error = .Invalid_State }
	}

	if work > MAX_LOCAL_ITEMS {
		return { error = .Invalid_Input }
	}

	s := c._state
	budget := work

	if budget == 0 {
		budget = u32(s._config.limits.work_per_feed)
	}

	c._busy = true
	retired := lifecycle_retire_closed(s)
	step := lifecycle_step(s, budget)
	// The closed streams waiting for their reap count a unit each, up to the
	// budget, as when the sweep visited them: the work wakes the output and
	// tells the caller to reap.
	used := min(step.work_used + retired + u32(s._streams._off_sweep), budget)

	if used > 0 {
		s._send.wake = true
	}

	result := Lifecycle_Result{ used, step.status, step.reason, step.error }
	lifecycle_disposal_finish(c)

	when ODIN_TEST {
		lifecycle_check_settled(s)
	}

	return result
}

// Synchronous configured-cap quiescence checks and sorted-index compaction.
// This operation deliberately makes no Feed/Lifecycle work1 deadline claim.
connection_reap :: proc(c: ^Connection, handle: Stream_Handle) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	s := c._state
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return .Invalid_Input
	}

	info, _ := stream_map_get(&s._streams, handle)
	life := &runtime._lifecycle

	if info.state != .Closed { return .Invalid_State }
	if control_settings_active(s) { return .Invalid_State }
	if lifecycle_disposal_pending(s) { return .Invalid_State }
	if lifecycle_parser_uses(s, handle) { return .Invalid_State }

	if info.grace {
		if !s._lifecycle.aborted && !control_checkpoint_after(s, life.close_wire_watermark) {
			return .Invalid_State
		}
	}

	if runtime._lifetime != nil { return .Invalid_State }
	if life.command_lifetime != nil { return .Invalid_State }
	if life.mandatory_hold { return .Invalid_State }
	if life.outcome.pending { return .Invalid_State }
	if life.active_command { return .Invalid_State }
	if runtime._send_queue._count > 0 { return .Invalid_State }

	if life.retirement != nil && !stream_retirement_retired(life.retirement) {
		return .Invalid_State
	}

	if runtime._promise.decision == .Pending {
		return .Invalid_State
	}

	// The application reads, or drops (connection_read_drop), what it holds.
	if runtime._receive_buffer._bytes > 0 {
		return .Invalid_State
	}

	if s._inbound._credit.phase != .Idle && s._inbound._credit.stream == handle {
		return .Invalid_State
	}

	for i in 0 ..< s._output._count {
		entry := &s._output._entries[(s._output._head + i) % len(s._output._entries)]

		if entry.stream == handle { return .Invalid_State }
		if entry.related_stream == handle { return .Invalid_State }
		if entry.header.stream_id == handle.stream_id { return .Invalid_State }
	}

	// A no-cell failed admission still cannot skip queued scalar facts.
	for i in 0 ..< s._events._count {
		event := &s._events._slots[(s._events._head + i) % len(s._events._slots)]
		#partial switch value in event.payload {
		case Reset_Event:
			if value.stream == handle {
				return .Invalid_State
			}
		case Stream_End_Event:
			if value.stream == handle {
				return .Invalid_State
			}
		case Not_Processed_Event:
			if value.stream == handle {
				return .Invalid_State
			}
		case Headers_Event:
			if value.stream == handle {
				return .Invalid_State
			}
		case Data_Event:
			if value.stream == handle {
				return .Invalid_State
			}
		case Promise_Event:
			if value.parent == handle || value.promised_stream_id == handle.stream_id {
				return .Invalid_State
			}
		}
	}

	c._busy = true

	if info.grace {
		grace_error := stream_map_end_grace(&s._streams, handle)
		assert(grace_error == nil)
	}

	error := stream_map_reap(&s._streams, handle)
	assert(error == nil)
	witness := life.retirement
	runtime._lifecycle = {}
	runtime._promise = {}
	runtime._handle = {}
	runtime._send = {}
	runtime._send_message = {}
	runtime._receive_message = {}
	runtime._send_window = 0
	runtime._receive_window = 0
	_ = receive_buffer_clear(s, &runtime._receive_buffer)
	// The record waits for reuse without a send ring (on demand, empty now).
	_ = owned_queue_trim(&runtime._send_queue)
	runtime._receive_held = 0
	runtime._receive_grown = 0
	s._send.wake = true
	c._busy = false
	stream_retirement_release(&witness)

	return {}
}

// Every retained pointer owns one reference. Copies are invalid aliases.
// Final release is thread safe; the cell never points back to a Connection.
Stream_Lifetime :: struct {
	_mu:                    sync.Mutex,
	_references:            u64,
	_allocator:             mem.Allocator,
	_lease:                 budget.Lease,
	_scope:                 budget.Scope,
	_retirement:            ^Stream_Retirement,
	_admitted, _activating: bool,
}

// This owner carries metadata only. It never holds stream admission or a
// Connection pointer, and can survive the tracked cell and its Resources.
Stream_Retirement :: struct {
	_mu:         sync.Mutex,
	_references: u64,
	_retired:    bool,
	_allocator:  mem.Allocator,
}

// Keep typed budget failures in tracked mode instead of flattening a managed
// allocator's rejection into its ordinary Allocator_Error interface.
stream_lifetime_storage :: proc(
	$T: typeid,
	allocator: mem.Allocator,
	binding: budget.Binding,
) -> (^T, Error) {
	if binding != (budget.Binding{}) {
		storage, error := budget.allocate(binding, size_of(T), align_of(T))

		if error != nil {
			return nil, resource_error(error)
		}

		return cast(^T)raw_data(storage), {}
	}

	storage, allocation := stream_metadata_allocate(T, 1, allocator)

	if allocation != nil {
		return nil, allocation
	}

	return &storage[0], {}
}

stream_lifetime_create_tracked :: proc(
	resources: ^Resources,
	admitted: bool,
) -> (
	^Stream_Lifetime,
	^Stream_Retirement,
	Error,
) {
	allocator := resources_allocator(resources)

	if allocator.procedure == nil {
		return nil, nil, .Invalid_State
	}

	binding, original_scope := resources._binding, resources._scope
	scope: budget.Scope
	if original_scope != (budget.Scope{}) {
		retained, error := budget.retain_scope(original_scope)

		if error != .None {
			return nil, nil, error
		}

		scope = retained
	}

	lease: budget.Lease
	if admitted && scope != (budget.Scope{}) {
		acquired, error := budget.reserve(scope, { streams = 1 })

		if error != .None {
			budget.release_scope(&scope)
			return nil, nil, error
		}

		lease = acquired
	}

	witness, error := stream_lifetime_storage(Stream_Retirement, allocator, binding)

	if error != nil {
		budget.release(&lease)
		budget.release_scope(&scope)
		return nil, nil, error
	}

	witness._references = 1
	witness._allocator = allocator
	cell, cell_error := stream_lifetime_storage(Stream_Lifetime, allocator, binding)

	if cell_error != nil {
		stream_retirement_release(&witness)
		budget.release(&lease)
		budget.release_scope(&scope)
		return nil, nil, cell_error
	}

	// Publication owns one runtime witness ref and one independent cell ref.
	witness._references = 2
	cell._references = 1
	cell._allocator = allocator
	cell._scope = scope
	cell._lease = lease
	cell._retirement = witness
	cell._admitted = admitted
	return cell, witness, {}
}

// Move-only admission reservation. A successful prepare leaves the cell
// reserved; commit attaches the lease, while cancel restores retryable state.
Stream_Activation :: struct {
	cell:   ^Stream_Lifetime,
	lease:  budget.Lease,
	active: bool,
}

stream_lifetime_activation_prepare :: proc(cell: ^Stream_Lifetime) -> (Stream_Activation, Error) {
	if cell == nil {
		return {}, .Invalid_State
	}

	sync.mutex_lock(&cell._mu)

	if cell._references == 0 || cell._retirement == nil || cell._admitted || cell._activating {
		sync.mutex_unlock(&cell._mu)
		return {}, .Invalid_State
	}

	if cell._references == max(u64) {
		sync.mutex_unlock(&cell._mu)
		return {}, HTTP2_Error.Limit_Exceeded
	}

	cell._references += 1
	cell._activating = true
	scope := cell._scope
	sync.mutex_unlock(&cell._mu)
	lease: budget.Lease

	if scope != (budget.Scope{}) {
		acquired, error := budget.reserve(scope, { streams = 1 })

		if error != .None {
			failure: Error = error

			sync.mutex_lock(&cell._mu)
			cell._activating = false
			sync.mutex_unlock(&cell._mu)
			temporary := cell
			stream_lifetime_release(&temporary)
			return {}, failure
		}

		lease = acquired
	}

	return { cell, lease, true }, {}
}

// All preflight is complete. The caller must keep another cell owner (the
// already retained wire/parser owner at the compression commit frontier).
// Removing the temporary ref under the lock cannot run a disposal callback.
stream_lifetime_activation_commit :: proc(owner: ^Stream_Activation) {
	assert(owner != nil && owner.active && owner.cell != nil)
	guard := owner^
	owner^ = {}
	cell := guard.cell
	sync.mutex_lock(&cell._mu)
	assert(cell._references > 1 && cell._activating && !cell._admitted)
	cell._lease = guard.lease
	cell._admitted = true
	cell._activating = false
	cell._references -= 1
	sync.mutex_unlock(&cell._mu)
}

// A final temporary-reference release may dispose the cell and witness or free
// a Connection via callbacks. The caller clears its busy guard first and must
// not access that Connection afterward.
stream_lifetime_activation_cancel :: proc(owner: ^Stream_Activation) {
	if owner == nil || !owner.active {
		return
	}

	guard := owner^
	owner^ = {}
	cell := guard.cell
	assert(cell != nil)
	sync.mutex_lock(&cell._mu)
	assert(cell._activating && !cell._admitted)
	cell._activating = false
	sync.mutex_unlock(&cell._mu)
	budget.release(&guard.lease)
	stream_lifetime_release(&cell)
}

stream_lifetime_retain :: proc(cell: ^Stream_Lifetime) -> (^Stream_Lifetime, Error) {
	if cell == nil {
		return nil, {}
	}

	sync.mutex_lock(&cell._mu)

	if cell._references == 0 || cell._references == max(u64) {
		sync.mutex_unlock(&cell._mu)
		return nil, HTTP2_Error.Limit_Exceeded
	}

	cell._references += 1
	sync.mutex_unlock(&cell._mu)

	return cell, {}
}

stream_lifetime_release :: proc(owner: ^^Stream_Lifetime) {
	if owner == nil || owner^ == nil {
		return
	}

	cell := owner^
	owner^ = nil
	sync.mutex_lock(&cell._mu)
	assert(cell._references > 0)
	cell._references -= 1
	final := cell._references == 0
	allocator, lease, scope, witness := cell._allocator, cell._lease, cell._scope, cell._retirement
	sync.mutex_unlock(&cell._mu)

	if final {
		// Keep the cell's witness ref through every physical/admission callback.
		// Such a callback may free the runtime and release its other witness ref.
		free(cell, allocator)
		budget.release(&lease)
		budget.release_scope(&scope)

		if witness != nil {
			sync.mutex_lock(&witness._mu)
			witness._retired = true
			sync.mutex_unlock(&witness._mu)
			stream_retirement_release(&witness)
		}
	}
}

stream_retirement_release :: proc(owner: ^^Stream_Retirement) {
	if owner == nil || owner^ == nil {
		return
	}

	source := owner^
	owner^ = nil
	sync.mutex_lock(&source._mu)
	assert(source._references > 0)
	source._references -= 1
	final := source._references == 0
	allocator := source._allocator
	sync.mutex_unlock(&source._mu)

	if final {
		free(source, allocator)
	}
}

stream_retirement_retired :: proc(source: ^Stream_Retirement) -> bool {
	if source == nil {
		return false
	}

	sync.mutex_lock(&source._mu)
	retired := source._retired
	sync.mutex_unlock(&source._mu)

	return retired
}

Pool_Slot_State :: enum {
	Free,
	Owned,
	Returning,
	Retired,
}

Header_Pool_Slot :: struct {
	section:    hpack.Field_Section,
	lifetime:   ^Stream_Lifetime,
	generation: u64,
	next:       int,
	state:      Pool_Slot_State,
}

Data_Pool_Slot :: struct {
	buffer:     Owned_Buffer,
	lifetime:   ^Stream_Lifetime,
	generation: u64,
	next:       int,
	state:      Pool_Slot_State,
}

// Stable initialized sections never relocate. Data metadata is fixed; actual
// chunks enter only by checked whole-owner admission. One ref per checked-out
// slot keeps this cell alive through recycling and arbitrary disposal callbacks.
Detached_Pool :: struct {
	_mu:                                                      sync.Mutex,
	_references:                                              u64,
	_closing:                                                 bool,
	_resources:                                               Resources,
	_headers:                                                 []Header_Pool_Slot,
	_data:                                                    []Data_Pool_Slot,
	_header_free, _data_free:                                 int,
	_headers_used, _data_used, _data_bytes, _data_byte_limit: int,
	// A header section is initialized (its storage allocated) the first time
	// its slot is acquired, with these limits, and kept until the pool goes.
	_header_limits:                                           hpack.Limits,
}

Detached_Pool_Stats :: struct {
	header_capacity, data_capacity, headers_used, data_used, backing_bytes, byte_limit: int,
	references:                                                                         u64,
}

Headers_Owner :: struct {
	_pool:       ^Detached_Pool,
	_slot:       u32,
	_generation: u64,
}

Incoming_Data :: struct {
	_pool:       ^Detached_Pool,
	_slot:       u32,
	_generation: u64,
}

detached_pool_create :: proc(
	header_capacity, data_capacity: int,
	limits: hpack.Limits,
	scope: budget.Scope = {},
	allocator := context.allocator,
	data_byte_limit: int = MAX_LOCAL_BYTES,
) -> (
	^Detached_Pool,
	Error,
) {
	if header_capacity < 1 { return nil, HTTP2_Error.Invalid_Config }
	if header_capacity > MAX_LOCAL_ITEMS { return nil, HTTP2_Error.Invalid_Config }
	if data_capacity < 0 { return nil, HTTP2_Error.Invalid_Config }
	if data_capacity > MAX_LOCAL_ITEMS { return nil, HTTP2_Error.Invalid_Config }
	if data_byte_limit < 0 { return nil, HTTP2_Error.Invalid_Config }
	if data_byte_limit > MAX_LOCAL_BYTES { return nil, HTTP2_Error.Invalid_Config }

	if error := hpack.limits_validate(limits); error != nil {
		return nil, HTTP2_Error.Invalid_Config
	}

	temporary: Resources
	if error := resources_init(&temporary, scope, allocator); error != nil {
		return nil, error
	}

	selected := resources_allocator(&temporary)
	storage, allocation := stream_metadata_allocate(Detached_Pool, 1, selected)

	if allocation != nil {
		resources_destroy(&temporary)
		return nil, allocation
	}

	pool := &storage[0]
	pool._header_free = -1
	pool._data_free = -1
	error := resources_init(&pool._resources, scope, selected)

	if error != nil {
		free(pool, selected)
		resources_destroy(&temporary)
		return nil, error
	}

	resources_destroy(&temporary)
	pool._headers, allocation = stream_metadata_allocate(
		Header_Pool_Slot,
		header_capacity,
		selected,
	)
	if allocation == nil {
		pool._data, allocation = stream_metadata_allocate(Data_Pool_Slot, data_capacity, selected)
	}

	if allocation != nil {
		detached_pool_destroy_final(pool)
		return nil, allocation
	}

	// Sections are initialized on first use (detached_pool_headers_acquire):
	// a connection holds the storage of as many as it ever had in use at once,
	// not header_capacity from the start.
	pool._header_limits = limits
	for i in 0 ..< len(pool._headers) {
		pool._headers[i].next = i + 1
	}

	pool._headers[len(pool._headers) - 1].next = -1
	pool._header_free = 0
	for i in 0 ..< len(pool._data) {
		pool._data[i].next = i + 1
	}

	if len(pool._data) > 0 {
		pool._data[len(pool._data) - 1].next = -1
		pool._data_free = 0
	}

	pool._references = 1
	pool._data_byte_limit = data_byte_limit
	return pool, {}
}

detached_pool_release :: proc(owner: ^^Detached_Pool) {
	if owner == nil || owner^ == nil {
		return
	}

	pool := owner^
	owner^ = nil
	sync.mutex_lock(&pool._mu)
	assert(pool._references > 0)
	pool._references -= 1
	final := pool._references == 0

	if final {
		pool._closing = true
	}

	sync.mutex_unlock(&pool._mu)

	if final {
		detached_pool_destroy_final(pool)
	}
}

detached_pool_stats :: proc(pool: ^Detached_Pool) -> (Detached_Pool_Stats, bool) {
	if pool == nil {
		return {}, false
	}

	sync.mutex_lock(&pool._mu)
	defer sync.mutex_unlock(&pool._mu)

	if pool._closing {
		return {}, false
	}

	return {
			len(pool._headers),
			len(pool._data),
			pool._headers_used,
			pool._data_used,
			pool._data_bytes,
			pool._data_byte_limit,
			pool._references,
		},
		true
}

detached_pool_destroy_final :: proc(pool: ^Detached_Pool) {
	headers, data := pool._headers, pool._data
	allocator, binding, scope := pool._resources._allocator, pool._resources._binding,
		pool._resources._scope
	// The constructor can fail before initializing all sections. section_destroy
	// recognizes zero owners. Live slot references make this path unreachable.
	pool^ = {}

	for &slot in headers {
		hpack.section_destroy(&slot.section)
	}

	for &slot in data {
		owned_buffer_destroy(&slot.buffer)
		stream_lifetime_release(&slot.lifetime)
	}

	delete(data, allocator)
	delete(headers, allocator)
	budget.binding_release(&binding)
	budget.release_scope(&scope)
	free(pool, allocator)
}

detached_pool_headers_acquire :: proc(
	pool: ^Detached_Pool,
	lifetime: ^Stream_Lifetime = nil,
) -> (
	Headers_Owner,
	^hpack.Field_Section,
	Error,
) {
	if pool == nil {
		return {}, nil, .Invalid_State
	}

	retained, error := stream_lifetime_retain(lifetime)

	if error != nil {
		return {}, nil, error
	}

	sync.mutex_lock(&pool._mu)
	if pool._closing || pool._references == max(u64) {
		sync.mutex_unlock(&pool._mu)
		stream_lifetime_release(&retained)
		return {}, nil, HTTP2_Error.Limit_Exceeded
	}

	for pool._header_free >= 0 {
		index := pool._header_free
		slot := &pool._headers[index]
		pool._header_free = slot.next

		if slot.generation == max(u64) {
			slot.state = .Retired
			continue
		}

		slot.generation += 1
		slot.state = .Owned
		slot.lifetime = retained
		pool._headers_used += 1
		pool._references += 1
		owner := Headers_Owner{ pool, u32(index), slot.generation }
		section := &slot.section
		sync.mutex_unlock(&pool._mu)
		if !hpack.section_owns(section) {
			// First use of this slot: its storage, outside the pool's lock.
			// The slot is Owned, so no one else touches it meanwhile.
			if failure := hpack.section_init(
				section,
				pool._header_limits,
				pool._resources._allocator,
			);
			   failure != nil {
				sync.mutex_lock(&pool._mu)
				slot.lifetime = nil
				slot.state = .Free
				slot.next = pool._header_free
				pool._header_free = index
				pool._headers_used -= 1
				sync.mutex_unlock(&pool._mu)
				stream_lifetime_release(&retained)
				reference := pool
				detached_pool_release(&reference)
				return {}, nil, allocation_error(failure.(mem.Allocator_Error) or_else .None)
			}
		}

		return owner, section, {}
	}

	sync.mutex_unlock(&pool._mu)
	stream_lifetime_release(&retained)
	return {}, nil, HTTP2_Error.Limit_Exceeded
}

headers_owner_fields :: proc(owner: ^Headers_Owner) -> ([]hpack.Field, bool) {
	if owner == nil || owner._pool == nil {
		return nil, false
	}

	pool := owner._pool
	sync.mutex_lock(&pool._mu)
	defer sync.mutex_unlock(&pool._mu)
	slot := pool_header_slot(pool, owner^)

	if slot == nil {
		return nil, false
	}

	return hpack.section_fields(&slot.section)
}

// headers_owner_fields and what the decoder learnt of them (Header_Decoded).
headers_owner_section :: proc(owner: ^Headers_Owner) -> ([]hpack.Field, Header_Decoded, bool) {
	if owner == nil || owner._pool == nil {
		return nil, {}, false
	}

	pool := owner._pool
	sync.mutex_lock(&pool._mu)
	defer sync.mutex_unlock(&pool._mu)
	slot := pool_header_slot(pool, owner^)

	if slot == nil {
		return nil, {}, false
	}

	fields, ready := hpack.section_fields(&slot.section)
	tokens, _ := hpack.section_tokens(&slot.section)
	decoded := Header_Decoded {
		tokens      = tokens,
		well_formed = hpack.section_well_formed(&slot.section),
	}

	return fields, decoded, ready
}

// An internal decoder borrow must be aborted/completed first. Rejection keeps
// the exact owner alive. Published immutable header owners have no busy decoder.
headers_owner_destroy :: proc(owner: ^Headers_Owner) -> Error {
	if owner == nil || owner._pool == nil {
		return {}
	}

	pool := owner._pool
	identity := owner^
	sync.mutex_lock(&pool._mu)
	slot := pool_header_slot(pool, identity)

	if slot == nil {
		sync.mutex_unlock(&pool._mu)
		return .Invalid_State
	}

	slot.state = .Returning
	section, lifetime := &slot.section, slot.lifetime
	sync.mutex_unlock(&pool._mu)

	if error := hpack.section_reset(section); error != nil {
		sync.mutex_lock(&pool._mu)
		slot.state = .Owned
		sync.mutex_unlock(&pool._mu)
		return .Invalid_State
	}

	owner^ = {}
	stream_lifetime_release(&lifetime)
	sync.mutex_lock(&pool._mu)
	slot.lifetime = nil
	slot.state = .Free
	slot.next = pool._header_free
	pool._header_free = int(identity._slot)
	pool._headers_used -= 1
	sync.mutex_unlock(&pool._mu)
	detached_pool_release(&pool)

	return {}
}

pool_header_slot :: proc(pool: ^Detached_Pool, owner: Headers_Owner) -> ^Header_Pool_Slot {
	if u64(owner._slot) >= u64(len(pool._headers)) {
		return nil
	}

	slot := &pool._headers[owner._slot]

	if slot.state != .Owned || slot.generation != owner._generation {
		return nil
	}

	return slot
}

// Source and its accounting are preserved on rejection. Admitting to the pool
// does not return any flow credit; that separate token belongs to Event_State.
detached_pool_data_acquire :: proc(
	pool: ^Detached_Pool,
	source: ^owned.Chunk,
	lifetime: ^Stream_Lifetime = nil,
	backing: Chunk_Backing = {},
) -> (
	Incoming_Data,
	Error,
) {
	if pool == nil || !owned.valid(source) {
		return {}, .Invalid_Input
	}

	if len(pool._data) > 0 {
		pointer, base := uintptr(source), uintptr(raw_data(pool._data))

		if pointer >= base && pointer - base < uintptr(len(pool._data) * size_of(Data_Pool_Slot)) {
			return {}, .Invalid_Input
		}
	}

	retained, error := stream_lifetime_retain(lifetime)

	if error != nil {
		return {}, error
	}

	sync.mutex_lock(&pool._mu)
	index := -1

	if !pool._closing &&
	   pool._references < max(u64) &&
	   len(source.storage) <= pool._data_byte_limit - pool._data_bytes {
		for pool._data_free >= 0 {
			candidate := pool._data_free
			slot := &pool._data[candidate]
			pool._data_free = slot.next

			if slot.generation == max(u64) {
				slot.state = .Retired
				continue
			}

			index = candidate
			slot.generation += 1
			slot.state = .Returning
			break
		}
	}

	if index < 0 {
		sync.mutex_unlock(&pool._mu)
		stream_lifetime_release(&retained)
		return {}, HTTP2_Error.Limit_Exceeded
	}

	pool._references += 1
	pool._data_used += 1
	pool._data_bytes += len(source.storage)
	scope := pool._resources._scope
	sync.mutex_unlock(&pool._mu)
	lease, previous, failure := owned_chunk_admit(scope, source, backing)

	if failure != nil {
		sync.mutex_lock(&pool._mu)
		slot := &pool._data[index]
		slot.state = .Free
		slot.next = pool._data_free
		pool._data_free = index
		pool._data_used -= 1
		pool._data_bytes -= len(source.storage)
		sync.mutex_unlock(&pool._mu)
		keepalive := pool
		stream_lifetime_release(&retained)
		detached_pool_release(&keepalive)
		return {}, failure
	}

	sync.mutex_lock(&pool._mu)
	slot := &pool._data[index]
	slot.buffer = { source^, lease }
	slot.lifetime = retained
	slot.state = .Owned
	result := Incoming_Data {
		_pool       = pool,
		_slot       = u32(index),
		_generation = slot.generation,
	}

	source^ = {}
	sync.mutex_unlock(&pool._mu)
	budget.release_scope(&previous)
	return result, {}
}

incoming_data_bytes :: proc(owner: ^Incoming_Data) -> ([]u8, bool) {
	if owner == nil || owner._pool == nil {
		return nil, false
	}

	pool := owner._pool
	sync.mutex_lock(&pool._mu)
	defer sync.mutex_unlock(&pool._mu)
	slot := pool_data_slot(pool, owner^)

	if slot == nil {
		return nil, false
	}

	return slot.buffer.chunk.data, true
}

incoming_data_destroy :: proc(owner: ^Incoming_Data) {
	if owner == nil || owner._pool == nil {
		return
	}

	pool := owner._pool
	identity := owner^
	sync.mutex_lock(&pool._mu)
	slot := pool_data_slot(pool, identity)

	if slot == nil {
		sync.mutex_unlock(&pool._mu)
		return
	}

	buffer, lifetime, cost := slot.buffer, slot.lifetime, len(slot.buffer.chunk.storage)
	slot.buffer = {}
	slot.lifetime = nil
	slot.state = .Returning
	sync.mutex_unlock(&pool._mu)
	owner^ = {}
	owned_buffer_destroy(&buffer)
	stream_lifetime_release(&lifetime)
	sync.mutex_lock(&pool._mu)
	slot.state = .Free
	slot.next = pool._data_free
	pool._data_free = int(identity._slot)
	pool._data_used -= 1
	pool._data_bytes -= cost
	sync.mutex_unlock(&pool._mu)
	detached_pool_release(&pool)
}

pool_data_slot :: proc(pool: ^Detached_Pool, owner: Incoming_Data) -> ^Data_Pool_Slot {
	if u64(owner._slot) >= u64(len(pool._data)) {
		return nil
	}

	slot := &pool._data[owner._slot]

	if slot.state != .Owned || slot.generation != owner._generation {
		return nil
	}

	return slot
}

// Exactly one provenance mode for custom chunks: a managed whole allocation,
// an already charged enclosing scope, or physical disposal of the full storage.
// A return-to-pool callback alone is not physical disposal. Normal chunks leave
// this zero, so their allocator must individually free whole backing storage,
// unless allocator_scope names a covering scope already charged for it.
Chunk_Backing :: budget.Chunk_Backing

// Move-only by convention, like owned.Chunk. Byte credit follows physical
// disposal, including after taking a buffer out of a destroyed connection.
Owned_Buffer :: struct {
	chunk:  owned.Chunk,
	_lease: budget.Lease,
}

owned_buffer_destroy :: proc(buffer: ^Owned_Buffer) {
	if buffer == nil {
		return
	}

	chunk, lease := buffer.chunk, buffer._lease
	buffer^ = {}
	owned.destroy(&chunk)
	budget.release(&lease)
}

Owned_Queue :: struct {
	_self:                              ^Owned_Queue,
	_resources:                         Resources,
	// The ring; shorter than _capacity while it grows on demand.
	_slots:                             []Owned_Buffer,
	_head, _count, _bytes, _byte_limit: int,
	_capacity:                          int,
	_closed:                            bool,
}

// The ring a queue that grows on demand starts with; it doubles from there, up
// to its capacity.
OWNED_QUEUE_FIRST_SLOTS :: 2

// on_demand: the ring allocated here is OWNED_QUEUE_FIRST_SLOTS long (at most
// capacity) and doubles as it fills, up to capacity; owned_queue_trim takes it
// back to its first length once empty. A ring that cannot grow when it is full
// is a full queue: the submit is refused with .Limit_Exceeded, as at capacity,
// and succeeds once a buffer left. A stream's send queue is one
// (connection_runtime_reserve): the HTTP/2 facades keep at most two chunks per
// stream, so its first ring is all they use, allocated with the stream record.
// Otherwise the whole ring is allocated here.
owned_queue_init :: proc(
	queue: ^Owned_Queue,
	capacity, byte_limit: int,
	scope: budget.Scope = {},
	allocator := context.allocator,
	on_demand := false,
) -> Error {
	if queue == nil { return HTTP2_Error.Invalid_Config }
	if queue._self != nil { return HTTP2_Error.Invalid_Config }
	if capacity < 0 { return HTTP2_Error.Invalid_Config }
	if capacity > MAX_LOCAL_ITEMS { return HTTP2_Error.Invalid_Config }
	if byte_limit < 0 { return HTTP2_Error.Invalid_Config }
	if byte_limit > MAX_LOCAL_BYTES { return HTTP2_Error.Invalid_Config }

	if error := resources_init(&queue._resources, scope, allocator); error != nil {
		return error
	}

	length := min(capacity, OWNED_QUEUE_FIRST_SLOTS) if on_demand else capacity
	slots, allocation := stream_metadata_allocate(Owned_Buffer, length, queue._resources._allocator)

	if allocation != nil {
		resources_destroy(&queue._resources)
		return allocation
	}

	queue._self = queue
	queue._slots = slots
	queue._capacity = capacity
	queue._byte_limit = byte_limit
	return {}
}

// Moves the queue's buffers, in order, to the front of a ring of size; false,
// and nothing changed, when the allocator refuses it.
owned_queue_resize :: proc(queue: ^Owned_Queue, size: int) -> bool {
	old := queue._slots
	slots, allocation := stream_metadata_allocate(Owned_Buffer, size, queue._resources._allocator)

	if allocation != nil || (size > 0 && slots == nil) {
		return false
	}

	for i in 0 ..< queue._count {
		slots[i] = old[(queue._head + i) % len(old)]
	}

	queue._slots, queue._head = slots, 0
	if len(old) > 0 {
		delete(old, queue._resources._allocator)
	}

	return true
}

// Takes an empty queue's ring back to OWNED_QUEUE_FIRST_SLOTS (at most its
// capacity). False, and nothing done, while it holds a buffer or when the
// shorter ring cannot be allocated (the longer one stays).
owned_queue_trim :: proc(queue: ^Owned_Queue) -> bool {
	if queue == nil || queue._self != queue || queue._count > 0 {
		return false
	}

	first := min(queue._capacity, OWNED_QUEUE_FIRST_SLOTS)

	if len(queue._slots) <= first {
		return true
	}

	return owned_queue_resize(queue, first)
}

// Admission never copies payload. All local checks precede scope rebind; source
// and compression/transport state remain unchanged on rejection. The whole
// backing length, not DATA length, is retained. No flow/delivery credit implied.
owned_queue_submit :: proc(
	queue: ^Owned_Queue,
	source: ^owned.Chunk,
	backing: Chunk_Backing = {},
) -> Error {
	if queue == nil || queue._self != queue || source == nil {
		return .Invalid_State
	}

	if queue._closed {
		return HTTP2_Error.Closed
	}

	if !owned.valid(source) {
		return .Invalid_Input
	}

	if len(queue._slots) > 0 {
		pointer, base := uintptr(source), uintptr(raw_data(queue._slots))

		if pointer >= base && pointer - base < uintptr(len(queue._slots) * size_of(Owned_Buffer)) {
			return .Invalid_Input
		}
	}

	if queue._count == queue._capacity || len(source.storage) > queue._byte_limit - queue._bytes {
		return HTTP2_Error.Limit_Exceeded
	}

	// A full ring shorter than the capacity doubles. One the allocator will
	// not grow now is full for now: the caller waits for a buffer to leave,
	// as for a queue at capacity, rather than failing the stream.
	if queue._count == len(queue._slots) &&
	   !owned_queue_resize(
		queue,
		min(queue._capacity, max(OWNED_QUEUE_FIRST_SLOTS, 2 * len(queue._slots))),
	) {
		return HTTP2_Error.Limit_Exceeded
	}

	lease, previous, error := owned_chunk_admit(queue._resources._scope, source, backing)

	if error != nil {
		return error
	}

	index := (queue._head + queue._count) % len(queue._slots)
	queue._slots[index] = { source^, lease }
	queue._count += 1
	queue._bytes += len(source.storage)
	source^ = {}
	// All queue/source writes precede potentially reentrant metadata disposal.
	budget.release_scope(&previous)

	return {}
}

// Borrow valid until take/release/destroy. Caller serializes all access.
owned_queue_front :: proc(queue: ^Owned_Queue) -> ([]u8, bool) {
	if queue == nil || queue._self != queue || queue._count == 0 {
		return nil, false
	}

	return queue._slots[queue._head].chunk.data, true
}

owned_queue_take :: proc(queue: ^Owned_Queue) -> (Owned_Buffer, bool) {
	if queue == nil || queue._self != queue || queue._count == 0 {
		return {}, false
	}

	index := queue._head
	buffer := queue._slots[index]
	queue._slots[index] = {}
	queue._head = (index + 1) % len(queue._slots)
	queue._count -= 1
	queue._bytes -= len(buffer.chunk.storage)

	return buffer, true
}

owned_queue_destroy :: proc(queue: ^Owned_Queue) {
	if queue == nil || queue._self != queue {
		return
	}

	slots, head, count := queue._slots, queue._head, queue._count
	allocator, binding, scope := queue._resources._allocator, queue._resources._binding,
		queue._resources._scope
	queue^ = {}
	// No queue access after callbacks; even physical owner disposal is safe.
	for offset in 0 ..< count {
		owned_buffer_destroy(&slots[(head + offset) % len(slots)])
	}

	if len(slots) > 0 {
		delete(slots, allocator)
	}

	budget.binding_release(&binding)
	budget.release_scope(&scope)
}

owned_chunk_admit :: proc(
	scope: budget.Scope,
	chunk: ^owned.Chunk,
	backing: Chunk_Backing,
) -> (
	budget.Lease,
	budget.Scope,
	Error,
) {
	lease, previous, error, rejection := budget.admit_chunk(
		scope,
		chunk.storage,
		chunk.allocator,
		chunk.release != nil,
		backing,
	)
	switch error {
	case .None:
	case .Invalid:
		return {}, {}, .Invalid_Input
	case .Budget_Rejected:
		return {}, {}, rejection
	}

	return lease, previous, {}
}

Send_Record_State :: enum {
	Free,
	Reserved,
	Owned,
	Returning,
}

Send_Record :: struct {
	pool:        ^Send_Pool,
	original:    Owned_Buffer,
	lifetime:    ^Stream_Lifetime,
	bytes, next: int,
	state:       Send_Record_State,
}

// Independent stable owner; one reference per admitted/returning record. No
// Connection pointer. Full backing stays counted THROUGH physical callbacks.
Send_Pool :: struct {
	mu:                                 sync.Mutex,
	references:                         u64,
	resources:                          Resources,
	records:                            []Send_Record,
	free_head, used, bytes, byte_limit: int,
}

Send_Stats :: struct {
	retained_chunks, retained_bytes, chunk_limit, byte_limit: int,
	references:                                               u64,
}

send_pool_create :: proc(capacity, byte_limit: int, resources: ^Resources) -> (^Send_Pool, Error) {
	if capacity < 0 { return nil, HTTP2_Error.Invalid_Config }
	if capacity > MAX_LOCAL_ITEMS { return nil, HTTP2_Error.Invalid_Config }
	if byte_limit < 0 { return nil, HTTP2_Error.Invalid_Config }
	if byte_limit > MAX_LOCAL_BYTES { return nil, HTTP2_Error.Invalid_Config }

	allocator := resources_allocator(resources)

	if allocator.procedure == nil {
		return nil, .Invalid_State
	}

	storage, allocation := stream_metadata_allocate(Send_Pool, 1, allocator)

	if allocation != nil {
		return nil, allocation
	}

	pool := &storage[0]
	pool.free_head = -1

	if error := resources_init(&pool.resources, resources._scope, allocator); error != nil {
		free(pool, allocator)
		return nil, error
	}

	pool.records, allocation = stream_metadata_allocate(Send_Record, capacity, allocator)

	if allocation != nil {
		resources_destroy(&pool.resources)
		free(pool, allocator)
		return nil, allocation
	}

	for i in 0 ..< capacity {
		pool.records[i].pool = pool
		pool.records[i].next = i + 1
	}

	if capacity > 0 {
		pool.records[capacity - 1].next = -1
		pool.free_head = 0
	}

	pool.references = 1
	pool.byte_limit = byte_limit

	return pool, {}
}

send_pool_release :: proc(owner: ^^Send_Pool) {
	if owner == nil || owner^ == nil {
		return
	}

	pool := owner^
	owner^ = nil
	sync.mutex_lock(&pool.mu)
	assert(pool.references > 0)
	pool.references -= 1
	final := pool.references == 0
	sync.mutex_unlock(&pool.mu)

	if final {
		assert(pool.used == 0 && pool.bytes == 0)
		records, allocator := pool.records, resources_allocator(&pool.resources)
		delete(records, allocator)
		resources_destroy(&pool.resources)
		free(pool, allocator)
	}
}

send_pool_stats :: proc(pool: ^Send_Pool) -> (Send_Stats, bool) {
	if pool == nil {
		return {}, false
	}

	sync.mutex_lock(&pool.mu)
	stats := Send_Stats{
		pool.used,
		pool.bytes,
		len(pool.records),
		pool.byte_limit,
		pool.references,
	}

	sync.mutex_unlock(&pool.mu)

	return stats, true
}

// The chunks and bytes the pool holds, read without its mutex: each is
// changed under the mutex but also atomically, so a reader on the owner's
// thread sees each whole, though a chunk another thread gives back meanwhile
// may show in one and not yet in the other. send_pool_submit judges the room
// again under the mutex; this is for the producer's hint
// (connection_stream_output).
send_pool_held :: proc(pool: ^Send_Pool) -> (chunks, bytes: int) {
	return sync.atomic_load(&pool.used), sync.atomic_load(&pool.bytes)
}

send_pool_submit :: proc(
	pool: ^Send_Pool,
	queue: ^Owned_Queue,
	source: ^owned.Chunk,
	lifetime: ^Stream_Lifetime,
	backing: Chunk_Backing,
) -> Error {
	if pool == nil || queue == nil || source == nil || !owned.valid(source) {
		return .Invalid_Input
	}

	retained, error := stream_lifetime_retain(lifetime)

	if error != nil {
		return error
	}

	sync.mutex_lock(&pool.mu)
	if pool.free_head < 0 ||
	   len(source.storage) > pool.byte_limit - pool.bytes ||
	   pool.references == max(u64) {
		sync.mutex_unlock(&pool.mu)
		stream_lifetime_release(&retained)
		return HTTP2_Error.Limit_Exceeded
	}

	index := pool.free_head
	record := &pool.records[index]
	pool.free_head = record.next
	sync.atomic_add(&pool.used, 1)
	sync.atomic_add(&pool.bytes, len(source.storage))
	pool.references += 1
	record.state = .Reserved
	record.bytes = len(source.storage)
	record.lifetime = retained
	sync.mutex_unlock(&pool.mu)
	// Caller holds the Connection mutation guard. Provenance/rebind validation
	// can release previous-scope metadata, so it must never run under pool mutex.
	error = owned_queue_submit(queue, source, backing)
	if error != nil {
		sync.mutex_lock(&pool.mu)
		sync.atomic_sub(&pool.used, 1)
		sync.atomic_sub(&pool.bytes, record.bytes)
		record.bytes = 0
		record.lifetime = nil
		record.state = .Free
		record.next = pool.free_head
		pool.free_head = index
		sync.mutex_unlock(&pool.mu)
		stream_lifetime_release(&retained)
		owner := pool
		send_pool_release(&owner)
		return error
	}

	slot := &queue._slots[(queue._head + queue._count - 1) % len(queue._slots)]
	original := slot^
	// The record owns the original lease/provenance exactly once. Replacement
	// is a custom Chunk, not a second lease or a fabricated allocator alias.
	record.original = original
	slot^ = {
		chunk = {
			data = original.chunk.data,
			storage = original.chunk.storage,
			release = send_record_dispose,
			user_data = record,
		},
	}

	sync.mutex_lock(&pool.mu)
	record.state = .Owned
	sync.mutex_unlock(&pool.mu)
	return {}
}

send_record_dispose :: proc(storage: []u8, data: rawptr) {
	record := cast(^Send_Record)data
	pool := record.pool
	sync.mutex_lock(&pool.mu)
	assert(record.state == .Owned)
	assert(
		raw_data(storage) == raw_data(record.original.chunk.storage) &&
		len(storage) == len(record.original.chunk.storage),
	)
	original, lifetime, count := record.original, record.lifetime, record.bytes
	record.original = {}
	record.lifetime = nil
	record.state = .Returning
	sync.mutex_unlock(&pool.mu)
	// Can destroy/free Connection and State. The returning record keeps pool
	// alive and aggregate bytes reserved until this physical callback returns.
	owned_buffer_destroy(&original)
	sync.mutex_lock(&pool.mu)
	sync.atomic_sub(&pool.bytes, count)
	sync.atomic_sub(&pool.used, 1)
	index := int(
		(uintptr(record) - uintptr(raw_data(pool.records))) / uintptr(size_of(Send_Record)),
	)
	record.bytes = 0
	record.state = .Free
	record.next = pool.free_head
	pool.free_head = index
	sync.mutex_unlock(&pool.mu)
	// No record access after it becomes reusable; callback locals own the refs.
	stream_lifetime_release(&lifetime)
	owner := pool
	send_pool_release(&owner)
}
