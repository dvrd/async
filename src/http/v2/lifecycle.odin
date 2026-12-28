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
	shutdown_barrier:                                    bool,
	pending_commands:                                    int,
	abort_cause:                                         Error,
	reset_wire_pending:                                  bool,
	credit_served, credit_waived:                        bool,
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

	if !remote &&
	   !life.mandatory_hold &&
	   s._output._submission._mandatory_holds >= s._options.max_stream_capacity + 1 {
		return HTTP2_Error.Limit_Exceeded, .Local
	}

	if error = lifecycle_command_retain(runtime); error != nil {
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

	inbound := &s._inbound

	if !s._lifecycle.aborted &&
	   inbound._selected_handle == runtime._handle &&
	   inbound._phase == .Data {
		return {}
	}

	life.receipts_done = true

	return { work_used = 1 }
}

lifecycle_unread_any :: proc(s: ^Connection_State) -> bool {
	for runtime in s._runtime {
		if runtime != nil && runtime._receive_buffer._bytes > 0 {
			return true
		}
	}

	return false
}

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
		}
	}

	s._lifecycle.reset_wire_pending = false

	return true
}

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

	if reset.accepted && !reset.remote && !reset.barrier_queued {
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
		error := sink_publish(s, Reset_Event{ handle, handle.stream_id, reset.code, reset.remote })

		if error != nil {
			return { status = .Backpressure, reason = .Events }
		}

		reset.event_queued = true
		return { work_used = 1, status = .Yield }
	}

	if life.outcome.pending && !life.outcome.emitted {
		outcome := life.outcome
		error := sink_publish(
			s,
			Not_Processed_Event{
				handle,
				handle.stream_id,
				outcome.reason,
				outcome.code,
				outcome.cutoff,
			},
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
		if info, found := stream_map_get(&s._streams, handle); found && info.state == .Closed {
			return { work_used = 1, status = .Ready }
		}

		if error, scope := lifecycle_reset_accept(s, handle, code, false); error != nil {
			return { work_used = 1, error = error, scope = scope }
		}

		s._inbound._frame_reset_accepted = true
		return { work_used = 1, status = .Yield }
	}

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

lifecycle_retire_closed :: proc(s: ^Connection_State) -> u32 {
	registry := &s._streams

	if registry._fresh_count == 0 {
		return 0
	}

	if control_settings_active(s) || s._lifecycle.aborted {
		return 0
	}

	taken := 0
	work: u32

	for handle in registry._fresh[:registry._fresh_count] {
		slot := stream_map_slot(registry, handle)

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

lifecycle_retire_clean :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	runtime: ^Stream_Runtime,
) -> bool {
	life := &runtime._lifecycle

	if life.reset.accepted || life.outcome.pending || life.active_command || life.mandatory_hold {
		return false
	}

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

lifecycle_closed_parkable :: proc(s: ^Connection_State, handle: Stream_Handle) -> bool {
	runtime := receive_runtime(s, handle)

	if runtime == nil || runtime._lifecycle.retirement == nil {
		return false
	}

	return lifecycle_closed_settled(s, handle, ignore_retirement = true)
}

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

connection_fail :: proc(c: ^Connection, code: Error_Code) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	s := c._state

	if s._lifecycle.aborted || s._inbound._terminal != nil {
		return HTTP2_Error.Closed
	}

	c._busy = true
	s._inbound._last_processed_remote = max(
		s._inbound._last_processed_remote,
		s._streams._last_remote,
	)
	receive_terminal(s, flow_peer_error(code, 0))

	for _ in 0 ..< 2 {
		if step := receive_terminal_step(s); step.status != .Yield {
			break
		}
	}

	s._send.wake = true
	lifecycle_disposal_finish(c)

	return {}
}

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

			if !s._lifecycle.aborted {
				s._lifecycle.sweep_quiescent =
					s._lifecycle.shutdown.phase == .Draining && lifecycle_quiescent(s)
			}

			if s._lifecycle.aborted {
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
			   s._sink._pending == nil &&
			   !lifecycle_unread_any(s) &&
			   !s._inbound._block._active {
				s._lifecycle.shutdown.phase = .Complete
			}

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
	if !connection_valid(c) || c._busy || !sink_ready(c) {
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

	for s._sink._pending != nil {
		lifecycle_disposal_finish(c)
		sink_deliver(c)
		c._busy = true

		if step.error != nil { break }
		if step.work_used >= budget { break }
		if step.status == .Backpressure && step.reason != .Events { break }

		more := lifecycle_step(s, budget - step.work_used)
		more.work_used += step.work_used
		step = more
	}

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

	if sink_names(s._sink._pending, handle) {
		return .Invalid_State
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
	_ = owned_queue_trim(&runtime._send_queue)
	runtime._receive_held = 0
	runtime._receive_grown = 0
	s._send.wake = true
	c._busy = false
	stream_retirement_release(&witness)

	return {}
}

Stream_Lifetime :: struct {
	_mu:                    sync.Mutex,
	_references:            u64,
	_allocator:             mem.Allocator,
	_lease:                 budget.Lease,
	_scope:                 budget.Scope,
	_retirement:            ^Stream_Retirement,
	_admitted, _activating: bool,
}

Stream_Retirement :: struct {
	_mu:         sync.Mutex,
	_references: u64,
	_retired:    bool,
	_allocator:  mem.Allocator,
	_pairs:      ^budget.Block_Pool,
	_pool:       ^Lifetime_Pool,
}

Lifetime_Pair :: struct {
	lifetime:   Stream_Lifetime,
	retirement: Stream_Retirement,
}

Lifetime_Pool :: struct {
	_mu:         sync.Mutex,
	_references: u64,
	_resources:  Resources,
	_own:        budget.Block_Pool,
	_taken:      int,
}

LIFETIME_PAIR_BYTES ::
	(size_of(Lifetime_Pair) + budget.BLOCK_ALIGNMENT - 1) &~ (budget.BLOCK_ALIGNMENT - 1)
LIFETIME_SPARE_PAIRS :: 8

#assert(LIFETIME_PAIR_BYTES >= size_of(Lifetime_Pair))
#assert(align_of(Lifetime_Pair) <= budget.BLOCK_ALIGNMENT)

lifetime_pool_create :: proc(
	scope: budget.Scope,
	allocator: mem.Allocator,
) -> (
	^Lifetime_Pool,
	Error,
) {
	temporary: Resources
	if error := resources_init(&temporary, scope, allocator); error != nil {
		return nil, error
	}

	selected := resources_allocator(&temporary)
	storage, allocation := stream_metadata_allocate(Lifetime_Pool, 1, selected)

	if allocation != nil {
		resources_destroy(&temporary)
		return nil, allocation
	}

	pool := &storage[0]
	error := resources_init(&pool._resources, scope, selected)
	resources_destroy(&temporary)

	if error != nil {
		free(pool, selected)
		return nil, error
	}

	config := budget.Block_Pool_Config {
		block_bytes = LIFETIME_PAIR_BYTES,
		keep        = LIFETIME_SPARE_PAIRS,
		backing     = selected,
	}

	if budget.block_pool_init(&pool._own, config) != .None {
		resources_destroy(&pool._resources)
		free(pool, selected)
		return nil, HTTP2_Error.Invalid_Config
	}

	pool._references = 1
	return pool, {}
}

lifetime_pair_take :: proc(pairs: ^budget.Block_Pool, pool: ^Lifetime_Pool) -> ^Lifetime_Pair {
	assert(pairs != nil)
	assert(pairs.block_bytes >= size_of(Lifetime_Pair))
	if pool != nil do assert(pairs == &pool._own)
	block, taken := budget.block_take(pairs)

	if taken != nil {
		return nil
	}

	pair := cast(^Lifetime_Pair)block
	pair^ = {}
	pair.retirement._pairs, pair.retirement._pool = pairs, pool

	if pool != nil {
		sync.mutex_lock(&pool._mu)
		assert(pool._references > 0)
		pool._taken += 1
		pool._references += 1
		sync.mutex_unlock(&pool._mu)
	}

	return pair
}

lifetime_pair_give :: proc(pair: ^Lifetime_Pair) {
	pairs, pool := pair.retirement._pairs, pair.retirement._pool
	assert(pairs != nil)
	pair^ = {}
	budget.block_give(pairs, cast([^]u8)pair)

	if pool == nil {
		return
	}

	sync.mutex_lock(&pool._mu)
	assert(pool._taken > 0)
	assert(pool._references > u64(0))
	pool._taken -= 1
	pool._references -= 1
	final := pool._references == 0
	sync.mutex_unlock(&pool._mu)

	if final {
		lifetime_pool_destroy_final(pool)
	}
}

lifetime_pool_release :: proc(owner: ^^Lifetime_Pool) {
	if owner == nil || owner^ == nil {
		return
	}

	pool := owner^
	owner^ = nil
	sync.mutex_lock(&pool._mu)
	assert(pool._references > 0)
	pool._references -= 1
	final := pool._references == 0
	sync.mutex_unlock(&pool._mu)

	if final {
		lifetime_pool_destroy_final(pool)
	}
}

lifetime_pool_taken :: proc(pool: ^Lifetime_Pool) -> int {
	sync.mutex_lock(&pool._mu)
	defer sync.mutex_unlock(&pool._mu)
	return pool._taken
}

lifetime_pool_destroy_final :: proc(pool: ^Lifetime_Pool) {
	assert(pool._taken == 0)
	budget.block_pool_destroy(&pool._own)
	allocator, binding, scope := pool._resources._allocator, pool._resources._binding,
		pool._resources._scope
	pool^ = {}
	budget.binding_release(&binding)
	budget.release_scope(&scope)
	free(pool, allocator)
}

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

connection_lifetime_create :: proc(
	s: ^Connection_State,
	admitted: bool,
) -> (
	^Stream_Lifetime,
	^Stream_Retirement,
	Error,
) {
	assert(s._pairs != nil)
	return stream_lifetime_create_tracked(&s._resources, admitted, s._pairs, s._cells)
}

stream_lifetime_create_tracked :: proc(
	resources: ^Resources,
	admitted: bool,
	pairs: ^budget.Block_Pool = nil,
	pool: ^Lifetime_Pool = nil,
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

	witness: ^Stream_Retirement
	cell: ^Stream_Lifetime

	if pairs != nil {
		pair := lifetime_pair_take(pairs, pool)

		if pair == nil {
			budget.release(&lease)
			budget.release_scope(&scope)
			return nil, nil, HTTP2_Error.Limit_Exceeded
		}

		witness, cell = &pair.retirement, &pair.lifetime
	} else {
		error: Error
		witness, error = stream_lifetime_storage(Stream_Retirement, allocator, binding)

		if error != nil {
			budget.release(&lease)
			budget.release_scope(&scope)
			return nil, nil, error
		}

		witness._references = 1
		witness._allocator = allocator
		cell, error = stream_lifetime_storage(Stream_Lifetime, allocator, binding)

		if error != nil {
			stream_retirement_release(&witness)
			budget.release(&lease)
			budget.release_scope(&scope)
			return nil, nil, error
		}
	}

	witness._references = 2
	cell._references = 1
	cell._allocator = allocator
	cell._scope = scope
	cell._lease = lease
	cell._retirement = witness
	cell._admitted = admitted
	return cell, witness, {}
}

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
	pooled := witness != nil && witness._pairs != nil
	sync.mutex_unlock(&cell._mu)

	if final {
		if !pooled {
			free(cell, allocator)
		}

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
	allocator, pooled := source._allocator, source._pairs != nil
	sync.mutex_unlock(&source._mu)

	if !final {
		return
	}

	if pooled {
		lifetime_pair_give(container_of(source, Lifetime_Pair, "retirement"))
		return
	}

	free(source, allocator)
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
	borrowed:   []u8,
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

Detached_Pool :: struct {
	_mu:                                                      sync.Mutex,
	_references:                                              u64,
	_closing:                                                 bool,
	_resources:                                               Resources,
	_headers:                                                 []Header_Pool_Slot,
	_data:                                                    []Data_Pool_Slot,
	_header_free, _data_free:                                 int,
	_headers_used, _data_used, _data_bytes, _data_byte_limit: int,
	_header_limits:                                           hpack.Limits,
	_sections:                                                Buffer_Source,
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
	pool^ = {}

	for &slot in headers {
		assert(slot.borrowed == nil)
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
			if failure := detached_section_init(pool, slot); failure != nil {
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

				if failure == hpack.HPACK_Error.Limit_Exceeded && pool._sections.take != nil {
					return {}, nil, HTTP2_Error.Buffer_Unavailable
				}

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
	lifetime := slot.lifetime
	sync.mutex_unlock(&pool._mu)

	if error := detached_section_end(pool, slot); error != nil {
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

detached_section_init :: proc(pool: ^Detached_Pool, slot: ^Header_Pool_Slot) -> hpack.Error {
	source := pool._sections
	limits := pool._header_limits

	if source.take == nil {
		return hpack.section_init(&slot.section, limits, pool._resources._allocator)
	}

	buffer := source.take(source.user)

	if buffer == nil {
		return .Limit_Exceeded
	}

	if error := hpack.section_init_borrowed(&slot.section, limits, buffer); error != nil {
		source.give(source.user, buffer, 0)
		return error
	}

	slot.borrowed = buffer
	return nil
}

detached_section_end :: proc(pool: ^Detached_Pool, slot: ^Header_Pool_Slot) -> hpack.Error {
	section := &slot.section
	source := pool._sections

	if source.take == nil {
		return hpack.section_reset(section)
	}

	used := hpack.section_bytes_used(section)

	if error := hpack.section_release(section); error != nil {
		return error
	}

	if slot.borrowed != nil {
		buffer := slot.borrowed
		slot.borrowed = nil
		source.give(source.user, buffer, used)
	}

	return nil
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

Chunk_Backing :: budget.Chunk_Backing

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
	_slots:                             []Owned_Buffer,
	_first:                             []Owned_Buffer,
	_head, _count, _bytes, _byte_limit: int,
	_capacity:                          int,
	_closed:                            bool,
}

OWNED_QUEUE_FIRST_SLOTS :: 2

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
	queue._slots, queue._first = slots, slots
	queue._capacity = capacity
	queue._byte_limit = byte_limit
	return {}
}

owned_queue_resize :: proc(queue: ^Owned_Queue, size: int) -> bool {
	old := queue._slots

	if size <= len(queue._first) {
		assert(queue._count == 0)
		queue._slots, queue._head = queue._first, 0
		owned_queue_release_grown(queue, old)
		return true
	}

	slots, allocation := stream_metadata_allocate(Owned_Buffer, size, queue._resources._allocator)

	if allocation != nil || slots == nil {
		return false
	}

	for i in 0 ..< queue._count {
		slots[i] = old[(queue._head + i) % len(old)]
	}

	queue._slots, queue._head = slots, 0
	owned_queue_release_grown(queue, old)
	return true
}

owned_queue_release_grown :: proc(queue: ^Owned_Queue, slots: []Owned_Buffer) {
	if len(slots) > 0 && raw_data(slots) != raw_data(queue._first) {
		delete(slots, queue._resources._allocator)
	}
}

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
	budget.release_scope(&previous)

	return {}
}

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
	first := queue._first
	allocator, binding, scope := queue._resources._allocator, queue._resources._binding,
		queue._resources._scope
	queue^ = {}
	for offset in 0 ..< count {
		owned_buffer_destroy(&slots[(head + offset) % len(slots)])
	}

	if len(slots) > 0 && raw_data(slots) != raw_data(first) {
		delete(slots, allocator)
	}

	if len(first) > 0 {
		delete(first, allocator)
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

send_pool_held :: proc(pool: ^Send_Pool) -> (chunks, bytes: int) {
	return sync.atomic_load(&pool.used), sync.atomic_load(&pool.bytes)
}

send_pool_submit :: proc(
	pool: ^Send_Pool,
	queue: ^Owned_Queue,
	source: ^owned.Chunk,
	lifetime: ^Stream_Lifetime,
	backing: Chunk_Backing,
	rest := 0,
) -> Error {
	if pool == nil || queue == nil || source == nil || !owned.valid(source) {
		return .Invalid_Input
	}

	bytes := len(source.storage) + rest

	retained, error := stream_lifetime_retain(lifetime)

	if error != nil {
		return error
	}

	sync.mutex_lock(&pool.mu)
	if pool.free_head < 0 ||
	   bytes > pool.byte_limit - pool.bytes ||
	   pool.references == max(u64) {
		sync.mutex_unlock(&pool.mu)
		stream_lifetime_release(&retained)
		return HTTP2_Error.Limit_Exceeded
	}

	index := pool.free_head
	record := &pool.records[index]
	pool.free_head = record.next
	sync.atomic_add(&pool.used, 1)
	sync.atomic_add(&pool.bytes, bytes)
	pool.references += 1
	record.state = .Reserved
	record.bytes = bytes
	record.lifetime = retained
	sync.mutex_unlock(&pool.mu)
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
	stream_lifetime_release(&lifetime)
	owner := pool
	send_pool_release(&owner)
}
