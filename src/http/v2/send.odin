package http2

import "shared:async/owned"
import "shared:async/http/hpack"
import "core:bytes"
import "core:mem"

Send_Header_Options :: struct {
	use_huffman: bool,
	indexing:    hpack.Indexing,
}

DEFAULT_SEND_HEADER_OPTIONS :: Send_Header_Options {
	use_huffman = true,
	indexing    = .Incremental,
}

Send_State :: struct {
	cursor_id:                 u32,
	_pool:                     ^Send_Pool,
	wake:                      bool,
	sweep_left:                int,
	sweep_pending, sweep_done: bool,
	// The last sweep stopped at the control gate or at a full output queue:
	// it may have DATA to write and is offered a slot by output_turn.
	blocked:                   bool,
	// DATA frames cut, a frame over INITIAL_MAX_FRAME_SIZE counted once per
	// 16384 octets it carries: the WINDOW_UPDATEs they earn the peer
	// (receive_window_update_free).
	data_frames:               u64,
	// Told of each stream whose output moved (connection_output_watch); nil
	// tells nobody. watched is the Connection it was set on, which is busy
	// while the watch runs.
	watch:                     Output_Watch,
	watch_user:                rawptr,
	watched:                   ^Connection,
}

// Called with a stream whose output moved on the connection's side
// (connection_output_watch).
Output_Watch :: #type proc(user: rawptr, stream: Stream_Handle)

Send_Stream_State :: struct {
	offset:       int,
	final_queued: bool,
	// DATA payload octets cut into frames for the stream (Stream_Output.data_sent).
	framed:       i64,
}

// Calls watch(user, stream) whenever the connection moves a stream's output
// by itself, after its producer queued it: a DATA frame is cut for it (as
// flow control lets the flush cut one), one of its frames leaves the output
// queue (written, or dropped with the stream), or its queued body is dropped;
// and whenever the peer's credit grows the stream's send window (a
// WINDOW_UPDATE for it, or SETTINGS raising the initial window), so a
// producer that waits for credit before it queues anything is told it came
// (send_window_credited).
// Its Stream_Output differs then from what it was before. A producer that
// waits for its stream's output to move is told so, instead of asking every
// stream after every flush and write. watch runs inside the connection's own
// calls, with the connection busy: a call back into it is refused with
// .Invalid_State, from every path. nil stops it. Owner-serialized; c must not
// move while it is set.
connection_output_watch :: proc(c: ^Connection, watch: Output_Watch, user: rawptr) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	send := &c._state._send
	send.watch, send.watch_user, send.watched = watch, user, c
	if watch == nil {
		send.watched = nil
	}

	return nil
}

// Tells the watch that the peer's credit grew stream's send window from
// before to after (connection_output_watch). A SETTINGS that lowers the
// initial window moves nothing a producer waits for.
send_window_credited :: proc(s: ^Connection_State, stream: Stream_Handle, before, after: i64) {
	assert(stream.stream_id != 0)

	if after > before {
		send_watch_note(s, stream)
	}
}

// Tells the watch (connection_output_watch) that stream's output moved.
// The connection is busy while the watch runs, whichever call moved the
// output: a write's advance runs this outside the busy guard the flush holds.
send_watch_note :: proc(s: ^Connection_State, stream: Stream_Handle) {
	send := &s._send

	if send.watch == nil || stream.stream_id == 0 {
		return
	}

	c := send.watched
	assert(c != nil && c._state == s)
	busy := c._busy
	c._busy = true
	send.watch(send.watch_user, stream)
	c._busy = busy
}

connection_send_stats :: proc(c: ^Connection) -> (Send_Stats, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	return send_pool_stats(c._state._send._pool)
}

// Client ordinary request+header admission is one compression transaction. No
// wire ID, message or lifetime is consumed on any rejection.
connection_open :: proc(
	c: ^Connection,
	fields: []hpack.Field,
	end_stream: bool,
	options: Send_Header_Options = DEFAULT_SEND_HEADER_OPTIONS,
) -> (
	Stream_Handle,
	Error,
) {
	if !connection_valid(c) || c._busy {
		return {}, .Invalid_State
	}

	s := c._state

	if s._config.role != .Client {
		return {}, .Invalid_State
	}

	if error := send_mutation_check(s); error != nil {
		return {}, error
	}

	if error := lifecycle_local_open_allowed(s); error != nil {
		return {}, error
	}

	if s._inbound._peer_goaway_seen {
		return {}, HTTP2_Error.Closed
	}

	id, error := send_open_id(s)

	if error != nil {
		return {}, error
	}

	message, _ := message_init(.Request, "", .Send)
	summary, semantic := message_headers(&message, fields, end_stream, send_header_limits(s))

	if semantic != nil {
		return {}, send_local_error(semantic, violation_scope(semantic, .Stream))
	}

	response, association := message_init(.Response, summary.method, .Receive)

	if association != nil {
		return {}, send_local_error(association)
	}

	c._busy = true
	lifetime, witness, admission := stream_lifetime_create_tracked(&s._resources, true)

	if admission != nil {
		c._busy = false
		return {}, admission
	}

	cleanup := Send_Header_Cleanup {
		base    = lifetime,
		witness = witness,
	}

	handle, encoded := send_header_group(s, {}, id, fields, end_stream, options, lifetime, &cleanup)

	if encoded == nil {
		runtime := s._runtime[handle.slot]
		runtime._handle = handle
		// Its HEADERS, queued before the runtime took the handle.
		runtime._output_frames = 1
		runtime._lifetime = cleanup.base
		cleanup.base = nil
		runtime._lifecycle.retirement = cleanup.witness
		cleanup.witness = nil
		runtime._send = {}
		runtime._promise = {}
		runtime._send_window = i64(s._peer.initial_window_size)
		runtime._receive_window = i64(s._local_settings._acknowledged.initial_window_size)
		runtime._receive_held = 0
		runtime._receive_grown = 0
		runtime._send_message = message
		runtime._receive_message = response
		s._send.wake = true
	}

	c._busy = false
	send_header_cleanup(&cleanup)
	return handle, encoded
}

connection_send_headers :: proc(
	c: ^Connection,
	handle: Stream_Handle,
	fields: []hpack.Field,
	end_stream: bool,
	options: Send_Header_Options = DEFAULT_SEND_HEADER_OPTIONS,
) -> Error {
	return send_headers(c, handle, fields, end_stream, options, false)
}

connection_send_trailers :: proc(
	c: ^Connection,
	handle: Stream_Handle,
	fields: []hpack.Field,
	options: Send_Header_Options = DEFAULT_SEND_HEADER_OPTIONS,
) -> Error {
	return send_headers(c, handle, fields, true, options, true)
}

send_headers :: proc(
	c: ^Connection,
	handle: Stream_Handle,
	fields: []hpack.Field,
	end_stream: bool,
	options: Send_Header_Options,
	trailers: bool,
) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	s := c._state

	if error := send_mutation_check(s); error != nil {
		return error
	}

	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return .Invalid_Input
	}

	if send_peer_excluded(s, handle) {
		return HTTP2_Error.Closed
	}

	if runtime._send_queue._count > 0 || runtime._send.offset != 0 {
		return HTTP2_Error.Limit_Exceeded
	}

	if runtime._send.final_queued {
		return .Invalid_State
	}

	if trailers && runtime._send_message.phase != .Content {
		return .Invalid_State
	}

	message := runtime._send_message
	_, semantic := message_headers(&message, fields, end_stream, send_header_limits(s))

	if semantic != nil {
		return send_local_error(semantic, violation_scope(semantic, .Stream))
	}

	info, _ := stream_map_get(&s._streams, handle)

	if _, error, scope := stream_transition(
		info.state,
		.Send_Headers,
		end_stream,
		info.close_reason,
		info.grace,
	);
	   error != nil {
		return send_local_error(error, scope)
	}

	c._busy = true
	cleanup: Send_Header_Cleanup
	_, error := send_header_group(
		s,
		handle,
		handle.stream_id,
		fields,
		end_stream,
		options,
		runtime._lifetime,
		&cleanup,
	)
	if error == nil {
		runtime._send_message = message
		s._send.wake = true
		current, _ := stream_map_get(&s._streams, handle)

		if current.state == .Closed {
			lifecycle_stream_close_pending(s, handle)
		}
	}

	c._busy = false
	send_header_cleanup(&cleanup)
	return error
}

// Queues source as the stream's next body chunk; the connection owns it from
// here, on success. DATA frames send the chunk's own bytes, uncopied, so the
// chunk lives until its last frame is written or discarded. Its data must not
// overlap the data of another chunk the connection still owns (one buffer
// submitted twice through a custom release): the connection may release one
// of them while a frame of the other still points into the shared bytes.
connection_send_data :: proc(
	c: ^Connection,
	handle: Stream_Handle,
	source: ^owned.Chunk,
	end_stream: bool,
	backing: Chunk_Backing = {},
) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	s := c._state

	if error := send_mutation_check(s); error != nil {
		return error
	}

	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return .Invalid_Input
	}

	if send_peer_excluded(s, handle) {
		return HTTP2_Error.Closed
	}

	if source == nil || !owned.valid(source) {
		return .Invalid_Input
	}

	if runtime._send.final_queued {
		return .Invalid_State
	}

	info, _ := stream_map_get(&s._streams, handle)

	if _, error, scope := stream_transition(
		info.state,
		.Send_Data,
		end_stream,
		info.close_reason,
		info.grace,
	);
	   error != nil {
		return send_local_error(error, scope)
	}

	message := runtime._send_message

	if error := message_data(&message, u64(len(source.data)), end_stream); error != nil {
		return send_local_error(error, violation_scope(error, .Stream))
	}

	c._busy = true
	// A truly zero-storage chunk needs no retained body record. It can still
	// carry a custom disposal callback, so clear all state before releasing it.
	if len(source.storage) == 0 && raw_data(source.storage) == nil {
		_, previous, error := owned_chunk_admit(s._resources._scope, source, backing)

		if error != nil {
			c._busy = false
			return error
		}

		chunk := source^
		source^ = {}
		runtime._send_message = message
		runtime._send.final_queued = end_stream
		s._send.wake = true
		c._busy = false
		owned.destroy(&chunk)
		// zero backing has no rebind/previous scope owner; assert without c access.
		assert(previous == {})
		return {}
	}

	if error := send_pool_submit(
		s._send._pool,
		&runtime._send_queue,
		source,
		runtime._lifetime,
		backing,
	);
	   error != nil {
		c._busy = false
		return error
	}

	runtime._send_message = message
	runtime._send.final_queued = end_stream
	s._send.wake = true
	c._busy = false
	return {}
}

send_mutation_check :: proc(s: ^Connection_State) -> Error {
	if s._inbound._terminal != nil {
		return HTTP2_Error.Closed
	}

	if control_settings_active(s) {
		return HTTP2_Error.Limit_Exceeded
	}

	return {}
}

send_header_limits :: proc(s: ^Connection_State, outbound: bool = true) -> Header_Options {
	list_bytes := s._config.limits.header_list_bytes

	// SETTINGS_MAX_HEADER_LIST_SIZE: a peer may end the connection over a
	// larger field section, so it is refused here instead.
	if peer, present := s._peer.max_header_list_size.?;
	   outbound && present && u64(peer) < u64(list_bytes) {
		list_bytes = int(peer)
	}

	return {
		max_fields = s._config.limits.header_fields,
		max_list_bytes = list_bytes,
		extended_connect_enabled = s._config.role == .Client && s._peer.enable_connect_protocol,
	}
}

// What the receive path would call the peer's violation is, on the send path,
// the caller's bad input.
send_local_error :: proc(error: Error, scope: Error_Scope = .Local) -> Error {
	if scope != .Local {
		return .Invalid_Input
	}

	return error
}

send_open_id :: proc(s: ^Connection_State) -> (u32, Error) {
	registry := &s._streams

	if stream_map_request_active(registry) >= registry._config.max_active {
		return 0, HTTP2_Error.Limit_Exceeded
	}

	directional, valid := stream_map_directional_stats(registry)
	assert(valid)

	if maximum, present := s._peer.max_concurrent_streams.?;
	   present && u64(directional.local_active) >= u64(maximum) {
		return 0, HTTP2_Error.Limit_Exceeded
	}

	if !stream_map_slot_usable(registry) {
		return 0, HTTP2_Error.Limit_Exceeded
	}

	id := u32(1)

	if registry._last_local != 0 {
		if registry._last_local > MAX_STREAM_ID - 2 {
			return 0, HTTP2_Error.Limit_Exceeded
		}

		id = registry._last_local + 2
	}

	return id, {}
}

// The most octets HPACK can encode fields into: each field a literal (the
// longest representation) whose name and value carry the longest prefix and,
// with Huffman, the longest code (30 bits an octet), after the two table size
// updates an encoder may owe. The header block is allocated at this size, not
// at header_block_bytes: a response's headers take tens of octets where the
// limit is 16 KiB, all of it allocated and zeroed for each response.
send_header_block_bound :: proc(fields: []hpack.Field, options: Send_Header_Options) -> int {
	// An HPACK integer of 64 bits: its prefix octet and ten more.
	INTEGER :: 11
	bound := 2 * INTEGER

	for field in fields {
		bound += INTEGER
		for text in ([2]string{ field.name, field.value }) {
			n := len(text)

			if options.use_huffman {
				n = (len(text) * 30 + 7) / 8
			}

			bound += INTEGER + n
		}
	}

	return bound
}

// All fallible effects precede encoder commit. After it returns success only
// prevalidated map/message publication and infallible framing/moves remain.
send_header_group :: proc(
	s: ^Connection_State,
	handle: Stream_Handle,
	id: u32,
	fields: []hpack.Field,
	end_stream: bool,
	options: Send_Header_Options,
	lifetime: ^Stream_Lifetime,
	cleanup: ^Send_Header_Cleanup,
) -> (
	Stream_Handle,
	Error,
) {
	if options.indexing != .Incremental && options.indexing != .Without {
		return {}, HTTP2_Error.Invalid_Config
	}

	maximum := min(s._config.limits.header_block_bytes, send_header_block_bound(fields, options))
	frames := max(1, (maximum + int(s._peer.max_frame_size) - 1) / int(s._peer.max_frame_size))

	if frames > max(int) / FRAME_HEADER_SIZE || maximum > max(int) - frames * FRAME_HEADER_SIZE {
		return {}, HTTP2_Error.Invalid_Config
	}

	capacity := maximum + frames * FRAME_HEADER_SIZE
	reservation, preflight := output_group_preflight(s, handle, capacity)

	if preflight != nil {
		return {}, preflight
	}

	life, retained := stream_lifetime_retain(lifetime)

	if retained != nil {
		return {}, retained
	}

	cleanup.wire_lifetime = life
	if handle != (Stream_Handle{}) {
		info, valid := stream_map_get(&s._streams, handle)
		assert(valid)

		if info.state == .Reserved_Local {
			guard, activation := promise_activation_prepare(s, handle)

			if activation != nil {
				return {}, activation
			}

			cleanup.activation = guard
		}
	}

	storage, allocation := connection_bytes(s, capacity, align_of(u8))

	if allocation != nil {
		return {}, allocation
	}

	cleanup.backing = {
		chunk = { storage = storage, data = storage, allocator = s._allocator },
	}

	// Allocator callbacks occurred under the public mutation guard. Recheck the
	// exact ring reservation before compression state can become irreversible.
	check, checked := output_group_preflight(s, handle, capacity)

	if checked != nil || check != reservation {
		if checked != nil {
			return {}, checked
		}

		return {}, .Invalid_State
	}

	encoded, error := hpack.encoder_encode(
		&s._encoder,
		storage[:maximum],
		fields,
		options.use_huffman,
		options.indexing,
	)
	if error != nil {
		return {}, send_encoding_error(error)
	}

	wire_size := output_headers_frame(storage, encoded, id, s._peer.max_frame_size, end_stream)

	if cleanup.activation.active {
		promise_activation_commit(s, handle, &cleanup.activation)
	}

	result := handle

	if handle == (Stream_Handle{}) {
		created, admission := stream_map_local(&s._streams, false, end_stream)
		assert(admission == nil && created.stream_id == id)
		result = created
	} else {
		_, transition, _ := stream_map_step(&s._streams, handle, .Send_Headers, end_stream)
		assert(transition == nil)
	}

	cleanup.backing.chunk.data = storage[:wire_size]
	reservation.stream = result
	output_group_publish(s, reservation, &cleanup.backing, wire_size, &cleanup.wire_lifetime, true)
	return result, {}
}

Send_Header_Cleanup :: struct {
	backing:             Owned_Buffer,
	wire_lifetime, base: ^Stream_Lifetime,
	witness:             ^Stream_Retirement,
	activation:          Stream_Activation,
}

// Caller has snapshotted return state and cleared busy. Cancel is last because
// dropping its temporary cell reference may physically free Connection/State.
send_header_cleanup :: proc(owner: ^Send_Header_Cleanup) {
	cleanup := owner^
	owner^ = {}
	owned_buffer_destroy(&cleanup.backing)
	stream_lifetime_release(&cleanup.wire_lifetime)
	stream_lifetime_release(&cleanup.base)
	stream_retirement_release(&cleanup.witness)
	stream_lifetime_activation_cancel(&cleanup.activation)
}

send_encoding_error :: proc(error: hpack.Error) -> Error {
	if allocation, failed := error.(mem.Allocator_Error); failed {
		return allocation
	}

	// The encoder's bounds and the block's room (header_block_bytes) are
	// fixed for the connection.
	if error == .Limit_Exceeded || error == .Destination_Undersized {
		return HTTP2_Error.Header_Section_Oversized
	}

	return .Invalid_Input
}

// Received GOAWAY excludes only our initiated streams above the peer cutoff.
// Remote-origin response streams are unrelated to that directional watermark.
send_peer_excluded :: proc(s: ^Connection_State, handle: Stream_Handle) -> bool {
	return(
		s._inbound._peer_goaway_seen &&
		((handle.stream_id & 1 == 1) == (s._config.role == .Client)) &&
		handle.stream_id > s._inbound._peer_goaway_cutoff \
	)
}

Control_Barrier :: struct {
	owner_id, generation: u64,
}

Peer_Checkpoint :: struct {
	owner_id, generation, wire_watermark: u64,
}

Control_Stats :: struct {
	settings_pending, settings_capacity, pings_pending, pings_capacity: int,
	last_issued:                                                        u64,
	observed:                                                           Peer_Checkpoint,
	advertised, acknowledged:                                           Peer_Settings,
}

Control_Mark :: struct {
	generation, wire_watermark: u64,
}

Control_Submission_State :: struct {
	owner_id, last_issued: u64,
	_mandatory_holds:      int,
	observed:              Peer_Checkpoint,
	settings_marks:        []Control_Mark,
	ping:                  Ping_State,
}

// A later lifecycle command owns one balanced counter hold. No C pointer,
// allocation or protocol transaction is manufactured by this primitive.
control_mandatory_acquire :: proc(s: ^Connection_State) -> Error {
	if s == nil { return .Invalid_State }
	if s._output._submission.owner_id == 0 { return .Invalid_State }
	if s._output._submission.owner_id != s._streams._owner_id { return .Invalid_State }

	state := &s._output._submission

	if state._mandatory_holds < 0 {
		return .Invalid_State
	}

	if state._mandatory_holds >= s._options.max_stream_capacity + 1 {
		return HTTP2_Error.Limit_Exceeded
	}

	state._mandatory_holds += 1
	s._send.wake = true

	return {}
}

control_mandatory_release :: proc(s: ^Connection_State) {
	assert(
		s != nil &&
			s._output._submission.owner_id > 0 &&
			s._output._submission.owner_id == s._streams._owner_id,
	)
	state := &s._output._submission
	assert(
		state._mandatory_holds > 0 && state._mandatory_holds <= s._options.max_stream_capacity + 1,
	)
	state._mandatory_holds -= 1
	s._send.wake = true
}

submission_init :: proc(s: ^Connection_State) -> Error {
	state := &s._output._submission
	assert(state.owner_id == 0)
	state.owner_id = s._streams._owner_id
	marks, allocation := stream_metadata_allocate(
		Control_Mark,
		len(s._local_settings._records),
		s._allocator,
	)

	if allocation != nil {
		return allocation
	}

	state.settings_marks = marks

	return ping_init(&state.ping, s._config.limits.pending_pings, s._allocator)
}

submission_destroy :: proc(state: ^Control_Submission_State, allocator: mem.Allocator) {
	marks, ping := state.settings_marks, state.ping
	state^ = {}
	ping_destroy(&ping)

	if len(marks) > 0 {
		delete(marks, allocator)
	}
}

// Called before any immutable output or pending-record publication. Generation
// is assigned only at commit; failures cannot consume a causal token.
control_issue_preflight :: proc(s: ^Connection_State) -> (u64, Error) {
	state := &s._output._submission

	if state.owner_id == 0 || state.owner_id != s._streams._owner_id {
		return 0, .Invalid_State
	}

	if state.last_issued == max(u64) {
		return 0, HTTP2_Error.Limit_Exceeded
	}

	return state.last_issued + 1, {}
}

control_issue_commit :: proc(s: ^Connection_State, generation, wire_watermark: u64) {
	state := &s._output._submission
	assert(
		generation > 0 &&
		generation == state.last_issued + 1 &&
		wire_watermark == s._output._group &&
		wire_watermark > 0,
	)
	state.last_issued = generation
}

control_observe :: proc(s: ^Connection_State, mark: Control_Mark) {
	state := &s._output._submission
	assert(
		mark.generation > 0 &&
		mark.generation <= state.last_issued &&
		mark.wire_watermark > 0 &&
		mark.wire_watermark <= s._output._group,
	)

	if mark.wire_watermark > state.observed.wire_watermark {
		assert(mark.generation > state.observed.generation)
		state.observed = { state.owner_id, mark.generation, mark.wire_watermark }
	}
}

control_checkpoint_after :: proc(s: ^Connection_State, command_wire_watermark: u64) -> bool {
	fact := s._output._submission.observed

	return(
		command_wire_watermark > 0 &&
		command_wire_watermark <= s._output._group &&
		fact.owner_id == s._streams._owner_id &&
		fact.generation > 0 &&
		fact.wire_watermark > command_wire_watermark \
	)
}

connection_barrier_observed :: proc(c: ^Connection, barrier: Control_Barrier) -> (bool, Error) {
	if !connection_valid(c) || c._busy {
		return false, .Invalid_State
	}

	state := &c._state._output._submission

	if barrier.owner_id != state.owner_id { return false, .Invalid_Input }
	if barrier.generation == 0 { return false, .Invalid_Input }
	if barrier.generation > state.last_issued { return false, .Invalid_Input }

	return state.observed.generation >= barrier.generation, {}
}

connection_peer_checkpoint :: proc(c: ^Connection) -> (Peer_Checkpoint, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	fact := c._state._output._submission.observed

	return fact, fact.generation > 0
}

connection_control_stats :: proc(c: ^Connection) -> (Control_Stats, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	s := c._state
	pending := &s._local_settings
	state := &s._output._submission

	return {
			pending._count,
			len(pending._records),
			state.ping._count,
			len(state.ping._records),
			state.last_issued,
			state.observed,
			pending._advertised,
			pending._acknowledged,
		},
		true
}

// This is a configured-cap synchronous transaction, like header submission.
// It is not charged against Feed's work quota and makes no CPU-deadline claim.
// All fallible validation precedes pending/generation/wire publication.
connection_submit_settings :: proc(c: ^Connection, entries: []Setting) -> (Control_Barrier, Error) {
	if !connection_valid(c) || c._busy {
		return {}, .Invalid_State
	}

	s := c._state
	// A rejected source can alias this public header. Preserve old guard/error
	// ordering and check that alias BEFORE changing c._busy itself.
	if error := control_settings_guard(s, entries, false); error != nil {
		return {}, error
	}

	header := mem.byte_slice(c, size_of(Connection))
	source := mem.byte_slice(raw_data(entries), len(entries) * size_of(Setting))

	if bytes.alias(source, header) {
		return {}, .Overlapping_Buffers
	}

	c._busy = true
	barrier, error := control_submit_settings_state(s, entries, header)
	c._busy = false

	return barrier, error
}

control_settings_guard :: proc(s: ^Connection_State, entries: []Setting, priority: bool) -> Error {
	if s == nil { return .Invalid_State }
	if s._output._submission.owner_id == 0 { return .Invalid_State }
	if s._output._submission.owner_id != s._streams._owner_id { return .Invalid_State }

	output := &s._output
	pending := &s._local_settings

	if s._inbound._terminal != nil {
		return HTTP2_Error.Closed
	}

	if len(entries) > 0 && raw_data(entries) == nil || len(entries) > MAX_LOCAL_ITEMS {
		return .Invalid_Input
	}

	if output_control_pending(s, !priority) { return HTTP2_Error.Limit_Exceeded }
	if !output_make_room(output) { return HTTP2_Error.Limit_Exceeded }
	if pending._count == len(pending._records) { return HTTP2_Error.Limit_Exceeded }

	if output._group == max(u64) {
		return HTTP2_Error.Limit_Exceeded
	}

	maximum := min(int(s._peer.max_frame_size), output._slot_bytes - FRAME_HEADER_SIZE) / 6

	if len(entries) > maximum {
		return HTTP2_Error.Limit_Exceeded
	}

	// A stream's window grew past the initial size while it was read
	// (receive_credit_read): an initial size that growth would push past
	// MAX_WINDOW_SIZE is refused.
	grown := receive_grown_largest(s)

	for entry in entries {
		if entry.id == .Initial_Window_Size && i64(entry.value) + grown > MAX_WINDOW_SIZE {
			return .Invalid_Input
		}
	}

	return {}
}

// Caller owns the Connection mutation guard. Priority bypasses only the local
// mandatory hold; every protocol/control/credit/output and FIFO bound remains.
// Source/header spans are borrowed for this synchronous call, never retained.
control_submit_settings_state :: proc(
	s: ^Connection_State,
	entries: []Setting,
	connection_header: []u8 = nil,
	priority: bool = false,
) -> (
	Control_Barrier,
	Error,
) {
	if error := control_settings_guard(s, entries, priority); error != nil {
		return {}, error
	}

	output := &s._output
	pending := &s._local_settings
	source := mem.byte_slice(raw_data(entries), len(entries) * size_of(Setting))

	if bytes.alias(source, connection_header) { return {}, .Overlapping_Buffers }

	if bytes.alias(source, mem.byte_slice(s, size_of(Connection_State))) {
		return {}, .Overlapping_Buffers
	}

	if bytes.alias(source, output._storage) { return {}, .Overlapping_Buffers }

	if bytes.alias(
		source,
		mem.byte_slice(raw_data(output._entries), len(output._entries) * size_of(Output_Entry)),
	) {
		return {}, .Overlapping_Buffers
	}

	if bytes.alias(
		source,
		mem.byte_slice(
			raw_data(pending._records),
			len(pending._records) * size_of(Settings_Preview),
		),
	) {
		return {}, .Overlapping_Buffers
	}

	if bytes.alias(
		source,
		mem.byte_slice(
			raw_data(output._submission.settings_marks),
			len(output._submission.settings_marks) * size_of(Control_Mark),
		),
	) {
		return {}, .Overlapping_Buffers
	}

	preview, error := settings_preview(pending._advertised, s._config.role, entries, len(entries))

	if error != nil {
		return {}, send_local_error(error, violation_scope(error, .Connection))
	}

	for entry in entries {
		if entry.id == .Header_Table_Size && entry.value > s._options.protocol_table_capacity {
			return {}, .Invalid_Input
		}

		if entry.id == .Max_Frame_Size && entry.value > u32(s._config.limits.frame_payload_bytes) {
			return {}, .Invalid_Input
		}
	}

	generation, issued := control_issue_preflight(s)

	if issued != nil {
		return {}, issued
	}

	index := (output._head + output._count) % len(output._entries)
	wire := output._storage[index * output._slot_bytes:(index + 1) * output._slot_bytes]
	// Encoder validation is now guaranteed by the checks above; no callback or
	// allocation occurs while the serialized pending/output state is published.
	n, encoded := settings_frame_encode(wire, entries)
	assert(encoded == nil)
	at := (pending._head + pending._count) % len(pending._records)
	pending._records[at] = preview
	pending._count += 1
	pending._advertised = preview.next
	output._group += 1
	output._entries[index] = {
		wire = wire[:n],
		header = { length = u32(len(entries) * 6), kind = .Settings },
		payload = wire[FRAME_HEADER_SIZE:n],
		group = output._group,
		control = true,
	}

	output._count += 1
	output._control += 1
	output._queued += 1
	output._submission.settings_marks[at] = { generation, output._group }
	control_issue_commit(s, generation, output._group)
	s._send.wake = true
	return { output._submission.owner_id, generation }, {}
}

Flush_Result :: struct {
	work_used: u32,
	status:    Status,
	reason:    Backpressure_Reason,
	error:     Error,
}

// A transient reservation is valid only inside one serialized submission.
// No allocator or other callback may intervene between encode and publication.
Output_Reservation :: struct {
	index:    int,
	group:    u64,
	stream:   Stream_Handle,
	max_wire: int,
}

output_group_preflight :: proc(
	s: ^Connection_State,
	stream: Stream_Handle,
	max_wire: int,
) -> (
	Output_Reservation,
	Error,
) {
	if s == nil || max_wire < FRAME_HEADER_SIZE || max_wire > MAX_LOCAL_BYTES {
		return {}, .Invalid_Input
	}

	if s._inbound._terminal != nil {
		return {}, s._inbound._terminal
	}

	output := &s._output

	if output_control_pending(s) || !output_make_room(output) {
		return {}, HTTP2_Error.Limit_Exceeded
	}

	if output._group == max(u64) {
		return {}, HTTP2_Error.Limit_Exceeded
	}

	index := (output._head + output._count) % len(output._entries)

	return { index, output._group + 1, stream, max_wire }, {}
}

// Encoded bytes initially occupy storage[:encoded_len]. Move fragments from
// last to first, copying individual octets backward so overlap never destroys
// unread input. All size/stream/peer bounds were checked before HPACK commit.
output_headers_frame :: proc(
	storage: []u8,
	encoded_len: int,
	stream_id,
	peer_max: u32,
	end_stream: bool,
) -> int {
	assert(encoded_len >= 0 && peer_max >= INITIAL_MAX_FRAME_SIZE && peer_max <= MAX_FRAME_SIZE)
	assert(stream_id > 0 && stream_id <= MAX_STREAM_ID)
	frames := max(1, (encoded_len + int(peer_max) - 1) / int(peer_max))
	total := encoded_len + frames * FRAME_HEADER_SIZE
	assert(total <= len(storage))

	for number := frames - 1; number >= 0; number -= 1 {
		source := number * int(peer_max)
		payload := min(int(peer_max), encoded_len - source)
		destination := source + (number + 1) * FRAME_HEADER_SIZE

		for at := payload - 1; at >= 0; at -= 1 {
			storage[destination + at] = storage[source + at]
		}

		kind := Frame_Type.Headers if number == 0 else .Continuation
		flags := u8(0)

		if number == 0 && end_stream {
			flags |= FLAG_END_STREAM
		}

		if number == frames - 1 {
			flags |= FLAG_END_HEADERS
		}

		output_header_write(
			storage[destination - FRAME_HEADER_SIZE:destination],
			u32(payload),
			kind,
			flags,
			stream_id,
		)
	}

	return total
}

// Infallible commit seam: all fallible work, including reference retention,
// precedes encoder commit. The helper only moves initialized local owners.
output_group_publish :: proc(
	s: ^Connection_State,
	reservation: Output_Reservation,
	backing: ^Owned_Buffer,
	wire_len: int,
	lifetime: ^^Stream_Lifetime,
	compression_committed: bool,
	related_stream: Stream_Handle = {},
	related_lifetime: ^^Stream_Lifetime = nil,
) {
	output := &s._output
	assert(
		backing != nil &&
		lifetime != nil &&
		wire_len >= FRAME_HEADER_SIZE &&
		wire_len <= reservation.max_wire &&
		wire_len <= len(backing.chunk.data),
	)
	assert(
		output._reserved == 0 &&
		output._count < len(output._entries) &&
		reservation.index == (output._head + output._count) % len(output._entries) &&
		reservation.group == output._group + 1,
	)
	// Distinct move variables can intentionally own two references to one cell.
	// Snapshot both before clearing either, and never deduplicate equal pointees.
	primary := lifetime^
	related: ^Stream_Lifetime
	if related_lifetime != nil {
		assert(related_lifetime != lifetime)
		related = related_lifetime^
	}

	assert((related_stream == (Stream_Handle{})) == (related == nil))
	if related != nil {
		assert(
			related_stream.owner_id == reservation.stream.owner_id &&
			related_stream.owner_id > 0 &&
			related_stream.generation > 0 &&
			related_stream.stream_id > 0 &&
			related_stream.stream_id <= MAX_STREAM_ID &&
			related_stream.slot < MAX_LOCAL_ITEMS,
		)
	}

	output._entries[reservation.index] = {
		wire                  = backing.chunk.data[:wire_len],
		backing               = backing^,
		_lifetime             = primary,
		related_lifetime      = related,
		group                 = reservation.group,
		stream                = reservation.stream,
		related_stream        = related_stream,
		compression_committed = compression_committed,
	}

	backing^ = {}
	lifetime^ = nil
	if related_lifetime != nil {
		related_lifetime^ = nil
	}

	output._group = reservation.group
	output._count += 1
	output._queued += 1
	output_entry_note(s, &output._entries[reservation.index], 1)
}

// Internal callers already validated the envelope. Avoid a new failure branch
// after compression/window state has committed.
output_header_write :: proc(dst: []u8, length: u32, kind: Frame_Type, flags: u8, stream_id: u32) {
	assert(len(dst) >= FRAME_HEADER_SIZE && length <= MAX_FRAME_SIZE && stream_id <= MAX_STREAM_ID)
	dst[0] = u8(length >> 16)
	dst[1] = u8(length >> 8)
	dst[2] = u8(length)
	dst[3] = u8(kind)
	dst[4] = flags
	dst[5] = u8(stream_id >> 24)
	dst[6] = u8(stream_id >> 16)
	dst[7] = u8(stream_id >> 8)
	dst[8] = u8(stream_id)
}

output_control_pending :: proc(s: ^Connection_State, include_local: bool = true) -> bool {
	r := &s._inbound

	return(
		include_local && s._output._submission._mandatory_holds > 0 ||
		control_settings_active(s) ||
		s._output._reserved != 0 ||
		r._reset.active && !r._reset.queued ||
		!s._lifecycle.credit_waived && control_credit_active(s) ||
		r._phase == .Control && r._header.kind == .Ping && r._header.flags & FLAG_ACK == 0 \
	)
}

// Flow-control credit is served before everything else that wants the output
// queue, and a peer that keeps sending DATA keeps credit due. With a short
// queue nothing else would ever find a free slot: a recorded reset would keep
// its RST_STREAM, a shutdown its GOAWAY, and this side's own DATA would wait
// for as long as the peer keeps sending.
//
// The credit step calls this before the first frame of a transaction once an
// earlier transaction has been written (credit_served). One waiting writer is
// served under exactly the conditions that apply to it when no credit is due:
// a lifecycle command (lifecycle_command_turn), else the DATA sweep if its last
// run was refused. True means the turn was used; the caller then lets a whole
// credit transaction through before it offers again. The two classes alternate
// whenever both wait, so neither waits for more than one turn of the other,
// whatever the length of the queue. Frames only ever join the end of the
// queue, so nothing that is already ordered is reordered.
output_turn :: proc(s: ^Connection_State) -> bool {
	state := &s._lifecycle

	if state.aborted || s._inbound._terminal != nil || control_settings_active(s) {
		return false
	}

	state.credit_waived = true
	defer state.credit_waived = false

	if lifecycle_command_turn(s) {
		return true
	}

	if !s._send.blocked { return false }
	if s._output._submission._mandatory_holds > 0 { return false }
	if lifecycle_disposal_pending(s) { return false }

	group := s._output._group
	_, dispose, has_dispose := output_flush(s, u32(s._config.limits.work_per_feed))

	if has_dispose {
		lifecycle_defer_body(s, &dispose)
	}

	return has_dispose || s._output._group != group
}

// Source disposal is the last operation and outside the busy guard: callbacks
// may destroy/free both the public connection and its stable State.
connection_flush :: proc(c: ^Connection, work: u32 = 0) -> Flush_Result {
	if !connection_valid(c) || c._busy {
		return { error = .Invalid_State }
	}

	if work > MAX_LOCAL_ITEMS {
		return { error = .Invalid_Input }
	}

	budget := work

	if budget == 0 {
		budget = u32(c._state._config.limits.work_per_feed)
	}

	c._busy = true
	result, dispose, has_dispose := output_flush(c._state, budget)

	if lifecycle_retire_closed(c._state, false) > 0 {
		c._state._send.wake = true
	}

	lifecycle_disposal_finish(c)

	if has_dispose {
		owned_buffer_destroy(&dispose)
	}

	when ODIN_TEST {
		lifecycle_check_settled(c._state)
	}

	return result
}

// Upper bound in the occupied sorted index avoids scanning reserved metadata.
// The wire-ID cursor remains meaningful after an insertion between calls.
output_next_stream :: proc(s: ^Connection_State) -> (Stream_Handle, ^Stream_Runtime) {
	registry := &s._streams
	assert(registry._occupied > 0)
	low, high := 0, registry._occupied

	for low < high {
		middle := low + (high - low) / 2
		id := registry._slots[registry._index[middle]].info.id

		if id <= s._send.cursor_id {
			low = middle + 1
		} else {
			high = middle
		}
	}

	if low == registry._occupied {
		low = 0
	}

	index := registry._index[low]
	slot := registry._slots[index]
	handle := Stream_Handle{ registry._owner_id, index, slot.generation, slot.info.id }
	assert(int(index) < len(s._runtime))

	return handle, s._runtime[index]
}

output_sweep_result :: proc(
	s: ^Connection_State,
	partial: Flush_Result,
	terminal,
	held: bool,
) -> Flush_Result {
	result := partial

	if terminal {
		result.error = s._inbound._terminal
	} else if held {
		result.status = .Backpressure
		result.reason = .Control
	} else if s._send.sweep_pending {
		result.status = .Backpressure
		result.reason = .Window
	}

	return result
}

// Take the queue head for disposal and restart the sweep after the disposal.
output_sweep_dispose :: proc(
	s: ^Connection_State,
	runtime: ^Stream_Runtime,
	handle: Stream_Handle,
	result: ^Flush_Result,
) -> Owned_Buffer {
	dispose, found := owned_queue_take(&runtime._send_queue)
	assert(found)
	runtime._send.offset = 0
	s._send.cursor_id = handle.stream_id
	s._send.sweep_left = s._streams._occupied
	s._send.sweep_pending = false
	result.work_used += 1
	result.status = .Yield
	send_watch_note(s, handle)
	// Frames already cut from it still point into it: they keep it.
	_ = output_hold_body(&s._output, handle, &dispose)
	return dispose
}

// Whether a stream's open window, the smaller of its own and the
// connection's, is too small for its next DATA frame: below
// min(data_frame_min_effective, the stream's queued body from remaining on).
// The frame then waits for more credit (CVE-2019-9511, data dribble); a
// window that holds the whole queued body never waits.
output_window_short :: proc(
	s: ^Connection_State,
	runtime: ^Stream_Runtime,
	remaining: int,
) -> bool {
	window := min(s._inbound._send_window, runtime._send_window)

	if window >= i64(data_frame_min_effective(s._config.limits)) {
		return false
	}

	queue := &runtime._send_queue
	queued := i64(remaining)

	for i := 1; i < queue._count && queued <= window; i += 1 {
		queued += i64(len(queue._slots[(queue._head + i) % len(queue._slots)].chunk.data))
	}

	return queued > window
}

output_flush :: proc(s: ^Connection_State, work: u32) -> (Flush_Result, Owned_Buffer, bool) {
	result := Flush_Result {
		status = .Ready,
	}

	send := &s._send
	terminal := s._inbound._terminal != nil
	held := s._output._submission._mandatory_holds > 0
	send.blocked = false

	if send.wake {
		send.wake = false
		send.sweep_left = s._streams._occupied
		send.sweep_pending = false
		send.sweep_done = false
	}

	if send.sweep_done {
		return output_sweep_result(s, result, terminal, held), {}, false
	}

	if send.sweep_left == 0 {
		send.sweep_left = s._streams._occupied
	}

	for {
		if !terminal && output_control_pending(s, false) {
			send.blocked = true
			result.status = .Backpressure
			result.reason = .Control
			return result, {}, false
		}

		if send.sweep_left == 0 {
			send.sweep_done = true
			return output_sweep_result(s, result, terminal, held), {}, false
		}

		if result.work_used == work {
			result.status = .Yield
			return result, {}, false
		}

		handle, runtime := output_next_stream(s)
		info, valid := stream_map_get(&s._streams, handle)
		assert(valid)
		data, present := owned_queue_front(&runtime._send_queue)
		closed :=
			terminal ||
			runtime._handle != handle ||
			info.state == .Closed ||
			info.state == .Half_Closed_Local ||
			send_peer_excluded(s, handle)

		if closed {
			runtime._send.final_queued = false

			if present {
				dispose := output_sweep_dispose(s, runtime, handle, &result)

				return result, dispose, true
			}
		}

		marker := !closed && !present && runtime._send.final_queued

		if !present && !marker {
			send.cursor_id = handle.stream_id
			send.sweep_left -= 1
			result.work_used += 1
			continue
		}

		// Local mandatory commands cannot be overtaken by live body output, but a
		// held live stream must not hide a later closed source that needs disposal.
		// Charge/advance this visit so work1 eventually completes the cleanup sweep.
		if held {
			send.cursor_id = handle.stream_id
			send.sweep_left -= 1
			result.work_used += 1
			continue
		}

		assert(
			runtime._handle == handle &&
				runtime._send.offset >= 0 &&
				runtime._send.offset <= len(data),
		)
		remaining := len(data) - runtime._send.offset

		if remaining > 0 &&
		   (
		       s._inbound._send_window <= 0 ||
		           runtime._send_window <= 0 ||
		           output_window_short(s, runtime, remaining)
		   ) {
			send.sweep_pending = true
			send.cursor_id = handle.stream_id
			send.sweep_left -= 1
			result.work_used += 1
			continue
		}

		output := &s._output

		if !output_make_room(output) {
			send.blocked = true
			result.status = .Backpressure
			result.reason = .Output
			return result, {}, false
		}

		if output._group == max(u64) {
			result.error = HTTP2_Error.Limit_Exceeded

			return result, {}, false
		}

		// The payload goes out from the chunk itself (Output_Entry.tail), so
		// neither the control slot nor the work budget bounds it: only the
		// peer's SETTINGS_MAX_FRAME_SIZE, the chunk and the windows do.
		payload := min(remaining, int(s._peer.max_frame_size))

		if payload > 0 {
			payload = min(payload, int(s._inbound._send_window), int(runtime._send_window))
		}

		end_stream :=
			runtime._send.final_queued &&
			(marker || runtime._send_queue._count == 1 && payload == remaining)

		if remaining == 0 && !end_stream {
			dispose := output_sweep_dispose(s, runtime, handle, &result)

			return result, dispose, true
		}

		// A send action fails with this side's own error, never the peer's.
		transition, error, _ := stream_transition(
			info.state,
			.Send_Data,
			end_stream,
			info.close_reason,
			info.grace,
		)

		if error != nil {
			result.error = error
			return result, {}, false
		}

		lifetime, life_error := stream_lifetime_retain(runtime._lifetime)

		if life_error != nil {
			result.error = life_error
			return result, {}, false
		}

		assert(lifetime != nil)
		index := (output._head + output._count) % len(output._entries)
		wire := output._storage[index * output._slot_bytes:(index + 1) * output._slot_bytes]
		flags := u8(0)

		if end_stream {
			flags = FLAG_END_STREAM
		}

		output_header_write(wire, u32(payload), .Data, flags, handle.stream_id)
		tail := data[runtime._send.offset:runtime._send.offset + payload]
		s._inbound._send_window -= i64(payload)
		runtime._send_window -= i64(payload)
		_, map_error, _ := stream_map_step(&s._streams, handle, .Send_Data, end_stream)
		assert(map_error == nil && transition.disposition == .Process)
		output._group += 1
		output._entries[index] = {
			wire      = wire[:FRAME_HEADER_SIZE],
			tail      = tail,
			header    = { u32(payload), .Data, flags, handle.stream_id },
			payload   = tail,
			_lifetime = lifetime,
			group     = output._group,
			stream    = handle,
		}

		output._count += 1
		output._queued += 1
		runtime._output_frames += 1
		runtime._send.offset += payload
		runtime._send.framed += i64(payload)
		send.data_frames += u64(
			max(1, (payload + int(INITIAL_MAX_FRAME_SIZE) - 1) / int(INITIAL_MAX_FRAME_SIZE)),
		)

		if end_stream {
			runtime._send.final_queued = false
		}

		send_watch_note(s, handle)
		send.cursor_id = handle.stream_id
		send.sweep_left = s._streams._occupied
		send.sweep_pending = false
		// A frame costs its payload, up to what the budget has left: framing a
		// large payload copies nothing, so it may end the budget at once.
		result.work_used += u32(min(max(1, payload), int(work - result.work_used)))

		if present && runtime._send.offset == len(data) {
			dispose, found := owned_queue_take(&runtime._send_queue)
			assert(found)
			runtime._send.offset = 0
			result.status = .Yield
			// The frame just queued sends from the chunk: it owns it now.
			if output_hold_body(output, handle, &dispose) {
				return result, {}, false
			}

			return result, dispose, true
		}
	}
}

// What of one stream's output the connection still holds: body chunks queued
// but not yet framed (chunks), a zero-byte END_STREAM not yet framed (end),
// and the stream's frames in the output queue, written in part or not at all
// (frames), and whether the send pool has room for a stream to queue ahead
// (lookahead).
Stream_Output :: struct {
	chunks: int,
	end:    bool,
	frames: int,
	// DATA payload octets cut into frames for the stream so far: it grows
	// whenever flow control lets the stream's body move, even when chunks
	// and frames stay the same (a chunk sent in several frames, each written
	// before the next is cut).
	data_sent: i64,
	// The send pool has room for one more chunk on top of one for every
	// active stream (lookahead): a producer may queue a stream's next chunk
	// behind a frame still queued without taking the room another stream's
	// first chunk needs.
	lookahead: bool,
	// The send pool has room for one chunk of frame_payload_bytes now: a
	// chunk that size queued now is not refused with Limit_Exceeded for the
	// pool's limits.
	room:      bool,
	// How many chunks of frame_payload_bytes the send pool takes now, one
	// after another (room is pool_free > 0): a producer that parked streams
	// waiting for a chunk wakes that many. A connection without a pool
	// takes any number (max(int)).
	pool_free: int,
	// The stream's send window and the connection's, in octets: a chunk
	// queued past the smaller of the two waits in the engine, holding its
	// place in the send pool, until the peer grants credit (a WINDOW_UPDATE,
	// or SETTINGS raising the initial window). A producer that shares the
	// pool queues no more than the window lets out, and nothing while the
	// window is short of a frame (output_window_short), so a peer that grants
	// no credit pins no chunk. Credit to the stream is a move of its output
	// (connection_output_watch); the connection's is not, since it belongs to
	// no stream.
	window:            i64,
	connection_window: i64,
}

// Owner-serialized, read-only: the stream's output in detail, the parts
// connection_stream_output_pending folds into one answer (pending is chunks >
// 0 || end || frames > 0). A producer that queues its next chunk while
// chunks == 0, !end and frames <= 1 with lookahead keeps a frame queued
// behind the one being written, so a writer that gathers output
// (connection_output_gather) can fill a write, a TLS record, across the two;
// the stream then holds at most two chunks. lookahead holds only while the
// pool's chunk and byte limits have room for a chunk of frame_payload_bytes
// for every active stream and one more, so streams queueing ahead never take
// the room another stream's first chunk needs.
connection_stream_output :: proc(c: ^Connection, handle: Stream_Handle) -> (Stream_Output, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	s := c._state
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return {}, false
	}

	result := Stream_Output {
		chunks    = runtime._send_queue._count,
		end               = runtime._send.final_queued && runtime._handle == handle,
		data_sent         = runtime._send.framed,
		window            = runtime._send_window,
		connection_window = s._inbound._send_window,
	}

	if pool := s._send._pool; pool != nil {
		streams, _ := stream_map_stats(&s._streams)
		chunk := s._config.limits.frame_payload_bytes
		wanted := streams.active + 1
		chunks, bytes := send_pool_held(pool)
		chunk_limit := len(pool.records)
		result.lookahead =
			chunks + wanted <= chunk_limit && bytes <= pool.byte_limit - wanted * chunk
		result.room = chunks < chunk_limit && bytes <= pool.byte_limit - chunk
		bytes_free := (pool.byte_limit - bytes) / max(chunk, 1)
		result.pool_free = max(0, min(chunk_limit - chunks, bytes_free))
		assert(result.room == (result.pool_free > 0))
	} else {
		result.pool_free = max(int)
	}

	result.frames = runtime._output_frames

	return result, true
}

// Counts an output entry's frame for the streams it belongs to: delta 1 when
// it is queued, -1 when it leaves the queue, which the watch is told of. A
// stream keeps its runtime while a frame of it is queued (connection_reap), so
// the counts never go negative.
output_entry_note :: proc(s: ^Connection_State, entry: ^Output_Entry, delta: int) {
	assert(delta == 1 || delta == -1)

	if runtime := receive_runtime(s, entry.stream); runtime != nil {
		runtime._output_frames += delta
		assert(runtime._output_frames >= 0)
		if delta < 0 {
			send_watch_note(s, entry.stream)
		}
	}

	if entry.related_stream == entry.stream {
		return
	}

	if runtime := receive_runtime(s, entry.related_stream); runtime != nil {
		runtime._output_frames += delta
		assert(runtime._output_frames >= 0)
		if delta < 0 {
			send_watch_note(s, entry.related_stream)
		}
	}
}

// Owner-serialized, read-only backpressure query. A producer can retain one
// bounded payload per stream without filling the connection's shared send pool.
// An END_STREAM queued without payload (a zero-byte final DATA) is pending
// too until a flush has framed it.
connection_stream_output_pending :: proc(c: ^Connection, handle: Stream_Handle) -> (bool, bool) {
	if !connection_valid(c) || c._busy {
		return false, false
	}

	s := c._state
	runtime := receive_runtime(s, handle)

	if runtime == nil {
		return false, false
	}

	if runtime._send_queue._count > 0 {
		return true, true
	}

	// The END_STREAM marker of a zero-byte final DATA: no queue entry holds it.
	if runtime._send.final_queued && runtime._handle == handle {
		return true, true
	}

	return runtime._output_frames > 0, true
}
