package http2

import "core:testing"
import "core:mem"
import rt "base:runtime"

@(test)
h2_stream_state :: proc(t: ^testing.T) {
	cases := []struct {
		state:  Stream_State,
		action: Stream_Action,
		end:    bool,
		next:   Stream_State,
	} {
		{.Idle, .Send_Headers, false, .Open},
		{.Idle, .Receive_Headers, true, .Half_Closed_Remote},
		{.Reserved_Local, .Send_Headers, false, .Half_Closed_Remote},
		{.Reserved_Local, .Send_Headers, true, .Closed},
		{.Reserved_Remote, .Receive_Headers, false, .Half_Closed_Local},
		{.Reserved_Remote, .Receive_Headers, true, .Closed},
		{.Open, .Send_Data, true, .Half_Closed_Local},
		{.Open, .Receive_Headers, true, .Half_Closed_Remote},
		{.Half_Closed_Local, .Receive_Data, true, .Closed},
		{.Half_Closed_Remote, .Send_Headers, true, .Closed},
		{.Reserved_Local, .Receive_Window_Update, false, .Reserved_Local},
		{.Reserved_Remote, .Send_Window_Update, false, .Reserved_Remote},
	}

	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()

	for c in cases {
		next, e := stream_transition(c.state, c.action, c.end)
		testing.expect_value(t, e.kind, .None)
		testing.expect_value(t, next.state, c.next)
	}

	for state in Stream_State {
		next, e := stream_transition(state, .Receive_Priority)
		testing.expect_value(t, e.kind, .None)
		testing.expect_value(t, next.state, state)
		testing.expect_value(t, next.disposition, .Ignore)
		_, send := stream_transition(state, .Send_Priority)
		testing.expect_value(t, send.kind, .None)
	}

	for action in ([3]Stream_Action{.Receive_Data, .Receive_Window_Update, .Receive_Reset}) {
		_, e := stream_transition(.Idle, action)
		testing.expect(t, e.kind == .Protocol_Violation && e.scope == .Connection && e.code == .Protocol_Error)
	}

	_, closed_remote := stream_transition(.Half_Closed_Remote, .Receive_Headers)
	testing.expect(t, closed_remote.scope == .Stream && closed_remote.code == .Stream_Closed)
	_, reserved_remote := stream_transition(.Reserved_Remote, .Receive_Window_Update)
	testing.expect(t, reserved_remote.scope == .Connection && reserved_remote.code == .Protocol_Error)

	for action in ([2]Stream_Action{.Receive_Headers, .Receive_Promise}) {
		next, e := stream_transition(.Closed, action, false, .Local_Reset, true)
		testing.expect_value(t, e.kind, .None)
		testing.expect_value(t, next.disposition, .Decode_And_Discard)
	}

	for action in ([2]Stream_Action{.Receive_Window_Update, .Receive_Reset}) {
		next, e := stream_transition(.Closed, action, false, .End_Stream, true)
		testing.expect_value(t, e.kind, .None)
		testing.expect_value(t, next.disposition, .Ignore)
	}

	_, strict := stream_transition(.Closed, .Receive_Headers, false, .Local_Reset, false)
	testing.expect(t, strict.scope == .Connection && strict.code == .Stream_Closed)
	_, bad_end := stream_transition(.Open, .Send_Promise, true)
	testing.expect_value(t, bad_end.kind, .Invalid_Input)
}

@(test)
h2_stream_registry :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	registry: Stream_Map
	testing.expect_value(t, stream_map_init(&registry, {.Client, 1, 1, 1}, allocator).kind, .None)
	a, ae := stream_map_local(&registry, end_stream = true)
	testing.expect(t, ae.kind == .None && a.stream_id == 1)
	_, full := stream_map_local(&registry)
	testing.expect_value(t, full.kind, .Limit_Exceeded)
	stats, _ := stream_map_stats(&registry)
	testing.expect(t, stats.active == 1 && stats.last_local_id == 1)
	copy_owner := registry
	_, alias := stream_map_local(&copy_owner)
	testing.expect_value(t, alias.kind, .Invalid_State)
	stream_map_destroy(&copy_owner) // Must not destroy the real owner.
	testing.expect_value(t, stream_map_reserve(&registry, 4096).kind, .None)
	_, still_full := stream_map_local(&registry)
	testing.expect_value(t, still_full.kind, .Limit_Exceeded)
	_, reset := stream_map_step(&registry, a, .Send_Reset)
	testing.expect_value(t, reset.kind, .None)
	testing.expect_value(t, stream_map_reap(&registry, a).kind, .Invalid_State)
	disposition, late := stream_map_step(&registry, a, .Receive_Headers)
	testing.expect(t, late.kind == .None && disposition == .Decode_And_Discard)
	testing.expect_value(t, stream_map_end_grace(&registry, a).kind, .None)
	testing.expect_value(t, stream_map_reap(&registry, a).kind, .None)
	b, be := stream_map_local(&registry)
	testing.expect(t, be.kind == .None && b.stream_id == 3)
	_, stale := stream_map_get(&registry, a)
	testing.expect(t, !stale)
	old_state, _ := stream_map_state(&registry, 1)
	testing.expect_value(t, old_state, .Closed)
	fresh_state, _ := stream_map_state(&registry, 5)
	testing.expect_value(t, fresh_state, .Idle)
	stream_map_destroy(&registry)
	testing.expect_value(t, track.current_memory_allocated, 0)
	// The same stable owner address can be reused; old handles still cannot.
	testing.expect_value(t, stream_map_init(&registry, {.Client, 1, 1, 0}, allocator).kind, .None)
	c, ce := stream_map_local(&registry)
	testing.expect_value(t, ce.kind, .None)
	testing.expect(t, c.owner_id != b.owner_id)
	_, old_owner := stream_map_get(&registry, b)
	testing.expect(t, !old_owner)
	stream_map_destroy(&registry)
	stream_map_destroy(&registry)
	testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
}

@(test)
h2_stream_peer_ids_and_reservations :: proc(t: ^testing.T) {
	registry: Stream_Map
	testing.expect_value(t, stream_map_init(&registry, {.Server, 2, 0, 0}).kind, .None)
	_, refused := stream_map_remote(&registry, 5)
	testing.expect(t, refused.kind == .Limit_Exceeded && refused.scope == .Stream && refused.code == .Refused_Stream)
	stats, _ := stream_map_stats(&registry)
	testing.expect(t, stats.last_remote_id == 5 && stats.occupied == 0)
	state, _ := stream_map_state(&registry, 3)
	testing.expect_value(t, state, .Closed)
	_, lower := stream_map_remote(&registry, 3)
	testing.expect(t, lower.scope == .Connection && lower.code == .Protocol_Error)
	_, wrong_parity := stream_map_remote(&registry, 6)
	testing.expect_value(t, wrong_parity.kind, .Protocol_Violation)
	stream_map_destroy(&registry)
	// Reserved streams do not consume concurrent active admission. Opening a
	// reserved response must separately acquire active capacity.
	testing.expect_value(t, stream_map_init(&registry, {.Client, 2, 0, 1}).kind, .None)
	promise, pe := stream_map_remote(&registry, 2, promised = true)
	testing.expect_value(t, pe.kind, .None)
	_, opening := stream_map_step(&registry, promise, .Receive_Headers)
	testing.expect_value(t, opening.kind, .Limit_Exceeded)
	info, _ := stream_map_get(&registry, promise)
	testing.expect_value(t, info.state, .Reserved_Remote)
	_, reset := stream_map_step(&registry, promise, .Receive_Reset)
	testing.expect_value(t, reset.kind, .None)
	testing.expect_value(t, stream_map_reap(&registry, promise).kind, .None)
	stats, _ = stream_map_stats(&registry)
	testing.expect(t, stats.active == 0 && stats.reserved == 0)
	stream_map_destroy(&registry)
}

@(private)
Stream_Fail :: struct {
	backing:       mem.Allocator,
	call, fail_at: int,
}
@(private)
stream_fail_allocate :: proc(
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
	state := cast(^Stream_Fail)data
	if size > 0 && (mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed) {
		state.call += 1

		if state.call == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h2_stream_allocation_and_exhaustion :: proc(t: ^testing.T) {
	for fail_at in 1 ..= 3 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		failure := Stream_Fail {
			backing = mem.tracking_allocator(&track),
			fail_at = fail_at,
		}

		registry: Stream_Map
		e := stream_map_init(&registry, {.Client, 2, 2, 0}, {stream_fail_allocate, &failure})
		testing.expect_value(t, e.kind, .Allocation_Failed)
		testing.expect(t, registry._self == nil && track.current_memory_allocated == 0)
		failure.fail_at = 0
		testing.expect_value(
			t,
			stream_map_init(&registry, {.Client, 1, 2, 0}, {stream_fail_allocate, &failure}).kind,
			.None,
		)
		handle, he := stream_map_local(&registry)
		testing.expect_value(t, he.kind, .None)
		before := track.current_memory_allocated
		failure.fail_at = failure.call + fail_at
		re := stream_map_reserve(&registry, 4)
		testing.expect_value(t, re.kind, .Allocation_Failed)
		testing.expect_value(t, track.current_memory_allocated, before)
		_, retained := stream_map_get(&registry, handle)
		testing.expect(t, retained)
		failure.fail_at = 0
		testing.expect_value(t, stream_map_reserve(&registry, 4).kind, .None)
		registry._last_local = MAX_STREAM_ID - 2
		last, le := stream_map_local(&registry)
		testing.expect(t, le.kind == .None && last.stream_id == MAX_STREAM_ID)
		_, exhausted := stream_map_local(&registry)
		testing.expect_value(t, exhausted.kind, .Limit_Exceeded)
		stream_map_destroy(&registry)
		testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
h2_stream_index_and_generation :: proc(t: ^testing.T) {
	registry: Stream_Map
	testing.expect_value(t, stream_map_init(&registry, {.Client, 128, 64, 64}).kind, .None)
	defer stream_map_destroy(&registry)
	handles: [128]Stream_Handle

	for i in 0 ..< 64 {
		h, e := stream_map_local(&registry)
		testing.expect_value(t, e.kind, .None)
		handles[i] = h
	}

	// Interleave lower even peer IDs among already registered odd IDs.
	for i in 0 ..< 64 {
		h, e := stream_map_remote(&registry, u32(2 * (i + 1)), promised = true)
		testing.expect_value(t, e.kind, .None)
		handles[64 + i] = h
	}

	testing.expect_value(t, stream_map_reserve(&registry, 65536).kind, .None)
	old := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()

	for id in 1 ..= 128 {
		h, found := stream_map_find(&registry, u32(id))
		testing.expect(t, found && h.stream_id == u32(id))
	}

	// Permuted deletion shifts both ends/middle of the occupied index; every
	// remaining generation-owned handle must keep resolving correctly.
	for i in 0 ..< 128 {
		index := (i * 37) % 128
		h := handles[index]
		_, e := stream_map_step(&registry, h, .Receive_Reset)
		testing.expect_value(t, e.kind, .None)
		testing.expect_value(t, stream_map_reap(&registry, h).kind, .None)
		_, stale := stream_map_get(&registry, h)
		testing.expect(t, !stale)

		for j in i + 1 ..< 128 {
			remaining := handles[(j * 37) % 128]
			_, valid := stream_map_get(&registry, remaining)
			testing.expect(t, valid)
		}
	}

	context = old
	stats, _ := stream_map_stats(&registry)
	testing.expect(t, stats.occupied == 0 && stats.active == 0 && stats.reserved == 0)
	stream_map_destroy(&registry)
	testing.expect_value(t, stream_map_init(&registry, {.Client, 1, 1, 0}).kind, .None)
	h, e := stream_map_local(&registry)
	testing.expect_value(t, e.kind, .None)
	_, reset := stream_map_step(&registry, h, .Receive_Reset)
	testing.expect_value(t, reset.kind, .None)
	// Boundary injection verifies that a depleted slot is permanently retired,
	// not wrapped into an alias of a previously delivered handle.
	registry._slots[h.slot].generation = max(u64)
	h.generation = max(u64)
	testing.expect_value(t, stream_map_reap(&registry, h).kind, .None)
	_, full := stream_map_local(&registry)
	testing.expect_value(t, full.kind, .Limit_Exceeded)
	testing.expect_value(t, stream_map_reserve(&registry, 2).kind, .None)
	fresh, fe := stream_map_local(&registry)
	testing.expect(t, fe.kind == .None && fresh.stream_id == 3 && fresh.slot != h.slot && fresh.generation == 1)
	_, stale := stream_map_get(&registry, h)
	testing.expect(t, !stale)
}

@(private)
Stream_Reentry :: struct {
	backing:       mem.Allocator,
	registry:      ^Stream_Map,
	call, fail_at: int,
	armed:         bool,
}
@(private)
stream_reentry_allocate :: proc(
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
	state := cast(^Stream_Reentry)data
	if size > 0 && (mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed) {
		state.call += 1

		if state.call == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	if mode == .Free && state.armed {
		state.armed = false
		stream_map_destroy(state.registry)
		free(state.registry, state.backing)
		state.registry = nil
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h2_stream_reentrant_physical_disposal :: proc(t: ^testing.T) {
	for rollback in ([2]bool{false, true}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		allocator := mem.tracking_allocator(&track)
		registry := new(Stream_Map, allocator)
		callback := Stream_Reentry {
			backing  = allocator,
			registry = registry,
		}

		testing.expect_value(
			t,
			stream_map_init(registry, {.Client, 1, 1, 0}, {stream_reentry_allocate, &callback}).kind,
			.None,
		)
		callback.armed = true

		if rollback {
			callback.fail_at = callback.call + 3
			e := stream_map_reserve(registry, 4)
			testing.expect_value(t, e.kind, .Allocation_Failed)
		} else {
			stream_map_destroy(registry)
		}

		// The first Free callback destroyed and physically freed the owner.
		// All subsequent cleanup must use detached locals, never its fields.
		testing.expect(t, callback.registry == nil && !callback.armed)
		testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
		mem.tracking_allocator_destroy(&track)
	}
}

@(private)
Stream_Grant_Mode :: enum {
	Error_With_Grant,
	Nil_Success,
	Short_Success,
	Long_Success,
}
@(private)
Stream_Grant_Failure :: struct {
	backing:       mem.Allocator,
	call, fail_at: int,
	unpublished:   []u8,
	mode:          Stream_Grant_Mode,
}
@(private)
stream_grant_failure_allocate :: proc(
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
	state := cast(^Stream_Grant_Failure)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.call += 1

		if state.call == state.fail_at {
			if state.mode == .Nil_Success {
				return nil, nil
			}

			requested := size

			if state.mode == .Short_Success {
				requested -= 1
			}

			if state.mode == .Long_Success {
				requested += 1
			}

			grant, error := state.backing.procedure(
				state.backing.data,
				mode,
				requested,
				alignment,
				old_memory,
				old_size,
				location,
			)
			state.unpublished = grant

			if state.mode == .Error_With_Grant && error == nil {
				error = .Out_Of_Memory
			}

			return grant, error
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h2_stream_error_with_grant :: proc(t: ^testing.T) {
	for fail_at in 1 ..= 3 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		backing := mem.tracking_allocator(&track)
		failure := Stream_Grant_Failure {
			backing = backing,
			fail_at = fail_at,
		}

		registry: Stream_Map
		error := stream_map_init(&registry, {.Client, 2, 2, 0}, {stream_grant_failure_allocate, &failure})
		testing.expect_value(t, error.kind, .Allocation_Failed)
		testing.expect_value(t, track.current_memory_allocated, 0)
		// Negative-evidence cleanup only, after measuring the leak. A passing
		// constructor has already disposed of the unpublished grant.
		if track.current_memory_allocated > 0 {
			delete(failure.unpublished, backing)
		}

		failure.fail_at = 0
		testing.expect_value(
			t,
			stream_map_init(&registry, {.Client, 1, 2, 0}, {stream_grant_failure_allocate, &failure}).kind,
			.None,
		)
		before := track.current_memory_allocated
		failure.fail_at = failure.call + fail_at
		error = stream_map_reserve(&registry, 4)
		testing.expect_value(t, error.kind, .Allocation_Failed)
		testing.expect_value(t, track.current_memory_allocated, before)

		if track.current_memory_allocated > before {
			delete(failure.unpublished, backing)
		}

		stream_map_destroy(&registry)
		testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
h2_stream_unusual_success_grants :: proc(t: ^testing.T) {
	for mode in ([3]Stream_Grant_Mode{.Nil_Success, .Short_Success, .Long_Success}) {
		for point in 1 ..= 3 {
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
			state := Stream_Grant_Failure {
				backing = mem.tracking_allocator(&track),
				fail_at = point,
				mode    = mode,
			}

			registry: Stream_Map
			e := stream_map_init(&registry, {.Client, 2, 2, 0}, {stream_grant_failure_allocate, &state})
			testing.expect_value(t, e.kind, .Allocation_Failed)
			testing.expect(t, registry._self == nil && track.current_memory_allocated == 0)
			state.fail_at = 0
			testing.expect_value(
				t,
				stream_map_init(&registry, {.Client, 1, 1, 0}, {stream_grant_failure_allocate, &state}).kind,
				.None,
			)
			h, he := stream_map_local(&registry)
			testing.expect_value(t, he.kind, .None)
			before := track.current_memory_allocated
			state.fail_at = state.call + point
			e = stream_map_reserve(&registry, 4)
			testing.expect_value(t, e.kind, .Allocation_Failed)
			testing.expect_value(t, track.current_memory_allocated, before)
			_, live := stream_map_get(&registry, h)
			testing.expect(t, live)
			stream_map_destroy(&registry)
			testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
			mem.tracking_allocator_destroy(&track)
		}
	}
}

@(test)
h2_stream_directional :: proc(t: ^testing.T) {
	for role in ([]Role{.Client, .Server}) {
		registry: Stream_Map
		assert(
			stream_map_init(&registry, {role = role, initial_capacity = 4, max_active = 4, max_reserved = 2}, rt.heap_allocator()).kind ==
			.None,
		)
		local, le := stream_map_local(&registry, role == .Server, false)
		assert(le.kind == .None)
		remote, re := stream_map_remote(&registry, 1 if role == .Server else 2, role == .Client, false)
		assert(re.kind == .None)
		before, ok := stream_map_directional_stats(&registry)
		assert(ok)
		testing.expect(
			t,
			before.local_active == (0 if role == .Server else 1) &&
			before.remote_active == (0 if role == .Client else 1),
		)
		promised := local if role == .Server else remote
		action := Stream_Action.Send_Headers if role == .Server else .Receive_Headers
		_, activated := stream_map_step(&registry, promised, action, false)
		assert(activated.kind == .None)
		active, _ := stream_map_directional_stats(&registry)
		testing.expect(t, active.local_active == 1 && active.remote_active == 1)
		// Output DATA END uses this same mutation seam, including server local push.
		ending := Stream_Action.Send_Data if role == .Server else .Receive_Data
		_, closed := stream_map_step(&registry, promised, ending, true)
		assert(closed.kind == .None)
		after, _ := stream_map_directional_stats(&registry)
		testing.expect(
			t,
			after.local_active == (0 if role == .Server else 1) &&
			after.remote_active == (0 if role == .Client else 1),
		)
		_, invalid := stream_map_step(&registry, promised, .Send_Headers)
		testing.expect(t, invalid.kind != .None)
		unchanged, _ := stream_map_directional_stats(&registry)
		testing.expect_value(t, unchanged, after)
		assert(
			stream_map_end_grace(&registry, promised).kind == .None &&
			stream_map_reap(&registry, promised).kind == .None,
		)
		reaped, _ := stream_map_directional_stats(&registry)
		testing.expect_value(t, reaped, after)
		stream_map_destroy(&registry)
	}
}
