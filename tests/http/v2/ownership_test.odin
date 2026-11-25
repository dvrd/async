package http2

import rt "base:runtime"
import "core:mem"
import charged "shared:async/mem/budget"
import owned "shared:async/mem/owned"
import scopes "shared:async/sync/budget"
import "core:testing"

@(test)
h2_owned_chunk_contract :: proc(t: ^testing.T) {
	root, e := scopes.create_root({bytes = 100000, streams = 1})
	assert(e == .None)
	q: Owned_Queue
	testing.expect_value(t, owned_queue_init(&q, 2, 128, root, rt.heap_allocator()).kind, .None)
	baseline, _ := scopes.snapshot(root)
	testing.expect_value(t, baseline.used.streams, u64(0))
	chunk, ce := owned.allocate(96, rt.heap_allocator())
	assert(ce.kind == .None)
	chunk.data = chunk.data[:1]
	testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .None)
	testing.expect(t, chunk.allocator.procedure == nil)
	view, _ := scopes.snapshot(root)
	testing.expect_value(t, view.used.bytes, baseline.used.bytes + 96)
	second, se := owned.allocate(33, rt.heap_allocator())
	assert(se.kind == .None)
	pointer := raw_data(second.storage)
	testing.expect_value(t, owned_queue_submit(&q, &second).kind, .Limit_Exceeded)
	testing.expect_value(t, raw_data(second.storage), pointer)
	owned.destroy(&second)
	buffer, ok := owned_queue_take(&q)
	testing.expect(t, ok)
	owned_queue_destroy(&q)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used.bytes, u64(96))
	testing.expect_value(t, len(buffer.chunk.data), 1)
	owned_buffer_destroy(&buffer)
	owned_buffer_destroy(&buffer)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	// Explicit zero capacity is a real bound, not a default substitution.
	testing.expect_value(t, owned_queue_init(&q, 0, 0, root, rt.heap_allocator()).kind, .None)
	empty, ee := owned.allocate(0, rt.heap_allocator())
	assert(ee.kind == .None)
	testing.expect_value(t, owned_queue_submit(&q, &empty).kind, .Limit_Exceeded)
	owned.destroy(&empty)
	owned_queue_destroy(&q)
	scopes.release_scope(&root)
}

@(test)
h2_owned_managed_rebind :: proc(t: ^testing.T) {
	root, e := scopes.create_root({bytes = 100000})
	assert(e == .None)
	a, ea := scopes.create_child(root, {bytes = 10000})
	assert(ea == .None)
	b, eb := scopes.create_child(root, {bytes = 10000})
	assert(eb == .None)
	binding, be := charged.create(a)
	assert(be.kind == .None)
	allocator := charged.allocator(binding)
	data, de := charged.allocate(binding, 64)
	assert(de.kind == .None)
	chunk, ce := owned.take_slice(&data, allocator)
	assert(ce.kind == .None)
	q: Owned_Queue
	assert(owned_queue_init(&q, 1, 64, b, rt.heap_allocator()).kind == .None)
	before, _ := scopes.snapshot(root)
	testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .None)
	after, _ := scopes.snapshot(root)
	testing.expect_value(t, after.used.bytes, before.used.bytes)
	info, valid := charged.allocation_info(allocator, raw_data(q._slots[0].chunk.storage))
	testing.expect(t, valid && scopes.covers(info.scope, b))
	after_a, _ := scopes.snapshot(a)
	testing.expect_value(t, after_a.used.bytes, u64(0))
	buffer, ok := owned_queue_take(&q)
	assert(ok)
	owned_queue_close(&q)
	testing.expect_value(t, owned_queue_submit(&q, &buffer.chunk).kind, .Closed)
	owned_queue_destroy(&q)
	charged.release(&binding)
	scopes.release_scope(&a)
	scopes.release_scope(&b)
	testing.expect_value(t, len(buffer.chunk.storage), 64)
	owned_buffer_destroy(&buffer)
	final, _ := scopes.snapshot(root)
	testing.expect_value(t, final.used, scopes.Usage{})
	scopes.release_scope(&root)
}

Queue_Disposal :: struct {
	queue:      ^Owned_Queue,
	scope:      scopes.Scope,
	calls:      int,
	free_queue: bool,
}
queue_physical_release :: proc(storage: []u8, data: rawptr) {
	state := cast(^Queue_Disposal)data
	state.calls += 1
	view, _ := scopes.snapshot(state.scope)
	assert(view.used.bytes >= u64(len(storage)))
	queue := state.queue
	state.queue = nil
	owned_queue_destroy(queue)

	if state.free_queue && queue != nil {
		free(queue, rt.heap_allocator())
	}

	delete(storage, rt.heap_allocator())
}
@(test)
h2_owned_reentrant_disposal :: proc(t: ^testing.T) {
	root, e := scopes.create_root({bytes = 100000})
	assert(e == .None)
	q: Owned_Queue
	assert(owned_queue_init(&q, 2, 128, root, rt.heap_allocator()).kind == .None)
	state := Queue_Disposal {
		queue = &q,
		scope = root,
	}

	for _ in 0 ..< 2 {
		storage := make([]u8, 64, rt.heap_allocator())
		chunk, ce := owned.take_custom(&storage, 1, queue_physical_release, &state)
		assert(ce.kind == .None)
		testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .Invalid_Input)
		testing.expect_value(t, owned_queue_submit(&q, &chunk, {release_frees_storage = true}).kind, .None)
	}

	testing.expect(t, owned_queue_release(&q))
	testing.expect_value(t, state.calls, 2)
	view, _ := scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	scopes.release_scope(&root)
}

@(test)
h2_owned_physical_owner_disposal :: proc(t: ^testing.T) {
	root, e := scopes.create_root({bytes = 100000})
	assert(e == .None)
	queue := new(Owned_Queue, rt.heap_allocator())
	assert(owned_queue_init(queue, 2, 128, root, rt.heap_allocator()).kind == .None)
	state := Queue_Disposal {
		queue      = queue,
		scope      = root,
		free_queue = true,
	}

	for _ in 0 ..< 2 {
		storage := make([]u8, 64, rt.heap_allocator())
		chunk, ce := owned.take_custom(&storage, 1, queue_physical_release, &state)
		assert(ce.kind == .None)
		assert(owned_queue_submit(queue, &chunk, {release_frees_storage = true}).kind == .None)
	}

	testing.expect(t, owned_queue_release(queue))
	testing.expect_value(t, state.calls, 2)
	testing.expect(t, state.queue == nil)
	view, _ := scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	scopes.release_scope(&root)
}

@(test)
h2_owned_rejection_preserves_provenance :: proc(t: ^testing.T) {
	root, e := scopes.create_root({bytes = 100000})
	assert(e == .None)
	a, ae := scopes.create_child(root, {bytes = 10000})
	assert(ae == .None)
	b, be := scopes.create_child(root, {bytes = 10000})
	assert(be == .None)
	other_root, fe := scopes.create_root({bytes = 100000})
	assert(fe == .None)
	defer scopes.release_scope(&root); defer scopes.release_scope(&a)
	defer scopes.release_scope(&b); defer scopes.release_scope(&other_root)
	binding, ce := charged.create(a)
	assert(ce.kind == .None)
	defer charged.release(&binding)
	allocator := charged.allocator(binding)
	bytes, allocation := charged.allocate(binding, 96)
	assert(allocation.kind == .None)
	chunk, adopted := owned.take_slice(&bytes, allocator)
	assert(adopted.kind == .None)
	pointer := raw_data(chunk.storage)
	q: Owned_Queue
	assert(owned_queue_init(&q, 2, 1000, other_root, rt.heap_allocator()).kind == .None)
	before, _ := scopes.snapshot(root)
	testing.expect_value(t, owned_queue_submit(&q, &chunk).budget, .Foreign_Root)
	testing.expect_value(t, raw_data(chunk.storage), pointer)
	after, _ := scopes.snapshot(root)
	testing.expect_value(t, after.used, before.used)
	owned_queue_destroy(&q)
	assert(owned_queue_init(&q, 2, 1000, b, rt.heap_allocator()).kind == .None)
	assert(scopes.close(b) == .None)
	testing.expect_value(t, owned_queue_submit(&q, &chunk).budget, .Closed)
	testing.expect_value(t, raw_data(chunk.storage), pointer)
	info, valid := charged.allocation_info(allocator, pointer)
	testing.expect(t, valid && scopes.same_scope(info.scope, a))
	owned_queue_destroy(&q)
	// An interior storage view cannot masquerade as an independently charged
	// whole allocation, even if the visible data lies inside the original grant.
	assert(owned_queue_init(&q, 2, 1000, root, rt.heap_allocator()).kind == .None)
	whole := chunk.storage
	chunk.storage = whole[1:]
	chunk.data = chunk.storage
	testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .Invalid_Input)
	chunk.storage = whole
	chunk.data = whole
	owned.destroy(&chunk)
	owned_queue_destroy(&q)
}

Queue_Grant_Fault :: struct {
	mode:             int,
	actual, reported: []u8,
	frees:            int,
}
queue_grant_fault :: proc(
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
	state := cast(^Queue_Grant_Fault)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		if state.mode == 7 {
			return nil, nil
		}

		storage := make([]u8, size + 32, rt.heap_allocator())
		state.actual = storage
		grant := storage[:size]

		switch state.mode {
		case 1, 4:
			grant = storage[:size - 1]
		case 2, 5:
			grant = storage[:size + 1]
		case 6:
			grant = storage[1:size + 1]
		case 8:
			grant = storage[:0]
		case:
		}

		state.reported = grant

		if state.mode < 3 {
			return grant, .Out_Of_Memory
		}

		return grant, nil
	}
	if mode == .Free && old_memory == raw_data(state.reported) && old_memory != nil {
		assert(old_size == len(state.reported))
		state.frees += 1
		delete(state.actual, rt.heap_allocator())
		state.actual = nil
		state.reported = nil
		return nil, nil
	}
	return rt.heap_allocator().procedure(nil, mode, size, alignment, old_memory, old_size, location)
}
@(test)
h2_owned_constructor_grants :: proc(t: ^testing.T) {
	for managed in ([2]bool{false, true}) {
		for mode in ([8]int{0, 1, 2, 4, 5, 6, 7, 8}) {
			root: scopes.Scope

			if managed {
				error: scopes.Error
				root, error = scopes.create_root({bytes = 100000})
				assert(error == .None)
			}

			fault := Queue_Grant_Fault {
				mode = mode,
			}

			queue: Owned_Queue
			error := owned_queue_init(&queue, 2, 128, root, {queue_grant_fault, &fault})
			testing.expect_value(t, error.kind, .Allocation_Failed)
			testing.expect(t, queue._self == nil && queue._resources._self == nil)
			testing.expect(t, raw_data(fault.actual) == nil)

			if mode != 7 {
				testing.expect_value(t, fault.frees, 1)
			}

			if raw_data(fault.actual) != nil {
				delete(fault.actual, rt.heap_allocator())
			}

			if managed {
				view, _ := scopes.snapshot(root)
				testing.expect_value(t, view.used, scopes.Usage{})
				scopes.release_scope(&root)
			}
		}
	}
}

owned_queue_release :: proc(queue: ^Owned_Queue) -> bool {
	buffer, ok := owned_queue_take(queue)

	if ok {
		owned_buffer_destroy(&buffer)
	}

	return ok
}


// Close prevents new submissions; queued buffers remain owned until consumed or
// destroy. This avoids unbounded callback loops and preserves pending I/O leases.
owned_queue_close :: proc(queue: ^Owned_Queue) {
	if queue != nil && queue._self == queue {
		queue._closed = true
	}
}
