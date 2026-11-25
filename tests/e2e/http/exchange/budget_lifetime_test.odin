package tests

import exchange "shared:async/http/exchange"
import http "shared:async/http"
import rt "base:runtime"
import "core:mem"
import charged "shared:async/mem/budget"
import owned "shared:async/mem/owned"
import scopes "shared:async/sync/budget"
import "core:testing"

Physical :: struct {
	scope: scopes.Scope,
	item:  ^exchange.Exchange,
	calls: int,
}
physical_free :: proc(storage: []u8, data: rawptr) {
	state := cast(^Physical)data
	state.calls += 1
	assert(budget_view(state.scope).used.bytes >= u64(len(storage)))
	delete(storage, rt.heap_allocator())
	exchange.destroy(state.item)
	// Queue metadata and stream are gone, but this detached charge must still
	// protect the real callback lifetime until it returns to release_body.
	assert(budget_view(state.scope).used.bytes == u64(len(storage)))
}

@(test)
external_physical_free_reentry_keeps_charge_through_callback_return :: proc(t: ^testing.T) {
	root, e := scopes.create_root({bytes = 100_000, streams = 1})
	assert(e == .None)
	item: exchange.Exchange
	managed_exchange(&item, root, rt.heap_allocator())
	state := Physical {
		scope = root,
		item  = &item,
	}

	storage := make([]u8, 64, rt.heap_allocator())
	chunk, adopted := owned.take_custom(&storage, 1, physical_free, &state)
	assert(adopted.kind == .None)
	assert(exchange.submit_backing(&item, &chunk, {release_frees_storage = true}) == .Accepted)
	testing.expect(t, chunk.release == nil && chunk.data == nil)
	assert(exchange.release_body(&item))
	testing.expect_value(t, state.calls, 1)
	testing.expect_value(t, budget_view(root).used, scopes.Usage{})
	exchange.destroy(&item)
	scopes.release_scope(&root)
}

Metadata_Reentry :: struct {
	item_allocator: mem.Allocator,
	free_item:      bool,
	backing:        mem.Allocator,
	item:           ^exchange.Exchange,
	input:          ^owned.Chunk,
	armed:          bool,
	calls:          int,
}
metadata_reentry :: proc(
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
	state := cast(^Metadata_Reentry)data
	if mode == .Free && state.armed {
		state.armed = false
		state.calls += 1
		assert(state.input.data == nil && state.input.allocator.procedure == nil)
		exchange.destroy(state.item)

		if state.free_item {
			free(state.item, state.item_allocator)
			state.item = nil
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
last_old_scope_release_can_destroy_the_accepted_exchange_after_source_move :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	callback := Metadata_Reentry {
		backing = allocator,
	}

	root, e := scopes.create_root({bytes = 100_000, streams = 1}, {metadata_reentry, &callback})
	assert(e == .None)
	old, o := scopes.create_child(root, {bytes = 100_000})
	assert(o == .None)
	destination, d := scopes.create_child(root, {bytes = 100_000, streams = 1})
	assert(d == .None)
	binding, created := charged.create(root, {backing = allocator, metadata_allocator = allocator})
	assert(created.kind == .None)
	bytes, allocated := charged.allocate(binding, 64)
	assert(allocated.kind == .None)
	assert(charged.rebind_allocation(charged.allocator(binding), raw_data(bytes), old).kind == .None)
	scopes.release_scope(&old) // Allocation lease is now the old node's sole owner.
	chunk, adopted := owned.take_slice(&bytes, charged.allocator(binding))
	assert(adopted.kind == .None)
	item := new(exchange.Exchange, allocator)
	managed_exchange(item, destination, allocator)
	callback.item, callback.input, callback.armed = item, &chunk, true
	callback.free_item, callback.item_allocator = true, allocator
	assert(exchange.submit(item, &chunk) == .Accepted)
	testing.expect_value(t, callback.calls, 1)
	testing.expect_value(t, callback.item, nil)
	testing.expect_value(t, budget_view(root).used, scopes.Usage{})
	charged.release(&binding)
	scopes.release_scope(&destination)
	scopes.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
foreign_root_rejection_preserves_allocation_owner_and_original_accounting :: proc(t: ^testing.T) {
	root, r := scopes.create_root({bytes = 100_000, streams = 1})
	assert(r == .None)
	other, o := scopes.create_root({bytes = 100_000})
	assert(o == .None)
	binding, created := charged.create(other)
	assert(created.kind == .None)
	chunk, allocated := owned.allocate(64, charged.allocator(binding))
	assert(allocated.kind == .None)
	item: exchange.Exchange
	managed_exchange(&item, root, rt.heap_allocator())
	before := budget_view(other).used
	testing.expect_value(t, exchange.submit(&item, &chunk), .Budget_Rejected)
	testing.expect_value(t, exchange.admission_error(&item), .Foreign_Root)
	testing.expect(t, chunk.data != nil)
	testing.expect_value(t, budget_view(other).used, before)
	owned.destroy(&chunk)
	exchange.destroy(&item)
	charged.release(&binding)
	scopes.release_scope(&other)
	scopes.release_scope(&root)
}

Fail_Backing :: struct {
	backing: mem.Allocator,
	reject:  bool,
}
reject_backing :: proc(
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
	state := cast(^Fail_Backing)data
	if size > 0 && state.reject && (mode == .Alloc || mode == .Alloc_Non_Zeroed) {
		return nil, .Out_Of_Memory
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
backing_oom_is_distinct_from_budget_rejection_and_head_can_retry :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, r := scopes.create_root({bytes = 100_000, streams = 1}, allocator)
	assert(r == .None)
	state := Fail_Backing {
		backing = allocator,
	}

	binding, b := charged.create(root, {backing = {reject_backing, &state}, metadata_allocator = allocator})
	assert(b.kind == .None)
	item: exchange.Exchange
	assert(exchange.init(&item, .GET, {chunk_capacity = 1, scope = root}, charged.allocator(binding)).kind == .None)
	before := budget_view(root).used
	state.reject = true
	fields := []http.Header{{"X", "abc"}}
	error := exchange.respond(&item, {status = 200, headers = fields, content_length = 0})
	testing.expect_value(t, error.kind, .Allocation_Failed)
	testing.expect_value(t, error.allocation, .Out_Of_Memory)
	testing.expect_value(t, budget_view(root).used, before)
	testing.expect_value(t, budget_view(root).rejected, u64(0))
	state.reject = false
	assert(exchange.respond(&item, {status = 200, headers = fields, content_length = 0}).kind == .None)
	exchange.destroy(&item)
	charged.release(&binding)
	scopes.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
failed_init_releases_stream_and_matching_binding_owners :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, r := scopes.create_root({streams = 1}, allocator)
	assert(r == .None)
	binding, b := charged.create(root, {backing = allocator, metadata_allocator = allocator})
	assert(b.kind == .None)
	item: exchange.Exchange
	error := exchange.init(&item, .GET, {chunk_capacity = 1, scope = root}, charged.allocator(binding))
	testing.expect_value(t, error.kind, .Budget_Rejected)
	testing.expect_value(t, item.state, .Uninitialized)
	testing.expect_value(t, budget_view(root).used, scopes.Usage{})
	testing.expect_value(t, charged.stats(binding).allocations, u64(0))
	charged.release(&binding)
	scopes.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
managed_empty_chunk_needs_no_backing_charge_and_keeps_normal_queue_semantics :: proc(t: ^testing.T) {
	root, r := scopes.create_root({bytes = 100_000, streams = 1})
	assert(r == .None)
	binding, b := charged.create(root)
	assert(b.kind == .None)
	item: exchange.Exchange
	managed_exchange(&item, root, rt.heap_allocator())
	chunk, allocated := owned.allocate(0, charged.allocator(binding))
	assert(allocated.kind == .None)
	charged.release(&binding) // Empty owner retains no allocation/header references.
	before := budget_view(root).used
	live_binding, live := charged.create(root)
	assert(live.kind == .None)
	truncated, allocated_live := owned.allocate(64, charged.allocator(live_binding))
	assert(allocated_live.kind == .None)
	whole := truncated.storage
	truncated.data, truncated.storage = truncated.data[:0], truncated.storage[:0]
	testing.expect_value(t, exchange.submit(&item, &truncated), .Invalid)
	truncated.storage = whole
	owned.destroy(&truncated)
	charged.release(&live_binding)
	assert(exchange.submit(&item, &chunk) == .Accepted)
	testing.expect_value(t, budget_view(root).used, before)
	assert(exchange.release_body(&item))
	exchange.destroy(&item)
	charged.release(&binding)
	scopes.release_scope(&root)
}

@(test)
exchange_lifetime_survives_original_scope_owner_release :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, r := scopes.create_root({bytes = 100_000, streams = 1}, allocator)
	assert(r == .None)
	item: exchange.Exchange
	managed_exchange(&item, root, allocator)
	chunk := plain_chunk(64)
	assert(exchange.submit(&item, &chunk) == .Accepted)
	borrowed := root // The committed stream/charge owners keep this borrow valid.
	scopes.release_scope(&root)
	assert(exchange.finish(&item).kind == .None)
	testing.expect(t, budget_view(borrowed).used.bytes >= 64)
	assert(exchange.release_body(&item))
	assert(exchange.complete(&item).kind == .None)
	exchange.destroy(&item)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
managed_cancel_failure_and_length_mismatch_release_retained_bytes_and_stream :: proc(t: ^testing.T) {
	for mode in 0 ..< 3 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		allocator := mem.tracking_allocator(&track)
		root, r := scopes.create_root({bytes = 100_000, streams = 1}, allocator)
		assert(r == .None)
		item: exchange.Exchange
		assert(exchange.init(&item, .GET, {chunk_capacity = 1, scope = root}, allocator).kind == .None)
		assert(exchange.respond(&item, {status = 200, content_length = 2}).kind == .None)
		chunk, allocated := owned.allocate(64, allocator)
		assert(allocated.kind == .None)
		chunk.data = chunk.data[:1]
		assert(exchange.submit(&item, &chunk) == .Accepted)

		if mode == 0 {
			assert(exchange.cancel(&item))
		} else if mode == 1 {
			assert(exchange.fail(&item, {kind = .Invalid_Content_Length}))
		} else {
			testing.expect_value(t, exchange.finish(&item).kind, .Length_Mismatch)
		}

		testing.expect_value(t, budget_view(root).used, scopes.Usage{})
		exchange.destroy(&item)
		exchange.destroy(&item)
		scopes.release_scope(&root)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
		mem.tracking_allocator_destroy(&track)
	}
}
