package tests

import exchange "shared:async/http/exchange"
import rt "base:runtime"
import "core:mem"
import charged "shared:async/mem/budget"
import owned "shared:async/mem/owned"
import scopes "shared:async/sync/budget"
import "core:testing"

@(test)
covered_arena_annotation_avoids_duplicate_backing_charge :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, r := scopes.create_root({bytes = 100_000, streams = 1}, allocator)
	assert(r == .None)
	binding, b := charged.create(root, {backing = allocator, metadata_allocator = allocator})
	assert(b.kind == .None)
	storage_allocator := charged.allocator(binding)
	item: exchange.Exchange
	managed_exchange(&item, root, storage_allocator)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = storage_allocator,
		array_allocator = storage_allocator,
		block_size = 128,
		out_band_size = 512,
	)
	chunk, allocated := owned.allocate(64, mem.dynamic_arena_allocator(&arena))
	assert(allocated.kind == .None)
	before := budget_view(root).used
	assert(exchange.submit_backing(&item, &chunk, {allocator_scope = root}) == .Accepted)
	testing.expect_value(t, budget_view(root).used, before)
	assert(exchange.release_body(&item))
	testing.expect_value(t, budget_view(root).used, before)
	exchange.destroy(&item)
	testing.expect(t, budget_view(root).used.bytes > 0)
	mem.dynamic_arena_destroy(&arena)
	testing.expect_value(t, budget_view(root).used, scopes.Usage{})
	charged.release(&binding)
	scopes.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
uncovered_arena_chunk_rejects_without_consuming_owner_or_releasing_storage :: proc(t: ^testing.T) {
	root, r := scopes.create_root({bytes = 100_000, streams = 1})
	assert(r == .None)
	item: exchange.Exchange
	managed_exchange(&item, root, rt.heap_allocator())
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = rt.heap_allocator(),
		array_allocator = rt.heap_allocator(),
		block_size = 128,
		out_band_size = 512,
	)
	chunk, allocated := owned.allocate(64, mem.dynamic_arena_allocator(&arena))
	assert(allocated.kind == .None)
	chunk.data[0] = 73
	before := budget_view(root).used
	testing.expect_value(t, exchange.submit(&item, &chunk), .Invalid)
	testing.expect(t, chunk.allocator.procedure != nil && chunk.data[0] == 73)
	testing.expect_value(t, budget_view(root).used, before)
	owned.destroy(&chunk)
	exchange.destroy(&item)
	mem.dynamic_arena_destroy(&arena)
	scopes.release_scope(&root)
}

@(test)
sibling_arena_annotation_cannot_move_shared_backing_into_another_operation :: proc(t: ^testing.T) {
	root, r := scopes.create_root({bytes = 100_000, streams = 1})
	assert(r == .None)
	source, s := scopes.create_child(root, {bytes = 100_000})
	assert(s == .None)
	destination, d := scopes.create_child(root, {bytes = 100_000, streams = 1})
	assert(d == .None)
	binding, b := charged.create(source)
	assert(b.kind == .None)
	allocator := charged.allocator(binding)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = allocator,
		array_allocator = allocator,
		block_size = 128,
		out_band_size = 512,
	)
	chunk, allocated := owned.allocate(64, mem.dynamic_arena_allocator(&arena))
	assert(allocated.kind == .None)
	item: exchange.Exchange
	managed_exchange(&item, destination, rt.heap_allocator())
	before := budget_view(root).used
	testing.expect_value(t, exchange.submit_backing(&item, &chunk, {allocator_scope = source}), .Invalid)
	testing.expect(t, chunk.allocator.procedure != nil && len(chunk.storage) == 64)
	testing.expect_value(t, budget_view(root).used, before)
	owned.destroy(&chunk)
	exchange.destroy(&item)
	mem.dynamic_arena_destroy(&arena)
	charged.release(&binding)
	scopes.release_scope(&source)
	scopes.release_scope(&destination)
	scopes.release_scope(&root)
}

Query_Poison :: struct {
	queries: int,
}
query_poison :: proc(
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
	if mode == .Query_Features {
		(cast(^Query_Poison)data).queries += 1
	}
	backing := rt.heap_allocator()
	return backing.procedure(backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
normal_backing_admission_does_not_call_allocator_query_callbacks :: proc(t: ^testing.T) {
	root, r := scopes.create_root({bytes = 100_000, streams = 1})
	assert(r == .None)
	state: Query_Poison
	chunk, allocated := owned.allocate(64, {query_poison, &state})
	assert(allocated.kind == .None)
	item: exchange.Exchange
	managed_exchange(&item, root, rt.heap_allocator())
	// Compile and execute through the exact legacy two-argument procedure type.
	legacy: proc(_: ^exchange.Exchange, _: ^owned.Chunk) -> exchange.Submit_Result = exchange.submit
	assert(legacy(&item, &chunk) == .Accepted)
	exchange.destroy(&item)
	testing.expect_value(t, state.queries, 0)
	testing.expect_value(t, budget_view(root).used, scopes.Usage{})
	scopes.release_scope(&root)
}
