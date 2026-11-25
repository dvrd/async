package tests

import exchange "shared:async/http/exchange"
import http "shared:async/http"
import rt "base:runtime"
import "core:mem"
import charged "shared:async/mem/budget"
import owned "shared:async/mem/owned"
import scopes "shared:async/sync/budget"
import "core:testing"

budget_view :: proc(scope: scopes.Scope) -> scopes.Snapshot {
	value, error := scopes.snapshot(scope)
	assert(error == .None)

	return value
}
metadata_cost :: proc() -> u64 {
	queue, q := charged.allocation_cost(size_of(owned.Chunk), align_of(owned.Chunk))
	leases, l := charged.allocation_cost(size_of(scopes.Lease), align_of(scopes.Lease))
	assert(q.kind == .None && l.kind == .None)

	return queue + leases
}
managed_exchange :: proc(item: ^exchange.Exchange, scope: scopes.Scope, allocator: mem.Allocator) {
	config := exchange.Config {
		chunk_capacity     = 1,
		max_retained_bytes = 256,
		scope              = scope,
	}

	assert(exchange.init(item, .GET, config, allocator).kind == .None)
	assert(exchange.respond(item, {status = 200, content_length = -1}).kind == .None)
}
plain_chunk :: proc(size: int) -> owned.Chunk {
	chunk, error := owned.allocate(size, rt.heap_allocator())
	assert(error.kind == .None)
	chunk.data = chunk.data[:1]
	chunk.data[0] = 42

	return chunk
}

shared_backing_admission_cell :: proc(t: ^testing.T, connection_limit: bool) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	overhead := metadata_cost()
	root_limit := u64(100_000) if connection_limit else 2 * overhead + 96
	conn_limit := 2 * overhead + 96 if connection_limit else u64(100_000)
	root, e := scopes.create_root({bytes = root_limit, streams = 2}, allocator)
	assert(e == .None)
	conn, c := scopes.create_child(root, {bytes = conn_limit, streams = 2})
	assert(c == .None)
	a, ea := scopes.create_child(conn, {bytes = overhead + 128, streams = 1})
	assert(ea == .None)
	b, eb := scopes.create_child(conn, {bytes = overhead + 128, streams = 1})
	assert(eb == .None)
	first, second: exchange.Exchange
	managed_exchange(&first, a, allocator)
	managed_exchange(&second, b, allocator)
	one, two := plain_chunk(64), plain_chunk(64)
	assert(exchange.submit(&first, &one) == .Accepted)
	before := budget_view(root).used
	testing.expect_value(t, before.bytes, 2 * overhead + 64)
	testing.expect_value(t, exchange.submit(&second, &two), .Budget_Rejected)
	testing.expect_value(t, exchange.admission_error(&second), .Limit_Exceeded)
	testing.expect(t, two.allocator.procedure != nil && len(two.storage) == 64)
	testing.expect_value(t, budget_view(root).used, before)
	assert(exchange.finish(&first).kind == .None)
	testing.expect_value(t, budget_view(root).used, before)
	assert(exchange.release_body(&first))
	assert(exchange.submit(&second, &two) == .Accepted)
	exchange.destroy(&first)
	exchange.destroy(&second)
	testing.expect_value(t, budget_view(root).used, scopes.Usage{})
	scopes.release_scope(&a)
	scopes.release_scope(&b)
	scopes.release_scope(&conn)
	scopes.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
global_and_connection_backing_limits_recover_after_actual_release :: proc(t: ^testing.T) {
	shared_backing_admission_cell(t, false)
	shared_backing_admission_cell(t, true)
}

@(test)
stream_admission_is_independent_of_metadata_capacity_and_rolls_back :: proc(t: ^testing.T) {
	root, e := scopes.create_root({bytes = 100_000, streams = 1})
	assert(e == .None)
	first, rejected: exchange.Exchange
	assert(exchange.init(&first, .GET, {chunk_capacity = 8, scope = root}, rt.heap_allocator()).kind == .None)
	before := budget_view(root).used
	error := exchange.init(&rejected, .GET, {chunk_capacity = 1, scope = root}, rt.heap_allocator())
	testing.expect_value(t, error.kind, .Budget_Rejected)
	testing.expect_value(t, error.budget, .Limit_Exceeded)
	testing.expect_value(t, budget_view(root).used, before)
	testing.expect_value(t, rejected.state, .Uninitialized)
	exchange.destroy(&first)
	assert(exchange.init(&rejected, .GET, {chunk_capacity = 1, scope = root}, rt.heap_allocator()).kind == .None)
	exchange.destroy(&rejected)
	testing.expect_value(t, budget_view(root).used, scopes.Usage{})
	scopes.release_scope(&root)
}

@(test)
charged_rebind_is_exact_and_local_backpressure_preserves_the_source_scope :: proc(t: ^testing.T) {
	root, e := scopes.create_root({bytes = 100_000, streams = 1})
	assert(e == .None)
	sender, s := scopes.create_child(root, {bytes = 100_000})
	assert(s == .None)
	receiver, r := scopes.create_child(root, {bytes = 100_000, streams = 1})
	assert(r == .None)
	from, f := charged.create(sender)
	assert(f.kind == .None)
	into, i := charged.create(receiver)
	assert(i.kind == .None)
	item: exchange.Exchange
	managed_exchange(&item, receiver, charged.allocator(into))
	first, a := owned.allocate(64, charged.allocator(into))
	assert(a.kind == .None)
	second, b := owned.allocate(64, charged.allocator(from))
	assert(b.kind == .None)
	assert(exchange.submit(&item, &first) == .Accepted)
	before := budget_view(root).used.bytes
	testing.expect_value(t, exchange.submit(&item, &second), .Backpressure)
	old, valid := charged.allocation_scope(second.allocator, raw_data(second.storage))
	assert(valid)
	testing.expect(t, scopes.same_scope(old, sender))
	testing.expect_value(t, budget_view(root).used.bytes, before)
	assert(exchange.release_body(&item))
	before = budget_view(root).used.bytes
	assert(exchange.submit(&item, &second) == .Accepted)
	testing.expect_value(t, budget_view(root).used.bytes, before)
	testing.expect_value(t, budget_view(sender).used.bytes, u64(0))
	assert(exchange.release_body(&item))
	exchange.destroy(&item)
	charged.release(&from)
	charged.release(&into)
	testing.expect_value(t, budget_view(root).used, scopes.Usage{})
	scopes.release_scope(&sender)
	scopes.release_scope(&receiver)
	scopes.release_scope(&root)
}

Reusable :: struct {
	releases: int,
}
return_reusable :: proc(_: []u8, data: rawptr) {
	(cast(^Reusable)data).releases += 1
}

@(test)
custom_reusable_backing_stays_charged_until_the_producer_physically_frees_it :: proc(t: ^testing.T) {
	root, e := scopes.create_root({bytes = 100_000, streams = 1})
	assert(e == .None)
	binding, created := charged.create(root)
	assert(created.kind == .None)
	allocator := charged.allocator(binding)
	item: exchange.Exchange
	managed_exchange(&item, root, allocator)
	storage, allocated := charged.allocate(binding, 64)
	assert(allocated.kind == .None)
	producer := storage
	state: Reusable
	chunk, adopted := owned.take_custom(&storage, 1, return_reusable, &state)
	assert(adopted.kind == .None)
	before := budget_view(root).used
	testing.expect_value(t, exchange.submit(&item, &chunk), .Invalid)
	testing.expect_value(
		t,
		exchange.submit_backing(&item, &chunk, {allocator = allocator, release_frees_storage = true}),
		.Invalid,
	)
	testing.expect_value(t, budget_view(root).used, before)
	assert(exchange.submit_backing(&item, &chunk, {allocator = allocator}) == .Accepted)
	assert(exchange.release_body(&item))
	testing.expect_value(t, state.releases, 1)
	testing.expect_value(t, budget_view(root).used, before)
	exchange.destroy(&item)
	testing.expect(t, budget_view(root).used.bytes > 0)
	delete(producer, allocator)
	testing.expect_value(t, budget_view(root).used, scopes.Usage{})
	charged.release(&binding)
	scopes.release_scope(&root)
}

@(test)
header_budget_rejection_frees_partial_allocations_and_preserves_head_state :: proc(t: ^testing.T) {
	headers, h := charged.allocation_cost(size_of(http.Header), align_of(http.Header))
	strings, s := charged.allocation_cost(4, align_of(u8))
	assert(h.kind == .None && s.kind == .None)
	root, e := scopes.create_root({bytes = metadata_cost() + headers + strings - 1, streams = 1})
	assert(e == .None)
	item: exchange.Exchange
	assert(exchange.init(&item, .GET, {chunk_capacity = 1, scope = root}, rt.heap_allocator()).kind == .None)
	before := budget_view(root).used
	fields := []http.Header{{"X", "abc"}}
	error := exchange.respond(&item, {status = 200, headers = fields, content_length = 0})
	testing.expect_value(t, error.kind, .Budget_Rejected)
	testing.expect_value(t, budget_view(root).used, before)
	testing.expect_value(t, item.state, .Awaiting_Head)
	assert(exchange.respond(&item, {status = 200, content_length = 0}).kind == .None)
	assert(exchange.finish(&item).kind == .None)
	assert(exchange.complete(&item).kind == .None)
	testing.expect_value(t, budget_view(root).used, scopes.Usage{})
	exchange.destroy(&item)
	scopes.release_scope(&root)
}
