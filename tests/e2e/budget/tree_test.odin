package budget_test

import rt "base:runtime"
import "core:mem"
import "core:testing"
import "shared:async/budget"

@(test)
scope_tree_open_paths_return_accounting_to_zero_after_close :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	heap := mem.tracking_allocator(&track)
	server, se := budget.create_root({bytes = 1 << 20, streams = 4}, heap)
	assert(se == .None)

	tree: budget.Scope_Tree
	testing.expect_value(t, budget.scope_tree_open_connection(&tree, server, {bytes = 1 << 16}), budget.Error.None)
	testing.expect(t, budget.managed(tree.connection))
	testing.expect_value(t, usage(tree.connection).depth, 2)
	testing.expect_value(t, budget.scope_tree_open_connection(&tree, server, {}), budget.Error.Invalid_Config)

	operation, oe := budget.scope_tree_open_operation(&tree, {bytes = 4096}, heap)
	testing.expect_value(t, oe.kind, budget.Allocator_Error_Kind.None)
	testing.expect(t, budget.is_managed_allocator(operation))
	testing.expect_value(t, usage(tree.operation).depth, 3)
	_, twice := budget.scope_tree_open_operation(&tree, {bytes = 4096}, heap)
	testing.expect_value(t, twice.kind, budget.Allocator_Error_Kind.Invalid_Config)

	persistent, pe := budget.scope_tree_connection_allocator(&tree, heap)
	testing.expect_value(t, pe.kind, budget.Allocator_Error_Kind.None)
	again, _ := budget.scope_tree_connection_allocator(&tree)
	testing.expect(t, again == persistent, "the connection Binding is created once")

	request, re := mem.alloc_bytes(100, 16, operation)
	assert(re == nil)
	header, he := mem.alloc_bytes(200, 16, persistent)
	assert(he == nil)
	testing.expect(t, usage(tree.operation).used.bytes >= 100)
	testing.expect(t, usage(tree.connection).used.bytes >= 300)
	testing.expect_value(t, usage(server).used.bytes, usage(tree.connection).used.bytes)

	// An operation refused by its own limit leaves the connection's charge alone.
	_, refused := mem.alloc_bytes(8192, 16, operation)
	testing.expect_value(t, refused, mem.Allocator_Error.Out_Of_Memory)

	// Closing the operation keeps the outstanding allocation charged until it is
	// freed, and closes the operation scope to new charges.
	operation_scope, _ := budget.retain_scope(tree.operation)
	budget.scope_tree_close_operation(&tree)
	testing.expect(t, !budget.managed(tree.operation) && tree.binding == (budget.Binding{}))
	testing.expect(t, usage(operation_scope).closed)
	testing.expect(t, usage(operation_scope).used.bytes >= 100)
	budget.scope_tree_close_operation(&tree)
	assert(mem.free_bytes(request, operation) == nil)
	testing.expect_value(t, usage(operation_scope).used.bytes, u64(0))
	budget.release_scope(&operation_scope)

	// A second operation opens on the same connection.
	next, ne := budget.scope_tree_open_operation(&tree, {bytes = 4096}, heap)
	testing.expect_value(t, ne.kind, budget.Allocator_Error_Kind.None)
	body, be := mem.alloc_bytes(64, 16, next)
	assert(be == nil)
	assert(mem.free_bytes(body, next) == nil)

	assert(mem.free_bytes(header, persistent) == nil)
	budget.scope_tree_close(&tree)
	testing.expect(t, tree == (budget.Scope_Tree{}))
	budget.scope_tree_close(&tree)
	snapshot := usage(server)
	testing.expect_value(t, snapshot.used, budget.Usage{})
	testing.expect_value(t, snapshot.scope_nodes, u64(1))
	testing.expect(t, !snapshot.closed)
	budget.release_scope(&server)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
scope_tree_shared_connection_is_never_closed_by_the_sharer :: proc(t: ^testing.T) {
	server, se := budget.create_root({bytes = 1 << 20, streams = 4})
	assert(se == .None)
	defer budget.release_scope(&server)

	connection: budget.Scope_Tree
	assert(budget.scope_tree_open_connection(&connection, server, {bytes = 1 << 16}) == .None)
	stream: budget.Scope_Tree
	testing.expect_value(t, budget.scope_tree_share_connection(&stream, connection.connection), budget.Error.None)
	testing.expect(t, budget.same_scope(stream.connection, connection.connection))
	testing.expect_value(t, budget.scope_tree_share_connection(&stream, connection.connection), budget.Error.Invalid_Config)

	allocator, ae := budget.scope_tree_open_operation(&stream, {bytes = 4096})
	testing.expect_value(t, ae.kind, budget.Allocator_Error_Kind.None)
	bytes, be := mem.alloc_bytes(128, 16, allocator)
	assert(be == nil)
	testing.expect(t, usage(connection.connection).used.bytes >= 128)
	assert(mem.free_bytes(bytes, allocator) == nil)

	budget.scope_tree_close(&stream)
	testing.expect(t, stream == (budget.Scope_Tree{}))
	snapshot := usage(connection.connection)
	testing.expect(t, !snapshot.closed, "a shared connection stays open")
	testing.expect_value(t, snapshot.used.bytes, u64(0))
	testing.expect_value(t, snapshot.scope_nodes, u64(2))

	budget.scope_tree_close(&connection)
	testing.expect_value(t, usage(server).scope_nodes, u64(1))
	testing.expect_value(t, usage(server).used, budget.Usage{})
}

@(test)
scope_tree_adopt_operation_checks_coverage_and_returns_accounting_to_zero :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	heap := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 1 << 20}, heap)
	assert(re == .None)
	parent, _ := budget.create_child(root, {bytes = 1 << 16})
	child, _ := budget.create_child(parent, {bytes = 1 << 12})
	sibling, _ := budget.create_child(root, {bytes = 1 << 12})
	stranger, fe := budget.create_root({bytes = 1 << 20}, heap)
	assert(fe == .None)

	inherited, ie := budget.create(child, {backing = heap, metadata_allocator = heap})
	assert(ie.kind == .None)
	managed := budget.allocator(inherited)

	// A Binding's allocator must cover the adopted scope: charge it or a descendant.
	tree: budget.Scope_Tree
	_, uncovered := budget.scope_tree_adopt_operation(&tree, sibling, managed)
	testing.expect_value(t, uncovered.kind, budget.Allocator_Error_Kind.Invalid_Config)
	testing.expect_value(t, uncovered.budget, budget.Error.Invalid_Config)
	_, other := budget.scope_tree_adopt_operation(&tree, stranger, managed)
	testing.expect_value(t, other.kind, budget.Allocator_Error_Kind.Invalid_Config)
	testing.expect_value(t, other.budget, budget.Error.Foreign_Root)
	testing.expect(t, tree == (budget.Scope_Tree{}), "a refusal leaves the tree as it was")

	// A covered scope keeps the caller's Binding, retained by the tree.
	adopted, ae := budget.scope_tree_adopt_operation(&tree, parent, managed)
	testing.expect_value(t, ae.kind, budget.Allocator_Error_Kind.None)
	testing.expect(t, adopted == managed)
	_, twice := budget.scope_tree_adopt_operation(&tree, parent, managed)
	testing.expect_value(t, twice.kind, budget.Allocator_Error_Kind.Invalid_Config)
	budget.binding_release(&inherited)
	bytes, be := mem.alloc_bytes(64, 16, adopted)
	assert(be == nil)
	testing.expect(t, usage(parent).used.bytes >= 64)
	assert(mem.free_bytes(bytes, adopted) == nil)
	budget.scope_tree_close(&tree)
	testing.expect(t, !usage(parent).closed, "an adopted scope is never closed by the tree")

	// A plain backing is charged to the adopted scope through a new Binding.
	charged, ce := budget.scope_tree_adopt_operation(&tree, child, heap)
	testing.expect_value(t, ce.kind, budget.Allocator_Error_Kind.None)
	testing.expect(t, budget.is_managed_allocator(charged))
	scope, _ := budget.allocator_scope(charged)
	testing.expect(t, budget.same_scope(scope, child))
	bytes, be = mem.alloc_bytes(64, 16, charged)
	assert(be == nil)
	testing.expect(t, usage(child).used.bytes >= 64)
	assert(mem.free_bytes(bytes, charged) == nil)
	budget.scope_tree_close(&tree)

	// An aggregating backing cannot release one allocation's charge.
	arena: mem.Arena
	storage: [256]u8
	mem.arena_init(&arena, storage[:])
	_, cached := budget.scope_tree_adopt_operation(&tree, child, mem.arena_allocator(&arena))
	testing.expect_value(t, cached.kind, budget.Allocator_Error_Kind.Invalid_Config)

	// A zero scope over a plain backing changes nothing.
	plain, pe := budget.scope_tree_adopt_operation(&tree, {}, heap)
	testing.expect_value(t, pe.kind, budget.Allocator_Error_Kind.None)
	testing.expect(t, plain == heap)
	testing.expect(t, tree == (budget.Scope_Tree{}))

	for owner in ([]^budget.Scope{&child, &sibling, &parent, &stranger, &root}) {
		testing.expect_value(t, usage(owner^).used, budget.Usage{})
	}
	testing.expect_value(t, usage(root).scope_nodes, u64(4))
	budget.release_scope(&child)
	budget.release_scope(&sibling)
	budget.release_scope(&parent)
	budget.release_scope(&stranger)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
scope_tree_without_a_server_is_unmanaged :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	heap := mem.tracking_allocator(&track)

	tree: budget.Scope_Tree
	testing.expect_value(t, budget.scope_tree_open_connection(&tree, {}, {}), budget.Error.None)
	testing.expect_value(t, budget.scope_tree_share_connection(&tree, {}), budget.Error.None)
	operation, oe := budget.scope_tree_open_operation(&tree, {}, heap)
	testing.expect_value(t, oe.kind, budget.Allocator_Error_Kind.None)
	testing.expect(t, operation == heap)
	persistent, pe := budget.scope_tree_connection_allocator(&tree, heap)
	testing.expect_value(t, pe.kind, budget.Allocator_Error_Kind.None)
	testing.expect(t, persistent == heap)
	fallback, _ := budget.scope_tree_open_operation(&tree, {})
	testing.expect(t, fallback.procedure == rt.heap_allocator().procedure, "a zero backing is the process heap")
	testing.expect(t, tree == (budget.Scope_Tree{}))
	budget.scope_tree_close(&tree)
	testing.expect_value(t, track.current_memory_allocated, i64(0))

	testing.expect_value(t, budget.scope_tree_open_connection(nil, {}, {}), budget.Error.Invalid_Handle)
	_, missing := budget.scope_tree_open_operation(nil, {})
	testing.expect_value(t, missing.kind, budget.Allocator_Error_Kind.Invalid_Handle)
	budget.scope_tree_close(nil)
}

@(test)
scope_tree_refused_operation_leaves_the_tree_as_it_was :: proc(t: ^testing.T) {
	server, se := budget.create_root({bytes = 1 << 20})
	assert(se == .None)
	defer budget.release_scope(&server)

	tree: budget.Scope_Tree
	assert(budget.scope_tree_open_connection(&tree, server, {bytes = 1 << 16}) == .None)
	assert(budget.close(tree.connection) == .None)
	_, closed := budget.scope_tree_open_operation(&tree, {bytes = 4096})
	testing.expect_value(t, closed.kind, budget.Allocator_Error_Kind.Budget_Rejected)
	testing.expect_value(t, closed.budget, budget.Error.Closed)
	testing.expect(t, !budget.managed(tree.operation) && tree.binding == (budget.Binding{}))
	_, later := budget.scope_tree_connection_allocator(&tree)
	testing.expect_value(t, later.kind, budget.Allocator_Error_Kind.None)
	budget.scope_tree_close(&tree)
	testing.expect_value(t, usage(server).scope_nodes, u64(1))

	// A full-depth server cannot hold a connection.
	deepest := server
	chain: [budget.MAX_DEPTH]budget.Scope
	for depth in 1 ..< budget.MAX_DEPTH {
		next, error := budget.create_child(deepest, {})
		assert(error == .None)
		chain[depth] = next
		deepest = next
	}
	testing.expect_value(t, budget.scope_tree_open_connection(&tree, deepest, {}), budget.Error.Depth_Exceeded)
	testing.expect(t, tree == (budget.Scope_Tree{}))
	for depth := budget.MAX_DEPTH - 1; depth >= 1; depth -= 1 {
		budget.release_scope(&chain[depth])
	}
}
