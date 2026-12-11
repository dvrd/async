package budget

import rt "base:runtime"
import "core:mem"
import "core:sync"
import "core:testing"

@(test)
scope_tree_open_paths_return_accounting_to_zero_after_close :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	heap := mem.tracking_allocator(&track)
	server, se := create_root({bytes = 1 << 20, streams = 4}, heap)
	assert(se == .None)

	tree: Scope_Tree
	testing.expect_value(t, scope_tree_open_connection(&tree, server, {bytes = 1 << 16}), Scope_Error.None)
	testing.expect(t, managed(tree.connection))
	testing.expect_value(t, usage(tree.connection).depth, 2)
	testing.expect_value(t, scope_tree_open_connection(&tree, server, {}), Scope_Error.Invalid_Config)

	operation, oe := scope_tree_open_operation(&tree, {bytes = 4096}, heap)
	testing.expect_value(t, oe, nil)
	testing.expect(t, is_managed_allocator(operation))
	testing.expect_value(t, usage(tree.operation).depth, 3)
	_, twice := scope_tree_open_operation(&tree, {bytes = 4096}, heap)
	testing.expect_value(t, twice, Allocator_Error.Invalid_Config)

	persistent, pe := scope_tree_connection_allocator(&tree, heap)
	testing.expect_value(t, pe, nil)
	again, _ := scope_tree_connection_allocator(&tree)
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
	operation_scope, _ := retain_scope(tree.operation)
	scope_tree_close_operation(&tree)
	testing.expect(t, !managed(tree.operation) && tree.binding == (Binding{}))
	testing.expect(t, usage(operation_scope).closed)
	testing.expect(t, usage(operation_scope).used.bytes >= 100)
	scope_tree_close_operation(&tree)
	assert(mem.free_bytes(request, operation) == nil)
	testing.expect_value(t, usage(operation_scope).used.bytes, u64(0))
	release_scope(&operation_scope)

	// A second operation opens on the same connection.
	next, ne := scope_tree_open_operation(&tree, {bytes = 4096}, heap)
	testing.expect_value(t, ne, nil)
	body, be := mem.alloc_bytes(64, 16, next)
	assert(be == nil)
	assert(mem.free_bytes(body, next) == nil)

	assert(mem.free_bytes(header, persistent) == nil)
	scope_tree_close(&tree)
	testing.expect(t, tree == (Scope_Tree{}))
	scope_tree_close(&tree)
	snapshot := usage(server)
	testing.expect_value(t, snapshot.used, Usage{})
	testing.expect_value(t, snapshot.scope_nodes, u64(1))
	testing.expect(t, !snapshot.closed)
	release_scope(&server)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
scope_tree_shared_connection_is_never_closed_by_the_sharer :: proc(t: ^testing.T) {
	server, se := create_root({bytes = 1 << 20, streams = 4})
	assert(se == .None)
	defer release_scope(&server)

	connection: Scope_Tree
	assert(scope_tree_open_connection(&connection, server, {bytes = 1 << 16}) == .None)
	stream: Scope_Tree
	testing.expect_value(t, scope_tree_share_connection(&stream, connection.connection), Scope_Error.None)
	testing.expect(t, same_scope(stream.connection, connection.connection))
	testing.expect_value(t, scope_tree_share_connection(&stream, connection.connection), Scope_Error.Invalid_Config)

	allocator, ae := scope_tree_open_operation(&stream, {bytes = 4096})
	testing.expect_value(t, ae, nil)
	bytes, be := mem.alloc_bytes(128, 16, allocator)
	assert(be == nil)
	testing.expect(t, usage(connection.connection).used.bytes >= 128)
	assert(mem.free_bytes(bytes, allocator) == nil)

	scope_tree_close(&stream)
	testing.expect(t, stream == (Scope_Tree{}))
	snapshot := usage(connection.connection)
	testing.expect(t, !snapshot.closed, "a shared connection stays open")
	testing.expect_value(t, snapshot.used.bytes, u64(0))
	testing.expect_value(t, snapshot.scope_nodes, u64(2))

	scope_tree_close(&connection)
	testing.expect_value(t, usage(server).scope_nodes, u64(1))
	testing.expect_value(t, usage(server).used, Usage{})
}

@(test)
scope_tree_adopt_operation_checks_coverage_and_returns_accounting_to_zero :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	heap := mem.tracking_allocator(&track)
	root, re := create_root({bytes = 1 << 20}, heap)
	assert(re == .None)
	parent, _ := create_child(root, {bytes = 1 << 16})
	child, _ := create_child(parent, {bytes = 1 << 12})
	sibling, _ := create_child(root, {bytes = 1 << 12})
	stranger, fe := create_root({bytes = 1 << 20}, heap)
	assert(fe == .None)

	inherited, ie := create(child, {backing = heap, metadata_allocator = heap})
	assert(ie == nil)
	managed := allocator(inherited)

	// A Binding's allocator must cover the adopted scope: charge it or a descendant.
	tree: Scope_Tree
	_, uncovered := scope_tree_adopt_operation(&tree, sibling, managed)
	testing.expect_value(t, uncovered, Scope_Error.Invalid_Config)
	_, other := scope_tree_adopt_operation(&tree, stranger, managed)
	testing.expect_value(t, other, Scope_Error.Foreign_Root)
	testing.expect(t, tree == (Scope_Tree{}), "a refusal leaves the tree as it was")

	// A covered scope keeps the caller's Binding, retained by the tree.
	adopted, ae := scope_tree_adopt_operation(&tree, parent, managed)
	testing.expect_value(t, ae, nil)
	testing.expect(t, adopted == managed)
	_, twice := scope_tree_adopt_operation(&tree, parent, managed)
	testing.expect_value(t, twice, Allocator_Error.Invalid_Config)
	binding_release(&inherited)
	bytes, be := mem.alloc_bytes(64, 16, adopted)
	assert(be == nil)
	testing.expect(t, usage(parent).used.bytes >= 64)
	assert(mem.free_bytes(bytes, adopted) == nil)
	scope_tree_close(&tree)
	testing.expect(t, !usage(parent).closed, "an adopted scope is never closed by the tree")

	// A plain backing is charged to the adopted scope through a new Binding.
	charged, ce := scope_tree_adopt_operation(&tree, child, heap)
	testing.expect_value(t, ce, nil)
	testing.expect(t, is_managed_allocator(charged))
	scope, _ := allocator_scope(charged)
	testing.expect(t, same_scope(scope, child))
	bytes, be = mem.alloc_bytes(64, 16, charged)
	assert(be == nil)
	testing.expect(t, usage(child).used.bytes >= 64)
	assert(mem.free_bytes(bytes, charged) == nil)
	scope_tree_close(&tree)

	// An aggregating backing cannot release one allocation's charge.
	arena: mem.Arena
	storage: [256]u8
	mem.arena_init(&arena, storage[:])
	_, cached := scope_tree_adopt_operation(&tree, child, mem.arena_allocator(&arena))
	testing.expect_value(t, cached, Allocator_Error.Invalid_Config)

	// A zero scope over a plain backing changes nothing.
	plain, pe := scope_tree_adopt_operation(&tree, {}, heap)
	testing.expect_value(t, pe, nil)
	testing.expect(t, plain == heap)
	testing.expect(t, tree == (Scope_Tree{}))

	for owner in ([]^Scope{&child, &sibling, &parent, &stranger, &root}) {
		testing.expect_value(t, usage(owner^).used, Usage{})
	}
	testing.expect_value(t, usage(root).scope_nodes, u64(4))
	release_scope(&child)
	release_scope(&sibling)
	release_scope(&parent)
	release_scope(&stranger)
	release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
scope_tree_without_a_server_is_unmanaged :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	heap := mem.tracking_allocator(&track)

	tree: Scope_Tree
	testing.expect_value(t, scope_tree_open_connection(&tree, {}, {}), Scope_Error.None)
	testing.expect_value(t, scope_tree_share_connection(&tree, {}), Scope_Error.None)
	operation, oe := scope_tree_open_operation(&tree, {}, heap)
	testing.expect_value(t, oe, nil)
	testing.expect(t, operation == heap)
	persistent, pe := scope_tree_connection_allocator(&tree, heap)
	testing.expect_value(t, pe, nil)
	testing.expect(t, persistent == heap)
	fallback, _ := scope_tree_open_operation(&tree, {})
	testing.expect(t, fallback.procedure == rt.heap_allocator().procedure, "a zero backing is the process heap")
	testing.expect(t, tree == (Scope_Tree{}))
	scope_tree_close(&tree)
	testing.expect_value(t, track.current_memory_allocated, i64(0))

	testing.expect_value(t, scope_tree_open_connection(nil, {}, {}), Scope_Error.Invalid_Handle)
	_, missing := scope_tree_open_operation(nil, {})
	testing.expect_value(t, missing, Allocator_Error.Invalid_Handle)
	scope_tree_close(nil)
}

@(test)
scope_tree_refused_operation_leaves_the_tree_as_it_was :: proc(t: ^testing.T) {
	server, se := create_root({bytes = 1 << 20})
	assert(se == .None)
	defer release_scope(&server)

	tree: Scope_Tree
	assert(scope_tree_open_connection(&tree, server, {bytes = 1 << 16}) == .None)
	assert(close(tree.connection) == .None)
	_, closed := scope_tree_open_operation(&tree, {bytes = 4096})
	testing.expect_value(t, closed, Scope_Error.Closed)
	testing.expect(t, !managed(tree.operation) && tree.binding == (Binding{}))
	_, later := scope_tree_connection_allocator(&tree)
	testing.expect_value(t, later, nil)
	scope_tree_close(&tree)
	testing.expect_value(t, usage(server).scope_nodes, u64(1))

	// A full-depth server cannot hold a connection.
	deepest := server
	chain: [MAX_DEPTH]Scope
	for depth in 1 ..< MAX_DEPTH {
		next, error := create_child(deepest, {})
		assert(error == .None)
		chain[depth] = next
		deepest = next
	}
	testing.expect_value(t, scope_tree_open_connection(&tree, deepest, {}), Scope_Error.Depth_Exceeded)
	testing.expect(t, tree == (Scope_Tree{}))
	for depth := MAX_DEPTH - 1; depth >= 1; depth -= 1 {
		release_scope(&chain[depth])
	}
}

// Closing an operation closes the Binding the tree made for it, and only that:
// one adopted from the caller's allocator stays open for its owner.
@(test)
scope_tree_closes_the_operation_binding_it_made :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 1 << 20})
	assert(re == .None)
	defer release_scope(&root)
	made: Scope_Tree
	assert(scope_tree_share_connection(&made, root) == .None)
	allocator, error := scope_tree_adopt_operation(&made, root, {})
	assert(error == nil)
	kept, _ := retain_allocator(allocator)
	scope_tree_close_operation(&made)
	testing.expect(t, sync.atomic_load(&kept._state.closed))
	binding_release(&kept)
	scope_tree_close(&made)
	caller, ce := create(root)
	assert(ce == nil)
	defer binding_release(&caller)
	adopted: Scope_Tree
	_, adopt_error := scope_tree_adopt_operation(&adopted, root, budget_allocator(caller))
	assert(adopt_error == nil)
	scope_tree_close(&adopted)
	testing.expect(t, !sync.atomic_load(&caller._state.closed))
}

budget_allocator :: proc(b: Binding) -> mem.Allocator { return allocator(b) }
