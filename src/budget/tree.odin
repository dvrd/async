package budget

import rt "base:runtime"
import "core:mem"

// A task's budget: a connection scope under a server scope, an operation scope
// under the connection, and the Bindings that charge allocations to them. The
// tree owns every field; the zero value is an empty tree. If the connection is
// the zero Scope the tree is unmanaged: every open succeeds without charging
// anything, and every allocator it returns is the caller's backing. It is not
// thread-safe: one owner opens and closes it, like the scopes it holds.
Scope_Tree :: struct {
	connection, operation:            Scope,
	// Charges the operation's allocations to operation.
	binding:                          Binding,
	// Charges connection-lifetime storage; created by
	// scope_tree_connection_allocator on first use.
	connection_binding:               Binding,
	// Created (open) rather than retained (share, adopt). The tree closes only
	// the scopes it created.
	_owns_connection, _owns_operation: bool,
}

// Opens connection as a child of server with limits. A zero server leaves the
// tree unmanaged and returns .None. .Invalid_Config if a connection is already
// open; the scope errors of create_child otherwise.
scope_tree_open_connection :: proc(t: ^Scope_Tree, server: Scope, limits: Limits) -> Scope_Error {
	if t == nil do return .Invalid_Handle
	if managed(t.connection) do return .Invalid_Config
	if !managed(server) do return .None
	child, error := create_child(server, limits)

	if error != .None do return error
	t.connection, t._owns_connection = child, true
	return .None
}

// Retains another tree's connection scope instead of creating one (an HTTP/2
// or HTTP/3 stream under its connection). The shared scope is never closed by
// this tree. A zero connection leaves the tree unmanaged.
scope_tree_share_connection :: proc(t: ^Scope_Tree, connection: Scope) -> Scope_Error {
	if t == nil do return .Invalid_Handle
	if managed(t.connection) do return .Invalid_Config
	if !managed(connection) do return .None
	retained, error := retain_scope(connection)

	if error != .None do return error
	t.connection, t._owns_connection = retained, false
	return .None
}

// Opens operation as a child of connection and a Binding on it over backing
// (zero backing = process heap), and returns the Binding's allocator. An
// unmanaged tree returns backing and charges nothing. A failure leaves the
// tree as it was. .Invalid_Config if an operation is already open.
scope_tree_open_operation :: proc(
	t: ^Scope_Tree,
	limits: Limits,
	backing: mem.Allocator = {},
) -> (mem.Allocator, Error) {
	if t == nil do return {}, Allocator_Error.Invalid_Handle
	source := tree_backing(backing)

	if operation_open(t) do return {}, Allocator_Error.Invalid_Config
	if !managed(t.connection) do return source, {}
	child, failure := create_child(t.connection, limits)

	if failure != .None do return {}, failure
	binding, created := create(child, { backing = source })

	if created != nil {
		_ = close(child)
		release_scope(&child)
		return {}, created
	}

	t.operation, t.binding, t._owns_operation = child, binding, true
	return allocator(binding), {}
}

// Opens operation as a child of connection with limits, with no Binding: for
// an operation whose storage an Arena on that scope charges per block. An
// unmanaged tree opens nothing and returns .None. .Invalid_Config if an
// operation is already open.
scope_tree_open_operation_scope :: proc(t: ^Scope_Tree, limits: Limits) -> Scope_Error {
	if t == nil do return .Invalid_Handle
	if operation_open(t) do return .Invalid_Config
	if !managed(t.connection) do return .None
	child, error := create_child(t.connection, limits)

	if error != .None do return error
	t.operation, t._owns_operation = child, true
	return .None
}

// Uses a caller-owned scope as the operation (retained, never closed) and
// charges backing (zero = process heap) to it:
// - backing is itself a Binding's allocator: its scope must cover scope; if
//   not, .Invalid_Config with budget = .Foreign_Root (different root) or
//   .Invalid_Config. The Binding is retained and its allocator returned.
// - backing is an Arena's allocator: the arena's scope must cover scope, as
//   for a Binding's; backing is returned and charges per block (an unmanaged
//   arena with a nonzero scope is .Invalid_Config).
// - Otherwise, for a nonzero scope, backing must support .Free and not be an
//   aggregating allocator; a new Binding is created over it.
// A zero scope with a managed backing still retains that Binding. A zero scope
// with any other backing returns backing unchanged. A failure leaves the tree
// as it was. .Invalid_Config if an operation is already open.
scope_tree_adopt_operation :: proc(
	t: ^Scope_Tree,
	scope: Scope,
	backing: mem.Allocator,
) -> (mem.Allocator, Error) {
	if t == nil do return {}, Allocator_Error.Invalid_Handle
	source := tree_backing(backing)

	if operation_open(t) do return {}, Allocator_Error.Invalid_Config
	if is_arena_allocator(source) do return tree_adopt_arena(t, scope, source)
	inherited := is_managed_allocator(source)

	if !inherited && !managed(scope) do return source, {}
	if inherited && managed(scope) {
		current, _ := allocator_scope(source)

		if !covers(current, scope) {
			cause := Scope_Error.Invalid_Config

			if !same_root(current, scope) do cause = .Foreign_Root
			return {}, cause
		}
	}

	if !inherited && (is_cached_allocator(source) || .Free not_in mem.query_features(source)) {
		return {}, Allocator_Error.Invalid_Config
	}

	retained: Scope
	if managed(scope) {
		owner, refused := retain_scope(scope)

		if refused != .None do return {}, refused
		retained = owner
	}

	binding: Binding
	failure: Error
	if inherited {
		binding, failure = retain_allocator(source)
	} else {
		binding, failure = create(retained, { backing = source })
	}

	if failure != nil {
		release_scope(&retained)
		return {}, failure
	}

	t.operation, t.binding, t._owns_operation = retained, binding, false
	return allocator(binding), {}
}

// Allocator for storage that lives as long as the connection; creates
// connection_binding over backing (zero = process heap) the first time and
// returns its allocator afterwards, whatever backing a later call passes. An
// unmanaged tree returns backing.
scope_tree_connection_allocator :: proc(
	t: ^Scope_Tree,
	backing: mem.Allocator = {},
) -> (mem.Allocator, Error) {
	if t == nil do return {}, Allocator_Error.Invalid_Handle
	source := tree_backing(backing)

	if !managed(t.connection) do return source, {}
	if t.connection_binding._state == nil {
		binding, error := create(t.connection, { backing = source })

		if error != nil do return {}, error
		t.connection_binding = binding
	}

	return allocator(t.connection_binding), {}
}

// Closes the operation scope if the tree opened it, releases binding, then the
// scope. Allocations still outstanding keep their own references and remain
// charged until freed. Idempotent.
scope_tree_close_operation :: proc(t: ^Scope_Tree) {
	if t == nil do return
	if t._owns_operation do _ = close(t.operation)
	binding_release(&t.binding)
	release_scope(&t.operation)
	t._owns_operation = false
}

// scope_tree_close_operation, then the same for the connection and
// connection_binding. Leaves the zero tree. Idempotent.
scope_tree_close :: proc(t: ^Scope_Tree) {
	if t == nil do return
	scope_tree_close_operation(t)
	if t._owns_connection do _ = close(t.connection)
	binding_release(&t.connection_binding)
	release_scope(&t.connection)
	t^ = {}
}

// An arena allocator as the operation's: the arena already charges its own
// scope per block, which must cover scope. The operation retains scope and
// allocates from the arena; no Binding is made.
tree_adopt_arena :: proc(
	t: ^Scope_Tree,
	scope: Scope,
	source: mem.Allocator,
) -> (mem.Allocator, Error) {
	if !managed(scope) do return source, {}
	charged, _ := arena_allocator_scope(source)

	if !managed(charged) do return {}, Allocator_Error.Invalid_Config
	if !covers(charged, scope) {
		if !same_root(charged, scope) do return {}, Scope_Error.Foreign_Root
		return {}, Scope_Error.Invalid_Config
	}

	retained, refused := retain_scope(scope)

	if refused != .None do return {}, refused
	t.operation, t._owns_operation = retained, false
	return source, {}
}

tree_backing :: proc(backing: mem.Allocator) -> mem.Allocator {
	if backing.procedure == nil do return rt.heap_allocator()
	return backing
}

operation_open :: proc(t: ^Scope_Tree) -> bool {
	return managed(t.operation) || t.binding._state != nil
}
