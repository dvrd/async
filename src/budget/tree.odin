package budget

import rt "base:runtime"
import "core:mem"

Scope_Tree :: struct {
	connection, operation:            Scope,
	binding:                          Binding,
	connection_binding:               Binding,
	_owns_connection, _owns_operation: bool,
	_owns_binding:                     bool,
}

scope_tree_open_connection :: proc(t: ^Scope_Tree, server: Scope, limits: Limits) -> Scope_Error {
	if t == nil do return .Invalid_Handle
	if managed(t.connection) do return .Invalid_Config
	if !managed(server) do return .None
	child, error := create_child(server, limits)

	if error != .None do return error
	t.connection, t._owns_connection = child, true
	return .None
}

scope_tree_share_connection :: proc(t: ^Scope_Tree, connection: Scope) -> Scope_Error {
	if t == nil do return .Invalid_Handle
	if managed(t.connection) do return .Invalid_Config
	if !managed(connection) do return .None
	retained, error := retain_scope(connection)

	if error != .None do return error
	t.connection, t._owns_connection = retained, false
	return .None
}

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

	t.operation, t.binding, t._owns_operation, t._owns_binding = child, binding, true, true
	return allocator(binding), {}
}

scope_tree_open_operation_scope :: proc(t: ^Scope_Tree, limits: Limits) -> Scope_Error {
	if t == nil do return .Invalid_Handle
	if operation_open(t) do return .Invalid_Config
	if !managed(t.connection) do return .None
	child, error := create_child(t.connection, limits)

	if error != .None do return error
	t.operation, t._owns_operation = child, true
	return .None
}

scope_tree_bind_operation :: proc(
	t: ^Scope_Tree,
	backing: mem.Allocator = {},
) -> (mem.Allocator, Error) {
	if t == nil do return {}, Allocator_Error.Invalid_Handle
	if !managed(t.operation) || t.binding._state != nil {
		return {}, Allocator_Error.Invalid_Config
	}

	binding, error := create(t.operation, { backing = tree_backing(backing) })

	if error != nil do return {}, error
	t.binding, t._owns_binding = binding, true
	return allocator(binding), {}
}

scope_tree_adopt_operation :: proc(
	t: ^Scope_Tree,
	scope: Scope,
	backing: mem.Allocator,
) -> (mem.Allocator, Error) {
	if t == nil do return {}, Allocator_Error.Invalid_Handle
	source := tree_backing(backing)

	if operation_open(t) do return {}, Allocator_Error.Invalid_Config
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
	t._owns_binding = !inherited
	return allocator(binding), {}
}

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

scope_tree_close_operation :: proc(t: ^Scope_Tree) {
	if t == nil do return
	if t._owns_operation do _ = close(t.operation)
	if t._owns_binding do binding_close(t.binding)
	binding_release(&t.binding)
	release_scope(&t.operation)
	t._owns_operation, t._owns_binding = false, false
}

scope_tree_close :: proc(t: ^Scope_Tree) {
	if t == nil do return
	scope_tree_close_operation(t)
	if t._owns_connection do _ = close(t.connection)
	binding_release(&t.connection_binding)
	release_scope(&t.connection)
	t^ = {}
}

tree_backing :: proc(backing: mem.Allocator) -> mem.Allocator {
	if backing.procedure == nil do return rt.heap_allocator()
	return backing
}

operation_open :: proc(t: ^Scope_Tree) -> bool {
	return managed(t.operation) || t.binding._state != nil
}
