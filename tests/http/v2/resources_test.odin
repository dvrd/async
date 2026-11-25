package http2

import rt "base:runtime"
import "core:mem"
import charged "shared:async/mem/budget"
import scopes "shared:async/sync/budget"
import "core:testing"

@(test)
h2_resource_lifetime :: proc(t: ^testing.T) {
	root, e := scopes.create_root({bytes = 100000, streams = 1})
	assert(e == .None)
	owner: Resources
	testing.expect_value(t, resources_init(&owner, root, rt.heap_allocator()).kind, .None)
	copy_owner := owner
	testing.expect(t, resources_allocator(&copy_owner).procedure == nil)
	_, bad := resources_stream_acquire(&copy_owner)
	testing.expect_value(t, bad.kind, .Invalid_State)
	lease, admitted := resources_stream_acquire(&owner)
	testing.expect_value(t, admitted.kind, .None)
	_, rejected := resources_stream_acquire(&owner)
	testing.expect_value(t, rejected.kind, .Budget_Rejected)
	view, _ := scopes.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	resources_destroy(&owner)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	scopes.release(&lease)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	resources_destroy(&owner)
	scopes.release_scope(&root)
	// An arena's Free cannot prove physical release of per-connection storage.
	backing: [256]u8
	arena: mem.Arena
	mem.arena_init(&arena, backing[:])
	testing.expect_value(t, resources_init(&owner, {}, mem.arena_allocator(&arena)).kind, .Invalid_Config)
	testing.expect_value(t, resources_init(&owner, {}, rt.heap_allocator()).kind, .None)
	empty, unscoped := resources_stream_acquire(&owner)
	testing.expect_value(t, unscoped.kind, .None)
	scopes.release(&empty)
	resources_destroy(&owner)
}

@(test)
h2_resource_managed_allocator_without_scope :: proc(t: ^testing.T) {
	root, e := scopes.create_root({bytes = 100000})
	assert(e == .None)
	binding, created := charged.create(root)
	assert(created.kind == .None)
	owner: Resources
	testing.expect_value(t, resources_init(&owner, {}, charged.allocator(binding)).kind, .None)
	charged.release(&binding)
	allocator := resources_allocator(&owner)
	data, allocation := mem.alloc_bytes(64, mem.DEFAULT_ALIGNMENT, allocator)
	testing.expect(t, allocation == nil && len(data) == 64)
	resources_destroy(&owner)
	// The physical allocation retains the last Binding owner independently.
	delete(data, allocator)
	view, _ := scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	scopes.release_scope(&root)
}
