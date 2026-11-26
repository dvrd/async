package http2

import rt "base:runtime"
import "core:mem"
import "shared:async/budget"
import "core:testing"

@(test)
h2_resource_lifetime :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100000, streams = 1})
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
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	resources_destroy(&owner)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	budget.release(&lease)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	resources_destroy(&owner)
	budget.release_scope(&root)
	// An arena's Free cannot prove physical release of per-connection storage.
	backing: [256]u8
	arena: mem.Arena
	mem.arena_init(&arena, backing[:])
	testing.expect_value(t, resources_init(&owner, {}, mem.arena_allocator(&arena)).kind, .Invalid_Config)
	testing.expect_value(t, resources_init(&owner, {}, rt.heap_allocator()).kind, .None)
	empty, unscoped := resources_stream_acquire(&owner)
	testing.expect_value(t, unscoped.kind, .None)
	budget.release(&empty)
	resources_destroy(&owner)
}

@(test)
h2_resource_managed_allocator_without_scope :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100000})
	assert(e == .None)
	binding, created := budget.create(root)
	assert(created.kind == .None)
	owner: Resources
	testing.expect_value(t, resources_init(&owner, {}, budget.allocator(binding)).kind, .None)
	budget.binding_release(&binding)
	allocator := resources_allocator(&owner)
	data, allocation := mem.alloc_bytes(64, mem.DEFAULT_ALIGNMENT, allocator)
	testing.expect(t, allocation == nil && len(data) == 64)
	resources_destroy(&owner)
	// The physical allocation retains the last Binding owner independently.
	delete(data, allocator)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
}
