package budget_test

import "base:intrinsics"
import rt "base:runtime"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/budget"
import "shared:async/owned"

usage :: proc(scope: budget.Scope) -> budget.Snapshot {
	snapshot, error := budget.snapshot(scope)
	assert(error == .None)
	return snapshot
}

@(test)
budget_denial_and_backing_failure_have_distinct_typed_errors_and_rollback :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	cost, valid := budget.allocation_cost(32, 64)
	assert(valid.kind == .None)
	root, se := budget.create_root({bytes = cost}, allocator)
	assert(se == .None)
	binding, be := budget.create(root, {backing = allocator, metadata_allocator = allocator})
	assert(be.kind == .None)
	first, e1 := budget.allocate(binding, 32, 64)
	assert(e1.kind == .None)
	_, denied := budget.allocate(binding, 32, 64)
	testing.expect_value(t, denied.kind, .Budget_Rejected)
	testing.expect_value(t, denied.budget, .Limit_Exceeded)
	testing.expect_value(t, usage(root).used.bytes, cost)
	testing.expect_value(t, usage(root).rejected, u64(1))
	testing.expect_value(t, budget.stats(binding).last_rejection, budget.Error.Limit_Exceeded)
	assert(budget.deallocate(binding, raw_data(first)).kind == .None)
	second, e2 := budget.allocate(binding, 32, 64)
	assert(e2.kind == .None)
	assert(budget.deallocate(binding, raw_data(second)).kind == .None)
	missing, me := budget.create(root, {metadata_allocator = mem.nil_allocator()})
	testing.expect_value(t, me.kind, .Allocation_Failed)
	budget.binding_release(&missing)
	failed, fe := budget.create(root, {backing = mem.nil_allocator(), metadata_allocator = allocator})
	assert(fe.kind == .None)
	_, failure := budget.allocate(failed, 32, 64)
	testing.expect_value(t, failure.kind, .Allocation_Failed)
	testing.expect_value(t, failure.allocation, .Out_Of_Memory)
	testing.expect_value(t, failure.budget, .None)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	testing.expect_value(t, budget.stats(binding).rejected, u64(1))
	testing.expect_value(t, budget.stats(failed).allocation_failures, u64(1))
	testing.expect_value(t, budget.stats(failed).last_rejection, budget.Error.None)
	budget.binding_release(&binding)
	budget.binding_release(&failed)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
zero_alignment_overflow_and_wrong_provenance_never_change_owners :: proc(t: ^testing.T) {
	root, re := budget.create_root({bytes = 8192})
	assert(re == .None)
	defer budget.release_scope(&root)
	binding, error := budget.create(root)
	assert(error.kind == .None)
	defer budget.binding_release(&binding)
	other, oe := budget.create(root)
	assert(oe.kind == .None)
	defer budget.binding_release(&other)
	zero, ze := budget.allocate(binding, 0)
	assert(ze.kind == .None && zero == nil)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	_, invalid := budget.allocate(binding, -1)
	testing.expect_value(t, invalid.kind, .Invalid_Argument)
	_, invalid = budget.allocate(binding, 1, 3)
	testing.expect_value(t, invalid.kind, .Invalid_Argument)
	_, overflow := budget.allocate(binding, max(int), 64)
	testing.expect_value(t, overflow.kind, .Overflow)
	bytes, accepted := budget.allocate(binding, 17, 256)
	assert(accepted.kind == .None)
	testing.expect_value(t, uintptr(raw_data(bytes)) % 256, uintptr(0))
	allocator := budget.allocator(binding)
	borrowed, managed := budget.allocator_scope(allocator)
	assert(managed)
	testing.expect(t, budget.same_scope(borrowed, root))
	retained, held := budget.retain_allocator(allocator)
	assert(held.kind == .None)
	budget.binding_release(&retained)
	info, known := budget.allocation_info(allocator, raw_data(bytes))
	assert(known)
	testing.expect_value(t, info.size, 17)
	testing.expect_value(t, info.alignment, 256)
	_, interior := budget.allocation_info(allocator, rawptr(uintptr(raw_data(bytes)) + 1))
	testing.expect(t, !interior)
	unrelated: u8
	_, unknown := budget.allocation_info(allocator, &unrelated)
	testing.expect(t, !unknown)
	testing.expect_value(t, budget.deallocate(other, raw_data(bytes)).kind, .Invalid_Pointer)
	query := mem.query_info(raw_data(bytes), allocator)
	queried, ok := query.size.(int)
	testing.expect(t, ok)
	testing.expect_value(t, queried, 17)
	features := mem.query_features(allocator)
	testing.expect(t, .Free_All not_in features)
	_, unsupported := allocator.procedure(allocator.data, .Free_All, 0, 0, nil, 0)
	testing.expect_value(t, unsupported, .Mode_Not_Implemented)
	testing.expect_value(t, usage(root).used.bytes, info.backing_bytes)
	assert(budget.deallocate(binding, raw_data(bytes)).kind == .None)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
}

@(test)
owned_dynamic_body_outlives_binding_scope_owners_and_frees_real_heap :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 8192}, allocator)
	assert(re == .None)
	child, ce := budget.create_child(root, {bytes = 8192})
	assert(ce == .None)
	binding, be := budget.create(child, {backing = allocator, metadata_allocator = allocator})
	assert(be.kind == .None)
	managed := budget.allocator(binding)
	body, ae := make([dynamic]u8, 4, 64, managed)
	assert(ae == nil)
	empty, ee := make([dynamic]u8, 0, 0, managed)
	assert(ee == nil)
	empty_chunk, et := owned.take_dynamic(&empty)
	assert(et.kind == .None)
	copy(body[:], "body")
	budget.binding_release(&binding)
	budget.release_scope(&root)
	budget.release_scope(&child)
	extra: [80]u8
	_, grown := append(&body, ..extra[:])
	assert(grown == nil)
	chunk, taken := owned.take_dynamic(&body)
	assert(taken.kind == .None)
	info, valid := budget.allocation_info(managed, raw_data(chunk.storage))
	assert(valid)
	testing.expect_value(t, info.size, len(chunk.storage))
	testing.expect(t, info.backing_bytes > u64(len(chunk.data)))
	delete(body)
	testing.expect_value(t, string(chunk.data[:4]), "body")
	testing.expect_value(t, usage(info.scope).used.bytes, info.backing_bytes)
	testing.expect(t, track.current_memory_allocated > 0)
	owned.destroy(&chunk)
	owned.destroy(&chunk)
	// State is truly freed now; nil-owner cleanup must not read allocator.data.
	_, empty_info := budget.allocation_info(managed, nil)
	testing.expect(t, !empty_info)
	_, empty_free := managed.procedure(managed.data, .Free, 0, 0, nil, 0)
	testing.expect_value(t, empty_free, nil)
	owned.destroy(&empty_chunk)
	owned.destroy(&empty_chunk)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
rebind_keeps_common_ancestor_charge_once_and_resize_uses_current_scope :: proc(t: ^testing.T) {
	old_cost, _ := budget.allocation_cost(32, 64)
	new_cost, _ := budget.allocation_cost(64, 128)
	limit := old_cost + new_cost
	root, re := budget.create_root({bytes = limit})
	assert(re == .None)
	defer budget.release_scope(&root)
	a, ae := budget.create_child(root, {bytes = limit})
	assert(ae == .None)
	defer budget.release_scope(&a)
	b, be := budget.create_child(root, {bytes = limit})
	assert(be == .None)
	defer budget.release_scope(&b)
	binding, error := budget.create(a)
	assert(error.kind == .None)
	defer budget.binding_release(&binding)
	bytes, allocated := budget.allocate(binding, 32, 64)
	assert(allocated.kind == .None)
	for &byte in bytes do byte = 42
	managed := budget.allocator(binding)
	assert(budget.rebind_allocation(managed, raw_data(bytes), b).kind == .None)
	testing.expect_value(t, usage(a).used.bytes, u64(0))
	testing.expect_value(t, usage(b).used.bytes, old_cost)
	testing.expect_value(t, usage(root).used.bytes, old_cost)
	testing.expect(t, budget.allocation_covers(managed, raw_data(bytes), root))
	testing.expect(t, !budget.allocation_covers(managed, raw_data(bytes), a))
	assert(budget.close(a) == .None)
	resized, grown := budget.resize(binding, bytes, 64, 128)
	assert(grown.kind == .None)
	for byte in resized[:32] do testing.expect_value(t, byte, u8(42))
	for byte in resized[32:] do testing.expect_value(t, byte, u8(0))
	current, valid := budget.allocation_scope(managed, raw_data(resized))
	assert(valid)
	testing.expect(t, budget.same_scope(current, b))
	testing.expect_value(t, usage(root).used.bytes, new_cost)
	testing.expect_value(t, usage(root).peak.bytes, limit)
	other_root, fe := budget.create_root({bytes = limit})
	assert(fe == .None)
	defer budget.release_scope(&other_root)
	rejected := budget.rebind_allocation(managed, raw_data(resized), other_root)
	testing.expect_value(t, rejected.budget, .Foreign_Root)
	testing.expect_value(t, usage(root).used.bytes, new_cost)
	assert(budget.deallocate(binding, raw_data(resized)).kind == .None)
}

@(test)
resize_overlap_budget_failure_preserves_original_bytes_and_identity :: proc(t: ^testing.T) {
	cost, _ := budget.allocation_cost(32, 64)
	root, re := budget.create_root({bytes = cost})
	assert(re == .None)
	defer budget.release_scope(&root)
	binding, error := budget.create(root)
	assert(error.kind == .None)
	defer budget.binding_release(&binding)
	bytes, allocated := budget.allocate(binding, 32, 64)
	assert(allocated.kind == .None)
	for &byte in bytes do byte = 23
	_, rejected := budget.resize(binding, bytes, 32, 64)
	testing.expect_value(t, rejected.kind, .Budget_Rejected)
	testing.expect_value(t, usage(root).used.bytes, cost)
	info, valid := budget.allocation_info(budget.allocator(binding), raw_data(bytes))
	assert(valid)
	testing.expect_value(t, info.size, 32)
	for byte in bytes do testing.expect_value(t, byte, u8(23))
	assert(budget.deallocate(binding, raw_data(bytes)).kind == .None)
}

@(test)
dynamic_arena_block_cycle_failure_preserves_previous_owner_and_managed_recovery :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 65536}, allocator)
	assert(re == .None)
	payload, pe := budget.create_child(root, {bytes = 65536})
	assert(pe == .None)
	tables, te := budget.create_child(root, {})
	assert(te == .None)
	blocks, be := budget.create(payload, {backing = allocator, metadata_allocator = allocator})
	assert(be.kind == .None)
	denied, de := budget.create(tables, {backing = allocator, metadata_allocator = allocator})
	assert(de.kind == .None)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = budget.allocator(blocks),
		array_allocator = budget.allocator(denied),
		block_size = 1024,
		out_band_size = 2048,
	)
	view := mem.dynamic_arena_allocator(&arena)
	previous, accepted := mem.alloc_bytes(1024, allocator = view)
	assert(accepted == nil)
	for &byte in previous do byte = 39
	before := usage(root).used.bytes
	bytes, error := mem.alloc_bytes(64, allocator = view)
	testing.expect_value(t, error, .Out_Of_Memory)
	testing.expect_value(t, len(bytes), 0)
	testing.expect_value(t, usage(root).used.bytes, before)
	for byte in previous do testing.expect_value(t, byte, u8(39))
	mem.dynamic_arena_destroy(&arena)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	managed := budget.allocator(blocks)
	mem.dynamic_arena_init(
		&arena,
		block_allocator = managed,
		array_allocator = managed,
		block_size = 1024,
		out_band_size = 2048,
	)
	for size in ([?]int{64, 4096}) {
		allocated_chunk, allocation_error := mem.alloc_bytes(size, allocator = mem.dynamic_arena_allocator(&arena))
		assert(allocation_error == nil && len(allocated_chunk) == size)
	}
	testing.expect(t, usage(root).used.bytes > u64(64 + 4096))
	mem.dynamic_arena_destroy(&arena)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	budget.binding_release(&blocks)
	budget.binding_release(&denied)
	budget.release_scope(&payload)
	budget.release_scope(&tables)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
dynamic_arena_out_of_band_table_denial_releases_already_allocated_payload :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	cost, _ := budget.allocation_cost(4096, mem.DEFAULT_ALIGNMENT)
	root, re := budget.create_root({bytes = cost}, allocator)
	assert(re == .None)
	binding, be := budget.create(root, {backing = allocator, metadata_allocator = allocator})
	assert(be.kind == .None)
	managed := budget.allocator(binding)
	baseline := track.current_memory_allocated
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = managed,
		array_allocator = managed,
		block_size = 1024,
		out_band_size = 2048,
	)
	bytes, error := mem.alloc_bytes(4096, allocator = mem.dynamic_arena_allocator(&arena))
	testing.expect_value(t, error, .Out_Of_Memory)
	testing.expect_value(t, len(bytes), 0)
	testing.expect_value(t, usage(root).peak.bytes, cost)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	testing.expect_value(t, track.current_memory_allocated, baseline)
	mem.dynamic_arena_destroy(&arena)
	budget.binding_release(&binding)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

Grant_Fault :: struct {
	backing:           mem.Allocator,
	armed:             bool,
	variant:           int,
	storage, reported: []u8,
	frees:             int,
}

grant_fault :: proc(
	p: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Grant_Fault)p
	if (mode == .Alloc || mode == .Alloc_Non_Zeroed) && state.armed {
		if state.variant == 7 {
			return nil, nil
		}
		storage, error := state.backing.procedure(state.backing.data, mode, size + 32, alignment, nil, 0, location)
		assert(error == nil)
		state.storage = storage
		grant := storage[:size]
		switch state.variant {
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
		if state.variant < 3 {
			return grant, .Out_Of_Memory
		}
		return grant, nil
	}
	if mode == .Free && raw_data(state.storage) != nil && old_memory == raw_data(state.reported) {
		assert(old_size == len(state.reported))
		state.frees += 1
		storage := state.storage
		state.storage = nil
		state.reported = nil
		return state.backing.procedure(
			state.backing.data,
			.Free,
			0,
			alignment,
			raw_data(storage),
			len(storage),
			location,
		)
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
rejected_backing_grants_release_full_reported_extent :: proc(t: ^testing.T) {
	for variant in ([8]int{0, 1, 2, 4, 5, 6, 7, 8}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		allocator := mem.tracking_allocator(&track)
		state := Grant_Fault {
			backing = allocator,
			armed   = true,
			variant = variant,
		}
		root, re := budget.create_root({bytes = 10000})
		assert(re == .None)
		binding, be := budget.create(root, {backing = {grant_fault, &state}})
		assert(be.kind == .None)
		bytes, error := budget.allocate(binding, 64, 64)
		testing.expect_value(t, error.kind, .Allocation_Failed)
		testing.expect(t, raw_data(bytes) == nil)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		if variant != 7 {
			testing.expect_value(t, state.frees, 1)
		}
		view, _ := budget.snapshot(root)
		testing.expect_value(t, view.used.bytes, u64(0))
		testing.expect_value(t, budget.stats(binding).allocations, u64(0))
		if raw_data(state.storage) != nil {
			delete(state.storage, allocator)
		}
		budget.binding_release(&binding)
		budget.release_scope(&root)
		mem.tracking_allocator_destroy(&track)
	}
}

Worker :: struct {
	binding:     budget.Binding,
	destination: budget.Scope,
	start:       ^sync.Sema,
}

worker :: proc(state: ^Worker) {
	assert(sync.sema_wait_with_timeout(state.start, 3 * time.Second))
	defer budget.binding_release(&state.binding)
	for _ in 0 ..< 500 {
		bytes, allocated := budget.allocate(state.binding, 32, 64)
		assert(allocated.kind == .None)
		for &byte in bytes do byte = 19
		managed := budget.allocator(state.binding)
		assert(budget.rebind_allocation(managed, raw_data(bytes), state.destination).kind == .None)
		resized, grown := budget.resize(state.binding, bytes, 128, 128)
		assert(grown.kind == .None)
		for byte in resized[:32] do assert(byte == 19)
		info, known := budget.allocation_info(managed, raw_data(resized))
		assert(known)
		assert(budget.same_scope(info.scope, state.destination))
		assert(budget.deallocate(state.binding, raw_data(resized)).kind == .None)
	}
}

@(test)
concurrent_allocations_rebind_resize_and_reference_retirement_release_all_heap :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 1024 * 1024}, allocator)
	assert(re == .None)
	a, ae := budget.create_child(root, {bytes = 1024 * 1024})
	assert(ae == .None)
	b, be := budget.create_child(root, {bytes = 1024 * 1024})
	assert(be == .None)
	binding, error := budget.create(a, {backing = allocator, metadata_allocator = allocator})
	assert(error.kind == .None)
	start: sync.Sema
	states: [8]Worker
	threads: [8]^thread.Thread
	for &state, i in states {
		retained, valid := budget.retain(binding)
		assert(valid.kind == .None)
		state = {retained, b, &start}
		threads[i] = thread.create_and_start_with_poly_data(&state, worker)
		assert(threads[i] != nil)
	}
	budget.binding_release(&binding) // Only worker owners and allocation headers remain.
	for _ in 0 ..< len(threads) do sync.post(&start)
	for handle in threads {thread.join(handle); thread.destroy(handle)}
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	testing.expect_value(t, usage(a).used.bytes, u64(0))
	testing.expect_value(t, usage(b).used.bytes, u64(0))
	budget.release_scope(&a)
	budget.release_scope(&b)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

Fail_Backend :: struct {
	backing:         mem.Allocator,
	fail, fail_free: bool,
}

fail_backend :: proc(
	p: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Fail_Backend)p
	if mode == .Free && state.fail_free {
		state.fail_free = false
		return nil, .Invalid_Argument
	}
	if state.fail && (mode == .Alloc || mode == .Alloc_Non_Zeroed) {
		return nil, .Out_Of_Memory
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
resize_backing_oom_preserves_old_backing_scope_and_bytes :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 8192}, allocator)
	assert(re == .None)
	backend := Fail_Backend {
		backing = allocator,
	}
	binding, be := budget.create(root, {backing = {fail_backend, &backend}, metadata_allocator = allocator})
	assert(be.kind == .None)
	bytes, allocated := budget.allocate(binding, 32)
	assert(allocated.kind == .None)
	for &byte in bytes do byte = 31
	before := usage(root).used.bytes
	backend.fail = true
	_, failed := budget.resize(binding, bytes, 64)
	testing.expect_value(t, failed.kind, .Allocation_Failed)
	testing.expect_value(t, failed.allocation, .Out_Of_Memory)
	testing.expect_value(t, usage(root).used.bytes, before)
	for byte in bytes do testing.expect_value(t, byte, u8(31))
	info, known := budget.allocation_info(budget.allocator(binding), raw_data(bytes))
	assert(known)
	testing.expect(t, budget.same_scope(info.scope, root))
	assert(budget.deallocate(binding, raw_data(bytes)).kind == .None)
	budget.binding_release(&binding)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
rebind_full_root_succeeds_and_failed_destination_admission_is_atomic :: proc(t: ^testing.T) {
	cost, _ := budget.allocation_cost(32, 64)
	root, re := budget.create_root({bytes = cost})
	assert(re == .None)
	defer budget.release_scope(&root)
	a, ae := budget.create_child(root, {bytes = cost})
	assert(ae == .None)
	defer budget.release_scope(&a)
	b, be := budget.create_child(root, {bytes = cost})
	assert(be == .None)
	defer budget.release_scope(&b)
	small, se := budget.create_child(root, {bytes = cost - 1})
	assert(se == .None)
	defer budget.release_scope(&small)
	binding, error := budget.create(a)
	assert(error.kind == .None)
	defer budget.binding_release(&binding)
	bytes, allocated := budget.allocate(binding, 32, 64)
	assert(allocated.kind == .None)
	managed := budget.allocator(binding)
	assert(budget.rebind_allocation(managed, raw_data(bytes), b).kind == .None)
	testing.expect_value(t, usage(root).used.bytes, cost)
	testing.expect_value(t, usage(root).peak.bytes, cost)
	failed := budget.rebind_allocation(managed, raw_data(bytes), small)
	testing.expect_value(t, failed.budget, .Limit_Exceeded)
	testing.expect_value(t, usage(b).used.bytes, cost)
	testing.expect_value(t, usage(small).used.bytes, u64(0))
	assert(budget.close(a) == .None)
	closed := budget.rebind_allocation(managed, raw_data(bytes), a)
	testing.expect_value(t, closed.budget, .Closed)
	current, valid := budget.allocation_scope(managed, raw_data(bytes))
	assert(valid)
	testing.expect(t, budget.same_scope(current, b))
	assert(budget.deallocate(binding, raw_data(bytes)).kind == .None)
}

Reentrant_Backend :: struct {
	backing:            mem.Allocator,
	binding:            budget.Binding,
	owner:              ^budget.Binding,
	scope:              budget.Scope,
	pointer:            rawptr,
	allocations, frees: int,
}

reentrant_backend :: proc(
	p: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Reentrant_Backend)p
	if mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Free {
		assert(budget.stats(state.binding).metadata_bytes > 0)
		snapshot, error := budget.snapshot(state.scope)
		assert(error == .None)
		assert(snapshot.used.bytes > 0) // Lease covers callbacks through actual free.
		if mode == .Free {
			_, valid := budget.allocation_info(budget.allocator(state.binding), state.pointer)
			assert(!valid)
			assert(budget.deallocate(state.binding, state.pointer).kind == .Invalid_Pointer)
			budget.binding_release(state.owner)
			state.frees += 1
		} else {
			state.allocations += 1
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
backing_callbacks_query_reenter_and_release_binding_without_lock_or_lifetime_failure :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 8192}, allocator)
	assert(re == .None)
	backend := Reentrant_Backend {
		backing = allocator,
		scope   = root,
	}
	binding, be := budget.create(root, {backing = {reentrant_backend, &backend}, metadata_allocator = allocator})
	assert(be.kind == .None)
	backend.binding, backend.owner = binding, &binding
	bytes, allocated := budget.allocate(binding, 32)
	assert(allocated.kind == .None)
	backend.pointer = raw_data(bytes)
	assert(budget.deallocate(binding, raw_data(bytes)).kind == .None)
	testing.expect_value(t, backend.allocations, 1)
	testing.expect_value(t, backend.frees, 1)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
reference_exhaustion_is_nonwrapping_and_preserves_existing_binding :: proc(t: ^testing.T) {
	root, re := budget.create_root({bytes = 8192})
	assert(re == .None)
	defer budget.release_scope(&root)
	binding, be := budget.create(root)
	assert(be.kind == .None)
	defer budget.binding_release(&binding)
	// Test-only private boundary injection avoids performing 2^63 real retains.
	intrinsics.atomic_store(&binding._state.references, max(i64))
	_, retained := budget.retain(binding)
	testing.expect_value(t, retained.kind, .Overflow)
	_, allocated := budget.allocate(binding, 32)
	testing.expect_value(t, allocated.kind, .Overflow)
	testing.expect_value(t, intrinsics.atomic_load(&binding._state.references), max(i64))
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	intrinsics.atomic_store(&binding._state.references, i64(1))
	bytes, accepted := budget.allocate(binding, 1)
	assert(accepted.kind == .None)
	assert(budget.deallocate(binding, raw_data(bytes)).kind == .None)
}

@(test)
non_consuming_free_failure_rolls_back_temporary_resize_and_keeps_source :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 8192}, allocator)
	assert(re == .None)
	backend := Fail_Backend {
		backing = allocator,
	}
	binding, be := budget.create(root, {backing = {fail_backend, &backend}, metadata_allocator = allocator})
	assert(be.kind == .None)
	bytes, allocated := budget.allocate(binding, 32)
	assert(allocated.kind == .None)
	for &byte in bytes do byte = 71
	before := usage(root).used.bytes
	backend.fail_free = true
	_, failed := budget.resize(binding, bytes, 64)
	testing.expect_value(t, failed.kind, .Backing_Failed)
	testing.expect_value(t, usage(root).used.bytes, before)
	testing.expect_value(t, budget.stats(binding).allocations, u64(1))
	for byte in bytes do testing.expect_value(t, byte, u8(71))
	_, valid := budget.allocation_info(budget.allocator(binding), raw_data(bytes))
	testing.expect(t, valid)
	assert(budget.deallocate(binding, raw_data(bytes)).kind == .None)
	budget.binding_release(&binding)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
admit_chunk_charges_only_storage_not_already_charged :: proc(t: ^testing.T) {
	root, re := budget.create_root({bytes = 100000})
	assert(re == .None)
	defer budget.release_scope(&root)
	child, ce := budget.create_child(root, {bytes = 10000})
	assert(ce == .None)
	defer budget.release_scope(&child)
	storage := make([]u8, 64, rt.heap_allocator())
	defer delete(storage, rt.heap_allocator())
	heap := rt.heap_allocator()

	// An unscoped caller charges nothing.
	lease, previous, error, scope_error := budget.admit_chunk({}, storage, heap, false, {})
	testing.expect_value(t, error, budget.Admission_Error.None)
	testing.expect_value(t, scope_error, budget.Error.None)
	testing.expect(t, lease == {} && previous == {})

	// Storage already charged within a covering scope is not charged again.
	lease, previous, error, _ = budget.admit_chunk(root, storage, heap, false, {allocator_scope = child})
	testing.expect_value(t, error, budget.Admission_Error.None)
	testing.expect(t, lease == {} && previous == {})
	testing.expect_value(t, usage(root).used, budget.Usage{})

	// A scope below the caller's does not cover it.
	lease, previous, error, _ = budget.admit_chunk(child, storage, heap, false, {allocator_scope = root})
	testing.expect_value(t, error, budget.Admission_Error.Invalid)
	testing.expect(t, lease == {} && previous == {})

	// At most one backing field may be set.
	lease, _, error, _ = budget.admit_chunk(
		root,
		storage,
		heap,
		true,
		{allocator_scope = root, release_frees_storage = true},
	)
	testing.expect_value(t, error, budget.Admission_Error.Invalid)
	testing.expect(t, lease == {})

	// A plain heap chunk is charged its whole storage length.
	lease, previous, error, _ = budget.admit_chunk(root, storage, heap, false, {})
	testing.expect_value(t, error, budget.Admission_Error.None)
	testing.expect(t, previous == {})
	testing.expect_value(t, budget.cost_of(lease).bytes, u64(64))
	testing.expect_value(t, usage(root).used.bytes, u64(64))
	budget.release(&lease)
	testing.expect_value(t, usage(root).used, budget.Usage{})
}

@(test)
admit_chunk_rejects_allocator_scope_for_managed_storage :: proc(t: ^testing.T) {
	root, re := budget.create_root({bytes = 100000})
	assert(re == .None)
	defer budget.release_scope(&root)
	binding, be := budget.create(root)
	assert(be.kind == .None)
	defer budget.binding_release(&binding)
	data, de := budget.allocate(binding, 64)
	assert(de.kind == .None)
	before := usage(root).used

	// Managed storage carries its own scope; claiming another one is invalid.
	lease, previous, error, _ := budget.admit_chunk(
		root,
		data,
		budget.allocator(binding),
		false,
		{allocator_scope = root},
	)
	testing.expect_value(t, error, budget.Admission_Error.Invalid)
	testing.expect(t, lease == {} && previous == {})
	testing.expect_value(t, usage(root).used, before)
	testing.expect_value(t, budget.deallocate(binding, raw_data(data)).kind, budget.Allocator_Error_Kind.None)
}

@(test)
allocate_pinned_keeps_the_binding_alive_across_a_release_of_the_callers_handle :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	heap := mem.tracking_allocator(&track)
	cost, _ := budget.allocation_cost(64, 16)
	root, re := budget.create_root({bytes = cost}, heap)
	assert(re == .None)
	binding, be := budget.create(root, {backing = heap, metadata_allocator = heap})
	assert(be.kind == .None)
	allocator := budget.allocator(binding)

	bytes, error := budget.allocate_pinned(allocator, 64, 16)
	testing.expect_value(t, error.kind, budget.Allocator_Error_Kind.None)
	testing.expect_value(t, len(bytes), 64)
	testing.expect_value(t, uintptr(raw_data(bytes)) % 16, uintptr(0))
	testing.expect_value(t, usage(root).used.bytes, cost)

	// A refusal names the scope error, not Out_Of_Memory.
	_, refused := budget.allocate_pinned(allocator, 64, 16)
	testing.expect_value(t, refused.kind, budget.Allocator_Error_Kind.Budget_Rejected)
	testing.expect_value(t, refused.budget, budget.Error.Limit_Exceeded)

	// The caller's handle goes first; the allocation still owns the Binding.
	pin, pe := budget.pin_allocator(allocator)
	testing.expect_value(t, pe.kind, budget.Allocator_Error_Kind.None)
	testing.expect(t, pin == binding)
	budget.binding_release(&binding)
	budget.binding_release(&pin)
	scope, managed := budget.allocator_scope(allocator)
	testing.expect(t, managed && budget.same_scope(scope, root))
	info, valid := budget.allocation_info(allocator, raw_data(bytes))
	testing.expect(t, valid && info.size == 64)
	testing.expect_value(t, mem.free_bytes(bytes, allocator), nil)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
allocate_pinned_calls_plain_allocators_directly_and_checks_arguments :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	heap := mem.tracking_allocator(&track)

	bytes, error := budget.allocate_pinned(heap, 100, 64)
	testing.expect_value(t, error.kind, budget.Allocator_Error_Kind.None)
	testing.expect_value(t, len(bytes), 100)
	testing.expect_value(t, uintptr(raw_data(bytes)) % 64, uintptr(0))
	for b in bytes do testing.expect_value(t, b, u8(0))
	testing.expect_value(t, mem.free_bytes(bytes, heap), nil)

	zero, ze := budget.allocate_pinned(heap, 0)
	testing.expect(t, zero == nil && ze.kind == .None)
	_, negative := budget.allocate_pinned(heap, -1)
	testing.expect_value(t, negative.kind, budget.Allocator_Error_Kind.Invalid_Argument)
	_, odd := budget.allocate_pinned(heap, 8, 3)
	testing.expect_value(t, odd.kind, budget.Allocator_Error_Kind.Invalid_Argument)
	_, missing := budget.allocate_pinned({}, 8)
	testing.expect_value(t, missing.kind, budget.Allocator_Error_Kind.Invalid_Argument)
	_, failed := budget.allocate_pinned(mem.nil_allocator(), 8)
	testing.expect_value(t, failed.kind, budget.Allocator_Error_Kind.Allocation_Failed)
	testing.expect_value(t, failed.allocation, mem.Allocator_Error.Out_Of_Memory)

	// A grant that comes with an error is freed, not leaked.
	_, reported := budget.allocate_pinned(mem.Allocator{grant_with_error, &track}, 32)
	testing.expect_value(t, reported.kind, budget.Allocator_Error_Kind.Allocation_Failed)
	testing.expect_value(t, reported.allocation, mem.Allocator_Error.Invalid_Argument)

	plain, pe := budget.pin_allocator(heap)
	testing.expect(t, plain == (budget.Binding{}) && pe.kind == .None)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

// Grants storage from the tracking allocator in data and reports an error with it.
grant_with_error :: proc(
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
	backing := mem.tracking_allocator((^mem.Tracking_Allocator)(data))
	bytes, error := backing.procedure(backing.data, mode, size, alignment, old_memory, old_size, location)
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		if error == nil do error = .Invalid_Argument
	}
	return bytes, error
}
