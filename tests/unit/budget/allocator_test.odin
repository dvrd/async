package budget

import "base:intrinsics"
import rt "base:runtime"
import "core:crypto/siphash"
import "core:math/rand"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/owned"

usage :: proc(scope: Scope) -> Snapshot {
	snapshot, error := snapshot(scope)
	assert(error == .None)
	return snapshot
}

// What the bindings charge beyond their allocations: a scope's used bytes are
// its allocations' costs plus this.
spare :: proc(bindings: ..Binding) -> u64 {
	total: u64
	for binding in bindings do total += stats(binding).spare_bytes
	return total
}

@(test)
budget_denial_and_backing_failure_have_distinct_typed_errors_and_rollback :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)
	cost, valid := allocation_cost(32, 64)
	assert(valid == nil)
	root, se := create_root({bytes = cost}, alloc)
	assert(se == .None)
	binding, be := create(root, {backing = alloc, metadata_allocator = alloc})
	assert(be == nil)
	first, e1 := allocate(binding, 32, 64)
	assert(e1 == nil)
	_, denied := allocate(binding, 32, 64)
	testing.expect_value(t, denied, Scope_Error.Limit_Exceeded)
	testing.expect_value(t, usage(root).used.bytes, cost)
	testing.expect_value(t, usage(root).rejected, u64(1))
	testing.expect_value(t, stats(binding).last_rejection, Scope_Error.Limit_Exceeded)
	assert(deallocate(binding, raw_data(first)) == nil)
	second, e2 := allocate(binding, 32, 64)
	assert(e2 == nil)
	assert(deallocate(binding, raw_data(second)) == nil)
	// The freed cost stays charged as the binding's spare until it goes.
	testing.expect_value(t, usage(root).used.bytes, cost)
	testing.expect_value(t, spare(binding), cost)
	refusals := stats(binding).rejected
	binding_release(&binding)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	missing, me := create(root, {metadata_allocator = mem.nil_allocator()})
	_, me_from_allocator := me.(mem.Allocator_Error)
	testing.expect(t, me_from_allocator)
	binding_release(&missing)
	failed, fe := create(root, {backing = mem.nil_allocator(), metadata_allocator = alloc})
	assert(fe == nil)
	_, failure := allocate(failed, 32, 64)
	testing.expect_value(t, failure, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, usage(root).used.bytes, spare(failed))
	testing.expect_value(t, refusals, u64(1))
	testing.expect_value(t, stats(failed).allocation_failures, u64(1))
	testing.expect_value(t, stats(failed).last_rejection, Scope_Error.None)
	binding_release(&failed)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
zero_alignment_overflow_and_wrong_provenance_never_change_owners :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 8192})
	assert(re == .None)
	defer release_scope(&root)
	binding, error := create(root)
	assert(error == nil)
	defer binding_release(&binding)
	other, oe := create(root)
	assert(oe == nil)
	defer binding_release(&other)
	zero, ze := allocate(binding, 0)
	assert(ze == nil && zero == nil)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	_, invalid := allocate(binding, -1)
	testing.expect_value(t, invalid, Allocator_Error.Invalid_Argument)
	_, invalid = allocate(binding, 1, 3)
	testing.expect_value(t, invalid, Allocator_Error.Invalid_Argument)
	_, overflow := allocate(binding, max(int), 64)
	testing.expect_value(t, overflow, Allocator_Error.Overflow)
	bytes, accepted := allocate(binding, 17, 256)
	assert(accepted == nil)
	testing.expect_value(t, uintptr(raw_data(bytes)) % 256, uintptr(0))
	alloc := allocator(binding)
	borrowed, managed := allocator_scope(alloc)
	assert(managed)
	testing.expect(t, same_scope(borrowed, root))
	retained, held := retain_allocator(alloc)
	assert(held == nil)
	binding_release(&retained)
	info, known := allocation_info(alloc, raw_data(bytes))
	assert(known)
	testing.expect_value(t, info.size, 17)
	testing.expect_value(t, info.alignment, 256)
	_, interior := allocation_info(alloc, rawptr(uintptr(raw_data(bytes)) + 1))
	testing.expect(t, !interior)
	unrelated: u8
	_, unknown := allocation_info(alloc, &unrelated)
	testing.expect(t, !unknown)
	testing.expect_value(t, deallocate(other, raw_data(bytes)), Allocator_Error.Invalid_Pointer)
	query := mem.query_info(raw_data(bytes), alloc)
	queried, ok := query.size.(int)
	testing.expect(t, ok)
	testing.expect_value(t, queried, 17)
	features := mem.query_features(alloc)
	testing.expect(t, .Free_All not_in features)
	_, unsupported := alloc.procedure(alloc.data, .Free_All, 0, 0, nil, 0)
	testing.expect_value(t, unsupported, .Mode_Not_Implemented)
	testing.expect_value(t, usage(root).used.bytes, info.backing_bytes + spare(binding))
	assert(deallocate(binding, raw_data(bytes)) == nil)
	testing.expect_value(t, usage(root).used.bytes, spare(binding))
	testing.expect(t, spare(binding) <= DEFAULT_CHARGE_BLOCK)
}

@(test)
owned_dynamic_body_outlives_binding_scope_owners_and_frees_real_heap :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)
	root, re := create_root({bytes = 8192}, alloc)
	assert(re == .None)
	child, ce := create_child(root, {bytes = 8192})
	assert(ce == .None)
	binding, be := create(child, {backing = alloc, metadata_allocator = alloc})
	assert(be == nil)
	managed := allocator(binding)
	body, ae := make([dynamic]u8, 4, 64, managed)
	assert(ae == nil)
	empty, ee := make([dynamic]u8, 0, 0, managed)
	assert(ee == nil)
	empty_chunk, et := owned.take_dynamic(&empty)
	assert(et == nil)
	copy(body[:], "body")
	binding_release(&binding)
	release_scope(&root)
	release_scope(&child)
	extra: [80]u8
	_, grown := append(&body, ..extra[:])
	assert(grown == nil)
	chunk, taken := owned.take_dynamic(&body)
	assert(taken == nil)
	info, valid := allocation_info(managed, raw_data(chunk.storage))
	assert(valid)
	testing.expect_value(t, info.size, len(chunk.storage))
	testing.expect(t, info.backing_bytes > u64(len(chunk.data)))
	delete(body)
	testing.expect_value(t, string(chunk.data[:4]), "body")
	// Charged with the Binding's spare, at most one block more.
	used := usage(info.scope).used.bytes
	testing.expect(t, used >= info.backing_bytes)
	testing.expect(t, used <= info.backing_bytes + DEFAULT_CHARGE_BLOCK)
	testing.expect(t, track.current_memory_allocated > 0)
	owned.destroy(&chunk)
	owned.destroy(&chunk)
	// State is truly freed now; nil-owner cleanup must not read alloc.data.
	_, empty_info := allocation_info(managed, nil)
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
	old_cost, _ := allocation_cost(32, 64)
	new_cost, _ := allocation_cost(64, 128)
	limit := old_cost + new_cost
	root, re := create_root({bytes = limit})
	assert(re == .None)
	defer release_scope(&root)
	a, ae := create_child(root, {bytes = limit})
	assert(ae == .None)
	defer release_scope(&a)
	b, be := create_child(root, {bytes = limit})
	assert(be == .None)
	defer release_scope(&b)
	binding, error := create(a)
	assert(error == nil)
	defer binding_release(&binding)
	bytes, allocated := allocate(binding, 32, 64)
	assert(allocated == nil)
	for &byte in bytes do byte = 42
	managed := allocator(binding)
	assert(rebind_allocation(managed, raw_data(bytes), b) == nil)
	testing.expect_value(t, usage(a).used.bytes, u64(0))
	testing.expect_value(t, usage(b).used.bytes, old_cost)
	testing.expect_value(t, usage(root).used.bytes, old_cost)
	testing.expect(t, allocation_covers(managed, raw_data(bytes), root))
	testing.expect(t, !allocation_covers(managed, raw_data(bytes), a))
	assert(close(a) == .None)
	resized, grown := resize(binding, bytes, 64, 128)
	assert(grown == nil)
	for byte in resized[:32] do testing.expect_value(t, byte, u8(42))
	for byte in resized[32:] do testing.expect_value(t, byte, u8(0))
	current, valid := allocation_scope(managed, raw_data(resized))
	assert(valid)
	testing.expect(t, same_scope(current, b))
	testing.expect_value(t, usage(root).used.bytes, new_cost)
	testing.expect_value(t, usage(root).peak.bytes, limit)
	other_root, fe := create_root({bytes = limit})
	assert(fe == .None)
	defer release_scope(&other_root)
	rejected := rebind_allocation(managed, raw_data(resized), other_root)
	testing.expect_value(t, rejected, Scope_Error.Foreign_Root)
	testing.expect_value(t, usage(root).used.bytes, new_cost)
	assert(deallocate(binding, raw_data(resized)) == nil)
}

@(test)
resize_overlap_budget_failure_preserves_original_bytes_and_identity :: proc(t: ^testing.T) {
	cost, _ := allocation_cost(32, 64)
	root, re := create_root({bytes = cost})
	assert(re == .None)
	defer release_scope(&root)
	binding, error := create(root)
	assert(error == nil)
	defer binding_release(&binding)
	bytes, allocated := allocate(binding, 32, 64)
	assert(allocated == nil)
	for &byte in bytes do byte = 23
	_, rejected := resize(binding, bytes, 32, 64)
	_, rejected_from_scope := rejected.(Scope_Error)
	testing.expect(t, rejected_from_scope)
	testing.expect_value(t, usage(root).used.bytes, cost)
	info, valid := allocation_info(allocator(binding), raw_data(bytes))
	assert(valid)
	testing.expect_value(t, info.size, 32)
	for byte in bytes do testing.expect_value(t, byte, u8(23))
	assert(deallocate(binding, raw_data(bytes)) == nil)
}

@(test)
dynamic_arena_block_cycle_failure_preserves_previous_owner_and_managed_recovery :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)
	root, re := create_root({bytes = 65536}, alloc)
	assert(re == .None)
	payload, pe := create_child(root, {bytes = 65536})
	assert(pe == .None)
	tables, te := create_child(root, {})
	assert(te == .None)
	blocks, be := create(payload, {backing = alloc, metadata_allocator = alloc})
	assert(be == nil)
	denied, de := create(tables, {backing = alloc, metadata_allocator = alloc})
	assert(de == nil)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = allocator(blocks),
		array_allocator = allocator(denied),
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
	testing.expect_value(t, usage(root).used.bytes, spare(blocks, denied))
	managed := allocator(blocks)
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
	testing.expect_value(t, usage(root).used.bytes, spare(blocks, denied))
	binding_release(&blocks)
	binding_release(&denied)
	release_scope(&payload)
	release_scope(&tables)
	release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
dynamic_arena_out_of_band_table_denial_releases_already_allocated_payload :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)
	cost, _ := allocation_cost(4096, mem.DEFAULT_ALIGNMENT)
	root, re := create_root({bytes = cost}, alloc)
	assert(re == .None)
	binding, be := create(root, {backing = alloc, metadata_allocator = alloc})
	assert(be == nil)
	managed := allocator(binding)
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
	testing.expect_value(t, usage(root).used.bytes, spare(binding))
	testing.expect_value(t, track.current_memory_allocated, baseline)
	mem.dynamic_arena_destroy(&arena)
	binding_release(&binding)
	release_scope(&root)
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
		alloc := mem.tracking_allocator(&track)
		state := Grant_Fault {
			backing = alloc,
			armed   = true,
			variant = variant,
		}
		root, re := create_root({bytes = 10000})
		assert(re == .None)
		binding, be := create(root, {backing = {grant_fault, &state}})
		assert(be == nil)
		bytes, error := allocate(binding, 64, 64)
		_, error_from_allocator := error.(mem.Allocator_Error)
		testing.expect(t, error_from_allocator)
		testing.expect(t, raw_data(bytes) == nil)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		if variant != 7 {
			testing.expect_value(t, state.frees, 1)
		}
		view, _ := snapshot(root)
		testing.expect_value(t, view.used.bytes, spare(binding))
		testing.expect_value(t, stats(binding).allocations, u64(0))
		if raw_data(state.storage) != nil {
			delete(state.storage, alloc)
		}
		binding_release(&binding)
		release_scope(&root)
		mem.tracking_allocator_destroy(&track)
	}
}

Worker :: struct {
	binding:     Binding,
	destination: Scope,
	start:       ^sync.Sema,
}

@(test)
concurrent_allocations_rebind_resize_and_reference_retirement_release_all_heap :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)
	root, re := create_root({bytes = 1024 * 1024}, alloc)
	assert(re == .None)
	a, ae := create_child(root, {bytes = 1024 * 1024})
	assert(ae == .None)
	b, be := create_child(root, {bytes = 1024 * 1024})
	assert(be == .None)
	binding, error := create(a, {backing = alloc, metadata_allocator = alloc})
	assert(error == nil)
	start: sync.Sema
	states: [8]Worker
	threads: [8]^thread.Thread
	for &state, i in states {
		retained, valid := retain(binding)
		assert(valid == nil)
		state = {retained, b, &start}
		threads[i] = thread.create_and_start_with_poly_data(&state, worker)
		assert(threads[i] != nil)
	}
	binding_release(&binding) // Only worker owners and allocation headers remain.
	for _ in 0 ..< len(threads) do sync.post(&start)
	for handle in threads {thread.join(handle); thread.destroy(handle)}
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	testing.expect_value(t, usage(a).used.bytes, u64(0))
	testing.expect_value(t, usage(b).used.bytes, u64(0))
	release_scope(&a)
	release_scope(&b)
	release_scope(&root)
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
	alloc := mem.tracking_allocator(&track)
	root, re := create_root({bytes = 8192}, alloc)
	assert(re == .None)
	backend := Fail_Backend {
		backing = alloc,
	}
	binding, be := create(root, {backing = {fail_backend, &backend}, metadata_allocator = alloc})
	assert(be == nil)
	bytes, allocated := allocate(binding, 32)
	assert(allocated == nil)
	for &byte in bytes do byte = 31
	before := usage(root).used.bytes
	backend.fail = true
	_, failed := resize(binding, bytes, 64)
	testing.expect_value(t, failed, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, usage(root).used.bytes, before)
	for byte in bytes do testing.expect_value(t, byte, u8(31))
	info, known := allocation_info(allocator(binding), raw_data(bytes))
	assert(known)
	testing.expect(t, same_scope(info.scope, root))
	assert(deallocate(binding, raw_data(bytes)) == nil)
	binding_release(&binding)
	release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
rebind_full_root_succeeds_and_failed_destination_admission_is_atomic :: proc(t: ^testing.T) {
	cost, _ := allocation_cost(32, 64)
	root, re := create_root({bytes = cost})
	assert(re == .None)
	defer release_scope(&root)
	a, ae := create_child(root, {bytes = cost})
	assert(ae == .None)
	defer release_scope(&a)
	b, be := create_child(root, {bytes = cost})
	assert(be == .None)
	defer release_scope(&b)
	small, se := create_child(root, {bytes = cost - 1})
	assert(se == .None)
	defer release_scope(&small)
	binding, error := create(a)
	assert(error == nil)
	defer binding_release(&binding)
	bytes, allocated := allocate(binding, 32, 64)
	assert(allocated == nil)
	managed := allocator(binding)
	assert(rebind_allocation(managed, raw_data(bytes), b) == nil)
	testing.expect_value(t, usage(root).used.bytes, cost)
	testing.expect_value(t, usage(root).peak.bytes, cost)
	failed := rebind_allocation(managed, raw_data(bytes), small)
	testing.expect_value(t, failed, Scope_Error.Limit_Exceeded)
	testing.expect_value(t, usage(b).used.bytes, cost)
	testing.expect_value(t, usage(small).used.bytes, u64(0))
	assert(close(a) == .None)
	closed := rebind_allocation(managed, raw_data(bytes), a)
	testing.expect_value(t, closed, Scope_Error.Closed)
	current, valid := allocation_scope(managed, raw_data(bytes))
	assert(valid)
	testing.expect(t, same_scope(current, b))
	assert(deallocate(binding, raw_data(bytes)) == nil)
}

Reentrant_Backend :: struct {
	backing:            mem.Allocator,
	binding:            Binding,
	owner:              ^Binding,
	scope:              Scope,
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
		assert(stats(state.binding).metadata_bytes > 0)
		snapshot, error := snapshot(state.scope)
		assert(error == .None)
		assert(snapshot.used.bytes > 0) // Lease covers callbacks through actual free.
		if mode == .Free {
			_, valid := allocation_info(allocator(state.binding), state.pointer)
			assert(!valid)
			assert(deallocate(state.binding, state.pointer) == Allocator_Error.Invalid_Pointer)
			binding_release(state.owner)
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
	alloc := mem.tracking_allocator(&track)
	root, re := create_root({bytes = 8192}, alloc)
	assert(re == .None)
	backend := Reentrant_Backend {
		backing = alloc,
		scope   = root,
	}
	binding, be := create(root, {backing = {reentrant_backend, &backend}, metadata_allocator = alloc})
	assert(be == nil)
	backend.binding, backend.owner = binding, &binding
	bytes, allocated := allocate(binding, 32)
	assert(allocated == nil)
	backend.pointer = raw_data(bytes)
	assert(deallocate(binding, raw_data(bytes)) == nil)
	testing.expect_value(t, backend.allocations, 1)
	testing.expect_value(t, backend.frees, 1)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
reference_exhaustion_is_nonwrapping_and_preserves_existing_binding :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 8192})
	assert(re == .None)
	defer release_scope(&root)
	binding, be := create(root)
	assert(be == nil)
	defer binding_release(&binding)
	// Test-only private boundary injection avoids performing 2^63 real retains.
	intrinsics.atomic_store(&binding._state.references, max(i64))
	_, retained := retain(binding)
	testing.expect_value(t, retained, Allocator_Error.Overflow)
	_, allocated := allocate(binding, 32)
	testing.expect_value(t, allocated, Allocator_Error.Overflow)
	testing.expect_value(t, intrinsics.atomic_load(&binding._state.references), max(i64))
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	intrinsics.atomic_store(&binding._state.references, i64(1))
	bytes, accepted := allocate(binding, 1)
	assert(accepted == nil)
	assert(deallocate(binding, raw_data(bytes)) == nil)
}

@(test)
non_consuming_free_failure_rolls_back_temporary_resize_and_keeps_source :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)
	root, re := create_root({bytes = 8192}, alloc)
	assert(re == .None)
	backend := Fail_Backend {
		backing = alloc,
	}
	binding, be := create(root, {backing = {fail_backend, &backend}, metadata_allocator = alloc})
	assert(be == nil)
	bytes, allocated := allocate(binding, 32)
	assert(allocated == nil)
	for &byte in bytes do byte = 71
	before := usage(root).used.bytes
	backend.fail_free = true
	_, failed := resize(binding, bytes, 64)
	_, failed_from_allocator := failed.(mem.Allocator_Error)
	testing.expect(t, failed_from_allocator)
	testing.expect_value(t, usage(root).used.bytes, before)
	testing.expect_value(t, stats(binding).allocations, u64(1))
	for byte in bytes do testing.expect_value(t, byte, u8(71))
	_, valid := allocation_info(allocator(binding), raw_data(bytes))
	testing.expect(t, valid)
	assert(deallocate(binding, raw_data(bytes)) == nil)
	binding_release(&binding)
	release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
admit_chunk_charges_only_storage_not_already_charged :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 100000})
	assert(re == .None)
	defer release_scope(&root)
	child, ce := create_child(root, {bytes = 10000})
	assert(ce == .None)
	defer release_scope(&child)
	storage := make([]u8, 64, rt.heap_allocator())
	defer delete(storage, rt.heap_allocator())
	heap := rt.heap_allocator()

	// An unscoped caller charges nothing.
	lease, previous, error, scope_error := admit_chunk({}, storage, heap, false, {})
	testing.expect_value(t, error, Admission_Error.None)
	testing.expect_value(t, scope_error, Scope_Error.None)
	testing.expect(t, lease == {} && previous == {})

	// Storage already charged within a covering scope is not charged again.
	lease, previous, error, _ = admit_chunk(root, storage, heap, false, {allocator_scope = child})
	testing.expect_value(t, error, Admission_Error.None)
	testing.expect(t, lease == {} && previous == {})
	testing.expect_value(t, usage(root).used, Usage{})

	// A scope below the caller's does not cover it.
	lease, previous, error, _ = admit_chunk(child, storage, heap, false, {allocator_scope = root})
	testing.expect_value(t, error, Admission_Error.Invalid)
	testing.expect(t, lease == {} && previous == {})

	// At most one backing field may be set.
	lease, _, error, _ = admit_chunk(
		root,
		storage,
		heap,
		true,
		{allocator_scope = root, release_frees_storage = true},
	)
	testing.expect_value(t, error, Admission_Error.Invalid)
	testing.expect(t, lease == {})

	// A plain heap chunk is charged its whole storage length.
	lease, previous, error, _ = admit_chunk(root, storage, heap, false, {})
	testing.expect_value(t, error, Admission_Error.None)
	testing.expect(t, previous == {})
	testing.expect_value(t, cost_of(lease).bytes, u64(64))
	testing.expect_value(t, usage(root).used.bytes, u64(64))
	release(&lease)
	testing.expect_value(t, usage(root).used, Usage{})
}

@(test)
admit_chunk_rejects_allocator_scope_for_managed_storage :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 100000})
	assert(re == .None)
	defer release_scope(&root)
	binding, be := create(root)
	assert(be == nil)
	defer binding_release(&binding)
	data, de := allocate(binding, 64)
	assert(de == nil)
	before := usage(root).used

	// Managed storage carries its own scope; claiming another one is invalid.
	lease, previous, error, _ := admit_chunk(
		root,
		data,
		allocator(binding),
		false,
		{allocator_scope = root},
	)
	testing.expect_value(t, error, Admission_Error.Invalid)
	testing.expect(t, lease == {} && previous == {})
	testing.expect_value(t, usage(root).used, before)
	testing.expect_value(t, deallocate(binding, raw_data(data)), nil)
}

@(test)
allocate_pinned_keeps_the_binding_alive_across_a_release_of_the_callers_handle :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	heap := mem.tracking_allocator(&track)
	cost, _ := allocation_cost(64, 16)
	root, re := create_root({bytes = cost}, heap)
	assert(re == .None)
	binding, be := create(root, {backing = heap, metadata_allocator = heap})
	assert(be == nil)
	alloc := allocator(binding)

	bytes, error := allocate_pinned(alloc, 64, 16)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, len(bytes), 64)
	testing.expect_value(t, uintptr(raw_data(bytes)) % 16, uintptr(0))
	testing.expect_value(t, usage(root).used.bytes, cost)

	// A refusal names the scope error, not Out_Of_Memory.
	_, refused := allocate_pinned(alloc, 64, 16)
	testing.expect_value(t, refused, Scope_Error.Limit_Exceeded)

	// The caller's handle goes first; the allocation still owns the Binding.
	pin, pe := pin_allocator(alloc)
	testing.expect_value(t, pe, nil)
	testing.expect(t, pin == binding)
	binding_release(&binding)
	binding_release(&pin)
	scope, managed := allocator_scope(alloc)
	testing.expect(t, managed && same_scope(scope, root))
	info, valid := allocation_info(alloc, raw_data(bytes))
	testing.expect(t, valid && info.size == 64)
	testing.expect_value(t, mem.free_bytes(bytes, alloc), nil)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
	release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
allocate_pinned_calls_plain_allocators_directly_and_checks_arguments :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	heap := mem.tracking_allocator(&track)

	bytes, error := allocate_pinned(heap, 100, 64)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, len(bytes), 100)
	testing.expect_value(t, uintptr(raw_data(bytes)) % 64, uintptr(0))
	for b in bytes do testing.expect_value(t, b, u8(0))
	testing.expect_value(t, mem.free_bytes(bytes, heap), nil)

	zero, ze := allocate_pinned(heap, 0)
	testing.expect(t, zero == nil && ze == nil)
	_, negative := allocate_pinned(heap, -1)
	testing.expect_value(t, negative, Allocator_Error.Invalid_Argument)
	_, odd := allocate_pinned(heap, 8, 3)
	testing.expect_value(t, odd, Allocator_Error.Invalid_Argument)
	_, missing := allocate_pinned({}, 8)
	testing.expect_value(t, missing, Allocator_Error.Invalid_Argument)
	_, failed := allocate_pinned(mem.nil_allocator(), 8)
	testing.expect_value(t, failed, mem.Allocator_Error.Out_Of_Memory)

	// A grant that comes with an error is freed, not leaked.
	_, reported := allocate_pinned(mem.Allocator{grant_with_error, &track}, 32)
	testing.expect_value(t, reported, mem.Allocator_Error.Invalid_Argument)

	plain, pe := pin_allocator(heap)
	testing.expect(t, plain == (Binding{}) && pe == nil)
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

metadata_allocator :: proc(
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
	state := cast(^Metadata)data
	if state.query != nil {
		_, error := snapshot(state.query^)
		assert(error == .None)
		state.queries += 1
	}
	if size > 0 && (mode == .Alloc || mode == .Alloc_Non_Zeroed) {
		state.attempts += 1
		if state.attempts == state.fail_at do return nil, .Out_Of_Memory
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

// A refusal moves the refusing thread's count alone; the Binding's count
// moves for every thread that shares it. A backing failure is no refusal.
@(test)
thread_rejections_count_the_calling_threads_refusals :: proc(t: ^testing.T) {
	root, se := create_root({bytes = 64})
	assert(se == .None)
	defer release_scope(&root)
	binding, be := create(root)
	assert(be == nil)
	defer binding_release(&binding)

	before := thread_rejections()
	_, denied := allocate(binding, 4096, 16)
	testing.expect_value(t, denied, Scope_Error.Limit_Exceeded)
	after := thread_rejections()
	testing.expect_value(t, after.count, before.count + 1)
	testing.expect_value(t, after.last, Scope_Error.Limit_Exceeded)

	other := thread.create_and_start_with_poly_data(binding, proc(binding: Binding) {
		_, denied := allocate(binding, 4096, 16)
		assert(denied == Scope_Error.Limit_Exceeded)
		assert(thread_rejections().count == 1)
	})
	thread.join(other)
	thread.destroy(other)
	testing.expect_value(t, thread_rejections(), after)
	testing.expect_value(t, stats(binding).rejected, u64(2))

	roomy, re := create_root({bytes = 1 << 20})
	assert(re == .None)
	defer release_scope(&roomy)
	failed, fe := create(roomy, {backing = mem.nil_allocator()})
	assert(fe == nil)
	defer binding_release(&failed)
	_, failure := allocate(failed, 8, 8)
	testing.expect_value(t, failure, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, thread_rejections(), after)
}

@(test)
a_binding_charges_its_scope_in_blocks_and_refuses_at_the_exact_limit :: proc(t: ^testing.T) {
	cost, valid := allocation_cost(100, mem.DEFAULT_ALIGNMENT)
	assert(valid == nil)
	// Room for exactly ten allocations, which is not a whole number of blocks.
	limit := 10 * cost
	root, re := create_root({bytes = limit})
	assert(re == .None)
	defer release_scope(&root)
	binding, be := create(root)
	assert(be == nil)
	held: [dynamic][]u8
	defer delete(held)
	for {
		bytes, error := allocate(binding, 100)
		if error != nil {
			testing.expect_value(t, error, Scope_Error.Limit_Exceeded)
			break
		}
		append(&held, bytes)
		// The scope sees whole blocks while they fit, then the exact cost.
		used := usage(root).used.bytes
		testing.expect_value(t, used, u64(len(held)) * cost + spare(binding))
		testing.expect(t, spare(binding) < DEFAULT_CHARGE_BLOCK)
	}
	// The same allocation that a charge per allocation would refuse.
	testing.expect_value(t, len(held), 10)
	testing.expect_value(t, usage(root).used.bytes, limit)
	testing.expect_value(t, usage(root).rejected, u64(1))
	for bytes in held do assert(deallocate(binding, raw_data(bytes)) == nil)
	// Spare is refunded past one block, the rest when the binding goes.
	testing.expect_value(t, usage(root).used.bytes, spare(binding))
	testing.expect_value(t, spare(binding), min(limit, DEFAULT_CHARGE_BLOCK))
	binding_release(&binding)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
}

@(test)
small_allocations_take_one_charge_per_block :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 1 << 20})
	assert(re == .None)
	defer release_scope(&root)
	binding, be := create(root)
	assert(be == nil)
	cost, _ := allocation_cost(32, mem.DEFAULT_ALIGNMENT)
	fit := int(DEFAULT_CHARGE_BLOCK / cost)
	held := make([][]u8, fit + 1)
	defer delete(held)
	for i in 0 ..< fit {
		bytes, error := allocate(binding, 32)
		assert(error == nil)
		held[i] = bytes
		testing.expect_value(t, usage(root).used.bytes, u64(DEFAULT_CHARGE_BLOCK))
	}
	// One more takes the next block.
	bytes, error := allocate(binding, 32)
	assert(error == nil)
	held[fit] = bytes
	testing.expect_value(t, usage(root).used.bytes, u64(2 * DEFAULT_CHARGE_BLOCK))
	for b in held do assert(deallocate(binding, raw_data(b)) == nil)
	binding_release(&binding)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
}

@(test)
other_bindings_spare_refuses_at_most_one_block_early :: proc(t: ^testing.T) {
	limit := u64(4 * DEFAULT_CHARGE_BLOCK)
	root, re := create_root({bytes = limit})
	assert(re == .None)
	defer release_scope(&root)
	idle, ie := create(root)
	assert(ie == nil)
	busy, be := create(root)
	assert(be == nil)
	// idle took a block for one small allocation and keeps it as spare.
	small, se := allocate(idle, 16)
	assert(se == nil)
	assert(deallocate(idle, raw_data(small)) == nil)
	testing.expect_value(t, spare(idle), u64(DEFAULT_CHARGE_BLOCK))
	total: u64
	held: [dynamic][]u8
	defer delete(held)
	for {
		bytes, error := allocate(busy, 200)
		if error != nil do break
		append(&held, bytes)
		cost, _ := allocation_cost(200, mem.DEFAULT_ALIGNMENT)
		total += cost
	}
	cost, _ := allocation_cost(200, mem.DEFAULT_ALIGNMENT)
	// Refused once the next cost would pass the limit less idle's block.
	testing.expect(t, total + cost > limit - DEFAULT_CHARGE_BLOCK)
	testing.expect(t, total <= limit - DEFAULT_CHARGE_BLOCK)
	for bytes in held do assert(deallocate(busy, raw_data(bytes)) == nil)
	binding_release(&idle)
	binding_release(&busy)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
}

@(test)
a_closed_scope_refuses_allocations_that_spare_would_cover :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 1 << 20})
	assert(re == .None)
	defer release_scope(&root)
	binding, be := create(root)
	assert(be == nil)
	defer binding_release(&binding)
	first, fe := allocate(binding, 16)
	assert(fe == nil)
	testing.expect(t, spare(binding) > 64)
	assert(close(root) == .None)
	_, refused := allocate(binding, 16)
	testing.expect_value(t, refused, Scope_Error.Closed)
	testing.expect_value(t, stats(binding).last_rejection, Scope_Error.Closed)
	// A free still gives back.
	assert(deallocate(binding, raw_data(first)) == nil)
}

@(test)
rebinding_a_credited_allocation_moves_exactly_its_cost :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 1 << 20})
	assert(re == .None)
	defer release_scope(&root)
	a, ae := create_child(root, {bytes = 1 << 20})
	assert(ae == .None)
	defer release_scope(&a)
	b, be := create_child(root, {bytes = 1 << 20})
	assert(be == .None)
	defer release_scope(&b)
	binding, ce := create(a)
	assert(ce == nil)
	alloc := allocator(binding)
	bytes, error := allocate(binding, 100)
	assert(error == nil)
	cost, _ := allocation_cost(100, mem.DEFAULT_ALIGNMENT)
	charged := usage(a).used.bytes
	assert(rebind_allocation(alloc, raw_data(bytes), b) == nil)
	testing.expect_value(t, usage(a).used.bytes, charged - cost)
	testing.expect_value(t, usage(b).used.bytes, cost)
	testing.expect_value(t, usage(root).used.bytes, charged)
	info, known := allocation_info(alloc, raw_data(bytes))
	assert(known)
	testing.expect(t, same_scope(info.scope, b))
	// A destination that refuses leaves the charge where it was.
	full, fe := create_child(root, {})
	assert(fe == .None)
	defer release_scope(&full)
	other, oe := allocate(binding, 100)
	assert(oe == nil)
	before := usage(a).used.bytes
	testing.expect_value(
		t,
		rebind_allocation(alloc, raw_data(other), full),
		Error(Scope_Error.Limit_Exceeded),
	)
	testing.expect_value(t, usage(a).used.bytes, before)
	assert(deallocate(binding, raw_data(other)) == nil)
	assert(deallocate(binding, raw_data(bytes)) == nil)
	testing.expect_value(t, usage(b).used.bytes, u64(0))
	binding_release(&binding)
	testing.expect_value(t, usage(a).used.bytes, u64(0))
}

// The refusal boundary of a block-charged Binding is the byte at which a
// charge per allocation would refuse. Fills scopes with one-byte allocations,
// then finds the largest allocation that still fits, for limits on and off
// block boundaries; the counts are what exact per-allocation charging gives.
@(test)
a_binding_filled_byte_by_byte_refuses_at_the_per_allocation_offset :: proc(t: ^testing.T) {
	one, _ := allocation_cost(1, 1)
	overhead := one - 1
	limits := [?]u64{
		one,
		one + 1,
		DEFAULT_CHARGE_BLOCK - 1,
		DEFAULT_CHARGE_BLOCK,
		DEFAULT_CHARGE_BLOCK + 1,
		3 * DEFAULT_CHARGE_BLOCK + 17,
		10_000,
	}
	for limit in limits {
		root, re := create_root({bytes = limit})
		assert(re == .None)
		binding, be := create(root)
		assert(be == nil)
		held: [dynamic][]u8
		for {
			bytes, error := allocate(binding, 1, 1)
			if error != nil {
				testing.expect_value(t, error, Scope_Error.Limit_Exceeded)
				break
			}
			append(&held, bytes)
		}
		testing.expectf(t, u64(len(held)) == limit / one, "limit %v: %v of %v", limit, len(held), limit / one)
		// Free one, leaving exactly one + remainder free in the exact model;
		// the largest allocation that fits is that minus the overhead.
		assert(deallocate(binding, raw_data(pop(&held))) == nil)
		room := limit - u64(len(held)) * one
		largest := 0
		for size := 1; ; size += 1 {
			bytes, error := allocate(binding, size, 1)
			if error != nil {
				testing.expect_value(t, error, Scope_Error.Limit_Exceeded)
				break
			}
			largest = size
			assert(deallocate(binding, raw_data(bytes)) == nil)
		}
		testing.expectf(t, u64(largest) == room - overhead, "limit %v: largest %v, room %v", limit, largest, room - overhead)
		for bytes in held do assert(deallocate(binding, raw_data(bytes)) == nil)
		delete(held)
		binding_release(&binding)
		testing.expect_value(t, usage(root).used.bytes, u64(0))
		release_scope(&root)
	}
}

// A header that names the Binding but was not written by it (forged, or the
// bytes in front of an interior pointer) fails the check that free and
// resize assert, so it cannot free storage it does not own.
@(test)
only_headers_the_binding_wrote_pass_its_check :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 1 << 20})
	assert(re == .None)
	defer release_scope(&root)
	binding, be := create(root)
	assert(be == nil)
	defer binding_release(&binding)
	bytes, error := allocate(binding, 64)
	assert(error == nil)
	state := binding._state
	real := header_of(state, raw_data(bytes))
	testing.expect(t, real != nil && header_valid(state, real, raw_data(bytes)))
	forged := real^
	testing.expect(t, header_valid(state, &forged, raw_data(bytes)))
	forged.size += 1
	testing.expect(t, !header_valid(state, &forged, raw_data(bytes)))
	forged = real^
	forged.storage = bytes
	testing.expect(t, !header_valid(state, &forged, raw_data(bytes)))
	forged = real^
	forged.check ~= 1
	testing.expect(t, !header_valid(state, &forged, raw_data(bytes)))
	// Another Binding's cookie does not validate this one's header.
	other, oe := create(root)
	assert(oe == nil)
	defer binding_release(&other)
	testing.expect(t, !header_valid(other._state, real, raw_data(bytes)))
	assert(deallocate(binding, raw_data(bytes)) == nil)
}

// Every field the free path trusts is under the seal: links, owner, storage,
// sizes, cost and lease.
@(test)
the_header_seal_covers_every_field_free_trusts :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 1 << 20})
	assert(re == .None)
	defer release_scope(&root)
	binding, be := create(root)
	assert(be == nil)
	defer binding_release(&binding)
	first, _ := allocate(binding, 64)
	second, _ := allocate(binding, 64)
	state := binding._state
	real := header_of(state, raw_data(first))
	pointer := raw_data(first)
	other := header_of(state, raw_data(second))
	changes := [?]proc(h: ^Header, other: ^Header){
		proc(h: ^Header, other: ^Header) { h.previous = h },
		proc(h: ^Header, other: ^Header) { h.next = other },
		proc(h: ^Header, other: ^Header) { h.binding = nil },
		proc(h: ^Header, other: ^Header) { h.storage = other.storage },
		proc(h: ^Header, other: ^Header) { h.storage = h.storage[:len(h.storage) - 1] },
		proc(h: ^Header, other: ^Header) { h.size += 1 },
		proc(h: ^Header, other: ^Header) { h.alignment *= 2 },
		proc(h: ^Header, other: ^Header) { h.cost += 1 },
		proc(h: ^Header, other: ^Header) { h.lease = other.lease; h.lease._cost.bytes += 1 },
		proc(h: ^Header, other: ^Header) { h.lease._phase = .Held },
	}
	for change, i in changes {
		forged := real^
		change(&forged, other)
		testing.expectf(t, !header_valid(state, &forged, pointer), "change %d passed the seal", i)
	}
	assert(deallocate(binding, raw_data(second)) == nil)
	assert(deallocate(binding, raw_data(first)) == nil)
}

// The key comes from the system's entropy source: a host that makes
// context.random_generator deterministic does not make it predictable.
@(test)
the_header_key_does_not_come_from_the_context_generator :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 1 << 20})
	assert(re == .None)
	defer release_scope(&root)
	keys: [2][2]u64
	for &key in keys {
		state: rand.Default_Random_State = rand.create(42)
		context.random_generator = rand.default_random_generator(&state)
		binding, be := create(root)
		assert(be == nil)
		key = binding._state.cookie
		binding_release(&binding)
	}
	testing.expect(t, keys[0] != keys[1])
}

// Bindings derive their keys from one process secret drawn once, without a
// system call per Binding, and no two get the same key.
@(test)
bindings_derive_distinct_keys_from_one_secret_draw :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 1 << 20})
	assert(re == .None)
	defer release_scope(&root)
	keys: [64][2]u64
	for &key in keys {
		binding, be := create(root)
		assert(be == nil)
		key = binding._state.cookie
		binding_release(&binding)
	}
	testing.expect_value(t, binding_secret_draws, 1)
	for a, i in keys {
		testing.expect(t, a[0] != 0 || a[1] != 0)
		for b in keys[i + 1:] do testing.expect(t, a != b)
	}
}

// The key PRF is SipHash-2-4: the reference vector of its paper (key 00..0f,
// message 00..0e), and the Binding keys built on it.
@(test)
the_binding_key_prf_is_siphash_2_4 :: proc(t: ^testing.T) {
	key: [siphash.KEY_SIZE]u8
	for &b, i in key do b = u8(i)
	message: [15]u8
	for &b, i in message do b = u8(i)
	testing.expect_value(t, siphash.sum_bytes_2_4(message[:], key[:]), u64(0xa129ca6149be45e5))
	// binding_prf feeds serial, address and half to it as 17 bytes.
	bytes: [17]u8
	bytes[0], bytes[8], bytes[16] = 7, 9, 1
	testing.expect_value(t, binding_prf(key, 7, 9, 1), siphash.sum_bytes_2_4(bytes[:], key[:]))
	testing.expect(t, binding_prf(key, 7, 9, 0) != binding_prf(key, 7, 9, 1))
	testing.expect(t, binding_prf(key, 7, 9, 0) != binding_prf(key, 8, 9, 0))
}
