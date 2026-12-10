package budget

import "base:intrinsics"
import rt "base:runtime"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

worker :: proc(state: ^Worker) {
	assert(sync.sema_wait_with_timeout(state.start, 3 * time.Second))
	defer binding_release(&state.binding)
	for _ in 0 ..< 500 {
		bytes, allocated := allocate(state.binding, 32, 64)
		assert(allocated == nil)
		for &byte in bytes do byte = 19
		managed := allocator(state.binding)
		assert(rebind_allocation(managed, raw_data(bytes), state.destination) == nil)
		resized, grown := resize(state.binding, bytes, 128, 128)
		assert(grown == nil)
		for byte in resized[:32] do assert(byte == 19)
		info, known := allocation_info(managed, raw_data(resized))
		assert(known)
		assert(same_scope(info.scope, state.destination))
		assert(deallocate(state.binding, raw_data(resized)) == nil)
	}
}

view :: proc(scope: Scope) -> Snapshot {
	snapshot, error := snapshot(scope)
	assert(error == .None)
	return snapshot
}

@(test)
ancestor_admission_is_atomic_and_closed_scopes_allow_phase_and_refund :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	root, e := create_root({100, 2, 2}, mem.tracking_allocator(&track))
	assert(e == .None)
	conn, e2 := create_child(root, {80, 2, 2})
	assert(e2 == .None)
	op, e3 := create_child(conn, {60, 2, 2})
	assert(e3 == .None)
	first, accepted := reserve(op, {50, 1, 1}, .Queued)
	assert(accepted == .None)
	_, rejected := reserve(op, {11, 0, 0})
	testing.expect_value(t, rejected, .Limit_Exceeded)
	testing.expect_value(t, view(root).used, Usage{50, 1, 1, 1, 0, 0})
	second, more := reserve(conn, {30, 1, 1}, .Running)
	assert(more == .None)
	testing.expect_value(t, replace(&first, {55, 1, 1}), .Limit_Exceeded)
	testing.expect_value(t, cost_of(first).bytes, u64(50))
	testing.expect_value(t, view(root).used.bytes, u64(80))
	release(&second)
	assert(replace(&first, {60, 1, 1}) == .None)
	assert(close(conn) == .None)
	assert(set_job_phase(&first, .Running) == .None)
	assert(set_job_phase(&first, .Held) == .None)
	_, closed := reserve(op, {1, 0, 0})
	testing.expect_value(t, closed, .Closed)
	assert(replace(&first, {59, 1, 1}) == .None)
	testing.expect_value(t, replace(&first, {60, 1, 1}), .Closed)
	testing.expect_value(t, view(root).used, Usage{59, 1, 1, 0, 0, 1})
	testing.expect_value(t, view(root).peak.bytes, u64(80))
	testing.expect_value(t, view(root).rejected, u64(4))
	release(&first)
	release(&first)
	testing.expect_value(t, view(root).used, Usage{})
	release_scope(&op)
	release_scope(&conn)
	release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
rebind_moves_exclusive_ancestors_without_double_charging_the_global_limit :: proc(t: ^testing.T) {
	root, e := create_root({80, 2, 2})
	assert(e == .None)
	a, e2 := create_child(root, {80, 2, 2})
	assert(e2 == .None)
	b, e3 := create_child(root, {80, 2, 2})
	assert(e3 == .None)
	op_a, e4 := create_child(a, {80, 2, 2})
	assert(e4 == .None)
	op_b, e5 := create_child(b, {80, 2, 2})
	assert(e5 == .None)
	small, e6 := create_child(b, {20, 2, 2})
	assert(e6 == .None)
	other_root, e7 := create_root({80, 2, 2})
	assert(e7 == .None)
	lease, accepted := reserve(op_a, {80, 1, 1}, .Running)
	assert(accepted == .None)
	assert(rebind(&lease, op_b) == .None)
	testing.expect_value(t, view(root).used.bytes, u64(80))
	testing.expect_value(t, view(a).used.bytes, u64(0))
	testing.expect_value(t, view(b).used.bytes, u64(80))
	testing.expect_value(t, rebind(&lease, small), .Limit_Exceeded)
	testing.expect_value(t, rebind(&lease, other_root), .Foreign_Root)
	testing.expect(t, same_scope(scope_of(lease), op_b))
	testing.expect(t, covers(op_b, b) && !covers(b, op_b))
	testing.expect(t, !covers(op_a, op_b) && !same_root(root, other_root))
	assert(rebind(&lease, b) == .None)
	testing.expect_value(t, view(op_b).used.bytes, u64(0))
	testing.expect_value(t, view(root).peak.bytes, u64(80))
	release(&lease)
	owners := []^Scope{&small, &op_a, &op_b, &a, &b, &other_root, &root}
	for owner in owners {
		release_scope(owner)
	}
}

@(test)
late_lease_and_retained_scope_outlive_all_original_hierarchy_owners :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	root, e := create_root({64, 1, 1}, mem.tracking_allocator(&track))
	assert(e == .None)
	conn, e2 := create_child(root, {64, 1, 1})
	assert(e2 == .None)
	op, e3 := create_child(conn, {64, 1, 1})
	assert(e3 == .None)
	lease, accepted := reserve(op, {64, 1, 1}, .Running)
	assert(accepted == .None)
	release_scope(&op)
	release_scope(&conn)
	release_scope(&root)
	borrowed := scope_of(lease)
	testing.expect_value(t, view(borrowed).scope_nodes, u64(3))
	testing.expect_value(t, view(borrowed).used.bytes, u64(64))
	retained, valid := retain_scope(borrowed)
	assert(valid == .None)
	release(&lease)
	testing.expect_value(t, view(retained).used, Usage{})
	testing.expect(t, track.current_memory_allocated > 0)
	release_scope(&retained)
	release_scope(&retained)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
zero_limits_overflow_and_depth_bound_reject_without_wrapping :: proc(t: ^testing.T) {
	root, e := create_root({max(u64), max(u64), max(u64)})
	assert(e == .None)
	lease, accepted := reserve(root, {max(u64), 0, max(u64)}, .Queued)
	assert(accepted == .None)
	_, overflow := reserve(root, {1, 0, 0})
	testing.expect_value(t, overflow, .Overflow)
	assert(set_job_phase(&lease, .Running) == .None)
	assert(set_job_phase(&lease, .Held) == .None)
	testing.expect_value(t, view(root).used.held, max(u64))
	assert(replace(&lease, {}) == .None)
	testing.expect_value(t, replace(&lease, {0, 0, 1}), .Invalid_Config)
	release(&lease)
	chain: [MAX_DEPTH]Scope
	chain[0] = root
	for i in 1 ..< len(chain) {
		child, error := create_child(chain[i - 1], {})
		assert(error == .None)
		chain[i] = child
	}
	_, too_deep := create_child(chain[len(chain) - 1], {})
	testing.expect_value(t, too_deep, .Depth_Exceeded)
	_, exhausted := reserve(chain[len(chain) - 1], {1, 0, 0})
	testing.expect_value(t, exhausted, .Limit_Exceeded)
	_, invalid := reserve({}, {})
	testing.expect_value(t, invalid, .Invalid_Handle)
	for i := len(chain) - 1; i >= 0; i -= 1 do release_scope(&chain[i])
}

Metadata :: struct {
	backing:                    mem.Allocator,
	query:                      ^Scope,
	attempts, fail_at, queries: int,
}

@(test)
metadata_failure_rolls_back_and_backing_callbacks_can_query_the_hierarchy :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 3 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	state := Metadata {
		backing = mem.tracking_allocator(&track),
		fail_at = 1,
	}
	allocator := mem.Allocator{metadata_allocator, &state}
	_, failed := create_root({10, 1, 1}, allocator)
	testing.expect_value(t, failed, .Allocation_Failed)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	state.fail_at = 0
	root, error := create_root({10, 1, 1}, allocator)
	assert(error == .None)
	state.query = &root
	state.fail_at = state.attempts + 1
	_, child_failed := create_child(root, {10, 1, 1})
	testing.expect_value(t, child_failed, .Allocation_Failed)
	testing.expect_value(t, view(root).scope_nodes, u64(1))
	state.fail_at = 0
	child, created := create_child(root, {10, 1, 1})
	assert(created == .None)
	testing.expect_value(t, view(root).scope_nodes, u64(2))
	release_scope(&child)
	assert(close(root) == .None)
	_, closed := create_child(root, {})
	testing.expect_value(t, closed, .Closed)
	testing.expect_value(t, view(root).scope_nodes, u64(1))
	testing.expect(t, state.queries >= 4)
	state.query = nil
	release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

Concurrent :: struct {
	scope: Scope,
	done:  ^int,
}

concurrent_charges :: proc(state: ^Concurrent) {
	for _ in 0 ..< 1000 {
		lease, error := reserve(state.scope, {4, 1, 1}, .Queued)
		assert(error == .None)
		assert(set_job_phase(&lease, .Running) == .None)
		thread.yield()
		assert(set_job_phase(&lease, .Held) == .None)
		release(&lease)
	}
	intrinsics.atomic_add(state.done, 1)
}

@(test)
concurrent_resource_vectors_and_job_phases_remain_consistent :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	root, error := create_root({16, 4, 4}, mem.tracking_allocator(&track))
	assert(error == .None)
	states: [4]Concurrent
	workers: [4]^thread.Thread
	done: int
	for &state, i in states {
		child, created := create_child(root, {4, 1, 1})
		assert(created == .None)
		state.scope, state.done = child, &done
		workers[i] = thread.create_and_start_with_poly_data(&states[i], concurrent_charges)
		assert(workers[i] != nil)
	}
	for intrinsics.atomic_load(&done) != len(workers) {
		s := view(root)
		testing.expect(t, s.used.jobs <= 4 && s.used.streams == s.used.jobs)
		testing.expect_value(t, s.used.bytes, 4 * s.used.jobs)
		testing.expect_value(t, s.used.queued + s.used.running + s.used.held, s.used.jobs)
		thread.yield()
	}
	for worker in workers {thread.join(worker); thread.destroy(worker)}
	testing.expect_value(t, view(root).used, Usage{})
	testing.expect(t, view(root).peak.bytes <= 16 && view(root).peak.jobs <= 4)
	for &state in states do release_scope(&state.scope)
	release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

Rebinding :: struct {
	first, second: Scope,
	lease:         Lease,
	done:          ^int,
}

rebind_between_siblings :: proc(state: ^Rebinding) {
	assert(set_job_phase(&state.lease, .Running) == .None)
	for _ in 0 ..< 1000 {
		destination := state.first
		if same_scope(scope_of(state.lease), state.first) do destination = state.second
		assert(rebind(&state.lease, destination) == .None)
		thread.yield()
	}
	assert(set_job_phase(&state.lease, .Held) == .None)
	release(&state.lease)
	intrinsics.atomic_add(state.done, 1)
}

@(test)
opposite_sibling_rebinds_keep_common_ancestor_charges_exact :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	root, e := create_root({8, 2, 2})
	assert(e == .None)
	first, e1 := create_child(root, {8, 2, 2})
	assert(e1 == .None)
	second, e2 := create_child(root, {8, 2, 2})
	assert(e2 == .None)
	states: [2]Rebinding
	workers: [2]^thread.Thread
	done: int
	for &state, i in states {
		state.first, state.second, state.done = first, second, &done
		initial := first if i == 0 else second
		lease, accepted := reserve(initial, {4, 1, 1}, .Queued)
		assert(accepted == .None)
		state.lease = lease
		lease = {}
	}
	for i in 0 ..< len(states) {
		workers[i] = thread.create_and_start_with_poly_data(&states[i], rebind_between_siblings)
		assert(workers[i] != nil)
	}
	for intrinsics.atomic_load(&done) != len(workers) {
		current := view(root).used
		testing.expect_value(t, current.bytes, 4 * current.jobs)
		testing.expect_value(t, current.queued + current.running + current.held, current.jobs)
		testing.expect(t, current.bytes <= 8 && current.jobs <= 2)
		thread.yield()
	}
	for worker in workers {thread.join(worker); thread.destroy(worker)}
	testing.expect_value(t, view(root).used, Usage{})
	testing.expect_value(t, view(root).peak.bytes, u64(8))
	release_scope(&first)
	release_scope(&second)
	release_scope(&root)
}

@(test)
managed_reports_whether_a_scope_refers_to_a_node :: proc(t: ^testing.T) {
	testing.expect(t, !managed(Scope{}))
	root, e := create_root({bytes = 64})
	assert(e == .None)
	testing.expect(t, managed(root))
	release_scope(&root)
	testing.expect(t, !managed(root))
}

@(test)
extend_charges_the_preferred_bytes_or_the_minimum :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 1000})
	assert(re == .None)
	defer release_scope(&root)
	lease: Lease
	added, error := extend(&lease, root, 100, 600)
	testing.expect_value(t, error, Scope_Error.None)
	testing.expect_value(t, added, u64(600))
	// 600 more does not fit: the minimum does, and is no rejection.
	added, error = extend(&lease, root, 300, 600)
	testing.expect_value(t, added, u64(300))
	testing.expect_value(t, cost_of(lease).bytes, u64(900))
	snapshot_value, _ := snapshot(root)
	testing.expect_value(t, snapshot_value.rejected, u64(0))
	// Neither fits: refused, counted, unchanged.
	added, error = extend(&lease, root, 200, 400)
	testing.expect_value(t, error, Scope_Error.Limit_Exceeded)
	testing.expect_value(t, cost_of(lease).bytes, u64(900))
	snapshot_value, _ = snapshot(root)
	testing.expect_value(t, snapshot_value.rejected, u64(1))
	testing.expect_value(t, snapshot_value.used.bytes, u64(900))
	_, error = extend(&lease, root, 10, 1)
	testing.expect_value(t, error, Scope_Error.Invalid_Config)
	release(&lease)
	snapshot_value, _ = snapshot(root)
	testing.expect_value(t, snapshot_value.used.bytes, u64(0))
}

@(test)
split_and_join_move_charge_between_leases_without_admission :: proc(t: ^testing.T) {
	root, re := create_root({bytes = 1000})
	assert(re == .None)
	defer release_scope(&root)
	whole, error := reserve(root, {bytes = 1000})
	assert(error == .None)
	part, split_error := split(&whole, {bytes = 400})
	testing.expect_value(t, split_error, Scope_Error.None)
	testing.expect_value(t, cost_of(whole).bytes, u64(600))
	testing.expect_value(t, cost_of(part).bytes, u64(400))
	_, too_much := split(&whole, {bytes = 601})
	testing.expect_value(t, too_much, Scope_Error.Invalid_Config)
	view, _ := snapshot(root)
	testing.expect_value(t, view.used.bytes, u64(1000))
	testing.expect_value(t, join(&whole, &part), Scope_Error.None)
	testing.expect_value(t, part, Lease{})
	testing.expect_value(t, cost_of(whole).bytes, u64(1000))
	release(&whole)
	view, _ = snapshot(root)
	testing.expect_value(t, view.used.bytes, u64(0))
}
