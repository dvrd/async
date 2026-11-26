package budget_test

import "base:intrinsics"
import rt "base:runtime"
import "core:mem"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/budget"

view :: proc(scope: budget.Scope) -> budget.Snapshot {
	snapshot, error := budget.snapshot(scope)
	assert(error == .None)
	return snapshot
}

@(test)
ancestor_admission_is_atomic_and_closed_scopes_allow_phase_and_refund :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	root, e := budget.create_root({100, 2, 2}, mem.tracking_allocator(&track))
	assert(e == .None)
	conn, e2 := budget.create_child(root, {80, 2, 2})
	assert(e2 == .None)
	op, e3 := budget.create_child(conn, {60, 2, 2})
	assert(e3 == .None)
	first, accepted := budget.reserve(op, {50, 1, 1}, .Queued)
	assert(accepted == .None)
	_, rejected := budget.reserve(op, {11, 0, 0})
	testing.expect_value(t, rejected, .Limit_Exceeded)
	testing.expect_value(t, view(root).used, budget.Usage{50, 1, 1, 1, 0, 0})
	second, more := budget.reserve(conn, {30, 1, 1}, .Running)
	assert(more == .None)
	testing.expect_value(t, budget.replace(&first, {55, 1, 1}), .Limit_Exceeded)
	testing.expect_value(t, budget.cost_of(first).bytes, u64(50))
	testing.expect_value(t, view(root).used.bytes, u64(80))
	budget.release(&second)
	assert(budget.replace(&first, {60, 1, 1}) == .None)
	assert(budget.close(conn) == .None)
	assert(budget.set_job_phase(&first, .Running) == .None)
	assert(budget.set_job_phase(&first, .Held) == .None)
	_, closed := budget.reserve(op, {1, 0, 0})
	testing.expect_value(t, closed, .Closed)
	assert(budget.replace(&first, {59, 1, 1}) == .None)
	testing.expect_value(t, budget.replace(&first, {60, 1, 1}), .Closed)
	testing.expect_value(t, view(root).used, budget.Usage{59, 1, 1, 0, 0, 1})
	testing.expect_value(t, view(root).peak.bytes, u64(80))
	testing.expect_value(t, view(root).rejected, u64(4))
	budget.release(&first)
	budget.release(&first)
	testing.expect_value(t, view(root).used, budget.Usage{})
	budget.release_scope(&op)
	budget.release_scope(&conn)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
rebind_moves_exclusive_ancestors_without_double_charging_the_global_limit :: proc(t: ^testing.T) {
	root, e := budget.create_root({80, 2, 2})
	assert(e == .None)
	a, e2 := budget.create_child(root, {80, 2, 2})
	assert(e2 == .None)
	b, e3 := budget.create_child(root, {80, 2, 2})
	assert(e3 == .None)
	op_a, e4 := budget.create_child(a, {80, 2, 2})
	assert(e4 == .None)
	op_b, e5 := budget.create_child(b, {80, 2, 2})
	assert(e5 == .None)
	small, e6 := budget.create_child(b, {20, 2, 2})
	assert(e6 == .None)
	other_root, e7 := budget.create_root({80, 2, 2})
	assert(e7 == .None)
	lease, accepted := budget.reserve(op_a, {80, 1, 1}, .Running)
	assert(accepted == .None)
	assert(budget.rebind(&lease, op_b) == .None)
	testing.expect_value(t, view(root).used.bytes, u64(80))
	testing.expect_value(t, view(a).used.bytes, u64(0))
	testing.expect_value(t, view(b).used.bytes, u64(80))
	testing.expect_value(t, budget.rebind(&lease, small), .Limit_Exceeded)
	testing.expect_value(t, budget.rebind(&lease, other_root), .Foreign_Root)
	testing.expect(t, budget.same_scope(budget.scope_of(lease), op_b))
	testing.expect(t, budget.covers(op_b, b) && !budget.covers(b, op_b))
	testing.expect(t, !budget.covers(op_a, op_b) && !budget.same_root(root, other_root))
	assert(budget.rebind(&lease, b) == .None)
	testing.expect_value(t, view(op_b).used.bytes, u64(0))
	testing.expect_value(t, view(root).peak.bytes, u64(80))
	budget.release(&lease)
	owners := []^budget.Scope{&small, &op_a, &op_b, &a, &b, &other_root, &root}
	for owner in owners {
		budget.release_scope(owner)
	}
}

@(test)
late_lease_and_retained_scope_outlive_all_original_hierarchy_owners :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	root, e := budget.create_root({64, 1, 1}, mem.tracking_allocator(&track))
	assert(e == .None)
	conn, e2 := budget.create_child(root, {64, 1, 1})
	assert(e2 == .None)
	op, e3 := budget.create_child(conn, {64, 1, 1})
	assert(e3 == .None)
	lease, accepted := budget.reserve(op, {64, 1, 1}, .Running)
	assert(accepted == .None)
	budget.release_scope(&op)
	budget.release_scope(&conn)
	budget.release_scope(&root)
	borrowed := budget.scope_of(lease)
	testing.expect_value(t, view(borrowed).scope_nodes, u64(3))
	testing.expect_value(t, view(borrowed).used.bytes, u64(64))
	retained, valid := budget.retain_scope(borrowed)
	assert(valid == .None)
	budget.release(&lease)
	testing.expect_value(t, view(retained).used, budget.Usage{})
	testing.expect(t, track.current_memory_allocated > 0)
	budget.release_scope(&retained)
	budget.release_scope(&retained)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
zero_limits_overflow_and_depth_bound_reject_without_wrapping :: proc(t: ^testing.T) {
	root, e := budget.create_root({max(u64), max(u64), max(u64)})
	assert(e == .None)
	lease, accepted := budget.reserve(root, {max(u64), 0, max(u64)}, .Queued)
	assert(accepted == .None)
	_, overflow := budget.reserve(root, {1, 0, 0})
	testing.expect_value(t, overflow, .Overflow)
	assert(budget.set_job_phase(&lease, .Running) == .None)
	assert(budget.set_job_phase(&lease, .Held) == .None)
	testing.expect_value(t, view(root).used.held, max(u64))
	assert(budget.replace(&lease, {}) == .None)
	testing.expect_value(t, budget.replace(&lease, {0, 0, 1}), .Invalid_Config)
	budget.release(&lease)
	chain: [budget.MAX_DEPTH]budget.Scope
	chain[0] = root
	for i in 1 ..< len(chain) {
		child, error := budget.create_child(chain[i - 1], {})
		assert(error == .None)
		chain[i] = child
	}
	_, too_deep := budget.create_child(chain[len(chain) - 1], {})
	testing.expect_value(t, too_deep, .Depth_Exceeded)
	_, exhausted := budget.reserve(chain[len(chain) - 1], {1, 0, 0})
	testing.expect_value(t, exhausted, .Limit_Exceeded)
	_, invalid := budget.reserve({}, {})
	testing.expect_value(t, invalid, .Invalid_Handle)
	for i := len(chain) - 1; i >= 0; i -= 1 do budget.release_scope(&chain[i])
}

Metadata :: struct {
	backing:                    mem.Allocator,
	query:                      ^budget.Scope,
	attempts, fail_at, queries: int,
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
		_, error := budget.snapshot(state.query^)
		assert(error == .None)
		state.queries += 1
	}
	if size > 0 && (mode == .Alloc || mode == .Alloc_Non_Zeroed) {
		state.attempts += 1
		if state.attempts == state.fail_at do return nil, .Out_Of_Memory
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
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
	_, failed := budget.create_root({10, 1, 1}, allocator)
	testing.expect_value(t, failed, .Allocation_Failed)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	state.fail_at = 0
	root, error := budget.create_root({10, 1, 1}, allocator)
	assert(error == .None)
	state.query = &root
	state.fail_at = state.attempts + 1
	_, child_failed := budget.create_child(root, {10, 1, 1})
	testing.expect_value(t, child_failed, .Allocation_Failed)
	testing.expect_value(t, view(root).scope_nodes, u64(1))
	state.fail_at = 0
	child, created := budget.create_child(root, {10, 1, 1})
	assert(created == .None)
	testing.expect_value(t, view(root).scope_nodes, u64(2))
	budget.release_scope(&child)
	assert(budget.close(root) == .None)
	_, closed := budget.create_child(root, {})
	testing.expect_value(t, closed, .Closed)
	testing.expect_value(t, view(root).scope_nodes, u64(1))
	testing.expect(t, state.queries >= 4)
	state.query = nil
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

Concurrent :: struct {
	scope: budget.Scope,
	done:  ^int,
}

concurrent_charges :: proc(state: ^Concurrent) {
	for _ in 0 ..< 1000 {
		lease, error := budget.reserve(state.scope, {4, 1, 1}, .Queued)
		assert(error == .None)
		assert(budget.set_job_phase(&lease, .Running) == .None)
		thread.yield()
		assert(budget.set_job_phase(&lease, .Held) == .None)
		budget.release(&lease)
	}
	intrinsics.atomic_add(state.done, 1)
}

@(test)
concurrent_resource_vectors_and_job_phases_remain_consistent :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	root, error := budget.create_root({16, 4, 4}, mem.tracking_allocator(&track))
	assert(error == .None)
	states: [4]Concurrent
	workers: [4]^thread.Thread
	done: int
	for &state, i in states {
		child, created := budget.create_child(root, {4, 1, 1})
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
	testing.expect_value(t, view(root).used, budget.Usage{})
	testing.expect(t, view(root).peak.bytes <= 16 && view(root).peak.jobs <= 4)
	for &state in states do budget.release_scope(&state.scope)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

Rebinding :: struct {
	first, second: budget.Scope,
	lease:         budget.Lease,
	done:          ^int,
}

rebind_between_siblings :: proc(state: ^Rebinding) {
	assert(budget.set_job_phase(&state.lease, .Running) == .None)
	for _ in 0 ..< 1000 {
		destination := state.first
		if budget.same_scope(budget.scope_of(state.lease), state.first) do destination = state.second
		assert(budget.rebind(&state.lease, destination) == .None)
		thread.yield()
	}
	assert(budget.set_job_phase(&state.lease, .Held) == .None)
	budget.release(&state.lease)
	intrinsics.atomic_add(state.done, 1)
}

@(test)
opposite_sibling_rebinds_keep_common_ancestor_charges_exact :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	root, e := budget.create_root({8, 2, 2})
	assert(e == .None)
	first, e1 := budget.create_child(root, {8, 2, 2})
	assert(e1 == .None)
	second, e2 := budget.create_child(root, {8, 2, 2})
	assert(e2 == .None)
	states: [2]Rebinding
	workers: [2]^thread.Thread
	done: int
	for &state, i in states {
		state.first, state.second, state.done = first, second, &done
		initial := first if i == 0 else second
		lease, accepted := budget.reserve(initial, {4, 1, 1}, .Queued)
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
	testing.expect_value(t, view(root).used, budget.Usage{})
	testing.expect_value(t, view(root).peak.bytes, u64(8))
	budget.release_scope(&first)
	budget.release_scope(&second)
	budget.release_scope(&root)
}

@(test)
managed_reports_whether_a_scope_refers_to_a_node :: proc(t: ^testing.T) {
	testing.expect(t, !budget.managed(budget.Scope{}))
	root, e := budget.create_root({bytes = 64})
	assert(e == .None)
	testing.expect(t, budget.managed(root))
	budget.release_scope(&root)
	testing.expect(t, !budget.managed(root))
}
