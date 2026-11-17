package offload_test

import pool "../../offload"
import rt "base:runtime"
import "core:mem"
import charged "core:mem/budget"
import "core:sync"
import budget "core:sync/budget"
import "core:testing"
import "core:time"

Resource_Fixture :: struct {
	track:                                       mem.Tracking_Allocator,
	allocator:                                   mem.Allocator,
	metadata:                                    Resource_Metadata,
	global, observer, connection, first, second: budget.Scope,
	lanes:                                       [2]pool.Pool,
	counts:                                      [2]Counts,
	entered, proceed:                            sync.Sema,
}

resource_fixture_init :: proc(f: ^Resource_Fixture, jobs: u64 = 1) {
	mem.tracking_allocator_init(&f.track, rt.heap_allocator(), rt.heap_allocator())
	f.allocator = mem.tracking_allocator(&f.track)
	f.metadata.backing = f.allocator
	scope, error := budget.create_root(
		{bytes = 128 * 1024, jobs = jobs},
		{resource_metadata_allocate, &f.metadata},
	)
	assert(error == .None); f.global = scope
	f.observer, error = budget.retain_scope(scope); assert(error == .None)
	f.connection, error = budget.create_child(scope, {bytes = 128 * 1024, jobs = 2})
	assert(error == .None)
	f.first, error = budget.create_child(f.connection, {bytes = 64 * 1024, jobs = 1})
	assert(error == .None)
	f.second, error = budget.create_child(f.connection, {bytes = 64 * 1024, jobs = 1})
	assert(error == .None)
	for &lane in f.lanes {
		assert(
			pool.init_scoped(&lane, {workers = 1, capacity = 2, allocator = f.allocator}, scope) ==
			.None,
		)
	}
	f.metadata.target = &f.lanes[0]
}

resource_usage :: proc(scope: budget.Scope) -> budget.Usage {
	snapshot, error := budget.snapshot(scope); assert(error == .None)
	return snapshot.used
}

release_original_scopes :: proc(f: ^Resource_Fixture) {
	budget.release_scope(&f.first); budget.release_scope(&f.second)
	budget.release_scope(&f.connection); budget.release_scope(&f.global)
}

resource_fixture_finish :: proc(t: ^testing.T, f: ^Resource_Fixture) {
	f.metadata.target = nil
	for &lane in f.lanes {
		pool.shutdown(&lane); assert(pool.join(&lane) == .None)
		assert(pool.destroy(&lane) == .None)
	}
	release_original_scopes(f)
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{})
	budget.release_scope(&f.observer)
	testing.expect_value(t, f.track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(f.track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&f.track)
}

@(test)
shared_job_budget_survives_owner_cancel_and_bounds_other_lanes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	f: Resource_Fixture; resource_fixture_init(&f)
	work := new_work(f.allocator, &f.counts[0]); work.run = resource_blocked_run
	data := cast(^Payload)work.data; data.entered, data.proceed = &f.entered, &f.proceed
	bytes := u64(size_of(Payload))
	handle, error := pool.submit_scoped(&f.lanes[0], &work, nil, {}, f.first, bytes)
	assert(error == .None)
	assert(sync.sema_wait_with_timeout(&f.entered, time.Second))
	testing.expect_value(
		t,
		resource_usage(f.observer),
		budget.Usage{bytes = bytes, jobs = 1, running = 1},
	)
	next := new_work(f.allocator, &f.counts[1])
	notice := pool.Notification{&f.counts[1], wake_count, drop_notice}
	_, error = pool.submit_scoped(&f.lanes[1], &next, &notice, {}, f.second, bytes)
	testing.expect_value(t, error, .Resource_Limit)
	testing.expect(t, next.data != nil && notice.data != nil)
	testing.expect_value(t, pool.stats(&f.lanes[1]).retained, 0)
	assert(pool.release(&handle) == .None)
	release_original_scopes(&f)
	testing.expect_value(
		t,
		resource_usage(f.observer),
		budget.Usage{bytes = bytes, jobs = 1, running = 1},
	)
	testing.expect_value(t, f.counts[0].drops, 0)
	sync.post(&f.proceed)
	pool.shutdown(&f.lanes[0]); assert(pool.join(&f.lanes[0]) == .None)
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{})
	callbacks := sync.atomic_load(&f.metadata.free_calls)
	testing.expect(t, callbacks > 0)
	handle, error = pool.submit_scoped(&f.lanes[1], &next, &notice, {}, {}, bytes)
	assert(error == .None)
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	testing.expect_value(
		t,
		resource_usage(f.observer),
		budget.Usage{bytes = bytes, jobs = 1, held = 1},
	)
	assert(pool.release(&handle) == .None)
	resource_fixture_finish(t, &f)
}

@(test)
resource_rejection_preserves_source_and_cannot_escape_pool_hierarchy :: proc(t: ^testing.T) {
	legacy_init: proc(_: ^pool.Pool, _: pool.Config) -> pool.Error = pool.init
	legacy_submit: proc(
			_: ^pool.Pool,
			_: ^pool.Work,
			_: ^pool.Notification,
			_: time.Tick,
		) -> (
			pool.Handle,
			pool.Error,
		) =
		pool.submit
	testing.expect(t, legacy_init != nil && legacy_submit != nil)
	f: Resource_Fixture; resource_fixture_init(&f)
	other_root, error := budget.create_root({bytes = 4096, jobs = 1}, f.allocator)
	assert(error == .None)
	work := new_work(f.allocator, &f.counts[0])
	notice := pool.Notification{&f.counts[0], wake_count, drop_notice}
	_, rejected := pool.submit_scoped(&f.lanes[0], &work, &notice, {}, other_root)
	testing.expect_value(t, rejected, .Invalid_Resources)
	testing.expect(t, work.data != nil && notice.data != nil)
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{})
	testing.expect_value(t, resource_usage(other_root), budget.Usage{})
	assert(budget.close(f.first) == .None)
	_, rejected = pool.submit_scoped(&f.lanes[0], &work, &notice, {}, f.first)
	testing.expect_value(t, rejected, .Resources_Closed)
	testing.expect(t, work.data != nil && notice.data != nil)
	_, rejected = pool.submit_scoped(&f.lanes[0], &work, &notice, {}, f.second, 64 * 1024 + 1)
	testing.expect_value(t, rejected, .Resource_Limit)
	testing.expect(t, work.data != nil && notice.data != nil)
	work.drop(work.data); notice.drop(notice.data)
	budget.release_scope(&other_root)
	resource_fixture_finish(t, &f)
}

Resource_Metadata :: struct {
	backing:    mem.Allocator,
	target:     ^pool.Pool,
	free_calls: int,
}
resource_metadata_allocate :: proc(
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
	state := cast(^Resource_Metadata)p
	if mode == .Free && state.target != nil {
		_ = pool.stats(state.target) // Final scope frees must be outside the pool mutex.
		sync.atomic_add(&state.free_calls, 1)
	}
	return state.backing.procedure(
		state.backing.data,
		mode,
		size,
		alignment,
		old_memory,
		old_size,
		location,
	)
}
resource_blocked_run :: proc(p: rawptr, ctx: pool.Work_Context) -> bool {
	snapshot, error := budget.snapshot(pool.resources(ctx)); assert(error == .None)
	assert(snapshot.used.jobs == 1 && snapshot.used.running == 1)
	return blocked_run(p, ctx)
}

@(test)
queued_and_running_charges_persist_through_closed_scope_shutdown :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	f: Resource_Fixture; resource_fixture_init(&f, 2)
	bytes := u64(size_of(Payload))
	work := new_work(f.allocator, &f.counts[0]); work.run = resource_blocked_run
	data := cast(^Payload)work.data; data.entered, data.proceed = &f.entered, &f.proceed
	first, error := pool.submit_scoped(&f.lanes[0], &work, nil, {}, f.first, bytes)
	assert(error == .None)
	assert(sync.sema_wait_with_timeout(&f.entered, time.Second))
	next := new_work(f.allocator, &f.counts[1])
	second, queued := pool.submit_scoped(&f.lanes[0], &next, nil, {}, f.second, bytes)
	assert(queued == .None)
	testing.expect_value(
		t,
		resource_usage(f.observer),
		budget.Usage{bytes = 2 * bytes, jobs = 2, queued = 1, running = 1},
	)
	assert(budget.close(f.observer) == .None)
	pool.shutdown(&f.lanes[0])
	assert(pool.release(&first) == .None); assert(pool.release(&second) == .None)
	release_original_scopes(&f)
	testing.expect_value(
		t,
		resource_usage(f.observer),
		budget.Usage{bytes = 2 * bytes, jobs = 2, queued = 1, running = 1},
	)
	sync.post(&f.proceed)
	assert(pool.join(&f.lanes[0]) == .None)
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{})
	testing.expect_value(t, f.counts[1].runs, 0)
	testing.expect_value(t, f.counts[0].drops, 1)
	testing.expect_value(t, f.counts[1].drops, 1)
	resource_fixture_finish(t, &f)
}

@(test)
resource_owner_is_not_leaked_on_partial_pool_initialization :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	backing := mem.tracking_allocator(&track)
	scope, error := budget.create_root({bytes = 1024, jobs = 1}, backing)
	assert(error == .None)
	initial := track.current_memory_allocated
	for fail_at in 1 ..= 6 {
		state := Fail_Allocator{backing, 0, fail_at}
		p: pool.Pool
		error := pool.init_scoped(
			&p,
			{workers = 2, capacity = 3, allocator = {fail_allocation, &state}},
			scope,
		)
		expected: pool.Error = .Allocation_Failed if fail_at <= 4 else .Thread_Failed
		testing.expect_value(t, error, expected)
		testing.expect_value(t, track.current_memory_allocated, initial)
	}
	budget.release_scope(&scope)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

resource_temporary_run :: proc(p: rawptr, ctx: pool.Work_Context) -> bool {
	bytes, error := make([]u8, 256, context.temp_allocator)
	assert(error == nil && raw_data(bytes) != nil)
	bytes[0], bytes[255] = 42, 43
	success := resource_blocked_run(p, ctx)
	assert(bytes[0] == 42 && bytes[255] == 43)
	return success
}

@(test)
job_temporary_arena_is_charged_until_actual_call_return :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	f: Resource_Fixture; resource_fixture_init(&f)
	work := new_work(f.allocator, &f.counts[0]); work.run = resource_temporary_run
	data := cast(^Payload)work.data; data.entered, data.proceed = &f.entered, &f.proceed
	bytes := u64(size_of(Payload))
	handle, error := pool.submit_scoped(&f.lanes[0], &work, nil, {}, f.first, bytes)
	assert(error == .None)
	assert(sync.sema_wait_with_timeout(&f.entered, time.Second))
	usage := resource_usage(f.observer)
	testing.expect(t, usage.bytes > bytes)
	testing.expect_value(t, usage.running, u64(1))
	assert(pool.release(&handle) == .None)
	testing.expect_value(t, resource_usage(f.observer), usage)
	assert(budget.close(f.first) == .None)
	sync.post(&f.proceed)
	pool.shutdown(&f.lanes[0]); assert(pool.join(&f.lanes[0]) == .None)
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{})
	resource_fixture_finish(t, &f)
}

Scoped_Result :: struct {
	owner_allocator, allocator: mem.Allocator,
	bytes:                      []u8,
}
scoped_result_run :: proc(p: rawptr, _: pool.Work_Context) -> bool {
	result := cast(^Scoped_Result)p
	bytes, error := make([]u8, 1024, context.allocator)
	if error != nil do return false
	bytes[0], bytes[1023] = 42, 43
	result.allocator, result.bytes = context.allocator, bytes
	return true
}
scoped_result_drop :: proc(p: rawptr) {
	result := cast(^Scoped_Result)p
	delete(result.bytes, result.allocator)
	free(result, result.owner_allocator)
}

@(test)
implicit_scoped_result_allocator_survives_call_and_scope_owner_retirement :: proc(t: ^testing.T) {
	f: Resource_Fixture; resource_fixture_init(&f)
	result := new(Scoped_Result, f.allocator); result.owner_allocator = f.allocator
	work := pool.Work{result, scoped_result_run, scoped_result_drop}
	bytes := u64(size_of(Scoped_Result))
	handle, error := pool.submit_scoped(&f.lanes[0], &work, nil, {}, f.first, bytes)
	assert(error == .None)
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	release_original_scopes(&f)
	info, valid := charged.allocation_info(result.allocator, raw_data(result.bytes))
	testing.expect(t, valid && info.backing_bytes > u64(len(result.bytes)))
	testing.expect(t, result.bytes[0] == 42 && result.bytes[1023] == 43)
	testing.expect_value(
		t,
		resource_usage(f.observer),
		budget.Usage{bytes = bytes + info.backing_bytes, jobs = 1, held = 1},
	)
	assert(pool.release(&handle) == .None)
	resource_fixture_finish(t, &f)
}
