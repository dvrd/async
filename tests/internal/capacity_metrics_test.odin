package async

import "core:mem"
import "core:sync"
import "core:testing"
import "core:time"

@(test)
measured_reserve_reports_actual_copies_and_coherent_occupancy :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 4, io_capacity = 4}).kind == .None)
	tasks: [2]Task

	for &task in tasks {
		task.resume = proc(_: rawptr) -> Resume_Result {return .Done}
		assert(register(&r, &task).kind == .None)
	}

	assert(wake(&r, &tasks[0]) && wake(&r, &tasks[1]))
	before, error := runtime_snapshot(&r)
	testing.expect(
		t,
		error.kind == .None &&
		before.task_capacity == 4 &&
		before.io_capacity == 4 &&
		before.registered_tasks == 2 &&
		before.ready_tasks == 2 &&
		before.running_callbacks == 0 &&
		before.retiring_tasks == 0 &&
		before.io_reserved == 0 &&
		before.workers_configured == 2,
	)
	failure, metrics := reserve_measured(&r, {tasks = 8, io = 8})
	testing.expect(
		t,
		failure.kind == .None &&
		metrics.changed &&
		metrics.before == Capacity{4, 4} &&
		metrics.after == Capacity{8, 8},
	)
	testing.expect_value(t, metrics.copied_ready_bytes, u64(2 * size_of(^Task)))
	testing.expect_value(t, metrics.copied_io_bytes, u64(4 * size_of(Waiter)))
	testing.expect_value(t, metrics.copied_free_index_bytes, u64(4 * size_of(int)))
	testing.expect(t, metrics.initialized_io_slots == 4 && metrics.initialized_free_indices == 4)
	testing.expect(t, metrics.both_locked_ns >= metrics.allocation_ns + metrics.copy_commit_ns + metrics.free_ns)
	testing.expect(t, metrics.total_ns >= metrics.reactor_wait_ns + metrics.scheduler_wait_ns + metrics.both_locked_ns)
	after, _ := runtime_snapshot(&r)
	testing.expect(
		t,
		after.registered_tasks == 2 &&
		after.ready_tasks == 2 &&
		after.io_capacity == 8 &&
		after.bookkeeping_storage_bytes > before.bookkeeping_storage_bytes,
	)
	testing.expect(t, r.scheduler.ready[0] == &tasks[0] && r.scheduler.ready[1] == &tasks[1])
	no_growth_error, no_growth := reserve_measured(&r, {tasks = 8, io = 8})
	testing.expect(
		t,
		no_growth_error.kind == .None &&
		!no_growth.changed &&
		no_growth.copied_ready_bytes == 0 &&
		no_growth.copied_io_bytes == 0 &&
		no_growth.copied_free_index_bytes == 0 &&
		no_growth.initialized_io_slots == 0 &&
		no_growth.initialized_free_indices == 0,
	)
	assert(destroy(&r).kind == .None)
}

Metrics_Test_Allocator :: struct {
	backing:                       mem.Allocator,
	runtime:                       ^Runtime,
	armed:                         bool,
	calls, fail_at, locked_checks: int,
	locks_held:                    bool,
}
metrics_test_allocate :: proc(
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
	p := cast(^Metrics_Test_Allocator)data
	if p.armed && (mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Free && old_memory != nil) {
		reactor_free := sync.try_lock(&p.runtime.reactor.mu)

		if reactor_free {
			sync.unlock(&p.runtime.reactor.mu)
		}

		scheduler_free := sync.try_lock(&p.runtime.scheduler.mu)

		if scheduler_free {
			sync.unlock(&p.runtime.scheduler.mu)
		}

		p.locked_checks += 1
		p.locks_held = p.locks_held && !reactor_free && !scheduler_free

		if mode == .Alloc || mode == .Alloc_Non_Zeroed {
			p.calls += 1

			if p.calls == p.fail_at {
				return nil, .Out_Of_Memory
			}
		}

		time.sleep(time.Millisecond)
	}
	return p.backing.procedure(p.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
measured_growth_includes_locked_allocator_and_free_work_and_atomic_failure :: proc(t: ^testing.T) {
	for fail_at in 0 ..= 3 {
		r: Runtime
		p := Metrics_Test_Allocator {
			backing    = context.allocator,
			runtime    = &r,
			fail_at    = fail_at,
			locks_held = true,
		}

		assert(
			init(&r, {workers = 1, task_capacity = 4, io_capacity = 4, allocator = {metrics_test_allocate, &p}}).kind ==
			.None,
		)
		p.armed = true
		error, metrics := reserve_measured(&r, {tasks = 8, io = 8})
		p.armed = false
		testing.expect(t, p.locked_checks > 0 && p.locks_held)

		if fail_at == 0 {
			testing.expect(t, error.kind == .None && metrics.changed)
			testing.expect(
				t,
				metrics.allocation_ns >= 3 * i64(time.Millisecond) && metrics.free_ns >= 3 * i64(time.Millisecond),
			)
		} else {
			testing.expect(t, error.kind == .Allocation_Failed && !metrics.changed && metrics.before == metrics.after)
			testing.expect(
				t,
				capacity(&r) == Capacity{4, 4} && metrics.copied_io_bytes == 0 && metrics.copied_ready_bytes == 0,
			)
		}

		assert(destroy(&r).kind == .None)
	}
}

@(test)
reserve_measurement_invalid_and_uninitialized_inputs_do_not_publish_fake_growth :: proc(t: ^testing.T) {
	r: Runtime
	_, snapshot_error := runtime_snapshot(nil)
	testing.expect_value(t, snapshot_error.kind, .Invalid_Config)
	_, snapshot_error = runtime_snapshot(&r)
	testing.expect_value(t, snapshot_error.kind, .Not_Initialized)
	error, metrics := reserve_measured(&r, {tasks = 4, io = 4})
	testing.expect(t, error.kind == .Not_Initialized && !metrics.changed && metrics.before == metrics.after)
	error, metrics = reserve_measured(&r, {tasks = -1, io = 4})
	testing.expect(t, error.kind == .Invalid_Config && !metrics.changed && metrics.copied_io_bytes == 0)
}
