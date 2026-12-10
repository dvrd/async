package async_e2e

import "base:intrinsics"
import rt "base:runtime"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import "shared:async/budget"

Counts :: struct {
	runs, drops, wakes, notice_drops, cancelled: int,
	// Blocked works whose proceed did not come within OFFLOAD_HANG_GUARD:
	// they returned anyway, and the test reports them.
	stuck:                                       int,
}

// How long a blocked work, or the test thread, waits for the other side
// before it gives up and reports it: only a hang guard. Under 16 parallel
// copies of this file beside the e2e suite and CPU hogs (load ~250) a blocked
// work waited up to 3.7 s for its proceed while the test thread ran 128
// round trips on another lane, which a 3 s assert on the worker turned into
// a crash of the whole suite. Every test that waits sets OFFLOAD_FAIL_TIMEOUT,
// above it, so a timed-out test never leaves a worker waiting on its stack.
OFFLOAD_HANG_GUARD :: 30 * time.Second
OFFLOAD_FAIL_TIMEOUT :: 4 * OFFLOAD_HANG_GUARD
Payload :: struct {
	entered, proceed: ^sync.Sema,
	allocator:        mem.Allocator,
	counts:           ^Counts,
	result:           int,
}

blocked_run :: proc(p: rawptr, ctx: async.Offload_Work_Context) -> bool {
	data := cast(^Payload)p
	intrinsics.atomic_add(&data.counts.runs, 1)
	sync.post(data.entered)
	if !sync.sema_wait_with_timeout(data.proceed, OFFLOAD_HANG_GUARD) {
		intrinsics.atomic_add(&data.counts.stuck, 1)
	}
	if async.offload_cancelled(ctx) {
		intrinsics.atomic_add(&data.counts.cancelled, 1)
	}
	data.result = 42

	return true
}

drop_payload :: proc(p: rawptr) {
	data := cast(^Payload)p
	intrinsics.atomic_add(&data.counts.drops, 1)
	free(data, data.allocator)
}

wake_count :: proc(p: rawptr) {
	intrinsics.atomic_add(&(cast(^Counts)p).wakes, 1)
}
drop_notice :: proc(p: rawptr) {
	intrinsics.atomic_add(&(cast(^Counts)p).notice_drops, 1)
}

@(test)
shutdown_notifies_while_work_is_still_blocked_and_released_owner_is_safe :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, OFFLOAD_FAIL_TIMEOUT)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	counts: Counts
	entered, proceed: sync.Sema
	data := new(Payload, allocator)
	data.allocator, data.counts = allocator, &counts
	data.entered, data.proceed = &entered, &proceed
	work := async.Offload_Work{data, blocked_run, drop_payload}
	notice := async.Offload_Notification{&counts, wake_count, drop_notice}
	p: async.Offload_Pool
	assert(async.offload_init(&p, {workers = 1, capacity = 2, allocator = allocator}) == nil)
	handle, error := async.offload_submit(&p, &work, &notice)
	assert(error == nil)
	testing.expect_value(t, work.data, nil)
	testing.expect_value(t, notice.data, nil)
	testing.expect(t, sync.sema_wait_with_timeout(&entered, OFFLOAD_HANG_GUARD), "entered was posted")
	async.offload_shutdown(&p)
	testing.expect_value(t, intrinsics.atomic_load(&counts.wakes), 1)
	view, result := async.offload_poll(handle)
	assert(result == nil)
	testing.expect_value(t, view.outcome, .Cancelled)
	testing.expect_value(t, view.data, nil)
	assert(async.offload_release(&handle) == nil)
	testing.expect_value(t, intrinsics.atomic_load(&counts.drops), 0)
	testing.expect_value(t, async.offload_stats(&p).retained, 1)
	sync.post(&proceed)
	assert(async.offload_join(&p) == nil)
	testing.expect_value(t, counts.cancelled, 1)
	testing.expect_value(t, counts.drops, 1)
	testing.expect_value(t, counts.wakes, 1)
	testing.expect_value(t, counts.notice_drops, 1)
	testing.expect_value(t, async.offload_stats(&p).retained, 0)
	assert(async.offload_destroy(&p) == nil)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	testing.expectf(t, intrinsics.atomic_load(&counts.stuck) == 0, "a blocked work waited out the hang guard: %d", intrinsics.atomic_load(&counts.stuck))
}

// The work's outcome once it is not .Pending, or .Pending past
// OFFLOAD_HANG_GUARD, which the caller's expectation then reports.
wait_result :: proc(handle: async.Offload_Handle) -> async.Offload_View {
	start := time.tick_now()

	for {
		view, error := async.offload_poll(handle)
		assert(error == nil)
		if view.outcome != .Pending || time.tick_since(start) >= OFFLOAD_HANG_GUARD {
			return view
		}
		thread.yield()
	}
}

immediate_run :: proc(p: rawptr, _: async.Offload_Work_Context) -> bool {
	data := cast(^Payload)p
	intrinsics.atomic_add(&data.counts.runs, 1)
	assert(context.user_ptr == nil)
	_ = make([]u8, 64, context.temp_allocator) // Must be reclaimed per call.
	data.result = 42

	return true
}

new_work :: proc(allocator: mem.Allocator, counts: ^Counts) -> async.Offload_Work {
	data := new(Payload, allocator)
	data.allocator, data.counts = allocator, counts

	return {data, immediate_run, drop_payload}
}

@(test)
retained_results_bound_admission_and_stale_handles_cannot_alias_reuse :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	counts: Counts
	p: async.Offload_Pool
	assert(async.offload_init(&p, {workers = 1, capacity = 1, allocator = allocator}) == nil)
	work := new_work(allocator, &counts)
	handle, error := async.offload_submit(&p, &work)
	assert(error == nil)
	view := wait_result(handle)
	testing.expect_value(t, view.outcome, .Succeeded)
	testing.expect_value(t, (cast(^Payload)view.data).result, 42)
	testing.expect_value(t, async.offload_stats(&p).held, 1)
	next := new_work(allocator, &counts)
	_, error = async.offload_submit(&p, &next)
	testing.expect_value(t, error, async.Error(.Capacity))
	testing.expect(t, next.data != nil)
	alias := handle
	assert(async.offload_release(&handle) == nil)
	second, second_error := async.offload_submit(&p, &next)
	assert(second_error == nil)
	_, stale := async.offload_poll(alias)
	testing.expect_value(t, stale, async.Error(.Not_Initialized))
	testing.expect_value(t, async.offload_release(&alias), async.Error(.Not_Initialized))
	testing.expect_value(t, wait_result(second).outcome, .Succeeded)
	old_epoch := second
	async.offload_shutdown(&p)
	assert(async.offload_join(&p) == nil)
	testing.expect_value(t, async.offload_destroy(&p), async.Error(.Wrong_Phase))
	assert(async.offload_release(&second) == nil)
	assert(async.offload_destroy(&p) == nil)
	assert(async.offload_init(&p, {workers = 1, capacity = 1, allocator = allocator}) == nil)
	third_work := new_work(allocator, &counts)
	third, e := async.offload_submit(&p, &third_work)
	assert(e == nil)
	_, stale = async.offload_poll(old_epoch)
	testing.expect_value(t, stale, async.Error(.Not_Initialized))
	testing.expect_value(t, wait_result(third).outcome, .Succeeded)
	assert(async.offload_release(&third) == nil)
	async.offload_shutdown(&p)
	assert(async.offload_join(&p) == nil)
	assert(async.offload_destroy(&p) == nil)
	testing.expect_value(t, counts.runs, 3)
	testing.expect_value(t, counts.drops, 3)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
queued_cancel_and_expiry_skip_functions_and_keep_signal_delivery_exact :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	counts: [3]Counts
	p: async.Offload_Pool
	entered, proceed: sync.Sema
	assert(async.offload_init(&p, {workers = 1, capacity = 3, allocator = allocator}) == nil)
	first_work := new_work(allocator, &counts[0])
	first_work.run = blocked_run
	data := cast(^Payload)first_work.data
	data.entered, data.proceed = &entered, &proceed
	first, e := async.offload_submit(&p, &first_work)
	assert(e == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&entered, OFFLOAD_HANG_GUARD), "entered was posted")
	second_work := new_work(allocator, &counts[1])
	notice := async.Offload_Notification{&counts[1], wake_count, drop_notice}
	expires := time.tick_add(time.tick_now(), 30 * time.Millisecond)
	second, e2 := async.offload_submit(&p, &second_work, &notice, expires)
	assert(e2 == nil)
	// The clock passing the deadline, which the pool judges.
	for time.tick_diff(expires, time.tick_now()) <= 0 {
		time.sleep(time.Millisecond)
	}
	view, e3 := async.offload_poll(second)
	assert(e3 == nil)
	testing.expect_value(t, view.outcome, .Expired)
	testing.expect_value(t, view.data, nil)
	assert(async.offload_cancel(second) == nil)
	assert(async.offload_release(&second) == nil)
	third_work := new_work(allocator, &counts[2])
	notice = {&counts[2], wake_count, drop_notice}
	third, e4 := async.offload_submit(&p, &third_work, &notice)
	assert(e4 == nil)
	assert(async.offload_cancel(third) == nil)
	testing.expect_value(t, wait_result(third).outcome, .Cancelled)
	assert(async.offload_release(&third) == nil)
	testing.expect_value(t, counts[1].wakes, 1)
	testing.expect_value(t, counts[2].wakes, 1)
	sync.post(&proceed)
	testing.expect_value(t, wait_result(first).outcome, .Succeeded)
	assert(async.offload_release(&first) == nil)
	async.offload_shutdown(&p)
	assert(async.offload_join(&p) == nil)
	assert(async.offload_destroy(&p) == nil)

	for &count in counts[1:] {
		testing.expect_value(t, count.runs, 0)
		testing.expect_value(t, count.drops, 1)
		testing.expect_value(t, count.wakes, 1)
		testing.expect_value(t, count.notice_drops, 1)
	}

	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expectf(t, intrinsics.atomic_load(&counts[0].stuck) == 0, "a blocked work waited out the hang guard: %d", intrinsics.atomic_load(&counts[0].stuck))
}

Release_Notice :: struct {
	handle:    async.Offload_Handle,
	allocator: mem.Allocator,
	counts:    ^Counts,
	marker:    int,
}
release_from_notice :: proc(p: rawptr) {
	notice := cast(^Release_Notice)p
	assert(async.offload_release(&notice.handle) == nil)
	notice.marker = 42 // Real heap storage must survive until this callback returns.
	intrinsics.atomic_add(&notice.counts.wakes, 1)
}
free_release_notice :: proc(p: rawptr) {
	notice := cast(^Release_Notice)p
	assert(notice.marker == 42)
	intrinsics.atomic_add(&notice.counts.notice_drops, 1)
	free(notice, notice.allocator)
}

@(test)
notification_can_release_last_owner_without_freeing_its_active_callback :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	counts: Counts
	p: async.Offload_Pool
	entered, proceed: sync.Sema
	assert(async.offload_init(&p, {workers = 1, capacity = 1, allocator = allocator}) == nil)
	work := new_work(allocator, &counts)
	work.run = blocked_run
	data := cast(^Payload)work.data
	data.entered, data.proceed = &entered, &proceed
	signal := new(Release_Notice, allocator)
	signal.allocator, signal.counts = allocator, &counts
	notice := async.Offload_Notification{signal, release_from_notice, free_release_notice}
	handle, e := async.offload_submit(&p, &work, &notice)
	assert(e == nil)
	signal.handle = handle
	handle = {} // Transfer this one logical lease to the signal.
	testing.expect(t, sync.sema_wait_with_timeout(&entered, OFFLOAD_HANG_GUARD), "entered was posted")
	sync.post(&proceed)
	start := time.tick_now()

	for intrinsics.atomic_load(&counts.notice_drops) == 0 {
		if !testing.expect(t, time.tick_since(start) < OFFLOAD_HANG_GUARD, "the wait ended within the hang guard") {
			break
		}
		thread.yield()
	}

	async.offload_shutdown(&p)
	assert(async.offload_join(&p) == nil)
	assert(async.offload_destroy(&p) == nil)
	testing.expect_value(t, counts.runs, 1)
	testing.expect_value(t, counts.drops, 1)
	testing.expect_value(t, counts.wakes, 1)
	testing.expect_value(t, counts.notice_drops, 1)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expectf(t, intrinsics.atomic_load(&counts.stuck) == 0, "a blocked work waited out the hang guard: %d", intrinsics.atomic_load(&counts.stuck))
}

Worker_Probe :: struct {
	pool:               ^async.Offload_Pool,
	task:               async.Task,
	resume_ok, done_ok: bool,
}
forbidden_here :: proc(p: ^async.Offload_Pool) -> bool {
	local: async.Offload_Pool

	return(
		async.offload_init(&local, {workers = 1, capacity = 1}) == .Would_Deadlock &&
		async.offload_join(p) == .Would_Deadlock &&
		async.offload_destroy(p) == .Would_Deadlock \
	)
}
probe_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Worker_Probe)p
	s.resume_ok = async.worker_thread_active() && forbidden_here(s.pool)

	return .Done
}
probe_done :: proc(p: rawptr) {
	s := cast(^Worker_Probe)p
	s.done_ok = async.worker_thread_active() && forbidden_here(s.pool)
}

@(test)
blocking_pool_lifecycle_is_rejected_in_runtime_callbacks_including_on_done :: proc(t: ^testing.T) {
	testing.expect(t, !async.worker_thread_active())
	p: async.Offload_Pool
	assert(async.offload_init(&p, {workers = 1, capacity = 1}) == nil)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	s := Worker_Probe {
		pool = &p,
	}

	s.task = {
		data    = &s,
		resume  = probe_resume,
		on_done = probe_done,
	}

	assert(async.spawn(&r, &s.task) == nil)
	assert(async.start(&r) == nil)
	assert(async.wait_idle(&r) == nil)
	assert(async.destroy(&r) == nil)
	testing.expect(t, s.resume_ok && s.done_ok)
	work := async.Offload_Work {
		run = proc(_: rawptr, _: async.Offload_Work_Context) -> bool {
			local: async.Offload_Pool
			return async.offload_init(&local, {workers = 1, capacity = 1}) == .Would_Deadlock
		},
	}

	handle, error := async.offload_submit(&p, &work)
	assert(error == nil)
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	assert(async.offload_release(&handle) == nil)
	async.offload_shutdown(&p)
	assert(async.offload_join(&p) == nil)
	assert(async.offload_destroy(&p) == nil)
}

// Returns once the pool reports the wanted abandoned count and free capacity.
wait_abandoned :: proc(p: ^async.Offload_Pool, abandoned, retained: int) -> bool {
	start := time.tick_now()

	for time.tick_since(start) < OFFLOAD_HANG_GUARD {
		stats := async.offload_stats(p)
		if stats.abandoned == abandoned && stats.retained == retained {
			return true
		}
		thread.yield()
	}

	return false
}

// wait_drops waits for the drop callbacks: the count of abandoned jobs falls
// before a worker has necessarily finished dropping the job's data.
wait_drops :: proc(counts: ^Counts, drops: int) -> bool {
	start := time.tick_now()

	for time.tick_since(start) < OFFLOAD_HANG_GUARD {
		if intrinsics.atomic_load(&counts.drops) == drops {
			return true
		}
		thread.yield()
	}

	return false
}

@(test)
released_running_job_is_counted_abandoned_until_its_slot_returns :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, OFFLOAD_FAIL_TIMEOUT)
	counts: Counts
	entered, proceed: sync.Sema
	data := new(Payload)
	data.allocator, data.counts = context.allocator, &counts
	data.entered, data.proceed = &entered, &proceed
	work := async.Offload_Work{data, blocked_run, drop_payload}
	p: async.Offload_Pool
	assert(async.offload_init(&p, {workers = 1, capacity = 1}) == nil)
	handle, error := async.offload_submit(&p, &work)
	assert(error == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&entered, OFFLOAD_HANG_GUARD), "entered was posted")
	testing.expect_value(t, async.offload_stats(&p).abandoned, 0)

	// A cancelled job that still has an owner is not abandoned.
	assert(async.offload_cancel(handle) == nil)
	testing.expect_value(t, async.offload_stats(&p).abandoned, 0)
	assert(async.offload_release(&handle) == nil)
	stats := async.offload_stats(&p)
	testing.expect_value(t, stats.abandoned, 1)
	testing.expect_value(t, stats.running, 1)
	testing.expect_value(t, stats.retained, 1)
	testing.expect_value(t, intrinsics.atomic_load(&counts.drops), 0)

	// The only slot is still held by the abandoned job.
	blocked := async.Offload_Work {
		run = proc(_: rawptr, _: async.Offload_Work_Context) -> bool {return true},
	}

	_, error = async.offload_submit(&p, &blocked)
	testing.expect_value(t, error, async.Error(.Capacity))

	sync.post(&proceed)
	testing.expect(t, wait_abandoned(&p, 0, 0))
	stats = async.offload_stats(&p)
	testing.expect_value(t, stats.running, 0)
	testing.expect_value(t, intrinsics.atomic_load(&counts.cancelled), 1)
	testing.expect(t, wait_drops(&counts, 1), "the abandoned job was dropped")
	testing.expect_value(t, intrinsics.atomic_load(&counts.drops), 1)

	// The returned slot accepts work again.
	handle, error = async.offload_submit(&p, &blocked)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	assert(async.offload_release(&handle) == nil)
	testing.expect_value(t, async.offload_stats(&p).abandoned, 0)
	async.offload_shutdown(&p)
	assert(async.offload_join(&p) == nil)
	assert(async.offload_destroy(&p) == nil)
	testing.expectf(t, intrinsics.atomic_load(&counts.stuck) == 0, "a blocked work waited out the hang guard: %d", intrinsics.atomic_load(&counts.stuck))
}

@(test)
submit_is_rejected_while_abandoned_jobs_exceed_the_configured_limit :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, OFFLOAD_FAIL_TIMEOUT)
	p: async.Offload_Pool
	testing.expect_value(t, async.offload_init(&p, {workers = 1, capacity = 1, max_abandoned = -1}), async.Error(async.General_Error.Invalid_Config))

	// No more than workers jobs can be abandoned: such a limit never applies.
	testing.expect_value(t, async.offload_init(&p, {workers = 2, capacity = 4, max_abandoned = 2}), async.Error(async.General_Error.Invalid_Config))
	testing.expect_value(t, async.offload_init(&p, {workers = 1, capacity = 1, max_abandoned = 1}), async.Error(async.General_Error.Invalid_Config))
	assert(async.offload_init(&p, {workers = 2, capacity = 4, max_abandoned = 1}) == nil)
	counts: Counts
	entered, proceed: sync.Sema
	quick := async.Offload_Work {
		run = proc(_: rawptr, _: async.Offload_Work_Context) -> bool {return true},
	}

	for expected in 1 ..= 2 {
		data := new(Payload)
		data.allocator, data.counts = context.allocator, &counts
		data.entered, data.proceed = &entered, &proceed
		work := async.Offload_Work{data, blocked_run, drop_payload}
		handle, error := async.offload_submit(&p, &work)
		assert(error == nil)
		testing.expect(t, sync.sema_wait_with_timeout(&entered, OFFLOAD_HANG_GUARD), "entered was posted")
		assert(async.offload_release(&handle) == nil)
		testing.expect_value(t, async.offload_stats(&p).abandoned, expected)

		// One abandoned job is within the limit; the second exceeds it.
		work = quick
		handle, error = async.offload_submit(&p, &work)

		if expected == 1 {
			testing.expect_value(t, error, nil)

			// Released while it ran, this job would itself count as abandoned.
			testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
			assert(async.offload_release(&handle) == nil)
		} else {
			testing.expect_value(t, error, async.Error(.Capacity))
			testing.expect(t, work.run != nil)
		}
	}

	// One job returning brings the count back within the limit.
	sync.post(&proceed)
	testing.expect(t, wait_abandoned(&p, 1, 1))
	work := quick
	handle, error := async.offload_submit(&p, &work)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	assert(async.offload_release(&handle) == nil)
	sync.post(&proceed)
	testing.expect(t, wait_abandoned(&p, 0, 0))
	testing.expect(t, wait_drops(&counts, 2), "both abandoned jobs were dropped")
	testing.expect_value(t, intrinsics.atomic_load(&counts.drops), 2)
	async.offload_shutdown(&p)
	assert(async.offload_join(&p) == nil)
	assert(async.offload_destroy(&p) == nil)
	testing.expectf(t, intrinsics.atomic_load(&counts.stuck) == 0, "a blocked work waited out the hang guard: %d", intrinsics.atomic_load(&counts.stuck))
}

Fail_Allocator :: struct {
	backing:        mem.Allocator,
	calls, fail_at: int,
}

fail_allocation :: proc(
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
	state := cast(^Fail_Allocator)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.calls += 1
		if state.calls == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
allocation_and_partial_worker_startup_roll_back_and_allow_retry :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, OFFLOAD_FAIL_TIMEOUT)
	// Four fixed arrays followed by two thread allocations. Failing the last
	// allocation leaves one real worker waiting on the pool condition variable.
	for fail_at in 1 ..= 6 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		state := Fail_Allocator{mem.tracking_allocator(&track), 0, fail_at}
		allocator := mem.Allocator{fail_allocation, &state}
		p: async.Offload_Pool
		error := async.offload_init(&p, {workers = 2, capacity = 3, allocator = allocator})
		expected: async.Error = mem.Allocator_Error.Out_Of_Memory if fail_at <= 4 else async.General_Error.Thread_Creation_Failed
		testing.expect_value(t, error, expected)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
		state.fail_at = 0
		assert(async.offload_init(&p, {workers = 2, capacity = 3, allocator = allocator}) == nil)
		async.offload_shutdown(&p)
		assert(async.offload_join(&p) == nil)
		assert(async.offload_destroy(&p) == nil)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
rejections_preserve_both_owners_and_failed_results_are_never_exposed :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	counts: Counts
	p: async.Offload_Pool
	configs := []async.Offload_Config {
		{},
		{workers = 2, capacity = 1},
		{workers = async.OFFLOAD_MAX_WORKERS + 1, capacity = 100},
		{workers = 1, capacity = async.OFFLOAD_MAX_CAPACITY + 1},
	}

	for config in configs {
		testing.expect_value(t, async.offload_init(&p, config), async.Error(async.General_Error.Invalid_Config))
	}

	work := new_work(allocator, &counts)
	notice := async.Offload_Notification{&counts, wake_count, drop_notice}
	_, error := async.offload_submit(&p, &work, &notice)
	testing.expect_value(t, error, async.Error(.Not_Initialized))
	assert(async.offload_init(&p, {workers = 1, capacity = 1, allocator = allocator}) == nil)
	testing.expect_value(t, async.offload_init(&p, {workers = 1, capacity = 1}), async.Error(async.General_Error.Already_Initialized))
	testing.expect_value(t, async.offload_join(&p), async.Error(.Wrong_Phase))
	_, error = async.offload_submit(&p, &work, &notice, time.tick_add(time.tick_now(), -time.Second))
	testing.expect_value(t, error, async.Error(.Deadline_Exceeded))
	testing.expect(t, work.data != nil && notice.data == &counts)
	work.run = proc(_: rawptr, _: async.Offload_Work_Context) -> bool {
		return false
	}

	handle, accepted := async.offload_submit(&p, &work, &notice)
	assert(accepted == nil)
	view := wait_result(handle)
	testing.expect_value(t, view.outcome, .Failed)
	testing.expect_value(t, view.data, nil)
	assert(async.offload_release(&handle) == nil)
	async.offload_shutdown(&p)
	work = new_work(allocator, &counts)
	notice = {&counts, wake_count, drop_notice}
	_, error = async.offload_submit(&p, &work, &notice)
	testing.expect_value(t, error, async.Error(.Handle_Closed))
	testing.expect(t, work.data != nil && notice.data == &counts)
	work.drop(work.data)
	notice.drop(notice.data)
	assert(async.offload_join(&p) == nil)
	assert(async.offload_destroy(&p) == nil)
	testing.expect_value(t, counts.drops, 2)
	testing.expect_value(t, counts.notice_drops, 2)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
saturated_lane_does_not_consume_another_lanes_workers_or_slots :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, OFFLOAD_FAIL_TIMEOUT)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	busy, cheap: async.Offload_Pool
	counts: [5]Counts
	entered, proceed: sync.Sema
	assert(async.offload_init(&busy, {workers = 2, capacity = 4, allocator = allocator}) == nil)
	assert(async.offload_init(&cheap, {workers = 1, capacity = 1, allocator = allocator}) == nil)
	handles: [4]async.Offload_Handle

	for i in 0 ..< 4 {
		work := new_work(allocator, &counts[i])
		work.run = blocked_run
		data := cast(^Payload)work.data
		data.entered, data.proceed = &entered, &proceed
		handle, error := async.offload_submit(&busy, &work)
		assert(error == nil)
		handles[i] = handle
	}

	for _ in 0 ..< 2 {
		testing.expect(t, sync.sema_wait_with_timeout(&entered, OFFLOAD_HANG_GUARD), "entered was posted")
	}
	state := async.offload_stats(&busy)
	testing.expect_value(t, state.running, 2)
	testing.expect_value(t, state.queued, 2)
	work := new_work(allocator, &counts[4])
	notice := async.Offload_Notification{&counts[4], wake_count, drop_notice}
	_, full := async.offload_submit(&busy, &work, &notice)
	testing.expect_value(t, full, async.Error(.Capacity))
	testing.expect(t, work.data != nil && notice.data != nil)

	for _ in 0 ..< 128 {
		handle, error := async.offload_submit(&cheap, &work)
		assert(error == nil)
		testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
		assert(async.offload_release(&handle) == nil)
		work = new_work(allocator, &counts[4])
	}

	work.drop(work.data)
	notice.drop(notice.data)
	testing.expect_value(t, intrinsics.atomic_load(&counts[4].runs), 128)
	async.offload_shutdown(&busy)
	for &handle in handles {
		assert(async.offload_release(&handle) == nil)
	}
	for _ in 0 ..< 2 {
		sync.post(&proceed)
	}
	assert(async.offload_join(&busy) == nil)
	assert(async.offload_destroy(&busy) == nil)
	async.offload_shutdown(&cheap)
	assert(async.offload_join(&cheap) == nil)
	assert(async.offload_destroy(&cheap) == nil)
	for &count in counts[:4] {
		testing.expect_value(t, count.drops, 1)
	}
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	for &count in counts[:4] {
	testing.expectf(t, intrinsics.atomic_load(&count.stuck) == 0, "a blocked work waited out the hang guard: %d", intrinsics.atomic_load(&count.stuck))
	}
}

@(test)
last_generation_retires_slot_instead_of_reusing_a_stale_identity :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	counts: Counts
	lane: async.Offload_Pool
	assert(async.offload_init(&lane, {workers = 1, capacity = 1, allocator = allocator}) == nil)
	// Boundary injection into an idle slot avoids 2^64 submissions. This is
	// test-only inspection of pool storage, never a supported host operation.
	lane._slots[0].generation = max(u64) - 1
	work := new_work(allocator, &counts)
	handle, error := async.offload_submit(&lane, &work)
	assert(error == nil)
	testing.expect_value(t, handle._generation, max(u64))
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	alias := handle
	assert(async.offload_release(&handle) == nil)
	testing.expect_value(t, async.offload_stats(&lane).retired, 1)
	work = new_work(allocator, &counts)
	_, error = async.offload_submit(&lane, &work)
	testing.expect_value(t, error, async.Error(.Capacity))
	testing.expect(t, work.data != nil)
	_, error = async.offload_poll(alias)
	testing.expect_value(t, error, async.Error(.Not_Initialized))
	work.drop(work.data)
	async.offload_shutdown(&lane)
	assert(async.offload_join(&lane) == nil)
	assert(async.offload_destroy(&lane) == nil)
	testing.expect_value(t, counts.runs, 1)
	testing.expect_value(t, counts.drops, 2)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

Resource_Fixture :: struct {
	track:                                       mem.Tracking_Allocator,
	allocator:                                   mem.Allocator,
	metadata:                                    Resource_Metadata,
	global, observer, connection, first, second: budget.Scope,
	lanes:                                       [2]async.Offload_Pool,
	counts:                                      [2]Counts,
	entered, proceed:                            sync.Sema,
}

resource_fixture_init :: proc(f: ^Resource_Fixture, jobs: u64 = 1) {
	mem.tracking_allocator_init(&f.track, rt.heap_allocator(), rt.heap_allocator())
	f.allocator = mem.tracking_allocator(&f.track)
	f.metadata.backing = f.allocator
	scope, error := budget.create_root({bytes = 128 * 1024, jobs = jobs}, {resource_metadata_allocate, &f.metadata})
	assert(error == .None)
	f.global = scope
	f.observer, error = budget.retain_scope(scope)
	assert(error == .None)
	f.connection, error = budget.create_child(scope, {bytes = 128 * 1024, jobs = 2})
	assert(error == .None)
	f.first, error = budget.create_child(f.connection, {bytes = 64 * 1024, jobs = 1})
	assert(error == .None)
	f.second, error = budget.create_child(f.connection, {bytes = 64 * 1024, jobs = 1})
	assert(error == .None)

	for &lane in f.lanes {
		assert(async.offload_init_scoped(&lane, {workers = 1, capacity = 2, allocator = f.allocator}, scope) == nil)
	}

	f.metadata.target = &f.lanes[0]
}

resource_usage :: proc(scope: budget.Scope) -> budget.Usage {
	snapshot, error := budget.snapshot(scope)
	assert(error == .None)

	return snapshot.used
}

release_original_scopes :: proc(f: ^Resource_Fixture) {
	budget.release_scope(&f.first)
	budget.release_scope(&f.second)
	budget.release_scope(&f.connection)
	budget.release_scope(&f.global)
}

resource_fixture_finish :: proc(t: ^testing.T, f: ^Resource_Fixture) {
	f.metadata.target = nil
	for &count in f.counts {
		testing.expectf(t, intrinsics.atomic_load(&count.stuck) == 0, "a blocked work waited out the hang guard: %d", intrinsics.atomic_load(&count.stuck))
	}

	for &lane in f.lanes {
		async.offload_shutdown(&lane)
		assert(async.offload_join(&lane) == nil)
		assert(async.offload_destroy(&lane) == nil)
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
	testing.set_fail_timeout(t, OFFLOAD_FAIL_TIMEOUT)
	f: Resource_Fixture
	resource_fixture_init(&f)
	work := new_work(f.allocator, &f.counts[0])
	work.run = resource_blocked_run
	data := cast(^Payload)work.data
	data.entered, data.proceed = &f.entered, &f.proceed
	bytes := u64(size_of(Payload))
	handle, error := async.offload_submit_scoped(&f.lanes[0], &work, nil, {}, f.first, bytes)
	assert(error == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&f.entered, OFFLOAD_HANG_GUARD), "entered was posted")
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{bytes = bytes, jobs = 1, running = 1})
	next := new_work(f.allocator, &f.counts[1])
	notice := async.Offload_Notification{&f.counts[1], wake_count, drop_notice}
	_, error = async.offload_submit_scoped(&f.lanes[1], &next, &notice, {}, f.second, bytes)
	testing.expect_value(t, error, async.Error(.Capacity))
	testing.expect(t, next.data != nil && notice.data != nil)
	testing.expect_value(t, async.offload_stats(&f.lanes[1]).retained, 0)
	assert(async.offload_release(&handle) == nil)
	release_original_scopes(&f)
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{bytes = bytes, jobs = 1, running = 1})
	testing.expect_value(t, f.counts[0].drops, 0)
	sync.post(&f.proceed)
	async.offload_shutdown(&f.lanes[0])
	assert(async.offload_join(&f.lanes[0]) == nil)
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{})
	callbacks := sync.atomic_load(&f.metadata.free_calls)
	testing.expect(t, callbacks > 0)
	handle, error = async.offload_submit_scoped(&f.lanes[1], &next, &notice, {}, {}, bytes)
	assert(error == nil)
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{bytes = bytes, jobs = 1, held = 1})
	assert(async.offload_release(&handle) == nil)
	resource_fixture_finish(t, &f)
}

@(test)
resource_rejection_preserves_source_and_cannot_escape_pool_hierarchy :: proc(t: ^testing.T) {
	legacy_init: proc(_: ^async.Offload_Pool, _: async.Offload_Config) -> async.Error = async.offload_init
	legacy_submit: proc(
			_: ^async.Offload_Pool,
			_: ^async.Offload_Work,
			_: ^async.Offload_Notification,
			_: time.Tick,
		) -> (
			async.Offload_Handle,
			async.Error,
		) =
		async.offload_submit
	testing.expect(t, legacy_init != nil && legacy_submit != nil)
	f: Resource_Fixture
	resource_fixture_init(&f)
	other_root, error := budget.create_root({bytes = 4096, jobs = 1}, f.allocator)
	assert(error == .None)
	work := new_work(f.allocator, &f.counts[0])
	notice := async.Offload_Notification{&f.counts[0], wake_count, drop_notice}
	_, rejected := async.offload_submit_scoped(&f.lanes[0], &work, &notice, {}, other_root)
	testing.expect_value(t, rejected, async.Error(async.General_Error.Invalid_Config))
	testing.expect(t, work.data != nil && notice.data != nil)
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{})
	testing.expect_value(t, resource_usage(other_root), budget.Usage{})
	assert(budget.close(f.first) == .None)
	_, rejected = async.offload_submit_scoped(&f.lanes[0], &work, &notice, {}, f.first)
	testing.expect_value(t, rejected, async.Error(.Capacity))
	testing.expect(t, work.data != nil && notice.data != nil)
	_, rejected = async.offload_submit_scoped(&f.lanes[0], &work, &notice, {}, f.second, 64 * 1024 + 1)
	testing.expect_value(t, rejected, async.Error(.Capacity))
	testing.expect(t, work.data != nil && notice.data != nil)
	work.drop(work.data)
	notice.drop(notice.data)
	budget.release_scope(&other_root)
	resource_fixture_finish(t, &f)
}

Resource_Metadata :: struct {
	backing:    mem.Allocator,
	target:     ^async.Offload_Pool,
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
		_ = async.offload_stats(state.target) // Final scope frees must be outside the pool mutex.
		sync.atomic_add(&state.free_calls, 1)
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}
resource_blocked_run :: proc(p: rawptr, ctx: async.Offload_Work_Context) -> bool {
	snapshot, error := budget.snapshot(async.offload_resources(ctx))
	assert(error == .None)
	assert(snapshot.used.jobs == 1 && snapshot.used.running == 1)

	return blocked_run(p, ctx)
}

@(test)
queued_and_running_charges_persist_through_closed_scope_shutdown :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, OFFLOAD_FAIL_TIMEOUT)
	f: Resource_Fixture
	resource_fixture_init(&f, 2)
	bytes := u64(size_of(Payload))
	work := new_work(f.allocator, &f.counts[0])
	work.run = resource_blocked_run
	data := cast(^Payload)work.data
	data.entered, data.proceed = &f.entered, &f.proceed
	first, error := async.offload_submit_scoped(&f.lanes[0], &work, nil, {}, f.first, bytes)
	assert(error == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&f.entered, OFFLOAD_HANG_GUARD), "entered was posted")
	next := new_work(f.allocator, &f.counts[1])
	second, queued := async.offload_submit_scoped(&f.lanes[0], &next, nil, {}, f.second, bytes)
	assert(queued == nil)
	testing.expect_value(
		t,
		resource_usage(f.observer),
		budget.Usage{bytes = 2 * bytes, jobs = 2, queued = 1, running = 1},
	)
	assert(budget.close(f.observer) == .None)
	async.offload_shutdown(&f.lanes[0])
	assert(async.offload_release(&first) == nil)
	assert(async.offload_release(&second) == nil)
	release_original_scopes(&f)
	testing.expect_value(
		t,
		resource_usage(f.observer),
		budget.Usage{bytes = 2 * bytes, jobs = 2, queued = 1, running = 1},
	)
	sync.post(&f.proceed)
	assert(async.offload_join(&f.lanes[0]) == nil)
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{})
	testing.expect_value(t, f.counts[1].runs, 0)
	testing.expect_value(t, f.counts[0].drops, 1)
	testing.expect_value(t, f.counts[1].drops, 1)
	resource_fixture_finish(t, &f)
}

@(test)
resource_owner_is_not_leaked_on_partial_pool_initialization :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, OFFLOAD_FAIL_TIMEOUT)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	backing := mem.tracking_allocator(&track)
	scope, error := budget.create_root({bytes = 1024, jobs = 1}, backing)
	assert(error == .None)
	initial := track.current_memory_allocated

	for fail_at in 1 ..= 6 {
		state := Fail_Allocator{backing, 0, fail_at}
		p: async.Offload_Pool
		error := async.offload_init_scoped(&p, {workers = 2, capacity = 3, allocator = {fail_allocation, &state}}, scope)
		expected: async.Error = mem.Allocator_Error.Out_Of_Memory if fail_at <= 4 else async.General_Error.Thread_Creation_Failed
		testing.expect_value(t, error, expected)
		testing.expect_value(t, track.current_memory_allocated, initial)
	}

	budget.release_scope(&scope)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

resource_temporary_run :: proc(p: rawptr, ctx: async.Offload_Work_Context) -> bool {
	bytes, error := make([]u8, 256, context.temp_allocator)
	assert(error == nil && raw_data(bytes) != nil)
	bytes[0], bytes[255] = 42, 43
	success := resource_blocked_run(p, ctx)
	assert(bytes[0] == 42 && bytes[255] == 43)

	return success
}

@(test)
job_temporary_arena_is_charged_until_actual_call_return :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, OFFLOAD_FAIL_TIMEOUT)
	f: Resource_Fixture
	resource_fixture_init(&f)
	work := new_work(f.allocator, &f.counts[0])
	work.run = resource_temporary_run
	data := cast(^Payload)work.data
	data.entered, data.proceed = &f.entered, &f.proceed
	bytes := u64(size_of(Payload))
	handle, error := async.offload_submit_scoped(&f.lanes[0], &work, nil, {}, f.first, bytes)
	assert(error == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&f.entered, OFFLOAD_HANG_GUARD), "entered was posted")
	usage := resource_usage(f.observer)
	testing.expect(t, usage.bytes > bytes)
	testing.expect_value(t, usage.running, u64(1))
	assert(async.offload_release(&handle) == nil)
	testing.expect_value(t, resource_usage(f.observer), usage)
	assert(budget.close(f.first) == .None)
	sync.post(&f.proceed)
	async.offload_shutdown(&f.lanes[0])
	assert(async.offload_join(&f.lanes[0]) == nil)
	testing.expect_value(t, resource_usage(f.observer), budget.Usage{})
	resource_fixture_finish(t, &f)
}

Scoped_Result :: struct {
	owner_allocator, allocator: mem.Allocator,
	bytes:                      []u8,
}
scoped_result_run :: proc(p: rawptr, _: async.Offload_Work_Context) -> bool {
	result := cast(^Scoped_Result)p
	bytes, error := make([]u8, 1024, context.allocator)
	if error != nil {
		return false
	}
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
	f: Resource_Fixture
	resource_fixture_init(&f)
	result := new(Scoped_Result, f.allocator)
	result.owner_allocator = f.allocator
	work := async.Offload_Work{result, scoped_result_run, scoped_result_drop}
	bytes := u64(size_of(Scoped_Result))
	handle, error := async.offload_submit_scoped(&f.lanes[0], &work, nil, {}, f.first, bytes)
	assert(error == nil)
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	release_original_scopes(&f)
	info, valid := budget.allocation_info(result.allocator, raw_data(result.bytes))
	testing.expect(t, valid && info.backing_bytes > u64(len(result.bytes)))
	testing.expect(t, result.bytes[0] == 42 && result.bytes[1023] == 43)
	// The result's Binding charges in blocks: its spare stays charged with it.
	binding, retained := budget.retain_allocator(result.allocator)
	assert(retained == nil)
	spare := budget.stats(binding).spare_bytes
	budget.binding_release(&binding)
	testing.expect_value(
		t,
		resource_usage(f.observer),
		budget.Usage{bytes = bytes + info.backing_bytes + spare, jobs = 1, held = 1},
	)
	assert(async.offload_release(&handle) == nil)
	resource_fixture_finish(t, &f)
}

// Each producer submits STRESS_SUBMITS works. Halfway it waits until the
// lane's shutdown returned, so its second half meets a stopped lane however
// the threads are scheduled: before that, its submissions race the shutdown.
STRESS_SUBMITS :: 1000

Stress :: struct {
	lane:               ^async.Offload_Pool,
	allocator:          mem.Allocator,
	counts:             Counts,
	accepted, rejected: int,
	// Set once offload_shutdown returned.
	shut:               bool,
}

stress_producer :: proc(state: ^Stress) {
	for index in 0 ..< STRESS_SUBMITS {
		if index == STRESS_SUBMITS / 2 {
			for !intrinsics.atomic_load(&state.shut) {
				thread.yield()
			}
		}
		work := new_work(state.allocator, &state.counts)
		notice := async.Offload_Notification{&state.counts, wake_count, drop_notice}

		for {
			handle, error := async.offload_submit(state.lane, &work, &notice)

			if error == .Capacity {
				thread.yield()
				continue
			}

			if error == .Handle_Closed {
				assert(work.data != nil && notice.data != nil)
				work.drop(work.data)
				notice.drop(notice.data)
				intrinsics.atomic_add(&state.rejected, 1)
				break
			}

			assert(error == nil && work.data == nil && notice.data == nil)
			intrinsics.atomic_add(&state.accepted, 1)
			if index % 2 == 0 {
				assert(async.offload_cancel(handle) == nil)
			}
			view, polled := async.offload_poll(handle)
			assert(polled == nil)

			if view.outcome == .Succeeded {
				assert(view.data != nil && (cast(^Payload)view.data).result == 42)
			} else {
				assert(view.data == nil)
			}

			assert(async.offload_release(&handle) == nil)
			break
		}
	}
}

@(test)
concurrent_admission_cancellation_and_shutdown_dispose_every_source_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	lane: async.Offload_Pool
	assert(async.offload_init(&lane, {workers = 3, capacity = 16, allocator = allocator}) == nil)
	state := Stress {
		lane      = &lane,
		allocator = allocator,
	}

	producers: [4]^thread.Thread

	for &producer in producers {
		producer = thread.create_and_start_with_poly_data(&state, stress_producer)
		assert(producer != nil)
	}

	// The set fail timeout is the hang guard: the producers park halfway
	// until the shutdown, so 64 accepted works always come.
	for intrinsics.atomic_load(&state.accepted) < 64 {
		thread.yield()
	}

	async.offload_shutdown(&lane)
	intrinsics.atomic_store(&state.shut, true)

	for producer in producers {
		thread.join(producer)
		thread.destroy(producer)
	}

	assert(async.offload_join(&lane) == nil)
	stats := async.offload_stats(&lane)
	testing.expect_value(t, state.accepted + state.rejected, len(producers) * STRESS_SUBMITS)
	testing.expect(t, state.accepted >= 64 && state.rejected > 0)
	testing.expect_value(t, stats.accepted, u64(state.accepted))
	testing.expect_value(t, stats.disposed, stats.accepted)
	testing.expect_value(t, stats.retained, 0)
	testing.expect_value(t, state.counts.drops, len(producers) * STRESS_SUBMITS)
	testing.expect_value(t, state.counts.notice_drops, len(producers) * STRESS_SUBMITS)
	testing.expect_value(t, stats.notifications, u64(state.counts.wakes))
	testing.expect(t, state.counts.runs <= state.accepted)
	assert(async.offload_destroy(&lane) == nil)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

Walk_Race :: struct {
	started, release_blocker, entered, proceed, dropped: sync.Sema,
	// Waits on a worker or the walker that gave up (OFFLOAD_HANG_GUARD).
	stuck:                                               int,
}
walk_race_blocker_run :: proc(p: rawptr, _: async.Offload_Work_Context) -> bool {
	state := cast(^Walk_Race)p
	sync.post(&state.started)
	if !sync.sema_wait_with_timeout(&state.release_blocker, OFFLOAD_HANG_GUARD) {
		intrinsics.atomic_add(&state.stuck, 1)
	}

	return true
}
walk_race_noop :: proc(_: rawptr) {}
walk_race_wake :: proc(p: rawptr) {
	state := cast(^Walk_Race)p
	sync.post(&state.entered)
	if !sync.sema_wait_with_timeout(&state.proceed, OFFLOAD_HANG_GUARD) {
		intrinsics.atomic_add(&state.stuck, 1)
	}
}
walk_race_drop :: proc(p: rawptr) {
	sync.post(&(cast(^Walk_Race)p).dropped)
}
walk_race_shutdown :: proc(p: ^async.Offload_Pool) {
	async.offload_shutdown(p)
}

// shutdown delivers notifications while it walks every slot. Once the last
// callback returns the owner can join and destroy on another thread, and the
// walk must not go on to index freed or zeroed slot storage.
@(test)
destroy_refuses_while_shutdown_walks :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, OFFLOAD_FAIL_TIMEOUT)
	state: Walk_Race
	p: async.Offload_Pool
	assert(async.offload_init(&p, {workers = 1, capacity = async.OFFLOAD_MAX_CAPACITY}) == nil)
	blocker_work := async.Offload_Work{&state, walk_race_blocker_run, walk_race_noop}
	blocker, error := async.offload_submit(&p, &blocker_work)
	assert(error == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&state.started, OFFLOAD_HANG_GUARD), "started was posted")

	// Queued behind the blocker, the target sits early in the walk; its
	// notification holds the walk until the owner has joined.
	target_work := async.Offload_Work{&state, walk_race_blocker_run, walk_race_noop}
	notice := async.Offload_Notification{&state, walk_race_wake, walk_race_drop}
	target, target_error := async.offload_submit(&p, &target_work, &notice)
	assert(target_error == nil)
	walker := thread.create_and_start_with_poly_data(&p, walk_race_shutdown)
	assert(walker != nil)
	testing.expect(t, sync.sema_wait_with_timeout(&state.entered, OFFLOAD_HANG_GUARD), "entered was posted")
	assert(async.offload_release(&target) == nil)
	sync.post(&state.release_blocker)
	assert(async.offload_release(&blocker) == nil)
	testing.expect_value(t, async.offload_join(&p), nil)
	sync.post(&state.proceed)
	testing.expect(t, sync.sema_wait_with_timeout(&state.dropped, OFFLOAD_HANG_GUARD), "dropped was posted")

	result := async.offload_destroy(&p)
	for result == .Wrong_Phase {
		thread.yield()
		result = async.offload_destroy(&p)
	}

	testing.expect_value(t, result, nil)
	thread.join(walker)
	thread.destroy(walker)
	testing.expectf(t, intrinsics.atomic_load(&state.stuck) == 0, "a blocked work waited out the hang guard: %d", intrinsics.atomic_load(&state.stuck))
}
