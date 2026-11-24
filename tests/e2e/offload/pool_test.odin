package offload_test

import pool "shared:async/offload"
import async "shared:async"
import "base:intrinsics"
import rt "base:runtime"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Counts :: struct {
	runs, drops, wakes, notice_drops, cancelled: int,
}
Payload :: struct {
	entered, proceed: ^sync.Sema,
	allocator:        mem.Allocator,
	counts:           ^Counts,
	result:           int,
}

blocked_run :: proc(p: rawptr, ctx: pool.Work_Context) -> bool {
	data := cast(^Payload)p
	intrinsics.atomic_add(&data.counts.runs, 1)
	sync.post(data.entered)
	assert(sync.sema_wait_with_timeout(data.proceed, 3 * time.Second))
	if pool.cancelled(ctx) {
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
	testing.set_fail_timeout(t, 5 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	counts: Counts
	entered, proceed: sync.Sema
	data := new(Payload, allocator)
	data.allocator, data.counts = allocator, &counts
	data.entered, data.proceed = &entered, &proceed
	work := pool.Work{data, blocked_run, drop_payload}
	notice := pool.Notification{&counts, wake_count, drop_notice}
	p: pool.Pool
	assert(pool.init(&p, {workers = 1, capacity = 2, allocator = allocator}) == .None)
	handle, error := pool.submit(&p, &work, &notice)
	assert(error == .None)
	testing.expect_value(t, work.data, nil)
	testing.expect_value(t, notice.data, nil)
	assert(sync.sema_wait_with_timeout(&entered, time.Second))
	pool.shutdown(&p)
	testing.expect_value(t, intrinsics.atomic_load(&counts.wakes), 1)
	view, result := pool.poll(handle)
	assert(result == .None)
	testing.expect_value(t, view.outcome, .Cancelled)
	testing.expect_value(t, view.data, nil)
	assert(pool.release(&handle) == .None)
	testing.expect_value(t, intrinsics.atomic_load(&counts.drops), 0)
	testing.expect_value(t, pool.stats(&p).retained, 1)
	sync.post(&proceed)
	assert(pool.join(&p) == .None)
	testing.expect_value(t, counts.cancelled, 1)
	testing.expect_value(t, counts.drops, 1)
	testing.expect_value(t, counts.wakes, 1)
	testing.expect_value(t, counts.notice_drops, 1)
	testing.expect_value(t, pool.stats(&p).retained, 0)
	assert(pool.destroy(&p) == .None)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

wait_result :: proc(handle: pool.Handle) -> pool.View {
	start := time.tick_now()

	for {
		view, error := pool.poll(handle)
		assert(error == .None)
		if view.outcome != .Pending {
			return view
		}
		assert(time.tick_since(start) < time.Second)
		thread.yield()
	}
}

immediate_run :: proc(p: rawptr, _: pool.Work_Context) -> bool {
	data := cast(^Payload)p
	intrinsics.atomic_add(&data.counts.runs, 1)
	assert(context.user_ptr == nil)
	_ = make([]u8, 64, context.temp_allocator) // Must be reclaimed per call.
	data.result = 42

	return true
}

new_work :: proc(allocator: mem.Allocator, counts: ^Counts) -> pool.Work {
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
	p: pool.Pool
	assert(pool.init(&p, {workers = 1, capacity = 1, allocator = allocator}) == .None)
	work := new_work(allocator, &counts)
	handle, error := pool.submit(&p, &work)
	assert(error == .None)
	view := wait_result(handle)
	testing.expect_value(t, view.outcome, .Succeeded)
	testing.expect_value(t, (cast(^Payload)view.data).result, 42)
	testing.expect_value(t, pool.stats(&p).held, 1)
	next := new_work(allocator, &counts)
	_, error = pool.submit(&p, &next)
	testing.expect_value(t, error, .Full)
	testing.expect(t, next.data != nil)
	alias := handle
	assert(pool.release(&handle) == .None)
	second, second_error := pool.submit(&p, &next)
	assert(second_error == .None)
	_, stale := pool.poll(alias)
	testing.expect_value(t, stale, .Invalid_Handle)
	testing.expect_value(t, pool.release(&alias), .Invalid_Handle)
	testing.expect_value(t, wait_result(second).outcome, .Succeeded)
	old_epoch := second
	pool.shutdown(&p)
	assert(pool.join(&p) == .None)
	testing.expect_value(t, pool.destroy(&p), .Busy)
	assert(pool.release(&second) == .None)
	assert(pool.destroy(&p) == .None)
	assert(pool.init(&p, {workers = 1, capacity = 1, allocator = allocator}) == .None)
	third_work := new_work(allocator, &counts)
	third, e := pool.submit(&p, &third_work)
	assert(e == .None)
	_, stale = pool.poll(old_epoch)
	testing.expect_value(t, stale, .Invalid_Handle)
	testing.expect_value(t, wait_result(third).outcome, .Succeeded)
	assert(pool.release(&third) == .None)
	pool.shutdown(&p)
	assert(pool.join(&p) == .None)
	assert(pool.destroy(&p) == .None)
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
	p: pool.Pool
	entered, proceed: sync.Sema
	assert(pool.init(&p, {workers = 1, capacity = 3, allocator = allocator}) == .None)
	first_work := new_work(allocator, &counts[0])
	first_work.run = blocked_run
	data := cast(^Payload)first_work.data
	data.entered, data.proceed = &entered, &proceed
	first, e := pool.submit(&p, &first_work)
	assert(e == .None)
	assert(sync.sema_wait_with_timeout(&entered, time.Second))
	second_work := new_work(allocator, &counts[1])
	notice := pool.Notification{&counts[1], wake_count, drop_notice}
	second, e2 := pool.submit(&p, &second_work, &notice, time.tick_add(time.tick_now(), 30 * time.Millisecond))
	assert(e2 == .None)
	time.sleep(40 * time.Millisecond)
	view, e3 := pool.poll(second)
	assert(e3 == .None)
	testing.expect_value(t, view.outcome, .Expired)
	testing.expect_value(t, view.data, nil)
	assert(pool.cancel(second) == .None)
	assert(pool.release(&second) == .None)
	third_work := new_work(allocator, &counts[2])
	notice = {&counts[2], wake_count, drop_notice}
	third, e4 := pool.submit(&p, &third_work, &notice)
	assert(e4 == .None)
	assert(pool.cancel(third) == .None)
	testing.expect_value(t, wait_result(third).outcome, .Cancelled)
	assert(pool.release(&third) == .None)
	testing.expect_value(t, counts[1].wakes, 1)
	testing.expect_value(t, counts[2].wakes, 1)
	sync.post(&proceed)
	testing.expect_value(t, wait_result(first).outcome, .Succeeded)
	assert(pool.release(&first) == .None)
	pool.shutdown(&p)
	assert(pool.join(&p) == .None)
	assert(pool.destroy(&p) == .None)

	for &count in counts[1:] {
		testing.expect_value(t, count.runs, 0)
		testing.expect_value(t, count.drops, 1)
		testing.expect_value(t, count.wakes, 1)
		testing.expect_value(t, count.notice_drops, 1)
	}

	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

Release_Notice :: struct {
	handle:    pool.Handle,
	allocator: mem.Allocator,
	counts:    ^Counts,
	marker:    int,
}
release_from_notice :: proc(p: rawptr) {
	notice := cast(^Release_Notice)p
	assert(pool.release(&notice.handle) == .None)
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
	p: pool.Pool
	entered, proceed: sync.Sema
	assert(pool.init(&p, {workers = 1, capacity = 1, allocator = allocator}) == .None)
	work := new_work(allocator, &counts)
	work.run = blocked_run
	data := cast(^Payload)work.data
	data.entered, data.proceed = &entered, &proceed
	signal := new(Release_Notice, allocator)
	signal.allocator, signal.counts = allocator, &counts
	notice := pool.Notification{signal, release_from_notice, free_release_notice}
	handle, e := pool.submit(&p, &work, &notice)
	assert(e == .None)
	signal.handle = handle
	handle = {} // Transfer this one logical lease to the signal.
	assert(sync.sema_wait_with_timeout(&entered, time.Second))
	sync.post(&proceed)
	start := time.tick_now()

	for intrinsics.atomic_load(&counts.notice_drops) == 0 {
		assert(time.tick_since(start) < time.Second)
		thread.yield()
	}

	pool.shutdown(&p)
	assert(pool.join(&p) == .None)
	assert(pool.destroy(&p) == .None)
	testing.expect_value(t, counts.runs, 1)
	testing.expect_value(t, counts.drops, 1)
	testing.expect_value(t, counts.wakes, 1)
	testing.expect_value(t, counts.notice_drops, 1)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

Worker_Probe :: struct {
	pool:               ^pool.Pool,
	task:               async.Task,
	resume_ok, done_ok: bool,
}
forbidden_here :: proc(p: ^pool.Pool) -> bool {
	local: pool.Pool

	return(
		pool.init(&local, {workers = 1, capacity = 1}) == .Wrong_Context &&
		pool.join(p) == .Wrong_Context &&
		pool.destroy(p) == .Wrong_Context \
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
	p: pool.Pool
	assert(pool.init(&p, {workers = 1, capacity = 1}) == .None)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	s := Worker_Probe {
		pool = &p,
	}

	s.task = {
		data    = &s,
		resume  = probe_resume,
		on_done = probe_done,
	}

	assert(async.spawn(&r, &s.task).kind == .None)
	assert(async.start(&r).kind == .None)
	assert(async.wait_idle(&r).kind == .None)
	assert(async.destroy(&r).kind == .None)
	testing.expect(t, s.resume_ok && s.done_ok)
	work := pool.Work {
		run = proc(_: rawptr, _: pool.Work_Context) -> bool {
			local: pool.Pool
			return pool.init(&local, {workers = 1, capacity = 1}) == .Wrong_Context
		},
	}

	handle, error := pool.submit(&p, &work)
	assert(error == .None)
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	assert(pool.release(&handle) == .None)
	pool.shutdown(&p)
	assert(pool.join(&p) == .None)
	assert(pool.destroy(&p) == .None)
}

// Returns once the pool reports the wanted abandoned count and free capacity.
wait_abandoned :: proc(p: ^pool.Pool, abandoned, retained: int) -> bool {
	start := time.tick_now()

	for time.tick_since(start) < 3 * time.Second {
		stats := pool.stats(p)
		if stats.abandoned == abandoned && stats.retained == retained {
			return true
		}
		thread.yield()
	}

	return false
}

@(test)
released_running_job_is_counted_abandoned_until_its_slot_returns :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	counts: Counts
	entered, proceed: sync.Sema
	data := new(Payload)
	data.allocator, data.counts = context.allocator, &counts
	data.entered, data.proceed = &entered, &proceed
	work := pool.Work{data, blocked_run, drop_payload}
	p: pool.Pool
	assert(pool.init(&p, {workers = 1, capacity = 1}) == .None)
	handle, error := pool.submit(&p, &work)
	assert(error == .None)
	assert(sync.sema_wait_with_timeout(&entered, time.Second))
	testing.expect_value(t, pool.stats(&p).abandoned, 0)

	// A cancelled job that still has an owner is not abandoned.
	assert(pool.cancel(handle) == .None)
	testing.expect_value(t, pool.stats(&p).abandoned, 0)
	assert(pool.release(&handle) == .None)
	stats := pool.stats(&p)
	testing.expect_value(t, stats.abandoned, 1)
	testing.expect_value(t, stats.running, 1)
	testing.expect_value(t, stats.retained, 1)
	testing.expect_value(t, intrinsics.atomic_load(&counts.drops), 0)

	// The only slot is still held by the abandoned job.
	blocked := pool.Work {
		run = proc(_: rawptr, _: pool.Work_Context) -> bool {return true},
	}

	_, error = pool.submit(&p, &blocked)
	testing.expect_value(t, error, pool.Error.Full)

	sync.post(&proceed)
	testing.expect(t, wait_abandoned(&p, 0, 0))
	stats = pool.stats(&p)
	testing.expect_value(t, stats.running, 0)
	testing.expect_value(t, intrinsics.atomic_load(&counts.cancelled), 1)
	testing.expect_value(t, intrinsics.atomic_load(&counts.drops), 1)

	// The returned slot accepts work again.
	handle, error = pool.submit(&p, &blocked)
	testing.expect_value(t, error, pool.Error.None)
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	assert(pool.release(&handle) == .None)
	testing.expect_value(t, pool.stats(&p).abandoned, 0)
	pool.shutdown(&p)
	assert(pool.join(&p) == .None)
	assert(pool.destroy(&p) == .None)
}

@(test)
submit_is_rejected_while_abandoned_jobs_exceed_the_configured_limit :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p: pool.Pool
	testing.expect_value(t, pool.init(&p, {workers = 1, capacity = 1, max_abandoned = -1}), pool.Error.Invalid_Config)

	// No more than workers jobs can be abandoned: such a limit never applies.
	testing.expect_value(t, pool.init(&p, {workers = 2, capacity = 4, max_abandoned = 2}), pool.Error.Invalid_Config)
	testing.expect_value(t, pool.init(&p, {workers = 1, capacity = 1, max_abandoned = 1}), pool.Error.Invalid_Config)
	assert(pool.init(&p, {workers = 2, capacity = 4, max_abandoned = 1}) == .None)
	counts: Counts
	entered, proceed: sync.Sema
	quick := pool.Work {
		run = proc(_: rawptr, _: pool.Work_Context) -> bool {return true},
	}

	for expected in 1 ..= 2 {
		data := new(Payload)
		data.allocator, data.counts = context.allocator, &counts
		data.entered, data.proceed = &entered, &proceed
		work := pool.Work{data, blocked_run, drop_payload}
		handle, error := pool.submit(&p, &work)
		assert(error == .None)
		assert(sync.sema_wait_with_timeout(&entered, time.Second))
		assert(pool.release(&handle) == .None)
		testing.expect_value(t, pool.stats(&p).abandoned, expected)

		// One abandoned job is within the limit; the second exceeds it.
		work = quick
		handle, error = pool.submit(&p, &work)

		if expected == 1 {
			testing.expect_value(t, error, pool.Error.None)

			// Released while it ran, this job would itself count as abandoned.
			testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
			assert(pool.release(&handle) == .None)
		} else {
			testing.expect_value(t, error, pool.Error.Abandoned_Limit)
			testing.expect(t, work.run != nil)
		}
	}

	// One job returning brings the count back within the limit.
	sync.post(&proceed)
	testing.expect(t, wait_abandoned(&p, 1, 1))
	work := quick
	handle, error := pool.submit(&p, &work)
	testing.expect_value(t, error, pool.Error.None)
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	assert(pool.release(&handle) == .None)
	sync.post(&proceed)
	testing.expect(t, wait_abandoned(&p, 0, 0))
	testing.expect_value(t, intrinsics.atomic_load(&counts.drops), 2)
	pool.shutdown(&p)
	assert(pool.join(&p) == .None)
	assert(pool.destroy(&p) == .None)
}
