package offload_test

import pool "shared:async/offload"
import "base:intrinsics"
import rt "base:runtime"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:time"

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
	testing.set_fail_timeout(t, 5 * time.Second)
	// Four fixed arrays followed by two thread allocations. Failing the last
	// allocation leaves one real worker waiting on the pool condition variable.
	for fail_at in 1 ..= 6 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		state := Fail_Allocator{mem.tracking_allocator(&track), 0, fail_at}
		allocator := mem.Allocator{fail_allocation, &state}
		p: pool.Pool
		error := pool.init(&p, {workers = 2, capacity = 3, allocator = allocator})
		expected: pool.Error = .Allocation_Failed if fail_at <= 4 else .Thread_Failed
		testing.expect_value(t, error, expected)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
		state.fail_at = 0
		assert(pool.init(&p, {workers = 2, capacity = 3, allocator = allocator}) == .None)
		pool.shutdown(&p)
		assert(pool.join(&p) == .None)
		assert(pool.destroy(&p) == .None)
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
	p: pool.Pool
	configs := []pool.Config {
		{},
		{workers = 2, capacity = 1},
		{workers = pool.MAX_WORKERS + 1, capacity = 100},
		{workers = 1, capacity = pool.MAX_CAPACITY + 1},
	}

	for config in configs {
		testing.expect_value(t, pool.init(&p, config), .Invalid_Config)
	}

	work := new_work(allocator, &counts)
	notice := pool.Notification{&counts, wake_count, drop_notice}
	_, error := pool.submit(&p, &work, &notice)
	testing.expect_value(t, error, .Not_Initialized)
	assert(pool.init(&p, {workers = 1, capacity = 1, allocator = allocator}) == .None)
	testing.expect_value(t, pool.init(&p, {workers = 1, capacity = 1}), .Already_Initialized)
	testing.expect_value(t, pool.join(&p), .Busy)
	_, error = pool.submit(&p, &work, &notice, time.tick_add(time.tick_now(), -time.Second))
	testing.expect_value(t, error, .Expired)
	testing.expect(t, work.data != nil && notice.data == &counts)
	work.run = proc(_: rawptr, _: pool.Work_Context) -> bool {
		return false
	}

	handle, accepted := pool.submit(&p, &work, &notice)
	assert(accepted == .None)
	view := wait_result(handle)
	testing.expect_value(t, view.outcome, .Failed)
	testing.expect_value(t, view.data, nil)
	assert(pool.release(&handle) == .None)
	pool.shutdown(&p)
	work = new_work(allocator, &counts)
	notice = {&counts, wake_count, drop_notice}
	_, error = pool.submit(&p, &work, &notice)
	testing.expect_value(t, error, .Stopped)
	testing.expect(t, work.data != nil && notice.data == &counts)
	work.drop(work.data)
	notice.drop(notice.data)
	assert(pool.join(&p) == .None)
	assert(pool.destroy(&p) == .None)
	testing.expect_value(t, counts.drops, 2)
	testing.expect_value(t, counts.notice_drops, 2)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
saturated_lane_does_not_consume_another_lanes_workers_or_slots :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	busy, cheap: pool.Pool
	counts: [5]Counts
	entered, proceed: sync.Sema
	assert(pool.init(&busy, {workers = 2, capacity = 4, allocator = allocator}) == .None)
	assert(pool.init(&cheap, {workers = 1, capacity = 1, allocator = allocator}) == .None)
	handles: [4]pool.Handle

	for i in 0 ..< 4 {
		work := new_work(allocator, &counts[i])
		work.run = blocked_run
		data := cast(^Payload)work.data
		data.entered, data.proceed = &entered, &proceed
		handle, error := pool.submit(&busy, &work)
		assert(error == .None)
		handles[i] = handle
	}

	for _ in 0 ..< 2 {
		assert(sync.sema_wait_with_timeout(&entered, time.Second))
	}
	state := pool.stats(&busy)
	testing.expect_value(t, state.running, 2)
	testing.expect_value(t, state.queued, 2)
	work := new_work(allocator, &counts[4])
	notice := pool.Notification{&counts[4], wake_count, drop_notice}
	_, full := pool.submit(&busy, &work, &notice)
	testing.expect_value(t, full, .Full)
	testing.expect(t, work.data != nil && notice.data != nil)

	for _ in 0 ..< 128 {
		handle, error := pool.submit(&cheap, &work)
		assert(error == .None)
		testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
		assert(pool.release(&handle) == .None)
		work = new_work(allocator, &counts[4])
	}

	work.drop(work.data)
	notice.drop(notice.data)
	testing.expect_value(t, intrinsics.atomic_load(&counts[4].runs), 128)
	pool.shutdown(&busy)
	for &handle in handles {
		assert(pool.release(&handle) == .None)
	}
	for _ in 0 ..< 2 {
		sync.post(&proceed)
	}
	assert(pool.join(&busy) == .None)
	assert(pool.destroy(&busy) == .None)
	pool.shutdown(&cheap)
	assert(pool.join(&cheap) == .None)
	assert(pool.destroy(&cheap) == .None)
	for &count in counts[:4] {
		testing.expect_value(t, count.drops, 1)
	}
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
last_generation_retires_slot_instead_of_reusing_a_stale_identity :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	counts: Counts
	lane: pool.Pool
	assert(pool.init(&lane, {workers = 1, capacity = 1, allocator = allocator}) == .None)
	// Boundary injection into an idle slot avoids 2^64 submissions. This is
	// test-only inspection of pool storage, never a supported host operation.
	lane._slots[0].generation = max(u64) - 1
	work := new_work(allocator, &counts)
	handle, error := pool.submit(&lane, &work)
	assert(error == .None)
	testing.expect_value(t, handle._generation, max(u64))
	testing.expect_value(t, wait_result(handle).outcome, .Succeeded)
	alias := handle
	assert(pool.release(&handle) == .None)
	testing.expect_value(t, pool.stats(&lane).retired, 1)
	work = new_work(allocator, &counts)
	_, error = pool.submit(&lane, &work)
	testing.expect_value(t, error, .Full)
	testing.expect(t, work.data != nil)
	_, error = pool.poll(alias)
	testing.expect_value(t, error, .Invalid_Handle)
	work.drop(work.data)
	pool.shutdown(&lane)
	assert(pool.join(&lane) == .None)
	assert(pool.destroy(&lane) == .None)
	testing.expect_value(t, counts.runs, 1)
	testing.expect_value(t, counts.drops, 2)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}
