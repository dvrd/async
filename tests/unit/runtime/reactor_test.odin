#+build darwin, linux
package async_runtime

import "base:intrinsics"
import "core:sync"
import "core:testing"
import "core:time"

// Synthetic slots isolate index invariants; descriptor adoption and real wake
// races are exercised separately by the public networking suites.
@(test)
deadline_index_survives_growth_and_all_unlink_positions :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 4}) == nil)
	defer destroy(&r)
	task: Task

	for &slot in r.reactor.slots {
		slot.task = &task
		slot.waiting = {.Read}
		set_wait_deadline_locked(&r.reactor, &slot, reactor_now(&r.reactor) + i64(time.Hour))
	}

	testing.expect_value(t, r.reactor.deadline_head, u32(4))
	testing.expect_value(t, r.reactor.deadline_waiters, 4)
	assert(reserve(&r, {tasks = 1, io = 65536}) == nil)
	// Remove middle, tail, head and final singleton after the backing moved.
	for index in ([?]int{1, 0, 3, 2}) {
		clear_wait_locked(&r.reactor, &r.reactor.slots[index])
		r.reactor.slots[index].task = nil
	}

	testing.expect_value(t, r.reactor.deadline_head, u32(0))
	testing.expect_value(t, r.reactor.deadline_waiters, 0)

	when size_of(rawptr) == 8 {
		// 56 before it recorded the cutoff of an expiry (expired_at).
		testing.expect_value(t, size_of(Waiter), 64)
		// 328 before the scheduler gained its dedicated poller thread handle
		// and its count of parked workers; 344 before last_error became a
		// union.
		testing.expect_value(t, size_of(Runtime), 336)
	}
}

@(test)
deadline_index_tracks_armed_interests_not_connecting_cutoffs :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	slot := &r.reactor.slots[0]
	task: Task
	slot.task = &task
	slot.kind = .Connecting
	future := reactor_now(&r.reactor) + i64(time.Hour)
	set_wait_deadline_locked(&r.reactor, slot, future)
	testing.expect_value(t, r.reactor.deadline_waiters, 0)
	slot.waiting = {.Write}
	set_wait_deadline_locked(&r.reactor, slot, future)
	set_wait_deadline_locked(&r.reactor, slot, future - 1)
	testing.expect_value(t, r.reactor.deadline_waiters, 1)
	clear_wait_locked(&r.reactor, slot)
	testing.expect_value(t, slot.deadline_ns, future - 1)
	testing.expect_value(t, r.reactor.deadline_waiters, 0)
	slot.waiting = {.Write}
	set_wait_deadline_locked(&r.reactor, slot, future - 1)
	set_wait_deadline_locked(&r.reactor, slot, 0)
	testing.expect_value(t, r.reactor.deadline_head, u32(0))
	testing.expect_value(t, r.reactor.deadline_waiters, 0)
	clear_wait_locked(&r.reactor, slot)
	clear_wait_locked(&r.reactor, slot)
	slot.task = nil
}

@(test)
deadline_index_poll_expires_multiple_entries_without_skipping_neighbors :: proc(t: ^testing.T) {
	for capacity in ([?]int{4, 4096}) {
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 4}) == nil)
		defer destroy(&r)
		assert(reserve(&r, {tasks = 1, io = capacity}) == nil)
		tasks: [4]Task

		for &slot, i in r.reactor.slots[:4] {
			slot.task = &tasks[i]
			slot.waiting = {.Read}
			set_wait_deadline_locked(&r.reactor, &slot, 1 if i != 2 else reactor_now(&r.reactor) + i64(time.Hour))
		}

		reactor_poll(&r.reactor, false)
		testing.expect_value(t, r.reactor.deadline_waiters, 1)
		testing.expect_value(t, r.reactor.deadline_head, u32(3))

		for &slot, i in r.reactor.slots[:4] {
			testing.expect(t, (.Read in slot.expired) == (i != 2))
			testing.expect_value(t, slot.expired_at, i64(1) if i != 2 else 0)
			clear_wait_locked(&r.reactor, &slot)
			slot.task = nil
		}

		testing.expect_value(t, r.reactor.deadline_waiters, 0)
	}
}

@(test)
composed_timer_preserves_earlier_cutoff_and_io_state :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	task, other: Task
	task.io_head, other.io_head = -1, -1
	first := reactor_now(&r.reactor) + i64(time.Hour)
	assert(reactor_sleep(&r.reactor, &task, first, true) == .Pending)
	assert(reactor_sleep(&r.reactor, &other, first + 100, true) == .Pending)
	slot := r.reactor.slots[0]
	testing.expect_value(t, reactor_sleep(&r.reactor, &task, first + 1, true), .Pending)
	testing.expect_value(t, task.timer_deadline, first)
	testing.expect_value(t, r.reactor.timers, &other)
	testing.expect_value(t, reactor_sleep(&r.reactor, &task, first - 1, true), .Pending)
	testing.expect_value(t, task.timer_deadline, first - 1)
	testing.expect_value(t, r.reactor.timers, &task)
	testing.expect_value(t, r.reactor.slots[0], slot)
	// Existing replacement semantics remain available explicitly.
	assert(reactor_sleep(&r.reactor, &task, first + 50) == .Pending)
	testing.expect_value(t, task.timer_deadline, first + 50)
	reactor_prepare_task(&r.reactor, &task)
	testing.expect(t, !task.timer_active)
	testing.expect_value(t, r.reactor.timers, &other)
}

@(test)
composed_timer_validates_owner_epoch_cancellation_and_backend :: proc(t: ^testing.T) {
	r, cpu: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	assert(init(&cpu, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	defer destroy(&cpu)
	testing.expect_value(t, sleep_until_earlier(&r, deadline_after(&r, time.Hour)), .Wrong_Task)
	task := Task {
		owner   = &r.scheduler,
		io_head = -1,
	}

	previous := _current_task
	_current_task = &task
	defer {
		_current_task = previous
	}

	deadline := deadline_after(&r, time.Hour)
	testing.expect_value(t, sleep_until_earlier(&r, deadline), .Pending)
	original := task.timer_deadline
	testing.expect_value(t, sleep_until_earlier(&r, deadline_after(&cpu, time.Hour)), .Invalid_Config)
	testing.expect_value(t, task.timer_deadline, original)
	testing.expect_value(t, sleep_until_earlier(&r, {epoch = r.epoch, at = 0}), nil)
	// A cancelled task may still sleep with a deadline: its on_cancel waits
	// for teardown instead of yielding (docs/errors.md, section 5). Without
	// one it is refused.
	intrinsics.atomic_store(&task.cancel_requested, true)
	testing.expect_value(t, sleep_until_earlier(&r, deadline), .Pending)
	testing.expect_value(t, sleep_until_earlier(&r, {}), .Host_Cancelled)
	intrinsics.atomic_store(&task.cancel_requested, false)
	task.owner = &cpu.scheduler
	testing.expect_value(t, sleep_until_earlier(&cpu, deadline_after(&cpu, time.Hour)), .Unsupported_Operation)
}

Timer_Composition_Probe :: struct {
	r:                       Runtime,
	task:                    Task,
	done:                    sync.Sema,
	phase:                   int,
	early, later:            Deadline,
	first_tick, second_tick: time.Tick,
}

composed_timer_probe_resume :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Timer_Composition_Probe)data
	assert(!p.task.timer_active)

	if p.phase == 0 {
		p.early = deadline_after(&p.r, 20 * time.Millisecond)
		p.later = deadline_after(&p.r, 10 * time.Second)
		assert(sleep_until_earlier(&p.r, p.early) == .Pending)
		assert(sleep_until_earlier(&p.r, p.later) == .Pending)
		p.phase = 1
		return .Waiting
	}

	if p.phase == 1 {
		p.first_tick = time.tick_now()
		assert(deadline_after(&p.r, 0).at >= p.early.at)
		p.early = deadline_after(&p.r, 20 * time.Millisecond)
		assert(sleep_until_earlier(&p.r, p.early) == .Pending)
		p.phase = 2
		return .Waiting
	}

	p.second_tick = time.tick_now()
	assert(deadline_after(&p.r, 0).at >= p.early.at)

	return .Done
}

@(test)
composed_timer_wakes_at_the_earliest_cutoff_then_rearms :: proc(t: ^testing.T) {
	p: Timer_Composition_Probe
	assert(init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&p.r)
	p.task = {
		data = &p,
		resume = composed_timer_probe_resume,
		on_done = proc(data: rawptr) {
			probe := cast(^Timer_Composition_Probe)data
			shutdown(&probe.r)
			sync.post(&probe.done)
		},
	}

	assert(register(&p.r, &p.task) == nil)
	assert(wake(&p.r, &p.task))
	assert(start(&p.r) == nil)
	completed := sync.sema_wait_with_timeout(&p.done, 2 * time.Second)

	if !completed {
		shutdown(&p.r)
	}

	assert(join(&p.r) == nil)
	testing.expect(t, completed, "Later operation timer extended the protocol cutoff")
	testing.expect_value(t, p.phase, 2)
	testing.expect(t, time.tick_diff(p.first_tick, p.second_tick) > 0)
}
