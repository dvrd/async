package async

import "base:intrinsics"
import "core:sync"
import "core:testing"
import "core:time"

// A notification is already due while the runnable queue remains nonempty.
// Observe the real worker's ordering, rather than testing only a due predicate.
Poll_Budget_Probe :: struct {
	r:                               Runtime,
	stopped:                         sync.Sema,
	hot, notification:               Task,
	calls, polls, done:              int,
	polled_before_second, published: bool,
}

poll_budget_slow_callback :: proc() {
	started := time.tick_now()
	crossed := false

	for _ in 0 ..< 1 << 20 {
		if time.tick_since(started) >= 2 * time.Millisecond {
			crossed = true
			break
		}
	}

	assert(crossed, "bounded callback did not cross the polling quantum")
}

poll_budget_hot_resume :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Poll_Budget_Probe)data
	p.calls += 1

	if p.calls == 1 {
		poll_budget_slow_callback()
		return .Yield
	}

	p.polled_before_second = p.polls > 0

	return .Done
}

poll_budget_notification_resume :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Poll_Budget_Probe)data
	shutdown(&p.r)
	sync.post(&p.stopped)

	return .Done
}

poll_budget_done :: proc(data: rawptr) {
	(cast(^Poll_Budget_Probe)data).done += 1
}

poll_budget_driver_poll :: proc(data: rawptr, block: bool) {
	p := cast(^Poll_Budget_Probe)data
	_scheduler_driver_awake(&p.r.scheduler)
	p.polls += 1

	if !p.published {
		p.published = true
		assert(wake(&p.r, &p.notification))
	}
}

poll_budget_driver_interrupt :: proc(_: rawptr) {}

@(test)
slow_callback_returns_to_poll_before_second_dispatch :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	p: Poll_Budget_Probe
	assert(init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 0}).kind == .None)
	defer destroy(&p.r)
	assert(
		_scheduler_set_driver(
			&p.r.scheduler,
			{data = &p, poll = poll_budget_driver_poll, interrupt = poll_budget_driver_interrupt},
		) ==
		.None,
	)
	p.hot = {
		data    = &p,
		resume  = poll_budget_hot_resume,
		on_done = poll_budget_done,
	}

	p.notification = {
		data    = &p,
		resume  = poll_budget_notification_resume,
		on_done = poll_budget_done,
	}

	assert(register(&p.r, &p.notification).kind == .None)
	assert(spawn(&p.r, &p.hot).kind == .None)
	assert(start(&p.r).kind == .None)
	assert(sync.sema_wait_with_timeout(&p.stopped, 3 * time.Second))
	assert(join(&p.r).kind == .None)
	testing.expect(t, p.polled_before_second, "ready driver must be serviced after slow callback")
	testing.expect_value(t, p.calls, 2)
	testing.expect_value(t, p.done, 2)
	testing.expect_value(t, p.hot.state, Task_State.Done)
	testing.expect_value(t, p.notification.state, Task_State.Done)
}

Poll_Timer_Probe :: struct {
	r:                        Runtime,
	hot, timer:               Task,
	stopped:                  sync.Sema,
	calls, timer_calls, done: int,
	expired_before_second:    bool,
	cutoff:                   Deadline,
}

poll_timer_hot_resume :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Poll_Timer_Probe)data
	p.calls += 1

	if p.calls == 1 {
		poll_budget_slow_callback()
		return .Yield
	}

	sync.lock(&p.r.reactor.mu)
	p.expired_before_second = !p.timer.timer_active
	sync.unlock(&p.r.reactor.mu)

	return .Done
}

poll_timer_resume :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Poll_Timer_Probe)data
	p.timer_calls += 1

	if p.timer_calls == 1 {
		p.cutoff = deadline_after(&p.r, time.Millisecond)
		assert(sleep_until(&p.r, p.cutoff).kind == .Pending)
		return .Waiting
	}

	assert(deadline_after(&p.r, 0).at >= p.cutoff.at)
	shutdown(&p.r)
	sync.post(&p.stopped)

	return .Done
}

poll_timer_done :: proc(data: rawptr) {
	(cast(^Poll_Timer_Probe)data).done += 1
}

@(test)
slow_callback_polls_due_timer_while_other_work_remains_queued :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	p: Poll_Timer_Probe
	assert(init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 1}).kind == .None)
	defer destroy(&p.r)
	p.timer = {
		data    = &p,
		resume  = poll_timer_resume,
		on_done = poll_timer_done,
	}

	p.hot = {
		data    = &p,
		resume  = poll_timer_hot_resume,
		on_done = poll_timer_done,
	}

	assert(spawn(&p.r, &p.timer).kind == .None)
	assert(spawn(&p.r, &p.hot).kind == .None)
	assert(start(&p.r).kind == .None)
	assert(sync.sema_wait_with_timeout(&p.stopped, 3 * time.Second))
	assert(join(&p.r).kind == .None)
	testing.expect(t, p.expired_before_second, "due timer must be polled before next callback")
	testing.expect_value(t, p.calls, 2)
	testing.expect_value(t, p.timer_calls, 2)
	testing.expect_value(t, p.done, 2)
	testing.expect(t, !p.timer.timer_active)
}

Poll_Lease_Task :: struct {
	owner:        ^Poll_Lease_Probe,
	task:         Task,
	index, calls: int,
}

Poll_Lease_Probe :: struct {
	r:                                          Runtime,
	tasks:                                      [2]Poll_Lease_Task,
	entered, release:                           [2]sync.Sema,
	poll_entered, poll_release, other_progress: sync.Sema,
	polls, active, overlap, done:               int,
}

poll_lease_resume :: proc(data: rawptr) -> Resume_Result {
	s := cast(^Poll_Lease_Task)data
	p := s.owner
	_, error := pin_current_task()
	assert(error.kind == .None)
	s.calls += 1

	if s.calls == 1 {
		sync.post(&p.entered[s.index])
		assert(sync.sema_wait_with_timeout(&p.release[s.index], time.Second))
		poll_budget_slow_callback()
		return .Yield
	}

	if s.index == 1 {
		sync.post(&p.other_progress)
	}

	return .Done
}

poll_lease_done :: proc(data: rawptr) {
	s := cast(^Poll_Lease_Task)data
	intrinsics.atomic_add(&s.owner.done, 1)
}

poll_lease_driver :: proc(data: rawptr, block: bool) {
	p := cast(^Poll_Lease_Probe)data
	_scheduler_driver_awake(&p.r.scheduler)
	if intrinsics.atomic_add(&p.active, 1) != 0 {
		intrinsics.atomic_add(&p.overlap, 1)
	}
	defer intrinsics.atomic_sub(&p.active, 1)

	if intrinsics.atomic_add(&p.polls, 1) == 0 {
		sync.post(&p.poll_entered)
		assert(sync.sema_wait_with_timeout(&p.poll_release, time.Second))
	}
}

@(test)
slow_callback_polling_retains_one_driver_lease_and_other_worker_progress :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 8 * time.Second)
	p: Poll_Lease_Probe
	assert(init(&p.r, {workers = 2, task_capacity = 2, io_capacity = 0}).kind == .None)
	defer destroy(&p.r)
	assert(
		_scheduler_set_driver(
			&p.r.scheduler,
			{data = &p, poll = poll_lease_driver, interrupt = poll_budget_driver_interrupt},
		) ==
		.None,
	)

	for &state, index in p.tasks {
		state.owner, state.index = &p, index
		state.task = {
			data    = &state,
			resume  = poll_lease_resume,
			on_done = poll_lease_done,
		}

		assert(spawn(&p.r, &state.task).kind == .None)
	}

	assert(start(&p.r).kind == .None)
	for &entered in p.entered {
		assert(sync.sema_wait_with_timeout(&entered, time.Second))
	}
	sync.post(&p.release[0])
	assert(sync.sema_wait_with_timeout(&p.poll_entered, time.Second))
	sync.post(&p.release[1])
	assert(sync.sema_wait_with_timeout(&p.other_progress, time.Second))
	sync.post(&p.poll_release)
	assert(wait_idle(&p.r).kind == .None)
	shutdown(&p.r)
	assert(join(&p.r).kind == .None)
	testing.expect_value(t, p.overlap, 0)
	testing.expect_value(t, p.active, 0)
	testing.expect_value(t, p.done, 2)
}

Poll_Count_Probe :: struct {
	r:                              Runtime,
	task:                           Task,
	stopped:                        sync.Sema,
	calls, polls, first_poll, done: int,
}

poll_count_resume :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Poll_Count_Probe)data
	p.calls += 1
	if p.calls < 64 {
		return .Yield
	}
	shutdown(&p.r)
	sync.post(&p.stopped)

	return .Done
}

poll_count_done :: proc(data: rawptr) {
	(cast(^Poll_Count_Probe)data).done += 1
}

poll_count_driver :: proc(data: rawptr, block: bool) {
	p := cast(^Poll_Count_Probe)data
	_scheduler_driver_awake(&p.r.scheduler)
	if p.polls == 0 {
		p.first_poll = p.calls
	}
	p.polls += 1
}

poll_count_case :: proc(t: ^testing.T, with_driver: bool) {
	testing.set_fail_timeout(t, 5 * time.Second)
	p: Poll_Count_Probe
	assert(init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	defer destroy(&p.r)

	if with_driver {
		assert(
			_scheduler_set_driver(
				&p.r.scheduler,
				{data = &p, poll = poll_count_driver, interrupt = poll_budget_driver_interrupt},
			) ==
			.None,
		)
	}

	p.task = {
		data    = &p,
		resume  = poll_count_resume,
		on_done = poll_count_done,
	}

	assert(spawn(&p.r, &p.task).kind == .None)
	assert(start(&p.r).kind == .None)
	assert(sync.sema_wait_with_timeout(&p.stopped, 3 * time.Second))
	assert(join(&p.r).kind == .None)
	testing.expect_value(t, p.calls, 64)
	testing.expect_value(t, p.done, 1)

	if with_driver {
		// Earlier polls are legitimate if the OS deschedules a fast callback.
		testing.expect(t, p.first_poll > 0 && p.first_poll <= 32)
	} else {
		testing.expect_value(t, p.polls, 0)
		testing.expect_value(t, p.r.scheduler.driver.poll, nil)
	}
}

@(test)
count_budget_still_polls_by_32_fast_callbacks :: proc(t: ^testing.T) {
	poll_count_case(t, true)
}

@(test)
cpu_only_scheduler_keeps_driver_free_lifecycle :: proc(t: ^testing.T) {
	poll_count_case(t, false)
}

@(test)
affinity_queue_selects_earliest_eligible_without_reordering_skipped_tasks :: proc(t: ^testing.T) {
	tasks := [5]Task {
		{affinity_worker = 11},
		{affinity_worker = 22},
		{},
		{affinity_worker = 22},
		{affinity_worker = 11},
	}

	storage: [7]^Task
	s := Scheduler {
		ready = storage[:],
		head  = 5,
		count = 5,
	}

	for &task, i in tasks {
		s.ready[(s.head + i) % len(s.ready)] = &task
	}
	testing.expect_value(t, take_ready_locked(&s, 33), &tasks[2])
	testing.expect_value(t, take_ready_locked(&s, 22), &tasks[1])
	testing.expect_value(t, take_ready_locked(&s, 22), &tasks[3])
	testing.expect_value(t, take_ready_locked(&s, 22), nil)
	testing.expect_value(t, s.count, 2)
	testing.expect_value(t, take_ready_locked(&s, 11), &tasks[0])
	testing.expect_value(t, take_ready_locked(&s, 11), &tasks[4])
	testing.expect_value(t, s.count, 0)
	for task in storage {
		testing.expect_value(t, task, nil)
	}
}
