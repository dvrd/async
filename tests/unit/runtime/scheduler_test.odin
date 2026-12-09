package async_runtime

import "base:intrinsics"
import "core:mem"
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
	assert(init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 0}) == nil)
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

	assert(register(&p.r, &p.notification) == nil)
	assert(spawn(&p.r, &p.hot) == nil)
	assert(start(&p.r) == nil)
	assert(sync.sema_wait_with_timeout(&p.stopped, 3 * time.Second))
	assert(join(&p.r) == nil)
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
		assert(sleep_until(&p.r, p.cutoff) == .Pending)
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
	assert(init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 1}) == nil)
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

	assert(spawn(&p.r, &p.timer) == nil)
	assert(spawn(&p.r, &p.hot) == nil)
	assert(start(&p.r) == nil)
	assert(sync.sema_wait_with_timeout(&p.stopped, 3 * time.Second))
	assert(join(&p.r) == nil)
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
	assert(error == nil)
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
	assert(init(&p.r, {workers = 2, task_capacity = 2, io_capacity = 0}) == nil)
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

		assert(spawn(&p.r, &state.task) == nil)
	}

	assert(start(&p.r) == nil)
	for &entered in p.entered {
		assert(sync.sema_wait_with_timeout(&entered, time.Second))
	}
	sync.post(&p.release[0])
	assert(sync.sema_wait_with_timeout(&p.poll_entered, time.Second))
	sync.post(&p.release[1])
	assert(sync.sema_wait_with_timeout(&p.other_progress, time.Second))
	sync.post(&p.poll_release)
	assert(wait_idle(&p.r) == nil)
	shutdown(&p.r)
	assert(join(&p.r) == nil)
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
	assert(init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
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

	assert(spawn(&p.r, &p.task) == nil)
	assert(start(&p.r) == nil)
	assert(sync.sema_wait_with_timeout(&p.stopped, 3 * time.Second))
	assert(join(&p.r) == nil)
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

Poll_Handoff_Task :: struct {
	owner:         ^Poll_Handoff_Probe,
	task:          Task,
	thread, calls: int,
}

Poll_Handoff_Probe :: struct {
	r:                               Runtime,
	tasks:                           [2]Poll_Handoff_Task,
	entered, gate, blocked, release: sync.Sema,
	poll_entered, poll_wake:         sync.Sema,
	poller:                          int,
}

// First resume: pin to this worker and return to Waiting. Second resume: hold
// this worker inside the callback until released.
poll_handoff_resume :: proc(data: rawptr) -> Resume_Result {
	s := cast(^Poll_Handoff_Task)data
	p := s.owner
	s.calls += 1

	if s.calls == 1 {
		id, error := pin_current_task()
		assert(error == nil)
		s.thread = id
		sync.post(&p.entered)
		assert(sync.sema_wait_with_timeout(&p.gate, 2 * time.Second))
		return .Waiting
	}

	sync.post(&p.blocked)
	assert(sync.sema_wait_with_timeout(&p.release, 5 * time.Second))

	return .Done
}

// A blocking wait that, like a kernel wait, takes a while to return after its
// interrupt: a parked worker woken for the same task runs before the poll ends.
poll_handoff_driver :: proc(data: rawptr, block: bool) {
	p := cast(^Poll_Handoff_Probe)data

	if block {
		intrinsics.atomic_store(&p.poller, sync.current_thread_id())
		sync.post(&p.poll_entered)
		sync.sema_wait(&p.poll_wake)
		time.sleep(20 * time.Millisecond)
		intrinsics.atomic_store(&p.poller, 0)
	}

	_scheduler_driver_awake(&p.r.scheduler)
}

poll_handoff_interrupt :: proc(data: rawptr) {
	sync.post(&(cast(^Poll_Handoff_Probe)data).poll_wake)
}

@(test)
poller_entering_a_pinned_callback_hands_the_poll_to_a_parked_worker :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	p := new(Poll_Handoff_Probe)
	defer free(p)
	assert(init(&p.r, {workers = 2, task_capacity = 2, io_capacity = 0}) == nil)
	assert(
		_scheduler_set_driver(
			&p.r.scheduler,
			{data = p, poll = poll_handoff_driver, interrupt = poll_handoff_interrupt},
		) ==
		.None,
	)

	for &state in p.tasks {
		state.owner = p
		state.task = {
			data   = &state,
			resume = poll_handoff_resume,
		}

		assert(spawn(&p.r, &state.task) == nil)
	}

	// Both tasks stay in their first callback until each has entered, so they
	// are pinned to different workers.
	assert(start(&p.r) == nil)
	for _ in p.tasks {
		assert(sync.sema_wait_with_timeout(&p.entered, 2 * time.Second))
	}
	for _ in p.tasks {
		sync.post(&p.gate)
	}

	// One worker now blocks in the driver and the other parks.
	assert(sync.sema_wait_with_timeout(&p.poll_entered, 2 * time.Second))
	parked := false

	for start := time.tick_now(); !parked && time.tick_since(start) < 2 * time.Second; {
		sync.lock(&p.r.scheduler.mu)
		parked = p.r.scheduler.idle == 1
		sync.unlock(&p.r.scheduler.mu)
		time.sleep(time.Millisecond)
	}

	assert(parked)
	first := intrinsics.atomic_load(&p.poller)
	testing.expect(t, first != 0 && p.tasks[0].thread != p.tasks[1].thread)

	// Wake the task that only the polling worker may run. It leaves the driver
	// and stays in the callback.
	for &state in p.tasks {
		if state.thread == first {
			assert(wake(&p.r, &state.task))
		}
	}

	assert(sync.sema_wait_with_timeout(&p.blocked, 2 * time.Second))

	// The parked worker takes over the poll instead of sleeping through it.
	testing.expect(t, sync.sema_wait_with_timeout(&p.poll_entered, 2 * time.Second), "no worker polls")
	second := intrinsics.atomic_load(&p.poller)
	testing.expect(t, second != 0 && second != first)

	sync.post(&p.release)
	shutdown(&p.r)
	testing.expect_value(t, join(&p.r), nil)
	testing.expect_value(t, destroy(&p.r), nil)
}

Budget_Handoff_Probe :: struct {
	r:                               Runtime,
	pinned, other:                   Task,
	gate, in_budget, release_budget: sync.Sema,
	second, release:                 sync.Sema,
	hold, held, other_started:       bool,
	runs:                            int,
}

// Blocking polls wait for an interrupt. The first non-blocking (budget) poll
// after hold is set keeps the poll lease until the test releases it.
budget_handoff_driver :: proc(data: rawptr, block: bool) {
	p := cast(^Budget_Handoff_Probe)data

	if block {
		sync.sema_wait(&p.gate)
	} else if intrinsics.atomic_load(&p.hold) {
		if _, first := intrinsics.atomic_compare_exchange_strong(&p.held, false, true); first {
			sync.post(&p.in_budget)
			sync.sema_wait(&p.release_budget)
		}
	}

	_scheduler_driver_awake(&p.r.scheduler)
}

budget_handoff_interrupt :: proc(data: rawptr) {
	sync.post(&(cast(^Budget_Handoff_Probe)data).gate)
}

// First run: pin here, outlast the poll budget and yield, so this worker makes a
// budget poll with the task queued behind it. Second run: hold the worker.
budget_handoff_pinned :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Budget_Handoff_Probe)data
	p.runs += 1

	if p.runs == 1 {
		_, error := pin_current_task()
		assert(error == nil)

		for !intrinsics.atomic_load(&p.other_started) {
			time.sleep(100 * time.Microsecond)
		}

		time.sleep(3 * SCHEDULER_POLL_BUDGET)
		intrinsics.atomic_store(&p.hold, true)
		return .Yield
	}

	sync.post(&p.second)
	assert(sync.sema_wait_with_timeout(&p.release, 5 * time.Second))

	return .Done
}

// Keeps the second worker busy until the first is inside its budget poll.
budget_handoff_other :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Budget_Handoff_Probe)data
	intrinsics.atomic_store(&p.other_started, true)
	assert(sync.sema_wait_with_timeout(&p.in_budget, 5 * time.Second))

	return .Waiting
}

@(test)
budget_poll_before_a_pinned_callback_hands_the_poll_to_a_parked_worker :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	p := new(Budget_Handoff_Probe)
	defer free(p)
	assert(init(&p.r, {workers = 2, task_capacity = 2, io_capacity = 0}) == nil)
	assert(
		_scheduler_set_driver(
			&p.r.scheduler,
			{data = p, poll = budget_handoff_driver, interrupt = budget_handoff_interrupt},
		) ==
		.None,
	)
	p.pinned = {
		data   = p,
		resume = budget_handoff_pinned,
	}

	p.other = {
		data   = p,
		resume = budget_handoff_other,
	}

	assert(spawn(&p.r, &p.pinned) == nil)
	assert(spawn(&p.r, &p.other) == nil)
	assert(start(&p.r) == nil)
	s := &p.r.scheduler

	// The other worker finds the poll taken and the queued task pinned
	// elsewhere, so it parks behind the budget poll.
	parked := false

	for start := time.tick_now(); !parked && time.tick_since(start) < 5 * time.Second; {
		sync.lock(&s.mu)
		parked = s.idle == 1 && s.polling
		sync.unlock(&s.mu)
		time.sleep(100 * time.Microsecond)
	}

	assert(parked)
	sync.post(&p.release_budget)
	assert(sync.sema_wait_with_timeout(&p.second, 5 * time.Second))

	// The pinned callback now holds its worker. The parked one must poll.
	polling := false

	for start := time.tick_now(); !polling && time.tick_since(start) < 2 * time.Second; {
		sync.lock(&s.mu)
		polling = s.polling && s.idle == 0
		sync.unlock(&s.mu)
		time.sleep(time.Millisecond)
	}

	testing.expect(t, polling, "no worker polls while the pinned callback runs")
	sync.post(&p.release)
	shutdown(&p.r)
	testing.expect_value(t, join(&p.r), nil)
	testing.expect_value(t, destroy(&p.r), nil)
}

Teardown_Wait_Probe :: struct {
	r:       Runtime,
	task:    Task,
	until:   Deadline,
	cancels: int,
	started: sync.Sema,
	done:    sync.Sema,
}

// A cancelled task's on_cancel that arms a timer waits for it: the scheduler
// keeps its .Waiting instead of turning it into .Yield, so a 50 ms teardown
// costs a couple of calls, not a spin (docs/errors.md, section 5).
@(test)
cancelled_task_waits_for_its_teardown_timer :: proc(t: ^testing.T) {
	p := new(Teardown_Wait_Probe)
	defer free(p)
	assert(init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 2}) == nil)
	assert(start(&p.r) == nil)
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^Teardown_Wait_Probe)data
			sync.post(&p.started)
			return .Waiting
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			p := cast(^Teardown_Wait_Probe)data
			p.cancels += 1
			if p.until == {} {
				p.until = deadline_after(&p.r, 50 * time.Millisecond)
			}
			if sleep_until(&p.r, p.until) == .Pending {
				return .Waiting
			}
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^Teardown_Wait_Probe)data).done)},
	}
	assert(spawn(&p.r, &p.task) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.started, 5 * time.Second), "the task ran")
	began := time.tick_now()
	assert(cancel(&p.r, &p.task) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 5 * time.Second), "the teardown ended")
	took := time.tick_since(began)
	testing.expectf(t, p.cancels <= 3, "on_cancel ran %d times", p.cancels)
	testing.expectf(t, took >= 45 * time.Millisecond, "the teardown waited its timer: %v", took)
	shutdown(&p.r)
	testing.expect_value(t, join(&p.r), nil)
	testing.expect_value(t, destroy(&p.r), nil)
}

Temp_Probe :: struct {
	r:                Runtime,
	task:             Task,
	stopped:          sync.Sema,
	calls:            int,
	first, second:    rawptr,
	over:             mem.Allocator_Error,
	inside_after:     bool,
}

temp_probe_resume :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Temp_Probe)data
	p.calls += 1
	block, error := mem.alloc_bytes(1024, 16, context.temp_allocator)
	assert(error == nil)
	if p.calls == 1 {
		p.first = raw_data(block)
		_, p.over = mem.alloc_bytes(TEMP_PROBE_BYTES, 16, context.temp_allocator)
		return .Yield
	}
	p.second = raw_data(block)
	shutdown(&p.r)
	sync.post(&p.stopped)
	return .Done
}

TEMP_PROBE_BYTES :: 4096

// A callback's context.temp_allocator is its worker's fixed arena of
// Config.temp_bytes, taken from the runtime's allocator at init: more than it
// holds is refused, and it is empty again when the next callback runs.
@(test)
worker_temp_allocator_is_a_fixed_arena_emptied_per_callback :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	p := new(Temp_Probe)
	defer free(p)
	assert(init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 0, temp_bytes = TEMP_PROBE_BYTES}) == nil)
	defer destroy(&p.r)
	p.task = {
		data   = p,
		resume = temp_probe_resume,
	}
	assert(spawn(&p.r, &p.task) == nil)
	assert(start(&p.r) == nil)
	assert(sync.sema_wait_with_timeout(&p.stopped, 3 * time.Second))
	assert(join(&p.r) == nil)

	temp := p.r.scheduler.temp
	testing.expect_value(t, len(temp), TEMP_PROBE_BYTES)
	start := uintptr(raw_data(temp))
	testing.expect(t, uintptr(p.first) >= start && uintptr(p.first) < start + uintptr(len(temp)), "the temp block came from the worker's arena")
	testing.expect_value(t, p.over, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, p.second, p.first)
}

@(test)
scheduler_run_current_reports_not_started :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 2, io_capacity = 0}) == nil)
	defer destroy(&r)
	testing.expect_value(t, _scheduler_run_current(&r.scheduler), General_Error.Not_Started)
}

@(test)
scheduler_join_reports_not_started_before_start_and_not_stopping_after :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 2, io_capacity = 0}) == nil)
	defer destroy(&r)
	testing.expect_value(t, _scheduler_join(&r.scheduler), General_Error.Not_Started)
	assert(start(&r) == nil)
	testing.expect_value(t, _scheduler_join(&r.scheduler), General_Error.Not_Stopping)
}

@(test)
scheduler_set_driver_reports_invalid_driver_without_a_poll_or_an_interrupt :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 2, io_capacity = 0}) == nil)
	defer destroy(&r)
	testing.expect_value(t, _scheduler_set_driver(&r.scheduler, {}), General_Error.Invalid_Driver)
	testing.expect_value(t, _scheduler_set_driver(&r.scheduler, {poll = poll_budget_driver_poll}), General_Error.Invalid_Driver)
	testing.expect_value(t, _scheduler_set_driver(&r.scheduler, {interrupt = poll_budget_driver_interrupt}), General_Error.Invalid_Driver)
}

// A signal costs a system call: one per parked worker is enough, and a worker
// returning from its wait takes its count back.
@(test)
notify_signals_each_parked_worker_once :: proc(t: ^testing.T) {
	s: Scheduler
	notify_locked(&s)
	testing.expect_value(t, s.waking, 0)
	s.idle = 2
	notify_locked(&s)
	notify_locked(&s)
	testing.expect_value(t, s.waking, 2)
	notify_locked(&s)
	testing.expect_value(t, s.waking, 2)
}

BATCH_WORKERS :: 4
BATCH_ROUNDS :: 20

Batch_Probe :: struct {
	r:        Runtime,
	tasks:    [BATCH_WORKERS]Task,
	arrived:  int,
	missed:   int,
	finished: sync.Sema,
}

// Each task of a round stays in its callback until every task of the round
// is in one: only one worker each, all at once, lets the round end.
batch_resume :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Batch_Probe)data
	round := intrinsics.atomic_add(&p.arrived, 1) / BATCH_WORKERS
	started := time.tick_now()

	for intrinsics.atomic_load(&p.arrived) < (round + 1) * BATCH_WORKERS {
		if time.tick_since(started) > 5 * time.Second {
			intrinsics.atomic_add(&p.missed, 1)
			break
		}

		time.sleep(10 * time.Microsecond)
	}

	sync.post(&p.finished)
	return .Waiting
}

batch_parked :: proc(p: ^Batch_Probe, count: int) -> bool {
	for start := time.tick_now(); time.tick_since(start) < 5 * time.Second; {
		sync.lock(&p.r.scheduler.mu)
		parked := p.r.scheduler.idle == count
		sync.unlock(&p.r.scheduler.mu)

		if parked {
			return true
		}

		time.sleep(100 * time.Microsecond)
	}

	return false
}

// Wakes published together while every worker is parked reach every worker:
// the signals one per parked worker lose none of them.
@(test)
a_batch_of_wakes_reaches_every_parked_worker :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	p := new(Batch_Probe)
	defer free(p)
	assert(init(&p.r, {workers = BATCH_WORKERS, task_capacity = BATCH_WORKERS, io_capacity = 0}) == nil)

	for &task in p.tasks {
		task = {
			data   = p,
			resume = batch_resume,
		}
		assert(register(&p.r, &task) == nil)
	}

	assert(start(&p.r) == nil)

	for _ in 0 ..< BATCH_ROUNDS {
		if !testing.expect(t, batch_parked(p, BATCH_WORKERS), "the workers never parked") {
			break
		}

		for &task in p.tasks {
			assert(wake(&p.r, &task))
		}

		for _ in p.tasks {
			assert(sync.sema_wait_with_timeout(&p.finished, 10 * time.Second))
		}
	}

	testing.expect_value(t, intrinsics.atomic_load(&p.missed), 0)
	shutdown(&p.r)
	testing.expect_value(t, join(&p.r), nil)
	testing.expect_value(t, destroy(&p.r), nil)
}

Woken_Probe :: struct {
	r:                   Runtime,
	waker, woken:        Task,
	waker_runs, woken_runs: int,
	stopped:             sync.Sema,
}

WOKEN_RUNS :: 100

// A task that keeps itself runnable and wakes another each time does not
// starve that task: the woken one runs between its yields.
@(test)
a_task_woken_by_a_running_task_is_not_starved :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)

	for workers in 1 ..= 2 {
		p := new(Woken_Probe)
		defer free(p)
		assert(init(&p.r, {workers = workers, task_capacity = 2, io_capacity = 0}) == nil)
		p.waker = {
			data = p,
			resume = proc(data: rawptr) -> Resume_Result {
				p := cast(^Woken_Probe)data
				p.waker_runs += 1
				if intrinsics.atomic_load(&p.woken_runs) >= WOKEN_RUNS ||
				   p.waker_runs >= 100 * WOKEN_RUNS {
					sync.post(&p.stopped)
					return .Done
				}
				assert(wake(&p.r, &p.woken))
				return .Yield
			},
		}
		p.woken = {
			data = p,
			resume = proc(data: rawptr) -> Resume_Result {
				p := cast(^Woken_Probe)data
				intrinsics.atomic_add(&p.woken_runs, 1)
				return .Waiting
			},
		}
		assert(register(&p.r, &p.woken) == nil)
		assert(spawn(&p.r, &p.waker) == nil)
		assert(start(&p.r) == nil)
		testing.expect(t, sync.sema_wait_with_timeout(&p.stopped, 10 * time.Second))
		testing.expectf(
			t,
			intrinsics.atomic_load(&p.woken_runs) >= WOKEN_RUNS,
			"%d workers: the woken task ran %d times in %d yields",
			workers,
			p.woken_runs,
			p.waker_runs,
		)
		shutdown(&p.r)
		testing.expect_value(t, join(&p.r), nil)
		testing.expect_value(t, destroy(&p.r), nil)
	}
}

Drain_Probe :: struct {
	r:       Runtime,
	tasks:   [8]Task,
	parked:  sync.Sema,
	cancels: int,
	done:    int,
}

// Shutdown with every worker parked and every task waiting: each task runs
// its on_cancel and on_done, and join returns.
@(test)
shutdown_drains_waiting_tasks_while_every_worker_is_parked :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	p := new(Drain_Probe)
	defer free(p)
	assert(init(&p.r, {workers = 4, task_capacity = len(p.tasks), io_capacity = 0}) == nil)

	for &task in p.tasks {
		task = {
			data = p,
			resume = proc(data: rawptr) -> Resume_Result {
				sync.post(&(cast(^Drain_Probe)data).parked)
				return .Waiting
			},
			on_cancel = proc(data: rawptr) -> Resume_Result {
				intrinsics.atomic_add(&(cast(^Drain_Probe)data).cancels, 1)
				return .Done
			},
			on_done = proc(data: rawptr) {
				intrinsics.atomic_add(&(cast(^Drain_Probe)data).done, 1)
			},
		}
		assert(spawn(&p.r, &task) == nil)
	}

	assert(start(&p.r) == nil)

	for _ in p.tasks {
		assert(sync.sema_wait_with_timeout(&p.parked, 5 * time.Second))
	}

	parked := false

	for start := time.tick_now(); !parked && time.tick_since(start) < 5 * time.Second; {
		sync.lock(&p.r.scheduler.mu)
		parked = p.r.scheduler.idle == 4
		sync.unlock(&p.r.scheduler.mu)
		time.sleep(100 * time.Microsecond)
	}

	testing.expect(t, parked, "the workers never parked")
	shutdown(&p.r)
	testing.expect_value(t, join(&p.r), nil)
	testing.expect_value(t, p.cancels, len(p.tasks))
	testing.expect_value(t, p.done, len(p.tasks))
	testing.expect_value(t, destroy(&p.r), nil)
}
