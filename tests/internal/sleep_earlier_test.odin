#+build darwin,linux
package async

import "base:intrinsics"
import "core:sync"
import "core:testing"
import "core:time"

@(test)
composed_timer_preserves_earlier_cutoff_and_io_state :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer destroy(&r)
	task, other: Task
	task.io_head, other.io_head = -1, -1
	first := reactor_now(&r.reactor) + i64(time.Hour)
	assert(reactor_sleep(&r.reactor, &task, first, true).kind == .Pending)
	assert(reactor_sleep(&r.reactor, &other, first + 100, true).kind == .Pending)
	slot := r.reactor.slots[0]
	testing.expect_value(t, reactor_sleep(&r.reactor, &task, first + 1, true).kind, .Pending)
	testing.expect_value(t, task.timer_deadline, first)
	testing.expect_value(t, r.reactor.timers, &other)
	testing.expect_value(t, reactor_sleep(&r.reactor, &task, first - 1, true).kind, .Pending)
	testing.expect_value(t, task.timer_deadline, first - 1)
	testing.expect_value(t, r.reactor.timers, &task)
	testing.expect_value(t, r.reactor.slots[0], slot)
	// Existing replacement semantics remain available explicitly.
	assert(reactor_sleep(&r.reactor, &task, first + 50).kind == .Pending)
	testing.expect_value(t, task.timer_deadline, first + 50)
	reactor_prepare_task(&r.reactor, &task)
	testing.expect(t, !task.timer_active)
	testing.expect_value(t, r.reactor.timers, &other)
}

@(test)
composed_timer_validates_owner_epoch_cancellation_and_backend :: proc(t: ^testing.T) {
	r, cpu: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer destroy(&r)
	assert(init(&cpu, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	defer destroy(&cpu)
	testing.expect_value(t, sleep_until_earlier(&r, deadline_after(&r, time.Hour)).kind, .Wrong_Task)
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
	testing.expect_value(t, sleep_until_earlier(&r, deadline).kind, .Pending)
	original := task.timer_deadline
	testing.expect_value(t, sleep_until_earlier(&r, deadline_after(&cpu, time.Hour)).kind, .Invalid_Config)
	testing.expect_value(t, task.timer_deadline, original)
	testing.expect_value(t, sleep_until_earlier(&r, {epoch = r.epoch, at = 0}).kind, .None)
	intrinsics.atomic_store(&task.cancel_requested, true)
	testing.expect_value(t, sleep_until_earlier(&r, deadline).kind, .Cancelled)
	intrinsics.atomic_store(&task.cancel_requested, false)
	task.owner = &cpu.scheduler
	testing.expect_value(t, sleep_until_earlier(&cpu, deadline_after(&cpu, time.Hour)).kind, .Unsupported)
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
		assert(sleep_until_earlier(&p.r, p.early).kind == .Pending)
		assert(sleep_until_earlier(&p.r, p.later).kind == .Pending)
		p.phase = 1
		return .Waiting
	}

	if p.phase == 1 {
		p.first_tick = time.tick_now()
		assert(deadline_after(&p.r, 0).at >= p.early.at)
		p.early = deadline_after(&p.r, 20 * time.Millisecond)
		assert(sleep_until_earlier(&p.r, p.early).kind == .Pending)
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
	assert(init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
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

	assert(register(&p.r, &p.task).kind == .None)
	assert(wake(&p.r, &p.task))
	assert(start(&p.r).kind == .None)
	completed := sync.sema_wait_with_timeout(&p.done, 2 * time.Second)

	if !completed {
		shutdown(&p.r)
	}

	assert(join(&p.r).kind == .None)
	testing.expect(t, completed, "Later operation timer extended the protocol cutoff")
	testing.expect_value(t, p.phase, 2)
	testing.expect(t, time.tick_diff(p.first_tick, p.second_tick) > 0)
}
