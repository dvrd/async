package async_test

import async "shared:async"
import "core:sync"
import "core:testing"
import "core:time"

Affinity_Probe :: struct {
	task:                                    async.Task,
	entered, release:                        ^sync.Sema,
	owner, calls, cancels, done, done_owner: int,
}

affinity_probe_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Affinity_Probe)p
	id, error := async.pin_current_task()
	assert(error.kind == .None && async.is_current_task(&s.task))

	if s.owner == 0 {
		s.owner = id

		if s.entered != nil {
			sync.post(s.entered)
			assert(sync.sema_wait_with_timeout(s.release, 2 * time.Second))
		}
	}

	assert(id == s.owner && id == sync.current_thread_id())
	s.calls += 1

	return .Done if s.calls == 100 else .Yield
}

affinity_probe_cancel :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Affinity_Probe)p
	assert(sync.current_thread_id() == s.owner && async.is_current_task(&s.task))
	s.cancels += 1

	return .Done if s.cancels == 3 else .Yield
}

affinity_probe_done :: proc(p: rawptr) {
	s := cast(^Affinity_Probe)p
	s.done += 1
	s.done_owner = sync.current_thread_id()
}

@(test)
affinity_pins_whole_tasks_to_four_existing_workers_across_yields_and_growth :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	_, error := async.pin_current_task()
	testing.expect_value(t, error.kind, .Wrong_Task)
	r: async.Runtime
	assert(async.init(&r, {workers = 4, task_capacity = 4, io_capacity = 0}).kind == .None)
	defer async.destroy(&r)
	entered, release: sync.Sema
	states: [4]Affinity_Probe

	for &s in states {
		s.entered, s.release = &entered, &release
		s.task = {
			data    = &s,
			resume  = affinity_probe_resume,
			on_done = affinity_probe_done,
		}

		assert(async.spawn(&r, &s.task).kind == .None)
	}

	assert(async.start(&r).kind == .None)
	for _ in states {
		assert(sync.sema_wait_with_timeout(&entered, 2 * time.Second))
	}
	assert(async.reserve(&r, {tasks = 16, io = 0}).kind == .None)
	for _ in states {
		sync.post(&release)
	}
	assert(async.wait_idle(&r).kind == .None)

	for s, i in states {
		testing.expect_value(t, s.calls, 100)
		testing.expect_value(t, s.done, 1)
		testing.expect_value(t, s.done_owner, s.owner)
		for other in states[:i] {
			testing.expect(t, s.owner != other.owner)
		}
	}
}

@(test)
affinity_cancel_during_callback_drains_on_owner_before_done :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 0}).kind == .None)
	defer async.destroy(&r)
	entered, release: sync.Sema
	s := Affinity_Probe {
		entered = &entered,
		release = &release,
	}

	s.task = {
		data      = &s,
		resume    = affinity_probe_resume,
		on_cancel = affinity_probe_cancel,
		on_done   = affinity_probe_done,
	}

	assert(async.spawn(&r, &s.task).kind == .None)
	assert(async.start(&r).kind == .None)
	assert(sync.sema_wait_with_timeout(&entered, 2 * time.Second))
	assert(async.cancel(&r, &s.task).kind == .None)
	assert(async.cancel(&r, &s.task).kind == .None)
	sync.post(&release)
	assert(async.wait_idle(&r).kind == .None)
	testing.expect_value(t, s.calls, 1)
	testing.expect_value(t, s.cancels, 3)
	testing.expect_value(t, s.done, 1)
	testing.expect_value(t, s.done_owner, s.owner)
}

@(test)
affinity_shutdown_drains_parked_owner_without_an_extra_worker :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 0}).kind == .None)
	defer async.destroy(&r)
	s: Affinity_Probe
	s.task = {
		data = &s,
		on_cancel = affinity_probe_cancel,
		on_done = affinity_probe_done,
		resume = proc(p: rawptr) -> async.Resume_Result {
			s := cast(^Affinity_Probe)p
			s.owner, _ = async.pin_current_task()
			s.calls += 1
			return .Waiting
		},
	}

	assert(async.spawn(&r, &s.task).kind == .None)
	assert(async.start(&r).kind == .None)
	assert(async.wait_idle(&r).kind == .None)
	async.shutdown(&r)
	assert(async.join(&r).kind == .None)
	testing.expect_value(t, s.calls, 1)
	testing.expect_value(t, s.cancels, 3)
	testing.expect_value(t, s.done, 1)
	testing.expect_value(t, s.done_owner, s.owner)
}
