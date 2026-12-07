package async_test

import "base:intrinsics"
import "base:runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import rt "shared:async/runtime"

@(test)
tasks_coalesce_wakes_yield_fairly_and_release_capacity :: proc(t: ^testing.T) {
	r: async.Runtime
	testing.expect_value(t, async.init(&r, {workers = 1, task_capacity = 2, io_capacity = 0}), nil)
	defer async.destroy(&r)
	State :: struct {
		calls: int,
	}

	states: [2]State
	tasks: [2]async.Task

	for &task, i in tasks {
		task = {
			data = &states[i],
			resume = proc(p: rawptr) -> async.Resume_Result {
				s := cast(^State)p
				s.calls += 1
				return .Yield if s.calls < 100 else .Done
			},
		}

		testing.expect_value(t, async.register(&r, &task), nil)
		for _ in 0 ..< 100 {
			testing.expect(t, async.wake(&r, &task))
		}
	}

	extra := async.Task {
		resume = tasks[0].resume,
	}

	testing.expect_value(t, async.register(&r, &extra), .Capacity)
	testing.expect_value(t, async.start(&r), nil)
	testing.expect_value(t, async.wait_idle(&r), nil)

	for &task, i in tasks {
		testing.expect_value(t, states[i].calls, 100)
		state, err := async.task_state(&r, &task)
		testing.expect_value(t, err, nil)
		testing.expect_value(t, state, .Done)
		testing.expect_value(t, async.unregister(&r, &task), nil)
	}

	testing.expect_value(t, async.register(&r, &extra), nil)
	async.unregister(&r, &extra)
}

@(test)
concurrent_wakes_never_overlap_a_task :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	async.init(&r, {workers = 4, task_capacity = 1, io_capacity = 0})
	defer async.destroy(&r)
	State :: struct {
		entered, release:       sync.Sema,
		calls, active, overlap: int,
	}

	v: State
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			if intrinsics.atomic_add(&v.active, 1) != 0 {
				intrinsics.atomic_add(&v.overlap, 1)
			}
			call := intrinsics.atomic_add(&v.calls, 1) + 1

			if call == 1 {
				sync.post(&v.entered)
				assert(sync.sema_wait_with_timeout(&v.release, 2 * time.Second))
			}

			intrinsics.atomic_sub(&v.active, 1)
			return .Waiting if call == 1 else .Done
		},
	}

	async.spawn(&r, &task)
	async.start(&r)
	assert(sync.sema_wait_with_timeout(&v.entered, 2 * time.Second))
	handles: [4]^thread.Thread
	for &h in handles {
		h = thread.create_and_start_with_poly_data2(&r, &task, proc(r: ^async.Runtime, t: ^async.Task) {
			for _ in 0 ..< 1000 {
				assert(async.wake(r, t))
			}
		})
	}
	testing.expect_value(t, async.reserve(&r, {32, 0}), nil)
	for h in handles {
		thread.destroy(h)
	}
	testing.expect_value(t, async.unregister(&r, &task), .Task_Busy)
	sync.post(&v.release)
	async.wait_idle(&r)
	testing.expect_value(t, v.calls, 2)
	testing.expect_value(t, v.overlap, 0)
}

@(test)
cancel_waiting_task_invokes_cleanup_once_without_resuming :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 0})
	defer async.destroy(&r)
	State :: struct {
		calls, done: int,
	}

	v: State
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			intrinsics.atomic_add(&(cast(^State)p).calls, 1)
			return .Waiting
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_add(&(cast(^State)p).done, 1)},
	}

	async.spawn(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	async.cancel(&r, &task)
	async.wait_idle(&r)
	testing.expect_value(t, v.calls, 1)
	testing.expect_value(t, v.done, 1)
	testing.expect_value(t, async.cancel(&r, &task), .Not_Registered)
}

@(test)
run_uses_the_calling_thread_and_shutdown_cannot_self_join :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0})
	defer async.destroy(&r)
	State :: struct {
		r:          ^async.Runtime,
		thread_id:  int,
		join_error: async.Runtime_Error,
	}

	v := State {
		r = &r,
	}

	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			v.thread_id = sync.current_thread_id()
			async.shutdown(v.r)
			v.join_error = async.join(v.r)
			return .Done
		},
	}

	async.spawn(&r, &task)
	testing.expect_value(t, async.run(&r), nil)
	testing.expect_value(t, v.thread_id, sync.current_thread_id())
	testing.expect_value(t, v.join_error, .Would_Deadlock)
}

@(test)
destroy_before_start_disposes_registered_tasks :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0})
	done := 0
	task := async.Task {
		data = &done,
		resume = proc(_: rawptr) -> async.Resume_Result {panic("must not execute")},
		on_done = proc(p: rawptr) {(cast(^int)p)^ += 1},
	}

	async.spawn(&r, &task)
	testing.expect_value(t, async.destroy(&r), nil)
	testing.expect_value(t, done, 1)
	testing.expect_value(t, async.destroy(&r), .Not_Initialized)
}

@(test)
allocation_failure_returns_an_error_and_runtime_can_be_retried :: proc(t: ^testing.T) {
	allocator := runtime.nil_allocator()
	r: async.Runtime
	err := async.init(&r, {workers = 1, task_capacity = 4, io_capacity = 0, allocator = allocator})
	testing.expect_value(t, err, .Out_Of_Memory)
	testing.expect_value(t, async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}), nil)
	testing.expect_value(t, async.destroy(&r), nil)
}

@(test)
cleanup_cannot_join_or_destroy_its_own_worker :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0})
	defer async.destroy(&r)
	State :: struct {
		r:                                     ^async.Runtime,
		join_error, idle_error, destroy_error: async.Runtime_Error,
	}

	v := State {
		r = &r,
	}

	task := async.Task {
		data = &v,
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
		on_done = proc(p: rawptr) {
			v := cast(^State)p
			v.join_error = async.join(v.r)
			v.idle_error = async.wait_idle(v.r)
			v.destroy_error = async.destroy(v.r)
		},
	}

	async.spawn(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, v.join_error, .Would_Deadlock)
	testing.expect_value(t, v.idle_error, .Would_Deadlock)
	testing.expect_value(t, v.destroy_error, .Would_Deadlock)
}

@(test)
terminal_disposer_can_free_task_storage_on_a_worker :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 0})
	defer async.destroy(&r)
	Owned :: struct {
		task: async.Task,
		done: ^sync.Sema,
	}

	done: sync.Sema
	owned := new(Owned, runtime.heap_allocator())
	owned.done = &done
	owned.task = {
		data = owned,
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
		on_done = proc(p: rawptr) {
			owned := cast(^Owned)p
			done := owned.done
			free(owned, runtime.heap_allocator())
			sync.post(done)
		},
	}

	async.spawn(&r, &owned.task)
	async.start(&r)
	testing.expect(t, sync.sema_wait_with_timeout(&done, 2 * time.Second))
	async.wait_idle(&r)
}

@(test)
destroy_before_start_closes_admission_and_rejects_reentrant_cleanup_waits :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 2, io_capacity = 0})
	State :: struct {
		r:                                         ^async.Runtime,
		extra:                                     async.Task,
		register_error, join_error, destroy_error: async.Runtime_Error,
	}

	v := State {
		r = &r,
		extra = {resume = proc(_: rawptr) -> async.Resume_Result {return .Done}},
	}

	task := async.Task {
		data = &v,
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
		on_done = proc(p: rawptr) {
			v := cast(^State)p
			v.register_error = async.register(v.r, &v.extra)
			v.join_error = async.join(v.r)
			// Only attempt reentrant destruction once admission is correctly closed.
			if v.register_error == .Stopping {
				v.destroy_error = async.destroy(v.r)
			}
		},
	}

	async.register(&r, &task)
	testing.expect_value(t, async.destroy(&r), nil)
	testing.expect_value(t, v.register_error, .Stopping)
	testing.expect_value(t, v.join_error, .Would_Deadlock)
	testing.expect_value(t, v.destroy_error, .Would_Deadlock)
}

Affinity_Probe :: struct {
	task:                                    async.Task,
	entered, release:                        ^sync.Sema,
	owner, calls, cancels, done, done_owner: int,
}

affinity_probe_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Affinity_Probe)p
	id, error := async.pin_current_task()
	assert(error == nil && async.is_current_task(&s.task))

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
	testing.expect_value(t, error, .Wrong_Task)
	r: async.Runtime
	assert(async.init(&r, {workers = 4, task_capacity = 4, io_capacity = 0}) == nil)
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

		assert(async.spawn(&r, &s.task) == nil)
	}

	assert(async.start(&r) == nil)
	for _ in states {
		assert(sync.sema_wait_with_timeout(&entered, 2 * time.Second))
	}
	assert(async.reserve(&r, {tasks = 16, io = 0}) == nil)
	for _ in states {
		sync.post(&release)
	}
	assert(async.wait_idle(&r) == nil)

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
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 0}) == nil)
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

	assert(async.spawn(&r, &s.task) == nil)
	assert(async.start(&r) == nil)
	assert(sync.sema_wait_with_timeout(&entered, 2 * time.Second))
	assert(async.cancel(&r, &s.task) == nil)
	assert(async.cancel(&r, &s.task) == nil)
	sync.post(&release)
	assert(async.wait_idle(&r) == nil)
	testing.expect_value(t, s.calls, 1)
	testing.expect_value(t, s.cancels, 3)
	testing.expect_value(t, s.done, 1)
	testing.expect_value(t, s.done_owner, s.owner)
}

@(test)
affinity_shutdown_drains_parked_owner_without_an_extra_worker :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 0}) == nil)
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

	assert(async.spawn(&r, &s.task) == nil)
	assert(async.start(&r) == nil)
	assert(async.wait_idle(&r) == nil)
	async.shutdown(&r)
	assert(async.join(&r) == nil)
	testing.expect_value(t, s.calls, 1)
	testing.expect_value(t, s.cancels, 3)
	testing.expect_value(t, s.done, 1)
	testing.expect_value(t, s.done_owner, s.owner)
}

POLLER_TIMER :: 50 * time.Millisecond
POLLER_CALLBACK :: 500 * time.Millisecond

Poller_Probe :: struct {
	r:                      async.Runtime,
	slow, timer:            async.Task,
	deadline:               async.Deadline,
	armed, resumed, left:   time.Tick,
	entered, finished:      sync.Sema,
	timer_calls, completed: int,
}

// B: arms a 50 ms timer on its first resume and finishes on its second.
poller_timer_resume :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Poller_Probe)data
	p.timer_calls += 1

	if p.timer_calls == 1 {
		p.armed = time.tick_now()
		p.deadline = async.deadline_after(&p.r, POLLER_TIMER)
		assert(async.sleep_until(&p.r, p.deadline) == .Pending)
		return .Waiting
	}

	p.resumed = time.tick_now()
	intrinsics.atomic_add(&p.completed, 1)
	sync.post(&p.finished)

	return .Done
}

// A: occupies the only worker for 500 ms without returning to the scheduler.
poller_slow_resume :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Poller_Probe)data
	sync.post(&p.entered)
	time.sleep(POLLER_CALLBACK)
	p.left = time.tick_now()
	intrinsics.atomic_add(&p.completed, 1)

	return .Done
}

// Returns how long after arming the timer task became Queued, sampling the
// scheduler state from outside until the limit.
poller_ready_after :: proc(p: ^Poller_Probe, limit: time.Duration) -> (time.Duration, bool) {
	for time.tick_since(p.armed) < limit {
		state, error := async.task_state(&p.r, &p.timer)
		assert(error == nil)
		if state == .Queued {
			return time.tick_since(p.armed), true
		}
		time.sleep(time.Millisecond)
	}

	return 0, false
}

poller_run :: proc(t: ^testing.T, dedicated: bool) {
	p := new(Poller_Probe)
	defer free(p)
	config := async.Config {
		workers          = 1,
		task_capacity    = 2,
		io_capacity      = 1,
		dedicated_poller = dedicated,
	}

	assert(async.init(&p.r, config) == nil)
	p.timer = {
		data   = p,
		resume = poller_timer_resume,
	}

	p.slow = {
		data   = p,
		resume = poller_slow_resume,
	}

	// FIFO on one worker: B arms its timer, then A blocks the worker.
	assert(async.spawn(&p.r, &p.timer) == nil)
	assert(async.spawn(&p.r, &p.slow) == nil)
	assert(async.start(&p.r) == nil)
	assert(sync.sema_wait_with_timeout(&p.entered, 2 * time.Second))

	if dedicated {
		// The poller publishes B at its deadline, long before A returns.
		after, ready := poller_ready_after(p, POLLER_CALLBACK / 2)
		testing.expect(t, ready)
		testing.expectf(t, after >= POLLER_TIMER - 2 * time.Millisecond, "timer task ready after %v", after)
		testing.expectf(t, after < POLLER_CALLBACK / 2, "timer task ready after %v", after)
	} else {
		// Workers poll only between callbacks: B stays Waiting past its deadline.
		_, ready := poller_ready_after(p, POLLER_CALLBACK / 2)
		testing.expect(t, !ready)
	}

	// wait_idle does not cover a task that is still waiting for its timer.
	assert(sync.sema_wait_with_timeout(&p.finished, 5 * time.Second))
	assert(async.wait_idle(&p.r) == nil)
	testing.expect_value(t, intrinsics.atomic_load(&p.completed), 2)
	testing.expect_value(t, p.timer_calls, 2)
	// Ready is not running: B still needed the worker that A held.
	testing.expect(t, time.tick_diff(p.left, p.resumed) >= 0)
	testing.expect(t, time.tick_diff(p.armed, p.resumed) >= POLLER_CALLBACK - 50 * time.Millisecond)
	async.shutdown(&p.r)
	testing.expect_value(t, async.join(&p.r), nil)
	testing.expect_value(t, async.destroy(&p.r), nil)
}

@(test)
dedicated_poller_readies_a_timer_while_the_only_worker_is_in_a_callback :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	poller_run(t, true)
}

@(test)
without_a_dedicated_poller_a_timer_waits_for_the_callback_to_return :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	poller_run(t, false)
}

Poller_Echo :: struct {
	r:        async.Runtime,
	task:     async.Task,
	runs:     int,
	finished: sync.Sema,
}

// A dedicated poller starts, idles, wakes workers and stops with several
// workers, and under run() where the caller is one of them.
@(test)
dedicated_poller_starts_and_stops_with_background_and_foreground_workers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)

	for foreground in ([2]bool{false, true}) {
		p := new(Poller_Echo)
		defer free(p)
		assert(
			async.init(&p.r, {workers = 3, task_capacity = 1, io_capacity = 4, dedicated_poller = true}) == nil,
		)
		p.task = {
			data = p,
			resume = proc(data: rawptr) -> async.Resume_Result {
				p := cast(^Poller_Echo)data
				p.runs += 1

				if p.runs <= 20 {
					error := async.sleep_until(&p.r, async.deadline_after(&p.r, time.Millisecond))
					return .Waiting if error == .Pending else .Yield
				}

				// Stop before reporting: the test joins as soon as it hears.
				async.shutdown(&p.r)
				sync.post(&p.finished)

				return .Done
			},
		}

		assert(async.spawn(&p.r, &p.task) == nil)

		if foreground {
			testing.expect_value(t, async.run(&p.r), nil)
		} else {
			assert(async.start(&p.r) == nil)
			assert(sync.sema_wait_with_timeout(&p.finished, 5 * time.Second))
			testing.expect_value(t, async.join(&p.r), nil)
		}

		testing.expect_value(t, p.runs, 21)
		testing.expect_value(t, async.destroy(&p.r), nil)
	}
}

Far_Deadline_Probe :: struct {
	r:             async.Runtime,
	sleeper, tick: async.Task,
	parked, woke:  sync.Sema,
	tick_calls:    int,
	cancelled:     bool,
}

// A task that uses "never" as its deadline parks; it must not stop the runtime.
@(test)
far_future_deadline_parks_its_task_without_stopping_the_runtime :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	p := new(Far_Deadline_Probe)
	defer free(p)
	assert(async.init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 1}) == nil)
	p.sleeper = {
		data = p,
		resume = proc(data: rawptr) -> async.Resume_Result {
			p := cast(^Far_Deadline_Probe)data
			error := async.sleep_until(&p.r, async.deadline_after(&p.r, max(time.Duration)))

			if error == .Pending {
				sync.post(&p.parked)
				return .Waiting
			}

			return .Done
		},
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			intrinsics.atomic_store(&(cast(^Far_Deadline_Probe)data).cancelled, true)
			return .Done
		},
	}

	// A short timer on the same reactor still fires afterwards.
	p.tick = {
		data = p,
		resume = proc(data: rawptr) -> async.Resume_Result {
			p := cast(^Far_Deadline_Probe)data
			p.tick_calls += 1

			if p.tick_calls == 1 {
				assert(async.sleep_until(&p.r, async.deadline_after(&p.r, 20 * time.Millisecond)) == .Pending)
				return .Waiting
			}

			sync.post(&p.woke)

			return .Done
		},
	}

	assert(async.spawn(&p.r, &p.sleeper) == nil)
	assert(async.start(&p.r) == nil)
	assert(sync.sema_wait_with_timeout(&p.parked, 30 * time.Second))
	assert(async.wait_idle(&p.r) == nil)

	// The worker is about to block in a poll whose timeout is the far deadline:
	// the scheduler sets poll_blocked, under its lock, just before the driver's
	// poll (30 s is a hang guard).
	entered := false
	for began := time.tick_now(); !entered && time.tick_since(began) < 30 * time.Second; {
		sync.lock(&p.r.scheduler.mu)
		entered = p.r.scheduler.poll_blocked
		sync.unlock(&p.r.scheduler.mu)
		if !entered {
			time.sleep(time.Millisecond)
		}
	}
	testing.expect(t, entered, "a worker blocked in the poll")
	// The flag is set just before the poll call. A worker still entering it is
	// not a failure: the spawn's wake reaches it either way, so this window
	// cannot fail by speed; it only makes the blocked case the likely one.
	time.sleep(50 * time.Millisecond)
	testing.expect_value(t, async.spawn(&p.r, &p.tick), nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.woke, 30 * time.Second))
	state, error := async.task_state(&p.r, &p.sleeper)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, state, async.Task_State.Waiting)
	testing.expect(t, !intrinsics.atomic_load(&p.cancelled))
	async.shutdown(&p.r)
	testing.expect_value(t, async.join(&p.r), nil)
	testing.expect_value(t, async.destroy(&p.r), nil)
}

Expiry_Probe :: struct {
	r:        async.Runtime,
	task:     async.Task,
	socket:   async.Datagram_Socket,
	deadline: async.Deadline,
	buffer:   [16]u8,
	phase:    int,
	results:  [4]async.Runtime_Error,
	finished: sync.Sema,
}

// One expired wait reports one Timeout. The operation after it starts clean.
@(test)
socket_timeout_is_reported_once_and_does_not_fail_the_next_operation :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := new(Expiry_Probe)
	defer free(p)
	assert(async.init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> async.Resume_Result {
			p := cast(^Expiry_Probe)data

			if p.phase == 0 {
				// A deadline that is not from this runtime's clock is refused.
				_, _, error := rt.receive_udp(p.socket, p.buffer[:], async.Deadline{at = 5})
				p.results[0] = error
				p.deadline = async.deadline_after(&p.r, 30 * time.Millisecond)
				p.phase = 1
			}

			if p.phase == 1 {
				_, _, error := rt.receive_udp(p.socket, p.buffer[:], p.deadline)
				if error == .Pending {
					return .Waiting
				}
				p.results[1] = error
				p.phase = 2
			}

			// No datagram ever arrives: with no deadline these can only wait.
			for index in 2 ..< 4 {
				_, _, error := rt.receive_udp(p.socket, p.buffer[:])
				p.results[index] = error
			}

			sync.post(&p.finished)

			return .Done
		},
	}

	assert(async.register(&p.r, &p.task) == nil)
	bound: async.Runtime_Error
	p.socket, bound = rt.bind_udp(&p.r, &p.task, {net.IP4_Loopback, 0})
	assert(bound == nil)
	assert(async.wake(&p.r, &p.task))
	assert(async.start(&p.r) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.finished, 5 * time.Second))
	assert(async.wait_idle(&p.r) == nil)
	testing.expect_value(t, p.results[0], async.General_Error.Invalid_Config)
	testing.expect_value(t, p.results[1], .Deadline_Exceeded)
	testing.expect_value(t, p.results[2], .Pending)
	testing.expect_value(t, p.results[3], .Pending)
	testing.expect_value(t, async.destroy(&p.r), nil)
}
