package async_test

import async "shared:async"
import "base:intrinsics"
import "core:sync"
import "core:testing"
import "core:time"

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
		assert(async.sleep_until(&p.r, p.deadline).kind == .Pending)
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
		assert(error.kind == .None)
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

	assert(async.init(&p.r, config).kind == .None)
	p.timer = {
		data   = p,
		resume = poller_timer_resume,
	}

	p.slow = {
		data   = p,
		resume = poller_slow_resume,
	}

	// FIFO on one worker: B arms its timer, then A blocks the worker.
	assert(async.spawn(&p.r, &p.timer).kind == .None)
	assert(async.spawn(&p.r, &p.slow).kind == .None)
	assert(async.start(&p.r).kind == .None)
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
	assert(async.wait_idle(&p.r).kind == .None)
	testing.expect_value(t, intrinsics.atomic_load(&p.completed), 2)
	testing.expect_value(t, p.timer_calls, 2)
	// Ready is not running: B still needed the worker that A held.
	testing.expect(t, time.tick_diff(p.left, p.resumed) >= 0)
	testing.expect(t, time.tick_diff(p.armed, p.resumed) >= POLLER_CALLBACK - 50 * time.Millisecond)
	async.shutdown(&p.r)
	testing.expect_value(t, async.join(&p.r).kind, .None)
	testing.expect_value(t, async.destroy(&p.r).kind, .None)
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
			async.init(&p.r, {workers = 3, task_capacity = 1, io_capacity = 4, dedicated_poller = true}).kind == .None,
		)
		p.task = {
			data = p,
			resume = proc(data: rawptr) -> async.Resume_Result {
				p := cast(^Poller_Echo)data
				p.runs += 1

				if p.runs <= 20 {
					error := async.sleep_until(&p.r, async.deadline_after(&p.r, time.Millisecond))
					return .Waiting if error.kind == .Pending else .Yield
				}

				// Stop before reporting: the test joins as soon as it hears.
				async.shutdown(&p.r)
				sync.post(&p.finished)

				return .Done
			},
		}

		assert(async.spawn(&p.r, &p.task).kind == .None)

		if foreground {
			testing.expect_value(t, async.run(&p.r).kind, .None)
		} else {
			assert(async.start(&p.r).kind == .None)
			assert(sync.sema_wait_with_timeout(&p.finished, 5 * time.Second))
			testing.expect_value(t, async.join(&p.r).kind, .None)
		}

		testing.expect_value(t, p.runs, 21)
		testing.expect_value(t, async.destroy(&p.r).kind, .None)
	}
}
