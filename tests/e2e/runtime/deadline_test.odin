package async_test

import async "shared:async"
import "base:intrinsics"
import "core:sync"
import "core:testing"
import "core:time"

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
	testing.set_fail_timeout(t, 10 * time.Second)
	p := new(Far_Deadline_Probe)
	defer free(p)
	assert(async.init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 1}).kind == .None)
	p.sleeper = {
		data = p,
		resume = proc(data: rawptr) -> async.Resume_Result {
			p := cast(^Far_Deadline_Probe)data
			error := async.sleep_until(&p.r, async.deadline_after(&p.r, max(time.Duration)))

			if error.kind == .Pending {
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
				assert(async.sleep_until(&p.r, async.deadline_after(&p.r, 20 * time.Millisecond)).kind == .Pending)
				return .Waiting
			}

			sync.post(&p.woke)

			return .Done
		},
	}

	assert(async.spawn(&p.r, &p.sleeper).kind == .None)
	assert(async.start(&p.r).kind == .None)
	assert(sync.sema_wait_with_timeout(&p.parked, 2 * time.Second))
	assert(async.wait_idle(&p.r).kind == .None)

	// The worker is now in a blocking poll whose timeout is the far deadline.
	time.sleep(50 * time.Millisecond)
	testing.expect_value(t, async.spawn(&p.r, &p.tick).kind, async.Error_Kind.None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.woke, 2 * time.Second))
	state, error := async.task_state(&p.r, &p.sleeper)
	testing.expect_value(t, error.kind, async.Error_Kind.None)
	testing.expect_value(t, state, async.Task_State.Waiting)
	testing.expect(t, !intrinsics.atomic_load(&p.cancelled))
	async.shutdown(&p.r)
	testing.expect_value(t, async.join(&p.r).kind, async.Error_Kind.None)
	testing.expect_value(t, async.destroy(&p.r).kind, async.Error_Kind.None)
}
