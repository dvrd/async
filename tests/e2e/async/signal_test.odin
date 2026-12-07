package async_e2e

import async "shared:async"
import "base:intrinsics"
import rt "base:runtime"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

// How long a wait in these tests may take before it is called hung: a hang
// guard, not a speed bound.
SIGNAL_HANG_GUARD :: 30 * time.Second

Owner :: struct {
	task:     async.Task,
	signal:   async.Signal,
	finished: ^sync.Sema,
}
Producer :: struct {
	signal: async.Signal,
	stop:   bool,
	wakes:  int,
}
resume :: proc(_: rawptr) -> async.Resume_Result {
	return .Done
}
finish :: proc(p: rawptr) {
	owner := cast(^Owner)p
	async.signal_detach(owner.signal)
	async.signal_release(&owner.signal)
	finished := owner.finished
	free(owner, rt.heap_allocator())
	sync.post(finished)
}
produce :: proc(p: ^Producer) {
	for !intrinsics.atomic_load(&p.stop) {
		_ = async.signal_wake(p.signal)
		intrinsics.atomic_add(&p.wakes, 1)
		thread.yield()
	}
}

@(test)
concurrent_producer_survives_real_owner_and_runtime_free :: proc(t: ^testing.T) {
	// 64 rounds, each with its own runtime and producer thread: it timed out
	// at 10 s under load. Each wait below is SIGNAL_HANG_GUARD at most.
	testing.set_fail_timeout(t, 4 * SIGNAL_HANG_GUARD)

	for _ in 0 ..< 64 {
		runtime := new(async.Runtime, rt.heap_allocator())
		assert(async.init(runtime, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
		finished: sync.Sema
		owner := new(Owner, rt.heap_allocator())
		owner.finished = &finished
		owner.task = {
			data    = owner,
			resume  = resume,
			on_done = finish,
		}

		assert(async.spawn(runtime, &owner.task) == nil)
		s, signal_error := async.signal_create(runtime, &owner.task)
		assert(signal_error == nil)
		owner.signal = s
		producer: Producer
		producer.signal, signal_error = async.signal_retain(s)
		assert(signal_error == nil)
		worker := thread.create_and_start_with_poly_data(&producer, produce)
		assert(worker != nil)
		start := time.tick_now()

		for intrinsics.atomic_load(&producer.wakes) == 0 && time.tick_since(start) < SIGNAL_HANG_GUARD {
			thread.yield()
		}
		testing.expect(t, intrinsics.atomic_load(&producer.wakes) > 0, "the producer woke the owner before the runtime started")

		assert(async.start(runtime) == nil)
		if !testing.expect(t, sync.sema_wait_with_timeout(&finished, SIGNAL_HANG_GUARD), "the owner finished") {
			// The runtime is left as it is rather than destroyed under its task.
			intrinsics.atomic_store(&producer.stop, true)
			thread.join(worker)
			thread.destroy(worker)
			return
		}
		assert(async.destroy(runtime) == nil)
		free(runtime, rt.heap_allocator())
		// Producer is still running after both allocations are truly freed.
		for _ in 0 ..< 32 {
			testing.expect(t, !async.signal_wake(producer.signal))
		}
		intrinsics.atomic_store(&producer.stop, true)
		thread.join(worker)
		thread.destroy(worker)
		async.signal_release(&producer.signal)
	}
}

Suspending :: struct {
	signal: async.Signal,
	calls:  int,
}
suspend_after_wake :: proc(p: rawptr) -> async.Resume_Result {
	owner := cast(^Suspending)p
	owner.calls += 1

	if owner.calls == 1 {
		assert(async.signal_wake(owner.signal))
		return .Waiting
	}

	assert(owner.calls == 2)

	return .Done
}

@(test)
wake_before_waiting_is_coalesced_without_losing_delivery :: proc(t: ^testing.T) {
	runtime: async.Runtime
	assert(async.init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	owner: Suspending
	task := async.Task {
		data   = &owner,
		resume = suspend_after_wake,
	}

	assert(async.spawn(&runtime, &task) == nil)
	s, signal_error := async.signal_create(&runtime, &task)
	assert(signal_error == nil)
	owner.signal = s
	assert(async.start(&runtime) == nil)
	assert(async.wait_idle(&runtime) == nil)
	testing.expect_value(t, owner.calls, 2)
	async.signal_detach(s)
	async.signal_detach(s)
	testing.expect(t, !async.signal_wake(s))
	assert(async.destroy(&runtime) == nil)
	async.signal_release(&s)
	async.signal_release(&s)
	testing.expect(t, !async.signal_wake(s))
}
