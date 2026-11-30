package async_e2e

import "base:intrinsics"
import "base:runtime"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

// The job an offload worker runs for Deferred_Owner.
Deferred_Job :: struct {
	result: int,
}

deferred_job_run :: proc(data: rawptr, _: async.Offload_Work_Context) -> bool {
	time.sleep(10 * time.Millisecond)
	(cast(^Deferred_Job)data).result = 42
	return true
}

deferred_job_drop :: proc(data: rawptr) {
	free(cast(^Deferred_Job)data, runtime.heap_allocator())
}

// A task that offloads one job, waits for it through a Deferred and then
// resumes a few more times, polling again each time.
Deferred_Owner :: struct {
	task:            async.Task,
	pool:            ^async.Offload_Pool,
	deferred:        async.Deferred,
	handle:          async.Offload_Handle,
	// A producer the test keeps, to complete again after the job did.
	spare:           async.Deferred_Producer,
	started:         bool,
	observed, after: int,
	result:          int,
	outcome:         async.Offload_Error,
	finished:        sync.Sema,
}

deferred_owner_resume :: proc(data: rawptr) -> async.Resume_Result {
	o := cast(^Deferred_Owner)data
	if !o.started {
		o.started = true
		if async.deferred_begin(&o.deferred, o.task.runtime, &o.task).kind != .None {
			return .Done
		}
		spare, produced := async.deferred_producer(&o.deferred)
		assert(produced.kind == .None)
		o.spare = spare
		job := new(Deferred_Job, runtime.heap_allocator())
		work := async.Offload_Work{job, deferred_job_run, deferred_job_drop}
		deadline := async.deadline_after(o.task.runtime, 5 * time.Second)
		o.handle, o.outcome = async.offload_submit_deferred(o.pool, &o.deferred, &work, {}, deadline)
		if o.outcome != .None {
			deferred_job_drop(job)
			return .Done
		}
	}
	if async.deferred_poll(&o.deferred) {
		o.observed += 1
		view, error := async.offload_poll(o.handle)
		assert(error == .None && view.outcome == .Succeeded)
		o.result = (cast(^Deferred_Job)view.data).result
		assert(async.offload_release(&o.handle) == .None)
		// A second completion after the first changes nothing.
		assert(!async.deferred_producer_complete(&o.spare))
	}
	if o.observed == 0 {
		return .Waiting
	}
	if o.after < 3 {
		o.after += 1
		return .Yield
	}
	return .Done
}

deferred_owner_done :: proc(data: rawptr) {
	o := cast(^Deferred_Owner)data
	async.deferred_destroy(&o.deferred)
	sync.post(&o.finished)
}

// An offload job completing a Deferred wakes its task, which observes the
// completion exactly once however often it resumes afterwards.
@(test)
offload_job_completes_a_deferred_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	pool: async.Offload_Pool
	assert(async.offload_init(&pool, {workers = 1, capacity = 2}) == .None)
	owner := Deferred_Owner {
		pool = &pool,
	}
	owner.task = {
		data    = &owner,
		resume  = deferred_owner_resume,
		on_done = deferred_owner_done,
	}
	assert(async.spawn(&r, &owner.task).kind == .None)
	assert(async.start(&r).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&owner.finished, 5 * time.Second))
	testing.expect(t, async.destroy(&r).kind == .None)

	testing.expect_value(t, owner.outcome, async.Offload_Error.None)
	testing.expect_value(t, owner.observed, 1)
	testing.expect_value(t, owner.after, 3)
	testing.expect_value(t, owner.result, 42)
	// The task ended the Deferred; the spare producer is still valid.
	testing.expect(t, !async.deferred_producer_complete(&owner.spare))
	async.deferred_producer_release(&owner.spare)
	async.offload_shutdown(&pool)
	testing.expect(t, async.offload_join(&pool) == .None)
	testing.expect(t, async.offload_destroy(&pool) == .None)
}

// A task that waits for a Deferred completed by racing producer threads.
Racing_Owner :: struct {
	task:     async.Task,
	deferred: async.Deferred,
	observed: int,
	finished: sync.Sema,
}

racing_owner_resume :: proc(data: rawptr) -> async.Resume_Result {
	o := cast(^Racing_Owner)data
	if async.deferred_poll(&o.deferred) {
		o.observed += 1
		return .Done
	}
	return .Waiting
}

racing_owner_done :: proc(data: rawptr) {
	o := cast(^Racing_Owner)data
	async.deferred_destroy(&o.deferred)
	sync.post(&o.finished)
}

Racing_Producer :: struct {
	producer: async.Deferred_Producer,
	start:    ^sync.Barrier,
	wins:     ^int,
}

racing_produce :: proc(p: ^Racing_Producer) {
	sync.barrier_wait(p.start)
	if async.deferred_producer_complete(&p.producer) {
		intrinsics.atomic_add(p.wins, 1)
	}
	async.deferred_producer_release(&p.producer)
}

// Of many producers completing at once, exactly one completion is reported.
@(test)
deferred_complete_reports_one_winner :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	PRODUCERS :: 8
	for _ in 0 ..< 32 {
		r: async.Runtime
		assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
		owner: Racing_Owner
		owner.task = {
			data    = &owner,
			resume  = racing_owner_resume,
			on_done = racing_owner_done,
		}
		// The task need not be registered yet.
		assert(async.deferred_begin(&owner.deferred, &r, &owner.task).kind == .None)
		assert(async.spawn(&r, &owner.task).kind == .None)
		assert(async.start(&r).kind == .None)

		start: sync.Barrier
		sync.barrier_init(&start, PRODUCERS)
		wins := 0
		producers: [PRODUCERS]Racing_Producer
		threads: [PRODUCERS]^thread.Thread
		for &p, i in producers {
			producer, produced := async.deferred_producer(&owner.deferred)
			assert(produced.kind == .None)
			p = {producer, &start, &wins}
			threads[i] = thread.create_and_start_with_poly_data(&p, racing_produce)
		}
		for worker in threads {
			thread.join(worker)
			thread.destroy(worker)
		}
		testing.expect(t, sync.sema_wait_with_timeout(&owner.finished, 5 * time.Second))
		testing.expect(t, async.destroy(&r).kind == .None)
		testing.expect_value(t, wins, 1)
		testing.expect_value(t, owner.observed, 1)
	}
}

// A task that ends its Deferred in on_done without the work completing.
Abandoning_Owner :: struct {
	task:     async.Task,
	deferred: async.Deferred,
	finished: ^sync.Sema,
}

abandoning_resume :: proc(_: rawptr) -> async.Resume_Result {
	return .Done
}

abandoning_done :: proc(data: rawptr) {
	o := cast(^Abandoning_Owner)data
	async.deferred_destroy(&o.deferred)
	finished := o.finished
	free(o, runtime.heap_allocator())
	sync.post(finished)
}

// deferred_destroy in on_done leaves no live signal: a producer that completes
// after the task, its memory and its runtime are freed touches none of them.
@(test)
deferred_end_before_on_done_detaches_the_task :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	for _ in 0 ..< 16 {
		r := new(async.Runtime, runtime.heap_allocator())
		assert(async.init(r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
		finished: sync.Sema
		owner := new(Abandoning_Owner, runtime.heap_allocator())
		owner.finished = &finished
		owner.task = {
			data    = owner,
			resume  = abandoning_resume,
			on_done = abandoning_done,
		}
		assert(async.deferred_begin(&owner.deferred, r, &owner.task).kind == .None)
		producer, produced := async.deferred_producer(&owner.deferred)
		assert(produced.kind == .None)
		assert(async.spawn(r, &owner.task).kind == .None)
		assert(async.start(r).kind == .None)
		testing.expect(t, sync.sema_wait_with_timeout(&finished, 5 * time.Second))
		testing.expect(t, async.destroy(r).kind == .None)
		free(r, runtime.heap_allocator())

		// The first completion, after everything it once pointed at is gone.
		testing.expect(t, async.deferred_producer_complete(&producer))
		testing.expect(t, !async.deferred_producer_complete(&producer))
		async.deferred_producer_release(&producer)
	}
}
