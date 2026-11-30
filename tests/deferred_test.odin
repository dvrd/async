package async

import "base:intrinsics"
import "core:testing"
import offload_api "offload"

@(private = "file")
noop_resume :: proc(_: rawptr) -> Resume_Result {
	return .Done
}

@(test)
deferred_begin_checks_its_arguments :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	defer testing.expect(t, destroy(&r).kind == .None)
	task := Task {
		resume = noop_resume,
	}
	d: Deferred
	testing.expect_value(t, deferred_begin(nil, &r, &task).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, deferred_begin(&d, nil, &task).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, deferred_begin(&d, &r, nil).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, deferred_begin(&d, &r, &task).kind, Error_Kind.None)
	testing.expect_value(t, deferred_begin(&d, &r, &task).kind, Error_Kind.Already_Initialized)
	deferred_destroy(&d)
	testing.expect(t, d == {})
	deferred_destroy(&d)
	testing.expect_value(t, deferred_begin(&d, &r, &task).kind, Error_Kind.None)
	deferred_destroy(&d)

	// An idle Deferred has no producer and never completes.
	_, produced := deferred_producer(&d)
	testing.expect_value(t, produced.kind, Error_Kind.Not_Initialized)
	testing.expect(t, !deferred_poll(&d))
	testing.expect(t, !deferred_producer_complete(nil))
	deferred_producer_release(nil)
}

// The first completion wins, whichever producer makes it; poll reports it once.
@(test)
deferred_completes_once_and_polls_once :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	defer testing.expect(t, destroy(&r).kind == .None)
	task := Task {
		resume = noop_resume,
	}
	d: Deferred
	testing.expect(t, deferred_begin(&d, &r, &task).kind == .None)
	first, first_error := deferred_producer(&d)
	second, second_error := deferred_producer(&d)
	testing.expect(t, first_error.kind == .None && second_error.kind == .None)
	testing.expect_value(t, intrinsics.atomic_load(&d._state.references), 3)

	testing.expect(t, !deferred_poll(&d))
	testing.expect(t, deferred_producer_complete(&second))
	testing.expect(t, !deferred_producer_complete(&first))
	testing.expect(t, !deferred_producer_complete(&second))
	testing.expect(t, deferred_poll(&d))
	testing.expect(t, !deferred_poll(&d))

	deferred_producer_release(&second)
	testing.expect(t, second == {})
	testing.expect(t, !deferred_producer_complete(&second))
	deferred_producer_release(&second)
	testing.expect_value(t, intrinsics.atomic_load(&d._state.references), 2)

	// A producer outlives the Deferred; its state is freed by the last owner.
	deferred_destroy(&d)
	testing.expect(t, !deferred_producer_complete(&first))
	deferred_producer_release(&first)
}

// A producer that completes after deferred_destroy wakes nothing: the signal is
// detached, so the task (here never registered) is not touched.
@(test)
deferred_complete_after_end_wakes_nothing :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	defer testing.expect(t, destroy(&r).kind == .None)
	task := Task {
		resume = noop_resume,
	}
	d: Deferred
	testing.expect(t, deferred_begin(&d, &r, &task).kind == .None)
	producer, produced := deferred_producer(&d)
	testing.expect_value(t, produced.kind, Error_Kind.None)
	deferred_destroy(&d)
	testing.expect(t, !signal_wake(producer._signal))
	testing.expect(t, deferred_producer_complete(&producer))
	deferred_producer_release(&producer)
}

// A rejected submission leaves the work and the Deferred as they were.
@(test)
offload_submit_deferred_rejection_keeps_both_owners :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	defer testing.expect(t, destroy(&r).kind == .None)
	task := Task {
		resume = noop_resume,
	}
	run :: proc(_: rawptr, _: Offload_Work_Context) -> bool {return true}
	work := Offload_Work {
		run = run,
	}
	idle: Deferred
	_, refused := offload_submit_deferred(nil, &idle, &work)
	testing.expect_value(t, refused, Offload_Error.Invalid_Config)

	d: Deferred
	testing.expect(t, deferred_begin(&d, &r, &task).kind == .None)
	defer deferred_destroy(&d)
	uninitialized: Offload_Pool
	_, error := offload_submit_deferred(&uninitialized, &d, &work)
	testing.expect_value(t, error, Offload_Error.Not_Initialized)
	testing.expect(t, work.run != nil)
	testing.expect_value(t, intrinsics.atomic_load(&d._state.references), 1)

	// A deadline already past is refused by the pool as expired.
	p: Offload_Pool
	testing.expect(t, offload_api.init(&p, {workers = 1, capacity = 1}) == .None)
	defer {
		offload_shutdown(&p)
		testing.expect(t, offload_join(&p) == .None)
		testing.expect(t, offload_destroy(&p) == .None)
	}
	past := Deadline {
		at    = 1,
		epoch = r.epoch + 1,
	}
	_, expired := offload_submit_deferred(&p, &d, &work, {}, past)
	testing.expect_value(t, expired, Offload_Error.Expired)
	testing.expect(t, work.run != nil)
	testing.expect_value(t, intrinsics.atomic_load(&d._state.references), 1)
}
