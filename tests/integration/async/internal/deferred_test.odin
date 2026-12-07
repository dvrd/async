package async

import "base:intrinsics"
import "core:testing"

deferred_integration_noop_resume :: proc(_: rawptr) -> Resume_Result {
	return .Done
}

@(test)
offload_submit_deferred_rejection_keeps_both_owners :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	task := Task {
		resume = deferred_integration_noop_resume,
	}
	run :: proc(_: rawptr, _: Offload_Work_Context) -> bool {return true}
	work := Offload_Work {
		run = run,
	}
	idle: Deferred
	_, refused := offload_submit_deferred(nil, &idle, &work)
	testing.expect_value(t, refused, Error(General_Error.Invalid_Config))

	d: Deferred
	testing.expect(t, deferred_begin(&d, &r, &task) == nil)
	defer deferred_destroy(&d)
	uninitialized: Offload_Pool
	_, error := offload_submit_deferred(&uninitialized, &d, &work)
	testing.expect_value(t, error, Error(.Not_Initialized))
	testing.expect(t, work.run != nil)
	testing.expect_value(t, intrinsics.atomic_load(&d._state.references), 1)

	// A deadline already past is refused by the pool as expired.
	p: Offload_Pool
	testing.expect(t, offload_init(&p, {workers = 1, capacity = 1}) == nil)
	defer {
		offload_shutdown(&p)
		testing.expect(t, offload_join(&p) == nil)
		testing.expect(t, offload_destroy(&p) == nil)
	}
	past := Deadline {
		at    = 1,
		epoch = r.epoch + 1,
	}
	_, expired := offload_submit_deferred(&p, &d, &work, {}, past)
	testing.expect_value(t, expired, Error(.Deadline_Exceeded))
	testing.expect(t, work.run != nil)
	testing.expect_value(t, intrinsics.atomic_load(&d._state.references), 1)
}
