package async

import "base:intrinsics"
import "core:testing"

@(private = "file")
noop_resume :: proc(_: rawptr) -> Resume_Result {
	return .Done
}

@(test)
deferred_begin_checks_its_arguments :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	task := Task {
		resume = noop_resume,
	}
	d: Deferred
	testing.expect_value(t, deferred_begin(nil, &r, &task), General_Error.Invalid_Config)
	testing.expect_value(t, deferred_begin(&d, nil, &task), General_Error.Invalid_Config)
	testing.expect_value(t, deferred_begin(&d, &r, nil), General_Error.Invalid_Config)
	testing.expect_value(t, deferred_begin(&d, &r, &task), nil)
	testing.expect_value(t, deferred_begin(&d, &r, &task), General_Error.Already_Initialized)
	deferred_destroy(&d)
	testing.expect(t, d == {})
	deferred_destroy(&d)
	testing.expect_value(t, deferred_begin(&d, &r, &task), nil)
	deferred_destroy(&d)

	// An idle Deferred has no producer and never completes.
	_, produced := deferred_producer(&d)
	testing.expect_value(t, produced, .Not_Initialized)
	testing.expect(t, !deferred_poll(&d))
	testing.expect(t, !deferred_producer_complete(nil))
	deferred_producer_release(nil)
}

// The first completion wins, whichever producer makes it; poll reports it once.
@(test)
deferred_completes_once_and_polls_once :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	task := Task {
		resume = noop_resume,
	}
	d: Deferred
	testing.expect(t, deferred_begin(&d, &r, &task) == nil)
	first, first_error := deferred_producer(&d)
	second, second_error := deferred_producer(&d)
	testing.expect(t, first_error == nil && second_error == nil)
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
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	task := Task {
		resume = noop_resume,
	}
	d: Deferred
	testing.expect(t, deferred_begin(&d, &r, &task) == nil)
	producer, produced := deferred_producer(&d)
	testing.expect_value(t, produced, nil)
	deferred_destroy(&d)
	testing.expect(t, !signal_wake(producer._signal))
	testing.expect(t, deferred_producer_complete(&producer))
	deferred_producer_release(&producer)
}

// A rejected submission leaves the work and the Deferred as they were.
