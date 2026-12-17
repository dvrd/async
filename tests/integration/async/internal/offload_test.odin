package async

import "core:sync"
import "core:testing"
import "core:time"

offload_idle_run :: proc(_: rawptr, _: Offload_Work_Context) -> bool {
	return true
}

offload_blocked_run :: proc(data: rawptr, _: Offload_Work_Context) -> bool {
	gate := cast(^sync.Sema)data
	sync.wait(gate)
	return true
}

@(test)
offload_submit_after_deadline_is_a_timeout :: proc(t: ^testing.T) {
	p: Offload_Pool
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), nil)
	work := Offload_Work {
		run = offload_idle_run,
	}

	_, error := offload_submit(&p, &work, nil, time.tick_now())
	testing.expect_value(t, error, Error(.Deadline_Exceeded))
	testing.expect(t, is_timeout(error))
	offload_shutdown(&p)
	testing.expect_value(t, offload_join(&p), nil)
	testing.expect_value(t, offload_destroy(&p), nil)
}

@(test)
offload_submit_when_full_is_capacity :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	p: Offload_Pool
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), nil)
	gate: sync.Sema
	holding := Offload_Work {
		data = &gate,
		run  = offload_blocked_run,
		drop = proc(_: rawptr) {},
	}

	handle, error := offload_submit(&p, &holding)
	testing.expect_value(t, error, nil)

	second := Offload_Work {
		run = offload_idle_run,
	}

	_, error = offload_submit(&p, &second)
	testing.expect_value(t, error, Error(.Capacity))
	testing.expect(t, second.run != nil, "the refused work stays the caller's")
	sync.post(&gate)
	testing.expect_value(t, offload_release(&handle), nil)
	offload_shutdown(&p)
	testing.expect_value(t, offload_join(&p), nil)
	testing.expect_value(t, offload_destroy(&p), nil)
}

@(test)
offload_join_and_destroy_out_of_order_are_wrong_phase :: proc(t: ^testing.T) {
	p: Offload_Pool
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), nil)
	testing.expect_value(t, offload_join(&p), Error(.Wrong_Phase))
	offload_shutdown(&p)
	testing.expect_value(t, offload_destroy(&p), Error(.Wrong_Phase))
	testing.expect_value(t, offload_join(&p), nil)
	testing.expect_value(t, offload_destroy(&p), nil)
}

@(test)
offload_submit_after_shutdown_is_handle_closed :: proc(t: ^testing.T) {
	p: Offload_Pool
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), nil)
	offload_shutdown(&p)
	work := Offload_Work {
		run = offload_idle_run,
	}

	_, error := offload_submit(&p, &work)
	testing.expect_value(t, error, Error(.Handle_Closed))
	testing.expect_value(t, offload_join(&p), nil)
	testing.expect_value(t, offload_destroy(&p), nil)
}

@(test)
offload_init_refuses_a_live_pool_and_a_nil_pool :: proc(t: ^testing.T) {
	p: Offload_Pool
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), nil)
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), Error(General_Error.Already_Initialized))
	testing.expect_value(t, offload_init(nil, {workers = 1, capacity = 1}), Error(General_Error.Invalid_Config))
	offload_shutdown(&p)
	testing.expect_value(t, offload_join(&p), nil)
	testing.expect_value(t, offload_destroy(&p), nil)
}
