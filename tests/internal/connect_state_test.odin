#+build darwin,linux
package async

import "core:net"
import "core:testing"
import "core:time"

@(test)
connect_earlier_finish_budget_survives_readiness_and_later_retry :: proc(t: ^testing.T) {
	listener, cause := net.listen_tcp({net.IP4_Loopback, 0})
	assert(cause == nil)
	defer net.close(listener)
	endpoint, be := net.bound_endpoint(listener)
	assert(be == .None)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer destroy(&r)
	task := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Done},
	}

	assert(register(&r, &task).kind == .None)
	initial := deadline_after(&r, time.Second)
	connecting, error := begin_connect(&r, &task, endpoint, initial)
	assert(error.kind == .None)
	// Model a parked finish that selected an earlier1ms budget, followed by the
	// reactor's readiness wake before the task resumes after that budget elapsed.
	slot := &r.reactor.slots[0]
	earlier := deadline_after(&r, time.Millisecond)
	slot.deadline_ns = earlier.at
	slot.waiting = {.Write}
	set_wait_deadline_locked(&r.reactor, slot, slot.deadline_ns)
	time.sleep(2 * time.Millisecond)
	reactor_prepare_task(&r.reactor, &task)
	previous := _current_task
	previous_state := task.state
	_current_task = &task
	task.state = .Running
	defer {
		_current_task = previous
		task.state = previous_state
	}

	_, finish_error := finish_connect(connecting, deadline_after(&r, time.Second))
	testing.expect_value(t, finish_error.kind, .Timeout)
	testing.expect_value(t, close_connect(connecting).kind, .Closed)
	testing.expect_value(t, r.reactor.deadline_waiters, 0)
	testing.expect_value(t, r.reactor.slots[0].deadline_ns, i64(0))
}

@(test)
connect_keeps_waiter_layout_and_handle_storage_bounded :: proc(t: ^testing.T) {
	when size_of(rawptr) == 8 {
		testing.expect_value(t, size_of(Waiter), 56)
		testing.expect_value(t, size_of(Connecting_Socket), 40)
	}
}

@(test)
connect_zero_cutoff_retires_timed_waiter_once :: proc(t: ^testing.T) {
	listener, cause := net.listen_tcp({net.IP4_Loopback, 0})
	assert(cause == nil)
	defer net.close(listener)
	endpoint, be := net.bound_endpoint(listener)
	assert(be == .None)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer destroy(&r)
	task := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Done},
	}

	assert(register(&r, &task).kind == .None)
	connecting, error := begin_connect(&r, &task, endpoint, deadline_after(&r, time.Second))
	assert(error.kind == .None)
	slot := &r.reactor.slots[0]
	slot.waiting = {.Write}
	set_wait_deadline_locked(&r.reactor, slot, slot.deadline_ns)
	previous := _current_task
	previous_state := task.state
	_current_task = &task
	task.state = .Running
	defer {
		_current_task = previous
		task.state = previous_state
	}

	_, finish_error := finish_connect(connecting, Deadline{at = 0, epoch = r.epoch})
	testing.expect_value(t, finish_error.kind, .Timeout)
	testing.expect_value(t, close_connect(connecting).kind, .Closed)
	testing.expect_value(t, r.reactor.deadline_waiters, 0)
}
