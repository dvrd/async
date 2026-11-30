package connection

import async "../runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"

@(test)
fresh_operation_deadlines_follow_current_clock_pair :: proc(t: ^testing.T) {
	s := Executor {
		_anchor = {epoch = 7, at = 1000},
		_wall = {_nsec = 1000000},
	}

	// Wherever the tick clock stands, a fresh +10s remains exactly +10s.
	walls := [2]i64{1000000000000, -1000000000000}

	for wall in walls {
		sample := Clock_Sample {
			at = 5000000000,
			tick = {_nsec = wall},
		}

		cutoff := monotonic_deadline(&s, {_nsec = wall + 10000000000}, sample)
		testing.expect_value(t, cutoff, i64(15000000000))
		s._budget = {
			epoch = 7,
			at    = 9000000000,
		}

		testing.expect_value(t, monotonic_deadline(&s, {_nsec = wall + 10000000000}, sample), i64(9000000000))
		s._budget = {}
	}

	sample := Clock_Sample {
		at = 5000,
		tick = {_nsec = 1000000},
	}

	testing.expect_value(t, monotonic_deadline(&s, {}, sample), i64(0))
	testing.expect_value(t, monotonic_deadline(&s, {_nsec = 999999}, sample), i64(4999))
	testing.expect_value(t, monotonic_deadline(&s, {_nsec = min(i64)}, sample), i64(1))
	testing.expect_value(
		t,
		monotonic_deadline(&s, {_nsec = max(i64)}, {at = 5000, tick = {_nsec = min(i64)}}),
		max(i64),
	)
	s._budget = {
		epoch = 7,
		at    = 4000,
	}

	testing.expect_value(t, monotonic_deadline(&s, {}, sample), i64(4000))
	testing.expect_value(t, monotonic_deadline(&s, {_nsec = max(i64)}, sample), i64(4000))
}

@(test)
request_and_lifetime_caps_compose_without_rebasing :: proc(t: ^testing.T) {
	for lifetime in ([4]i64{0, 100, 500, 900}) {
		for request in ([4]i64{0, 50, 600, 1000}) {
			e := Executor {
				_anchor = {epoch = 7, at = 10},
				_wall = {_nsec = 10000},
			}

			if lifetime != 0 {
				e._budget = {
					epoch = 7,
					at    = lifetime,
				}
			}

			if request != 0 {
				e._request_budget = {
					epoch = 7,
					at    = request,
				}
			}

			want := lifetime
			if request != 0 && (want == 0 || request < want) {
				want = request
			}
			testing.expect_value(t, effective_budget(&e).at, want)

			for wall in ([3]i64{-1000000000000, 10000, 1000000000000}) {
				sample := Clock_Sample {
					at = 30,
					tick = {_nsec = wall},
				}

				testing.expect_value(t, monotonic_deadline(&e, {}, sample), want)
				actual := monotonic_deadline(&e, {_nsec = wall + 200}, sample)
				expected := i64(230)
				if want != 0 && want < expected {
					expected = want
				}
				testing.expect_value(t, actual, expected)
			}

			testing.expect_value(t, e._budget.at, lifetime)
		}
	}

	e := Executor {
		_budget = {epoch = 7, at = 100},
		_request_budget = {epoch = 7, at = 50},
	}

	sample := Clock_Sample {
		at = 30,
		tick = {_nsec = 0},
	}

	testing.expect_value(t, monotonic_deadline(&e, {_nsec = max(i64)}, sample), i64(50))
	testing.expect_value(t, monotonic_deadline(&e, {_nsec = min(i64)}, sample), i64(1))
}

// core:net has no value for a system_code, an allocation_cause or a kind such
// as .Wrong_Task: translate reports Unknown, and translate_kept keeps the
// runtime Error on the Transport, first one wins, for the Stream to return.
@(test)
translate_kept_keeps_what_net_cannot_carry :: proc(t: ^testing.T) {
	s: Transport
	system := async.Error{kind = .System_Error, system_code = 54}
	testing.expect_value(t, translate_kept(&s, system, false), net.Network_Error(net.TCP_Recv_Error.Unknown))
	testing.expect_value(t, s.cause, system)
	testing.expect_value(t, translate_kept(&s, {kind = .Wrong_Task}, true), net.Network_Error(net.TCP_Send_Error.Unknown))
	testing.expect_value(t, s.cause, system)

	// What core:net carries is not kept.
	other: Transport
	testing.expect_value(t, translate_kept(&other, {kind = .Peer_Closed}, false), net.Network_Error(net.Connection_Error.Peer_Closed))
	testing.expect_value(t, other.cause.kind, async.Error_Kind.None)
}

// linger refuses a transport that was never bound.
@(test)
linger_refuses_an_unbound_transport :: proc(t: ^testing.T) {
	blank: Transport
	testing.expect_value(t, linger(nil, {}).kind, async.Error_Kind.Invalid_Config)
	testing.expect_value(t, linger(&blank, {}).kind, async.Error_Kind.Invalid_Config)
}

// Each runtime Error becomes the core:net value a transport would report; a
// network cause the runtime recorded passes through unchanged.
@(test)
translate_maps_each_runtime_error_to_its_net_value :: proc(t: ^testing.T) {
	for write in ([2]bool{false, true}) {
		testing.expect_value(t, translate({}, write), nil)
		testing.expect_value(t, translate({kind = .Peer_Closed}, write), net.Network_Error(net.Connection_Error.Peer_Closed))
		testing.expect_value(t, translate({kind = .Closed}, write), net.Network_Error(net.Connection_Error.Closed))
		testing.expect_value(t, translate({kind = .Cancelled}, write), net.Network_Error(net.Connection_Error.Cancelled))
		testing.expect_value(t, translate({kind = .No_Progress}, write), net.Network_Error(net.Connection_Error.No_Progress))
		testing.expect_value(t, translate({kind = .Timeout}, write), timed_out(write))
		reset := async.Error {
			kind          = .Network_Error,
			network_cause = net.TCP_Recv_Error.Connection_Closed,
		}

		testing.expect_value(t, translate(reset, write), net.Network_Error(net.TCP_Recv_Error.Connection_Closed))
	}

	testing.expect_value(t, timed_out(false), net.Network_Error(net.TCP_Recv_Error.Timeout))
	testing.expect_value(t, timed_out(true), net.Network_Error(net.TCP_Send_Error.Timeout))
	testing.expect_value(t, translate({kind = .Capacity}, false), net.Network_Error(net.TCP_Recv_Error.Unknown))
	testing.expect_value(t, translate({kind = .Capacity}, true), net.Network_Error(net.TCP_Send_Error.Unknown))
	// A cause core:net carries is not kept on the transport.
	s: Transport
	reset := async.Error {
		kind          = .Network_Error,
		network_cause = net.TCP_Send_Error.Connection_Closed,
	}

	testing.expect_value(t, translate_kept(&s, reset, true), net.Network_Error(net.TCP_Send_Error.Connection_Closed))
	testing.expect_value(t, s.cause.kind, async.Error_Kind.None)
}

// An executor or transport that was never initialized has no connection to
// fail: every call refuses it and no fault is recorded.
@(test)
an_uninitialized_executor_refuses_every_call_without_a_fault :: proc(t: ^testing.T) {
	blank: Executor
	transport: Transport
	testing.expect_value(t, drive(nil), async.Resume_Result.Done)
	testing.expect_value(t, drive(&blank), async.Resume_Result.Done)
	testing.expect(t, !quiescent(nil) && !quiescent(&blank))
	abort(nil)
	abort(&blank)
	testing.expect_value(t, try_schedule(&blank, proc(_: rawptr) {}, nil).kind, async.Error_Kind.Wrong_Task)
	testing.expect_value(t, wall_budget(&blank), time.Time{_nsec = 1})
	expired := tick_budget(&blank)
	testing.expect(t, time.tick_diff(time.tick_now(), expired) < 0, "already expired")
	testing.expect_value(t, budget_error(&blank), net.Network_Error(net.Connection_Error.Invalid_Connection))
	testing.expect(t, executor(&blank) == {})
	testing.expect(t, stream(nil) == {} && stream(&transport) == {})
	testing.expect_value(t, fault(nil), Fault.None)
	testing.expect_value(t, fault(&blank), Fault.None)
	testing.expect_value(t, set_request_budget(nil, {}).kind, async.Error_Kind.Invalid_Config)
	testing.expect_value(t, set_request_budget(&blank, {}).kind, async.Error_Kind.Invalid_Config)
	testing.expect_value(t, init_executor(nil, nil, nil).kind, async.Error_Kind.Invalid_Config)
	testing.expect_value(t, init_transport(nil, &blank, {}).kind, async.Error_Kind.Invalid_Config)
	testing.expect_value(t, init_transport(&transport, &blank, {}).kind, async.Error_Kind.Invalid_Config)
	state, error := probe_stream(nil)
	testing.expect(t, state == .Invalid && error.kind == .Invalid_Config)
	state, error = probe_stream(&transport)
	testing.expect(t, state == .Invalid && error.kind == .Invalid_Config)
	testing.expect_value(t, linger(&transport, {}).kind, async.Error_Kind.Invalid_Config)
}

// What an owning task observes through an executor with no transport, run on
// a runtime without I/O; the test checks it after the task finished.
Owner_Probe :: struct {
	r:                                              async.Runtime,
	task, other:                                    async.Task,
	loop, full, spare:                              Executor,
	transport:                                      Transport,
	done:                                           sync.Sema,
	no_cancel, not_owner, clockless, other_clock:   async.Error_Kind,
	passed, valid, again, unbound:                  async.Error_Kind,
	open_wall:                                      time.Time,
	open_tick:                                      time.Tick,
	open_budget:                                    net.Network_Error,
	request, request_passed, request_clear:         async.Error_Kind,
	capped_wall:                                    time.Time,
	capped_tick:                                    time.Tick,
	schedules:                                      int,
	overflow:                                       async.Error_Kind,
	overflow_fault:                                 Fault,
	nil_callback, after_fault, request_after_fault: async.Error_Kind,
	callback_fault:                                 Fault,
	faulted_executor:                               net.Async_Executor,
	faulted_budget:                                 net.Network_Error,
	live_executor:                                  bool,
}

owner_probe_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Owner_Probe)p
	r := &s.r

	if s.passed != .None || s.valid != .None || s.schedules != 0 {
		// The fault raised below woke the task again; there is nothing left.
		return .Done
	}

	// init_executor checks the task, then the budget's clock and time.
	s.task.on_cancel = nil
	s.no_cancel = init_executor(&s.spare, r, &s.task).kind
	s.task.on_cancel = proc(_: rawptr) -> async.Resume_Result {return .Done}
	s.not_owner = init_executor(&s.spare, r, &s.other).kind
	s.clockless = init_executor(&s.spare, r, &s.task, {at = 5}).kind
	now := async.deadline_after(r, 0)
	s.other_clock = init_executor(&s.spare, r, &s.task, {epoch = now.epoch + 1, at = now.at + 1}).kind
	s.passed = init_executor(&s.spare, r, &s.task, {epoch = now.epoch, at = 1}).kind
	s.valid = init_executor(&s.loop, r, &s.task).kind
	s.again = init_executor(&s.loop, r, &s.task).kind
	s.unbound = init_transport(&s.transport, &s.loop, {}).kind

	// No budget: no wall time, no tick, no budget error.
	s.open_wall = wall_budget(&s.loop)
	s.open_tick = tick_budget(&s.loop)
	s.open_budget = budget_error(&s.loop)
	s.live_executor = executor(&s.loop) != {}
	s.request = set_request_budget(&s.loop, async.deadline_after(r, time.Hour)).kind
	s.capped_wall = wall_budget(&s.loop)
	s.capped_tick = tick_budget(&s.loop)
	s.request_passed = set_request_budget(&s.loop, {epoch = now.epoch, at = 1}).kind
	s.request_clear = set_request_budget(&s.loop, {}).kind

	// The deferred queue holds 32 callbacks; one more fails the connection.
	assert(init_executor(&s.full, r, &s.task).kind == .None)

	for _ in 0 ..< 40 {
		error := try_schedule(&s.full, proc(_: rawptr) {}, nil)

		if error.kind != .None {
			s.overflow = error.kind
			break
		}

		s.schedules += 1
	}

	s.overflow_fault = fault(&s.full)

	// A callback-less schedule fails the connection; later calls are refused.
	s.nil_callback = try_schedule(&s.loop, nil, nil).kind
	s.callback_fault = fault(&s.loop)
	s.after_fault = try_schedule(&s.loop, proc(_: rawptr) {}, nil).kind
	s.request_after_fault = set_request_budget(&s.loop, {}).kind
	s.faulted_executor = executor(&s.loop)
	s.faulted_budget = budget_error(&s.loop)

	return .Done
}

@(test)
an_owning_task_initializes_budgets_and_records_the_first_fault :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	s := new(Owner_Probe)
	defer free(s)
	assert(async.init(&s.r, {workers = 1, task_capacity = 2, io_capacity = 0}).kind == .None)
	s.task = {
		data = s,
		resume = owner_probe_resume,
		on_cancel = proc(_: rawptr) -> async.Resume_Result {return .Done},
		on_done = proc(p: rawptr) {sync.post(&(cast(^Owner_Probe)p).done)},
	}
	s.other = {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Waiting},
	}

	assert(async.register(&s.r, &s.task).kind == .None)
	assert(async.register(&s.r, &s.other).kind == .None)
	assert(async.wake(&s.r, &s.task))
	assert(async.start(&s.r).kind == .None)
	finished := sync.sema_wait_with_timeout(&s.done, 5 * time.Second)
	assert(async.unregister(&s.r, &s.other).kind == .None)
	assert(async.wait_idle(&s.r).kind == .None)
	assert(async.destroy(&s.r).kind == .None)

	if !testing.expect(t, finished, "the owning task finished") {
		return
	}

	testing.expect_value(t, s.no_cancel, async.Error_Kind.Invalid_Config)
	testing.expect_value(t, s.not_owner, async.Error_Kind.Wrong_Task)
	testing.expect_value(t, s.clockless, async.Error_Kind.Invalid_Config)
	testing.expect_value(t, s.other_clock, async.Error_Kind.Invalid_Config)
	testing.expect_value(t, s.passed, async.Error_Kind.Timeout)
	testing.expect_value(t, s.valid, async.Error_Kind.None)
	testing.expect_value(t, s.again, async.Error_Kind.Already_Initialized)
	testing.expect_value(t, s.unbound, async.Error_Kind.Closed)
	testing.expect_value(t, s.open_wall, time.Time{})
	testing.expect_value(t, s.open_tick, time.Tick{})
	testing.expect_value(t, s.open_budget, nil)
	testing.expect(t, s.live_executor)
	testing.expect_value(t, s.request, async.Error_Kind.None)
	testing.expect(t, s.capped_wall != {} && s.capped_tick != {}, "a request cap has a wall time and a tick")
	testing.expect_value(t, s.request_passed, async.Error_Kind.Timeout)
	testing.expect_value(t, s.request_clear, async.Error_Kind.None)
	testing.expect_value(t, s.schedules, 32)
	testing.expect_value(t, s.overflow, async.Error_Kind.Capacity)
	testing.expect_value(t, s.overflow_fault, Fault.Queue_Overflow)
	testing.expect_value(t, s.nil_callback, async.Error_Kind.Invalid_Task)
	testing.expect_value(t, s.callback_fault, Fault.Invalid_Callback)
	testing.expect_value(t, s.after_fault, async.Error_Kind.Closed)
	testing.expect_value(t, s.request_after_fault, async.Error_Kind.Closed)
	testing.expect(t, s.faulted_executor == {})
	testing.expect_value(t, s.faulted_budget, net.Network_Error(net.Connection_Error.Invalid_Connection))
	// After the task, the executors answer from on_done's point of view.
	testing.expect_value(t, fault(&s.loop), Fault.Invalid_Callback)
	testing.expect_value(t, fault(&s.full), Fault.Queue_Overflow)
}
