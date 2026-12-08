package async

import rt "runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"

@(test)
fresh_operation_deadlines_follow_current_clock_pair :: proc(t: ^testing.T) {
	s := Connection_Executor {
		_anchor = {epoch = 7, at = 1000},
		_wall = {_nsec = 1000000},
	}

	// Wherever the tick clock stands, a fresh +10s remains exactly +10s.
	walls := [2]i64{1000000000000, -1000000000000}

	for wall in walls {
		sample := Connection_Clock_Sample {
			at = 5000000000,
			tick = {_nsec = wall},
		}

		cutoff := connection_monotonic_deadline(&s, {_nsec = wall + 10000000000}, sample)
		testing.expect_value(t, cutoff, i64(15000000000))
		s._budget = {
			epoch = 7,
			at    = 9000000000,
		}

		testing.expect_value(t, connection_monotonic_deadline(&s, {_nsec = wall + 10000000000}, sample), i64(9000000000))
		s._budget = {}
	}

	sample := Connection_Clock_Sample {
		at = 5000,
		tick = {_nsec = 1000000},
	}

	testing.expect_value(t, connection_monotonic_deadline(&s, {}, sample), i64(0))
	testing.expect_value(t, connection_monotonic_deadline(&s, {_nsec = 999999}, sample), i64(4999))
	testing.expect_value(t, connection_monotonic_deadline(&s, {_nsec = min(i64)}, sample), i64(1))
	testing.expect_value(
		t,
		connection_monotonic_deadline(&s, {_nsec = max(i64)}, {at = 5000, tick = {_nsec = min(i64)}}),
		max(i64),
	)
	s._budget = {
		epoch = 7,
		at    = 4000,
	}

	testing.expect_value(t, connection_monotonic_deadline(&s, {}, sample), i64(4000))
	testing.expect_value(t, connection_monotonic_deadline(&s, {_nsec = max(i64)}, sample), i64(4000))
}

@(test)
request_and_lifetime_caps_compose_without_rebasing :: proc(t: ^testing.T) {
	for lifetime in ([4]i64{0, 100, 500, 900}) {
		for request in ([4]i64{0, 50, 600, 1000}) {
			e := Connection_Executor {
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
			testing.expect_value(t, connection_effective_budget(&e).at, want)

			for wall in ([3]i64{-1000000000000, 10000, 1000000000000}) {
				sample := Connection_Clock_Sample {
					at = 30,
					tick = {_nsec = wall},
				}

				testing.expect_value(t, connection_monotonic_deadline(&e, {}, sample), want)
				actual := connection_monotonic_deadline(&e, {_nsec = wall + 200}, sample)
				expected := i64(230)
				if want != 0 && want < expected {
					expected = want
				}
				testing.expect_value(t, actual, expected)
			}

			testing.expect_value(t, e._budget.at, lifetime)
		}
	}

	e := Connection_Executor {
		_budget = {epoch = 7, at = 100},
		_request_budget = {epoch = 7, at = 50},
	}

	sample := Connection_Clock_Sample {
		at = 30,
		tick = {_nsec = 0},
	}

	testing.expect_value(t, connection_monotonic_deadline(&e, {_nsec = max(i64)}, sample), i64(50))
	testing.expect_value(t, connection_monotonic_deadline(&e, {_nsec = min(i64)}, sample), i64(1))
}

// core:net has no value for a system_code, an allocation_cause or a kind such
// as .Wrong_Task: translate reports Unknown, and translate_kept keeps the
// runtime Error on the Transport, first one wins, for the Stream to return.
@(test)
translate_kept_keeps_what_net_cannot_carry :: proc(t: ^testing.T) {
	s: Connection_Transport
	system := Platform_Error(54)
	testing.expect_value(t, connection_translate_kept(&s, system, false), net.TCP_Recv_Error.Unknown)
	testing.expect_value(t, s.cause, system)
	testing.expect_value(t, connection_translate_kept(&s, .Wrong_Task, true), net.TCP_Send_Error.Unknown)
	testing.expect_value(t, s.cause, system)

	// What core:net carries is not kept.
	other: Connection_Transport
	testing.expect_value(t, connection_translate_kept(&other, .EOF, false), net.Connection_Error.Peer_Closed)
	testing.expect_value(t, other.cause, nil)
}

// linger refuses a transport that was never bound.
@(test)
linger_refuses_an_unbound_transport :: proc(t: ^testing.T) {
	blank: Connection_Transport
	testing.expect_value(t, connection_linger(nil, {}), rt.General_Error.Invalid_Config)
	testing.expect_value(t, connection_linger(&blank, {}), rt.General_Error.Invalid_Config)
}

// Each runtime Error becomes the core:net value a transport would report; a
// network cause the runtime recorded passes through unchanged.
@(test)
translate_maps_each_runtime_error_to_its_net_value :: proc(t: ^testing.T) {
	for write in ([2]bool{false, true}) {
		testing.expect_value(t, connection_translate({}, write), nil)
		testing.expect_value(t, connection_translate(.EOF, write), net.Connection_Error.Peer_Closed)
		testing.expect_value(t, connection_translate(.Handle_Closed, write), net.Connection_Error.Closed)
		testing.expect_value(t, connection_translate(.Host_Cancelled, write), net.Connection_Error.Cancelled)
		testing.expect_value(t, connection_translate(net.Connection_Error.No_Progress, write), net.Connection_Error.No_Progress)
		testing.expect_value(t, connection_translate(.Deadline_Exceeded, write), connection_timed_out(write))
		reset := net.TCP_Recv_Error.Connection_Closed

		testing.expect_value(t, connection_translate(reset, write), net.TCP_Recv_Error.Connection_Closed)
	}

	testing.expect_value(t, connection_timed_out(false), net.TCP_Recv_Error.Timeout)
	testing.expect_value(t, connection_timed_out(true), net.TCP_Send_Error.Timeout)
	testing.expect_value(t, connection_translate(.Capacity, false), net.TCP_Recv_Error.Unknown)
	testing.expect_value(t, connection_translate(.Capacity, true), net.TCP_Send_Error.Unknown)
	// A cause core:net carries is not kept on the transport.
	s: Connection_Transport
	reset := net.TCP_Send_Error.Connection_Closed

	testing.expect_value(t, connection_translate_kept(&s, reset, true), net.TCP_Send_Error.Connection_Closed)
	testing.expect_value(t, s.cause, nil)
}

// An executor or transport that was never initialized has no connection to
// fail: every call refuses it and no fault is recorded.
@(test)
an_uninitialized_executor_refuses_every_call_without_a_fault :: proc(t: ^testing.T) {
	blank: Connection_Executor
	transport: Connection_Transport
	testing.expect_value(t, connection_drive(nil), rt.Resume_Result.Done)
	testing.expect_value(t, connection_drive(&blank), rt.Resume_Result.Done)
	testing.expect(t, !connection_quiescent(nil) && !connection_quiescent(&blank))
	connection_abort(nil)
	connection_abort(&blank)
	testing.expect_value(t, connection_try_schedule(&blank, proc(_: rawptr) {}, nil), .Wrong_Task)
	testing.expect_value(t, connection_wall_budget(&blank), time.Time{_nsec = 1})
	expired := connection_tick_budget(&blank)
	testing.expect(t, time.tick_diff(time.tick_now(), expired) < 0, "already expired")
	testing.expect_value(t, connection_budget_error(&blank), net.Connection_Error.Invalid_Connection)
	testing.expect(t, connection_executor(&blank) == {})
	testing.expect(t, connection_stream(nil) == {} && connection_stream(&transport) == {})
	testing.expect_value(t, connection_fault(nil), Connection_Fault.None)
	testing.expect_value(t, connection_fault(&blank), Connection_Fault.None)
	testing.expect_value(t, connection_set_request_budget(nil, {}), rt.General_Error.Invalid_Config)
	testing.expect_value(t, connection_set_request_budget(&blank, {}), rt.General_Error.Invalid_Config)
	testing.expect_value(t, connection_init_executor(nil, nil, nil), rt.General_Error.Invalid_Config)
	testing.expect_value(t, connection_init_transport(nil, &blank, {}), rt.General_Error.Invalid_Config)
	testing.expect_value(t, connection_init_transport(&transport, &blank, {}), rt.General_Error.Invalid_Config)
	state, error := connection_probe_stream(nil)
	testing.expect(t, state == .Invalid && error == General_Error.Invalid_Config)
	state, error = connection_probe_stream(&transport)
	testing.expect(t, state == .Invalid && error == General_Error.Invalid_Config)
	testing.expect_value(t, connection_linger(&transport, {}), rt.General_Error.Invalid_Config)
}

// What an owning task observes through an executor with no transport, run on
// a runtime without I/O; the test checks it after the task finished.
Connection_Owner_Probe :: struct {
	r:                                              rt.Runtime,
	task, other:                                    rt.Task,
	loop, full, spare:                              Connection_Executor,
	transport:                                      Connection_Transport,
	done:                                           sync.Sema,
	no_cancel, not_owner, clockless, other_clock:   rt.Error,
	passed, valid, again, unbound:                  rt.Error,
	open_wall:                                      time.Time,
	open_tick:                                      time.Tick,
	open_budget:                                    net.Network_Error,
	request, request_passed, request_clear:         rt.Error,
	capped_wall:                                    time.Time,
	capped_tick:                                    time.Tick,
	schedules:                                      int,
	overflow:                                       rt.Error,
	overflow_fault:                                 Connection_Fault,
	nil_callback, after_fault, request_after_fault: rt.Error,
	callback_fault:                                 Connection_Fault,
	faulted_executor:                               net.Async_Executor,
	faulted_budget:                                 net.Network_Error,
	live_executor:                                  bool,
}

owner_probe_resume :: proc(p: rawptr) -> rt.Resume_Result {
	s := cast(^Connection_Owner_Probe)p
	r := &s.r

	if s.passed != nil || s.valid != nil || s.schedules != 0 {
		// The fault raised below woke the task again; there is nothing left.
		return .Done
	}

	// init_executor checks the task, then the budget's clock and time.
	s.task.on_cancel = nil
	s.no_cancel = connection_init_executor(&s.spare, r, &s.task)
	s.task.on_cancel = proc(_: rawptr) -> rt.Resume_Result {return .Done}
	s.not_owner = connection_init_executor(&s.spare, r, &s.other)
	s.clockless = connection_init_executor(&s.spare, r, &s.task, {at = 5})
	now := rt.deadline_after(r, 0)
	s.other_clock = connection_init_executor(&s.spare, r, &s.task, {epoch = now.epoch + 1, at = now.at + 1})
	s.passed = connection_init_executor(&s.spare, r, &s.task, {epoch = now.epoch, at = 1})
	s.valid = connection_init_executor(&s.loop, r, &s.task)
	s.again = connection_init_executor(&s.loop, r, &s.task)
	s.unbound = connection_init_transport(&s.transport, &s.loop, {})

	// No budget: no wall time, no tick, no budget error.
	s.open_wall = connection_wall_budget(&s.loop)
	s.open_tick = connection_tick_budget(&s.loop)
	s.open_budget = connection_budget_error(&s.loop)
	s.live_executor = connection_executor(&s.loop) != {}
	s.request = connection_set_request_budget(&s.loop, rt.deadline_after(r, time.Hour))
	s.capped_wall = connection_wall_budget(&s.loop)
	s.capped_tick = connection_tick_budget(&s.loop)
	s.request_passed = connection_set_request_budget(&s.loop, {epoch = now.epoch, at = 1})
	s.request_clear = connection_set_request_budget(&s.loop, {})

	// The deferred queue holds 32 callbacks; one more fails the connection.
	assert(connection_init_executor(&s.full, r, &s.task) == nil)

	for _ in 0 ..< 40 {
		error := connection_try_schedule(&s.full, proc(_: rawptr) {}, nil)

		if error != nil {
			s.overflow = error
			break
		}

		s.schedules += 1
	}

	s.overflow_fault = connection_fault(&s.full)

	// A callback-less schedule fails the connection; later calls are refused.
	s.nil_callback = connection_try_schedule(&s.loop, nil, nil)
	s.callback_fault = connection_fault(&s.loop)
	s.after_fault = connection_try_schedule(&s.loop, proc(_: rawptr) {}, nil)
	s.request_after_fault = connection_set_request_budget(&s.loop, {})
	s.faulted_executor = connection_executor(&s.loop)
	s.faulted_budget = connection_budget_error(&s.loop)

	return .Done
}

@(test)
an_owning_task_initializes_budgets_and_records_the_first_fault :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	s := new(Connection_Owner_Probe)
	defer free(s)
	assert(rt.init(&s.r, {workers = 1, task_capacity = 2, io_capacity = 0}) == nil)
	s.task = {
		data = s,
		resume = owner_probe_resume,
		on_cancel = proc(_: rawptr) -> rt.Resume_Result {return .Done},
		on_done = proc(p: rawptr) {sync.post(&(cast(^Connection_Owner_Probe)p).done)},
	}
	s.other = {
		resume = proc(_: rawptr) -> rt.Resume_Result {return .Waiting},
	}

	assert(rt.register(&s.r, &s.task) == nil)
	assert(rt.register(&s.r, &s.other) == nil)
	assert(rt.wake(&s.r, &s.task))
	assert(rt.start(&s.r) == nil)
	finished := sync.sema_wait_with_timeout(&s.done, 5 * time.Second)
	assert(rt.unregister(&s.r, &s.other) == nil)
	assert(rt.wait_idle(&s.r) == nil)
	assert(rt.destroy(&s.r) == nil)

	if !testing.expect(t, finished, "the owning task finished") {
		return
	}

	testing.expect_value(t, s.no_cancel, rt.General_Error.Invalid_Config)
	testing.expect_value(t, s.not_owner, .Wrong_Task)
	testing.expect_value(t, s.clockless, rt.General_Error.Invalid_Config)
	testing.expect_value(t, s.other_clock, rt.General_Error.Invalid_Config)
	testing.expect_value(t, s.passed, .Deadline_Exceeded)
	testing.expect_value(t, s.valid, nil)
	testing.expect_value(t, s.again, rt.General_Error.Already_Initialized)
	testing.expect_value(t, s.unbound, .Handle_Closed)
	testing.expect_value(t, s.open_wall, time.Time{})
	testing.expect_value(t, s.open_tick, time.Tick{})
	testing.expect_value(t, s.open_budget, nil)
	testing.expect(t, s.live_executor)
	testing.expect_value(t, s.request, nil)
	testing.expect(t, s.capped_wall != {} && s.capped_tick != {}, "a request cap has a wall time and a tick")
	testing.expect_value(t, s.request_passed, .Deadline_Exceeded)
	testing.expect_value(t, s.request_clear, nil)
	testing.expect_value(t, s.schedules, 32)
	testing.expect_value(t, s.overflow, .Capacity)
	testing.expect_value(t, s.overflow_fault, Connection_Fault.Queue_Overflow)
	testing.expect_value(t, s.nil_callback, .Invalid_Task)
	testing.expect_value(t, s.callback_fault, Connection_Fault.Invalid_Callback)
	testing.expect_value(t, s.after_fault, .Handle_Closed)
	testing.expect_value(t, s.request_after_fault, .Handle_Closed)
	testing.expect(t, s.faulted_executor == {})
	testing.expect_value(t, s.faulted_budget, net.Connection_Error.Invalid_Connection)
	// After the task, the executors answer from on_done's point of view.
	testing.expect_value(t, connection_fault(&s.loop), Connection_Fault.Invalid_Callback)
	testing.expect_value(t, connection_fault(&s.full), Connection_Fault.Queue_Overflow)
}

// connection_linger_step records why the linger ended: its bound once that
// passed, a failed read before it, and nothing when there is no linger or the
// transport was aborted. The socket names no descriptor, so every read fails.
@(test)
connection_linger_step_records_why_it_ended :: proc(t: ^testing.T) {
	r: rt.Runtime
	testing.expect(t, rt.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, rt.destroy(&r) == nil)
	e := Connection_Executor {
		_runtime = &r,
	}
	close: net.Async_Operation

	past := Connection_Transport {
		_executor = &e,
		_socket   = {_runtime = &r},
		_close    = {op = &close},
		_linger   = deadline_from_tick(&r, time.tick_add(time.tick_now(), -time.Second)),
	}
	testing.expect_value(t, connection_linger_step(&past), Connection_Linger_Step.Done)
	testing.expect_value(t, past.linger_ended, Linger_End.Deadline)

	failed := Connection_Transport {
		_executor  = &e,
		_socket    = {_runtime = &r},
		_close     = {op = &close},
		_linger    = rt.deadline_after(&r, time.Hour),
		_lingering = true,
	}
	testing.expect_value(t, connection_linger_step(&failed), Connection_Linger_Step.Done)
	testing.expect_value(t, failed.linger_ended, Linger_End.Read_Failed)
	testing.expect(t, failed._linger == {})

	aborted := Connection_Transport {
		_executor = &e,
		_socket   = {_runtime = &r},
		_close    = {op = &close},
		_linger   = rt.deadline_after(&r, time.Hour),
		_aborted  = true,
	}
	testing.expect_value(t, connection_linger_step(&aborted), Connection_Linger_Step.Done)
	testing.expect_value(t, aborted.linger_ended, Linger_End.None)

	none := Connection_Transport {
		_executor = &e,
		_close    = {op = &close},
	}
	testing.expect_value(t, connection_linger_step(&none), Connection_Linger_Step.Done)
	testing.expect_value(t, none.linger_ended, Linger_End.None)
}
