package connection

import async "../runtime"
import "core:log"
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

Fault_Mode :: enum {
	Healthy,
	Overflow,
	Reentrant,
	Invalid_Callback,
	Foreign,
}

// One raw connection: an executor and a transport over a real stream, with a
// pending read that only a healthy connection ever completes.
Fault_Probe :: struct {
	task:                    async.Task,
	loop:                    Executor,
	backend:                 Transport,
	socket:                  async.Socket,
	read_op:                 net.Async_Operation,
	rx:                      [3]u8,
	mode:                    Fault_Mode,
	resumes, ran, reads:     int,
	accepted:                int,
	first, second:           async.Error,
	inner, result:           async.Resume_Result,
	seen:                    Fault,
	closed_stream:           bool,
	// What on_done observed, where the task is no longer the running one.
	done_quiescent:          bool,
	done_fault:              Fault,
	started, finished:       sync.Sema,
}

fault_probe_job :: proc(p: rawptr) {
	(cast(^Fault_Probe)p).ran += 1
}

fault_probe_reenter :: proc(p: rawptr) {
	s := cast(^Fault_Probe)p
	s.inner = drive(&s.loop)
}

fault_probe_read :: proc(op: ^net.Async_Operation) {
	s := cast(^Fault_Probe)op.user_data
	assert(op.result.err == nil && op.result.count == len(s.rx))
	s.reads += 1
}

fault_probe_start :: proc(s: ^Fault_Probe) {
	assert(init_executor(&s.loop, s.task.runtime, &s.task).kind == .None)
	assert(init_transport(&s.backend, &s.loop, s.socket).kind == .None)
	s.read_op = {
		callback  = fault_probe_read,
		user_data = s,
	}

	assert(net.async_read(stream(&s.backend), &s.read_op, s.rx[:]) == nil)
	loop := executor(&s.loop)

	switch s.mode {
	case .Healthy, .Foreign:
	case .Overflow:
		// The protocol-facing schedule cannot report failure. Fill the queue
		// through it, then observe the rejection through the checked entry.
		for _ in 0 ..< len(s.loop._jobs) {
			loop.schedule(loop.data, fault_probe_job, s)
		}

		s.accepted = s.loop._count
		s.first = try_schedule(&s.loop, fault_probe_job, s)
		s.second = try_schedule(&s.loop, fault_probe_job, s)
		loop.schedule(loop.data, fault_probe_job, s)
	case .Reentrant:
		loop.schedule(loop.data, fault_probe_reenter, s)
		loop.schedule(loop.data, fault_probe_job, s)
	case .Invalid_Callback:
		s.first = try_schedule(&s.loop, nil, nil)
		loop.schedule(loop.data, nil, nil)
	}
}

fault_probe_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Fault_Probe)p
	s.resumes += 1

	if s.resumes == 1 {
		fault_probe_start(s)
		sync.post(&s.started)

		if s.mode == .Foreign {
			return .Waiting
		}
	}

	s.result = drive(&s.loop)
	s.seen = fault(&s.loop)

	if s.seen != .None {
		// The failed bridge is terminal and refuses further protocol work.
		assert(s.result == .Done && quiescent(&s.loop))
		assert(stream(&s.backend) == {} && executor(&s.loop) == {})
		assert(budget_error(&s.loop) == net.Connection_Error.Invalid_Connection)
		assert(set_request_budget(&s.loop, {}).kind == .Closed)
		assert(drive(&s.loop) == .Done)
		_, closed := async.read(s.socket, s.rx[:])
		s.closed_stream = closed.kind == .Closed
	}

	if s.reads == 1 {
		return .Done
	}

	return s.result
}

Fault_Fixture :: struct {
	r:           async.Runtime,
	probes:      [2]Fault_Probe,
	peers:       [2]net.TCP_Socket,
}

// Connection 0 runs the given mode; connection 1 is healthy on the same runtime.
fault_fixture_start :: proc(f: ^Fault_Fixture, mode: Fault_Mode) {
	assert(async.init(&f.r, {workers = 2, task_capacity = 2, io_capacity = 2}).kind == .None)
	listener, error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(error == nil)
	defer net.close(listener)
	endpoint, cause := net.bound_endpoint(listener)
	assert(cause == .None)

	for &s, index in f.probes {
		s.mode = mode if index == 0 else .Healthy
		s.task = {
			data = &s,
			resume = fault_probe_resume,
			on_cancel = proc(_: rawptr) -> async.Resume_Result {return .Done},
			on_done = proc(p: rawptr) {
				s := cast(^Fault_Probe)p
				abort(&s.loop)
				_ = wall_budget(&s.loop)
				s.done_quiescent = quiescent(&s.loop)
				s.done_fault = fault(&s.loop)
				sync.post(&s.finished)
			},
		}

		client, dial_error := net.dial_tcp(endpoint)
		assert(dial_error == nil)
		accept_error: net.Accept_Error
		f.peers[index], _, accept_error = net.accept_tcp(listener)
		assert(accept_error == .None)
		assert(net.set_option(f.peers[index], .Receive_Timeout, 5 * time.Second) == .None)
		assert(async.register(&f.r, &s.task).kind == .None)
		adopted: async.Error
		s.socket, adopted = async.adopt(&f.r, &s.task, client)
		assert(adopted.kind == .None)
	}

	assert(async.start(&f.r).kind == .None)
}

// The failed connection's peer reads end of stream; the healthy connection on
// the same runtime then completes an exchange, so the process and its other
// connections outlived the violation.
fault_fixture_finish :: proc(t: ^testing.T, f: ^Fault_Fixture, expected: Fault) {
	failed, healthy := &f.probes[0], &f.probes[1]
	testing.expect(t, sync.sema_wait_with_timeout(&failed.finished, 5 * time.Second))
	testing.expect_value(t, failed.seen, expected)
	testing.expect_value(t, failed.result, async.Resume_Result.Done)
	testing.expect_value(t, failed.ran, 0)
	testing.expect_value(t, failed.reads, 0)
	testing.expect(t, failed.closed_stream)
	buffer: [8]u8
	received, error := net.recv_tcp(f.peers[0], buffer[:])
	testing.expect_value(t, received, 0)
	testing.expect(t, error == nil)

	assert(async.wake(&f.r, &healthy.task))
	testing.expect(t, sync.sema_wait_with_timeout(&healthy.started, 5 * time.Second))
	sent, send_error := net.send_tcp(f.peers[1], []u8{'a', 'b', 'c'})
	testing.expect(t, send_error == nil && sent == 3)
	testing.expect(t, sync.sema_wait_with_timeout(&healthy.finished, 5 * time.Second))
	testing.expect_value(t, healthy.reads, 1)
	testing.expect_value(t, healthy.seen, Fault.None)

	// Asking a finished executor from on_done is not a violation: it reports
	// the fault that ended the connection, or none.
	testing.expect_value(t, healthy.done_fault, Fault.None)
	testing.expect_value(t, failed.done_fault, expected)
	testing.expect(t, failed.done_quiescent)
	testing.expect_value(t, healthy.rx, [3]u8{'a', 'b', 'c'})

	for peer in f.peers {
		net.close(peer)
	}

	testing.expect_value(t, async.wait_idle(&f.r).kind, async.Error_Kind.None)
	testing.expect_value(t, async.destroy(&f.r).kind, async.Error_Kind.None)
}

@(test)
deferred_queue_overflow_fails_its_connection_and_no_other :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	f := new(Fault_Fixture)
	defer free(f)
	fault_fixture_start(f, .Overflow)
	assert(async.wake(&f.r, &f.probes[0].task))
	fault_fixture_finish(t, f, .Queue_Overflow)
	testing.expect_value(t, f.probes[0].accepted, len(f.probes[0].loop._jobs))
	testing.expect_value(t, f.probes[0].first.kind, async.Error_Kind.Capacity)
	testing.expect_value(t, f.probes[0].second.kind, async.Error_Kind.Closed)
	testing.expect_value(t, f.probes[0].loop.scheduled, u64(len(f.probes[0].loop._jobs)))
}

@(test)
reentrant_drive_fails_its_connection_and_runs_no_later_callback :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	f := new(Fault_Fixture)
	defer free(f)
	fault_fixture_start(f, .Reentrant)
	assert(async.wake(&f.r, &f.probes[0].task))
	fault_fixture_finish(t, f, .Reentrant_Drive)
	testing.expect_value(t, f.probes[0].inner, async.Resume_Result.Yield)
}

@(test)
schedule_without_a_callback_fails_its_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	f := new(Fault_Fixture)
	defer free(f)
	fault_fixture_start(f, .Invalid_Callback)
	assert(async.wake(&f.r, &f.probes[0].task))
	fault_fixture_finish(t, f, .Invalid_Callback)
	testing.expect_value(t, f.probes[0].first.kind, async.Error_Kind.Invalid_Task)
}

@(test)
use_outside_the_owning_task_fails_that_connection_without_touching_it :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	// No executor, or one that was never initialized: nothing to fail.
	blank: Executor
	testing.expect_value(t, drive(nil), async.Resume_Result.Done)
	testing.expect_value(t, drive(&blank), async.Resume_Result.Done)
	testing.expect(t, !quiescent(nil) && !quiescent(&blank))
	abort(nil)
	abort(&blank)
	testing.expect_value(t, try_schedule(&blank, fault_probe_job, nil).kind, async.Error_Kind.Wrong_Task)
	testing.expect_value(t, fault(nil), Fault.None)
	testing.expect_value(t, fault(&blank), Fault.None)

	f := new(Fault_Fixture)
	defer free(f)
	fault_fixture_start(f, .Foreign)
	owner := &f.probes[0]
	assert(async.wake(&f.r, &owner.task))
	assert(sync.sema_wait_with_timeout(&owner.started, 5 * time.Second))
	assert(async.wait_idle(&f.r).kind == .None)

	// This thread is not the owning task. Each call is refused; the first one
	// records the fault and wakes the owner, which then fails its connection.
	testing.expect(t, !quiescent(&owner.loop))
	abort(&owner.loop)
	testing.expect_value(t, wall_budget(&owner.loop), time.Time{_nsec = 1})
	expired := tick_budget(&owner.loop)
	testing.expect(t, time.tick_diff(time.tick_now(), expired) < 0)
	testing.expect_value(t, drive(&owner.loop), async.Resume_Result.Done)
	testing.expect_value(t, try_schedule(&owner.loop, fault_probe_job, owner).kind, async.Error_Kind.Wrong_Task)
	testing.expect(t, executor(&owner.loop) == {})
	fault_fixture_finish(t, f, .Wrong_Owner)
	testing.expect_value(t, owner.resumes, 2)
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

// One raw transport that closes with a linger: the task binds it, sets the
// linger (until after the close, when nonzero), submits the Close operation
// and drives until its callback; it aborts abort_after after the close, when
// nonzero.
Linger_Probe :: struct {
	task:         async.Task,
	loop:         Executor,
	backend:      Transport,
	socket:       async.Socket,
	close_op:     net.Async_Operation,
	until:        time.Duration,
	abort_after:  time.Duration,
	abort_at:     async.Deadline,
	began:        bool,
	aborted:      bool,
	linger_error: async.Error,
	closed:       bool,
	close_error:  net.Network_Error,
	began_at:     time.Tick,
	closed_at:    time.Tick,
	quiescent:    bool,
	started:      sync.Sema,
	finished:     sync.Sema,
}

linger_probe_closed :: proc(op: ^net.Async_Operation) {
	s := cast(^Linger_Probe)op.user_data
	s.close_error = op.result.err
	s.closed_at = time.tick_now()
	sync.atomic_store(&s.closed, true)
}

linger_probe_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Linger_Probe)p
	r := s.task.runtime
	if !s.began {
		s.began = true
		assert(init_executor(&s.loop, r, &s.task).kind == .None)
		assert(init_transport(&s.backend, &s.loop, s.socket).kind == .None)
		if s.until > 0 {
			s.linger_error = linger(&s.backend, async.deadline_after(r, s.until))
		}
		s.close_op = {
			callback  = linger_probe_closed,
			user_data = s,
		}
		s.began_at = time.tick_now()
		assert(net.async_close(stream(&s.backend), &s.close_op) == nil)
		if s.abort_after > 0 {
			s.abort_at = async.deadline_after(r, s.abort_after)
		}
		sync.post(&s.started)
	}
	if s.abort_at != {} && !s.aborted && async.deadline_after(r, 0).at >= s.abort_at.at {
		s.aborted = true
		abort(&s.loop)
	}
	result := drive(&s.loop)
	if sync.atomic_load(&s.closed) {
		s.quiescent = quiescent(&s.loop)
		return .Done
	}
	if result == .Waiting && s.abort_at != {} && !s.aborted {
		if async.sleep_until_earlier(r, s.abort_at).kind != .Pending {
			return .Yield
		}
	}

	return result
}

Linger_Fixture :: struct {
	r:     async.Runtime,
	probe: Linger_Probe,
	peer:  net.TCP_Socket,
}

// A probe over loopback; peer is the blocking other end. The task waits for
// linger_fixture_go.
linger_fixture_start :: proc(f: ^Linger_Fixture, until, abort_after: time.Duration) {
	assert(async.init(&f.r, {workers = 2, task_capacity = 2, io_capacity = 2}).kind == .None)
	listener, error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(error == nil)
	defer net.close(listener)
	endpoint, cause := net.bound_endpoint(listener)
	assert(cause == .None)
	s := &f.probe
	s.until, s.abort_after = until, abort_after
	s.task = {
		data      = s,
		resume    = linger_probe_resume,
		on_cancel = proc(_: rawptr) -> async.Resume_Result {return .Done},
		on_done   = proc(p: rawptr) {sync.post(&(cast(^Linger_Probe)p).finished)},
	}
	client, dial_error := net.dial_tcp(endpoint)
	assert(dial_error == nil)
	accept_error: net.Accept_Error
	f.peer, _, accept_error = net.accept_tcp(listener)
	assert(accept_error == .None)
	assert(net.set_option(f.peer, .Receive_Timeout, 5 * time.Second) == .None)
	assert(async.register(&f.r, &s.task).kind == .None)
	adopted: async.Error
	s.socket, adopted = async.adopt(&f.r, &s.task, client)
	assert(adopted.kind == .None)
	assert(async.start(&f.r).kind == .None)
}

linger_fixture_end :: proc(t: ^testing.T, f: ^Linger_Fixture) {
	net.close(f.peer)
	testing.expect_value(t, async.wait_idle(&f.r).kind, async.Error_Kind.None)
	testing.expect_value(t, async.destroy(&f.r).kind, async.Error_Kind.None)
}

// What the peer sent before the close and goes on sending after it is read
// out: the peer reads the end (not a reset), and the close completes once the
// peer closed its side.
@(test)
a_lingering_close_reads_out_the_peer_until_its_end :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	f := new(Linger_Fixture)
	defer free(f)
	linger_fixture_start(f, 5 * time.Second, 0)
	block: [16 * 1024]u8
	for _ in 0 ..< 4 {
		sent, error := net.send_tcp(f.peer, block[:])
		assert(error == nil && sent == len(block))
	}
	assert(async.wake(&f.r, &f.probe.task))
	testing.expect(t, sync.sema_wait_with_timeout(&f.probe.started, 5 * time.Second))
	testing.expect_value(t, f.probe.linger_error.kind, async.Error_Kind.None)

	// The write side was shut: the peer reads the end, then may still send.
	buffer: [64]u8
	received, error := net.recv_tcp(f.peer, buffer[:])
	testing.expectf(t, received == 0 && error == nil, "the peer read the end: %d %v", received, error)
	sent, send_error := net.send_tcp(f.peer, block[:])
	testing.expect(t, send_error == nil && sent == len(block), "the peer still sends")
	time.sleep(100 * time.Millisecond)
	testing.expect(t, !sync.atomic_load(&f.probe.closed), "the close waits for the peer's end")
	ended := time.tick_now()
	net.shutdown(f.peer, .Send)

	testing.expect(t, sync.sema_wait_with_timeout(&f.probe.finished, 5 * time.Second))
	testing.expect(t, f.probe.closed)
	testing.expect_value(t, f.probe.close_error, nil)
	testing.expect(t, f.probe.quiescent)
	testing.expectf(t, time.tick_diff(ended, f.probe.closed_at) < 2 * time.Second, "the close followed the peer's end: %v", time.tick_diff(ended, f.probe.closed_at))
	linger_fixture_end(t, f)
}

// A peer that never ends: the close completes at the linger's bound. Without
// a linger the close is immediate.
@(test)
a_lingering_close_ends_at_its_bound :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	for until in ([2]time.Duration{200 * time.Millisecond, 0}) {
		f := new(Linger_Fixture)
		linger_fixture_start(f, until, 0)
		assert(async.wake(&f.r, &f.probe.task))
		testing.expect(t, sync.sema_wait_with_timeout(&f.probe.finished, 5 * time.Second))
		took := time.tick_diff(f.probe.began_at, f.probe.closed_at)
		testing.expect(t, f.probe.closed)
		testing.expect(t, f.probe.quiescent)
		if until > 0 {
			testing.expectf(t, took >= 150 * time.Millisecond && took < 2 * time.Second, "the close ended at its bound: %v", took)
		} else {
			testing.expectf(t, took < 150 * time.Millisecond, "the close was immediate: %v", took)
		}
		linger_fixture_end(t, f)
		free(f)
	}
}

// abort ends a linger at once.
@(test)
abort_ends_a_lingering_close :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	f := new(Linger_Fixture)
	defer free(f)
	linger_fixture_start(f, 5 * time.Second, 100 * time.Millisecond)
	assert(async.wake(&f.r, &f.probe.task))
	testing.expect(t, sync.sema_wait_with_timeout(&f.probe.finished, 5 * time.Second))
	took := time.tick_diff(f.probe.began_at, f.probe.closed_at)
	testing.expect(t, f.probe.aborted)
	testing.expectf(t, took >= 50 * time.Millisecond && took < 1 * time.Second, "the abort ended the linger: %v", took)
	linger_fixture_end(t, f)
}

// linger refuses a transport that was never bound.
@(test)
linger_refuses_an_unbound_transport :: proc(t: ^testing.T) {
	blank: Transport
	testing.expect_value(t, linger(nil, {}).kind, async.Error_Kind.Invalid_Config)
	testing.expect_value(t, linger(&blank, {}).kind, async.Error_Kind.Invalid_Config)
}

// A transport that writes a large buffer while a read waits for input that
// comes only at the end (plan 084, Saba's note on the bridge): the drives the
// write's readiness brings do not each try recv on the empty socket, and a
// write the socket takes in part is offered the rest in the same drive. The
// read still completes when the peer finally sends.
DUPLEX_BYTES :: 4 << 20

Duplex_Probe :: struct {
	task:       async.Task,
	loop:       Executor,
	backend:    Transport,
	socket:     async.Socket,
	read_op:    net.Async_Operation,
	write_op:   net.Async_Operation,
	close_op:   net.Async_Operation,
	input:      [4096]u8,
	output:     []u8,
	began:      bool,
	read_done:  bool,
	write_done: bool,
	closing:    bool,
	closed:     bool,
	read:       net.Async_Result,
	written:    net.Async_Result,
	// The bridge's counters when the write completed and when the read did.
	at_write:   Executor,
	at_read:    Executor,
	finished:   sync.Sema,
}

duplex_probe_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Duplex_Probe)p
	r := s.task.runtime
	if !s.began {
		s.began = true
		assert(init_executor(&s.loop, r, &s.task).kind == .None)
		assert(init_transport(&s.backend, &s.loop, s.socket).kind == .None)
		s.read_op = {
			callback = proc(op: ^net.Async_Operation) {
				s := cast(^Duplex_Probe)op.user_data
				s.read, s.read_done = op.result, true
				s.at_read = s.loop
			},
			user_data = s,
		}
		s.write_op = {
			callback = proc(op: ^net.Async_Operation) {
				s := cast(^Duplex_Probe)op.user_data
				s.written, s.write_done = op.result, true
				s.at_write = s.loop
			},
			user_data = s,
		}
		s.close_op = {
			callback = proc(op: ^net.Async_Operation) {
				(cast(^Duplex_Probe)op.user_data).closed = true
			},
			user_data = s,
		}
		assert(net.async_read(stream(&s.backend), &s.read_op, s.input[:]) == nil)
		assert(net.async_write(stream(&s.backend), &s.write_op, s.output) == nil)
	}
	if s.read_done && s.write_done && !s.closing {
		s.closing = true
		assert(net.async_close(stream(&s.backend), &s.close_op) == nil)
	}
	result := drive(&s.loop)
	if s.closed {
		return .Done
	}
	if s.read_done && s.write_done && !s.closing {
		// The callbacks just ran: close on the next resume.
		return .Yield
	}

	return result
}

@(test)
a_pending_read_waits_for_readiness_while_a_write_runs :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Linger_Fixture)
	defer free(f)
	assert(async.init(&f.r, {workers = 2, task_capacity = 2, io_capacity = 2}).kind == .None)
	listener, error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(error == nil)
	endpoint, cause := net.bound_endpoint(listener)
	assert(cause == .None)
	client, dial_error := net.dial_tcp(endpoint)
	assert(dial_error == nil)
	accept_error: net.Accept_Error
	f.peer, _, accept_error = net.accept_tcp(listener)
	assert(accept_error == .None)
	net.close(listener)
	assert(net.set_option(f.peer, .Receive_Timeout, 10 * time.Second) == .None)
	// A small send buffer, so the write waits for the peer many times on every
	// system (Linux's loopback takes megabytes at once otherwise). A small
	// receive buffer too would make Linux pace it by delayed ACKs, seconds.
	_ = net.set_option(client, .Send_Buffer_Size, 16 * 1024)

	s := new(Duplex_Probe)
	defer free(s)
	s.output = make([]u8, DUPLEX_BYTES)
	defer delete(s.output)
	for &c, i in s.output {
		c = u8(i % 251)
	}
	s.task = {
		data      = s,
		resume    = duplex_probe_resume,
		on_cancel = proc(_: rawptr) -> async.Resume_Result {return .Done},
		on_done   = proc(p: rawptr) {sync.post(&(cast(^Duplex_Probe)p).finished)},
	}
	assert(async.register(&f.r, &s.task).kind == .None)
	adopted: async.Error
	s.socket, adopted = async.adopt(&f.r, &s.task, client)
	assert(adopted.kind == .None)
	assert(async.start(&f.r).kind == .None)
	assert(async.wake(&f.r, &s.task))

	// The peer reads everything, in small pieces so the writer waits often.
	buffer: [16 * 1024]u8
	received, mismatch := 0, -1
	for received < DUPLEX_BYTES {
		n, recv_error := net.recv_tcp(f.peer, buffer[:])
		if recv_error != nil || n <= 0 {
			break
		}
		for c, i in buffer[:n] {
			if mismatch < 0 && c != u8((received + i) % 251) {
				mismatch = received + i
			}
		}
		received += n
	}
	testing.expect_value(t, received, DUPLEX_BYTES)
	testing.expect_value(t, mismatch, -1)
	// Only now does the read get its input.
	time.sleep(50 * time.Millisecond)
	sent, send_error := net.send_tcp(f.peer, transmute([]u8)string("x"))
	testing.expect(t, send_error == nil && sent == 1, "the peer sent")

	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second), "the probe finished")
	testing.expect(t, s.read_done && s.read.err == nil && s.read.count == 1, "the read got the peer's octet")
	testing.expect(t, s.write_done && s.written.err == nil && s.written.count == DUPLEX_BYTES, "the write went out whole")
	w := &s.at_write
	log.infof(
		"%d MiB written: %d resumes, %d writes (%d waited, %d partial); the pending read: %d recv, %d found nothing",
		DUPLEX_BYTES >> 20, w.resumes, w.writes, w.write_waits, w.partial_writes, w.reads, w.read_waits,
	)
	testing.expectf(t, w.resumes > 10, "%d resumes", w.resumes)
	testing.expectf(t, w.read_waits <= 4 && w.reads <= 4, "%d recv (%d found nothing) during %d resumes", w.reads, w.read_waits, w.resumes)
	testing.expectf(t, s.at_read.reads == w.reads + 1, "%d recv in all", s.at_read.reads)
	linger_fixture_end(t, f)
}
