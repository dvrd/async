package async

import rt "runtime"
import "core:log"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"

Fault_Mode :: enum {
	Healthy,
	Overflow,
	Reentrant,
	Invalid_Callback,
	Foreign,
}

Fault_Probe :: struct {
	task:                    rt.Task,
	loop:                    Connection_Executor,
	backend:                 Connection_Transport,
	socket:                  rt.Socket,
	read_op:                 net.Async_Operation,
	rx:                      [3]u8,
	mode:                    Fault_Mode,
	resumes, ran, reads:     int,
	accepted:                int,
	first, second:           rt.Error,
	inner, result:           rt.Resume_Result,
	seen:                    Connection_Fault,
	closed_stream:           bool,
	done_quiescent:          bool,
	done_fault:              Connection_Fault,
	started, finished:       sync.Sema,
}

fault_probe_job :: proc(p: rawptr) {
	(cast(^Fault_Probe)p).ran += 1
}

fault_probe_reenter :: proc(p: rawptr) {
	s := cast(^Fault_Probe)p
	s.inner = connection_drive(&s.loop)
}

fault_probe_read :: proc(op: ^net.Async_Operation) {
	s := cast(^Fault_Probe)op.user_data
	assert(op.result.err == nil && op.result.count == len(s.rx))
	s.reads += 1
}

fault_probe_start :: proc(s: ^Fault_Probe) {
	assert(connection_init_executor(&s.loop, s.task.runtime, &s.task) == nil)
	assert(connection_init_transport(&s.backend, &s.loop, s.socket) == nil)
	s.read_op = {
		callback  = fault_probe_read,
		user_data = s,
	}

	assert(net.async_read(connection_stream(&s.backend), &s.read_op, s.rx[:]) == nil)
	loop := connection_executor(&s.loop)

	switch s.mode {
	case .Healthy, .Foreign:
	case .Overflow:
		for _ in 0 ..< len(s.loop._jobs) {
			loop.schedule(loop.data, fault_probe_job, s)
		}

		s.accepted = s.loop._count
		s.first = connection_try_schedule(&s.loop, fault_probe_job, s)
		s.second = connection_try_schedule(&s.loop, fault_probe_job, s)
		loop.schedule(loop.data, fault_probe_job, s)
	case .Reentrant:
		loop.schedule(loop.data, fault_probe_reenter, s)
		loop.schedule(loop.data, fault_probe_job, s)
	case .Invalid_Callback:
		s.first = connection_try_schedule(&s.loop, nil, nil)
		loop.schedule(loop.data, nil, nil)
	}
}

fault_probe_resume :: proc(p: rawptr) -> rt.Resume_Result {
	s := cast(^Fault_Probe)p
	s.resumes += 1

	if s.resumes == 1 {
		fault_probe_start(s)
		sync.post(&s.started)

		if s.mode == .Foreign {
			return .Waiting
		}
	}

	s.result = connection_drive(&s.loop)
	s.seen = connection_fault(&s.loop)

	if s.seen != .None {
		assert(s.result == .Done && connection_quiescent(&s.loop))
		assert(connection_stream(&s.backend) == {} && connection_executor(&s.loop) == {})
		assert(connection_budget_error(&s.loop) == net.Connection_Error.Invalid_Connection)
		assert(connection_set_request_budget(&s.loop, {}) == .Handle_Closed)
		assert(connection_drive(&s.loop) == .Done)
		_, closed := rt.read(s.socket, s.rx[:])
		s.closed_stream = closed == .Handle_Closed
	}

	if s.reads == 1 {
		return .Done
	}

	return s.result
}

Fault_Fixture :: struct {
	r:           rt.Runtime,
	probes:      [2]Fault_Probe,
	peers:       [2]net.TCP_Socket,
}

fault_fixture_start :: proc(f: ^Fault_Fixture, mode: Fault_Mode) {
	assert(rt.init(&f.r, {workers = 2, task_capacity = 2, io_capacity = 2}) == nil)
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
			on_cancel = proc(_: rawptr) -> rt.Resume_Result {return .Done},
			on_done = proc(p: rawptr) {
				s := cast(^Fault_Probe)p
				connection_abort(&s.loop)
				_ = connection_wall_budget(&s.loop)
				s.done_quiescent = connection_quiescent(&s.loop)
				s.done_fault = connection_fault(&s.loop)
				sync.post(&s.finished)
			},
		}

		client, dial_error := net.dial_tcp(endpoint)
		assert(dial_error == nil)
		accept_error: net.Accept_Error
		f.peers[index], _, accept_error = net.accept_tcp(listener)
		assert(accept_error == .None)
		assert(net.set_option(f.peers[index], .Receive_Timeout, 5 * time.Second) == .None)
		assert(rt.register(&f.r, &s.task) == nil)
		adopted: rt.Error
		s.socket, adopted = rt.adopt(&f.r, &s.task, client)
		assert(adopted == nil)
	}

	assert(rt.start(&f.r) == nil)
}

fault_fixture_finish :: proc(t: ^testing.T, f: ^Fault_Fixture, expected: Connection_Fault) {
	failed, healthy := &f.probes[0], &f.probes[1]
	testing.expect(t, sync.sema_wait_with_timeout(&failed.finished, 5 * time.Second))
	testing.expect_value(t, failed.seen, expected)
	testing.expect_value(t, failed.result, rt.Resume_Result.Done)
	testing.expect_value(t, failed.ran, 0)
	testing.expect_value(t, failed.reads, 0)
	testing.expect(t, failed.closed_stream)
	buffer: [8]u8
	received, error := net.recv_tcp(f.peers[0], buffer[:])
	testing.expect_value(t, received, 0)
	testing.expect(t, error == nil)

	assert(rt.wake(&f.r, &healthy.task))
	testing.expect(t, sync.sema_wait_with_timeout(&healthy.started, 5 * time.Second))
	sent, send_error := net.send_tcp(f.peers[1], []u8{'a', 'b', 'c'})
	testing.expect(t, send_error == nil && sent == 3)
	testing.expect(t, sync.sema_wait_with_timeout(&healthy.finished, 5 * time.Second))
	testing.expect_value(t, healthy.reads, 1)
	testing.expect_value(t, healthy.seen, Connection_Fault.None)

	testing.expect_value(t, healthy.done_fault, Connection_Fault.None)
	testing.expect_value(t, failed.done_fault, expected)
	testing.expect(t, failed.done_quiescent)
	testing.expect_value(t, healthy.rx, [3]u8{'a', 'b', 'c'})

	for peer in f.peers {
		net.close(peer)
	}

	testing.expect_value(t, rt.wait_idle(&f.r), nil)
	testing.expect_value(t, rt.destroy(&f.r), nil)
}

Linger_Probe :: struct {
	task:         rt.Task,
	loop:         Connection_Executor,
	backend:      Connection_Transport,
	socket:       rt.Socket,
	close_op:     net.Async_Operation,
	until:        time.Duration,
	abort_after:  time.Duration,
	abort_at:     rt.Deadline,
	began:        bool,
	aborted:      bool,
	linger_error: rt.Error,
	closed:       bool,
	close_error:  net.Network_Error,
	began_at:     time.Tick,
	closed_at:    time.Tick,
	quiescent:    bool,
	lingered:     bool,
	started:      sync.Sema,
	finished:     sync.Sema,
}

linger_probe_closed :: proc(op: ^net.Async_Operation) {
	s := cast(^Linger_Probe)op.user_data
	s.close_error = op.result.err
	s.closed_at = time.tick_now()
	sync.atomic_store(&s.closed, true)
}

linger_probe_resume :: proc(p: rawptr) -> rt.Resume_Result {
	s := cast(^Linger_Probe)p
	r := s.task.runtime
	if !s.began {
		s.began = true
		assert(connection_init_executor(&s.loop, r, &s.task) == nil)
		assert(connection_init_transport(&s.backend, &s.loop, s.socket) == nil)
		s.began_at = time.tick_now()
		if s.until > 0 {
			s.linger_error = connection_linger(&s.backend, rt.deadline_after(r, s.until))
		}
		s.close_op = {
			callback  = linger_probe_closed,
			user_data = s,
		}
		assert(net.async_close(connection_stream(&s.backend), &s.close_op) == nil)
		if s.abort_after > 0 {
			s.abort_at = rt.deadline_after(r, s.abort_after)
		}
		sync.post(&s.started)
	}
	if s.abort_at != {} && !s.aborted && rt.deadline_after(r, 0).at >= s.abort_at.at {
		s.aborted = true
		connection_abort(&s.loop)
	}
	result := connection_drive(&s.loop)
	if sync.atomic_load(&s.closed) {
		s.quiescent = connection_quiescent(&s.loop)
		s.lingered = s.backend._lingering
		return .Done
	}
	if result == .Waiting && s.abort_at != {} && !s.aborted {
		if rt.sleep_until_earlier(r, s.abort_at) != .Pending {
			return .Yield
		}
	}

	return result
}

Linger_Fixture :: struct {
	r:     rt.Runtime,
	probe: Linger_Probe,
	peer:  net.TCP_Socket,
}

linger_fixture_start :: proc(f: ^Linger_Fixture, until, abort_after: time.Duration) {
	assert(rt.init(&f.r, {workers = 2, task_capacity = 2, io_capacity = 2}) == nil)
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
		on_cancel = proc(_: rawptr) -> rt.Resume_Result {return .Done},
		on_done   = proc(p: rawptr) {sync.post(&(cast(^Linger_Probe)p).finished)},
	}
	client, dial_error := net.dial_tcp(endpoint)
	assert(dial_error == nil)
	accept_error: net.Accept_Error
	f.peer, _, accept_error = net.accept_tcp(listener)
	assert(accept_error == .None)
	assert(net.set_option(f.peer, .Receive_Timeout, 5 * time.Second) == .None)
	assert(rt.register(&f.r, &s.task) == nil)
	adopted: rt.Error
	s.socket, adopted = rt.adopt(&f.r, &s.task, client)
	assert(adopted == nil)
	assert(rt.start(&f.r) == nil)
}

linger_fixture_end :: proc(t: ^testing.T, f: ^Linger_Fixture) {
	net.close(f.peer)
	testing.expect_value(t, rt.wait_idle(&f.r), nil)
	testing.expect_value(t, rt.destroy(&f.r), nil)
}

DUPLEX_BYTES :: 4 << 20

Duplex_Probe :: struct {
	task:       rt.Task,
	loop:       Connection_Executor,
	backend:    Connection_Transport,
	socket:     rt.Socket,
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
	at_write:   Connection_Executor,
	at_read:    Connection_Executor,
	finished:   sync.Sema,
}

duplex_probe_resume :: proc(p: rawptr) -> rt.Resume_Result {
	s := cast(^Duplex_Probe)p
	r := s.task.runtime
	if !s.began {
		s.began = true
		assert(connection_init_executor(&s.loop, r, &s.task) == nil)
		assert(connection_init_transport(&s.backend, &s.loop, s.socket) == nil)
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
		assert(net.async_read(connection_stream(&s.backend), &s.read_op, s.input[:]) == nil)
		assert(net.async_write(connection_stream(&s.backend), &s.write_op, s.output) == nil)
	}
	if s.read_done && s.write_done && !s.closing {
		s.closing = true
		assert(net.async_close(connection_stream(&s.backend), &s.close_op) == nil)
	}
	result := connection_drive(&s.loop)
	if s.closed {
		return .Done
	}
	if s.read_done && s.write_done && !s.closing {
		return .Yield
	}

	return result
}

@(test)
deferred_queue_overflow_fails_its_connection_and_no_other :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	f := new(Fault_Fixture)
	defer free(f)
	fault_fixture_start(f, .Overflow)
	assert(rt.wake(&f.r, &f.probes[0].task))
	fault_fixture_finish(t, f, .Queue_Overflow)
	testing.expect_value(t, f.probes[0].accepted, len(f.probes[0].loop._jobs))
	testing.expect_value(t, f.probes[0].first, .Capacity)
	testing.expect_value(t, f.probes[0].second, .Handle_Closed)
	testing.expect_value(t, f.probes[0].loop.scheduled, u64(len(f.probes[0].loop._jobs)))
}

@(test)
reentrant_drive_fails_its_connection_and_runs_no_later_callback :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	f := new(Fault_Fixture)
	defer free(f)
	fault_fixture_start(f, .Reentrant)
	assert(rt.wake(&f.r, &f.probes[0].task))
	fault_fixture_finish(t, f, .Reentrant_Drive)
	testing.expect_value(t, f.probes[0].inner, rt.Resume_Result.Yield)
}

@(test)
schedule_without_a_callback_fails_its_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	f := new(Fault_Fixture)
	defer free(f)
	fault_fixture_start(f, .Invalid_Callback)
	assert(rt.wake(&f.r, &f.probes[0].task))
	fault_fixture_finish(t, f, .Invalid_Callback)
	testing.expect_value(t, f.probes[0].first, .Invalid_Task)
}

@(test)
use_outside_the_owning_task_fails_that_connection_without_touching_it :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	blank: Connection_Executor
	testing.expect_value(t, connection_drive(nil), rt.Resume_Result.Done)
	testing.expect_value(t, connection_drive(&blank), rt.Resume_Result.Done)
	testing.expect(t, !connection_quiescent(nil) && !connection_quiescent(&blank))
	connection_abort(nil)
	connection_abort(&blank)
	testing.expect_value(t, connection_try_schedule(&blank, fault_probe_job, nil), .Wrong_Task)
	testing.expect_value(t, connection_fault(nil), Connection_Fault.None)
	testing.expect_value(t, connection_fault(&blank), Connection_Fault.None)

	f := new(Fault_Fixture)
	defer free(f)
	fault_fixture_start(f, .Foreign)
	owner := &f.probes[0]
	assert(rt.wake(&f.r, &owner.task))
	assert(sync.sema_wait_with_timeout(&owner.started, 5 * time.Second))
	assert(rt.wait_idle(&f.r) == nil)

	testing.expect(t, !connection_quiescent(&owner.loop))
	connection_abort(&owner.loop)
	testing.expect_value(t, connection_wall_budget(&owner.loop), time.Time{_nsec = 1})
	expired := connection_tick_budget(&owner.loop)
	testing.expect(t, time.tick_diff(time.tick_now(), expired) < 0)
	testing.expect_value(t, connection_drive(&owner.loop), rt.Resume_Result.Done)
	testing.expect_value(t, connection_try_schedule(&owner.loop, fault_probe_job, owner), .Wrong_Task)
	testing.expect(t, connection_executor(&owner.loop) == {})
	fault_fixture_finish(t, f, .Wrong_Owner)
	testing.expect_value(t, owner.resumes, 2)
}

@(test)
a_lingering_close_reads_out_the_peer_until_its_end :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Linger_Fixture)
	defer free(f)
	linger_fixture_start(f, time.Hour, 0)
	block: [16 * 1024]u8
	for _ in 0 ..< 4 {
		sent, error := net.send_tcp(f.peer, block[:])
		assert(error == nil && sent == len(block))
	}
	assert(rt.wake(&f.r, &f.probe.task))
	testing.expect(t, sync.sema_wait_with_timeout(&f.probe.started, 5 * time.Second))
	testing.expect_value(t, f.probe.linger_error, nil)

	buffer: [64]u8
	received, error := net.recv_tcp(f.peer, buffer[:])
	testing.expectf(t, received == 0 && error == nil, "the peer read the end: %d %v", received, error)
	sent, send_error := net.send_tcp(f.peer, block[:])
	testing.expect(t, send_error == nil && sent == len(block), "the peer still sends")
	time.sleep(100 * time.Millisecond)
	testing.expect(t, !sync.atomic_load(&f.probe.closed), "the close waits for the peer's end")
	ended := time.tick_now()
	net.shutdown(f.peer, .Send)

	testing.expect(t, sync.sema_wait_with_timeout(&f.probe.finished, 30 * time.Second))
	testing.expect(t, f.probe.closed)
	testing.expect(t, f.probe.lingered, "the close read the peer out")
	testing.expect_value(t, f.probe.close_error, nil)
	testing.expect(t, f.probe.quiescent)
	testing.expectf(t, time.tick_diff(ended, f.probe.closed_at) < 30 * time.Second, "the close followed the peer's end: %v", time.tick_diff(ended, f.probe.closed_at))
	linger_fixture_end(t, f)
}

@(test)
a_lingering_close_ends_at_its_bound :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for until in ([2]time.Duration{2 * time.Second, 0}) {
		f := new(Linger_Fixture)
		linger_fixture_start(f, until, 0)
		assert(rt.wake(&f.r, &f.probe.task))
		testing.expect(t, sync.sema_wait_with_timeout(&f.probe.finished, 30 * time.Second))
		took := time.tick_diff(f.probe.began_at, f.probe.closed_at)
		testing.expect(t, f.probe.closed)
		testing.expect(t, f.probe.quiescent)
		testing.expectf(t, took < 30 * time.Second, "the close ended: %v", took)
		if until > 0 {
			testing.expect(t, f.probe.lingered, "the close lingered")
			testing.expectf(t, took >= until * 3 / 4, "the close ended at its bound: %v", took)
		} else {
			testing.expect(t, !f.probe.lingered, "the close did not linger")
		}
		linger_fixture_end(t, f)
		free(f)
	}
}

@(test)
abort_ends_a_lingering_close :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Linger_Fixture)
	defer free(f)
	linger_fixture_start(f, time.Minute, 100 * time.Millisecond)
	assert(rt.wake(&f.r, &f.probe.task))
	testing.expect(t, sync.sema_wait_with_timeout(&f.probe.finished, 30 * time.Second))
	took := time.tick_diff(f.probe.began_at, f.probe.closed_at)
	testing.expect(t, f.probe.aborted)
	testing.expectf(t, took >= 50 * time.Millisecond && took < 30 * time.Second, "the abort ended the linger: %v", took)
	linger_fixture_end(t, f)
}

@(test)
a_pending_read_waits_for_readiness_while_a_write_runs :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Linger_Fixture)
	defer free(f)
	assert(rt.init(&f.r, {workers = 2, task_capacity = 2, io_capacity = 2}) == nil)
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
		on_cancel = proc(_: rawptr) -> rt.Resume_Result {return .Done},
		on_done   = proc(p: rawptr) {sync.post(&(cast(^Duplex_Probe)p).finished)},
	}
	assert(rt.register(&f.r, &s.task) == nil)
	adopted: rt.Error
	s.socket, adopted = rt.adopt(&f.r, &s.task, client)
	assert(adopted == nil)
	assert(rt.start(&f.r) == nil)
	assert(rt.wake(&f.r, &s.task))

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
	time.sleep(50 * time.Millisecond)
	sent, send_error := net.send_tcp(f.peer, transmute([]u8)string("x"))
	testing.expect(t, send_error == nil && sent == 1, "the peer sent")

	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second), "the probe finished")
	testing.expect(t, s.read_done && s.read.err == nil && s.read.count == 1, "the read got the peer's octet")
	testing.expect(t, s.write_done && s.written.err == nil && s.written.count == DUPLEX_BYTES, "the write went out whole")
	w := &s.at_write
	log.infof(
		"%d MiB written: %d resumes (%d ready at once), %d writes (%d waited, %d partial); the pending read: %d recv, %d found nothing",
		DUPLEX_BYTES >> 20, w.resumes, w.queue_hops, w.writes, w.write_waits, w.partial_writes, w.reads, w.read_waits,
	)
	testing.expectf(t, w.resumes > 10, "%d resumes", w.resumes)
	allowed := 1 + w.queue_hops
	testing.expectf(t, allowed < w.resumes, "%d of %d waits found the socket ready", w.queue_hops, w.resumes)
	testing.expectf(t, w.reads <= allowed, "%d recv (%d found nothing) during %d resumes, %d of them ready at once", w.reads, w.read_waits, w.resumes, w.queue_hops)
	testing.expectf(t, s.at_read.reads == w.reads + 1, "%d recv in all", s.at_read.reads)
	linger_fixture_end(t, f)
}

Late_Read_Probe :: struct {
	task:        rt.Task,
	loop:        Connection_Executor,
	backend:     Connection_Transport,
	socket:      rt.Socket,
	read_op:     net.Async_Operation,
	rx:          [8]u8,
	input_first: bool,
	began:       bool,
	read:        net.Async_Result,
	read_done:   bool,
	finished:    sync.Sema,
}

late_read_resume :: proc(p: rawptr) -> rt.Resume_Result {
	s := cast(^Late_Read_Probe)p
	if !s.began {
		s.began = true
		assert(connection_init_executor(&s.loop, s.task.runtime, &s.task) == nil)
		assert(connection_init_transport(&s.backend, &s.loop, s.socket) == nil)
		s.loop._input_first = s.input_first
		s.read_op = {
			callback = proc(op: ^net.Async_Operation) {
				s := cast(^Late_Read_Probe)op.user_data
				s.read, s.read_done = op.result, true
			},
			user_data = s,
		}
		late := time.tick_add(time.tick_now(), -time.Second)
		assert(net.async_read(connection_stream(&s.backend), &s.read_op, s.rx[:], late) == nil)
	}
	result := connection_drive(&s.loop)
	if s.read_done {
		return .Done
	}

	return result
}

late_read_run :: proc(t: ^testing.T, input_first, queued: bool) -> net.Async_Result {
	r: rt.Runtime
	assert(rt.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	listener, error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(error == nil)
	endpoint, cause := net.bound_endpoint(listener)
	assert(cause == .None)
	client, dial_error := net.dial_tcp(endpoint)
	assert(dial_error == nil)
	peer, _, accept_error := net.accept_tcp(listener)
	assert(accept_error == .None)
	net.close(listener)
	defer net.close(peer)
	if queued {
		sent, send_error := net.send_tcp(peer, transmute([]u8)string("fin"))
		assert(send_error == nil && sent == 3)
		began := time.tick_now()
		for client_test_tcp_queued(client) < 3 && time.tick_since(began) < 30 * time.Second {
			time.sleep(time.Millisecond)
		}
		testing.expect_value(t, client_test_tcp_queued(client), 3)
	}

	s := new(Late_Read_Probe)
	defer free(s)
	s.input_first = input_first
	s.task = {
		data      = s,
		resume    = late_read_resume,
		on_cancel = proc(_: rawptr) -> rt.Resume_Result {return .Done},
		on_done   = proc(p: rawptr) {sync.post(&(cast(^Late_Read_Probe)p).finished)},
	}
	assert(rt.register(&r, &s.task) == nil)
	adopted: rt.Error
	s.socket, adopted = rt.adopt(&r, &s.task, client)
	assert(adopted == nil)
	assert(rt.start(&r) == nil)
	assert(rt.wake(&r, &s.task))
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second), "the probe finished")
	_ = rt.close(s.socket)
	rt.shutdown(&r)
	_ = rt.join(&r)
	_ = rt.destroy(&r)

	return s.read
}

@(test)
an_input_first_read_past_its_deadline_takes_what_the_socket_holds :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	read := late_read_run(t, true, true)
	testing.expectf(t, read.err == nil && read.count == 3, "the queued octets were read: %v", read)
	read = late_read_run(t, true, false)
	testing.expectf(t, read.err == net.TCP_Recv_Error.Timeout, "nothing queued: the read timed out: %v", read)
	read = late_read_run(t, false, true)
	testing.expectf(t, read.err == net.TCP_Recv_Error.Timeout, "without input first the deadline wins: %v", read)
}

READABLE_HELD_BYTES :: 2 << 20
Readable_Probe :: struct {
	task:          rt.Task,
	loop:          Connection_Executor,
	backend:       Connection_Transport,
	socket:        rt.Socket,
	write_op:      net.Async_Operation,
	close_op:      net.Async_Operation,
	output:        []u8,
	deadline:      time.Duration,
	write:         bool,
	began:         bool,
	readable:      bool,
	readable_error: net.Network_Error,
	waited_at, readable_at: time.Tick,
	write_done_at_readable: bool,
	write_done, closing, closed: bool,
	take, took:    bool,
	cancel_drives: int,
	drained:       bool,
	finished:      sync.Sema,
}

readable_probe_done :: proc(user: rawptr, error: net.Network_Error) {
	s := cast(^Readable_Probe)user
	s.readable, s.readable_error = true, error
	s.readable_at = time.tick_now()
	s.write_done_at_readable = s.write_done
}

readable_probe_resume :: proc(p: rawptr) -> rt.Resume_Result {
	s := cast(^Readable_Probe)p
	r := s.task.runtime
	if !s.began {
		s.began = true
		assert(connection_init_executor(&s.loop, r, &s.task) == nil)
		assert(connection_init_transport(&s.backend, &s.loop, s.socket) == nil)
		s.write_op = {
			callback = proc(op: ^net.Async_Operation) {
				(cast(^Readable_Probe)op.user_data).write_done = true
			},
			user_data = s,
		}
		s.close_op = {
			callback = proc(op: ^net.Async_Operation) {
				(cast(^Readable_Probe)op.user_data).closed = true
			},
			user_data = s,
		}
		if s.write {
			assert(net.async_write(connection_stream(&s.backend), &s.write_op, s.output) == nil)
		}
		s.waited_at = time.tick_now()
		deadline: time.Tick
		if s.deadline > 0 {
			deadline = time.tick_add(s.waited_at, s.deadline)
		}
		assert(connection_wait_readable(&s.backend, deadline, readable_probe_done, s) == nil)
	} else if s.take && !s.took {
		s.took = true
		return connection_suspend(&s.backend)
	}
	if readable_probe_may_close(s) {
		s.closing = true
		assert(net.async_close(connection_stream(&s.backend), &s.close_op) == nil)
	}
	result := connection_drive(&s.loop)
	if s.closed {
		return .Done
	}
	if readable_probe_may_close(s) {
		return .Yield
	}

	return result
}

readable_probe_may_close :: proc(s: ^Readable_Probe) -> bool {
	if !s.readable || s.closing {
		return false
	}

	return !s.write || (s.write_done && sync.atomic_load(&s.drained))
}

readable_fixture :: proc(f: ^Linger_Fixture, s: ^Readable_Probe) {
	assert(rt.init(&f.r, {workers = 1, task_capacity = 2, io_capacity = 2}) == nil)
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
	_ = net.set_option(client, .Send_Buffer_Size, 16 * 1024)
	_ = net.set_option(f.peer, .Receive_Buffer_Size, 16 * 1024)
	s.task = {
		data      = s,
		resume    = readable_probe_resume,
		on_cancel = proc(_: rawptr) -> rt.Resume_Result {return .Done},
		on_done   = proc(p: rawptr) {sync.post(&(cast(^Readable_Probe)p).finished)},
	}
	assert(rt.register(&f.r, &s.task) == nil)
	adopted: rt.Error
	s.socket, adopted = rt.adopt(&f.r, &s.task, client)
	assert(adopted == nil)
	assert(rt.start(&f.r) == nil)
	assert(rt.wake(&f.r, &s.task))
}

@(test)
a_readable_wait_wakes_on_input_while_a_write_is_held_back :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Linger_Fixture)
	defer free(f)
	s := new(Readable_Probe)
	defer free(s)
	s.write = true
	s.output = make([]u8, READABLE_HELD_BYTES)
	defer delete(s.output)
	readable_fixture(f, s)
	time.sleep(500 * time.Millisecond)
	testing.expect(t, !s.write_done)
	sent, send_error := net.send_tcp(f.peer, transmute([]u8)string("x"))
	testing.expect(t, send_error == nil && sent == 1, "the peer sent")
	for _ in 0 ..< 200 {
		if sync.atomic_load(&s.readable) do break
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, sync.atomic_load(&s.readable), "the wait ended on the peer's octet")
	testing.expect_value(t, s.readable_error, nil)
	testing.expect(t, !s.write_done_at_readable, "before the write drained")
	buffer: [64 * 1024]u8
	received := 0
	for received < READABLE_HELD_BYTES {
		n, recv_error := net.recv_tcp(f.peer, buffer[:])
		if recv_error != nil || n <= 0 do break
		received += n
	}
	testing.expect_value(t, received, READABLE_HELD_BYTES)
	sync.atomic_store(&s.drained, true)
	testing.expect(t, rt.wake(&f.r, &s.task), "the probe was woken to close")
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second), "the probe finished")
	linger_fixture_end(t, f)
}

@(test)
a_readable_wait_ends_when_a_suspend_took_the_readiness :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Linger_Fixture)
	defer free(f)
	s := new(Readable_Probe)
	defer free(s)
	s.take = true
	readable_fixture(f, s)
	time.sleep(100 * time.Millisecond)
	sent, send_error := net.send_tcp(f.peer, transmute([]u8)string("x"))
	testing.expect(t, send_error == nil && sent == 1, "the peer sent")
	for _ in 0 ..< 200 {
		if sync.atomic_load(&s.readable) do break
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, sync.atomic_load(&s.took), "a suspend took the readiness")
	testing.expect(t, sync.atomic_load(&s.readable), "the wait ended though its edge was taken")
	testing.expect_value(t, s.readable_error, nil)
	if !sync.atomic_load(&s.readable) {
		_, _ = net.send_tcp(f.peer, transmute([]u8)string("y"))
	}
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second), "the probe finished")
	linger_fixture_end(t, f)
}

@(test)
a_readable_wait_ends_at_its_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Linger_Fixture)
	defer free(f)
	s := new(Readable_Probe)
	defer free(s)
	s.deadline = 200 * time.Millisecond
	readable_fixture(f, s)
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second), "the probe finished")
	testing.expect(t, s.readable)
	testing.expect_value(t, s.readable_error, net.Network_Error(net.TCP_Recv_Error.Timeout))
	waited := time.tick_diff(s.waited_at, s.readable_at)
	testing.expectf(t, waited >= 200 * time.Millisecond && waited < 2 * time.Second, "ended after %v", waited)
	linger_fixture_end(t, f)
}

@(test)
a_readable_wait_ends_when_its_task_is_cancelled :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Linger_Fixture)
	defer free(f)
	s := new(Readable_Probe)
	defer free(s)
	readable_fixture(f, s)
	s.task.on_cancel = proc(p: rawptr) -> rt.Resume_Result {
		s := cast(^Readable_Probe)p
		if s.readable || s.cancel_drives >= 64 {
			return .Done
		}
		s.cancel_drives += 1
		_ = connection_drive(&s.loop)
		if s.readable {
			return .Done
		}
		return .Yield
	}
	time.sleep(100 * time.Millisecond)
	testing.expect_value(t, rt.cancel(&f.r, &s.task), nil)
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second), "the probe finished")
	testing.expect(t, s.readable, "the wait ended")
	testing.expect(t, s.readable_error != nil, "with the cancelled wait's failure")
	testing.expectf(t, s.cancel_drives <= 2, "%d drives", s.cancel_drives)
	linger_fixture_end(t, f)
}
