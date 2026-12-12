package async

import "base:runtime"
import "core:log"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

// How many TCP closes the linger loop runs, and how many at once.
LINGER_LOOP_CLOSES :: 2000
LINGER_LOOP_BATCH :: 8
// What the peer sends before the close, which the closer reads first.
LINGER_LOOP_INPUT :: 8 * 1024

// One TCP close whose peer ends as soon as the linger's read is armed: from
// the closing task itself (the end arrives while the task runs) or from a
// thread woken then (it arrives while the task waits, or while it returns).
Linger_Loop_Closer :: struct {
	task:       Task,
	r:          ^Runtime,
	socket:     Socket,
	stream:     Stream,
	peer:       net.TCP_Socket,
	inline_end: bool,
	closing:    sync.Sema,
	posted:     bool,
	step:       enum {
		Begin,
		Read,
		Close,
		Finished,
	},
	read:       int,
	buffer:     [4096]u8,
	started:    time.Tick,
	took:       time.Duration,
	linger_end: Linger_End,
	error:      Error,
	finished:   sync.Sema,
}

linger_loop_end_peer :: proc(peer: net.TCP_Socket) {
	_ = net.shutdown(peer, .Both)
	net.close(peer)
}

linger_loop_peer :: proc(c: ^Linger_Loop_Closer) {
	if !sync.sema_wait_with_timeout(&c.closing, 30 * time.Second) {
		return
	}

	linger_loop_end_peer(c.peer)
}

linger_loop_wait :: proc(c: ^Linger_Loop_Closer, read: bool) -> Resume_Result {
	switch stream_wait(&c.stream, read, false, {}) {
	case nil:
		return .Yield
	case .Pending:
		return .Waiting
	}

	return .Yield
}

linger_loop_resume :: proc(data: rawptr) -> Resume_Result {
	c := cast(^Linger_Loop_Closer)data

	for {
		switch c.step {
		case .Begin:
			if error := accept_tcp(&c.stream, &c.task, c.socket, {}); error != nil {
				c.error = error
				_ = close(c.socket)
				c.step = .Finished
				continue
			}
			c.step = .Read
		case .Read:
			for c.read < LINGER_LOOP_INPUT {
				n, error := stream_read(&c.stream, c.buffer[:], {})
				if error == .Pending {
					return linger_loop_wait(c, true)
				}
				if error != nil {
					c.error = error
					stream_abort(&c.stream)
					stream_destroy(&c.stream)
					c.step = .Finished
					return .Done
				}
				c.read += n
			}
			c.started = time.tick_now()
			c.step = .Close
		case .Close:
			// A deadline far past the linger's own second: only the
			// linger's bound can end it short of the peer's end.
			error := stream_close(&c.stream, deadline_after(c.r, 30 * time.Second))
			if error == .Pending {
				if !c.posted {
					c.posted = true
					if c.inline_end {
						linger_loop_end_peer(c.peer)
					} else {
						sync.post(&c.closing)
					}
				}
				return linger_loop_wait(c, false)
			}
			c.took = time.tick_since(c.started)
			c.error = error
			c.linger_end = stream_linger_end(&c.stream)
			stream_destroy(&c.stream)
			c.step = .Finished
		case .Finished:
			return .Done
		}
	}
}

// A TCP close whose peer ends at once ends its linger on that end, every
// time: LINGER_LOOP_CLOSES closes, LINGER_LOOP_BATCH at once on four
// workers, the peer's end arriving while the closing task runs or while it
// waits. A missed readiness edge leaves the linger to its one-second bound,
// which records .Deadline.
@(test)
stream_close_linger_ends_on_the_peer_end_in_a_loop :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Minute)
	allocator := runtime.heap_allocator()
	r := new(Runtime, allocator)
	defer free(r, allocator)
	testing.expect(t, init(r, {workers = 4, task_capacity = LINGER_LOOP_BATCH, io_capacity = 2 * LINGER_LOOP_BATCH}) == nil)
	testing.expect(t, start(r) == nil)

	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	_ = set_close_on_exec(listener)
	defer net.close(listener)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	assert(endpoint_error == .None)

	closers := make([]Linger_Loop_Closer, LINGER_LOOP_BATCH, allocator)
	defer delete(closers, allocator)
	peers: [LINGER_LOOP_BATCH]^thread.Thread
	input: [LINGER_LOOP_INPUT]u8
	worst: time.Duration
	missed := 0

	for done := 0; done < LINGER_LOOP_CLOSES; done += LINGER_LOOP_BATCH {
		for &c, i in closers {
			c = {
				r          = r,
				inline_end = (done / LINGER_LOOP_BATCH + i) % 2 == 0,
			}
			client, dial_error := net.dial_tcp(endpoint)
			assert(dial_error == nil)
			_ = set_close_on_exec(client)
			accepted, _, accept_error := net.accept_tcp(listener)
			assert(accept_error == .None)
			_ = set_close_on_exec(accepted)
			sent, send_error := net.send_tcp(client, input[:])
			assert(send_error == nil && sent == len(input))
			c.peer = client
			peers[i] = nil
			if !c.inline_end {
				peers[i] = thread.create_and_start_with_poly_data(&c, linger_loop_peer)
			}
			c.task = {
				data    = &c,
				resume  = linger_loop_resume,
				on_done = proc(data: rawptr) {sync.post(&(cast(^Linger_Loop_Closer)data).finished)},
			}
			assert(register(r, &c.task) == nil)
			adopted: Runtime_Error
			c.socket, adopted = adopt(r, &c.task, accepted)
			assert(adopted == nil)
			assert(wake(r, &c.task))
		}

		for &c, i in closers {
			finished := sync.sema_wait_with_timeout(&c.finished, 30 * time.Second)
			testing.expectf(t, finished, "close %d finished", done + i)
			if peers[i] != nil {
				sync.post(&c.closing)
				thread.join(peers[i])
				thread.destroy(peers[i])
			} else if !c.posted {
				linger_loop_end_peer(c.peer)
			}
			testing.expectf(t, c.error == nil, "close %d: %v", done + i, c.error)
			if c.linger_end != .Peer_Closed {
				missed += 1
				log.errorf("close %d (peer ends %s): linger %v after %v", done + i, "inline" if c.inline_end else "from a thread", c.linger_end, c.took)
			}
			worst = max(worst, c.took)
		}

		// A finished task retires after its on_done: the next batch
		// registers once every slot is free again.
		testing.expect_value(t, wait_idle(r), nil)
	}

	log.infof("%d TCP closes, %d missed the peer's end; the slowest took %v", LINGER_LOOP_CLOSES, missed, worst)
	testing.expectf(t, missed == 0, "every linger ended on the peer's end: %d did not", missed)
	testing.expect_value(t, wait_idle(r), nil)
	shutdown(r)
	testing.expect_value(t, join(r), nil)
	testing.expect_value(t, destroy(r), nil)
}

// A completion a write's flush saw (s._yield, set by stream_tls_flush) is
// progress the caller can use now: stream_wait_progress reports it as such, so
// a caller that steps on after progress does not yield a resume for it. A
// yield the Stream requested (s._yield_requested: a dial's next step, a budget
// it cannot change yet) is not: the caller yields once.
Flush_Seen_Probe :: struct {
	task:       Task,
	socket:     Socket,
	stream:     Stream,
	error:      Error,
	progressed: bool,
	// What a yield the Stream requested (s._yield_requested) reports.
	requested_error:      Error,
	requested_progressed: bool,
	finished:   sync.Sema,
}

@(test)
stream_wait_progress_counts_a_completion_a_flush_saw :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 4, io_capacity = 8}) == nil)
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, _ := net.bound_endpoint(listener)
	client, dial_error := net.dial_tcp(endpoint)
	assert(dial_error == nil)
	peer, _, accept_error := net.accept_tcp(listener)
	assert(accept_error == .None)
	net.close(listener)
	defer net.close(peer)
	p := new(Flush_Seen_Probe)
	defer free(p)
	p.task = {
		data      = p,
		resume    = proc(data: rawptr) -> Resume_Result {
			p := cast(^Flush_Seen_Probe)data
			if error := accept_tcp(&p.stream, &p.task, p.socket, {}); error != nil {
				p.error = error
				_ = close(p.socket)
				return .Done
			}
			p.stream._yield = true
			p.error, p.progressed = stream_wait_progress(&p.stream, true, false, {})
			p.stream._yield_requested = true
			p.requested_error, p.requested_progressed = stream_wait_progress(&p.stream, true, false, {})
			stream_abort(&p.stream)
			stream_destroy(&p.stream)
			return .Done
		},
		on_cancel = proc(_: rawptr) -> Resume_Result {return .Done},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^Flush_Seen_Probe)data).finished)},
	}
	assert(register(&r, &p.task) == nil)
	adopted: Runtime_Error
	p.socket, adopted = adopt(&r, &p.task, client)
	assert(adopted == nil)
	assert(start(&r) == nil)
	assert(wake(&r, &p.task))
	testing.expect(t, sync.sema_wait_with_timeout(&p.finished, 10 * time.Second), "the probe finished")
	testing.expect_value(t, p.error, nil)
	testing.expect(t, p.progressed, "the flush's completion is progress")
	testing.expect_value(t, p.requested_error, nil)
	testing.expect(t, !p.requested_progressed, "a requested yield is not progress")
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}
