package async_e2e

// A task that drives one Stream of the transport facade: it begins it (accept
// or dial), finishes the handshake, then echoes (a server) or sends a payload
// and reads it back (a client), closes, and retires once the Stream is
// quiescent.

import "base:runtime"
import "base:sanitizer"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import "shared:async/tls"

CHAIN :: #load("../../testdata/credentials/pss-ec-chain.pem")
KEY :: #load("../../testdata/credentials/p256.pem")
ROOT :: #load("../../testdata/credentials/pss-root.pem")
SERVER_NAME :: "synthetic.invalid"
ECHO_BYTES :: 1024

ALPN_OFFER := []string{async.ALPN_H2, async.ALPN_HTTP1}

Role :: enum {
	Accept_TCP,
	Accept_TLS,
	Dial,
}

Step :: enum {
	Begin,
	Handshake,
	Run,
	Close,
	Quiesce,
	Finished,
}

Peer :: struct {
	task:                     async.Task,
	r:                        ^async.Runtime,
	role:                     Role,
	// Accept roles: the adopted socket and the TLS configuration.
	socket:                   async.Socket,
	accept:                   async.Accept_TLS_Config,
	// Dial role. A zero deadline is set from timeout at the first resume.
	dial:                     async.Dial_Config,
	timeout:                  time.Duration,
	stream:                   async.Stream,
	step:                     Step,
	// A client sends payload and reads it back; a server echoes until the
	// peer closes.
	client:                   bool,
	payload:                  []u8,
	sent, received, echoed:   int,
	back:                     [ECHO_BYTES]u8,
	buffer:                   [4096]u8,
	have, out:                int,
	protocol:                 [16]u8,
	protocol_size:            int,
	handshakes:               int,
	begin_error:              async.Error,
	finish_error:             async.Error,
	error:                    async.Error,
	// The TLS failure behind error, and the step it happened at.
	// stream_failure when it failed: the TLS cause, if any.
	tls_error:                async.Error,
	failed_at:                Step,
	// Set when the handshake first waits.
	waiting:                  sync.Sema,
	waited:                   bool,
	cancels:                  int,
	// The Stream was quiescent when the task retired.
	quiescent_at_done:        bool,
	finished:                 sync.Sema,
	// stream_idle checks (stream_idle_test.odin); off by default.
	probe:                    Probe,
	// Writes go through stream_write_parts, the bytes cut into parts of
	// uneven sizes, empty ones among them, more than WRITE_PARTS_MAX per call.
	parts:                    bool,
	// With parts: the calls that took bytes, and an expired deadline refused.
	part_writes:              int,
	part_deadline:            async.Error,
}

// Writes data with stream_write, or with p.parts through peer_write_parts.
peer_write :: proc(p: ^Peer, data: []u8) -> (int, async.Error) {
	if p.parts {
		return peer_write_parts(p, data)
	}

	return async.stream_write(&p.stream, data, {})
}

// The sizes peer_write_parts cuts bytes into, in turn.
PEER_PART_SIZES :: [?]int{0, 1, 7, 0, 5, 3, 1, 0, 2, 4}

// Writes data through stream_write_parts, cut into PEER_PART_SIZES pieces
// (up to twice WRITE_PARTS_MAX of them, the last one taking the rest).
peer_write_parts :: proc(p: ^Peer, data: []u8) -> (int, async.Error) {
	if p.part_writes == 0 && p.part_deadline == nil {
		// A deadline of another runtime is refused before anything is taken.
		expired := async.Deadline{at = 1, epoch = ~u64(0)}
		_, p.part_deadline = async.stream_write_parts(&p.stream, [][]u8{data}, expired)
	}
	sizes := PEER_PART_SIZES
	parts: [2 * async.WRITE_PARTS_MAX][]u8
	at := 0
	for i in 0 ..< len(parts) - 1 {
		n := min(sizes[i % len(sizes)], len(data) - at)
		parts[i] = data[at:at + n]
		at += n
	}
	parts[len(parts) - 1] = data[at:]
	n, error := async.stream_write_parts(&p.stream, parts[:], {})
	if n > 0 {
		p.part_writes += 1
	}

	return n, error
}

peer_protocol :: proc(p: ^Peer) -> string {
	return string(p.protocol[:p.protocol_size])
}

peer_start :: proc(p: ^Peer, r: ^async.Runtime) {
	p.r = r
	p.task = {
		data      = p,
		resume    = peer_resume,
		on_cancel = peer_cancel,
		on_done   = proc(data: rawptr) {sync.post(&(cast(^Peer)data).finished)},
	}
}

// Adopts an accepted socket into p's task and starts it.
peer_accept :: proc(p: ^Peer, r: ^async.Runtime, accepted: net.TCP_Socket) {
	peer_start(p, r)
	assert(async.register(r, &p.task) == nil)
	adopted: async.Runtime_Error
	p.socket, adopted = async.adopt(r, &p.task, accepted)
	assert(adopted == nil)
	assert(async.wake(r, &p.task))
}

peer_dial :: proc(p: ^Peer, r: ^async.Runtime) {
	peer_start(p, r)
	p.role = .Dial
	assert(async.spawn(r, &p.task) == nil)
}

peer_record :: proc(p: ^Peer, error: async.Error) {
	if p.error == nil {
		p.error = error
		p.failed_at = p.step
		if p.step != .Begin && p.step != .Finished {
			p.tls_error = async.stream_failure(&p.stream)
		}
	}
}

// Fails t with everything known about p's error when it has one.
peer_expect_no_error :: proc(t: ^testing.T, name: string, p: ^Peer) {
	testing.expectf(
		t,
		p.error == nil,
		"%s: %v at step %v (failure %v); sent %d received %d echoed %d",
		name,
		p.error,
		p.failed_at,
		p.tls_error,
		p.sent,
		p.received,
		p.echoed,
	)
}

// Fails the exchange: teardown starts and the task waits for quiescence.
peer_fail :: proc(p: ^Peer, error: async.Error) -> async.Resume_Result {
	peer_record(p, error)
	async.stream_abort(&p.stream)
	p.step = .Quiesce
	return .Yield
}

peer_wait :: proc(p: ^Peer, read, write: bool) -> async.Resume_Result {
	error := async.stream_wait(&p.stream, read, write, {})
	switch error {
	case nil:
		return .Yield
	case .Pending:
		return .Waiting
	}
	if p.step == .Quiesce {
		return .Yield
	}

	return peer_fail(p, error)
}

peer_resume :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Peer)data

	// The handshake is left to dial_finish and accept_tls_finish, which drive
	// the Stream themselves.
	if p.step != .Begin && p.step != .Handshake && p.step != .Finished {
		if error := async.stream_drive(&p.stream); error != nil && p.step != .Quiesce {
			return peer_fail(p, error)
		}
	}

	for {
		switch p.step {
		case .Begin:
			error: async.Error
			switch p.role {
			case .Accept_TCP:
				error = async.accept_tcp(&p.stream, &p.task, p.socket, {})
			case .Accept_TLS:
				error = async.accept_tls_begin(&p.stream, &p.task, p.socket, p.accept)
			case .Dial:
				if p.dial.deadline == {} {
					p.dial.deadline = async.deadline_after(p.r, p.timeout if p.timeout > 0 else 10 * time.Second)
				}
				error = async.dial_begin(&p.stream, &p.task, p.dial)
			}
			if error != nil {
				p.begin_error = error
				peer_record(p, error)
				if p.role != .Dial {
					_ = async.close(p.socket)
				}
				p.step = .Finished
				continue
			}
			p.step = .Handshake

		case .Handshake:
			error: async.Error
			switch p.role {
			case .Accept_TCP:
			case .Accept_TLS:
				error = async.accept_tls_finish(&p.stream)
			case .Dial:
				error = async.dial_finish(&p.stream)
			}
			if error == .Pending {
				if !p.waited {
					p.waited = true
					sync.post(&p.waiting)
				}
				waited := async.accept_tls_wait(&p.stream) if p.role == .Accept_TLS else async.dial_wait(&p.stream)
				switch waited {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				}
				p.finish_error = waited
				return peer_fail(p, waited)
			}
			if error != nil {
				p.finish_error = error
				return peer_fail(p, error)
			}
			p.protocol_size = copy(p.protocol[:], p.stream.protocol)
			p.handshakes += 1
			p.step = .Run

		case .Run:
			result, done := peer_run(p)
			if !done {
				return result
			}
			if p.step == .Run {
				p.step = .Close
			}

		case .Close:
			if p.probe.on && !p.probe.graceful && !p.probe.checked {
				// stream_idle after stream_abort, then the abort's teardown.
				async.stream_abort(&p.stream)
				p.probe.aborted = async.stream_idle(&p.stream)
				p.probe.checked = true
				p.step = .Quiesce
				continue
			}
			error := async.stream_close(&p.stream, {})
			if error == .Pending {
				return peer_wait(p, false, false)
			}
			if error != nil {
				peer_record(p, error)
			}
			p.step = .Quiesce

		case .Quiesce:
			if async.stream_quiescent(&p.stream) {
				p.quiescent_at_done = true
				async.stream_destroy(&p.stream)
				p.step = .Finished
				continue
			}
			return peer_wait(p, false, false)

		case .Finished:
			return .Done
		}
	}
}

// One step of the exchange. done reports that it ended (or failed: then the
// step has moved on).
peer_run :: proc(p: ^Peer) -> (async.Resume_Result, bool) {
	if p.probe.on && p.probe.stage <= 3 {
		result, done := probe_run(p)
		if !done {
			return result, p.step != .Run
		}
	}
	for {
		if p.client {
			if p.sent < len(p.payload) {
				n, error := peer_write(p, p.payload[p.sent:])
				if error == .Pending {
					return peer_wait(p, false, true), p.step != .Run
				}
				if error != nil {
					return peer_fail(p, error), true
				}
				p.sent += n
				continue
			}
			if p.received < len(p.payload) {
				n, error := async.stream_read(&p.stream, p.back[p.received:len(p.payload)], {})
				if error == .Pending {
					return peer_wait(p, true, false), p.step != .Run
				}
				if error != nil {
					return peer_fail(p, error), true
				}
				p.received += n
				continue
			}
			return .Yield, true
		}

		if p.out < p.have {
			n, error := peer_write(p, p.buffer[p.out:p.have])
			if error == .Pending {
				return peer_wait(p, false, true), p.step != .Run
			}
			if error != nil {
				return peer_fail(p, error), true
			}
			p.out += n
			p.echoed += n
			continue
		}
		n, error := async.stream_read(&p.stream, p.buffer[:], {})
		if error == .Pending {
			return peer_wait(p, true, false), p.step != .Run
		}
		if error == .EOF {
			return .Yield, true
		}
		if error != nil {
			return peer_fail(p, error), true
		}
		p.have, p.out = n, 0
	}
}

peer_cancel :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Peer)data
	p.cancels += 1

	if p.step == .Begin {
		if p.role != .Dial {
			_ = async.close(p.socket)
		}
		p.step = .Finished
	}
	if p.step == .Finished {
		return .Done
	}
	async.stream_abort(&p.stream)
	_ = async.stream_drive(&p.stream)

	if async.stream_quiescent(&p.stream) {
		p.quiescent_at_done = true
		async.stream_destroy(&p.stream)
		p.step = .Finished
		return .Done
	}
	p.step = .Quiesce

	return .Waiting if async.stream_wait(&p.stream, false, false, {}) == .Pending else .Yield
}

new_runtime :: proc(r: ^async.Runtime) {
	assert(async.init(r, {workers = 2, task_capacity = 8, io_capacity = 16}) == nil)
	assert(async.start(r) == nil)
}

// How long end_runtime waits for a runtime to stop. One whose tasks all
// retired stops in milliseconds, and one whose tasks it cancels waits at most
// their close timeouts (SERVER_CLOSE_TIMEOUT, 5 s). The waits have no bound
// of their own: a stop that never finished held its test until the test's
// fail timeout (15 minutes for h2_reads_one_stream_while_others_stay_unread),
// and the report showed only that timeout, after every job had passed.
E2E_STOP_GUARD :: 60 * time.Second

E2E_Stop_Step :: enum {
	Wait_Idle,
	Join,
	Destroy,
	Stopped,
}

// One runtime stop on a thread of its own: the step it is at (atomic), what
// each step returned, and a post once it finished.
E2E_Stop :: struct {
	r:         ^async.Runtime,
	step:      E2E_Stop_Step,
	idle:      async.Runtime_Error,
	joined:    async.Runtime_Error,
	destroyed: async.Runtime_Error,
	done:      sync.Sema,
	// The thread that stops the runtime: joined and freed once the stop
	// finished (end_runtime_join), on the caller's allocator.
	worker:    ^thread.Thread,
}

// Waits until r is idle, shuts it down, joins and destroys it, on a thread
// of its own, and waits at most guard for that. When it finished, the caller
// joins the thread and frees the record (end_runtime_join). When it did not,
// r still runs, and the thread still uses r and the record: both must stay
// alive.
end_runtime_within :: proc(r: ^async.Runtime, guard: time.Duration) -> (^E2E_Stop, bool) {
	stop := new(E2E_Stop, runtime.heap_allocator())
	stop.r = r
	stop.worker = thread.create_and_start_with_poly_data(stop, proc(stop: ^E2E_Stop) {
		stop.idle = async.wait_idle(stop.r)
		sync.atomic_store(&stop.step, E2E_Stop_Step.Join)
		async.shutdown(stop.r)
		stop.joined = async.join(stop.r)
		sync.atomic_store(&stop.step, E2E_Stop_Step.Destroy)
		stop.destroyed = async.destroy(stop.r)
		sync.atomic_store(&stop.step, E2E_Stop_Step.Stopped)
		sync.post(&stop.done)
	})

	return stop, sync.sema_wait_with_timeout(&stop.done, guard)
}

// After a stop that finished: joins its thread and frees it and the record.
// The thread object comes from the caller's allocator (a test's tracked
// one): a thread that freed itself on exit (self_cleanup) could do so after
// the test's memory check, which then counted it as a leak.
end_runtime_join :: proc(stop: ^E2E_Stop) {
	thread.destroy(stop.worker)
	free(stop, runtime.heap_allocator())
}

// What the runtime's own records say about a stop that does not finish:
// the registry, each worker (its queue, whether a callback runs on it, its
// poll) and every registered task (its state and worker, and its callbacks
// by address: a symbolizer or the binary's map names them). Read without the
// locks, which a stuck callback may hold: a view for a report before the
// process ends, not a coherent snapshot (runtime_snapshot). wait_idle waits
// for every worker's count to be zero with no callback active.
E2E_REPORT_TASKS :: 64

e2e_runtime_report :: proc(b: ^strings.Builder, r: ^async.Runtime) {
	s := &r.scheduler
	fmt.sbprintfln(
		b,
		"runtime: registered %d, retiring %d, stopping %v, joined %v",
		s.registered,
		s.retiring,
		s.stopping,
		s.joined,
	)
	for &w in s.workers {
		fmt.sbprintfln(
			b,
			"worker %d: queued %d, callback running %v, parked %v, polling %v (blocked %v), stopping %v, tasks %d, in on_done %d",
			w.number,
			w.count,
			w.active,
			w.parked,
			w.polling,
			w.poll_blocked,
			w.stopping,
			w.registered,
			w.retiring,
		)
	}
	listed := 0
	for task := s.tasks; task != nil && listed < E2E_REPORT_TASKS; task = task.next {
		fmt.sbprintfln(
			b,
			"task %p: %v on worker %d, cancel requested %v, timer %v, waits %d, resume %p, on_cancel %p, on_done %p, data %p",
			task,
			task.state,
			task.affinity_worker,
			task.cancel_requested,
			task.timer_active,
			task.io_waiting,
			rawptr(task.resume),
			rawptr(task.on_cancel),
			rawptr(task.on_done),
			task.data,
		)
		listed += 1
	}
}

// Starts a thread that frees itself when fn returns, made with the heap
// allocator. A thread is freed by the allocator it was made with, and a test
// or a handler runs with a tracked one (the test runner's, a listener's): a
// thread that ends after the memory check would be counted as that
// allocator's leak. tools/harness/style.odin's detached rule allows a
// self-cleaning thread under tests/ only in the procedures it lists
// (STYLE_DETACH_HELPERS), this one among them;
// e2e_detach_makes_its_thread_with_the_heap proves it. The thread it returns
// is valid only until fn returns: then it frees itself.
e2e_detach :: proc(data: $T, fn: proc(data: T)) -> ^thread.Thread {
	context.allocator = runtime.heap_allocator()
	return thread.create_and_start_with_poly_data(data, fn, self_cleanup = true)
}

// The thread of e2e_detach_makes_its_thread_with_the_heap: it says it runs,
// then waits to be let go. Kept for the process's life: the thread may still
// be leaving the semaphores when the test ends.
E2E_Detach_Probe :: struct {
	running, release, ending: sync.Sema,
}

e2e_detach_probe: E2E_Detach_Probe

// While a thread e2e_detach started runs, it was made with the heap
// allocator, and the caller's allocator holds nothing of it.
@(test)
e2e_detach_makes_its_thread_with_the_heap :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	started: ^thread.Thread
	{
		context.allocator = mem.tracking_allocator(&track)
		started = e2e_detach(&e2e_detach_probe, proc(probe: ^E2E_Detach_Probe) {
			sync.post(&probe.running)
			sync.wait(&probe.release)
			sync.post(&probe.ending)
		})
	}
	testing.expect(t, sync.sema_wait_with_timeout(&e2e_detach_probe.running, 10 * time.Second), "the thread ran")
	// The thread waits for release, so it is still there.
	testing.expect(t, started.creation_allocator.procedure == runtime.heap_allocator_proc, "made with the heap allocator")
	testing.expect_value(t, len(track.allocation_map), 0)
	sync.post(&e2e_detach_probe.release)
	testing.expect(t, sync.sema_wait_with_timeout(&e2e_detach_probe.ending, 10 * time.Second), "the thread ended")
}

// How long h3e_worker lives on after it completed its Deferred: the listener
// may answer, end and be destroyed, and h3_server_shutdown_finishes_open_requests
// check its allocator, meanwhile, as with any thread a handler starts. Without
// e2e_detach that check counted the worker's thread as the listener's leak.
E2E_WORKER_LINGER :: 100 * time.Millisecond

end_runtime :: proc(t: ^testing.T, r: ^async.Runtime) {
	stop, stopped := end_runtime_within(r, E2E_STOP_GUARD)
	if !stopped {
		// The runtime's threads still use r and what its tasks hold, which
		// the caller frees once this returns: the process ends instead. The
		// test runner keeps a test's log until the test ends, so the step
		// goes to stderr.
		step := sync.atomic_load(&stop.step)
		report: strings.Builder
		strings.builder_init(&report, runtime.heap_allocator())
		e2e_runtime_report(&report, r)
		fmt.eprintfln(
			"end_runtime: the runtime did not stop within %v (stuck in %v)\n%s",
			E2E_STOP_GUARD,
			step,
			strings.to_string(report),
		)
		os.exit(1)
	}

	testing.expect_value(t, stop.idle, nil)
	testing.expect_value(t, stop.joined, nil)
	testing.expect_value(t, stop.destroyed, nil)
	end_runtime_join(stop)
}

// end_runtime leaves nothing allocated once it returns, its stop thread
// included: a test's memory check follows at once. A thread that freed
// itself on exit raced that check, and lost for a few tests of each
// sanitized run of this suite ("1 leak", a different set each run). Fifty
// rounds, each checked at once.
@(test)
end_runtime_frees_its_stop_before_it_returns :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for _ in 0 ..< 50 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, runtime.heap_allocator())
		defer mem.tracking_allocator_destroy(&track)
		context.allocator = mem.tracking_allocator(&track)
		r := new(async.Runtime, runtime.heap_allocator())
		new_runtime(r)
		end_runtime(t, r)
		free(r, runtime.heap_allocator())
		if !testing.expectf(t, len(track.allocation_map) == 0, "%d allocations left after end_runtime", len(track.allocation_map)) {
			return
		}
	}
}

// A runtime that does not stop: a task yields until it is let go, so
// wait_idle cannot return. end_runtime_within reports the step it is stuck
// in at the guard, instead of waiting with it; once the task is let go, the
// stop finishes.
@(test)
end_runtime_reports_a_runtime_that_does_not_stop :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r := new(async.Runtime, runtime.heap_allocator())
	defer free(r, runtime.heap_allocator())
	new_runtime(r)
	Spinner :: struct {
		task: async.Task,
		go:   bool,
	}
	spinner := new(Spinner, runtime.heap_allocator())
	defer free(spinner, runtime.heap_allocator())
	spinner.task = {
		data   = spinner,
		resume = proc(data: rawptr) -> async.Resume_Result {
			spinner := cast(^Spinner)data
			return .Done if sync.atomic_load(&spinner.go) else .Yield
		},
	}
	testing.expect_value(t, async.spawn(r, &spinner.task), nil)
	stop, stopped := end_runtime_within(r, 200 * time.Millisecond)
	testing.expect(t, !stopped, "a runtime with a yielding task did not stop")
	testing.expect_value(t, sync.atomic_load(&stop.step), E2E_Stop_Step.Wait_Idle)
	// The report names the task that keeps the runtime busy.
	report: strings.Builder
	strings.builder_init(&report, runtime.heap_allocator())
	defer strings.builder_destroy(&report)
	e2e_runtime_report(&report, r)
	text := strings.to_string(report)
	testing.expectf(t, strings.contains(text, "registered 1,"), "the report counts the task: %s", text)
	testing.expectf(t, strings.contains(text, fmt.tprintf("task %p:", &spinner.task)), "the report names the task: %s", text)
	sync.atomic_store(&spinner.go, true)
	testing.expect(t, sync.sema_wait_with_timeout(&stop.done, 20 * time.Second), "the stop finished once the task was done")
	testing.expect_value(t, sync.atomic_load(&stop.step), E2E_Stop_Step.Stopped)
	testing.expect_value(t, stop.idle, nil)
	testing.expect_value(t, stop.joined, nil)
	testing.expect_value(t, stop.destroyed, nil)
	end_runtime_join(stop)
}

// A loopback listener and its port.
// The raw sockets of this suite. core:net creates and accepts them without
// close-on-exec on Darwin, so a child process another test starts meanwhile
// (curl, an nghttp2 peer) inherits them: a socket a test then closes stays open
// in the child, and its peer never sees the close. A server waiting for that
// close (h2_server_output_rate_with_an_opted_out_response_beside, after its
// GOAWAY) waited out its close_timeout. Each is marked close-on-exec at once,
// as the library marks its own (async.set_close_on_exec).
e2e_dial_tcp :: proc(endpoint: net.Endpoint) -> (net.TCP_Socket, net.Network_Error) {
	socket, error := net.dial_tcp(endpoint)
	if error == nil {
		_ = async.set_close_on_exec(socket)
	}
	return socket, error
}

e2e_listen_tcp :: proc(endpoint: net.Endpoint) -> (net.TCP_Socket, net.Network_Error) {
	socket, error := net.listen_tcp(endpoint)
	if error == nil {
		_ = async.set_close_on_exec(socket)
	}
	return socket, error
}

e2e_accept_tcp :: proc(listener: net.TCP_Socket) -> (net.TCP_Socket, net.Endpoint, net.Accept_Error) {
	socket, source, error := net.accept_tcp(listener)
	if error == nil {
		_ = async.set_close_on_exec(socket)
	}
	return socket, source, error
}

// Ends a raw test socket's sending on the wire, then closes its descriptor.
// Marking a socket close-on-exec just after core:net made it leaves a window:
// a child process another test starts in it (an odin build, curl) still
// inherits the socket, and a plain close then leaves the connection open in
// the child until it exits. The websocket server waiting for a client's close
// waited out the 10 s its test gave it while an odin build held the client.
// Shutting the send side sends the FIN whoever holds a descriptor of it. Not
// .Both: once the peer has ended its own side, Darwin refuses .Both (ENOTCONN)
// and sends nothing. Input the socket never read still resets the connection
// at the close, after the FIN, when no child holds it.
e2e_close_tcp :: proc(socket: net.TCP_Socket) {
	_ = net.shutdown(socket, .Send)
	net.close(socket)
}

// A raw test socket closed while a child process runs is closed on the wire:
// its peer reads the end at once, not when the child exits (e2e_dial_tcp).
@(test)
e2e_sockets_close_while_a_child_process_runs :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	listener, port := loopback_listener()
	defer net.close(listener)
	client, dial_error := e2e_dial_tcp({net.IP4_Loopback, port})
	assert(dial_error == nil)
	server, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == nil)
	defer net.close(server)
	child, started := os.process_start({command = {"/bin/sleep", "5"}})
	testing.expect_value(t, started, nil)
	net.close(client)
	_ = net.set_option(server, .Receive_Timeout, 2 * time.Second)
	buffer: [16]u8
	n, error := net.recv_tcp(server, buffer[:])
	testing.expectf(t, n == 0 && error == nil, "the peer read the close at once: %d octets, %v", n, error)
	if started == nil {
		_ = os.process_kill(child)
		_, _ = os.process_wait(child, 5 * time.Second)
	}
}

loopback_listener :: proc() -> (net.TCP_Socket, int) {
	listener, listen_error := e2e_listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	assert(endpoint_error == .None)
	return listener, endpoint.port
}

// A connected pair over loopback: the client end and the accepted end.
loopback_pair :: proc() -> (client, accepted: net.TCP_Socket) {
	listener, port := loopback_listener()
	defer net.close(listener)
	dial_error: net.Network_Error
	client, dial_error = e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(dial_error == nil)
	accept_error: net.Accept_Error
	accepted, _, accept_error = e2e_accept_tcp(listener)
	assert(accept_error == .None)
	return
}

test_payload :: proc(buffer: []u8) {
	for &c, i in buffer {
		c = u8(i % 251)
	}
}

// The fork's blocking TLS client on the calling thread: handshake offering
// ALPN_OFFER, send payload, read it back, close. Returns the negotiated
// protocol and the bytes echoed.
blocking_tls_client :: proc(
	t: ^testing.T,
	client: net.TCP_Socket,
	payload: []u8,
	protocol: []u8,
	pause: time.Duration = 0,
) -> (
	protocol_size: int,
	echoed: int,
) {
	allocator := runtime.heap_allocator()
	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(roots)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	assert(net.set_option(client, .Send_Timeout, 5 * time.Second) == .None)

	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = client
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	config := tls.Config {
		server_name    = SERVER_NAME,
		root_cas       = roots.roots[:roots.count],
		next_protos    = ALPN_OFFER,
	}
	assert(tls.client(conn, net.tcp_connection(transport), config, allocator) == nil)
	defer tls.conn_close(conn)

	error := tls.handshake_until(conn, time.time_add(time.now(), 5 * time.Second))
	testing.expectf(t, error == nil, "client handshake: %v", error)
	if error != nil {
		return
	}
	protocol_size = copy(protocol, tls.connection_state(conn).negotiated_protocol)
	// Idle after the handshake for pause before the echo.
	time.sleep(pause)

	written, write_error := tls.write(conn, payload)
	testing.expectf(t, write_error == nil && written == len(payload), "client write: %v", write_error)
	received := make([]u8, len(payload), allocator)
	defer delete(received, allocator)

	for echoed < len(payload) {
		n, read_error := tls.read(conn, received[echoed:])
		testing.expectf(t, read_error == nil && n > 0, "client read: %v", read_error)
		if read_error != nil || n <= 0 {
			return
		}
		echoed += n
	}
	for c, i in received {
		if c != payload[i] {
			testing.expectf(t, false, "echo differs at byte %d", i)
			return protocol_size, 0
		}
	}

	return
}

// A TLS client and server whose writes go through stream_write_parts: the
// echo comes back whole although each call cuts the bytes into uneven parts,
// empty ones and more than WRITE_PARTS_MAX among them, and may take a prefix
// that ends inside a part.
@(test)
stream_write_parts_echoes_over_tls :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	roots := new(async.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := async.cert_pool_parse(roots, ROOT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer async.cert_pool_destroy(roots)
	r: async.Runtime
	new_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	payload: [ECHO_BYTES]u8
	test_payload(payload[:])
	client := new(Peer, allocator)
	defer free(client, allocator)
	client.client, client.payload, client.parts = true, payload[:], true
	client.dial = {
		host = "127.0.0.1",
		port = port,
		tls = async.Dial_TLS{server_name = SERVER_NAME, root_cas = roots, next_protos = ALPN_OFFER},
	}
	peer_dial(client, &r)

	accepted, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role, server.parts = .Accept_TLS, true
	server.accept = {
		certificates = {store},
		next_protos  = ALPN_OFFER,
	}
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 10 * time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	peer_expect_no_error(t, "client", client)
	peer_expect_no_error(t, "server", server)
	testing.expect_value(t, client.received, ECHO_BYTES)
	testing.expect(t, client.back == payload)
	testing.expect_value(t, server.echoed, ECHO_BYTES)
	testing.expect(t, client.part_writes > 0 && server.part_writes > 0)
	testing.expect_value(t, client.part_deadline, async.General_Error.Invalid_Config)
	testing.expect(t, client.quiescent_at_done && server.quiescent_at_done)

	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil)
}

// The same over TCP, where each call is one sendmsg of up to WRITE_PARTS_MAX
// parts.
@(test)
stream_write_parts_echoes_over_tcp :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r: async.Runtime
	new_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	payload: [ECHO_BYTES]u8
	test_payload(payload[:])
	client := new(Peer, allocator)
	defer free(client, allocator)
	client.client, client.payload, client.parts = true, payload[:], true
	client.dial = {host = "127.0.0.1", port = port}
	peer_dial(client, &r)

	accepted, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role, server.parts = .Accept_TCP, true
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 10 * time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	peer_expect_no_error(t, "client", client)
	peer_expect_no_error(t, "server", server)
	testing.expect_value(t, client.received, ECHO_BYTES)
	testing.expect(t, client.back == payload)
	testing.expect_value(t, server.echoed, ECHO_BYTES)
	// 1024 bytes in parts of at most 7, more non-empty ones to a call than
	// WRITE_PARTS_MAX: more than one call.
	testing.expect(t, client.part_writes > 1 && server.part_writes > 0)
	testing.expect_value(t, client.part_deadline, async.General_Error.Invalid_Config)
	testing.expect(t, client.quiescent_at_done && server.quiescent_at_done)

	end_runtime(t, &r)
}

// A TLS server task that writes and then waits on something other than its
// Stream: here a timer the test never lets fire, until it releases the task.
Parked_Writer :: struct {
	task:     async.Task,
	r:        ^async.Runtime,
	socket:   async.Socket,
	accept:   async.Accept_TLS_Config,
	stream:   async.Stream,
	step:     enum {
		Begin,
		Handshake,
		Write,
		Parked,
		Close,
		Quiesce,
		Finished,
	},
	written:  int,
	// The most one stream_write call is offered, 0 for the whole message.
	piece:    int,
	error:    async.Error,
	// What a read wait returned once the message was written: the write's
	// own completion, which nothing waits for, is no reason to resume. Not
	// made with a piece size: the wait drives the Stream, which would send
	// what the writes left behind.
	read_wait: async.Error,
	// Posted once stream_write took the whole message, before the task
	// parks; the task leaves its park once released is set and it is woken.
	parked:   sync.Sema,
	released: bool,
	finished: sync.Sema,
}

PARKED_MESSAGE :: "the head, then a long wait"

parked_writer_fail :: proc(w: ^Parked_Writer, error: async.Error) -> async.Resume_Result {
	if w.error == nil {
		w.error = error
	}
	async.stream_abort(&w.stream)
	w.step = .Quiesce
	return .Yield
}

parked_writer_resume :: proc(data: rawptr) -> async.Resume_Result {
	w := cast(^Parked_Writer)data
	if w.step != .Begin && w.step != .Handshake && w.step != .Finished {
		if error := async.stream_drive(&w.stream); error != nil && w.step != .Quiesce {
			return parked_writer_fail(w, error)
		}
	}
	for {
		switch w.step {
		case .Begin:
			if error := async.accept_tls_begin(&w.stream, &w.task, w.socket, w.accept); error != nil {
				w.error = error
				_ = async.close(w.socket)
				w.step = .Finished
				continue
			}
			w.step = .Handshake
		case .Handshake:
			error := async.accept_tls_finish(&w.stream)
			if error == .Pending {
				switch waited := async.accept_tls_wait(&w.stream); waited {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				case:
					return parked_writer_fail(w, waited)
				}
			}
			if error != nil {
				return parked_writer_fail(w, error)
			}
			w.step = .Write
		case .Write:
			message := transmute([]u8)string(PARKED_MESSAGE)
			for w.written < len(message) {
				end := len(message)
				if w.piece > 0 {
					end = min(end, w.written + w.piece)
				}
				n, error := async.stream_write(&w.stream, message[w.written:end], {})
				w.written += n
				switch error {
				case nil:
					continue
				case .Pending:
					switch waited := async.stream_wait(&w.stream, false, true, {}); waited {
					case nil:
						return .Yield
					case .Pending:
						return .Waiting
					case:
						return parked_writer_fail(w, waited)
					}
				}
				return parked_writer_fail(w, error)
			}
			if w.piece == 0 {
				w.read_wait = async.stream_wait(&w.stream, true, false, {})
			}
			w.step = .Parked
			sync.post(&w.parked)
		case .Parked:
			// No stream_wait: the task waits on its own timer alone.
			if !sync.atomic_load(&w.released) {
				if async.sleep_until_earlier(w.r, async.deadline_after(w.r, 30 * time.Second)) == .Pending {
					return .Waiting
				}
				return .Yield
			}
			w.step = .Close
		case .Close:
			error := async.stream_close(&w.stream, async.deadline_after(w.r, 5 * time.Second))
			if error == .Pending {
				switch waited := async.stream_wait(&w.stream, false, false, {}); waited {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				}
				return .Yield
			}
			w.step = .Quiesce
		case .Quiesce:
			_ = async.stream_drive(&w.stream)
			if async.stream_quiescent(&w.stream) {
				async.stream_destroy(&w.stream)
				w.step = .Finished
				continue
			}
			if async.stream_wait(&w.stream, false, false, {}) == .Pending {
				return .Waiting
			}
			return .Yield
		case .Finished:
			return .Done
		}
	}
}

// stream_write over TLS puts the record on the socket before it returns, as
// Go's tls.Conn.Write does: a task that writes and then waits on something
// other than its Stream (its own timer, another stream, a job) does not hold
// the record back until its next resume. The server task here parks on a
// timer the test never lets fire, and the client reads the message while it
// is parked; a record left for the next drive would arrive only once the
// task was woken, and the read would time out.
@(test)
stream_write_sends_a_tls_record_before_it_returns :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	parked_writer_run(t, 0)
}

// The same with the message in two writes, the second made in the same resume
// as the first, while the first may still be in flight, and no other call on
// the Stream before the task parks: what the second call took is on the
// socket too, not held for the task's next drive.
@(test)
stream_write_sends_each_write_before_the_task_parks :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	parked_writer_run(t, len(PARKED_MESSAGE) / 2)
}

parked_writer_run :: proc(t: ^testing.T, piece: int) {
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()

	w := new(Parked_Writer, allocator)
	defer free(w, allocator)
	w.r = &r
	w.piece = piece
	w.accept = {certificates = {store}, next_protos = ALPN_OFFER}
	w.task = {
		data      = w,
		resume    = parked_writer_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			w := cast(^Parked_Writer)data
			if w.step == .Begin {
				_ = async.close(w.socket)
				return .Done
			}
			if w.step == .Finished {
				return .Done
			}
			async.stream_abort(&w.stream)
			w.step = .Quiesce
			return .Yield
		},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^Parked_Writer)data).finished)},
	}
	assert(async.register(&r, &w.task) == nil)
	adopted: async.Runtime_Error
	w.socket, adopted = async.adopt(&r, &w.task, accepted)
	assert(adopted == nil)
	assert(async.wake(&r, &w.task))

	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(roots)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	assert(net.set_option(client, .Send_Timeout, 5 * time.Second) == .None)
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = client
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	assert(tls.client(conn, net.tcp_connection(transport), {server_name = SERVER_NAME, root_cas = roots.roots[:roots.count], next_protos = ALPN_OFFER}, allocator) == nil)

	handshake := tls.handshake_until(conn, time.time_add(time.now(), 5 * time.Second))
	testing.expectf(t, handshake == nil, "client handshake: %v", handshake)
	parked := sync.sema_wait_with_timeout(&w.parked, 10 * time.Second)
	testing.expectf(t, parked, "the server wrote its message (%d bytes, %v)", w.written, w.error)
	if piece == 0 {
		testing.expect_value(t, w.read_wait, async.Error(.Pending))
	}
	if handshake == nil && parked {
		// The server task is parked: only what stream_write already sent can
		// arrive. The read deadline only bounds the failure.
		assert(tls.set_read_deadline(conn, time.time_add(time.now(), 5 * time.Second)) == nil)
		received: [len(PARKED_MESSAGE)]u8
		got := 0
		for got < len(received) {
			n, read_error := tls.read(conn, received[got:])
			if read_error != nil || n <= 0 {
				testing.expectf(t, false, "the client read %d of %d bytes while the server was parked: %v", got, len(received), read_error)
				break
			}
			got += n
		}
		testing.expect_value(t, string(received[:got]), PARKED_MESSAGE)
	}
	tls.conn_close(conn)

	sync.atomic_store(&w.released, true)
	_ = async.wake(&r, &w.task)
	testing.expect(t, sync.sema_wait_with_timeout(&w.finished, 10 * time.Second), "the server task finished")
	testing.expectf(t, w.error == nil, "server: %v", w.error)
	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil)
}

// A TLS server Stream handed out by stream_connection, reading through the
// returned connection.
Handed_TLS :: struct {
	task:      async.Task,
	socket:    async.Socket,
	accept:    async.Accept_TLS_Config,
	stream:    async.Stream,
	step:      enum { Begin, Handshake, Read, Done },
	op:        net.Async_Operation,
	completed: bool,
	count:     int,
	held:      bool,
	finished:  sync.Sema,
	// The records the Stream's lazy staging is taken from.
	pool:      ^async.TLS_Record_Pool,
	records:   async.TLS_Record_Source,
}

handed_tls_read_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Handed_TLS)op.user_data
	s.completed, s.count = true, op.result.count
}

handed_tls_resume :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^Handed_TLS)data
	for {
		switch s.step {
		case .Begin:
			records := async.tls_record_source_init(&s.records, s.pool, {})
			assert(async.accept_tls_begin_records(&s.stream, &s.task, s.socket, s.accept, records) == nil)
			s.step = .Handshake
		case .Handshake:
			error := async.accept_tls_finish(&s.stream)
			if error == .Pending {
				switch async.accept_tls_wait(&s.stream) {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				}
				continue
			}
			assert(error == nil)
			connection, handed := async.stream_connection(&s.stream)
			assert(handed == nil)
			s.op = {callback = handed_tls_read_done, user_data = s}
			assert(net.async_read(connection, &s.op, nil) == nil)
			s.step = .Read
		case .Read:
			_ = async.stream_drive(&s.stream)
			if !s.completed {
				return .Waiting
			}
			s.held = s.stream._tls.staging != nil
			async.stream_abort(&s.stream)
			s.step = .Done
		case .Done:
			_ = async.stream_drive(&s.stream)
			if result := async.stream_teardown(&s.stream); result != .Done {
				return result
			}
			async.stream_destroy(&s.stream)
			sync.post(&s.finished)
			return .Done
		}
	}
}

// A TLS record pool for workers workers over a heap region of its own:
// eight records and four batches a share (budget.sharded_pool_init's
// workers + 1). Free the region with free_pool_region after
// tls_record_pool_destroy.
tls_pool_test_begin :: proc(pool: ^async.TLS_Record_Pool, gauge: ^async.Load_Gauge, workers: int) -> []u8 {
	records := 8 * (workers + 1) * async.TLS_RECORD_STRIDE
	batches := 4 * (workers + 1) * async.TLS_BATCH_STRIDE
	region, error := mem.alloc_bytes(records + batches, async.BUDGET_BLOCK_ALIGNMENT, runtime.heap_allocator())
	assert(error == nil)
	initialized := async.tls_record_pool_init(
		pool,
		gauge,
		workers,
		region[:records],
		region[records:],
		runtime.heap_allocator(),
	)
	assert(initialized == nil)
	return region
}

free_pool_region :: proc(region: []u8) {
	// The pools poisoned their free slots: the allocator gets it back whole.
	sanitizer.address_unpoison(region)
	mem.free_bytes(region, runtime.heap_allocator())
}

// After stream_connection a read without a buffer completes with nothing, as
// core:net's contract has it, even with plaintext on the way: it never takes
// the Stream's lazy staging, which the consumer did not supply.
@(test)
handed_tls_stream_reads_into_no_buffer_of_its_own :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	defer testing.expect(t, async.certificate_destroy(store) == nil)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()
	gauge: async.Load_Gauge
	pool: async.TLS_Record_Pool
	pool_region := tls_pool_test_begin(&pool, &gauge, 4)
	defer free_pool_region(pool_region)
	defer async.tls_record_pool_destroy(&pool)
	s := new(Handed_TLS, allocator)
	defer free(s, allocator)
	s.accept = {certificates = {store}}
	s.pool = &pool
	s.task = {data = s, resume = handed_tls_resume, on_cancel = proc(_: rawptr) -> async.Resume_Result {return .Done}}
	assert(async.register(&r, &s.task) == nil)
	adopted: async.Runtime_Error
	s.socket, adopted = async.adopt(&r, &s.task, accepted)
	assert(adopted == nil)
	assert(async.wake(&r, &s.task))

	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator)
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(roots)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = client
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	config := tls.Config{server_name = SERVER_NAME, root_cas = roots.roots[:roots.count]}
	assert(tls.client(conn, net.tcp_connection(transport), config, allocator) == nil)
	assert(tls.handshake_until(conn, time.time_add(time.now(), 5 * time.Second)) == nil)
	time.sleep(100 * time.Millisecond)
	_, _ = tls.write(conn, transmute([]u8)string("secret"))
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second))
	testing.expect(t, s.completed, "the read completed")
	testing.expect_value(t, s.count, 0)
	testing.expect(t, !s.held, "no staging taken")
	tls.conn_close(conn)
	end_runtime(t, &r)
}
