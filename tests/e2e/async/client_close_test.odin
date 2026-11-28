package async_e2e

// How the client closes an HTTP/1.1 connection once its exchange is released.
// A response the client gave up on (a cancel, a timeout) is not read to its
// end: the connection is aborted at once, and a server that keeps sending
// sees its writes fail within a moment, not after the second a lingering
// close would read and drop its input. A response read to its end (an early
// final answer during an upload, a complete answer with Connection: close)
// still closes gracefully.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

CC_MAX_CONNS :: 8
// The body of an early or complete answer.
CC_EARLY_BODY :: 300 * 1024
CC_COMPLETE_BODY :: 64 * 1024
// The upload the early answer interrupts.
CC_UPLOAD :: 4 * 1024 * 1024
// How soon the server must see an aborted connection end; a lingering close
// takes about a second.
CC_PROMPT :: 250 * time.Millisecond
// The same for a trickling server, which sees the end only at a write after
// its 20 ms timer; on a loaded runner that timer can be late by hundreds of
// milliseconds. Still well short of the second a lingering close takes.
CC_PROMPT_TRICKLE :: 600 * time.Millisecond
// How long an endless sender goes on at most, should nothing stop it.
CC_SEND_LIMIT :: 30 * time.Second

CC_Mode :: enum {
	// A head with the largest length the client takes, then body as fast as
	// it goes, past that length too: the server never stops on its own.
	Endless,
	// The same, 1 KiB every 20 ms.
	Trickle,
	// A 413 with Connection: close right after the request head, while the
	// client is still uploading, then a graceful close.
	Early,
	// A complete 200 with Connection: close; then the client's end is read.
	Complete,
}

cc_alpn := [1]string{async.ALPN_HTTP1}

// One accepted connection of the server.
CC_Conn :: struct {
	peer:       ^CC_Peer,
	task:       async.Task,
	socket:     async.Socket,
	stream:     async.Stream,
	step:       enum {
		Begin,
		Handshake,
		Head,
		Send,
		Drain,
		Close,
		Quiesce,
		Finished,
	},
	input:      [8 * 1024]u8,
	input_used: int,
	head:       [256]u8,
	out:        []u8,
	out_at:     int,
	body_left:  int,
	next:       async.Deadline,
	began:      time.Tick,
	sent:       int,
	// Complete: the client's end was read as a clean end of input.
	clean:      bool,
	// What ended the connection early (a failed write, for an endless one).
	failure:    async.Error,
	failed:     bool,
	// When the server saw the connection end.
	ended:      time.Tick,
	finished:   sync.Sema,
}

// A server on its own runtime: a thread accepts expected connections and
// hands each to a task.
CC_Peer :: struct {
	r:        ^async.Runtime,
	listener: net.TCP_Socket,
	port:     int,
	mode:     CC_Mode,
	accept:   async.Accept_TLS_Config,
	secure:   bool,
	expected: int,
	accepted: int,
	acceptor: ^thread.Thread,
	block:    [16 * 1024]u8,
	conns:    [CC_MAX_CONNS]CC_Conn,
}

cc_peer_start :: proc(p: ^CC_Peer, mode: CC_Mode, secure: bool, expected: int) {
	assert(expected <= CC_MAX_CONNS)
	p.mode, p.secure, p.expected = mode, secure, expected
	for &b, i in p.block {
		b = u8('a' + i % 26)
	}
	p.r = new(async.Runtime, runtime.heap_allocator())
	assert(async.init(p.r, {workers = 2, task_capacity = 16, io_capacity = 64}).kind == .None)
	assert(async.start(p.r).kind == .None)
	if secure {
		store, error := async.credential_store_from_pem(H3E_CERT, H3E_KEY, runtime.heap_allocator())
		assert(error.kind == .None)
		p.accept = {store = store, alpn = cc_alpn[:]}
	}
	p.listener, p.port = loopback_listener()
	_ = net.set_option(p.listener, .Receive_Timeout, 10 * time.Second)
	p.acceptor = thread.create_and_start_with_poly_data(p, proc(p: ^CC_Peer) {
		for p.accepted < p.expected {
			socket, _, error := net.accept_tcp(p.listener)
			if error != nil {
				break
			}
			c := &p.conns[p.accepted]
			c.peer = p
			c.task = {
				data      = c,
				resume    = cc_conn_resume,
				on_cancel = cc_conn_cancel,
				on_done   = proc(data: rawptr) {sync.post(&(cast(^CC_Conn)data).finished)},
			}
			assert(async.register(p.r, &c.task).kind == .None)
			adopted: async.Error
			c.socket, adopted = async.adopt(p.r, &c.task, socket)
			assert(adopted.kind == .None)
			p.accepted += 1
			assert(async.wake(p.r, &c.task))
		}
	})
}

// Waits for the acceptor and every connection, then ends the runtime.
cc_peer_stop :: proc(t: ^testing.T, p: ^CC_Peer) {
	thread.join(p.acceptor)
	thread.destroy(p.acceptor)
	net.close(p.listener)
	for i in 0 ..< p.accepted {
		c := &p.conns[i]
		if !sync.sema_wait_with_timeout(&c.finished, 40 * time.Second) {
			testing.expectf(t, false, "server connection %d finished", i)
			_ = async.cancel(p.r, &c.task)
			_ = sync.sema_wait_with_timeout(&c.finished, 10 * time.Second)
		}
	}
	end_runtime(t, p.r)
	free(p.r, runtime.heap_allocator())
	if p.accept.store != nil {
		testing.expect(t, async.credential_store_destroy(p.accept.store).kind == .None)
	}
}

cc_conn_wait :: proc(c: ^CC_Conn, read, write: bool) -> async.Resume_Result {
	error := async.stream_wait(&c.stream, read, write, {})
	#partial switch error.kind {
	case .None:
		return .Yield
	case .Pending:
		return .Waiting
	}
	if c.step != .Quiesce {
		return cc_conn_end(c, error)
	}

	return .Yield
}

// The connection ended before its close: it is aborted.
cc_conn_end :: proc(c: ^CC_Conn, error: async.Error) -> async.Resume_Result {
	c.failure, c.failed = error, true
	c.ended = time.tick_now()
	async.stream_abort(&c.stream)
	c.step = .Quiesce

	return .Yield
}

// The end of the request head in what was read.
cc_head_end :: proc(data: []u8) -> bool {
	for i in 3 ..< len(data) {
		if data[i - 3] == '\r' && data[i - 2] == '\n' && data[i - 1] == '\r' && data[i] == '\n' {
			return true
		}
	}

	return false
}

cc_conn_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^CC_Conn)data
	p := c.peer
	if c.step != .Begin && c.step != .Handshake && c.step != .Finished {
		if error := async.stream_drive(&c.stream); error.kind != .None && c.step != .Quiesce && c.step != .Close {
			return cc_conn_end(c, error)
		}
	}

	for {
		switch c.step {
		case .Begin:
			error: async.Error
			if p.secure {
				error = async.accept_tls_begin(&c.stream, &c.task, c.socket, p.accept)
			} else {
				error = async.accept_tcp(&c.stream, &c.task, c.socket, {})
			}
			if error.kind != .None {
				c.failure, c.failed, c.ended = error, true, time.tick_now()
				_ = async.close(c.socket)
				c.step = .Finished
				continue
			}
			c.step = .Handshake
		case .Handshake:
			if p.secure {
				error := async.accept_tls_finish(&c.stream)
				if error.kind == .Pending {
					waited := async.accept_tls_wait(&c.stream)
					#partial switch waited.kind {
					case .None:
						return .Yield
					case .Pending:
						return .Waiting
					}
					return cc_conn_end(c, waited)
				}
				if error.kind != .None {
					return cc_conn_end(c, error)
				}
			}
			c.step = .Head
		case .Head:
			for !cc_head_end(c.input[:c.input_used]) {
				if c.input_used == len(c.input) {
					return cc_conn_end(c, {kind = .Capacity})
				}
				n, error := async.stream_read(&c.stream, c.input[c.input_used:], {})
				if error.kind == .Pending {
					return cc_conn_wait(c, true, false)
				}
				if error.kind != .None {
					return cc_conn_end(c, error)
				}
				c.input_used += n
			}
			switch p.mode {
			case .Endless, .Trickle:
				c.out = transmute([]u8)fmt.bprintf(c.head[:], "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", async.HTTP_MAX_BODY_SIZE)
			case .Early:
				c.out = transmute([]u8)fmt.bprintf(c.head[:], "HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", CC_EARLY_BODY)
				c.body_left = CC_EARLY_BODY
			case .Complete:
				c.out = transmute([]u8)fmt.bprintf(c.head[:], "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", CC_COMPLETE_BODY)
				c.body_left = CC_COMPLETE_BODY
			}
			c.out_at = 0
			c.began = time.tick_now()
			c.step = .Send
		case .Send:
			for c.out_at < len(c.out) {
				n, error := async.stream_write(&c.stream, c.out[c.out_at:], {})
				if n > 0 {
					c.out_at += n
					c.sent += n
				}
				#partial switch error.kind {
				case .None:
					continue
				case .Pending:
					return cc_conn_wait(c, false, true)
				}
				return cc_conn_end(c, error)
			}
			switch p.mode {
			case .Endless:
				if time.tick_since(c.began) > CC_SEND_LIMIT {
					return cc_conn_end(c, {kind = .Timeout})
				}
				c.out, c.out_at = p.block[:], 0
			case .Trickle:
				if time.tick_since(c.began) > CC_SEND_LIMIT {
					return cc_conn_end(c, {kind = .Timeout})
				}
				if c.next == {} {
					c.next = async.deadline_after(p.r, 20 * time.Millisecond)
				}
				if async.sleep_until_earlier(p.r, c.next).kind == .Pending {
					return .Waiting
				}
				c.next = {}
				c.out, c.out_at = p.block[:1024], 0
			case .Early, .Complete:
				if c.body_left == 0 {
					c.step = .Close if p.mode == .Early else .Drain
					continue
				}
				n := min(len(p.block), c.body_left)
				c.out, c.out_at = p.block[:n], 0
				c.body_left -= n
			}
		case .Drain:
			for {
				_, error := async.stream_read(&c.stream, c.input[:], {})
				#partial switch error.kind {
				case .None:
					continue
				case .Pending:
					return cc_conn_wait(c, true, false)
				case .Peer_Closed:
					c.clean = true
				case:
					c.failure, c.failed = error, true
				}
				break
			}
			c.ended = time.tick_now()
			c.step = .Close
		case .Close:
			error := async.stream_close(&c.stream, async.deadline_after(p.r, 5 * time.Second))
			if error.kind == .Pending {
				return cc_conn_wait(c, false, false)
			}
			if c.ended == {} {
				c.ended = time.tick_now()
			}
			c.step = .Quiesce
		case .Quiesce:
			_ = async.stream_drive(&c.stream)
			if async.stream_quiescent(&c.stream) {
				async.stream_destroy(&c.stream)
				c.step = .Finished
				continue
			}
			return cc_conn_wait(c, false, false)
		case .Finished:
			return .Done
		}
	}
}

cc_conn_cancel :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^CC_Conn)data
	if c.step == .Begin {
		_ = async.close(c.socket)
		return .Done
	}
	if c.step == .Finished {
		return .Done
	}
	async.stream_abort(&c.stream)
	_ = async.stream_drive(&c.stream)
	if async.stream_quiescent(&c.stream) {
		async.stream_destroy(&c.stream)
		c.step = .Finished
		return .Done
	}
	c.step = .Quiesce

	return .Waiting if async.stream_wait(&c.stream, false, false, {}).kind == .Pending else .Yield
}

// One request of the client, run after the one before it ended.
CC_Job :: struct {
	path:         string,
	// Bytes of request body; zero is a GET.
	upload:       int,
	// The exchange's deadline; zero is 15 seconds.
	timeout:      time.Duration,
	// Above zero: the exchange is cancelled once this much body arrived.
	cancel_after: int,
	request:      async.Http_Request,
	url:          [128]u8,
	x:            async.Client_Exchange,
	begun:        bool,
	finished:     bool,
	// The upload stopped with .Peer_Closed: the final answer came early.
	early:        bool,
	head:         bool,
	sent:         int,
	status:       int,
	received:     int,
	error:        async.Error,
	ended:        time.Tick,
	done:         bool,
}

// One task with one HTTP/1.1 client that runs its jobs in turn, then shuts
// the client down.
CC_Runner :: struct {
	r:           ^async.Runtime,
	task:        async.Task,
	client:      async.Client,
	config:      async.Client_Config,
	base:        string,
	port:        int,
	jobs:        []CC_Job,
	upload:      [16 * 1024]u8,
	begun:       bool,
	begin_error: async.Error,
	closing:     bool,
	// When client_resume said .Done after the shutdown.
	finished_at: time.Tick,
	done:        sync.Sema,
}

cc_run :: proc(t: ^testing.T, run: ^CC_Runner, r: ^async.Runtime) {
	run.r = r
	run.task = {
		data      = run,
		resume    = cc_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			run := cast(^CC_Runner)data
			return .Done if async.client_cancel(&run.client) == .Done else .Yield
		},
		on_done   = proc(data: rawptr) {
			run := cast(^CC_Runner)data
			async.client_destroy(&run.client)
			for &j in run.jobs {
				async.client_exchange_destroy(&j.x)
			}
			sync.post(&run.done)
		},
	}
	assert(async.spawn(r, &run.task).kind == .None)
	finished := sync.sema_wait_with_timeout(&run.done, 40 * time.Second)
	testing.expect(t, finished, "the client task finished")
	if !finished {
		_ = async.cancel(r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	}
	testing.expectf(t, run.begin_error.kind == .None, "client_begin: %v", run.begin_error)
}

cc_resume :: proc(data: rawptr) -> async.Resume_Result {
	run := cast(^CC_Runner)data
	if !run.begun {
		run.begun = true
		if error := async.client_begin(&run.client, &run.task, run.config); error.kind != .None {
			run.begin_error = error
			return .Done
		}
	}
	all := true
	for &j in run.jobs {
		if j.done {
			continue
		}
		cc_step(run, &j)
		if !j.done {
			all = false
			break
		}
	}
	if all && !run.closing {
		run.closing = true
		_ = async.client_shutdown(&run.client, async.deadline_after(run.r, 5 * time.Second))
	}
	step := async.client_resume(&run.client)
	if run.closing && step == .Done {
		run.finished_at = time.tick_now()
		return .Done
	}

	return .Yield if step == .Yield else .Waiting
}

cc_step :: proc(run: ^CC_Runner, j: ^CC_Job) {
	if !j.begun {
		j.request = {
			method = .POST if j.upload > 0 else .GET,
			url    = fmt.bprintf(j.url[:], "%s:%d%s", run.base, run.port, j.path),
		}
		length := i64(j.upload) if j.upload > 0 else -1
		timeout := j.timeout if j.timeout > 0 else 15 * time.Second
		if error := async.client_exchange_begin(&run.client, &j.x, &j.request, length, async.deadline_after(run.r, timeout)); error.kind != .None {
			j.error, j.ended, j.done = error, time.tick_now(), true
			return
		}
		j.begun = true
	}
	for !j.early && j.sent < j.upload {
		n, error := async.client_exchange_write(&j.x, run.upload[:min(len(run.upload), j.upload - j.sent)])
		#partial switch error.kind {
		case .None:
			j.sent += n
			continue
		case .Pending:
			return
		case .Peer_Closed:
			j.early = true
			continue
		}
		cc_end(j, error)
		return
	}
	if !j.early && !j.finished {
		error := async.client_exchange_finish(&j.x)
		#partial switch error.kind {
		case .None:
			j.finished = true
		case .Pending:
			return
		case .Peer_Closed:
			j.early = true
		case:
			cc_end(j, error)
			return
		}
	}
	if !j.head {
		head, error := async.client_exchange_head(&j.x)
		if error.kind == .Pending {
			return
		}
		if error.kind != .None {
			cc_end(j, error)
			return
		}
		j.head, j.status = true, head.status
	}
	buffer: [16 * 1024]u8
	for {
		if j.cancel_after > 0 && j.received >= j.cancel_after {
			async.client_exchange_cancel(&j.x)
			cc_end(j, {kind = .Cancelled})
			return
		}
		n, error := async.client_exchange_read(&j.x, buffer[:])
		#partial switch error.kind {
		case .None:
			j.received += n
			continue
		case .Pending:
			return
		case .Peer_Closed:
			cc_end(j, {})
		case:
			cc_end(j, error)
		}
		return
	}
}

cc_end :: proc(j: ^CC_Job, error: async.Error) {
	j.error = error
	j.ended = time.tick_now()
	async.client_exchange_destroy(&j.x)
	j.done = true
}

// Runs jobs on one client against a server in mode, over TCP or TLS, and
// waits for the server's connections to finish.
cc_scenario :: proc(t: ^testing.T, peer: ^CC_Peer, run: ^CC_Runner, mode: CC_Mode, secure: bool, jobs: []CC_Job) {
	cc_peer_start(peer, mode, secure, len(jobs))
	r := new(async.Runtime, runtime.heap_allocator())
	defer free(r, runtime.heap_allocator())
	us_runtime(r)
	roots: ^async.Root_Pool
	run.port, run.jobs = peer.port, jobs
	run.config = {
		dial      = {host = "127.0.0.1", port = peer.port},
		protocols = {.HTTP1},
		http1     = {max_response_body_bytes = async.HTTP_MAX_BODY_SIZE},
	}
	run.base = "http://127.0.0.1"
	if secure {
		roots = new(async.Root_Pool, runtime.heap_allocator())
		assert(async.root_pool_parse(roots, H3E_CERT) == nil)
		run.config.dial.tls = async.Dial_TLS {
			server_name = "synthetic.invalid",
			roots       = roots,
		}
		run.base = "https://synthetic.invalid"
	}
	for &b, i in run.upload {
		b = u8('A' + i % 26)
	}
	cc_run(t, run, r)
	end_runtime(t, r)
	cc_peer_stop(t, peer)
	if roots != nil {
		async.root_pool_destroy(roots)
		free(roots, runtime.heap_allocator())
	}
}

// The client cancels an exchange in the middle of a body that never ends:
// the server's writes fail, and the client's shutdown completes, at once
// (not after a second of lingering).
@(test)
client_cancel_aborts_the_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	for secure in ([]bool{false, true}) {
		name := "TLS" if secure else "TCP"
		peer := new(CC_Peer, runtime.heap_allocator())
		run := new(CC_Runner, runtime.heap_allocator())
		jobs := [?]CC_Job{{path = "/endless", cancel_after = 64 * 1024}}
		cc_scenario(t, peer, run, .Endless, secure, jobs[:])
		j := &jobs[0]
		c := &peer.conns[0]
		testing.expectf(t, j.error.kind == .Cancelled && j.status == 200, "%s: %v %d", name, j.error, j.status)
		testing.expectf(t, j.received >= 64 * 1024, "%s: %d body bytes before the cancel", name, j.received)
		testing.expectf(t, peer.accepted == 1, "%s: %d connections", name, peer.accepted)
		if peer.accepted == 1 && j.done {
			seen := time.tick_diff(j.ended, c.ended)
			log.infof("%s: the server's writes failed %v after the cancel (%v; %d bytes sent); the shutdown ended %v after it", name, seen, c.failure, c.sent, time.tick_diff(j.ended, run.finished_at))
			testing.expectf(t, c.failed && c.failure.kind != .Timeout, "%s: the server's writes failed: %v", name, c.failure)
			testing.expectf(t, seen < CC_PROMPT, "%s: the server saw the connection end %v after the cancel", name, seen)
			testing.expectf(t, time.tick_diff(j.ended, run.finished_at) < CC_PROMPT, "%s: the client shut down %v after the cancel", name, time.tick_diff(j.ended, run.finished_at))
		}
		free(run, runtime.heap_allocator())
		free(peer, runtime.heap_allocator())
	}
}

// Requests in a row whose deadline fires while the server trickles an endless
// body (surf: eight requests that time out at 150 ms over TLS took more than
// two seconds). Each connection is aborted when its exchange is released,
// so the server sees it end at once, and the client's shutdown after the
// last one does not wait.
@(test)
client_timeout_aborts_the_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	for secure in ([]bool{false, true}) {
		name := "TLS" if secure else "TCP"
		count := 8 if secure else 4
		peer := new(CC_Peer, runtime.heap_allocator())
		run := new(CC_Runner, runtime.heap_allocator())
		jobs: [8]CC_Job
		for &j in jobs[:count] {
			j = {path = "/trickle", timeout = 150 * time.Millisecond}
		}
		cc_scenario(t, peer, run, .Trickle, secure, jobs[:count])
		testing.expectf(t, peer.accepted == count, "%s: %d connections", name, peer.accepted)
		for &j, i in jobs[:count] {
			testing.expectf(t, j.error.kind == .Timeout, "%s request %d: %v", name, i, j.error)
			if i < peer.accepted {
				c := &peer.conns[i]
				seen := time.tick_diff(j.ended, c.ended)
				testing.expectf(t, c.failed && c.failure.kind != .Timeout, "%s request %d: the server's writes failed: %v", name, i, c.failure)
				testing.expectf(t, seen < CC_PROMPT_TRICKLE, "%s request %d: the server saw the connection end %v after the timeout", name, i, seen)
			}
		}
		last := &jobs[count - 1]
		log.infof("%s: %d timed-out requests; the shutdown ended %v after the last", name, count, time.tick_diff(last.ended, run.finished_at))
		testing.expectf(t, time.tick_diff(last.ended, run.finished_at) < CC_PROMPT, "%s: the client shut down %v after the last timeout", name, time.tick_diff(last.ended, run.finished_at))
		free(run, runtime.heap_allocator())
		free(peer, runtime.heap_allocator())
	}
}

// The server answers 413 with Connection: close and a large body while the
// client is still uploading, then closes. The client's upload stops with
// .Peer_Closed and it reads the whole answer.
@(test)
client_reads_an_early_final_response_whole :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	for secure in ([]bool{false, true}) {
		name := "TLS" if secure else "TCP"
		peer := new(CC_Peer, runtime.heap_allocator())
		run := new(CC_Runner, runtime.heap_allocator())
		jobs := [?]CC_Job{{path = "/early", upload = CC_UPLOAD}}
		cc_scenario(t, peer, run, .Early, secure, jobs[:])
		j := &jobs[0]
		log.infof("%s: early answer after %d of %d bytes uploaded: %d, %d body bytes, %v", name, j.sent, CC_UPLOAD, j.status, j.received, j.error)
		testing.expectf(t, j.early, "%s: the upload stopped early (%d bytes sent)", name, j.sent)
		testing.expectf(t, j.error.kind == .None && j.status == 413, "%s: %v %d", name, j.error, j.status)
		testing.expectf(t, j.received == CC_EARLY_BODY, "%s: %d of %d body bytes", name, j.received, CC_EARLY_BODY)
		testing.expectf(t, peer.accepted == 1 && !peer.conns[0].failed, "%s: the server's answer failed: %v", name, peer.conns[0].failure)
		free(run, runtime.heap_allocator())
		free(peer, runtime.heap_allocator())
	}
}

// A complete answer with Connection: close: the client reads it whole and
// closes the connection, which the server reads as a clean end.
@(test)
client_closes_cleanly_after_a_complete_response :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	for secure in ([]bool{false, true}) {
		name := "TLS" if secure else "TCP"
		peer := new(CC_Peer, runtime.heap_allocator())
		run := new(CC_Runner, runtime.heap_allocator())
		jobs := [?]CC_Job{{path = "/complete"}}
		cc_scenario(t, peer, run, .Complete, secure, jobs[:])
		j := &jobs[0]
		testing.expectf(t, j.error.kind == .None && j.status == 200, "%s: %v %d", name, j.error, j.status)
		testing.expectf(t, j.received == CC_COMPLETE_BODY, "%s: %d of %d body bytes", name, j.received, CC_COMPLETE_BODY)
		testing.expectf(t, peer.accepted == 1, "%s: %d connections", name, peer.accepted)
		if peer.accepted == 1 {
			c := &peer.conns[0]
			testing.expectf(t, c.clean && !c.failed, "%s: the server read a clean end: %v", name, c.failure)
		}
		free(run, runtime.heap_allocator())
		free(peer, runtime.heap_allocator())
	}
}
