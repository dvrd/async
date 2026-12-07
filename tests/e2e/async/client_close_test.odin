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
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

// Connections one server takes.
CC_MAX_CONNS :: 32
// The body of an early or complete answer.
CC_EARLY_BODY :: 300 * 1024
CC_COMPLETE_BODY :: 64 * 1024
// The upload the early answer interrupts.
CC_UPLOAD :: 4 * 1024 * 1024
// The deadline of an exchange that must end by something else: past the
// hang guards of cc_run and cc_peer_stop (40 s), so a client that waited for
// it fails the test as a hang instead of passing on a guess at how long a
// loaded host takes.
CC_NO_DEADLINE_HERE :: 60 * time.Second
// How long an endless sender goes on at most, should nothing stop it.
CC_SEND_LIMIT :: 30 * time.Second

CC_Mode :: enum {
	// A head with the largest length the client takes, then body as fast as
	// it goes, past that length too: the server never stops on its own.
	Endless,
	// The same head, then no body until the client's end. An end read as a
	// clean end of input is answered with 1 KiB every 20 ms, which a
	// lingering client reads and drops until its linger ends; a reset ends
	// the connection.
	Held,
	// A 413 with Connection: close right after the request head, while the
	// client is still uploading, then a graceful close.
	Early,
	// A complete 200 with Connection: close; then the client's end is read.
	Complete,
	// A 413 with a small body and Connection: close right after the request
	// head, before any of the body (surf's early-final case), then a graceful
	// close.
	Refuse,
	// No answer: once the head and refuse_after bytes were read, a graceful
	// close (the client reads an end).
	Hang_Up,
	// No answer: once the head was read, an abort with the client's pushed
	// body unread (the client sees a reset when it pushed some).
	Reset,
}

// The body of a Refuse answer.
CC_REFUSE_BODY :: "no!"
// The upload a Refuse answer interrupts.
CC_REFUSE_UPLOAD :: 32 * 1024 * 1024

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
	// The request head's length once it was read, and every byte read.
	head_len:   int,
	read_total: int,
	head:       [256]u8,
	// The job and attempt the request named (job=, attempt= in its target);
	// -1 when it named none.
	job:        int,
	attempt:    int,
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
	// Held: c.out is a block of the body, not the head.
	trickling:  bool,
	// Held: the client's end was read as a clean end of input (its write
	// side shut, as a lingering close does; a closed TCP socket reads the
	// same), and how many blocks the server wrote whole after that: a
	// lingering client takes them all until its linger ends, a closed one
	// until its reset arrives.
	read_end:   bool,
	writes_after_end: int,
	// A /warm request is being answered: a 204 that keeps the connection,
	// then the next request head is read.
	warming:    bool,
	finished:   sync.Sema,
}

// The answer to a /warm request: the connection stays open for the next one.
CC_WARM_ANSWER :: "HTTP/1.1 204 No Content\r\n\r\n"

// A server on its own runtime: a thread accepts connections and hands each to
// a task, until cc_peer_stop.
CC_Peer :: struct {
	r:        ^async.Runtime,
	listener: net.TCP_Socket,
	port:     int,
	mode:     CC_Mode,
	// Bytes of request body read before the answer; set before the start.
	refuse_after: int,
	accept:  async.Accept_TLS_Config,
	secure:   bool,
	stop:     bool,
	accepted: int,
	acceptor: ^thread.Thread,
	block:    [16 * 1024]u8,
	conns:    [CC_MAX_CONNS]CC_Conn,
}

cc_peer_start :: proc(p: ^CC_Peer, mode: CC_Mode, secure: bool) {
	p.mode, p.secure = mode, secure
	for &b, i in p.block {
		b = u8('a' + i % 26)
	}
	p.r = new(async.Runtime, runtime.heap_allocator())
	assert(async.init(p.r, {workers = 2, task_capacity = CC_MAX_CONNS + 8, io_capacity = 4 * CC_MAX_CONNS}) == nil)
	assert(async.start(p.r) == nil)
	if secure {
		store, error := async.certificate_from_pem(H3E_CERT, H3E_KEY, runtime.heap_allocator())
		assert(error == nil)
		p.accept = {get_certificate = e2e_certificate, get_certificate_user = store, next_protos = cc_alpn[:]}
	}
	p.listener, p.port = loopback_listener()
	p.acceptor = thread.create_and_start_with_poly_data(p, proc(p: ^CC_Peer) {
		for {
			socket, _, error := e2e_accept_tcp(p.listener)
			if error != nil {
				break
			}
			// cc_peer_stop's own connection, after every client's.
			if sync.atomic_load(&p.stop) || p.accepted == CC_MAX_CONNS {
				net.close(socket)
				if sync.atomic_load(&p.stop) {
					break
				}
				continue
			}
			c := &p.conns[p.accepted]
			c.peer = p
			c.job, c.attempt = -1, -1
			c.task = {
				data      = c,
				resume    = cc_conn_resume,
				on_cancel = cc_conn_cancel,
				on_done   = proc(data: rawptr) {sync.post(&(cast(^CC_Conn)data).finished)},
			}
			assert(async.register(p.r, &c.task) == nil)
			adopted: async.Runtime_Error
			c.socket, adopted = async.adopt(p.r, &c.task, socket)
			assert(adopted == nil)
			p.accepted += 1
			assert(async.wake(p.r, &c.task))
		}
	})
}

// Stops the acceptor once the client is done: a connection of its own wakes
// it, after every connection the client made (the listener queues them in
// order). Then waits for every connection and ends the runtime.
cc_peer_stop :: proc(t: ^testing.T, p: ^CC_Peer) {
	sync.atomic_store(&p.stop, true)
	wake, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, p.port})
	if error == nil {
		net.close(wake)
	}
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
	if p.accept.get_certificate_user != nil {
		testing.expect(t, async.certificate_destroy(cast(^async.Certificate)p.accept.get_certificate_user) == nil)
	}
}

cc_conn_wait :: proc(c: ^CC_Conn, read, write: bool) -> async.Resume_Result {
	error := async.stream_wait(&c.stream, read, write, {})
	switch error {
	case nil:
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

// The number after key in a request head, or -1.
cc_head_number :: proc(head: []u8, key: string) -> int {
	text := string(head)
	at := strings.index(text, key)
	if at < 0 {
		return -1
	}
	n, digits := 0, 0
	for ch in transmute([]u8)text[at + len(key):] {
		if ch < '0' || ch > '9' {
			break
		}
		n = n * 10 + int(ch - '0')
		digits += 1
	}

	return n if digits > 0 else -1
}

// The length of the request head in what was read; zero before its end.
cc_head_length :: proc(data: []u8) -> int {
	for i in 3 ..< len(data) {
		if data[i - 3] == '\r' && data[i - 2] == '\n' && data[i - 1] == '\r' && data[i] == '\n' {
			return i + 1
		}
	}

	return 0
}

cc_conn_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^CC_Conn)data
	p := c.peer
	if c.step != .Begin && c.step != .Handshake && c.step != .Finished {
		if error := async.stream_drive(&c.stream); error != nil && c.step != .Quiesce && c.step != .Close {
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
			if error != nil {
				c.failure, c.failed, c.ended = error, true, time.tick_now()
				_ = async.close(c.socket)
				c.step = .Finished
				continue
			}
			c.step = .Handshake
		case .Handshake:
			if p.secure {
				error := async.accept_tls_finish(&c.stream)
				if error == .Pending {
					waited := async.accept_tls_wait(&c.stream)
					switch waited {
					case nil:
						return .Yield
					case .Pending:
						return .Waiting
					}
					return cc_conn_end(c, waited)
				}
				if error != nil {
					return cc_conn_end(c, error)
				}
			}
			c.step = .Head
		case .Head:
			// The request head, then refuse_after bytes of body.
			for {
				if c.head_len == 0 {
					c.head_len = cc_head_length(c.input[:c.input_used])
					if c.head_len > 0 {
						head := c.input[:c.head_len]
						c.job, c.attempt = cc_head_number(head, "job="), cc_head_number(head, "attempt=")
					}
				}
				after := 0 if p.mode == .Reset else p.refuse_after
				if c.head_len > 0 && c.read_total >= c.head_len + after {
					break
				}
				if c.head_len == 0 && c.input_used == len(c.input) {
					return cc_conn_end(c, .Capacity)
				}
				buffer := c.input[c.input_used:] if c.head_len == 0 else c.input[:]
				n, error := async.stream_read(&c.stream, buffer, {})
				if error == .Pending {
					return cc_conn_wait(c, true, false)
				}
				if error != nil {
					return cc_conn_end(c, error)
				}
				c.read_total += n
				if c.head_len == 0 {
					c.input_used += n
				}
			}
			if strings.has_prefix(string(c.input[:c.head_len]), "GET /warm ") {
				c.out, c.out_at, c.warming = transmute([]u8)string(CC_WARM_ANSWER), 0, true
				c.step = .Send
				continue
			}
			switch p.mode {
			case .Endless, .Held:
				c.out = transmute([]u8)fmt.bprintf(c.head[:], "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", async.HTTP_MAX_BODY_SIZE)
			case .Early:
				c.out = transmute([]u8)fmt.bprintf(c.head[:], "HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", CC_EARLY_BODY)
				c.body_left = CC_EARLY_BODY
			case .Complete:
				c.out = transmute([]u8)fmt.bprintf(c.head[:], "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", CC_COMPLETE_BODY)
				c.body_left = CC_COMPLETE_BODY
			case .Refuse:
				c.out = transmute([]u8)fmt.bprintf(c.head[:], "HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(CC_REFUSE_BODY), CC_REFUSE_BODY)
			case .Hang_Up:
				c.out = nil
			case .Reset:
				async.stream_abort(&c.stream)
				c.ended = time.tick_now()
				c.step = .Quiesce
				continue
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
				switch error {
				case nil:
					continue
				case .Pending:
					return cc_conn_wait(c, false, true)
				}
				return cc_conn_end(c, error)
			}
			if c.warming {
				// The client sends its next request only after this answer,
				// so nothing of it was read yet.
				c.warming = false
				c.head_len, c.input_used, c.read_total = 0, 0, 0
				c.job, c.attempt = -1, -1
				c.step = .Head
				continue
			}
			switch p.mode {
			case .Endless:
				if time.tick_since(c.began) > CC_SEND_LIMIT {
					return cc_conn_end(c, .Deadline_Exceeded)
				}
				c.out, c.out_at = p.block[:], 0
			case .Held:
				// No body until the client's end: a clean end is noted and
				// answered with blocks; a reset ends the connection.
				for !c.read_end {
					_, error := async.stream_read(&c.stream, c.input[:], {})
					switch error {
					case nil:
						continue
					case .Pending:
						return cc_conn_wait(c, true, false)
					case .EOF:
						c.read_end = true
					case:
						return cc_conn_end(c, error)
					}
				}
				if c.trickling && c.next == {} {
					c.writes_after_end += 1
				}
				if time.tick_since(c.began) > CC_SEND_LIMIT {
					return cc_conn_end(c, .Deadline_Exceeded)
				}
				if c.next == {} {
					c.next = async.deadline_after(p.r, 20 * time.Millisecond)
				}
				// The pause waits on the stream, not on a bare timer: a TLS
				// write leaves only when the stream is driven, so a task that
				// slept on its own timer would hold the block it just wrote
				// until the next resume.
				for !async.deadline_expired(p.r, c.next) {
					switch error := async.stream_wait(&c.stream, false, false, c.next); error {
					case nil:
						continue
					case .Pending:
						return .Waiting
					case:
						return cc_conn_end(c, error)
					}
				}
				c.next = {}
				c.out, c.out_at, c.trickling = p.block[:1024], 0, true
			case .Reset:
				// Aborted at the head: never sends.
				return cc_conn_end(c, async.General_Error.Invalid_Config)
			case .Early, .Complete, .Refuse, .Hang_Up:
				if c.body_left == 0 {
					c.step = .Drain if p.mode == .Complete else .Close
					continue
				}
				n := min(len(p.block), c.body_left)
				c.out, c.out_at = p.block[:n], 0
				c.body_left -= n
			}
		case .Drain:
			for {
				_, error := async.stream_read(&c.stream, c.input[:], {})
				switch error {
				case nil:
					continue
				case .Pending:
					return cc_conn_wait(c, true, false)
				case .EOF:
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
			if error == .Pending {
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

	return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
}

// One request of the client, run after the one before it ended.
CC_Job :: struct {
	path:         string,
	// Named in the request's target (job=, attempt=), so the server's
	// connection can be told apart.
	id:           int,
	attempt:      int,
	// Bytes of request body; zero is a GET.
	upload:       int,
	// The exchange's deadline; zero is 15 seconds.
	timeout:      time.Duration,
	// First a GET /warm on the same client, with a 15 s deadline, opens the
	// connection (the dial, the TLS handshake) and leaves it idle; the
	// request then reuses it, so its deadline covers neither.
	warm:          bool,
	warmed:        bool,
	warm_begun:    bool,
	warm_finished: bool,
	warm_head:     bool,
	warm_request:  async.HTTP_Request,
	warm_url:      [128]u8,
	warm_x:        async.Client_Exchange,
	// Above zero: the exchange is cancelled once this much body arrived.
	cancel_after: int,
	// The caller pushes only pause bytes of the upload, then waits for the
	// answer without finishing the request; chunked: content_length -1.
	hold:         bool,
	pause:        int,
	chunked:      bool,
	// How often client_exchange_head said .Wrong_Phase while holding, and
	// what a write returned after the early head.
	wrong_phase:  int,
	late_write:   async.Error,
	began:        time.Tick,
	headed:       time.Tick,
	// client_exchange_failure when the job ended.
	failure:      async.Error,
	request:     async.HTTP_Request,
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
	// Client_Config.body_idle_timeout; zero is the default.
	body_idle:   time.Duration,
	upload:      [16 * 1024]u8,
	begun:       bool,
	begin_error: async.Error,
	closing:     bool,
	// Resumes of the client's task.
	resumes:     int,
	// When client_resume said .Done after the shutdown.
	finished_at: time.Tick,
	// How often client_resume said .Waiting after the shutdown: a connection
	// that is aborted closes without waiting on anything, where a lingering
	// close waits on the server's input until its end or a second passed.
	shutdown_waits: int,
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
				async.client_exchange_destroy(&j.warm_x)
				async.client_exchange_destroy(&j.x)
			}
			sync.post(&run.done)
		},
	}
	assert(async.spawn(r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, 40 * time.Second)
	testing.expect(t, finished, "the client task finished")
	if !finished {
		_ = async.cancel(r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	}
	testing.expectf(t, run.begin_error == nil, "client_begin: %v", run.begin_error)
}

cc_resume :: proc(data: rawptr) -> async.Resume_Result {
	run := cast(^CC_Runner)data
	run.resumes += 1
	if !run.begun {
		run.begun = true
		if error := async.client_begin(&run.client, &run.task, run.config); error != nil {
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
	if run.closing && step == .Waiting {
		run.shutdown_waits += 1
	}
	if run.closing && step == .Done {
		run.finished_at = time.tick_now()
		return .Done
	}

	return .Yield if step == .Yield else .Waiting
}

// The job's /warm exchange (CC_Job.warm), to its end; true once it ended and
// its connection is idle.
cc_warm :: proc(run: ^CC_Runner, j: ^CC_Job) -> bool {
	if !j.warm_begun {
		j.warm_request = {
			method = .GET,
			url    = fmt.bprintf(j.warm_url[:], "%s:%d/warm", run.base, run.port),
		}
		if error := async.client_exchange_begin(&run.client, &j.warm_x, &j.warm_request, -1, {deadline = async.deadline_after(run.r, 15 * time.Second)}); error != nil {
			cc_warm_fail(j, error)
			return false
		}
		j.warm_begun = true
	}
	if !j.warm_finished {
		error := async.client_exchange_finish(&j.warm_x)
		if error == .Pending {
			return false
		}
		if error != nil {
			cc_warm_fail(j, error)
			return false
		}
		j.warm_finished = true
	}
	if !j.warm_head {
		head, error := async.client_exchange_head(&j.warm_x)
		if error == .Pending {
			return false
		}
		if error != nil || head.status != 204 {
			cc_warm_fail(j, error if error != nil else async.General_Error.Invalid_Config)
			return false
		}
		j.warm_head = true
	}
	buffer: [64]u8
	for {
		_, error := async.client_exchange_read(&j.warm_x, buffer[:])
		switch error {
		case nil:
			continue
		case .Pending:
			return false
		case .EOF:
			// The answer's end: the connection goes back to the client.
			async.client_exchange_destroy(&j.warm_x)
			j.warmed = true
			return true
		}
		cc_warm_fail(j, error)
		return false
	}
}

cc_warm_fail :: proc(j: ^CC_Job, error: async.Error) {
	j.error = error
	j.ended = time.tick_now()
	j.failure = async.client_exchange_failure(&j.warm_x)
	async.client_exchange_destroy(&j.warm_x)
	j.done = true
}

cc_step :: proc(run: ^CC_Runner, j: ^CC_Job) {
	if j.warm && !j.warmed && !cc_warm(run, j) {
		return
	}
	if !j.begun {
		j.request = {
			method = .POST if j.upload > 0 || j.chunked else .GET,
			url    = fmt.bprintf(j.url[:], "%s:%d%s?job=%d&attempt=%d", run.base, run.port, j.path, j.id, j.attempt),
		}
		length := i64(j.upload) if j.upload > 0 && !j.chunked else -1
		timeout := j.timeout if j.timeout > 0 else 15 * time.Second
		if error := async.client_exchange_begin(&run.client, &j.x, &j.request, length, {deadline = async.deadline_after(run.r, timeout)}); error != nil {
			j.error, j.ended, j.done = error, time.tick_now(), true
			return
		}
		j.begun = true
		j.began = time.tick_now()
	}
	limit := j.pause if j.hold else j.upload
	for !j.early && j.sent < limit {
		n, error := async.client_exchange_write(&j.x, run.upload[:min(len(run.upload), j.upload - j.sent)])
		switch error {
		case nil:
			j.sent += n
			continue
		case .Pending:
			return
		case .EOF:
			j.early = true
			continue
		}
		cc_end(j, error)
		return
	}
	if !j.early && !j.finished && !j.hold {
		error := async.client_exchange_finish(&j.x)
		switch error {
		case nil:
			j.finished = true
		case .Pending:
			return
		case .EOF:
			j.early = true
		case:
			cc_end(j, error)
			return
		}
	}
	if !j.head {
		head, error := async.client_exchange_head(&j.x)
		if error == .Pending {
			return
		}
		if error == .Wrong_Phase && j.hold {
			// No early answer yet: the client yields when one arrives.
			j.wrong_phase += 1
			return
		}
		if error != nil {
			cc_end(j, error)
			return
		}
		j.head, j.status = true, head.status
		j.headed = time.tick_now()
		if j.hold {
			_, j.late_write = async.client_exchange_write(&j.x, run.upload[:1])
		}
	}
	buffer: [16 * 1024]u8
	for {
		if j.cancel_after > 0 && j.received >= j.cancel_after {
			async.client_exchange_cancel(&j.x)
			cc_end(j, .Host_Cancelled)
			return
		}
		n, error := async.client_exchange_read(&j.x, buffer[:])
		switch error {
		case nil:
			j.received += n
			continue
		case .Pending:
			return
		case .EOF:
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
	j.failure = async.client_exchange_failure(&j.x)
	async.client_exchange_destroy(&j.x)
	j.done = true
}

// Runs jobs on one client against a server in mode, over TCP or TLS, and
// waits for the server's connections to finish.
cc_scenario :: proc(t: ^testing.T, peer: ^CC_Peer, run: ^CC_Runner, mode: CC_Mode, secure: bool, jobs: []CC_Job) {
	cc_peer_start(peer, mode, secure)
	r := new(async.Runtime, runtime.heap_allocator())
	defer free(r, runtime.heap_allocator())
	us_runtime(r)
	roots: ^async.Cert_Pool
	run.port, run.jobs = peer.port, jobs
	run.config = {
		dial      = {host = "127.0.0.1", port = peer.port},
		protocols = {.HTTP1},
		http1     = {max_response_body_bytes = async.HTTP_MAX_BODY_SIZE},
		body_idle_timeout = run.body_idle,
	}
	run.base = "http://127.0.0.1"
	if secure {
		roots = new(async.Cert_Pool, runtime.heap_allocator())
		if added, roots_error := async.cert_pool_parse(roots, H3E_CERT); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		run.config.dial.tls = async.Dial_TLS {
			server_name = "synthetic.invalid",
			root_cas       = roots,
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
		async.cert_pool_destroy(roots)
		free(roots, runtime.heap_allocator())
	}
}

// The client cancels an exchange in the middle of a body that never ends:
// the connection is aborted, not closed with a linger, so the client's
// shutdown in the same resume finishes without client_resume ever waiting
// (a lingering close would wait on the server, which never stops sending),
// and the server's writes fail.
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
		testing.expectf(t, j.error == .Host_Cancelled && j.status == 200, "%s: %v %d", name, j.error, j.status)
		testing.expectf(t, j.received >= 64 * 1024, "%s: %d body bytes before the cancel", name, j.received)
		testing.expectf(t, peer.accepted == 1, "%s: %d connections", name, peer.accepted)
		testing.expectf(t, run.shutdown_waits == 0, "%s: the shutdown after the cancel waited %d times, as a lingering close does", name, run.shutdown_waits)
		if peer.accepted == 1 && j.done {
			log.infof("%s: the server's writes failed %v after the cancel (%v; %d bytes sent)", name, time.tick_diff(j.ended, c.ended), c.failure, c.sent)
			testing.expectf(t, c.failed && c.failure != .Deadline_Exceeded, "%s: the server's writes failed: %v", name, c.failure)
		}
		free(run, runtime.heap_allocator())
		free(peer, runtime.heap_allocator())
	}
}

// Requests whose deadline fires while the response body is being read (surf:
// eight requests in a row that time out at 150 ms over TLS took more than two
// seconds). The connection is aborted when the exchange is released, so the
// client's shutdown right after it does not wait.
//
// The deadline is the client's body idle bound (150 ms), not the exchange's:
// the idle timer starts at the first body read that finds nothing, so it
// fires after the head however long the host takes to deliver it, where an
// exchange deadline runs from the begin and a loaded host can stall the round
// trip to the head past it. Both fail the exchange with .Deadline_Exceeded
// through the same path, and its release aborts the connection either way.
// The server sends the head and then nothing until the client's end, so
// nothing but the deadline can end the body.
//
// The abort is told from a lingering close by what the client does, not by
// how fast: each request runs on a client of its own, shut down in the resume
// that released the exchange, and an aborted connection lets that shutdown
// finish without client_resume ever waiting, where a lingering close waits on
// the server, which answers the client's end with a block every 20 ms and
// never closes. Over TLS the server also sees no close_notify. How many
// blocks the server still wrote is only logged: on a loaded host the reset
// that a closed socket answers them with can take any time to arrive. Each
// request runs on a connection a /warm request opened (CC_Job.warm), as
// requests in a row reuse one.
@(test)
client_timeout_aborts_the_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	for secure in ([]bool{false, true}) {
		name := "TLS" if secure else "TCP"
		count := 8 if secure else 4
		for i in 0 ..< count {
			peer := new(CC_Peer, runtime.heap_allocator())
			run := new(CC_Runner, runtime.heap_allocator())
			run.body_idle = 150 * time.Millisecond
			jobs := [?]CC_Job{{path = "/held", id = i, warm = true}}
			cc_scenario(t, peer, run, .Held, secure, jobs[:])
			j := &jobs[0]
			// One connection: the request reused the one its /warm request
			// opened.
			testing.expectf(t, peer.accepted == 1, "%s request %d: %d connections", name, i, peer.accepted)
			testing.expectf(t, j.error == .Deadline_Exceeded, "%s request %d: %v", name, i, j.error)
			testing.expectf(t, j.head && j.received == 0, "%s request %d: head %v, %d body bytes", name, i, j.head, j.received)
			if j.head {
				testing.expectf(t, time.tick_diff(j.headed, j.ended) >= run.body_idle, "%s request %d: the deadline fired %v after the head", name, i, time.tick_diff(j.headed, j.ended))
			}
			testing.expectf(t, run.shutdown_waits == 0, "%s request %d: the shutdown after the timeout waited %d times, as a lingering close does", name, i, run.shutdown_waits)
			if peer.accepted == 1 {
				c := &peer.conns[0]
				log.infof("%s request %d: the server saw the connection end %v after the timeout (%v, a clean end first: %v); %d writes after the client's end", name, i, time.tick_diff(j.ended, c.ended), c.failure, c.read_end, c.writes_after_end)
				testing.expectf(t, c.failed && c.failure != .Deadline_Exceeded, "%s request %d: the connection ended with %v", name, i, c.failure)
				if secure {
					testing.expectf(t, !c.read_end, "%s request %d: the server read a close_notify", name, i)
				}
			}
			free(run, runtime.heap_allocator())
			free(peer, runtime.heap_allocator())
		}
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
		testing.expectf(t, j.error == nil && j.status == 413, "%s: %v %d", name, j.error, j.status)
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
		testing.expectf(t, j.error == nil && j.status == 200, "%s: %v %d", name, j.error, j.status)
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

// surf's early-final case: an upload of known length (32 MiB) with no body
// pushed yet, the same after some of it, and a chunked one with nothing
// pushed. The server answers 413 with a small body and Connection: close
// right after the request head. The client sends the head without waiting
// for a write, sees the answer while the caller pushes nothing, and
// client_exchange_head returns it; the upload then stops. The exchange's
// deadline (CC_NO_DEADLINE_HERE) is past the test's hang guards, so a client
// that waited for it instead fails as a hang, and the answer is told from it
// by its status, not by how long it took.

@(test)
client_sees_an_early_final_response_before_the_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	cases := []struct {
		name:    string,
		pause:   int,
		chunked: bool,
	} {
		{"nothing pushed", 0, false},
		{"part pushed", 64 * 1024, false},
		{"chunked, nothing pushed", 0, true},
	}
	for secure in ([]bool{false, true}) {
		for test in cases {
			name := fmt.tprintf("%s, %s", "TLS" if secure else "TCP", test.name)
			peer := new(CC_Peer, runtime.heap_allocator())
			run := new(CC_Runner, runtime.heap_allocator())
			jobs := [?]CC_Job {
				{
					path = "/refuse",
					upload = CC_REFUSE_UPLOAD,
					timeout = CC_NO_DEADLINE_HERE,
					hold = true,
					pause = test.pause,
					chunked = test.chunked,
				},
			}
			// The server answers once it read what the caller pushes, so the
			// answer arrives while the caller pushes nothing.
			peer.refuse_after = test.pause
			cc_scenario(t, peer, run, .Refuse, secure, jobs[:])
			j := &jobs[0]
			took := time.tick_diff(j.began, j.headed)
			log.infof("%s: %d after %d bytes pushed, in %v (%d .Wrong_Phase), %d body bytes, %v", name, j.status, j.sent, took, j.wrong_phase, j.received, j.error)
			testing.expectf(t, j.error == nil && j.status == 413, "%s: %v %d", name, j.error, j.status)
			testing.expectf(t, j.received == len(CC_REFUSE_BODY), "%s: %d of %d body bytes", name, j.received, len(CC_REFUSE_BODY))
			testing.expectf(t, j.sent == test.pause, "%s: %d bytes pushed", name, j.sent)
			testing.expectf(t, j.head, "%s: no answer", name)
			// The client waits for the answer instead of yielding in a loop.
			testing.expectf(t, j.wrong_phase < 100, "%s: %d resumes said .Wrong_Phase", name, j.wrong_phase)
			testing.expectf(t, j.late_write == .EOF, "%s: a write after the early answer: %v", name, j.late_write)
			testing.expectf(t, peer.accepted == 1 && !peer.conns[0].failed, "%s: the server's answer failed: %v", name, peer.conns[0].failure)
			free(run, runtime.heap_allocator())
			free(peer, runtime.heap_allocator())
		}
	}
}

// The same uploads, but the server reads the head (and what the caller
// pushed) and closes without answering: gracefully (an end), or with the
// pushed body unread (a reset where some was pushed). The caller pushes
// nothing more, so no write can see it: the wake for read fails the exchange
// (not its deadline, CC_NO_DEADLINE_HERE, past the hang guards),
// client_exchange_head returns the failure, and the client neither spins nor
// waits for the deadline.
@(test)
client_fails_when_the_server_closes_without_answering :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	cases := []struct {
		name:    string,
		mode:    CC_Mode,
		pause:   int,
		chunked: bool,
	} {
		{"end, nothing pushed", .Hang_Up, 0, false},
		{"end, part pushed", .Hang_Up, 64 * 1024, false},
		{"end, chunked, nothing pushed", .Hang_Up, 0, true},
		{"abort, part pushed", .Reset, 64 * 1024, false},
	}
	for secure in ([]bool{false, true}) {
		for test in cases {
			name := fmt.tprintf("%s, %s", "TLS" if secure else "TCP", test.name)
			peer := new(CC_Peer, runtime.heap_allocator())
			run := new(CC_Runner, runtime.heap_allocator())
			jobs := [?]CC_Job {
				{
					path = "/hang-up",
					upload = CC_REFUSE_UPLOAD,
					timeout = CC_NO_DEADLINE_HERE,
					hold = true,
					pause = test.pause,
					chunked = test.chunked,
				},
			}
			peer.refuse_after = test.pause
			cc_scenario(t, peer, run, test.mode, secure, jobs[:])
			j := &jobs[0]
			took := time.tick_diff(j.began, j.ended)
			log.infof("%s: %v (%v) after %v, %d bytes pushed, %d .Wrong_Phase, %d resumes", name, j.error, j.failure, took, j.sent, j.wrong_phase, run.resumes)
			testing.expectf(t, !j.head && j.error != nil && j.error != .Deadline_Exceeded, "%s: %v", name, j.error)
			testing.expectf(t, j.done, "%s: the exchange did not end", name)
			testing.expectf(t, j.wrong_phase < 10, "%s: %d resumes said .Wrong_Phase", name, j.wrong_phase)
			testing.expectf(t, run.resumes < 100, "%s: %d resumes", name, run.resumes)
			free(run, runtime.heap_allocator())
			free(peer, runtime.heap_allocator())
		}
	}
}

// A client that begins one request and shuts down: once the request is on
// the wire (or at once, while the connection still dials), with drain as the
// deadline, twice. Then it reads what it can and begins one more request,
// which the shut client must refuse.
CS_Runner :: struct {
	r:          ^async.Runtime,
	task:       async.Task,
	client:     async.Client,
	config:     async.Client_Config,
	begun:      bool,
	request:    async.HTTP_Request,
	url_buffer: [64]u8,
	url:        string,
	x:          async.Client_Exchange,
	// Shut down while the connection dials, not once the request is sent.
	at_once:    bool,
	drain:      time.Duration,
	shut:       bool,
	shut_at:    time.Tick,
	shutdowns:  [2]async.Error,
	ended:      bool,
	status:     int,
	body:       [16]u8,
	body_n:     int,
	error:      async.Error,
	ended_at:   time.Tick,
	late:       async.Error,
	late_x:     async.Client_Exchange,
	finished_at: time.Tick,
	// Set once the client shut down, when not nil: the server's answer
	// waits for it (CS_Server.release).
	release:    ^bool,
	done:       sync.Sema,
}

cs_resume :: proc(data: rawptr) -> async.Resume_Result {
	run := cast(^CS_Runner)data
	c := &run.client
	if !run.begun {
		run.begun = true
		if error := async.client_begin(c, &run.task, run.config); error != nil {
			run.error = error
			return .Done
		}
		run.request = {method = .GET, url = run.url}
		if error := async.client_exchange_begin(c, &run.x, &run.request, -1, {deadline = async.deadline_after(run.r, 10 * time.Second)}); error != nil {
			run.error = error
			run.ended = true
		}
	}
	if (run.ended || run.at_once) && !run.shut {
		cs_shutdown(run)
	}
	if !run.ended && !run.shut {
		_ = async.client_exchange_finish(&run.x)
		on_wire, _ := async.client_exchange_sent(&run.x)
		if on_wire {
			cs_shutdown(run)
		}
	}
	for !run.ended {
		head, error := async.client_exchange_head(&run.x)
		if error == nil {
			run.status = head.status
			n: int
			n, error = async.client_exchange_read(&run.x, run.body[run.body_n:])
			run.body_n += n
			if error == nil {
				continue
			}
			if error == .EOF {
				error = nil
			}
		}
		if error == .Pending {
			break
		}
		run.error, run.ended, run.ended_at = error, true, time.tick_now()
		async.client_exchange_destroy(&run.x)
		late := async.HTTP_Request{method = .GET, url = run.url}
		run.late = async.client_exchange_begin(c, &run.late_x, &late)
		async.client_exchange_destroy(&run.late_x)
	}
	step := async.client_resume(c)
	if step == .Done {
		run.finished_at = time.tick_now()
	}

	return step
}

cs_shutdown :: proc(run: ^CS_Runner) {
	c := &run.client
	run.shut, run.shut_at = true, time.tick_now()
	run.shutdowns[0] = async.client_shutdown(c, async.deadline_after(run.r, run.drain))
	run.shutdowns[1] = async.client_shutdown(c, async.deadline_after(run.r, run.drain))
	if run.release != nil {
		sync.atomic_store(run.release, true)
	}
}

// Runs the client to its end. The wait is a hang guard: CS_HANG, shorter
// than every deadline the client could otherwise end at.
CS_HANG :: 15 * time.Second
// How long CS_Server waits for its release at most: a hang guard, past the
// client's.
CS_SERVER_HANG :: 30 * time.Second

cs_run :: proc(t: ^testing.T, r: ^async.Runtime, run: ^CS_Runner) -> bool {
	run.r = r
	run.task = {
		data      = run,
		resume    = cs_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.client_cancel(&(cast(^CS_Runner)data).client)
		},
		on_done   = proc(data: rawptr) {
			run := cast(^CS_Runner)data
			async.client_exchange_destroy(&run.x)
			async.client_destroy(&run.client)
			sync.post(&run.done)
		},
	}
	assert(async.spawn(r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, CS_HANG)
	if !finished {
		_ = async.cancel(r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
	}

	return finished
}

// One HTTP/1.1 connection played by hand: read the request head, answer "ok"
// once released, then read until the client closes; a client that closes
// first is never answered. ended is when the client closed. Waiting for the
// release ends after CS_SERVER_HANG, a hang guard.
CS_Server :: struct {
	listener: net.TCP_Socket,
	release:  bool,
	accepted: bool,
	answered: bool,
	ended:    time.Tick,
	thread:   ^thread.Thread,
}

cs_server_start :: proc(s: ^CS_Server) -> int {
	listener, port := loopback_listener()
	s.listener = listener
	s.thread = thread.create_and_start_with_data(s, proc(data: rawptr) {
		s := cast(^CS_Server)data
		conn, _, error := e2e_accept_tcp(s.listener)
		if error != nil {
			return
		}
		defer e2e_close_tcp(conn)
		s.accepted = true
		_ = net.set_option(conn, .Receive_Timeout, 10 * time.Second)
		head: [1024]u8
		n := 0
		for !strings.contains(string(head[:n]), "\r\n\r\n") && n < len(head) {
			got, recv_error := net.recv_tcp(conn, head[n:])
			if recv_error != nil || got <= 0 {
				s.ended = time.tick_now()
				return
			}
			n += got
		}
		// Wait for the release, watching for the client's end meanwhile.
		_ = net.set_option(conn, .Receive_Timeout, 5 * time.Millisecond)
		waited := time.tick_now()
		for !sync.atomic_load(&s.release) && time.tick_since(waited) < CS_SERVER_HANG {
			probe: [64]u8
			got, recv_error := net.recv_tcp(conn, probe[:])
			if recv_error == nil && got > 0 {
				continue
			}
			if recv_error == nil || (recv_error != .Timeout && recv_error != .Would_Block && recv_error != .Interrupted) {
				s.ended = time.tick_now()
				return
			}
		}
		_ = net.set_option(conn, .Receive_Timeout, 10 * time.Second)
		_, send_error := net.send_tcp(conn, transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
		s.answered = send_error == nil
		rest: [64]u8
		for {
			got, recv_error := net.recv_tcp(conn, rest[:])
			if recv_error != nil || got <= 0 {
				break
			}
		}
		s.ended = time.tick_now()
	})

	return port
}

cs_server_stop :: proc(s: ^CS_Server) {
	thread.join(s.thread)
	thread.destroy(s.thread)
	net.close(s.listener)
}

// client_shutdown while an HTTP/1.1 exchange waits for its response: the
// exchange goes on, and once its response was read the connection closes and
// client_resume ends; a request begun after the shutdown is .Handle_Closed. A
// second client_shutdown changes nothing. With a drain deadline the server
// does not answer by, the exchange is cancelled at the deadline and the
// connection closed then.
//
// Each case is told from the behaviour it rules out by what happened, never by
// how long the host took. The short case's server answers only once the test
// never releases, so an exchange cancelled with .Host_Cancelled, no sooner
// than the drain deadline, was ended by the drain and nothing else. The long case's server answers once the client shut down,
// and its drain deadline (CS_LONG_DRAIN) is past cs_run's hang guard: a client
// that waited for the deadline after the answer would not finish in time.
CS_SHORT_DRAIN :: 50 * time.Millisecond
CS_LONG_DRAIN :: 60 * time.Second

@(test)
client_shutdown_drains_an_open_exchange_until_its_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for short in ([]bool{false, true}) {
		r: async.Runtime
		new_runtime(&r)
		server := new(CS_Server, runtime.heap_allocator())
		defer free(server, runtime.heap_allocator())
		port := cs_server_start(server)
		run := new(CS_Runner, runtime.heap_allocator())
		defer free(run, runtime.heap_allocator())
		run.config = {dial = {host = "127.0.0.1", port = port}, protocols = {.HTTP1}}
		run.url = fmt.bprintf(run.url_buffer[:], "http://127.0.0.1:%d/", port)
		run.drain = CS_SHORT_DRAIN if short else CS_LONG_DRAIN
		if !short {
			run.release = &server.release
		}
		finished := cs_run(t, &r, run)
		cs_server_stop(server)
		testing.expectf(t, finished, "short %v: the client finished", short)
		testing.expect_value(t, run.shutdowns[0], nil)
		testing.expect_value(t, run.shutdowns[1], nil)
		testing.expect_value(t, run.late, async.Error(async.General_Error.Handle_Closed))
		if short {
			// Cancelled by the drain: not before its deadline, and with no
			// answer to wait for, so by nothing else; the server then read
			// the connection's end, unanswered.
			testing.expectf(t, run.error == async.Error(async.General_Error.Host_Cancelled) && run.status == 0, "short: %v %d", run.error, run.status)
			cancelled := time.tick_diff(run.shut_at, run.ended_at)
			testing.expectf(t, cancelled >= run.drain, "short: the exchange ended %v after the shutdown, before the drain deadline", cancelled)
			testing.expect(t, server.ended != {} && !server.answered, "short: the server read the connection's end")
		} else {
			// Read whole, and ended within the hang guard, long before the
			// drain deadline.
			testing.expectf(t, run.error == nil && run.status == 200, "long: %v %d", run.error, run.status)
			testing.expect_value(t, string(run.body[:run.body_n]), "ok")
			testing.expect(t, server.answered)
		}
		end_runtime(t, &r)
	}
}

// client_shutdown while the only connection still dials (192.0.2.1 is
// TEST-NET-1, never routed, so the connect hangs): the request queued on it
// fails .Handle_Closed, a second client_shutdown returns nil too, and the
// client ends by the shutdown, not at the drain deadline or the dial timeout,
// both past cs_run's hang guard.
@(test)
client_shutdown_during_a_dial_ends_promptly :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	new_runtime(&r)
	run := new(CS_Runner, runtime.heap_allocator())
	defer free(run, runtime.heap_allocator())
	run.config = {dial = {host = "192.0.2.1", port = 443}, dial_timeout = 60 * time.Second, protocols = {.HTTP1}}
	run.url = "http://192.0.2.1:443/"
	run.at_once = true
	run.drain = 60 * time.Second
	finished := cs_run(t, &r, run)
	testing.expect(t, finished, "the client finished")
	testing.expect_value(t, run.shutdowns[0], nil)
	testing.expect_value(t, run.shutdowns[1], nil)
	testing.expect_value(t, run.error, async.Error(async.General_Error.Handle_Closed))
	testing.expect_value(t, run.late, async.Error(async.General_Error.Handle_Closed))
	end_runtime(t, &r)
}
