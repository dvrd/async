package async_e2e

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

CC_MAX_CONNS :: 32
CC_EARLY_BODY :: 300 * 1024
CC_COMPLETE_BODY :: 64 * 1024
CC_NO_DEADLINE_HERE :: 60 * time.Second
CC_SEND_LIMIT :: 30 * time.Second

CC_Mode :: enum {
	Endless,
	Held,
	Early,
	Complete,
	Refuse,
	Hang_Up,
	Reset,
	Surplus,
}

CC_SURPLUS_BODY :: 40000
CC_SURPLUS_FORGED :: "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil"

CC_REFUSE_BODY :: "no!"
CC_REFUSE_UPLOAD :: 32 * 1024 * 1024

cc_alpn := [1]string{async.ALPN_HTTP1}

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
	head_len:   int,
	read_total: int,
	head:       [256]u8,
	job:        int,
	attempt:    int,
	out:        []u8,
	out_at:     int,
	body_left:  int,
	next:       async.Deadline,
	began:      time.Tick,
	sent:       int,
	clean:      bool,
	failure:    async.Error,
	failed:     bool,
	ended:      time.Tick,
	trickling:  bool,
	read_end:   bool,
	writes_after_end: int,
	warming:    bool,
	finished:   sync.Sema,
}

CC_WARM_ANSWER :: "HTTP/1.1 204 No Content\r\n\r\n"

CC_Peer :: struct {
	r:        ^async.Runtime,
	listener: net.TCP_Socket,
	port:     int,
	mode:     CC_Mode,
	refuse_after: int,
	accept:  async.Accept_TLS_Config,
	secure:   bool,
	stop:     bool,
	heard:    bool,
	accepted: int,
	acceptor: ^thread.Thread,
	block:    [16 * 1024]u8,
	surplus:  []u8,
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

cc_conn_pause :: proc(c: ^CC_Conn, d: time.Duration) -> (result: async.Resume_Result, over: bool) {
	r := c.peer.r
	if c.next == {} {
		c.next = async.deadline_after(r, d)
	}
	for !async.deadline_expired(r, c.next) {
		switch error := async.stream_wait(&c.stream, false, false, c.next); error {
		case nil:
			continue
		case .Pending:
			return .Waiting, false
		case:
			return cc_conn_end(c, error), false
		}
	}
	c.next = {}

	return .Yield, true
}

cc_conn_end :: proc(c: ^CC_Conn, error: async.Error) -> async.Resume_Result {
	c.failure, c.failed = error, true
	c.ended = time.tick_now()
	async.stream_abort(&c.stream)
	c.step = .Quiesce

	return .Yield
}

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
			case .Surplus:
				c.out, c.warming = p.surplus, true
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
				if result, over := cc_conn_pause(c, 20 * time.Millisecond); !over {
					return result
				}
				c.out, c.out_at, c.trickling = p.block[:1024], 0, true
			case .Reset:
				return cc_conn_end(c, async.General_Error.Invalid_Config)
			case .Early, .Complete, .Refuse, .Hang_Up, .Surplus:
				if c.body_left == 0 {
					if p.mode == .Early && !sync.atomic_load(&p.heard) {
						if result, over := cc_conn_pause(c, 5 * time.Millisecond); !over {
							return result
						}
						continue
					}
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

CC_Job :: struct {
	path:         string,
	id:           int,
	attempt:      int,
	upload:       int,
	timeout:      time.Duration,
	warm:          bool,
	warmed:        bool,
	warm_begun:    bool,
	warm_finished: bool,
	warm_head:     bool,
	warm_request:  async.HTTP_Request,
	warm_url:      [128]u8,
	warm_x:        async.Client_Exchange,
	cancel_after: int,
	hold:         bool,
	pause:        int,
	chunked:      bool,
	wrong_phase:  int,
	late_write:   async.Error,
	began:        time.Tick,
	headed:       time.Tick,
	failure:      async.Error,
	request:     async.HTTP_Request,
	url:          [128]u8,
	x:            async.Client_Exchange,
	begun:        bool,
	finished:     bool,
	early:        bool,
	head:         bool,
	sent:         int,
	status:       int,
	received:     int,
	error:        async.Error,
	ended:        time.Tick,
	done:         bool,
}

CC_Runner :: struct {
	r:           ^async.Runtime,
	peer:        ^CC_Peer,
	task:        async.Task,
	client:      async.Client,
	config:      async.Client_Config,
	base:        string,
	port:        int,
	jobs:        []CC_Job,
	body_idle:   time.Duration,
	upload:      [16 * 1024]u8,
	begun:       bool,
	begin_error: async.Error,
	closing:     bool,
	resumes:     int,
	finished_at: time.Tick,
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
		if j.early || j.done {
			sync.atomic_store(&run.peer.heard, true)
		}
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
		if error != nil || head.status != .No_Content {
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
			j.wrong_phase += 1
			return
		}
		if error != nil {
			cc_end(j, error)
			return
		}
		j.head, j.status = true, int(head.status)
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

cc_scenario :: proc(t: ^testing.T, peer: ^CC_Peer, run: ^CC_Runner, mode: CC_Mode, secure: bool, jobs: []CC_Job) {
	cc_peer_start(peer, mode, secure)
	r := new(async.Runtime, runtime.heap_allocator())
	defer free(r, runtime.heap_allocator())
	us_runtime(r)
	roots: ^async.Cert_Pool
	run.peer, run.port, run.jobs = peer, peer.port, jobs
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

@(test)
client_reads_an_early_final_response_whole :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	for secure in ([]bool{false, true}) {
		name := "TLS" if secure else "TCP"
		peer := new(CC_Peer, runtime.heap_allocator())
		run := new(CC_Runner, runtime.heap_allocator())
		jobs := [?]CC_Job{{path = "/early", upload = CC_REFUSE_UPLOAD}}
		cc_scenario(t, peer, run, .Early, secure, jobs[:])
		j := &jobs[0]
		log.infof("%s: early answer after %d of %d bytes uploaded: %d, %d body bytes, %v", name, j.sent, CC_REFUSE_UPLOAD, j.status, j.received, j.error)
		testing.expectf(t, j.early, "%s: the upload stopped early (%d bytes sent)", name, j.sent)
		testing.expectf(t, j.error == nil && j.status == 413, "%s: %v %d", name, j.error, j.status)
		testing.expectf(t, j.received == CC_EARLY_BODY, "%s: %d of %d body bytes", name, j.received, CC_EARLY_BODY)
		testing.expectf(t, peer.accepted == 1 && !peer.conns[0].failed, "%s: the server's answer failed: %v", name, peer.conns[0].failure)
		free(run, runtime.heap_allocator())
		free(peer, runtime.heap_allocator())
	}
}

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
			peer.refuse_after = test.pause
			cc_scenario(t, peer, run, .Refuse, secure, jobs[:])
			j := &jobs[0]
			took := time.tick_diff(j.began, j.headed)
			log.infof("%s: %d after %d bytes pushed, in %v (%d .Wrong_Phase), %d body bytes, %v", name, j.status, j.sent, took, j.wrong_phase, j.received, j.error)
			testing.expectf(t, j.error == nil && j.status == 413, "%s: %v %d", name, j.error, j.status)
			testing.expectf(t, j.received == len(CC_REFUSE_BODY), "%s: %d of %d body bytes", name, j.received, len(CC_REFUSE_BODY))
			testing.expectf(t, j.sent == test.pause, "%s: %d bytes pushed", name, j.sent)
			testing.expectf(t, j.head, "%s: no answer", name)
			testing.expectf(t, j.wrong_phase < 100, "%s: %d resumes said .Wrong_Phase", name, j.wrong_phase)
			testing.expectf(t, j.late_write == .EOF, "%s: a write after the early answer: %v", name, j.late_write)
			testing.expectf(t, peer.accepted == 1 && !peer.conns[0].failed, "%s: the server's answer failed: %v", name, peer.conns[0].failure)
			free(run, runtime.heap_allocator())
			free(peer, runtime.heap_allocator())
		}
	}
}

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
			run.status = int(head.status)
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

CS_HANG :: 15 * time.Second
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
			testing.expectf(t, run.error == async.Error(async.General_Error.Host_Cancelled) && run.status == 0, "short: %v %d", run.error, run.status)
			cancelled := time.tick_diff(run.shut_at, run.ended_at)
			testing.expectf(t, cancelled >= run.drain, "short: the exchange ended %v after the shutdown, before the drain deadline", cancelled)
			testing.expect(t, server.ended != {} && !server.answered, "short: the server read the connection's end")
		} else {
			testing.expectf(t, run.error == nil && run.status == 200, "long: %v %d", run.error, run.status)
			testing.expect_value(t, string(run.body[:run.body_n]), "ok")
			testing.expect(t, server.answered)
		}
		end_runtime(t, &r)
	}
}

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

@(test)
client_does_not_reuse_a_tls_connection_that_holds_bytes_past_the_response :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	peer := new(CC_Peer, runtime.heap_allocator())
	defer free(peer, runtime.heap_allocator())
	head := fmt.aprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", CC_SURPLUS_BODY, allocator = runtime.heap_allocator())
	defer delete(head, runtime.heap_allocator())
	peer.surplus = make([]u8, len(head) + CC_SURPLUS_BODY + len(CC_SURPLUS_FORGED), runtime.heap_allocator())
	defer delete(peer.surplus, runtime.heap_allocator())
	copy(peer.surplus, head)
	for &b in peer.surplus[len(head):][:CC_SURPLUS_BODY] {
		b = 'b'
	}
	copy(peer.surplus[len(head) + CC_SURPLUS_BODY:], CC_SURPLUS_FORGED)
	cc_peer_start(peer, .Surplus, true)
	r: async.Runtime
	us_runtime(&r)
	roots := new(async.Cert_Pool, runtime.heap_allocator())
	if added, roots_error := async.cert_pool_parse(roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	configs := [?]async.Client_Config{{dial = uc_dial(peer.port, roots), protocols = {.HTTP1}}}
	jobs := [?]UC_Job {
		{client = 0, method = .GET, path = "/first", timeout = 10 * time.Second},
		{client = 0, method = .GET, path = "/second", timeout = 10 * time.Second, after = 1},
	}
	run := UC_Runner {
		port    = peer.port,
		configs = configs[:],
		jobs    = jobs[:],
		gap     = 50 * time.Millisecond,
	}
	uc_run(t, &run, &r)
	end_runtime(t, &r)
	cc_peer_stop(t, peer)
	async.cert_pool_destroy(roots)
	free(roots, runtime.heap_allocator())

	for &j, i in jobs {
		testing.expectf(t, j.error == nil && j.status == 200, "request %d: %v %d", i, j.error, j.status)
		testing.expectf(t, len(j.received) == CC_SURPLUS_BODY, "request %d: %d body bytes", i, len(j.received))
	}

	testing.expect_value(t, peer.accepted, 2)
	uc_free(&run)
}
