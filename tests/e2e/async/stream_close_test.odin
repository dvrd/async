package async_e2e

// stream_close and stream_abort against a peer that never stops sending. The
// close shuts the write side and reads out what the peer still sends before it
// closes, so a peer that does not stop costs it at most a second (or its
// deadline, when that is earlier); it never hangs. stream_abort closes at once.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import "shared:async/tls"

// How long an aborted Stream may take to become quiescent before the test
// says the abort waited: a hang guard, well under the test's fail timeout.
FLOOD_ABORT_GUARD :: 15 * time.Second
// What the closing side reads before it closes: the sender is running.
FLOOD_READ :: 64 * 1024
// How long a sender goes on at most, should nothing stop it.
FLOOD_LIMIT :: 30 * time.Second

Flood_Mode :: enum {
	Close,
	Abort,
}

// When the peer ends the connection: never (it sends until a send fails),
// before stream_close begins, or once stream_close is first .Pending.
Peer_End :: enum {
	Endless,
	Before,
	After,
}

// The side that closes: it accepts a TCP or TLS Stream, reads FLOOD_READ
// bytes, then closes (or aborts) it while the peer keeps sending.
Flood_Closer :: struct {
	task:        async.Task,
	r:           ^async.Runtime,
	socket:      async.Socket,
	secure:      bool,
	accept:      async.Accept_TLS_Config,
	stream:      async.Stream,
	mode:        Flood_Mode,
	// .Before: once it read FLOOD_READ, the closer waits until the peer's end
	// is in its socket (peer_closed, then a poll of native) and only then
	// closes. .After: it posts closing once stream_close is first .Pending,
	// and the peer closes then.
	peer_end:    Peer_End,
	native:      net.TCP_Socket,
	peer_closed: ^sync.Sema,
	closing:     ^sync.Sema,
	posted:      bool,
	// When stream_close returned, and why its linger ended
	// (async.stream_linger_end).
	closed_at:   time.Tick,
	linger_end:  async.Linger_End,
	// The bound the close gave its linger, noted while it lingered.
	linger_until: async.Deadline,
	// stream_close's deadline, from the first close; zero is none.
	close_after: time.Duration,
	deadline:    async.Deadline,
	step:        enum {
		Begin,
		Handshake,
		Read,
		Close,
		Quiesce,
		Finished,
	},
	read:        int,
	buffer:      [16 * 1024]u8,
	started:     time.Tick,
	// From the first close (or the abort) until stream_close returned, or
	// until the aborted Stream was quiescent.
	elapsed:     time.Duration,
	// The resumes that returned .Waiting from the abort (or the close's
	// return) until the Stream was quiescent: an abort waits on nothing (a
	// TLS abort may take a pass or two to settle its bridge, without waiting).
	quiesce_waits: int,
	// Abort: FLOOD_ABORT_GUARD from the abort, and whether quiescence took
	// longer (the abort waited).
	abort_guard:   async.Deadline,
	abort_at:      time.Tick,
	abort_waited:  bool,
	// What stream_close returned, or the first failure before it.
	error:       async.Error,
	failed:      bool,
	finished:    sync.Sema,
}

// The peer: a blocking client that sends until a send fails.
Flood_Sender :: struct {
	socket:  net.TCP_Socket,
	secure:  bool,
	roots:   ^tls.Cert_Pool,
	sent:    int,
	// Above zero: the peer sends limit bytes, waits for close_when (when
	// set), ends the connection (TLS: without close_notify, so only the TCP
	// end follows the data), records ended and posts closed.
	limit:      int,
	close_when: ^sync.Sema,
	closed:     ^sync.Sema,
	// What close_when and closed point at.
	closing_sema, closed_sema: sync.Sema,
	failure: string,
	// When the sending ended.
	ended:   time.Tick,
	done:    sync.Sema,
	// Joined and destroyed by flood_free, after the sender has stopped.
	worker:  ^thread.Thread,
}

flood_send :: proc(s: ^Flood_Sender) {
	defer sync.post(&s.done)
	allocator := runtime.heap_allocator()
	_ = net.set_option(s.socket, .Send_Timeout, 10 * time.Second)
	block: [16 * 1024]u8
	for &b, i in block {
		b = u8(i % 251)
	}
	began := time.tick_now()
	if !s.secure {
		defer if s.limit == 0 {
			net.close(s.socket)
		}
		for time.tick_since(began) < FLOOD_LIMIT {
			n, error := net.send_tcp(s.socket, flood_next(s, block[:]))
			if error != nil {
				s.failure = fmt.aprintf("%v", error, allocator = allocator)
				break
			}
			s.sent += n
			if s.limit > 0 && s.sent >= s.limit {
				flood_end(s, nil)
				return
			}
		}
		s.ended = time.tick_now()
		return
	}
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = s.socket
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	config := tls.Config {
		server_name = SERVER_NAME,
		root_cas    = s.roots.roots[:s.roots.count],
	}
	if error := tls.client(conn, net.tcp_connection(transport), config, allocator); error != nil {
		s.failure = fmt.aprintf("client: %v", error, allocator = allocator)
		net.close(s.socket)
		s.ended = time.tick_now()
		return
	}
	defer tls.abort(conn)
	if error := tls.handshake_until(conn, time.time_add(time.now(), 10 * time.Second)); error != nil {
		s.failure = fmt.aprintf("handshake: %v", error, allocator = allocator)
		s.ended = time.tick_now()
		return
	}
	for time.tick_since(began) < FLOOD_LIMIT {
		n, error := tls.write(conn, flood_next(s, block[:]))
		if error != nil {
			s.failure = fmt.aprintf("%v", error, allocator = allocator)
			break
		}
		s.sent += n
		if s.limit > 0 && s.sent >= s.limit {
			flood_end(s, conn)
			return
		}
	}
	s.ended = time.tick_now()
}

// What the sender sends next: block, or what is left of its limit.
flood_next :: proc(s: ^Flood_Sender, block: []u8) -> []u8 {
	if s.limit > 0 && s.limit - s.sent < len(block) {
		return block[:s.limit - s.sent]
	}

	return block
}

// A limited sender's end: once close_when is posted, the connection ends (a
// TLS one without close_notify: only the TCP end follows the data).
flood_end :: proc(s: ^Flood_Sender, conn: ^tls.Conn) {
	if s.close_when != nil && !sync.sema_wait_with_timeout(s.close_when, 10 * time.Second) {
		s.failure = "the closer never began its close"
	}
	// The end goes on the wire before the descriptor closes: a child process
	// that inherited it (forked inside e2e_dial_tcp's window) would otherwise
	// keep the connection open, and the closer's linger would wait out its
	// second. Only the send side: once the closer shut its own (peer ends
	// .After), Darwin refuses .Both (ENOTCONN) and sends nothing.
	_ = net.shutdown(s.socket, .Send)
	if conn != nil {
		_ = tls.abort(conn)
	} else {
		net.close(s.socket)
	}
	s.ended = time.tick_now()
	if s.closed != nil {
		sync.post(s.closed)
	}
}

flood_closer_wait :: proc(c: ^Flood_Closer, read: bool) -> async.Resume_Result {
	error := async.stream_wait(&c.stream, read, false, {})
	switch error {
	case nil:
		return .Yield
	case .Pending:
		return .Waiting
	}
	if c.step != .Quiesce {
		c.error, c.failed = error, true
		async.stream_abort(&c.stream)
		c.step = .Quiesce
	}

	return .Yield
}

// An aborted Stream that is not quiescent yet: waits for it, up to
// FLOOD_ABORT_GUARD from the abort. Past it the abort waited, which the test
// reports; the abort is then asked again on every pass, so a teardown that
// lingers (a close's reads, ended by a later call) still finishes instead of
// hanging the test.
flood_abort_wait :: proc(c: ^Flood_Closer) -> async.Resume_Result {
	if c.abort_guard == {} {
		c.abort_guard = async.deadline_after(c.r, FLOOD_ABORT_GUARD)
		c.abort_at = time.tick_now()
	}
	deadline := c.abort_guard
	if time.tick_since(c.abort_at) >= FLOOD_ABORT_GUARD {
		c.abort_waited = true
		async.stream_abort(&c.stream)
		deadline = async.deadline_after(c.r, 50 * time.Millisecond)
	}
	switch async.stream_wait(&c.stream, false, false, deadline) {
	case .Pending:
		c.quiesce_waits += 1
		return .Waiting
	}

	return .Yield
}

// Waits, on the closer's worker, until the peer ended the connection and its
// end is in the closer's socket: readable with nothing but the end to read,
// since the peer sent exactly what the closer read.
flood_peer_end_arrived :: proc(c: ^Flood_Closer) -> bool {
	if !sync.sema_wait_with_timeout(c.peer_closed, 10 * time.Second) {
		return false
	}
	fds := [1]posix.pollfd{{fd = posix.FD(c.native), events = {.IN}}}

	return posix.poll(raw_data(fds[:]), 1, 5000) == 1
}

// Notes the bound of the close's linger while it is set: the TCP Stream's own,
// or its bridge's, which is zeroed once that linger ended.
flood_note_linger_until :: proc(c: ^Flood_Closer) {
	until := c.stream._linger.until
	if b := c.stream._bridge; b != nil {
		until = b.transport._linger
	}
	if until != {} {
		c.linger_until = until
	}
}

flood_closer_fail :: proc(c: ^Flood_Closer, error: async.Error) -> async.Resume_Result {
	c.error, c.failed = error, true
	async.stream_abort(&c.stream)
	c.step = .Quiesce

	return .Yield
}

flood_closer_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^Flood_Closer)data
	if c.step != .Begin && c.step != .Handshake && c.step != .Finished {
		if error := async.stream_drive(&c.stream); error != nil && c.step != .Quiesce && c.step != .Close {
			return flood_closer_fail(c, error)
		}
	}

	for {
		switch c.step {
		case .Begin:
			error: async.Error
			if c.secure {
				error = async.accept_tls_begin(&c.stream, &c.task, c.socket, c.accept)
			} else {
				error = async.accept_tcp(&c.stream, &c.task, c.socket, {})
			}
			if error != nil {
				c.error, c.failed = error, true
				_ = async.close(c.socket)
				c.step = .Finished
				continue
			}
			c.step = .Handshake
		case .Handshake:
			if c.secure {
				error := async.accept_tls_finish(&c.stream)
				if error == .Pending {
					waited := async.accept_tls_wait(&c.stream)
					switch waited {
					case nil:
						return .Yield
					case .Pending:
						return .Waiting
					}
					return flood_closer_fail(c, waited)
				}
				if error != nil {
					return flood_closer_fail(c, error)
				}
			}
			c.step = .Read
		case .Read:
			for c.read < FLOOD_READ {
				n, error := async.stream_read(&c.stream, c.buffer[:], {})
				if error == .Pending {
					return flood_closer_wait(c, true)
				}
				if error != nil {
					return flood_closer_fail(c, error)
				}
				c.read += n
			}
			if c.peer_end == .Before && !flood_peer_end_arrived(c) {
				return flood_closer_fail(c, .Deadline_Exceeded)
			}
			c.started = time.tick_now()
			if c.close_after > 0 {
				c.deadline = async.deadline_after(c.r, c.close_after)
			}
			c.step = .Close
		case .Close:
			if c.mode == .Abort {
				async.stream_abort(&c.stream)
				c.step = .Quiesce
				continue
			}
			error := async.stream_close(&c.stream, c.deadline)
			if error == .Pending {
				flood_note_linger_until(c)
				if c.peer_end == .After && !c.posted {
					// The close began (TCP: the write side is shut and the
					// linger's read armed): the peer ends now.
					c.posted = true
					sync.post(c.closing)
				}
				return flood_closer_wait(c, false)
			}
			c.error = error
			c.closed_at = time.tick_now()
			c.linger_end = async.stream_linger_end(&c.stream)
			c.elapsed = time.tick_since(c.started)
			c.step = .Quiesce
		case .Quiesce:
			_ = async.stream_drive(&c.stream)
			if async.stream_quiescent(&c.stream) {
				if c.mode == .Abort {
					c.elapsed = time.tick_since(c.started)
				}
				async.stream_destroy(&c.stream)
				c.step = .Finished
				continue
			}
			if c.mode == .Abort {
				return flood_abort_wait(c)
			}
			result := flood_closer_wait(c, false)
			if result == .Waiting {
				c.quiesce_waits += 1
			}
			return result
		case .Finished:
			return .Done
		}
	}
}

flood_closer_cancel :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^Flood_Closer)data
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

// Runs one closer against one sender over loopback and returns both.
flood_run :: proc(
	t: ^testing.T,
	use_tls: bool,
	mode: Flood_Mode,
	close_after: time.Duration,
	peer_end := Peer_End.Endless,
) -> (
	closer: ^Flood_Closer,
	sender: ^Flood_Sender,
) {
	allocator := runtime.heap_allocator()
	r := new(async.Runtime, allocator)
	defer free(r, allocator)
	new_runtime(r)
	store: ^async.Certificate
	roots: ^tls.Cert_Pool
	if use_tls {
		made, error := async.certificate_from_pem(CHAIN, KEY, allocator)
		assert(error == nil)
		store = made
		roots = new(tls.Cert_Pool, allocator)
		if added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
	}
	client, accepted := loopback_pair()

	sender = new(Flood_Sender, allocator)
	sender^ = {
		socket = client,
		secure = use_tls,
		roots  = roots,
	}
	closer = new(Flood_Closer, allocator)
	closer^ = {
		r           = r,
		secure      = use_tls,
		accept      = {certificates = {store}},
		mode        = mode,
		close_after = close_after,
		peer_end    = peer_end,
		native      = accepted,
	}
	if peer_end != .Endless {
		// The peer sends exactly what the closer reads, then ends.
		sender.limit = FLOOD_READ
		sender.closed = &sender.closed_sema
		closer.peer_closed = &sender.closed_sema
		if peer_end == .After {
			sender.close_when = &sender.closing_sema
			closer.closing = &sender.closing_sema
		}
	}
	sender.worker = thread.create_and_start_with_poly_data(sender, flood_send)
	closer.task = {
		data      = closer,
		resume    = flood_closer_resume,
		on_cancel = flood_closer_cancel,
		on_done   = proc(data: rawptr) {sync.post(&(cast(^Flood_Closer)data).finished)},
	}
	assert(async.register(r, &closer.task) == nil)
	adopted: async.Runtime_Error
	closer.socket, adopted = async.adopt(r, &closer.task, accepted)
	assert(adopted == nil)
	assert(async.wake(r, &closer.task))

	testing.expect(t, sync.sema_wait_with_timeout(&closer.finished, FLOOD_ABORT_GUARD + 15 * time.Second), "the closing task finished")
	testing.expect(t, sync.sema_wait_with_timeout(&sender.done, 40 * time.Second), "the sender stopped")
	end_runtime(t, r)
	if use_tls {
		testing.expect(t, async.certificate_destroy(store) == nil)
		tls.cert_pool_destroy(roots)
		free(roots, allocator)
	}

	return
}

flood_free :: proc(closer: ^Flood_Closer, sender: ^Flood_Sender) {
	allocator := runtime.heap_allocator()
	thread.join(sender.worker)
	thread.destroy(sender.worker)
	delete(sender.failure, allocator)
	free(sender, allocator)
	free(closer, allocator)
}

// A close past the linger: the peer never stops, so the close reads for its
// whole second, then closes; the peer's next sends fail. The linger says it
// ended at its bound; a close that did not end there would go on until the
// peer stops (FLOOD_LIMIT), the hang guard.
flood_expect_close :: proc(t: ^testing.T, name: string, use_tls: bool) {
	closer, sender := flood_run(t, use_tls, .Close, 0)
	defer flood_free(closer, sender)
	log.infof("%s: stream_close took %v (%v, linger %v); the peer sent %d bytes, then %s", name, closer.elapsed, closer.error, closer.linger_end, sender.sent, sender.failure)
	testing.expectf(t, !closer.failed, "%s: failed before the close: %v", name, closer.error)
	testing.expectf(t, closer.error == nil, "%s: stream_close: %v", name, closer.error)
	testing.expectf(t, closer.linger_end == .Deadline, "%s: the close ended at its bound: %v", name, closer.linger_end)
	testing.expectf(t, closer.elapsed >= 800 * time.Millisecond, "%s: the close lingered: %v", name, closer.elapsed)
	testing.expectf(t, closer.elapsed < FLOOD_LIMIT, "%s: the close ended before the peer stopped: %v", name, closer.elapsed)
	testing.expectf(t, sender.failure != "", "%s: the peer's sends failed once the Stream closed", name)
}

@(test)
stream_close_bounds_its_linger_against_an_endless_sender :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	flood_expect_close(t, "TCP", false)
}

@(test)
stream_close_bounds_its_linger_against_an_endless_tls_sender :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	flood_expect_close(t, "TLS", true)
}

// A peer that ended the connection before stream_close began, or that ends it
// once the close began (TCP: the write side shut and the linger's read
// armed), ends the linger at once, not at its one-second bound, over TCP and
// TLS. Both lingers (stream_linger, connection.linger) read until the socket
// would block before they wait, and the reactor keeps a readiness edge that
// arrives while nothing waits (kqueue EV_CLEAR, epoll EPOLLET) for the next
// wait, so an end already there, or one that arrives between the read and the
// wait, is never missed.
//
// Told by why the linger ended (async.stream_linger_end), not by time: a
// missed end leaves the linger waiting for its bound, which then ends it as
// .Deadline. The peer's end is the TCP end over TCP; over TLS the peer closes
// with the closer's records unread, which its kernel may answer with a reset:
// a read that fails, or no linger at all (None: the transport did not
// linger once the peer was gone, seen once in twelve loaded runs of the
// peer ending first). Only .Deadline is a linger that waited for its bound. The close's own wait is a hang guard (flood_run).

@(test)
stream_close_ends_its_linger_at_once_when_the_peer_ends :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for use_tls in ([]bool{false, true}) {
		for peer_end in ([]Peer_End{.Before, .After}) {
			name := fmt.tprintf("%s, peer ends %v", "TLS" if use_tls else "TCP", peer_end)
			closer, sender := flood_run(t, use_tls, .Close, 0, peer_end)
			// After: from the peer's end, which the close waited for.
			took := closer.elapsed if peer_end == .Before else time.tick_diff(sender.ended, closer.closed_at)
			log.infof("%s: stream_close ended %v after the peer's end (%v, linger %v), the close took %v", name, took, closer.error, closer.linger_end, closer.elapsed)
			testing.expectf(t, !closer.failed, "%s: failed before the close: %v", name, closer.error)
			testing.expectf(t, sender.failure == "", "%s: the peer: %s", name, sender.failure)
			if use_tls {
				testing.expectf(t, closer.linger_end != .Deadline, "%s: the peer's end ended the linger: %v", name, closer.linger_end)
			} else {
				testing.expectf(t, closer.error == nil, "%s: stream_close: %v", name, closer.error)
				testing.expectf(t, closer.linger_end == .Peer_Closed, "%s: the peer's end ended the linger: %v", name, closer.linger_end)
			}
			flood_free(closer, sender)
		}
	}
}

// A deadline earlier than the linger's second ends it there: the linger's
// bound is the deadline, and the linger ended at its bound (over TLS, or the
// close was aborted at its deadline). Told by those records, not by time; the
// close's wait is a hang guard.
@(test)
stream_close_lingers_no_longer_than_its_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for use_tls in ([]bool{false, true}) {
		name := "TLS" if use_tls else "TCP"
		closer, sender := flood_run(t, use_tls, .Close, 200 * time.Millisecond)
		log.infof("%s: stream_close with a 200 ms deadline took %v (%v, linger %v); the peer sent %d bytes, then %s", name, closer.elapsed, closer.error, closer.linger_end, sender.sent, sender.failure)
		testing.expectf(t, !closer.failed, "%s: failed before the close: %v", name, closer.error)
		// Past its deadline a TLS close is aborted, and says so.
		aborted := use_tls && closer.error == .Deadline_Exceeded
		testing.expectf(t, closer.error == nil || aborted, "%s: stream_close: %v", name, closer.error)
		testing.expectf(t, closer.linger_until == closer.deadline, "%s: the linger's bound %v is the deadline %v", name, closer.linger_until, closer.deadline)
		testing.expectf(t, closer.linger_end == .Deadline || aborted, "%s: the close ended at its deadline: %v", name, closer.linger_end)
		testing.expectf(t, closer.elapsed >= 150 * time.Millisecond, "%s: the close lingered: %v", name, closer.elapsed)
		testing.expectf(t, closer.elapsed < FLOOD_LIMIT, "%s: the close ended before the peer stopped: %v", name, closer.elapsed)
		flood_free(closer, sender)
	}
}

// stream_abort does not linger: the Stream becomes quiescent without its task
// ever waiting, where a close would wait on its linger's reads. Told
// by what the closer does, not by time: a loaded host may deschedule either
// side for longer than any linger. An abort that lingers fails "the abort
// waited", at most FLOOD_ABORT_GUARD later. The peer's sends then fail
// (before its 30 s FLOOD_LIMIT, the hang guard).
@(test)
stream_abort_closes_at_once_against_an_endless_sender :: proc(t: ^testing.T) {
	// Two runs, each FLOOD_ABORT_GUARD at most when the abort waits.
	testing.set_fail_timeout(t, 90 * time.Second)
	for use_tls in ([]bool{false, true}) {
		name := "TLS" if use_tls else "TCP"
		closer, sender := flood_run(t, use_tls, .Abort, 0)
		log.infof("%s: stream_abort settled in %v after %d waits; the peer sent %d bytes, then %s, %v after the abort", name, closer.elapsed, closer.quiesce_waits, sender.sent, sender.failure, time.tick_diff(closer.started, sender.ended))
		testing.expectf(t, !closer.failed, "%s: failed before the abort: %v", name, closer.error)
		testing.expectf(t, closer.quiesce_waits == 0 && !closer.abort_waited, "%s: the abort waited: %d waits, quiescent %v after it (past the %v guard: %v)", name, closer.quiesce_waits, closer.elapsed, FLOOD_ABORT_GUARD, closer.abort_waited)
		testing.expectf(t, sender.failure != "", "%s: the peer's sends failed once the Stream closed", name)
		flood_free(closer, sender)
	}
}
