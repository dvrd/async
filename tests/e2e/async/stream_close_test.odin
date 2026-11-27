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
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import "shared:async/tls"

// What the closing side reads before it closes: the sender is running.
FLOOD_READ :: 64 * 1024
// How long a sender goes on at most, should nothing stop it.
FLOOD_LIMIT :: 30 * time.Second

Flood_Mode :: enum {
	Close,
	Abort,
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
	// What stream_close returned, or the first failure before it.
	error:       async.Error,
	failed:      bool,
	finished:    sync.Sema,
}

// The peer: a blocking client that sends until a send fails.
Flood_Sender :: struct {
	socket:  net.TCP_Socket,
	secure:  bool,
	roots:   ^tls.Root_Pool,
	sent:    int,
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
		defer net.close(s.socket)
		for time.tick_since(began) < FLOOD_LIMIT {
			n, error := net.send_tcp(s.socket, block[:])
			if error != nil {
				s.failure = fmt.aprintf("%v", error, allocator = allocator)
				break
			}
			s.sent += n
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
		n, error := tls.write(conn, block[:])
		if error != nil {
			s.failure = fmt.aprintf("%v", error, allocator = allocator)
			break
		}
		s.sent += n
	}
	s.ended = time.tick_now()
}

flood_closer_wait :: proc(c: ^Flood_Closer, read: bool) -> async.Resume_Result {
	error := async.stream_wait(&c.stream, read, false, {})
	#partial switch error.kind {
	case .None:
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

flood_closer_fail :: proc(c: ^Flood_Closer, error: async.Error) -> async.Resume_Result {
	c.error, c.failed = error, true
	async.stream_abort(&c.stream)
	c.step = .Quiesce

	return .Yield
}

flood_closer_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^Flood_Closer)data
	if c.step != .Begin && c.step != .Handshake && c.step != .Finished {
		if error := async.stream_drive(&c.stream); error.kind != .None && c.step != .Quiesce && c.step != .Close {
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
			if error.kind != .None {
				c.error, c.failed = error, true
				_ = async.close(c.socket)
				c.step = .Finished
				continue
			}
			c.step = .Handshake
		case .Handshake:
			if c.secure {
				error := async.accept_tls_finish(&c.stream)
				if error.kind == .Pending {
					waited := async.accept_tls_wait(&c.stream)
					#partial switch waited.kind {
					case .None:
						return .Yield
					case .Pending:
						return .Waiting
					}
					return flood_closer_fail(c, waited)
				}
				if error.kind != .None {
					return flood_closer_fail(c, error)
				}
			}
			c.step = .Read
		case .Read:
			for c.read < FLOOD_READ {
				n, error := async.stream_read(&c.stream, c.buffer[:], {})
				if error.kind == .Pending {
					return flood_closer_wait(c, true)
				}
				if error.kind != .None {
					return flood_closer_fail(c, error)
				}
				c.read += n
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
			if error.kind == .Pending {
				return flood_closer_wait(c, false)
			}
			c.error = error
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
			return flood_closer_wait(c, false)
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

	return .Waiting if async.stream_wait(&c.stream, false, false, {}).kind == .Pending else .Yield
}

// Runs one closer against one sender over loopback and returns both.
flood_run :: proc(t: ^testing.T, use_tls: bool, mode: Flood_Mode, close_after: time.Duration) -> (closer: ^Flood_Closer, sender: ^Flood_Sender) {
	allocator := runtime.heap_allocator()
	r := new(async.Runtime, allocator)
	defer free(r, allocator)
	new_runtime(r)
	store: ^async.Credential_Store
	roots: ^tls.Root_Pool
	if use_tls {
		made, error := async.credential_store_from_pem(CHAIN, KEY, allocator)
		assert(error.kind == .None)
		store = made
		roots = new(tls.Root_Pool, allocator)
		assert(tls.root_pool_parse(roots, ROOT, allocator) == nil)
	}
	client, accepted := loopback_pair()

	sender = new(Flood_Sender, allocator)
	sender^ = {
		socket = client,
		secure = use_tls,
		roots  = roots,
	}
	sender.worker = thread.create_and_start_with_poly_data(sender, flood_send)

	closer = new(Flood_Closer, allocator)
	closer^ = {
		r           = r,
		secure      = use_tls,
		accept      = {store = store},
		mode        = mode,
		close_after = close_after,
	}
	closer.task = {
		data      = closer,
		resume    = flood_closer_resume,
		on_cancel = flood_closer_cancel,
		on_done   = proc(data: rawptr) {sync.post(&(cast(^Flood_Closer)data).finished)},
	}
	assert(async.register(r, &closer.task).kind == .None)
	adopted: async.Error
	closer.socket, adopted = async.adopt(r, &closer.task, accepted)
	assert(adopted.kind == .None)
	assert(async.wake(r, &closer.task))

	testing.expect(t, sync.sema_wait_with_timeout(&closer.finished, 20 * time.Second), "the closing task finished")
	testing.expect(t, sync.sema_wait_with_timeout(&sender.done, 40 * time.Second), "the sender stopped")
	end_runtime(t, r)
	if use_tls {
		testing.expect(t, async.credential_store_destroy(store).kind == .None)
		tls.root_pool_destroy(roots)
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
// whole second, then closes; the peer's next sends fail.
flood_expect_close :: proc(t: ^testing.T, name: string, use_tls: bool) {
	closer, sender := flood_run(t, use_tls, .Close, 0)
	defer flood_free(closer, sender)
	log.infof("%s: stream_close took %v (%v); the peer sent %d bytes, then %s", name, closer.elapsed, closer.error.kind, sender.sent, sender.failure)
	testing.expectf(t, !closer.failed, "%s: failed before the close: %v", name, closer.error)
	testing.expectf(t, closer.error.kind == .None, "%s: stream_close: %v", name, closer.error)
	testing.expectf(t, closer.elapsed >= 800 * time.Millisecond, "%s: the close lingered: %v", name, closer.elapsed)
	testing.expectf(t, closer.elapsed < 3 * time.Second, "%s: the close ended at its bound: %v", name, closer.elapsed)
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

// A deadline earlier than the linger's second ends it there.
@(test)
stream_close_lingers_no_longer_than_its_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for use_tls in ([]bool{false, true}) {
		name := "TLS" if use_tls else "TCP"
		closer, sender := flood_run(t, use_tls, .Close, 200 * time.Millisecond)
		log.infof("%s: stream_close with a 200 ms deadline took %v (%v); the peer sent %d bytes, then %s", name, closer.elapsed, closer.error.kind, sender.sent, sender.failure)
		testing.expectf(t, !closer.failed, "%s: failed before the close: %v", name, closer.error)
		// Past its deadline a TLS close is aborted, and says so.
		testing.expectf(t, closer.error.kind == .None || (use_tls && closer.error.kind == .Timeout), "%s: stream_close: %v", name, closer.error)
		testing.expectf(t, closer.elapsed >= 150 * time.Millisecond, "%s: the close lingered: %v", name, closer.elapsed)
		testing.expectf(t, closer.elapsed < 750 * time.Millisecond, "%s: the close ended at its deadline: %v", name, closer.elapsed)
		flood_free(closer, sender)
	}
}

// stream_abort does not linger: the Stream is quiescent at once.
@(test)
stream_abort_closes_at_once_against_an_endless_sender :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for use_tls in ([]bool{false, true}) {
		name := "TLS" if use_tls else "TCP"
		closer, sender := flood_run(t, use_tls, .Abort, 0)
		log.infof("%s: stream_abort settled in %v; the peer sent %d bytes, then %s", name, closer.elapsed, sender.sent, sender.failure)
		testing.expectf(t, !closer.failed, "%s: failed before the abort: %v", name, closer.error)
		testing.expectf(t, closer.elapsed < 300 * time.Millisecond, "%s: the abort settled at once: %v", name, closer.elapsed)
		testing.expectf(t, sender.failure != "", "%s: the peer's sends failed once the Stream closed", name)
		testing.expectf(t, time.tick_diff(closer.started, sender.ended) < 2 * time.Second, "%s: the peer saw the close soon", name)
		flood_free(closer, sender)
	}
}
