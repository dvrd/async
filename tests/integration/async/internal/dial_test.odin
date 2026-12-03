package async

import rt "runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"

// The dial deadline of the stalled-client tests below, and how far past it
// the client's task is held before it looks at its handshake. The deadline
// leaves the dial and the ClientHello time on a loaded host: the test is
// about what the task finds once it passed, not about how soon it comes.
DIAL_STALL_DEADLINE :: 5 * time.Second
DIAL_STALL_PAST :: 300 * time.Millisecond

// A TLS server for the dial: it completes its handshake and keeps the
// Stream open until the client ends it.
Dial_Stall_Server :: struct {
	task:     rt.Task,
	socket:   Socket,
	stream:   Stream,
	config:   Accept_TLS_Config,
	step:     enum {
		Begin,
		Handshake,
		Hold,
		Quiesce,
		Finished,
	},
	buffer:   [256]u8,
	finished: sync.Sema,
}

dial_stall_server_resume :: proc(data: rawptr) -> Resume_Result {
	s := cast(^Dial_Stall_Server)data
	for {
		switch s.step {
		case .Begin:
			if accept_tls_begin(&s.stream, &s.task, s.socket, s.config) != nil {
				_ = close(s.socket)
				s.step = .Finished
				continue
			}
			s.step = .Handshake
		case .Handshake:
			error := accept_tls_finish(&s.stream)
			if error == .Pending {
				switch accept_tls_wait(&s.stream) {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				case:
				}
				error = accept_tls_finish(&s.stream)
				if error == .Pending {
					return .Yield
				}
			}
			s.step = .Hold if error == nil else .Quiesce
			if error != nil {
				stream_abort(&s.stream)
			}
		case .Hold:
			_, error := stream_read(&s.stream, s.buffer[:], {})
			if error == .Pending {
				if stream_wait(&s.stream, true, false, {}) == .Pending {
					return .Waiting
				}
				return .Yield
			}
			if error == nil {
				continue
			}
			stream_abort(&s.stream)
			s.step = .Quiesce
		case .Quiesce:
			_ = stream_drive(&s.stream)
			if stream_quiescent(&s.stream) {
				stream_destroy(&s.stream)
				s.step = .Finished
				continue
			}
			if stream_wait(&s.stream, false, false, deadline_after(s.task.runtime, 50 * time.Millisecond)) == .Pending {
				return .Waiting
			}
			return .Yield
		case .Finished:
			return .Done
		}
	}
}

// The dialing side. Its task is held past the dial deadline as soon as its
// ClientHello went out: the server's flight (flight) arrives in its socket
// meanwhile, a silent server sends nothing.
Dial_Stall_Client :: struct {
	task:     rt.Task,
	stream:   Stream,
	config:   Dial_Config,
	roots:    Cert_Pool,
	flight:   bool,
	begun:    time.Tick,
	stalled:  bool,
	// The server's flight was readable when the stalled task looked.
	queued:   bool,
	step:     enum {
		Begin,
		Handshake,
		Quiesce,
		Finished,
	},
	error:    Error,
	done:     bool,
	finished: sync.Sema,
}

dial_stall_client_resume :: proc(data: rawptr) -> Resume_Result {
	s := cast(^Dial_Stall_Client)data
	for {
		switch s.step {
		case .Begin:
			s.begun = time.tick_now()
			s.config.deadline = deadline_after(s.task.runtime, DIAL_STALL_DEADLINE)
			if error := dial_begin(&s.stream, &s.task, s.config); error != nil {
				s.error = error
				s.step = .Finished
				continue
			}
			s.step = .Handshake
		case .Handshake:
			if !s.stalled && s.stream._phase == .Handshaking && s.stream._bridge != nil {
				b := s.stream._bridge
				if b.executor.writes > 0 {
					s.stalled = true
					past := DIAL_STALL_DEADLINE + DIAL_STALL_PAST - time.tick_since(s.begun)
					if past > 0 {
						time.sleep(past)
					}
					// The server's flight is in the socket before the task
					// looks (its own task may be late too); nothing drives
					// this Stream meanwhile, so the probe sees it.
					for s.flight && time.tick_since(s.begun) < DIAL_STALL_DEADLINE + 20 * time.Second {
						if probe, _ := connection_probe_stream(&b.transport); probe == .Data {
							s.queued = true
							break
						}
						time.sleep(10 * time.Millisecond)
					}
				}
			}
			error := dial_finish(&s.stream)
			if error == .Pending {
				switch dial_wait(&s.stream) {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				case:
				}
				error = dial_finish(&s.stream)
				if error == .Pending {
					return .Yield
				}
			}
			s.error, s.done = error, error == nil
			stream_abort(&s.stream)
			s.step = .Quiesce
		case .Quiesce:
			_ = stream_drive(&s.stream)
			if stream_quiescent(&s.stream) {
				stream_destroy(&s.stream)
				s.step = .Finished
				continue
			}
			if stream_wait(&s.stream, false, false, deadline_after(s.task.runtime, 50 * time.Millisecond)) == .Pending {
				return .Waiting
			}
			return .Yield
		case .Finished:
			return .Done
		}
	}
}

dial_stall_cancel :: proc(_: rawptr) -> Resume_Result {
	return .Done
}

dial_stall_run :: proc(t: ^testing.T, flight: bool) -> (client: ^Dial_Stall_Client) {
	store, loaded := certificate_from_pem(
		#load("../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../tests/testdata/credentials/rsa2048.pem"),
		context.allocator,
	)
	testing.expectf(t, loaded == nil, "credentials: %v", loaded)
	defer certificate_destroy(store)

	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(&r) == nil)
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	defer net.close(listener)
	endpoint, bound := net.bound_endpoint(listener)
	assert(bound == .None)

	client = new(Dial_Stall_Client)
	client.flight = flight
	if added, roots_error := cert_pool_parse(&client.roots, #load("../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	client.config = {
		host = "127.0.0.1",
		port = endpoint.port,
		tls  = Dial_TLS{server_name = "synthetic.invalid", root_cas = &client.roots},
	}
	client.task = {
		data      = client,
		resume    = dial_stall_client_resume,
		on_cancel = dial_stall_cancel,
		on_done   = proc(data: rawptr) {sync.post(&(cast(^Dial_Stall_Client)data).finished)},
	}
	assert(spawn(&r, &client.task) == nil)

	accepted, _, accept_error := net.accept_tcp(listener)
	assert(accept_error == .None)
	server: ^Dial_Stall_Server
	if flight {
		server = new(Dial_Stall_Server)
		server.config = {certificates = {store}}
		server.task = {
			data      = server,
			resume    = dial_stall_server_resume,
			on_cancel = dial_stall_cancel,
			on_done   = proc(data: rawptr) {sync.post(&(cast(^Dial_Stall_Server)data).finished)},
		}
		assert(rt.register(&r, &server.task) == nil)
		adopted: rt.Error
		server.socket, adopted = rt.adopt(&r, &server.task, accepted)
		assert(adopted == nil)
		assert(rt.wake(&r, &server.task))
	}

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 20 * time.Second), "the client finished")
	if server != nil {
		testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 20 * time.Second), "the server finished")
		free(server)
	} else {
		// The silent server: it read the ClientHello and said nothing.
		net.close(accepted)
	}
	cert_pool_destroy(&client.roots)
	shutdown(&r)
	_ = join(&r)
	_ = destroy(&r)
	return
}

// The client never charges the server for its own scheduling: its task is
// held past the dial deadline while the server's flight already sits in its
// socket, and the handshake completes from that input when the task looks.
@(test)
dial_tls_handshake_takes_queued_input_before_its_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	client := dial_stall_run(t, true)
	defer free(client)
	testing.expect(t, client.stalled && client.queued, "the client's task was held past its deadline with the server's flight in its socket")
	testing.expectf(t, client.done && client.error == nil, "the handshake completed from the queued flight: %v", client.error)
}

// A server that says nothing still fails the dial at its deadline.
@(test)
dial_tls_handshake_times_out_against_a_silent_server :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	client := dial_stall_run(t, false)
	defer free(client)
	testing.expect(t, client.stalled, "the client's task was held past its deadline")
	testing.expectf(t, client.error == .Deadline_Exceeded, "the dial timed out: %v", client.error)
}
