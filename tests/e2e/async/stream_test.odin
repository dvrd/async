package async_e2e

// A task that drives one Stream of the transport facade: it begins it (accept
// or dial), finishes the handshake, then echoes (a server) or sends a payload
// and reads it back (a client), closes, and retires once the Stream is
// quiescent.

import "base:runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"
import "shared:async/tls"

CHAIN :: #load("../connection/testdata/peer/credentials/pss-ec-chain.pem")
KEY :: #load("../connection/testdata/peer/credentials/p256.pem")
ROOT :: #load("../connection/testdata/peer/credentials/pss-root.pem")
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
	tls_error:                async.TLS_Error,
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
	assert(async.register(r, &p.task).kind == .None)
	adopted: async.Error
	p.socket, adopted = async.adopt(r, &p.task, accepted)
	assert(adopted.kind == .None)
	assert(async.wake(r, &p.task))
}

peer_dial :: proc(p: ^Peer, r: ^async.Runtime) {
	peer_start(p, r)
	p.role = .Dial
	assert(async.spawn(r, &p.task).kind == .None)
}

peer_record :: proc(p: ^Peer, error: async.Error) {
	if p.error.kind == .None {
		p.error = error
		p.failed_at = p.step
		if p.step != .Begin && p.step != .Finished {
			p.tls_error = async.stream_failure(&p.stream).tls
		}
	}
}

// Fails t with everything known about p's error when it has one.
peer_expect_no_error :: proc(t: ^testing.T, name: string, p: ^Peer) {
	testing.expectf(
		t,
		p.error.kind == .None,
		"%s: %v at step %v (network_cause %v, system_code %d, tls %v); sent %d received %d echoed %d",
		name,
		p.error.kind,
		p.failed_at,
		p.error.network_cause,
		p.error.system_code,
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
	#partial switch error.kind {
	case .None:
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
		if error := async.stream_drive(&p.stream); error.kind != .None && p.step != .Quiesce {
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
			if error.kind != .None {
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
			if error.kind == .Pending {
				if !p.waited {
					p.waited = true
					sync.post(&p.waiting)
				}
				waited := async.accept_tls_wait(&p.stream) if p.role == .Accept_TLS else async.dial_wait(&p.stream)
				#partial switch waited.kind {
				case .None:
					return .Yield
				case .Pending:
					return .Waiting
				}
				p.finish_error = waited
				return peer_fail(p, waited)
			}
			if error.kind != .None {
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
			if error.kind == .Pending {
				return peer_wait(p, false, false)
			}
			if error.kind != .None {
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
				n, error := async.stream_write(&p.stream, p.payload[p.sent:], {})
				if error.kind == .Pending {
					return peer_wait(p, false, true), p.step != .Run
				}
				if error.kind != .None {
					return peer_fail(p, error), true
				}
				p.sent += n
				continue
			}
			if p.received < len(p.payload) {
				n, error := async.stream_read(&p.stream, p.back[p.received:len(p.payload)], {})
				if error.kind == .Pending {
					return peer_wait(p, true, false), p.step != .Run
				}
				if error.kind != .None {
					return peer_fail(p, error), true
				}
				p.received += n
				continue
			}
			return .Yield, true
		}

		if p.out < p.have {
			n, error := async.stream_write(&p.stream, p.buffer[p.out:p.have], {})
			if error.kind == .Pending {
				return peer_wait(p, false, true), p.step != .Run
			}
			if error.kind != .None {
				return peer_fail(p, error), true
			}
			p.out += n
			p.echoed += n
			continue
		}
		n, error := async.stream_read(&p.stream, p.buffer[:], {})
		if error.kind == .Pending {
			return peer_wait(p, true, false), p.step != .Run
		}
		if error.kind == .Peer_Closed {
			return .Yield, true
		}
		if error.kind != .None {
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

	return .Waiting if async.stream_wait(&p.stream, false, false, {}).kind == .Pending else .Yield
}

new_runtime :: proc(r: ^async.Runtime) {
	assert(async.init(r, {workers = 2, task_capacity = 8, io_capacity = 16}).kind == .None)
	assert(async.start(r).kind == .None)
}

end_runtime :: proc(t: ^testing.T, r: ^async.Runtime) {
	testing.expect_value(t, async.wait_idle(r).kind, async.Error_Kind.None)
	async.shutdown(r)
	testing.expect_value(t, async.join(r).kind, async.Error_Kind.None)
	testing.expect_value(t, async.destroy(r).kind, async.Error_Kind.None)
}

// A loopback listener and its port.
loopback_listener :: proc() -> (net.TCP_Socket, int) {
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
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
	client, dial_error = net.dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(dial_error == nil)
	accept_error: net.Accept_Error
	accepted, _, accept_error = net.accept_tcp(listener)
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
) -> (
	protocol_size: int,
	echoed: int,
) {
	allocator := runtime.heap_allocator()
	roots := new(tls.Root_Pool, allocator)
	defer free(roots, allocator)
	assert(tls.root_pool_parse(roots, ROOT, allocator) == nil)
	defer tls.root_pool_destroy(roots)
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
		alpn_protocols = ALPN_OFFER,
	}
	assert(tls.client(conn, net.tcp_connection(transport), config, allocator) == nil)
	defer tls.conn_close(conn)

	error := tls.handshake_until(conn, time.time_add(time.now(), 5 * time.Second))
	testing.expectf(t, error == nil, "client handshake: %v", error)
	if error != nil {
		return
	}
	protocol_size = copy(protocol, tls.connection_state(conn).negotiated_protocol)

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
