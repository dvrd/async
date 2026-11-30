package async_e2e

// stream_idle (plan 032) on TCP and TLS Streams, driven through the Peer task
// of stream_test.odin: with a Probe set, peer_run checks the Stream when it
// is fresh, when input waits unread, and after the input was consumed, and
// peer_resume checks it again after stream_abort.

import "base:runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"

Probe :: struct {
	on:         bool,
	// The peer cannot tell a fresh Stream from one the other end already wrote
	// to: do not record fresh.
	skip_fresh: bool,
	// Close with stream_close instead of checking after stream_abort: the other
	// end then reads a clean close.
	graceful:   bool,
	stage:     int,
	fresh:      bool,
	unread:     bool,
	consumed:   bool,
	aborted:    bool,
	checked:    bool,
	// Posted once the fresh check ran.
	ready:      sync.Sema,
}

// One step of the probed exchange, in place of peer_run until it hands over.
// done reports that the probe is finished and peer_run takes over.
probe_run :: proc(p: ^Peer) -> (async.Resume_Result, bool) {
	probe := &p.probe
	for {
		switch probe.stage {
		case 0:
			if !probe.skip_fresh {
				probe.fresh = async.stream_idle(&p.stream)
			}
			sync.post(&probe.ready)
			probe.stage = 1

		case 1:
			// A client writes its payload; a server has nothing to send yet.
			if !p.client || p.sent == len(p.payload) {
				probe.stage = 2
				continue
			}
			n, error := async.stream_write(&p.stream, p.payload[p.sent:], {})
			if error == .Pending {
				return peer_wait(p, false, true), false
			}
			if error != nil {
				return peer_fail(p, error), false
			}
			p.sent += n

		case 2:
			// Armed until input is there, then not idle.
			error := async.stream_wait(&p.stream, true, false, {})
			if error == .Pending {
				return .Waiting, false
			}
			if error != nil {
				return peer_fail(p, error), false
			}
			probe.unread = !async.stream_idle(&p.stream)
			probe.stage = 3

		case 3:
			// Consume exactly ECHO_BYTES, then the Stream is idle again.
			count := &p.received if p.client else &p.have
			into := p.back[:] if p.client else p.buffer[:]
			if count^ < ECHO_BYTES {
				n, error := async.stream_read(&p.stream, into[count^:ECHO_BYTES], {})
				if error == .Pending {
					return peer_wait(p, true, false), false
				}
				if error != nil {
					return peer_fail(p, error), false
				}
				count^ += n
				continue
			}
			probe.consumed = async.stream_idle(&p.stream)
			p.out = 0
			probe.stage = 4

		case:
			return .Yield, true
		}
	}
}

// Writes the payload to a blocking TCP client of the probed server, reads the
// echo back and closes.
tcp_client_exchange :: proc(t: ^testing.T, client: net.TCP_Socket, server: ^Peer) -> int {
	defer net.close(client)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&server.probe.ready, 10 * time.Second))

	payload: [ECHO_BYTES]u8
	test_payload(payload[:])
	sent := 0
	for sent < len(payload) {
		n, error := net.send_tcp(client, payload[sent:])
		testing.expect_value(t, error, nil)
		if error != nil {
			return 0
		}
		sent += n
	}
	echoed: [ECHO_BYTES]u8
	got := 0
	for got < len(echoed) {
		n, error := net.recv_tcp(client, echoed[got:])
		testing.expect_value(t, error, nil)
		if error != nil || n == 0 {
			return got
		}
		got += n
	}
	testing.expect(t, echoed == payload)

	return got
}

@(test)
stream_idle_on_a_tcp_stream :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()

	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TCP
	server.probe.on = true
	peer_accept(server, &r, accepted)

	testing.expect_value(t, tcp_client_exchange(t, client, server), ECHO_BYTES)
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	peer_expect_no_error(t, "server", server)
	testing.expect(t, server.probe.fresh, "a fresh accepted TCP Stream is idle")
	testing.expect(t, server.probe.unread, "a TCP Stream with unread input is not idle")
	testing.expect(t, server.probe.consumed, "a TCP Stream is idle once its input was read")
	testing.expect(t, server.probe.checked && !server.probe.aborted, "an aborted Stream is not idle")
	testing.expect_value(t, server.echoed, ECHO_BYTES)

	end_runtime(t, &r)
}

// A TLS client and server Stream in one runtime. The client's engine reports
// idle after the handshake; the server end cannot tell a fresh Stream from one
// the client already wrote to, so it checks the other states.
@(test)
stream_idle_on_tls_streams :: proc(t: ^testing.T) {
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
	client.client, client.payload = true, payload[:]
	client.probe.on, client.probe.graceful = true, true
	client.dial = {
		host = "127.0.0.1",
		port = port,
		tls = async.Dial_TLS{server_name = SERVER_NAME, root_cas = roots, next_protos = ALPN_OFFER},
	}
	peer_dial(client, &r)

	accepted, _, accept_error := net.accept_tcp(listener)
	assert(accept_error == .None)
	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TLS
	server.accept = {
		certificates = {store},
		next_protos  = ALPN_OFFER,
	}
	server.probe.on, server.probe.skip_fresh = true, true
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 10 * time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	peer_expect_no_error(t, "client", client)
	peer_expect_no_error(t, "server", server)
	testing.expect(t, client.probe.fresh, "a TLS client Stream after the handshake with nothing pending is idle")
	testing.expect(t, client.probe.unread, "a TLS client Stream with unread input is not idle")
	testing.expect(t, client.probe.consumed, "a TLS client Stream is idle once its input was read")
	testing.expect(t, !client.probe.checked, "a graceful client closes with stream_close")
	testing.expect(t, server.probe.unread, "a TLS server Stream with unread input is not idle")
	testing.expect(t, server.probe.consumed, "a TLS server Stream is idle once its input was read")
	testing.expect(t, server.probe.checked && !server.probe.aborted, "an aborted TLS server Stream is not idle")
	testing.expect_value(t, client.received, ECHO_BYTES)
	testing.expect_value(t, server.echoed, ECHO_BYTES)

	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil)
}
