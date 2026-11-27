#+build linux, darwin
package http3

import store "shared:async/tls/credentials/store"
import "core:net"
import "core:testing"
import "core:time"

Round_Probe :: struct {
	socket:           net.UDP_Socket,
	calls, remaining: int,
}

@(private)
round_test_nonselected :: proc(t: ^testing.T, queued: int, admission: bool) {
	identity := retry_test_store(t)
	defer store.destroy(&identity)
	listener := new(Listener)
	defer free(listener)
	listener.config = {
		endpoint    = {net.IP4_Loopback, 0},
		credentials = identity,
	}

	port, ready := listener_listen(listener)
	assert(ready)
	defer listener_close(listener)
	assert(net.set_option(listener.socket, .Receive_Buffer_Size, 65536) == nil)
	sender := batch_test_socket()
	defer net.close(sender)
	receiver := batch_test_socket()
	defer net.close(receiver)
	endpoint, endpoint_error := net.bound_endpoint(receiver)
	assert(endpoint_error == .None)
	probe := Round_Probe {
		socket = listener.socket,
	}

	peer := new(Live)
	listener.peers[len(listener.peers) - 1] = peer
	assert(qpack_transport_init(&peer.qpack, &peer.enc, &peer.dec, {}).kind == .None)
	// Inject Core's existing draining state with a retained UDP output, without
	// replacing protocol encryption tests. The socket still belongs to Listener.
	peer.socket = listener.socket
	peer.peer = endpoint
	peer.have_peer = true
	peer.installed = true
	peer.adopted = true
	peer.transport.initialized = true
	peer.transport.phase = .Draining
	peer.transport.draining_until = transport_now() + 10000
	peer.shutdown.close_started = true
	peer.pending_output.n = 1
	peer.pending_output.bytes[0] = 0x47
	peer.pending_output.peer = endpoint
	peer.in_streams[0].used = true
	peer.in_streams[0].dispatched = true
	peer.in_streams[0].request.deadline = time.time_add(time.now(), 5 * time.Second)
	peer.on_request_user = &probe
	peer.on_request = proc(data: rawptr, _: ^Server_Request, _: ^Server_Response) -> Response_Status {
		probe := cast(^Round_Probe)data
		probe.calls += 1
		probe.remaining = batch_test_remaining(probe.socket)
		return .Pending
	}

	if admission {
		for original in ([]string{"original", "another!"}) {
			id := transmute([]u8)original
			packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, 8}, id)
			sent, error := net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
			assert(error == nil && sent == len(packet))
		}
	} else {
		batch_test_queue(sender, port, queued)
	}

	if queued > 0 || admission {
		batch_test_ready(listener.socket)
	}

	assert(listener_step(listener))
	testing.expect_value(t, probe.calls, 1)
	expected := max(0, queued - 32)

	if admission {
		expected = 1
	}

	testing.expect_value(t, probe.remaining, expected)
	testing.expect_value(t, batch_test_remaining(receiver), 1)
	testing.expect(t, !peer.dead && peer.pending_output.n == 0)
}

@(test)
h3_listener_nonselected_output_is_serviced_before_ingress_drains :: proc(t: ^testing.T) {
	round_test_nonselected(t, 40, false)
}

@(test)
h3_listener_nonselected_output_is_serviced_without_input :: proc(t: ^testing.T) {
	round_test_nonselected(t, 0, false)
}

@(test)
h3_listener_nonselected_output_is_serviced_on_admission_yield :: proc(t: ^testing.T) {
	round_test_nonselected(t, 0, true)
}

@(test)
h3_listener_nonselected_adopted_drain_expires_during_queued_ingress :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer store.destroy(&identity)
	listener := new(Listener)
	defer free(listener)
	listener.config = {
		endpoint    = {net.IP4_Loopback, 0},
		credentials = identity,
	}

	port, ready := listener_listen(listener)
	assert(ready)
	defer listener_close(listener)
	assert(net.set_option(listener.socket, .Receive_Buffer_Size, 65536) == nil)
	sender := batch_test_socket()
	defer net.close(sender)
	probe := Round_Probe {
		socket = listener.socket,
	}

	peer := new(Live)
	listener.peers[len(listener.peers) - 1] = peer
	peer.have_peer = true
	peer.installed = true
	peer.adopted = true
	peer.transport.initialized = true
	peer.transport.phase = .Draining
	peer.transport.draining_until = transport_now() - 1
	peer.in_streams[0].used = true
	peer.in_streams[0].dispatched = true
	peer.on_request_user = &probe
	peer.on_request_release = proc(data: rawptr, _: ^Server_Request) {
		probe := cast(^Round_Probe)data
		probe.calls += 1
		probe.remaining = batch_test_remaining(probe.socket)
	}

	batch_test_queue(sender, port, 40)
	batch_test_ready(listener.socket)
	assert(listener_step(listener))
	testing.expect_value(t, probe.calls, 1)
	testing.expect_value(t, probe.remaining, 39)
	testing.expect(t, listener.peers[len(listener.peers) - 1] == nil)
}

Round_Batch_Probe :: struct {
	socket:                   net.UDP_Socket,
	calls, first_remaining:   int,
}

// An established connection that takes datagrams is sent to once the turn has
// taken them all in, so one ACK covers them: a send per datagram acknowledged
// each alone. The handler runs in that send and sees the socket empty.
@(test)
h3_listener_serves_an_established_peer_after_its_datagrams :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer store.destroy(&identity)
	listener := new(Listener)
	defer free(listener)
	listener.config = {
		endpoint    = {net.IP4_Loopback, 0},
		credentials = identity,
	}

	port, ready := listener_listen(listener)
	assert(ready)
	defer listener_close(listener)
	assert(net.set_option(listener.socket, .Receive_Buffer_Size, 65536) == nil)
	sender := batch_test_socket()
	defer net.close(sender)
	probe := Round_Batch_Probe {
		socket          = listener.socket,
		first_remaining = -1,
	}

	peer := new(Live)
	listener.peers[len(listener.peers) - 1] = peer
	assert(qpack_transport_init(&peer.qpack, &peer.enc, &peer.dec, {}).kind == .None)
	for &b, i in peer.scid {
		b = u8(0xa0 + i)
	}
	peer.socket = listener.socket
	peer.have_peer = true
	peer.installed = true
	peer.adopted = true
	peer.transport.initialized = true
	peer.transport.phase = .Draining
	peer.transport.draining_until = transport_now() + 10000
	peer.shutdown.close_started = true
	peer.in_streams[0].used = true
	peer.in_streams[0].dispatched = true
	peer.in_streams[0].request.deadline = time.time_add(time.now(), 5 * time.Second)
	peer.on_request_user = &probe
	peer.on_request = proc(data: rawptr, _: ^Server_Request, _: ^Server_Response) -> Response_Status {
		probe := cast(^Round_Batch_Probe)data
		if probe.calls == 0 {
			probe.first_remaining = batch_test_remaining(probe.socket)
		}
		probe.calls += 1
		return .Pending
	}

	// Short-header datagrams for the peer's connection ID.
	datagram: [1 + LIVE_SCID_LEN + 40]u8
	datagram[0] = 0x40
	copy(datagram[1:], peer.scid[:])
	for _ in 0 ..< 10 {
		sent, error := net.send_udp(sender, datagram[:], {net.IP4_Loopback, port})
		assert(error == nil && sent == len(datagram))
	}
	batch_test_ready(listener.socket)
	// A turn ends when it finds the socket empty: let every datagram arrive
	// before the step, as a loaded machine may deliver them late.
	time.sleep(100 * time.Millisecond)

	assert(listener_step(listener))
	testing.expect_value(t, probe.calls, 1)
	testing.expect_value(t, probe.first_remaining, 0)
	testing.expect(t, !peer.dead)
}
