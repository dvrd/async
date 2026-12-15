#+build linux, darwin
package http3

import "shared:async/tls"
import "core:net"
import "core:sys/posix"
import "core:testing"
import "shared:async/quic"
import "core:time"

Round_Probe :: struct {
	socket:           net.UDP_Socket,
	// The listener's datagrams read from the socket and not yet handled.
	held:             ^quic.Receive_Batch,
	calls, remaining: int,
}

round_test_unhandled :: proc(probe: ^Round_Probe) -> int {
	return batch_test_unhandled(probe.socket, probe.held)
}

round_test_nonselected :: proc(t: ^testing.T, queued: int, admission: bool, fault: net.UDP_Recv_Error = nil, fault_after := 0) {
	identity := retry_test_store(t)
	defer tls.certificate_destroy(identity)
	listener := new(Server)
	defer free(listener)
	listener.config = {
		endpoint    = {net.IP4_Loopback, 0},
		get_certificate = h3_test_get_certificate,
		get_certificate_user = identity,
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
		held   = listener.received,
	}

	peer := new(Live)
	peer.conn.user = peer
	listener_place(listener, peer)
	assert(qpack_transport_init(&peer.qpack, &peer.enc, &peer.dec, {}) == nil)
	// Inject Core's existing draining state with a retained UDP output, without
	// replacing protocol encryption tests. The socket still belongs to Server.
	peer.socket = listener.socket
	peer.peer = endpoint
	peer.have_peer = true
	peer.installed = true
	peer.adopted = true
	peer.transport.initialized = true
	peer.transport.phase = .Draining
	peer.transport.draining_until = transport_now_us() + 10000 * quic.MICROS
	peer.shutdown.close_started = true
	peer.pending_output.n = 1
	peer.pending_output.bytes[0] = 0x47
	peer.pending_output.peer = endpoint
	_ = live_in_stream(peer, 0)
	live_slot(peer, 0).dispatched = true
	live_slot(peer, 0).request.deadline = time.time_add(time.now(), 5 * time.Second)
	live_slot(peer, 0).deadline_us = transport_now_us() + duration_us(5 * time.Second)
	peer.on_request_user = &probe
	peer.on_request = proc(data: rawptr, _: ^Server_Request, _: ^Server_Response) -> Response_Status {
		probe := cast(^Round_Probe)data
		probe.calls += 1
		probe.remaining = round_test_unhandled(probe)
		return .Pending
	}

	if admission {
		for original in ([]string{"original", "another!"}) {
			id := transmute([]u8)original
			packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, 8}, id)
			sent, error := net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
			assert(error == nil && sent == len(packet))
		}
		batch_test_ready(listener.socket)
	} else if queued > 0 {
		batch_test_queue_settled(sender, listener.socket, port, []u8{0}, queued)
	}

	if fault != nil {
		receive_fault, receive_fault_after = fault, fault_after
	}
	defer receive_fault = nil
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
h3_server_nonselected_output_is_serviced_before_ingress_drains :: proc(t: ^testing.T) {
	round_test_nonselected(t, 40, false)
}

// A receive that a transient failure interrupts (a signal, the kernel short
// of buffers for the datagram's control data under memory pressure) says
// nothing about whether the socket is empty: the turn tries it again and
// still takes its 32 datagrams before it serves the connections. Before, the
// failure ended the turn as an empty socket would, one datagram short.
@(test)
h3_listener_turn_outlasts_a_transient_receive_failure :: proc(t: ^testing.T) {
	for fault in ([]net.UDP_Recv_Error{.Insufficient_Resources, .Interrupted}) {
		round_test_nonselected(t, 40, false, fault, 31)
	}
}

@(test)
h3_server_nonselected_output_is_serviced_without_input :: proc(t: ^testing.T) {
	round_test_nonselected(t, 0, false)
}

@(test)
h3_server_nonselected_output_is_serviced_on_admission_yield :: proc(t: ^testing.T) {
	round_test_nonselected(t, 0, true)
}

@(test)
h3_server_nonselected_adopted_drain_expires_during_queued_ingress :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer tls.certificate_destroy(identity)
	listener := new(Server)
	defer free(listener)
	listener.config = {
		endpoint    = {net.IP4_Loopback, 0},
		get_certificate = h3_test_get_certificate,
		get_certificate_user = identity,
	}

	port, ready := listener_listen(listener)
	assert(ready)
	defer listener_close(listener)
	assert(net.set_option(listener.socket, .Receive_Buffer_Size, 65536) == nil)
	sender := batch_test_socket()
	defer net.close(sender)
	probe := Round_Probe {
		socket = listener.socket,
		held   = listener.received,
	}

	peer := new(Live)
	peer.conn.user = peer
	listener_place(listener, peer)
	peer.have_peer = true
	peer.installed = true
	peer.adopted = true
	peer.transport.initialized = true
	peer.transport.phase = .Draining
	peer.transport.draining_until = transport_now_us() - 1
	_ = live_in_stream(peer, 0)
	live_slot(peer, 0).dispatched = true
	peer.on_request_user = &probe
	peer.on_request_release = proc(data: rawptr, _: ^Server_Request) {
		probe := cast(^Round_Probe)data
		probe.calls += 1
		probe.remaining = round_test_unhandled(probe)
	}

	batch_test_queue_settled(sender, listener.socket, port, []u8{0}, 40)
	assert(listener_step(listener))
	testing.expect_value(t, probe.calls, 1)
	testing.expect_value(t, probe.remaining, 39)
	testing.expect(t, listener.peers[len(listener.peers) - 1] == nil)
}

// Connects socket to sender's address, so the system drops datagrams from
// anywhere else. Only for a socket that sends nothing: a connected socket
// refuses a datagram addressed elsewhere.
batch_test_only_from :: proc(socket, sender: net.UDP_Socket) {
	from, error := net.bound_endpoint(sender)
	assert(error == .None)
	address := posix.sockaddr_in {
		sin_family = .INET,
		sin_port   = posix.in_port_t(u16be(from.port)),
		sin_addr   = {s_addr = posix.in_addr_t(u32be(0x7f000001))},
	}
	when ODIN_OS == .Darwin {
		address.sin_len = size_of(address)
	}
	assert(posix.connect(posix.FD(socket), cast(^posix.sockaddr)&address, size_of(address)) == .OK)
}

Round_Batch_Probe :: struct {
	socket:                   net.UDP_Socket,
	calls, first_remaining:   int,
}

// An established connection that takes datagrams is sent to once the turn has
// taken them all in, so one ACK covers them: a send per datagram acknowledged
// each alone. The handler runs in that send and sees the socket empty.
@(test)
h3_server_serves_an_established_peer_after_its_datagrams :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer tls.certificate_destroy(identity)
	listener := new(Server)
	defer free(listener)
	listener.config = {
		endpoint    = {net.IP4_Loopback, 0},
		get_certificate = h3_test_get_certificate,
		get_certificate_user = identity,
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
	peer.conn.user = peer
	listener_place(listener, peer)
	assert(qpack_transport_init(&peer.qpack, &peer.enc, &peer.dec, {}) == nil)
	for &b, i in peer.scid {
		b = u8(0xa0 + i)
	}
	peer.socket = listener.socket
	peer.have_peer = true
	peer.installed = true
	peer.adopted = true
	peer.transport.initialized = true
	peer.transport.phase = .Draining
	peer.transport.draining_until = transport_now_us() + 10000 * quic.MICROS
	peer.shutdown.close_started = true
	_ = live_in_stream(peer, 0)
	live_slot(peer, 0).dispatched = true
	live_slot(peer, 0).request.deadline = time.time_add(time.now(), 5 * time.Second)
	live_slot(peer, 0).deadline_us = transport_now_us() + duration_us(5 * time.Second)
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
	// Only the sender reaches the listener's socket. The package's other tests
	// run beside this one, and a datagram one of them sends to a port it used
	// before lands here when this listener took that port: counted as queued,
	// it would end the wait below before the last datagram arrived, and the
	// handler would count it as left over.
	batch_test_only_from(listener.socket, sender)
	// A turn ends when it finds the socket empty: every datagram is queued
	// before the step, as a loaded machine may deliver them late.
	batch_test_queue_settled(sender, listener.socket, port, datagram[:], 10)

	assert(listener_step(listener))
	testing.expect_value(t, probe.calls, 1)
	testing.expect_value(t, probe.first_remaining, 0)
	testing.expect(t, !peer.dead)
}
