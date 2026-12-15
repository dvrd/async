#+build linux, darwin
package http3

import "shared:async/tls"
import "core:net"
import "core:mem"
import "shared:async/quic"
import "core:testing"
import "core:sys/posix"
import "core:time"

batch_test_socket :: proc() -> net.UDP_Socket {
	socket, error := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(error == nil)
	assert(net.set_option(socket, .Receive_Buffer_Size, 65536) == nil)
	assert(net.set_blocking(socket, false) == nil)

	return socket
}

batch_test_queue :: proc(socket: net.UDP_Socket, port: int, count: int) {
	for _ in 0 ..< count {
		sent, error := net.send_udp(socket, []u8{0}, {net.IP4_Loopback, port})
		assert(error == nil && sent == 1)
	}
}

batch_test_ready :: proc(socket: net.UDP_Socket) {
	descriptor := posix.pollfd {
		fd     = posix.FD(socket),
		events = {.IN},
	}

	assert(posix.poll(&descriptor, 1, 1000) == 1 && .IN in descriptor.revents)
}

// Sends count copies of datagram from sender to socket and returns once every
// one is queued on socket. Readability promises one datagram, and loopback
// may deliver the rest late on a loaded machine; a receive turn that finds the
// socket empty ends, so a datagram still in flight splits the turn. Each copy
// is sent once the one before it is queued: what a datagram adds to the
// buffer's count (batch_test_queued_units) is not a fixed unit. On macOS the
// first on an empty socket adds 33 bytes and each after it 49 (its address
// and control data are counted too), so a wait for count times the first's
// share returned with 27 of 40 queued.
batch_test_queue_settled :: proc(sender, socket: net.UDP_Socket, port: int, datagram: []u8, count: int) {
	until := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT)

	for _ in 0 ..< count {
		before := batch_test_queued_units(socket)
		sent, error := net.send_udp(sender, datagram, {net.IP4_Loopback, port})
		assert(error == nil && sent == len(datagram))

		for batch_test_queued_units(socket) == before {
			assert(time.tick_diff(time.tick_now(), until) > 0, "a queued datagram did not arrive")
			time.sleep(50 * time.Microsecond)
		}
	}
}

// The datagrams a listener has yet to handle: those on its socket and those
// it read ahead (quic.Receive_Batch).
batch_test_unhandled :: proc(socket: net.UDP_Socket, held: ^quic.Receive_Batch) -> int {
	return batch_test_remaining(socket) + held.count - held.next
}

batch_test_remaining :: proc(socket: net.UDP_Socket) -> int {
	assert(net.set_option(socket, .Receive_Timeout, 10 * time.Millisecond) == nil)
	assert(net.set_blocking(socket, true) == nil)
	defer assert(net.set_blocking(socket, false) == nil)
	count := 0

	for _ in 0 ..< 64 {
		bytes: [1200]u8
		_, _, error := net.recv_udp(socket, bytes[:])

		if error != nil {
			break
		}

		count += 1
	}

	return count
}

@(test)
h3_server_receive_batch_stops_at_32_datagrams :: proc(t: ^testing.T) {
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
	batch_test_queue(sender, port, 40)
	batch_test_ready(listener.socket)
	assert(listener_step(listener))
	// A nonblocking empty/interrupted receive may yield before all32 slots.
	// The contract is at most32 consumed, even if loopback delivery is delayed.
	remaining := batch_test_remaining(listener.socket)
	testing.expect(t, remaining >= 8 && remaining <= 40)

	for remaining in listener.peers {
		testing.expect(t, remaining == nil)
	}
}

@(test)
h3_server_receive_batch_answers_queued_version_negotiation :: proc(t: ^testing.T) {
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
	packet: [1200]u8
	n, encoded := quic.version_negotiation_encode(packet[:], []u8{1, 2, 3, 4}, []u8{5, 6, 7, 8}, []u32{1}, 0)
	assert(encoded == .None && n < len(packet))

	for index in 1 ..= 4 {
		packet[index] = 0x7a
	}

	_, _, decoded := quic.packet_decode_v1(packet[:])
	assert(decoded == .Unsupported_Version)

	for _ in 0 ..< 8 {
		sent, error := net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
		assert(error == nil && sent == len(packet))
	}

	batch_test_ready(listener.socket)
	// Readability promises one datagram, not that the entire burst arrived.
	// Keep stepping the same bounded owner until all eight replies arrive.
	until := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT)
	replies := 0

	for replies < 8 && time.tick_diff(time.tick_now(), until) > 0 {
		assert(listener_step(listener))
		replies += batch_test_remaining(sender)
	}

	testing.expect_value(t, replies, 8)
	testing.expect_value(t, batch_test_remaining(sender), 0)

	for remaining in listener.peers {
		testing.expect(t, remaining == nil)
	}
}

Batch_Release_Probe :: struct {
	socket:        net.UDP_Socket,
	held:          ^quic.Receive_Batch,
	queued, calls: int,
}

batch_test_due_peer :: proc(t: ^testing.T, queued: int) {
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
	probe := Batch_Release_Probe {
		socket = listener.socket,
		held   = listener.received,
	}

	peer := new(Live)
	peer.have_peer = true
	peer.timeout_closing = true
	peer.timeout_until = transport_now() - 1
	peer.on_request_user = &probe
	peer.on_request_release = proc(data: rawptr, _: ^Server_Request) {
		probe := cast(^Batch_Release_Probe)data
		probe.calls += 1
		probe.queued = batch_test_unhandled(probe.socket, probe.held)
	}

	_ = live_in_stream(peer, 0)
	live_slot(peer, 0).dispatched = true
	peer.conn.user = peer
	listener_place(listener, peer)
	batch_test_queue(sender, port, queued)

	if queued > 0 {
		batch_test_ready(listener.socket)
	}

	assert(listener_step(listener))
	// Timer retirement must run before a second datagram, even while input is queued.
	testing.expect_value(t, probe.calls, 1)
	testing.expect_value(t, probe.queued, max(0, queued - 1))
	testing.expect(t, listener.peers[0] == nil)
}

@(test)
h3_server_receive_batch_runs_due_peer_timer_after_first_datagram :: proc(t: ^testing.T) {
	batch_test_due_peer(t, 40)
}

@(test)
h3_server_receive_batch_runs_due_peer_timer_without_input :: proc(t: ^testing.T) {
	batch_test_due_peer(t, 0)
}

@(test)
h3_server_receive_batch_yields_after_one_new_peer_admission :: proc(t: ^testing.T) {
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
	sender := batch_test_socket()
	defer net.close(sender)

	for original in ([]string{"original", "another!"}) {
		id := transmute([]u8)original
		packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, 8}, id)
		sent, error := net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
		assert(error == nil && sent == len(packet))
	}

	batch_test_ready(listener.socket)
	assert(listener_step(listener))
	admitted := 0

	for peer in listener.peers {
		if peer != nil {
			admitted += 1
		}
	}

	testing.expect_value(t, admitted, 1)
	assert(listener_step(listener))
	admitted = 0

	for peer in listener.peers {
		if peer != nil {
			admitted += 1
		}
	}

	testing.expect_value(t, admitted, 2)
}

Batch_Failed_Setup_Probe :: struct {
	backing:                                          mem.Allocator,
	attempts, failures, releases, release_at_attempt: int,
}

batch_test_fail_setup :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	probe := cast(^Batch_Failed_Setup_Probe)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		if size == size_of(Live) {
			probe.attempts += 1
		}

		// The QPACK references follow successful TLS and QUIC owner
		// initialization.
		if size == 64 * size_of(Section_Ref) {
			probe.failures += 1
			return nil, .Out_Of_Memory
		}
	}
	return probe.backing.procedure(probe.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h3_server_receive_batch_yields_after_failed_authenticated_setup :: proc(t: ^testing.T) {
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
	probe := Batch_Failed_Setup_Probe {
		backing = context.allocator,
	}

	peer := new(Live)
	peer.have_peer = true
	peer.timeout_closing = true
	peer.timeout_until = transport_now() - 1
	peer.on_request_user = &probe
	peer.on_request_release = proc(data: rawptr, _: ^Server_Request) {
		probe := cast(^Batch_Failed_Setup_Probe)data
		probe.releases += 1
		probe.release_at_attempt = probe.attempts
	}

	_ = live_in_stream(peer, 0)
	live_slot(peer, 0).dispatched = true
	peer.conn.user = peer
	listener_place(listener, peer)

	for original in ([]string{"original", "another!"}) {
		id := transmute([]u8)original
		packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, 8}, id)
		sent, error := net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
		assert(error == nil && sent == len(packet))
	}

	batch_test_ready(listener.socket)
	listener.allocator = {
		procedure = batch_test_fail_setup,
		data      = &probe,
	}

	assert(listener_step(listener))
	testing.expect_value(t, probe.attempts, 1)
	testing.expect_value(t, probe.failures, 1)
	testing.expect_value(t, batch_test_unhandled(listener.socket, listener.received), 1)
	testing.expect_value(t, probe.releases, 1)
	testing.expect_value(t, probe.release_at_attempt, 1)

	for remaining in listener.peers {
		testing.expect(t, remaining == nil)
	}
}

batch_test_fail_live :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	probe := cast(^Batch_Failed_Setup_Probe)data

	if (mode == .Alloc || mode == .Alloc_Non_Zeroed) && size == size_of(Live) {
		probe.attempts += 1
		probe.failures += 1
		return nil, .Out_Of_Memory
	}

	return probe.backing.procedure(probe.backing.data, mode, size, alignment, old_memory, old_size, location)
}

// The connection's own allocation failing refuses that peer and nothing else:
// the listener keeps running and its table stays empty.
@(test)
h3_server_survives_a_failed_connection_allocation :: proc(t: ^testing.T) {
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
	sender := batch_test_socket()
	defer net.close(sender)
	probe := Batch_Failed_Setup_Probe {
		backing = context.allocator,
	}

	id := transmute([]u8)string("original")
	packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, 8}, id)
	sent, error := net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
	assert(error == nil && sent == len(packet))
	batch_test_ready(listener.socket)
	backing := listener.allocator
	listener.allocator = {
		procedure = batch_test_fail_live,
		data      = &probe,
	}

	testing.expect(t, listener_step(listener))
	testing.expect_value(t, probe.attempts, 1)
	testing.expect_value(t, listener.admitted, u64(0))

	for remaining in listener.peers {
		testing.expect(t, remaining == nil)
	}

	// With memory available again the same Initial is admitted.
	listener.allocator = backing
	sent, error = net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
	assert(error == nil && sent == len(packet))
	batch_test_ready(listener.socket)
	testing.expect(t, listener_step(listener))
	testing.expect_value(t, listener.admitted, u64(1))
}

// Puts a Live a test built by hand into a slot of a listening listener, as
// admission does: the slot, the listener and the ready set know it.
listener_place :: proc(s: ^Server, p: ^Live) -> int {
	index := quic.listener_slot_take(&s.ln)
	assert(index >= 0)
	p.server = s
	quic.listener_slot_fill(&s.ln, index, &p.conn)
	server_ready_enter(p)
	return index
}
