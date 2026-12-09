package http3

import "core:net"
import "core:testing"
import "core:time"
import "shared:async/quic"

// A batch reaches the peer as the datagrams it was built from, in order and
// at their sizes, whether the kernel segments it (Linux) or each one is sent
// by itself, with ECN marked or not.
@(test)
udp_batch_arrives_as_its_datagrams :: proc(t: ^testing.T) {
	for ecn in ([]net.ECN_Codepoint{.Not_ECT, .ECT_0}) {
		receiver := batch_test_socket()
		defer net.close(receiver)
		sender := batch_test_socket()
		defer net.close(sender)
		bound, error := net.bound_endpoint(receiver)
		assert(error == nil)

		b := new(Datagram_Batch)
		defer free(b)
		sizes := [?]int{1400, 1400, 1400, 1400, 900}

		for size, i in sizes {
			slot := batch_slot(b)

			for k in 0 ..< size {
				slot[k] = u8(i)
			}

			batch_add(b, size, bound, ecn, true)
		}

		pending: Pending_Datagram
		testing.expect(t, batch_flush(sender, b, &pending, nil))
		testing.expect(t, b.count == 0 && b.used == 0 && pending.n == 0)

		buf: [4096]u8
		until := time.tick_add(time.tick_now(), 5 * time.Second)
		got := 0

		for got < len(sizes) && time.tick_diff(time.tick_now(), until) > 0 {
			n, _, e := net.recv_udp(receiver, buf[:])

			if e != nil {
				time.sleep(time.Millisecond)
				continue
			}

			testing.expectf(t, n == sizes[got] && buf[0] == u8(got) && buf[n - 1] == u8(got), "datagram %d: %d bytes of %d", got, n, buf[0])
			got += 1
		}

		testing.expect_value(t, got, len(sizes))
	}
}

// A datagram above the floor that the socket refuses is larger than the path
// now carries: it is lost, the connection falls back to the floor and goes
// on. One at the floor that the socket refuses is a socket fault.
@(test)
udp_flush_takes_a_refused_large_datagram_as_too_large :: proc(t: ^testing.T) {
	// A descriptor no process has open: the socket refuses every datagram,
	// and no other test's socket can take its number.
	socket := net.UDP_Socket(1 << 30)
	transport := new(quic.Connection)
	defer free(transport)
	quic.pmtu_configure(transport, 65527)
	quic.pmtu_set(transport, quic.CONNECTION_MAX_DATAGRAM)
	peer := net.Endpoint{net.IP4_Loopback, 9}
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	pending: Pending_Datagram

	testing.expect(t, udp_submit(socket, &pending, packet[:3000], peer, .Not_ECT, transport))
	testing.expect_value(t, pending.n, 0)
	testing.expect_value(t, transport.max_datagram, quic.K_MIN_INITIAL_DATAGRAM)
	testing.expect_value(t, transport.pmtu.high, 3000)
	testing.expect(t, !udp_submit(socket, &pending, packet[:quic.K_MIN_INITIAL_DATAGRAM], peer, .Not_ECT, transport))
}

// A path MTU probe after a batch the socket had no room for: the batch's
// first datagram waits in the pending output, and the probe is dropped
// without being counted as lost, rather than taken for a socket failure.
@(test)
batch_send_probe_drops_the_probe_behind_pending_output :: proc(t: ^testing.T) {
	socket := net.UDP_Socket(1 << 30)
	transport := new(quic.Connection)
	defer free(transport)
	quic.pmtu_configure(transport, 65527)
	transport.pmtu.probe = 2000
	b := new(Datagram_Batch)
	defer free(b)
	pending := Pending_Datagram {
		n = 1200,
	}
	probe: [2000]u8

	testing.expect(t, batch_send_probe(socket, b, &pending, transport, probe[:], {net.IP4_Loopback, 9}, .Not_ECT))
	testing.expect_value(t, pending.n, 1200)
	testing.expect_value(t, transport.pmtu.probe, 0)
	testing.expect_value(t, transport.pmtu.lost, 0)
}
