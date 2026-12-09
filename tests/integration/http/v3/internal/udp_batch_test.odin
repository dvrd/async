package http3

import "core:net"
import "core:testing"
import "core:time"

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
