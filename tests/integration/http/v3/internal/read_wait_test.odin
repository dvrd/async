package http3

import "core:net"
import "core:sync"
import "core:time"

// How long a test waits for a thread to read what was sent to it: a hang
// guard.
READ_WAIT :: 30 * time.Second

h3_test_queues_empty :: proc(sockets: []net.UDP_Socket) -> bool {
	for socket in sockets {
		if batch_test_queued_units(socket) > 0 {
			return false
		}
	}

	return true
}

// Waits until the sockets hold nothing and the thread that reads them has
// ended two more steps (steps counts them) with the sockets still empty: what
// it read there has been handled, including what it passed on to another of
// the sockets. A sender's datagrams on loopback are in the socket once its
// send returned. False at the hang guard.
h3_test_wait_read :: proc(steps: ^int, sockets: ..net.UDP_Socket) -> bool {
	began := time.tick_now()

	for time.tick_since(began) < READ_WAIT {
		if h3_test_queues_empty(sockets) {
			seen := sync.atomic_load(steps)

			for sync.atomic_load(steps) < seen + 2 && time.tick_since(began) < READ_WAIT {
				time.sleep(time.Millisecond)
			}

			if sync.atomic_load(steps) >= seen + 2 && h3_test_queues_empty(sockets) {
				return true
			}
		}

		time.sleep(time.Millisecond)
	}

	return false
}

// h3_test_wait_read for the E2E fixture's listener: e2e_worker steps it with
// f.lock held, so with the lock taken the socket is between steps, and empty
// once the step that read the last datagram has ended. A closed listener has
// nothing left to read.
e2e_wait_read :: proc(f: ^E2E) -> bool {
	began := time.tick_now()

	for time.tick_since(began) < READ_WAIT {
		sync.lock(&f.lock)
		read := !f.listener.have_socket || batch_test_queued_units(f.listener.socket) == 0
		sync.unlock(&f.lock)

		if read {
			return true
		}

		time.sleep(time.Millisecond)
	}

	return false
}
