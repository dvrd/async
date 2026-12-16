package http3

import "core:net"
import "core:sync"
import "core:time"

READ_WAIT :: 30 * time.Second

h3_test_queues_empty :: proc(sockets: []net.UDP_Socket) -> bool {
	for socket in sockets {
		if batch_test_queued_units(socket) > 0 {
			return false
		}
	}

	return true
}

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
