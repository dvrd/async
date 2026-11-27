package harness

import "core:testing"

// The ACK Delay is the time since the largest packet arrived, in the
// application space only: Initial and Handshake ACKs report 0.
@(test)
pending_ack_delay_counts_from_the_largest_arrival :: proc(t: ^testing.T) {
	m: Model
	m.initialized = true
	for &sp in m.spaces {
		sp.has_largest_recv_at = true
		sp.largest_recv_at = 100
	}
	testing.expect_value(t, pending_ack_delay(&m, .Application, 130), i64(30))
	testing.expect_value(t, pending_ack_delay(&m, .Application, 100), i64(0))
	testing.expect_value(t, pending_ack_delay(&m, .Application, 90), i64(0))
	testing.expect_value(t, pending_ack_delay(&m, .Initial, 130), i64(0))
	testing.expect_value(t, pending_ack_delay(&m, .Handshake, 130), i64(0))
	m.spaces[int(Space.Application)].has_largest_recv_at = false
	testing.expect_value(t, pending_ack_delay(&m, .Application, 130), i64(0))
	testing.expect_value(t, pending_ack_delay(nil, .Application, 130), i64(0))
}
