package conn

import "core:testing"
import "shared:async/quic/harness"

@(test)
already_received_treats_packets_below_the_window_as_duplicates :: proc(t: ^testing.T) {
	// State after receiving 100 then 40: recv_base 40, bits 0 and 60 set.
	sp := harness.Space_State {
		has_recv         = true,
		recv_base        = 40,
		recv_bits        = (u64(1) << 60) | 1,
		largest_recv     = 100,
		has_largest_recv = true,
	}
	testing.expect(t, already_received(sp, 0), "70 below the largest is too old")
	testing.expect(t, already_received(sp, 30), "70 below the largest is too old")
	testing.expect(t, already_received(sp, 40), "bit 0 is set")
	testing.expect(t, !already_received(sp, 39), "61 below the largest, never received")
}
