package http3
import "core:testing"

@(test)
early_profile_filters_connection_values_and_rejects_reduced_limits :: proc(t: ^testing.T) {
	first, second: [256]u8
	a := live_transport_parameters(first[:], []u8{1, 2}, []u8{3, 4})
	b := live_transport_parameters(second[:], []u8{8, 9, 10}, []u8{4, 5, 6, 7})
	// ACK delay and reset tokens must never become remembered early context.
	token: [16]u8
	live_put_param_int(second[:], &b, 0x0a, 9)
	live_put_param(second[:], &b, 0x02, token[:])
	settings := Peer_Settings {
		qpack_max_table         = 4096,
		qpack_blocked_streams   = 4,
		max_field_section       = u64(8192),
		enable_connect_protocol = true,
	}

	old, current: [EARLY_PROFILE_SIZE]u8
	n, ok := early_profile_context(first[:a], settings, old[:])
	testing.expect(t, ok)
	m, valid := early_profile_context(second[:b], settings, current[:])
	testing.expect(t, valid)
	testing.expect_value(t, string(old[:n]), string(current[:m]))

	for index in ([]int{2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14}) {
		changed := old
		value := early_get64(changed[index * 8:])
		assert(value > 0)
		early_put64(changed[index * 8:], value - 1)
		testing.expect(t, !early_profile_compatible(old[:], changed[:]))
		early_put64(changed[index * 8:], value + 1)
		testing.expect(t, early_profile_compatible(old[:], changed[:]))
	}
}
