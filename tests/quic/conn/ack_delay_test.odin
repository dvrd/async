package conn

import "core:testing"
import "shared:async/quic/harness"

// An ACK frame carries the delay it is given, and the parser hands it back
// unscaled beside the range.
@(test)
ack_frame_carries_the_ack_delay :: proc(t: ^testing.T) {
	frame: [32]u8
	n, ok := encode_ack(frame[:], 0, 900, 880, ack_delay_field(12))
	testing.expect(t, ok)
	parsed, pok := parse_frames(frame[:n])
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_largest, u64(900))
	testing.expect_value(t, parsed.ack_smallest, u64(880))
	testing.expect_value(t, parsed.ack_delay, u64(1500))
	testing.expect_value(t, ack_delay_ms(parsed.ack_delay, harness.K_ACK_DELAY_EXPONENT), i64(12))

	n, ok = encode_ack(frame[:], 0, 7, 7)
	testing.expect(t, ok)
	parsed, pok = parse_frames(frame[:n])
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_delay, u64(0))
}

// The field counts microseconds scaled by the exponent: 8 us units at the
// default 3. Out-of-range input stays bounded instead of overflowing.
@(test)
ack_delay_field_scales_by_the_exponent :: proc(t: ^testing.T) {
	testing.expect_value(t, ack_delay_field(0), u64(0))
	testing.expect_value(t, ack_delay_field(-5), u64(0))
	testing.expect_value(t, ack_delay_field(1), u64(125))
	testing.expect_value(t, ack_delay_field(25), u64(3125))
	testing.expect_value(t, ack_delay_ms(125, 3), i64(1))
	testing.expect_value(t, ack_delay_ms(124, 3), i64(0))
	testing.expect_value(t, ack_delay_ms(1000, 0), i64(1))
	testing.expect_value(t, ack_delay_ms(1, 20), i64(1048))
	testing.expect_value(t, ack_delay_ms(1, 21), i64(0))
	big := ack_delay_ms(max(u64), 20)
	testing.expect(t, big > 0, "a huge field stays positive")
	testing.expect(t, ack_delay_field(max(i64)) < u64(1) << 62, "a huge delay stays a varint")
}
