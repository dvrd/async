package http3

import "core:testing"
import "core:time"

@(test)
h3_quic_clock_uses_monotonic_milliseconds :: proc(t: ^testing.T) {
	bracket := time.tick_now()
	before := transport_now()
	time.sleep(20 * time.Millisecond)
	after := transport_now()
	elapsed_ms := i64(time.tick_since(bracket)) / i64(time.Millisecond)
	// The driver interval is inside this monotonic bracket. Allow scheduler and
	// rounding slack, but never the million-fold nanosecond/millisecond mismatch.
	testing.expect(t, after > before && after - before <= max(i64(1), elapsed_ms) * 4 + 10)
}
