#+build darwin
package spikes126

import "core:fmt"
import "core:slice"

// Pre-registered adoption gate, fixed before reading results.
// OKAMI-107 cheap HTTP/1 p99 is 663 us with p99 CV above 15% (up to 107%).
// A queue or allocator change is a clear p95/p99 benefit only when every
// repetition is at least 20% lower and at least 100 us absolute. Retained
// memory is clear only at a Darwin page (16 KiB) or more. Below that, keep
// the current representation. This is not a claim about Linux.

CLEAR_LATENCY_NUMERATOR :: 80
CLEAR_LATENCY_DENOMINATOR :: 100
CLEAR_LATENCY_ABSOLUTE_NS :: i64(100_000)
CLEAR_RETAINED_BYTES :: i64(16 * 1024)
WORSE_LATENCY_NUMERATOR :: 120

Summary :: struct {
	p50, p95, p99, max: i64,
	n:                  int,
}

summarize :: proc(samples: []i64) -> Summary {
	if len(samples) == 0 do return {}
	slice.sort(samples)
	return {
		p50 = percentile(samples, 50),
		p95 = percentile(samples, 95),
		p99 = percentile(samples, 99),
		max = samples[len(samples) - 1],
		n = len(samples),
	}
}

percentile :: proc(sorted: []i64, pct: int) -> i64 {
	index := (len(sorted) - 1) * pct / 100
	return sorted[index]
}

print_summary :: proc(label: string, rep: int, s: Summary) {
	fmt.printf(
		"%s rep=%d n=%d p50_ns=%d p95_ns=%d p99_ns=%d max_ns=%d\n",
		label,
		rep,
		s.n,
		s.p50,
		s.p95,
		s.p99,
		s.max,
	)
}

// latency_better is true only when every repetition clears the gate.
latency_better :: proc(current, alternative: []Summary) -> bool {
	if len(current) == 0 || len(current) != len(alternative) do return false
	for s, i in current {
		alt := alternative[i]
		if alt.p95 * CLEAR_LATENCY_DENOMINATOR > s.p95 * CLEAR_LATENCY_NUMERATOR do return false
		if alt.p99 * CLEAR_LATENCY_DENOMINATOR > s.p99 * CLEAR_LATENCY_NUMERATOR do return false
		if s.p95 - alt.p95 < CLEAR_LATENCY_ABSOLUTE_NS do return false
		if s.p99 - alt.p99 < CLEAR_LATENCY_ABSOLUTE_NS do return false
	}
	return true
}

latency_worse :: proc(current, alternative: []Summary) -> bool {
	if len(current) == 0 || len(current) != len(alternative) do return false
	for s, i in current {
		alt := alternative[i]
		if alt.p99 * 100 < s.p99 * WORSE_LATENCY_NUMERATOR do return false
		if alt.p99 - s.p99 < CLEAR_LATENCY_ABSOLUTE_NS do return false
	}
	return true
}
