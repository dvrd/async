package harness

import "core:testing"

@(test)
receive_window_keeps_the_largest_packet :: proc(t: ^testing.T) {
	Case :: struct { pn: u64, duplicate: bool }
	sequences := [][]Case {
		// 0 is 100 below the largest: too old. The replayed 100 must be caught.
		{{100, false}, {40, false}, {0, true}, {100, true}, {40, true}},
		{{10, false}, {5, false}, {74, false}, {9, true}, {74, true}},
		// Boundary: passes before and after the fix.
		{{63, false}, {0, false}, {63, true}},
	}
	for sequence, i in sequences {
		sp: Space_State
		for c, j in sequence {
			testing.expectf(t, mark_received(&sp, c.pn) == c.duplicate, "sequence %d step %d (pn %d)", i, j, c.pn)
		}
	}
}
