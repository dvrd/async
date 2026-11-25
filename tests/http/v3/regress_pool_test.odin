package http3

import "core:testing"

// A full pool where one lane is already draining because its server sent
// GOAWAY: a request for a new origin waits for that lane and leaves the
// healthy one alone.
@(test)
probe_pool_waits_for_a_server_drained_lane :: proc(t: ^testing.T) {
	pool := new(Pool)
	defer free(pool)
	pool.config.max_lanes = 2
	a := new(Client)
	defer free(a)
	b := new(Client)
	defer free(b)

	for c, i in ([]^Client{a, b}) {
		slot := &pool.slots[i]
		slot.used = true
		slot.port = 443
		slot.origin_len = copy(slot.origin[:], "a.example" if i == 0 else "b.example")
		slot.client = c
	}

	// What client_goaway_frame does when the server's GOAWAY arrives.
	client_begin_shutdown(a)
	testing.expect(t, a.shutdown.local_draining)
	index, reuse := pool_pick(pool, "c.example", 443)
	testing.expect(t, index == -1 && !reuse)
	testing.expect(t, !b.shutdown.local_draining, "the healthy lane was drained while another was already draining")
}
