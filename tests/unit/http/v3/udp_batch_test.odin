package http3

import "core:net"
import "core:testing"
import "shared:async/quic"

// A batch takes datagrams of the first one's size, then one shorter that
// ends it, for one peer and one ECN mark, within its bounds.
@(test)
batch_joins_follows_segmentation_rules :: proc(t: ^testing.T) {
	b := new(Datagram_Batch)
	defer free(b)
	peer := net.Endpoint{net.IP4_Loopback, 4433}
	other := net.Endpoint{net.IP4_Loopback, 4434}

	testing.expect(t, batch_joins(b, 1200, peer, .Not_ECT), "an empty batch takes any")
	batch_add(b, 1200, peer, .Not_ECT, true)
	testing.expect(t, &batch_slot(b)[0] == &b.bytes[1200], "the next datagram goes after it")
	testing.expect_value(t, len(batch_slot(b)), quic.CONNECTION_MAX_DATAGRAM)
	testing.expect(t, batch_joins(b, 1200, peer, .Not_ECT), "the same size")
	testing.expect(t, !batch_joins(b, 1201, peer, .Not_ECT), "a larger one")
	testing.expect(t, !batch_joins(b, 1200, other, .Not_ECT), "another peer")
	testing.expect(t, !batch_joins(b, 1200, peer, .ECT_0), "another mark")
	batch_add(b, 700, peer, .Not_ECT, false)
	testing.expect(t, !batch_joins(b, 700, peer, .Not_ECT), "a short one ends the batch")
	testing.expect(t, b.count == 2 && b.used == 1900 && b.eliciting)

	full := new(Datagram_Batch)
	defer free(full)

	for full.count < UDP_BATCH_SEGMENTS && batch_joins(full, 1200, peer, .Not_ECT) {
		batch_add(full, 1200, peer, .Not_ECT, false)
	}

	testing.expect(t, full.used <= UDP_BATCH_BYTES)
	testing.expect(t, !batch_joins(full, 1200, peer, .Not_ECT), "full")
	testing.expect_value(t, len(batch_slot(full)), quic.CONNECTION_MAX_DATAGRAM)
}
