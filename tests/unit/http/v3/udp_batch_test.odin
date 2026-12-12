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

// A datagram larger than UDP_BATCH_BYTES, which a path that carries large
// datagrams gives, takes an empty batch alone, and the next datagram still
// has a whole slot after it.
@(test)
batch_takes_a_largest_datagram_alone :: proc(t: ^testing.T) {
	b := new(Datagram_Batch)
	defer free(b)
	peer := net.Endpoint{net.IP4_Loopback, 4433}

	testing.expect(t, batch_joins(b, quic.CONNECTION_MAX_DATAGRAM, peer, .Not_ECT))
	batch_add(b, quic.CONNECTION_MAX_DATAGRAM, peer, .Not_ECT, true)
	testing.expect(t, !batch_joins(b, 1200, peer, .Not_ECT), "nothing joins it")
	testing.expect_value(t, len(batch_slot(b)), quic.CONNECTION_MAX_DATAGRAM)
}

// A failed segmented send: EMSGSIZE is segments too large for the path,
// EINVAL above the floor may be either that or a kernel without
// segmentation, and EINVAL at the floor can only be the kernel.
@(test)
segmented_failure_tells_the_path_from_the_kernel :: proc(t: ^testing.T) {
	testing.expect_value(t, segmented_failure(.EAGAIN, 4096), Segmented_Result.Would_Block)
	testing.expect_value(t, segmented_failure(.ENOBUFS, 4096), Segmented_Result.Would_Block)
	testing.expect_value(t, segmented_failure(.EMSGSIZE, 4096), Segmented_Result.Too_Large)
	testing.expect_value(t, segmented_failure(.EINVAL, 4096), Segmented_Result.Invalid)
	testing.expect_value(t, segmented_failure(.EINVAL, quic.K_MIN_INITIAL_DATAGRAM), Segmented_Result.Refused)
	testing.expect_value(t, segmented_failure(.EIO, 4096), Segmented_Result.Refused)
	testing.expect_value(t, segmented_failure(.EBADF, 4096), Segmented_Result.Failed)
}
