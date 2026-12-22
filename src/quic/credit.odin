package quic

Credit :: struct {
	window: u64,
	reaped: [4]u64,
}

credit_need :: proc(window: u64, receivers: int) -> int {
	return int((window + POOL_BLOCK - 1) / POOL_BLOCK) + 2 * receivers
}

credit_stream_limits :: proc(streams: [2]u64, both: u64) -> (limits: [2]u64, valid: bool) {
	if streams == {} {
		return { both, both }, true
	}

	return streams, streams[0] <= both && streams[1] <= both
}

credit_backed :: proc(c: ^Connection) -> bool {
	return c.streams.resident != {}
}

credit_receivers :: proc(c: ^Connection) -> int {
	role := int(c.role)
	live := c.recv_streams[0] - c.credit.reaped[1 - role]
	live += c.recv_streams[1] - c.credit.reaped[3 - role]
	live += c.opened[role] - c.credit.reaped[role]

	return int(live)
}

credit_records :: proc(c: ^Connection) -> int {
	role := int(c.role)

	return credit_receivers(c) + int(c.opened[2 + role] - c.credit.reaped[2 + role])
}

credit_blocks :: proc(c: ^Connection) -> int {
	return c.streams.resident.blocks
}

credit_ring_groups :: proc(c: ^Connection) -> int {
	return c.streams.resident.ring_groups
}

credit_covers :: proc(c: ^Connection, window: u64, receivers, records: int) -> bool {
	if credit_need(window, receivers) > credit_blocks(c) {
		return false
	}

	return records <= credit_ring_groups(c) * POOL_RING_RECORDS
}

credit_covered :: proc(c: ^Connection) -> bool {
	if !credit_backed(c) {
		return true
	}

	return credit_covers(c, c.credit.window, credit_receivers(c), credit_records(c))
}

credit_opens :: proc(c: ^Connection, id: u64) -> bool {
	if !credit_backed(c) {
		return true
	}

	receivers := credit_receivers(c)

	if id & 2 == 0 {
		receivers += 1
	}

	return credit_covers(c, c.credit.window, receivers, credit_records(c) + 1)
}
