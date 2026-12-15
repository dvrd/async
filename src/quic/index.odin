package quic

// A stream id's slot in a connection's records (Connection.bufs) or its
// recovery streams (Recovery.streams): an open-addressed table with linear
// probing, kept at most about 60% full, so a lookup touches a probe or two
// instead of scanning every record.

ID_INDEX_SLOTS :: 256
ID_INDEX_MASK :: ID_INDEX_SLOTS - 1

#assert(ID_INDEX_SLOTS & ID_INDEX_MASK == 0)
#assert(CONNECTION_STREAMS * 5 <= ID_INDEX_SLOTS * 3)

// slots holds a record's index plus one; zero is an empty entry.
Id_Index :: struct {
	ids:   [ID_INDEX_SLOTS]u64,
	slots: [ID_INDEX_SLOTS]i16,
	count: int,
}

id_index_home :: proc(id: u64) -> int {
	return int((id * 0x9e3779b97f4a7c15) >> (64 - 8)) & ID_INDEX_MASK
}

// The record slot of id, or -1.
id_index_find :: proc(x: ^Id_Index, id: u64) -> int {
	for i := id_index_home(id); x.slots[i] != 0; i = (i + 1) & ID_INDEX_MASK {
		ack_step()
		if x.ids[i] == id {
			return int(x.slots[i]) - 1
		}
	}

	return -1
}

// Records that id lives at slot. id must not be indexed already.
id_index_insert :: proc(x: ^Id_Index, id: u64, slot: int) {
	assert(slot >= 0 && slot < CONNECTION_STREAMS)
	assert(x.count < CONNECTION_STREAMS)
	i := id_index_home(id)

	for x.slots[i] != 0 {
		assert(x.ids[i] != id)
		i = (i + 1) & ID_INDEX_MASK
	}

	x.ids[i] = id
	x.slots[i] = i16(slot + 1)
	x.count += 1
}

// Forgets id; nothing when it is not indexed. The entries after it in its
// probe run move back, so every lookup still ends at the first empty entry.
id_index_remove :: proc(x: ^Id_Index, id: u64) {
	i := id_index_home(id)

	for x.slots[i] != 0 && x.ids[i] != id {
		i = (i + 1) & ID_INDEX_MASK
	}

	if x.slots[i] == 0 {
		return
	}

	x.count -= 1
	j := i

	for {
		j = (j + 1) & ID_INDEX_MASK

		if x.slots[j] == 0 {
			break
		}

		// The entry at j may fill the hole at i unless its home lies
		// cyclically in (i, j]: then it would be found before reaching i.
		home := id_index_home(x.ids[j])
		stays := home > i && home <= j if i <= j else home > i || home <= j

		if !stays {
			x.ids[i] = x.ids[j]
			x.slots[i] = x.slots[j]
			i = j
		}
	}

	x.ids[i] = 0
	x.slots[i] = 0
}

id_index_clear :: proc(x: ^Id_Index) {
	x^ = {}
}
