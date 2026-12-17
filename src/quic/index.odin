package quic

ID_INDEX_SLOTS :: 256
ID_INDEX_MASK :: ID_INDEX_SLOTS - 1

#assert(ID_INDEX_SLOTS & ID_INDEX_MASK == 0)
#assert(CONNECTION_STREAMS * 5 <= ID_INDEX_SLOTS * 3)

Id_Index :: struct {
	ids:   [ID_INDEX_SLOTS]u64,
	slots: [ID_INDEX_SLOTS]i16,
	count: int,
}

id_index_home :: proc(id: u64) -> int {
	return int((id * 0x9e3779b97f4a7c15) >> (64 - 8)) & ID_INDEX_MASK
}

id_index_find :: proc(x: ^Id_Index, id: u64) -> int {
	for i := id_index_home(id); x.slots[i] != 0; i = (i + 1) & ID_INDEX_MASK {
		ack_step()
		if x.ids[i] == id {
			return int(x.slots[i]) - 1
		}
	}

	return -1
}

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
