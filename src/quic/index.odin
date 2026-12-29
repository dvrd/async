package quic

ID_INDEX_SLOTS :: 256
ID_INDEX_MASK :: ID_INDEX_SLOTS - 1

#assert(ID_INDEX_SLOTS & ID_INDEX_MASK == 0)
#assert(CONNECTION_STREAMS * 5 <= ID_INDEX_SLOTS * 3)
#assert(CONNECTION_STREAMS <= int(max(u8)))

Id_Index :: struct {
	slots: [ID_INDEX_SLOTS]u8,
	count: int,
}

id_index_home :: proc(id: u64) -> int {
	return int((id * 0x9e3779b97f4a7c15) >> (64 - 8)) & ID_INDEX_MASK
}

id_index_find :: proc(
	x: ^Id_Index,
	records: ^$T,
	id: u64,
	$id_of: proc(records: ^T, slot: int) -> u64,
) -> int {
	for i := id_index_home(id); x.slots[i] != 0; i = (i + 1) & ID_INDEX_MASK {
		ack_step()
		slot := int(x.slots[i]) - 1

		if id_of(records, slot) == id {
			return slot
		}
	}

	return -1
}

id_index_insert :: proc(
	x: ^Id_Index,
	records: ^$T,
	id: u64,
	slot: int,
	$id_of: proc(records: ^T, slot: int) -> u64,
) {
	assert(slot >= 0 && slot < CONNECTION_STREAMS)
	assert(x.count < CONNECTION_STREAMS)
	assert(id_of(records, slot) == id, "a record is indexed under the id it holds")
	i := id_index_home(id)

	for x.slots[i] != 0 {
		assert(id_of(records, int(x.slots[i]) - 1) != id)
		i = (i + 1) & ID_INDEX_MASK
	}

	x.slots[i] = u8(slot + 1)
	x.count += 1
}

id_index_remove :: proc(
	x: ^Id_Index,
	records: ^$T,
	id: u64,
	$id_of: proc(records: ^T, slot: int) -> u64,
) {
	i := id_index_home(id)

	for x.slots[i] != 0 && id_of(records, int(x.slots[i]) - 1) != id {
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

		home := id_index_home(id_of(records, int(x.slots[j]) - 1))
		stays := home > i && home <= j if i <= j else home > i || home <= j

		if !stays {
			x.slots[i] = x.slots[j]
			i = j
		}
	}

	x.slots[i] = 0
}

id_index_clear :: proc(x: ^Id_Index) {
	x^ = {}
}
