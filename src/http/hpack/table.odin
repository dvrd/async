package hpack

import "core:mem"

// One dynamic entry: its octets start at offset in the byte ring, name first,
// value right after, either of which may continue at offset 0.
Table_Entry :: struct {
	offset, name_size, value_size: u32,
	// What the decoder learnt of the name and value when it read them.
	facts:                         Field_Facts,
}

// Stable-address, serialized, single owner. Do not copy, relocate or edit fields.
// _self rejects copied owners; raw aliases to the same address remain a caller
// obligation. Allocator storage must outlive destroy.
// Two rings, of at most capacity octets and capacity/32 entry slots, start
// empty and grow, doubling, when an insertion needs more (table_grow): a
// connection whose peer indexes little holds little, and none holds more than
// its table size allows. Insertion appends at _tail and at the slot after the
// newest; eviction drops the oldest. Only a growth moves live octets: it lays
// the entries out again from the start of the new rings. Entry octets can
// wrap, so no procedure hands out a view of the storage: readers copy or
// compare.
Table :: struct {
	_self:                                   ^Table,
	_allocator:                              mem.Allocator,
	_storage:                                []u8,
	_entries:                                []Table_Entry,
	_capacity, _allowed, _maximum, _logical: u32,
	// _oldest is the slot of the oldest live entry, _tail the next free octet.
	_count, _oldest, _used, _tail:           int,
}

Table_Stats :: struct {
	capacity_bytes, allowed_bytes, max_bytes, logical_bytes: u32,
	entries, entry_capacity:                                 int,
	// Requested allocation payloads; excludes owner/wrapper/alignment overhead
	// that a charged allocator independently accounts. This is not process RSS.
	storage_bytes, metadata_bytes, reserved_bytes:           u64,
}

// Publishes only after complete allocation. Failure/reinit preserves the owner.
// Zero capacity needs no allocator/backing and still permits static lookups.
table_init :: proc(table: ^Table, capacity_bytes: u32, allocator: mem.Allocator) -> Error {
	if table == nil || table._self != nil || table._storage != nil || table._entries != nil {
		return .Invalid_Input
	}

	if capacity_bytes > MAX_TABLE_BYTES || capacity_bytes > 0 && allocator.procedure == nil {
		return .Invalid_Config
	}

	table^ = {
		_self      = table,
		_allocator = allocator,
		_capacity  = capacity_bytes,
		_allowed   = capacity_bytes,
		_maximum   = capacity_bytes,
	}

	return {}
}

// The octets a table's storage ring starts at once it holds anything.
TABLE_INITIAL_BYTES :: 256
// The entry slots its entry ring starts at.
TABLE_INITIAL_ENTRIES :: 8

// Grows the rings that are short of storage_need octets or entries_need
// slots, doubling, up to capacity octets and capacity/32 slots. A new storage
// ring takes the live octets from its start, oldest first; a new entry ring
// takes the live entries from slot 0. A ring that is not replaced keeps its
// layout. Either both allocations succeed or the table is as it was.
table_grow :: proc(table: ^Table, storage_need, entries_need: int) -> Error {
	capacity := int(table._capacity)
	storage: []u8
	entries: []Table_Entry

	if storage_need > len(table._storage) {
		size := min(max(2 * len(table._storage), storage_need, TABLE_INITIAL_BYTES), capacity)
		assert(size >= storage_need, "storage past the table size")
		storage = table_allocate_exact(table._allocator, size, align_of(u8)) or_return
	}

	if entries_need > len(table._entries) {
		slots := min(
			max(2 * len(table._entries), entries_need, TABLE_INITIAL_ENTRIES),
			capacity / 32,
		)
		assert(slots >= entries_need, "entries past the table size")
		grant, error := table_allocate_exact(
			table._allocator,
			slots * size_of(Table_Entry),
			align_of(Table_Entry),
		)

		if error != nil {
			delete(storage, table._allocator)
			return error
		}

		entries = (cast([^]Table_Entry)raw_data(grant))[:slots]
	}

	at := 0

	for position in 0 ..< table._count {
		slot := table._oldest + position

		if slot >= len(table._entries) {
			slot -= len(table._entries)
		}

		entry := table._entries[slot]

		if storage != nil {
			size := int(entry.name_size + entry.value_size)
			table_read(table, int(entry.offset), storage[at:at + size])
			entry.offset = u32(at)
			at += size
		}

		if entries != nil {
			entries[position] = entry
		} else {
			table._entries[slot] = entry
		}
	}

	if storage != nil {
		if len(table._storage) > 0 {
			delete(table._storage, table._allocator)
		}

		table._storage = storage
		table._tail = at if at < len(storage) else 0
	}

	if entries != nil {
		if len(table._entries) > 0 {
			delete(table._entries, table._allocator)
		}

		table._entries = entries
		table._oldest = 0
	}

	return {}
}

// Changes only the negotiated ceiling. Preserve the old compression context
// until the owning encoder/decoder applies its ordered wire/ACK size update.
// A pending shrink may leave max>allowed; the block owner must require the
// mandatory start-of-block update rather than accept missing-update fields.
table_set_allowed :: proc(table: ^Table, bytes: u32) -> Error {
	if !table_owns(table) {
		return .Invalid_Input
	}

	if bytes > table._capacity {
		return .Invalid_Table_Update
	}

	table._allowed = bytes

	return {}
}

table_set_max :: proc(table: ^Table, bytes: u32) -> Error {
	if !table_owns(table) {
		return .Invalid_Input
	}

	if bytes > table._allowed {
		return .Invalid_Table_Update
	}

	table._maximum = bytes

	for table._count > 0 && table._logical > bytes {
		table_evict_last(table)
	}

	return {}
}

// Global indices:1..61 static,62 newest dynamic, then progressively older.
table_sizes :: proc(table: ^Table, index: u64) -> (name_size, value_size: int, found: bool) {
	if !table_owns(table) || index == 0 {
		return
	}

	if index <= STATIC_TABLE_SIZE {
		field := HPACK_STATIC_TABLE[int(index) - 1]

		return len(field.name), len(field.value), true
	}

	position := index - STATIC_TABLE_SIZE - 1

	if position >= u64(table._count) {
		return
	}

	entry := table._entries[table_slot(table, int(position))]

	return int(entry.name_size), int(entry.value_size), true
}

// Copies the name then the value into dst. The field borrows dst, never the
// table, so it survives every later mutation. False when the index is not live
// or dst is shorter than both strings together (see table_sizes).
table_get :: proc(table: ^Table, index: u64, dst: []u8) -> (Field, bool) {
	name_size, value_size, found := table_sizes(table, index)
	size := name_size + value_size

	if !found || len(dst) < size {
		return {}, false
	}

	if index <= STATIC_TABLE_SIZE {
		field := HPACK_STATIC_TABLE[int(index) - 1]
		copy(dst, field.name)
		copy(dst[name_size:], field.value)
	} else {
		entry := table._entries[table_slot(table, int(index - STATIC_TABLE_SIZE - 1))]
		table_read(table, int(entry.offset), dst[:size])
	}

	return { name = string(dst[:name_size]), value = string(dst[name_size:size]) }, true
}

// A live index as the decoder reads it, found once: the sizes of its name
// and value, what is known of them, and where they are. A static entry's
// strings are the static table's own, which never change, so a field can
// borrow them; a dynamic entry's are at offset in the ring (table_read).
Table_Ref :: struct {
	name_size, value_size: int,
	facts:                 Field_Facts,
	static:                bool,
	name, value:           string,
	offset:                int,
}

table_ref :: #force_inline proc(table: ^Table, index: u64) -> (Table_Ref, bool) {
	if index == 0 {
		return {}, false
	}

	if index <= STATIC_TABLE_SIZE {
		field := HPACK_STATIC_TABLE[index - 1]
		facts := Field_Facts {
			token       = HPACK_STATIC_TOKENS[index - 1],
			name_valid  = true,
			value_valid = true,
		}

		return {
				name_size = len(field.name),
				value_size = len(field.value),
				facts = facts,
				static = true,
				name = field.name,
				value = field.value,
			},
			true
	}

	position := index - STATIC_TABLE_SIZE - 1

	if position >= u64(table._count) {
		return {}, false
	}

	entry := table._entries[table_slot(table, int(position))]

	return {
			name_size = int(entry.name_size),
			value_size = int(entry.value_size),
			facts = entry.facts,
			offset = int(entry.offset),
		},
		true
}

// First full (name and value) match and first name match among the dynamic
// entries, newest first, as global indices; 0 when there is none.
table_find :: proc(table: ^Table, field: Field) -> (full, name: u64) {
	entries := table._entries
	slot := table_slot(table, 0)

	for position in 0 ..< table._count {
		entry := entries[slot]

		if int(entry.name_size) == len(field.name) &&
		   table_equal(table, int(entry.offset), field.name) {
			index := STATIC_TABLE_SIZE + 1 + u64(position)

			if name == 0 {
				name = index
			}

			if int(entry.value_size) == len(field.value) &&
			   table_equal(table, int(entry.offset + entry.name_size), field.value) {
				return index, name
			}
		}

		slot -= 1

		if slot < 0 {
			slot = len(entries) - 1
		}
	}

	return 0, name
}

// never_indexed is a local policy rejection, leaving the table unchanged, and
// so is a name/value that overlaps table storage (nothing here hands one out).
// A valid ordinary entry larger than current max empties the table and succeeds
// (RFC7541 section4.4). Raw octets are not HTTP field-semantic validation here.
// facts are what the decoder learnt of the field, kept with the entry for
// every field that indexes it later. An encoder's table never reads them, so
// it passes none (token FIELD_TOKEN_UNKNOWN) and pays for no lookup.
table_insert :: proc(table: ^Table, field: Field, facts := Field_Facts{}) -> Error {
	if !table_owns(table) || field.never_indexed {
		return .Invalid_Input
	}

	name_size, value_size := len(field.name), len(field.value)

	if name_size > 0 && raw_data(field.name) == nil { return .Invalid_Input }
	if value_size > 0 && raw_data(field.value) == nil { return .Invalid_Input }

	if table_overlaps(table, field.name) || table_overlaps(table, field.value) {
		return .Overlapping_Buffers
	}

	if u64(name_size) + u64(value_size) + 32 > u64(table._maximum) {
		table_empty(table)
		return {}
	}

	cost := u32(name_size + value_size + 32)

	for table._count > 0 && table._logical > table._maximum - cost {
		table_evict_last(table)
	}

	storage_need := table._used + name_size + value_size
	entries_need := table._count + 1

	if storage_need > len(table._storage) || entries_need > len(table._entries) {
		if error := table_grow(table, storage_need, entries_need); error != nil {
			return error
		}
	}

	slot := table._oldest + table._count

	if slot >= len(table._entries) {
		slot -= len(table._entries)
	}

	table._entries[slot] = { u32(table._tail), u32(name_size), u32(value_size), facts }
	table_write(table, field.name)
	table_write(table, field.value)
	table._count += 1
	table._used += name_size + value_size
	table._logical += cost

	return {}
}

table_stats :: proc(table: ^Table) -> (Table_Stats, bool) {
	if !table_owns(table) {
		return {}, false
	}

	storage := u64(len(table._storage))
	metadata := u64(len(table._entries)) * u64(size_of(Table_Entry))

	return {
			capacity_bytes = table._capacity,
			allowed_bytes = table._allowed,
			max_bytes = table._maximum,
			logical_bytes = table._logical,
			entries = table._count,
			entry_capacity = len(table._entries),
			storage_bytes = storage,
			metadata_bytes = metadata,
			reserved_bytes = storage + metadata,
		},
		true
}

// Clear before frees. Repeated/nil/copied-owner destruction is a no-op; no
// allocation or owner access follows the first allocator callback. Destroying a
// copied owner does not release the original. Same-address pointer aliases are
// not separate owners and must not destroy or reinitialize each other's object.
table_destroy :: proc(table: ^Table) {
	if !table_owns(table) {
		return
	}

	storage, entries, allocator := table._storage, table._entries, table._allocator
	table^ = {}

	if len(entries) > 0 {
		delete(entries, allocator)
	}

	if len(storage) > 0 {
		delete(storage, allocator)
	}
}

// Use the raw grant, not make's requested-length slice. Even an allocation
// error can accompany unpublished storage. Validate exact length/alignment
// before zeroing or casting; otherwise a short success can corrupt memory.
table_allocate_exact :: proc(
	allocator: mem.Allocator,
	size, alignment: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	grant, error := allocator.procedure(allocator.data, .Alloc, size, alignment, nil, 0, location)

	if error != nil ||
	   raw_data(grant) == nil ||
	   len(grant) != size ||
	   uintptr(raw_data(grant)) % uintptr(alignment) != 0 {
		if raw_data(grant) != nil {
			_, _ = allocator.procedure(
				allocator.data,
				.Free,
				0,
				0,
				raw_data(grant),
				len(grant),
				location,
			)
		}

		if error == nil {
			error = .Out_Of_Memory
		}

		return nil, error
	}

	mem.zero(raw_data(grant), size)
	return grant, nil
}

table_owns :: proc(table: ^Table) -> bool {
	return table != nil && table._self == table
}

// Slot of the live entry at position (0 newest). Meaningless on an empty table.
table_slot :: proc(table: ^Table, position: int) -> int {
	slot := table._oldest + table._count - 1 - position

	if slot >= len(table._entries) {
		slot -= len(table._entries)
	}

	return slot
}

// Ring offset of the octet `distance` after offset; distance <= capacity.
table_advance :: proc(table: ^Table, offset, distance: int) -> int {
	next := offset + distance

	if next >= len(table._storage) {
		next -= len(table._storage)
	}

	return next
}

// Appends src at _tail, continuing at offset 0 past the end of the storage.
table_write :: proc(table: ^Table, src: string) {
	storage := table._storage
	first := copy(storage[table._tail:], src)
	copy(storage, src[first:])
	table._tail = table_advance(table, table._tail, len(src))
}

// Fills dst with the octets that start at offset, joining a wrapped run.
table_read :: proc(table: ^Table, offset: int, dst: []u8) {
	storage := table._storage
	first := copy(dst, storage[offset:])
	copy(dst[first:], storage)
}

// Compares value with the equally long run that starts at offset or, when
// offset is past the end, at its wrapped position.
table_equal :: proc(table: ^Table, offset: int, value: string) -> bool {
	storage := table._storage
	start := offset

	if start >= len(storage) {
		start -= len(storage)
	}

	first := len(storage) - start

	if len(value) <= first {
		return string(storage[start:start + len(value)]) == value
	}

	return string(storage[start:]) == value[:first] &&
		string(storage[:len(value) - first]) == value[first:]
}

table_overlaps :: proc(table: ^Table, value: string) -> bool {
	start, base := uintptr(raw_data(value)), uintptr(raw_data(table._storage))

	return len(value) > 0 &&
		start < base + uintptr(len(table._storage)) &&
		base < start + uintptr(len(value))
}

table_evict_last :: proc(table: ^Table) {
	entry := table._entries[table._oldest]
	table._logical -= entry.name_size + entry.value_size + 32
	table._used -= int(entry.name_size + entry.value_size)
	table._count -= 1
	table._oldest += 1

	if table._oldest == len(table._entries) {
		table._oldest = 0
	}

	if table._count == 0 {
		table._oldest, table._tail = 0, 0
	}
}

table_empty :: proc(table: ^Table) {
	table._count, table._oldest, table._used, table._tail, table._logical = 0, 0, 0, 0, 0
}

// RFC7541 AppendixA protocol constants, not a mutable compression context.
STATIC_TABLE_SIZE :: u64(61)
// The static entry of content-length (RFC 7541 Appendix A).
STATIC_CONTENT_LENGTH :: u64(28)
@(rodata)
HPACK_STATIC_TABLE := [?]Field {
	{ ":authority", "", false },
	{ ":method", "GET", false },
	{ ":method", "POST", false },
	{ ":path", "/", false },
	{ ":path", "/index.html", false },
	{ ":scheme", "http", false },
	{ ":scheme", "https", false },
	{ ":status", "200", false },
	{ ":status", "204", false },
	{ ":status", "206", false },
	{ ":status", "304", false },
	{ ":status", "400", false },
	{ ":status", "404", false },
	{ ":status", "500", false },
	{ "accept-charset", "", false },
	{ "accept-encoding", "gzip, deflate", false },
	{ "accept-language", "", false },
	{ "accept-ranges", "", false },
	{ "accept", "", false },
	{ "access-control-allow-origin", "", false },
	{ "age", "", false },
	{ "allow", "", false },
	{ "authorization", "", false },
	{ "cache-control", "", false },
	{ "content-disposition", "", false },
	{ "content-encoding", "", false },
	{ "content-language", "", false },
	{ "content-length", "", false },
	{ "content-location", "", false },
	{ "content-range", "", false },
	{ "content-type", "", false },
	{ "cookie", "", false },
	{ "date", "", false },
	{ "etag", "", false },
	{ "expect", "", false },
	{ "expires", "", false },
	{ "from", "", false },
	{ "host", "", false },
	{ "if-match", "", false },
	{ "if-modified-since", "", false },
	{ "if-none-match", "", false },
	{ "if-range", "", false },
	{ "if-unmodified-since", "", false },
	{ "last-modified", "", false },
	{ "link", "", false },
	{ "location", "", false },
	{ "max-forwards", "", false },
	{ "proxy-authenticate", "", false },
	{ "proxy-authorization", "", false },
	{ "range", "", false },
	{ "referer", "", false },
	{ "refresh", "", false },
	{ "retry-after", "", false },
	{ "server", "", false },
	{ "set-cookie", "", false },
	{ "strict-transport-security", "", false },
	{ "transfer-encoding", "", false },
	{ "user-agent", "", false },
	{ "vary", "", false },
	{ "via", "", false },
	{ "www-authenticate", "", false },
}

// What a field's name is, without comparing it again: the static table's
// index of the first entry with that name (RFC 7541 Appendix A), or
// FIELD_TOKEN_NONE for a name no entry has. FIELD_TOKEN_UNKNOWN is never a
// token: it asks for this lookup.
field_token :: proc(name: string) -> u8 {
	_, index := static_find({ name = name })

	if index == 0 {
		return FIELD_TOKEN_NONE
	}

	return u8(index)
}

FIELD_TOKEN_UNKNOWN :: u8(0)
FIELD_TOKEN_NONE :: u8(255)

// What the decoder learns of a field as it reads it, kept with a dynamic
// entry so that a field indexed later is not looked at again: its name's
// token, and whether its name and value hold only the octets HTTP/2 allows
// (field_name_valid, field_value_valid). Every static entry is valid.
Field_Facts :: struct {
	token:                   u8,
	name_valid, value_valid: bool,
}

field_facts :: proc(field: Field) -> Field_Facts {
	return {
		token = field_token(field.name),
		name_valid = field_name_valid(field.name),
		value_valid = field_value_valid(field.value),
	}
}

// A field name HTTP/2 allows (RFC 9113 section 8.2.1): not empty, and after
// an optional leading ':' (a pseudo-header) one or more octets of
// FIELD_NAME_OCTETS.
field_name_valid :: proc(name: string) -> bool {
	rest := name[1:] if len(name) > 0 && name[0] == ':' else name

	if len(rest) == 0 {
		return false
	}

	for i in 0 ..< len(rest) {
		if !FIELD_NAME_OCTETS[rest[i]] {
			return false
		}
	}

	return true
}

// A field value HTTP/2 allows (RFC 9113 section 8.2.1): no octet of
// FIELD_VALUE_REFUSED, and no blank (SP, HTAB) at either end.
field_value_valid :: proc(value: string) -> bool {
	if len(value) == 0 {
		return true
	}

	if field_blank(value[0]) || field_blank(value[len(value) - 1]) {
		return false
	}

	for i in 0 ..< len(value) {
		if FIELD_VALUE_REFUSED[value[i]] {
			return false
		}
	}

	return true
}

field_blank :: proc(octet: u8) -> bool {
	return octet == ' ' || octet == '\t'
}

// A field name's octets after an optional leading ':': RFC 9110 tchar
// without the upper case letters RFC 9113 section 8.2.1 refuses.
@(rodata)
FIELD_NAME_OCTETS := [256]bool {
	'0' ..= '9' = true,
	'a' ..= 'z' = true,
	'!'         = true,
	'#'         = true,
	'$'         = true,
	'%'         = true,
	'&'         = true,
	'\''        = true,
	'*'         = true,
	'+'         = true,
	'-'         = true,
	'.'         = true,
	'^'         = true,
	'_'         = true,
	'`'         = true,
	'|'         = true,
	'~'         = true,
}

// The octets a field value may not hold (RFC 9113 section 8.2.1): the
// controls but HTAB, and DEL.
@(rodata)
FIELD_VALUE_REFUSED := [256]bool {
	0x00 ..= 0x08 = true,
	0x0a ..= 0x1f = true,
	0x7f          = true,
}

// The token of each static entry's name: the first index with that name.
@(rodata)
HPACK_STATIC_TOKENS := [STATIC_TABLE_SIZE]u8 {
	1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 8, 8, 8, 8, 15, 16, 17, 18, 19, 20,
	21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
	41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60,
	61,
}

// Static table lookup without scanning: name length selects a few candidates,
// then a string switch finds the name. Returns the first full (name and value)
// match and the first name match, exactly as a scan of indices 1..61 would.
static_find :: proc(field: Field) -> (full, name: u64) {
	switch len(field.name) {
	case 3:
		switch field.name {
		case "age":
			if field.value == "" {
				return 21, 21
			}

			return 0, 21
		case "via":
			if field.value == "" {
				return 60, 60
			}

			return 0, 60
		}
	case 4:
		switch field.name {
		case "date":
			if field.value == "" {
				return 33, 33
			}

			return 0, 33
		case "etag":
			if field.value == "" {
				return 34, 34
			}

			return 0, 34
		case "from":
			if field.value == "" {
				return 37, 37
			}

			return 0, 37
		case "host":
			if field.value == "" {
				return 38, 38
			}

			return 0, 38
		case "link":
			if field.value == "" {
				return 45, 45
			}

			return 0, 45
		case "vary":
			if field.value == "" {
				return 59, 59
			}

			return 0, 59
		}
	case 5:
		switch field.name {
		case ":path":
			switch field.value {
			case "/":
				return 4, 4
			case "/index.html":
				return 5, 4
			}

			return 0, 4
		case "allow":
			if field.value == "" {
				return 22, 22
			}

			return 0, 22
		case "range":
			if field.value == "" {
				return 50, 50
			}

			return 0, 50
		}
	case 6:
		switch field.name {
		case "accept":
			if field.value == "" {
				return 19, 19
			}

			return 0, 19
		case "cookie":
			if field.value == "" {
				return 32, 32
			}

			return 0, 32
		case "expect":
			if field.value == "" {
				return 35, 35
			}

			return 0, 35
		case "server":
			if field.value == "" {
				return 54, 54
			}

			return 0, 54
		}
	case 7:
		switch field.name {
		case ":method":
			switch field.value {
			case "GET":
				return 2, 2
			case "POST":
				return 3, 2
			}

			return 0, 2
		case ":scheme":
			switch field.value {
			case "http":
				return 6, 6
			case "https":
				return 7, 6
			}

			return 0, 6
		case ":status":
			switch field.value {
			case "200":
				return 8, 8
			case "204":
				return 9, 8
			case "206":
				return 10, 8
			case "304":
				return 11, 8
			case "400":
				return 12, 8
			case "404":
				return 13, 8
			case "500":
				return 14, 8
			}

			return 0, 8
		case "expires":
			if field.value == "" {
				return 36, 36
			}

			return 0, 36
		case "referer":
			if field.value == "" {
				return 51, 51
			}

			return 0, 51
		case "refresh":
			if field.value == "" {
				return 52, 52
			}

			return 0, 52
		}
	case 8:
		switch field.name {
		case "if-match":
			if field.value == "" {
				return 39, 39
			}

			return 0, 39
		case "if-range":
			if field.value == "" {
				return 42, 42
			}

			return 0, 42
		case "location":
			if field.value == "" {
				return 46, 46
			}

			return 0, 46
		}
	case 10:
		switch field.name {
		case ":authority":
			if field.value == "" {
				return 1, 1
			}

			return 0, 1
		case "set-cookie":
			if field.value == "" {
				return 55, 55
			}

			return 0, 55
		case "user-agent":
			if field.value == "" {
				return 58, 58
			}

			return 0, 58
		}
	case 11:
		switch field.name {
		case "retry-after":
			if field.value == "" {
				return 53, 53
			}

			return 0, 53
		}
	case 12:
		switch field.name {
		case "content-type":
			if field.value == "" {
				return 31, 31
			}

			return 0, 31
		case "max-forwards":
			if field.value == "" {
				return 47, 47
			}

			return 0, 47
		}
	case 13:
		switch field.name {
		case "accept-ranges":
			if field.value == "" {
				return 18, 18
			}

			return 0, 18
		case "authorization":
			if field.value == "" {
				return 23, 23
			}

			return 0, 23
		case "cache-control":
			if field.value == "" {
				return 24, 24
			}

			return 0, 24
		case "content-range":
			if field.value == "" {
				return 30, 30
			}

			return 0, 30
		case "if-none-match":
			if field.value == "" {
				return 41, 41
			}

			return 0, 41
		case "last-modified":
			if field.value == "" {
				return 44, 44
			}

			return 0, 44
		}
	case 14:
		switch field.name {
		case "accept-charset":
			if field.value == "" {
				return 15, 15
			}

			return 0, 15
		case "content-length":
			if field.value == "" {
				return 28, 28
			}

			return 0, 28
		}
	case 15:
		switch field.name {
		case "accept-encoding":
			if field.value == "gzip, deflate" {
				return 16, 16
			}

			return 0, 16
		case "accept-language":
			if field.value == "" {
				return 17, 17
			}

			return 0, 17
		}
	case 16:
		switch field.name {
		case "content-encoding":
			if field.value == "" {
				return 26, 26
			}

			return 0, 26
		case "content-language":
			if field.value == "" {
				return 27, 27
			}

			return 0, 27
		case "content-location":
			if field.value == "" {
				return 29, 29
			}

			return 0, 29
		case "www-authenticate":
			if field.value == "" {
				return 61, 61
			}

			return 0, 61
		}
	case 17:
		switch field.name {
		case "if-modified-since":
			if field.value == "" {
				return 40, 40
			}

			return 0, 40
		case "transfer-encoding":
			if field.value == "" {
				return 57, 57
			}

			return 0, 57
		}
	case 18:
		switch field.name {
		case "proxy-authenticate":
			if field.value == "" {
				return 48, 48
			}

			return 0, 48
		}
	case 19:
		switch field.name {
		case "content-disposition":
			if field.value == "" {
				return 25, 25
			}

			return 0, 25
		case "if-unmodified-since":
			if field.value == "" {
				return 43, 43
			}

			return 0, 43
		case "proxy-authorization":
			if field.value == "" {
				return 49, 49
			}

			return 0, 49
		}
	case 25:
		switch field.name {
		case "strict-transport-security":
			if field.value == "" {
				return 56, 56
			}

			return 0, 56
		}
	case 27:
		switch field.name {
		case "access-control-allow-origin":
			if field.value == "" {
				return 20, 20
			}

			return 0, 20
		}
	}

	return 0, 0
}
