package hpack

import "core:bytes"
import "core:mem"

STAGE_INITIAL :: 512

ENCODER_MAX_ENTRIES :: 32
ENCODER_MAX_OCTETS :: 3840
#assert(ENCODER_MAX_OCTETS == 15 * TABLE_INITIAL_BYTES)

Indexing :: enum {
	Incremental,
	Without,
}

Encoder :: struct {
	_self:            ^Encoder,
	_allocator:       mem.Allocator,
	_limits:          Limits,
	_table:           Table,
	_pending:         bool,
	_minimum, _final: u32,
}

encoder_init :: proc(
	e: ^Encoder,
	limits: Limits,
	initial_table_bytes: u32,
	allocator: mem.Allocator,
) -> Error {
	if e == nil { return .Invalid_Input }
	if e._self != nil { return .Invalid_Input }
	if e._table._self != nil { return .Invalid_Input }

	if error := limits_validate(limits); error != nil {
		return error
	}

	if initial_table_bytes > limits.table_bytes { return .Invalid_Config }

	if (limits.table_bytes > 0 || limits.encoded_block_bytes > 0) && allocator.procedure == nil {
		return .Invalid_Config
	}

	table: Table

	if error := table_init(&table, limits.table_bytes, allocator); error != nil {
		return error
	}

	_ = table_set_allowed(&table, initial_table_bytes)
	_ = table_set_max(&table, initial_table_bytes)
	table._self = nil
	e^ = {
		_self      = e,
		_allocator = allocator,
		_limits    = limits,
		_table     = table,
	}

	e._table._self = &e._table

	return {}
}

encoder_set_allowed :: proc(e: ^Encoder, size: u32) -> Error {
	if !encoder_owns(e) {
		return .Invalid_Input
	}

	chosen := min(size, e._table._capacity)

	if !e._pending {
		if chosen == e._table._maximum {
			return {}
		}

		e._pending = true
		e._minimum = chosen
	} else {
		e._minimum = min(e._minimum, chosen)
	}

	e._final = chosen

	return {}
}

encoder_encode :: proc(
	e: ^Encoder,
	dst: []u8,
	fields: []Field,
	use_huffman: bool = true,
	indexing: Indexing = .Incremental,
) -> (
	int,
	Error,
) {
	block: Encoder_Block
	size, error := encoder_draft(e, &block, dst, fields, use_huffman, indexing)

	if error != nil {
		return 0, error
	}

	encoder_block_commit(e, &block)
	return size, {}
}

encoder_draft :: proc(
	e: ^Encoder,
	block: ^Encoder_Block,
	dst: []u8,
	fields: []Field,
	use_huffman: bool,
	indexing: Indexing,
) -> (
	int,
	Error,
) {
	if !encoder_owns(e) { return 0, .Invalid_Input }
	if len(fields) > 0 && raw_data(fields) == nil { return 0, .Invalid_Input }
	if len(dst) > 0 && raw_data(dst) == nil { return 0, .Invalid_Input }

	if indexing != .Incremental && indexing != .Without {
		return 0, .Invalid_Config
	}

	if u64(len(fields)) > u64(e._limits.fields) {
		return 0, .Limit_Exceeded
	}

	if bytes.alias(dst, mem.byte_slice(raw_data(fields), len(fields) * size_of(Field))) {
		return 0, .Overlapping_Buffers
	}

	cost := u64(0)

	for field in fields {
		if len(field.name) > 0 && raw_data(field.name) == nil { return 0, .Invalid_Input }
		if len(field.value) > 0 && raw_data(field.value) == nil { return 0, .Invalid_Input }

		if u64(len(field.name)) > u64(e._limits.string_bytes) { return 0, .Limit_Exceeded }
		if u64(len(field.value)) > u64(e._limits.string_bytes) { return 0, .Limit_Exceeded }

		cost += u64(len(field.name)) + u64(len(field.value)) + 32

		if cost > u64(e._limits.decoded_field_bytes) {
			return 0, .Limit_Exceeded
		}

		if bytes.alias(dst, transmute([]u8)field.name) { return 0, .Overlapping_Buffers }
		if bytes.alias(dst, transmute([]u8)field.value) { return 0, .Overlapping_Buffers }
		if table_overlaps(&e._table, field.name) { return 0, .Overlapping_Buffers }
		if table_overlaps(&e._table, field.value) { return 0, .Overlapping_Buffers }
	}

	block^ = encoder_block_begin(e, fields)
	at := 0
	out := dst[:min(len(dst), int(e._limits.encoded_block_bytes))]

	if e._pending {
		if e._minimum < e._final {
			if error := encoder_integer(e, out, &at, u64(e._minimum), 5, 0x20); error != nil {
				return 0, error
			}

			encoder_block_shrink(block, e._minimum)
		}

		if error := encoder_integer(e, out, &at, u64(e._final), 5, 0x20); error != nil {
			return 0, error
		}

		encoder_block_shrink(block, e._final)
	}

	for field, number in fields {
		if !field.never_indexed && field.name == "content-length" {
			if error := encoder_integer(e, out, &at, STATIC_CONTENT_LENGTH, 4, 0); error != nil {
				return 0, error
			}

			if error := encoder_string(e, out, &at, field.value, use_huffman); error != nil {
				return 0, error
			}

			continue
		}

		full, name := encoder_find(block, field)

		if !field.never_indexed && indexing == .Incremental && full != 0 {
			if error := encoder_integer(e, out, &at, full, 7, 0x80); error != nil {
				return 0, error
			}

			continue
		}

		kept :=
			!field.never_indexed && indexing == .Incremental && encoder_block_holds(block, field)
		prefix, leading := u8(4), u8(0)

		if kept {
			prefix, leading = 6, 0x40
		} else if field.never_indexed {
			leading = 0x10
		}

		if error := encoder_integer(e, out, &at, name, prefix, leading); error != nil {
			return 0, error
		}

		if name == 0 {
			if error := encoder_string(e, out, &at, field.name, use_huffman); error != nil {
				return 0, error
			}
		}

		if error := encoder_string(e, out, &at, field.value, use_huffman); error != nil {
			return 0, error
		}

		if kept {
			encoder_block_add(block, number)
		}
	}

	return at, {}
}

Encoder_Block :: struct {
	table:         ^Table,
	fields:        []Field,
	kept:          int,
	size, maximum: u32,
	first, count:  int,
	added:         [ENCODER_MAX_ENTRIES]u16,
}

encoder_block_begin :: proc(e: ^Encoder, fields: []Field) -> Encoder_Block {
	assert(len(fields) <= int(max(u16)), "the number of a field fits its place")
	return {
		table   = &e._table,
		fields  = fields,
		kept    = e._table._count,
		size    = e._table._logical,
		maximum = e._table._maximum,
	}
}

encoder_block_field :: proc(b: ^Encoder_Block, position: int) -> Field {
	assert(position >= 0 && position < b.count)
	return b.fields[b.added[(b.first + b.count - 1 - position) % len(b.added)]]
}

encoder_block_evict :: proc(b: ^Encoder_Block) {
	if b.kept > 0 {
		b.kept -= 1
		entry := b.table._entries[table_slot(b.table, b.kept)]
		b.size -= entry.name_size + entry.value_size + 32
		return
	}

	field := encoder_block_field(b, b.count - 1)
	b.size -= u32(len(field.name) + len(field.value) + 32)
	b.first = (b.first + 1) % len(b.added)
	b.count -= 1
}

encoder_block_shrink :: proc(b: ^Encoder_Block, maximum: u32) {
	b.maximum = maximum

	for b.size > maximum {
		encoder_block_evict(b)
	}
}

encoder_block_holds :: proc(b: ^Encoder_Block, field: Field) -> bool {
	octets := len(field.name) + len(field.value)

	return octets <= ENCODER_MAX_OCTETS && octets + 32 <= int(b.maximum)
}

encoder_block_add :: proc(b: ^Encoder_Block, number: int) {
	field := b.fields[number]
	octets := len(field.name) + len(field.value)
	assert(encoder_block_holds(b, field))

	for !encoder_block_fits(b, octets) {
		encoder_block_evict(b)
	}

	b.added[(b.first + b.count) % len(b.added)] = u16(number)
	b.count += 1
	b.size += u32(octets + 32)
}

encoder_block_fits :: proc(b: ^Encoder_Block, octets: int) -> bool {
	entries := b.kept + b.count
	held := int(b.size) - 32 * entries

	return entries < ENCODER_MAX_ENTRIES &&
		int(b.size) + octets + 32 <= int(b.maximum) &&
		held + octets <= ENCODER_MAX_OCTETS
}

encoder_block_commit :: proc(e: ^Encoder, b: ^Encoder_Block) {
	table := &e._table

	for table._count > b.kept {
		table_evict_last(table)
	}

	if e._pending {
		table._allowed, table._maximum = e._final, e._final
		e._pending = false
	}

	for position := b.count - 1; position >= 0; position -= 1 {
		error := table_insert(table, encoder_block_field(b, position))

		if error != nil {
			_, refused := error.(mem.Allocator_Error)
			assert(refused, "a field that was written can be kept")
			table_empty(table)
		}
	}
}

encoder_destroy :: proc(e: ^Encoder) {
	if !encoder_owns(e) {
		return
	}

	allocator, table := e._allocator, e._table
	e^ = {}
	block_free(
		allocator,
		mem.byte_slice(raw_data(table._entries), len(table._entries) * size_of(Table_Entry)),
	)
	block_free(allocator, table._storage)
}

encoder_owns :: proc(e: ^Encoder) -> bool { return e != nil && e._self == e }

decoder_reserve :: proc(d: ^Decoder) -> Error {
	if !decoder_owns(d) {
		return .Invalid_Input
	}

	return table_reserve(&d._table)
}

encoder_find :: proc(b: ^Encoder_Block, field: Field) -> (full, name: u64) {
	full, name = static_find(field)

	if full != 0 {
		return
	}

	for position in 0 ..< b.count {
		added := encoder_block_field(b, position)

		if added.name != field.name {
			continue
		}

		index := STATIC_TABLE_SIZE + 1 + u64(position)

		if name == 0 {
			name = index
		}

		if added.value == field.value {
			return index, name
		}
	}

	kept_full, kept_name := table_find(b.table, field, b.kept)

	if kept_full != 0 {
		full = kept_full + u64(b.count)
	}

	if name == 0 && kept_name != 0 {
		name = kept_name + u64(b.count)
	}

	return
}

encoder_integer :: proc(
	e: ^Encoder,
	out: []u8,
	at: ^int,
	value: u64,
	prefix, leading: u8,
) -> Error {
	size, _ := integer_encoded_size(value, prefix)

	if size > int(e._limits.integer_octets) {
		return .Limit_Exceeded
	}

	if size > len(out) - at^ {
		return encoder_short(e, out)
	}

	written, error := integer_encode(out[at^:], value, prefix, leading)

	if error != nil {
		return error
	}

	at^ += written

	return {}
}

encoder_string :: proc(e: ^Encoder, out: []u8, at: ^int, value: string, huffman: bool) -> Error {
	written, error := string_encode_valid(out[at^:], value, huffman, e._limits)

	if error == .Destination_Undersized {
		return encoder_short(e, out)
	}

	if error != nil {
		return error
	}

	at^ += written

	return {}
}

encoder_short :: proc(e: ^Encoder, out: []u8) -> Error {
	if len(out) >= int(e._limits.encoded_block_bytes) {
		return .Limit_Exceeded
	}

	return .Destination_Undersized
}

Field_Section :: struct {
	_self:         ^Field_Section,
	_allocator:    mem.Allocator,
	_storage:      []u8,
	_fields:       []Field,
	_tokens:       []u8,
	_limits:       Limits,
	_count, _used: int,
	_size:         int,
	_ready, _busy: bool,
	_malformed:    bool,
}

section_init :: proc(s: ^Field_Section, limits: Limits, allocator: mem.Allocator) -> Error {
	if s == nil || s._self != nil || s._storage != nil || s._fields != nil {
		return .Invalid_Input
	}

	if error := limits_validate(limits); error != nil {
		return error
	}

	if (limits.decoded_field_bytes > 0 || limits.fields > 0) && allocator.procedure == nil {
		return .Invalid_Config
	}

	storage, allocation := block_allocate(allocator, int(limits.decoded_field_bytes), align_of(u8))

	if allocation != nil {
		return allocation
	}

	metadata, metadata_error := block_allocate(
		allocator,
		section_metadata_bytes(int(limits.fields)),
		align_of(Field),
	)

	if metadata_error != nil {
		block_free(allocator, storage)
		return metadata_error
	}

	fields: []Field
	tokens: []u8

	if len(metadata) > 0 {
		count := int(limits.fields)
		fields = (cast([^]Field)raw_data(metadata))[:count]
		tokens = metadata[count * size_of(Field):][:count]
	}

	s^ = {
		_self      = s,
		_allocator = allocator,
		_storage   = storage,
		_fields    = fields,
		_tokens    = tokens,
		_limits    = limits,
	}

	return {}
}

section_reset :: proc(s: ^Field_Section) -> Error {
	if !section_owns(s) || s._busy {
		return .Invalid_Input
	}

	section_clear(s)

	return {}
}

section_fields :: proc(s: ^Field_Section) -> ([]Field, bool) {
	if !section_owns(s) || !s._ready || s._busy {
		return nil, false
	}

	return s._fields[:s._count], true
}

section_well_formed :: proc(s: ^Field_Section) -> bool {
	return section_owns(s) && s._ready && !s._busy && !s._malformed
}

section_tokens :: proc(s: ^Field_Section) -> ([]u8, bool) {
	if !section_owns(s) || !s._ready || s._busy {
		return nil, false
	}

	return s._tokens[:s._count], true
}

section_metadata_bytes :: proc(count: int) -> int {
	return count * (size_of(Field) + 1)
}

section_release :: proc(s: ^Field_Section) -> Error {
	if !section_owns(s) || s._busy {
		return .Invalid_Input
	}

	mem.zero_explicit(raw_data(s._storage), s._used)
	section_destroy(s)
	return {}
}

section_bytes_used :: proc(s: ^Field_Section) -> int {
	return s._used if section_owns(s) else 0
}

section_borrowed_bytes :: proc(limits: Limits) -> int {
	storage := (int(limits.decoded_field_bytes) + 15) &~ 15

	return storage + section_metadata_bytes(int(limits.fields))
}

section_init_borrowed :: proc(s: ^Field_Section, limits: Limits, buffer: []u8) -> Error {
	if s == nil || s._self != nil || s._storage != nil || s._fields != nil {
		return .Invalid_Input
	}

	if error := limits_validate(limits); error != nil {
		return error
	}

	if len(buffer) < section_borrowed_bytes(limits) {
		return .Invalid_Config
	}

	at := (int(limits.decoded_field_bytes) + 15) &~ 15
	count := int(limits.fields)
	metadata := buffer[at:][:section_metadata_bytes(count)]
	mem.zero_slice(metadata)
	s^ = {
		_self    = s,
		_storage = buffer[:limits.decoded_field_bytes],
		_fields  = (cast([^]Field)raw_data(metadata))[:count],
		_tokens  = metadata[count * size_of(Field):][:count],
		_limits  = limits,
	}

	return {}
}

section_destroy :: proc(s: ^Field_Section) {
	if !section_owns(s) || s._busy {
		return
	}

	storage, metadata, allocator :=
		s._storage, mem.byte_slice(
			raw_data(s._fields),
			section_metadata_bytes(len(s._fields)),
		), s._allocator
	s^ = {}
	if allocator.procedure == nil do return
	block_free(allocator, metadata)
	block_free(allocator, storage)
}

Block_Status :: enum {
	Need_Input,
	Yield,
	Ready,
	Failed,
}

Block_Result :: struct {
	status:    Block_Status,
	consumed:  int,
	work_used: u32,
	error:     Error,
	oversized: bool,
}

Decoder :: struct {
	_self:                                  ^Decoder,
	_allocator:                             mem.Allocator,
	_limits:                                Limits,
	_table:                                 Table,
	_wire:                                  []u8,
	_input:                                 []u8,
	_section:                               ^Field_Section,
	_used, _at:                             int,
	_active, _end, _poisoned, _fields_seen: bool,
	_required, _discard:                    bool,
	_required_min:                          u32,
	_updates:                               u8,
	_copied:                                u64,
	_lookups:                               u64,
}

decoder_init :: proc(
	d: ^Decoder,
	limits: Limits,
	initial_table_bytes: u32,
	allocator: mem.Allocator,
) -> Error {
	if d == nil || d._self != nil || d._table._self != nil || d._wire != nil {
		return .Invalid_Input
	}

	if error := limits_validate(limits); error != nil {
		return error
	}

	if initial_table_bytes > limits.table_bytes { return .Invalid_Config }

	if (limits.table_bytes > 0 || limits.encoded_block_bytes > 0) && allocator.procedure == nil {
		return .Invalid_Config
	}

	wire, allocation := block_allocate(
		allocator,
		min(STAGE_INITIAL, int(limits.encoded_block_bytes)),
		align_of(u8),
	)

	if allocation != nil {
		return allocation
	}

	table: Table

	if error := table_init(&table, limits.table_bytes, allocator); error != nil {
		block_free(allocator, wire)
		return error
	}

	_ = table_set_allowed(&table, initial_table_bytes)
	_ = table_set_max(&table, initial_table_bytes)
	table._self = nil
	d^ = {
		_self      = d,
		_allocator = allocator,
		_limits    = limits,
		_wire      = wire,
		_table     = table,
	}

	d._table._self = &d._table

	return {}
}

decoder_set_allowed :: proc(d: ^Decoder, size: u32) -> Error {
	if !decoder_owns(d) || d._active {
		return .Invalid_Input
	}

	if d._poisoned {
		return .Poisoned
	}

	if size > d._table._capacity {
		return .Invalid_Table_Update
	}

	if size < d._table._maximum {
		if !d._required || size < d._required_min {
			d._required_min = size
		}

		d._required = true
	}

	return table_set_allowed(&d._table, size)
}

decoder_begin :: proc(d: ^Decoder, s: ^Field_Section) -> Error {
	if !decoder_owns(d) { return .Invalid_Input }
	if d._active { return .Invalid_Input }
	if !section_owns(s) { return .Invalid_Input }
	if s._busy { return .Invalid_Input }
	if s._ready { return .Invalid_Input }
	if s._count != 0 { return .Invalid_Input }
	if s._used != 0 { return .Invalid_Input }

	if d._poisoned {
		return .Poisoned
	}

	if s._limits.fields < d._limits.fields { return .Invalid_Config }
	if s._limits.decoded_field_bytes < d._limits.decoded_field_bytes { return .Invalid_Config }

	d._section = s
	s._busy = true
	d._used, d._at = 0, 0
	d._input = nil
	d._active = true
	d._end = false
	d._fields_seen = false
	d._discard = false
	d._updates = 0
	d._copied = 0

	return {}
}

decoder_feed :: proc(d: ^Decoder, src: []u8, end: bool, work: u32) -> Block_Result {
	if !decoder_owns(d) {
		return { status = .Failed, error = .Invalid_Input }
	}

	if d._poisoned {
		return { status = .Failed, error = .Poisoned }
	}

	if !d._active || d._end && len(src) > 0 {
		return { status = .Failed, error = .Invalid_Input }
	}

	if len(src) > 0 && raw_data(src) == nil {
		return { status = .Failed, error = .Invalid_Input }
	}

	s := d._section

	if bytes.alias(src, d._wire) { return { status = .Failed, error = .Overlapping_Buffers } }
	if bytes.alias(src, s._storage) { return { status = .Failed, error = .Overlapping_Buffers } }

	metadata := mem.byte_slice(raw_data(s._fields), section_metadata_bytes(len(s._fields)))

	if bytes.alias(src, metadata) {
		return { status = .Failed, error = .Overlapping_Buffers }
	}

	result := Block_Result {
		status = .Yield,
	}

	if !d._end {
		amount := min(len(src), int(work))
		whole :=
			end &&
			d._used == 0 &&
			amount == len(src) &&
			amount <= int(d._limits.encoded_block_bytes)

		if whole {
			d._input = src
			d._used = amount
		} else {
			if amount > len(d._wire) - d._used {
				if error := decoder_wire_grow(d, d._used + amount); error != nil {
					return decoder_fail(d, error, 0, 0)
				}
			}

			copy(d._wire[d._used:d._used + amount], src[:amount])
			d._used += amount
		}

		result.consumed = amount
		result.work_used = u32(amount)

		if amount < len(src) {
			return result
		}

		if !end {
			result.status = .Need_Input
			return result
		}

		d._end = true
	}

	for d._at < d._used && result.work_used < work {
		if error := decoder_token(d); error != nil {
			return decoder_fail(d, error, result.consumed, result.work_used + 1)
		}

		result.work_used += 1
	}

	if d._at < d._used {
		if d._input != nil {
			if error := decoder_input_keep(d); error != nil {
				return decoder_fail(d, error, result.consumed, result.work_used)
			}
		}

		return result
	}

	d._input = nil

	if d._required {
		return decoder_fail(d, .Invalid_Table_Update, result.consumed, result.work_used)
	}

	if d._discard {
		s._used, s._size = 0, 0
	}

	s._ready = true
	s._busy = false
	d._section = nil
	d._active = false
	result.status = .Ready
	result.oversized = d._discard
	decoder_wire_settle(d)

	return result
}

decoder_wire_grow :: proc(d: ^Decoder, need: int) -> Error {
	limit := int(d._limits.encoded_block_bytes)

	if need > limit {
		return .Limit_Exceeded
	}

	size := grown_size(STAGE_INITIAL, need)
	wire, allocation := block_allocate(d._allocator, min(size, limit), align_of(u8))

	if allocation != nil {
		return allocation
	}

	copy(wire, d._wire[:d._used])
	block_free(d._allocator, d._wire)
	d._wire = wire
	return {}
}

decoder_input_keep :: proc(d: ^Decoder) -> Error {
	rest := d._input[d._at:d._used]
	d._input = nil
	d._used, d._at = 0, 0

	if len(rest) > len(d._wire) {
		if error := decoder_wire_grow(d, len(rest)); error != nil {
			return error
		}
	}

	d._used = copy(d._wire, rest)

	return {}
}

decoder_block :: proc(d: ^Decoder) -> []u8 {
	return d._input if d._input != nil else d._wire
}

decoder_wire_settle :: proc(d: ^Decoder) {
	if len(d._wire) <= STAGE_INITIAL {
		return
	}

	wire, allocation := block_allocate(d._allocator, STAGE_INITIAL, align_of(u8))

	if allocation != nil {
		return
	}

	block_free(d._allocator, d._wire)
	d._wire = wire
}

decoder_abort :: proc(d: ^Decoder) {
	if decoder_owns(d) && d._active {
		_ = decoder_fail(d, .Poisoned, 0, 0)
	}
}

decoder_destroy :: proc(d: ^Decoder) {
	if !decoder_owns(d) {
		return
	}

	if d._active {
		section_clear(d._section)
		d._section._busy = false
	}

	wire, storage, metadata, allocator :=
		d._wire,
		d._table._storage,
		mem.byte_slice(raw_data(d._table._entries), len(d._table._entries) * size_of(Table_Entry)),
		d._allocator
	d^ = {}
	block_free(allocator, metadata)
	block_free(allocator, storage)
	block_free(allocator, wire)
}

decoder_token :: proc(d: ^Decoder) -> Error {
	copied := d._copied
	oversized, error := decoder_token_apply(d)

	if !oversized {
		return error
	}

	d._discard = true
	d._copied = copied
	section_clear(d._section)
	oversized, error = decoder_token_apply(d)

	if oversized {
		return .Limit_Exceeded
	}

	return error
}

decoder_string :: proc(
	dst,
	src: []u8,
	limits: Limits,
) -> (value: string, consumed: int, fits: bool, error: Error) {
	wire_size, prefix_size, measured := integer_decode(
		src,
		7,
		u64(limits.encoded_block_bytes),
		limits.integer_octets,
	)

	if measured != nil {
		return "", 0, false, measured
	}

	if wire_size > u64(len(src) - prefix_size) {
		return "", 0, false, .Need_Input
	}

	total := prefix_size + int(wire_size)
	assert(u64(total) <= u64(limits.encoded_block_bytes))
	payload := src[prefix_size:total]

	if src[0] & 0x80 == 0 {
		if u64(len(payload)) > u64(limits.string_bytes) || len(payload) > len(dst) {
			return "", total, false, {}
		}

		if bytes.alias(dst[:len(payload)], src) {
			return "", 0, false, .Overlapping_Buffers
		}

		copy(dst, payload)
		return string(dst[:len(payload)]), total, true, {}
	}

	if bytes.alias(dst[:min(len(dst), huffman_decoded_bound(len(payload)))], src) {
		return "", 0, false, .Overlapping_Buffers
	}

	size, failure := huffman_decode_run(dst, payload, limits.string_bytes, true)

	if failure == .Limit_Exceeded {
		return "", total, false, {}
	}

	if failure != nil {
		return "", 0, false, failure
	}

	if size > len(dst) {
		return "", total, false, {}
	}

	return string(dst[:size]), total, true, {}
}

huffman_decoded_bound :: proc(size: int) -> int {
	return size * 8 / 5
}

decoder_token_apply :: proc(d: ^Decoder) -> (oversized: bool, error: Error) {
	src := decoder_block(d)[d._at:d._used]
	first := src[0]

	if first & 0xe0 == 0x20 {
		if d._fields_seen || d._updates >= 2 {
			return false, .Invalid_Table_Update
		}

		size, count, failure := integer_decode(src, 5, max(u64), d._limits.integer_octets)

		if failure != nil {
			return false, block_complete_error(failure)
		}

		if size > u64(d._table._allowed) || d._required && size > u64(d._required_min) {
			return false, .Invalid_Table_Update
		}

		if failure = table_set_max(&d._table, u32(size)); failure != nil {
			return false, failure
		}

		d._required = false
		d._updates += 1
		d._at += count
		return false, {}
	}

	if d._required {
		return false, .Invalid_Table_Update
	}

	d._fields_seen = true
	s := d._section

	if d._discard {
		s._used = 0
	}

	if first & 0x80 != 0 {
		index, count, failure := integer_decode(src, 7, max(u64), d._limits.integer_octets)

		if failure != nil {
			return false, block_complete_error(failure)
		}

		if d._discard {
			if _, found := table_ref(&d._table, index); !found {
				return false, .Invalid_Index
			}

		} else if full, appended := decoder_append(d, index); appended != nil {
			return full, appended
		}

		d._at += count
		return false, {}
	}

	prefix := u8(4)
	incremental := first & 0x40 != 0

	if incremental {
		prefix = 6
	}

	index, at, failure := integer_decode(src, prefix, max(u64), d._limits.integer_octets)

	if failure != nil {
		return false, block_complete_error(failure)
	}

	used := s._used
	held := true
	name: string
	facts := Field_Facts {
		token       = FIELD_TOKEN_NONE,
		name_valid  = true,
		value_valid = true,
	}

	size_floor := 0

	if index != 0 {
		ref, found := table_ref(&d._table, index)

		if !found {
			return false, .Invalid_Index
		}

		size_floor = ref.name_size
		facts.token, facts.name_valid = ref.facts.token, ref.facts.name_valid
		unheld :=
			u64(ref.name_size) > u64(d._limits.string_bytes) ||
			!ref.static && ref.name_size > len(s._storage) - used

		if unheld {
			if !d._discard {
				return true, .Limit_Exceeded
			}

			held = false
		} else if ref.static {
			name = ref.name
		} else {
			if !decoder_charge(d, ref.name_size) {
				return false, .Limit_Exceeded
			}

			copied := s._storage[used:][:ref.name_size]
			table_read(&d._table, ref.offset, copied)
			name = string(copied)
			used += ref.name_size
		}

	} else {
		value, count, fits, name_error := decoder_string(s._storage[used:], src[at:], d._limits)

		if name_error != nil {
			return false, block_complete_error(name_error)
		}

		if !fits && !d._discard {
			return true, .Limit_Exceeded
		}

		if !decoder_charge(d, len(value)) {
			return false, .Limit_Exceeded
		}

		size_floor = len(value) if fits else decoder_unheld_floor(d, len(s._storage) - used)
		held &&= fits
		name = value
		at += count
		used += len(value)

		if fits {
			facts.token = field_token(name)
			facts.name_valid = field_name_valid(name)
			d._lookups += 1
		}
	}

	value, count, fits, value_error := decoder_string(s._storage[used:], src[at:], d._limits)

	if value_error != nil {
		return false, block_complete_error(value_error)
	}

	if !fits && !d._discard {
		return true, .Limit_Exceeded
	}

	if !decoder_charge(d, len(value)) {
		return false, .Limit_Exceeded
	}

	size_floor += len(value) if fits else decoder_unheld_floor(d, len(s._storage) - used)
	held &&= fits
	at += count
	used += len(value)

	if fits {
		facts.value_valid = field_value_valid(value)
	}

	field := Field {
		name          = name,
		value         = value,
		never_indexed = !incremental && first & 0x10 != 0,
	}

	if !d._discard {
		size := s._size + len(name) + len(value)
		cost := u64(size) + u64(s._count + 1) * 32

		if s._count >= int(d._limits.fields) || cost > u64(d._limits.decoded_field_bytes) {
			return true, .Limit_Exceeded
		}

		s._used, s._size = used, size
		section_append(s, field, facts)
	}

	if incremental {
		if !held {
			if u64(size_floor) + 32 <= u64(d._table._maximum) {
				return false, .Limit_Exceeded
			}

			table_empty(&d._table)
		} else if !decoder_charge(d, len(name) + len(value)) {
			return false, .Limit_Exceeded
		} else if failure = table_insert(&d._table, field, facts); failure != nil {
			return false, failure
		}
	}

	d._at += at

	return false, {}
}

decoder_unheld_floor :: proc(d: ^Decoder, capacity: int) -> int {
	return min(int(d._limits.string_bytes), capacity) + 1
}

decoder_append :: proc(d: ^Decoder, index: u64) -> (oversized: bool, error: Error) {
	s := d._section
	ref, found := table_ref(&d._table, index)

	if !found {
		return false, .Invalid_Index
	}

	size := ref.name_size + ref.value_size

	if s._count >= int(d._limits.fields) { return true, .Limit_Exceeded }

	if u64(s._size) + u64(size) + u64(s._count + 1) * 32 > u64(d._limits.decoded_field_bytes) {
		return true, .Limit_Exceeded
	}

	if u64(ref.name_size) > u64(d._limits.string_bytes) { return true, .Limit_Exceeded }
	if u64(ref.value_size) > u64(d._limits.string_bytes) { return true, .Limit_Exceeded }

	field := Field {
		name  = ref.name,
		value = ref.value,
	}

	if !ref.static {
		if !decoder_charge(d, size) {
			return false, .Limit_Exceeded
		}

		copied := s._storage[s._used:][:size]
		table_read(&d._table, ref.offset, copied)
		field = { name = string(copied[:ref.name_size]), value = string(copied[ref.name_size:]) }
		s._used += size
	}

	s._size += size
	section_append(s, field, ref.facts)

	return false, {}
}

section_append :: #force_inline proc(s: ^Field_Section, field: Field, facts: Field_Facts) {
	s._fields[s._count] = field
	s._tokens[s._count] = facts.token
	s._malformed ||= !facts.name_valid || !facts.value_valid
	s._count += 1
}

decoder_copy_budget :: proc(l: Limits) -> u64 {
	if l.copied_bytes != 0 {
		return u64(l.copied_bytes)
	}

	return 4 * (u64(l.encoded_block_bytes) + u64(l.decoded_field_bytes))
}

decoder_charge :: proc(d: ^Decoder, size: int) -> bool {
	if d._copied + u64(size) > decoder_copy_budget(d._limits) {
		return false
	}

	d._copied += u64(size)

	return true
}

decoder_fail :: proc(d: ^Decoder, error: Error, consumed: int, work: u32) -> Block_Result {
	if d._section != nil {
		section_clear(d._section)
		d._section._busy = false
	}

	d._section = nil
	d._input = nil
	d._active = false
	d._poisoned = true

	return { status = .Failed, consumed = consumed, work_used = work, error = error }
}

block_complete_error :: proc(error: Error) -> Error {
	if error == .Need_Input {
		return .Invalid_Input
	}

	if error == .Destination_Undersized {
		return .Limit_Exceeded
	}

	return error
}

section_owns :: proc(s: ^Field_Section) -> bool { return s != nil && s._self == s }
section_clear :: proc(s: ^Field_Section) {
	for &field in s._fields[:s._count] {
		field = {}
	}

	s._count, s._used, s._size = 0, 0, 0
	s._ready = false
	s._malformed = false
}

decoder_owns :: proc(d: ^Decoder) -> bool { return d != nil && d._self == d }
block_allocate :: proc(
	allocator: mem.Allocator,
	size,
	alignment: int,
) -> ([]u8, mem.Allocator_Error) {
	if size == 0 {
		return nil, nil
	}

	return table_allocate_exact(allocator, size, alignment)
}

block_free :: proc(allocator: mem.Allocator, storage: []u8, location := #caller_location) {
	if raw_data(storage) != nil {
		_, _ = allocator.procedure(
			allocator.data,
			.Free,
			0,
			0,
			raw_data(storage),
			len(storage),
			location,
		)
	}
}

integer_encoded_size :: proc(value: u64, prefix_bits: u8) -> (int, Error) {
	if prefix_bits < 1 || prefix_bits > 8 {
		return 0, .Invalid_Config
	}

	prefix_max := (u64(1) << uint(prefix_bits)) - 1

	if value < prefix_max {
		return 1, {}
	}

	remaining := value - prefix_max
	size := 2

	for remaining >= 128 {
		remaining >>= 7
		size += 1
	}

	return size, {}
}

integer_encode :: proc(
	dst: []u8,
	value: u64,
	prefix_bits: u8,
	leading: u8,
) -> (written: int, error: Error) {
	size, validation := integer_encoded_size(value, prefix_bits)

	if validation != nil {
		return 0, validation
	}

	prefix_max := (u64(1) << uint(prefix_bits)) - 1

	if u64(leading) & prefix_max != 0 {
		return 0, .Invalid_Config
	}

	if len(dst) < size {
		return 0, .Destination_Undersized
	}

	if value < prefix_max {
		dst[0] = leading | u8(value)
		return 1, {}
	}

	dst[0] = leading | u8(prefix_max)
	remaining := value - prefix_max
	at := 1

	for remaining >= 128 {
		dst[at] = u8(remaining & 0x7f) | 0x80
		at += 1
		remaining >>= 7
	}

	dst[at] = u8(remaining)

	return at + 1, {}
}

integer_decode :: proc(
	src: []u8,
	prefix_bits: u8,
	max_value: u64,
	max_octets: u8 = 11,
) -> (
	value: u64,
	consumed: int,
	error: Error,
) {
	if prefix_bits < 1 || prefix_bits > 8 || max_octets < 1 || max_octets > MAX_INTEGER_OCTETS {
		return 0, 0, .Invalid_Config
	}

	if len(src) == 0 {
		return 0, 0, .Need_Input
	}

	prefix_max := (u64(1) << uint(prefix_bits)) - 1
	result := u64(src[0]) & prefix_max

	if result > max_value {
		return 0, 0, .Limit_Exceeded
	}

	if result < prefix_max {
		return result, 1, {}
	}

	at, shift := 1, uint(0)

	for {
		if at >= int(max_octets) {
			return 0, 0, .Limit_Exceeded
		}

		if at >= len(src) {
			return 0, 0, .Need_Input
		}

		payload := u64(src[at] & 0x7f)

		if shift >= 64 || payload > (max(u64) - result) >> shift {
			return 0, 0, .Integer_Overflow
		}

		result += payload << shift

		if result > max_value {
			return 0, 0, .Limit_Exceeded
		}

		at += 1

		if src[at - 1] & 0x80 == 0 {
			return result, at, {}
		}

		shift += 7
	}
}

string_encode :: proc(
	dst: []u8,
	value: string,
	use_huffman: bool,
	limits: Limits = DEFAULT_LIMITS,
) -> (int, Error) {
	if error := limits_validate(limits); error != nil {
		return 0, error
	}

	return string_encode_valid(dst, value, use_huffman, limits)
}

string_encode_valid :: proc(
	dst: []u8,
	value: string,
	use_huffman: bool,
	limits: Limits,
) -> (int, Error) {
	src := transmute([]u8)value

	if u64(len(src)) > u64(limits.string_bytes) {
		return 0, .Limit_Exceeded
	}

	payload_size := len(src)

	if use_huffman {
		size, error := huffman_encoded_size(src, limits.string_bytes)

		if error != nil {
			return 0, error
		}

		payload_size = size
	}

	prefix_size, error := integer_encoded_size(u64(payload_size), 7)

	if error != nil {
		return 0, error
	}

	if prefix_size > int(limits.integer_octets) { return 0, .Limit_Exceeded }

	if u64(prefix_size) + u64(payload_size) > u64(limits.encoded_block_bytes) {
		return 0, .Limit_Exceeded
	}

	total := prefix_size + payload_size

	if len(dst) < total {
		return 0, .Destination_Undersized
	}

	if bytes.alias(dst[:total], src) {
		return 0, .Overlapping_Buffers
	}

	_, prefix_error :=
		integer_encode(dst[:prefix_size], u64(payload_size), 7, 0x80 if use_huffman else 0)
	assert(prefix_error == nil)

	if use_huffman {
		written := huffman_encode_write(dst[prefix_size:total], src)
		assert(written == payload_size)
	} else {
		copy(dst[prefix_size:total], src)
	}

	return total, {}
}

string_decode :: proc(
	dst, src: []u8,
	limits: Limits = DEFAULT_LIMITS,
) -> (
	value: string,
	consumed: int,
	error: Error,
) {
	if validation := limits_validate(limits); validation != nil {
		return "", 0, validation
	}

	return string_decode_valid(dst, src, limits)
}

string_decode_valid :: proc(
	dst,
	src: []u8,
	limits: Limits,
) -> (value: string, consumed: int, error: Error) {
	wire_size, prefix_size, decoded := integer_decode(
		src,
		7,
		u64(limits.encoded_block_bytes),
		limits.integer_octets,
	)

	if decoded != nil {
		return "", 0, decoded
	}

	if wire_size + u64(prefix_size) > u64(limits.encoded_block_bytes) {
		return "", 0, .Limit_Exceeded
	}

	if wire_size > u64(len(src) - prefix_size) {
		return "", 0, .Need_Input
	}

	total := prefix_size + int(wire_size)
	payload := src[prefix_size:total]
	huffman := src[0] & 0x80 != 0
	plain_size := len(payload)

	if huffman {
		size, validation := huffman_decoded_size(payload, limits.string_bytes)

		if validation != nil {
			return "", 0, validation
		}

		plain_size = size
	} else if u64(plain_size) > u64(limits.string_bytes) {
		return "", 0, .Limit_Exceeded
	}

	if len(dst) < plain_size {
		return "", 0, .Destination_Undersized
	}

	if bytes.alias(dst[:plain_size], src) {
		return "", 0, .Overlapping_Buffers
	}

	if huffman {
		huffman_decode_write(dst[:plain_size], payload)
	} else {
		copy(dst[:plain_size], payload)
	}

	return string(dst[:plain_size]), total, {}
}

Field :: struct {
	name, value:   string,
	never_indexed: bool,
}

HPACK_Error :: enum {
	None,
	Need_Input,
	Invalid_Config,
	Invalid_Input,
	Destination_Undersized,
	Overlapping_Buffers,
	Integer_Overflow,
	Limit_Exceeded,
	Invalid_Huffman,
	Invalid_Index,
	Invalid_Table_Update,
	Poisoned,
}

Error :: union #shared_nil {
	HPACK_Error,
	mem.Allocator_Error,
}

MAX_TABLE_BYTES :: u32(1 << 20)
MAX_ENCODED_BLOCK_BYTES :: u32(1 << 20)
MAX_DECODED_FIELD_BYTES :: u32(1 << 20)
MAX_STRING_BYTES :: u32(1 << 20)
MAX_FIELDS :: u32(4096)
MAX_INTEGER_OCTETS :: u8(11)

Limits :: struct {
	table_bytes:         u32,
	encoded_block_bytes: u32,
	decoded_field_bytes: u32,
	fields:              u32,
	string_bytes:        u32,
	copied_bytes:        u32,
	integer_octets:      u8,
}

DEFAULT_LIMITS :: Limits {
	table_bytes         = 4096,
	encoded_block_bytes = 64 * 1024,
	decoded_field_bytes = 64 * 1024,
	fields              = 128,
	string_bytes        = 16 * 1024,
	integer_octets      = MAX_INTEGER_OCTETS,
}

limits_validate :: proc(limits: Limits) -> Error {
	if limits.table_bytes > MAX_TABLE_BYTES { return .Invalid_Config }
	if limits.encoded_block_bytes > MAX_ENCODED_BLOCK_BYTES { return .Invalid_Config }
	if limits.decoded_field_bytes > MAX_DECODED_FIELD_BYTES { return .Invalid_Config }
	if limits.fields > MAX_FIELDS { return .Invalid_Config }
	if limits.string_bytes > MAX_STRING_BYTES { return .Invalid_Config }
	if limits.integer_octets == 0 { return .Invalid_Config }
	if limits.integer_octets > MAX_INTEGER_OCTETS { return .Invalid_Config }

	return {}
}

huffman_encoded_size :: proc(src: []u8, limit: u32) -> (int, Error) {
	if limit > MAX_STRING_BYTES {
		return 0, .Invalid_Config
	}

	if u64(len(src)) > u64(limit) {
		return 0, .Limit_Exceeded
	}

	bits := u64(0)

	for symbol in src {
		bits += u64(HUFFMAN_CODES[symbol].width)
	}

	size := (bits + 7) / 8

	if size > u64(MAX_ENCODED_BLOCK_BYTES) {
		return 0, .Limit_Exceeded
	}

	return int(size), {}
}

huffman_encode :: proc(dst, src: []u8, limit: u32) -> (int, Error) {
	size, error := huffman_encoded_size(src, limit)

	if error != nil {
		return 0, error
	}

	if len(dst) < size {
		return 0, .Destination_Undersized
	}

	if bytes.alias(dst[:size], src) {
		return 0, .Overlapping_Buffers
	}

	return huffman_encode_write(dst[:size], src), {}
}

huffman_encode_write :: proc(dst, src: []u8) -> int {
	bits := u64(0)
	pending := uint(0)
	at := 0

	for symbol in src {
		code := HUFFMAN_CODES[symbol]
		bits = (bits << uint(code.width)) | u64(code.bits)
		pending += uint(code.width)

		for pending >= 8 {
			pending -= 8
			dst[at] = u8(bits >> pending)
			at += 1
		}

		bits &= (u64(1) << pending) - 1
	}

	if pending != 0 {
		padding := 8 - pending
		dst[at] = u8((bits << padding) | ((u64(1) << padding) - 1))
		at += 1
	}

	return at
}

huffman_decode :: proc(dst, src: []u8, limit: u32) -> (int, Error) {
	size, error := huffman_decoded_size(src, limit)

	if error != nil {
		return 0, error
	}

	if len(dst) < size {
		return 0, .Destination_Undersized
	}

	if bytes.alias(dst[:size], src) {
		return 0, .Overlapping_Buffers
	}

	huffman_decode_write(dst[:size], src)

	return size, {}
}

huffman_decoded_size :: proc(src: []u8, limit: u32) -> (int, Error) {
	if limit > MAX_STRING_BYTES {
		return 0, .Invalid_Config
	}

	if u64(len(src)) > u64(MAX_ENCODED_BLOCK_BYTES) {
		return 0, .Limit_Exceeded
	}

	return huffman_decode_run(nil, src, limit, false)
}

huffman_decode_write :: proc(dst, src: []u8) {
	_, _ = huffman_decode_run(dst, src, max(u32), true)
}

huffman_decode_run :: proc(dst, src: []u8, limit: u32, $WRITE: bool) -> (int, Error) {
	accumulator := u64(0)
	available := 0
	next := 0
	decoded := 0

	for {
		for available <= 56 && next < len(src) {
			accumulator |= u64(src[next]) << uint(56 - available)
			available += 8
			next += 1
		}

		if available == 0 {
			break
		}

		entry := HUFFMAN_FAST[accumulator >> 56]
		consumed := 0
		symbol := u8(0)

		if entry.width != 0 {
			if int(entry.width) > available {
				break
			}

			consumed = int(entry.width)
			symbol = entry.symbol
		} else {
			if available < 8 {
				break
			}

			node := entry.node
			used := 8

			for used < available {
				node = HUFFMAN_NODES[node].child[(accumulator >> uint(63 - used)) & 1]

				if node < 0 {
					return 0, .Invalid_Huffman
				}

				used += 1
				found := HUFFMAN_NODES[node].symbol

				if found < 0 {
					continue
				}

				if found == 256 {
					return 0, .Invalid_Huffman
				}

				consumed = used
				symbol = u8(found)
				break
			}

			if consumed == 0 {
				break
			}
		}

		when WRITE {
			if decoded < len(dst) {
				dst[decoded] = symbol
			}
		}

		decoded += 1

		if u64(decoded) > u64(limit) {
			return 0, .Limit_Exceeded
		}

		accumulator <<= uint(consumed)
		available -= consumed
	}

	if available > 7 {
		return 0, .Invalid_Huffman
	}

	if available > 0 {
		padding := (u64(1) << uint(available)) - 1

		if accumulator >> uint(64 - available) != padding {
			return 0, .Invalid_Huffman
		}
	}

	return decoded, {}
}
