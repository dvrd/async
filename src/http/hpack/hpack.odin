package hpack

import "core:bytes"
import "core:mem"

// The encoder's stage and the decoder's wire start at STAGE_INITIAL octets and
// grow, doubling, up to Limits.encoded_block_bytes when a block needs more;
// after a block one that grew past STAGE_KEEP goes back to STAGE_INITIAL, so
// a connection between messages holds a small one.
STAGE_INITIAL :: 512
STAGE_KEEP :: 4096

Indexing :: enum {
	Incremental,
	Without,
}

// Stable-address serialized owner. Two tables (the live one and a shadow the
// block is encoded against) and one output stage provide transactional local
// failure: no dst/live-table mutation until success. The tables start empty
// and grow, within the table size, only when an insertion needs more
// (table_grow); a refused growth fails the block with the allocator's error
// and commits nothing. The stage grows only for a block larger than any
// before it since it settled (STAGE_KEEP).
Encoder :: struct {
	_self:            ^Encoder,
	_allocator:       mem.Allocator,
	_limits:          Limits,
	_table, _shadow:  Table,
	_stage:           []u8,
	_pending:         bool,
	// _shadow equals _table unless the previous encode failed or is in flight.
	_shadow_stale:    bool,
	_minimum, _final: u32,
}

// initial_table_bytes explicitly names the established context (normally 4096),
// not a default selected by local limits. Zero is only an established zero-size
// context. No owner is published on any allocation/configuration failure.
encoder_init :: proc(
	e: ^Encoder,
	limits: Limits,
	initial_table_bytes: u32,
	allocator: mem.Allocator,
) -> Error {
	if e == nil { return .Invalid_Input }
	if e._self != nil { return .Invalid_Input }
	if e._table._self != nil { return .Invalid_Input }
	if e._shadow._self != nil { return .Invalid_Input }
	if e._stage != nil { return .Invalid_Input }

	if error := limits_validate(limits); error != nil {
		return error
	}

	if initial_table_bytes > limits.table_bytes { return .Invalid_Config }

	if (limits.table_bytes > 0 || limits.encoded_block_bytes > 0) && allocator.procedure == nil {
		return .Invalid_Config
	}

	stage, allocation := block_allocate(
		allocator,
		min(STAGE_INITIAL, int(limits.encoded_block_bytes)),
		align_of(u8),
	)

	if allocation != nil {
		return allocation
	}

	table, shadow: Table

	if error := table_init(&table, limits.table_bytes, allocator); error != nil {
		block_free(allocator, stage)
		return error
	}

	if error := table_init(&shadow, limits.table_bytes, allocator); error != nil {
		table_destroy(&table)
		block_free(allocator, stage)
		return error
	}

	_ = table_set_allowed(&table, initial_table_bytes)
	_ = table_set_max(&table, initial_table_bytes)
	_ = table_set_allowed(&shadow, initial_table_bytes)
	_ = table_set_max(&shadow, initial_table_bytes)
	table._self = nil
	shadow._self = nil
	e^ = {
		_self      = e,
		_allocator = allocator,
		_limits    = limits,
		_stage     = stage,
		_table     = table,
		_shadow    = shadow,
	}

	e._table._self = &e._table
	e._shadow._self = &e._shadow

	return {}
}

// The host supplies effective ordered peer SETTINGS values. Choosing a smaller
// table than the peer permits is legal; physical reserve is never expanded.
// Preserve the smallest and last chosen maximum between encoded blocks.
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

// Incremental uses full indexed matches, then literal insertion. Without forces
// literal-without-indexing. never_indexed always overrides both modes, even on
// exact table matches, and is never inserted. content-length is always a
// literal without indexing on its static name, as h2o sends it, and never
// looked up in the dynamic table. Raw ordered fields are unchanged.
// Caller source fields/strings must remain immutable for this serialized call.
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
	}

	if e._shadow_stale {
		if error := block_table_copy(&e._shadow, &e._table, e._table._count); error != nil {
			return 0, error
		}
	}

	e._shadow_stale = true
	inserted := 0
	at := 0

	if e._pending {
		_ = table_set_allowed(&e._shadow, e._shadow._capacity)

		if e._minimum < e._final {
			if error := encoder_integer(e, &at, u64(e._minimum), 5, 0x20); error != nil {
				return 0, error
			}

			_ = table_set_max(&e._shadow, e._minimum)
		}

		if error := encoder_integer(e, &at, u64(e._final), 5, 0x20); error != nil {
			return 0, error
		}

		_ = table_set_max(&e._shadow, e._final)
		_ = table_set_allowed(&e._shadow, e._final)
	}

	for field in fields {
		if !field.never_indexed && field.name == "content-length" {
			// As h2o encodes it (encode_content_length): a literal without
			// indexing on the static name. A length differs from response
			// to response, so an indexed one fills the table with entries no
			// later field matches, and a search of the table finds none.
			if error := encoder_integer(e, &at, STATIC_CONTENT_LENGTH, 4, 0); error != nil {
				return 0, error
			}

			if error := encoder_string(e, &at, field.value, use_huffman); error != nil {
				return 0, error
			}

			continue
		}

		full, name := encoder_find(&e._shadow, field)

		if !field.never_indexed && indexing == .Incremental && full != 0 {
			if error := encoder_integer(e, &at, full, 7, 0x80); error != nil {
				return 0, error
			}

			continue
		}

		prefix, leading := u8(6), u8(0x40)

		if field.never_indexed {
			prefix = 4
			leading = 0x10
		} else if indexing == .Without {
			prefix = 4
			leading = 0
		}

		if error := encoder_integer(e, &at, name, prefix, leading); error != nil {
			return 0, error
		}

		if name == 0 {
			if error := encoder_string(e, &at, field.name, use_huffman); error != nil {
				return 0, error
			}
		}

		if error := encoder_string(e, &at, field.value, use_huffman); error != nil {
			return 0, error
		}

		if !field.never_indexed && indexing == .Incremental {
			// Only a growth of the shadow can fail; nothing is committed then.
			if error := table_insert(&e._shadow, field); error != nil {
				return 0, error
			}

			inserted += 1
		}
	}

	if len(dst) < at {
		return 0, .Destination_Undersized
	}

	// The live table takes the shadow's entries before anything is written:
	// a copy that must grow the table and cannot commits nothing.
	if e._pending || inserted > 0 {
		if error := block_table_copy(&e._table, &e._shadow, inserted); error != nil {
			return 0, error
		}
	}

	copy(dst[:at], e._stage[:at])

	e._shadow_stale = false
	e._pending = false
	encoder_stage_settle(e)
	return at, {}
}

// Grows the encoder's stage toward need octets, keeping its first used,
// doubling, up to the block's bound (Limits.encoded_block_bytes). need is an
// estimate: past the bound the stage stops at it, and the write that follows
// decides, as it did with the whole stage.
encoder_stage_grow :: proc(e: ^Encoder, used, need: int) -> Error {
	limit := int(e._limits.encoded_block_bytes)

	if len(e._stage) >= min(need, limit) {
		return {}
	}

	size := min(max(2 * len(e._stage), need), limit)
	stage, allocation := block_allocate(e._allocator, size, align_of(u8))

	if allocation != nil {
		return allocation
	}

	copy(stage, e._stage[:used])
	block_free(e._allocator, e._stage)
	e._stage = stage
	return {}
}

// After a block: a stage that grew past STAGE_KEEP goes back to the
// initial size, so a connection waiting between messages holds a small one.
encoder_stage_settle :: proc(e: ^Encoder) {
	if len(e._stage) <= STAGE_KEEP {
		return
	}

	stage, allocation := block_allocate(e._allocator, STAGE_INITIAL, align_of(u8))

	if allocation != nil {
		return
	}

	block_free(e._allocator, e._stage)
	e._stage = stage
}

encoder_destroy :: proc(e: ^Encoder) {
	if !encoder_owns(e) {
		return
	}

	stage, allocator := e._stage, e._allocator
	a, b := e._table._storage, e._shadow._storage
	am := mem.byte_slice(raw_data(e._table._entries), len(e._table._entries) * size_of(Table_Entry))
	bm := mem.byte_slice(
		raw_data(e._shadow._entries),
		len(e._shadow._entries) * size_of(Table_Entry),
	)
	e^ = {}
	block_free(allocator, bm)
	block_free(allocator, b)
	block_free(allocator, am)
	block_free(allocator, a)
	block_free(allocator, stage)
}

encoder_owns :: proc(e: ^Encoder) -> bool { return e != nil && e._self == e }
// Makes dst equal to src when they already agree on every live entry older
// than src's `recent` newest ones: both rings share capacity and layout, so
// only those entries and their octets are copied, each at its own offset.
// recent >= src._count copies the whole live content. Rings of different
// sizes (src grew, table_grow, and laid its entries out again) are replaced
// by copies of src's whole rings; an allocation that fails leaves dst as it was.
block_table_copy :: proc(dst, src: ^Table, recent: int) -> Error {
	assert(table_owns(dst) && table_owns(src) && dst._capacity == src._capacity)

	if len(dst._storage) != len(src._storage) || len(dst._entries) != len(src._entries) {
		return block_table_replace(dst, src)
	}

	if count := min(recent, src._count); count > 0 {
		slot := table_slot(src, count - 1)
		start := int(src._entries[slot].offset)
		size := src._tail - start

		if size < 0 {
			size += len(src._storage)
		}

		first := copy(
			dst._storage[start:],
			src._storage[start:start + min(size, len(src._storage) - start)],
		)
		copy(dst._storage, src._storage[:size - first])
		first = copy(
			dst._entries[slot:],
			src._entries[slot:slot + min(count, len(src._entries) - slot)],
		)
		copy(dst._entries, src._entries[:count - first])
	}

	dst._allowed = src._allowed
	dst._maximum = src._maximum
	dst._logical = src._logical
	dst._count = src._count
	dst._oldest = src._oldest
	dst._used = src._used
	dst._tail = src._tail

	return {}
}

// dst becomes a copy of src, rings of src's sizes included.
block_table_replace :: proc(dst, src: ^Table) -> Error {
	storage: []u8
	entries: []Table_Entry

	if len(src._storage) > 0 {
		storage = table_allocate_exact(dst._allocator, len(src._storage), align_of(u8)) or_return
	}

	if len(src._entries) > 0 {
		grant, error := table_allocate_exact(
			dst._allocator,
			len(src._entries) * size_of(Table_Entry),
			align_of(Table_Entry),
		)

		if error != nil {
			delete(storage, dst._allocator)
			return error
		}

		entries = (cast([^]Table_Entry)raw_data(grant))[:len(src._entries)]
	}

	if len(dst._entries) > 0 {
		delete(dst._entries, dst._allocator)
	}

	if len(dst._storage) > 0 {
		delete(dst._storage, dst._allocator)
	}

	copy(storage, src._storage)
	copy(entries, src._entries)
	dst._storage, dst._entries = storage, entries
	dst._allowed = src._allowed
	dst._maximum = src._maximum
	dst._logical = src._logical
	dst._count = src._count
	dst._oldest = src._oldest
	dst._used = src._used
	dst._tail = src._tail
	return {}
}

encoder_find :: proc(table: ^Table, field: Field) -> (full, name: u64) {
	full, name = static_find(field)

	if full != 0 {
		return
	}

	dynamic_name: u64
	full, dynamic_name = table_find(table, field)

	if name == 0 {
		name = dynamic_name
	}

	return
}

encoder_integer :: proc(e: ^Encoder, at: ^int, value: u64, prefix, leading: u8) -> Error {
	size, _ := integer_encoded_size(value, prefix)

	if size > int(e._limits.integer_octets) {
		return .Limit_Exceeded
	}

	if size > len(e._stage) - at^ {
		if error := encoder_stage_grow(e, at^, at^ + size); error != nil {
			return error
		}
	}

	written, error := integer_encode(e._stage[at^:], value, prefix, leading)

	if error != nil {
		return error
	}

	at^ += written

	return {}
}

encoder_string :: proc(e: ^Encoder, at: ^int, value: string, huffman: bool) -> Error {
	written, error := string_encode_valid(e._stage[at^:], value, huffman, e._limits)

	// The stage grows to the block's bound before a string is refused: a
	// string's encoding is at most its length plus its length's integer.
	for error == .Destination_Undersized && len(e._stage) < int(e._limits.encoded_block_bytes) {
		if grown := encoder_stage_grow(e, at^, at^ + len(value) + 11); grown != nil {
			return grown
		}

		written, error = string_encode_valid(e._stage[at^:], value, huffman, e._limits)
	}

	if error == .Destination_Undersized {
		return .Limit_Exceeded
	}

	if error != nil {
		return error
	}

	at^ += written

	return {}
}

// A separate stable-address owner, reusable without allocation. Its published
// fields own octets independent of every dynamic table and Decoder, or borrow
// the static table's, which never change. The
// caller keeps this owner/allocator alive until reset/destroy. A decoder borrows
// an empty section exclusively between begin and completion/abort; destroying
// a busy section is a no-op. Do not copy/relocate/edit any owner fields.
Field_Section :: struct {
	_self:         ^Field_Section,
	_allocator:    mem.Allocator,
	_storage:      []u8,
	_fields:       []Field,
	// Each field's name token (field_token), by its index in _fields: the
	// decoder looks a name up at most once, when it first reads it.
	_tokens:       []u8,
	_limits:       Limits,
	// _used: the storage octets the fields take. _size: the octets of
	// their names and values, which is more when a field borrows a static
	// entry's strings instead of a copy.
	_count, _used: int,
	_size:         int,
	_ready, _busy: bool,
	// A field whose name or value HTTP/2 refuses (field_facts) was decoded.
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

	// The fields and their tokens, in one block.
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

// Whether every field of section_fields has a name and value of the octets
// HTTP/2 allows (field_name_valid, field_value_valid): the decoder found
// that out as it read them, once per literal string, so a validator need
// not look at the octets again.
section_well_formed :: proc(s: ^Field_Section) -> bool {
	return section_owns(s) && s._ready && !s._busy && !s._malformed
}

// The tokens of section_fields' fields, one each (field_token).
section_tokens :: proc(s: ^Field_Section) -> ([]u8, bool) {
	if !section_owns(s) || !s._ready || s._busy {
		return nil, false
	}

	return s._tokens[:s._count], true
}

// The octets of a section's metadata block: count fields and their tokens.
section_metadata_bytes :: proc(count: int) -> int {
	return count * (size_of(Field) + 1)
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
	// No owner access after the first callback: it may physically free s.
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
	// Ready only: the section outgrew its limits and was dropped. Every
	// representation was still applied to the dynamic table, so the
	// compression context is intact and the section is ready but empty.
	oversized: bool,
}

// Buffer-then-token incremental decoding. One work unit copies one input octet
// OR processes one complete representation. A token can scan a configured-size
// literal/Huffman string and copy it into the bounded table. Thus work is NOT a
// byte-proportional CPU limit; a host accounts that finite worst-case cost.
// The bytes copied while decoding one block (names, values, table entries) are
// bounded separately by Limits.copied_bytes, discarded blocks included; past it
// the block fails with Limit_Exceeded and the decoder is poisoned.
// Input is never retained past the feed that brings it: a whole block in one
// feed is read where it is (_input) and only what a Yield leaves unread is
// copied into the wire; any other block is copied as it comes. The wire
// starts at STAGE_INITIAL octets and grows
// only for a block that spans more, up to Limits.encoded_block_bytes; it goes
// back to STAGE_INITIAL after such a block (decoder_wire_settle). A refused
// growth fails the block with the allocator's error and poisons the decoder.
Decoder :: struct {
	_self:                                  ^Decoder,
	_allocator:                             mem.Allocator,
	_limits:                                Limits,
	_table:                                 Table,
	_wire:                                  []u8,
	// The block, while a feed that brought it whole reads it in place.
	_input:                                 []u8,
	_section:                               ^Field_Section,
	_used, _at:                             int,
	_active, _end, _poisoned, _fields_seen: bool,
	_required, _discard:                    bool,
	_required_min:                          u32,
	_updates:                               u8,
	_copied:                                u64,
	// Literal names looked up in the static table (field_token), ever: one
	// per literal name, none for a name an index gives.
	_lookups:                               u64,
}

// initial_table_bytes is explicit compression context, normally RFC7541's4096.
// Passing0 is correct only for an already established zero-size context. A
// reserve smaller than the actual initial context is rejected, never silently
// treated as a negotiated shrink. SETTINGS/ACK synchronization belongs to host.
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

// Apply effective advertised allowances only at a host-validated ACK boundary,
// in order, between blocks. Preserve current context until peer wire updates.
// Multiple calls retain the lowest required shrink, even after allowance grows.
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

// end applies only once every supplied octet has been consumed. A Yield can
// require resubmitting src[consumed:] with the same end flag. After end latches,
// drive parsing with feed(nil,true,work); nonempty input is a local error.
// Accepted malformed/oversize blocks and active abort poison compression state;
// an outer connection must close instead of dropping a block and continuing.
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
			// Read in place; the work charged is what the copy would cost.
			d._input = src
			d._used = amount
		} else {
			if amount > len(d._wire) - d._used {
				// The block's octets so far stay: a block that spans
				// fragments keeps its wire until it completes
				// (decoder_wire_settle).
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

// Grows the decoder's wire to hold need octets of the block in progress,
// keeping the octets it holds, doubling up to the block's bound
// (Limits.encoded_block_bytes): past it the block is .Limit_Exceeded, as it
// was with the whole wire.
decoder_wire_grow :: proc(d: ^Decoder, need: int) -> Error {
	limit := int(d._limits.encoded_block_bytes)

	if need > limit {
		return .Limit_Exceeded
	}

	size := min(max(2 * len(d._wire), need), limit)
	wire, allocation := block_allocate(d._allocator, size, align_of(u8))

	if allocation != nil {
		return allocation
	}

	copy(wire, d._wire[:d._used])
	block_free(d._allocator, d._wire)
	d._wire = wire
	return {}
}

// A Yield in a block read in place: what is not read yet is copied into the
// wire, since the caller's input is not kept past the feed.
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

// The octets of the block being decoded: the caller's, while read in place.
decoder_block :: proc(d: ^Decoder) -> []u8 {
	return d._input if d._input != nil else d._wire
}

// After a block: a wire that grew past STAGE_KEEP goes back to the initial
// size, so a connection waiting between blocks holds a small one.
decoder_wire_settle :: proc(d: ^Decoder) {
	if len(d._wire) <= STAGE_KEEP {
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

// A section that outgrows its limits (field count, decoded size, one string)
// is not a reason to lose the compression context: the block is complete in
// the wire buffer, so the remaining representations are still applied to the
// dynamic table and only the fields are dropped (RFC 9113 section 10.5.1).
// The section storage then serves as scratch for one representation at a
// time. Only a literal with incremental indexing whose string cannot be held
// even alone in that scratch, while the entry could still fit the table,
// keeps Limit_Exceeded (decoder_token_apply): the table would otherwise
// diverge from the peer's. That takes a table larger than the section
// storage, so under limits that keep table_bytes within decoded_field_bytes
// + 32 only a block larger than the wire buffer (decoder_feed) is fatal.
decoder_token :: proc(d: ^Decoder) -> Error {
	// An oversized try may have charged its name and value before it found
	// the section too small; the discard retry charges them again.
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

// One string literal at src, read in one pass: decoded into dst, or measured
// when it cannot be held (fits = false). Errors are wire errors only. A
// Huffman string is decoded into dst as it is checked; past dst's end it is
// only checked and counted, so one that cannot be held fails all the same
// when it is invalid. src is the decoder's wire, which never holds more than
// limits.encoded_block_bytes.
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

// The most octets a Huffman string of size octets decodes to: every code
// is at least five bits (RFC 7541 Appendix B).
huffman_decoded_bound :: proc(size: int) -> int {
	return size * 8 / 5
}

// oversized: the representation is valid but the section cannot take it.
// Nothing is consumed and the table is unchanged in that case.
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
		// Scratch for this representation only.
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

	// The least the entry's name and value measure together. A string the
	// scratch does not hold (discard mode only) is longer than what it
	// could have held; whether the table could still take the entry is
	// decided from this bound below.
	size_floor := 0

	if index != 0 {
		ref, found := table_ref(&d._table, index)

		if !found {
			return false, .Invalid_Index
		}

		size_floor = ref.name_size
		facts.token, facts.name_valid = ref.facts.token, ref.facts.name_valid
		// A static name is borrowed, never copied, so it needs no scratch.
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

		// A literal name is looked up and checked once, here: the table
		// entry it may make keeps what was found for every later field
		// that uses it.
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
			// An entry the table could take cannot be built from the scratch:
			// the peer's table would hold it and this one would not.
			if u64(size_floor) + 32 <= u64(d._table._maximum) {
				return false, .Limit_Exceeded
			}

			// Larger than the table: it is emptied (RFC 7541 section 4.4).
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

// The least a string the scratch could not hold measures: longer than the
// capacity that was offered, which the string limit also bounds.
decoder_unheld_floor :: proc(d: ^Decoder, capacity: int) -> int {
	return min(int(d._limits.string_bytes), capacity) + 1
}

// Appends the table entry at index to the section: a static entry's strings
// are borrowed, a dynamic entry's are copied into its storage. oversized as
// in decoder_token_apply: the section cannot take the entry and nothing
// changed. An exhausted copy budget is an error, never oversized.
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

		// The storage holds it: _used never passes _size.
		copied := s._storage[s._used:][:size]
		table_read(&d._table, ref.offset, copied)
		field = { name = string(copied[:ref.name_size]), value = string(copied[ref.name_size:]) }
		s._used += size
	}

	s._size += size
	section_append(s, field, ref.facts)

	return false, {}
}

// Adds a decoded field the section has room for, and what is known of it.
section_append :: #force_inline proc(s: ^Field_Section, field: Field, facts: Field_Facts) {
	s._fields[s._count] = field
	s._tokens[s._count] = facts.token
	s._malformed ||= !facts.name_valid || !facts.value_valid
	s._count += 1
}

// Bytes the decoder may copy while decoding one block (Limits.copied_bytes).
decoder_copy_budget :: proc(l: Limits) -> u64 {
	if l.copied_bytes != 0 {
		return u64(l.copied_bytes)
	}

	return 4 * (u64(l.encoded_block_bytes) + u64(l.decoded_field_bytes))
}

// Charges size copied bytes to the current block; false when that would exceed
// the budget, in which case nothing is charged and the block must fail.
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

// RFC7541 section5.1. Width is1..8; size includes the first prefix octet.
// Arithmetic is bounded by a64-bit value and at most eleven output octets.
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

// Leading contains only bits above the prefix. All local validation precedes
// writes; the existing contents of dst are irrelevant and are never inspected.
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

// Decodes one integer, leaving subsequent bytes unconsumed. Incomplete/malformed
// or limited input returns value0/consumed0; it is never truncated or wrapped.
// Overlong but bounded representable encodings are accepted, as RFC7541 does
// not require a shortest representation. max_octets is a finite local limit.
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

// RFC7541 section5.2. Output includes length prefix and optional Huffman flag;
// all lengths, alias checks and limits precede writes. No allocator is invoked.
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

// limits already passed limits_validate (public entry or owner init).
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

// Returned value borrows dst, never src/table backing. Only this string is
// consumed; any following bytes are left intact. All errors consume0, publish
// no value and preserve destination and the entire supplied source slice.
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

// limits already passed limits_validate (public entry or owner init).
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

// One field in wire order; repeated names remain separate. name/value are
// borrowed immutable octets, not a normalized HTTP map. An HPACK decoder's
// field section copies dynamic table references into its own storage:
// insertion/eviction must never invalidate delivered fields. A static
// reference borrows the static table's strings, which never change.
Field :: struct {
	name, value:   string,
	// RFC7541 section6.2.3: intermediaries preserve this indication. An
	// encoder must not replace this field with an indexed representation
	// or insert its value into the dynamic table, even on an exact match.
	never_indexed: bool,
}

// Error contains no peer header values or credentials. Need_Input is incomplete
// input, not a malformed block. Destination_Undersized/Overlapping_Buffers are
// local caller errors; Integer_Overflow/Invalid_Huffman/Invalid_Index and invalid
// wire table updates cannot be repaired by merely growing the destination.
// A block decoder that cannot preserve compression synchronization must poison
// its owner; these types alone do not implement or claim that decoder behavior.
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

// An allocation that failed reports the allocator's own error.
Error :: union #shared_nil {
	HPACK_Error,
	mem.Allocator_Error,
}

MAX_TABLE_BYTES :: u32(1 << 20)
MAX_ENCODED_BLOCK_BYTES :: u32(1 << 20)
MAX_DECODED_FIELD_BYTES :: u32(1 << 20)
MAX_STRING_BYTES :: u32(1 << 20)
MAX_FIELDS :: u32(4096)
// A64-bit HPACK integer needs at most one prefix octet plus ten base128
// continuation octets. A longer representation is a bounded-input error even
// if its redundant high groups would decode to a small mathematical integer.
MAX_INTEGER_OCTETS :: u8(11)

// Concrete independent admission limits. Zero means zero, never "use default";
// use DEFAULT_LIMITS explicitly for defaults. table_bytes0 disables dynamic
// entries; fields/decoded bytes0 allow only an empty field section. HPACK field
// bytes include name+value+32 per entry (RFC7541 section4.1/RFC9113 section6.5.2).
// Physical allocator/header/alignment backing and reserved table metadata are
// separate charges; these protocol limits are not an RSS measurement.
Limits :: struct {
	table_bytes:         u32,
	encoded_block_bytes: u32,
	decoded_field_bytes: u32,
	fields:              u32,
	string_bytes:        u32,
	// Bytes the decoder may copy (names, values, table entries) while decoding
	// one block; it bounds blocks whose fields are discarded. Zero means
	// 4 * (encoded_block_bytes + decoded_field_bytes).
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

// Actual allocation-free validation of finite supported limits. Explicit zero
// byte/field limits are valid; an integer encoding always needs at least one
// octet. No owner, allocation, destination or future decoder state is mutated.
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

// Limit is decoded/plain byte capacity, not an encoded bit count. This pure
// size pass bounds work before reading source and checks the finite wire cap.
// EOS256 is deliberately unreachable when encoding an octet source.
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

// MSB-first concatenation with at most7bits of EOS-prefix(one) padding. No
// allocation, input retention or mutable global state. Size/alias errors leave
// source and destination unchanged, including exact and partial overlaps.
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

// Called only after huffman_encoded_size/alias validation; dst is exactly the
// encoded size. Returns the octets written.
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

// Full validation/count pass before destination checks or writes. A malformed
// code/EOS/padding never publishes even a valid prefix. The immutable generated
// prefix trie bounds each input octet to8 transitions; no dynamic tree exists.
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

// Called only after validation, with disjoint immutable input and exact output
// capacity. This second pass has no failure path or allocation after preflight.
huffman_decode_write :: proc(dst, src: []u8) {
	_, _ = huffman_decode_run(dst, src, max(u32), true)
}

// One decoder for both passes. Input is consumed through a left-aligned 64-bit
// accumulator: codes of at most eight bits resolve with one HUFFMAN_FAST lookup,
// longer codes continue bit by bit from the trie node after their first eight
// bits. Errors surface in stream order (EOS, limit), then the tail is checked:
// at most seven leftover bits, all ones (RFC 7541 section 5.2).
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
			// Past dst's end the string is only checked and counted
			// (decoder_string); huffman_decode_write's dst is exact.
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
