package http3

import "core:bytes"
import "core:mem"
import "shared:async/http"
import "shared:async/http/hpack"

// QPACK block and instruction codec, RFC 9204. Dynamic table storage, blocked
// stream slots and outstanding section refs are caller-owned. A blocked
// section returns Error_Kind.Blocked immediately. Exceeding the blocked-stream
// cap is QPACK_DECOMPRESSION_FAILED. Nothing here waits on flow control or QUIC.

Blocked_Stream :: struct {
	id:   u64,
	used: bool,
}

Encoder :: struct {
	table:                 Table,
	// Decoder-advertised maximum may exceed our local encoder storage budget.
	// RFC 9204 sets no ceiling on it, so it keeps the full varint range: the
	// Required Insert Count prefix depends on its exact value (section 4.5.1.1).
	peer_max_capacity:     u64,
	next_section_sequence: u64,
	known_received:        u64,
	outstanding:           []Section_Ref,
	peer_blocked:          int,
	limits:                Limits,
	use_huffman:           bool,
	ready:                 bool,
}

Decoder :: struct {
	table:             Table,
	blocked:           []Blocked_Stream,
	max_field_section: u64,
	field_section_set: bool,
	limits:            Limits,
	ready:             bool,
}

encoder_init :: proc(
	enc: ^Encoder,
	entries: []Entry,
	storage: []u8,
	refs: []Section_Ref,
	max_capacity: u32,
	peer_blocked: int,
	limits: Limits,
) -> Error {
	if enc == nil {
		return .Invalid_Config
	}

	if error := limits_validate(limits); error != nil {
		return error
	}

	if peer_blocked < 0 || peer_blocked > limits.max_blocked_streams {
		return .Invalid_Config
	}

	if max_capacity > limits.max_table_capacity {
		return .Invalid_Config
	}

	table: Table
	if error := table_init(&table, entries, storage, max_capacity, limits.max_string_bytes);
	   error != nil {
		return error
	}

	for &ref in refs {
		ref = {}
	}

	enc^ = Encoder {
		table             = table,
		peer_max_capacity = u64(max_capacity),
		outstanding       = refs,
		peer_blocked      = peer_blocked,
		limits            = limits,
		ready             = true,
	}

	return {}
}

decoder_init :: proc(
	dec: ^Decoder,
	entries: []Entry,
	storage: []u8,
	blocked: []Blocked_Stream,
	max_capacity: u32,
	max_field_section: Maybe(u64),
	limits: Limits,
) -> Error {
	if dec == nil {
		return .Invalid_Config
	}

	if error := limits_validate(limits); error != nil {
		return error
	}

	if len(blocked) > limits.max_blocked_streams {
		return .Invalid_Config
	}

	if max_capacity > limits.max_table_capacity {
		return .Invalid_Config
	}

	table: Table
	if error := table_init(&table, entries, storage, max_capacity, limits.max_string_bytes);
	   error != nil {
		return error
	}

	table.facts = true

	for &slot in blocked {
		slot = {}
	}

	section: u64
	set := false

	if value, ok := max_field_section.?; ok {
		if value > limits.max_field_section_size {
			return .Invalid_Config
		}

		section = value
		set = true
	}

	dec^ = Decoder {
		table             = table,
		blocked           = blocked,
		max_field_section = section,
		field_section_set = set,
		limits            = limits,
		ready             = true,
	}

	return {}
}

qpack_max_entries :: proc(max_capacity: u64) -> u64 {
	return max_capacity / 32
}

// RFC 9204 section 4.5.1.1. max_capacity is the decoder's maximum, not the
// encoder's current capacity.
qpack_decode_required :: proc(
	encoded,
	total_inserts: u64,
	max_capacity: u32,
) -> (u64, Error, Error_Scope) {
	max_entries := qpack_max_entries(u64(max_capacity))

	if encoded == 0 {
		return 0, {}, .None
	}

	if max_entries == 0 {
		return 0, connection_error(.Qpack_Decompression_Failed)
	}

	full := max_entries * 2

	if encoded > full {
		return 0, connection_error(.Qpack_Decompression_Failed)
	}

	if total_inserts > (~u64(0)) - max_entries {
		return 0, connection_error(.Qpack_Decompression_Failed)
	}

	max_value := total_inserts + max_entries
	max_wrapped := (max_value / full) * full

	if encoded - 1 > (~u64(0)) - max_wrapped {
		return 0, connection_error(.Qpack_Decompression_Failed)
	}

	required := max_wrapped + encoded - 1

	if required > max_value {
		if required <= full {
			return 0, connection_error(.Qpack_Decompression_Failed)
		}

		required -= full
	}

	if required == 0 {
		return 0, connection_error(.Qpack_Decompression_Failed)
	}

	return required, {}, .None
}

qpack_encode_required :: proc(required: u64, max_capacity: u64) -> (u64, Error) {
	if required == 0 {
		return 0, {}
	}

	max_entries := qpack_max_entries(max_capacity)

	if max_entries == 0 {
		return 0, .Invalid_Input
	}

	return (required % (max_entries * 2)) + 1, {}
}

// A codec error as the QPACK layer reports it: input that ends inside an
// instruction or a field line, an integer too long and a bad Huffman string
// are the peer's, with the code of the stream they came on; a bound of this
// endpoint that the input passed ends the connection (H3_EXCESSIVE_LOAD).
as_qpack :: proc(
	error: Error,
	scope: Error_Scope,
	complete: bool,
	code: Error_Code,
) -> (Error, Error_Scope) {
	switch cause in error {
	case HTTP3_Error:
		switch cause {
		case .None:
			return nil, .None
		case .Need_Input:
			if complete {
				return connection_error(code)
			}

			return error, scope
		case .Destination_Undersized, .Overlapping_Buffers, .Invalid_Config, .Invalid_Input,
			.Blocked:
			return error, scope
		case .Limit_Exceeded:
			return .Limit_Exceeded, .Connection
		case .Integer_Overflow, .Invalid_Huffman:
			return connection_error(code)
		}
	case Error_Code:
		return error, scope
	}

	return nil, .None
}

prefix_decode :: proc(
	src: []u8,
	max_capacity: u32,
	total: u64,
	limits: Limits,
) -> (
	ric, base: u64,
	consumed: int,
	error: Error,
	scope: Error_Scope,
) {
	encoded, first, decoded := integer_decode(src, 8, MAX_VARINT, limits.max_integer_octets)

	if decoded != nil {
		return 0, 0, 0, decoded, .None
	}

	required, ric_error, ric_error_scope := qpack_decode_required(encoded, total, max_capacity)

	if ric_error != nil {
		return 0, 0, 0, ric_error, ric_error_scope
	}

	ric = required
	delta, second, delta_error := integer_decode(
		src[first:],
		7,
		MAX_VARINT,
		limits.max_integer_octets,
	)

	if delta_error != nil {
		return 0, 0, 0, delta_error, .None
	}

	if src[first] & 0x80 != 0 {
		if ric <= delta {
			return 0, 0, 0, connection_error(.Qpack_Decompression_Failed)
		}

		base = ric - delta - 1
	} else {
		if delta > (~u64(0)) - ric {
			return 0, 0, 0, connection_error(.Qpack_Decompression_Failed)
		}

		base = ric + delta
	}

	return ric, base, first + second, {}, .None
}

prefix_size :: proc(ric, base: u64, max_capacity: u64) -> (int, Error) {
	encoded, error := qpack_encode_required(ric, max_capacity)

	if error != nil {
		return 0, error
	}

	first, first_error := integer_encoded_size(encoded, 8)

	if first_error != nil {
		return 0, first_error
	}

	delta := base - ric

	if base < ric {
		delta = ric - base - 1
	}

	second, second_error := integer_encoded_size(delta, 7)

	if second_error != nil {
		return 0, second_error
	}

	return first + second, {}
}

prefix_write :: proc(dst: []u8, ric, base: u64, max_capacity: u64) -> (int, Error) {
	encoded, error := qpack_encode_required(ric, max_capacity)

	if error != nil {
		return 0, error
	}

	first, first_error := integer_encode(dst, encoded, 8, 0)

	if first_error != nil {
		return 0, first_error
	}

	if base >= ric {
		second, second_error := integer_encode(dst[first:], base - ric, 7, 0)

		if second_error != nil {
			return 0, second_error
		}

		return first + second, {}
	}

	second, second_error := integer_encode(dst[first:], ric - base - 1, 7, 0x80)

	if second_error != nil {
		return 0, second_error
	}

	return first + second, {}
}

// Field-line representations, RFC 9204 section 4.5. apply=false measures and
// writes nothing. On apply, name and value both borrow storage so they survive
// a later eviction. Table strings are copied; they must not be returned.

dynamic_entry :: proc(
	table: ^Table,
	absolute,
	declared: u64,
) -> (string, string, hpack.Field_Facts, Error, Error_Scope) {
	if declared == 0 || absolute >= declared {
		return "", "", {}, connection_error(.Qpack_Decompression_Failed)
	}

	name, value, facts, ok := table_entry(table, absolute)

	if !ok {
		return "", "", {}, connection_error(.Qpack_Decompression_Failed)
	}

	return name, value, facts, {}, .None
}

relative_absolute :: proc(base, relative: u64) -> (u64, bool) {
	if relative >= base {
		return 0, false
	}

	return base - relative - 1, true
}

post_absolute :: proc(base, index: u64) -> (u64, bool) {
	if index > (~u64(0)) - base {
		return 0, false
	}

	return base + index, true
}

// One field line as represent read it.
Line :: struct {
	field:     Field,
	// The name's token and whether the name and value are valid
	// (hpack.Field_Facts). Known only when held.
	facts:     hpack.Field_Facts,
	consumed:  int,
	// The octets of the name and value, which storage is charged for
	// whether they were copied or borrowed from the static table.
	size:      int,
	// Storage octets written from the line's start, a string storage could
	// not hold in full included.
	written:   int,
	absolute:  u64,
	table_ref: bool,
	// field is set: every string was borrowed or fitted storage.
	held:      bool,
}

// Where a string of a field line comes from: a static entry's strings are
// borrowed, a dynamic entry's copied, a literal decoded.
String_From :: enum u8 {
	Static,
	Dynamic,
	Literal,
}

// One field line, read once: its strings are decoded, copied or borrowed
// into storage as they are read, a Huffman string in the same pass that
// checks it. With write false, or once storage cannot take a string, the
// line is only checked and measured (held false). Every error and limit is
// found either way.
represent :: proc(
	table: ^Table,
	src: []u8,
	base, declared: u64,
	limits: Limits,
	storage: []u8,
	write: bool,
) -> (
	line: Line,
	error: Error,
	scope: Error_Scope,
) {
	if len(src) == 0 {
		return {}, .Need_Input, .None
	}

	head := src[0]
	cursor := 0
	name_from, value_from := String_From.Literal, String_From.Literal
	name, value: string
	name_prefix := u8(3)
	never := false
	static_token := hpack.FIELD_TOKEN_NONE
	dynamic_facts: hpack.Field_Facts

	if head & 0x80 != 0 {
		index, n, decoded := integer_decode(src, 6, MAX_VARINT, limits.max_integer_octets)

		if decoded != nil {
			return {}, decoded, .None
		}

		cursor = n

		if head & 0x40 != 0 {
			if index >= u64(STATIC_COUNT) {
				return {}, connection_error(.Qpack_Decompression_Failed)
			}

			name_from, value_from = .Static, .Static
			name, value = STATIC_TABLE[index].name, STATIC_TABLE[index].value
			static_token = STATIC_TOKENS[index]
		} else {
			absolute, found := relative_absolute(base, index)

			if !found {
				return {}, connection_error(.Qpack_Decompression_Failed)
			}

			name, value, dynamic_facts, error, scope = dynamic_entry(table, absolute, declared)

			if error != nil {
				return {}, error, scope
			}

			name_from, value_from = .Dynamic, .Dynamic
			line.absolute, line.table_ref = absolute, true
		}

	} else if head & 0xc0 == 0x40 {
		never = head & 0x20 != 0
		index, n, decoded := integer_decode(src, 4, MAX_VARINT, limits.max_integer_octets)

		if decoded != nil {
			return {}, decoded, .None
		}

		cursor = n

		if head & 0x10 != 0 {
			if index >= u64(STATIC_COUNT) {
				return {}, connection_error(.Qpack_Decompression_Failed)
			}

			name_from = .Static
			name = STATIC_TABLE[index].name
			static_token = STATIC_TOKENS[index]
		} else {
			absolute, found := relative_absolute(base, index)

			if !found {
				return {}, connection_error(.Qpack_Decompression_Failed)
			}

			name, _, dynamic_facts, error, scope = dynamic_entry(table, absolute, declared)

			if error != nil {
				return {}, error, scope
			}

			name_from = .Dynamic
			line.absolute, line.table_ref = absolute, true
		}

	} else if head & 0xf0 == 0x10 {
		index, n, decoded := integer_decode(src, 4, MAX_VARINT, limits.max_integer_octets)

		if decoded != nil {
			return {}, decoded, .None
		}

		cursor = n
		absolute, ok := post_absolute(base, index)

		if !ok {
			return {}, connection_error(.Qpack_Decompression_Failed)
		}

		name, value, dynamic_facts, error, scope = dynamic_entry(table, absolute, declared)

		if error != nil {
			return {}, error, scope
		}

		name_from, value_from = .Dynamic, .Dynamic
		line.absolute, line.table_ref = absolute, true
	} else if head & 0xe0 == 0x20 {
		never = head & 0x10 != 0
	} else {
		never = head & 0x08 != 0
		index, n, decoded := integer_decode(src, 3, MAX_VARINT, limits.max_integer_octets)

		if decoded != nil {
			return {}, decoded, .None
		}

		cursor = n
		absolute, ok := post_absolute(base, index)

		if !ok {
			return {}, connection_error(.Qpack_Decompression_Failed)
		}

		name, _, dynamic_facts, error, scope = dynamic_entry(table, absolute, declared)

		if error != nil {
			return {}, error, scope
		}

		name_from = .Dynamic
		line.absolute, line.table_ref = absolute, true
	}

	held := write
	name_size, name_written, name_n: int
	name, name_size, name_n, name_written, held, error = line_string(
		name_from,
		name,
		src,
		name_prefix,
		limits,
		storage,
		held,
	)

	// A string that fails may have been written in part: its octets are
	// reported, for the caller to wipe.
	if error != nil {
		return { written = name_written }, error, .None
	}

	cursor += name_n
	value_size, value_written, value_n: int
	value, value_size, value_n, value_written, held, error = line_string(
		value_from,
		value,
		src[cursor:],
		7,
		limits,
		storage[name_size:] if name_size <= len(storage) else nil,
		held,
	)

	written := name_size + value_written if value_written > 0 else name_written

	if error != nil {
		return { written = written }, error, .None
	}

	cursor += value_n
	line.consumed = cursor
	line.size = name_size + value_size
	line.written = written
	line.held = held

	if !held {
		return line, {}, .None
	}

	switch name_from {
	case .Static:
		line.facts = { token = static_token, name_valid = true, value_valid = true }
	case .Dynamic:
		line.facts = dynamic_facts
	case .Literal:
		line.facts = { token = hpack.field_token(name), name_valid = hpack.field_name_valid(name) }
	}

	switch value_from {
	case .Static:
		line.facts.value_valid = true
	case .Dynamic:
		line.facts.value_valid = dynamic_facts.value_valid
	case .Literal:
		line.facts.value_valid = hpack.field_value_valid(value)
	}

	line.field = Field {
		name          = name,
		value         = value,
		never_indexed = never,
	}

	return line, {}, .None
}

// One string of a field line, put at storage's start: a static string is
// borrowed, a dynamic one copied, and a literal one (src, length_prefix)
// decoded. held in and out: false once the string is only measured, because
// it was not to be written or storage could not take it. size is its length
// either way; consumed the wire octets of a literal; written the storage
// octets this call wrote.
line_string :: proc(
	from: String_From,
	text: string,
	src: []u8,
	length_prefix: u8,
	limits: Limits,
	storage: []u8,
	write: bool,
) -> (
	value: string,
	size, consumed, written: int,
	held: bool,
	error: Error,
) {
	switch from {
	case .Static:
		return text, len(text), 0, 0, write, {}
	case .Dynamic:
		if !write || len(text) > len(storage) {
			return "", len(text), 0, 0, false, {}
		}

		copy(storage, text)
		return string(storage[:len(text)]), len(text), 0, len(text), true, {}
	case .Literal:
		return literal_decode(storage, src, length_prefix, limits, write)
	}

	unreachable()
}

// A string literal (RFC 9204 section 4.1.2) decoded into dst in one pass: a
// Huffman payload is checked, measured and written together (dst is not
// sized first). A string dst cannot hold is still checked to its end and
// measured, and held is false; written counts the octets dst took. With
// write false nothing is written.
literal_decode :: proc(
	dst, src: []u8,
	length_prefix: u8,
	limits: Limits,
	write: bool,
) -> (
	value: string,
	size, consumed, written: int,
	held: bool,
	error: Error,
) {
	payload, huffman, total, parsed := string_header_valid(src, length_prefix, limits)

	if parsed != nil {
		return "", 0, 0, 0, false, parsed
	}

	if write && len(dst) > 0 && bytes.alias(dst, src[:total]) {
		return "", 0, 0, 0, false, .Overlapping_Buffers
	}

	if !huffman {
		size = len(payload)

		if u64(size) > u64(limits.max_string_bytes) {
			return "", 0, 0, 0, false, .Limit_Exceeded
		}

		if !write || size > len(dst) {
			return "", size, total, 0, false, {}
		}

		copy(dst, payload)
		return string(dst[:size]), size, total, size, true, {}
	}

	if !write {
		measured, failure := hpack.huffman_decode_run(nil, payload, limits.max_string_bytes, false)

		if failure != nil {
			return "", 0, 0, 0, false, huffman_error(failure)
		}

		size = measured

		return "", size, total, 0, false, {}
	}

	room := dst[:min(len(dst), hpack.huffman_decoded_bound(len(payload)))]
	decoded, failure := hpack.huffman_decode_run(room, payload, limits.max_string_bytes, true)

	// A string that fails is reported written in full: some of it may be.
	if failure != nil {
		return "", 0, 0, len(room), false, huffman_error(failure)
	}

	written = min(decoded, len(room))

	if decoded > len(room) {
		return "", decoded, total, written, false, {}
	}

	return string(room[:decoded]), decoded, total, written, true, {}
}

blocked_find :: proc(slots: []Blocked_Stream, stream_id: u64) -> int {
	for slot, index in slots {
		if slot.used && slot.id == stream_id {
			return index
		}
	}

	return -1
}

blocked_clear :: proc(slots: []Blocked_Stream, stream_id: u64) {
	index := blocked_find(slots, stream_id)

	if index >= 0 {
		slots[index] = {}
	}
}

// Occupies one caller-owned slot and returns immediately. A full cap is a
// connection error. The same stream already waiting does not take a second slot.
block_wait :: proc(dec: ^Decoder, stream_id: u64) -> (Error, Error_Scope) {
	if blocked_find(dec.blocked, stream_id) >= 0 {
		return .Blocked, .Stream
	}

	free := -1

	for slot, index in dec.blocked {
		if !slot.used {
			free = index
			break
		}
	}

	if free < 0 {
		return connection_error(.Qpack_Decompression_Failed)
	}

	dec.blocked[free] = Blocked_Stream {
		id   = stream_id,
		used = true,
	}

	return .Blocked, .Stream
}

// What walk_fields read of a section.
Section_Walk :: struct {
	count:       int,
	// The octets of every name and value: what storage is charged.
	stored:      int,
	// The storage octets written, which a failed decode leaves for its
	// caller to wipe.
	written:     int,
	required:    u64,
	// Every name and value holds only the octets RFC 9114 section 4.2
	// allows (hpack.field_name_valid, hpack.field_value_valid).
	well_formed: bool,
	// fields or storage could not take the whole section, which was then
	// only checked to its end.
	undersized:  bool,
}

// One pass over a section's field lines. With write, each field goes to
// fields, its strings to storage (represent) and its name's token to tokens
// when tokens has room. Storage is charged every field's octets, borrowed
// ones included, so it bounds a section as before.
walk_fields :: proc(
	table: ^Table,
	src: []u8,
	base, declared: u64,
	limits: Limits,
	section_cap: u64,
	fields: []Field,
	tokens: []u8,
	storage: []u8,
	write: bool,
) -> (
	walk: Section_Walk,
	error: Error,
	scope: Error_Scope,
) {
	off := 0
	section := u64(0)
	walk.well_formed = true

	for off < len(src) {
		if walk.count >= limits.max_fields {
			return walk, .Limit_Exceeded, .None
		}

		room := write && !walk.undersized && walk.count < len(fields)
		rest := storage[walk.stored:] if room && walk.stored <= len(storage) else nil
		line, decoded, decoded_scope := represent(
			table,
			src[off:],
			base,
			declared,
			limits,
			rest,
			room,
		)

		if line.written > 0 {
			walk.written = walk.stored + line.written
		}

		if decoded != nil {
			return walk, decoded, decoded_scope
		}

		if line.consumed <= 0 || line.consumed > len(src) - off {
			return walk, connection_error(.Qpack_Decompression_Failed)
		}

		add := u64(line.size) + 32

		if section > (~u64(0)) - add || section + add > section_cap {
			return walk, .Limit_Exceeded, .None
		}

		section += add

		if line.table_ref && line.absolute + 1 > walk.required {
			walk.required = line.absolute + 1
		}

		// A borrowed string takes no storage but is charged to it.
		if room && line.held && line.size <= len(storage) - walk.stored {
			fields[walk.count] = line.field

			if walk.count < len(tokens) {
				tokens[walk.count] = line.facts.token
			}

			walk.well_formed &&= line.facts.name_valid && line.facts.value_valid
		} else if write {
			walk.undersized = true
		}

		walk.count += 1
		walk.stored += line.size
		off += line.consumed
	}

	return walk, {}, .None
}

section_cap :: proc(dec: ^Decoder) -> u64 {
	cap := dec.limits.max_field_section_size

	if dec.field_section_set && dec.max_field_section < cap {
		cap = dec.max_field_section
	}

	return cap
}

// complete is true only when src is the entire field section (a finished
// HEADERS payload). A blocked section returns Error_Kind.Blocked or, at the
// cap, QPACK_DECOMPRESSION_FAILED. It does not wait. Success consumes len(src).
// Field strings borrow storage or the static table. storage must not overlap
// src. On error count and consumed are 0, every field written is cleared,
// and stored is the storage octets written, which the caller wipes.
block_decode :: proc(
	dec: ^Decoder,
	stream_id: u64,
	src: []u8,
	fields: []Field,
	storage: []u8,
	complete: bool,
) -> (
	count, stored, consumed: int,
	acknowledge: bool,
	error: Error,
	scope: Error_Scope,
) {
	section: Section_Decoded
	section, error, scope = section_decode(dec, stream_id, src, fields, nil, storage, complete)

	return section.count, section.stored, section.consumed, section.acknowledge, error, scope
}

// Clears the fields a failed decode wrote: it reports no fields, so its
// caller would not know to clear them, and each points into storage.
fields_wipe :: proc(fields: []Field, count: int) {
	for &field in fields[:min(count, len(fields))] {
		field = {}
	}
}

// What section_decode read of a section, and learnt of it as it read it.
Section_Decoded :: struct {
	count, stored, consumed: int,
	acknowledge:             bool,
	// Every field's name and value passed hpack.field_name_valid and
	// hpack.field_value_valid, as the decoder read them.
	well_formed:             bool,
}

// block_decode in one pass, which also gives each field's name token
// (hpack.field_token) in tokens when tokens has room for it, and whether
// the section is well formed.
section_decode :: proc(
	dec: ^Decoder,
	stream_id: u64,
	src: []u8,
	fields: []Field,
	tokens: []u8,
	storage: []u8,
	complete: bool,
) -> (
	section: Section_Decoded,
	error: Error,
	scope: Error_Scope,
) {
	if dec == nil || !dec.ready || !dec.table.ready {
		return {}, .Invalid_Config, .None
	}

	ric, base, prefix, decoded, decoded_scope := prefix_decode(
		src,
		dec.table.max_capacity,
		dec.table.insert_count,
		dec.limits,
	)

	if decoded != nil {
		error, scope = as_qpack(decoded, decoded_scope, complete, .Qpack_Decompression_Failed)
		return {}, error, scope
	}

	if ric > dec.table.insert_count {
		error, scope = block_wait(dec, stream_id)
		return {}, error, scope
	}

	if complete && len(storage) > 0 && bytes.alias(storage, src) {
		return {}, .Overlapping_Buffers, .None
	}

	walk, walked, walked_scope := walk_fields(
		&dec.table,
		src[prefix:],
		base,
		ric,
		dec.limits,
		section_cap(dec),
		fields,
		tokens,
		storage,
		complete,
	)
	section.stored = walk.written

	if walked != nil {
		fields_wipe(fields, walk.count)
		error, scope = as_qpack(walked, walked_scope, complete, .Qpack_Decompression_Failed)
		return section, error, scope
	}

	if !complete {
		return {}, .Need_Input, .None
	}

	if walk.required > ric {
		fields_wipe(fields, walk.count)
		return section, connection_error(.Qpack_Decompression_Failed)
	}

	if walk.undersized {
		fields_wipe(fields, walk.count)
		return section, .Destination_Undersized, .None
	}

	blocked_clear(dec.blocked, stream_id)

	return {
			count = walk.count,
			stored = walk.stored,
			consumed = len(src),
			acknowledge = ric != 0,
			well_formed = walk.well_formed,
		},
		{},
		.None
}

Rep_Kind :: enum u8 {
	Static_Full,
	Dynamic_Full,
	Lit_Static,
	Lit_Dynamic,
	Lit_Both,
}

Rep :: struct {
	kind:      Rep_Kind,
	index:     u64,
	absolute:  u64,
	table_ref: bool,
	never:     bool,
}

risky_streams :: proc(refs: []Section_Ref, known, stream_id: u64) -> (count: int, already: bool) {
	for ref, index in refs {
		if !ref.used || ref.required_insert <= known {
			continue
		}

		first := true

		for earlier in refs[:index] {
			if earlier.used &&
			   earlier.required_insert > known &&
			   earlier.stream_id == ref.stream_id {
				first = false
				break
			}
		}

		if first {
			count += 1
		}

		if ref.stream_id == stream_id {
			already = true
		}
	}

	return
}

choose_rep :: proc(table: ^Table, known: u64, field: Field, free_ref, allow_unacked: bool) -> Rep {
	full, name_only := static_find(field.name, field.value)
	dyn_full, dyn_name, found_full, found_name := table_find(table, field.name, field.value)

	if !field.never_indexed && full >= 0 {
		return Rep{ kind = .Static_Full, index = u64(full) }
	}

	if !field.never_indexed && found_full && free_ref && (dyn_full < known || allow_unacked) {
		return Rep{ kind = .Dynamic_Full, absolute = dyn_full, table_ref = true }
	}

	if name_only >= 0 {
		return Rep{ kind = .Lit_Static, index = u64(name_only), never = field.never_indexed }
	}

	if found_name && free_ref && (dyn_name < known || allow_unacked) {
		return Rep{
			kind = .Lit_Dynamic,
			absolute = dyn_name,
			table_ref = true,
			never = field.never_indexed,
		}
	}

	return Rep{ kind = .Lit_Both, never = field.never_indexed }
}

rep_size :: proc(limits: Limits, field: Field, rep: Rep, base: u64, huffman: bool) -> (int, Error) {
	switch rep.kind {
	case .Static_Full:
		return integer_encoded_size(rep.index, 6)
	case .Dynamic_Full:
		if rep.absolute < base {
			return integer_encoded_size(base - rep.absolute - 1, 6)
		}

		return integer_encoded_size(rep.absolute - base, 4)
	case .Lit_Static:
		name, name_error := integer_encoded_size(rep.index, 4)

		if name_error != nil {
			return 0, name_error
		}

		value, value_error := string_size_valid(field.value, 7, huffman, limits)

		if value_error != nil {
			return 0, value_error
		}

		return name + value, {}
	case .Lit_Dynamic:
		name: int
		name_error: Error

		if rep.absolute < base {
			name, name_error = integer_encoded_size(base - rep.absolute - 1, 4)
		} else {
			name, name_error = integer_encoded_size(rep.absolute - base, 3)
		}

		if name_error != nil {
			return 0, name_error
		}

		value, value_error := string_size_valid(field.value, 7, huffman, limits)

		if value_error != nil {
			return 0, value_error
		}

		return name + value, {}
	case .Lit_Both:
		name, name_error := string_size_valid(field.name, 3, huffman, limits)

		if name_error != nil {
			return 0, name_error
		}

		value, value_error := string_size_valid(field.value, 7, huffman, limits)

		if value_error != nil {
			return 0, value_error
		}

		return name + value, {}
	}

	return 0, .Invalid_Input
}

rep_write :: proc(
	dst: []u8,
	limits: Limits,
	field: Field,
	rep: Rep,
	base: u64,
	huffman: bool,
) -> (int, Error) {
	switch rep.kind {
	case .Static_Full:
		return integer_encode(dst, rep.index, 6, 0xc0)
	case .Dynamic_Full:
		if rep.absolute < base {
			return integer_encode(dst, base - rep.absolute - 1, 6, 0x80)
		}

		return integer_encode(dst, rep.absolute - base, 4, 0x10)
	case .Lit_Static:
		lead: u8 = 0x40

		if rep.never {
			lead |= 0x20
		}

		lead |= 0x10
		name, name_error := integer_encode(dst, rep.index, 4, lead)

		if name_error != nil {
			return 0, name_error
		}

		value, value_error := string_encode_valid(dst[name:], field.value, 7, 0, huffman, limits)

		if value_error != nil {
			return 0, value_error
		}

		return name + value, {}
	case .Lit_Dynamic:
		if rep.absolute < base {
			lead: u8 = 0x40

			if rep.never {
				lead |= 0x20
			}

			name, name_error := integer_encode(dst, base - rep.absolute - 1, 4, lead)

			if name_error != nil {
				return 0, name_error
			}

			value, value_error := string_encode_valid(
				dst[name:],
				field.value,
				7,
				0,
				huffman,
				limits,
			)

			if value_error != nil {
				return 0, value_error
			}

			return name + value, {}
		}

		lead: u8 = 0x00

		if rep.never {
			lead |= 0x08
		}

		name, name_error := integer_encode(dst, rep.absolute - base, 3, lead)

		if name_error != nil {
			return 0, name_error
		}

		value, value_error := string_encode_valid(dst[name:], field.value, 7, 0, huffman, limits)

		if value_error != nil {
			return 0, value_error
		}

		return name + value, {}
	case .Lit_Both:
		lead: u8 = 0x20

		if rep.never {
			lead |= 0x10
		}

		name, name_error := string_encode_valid(dst, field.name, 3, lead, huffman, limits)

		if name_error != nil {
			return 0, name_error
		}

		value, value_error := string_encode_valid(dst[name:], field.value, 7, 0, huffman, limits)

		if value_error != nil {
			return 0, value_error
		}

		return name + value, {}
	}

	return 0, .Invalid_Input
}

BLOCK_REP_CACHE :: 128

// Inserts are not emitted here. Call encoder_insert or encoder_duplicate
// first. Unacknowledged dynamic references are used only when this stream is
// already risky or the peer blocked-stream limit still has room. RIC 0 forces
// Base 0 so a static section is the two-byte prefix 0x0000.
block_encode :: proc(enc: ^Encoder, stream_id: u64, dst: []u8, fields: []Field) -> (int, Error) {
	if enc == nil || !enc.ready || !enc.table.ready {
		return 0, .Invalid_Config
	}

	if len(fields) > enc.limits.max_fields {
		return 0, .Limit_Exceeded
	}

	free_ref := false
	slot := -1

	for ref, index in enc.outstanding {
		if !ref.used {
			free_ref = true
			slot = index
			break
		}
	}

	risky, already := risky_streams(enc.outstanding, enc.known_received, stream_id)
	allow_unacked := already || risky < enc.peer_blocked
	any := false
	min_abs := u64(0)
	max_abs := u64(0)
	section := u64(0)
	// Each field's representation is chosen once (static and dynamic table
	// searches) and reused by the size and write passes; fields beyond the
	// cache are rechosen, which yields the same value.
	reps: [BLOCK_REP_CACHE]Rep = ---

	for field, index in fields {
		add := u64(len(field.name)) + u64(len(field.value)) + 32

		if section > (~u64(0)) - add || section + add > enc.limits.max_field_section_size {
			return 0, .Limit_Exceeded
		}

		section += add
		rep := choose_rep(&enc.table, enc.known_received, field, free_ref, allow_unacked)

		if index < BLOCK_REP_CACHE {
			reps[index] = rep
		}

		if !rep.table_ref {
			continue
		}

		if !any || rep.absolute < min_abs {
			min_abs = rep.absolute
		}

		if rep.absolute > max_abs {
			max_abs = rep.absolute
		}

		any = true
	}

	if any && slot < 0 {
		return 0, .Invalid_Config
	}

	if any && enc.next_section_sequence == max(u64) {
		return 0, .Limit_Exceeded
	}

	ric, base := u64(0), u64(0)

	if any {
		ric = max_abs + 1
		base = enc.table.insert_count
	}

	prefix, prefix_error := prefix_size(ric, base, enc.peer_max_capacity)

	if prefix_error != nil {
		return 0, prefix_error
	}

	body := 0

	for field, index in fields {
		rep :=
			reps[index] if index < BLOCK_REP_CACHE else
			choose_rep(&enc.table, enc.known_received, field, free_ref, allow_unacked)
		size, sized := rep_size(enc.limits, field, rep, base, enc.use_huffman)

		if sized != nil {
			return 0, sized
		}

		if u64(body) + u64(size) > u64(enc.limits.max_encoded_block_bytes) {
			return 0, .Limit_Exceeded
		}

		body += size
	}

	if u64(prefix) > u64(enc.limits.max_encoded_block_bytes) - u64(body) {
		return 0, .Limit_Exceeded
	}

	total := prefix + body

	if len(dst) < total {
		return 0, .Destination_Undersized
	}

	for field in fields {
		name := transmute([]u8)field.name
		value := transmute([]u8)field.value

		if len(name) > 0 && bytes.alias(name, dst[:total]) {
			return 0, .Overlapping_Buffers
		}

		if len(value) > 0 && bytes.alias(value, dst[:total]) {
			return 0, .Overlapping_Buffers
		}
	}

	wrote, encoded := prefix_write(dst, ric, base, enc.peer_max_capacity)

	if encoded != nil {
		return 0, encoded
	}

	at := wrote

	for field, index in fields {
		rep :=
			reps[index] if index < BLOCK_REP_CACHE else
			choose_rep(&enc.table, enc.known_received, field, free_ref, allow_unacked)
		n, write_error := rep_write(dst[at:], enc.limits, field, rep, base, enc.use_huffman)

		if write_error != nil {
			return 0, write_error
		}

		at += n
	}

	if any {
		enc.outstanding[slot] = Section_Ref {
			stream_id       = stream_id,
			required_insert = ric,
			min_index       = min_abs,
			used            = true,
			sequence        = enc.next_section_sequence,
		}

		enc.next_section_sequence += 1
	}

	return at, {}
}

// Encoder and decoder stream instructions, RFC 9204 sections 4.3 and 4.4.
// Each call applies at most one instruction so a truncated tail can be retried
// without applying the prefix twice. Encoder-stream eviction is unconditional:
// the encoder already decided the entry was evictable. Local encoder_insert
// still refuses that eviction.

stage_pair :: proc(scratch: []u8, name, value: string) -> (string, string, Error) {
	nbytes := len(name) + len(value)

	if len(scratch) < nbytes {
		return "", "", .Destination_Undersized
	}

	name_bytes := transmute([]u8)name
	value_bytes := transmute([]u8)value

	if nbytes > 0 &&
	   (len(name_bytes) > 0 && bytes.alias(name_bytes, scratch[:nbytes]) ||
			   len(value_bytes) > 0 && bytes.alias(value_bytes, scratch[:nbytes])) {
		return "", "", .Overlapping_Buffers
	}

	if len(name_bytes) > 0 {
		copy(scratch[:len(name)], name_bytes)
	}

	if len(value_bytes) > 0 {
		copy(scratch[len(name):nbytes], value_bytes)
	}

	return string(scratch[:len(name)]), string(scratch[len(name):nbytes]), {}
}

insert_staged :: proc(table: ^Table, name, value: string, scratch: []u8) -> (Error, Error_Scope) {
	cost, ok := entry_cost(len(name), len(value))

	if !ok {
		return connection_error(.Qpack_Encoder_Stream_Error)
	}

	if table.capacity < cost {
		return connection_error(.Qpack_Encoder_Stream_Error)
	}

	return table_insert(table, name, value, scratch, ~u64(0), nil, false, true), .None
}

encoder_one :: proc(
	table: ^Table,
	src,
	scratch: []u8,
	limits: Limits,
) -> (int, Error, Error_Scope) {
	if len(src) == 0 {
		return 0, .Need_Input, .None
	}

	head := src[0]

	if head & 0x80 != 0 {
		index, n, decoded := integer_decode(src, 6, MAX_VARINT, limits.max_integer_octets)

		if decoded != nil {
			return 0, decoded, .None
		}

		name: string

		if head & 0x40 != 0 {
			entry, ok := static_get(index)

			if !ok {
				return 0, connection_error(.Qpack_Encoder_Stream_Error)
			}

			name = entry.name
		} else {
			absolute, ok := table_relative(table, index)

			if !ok {
				return 0, connection_error(.Qpack_Encoder_Stream_Error)
			}

			resolved, _, found := table_field(table, absolute)

			if !found {
				return 0, connection_error(.Qpack_Encoder_Stream_Error)
			}

			name = resolved
		}

		name_bytes := transmute([]u8)name
		room := len(name) <= len(scratch)

		if room && len(name_bytes) > 0 && bytes.alias(name_bytes, scratch) {
			return 0, .Overlapping_Buffers, .None
		}

		// The value is checked to its end even when scratch cannot take it.
		rest := scratch[len(name):] if room else nil
		value, _, value_n, _, held, value_error := literal_decode(rest, src[n:], 7, limits, room)

		if value_error != nil {
			return 0, value_error, .None
		}

		if !held {
			return 0, .Destination_Undersized, .None
		}

		if len(name_bytes) > 0 {
			copy(scratch[:len(name)], name_bytes)
		}

		stable := string(scratch[:len(name)])

		if error, scope := insert_staged(table, stable, value, scratch); error != nil {
			return 0, error, scope
		}

		return n + value_n, {}, .None
	}

	if head & 0xc0 == 0x40 {
		// Each string is checked to its end even when scratch cannot take it.
		name, name_size, name_n, _, name_held, name_error := literal_decode(
			scratch,
			src,
			5,
			limits,
			true,
		)

		if name_error != nil {
			return 0, name_error, .None
		}

		rest := scratch[name_size:] if name_held else nil
		value, _, value_n, _, value_held, value_error := literal_decode(
			rest,
			src[name_n:],
			7,
			limits,
			name_held,
		)

		if value_error != nil {
			return 0, value_error, .None
		}

		if !value_held {
			return 0, .Destination_Undersized, .None
		}

		if error, scope := insert_staged(table, name, value, scratch); error != nil {
			return 0, error, scope
		}

		return name_n + value_n, {}, .None
	}

	if head & 0xe0 == 0x20 {
		capacity, n, decoded := integer_decode(src, 5, MAX_VARINT, limits.max_integer_octets)

		if decoded != nil {
			return 0, decoded, .None
		}

		if capacity > u64(table.max_capacity) {
			return 0, connection_error(.Qpack_Encoder_Stream_Error)
		}

		if error := table_set_capacity(table, u32(capacity), ~u64(0), nil, false); error != nil {
			return 0, error, .None
		}

		return n, {}, .None
	}

	relative, n, decoded := integer_decode(src, 5, MAX_VARINT, limits.max_integer_octets)

	if decoded != nil {
		return 0, decoded, .None
	}

	absolute, ok := table_relative(table, relative)

	if !ok {
		return 0, connection_error(.Qpack_Encoder_Stream_Error)
	}

	name, value, found := table_field(table, absolute)

	if !found {
		return 0, connection_error(.Qpack_Encoder_Stream_Error)
	}

	stable_name, stable_value, staged := stage_pair(scratch, name, value)

	if staged != nil {
		return 0, staged, .None
	}

	if error, scope := insert_staged(table, stable_name, stable_value, scratch); error != nil {
		return 0, error, scope
	}

	return n, {}, .None
}

// Decoder table. known_received is not tracked here; pass the decoder's table.
// complete maps a truncated instruction to QPACK_ENCODER_STREAM_ERROR.
encoder_stream_decode :: proc(
	table: ^Table,
	src,
	scratch: []u8,
	limits: Limits,
	complete: bool,
) -> (int, Error, Error_Scope) {
	if table == nil || !table.ready {
		return 0, .Invalid_Config, .None
	}

	if error := limits_validate(limits); error != nil {
		return 0, error, .None
	}

	consumed, decoded, decoded_scope := encoder_one(table, src, scratch, limits)

	if decoded != nil {
		return 0, as_qpack(decoded, decoded_scope, complete, .Qpack_Encoder_Stream_Error)
	}

	return consumed, {}, .None
}

encoder_set_capacity :: proc(enc: ^Encoder, dst: []u8, capacity: u32) -> (int, Error) {
	if enc == nil || !enc.ready {
		return 0, .Invalid_Config
	}

	if capacity > enc.table.max_capacity {
		return 0, .Limit_Exceeded
	}

	size, sized := integer_encoded_size(u64(capacity), 5)

	if sized != nil {
		return 0, sized
	}

	if len(dst) < size {
		return 0, .Destination_Undersized
	}

	if error := table_set_capacity(&enc.table, capacity, enc.known_received, enc.outstanding, true);
	   error != nil {
		return 0, error
	}

	return integer_encode(dst, u64(capacity), 5, 0x20)
}

// Static name reference wins, then the newest dynamic name, then a literal name.
// The relative index is fixed before insertion. Failure leaves the table and dst alone.
encoder_insert :: proc(enc: ^Encoder, dst, scratch: []u8, name, value: string) -> (int, Error) {
	if enc == nil || !enc.ready {
		return 0, .Invalid_Config
	}

	_, name_only := static_find(name, value)
	name_dynamic := false
	relative := u64(0)

	if name_only < 0 {
		_, absolute, _, found := table_find(&enc.table, name, value)

		if found {
			name_dynamic = true
			relative = enc.table.insert_count - absolute - 1
		}
	}

	huffman := enc.use_huffman
	name_size: int
	name_error: Error

	if name_only >= 0 {
		name_size, name_error = integer_encoded_size(u64(name_only), 6)
	} else if name_dynamic {
		name_size, name_error = integer_encoded_size(relative, 6)
	} else {
		name_size, name_error = string_size_valid(name, 5, huffman, enc.limits)
	}

	if name_error != nil {
		return 0, name_error
	}

	value_size, value_error := string_size_valid(value, 7, huffman, enc.limits)

	if value_error != nil {
		return 0, value_error
	}

	if u64(name_size) + u64(value_size) > u64(enc.limits.max_encoded_block_bytes) {
		return 0, .Limit_Exceeded
	}

	total := name_size + value_size

	if len(dst) < total {
		return 0, .Destination_Undersized
	}

	name_bytes := transmute([]u8)name
	value_bytes := transmute([]u8)value

	if len(name_bytes) > 0 && bytes.alias(name_bytes, dst[:total]) {
		return 0, .Overlapping_Buffers
	}

	if len(value_bytes) > 0 && bytes.alias(value_bytes, dst[:total]) {
		return 0, .Overlapping_Buffers
	}

	if error := table_insert(
		&enc.table,
		name,
		value,
		scratch,
		enc.known_received,
		enc.outstanding,
		true,
		false,
	);
	   error != nil {
		return 0, error
	}

	wrote: int
	encoded: Error

	if name_only >= 0 {
		wrote, encoded = integer_encode(dst, u64(name_only), 6, 0xc0)
	} else if name_dynamic {
		wrote, encoded = integer_encode(dst, relative, 6, 0x80)
	} else {
		wrote, encoded = string_encode_valid(dst, name, 5, 0x40, huffman, enc.limits)
	}

	if encoded != nil {
		return 0, encoded
	}

	value_wrote, value_encoded := string_encode_valid(dst[wrote:], value, 7, 0, huffman, enc.limits)

	if value_encoded != nil {
		return 0, value_encoded
	}

	return wrote + value_wrote, {}
}

encoder_duplicate :: proc(enc: ^Encoder, dst, scratch: []u8, absolute: u64) -> (int, Error) {
	if enc == nil || !enc.ready {
		return 0, .Invalid_Config
	}

	name, value, ok := table_field(&enc.table, absolute)

	if !ok || absolute >= enc.table.insert_count {
		return 0, .Invalid_Input
	}

	relative := enc.table.insert_count - absolute - 1
	size, sized := integer_encoded_size(relative, 5)

	if sized != nil {
		return 0, sized
	}

	if len(dst) < size {
		return 0, .Destination_Undersized
	}

	stable_name, stable_value, staged := stage_pair(scratch, name, value)

	if staged != nil {
		return 0, staged
	}

	if error := table_insert(
		&enc.table,
		stable_name,
		stable_value,
		scratch,
		enc.known_received,
		enc.outstanding,
		true,
		true,
	); error != nil {
		return 0, error
	}

	return integer_encode(dst, relative, 5, 0)
}

decoder_one :: proc(enc: ^Encoder, src: []u8, limits: Limits) -> (int, Error, Error_Scope) {
	if len(src) == 0 {
		return 0, .Need_Input, .None
	}

	head := src[0]

	if head & 0x80 != 0 {
		stream_id, n, decoded := integer_decode(src, 7, MAX_VARINT, limits.max_integer_octets)

		if decoded != nil {
			return 0, decoded, .None
		}

		index := -1

		for ref, i in enc.outstanding {
			if ref.used &&
			   ref.stream_id == stream_id &&
			   (index < 0 || ref.sequence < enc.outstanding[index].sequence) {
				index = i
			}
		}

		if index < 0 {
			return 0, connection_error(.Qpack_Decoder_Stream_Error)
		}

		required := enc.outstanding[index].required_insert
		enc.outstanding[index] = {}

		if required > enc.known_received {
			enc.known_received = required
		}

		return n, {}, .None
	}

	if head & 0xc0 == 0x40 {
		stream_id, n, decoded := integer_decode(src, 6, MAX_VARINT, limits.max_integer_octets)

		if decoded != nil {
			return 0, decoded, .None
		}

		for &ref in enc.outstanding {
			if ref.used && ref.stream_id == stream_id {
				ref = {}
			}
		}

		return n, {}, .None
	}

	increment, n, decoded := integer_decode(src, 6, MAX_VARINT, limits.max_integer_octets)

	if decoded != nil {
		return 0, decoded, .None
	}

	if increment == 0 { return 0, connection_error(.Qpack_Decoder_Stream_Error) }

	if enc.known_received > enc.table.insert_count {
		return 0, connection_error(.Qpack_Decoder_Stream_Error)
	}

	if increment > enc.table.insert_count - enc.known_received {
		return 0, connection_error(.Qpack_Decoder_Stream_Error)
	}

	enc.known_received += increment

	return n, {}, .None
}

decoder_instruction :: proc(enc: ^Encoder, src: []u8, complete: bool) -> (int, Error, Error_Scope) {
	if enc == nil || !enc.ready {
		return 0, .Invalid_Config, .None
	}

	consumed, decoded, decoded_scope := decoder_one(enc, src, enc.limits)

	if decoded != nil {
		return 0, as_qpack(decoded, decoded_scope, complete, .Qpack_Decoder_Stream_Error)
	}

	return consumed, {}, .None
}

ack_encode :: proc(dst: []u8, stream_id: u64) -> (int, Error) {
	return integer_encode(dst, stream_id, 7, 0x80)
}

cancel_encode :: proc(dst: []u8, stream_id: u64) -> (int, Error) {
	return integer_encode(dst, stream_id, 6, 0x40)
}

increment_encode :: proc(dst: []u8, increment: u64) -> (int, Error) {
	if increment == 0 {
		return 0, .Invalid_Input
	}

	return integer_encode(dst, increment, 6, 0)
}

// Encodes Stream Cancellation, then drops the local blocked-stream slot.
// A short destination leaves the slot in place.
decoder_cancel :: proc(dec: ^Decoder, dst: []u8, stream_id: u64) -> (int, Error) {
	if dec == nil || !dec.ready {
		return 0, .Invalid_Config
	}

	n, encoded := cancel_encode(dst, stream_id)

	if encoded != nil {
		return 0, encoded
	}

	blocked_clear(dec.blocked, stream_id)

	return n, {}
}

// Zero retains static-only compression. These are per-connection decoder grants
// and the local encoder storage budget, not a global table shared by origins.
Qpack_Config :: struct {
	table_capacity:  u32,
	blocked_streams: int,
}

Qpack_Stats :: struct {
	encoded_inserts, decoded_inserts, blocked_sections, section_acks, cancellations: u64,
}

Qpack_Transport :: struct {
	config:                                Qpack_Config,
	allocator:                             mem.Allocator,
	encoder_entries, decoder_entries:      []Entry,
	encoder_bytes, decoder_bytes:          []u8,
	// The room an insert is coded or decoded in (pending_limit octets),
	// taken for it and given back after (qpack_scratch_take).
	scratch:                               []u8,
	refs:                                  []Section_Ref,
	blocked:                               []Blocked_Stream,
	encoder_input, decoder_input:          [dynamic]u8,
	// The octets of encoder stream input held at once, and the size of
	// scratch: two strings of the decoder's max_string_bytes and their
	// prefixes, so an insert the decoder admits always fits.
	pending_limit:                         int,
	// The fields one section may hold, the encoder's bound as well as the
	// decoder's: the peer's SETTINGS rebuild the encoder and keep it.
	max_fields:                            int,
	peer_settings, ready:                  bool,
	reported_inserts:                      u64,
	stats:                                 Qpack_Stats,
}

QPACK_PENDING_LIMIT :: 2 * int(DEFAULT_LIMITS.max_string_bytes) + 128

// Takes the scratch an insert is coded in. False when the allocator
// refused.
qpack_scratch_take :: proc(q: ^Qpack_Transport) -> bool {
	if q.scratch != nil {
		return true
	}

	scratch, error := make([]u8, q.pending_limit, q.allocator)

	if error != nil {
		return false
	}

	q.scratch = scratch
	return true
}

// Gives the scratch back, wiped: it held a field.
qpack_scratch_give :: proc(q: ^Qpack_Transport) {
	if q.scratch == nil {
		return
	}

	wiped_delete(q.scratch, q.allocator)
	q.scratch = nil
}

// Gives an input's memory back once it holds no part of an instruction: an
// idle connection keeps none.
qpack_input_settle :: proc(input: ^[dynamic]u8) {
	if len(input) > 0 || cap(input) == 0 {
		return
	}

	allocator := input.allocator
	wiped_delete_dynamic(input)
	input^ = make([dynamic]u8, allocator)
}

qpack_pending_limit :: proc(max_string_bytes: u32) -> int {
	return 2 * int(max_string_bytes) + 128
}

qpack_config_valid :: proc(config: Qpack_Config) -> bool {
	return(
		config.table_capacity <= MAX_TABLE_CAPACITY &&
		config.blocked_streams >= 0 &&
		config.blocked_streams <= MAX_BLOCKED_STREAMS \
	)
}

qpack_transport_destroy :: proc(q: ^Qpack_Transport) {
	if q == nil {
		return
	}

	// The tables and inputs held fields, and what tells them apart is
	// theirs too: all of it is wiped.
	if q.allocator.procedure != nil {
		wiped_delete(q.encoder_entries, q.allocator)
		wiped_delete(q.decoder_entries, q.allocator)
		wiped_delete(q.encoder_bytes, q.allocator)
		wiped_delete(q.decoder_bytes, q.allocator)
		qpack_scratch_give(q)
		wiped_delete(q.refs, q.allocator)
		wiped_delete(q.blocked, q.allocator)
		wiped_delete_dynamic(&q.encoder_input)
		wiped_delete_dynamic(&q.decoder_input)
	}

	q^ = {}
}

// max_field_section is what this endpoint advertises in
// SETTINGS_MAX_FIELD_SECTION_SIZE, max_field_bytes the octets one name or
// value may hold and max_fields the fields of one section (zero is the
// default): the decoder accepts every section within them.
qpack_transport_init :: proc(
	q: ^Qpack_Transport,
	enc: ^Encoder,
	dec: ^Decoder,
	config: Qpack_Config,
	max_field_section: u64 = 8192,
	max_field_bytes: int = 0,
	max_fields: int = 0,
) -> Error {
	if q == nil || enc == nil || dec == nil || q.ready || !qpack_config_valid(config) {
		return .Invalid_Config
	}

	q.config = config
	q.allocator = context.allocator
	ok := false

	defer if !ok {
		qpack_transport_destroy(q)
	}

	error: mem.Allocator_Error
	q.encoder_entries, error = make([]Entry, int(config.table_capacity / 32), q.allocator)

	if error != nil {
		return .Limit_Exceeded
	}

	q.decoder_entries, error = make([]Entry, int(config.table_capacity / 32), q.allocator)

	if error != nil {
		return .Limit_Exceeded
	}

	q.encoder_bytes, error = make([]u8, 2 * int(config.table_capacity), q.allocator)

	if error != nil {
		return .Limit_Exceeded
	}

	q.decoder_bytes, error = make([]u8, 2 * int(config.table_capacity), q.allocator)

	if error != nil {
		return .Limit_Exceeded
	}

	// A larger max_field_bytes raises the decoder's string bound, and with it
	// the encoder stream input and scratch an insert of that size needs.
	string_bytes := max(
		DEFAULT_LIMITS.max_string_bytes,
		u32(min(max(max_field_bytes, 0), int(max(u32)))),
	)
	q.pending_limit = qpack_pending_limit(string_bytes)

	q.refs, error = make([]Section_Ref, 64, q.allocator)

	if error != nil {
		return .Limit_Exceeded
	}

	q.blocked, error = make([]Blocked_Stream, config.blocked_streams, q.allocator)

	if error != nil {
		return .Limit_Exceeded
	}

	// Taken while an instruction straddles a datagram and given back once
	// it is read (qpack_input_settle); scratch while an insert is coded.
	q.encoder_input = make([dynamic]u8, q.allocator)
	q.decoder_input = make([dynamic]u8, q.allocator)

	limits := DEFAULT_LIMITS
	limits.max_table_capacity = config.table_capacity
	limits.max_blocked_streams = config.blocked_streams
	// The encoder sends sections as wide as this endpoint takes: the field
	// count raises its bound as it raises the decoder's below.
	q.max_fields = max(limits.max_fields, max_fields)
	encoder_limits := limits
	encoder_limits.max_fields = q.max_fields
	encoder_error := encoder_init(
		enc,
		q.encoder_entries,
		q.encoder_bytes,
		q.refs,
		0,
		0,
		encoder_limits,
	)

	if encoder_error != nil {
		return encoder_error
	}

	limits.max_field_section_size = max(limits.max_field_section_size, max_field_section)
	limits.max_string_bytes = string_bytes

	// More fields than the default, and the encoded block that carries them:
	// QPACK spends a few octets of prefix on each name and value.
	if max_fields > limits.max_fields {
		limits.max_fields = max_fields
		limits.max_encoded_block_bytes = max(
			limits.max_encoded_block_bytes,
			u32(min(max_field_section + 16 * u64(max_fields) + 64, u64(max(u32)))),
		)
	}

	decoder_error := decoder_init(
		dec,
		q.decoder_entries,
		q.decoder_bytes,
		q.blocked,
		config.table_capacity,
		max_field_section,
		limits,
	)

	if decoder_error != nil {
		return decoder_error
	}

	q.ready = true
	ok = true

	return {}
}

// Bytes accepted by Core have independent retention, so their queue prefix can
// be reused even while QUIC is waiting for the peer to acknowledge delivery.
qpack_out_room :: proc(out: ^Out_Stream, amount: int) -> bool {
	if out == nil || amount < 0 {
		return false
	}

	if len(out.data) - out.n < amount && out.sent > 0 {
		copy(out.data[:], out.data[out.sent:out.n])
		out.n -= out.sent
		out.sent = 0
	}

	return amount <= len(out.data) - out.n
}

qpack_peer_settings :: proc(
	q: ^Qpack_Transport,
	enc: ^Encoder,
	out: ^Out_Stream,
	peer: Peer_Settings,
) -> (Error, Error_Scope) {
	if !q.ready || q.peer_settings {
		return connection_error(.H3_Settings_Error)
	}

	capacity := u32(min(u64(q.config.table_capacity), peer.qpack_max_table))

	if !qpack_out_room(out, 16) {
		return .Destination_Undersized, .None
	}

	limits := DEFAULT_LIMITS
	limits.max_table_capacity = capacity
	limits.max_blocked_streams = int(peer.qpack_blocked_streams)
	limits.max_fields = max(limits.max_fields, q.max_fields)
	section, has_section := peer.max_field_section.?

	if has_section {
		limits.max_field_section_size = min(section, limits.max_field_section_size)
	}

	// Zero is a legitimate receive field-section ceiling, not an invalid local
	// Limits default. The actual section size is checked before compression.
	if limits.max_field_section_size == 0 {
		limits.max_field_section_size = 1
	}

	init_error := encoder_init(
		enc,
		q.encoder_entries,
		q.encoder_bytes,
		q.refs,
		capacity,
		int(peer.qpack_blocked_streams),
		limits,
	)

	if init_error != nil {
		return init_error, .None
	}

	enc.peer_max_capacity = peer.qpack_max_table

	if capacity > 0 {
		n, e := encoder_set_capacity(enc, out.data[out.n:], capacity)

		if e != nil {
			return e, .None
		}

		out.n += n
	}

	q.peer_settings = true

	return {}, .None
}

// Whether a field's value must never be indexed: credentials and cookies,
// whatever the case. One comparison, chosen by the name's length.
qpack_sensitive :: proc(name: string) -> bool {
	switch len(name) {
	case 6:
		return http.ascii_equal_fold(name, "cookie")
	case 10:
		return http.ascii_equal_fold(name, "set-cookie")
	case 13:
		return http.ascii_equal_fold(name, "authorization")
	case 19:
		return http.ascii_equal_fold(name, "proxy-authorization")
	}

	return false
}

qpack_prepare_fields :: proc(
	q: ^Qpack_Transport,
	enc: ^Encoder,
	out: ^Out_Stream,
	fields: []Field,
) -> Error {
	for &field in fields {
		field.never_indexed = field.never_indexed || qpack_sensitive(field.name)

		if field.never_indexed || !q.peer_settings || enc.table.capacity == 0 {
			continue
		}

		exact, _ := static_find(field.name, field.value)

		if exact >= 0 {
			continue
		}

		_, _, found, _ := table_find(&enc.table, field.name, field.value)

		if found {
			continue
		}

		// Indexing is optional. Backpressure or pinned entries fall back to literals;
		// references already on the wire are never evicted to make room.
		if !qpack_out_room(out, 32 + len(field.name) + len(field.value)) {
			continue
		}

		if !qpack_scratch_take(q) {
			return .Limit_Exceeded
		}

		n, e := encoder_insert(enc, out.data[out.n:], q.scratch, field.name, field.value)
		qpack_scratch_give(q)

		if e == .Limit_Exceeded || e == .Destination_Undersized {
			continue
		}

		if e != nil {
			return e
		}

		out.n += n
	}

	q.stats.encoded_inserts = enc.table.insert_count

	return {}
}

qpack_ack_section :: proc(q: ^Qpack_Transport, out: ^Out_Stream, id: u64) -> Error {
	if !qpack_out_room(out, 16) {
		return .Destination_Undersized
	}

	n, e := ack_encode(out.data[out.n:], id)

	if e != nil {
		return e
	}

	out.n += n
	q.stats.section_acks += 1

	return {}
}

qpack_cancel_section :: proc(
	q: ^Qpack_Transport,
	dec: ^Decoder,
	out: ^Out_Stream,
	id: u64,
) -> Error {
	if !qpack_out_room(out, 16) {
		return .Destination_Undersized
	}

	n, e := decoder_cancel(dec, out.data[out.n:], id)

	if e != nil {
		return e
	}

	out.n += n
	q.stats.cancellations += 1

	return {}
}

qpack_feed_encoder :: proc(
	q: ^Qpack_Transport,
	dec: ^Decoder,
	out: ^Out_Stream,
	fragment: []u8,
) -> (int, Error, Error_Scope) {
	drain_error, drain_error_scope := qpack_drain_encoder(q, dec, out)

	if drain_error != nil {
		return 0, drain_error, drain_error_scope
	}

	if !qpack_out_room(out, 32) {
		return 0, {}, .None
	}

	amount := min(len(fragment), q.pending_limit - len(q.encoder_input))

	if amount == 0 && len(fragment) > 0 {
		return 0, connection_error(.H3_Excessive_Load)
	}

	if amount > 0 && !wiped_append(&q.encoder_input, fragment[:amount]) {
		return 0, .Limit_Exceeded, .None
	}

	return amount, qpack_drain_encoder(q, dec, out)
}

qpack_drain_encoder :: proc(
	q: ^Qpack_Transport,
	dec: ^Decoder,
	out: ^Out_Stream,
) -> (Error, Error_Scope) {
	at := 0
	defer qpack_input_settle(&q.encoder_input)

	if len(q.encoder_input) > 0 && !qpack_scratch_take(q) {
		return .Limit_Exceeded, .None
	}

	defer qpack_scratch_give(q)

	for at < len(q.encoder_input) {
		if !qpack_out_room(out, 32) {
			break
		}

		n, e, e_scope := encoder_stream_decode(
			&dec.table,
			q.encoder_input[at:],
			q.scratch,
			dec.limits,
			false,
		)

		if e == .Need_Input {
			break
		}

		if e != nil {
			return e, e_scope
		}

		if n <= 0 {
			return connection_error(.Qpack_Encoder_Stream_Error)
		}

		at += n

		if dec.table.insert_count > q.reported_inserts {
			wrote, increment_error := increment_encode(
				out.data[out.n:],
				dec.table.insert_count - q.reported_inserts,
			)

			if increment_error != nil {
				return increment_error, .None
			}

			out.n += wrote
			q.reported_inserts = dec.table.insert_count
		}
	}

	if at > 0 {
		copy(q.encoder_input[:], q.encoder_input[at:])
		resize(&q.encoder_input, len(q.encoder_input) - at)
	}

	q.stats.decoded_inserts = dec.table.insert_count

	return {}, .None
}

qpack_feed_decoder :: proc(
	q: ^Qpack_Transport,
	enc: ^Encoder,
	fragment: []u8,
) -> (int, Error, Error_Scope) {
	if len(fragment) > QPACK_PENDING_LIMIT - len(q.decoder_input) {
		return 0, connection_error(.H3_Excessive_Load)
	}

	if len(fragment) > 0 && !wiped_append(&q.decoder_input, fragment) {
		return 0, .Limit_Exceeded, .None
	}

	at := 0
	defer qpack_input_settle(&q.decoder_input)

	for at < len(q.decoder_input) {
		n, e, e_scope := decoder_instruction(enc, q.decoder_input[at:], false)

		if e == .Need_Input {
			break
		}

		if e != nil {
			return len(fragment), e, e_scope
		}

		if n <= 0 {
			return len(fragment), connection_error(.Qpack_Decoder_Stream_Error)
		}

		at += n
	}

	if at > 0 {
		copy(q.decoder_input[:], q.decoder_input[at:])
		resize(&q.decoder_input, len(q.decoder_input) - at)
	}

	return len(fragment), {}, .None
}

qpack_critical_stream :: proc(class: Stream_Class) -> bool {
	return class == .Control || class == .Encoder || class == .Decoder
}

// RFC 9204 section 4.1.2 uses the RFC 7541 Huffman code unchanged, so the
// table and bit coder live in hpack. Its string limits equal this package's.
#assert(
	hpack.MAX_STRING_BYTES == MAX_STRING_BYTES &&
		hpack.MAX_ENCODED_BLOCK_BYTES == MAX_ENCODED_BLOCK_BYTES,
)

huffman_error :: proc(error: hpack.Error) -> Error {
	if error == nil {
		return {}
	}

	#partial switch error.(hpack.HPACK_Error) or_else .None {
	case .Invalid_Config:
		return .Invalid_Config
	case .Limit_Exceeded:
		return .Limit_Exceeded
	case .Destination_Undersized:
		return .Destination_Undersized
	case .Overlapping_Buffers:
		return .Overlapping_Buffers
	}

	return .Invalid_Huffman
}

// RFC 7541 section 5.1 prefixed integers, required by RFC 9204 section 4.1.1.
// prefix_bits is 1..8. Values above 62 bits are rejected before the shared
// hpack codec runs. max_octets bounds the encoding length, including the first
// byte. Wire bytes are those of hpack.integer_*; only the error mapping is local.
integer_error :: proc(error: hpack.Error) -> Error {
	if error == nil {
		return {}
	}

	#partial switch error.(hpack.HPACK_Error) or_else .None {
	case .Need_Input:
		return .Need_Input
	case .Invalid_Config:
		return .Invalid_Config
	case .Destination_Undersized:
		return .Destination_Undersized
	case .Integer_Overflow:
		return .Integer_Overflow
	case .Limit_Exceeded:
		return .Limit_Exceeded
	}

	return .Invalid_Input
}

integer_encoded_size :: proc(value: u64, prefix_bits: u8) -> (int, Error) {
	if prefix_bits < 1 || prefix_bits > 8 {
		return 0, .Invalid_Config
	}

	if value > MAX_VARINT {
		return 0, .Integer_Overflow
	}

	size, error := hpack.integer_encoded_size(value, prefix_bits)

	return size, integer_error(error)
}

// leading holds only bits above the prefix. Validated before any write.
integer_encode :: proc(dst: []u8, value: u64, prefix_bits: u8, leading: u8) -> (int, Error) {
	if prefix_bits < 1 || prefix_bits > 8 {
		return 0, .Invalid_Config
	}

	if value > MAX_VARINT {
		return 0, .Integer_Overflow
	}

	written, error := hpack.integer_encode(dst, value, prefix_bits, leading)

	return written, integer_error(error)
}

// A value in [2^62, 2^64) reports Limit_Exceeded (it exceeds max_value, which
// is at most MAX_VARINT); Integer_Overflow is reserved for 64-bit overflow.
integer_decode :: proc(
	src: []u8,
	prefix_bits: u8,
	max_value: u64,
	max_octets: u8,
) -> (
	value: u64,
	consumed: int,
	error: Error,
) {
	if max_octets < 1 || max_octets > MAX_INTEGER_OCTETS || max_value > MAX_VARINT {
		return 0, 0, .Invalid_Config
	}

	// Any 62-bit integer fits in ten octets, so the clamp never rejects valid input.
	hpack_error: hpack.Error
	value, consumed, hpack_error = hpack.integer_decode(
		src,
		prefix_bits,
		max_value,
		min(max_octets, hpack.MAX_INTEGER_OCTETS),
	)

	return value, consumed, integer_error(hpack_error)
}

// RFC 9204 section 4.1.2 string literals. The *_valid procedures assume limits
// already passed limits_validate (encoder_init, decoder_init or
// encoder_stream_decode); the unsuffixed entry points validate them first.
// length_prefix is N-1: the Huffman
// bit sits immediately above that prefix, and any instruction bits above it
// are ignored on decode and supplied as `leading` on encode. leading must
// not already contain the Huffman bit or the length prefix.

string_parse_valid :: proc(
	src: []u8,
	length_prefix: u8,
	limits: Limits,
) -> (
	payload: []u8,
	huffman: bool,
	plain, consumed: int,
	error: Error,
) {
	payload, huffman, consumed, error = string_header_valid(src, length_prefix, limits)

	if error != nil {
		return nil, false, 0, 0, error
	}

	plain = len(payload)
	if huffman {
		size, validation := hpack.huffman_decoded_size(payload, limits.max_string_bytes)

		if validation != nil {
			return nil, false, 0, 0, huffman_error(validation)
		}

		plain = size
	} else if u64(plain) > u64(limits.max_string_bytes) {
		return nil, false, 0, 0, .Limit_Exceeded
	}

	return
}

// A string literal's length prefix and payload, without the Huffman pass that
// validates and sizes a Huffman payload (string_parse_valid).
string_header_valid :: proc(
	src: []u8,
	length_prefix: u8,
	limits: Limits,
) -> (
	payload: []u8,
	huffman: bool,
	consumed: int,
	error: Error,
) {
	if length_prefix < 1 || length_prefix > 7 {
		return nil, false, 0, .Invalid_Config
	}

	wire, prefix, decoded := integer_decode(
		src,
		length_prefix,
		u64(limits.max_encoded_block_bytes),
		limits.max_integer_octets,
	)
	if decoded != nil {
		return nil, false, 0, decoded
	}

	if wire > u64(len(src) - prefix) {
		return nil, false, 0, .Need_Input
	}

	consumed = prefix + int(wire)
	if u64(consumed) > u64(limits.max_encoded_block_bytes) {
		return nil, false, 0, .Limit_Exceeded
	}

	payload = src[prefix:consumed]
	huffman = (src[0] >> uint(length_prefix)) & 1 == 1

	return
}

string_measure_valid :: proc(
	src: []u8,
	length_prefix: u8,
	limits: Limits,
) -> (plain, consumed: int, error: Error) {
	_, _, plain, consumed, error = string_parse_valid(src, length_prefix, limits)

	return
}

// value borrows dst. Errors write nothing and consume nothing.
string_decode_valid :: proc(
	dst, src: []u8,
	length_prefix: u8,
	limits: Limits,
) -> (
	value: string,
	consumed: int,
	error: Error,
) {
	payload, huffman, plain, total, parsed := string_parse_valid(src, length_prefix, limits)

	if parsed != nil {
		return "", 0, parsed
	}

	if len(dst) < plain {
		return "", 0, .Destination_Undersized
	}

	if plain > 0 && bytes.alias(dst[:plain], src[:total]) {
		return "", 0, .Overlapping_Buffers
	}

	// string_parse_valid validated and sized the payload.
	if huffman {
		hpack.huffman_decode_write(dst[:plain], payload)
	} else {
		copy(dst[:plain], payload)
	}

	return string(dst[:plain]), total, {}
}

// string_decode_valid for a string the caller measured first with
// string_measure_valid, which validates a Huffman payload, into dst of
// exactly the measured length: the payload is decoded in one pass, without
// validating or sizing it again. Errors write nothing and consume nothing.
string_decode_measured :: proc(
	dst, src: []u8,
	length_prefix: u8,
	limits: Limits,
) -> (
	value: string,
	consumed: int,
	error: Error,
) {
	payload, huffman, total, parsed := string_header_valid(src, length_prefix, limits)

	if parsed != nil {
		return "", 0, parsed
	}

	if !huffman && len(dst) != len(payload) {
		return "", 0, .Destination_Undersized
	}

	if len(dst) > 0 && bytes.alias(dst, src[:total]) {
		return "", 0, .Overlapping_Buffers
	}

	when ODIN_TEST {
		if huffman {
			size, validation := hpack.huffman_decoded_size(payload, limits.max_string_bytes)
			assert(validation == nil && size == len(dst), "a string decoded before it was measured")
		}
	}

	if huffman {
		hpack.huffman_decode_write(dst, payload)
	} else {
		copy(dst, payload)
	}

	return string(dst), total, {}
}

// Wire layout of one literal: prefix octets, then payload octets. Callers
// have validated limits and length_prefix.
string_plan :: proc(
	src: []u8,
	length_prefix: u8,
	huffman: bool,
	limits: Limits,
) -> (
	prefix, payload: int,
	error: Error,
) {
	if u64(len(src)) > u64(limits.max_string_bytes) {
		return 0, 0, .Limit_Exceeded
	}

	payload = len(src)
	if huffman {
		size, encoded := hpack.huffman_encoded_size(src, limits.max_string_bytes)

		if encoded != nil {
			return 0, 0, huffman_error(encoded)
		}

		payload = size
	}

	if u64(payload) > u64(limits.max_encoded_block_bytes) {
		return 0, 0, .Limit_Exceeded
	}

	prefix_error: Error
	prefix, prefix_error = integer_encoded_size(u64(payload), length_prefix)
	if prefix_error != nil {
		return 0, 0, prefix_error
	}

	if prefix > int(limits.max_integer_octets) {
		return 0, 0, .Limit_Exceeded
	}

	if u64(prefix + payload) > u64(limits.max_encoded_block_bytes) {
		return 0, 0, .Limit_Exceeded
	}

	return
}

string_size_valid :: proc(
	value: string,
	length_prefix: u8,
	huffman: bool,
	limits: Limits,
) -> (int, Error) {
	if length_prefix < 1 || length_prefix > 7 {
		return 0, .Invalid_Config
	}

	prefix, payload, planned := string_plan(transmute([]u8)value, length_prefix, huffman, limits)

	return prefix + payload, planned
}

string_encode_valid :: proc(
	dst: []u8,
	value: string,
	length_prefix: u8,
	leading: u8,
	huffman: bool,
	limits: Limits,
) -> (
	int,
	Error,
) {
	if length_prefix < 1 || length_prefix > 7 {
		return 0, .Invalid_Config
	}

	hbit := u8(1) << uint(length_prefix)

	if u64(leading) & ((u64(1) << uint(length_prefix)) - 1) != 0 || leading & hbit != 0 {
		return 0, .Invalid_Config
	}

	src := transmute([]u8)value
	prefix, payload, planned := string_plan(src, length_prefix, huffman, limits)

	if planned != nil {
		return 0, planned
	}

	total := prefix + payload

	if len(dst) < total {
		return 0, .Destination_Undersized
	}

	if payload > 0 && bytes.alias(dst[:total], src) {
		return 0, .Overlapping_Buffers
	}

	flag := leading

	if huffman {
		flag |= hbit
	}

	wrote, encoded := integer_encode(dst[:prefix], u64(payload), length_prefix, flag)

	if encoded != nil || wrote != prefix {
		return 0, encoded
	}

	if huffman {
		_, body := hpack.huffman_encode(dst[prefix:total], src, limits.max_string_bytes)

		if body != nil {
			return 0, huffman_error(body)
		}

	} else if payload > 0 {
		copy(dst[prefix:total], src)
	}

	return total, {}
}

string_parse :: proc(
	src: []u8,
	length_prefix: u8,
	limits: Limits,
) -> (
	payload: []u8,
	huffman: bool,
	plain, consumed: int,
	error: Error,
) {
	if validation := limits_validate(limits); validation != nil {
		return nil, false, 0, 0, validation
	}

	return string_parse_valid(src, length_prefix, limits)
}

string_measure :: proc(
	src: []u8,
	length_prefix: u8,
	limits: Limits,
) -> (plain, consumed: int, error: Error) {
	if validation := limits_validate(limits); validation != nil {
		return 0, 0, validation
	}

	return string_measure_valid(src, length_prefix, limits)
}

string_decode :: proc(
	dst, src: []u8,
	length_prefix: u8,
	limits: Limits,
) -> (
	value: string,
	consumed: int,
	error: Error,
) {
	if validation := limits_validate(limits); validation != nil {
		return "", 0, validation
	}

	return string_decode_valid(dst, src, length_prefix, limits)
}

string_size :: proc(
	value: string,
	length_prefix: u8,
	huffman: bool,
	limits: Limits,
) -> (int, Error) {
	if error := limits_validate(limits); error != nil {
		return 0, error
	}

	return string_size_valid(value, length_prefix, huffman, limits)
}

string_encode :: proc(
	dst: []u8,
	value: string,
	length_prefix: u8,
	leading: u8,
	huffman: bool,
	limits: Limits,
) -> (
	int,
	Error,
) {
	if error := limits_validate(limits); error != nil {
		return 0, error
	}

	return string_encode_valid(dst, value, length_prefix, leading, huffman, limits)
}

// Caller-owned QPACK dynamic table. entries is a ring; bytes holds name and
// value octets in eviction order. Strings returned by table_field alias bytes
// and die at the next eviction or insert. No allocation.

Entry :: struct {
	name_off, name_len:   u32,
	value_off, value_len: u32,
	// What a decoder table learnt of the entry as it was inserted
	// (Table.facts), for every field line that references it.
	facts:                hpack.Field_Facts,
}

Table :: struct {
	entries:      []Entry,
	bytes:        []u8,
	max_capacity: u32,
	capacity:     u32,
	size:         u32,
	live:         int,
	oldest:       int,
	insert_count: u64,
	origin:       int,
	used:         int,
	max_name:     u32,
	// A decoder's table: each insert looks up its name's token and checks
	// its name and value once (Entry.facts). An encoder's does not.
	facts:        bool,
	ready:        bool,
}

table_init :: proc(
	table: ^Table,
	entries: []Entry,
	storage: []u8,
	max_capacity,
	max_name: u32,
) -> Error {
	if table == nil {
		return .Invalid_Config
	}

	if max_capacity > MAX_TABLE_CAPACITY || max_name == 0 || max_name > MAX_STRING_BYTES {
		return .Invalid_Config
	}

	need := int(max_capacity / 32)

	if max_capacity >= 32 && len(entries) < need {
		return .Invalid_Config
	}

	if max_capacity > 0 && len(storage) < int(max_capacity) {
		return .Invalid_Config
	}

	table^ = Table {
		entries      = entries,
		bytes        = storage,
		max_capacity = max_capacity,
		max_name     = max_name,
		ready        = true,
	}

	return {}
}

table_field :: proc(table: ^Table, absolute: u64) -> (name, value: string, ok: bool) {
	if table == nil || !table.ready || table.live == 0 {
		return "", "", false
	}

	oldest := table.insert_count - u64(table.live)

	if absolute < oldest || absolute >= table.insert_count {
		return "", "", false
	}

	nth := int(absolute - oldest)
	entry := table.entries[(table.oldest + nth) % len(table.entries)]
	name = string(table.bytes[entry.name_off:entry.name_off + entry.name_len])
	value = string(table.bytes[entry.value_off:entry.value_off + entry.value_len])

	return name, value, true
}

// table_field with the entry's facts (Entry.facts).
table_entry :: proc(
	table: ^Table,
	absolute: u64,
) -> (
	name, value: string,
	facts: hpack.Field_Facts,
	ok: bool,
) {
	if table == nil || !table.ready || table.live == 0 {
		return "", "", {}, false
	}

	oldest := table.insert_count - u64(table.live)

	if absolute < oldest || absolute >= table.insert_count {
		return "", "", {}, false
	}

	entry := table.entries[(table.oldest + int(absolute - oldest)) % len(table.entries)]
	name = string(table.bytes[entry.name_off:entry.name_off + entry.name_len])
	value = string(table.bytes[entry.value_off:entry.value_off + entry.value_len])

	return name, value, entry.facts, true
}

// relative 0 is the most recently inserted entry (encoder-stream indexing).
table_relative :: proc(table: ^Table, relative: u64) -> (absolute: u64, ok: bool) {
	if table == nil || !table.ready || relative >= u64(table.live) {
		return 0, false
	}

	return table.insert_count - relative - 1, true
}

table_find :: proc(
	table: ^Table,
	name,
	value: string,
) -> (full, name_only: u64, found_full, found_name: bool) {
	if table == nil || !table.ready {
		return 0, 0, false, false
	}

	for nth := table.live - 1; nth >= 0; nth -= 1 {
		absolute := table.insert_count - u64(table.live) + u64(nth)
		have_name, have_value, ok := table_field(table, absolute)

		if !ok || have_name != name {
			continue
		}

		if !found_name {
			name_only = absolute
			found_name = true
		}

		if have_value == value {
			return absolute, name_only, true, true
		}
	}

	return 0, name_only, false, found_name
}

entry_cost :: proc(name_len, value_len: int) -> (u32, bool) {
	if name_len < 0 || value_len < 0 {
		return 0, false
	}

	sum := u64(name_len) + u64(value_len)

	if sum > u64(MAX_STRING_BYTES) || sum + 32 > 0xffffffff {
		return 0, false
	}

	return u32(sum + 32), true
}

table_live_entry :: proc(table: ^Table, nth_oldest: int) -> Entry {
	return table.entries[(table.oldest + nth_oldest) % len(table.entries)]
}

// Evictability is decided by the caller: known_received == ~u64(0) and a nil
// ref list evicts any oldest entry. A ref protects absolute indices in
// [min_index, required_insert).
Section_Ref :: struct {
	stream_id:       u64,
	required_insert: u64,
	min_index:       u64,
	used:            bool,
	sequence:        u64,
}

entry_evictable :: proc(absolute, known_received: u64, refs: []Section_Ref) -> bool {
	if absolute >= known_received {
		return false
	}

	for ref in refs {
		if ref.used && absolute >= ref.min_index && absolute < ref.required_insert {
			return false
		}
	}

	return true
}

table_evict_one :: proc(table: ^Table) {
	entry := table.entries[table.oldest]
	nbytes := int(entry.name_len + entry.value_len)
	cost, _ := entry_cost(int(entry.name_len), int(entry.value_len))
	table.origin += nbytes
	table.used -= nbytes
	table.size -= cost
	table.live -= 1

	if len(table.entries) > 0 {
		table.oldest = (table.oldest + 1) % len(table.entries)
	}

	if table.live == 0 {
		table.oldest = 0
		table.origin = 0
		table.used = 0
		table.size = 0
	}
}

table_compact :: proc(table: ^Table) {
	if table.origin == 0 || table.used == 0 {
		if table.used == 0 {
			table.origin = 0
		}

		return
	}

	copy(table.bytes[:table.used], table.bytes[table.origin:table.origin + table.used])
	shift := u32(table.origin)

	for nth in 0 ..< table.live {
		index := (table.oldest + nth) % len(table.entries)
		table.entries[index].name_off -= shift
		table.entries[index].value_off -= shift
	}

	table.origin = 0
}

// Plans evictions without mutating. add is the protocol size of the new entry
// (0 when only shrinking capacity). enforce selects encoder eviction rules.
table_plan :: proc(
	table: ^Table,
	add, capacity: u32,
	known_received: u64,
	refs: []Section_Ref,
	enforce: bool,
) -> (
	evict: int,
	error: Error,
) {
	size := table.size
	live := table.live
	absolute := table.insert_count - u64(table.live)
	evict = 0
	for size + add > capacity {
		if live == 0 {
			return 0, .Limit_Exceeded
		}

		if enforce && !entry_evictable(absolute, known_received, refs) {
			return 0, .Limit_Exceeded
		}

		entry := table_live_entry(table, evict)
		cost, ok := entry_cost(int(entry.name_len), int(entry.value_len))

		if !ok || cost > size {
			return 0, .Invalid_Input
		}

		size -= cost
		live -= 1
		absolute += 1
		evict += 1
	}

	return evict, {}
}

table_set_capacity :: proc(
	table: ^Table,
	capacity: u32,
	known_received: u64,
	refs: []Section_Ref,
	enforce: bool,
) -> Error {
	if table == nil || !table.ready {
		return .Invalid_Config
	}

	if capacity > table.max_capacity {
		return .Limit_Exceeded
	}

	evict, error := table_plan(table, 0, capacity, known_received, refs, enforce)

	if error != nil {
		return error
	}

	for _ in 0 ..< evict {
		table_evict_one(table)
	}

	table.capacity = capacity
	return {}
}

// staged means name and value already sit in scratch and survive eviction.
// Otherwise they are copied into scratch before any table mutation. scratch
// must not alias table.bytes. On error the table is unchanged.
table_insert :: proc(
	table: ^Table,
	name, value: string,
	scratch: []u8,
	known_received: u64,
	refs: []Section_Ref,
	enforce, staged: bool,
) -> Error {
	if table == nil || !table.ready {
		return .Invalid_Config
	}

	if len(name) > int(table.max_name) || len(value) > int(table.max_name) {
		return .Limit_Exceeded
	}

	cost, ok := entry_cost(len(name), len(value))

	if !ok {
		return .Invalid_Input
	}

	if cost > table.capacity {
		return .Limit_Exceeded
	}

	evict, error := table_plan(table, cost, table.capacity, known_received, refs, enforce)

	if error != nil {
		return error
	}

	freed := 0

	for nth in 0 ..< evict {
		entry := table_live_entry(table, nth)
		freed += int(entry.name_len + entry.value_len)
	}

	nbytes := len(name) + len(value)

	if table.used - freed + nbytes > len(table.bytes) {
		return .Limit_Exceeded
	}

	if table.live - evict + 1 > len(table.entries) {
		return .Limit_Exceeded
	}

	if len(scratch) < nbytes {
		return .Destination_Undersized
	}

	if staged && nbytes > 0 && bytes.alias(scratch[:nbytes], table.bytes) {
		return .Overlapping_Buffers
	}

	stable_name := name
	stable_value := value

	if !staged {
		name_bytes := transmute([]u8)name
		value_bytes := transmute([]u8)value

		if (len(name_bytes) > 0 && bytes.alias(name_bytes, scratch[:nbytes])) {
			return .Overlapping_Buffers
		}

		if (len(value_bytes) > 0 && bytes.alias(value_bytes, scratch[:nbytes])) {
			return .Overlapping_Buffers
		}

		if (nbytes > 0 && bytes.alias(scratch[:nbytes], table.bytes)) {
			return .Overlapping_Buffers
		}

		copy(scratch[:len(name)], name_bytes)
		copy(scratch[len(name):nbytes], value_bytes)
		stable_name = string(scratch[:len(name)])
		stable_value = string(scratch[len(name):nbytes])
	}

	for _ in 0 ..< evict {
		table_evict_one(table)
	}

	// Evicted octets are reclaimed only when the tail has no room. Storage of
	// twice the capacity (qpack_transport_init) makes that once per capacity
	// of inserted octets, so a peer cannot buy a move of the whole table with
	// each one-octet instruction.
	if table.origin + table.used + nbytes > len(table.bytes) {
		table_compact(table)
	}

	off := table.origin + table.used
	copy(table.bytes[off:], stable_name)
	copy(table.bytes[off + len(stable_name):], stable_value)
	index := 0

	if len(table.entries) > 0 {
		index = (table.oldest + table.live) % len(table.entries)
	}

	table.entries[index] = Entry {
		name_off  = u32(off),
		name_len  = u32(len(name)),
		value_off = u32(off + len(name)),
		value_len = u32(len(value)),
	}

	if table.facts {
		table.entries[index].facts = hpack.field_facts({ name = stable_name, value = stable_value })
	}

	table.used += nbytes
	table.size += cost
	table.live += 1
	table.insert_count += 1
	return {}
}

// RFC 9204 Appendix A. Indexed from 0. Values are copied exactly, including
// the uppercase FALSE/TRUE credentials entries and the lowercase HSTS tokens.

@(rodata)
STATIC_TABLE := [?]Field {
	{ ":authority", "", false },
	{ ":path", "/", false },
	{ "age", "0", false },
	{ "content-disposition", "", false },
	{ "content-length", "0", false },
	{ "cookie", "", false },
	{ "date", "", false },
	{ "etag", "", false },
	{ "if-modified-since", "", false },
	{ "if-none-match", "", false },
	{ "last-modified", "", false },
	{ "link", "", false },
	{ "location", "", false },
	{ "referer", "", false },
	{ "set-cookie", "", false },
	{ ":method", "CONNECT", false },
	{ ":method", "DELETE", false },
	{ ":method", "GET", false },
	{ ":method", "HEAD", false },
	{ ":method", "OPTIONS", false },
	{ ":method", "POST", false },
	{ ":method", "PUT", false },
	{ ":scheme", "http", false },
	{ ":scheme", "https", false },
	{ ":status", "103", false },
	{ ":status", "200", false },
	{ ":status", "304", false },
	{ ":status", "404", false },
	{ ":status", "503", false },
	{ "accept", "*/*", false },
	{ "accept", "application/dns-message", false },
	{ "accept-encoding", "gzip, deflate, br", false },
	{ "accept-ranges", "bytes", false },
	{ "access-control-allow-headers", "cache-control", false },
	{ "access-control-allow-headers", "content-type", false },
	{ "access-control-allow-origin", "*", false },
	{ "cache-control", "max-age=0", false },
	{ "cache-control", "max-age=2592000", false },
	{ "cache-control", "max-age=604800", false },
	{ "cache-control", "no-cache", false },
	{ "cache-control", "no-store", false },
	{ "cache-control", "public, max-age=31536000", false },
	{ "content-encoding", "br", false },
	{ "content-encoding", "gzip", false },
	{ "content-type", "application/dns-message", false },
	{ "content-type", "application/javascript", false },
	{ "content-type", "application/json", false },
	{ "content-type", "application/x-www-form-urlencoded", false },
	{ "content-type", "image/gif", false },
	{ "content-type", "image/jpeg", false },
	{ "content-type", "image/png", false },
	{ "content-type", "text/css", false },
	{ "content-type", "text/html; charset=utf-8", false },
	{ "content-type", "text/plain", false },
	{ "content-type", "text/plain;charset=utf-8", false },
	{ "range", "bytes=0-", false },
	{ "strict-transport-security", "max-age=31536000", false },
	{ "strict-transport-security", "max-age=31536000; includesubdomains", false },
	{ "strict-transport-security", "max-age=31536000; includesubdomains; preload", false },
	{ "vary", "accept-encoding", false },
	{ "vary", "origin", false },
	{ "x-content-type-options", "nosniff", false },
	{ "x-xss-protection", "1; mode=block", false },
	{ ":status", "100", false },
	{ ":status", "204", false },
	{ ":status", "206", false },
	{ ":status", "302", false },
	{ ":status", "400", false },
	{ ":status", "403", false },
	{ ":status", "421", false },
	{ ":status", "425", false },
	{ ":status", "500", false },
	{ "accept-language", "", false },
	{ "access-control-allow-credentials", "FALSE", false },
	{ "access-control-allow-credentials", "TRUE", false },
	{ "access-control-allow-headers", "*", false },
	{ "access-control-allow-methods", "get", false },
	{ "access-control-allow-methods", "get, post, options", false },
	{ "access-control-allow-methods", "options", false },
	{ "access-control-expose-headers", "content-length", false },
	{ "access-control-request-headers", "content-type", false },
	{ "access-control-request-method", "get", false },
	{ "access-control-request-method", "post", false },
	{ "alt-svc", "clear", false },
	{ "authorization", "", false },
	{ "content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'", false },
	{ "early-data", "1", false },
	{ "expect-ct", "", false },
	{ "forwarded", "", false },
	{ "if-range", "", false },
	{ "origin", "", false },
	{ "purpose", "prefetch", false },
	{ "server", "", false },
	{ "timing-allow-origin", "*", false },
	{ "upgrade-insecure-requests", "1", false },
	{ "user-agent", "", false },
	{ "x-forwarded-for", "", false },
	{ "x-frame-options", "deny", false },
	{ "x-frame-options", "sameorigin", false },
}

STATIC_COUNT :: len(STATIC_TABLE)

static_get :: proc(index: u64) -> (Field, bool) {
	if index >= u64(STATIC_COUNT) {
		return {}, false
	}

	return STATIC_TABLE[index], true
}

// The token (hpack.field_token) of each static entry's name: the HPACK
// static table's first index with that name, or 255 (FIELD_TOKEN_NONE).
@(rodata)
STATIC_TOKENS := [STATIC_COUNT]u8 {
	1, 4, 21, 25, 28, 32, 33, 34, 40, 41, 44, 45, 46, 51, 55, 2, 2, 2, 2, 2, 2, 2, 6, 6, 8, 8, 8,
	8, 8, 19, 19, 16, 18, 255, 255, 20, 24, 24, 24, 24, 24, 24, 26, 26, 31, 31, 31, 31, 31, 31,
	31, 31, 31, 31, 31, 50, 56, 56, 56, 59, 59, 255, 255, 8, 8, 8, 8, 8, 8, 8, 8, 8, 17, 255, 255,
	255, 255, 255, 255, 255, 255, 255, 255, 255, 23, 255, 255, 255, 255, 42, 255, 255, 54, 255,
	255, 58, 255, 255, 255,
}

// The next static entry with the same name as each entry, or -1.
@(rodata)
STATIC_NEXT := [STATIC_COUNT]i8 {
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 16, 17, 18, 19, 20, 21, -1, 23,
	-1, 25, 26, 27, 28, 63, 30, -1, -1, -1, 34, 75, -1, 37, 38, 39, 40, 41, -1, 43, -1, 45, 46,
	47, 48, 49, 50, 51, 52, 53, 54, -1, -1, 57, 58, -1, 60, -1, -1, -1, 64, 65, 66, 67, 68, 69,
	70, 71, -1, -1, 74, -1, -1, 77, 78, -1, -1, -1, 82, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
	-1, -1, -1, -1, -1, 98, -1,
}

// The first static entry with name, or -1: a switch on the length, then on
// the few names of that length, not a scan of the table.
static_name_first :: proc(name: string) -> int {
	switch len(name) {
	case 3:
		switch name {
		case "age":
			return 2
		}
	case 4:
		switch name {
		case "date":
			return 6
		case "etag":
			return 7
		case "link":
			return 11
		case "vary":
			return 59
		}
	case 5:
		switch name {
		case ":path":
			return 1
		case "range":
			return 55
		}
	case 6:
		switch name {
		case "cookie":
			return 5
		case "accept":
			return 29
		case "origin":
			return 90
		case "server":
			return 92
		}
	case 7:
		switch name {
		case "referer":
			return 13
		case ":method":
			return 15
		case ":scheme":
			return 22
		case ":status":
			return 24
		case "alt-svc":
			return 83
		case "purpose":
			return 91
		}
	case 8:
		switch name {
		case "location":
			return 12
		case "if-range":
			return 89
		}
	case 9:
		switch name {
		case "expect-ct":
			return 87
		case "forwarded":
			return 88
		}
	case 10:
		switch name {
		case ":authority":
			return 0
		case "set-cookie":
			return 14
		case "early-data":
			return 86
		case "user-agent":
			return 95
		}
	case 12:
		switch name {
		case "content-type":
			return 44
		}
	case 13:
		switch name {
		case "if-none-match":
			return 9
		case "last-modified":
			return 10
		case "accept-ranges":
			return 32
		case "cache-control":
			return 36
		case "authorization":
			return 84
		}
	case 14:
		switch name {
		case "content-length":
			return 4
		}
	case 15:
		switch name {
		case "accept-encoding":
			return 31
		case "accept-language":
			return 72
		case "x-forwarded-for":
			return 96
		case "x-frame-options":
			return 97
		}
	case 16:
		switch name {
		case "content-encoding":
			return 42
		case "x-xss-protection":
			return 62
		}
	case 17:
		switch name {
		case "if-modified-since":
			return 8
		}
	case 19:
		switch name {
		case "content-disposition":
			return 3
		case "timing-allow-origin":
			return 93
		}
	case 22:
		switch name {
		case "x-content-type-options":
			return 61
		}
	case 23:
		switch name {
		case "content-security-policy":
			return 85
		}
	case 25:
		switch name {
		case "strict-transport-security":
			return 56
		case "upgrade-insecure-requests":
			return 94
		}
	case 27:
		switch name {
		case "access-control-allow-origin":
			return 35
		}
	case 28:
		switch name {
		case "access-control-allow-headers":
			return 33
		case "access-control-allow-methods":
			return 76
		}
	case 29:
		switch name {
		case "access-control-expose-headers":
			return 79
		case "access-control-request-method":
			return 81
		}
	case 30:
		switch name {
		case "access-control-request-headers":
			return 80
		}
	case 32:
		switch name {
		case "access-control-allow-credentials":
			return 73
		}
	}

	return -1
}

// full and name_only are -1 when absent. The first static name match is kept.
static_find :: proc(name, value: string) -> (full, name_only: int) {
	name_only = static_name_first(name)

	for index := name_only; index >= 0; index = int(STATIC_NEXT[index]) {
		if STATIC_TABLE[index].value == value {
			return index, name_only
		}
	}

	return -1, name_only
}
