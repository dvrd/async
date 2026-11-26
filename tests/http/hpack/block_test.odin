package hpack

import rt "base:runtime"
import "core:bytes"
import "core:mem"
import "core:testing"

@(private)
block_test_fields :: proc(t: ^testing.T, actual, expected: []Field) {
	testing.expect_value(t, len(actual), len(expected))

	for field, i in actual {
		if i >= len(expected) {
			break
		}; testing.expect_value(t, field, expected[i])
	}
}
@(private)
block_test_decode :: proc(d: ^Decoder, s: ^Field_Section, wire: []u8, budget: u32 = 64) -> Block_Result {
	if error := decoder_begin(d, s); error.kind != .None {
		return {status = .Failed, error = error}
	}

	at := 0
	result: Block_Result

	for {
		result = decoder_feed(d, wire[at:], true, budget)
		at += result.consumed

		if result.status != .Yield {
			break
		}
	}

	return result
}
@(test)
hpack_block_limits :: proc(t: ^testing.T) {
	block_test_updates(t)
	block_test_malformed(t)
	block_test_transaction(t)
	block_test_ownership(t)
	block_test_allocations(t)
	block_test_grants(t)
	block_test_reuse_and_maximum(t)
	block_test_reentrant_disposal(t)
}
@(private)
block_test_updates :: proc(t: ^testing.T) {
	d: Decoder
	e: Encoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator()).kind, .None)
	defer decoder_destroy(&d)
	testing.expect_value(t, encoder_init(&e, DEFAULT_LIMITS, 4096, rt.heap_allocator()).kind, .None)
	defer encoder_destroy(&e)
	testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()).kind, .None)
	defer section_destroy(&s)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()

	for size in ([]u32{128, 0, 256}) {
		testing.expect_value(t, encoder_set_allowed(&e, size).kind, .None)
		testing.expect_value(t, decoder_set_allowed(&d, size).kind, .None)
	}

	output: [128]u8
	// RFC7541 4.2 smallest then final, not only final. Zero clears all.
	n, error := encoder_encode(&e, output[:], nil, false)
	testing.expect_value(t, error.kind, .None)
	testing.expect(t, bytes.equal(output[:n], []u8{0x20, 0x3f, 0xe1, 0x01}))
	testing.expect_value(t, block_test_decode(&d, &s, output[:n], 1).status, .Ready)
	testing.expect_value(t, section_reset(&s).kind, .None)
	// Growth alone does not require a peer to increase its chosen current max.
	testing.expect_value(t, decoder_set_allowed(&d, 4096).kind, .None)
	testing.expect_value(t, block_test_decode(&d, &s, []u8{0x82}).status, .Ready)
	testing.expect_value(t, section_reset(&s).kind, .None)
	testing.expect_value(t, decoder_set_allowed(&d, 0).kind, .None)
	testing.expect_value(t, block_test_decode(&d, &s, nil).error.kind, .Invalid_Table_Update)
	testing.expect_value(t, decoder_begin(&d, &s).kind, .Poisoned)
	// Explicit zero cannot masquerade as RFC initial4096.
	limits := DEFAULT_LIMITS
	limits.table_bytes = 0
	other: Decoder
	testing.expect_value(t, decoder_init(&other, limits, 4096, rt.heap_allocator()).kind, .Invalid_Config)
	testing.expect_value(t, decoder_init(&other, limits, 0, rt.heap_allocator()).kind, .None)
	decoder_destroy(&other)
}
@(private)
block_test_malformed :: proc(t: ^testing.T) {
	for vector in ([]struct {
			wire: []u8,
			kind: Error_Kind,
		} {
			{[]u8{0x80}, .Invalid_Index},
			{[]u8{0xbe}, .Invalid_Index},
			{[]u8{0xff}, .Invalid_Input},
			{[]u8{0x40}, .Invalid_Input},
			{[]u8{0x00, 1, 'x'}, .Invalid_Input},
			{[]u8{0x00, 1, 'x', 0x81, 0xff}, .Invalid_Huffman},
			{[]u8{0x82, 0x20}, .Invalid_Table_Update},
			{[]u8{0x20, 0x20, 0x20}, .Invalid_Table_Update},
			{[]u8{0x3f, 0xe2, 0x1f}, .Invalid_Table_Update},
		}) {
		d: Decoder
		s: Field_Section
		testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator()).kind, .None)
		testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()).kind, .None)
		result := block_test_decode(&d, &s, vector.wire, 1)
		testing.expect_value(t, result.status, .Failed)
		testing.expect_value(t, result.error.kind, vector.kind)
		_, published := section_fields(&s)
		testing.expect(t, !published)
		testing.expect_value(t, decoder_feed(&d, nil, true, 1).error.kind, .Poisoned)
		decoder_destroy(&d)
		section_destroy(&s)
	}

	// Ordered minimum cannot disappear when final allowance grows again.
	for wire in ([]([]u8){[]u8{0x3f, 0xe1, 1}, []u8{0x82}, nil}) {
		d: Decoder
		s: Field_Section
		_ = decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator())
		_ = section_init(&s, DEFAULT_LIMITS, rt.heap_allocator())
		_ = decoder_set_allowed(&d, 0)
		_ = decoder_set_allowed(&d, 256)
		testing.expect_value(t, block_test_decode(&d, &s, wire).error.kind, .Invalid_Table_Update)
		decoder_destroy(&d)
		section_destroy(&s)
	}

	for mode in 0 ..< 5 {
		limits := DEFAULT_LIMITS

		switch mode {
		case 0:
			limits.fields = 0; case 1:
			limits.decoded_field_bytes = 41; case 2:
			limits.string_bytes = 2; case 3:
			limits.encoded_block_bytes = 0; case 4:
			limits.integer_octets = 1
		}

		d: Decoder
		s: Field_Section
		_ = decoder_init(&d, limits, 4096, rt.heap_allocator())
		_ = section_init(&s, limits, rt.heap_allocator())
		wire := []u8{0x82}

		if mode == 2 {
			wire = []u8{0x02, 3, 'G', 'E', 'T'}
		}

		if mode == 4 {
			wire = []u8{0xff, 0x00}
		}

		result := block_test_decode(&d, &s, wire)

		if mode == 0 {
			// A section over its field count is decoded and dropped: the
			// decoder stays usable (RFC 9113 section 10.5.1).
			testing.expect_value(t, result.status, Block_Status.Ready)
			testing.expect(t, result.oversized)
			fields, ready := section_fields(&s)
			testing.expect(t, ready && len(fields) == 0)
			testing.expect_value(t, section_reset(&s).kind, .None)
			testing.expect_value(t, decoder_begin(&d, &s).kind, .None)
			decoder_abort(&d)
		} else {
			// Limits under which a string cannot be held even alone, the
			// wire buffer and the integer width stay fatal.
			testing.expect_value(t, result.error.kind, .Limit_Exceeded)
		}

		decoder_destroy(&d)
		section_destroy(&s)
	}
}
@(private)
block_test_transaction :: proc(t: ^testing.T) {
	e: Encoder
	testing.expect_value(t, encoder_init(&e, DEFAULT_LIMITS, 4096, rt.heap_allocator()).kind, .None)
	defer encoder_destroy(&e)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	fields := []Field{{name = "x", value = "one"}}
	output: [32]u8

	for &octet in output {
		octet = 0xaa
	}

	before := output
	_, error := encoder_encode(&e, output[:1], fields, false)
	testing.expect_value(t, error.kind, .Destination_Undersized)
	testing.expect_value(t, output, before)
	n, success := encoder_encode(&e, output[:], fields, false)
	testing.expect_value(t, success.kind, .None)
	testing.expect(t, bytes.equal(output[:n], []u8{0x40, 1, 'x', 3, 'o', 'n', 'e'}))
	// Failed call must not insert, but a successful call must insert.
	n, success = encoder_encode(&e, output[:], fields, false)
	testing.expect_value(t, success.kind, .None)
	testing.expect(t, bytes.equal(output[:n], []u8{0xbe}))
	fields[0].never_indexed = true
	n, success = encoder_encode(&e, output[:], fields, false)
	testing.expect_value(t, success.kind, .None)
	testing.expect(t, bytes.equal(output[:n], []u8{0x1f, 0x2f, 3, 'o', 'n', 'e'}))
	// Source octets cannot be overwritten by successful output.
	alias: [8]u8
	alias[0] = 'x'
	alias[1] = 'v'
	snapshot := alias
	_, error = encoder_encode(&e, alias[:], []Field{{name = string(alias[:1]), value = "v"}}, false)
	testing.expect_value(t, error.kind, .Overlapping_Buffers)
	testing.expect_value(t, alias, snapshot)
	// Pending table updates survive local output admission failure.
	testing.expect_value(t, encoder_set_allowed(&e, 0).kind, .None)
	before = output
	_, error = encoder_encode(&e, output[:0], nil, false)
	testing.expect_value(t, error.kind, .Destination_Undersized)
	testing.expect_value(t, output, before)
	n, success = encoder_encode(&e, output[:], nil, false)
	testing.expect_value(t, success.kind, .None)
	testing.expect(t, bytes.equal(output[:n], []u8{0x20}))
	// Descriptor storage is immutable input too, including with empty strings.
	_, error = encoder_encode(&e, mem.byte_slice(raw_data(fields), len(fields) * size_of(Field)), fields, false)
	testing.expect_value(t, error.kind, .Overlapping_Buffers)
	// Raw binary duplicates and methods are untouched by compression.
	n, success = encoder_encode(
		&e,
		output[:],
		[]Field{{name = "\x00\xff", value = "\x01\x80", never_indexed = true}},
		false,
		.Without,
	)
	testing.expect_value(t, success.kind, .None)
	testing.expect(t, bytes.equal(output[:n], []u8{0x10, 2, 0, 0xff, 2, 1, 0x80}))
}
@(private)
block_test_ownership :: proc(t: ^testing.T) {
	d: Decoder
	a, b: Field_Section
	_ = decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator())
	_ = section_init(&a, DEFAULT_LIMITS, rt.heap_allocator())
	_ = section_init(&b, DEFAULT_LIMITS, rt.heap_allocator())
	defer section_destroy(&a); defer section_destroy(&b)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	testing.expect_value(t, block_test_decode(&d, &a, []u8{0x40, 1, 'x', 3, 'o', 'l', 'd'}).status, .Ready)
	av, ok := section_fields(&a)
	testing.expect(t, ok)
	testing.expect_value(t, block_test_decode(&d, &b, []u8{0x20, 0x40, 1, 'y', 3, 'n', 'e', 'w'}).status, .Ready)
	decoder_destroy(&d)
	block_test_fields(t, av, []Field{{name = "x", value = "old"}})
	bv, bok := section_fields(&b)
	testing.expect(t, bok)
	block_test_fields(t, bv, []Field{{name = "y", value = "new"}})
	// Busy owners cannot be reset/destroyed while borrowed by a decoder.
	_ = section_reset(&a)
	_ = decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator())
	_ = decoder_begin(&d, &a)
	testing.expect_value(t, section_reset(&a).kind, .Invalid_Input)
	section_destroy(&a)
	testing.expect_value(t, decoder_feed(&d, []u8{0x82}, false, 0).status, .Yield)
	testing.expect_value(t, decoder_set_allowed(&d, 0).kind, .Invalid_Input)
	decoder_abort(&d)
	testing.expect_value(t, decoder_begin(&d, &a).kind, .Poisoned)
	decoder_destroy(&d)
	testing.expect_value(t, section_reset(&a).kind, .None)
}
@(private)
block_test_allocations :: proc(t: ^testing.T) {
	// Every allocation point of all three independent owner constructors.
	for constructor in 0 ..< 3 {
		points := 5 if constructor == 0 else (3 if constructor == 1 else 2)

		for failure in 1 ..= points {
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
			state := Block_Test_Fail {
				backing = mem.tracking_allocator(&track),
				fail_at = failure,
			}

			allocator := mem.Allocator {
				procedure = block_test_fail_allocator,
				data      = &state,
			}

			e: Encoder
			d: Decoder
			s: Field_Section
			error: Error

			switch constructor {
			case 0:
				error = encoder_init(&e, DEFAULT_LIMITS, 4096, allocator); case 1:
				error = decoder_init(&d, DEFAULT_LIMITS, 4096, allocator); case 2:
				error = section_init(&s, DEFAULT_LIMITS, allocator)
			}

			testing.expect_value(t, error.kind, .Allocation_Failed)
			testing.expect_value(t, track.current_memory_allocated, i64(0))
			encoder_destroy(&e)
			decoder_destroy(&d)
			section_destroy(&s)
			testing.expect_value(t, len(track.bad_free_array), 0)
			mem.tracking_allocator_destroy(&track)
		}
	}
}

@(private)
Block_Test_Fail :: struct {
	backing:              mem.Allocator,
	allocations, fail_at: int,
}
@(private)
block_test_fail_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Block_Test_Fail)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.allocations += 1

		if state.allocations == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}
@(private)
Block_Test_Grant :: struct {
	backing:              mem.Allocator,
	calls, fail_at, mode: int,
	grant, raw_grant:     []u8,
}
@(private)
block_test_grant_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Block_Test_Grant)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.calls += 1

		if state.calls == state.fail_at {
			if state.mode == 1 {
				return nil, nil
			}

			requested := size

			if state.mode == 2 {
				requested = size / 2
			}

			if state.mode == 3 {
				requested = size + 1
			}

			if state.mode == 4 {
				requested = size + alignment
			}

			grant, error := state.backing.procedure(
				state.backing.data,
				mode,
				requested,
				alignment,
				old_memory,
				old_size,
				location,
			)
			assert(error == nil)
			state.raw_grant = grant

			if state.mode == 4 {
				grant = grant[1:1 + size]
			}

			state.grant = grant

			if state.mode == 0 {
				return grant, .Out_Of_Memory
			}

			return grant, nil
		}
	}
	if mode == .Free && raw_data(state.grant) != nil && old_memory == raw_data(state.grant) {
		assert(old_size == len(state.grant))
		raw := state.raw_grant
		state.grant, state.raw_grant = nil, nil
		return state.backing.procedure(state.backing.data, mode, size, alignment, raw_data(raw), len(raw), location)
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}
@(private)
block_test_grants :: proc(t: ^testing.T) {
	// Four malformed grants at every allocation point, plus misalignment at
	// every typed metadata allocation; exact raw Free size is checked by fixture.
	for constructor in 0 ..< 3 {
		points := 5 if constructor == 0 else (3 if constructor == 1 else 2)

		for point in 1 ..= points {
			for mode in 0 ..< 5 {
				typed :=
					(constructor == 0 && (point == 3 || point == 5)) ||
					(constructor == 1 && point == 3) ||
					(constructor == 2 && point == 2)

				if mode == 4 && !typed {
					continue
				}

				track: mem.Tracking_Allocator
				mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
				state := Block_Test_Grant {
					backing = mem.tracking_allocator(&track),
					fail_at = point,
					mode    = mode,
				}

				allocator := mem.Allocator {
					procedure = block_test_grant_allocator,
					data      = &state,
				}

				e: Encoder
				d: Decoder
				s: Field_Section
				error: Error

				switch constructor {
				case 0:
					error = encoder_init(&e, DEFAULT_LIMITS, 4096, allocator); case 1:
					error = decoder_init(&d, DEFAULT_LIMITS, 4096, allocator); case 2:
					error = section_init(&s, DEFAULT_LIMITS, allocator)
				}

				testing.expect_value(t, error.kind, .Allocation_Failed)
				testing.expect_value(t, error.allocation, mem.Allocator_Error.Out_Of_Memory)
				testing.expect_value(t, track.current_memory_allocated, i64(0))
				encoder_destroy(&e)
				decoder_destroy(&d)
				section_destroy(&s)
				testing.expect_value(t, len(track.bad_free_array), 0)
				mem.tracking_allocator_destroy(&track)
			}
		}
	}
}
@(private)
block_test_reuse_and_maximum :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	backing := mem.tracking_allocator(&track)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = backing,
		array_allocator = backing,
		block_size = 4096,
		out_band_size = 2048,
	)
	allocator := mem.dynamic_arena_allocator(&arena)
	e: Encoder
	d: Decoder
	s: Field_Section
	limits := DEFAULT_LIMITS
	limits.table_bytes = 256
	limits.encoded_block_bytes = 512
	limits.decoded_field_bytes = 512
	limits.fields = 8
	testing.expect_value(t, encoder_init(&e, limits, 256, allocator).kind, .None)
	testing.expect_value(t, decoder_init(&d, limits, 256, allocator).kind, .None)
	testing.expect_value(t, section_init(&s, limits, allocator).kind, .None)
	physical, allocations := track.current_memory_allocated, track.total_allocation_count
	previous := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	output: [512]u8

	for i in 0 ..< 4096 {
		field := Field {
			name          = "entry",
			value         = "bounded-backing",
			never_indexed = i % 2 == 0,
		}

		n, error := encoder_encode(&e, output[:], []Field{field}, i % 3 == 0)
		testing.expect_value(t, error.kind, .None)
		testing.expect_value(t, block_test_decode(&d, &s, output[:n], 7).status, .Ready)
		actual, ok := section_fields(&s)
		testing.expect(t, ok)
		block_test_fields(t, actual, []Field{field})
		testing.expect_value(t, section_reset(&s).kind, .None)
	}

	context = previous
	testing.expect_value(t, track.current_memory_allocated, physical)
	testing.expect_value(t, track.total_allocation_count, allocations)
	encoder_destroy(&e)
	decoder_destroy(&d)
	section_destroy(&s)
	testing.expect_value(t, track.current_memory_allocated, physical)
	mem.dynamic_arena_destroy(&arena)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	// True maximum decoded cost, including+32. Reserve1MiB output/decoded backing;
	// only one field and zero dynamic reserve are needed for this wire boundary.
	limits = {
		table_bytes         = 0,
		encoded_block_bytes = MAX_ENCODED_BLOCK_BYTES,
		decoded_field_bytes = MAX_DECODED_FIELD_BYTES,
		fields              = 1,
		string_bytes        = MAX_STRING_BYTES,
		integer_octets      = 11,
	}

	value := make([]u8, int(MAX_DECODED_FIELD_BYTES) - 32, backing)
	wire := make([]u8, int(MAX_ENCODED_BLOCK_BYTES), backing)

	for &octet, i in value {
		octet = u8(i % 251)
	}

	testing.expect_value(t, encoder_init(&e, limits, 0, backing).kind, .None)
	testing.expect_value(t, decoder_init(&d, limits, 0, backing).kind, .None)
	testing.expect_value(t, section_init(&s, limits, backing).kind, .None)
	n, error := encoder_encode(&e, wire, []Field{{value = string(value)}}, false, .Without)
	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, block_test_decode(&d, &s, wire[:n], 8192).status, .Ready)
	actual, ok := section_fields(&s)
	testing.expect(t, ok)
	block_test_fields(t, actual, []Field{{value = string(value)}})
	encoder_destroy(&e)
	decoder_destroy(&d)
	section_destroy(&s)
	delete(value, backing)
	delete(wire, backing)
	// All concrete zero limits really permit only an empty block/section.
	limits = {
		integer_octets = 11,
	}

	testing.expect_value(t, encoder_init(&e, limits, 0, {}).kind, .None)
	testing.expect_value(t, decoder_init(&d, limits, 0, {}).kind, .None)
	testing.expect_value(t, section_init(&s, limits, {}).kind, .None)
	n, error = encoder_encode(&e, nil, nil, false)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, block_test_decode(&d, &s, nil, 0).status, .Ready)
	encoder_destroy(&e)
	decoder_destroy(&d)
	section_destroy(&s)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}
@(private)
Block_Test_Reentry :: struct {
	backing:   mem.Allocator,
	owner:     rawptr,
	kind:      int,
	reentered: bool,
}
@(private)
block_test_reentry_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Block_Test_Reentry)data
	if mode == .Free && !state.reentered {
		state.reentered = true

		switch state.kind {
		case 0:
			encoder_destroy(cast(^Encoder)state.owner); case 1:
			decoder_destroy(cast(^Decoder)state.owner); case 2:
			section_destroy(cast(^Field_Section)state.owner)
		}

		free(state.owner, state.backing)
		state.owner = nil
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}
@(private)
block_test_reentrant_disposal :: proc(t: ^testing.T) {
	for kind in 0 ..< 3 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		state := Block_Test_Reentry {
			backing = mem.tracking_allocator(&track),
			kind    = kind,
		}

		allocator := mem.Allocator {
			procedure = block_test_reentry_allocator,
			data      = &state,
		}

		switch kind {
		case 0:
			owner := new(Encoder, state.backing)
			state.owner = owner
			testing.expect_value(t, encoder_init(owner, DEFAULT_LIMITS, 4096, allocator).kind, .None)
			encoder_destroy(owner)
		case 1:
			owner := new(Decoder, state.backing)
			state.owner = owner
			testing.expect_value(t, decoder_init(owner, DEFAULT_LIMITS, 4096, allocator).kind, .None)
			decoder_destroy(owner)
		case 2:
			owner := new(Field_Section, state.backing)
			state.owner = owner
			testing.expect_value(t, section_init(owner, DEFAULT_LIMITS, allocator).kind, .None)
			section_destroy(owner)
		}

		testing.expect(t, state.reentered && state.owner == nil)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
		mem.tracking_allocator_destroy(&track)
	}
}
// A discarded block still applies every representation to the table, so a
// 2-octet literal naming a large table entry must not copy that entry without
// bound: the block fails once its copies exceed the per-block budget.
@(test)
hpack_discard_mode_copy_is_bounded :: proc(t: ^testing.T) {
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator()).kind, .None)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()).kind, .None)
	defer section_destroy(&s)

	// One entry of 4000 + 0 + 32 octets whose name is 4000 octets.
	first := make([dynamic]u8, 0, 4005, rt.heap_allocator())
	defer delete(first)
	append(&first, 0x40, 0x7f, 0xa1, 0x1e)
	for _ in 0 ..< 4000 {
		append(&first, 'a')
	}
	append(&first, 0x00)
	testing.expect_value(t, block_test_decode(&d, &s, first[:]).status, .Ready)
	testing.expect_value(t, section_reset(&s).kind, .None)

	// 129 indexed fields overflow the section (discard mode), then each
	// literal with incremental indexing names entry 62, the 4000-octet name.
	second := make([dynamic]u8, 0, 129 + 2 * 20_000, rt.heap_allocator())
	defer delete(second)
	for _ in 0 ..< 129 {
		append(&second, 0x82)
	}
	for _ in 0 ..< 20_000 {
		append(&second, 0x7e, 0x00)
	}
	testing.expect(t, len(second) <= int(DEFAULT_LIMITS.encoded_block_bytes))
	result := block_test_decode(&d, &s, second[:])
	testing.expect_value(t, result.status, .Failed)
	testing.expect_value(t, result.error.kind, .Limit_Exceeded)
}
