package http2

import rt "base:runtime"
import "core:mem"
import "shared:async/owned"
import "shared:async/budget"
import "core:testing"
import "shared:async/http/hpack"
import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:slice"

connection_initial_wire :: proc(dst: []u8, role: Role, push: bool, table: u32 = 4096) -> int {
	at := 0

	if role == .Client {
		preface := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
		at += copy(dst, transmute([]u8)preface)
	}

	header := [9]u8{0, 0, 36, 4, 0, 0, 0, 0, 0}
	at += copy(dst[at:], header[:])
	settings := [36]u8 {
		0,
		1,
		u8(table >> 24),
		u8(table >> 16),
		u8(table >> 8),
		u8(table),
		0,
		2,
		0,
		0,
		0,
		u8(1 if push else 0),
		0,
		3,
		0,
		0,
		0,
		2,
		0,
		4,
		0,
		0,
		255,
		255,
		0,
		5,
		0,
		0,
		64,
		0,
		0,
		6,
		0,
		0,
		0,
		128,
	}

	return at + copy(dst[at:], settings[:])
}

@(test)
h2_control_output :: proc(t: ^testing.T) {
	for role in Role {
		connection: Connection
		assert(connection_init(&connection, connection_fixture_config(role), {}, rt.heap_allocator()) == nil)
		view, ok := connection_output_front(&connection)
		testing.expect(t, ok)
		expected: [128]u8
		count := connection_initial_wire(expected[:], role, role == .Client)
		testing.expect_value(t, len(view.bytes), count)

		for byte, i in view.bytes {
			testing.expect_value(t, byte, expected[i])
		}

		repeated, same := connection_output_front(&connection)
		testing.expect(t, same && repeated.token == view.token && raw_data(repeated.bytes) == raw_data(view.bytes))
		testing.expect(t, connection_destroy(&connection) != nil)
		bad := view.token
		bad.owner_id += 1
		testing.expect(t, connection_output_advance(&connection, bad, 1) != nil)
		testing.expect(t, connection_output_advance(&connection, view.token, -1) != nil)
		testing.expect(t, connection_output_advance(&connection, view.token, len(view.bytes) + 1) != nil)
		unchanged, live := connection_output_front(&connection)
		testing.expect(t, live && unchanged.token == view.token && len(unchanged.bytes) == count)
		assert(connection_output_advance(&connection, view.token, 0) == nil)
		next, again := connection_output_front(&connection)
		testing.expect(t, again && next.token != view.token && len(next.bytes) == count)
		testing.expect(t, connection_output_advance(&connection, view.token, 1) != nil)
		observed: [128]u8
		written := 0
		turn := 0
		schedule := [4]int{1, 2, 3, 5}

		for {
			current, pending := connection_output_front(&connection)

			if !pending {
				break
			}

			step := schedule[turn % len(schedule)]
			turn += 1
			amount := min(step, len(current.bytes))
			copy(observed[written:], current.bytes[:amount])
			written += amount
			assert(connection_output_advance(&connection, current.token, amount) == nil)
			testing.expect(t, connection_output_advance(&connection, current.token, 0) != nil)
		}

		testing.expect_value(t, written, count)

		for byte, i in observed[:written] {
			testing.expect_value(t, byte, expected[i])
		}

		assert(connection_destroy(&connection) == nil)
	}
}

Adversarial_Wire :: struct {
	data: [8192]u8,
	n:    int,
}

Adversarial_Capture :: struct {
	headers, ends, resets, terminals, sync_seen, wire_ends: int,
	last_wire_end:                                          u32,
	last_handle:                                            Stream_Handle,
	last_reset:                                             Error_Code,
	last_reset_remote:                                      bool,
	terminal:                                               Error,
	failure_scope:                                          Error_Scope,
	replies:                                                Adversarial_Wire,
}

ADVERSARIAL_SEEDS :: [3]u64{0x91137541c0ffee01, 0x7627000012345678, 0x4f4b414d49393314}

adversarial_frame :: proc(w: ^Adversarial_Wire, kind, flags: u8, id: u32, payload: []u8) {
	assert(len(payload) <= 0xffffff && w.n + 9 + len(payload) <= len(w.data))
	at := w.n
	n := u32(len(payload))
	w.data[at] = u8(n >> 16)
	w.data[at + 1] = u8(n >> 8)
	w.data[at + 2] = u8(n)
	w.data[at + 3] = kind
	w.data[at + 4] = flags
	w.data[at + 5] = u8(id >> 24)
	w.data[at + 6] = u8(id >> 16)
	w.data[at + 7] = u8(id >> 8)
	w.data[at + 8] = u8(id)
	copy(w.data[at + 9:], payload)
	w.n += 9 + len(payload)
}

adversarial_events :: proc(c: ^Connection, capture: ^Adversarial_Capture) {
	recorder := test_receive_recorder(c)

	for {
		payload, present := recorder_next(recorder)

		if !present {
			return
		}

		#partial switch event in payload {
		case Headers_Event:
			capture.headers += 1
			capture.last_handle = event.stream
			for field in event.summary.fields {
				if field.name == "x-sync" && field.value == "kept" {
					capture.sync_seen += 1
				}
			}
		case Stream_End_Event:
			capture.ends += 1
		case Reset_Event:
			capture.resets += 1; capture.last_reset = event.code; capture.last_reset_remote = event.remote
		case Terminal_Event:
			capture.terminals += 1; capture.terminal = event.error
		}
	}
}

adversarial_output :: proc(
	c: ^Connection,
	seed: ^u64,
	capture: ^Adversarial_Capture,
	startup: bool = false,
	role: Role = .Client,
) {
	tape: Adversarial_Wire
	for turn in 0 ..< 20000 {
		view, present := connection_output_front(c)

		if !present {
			break
		}

		same, again := connection_output_front(c)
		assert(again && same.token == view.token && raw_data(same.bytes) == raw_data(view.bytes))

		if turn % 11 == 0 {
			assert(connection_output_advance(c, view.token, -1) == .Invalid_Input)
			assert(connection_output_advance(c, view.token, 0) == nil)
			assert(connection_output_advance(c, view.token, 0) == .Invalid_State)
			continue
		}

		n := min(len(view.bytes), 1 + int(adversarial_random(seed) % 23))
		assert(tape.n + n <= len(tape.data))
		copy(tape.data[tape.n:], view.bytes[:n])
		tape.n += n
		assert(connection_output_advance(c, view.token, n) == nil)
		assert(connection_output_advance(c, view.token, 0) == .Invalid_State)
	}
	_, remaining := connection_output_front(c)
	assert(!remaining)
	at := 0
	if startup && role == .Client {
		assert(tape.n >= 24 && string(tape.data[:24]) == "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
		at = 24
	}
	for at < tape.n {
		assert(at + 9 <= tape.n)
		n := int(tape.data[at]) << 16 | int(tape.data[at + 1]) << 8 | int(tape.data[at + 2])
		assert(at + 9 + n <= tape.n)
		kind, flags := tape.data[at + 3], tape.data[at + 4]

		if kind == 1 && flags & 1 != 0 {
			capture.wire_ends += 1
			capture.last_wire_end =
				u32(tape.data[at + 5]) << 24 |
				u32(tape.data[at + 6]) << 16 |
				u32(tape.data[at + 7]) << 8 |
				u32(tape.data[at + 8])
		}

		if !startup && flags & 1 == 0 && (kind == 4 || kind == 6) {
			assert(kind != 6 || n == 8)
			adversarial_frame(&capture.replies, kind, 1, 0, tape.data[at + 9:at + 17] if kind == 6 else nil)
		}

		at += 9 + n
	}
}

adversarial_drive :: proc(c: ^Connection, wire: []u8, seed: ^u64, capture: ^Adversarial_Capture) -> Error {
	at := 0
	failure: Error

	for _ in 0 ..< 20000 {
		input: [37]u8
		n := 0

		if failure == nil {
			n = min(len(wire) - at, 1 + int(adversarial_random(seed) % u64(len(input))))
			copy(input[:], wire[at:at + n])
		}

		budget := u32(1 + adversarial_random(seed) % 19)
		result := connection_feed(c, input[:n], budget)
		assert(result.consumed >= 0 && result.consumed <= n && result.work_used <= budget)
		at += result.consumed

		for &b in input[:result.consumed] {
			b = 0xa5
		}

		adversarial_events(c, capture)
		adversarial_output(c, seed, capture)

		if result.error != nil {
			failure = result.error
			capture.failure_scope = result.scope
		}

		if failure != nil && capture.terminals > 0 {
			return failure
		}

		if failure == nil && at == len(wire) && (result.status == .Ready || result.status == .Need_Input) {
			return {}
		}
	}

	assert(false, "finite seeded feed schedule stalled")

	return {}
}

adversarial_settle :: proc(c: ^Connection, seed: ^u64, capture: ^Adversarial_Capture) {
	for _ in 0 ..< 20000 {
		if capture.replies.n > 0 {
			reply := capture.replies
			capture.replies = {}
			assert(adversarial_drive(c, reply.data[:reply.n], seed, capture) == nil)
		}

		budget := u32(1 + adversarial_random(seed) % 13)
		result := connection_lifecycle(c, budget)
		assert(result.error == nil && result.work_used <= budget)
		adversarial_events(c, capture)
		adversarial_output(c, seed, capture)

		if result.status == .Ready && capture.replies.n == 0 {
			return
		}
	}

	assert(false, "finite lifecycle schedule stalled")
}

adversarial_config :: proc(role: Role, scope: budget.Scope, capacity: int) -> Config {
	limits := DEFAULT_LIMITS
	limits.streams = 4
	limits.reserved_streams = 2
	limits.control_frames = capacity
	limits.body_chunks = 1
	limits.retained_body_bytes = 128
	limits.pending_settings = 4
	limits.pending_pings = 2
	limits.header_block_bytes, limits.header_list_bytes, limits.header_fields = 1024, 1024, 16

	return {role = role, limits = limits, scope = scope, initial_stream_capacity = 8}
}

adversarial_start :: proc(c: ^Connection, role: Role, seed: ^u64, capture: ^Adversarial_Capture) {
	adversarial_output(c, seed, capture, true, role)
	wire: Adversarial_Wire

	if role == .Server {
		copy(wire.data[:], transmute([]u8)string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
		wire.n = 24
	}

	adversarial_frame(&wire, 4, 0, 0, nil)
	adversarial_frame(&wire, 4, 1, 0, nil)
	assert(adversarial_drive(c, wire.data[:wire.n], seed, capture) == nil)
	assert(capture.replies.n == 0)
}

adversarial_fields :: proc() -> [5]hpack.Field {
	return {
		{":method", "CUSTOM", false},
		{":scheme", "https", false},
		{":authority", "example.test", true},
		{":path", "/", false},
		{"content-length", "0", false},
	}
}

adversarial_request :: proc(dst: []u8) -> int {
	return copy(
		dst,
		[]u8 {
			0x02,
			6,
			'C',
			'U',
			'S',
			'T',
			'O',
			'M',
			0x87,
			0x11,
			12,
			'e',
			'x',
			'a',
			'm',
			'p',
			'l',
			'e',
			'.',
			't',
			'e',
			's',
			't',
			0x84,
			0x0f,
			0x0d,
			1,
			'0',
		},
	)
}

Adversarial_Case :: struct {
	name, role, wire_hex: string,
	expected_code:        u32,
	open_local:           bool,
}

Adversarial_Document :: struct {
	seed:  u64,
	cases: []Adversarial_Case,
}

adversarial_unhex :: proc(dst: []u8, text: string) -> int {
	assert(len(text) % 2 == 0 && len(text) / 2 <= len(dst))

	for i in 0 ..< len(text) / 2 {
		value: u8

		for j in 0 ..< 2 {
			b := text[2 * i + j]
			assert(b >= '0' && b <= '9' || b >= 'a' && b <= 'f')
			digit := b - '0' if b <= '9' else b - 'a' + 10
			value = value * 16 + digit
		}

		dst[i] = value
	}

	return len(text) / 2
}

@(test)
h2_adversarial_resources :: proc(t: ^testing.T) {
	fixture_storage: [65536]u8
	arena: mem.Arena
	mem.arena_init(&arena, fixture_storage[:])
	document: Adversarial_Document
	assert(
		json.unmarshal_string(
			#load("../../../tests/testdata/http2/malformed.json"),
			&document,
			allocator = mem.arena_allocator(&arena),
		) ==
		nil,
	)
	assert(len(document.cases) > 0 && document.seed != 0)
	cases := 0

	for definition in document.cases {
		assert(definition.role == "both" || definition.role == "client" || definition.role == "server")

		for role in ([2]Role{.Client, .Server}) {
			if definition.role != "both" && (definition.role == "client") != (role == .Client) {
				continue
			}

			for initial in ADVERSARIAL_SEEDS {
				for capacity in ([2]int{1, 2}) {
					seed := initial ~ document.seed
					track: mem.Tracking_Allocator
					mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
					a := mem.tracking_allocator(&track)
					scope, se := budget.create_root({bytes = 4_000_000, streams = 8}, a)
					assert(se == .None)
					c: Connection
					assert(
						connection_init(&c, adversarial_config(role, scope, capacity), {header_sections = 2}, a) ==
						nil,
					)
					recorder: Event_Recorder
					recorder_attach(&c, &recorder)
					defer recorder_destroy(&recorder)
					capture: Adversarial_Capture
					adversarial_start(&c, role, &seed, &capture)

					if role == .Client && definition.open_local {
						fields := adversarial_fields()
						h, e := connection_open(&c, fields[:], true)
						assert(e == nil && h.stream_id == 1)
						adversarial_output(&c, &seed, &capture)
					}

					wire: Adversarial_Wire
					wire.n = adversarial_unhex(wire.data[:], definition.wire_hex)
					error := adversarial_drive(&c, wire.data[:wire.n], &seed, &capture)
					valid :=
						error == nil && capture.terminals == 0 if \
							definition.expected_code == 0 else \
							capture.failure_scope == .Connection &&
							error == Error_Code(definition.expected_code) &&
							capture.terminals == 1

					if !valid {
						fmt.printf(
							"malformed case=%s role=%v seed=%d capacity=%d expected=%d actual=%v terminals=%d\n",
							definition.name,
							role,
							initial,
							capacity,
							definition.expected_code,
							error,
							capture.terminals,
						)
					}

					testing.expect(t, valid)
					assert(connection_destroy(&c) == nil)
					usage, _ := budget.snapshot(scope)
					testing.expect_value(t, usage.used, budget.Usage{})
					budget.release_scope(&scope)
					testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
					mem.tracking_allocator_destroy(&track)
					cases += 1
				}
			}
		}
	}

	for role in ([2]Role{.Client, .Server}) {
		for initial in ADVERSARIAL_SEEDS {
			seed := initial
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
			a := mem.tracking_allocator(&track)
			scope, se := budget.create_root({bytes = 4_000_000, streams = 8}, a)
			assert(se == .None)
			c: Connection
			assert(connection_init(&c, adversarial_config(role, scope, 1), {header_sections = 2}, a) == nil)
			recorder_2: Event_Recorder
			recorder_attach(&c, &recorder_2)
			defer recorder_destroy(&recorder_2)
			capture: Adversarial_Capture
			adversarial_start(&c, role, &seed, &capture)

			if role == .Client {
				fields := adversarial_fields()
				_, e := connection_open(&c, fields[:], true)
				assert(e == nil)
				adversarial_output(&c, &seed, &capture)
			}

			block: [256]u8
			n := 0

			if role == .Server {
				n = adversarial_request(block[:])
			} else {
				n = copy(block[:], []u8{0x88, 0x0f, 0x0d, 1, '0'})
			}

			n += copy(block[n:], []u8{0x40, 6, 'x', '-', 's', 'y', 'n', 'c', 4, 'k', 'e', 'p', 't', 0, 1, 'X', 1, 'v'})
			wire: Adversarial_Wire
			adversarial_frame(&wire, 1, 5, 1, block[:n])
			assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture) == nil)
			adversarial_settle(&c, &seed, &capture)
			testing.expect(
				t,
				capture.resets == 1 &&
				capture.last_reset == .Protocol_Error &&
				capture.headers == 0 &&
				capture.terminals == 0,
			)
			testing.expect(t, !capture.last_reset_remote, "a malformed head's reset was published as the peer's")

			if role == .Client {
				fields := adversarial_fields()
				h, e := connection_open(&c, fields[:], true)
				assert(e == nil && h.stream_id == 3)
				adversarial_output(&c, &seed, &capture)
			}

			if role == .Server {
				n = adversarial_request(block[:])
			} else {
				n = copy(block[:], []u8{0x88, 0x0f, 0x0d, 1, '0'})
			}

			block[n] = 0xbe
			n += 1
			wire = {}
			adversarial_frame(&wire, 1, 5, 3, block[:n])
			assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture) == nil)
			testing.expect(t, capture.headers == 1 && capture.sync_seen == 1 && capture.terminals == 0)
			assert(connection_destroy(&c) == nil)
			usage, _ := budget.snapshot(scope)
			testing.expect_value(t, usage.used, budget.Usage{})
			budget.release_scope(&scope)
			testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
			mem.tracking_allocator_destroy(&track)
			cases += 1
		}
	}

	resource_caps := 0

	for profile in 0 ..< 3 {
		for role in ([2]Role{.Client, .Server}) {
			for initial in ADVERSARIAL_SEEDS {
				seed := initial
				track: mem.Tracking_Allocator
				mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
				a := mem.tracking_allocator(&track)
				scope, se := budget.create_root({bytes = 4_000_000, streams = 8}, a)
				assert(se == .None)
				config := adversarial_config(role, scope, 1)
				limits, _ := config.limits.?

				switch profile {
				case 0:
					limits.header_fields = 4; case 1:
					limits.header_block_bytes = 24; case 2:
					limits.header_list_bytes = 200
				}

				config.limits = limits
				c: Connection
				assert(connection_init(&c, config, {header_sections = 1}, a) == nil)
				recorder_3: Event_Recorder
				recorder_attach(&c, &recorder_3)
				defer recorder_destroy(&recorder_3)
				capture: Adversarial_Capture
				adversarial_start(&c, role, &seed, &capture)

				if role == .Client {
					fields := [4]hpack.Field {
						{":method", "GET", false},
						{":scheme", "https", false},
						{":authority", "x", false},
						{":path", "/", false},
					}

					h, e := connection_open(&c, fields[:], true, {use_huffman = false, indexing = .Without})
					assert(e == nil && h.stream_id == 1)
					adversarial_output(&c, &seed, &capture)
				}

				block: [512]u8
				n := 0

				if role == .Server {
					n = adversarial_request(block[:])
				} else {
					block[0] = 0x88
					n = 1

					if profile == 0 {
						for _ in 0 ..< 4 {
							n += copy(block[n:], []u8{0, 1, 'x', 1, 'a'})
						}
					} else {
						n += copy(block[n:], []u8{0, 1, 'x'})
						value_n := 32 if profile == 1 else 128

						if value_n == 128 {
							block[n] = 127
							block[n + 1] = 1
							n += 2
						} else {
							block[n] = u8(value_n)
							n += 1
						}

						for _ in 0 ..< value_n {
							block[n] = u8('a')
							n += 1
						}
					}
				}

				wire: Adversarial_Wire
				adversarial_frame(&wire, 1, 5, 1, block[:n])
				error := adversarial_drive(&c, wire.data[:wire.n], &seed, &capture)

				if profile == 1 {
					testing.expect(
						t,
						capture.failure_scope == .Connection && error == Error_Code.Enhance_Your_Calm && capture.terminals == 1,
					)
				} else {
					testing.expectf(t, error == nil && capture.terminals == 0, "profile %d %v: %v", profile, role, error)
					adversarial_settle(&c, &seed, &capture)

					if role == .Server {
						testing.expect_value(t, capture.headers, 1)
					} else {
						testing.expect(t, capture.resets == 1 && capture.last_reset == .Enhance_Your_Calm)
					}
				}

				assert(connection_destroy(&c) == nil)
				usage, _ := budget.snapshot(scope)
				testing.expect_value(t, usage.used, budget.Usage{})
				budget.release_scope(&scope)
				testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
				mem.tracking_allocator_destroy(&track)
				resource_caps += 1
				cases += 1
			}
		}
	}

	table_zero := 0

	for role in ([2]Role{.Client, .Server}) {
		for initial in ADVERSARIAL_SEEDS {
			seed := initial
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
			a := mem.tracking_allocator(&track)
			scope, se := budget.create_root({bytes = 4_000_000, streams = 8}, a)
			assert(se == .None)
			config := adversarial_config(role, scope, 1)
			limits, _ := config.limits.?
			limits.hpack_table_bytes = 0
			config.limits = limits
			c: Connection
			assert(connection_init(&c, config, {header_sections = 1}, a) == nil)
			recorder_4: Event_Recorder
			recorder_attach(&c, &recorder_4)
			defer recorder_destroy(&recorder_4)
			capture: Adversarial_Capture
			adversarial_start(&c, role, &seed, &capture)

			if role == .Client {
				fields := adversarial_fields()
				_, e := connection_open(&c, fields[:], true)
				assert(e == nil)
				adversarial_output(&c, &seed, &capture)
			}

			block: [256]u8
			block[0] = 0x20
			n := 1

			if role == .Server {
				n += adversarial_request(block[n:])
			} else {
				block[n] = 0x88
				n += 1
			}

			n += copy(block[n:], []u8{0x40, 6, 'x', '-', 's', 'y', 'n', 'c', 4, 'k', 'e', 'p', 't'})
			wire: Adversarial_Wire
			adversarial_frame(&wire, 1, 5, 1, block[:n])
			assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture) == nil)
			testing.expect(t, capture.headers == 1 && capture.sync_seen == 1)
			adversarial_settle(&c, &seed, &capture)

			if role == .Client {
				fields := adversarial_fields()
				h, e := connection_open(&c, fields[:], true)
				assert(e == nil && h.stream_id == 3)
				adversarial_output(&c, &seed, &capture)
			}

			n = 0

			if role == .Server {
				n = adversarial_request(block[:])
			} else {
				block[0] = 0x88
				n = 1
			}

			block[n] = 0xbe
			n += 1
			wire = {}
			adversarial_frame(&wire, 1, 5, 3, block[:n])
			error := adversarial_drive(&c, wire.data[:wire.n], &seed, &capture)
			testing.expect(t, capture.failure_scope == .Connection && error == Error_Code.Compression_Error && capture.terminals == 1)
			assert(connection_destroy(&c) == nil)
			usage, _ := budget.snapshot(scope)
			testing.expect_value(t, usage.used, budget.Usage{})
			budget.release_scope(&scope)
			testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
			mem.tracking_allocator_destroy(&track)
			table_zero += 1
			cases += 1
		}
	}

	fmt.printf(
		"h2_adversarial_resources seed=%d schedules=%d,%d,%d cases=%d fixture_definitions=%d semantic_sync=6 resource_caps=%d table_zero=%d heap0=true\n",
		document.seed,
		ADVERSARIAL_SEEDS[0],
		ADVERSARIAL_SEEDS[1],
		ADVERSARIAL_SEEDS[2],
		cases,
		len(document.cases),
		resource_caps,
		table_zero,
	)
}

@(test)
h2_unholdable_final_data_is_reported :: proc(t: ^testing.T) {
	config := crossing_config(.Client)
	limits, _ := config.limits.?
	limits.body_chunks = 0
	config.limits = limits
	c: Connection
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	h, e := connection_open(&c, fields[:], true)
	assert(e == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 4, 1, []u8{0x88})
	test_receive_frame(&wire, 0, 1, 1, []u8{'a', 'b', 'c'})
	_, fed := crossing_feed(&c, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, fed.error, nil)
	for _ in 0 ..< 100 {
		_ = connection_lifecycle(&c, 8)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
	}
	_ = h
	testing.expect_value(t, capture.terminals, 0)
	testing.expect(t, capture.ends + capture.resets >= 1, "stream finished with neither Stream_End nor Reset event")
	_ = connection_destroy(&c)
}

@(test)
h2_stream_ended_inside_a_field_block_leaves_the_idle_feed_quiet :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, []u8{0x82, 0x87, 0x84, 0x01, 1, 'h'})
	test_receive_frame(&wire, 1, FLAG_END_STREAM, 1, []u8{0x00, 1, 'a'})
	consumed, first := crossing_feed(&c, &capture, wire.bytes[:wire.n], 50)
	testing.expect(t, consumed == wire.n && first.error == nil)
	handle, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	response := [1]hpack.Field{{name = ":status", value = "204"}}
	testing.expect_value(t, connection_send_headers(&c, handle, response[:], true), nil)
	total: u32
	for i in 0 ..< 200 {
		r := connection_feed(&c, nil, 64)
		_ = connection_flush(&c, 64)
		l := connection_lifecycle(&c, 64)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
		if i >= 192 {
			total += r.work_used
			testing.expect_value(t, r.status, Status.Need_Input)
			testing.expect(t, l.status != .Yield)
		}
	}
	testing.expect(t, total <= 8, "idle feed keeps burning work while waiting for CONTINUATION")
	wire = {}
	test_receive_frame(&wire, 9, 4, 1, []u8{1, 'b'})
	test_receive_frame(&wire, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, 8})
	rest, last := crossing_feed(&c, &capture, wire.bytes[:wire.n], 50)
	testing.expect(t, rest == wire.n && last.error == nil && capture.terminals == 0)
	_ = connection_destroy(&c)
}

@(test)
h2_extended_connect_server_advertises_and_accepts_protocol :: proc(t: ^testing.T) {
	connect_test_server(t, true)
	connect_test_server(t, false)
}

connect_test_server :: proc(t: ^testing.T, initial: bool) {
	c: Connection
	assert(
		connection_init(&c, test_receive_config(.Server), {enable_connect_protocol = initial}, rt.heap_allocator()) ==
		nil,
	)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	defer assert(connection_destroy(&c) == nil)
	send, receive, valid := connection_connect_protocol(&c)
	testing.expect(t, valid && !send && receive == initial)
	capture: Test_Receive_Capture
	preface: Test_Receive_Wire
	test_receive_preface(&preface, .Server)
	result := test_receive_drive(t, &c, &capture, preface.bytes[:preface.n])
	testing.expect_value(t, result.error, nil)

	if !initial {
		_, submitted := connection_submit_settings(&c, []Setting{{.Enable_Connect_Protocol, 1}})
		testing.expect_value(t, submitted, nil)
		tape: Test_Send_Tape
		test_send_output(t, &c, &tape)
		_, enabled, ok := connection_connect_protocol(&c)
		testing.expect(t, ok && enabled)
	}

	block := []u8 {
		0x02,
		7,
		'C',
		'O',
		'N',
		'N',
		'E',
		'C',
		'T',
		0,
		9,
		':',
		'p',
		'r',
		'o',
		't',
		'o',
		'c',
		'o',
		'l',
		9,
		'w',
		'e',
		'b',
		's',
		'o',
		'c',
		'k',
		'e',
		't',
		0x87,
		0x01,
		12,
		'e',
		'x',
		'a',
		'm',
		'p',
		'l',
		'e',
		'.',
		't',
		'e',
		's',
		't',
		0x04,
		7,
		'/',
		's',
		'o',
		'c',
		'k',
		'e',
		't',
	}

	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 4, 1, block)
	result = test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.resets, 0)
	testing.expect_value(t, string(capture.method[:capture.method_n]), "CONNECT")
}

Fb :: struct {
	c:            Connection,
	inbox:        [dynamic]u8,
	at:           int,
	out:          [dynamic]u8,
	parsed:       int,
	conn_avail:   i64,
	stream_avail: [64]i64,
	peer_iw:      i64,
	updates:      [64]int,
	credit:       [64]i64,
	raise:        i64,
	sent:         [64]i64,
	got:          int,
	pause:        bool,
	unread:       [64]bool,
	headers:      [64]int,
	resets:       [64]int,
	ping_acks:    int,
	rsts:         [64]int,
	rst_code:     [64]u32,
	held:         [64]int,
	scratch:      [16384]u8,
	settings:     int,
	piece:        int,
	reads:        int,
	recorder:     Event_Recorder,
	grant:        Fb_Grant,
	unconfirmed:  bool,
	memory:       Ring_Budget,
}

Fb_Grant :: enum {
	Unasked,
	Least,
	Most,
}

fb_window :: proc(user: rawptr, least, most: i64) -> i64 {
	f := cast(^Fb)user
	return least if f.grant == .Least else most
}

fb_frame :: proc(f: ^Fb, kind: u8, flags: u8, stream: u32, payload: []u8) {
	n := len(payload)
	header := [9]u8{u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream)}
	append(&f.inbox, ..header[:])
	append(&f.inbox, ..payload)
}

fb_get32 :: proc(b: []u8) -> u32 {
	return u32(b[0]) << 24 | u32(b[1]) << 16 | u32(b[2]) << 8 | u32(b[3])
}

fb_take :: proc(f: ^Fb) -> bool {
	progress := false
	for {
		parts: [8][]u8
		token, count := connection_output_gather(&f.c, parts[:])
		if count == 0 {
			break
		}
		n := 0
		for part in parts[:count] {
			append(&f.out, ..part)
			n += len(part)
		}
		assert(connection_output_advance(&f.c, token, n) == nil)
		progress = true
	}
	for f.parsed + 9 <= len(f.out) {
		b := f.out[f.parsed:]
		n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
		if f.parsed + 9 + n > len(f.out) {
			break
		}
		id := fb_get32(b[5:9]) & 0x7fffffff
		payload := b[9:9 + n]
		switch b[3] {
		case 8:
			increment := i64(fb_get32(payload) & 0x7fffffff)
			assert(increment >= 1, "a WINDOW_UPDATE increments by at least 1")
			if id == 0 {
				if f.raise == 0 && f.updates[0] == 0 && f.credit[0] == 0 && f.got == 0 {
					f.raise = increment
				} else {
					f.updates[0] += 1
					f.credit[0] += increment
				}
				f.conn_avail += increment
			} else if id < len(f.stream_avail) {
				f.updates[id] += 1
				f.credit[id] += increment
				f.stream_avail[id] += increment
			}
		case 6:
			if b[4] & 1 != 0 {
				f.ping_acks += 1
			}
		case 3:
			if id < len(f.rsts) {
				f.rsts[id] += 1
				f.rst_code[id] = fb_get32(payload)
			}
		case 4:
			if b[4] & 1 == 0 {
				f.settings += 1
				for i := 0; i + 6 <= n; i += 6 {
					if u16(payload[i]) << 8 | u16(payload[i + 1]) == 4 {
						iw := i64(fb_get32(payload[i + 2:i + 6]))
						for &avail in f.stream_avail {
							avail += iw - f.peer_iw
						}
						f.peer_iw = iw
					}
				}
				if !f.unconfirmed do fb_frame(f, 4, 1, 0, nil)
			}
		}
		f.parsed += 9 + n
	}
	return progress
}

fb_serve :: proc(f: ^Fb) {
	for _ in 0 ..< 16 {
		idle := connection_feed(&f.c, nil, 1 << 20)
		assert(idle.error == nil)
		if !fb_take(f) && idle.status != .Yield {
			return
		}
	}
}

fb_round :: proc(f: ^Fb) -> bool {
	progress := fb_take(f)
	if f.at < len(f.inbox) {
		result := connection_feed(&f.c, f.inbox[f.at:], 1 << 20)
		assert(result.error == nil)
		f.at += result.consumed
		progress = progress || result.consumed > 0
		if result.status == .Backpressure && result.reason == .Metadata {
			stats, _ := connection_stats(&f.c)
			if stats.metadata_capacity < stats.max_stream_capacity {
				assert(connection_reserve_streams(&f.c, min(stats.max_stream_capacity, 2 * stats.metadata_capacity)) == nil)
				progress = true
			}
		}
	}
	for {
		payload, ok := recorder_next(&f.recorder)
		if !ok {
			break
		}
		progress = true
		#partial switch event in payload {
		case Headers_Event:
			if int(event.wire_stream_id) < len(f.headers) {
				f.headers[event.wire_stream_id] += 1
			}
		case Reset_Event:
			if int(event.wire_stream_id) < len(f.resets) {
				f.resets[event.wire_stream_id] += 1
			}
		}
		if event, is_data := payload.(Data_Event); is_data {
			f.got += int(event.octets)
			if f.pause || int(event.wire_stream_id) < len(f.unread) && f.unread[event.wire_stream_id] {
				f.held[event.wire_stream_id] += int(event.octets)
				continue
			}
			piece := f.piece if f.piece > 0 else len(f.scratch)
			for left := int(event.octets); left > 0; {
				n, read := connection_read(&f.c, event.stream, f.scratch[:min(piece, left)])
				assert(read == nil && n > 0)
				left -= n
				if f.piece > 0 {
					f.reads += 1
					fb_serve(f)
				}
			}
		}
	}
	idle := connection_feed(&f.c, nil, 1 << 20)
	assert(idle.error == nil)
	flushed := connection_flush(&f.c, 1 << 20)
	assert(flushed.error == nil)
	life := connection_lifecycle(&f.c, 1 << 20)
	assert(life.error == nil)
	if idle.status == .Yield || flushed.status == .Yield || life.status == .Yield {
		progress = true
	}
	return fb_take(f) || progress
}

fb_settle :: proc(f: ^Fb) {
	for _ in 0 ..< 1000 {
		if !fb_round(f) {
			return
		}
	}
	assert(false, "the engine did not settle")
}

fb_start :: proc(f: ^Fb, window: int, stream_window := -1, scope: budget.Scope = {}) {
	heap := rt.heap_allocator()
	f.inbox.allocator, f.out.allocator = heap, heap
	limits := DEFAULT_LIMITS
	limits.receive_window_bytes = window
	limits.stream_receive_window_bytes = window if stream_window < 0 else stream_window
	limits.retained_body_bytes = max(window, 1 << 16)
	limits.body_chunks = 256
	limits.control_frames = 8
	mem.tracking_allocator_init(&f.memory.track, heap, heap)
	options := Engine_Options{ stream_allocator = ring_budget_allocator(&f.memory) }
	if f.grant != .Unasked do options.window = {fb_window, f}
	assert(connection_init(&f.c, {role = .Server, limits = limits, scope = scope}, options, heap) == nil)
	recorder_attach(&f.c, &f.recorder)
	f.conn_avail, f.peer_iw = INITIAL_WINDOW_SIZE, INITIAL_WINDOW_SIZE
	for &avail in f.stream_avail {
		avail = INITIAL_WINDOW_SIZE
	}
	append(&f.inbox, CLIENT_PREFACE)
	fb_frame(f, 4, 0, 0, nil)
	fb_settle(f)
	assert(f.settings == 1)
	fb_settle(f)
}

fb_open :: proc(f: ^Fb, id: u32, length := "") {
	CONTENT_LENGTH :: "\x0f\x0d"
	block: [32]u8
	size := copy(block[:], "\x83\x87\x84\x41\x01a")
	if length != "" {
		size += copy(block[size:], CONTENT_LENGTH)
		block[size] = u8(len(length))
		size += 1 + copy(block[size + 1:], length)
	}
	fb_frame(f, 1, FLAG_END_HEADERS, id, block[:size])
	fb_settle(f)
}

fb_send :: proc(f: ^Fb, id: u32, n: i64, frame: i64 = 16384, end := false) -> i64 {
	sent := i64(0)
	payload: [16384]u8
	for sent < n {
		size := min(n - sent, frame, f.conn_avail, f.stream_avail[id])
		if size <= 0 {
			break
		}
		last := end && sent + size == n
		fb_frame(f, 0, FLAG_END_STREAM if last else 0, id, payload[:int(size)])
		f.conn_avail -= size
		f.stream_avail[id] -= size
		f.sent[id] += size
		sent += size
	}
	return sent
}

fb_transfer :: proc(f: ^Fb, id: u32, n: i64, frame: i64 = 16384, end := false) -> bool {
	left := n
	for _ in 0 ..< 1 << 20 {
		k := fb_send(f, id, left, frame, end)
		left -= k
		progress := fb_round(f)
		if left == 0 {
			fb_settle(f)
			return true
		}
		if k == 0 && !progress {
			return false
		}
	}
	return false
}

fb_credited :: proc(f: ^Fb, id: u32) -> i64 {
	if id == 0 {
		return f.credit[0] + f.c._state._inbound._receive_held
	}
	handle, found := stream_map_find(&f.c._state._streams, id)
	held := i64(0)
	if found {
		if runtime := receive_runtime(f.c._state, handle); runtime != nil {
			held = runtime._receive_held
		}
	}
	return f.credit[id] + held
}

fb_finish :: proc(f: ^Fb) {
	_ = connection_abort(&f.c)
	for _ in 0 ..< 200 {
		_ = connection_lifecycle(&f.c, 1000)
		fb_take(f)
	}
	assert(connection_destroy(&f.c) == nil)
	assert(f.memory.track.current_memory_allocated == 0)
	mem.tracking_allocator_destroy(&f.memory.track)
	recorder_destroy(&f.recorder)
	delete(f.inbox)
	delete(f.out)
}

FB_FRAME :: 16384
FB_NEXT_UPLOAD :: INITIAL_WINDOW_SIZE / FB_FRAME * FB_FRAME

@(test)
h2_flow_a_connection_may_send_what_its_uploads_may :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	f.grant = .Most
	fb_start(f, FB_BUDGET, 0)
	window := &f.c._state._inbound._window
	testing.expect_value(t, window^, INITIAL_WINDOW_SIZE)
	testing.expect_value(t, f.conn_avail, INITIAL_WINDOW_SIZE)
	fb_open(f, 1, length = "65535")
	testing.expect_value(t, f.updates[0], 0)
	for octets, i in ([2]i64{ 40000, 25535 }) {
		testing.expect(t, fb_transfer(f, 1, octets, end = i == 1), "a declared upload was left waiting")
		testing.expect_value(t, window^, INITIAL_WINDOW_SIZE)
	}

	fb_open(f, 3, length = "65536")
	testing.expect_value(t, window^, FB_STREAM + FB_NEXT_UPLOAD)
	testing.expect_value(t, f.conn_avail, window^)
	fb_open(f, 5)
	testing.expect_value(t, window^, 2 * FB_STREAM + FB_NEXT_UPLOAD)
	testing.expect_value(t, f.conn_avail, window^)
	testing.expect(t, fb_transfer(f, 3, FB_STREAM, end = true), "a second upload was left waiting")
	testing.expect(t, fb_transfer(f, 5, 4 << 20), "a growing upload was left waiting")
	most := stream_receive_window_max_effective(f.c._state._config.limits)
	testing.expect_value(t, window^, most + FB_NEXT_UPLOAD)
	receive, _ := connection_stream_receive(&f.c, fb_handle(f, 5))
	testing.expect_value(t, receive.connection_size, window^)
	for id := u32(7); id < 7 + 2 * 16; id += 2 do fb_open(f, id)
	testing.expect_value(t, window^, i64(FB_BUDGET))
	fb_finish(f)
}

@(test)
h2_flow_a_connection_holds_its_only_upload_never_back :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	f.grant = .Most
	fb_start(f, FB_BUDGET, 0)
	fb_open(f, 1)
	for n in 0 ..< 64 {
		testing.expect_value(t, fb_send(f, 1, FB_FRAME), FB_FRAME)
		fb_settle(f)
		testing.expectf(t, f.conn_avail >= f.stream_avail[1], "after %d frames the stream may send %d and the connection %d", n + 1, f.stream_avail[1], f.conn_avail)
	}
	testing.expect(t, f.stream_avail[1] > 2 * FB_STREAM, "the window of the stream did not grow")
	fb_finish(f)
}

@(test)
h2_flow_a_declared_upload_gets_no_more_than_its_rest :: proc(t: ^testing.T) {
	LENGTH :: 200_000
	STEP :: 20_000
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	f.grant = .Most
	fb_start(f, FB_BUDGET, 0)
	fb_open(f, 1, length = "200000")
	most := f.conn_avail
	for sent := i64(STEP); sent <= LENGTH; sent += STEP {
		testing.expect(t, fb_transfer(f, 1, STEP, end = sent == LENGTH), "a declared upload was left waiting")
		room := LENGTH - sent + FB_NEXT_UPLOAD + 2 * FB_FRAME
		testing.expectf(t, f.conn_avail <= room, "%d octets are allowed for the last %d", f.conn_avail, LENGTH - sent)
		most = max(most, f.conn_avail)
	}
	testing.expectf(t, most > 2 * FB_STREAM, "the window did not grow past %d", most)
	fb_finish(f)
}

@(test)
h2_flow_an_answered_upload_still_gets_its_room :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	f.grant = .Least
	fb_start(f, FB_BUDGET, 0)
	fb_open(f, 1)
	answer := [1]hpack.Field{{":status", "200", false}}
	testing.expect_value(t, connection_send_headers(&f.c, fb_handle(f, 1), answer[:], true), nil)
	fb_settle(f)
	testing.expect_value(t, f.conn_avail, INITIAL_WINDOW_SIZE)
	f.grant = .Most
	connection_window_ask(&f.c)
	fb_settle(f)
	testing.expect_value(t, f.conn_avail, FB_STREAM + FB_NEXT_UPLOAD)
	fb_finish(f)
}

@(test)
h2_flow_an_upload_that_comes_before_the_settings_ack_gets_its_room :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	f.grant, f.unconfirmed = .Most, true
	fb_start(f, FB_BUDGET, 0)
	fb_open(f, 1, length = "65536")
	testing.expect_value(t, f.conn_avail, FB_STREAM + FB_NEXT_UPLOAD)
	fb_finish(f)
}

@(test)
h2_flow_a_host_decides_how_much_a_connection_may_send :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	f.grant = .Most
	fb_start(f, FB_BUDGET, 0)
	window := &f.c._state._inbound._window
	fb_open(f, 1)
	testing.expect(t, fb_transfer(f, 1, 1 << 20), "a growing upload was left waiting")
	grown := window^
	testing.expect(t, grown > 4 * INITIAL_WINDOW_SIZE, "the window did not grow")

	f.grant = .Least
	credit := f.credit[0]
	testing.expect(t, fb_transfer(f, 1, f.conn_avail - INITIAL_WINDOW_SIZE), "a shrinking window left the sender waiting")
	testing.expect_value(t, f.credit[0], credit)
	testing.expect_value(t, f.conn_avail, INITIAL_WINDOW_SIZE)
	testing.expect(t, fb_transfer(f, 1, FB_BUDGET), "the least window left the sender waiting")
	testing.expect_value(t, window^, INITIAL_WINDOW_SIZE)
	testing.expect(t, f.conn_avail <= INITIAL_WINDOW_SIZE, "the peer may send more than the least")

	f.grant = .Most
	testing.expect(t, fb_transfer(f, 1, 1 << 20), "a window that grows again did not serve")
	testing.expect_value(t, window^, grown)
	fb_finish(f)
}

@(test)
h2_flow_octets_without_memory_reset_their_stream_alone :: proc(t: ^testing.T) {
	KEPT :: 5000
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, FB_BUDGET, 0)
	fb_open(f, 1)
	fb_open(f, 3)
	fb_open(f, 5)
	f.unread[1] = true
	testing.expect_value(t, fb_send(f, 1, KEPT), i64(KEPT))
	waits: bool
	for steps := 0; steps < 40; steps += int(f.at == len(f.inbox)) {
		fed := connection_feed(&f.c, f.inbox[f.at:], 1)
		assert(fed.error == nil)
		f.at += fed.consumed
		_, waits = connection_receive_stream(&f.c)
		testing.expect(t, waits || !connection_refuse_data(&f.c, .Cancel), "no octets wait for memory")
	}
	fb_settle(f)
	_, waits = connection_receive_stream(&f.c)
	testing.expect(t, !waits && !connection_refuse_data(&f.c, .Cancel), "nothing waits for memory")
	answer := [1]hpack.Field{{":status", "200", false}}
	testing.expect_value(t, connection_send_headers(&f.c, fb_handle(f, 5), answer[:], true), nil)
	fb_settle(f)

	f.memory.refuse = true
	ends := [2]bool{false, true}
	for id, i in ([2]u32{1, 5}) {
		stream := fb_handle(f, id)
		testing.expect_value(t, fb_send(f, id, 16384, end = ends[i]), i64(16384))
		for _ in 0 ..< 3 {
			fed := connection_feed(&f.c, f.inbox[f.at:], 1 << 20)
			testing.expect_value(t, fed.error, mem.Allocator_Error.Out_Of_Memory)
			f.at += fed.consumed
		}
		waiting: Stream_Handle
		waiting, waits = connection_receive_stream(&f.c)
		testing.expect(t, waits && waiting == stream, "another stream waits for memory")
		testing.expect(t, connection_refuse_data(&f.c, .Refused_Stream), "the octets were not let go")
		testing.expect(t, !connection_refuse_data(&f.c, .Cancel), "they were let go twice")
		f.held[id] = 0
		fb_settle(f)
	}

	testing.expect_value(t, f.rsts[1], 1)
	testing.expect_value(t, f.rst_code[1], u32(Error_Code.Refused_Stream))
	testing.expect_value(t, f.resets[1], 1)
	testing.expect_value(t, f.rsts[5], 0)
	testing.expect_value(t, f.conn_avail + f.c._state._inbound._receive_held, i64(FB_BUDGET))

	f.memory.refuse = false
	testing.expect(t, fb_transfer(f, 3, 2 << 20, end = true), "another stream was left waiting")
	testing.expect_value(t, f.sent[3], i64(2 << 20))
	testing.expect(t, f.c._state._inbound._terminal == nil, "the connection ended")
	fb_finish(f)
}

@(test)
h2_flow_credit_returns_in_batches :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	WINDOW :: 1 << 20
	fb_start(f, WINDOW)
	testing.expect_value(t, f.raise, i64(WINDOW - INITIAL_WINDOW_SIZE))
	testing.expect_value(t, f.peer_iw, i64(WINDOW))
	fb_open(f, 1)
	testing.expect(t, fb_transfer(f, 1, 1 << 20), "the sender was left waiting")
	testing.expect_value(t, f.got, 1 << 20)
	log.infof("1 MiB received: %d connection and %d stream WINDOW_UPDATEs", f.updates[0], f.updates[1])
	for id in ([2]u32{0, 1}) {
		testing.expectf(t, f.updates[id] >= 1 && f.updates[id] <= 3, "window %d: %d WINDOW_UPDATEs", id, f.updates[id])
		testing.expect_value(t, fb_credited(f, id), i64(1 << 20))
	}
	fb_finish(f)
}

@(test)
h2_flow_credit_with_a_window_below_one_frame :: proc(t: ^testing.T) {
	for window in ([2]u32{1000, 1}) {
		total := 10000 if window > 1 else 2000
		f := new(Fb, rt.heap_allocator())
		fb_start(f, 1 << 16)
		values := [1]Setting{{.Initial_Window_Size, window}}
		_, submitted := connection_submit_settings(&f.c, values[:])
		assert(submitted == nil)
		fb_settle(f)
		testing.expect_value(t, f.peer_iw, i64(window))
		fb_open(f, 1)
		testing.expectf(t, fb_transfer(f, 1, i64(total)), "window %d: the sender was left waiting", window)
		testing.expect_value(t, f.got, total)
		testing.expect_value(t, fb_credited(f, 1), i64(total))
		testing.expect(t, f.updates[1] >= total / int(window) - 1)
		fb_finish(f)
		free(f, rt.heap_allocator())
	}
}

@(test)
h2_flow_credit_follows_a_window_that_shrinks_and_grows :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, 1 << 16)
	fb_open(f, 1)
	testing.expect(t, fb_transfer(f, 1, 20000))
	runtime := receive_runtime(f.c._state, stream_map_find(&f.c._state._streams, 1) or_else {})
	testing.expect_value(t, runtime._receive_held, i64(20000))
	testing.expect_value(t, f.updates[1], 0)

	shrink := [1]Setting{{.Initial_Window_Size, 16384}}
	_, submitted := connection_submit_settings(&f.c, shrink[:])
	assert(submitted == nil)
	fb_settle(f)
	testing.expect_value(t, f.peer_iw, i64(16384))
	testing.expect_value(t, f.updates[1], 1)
	testing.expect_value(t, f.credit[1], i64(20000))
	testing.expect_value(t, runtime._receive_held, i64(0))
	testing.expect_value(t, f.stream_avail[1], i64(16384))
	testing.expect(t, fb_transfer(f, 1, 100000), "after the shrink the sender was left waiting")

	grow := [1]Setting{{.Initial_Window_Size, 1 << 20}}
	_, submitted = connection_submit_settings(&f.c, grow[:])
	assert(submitted == nil)
	fb_settle(f)
	testing.expect_value(t, f.peer_iw, i64(1 << 20))
	testing.expect(t, fb_transfer(f, 1, 300000), "after the growth the sender was left waiting")
	testing.expect_value(t, f.got, 420000)
	testing.expect_value(t, fb_credited(f, 1), i64(420000))
	testing.expect_value(t, fb_credited(f, 0), i64(420000))
	fb_finish(f)
}

@(test)
h2_flow_credit_of_an_ended_stream_stays_with_the_connection :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, 1 << 16)
	fb_open(f, 1)
	testing.expect(t, fb_transfer(f, 1, 1000, end = true))
	testing.expect_value(t, f.updates[1], 0)
	testing.expect_value(t, f.updates[0], 0)
	testing.expect_value(t, f.c._state._inbound._receive_held, i64(1000))
	fb_open(f, 3)
	testing.expect(t, fb_transfer(f, 3, 40000))
	testing.expect(t, f.updates[0] >= 1)
	testing.expect_value(t, fb_credited(f, 0), i64(41000))
	testing.expect(t, f.c._state._inbound._receive_held < 32767)
	testing.expect_value(t, f.updates[1], 0)
	fb_finish(f)
}

@(test)
h2_flow_credit_counts_padding_and_discarded_data :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, 1 << 16)
	fb_open(f, 1)
	padded: [1001]u8
	padded[0] = 200
	for _ in 0 ..< 10 {
		fb_frame(f, 0, 0x8, 1, padded[:])
		f.conn_avail -= i64(len(padded))
		f.stream_avail[1] -= i64(len(padded))
		f.sent[1] += i64(len(padded))
	}
	fb_settle(f)
	testing.expect_value(t, f.got, 8000)
	testing.expect_value(t, fb_credited(f, 0), i64(10010))
	testing.expect_value(t, fb_credited(f, 1), i64(10010))
	handle, found := stream_map_find(&f.c._state._streams, 1)
	assert(found)
	assert(connection_reset(&f.c, handle, .Cancel) == nil)
	fb_settle(f)
	testing.expect_value(t, fb_send(f, 1, 30000), i64(30000))
	fb_settle(f)
	testing.expect_value(t, f.got, 8000)
	testing.expect_value(t, fb_credited(f, 0), i64(40010))
	testing.expect(t, f.updates[0] >= 1)
	fb_finish(f)
}

@(test)
h2_flow_credit_waits_for_the_application :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, 1 << 16)
	fb_open(f, 1)
	f.pause = true
	testing.expect(t, !fb_transfer(f, 1, 100000), "the sender waits while the application reads nothing")
	testing.expect_value(t, f.updates[0] + f.updates[1], 0)
	testing.expect_value(t, f.c._state._inbound._receive_held, i64(0))
	testing.expect_value(t, f.sent[1], i64(1 << 16))
	f.pause = false
	fb_read_held(f, 1)
	fb_settle(f)
	testing.expect(t, f.updates[0] >= 1 && f.updates[1] >= 1)
	testing.expect(t, fb_transfer(f, 1, 100000 - f.sent[1]))
	testing.expect_value(t, fb_credited(f, 0), i64(100000))
	fb_finish(f)
}

@(test)
h2_flow_credit_returns_when_unread_data_crowds_the_connection :: proc(t: ^testing.T) {
	for window in ([3]i64{1 << 16, 256 << 10, 1 << 20}) {
		for unread in ([2]i64{window * 3 / 5, window - 1000}) {
			f := new(Fb, rt.heap_allocator())
			fb_start(f, int(window))
			fb_open(f, 1)
			fb_open(f, 3)
			f.pause = true
			testing.expect_value(t, fb_send(f, 3, unread), unread)
			fb_settle(f)
			f.pause = false
			ok := fb_transfer(f, 1, 2 * window)
			testing.expectf(
				t,
				ok && f.sent[1] == 2 * window,
				"window %d, %d unread: stream 1 got %d of %d (connection window left %d, held %d)",
				window,
				unread,
				f.sent[1],
				2 * window,
				f.conn_avail,
				f.c._state._inbound._receive_held,
			)
			fb_finish(f)
			free(f, rt.heap_allocator())
		}
	}
}

@(test)
h2_flow_credit_returns_when_unread_data_crowds_the_stream :: proc(t: ^testing.T) {
	for window in ([3]i64{1 << 16, 256 << 10, 1 << 20}) {
		f := new(Fb, rt.heap_allocator())
		fb_start(f, int(window))
		fb_open(f, 1)
		f.pause = true
		testing.expect_value(t, fb_send(f, 1, window * 3 / 5), window * 3 / 5)
		fb_settle(f)
		f.pause = false
		ok := fb_transfer(f, 1, 2 * window)
		testing.expectf(t, ok, "window %d: stream 1 got %d (its window left %d)", window, f.sent[1], f.stream_avail[1])
		fb_finish(f)
		free(f, rt.heap_allocator())
	}
}

@(test)
h2_flow_credit_with_tiny_reads_into_a_crowded_window :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, 1 << 16)
	fb_open(f, 1)
	fb_open(f, 3)
	f.pause = true
	testing.expect_value(t, fb_send(f, 3, (1 << 16) - 4096), i64((1 << 16) - 4096))
	fb_settle(f)
	f.pause = false
	f.piece = 100
	testing.expect(t, fb_transfer(f, 1, 50000), "stream 1 stalled")
	log.infof("tiny reads: %d reads, %d connection and %d stream WINDOW_UPDATEs", f.reads, f.updates[0], f.updates[1])
	testing.expect(t, f.updates[0] >= 1 && f.updates[0] <= f.reads)
	testing.expect(t, f.updates[1] <= f.reads)
	testing.expect_value(t, fb_credited(f, 1), i64(50000))
	fb_finish(f)
}

fb_fill :: proc(f: ^Fb, id: u32, n: i64) -> i64 {
	sent := i64(0)
	for sent < n {
		k := fb_send(f, id, n - sent)
		fb_settle(f)
		if k == 0 {
			break
		}
		sent += k
	}
	return sent
}

fb_handle :: proc(f: ^Fb, id: u32) -> Stream_Handle {
	handle, found := stream_map_find(&f.c._state._streams, id)
	assert(found)
	return handle
}

fb_drop :: proc(f: ^Fb, id: u32) {
	if handle, found := stream_map_find(&f.c._state._streams, id); found {
		_ = connection_read_drop(&f.c, handle)
	}
	f.held[id] = 0
}

fb_read_held :: proc(f: ^Fb, id: u32) {
	handle := fb_handle(f, id)
	for f.held[id] > 0 {
		n, read := connection_read(&f.c, handle, f.scratch[:min(len(f.scratch), f.held[id])])
		assert(read == nil && n > 0)
		f.held[id] -= n
	}
}

fb_held_bytes :: proc(f: ^Fb) -> (unread, allocated: int) {
	for id in 1 ..< u32(len(f.held)) {
		if handle, found := stream_map_find(&f.c._state._streams, id); found {
			receive, _ := connection_stream_receive(&f.c, handle)
			unread += receive.unread
			allocated += receive.allocated
		}
	}
	return
}

FB_BUDGET :: 1 << 20

FB_STREAM :: 65536

fb_expect_bounded :: proc(t: ^testing.T, f: ^Fb, streams: int, loc := #caller_location) {
	unread, allocated := fb_held_bytes(f)
	testing.expectf(t, unread <= FB_BUDGET, "unread %d over the budget", unread, loc = loc)
	slack := receive_buffer_slack(unread, streams)
	testing.expectf(t, allocated <= unread + slack, "allocated %d for %d unread, over the slack %d", allocated, unread, slack, loc = loc)
}

@(test)
h2_flow_an_unread_stream_takes_only_its_window :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, FB_BUDGET, 0)
	testing.expect_value(t, f.peer_iw, i64(FB_STREAM))
	fb_open(f, 1)
	fb_open(f, 3)
	f.unread[1] = true
	testing.expect_value(t, fb_send(f, 1, 2 << 20), i64(FB_STREAM))
	fb_settle(f)
	unread, _ := fb_held_bytes(f)
	testing.expect_value(t, unread, FB_STREAM)
	testing.expect(t, fb_transfer(f, 3, 4 << 20, end = true), "the read stream was left waiting")
	testing.expect_value(t, f.sent[3], i64(4 << 20))
	fb_expect_bounded(t, f, 2)
	f.unread[1] = false
	fb_read_held(f, 1)
	testing.expect(t, fb_transfer(f, 1, (2 << 20) - FB_STREAM, end = true), "the unread stream did not finish once read")
	testing.expect_value(t, f.sent[1], i64(2 << 20))
	fb_finish(f)
}

@(test)
h2_flow_unread_streams_leave_room_as_the_host_allows :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	f.grant = .Least
	fb_start(f, FB_BUDGET, 0)
	window := &f.c._state._inbound._window
	fb_open(f, 1)
	fb_open(f, 3)
	f.unread[1] = true
	testing.expect_value(t, fb_fill(f, 1, 1 << 20), INITIAL_WINDOW_SIZE)
	testing.expect(t, connection_window_refused(&f.c), "the host refused nothing")
	testing.expect_value(t, window^, INITIAL_WINDOW_SIZE)
	testing.expect_value(t, fb_send(f, 3, 1000), i64(0))
	connection_window_ask(&f.c)
	fb_settle(f)
	testing.expect(t, connection_window_refused(&f.c) && f.updates[0] == 0, "asked again, it gave no more")

	f.grant = .Most
	fb_settle(f)
	testing.expect_value(t, f.conn_avail, i64(0))
	connection_window_ask(&f.c)
	fb_settle(f)
	testing.expect(t, !connection_window_refused(&f.c), "the host gave nothing")
	testing.expect_value(t, window^, 2 * FB_STREAM + FB_NEXT_UPLOAD)
	testing.expect_value(t, f.conn_avail, window^ - INITIAL_WINDOW_SIZE)

	f.grant = .Least
	testing.expect(t, fb_transfer(f, 3, 1 << 20), "a read stream waits for an unread one")
	testing.expect_value(t, window^, INITIAL_WINDOW_SIZE + FB_FRAME)
	testing.expect(t, f.updates[0] < 80, "a short window is given back in small pieces")
	fb_finish(f)
}

@(test)
h2_flow_unread_streams_fill_the_connection_budget_together :: proc(t: ^testing.T) {
	for n in 0 ..< 4 {
		count := 15 + n % 2
		f := new(Fb, rt.heap_allocator())
		root, refused := budget.create_root({bytes = 64 << 20, streams = 64}, rt.heap_allocator())
		assert(refused == .None)
		f.grant = .Most if n >= 2 else .Unasked
		fb_start(f, FB_BUDGET, 0, root)
		reader := u32(2 * count + 1)
		for i in 0 ..< count {
			fb_open(f, u32(2 * i + 1))
		}
		fb_open(f, reader)
		before, _ := budget.snapshot(root)
		for i in 0 ..< count {
			id := u32(2 * i + 1)
			f.unread[id] = true
			fb_fill(f, id, 2 << 20)
		}
		fb_expect_bounded(t, f, count)
		after, _ := budget.snapshot(root)
		grown := int(after.used.bytes) - int(before.used.bytes)
		unread, _ := fb_held_bytes(f)
		testing.expectf(t, grown <= FB_BUDGET + FB_BUDGET / 16, "%d unread: the scope grew by %d", count, grown)
		if count == 15 {
			testing.expect_value(t, unread, 15 * FB_STREAM)
			testing.expect(t, fb_transfer(f, reader, 4 << 20, end = true), "15 unread: the reader was left waiting")
		} else {
			testing.expect_value(t, unread, FB_BUDGET)
			testing.expect_value(t, f.conn_avail, i64(0))
			testing.expect_value(t, fb_send(f, reader, 1 << 20), i64(0))

			get := [6]u8{0x82, 0x87, 0x84, 0x41, 0x01, 'a'}
			fb_frame(f, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 61, get[:])
			ping := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
			fb_frame(f, 6, 0, 0, ping[:])
			trailers := [7]u8{0x00, 0x03, 'x', '-', 't', 0x01, '1'}
			fb_frame(f, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 3, trailers[:])
			cancel := [4]u8{0, 0, 0, 8}
			fb_frame(f, 3, 0, 5, cancel[:])
			fb_settle(f)
			testing.expect_value(t, f.headers[61], 1)
			testing.expect_value(t, f.headers[3], 2)
			testing.expect_value(t, f.resets[5], 1)
			testing.expect_value(t, f.ping_acks, 1)

			f.held[5] = 0
			fb_settle(f)
			testing.expectf(t, f.conn_avail >= FB_STREAM, "the reset returned %d", f.conn_avail)
			f.unread[1] = false
			fb_read_held(f, 1)
			testing.expect(t, fb_transfer(f, reader, 1 << 20, end = true), "16 unread: the reader was left waiting")
			testing.expect_value(t, f.sent[reader], i64(1 << 20))
		}
		fb_expect_bounded(t, f, count)
		fb_finish(f)
		free(f, rt.heap_allocator())
		budget.release_scope(&root)
	}
}

@(test)
h2_flow_tiny_frames_take_no_slots :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, FB_BUDGET, 0)
	for id in ([4]u32{1, 3, 5, 7}) {
		fb_open(f, id)
		f.unread[id] = true
		testing.expect_value(t, fb_send(f, id, 500, frame = 1), i64(500))
		fb_settle(f)
	}
	fb_open(f, 9)
	testing.expect(t, fb_transfer(f, 9, 300000, frame = 1, end = true), "the reader of tiny frames was left waiting")
	unread, allocated := fb_held_bytes(f)
	testing.expect_value(t, unread, 4 * 500)
	testing.expectf(t, allocated <= 4 * (RECEIVE_CHUNK_MIN + size_of(Receive_Chunk)), "4 x 500 octets in %d", allocated)
	fb_expect_bounded(t, f, 5)
	fb_finish(f)
}

@(test)
h2_flow_a_stream_grows_while_read :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, FB_BUDGET, 0)
	MAX :: FB_BUDGET / 4
	fb_open(f, 1)
	fb_open(f, 3)
	fb_open(f, 5)
	f.unread[3] = true
	testing.expect(t, fb_transfer(f, 1, 2 << 20), "the read stream was left waiting")
	receive, _ := connection_stream_receive(&f.c, fb_handle(f, 1))
	testing.expect_value(t, receive.size, i64(MAX))
	testing.expect(t, f.stream_avail[1] + f.sent[1] - (2 << 20) <= MAX, "the peer was granted more than the maximum")
	fb_fill(f, 3, 1 << 20)
	receive, _ = connection_stream_receive(&f.c, fb_handle(f, 3))
	testing.expect_value(t, receive.size, i64(FB_STREAM))
	testing.expect_value(t, f.sent[3], i64(FB_STREAM))
	testing.expect(t, fb_transfer(f, 5, 100 << 10), "stream 5 was left waiting")
	f.unread[5] = true
	receive, _ = connection_stream_receive(&f.c, fb_handle(f, 5))
	grown := receive.size
	testing.expect(t, grown > FB_STREAM && grown <= MAX, "stream 5 did not grow while read")
	fb_fill(f, 5, 4 << 20)
	receive, _ = connection_stream_receive(&f.c, fb_handle(f, 5))
	testing.expect_value(t, receive.size, grown)
	testing.expect(t, i64(receive.unread) <= grown, "the abandoned stream holds more than its window")
	testing.expect_value(t, f.stream_avail[5], i64(0))
	fb_settle(f)
	testing.expect_value(t, f.stream_avail[5], i64(0))
	fb_expect_bounded(t, f, 3)
	fb_finish(f)
}

@(test)
h2_flow_an_overrun_stream_is_reset :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, FB_BUDGET, 0)
	fb_open(f, 1)
	fb_open(f, 3)
	f.unread[1] = true
	f.unread[3] = true
	fb_send(f, 3, 1 << 20)
	testing.expect_value(t, fb_send(f, 1, 1 << 20), i64(FB_STREAM))
	payload: [100]u8
	fb_frame(f, 0, 0, 1, payload[:])
	fb_settle(f)
	testing.expect_value(t, f.rsts[1], 1)
	testing.expect_value(t, f.rst_code[1], u32(Error_Code.Flow_Control_Error))
	fb_expect_bounded(t, f, 2)
	fb_finish(f)
}

@(test)
h2_flow_growth_stays_below_the_maximum_window :: proc(t: ^testing.T) {
	f := new(Fb, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	fb_start(f, FB_BUDGET, 0)
	near := [1]Setting{{.Initial_Window_Size, u32(MAX_WINDOW_SIZE) - 1000}}
	_, submitted := connection_submit_settings(&f.c, near[:])
	testing.expect_value(t, submitted, nil)
	fb_settle(f)
	fb_open(f, 1)
	testing.expect(t, fb_transfer(f, 1, 2 << 20), "the stream was left waiting")
	receive, _ := connection_stream_receive(&f.c, fb_handle(f, 1))
	testing.expect(t, receive.size <= MAX_WINDOW_SIZE, "the stream window passed the maximum")
	testing.expect_value(t, receive.size, MAX_WINDOW_SIZE)
	testing.expect(t, f.c._state._inbound._terminal == nil, "the connection ended")

	g := new(Fb, rt.heap_allocator())
	defer free(g, rt.heap_allocator())
	fb_start(g, FB_BUDGET, 0)
	fb_open(g, 1)
	testing.expect(t, fb_transfer(g, 1, 1 << 20), "the stream was left waiting")
	grown := connection_runtime(g.c._state, fb_handle(g, 1).slot)._receive_grown
	testing.expect(t, grown > 0, "the stream did not grow")
	raise := [1]Setting{{.Initial_Window_Size, u32(MAX_WINDOW_SIZE - grown + 1)}}
	_, refused := connection_submit_settings(&g.c, raise[:])
	testing.expect_value(t, refused, HTTP2_Error.Invalid_Input)
	fine := [1]Setting{{.Initial_Window_Size, u32(MAX_WINDOW_SIZE - grown)}}
	_, accepted := connection_submit_settings(&g.c, fine[:])
	testing.expect_value(t, accepted, nil)
	fb_settle(g)
	testing.expect(t, g.c._state._inbound._terminal == nil, "the connection ended")
	fb_finish(g)
	fb_finish(f)
}

test_gather_release :: proc(storage: []u8, user_data: rawptr) {
	probe := cast(^Test_Gather_Probe)user_data
	probe.releases += 1
	probe.at = probe.tape.n
	probe.advanced = probe.last_n
}

test_gather_start :: proc(
	t: ^testing.T,
	c: ^Connection,
	recorder: ^Event_Recorder,
	body: int,
	allocator: mem.Allocator,
) -> Stream_Handle {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.retained_body_bytes, limits.control_frames = 1 << 20, 16
	config.limits = limits
	assert(connection_init(c, config, {}, allocator) == nil)
	recorder_attach(c, recorder)
	test_send_start(t, c, .Client, TEST_SEND_WIDE)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 8, 0, 0, []u8{0, 0x10, 0, 0})
	capture: Test_Receive_Capture
	assert(test_receive_drive(t, c, &capture, wire.bytes[:wire.n]).error == nil)
	length: [16]u8
	fields := test_send_fields("CUSTOM", fmt.bprint(length[:], body))
	stream, error := connection_open(c, fields[:], false)
	assert(error == nil)
	opening := new(Test_Send_Tape, rt.heap_allocator())
	defer free(opening, rt.heap_allocator())
	test_send_output(t, c, opening)

	return stream
}

test_gather_transfer :: proc(t: ^testing.T, body: int, schedule: []int, tape: ^Test_Send_Tape) -> (probe: Test_Gather_Probe) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_gather_start(t, &c, &recorder, body, allocator)

	probe.tape = tape
	storage := make([]u8, body, allocator)
	for &b, i in storage {
		b = u8('a' + i % 26)
	}
	whole := storage
	source, made := owned.take_custom(&whole, body, test_gather_release, &probe)
	assert(made == nil)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	for _ in 0 ..< 64 {
		flushed := connection_flush(&c, 1 << 20)
		assert(flushed.error == nil)
		output := test_gather_output(t, &c, tape, schedule, &probe) if schedule != nil else test_send_output(t, &c, tape)
		if !output && flushed.status != .Yield {
			break
		}
	}
	assert(connection_destroy(&c) == nil)
	delete(storage, allocator)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)

	return
}

@(test)
h2_output_gather_writes_what_the_single_view_writes :: proc(t: ^testing.T) {
	BODY :: 40000
	single := new(Test_Send_Tape, rt.heap_allocator())
	defer free(single, rt.heap_allocator())
	reference := test_gather_transfer(t, BODY, nil, single)
	testing.expect_value(t, reference.releases, 1)
	sizes: [8]int
	testing.expect_value(t, test_send_data_sizes(single, 1, sizes[:]), 3)
	testing.expect(t, slice.equal(sizes[:3], []int{16384, 16384, 7232}))
	end, at := 0, 0
	for {
		frame, ok := test_send_frame(single, &at)
		if !ok {
			break
		}
		if frame.kind == 0 && frame.id == 1 {
			end = at
		}
	}
	testing.expect_value(t, reference.at, end)

	schedules := [?][]int{{1}, {2}, {3}, {5}, {9}, {16384}, {0}, {9, 16384, 1, 16393, 5, 0}}
	for schedule in schedules {
		gathered := new(Test_Send_Tape, rt.heap_allocator())
		defer free(gathered, rt.heap_allocator())
		probe := test_gather_transfer(t, BODY, schedule, gathered)
		testing.expectf(
			t,
			gathered.n == single.n && slice.equal(gathered.bytes[:gathered.n], single.bytes[:single.n]),
			"schedule %v: %d bytes, want %d",
			schedule,
			gathered.n,
			single.n,
		)
		testing.expectf(t, probe.releases == 1, "schedule %v: %d releases", schedule, probe.releases)
		testing.expectf(
			t,
			probe.at >= end && probe.at - probe.advanced < end,
			"schedule %v: released at %d (advance %d), the last frame ends at %d",
			schedule,
			probe.at,
			probe.advanced,
			end,
		)
	}
}

@(test)
h2_output_gather_lends_headers_and_payloads :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_gather_start(t, &c, &recorder, 40000, rt.heap_allocator())
	source, allocation := owned_send_fixture(40000)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	assert(connection_flush(&c, 1 << 20).error == nil)

	none: [][]u8
	empty_token, empty := connection_output_gather(&c, none)
	testing.expect(t, empty == 0 && empty_token == {})
	parts: [OUTPUT_GATHER_PARTS + 4][]u8
	token, count := connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 6)
	lengths: [6]int
	for part, i in parts[:min(count, 6)] {
		lengths[i] = len(part)
	}
	testing.expectf(t, lengths == {9, 16384, 9, 16384, 9, 7232}, "parts %v", lengths)
	testing.expect(t, parts[0][3] == 0 && parts[2][3] == 0 && parts[4][3] == 0, "DATA headers")
	assert(connection_output_advance(&c, token, 12) == nil)
	testing.expect_value(t, connection_output_advance(&c, token, 0), HTTP2_Error.Invalid_State)

	three: [3][]u8
	token, count = connection_output_gather(&c, three[:])
	testing.expect_value(t, count, 3)
	testing.expect(t, len(three[0]) == 16381 && len(three[1]) == 9 && len(three[2]) == 16384)
	testing.expect_value(t, connection_output_advance(&c, token, 16381 + 9 + 16384 + 1), HTTP2_Error.Invalid_Input)
	assert(connection_output_advance(&c, token, 0) == nil)

	view, borrowed := connection_output_front(&c)
	assert(borrowed && len(view.bytes) == 16381)
	token, count = connection_output_gather(&c, parts[:])
	testing.expect(t, token == view.token && count == 1 && len(parts[0]) == 16381)
	testing.expect_value(t, connection_output_advance(&c, view.token, 16382), HTTP2_Error.Invalid_Input)
	assert(connection_output_advance(&c, view.token, 16381) == nil)

	token, count = connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 4)
	assert(connection_output_advance(&c, token, 9 + 16384 + 9 + 7232) == nil)
	token, count = connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 0)
	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.output_count, 0)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_output_gather_release_may_destroy_the_connection :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.control_frames = 16
	config.limits = limits
	c := new(Connection, allocator)
	assert(connection_init(c, config, {}, allocator) == nil)
	recorder: Event_Recorder
	recorder_attach(c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, c, .Client, TEST_SEND_WIDE)
	fields := test_send_fields("CUSTOM", "3")
	first, opened := connection_open(c, fields[:], false)
	assert(opened == nil)
	tape: Test_Send_Tape
	test_send_output(t, c, &tape)
	second, opened_second := connection_open(c, fields[:], false)
	assert(opened_second == nil)
	test_send_output(t, c, &tape)
	storage := make([]u8, 80, allocator)
	copy(storage, []u8{'a', 'b', 'c'})
	probe := Test_Send_Reentry {
		c         = c,
		allocator = allocator,
	}
	source, created := owned.take_custom(&storage, 3, test_send_release_connection, &probe)
	assert(created == nil)
	assert(connection_send_data(c, first, &source, true, {release_frees_storage = true}) == nil)
	other, made := owned.copy_bounded([]u8{'d', 'e', 'f'}, 3, allocator)
	assert(made == nil)
	assert(connection_send_data(c, second, &other, true) == nil)
	for _ in 0 ..< 8 {
		result := connection_flush(c, 128)
		assert(result.error == nil)
		if result.status != .Yield {
			break
		}
	}
	testing.expect_value(t, probe.calls, 0)
	parts: [OUTPUT_GATHER_PARTS][]u8
	token, count := connection_output_gather(c, parts[:])
	testing.expect_value(t, count, 4)
	total := 0
	for part in parts[:count] {
		total += len(part)
	}
	testing.expect_value(t, total, 2 * (9 + 3))
	assert(connection_output_advance(c, token, total) == nil)
	testing.expect(t, probe.c == nil && probe.calls == 1)
	testing.expectf(t, probe.inside_bytes >= 80, "the callback saw %d retained bytes", probe.inside_bytes)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_output_gather_reset_and_abort_while_lent :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_gather_start(t, &c, &recorder, 40000, allocator)
	releases := 0
	storage := make([]u8, 40000, allocator)
	whole := storage
	source, made := owned.take_custom(&whole, 40000, test_send_count_release, &releases)
	assert(made == nil)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	assert(connection_flush(&c, 1 << 20).error == nil)

	parts: [OUTPUT_GATHER_PARTS][]u8
	token, count := connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 6)
	first := parts[0]
	assert(connection_reset(&c, stream, .Cancel) == nil)
	assert(connection_abort(&c) == nil)
	blocked := connection_lifecycle(&c, 1)
	testing.expect(t, blocked.status == .Backpressure && blocked.reason == .Output)
	again, same := connection_output_gather(&c, parts[:])
	testing.expect(t, again == token && same == count && raw_data(parts[0]) == raw_data(first))
	testing.expect_value(t, releases, 0)
	assert(connection_output_advance(&c, token, 100) == nil)
	done := false
	for _ in 0 ..< 512 {
		step := connection_lifecycle(&c, 1)
		assert(step.error == nil)
		if step.status == .Ready && c._state._lifecycle.abort_done {
			done = true
			break
		}
	}
	testing.expect(t, done)
	testing.expect_value(t, releases, 1)
	_, left := connection_output_gather(&c, parts[:])
	testing.expect_value(t, left, 0)
	_ = connection_reap(&c, stream)
	assert(connection_destroy(&c) == nil)
	testing.expect_value(t, releases, 1)
	delete(storage, allocator)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_output_front_after_a_gather_bounds_the_advance :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_gather_start(t, &c, &recorder, 40000, rt.heap_allocator())
	source, allocation := owned_send_fixture(40000)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	assert(connection_flush(&c, 1 << 20).error == nil)
	parts: [OUTPUT_GATHER_PARTS][]u8
	token, count := connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 6)
	view, borrowed := connection_output_front(&c)
	testing.expect(t, borrowed && view.token == token && len(view.bytes) == 9)
	testing.expect_value(t, connection_output_advance(&c, token, 10), HTTP2_Error.Invalid_Input)
	again, same := connection_output_gather(&c, parts[:])
	testing.expect(t, again == token && same == 1 && len(parts[0]) == 9)
	assert(connection_output_advance(&c, token, 9) == nil)
	token, count = connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 5)
	n := 0
	for part in parts[:count] {
		n += len(part)
	}
	assert(connection_output_advance(&c, token, n) == nil)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_partial_output :: proc(t: ^testing.T) {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.header_block_bytes, limits.header_list_bytes = 32768, 32768
	config.limits = limits
	c: Connection
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client)
	large := make([]u8, 20_000, rt.heap_allocator())
	defer delete(large, rt.heap_allocator())
	for &b in large {b = 'q'}
	base := test_send_fields()
	fields := [6]hpack.Field{base[0], base[1], base[2], base[3], base[4], {"x-large", string(large), true}}
	stream, error := connection_open(&c, fields[:], true, {use_huffman = false, indexing = .Without})
	assert(error == nil)
	view, ok := connection_output_front(&c)
	assert(ok)
	testing.expect(t, len(view.bytes) > 20_000)
	first_byte, last_byte := view.bytes[0], view.bytes[len(view.bytes) - 1]
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 6, 0, 0, []u8{0, 1, 2, 3, 4, 5, 6, 7})
	test_receive_frame(&wire, 4, 0, 0, []u8{0, 1, 0, 0, 0, 0})
	received := connection_feed(&c, wire.bytes[:wire.n], 128)
	testing.expect(t, received.error == nil && received.status == .Backpressure)
	unchanged, borrowed := connection_output_front(&c)
	testing.expect(
		t,
		borrowed &&
		unchanged.token == view.token &&
		unchanged.bytes[0] == first_byte &&
		unchanged.bytes[len(unchanged.bytes) - 1] == last_byte,
	)
	assert(connection_output_advance(&c, view.token, 0) == nil)
	testing.expect(t, connection_output_advance(&c, view.token, 1) != nil)
	for &b in large {b = 'X'}
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	at := 0
	frames := 0

	for {
		frame, pending := test_send_frame(&tape, &at)

		if !pending {
			break
		}

		testing.expect(t, frame.id == stream.stream_id && frame.kind == (u8(1) if frames == 0 else 9))
		frames += 1
	}

	testing.expect(t, frames == 2)
	capture: Test_Receive_Capture
	result := test_receive_drive(t, &c, &capture, wire.bytes[received.consumed:wire.n])
	testing.expect(t, result.error == nil)
	tape.n += copy(tape.bytes[tape.n:], capture.output[:capture.output_n])
	frame, pending := test_send_frame(&tape, &at)
	testing.expect(t, pending && frame.kind == 6 && frame.flags == 1)
	frame, pending = test_send_frame(&tape, &at)
	testing.expect(t, pending && frame.kind == 4 && frame.flags == 1 && at == tape.n)
	assert(connection_destroy(&c) == nil)
}

test_send_data_sizes :: proc(tape: ^Test_Send_Tape, id: u32, sizes: []int) -> int {
	at, n := 0, 0

	for {
		frame, ok := test_send_frame(tape, &at)

		if !ok {
			return n
		}

		if frame.kind == 0 && frame.id == id {
			if n < len(sizes) {
				sizes[n] = len(frame.payload)
			}
			n += 1
		}
	}
}

TEST_SEND_WIDE :: []u8{0, 4, 0x7f, 0xff, 0xff, 0xff}

test_send_count_release :: proc(storage: []u8, user_data: rawptr) {
	(cast(^int)user_data)^ += 1
}

oversized_frame :: proc(dst: ^[dynamic]u8, kind, flags: u8, id: u32, payload: []u8) {
	n := len(payload)
	append(dst, u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
	append(dst, ..payload)
}

oversized_literal :: proc(dst: ^[dynamic]u8, first: u8, name, value: string) {
	append(dst, first, u8(len(name)))
	append(dst, name)
	if len(value) < 127 {
		append(dst, u8(len(value)))
	} else {
		rest := len(value) - 127
		append(dst, 127)
		for rest >= 128 {
			append(dst, u8(rest & 0x7f) | 0x80)
			rest >>= 7
		}
		append(dst, u8(rest))
	}
	append(dst, value)
}

oversized_rst :: proc(capture: ^Test_Receive_Capture, role: Role) -> (count: int, id: u32, code: u32, goaways: int) {
	at := 0
	if role == .Client {
		at = len(CLIENT_PREFACE)
	}
	for at + 9 <= capture.output_n {
		n := int(capture.output[at]) << 16 | int(capture.output[at + 1]) << 8 | int(capture.output[at + 2])
		kind := capture.output[at + 3]
		if kind == 3 {
			count += 1
			id = frame_u32(capture.output[:], at + 5)
			code = frame_u32(capture.output[:], at + 9)
		} else if kind == 7 {
			goaways += 1
		}
		at += 9 + n
	}
	return
}

oversized_config :: proc(role: Role) -> Config {
	config := connection_fixture_config(role)
	limits, _ := config.limits.?
	limits.header_block_bytes, limits.header_list_bytes, limits.header_fields = 32768, 8192, 16
	limits.control_frames = 8
	limits.streams = 32
	config.limits = limits
	config.initial_stream_capacity = 32
	return config
}

@(test)
h2_oversized_request_section_is_delivered_for_a_431_and_keeps_hpack :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	capture: Test_Receive_Capture
	assert(connection_init(&c, oversized_config(.Server), {}, heap) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	big := make([]u8, 9000, heap)
	defer delete(big, heap)
	for &b in big {
		b = 'a'
	}
	append(&wire, CLIENT_PREFACE)
	oversized_frame(&wire, 4, 0, 0, nil)
	oversized_frame(&wire, 4, FLAG_ACK, 0, nil)

	block := make([dynamic]u8, heap)
	defer delete(block)
	append(&block, 0x82, 0x87, 0x84)
	oversized_literal(&block, 0x40, "x-keep", "one")
	oversized_literal(&block, 0x00, "x-big", string(big))
	oversized_literal(&block, 0x40, "x-after", "two")
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:])
	result := test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error, nil)
	count, _, _, goaways := oversized_rst(&capture, .Server)
	testing.expect_value(t, count, 0)
	testing.expect_value(t, goaways, 0)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.oversized_heads, 1)
	testing.expect_value(t, capture.field_count, 0)
	testing.expect_value(t, capture.header_ends, 1)
	testing.expect_value(t, capture.terminals, 0)

	answer := [1]hpack.Field{{":status", "431", false}}
	testing.expect_value(t, capture.header_stream.stream_id, 1)
	testing.expect_value(t, connection_send_headers(&c, capture.header_stream, answer[:], true), nil)

	clear(&wire)
	clear(&block)
	append(&block, 0x82, 0x87, 0x84, 0x01, 11)
	append(&block, "example.com")
	append(&block, 0xbe, 0xbf)
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 3, block[:])
	result = test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.headers, 2)
	testing.expect_value(t, capture.oversized_heads, 1)
	testing.expect_value(t, capture.terminals, 0)
	fields := capture.header_fields
	testing.expect(t, len(fields) > 0)
	after, keep := false, false
	for field in fields {
		after |= field.name == "x-after" && field.value == "two"
		keep |= field.name == "x-keep" && field.value == "one"
	}
	testing.expect(t, after && keep)
	_, _, _, goaways = oversized_rst(&capture, .Server)
	testing.expect_value(t, goaways, 0)
	testing.expect_value(t, connection_destroy(&c), nil)
}

@(test)
h2_oversized_request_trailers_are_delivered_for_a_431_and_keep_hpack :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	capture: Test_Receive_Capture
	assert(connection_init(&c, oversized_config(.Server), {}, heap) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	big := make([]u8, 9000, heap)
	defer delete(big, heap)
	for &b in big {
		b = 'a'
	}
	append(&wire, CLIENT_PREFACE)
	oversized_frame(&wire, 4, 0, 0, nil)
	oversized_frame(&wire, 4, FLAG_ACK, 0, nil)

	block := make([dynamic]u8, heap)
	defer delete(block)
	append(&block, 0x83, 0x87, 0x84, 0x01, 11)
	append(&block, "example.com")
	oversized_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:])
	oversized_frame(&wire, 0, 0, 1, []u8{'b', 'o', 'd', 'y'})
	clear(&block)
	oversized_literal(&block, 0x40, "x-keep", "one")
	oversized_literal(&block, 0x00, "x-big", string(big))
	oversized_literal(&block, 0x40, "x-after", "two")
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:])
	result := test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error, nil)
	count, _, _, goaways := oversized_rst(&capture, .Server)
	testing.expect_value(t, count, 0)
	testing.expect_value(t, goaways, 0)
	testing.expect_value(t, capture.headers, 2)
	testing.expect_value(t, capture.oversized_heads, 1)
	testing.expect_value(t, capture.field_count, 0)
	testing.expect_value(t, capture.header_ends, 1)
	testing.expect_value(t, capture.terminals, 0)

	answer := [1]hpack.Field{{":status", "431", false}}
	testing.expect_value(t, capture.header_stream.stream_id, 1)
	testing.expect_value(t, connection_send_headers(&c, capture.header_stream, answer[:], true), nil)

	clear(&wire)
	clear(&block)
	append(&block, 0x83, 0x87, 0x84, 0x01, 11)
	append(&block, "example.com")
	oversized_frame(&wire, 1, FLAG_END_HEADERS, 3, block[:])
	clear(&block)
	for _ in 0 ..< 17 {
		append(&block, 0xbe)
	}
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 3, block[:])
	capture = {}
	result = test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error, nil)
	count, _, _, goaways = oversized_rst(&capture, .Server)
	testing.expect(t, count == 0 && goaways == 0)
	testing.expect_value(t, capture.headers, 2)
	testing.expect_value(t, capture.oversized_heads, 1)
	testing.expect_value(t, capture.header_ends, 1)

	clear(&wire)
	clear(&block)
	append(&block, 0x82, 0x87, 0x84, 0x01, 11)
	append(&block, "example.com")
	append(&block, 0xbe, 0xbf)
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 5, block[:])
	capture = {}
	result = test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.terminals, 0)
	fields := capture.header_fields
	testing.expect(t, len(fields) > 0)
	after, keep := false, false
	for field in fields {
		after |= field.name == "x-after" && field.value == "two"
		keep |= field.name == "x-keep" && field.value == "one"
	}
	testing.expect(t, after && keep)
	testing.expect_value(t, connection_destroy(&c), nil)
}

@(test)
h2_request_sections_at_the_limit_are_served :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	capture: Test_Receive_Capture
	config := oversized_config(.Server)
	limits, _ := config.limits.?
	testing.expect(t, limits.header_list_bytes == 8192 && limits.header_fields == 16)
	assert(connection_init(&c, config, {}, heap) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	append(&wire, CLIENT_PREFACE)
	oversized_frame(&wire, 4, 0, 0, nil)
	oversized_frame(&wire, 4, FLAG_ACK, 0, nil)
	result := test_receive_drive(t, &c, &capture, wire[:], 64)
	assert(result.error == nil)

	value := make([]u8, 8192, heap)
	defer delete(value, heap)
	for &b in value {
		b = 'v'
	}
	block := make([dynamic]u8, heap)
	defer delete(block)
	id := u32(1)
	for extra in 0 ..< 2 {
		clear(&wire)
		clear(&block)
		append(&block, 0x82, 0x87, 0x84, 0x01, 11)
		append(&block, "example.com")
		oversized_literal(&block, 0x00, "x-big", string(value[:8192 - 177 - 37 + extra]))
		oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, id, block[:])
		capture = {}
		result = test_receive_drive(t, &c, &capture, wire[:], 64)
		testing.expect_value(t, result.error, nil)
		count, _, _, _ := oversized_rst(&capture, .Server)
		if extra == 0 {
			testing.expect(t, capture.headers == 1 && capture.oversized_heads == 0 && count == 0, "a section of exactly the limit was refused")
		} else {
			testing.expect(t, capture.headers == 1 && capture.oversized_heads == 1 && count == 0, "a section one octet over was served")
		}
		id += 2
	}

	for extra in 0 ..< 2 {
		clear(&wire)
		clear(&block)
		append(&block, 0x82, 0x87, 0x84, 0x01, 11)
		append(&block, "example.com")
		for _ in 0 ..< 12 + extra {
			oversized_literal(&block, 0x00, "x-n", "v")
		}
		oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, id, block[:])
		capture = {}
		result = test_receive_drive(t, &c, &capture, wire[:], 64)
		testing.expect_value(t, result.error, nil)
		count, _, _, _ := oversized_rst(&capture, .Server)
		if extra == 0 {
			testing.expect(t, capture.headers == 1 && capture.oversized_heads == 0 && count == 0, "exactly header_fields fields were refused")
			testing.expect_value(t, capture.field_count, 16)
		} else {
			testing.expect(t, capture.headers == 1 && capture.oversized_heads == 1 && count == 0, "one field over was served")
		}
		id += 2
	}
	testing.expect_value(t, connection_destroy(&c), nil)
}

@(test)
h2_oversized_section_in_continuation_and_too_many_fields :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	capture: Test_Receive_Capture
	assert(connection_init(&c, oversized_config(.Server), {}, heap) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	append(&wire, CLIENT_PREFACE)
	oversized_frame(&wire, 4, 0, 0, nil)
	oversized_frame(&wire, 4, FLAG_ACK, 0, nil)

	block := make([dynamic]u8, heap)
	defer delete(block)
	append(&block, 0x82, 0x87, 0x84)
	for _ in 0 ..< 14 {
		oversized_literal(&block, 0x40, "x-n", "v")
	}
	half := len(block) / 2
	oversized_frame(&wire, 1, FLAG_END_STREAM, 1, block[:half])
	oversized_frame(&wire, 9, FLAG_END_HEADERS, 1, block[half:])
	result := test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error, nil)
	count, _, _, goaways := oversized_rst(&capture, .Server)
	testing.expect(t, count == 0 && goaways == 0)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.oversized_heads, 1)

	clear(&wire)
	clear(&block)
	append(&block, 0x82, 0x87, 0x84, 0x01, 11)
	append(&block, "example.com")
	append(&block, 0xbe)
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 3, block[:])
	result = test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.headers, 2)
	testing.expect_value(t, capture.oversized_heads, 1)
	testing.expect_value(t, capture.field_count, 5)
	testing.expect_value(t, capture.terminals, 0)
	testing.expect_value(t, connection_destroy(&c), nil)
}

@(test)
h2_goaway_event_keeps_the_head_of_the_debug_data :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	capture: Test_Receive_Capture
	assert(connection_init(&c, oversized_config(.Client), {}, heap) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	oversized_frame(&wire, 4, 0, 0, nil)
	payload := make([dynamic]u8, heap)
	defer delete(payload)
	append(&payload, 0, 0, 0, 0, 0, 0, 0, 0)
	for i in 0 ..< 300 {
		append(&payload, u8('a' + i % 26))
	}
	oversized_frame(&wire, 7, 0, 0, payload[:])
	result := test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.goaways, 1)
	testing.expect_value(t, capture.goaway_debug_n, GOAWAY_DEBUG_BYTES)
	testing.expect_value(t, string(capture.goaway_debug[:4]), "abcd")
	testing.expect_value(t, capture.goaway_debug[GOAWAY_DEBUG_BYTES - 1], u8('a' + (GOAWAY_DEBUG_BYTES - 1) % 26))

	clear(&wire)
	short := [10]u8{0, 0, 0, 0, 0, 0, 0, 0, 'o', 'k'}
	oversized_frame(&wire, 7, 0, 0, short[:])
	result = test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, capture.goaways, 2)
	testing.expect_value(t, string(capture.goaway_debug[:capture.goaway_debug_n]), "ok")
	testing.expect_value(t, connection_destroy(&c), nil)
}

@(test)
h2_oversized_response_section_resets_its_stream :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	capture: Test_Receive_Capture
	assert(connection_init(&c, oversized_config(.Client), {}, heap) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	big := make([]u8, 9000, heap)
	defer delete(big, heap)
	for &b in big {
		b = 'b'
	}
	oversized_frame(&wire, 4, 0, 0, nil)
	oversized_frame(&wire, 4, FLAG_ACK, 0, nil)
	result := test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error, nil)
	fields := [4]hpack.Field {
		{name = ":method", value = "GET"},
		{name = ":scheme", value = "https"},
		{name = ":path", value = "/"},
		{name = ":authority", value = "example.com"},
	}
	first, opened := connection_open(&c, fields[:], true)
	assert(opened == nil)
	second, opened2 := connection_open(&c, fields[:], true)
	assert(opened2 == nil)
	for _ in 0 ..< 64 {
		connection_flush(&c, 1024)
		test_receive_output(&c, &capture)
	}

	clear(&wire)
	block := make([dynamic]u8, heap)
	defer delete(block)
	append(&block, 0x88)
	oversized_literal(&block, 0x40, "x-keep", "one")
	oversized_literal(&block, 0x00, "x-big", string(big))
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, first.stream_id, block[:])
	clear(&block)
	append(&block, 0x88, 0xbe)
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, second.stream_id, block[:])
	result = test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error, nil)
	count, id, code, goaways := oversized_rst(&capture, .Client)
	testing.expect(t, count == 1 && id == first.stream_id && Error_Code(code) == .Enhance_Your_Calm && goaways == 0)
	testing.expect_value(t, capture.resets, 1)
	testing.expect_value(t, capture.last_reset, Error_Code.Enhance_Your_Calm)
	testing.expect(t, !capture.last_reset_remote, "an oversized block's reset was published as the peer's")
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.field_count, 2)
	testing.expect_value(t, capture.terminals, 0)
	testing.expect_value(t, connection_destroy(&c), nil)
}

@(test)
h2_oversized_sections_spend_the_unproductive_budget :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	capture: Test_Receive_Capture
	config := oversized_config(.Server)
	limits, _ := config.limits.?
	limits.unproductive_frames = 6
	config.limits = limits
	assert(connection_init(&c, config, {}, heap) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	big := make([]u8, 9000, heap)
	defer delete(big, heap)
	for &b in big {
		b = 'a'
	}
	append(&wire, CLIENT_PREFACE)
	oversized_frame(&wire, 4, 0, 0, nil)
	oversized_frame(&wire, 4, FLAG_ACK, 0, nil)
	result := test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error, nil)
	block := make([dynamic]u8, heap)
	defer delete(block)
	append(&block, 0x82, 0x87, 0x84)
	oversized_literal(&block, 0x00, "x-big", string(big))
	ended := false
	for i in 0 ..< 16 {
		clear(&wire)
		capture.output_n = 0
		oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, u32(1 + 2 * i), block[:])
		result = test_receive_drive(t, &c, &capture, wire[:], 64)
		if result.error != nil {
			testing.expect_value(t, result.error, Error_Code.Enhance_Your_Calm)
			testing.expect_value(t, i, 6)
			ended = true
			break
		}
	}
	testing.expect(t, ended)
	testing.expect_value(t, connection_destroy(&c), nil)
}

rp_frame :: proc(kind: u8, flags: u8, stream: u32, payload: []u8) -> [dynamic]u8 {
	n := len(payload)
	frame := make([dynamic]u8, rt.heap_allocator())
	append(&frame, u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream))
	append(&frame, ..payload)
	return frame
}

rp_feed :: proc(c: ^Connection, bytes: []u8) {
	result := connection_feed(c, bytes, 1 << 20)
	assert(result.error == nil)
	assert(result.consumed == len(bytes))
	for {
		parts: [8][]u8
		token, count := connection_output_gather(c, parts[:])
		if count == 0 {
			break
		}
		n := 0
		for part in parts[:count] {
			n += len(part)
		}
		assert(connection_output_advance(c, token, n) == nil)
	}
}

rp_expect :: proc(t: ^testing.T, c: ^Connection, receiving: bool, frames: u64, loc := #caller_location) {
	progress, ok := connection_receive_progress(c)
	testing.expect(t, ok, "the progress was read", loc = loc)
	testing.expect_value(t, progress.receiving, receiving, loc = loc)
	testing.expect_value(t, progress.frames, frames, loc = loc)
}

@(test)
receive_progress_tracks_partial_frames_and_header_blocks :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	assert(connection_init(&c, {role = .Server, limits = DEFAULT_LIMITS}, {}, heap) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	rp_expect(t, &c, false, 0)

	preface := transmute([]u8)string(CLIENT_PREFACE)
	rp_feed(&c, preface[:10])
	rp_expect(t, &c, true, 0)
	rp_feed(&c, preface[10:])
	rp_expect(t, &c, false, 0)

	settings := rp_frame(4, 0, 0, nil)
	defer delete(settings)
	rp_feed(&c, settings[:])
	rp_expect(t, &c, false, 1)

	payload := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
	ping := rp_frame(6, 0, 0, payload[:])
	defer delete(ping)
	rp_feed(&c, ping[:4])
	rp_expect(t, &c, true, 1)
	rp_feed(&c, ping[4:12])
	rp_expect(t, &c, true, 1)
	rp_feed(&c, ping[12:])
	rp_expect(t, &c, false, 2)

	unknown := rp_frame(0xfa, 0, 0, payload[:])
	defer delete(unknown)
	rp_feed(&c, unknown[:12])
	rp_expect(t, &c, true, 2)
	rp_feed(&c, unknown[12:])
	rp_expect(t, &c, false, 3)

	block := [6]u8{0x83, 0x87, 0x84, 0x41, 0x01, 'a'}
	headers := rp_frame(1, 0, 1, block[:3])
	defer delete(headers)
	continuation := rp_frame(9, FLAG_END_HEADERS, 1, block[3:])
	defer delete(continuation)
	rp_feed(&c, headers[:])
	rp_expect(t, &c, true, 3)
	rp_feed(&c, continuation[:])
	rp_expect(t, &c, false, 4)

	body := [10]u8{}
	data := rp_frame(0, 0, 1, body[:])
	defer delete(data)
	rp_feed(&c, data[:5])
	rp_expect(t, &c, true, 4)
	rp_feed(&c, data[5:12])
	rp_expect(t, &c, false, 4)
	rp_feed(&c, data[12:])
	rp_expect(t, &c, false, 5)

	_ = connection_abort(&c)
	for _ in 0 ..< 100 {
		_ = connection_lifecycle(&c, 1000)
		for {
			parts: [8][]u8
			token, count := connection_output_gather(&c, parts[:])
			if count == 0 {
				break
			}
			_ = connection_output_advance(&c, token, 0)
			break
		}
	}
	testing.expect_value(t, connection_destroy(&c), nil)
}

NS :: 512

Rz :: struct {
	c:            Connection,
	inbox:        [dynamic]u8,
	at:           int,
	out:          [dynamic]u8,
	parsed:       int,
	rng:          u64,
	conn_avail:   i64,
	peer_iw:      i64,
	settings_rx:  int,
	stream_avail: [NS]i64,
	peer_open:    [NS]bool,
	opened:       [NS]bool,
	handles:      [NS]Stream_Handle,
	dropped:      [NS]bool,
	sent:         [NS]i64,
	got:          [NS]i64,
	next_id:      u32,
	scratch:      [70000]u8,
	budget:       i64,
	max_unread:   i64,
	max_alloc:    int,
	max_stream:   i64,
	delay_parse:  bool,
	terminal:     bool,
	t:            ^testing.T,
	iw_changes:   int,
	checks:       int,
	max_iw:       i64,
	seed:         u64,
	recorder:     Event_Recorder,
	backing:      mem.Allocator,
	refuses:      bool,
	refused:      int,
	grown:        int,
	shrunk:       int,
	asked:        int,
	stingy:       bool,
}

rz_window :: proc(user: rawptr, least, most: i64) -> i64 {
	f := cast(^Rz)user
	ordered := INITIAL_WINDOW_SIZE <= least && least <= most && most <= f.budget
	testing.expectf(f.t, ordered, "seed %d: asked for %d to %d of %d", f.seed, least, most, f.budget)
	answer := least + i64(rz_rand(f, int(most - least) + 1))

	switch rz_rand(f, 6) {
	case 0:
		answer = least
	case 1:
		answer = most
	case 2:
		answer = most + i64(rz_rand(f, 100000))
	case 3:
		answer = least - i64(rz_rand(f, 100000))
	}

	if f.stingy {
		answer = min(answer, least)
	}

	granted, window := clamp(answer, least, most), f.c._state._inbound._window
	f.grown += int(granted > window)
	f.shrunk += int(granted < window)
	return answer
}

rz_allocator :: proc(f: ^Rz) -> mem.Allocator {
	return {
		procedure = proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
			f := cast(^Rz)data
			if f.refuses && (mode == .Alloc || mode == .Alloc_Non_Zeroed) && rz_rand(f, 40) == 0 {
				f.refused += 1
				return nil, .Out_Of_Memory
			}
			return f.backing.procedure(f.backing.data, mode, size, alignment, old, old_size, loc)
		},
		data = f,
	}
}

rz_unstored :: proc(f: ^Rz, error: Error) -> bool {
	if _, out := error.(mem.Allocator_Error); !out {
		return false
	}
	stream, waits := connection_receive_stream(&f.c)
	testing.expectf(f.t, waits, "seed %d: no octets wait for memory", f.seed)
	testing.expectf(f.t, stream == f.handles[stream.stream_id], "seed %d: %v is not open", f.seed, stream)
	return connection_refuse_data(&f.c, .Cancel)
}

rz_rand :: proc(f: ^Rz, n: int) -> int {
	f.rng ~= f.rng << 13
	f.rng ~= f.rng >> 7
	f.rng ~= f.rng << 17
	if n <= 0 {
		return 0
	}
	return int(f.rng % u64(n))
}

rz_frame :: proc(f: ^Rz, kind: u8, flags: u8, stream: u32, payload: []u8) {
	n := len(payload)
	header := [9]u8{u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream)}
	append(&f.inbox, ..header[:])
	append(&f.inbox, ..payload)
}

rz_get32 :: proc(b: []u8) -> u32 {
	return u32(b[0]) << 24 | u32(b[1]) << 16 | u32(b[2]) << 8 | u32(b[3])
}

rz_take :: proc(f: ^Rz) -> bool {
	progress := false
	for {
		parts: [8][]u8
		token, count := connection_output_gather(&f.c, parts[:])
		if count == 0 {
			break
		}
		n := 0
		for part in parts[:count] {
			append(&f.out, ..part)
			n += len(part)
		}
		assert(connection_output_advance(&f.c, token, n) == nil)
		progress = true
	}
	if f.delay_parse {
		return progress
	}
	for f.parsed + 9 <= len(f.out) {
		b := f.out[f.parsed:]
		n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
		if f.parsed + 9 + n > len(f.out) {
			break
		}
		testing.expectf(f.t, n <= 16384, "seed %d: frame of %d octets past the peer's max frame size, type %d", f.seed, n, b[3])
		id := rz_get32(b[5:9]) & 0x7fffffff
		payload := b[9:9 + n]
		switch b[3] {
		case 8:
			testing.expectf(f.t, n == 4, "seed %d: WINDOW_UPDATE of length %d", f.seed, n)
			increment := i64(rz_get32(payload) & 0x7fffffff)
			testing.expectf(f.t, increment >= 1, "seed %d: WINDOW_UPDATE increment %d on %d", f.seed, increment, id)
			if id == 0 {
				f.conn_avail += increment
				testing.expectf(f.t, f.conn_avail <= 0x7fffffff, "seed %d: connection window %d", f.seed, f.conn_avail)
				testing.expectf(f.t, f.conn_avail <= f.budget, "seed %d: peer connection window %d above budget %d", f.seed, f.conn_avail, f.budget)
			} else if int(id) < NS {
				f.stream_avail[id] += increment
				testing.expectf(f.t, f.stream_avail[id] <= 0x7fffffff, "seed %d: stream %d window %d", f.seed, id, f.stream_avail[id])
				f.max_stream = max(f.max_stream, f.stream_avail[id])
			}
		case 6:
			testing.expectf(f.t, n == 8, "seed %d: PING of length %d", f.seed, n)
		case 3:
			testing.expectf(f.t, n == 4, "seed %d: RST_STREAM of length %d", f.seed, n)
			if int(id) < NS {
				f.peer_open[id] = false
			}
		case 7:
			f.terminal = true
		case 4:
			testing.expectf(f.t, n % 6 == 0, "seed %d: SETTINGS of length %d", f.seed, n)
			if b[4] & 1 == 0 {
				f.settings_rx += 1
				for i := 0; i + 6 <= n; i += 6 {
					if u16(payload[i]) << 8 | u16(payload[i + 1]) == 4 {
						iw := i64(rz_get32(payload[i + 2:i + 6]))
						for &avail in f.stream_avail {
							avail += iw - f.peer_iw
						}
						f.peer_iw = iw
					}
				}
				rz_frame(f, 4, 1, 0, nil)
			}
		}
		f.parsed += 9 + n
	}
	return progress
}

rz_round :: proc(f: ^Rz) -> bool {
	progress := rz_take(f)
	if f.at < len(f.inbox) {
		result := connection_feed(&f.c, f.inbox[f.at:], 1 << 20)
		if rz_unstored(f, result.error) {
			progress = true
		} else if result.error != nil {
			log.errorf("seed %d: feed error %v", f.seed, result.error)
			f.terminal = true
		}
		f.at += result.consumed
		progress = progress || result.consumed > 0
		if result.status == .Backpressure && result.reason == .Metadata {
			stats, _ := connection_stats(&f.c)
			if stats.metadata_capacity < stats.max_stream_capacity {
				assert(connection_reserve_streams(&f.c, min(stats.max_stream_capacity, 2 * stats.metadata_capacity)) == nil)
				progress = true
			}
		}
	}
	for {
		payload, ok := recorder_next(&f.recorder)
		if !ok {
			break
		}
		progress = true
		#partial switch event in payload {
		case Headers_Event:
			if int(event.wire_stream_id) < NS {
				f.handles[event.wire_stream_id] = event.stream
			}
		case Data_Event:
			id := event.wire_stream_id
			f.handles[id] = event.stream
			switch rz_rand(f, 4) {
			case 0:
			case 1:
				n, _ := connection_read(&f.c, event.stream, f.scratch[:rz_rand(f, int(event.octets) + 1)])
				f.got[id] += i64(n)
			case:
				n, _ := connection_read(&f.c, event.stream, f.scratch[:])
				f.got[id] += i64(n)
			}
		case Terminal_Event:
			f.terminal = true
		}
	}
	idle := connection_feed(&f.c, nil, 1 << 20)
	if rz_unstored(f, idle.error) {
		progress = true
	} else if idle.error != nil {
		log.errorf("seed %d: idle feed error %v", f.seed, idle.error)
		f.terminal = true
	}
	flushed := connection_flush(&f.c, 1 << 20)
	life := connection_lifecycle(&f.c, 1 << 20)
	if life.error != nil || flushed.error != nil {
		log.errorf("seed %d: lifecycle error %v, flush error %v", f.seed, life.error, flushed.error)
		f.terminal = true
	}
	if idle.status == .Yield || flushed.status == .Yield || life.status == .Yield {
		progress = true
	}
	return rz_take(f) || progress
}

rz_settle :: proc(f: ^Rz) {
	for _ in 0 ..< 2000 {
		if !rz_round(f) {
			return
		}
	}
	testing.expectf(f.t, false, "seed %d: the engine did not settle", f.seed)
}

rz_check :: proc(f: ^Rz) {
	s := f.c._state
	r := &s._inbound
	unread := i64(0)
	allocated, holding := 0, 0
	f.max_iw = max(f.max_iw, i64(s._local_settings._acknowledged.initial_window_size))
	for number in s._streams._index[:s._streams._occupied] {
		runtime := connection_runtime(s, number)
		b := runtime._receive_buffer._bytes
		unread += i64(b)
		allocated += runtime._receive_buffer._allocated
		if runtime._receive_buffer._allocated > 0 {
			holding += 1
		}
		if runtime._handle != {} && b > 0 {
			window := f.max_iw + runtime._receive_grown
			testing.expectf(f.t, i64(b) <= window, "seed %d: stream %d unread %d > window %d", f.seed, runtime._handle.stream_id, b, window)
		}
	}
	slack := receive_buffer_slack(int(unread), holding)
	testing.expectf(f.t, allocated <= int(unread) + slack, "seed %d: %d allocated for %d unread, over the slack %d", f.seed, allocated, unread, slack)
	f.max_unread = max(f.max_unread, unread)
	f.max_alloc = max(f.max_alloc, allocated)
	testing.expectf(f.t, unread <= f.budget, "seed %d: unread %d > budget %d", f.seed, unread, f.budget)
	testing.expectf(f.t, r._window <= f.budget, "seed %d: window %d > budget %d", f.seed, r._window, f.budget)
	total := r._receive_window + r._receive_held + i64(r._discard_credit) + unread
	tx := r._credit
	if tx.source == .Padding && tx.phase == .Connection_Update {
		total += i64(tx.amount)
	}
	if tx.source == .Connection_Discard && (tx.phase == .Stream_Update || tx.phase == .Commit) {
		total -= i64(tx.amount)
	}
	if r._frame_connection_charged && !r._data_committed {
		total += i64(r._header.length)
	}
	if !f.terminal {
		testing.expectf(f.t, total == r._window,
			"seed %d: accounting %d != budget %d (window %d held %d discard %d unread %d tx %v charged %v committed %v)", f.seed,
			total,
			r._window,
			r._receive_window,
			r._receive_held,
			r._discard_credit,
			unread,
			tx.phase,
			r._frame_connection_charged,
			r._data_committed,
		)
	}
	f.checks += 1
	if !f.delay_parse && f.at == len(f.inbox) && f.parsed == len(f.out) && !f.terminal {
		testing.expectf(f.t, f.conn_avail == r._receive_window, "seed %d: peer connection window %d, ours %d", f.seed, f.conn_avail, r._receive_window)
		stats, _ := connection_stats(&f.c)
		if stats.local_settings_pending == 0 {
			for id in 1 ..< NS {
				if !f.peer_open[id] || f.handles[id] == {} {
					continue
				}
				runtime := receive_runtime(s, f.handles[id])
				if runtime == nil {
					continue
				}
				info, _ := stream_map_get(&s._streams, f.handles[id])
				if info.state != .Open && info.state != .Half_Closed_Local {
					continue
				}
				testing.expectf(f.t, f.stream_avail[id] == runtime._receive_window, "seed %d: stream %d peer window %d ours %d", f.seed, id, f.stream_avail[id], runtime._receive_window)
			}
		}
	}
}

rz_open :: proc(f: ^Rz) {
	id := f.next_id
	if int(id) >= NS {
		return
	}
	f.next_id += 2
	block := [6]u8{0x83, 0x87, 0x84, 0x41, 0x01, 'a'}
	rz_frame(f, 1, FLAG_END_HEADERS, id, block[:])
	f.peer_open[id] = true
	f.opened[id] = true
	f.stream_avail[id] = f.peer_iw
}

rz_data :: proc(f: ^Rz, id: u32) {
	avail := min(f.conn_avail, f.stream_avail[id], 16384)
	if avail < 0 {
		avail = 0
	}
	padded := rz_rand(f, 4) == 0 && avail >= 2
	total := 0
	if rz_rand(f, 30) != 0 {
		total = rz_rand(f, int(avail) + 1)
		if rz_rand(f, 3) == 0 {
			total = int(avail)
		}
	}
	end := rz_rand(f, 40) == 0
	if total == 0 && !end && !padded {
		total = min(1, int(avail))
		if total == 0 {
			return
		}
	}
	payload: [16384]u8
	flags := u8(FLAG_END_STREAM if end else 0)
	if padded && total >= 1 {
		pad := rz_rand(f, total)
		payload[0] = u8(min(pad, 255))
		pad = int(payload[0])
		data := total - 1 - pad
		for i in 0 ..< data {
			payload[1 + i] = u8(f.sent[id] + i64(i))
		}
		flags |= FLAG_PADDED
	} else {
		for i in 0 ..< total {
			payload[i] = u8(f.sent[id] + i64(i))
		}
	}
	rz_frame(f, 0, flags, id, payload[:total])
	f.conn_avail -= i64(total)
	f.stream_avail[id] -= i64(total)
	f.sent[id] += i64(total)
	if end {
		f.peer_open[id] = false
	}
}

rz_app :: proc(f: ^Rz) {
	s := f.c._state
	id := u32(1 + 2 * rz_rand(f, NS / 2))
	if int(id) >= NS || f.handles[id] == {} {
		return
	}
	handle := f.handles[id]
	switch rz_rand(f, 40) {
	case 0:
		_ = connection_read_drop(&f.c, handle)
		f.dropped[id] = true
	case 1:
		_ = connection_reset(&f.c, handle, .Cancel)
	case 2, 3:
		_ = connection_reap(&f.c, handle)
	case 4:
		view, error := connection_read_view(&f.c, handle)
		if error == nil && len(view) > 0 {
			k := rz_rand(f, len(view) + 1)
			assert(connection_read_advance(&f.c, handle, k) == nil)
			f.got[id] += i64(k)
			rec, _ := connection_stream_receive(&f.c, handle)
			testing.expectf(f.t, connection_read_advance(&f.c, handle, rec.unread + 1) == .Invalid_Input, "seed %d: an advance past the unread octets was taken", f.seed)
		}
	case 5:
		if f.iw_changes < 6 && rz_rand(f, 4) == 0 {
			values := [4]u32{16384, 32768, 65536, 131072}
			if _, error := connection_submit_settings(&f.c, []Setting{{.Initial_Window_Size, values[rz_rand(f, 4)]}}); error == nil {
				f.iw_changes += 1
			}
		}
	case:
		n, _ := connection_read(&f.c, handle, f.scratch[:rz_rand(f, len(f.scratch))])
		f.got[id] += i64(n)
	}
	_ = s
}

rz_run :: proc(t: ^testing.T, seed: u64, limits: Limits, steps: int, granted := false) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	f := new(Rz, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	f.t = t
	f.seed = seed
	f.rng = seed | 1
	log.infof("random receive: seed %d, %d steps, budget %d", seed, steps, receive_window_effective(limits))
	f.inbox.allocator, f.out.allocator = rt.heap_allocator(), rt.heap_allocator()
	defer delete(f.inbox)
	defer delete(f.out)
	f.budget = receive_window_effective(limits)
	f.backing = allocator
	options := Engine_Options{ stream_allocator = rz_allocator(f) }
	if granted do options.window = {rz_window, f}
	assert(connection_init(&f.c, {role = .Server, limits = limits}, options, allocator) == nil)
	f.refuses = granted
	recorder_attach(&f.c, &f.recorder)
	defer recorder_destroy(&f.recorder)
	f.conn_avail, f.peer_iw = INITIAL_WINDOW_SIZE, INITIAL_WINDOW_SIZE
	for &a in f.stream_avail {
		a = INITIAL_WINDOW_SIZE
	}
	f.next_id = 1
	append(&f.inbox, CLIENT_PREFACE)
	rz_frame(f, 4, 0, 0, nil)
	f.delay_parse = true
	for _ in 0 ..< 3 {
		rz_open(f)
	}
	rz_settle(f)
	f.delay_parse = false
	rz_settle(f)
	open_count := 0
	for step in 0 ..< steps {
		if f.terminal {
			break
		}
		r := rz_rand(f, 100)
		open_count = 0
		for id in 1 ..< NS {
			if f.peer_open[id] {
				open_count += 1
			}
		}
		if r < 6 && open_count < 24 {
			rz_open(f)
		} else if r < 70 {
			if open_count > 0 {
				pick := rz_rand(f, open_count)
				for id in 1 ..< NS {
					if f.peer_open[id] {
						if pick == 0 {
							rz_data(f, u32(id))
							break
						}
						pick -= 1
					}
				}
			}
		} else if r < 72 {
			for id in 1 ..< NS {
				if f.peer_open[id] && rz_rand(f, 8) == 0 {
					rz_frame(f, 3, 0, u32(id), []u8{0, 0, 0, 8})
					f.peer_open[id] = false
					break
				}
			}
		} else {
			rz_app(f)
		}
		if step % 256 == 0 {
			f.stingy = rz_rand(f, 2) == 0
		}
		if granted && connection_window_refused(&f.c) && rz_rand(f, 2) == 0 {
			f.asked += 1
			connection_window_ask(&f.c)
		}
		f.delay_parse = rz_rand(f, 10) == 0
		for _ in 0 ..< 1 + rz_rand(f, 3) {
			rz_round(f)
			rz_check(f)
		}
		f.delay_parse = false
		if step % 64 == 0 {
			_ = connection_unproductive_refill(&f.c, 256)
		}
	}
	f.delay_parse = false
	rz_settle(f)
	rz_check(f)
	if !f.terminal {
		for id in 1 ..< NS {
			if f.handles[id] != {} {
				for {
					n, error := connection_read(&f.c, f.handles[id], f.scratch[:])
					if n == 0 || error != nil {
						break
					}
				}
			}
		}
		rz_settle(f)
		rz_check(f)
		testing.expectf(t, f.conn_avail > 0, "seed %d: connection left without window %d", seed, f.conn_avail)
		for id in 1 ..< NS {
			if f.peer_open[id] && !f.dropped[id] && f.handles[id] != {} {
				testing.expectf(t, f.stream_avail[id] > 0, "seed %d: stream %d left without window", seed, id)
			}
		}
	}
	log.debugf(
		"random receive: seed %d terminal %v checks %d max_unread %d max_alloc %d budget %d max_stream_window %d iw_changes %d",
		seed,
		f.terminal,
		f.checks,
		f.max_unread,
		f.max_alloc,
		f.budget,
		f.max_stream,
		f.iw_changes,
	)
	testing.expectf(t, !f.terminal, "seed %d ended in a terminal error", seed)
	if granted {
		tried := f.refused > 0 && f.grown > 0 && f.shrunk > 0 && f.asked > 0
		testing.expectf(t, tried, "seed %d: %d refused, %d grown, %d shrunk, %d asked", seed, f.refused, f.grown, f.shrunk, f.asked)
	} else {
		testing.expect_value(t, f.c._state._inbound._window, f.budget)
	}
	_ = connection_abort(&f.c)
	_ = connection_destroy(&f.c)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

RZ_SEEDS :: 8

@(test)
h2_receive_random_default_limits :: proc(t: ^testing.T) {
	for seed in u64(1) ..= RZ_SEEDS {
		limits := DEFAULT_LIMITS
		rz_run(t, seed * 7919, limits, 4000)
	}
}

@(test)
h2_receive_random_small_limits :: proc(t: ^testing.T) {
	for seed in u64(1) ..= RZ_SEEDS {
		limits := DEFAULT_LIMITS
		limits.receive_window_bytes = 200000
		limits.retained_body_bytes = 200000
		limits.stream_receive_window_bytes = 20000
		limits.stream_receive_window_max_bytes = 90000
		rz_run(t, seed * 104729, limits, 4000)
	}
}

@(test)
h2_receive_random_granted_windows :: proc(t: ^testing.T) {
	for seed in u64(1) ..= RZ_SEEDS / 2 {
		limits := DEFAULT_LIMITS
		rz_run(t, seed * 15485863, limits, 4000, granted = true)
		limits.receive_window_bytes = 200000
		limits.retained_body_bytes = 200000
		limits.stream_receive_window_bytes = 20000
		limits.stream_receive_window_max_bytes = 90000
		rz_run(t, seed * 32452843, limits, 4000, granted = true)
	}
}

Test_Receive_Wire :: struct {
	bytes: [4096]u8,
	n:     int,
}

test_receive_frame :: proc(wire: ^Test_Receive_Wire, kind, flags: u8, id: u32, payload: []u8) {
	assert(wire.n + 9 + len(payload) <= len(wire.bytes))
	at := wire.n
	n := len(payload)
	header := [9]u8{u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id)}
	copy(wire.bytes[at:], header[:])
	copy(wire.bytes[at + 9:], payload)
	wire.n += 9 + n
}

test_receive_preface :: proc(wire: ^Test_Receive_Wire, role: Role, settings: []u8 = nil) {
	if role == .Server {
		magic := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
		wire.n += copy(wire.bytes[wire.n:], transmute([]u8)magic)
	}

	test_receive_frame(wire, 4, 0, 0, settings)
}

test_receive_request :: proc(dst: []u8, length: u8 = '3') -> int {
	block := []u8 {
		0x02,
		6,
		'C',
		'U',
		'S',
		'T',
		'O',
		'M',
		0x87,
		0x11,
		12,
		'e',
		'x',
		'a',
		'm',
		'p',
		'l',
		'e',
		'.',
		't',
		'e',
		's',
		't',
		0x84,
		0x1f,
		0x11,
		3,
		'a',
		'=',
		'b',
		0x0f,
		0x11,
		3,
		'c',
		'=',
		'd',
		0x0f,
		0x0d,
		1,
		'3',
	}

	n := copy(dst, block)
	dst[n - 1] = length

	return n
}

Test_Receive_Capture :: struct {
	output:                                                                                     [4096]u8,
	output_n:                                                                                   int,
	ready, settings, headers, data, resets, terminals, ends, ping_acks, goaways, not_processed: int,
	oversized_heads:                                                                            int,
	header_stream:                                                                              Stream_Handle,
	header_ends:                                                                                int,
	last_cutoff:                                                                                u32,
	goaway_debug:                                                                               [512]u8,
	goaway_debug_n:                                                                             int,
	method:                                                                                     [32]u8,
	method_n:                                                                                   int,
	field_count, never_indexed:                                                                 int,
	body:                                                                                       [128]u8,
	body_n:                                                                                     int,
	last_reset:                                                                                 Error_Code,
	last_reset_remote:                                                                          bool,
	terminal:                                                                                   Error,
	terminal_code:                                                                              Error_Code,
	hold_data:                                                                                  bool,
	header_fields:                                                                              []hpack.Field,
	data_stream:                                                                                Stream_Handle,
}

test_receive_drive :: proc(
	t: ^testing.T,
	c: ^Connection,
	capture: ^Test_Receive_Capture,
	wire: []u8,
	work: u32 = 1,
	pressure: bool = false,
) -> Feed_Result {
	at := 0
	last: Feed_Result
	fatal: Error
	for _ in 0 ..< 32768 {
		buffer: [17]u8
		n := min(len(buffer), len(wire) - at)

		if fatal != nil {
			n = 0
		}

		copy(buffer[:n], wire[at:at + n])
		last = connection_feed(c, buffer[:n], work)

		if last.status == .Ready && last.error == nil {
			testing.expect(t, !control_credit_active(c._state))
		}

		testing.expect(t, last.consumed >= 0 && last.consumed <= n)
		testing.expect(t, last.work_used <= (work if work > 0 else u32(c._state._config.limits.work_per_feed)))
		at += last.consumed

		for &byte in buffer {
			byte = 0xcc
		}

		output := test_receive_output(c, capture)
		events := test_receive_events(c, capture)

		if last.error != nil {
			if last.scope == .Connection {
				if fatal == nil {
					fatal = last.error
				}
			} else {
				last.consumed = at
				return last
			}
		}

		if fatal != nil {
			if capture.terminals > 0 && last.work_used == 0 && !output && !events {
				last.error = fatal
				last.consumed = at
				return last
			}

			continue
		}

		if pressure && last.status == .Backpressure && !output && !events {
			last.consumed = at
			return last
		}

		if at == len(wire) && last.status == .Need_Input {
			last.consumed = at
			return last
		}
	}
	testing.expect(t, false, "receive driver exceeded bounded fixture steps")
	last.consumed = at
	return last
}

test_receive_window_total :: proc(capture: ^Test_Receive_Capture, role: Role, id: u32) -> u64 {
	at := 0

	if role == .Client {
		at = 24
	}

	result := u64(0)

	for at < capture.output_n {
		assert(capture.output_n - at >= 9)
		p := capture.output[at:capture.output_n]
		length := int(p[0]) << 16 | int(p[1]) << 8 | int(p[2])
		assert(len(p) >= 9 + length)
		stream := u32(p[5]) << 24 | u32(p[6]) << 16 | u32(p[7]) << 8 | u32(p[8])

		if p[3] == 8 && stream == id {
			assert(length == 4)
			result += u64(u32(p[9]) << 24 | u32(p[10]) << 16 | u32(p[11]) << 8 | u32(p[12]))
		}

		at += 9 + length
	}

	return result
}

test_receive_credit_total :: proc(c: ^Connection, capture: ^Test_Receive_Capture, role: Role, id: u32) -> u64 {
	held := i64(0)

	if id == 0 {
		held = c._state._inbound._receive_held
	} else if handle, found := stream_map_find(&c._state._streams, id); found {
		if runtime := receive_runtime(c._state, handle); runtime != nil {
			held = runtime._receive_held
		}
	}

	return test_receive_window_total(capture, role, id) + u64(held)
}

@(test)
h2_receive_engine :: proc(t: ^testing.T) {
	for role in Role {
		for work in ([3]u32{1, 2, 0}) {
			connection: Connection
			assert(
				connection_init(&connection, test_receive_config(role), {header_sections = 1}, rt.heap_allocator()) ==
				nil,
			)
			recorder: Event_Recorder
			recorder_attach(&connection, &recorder)
			defer recorder_destroy(&recorder)
			capture: Test_Receive_Capture
			wire: Test_Receive_Wire
			test_receive_preface(&wire, role)
			ping := [8]u8{'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'}
			test_receive_frame(&wire, 6, 0, 0, ping[:])
			test_receive_frame(&wire, 0xfa, 0xa0, 3, []u8{1, 2, 3})
			result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n], work)
			testing.expect_value(t, result.error, nil)
			testing.expect_value(t, result.consumed, wire.n)
			testing.expect_value(t, capture.settings, 1)
			testing.expect_value(t, capture.ready, 1)
			testing.expect_value(t, capture.headers, 0)
			testing.expect_value(t, capture.resets, 0)
			stats, valid := connection_stats(&connection)
			testing.expect(t, valid && stats.local_settings_pending == 1)
			ack: Test_Receive_Wire
			test_receive_frame(&ack, 4, 1, 0, nil)
			result = test_receive_drive(t, &connection, &capture, ack.bytes[:ack.n], work)
			testing.expect_value(t, result.error, nil)
			stats, valid = connection_stats(&connection)
			testing.expect(t, valid && stats.local_settings_pending == 0)
			result = test_receive_drive(t, &connection, &capture, ack.bytes[:ack.n], work)
			testing.expect(t, result.scope == .Connection && result.error == Error_Code.Protocol_Error)
			testing.expect_value(t, capture.ready, 1)
			testing.expect_value(t, capture.terminals, 1)
			assert(connection_destroy(&connection) == nil)
		}
	}
}

@(test)
h2_receive_data_credit :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 4_000_000, streams = 2}, allocator)
	assert(re == .None)
	config := test_receive_config(.Server)
	config.scope = root
	connection: Connection
	assert(connection_init(&connection, config, {header_sections = 1}, allocator) == nil)
	recorder: Event_Recorder
	recorder_attach(&connection, &recorder)
	defer recorder_destroy(&recorder)
	capture := Test_Receive_Capture {
		hold_data = true,
	}

	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 0xfa, 0, 99, []u8{1})
	block: [128]u8
	n := test_receive_request(block[:])
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	test_receive_frame(&wire, 0, 8, 1, []u8{3, 'a', 'b', 'c', 0, 0, 0})
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.data, 1)
	testing.expect_value(t, string(capture.method[:capture.method_n]), "CUSTOM")
	testing.expect_value(t, capture.field_count, 7)
	testing.expect_value(t, capture.never_indexed, 2)
	held, viewed := connection_read_view(&connection, capture.data_stream)
	testing.expect(t, viewed == nil && string(held) == "abc")
	receive, _ := connection_stream_receive(&connection, capture.data_stream)
	testing.expect_value(t, receive.unread, 3)
	assert(connection_read_advance(&connection, capture.data_stream, 3) == nil)
	result = test_receive_drive(t, &connection, &capture, nil)
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 0), u64(7))
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 1), u64(7))
	testing.expect_value(t, test_receive_window_total(&capture, .Server, 0), u64(0))
	receive, _ = connection_stream_receive(&connection, capture.data_stream)
	testing.expect(t, receive.unread == 0 && receive.allocated == size_of(Receive_Chunk) + RECEIVE_CHUNK_MIN)
	ending: Test_Receive_Wire
	test_receive_frame(&ending, 0, 1, 1, nil)
	result = test_receive_drive(t, &connection, &capture, ending.bytes[:ending.n])
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.resets, 0)
	assert(connection_destroy(&connection) == nil)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
h2_receive_padding_without_body_slots :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.body_chunks, limits.retained_body_bytes = 0, 0
	limits.receive_window_bytes = 65535
	config.limits = limits
	connection: Connection
	assert(connection_init(&connection, config, {header_sections = 1}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&connection, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	test_receive_frame(&wire, 0, 8, 1, []u8{3, 0, 0, 0})
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.data, 0)
	testing.expect_value(t, capture.resets, 0)
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 0), u64(4))
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 1), u64(4))
	pool, valid := detached_pool_stats(connection._state._pool)
	testing.expect(t, valid && pool.data_used == 0 && pool.backing_bytes == 0)
	ending: Test_Receive_Wire
	test_receive_frame(&ending, 0, 1, 1, nil)
	result = test_receive_drive(t, &connection, &capture, ending.bytes[:ending.n])
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.resets, 0)
	assert(connection_destroy(&connection) == nil)
}

@(test)
h2_receive_continuation_and_errors :: proc(t: ^testing.T) {
	for variant in 0 ..< 5 {
		connection: Connection
		assert(
			connection_init(&connection, test_receive_config(.Server), {header_sections = 1}, rt.heap_allocator()) ==
			nil,
		)
		recorder: Event_Recorder
		recorder_attach(&connection, &recorder)
		defer recorder_destroy(&recorder)
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		test_receive_preface(&wire, .Server)
		block: [128]u8
		n := test_receive_request(block[:], '0')

		if variant == 4 {
			test_receive_frame(&wire, 1, 4, 1, []u8{0x80})
		} else {
			test_receive_frame(&wire, 1, 1, 1, block[:2])

			switch variant {
			case 0:
				test_receive_frame(&wire, 9, 4, 1, block[2:n])
			case 1:
				test_receive_frame(&wire, 9, 4, 3, block[2:n])
			case 2:
				test_receive_frame(&wire, 0xfa, 0, 1, nil)
			case 3:
				test_receive_frame(&wire, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, 8})
			}
		}

		result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])

		if variant == 0 {
			testing.expect_value(t, result.error, nil)
			testing.expect_value(t, capture.headers, 1)
			testing.expect_value(t, capture.resets, 0)
		} else {
			testing.expect_value(t, result.scope, .Connection)
			testing.expect_value(
				t,
				result.error,
				Error_Code.Compression_Error if variant == 4 else .Protocol_Error,
			)
			testing.expect_value(t, capture.terminals, 1)
		}

		assert(connection_destroy(&connection) == nil)
	}
}

@(test)
h2_receive_metadata_and_header_pressure :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	config.initial_stream_capacity = 0
	connection: Connection
	assert(
		connection_init(&connection, config, {max_stream_capacity = 2, header_sections = 1}, rt.heap_allocator()) ==
		nil,
	)
	recorder: Event_Recorder
	recorder_attach(&connection, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture

	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n], 1, true)
	testing.expect(t, result.error == nil && result.status == .Backpressure && result.reason == .Metadata)
	assert(connection_reserve_streams(&connection, 2) == nil)
	result = test_receive_drive(t, &connection, &capture, wire.bytes[result.consumed:wire.n])
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.headers, 1)
	second: Test_Receive_Wire
	test_receive_frame(&second, 1, 4, 3, block[:n])
	result = test_receive_drive(t, &connection, &capture, second.bytes[:second.n])
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.headers, 2)
	fields := capture.header_fields
	testing.expect(t, len(fields) > 0 && fields[0].value == "CUSTOM")
	assert(connection_destroy(&connection) == nil)
}

@(test)
h2_receive_refuses_one_stream_when_no_record_can_be_had :: proc(t: ^testing.T) {
	b: Ring_Budget
	mem.tracking_allocator_init(&b.track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&b.track)
	config := test_receive_config(.Server)
	config.initial_stream_capacity = 1
	options := Engine_Options{max_stream_capacity = 8, header_sections = 1}
	c: Connection
	assert(connection_init(&c, config, options, ring_budget_allocator(&b)) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	block: [128]u8
	n := test_receive_request(block[:], '0')
	first, second, third: Test_Receive_Wire
	test_receive_preface(&first, .Server)
	test_receive_frame(&first, 1, 4, 1, block[:n])
	test_receive_frame(&second, 1, 4, 3, block[:n])
	test_receive_frame(&third, 1, 4, 5, block[:n])
	assert(test_receive_drive(t, &c, &capture, first.bytes[:first.n]).error == nil)
	assert(connection_reserve_streams(&c, 4) == nil)
	testing.expect_value(t, capture.headers, 1)

	b.refuse = true
	consumed := 0

	for _ in 0 ..< 2 {
		asked := test_receive_drive(t, &c, &capture, second.bytes[consumed:second.n], 1, true)
		consumed += asked.consumed
		stats, _ := connection_stats(&c)
		testing.expect(t, asked.status == .Backpressure && asked.reason == .Metadata)
		testing.expect(t, stats.metadata_free == 3, "numbers are left, a record is not")
		testing.expect_value(t, test_rst_code(&capture, 3), -1)
	}

	testing.expect(t, connection_refuse_growth(&c))
	refused := test_receive_drive(t, &c, &capture, second.bytes[consumed:second.n])
	testing.expect_value(t, refused.error, nil)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, test_rst_code(&capture, 3), int(Error_Code.Refused_Stream))

	again := test_receive_drive(t, &c, &capture, third.bytes[:third.n], 1, true)
	testing.expect(t, again.status == .Backpressure && again.reason == .Metadata, "the next stream asks again")
	testing.expect_value(t, test_rst_code(&capture, 5), -1)

	b.refuse = false
	served := test_receive_drive(t, &c, &capture, third.bytes[again.consumed:third.n])
	testing.expect_value(t, served.error, nil)
	testing.expect_value(t, capture.headers, 2)
	testing.expect_value(t, capture.terminals, 0)
	assert(connection_destroy(&c) == nil)
	testing.expect_value(t, b.track.current_memory_allocated, i64(0))
}

@(test)
h2_receive_active_teardown :: proc(t: ^testing.T) {
	for fragment in ([3]int{0, 1, 7}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		allocator := mem.tracking_allocator(&track)
		connection: Connection
		assert(
			connection_init(&connection, test_receive_config(.Server), {header_sections = 1}, allocator) == nil,
		)
		recorder: Event_Recorder
		recorder_attach(&connection, &recorder)
		defer recorder_destroy(&recorder)
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		test_receive_preface(&wire, .Server)
		block: [128]u8
		n := test_receive_request(block[:], '0')
		_ = n
		test_receive_frame(&wire, 1, 0, 1, block[:fragment])
		result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
		testing.expect_value(t, result.error, nil)
		testing.expect_value(t, capture.headers, 0)
		assert(connection_destroy(&connection) == nil)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
h2_receive_local_preflight :: proc(t: ^testing.T) {
	connection: Connection
	assert(
		connection_init(&connection, test_receive_config(.Client), {header_sections = 1}, rt.heap_allocator()) ==
		nil,
	)
	recorder: Event_Recorder
	recorder_attach(&connection, &recorder)
	defer recorder_destroy(&recorder)
	view, ok := connection_output_front(&connection)
	assert(ok)
	result := connection_feed(&connection, view.bytes, 1)
	testing.expect(
		t,
		result.error == .Overlapping_Buffers && result.scope == .Local && result.consumed == 0,
	)
	repeated, live := connection_output_front(&connection)
	testing.expect(t, live && repeated.token == view.token)
	result = connection_feed(&connection, []u8{0}, MAX_LOCAL_ITEMS + 1)
	testing.expect(t, result.error == .Invalid_Input && result.consumed == 0 && result.work_used == 0)
	assert(connection_output_advance(&connection, view.token, 0) == nil)
	assert(connection_destroy(&connection) == nil)
}

@(test)
h2_receive_parity_before_metadata :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	config.initial_stream_capacity = 0
	connection: Connection
	assert(
		connection_init(&connection, config, {max_stream_capacity = 2, header_sections = 1}, rt.heap_allocator()) ==
		nil,
	)
	recorder: Event_Recorder
	recorder_attach(&connection, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 4, 2, block[:n])
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n], 1, true)
	testing.expect(t, result.scope == .Connection && result.error == Error_Code.Protocol_Error)
	testing.expect_value(t, capture.headers, 0)
	assert(connection_destroy(&connection) == nil)
}

@(test)
h2_receive_semantic_hpack_sync :: proc(t: ^testing.T) {
	root, re := budget.create_root({bytes = 4_000_000, streams = 1})
	assert(re == .None)
	config := test_receive_config(.Server)
	config.scope = root
	limits, _ := config.limits.?
	limits.header_fields = 12
	limits.header_list_bytes = 1024
	config.limits = limits
	connection: Connection
	assert(connection_init(&connection, config, {header_sections = 1}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&connection, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	insert := []u8{0x40, 6, 'x', '-', 's', 'y', 'n', 'c', 1, 'v', 0, 5, 'X', '-', 'B', 'a', 'd', 1, '1'}
	bad_n := n + copy(block[n:], insert)
	test_receive_frame(&wire, 1, 4, 1, block[:bad_n])
	n = test_receive_request(block[:], '0')
	block[n] = 0xbe
	n += 1
	test_receive_frame(&wire, 1, 4, 3, block[:n])
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error, nil)
	testing.expect(t, capture.resets == 1 && capture.last_reset == .Protocol_Error)
	testing.expect(t, capture.headers == 1 && capture.field_count == 8)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	assert(connection_destroy(&connection) == nil)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
}

@(test)
h2_receive_budget_retry_and_close :: proc(t: ^testing.T) {
	for close_scope in ([2]bool{false, true}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		allocator := mem.tracking_allocator(&track)
		root, re := budget.create_root({bytes = 4_000_000, streams = 1}, allocator)
		assert(re == .None)
		config := test_receive_config(.Server)
		config.scope = root
		connection: Connection
		assert(connection_init(&connection, config, {header_sections = 1}, allocator) == nil)
		recorder: Event_Recorder
		recorder_attach(&connection, &recorder)
		defer recorder_destroy(&recorder)
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		test_receive_preface(&wire, .Server)
		block: [128]u8
		n := test_receive_request(block[:])
		test_receive_frame(&wire, 1, 4, 1, block[:n])
		result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
		assert(result.error == nil && capture.headers == 1)
		binding := connection._state._resources._binding
		filler: []u8

		if close_scope {
			assert(budget.close(root) == .None)
		} else {
			view, _ := budget.snapshot(root)
			available := view.limits.bytes - view.used.bytes + budget.stats(binding).spare_bytes
			one, _ := budget.allocation_cost(1, mem.DEFAULT_ALIGNMENT)
			overhead := one - 1
			assert(available > overhead + 16)
			allocation: budget.Error
			filler, allocation = budget.allocate(binding, int(available - overhead - 16))
			assert(allocation == nil)
		}

		body: Test_Receive_Wire
		test_receive_frame(&body, 0, 0, 1, []u8{'a', 'b', 'c'})
		result = test_receive_drive(t, &connection, &capture, body.bytes[:body.n])
		testing.expect_value(t, result.error, budget.Scope_Error.Closed if close_scope else .Limit_Exceeded)
		testing.expect_value(t, capture.data, 0)

		if close_scope {
			testing.expect(t, result.scope == .Connection && capture.terminal_code == .No_Error)
		} else {
			testing.expect_value(t, result.scope, .Local)
			assert(budget.deallocate(binding, raw_data(filler)) == nil)
			result = test_receive_drive(t, &connection, &capture, body.bytes[result.consumed:body.n])
			testing.expect_value(t, result.error, nil)
			testing.expect(t, capture.data == 1 && capture.body_n == 3 && capture.resets == 0)
		}

		assert(connection_destroy(&connection) == nil)
		view, _ := budget.snapshot(root)
		testing.expect_value(t, view.used, budget.Usage{})
		budget.release_scope(&root)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
h2_receive_refused_stream_hpack_sync :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	config.initial_stream_capacity = 0
	limits, _ := config.limits.?
	limits.streams, limits.reserved_streams = 0, 0
	config.limits = limits
	connection: Connection
	assert(
		connection_init(&connection, config, {max_stream_capacity = 0, header_sections = 1}, rt.heap_allocator()) ==
		nil,
	)
	recorder: Event_Recorder
	recorder_attach(&connection, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	first := []u8{0x40, 5, 'x', '-', 'o', 'n', 'e', 1, 'a'}
	n += copy(block[n:], first)
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	n = test_receive_request(block[:], '0')
	late := []u8{0x40, 5, 'x', '-', 't', 'w', 'o', 1, 'b'}
	n += copy(block[n:], late)
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	n = test_receive_request(block[:], '0')
	block[n] = 0xbf
	n += 1
	test_receive_frame(&wire, 1, 4, 3, block[:n])
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.terminals, 0)
	testing.expect_value(t, capture.headers, 0)
	assert(connection_destroy(&connection) == nil)
}

@(test)
h2_receive_refused_stream_data :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	config.initial_stream_capacity = 0
	limits, _ := config.limits.?
	limits.streams, limits.reserved_streams = 0, 0
	limits.body_chunks, limits.retained_body_bytes = 0, 0
	limits.receive_window_bytes = 65535
	config.limits = limits
	connection: Connection
	assert(
		connection_init(&connection, config, {max_stream_capacity = 0, header_sections = 1}, rt.heap_allocator()) ==
		nil,
	)
	recorder: Event_Recorder
	recorder_attach(&connection, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	test_receive_frame(&wire, 0, 0, 1, []u8{'a', 'b', 'c'})
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error, nil)
	testing.expect(t, capture.terminals == 0 && capture.headers == 0 && capture.data == 0)
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 0), u64(3))
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 1), u64(0))
	assert(connection_destroy(&connection) == nil)
}

@(test)
h2_receive_impossible_body_admission :: proc(t: ^testing.T) {
	for cap in ([3][2]int{{0, 128}, {1, 2}, {1, 0}}) {
		config := test_receive_config(.Server)
		limits, _ := config.limits.?
		limits.body_chunks, limits.retained_body_bytes = cap[0], cap[1]
		limits.receive_window_bytes = 65535
		config.limits = limits
		connection: Connection
		assert(connection_init(&connection, config, {header_sections = 1}, rt.heap_allocator()) == nil)
		recorder: Event_Recorder
		recorder_attach(&connection, &recorder)
		defer recorder_destroy(&recorder)
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		test_receive_preface(&wire, .Server)
		block: [128]u8
		n := test_receive_request(block[:])
		test_receive_frame(&wire, 1, 4, 1, block[:n])
		test_receive_frame(&wire, 0, 0, 1, []u8{'a', 'b', 'c'})
		n = test_receive_request(block[:], '0')
		test_receive_frame(&wire, 1, 5, 3, block[:n])
		result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n], 1, true)
		testing.expect_value(t, result.error, nil)
		testing.expect(t, result.status != .Backpressure && result.consumed == wire.n)
		testing.expect_value(t, capture.resets, 0)
		testing.expect(t, capture.headers == 2 && capture.data == 1 && capture.terminals == 0)
		testing.expect_value(t, string(capture.body[:capture.body_n]), "abc")
		testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 0), u64(3))
		testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 1), u64(3))
		assert(connection_destroy(&connection) == nil)
	}
}

test_receive_initial_window_setting :: proc(capture: ^Test_Receive_Capture) -> i64 {
	at := 0

	for at < capture.output_n {
		assert(capture.output_n - at >= 9)
		p := capture.output[at:capture.output_n]
		length := int(p[0]) << 16 | int(p[1]) << 8 | int(p[2])
		assert(len(p) >= 9 + length)

		if p[3] == 4 && p[4] & 1 == 0 {
			for entry := 9; entry + 6 <= 9 + length; entry += 6 {
				if u16(p[entry]) << 8 | u16(p[entry + 1]) == 0x4 {
					return i64(u32(p[entry + 2]) << 24 | u32(p[entry + 3]) << 16 | u32(p[entry + 4]) << 8 | u32(p[entry + 5]))
				}
			}
		}

		at += 9 + length
	}

	return -1
}

@(test)
h2_receive_default_window_is_advertised :: proc(t: ^testing.T) {
	connection: Connection
	assert(connection_init(&connection, {role = .Server, limits = DEFAULT_LIMITS}, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&connection, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, test_receive_initial_window_setting(&capture), i64(65536))
	testing.expect_value(t, test_receive_window_total(&capture, .Server, 0), u64(983041))
	testing.expect_value(t, connection._state._inbound._receive_window, i64(1048576))
	testing.expect_value(t, connection._state._inbound._discard_credit, u64(0))
	assert(connection_destroy(&connection) == nil)
}

Test_Send_Reentry :: struct {
	c:              ^Connection,
	allocator:      mem.Allocator,
	scope:          budget.Scope,
	calls:          int,
	inside_streams: u64,
	inside_bytes:   int,
}

test_send_release_connection :: proc(storage: []u8, user_data: rawptr) {
	probe := cast(^Test_Send_Reentry)user_data
	probe.calls += 1
	view, _ := budget.snapshot(probe.scope)
	probe.inside_streams = view.used.streams
	send, _ := connection_send_stats(probe.c)
	probe.inside_bytes = send.retained_bytes
	assert(connection_destroy(probe.c) == nil)
	free(probe.c, probe.allocator)
	probe.c = nil
	delete(storage, probe.allocator)
}

test_ping_ack :: proc(t: ^testing.T, c: ^Connection, payload: [8]u8) -> int {
	copy_payload := payload
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 6, 1, 0, copy_payload[:])
	capture: Test_Receive_Capture
	result := test_receive_drive(t, c, &capture, wire.bytes[:wire.n])
	assert(result.error == nil)

	return capture.ping_acks
}

@(test)
h2_local_ping :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_control_start(t, &c, &recorder, .Client, test_receive_config(.Client))
	first, error := connection_submit_ping(&c)
	assert(error == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	at := 0
	frame, ok := test_send_frame(&tape, &at)
	assert(ok)
	testing.expect(t, frame.kind == 6 && frame.flags == 0 && len(frame.payload) == 8)

	for b, i in frame.payload {
		testing.expect_value(t, b, first.opaque[i])
	}

	observed, check := connection_barrier_observed(&c, first.barrier)
	testing.expect(t, check == nil && !observed)
	_, full := connection_submit_ping(&c)
	testing.expect(t, full != nil)
	testing.expect_value(t, test_ping_ack(t, &c, [8]u8{255, 255, 255, 255, 255, 255, 255, 255}), 0)
	status, pending := connection_ping_status(&c, first)
	testing.expect(t, pending == nil && status == .Pending)
	testing.expect_value(t, test_ping_ack(t, &c, first.opaque), 1)
	status, pending = connection_ping_status(&c, first)
	testing.expect(t, pending == nil && status == .Acknowledged)
	observed, check = connection_barrier_observed(&c, first.barrier)
	testing.expect(t, check == nil && observed)
	second, error2 := connection_submit_ping(&c)
	assert(error2 == nil && second.opaque != first.opaque)
	test_send_output(t, &c, &tape)
	_, stale := connection_ping_status(&c, first)
	testing.expect(t, stale != nil)
	testing.expect_value(t, test_ping_ack(t, &c, first.opaque), 0)
	status, pending = connection_ping_status(&c, second)
	testing.expect(t, pending == nil && status == .Pending)
	observed, check = connection_barrier_observed(&c, second.barrier)
	testing.expect(t, check == nil && !observed)
	other_owner := second
	other_owner.barrier.owner_id += 1
	_, invalid := connection_ping_status(&c, other_owner)
	testing.expect(t, invalid != nil)
	test_ping_ack(t, &c, second.opaque)
	stats, _ := connection_control_stats(&c)
	testing.expect_value(t, stats.pings_pending, 0)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_local_ping_out_of_order :: proc(t: ^testing.T) {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.pending_pings = 2
	config.limits = limits
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_control_start(t, &c, &recorder, .Client, config)
	first, error := connection_submit_ping(&c)
	assert(error == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	second, error2 := connection_submit_ping(&c)
	assert(error2 == nil)
	test_send_output(t, &c, &tape)
	test_ping_ack(t, &c, second.opaque)
	status, queried := connection_ping_status(&c, first)
	testing.expect(t, queried == nil && status == .Pending)
	observed, valid := connection_barrier_observed(&c, first.barrier)
	testing.expect(t, valid == nil && observed)
	checkpoint, seen := connection_peer_checkpoint(&c)
	assert(seen)
	test_ping_ack(t, &c, first.opaque)
	later, seen2 := connection_peer_checkpoint(&c)
	testing.expect(t, seen2 && later == checkpoint)
	stats, _ := connection_control_stats(&c)
	testing.expect_value(t, stats.pings_pending, 0)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_local_ping_disabled :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.pending_pings = 0
	config.limits = limits
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_control_start(t, &c, &recorder, .Server, config)
	before, _ := connection_control_stats(&c)
	_, denied := connection_submit_ping(&c)
	testing.expect(t, denied != nil)
	after, _ := connection_control_stats(&c)
	testing.expect(t, after.last_issued == before.last_issued && after.pings_capacity == 0)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 6, 0, 0, []u8{0, 1, 2, 3, 4, 5, 6, 7})
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error == nil)
	tape: Test_Send_Tape
	tape.n = copy(tape.bytes[:], capture.output[:capture.output_n])
	at := 0
	reply, ok := test_send_frame(&tape, &at)
	testing.expect(t, ok && reply.kind == 6 && reply.flags == 1 && len(reply.payload) == 8 && reply.payload[7] == 7)
	assert(connection_destroy(&c) == nil)
}

test_goaway_code :: proc(capture: ^Test_Receive_Capture) -> (code: int, last_stream: u32) {
	code = -1
	at := 0

	for at + 9 <= capture.output_n {
		wire := capture.output[at:]
		n := int(wire[0]) << 16 | int(wire[1]) << 8 | int(wire[2])

		if wire[3] == 7 {
			assert(n == 8)
			last_stream = u32(wire[9]) << 24 | u32(wire[10]) << 16 | u32(wire[11]) << 8 | u32(wire[12])
			code = int(wire[13]) << 24 | int(wire[14]) << 16 | int(wire[15]) << 8 | int(wire[16])
		}

		at += 9 + n
	}

	return
}

test_rst_code :: proc(capture: ^Test_Receive_Capture, id: u32) -> (code: int) {
	code = -1
	at := 0

	for at + 9 <= capture.output_n {
		wire := capture.output[at:]
		n := int(wire[0]) << 16 | int(wire[1]) << 8 | int(wire[2])
		stream := (u32(wire[5]) & 0x7f) << 24 | u32(wire[6]) << 16 | u32(wire[7]) << 8 | u32(wire[8])

		if wire[3] == 3 && stream == id {
			assert(n == 4)
			code = int(wire[9]) << 24 | int(wire[10]) << 16 | int(wire[11]) << 8 | int(wire[12])
		}

		at += 9 + n
	}

	return
}

test_unproductive_server :: proc(
	t: ^testing.T,
	c: ^Connection,
	recorder: ^Event_Recorder,
	capture: ^Test_Receive_Capture,
	budget: int,
) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.unproductive_frames = budget
	config.limits = limits
	assert(connection_init(c, config, {}, rt.heap_allocator()) == nil)
	recorder_attach(c, recorder)
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	assert(test_receive_drive(t, c, capture, wire.bytes[:wire.n]).error == nil)
}

@(test)
h2_unproductive_frames_spend_a_refillable_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 3)
	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 3)

	free: Test_Receive_Wire
	test_receive_frame(&free, 4, FLAG_ACK, 0, nil)
	test_receive_frame(&free, 8, 0, 0, []u8{0, 0, 0, 1})
	test_receive_frame(&free, 8, 0, 0, []u8{0, 0, 0, 1})
	assert(test_receive_drive(t, &c, &capture, free.bytes[:free.n]).error == nil)
	stats, _ = connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 3)

	spend: Test_Receive_Wire
	test_receive_frame(&spend, 2, 0, 1, []u8{0, 0, 0, 0, 0})
	test_receive_frame(&spend, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, 8})
	test_receive_frame(&spend, 0xfa, 0, 0, []u8{1})
	assert(test_receive_drive(t, &c, &capture, spend.bytes[:spend.n]).error == nil)
	stats, _ = connection_stats(&c)
	testing.expect(t, stats.unproductive_left == 0 && capture.terminals == 0)

	testing.expect_value(t, connection_unproductive_refill(&c, -1), HTTP2_Error.Invalid_Input)
	assert(connection_unproductive_refill(&c, 1) == nil)
	one: Test_Receive_Wire
	test_receive_frame(&one, 4, 0, 0, nil)
	assert(test_receive_drive(t, &c, &capture, one.bytes[:one.n]).error == nil)
	assert(connection_unproductive_refill(&c, 1000) == nil)
	stats, _ = connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 3)
	assert(connection_unproductive_refill(&c, 0) == nil)

	flood: Test_Receive_Wire

	for _ in 0 ..< 4 {
		test_receive_frame(&flood, 2, 0, 1, []u8{0, 0, 0, 0, 0})
	}

	result := test_receive_drive(t, &c, &capture, flood.bytes[:flood.n])
	testing.expect(
		t,
		result.scope == .Connection && result.error == Error_Code.Enhance_Your_Calm && capture.terminals == 1,
	)
	code, _ := test_goaway_code(&capture)
	testing.expect_value(t, code, int(Error_Code.Enhance_Your_Calm))
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_provoked_stream_errors_and_resets_spend_the_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 2)
	block: [64]u8
	n := test_receive_request(block[:])

	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 8, 0, 1, []u8{0, 0, 0, 0})
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 3, block[:n])
	test_receive_frame(&wire, 3, 0, 3, []u8{0, 0, 0, 8})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(t, result.error == nil && capture.terminals == 0 && capture.headers == 2)
	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 0)

	again: Test_Receive_Wire
	test_receive_frame(&again, 3, 0, 3, []u8{0, 0, 0, 8})
	result = test_receive_drive(t, &c, &capture, again.bytes[:again.n])
	testing.expect(t, result.error == Error_Code.Enhance_Your_Calm && capture.terminals == 1)
	code, last := test_goaway_code(&capture)
	testing.expect(t, code == int(Error_Code.Enhance_Your_Calm) && last == 3)
	assert(connection_destroy(&c) == nil)

	off: Connection
	quiet: Test_Receive_Capture
	recorder_2: Event_Recorder
	defer recorder_destroy(&recorder_2)
	test_unproductive_server(t, &off, &recorder_2, &quiet, 0)
	many: Test_Receive_Wire

	for _ in 0 ..< 64 {
		test_receive_frame(&many, 2, 0, 1, []u8{0, 0, 0, 0, 0})
	}

	testing.expect(t, test_receive_drive(t, &off, &quiet, many.bytes[:many.n]).error == nil)
	testing.expect_value(t, quiet.terminals, 0)
	assert(connection_destroy(&off) == nil)
}

@(test)
h2_window_update_flood_without_data_spends_the_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 3)
	block: [64]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	for id in ([7]u32{0, 1, 0, 1, 0, 1, 0}) {
		test_receive_frame(&wire, 8, 0, id, []u8{0, 0, 0, 1})
	}
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	stats, _ := connection_stats(&c)
	testing.expect(t, result.error == nil && capture.terminals == 0 && capture.headers == 1)
	testing.expect_value(t, stats.unproductive_left, 3)

	flood: Test_Receive_Wire
	for id in ([4]u32{1, 0, 1, 0}) {
		test_receive_frame(&flood, 8, 0, id, []u8{0, 0, 0, 1})
	}
	result = test_receive_drive(t, &c, &capture, flood.bytes[:flood.n])
	testing.expect(
		t,
		result.scope == .Connection && result.error == Error_Code.Enhance_Your_Calm && capture.terminals == 1,
	)
	code, _ := test_goaway_code(&capture)
	testing.expect_value(t, code, int(Error_Code.Enhance_Your_Calm))
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_window_updates_that_return_sent_data_are_free :: proc(t: ^testing.T) {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.unproductive_frames = 1
	limits.retained_body_bytes = 1 << 20
	config.limits = limits
	c: Connection
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	defer assert(connection_destroy(&c) == nil)
	test_send_start(t, &c, .Client)
	fields := test_send_fields("CUSTOM", "327680")
	stream, error := connection_open(&c, fields[:], false)
	assert(error == nil)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	sent := 0
	for round in 0 ..< 20 {
		source, allocation := owned_send_fixture(16384)
		assert(allocation)
		assert(connection_send_data(&c, stream, &source, round == 19) == nil)
		tape.n = 0
		test_send_drain(t, &c, tape, 1 << 20)
		sent += test_send_data_bytes(tape, stream.stream_id)
		wire: Test_Receive_Wire
		for _ in 0 ..< 4 {
			test_receive_frame(&wire, 8, 0, stream.stream_id, []u8{0, 0, 0x10, 0})
			test_receive_frame(&wire, 8, 0, 0, []u8{0, 0, 0x10, 0})
		}
		capture: Test_Receive_Capture
		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		testing.expect(t, result.error == nil && capture.terminals == 0)
	}
	testing.expect_value(t, sent, 327680)
	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 1)
}

@(test)
h2_pushes_do_not_take_the_advertised_request_slots :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	assert(limits.streams == 2)
	config.initial_stream_capacity = 4
	c: Connection
	assert(connection_init(&c, config, {header_sections = 2}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	defer _ = connection_destroy(&c)
	test_send_start(t, &c, .Server)
	test_local_ack(t, &c)
	request := []u8{0x82, 0x87, 0x84, 0x41, 12, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't'}
	incoming: Test_Receive_Wire
	test_receive_frame(&incoming, 1, 5, 1, request)
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, incoming.bytes[:incoming.n])
	assert(received.error == nil && capture.headers == 1)
	parent, present := stream_map_find(&c._state._streams, 1)
	assert(present)
	fields := test_send_fields("GET", "0")
	child, promised := connection_promise(&c, parent, fields[:], {true, true, true}, {use_huffman = false, indexing = .Without})
	assert(promised == nil && child.stream_id == 2)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	response := [2]hpack.Field{{":status", "200", false}, {"content-length", "1", false}}
	activated := connection_send_headers(&c, child, response[:], false)
	testing.expectf(t, activated == nil, "the push's head: %v", activated)
	tape.n = 0
	test_send_output(t, &c, &tape)
	directional, _ := stream_map_directional_stats(&c._state._streams)
	assert(directional.local_active == 1 && directional.remote_active == 1)

	second: Test_Receive_Wire
	test_receive_frame(&second, 1, 5, 3, request)
	received = test_receive_drive(t, &c, &capture, second.bytes[:second.n])
	testing.expect(t, received.error == nil && capture.terminals == 0)
	testing.expect_value(t, capture.headers, 2)
	testing.expect_value(t, test_rst_code(&capture, 3), -1)

	third: Test_Receive_Wire
	test_receive_frame(&third, 1, 5, 5, request)
	received = test_receive_drive(t, &c, &capture, third.bytes[:third.n])
	testing.expect(t, received.error == nil && capture.terminals == 0)
	testing.expect_value(t, capture.headers, 2)
	testing.expect_value(t, test_rst_code(&capture, 5), int(Error_Code.Refused_Stream))
}

@(test)
h2_refused_streams_spend_the_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 3)
	block: [64]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 3, block[:n])

	for id in ([]u32{5, 7, 9}) {
		test_receive_frame(&wire, 1, FLAG_END_HEADERS, id, block[:n])
	}

	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	stats, _ := connection_stats(&c)
	testing.expect(t, result.error == nil && capture.terminals == 0 && capture.headers == 2)
	testing.expect_value(t, stats.unproductive_left, 0)
	testing.expect_value(t, capture.resets, 0)
	for id in ([]u32{5, 7, 9}) {
		testing.expect_value(t, test_rst_code(&capture, id), int(Error_Code.Refused_Stream))
	}

	more: Test_Receive_Wire
	test_receive_frame(&more, 1, FLAG_END_HEADERS, 11, block[:n])
	result = test_receive_drive(t, &c, &capture, more.bytes[:more.n])
	testing.expect(t, result.error == Error_Code.Enhance_Your_Calm && capture.terminals == 1 && capture.headers == 2)
	code, _ := test_goaway_code(&capture)
	testing.expect_value(t, code, int(Error_Code.Enhance_Your_Calm))
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_frames_on_a_closed_stream_spend_the_budget :: proc(t: ^testing.T) {
	for kind in ([]u8{0, 1}) {
		c: Connection
		capture: Test_Receive_Capture
		recorder: Event_Recorder
		defer recorder_destroy(&recorder)
		test_unproductive_server(t, &c, &recorder, &capture, 3)
		block: [64]u8
		n := test_receive_request(block[:])
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
		assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
		handle, found := stream_map_find(&c._state._streams, 1)
		assert(found && connection_reset(&c, handle, .Cancel) == nil)
		payload := []u8{'x', 'y'} if kind == 0 else block[:n]
		flags := u8(0) if kind == 0 else FLAG_END_HEADERS
		late: Test_Receive_Wire

		for _ in 0 ..< 3 {
			test_receive_frame(&late, kind, flags, 1, payload)
		}

		result := test_receive_drive(t, &c, &capture, late.bytes[:late.n])
		stats, _ := connection_stats(&c)
		testing.expectf(t, result.error == nil && capture.terminals == 0, "kind %d ended early: %v", kind, result.error)
		testing.expectf(t, stats.unproductive_left == 0, "kind %d left %d", kind, stats.unproductive_left)

		more: Test_Receive_Wire
		test_receive_frame(&more, kind, flags, 1, payload)
		result = test_receive_drive(t, &c, &capture, more.bytes[:more.n])
		testing.expectf(t, result.error == Error_Code.Enhance_Your_Calm && capture.terminals == 1, "kind %d tolerated", kind)
		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_unsolicited_acks_and_closed_stream_credit_spend_the_budget :: proc(t: ^testing.T) {
	for kind in 0 ..< 3 {
		c: Connection
		capture: Test_Receive_Capture
		recorder: Event_Recorder
		defer recorder_destroy(&recorder)
		test_unproductive_server(t, &c, &recorder, &capture, 3)
		block: [64]u8
		n := test_receive_request(block[:])
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
		test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
		assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
		handle, found := stream_map_find(&c._state._streams, 1)
		assert(found && connection_reset(&c, handle, .Cancel) == nil)
		pumped: Test_Receive_Capture
		test_lifecycle_pump(t, &c, &pumped, acknowledge = kind != 1)
		late: Test_Receive_Wire
		for _ in 0 ..< 3 {
			switch kind {
			case 0:
				test_receive_frame(&late, 6, FLAG_ACK, 0, []u8{9, 9, 9, 9, 9, 9, 9, 9})
			case 1:
				test_receive_frame(&late, 8, 0, 1, []u8{0, 0, 0, 1})
			case 2:
				test_receive_frame(&late, 8, 0, 1, []u8{0, 0, 0, 1})
			}
		}
		if kind == 2 {
			assert(connection_reap(&c, handle) == nil)
			_, still := stream_map_find(&c._state._streams, 1)
			assert(!still)
		}
		result := test_receive_drive(t, &c, &capture, late.bytes[:late.n])
		stats, _ := connection_stats(&c)
		testing.expectf(t, result.error == nil && capture.terminals == 0, "kind %d ended early: %v", kind, result.error)
		testing.expectf(t, stats.unproductive_left == 0, "kind %d left %d", kind, stats.unproductive_left)
		testing.expect_value(t, capture.ping_acks, 0)

		more: Test_Receive_Wire
		if kind == 0 {
			test_receive_frame(&more, 6, FLAG_ACK, 0, []u8{9, 9, 9, 9, 9, 9, 9, 9})
		} else {
			test_receive_frame(&more, 8, 0, 1, []u8{0, 0, 0, 1})
		}
		result = test_receive_drive(t, &c, &capture, more.bytes[:more.n])
		testing.expectf(t, result.error == Error_Code.Enhance_Your_Calm && capture.terminals == 1, "kind %d tolerated", kind)
		assert(connection_destroy(&c) == nil)
	}
}

PRIORITY_UPDATE_PAYLOAD :: []u8{0, 0, 0, 1, 'u', '=', '1'}

test_priority_session :: proc(t: ^testing.T, c: ^Connection, requests: int, signals_per_request: int) -> (ended: bool) {
	block: [64]u8
	n := test_receive_request(block[:], '0')
	response := [1]hpack.Field{{":status", "204", false}}

	for index in 0 ..< requests {
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		id := u32(1 + 2 * index)

		for _ in 0 ..< signals_per_request {
			test_receive_frame(&wire, FRAME_PRIORITY_UPDATE, 0, 0, PRIORITY_UPDATE_PAYLOAD)
		}

		test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, id, block[:n])

		if test_receive_drive(t, c, &capture, wire.bytes[:wire.n]).error != nil || capture.terminals > 0 {
			return true
		}

		handle, found := stream_map_find(&c._state._streams, id)

		if !testing.expectf(t, found && capture.headers == 1, "request %d was not opened", index) {
			return true
		}

		assert(connection_send_headers(c, handle, response[:], true) == nil)
		test_lifecycle_pump(t, c, &capture)

		if !testing.expectf(t, connection_reap(c, handle) == nil, "request %d was not reaped", index) {
			return true
		}
	}

	return false
}

@(test)
h2_priority_signals_with_requests_are_not_charged :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 1)
	ack: Test_Receive_Wire
	test_receive_frame(&ack, 4, FLAG_ACK, 0, nil)
	assert(test_receive_drive(t, &c, &capture, ack.bytes[:ack.n]).error == nil)
	testing.expect(t, !test_priority_session(t, &c, 1000, 1), "a priority signal per request ended the session")
	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 1)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_priority_signals_alone_exhaust_their_allowance :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 2)

	for sent in 0 ..< PRIORITY_UPDATE_INITIAL + 2 {
		wire: Test_Receive_Wire
		test_receive_frame(&wire, FRAME_PRIORITY_UPDATE, 0, 0, PRIORITY_UPDATE_PAYLOAD)
		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		testing.expectf(t, result.error == nil && capture.terminals == 0, "ended after %d", sent)
	}

	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 0)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, FRAME_PRIORITY_UPDATE, 0, 0, PRIORITY_UPDATE_PAYLOAD)
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(t, result.error == Error_Code.Enhance_Your_Calm && capture.terminals == 1)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_malformed_priority_spends_one_token :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 3)
	block: [64]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 2, 0, 1, []u8{0, 0, 0, 0})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	stats, _ := connection_stats(&c)
	testing.expect(t, result.error == nil && capture.terminals == 0)
	testing.expect_value(t, stats.unproductive_left, 2)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_stream_error_on_a_finished_stream_keeps_the_connection :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 8)
	block: [64]u8
	n := test_receive_request(block[:], '0')
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:n])
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
	handle, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	response := [1]hpack.Field{{":status", "204", false}}
	assert(connection_send_headers(&c, handle, response[:], true) == nil)
	capture = {}
	test_lifecycle_pump(t, &c, &capture)
	late: Test_Receive_Wire
	test_receive_frame(&late, 8, 0, 1, []u8{0, 0, 0, 0})
	test_receive_frame(&late, 3, 0, 1, []u8{0, 0, 0, 8})
	result := test_receive_drive(t, &c, &capture, late.bytes[:late.n])
	code, _ := test_goaway_code(&capture)
	testing.expectf(t, result.error == nil && capture.terminals == 0, "connection ended: %v", result.error)
	testing.expect_value(t, code, -1)
	testing.expect_value(t, capture.resets, 0)
	testing.expect(t, connection_reap(&c, handle) == nil)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_malformed_priority_on_a_finished_stream_ends_the_connection :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 8)
	block: [64]u8
	n := test_receive_request(block[:], '0')
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:n])
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
	handle, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	response := [1]hpack.Field{{":status", "204", false}}
	assert(connection_send_headers(&c, handle, response[:], true) == nil)
	capture = {}
	test_lifecycle_pump(t, &c, &capture)
	late: Test_Receive_Wire
	test_receive_frame(&late, 2, 0, 1, []u8{0, 0, 0, 0})
	result := test_receive_drive(t, &c, &capture, late.bytes[:late.n])
	code, _ := test_goaway_code(&capture)
	testing.expect_value(t, result.error, Error_Code.Frame_Size_Error)
	testing.expect_value(t, code, int(Error_Code.Frame_Size_Error))
	testing.expect_value(t, capture.resets, 0)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_malformed_priority_split_across_the_stream_close_ends_the_connection :: proc(t: ^testing.T) {
	for split in 0 ..< 13 {
		c: Connection
		capture: Test_Receive_Capture
		recorder: Event_Recorder
		defer recorder_destroy(&recorder)
		test_unproductive_server(t, &c, &recorder, &capture, 8)
		block: [64]u8
		n := test_receive_request(block[:], '0')
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
		test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:n])
		late: Test_Receive_Wire
		test_receive_frame(&late, 2, 0, 1, []u8{0x80, 0, 0, 1})
		assert(late.n == 13)
		assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
		assert(test_receive_drive(t, &c, &capture, late.bytes[:split]).error == nil)
		handle, found := stream_map_find(&c._state._streams, 1)
		assert(found)
		response := [1]hpack.Field{{":status", "204", false}}
		assert(connection_send_headers(&c, handle, response[:], true) == nil)
		capture = {}
		test_lifecycle_pump(t, &c, &capture)
		result := test_receive_drive(t, &c, &capture, late.bytes[split:late.n])
		code, _ := test_goaway_code(&capture)
		testing.expectf(t, result.error == Error_Code.Frame_Size_Error, "split %d: %v", split, result.error)
		testing.expectf(t, code == int(Error_Code.Frame_Size_Error), "split %d: GOAWAY %d", split, code)
		testing.expect_value(t, capture.resets, 0)
		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_stream_error_on_an_idle_stream_ends_the_connection :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 8)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 8, 0, 7, []u8{0, 0, 0, 0})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(t, result.scope == .Connection && result.error == Error_Code.Protocol_Error && capture.terminals == 1)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_frames_after_the_peers_reset_are_stream_closed :: proc(t: ^testing.T) {
	block: [64]u8
	n := test_receive_request(block[:])
	Late :: enum {
		Data,
		Headers,
		Window_Update,
		Reset,
		Priority,
	}
	for late in Late {
		c: Connection
		capture: Test_Receive_Capture
		recorder: Event_Recorder
		defer recorder_destroy(&recorder)
		test_unproductive_server(t, &c, &recorder, &capture, 8)
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
		test_receive_frame(&wire, 3, 0, 1, []u8{0, 0, 0, 8})
		switch late {
		case .Data:
			test_receive_frame(&wire, 0, 0, 1, []u8{'x'})
		case .Headers:
			test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
		case .Window_Update:
			test_receive_frame(&wire, 8, 0, 1, []u8{0, 0, 0, 1})
		case .Reset:
			test_receive_frame(&wire, 3, 0, 1, []u8{0, 0, 0, 8})
		case .Priority:
			test_receive_frame(&wire, 2, 0, 1, []u8{0, 0, 0, 0, 15})
		}
		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		code, _ := test_goaway_code(&capture)
		testing.expect_value(t, capture.headers, 1)
		testing.expect_value(t, capture.data, 0)
		testing.expectf(t, test_rst_code(&capture, 1) == -1, "%v: stream 1 reset after the peer's reset", late)
		if late == .Reset || late == .Priority {
			testing.expectf(t, result.error == nil && capture.terminals == 0, "%v: connection ended: %v", late, result.error)
			testing.expectf(t, code == -1, "%v: GOAWAY %d", late, code)
		} else {
			testing.expectf(
				t,
				result.scope == .Connection && result.error == Error_Code.Stream_Closed && capture.terminals == 1,
				"%v: %v %v",
				late,
				result.error,
				result.scope,
			)
			testing.expectf(t, code == int(Error_Code.Stream_Closed), "%v: GOAWAY %d", late, code)
		}
		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_a_skipped_lower_stream_is_a_protocol_error :: proc(t: ^testing.T) {
	block: [64]u8
	n := test_receive_request(block[:], '0')
	for data in ([2]bool{false, true}) {
		c: Connection
		capture: Test_Receive_Capture
		recorder: Event_Recorder
		defer recorder_destroy(&recorder)
		test_unproductive_server(t, &c, &recorder, &capture, 8)
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
		test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 5, block[:n])
		if data {
			test_receive_frame(&wire, 0, 0, 3, []u8{'x'})
		} else {
			test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 3, block[:n])
		}
		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		code, _ := test_goaway_code(&capture)
		testing.expectf(
			t,
			result.scope == .Connection && result.error == Error_Code.Protocol_Error,
			"DATA %v: %v %v",
			data,
			result.error,
			result.scope,
		)
		testing.expectf(t, code == int(Error_Code.Protocol_Error), "DATA %v: GOAWAY %d", data, code)
		testing.expect_value(t, capture.headers, 1)
		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_frames_on_a_reaped_stream_are_stream_closed :: proc(t: ^testing.T) {
	block: [64]u8
	n := test_receive_request(block[:], '0')
	for data in ([2]bool{false, true}) {
		c: Connection
		capture: Test_Receive_Capture
		recorder: Event_Recorder
		defer recorder_destroy(&recorder)
		test_unproductive_server(t, &c, &recorder, &capture, 8)
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
		test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:n])
		assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
		handle, found := stream_map_find(&c._state._streams, 1)
		assert(found)
		response := [1]hpack.Field{{":status", "204", false}}
		assert(connection_send_headers(&c, handle, response[:], true) == nil)
		capture = {}
		test_lifecycle_pump(t, &c, &capture)
		assert(connection_reap(&c, handle) == nil)
		capture = {}
		late: Test_Receive_Wire
		if data {
			test_receive_frame(&late, 0, 0, 1, []u8{'x'})
		} else {
			test_receive_frame(&late, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:n])
		}
		result := test_receive_drive(t, &c, &capture, late.bytes[:late.n])
		code, _ := test_goaway_code(&capture)
		testing.expectf(
			t,
			result.scope == .Connection && result.error == Error_Code.Stream_Closed,
			"DATA %v: %v %v",
			data,
			result.error,
			result.scope,
		)
		testing.expectf(t, code == int(Error_Code.Stream_Closed), "DATA %v: GOAWAY %d", data, code)
		testing.expect_value(t, capture.headers, 0)
		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_padding_only_data_spends_the_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 2)
	block: [64]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 0, 0x8, 1, []u8{0})
	test_receive_frame(&wire, 0, 0x8, 1, []u8{0})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	stats, _ := connection_stats(&c)
	testing.expect(t, result.error == nil && capture.terminals == 0)
	testing.expect_value(t, stats.unproductive_left, 0)
	more: Test_Receive_Wire
	test_receive_frame(&more, 0, 0x8, 1, []u8{0})
	result = test_receive_drive(t, &c, &capture, more.bytes[:more.n])
	testing.expect(t, result.error == Error_Code.Enhance_Your_Calm && capture.terminals == 1)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_default_limits_stop_a_reset_flood :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	config := Config {
		role                    = .Server,
		limits                  = DEFAULT_LIMITS,
		initial_stream_capacity = 128,
	}
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
	block: [64]u8
	n := test_receive_request(block[:], '0')
	id: u32 = 1
	code := -1

	for _ in 0 ..< 10 {
		batch: Test_Receive_Wire

		for _ in 0 ..< 40 {
			test_receive_frame(&batch, 1, FLAG_END_HEADERS | FLAG_END_STREAM, id, block[:n])
			test_receive_frame(&batch, 3, 0, id, []u8{0, 0, 0, 8})
			id += 2
		}

		result := test_receive_drive(t, &c, &capture, batch.bytes[:batch.n])

		if result.error != nil {
			testing.expectf(
				t,
				result.scope == .Connection && result.error == Error_Code.Enhance_Your_Calm,
				"flood ended with %v",
				result.error,
			)
		}

		code, _ = test_goaway_code(&capture)

		if code == int(Error_Code.Enhance_Your_Calm) {
			break
		}

		for reset := id - 80; reset < id; reset += 2 {
			handle, found := stream_map_find(&c._state._streams, reset)
			testing.expectf(t, found && connection_reap(&c, handle) == nil, "stream %d was not reaped", reset)
		}
	}

	testing.expect_value(t, code, int(Error_Code.Enhance_Your_Calm))
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_completed_streams_refund_the_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 4)
	c._state._config.limits.unproductive_refund = 2
	c._state._inbound._unproductive_left = 0
	c._state._streams._completed += 3
	testing.expect(t, !receive_unproductive_spend(c._state))
	testing.expect_value(t, c._state._inbound._unproductive_left, 3)
	assert(connection_destroy(&c) == nil)
}

untracked_count :: proc(capture: ^Test_Receive_Capture, kind: u8) -> (count: int, code: u32) {
	at := 0
	for at + 9 <= capture.output_n {
		n := int(capture.output[at]) << 16 | int(capture.output[at + 1]) << 8 | int(capture.output[at + 2])
		if capture.output[at + 3] == kind {
			count += 1
			if kind == 3 {
				code = frame_u32(capture.output[:], at + 9)
			} else if kind == 7 {
				code = frame_u32(capture.output[:], at + 13)
			}
		}
		at += 9 + n
	}
	return
}

untracked_server :: proc(
	t: ^testing.T,
	c: ^Connection,
	recorder: ^Event_Recorder,
	capture: ^Test_Receive_Capture,
) {
	limits := DEFAULT_LIMITS
	limits.streams = 1
	assert(connection_init(c, {role = .Server, limits = limits}, {}, rt.heap_allocator()) == nil)
	recorder_attach(c, recorder)
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	assert(test_receive_drive(t, c, capture, wire.bytes[:wire.n], 64).error == nil)
}

@(test)
h2_malformed_priority_on_an_idle_stream_is_a_connection_error :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	untracked_server(t, &c, &recorder, &capture)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 2, 0, 5, []u8{0, 0, 0, 0})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64)
	testing.expect_value(t, result.error, Error_Code.Frame_Size_Error)
	resets, _ := untracked_count(&capture, 3)
	goaways, code := untracked_count(&capture, 7)
	testing.expect_value(t, resets, 0)
	testing.expect_value(t, goaways, 1)
	testing.expect_value(t, Error_Code(code), Error_Code.Frame_Size_Error)
	_ = connection_destroy(&c)
}

@(test)
h2_malformed_priority_on_an_untracked_stream_ends_the_connection :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	untracked_server(t, &c, &recorder, &capture)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 3, []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64)
	testing.expect_value(t, result.error, nil)
	_, found := stream_map_find(&c._state._streams, 3)
	testing.expect(t, !found)

	wire = {}
	test_receive_frame(&wire, 2, 0, 3, []u8{0, 0, 0, 0})
	result = test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64)
	testing.expect_value(t, result.error, Error_Code.Frame_Size_Error)
	resets, _ := untracked_count(&capture, 3)
	goaways, code := untracked_count(&capture, 7)
	testing.expect_value(t, resets, 1)
	testing.expect_value(t, goaways, 1)
	testing.expect_value(t, Error_Code(code), Error_Code.Frame_Size_Error)
	_ = connection_destroy(&c)
}

@(test)
h2_malformed_priority_on_an_open_stream_resets_it :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	untracked_server(t, &c, &recorder, &capture)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
	test_receive_frame(&wire, 2, 0, 1, []u8{0, 0, 0, 0})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64)
	testing.expect_value(t, result.error, nil)
	resets, code := untracked_count(&capture, 3)
	goaways, _ := untracked_count(&capture, 7)
	testing.expect_value(t, resets, 1)
	testing.expect_value(t, Error_Code(code), Error_Code.Frame_Size_Error)
	testing.expect_value(t, goaways, 0)
	_ = connection_destroy(&c)
}

@(test)
h2_faulty_frames_on_a_refused_stream_are_not_reset_again :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	untracked_server(t, &c, &recorder, &capture)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 3, []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64)
	testing.expect_value(t, result.error, nil)
	resets, code := untracked_count(&capture, 3)
	testing.expect_value(t, resets, 1)
	testing.expect_value(t, Error_Code(code), Error_Code.Refused_Stream)
	_, found := stream_map_find(&c._state._streams, 3)
	testing.expect(t, !found)

	wire = {}
	test_receive_frame(&wire, 8, 0, 3, []u8{0, 0, 0, 0})
	test_receive_frame(&wire, 0, 0, 3, []u8{'x'})
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 3, []u8{0x40, 1, 'a', 1, 'b'})
	test_receive_frame(&wire, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, 8})
	result = test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64)
	testing.expect_value(t, result.error, nil)
	resets, _ = untracked_count(&capture, 3)
	goaways, _ := untracked_count(&capture, 7)
	testing.expect_value(t, resets, 1)
	testing.expect_value(t, goaways, 0)
	testing.expect_value(t, capture.terminals, 0)
	_ = connection_destroy(&c)
}

@(test)
h2_continuation_flood_past_the_limit_ends_the_connection :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	testing.expect_value(t, limits.continuation_frames, 32)
	block: [64]u8
	n := test_receive_request(block[:], '0')

	for flood in ([2]bool{false, true}) {
		c: Connection
		assert(connection_init(&c, config, {header_sections = 1}, rt.heap_allocator()) == nil)
		recorder: Event_Recorder
		recorder_attach(&c, &recorder)
		defer recorder_destroy(&recorder)
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		test_receive_preface(&wire, .Server)
		test_receive_frame(&wire, 1, FLAG_END_STREAM, 1, block[:2])

		if flood {
			for _ in 0 ..< limits.continuation_frames + 1 {
				test_receive_frame(&wire, 9, 0, 1, nil)
			}
		} else {
			for _ in 0 ..< limits.continuation_frames - 1 {
				test_receive_frame(&wire, 9, 0, 1, nil)
			}

			test_receive_frame(&wire, 9, FLAG_END_HEADERS, 1, block[2:n])
		}

		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		code, _ := test_goaway_code(&capture)

		if flood {
			testing.expect(t, result.scope == .Connection && result.error == Error_Code.Enhance_Your_Calm)
			testing.expect(t, capture.terminals == 1 && capture.headers == 0)
			testing.expect_value(t, code, int(Error_Code.Enhance_Your_Calm))
		} else {
			testing.expect_value(t, result.error, nil)
			testing.expect(t, capture.terminals == 0 && capture.headers == 1)
			testing.expect_value(t, code, -1)
		}

		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_self_dependent_priority_is_not_a_fault :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Server), {header_sections = 1}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	block: [64]u8
	n := test_receive_request(block[:], '0')
	payload: [96]u8
	copy(payload[:], []u8{0x80, 0, 0, 1, 15})
	copy(payload[5:], block[:n])
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM | FLAG_PRIORITY, 1, payload[:5 + n])
	test_receive_frame(&wire, 2, 0, 3, []u8{0, 0, 0, 3, 15})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error, nil)
	testing.expect(t, capture.terminals == 0 && capture.headers == 1)
	testing.expect_value(t, test_rst_code(&capture, 1), -1)
	testing.expect_value(t, test_rst_code(&capture, 3), -1)
	code, _ := test_goaway_code(&capture)
	testing.expect_value(t, code, -1)

	handle, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	response := [1]hpack.Field{{":status", "204", false}}
	testing.expect_value(t, connection_send_headers(&c, handle, response[:], true), nil)
	served: Test_Receive_Capture
	test_lifecycle_pump(t, &c, &served)
	testing.expect_value(t, connection_reap(&c, handle), nil)
	testing.expect_value(t, test_rst_code(&served, 1), -1)
	code, _ = test_goaway_code(&served)
	testing.expect_value(t, code, -1)
	assert(connection_destroy(&c) == nil)
}

@(test)
h2_unsolicited_settings_ack_is_a_connection_error :: proc(t: ^testing.T) {
	for role in Role {
		c: Connection
		assert(connection_init(&c, test_receive_config(role), {header_sections = 1}, rt.heap_allocator()) == nil)
		recorder: Event_Recorder
		recorder_attach(&c, &recorder)
		defer recorder_destroy(&recorder)
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		test_receive_preface(&wire, role)
		test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		testing.expect_value(t, result.error, nil)
		stats, _ := connection_stats(&c)
		testing.expect_value(t, stats.local_settings_pending, 0)

		capture = {}
		unsolicited: Test_Receive_Wire
		test_receive_frame(&unsolicited, 4, FLAG_ACK, 0, nil)
		result = test_receive_drive(t, &c, &capture, unsolicited.bytes[:unsolicited.n])
		testing.expectf(
			t,
			result.scope == .Connection && result.error == Error_Code.Protocol_Error,
			"%v: %v %v",
			role,
			result.error,
			result.scope,
		)
		testing.expect_value(t, capture.terminals, 1)
		code, _ := test_goaway_code(&capture)
		testing.expectf(t, code == int(Error_Code.Protocol_Error), "%v: GOAWAY code %d", role, code)
		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_empty_headers_flood_spends_the_unproductive_budget :: proc(t: ^testing.T) {
	for split in ([2]bool{false, true}) {
		c: Connection
		capture: Test_Receive_Capture
		recorder: Event_Recorder
		defer recorder_destroy(&recorder)
		test_unproductive_server(t, &c, &recorder, &capture, 3)
		ack: Test_Receive_Wire
		test_receive_frame(&ack, 4, FLAG_ACK, 0, nil)
		assert(test_receive_drive(t, &c, &capture, ack.bytes[:ack.n]).error == nil)
		ended := false

		for index in 0 ..< 8 {
			id := u32(1 + 2 * index)
			wire: Test_Receive_Wire

			if split {
				test_receive_frame(&wire, 1, FLAG_END_STREAM, id, nil)
				test_receive_frame(&wire, 9, FLAG_END_HEADERS, id, nil)
			} else {
				test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, id, nil)
			}

			round: Test_Receive_Capture
			result := test_receive_drive(t, &c, &round, wire.bytes[:wire.n])

			if result.error != nil {
				testing.expectf(t, index == 3, "split %v ended after %d streams", split, index)
				testing.expect(t, result.scope == .Connection && result.error == Error_Code.Enhance_Your_Calm)
				code, _ := test_goaway_code(&round)
				testing.expect_value(t, code, int(Error_Code.Enhance_Your_Calm))
				ended = true
				break
			}

			testing.expectf(t, test_rst_code(&round, id) == int(Error_Code.Protocol_Error), "stream %d not reset", id)
			testing.expect_value(t, round.headers, 0)
			test_lifecycle_pump(t, &c, &round)
			handle, found := stream_map_find(&c._state._streams, id)
			testing.expectf(t, found && connection_reap(&c, handle) == nil, "stream %d was not reaped", id)
		}

		testing.expectf(t, ended, "split %v: a flood of empty field blocks was never charged", split)
		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_empty_data_spends_the_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 2)
	defer assert(connection_destroy(&c) == nil)
	block: [64]u8
	n := test_receive_request(block[:], '0')
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 0, 0, 1, nil)
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	stats, _ := connection_stats(&c)
	testing.expect(t, result.error == nil && capture.terminals == 0)
	testing.expect_value(t, stats.unproductive_left, 1)

	ending: Test_Receive_Wire
	test_receive_frame(&ending, 0, FLAG_END_STREAM, 1, nil)
	result = test_receive_drive(t, &c, &capture, ending.bytes[:ending.n])
	stats, _ = connection_stats(&c)
	testing.expect(t, result.error == nil && capture.terminals == 0)
	testing.expect_value(t, stats.unproductive_left, 1)

	flood: Test_Receive_Wire
	test_receive_frame(&flood, 1, FLAG_END_HEADERS, 3, block[:n])
	test_receive_frame(&flood, 0, 0, 3, nil)
	test_receive_frame(&flood, 0, 0, 3, nil)
	result = test_receive_drive(t, &c, &capture, flood.bytes[:flood.n])
	testing.expect(t, result.scope == .Connection && result.error == Error_Code.Enhance_Your_Calm)
	testing.expect_value(t, capture.terminals, 1)
	code, _ := test_goaway_code(&capture)
	testing.expect_value(t, code, int(Error_Code.Enhance_Your_Calm))
}

test_unproductive_client :: proc(
	t: ^testing.T,
	c: ^Connection,
	recorder: ^Event_Recorder,
	budget: int,
	end_request: bool = true,
	head: bool = true,
) -> Stream_Handle {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.unproductive_frames = budget
	config.limits = limits
	assert(connection_init(c, config, {header_sections = 2}, rt.heap_allocator()) == nil)
	recorder_attach(c, recorder)
	test_send_start(t, c, .Client)
	test_local_ack(t, c)
	fields := test_send_fields("GET", "0" if end_request else "5")
	stream, error := connection_open(c, fields[:], end_request)
	assert(error == nil && stream.stream_id == 1)
	if head {
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, []u8{0x88})
		capture: Test_Receive_Capture
		assert(test_receive_drive(t, c, &capture, wire.bytes[:wire.n]).error == nil && capture.headers == 1)
	}
	return stream
}

@(test)
h2_client_flood_budgets :: proc(t: ^testing.T) {
	BUDGET :: 3
	Flood :: enum {
		Ping,
		Settings,
		Priority,
		Unknown,
		Empty_Data,
	}
	for kind in Flood {
		for frames in ([2]int{BUDGET, BUDGET + 1}) {
			c: Connection
			recorder: Event_Recorder
			defer recorder_destroy(&recorder)
			test_unproductive_client(t, &c, &recorder, BUDGET)
			wire: Test_Receive_Wire
			for i in 0 ..< frames {
				switch kind {
				case .Ping:
					test_receive_frame(&wire, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, u8(i)})
				case .Settings:
					test_receive_frame(&wire, 4, 0, 0, nil)
				case .Priority:
					test_receive_frame(&wire, 2, 0, 1, []u8{0, 0, 0, 0, 15})
				case .Unknown:
					test_receive_frame(&wire, 0xfa, 0, 0, []u8{1})
				case .Empty_Data:
					test_receive_frame(&wire, 0, 0, 1, nil)
				}
			}
			capture: Test_Receive_Capture
			result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
			code, _ := test_goaway_code(&capture)
			if frames == BUDGET {
				testing.expectf(t, result.error == nil && capture.terminals == 0, "%v x%d: %v", kind, frames, result.error)
				testing.expectf(t, code == -1, "%v x%d: GOAWAY %d", kind, frames, code)
			} else {
				testing.expectf(
					t,
					result.scope == .Connection && result.error == Error_Code.Enhance_Your_Calm,
					"%v x%d: %v %v",
					kind,
					frames,
					result.error,
					result.scope,
				)
				testing.expectf(t, code == int(Error_Code.Enhance_Your_Calm), "%v x%d: GOAWAY %d", kind, frames, code)
			}
			assert(connection_destroy(&c) == nil)
		}
	}
}

@(test)
h2_client_continuation_flood_past_the_limit_ends_the_connection :: proc(t: ^testing.T) {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	for flood in ([2]bool{false, true}) {
		c: Connection
		recorder: Event_Recorder
		defer recorder_destroy(&recorder)
		test_unproductive_client(t, &c, &recorder, 0, head = false)
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 1, FLAG_END_STREAM, 1, nil)
		if flood {
			for _ in 0 ..< limits.continuation_frames + 1 {
				test_receive_frame(&wire, 9, 0, 1, nil)
			}
		} else {
			for _ in 0 ..< limits.continuation_frames - 1 {
				test_receive_frame(&wire, 9, 0, 1, nil)
			}
			test_receive_frame(&wire, 9, FLAG_END_HEADERS, 1, []u8{0x88})
		}
		capture: Test_Receive_Capture
		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		code, _ := test_goaway_code(&capture)
		if flood {
			testing.expect(t, result.scope == .Connection && result.error == Error_Code.Enhance_Your_Calm)
			testing.expect(t, capture.terminals == 1 && capture.headers == 0)
			testing.expect_value(t, code, int(Error_Code.Enhance_Your_Calm))
		} else {
			testing.expect_value(t, result.error, nil)
			testing.expect(t, capture.terminals == 0 && capture.headers == 1)
			testing.expect_value(t, code, -1)
		}
		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_client_frames_after_the_response_ended_are_stream_closed :: proc(t: ^testing.T) {
	Extra :: enum {
		Data,
		Headers,
	}
	for extra in Extra {
		c: Connection
		recorder: Event_Recorder
		defer recorder_destroy(&recorder)
		stream := test_unproductive_client(t, &c, &recorder, 0, end_request = false, head = false)
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, []u8{0x88, 0x0f, 0x0d, 1, '0'})
		capture: Test_Receive_Capture
		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		testing.expect(t, result.error == nil && capture.headers == 1)

		late: Test_Receive_Wire
		switch extra {
		case .Data:
			test_receive_frame(&late, 0, 0, 1, []u8{'x'})
		case .Headers:
			test_receive_frame(&late, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, []u8{0x88})
		}
		after: Test_Receive_Capture
		result = test_receive_drive(t, &c, &after, late.bytes[:late.n])
		testing.expectf(t, after.terminals == 0, "%v: the connection ended: %v", extra, after.terminal)
		testing.expectf(t, after.headers == 0 && after.data == 0, "%v: the extra frame became an event", extra)
		rst := test_rst_code(&after, 1)
		testing.expectf(t, rst == int(Error_Code.Stream_Closed), "%v: RST_STREAM %d", extra, rst)
		code, _ := test_goaway_code(&after)
		testing.expectf(t, code == -1, "%v: GOAWAY %d", extra, code)
		_ = stream
		assert(connection_destroy(&c) == nil)
	}
}

@(test)
h2_first_frame_must_be_settings :: proc(t: ^testing.T) {
	for role in Role {
		for first in 0 ..< 4 {
			c: Connection
			assert(connection_init(&c, test_receive_config(role), {header_sections = 1}, rt.heap_allocator()) == nil)
			recorder: Event_Recorder
			recorder_attach(&c, &recorder)
			defer recorder_destroy(&recorder)
			wire: Test_Receive_Wire
			if role == .Server {
				magic := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
				wire.n += copy(wire.bytes[wire.n:], transmute([]u8)magic)
			}
			switch first {
			case 0:
				test_receive_frame(&wire, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, 8})
			case 1:
				test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
			case 2:
				test_receive_frame(&wire, 8, 0, 0, []u8{0, 0, 0, 1})
			case 3:
				wire.n += copy(wire.bytes[wire.n:], transmute([]u8)string("HTTP/1.1 400 Bad Request\r\n\r\n"))
			}
			capture: Test_Receive_Capture
			result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
			testing.expectf(
				t,
				result.scope == .Connection && result.error == Error_Code.Protocol_Error,
				"%v, first %d: %v %v",
				role,
				first,
				result.error,
				result.scope,
			)
			testing.expectf(t, capture.ready == 0, "%v, first %d: ready", role, first)
			assert(connection_destroy(&c) == nil)
		}
	}
}

@(test)
h2_continuation_reserved_flags_do_not_end_the_stream :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Server), {header_sections = 2}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	defer assert(connection_destroy(&c) == nil)
	test_send_start(t, &c, .Server)
	test_local_ack(t, &c)
	block: [64]u8
	n := test_receive_request(block[:], '0')
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 0, 1, block[:4])
	test_receive_frame(&wire, 9, FLAG_END_HEADERS | 0x1, 1, block[4:n])
	capture: Test_Receive_Capture
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.header_ends, 0)
	testing.expect_value(t, capture.ends, 0)

	trailers: Test_Receive_Wire
	test_receive_frame(&trailers, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, []u8{0x00, 1, 'x', 1, 'y'})
	result = test_receive_drive(t, &c, &capture, trailers.bytes[:trailers.n])
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, capture.headers, 2)
	testing.expect_value(t, capture.header_ends, 1)
	testing.expect_value(t, capture.terminals, 0)
}

@(test)
h2_small_window_updates_for_large_frames_are_free :: proc(t: ^testing.T) {
	FRAME :: 1 << 20
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.unproductive_frames = 1
	limits.retained_body_bytes = FRAME
	limits.frame_payload_bytes = FRAME
	config.limits = limits
	c: Connection
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	defer assert(connection_destroy(&c) == nil)
	test_send_start(t, &c, .Client, []u8{0, 5, 0, 0x10, 0, 0, 0, 4, 0x7f, 0xff, 0xff, 0xff})
	window: Test_Receive_Wire
	test_receive_frame(&window, 8, 0, 0, []u8{0, 0x0f, 0xff, 0xff})
	capture: Test_Receive_Capture
	assert(test_receive_drive(t, &c, &capture, window.bytes[:window.n]).error == nil)
	ROUNDS :: 4
	length: [16]u8
	fields := test_send_fields("CUSTOM", fmt.bprint(length[:], ROUNDS * FRAME))
	stream, error := connection_open(&c, fields[:], false)
	assert(error == nil)
	sent, frames := 0, 0
	pending: [dynamic]u8
	defer delete(pending)
	for round in 0 ..< ROUNDS {
		source, allocation := owned_send_fixture(FRAME)
		assert(allocation)
		assert(connection_send_data(&c, stream, &source, round == ROUNDS - 1) == nil)
		for _ in 0 ..< 10000 {
			result := connection_flush(&c, 1 << 20)
			assert(result.error == nil)
			moved := false
			for {
				view, ok := connection_output_front(&c)
				if !ok {
					break
				}
				append(&pending, ..view.bytes)
				assert(connection_output_advance(&c, view.token, len(view.bytes)) == nil)
				moved = true
			}
			if !moved {
				break
			}
		}
		at := 0
		for len(pending) - at >= 9 {
			n := int(pending[at]) << 16 | int(pending[at + 1]) << 8 | int(pending[at + 2])
			if len(pending) - at < 9 + n {
				break
			}
			if pending[at + 3] == 0 {
				sent += n
				frames += 1
			}
			at += 9 + n
		}
		remove_range(&pending, 0, at)
		wire: Test_Receive_Wire
		for _ in 0 ..< 64 {
			test_receive_frame(&wire, 8, 0, stream.stream_id, []u8{0, 0, 0x40, 0})
			test_receive_frame(&wire, 8, 0, 0, []u8{0, 0, 0x40, 0})
			if wire.n > len(wire.bytes) - 32 {
				result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
				testing.expect(t, result.error == nil && capture.terminals == 0)
				wire.n = 0
			}
		}
		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		testing.expect(t, result.error == nil && capture.terminals == 0)
	}
	testing.expect_value(t, sent, ROUNDS * FRAME)
	testing.expectf(t, frames <= ROUNDS + 1, "%d DATA frames for %d MiB", frames, ROUNDS)
	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 1)
}

@(test)
h2_long_method_round_trips_within_raised_limits :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	raise :: proc(role: Role) -> Config {
		config := oversized_config(role)
		limits, _ := config.limits.?
		limits.header_block_bytes, limits.header_list_bytes = 1 << 18, 1 << 18
		config.limits = limits
		return config
	}
	client: Connection
	assert(connection_init(&client, raise(.Client), {}, heap) == nil)
	recorder: Event_Recorder
	recorder_attach(&client, &recorder)
	defer recorder_destroy(&recorder)
	defer assert(connection_destroy(&client) == nil)
	test_send_start(t, &client, .Client)
	method := make([]u8, 65536, heap)
	defer delete(method, heap)
	for &b in method {
		b = 'M'
	}
	fields := test_send_fields(string(method), "0")
	_, opened := connection_open(&client, fields[:4], true, {use_huffman = false, indexing = .Without})
	testing.expect_value(t, opened, nil)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	append(&wire, CLIENT_PREFACE)
	oversized_frame(&wire, 4, 0, 0, nil)
	for _ in 0 ..< 1 << 16 {
		flushed := connection_flush(&client, 1 << 20)
		assert(flushed.error == nil)
		moved := false
		for {
			view, ok := connection_output_front(&client)
			if !ok {
				break
			}
			append(&wire, ..view.bytes)
			assert(connection_output_advance(&client, view.token, len(view.bytes)) == nil)
			moved = true
		}
		if !moved {
			break
		}
	}

	server: Connection
	assert(connection_init(&server, raise(.Server), {}, heap) == nil)
	recorder_2: Event_Recorder
	recorder_attach(&server, &recorder_2)
	defer recorder_destroy(&recorder_2)
	defer assert(connection_destroy(&server) == nil)
	capture: Test_Receive_Capture
	result := test_receive_drive(t, &server, &capture, wire[:], 1 << 16)
	testing.expectf(t, result.error == nil, "%v %v", result.error, result.scope)
	testing.expect_value(t, capture.headers, 1)
	if capture.headers == 1 {
		owned := capture.header_fields
		testing.expect(t, len(owned) == 4, "the request's fields")
		if len(owned) == 4 {
			testing.expect_value(t, owned[0].name, ":method")
			testing.expect_value(t, len(owned[0].value), 65536)
		}
	}
}

@(test)
h2_output_status_counts_control_frames :: proc(t: ^testing.T) {
	for role in Role {
		connection: Connection
		assert(connection_init(&connection, connection_fixture_config(role), {}, rt.heap_allocator()) == nil)
		status, ok := connection_output_status(&connection)
		testing.expect(t, ok && status.count > 0)
		testing.expectf(t, status.control == status.count, "%v: %d control of %d", role, status.control, status.count)
		for {
			view, pending := connection_output_front(&connection)
			if !pending {
				break
			}
			assert(connection_output_advance(&connection, view.token, len(view.bytes)) == nil)
		}
		status, ok = connection_output_status(&connection)
		testing.expect(t, ok)
		testing.expect_value(t, status.count, 0)
		testing.expect_value(t, status.control, 0)
		assert(connection_destroy(&connection) == nil)
	}
}

Test_Buffer_Source :: struct {
	buffer:              [16384]u8,
	out:                 bool,
	refuse:              bool,
	taken, given, peak:  int,
	written:             int,
}

test_buffer_take :: proc(user: rawptr) -> []u8 {
	source := cast(^Test_Buffer_Source)user
	if source.refuse do return nil
	assert(!source.out)
	source.out = true
	source.taken += 1
	return source.buffer[:]
}

test_buffer_give :: proc(user: rawptr, buffer: []u8, written: int) {
	source := cast(^Test_Buffer_Source)user
	assert(source.out && raw_data(buffer) == raw_data(source.buffer[:]))
	source.out = false
	source.given += 1
	source.written = max(source.written, written)
}

@(test)
h2_frame_scratch_and_header_sections_are_borrowed_and_given_back :: proc(t: ^testing.T) {
	scratch, sections := new(Test_Buffer_Source), new(Test_Buffer_Source)
	defer free(scratch)
	defer free(sections)
	options := Engine_Options {
		scratch  = { take = test_buffer_take, give = test_buffer_give, user = scratch },
		sections = { take = test_buffer_take, give = test_buffer_give, user = sections },
	}
	c: Connection
	assert(connection_init(&c, test_receive_config(.Server), options, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	preface: Test_Receive_Wire
	test_receive_preface(&preface, .Server)
	testing.expect_value(t, test_receive_drive(t, &c, &capture, preface.bytes[:preface.n]).error, nil)
	testing.expect_value(t, scratch.taken, 0)
	testing.expect(t, c._state._inbound._scratch == nil, "an idle connection holds no scratch")

	block: [256]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	half := 9 + n / 2
	testing.expect_value(t, test_receive_drive(t, &c, &capture, wire.bytes[:half]).error, nil)
	testing.expect(t, scratch.out, "a frame read in part holds its scratch")
	testing.expect_value(t, sections.taken, 0)
	testing.expect_value(t, test_receive_drive(t, &c, &capture, wire.bytes[half:wire.n]).error, nil)
	testing.expect_value(t, capture.headers, 1)
	testing.expect(t, !scratch.out, "the scratch went back with its frame")
	testing.expect_value(t, scratch.written, n)
	testing.expect_value(t, sections.taken, 1)
	testing.expect_value(t, sections.given, 1)
	testing.expect_value(t, sections.written, 0)
	decoded := int(c._state._config.limits.header_list_bytes)
	testing.expect(t, mem.check_zero(sections.buffer[:decoded]), "the decoded octets are wiped before they go back")
	testing.expect_value(t, connection_destroy(&c), nil)
	testing.expect_value(t, scratch.taken, scratch.given)
}

@(test)
h2_an_unavailable_buffer_stops_the_input_without_allocating :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	scratch, sections := new(Test_Buffer_Source), new(Test_Buffer_Source)
	defer free(scratch)
	defer free(sections)
	region, carved := mem.alloc_bytes(8 * LIFETIME_PAIR_BYTES, budget.BLOCK_ALIGNMENT, rt.heap_allocator())
	assert(carved == nil)
	defer mem.free_bytes(region, rt.heap_allocator())
	pairs: budget.Block_Pool
	assert(budget.block_pool_init_fixed(&pairs, region, LIFETIME_PAIR_BYTES, 8, nil) == .None)
	defer budget.block_pool_destroy(&pairs)
	options := Engine_Options {
		scratch        = { take = test_buffer_take, give = test_buffer_give, user = scratch },
		sections       = { take = test_buffer_take, give = test_buffer_give, user = sections },
		lifetime_pairs = &pairs,
	}
	c: Connection
	assert(connection_init(&c, test_receive_config(.Server), options, mem.tracking_allocator(&track)) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	preface: Test_Receive_Wire
	test_receive_preface(&preface, .Server)
	testing.expect_value(t, test_receive_drive(t, &c, &capture, preface.bytes[:preface.n]).error, nil)

	block: [256]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	scratch.refuse = true
	allocations := track.total_allocation_count
	held := track.current_memory_allocated
	taken := 0
	for _ in 0 ..< 3 {
		result := test_buffer_feed(&c, wire.bytes[taken:wire.n])
		testing.expect_value(t, result.status, Status.Backpressure)
		testing.expect_value(t, result.reason, Backpressure_Reason.Buffer)
		testing.expect_value(t, result.error, nil)
		taken += result.consumed
	}
	testing.expect_value(t, taken, 9)
	copy(wire.bytes[:], wire.bytes[taken:wire.n])
	wire.n -= taken
	testing.expect_value(t, track.total_allocation_count, allocations)
	testing.expect_value(t, track.current_memory_allocated, held)
	testing.expect_value(t, capture.headers, 0)

	scratch.refuse = false
	testing.expect_value(t, test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error, nil)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, scratch.taken, scratch.given)
	testing.expect_value(t, sections.taken, sections.given)

	sections.refuse = true
	next: Test_Receive_Wire
	test_receive_frame(&next, 1, 4, 3, block[:n])
	allocations = track.total_allocation_count
	result := test_buffer_feed(&c, next.bytes[:next.n])
	testing.expect_value(t, result.status, Status.Backpressure)
	testing.expect_value(t, result.reason, Backpressure_Reason.Buffer)
	testing.expect_value(t, track.total_allocation_count, allocations)
	sections.refuse = false
	rest := next.bytes[result.consumed:next.n]
	testing.expect_value(t, test_receive_drive(t, &c, &capture, rest).error, nil)
	testing.expect_value(t, capture.headers, 2)
	testing.expect_value(t, connection_destroy(&c), nil)
}

test_buffer_feed :: proc(c: ^Connection, src: []u8) -> Feed_Result {
	total: Feed_Result

	for _ in 0 ..< 64 {
		result := connection_feed(c, src[total.consumed:])
		total.consumed += result.consumed
		total.status, total.reason, total.error = result.status, result.reason, result.error

		if result.status != .Yield || total.consumed == len(src) {
			break
		}
	}

	return total
}

Output_Model_Memory :: struct {
	backing: mem.Allocator,
	held:    int,
	refuse:  bool,
}

output_model_allocator :: proc(memory: ^Output_Model_Memory) -> mem.Allocator {
	return {
		procedure = proc(
			data: rawptr,
			mode: mem.Allocator_Mode,
			size, alignment: int,
			old: rawptr,
			old_size: int,
			location := #caller_location,
		) -> (
			[]u8,
			mem.Allocator_Error,
		) {
			memory := cast(^Output_Model_Memory)data

			if mode == .Alloc || mode == .Alloc_Non_Zeroed {
				if memory.refuse {
					return nil, .Out_Of_Memory
				}

				memory.held += 1
			} else if mode == .Free {
				memory.held -= 1
			}

			return memory.backing.procedure(memory.backing.data, mode, size, alignment, old, old_size, location)
		},
		data      = memory,
	}
}

Output_Model_Entry :: struct {
	entry: ^Output_Entry,
	group: u64,
	slot:  []u8,
}

output_model_matches :: proc(t: ^testing.T, output: ^Output_State, queue: []Output_Model_Entry, step: int) {
	testing.expectf(t, output._count == len(queue), "step %d: %d queued, %d expected", step, output._count, len(queue))
	forward, backward := output_walk(output), output_walk_back(output)

	for i in 0 ..< len(queue) {
		entry, more := output_walk_next(&forward)
		testing.expectf(t, more && entry == queue[i].entry, "step %d: entry %d moved", step, i)
		testing.expectf(t, more && entry.group == queue[i].group, "step %d: entry %d changed", step, i)
		testing.expectf(t, queue[i].slot[0] == u8(queue[i].group), "step %d: the octets of entry %d changed", step, i)
		entry, more = output_walk_previous(&backward)
		testing.expectf(t, more && entry == queue[len(queue) - 1 - i].entry, "step %d: entry %d from the back", step, i)
	}

	_, more := output_walk_next(&forward)
	_, before := output_walk_previous(&backward)
	testing.expectf(t, !more && !before, "step %d: the walks end", step)
}

@(test)
h2_output_queue_keeps_its_entries_in_place_and_ends_in_its_own_segment :: proc(t: ^testing.T) {
	LIMIT :: 11
	memory := Output_Model_Memory {
		backing = context.allocator,
	}
	output: Output_State
	testing.expect_value(t, control_init(&output, LIMIT, 256, output_model_allocator(&memory)), Error{})
	queue := make([dynamic]Output_Model_Entry)
	defer delete(queue)
	random := u64(0x9e3779b97f4a7c15)
	full, refused, reserved, set_aside := 0, 0, 0, 0

	for step in 0 ..< 20_000 {
		random ~= random << 13
		random ~= random >> 7
		random ~= random << 17
		choice := random % 100
		filling := (step / 40) % 2 == 0

		if choice < (70 if filling else 35) {
			memory.refuse = random >> 32 % 8 == 0
			placed := output._head + output._count < output._places || output._spare != nil
			room := output_make_room(&output)
			testing.expect_value(t, room, len(queue) < LIMIT && (placed || !memory.refuse))
			refused += int(!room && memory.refuse)
			full += int(!room && len(queue) == LIMIT)
			memory.refuse = false

			if room {
				entry, slot := output_place(&output)
				again, _ := output_place(&output)
				testing.expect(t, entry == again && len(slot) == 256)
				testing.expect(t, entry.group == 0 && len(entry.wire) == 0, "a free place is empty")

				if output._reserved == 0 && choice < 8 {
					output._reserved = 1
					reserved += 1

					for len(queue) > 0 && random >> 40 % 3 != 0 {
						testing.expect_value(t, output_front(&output).group, queue[0].group)
						output_drop(&output)
						ordered_remove(&queue, 0)
						random = random * 6364136223846793005 + 1442695040888963407
					}

					held, _ := output_place(&output)
					testing.expect(t, held == entry, "a reserved place stays")
					output._reserved = 0
				}

				output._group += 1
				entry.group = output._group
				slot[0] = u8(output._group)
				entry.wire = slot[:1]
				output._count += 1
				append(&queue, Output_Model_Entry{entry, output._group, slot})
			}
		} else if len(queue) > 0 {
			testing.expect_value(t, output_front(&output), queue[0].entry)
			testing.expect_value(t, output_front(&output).group, queue[0].group)
			output_drop(&output)
			ordered_remove(&queue, 0)
		}

		output_model_matches(t, &output, queue[:], step)
		segments := max(1, (output._head + len(queue) + OUTPUT_SEGMENT_FRAMES - 1) / OUTPUT_SEGMENT_FRAMES)
		aside := int(output._spare != nil)
		testing.expectf(t, memory.held == segments + aside, "step %d: %d segments for %d entries", step, memory.held, len(queue))
		testing.expectf(t, len(queue) > 0 || output._oldest == output._home, "step %d: an empty queue holds its own", step)
		set_aside += aside

		if testing.failed(t) {
			return
		}
	}

	testing.expect(t, full > 0 && refused > 0 && reserved > 0 && set_aside > 0, "every case came up")
	control_destroy(&output)
	testing.expect_value(t, memory.held, 0)
}

@(test)
h2_output_queue_grows_while_a_part_of_it_is_written :: proc(t: ^testing.T) {
	c: Connection
	config := connection_fixture_config(.Server)
	limits, _ := config.limits.?
	limits.control_frames = 4 * OUTPUT_SEGMENT_FRAMES
	config.limits = limits
	assert(connection_init(&c, config, {}, context.allocator) == nil)
	parts: [OUTPUT_GATHER_PARTS][]u8
	token, count := connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 1)
	output := &c._state._output
	testing.expect(t, output._borrowed)
	settings := string(parts[0])
	queued := 0

	for queued < 3 * OUTPUT_SEGMENT_FRAMES {
		payload := [8]u8{0 = u8(queued)}
		testing.expect_value(t, control_enqueue_state(c._state, {length = 8, kind = .Ping}, payload[:]), Error{})
		queued += 1
	}

	testing.expect(t, output._places >= queued + 1)
	testing.expect(t, raw_data(parts[0]) == raw_data(output_front(output).wire), "what is written did not move")
	again, same := connection_output_gather(&c, parts[:])
	testing.expect(t, again == token && same == 1 && string(parts[0]) == settings, "the same part again")
	testing.expect_value(t, connection_output_advance(&c, token, len(settings)), Error{})
	token, count = connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, queued)

	for part, i in parts[:count] {
		testing.expect_value(t, part[FRAME_HEADER_SIZE], u8(i))
	}

	testing.expect_value(t, connection_output_advance(&c, token, queued * (FRAME_HEADER_SIZE + 8)), Error{})
	testing.expect_value(t, output._places, OUTPUT_SEGMENT_FRAMES)
	testing.expect_value(t, connection_destroy(&c), Error{})
}

@(test)
h2_frame_refused_follows_the_queue_and_the_holds :: proc(t: ^testing.T) {
	c: Connection
	testing.expect(t, !connection_frame_refused(&c), "no connection, no answer")
	config := connection_fixture_config(.Server)
	limits, _ := config.limits.?
	limits.control_frames = 2 * OUTPUT_SEGMENT_FRAMES
	config.limits = limits
	assert(connection_init(&c, config, {}, context.allocator) == nil)
	defer assert(connection_destroy(&c) == nil)
	payload: [8]u8

	for control_enqueue_state(c._state, {length = 8, kind = .Ping}, payload[:]) == nil {
		testing.expect_value(t, connection_frame_refused(&c), c._state._output._count == limits.control_frames)
	}

	testing.expect(t, connection_frame_refused(&c), "a full queue takes no frame")
	view, _ := connection_output_front(&c)
	assert(connection_output_advance(&c, view.token, len(view.bytes)) == nil)
	testing.expect(t, !connection_frame_refused(&c), "a frame left the queue")
	assert(control_mandatory_acquire(c._state) == nil)
	testing.expect(t, connection_frame_refused(&c), "a hold keeps frames back")
	control_mandatory_release(c._state)
	testing.expect(t, !connection_frame_refused(&c))
	assert(control_mandatory_acquire(c._state) == nil)
	assert(connection_abort(&c) == nil)
	testing.expect(t, !connection_frame_refused(&c), "an ended connection refuses for another reason")
	control_mandatory_release(c._state)
}

@(test)
h2_credit_without_room_in_the_queue_is_no_work :: proc(t: ^testing.T) {
	c: Connection
	config := connection_fixture_config(.Server)
	limits, _ := config.limits.?
	limits.control_frames = 2 * OUTPUT_SEGMENT_FRAMES
	config.limits = limits
	assert(connection_init(&c, config, {}, context.allocator) == nil)
	defer assert(connection_destroy(&c) == nil)
	s := c._state
	s._inbound._phase = .Header
	payload: [8]u8
	for control_enqueue_state(s, {length = 8, kind = .Ping}, payload[:]) == nil {}
	s._inbound._window_raise = true
	noted, _ := control_discard_credit(s, 1)
	assert(noted == nil)

	first := control_credit_step(s, 64)
	testing.expect_value(t, first.status, Status.Backpressure)
	testing.expect_value(t, first.reason, Backpressure_Reason.Control)
	testing.expect_value(t, first.work_used, u32(1))

	for _ in 0 ..< 3 {
		again := control_credit_step(s, 64)
		testing.expect_value(t, again.status, Status.Backpressure)
		testing.expect_value(t, again.work_used, u32(0))
	}

	view, _ := connection_output_front(&c)
	assert(connection_output_advance(&c, view.token, len(view.bytes)) == nil)
	testing.expect_value(t, control_credit_step(s, 64).status, Status.Ready)
	testing.expect(t, !control_credit_active(s), "the credit is on its way")
}

@(test)
h2_one_feed_takes_all_its_input :: proc(t: ^testing.T) {
	REQUESTS :: 24
	limits := DEFAULT_LIMITS
	limits.streams = 4
	c: Connection
	assert(connection_init(&c, {role = .Server, limits = limits, initial_stream_capacity = 2 * REQUESTS}, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64).error == nil)
	_ = test_receive_output(&c, &capture)

	wire.n = 0
	for i in 0 ..< REQUESTS {
		test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, u32(2 * i + 1), []u8{0x82, 0x87, 0x84, 0x01, 1, 'h'})
	}
	fed := connection_feed(&c, wire.bytes[:wire.n], 32_768)
	testing.expect_value(t, fed.error, nil)
	testing.expect_value(t, fed.consumed, wire.n)
	_ = test_receive_output(&c, &capture)
	testing.expect_value(t, test_lifecycle_frames(&capture, 3, 0), REQUESTS - limits.streams)

	_ = connection_abort(&c)
	for _ in 0 ..< 64 do _ = connection_lifecycle(&c, 1000)
	assert(connection_destroy(&c) == nil)
}

Test_Gated :: struct {
	c:        Connection,
	recorder: Event_Recorder,
	capture:  Test_Receive_Capture,
	scratch:  Test_Buffer_Source,
	admits:   bool,
	asked:    int,
}

test_gated_admits :: proc(user: rawptr) -> bool {
	g := cast(^Test_Gated)user
	g.asked += 1
	return g.admits
}

test_gated_make :: proc(role: Role) -> ^Test_Gated {
	g := new(Test_Gated, rt.heap_allocator())
	options := Engine_Options {
		scratch     = { take = test_buffer_take, give = test_buffer_give, user = &g.scratch },
		stream_gate = { admits = test_gated_admits, user = g },
	}
	config := Config{ role = role, limits = DEFAULT_LIMITS }
	assert(connection_init(&g.c, config, options, rt.heap_allocator()) == nil)
	recorder_attach(&g.c, &g.recorder)
	wire: Test_Receive_Wire
	test_receive_preface(&wire, role)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	_ = test_receive_output(&g.c, &g.capture)
	fed := connection_feed(&g.c, wire.bytes[:wire.n], 32_768)
	assert(fed.error == nil && fed.consumed == wire.n)
	test_gated_events(g)
	return g
}

test_gated_events :: proc(g: ^Test_Gated) {
	_ = test_receive_output(&g.c, &g.capture)
	_ = test_receive_events(&g.c, &g.capture)
}

test_gated_free :: proc(g: ^Test_Gated) {
	_ = connection_abort(&g.c)
	for _ in 0 ..< 64 do _ = connection_lifecycle(&g.c, 1000)
	assert(connection_destroy(&g.c) == nil)
	recorder_destroy(&g.recorder)
	free(g, rt.heap_allocator())
}

@(test)
h2_a_request_waits_at_the_head_of_its_frame_until_it_is_admitted :: proc(t: ^testing.T) {
	g := test_gated_make(.Server)
	defer test_gated_free(g)
	taken := g.scratch.taken
	block: [256]u8
	n := test_receive_request(block[:], '0')
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:n])
	rest := wire.bytes[FRAME_HEADER_SIZE:wire.n]
	expect_wait :: proc(t: ^testing.T, g: ^Test_Gated, fed: Feed_Result, consumed: int, loc := #caller_location) {
		testing.expect_value(t, fed.error, nil, loc = loc)
		testing.expect_value(t, fed.status, Status.Backpressure, loc = loc)
		testing.expect_value(t, fed.reason, Backpressure_Reason.Streams, loc = loc)
		testing.expect_value(t, fed.consumed, consumed, loc = loc)
		progress, _ := connection_receive_progress(&g.c)
		testing.expect(t, !progress.receiving, "a frame that we hold runs against its client's time", loc = loc)
	}

	expect_wait(t, g, connection_feed(&g.c, wire.bytes[:wire.n], 32_768), FRAME_HEADER_SIZE)
	for _ in 0 ..< 3 do expect_wait(t, g, connection_feed(&g.c, rest, 32_768), 0)
	testing.expect_value(t, g.asked, 4)
	testing.expect_value(t, g.scratch.taken, taken)

	fed := connection_feed(&g.c, nil, 32_768)
	testing.expect_value(t, fed.status, Status.Need_Input)
	testing.expect_value(t, g.asked, 4)
	progress, _ := connection_receive_progress(&g.c)
	testing.expect(t, progress.receiving, "a client that owes the rest of its frame has its time back")

	expect_wait(t, g, connection_feed(&g.c, rest, 32_768), 0)
	g.admits = true
	fed = connection_feed(&g.c, rest, 32_768)
	testing.expect_value(t, fed.error, nil)
	testing.expect_value(t, fed.consumed, len(rest))
	test_gated_events(g)
	testing.expect_value(t, g.capture.headers, 1)
	testing.expect_value(t, g.asked, 6)
}

Test_Gated_Frame :: struct {
	name:        string,
	role:        Role,
	kind, flags: u8,
	id:          u32,
	octets:      int,
	last_goaway: bool,
	asked:       int,
}

@(test)
h2_only_a_request_that_may_be_served_is_asked_about :: proc(t: ^testing.T) {
	HEAD :: FLAG_END_HEADERS | FLAG_END_STREAM
	frames := [?]Test_Gated_Frame {
		{ "a new request", .Server, 1, HEAD, 5, 5, false, 1 },
		{ "trailers", .Server, 1, HEAD, 3, 5, false, 0 },
		{ "a request with an old number", .Server, 1, HEAD, 1, 5, false, 0 },
		{ "a request with a server's number", .Server, 1, HEAD, 6, 5, false, 0 },
		{ "a request without a head", .Server, 1, HEAD, 5, 0, false, 0 },
		{ "a priority for a request to come", .Server, 2, 0, 5, 5, false, 0 },
		{ "a request after the last GOAWAY", .Server, 1, HEAD, 5, 5, true, 0 },
		{ "an answer", .Client, 1, HEAD, 3, 5, false, 0 },
	}
	payload := [5]u8{0x82, 0x87, 0x84, 0x01, 0}

	for frame in frames {
		g := test_gated_make(frame.role)
		defer test_gated_free(g)

		if frame.role == .Server {
			block: [256]u8
			wire: Test_Receive_Wire
			test_receive_frame(&wire, 1, FLAG_END_HEADERS, 3, block[:test_receive_request(block[:])])
			g.admits = true
			fed := connection_feed(&g.c, wire.bytes[:wire.n], 32_768)
			assert(fed.error == nil && fed.consumed == wire.n)
			g.admits, g.asked = false, 0
		}

		if frame.last_goaway {
			assert(connection_shutdown_begin(&g.c, barrier = false) == nil)
			for _ in 0 ..< 8 do _ = connection_lifecycle(&g.c, 1000)
			test_gated_events(g)
			stats, _ := connection_shutdown_status(&g.c)
			assert(stats.phase == .Draining && stats.last_stream_id == 3)
		}

		wire: Test_Receive_Wire
		test_receive_frame(&wire, frame.kind, frame.flags, frame.id, payload[:frame.octets])
		fed := connection_feed(&g.c, wire.bytes[:wire.n], 32_768)
		testing.expectf(t, g.asked == frame.asked, "%s: asked %d times", frame.name, g.asked)
		waits := fed.status == .Backpressure && fed.reason == .Streams
		testing.expectf(t, waits == (frame.asked > 0), "%s: waits is %v", frame.name, waits)
	}
}
