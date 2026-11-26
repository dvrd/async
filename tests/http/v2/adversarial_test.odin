package http2

import rt "base:runtime"
import "core:encoding/json"
import "core:fmt"
import "core:mem"
import "core:testing"
import scopes "shared:async/sync/budget"
import "shared:async/http/hpack"

// These helpers build literal wire and observe public surfaces. No production
// frame/HPACK/state codec is used as the expected-result oracle.
Adversarial_Wire :: struct {
	data: [8192]u8,
	n:    int,
}
Adversarial_Capture :: struct {
	headers, ends, resets, terminals, sync_seen, wire_ends: int,
	last_wire_end:                                          u32,
	last_handle:                                            Stream_Handle,
	last_reset:                                             Error_Code,
	terminal:                                               Error,
	replies:                                                Adversarial_Wire,
	hold_headers:                                           bool,
	held:                                                   Headers_Owner,
}
ADVERSARIAL_SEEDS :: [3]u64{0x91137541c0ffee01, 0x7627000012345678, 0x4f4b414d49393314}
adversarial_random :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17

	return state^
}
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
	for {
		view, present := connection_poll(c)

		if !present {
			return
		}

		taken := false
		#partial switch event in view.payload {
		case Headers_Event:
			capture.headers += 1
			capture.last_handle = event.stream
			for field in event.summary.fields {
				if field.name == "x-sync" && field.value == "kept" {
					capture.sync_seen += 1
				}
			}
			if capture.hold_headers {
				_, occupied := headers_owner_fields(&capture.held)
				assert(!occupied)
				assert(connection_headers_take(c, view.token, &capture.held).kind == .None)
				taken = true
			}
		case Stream_End_Event:
			capture.ends += 1
		case Reset_Event:
			capture.resets += 1; capture.last_reset = event.code
		case Terminal_Event:
			capture.terminals += 1; capture.terminal = event.error
		}

		if !taken {
			assert(connection_event_release(c, view.token).kind == .None)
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
			assert(connection_output_advance(c, view.token, -1).kind == .Invalid_Input)
			assert(connection_output_advance(c, view.token, 0).kind == .None)
			assert(connection_output_advance(c, view.token, 0).kind == .Invalid_State)
			continue
		}

		n := min(len(view.bytes), 1 + int(adversarial_random(seed) % 23))
		assert(tape.n + n <= len(tape.data))
		copy(tape.data[tape.n:], view.bytes[:n])
		tape.n += n
		assert(connection_output_advance(c, view.token, n).kind == .None)
		assert(connection_output_advance(c, view.token, 0).kind == .Invalid_State)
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

		if failure.kind == .None {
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

		if result.error.kind != .None {
			failure = result.error
		}

		if failure.kind != .None && capture.terminals > 0 {
			return failure
		}

		if failure.kind == .None && at == len(wire) && (result.status == .Ready || result.status == .Need_Input) {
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
			assert(adversarial_drive(c, reply.data[:reply.n], seed, capture).kind == .None)
		}

		budget := u32(1 + adversarial_random(seed) % 13)
		result := connection_lifecycle(c, budget)
		assert(result.error.kind == .None && result.work_used <= budget)
		adversarial_events(c, capture)
		adversarial_output(c, seed, capture)

		if result.status == .Ready && capture.replies.n == 0 {
			return
		}
	}

	assert(false, "finite lifecycle schedule stalled")
}
adversarial_config :: proc(role: Role, scope: scopes.Scope, capacity: int) -> Config {
	limits := DEFAULT_LIMITS
	limits.streams = 4
	limits.reserved_streams = 2
	limits.events, limits.control_frames = capacity, capacity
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
	assert(adversarial_drive(c, wire.data[:wire.n], seed, capture).kind == .None)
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
			#load("../../../tests/e2e/http/v2/testdata/malformed.json"),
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
					scope, se := scopes.create_root({bytes = 4_000_000, streams = 8}, a)
					assert(se == .None)
					c: Connection
					assert(
						connection_init(&c, adversarial_config(role, scope, capacity), {header_sections = 2}, a).kind ==
						.None,
					)
					capture: Adversarial_Capture
					adversarial_start(&c, role, &seed, &capture)

					if role == .Client && definition.open_local {
						fields := adversarial_fields()
						h, e := connection_open(&c, fields[:], true)
						assert(e.kind == .None && h.stream_id == 1)
						adversarial_output(&c, &seed, &capture)
					}

					wire: Adversarial_Wire
					wire.n = adversarial_unhex(wire.data[:], definition.wire_hex)
					error := adversarial_drive(&c, wire.data[:wire.n], &seed, &capture)
					valid :=
						error.kind == .None && capture.terminals == 0 if \
							definition.expected_code == 0 else \
							error.scope == .Connection &&
							u32(error.code) == definition.expected_code &&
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
					assert(connection_destroy(&c).kind == .None)
					usage, _ := scopes.snapshot(scope)
					testing.expect_value(t, usage.used, scopes.Usage{})
					scopes.release_scope(&scope)
					testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
					mem.tracking_allocator_destroy(&track)
					cases += 1
				}
			}
		}
	}

	// Semantic failure is stream-scoped, but its dynamic compression effects
	// must survive. Index62 is independently chosen from RFC7541's static61.
	for role in ([2]Role{.Client, .Server}) {
		for initial in ADVERSARIAL_SEEDS {
			seed := initial
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
			a := mem.tracking_allocator(&track)
			scope, se := scopes.create_root({bytes = 4_000_000, streams = 8}, a)
			assert(se == .None)
			c: Connection
			assert(connection_init(&c, adversarial_config(role, scope, 1), {header_sections = 2}, a).kind == .None)
			capture: Adversarial_Capture
			adversarial_start(&c, role, &seed, &capture)

			if role == .Client {
				fields := adversarial_fields()
				_, e := connection_open(&c, fields[:], true)
				assert(e.kind == .None)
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
			assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture).kind == .None)
			adversarial_settle(&c, &seed, &capture)
			testing.expect(
				t,
				capture.resets == 1 &&
				capture.last_reset == .Protocol_Error &&
				capture.headers == 0 &&
				capture.terminals == 0,
			)

			if role == .Client {
				fields := adversarial_fields()
				h, e := connection_open(&c, fields[:], true)
				assert(e.kind == .None && h.stream_id == 3)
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
			assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture).kind == .None)
			testing.expect(t, capture.headers == 1 && capture.sync_seen == 1 && capture.terminals == 0)
			assert(connection_destroy(&c).kind == .None)
			usage, _ := scopes.snapshot(scope)
			testing.expect_value(t, usage.used, scopes.Usage{})
			scopes.release_scope(&scope)
			testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
			mem.tracking_allocator_destroy(&track)
			cases += 1
		}
	}

	// Independent whole-engine resource ceilings. The local request fits each
	// client profile; only the incoming peer block crosses the selected cap.
	resource_caps := 0

	for profile in 0 ..< 3 {
		for role in ([2]Role{.Client, .Server}) {
			for initial in ADVERSARIAL_SEEDS {
				seed := initial
				track: mem.Tracking_Allocator
				mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
				a := mem.tracking_allocator(&track)
				scope, se := scopes.create_root({bytes = 4_000_000, streams = 8}, a)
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
				assert(connection_init(&c, config, {header_sections = 1}, a).kind == .None)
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
					assert(e.kind == .None && h.stream_id == 1)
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
				testing.expect(
					t,
					error.scope == .Connection && error.code == .Enhance_Your_Calm && capture.terminals == 1,
				)
				assert(connection_destroy(&c).kind == .None)
				usage, _ := scopes.snapshot(scope)
				testing.expect_value(t, usage.used, scopes.Usage{})
				scopes.release_scope(&scope)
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
			scope, se := scopes.create_root({bytes = 4_000_000, streams = 8}, a)
			assert(se == .None)
			config := adversarial_config(role, scope, 1)
			limits, _ := config.limits.?
			limits.hpack_table_bytes = 0
			config.limits = limits
			c: Connection
			assert(connection_init(&c, config, {header_sections = 1}, a).kind == .None)
			capture: Adversarial_Capture
			adversarial_start(&c, role, &seed, &capture)

			if role == .Client {
				fields := adversarial_fields()
				_, e := connection_open(&c, fields[:], true)
				assert(e.kind == .None)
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
			assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture).kind == .None)
			testing.expect(t, capture.headers == 1 && capture.sync_seen == 1)
			adversarial_settle(&c, &seed, &capture)

			if role == .Client {
				fields := adversarial_fields()
				h, e := connection_open(&c, fields[:], true)
				assert(e.kind == .None && h.stream_id == 3)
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
			testing.expect(t, error.scope == .Connection && error.code == .Compression_Error && capture.terminals == 1)
			assert(connection_destroy(&c).kind == .None)
			usage, _ := scopes.snapshot(scope)
			testing.expect_value(t, usage.used, scopes.Usage{})
			scopes.release_scope(&scope)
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
