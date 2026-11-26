package http2

import rt "base:runtime"
import "core:fmt"
import "core:bytes"
import "core:mem"
import "core:testing"
import scopes "shared:async/sync/budget"
import "shared:async/http/hpack"

// Independent abstract states: a zero-body exchange either awaits its reply or
// is absent. Closing/reaping is checked through public outcomes and scope usage,
// never by calling the production transition machine as its own oracle.
State_Model_Record :: struct {
	handle: Stream_Handle,
	live:   bool,
}
state_model_live :: proc(records: []State_Model_Record) -> int {
	count := 0

	for record in records {
		if record.live {
			count += 1
		}
	}

	return count
}

@(test)
h2_state_model :: proc(t: ^testing.T) {
	transitions, opens, finishes, cancels, rejections, reserves := 0, 0, 0, 0, 0, 0

	for role in ([2]Role{.Client, .Server}) {
		for initial in ADVERSARIAL_SEEDS {
			seed := initial
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
			a := mem.tracking_allocator(&track)
			scope, se := scopes.create_root({bytes = 8_000_000, streams = 4}, a)
			assert(se == .None)
			c: Connection
			assert(
				connection_init(&c, adversarial_config(role, scope, 1), {header_sections = 2, max_stream_capacity = 16}, a).kind ==
				.None,
			)
			capture: Adversarial_Capture
			adversarial_start(&c, role, &seed, &capture)
			records: [4]State_Model_Record
			stale: [512]Stream_Handle
			stale_n := 0
			next_id := u32(1)

			for turn in 0 ..< 256 {
				choice := adversarial_random(&seed) % 8
				slot := int(adversarial_random(&seed) % u64(len(records)))
				record := &records[slot]

				switch choice {
				case 0, 1:
					if !record.live {
						handle: Stream_Handle

						if role == .Client {
							fields := adversarial_fields()
							opened, error := connection_open(
								&c,
								fields[:],
								true,
								{use_huffman = false, indexing = .Without},
							)
							assert(error.kind == .None)
							handle = opened
							// A grow preserves an already borrowed wire descriptor and its token.
							if opens % 3 == 0 {
								view, present := connection_output_front(&c)
								assert(present)
								assert(connection_reserve_streams(&c, 16).kind == .None)
								again, same := connection_output_front(&c)
								assert(
									same &&
									again.token == view.token &&
									raw_data(again.bytes) == raw_data(view.bytes) &&
									len(again.bytes) == len(view.bytes),
								)
								assert(connection_output_advance(&c, view.token, 0).kind == .None)
							}

							before := capture.wire_ends
							adversarial_output(&c, &seed, &capture)
							testing.expect(t, capture.wire_ends == before + 1 && capture.last_wire_end == next_id)
						} else {
							block: [128]u8
							n := adversarial_request(block[:])
							wire: Adversarial_Wire
							adversarial_frame(&wire, 1, 5, next_id, block[:n])
							before := capture.headers
							assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture).kind == .None)
							testing.expect_value(t, capture.headers, before + 1)
							handle = capture.last_handle
						}

						testing.expect_value(t, handle.stream_id, next_id)
						next_id += 2
						record^ = {handle, true}
						opens += 1
					}
				case 2, 3:
					if record.live {
						handle := record.handle

						if choice == 3 {
							before := capture.resets
							assert(connection_reset(&c, handle, .Cancel).kind == .None)
							adversarial_settle(&c, &seed, &capture)
							testing.expect_value(t, capture.resets, before + 1)
							cancels += 1
						} else if role == .Client {
							wire: Adversarial_Wire
							adversarial_frame(&wire, 1, 5, handle.stream_id, []u8{0x88, 0x0f, 0x0d, 1, '0'})
							before := capture.ends
							assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture).kind == .None)
							testing.expect_value(t, capture.ends, before + 1)
							finishes += 1
						} else {
							fields := [2]hpack.Field{{":status", "200", false}, {"content-length", "0", false}}
							assert(
								connection_send_headers(&c, handle, fields[:], true, {use_huffman = false, indexing = .Without}).kind ==
								.None,
							)
							before := capture.wire_ends
							adversarial_output(&c, &seed, &capture)
							testing.expect(
								t,
								capture.wire_ends == before + 1 && capture.last_wire_end == handle.stream_id,
							)
							finishes += 1
						}

						record.live = false
						adversarial_settle(&c, &seed, &capture)
						assert(connection_reap(&c, handle).kind == .None)
						assert(stale_n < len(stale))
						stale[stale_n] = handle
						stale_n += 1
						testing.expect(t, connection_reap(&c, handle).kind != .None)
					}
				case 4:
					if record.live {
						fields := [2]hpack.Field{{":status", "200", false}, {"Content-Length", "0", false}}
						snapshot := fields
						before, valid := connection_control_stats(&c)
						assert(valid)
						error := connection_send_headers(&c, record.handle, fields[:], true)
						testing.expect(t, error.kind != .None && fields == snapshot)
						after, ok := connection_control_stats(&c)
						assert(ok)
						testing.expect(
							t,
							before.last_issued == after.last_issued &&
							before.settings_pending == after.settings_pending,
						)
						_, published := connection_output_front(&c)
						testing.expect(t, !published)
						rejections += 1
					}
				case 5:
					if stale_n > 0 {
						handle := stale[int(adversarial_random(&seed) % u64(stale_n))]
						testing.expect(t, connection_reset(&c, handle, .Cancel).kind != .None)
						fields := [1]hpack.Field{{":status", "200", false}}
						testing.expect(t, connection_send_headers(&c, handle, fields[:], true).kind != .None)
						rejections += 1
					}
				case 6:
					before, valid := connection_stats(&c)
					assert(valid)
					assert(connection_reserve_streams(&c, 16).kind == .None)
					after, ok := connection_stats(&c)
					assert(ok)
					testing.expect(t, after.owner_id == before.owner_id && after.metadata_capacity == 16)
					reserves += 1
				case 7:
					testing.expect(
						t,
						connection_event_release(&c, {owner_id = 0xdead, generation = 1, slot = 0}).kind ==
						.Invalid_State,
					)
					testing.expect(
						t,
						connection_output_advance(&c, {owner_id = 0xdead, generation = 1, slot = 0}, 0).kind ==
						.Invalid_State,
					)
					rejections += 1
				}

				adversarial_settle(&c, &seed, &capture)
				usage, _ := scopes.snapshot(scope)

				if usage.used.streams != u64(state_model_live(records[:])) {
					fmt.printf(
						"model seed=%d role=%v turn=%d choice=%d expected_streams=%d actual=%d\n",
						initial,
						role,
						turn,
						choice,
						state_model_live(records[:]),
						usage.used.streams,
					)
				}

				testing.expect_value(t, usage.used.streams, u64(state_model_live(records[:])))
				testing.expect_value(t, capture.terminals, 0)
				transitions += 1
			}

			for &record in records {
				if record.live {
					assert(connection_reset(&c, record.handle, .Cancel).kind == .None)
					record.live = false
				}
			}

			adversarial_settle(&c, &seed, &capture)
			usage, _ := scopes.snapshot(scope)
			testing.expect_value(t, usage.used.streams, u64(0))
			assert(connection_destroy(&c).kind == .None)
			usage, _ = scopes.snapshot(scope)
			testing.expect_value(t, usage.used, scopes.Usage{})
			scopes.release_scope(&scope)
			testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
			mem.tracking_allocator_destroy(&track)
		}
	}

	// A header section is an independent physical owner, including across C
	// teardown. This complements the separate pressure harness's held DATA path.
	late_headers := 0

	for role in ([2]Role{.Client, .Server}) {
		seed := ADVERSARIAL_SEEDS[0]
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		a := mem.tracking_allocator(&track)
		scope, se := scopes.create_root({bytes = 4_000_000, streams = 4}, a)
		assert(se == .None)
		c: Connection
		assert(connection_init(&c, adversarial_config(role, scope, 1), {header_sections = 1}, a).kind == .None)
		capture: Adversarial_Capture
		adversarial_start(&c, role, &seed, &capture)
		capture.hold_headers = true
		wire: Adversarial_Wire

		if role == .Client {
			fields := adversarial_fields()
			h, e := connection_open(&c, fields[:], true)
			assert(e.kind == .None)
			adversarial_output(&c, &seed, &capture)
			adversarial_frame(&wire, 1, 5, h.stream_id, []u8{0x88, 0x0f, 0x0d, 1, '0'})
		} else {
			block: [128]u8
			n := adversarial_request(block[:])
			adversarial_frame(&wire, 1, 5, 1, block[:n])
		}

		assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture).kind == .None)
		fields, valid := headers_owner_fields(&capture.held)
		assert(valid && len(fields) > 0)
		expected_name, expected_value: [64]u8
		name_n := copy(expected_name[:], transmute([]u8)fields[0].name)
		value_n := copy(expected_value[:], transmute([]u8)fields[0].value)
		assert(connection_destroy(&c).kind == .None)
		fields, valid = headers_owner_fields(&capture.held)
		testing.expect(
			t,
			valid &&
			bytes.equal(transmute([]u8)fields[0].name, expected_name[:name_n]) &&
			bytes.equal(transmute([]u8)fields[0].value, expected_value[:value_n]),
		)
		usage, _ := scopes.snapshot(scope)
		testing.expect_value(t, usage.used.streams, u64(1))
		assert(headers_owner_destroy(&capture.held).kind == .None)
		usage, _ = scopes.snapshot(scope)
		testing.expect_value(t, usage.used, scopes.Usage{})
		scopes.release_scope(&scope)
		testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
		mem.tracking_allocator_destroy(&track)
		late_headers += 1
	}

	fmt.printf(
		"h2_state_model seeds=%d,%d,%d sessions=6 transitions=%d opens=%d finishes=%d cancels=%d rejects=%d reserves=%d late_headers=%d heap0=true\n",
		ADVERSARIAL_SEEDS[0],
		ADVERSARIAL_SEEDS[1],
		ADVERSARIAL_SEEDS[2],
		transitions,
		opens,
		finishes,
		cancels,
		rejections,
		reserves,
		late_headers,
	)
}
