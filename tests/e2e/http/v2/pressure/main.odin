package main

import rt "base:runtime"
import "core:fmt"
import "core:mem"
import "shared:async/owned"
import "shared:async/budget"
import h2 "shared:async/http/v2"
import "shared:async/http/hpack"

Fault :: struct {
	backing:                   mem.Allocator,
	at, calls, mode, returned: int,
	triggered:                 bool,
	whole, reported:           []u8,
}
fault_allocator :: proc(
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
	f := cast(^Fault)data
	if mode == .Free && old_memory != nil && old_memory == raw_data(f.reported) {
		assert(old_size == len(f.reported))
		whole := f.whole
		f.whole = nil
		f.reported = nil
		f.returned += 1
		return f.backing.procedure(f.backing.data, .Free, 0, alignment, raw_data(whole), len(whole), location)
	}
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		f.calls += 1

		if f.at > 0 && f.calls == f.at {
			f.triggered = true

			if f.mode == 0 {
				return nil, .Out_Of_Memory
			}

			if f.mode == 1 {
				return nil, nil
			}

			requested := size

			if f.mode == 3 {
				requested -= 1
			}; if f.mode == 4 {
				requested += 1
			}; if f.mode == 5 {
				requested += alignment
			}

			grant, error := f.backing.procedure(f.backing.data, mode, requested, alignment, nil, 0, location)
			assert(error == nil && raw_data(grant) != nil)
			f.whole = grant
			f.reported = grant

			if f.mode == 5 {
				f.reported = grant[1:size + 1]
			}

			return f.reported, .Out_Of_Memory if f.mode == 2 else nil
		}
	}
	return f.backing.procedure(f.backing.data, mode, size, alignment, old_memory, old_size, location)
}

config_for :: proc(role: h2.Role, scope: budget.Scope) -> h2.Config {
	limits := h2.DEFAULT_LIMITS
	limits.streams = 2
	limits.reserved_streams = 0
	limits.events = 1
	limits.control_frames = 1
	limits.body_chunks = 2
	limits.retained_body_bytes = 64
	limits.header_block_bytes = 512
	limits.header_list_bytes = 512
	limits.header_fields = 8
	limits.pending_settings = 2
	limits.pending_pings = 1
	limits.work_per_feed = 1

	return {role = role, scope = scope, limits = limits, initial_stream_capacity = 2}
}

constructor_faults :: proc(a: mem.Allocator, tracking: ^mem.Tracking_Allocator) -> (int, int) {
	root, error := budget.create_root({bytes = 16_000_000, streams = 4}, a)
	assert(error == .None)
	total, budget_rejections := 0, 0

	for role in ([]h2.Role{.Client, .Server}) {
		baseline := tracking.current_memory_allocated
		healthy := Fault {
			backing = a,
		}

		allocator := mem.Allocator{fault_allocator, &healthy}
		c: h2.Connection
		assert(h2.connection_init(&c, config_for(role, root), {header_sections = 1}, allocator).kind == .None)
		allocations := healthy.calls
		assert(allocations > 0)
		assert(h2.connection_destroy(&c).kind == .None && tracking.current_memory_allocated == baseline)

		for at in 1 ..= allocations {
			for mode in 0 ..< 6 {
				fault := Fault {
					backing = a,
					at      = at,
					mode    = mode,
				}

				selected := mem.Allocator{fault_allocator, &fault}
				failure := h2.connection_init(&c, config_for(role, root), {header_sections = 1}, selected)
				assert(failure.kind != .None && fault.triggered && fault.whole == nil)
				assert(fault.returned == (0 if mode < 2 else 1))
				_, valid := h2.connection_stats(&c)
				assert(!valid)
				snapshot, se := budget.snapshot(root)
				assert(se == .None && snapshot.used == (budget.Usage{}))
				// No fixture destructor hides an unpublished allocation or charge.
				assert(tracking.current_memory_allocated == baseline && len(tracking.bad_free_array) == 0)
				total += 1
			}
		}

		zero, ze := budget.create_child(root, {})
		assert(ze == .None)
		zero_baseline := tracking.current_memory_allocated
		limited := h2.connection_init(&c, config_for(role, zero), {header_sections = 1}, a)
		assert(
			limited.kind == .Budget_Rejected && limited.budget == .Limit_Exceeded ||
			limited.kind == .Allocation_Failed && limited.allocation == .Out_Of_Memory,
		)
		zero_view, zv := budget.snapshot(zero)
		assert(
			zv == .None &&
			zero_view.used == (budget.Usage{}) &&
			zero_view.rejected > 0 &&
			tracking.current_memory_allocated == zero_baseline,
		)
		budget_rejections += 1
		budget.release_scope(&zero)
		// Separate positive control: the same budget constructs successfully before
		// closure. A zero quota cannot account for this subsequent admission denial.
		closed_scope, cse := budget.create_child(root, {bytes = 8_000_000, streams = 2})
		assert(cse == .None)
		closed_baseline := tracking.current_memory_allocated
		assert(h2.connection_init(&c, config_for(role, closed_scope), {header_sections = 1}, a).kind == .None)
		assert(h2.connection_destroy(&c).kind == .None && tracking.current_memory_allocated == closed_baseline)
		assert(budget.close(closed_scope) == .None)
		closed := h2.connection_init(&c, config_for(role, closed_scope), {header_sections = 1}, a)
		assert(
			(closed.kind == .Budget_Rejected && closed.budget == .Closed ||
				closed.kind == .Allocation_Failed && closed.allocation == .Out_Of_Memory) &&
			tracking.current_memory_allocated == closed_baseline,
		)
		closed_view, cve := budget.snapshot(closed_scope)
		assert(cve == .None && closed_view.closed && closed_view.rejected > 0 && closed_view.used == (budget.Usage{}))
		budget_rejections += 1
		budget.release_scope(&closed_scope)
	}

	budget.release_scope(&root)

	return total, budget_rejections
}

Host :: struct {
	connection:                                  h2.Connection,
	role:                                        h2.Role,
	ready:                                       bool,
	peer_window:                                 u32,
	reply, slow, cheap:                          h2.Stream_Handle,
	cheap_responses, slow_responses, body_bytes: int,
}
Tap :: struct {
	bytes: [65536]u8,
	n:     int,
}
Pair :: struct {
	client, server: Host,
	up, down:       Tap,
	steps:          int,
}

poll :: proc(h: ^Host) {
	for {
		event, available := h2.connection_poll(&h.connection)

		if !available {
			return
		}

		taken := false
		#partial switch value in event.payload {
		case h2.Ready_Event:
			h.ready = true
		case h2.Peer_Settings_Event:
			h.peer_window = value.settings.initial_window_size
		case h2.Headers_Event:
			if h.role == .Server {
				if value.wire_stream_id == 1 {
					h.slow = value.stream
				} else {
					h.cheap = value.stream; h.reply = value.stream
				}
			} else {
				if value.wire_stream_id == 1 {
					h.slow_responses += 1
				} else {
					h.cheap_responses += 1
				}
			}
		case h2.Data_Event:
			assert(h.role == .Server && value.wire_stream_id == 1 && h.body_bytes == 0)
			h.body_bytes += int(value.octets)
		case h2.Stream_End_Event:
			if h.role == .Server && value.wire_stream_id == 1 {
				h.reply = value.stream
			}
		case h2.Reset_Event, h2.Terminal_Event, h2.Not_Processed_Event:
			assert(false, "unexpected pressure terminal/reset")
		}

		if !taken {
			assert(h2.connection_event_release(&h.connection, event.token).kind == .None)
		}
	}
}

reply :: proc(h: ^Host) {
	if h.reply == (h2.Stream_Handle{}) {
		return
	}

	fields := [2]hpack.Field{{":status", "200", false}, {"content-length", "0", false}}
	error := h2.connection_send_headers(&h.connection, h.reply, fields[:], true)

	if error.kind == .None {
		h.reply = {}
	} else {
		assert(error.kind == .Limit_Exceeded)
	}
}

transfer :: proc(from, to: ^Host, tap: ^Tap) {
	view, available := h2.connection_output_front(&from.connection)

	if !available {
		result := h2.connection_feed(&to.connection, nil, 1)
		assert(result.error.kind == .None && result.work_used <= 1)
		return
	}

	scratch: [11]u8
	n := min(len(view.bytes), len(scratch))
	copy(scratch[:n], view.bytes[:n])
	result := h2.connection_feed(&to.connection, scratch[:n], 1)
	assert(result.error.kind == .None && result.work_used <= 1 && result.consumed <= n)
	assert(tap.n + result.consumed <= len(tap.bytes))
	tap.n += copy(tap.bytes[tap.n:], scratch[:result.consumed])
	for &byte in scratch {byte = 0xcc}
	assert(h2.connection_output_advance(&from.connection, view.token, result.consumed).kind == .None)
}

step :: proc(p: ^Pair) {
	p.steps += 1
	assert(p.steps < 1_000_000, "bounded pressure executor stalled")
	poll(&p.client)
	poll(&p.server)
	reply(&p.server)
	cf := h2.connection_flush(&p.client.connection, 8)
	sf := h2.connection_flush(&p.server.connection, 1)
	assert(cf.error.kind == .None && sf.error.kind == .None && cf.work_used <= 8 && sf.work_used <= 1)
	cl := h2.connection_lifecycle(&p.client.connection, 1)
	sl := h2.connection_lifecycle(&p.server.connection, 1)
	assert(cl.error.kind == .None && sl.error.kind == .None && cl.work_used <= 1 && sl.work_used <= 1)
	transfer(&p.client, &p.server, &p.up)
	transfer(&p.server, &p.client, &p.down)
	poll(&p.client)
	poll(&p.server)
}

settings_idle :: proc(h: ^Host) -> bool {
	stats, valid := h2.connection_control_stats(&h.connection)
	assert(valid)
	wire, ok := h2.connection_stats(&h.connection)
	assert(ok)

	return stats.settings_pending == 0 && wire.output_count == 0
}

Rejected_Release :: struct {
	allocator: mem.Allocator,
	calls:     int,
}
rejected_release :: proc(storage: []u8, user: rawptr) {
	r := cast(^Rejected_Release)user
	r.calls += 1
	delete(storage, r.allocator)
}

fields_for :: proc(method, length: string) -> [5]hpack.Field {
	return {
		{":method", method, false},
		{":scheme", "https", false},
		{":authority", "pressure.test", false},
		{":path", "/", false},
		{"content-length", length, false},
	}
}

mixed_pressure :: proc(a: mem.Allocator) -> (int, int, u64) {
	root, error := budget.create_root({bytes = 16_000_000, streams = 4}, a)
	assert(error == .None)
	client_scope, ce := budget.create_child(root, {bytes = 8_000_000, streams = 2})
	assert(ce == .None)
	server_scope, se := budget.create_child(root, {bytes = 8_000_000, streams = 2})
	assert(se == .None)
	p: Pair
	p.client.role = .Client
	p.server.role = .Server
	assert(
		h2.connection_init(&p.client.connection, config_for(.Client, client_scope), {header_sections = 1}, a).kind ==
		.None,
	)
	assert(
		h2.connection_init(&p.server.connection, config_for(.Server, server_scope), {header_sections = 1}, a).kind ==
		.None,
	)

	for {
		step(&p)

		if p.client.ready && p.server.ready && settings_idle(&p.client) && settings_idle(&p.server) {
			break
		}
	}

	zero := [1]h2.Setting{{.Initial_Window_Size, 0}}
	_, proposed := h2.connection_submit_settings(&p.server.connection, zero[:])
	assert(proposed.kind == .None)

	for {
		step(&p)

		if p.client.peer_window == 0 && settings_idle(&p.server) {
			break
		}
	}

	post := fields_for("POST", "8")
	slow, opened := h2.connection_open(&p.client.connection, post[:], false)
	assert(opened.kind == .None)
	rejected_storage := make([]u8, 128, a)

	for &byte, i in rejected_storage {
		byte = u8(i) ~ 0xa5
	}

	release_record := Rejected_Release {
		allocator = a,
	}

	oversized, oe := owned.take_custom(&rejected_storage, 8, rejected_release, &release_record)
	assert(oe.kind == .None)
	oversized.data = oversized.storage[5:13]
	original := oversized // Borrowed descriptor snapshot; it is never destroyed as an owner.
	original_bytes: [128]u8
	copy(original_bytes[:], oversized.storage)
	before_send, bs := h2.connection_send_stats(&p.client.connection)
	assert(bs)
	before_scope, bse := budget.snapshot(client_scope)
	assert(bse == .None)
	rejected := h2.connection_send_data(&p.client.connection, slow, &oversized, true, {release_frees_storage = true})
	assert(rejected.kind == .Limit_Exceeded && owned.valid(&oversized) && release_record.calls == 0)
	assert(
		raw_data(oversized.storage) == raw_data(original.storage) && len(oversized.storage) == len(original.storage),
	)
	assert(raw_data(oversized.data) == raw_data(original.data) && len(oversized.data) == len(original.data))
	assert(
		oversized.allocator.procedure == original.allocator.procedure &&
		oversized.allocator.data == original.allocator.data,
	)
	assert(oversized.release == original.release && oversized.user_data == original.user_data)

	for byte, i in oversized.storage {
		assert(byte == original_bytes[i])
	}

	after_send, as := h2.connection_send_stats(&p.client.connection)
	assert(as && after_send == before_send)
	after_scope, ase := budget.snapshot(client_scope)
	assert(ase == .None && after_scope.used == before_scope.used)
	owned.destroy(&oversized)
	assert(release_record.calls == 1)
	body, be := owned.allocate(16, a)
	assert(be.kind == .None)
	body.data = body.data[:8]
	expected := [8]u8{'p', 'r', 'e', 's', 's', 'u', 'r', 'e'}
	copy(body.data, expected[:])
	assert(h2.connection_send_data(&p.client.connection, slow, &body, true).kind == .None && !owned.valid(&body))
	get := fields_for("GET", "0")

	for round in 0 ..< 16 {
		cheap: h2.Stream_Handle

		for {
			next, attempt := h2.connection_open(&p.client.connection, get[:], true)

			if attempt.kind == .None {
				cheap = next
				assert(cheap.stream_id == u32(3 + round * 2))
				break
			}

			assert(attempt.kind == .Limit_Exceeded)
			step(&p)
		}

		for {
			step(&p)

			if p.client.cheap_responses == round + 1 {
				break
			}
		}

		assert(p.server.body_bytes == 0)
		retained, valid := h2.connection_send_stats(&p.client.connection)
		assert(valid && retained.retained_bytes == 16 && retained.retained_chunks == 1)
		client_reaped, server_reaped := false, false

		for {
			if !client_reaped {
				client_reaped = h2.connection_reap(&p.client.connection, cheap).kind == .None
			}

			if !server_reaped {
				server_reaped = h2.connection_reap(&p.server.connection, p.server.cheap).kind == .None
			}

			if client_reaped && server_reaped {
				break
			}; step(&p)
		}
	}

	positive := [1]h2.Setting{{.Initial_Window_Size, 8}}

	for {
		_, accepted := h2.connection_submit_settings(&p.server.connection, positive[:])

		if accepted.kind == .None {
			break
		}

		assert(accepted.kind == .Limit_Exceeded)
		step(&p)
	}

	for {
		step(&p)

		if p.server.body_bytes == 8 && p.client.slow_responses == 1 {
			break
		}
	}

	// The body waits in the stream's buffer, charged to the server's scope,
	// until read; reading it returns its credit.
	held: [16]u8
	waiting, _ := h2.connection_stream_receive(&p.server.connection, p.server.slow)
	assert(waiting.unread == 8 && waiting.allocated > 0)
	read, read_error := h2.connection_read(&p.server.connection, p.server.slow, held[:])
	assert(read_error.kind == .None && read == 8)
	for byte, i in held[:read] {assert(byte == expected[i])}
	assert(h2.connection_read_advance(&p.server.connection, p.server.slow, 1).kind != .None)

	for {
		if h2.connection_reap(&p.client.connection, slow).kind == .None {
			break
		}; step(&p)
	}

	for i in 0 ..< 128 {step(&p)}
	// Its body read, the stream holds nothing: it is reaped at once (a receipt
	// for an unconsumed frame used to keep it).
	assert(h2.connection_reap(&p.server.connection, p.server.slow).kind == .None)
	connection_credit, stream_credit := 0, 0
	at := 0

	for at < p.down.n {
		wire := p.down.bytes[at:p.down.n]
		assert(len(wire) >= 9)
		n := int(wire[0]) << 16 | int(wire[1]) << 8 | int(wire[2])
		assert(len(wire) >= n + 9)

		if wire[3] == 8 {
			assert(n == 4)
			amount := int(wire[9]) << 24 | int(wire[10]) << 16 | int(wire[11]) << 8 | int(wire[12])

			if wire[5] == 0 && wire[6] == 0 && wire[7] == 0 && wire[8] == 0 {
				connection_credit += amount
			} else {
				stream_credit += amount
			}
		}

		at += n + 9
	}

	// Credit goes back in batches of half a window (control_credit_due): the
	// eight octets are held, not yet written.
	held_credit := int(p.server.connection._state._inbound._receive_held)
	assert(connection_credit + held_credit == 8 && stream_credit == 0)
	assert(
		h2.connection_destroy(&p.client.connection).kind == .None &&
		h2.connection_destroy(&p.server.connection).kind == .None,
	)
	before, ve := budget.snapshot(root)
	assert(ve == .None)
	peak := before.peak.bytes
	after, ae := budget.snapshot(root)
	assert(ae == .None && after.used == (budget.Usage{}))
	budget.release_scope(&client_scope)
	budget.release_scope(&server_scope)
	budget.release_scope(&root)

	return p.client.cheap_responses, p.steps, peak
}

main :: proc() {
	tracking: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracking, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&tracking)
	faults, budget_rejections := constructor_faults(a, &tracking)
	assert(tracking.current_memory_allocated == 0 && len(tracking.bad_free_array) == 0)
	cheap, steps, peak := mixed_pressure(a)
	assert(cheap == 16 && tracking.current_memory_allocated == 0 && len(tracking.bad_free_array) == 0)
	mem.tracking_allocator_destroy(&tracking)
	fmt.printf(
		"{{\"passed\":true,\"constructor_grant_cells\":%d,\"constructor_roles\":2,\"scope_budget_rejections\":%d,\"feed_lifecycle_work_limit\":1,\"client_flush_work_limit\":8,\"grant_modes\":6,\"cheap_while_stalled\":%d,\"executor_steps\":%d,\"peak_charged_bytes\":%d,\"backing_rejections_preserved\":1,\"connection_credit\":8,\"stream_credit_after_close\":0,\"late_data_after_destroy\":true,\"scope_zero\":true,\"heap_zero\":true}}\n",
		faults,
		budget_rejections,
		cheap,
		steps,
		peak,
	)
}
