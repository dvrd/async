package async

import "http"
import v1 "http/v1"
import "core:mem"
import "owned"
import "core:strings"
import "core:testing"
import rt "base:runtime"
import "budget"

Slot :: struct {
	storage:  [8]u8,
	releases: int,
	reenter:  ^Exchange_Body,
}

release_slot :: proc(storage: []u8, data: rawptr) {
	slot := cast(^Slot)data
	assert(raw_data(storage) == &slot.storage[0])
	slot.releases += 1

	if slot.reenter != nil {
		assert(slot.reenter._allocator.procedure == nil, "terminal owner retains backing allocator")
		exchange_destroy(slot.reenter)
	}
}

chunk_from :: proc(slot: ^Slot, payload: string) -> owned.Chunk {
	copy(slot.storage[:], payload)
	storage := slot.storage[:len(payload)]
	chunk, error := owned.take_custom(&storage, len(payload), release_slot, slot)
	assert(error == nil)

	return chunk
}

write_head :: proc(t: ^testing.T, item: ^Exchange_Body, wire: ^[dynamic]u8) {
	head, ready := exchange_head(item)
	testing.expect(t, ready)
	buffer: [http.MAX_HEADER_SIZE]u8
	n, error := v1.response_head_encode(buffer[:], head, item.request_method)
	testing.expect_value(t, error, nil)
	append(wire, ..buffer[:n])
}

write_body :: proc(t: ^testing.T, item: ^Exchange_Body, wire: ^[dynamic]u8) {
	data, ready := exchange_body(item)
	testing.expect(t, ready)
	append(wire, ..data)
	testing.expect(t, exchange_release_body(item))
}

@(test)
asset_uses_real_v1_codec_after_request_arena_is_destroyed :: proc(t: ^testing.T) {
	request_headers: [2]http.Header
	request, status := v1.request_head_decode("GET /asset HTTP/1.1\r\nHost: fixture.test\r\n\r\n", request_headers[:])
	testing.expect(t, status == .None && request.path == "/asset" && request.method == "GET")
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	allocator := mem.tracking_allocator(&tracker)
	item: Exchange_Body
	testing.expect_value(
		t,
		exchange_init(&item, .GET, {chunk_capacity = 1, max_retained_bytes = 16}, allocator),
		nil,
	)
	defer exchange_destroy(&item)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	alive := true

	defer if alive {
		mem.dynamic_arena_destroy(&arena)
	}

	request_allocator := mem.dynamic_arena_allocator(&arena)
	headers := make([]http.Header, 1, request_allocator)
	headers[0] = {strings.clone("Content-Type", request_allocator), strings.clone("text/plain", request_allocator)}
	testing.expect_value(t, exchange_respond(&item, {status = 200, headers = headers, content_length = 5}), nil)
	payload := []u8{'a', 's', 's', 'e', 't'}
	chunk, copy_error := owned.copy_bounded(payload, 16, allocator)
	testing.expect_value(t, copy_error, nil)
	testing.expect_value(t, exchange_submit(&item, &chunk), .Accepted)
	// Neither original response header table/strings nor request arena survives.
	mem.dynamic_arena_destroy(&arena)
	alive = false
	head, ready := exchange_head(&item)
	testing.expect(t, ready && head.headers[0].name == "Content-Type" && head.headers[0].value == "text/plain")
	testing.expect_value(t, exchange_finish(&item), nil)
	testing.expect_value(t, exchange_complete(&item), .Wrong_Phase)
	testing.expect(t, exchange_retained_bytes(&item) == 5 && item.state == .Finishing)
	wire := make([dynamic]u8)
	defer delete(wire)
	write_head(t, &item, &wire)
	write_body(t, &item, &wire)
	testing.expect_value(t, exchange_complete(&item), nil)
	testing.expect_value(t, item.state, .Complete)
	testing.expect_value(t, tracker.current_memory_allocated, 0)
	decoded, consumed, error := v1.response_header_decode(wire[:])
	testing.expect(t, error == nil && decoded.status == 200 && decoded.content_length == 5)
	testing.expect_value(t, string(wire[consumed:]), "asset")
}

@(test)
streaming_backpressure_retains_chunks_until_driver_final_use :: proc(t: ^testing.T) {
	item: Exchange_Body
	testing.expect_value(
		t,
		exchange_init(&item, .GET, {chunk_capacity = 1, max_retained_bytes = 3, max_response_body_bytes = 6}),
		nil,
	)
	defer exchange_destroy(&item)
	testing.expect_value(t, exchange_respond(&item, {status = 200, content_length = -1}), nil)
	a, b: Slot
	first, second := chunk_from(&a, "abc"), chunk_from(&b, "def")
	defer owned.destroy(&first)
	defer owned.destroy(&second)
	testing.expect_value(t, exchange_submit(&item, &first), .Accepted)
	testing.expect_value(t, exchange_submit(&item, &second), .Backpressure)
	testing.expect(t, owned.valid(&second) && b.releases == 0)
	wire := make([dynamic]u8)
	defer delete(wire)
	write_head(t, &item, &wire)
	// Delayed completion/loss does not release the front just because it was
	// inspected or copied to packet storage. Driver explicitly releases later.
	for _ in 0 ..< 3 {
		data, ok := exchange_body(&item)
		testing.expect(t, ok && string(data) == "abc" && a.releases == 0)
	}

	write_body(t, &item, &wire)
	testing.expect_value(t, a.releases, 1)
	testing.expect_value(t, exchange_submit(&item, &second), .Accepted)
	testing.expect_value(t, exchange_finish(&item), nil)
	testing.expect_value(t, exchange_complete(&item), .Wrong_Phase)
	write_body(t, &item, &wire)
	testing.expect_value(t, exchange_complete(&item), nil)
	testing.expect(t, b.releases == 1 && item.produced_bytes == 6)
	head, n, error := v1.response_header_decode(wire[:])
	testing.expect(t, error == nil && head.framing == .EOF && string(wire[n:]) == "abcdef")
}

@(test)
fake_multiplexed_driver_isolates_reset_of_one_exchange :: proc(t: ^testing.T) {
	// The fake host owns this table. Neither the exchange nor HTTP/1 packages
	// allocate or know about connection-level stream tables/protocol flags.
	streams: [2]Exchange_Body
	slots: [2]Slot

	for &stream, index in streams {
		testing.expect_value(t, exchange_init(&stream, .GET, {chunk_capacity = 1, max_retained_bytes = 4}), nil)
		testing.expect_value(t, exchange_respond(&stream, {status = 200, content_length = 4}), nil)
		chunk := chunk_from(&slots[index], "body")
		testing.expect_value(t, exchange_submit(&stream, &chunk), .Accepted)
		testing.expect_value(t, exchange_finish(&stream), nil)
	}

	defer for &stream in streams {
		exchange_destroy(&stream)
	}

	testing.expect(t, exchange_cancel(&streams[0]))
	testing.expect(t, streams[0].state == .Cancelled && slots[0].releases == 1)
	testing.expect(t, streams[1].state == .Finishing && slots[1].releases == 0)
	first_ready_head, first_ready := exchange_head(&streams[0])
	testing.expect(t, !first_ready && first_ready_head.headers == nil)
	head, head_ready := exchange_head(&streams[1])
	bytes, body_ready := exchange_body(&streams[1])
	testing.expect(t, head_ready && body_ready && head.status == 200 && string(bytes) == "body")
	testing.expect(t, exchange_release_body(&streams[1]))
	testing.expect_value(t, exchange_complete(&streams[1]), nil)
	testing.expect(t, slots[0].releases == 1 && slots[1].releases == 1)
	testing.expect(t, !exchange_cancel(&streams[0]) && !exchange_fail(&streams[1], .IO_Failed))
}

@(test)
head_and_status_body_rules_are_version_independent :: proc(t: ^testing.T) {
	for sample in ([]struct {
			method: http.Method,
			status: int,
			length: i64,
		}{{.HEAD, 200, 1000}, {.GET, 304, 1000}, {.GET, 204, 0}}) {
		item: Exchange_Body
		testing.expect_value(t, exchange_init(&item, sample.method, {max_response_body_bytes = 4}), nil)
		defer exchange_destroy(&item)
		testing.expect_value(
			t,
			exchange_respond(&item, {status = sample.status, content_length = sample.length}),
			nil,
		)
		slot: Slot
		chunk := chunk_from(&slot, "body")
		testing.expect_value(t, exchange_submit(&item, &chunk), .Body_Forbidden)
		testing.expect(t, owned.valid(&chunk) && slot.releases == 0)
		owned.destroy(&chunk)
		wire := make([dynamic]u8)
		defer delete(wire)
		write_head(t, &item, &wire)
		testing.expect_value(t, exchange_finish(&item), nil)
		testing.expect_value(t, exchange_complete(&item), nil)
		if sample.status == 204 {
			testing.expect(t, !strings.contains(string(wire[:]), "Content-Length:"))
		} else {
			testing.expect(t, strings.contains(string(wire[:]), "Content-Length: 1000\r\n"))
		}
	}

	buffer: [256]u8
	n, error := v1.response_head_encode(buffer[:], {status = 100, content_length = 0})
	testing.expect(
		t,
		error == nil &&
		!strings.contains(string(buffer[:n]), "Content-Length:") &&
		!strings.contains(string(buffer[:n]), "Transfer-Encoding:"),
	)
}

@(test)
length_mismatch_and_failure_release_without_implying_delivery :: proc(t: ^testing.T) {
	item: Exchange_Body
	testing.expect_value(t, exchange_init(&item, .POST, {chunk_capacity = 1, max_retained_bytes = 4}), nil)
	defer exchange_destroy(&item)
	testing.expect_value(t, exchange_respond(&item, {status = 200, content_length = 4}), nil)
	slot: Slot
	chunk := chunk_from(&slot, "abc")
	testing.expect_value(t, exchange_submit(&item, &chunk), .Accepted)
	testing.expect_value(t, exchange_finish(&item), HTTP_Error.Invalid_Content_Length)
	testing.expect(t, item.state == .Failed && item.failure == .Invalid_Content_Length && slot.releases == 1)
	testing.expect(t, !exchange_cancel(&item) && !exchange_fail(&item, .IO_Failed))
	late := chunk_from(&slot, "late")
	testing.expect_value(t, exchange_submit(&item, &late), .Closed)
	testing.expect(t, owned.valid(&late))
	owned.destroy(&late)
}

@(test)
rejected_length_and_total_limits_preserve_producer_owner :: proc(t: ^testing.T) {
	for declared in ([]i64{2, -1}) {
		item: Exchange_Body
		testing.expect_value(t, exchange_init(&item, .GET, {max_response_body_bytes = 3}), nil)
		defer exchange_destroy(&item)
		testing.expect_value(t, exchange_respond(&item, {status = 200, content_length = declared}), nil)
		slot: Slot
		chunk := chunk_from(&slot, "four")
		defer owned.destroy(&chunk)
		testing.expect_value(t, exchange_submit(&item, &chunk), .Limit_Exceeded)
		testing.expect(t, owned.valid(&chunk) && item.produced_bytes == 0 && slot.releases == 0)

		if declared == 2 {
			chunk.data = chunk.data[:3]
			testing.expect_value(t, exchange_submit(&item, &chunk), .Length_Exceeded)
			testing.expect(t, owned.valid(&chunk) && item.produced_bytes == 0)
		}
	}
}

Fail_Allocator :: struct {
	backing:        mem.Allocator,
	count, fail_at: int,
	silent:         bool,
}

fail_allocate :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Fail_Allocator)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize {
		state.count += 1

		if state.count == state.fail_at {
			if state.silent {
				return nil, nil
			}

			return nil, .Out_Of_Memory
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, loc)
}

@(test)
invalid_head_and_allocation_failures_do_not_commit_partial_state :: proc(t: ^testing.T) {
	for fail_at in 1 ..= 3 {
		tracker: mem.Tracking_Allocator
		mem.tracking_allocator_init(&tracker, context.allocator)
		defer mem.tracking_allocator_destroy(&tracker)
		failure := Fail_Allocator {
			backing = mem.tracking_allocator(&tracker),
			fail_at = fail_at,
		}

		allocator := mem.Allocator {
			procedure = fail_allocate,
			data      = &failure,
		}

		item: Exchange_Body
		init_error := exchange_init(&item, .GET, {}, allocator)

		if fail_at == 1 {
			testing.expect(t, init_error == .Out_Of_Memory && item.state == .Uninitialized)
			testing.expect_value(t, tracker.current_memory_allocated, 0)
			continue
		}

		testing.expect_value(t, init_error, nil)
		baseline := tracker.current_memory_allocated
		headers := []http.Header{{"X-Fixture", "value"}}
		error := exchange_respond(&item, {status = 200, headers = headers, content_length = 0})
		testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
		testing.expect(t, item.state == .Awaiting_Head && item.response_status == 0)
		testing.expect_value(t, tracker.current_memory_allocated, baseline)
		exchange_destroy(&item)
		testing.expect_value(t, tracker.current_memory_allocated, 0)
	}

	item: Exchange_Body
	testing.expect_value(t, exchange_init(&item, .GET, {max_header_bytes = 12}), nil)
	defer exchange_destroy(&item)

	for header in ([]http.Header {
			{"Content-Length", "0"},
			{"connection", "close"},
			{"Transfer-Encoding", "chunked"},
			{"Bad\r\nName", "x"},
			{"X-Fixture", "way-too-long"},
		}) {
		list := []http.Header{header}
		// A head the HTTP rules refuse is the HTTP_Error that says which.
		_, invalid_head := exchange_respond(&item, {status = 200, headers = list, content_length = 0}).(HTTP_Error)
		testing.expect(t, invalid_head && item.state == .Awaiting_Head)
	}

	testing.expect_value(t, exchange_respond(&item, {status = 100, content_length = 0}), HTTP_Error.Invalid_Status)
	_, invalid_head := exchange_respond(&item, {status = 204, content_length = 4}).(HTTP_Error)
	testing.expect(t, invalid_head)
}

@(test)
terminal_teardown_detaches_owners_before_reentrant_callbacks :: proc(t: ^testing.T) {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	item: Exchange_Body
	testing.expect_value(t, exchange_init(&item, .GET, {}, mem.tracking_allocator(&tracker)), nil)
	headers := []http.Header{{"X-Fixture", "retained"}}
	testing.expect_value(t, exchange_respond(&item, {status = 200, headers = headers, content_length = 4}), nil)
	slot := Slot {
		reenter = &item,
	}

	chunk := chunk_from(&slot, "body")
	testing.expect_value(t, exchange_submit(&item, &chunk), .Accepted)
	testing.expect(t, exchange_cancel(&item))
	testing.expect(t, item.state == .Uninitialized && slot.releases == 1)
	testing.expect_value(t, tracker.current_memory_allocated, 0)
	exchange_destroy(&item)
	testing.expect_value(t, slot.releases, 1)
}

@(test)
v1_encoder_rejects_short_or_aliasing_buffers_before_writing :: proc(t: ^testing.T) {
	buffer: [512]u8
	buffer[0] = 's'
	_, short := v1.response_head_encode(buffer[:1], {status = 200, content_length = 0})
	testing.expect(t, short == .Destination_Undersized && buffer[0] == 's')
	copy(buffer[:], "Valid")
	headers := []http.Header{{string(buffer[:5]), "yes"}}
	_, alias := v1.response_head_encode(buffer[:], {status = 200, headers = headers, content_length = 0})
	testing.expect(t, alias == .Overlapping_Buffers && string(buffer[:5]) == "Valid")
	_, status := v1.response_head_encode(buffer[:], {status = 600, content_length = 0})
	testing.expect_value(t, status, .Invalid_Status)
}

@(test)
zero_payload_still_requires_explicit_final_use_release :: proc(t: ^testing.T) {
	item: Exchange_Body
	testing.expect_value(t, exchange_init(&item, .GET, {}), nil)
	defer exchange_destroy(&item)
	testing.expect_value(t, exchange_respond(&item, {status = 200, content_length = 0}), nil)
	chunk, error := owned.allocate(0)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, exchange_submit(&item, &chunk), .Accepted)
	testing.expect_value(t, exchange_retained_bytes(&item), 0)
	testing.expect_value(t, exchange_complete(&item), .Wrong_Phase)
	testing.expect_value(t, exchange_finish(&item), nil)
	testing.expect_value(t, exchange_complete(&item), .Wrong_Phase)
	data, ready := exchange_body(&item)
	testing.expect(t, ready && len(data) == 0)
	testing.expect(t, exchange_release_body(&item))
	testing.expect_value(t, exchange_complete(&item), nil)
}

@(test)
silent_nil_allocator_results_fail_without_dereferencing_metadata :: proc(t: ^testing.T) {
	for fail_at in 2 ..= 3 {
		tracker: mem.Tracking_Allocator
		mem.tracking_allocator_init(&tracker, context.allocator)
		defer mem.tracking_allocator_destroy(&tracker)
		failure := Fail_Allocator {
			backing = mem.tracking_allocator(&tracker),
			fail_at = fail_at,
			silent  = true,
		}

		item: Exchange_Body
		testing.expect_value(
			t,
			exchange_init(&item, .GET, {}, {procedure = fail_allocate, data = &failure}),
			nil,
		)
		baseline := tracker.current_memory_allocated
		headers := []http.Header{{"X-Fixture", "value"}}
		error := exchange_respond(&item, {status = 200, headers = headers, content_length = 0})
		testing.expect(t, error == .Out_Of_Memory)
		testing.expect(t, item.state == .Awaiting_Head && item.response_status == 0)
		testing.expect_value(t, tracker.current_memory_allocated, baseline)
		exchange_destroy(&item)
		testing.expect_value(t, tracker.current_memory_allocated, 0)
	}
}

// A chunk larger than the queue ever retains can never be admitted: it is
// refused, not answered with a backpressure that no draining would lift.
@(test)
oversized_chunk_is_refused_not_backpressured :: proc(t: ^testing.T) {
	item: Exchange_Body
	testing.expect_value(t, exchange_init(&item, .GET), nil)
	defer exchange_destroy(&item)
	testing.expect_value(t, exchange_respond(&item, {status = 200, content_length = -1}), nil)
	big := make([]u8, 64 * 1024 + 1)
	defer delete(big)
	chunk, error := owned.copy_bounded(big, len(big))
	testing.expect(t, error == nil)
	defer owned.destroy(&chunk)
	testing.expect_value(t, exchange_submit(&item, &chunk), Exchange_Submit_Result.Limit_Exceeded)
}

// A 426 carries the Upgrade field the HTTP/1 encoders then require.
@(test)
upgrade_required_response_names_its_protocols :: proc(t: ^testing.T) {
	item: Exchange_Body
	testing.expect_value(t, exchange_init(&item, .GET), nil)
	defer exchange_destroy(&item)
	fields := []http.Header{{"Upgrade", "HTTP/3"}}
	refused := exchange_respond(&item, {status = 400, headers = fields, content_length = 0})
	_, invalid_head := refused.(HTTP_Error)
	testing.expect(t, invalid_head)
	testing.expect_value(t, exchange_respond(&item, {status = 426, headers = fields, content_length = 0}), nil)
}

budget_view :: proc(scope: budget.Scope) -> budget.Snapshot {
	value, error := budget.snapshot(scope)
	assert(error == .None)

	return value
}

metadata_cost :: proc() -> u64 {
	queue, q := budget.allocation_cost(size_of(owned.Chunk), align_of(owned.Chunk))
	leases, l := budget.allocation_cost(size_of(budget.Lease), align_of(budget.Lease))
	assert(q == nil && l == nil)

	return queue + leases
}

managed_exchange :: proc(item: ^Exchange_Body, scope: budget.Scope, allocator: mem.Allocator) {
	config := Exchange_Config {
		chunk_capacity     = 1,
		max_retained_bytes = 256,
		scope              = scope,
	}

	assert(exchange_init(item, .GET, config, allocator) == nil)
	assert(exchange_respond(item, {status = 200, content_length = -1}) == nil)
}

plain_chunk :: proc(size: int) -> owned.Chunk {
	chunk, error := owned.allocate(size, rt.heap_allocator())
	assert(error == nil)
	chunk.data = chunk.data[:1]
	chunk.data[0] = 42

	return chunk
}

shared_backing_admission_cell :: proc(t: ^testing.T, connection_limit: bool) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	overhead := metadata_cost()
	root_limit := u64(100_000) if connection_limit else 2 * overhead + 96
	conn_limit := 2 * overhead + 96 if connection_limit else u64(100_000)
	root, e := budget.create_root({bytes = root_limit, streams = 2}, allocator)
	assert(e == .None)
	conn, c := budget.create_child(root, {bytes = conn_limit, streams = 2})
	assert(c == .None)
	a, ea := budget.create_child(conn, {bytes = overhead + 128, streams = 1})
	assert(ea == .None)
	b, eb := budget.create_child(conn, {bytes = overhead + 128, streams = 1})
	assert(eb == .None)
	first, second: Exchange_Body
	managed_exchange(&first, a, allocator)
	managed_exchange(&second, b, allocator)
	one, two := plain_chunk(64), plain_chunk(64)
	assert(exchange_submit(&first, &one) == .Accepted)
	before := budget_view(root).used
	testing.expect_value(t, before.bytes, 2 * overhead + 64)
	testing.expect_value(t, exchange_submit(&second, &two), .Budget_Rejected)
	testing.expect_value(t, exchange_admission_error(&second), .Limit_Exceeded)
	testing.expect(t, two.allocator.procedure != nil && len(two.storage) == 64)
	testing.expect_value(t, budget_view(root).used, before)
	assert(exchange_finish(&first) == nil)
	testing.expect_value(t, budget_view(root).used, before)
	assert(exchange_release_body(&first))
	assert(exchange_submit(&second, &two) == .Accepted)
	exchange_destroy(&first)
	exchange_destroy(&second)
	testing.expect_value(t, budget_view(root).used, budget.Usage{})
	budget.release_scope(&a)
	budget.release_scope(&b)
	budget.release_scope(&conn)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
global_and_connection_backing_limits_recover_after_actual_release :: proc(t: ^testing.T) {
	shared_backing_admission_cell(t, false)
	shared_backing_admission_cell(t, true)
}

@(test)
stream_admission_is_independent_of_metadata_capacity_and_rolls_back :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100_000, streams = 1})
	assert(e == .None)
	first, rejected: Exchange_Body
	assert(exchange_init(&first, .GET, {chunk_capacity = 8, scope = root}, rt.heap_allocator()) == nil)
	before := budget_view(root).used
	error := exchange_init(&rejected, .GET, {chunk_capacity = 1, scope = root}, rt.heap_allocator())
	testing.expect_value(t, error, Budget_Scope_Error.Limit_Exceeded)
	testing.expect_value(t, budget_view(root).used, before)
	testing.expect_value(t, rejected.state, .Uninitialized)
	exchange_destroy(&first)
	assert(exchange_init(&rejected, .GET, {chunk_capacity = 1, scope = root}, rt.heap_allocator()) == nil)
	exchange_destroy(&rejected)
	testing.expect_value(t, budget_view(root).used, budget.Usage{})
	budget.release_scope(&root)
}

@(test)
charged_rebind_is_exact_and_local_backpressure_preserves_the_source_scope :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100_000, streams = 1})
	assert(e == .None)
	sender, s := budget.create_child(root, {bytes = 100_000})
	assert(s == .None)
	receiver, r := budget.create_child(root, {bytes = 100_000, streams = 1})
	assert(r == .None)
	from, f := budget.create(sender)
	assert(f == nil)
	into, i := budget.create(receiver)
	assert(i == nil)
	item: Exchange_Body
	managed_exchange(&item, receiver, budget.allocator(into))
	first, a := owned.allocate(64, budget.allocator(into))
	assert(a == nil)
	second, b := owned.allocate(64, budget.allocator(from))
	assert(b == nil)
	assert(exchange_submit(&item, &first) == .Accepted)
	before := budget_view(root).used.bytes
	testing.expect_value(t, exchange_submit(&item, &second), .Backpressure)
	old, valid := budget.allocation_scope(second.allocator, raw_data(second.storage))
	assert(valid)
	testing.expect(t, budget.same_scope(old, sender))
	testing.expect_value(t, budget_view(root).used.bytes, before)
	assert(exchange_release_body(&item))
	before = budget_view(root).used.bytes
	assert(exchange_submit(&item, &second) == .Accepted)
	testing.expect_value(t, budget_view(root).used.bytes, before)
	// What stays on sender is from's spare: at most one charge block.
	testing.expect_value(t, budget_view(sender).used.bytes, budget.stats(from).spare_bytes)
	assert(exchange_release_body(&item))
	exchange_destroy(&item)
	budget.binding_release(&from)
	budget.binding_release(&into)
	testing.expect_value(t, budget_view(root).used, budget.Usage{})
	budget.release_scope(&sender)
	budget.release_scope(&receiver)
	budget.release_scope(&root)
}

Reusable :: struct {
	releases: int,
}

return_reusable :: proc(_: []u8, data: rawptr) {
	(cast(^Reusable)data).releases += 1
}

@(test)
custom_reusable_backing_stays_charged_until_the_producer_physically_frees_it :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100_000, streams = 1})
	assert(e == .None)
	binding, created := budget.create(root)
	assert(created == nil)
	allocator := budget.allocator(binding)
	item: Exchange_Body
	managed_exchange(&item, root, allocator)
	storage, allocated := budget.allocate(binding, 64)
	assert(allocated == nil)
	producer := storage
	state: Reusable
	chunk, adopted := owned.take_custom(&storage, 1, return_reusable, &state)
	assert(adopted == nil)
	before := budget_view(root).used
	testing.expect_value(t, exchange_submit(&item, &chunk), .Invalid)
	testing.expect_value(
		t,
		exchange_submit_backing(&item, &chunk, {allocator = allocator, release_frees_storage = true}),
		.Invalid,
	)
	testing.expect_value(t, budget_view(root).used, before)
	assert(exchange_submit_backing(&item, &chunk, {allocator = allocator}) == .Accepted)
	assert(exchange_release_body(&item))
	testing.expect_value(t, state.releases, 1)
	testing.expect_value(t, budget_view(root).used, before)
	exchange_destroy(&item)
	testing.expect(t, budget_view(root).used.bytes > 0)
	delete(producer, allocator)
	testing.expect_value(t, budget_view(root).used.bytes, budget.stats(binding).spare_bytes)
	budget.binding_release(&binding)
	testing.expect_value(t, budget_view(root).used, budget.Usage{})
	budget.release_scope(&root)
}

@(test)
header_budget_rejection_frees_partial_allocations_and_preserves_head_state :: proc(t: ^testing.T) {
	headers, h := budget.allocation_cost(size_of(http.Header), align_of(http.Header))
	strings, s := budget.allocation_cost(4, align_of(u8))
	assert(h == nil && s == nil)
	root, e := budget.create_root({bytes = metadata_cost() + headers + strings - 1, streams = 1})
	assert(e == .None)
	item: Exchange_Body
	assert(exchange_init(&item, .GET, {chunk_capacity = 1, scope = root}, rt.heap_allocator()) == nil)
	before := budget_view(root).used
	binding_before := budget.stats(item._tree.binding)
	fields := []http.Header{{"X", "abc"}}
	error := exchange_respond(&item, {status = 200, headers = fields, content_length = 0})
	_, budget_rejected := error.(Budget_Scope_Error)
	testing.expect(t, budget_rejected)
	// The partial allocation was freed: the Binding holds what it held, and
	// the scope moved only by the Binding's spare, which it keeps charged.
	binding_after := budget.stats(item._tree.binding)
	testing.expect_value(t, binding_after.allocations, binding_before.allocations)
	testing.expect_value(t, binding_after.backing_bytes, binding_before.backing_bytes)
	spare_moved := binding_after.spare_bytes - binding_before.spare_bytes
	after := budget_view(root).used
	testing.expect_value(t, after, budget.Usage{bytes = before.bytes + spare_moved, streams = before.streams})
	testing.expect_value(t, item.state, .Awaiting_Head)
	assert(exchange_respond(&item, {status = 200, content_length = 0}) == nil)
	assert(exchange_finish(&item) == nil)
	assert(exchange_complete(&item) == nil)
	testing.expect_value(t, budget_view(root).used, budget.Usage{})
	exchange_destroy(&item)
	budget.release_scope(&root)
}

@(test)
covered_arena_annotation_avoids_duplicate_backing_charge :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, r := budget.create_root({bytes = 100_000, streams = 1}, allocator)
	assert(r == .None)
	binding, b := budget.create(root, {backing = allocator, metadata_allocator = allocator})
	assert(b == nil)
	storage_allocator := budget.allocator(binding)
	item: Exchange_Body
	managed_exchange(&item, root, storage_allocator)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = storage_allocator,
		array_allocator = storage_allocator,
		block_size = 128,
		out_band_size = 512,
	)
	chunk, allocated := owned.allocate(64, mem.dynamic_arena_allocator(&arena))
	assert(allocated == nil)
	before := budget_view(root).used
	assert(exchange_submit_backing(&item, &chunk, {allocator_scope = root}) == .Accepted)
	testing.expect_value(t, budget_view(root).used, before)
	assert(exchange_release_body(&item))
	testing.expect_value(t, budget_view(root).used, before)
	exchange_destroy(&item)
	testing.expect(t, budget_view(root).used.bytes > 0)
	mem.dynamic_arena_destroy(&arena)
	testing.expect_value(t, budget_view(root).used.bytes, budget.stats(binding).spare_bytes)
	budget.binding_release(&binding)
	testing.expect_value(t, budget_view(root).used, budget.Usage{})
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
uncovered_arena_chunk_rejects_without_consuming_owner_or_releasing_storage :: proc(t: ^testing.T) {
	root, r := budget.create_root({bytes = 100_000, streams = 1})
	assert(r == .None)
	item: Exchange_Body
	managed_exchange(&item, root, rt.heap_allocator())
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = rt.heap_allocator(),
		array_allocator = rt.heap_allocator(),
		block_size = 128,
		out_band_size = 512,
	)
	chunk, allocated := owned.allocate(64, mem.dynamic_arena_allocator(&arena))
	assert(allocated == nil)
	chunk.data[0] = 73
	before := budget_view(root).used
	testing.expect_value(t, exchange_submit(&item, &chunk), .Invalid)
	testing.expect(t, chunk.allocator.procedure != nil && chunk.data[0] == 73)
	testing.expect_value(t, budget_view(root).used, before)
	owned.destroy(&chunk)
	exchange_destroy(&item)
	mem.dynamic_arena_destroy(&arena)
	budget.release_scope(&root)
}

@(test)
sibling_arena_annotation_cannot_move_shared_backing_into_another_operation :: proc(t: ^testing.T) {
	root, r := budget.create_root({bytes = 100_000, streams = 1})
	assert(r == .None)
	source, s := budget.create_child(root, {bytes = 100_000})
	assert(s == .None)
	destination, d := budget.create_child(root, {bytes = 100_000, streams = 1})
	assert(d == .None)
	binding, b := budget.create(source)
	assert(b == nil)
	allocator := budget.allocator(binding)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = allocator,
		array_allocator = allocator,
		block_size = 128,
		out_band_size = 512,
	)
	chunk, allocated := owned.allocate(64, mem.dynamic_arena_allocator(&arena))
	assert(allocated == nil)
	item: Exchange_Body
	managed_exchange(&item, destination, rt.heap_allocator())
	before := budget_view(root).used
	testing.expect_value(t, exchange_submit_backing(&item, &chunk, {allocator_scope = source}), .Invalid)
	testing.expect(t, chunk.allocator.procedure != nil && len(chunk.storage) == 64)
	testing.expect_value(t, budget_view(root).used, before)
	owned.destroy(&chunk)
	exchange_destroy(&item)
	mem.dynamic_arena_destroy(&arena)
	budget.binding_release(&binding)
	budget.release_scope(&source)
	budget.release_scope(&destination)
	budget.release_scope(&root)
}

Query_Poison :: struct {
	queries: int,
}

query_poison :: proc(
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
	if mode == .Query_Features {
		(cast(^Query_Poison)data).queries += 1
	}
	backing := rt.heap_allocator()
	return backing.procedure(backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
normal_backing_admission_does_not_call_allocator_query_callbacks :: proc(t: ^testing.T) {
	root, r := budget.create_root({bytes = 100_000, streams = 1})
	assert(r == .None)
	state: Query_Poison
	chunk, allocated := owned.allocate(64, {query_poison, &state})
	assert(allocated == nil)
	item: Exchange_Body
	managed_exchange(&item, root, rt.heap_allocator())
	// Compile and execute through the exact legacy two-argument procedure type.
	legacy: proc(_: ^Exchange_Body, _: ^owned.Chunk) -> Exchange_Submit_Result = exchange_submit
	assert(legacy(&item, &chunk) == .Accepted)
	exchange_destroy(&item)
	testing.expect_value(t, state.queries, 0)
	testing.expect_value(t, budget_view(root).used, budget.Usage{})
	budget.release_scope(&root)
}

Physical :: struct {
	scope: budget.Scope,
	item:  ^Exchange_Body,
	calls: int,
}

physical_free :: proc(storage: []u8, data: rawptr) {
	state := cast(^Physical)data
	state.calls += 1
	assert(budget_view(state.scope).used.bytes >= u64(len(storage)))
	delete(storage, rt.heap_allocator())
	exchange_destroy(state.item)
	// Queue metadata and stream are gone, but this detached charge must still
	// protect the real callback lifetime until it returns to release_body.
	assert(budget_view(state.scope).used.bytes == u64(len(storage)))
}

@(test)
external_physical_free_reentry_keeps_charge_through_callback_return :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100_000, streams = 1})
	assert(e == .None)
	item: Exchange_Body
	managed_exchange(&item, root, rt.heap_allocator())
	state := Physical {
		scope = root,
		item  = &item,
	}

	storage := make([]u8, 64, rt.heap_allocator())
	chunk, adopted := owned.take_custom(&storage, 1, physical_free, &state)
	assert(adopted == nil)
	assert(exchange_submit_backing(&item, &chunk, {release_frees_storage = true}) == .Accepted)
	testing.expect(t, chunk.release == nil && chunk.data == nil)
	assert(exchange_release_body(&item))
	testing.expect_value(t, state.calls, 1)
	testing.expect_value(t, budget_view(root).used, budget.Usage{})
	exchange_destroy(&item)
	budget.release_scope(&root)
}

Metadata_Reentry :: struct {
	item_allocator: mem.Allocator,
	free_item:      bool,
	backing:        mem.Allocator,
	item:           ^Exchange_Body,
	input:          ^owned.Chunk,
	armed:          bool,
	calls:          int,
}

metadata_reentry :: proc(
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
	state := cast(^Metadata_Reentry)data
	if mode == .Free && state.armed {
		state.armed = false
		state.calls += 1
		assert(state.input.data == nil && state.input.allocator.procedure == nil)
		exchange_destroy(state.item)

		if state.free_item {
			free(state.item, state.item_allocator)
			state.item = nil
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
last_old_scope_release_can_destroy_the_accepted_exchange_after_source_move :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	callback := Metadata_Reentry {
		backing = allocator,
	}

	root, e := budget.create_root({bytes = 100_000, streams = 1}, {metadata_reentry, &callback})
	assert(e == .None)
	old, o := budget.create_child(root, {bytes = 100_000})
	assert(o == .None)
	destination, d := budget.create_child(root, {bytes = 100_000, streams = 1})
	assert(d == .None)
	binding, created := budget.create(root, {backing = allocator, metadata_allocator = allocator})
	assert(created == nil)
	bytes, allocated := budget.allocate(binding, 64)
	assert(allocated == nil)
	assert(budget.rebind_allocation(budget.allocator(binding), raw_data(bytes), old) == nil)
	budget.release_scope(&old) // Allocation lease is now the old node's sole owner.
	chunk, adopted := owned.take_slice(&bytes, budget.allocator(binding))
	assert(adopted == nil)
	item := new(Exchange_Body, allocator)
	managed_exchange(item, destination, allocator)
	callback.item, callback.input, callback.armed = item, &chunk, true
	callback.free_item, callback.item_allocator = true, allocator
	assert(exchange_submit(item, &chunk) == .Accepted)
	testing.expect_value(t, callback.calls, 1)
	testing.expect_value(t, callback.item, nil)
	testing.expect_value(t, budget_view(root).used.bytes, budget.stats(binding).spare_bytes)
	budget.binding_release(&binding)
	testing.expect_value(t, budget_view(root).used, budget.Usage{})
	budget.release_scope(&destination)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
foreign_root_rejection_preserves_allocation_owner_and_original_accounting :: proc(t: ^testing.T) {
	root, r := budget.create_root({bytes = 100_000, streams = 1})
	assert(r == .None)
	other, o := budget.create_root({bytes = 100_000})
	assert(o == .None)
	binding, created := budget.create(other)
	assert(created == nil)
	chunk, allocated := owned.allocate(64, budget.allocator(binding))
	assert(allocated == nil)
	item: Exchange_Body
	managed_exchange(&item, root, rt.heap_allocator())
	before := budget_view(other).used
	testing.expect_value(t, exchange_submit(&item, &chunk), .Budget_Rejected)
	testing.expect_value(t, exchange_admission_error(&item), .Foreign_Root)
	testing.expect(t, chunk.data != nil)
	testing.expect_value(t, budget_view(other).used, before)
	owned.destroy(&chunk)
	exchange_destroy(&item)
	budget.binding_release(&binding)
	budget.release_scope(&other)
	budget.release_scope(&root)
}

Fail_Backing :: struct {
	backing: mem.Allocator,
	reject:  bool,
}

reject_backing :: proc(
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
	state := cast(^Fail_Backing)data
	if size > 0 && state.reject && (mode == .Alloc || mode == .Alloc_Non_Zeroed) {
		return nil, .Out_Of_Memory
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
backing_oom_is_distinct_from_budget_rejection_and_head_can_retry :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, r := budget.create_root({bytes = 100_000, streams = 1}, allocator)
	assert(r == .None)
	state := Fail_Backing {
		backing = allocator,
	}

	binding, b := budget.create(root, {backing = {reject_backing, &state}, metadata_allocator = allocator})
	assert(b == nil)
	item: Exchange_Body
	assert(exchange_init(&item, .GET, {chunk_capacity = 1, scope = root}, budget.allocator(binding)) == nil)
	before := budget_view(root).used
	state.reject = true
	fields := []http.Header{{"X", "abc"}}
	error := exchange_respond(&item, {status = 200, headers = fields, content_length = 0})
	testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, budget_view(root).used, before)
	testing.expect_value(t, budget_view(root).rejected, u64(0))
	state.reject = false
	assert(exchange_respond(&item, {status = 200, headers = fields, content_length = 0}) == nil)
	exchange_destroy(&item)
	budget.binding_release(&binding)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
failed_init_releases_stream_and_matching_binding_owners :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, r := budget.create_root({streams = 1}, allocator)
	assert(r == .None)
	binding, b := budget.create(root, {backing = allocator, metadata_allocator = allocator})
	assert(b == nil)
	item: Exchange_Body
	error := exchange_init(&item, .GET, {chunk_capacity = 1, scope = root}, budget.allocator(binding))
	_, budget_rejected := error.(Budget_Scope_Error)
	testing.expect(t, budget_rejected)
	testing.expect_value(t, item.state, .Uninitialized)
	testing.expect_value(t, budget_view(root).used, budget.Usage{})
	testing.expect_value(t, budget.stats(binding).allocations, u64(0))
	budget.binding_release(&binding)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
managed_empty_chunk_needs_no_backing_charge_and_keeps_normal_queue_semantics :: proc(t: ^testing.T) {
	root, r := budget.create_root({bytes = 100_000, streams = 1})
	assert(r == .None)
	binding, b := budget.create(root)
	assert(b == nil)
	item: Exchange_Body
	managed_exchange(&item, root, rt.heap_allocator())
	chunk, allocated := owned.allocate(0, budget.allocator(binding))
	assert(allocated == nil)
	budget.binding_release(&binding) // Empty owner retains no allocation/header references.
	before := budget_view(root).used
	live_binding, live := budget.create(root)
	assert(live == nil)
	truncated, allocated_live := owned.allocate(64, budget.allocator(live_binding))
	assert(allocated_live == nil)
	whole := truncated.storage
	truncated.data, truncated.storage = truncated.data[:0], truncated.storage[:0]
	testing.expect_value(t, exchange_submit(&item, &truncated), .Invalid)
	truncated.storage = whole
	owned.destroy(&truncated)
	budget.binding_release(&live_binding)
	assert(exchange_submit(&item, &chunk) == .Accepted)
	testing.expect_value(t, budget_view(root).used, before)
	assert(exchange_release_body(&item))
	exchange_destroy(&item)
	budget.binding_release(&binding)
	budget.release_scope(&root)
}

@(test)
exchange_lifetime_survives_original_scope_owner_release :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, r := budget.create_root({bytes = 100_000, streams = 1}, allocator)
	assert(r == .None)
	item: Exchange_Body
	managed_exchange(&item, root, allocator)
	chunk := plain_chunk(64)
	assert(exchange_submit(&item, &chunk) == .Accepted)
	borrowed := root // The committed stream/charge owners keep this borrow valid.
	budget.release_scope(&root)
	assert(exchange_finish(&item) == nil)
	testing.expect(t, budget_view(borrowed).used.bytes >= 64)
	assert(exchange_release_body(&item))
	assert(exchange_complete(&item) == nil)
	exchange_destroy(&item)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
managed_cancel_failure_and_length_mismatch_release_retained_bytes_and_stream :: proc(t: ^testing.T) {
	for mode in 0 ..< 3 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		allocator := mem.tracking_allocator(&track)
		root, r := budget.create_root({bytes = 100_000, streams = 1}, allocator)
		assert(r == .None)
		item: Exchange_Body
		assert(exchange_init(&item, .GET, {chunk_capacity = 1, scope = root}, allocator) == nil)
		assert(exchange_respond(&item, {status = 200, content_length = 2}) == nil)
		chunk, allocated := owned.allocate(64, allocator)
		assert(allocated == nil)
		chunk.data = chunk.data[:1]
		assert(exchange_submit(&item, &chunk) == .Accepted)

		if mode == 0 {
			assert(exchange_cancel(&item))
		} else if mode == 1 {
			assert(exchange_fail(&item, .Invalid_Content_Length))
		} else {
			testing.expect_value(t, exchange_finish(&item), HTTP_Error.Invalid_Content_Length)
		}

		testing.expect_value(t, budget_view(root).used, budget.Usage{})
		exchange_destroy(&item)
		exchange_destroy(&item)
		budget.release_scope(&root)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
take_body_moves_the_front_chunk_and_return_body_puts_it_back :: proc(t: ^testing.T) {
	item: Exchange_Body
	testing.expect_value(t, exchange_init(&item, .GET, {chunk_capacity = 2}), nil)
	defer exchange_destroy(&item)
	taken: owned.Chunk
	_, none := exchange_take_body(&item, &taken)
	testing.expect(t, !none, "nothing to take before the head")
	testing.expect_value(t, exchange_respond(&item, {status = 200, content_length = -1}), nil)
	a, b: Slot
	first, second := chunk_from(&a, "abc"), chunk_from(&b, "de")
	testing.expect_value(t, exchange_submit(&item, &first), .Accepted)
	testing.expect_value(t, exchange_submit(&item, &second), .Accepted)
	front, waits := exchange_body_chunk(&item)
	testing.expect(t, waits && string(front.data) == "abc")
	charge, ok := exchange_take_body(&item, &taken)
	testing.expect(t, ok && string(taken.data) == "abc" && a.releases == 0)
	data, _ := exchange_body(&item)
	testing.expect_value(t, string(data), "de")
	exchange_return_body(&item, &taken, charge)
	testing.expect(t, !owned.valid(&taken))
	data, _ = exchange_body(&item)
	testing.expect_value(t, string(data), "abc")
	charge, ok = exchange_take_body(&item, &taken)
	testing.expect(t, ok)
	budget.release(&charge)
	// The taker owns it now: the exchange neither releases nor counts it.
	testing.expect_value(t, exchange_finish(&item), nil)
	wire := make([dynamic]u8)
	defer delete(wire)
	write_body(t, &item, &wire)
	testing.expect_value(t, string(wire[:]), "de")
	testing.expect_value(t, exchange_complete(&item), nil)
	testing.expect(t, a.releases == 0 && b.releases == 1)
	owned.destroy(&taken)
	testing.expect_value(t, a.releases, 1)
}

exchange_test_note :: proc(user: rawptr) {
	(cast(^int)user)^ += 1
}

// The notify hears each move the producer makes (its head, an accepted
// chunk, its finish, a cancel or a failure) and none of the consumer's own
// (releasing or taking a chunk, completing). A refused chunk is no move; nil
// stops it, and exchange_destroy clears it.
@(test)
exchange_notify_hears_the_producer :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	calls := 0
	x: Exchange_Body
	testing.expect_value(t, exchange_init(&x, .GET, {}, heap), nil)
	exchange_notify_set(&x, exchange_test_note, &calls)
	testing.expect_value(t, exchange_respond(&x, {status = 200, content_length = 4}), nil)
	testing.expect_value(t, calls, 1)
	body := [2]u8{'o', 'k'}
	chunk, made := owned.copy_bounded(body[:], 2, heap)
	assert(made == nil)
	testing.expect_value(t, exchange_submit(&x, &chunk), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, calls, 2)
	large := [8]u8{}
	refused, copied := owned.copy_bounded(large[:], len(large), heap)
	assert(copied == nil)
	testing.expect_value(t, exchange_submit(&x, &refused), Exchange_Submit_Result.Length_Exceeded)
	owned.destroy(&refused)
	testing.expect_value(t, calls, 2)
	testing.expect(t, exchange_release_body(&x))
	testing.expect_value(t, calls, 2)
	chunk, made = owned.copy_bounded(body[:], 2, heap)
	assert(made == nil)
	testing.expect_value(t, exchange_submit(&x, &chunk), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, exchange_finish(&x), nil)
	testing.expect_value(t, calls, 4)
	for exchange_release_body(&x) {}
	testing.expect_value(t, exchange_complete(&x), nil)
	testing.expect_value(t, calls, 4)
	exchange_destroy(&x)
	testing.expect(t, x._notify == nil, "destroy left the notify set")

	for fail in ([]bool{false, true}) {
		calls = 0
		y: Exchange_Body
		testing.expect_value(t, exchange_init(&y, .GET, {}, heap), nil)
		exchange_notify_set(&y, exchange_test_note, &calls)
		testing.expect_value(t, exchange_respond(&y, {status = 200, content_length = -1}), nil)
		if fail {
			testing.expect(t, exchange_fail(&y, .Capacity))
		} else {
			testing.expect(t, exchange_cancel(&y))
		}
		testing.expect_value(t, calls, 2)
		exchange_notify_set(&y, nil, nil)
		testing.expect(t, !exchange_cancel(&y))
		testing.expect_value(t, calls, 2)
		exchange_destroy(&y)
	}
}

exchange_test_count :: proc(user: rawptr) {
	(cast(^int)user)^ += 1
}

// The ways a producer's call can end with the exchange torn down under it:
// the old scope of a submitted chunk released last (submit), or the
// exchange's own storage released last after the test let go of its scope
// (cancel, fail, and finish through fail).
Exchange_Teardown :: enum {
	Submit,
	Cancel,
	Fail,
	Finish,
}

// The producer's notify runs while the exchange is still whole, before any
// release whose callbacks may destroy it: a teardown that destroys the
// exchange in place (exchange_destroy zeroes it, the memory stays) leaves the
// notify cleared, so a notify that ran after it would never be heard. Fails
// without the order whether or not the sanitizer runs.
@(test)
exchange_notify_runs_before_a_release_that_destroys_the_exchange :: proc(t: ^testing.T) {
	for teardown in Exchange_Teardown {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		allocator := mem.tracking_allocator(&track)
		callback := Metadata_Reentry {
			backing = allocator,
		}
		root, e := budget.create_root({bytes = 100_000, streams = 1}, {metadata_reentry, &callback})
		assert(e == .None)
		destination, d := budget.create_child(root, {bytes = 100_000, streams = 1})
		assert(d == .None)
		binding, created := budget.create(root, {backing = allocator, metadata_allocator = allocator})
		assert(created == nil)
		item := new(Exchange_Body, allocator)
		empty: owned.Chunk
		calls := 0

		if teardown == .Submit {
			old, o := budget.create_child(root, {bytes = 100_000})
			assert(o == .None)
			bytes, allocated := budget.allocate(binding, 64)
			assert(allocated == nil)
			assert(budget.rebind_allocation(budget.allocator(binding), raw_data(bytes), old) == nil)
			budget.release_scope(&old)
			chunk, adopted := owned.take_slice(&bytes, budget.allocator(binding))
			assert(adopted == nil)
			managed_exchange(item, destination, allocator)
			exchange_notify_set(item, exchange_test_count, &calls)
			callback.item, callback.input, callback.armed = item, &chunk, true
			testing.expect_value(t, exchange_submit(item, &chunk), Exchange_Submit_Result.Accepted)
		} else {
			config := Exchange_Config {
				chunk_capacity     = 1,
				max_retained_bytes = 256,
				scope              = destination,
			}
			assert(exchange_init(item, .GET, config, allocator) == nil)
			length := i64(-1) if teardown != .Finish else 8
			assert(exchange_respond(item, {status = 200, content_length = length}) == nil)
			chunk := plain_chunk(16)
			assert(exchange_submit(item, &chunk) == .Accepted)
			exchange_notify_set(item, exchange_test_count, &calls)
			// The exchange holds the last reference to its scope now.
			budget.release_scope(&destination)
			callback.item, callback.input, callback.armed = item, &empty, true
			switch teardown {
			case .Cancel:
				testing.expect(t, exchange_cancel(item))
			case .Fail:
				testing.expect(t, exchange_fail(item, .Capacity))
			case .Finish:
				// One octet of eight: the finish fails the exchange.
				testing.expect(t, exchange_finish(item) != nil)
			case .Submit:
			}
		}

		testing.expectf(t, callback.calls == 1, "%v: the release did not destroy the exchange", teardown)
		testing.expectf(t, calls == 1, "%v: the notify ran after the exchange was destroyed (%d calls)", teardown, calls)
		exchange_destroy(item)
		free(item, allocator)
		budget.binding_release(&binding)
		if teardown == .Submit {
			budget.release_scope(&destination)
		}
		budget.release_scope(&root)
		mem.tracking_allocator_destroy(&track)
	}
}
