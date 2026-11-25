package tests

import exchange "shared:async/http/exchange"
import http "shared:async/http"
import v1 "shared:async/http/v1"
import "core:mem"
import owned "shared:async/mem/owned"
import "core:strings"
import "core:testing"

Slot :: struct {
	storage:  [8]u8,
	releases: int,
	reenter:  ^exchange.Exchange,
}
release_slot :: proc(storage: []u8, data: rawptr) {
	slot := cast(^Slot)data
	assert(raw_data(storage) == &slot.storage[0])
	slot.releases += 1

	if slot.reenter != nil {
		assert(slot.reenter._allocator.procedure == nil, "terminal owner retains backing allocator")
		exchange.destroy(slot.reenter)
	}
}
chunk_from :: proc(slot: ^Slot, payload: string) -> owned.Chunk {
	copy(slot.storage[:], payload)
	storage := slot.storage[:len(payload)]
	chunk, error := owned.take_custom(&storage, len(payload), release_slot, slot)
	assert(error.kind == .None)

	return chunk
}
write_head :: proc(t: ^testing.T, item: ^exchange.Exchange, wire: ^[dynamic]u8) {
	head, ready := exchange.head(item)
	testing.expect(t, ready)
	buffer: [http.MAX_HEADER_SIZE]u8
	n, error := v1.response_head_encode(buffer[:], head, item.request_method)
	testing.expect_value(t, error.kind, .None)
	append(wire, ..buffer[:n])
}
write_body :: proc(t: ^testing.T, item: ^exchange.Exchange, wire: ^[dynamic]u8) {
	data, ready := exchange.body(item)
	testing.expect(t, ready)
	append(wire, ..data)
	testing.expect(t, exchange.release_body(item))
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
	item: exchange.Exchange
	testing.expect_value(
		t,
		exchange.init(&item, .GET, {chunk_capacity = 1, max_retained_bytes = 16}, allocator).kind,
		.None,
	)
	defer exchange.destroy(&item)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	alive := true

	defer if alive {
		mem.dynamic_arena_destroy(&arena)
	}

	request_allocator := mem.dynamic_arena_allocator(&arena)
	headers := make([]http.Header, 1, request_allocator)
	headers[0] = {strings.clone("Content-Type", request_allocator), strings.clone("text/plain", request_allocator)}
	testing.expect_value(t, exchange.respond(&item, {status = 200, headers = headers, content_length = 5}).kind, .None)
	payload := []u8{'a', 's', 's', 'e', 't'}
	chunk, copy_error := owned.copy_bounded(payload, 16, allocator)
	testing.expect_value(t, copy_error.kind, .None)
	testing.expect_value(t, exchange.submit(&item, &chunk), .Accepted)
	// Neither original response header table/strings nor request arena survives.
	mem.dynamic_arena_destroy(&arena)
	alive = false
	head, ready := exchange.head(&item)
	testing.expect(t, ready && head.headers[0].name == "Content-Type" && head.headers[0].value == "text/plain")
	testing.expect_value(t, exchange.finish(&item).kind, .None)
	testing.expect_value(t, exchange.complete(&item).kind, .Pending_Body)
	testing.expect(t, exchange.retained_bytes(&item) == 5 && item.state == .Finishing)
	wire := make([dynamic]u8)
	defer delete(wire)
	write_head(t, &item, &wire)
	write_body(t, &item, &wire)
	testing.expect_value(t, exchange.complete(&item).kind, .None)
	testing.expect_value(t, item.state, .Complete)
	testing.expect_value(t, tracker.current_memory_allocated, 0)
	decoded, consumed, error := v1.response_header_decode(wire[:])
	testing.expect(t, error.kind == .None && decoded.status == 200 && decoded.content_length == 5)
	testing.expect_value(t, string(wire[consumed:]), "asset")
}

@(test)
streaming_backpressure_retains_chunks_until_driver_final_use :: proc(t: ^testing.T) {
	item: exchange.Exchange
	testing.expect_value(
		t,
		exchange.init(&item, .GET, {chunk_capacity = 1, max_retained_bytes = 3, max_body_bytes = 6}).kind,
		.None,
	)
	defer exchange.destroy(&item)
	testing.expect_value(t, exchange.respond(&item, {status = 200, content_length = -1}).kind, .None)
	a, b: Slot
	first, second := chunk_from(&a, "abc"), chunk_from(&b, "def")
	defer owned.destroy(&first)
	defer owned.destroy(&second)
	testing.expect_value(t, exchange.submit(&item, &first), .Accepted)
	testing.expect_value(t, exchange.submit(&item, &second), .Backpressure)
	testing.expect(t, owned.valid(&second) && b.releases == 0)
	wire := make([dynamic]u8)
	defer delete(wire)
	write_head(t, &item, &wire)
	// Delayed completion/loss does not release the front just because it was
	// inspected or copied to packet storage. Driver explicitly releases later.
	for _ in 0 ..< 3 {
		data, ok := exchange.body(&item)
		testing.expect(t, ok && string(data) == "abc" && a.releases == 0)
	}

	write_body(t, &item, &wire)
	testing.expect_value(t, a.releases, 1)
	testing.expect_value(t, exchange.submit(&item, &second), .Accepted)
	testing.expect_value(t, exchange.finish(&item).kind, .None)
	testing.expect_value(t, exchange.complete(&item).kind, .Pending_Body)
	write_body(t, &item, &wire)
	testing.expect_value(t, exchange.complete(&item).kind, .None)
	testing.expect(t, b.releases == 1 && item.produced_bytes == 6)
	head, n, error := v1.response_header_decode(wire[:])
	testing.expect(t, error.kind == .None && head.framing == .EOF && string(wire[n:]) == "abcdef")
}

@(test)
fake_multiplexed_driver_isolates_reset_of_one_exchange :: proc(t: ^testing.T) {
	// The fake host owns this table. Neither the exchange nor HTTP/1 packages
	// allocate or know about connection-level stream tables/protocol flags.
	streams: [2]exchange.Exchange
	slots: [2]Slot

	for &stream, index in streams {
		testing.expect_value(t, exchange.init(&stream, .GET, {chunk_capacity = 1, max_retained_bytes = 4}).kind, .None)
		testing.expect_value(t, exchange.respond(&stream, {status = 200, content_length = 4}).kind, .None)
		chunk := chunk_from(&slots[index], "body")
		testing.expect_value(t, exchange.submit(&stream, &chunk), .Accepted)
		testing.expect_value(t, exchange.finish(&stream).kind, .None)
	}

	defer for &stream in streams {
		exchange.destroy(&stream)
	}

	testing.expect(t, exchange.cancel(&streams[0]))
	testing.expect(t, streams[0].state == .Cancelled && slots[0].releases == 1)
	testing.expect(t, streams[1].state == .Finishing && slots[1].releases == 0)
	first_ready_head, first_ready := exchange.head(&streams[0])
	testing.expect(t, !first_ready && first_ready_head.headers == nil)
	head, head_ready := exchange.head(&streams[1])
	bytes, body_ready := exchange.body(&streams[1])
	testing.expect(t, head_ready && body_ready && head.status == 200 && string(bytes) == "body")
	testing.expect(t, exchange.release_body(&streams[1]))
	testing.expect_value(t, exchange.complete(&streams[1]).kind, .None)
	testing.expect(t, slots[0].releases == 1 && slots[1].releases == 1)
	testing.expect(t, !exchange.cancel(&streams[0]) && !exchange.fail(&streams[1], {kind = .IO_Failed}))
}

@(test)
head_and_status_body_rules_are_version_independent :: proc(t: ^testing.T) {
	for sample in ([]struct {
			method: http.Method,
			status: int,
			length: i64,
		}{{.HEAD, 200, 1000}, {.GET, 304, 1000}, {.GET, 204, 0}}) {
		item: exchange.Exchange
		testing.expect_value(t, exchange.init(&item, sample.method, {max_body_bytes = 4}).kind, .None)
		defer exchange.destroy(&item)
		testing.expect_value(
			t,
			exchange.respond(&item, {status = sample.status, content_length = sample.length}).kind,
			.None,
		)
		slot: Slot
		chunk := chunk_from(&slot, "body")
		testing.expect_value(t, exchange.submit(&item, &chunk), .Body_Forbidden)
		testing.expect(t, owned.valid(&chunk) && slot.releases == 0)
		owned.destroy(&chunk)
		wire := make([dynamic]u8)
		defer delete(wire)
		write_head(t, &item, &wire)
		testing.expect_value(t, exchange.finish(&item).kind, .None)
		testing.expect_value(t, exchange.complete(&item).kind, .None)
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
		error.kind == .None &&
		!strings.contains(string(buffer[:n]), "Content-Length:") &&
		!strings.contains(string(buffer[:n]), "Transfer-Encoding:"),
	)
}

@(test)
length_mismatch_and_failure_release_without_implying_delivery :: proc(t: ^testing.T) {
	item: exchange.Exchange
	testing.expect_value(t, exchange.init(&item, .POST, {chunk_capacity = 1, max_retained_bytes = 4}).kind, .None)
	defer exchange.destroy(&item)
	testing.expect_value(t, exchange.respond(&item, {status = 200, content_length = 4}).kind, .None)
	slot: Slot
	chunk := chunk_from(&slot, "abc")
	testing.expect_value(t, exchange.submit(&item, &chunk), .Accepted)
	testing.expect_value(t, exchange.finish(&item).kind, .Length_Mismatch)
	testing.expect(t, item.state == .Failed && item.failure.kind == .Invalid_Content_Length && slot.releases == 1)
	testing.expect(t, !exchange.cancel(&item) && !exchange.fail(&item, {kind = .IO_Failed}))
	late := chunk_from(&slot, "late")
	testing.expect_value(t, exchange.submit(&item, &late), .Closed)
	testing.expect(t, owned.valid(&late))
	owned.destroy(&late)
}

@(test)
rejected_length_and_total_limits_preserve_producer_owner :: proc(t: ^testing.T) {
	for declared in ([]i64{2, -1}) {
		item: exchange.Exchange
		testing.expect_value(t, exchange.init(&item, .GET, {max_body_bytes = 3}).kind, .None)
		defer exchange.destroy(&item)
		testing.expect_value(t, exchange.respond(&item, {status = 200, content_length = declared}).kind, .None)
		slot: Slot
		chunk := chunk_from(&slot, "four")
		defer owned.destroy(&chunk)
		testing.expect_value(t, exchange.submit(&item, &chunk), .Limit_Exceeded)
		testing.expect(t, owned.valid(&chunk) && item.produced_bytes == 0 && slot.releases == 0)

		if declared == 2 {
			chunk.data = chunk.data[:3]
			testing.expect_value(t, exchange.submit(&item, &chunk), .Length_Exceeded)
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

		item: exchange.Exchange
		init_error := exchange.init(&item, .GET, {}, allocator)

		if fail_at == 1 {
			testing.expect(t, init_error.kind == .Allocation_Failed && item.state == .Uninitialized)
			testing.expect_value(t, tracker.current_memory_allocated, 0)
			continue
		}

		testing.expect_value(t, init_error.kind, .None)
		baseline := tracker.current_memory_allocated
		headers := []http.Header{{"X-Fixture", "value"}}
		error := exchange.respond(&item, {status = 200, headers = headers, content_length = 0})
		testing.expect_value(t, error.kind, .Allocation_Failed)
		testing.expect(t, item.state == .Awaiting_Head && item.response_status == 0)
		testing.expect_value(t, tracker.current_memory_allocated, baseline)
		exchange.destroy(&item)
		testing.expect_value(t, tracker.current_memory_allocated, 0)
	}

	item: exchange.Exchange
	testing.expect_value(t, exchange.init(&item, .GET, {max_header_bytes = 12}).kind, .None)
	defer exchange.destroy(&item)

	for header in ([]http.Header {
			{"Content-Length", "0"},
			{"connection", "close"},
			{"Transfer-Encoding", "chunked"},
			{"Bad\r\nName", "x"},
			{"X-Fixture", "way-too-long"},
		}) {
		list := []http.Header{header}
		error := exchange.respond(&item, {status = 200, headers = list, content_length = 0})
		testing.expect(t, error.kind == .Invalid_Head && item.state == .Awaiting_Head)
	}

	testing.expect_value(t, exchange.respond(&item, {status = 100, content_length = 0}).kind, .Invalid_Head)
	testing.expect_value(t, exchange.respond(&item, {status = 204, content_length = 4}).kind, .Invalid_Head)
}

@(test)
terminal_teardown_detaches_owners_before_reentrant_callbacks :: proc(t: ^testing.T) {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	item: exchange.Exchange
	testing.expect_value(t, exchange.init(&item, .GET, {}, mem.tracking_allocator(&tracker)).kind, .None)
	headers := []http.Header{{"X-Fixture", "retained"}}
	testing.expect_value(t, exchange.respond(&item, {status = 200, headers = headers, content_length = 4}).kind, .None)
	slot := Slot {
		reenter = &item,
	}

	chunk := chunk_from(&slot, "body")
	testing.expect_value(t, exchange.submit(&item, &chunk), .Accepted)
	testing.expect(t, exchange.cancel(&item))
	testing.expect(t, item.state == .Uninitialized && slot.releases == 1)
	testing.expect_value(t, tracker.current_memory_allocated, 0)
	exchange.destroy(&item)
	testing.expect_value(t, slot.releases, 1)
}

@(test)
v1_encoder_rejects_short_or_aliasing_buffers_before_writing :: proc(t: ^testing.T) {
	buffer: [512]u8
	buffer[0] = 's'
	_, short := v1.response_head_encode(buffer[:1], {status = 200, content_length = 0})
	testing.expect(t, short.kind == .Destination_Undersized && buffer[0] == 's')
	copy(buffer[:], "Valid")
	headers := []http.Header{{string(buffer[:5]), "yes"}}
	_, alias := v1.response_head_encode(buffer[:], {status = 200, headers = headers, content_length = 0})
	testing.expect(t, alias.kind == .Overlapping_Buffers && string(buffer[:5]) == "Valid")
	_, status := v1.response_head_encode(buffer[:], {status = 600, content_length = 0})
	testing.expect_value(t, status.kind, .Invalid_Status)
}

@(test)
zero_payload_still_requires_explicit_final_use_release :: proc(t: ^testing.T) {
	item: exchange.Exchange
	testing.expect_value(t, exchange.init(&item, .GET, {}).kind, .None)
	defer exchange.destroy(&item)
	testing.expect_value(t, exchange.respond(&item, {status = 200, content_length = 0}).kind, .None)
	chunk, error := owned.allocate(0)
	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, exchange.submit(&item, &chunk), .Accepted)
	testing.expect_value(t, exchange.retained_bytes(&item), 0)
	testing.expect_value(t, exchange.complete(&item).kind, .Invalid_State)
	testing.expect_value(t, exchange.finish(&item).kind, .None)
	testing.expect_value(t, exchange.complete(&item).kind, .Pending_Body)
	data, ready := exchange.body(&item)
	testing.expect(t, ready && len(data) == 0)
	testing.expect(t, exchange.release_body(&item))
	testing.expect_value(t, exchange.complete(&item).kind, .None)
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

		item: exchange.Exchange
		testing.expect_value(
			t,
			exchange.init(&item, .GET, {}, {procedure = fail_allocate, data = &failure}).kind,
			.None,
		)
		baseline := tracker.current_memory_allocated
		headers := []http.Header{{"X-Fixture", "value"}}
		error := exchange.respond(&item, {status = 200, headers = headers, content_length = 0})
		testing.expect(t, error.kind == .Allocation_Failed && error.allocation == .Out_Of_Memory)
		testing.expect(t, item.state == .Awaiting_Head && item.response_status == 0)
		testing.expect_value(t, tracker.current_memory_allocated, baseline)
		exchange.destroy(&item)
		testing.expect_value(t, tracker.current_memory_allocated, 0)
	}
}

// A chunk larger than the queue ever retains can never be admitted: it is
// refused, not answered with a backpressure that no draining would lift.
@(test)
oversized_chunk_is_refused_not_backpressured :: proc(t: ^testing.T) {
	item: exchange.Exchange
	testing.expect_value(t, exchange.init(&item, .GET).kind, exchange.Error_Kind.None)
	defer exchange.destroy(&item)
	testing.expect_value(t, exchange.respond(&item, {status = 200, content_length = -1}).kind, exchange.Error_Kind.None)
	big := make([]u8, 64 * 1024 + 1)
	defer delete(big)
	chunk, error := owned.copy_bounded(big, len(big))
	testing.expect(t, error.kind == .None)
	defer owned.destroy(&chunk)
	testing.expect_value(t, exchange.submit(&item, &chunk), exchange.Submit_Result.Limit_Exceeded)
}

// A 426 carries the Upgrade field the HTTP/1 encoders then require.
@(test)
upgrade_required_response_names_its_protocols :: proc(t: ^testing.T) {
	item: exchange.Exchange
	testing.expect_value(t, exchange.init(&item, .GET).kind, exchange.Error_Kind.None)
	defer exchange.destroy(&item)
	fields := []http.Header{{"Upgrade", "HTTP/3"}}
	refused := exchange.respond(&item, {status = 400, headers = fields, content_length = 0})
	testing.expect_value(t, refused.kind, exchange.Error_Kind.Invalid_Head)
	testing.expect_value(t, exchange.respond(&item, {status = 426, headers = fields, content_length = 0}).kind, exchange.Error_Kind.None)
}
