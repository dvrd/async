package async

import "base:sanitizer"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "budget"
import "http/hpack"
import http2 "http/v2"
import http3 "http/v3"
import "quic"
import rt "runtime"

H1_ONLY :: bit_set[Protocol]{.HTTP1}

memory_shape :: proc(
	workers: int,
	protocols: bit_set[Protocol],
	request_bytes := SERVER_DEFAULT_REQUEST_BYTES,
) -> Server_Memory_Shape {
	return { workers = workers, request_bytes = request_bytes, protocols = protocols }
}

@(test)
server_memory_plan_shares_the_limit :: proc(t: ^testing.T) {
	limit := i64(1 << 30)
	plan := server_memory_plan(limit, memory_shape(4, H1_ONLY))
	rest := limit - 4 * SERVER_WORKER_FIXED_BYTES
	request := rest / 100 * SERVER_REQUEST_SHARE_PERCENT
	large := request / 100 * SERVER_LARGE_SHARE_PERCENT
	blocks := plan.specs[SERVER_POOL_REQUEST_BLOCK]
	slots := plan.specs[SERVER_POOL_REQUEST_LARGE]
	testing.expect_value(t, plan.shortfall_bytes, i64(0))
	testing.expect_value(t, plan.limit_bytes, limit)
	testing.expect_value(t, blocks.name, "request.block")
	testing.expect_value(t, blocks.stride, REQUEST_BLOCK_BYTES)
	testing.expect_value(t, blocks.count, int((request - large) / REQUEST_BLOCK_BYTES))
	testing.expect(t, blocks.sharded, "sharded")
	testing.expect_value(t, slots.name, "request.large")
	testing.expect_value(t, slots.stride, SERVER_DEFAULT_REQUEST_BYTES)
	testing.expect_value(t, slots.count, int(large / SERVER_DEFAULT_REQUEST_BYTES))
	carved, valid := budget.memory_plan_carved_bytes({specs = plan.specs[:SERVER_POOL_REQUEST_LARGE + 1]})
	testing.expect(t, valid, "laid out")
	testing.expect(t, carved <= request, "within the share")
	testing.expect(t, carved > request - 2 * SERVER_DEFAULT_REQUEST_BYTES, "the share used")
}

@(test)
server_memory_plan_reports_its_shortfall :: proc(t: ^testing.T) {
	for workers in ([]int{1, 4, 16}) {
		shape := memory_shape(workers, H1_ONLY)
		required := server_memory_required(shape)
		enough := server_memory_plan(required, shape)
		testing.expect_value(t, enough.shortfall_bytes, i64(0))
		testing.expect(t, enough.specs[SERVER_POOL_REQUEST_LARGE].count >= workers + 1, "a large slot each")
		testing.expect(t, enough.specs[SERVER_POOL_REQUEST_BLOCK].count >= 2 * (workers + 1), "two blocks each")
		short := server_memory_plan(required - 1, shape)
		testing.expect_value(t, short.shortfall_bytes, i64(1))
		tiny := server_memory_plan(10_000, shape)
		testing.expect_value(t, tiny.shortfall_bytes, required - 10_000)
	}
	testing.expect(
		t,
		server_memory_required(memory_shape(4, H1_ONLY, REQUEST_BLOCK_BYTES)) <
		server_memory_required(memory_shape(4, H1_ONLY)),
		"a smaller cap, a smaller least plan",
	)
}

@(test)
server_request_bytes_rounds_up_to_blocks :: proc(t: ^testing.T) {
	testing.expect_value(t, server_request_bytes(0), 0)
	testing.expect_value(t, server_request_bytes(1), REQUEST_BLOCK_BYTES)
	testing.expect_value(t, server_request_bytes(REQUEST_BLOCK_BYTES), REQUEST_BLOCK_BYTES)
	testing.expect_value(t, server_request_bytes(REQUEST_BLOCK_BYTES + 1), 2 * REQUEST_BLOCK_BYTES)
}

@(test)
server_memory_limit_default_is_the_builds :: proc(t: ^testing.T) {
	when SERVER_BUILD_MEMORY_LIMIT > 0 {
		testing.expect_value(t, server_memory_limit_default(), i64(SERVER_BUILD_MEMORY_LIMIT))
	}
}

@(test)
server_memory_of_no_server_is_zero :: proc(t: ^testing.T) {
	testing.expect_value(t, server_memory(nil), Server_Memory{})
	s: Server
	testing.expect_value(t, server_memory(&s), Server_Memory{})
}

@(test)
server_memory_plan_gives_every_protocol_request_blocks :: proc(t: ^testing.T) {
	h2 := server_memory_plan(1 << 30, memory_shape(4, {.HTTP2}))
	testing.expect_value(t, h2.shortfall_bytes, i64(0))
	testing.expect_value(t, h2.specs[SERVER_POOL_H3_STREAM].count, 0)
	pairs := h2.specs[SERVER_POOL_H2_PAIR]
	rest := i64(1 << 30) - 4 * SERVER_WORKER_FIXED_BYTES - i64(server_h2_slot_bytes(memory_shape(4, {.HTTP2})))
	testing.expect_value(t, pairs.name, "h2.lifetime_pair")
	testing.expect_value(t, pairs.stride, http2.LIFETIME_PAIR_BYTES)
	testing.expect_value(t, pairs.count, int(rest / 100 * SERVER_H2_PAIR_SHARE_PERCENT / i64(pairs.stride)))
	testing.expect(t, pairs.sharded, "a shard a worker")
	h1 := server_memory_plan(1 << 30, memory_shape(4, {.HTTP1}))
	testing.expect_value(t, h1.specs[SERVER_POOL_H2_PAIR].count, 0)

	for protocols in ([]bit_set[Protocol]{{.HTTP2}, {.HTTP1, .HTTP2}, {.HTTP3}, {.HTTP2, .HTTP3}}) {
		plan := server_memory_plan(1 << 30, memory_shape(4, protocols))
		testing.expect_value(t, plan.shortfall_bytes, i64(0))
		testing.expect(t, plan.specs[SERVER_POOL_REQUEST_BLOCK].count > 0, "request blocks")
		testing.expect(t, plan.specs[SERVER_POOL_REQUEST_LARGE].count > 0, "large slots")
	}
}

@(test)
server_memory_gives_multiplexed_protocols_a_larger_share_of_request_blocks :: proc(t: ^testing.T) {
	alone := i64(SERVER_REQUEST_SHARE_PERCENT)
	http2, http3 := i64(SERVER_H2_REQUEST_SHARE_PERCENT), i64(SERVER_H3_REQUEST_SHARE_PERCENT)

	for sample in ([]struct {
			protocols: bit_set[Protocol],
			percent:   i64,
		}{{{.HTTP1}, alone}, {{.HTTP2}, alone + http2}, {{.HTTP1, .HTTP2}, alone + http2}, {{.HTTP3}, alone + http3}, {{.HTTP1, .HTTP2, .HTTP3}, alone + http2 + http3}}) {
		testing.expect_value(t, server_request_share_percent(sample.protocols), sample.percent)
	}
}

@(test)
server_memory_plan_gives_http3_more_request_blocks_and_its_records :: proc(t: ^testing.T) {
	limit := i64(1 << 30)
	shape := memory_shape(4, {.HTTP1, .HTTP2, .HTTP3})
	plan := server_memory_plan(limit, shape)
	rest := limit - server_memory_fixed(shape)
	testing.expect_value(t, plan.shortfall_bytes, i64(0))
	blocks := plan.specs[SERVER_POOL_REQUEST_BLOCK]
	slots := plan.specs[SERVER_POOL_REQUEST_LARGE]
	request := rest / 100 * server_request_share_percent(shape.protocols)
	large := request / 100 * SERVER_LARGE_SHARE_PERCENT
	large += request % 100 * SERVER_LARGE_SHARE_PERCENT / 100
	testing.expect_value(t, blocks.count, int((request - large) / REQUEST_BLOCK_BYTES))
	testing.expect_value(t, slots.count, int(large / SERVER_DEFAULT_REQUEST_BYTES))
	records := plan.specs[SERVER_POOL_H3_STREAM]
	testing.expect_value(t, records.name, "h3.stream")
	testing.expect_value(t, records.stride, http3.STREAM_RECORD_BYTES)
	testing.expect_value(t, records.count, int(rest / 100 * SERVER_H3_RECORD_SHARE_PERCENT / http3.STREAM_RECORD_BYTES))
	testing.expect(t, records.sharded, "sharded")
	testing.expectf(
		t,
		records.count > 25_000 && blocks.count > 2 * 25_000,
		"%d records and %d blocks: not 25,000 requests at 1 GiB",
		records.count,
		blocks.count,
	)
	without := server_memory_plan(limit, memory_shape(4, {.HTTP1, .HTTP2}))
	testing.expect_value(t, without.specs[SERVER_POOL_H3_STREAM].count, 0)
	testing.expect(t, without.specs[SERVER_POOL_REQUEST_BLOCK].count < blocks.count)
	only := memory_shape(4, {.HTTP3})
	required := server_memory_required(only)
	least := server_memory_plan(required, only)
	testing.expect_value(t, least.shortfall_bytes, i64(0))
	testing.expect(t, least.specs[SERVER_POOL_H3_STREAM].count >= 5 * SERVER_MIN_H3_RECORDS_PER_SHARE)
	short := server_memory_plan(required - 1, only)
	testing.expect_value(t, short.shortfall_bytes, i64(1))
}

@(test)
server_memory_plan_shares_tls_records_by_connection :: proc(t: ^testing.T) {
	limit := i64(1 << 30)
	rest := limit - 4 * SERVER_WORKER_FIXED_BYTES
	share := rest / 100 * SERVER_TLS_SHARE_PERCENT
	for protocols in ([]bit_set[Protocol]{{.HTTP1}, {.HTTP2}, {.HTTP1, .HTTP2}}) {
		plan := server_memory_plan(limit, {workers = 4, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = protocols, tls = true})
		testing.expect_value(t, plan.shortfall_bytes, i64(0))
		each := TLS_UNIT_RECORDS
		unit := i64(each * TLS_RECORD_STRIDE + SERVER_TLS_CONNECTION_BATCHES * TLS_BATCH_STRIDE)
		connections := int(share / unit)
		records := plan.specs[SERVER_POOL_TLS_RECORD]
		batches := plan.specs[SERVER_POOL_TLS_BATCH]
		testing.expect_value(t, records.name, "tls.record")
		testing.expect_value(t, records.stride, TLS_RECORD_STRIDE)
		testing.expect_value(t, records.count, connections * each)
		testing.expect_value(t, batches.name, "tls.batch")
		testing.expect_value(t, batches.stride, TLS_BATCH_STRIDE)
		testing.expect_value(t, batches.count, 2 * connections)
		testing.expect(t, records.sharded && batches.sharded, "sharded")
	}
	for protocols in ([]bit_set[Protocol]{{.HTTP1}, {.HTTP3}}) {
		secure := .HTTP3 in protocols
		plan := server_memory_plan(limit, {workers = 4, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = protocols, tls = secure})
		testing.expect_value(t, plan.specs[SERVER_POOL_TLS_RECORD].count, 0)
		testing.expect_value(t, plan.specs[SERVER_POOL_TLS_BATCH].count, 0)
	}
}

@(test)
server_memory_plan_least_holds_a_tls_connection_per_share :: proc(t: ^testing.T) {
	for workers in ([]int{1, 4}) {
		needs := Server_Memory_Shape{workers = workers, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = {.HTTP1, .HTTP2}, tls = true}
		required := server_memory_required(needs)
		testing.expect(t, required > server_memory_required(memory_shape(workers, H1_ONLY)), "more over TLS")
		enough := server_memory_plan(required, needs)
		testing.expect_value(t, enough.shortfall_bytes, i64(0))
		testing.expect(t, enough.specs[SERVER_POOL_TLS_BATCH].count >= 2 * (workers + 1), "two batches a share")
		short := server_memory_plan(required - 1, needs)
		testing.expect_value(t, short.shortfall_bytes, i64(1))
	}
}

@(test)
server_memory_plan_shares_h1_buffers :: proc(t: ^testing.T) {
	limit := i64(1 << 30)
	rest := limit - 4 * SERVER_WORKER_FIXED_BYTES
	for head in ([]int{0, 64 * 1024}) {
		needs := memory_shape(4, H1_ONLY)
		needs.head_bytes = head
		plan := server_memory_plan(limit, needs)
		buffers := plan.specs[SERVER_POOL_H1_BUFFER]
		stride := h1_buffer_bytes(head if head > 0 else H1_DEFAULT_HEAD_BYTES)
		testing.expect_value(t, buffers.name, "h1.buffer")
		testing.expect_value(t, buffers.stride, stride)
		testing.expect_value(t, buffers.count, int(rest / 100 * SERVER_H1_BUFFER_SHARE_PERCENT / i64(stride)))
		testing.expect(t, buffers.sharded, "sharded")
	}
	needs := memory_shape(4, H1_ONLY)
	required := server_memory_required(needs)
	least := server_memory_plan(required, needs)
	testing.expect(t, least.specs[SERVER_POOL_H1_BUFFER].count >= 3 * 5, "three a share")
	h2 := server_memory_plan(limit, {workers = 4, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = {.HTTP2}})
	testing.expect_value(t, h2.specs[SERVER_POOL_H1_BUFFER].count, 0)
	testing.expect(t, h2.specs[SERVER_POOL_REQUEST_BLOCK].count > 0, "HTTP/2 streams take request blocks")
}

@(test)
server_memory_plan_holds_every_connection_record :: proc(t: ^testing.T) {
	limit := i64(1 << 30)
	for protocols in ([]bit_set[Protocol]{{.HTTP1}, {.HTTP1, .HTTP2}, {.HTTP3}}) {
		needs := Server_Memory_Shape{workers = 4, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = protocols, connections = 1000}
		plan := server_memory_plan(limit, needs)
		testing.expect_value(t, plan.shortfall_bytes, i64(0))
		connection := plan.specs[SERVER_POOL_CONNECTION]
		blocks := plan.specs[SERVER_POOL_REQUEST_BLOCK]
		tcp := protocols & {.HTTP1, .HTTP2} != {}
		testing.expect_value(t, connection.name, "server.connection")
		testing.expect_value(t, connection.count, 1000 if tcp else 0)
		testing.expect(t, !connection.sharded, "the accept task's alone")
		for spec, index in plan.specs {
			own := index == SERVER_POOL_CONNECTION || index == SERVER_POOL_H3_CONNECTION || index == SERVER_POOL_H2_CONNECTION
			testing.expectf(t, spec.on_demand == own, "%s on demand: %v", spec.name, spec.on_demand)
		}
		testing.expect_value(t, connection.stride, server_block_round(size_of(Server_Connection)))
		h2 := plan.specs[SERVER_POOL_H2_CONNECTION]
		testing.expect_value(t, h2.name, "h2.connection")
		testing.expect_value(t, h2.count, 1000 if .HTTP2 in protocols else 0)
		testing.expect(t, h2.sharded, "a connection takes it on its own worker")

		if .HTTP2 in protocols {
			state := server_block_round(size_of(Server_H2_Slot)) + h2_server_heap_bytes({}, false)
			testing.expect_value(t, h2.stride, state)
		}

		testing.expect_value(t, blocks.name, "request.block")
		testing.expect(t, blocks.count > 0, "every protocol's requests take request blocks")
	}
	many := Server_Memory_Shape{workers = 4, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = {.HTTP1, .HTTP2}, connections = 1_000_000}
	short := server_memory_plan(limit, many)
	testing.expect(t, short.shortfall_bytes > 0, "a million connections need more than 1 GiB's share")
	enough := server_memory_plan(limit + short.shortfall_bytes, many)
	testing.expect_value(t, enough.shortfall_bytes, i64(0))
}

@(test)
server_memory_plan_shares_ws_sessions :: proc(t: ^testing.T) {
	limit := i64(1 << 30)
	rest := limit - 4 * SERVER_WORKER_FIXED_BYTES
	slot := ws_session_slot_bytes({}) or_else 0
	needs := memory_shape(4, H1_ONLY)
	needs.ws_session = slot
	plan := server_memory_plan(limit, needs)
	sessions := plan.specs[SERVER_POOL_WS_SESSION]
	testing.expect_value(t, sessions.name, "ws.session")
	testing.expect_value(t, sessions.stride, slot)
	testing.expect_value(t, sessions.count, int(rest / 100 * SERVER_WS_SESSION_SHARE_PERCENT / i64(slot)))
	testing.expect(t, sessions.sharded, "sharded")
	least := server_memory_plan(server_memory_required(needs), needs)
	testing.expect(t, least.specs[SERVER_POOL_WS_SESSION].count >= 1, "one in all")
	many := memory_shape(32, H1_ONLY)
	many.ws_session = slot
	testing.expect(t, server_memory_required(many) < 128 << 20, "32 workers under 128 MiB")
	layout := ws_session_slot_layout(ws_session_config_resolve({}) or_else {})
	testing.expect_value(t, layout.bytes, slot)
	testing.expect(t, slot >= 2 * WS_DEFAULT_MESSAGE_BYTES + WS_DEFAULT_FRAME_BYTES + WS_READ_BYTES, "every part")
	testing.expect_value(t, WS_DEFAULT_MESSAGE_BYTES, 256 * 1024)
}

@(test)
server_memory_connections_fit_the_connection_share :: proc(t: ^testing.T) {
	limit := i64(256 << 20)
	needs := Server_Memory_Shape{workers = 2, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = {.HTTP1, .HTTP2}, tls = true}
	record := server_connection_record_bytes(true)
	state := server_connection_state_bytes(needs)
	plain := server_connection_record_bytes(false)
	testing.expect_value(t, record, plain + SERVER_TLS_CONTROL_BYTES)
	testing.expect_value(t, server_connection_stride(needs) + server_h2_slot_bytes(needs), record + state)
	fit := server_memory_connections(limit, needs)
	needs.connections = fit
	rest := limit - 2 * SERVER_WORKER_FIXED_BYTES - i64(fit * state)
	testing.expect_value(t, server_memory_rest(limit, needs), rest / 100 * 100)
	testing.expect(t, i64(fit * record) <= rest / 100 * SERVER_CONNECTION_SHARE_PERCENT, "the records in the share")
	testing.expect_value(t, server_memory_plan(limit, needs).shortfall_bytes, i64(0))
	needs.connections = fit + 1
	testing.expect(t, server_memory_plan(limit, needs).shortfall_bytes > 0, "one more is short")
}

@(test)
server_memory_derived_connections_cover_their_footprint :: proc(t: ^testing.T) {
	needs := Server_Memory_Shape{workers = 4, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = {.HTTP1, .HTTP2}, tls = true, ws_session = ws_session_slot_bytes({}) or_else 0}
	record := server_block_round(size_of(Server_Connection))
	state := size_of(Stream_TLS) + size_of(Stream_Bridge) + size_of(TLS_Server_Async_Conn) + size_of(TLS_Server_Async_Keys)
	stride := server_connection_stride(needs)
	testing.expect(t, size_of(Stream_Slot) >= state, "the slot holds every TLS piece")
	testing.expect(t, stride >= record + size_of(Stream_Slot) + SERVER_TLS_CONTROL_BYTES, "the stride holds the TLS slot")
	h2 := size_of(Server_H2_Slot) + h2_server_heap_bytes({}, true)
	testing.expect(t, server_h2_slot_bytes(needs) >= h2, "a slot of its own holds the HTTP/2 heap")
	hundred := needs
	hundred.connections = 100_000
	for limit in ([]i64{64 << 20, 1 << 30, server_memory_required(hundred)}) {
		derived := needs
		derived.connections = server_memory_connections(limit, needs)
		plan := server_memory_plan(limit, derived)
		testing.expect_value(t, plan.shortfall_bytes, i64(0))
		testing.expect_value(t, plan.specs[SERVER_POOL_CONNECTION].count, derived.connections)
		carved, valid := budget.memory_plan_carved_bytes({specs = plan.specs[:]})
		testing.expect(t, valid, "laid out")
		held := carved + 4 * SERVER_WORKER_FIXED_BYTES
		testing.expectf(t, held < limit / 100 * SERVER_LOAD_SHED, "%d of %d held with every connection open", held, limit)
		if limit > 1 << 30 {
			testing.expect(t, derived.connections >= 100_000, "the required limit derives its connections")
		}
	}
}

@(test)
server_memory_plan_never_takes_from_a_pool_when_the_limit_grows :: proc(t: ^testing.T) {
	SCANNED :: 4 * mem.Megabyte
	STEP :: 100

	for protocols in MEMORY_PROTOCOL_SETS {
		for workers in ([]int{1, 4}) {
			needs := memory_full_shape(protocols, workers, 64, 1000)
			least := server_memory_required(needs)
			testing.expectf(t, !server_memory_enough_at(least - 1, needs), "%v: %d is not the least", protocols, least)
			before := server_memory_plan_counts(least, needs)

			if .HTTP2 in protocols {
				blocks := before.specs[SERVER_POOL_REQUEST_BLOCK].count / (workers + 1)
				testing.expectf(t, blocks >= H2_REQUEST_BLOCKS, "%v %d workers: %d blocks a share admit no request", protocols, workers, blocks)
			}

			for limit := least + STEP; limit < least + SCANNED; limit += STEP {
				plan := server_memory_plan_counts(limit, needs)
				enough := server_memory_plan_enough(plan, needs)

				if !testing.expectf(t, enough, "%v %d workers: %d is enough and %d is not", protocols, workers, least, limit) {
					break
				}

				shrunk := false

				for spec, i in plan.specs {
					kept := spec.count >= before.specs[i].count
					testing.expectf(t, kept, "%v: %s goes from %d to %d at %d", protocols, spec.name, before.specs[i].count, spec.count, limit)
					shrunk = shrunk || !kept
				}

				if shrunk {
					break
				}

				before = plan
			}
		}
	}
}

MEMORY_PROTOCOL_SETS :: [?]bit_set[Protocol]{{.HTTP1}, {.HTTP2}, {.HTTP1, .HTTP2}, {.HTTP3}, {.HTTP1, .HTTP2, .HTTP3}}

memory_full_shape :: proc(protocols: bit_set[Protocol], workers, connections, h3_connections: int) -> Server_Memory_Shape {
	settings := Server_Config {
		protocols = protocols,
		tls = Accept_TLS_Config{},
		request_bytes = SERVER_DEFAULT_REQUEST_BYTES,
		max_connections = connections,
		http3 = {max_connections = max(h3_connections / workers, 1), listeners = workers},
	}
	return server_memory_shape(settings, workers)
}

memory_expect_least_rest :: proc(t: ^testing.T, needs: Server_Memory_Shape, least: i64, loc := #caller_location) {
	STEP :: 200
	rest := server_memory_rest(server_memory_required(needs), needs)
	testing.expectf(t, rest >= least && rest < least + STEP, "the least rest is %d, not %d", rest, least, loc = loc)
}

memory_held_bytes :: proc(t: ^testing.T, plan: Server_Memory_Plan, needs: Server_Memory_Shape) -> i64 {
	plan := plan
	carved, valid := budget.memory_plan_carved_bytes({specs = plan.specs[:]})
	testing.expect(t, valid, "laid out")
	return carved + i64(needs.workers) * SERVER_WORKER_FIXED_BYTES + server_h3_table_bytes(needs)
}

memory_most_held :: proc(protocols: bit_set[Protocol], limit: i64) -> i64 {
	return limit / 100 * (SERVER_H3_PLAN_PERCENT if .HTTP3 in protocols else SERVER_LOAD_SHED)
}

@(test)
server_memory_plan_leaves_the_heap_its_part_of_the_limit :: proc(t: ^testing.T) {
	for protocols in MEMORY_PROTOCOL_SETS {
		for workers in ([]int{1, 4, 8}) {
			for limit in ([]i64{128 << 20, 256 << 20, 1 << 30, 12 << 30}) {
				derived := memory_full_shape(protocols, workers, 0, 128)
				derived.connections = server_memory_connections(limit, derived)
				plan := server_memory_plan(limit, derived)
				testing.expectf(t, plan.shortfall_bytes == 0, "%v %d workers %d", protocols, workers, limit)
				held := memory_held_bytes(t, plan, derived)
				most := memory_most_held(protocols, limit)
				testing.expectf(t, held <= most, "%v %d workers: %d of %d held", protocols, workers, held, limit)
			}

			for count in ([]int{1000, 10_000}) {
				asked := memory_full_shape(protocols, workers, count, count)
				least := server_memory_required(asked)
				plan := server_memory_plan(least, asked)
				testing.expect_value(t, plan.shortfall_bytes, i64(0))
				held := memory_held_bytes(t, plan, asked)
				most := memory_most_held(protocols, least)
				testing.expectf(t, held <= most, "%v %d workers: %d of the least %d", protocols, workers, held, least)
				testing.expect_value(t, server_memory_plan(least - 1, asked).shortfall_bytes, i64(1))
			}
		}
	}
}

@(test)
server_memory_plan_holds_at_the_largest_limits :: proc(t: ^testing.T) {
	for protocols in MEMORY_PROTOCOL_SETS {
		for secure in ([]bool{false, true}) {
			needs := memory_full_shape(protocols, 1, 1, 1)
			needs.tls = secure
			needs.ws_session = 0
			for limit in ([]i64{SERVER_MEMORY_SEARCH_MAX, max(i64) / 2, max(i64)}) {
				rest := server_memory_rest(limit, needs)
				testing.expectf(t, rest > limit / 2 && rest < limit, "%v tls %v: %d of %d", protocols, secure, rest, limit)
				testing.expect(t, server_memory_enough_at(limit, needs), "enough")
			}
		}
	}
}

@(test)
server_memory_shares_are_what_the_pools_take :: proc(t: ^testing.T) {
	LIMIT :: i64(1) << 40
	ROUNDING :: i64(1) << 22
	for protocols in MEMORY_PROTOCOL_SETS {
		needs := memory_full_shape(protocols, 4, 1000, 1000)
		rest := server_memory_rest(LIMIT, needs)
		testing.expect_value(t, rest, (LIMIT - server_memory_fixed(needs)) / 100 * 100)
		pools := rest / 100 * server_memory_shares(needs)
		planned := server_memory_fixed(needs) + server_connections_record_bytes(needs) + pools
		plan := server_memory_plan(LIMIT, needs)
		held := memory_held_bytes(t, plan, needs) + memory_pages_left(plan, needs)
		testing.expectf(t, abs(planned - held) < ROUNDING, "%v: %d planned, %d held", protocols, planned, held)
	}
}

memory_pages_left :: proc(plan: Server_Memory_Plan, needs: Server_Memory_Shape) -> i64 {
	if .HTTP3 not_in needs.protocols {
		return 0
	}

	pages, keys := plan.specs[SERVER_POOL_QUIC_PAGE], plan.specs[SERVER_POOL_QUIC_KEY]
	share := server_memory_rest(plan.limit_bytes, needs) / 100 * SERVER_QUIC_PAGE_SHARE_PERCENT

	return share - i64(pages.count) * i64(pages.stride) - i64(keys.count) * i64(keys.stride)
}

@(test)
server_memory_plan_sets_a_slot_aside_per_h3_connection :: proc(t: ^testing.T) {
	settings := Server_Config {
		protocols = {.HTTP3},
		request_bytes = SERVER_DEFAULT_REQUEST_BYTES,
		http3 = {max_connections = 25_000, listeners = 4},
	}
	needs := server_memory_shape(settings, 4)
	testing.expect_value(t, needs.h3_connections, 100_000)
	each := i64(server_h3_slot_bytes())
	testing.expect_value(t, each, i64(server_h3_connection_bytes() + quic.STREAM_STORE_STRIDE))
	testing.expect(t, server_h3_connection_bytes() >= size_of(http3.Live))
	side :: proc(needs: Server_Memory_Shape) -> i64 {
		flights, post_handshakes, early_controls := server_h3_side_counts(needs)
		bytes := i64(flights) * i64(server_quic_flight_bytes())
		bytes += i64(post_handshakes) * i64(server_quic_post_handshake_bytes())
		bytes += i64(early_controls) * i64(server_quic_early_control_bytes())
		return bytes + i64(server_h3_pendings(needs)) * i64(server_h3_pending_bytes())
	}
	flights, post_handshakes, early_controls := server_h3_side_counts(needs)
	testing.expect_value(t, flights, 100_000 / SERVER_H3_CONNECTIONS_PER_FLIGHT)
	testing.expect_value(t, post_handshakes, (100_000 + 63) / SERVER_H3_CONNECTIONS_PER_POST_HANDSHAKE)
	testing.expect_value(t, early_controls, (100_000 + 255) / SERVER_H3_CONNECTIONS_PER_EARLY_CONTROL)
	testing.expect_value(t, needs.h3_listeners, 4)
	testing.expect_value(t, h3_listener_reserve(25_000), 31_250)
	tables := 4 * i64(http3.listener_reserve_bytes(31_250))
	testing.expect_value(t, server_h3_table_bytes(needs), tables)
	testing.expect_value(t, server_h3_floor_bytes(needs), 100_000 * each + side(needs) + tables)
	least := needs
	least.h3_connections = 0
	shares := needs.workers + 1
	least_flights, _, _ := server_h3_side_counts(least)
	testing.expect_value(t, least_flights, SERVER_MIN_QUIC_FLIGHTS_PER_SHARE * shares)
	required := server_memory_required(needs)
	added := 100_000 * each + side(needs) - side(least) + tables - server_h3_table_bytes(least)
	testing.expect_value(t, server_memory_fixed(needs), server_memory_fixed(least) + added)
	memory_expect_least_rest(t, needs, MEMORY_PIN_LEAST_REST)
	plan := server_memory_plan(required, needs)
	testing.expect_value(t, plan.shortfall_bytes, i64(0))
	testing.expect_value(t, plan.specs[SERVER_POOL_H3_CONNECTION].count, 100_000)
	testing.expect(t, plan.specs[SERVER_POOL_QUIC_PAGE].count > 0, "pages of stream records are planned")
	testing.expect_value(t, plan.specs[SERVER_POOL_QUIC_FLIGHT].count, flights)
	testing.expect_value(t, plan.specs[SERVER_POOL_QUIC_POST_HANDSHAKE].count, post_handshakes)
	testing.expect_value(t, plan.specs[SERVER_POOL_QUIC_EARLY_CONTROL].count, early_controls)
	pendings := plan.specs[SERVER_POOL_H3_PENDING]
	testing.expect_value(t, pendings.count, (100_000 + 63) / SERVER_H3_CONNECTIONS_PER_PENDING)
	testing.expect(t, pendings.stride >= http3.PENDING_INLINE)
	testing.expect(t, plan.specs[SERVER_POOL_QUIC_FLIGHT].stride >= size_of(quic.Connection_Flight))
	post_stride := plan.specs[SERVER_POOL_QUIC_POST_HANDSHAKE].stride
	testing.expect(t, post_stride >= size_of(quic.Post_Handshake_Buffers))
	early_stride := plan.specs[SERVER_POOL_QUIC_EARLY_CONTROL].stride
	testing.expect(t, early_stride >= size_of(quic.Early_Controls))
	blocks := plan.specs[SERVER_POOL_QUIC_STREAM].count
	testing.expect_value(t, blocks, MEMORY_PIN_LEAST_REST / 100 * SERVER_QUIC_STREAM_SHARE_PERCENT / quic.STREAM_STORE_STRIDE)
	keys := plan.specs[SERVER_POOL_QUIC_KEY]
	testing.expect(t, keys.stride >= size_of(quic.Key_Slot) && keys.count >= shares)
	testing.expect(t, blocks >= shares * SERVER_MIN_QUIC_STREAMS_PER_SHARE, "the least blocks to lend")
	testing.expect_value(t, server_memory_plan(required - 1, needs).shortfall_bytes, i64(1))
}

MEMORY_PIN_LIVE :: 14_896
MEMORY_PIN_CONNECTION :: 12_200
MEMORY_PIN_KEY_SLOT :: 6_656 when ODIN_ARCH == .amd64 else 7_168
MEMORY_PIN_LEAST_REST :: 8_448_000

memory_pin_shape :: proc(http3: H3_Server_Config) -> Server_Memory_Shape {
	settings := Server_Config {
		protocols = {.HTTP3},
		request_bytes = SERVER_DEFAULT_REQUEST_BYTES,
		http3 = http3,
	}
	settings.http3.max_connections = 1000
	settings.http3.listeners = 1
	return server_memory_shape(settings, 4)
}

@(test)
server_memory_pins_the_sizes_an_h3_connection_is_planned_from :: proc(t: ^testing.T) {
	testing.expect_value(t, size_of(http3.Live), MEMORY_PIN_LIVE)
	testing.expect_value(t, size_of(quic.Connection), MEMORY_PIN_CONNECTION)
	testing.expect_value(t, size_of(quic.Connection_Flight), 11_264)
	testing.expect_value(t, size_of(quic.Stream_Page), 2_112)
	testing.expect_value(t, quic.STREAM_STORE_STRIDE, 1_280)
	testing.expect_value(t, server_quic_key_slot_bytes(), MEMORY_PIN_KEY_SLOT)
	live := server_h3_connection_bytes()
	slot := server_h3_slot_bytes()
	testing.expect_value(t, live, (MEMORY_PIN_LIVE + 63) / 64 * 64)
	testing.expect_value(t, slot, live + 1_280)
	needs := memory_pin_shape({})
	testing.expect_value(t, needs.h3_connections, 1000)
	fixed := server_memory_fixed(needs)
	testing.expect_value(t, fixed - 1000 * i64(slot), i64(3_951_982))
	memory_expect_least_rest(t, needs, MEMORY_PIN_LEAST_REST)
	plan := server_memory_plan(1 << 30, needs)
	lendable := int((1 << 30 - fixed) / 100 * SERVER_QUIC_STREAM_SHARE_PERCENT / 1280)
	testing.expect_value(t, plan.specs[SERVER_POOL_QUIC_STREAM].count, lendable)
	testing.expect_value(t, plan.specs[SERVER_POOL_QUIC_FLIGHT].count, 63)
	testing.expect_value(t, lendable, 98_774)
	testing.expect_value(t, plan.specs[SERVER_POOL_QUIC_KEY].count, 1000)
	testing.expect_value(t, plan.specs[SERVER_POOL_QUIC_PAGE].count, 2_492)
}

@(test)
server_memory_plan_leaves_every_h3_connection_its_first_requests :: proc(t: ^testing.T) {
	Sample :: struct {
		connections: int,
		limit:       i64,
		all:         bool,
	}

	samples := [?]Sample {
		{ 1_000, 1 << 30, true },
		{ 5_000, 1 << 30, false },
		{ 100_000, 4 << 30, false },
	}

	for protocols in ([]bit_set[Protocol]{ { .HTTP3 }, { .HTTP1, .HTTP2, .HTTP3 } }) {
		for sample in samples {
			needs := memory_full_shape(protocols, 4, 256, sample.connections)
			plan := server_memory_plan(sample.limit, needs)
			testing.expect_value(t, plan.shortfall_bytes, i64(0))
			records := plan.specs[SERVER_POOL_H3_STREAM].count
			blocks := plan.specs[SERVER_POOL_REQUEST_BLOCK].count
			requests := min(records, blocks / SERVER_H3_REQUEST_BLOCKS)
			grown := plan.specs[SERVER_POOL_QUIC_PAGE].count * quic.STREAM_PAGE
			firsts := sample.connections * http3.START_REQUEST_STREAMS
			kept := firsts if sample.all else requests / 2

			testing.expectf(t, grown + kept <= requests, "%v: %d and %d of %d", protocols, grown, kept, requests)
			testing.expectf(t, grown + kept > requests - quic.STREAM_PAGE, "%v: %d and %d leave %d unused", protocols, grown, kept, requests)
			testing.expect_value(t, firsts <= requests / 2, sample.all)
		}
	}
}

@(test)
server_memory_required_is_the_documented_minimum :: proc(t: ^testing.T) {
	slot := ws_session_slot_bytes({}) or_else 0
	unit := i64(TLS_UNIT_RECORDS * TLS_RECORD_STRIDE + SERVER_TLS_CONNECTION_BATCHES * TLS_BATCH_STRIDE)
	testing.expect_value(t, SERVER_WORKER_FIXED_BYTES, 524_571)
	testing.expect_value(t, unit, i64(233_472))
	testing.expect_value(t, slot, 614_464)
	for workers in ([]int{1, 2, 4, 7, 8, 16, 32}) {
		needs := memory_shape(workers, {.HTTP1, .HTTP2})
		needs.tls = true
		needs.ws_session = slot
		w := i64(workers)
		tls := (unit * (w + 1) + 14) / 15
		ws := (i64(slot) + 4) / 5
		h2 := (i64(SERVER_MIN_H2_BUFFERS_PER_SHARE * server_h2_buffer_bytes(needs)) * (w + 1) + 2) / 3
		state := i64(server_connection_state_bytes(needs))
		minimum := w * SERVER_WORKER_FIXED_BYTES + state + 100 * max(tls, ws, h2)
		testing.expect_value(t, server_memory_required(needs), minimum)
		testing.expect_value(t, server_memory_plan(minimum - 1, needs).shortfall_bytes, i64(1))
		for limit in ([]i64{minimum, 64 << 20, 512 << 20}) {
			derived := needs
			derived.connections = server_memory_connections(limit, needs)
			plan := server_memory_plan(limit, derived)
			testing.expect_value(t, plan.shortfall_bytes == 0, limit >= minimum)
			testing.expect(t, plan.specs[SERVER_POOL_CONNECTION].count > 0, "connections derived")
		}
	}
}

@(test)
server_ws_keep_settles_once_against_a_racing_destroy :: proc(t: ^testing.T) {
	STRIDE :: 4096
	region, error := mem.alloc_bytes(STRIDE, budget.BLOCK_ALIGNMENT)
	testing.expect_value(t, error, nil)
	defer {
		sanitizer.address_unpoison(region)
		mem.free_bytes(region)
	}
	p: Server_Record_Pools
	p.allocator = context.allocator
	p.storage = make([]budget.Block_Pool, 1)
	testing.expect_value(t, budget.sharded_pool_init_shared(&p.sessions, region, STRIDE, p.storage), budget.Allocator_Error.None)
	p.keep = new(Server_WS_Keep)
	slot, taken := budget.block_take(&p.storage[0])
	testing.expect_value(t, taken, nil)
	keep := server_ws_sessions_keep(&p)
	smk_race = {pool = &keep.sharded.pools[0], slot = slot}
	server_ws_keep_settle_hook = proc() {
		smk_race.destroyer = thread.create_and_start_with_poly_data(&smk_race, proc(r: ^SMK_Race) {
			server_ws_slot_give(r.pool, r.slot)
			sync.post(&r.given)
		})
		_ = sync.sema_wait_with_timeout(&smk_race.given, 100 * time.Millisecond)
	}
	server_ws_keep_settle(keep, {})
	server_ws_keep_settle_hook = nil
	thread.join(smk_race.destroyer)
	thread.destroy(smk_race.destroyer)
	sync.mutex_lock(&server_ws_keeps_mu)
	listed := server_ws_keeps != nil
	sync.mutex_unlock(&server_ws_keeps_mu)
	testing.expect(t, !listed, "the keep outlived its last session")
}

SMK_Race :: struct {
	pool:      ^budget.Block_Pool,
	slot:      [^]u8,
	destroyer: ^thread.Thread,
	given:     sync.Sema,
}

smk_race: SMK_Race

@(test)
server_memory_plan_shares_h2_buffers :: proc(t: ^testing.T) {
	limit := i64(1 << 30)
	needs := memory_shape(4, {.HTTP1, .HTTP2})
	plan := server_memory_plan(limit, needs)
	buffers := plan.specs[SERVER_POOL_H2_BUFFER]
	stride := h2_server_buffer_bytes({})
	testing.expect_value(t, buffers.name, "h2.buffer")
	testing.expect_value(t, buffers.stride, stride)
	testing.expect(t, stride >= 16_384 + 128 * (size_of(hpack.Field) + 1), "a frame payload or a header section")
	rest := server_memory_rest(limit, needs)
	testing.expect_value(t, buffers.count, int(rest / 100 * SERVER_H2_BUFFER_SHARE_PERCENT / i64(stride)))
	testing.expect(t, buffers.sharded, "sharded")
	h1 := server_memory_plan(limit, memory_shape(4, H1_ONLY))
	testing.expect_value(t, h1.specs[SERVER_POOL_H2_BUFFER].count, 0)
	least := server_memory_plan(server_memory_required(needs), needs)
	testing.expect(t, least.specs[SERVER_POOL_H2_BUFFER].count >= 2 * 5, "two a share")
}

Nth_Allocator :: struct {
	backing: mem.Allocator,
	at:      int,
	calls:   int,
	live:    int,
}

nth_allocator_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> ([]u8, mem.Allocator_Error) {
	n := cast(^Nth_Allocator)data
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed:
		n.calls += 1
		if n.calls == n.at do return nil, .Out_Of_Memory
		n.live += 1
	case .Free:
		if old_memory != nil do n.live -= 1
	}
	return n.backing.procedure(n.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
server_memory_begin_gives_everything_back_when_an_allocation_is_refused :: proc(t: ^testing.T) {
	WORKERS :: 2
	needs := memory_full_shape({.HTTP1, .HTTP2, .HTTP3}, WORKERS, 8, 8)
	plan := server_memory_plan(server_memory_required(needs), needs)
	refused := 0
	for at := 1; at < 100; at += 1 {
		n := Nth_Allocator{backing = context.allocator, at = at}
		s := new(Server)
		defer free(s)
		s._config = {
			protocols = needs.protocols,
			tls = Accept_TLS_Config{},
			request_bytes = needs.request_bytes,
			max_connections = 8,
			http3 = {max_connections = 4, listeners = WORKERS},
			allocator = {nth_allocator_proc, &n},
		}
		s._plan = plan
		error := server_memory_begin(s, WORKERS)
		if error == nil {
			testing.expect_value(t, load_gauge_bytes(&s._gauge), s._region.prefaulted_bytes)
			testing.expect_value(t, s._region.reserved_bytes - s._region.prefaulted_bytes, memory_on_demand_bytes(plan))
			server_memory_end(s)
		} else {
			refused += 1
		}
		testing.expectf(t, n.live == 0, "allocation %d refused: %d still held", at, n.live)
		testing.expectf(t, s._region.base == nil, "allocation %d refused: the region is still mapped", at)
		testing.expectf(t, load_gauge_bytes(&s._gauge) == 0, "allocation %d refused: %d octets counted", at, load_gauge_bytes(&s._gauge))
		if error == nil do break
	}
	testing.expectf(t, refused >= 6, "%d allocations refused in turn", refused)
}

@(test)
server_h2_slot_outlives_its_connection_while_its_memory_is_held :: proc(t: ^testing.T) {
	WORKERS :: 2
	needs := memory_full_shape({.HTTP1, .HTTP2}, WORKERS, 8, 0)
	s := new(Server)
	defer free(s)
	s._config = {
		protocols       = needs.protocols,
		tls             = Accept_TLS_Config{},
		request_bytes   = needs.request_bytes,
		max_connections = 8,
		allocator       = context.allocator,
	}
	s._plan = server_memory_plan(server_memory_required(needs), needs)
	testing.expect(t, server_memory_begin(s, WORKERS) == nil)
	defer server_memory_end(s)
	saved := rt._worker_number
	defer rt._worker_number = saved
	rt._worker_number = 1
	pools := &s._records_pools

	conn, error := server_connection_take(s)
	testing.expect_value(t, error, nil)
	conn.server = s
	testing.expect_value(t, budget.sharded_pool_view(&pools.h2, "").used, 0)
	conn.h2 = server_connection_h2_record(conn)
	testing.expect(t, conn.h2 != nil, "a slot when it speaks HTTP/2")
	testing.expect_value(t, budget.sharded_pool_view(&pools.h2, "").used, 1)
	allocator := server_connection_h2_allocator(conn)
	held, allocated := mem.alloc_bytes(100, 16, allocator)
	testing.expect_value(t, allocated, nil)

	server_connection_give(s, conn)
	testing.expect_value(t, budget.sharded_pool_view(&pools.connection, "").used, 0)
	testing.expect_value(t, budget.sharded_pool_view(&pools.h2, "").used, 1)
	testing.expect_value(t, s._orphans, 1)
	mem.free_bytes(held, allocator)
	testing.expect_value(t, budget.sharded_pool_view(&pools.h2, "").used, 0)
	testing.expect_value(t, s._orphans, 0)

	rt._worker_number = WORKERS + 1
	testing.expect(t, server_h2_slot_take(s) == nil, "a thread that is no worker takes none")
}

memory_on_demand_bytes :: proc(plan: Server_Memory_Plan) -> (bytes: i64) {
	for spec in plan.specs {
		if !spec.on_demand do continue
		pages := (i64(spec.stride) * i64(spec.count) + 4095) / 4096
		bytes += pages * 4096
	}

	return bytes
}
