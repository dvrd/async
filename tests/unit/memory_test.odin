package async

import "base:sanitizer"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "budget"
import http3 "http/v3"

H1_ONLY :: bit_set[Protocol]{.HTTP1}

// A shape of workers workers, the default request arenas and the default
// HTTP/3 request blocks, speaking protocols.
memory_shape :: proc(
	workers: int,
	protocols: bit_set[Protocol],
	request_bytes := SERVER_DEFAULT_REQUEST_BYTES,
) -> Server_Memory_Shape {
	return {
		workers        = workers,
		request_bytes  = request_bytes,
		h3_block_bytes = h3_request_block_bytes({}),
		protocols      = protocols,
	}
}

// The request pools take their share of what the workers leave of
// memory_limit: request.large a quarter of it in request_bytes slots, and
// request.block the rest in request blocks.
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

// Below the least plan the shortfall says how much more memory_limit it
// needs: exactly enough, since server_memory_required searches for it.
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
	// Smaller request arenas need less.
	testing.expect(
		t,
		server_memory_required(memory_shape(4, H1_ONLY, REQUEST_BLOCK_BYTES)) <
		server_memory_required(memory_shape(4, H1_ONLY)),
		"a smaller cap, a smaller least plan",
	)
}

// request_bytes is rounded up to whole request blocks.
@(test)
server_request_bytes_rounds_up_to_blocks :: proc(t: ^testing.T) {
	testing.expect_value(t, server_request_bytes(0), 0)
	testing.expect_value(t, server_request_bytes(1), REQUEST_BLOCK_BYTES)
	testing.expect_value(t, server_request_bytes(REQUEST_BLOCK_BYTES), REQUEST_BLOCK_BYTES)
	testing.expect_value(t, server_request_bytes(REQUEST_BLOCK_BYTES + 1), 2 * REQUEST_BLOCK_BYTES)
}

// A build with ASYNC_MEMORY_LIMIT (the harness builds every root suite so)
// takes it for a zero memory_limit, without reading the machine.
@(test)
server_memory_limit_default_is_the_builds :: proc(t: ^testing.T) {
	when SERVER_BUILD_MEMORY_LIMIT > 0 {
		testing.expect_value(t, server_memory_limit_default(), i64(SERVER_BUILD_MEMORY_LIMIT))
	}
}

// A server not begun reports nothing.
@(test)
server_memory_of_no_server_is_zero :: proc(t: ^testing.T) {
	testing.expect_value(t, server_memory(nil), Server_Memory{})
	s: Server
	testing.expect_value(t, server_memory(&s), Server_Memory{})
}

// The request pools serve HTTP/1.1's request arenas and HTTP/3's record
// arenas: a server that speaks neither plans them empty, and reserves
// nothing for them.
@(test)
server_memory_plan_is_empty_without_http1_or_http3 :: proc(t: ^testing.T) {
	none := server_memory_plan(1 << 30, memory_shape(4, {.HTTP2}))
	testing.expect_value(t, none.shortfall_bytes, i64(0))
	testing.expect_value(t, none.specs[SERVER_POOL_REQUEST_BLOCK].count, 0)
	testing.expect_value(t, none.specs[SERVER_POOL_REQUEST_LARGE].count, 0)
	testing.expect_value(t, none.specs[SERVER_POOL_H3_REQUEST].count, 0)
	testing.expect_value(t, none.specs[SERVER_POOL_H3_PAGE].count, 0)

	for protocols in ([]bit_set[Protocol]{{.HTTP1, .HTTP2}, {.HTTP3}, {.HTTP2, .HTTP3}}) {
		plan := server_memory_plan(1 << 30, memory_shape(4, protocols))
		testing.expect_value(t, plan.shortfall_bytes, i64(0))
		testing.expect(t, plan.specs[SERVER_POOL_REQUEST_BLOCK].count > 0, "request blocks")
		testing.expect(t, plan.specs[SERVER_POOL_REQUEST_LARGE].count > 0, "large slots")
	}
}

// HTTP/3 takes its share of what the workers leave in request blocks of its
// listeners' stride, and only a server that speaks it plans them.
@(test)
server_memory_plan_gives_http3_its_request_blocks :: proc(t: ^testing.T) {
	limit := i64(1 << 30)
	shape := memory_shape(4, {.HTTP1, .HTTP2, .HTTP3})
	plan := server_memory_plan(limit, shape)
	rest := limit - 4 * SERVER_WORKER_FIXED_BYTES
	h3 := plan.specs[SERVER_POOL_H3_REQUEST]
	testing.expect_value(t, plan.shortfall_bytes, i64(0))
	testing.expect_value(t, h3.name, "h3.request")
	testing.expect_value(t, h3.stride, shape.h3_block_bytes)
	pages := plan.specs[SERVER_POOL_H3_PAGE]
	per_request := i64(h3.stride + http3.SLOT_PAGE_BYTES)
	testing.expect_value(t, h3.count, int(rest / 100 * SERVER_H3_SHARE_PERCENT / per_request))
	testing.expect(t, h3.sharded, "sharded")
	testing.expect(t, h3.count > 1_800, "1,800 requests at 1 GiB")
	testing.expect_value(t, pages.name, "h3.slot_page")
	testing.expect_value(t, pages.stride, http3.SLOT_PAGE_BYTES)
	testing.expect_value(t, pages.count, h3.count)
	without := server_memory_plan(limit, memory_shape(4, {.HTTP1, .HTTP2}))
	testing.expect_value(t, without.specs[SERVER_POOL_H3_REQUEST].count, 0)
	testing.expect_value(t, without.specs[SERVER_POOL_H3_PAGE].count, 0)
	// The least plan holds a request block for each worker and the overflow.
	only := memory_shape(4, {.HTTP3})
	required := server_memory_required(only)
	least := server_memory_plan(required, only)
	testing.expect_value(t, least.shortfall_bytes, i64(0))
	testing.expect(t, least.specs[SERVER_POOL_H3_REQUEST].count >= 5, "one each")
	short := server_memory_plan(required - 1, only)
	testing.expect_value(t, short.shortfall_bytes, i64(1))
}

// Over TLS the record pools take their share in whole connections' records
// and batches, one record more each with HTTP/2 (its ingress); without TLS,
// or with HTTP/3 alone, they are empty.
@(test)
server_memory_plan_shares_tls_records_by_connection :: proc(t: ^testing.T) {
	limit := i64(1 << 30)
	rest := limit - 4 * SERVER_WORKER_FIXED_BYTES
	share := rest / 100 * SERVER_TLS_SHARE_PERCENT
	for protocols in ([]bit_set[Protocol]{{.HTTP1}, {.HTTP2}, {.HTTP1, .HTTP2}}) {
		plan := server_memory_plan(limit, {h3_block_bytes = h3_request_block_bytes({}), workers = 4, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = protocols, tls = true})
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
		plan := server_memory_plan(limit, {h3_block_bytes = h3_request_block_bytes({}), workers = 4, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = protocols, tls = secure})
		testing.expect_value(t, plan.specs[SERVER_POOL_TLS_RECORD].count, 0)
		testing.expect_value(t, plan.specs[SERVER_POOL_TLS_BATCH].count, 0)
	}
}

// Over TLS the least plan holds one connection's records and batches per
// share too, so it needs more than in cleartext.
@(test)
server_memory_plan_least_holds_a_tls_connection_per_share :: proc(t: ^testing.T) {
	for workers in ([]int{1, 4}) {
		needs := Server_Memory_Shape{h3_block_bytes = h3_request_block_bytes({}), workers = workers, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = {.HTTP1, .HTTP2}, tls = true}
		required := server_memory_required(needs)
		testing.expect(t, required > server_memory_required(memory_shape(workers, H1_ONLY)), "more over TLS")
		enough := server_memory_plan(required, needs)
		testing.expect_value(t, enough.shortfall_bytes, i64(0))
		testing.expect(t, enough.specs[SERVER_POOL_TLS_BATCH].count >= 2 * (workers + 1), "two batches a share")
		short := server_memory_plan(required - 1, needs)
		testing.expect_value(t, short.shortfall_bytes, i64(1))
	}
}

// HTTP/1.1's grown buffers take their share of the rest in slots of
// h1_buffer_bytes(max_head_bytes), and the least plan holds one request's
// three per share; a server without HTTP/1.1 plans none.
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
	h2 := server_memory_plan(limit, {h3_block_bytes = h3_request_block_bytes({}), workers = 4, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = {.HTTP2}})
	testing.expect_value(t, h2.specs[SERVER_POOL_H1_BUFFER].count, 0)
}

// The connection records are max_connections slots of a Server_Connection,
// with its H2_Server beside it when HTTP/2 is served, unsharded (the accept
// task takes them); a limit whose connection share cannot hold them is short.
// HTTP/2 and HTTP/3 take their request records' share, sharded.
@(test)
server_memory_plan_holds_every_connection_record :: proc(t: ^testing.T) {
	limit := i64(1 << 30)
	for protocols in ([]bit_set[Protocol]{{.HTTP1}, {.HTTP1, .HTTP2}, {.HTTP3}}) {
		needs := Server_Memory_Shape{h3_block_bytes = h3_request_block_bytes({}), workers = 4, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = protocols, connections = 1000}
		plan := server_memory_plan(limit, needs)
		testing.expect_value(t, plan.shortfall_bytes, i64(0))
		connection := plan.specs[SERVER_POOL_CONNECTION]
		records := plan.specs[SERVER_POOL_REQUEST_RECORD]
		tcp := protocols & {.HTTP1, .HTTP2} != {}
		testing.expect_value(t, connection.name, "server.connection")
		testing.expect_value(t, connection.count, 1000 if tcp else 0)
		testing.expect(t, !connection.sharded, "the accept task's alone")
		h2 := server_block_round(size_of(H2_Server)) if .HTTP2 in protocols else 0
		testing.expect_value(t, connection.stride, server_block_round(size_of(Server_Connection)) + h2)
		testing.expect_value(t, records.name, "server.request")
		testing.expect_value(t, records.count > 0, .HTTP2 in protocols)
	}
	many := Server_Memory_Shape{h3_block_bytes = h3_request_block_bytes({}), workers = 4, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = {.HTTP1, .HTTP2}, connections = 1_000_000}
	short := server_memory_plan(limit, many)
	testing.expect(t, short.shortfall_bytes > 0, "a million connections need more than 1 GiB's share")
	enough := server_memory_plan(limit + short.shortfall_bytes, many)
	testing.expect_value(t, enough.shortfall_bytes, i64(0))
}

// Websocket sessions take their share in slots of ws_session_slot_bytes of
// the server's websocket_limits, planned with HTTP/1.1 (or websocket on);
// the least plan holds one in all.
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
	// One in all, not one a share: many workers need little more memory.
	many := memory_shape(32, H1_ONLY)
	many.ws_session = slot
	testing.expect(t, server_memory_required(many) < 128 << 20, "32 workers under 128 MiB")
	// The slot holds every part at the defaults: 256 KiB of message and of
	// output, a 64 KiB frame, the input and the output ring.
	layout := ws_session_slot_layout(ws_session_config_resolve({}) or_else {})
	testing.expect_value(t, layout.bytes, slot)
	testing.expect(t, slot >= 2 * WS_DEFAULT_MESSAGE_BYTES + WS_DEFAULT_FRAME_BYTES + WS_READ_BYTES, "every part")
	testing.expect_value(t, WS_DEFAULT_MESSAGE_BYTES, 256 * 1024)
}

// A zero max_connections becomes what the limit's connection share holds
// (server_memory_connections), each TLS slot with its four reserve
// records; an explicit count past it is short.
@(test)
server_memory_connections_fit_the_connection_share :: proc(t: ^testing.T) {
	limit := i64(256 << 20)
	needs := Server_Memory_Shape{h3_block_bytes = h3_request_block_bytes({}), workers = 2, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = {.HTTP1, .HTTP2}, tls = true}
	rest := limit - 2 * SERVER_WORKER_FIXED_BYTES
	stride := server_connection_stride(needs.protocols, true)
	testing.expect_value(t, stride, server_connection_stride(needs.protocols, false) + SERVER_TLS_CONTROL_BYTES)
	fit := server_memory_connections(limit, needs)
	testing.expect_value(t, fit, int(rest / 100 * SERVER_CONNECTION_SHARE_PERCENT / i64(stride)))
	needs.connections = fit
	testing.expect_value(t, server_memory_plan(limit, needs).shortfall_bytes, i64(0))
	needs.connections = fit + 1
	testing.expect(t, server_memory_plan(limit, needs).shortfall_bytes > 0, "one more is short")
}

// A released server settles what it kept for its websocket sessions under
// the keeps' lock, and a session destroyed at the same moment gives its slot
// back under the same lock: however the two race, the session is counted
// once, and the keep goes once no session holds a slot. The destroy runs
// at the worst moment, between the count and the listing
// (server_ws_keep_settle_hook): it must wait for the settle, and so find
// the keep and release it.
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
		// The destroy completes now unless the settle holds it off.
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

// The late destroy of the keep race test, run from the settle's hook.
SMK_Race :: struct {
	pool:      ^budget.Block_Pool,
	slot:      [^]u8,
	destroyer: ^thread.Thread,
	given:     sync.Sema,
}

smk_race: SMK_Race
