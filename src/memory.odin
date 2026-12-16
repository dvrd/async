package async

// A server's memory, planned and reserved at server_begin (plan 148,
// TIGER_STYLE.md: all memory statically allocated at startup, nothing after,
// refuse at exhaustion). memory_limit, explicit or three quarters of what the
// machine allows (budget.machine_memory_limit), is the most the server may
// hold. server_memory_plan turns it and the limits into the pools of a
// budget.Memory_Plan; server_begin reserves the pools' bytes and prefaults
// them at once, so a machine without the memory refuses the server at
// startup instead of killing it later.
//
// The pools of plan 148's stages are on the region; what is not on a pool
// yet still allocates from the heap, inside the rest of memory_limit, which
// the gauge counts and the shed and stop lines judge. That rest is not
// reserved: each stage that moves a structure onto a pool grows the region
// by it.

import "base:intrinsics"
import "core:mem"
import "core:sync"
import "core:time"
import "budget"
import http3 "http/v3"
import rt "runtime"
import tls_api "tls"

// Built with -define:ASYNC_MEMORY_LIMIT=<bytes>, a zero
// Server_Config.memory_limit is that many bytes instead of the machine's
// default. Every server prefaults its pools at startup, so a program that
// begins many servers, such as a test suite, builds with a small one: the
// test harness passes it for every suite of the root package.
SERVER_BUILD_MEMORY_LIMIT :: #config(ASYNC_MEMORY_LIMIT, 0)
#assert(SERVER_BUILD_MEMORY_LIMIT >= 0)

// The most bytes one request's arena holds by default (plan 148, 4.5).
SERVER_DEFAULT_REQUEST_BYTES :: H1_DEFAULT_REQUEST_BYTES

// What each worker holds outside any pool (plan 148, 4.2, F_w): its temp
// arena, 65,536, the QUIC scratch, 327,635, and the GSO batch, 131,400.
// memory_limit less this per worker is what the shares divide.
SERVER_WORKER_FIXED_BYTES :: 65_536 + 327_635 + 131_400

// The share of the rest the request pools take (plan 148, 4.2: blocks,
// 25%), and of it the share request.large takes; request.block has the
// remainder.
SERVER_REQUEST_SHARE_PERCENT :: 25
SERVER_LARGE_SHARE_PERCENT :: 25
// The share of the rest h3.request and h3.slot_page take: the request blocks
// of the HTTP/3 listeners (http3.Live_Config.request_pool), one for each
// request stream they hold at once across their connections, and as many
// pages of stream slots (page_pool), so that every request could need a page
// of its own. At 1 GiB and four workers about 1,900 requests of the default
// field limits.
SERVER_H3_SHARE_PERCENT :: 10

// The share of the rest the TLS record pools take (plan 148, 4.2: the I/O
// records of the TCP connection class, 40%, which the kernel's socket
// allowance shares once it is planned).
SERVER_TLS_SHARE_PERCENT :: 15

// The share of the rest the HTTP/1.1 grown buffers take (h1.buffer: a head,
// a response head or a chunked body's staging past its start region), of
// the TCP connection class too.
SERVER_H1_BUFFER_SHARE_PERCENT :: 5

// The share of the rest the connection records may take at most: the TCP
// connection class less the TLS and HTTP/1.1 buffer shares. Their count is
// max_connections, whatever the limit; a limit whose share cannot hold
// them is too small.
SERVER_CONNECTION_SHARE_PERCENT :: 20

// The share of the rest the HTTP/2 request records take (server.request,
// one per request a handler serves; HTTP/3's records live in their
// requests' arenas).
SERVER_REQUEST_RECORD_SHARE_PERCENT :: 2

// The share of the rest the websocket sessions take (plan 148, 4.2: WS
// session slot, 5%).
SERVER_WS_SESSION_SHARE_PERCENT :: 5

// What one active TLS connection takes from the pools: its unit of records
// (TLS_UNIT_RECORDS, taken and given back whole, so the TLS share bounds the
// connections that read or write at once, not the connections), and a batch
// for each of its engine's sealed records and its Stream's outgoing
// plaintext. An idle connection takes none.
SERVER_TLS_CONNECTION_BATCHES :: 2
// The control buffer in each TLS connection's slot, for the control records
// it always must be able to send (tls_api.SERVER_ASYNC_CONTROL_BYTES).
SERVER_TLS_CONTROL_BYTES :: 64
#assert(SERVER_TLS_CONTROL_BYTES >= tls_api.SERVER_ASYNC_CONTROL_BYTES)

// The pools of a server, in their order in its plan and region.
SERVER_POOL_REQUEST_BLOCK :: 0
SERVER_POOL_REQUEST_LARGE :: 1
SERVER_POOL_H3_REQUEST :: 2
SERVER_POOL_H3_PAGE :: 3
SERVER_POOL_TLS_RECORD :: 4
SERVER_POOL_TLS_BATCH :: 5
SERVER_POOL_H1_BUFFER :: 6
SERVER_POOL_CONNECTION :: 7
SERVER_POOL_REQUEST_RECORD :: 8
SERVER_POOL_WS_SESSION :: 9
SERVER_POOLS :: 10

// What the least plan holds per worker and for the overflow
// (budget.sharded_pool_init's workers + 1 shares): a request block each for
// one request's head buffers and its arena's first block, and one large
// slot; one TLS connection's records and batches; and one request's grown
// buffers, its head, its response head and its staging.
SERVER_MIN_BLOCKS_PER_SHARE :: 2
SERVER_MIN_LARGE_PER_SHARE :: 1
// And for HTTP/3, a request block each: one request at a time.
SERVER_MIN_H3_PER_SHARE :: 1
SERVER_MIN_TLS_PER_SHARE :: 1
SERVER_MIN_H1_BUFFERS_PER_SHARE :: 3
SERVER_MIN_REQUEST_RECORDS_PER_SHARE :: 1
SERVER_MIN_WS_SESSIONS :: 1

// The largest memory_limit server_memory_required searches: 2^62 bytes.
SERVER_MEMORY_SEARCH_MAX :: i64(1) << 62

// What a server's plan derives from besides memory_limit: its workers, its
// request arenas' cap (a multiple of REQUEST_BLOCK_BYTES), the protocols it
// serves, whether over TLS, and HTTP/1.1's max_head_bytes (zero:
// H1_DEFAULT_HEAD_BYTES), which sizes its grown buffers
// (server_memory_shape).
Server_Memory_Shape :: struct {
	workers:        int,
	request_bytes:  int,
	// HTTP/3's request blocks (http3.request_block_bytes of its listeners'
	// configuration).
	h3_block_bytes: int,
	protocols:      bit_set[Protocol],
	tls:           bool,
	head_bytes:    int,
	connections:   int,
	// A websocket session's slot (ws_session_slot_bytes of the server's
	// websocket_limits); zero plans no session.
	ws_session:    int,
}

// A server's pools. shortfall_bytes is how much more memory_limit the least
// plan needs (server_memory_required); zero when the pools are enough.
Server_Memory_Plan :: struct {
	specs:           [SERVER_POOLS]budget.Pool_Spec,
	limit_bytes:     i64,
	shortfall_bytes: i64,
}

// How a server's memory went, for an operator (server_memory).
Server_Memory :: struct {
	// memory_limit as the server resolved it.
	limit_bytes:       i64,
	// The address space reserved at startup: the pools' bytes, rounded up
	// to a page, all prefaulted and resident since, and how long touching
	// each of their pages took (budget.region_reserve).
	reserved_bytes:    i64,
	prefaulted_bytes:  i64,
	prefault_duration: time.Duration,
	// What the shed (95%) and stop (98%) lines judge: the gauge, which
	// counts the prefaulted bytes and what the heap still holds, plus the
	// root scope's used bytes when it is managed.
	used_bytes:        i64,
	pools:             [SERVER_POOLS]budget.Pool_View,
	// TLS record units (plan 148, 4.4): the waits for one begun, the
	// connections cut to free one for the waiters (parked on their peer
	// below record_min_rate), those cut at record_wait_timeout, and those
	// shed past record_wait_shed instead of queueing.
	record_waits, record_evictions, record_wait_cuts, record_wait_sheds: int,
}

// The needs of a server with resolved settings and workers workers.
server_memory_shape :: proc(settings: Server_Config, workers: int) -> Server_Memory_Shape {
	_, secure := settings.tls.?
	// HTTP/1.1 upgrades always; HTTP/2 and HTTP/3 only with websocket on.
	sessions := .HTTP1 in settings.protocols || settings.websocket
	// server_config_resolve checked websocket_limits.
	ws_slot, _ := ws_session_slot_bytes(settings.websocket_limits)

	return {
		workers = workers,
		request_bytes = settings.request_bytes,
		h3_block_bytes = h3_request_block_bytes(settings.http3),
		protocols = settings.protocols,
		tls = secure,
		head_bytes = settings.http1.max_head_bytes,
		connections = settings.max_connections,
		ws_session = ws_slot if sessions else 0,
	}
}

// The pools memory_limit (limit) gives a server of needs:
// - the request pools, only when it serves HTTP/1.1: the request share of
//   what the workers leave, request.large's part of it in request_bytes
//   slots and the rest in REQUEST_BLOCK_BYTES blocks;
// - the TLS record pools, only over TLS with HTTP/1.1 or HTTP/2: the TLS
//   share in whole connections' records and batches
//   (server_tls_connection_records);
// - h1.buffer, only when it serves HTTP/1.1: the HTTP/1.1 buffer share in
//   slots of h1_buffer_bytes(head_bytes).
// A pool a server does not use is planned empty, and reserves nothing.
server_memory_plan :: proc(limit: i64, needs: Server_Memory_Shape) -> Server_Memory_Plan {
	plan := server_memory_plan_counts(limit, needs)

	if !server_memory_plan_enough(plan, needs) {
		plan.shortfall_bytes = server_memory_required(needs) - limit
		assert(plan.shortfall_bytes > 0)
	}

	return plan
}

server_memory_plan_counts :: proc(limit: i64, needs: Server_Memory_Shape) -> Server_Memory_Plan {
	assert(limit > 0)
	assert(needs.workers > 0)
	assert(needs.request_bytes >= REQUEST_BLOCK_BYTES)
	assert(needs.request_bytes % REQUEST_BLOCK_BYTES == 0)
	assert(needs.request_bytes <= H1_MAX_REQUEST_BYTES)
	assert(needs.h3_block_bytes > 0)
	assert(needs.h3_block_bytes % budget.BLOCK_ALIGNMENT == 0)
	rest := max(limit - i64(needs.workers) * SERVER_WORKER_FIXED_BYTES, 0)
	plan := Server_Memory_Plan { limit_bytes = limit }
	request, large: i64

	if needs.protocols & { .HTTP1, .HTTP3 } != {} {
		request = rest / 100 * SERVER_REQUEST_SHARE_PERCENT
		large = request / 100 * SERVER_LARGE_SHARE_PERCENT
	}

	plan.specs[SERVER_POOL_REQUEST_BLOCK] = {
		name    = "request.block",
		stride  = REQUEST_BLOCK_BYTES,
		count   = int((request - large) / REQUEST_BLOCK_BYTES),
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	plan.specs[SERVER_POOL_REQUEST_LARGE] = {
		name    = "request.large",
		stride  = needs.request_bytes,
		count   = int(large / i64(needs.request_bytes)),
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	h3_requests := 0

	if .HTTP3 in needs.protocols {
		h3 := rest / 100 * SERVER_H3_SHARE_PERCENT
		h3_requests = int(h3 / i64(needs.h3_block_bytes + http3.SLOT_PAGE_BYTES))
	}

	plan.specs[SERVER_POOL_H3_REQUEST] = {
		name    = "h3.request",
		stride  = needs.h3_block_bytes,
		count   = h3_requests,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	plan.specs[SERVER_POOL_H3_PAGE] = {
		name    = "h3.slot_page",
		stride  = http3.SLOT_PAGE_BYTES,
		count   = h3_requests,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	connections := 0
	records := TLS_UNIT_RECORDS

	if needs.tls && needs.protocols & { .HTTP1, .HTTP2 } != {} {
		share := rest / 100 * SERVER_TLS_SHARE_PERCENT
		unit := i64(records * TLS_RECORD_STRIDE + SERVER_TLS_CONNECTION_BATCHES * TLS_BATCH_STRIDE)
		connections = int(share / unit)
	}

	plan.specs[SERVER_POOL_TLS_RECORD] = {
		name    = "tls.record",
		stride  = TLS_RECORD_STRIDE,
		count   = connections * records,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	plan.specs[SERVER_POOL_TLS_BATCH] = {
		name    = "tls.batch",
		stride  = TLS_BATCH_STRIDE,
		count   = connections * SERVER_TLS_CONNECTION_BATCHES,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	buffer := server_h1_buffer_bytes(needs)
	buffers: i64

	if .HTTP1 in needs.protocols {
		buffers = rest / 100 * SERVER_H1_BUFFER_SHARE_PERCENT / i64(buffer)
	}

	plan.specs[SERVER_POOL_H1_BUFFER] = {
		name    = "h1.buffer",
		stride  = buffer,
		count   = int(buffers),
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	connections_count := 0

	if needs.protocols & { .HTTP1, .HTTP2 } != {} {
		connections_count = needs.connections
	}

	plan.specs[SERVER_POOL_CONNECTION] = {
		name   = "server.connection",
		stride = server_connection_stride(needs.protocols, needs.tls),
		count  = connections_count,
		align  = budget.BLOCK_ALIGNMENT,
	}

	requests: i64
	record := server_block_round(size_of(Server_Request))

	if .HTTP2 in needs.protocols {
		requests = rest / 100 * SERVER_REQUEST_RECORD_SHARE_PERCENT / i64(record)
	}

	sessions: i64

	if needs.ws_session > 0 && needs.protocols & { .HTTP1, .HTTP2, .HTTP3 } != {} {
		sessions = rest / 100 * SERVER_WS_SESSION_SHARE_PERCENT / i64(needs.ws_session)
	}

	plan.specs[SERVER_POOL_WS_SESSION] = {
		name    = "ws.session",
		stride  = max(needs.ws_session, BUDGET_BLOCK_ALIGNMENT),
		count   = int(sessions),
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	plan.specs[SERVER_POOL_REQUEST_RECORD] = {
		name    = "server.request",
		stride  = record,
		count   = int(requests),
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	return plan
}

// size rounded up to a block's alignment.
server_block_round :: proc(size: int) -> int {
	align := BUDGET_BLOCK_ALIGNMENT

	return (size + align - 1) &~ (align - 1)
}

// A connection's slot: its Server_Connection; with HTTP/2, the H2_Server it
// serves HTTP/2 with (server_connection_h2_record); over TLS, the control
// buffer its engine seals its control records in
// (server_connection_tls_control), so it can always send an alert and fail
// cleanly. Every record buffer comes from the pools, while it is active.
server_connection_stride :: proc(protocols: bit_set[Protocol], tls: bool) -> int {
	stride := server_block_round(size_of(Server_Connection))

	if .HTTP2 in protocols {
		stride += server_block_round(size_of(H2_Server))
	}

	if tls {
		stride += SERVER_TLS_CONTROL_BYTES
	}

	return stride
}

// The control buffer in conn's slot (server_connection_stride); nil for a
// server built by hand without the pool, or in cleartext.
server_connection_tls_control :: proc(conn: ^Server_Connection) -> []u8 {
	s := conn.server
	spec := s._plan.specs[SERVER_POOL_CONNECTION]
	_, secure := s._config.tls.?

	if s._records_pools.connections == nil || !secure {
		return nil
	}

	at := spec.stride - SERVER_TLS_CONTROL_BYTES

	assert(at >= server_block_round(size_of(Server_Connection)))
	return (cast([^]u8)conn)[at:][:SERVER_TLS_CONTROL_BYTES]
}

// The slot of h1.buffer for needs' head bytes.
server_h1_buffer_bytes :: proc(needs: Server_Memory_Shape) -> int {
	head := needs.head_bytes if needs.head_bytes > 0 else H1_DEFAULT_HEAD_BYTES

	return h1_buffer_bytes(head)
}

// The connections limit's connection share holds (at least one: a share
// too small for it is the least plan's shortfall).
server_memory_connections :: proc(limit: i64, needs: Server_Memory_Shape) -> int {
	assert(limit > 0)
	assert(needs.workers > 0)
	rest := max(limit - i64(needs.workers) * SERVER_WORKER_FIXED_BYTES, 0)
	share := rest / 100 * SERVER_CONNECTION_SHARE_PERCENT
	stride := i64(server_connection_stride(needs.protocols, needs.tls))

	return int(max(share / stride, 1))
}

// Each share of each pool the server uses holds the least a worker needs to
// serve one request or connection.
server_memory_plan_enough :: proc(plan: Server_Memory_Plan, needs: Server_Memory_Shape) -> bool {
	shares := needs.workers + 1

	if needs.protocols & { .HTTP1, .HTTP3 } != {} {
		blocks := plan.specs[SERVER_POOL_REQUEST_BLOCK].count
		large := plan.specs[SERVER_POOL_REQUEST_LARGE].count

		if blocks / shares < SERVER_MIN_BLOCKS_PER_SHARE do return false
		if large / shares < SERVER_MIN_LARGE_PER_SHARE do return false
	}

	if .HTTP3 in needs.protocols {
		h3 := plan.specs[SERVER_POOL_H3_REQUEST].count

		if h3 / shares < SERVER_MIN_H3_PER_SHARE do return false
	}

	if .HTTP1 in needs.protocols {
		buffers := plan.specs[SERVER_POOL_H1_BUFFER].count

		if buffers / shares < SERVER_MIN_H1_BUFFERS_PER_SHARE do return false
	}

	if .HTTP2 in needs.protocols {
		requests := plan.specs[SERVER_POOL_REQUEST_RECORD].count

		if requests / shares < SERVER_MIN_REQUEST_RECORDS_PER_SHARE do return false
	}

	if needs.ws_session > 0 {
		sessions := plan.specs[SERVER_POOL_WS_SESSION].count

		// One in all, not one a share: a server that serves websockets
		// rarely plans few, and a share without one takes from the overflow.
		if sessions < SERVER_MIN_WS_SESSIONS do return false
	}

	// The connection records are max_connections whatever the limit: the
	// limit's share must hold them.
	connection := plan.specs[SERVER_POOL_CONNECTION]
	rest := max(plan.limit_bytes - i64(needs.workers) * SERVER_WORKER_FIXED_BYTES, 0)
	share := rest / 100 * SERVER_CONNECTION_SHARE_PERCENT

	if i64(connection.count) * i64(connection.stride) > share do return false

	if needs.tls && needs.protocols & { .HTTP1, .HTTP2 } != {} {
		connections := plan.specs[SERVER_POOL_TLS_RECORD].count / TLS_UNIT_RECORDS

		batches := plan.specs[SERVER_POOL_TLS_BATCH].count

		assert(batches == connections * SERVER_TLS_CONNECTION_BATCHES)
		if connections / shares < SERVER_MIN_TLS_PER_SHARE do return false
	}

	return true
}

// The least memory_limit whose plan is enough: a binary search, since the
// counts never fall as the limit grows and the shares round down at each
// step, which no closed form inverts exactly.
server_memory_required :: proc(needs: Server_Memory_Shape) -> i64 {
	low, high := i64(1), SERVER_MEMORY_SEARCH_MAX

	assert(server_memory_enough_at(high, needs))
	for low < high {
		middle := low + (high - low) / 2

		if server_memory_enough_at(middle, needs) {
			high = middle
		} else {
			low = middle + 1
		}
	}

	return low
}

server_memory_enough_at :: proc(limit: i64, needs: Server_Memory_Shape) -> bool {
	plan := server_memory_plan_counts(limit, needs)

	return server_memory_plan_enough(plan, needs)
}

// An explicit memory_limit past what the machine lets the process use
// (budget.machine_memory_bytes) would be reserved and prefaulted only to be
// killed: refused. A machine that reports no bound refuses none.
server_memory_limit_allowed :: proc(limit: i64) -> bool {
	machine := budget.machine_memory_read(budget.machine_source_system())
	bound := budget.machine_memory_bytes(machine)

	return bound == 0 || limit <= bound
}

// A zero memory_limit: the build's ASYNC_MEMORY_LIMIT when set, otherwise
// three quarters of the least of the machine's bounds (its cgroup, its
// rlimits, its physical memory). Zero when the machine reports none.
server_memory_limit_default :: proc() -> i64 {
	when SERVER_BUILD_MEMORY_LIMIT > 0 {
		return SERVER_BUILD_MEMORY_LIMIT
	} else {
		machine := budget.machine_memory_read(budget.machine_source_system())

		return budget.machine_memory_limit(machine)
	}
}

// request_bytes rounded up to whole request blocks.
server_request_bytes :: proc(request_bytes: int) -> int {
	blocks := (request_bytes + REQUEST_BLOCK_BYTES - 1) / REQUEST_BLOCK_BYTES

	return blocks * REQUEST_BLOCK_BYTES
}

// Where the server's memory went: its limit, its reservation, its prefault
// and each pool's slots. On any thread while the server runs; the pools'
// counts are read as their workers last wrote them (budget.Pool_View).
server_memory :: proc(s: ^Server) -> Server_Memory {
	if !server_valid(s) {
		return {}
	}

	memory := Server_Memory {
		limit_bytes       = s._config.memory_limit,
		reserved_bytes    = s._region.reserved_bytes,
		prefaulted_bytes  = s._region.prefaulted_bytes,
		prefault_duration = s._region.prefault_duration,
		used_bytes        = server_accounted_bytes(s),
		record_waits      = sync.atomic_load(&s._record_waits),
		record_evictions  = sync.atomic_load(&s._record_evictions),
		record_wait_cuts  = sync.atomic_load(&s._record_wait_cuts),
		record_wait_sheds = sync.atomic_load(&s._record_wait_sheds),
	}

	sharded := [SERVER_POOLS]^budget.Sharded_Pool {
		SERVER_POOL_REQUEST_BLOCK = &s._blocks.blocks,
		SERVER_POOL_REQUEST_LARGE = &s._blocks.large,
		SERVER_POOL_H3_REQUEST    = &s._h3_requests.requests,
		SERVER_POOL_H3_PAGE       = &s._h3_requests.pages,
		SERVER_POOL_TLS_RECORD    = &s._records.records,
		SERVER_POOL_TLS_BATCH     = &s._records.batches,
		SERVER_POOL_H1_BUFFER     = &s._blocks.buffers,
		SERVER_POOL_REQUEST_RECORD = &s._records_pools.requests,
		SERVER_POOL_WS_SESSION     = &s._records_pools.sessions,
	}

	for pool, index in sharded {
		if pool == nil {
			continue
		}

		memory.pools[index] = budget.sharded_pool_view(pool, s._plan.specs[index].name)
		memory.pools[index].stride = s._plan.specs[index].stride
		memory.pools[index].count = s._plan.specs[index].count
	}

	connections := &s._records_pools.connection
	memory.pools[SERVER_POOL_CONNECTION] = {
		name   = s._plan.specs[SERVER_POOL_CONNECTION].name,
		stride = s._plan.specs[SERVER_POOL_CONNECTION].stride,
		count  = s._plan.specs[SERVER_POOL_CONNECTION].count,
		used   = budget.block_pool_out(connections),
		peak   = intrinsics.atomic_load_explicit(&connections.peak, .Relaxed),
	}

	return memory
}

// Reserves the server's region for s._plan, prefaulting its pools, and
// carves the request, HTTP/1.1 buffer and TLS record pools from it. On error nothing is kept.
server_memory_begin :: proc(s: ^Server, workers: int) -> Error {
	assert(s._plan.shortfall_bytes == 0)
	plan := budget.Memory_Plan {
		specs        = s._plan.specs[:],
		region_bytes = s._plan.limit_bytes,
		kernel_bytes = 0,
	}

	if error := budget.region_reserve(&s._region, plan); error != nil {
		return budget_allocator_failure(error)
	}

	if s._region.base == nil {
		// No pool: a server that serves no pooled protocol.
		return nil
	}

	if plan.specs[SERVER_POOL_REQUEST_BLOCK].count > 0 {
		error := block_pools_init(
			&s._blocks,
			&s._gauge,
			workers,
			{
				blocks = budget.region_slice(&s._region, plan, SERVER_POOL_REQUEST_BLOCK),
				large = budget.region_slice(&s._region, plan, SERVER_POOL_REQUEST_LARGE),
				buffers = budget.region_slice(&s._region, plan, SERVER_POOL_H1_BUFFER),
				request_bytes = s._config.request_bytes,
				buffer_bytes = plan.specs[SERVER_POOL_H1_BUFFER].stride,
			},
			s._config.allocator,
		)

		if error != nil {
			budget.region_release(&s._region)
			return budget_allocator_failure(error)
		}
	}

	if .HTTP3 in s._config.protocols {
		error := h3_request_pools_init(
			&s._h3_requests,
			&s._gauge,
			workers,
			budget.region_slice(&s._region, plan, SERVER_POOL_H3_REQUEST),
			plan.specs[SERVER_POOL_H3_REQUEST].stride,
			budget.region_slice(&s._region, plan, SERVER_POOL_H3_PAGE),
			s._config.allocator,
		)

		if error != nil {
			block_pools_destroy(&s._blocks)
			budget.region_release(&s._region)
			return budget_allocator_failure(error)
		}
	}

	records, batches: []u8
	if plan.specs[SERVER_POOL_TLS_RECORD].count > 0 {
		records = budget.region_slice(&s._region, plan, SERVER_POOL_TLS_RECORD)
		batches = budget.region_slice(&s._region, plan, SERVER_POOL_TLS_BATCH)
	}

	error := tls_record_pool_init(
		&s._records,
		&s._gauge,
		workers,
		records,
		batches,
		s._config.allocator,
	)

	if error != nil {
		h3_request_pools_destroy(&s._h3_requests)
		block_pools_destroy(&s._blocks)
		budget.region_release(&s._region)
		return budget_allocator_failure(error)
	}

	error = server_record_pools_init(s, plan, workers)

	if error != nil {
		tls_record_pool_destroy(&s._records)
		block_pools_destroy(&s._blocks)
		budget.region_release(&s._region)
		return budget_allocator_failure(error)
	}

	s._padding = s._region.prefaulted_bytes - s._blocks.counted - s._records.counted
	s._padding -= s._h3_requests.counted
	s._padding -= s._records_pools.counted
	assert(s._padding >= 0)
	assert(s._padding < budget.REGION_MAX_POOLS * budget.BLOCK_ALIGNMENT + budget.REGION_PAGE_BYTES)
	sync.atomic_add(&s._gauge.shards[0].bytes, s._padding)
	return nil
}

// Destroys the pools and gives the region back. No block may be out.
server_memory_end :: proc(s: ^Server) {
	sync.atomic_sub(&s._gauge.shards[0].bytes, s._padding)
	s._padding = 0
	keep := server_record_pools_destroy(s)
	tls_record_pool_destroy(&s._records)
	h3_request_pools_destroy(&s._h3_requests)
	block_pools_destroy(&s._blocks)

	if keep == nil {
		budget.region_release(&s._region)
		return
	}

	// A websocket session kept past the server keeps the region mapped until
	// the last such session is destroyed (server_ws_slot_give).
	region := s._region
	s._region = {}
	server_ws_keep_settle(keep, region)
}

// Settles what a released server kept for its websocket sessions, region
// included: with no session held any more, released at once; else counted
// and listed, under the keeps' lock, which every session's slot give takes,
// so a session destroyed meanwhile is either counted out already or finds
// the keep listed (server_ws_slot_give).
server_ws_keep_settle :: proc(keep: ^Server_WS_Keep, region: Budget_Region) {
	sync.mutex_lock(&server_ws_keeps_mu)
	held := budget.sharded_pool_view(&keep.sharded, "").used

	when ODIN_TEST {
		if server_ws_keep_settle_hook != nil do server_ws_keep_settle_hook()
	}

	if held == 0 {
		sync.mutex_unlock(&server_ws_keeps_mu)
		keep.region = region
		server_ws_keep_release(keep)
		return
	}

	// A handler kept a session past the server (it never called
	// ws_session_destroy): its slot, and so the region, stay mapped, so the
	// handler's session does not point into unmapped memory; the count says
	// how many (server_leaked_ws_sessions).
	keep.region, keep.left = region, held
	keep.next = server_ws_keeps
	server_ws_keeps = keep
	sync.atomic_add(&server_ws_sessions_leaked, held)
	sync.mutex_unlock(&server_ws_keeps_mu)
}

// Releases what a server kept for its websocket sessions: none is held.
server_ws_keep_release :: proc(keep: ^Server_WS_Keep) {
	budget.sharded_pool_destroy(&keep.sharded)
	delete(keep.storage, keep.allocator)
	budget.region_release(&keep.region)
	free(keep, keep.allocator)
}

// Websocket sessions whose handlers never destroyed them before their
// server was destroyed, across every server of the process: each kept its
// server's region mapped (a leak the host fixes in its handler) instead of
// aborting the process, until it was destroyed.
server_ws_sessions_leaked: int

// What a released server keeps for the websocket sessions its handlers
// still hold: the sessions' pool, its shards' storage and the region their
// slots are in. left counts the sessions not yet destroyed; the last one's
// destroy releases all of it (server_ws_slot_give). Listed in
// server_ws_keeps; both under server_ws_keeps_mu.
Server_WS_Keep :: struct {
	sharded:   budget.Sharded_Pool,
	storage:   []budget.Block_Pool,
	allocator: mem.Allocator,
	region:    Budget_Region,
	left:      int,
	next:      ^Server_WS_Keep,
}

server_ws_keeps: ^Server_WS_Keep
server_ws_keeps_mu: sync.Mutex

// Test builds only: run by server_ws_keep_settle once it counted the held
// sessions, where a late destroy racing the release would come between the
// count and the listing (a test runs one there).
server_ws_keep_settle_hook: proc()

// Gives a websocket session's slot back to pool, one of the sessions'
// pool's shards. Under the keeps' lock, with the look for what a released
// server kept: the last of its kept sessions releases it. A server's
// release counts its held sessions under the same lock
// (server_ws_keep_settle), so a destroy that races it is counted once.
server_ws_slot_give :: proc(pool: ^budget.Block_Pool, slot: [^]u8) {
	sync.mutex_lock(&server_ws_keeps_mu)
	budget.block_give(pool, slot)
	at := &server_ws_keeps

	for at^ != nil && !server_ws_keep_has(at^, pool) {
		at = &at^.next
	}

	keep := at^

	if keep == nil {
		sync.mutex_unlock(&server_ws_keeps_mu)
		return
	}

	keep.left -= 1

	if keep.left > 0 {
		sync.mutex_unlock(&server_ws_keeps_mu)
		return
	}

	at^ = keep.next
	sync.mutex_unlock(&server_ws_keeps_mu)
	server_ws_keep_release(keep)
}

// Whether pool is one of keep's shards.
server_ws_keep_has :: proc(keep: ^Server_WS_Keep, pool: ^budget.Block_Pool) -> bool {
	for &shard in keep.sharded.pools {
		if &shard == pool do return true
	}

	return false
}

// How many websocket sessions handlers left undestroyed at a server's
// destroy (server_ws_sessions_leaked); zero for a host that destroys each.
server_leaked_ws_sessions :: proc() -> int {
	return sync.atomic_load(&server_ws_sessions_leaked)
}

// A server's connection and request records (plan 148, stage 2):
// server.connection, max_connections slots of a Server_Connection and, with
// HTTP/2, its H2_Server, taken by the accept task alone (connection is its
// fixed pool, connections nil for a server built by hand, which allocates
// them); and server.request, the HTTP/2 and HTTP/3 requests' records,
// sharded by worker. The region's bytes count on the gauge (counted).
Server_Record_Pools :: struct {
	connections: ^budget.Block_Pool,
	connection:  budget.Block_Pool,
	requests:    budget.Sharded_Pool,
	sessions:    budget.Sharded_Pool,
	storage:     []budget.Block_Pool,
	allocator:   mem.Allocator,
	counted:     i64,
	// Taken at init with the sessions' pool, so a release that finds a
	// session still held allocates nothing (server_ws_sessions_keep).
	keep:        ^Server_WS_Keep,
}

server_record_pools_init :: proc(
	s: ^Server,
	plan: Budget_Memory_Plan,
	workers: int,
) -> budget.Error {
	p := &s._records_pools
	p^ = { allocator = s._config.allocator }
	spec := plan.specs[SERVER_POOL_CONNECTION]

	if spec.count > 0 {
		region := budget.region_slice(&s._region, plan, SERVER_POOL_CONNECTION)
		budget.block_pool_init_fixed(&p.connection, region, spec.stride, spec.count, nil) or_return
		p.connections = &p.connection
		p.counted += i64(len(region))
		s._slot_waiter = { wake = server_accept_slot_wake, user = s }
	}

	storage, error := make([]budget.Block_Pool, 2 * workers, p.allocator)

	if error != nil {
		server_record_pools_unwind(s)
		return error
	}

	p.storage = storage

	if plan.specs[SERVER_POOL_WS_SESSION].count > 0 {
		keep, kept := new(Server_WS_Keep, p.allocator)

		if kept != nil {
			server_record_pools_unwind(s)
			return kept
		}

		p.keep = keep
	}

	sharded := [2]struct {
		index: int,
		pool:  ^budget.Sharded_Pool,
	}{{ SERVER_POOL_REQUEST_RECORD, &p.requests }, { SERVER_POOL_WS_SESSION, &p.sessions }}

	for entry, at in sharded {
		planned := plan.specs[entry.index]

		if planned.count == 0 {
			continue
		}

		region := budget.region_slice(&s._region, plan, entry.index)
		shards := storage[at * workers:][:workers]

		if initialized := budget.sharded_pool_init(entry.pool, region, planned.stride, shards);
		   initialized != .None {
			server_record_pools_unwind(s)
			return initialized
		}

		p.counted += i64(len(region))
	}

	sync.atomic_add(&s._gauge.shards[0].bytes, p.counted)
	return nil
}

// Destroys the record pools of a server that failed to begin: no session
// can be held, so what the sessions' pool would keep goes at once.
server_record_pools_unwind :: proc(s: ^Server) {
	if keep := server_record_pools_destroy(s); keep != nil {
		server_ws_keep_settle(keep, {})
	}
}

// Destroys the record pools. No record may be out, and the accept task
// ended its wait for a slot when it stopped accepting (server_close_parked).
// Returns what it kept for the websocket sessions handlers still hold; nil
// when they hold none.
server_record_pools_destroy :: proc(s: ^Server) -> ^Server_WS_Keep {
	p := &s._records_pools

	if p.connections != nil {
		assert(!s._slot_waiter.queued)
		budget.block_pool_destroy(p.connections)
	}

	if p.requests.pools != nil {
		budget.sharded_pool_destroy(&p.requests)
	}

	keep: ^Server_WS_Keep

	if p.sessions.pools != nil {
		// Whether a handler still holds a session is settled under the
		// keeps' lock, with the region in hand (server_ws_keep_settle): the
		// sessions' pool moves out of the Server for that, as the server goes.
		keep = server_ws_sessions_keep(p)
	} else if p.keep != nil {
		free(p.keep, p.allocator)
	}

	if keep == nil do delete(p.storage, p.allocator)
	p.keep = nil
	sync.atomic_sub(&s._gauge.shards[0].bytes, p.counted)
	p^ = {}
	return keep
}

// Moves the sessions' pool out of the Server into the record taken for it
// at init, with the shards: each shard's overflow then points there, so a
// session destroyed after the server's release gives its slot back into
// memory that outlives the Server, never into the released Server.
server_ws_sessions_keep :: proc(p: ^Server_Record_Pools) -> ^Server_WS_Keep {
	keep := p.keep
	assert(keep != nil)
	keep^ = { sharded = p.sessions, storage = p.storage, allocator = p.allocator }

	for &shard in keep.sharded.pools {
		shard.overflow = &keep.sharded.overflow
	}

	keep.sharded.overflow.pools = keep.sharded.pools
	return keep
}

// A zeroed connection record: a slot of server.connection, taken by the
// accept task, or from the server's allocator for a server built by hand.
// .Exhausted with no slot (server_accept_slot holds accept before).
server_connection_take :: proc(s: ^Server) -> (^Server_Connection, budget.Error) {
	pool := s._records_pools.connections

	if pool == nil {
		conn, error := new(Server_Connection, s._allocator)

		return conn, error
	}

	slot, taken := budget.block_take(pool)

	if taken != nil {
		return nil, taken
	}

	conn := cast(^Server_Connection)slot

	mem.zero_item(conn)
	return conn, nil
}

// Gives a connection record back, from any thread, with its H2_Server.
server_connection_give :: proc(s: ^Server, conn: ^Server_Connection) {
	pool := s._records_pools.connections

	if pool == nil {
		if conn.h2 != nil {
			free(conn.h2, s._allocator)
		}

		free(conn, s._allocator)
		return
	}

	budget.block_give(pool, cast([^]u8)conn)
}

// The zeroed H2_Server of conn: in its slot, past its Server_Connection,
// or, for a server built by hand without the pool, from the server's
// allocator as its Server_Connection is (nil when that refuses).
server_connection_h2_record :: proc(conn: ^Server_Connection) -> ^H2_Server {
	s := conn.server

	if s._records_pools.connections == nil {
		h2, _ := new(H2_Server, s._allocator)

		return h2
	}

	assert(.HTTP2 in s._config.protocols)
	at := uintptr(conn) + uintptr(server_block_round(size_of(Server_Connection)))
	h2 := cast(^H2_Server)at

	mem.zero_item(h2)
	return h2
}

// The calling worker's ws.session shard; nil on a thread that is no worker
// or for a server that planned no session.
server_ws_slots :: proc(s: ^Server) -> ^budget.Block_Pool {
	pools := s._records_pools.sessions.pools
	worker := int(rt.current_worker())

	if pools == nil || worker < 1 || worker > len(pools) {
		return nil
	}

	return &pools[worker - 1]
}
