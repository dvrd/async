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

import "core:sync"
import "core:time"
import "budget"
import http3 "http/v3"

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

// What one TLS connection holds at once at most: its received record, its
// plaintext and its Stream's staging, a record each, and the engine's
// sealed batch and its Stream's outgoing plaintext, a batch each. HTTP/2
// reads its frames into one record more (its ingress).
SERVER_TLS_CONNECTION_RECORDS :: 3
SERVER_TLS_CONNECTION_BATCHES :: 2
SERVER_TLS_HTTP2_RECORDS :: 1

// The pools of a server, in their order in its plan and region.
SERVER_POOL_REQUEST_BLOCK :: 0
SERVER_POOL_REQUEST_LARGE :: 1
SERVER_POOL_H3_REQUEST :: 2
SERVER_POOL_H3_PAGE :: 3
SERVER_POOL_TLS_RECORD :: 4
SERVER_POOL_TLS_BATCH :: 5
SERVER_POOL_H1_BUFFER :: 6
SERVER_POOLS :: 7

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
}

// The needs of a server with resolved settings and workers workers.
server_memory_shape :: proc(settings: Server_Config, workers: int) -> Server_Memory_Shape {
	_, secure := settings.tls.?

	return {
		workers = workers,
		request_bytes = settings.request_bytes,
		h3_block_bytes = h3_request_block_bytes(settings.http3),
		protocols = settings.protocols,
		tls = secure,
		head_bytes = settings.http1.max_head_bytes,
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
	records := server_tls_connection_records(needs.protocols)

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

	return plan
}

// The slot of h1.buffer for needs' head bytes.
server_h1_buffer_bytes :: proc(needs: Server_Memory_Shape) -> int {
	head := needs.head_bytes if needs.head_bytes > 0 else H1_DEFAULT_HEAD_BYTES

	return h1_buffer_bytes(head)
}

// The records one TLS connection holds at most at once.
server_tls_connection_records :: proc(protocols: bit_set[Protocol]) -> int {
	if .HTTP2 in protocols {
		return SERVER_TLS_CONNECTION_RECORDS + SERVER_TLS_HTTP2_RECORDS
	}

	return SERVER_TLS_CONNECTION_RECORDS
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

	if needs.tls && needs.protocols & { .HTTP1, .HTTP2 } != {} {
		records := server_tls_connection_records(needs.protocols)
		connections := plan.specs[SERVER_POOL_TLS_RECORD].count / records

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
	}

	sharded := [SERVER_POOLS]^budget.Sharded_Pool {
		SERVER_POOL_REQUEST_BLOCK = &s._blocks.blocks,
		SERVER_POOL_REQUEST_LARGE = &s._blocks.large,
		SERVER_POOL_H3_REQUEST    = &s._h3_requests.requests,
		SERVER_POOL_H3_PAGE       = &s._h3_requests.pages,
		SERVER_POOL_TLS_RECORD    = &s._records.records,
		SERVER_POOL_TLS_BATCH     = &s._records.batches,
		SERVER_POOL_H1_BUFFER     = &s._blocks.buffers,
	}

	for pool, index in sharded {
		memory.pools[index] = budget.sharded_pool_view(pool, s._plan.specs[index].name)
		memory.pools[index].stride = s._plan.specs[index].stride
		memory.pools[index].count = s._plan.specs[index].count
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

	s._padding = s._region.prefaulted_bytes - s._blocks.counted - s._records.counted
	s._padding -= s._h3_requests.counted
	assert(s._padding >= 0)
	assert(s._padding < budget.REGION_MAX_POOLS * budget.BLOCK_ALIGNMENT + budget.REGION_PAGE_BYTES)
	sync.atomic_add(&s._gauge.shards[0].bytes, s._padding)
	return nil
}

// Destroys the pools and gives the region back. No block may be out.
server_memory_end :: proc(s: ^Server) {
	sync.atomic_sub(&s._gauge.shards[0].bytes, s._padding)
	s._padding = 0
	tls_record_pool_destroy(&s._records)
	h3_request_pools_destroy(&s._h3_requests)
	block_pools_destroy(&s._blocks)
	budget.region_release(&s._region)
}
