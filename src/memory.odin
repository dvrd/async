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
// The request pools of HTTP/1.1 and HTTP/3's records (stage 1 of plan 148)
// and HTTP/3's request blocks are on the region; what is not on a pool yet still allocates from
// the heap, inside the rest of memory_limit, which the gauge counts and the
// shed and stop lines judge. That rest is not reserved: each stage that
// moves a structure onto a pool grows the region by it.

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

// The pools of a server, in their order in its plan and region.
SERVER_POOL_REQUEST_BLOCK :: 0
SERVER_POOL_REQUEST_LARGE :: 1
SERVER_POOL_H3_REQUEST :: 2
SERVER_POOL_H3_PAGE :: 3
SERVER_POOLS :: 4

// What the least plan holds per worker and for the overflow
// (budget.sharded_pool_init's workers + 1 shares): a request block each for
// one request's head buffers and its arena's first block, and one large
// slot.
SERVER_MIN_BLOCKS_PER_SHARE :: 2
SERVER_MIN_LARGE_PER_SHARE :: 1
// And for HTTP/3, a request block each: one request at a time.
SERVER_MIN_H3_PER_SHARE :: 1

// The largest memory_limit server_memory_required searches: 2^62 bytes.
SERVER_MEMORY_SEARCH_MAX :: i64(1) << 62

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

// What a server's plan derives from besides its memory_limit: its workers,
// its request arenas' request_bytes (a multiple of REQUEST_BLOCK_BYTES), its
// HTTP/3 request blocks' bytes (http3.request_block_bytes of its listeners'
// configuration) and the protocols it speaks.
Server_Memory_Shape :: struct {
	workers:        int,
	request_bytes:  int,
	h3_block_bytes: int,
	protocols:      bit_set[Protocol],
}

// The pools memory_limit (limit) gives a server of shape: the request share
// of what the workers leave, request.large's part of it in request_bytes
// slots and the rest in REQUEST_BLOCK_BYTES blocks, and the HTTP/3 share in
// request blocks. A pool is planned empty when the server speaks none of the
// protocols that use it: the request pools serve HTTP/1.1's request arenas
// and HTTP/3's record arenas, h3.request HTTP/3 alone.
server_memory_plan :: proc(limit: i64, shape: Server_Memory_Shape) -> Server_Memory_Plan {
	plan := server_memory_plan_counts(limit, shape)

	if !server_memory_plan_enough(plan, shape) {
		plan.shortfall_bytes = server_memory_required(shape) - limit
		assert(plan.shortfall_bytes > 0)
	}

	return plan
}

server_memory_plan_counts :: proc(limit: i64, shape: Server_Memory_Shape) -> Server_Memory_Plan {
	assert(limit > 0)
	assert(shape.workers > 0)
	assert(shape.request_bytes >= REQUEST_BLOCK_BYTES)
	assert(shape.request_bytes % REQUEST_BLOCK_BYTES == 0)
	assert(shape.request_bytes <= H1_MAX_REQUEST_BYTES)
	assert(shape.h3_block_bytes > 0)
	assert(shape.h3_block_bytes % budget.BLOCK_ALIGNMENT == 0)
	request_bytes := shape.request_bytes
	rest := max(limit - i64(shape.workers) * SERVER_WORKER_FIXED_BYTES, 0)
	request := rest / 100 * SERVER_REQUEST_SHARE_PERCENT
	large := request / 100 * SERVER_LARGE_SHARE_PERCENT
	h3 := rest / 100 * SERVER_H3_SHARE_PERCENT
	plan := Server_Memory_Plan { limit_bytes = limit }
	plan.specs[SERVER_POOL_REQUEST_BLOCK] = {
		name    = "request.block",
		stride  = REQUEST_BLOCK_BYTES,
		count   = int((request - large) / REQUEST_BLOCK_BYTES),
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	plan.specs[SERVER_POOL_REQUEST_LARGE] = {
		name    = "request.large",
		stride  = request_bytes,
		count   = int(large / i64(request_bytes)),
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	h3_requests := int(h3 / i64(shape.h3_block_bytes + http3.SLOT_PAGE_BYTES))
	plan.specs[SERVER_POOL_H3_REQUEST] = {
		name    = "h3.request",
		stride  = shape.h3_block_bytes,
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

	if shape.protocols & { .HTTP1, .HTTP3 } == {} {
		plan.specs[SERVER_POOL_REQUEST_BLOCK].count = 0
		plan.specs[SERVER_POOL_REQUEST_LARGE].count = 0
	}

	if .HTTP3 not_in shape.protocols {
		plan.specs[SERVER_POOL_H3_REQUEST].count = 0
		plan.specs[SERVER_POOL_H3_PAGE].count = 0
	}

	return plan
}

// Each share of each pool the server's protocols use holds the least a
// worker needs to serve a request.
server_memory_plan_enough :: proc(plan: Server_Memory_Plan, shape: Server_Memory_Shape) -> bool {
	shares := shape.workers + 1

	if shape.protocols & { .HTTP1, .HTTP3 } != {} {
		blocks := plan.specs[SERVER_POOL_REQUEST_BLOCK].count
		large := plan.specs[SERVER_POOL_REQUEST_LARGE].count

		if blocks / shares < SERVER_MIN_BLOCKS_PER_SHARE do return false
		if large / shares < SERVER_MIN_LARGE_PER_SHARE do return false
	}

	if .HTTP3 in shape.protocols {
		h3 := plan.specs[SERVER_POOL_H3_REQUEST].count

		if h3 / shares < SERVER_MIN_H3_PER_SHARE do return false
	}

	return true
}

// The least memory_limit whose plan is enough: a binary search, since the
// counts never fall as the limit grows and the shares round down at each
// step, which no closed form inverts exactly.
server_memory_required :: proc(shape: Server_Memory_Shape) -> i64 {
	low, high := i64(1), SERVER_MEMORY_SEARCH_MAX

	assert(server_memory_enough_at(high, shape))
	for low < high {
		middle := low + (high - low) / 2

		if server_memory_enough_at(middle, shape) {
			high = middle
		} else {
			low = middle + 1
		}
	}

	return low
}

server_memory_enough_at :: proc(limit: i64, shape: Server_Memory_Shape) -> bool {
	plan := server_memory_plan_counts(limit, shape)

	return server_memory_plan_enough(plan, shape)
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

	memory.pools[SERVER_POOL_REQUEST_BLOCK] = budget.sharded_pool_view(
		&s._blocks.blocks,
		s._plan.specs[SERVER_POOL_REQUEST_BLOCK].name,
	)
	memory.pools[SERVER_POOL_REQUEST_LARGE] = budget.sharded_pool_view(
		&s._blocks.large,
		s._plan.specs[SERVER_POOL_REQUEST_LARGE].name,
	)
	memory.pools[SERVER_POOL_H3_REQUEST] = budget.sharded_pool_view(
		&s._h3_requests.requests,
		s._plan.specs[SERVER_POOL_H3_REQUEST].name,
	)
	memory.pools[SERVER_POOL_H3_PAGE] = budget.sharded_pool_view(
		&s._h3_requests.pages,
		s._plan.specs[SERVER_POOL_H3_PAGE].name,
	)

	return memory
}

// Reserves the server's region for s._plan, prefaulting its pools, and
// carves the pools its protocols use from it. On error nothing is kept.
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
		// No pool: a server with neither HTTP/1.1 nor HTTP/3.
		return nil
	}

	error: budget.Error

	if s._config.protocols & { .HTTP1, .HTTP3 } != {} {
		blocks := budget.region_slice(&s._region, plan, SERVER_POOL_REQUEST_BLOCK)
		large := budget.region_slice(&s._region, plan, SERVER_POOL_REQUEST_LARGE)
		error = block_pools_init(
			&s._blocks,
			&s._gauge,
			workers,
			blocks,
			large,
			s._config.request_bytes,
			s._config.allocator,
		)
	}

	if error == nil && .HTTP3 in s._config.protocols {
		requests := budget.region_slice(&s._region, plan, SERVER_POOL_H3_REQUEST)
		pages := budget.region_slice(&s._region, plan, SERVER_POOL_H3_PAGE)
		error = h3_request_pools_init(
			&s._h3_requests,
			&s._gauge,
			workers,
			requests,
			plan.specs[SERVER_POOL_H3_REQUEST].stride,
			pages,
			s._config.allocator,
		)
	}

	if error != nil {
		block_pools_destroy(&s._blocks)
		budget.region_release(&s._region)
		return budget_allocator_failure(error)
	}

	return nil
}

// Destroys the pools and gives the region back. No block may be out.
server_memory_end :: proc(s: ^Server) {
	block_pools_destroy(&s._blocks)
	h3_request_pools_destroy(&s._h3_requests)
	budget.region_release(&s._region)
}
