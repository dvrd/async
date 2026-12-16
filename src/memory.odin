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
// Stage 1 of plan 148: the request pools alone are on the region; what is
// not on a pool yet still allocates from the heap, inside the rest of
// memory_limit, which the gauge counts and the shed and stop lines judge.
// That rest is not reserved: each stage that moves a structure onto a pool
// grows the region by it.

import "core:time"
import "budget"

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

// The pools of a server, in their order in its plan and region.
SERVER_POOL_REQUEST_BLOCK :: 0
SERVER_POOL_REQUEST_LARGE :: 1
SERVER_POOLS :: 2

// What the least plan holds per worker and for the overflow
// (budget.sharded_pool_init's workers + 1 shares): a request block each for
// one request's head buffers and its arena's first block, and one large
// slot.
SERVER_MIN_BLOCKS_PER_SHARE :: 2
SERVER_MIN_LARGE_PER_SHARE :: 1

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

// The pools memory_limit (limit) gives a server with workers workers and
// request arenas of request_bytes (a multiple of REQUEST_BLOCK_BYTES): the
// request share of what the workers leave, request.large's part of it in
// request_bytes slots and the rest in REQUEST_BLOCK_BYTES blocks. Only
// HTTP/1.1 uses the request pools yet: a server that does not speak it
// plans them empty, and reserves nothing.
server_memory_plan :: proc(
	limit: i64,
	workers, request_bytes: int,
	protocols: bit_set[Protocol],
) -> Server_Memory_Plan {
	plan := server_memory_plan_counts(limit, workers, request_bytes)

	if .HTTP1 not_in protocols {
		plan.specs[SERVER_POOL_REQUEST_BLOCK].count = 0
		plan.specs[SERVER_POOL_REQUEST_LARGE].count = 0
		return plan
	}

	if !server_memory_plan_enough(plan, workers) {
		plan.shortfall_bytes = server_memory_required(workers, request_bytes) - limit
		assert(plan.shortfall_bytes > 0)
	}

	return plan
}

server_memory_plan_counts :: proc(limit: i64, workers, request_bytes: int) -> Server_Memory_Plan {
	assert(limit > 0)
	assert(workers > 0)
	assert(request_bytes >= REQUEST_BLOCK_BYTES)
	assert(request_bytes % REQUEST_BLOCK_BYTES == 0)
	assert(request_bytes <= H1_MAX_REQUEST_BYTES)
	rest := max(limit - i64(workers) * SERVER_WORKER_FIXED_BYTES, 0)
	request := rest / 100 * SERVER_REQUEST_SHARE_PERCENT
	large := request / 100 * SERVER_LARGE_SHARE_PERCENT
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

	return plan
}

// Each share of each pool holds the least a worker needs to serve a request.
server_memory_plan_enough :: proc(plan: Server_Memory_Plan, workers: int) -> bool {
	shares := workers + 1
	blocks := plan.specs[SERVER_POOL_REQUEST_BLOCK].count
	large := plan.specs[SERVER_POOL_REQUEST_LARGE].count

	if blocks / shares < SERVER_MIN_BLOCKS_PER_SHARE do return false
	return large / shares >= SERVER_MIN_LARGE_PER_SHARE
}

// The least memory_limit whose plan is enough: a binary search, since the
// counts never fall as the limit grows and the shares round down at each
// step, which no closed form inverts exactly.
server_memory_required :: proc(workers, request_bytes: int) -> i64 {
	low, high := i64(1), SERVER_MEMORY_SEARCH_MAX

	assert(server_memory_enough_at(high, workers, request_bytes))
	for low < high {
		middle := low + (high - low) / 2

		if server_memory_enough_at(middle, workers, request_bytes) {
			high = middle
		} else {
			low = middle + 1
		}
	}

	return low
}

server_memory_enough_at :: proc(limit: i64, workers, request_bytes: int) -> bool {
	plan := server_memory_plan_counts(limit, workers, request_bytes)

	return server_memory_plan_enough(plan, workers)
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

	return memory
}

// Reserves the server's region for s._plan, prefaulting its pools, and
// carves the request pools from it. On error nothing is kept.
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
		// No pool: a server without HTTP/1.1.
		return nil
	}

	blocks := budget.region_slice(&s._region, plan, SERVER_POOL_REQUEST_BLOCK)
	large := budget.region_slice(&s._region, plan, SERVER_POOL_REQUEST_LARGE)
	error := block_pools_init(
		&s._blocks,
		&s._gauge,
		workers,
		blocks,
		large,
		s._config.request_bytes,
		s._config.allocator,
	)

	if error != nil {
		budget.region_release(&s._region)
		return budget_allocator_failure(error)
	}

	return nil
}

// Destroys the request pools and gives the region back. No block may be out.
server_memory_end :: proc(s: ^Server) {
	block_pools_destroy(&s._blocks)
	budget.region_release(&s._region)
}
