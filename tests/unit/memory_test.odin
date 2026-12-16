package async

import "core:testing"
import "budget"

H1_ONLY :: bit_set[Protocol]{.HTTP1}

// The request pools take their share of what the workers leave of
// memory_limit: request.large a quarter of it in request_bytes slots, and
// request.block the rest in request blocks.
@(test)
server_memory_plan_shares_the_limit :: proc(t: ^testing.T) {
	limit := i64(1 << 30)
	plan := server_memory_plan(limit, 4, SERVER_DEFAULT_REQUEST_BYTES, H1_ONLY)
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
	carved, valid := budget.memory_plan_carved_bytes({specs = plan.specs[:]})
	testing.expect(t, valid, "laid out")
	testing.expect(t, carved <= request, "within the share")
	testing.expect(t, carved > request - 2 * SERVER_DEFAULT_REQUEST_BYTES, "the share used")
}

// Below the least plan the shortfall says how much more memory_limit it
// needs: exactly enough, since server_memory_required searches for it.
@(test)
server_memory_plan_reports_its_shortfall :: proc(t: ^testing.T) {
	for workers in ([]int{1, 4, 16}) {
		required := server_memory_required(workers, SERVER_DEFAULT_REQUEST_BYTES)
		enough := server_memory_plan(required, workers, SERVER_DEFAULT_REQUEST_BYTES, H1_ONLY)
		testing.expect_value(t, enough.shortfall_bytes, i64(0))
		testing.expect(t, enough.specs[SERVER_POOL_REQUEST_LARGE].count >= workers + 1, "a large slot each")
		testing.expect(t, enough.specs[SERVER_POOL_REQUEST_BLOCK].count >= 2 * (workers + 1), "two blocks each")
		short := server_memory_plan(required - 1, workers, SERVER_DEFAULT_REQUEST_BYTES, H1_ONLY)
		testing.expect_value(t, short.shortfall_bytes, i64(1))
		tiny := server_memory_plan(10_000, workers, SERVER_DEFAULT_REQUEST_BYTES, H1_ONLY)
		testing.expect_value(t, tiny.shortfall_bytes, required - 10_000)
	}
	// Smaller request arenas need less.
	testing.expect(
		t,
		server_memory_required(4, REQUEST_BLOCK_BYTES) <
		server_memory_required(4, SERVER_DEFAULT_REQUEST_BYTES),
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

// Only HTTP/1.1 takes request blocks yet: a server that does not speak it
// plans no request pool, needs no least plan and reserves nothing.
@(test)
server_memory_plan_is_empty_without_http1 :: proc(t: ^testing.T) {
	for protocols in ([]bit_set[Protocol]{{.HTTP2}, {.HTTP3}, {.HTTP2, .HTTP3}}) {
		plan := server_memory_plan(10_000, 4, SERVER_DEFAULT_REQUEST_BYTES, protocols)
		testing.expect_value(t, plan.shortfall_bytes, i64(0))
		testing.expect_value(t, plan.specs[SERVER_POOL_REQUEST_BLOCK].count, 0)
		testing.expect_value(t, plan.specs[SERVER_POOL_REQUEST_LARGE].count, 0)
	}
	both := server_memory_plan(1 << 30, 4, SERVER_DEFAULT_REQUEST_BYTES, {.HTTP1, .HTTP2})
	testing.expect(t, both.specs[SERVER_POOL_REQUEST_BLOCK].count > 0, "HTTP/1.1 beside HTTP/2")
}
