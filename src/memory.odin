package async

import "base:intrinsics"
import "core:mem"
import "core:sync"
import "core:time"
import "budget"
import http2 "http/v2"
import http3 "http/v3"
import "quic"
import rt "runtime"
import tls_api "tls"

SERVER_BUILD_MEMORY_LIMIT :: #config(ASYNC_MEMORY_LIMIT, 0)
#assert(SERVER_BUILD_MEMORY_LIMIT >= 0)

SERVER_DEFAULT_REQUEST_BYTES :: H1_DEFAULT_REQUEST_BYTES

SERVER_WORKER_FIXED_BYTES :: 65_536 + 327_635 + 131_400

SERVER_REQUEST_SHARE_PERCENT :: 23
SERVER_LARGE_SHARE_PERCENT :: 25
SERVER_H3_SHARE_PERCENT :: 10

SERVER_TLS_SHARE_PERCENT :: 15

SERVER_H1_BUFFER_SHARE_PERCENT :: 5

SERVER_CONNECTION_SHARE_PERCENT :: 20

SERVER_WS_SESSION_SHARE_PERCENT :: 5

SERVER_QUIC_STREAM_SHARE_PERCENT :: 10

SERVER_QUIC_RING_SHARE_PERCENT :: 2

SERVER_QUIC_EXTENSION_SHARE_PERCENT :: 2

SERVER_H3_CONNECTIONS_PER_FLIGHT :: 16
SERVER_H3_CONNECTIONS_PER_POST_HANDSHAKE :: 64
SERVER_H3_CONNECTIONS_PER_EARLY_CONTROL :: 256
SERVER_H3_CONNECTIONS_PER_PENDING :: 64

SERVER_H2_PAIR_SHARE_PERCENT :: 2

SERVER_H2_BUFFER_SHARE_PERCENT :: 3

SERVER_H2_EXTENSION_SHARE_PERCENT :: 3
SERVER_H2_EXTENSION_BYTES :: 32 * mem.Kilobyte

SERVER_H3_PLAN_PERCENT :: 88
#assert(SERVER_H3_PLAN_PERCENT < SERVER_LOAD_H3_RETRY)

#assert(
	SERVER_REQUEST_SHARE_PERCENT +
		SERVER_H3_SHARE_PERCENT +
		SERVER_TLS_SHARE_PERCENT +
		SERVER_H1_BUFFER_SHARE_PERCENT +
		SERVER_CONNECTION_SHARE_PERCENT +
		SERVER_WS_SESSION_SHARE_PERCENT +
		SERVER_QUIC_STREAM_SHARE_PERCENT +
		SERVER_QUIC_RING_SHARE_PERCENT +
		SERVER_QUIC_EXTENSION_SHARE_PERCENT +
		SERVER_H2_PAIR_SHARE_PERCENT +
		SERVER_H2_BUFFER_SHARE_PERCENT +
		SERVER_H2_EXTENSION_SHARE_PERCENT <=
	100,
)

SERVER_TLS_CONNECTION_BATCHES :: 2
SERVER_TLS_CONTROL_BYTES :: 64
SERVER_CONNECTIONS_KEPT :: 16
#assert(SERVER_TLS_CONTROL_BYTES >= tls_api.SERVER_ASYNC_CONTROL_BYTES)

SERVER_POOL_REQUEST_BLOCK :: 0
SERVER_POOL_REQUEST_LARGE :: 1
SERVER_POOL_H3_REQUEST :: 2
SERVER_POOL_H3_PAGE :: 3
SERVER_POOL_TLS_RECORD :: 4
SERVER_POOL_TLS_BATCH :: 5
SERVER_POOL_H1_BUFFER :: 6
SERVER_POOL_CONNECTION :: 7
SERVER_POOL_WS_SESSION :: 8
SERVER_POOL_QUIC_STREAM :: 9
SERVER_POOL_QUIC_RING :: 10
SERVER_POOL_H2_PAIR :: 11
SERVER_POOL_H3_CONNECTION :: 12
SERVER_POOL_QUIC_EXTENSION :: 13
SERVER_POOL_QUIC_POST_HANDSHAKE :: 14
SERVER_POOL_QUIC_FLIGHT :: 15
SERVER_POOL_QUIC_EARLY_CONTROL :: 16
SERVER_POOL_H3_PENDING :: 17
SERVER_POOL_H2_BUFFER :: 18
SERVER_POOL_H2_EXTENSION :: 19
SERVER_POOLS :: 20

SERVER_MIN_BLOCKS_PER_SHARE :: 2
SERVER_MIN_LARGE_PER_SHARE :: 1
SERVER_MIN_H3_PER_SHARE :: 1
SERVER_MIN_TLS_PER_SHARE :: 1
SERVER_MIN_H1_BUFFERS_PER_SHARE :: 3
SERVER_MIN_WS_SESSIONS :: 1
SERVER_MIN_QUIC_STREAMS_PER_SHARE :: 4 * quic.STREAM_FLOOR_BLOCKS
SERVER_MIN_QUIC_RINGS_PER_SHARE :: 4
SERVER_MIN_QUIC_EXTENSIONS_PER_SHARE :: 1
SERVER_MIN_QUIC_POST_HANDSHAKES_PER_SHARE :: 1
SERVER_MIN_QUIC_FLIGHTS_PER_SHARE :: 4
SERVER_MIN_QUIC_EARLY_CONTROLS_PER_SHARE :: 1
SERVER_MIN_H3_PENDINGS_PER_SHARE :: 4
SERVER_MIN_H2_PAIRS_PER_SHARE :: 1
SERVER_MIN_H2_BUFFERS_PER_SHARE :: 2
SERVER_MIN_H2_EXTENSIONS_PER_SHARE :: 1

SERVER_MEMORY_SEARCH_MAX :: i64(1) << 62

Server_Memory_Shape :: struct {
	workers:        int,
	request_bytes:  int,
	h3_block_bytes: int,
	h2_buffer_bytes: int,
	h2_heap_bytes:   int,
	protocols:      bit_set[Protocol],
	tls:           bool,
	head_bytes:    int,
	connections:   int,
	h3_connections: int,
	h3_listeners:  int,
	h3_resident:   quic.Stream_Resident,
	ws_session:    int,
}

Server_Memory_Plan :: struct {
	specs:           [SERVER_POOLS]budget.Pool_Spec,
	limit_bytes:     i64,
	shortfall_bytes: i64,
}

Server_Memory :: struct {
	limit_bytes:       i64,
	reserved_bytes:    i64,
	prefaulted_bytes:  i64,
	prefault_duration: time.Duration,
	used_bytes:        i64,
	pools:             [SERVER_POOLS]budget.Pool_View,
	record_waits, record_evictions, record_wait_cuts, record_wait_sheds: int,
	handshake_cuts:    int,
}

server_memory_shape :: proc(settings: Server_Config, workers: int) -> Server_Memory_Shape {
	_, secure := settings.tls.?
	sessions := .HTTP1 in settings.protocols || settings.websocket
	ws_slot, _ := ws_session_slot_bytes(settings.websocket_limits)

	return {
		workers = workers,
		request_bytes = settings.request_bytes,
		h3_block_bytes = h3_request_block_bytes(settings.http3),
		h2_buffer_bytes = h2_server_buffer_bytes(settings.http2),
		h2_heap_bytes = h2_server_heap_bytes(settings.http2, secure),
		protocols = settings.protocols,
		tls = secure,
		head_bytes = settings.http1.max_head_bytes,
		connections = settings.max_connections,
		h3_connections = server_h3_connections(settings, workers),
		h3_listeners = server_h3_listeners(settings, workers),
		h3_resident = server_h3_resident(settings),
		ws_session = ws_slot if sessions else 0,
	}
}

server_h3_resident :: proc(settings: Server_Config) -> quic.Stream_Resident {
	if .HTTP3 not_in settings.protocols {
		return {}
	}

	return h3_resident(settings.http3)
}

server_h3_listeners :: proc(settings: Server_Config, workers: int) -> int {
	if .HTTP3 not_in settings.protocols {
		return 0
	}

	h3 := settings.http3

	return h3.listeners if h3.listeners > 0 else h3_listeners_for(workers)
}

server_h3_connections :: proc(settings: Server_Config, workers: int) -> int {
	if .HTTP3 not_in settings.protocols {
		return 0
	}

	h3 := settings.http3
	per_listener := h3.max_connections if h3.max_connections != 0 else H3_DEFAULT_CONNECTIONS
	listeners := h3.listeners if h3.listeners > 0 else h3_listeners_for(workers)

	return per_listener * listeners
}

server_h3_floor_bytes :: proc(needs: Server_Memory_Shape) -> i64 {
	if .HTTP3 not_in needs.protocols {
		return 0
	}

	ring := quic.stream_ring_bytes(http3.SEND_STREAM_WINDOW, http3.RECEIVE_STREAM_WINDOW)
	blocks, ring_groups := quic.stream_store_floor(needs.h3_resident)
	floor := i64(blocks) * quic.STREAM_STORE_STRIDE + i64(ring_groups) * i64(ring)
	floor += i64(server_h3_slot_bytes(needs))

	flights, post_handshakes, early_controls := server_h3_side_counts(needs)
	side := i64(flights) * i64(server_quic_flight_bytes())
	side += i64(post_handshakes) * i64(server_quic_post_handshake_bytes())
	side += i64(early_controls) * i64(server_quic_early_control_bytes())
	side += i64(server_h3_pendings(needs)) * i64(server_h3_pending_bytes())

	return i64(needs.h3_connections) * floor + side + server_h3_table_bytes(needs)
}

server_h3_table_bytes :: proc(needs: Server_Memory_Shape) -> i64 {
	if .HTTP3 not_in needs.protocols || needs.h3_listeners <= 0 {
		return 0
	}

	per_listener := h3_listener_reserve(needs.h3_connections / needs.h3_listeners)

	return i64(needs.h3_listeners) * i64(http3.listener_reserve_bytes(per_listener))
}

server_h3_pendings :: proc(needs: Server_Memory_Shape) -> int {
	if .HTTP3 not_in needs.protocols {
		return 0
	}

	pendings := server_ceil_div(needs.h3_connections, SERVER_H3_CONNECTIONS_PER_PENDING)

	return max(pendings, SERVER_MIN_H3_PENDINGS_PER_SHARE * (needs.workers + 1))
}

server_h3_pending_bytes :: proc() -> int {
	return server_block_round(http3.PENDING_INLINE)
}

server_h3_side_counts :: proc(
	needs: Server_Memory_Shape,
) -> (
	flights, post_handshakes, early_controls: int,
) {
	if .HTTP3 not_in needs.protocols {
		return 0, 0, 0
	}

	shares := needs.workers + 1
	n := needs.h3_connections
	flights = server_ceil_div(n, SERVER_H3_CONNECTIONS_PER_FLIGHT)
	flights = max(flights, SERVER_MIN_QUIC_FLIGHTS_PER_SHARE * shares)
	post_handshakes = server_ceil_div(n, SERVER_H3_CONNECTIONS_PER_POST_HANDSHAKE)
	post_handshakes = max(post_handshakes, SERVER_MIN_QUIC_POST_HANDSHAKES_PER_SHARE * shares)
	early_controls = server_ceil_div(n, SERVER_H3_CONNECTIONS_PER_EARLY_CONTROL)
	early_controls = max(early_controls, SERVER_MIN_QUIC_EARLY_CONTROLS_PER_SHARE * shares)

	return flights, post_handshakes, early_controls
}

server_ceil_div :: proc(n, d: int) -> int {
	return (n + d - 1) / d
}

server_h3_connection_bytes :: proc() -> int {
	return server_block_round(size_of(http3.Live))
}

server_h3_slot_bytes :: proc(needs: Server_Memory_Shape) -> int {
	return http3.live_slot_bytes(needs.h3_resident)
}

server_quic_extension_bytes :: proc() -> int {
	return server_block_round(size_of(quic.Stream_Extension))
}

server_quic_post_handshake_bytes :: proc() -> int {
	return server_block_round(size_of(quic.Post_Handshake_Buffers))
}

server_quic_flight_bytes :: proc() -> int {
	return server_block_round(size_of(quic.Connection_Flight))
}

server_quic_early_control_bytes :: proc() -> int {
	return server_block_round(size_of(quic.Early_Controls))
}

server_tcp_connections :: proc(needs: Server_Memory_Shape) -> int {
	if needs.protocols & { .HTTP1, .HTTP2 } == {} {
		return 0
	}

	return max(needs.connections, 1)
}

server_connections_state_bytes :: proc(needs: Server_Memory_Shape) -> i64 {
	state := server_connection_state_bytes(needs)

	return i64(server_tcp_connections(needs)) * i64(state)
}

server_connections_record_bytes :: proc(needs: Server_Memory_Shape) -> i64 {
	record := server_connection_record_bytes(needs.protocols, needs.tls)

	return i64(server_tcp_connections(needs)) * i64(record)
}

server_memory_fixed :: proc(needs: Server_Memory_Shape) -> i64 {
	workers := i64(needs.workers) * SERVER_WORKER_FIXED_BYTES

	return workers + server_h3_floor_bytes(needs) + server_connections_state_bytes(needs)
}

server_memory_shares :: proc(needs: Server_Memory_Shape) -> i64 {
	shares := i64(SERVER_REQUEST_SHARE_PERCENT)

	if .HTTP1 in needs.protocols {
		shares += SERVER_H1_BUFFER_SHARE_PERCENT
	}

	if .HTTP2 in needs.protocols {
		shares += SERVER_H2_PAIR_SHARE_PERCENT
		shares += SERVER_H2_BUFFER_SHARE_PERCENT
		shares += SERVER_H2_EXTENSION_SHARE_PERCENT
	}

	if .HTTP3 in needs.protocols {
		shares += SERVER_H3_SHARE_PERCENT
		shares += SERVER_QUIC_STREAM_SHARE_PERCENT
		shares += SERVER_QUIC_RING_SHARE_PERCENT
		shares += SERVER_QUIC_EXTENSION_SHARE_PERCENT
	}

	if needs.tls && needs.protocols & { .HTTP1, .HTTP2 } != {} {
		shares += SERVER_TLS_SHARE_PERCENT
	}

	if needs.ws_session > 0 {
		shares += SERVER_WS_SESSION_SHARE_PERCENT
	}

	return shares
}

server_memory_rest :: proc(limit: i64, needs: Server_Memory_Shape) -> i64 {
	fixed := server_memory_fixed(needs)
	percent := (limit - fixed) / 100

	if .HTTP3 in needs.protocols {
		planned := limit / 100 * SERVER_H3_PLAN_PERCENT
		pooled := planned - fixed - server_connections_record_bytes(needs)
		percent = min(percent, pooled / server_memory_shares(needs))
	}

	return max(percent, 0) * 100
}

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
	rest := server_memory_rest(limit, needs)
	plan := Server_Memory_Plan { limit_bytes = limit }
	request, large: i64

	if needs.protocols & { .HTTP1, .HTTP2, .HTTP3 } != {} {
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

	quic_blocks := 0
	floor_blocks, floor_rings := quic.stream_store_floor(needs.h3_resident)

	if .HTTP3 in needs.protocols {
		quic_share := rest / 100 * SERVER_QUIC_STREAM_SHARE_PERCENT
		quic_blocks = int(quic_share / quic.STREAM_STORE_STRIDE)
		quic_blocks += needs.h3_connections * floor_blocks
	}

	plan.specs[SERVER_POOL_QUIC_STREAM] = {
		name    = "quic.stream_block",
		stride  = quic.STREAM_STORE_STRIDE,
		count   = quic_blocks,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	quic_rings := 0
	ring_bytes := quic.stream_ring_bytes(http3.SEND_STREAM_WINDOW, http3.RECEIVE_STREAM_WINDOW)

	if .HTTP3 in needs.protocols {
		quic_rings = int(rest / 100 * SERVER_QUIC_RING_SHARE_PERCENT / i64(ring_bytes))
		quic_rings += needs.h3_connections * floor_rings
	}

	plan.specs[SERVER_POOL_QUIC_RING] = {
		name    = "quic.stream_ring",
		stride  = ring_bytes,
		count   = quic_rings,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	h3_connections, quic_extensions := 0, 0

	if .HTTP3 in needs.protocols {
		h3_connections = needs.h3_connections
		share := rest / 100 * SERVER_QUIC_EXTENSION_SHARE_PERCENT
		quic_extensions = int(share / i64(server_quic_extension_bytes()))
	}

	plan.specs[SERVER_POOL_H3_CONNECTION] = {
		name      = "h3.connection",
		stride    = server_h3_slot_bytes(needs),
		count     = h3_connections,
		sharded   = true,
		on_demand = true,
	}

	plan.specs[SERVER_POOL_QUIC_EXTENSION] = {
		name    = "quic.stream_extension",
		stride  = server_quic_extension_bytes(),
		count   = quic_extensions,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	quic_flights, quic_post_handshakes, quic_early_controls := server_h3_side_counts(needs)

	plan.specs[SERVER_POOL_QUIC_POST_HANDSHAKE] = {
		name    = "quic.post_handshake",
		stride  = server_quic_post_handshake_bytes(),
		count   = quic_post_handshakes,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	plan.specs[SERVER_POOL_QUIC_FLIGHT] = {
		name    = "quic.flight",
		stride  = server_quic_flight_bytes(),
		count   = quic_flights,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	plan.specs[SERVER_POOL_QUIC_EARLY_CONTROL] = {
		name    = "quic.early_control",
		stride  = server_quic_early_control_bytes(),
		count   = quic_early_controls,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	plan.specs[SERVER_POOL_H3_PENDING] = {
		name    = "h3.pending_datagram",
		stride  = server_h3_pending_bytes(),
		count   = server_h3_pendings(needs),
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	h2_pairs := 0

	if .HTTP2 in needs.protocols {
		h2_pairs = int(rest / 100 * SERVER_H2_PAIR_SHARE_PERCENT / i64(http2.LIFETIME_PAIR_BYTES))
	}

	plan.specs[SERVER_POOL_H2_PAIR] = {
		name    = "h2.lifetime_pair",
		stride  = http2.LIFETIME_PAIR_BYTES,
		count   = h2_pairs,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	h2_buffers := 0
	buffer_bytes := server_h2_buffer_bytes(needs)

	if .HTTP2 in needs.protocols {
		h2_buffers = int(rest / 100 * SERVER_H2_BUFFER_SHARE_PERCENT / i64(buffer_bytes))
	}

	plan.specs[SERVER_POOL_H2_BUFFER] = {
		name    = "h2.buffer",
		stride  = buffer_bytes,
		count   = h2_buffers,
		align   = budget.BLOCK_ALIGNMENT,
		sharded = true,
	}

	h2_extensions := 0

	if .HTTP2 in needs.protocols {
		share := rest / 100 * SERVER_H2_EXTENSION_SHARE_PERCENT
		h2_extensions = int(share / SERVER_H2_EXTENSION_BYTES)
	}

	plan.specs[SERVER_POOL_H2_EXTENSION] = {
		name    = "h2.extension",
		stride  = SERVER_H2_EXTENSION_BYTES,
		count   = h2_extensions,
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

	plan.specs[SERVER_POOL_CONNECTION] = {
		name      = "server.connection",
		stride    = server_connection_stride(needs),
		count     = server_tcp_connections(needs),
		on_demand = true,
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

	return plan
}

server_block_round :: proc(size: int) -> int {
	align := BUDGET_BLOCK_ALIGNMENT

	return (size + align - 1) &~ (align - 1)
}

server_connection_stride :: proc(needs: Server_Memory_Shape) -> int {
	record := server_connection_record_bytes(needs.protocols, needs.tls)

	return record + server_connection_state_bytes(needs)
}

server_connection_state_bytes :: proc(needs: Server_Memory_Shape) -> int {
	return server_connection_stream_bytes(needs.tls) + server_connection_heap_bytes(needs)
}

server_connection_stream_bytes :: proc(tls: bool) -> int {
	return server_block_round(size_of(Stream_Slot)) if tls else 0
}

server_connection_heap_bytes :: proc(needs: Server_Memory_Shape) -> int {
	if .HTTP2 not_in needs.protocols {
		return 0
	}

	if needs.h2_heap_bytes > 0 {
		return needs.h2_heap_bytes
	}

	return server_h2_default_heap_bytes(needs.tls)
}

server_h2_default_heap_bytes :: proc(tls: bool) -> int {
	sync.mutex_lock(&server_h2_default_heap_mu)
	defer sync.mutex_unlock(&server_h2_default_heap_mu)
	cached := &server_h2_default_heap[int(tls)]

	if cached^ == 0 {
		cached^ = h2_server_heap_bytes({}, tls)
	}

	return cached^
}

server_h2_default_heap: [2]int
server_h2_default_heap_mu: sync.Mutex

server_connection_heap :: proc(s: ^Server, slot: [^]u8) -> []u8 {
	protocols := s._config.protocols
	tls := server_secure(s)
	at := server_connection_record_bytes(protocols, tls) + server_connection_stream_bytes(tls)

	if tls {
		at -= SERVER_TLS_CONTROL_BYTES
	}

	return slot[at:][:s._h2_heap_bytes]
}

server_secure :: proc(s: ^Server) -> bool {
	_, secure := s._config.tls.?

	return secure
}

server_connection_record_bytes :: proc(protocols: bit_set[Protocol], tls: bool) -> int {
	stride := server_block_round(size_of(Server_Connection))

	if .HTTP2 in protocols {
		stride += server_block_round(size_of(H2_Server))
	}

	if tls {
		stride += SERVER_TLS_CONTROL_BYTES
	}

	return stride
}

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

server_connection_stream_slot :: proc(conn: ^Server_Connection) -> ^Stream_Slot {
	s := conn.server
	_, secure := s._config.tls.?

	if s._records_pools.connections == nil || !secure {
		return nil
	}

	at := server_connection_record_bytes(s._config.protocols, true) - SERVER_TLS_CONTROL_BYTES

	return cast(^Stream_Slot)(uintptr(conn) + uintptr(at))
}

server_h2_buffer_bytes :: proc(needs: Server_Memory_Shape) -> int {
	if needs.h2_buffer_bytes > 0 {
		return needs.h2_buffer_bytes
	}

	return h2_server_buffer_bytes({})
}

server_h1_buffer_bytes :: proc(needs: Server_Memory_Shape) -> int {
	head := needs.head_bytes if needs.head_bytes > 0 else H1_DEFAULT_HEAD_BYTES

	return h1_buffer_bytes(head)
}

server_memory_connections :: proc(limit: i64, needs: Server_Memory_Shape) -> int {
	assert(limit > 0)
	assert(needs.workers > 0)
	shape := needs
	shape.connections = 1
	share := server_memory_rest(limit, shape) / 100 * SERVER_CONNECTION_SHARE_PERCENT
	record := i64(server_connection_record_bytes(needs.protocols, needs.tls))
	state := i64(server_connection_state_bytes(needs))
	low := i64(1)
	high := share * 100 / (100 * record + SERVER_CONNECTION_SHARE_PERCENT * state) + 1

	for low < high {
		middle := low + (high - low + 1) / 2
		shape.connections = int(middle)

		if server_memory_enough_at(limit, shape) {
			low = middle
		} else {
			high = middle - 1
		}
	}

	return int(low)
}

server_memory_plan_enough :: proc(plan: Server_Memory_Plan, needs: Server_Memory_Shape) -> bool {
	shares := needs.workers + 1

	if plan.limit_bytes < server_memory_fixed(needs) do return false

	if needs.protocols & { .HTTP1, .HTTP2, .HTTP3 } != {} {
		blocks := plan.specs[SERVER_POOL_REQUEST_BLOCK].count
		large := plan.specs[SERVER_POOL_REQUEST_LARGE].count

		if blocks / shares < SERVER_MIN_BLOCKS_PER_SHARE do return false
		if large / shares < SERVER_MIN_LARGE_PER_SHARE do return false
	}

	if .HTTP3 in needs.protocols {
		h3 := plan.specs[SERVER_POOL_H3_REQUEST].count
		floors := needs.h3_connections
		blocks, ring_groups := quic.stream_store_floor(needs.h3_resident)
		streams := plan.specs[SERVER_POOL_QUIC_STREAM].count - floors * blocks

		if h3 / shares < SERVER_MIN_H3_PER_SHARE do return false
		if streams / shares < SERVER_MIN_QUIC_STREAMS_PER_SHARE do return false
		rings := plan.specs[SERVER_POOL_QUIC_RING].count - floors * ring_groups

		if rings / shares < SERVER_MIN_QUIC_RINGS_PER_SHARE do return false
		extensions := plan.specs[SERVER_POOL_QUIC_EXTENSION].count

		if extensions / shares < SERVER_MIN_QUIC_EXTENSIONS_PER_SHARE do return false
		post_handshakes := plan.specs[SERVER_POOL_QUIC_POST_HANDSHAKE].count

		if post_handshakes / shares < SERVER_MIN_QUIC_POST_HANDSHAKES_PER_SHARE do return false
		flights := plan.specs[SERVER_POOL_QUIC_FLIGHT].count

		if flights / shares < SERVER_MIN_QUIC_FLIGHTS_PER_SHARE do return false
		early_controls := plan.specs[SERVER_POOL_QUIC_EARLY_CONTROL].count

		if early_controls / shares < SERVER_MIN_QUIC_EARLY_CONTROLS_PER_SHARE do return false
		assert(plan.specs[SERVER_POOL_H3_CONNECTION].count == floors)
	}

	if .HTTP2 in needs.protocols {
		pairs := plan.specs[SERVER_POOL_H2_PAIR].count
		buffers := plan.specs[SERVER_POOL_H2_BUFFER].count

		if pairs / shares < SERVER_MIN_H2_PAIRS_PER_SHARE do return false
		if buffers / shares < SERVER_MIN_H2_BUFFERS_PER_SHARE do return false
		extensions := plan.specs[SERVER_POOL_H2_EXTENSION].count

		if extensions / shares < SERVER_MIN_H2_EXTENSIONS_PER_SHARE do return false
	}

	if .HTTP1 in needs.protocols {
		buffers := plan.specs[SERVER_POOL_H1_BUFFER].count

		if buffers / shares < SERVER_MIN_H1_BUFFERS_PER_SHARE do return false
	}

	if needs.ws_session > 0 {
		sessions := plan.specs[SERVER_POOL_WS_SESSION].count

		if sessions < SERVER_MIN_WS_SESSIONS do return false
	}

	connection := plan.specs[SERVER_POOL_CONNECTION]
	rest := server_memory_rest(plan.limit_bytes, needs)
	share := rest / 100 * SERVER_CONNECTION_SHARE_PERCENT

	assert(connection.count == server_tcp_connections(needs))
	if server_connections_record_bytes(needs) > share do return false

	if needs.tls && needs.protocols & { .HTTP1, .HTTP2 } != {} {
		connections := plan.specs[SERVER_POOL_TLS_RECORD].count / TLS_UNIT_RECORDS

		batches := plan.specs[SERVER_POOL_TLS_BATCH].count

		assert(batches == connections * SERVER_TLS_CONNECTION_BATCHES)
		if connections / shares < SERVER_MIN_TLS_PER_SHARE do return false
	}

	return true
}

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

server_memory_limit_allowed :: proc(limit: i64) -> bool {
	machine := budget.machine_memory_read(budget.machine_source_system())
	bound := budget.machine_memory_bytes(machine)

	return bound == 0 || limit <= bound
}

server_memory_limit_default :: proc() -> i64 {
	when SERVER_BUILD_MEMORY_LIMIT > 0 {
		return SERVER_BUILD_MEMORY_LIMIT
	} else {
		machine := budget.machine_memory_read(budget.machine_source_system())

		return budget.machine_memory_limit(machine)
	}
}

server_request_bytes :: proc(request_bytes: int) -> int {
	blocks := (request_bytes + REQUEST_BLOCK_BYTES - 1) / REQUEST_BLOCK_BYTES

	return blocks * REQUEST_BLOCK_BYTES
}

server_memory :: proc(s: ^Server) -> Server_Memory {
	if s == nil || !any_thread_enter(&s._gate) {
		return {}
	}

	defer any_thread_leave(&s._gate)
	if s._self != s {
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
		handshake_cuts    = sync.atomic_load(&s._handshake_cuts),
	}

	sharded := [SERVER_POOLS]^budget.Sharded_Pool {
		SERVER_POOL_REQUEST_BLOCK = &s._blocks.blocks,
		SERVER_POOL_REQUEST_LARGE = &s._blocks.large,
		SERVER_POOL_H3_REQUEST    = &s._h3_requests.requests,
		SERVER_POOL_H3_PAGE       = &s._h3_requests.pages,
		SERVER_POOL_TLS_RECORD    = &s._records.records,
		SERVER_POOL_TLS_BATCH     = &s._records.batches,
		SERVER_POOL_H1_BUFFER     = &s._blocks.buffers,
		SERVER_POOL_CONNECTION    = &s._records_pools.connection,
		SERVER_POOL_WS_SESSION    = &s._records_pools.sessions,
		SERVER_POOL_QUIC_STREAM   = &s._h3_requests.streams,
		SERVER_POOL_QUIC_RING     = &s._h3_requests.rings,
		SERVER_POOL_H2_PAIR       = &s._blocks.pairs,
		SERVER_POOL_H3_CONNECTION = &s._h3_requests.connections,
		SERVER_POOL_QUIC_EXTENSION = &s._h3_requests.extensions,
		SERVER_POOL_QUIC_POST_HANDSHAKE = &s._h3_requests.post_handshakes,
		SERVER_POOL_QUIC_FLIGHT = &s._h3_requests.flights,
		SERVER_POOL_QUIC_EARLY_CONTROL = &s._h3_requests.early_controls,
		SERVER_POOL_H3_PENDING = &s._h3_requests.pendings,
		SERVER_POOL_H2_BUFFER     = &s._blocks.h2_buffers,
		SERVER_POOL_H2_EXTENSION  = &s._blocks.h2_extensions,
	}

	for pool, index in sharded {
		if pool == nil || pool.pools == nil {
			continue
		}

		memory.pools[index] = budget.sharded_pool_view(pool, s._plan.specs[index].name)
		memory.pools[index].stride = s._plan.specs[index].stride
		memory.pools[index].count = s._plan.specs[index].count
	}

	return memory
}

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
				pairs = budget.region_slice(&s._region, plan, SERVER_POOL_H2_PAIR),
				h2_buffers = budget.region_slice(&s._region, plan, SERVER_POOL_H2_BUFFER),
				h2_buffer_bytes = plan.specs[SERVER_POOL_H2_BUFFER].stride,
				h2_extensions = budget.region_slice(&s._region, plan, SERVER_POOL_H2_EXTENSION),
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
			server_h3_listeners(s._config, workers),
			budget.region_slice(&s._region, plan, SERVER_POOL_H3_REQUEST),
			plan.specs[SERVER_POOL_H3_REQUEST].stride,
			budget.region_slice(&s._region, plan, SERVER_POOL_H3_PAGE),
			budget.region_slice(&s._region, plan, SERVER_POOL_QUIC_STREAM),
			budget.region_slice(&s._region, plan, SERVER_POOL_QUIC_RING),
			plan.specs[SERVER_POOL_QUIC_RING].stride,
			budget.region_slice(&s._region, plan, SERVER_POOL_H3_CONNECTION),
			plan.specs[SERVER_POOL_H3_CONNECTION].stride,
			budget.region_slice(&s._region, plan, SERVER_POOL_QUIC_EXTENSION),
			plan.specs[SERVER_POOL_QUIC_EXTENSION].stride,
			budget.region_slice(&s._region, plan, SERVER_POOL_QUIC_POST_HANDSHAKE),
			plan.specs[SERVER_POOL_QUIC_POST_HANDSHAKE].stride,
			budget.region_slice(&s._region, plan, SERVER_POOL_QUIC_FLIGHT),
			plan.specs[SERVER_POOL_QUIC_FLIGHT].stride,
			budget.region_slice(&s._region, plan, SERVER_POOL_QUIC_EARLY_CONTROL),
			plan.specs[SERVER_POOL_QUIC_EARLY_CONTROL].stride,
			budget.region_slice(&s._region, plan, SERVER_POOL_H3_PENDING),
			plan.specs[SERVER_POOL_H3_PENDING].stride,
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
		h3_request_pools_destroy(&s._h3_requests)
		block_pools_destroy(&s._blocks)
		budget.region_release(&s._region)
		return budget_allocator_failure(error)
	}

	s._padding = s._region.prefaulted_bytes - s._blocks.counted - s._records.counted
	s._padding -= s._h3_requests.counted
	s._padding -= s._records_pools.counted
	assert(s._padding >= 0)
	assert(s._padding < SERVER_POOLS * budget.BLOCK_ALIGNMENT + 3 * budget.REGION_PAGE_BYTES)
	sync.atomic_add(&s._gauge.shards[0].bytes, s._padding)
	return nil
}

server_memory_end :: proc(s: ^Server) {
	orphans := sync.atomic_load(&s._orphans)
	ensure(orphans == 0, "a server destroyed while a connection's memory is held")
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

	region := s._region
	s._region = {}
	server_ws_keep_settle(keep, region)
}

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

	keep.region, keep.left = region, held
	keep.next = server_ws_keeps
	server_ws_keeps = keep
	sync.atomic_add(&server_ws_sessions_leaked, held)
	sync.mutex_unlock(&server_ws_keeps_mu)
}

server_ws_keep_release :: proc(keep: ^Server_WS_Keep) {
	budget.sharded_pool_destroy(&keep.sharded)
	delete(keep.storage, keep.allocator)
	budget.region_release(&keep.region)
	free(keep, keep.allocator)
}

server_ws_sessions_leaked: int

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

server_ws_keep_settle_hook: proc()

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

server_ws_keep_has :: proc(keep: ^Server_WS_Keep, pool: ^budget.Block_Pool) -> bool {
	for &shard in keep.sharded.pools {
		if &shard == pool do return true
	}

	return false
}

server_leaked_ws_sessions :: proc() -> int {
	return sync.atomic_load(&server_ws_sessions_leaked)
}

Server_Record_Pools :: struct {
	connections: ^budget.Block_Pool,
	connection:  budget.Sharded_Pool,
	accepts:     [1]budget.Block_Pool,
	next:        []u32,
	sessions:    budget.Sharded_Pool,
	storage:     []budget.Block_Pool,
	allocator:   mem.Allocator,
	counted:     i64,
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
		p.next = make([]u32, spec.count, p.allocator) or_return
		initialized := budget.sharded_pool_init_on_demand(
			&p.connection,
			budget.region_slice(&s._region, plan, SERVER_POOL_CONNECTION),
			spec.stride,
			p.accepts[:],
			p.next,
			SERVER_CONNECTIONS_KEPT,
			&s._gauge.shards[0].bytes,
		)

		if initialized != .None {
			delete(p.next, p.allocator)
			return initialized
		}

		p.connections = &p.accepts[0]
		s._slot_waiter = { wake = server_accept_slot_wake, user = s }
	}

	storage, error := make([]budget.Block_Pool, workers, p.allocator)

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

	if planned := plan.specs[SERVER_POOL_WS_SESSION]; planned.count > 0 {
		region := budget.region_slice(&s._region, plan, SERVER_POOL_WS_SESSION)

		if initialized := budget.sharded_pool_init(&p.sessions, region, planned.stride, storage);
		   initialized != .None {
			server_record_pools_unwind(s)
			return initialized
		}

		p.counted += i64(len(region))
	}

	sync.atomic_add(&s._gauge.shards[0].bytes, p.counted)
	return nil
}

server_record_pools_unwind :: proc(s: ^Server) {
	if keep := server_record_pools_destroy(s); keep != nil {
		server_ws_keep_settle(keep, {})
	}
}

server_record_pools_destroy :: proc(s: ^Server) -> ^Server_WS_Keep {
	p := &s._records_pools

	if p.connections != nil {
		assert(!s._slot_waiter.queued)
		budget.sharded_pool_destroy(&p.connection)
		delete(p.next, p.allocator)
	}

	keep: ^Server_WS_Keep

	if p.sessions.pools != nil {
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
	budget.slot_heap_init(&conn._heap, server_connection_heap(s, slot))
	return conn, nil
}

server_connection_give :: proc(s: ^Server, conn: ^Server_Connection) {
	pool := s._records_pools.connections

	if pool == nil {
		if conn.h2 != nil {
			free(conn.h2, s._allocator)
		}

		free(conn, s._allocator)
		return
	}

	sync.atomic_add(&s._orphans, 1)
	if budget.slot_heap_orphan(&conn._heap, server_connection_orphan_give, conn) {
		return
	}

	server_connection_orphan_give(conn)
}

server_connection_orphan_give :: proc(user: rawptr) {
	conn := cast(^Server_Connection)user
	s := conn.server
	pool := s._records_pools.connections

	sync.atomic_sub(&s._orphans, 1)
	budget.block_give(pool, cast([^]u8)conn)
}

server_connection_allocator :: proc(conn: ^Server_Connection) -> mem.Allocator {
	if conn._heap.region == nil {
		return load_allocator(&conn._load)
	}

	return budget.slot_heap_allocator(&conn._heap)
}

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

server_ws_slots :: proc(s: ^Server) -> ^budget.Block_Pool {
	pools := s._records_pools.sessions.pools
	worker := int(rt.current_worker())

	if pools == nil || worker < 1 || worker > len(pools) {
		return nil
	}

	return &pools[worker - 1]
}
