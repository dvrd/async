package http3

import "base:intrinsics"
import "base:runtime"
import "core:crypto"
import "shared:async/tls"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "core:time"
import "core:mem"
import "shared:async/budget"
import "shared:async/http"

CURL_BODY :: "okami-h3"

Path_Handler :: #type proc(path: string, user: rawptr) -> string

LIVE_CAP :: 64 * 1024 + 1024
LIVE_CRYPTO :: 16 * 1024
#assert(LIVE_CRYPTO == CLIENT_CRYPTO && LIVE_CRYPTO <= LIVE_CAP)
LIVE_PN_LEN :: 2
LIVE_SCID_LEN :: 16
REQUEST_STREAMS :: 100
MAX_REQUEST_STREAMS :: 128
PEER_UNI_STREAMS :: 4
MIN_PEER_UNI_STREAMS :: 3
#assert(PEER_UNI_STREAMS >= MIN_PEER_UNI_STREAMS)
SERVER_UNI_STREAMS :: 3
#assert(MAX_REQUEST_STREAMS + PEER_UNI_STREAMS + SERVER_UNI_STREAMS <= quic.CONNECTION_STREAMS)
SERVER_REQUEST_STREAM_LIMIT :: u64(REQUEST_STREAMS)
STREAM_WINDOW_START :: 96 * 1024
RECEIVE_STREAM_WINDOW :: 3 * STREAM_WINDOW_START
UNI_PIECE_HEADER :: 64
RECEIVE_CONNECTION_WINDOW :: 4 * 1024 * 1024
WINDOW_START :: 64 * 1024
WINDOW_MOST :: 1024 * 1024
MAX_WINDOW :: 1 << 30
START_REQUEST_STREAMS :: 9
#assert(START_REQUEST_STREAMS + PEER_UNI_STREAMS + SERVER_UNI_STREAMS <= quic.STREAM_RESIDENT)
SEND_STREAM_WINDOW :: 256 * 1024
LIVE_STREAM_BUF :: 8192
OUT_SMALL :: 64
OUT_MOST :: 1024
PEER_TRANSPORT_PARAMETERS_MAX :: 1024

Live_Level :: enum {
	Initial,
	Handshake,
	Application,
}

Ack_Window :: struct {
	base: u64,
	bits: u64,
	have: bool,
}

Out_Stream :: struct {
	id:      u64,
	small:   [OUT_SMALL]u8,
	block:   []u8,
	n, sent: int,
	opened:  bool,
}

Uni_Stream :: struct {
	id:                         u64,
	buf:                        []u8,
	parsed, contig:             int,
	frame_remaining:            u64,
	msg:                        Stream,
	used, opened, fin, discard: bool,
}

In_Stream :: struct {
	prev, next:                                     ^In_Stream,
	deadline_us:                                    i64,
	phase:                                          Request_Phase,
	phase_until, handler_until:                     i64,
	frame_kind, frame_remaining:                    u64,
	frame_active:                                   bool,
	early_policy_checked:                           bool,
	early_authorized:                               bool,
	memory:                                         budget.Arena,
	grown:                                          ^Grown_Frame,
	response_trailers_sent:                         bool,
	extended:                                       bool,
	connect:                                        ^Connect_Stream,
	connect_backpressure:                           bool,
	qpack_waiting:                                  bool,
	cancel_pending:                                 bool,
	id:                                             u64,
	request:                                        Server_Request,
	refused:                                        int,
	request_body:                                   Request_Body,
	response:                                       Server_Response,
	dispatched, ready, released, sent, stream_done: bool,
	unhandled:                                      bool,
	response_wire:                                  []u8,
	response_n, response_at, body_at:               int,
	interim:                                        [16]u8,
	interim_n, interim_at:                          int,
	rate_blocked:                                   bool,
	rate:                                           http.Rate_Account,
	rate_paid:                                      u64,
	buf:                                            []u8,
	contig:                                         int,
	fin:                                            bool,
	parsed:                                         int,
	opened:                                         bool,
	discard:                                        bool,
	msg:                                            Stream,
}

Request_List :: struct {
	first, last: ^In_Stream,
	count:       int,
}

Live_Config :: struct {
	request_phases:              Request_Phase_Policy,
	idle:                        Idle_Config,
	handshake_timeout:           time.Duration,
	max_connections:             int,
	early_request_policy:        proc(_: rawptr, _: ^Server_Request) -> bool,
	early_request_data:          rawptr,
	reset:                       ^quic.Reset_Secrets,
	enable_connect_protocol:     bool,
	no_continue:                 bool,
	tickets:                     ^tls.Server_Ticket_Config,
	ecn:                         bool,
	client_auth:                 ^tls.Client_Auth_Config,
	qpack:                       Qpack_Config,
	retry:                       ^quic.Retry_Tokens,
	endpoint:                    net.Endpoint,
	certificates:                []^tls.Certificate,
	get_certificate:             tls.Get_Certificate,
	get_certificate_user:        rawptr,
	on_request:                  Request_Handler,
	on_request_user:             rawptr,
	on_request_release:          Request_Release,
	on_request_body:             Request_Arrival,
	max_request_body:            int,
	request_timeout:             time.Duration,
	max_request_fields:          int,
	max_request_field_bytes:     int,
	max_request_streams:         int,
	max_window_bytes:            int,
	request_pool:                ^budget.Block_Pool,
	record_pool:                 ^budget.Block_Pool,
	pending_pool:                ^budget.Block_Pool,
	stream_store:                quic.Stream_Store,
	connection_pool:             ^budget.Block_Pool,
	max_connections_per_address: int,
	retry_above:                 int,
	receive_buffer_bytes:        int,
	request_idle_timeout:        time.Duration,
	max_connection_duration:     time.Duration,
	response_min_rate:           int,
	response_rate_grace:         time.Duration,
	body_min_rate:               int,
	body_rate_grace:             time.Duration,
	unproductive_frames:         int,
	unproductive_refill:         int,
	handshake_admit:             proc(user: rawptr) -> quic.Handshake_Admission,
	handshake_release:           proc(user: rawptr),
	handshake_limit:             proc(user: rawptr, timeout: time.Duration) -> time.Duration,
	handshake_user:              rawptr,
	marks_changes:               bool,
}

RESPONSE_MIN_RATE :: 500
RESPONSE_RATE_GRACE :: 20 * time.Second
UNPRODUCTIVE_FRAMES :: 200
UNPRODUCTIVE_REFILL :: 50
MAX_UNPRODUCTIVE_REFILL :: 1_000_000

LISTENER_EVICT_QUIET :: time.Second
LIVE_FLIGHT_PTO :: 1000
LIVE_FLIGHT_PTO_MAX :: 8000
REQUEST_FIELDS :: 128
REQUEST_FIELD_BYTES :: 16 * 1024
MAX_REQUEST_FIELDS :: 128
MAX_REQUEST_FIELD_BYTES :: 48 * 1024
#assert(MAX_REQUEST_FIELD_BYTES + 16 * MAX_REQUEST_FIELDS + 64 <= STREAM_WINDOW_START)
#assert(LIVE_STREAM_BUF <= STREAM_WINDOW_START)
TRAILER_FIELDS :: 32
TRAILER_FIELD_BYTES :: 4096
LISTENER_RETRY_MAX_AGE :: quic.LISTENER_RETRY_MAX_AGE

listener_config_default :: proc() -> Live_Config {
	return {
		idle = { timeout = 30 * time.Second },
		handshake_timeout = 30 * time.Second,
		request_timeout = 30 * time.Second,
		max_connections = LISTENER_CONNECTIONS,
		max_request_fields = REQUEST_FIELDS,
		max_request_field_bytes = REQUEST_FIELD_BYTES,
		max_request_streams = REQUEST_STREAMS,
	}
}

live_certificates_valid :: proc(config: Live_Config) -> bool {
	for cert in config.certificates {
		if cert == nil {
			return false
		}
	}

	return len(config.certificates) > 0 || config.get_certificate != nil
}

live_config_valid :: proc(config: Live_Config) -> bool {
	return(
		request_phases_valid(config.request_phases) &&
		request_field_limits_valid(config) &&
		config.max_request_streams >= 0 &&
		config.max_request_streams <= MAX_REQUEST_STREAMS &&
		live_window_valid(config.max_window_bytes) &&
		request_pool_valid(config) &&
		config.max_connections >= 0 &&
		config.max_connections <= MAX_LISTENER_CONNECTIONS &&
		config.max_connections_per_address >= 0 &&
		(config.retry_above >= 0 || config.retry == nil) &&
		config.response_rate_grace >= 0 &&
		config.body_rate_grace >= 0 &&
		config.max_connection_duration >= 0 &&
		config.unproductive_refill >= 0 &&
		config.unproductive_refill <= MAX_UNPRODUCTIVE_REFILL &&
		receive_buffer_valid(config.receive_buffer_bytes) &&
		idle_config_valid(config.idle) &&
		config.handshake_timeout >= 0 &&
		config.endpoint.port >= 0 &&
		config.endpoint.port <= 65535 &&
		live_certificates_valid(config) &&
		reset_config_valid(config.reset, config.retry) &&
		live_early_policy_valid(config.tickets, config.early_request_policy) &&
		tls.client_auth_config_valid(config.client_auth) &&
		qpack_config_valid(config.qpack) \
	)
}

request_pool_valid :: proc(config: Live_Config) -> bool {
	if pool := config.request_pool; pool != nil {
		large := pool.large.block_bytes if pool.large != nil else 0

		if pool.block_bytes < REQUEST_BLOCK || pool.fixed && large < request_large_bytes(config) {
			return false
		}

		if pool.fixed && budget.block_pool_capacity(pool) < REQUEST_BLOCKS {
			return false
		}
	}

	if config.connection_pool != nil && config.connection_pool.block_bytes < live_slot_bytes() {
		return false
	}

	if config.pending_pool != nil && config.pending_pool.block_bytes < PENDING_INLINE {
		return false
	}

	return config.record_pool == nil || config.record_pool.block_bytes >= STREAM_RECORD_BYTES
}

request_field_limits_valid :: proc(config: Live_Config) -> bool {
	return(
		config.max_request_fields >= 0 &&
		config.max_request_fields <= MAX_REQUEST_FIELDS &&
		config.max_request_field_bytes >= 0 &&
		config.max_request_field_bytes <= MAX_REQUEST_FIELD_BYTES
	)
}

request_stream_limit :: proc(config: Live_Config) -> int {
	return config.max_request_streams if config.max_request_streams > 0 else REQUEST_STREAMS
}

Live_Credit :: struct {
	start: quic.Credit_Limits,
	most:  quic.Credit_Limits,
}

uni_stream_window :: proc(config: Live_Config) -> u64 {
	largest := max(MAX_CONTROL_FRAME_PAYLOAD, u64(config.qpack.table_capacity))

	return min(2 * (largest + UNI_PIECE_HEADER), STREAM_WINDOW_START)
}

live_credit :: proc(config: Live_Config) -> Live_Credit {
	most := quic.Credit_Limits {
		window = u64(config.max_window_bytes),
		stream_window = RECEIVE_STREAM_WINDOW,
		uni_stream_window = uni_stream_window(config),
		streams = { u64(request_stream_limit(config)), PEER_UNI_STREAMS },
	}

	start := most
	start.stream_window = STREAM_WINDOW_START

	if config.stream_store.pool == nil {
		start.window = most.window if most.window > 0 else RECEIVE_CONNECTION_WINDOW
		most.window = start.window

		return { start, most }
	}

	most.window = most.window if most.window > 0 else WINDOW_MOST
	start.window = min(most.window, WINDOW_START)
	start.streams[0] = min(most.streams[0], START_REQUEST_STREAMS)

	return { start, most }
}

live_window_valid :: proc(window: int) -> bool {
	return window == 0 || window >= quic.POOL_BLOCK && window <= MAX_WINDOW
}

request_field_limit :: proc(config: Live_Config) -> int {
	return config.max_request_fields if config.max_request_fields > 0 else REQUEST_FIELDS
}

request_field_bytes :: proc(config: Live_Config) -> int {
	return config.max_request_field_bytes if config.max_request_field_bytes > 0 else
		REQUEST_FIELD_BYTES
}

request_section_size :: proc(config: Live_Config) -> u64 {
	return u64(request_field_bytes(config)) + 32 * u64(request_field_limit(config))
}

stream_buffer_size :: proc(config: Live_Config) -> int {
	return max(LIVE_STREAM_BUF, request_field_bytes(config) + 16 * request_field_limit(config) + 64)
}

live_allocator :: proc(state: ^Live) -> mem.Allocator {
	if state.allocator.procedure == nil {
		state.allocator = context.allocator
	}

	return state.allocator
}

REQUEST_BLOCK :: 4096
REQUEST_BUFFER :: 1024
REQUEST_BLOCKS :: 12
REQUEST_WAIT :: 2 * time.Second
REQUEST_RETRY :: 100 * time.Millisecond
REQUEST_RETRY_CROWD :: 1000
REQUEST_FIT_PERIOD :: time.Second
SECTION_ROOM :: 256
RESPONSE_PIECE :: 1024
RESPONSE_PIECE_HEADER :: 3
#assert(REQUEST_BUFFER >= 2 * size_of(u64))
#assert(REQUEST_BLOCKS <= budget.BLOCK_TALLY_KEPT.blocks)
#assert(RESPONSE_PIECE < 1 << 14)

request_large_bytes :: proc(config: Live_Config) -> int {
	frame := size_of(Grown_Frame) + stream_buffer_size(config)
	head := RESPONSE_PIECE_HEADER + RESPONSE_BLOCK_BYTES
	need := budget.ARENA_BLOCK_HEADER + max(frame, head) + budget.BLOCK_ALIGNMENT - 1

	return mem.align_forward_int(need, REQUEST_BLOCK)
}

live_request_pool :: proc(state: ^Live) -> ^budget.Block_Pool {
	if pool := state.config.request_pool; pool != nil {
		return pool
	}

	if state.blocks == nil {
		allocator := live_allocator(state)
		blocks, failed := new(budget.Block_Pool, allocator)

		if failed != nil {
			return nil
		}

		config := budget.Block_Pool_Config {
			block_bytes = REQUEST_BLOCK,
			backing     = allocator,
			serialized  = true,
		}

		made := budget.block_pool_init(blocks, config)
		assert(made == .None)
		state.blocks = blocks
	}

	return state.blocks
}

live_request_memory :: proc(state: ^Live, slot: ^In_Stream) -> bool {
	if slot.memory.pool != nil {
		return true
	}

	return live_request_arena(state, &slot.memory)
}

live_request_arena :: proc(state: ^Live, arena: ^budget.Arena) -> bool {
	pool := live_request_pool(state)

	return pool != nil && budget.arena_init(arena, pool, tally = &state.request_tally) == .None
}

live_request_buffer :: proc(state: ^Live, slot: ^In_Stream) -> bool {
	if len(slot.buf) > 0 {
		return true
	}

	assert(slot.contig == slot.parsed && slot.grown == nil)

	if !live_request_memory(state, slot) {
		return false
	}

	buf, failed := budget.arena_alloc_rest(&slot.memory, REQUEST_BUFFER)

	if failed != nil {
		return false
	}

	slot.buf, slot.parsed, slot.contig = buf, 0, 0

	return true
}

live_request_fits :: proc(state: ^Live, blocks: int) -> bool {
	pool, records := state.config.request_pool, state.config.record_pool

	if records != nil &&
	   !budget.block_tally_admits(state.requests.count, START_REQUEST_STREAMS, records) {
		return false
	}

	if pool == nil {
		return true
	}

	held := budget.block_tally_read(&state.request_tally)

	return budget.block_tally_may_take(held, pool, blocks * (state.fresh_requests + 1))
}

live_request_open :: proc(state: ^Live, id: u64, blocks: int) -> ^In_Stream {
	if state.draining || !live_request_fits(state, blocks) {
		return nil
	}

	slot := live_slot_claim(state, id)

	if slot != nil && !live_request_buffer(state, slot) {
		live_slot_clear(state, slot)

		return nil
	}

	return slot
}

live_request_unfresh :: proc(state: ^Live) {
	state.fresh_requests -= 1
	assert(state.fresh_requests >= 0)
}

live_request_handled :: proc(slot: ^In_Stream) -> bool {
	return slot.dispatched && !slot.unhandled
}

live_buffer_trim :: proc(slot: ^In_Stream) {
	buf, keep := &slot.buf, max(slot.contig, REQUEST_BUFFER)

	if slot.grown != nil {
		buf, keep = &slot.grown.before, REQUEST_BUFFER
	} else if slot.fin {
		keep = slot.contig
	}

	if len(buf^) > keep && raw_data(buf^) == slot.memory.last {
		buf^ = budget.arena_trim(&slot.memory, buf^, keep)
	}
}

Grown_Frame :: struct {
	arena:  budget.Arena,
	before: []u8,
}

live_frame_grow :: proc(state: ^Live, slot: ^In_Stream) -> bool {
	assert(slot.grown == nil, "a frame grows once, to its whole size")
	assert(slot.parsed == 0 && slot.contig == len(slot.buf), "a frame grows out of a full buffer")
	_, length, header, error := normal_frame_header(slot.buf)
	assert(error == nil && length <= u64(stream_buffer_size(state.config^) - header))
	size := header + int(length)
	assert(size > len(slot.buf))
	arena: budget.Arena

	if !live_request_arena(state, &arena) {
		return false
	}

	memory, failed := budget.arena_alloc(
		&arena,
		size_of(Grown_Frame) + size,
		align_of(Grown_Frame),
		false,
	)

	if failed != nil {
		budget.arena_destroy(&arena)
		return false
	}

	grown := cast(^Grown_Frame)raw_data(memory)
	grown^ = { arena = arena, before = slot.buf }
	octets := memory[size_of(Grown_Frame):]
	copy(octets, slot.buf)
	slot.grown, slot.buf = grown, octets

	return true
}

live_frame_settle :: proc(slot: ^In_Stream) {
	if slot.grown == nil {
		return
	}

	assert(slot.parsed == slot.contig, "a grown buffer holds one frame and nothing after it")
	slot.buf, slot.parsed, slot.contig = slot.grown.before, 0, 0
	live_grown_free(slot)
}

live_grown_free :: proc(slot: ^In_Stream) {
	arena := slot.grown.arena
	slot.grown = nil
	budget.arena_destroy(&arena)
}

live_response_room :: proc(state: ^Live, slot: ^In_Stream, least: int) -> bool {
	if len(slot.response_wire) >= least {
		return true
	}

	assert(slot.response_n == 0, "an answer's room is replaced while it is empty")

	if !live_request_memory(state, slot) {
		return false
	}

	wire, failed := budget.arena_alloc_rest(&slot.memory, least)

	if failed != nil {
		return false
	}

	slot.response_wire = wire

	return true
}

live_request_memory_give :: proc(state: ^Live, slot: ^In_Stream) {
	if slot.grown != nil {
		live_grown_free(slot)
	}

	slot.buf, slot.response_wire = nil, nil

	if hold := slot.request.hold; hold != nil {
		held_memory_keep(hold, state, slot)
	} else if slot.memory.pool != nil {
		budget.arena_destroy(&slot.memory)
		state.wait_next = 0
	}

	slot.memory = {}
}

live_blocks_over :: proc(state: ^Live) -> bool {
	if !budget.block_tally_above_kept(state.request_tally) {
		return false
	}

	return budget.block_tally_excess(state.request_tally, live_request_pool(state)) != {}
}

live_records_over :: proc(state: ^Live) -> int {
	records := state.config.record_pool

	if records == nil {
		return 0
	}

	return budget.block_excess(state.requests.count, START_REQUEST_STREAMS, records)
}

live_requests_over :: proc(state: ^Live, now: i64) -> bool {
	if !live_blocks_over(state) && live_records_over(state) == 0 {
		state.over_until = 0

		return false
	}

	if state.over_until == 0 {
		state.over_until = now + i64(REQUEST_FIT_PERIOD / time.Millisecond)
	}

	return now >= state.over_until
}

live_requests_fit :: proc(state: ^Live) -> bool {
	if !live_requests_over(state, transport_now()) {
		return true
	}

	state.over_until = 0
	records := live_records_over(state)
	before: ^In_Stream

	for slot := state.requests.last; slot != nil; slot = before {
		before = slot.prev
		blocks := live_blocks_over(state)

		if !blocks && records == 0 {
			break
		}

		handled := live_request_handled(slot)

		if !slot.released && (blocks || !handled) {
			code := Error_Code.H3_Request_Cancelled if handled else .H3_Request_Rejected

			if !live_stream_error(state, slot, code, .Local if handled else .Rejected) {
				return false
			}

			live_slot_free(state, slot)
		}

		if slot.released && records > 0 {
			records -= 1

			if !slot.cancel_pending {
				live_slot_clear(state, slot)
			}
		}
	}

	return true
}

request_tally :: proc(r: ^Server_Request) -> ^budget.Block_Tally {
	return &r.live.request_tally if r.live != nil else nil
}

Held_Memory :: struct {
	request:    ^Server_Request,
	arena:      budget.Arena,
	other:      ^budget.Arena,
	live:       ^Live,
	prev, next: ^Held_Memory,
}

held_memory_take :: proc(
	hold: ^Held_Memory,
	r: ^Server_Request,
	other: ^budget.Arena = nil,
) {
	assert(r.hold == nil)
	assert(hold.request == nil && hold.live == nil)
	assert(hold.arena.pool == nil)
	assert(r.live == nil || r.live.config.request_pool != nil, "the memory outlives its pool")
	hold^ = { request = r, other = other }
	r.hold = hold
}

held_memory_keep :: proc(hold: ^Held_Memory, state: ^Live, slot: ^In_Stream) {
	assert(hold.request == &slot.request && hold.live == nil)
	slot.request.hold = nil
	hold.request = nil
	hold.arena = slot.memory
	hold.live = state
	hold.next = state.held

	if hold.next != nil {
		hold.next.prev = hold
	}

	state.held = hold
}

held_memory_forget :: proc(hold: ^Held_Memory) {
	if hold.prev != nil {
		hold.prev.next = hold.next
	} else {
		assert(hold.live.held == hold)
		hold.live.held = hold.next
	}

	if hold.next != nil {
		hold.next.prev = hold.prev
	}

	hold.live, hold.prev, hold.next = nil, nil, nil
}

held_memory_give :: proc(hold: ^Held_Memory) {
	if hold.request != nil {
		assert(hold.request.hold == hold && hold.live == nil)
		hold.request.hold = nil
	}

	if hold.live != nil {
		held_memory_forget(hold)
	}

	budget.arena_destroy(&hold.arena)
	hold^ = {}
}

live_held_leave :: proc(state: ^Live) {
	for state.held != nil {
		hold := state.held
		budget.arena_leave_tally(&hold.arena)

		if hold.other != nil {
			budget.arena_leave_tally(hold.other)
		}

		held_memory_forget(hold)
	}

	assert(state.request_tally == {}, "a connection is over and its requests hold memory")
}

wiped_delete :: proc(s: $T/[]$E, allocator: mem.Allocator) {
	if len(s) > 0 {
		crypto.zero_explicit(raw_data(s), len(s) * size_of(E))
	}

	delete(s, allocator)
}

wiped_delete_dynamic :: proc(d: ^[dynamic]$E) {
	if cap(d^) > 0 {
		crypto.zero_explicit(raw_data(d^), cap(d^) * size_of(E))
	}

	delete(d^)
	d^ = nil
}

wiped_free :: proc(p: ^$T, allocator: mem.Allocator) {
	if p == nil {
		return
	}

	crypto.zero_explicit(p, size_of(T))
	free(p, allocator)
}

wiped_append :: proc(d: ^[dynamic]u8, octets: []u8, most := max(int)) -> bool {
	need := len(d^) + len(octets)
	assert(need <= most)

	if need > cap(d^) {
		allocator := d.allocator

		if allocator.procedure == nil {
			allocator = context.allocator
		}

		size := min(max(need, 2 * cap(d^), 64), most)
		grown, error := make([dynamic]u8, len(d^), size, allocator)

		if error != nil {
			return false
		}

		copy(grown[:], d[:])
		wiped_delete_dynamic(d)
		d^ = grown
	}

	_, error := append(d, ..octets)
	assert(error == nil && cap(d^) >= need)

	return true
}

live_uni_buffer :: proc(state: ^Live, stream: ^Uni_Stream) -> bool {
	if stream.buf != nil {
		return true
	}

	buffer, failed := make([]u8, uni_stream_window(state.config^), live_allocator(state))
	stream.buf = buffer

	return failed == nil
}

live_uni_free :: proc(state: ^Live, stream: ^Uni_Stream) {
	wiped_delete(stream.buf, live_allocator(state))
	stream^ = {}
}

Section_Memory :: struct {
	arena:     ^budget.Arena,
	piece:     []u8,
	before:    int,
	most:      int,
	exhausted: bool,
}

section_memory_more :: proc(user: rawptr, stored, least: int) -> []u8 {
	memory := cast(^Section_Memory)user

	if least > memory.most - stored {
		return nil
	}

	piece, failed := budget.arena_alloc_rest(memory.arena, least)

	if failed != nil {
		memory.exhausted = true
		return nil
	}

	memory.piece, memory.before = piece, stored

	return piece[:min(len(piece), memory.most - stored)]
}

Request_Section :: struct {
	fields:      []Field,
	summary:     Section_Summary,
	acknowledge: bool,
	exhausted:   bool,
}

live_section_decode :: proc(
	state: ^Live,
	slot: ^In_Stream,
	payload: []u8,
	kind: Section_Kind,
) -> (
	result: Request_Section,
	error: Error,
	scope: Error_Scope,
) {
	config := state.config^
	memory := Section_Memory { arena = &slot.memory, most = request_field_bytes(config) }
	first := section_memory_more(&memory, 0, min(SECTION_ROOM, memory.most))

	if first == nil {
		return { exhausted = true }, .Limit_Exceeded, .None
	}

	table: [MAX_REQUEST_FIELDS]Field = ---
	section: Section_Decoded
	section, result.summary, error, scope = headers_decode_section(
		&state.dec,
		slot.id,
		payload,
		table[:request_field_limit(config)],
		first,
		kind,
		true,
		config.enable_connect_protocol && kind == .Request,
		{ section_memory_more, &memory },
	)

	if error != nil {
		_ = budget.arena_trim(&slot.memory, memory.piece, 0)
		result.exhausted = memory.exhausted
		return result, error, scope
	}

	_ = budget.arena_trim(&slot.memory, memory.piece, section.stored - memory.before)
	size := section.count * size_of(Field)
	kept, failed := budget.arena_alloc(&slot.memory, size, align_of(Field), false)

	if failed != nil {
		return { exhausted = true }, .Limit_Exceeded, .None
	}

	result.fields = (cast([^]Field)raw_data(kept))[:section.count]
	copy(result.fields, table[:section.count])
	result.acknowledge = section.acknowledge

	return result, {}, .None
}

live_slot_free :: proc(state: ^Live, slot: ^In_Stream) {
	live_request_memory_give(state, slot)
	wiped_free(slot.connect, live_allocator(state))
	slot.connect = nil
}

Live_Crypto :: struct {
	recv: [2][]u8,
	send: [3][dynamic]u8,
}

Live_Handshake :: struct {
	handshake_block: []u8,
	hs:              quic.Handshake,
	levels:          quic.Handshake_Levels,
	owner:           tls.Server_Handshake,
	initial_mem:     [3][64]u8,
	crypto_in:       [2]quic.Crypto_Reassembly,
	handshake_ecn:   Handshake_ECN,
	crypto:          Live_Crypto,
	early_policy:    tls.Server_Early_Data_Config,
	ticket_policy:   tls.Server_Ticket_Config,
	early_profile:   [EARLY_PROFILE_SIZE]u8,
	recv_n, fed:     [2]int,
	send_n, send_at: [3]int,
	flight_at:       i64,
	flight_pto:      i64,
	ack_win:         [3]Ack_Window,
	ack_dirty:       [3]bool,
	next_pn:         [3]u64,
	retry_tokens:    ^quic.Retry_Tokens,
}

live_handshake_caps :: proc(config: Live_Config) -> [2]int {
	return { LIVE_CRYPTO, LIVE_CAP if config.client_auth != nil else LIVE_CRYPTO }
}

live_handshake_bytes :: proc(config: Live_Config) -> int {
	total := size_of(Live_Handshake)

	for size in live_handshake_caps(config) {
		total += size + quic.crypto_reassembly_coverage_size(size)
	}

	return total
}

LIVE_COVERAGE :: (LIVE_CAP + 7) / 8

Live :: struct {
	using conn:                                                quic.Server_Conn,
	receive_run:                                               int,
	sent_bytes_in:                                             int,
	release_reason:                                            Release_Reason,
	phase_hold:                                                bool,
	quiet, marked:                                             bool,
	unproductive_ready, rate_walked:                           bool,
	request_idle_closing, duration_closing:                    bool,
	next_due_us:                                               i64,
	server:                                                    ^Server,
	due_at:                                                    int,
	admitted_us:                                               i64,
	unproductive_left:                                         int,
	unproductive_at:                                           i64,
	rate_walked_ms:                                            i64,
	rate_waiting:                                              int,
	idle:                                                      quic.Idle_State,
	peer_idle_ms, peer_ack_delay_ms:                           u64,
	peer_ack_delay_exponent:                                   u64,
	peer_max_udp_payload:                                      u64,
	handshake_deadline, timeout_until, timeout_last_sent:      i64,
	timeout_closing, timeout_sent, handshake_output_eliciting: bool,
	shutdown:                                                  Goaway_State,
	reset_lease:                                               quic.Reset_CID_Lease,
	migration_ready:                                           bool,
	pending_output:                                            Pending_Datagram,
	peer_disables_migration:                                   bool,
	peer_identity:                                             tls.Peer_Identity,
	qpack:                                                     Qpack_Transport,
	config:                                                    ^Live_Config,
	on_request:                                                Request_Handler,
	on_request_user:                                           rawptr,
	on_request_release:                                        Request_Release,
	allocator:                                                 mem.Allocator,
	home:                                                      ^budget.Block_Pool,
	using handshake:                                           ^Live_Handshake,
	client_scid:                                               [20]u8,
	client_scid_len:                                           int,
	installed:                                                 bool,
	have_app:                                                  bool,
	await_finished:                                            bool,
	hs_ready:                                                  bool,
	tls_ready:                                                 bool,
	limits_set:                                                bool,
	request_decoded:                                           bool,
	response_built:                                            bool,
	graceful:                                                  bool,
	handshake_seen:                                            bool,
	bytes_out:                                                 int,
	peer_max_data:                                             u64,
	peer_bidi_local:                                           u64,
	peer_uni:                                                  u64,
	peer_uni_streams:                                          u64,
	peer_active_cid:                                           u64,
	enc:                                                       Encoder,
	dec:                                                       Decoder,
	refs:                                                      [4]Section_Ref,
	ends:                                                      Endpoint_Streams,
	control:                                                   Out_Stream,
	encoder:                                                   Out_Stream,
	decoder:                                                   Out_Stream,
	uni_streams:                                               [PEER_UNI_STREAMS]Uni_Stream,
	requests:                                                  Request_List,
	blocks:                                                    ^budget.Block_Pool,
	request_tally:                                             budget.Block_Tally,
	held:                                                      ^Held_Memory,
	open_requests, fresh_requests:                             int,
	requests_seen:                                             u64,
	wait_until, wait_next, over_until:                         i64,
	reason:                                                    string,
	reason_buf:                                                [128]u8,
	draining:                                                  bool,
	cid_shard:                                                 Maybe(u8),
	reply:                                                     string,
	on_path:                                                   Path_Handler,
	on_path_user:                                              rawptr,
}

die :: proc(state: ^Live, reason: string) {
	if state.dead {
		return
	}

	live_close_notify(state, .H3_Internal_Error)

	state.dead = true
	state.reason = reason

	if state.transport.idle_expired {
		state.reason = "idle timeout"
		live_close(state)
	}
}

die_h3 :: proc(state: ^Live, site: string, failure: Error, scope: Error_Scope) {
	live_die(state, site, failure, error_code(failure, scope))
}

live_die :: proc(state: ^Live, site: string, failure: Error, code: Error_Code) {
	if state.dead {
		return
	}

	live_close_notify(state, code if code != .None else .H3_Internal_Error)

	state.reason = fmt.bprintf(state.reason_buf[:], "%s error %v code %v", site, failure, code)
	state.dead = true
}

live_close_notify :: proc(state: ^Live, code: Error_Code) {
	if !state.adopted {
		return
	}

	if quic.close_with_application_error(&state.transport, u64(code)) != .None &&
	   state.transport.phase != .Failed {
		return
	}

	packet: [1200]u8
	n, to, _ := application_pump(
		&state.transport,
		state.migration_ready,
		state.peer,
		transport_now_us(),
		packet[:],
	)

	if n > 0 {
		_ = udp_submit(
			state.socket,
			&state.pending_output,
			packet[:n],
			to,
			quic.output_ecn(&state.transport),
			&state.transport,
		)
	}
}

die_num :: proc(state: ^Live, label: string, value: u64) {
	if state.dead {
		return
	}

	live_close_notify(state, .H3_Internal_Error)

	state.reason = fmt.bprintf(state.reason_buf[:], "%s %d", label, value)
	state.dead = true
}

live_closing :: proc(state: ^Live) -> bool {
	return(
		state != nil &&
		state.dead &&
		state.adopted &&
		(state.transport.phase == .Draining || state.transport.phase == .Failed) &&
		!quic.drain_complete(&state.transport, transport_now_us()) \
	)
}

live_closing_ingest :: proc(state: ^Live, datagram: []u8) {
	if !live_closing(state) {
		return
	}

	_ = quic.ingest(&state.transport, transport_now_us(), state.transport.model.path, datagram)
	live_closing_send(state)
}

live_closing_send :: proc(state: ^Live) {
	if !udp_flush(state.socket, &state.pending_output) {
		return
	}

	packet: [1200]u8
	n, to, _ := application_pump(
		&state.transport,
		state.migration_ready,
		state.peer,
		transport_now_us(),
		packet[:],
	)

	if n > 0 {
		_ = udp_submit(
			state.socket,
			&state.pending_output,
			packet[:n],
			to,
			quic.output_ecn(&state.transport),
			&state.transport,
		)
	}
}

live_handshake_release :: proc(state: ^Live) {
	if state == nil || !state.handshake_held {
		return
	}

	state.handshake_held = false
	if release := state.config.handshake_release; release != nil {
		release(state.config.handshake_user)
	}

	if state.server != nil {
		quic.listener_line_wake(&state.server.ln)
	}
}

live_close :: proc(state: ^Live) {
	if state == nil {
		return
	}

	live_release_application(state)

	if state.have_socket {
		net.close(state.socket)
		state.have_socket = false
	}

	if state.transport.initialized || state.adopted || state.early_started {
		quic.connection_destroy(&state.transport)
		state.adopted = false
		state.early_started = false
	}

	pending_release(&state.pending_output)
	live_reset_release(state)
}

live_release_application :: proc(state: ^Live) {
	live_handshake_release(state)
	live_handshake_free(state)
	live_request_wait_end(state)

	for slot := state.requests.first; slot != nil; slot = slot.next {
		live_release(state, slot, state.release_reason)
	}

	live_slots_free(state)

	for out in ([3]^Out_Stream{ &state.control, &state.encoder, &state.decoder }) {
		out_release(&state.qpack, out)
	}

	qpack_transport_destroy(&state.qpack)
}

live_handshake_claim :: proc(state: ^Live) -> bool {
	assert(state.handshake == nil)
	allocator := live_allocator(state)
	block, failed := mem.alloc_bytes_non_zeroed(
		live_handshake_bytes(state.config^),
		align_of(Live_Handshake),
		allocator,
	)

	if failed != nil {
		return false
	}

	state.handshake = cast(^Live_Handshake)raw_data(block)
	state.handshake^ = { handshake_block = block }
	rest := block[size_of(Live_Handshake):]

	for size, level in live_handshake_caps(state.config^) {
		covered := quic.crypto_reassembly_coverage_size(size)
		input, coverage := rest[:size], rest[size:][:covered]
		e := quic.crypto_reassembly_init(&state.crypto_in[level], input, coverage)
		assert(e == .None)
		state.crypto.recv[level] = input
		rest = rest[size + covered:]
	}

	assert(len(rest) == 0)
	for &send in state.crypto.send {
		send.allocator = allocator
	}

	return true
}

live_handshake_free :: proc(state: ^Live) {
	if state.handshake == nil {
		return
	}

	if state.tls_ready {
		tls.server_handshake_destroy(&state.owner)
		state.tls_ready = false
	}

	if state.hs_ready {
		quic.handshake_fail(&state.hs)
		state.hs_ready = false
	}

	for &send in state.crypto.send {
		wiped_delete_dynamic(&send)
	}

	block := state.handshake_block
	crypto.zero_explicit(raw_data(block), len(block))
	free(raw_data(block), live_allocator(state))
	state.handshake = nil
}

live_listen :: proc(state: ^Live) -> (port: int, ok: bool) {
	if state == nil { return 0, false }
	if state.config == nil { return 0, false }
	if !live_prepare(state, state.config.retry) { return 0, false }

	socket, opened := udp_socket_open(net.family_from_endpoint(state.config.endpoint))

	if !opened {
		die(state, "socket")
		return 0, false
	}

	if policy := net.udp_disable_fragmentation(
		socket,
		net.family_from_endpoint(state.config.endpoint),
	);
	   policy.status != .Configured {
		net.close(socket)
		die(state, "udp fragmentation")
		return 0, false
	}

	state.socket = socket
	state.have_socket = true
	state.ecn_capable = net.udp_enable_ecn(socket, net.family_from_endpoint(state.config.endpoint))
	handshake_ecn_init(&state.handshake_ecn, state.config.ecn, state.ecn_capable)

	if net.bind(socket, state.config.endpoint) != .None {
		die(state, "bind")
		return 0, false
	}

	if net.set_option(socket, .Receive_Timeout, 50 * time.Millisecond) != nil {
		die(state, "timeout")
		return 0, false
	}

	bound, berr := net.bound_endpoint(socket)

	if berr != .None {
		die(state, "bound endpoint")
		return 0, false
	}

	return int(bound.port), true
}

live_prepare :: proc(state: ^Live, retry_tokens: ^quic.Retry_Tokens) -> bool {
	if !live_config_valid(state.config^) {
		return false
	}

	if state.handshake != nil || state.installed || state.have_socket || state.adopted {
		return false
	}

	state.peer_ack_delay_ms = 25
	state.peer_ack_delay_exponent = 3
	state.peer_max_udp_payload = PEER_MAX_UDP_PAYLOAD
	state.pending_output.allocator = live_allocator(state)

	if state.config.on_request != nil {
		state.on_request = state.config.on_request
		state.on_request_user = state.config.on_request_user
		state.on_request_release = state.config.on_request_release
	}

	if !live_handshake_claim(state) {
		die(state, "handshake state")
		return false
	}

	state.retry_tokens = retry_tokens
	handshake_config := tls.SERVER_HANDSHAKE_DEFAULT_CONFIG
	handshake_config.client_auth = state.config.client_auth
	handshake_config.tickets = live_early_configure(state)
	handshake_config.max_client_hello_bytes = len(state.crypto.recv[0])
	handshake_config.max_client_certificate_bytes = len(state.crypto.recv[1])

	if tls.server_handshake_init(&state.owner, handshake_config, context.allocator) != nil {
		die(state, "server handshake")
		return false
	}

	state.tls_ready = true
	if quic.handshake_init(
		   &state.hs,
		   &state.levels,
		   .Server,
		   []string{ "h3" },
		   state.initial_mem[0][:],
		   state.initial_mem[1][:],
		   state.initial_mem[2][:],
	   ) !=
	   .None {
		die(state, "handshake init")
		return false
	}

	state.hs_ready = true

	crypto.rand_bytes(state.scid[:])
	quic.cid_mark(state.scid[:], state.cid_shard)
	state.peer_active_cid = 2
	state.control.id = 3
	state.encoder.id = 7
	state.decoder.id = 11

	if error := qpack_transport_init(
		&state.qpack,
		&state.enc,
		&state.dec,
		state.config.qpack,
		request_section_size(state.config^),
		request_field_bytes(state.config^),
	); error != nil {
		die_h3(state, "qpack init", error, .None)
		return false
	}

	settings := [?]Setting {
		{ SETTING_QPACK_MAX_TABLE_CAPACITY, u64(state.config.qpack.table_capacity) },
		{ SETTING_QPACK_BLOCKED_STREAMS, u64(state.config.qpack.blocked_streams) },
		{ SETTING_MAX_FIELD_SECTION_SIZE, request_section_size(state.config^) },
		{ SETTING_ENABLE_CONNECT_PROTOCOL, 0 },
	}

	if state.config.enable_connect_protocol {
		settings[len(settings) - 1].value = 1
	}

	cn, cerr, cerr_scope := encode_control(state.control.small[:], settings[:])

	if cerr != nil {
		die_h3(state, "control", cerr, cerr_scope)
		return false
	}

	state.control.n = cn
	en, eerr := varint_encode(state.encoder.small[:], STREAM_ENCODER)

	if eerr != nil || en <= 0 {
		die_h3(state, "encoder stream", eerr, .None)
		return false
	}

	state.encoder.n = en
	dn, derr := varint_encode(state.decoder.small[:], STREAM_DECODER)

	if derr != nil || dn <= 0 {
		die_h3(state, "decoder stream", derr, .None)
		return false
	}

	state.decoder.n = dn

	return true
}

when ODIN_TEST {
	@(thread_local)
	receive_fault: net.UDP_Recv_Error
	@(thread_local)
	receive_fault_after: int
}

udp_receive_once :: proc(
	socket: net.UDP_Socket,
	buf: []u8,
) -> (int, net.Endpoint, net.UDP_Metadata, net.UDP_Recv_Error) {
	when ODIN_TEST {
		if receive_fault != nil {
			if receive_fault_after == 0 {
				fault := receive_fault
				receive_fault = nil
				return 0, {}, {}, fault
			}

			receive_fault_after -= 1
		}
	}

	return net.recv_udp_metadata(socket, buf)
}

RECEIVE_RETRIES :: 4

receive_transient :: proc(e: net.UDP_Recv_Error) -> bool {
	return e == .Interrupted || e == .Insufficient_Resources
}

udp_receive :: proc(
	socket: net.UDP_Socket,
	buf: []u8,
) -> (n: int, from: net.Endpoint, metadata: net.UDP_Metadata, e: net.UDP_Recv_Error) {
	for _ in 0 ..= RECEIVE_RETRIES {
		n, from, metadata, e = udp_receive_once(socket, buf)
		if !receive_transient(e) {
			return
		}
	}

	return
}

udp_receive_many :: proc(
	socket: net.UDP_Socket,
	batch: []quic.Received_Datagram,
) -> (count: int, e: net.UDP_Recv_Error) {
	for _ in 0 ..= RECEIVE_RETRIES {
		count, e = udp_receive_many_once(socket, batch)
		if !receive_transient(e) {
			return
		}
	}

	return
}

udp_receive_many_once :: proc(
	socket: net.UDP_Socket,
	batch: []quic.Received_Datagram,
) -> (int, net.UDP_Recv_Error) {
	when ODIN_TEST {
		if receive_fault != nil {
			if receive_fault_after == 0 {
				fault := receive_fault
				receive_fault = nil
				return 0, fault
			}

			receive_fault_after -= 1
			return quic.socket_receive_many(socket, batch[:1])
		}
	}

	return quic.socket_receive_many(socket, batch)
}

receive_idle :: proc(e: net.UDP_Recv_Error) -> bool {
	return e == .Timeout || e == .Would_Block || e == .Interrupted
}

live_step :: proc(state: ^Live) -> bool {
	if state == nil || !state.have_socket {
		return false
	}

	if state.dead {
		if !live_closing(state) {
			return false
		}

		buf: [RECEIVE_DATAGRAM_CAP]u8
		n, from, rerr := net.recv_udp(state.socket, buf[:])

		if rerr == nil && n > 0 && from == state.peer {
			live_closing_ingest(state, buf[:n])
		} else {
			live_closing_send(state)
		}

		return live_closing(state)
	}

	buf: [RECEIVE_DATAGRAM_CAP]u8
	n, from, metadata, rerr := udp_receive(state.socket, buf[:])

	if receive_idle(rerr) {
		state.receive_run = 0
		live_hold(state, false)

		if !live_timing_tick(state) {
			return false
		}

		if state.have_peer {
			live_send(state)
		}

		return !state.dead
	}

	if rerr != nil || n <= 0 {
		live_hold(state, false)
		if !live_timing_tick(state) {
			return false
		}

		return !state.dead
	}

	state.receive_run += 1
	live_hold(state, state.receive_run <= PHASE_RECEIVE_BACKLOG)

	if !state.phase_hold && !live_timing_tick(state) {
		return false
	}

	inv, ie := quic.invariant_decode(buf[:n])

	if ie == .None && inv.long_header && inv.version != 0 && inv.version != 1 {
		_ = version_negotiation_reply(state.socket, from, state.local, buf[:n])
		return !state.dead
	}

	if state.have_peer && !state.adopted && from != state.peer {
		return true
	}

	state.incoming_peer = from
	state.incoming_metadata = metadata

	if !state.have_peer {
		_, authenticated := initial_datagram_authenticated(buf[:n])

		if !authenticated {
			return true
		}

		state.have_peer = true
		state.peer = from
	}

	state.bytes_in += n
	live_ingest(state, buf[:n])

	if !state.dead {
		live_send(state)
	}

	return !state.dead
}

live_ingest :: proc(state: ^Live, datagram: []u8) {
	if state.dead {
		live_closing_ingest(state, datagram)
		return
	}

	if !live_timing_tick(state) {
		return
	}

	if state.timeout_closing {
		if state.adopted {
			path := state.transport.model.path
			_ = quic.ingest(&state.transport, transport_now_us(), path, datagram)
		}

		live_deadline_send(state)
		return
	}

	if state.have_peer {
		live_timing_start(state, transport_now())
	}

	at := 0
	first_destination: []u8

	for at < len(datagram) && !state.dead {
		view, consumed, err := quic.packet_decode_v1(datagram[at:], LIVE_SCID_LEN)

		if err == .Unsupported_Version {
			if state.have_peer {
				_ = version_negotiation_reply(
					state.socket,
					state.peer,
					state.local,
					datagram[at:],
				)
			}

			return
		}

		if err != .None || consumed <= 0 {
			if state.adopted && quic.observe_unrouted_reset(&state.transport, datagram[at:]) {
				live_reset_terminal(state)
			}

			return
		}

		if at == 0 {
			first_destination = view.invariant.destination_id
		} else if string(view.invariant.destination_id) != string(first_destination) {
			at += consumed
			continue
		}

		packet := datagram[at:][:consumed]
		at += consumed
		if state.installed &&
		   (view.kind == .Initial || view.kind == .Handshake || view.kind == .Zero_RTT) &&
		   string(view.invariant.source_id) != string(state.client_scid[:state.client_scid_len]) {
			continue
		}

		if state.adopted &&
		   view.kind != .One_RTT &&
		   !(view.kind == .Zero_RTT && state.early_confirmed) {
			continue
		}

		switch view.kind {
		case .Initial:
			if state.handshake_seen {
				continue
			}

			live_open_initial(state, packet, len(datagram))
		case .Handshake:
			if !state.have_handshake {
				continue
			}

			if live_open_protected(state, packet, .Handshake, 0) {
				state.validated = true
				state.handshake_seen = true
			}
		case .One_RTT:
			if !state.have_app || !state.complete {
				continue
			}

			if !live_adopt(state) {
				return
			}

			from := state.incoming_peer

			if from.address == nil {
				from = state.peer
			}

			if e := quic.ingest_from_ecn(
				&state.transport,
				transport_now_us(),
				from,
				packet,
				state.incoming_metadata.ecn,
				state.incoming_metadata.ecn_valid,
			); e != .None && e != .Discarded {
				if e == .Stateless_Reset {
					live_reset_terminal(state)
					return
				}

				die_num(state, "application packet", u64(e))
				return
			}

			if code, application, closed := quic.peer_close(&state.transport); closed {
				live_peer_closed(state, code, application)
				return
			}

			live_receive_application(state)
		case .Zero_RTT:
			if !live_early_ingest(state, packet) {
				return
			}
		case .Retry, .Version_Negotiation:
			continue
		}
	}
}

live_open_initial :: proc(state: ^Live, packet: []u8, datagram_size: int = 0) {
	assert(state.handshake != nil)
	udp_size := datagram_size

	if udp_size == 0 {
		udp_size = len(packet)
	}

	view, consumed, err := quic.packet_decode_v1(packet)

	if err != .None || view.kind != .Initial || consumed != len(packet) {
		return
	}

	if state.installed &&
	   string(view.invariant.source_id) != string(state.client_scid[:state.client_scid_len]) {
		return
	}

	saved_retry := state.retry
	saved_scid := state.scid
	saved_validated := state.validated
	accepted := false

	defer if !accepted {
		state.retry = saved_retry
		state.scid = saved_scid
		state.validated = saved_validated
	}

	if udp_size < 1200 || !live_retry_initial(state, view, udp_size) {
		return
	}

	candidate: quic.Handshake_Saved
	defer crypto.zero_explicit(&candidate, size_of(candidate))
	handshake := &state.hs

	if !state.installed {
		quic.handshake_save(&candidate, handshake)
		handshake = &candidate.handshake
		if len(view.invariant.destination_id) > len(state.odcid) { return }
		if len(view.invariant.source_id) > len(state.client_scid) { return }

		pe, se := quic.handshake_install_initial(handshake, view.invariant.destination_id)

		if pe != .None || se != .None {
			return
		}
	}

	local: [4096]u8

	if len(packet) > len(local) {
		return
	}

	copy(local[:len(packet)], packet)

	if quic.handshake_header_protection_remove(handshake, local[:len(packet)], .Initial) != .None {
		return
	}

	opened, _, oerr := quic.packet_decode_v1(local[:len(packet)])

	if oerr != .None {
		return
	}

	fields, ferr := quic.unprotected_fields_decode(opened, local[:len(packet)])

	if ferr != .None {
		return
	}

	full, rerr := quic.handshake_reconstruct_pn(
		handshake,
		.Initial,
		u64(fields.packet_number),
		fields.packet_number_length * 8,
	)

	if rerr != .None {
		return
	}

	header_n := opened.packet_number_offset + fields.packet_number_length
	plain: [4096]u8
	pn, perr := quic.handshake_payload_open(
		handshake,
		plain[:],
		local[:header_n],
		local[header_n:len(packet)],
		.Initial,
		full,
	)

	if perr != .None {
		return
	}

	if fields.reserved_bits != 0 {
		die(state, "reserved bits")
		return
	}

	check := handshake_frames_validate(plain[:pn], 0, state.next_pn[0], &state.crypto_in[0])

	if check.error_code != 0 {
		return
	}

	if check.close {
		live_close_reason(state, check.close_payload, false)
		return
	}

	accepted = true

	if !state.installed {
		quic.handshake_copy(&state.hs, &candidate.handshake)
		live_retry_original_id(state, view.invariant.destination_id)
		state.client_scid_len = copy(state.client_scid[:], view.invariant.source_id)
		state.installed = true
	}

	quic.handshake_note_authenticated_pn(&state.hs, .Initial, full)
	quic.idle_received(&state.idle, transport_now())

	if state.early_started {
		quic.idle_received(&state.transport.idle, transport_now_us())
	}

	handshake_ecn_receive(&state.handshake_ecn, 0, full, state.incoming_metadata)
	live_note_ack(state, .Initial, full, check.eliciting)

	if !live_reset_bind(state) {
		return
	}

	if !live_take_crypto(state, .Initial, plain[:pn], true) {
		return
	}
}

live_open_protected :: proc(state: ^Live, packet: []u8, level: Live_Level, dcid_len: int) -> bool {
	assert(state.handshake != nil)

	if level == .Application && (!state.have_app || !state.hs.handshake_complete) {
		return false
	}

	local: [4096]u8

	if len(packet) > len(local) {
		return false
	}

	copy(local[:len(packet)], packet)
	qlevel := live_quic_level(level)
	kind := quic.Packet_Kind.Handshake

	if level == .Application {
		kind = .One_RTT
	}

	if quic.handshake_header_protection_remove(
		&state.hs,
		local[:len(packet)],
		qlevel,
		dcid_len,
	) != .None {
		return false
	}

	pn_offset := 0
	pn_len := 0

	if level == .Application {
		pn_offset = 1 + dcid_len

		if pn_offset >= len(packet) {
			return false
		}

		pn_len = int(local[0] & 3) + 1
	} else {
		opened, _, oerr := quic.packet_decode_v1(local[:len(packet)])

		if oerr != .None || opened.kind != kind {
			return false
		}

		fields, ferr := quic.unprotected_fields_decode(opened, local[:len(packet)])

		if ferr != .None {
			return false
		}

		pn_offset = opened.packet_number_offset
		pn_len = fields.packet_number_length
	}

	if pn_offset + pn_len > len(packet) {
		return false
	}

	truncated: u64

	for b in local[pn_offset:pn_offset + pn_len] {
		truncated = (truncated << 8) | u64(b)
	}

	full, rerr := quic.handshake_reconstruct_pn(&state.hs, qlevel, truncated, pn_len * 8)

	if rerr != .None {
		return false
	}

	plain: [4096]u8
	n, perr := quic.handshake_payload_open(
		&state.hs,
		plain[:],
		local[:pn_offset + pn_len],
		local[pn_offset + pn_len:len(packet)],
		qlevel,
		full,
	)

	if perr == .Invalid_Header {
		live_handshake_error(state, { error_code = 0x0a })
		return false
	}

	if perr != .None {
		return false
	}

	reserved_mask: u8 = 0x0c

	if level == .Application {
		reserved_mask = 0x18
	}

	if local[0] & reserved_mask != 0 {
		live_handshake_error(state, { error_code = 0x0a })
		return false
	}

	if level == .Application {
		return false
	}

	check := handshake_frames_validate(
		plain[:n],
		int(level),
		state.next_pn[int(level)],
		&state.crypto_in[int(level)],
	)

	if check.error_code != 0 {
		live_handshake_error(state, check)
		return false
	}

	if check.close {
		live_close_reason(state, check.close_payload, false)
		return false
	}

	quic.handshake_note_authenticated_pn(&state.hs, qlevel, full)
	quic.idle_received(&state.idle, transport_now())

	if state.early_started {
		quic.idle_received(&state.transport.idle, transport_now_us())
	}

	handshake_ecn_receive(&state.handshake_ecn, int(level), full, state.incoming_metadata)
	live_note_ack(state, level, full, check.eliciting)

	return live_take_crypto(state, level, plain[:n], true)
}

live_note_ack :: proc(state: ^Live, level: Live_Level, pn: u64, eliciting: bool = true) {
	w := &state.ack_win[int(level)]

	if !w.have {
		w.have = true
		w.base = pn
		w.bits = 1
	} else if pn >= w.base && pn < w.base + 64 {
		w.bits |= u64(1) << uint(pn - w.base)
	} else if pn >= w.base + 64 {
		shift := pn - (w.base + 63)

		if shift >= 64 {
			w.base = pn
			w.bits = 1
		} else {
			w.bits >>= uint(shift)
			w.base += shift
			w.bits |= u64(1) << uint(pn - w.base)
		}
	}

	if eliciting {
		state.ack_dirty[int(level)] = true
	}
}

live_take_crypto :: proc(
	state: ^Live,
	level: Live_Level,
	plain: []u8,
	admitted: bool = false,
) -> bool {
	if !admitted {
		check := handshake_frames_validate(
			plain,
			int(level),
			state.next_pn[int(level)],
			&state.crypto_in[int(level)],
		)

		if check.error_code != 0 {
			if level != .Initial {
				live_handshake_error(state, check)
			}

			return false
		}

		if check.close {
			live_close_reason(state, check.close_payload, false)
			return false
		}
	}

	at := 0

	for at < len(plain) {
		id, n, error := quic.varint_decode(plain[at:])

		if error != .None {
			live_handshake_error(state, { error_code = 1 })
			return false
		}

		at += n

		switch id {
		case 0, 1:
		case 2, 3:
			ack, used, valid := handshake_ack_decode(plain[at:], id == 3)

			if !valid || ack.largest >= state.next_pn[int(level)] {
				live_handshake_error(state, { error_code = 1, frame_type = id })
				return false
			}

			_ = handshake_ecn_ack(&state.handshake_ecn, int(level), ack, id == 3)
			at += used
		case 6:
			offset, ok := live_read_var(plain, &at)
			length, good := live_read_var(plain, &at)

			if !ok || !good || length > u64(len(plain) - at) {
				live_handshake_error(state, { error_code = 1, frame_type = 6 })
				return false
			}

			if length > 0 {
				if !live_write_recv(state, level, int(offset), plain[at:at + int(length)]) {
					return false
				}
			}

			at += int(length)
		case 0x1c:
			live_close_reason(state, plain[at:], false)
			return false
		case:
			live_handshake_error(state, { error_code = 1, frame_type = id })
			return false
		}
	}

	return live_feed(state, level)
}

live_write_recv :: proc(state: ^Live, level: Live_Level, offset: int, data: []u8) -> bool {
	assert(state.handshake != nil)
	i := int(level)
	err := quic.crypto_reassembly_write(&state.crypto_in[i], u64(offset), data)

	if err != .None {
		die(state, "crypto reassembly")
		return false
	}

	ready, rerr := quic.crypto_reassembly_bytes(&state.crypto_in[i])

	if rerr != .None {
		die(state, "crypto reassembly")
		return false
	}

	state.recv_n[i] = len(ready)

	return true
}

live_feed :: proc(state: ^Live, level: Live_Level) -> bool {
	i := int(level)

	for state.fed[i] < state.recv_n[i] {
		slice := state.crypto.recv[i][state.fed[i]:state.recv_n[i]]

		if state.await_finished {
			if level != .Handshake {
				return true
			}

			if len(slice) > 36 {
				slice = slice[:36]
			}
		}

		consumed, status, err := tls.server_handshake_feed(
			&state.owner,
			live_tls_level(level),
			slice,
		)

		if err != nil {
			live_crypto_error(state, "tls feed", tls.quic_crypto_error(err))
			return false
		}

		state.fed[i] += consumed

		if status == .Need_Event_Drain || status == .Await_Flight {
			if !live_drain(state) {
				return false
			}

			if consumed == 0 && status == .Await_Flight {
				return true
			}

			continue
		}

		if status == .Need_Input || status == .Await_Client_Finished {
			if status == .Await_Client_Finished {
				state.await_finished = true
			}

			if consumed == 0 {
				return true
			}

			continue
		}

		if status == .Terminal {
			live_crypto_error(state, "tls terminal", tls.quic_crypto_error(err))
			return false
		}

		if consumed == 0 {
			return true
		}
	}

	return true
}

live_drain :: proc(state: ^Live) -> bool {
	for {
		event, err := tls.server_handshake_peek(&state.owner)

		if err != nil {
			die(state, "tls peek")
			return false
		}

		#partial switch event.kind {
		case .None:
			return true
		case .Peer_Parameters:
			if !event.peer.has_quic_transport_parameters {
				live_crypto_error(state, "transport parameters missing", 0x100 + 109)
				return false
			}

			if !live_accept_peer_parameters(state, event.peer.quic_transport_parameters) {
				return false
			}

			params: [256]u8
			credit := live_credit(state.config^)
			n := live_transport_parameters(
				params[:],
				state.odcid[:state.odcid_len],
				state.scid[:],
				idle_config_ms(state.config.idle),
				credit.start,
			)
			n = live_retry_parameters(state, params[:], n)
			n = live_reset_parameters(state, params[:], n)
			se := tls.server_handshake_select_parameters(
				&state.owner,
				event.id,
				{
					mode = .QUIC,
					next_protos = []string{ "h3" },
					quic_transport_parameters = params[:n],
				},
			)
			if se != nil {
				live_crypto_error(state, "parameters", tls.quic_crypto_error(se))
				return false
			}

			cert := tls.server_handshake_select_certificate(
				&state.owner,
				state.config.certificates,
				state.config.get_certificate,
				state.config.get_certificate_user,
			)
			fe := tls.server_handshake_start_flight(&state.owner, cert, quic.turn_clock_wall())

			if fe != nil {
				live_crypto_error(state, "flight", tls.quic_crypto_error(fe))
				return false
			}
		case .Handshake_Bytes:
			if !live_queue_send(state, live_level_from_tls(event.level), event.bytes) {
				return false
			}

			if tls.server_handshake_accept(&state.owner, event.id) != nil {
				die(state, "accept bytes")
				return false
			}
		case .Early_Traffic_Secret:
			if !live_early_start(state, event.secret[:]) {
				return false
			}

			if tls.server_handshake_accept(&state.owner, event.id) != nil {
				die(state, "accept early secret")
				return false
			}
		case .Traffic_Secret:
			if !live_install_secret(state, event) {
				return false
			}

			if tls.server_handshake_accept(&state.owner, event.id) != nil {
				die(state, "accept secret")
				return false
			}
		case .Complete:
			state.peer_identity = tls.server_handshake_peer_identity(&state.owner)
			state.complete = true
			live_handshake_release(state)
			state.hs.handshake_complete = true
			state.hs.peer_authenticated = true
			state.hs.have_one_rtt = true
			if tls.server_handshake_accept(&state.owner, event.id) != nil {
				die(state, "accept complete")
				return false
			}
		case .Fatal:
			live_crypto_error(state, "tls fatal", tls.quic_crypto_error(event.error))
			return false
		}
	}
}

live_install_secret :: proc(state: ^Live, event: tls.Server_Handshake_Event) -> bool {
	if len(event.secret) != 32 {
		die(state, "secret length")
		return false
	}

	secret: [32]u8
	copy(secret[:], event.secret)
	defer crypto.zero_explicit(&secret, size_of(secret))
	qlevel := tls.Quic_Secret_Level.Handshake

	if event.level == .Application {
		qlevel = .Application
	}

	keys, err := tls.quic_packet_keys_derive(secret, qlevel)
	defer tls.quic_direction_keys_clear(&keys)

	if err != nil {
		die(state, "quic keys")
		return false
	}

	send := event.direction == .Write
	dest := &state.hs.handshake_write if send else &state.hs.handshake_read
	one_rtt := event.level == .Application

	if one_rtt {
		dest = &state.hs.one_rtt_write if send else &state.hs.one_rtt_read
	}

	if quic.packet_keys_set_aes(
		dest,
		keys.key[:],
		keys.iv[:],
		keys.hp[:],
		keys.secret[:],
		one_rtt,
	) != .None {
		die(state, "install keys")
		return false
	}

	if event.level == .Handshake {
		state.have_handshake = true
		state.hs.have_handshake = true
	}

	if one_rtt {
		state.have_app = true
		state.hs.have_one_rtt = true
	}

	return true
}

live_queue_send :: proc(state: ^Live, level: Live_Level, bytes: []u8) -> bool {
	assert(state.handshake != nil)
	i := int(level)

	if state.send_n[i] > LIVE_CAP - len(bytes) {
		die(state, "send cap")
		return false
	}

	if !wiped_append(&state.crypto.send[i], bytes, LIVE_CAP) {
		die(state, "send memory")
		return false
	}

	state.send_n[i] += len(bytes)

	return true
}

live_send :: proc(state: ^Live) {
	if !live_timing_tick(state) {
		return
	}

	if state.timeout_closing {
		live_deadline_send(state)
		return
	}

	if state.dead || !state.installed || !state.have_peer {
		return
	}

	if state.adopted {
		live_send_application(state)
		return
	}

	handshake_ecn_tick(&state.handshake_ecn, transport_now(), 1000)

	if !state.validated {
		state.send_at[0] = 0
		state.send_at[1] = 0
	}

	now := transport_now()
	fresh := state.send_at[0] < state.send_n[0] || state.send_at[1] < state.send_n[1]

	if state.validated &&
	   !fresh &&
	   state.flight_at != 0 &&
	   now - state.flight_at >= state.flight_pto {
		if !state.handshake_seen {
			state.send_at[0] = 0
		}

		state.send_at[1] = 0
		state.flight_pto = min(state.flight_pto * 2, LIVE_FLIGHT_PTO_MAX)
		fresh = state.send_at[0] < state.send_n[0] || state.send_at[1] < state.send_n[1]
	}

	if fresh {
		state.flight_at = now

		if state.flight_pto == 0 {
			state.flight_pto = LIVE_FLIGHT_PTO
		}
	}

	budget := max(int) if state.validated else state.bytes_in * 3 - state.bytes_out

	if budget < 1200 {
		return
	}

	if state.send_at[0] < state.send_n[0] || state.ack_dirty[0] {
		datagram: [1200]u8
		n := live_seal_initial(state, datagram[:])

		if n < 0 {
			die(state, "initial seal")
			return
		}

		if !live_send_datagram(state, datagram[:n], &budget) {
			return
		}
	}

	for state.have_handshake &&
	    budget > 64 &&
	    (state.send_at[1] < state.send_n[1] || state.ack_dirty[1]) {
		datagram: [1200]u8
		n := live_seal_handshake(state, datagram[:], min(budget, 1200))

		if n < 0 {
			die(state, "handshake seal")
			return
		}

		if n == 0 || !live_send_datagram(state, datagram[:n], &budget) {
			break
		}

		if state.send_at[1] >= state.send_n[1] {
			break
		}
	}

	if !state.complete || !state.have_app {
		return
	}

	if !live_adopt(state) {
		return
	}

	live_send_application(state)

	return
}

live_send_datagram :: proc(state: ^Live, payload: []u8, budget: ^int) -> bool {
	if len(payload) == 0 || len(payload) > 1200 || len(payload) > budget^ {
		return false
	}

	view, _, decode_error := quic.packet_decode_v1(payload)

	if decode_error != .None {
		return false
	}

	level := 0

	if view.kind == .Handshake {
		level = 1
	}

	mark := handshake_ecn_mark(&state.handshake_ecn, level)
	wrote, werr := quic.socket_send_from(state.socket, payload, state.peer, state.local, mark)

	if werr == .Would_Block {
		return false
	}

	if werr != nil || wrote != len(payload) {
		die(state, "send")
		return false
	}

	handshake_ecn_sent(&state.handshake_ecn, level, state.next_pn[level] - 1, mark)
	quic.idle_sent(&state.idle, transport_now(), state.handshake_output_eliciting)

	if state.early_started {
		quic.idle_sent(&state.transport.idle, transport_now_us(), state.handshake_output_eliciting)
	}

	state.bytes_out += wrote
	budget^ -= wrote

	return true
}

live_seal_initial :: proc(state: ^Live, dst: []u8) -> int {
	frames: [1400]u8
	fn := handshake_ecn_write_ack(&state.handshake_ecn, 0, frames[:], &state.ack_win[0])

	if fn > 0 {
		state.ack_dirty[0] = false
	}

	room := 256
	chunk := min(room, state.send_n[0] - state.send_at[0])

	if chunk > 0 {
		fn += live_write_crypto(
			frames[fn:],
			u64(state.send_at[0]),
			state.crypto.send[0][state.send_at[0]:state.send_at[0] + chunk],
		)
	}

	target := 1200

	if len(dst) < target {
		return -1
	}

	n := live_seal_long(state, dst[:target], .Initial, frames[:fn], target)

	if n != target {
		return -1
	}

	state.send_at[0] += chunk
	state.next_pn[0] += 1

	return n
}

live_seal_handshake :: proc(state: ^Live, dst: []u8, budget: int) -> int {
	frames: [1200]u8
	fn := handshake_ecn_write_ack(&state.handshake_ecn, 1, frames[:], &state.ack_win[1])
	acknowledged := fn > 0
	chunk := min(900, state.send_n[1] - state.send_at[1])

	if chunk > 0 {
		fn += live_write_crypto(
			frames[fn:],
			u64(state.send_at[1]),
			state.crypto.send[1][state.send_at[1]:state.send_at[1] + chunk],
		)
	}

	if fn == 0 {
		return 0
	}

	n := live_seal_long(state, dst, .Handshake, frames[:fn], 0)

	if n < 0 {
		return -1
	}

	if n > budget || n > 1200 {
		return 0
	}

	if acknowledged {
		state.ack_dirty[1] = false
	}

	state.send_at[1] += chunk
	state.next_pn[1] += 1

	return n
}

live_seal_long :: proc(
	state: ^Live,
	dst: []u8,
	kind: quic.Packet_Kind,
	frames: []u8,
	target: int,
) -> int {
	assert(state.handshake != nil)
	level := quic.Encryption_Level.Initial
	pn := state.next_pn[0]

	if kind == .Handshake {
		level = .Handshake
		pn = state.next_pn[1]
	}

	dcid_len := state.client_scid_len
	header_len := 7 + dcid_len + LIVE_SCID_LEN + LIVE_PN_LEN

	if kind == .Initial {
		header_len += 1
	}

	plain_len := len(frames)

	if target > 0 {
		length_width := 2
		header_len += length_width
		plain_len = target - header_len - 16

		if plain_len < len(frames) {
			return -1
		}

	} else {
		length_value := u64(LIVE_PN_LEN + plain_len + 16)
		width := 1

		if length_value >= 64 {
			width = 2
		}

		header_len += width
	}

	total := header_len + plain_len + 16

	if target > 0 && total != target {
		return -1
	}

	if total > len(dst) {
		return -1
	}

	plain: [2048]u8

	if plain_len > len(plain) {
		return -1
	}

	copy(plain[:len(frames)], frames)
	packet: [4096]u8
	hn, _, herr := quic.long_header_encode_v1(
		packet[:],
		{
			kind = kind,
			destination_id = state.client_scid[:dcid_len],
			source_id = state.scid[:],
			packet_number = u32(pn),
			packet_number_length = LIVE_PN_LEN,
			ciphertext_length = u64(plain_len + 16),
		},
	)

	if herr != .None || hn != header_len {
		return -1
	}

	sealed, serr := quic.handshake_payload_seal(
		&state.hs,
		packet[hn:],
		packet[:hn],
		plain[:plain_len],
		level,
		pn,
	)

	if serr != .None || sealed != plain_len + 16 {
		return -1
	}

	if quic.handshake_header_protection_apply(&state.hs, packet[:total], level, dcid_len) != .None {
		return -1
	}

	copy(dst[:total], packet[:total])
	state.handshake_output_eliciting = frames_eliciting(frames)

	return total
}

live_write_ack :: proc(dst: []u8, w: ^Ack_Window) -> int {
	if !w.have || w.bits == 0 || len(dst) < 8 {
		return 0
	}

	hi := -1

	for i := 63; i >= 0; i -= 1 {
		if w.bits & (u64(1) << uint(i)) != 0 {
			hi = i
			break
		}
	}

	if hi < 0 {
		return 0
	}

	lo := hi

	for lo > 0 && w.bits & (u64(1) << uint(lo - 1)) != 0 {
		lo -= 1
	}

	largest := w.base + u64(hi)
	first := u64(hi - lo)
	dst[0] = 0x02
	at := 1
	n, err := quic.varint_encode(dst[at:], largest)

	if err != .None {
		return 0
	}

	at += n
	n, err = quic.varint_encode(dst[at:], 0)

	if err != .None {
		return 0
	}

	at += n
	n, err = quic.varint_encode(dst[at:], 0)

	if err != .None {
		return 0
	}

	at += n
	n, err = quic.varint_encode(dst[at:], first)

	if err != .None {
		return 0
	}

	return at + n
}

live_write_crypto :: proc(dst: []u8, offset: u64, data: []u8) -> int {
	dst[0] = 0x06
	at := 1
	n, _ := quic.varint_encode(dst[at:], offset)
	at += n
	n, _ = quic.varint_encode(dst[at:], u64(len(data)))
	at += n
	copy(dst[at:], data)

	return at + len(data)
}

live_read_var :: proc(src: []u8, at: ^int) -> (u64, bool) {
	if at^ < 0 || at^ > len(src) {
		return 0, false
	}

	value, n, err := quic.varint_decode(src[at^:])

	if err != .None {
		return 0, false
	}

	at^ += n

	return value, true
}

live_skip_ack :: proc(src: []u8, ecn: bool) -> int {
	at := 0

	if _, ok := live_read_var(src, &at); !ok {
		return -1
	}

	if _, ok := live_read_var(src, &at); !ok {
		return -1
	}

	count, ok := live_read_var(src, &at)

	if !ok || count > 64 {
		return -1
	}

	if _, ok = live_read_var(src, &at); !ok {
		return -1
	}

	for _ in 0 ..< int(count) {
		if _, ok = live_read_var(src, &at); !ok {
			return -1
		}

		if _, ok = live_read_var(src, &at); !ok {
			return -1
		}
	}

	if ecn {
		if _, ok = live_read_var(src, &at); !ok {
			return -1
		}

		if _, ok = live_read_var(src, &at); !ok {
			return -1
		}

		if _, ok = live_read_var(src, &at); !ok {
			return -1
		}
	}

	return at
}

live_peer_closed :: proc(state: ^Live, code: u64, application: bool) {
	if state.dead {
		return
	}

	state.reason = fmt.bprintf(state.reason_buf[:], "peer close %d", code)
	state.graceful =
		(!application && code == 0) ||
		(application && code == u64(Error_Code.H3_No_Error))
	state.dead = true
}

live_close_reason :: proc(state: ^Live, src: []u8, app: bool) {
	at := 0
	code, ok := live_read_var(src, &at)

	if !ok {
		die(state, "peer close")
		return
	}

	if !app {
		if _, ok = live_read_var(src, &at); !ok {
			die_num(state, "peer close", code)
			return
		}
	}

	n, ok2 := live_read_var(src, &at)
	reason := ""

	if ok2 && n <= 80 && at + int(n) <= len(src) {
		reason = string(src[at:at + int(n)])
	}

	state.reason = fmt.bprintf(state.reason_buf[:], "peer close %d %s", code, reason)
	state.graceful = (!app && code == 0) || (app && code == 0x0100)
	state.dead = true
}

STREAM_RECORD_BYTES ::
	(size_of(In_Stream) + budget.BLOCK_ALIGNMENT - 1) &~ (budget.BLOCK_ALIGNMENT - 1)

live_record_take :: proc(state: ^Live) -> ^In_Stream {
	pool := state.config.record_pool

	if pool == nil {
		record, _ := new(In_Stream, live_allocator(state))

		return record
	}

	assert(pool.block_bytes >= STREAM_RECORD_BYTES)
	block, error := budget.block_take(pool)

	if error != nil {
		return nil
	}

	intrinsics.mem_zero(block, size_of(In_Stream))

	return cast(^In_Stream)block
}

live_record_give :: proc(state: ^Live, slot: ^In_Stream) {
	pool := state.config.record_pool

	if pool == nil {
		wiped_free(slot, live_allocator(state))
		return
	}

	crypto.zero_explicit(slot, size_of(In_Stream))
	budget.block_give(pool, cast([^]u8)slot)
}

live_slot_find :: proc(state: ^Live, id: u64) -> ^In_Stream {
	buffer := quic.find_buf(&state.transport, id)

	if buffer == nil {
		return nil
	}

	slot := cast(^In_Stream)buffer.user
	assert(slot == nil || slot.id == id)

	return slot
}

live_slot_claim :: proc(state: ^Live, id: u64) -> ^In_Stream {
	assert(id & 3 == 0, "only a request has a request's record")

	if found := live_slot_find(state, id); found != nil {
		return found
	}

	assert(id >> 2 >= state.requests_seen, "a request that is over has no record")
	slot := live_record_take(state)

	if slot == nil {
		return nil
	}

	slot.id = id
	slot.deadline_us = transport_now_us() + duration_us(live_request_timeout(state.config^))
	live_slot_link(state, slot)
	state.open_requests += 1
	state.fresh_requests += 1

	return slot
}

live_slot_link :: proc(state: ^Live, slot: ^In_Stream) {
	assert(slot.prev == nil && slot.next == nil)
	list := &state.requests
	before := list.last

	for before != nil && before.id > slot.id {
		before = before.prev
	}

	assert(before == nil || before.id < slot.id, "a request has one record")
	after := before.next if before != nil else list.first
	slot.prev, slot.next = before, after
	list.count += 1

	if before != nil {
		before.next = slot
	} else {
		list.first = slot
	}

	if after != nil {
		after.prev = slot
	} else {
		list.last = slot
	}

	if buffer := quic.find_buf(&state.transport, slot.id); buffer != nil {
		buffer.user = slot
	}
}

live_slot_unlink :: proc(state: ^Live, slot: ^In_Stream) {
	list := &state.requests
	list.count -= 1
	assert(list.count >= 0)

	if slot.prev != nil {
		slot.prev.next = slot.next
	} else {
		assert(list.first == slot)
		list.first = slot.next
	}

	if slot.next != nil {
		slot.next.prev = slot.prev
	} else {
		assert(list.last == slot)
		list.last = slot.prev
	}

	if buffer := quic.find_buf(&state.transport, slot.id); buffer != nil {
		assert(buffer.user == slot)
		buffer.user = nil
	}
}

live_slot_clear :: proc(state: ^Live, slot: ^In_Stream) {
	if !slot.released {
		state.open_requests -= 1
		assert(state.open_requests >= 0)

		if !live_request_handled(slot) {
			live_request_unfresh(state)
		}
	}

	live_rate_counted(state, slot.rate.waiting, false)
	live_rate_counted(state, slot.request_body.rate.waiting, false)
	live_slot_free(state, slot)
	live_slot_unlink(state, slot)
	live_record_give(state, slot)
}

live_slots_free :: proc(state: ^Live) {
	for state.requests.first != nil {
		live_slot_clear(state, state.requests.first)
	}

	live_held_leave(state)

	for &stream in state.uni_streams {
		live_uni_free(state, &stream)
	}

	if state.blocks != nil {
		budget.block_pool_destroy(state.blocks)
		free(state.blocks, live_allocator(state))
		state.blocks = nil
	}
}

live_uni_find :: proc(state: ^Live, id: u64) -> ^Uni_Stream {
	for &stream in state.uni_streams {
		if stream.used && stream.id == id {
			return &stream
		}
	}

	return nil
}

live_uni_claim :: proc(state: ^Live, id: u64) -> ^Uni_Stream {
	assert(id & 3 == 2, "only a client's one-way stream has such a record")

	if found := live_uni_find(state, id); found != nil {
		return found
	}

	for &stream in state.uni_streams {
		if !stream.used {
			stream = { used = true, id = id }
			return &stream
		}
	}

	return nil
}

live_uni_buffers_settle :: proc(state: ^Live) {
	for &stream in state.uni_streams {
		if stream.buf == nil || stream.parsed != stream.contig {
			continue
		}

		wiped_delete(stream.buf, live_allocator(state))
		stream.buf = nil
		stream.parsed, stream.contig = 0, 0
	}
}

live_h3_stream :: proc(state: ^Live, slot: ^In_Stream) -> bool {
	if slot.discard {
		slot.parsed = slot.contig
	} else if !live_request_frames(state, slot) {
		return false
	}

	live_stream_credit(state, slot)

	return true
}

live_uni_advance :: proc(state: ^Live, stream: ^Uni_Stream) -> bool {
	if !stream.discard && !live_uni_parse(state, stream) {
		return false
	}

	if stream.discard {
		stream.parsed = stream.contig
	}

	unread := stream.contig - stream.parsed
	quic.stream_allow(&state.transport, stream.id, unread, quic.STREAM_REST_UNKNOWN)

	return true
}

live_uni_parse :: proc(state: ^Live, stream: ^Uni_Stream) -> bool {
	if !stream.opened {
		if !live_uni_begin(state, stream) {
			return false
		}

		if !stream.opened || stream.discard {
			return true
		}
	}

	if stream.fin {
		die_h3(state, "critical stream closed", connection_error(.H3_Closed_Critical_Stream))
		return false
	}

	for stream.parsed < stream.contig {
		n, ok := live_uni_piece(state, stream, stream.buf[stream.parsed:stream.contig])
		stream.parsed += n

		if !ok {
			return false
		}

		if n == 0 {
			return true
		}
	}

	return true
}

live_uni_begin :: proc(state: ^Live, stream: ^Uni_Stream) -> bool {
	class, _, consumed, error := uni_preamble(stream.buf[stream.parsed:stream.contig])

	if error == .Need_Input {
		return true
	}

	if error != nil {
		die_h3(state, "uni", error, .None)
		return false
	}

	if accept, accept_scope := uni_accept(&state.ends, class); accept != nil {
		die_h3(state, "uni accept", accept, accept_scope)
		return false
	}

	stream.msg.class = class
	stream.parsed += consumed
	stream.opened = true

	if class == .Push {
		die_h3(state, "client push stream", connection_error(.H3_Stream_Creation_Error))
		return false
	}

	if class == .Grease {
		code := u64(Error_Code.H3_Stream_Creation_Error)
		_ = quic.stop_sending_with_error(&state.transport, stream.id, code)
		stream.discard = true
	}

	return true
}

live_uni_piece :: proc(state: ^Live, stream: ^Uni_Stream, octets: []u8) -> (n: int, ok: bool) {
	error: Error
	scope: Error_Scope

	#partial switch stream.msg.class {
	case .Encoder:
		n, error, scope = qpack_feed_encoder(&state.qpack, &state.dec, &state.decoder, octets)

		if error != nil {
			die_h3(state, "encoder stream", error, scope)
			return 0, false
		}

		return n, true
	case .Decoder:
		n, error, scope = qpack_feed_decoder(&state.qpack, &state.enc, octets)

		if error != nil {
			die_h3(state, "decoder stream", error, scope)
			return 0, false
		}

		return n, true
	case .Control:
		return live_control_piece(state, stream, octets)
	}

	return 0, true
}

live_control_piece :: proc(state: ^Live, stream: ^Uni_Stream, octets: []u8) -> (n: int, ok: bool) {
	frame, consumed, whole, error, scope := control_next(
		octets,
		&stream.msg,
		.Client,
		&stream.frame_remaining,
	)

	if error == .Need_Input {
		return 0, true
	}

	if error != nil {
		return 0, server_control_failure(state, error, scope)
	}

	if !whole {
		return consumed, true
	}

	if frame.type == FRAME_MAX_PUSH_ID {
		if e, e_scope := max_push_id_receive(&state.ends, frame.payload); e != nil {
			return consumed, server_control_failure(state, e, e_scope)
		}
	}

	if frame.type == FRAME_GOAWAY && !server_goaway_frame(state, frame.payload) {
		return consumed, false
	}

	if frame.type == FRAME_SETTINGS && !live_peer_settings(state, frame.payload) {
		return consumed, false
	}

	return consumed, true
}

live_peer_settings :: proc(state: ^Live, payload: []u8) -> bool {
	settings: [MAX_SETTINGS]Setting
	count, decoded, decoded_scope := settings_decode(payload, settings[:])

	if decoded != nil {
		die_h3(state, "settings", decoded, decoded_scope)
		return false
	}

	peer, applied, applied_scope := settings_apply(settings[:count])

	if applied != nil {
		die_h3(state, "settings apply", applied, applied_scope)
		return false
	}

	e, e_scope := qpack_peer_settings(&state.qpack, &state.enc, &state.encoder, peer)

	if e != nil {
		die_h3(state, "qpack settings", e, e_scope)
		return false
	}

	return true
}

live_parse_params :: proc(state: ^Live, src: []u8) {
	at := 0

	for at < len(src) {
		id, ok := live_read_var(src, &at)

		if !ok {
			break
		}

		length, lok := live_read_var(src, &at)

		if !lok || at + int(length) > len(src) {
			break
		}

		value := src[at:at + int(length)]
		at += int(length)
		integer, n, err := quic.varint_decode(value)
		whole := err == .None && n == len(value)

		switch id {
		case 0x01:
			state.peer_idle_ms = integer
			_ = quic.idle_configure(
				&state.idle,
				idle_config_ms(state.config.idle),
				integer,
				transport_now(),
			)
		case 0x03:
			if whole {
				state.peer_max_udp_payload = integer
			}
		case 0x0b:
			state.peer_ack_delay_ms = integer
		case 0x0a:
			if whole {
				state.peer_ack_delay_exponent = integer
			}
		case 0x04:
			if whole {
				state.peer_max_data = integer
			}
		case 0x05:
			if whole {
				state.peer_bidi_local = integer
			}
		case 0x07:
			if whole {
				state.peer_uni = integer
			}
		case 0x09:
			if whole {
				state.peer_uni_streams = integer
			}
		case 0x0c:
			if len(value) != 0 {
				die(state, "disable migration")
				return
			}

			state.peer_disables_migration = true
		case 0x0e:
			if !whole || integer < 2 {
				die(state, "active cid limit")
				return
			}

			state.peer_active_cid = integer
		}
	}

	state.limits_set = true
}

live_put_param :: proc(dst: []u8, at: ^int, id: u64, value: []u8) {
	n, _ := quic.varint_encode(dst[at^:], id)
	at^ += n
	n, _ = quic.varint_encode(dst[at^:], u64(len(value)))
	at^ += n
	copy(dst[at^:], value)
	at^ += len(value)
}

live_put_param_int :: proc(dst: []u8, at: ^int, id, value: u64) {
	tmp: [8]u8
	n, _ := quic.varint_encode(tmp[:], value)
	live_put_param(dst, at, id, tmp[:n])
}

live_put_limits :: proc(
	dst: []u8,
	at: ^int,
	local_idle_ms: u64,
	limits: quic.Credit_Limits,
) {
	live_put_param_int(dst, at, 0x01, local_idle_ms)
	live_put_param_int(dst, at, 0x03, RECEIVE_DATAGRAM_CAP)
	live_put_param_int(dst, at, 0x04, limits.window)
	live_put_param_int(dst, at, 0x05, limits.stream_window)
	live_put_param_int(dst, at, 0x06, limits.stream_window)
	live_put_param_int(dst, at, 0x07, limits.uni_stream_window)
	live_put_param_int(dst, at, 0x08, limits.streams[0])
	live_put_param_int(dst, at, 0x09, limits.streams[1])
	live_put_param_int(dst, at, 0x0e, 4)
}

live_transport_parameters :: proc(
	dst, odcid, scid: []u8,
	local_idle_ms: u64,
	limits: quic.Credit_Limits,
) -> int {
	at := 0
	live_put_param(dst, &at, 0x00, odcid)
	live_put_limits(dst, &at, local_idle_ms, limits)
	live_put_param(dst, &at, 0x0f, scid)

	return at
}

live_quic_level :: proc(level: Live_Level) -> quic.Encryption_Level {
	switch level {
	case .Initial:
		return .Initial
	case .Handshake:
		return .Handshake
	case .Application:
		return .One_RTT
	}

	return .Initial
}

live_tls_level :: proc(level: Live_Level) -> tls.Server_Handshake_Level {
	switch level {
	case .Initial:
		return .Initial
	case .Handshake:
		return .Handshake
	case .Application:
		return .Application
	}

	return .Initial
}

live_level_from_tls :: proc(level: tls.Server_Handshake_Level) -> Live_Level {
	switch level {
	case .Initial:
		return .Initial
	case .Handshake:
		return .Handshake
	case .Application:
		return .Application
	}

	return .Initial
}

IDLE_CONNECTION_BYTES :: 16 * 1024
IDLE_CONNECTION_TABLE_FACTOR :: 5

LISTENER_CONNECTIONS :: 32
MAX_LISTENER_CONNECTIONS :: 1 << 20
LISTENER_RECEIVE_BUFFER :: 4 * 1024 * 1024
LISTENER_RECEIVE_BUFFER_MAX :: 1024 * 1024 * 1024
LISTENER_RECEIVE_BUFFER_OFF :: -1
Server :: struct {
	using ln:    quic.Listener,
	config:      Live_Config,
	receive_run: int,
	hold:        bool,
	scheduled:   bool,
	ready:       [dynamic]i32,
	serving:     [dynamic]i32,
	queued:      []bool,
	due:         [dynamic]Server_Due,
	by_serial:   map[u64]int,
	passes:      u64,
	visits:      u64,
	reset_leases: int,
	waiting:     int,
	refused_packets: u64,
	pressed:     proc(user: rawptr) -> bool,
}

Server_Due :: struct {
	at:    i64,
	index: int,
}

live_of :: proc(c: ^quic.Server_Conn) -> ^Live {
	if c == nil {
		return nil
	}

	if c.user != nil {
		return cast(^Live)c.user
	}

	return cast(^Live)c
}

listener_occupied :: proc(s: ^Server) -> int {
	return quic.listener_occupied(&s.ln)
}

listener_address_count :: proc(s: ^Server, from: net.Endpoint) -> int {
	return quic.listener_address_count(&s.ln, from)
}

listener_address_victim :: proc(s: ^Server, from: net.Endpoint) -> int {
	return quic.listener_address_victim(&s.ln, from)
}

listener_unvalidated :: proc(s: ^Server) -> int {
	return quic.listener_unvalidated(&s.ln)
}

listener_pressed :: proc(s: ^Server) -> bool {
	return quic.listener_pressed(&s.ln)
}

live_requests_in_flight :: proc(s: ^Live) -> bool {
	if s.open_requests > 0 || s.wait_until != 0 {
		return true
	}

	if !s.adopted && !s.early_started {
		return false
	}

	walk: quic.Used_Walk

	for b in quic.used_records(&s.transport, &walk) {
		if b.id & 3 != 0 {
			continue
		}

		if b.n > 0 || b.fin && !b.fin_acked || b.reset && !b.reset_acked {
			return true
		}

		if !b.want_stop && !b.recv_reset && (b.recv_n > 0 || b.recv_held > 0) {
			return true
		}
	}

	return false
}

listener_evict_candidate :: proc(s: ^Server, newcomer_validated: bool = true) -> int {
	return quic.listener_evict_candidate(&s.ln, newcomer_validated)
}

listener_refuse :: proc(s: ^Server, packet: []u8, from: net.Endpoint, local: net.Address) {
	_ = quic.listener_refuse_stateless(&s.ln, packet, from, local)
}

server_evict :: proc(user: rawptr, conn: ^quic.Server_Conn) {
	p := live_of(conn)

	if p == nil {
		return
	}

	server_ready_forget(cast(^Server)user, p)

	if !p.dead && p.adopted {
		live_goaway_now(p)
		live_close_notify(p, .H3_No_Error)
		_ = udp_flush(p.socket, &p.pending_output)
	}

	live_close(p)
	live_free(p)
}

live_goaway_now :: proc(p: ^Live) {
	if !live_begin_shutdown(p) || !goaway_write_pending(&p.shutdown, .Server, &p.control) {
		return
	}

	p.shutdown.final_at = 0

	if !live_goaway_tick(p, transport_now()) { return }
	if !goaway_write_pending(&p.shutdown, .Server, &p.control) { return }

	live_write_out(p, &p.control)
	packet: [1200]u8

	for _ in 0 ..< 4 {
		n, to, e := application_pump(
			&p.transport,
			p.migration_ready,
			p.peer,
			transport_now_us(),
			packet[:],
		)

		if e != .None || n == 0 {
			break
		}

		if !udp_submit(
			p.socket,
			&p.pending_output,
			packet[:n],
			to,
			quic.output_ecn(&p.transport),
			&p.transport,
		) {
			break
		}
	}
}

server_install :: proc(s: ^Server) {
	s.hooks = {
		user = s,
		may_admit = server_may_admit,
		pressed = server_pressed,
		release_reservation = server_release,
		accept = server_accept,
		evict = server_evict,
		bound = server_bound,
		ingest = server_ingest,
		refuse = server_refuse,
		close_refused = server_close_refused,
		service = server_service,
		in_flight = server_in_flight,
		authenticated = initial_datagram_authenticated,
		admit_retry = retry_admit,
		reset_terminal = server_reset_terminal,
		receive = udp_receive_many,
		received = server_received,
		grow = server_grow,
	}
}

server_received :: proc(user: rawptr, consumed: bool) {
	s := cast(^Server)user
	s.receive_run = s.receive_run + 1 if consumed else 0
	hold := consumed && s.receive_run <= PHASE_RECEIVE_BACKLOG

	if !s.scheduled {
		for c in s.peers {
			quic.listener_table_visit()
			if p := live_of(c); p != nil {
				live_hold(p, hold)
			}
		}

	} else if s.hold != hold {
		for i in s.ready {
			if p := live_of(s.peers[i]); p != nil {
				live_hold(p, hold)
			}
		}
	}

	s.hold = hold
}

server_ready_enter :: proc(p: ^Live) {
	s := p.server

	if s == nil || !s.scheduled {
		return
	}

	i := p.conn.index
	assert(i >= 0 && i < len(s.peers))
	server_due_remove(s, p)

	if !s.queued[i] {
		s.queued[i] = true
		assert(len(s.ready) < cap(s.ready))
		append(&s.ready, i32(i))
	}
}

server_ready_leave :: proc(s: ^Server, p: ^Live) {
	if !s.scheduled {
		return
	}

	live_hold(p, false)
	server_due_push(s, p)
}

server_ready_forget :: proc(s: ^Server, p: ^Live) {
	delete_key(&s.by_serial, p.serial)

	if s.scheduled {
		server_due_remove(s, p)
	}
}

when ODIN_TEST {
	@(thread_local)
	due_moves: int
}

server_ready_has :: proc(s: ^Server, i: int) -> bool {
	p := live_of(s.peers[i])

	return s.scheduled && p != nil && (s.queued[i] || p.due_at == 0)
}

server_ready_all :: proc(s: ^Server) {
	for c in s.peers {
		quic.listener_table_visit()
		if p := live_of(c); p != nil {
			server_ready_enter(p)
		}
	}
}

server_due_push :: proc(s: ^Server, p: ^Live) {
	assert(p.due_at == 0, "a connection has one due entry")
	assert(len(s.due) < cap(s.due), "the due heap grows with the table only")
	append(&s.due, Server_Due{ at = p.next_due_us, index = p.conn.index })
	p.due_at = len(s.due)
	server_due_up(s, len(s.due) - 1)
}

server_due_remove :: proc(s: ^Server, p: ^Live) {
	if p.due_at == 0 {
		return
	}

	i := p.due_at - 1
	p.due_at = 0
	last := pop(&s.due)

	if i < len(s.due) {
		server_due_set(s, i, last)
		server_due_up(s, i)
		server_due_down(s, i)
	}
}

server_due_bound :: proc(size: int) -> int {
	return size
}

listener_table_bytes :: proc(s: ^Server) -> int {
	n := quic.listener_table_bytes(&s.ln) + len(s.queued)
	n += (cap(s.ready) + cap(s.serving)) * size_of(i32) + cap(s.due) * size_of(Server_Due)

	if cap(s.by_serial) > 0 {
		n += int(runtime.map_total_allocation_size_from_value(s.by_serial))
	}

	return n
}

server_grow :: proc(user: rawptr, size: int) -> bool {
	s := cast(^Server)user

	if !s.scheduled {
		return true
	}

	if size > len(s.queued) {
		queued, error := make([]bool, size, s.allocator)

		if error != nil {
			return false
		}

		copy(queued, s.queued)
		delete(s.queued, s.allocator)
		s.queued = queued
	}

	if reserve(&s.ready, size) != nil { return false }
	if reserve(&s.serving, size) != nil { return false }
	if reserve(&s.due, server_due_bound(size)) != nil { return false }
	if reserve(&s.by_serial, server_serial_capacity(size)) != nil { return false }

	return true
}

server_serial_capacity :: proc(n: int) -> int {
	return n * 4 / 3 + 2
}

listener_reserve :: proc(s: ^Server, connections: int) -> bool {
	return quic.listener_table_reserve(&s.ln, connections)
}

listener_reserve_bytes :: proc(connections: int) -> int {
	serial := uintptr(1)

	for serial < uintptr(server_serial_capacity(connections)) {
		serial *= 2
	}

	map_bytes := runtime.map_total_allocation_size(serial, runtime.map_info(map[u64]int))
	per := size_of(bool) + 2 * size_of(i32) + size_of(Server_Due)

	return quic.listener_reserve_bytes(connections) + connections * per + int(map_bytes)
}

server_due_take :: proc(s: ^Server, now: i64) {
	for len(s.due) > 0 && s.due[0].at <= now {
		server_ready_enter(live_of(s.peers[s.due[0].index]))
	}
}

server_due_earliest :: proc(s: ^Server) -> (at: i64, ok: bool) {
	if len(s.due) == 0 {
		return 0, false
	}

	return s.due[0].at, true
}

server_due_set :: proc(s: ^Server, i: int, entry: Server_Due) {
	s.due[i] = entry
	live_of(s.peers[entry.index]).due_at = i + 1

	when ODIN_TEST {
		due_moves += 1
	}
}

server_due_up :: proc(s: ^Server, at: int) {
	i := at

	for i > 0 {
		parent := (i - 1) / 2

		if s.due[parent].at <= s.due[i].at {
			break
		}

		child := s.due[i]
		server_due_set(s, i, s.due[parent])
		server_due_set(s, parent, child)
		i = parent
	}
}

server_due_down :: proc(s: ^Server, at: int) {
	i := at

	for {
		least := i
		left, right := 2 * i + 1, 2 * i + 2

		if left < len(s.due) && s.due[left].at < s.due[least].at { least = left }
		if right < len(s.due) && s.due[right].at < s.due[least].at { least = right }
		if least == i { break }

		entry := s.due[i]
		server_due_set(s, i, s.due[least])
		server_due_set(s, least, entry)
		i = least
	}
}

server_pressed :: proc(user: rawptr) -> bool {
	s := cast(^Server)user

	return s.pressed != nil && s.pressed(s.config.handshake_user)
}

server_may_admit :: proc(user: rawptr, reserved: ^bool) -> quic.Handshake_Admission {
	return listener_may_admit(cast(^Server)user, reserved)
}

server_release :: proc(user: rawptr, reserved: bool) {
	listener_release_reservation(cast(^Server)user, reserved)
}

server_accept :: proc(
	user: rawptr,
	admission: quic.Retry_Admission,
	relaxed,
	reserved: bool,
) -> ^quic.Server_Conn {
	s := cast(^Server)user
	p := live_new(s.config.connection_pool)

	if p == nil {
		listener_release_reservation(s, reserved)
		return nil
	}

	p.conn.user = p
	p.server = s
	p.handshake_held = reserved
	p.cid_shard = quic.listener_cid_shard(&s.ln)
	p.config = &s.config
	p.release_reason = .Connection
	p.pending_output.pool = s.config.pending_pool

	if p.pending_output.pool == nil {
		p.pending_output.allocator = live_allocator(p)
	}

	retry_tokens := s.config.retry

	if admission.validated && retry_tokens == nil {
		retry_tokens = &s.auto_retry
	}

	if !live_prepare(p, nil if relaxed else retry_tokens) {
		live_close(p)
		live_free(p)
		return nil
	}

	return &p.conn
}

live_record_bytes :: proc() -> int {
	bytes := size_of(Live) + budget.BLOCK_ALIGNMENT - 1

	return bytes / budget.BLOCK_ALIGNMENT * budget.BLOCK_ALIGNMENT
}

live_slot_bytes :: proc() -> int {
	return live_record_bytes() + quic.STREAM_STORE_STRIDE
}

live_slot_own_block :: proc(p: ^Live) -> [^]u8 {
	if p.home == nil || p.config.stream_store.pool == nil {
		return nil
	}

	assert(p.home.block_bytes >= live_slot_bytes())
	return ([^]u8)(p)[live_record_bytes():]
}

live_new :: proc(pool: ^budget.Block_Pool) -> ^Live {
	if pool == nil {
		p, failed := new(Live)

		if failed != nil {
			return nil
		}

		return p
	}

	block, failed := budget.block_take(pool)

	if failed != nil {
		return nil
	}

	assert(pool.block_bytes >= size_of(Live))
	mem.zero(block, size_of(Live))
	p := cast(^Live)block
	p.home = pool

	return p
}

live_free :: proc(p: ^Live) {
	pool := p.home

	if pool == nil {
		free(p)
		return
	}

	budget.block_give(pool, cast([^]u8)p)
}

server_bound :: proc(conn: ^quic.Server_Conn) {
	p := live_of(conn)
	p.admitted_us = transport_now_us()
	p.pending_output.local = conn.local
	handshake_ecn_init(&p.handshake_ecn, p.config.ecn, p.ecn_capable)

	if s := p.server; s != nil && s.by_serial != nil {
		_, error := map_insert(&s.by_serial, p.serial, conn.index)
		assert(error == nil, "the serial map holds a slot for each connection")
	}

	server_ready_enter(p)
}

server_ingest :: proc(conn: ^quic.Server_Conn, datagram: []u8) {
	p := live_of(conn)
	server_ready_enter(p)
	if p.server != nil {
		live_hold(p, p.server.hold)
	}

	live_ingest(p, datagram)
}

server_refuse :: proc(
	user: rawptr,
	packet: []u8,
	from: net.Endpoint,
	local: net.Address,
	metadata: net.UDP_Metadata,
	admission: quic.Retry_Admission,
) {
	listener_refuse(cast(^Server)user, packet, from, local)
}

server_close_refused :: proc(conn: ^quic.Server_Conn) {
	p := live_of(conn)
	frames := [4]u8{ 0x1c, 0x02, 0, 0 }
	p.have_handshake = false
	_ = live_send_close(p, frames[:])
	die(p, "draining")
}

server_in_flight :: proc(conn: ^quic.Server_Conn) -> bool {
	p := live_of(conn)

	if p == nil {
		return false
	}

	return live_requests_in_flight(p)
}

server_reset_terminal :: proc(conn: ^quic.Server_Conn) {
	p := live_of(conn)

	if p != nil {
		server_ready_enter(p)
		live_reset_terminal(p)
	}
}

listener_listen :: proc(s: ^Server) -> (int, bool) {
	if s == nil || !live_config_valid(s.config) || s.have_socket {
		return 0, false
	}

	s.endpoint = s.config.endpoint
	s.max_connections = s.config.max_connections
	s.max_per_address = s.config.max_connections_per_address
	s.retry = s.config.retry
	s.retry_above = s.config.retry_above
	s.reset = s.config.reset
	s.receive_wanted = listener_receive_buffer(s.config)
	s.key_pool = s.config.stream_store.keys
	server_install(s)
	port, listening := quic.listener_listen(&s.ln)

	if !listening {
		return port, false
	}

	if s.reset != nil {
		leases := listener_reset_leases(s.config)

		if quic.reset_secrets_reserve(s.reset, leases) != .None {
			quic.listener_close(&s.ln)
			return port, false
		}

		s.reset_leases = leases
	}

	s.ready = make([dynamic]i32, s.allocator)
	s.serving = make([dynamic]i32, s.allocator)
	s.due = make([dynamic]Server_Due, s.allocator)
	s.by_serial = make(map[u64]int, s.allocator)
	s.scheduled = true

	return port, true
}

listener_receive_buffer :: proc(config: Live_Config) -> int {
	return receive_buffer_wanted(config.receive_buffer_bytes)
}

listener_drain :: proc(s: ^Server) {
	if s == nil {
		return
	}

	s.draining = true
	quic.listener_line_end(&s.ln)

	for c in s.peers {
		quic.listener_table_visit()
		if p := live_of(c); p != nil {
			_ = live_begin_shutdown(p)
		}
	}

	server_ready_all(s)
}

listener_close :: proc(s: ^Server) {
	if s == nil {
		return
	}

	context.allocator = s.allocator

	for &c in s.peers {
		quic.listener_table_visit()
		p := live_of(c)

		if p == nil {
			continue
		}

		if !p.dead {
			live_close_notify(p, .H3_No_Error)
			_ = udp_flush(p.socket, &p.pending_output)
		}

		live_close(p)
		live_free(p)
		c = nil
	}

	delete(s.ready)
	delete(s.serving)
	delete(s.queued, s.allocator)
	delete(s.due)
	delete(s.by_serial)
	s.ready, s.serving, s.queued, s.due, s.by_serial = nil, nil, nil, nil, nil
	s.scheduled = false

	if s.reset_leases > 0 {
		_ = quic.reset_secrets_unreserve(s.reset, s.reset_leases)
		s.reset_leases = 0
	}

	quic.listener_close(&s.ln)
}

listener_reset_leases :: proc(config: Live_Config) -> int {
	connections := config.max_connections if config.max_connections > 0 else LISTENER_CONNECTIONS

	return connections * (quic.CID_SLOTS + 1)
}

PHASE_RECEIVE_BACKLOG :: 1024
LISTENER_MAX_WAIT :: time.Second
#assert(LISTENER_MAX_WAIT == http.RATE_TICK)

listener_step :: proc(s: ^Server) -> bool {
	if s == nil {
		return false
	}

	return quic.listener_step(&s.ln)
}

listener_step_drained :: proc(s: ^Server) -> (alive, drained: bool) {
	if s == nil {
		return false, false
	}

	return quic.listener_step_drained(&s.ln)
}

listener_socket :: proc(s: ^Server) -> (socket: net.UDP_Socket, ok: bool) {
	if s == nil || !s.have_socket {
		return {}, false
	}

	return s.socket, true
}

listener_next_wait :: proc(s: ^Server) -> (wait: time.Duration, armed, write: bool) {
	at: i64
	at, armed, write = listener_next_due(s)

	if !armed {
		return 0, false, write
	}

	return time.Duration(max(at - transport_now_us(), 0)) * time.Microsecond, true, write
}

listener_next_due :: proc(s: ^Server) -> (due: i64, armed, write: bool) {
	if s == nil || !s.have_socket {
		return 0, false, false
	}

	now := transport_now_us()
	earliest := i64(max(i64))
	held := false

	note :: proc(earliest: ^i64, at: i64) {
		if at < earliest^ {
			earliest^ = at
		}
	}

	if at, out := server_due_earliest(s); out {
		held = true
		note(&earliest, at)
	}

	for i in s.ready {
		p := live_of(s.peers[i])

		if p == nil {
			continue
		}

		held = true
		listener_note_due(p, now, &earliest, &write)
	}

	if !s.scheduled {
		for c in s.peers {
			quic.listener_table_visit()
			if p := live_of(c); p != nil {
				held = true
				listener_note_due(p, now, &earliest, &write)
			}
		}
	}

	if held {
		note(&earliest, now + i64(LISTENER_MAX_WAIT / time.Microsecond))
	}

	if wait, waits := quic.listener_line_due(&s.ln); waits {
		note(&earliest, now + i64(wait / time.Microsecond))
	}

	if earliest == max(i64) {
		return 0, false, write
	}

	return earliest, true, write
}

listener_note_due :: proc(p: ^Live, now: i64, earliest: ^i64, write: ^bool) {
	if p.pending_output.n > 0 && p.pending_output.retry_at == 0 {
		write^ = true
	}

	if !p.transport.idle_expired && live_service_skips(p, now) {
		earliest^ = min(earliest^, p.next_due_us)
		return
	}

	earliest^ = min(earliest^, live_due(p, now))
}

live_due :: proc(p: ^Live, now: i64) -> i64 {
	earliest := max(i64)

	note :: proc(earliest: ^i64, at: i64) {
		if at < earliest^ {
			earliest^ = at
		}
	}

	if live_closing(p) {
		if at, timer_armed := transport_timer_us(&p.transport); timer_armed {
			return at
		}

		return max(i64)
	}

	if p.dead {
		return now
	}

	established := p.adopted || p.early_started

	when ODIN_TEST {
		assert(established || !p.transport.initialized, "a transport before adoption")
	}

	if p.timeout_closing && !p.adopted {
		note(&earliest, transport_us(p.timeout_until))
		if p.timeout_sent {
			note(&earliest, transport_us(p.timeout_last_sent + 1000))
		}
	}

	if established && p.pending_output.n == 0 {
		if at, timer_armed := transport_timer_us(&p.transport); timer_armed {
			note(&earliest, at)
		}

	} else if established {
		if at, due := pending_due_us(&p.transport, &p.pending_output); due {
			note(&earliest, at)
		}

	} else if !established && p.idle.initialized {
		if at, idle_armed := quic.idle_deadline(&p.idle, 1000); idle_armed {
			note(&earliest, transport_us(at))
		}
	}

	if p.transport.idle_expired {
		return now
	}

	if !p.complete && p.idle.initialized && !p.timeout_closing {
		note(&earliest, transport_us(p.handshake_deadline))
	}

	if p.handshake != nil && p.validated && p.flight_at != 0 {
		note(&earliest, transport_us(p.flight_at + p.flight_pto))
	}

	if limit := request_idle_ms(p.config^); p.adopted && limit > 0 && p.request_quiet_at != 0 {
		quiet_until := p.request_quiet_at + (2 * limit if p.request_idle_closing else limit)
		note(&earliest, transport_us(quiet_until))
	}

	if p.shutdown.local_draining && !p.draining {
		note(&earliest, transport_us(p.shutdown.final_at))
	}

	if p.draining && !p.shutdown.close_started {
		note(&earliest, p.shutdown.close_at)
	}

	note(&earliest, live_wait_due(p))

	if p.adopted &&
	   !p.duration_closing &&
	   p.config.max_connection_duration > 0 &&
	   p.admitted_us != 0 {
		note(&earliest, p.admitted_us + duration_us(p.config.max_connection_duration))
	}

	for slot := p.requests.first; slot != nil; slot = slot.next {
		if slot.released {
			continue
		}

		if p.config.request_phases.enabled &&
		   slot.phase != .None &&
		   slot.phase != .Tunnel &&
		   slot.phase != .Terminal {
			note(&earliest, transport_us(slot.phase_until))
		}

		note(&earliest, live_slot_due(p, slot))
	}

	return earliest
}

listener_may_admit :: proc(s: ^Server, reserved: ^bool) -> quic.Handshake_Admission {
	admit := s.config.handshake_admit

	if admit == nil {
		return .Admitted
	}

	verdict := admit(s.config.handshake_user)

	if verdict == .Admitted {
		reserved^ = true
	}

	return verdict
}

live_hold :: proc(state: ^Live, hold: bool) {
	state.phase_hold = hold
	state.transport.idle_hold = hold
}

listener_release_reservation :: proc(s: ^Server, reserved: bool) {
	if !reserved {
		return
	}

	if release := s.config.handshake_release; release != nil {
		release(s.config.handshake_user)
	}
}

server_service :: proc(l: ^quic.Listener, complete: bool) {
	context.allocator = l.allocator
	s := cast(^Server)l
	now := transport_now_us()
	server_due_take(s, now)
	s.passes += 1

	if !s.scheduled {
		for i in 0 ..< len(s.peers) {
			quic.listener_table_visit()
			s.visits += 1
			server_service_one(s, i, now, complete)
		}

		return
	}

	if !complete && !server_ready_urgent(s, now) {
		return
	}

	s.ready, s.serving = s.serving, s.ready
	clear(&s.ready)

	for slot in s.serving {
		i := int(slot)
		s.queued[i] = false
		s.visits += 1
		server_service_one(s, i, now, complete)

		if p := live_of(s.peers[i]); p != nil && p.due_at == 0 {
			server_ready_enter(p)
		}
	}

	clear(&s.serving)

	when ODIN_TEST {
		server_ready_check(s, now)
	}
}

server_ready_urgent :: proc(s: ^Server, now: i64) -> bool {
	for i in s.ready {
		p := live_of(s.peers[i])

		if p == nil || !p.adopted || p.dead || p.transport.idle_expired || p.next_due_us <= now {
			return true
		}
	}

	return false
}

server_service_one :: proc(s: ^Server, i: int, now: i64, complete: bool) {
	c := &s.peers[i]
	p := live_of(c^)

	if p == nil {
		return
	}

	live_hold(p, s.hold)

	if !live_closing(p) && live_service_skips(p, now) && !p.transport.idle_expired {
		server_ready_leave(s, p)
		return
	}

	ready := complete || !p.adopted

	if !p.dead && !ready {
		at, armed := transport_timer_us(&p.transport)
		ready = armed && at <= now || p.transport.idle_expired
	}

	serviced := !p.dead && ready

	defer if serviced && s.peers[i] == &p.conn {
		quic.listener_slot_update(&s.ln, i)
	}

	if serviced {
		p.marked = false
		live_send(p)
		p.sent_bytes_in = p.bytes_in
	}

	if live_closing(p) {
		live_release_application(p)
		quic.connection_release_streams(&p.transport)
		live_closing_send(p)
		live_closing_wait(s, p, i)
		return
	}

	if ready && !live_timing_tick(p) ||
	   p.dead ||
	   p.adopted && quic.drain_complete(&p.transport, transport_now_us()) {
		server_ready_forget(s, p)
		quic.listener_slot_leave(&s.ln, i)
		live_close(p)
		live_free(p)
		return
	}

	if !ready {
		return
	}

	p.quiet = live_quiet(p)

	if p.quiet {
		p.next_due_us = live_next_due(p, transport_now_us())
	} else if serviced && !p.adopted && !p.early_started {
		p.next_due_us = live_handshake_due(p, transport_now_us())
	} else if serviced && p.config.marks_changes {
		at := transport_now_us()
		p.next_due_us = min(live_next_due(p, at), live_held_due(p, at))
		p.marked = p.marked || live_service_unfinished(p)
	}

	if live_service_skips(p, transport_now_us()) && !p.transport.idle_expired {
		if p.quiet {
			live_uni_buffers_settle(p)
		}

		server_ready_leave(s, p)
	}
}

server_ready_check :: proc(s: ^Server, began: i64) {
	now := transport_now_us()

	for c, i in s.peers {
		p := live_of(c)

		if p == nil || server_ready_has(s, i) {
			continue
		}

		assert(began < p.next_due_us, "a connection waits past its due time")

		if p.next_due_us <= now {
			continue
		}

		fmt.assertf(
			live_service_skips(p, now),
			"a connection with due work is out of the ready set: due in %d us, %v",
			p.next_due_us - now,
			server_ready_state(s, p),
		)
		due := live_due(p, now)
		fmt.assertf(
			p.next_due_us <= due,
			"a timer comes before its due time: filed %d us after it, %v",
			p.next_due_us - due,
			server_ready_state(s, p),
		)
		filed, class := s.ln.slots[i].class, quic.listener_class_of(&s.ln, i)
		fmt.assertf(
			filed == class,
			"a connection waits misfiled: as %v, is %v, %v",
			filed,
			class,
			server_ready_state(s, p),
		)
	}
}

Server_Ready_State :: struct {
	quiet, marked, held, dead: bool,
	reason:                    string,
	phase:                     quic.Connection_Phase,
}

server_ready_state :: proc(s: ^Server, p: ^Live) -> Server_Ready_State {
	return {
		quiet = p.quiet,
		marked = p.marked,
		held = s.hold,
		dead = p.dead,
		reason = p.reason,
		phase = p.transport.phase,
	}
}

live_closing_wait :: proc(s: ^Server, p: ^Live, i: int) {
	p.sent_bytes_in = p.bytes_in
	p.next_due_us = live_due(p, transport_now_us())
	quic.listener_slot_update(&s.ln, i)

	if live_service_skips(p, transport_now_us()) {
		server_ready_leave(s, p)
	}
}

live_service_skips :: proc(p: ^Live, now: i64) -> bool {
	if live_closing(p) {
		return(
			p.bytes_in == p.sent_bytes_in &&
			p.pending_output.n == 0 &&
			now < p.next_due_us \
		)
	}

	established := p.quiet || p.config.marks_changes && p.complete && !p.early_started
	handshake := !p.adopted && !p.early_started

	return(
		(p.adopted && established || handshake) &&
		!p.marked &&
		!p.dead &&
		p.bytes_in == p.sent_bytes_in &&
		now < p.next_due_us &&
		p.pending_output.n == 0 &&
		(handshake || live_streams_sent(p)) &&
		!p.shutdown.local_draining &&
		!p.shutdown.pending &&
		!p.shutdown.sent &&
		!p.shutdown.received &&
		!p.shutdown.close_started &&
		!p.draining &&
		!p.timeout_closing &&
		!p.request_idle_closing &&
		!p.duration_closing \
	)
}

request_mark :: proc(r: ^Server_Request) {
	p := r.live
	assert(p != nil)
	assert(p.serial == r.connection)
	p.marked = true
	server_ready_enter(p)
}

listener_mark :: proc(s: ^Server, connection: u64) {
	if s == nil || connection == 0 {
		return
	}

	if s.by_serial != nil {
		if i, found := s.by_serial[connection]; found {
			p := live_of(s.peers[i])
			assert(p != nil && p.serial == connection)
			p.marked = true
			server_ready_enter(p)
		}

		return
	}

	for c in s.peers {
		quic.listener_table_visit()
		if p := live_of(c); p != nil && p.serial == connection {
			p.marked = true
			return
		}
	}
}

listener_mark_all :: proc(s: ^Server) {
	if s == nil {
		return
	}

	for c in s.peers {
		quic.listener_table_visit()
		if p := live_of(c); p != nil {
			p.marked = true
			server_ready_enter(p)
		}
	}
}

live_quiet :: proc(p: ^Live) -> bool {
	return p.adopted && !p.early_started && !p.dead && !live_requests_in_flight(p)
}

live_streams_sent :: proc(p: ^Live) -> bool {
	return(
		p.control.sent >= p.control.n &&
		p.encoder.sent >= p.encoder.n &&
		p.decoder.sent >= p.decoder.n \
	)
}

live_handshake_due :: proc(p: ^Live, now: i64) -> i64 {
	return live_due(p, now)
}

live_next_due :: proc(p: ^Live, now: i64) -> i64 {
	due := max(i64)

	if at, timer_armed := transport_timer_us(&p.transport); timer_armed {
		due = min(due, at)
	}

	if !p.complete && p.idle.initialized {
		due = min(due, transport_us(p.handshake_deadline))
	}

	if limit := request_idle_ms(p.config^); limit > 0 && p.request_quiet_at != 0 {
		quiet_until := p.request_quiet_at + (2 * limit if p.request_idle_closing else limit)
		due = min(due, transport_us(quiet_until))
	}

	if !p.duration_closing && p.config.max_connection_duration > 0 && p.admitted_us != 0 {
		due = min(due, p.admitted_us + duration_us(p.config.max_connection_duration))
	}

	if p.config.request_phases.enabled {
		for slot := p.requests.first; slot != nil; slot = slot.next {
			if slot.released { continue }
			if slot.phase == .None { continue }
			if slot.phase == .Tunnel { continue }
			if slot.phase == .Terminal { continue }

			due = min(due, transport_us(slot.phase_until))
		}
	}

	return due
}

live_slot_busy :: proc(p: ^Live, slot: ^In_Stream) -> bool {
	return !slot.released && (slot.opened || p.config.request_phases.enabled && slot.phase != .None)
}

live_deadline_bounds :: proc(slot: ^In_Stream) -> bool {
	unfinished := !slot.dispatched && !slot.discard
	unanswered := slot.dispatched && !slot.ready && slot.refused == 0 && !slot.extended

	return unfinished || unanswered
}

live_held_due :: proc(p: ^Live, now: i64) -> i64 {
	tick := i64(LISTENER_MAX_WAIT / time.Microsecond)
	due := (now / tick + 1) * tick

	due = min(due, live_wait_due(p))

	for slot := p.requests.first; slot != nil; slot = slot.next {
		if slot.released { continue }

		due = min(due, live_slot_due(p, slot))
	}

	return due
}

live_wait_due :: proc(p: ^Live) -> i64 {
	waits := p.wait_until != 0 && p.adopted && !p.timeout_closing

	return transport_us(p.wait_next) if waits else max(i64)
}

live_slot_due :: #force_inline proc(p: ^Live, slot: ^In_Stream) -> i64 {
	due := max(i64)

	if !p.config.request_phases.enabled && live_deadline_bounds(slot) {
		due = slot.deadline_us
	}

	if endpoint := slot.connect; endpoint != nil && endpoint.closing_us != 0 {
		due = min(due, endpoint.closing_us)
	}

	return due
}

live_service_unfinished :: proc(p: ^Live) -> bool {
	for slot := p.requests.first; slot != nil; slot = slot.next {
		if slot.cancel_pending { return true }
		if slot.released { continue }
		if slot.qpack_waiting { return true }
	}

	for stream in p.uni_streams {
		if stream.opened && stream.parsed < stream.contig { return true }
	}

	return false
}

listener_pending :: proc(s: ^Server) -> bool {
	if s == nil {
		return false
	}

	for c in s.peers {
		quic.listener_table_visit()
		p := live_of(c)

		if p == nil || p.dead {
			continue
		}

		if p.shutdown.pending {
			return true
		}

		if p.pending_output.n > 0 || p.shutdown.local_draining && !p.shutdown.close_started {
			return true
		}

		closed :=
			p.transport.phase == .Draining ||
			p.transport.phase == .Closed ||
			p.transport.phase == .Failed && !p.transport.fail_close_pending

		if p.shutdown.close_started && !closed {
			return true
		}

		if p.control.sent < p.control.n { return true }
		if p.encoder.sent < p.encoder.n { return true }
		if p.decoder.sent < p.decoder.n { return true }

		for slot := p.requests.first; slot != nil; slot = slot.next {
			if slot.cancel_pending || live_slot_busy(p, slot) {
				return true
			}
		}

		if p.adopted && !closed {
			for record in 0 ..< quic.buf_slots(&p.transport) {
				b := quic.buf_at(&p.transport, record)

				if b.used && (b.n > 0 || b.fin && !b.fin_acked || b.reset && !b.reset_sent) {
					return true
				}
			}
		}
	}

	return false
}

STREAM_CAP :: quic.CONNECTION_STREAM_BYTES
ENDPOINT_STREAMS :: quic.CONNECTION_STREAMS

Inbound :: struct {
	type:        u64,
	headers:     int,
	data:        int,
	settings:    int,
	consumed:    int,
	acknowledge: bool,
	fin:         bool,
	error:       Error,
	scope:       Error_Scope,
}

Drive_Stream :: struct {
	used:    bool,
	id:      u64,
	opened:  bool,
	sending: bool,
	discard: bool,
	recv:    Stream,
	send:    Stream,
	raw:     [STREAM_CAP]u8,
	n:       int,
	parsed:  int,
	fin:     bool,
}

Endpoint :: struct {
	quic:    ^quic.Connection,
	role:    Role,
	limits:  Limits,
	ends:    Endpoint_Streams,
	peer:    Peer_Settings,
	enc:     Encoder,
	dec:     Decoder,
	streams: [ENDPOINT_STREAMS]Drive_Stream,
}

endpoint_init :: proc(
	ep: ^Endpoint,
	connection: ^quic.Connection,
	role: Role,
	enc_entries: []Entry,
	enc_storage: []u8,
	refs: []Section_Ref,
	dec_entries: []Entry,
	dec_storage: []u8,
	blocked: []Blocked_Stream,
	max_capacity: u32,
	peer_blocked: int,
	limits: Limits,
) -> Error {
	if ep == nil || connection == nil || !connection.initialized {
		return .Invalid_Config
	}

	if role != .Client && role != .Server {
		return .Invalid_Config
	}

	want := quic.Role.Client if role == .Client else quic.Role.Server

	if connection.role != want {
		return .Invalid_Config
	}

	if error := limits_validate(limits); error != nil {
		return error
	}

	enc: Encoder
	dec: Decoder
	if error := encoder_init(
		&enc,
		enc_entries,
		enc_storage,
		refs,
		max_capacity,
		peer_blocked,
		limits,
	);
	   error != nil {
		return error
	}

	if error := decoder_init(&dec, dec_entries, dec_storage, blocked, max_capacity, nil, limits);
	   error != nil {
		return error
	}

	ep^ = {}
	ep.quic = connection
	ep.role = role
	ep.limits = limits
	ep.enc = enc
	ep.dec = dec
	return {}
}

local_bidi :: proc(role: Role, nth: u64) -> (u64, bool) {
	if role != .Client && role != .Server {
		return 0, false
	}

	if nth > MAX_VARINT / 4 {
		return 0, false
	}

	base: u64 = 0 if role == .Client else 1

	return base + nth * 4, true
}

local_uni :: proc(role: Role, nth: u64) -> (u64, bool) {
	if role != .Client && role != .Server {
		return 0, false
	}

	if nth > MAX_VARINT / 4 {
		return 0, false
	}

	base: u64 = 2 if role == .Client else 3

	return base + nth * 4, true
}

stream_state :: proc(ep: ^Endpoint, id: u64) -> (n, parsed: int, fin, ok: bool) {
	slot := drive_slot(ep, id, false)

	if slot == nil {
		return 0, 0, false, false
	}

	return slot.n, slot.parsed, slot.fin, true
}

stream_bytes :: proc(ep: ^Endpoint, id: u64) -> []u8 {
	slot := drive_slot(ep, id, false)

	if slot == nil {
		return nil
	}

	return slot.raw[:slot.n]
}

encode_control :: proc(dst: []u8, settings: []Setting) -> (int, Error, Error_Scope) {
	payload: [256]u8
	pn, perr, perr_scope := settings_encode(payload[:], settings)

	if perr != nil {
		return 0, perr, perr_scope
	}

	tn, terr := varint_encode(dst, STREAM_CONTROL)

	if terr != nil {
		return 0, terr, .None
	}

	fn, ferr := frame_encode(dst[tn:], FRAME_SETTINGS, payload[:pn])

	if ferr != nil {
		return 0, ferr, .None
	}

	return tn + fn, {}, .None
}

encode_message :: proc(
	ep: ^Endpoint,
	id: u64,
	dst: []u8,
	fields: []Field,
	body: []u8,
	kind: Section_Kind,
) -> (
	int,
	Error,
	Error_Scope,
) {
	if ep == nil || (ep.role != .Client && ep.role != .Server) {
		return 0, .Invalid_Config, .None
	}

	if id % 4 > 1 {
		return 0, .Invalid_Input, .None
	}

	slot := drive_slot(ep, id, true)

	if slot == nil {
		return 0, .Limit_Exceeded, .None
	}

	if !slot.sending {
		slot.send.class = .Request
		slot.sending = true
	}

	block: [STREAM_CAP]u8
	bn, berr, berr_scope := headers_encode(&ep.enc, id, block[:], fields, kind)

	if berr != nil {
		return 0, berr, berr_scope
	}

	hn, herr := frame_encode(dst, FRAME_HEADERS, block[:bn])

	if herr != nil {
		return 0, herr, .None
	}

	total := hn

	if len(body) > 0 {
		dn, derr := frame_encode(dst[total:], FRAME_DATA, body)

		if derr != nil {
			return 0, derr, .None
		}

		total += dn
	}

	trial := slot.send

	if error, scope := stream_frame(&trial, ep.role, FRAME_HEADERS); error != nil {
		return 0, error, scope
	}

	if len(body) > 0 {
		if error, scope := stream_frame(&trial, ep.role, FRAME_DATA); error != nil {
			return 0, error, scope
		}
	}

	slot.send = trial
	return total, {}, .None
}

write_stream :: proc(
	ep: ^Endpoint,
	id: u64,
	data: []u8,
	fin: bool,
) -> (int, quic.Connection_Error) {
	if ep == nil || ep.quic == nil {
		return 0, .Invalid
	}

	return quic.write(ep.quic, id, data, fin)
}

write_message :: proc(
	ep: ^Endpoint,
	id: u64,
	dst: []u8,
	fields: []Field,
	body: []u8,
	kind: Section_Kind,
	fin: bool,
) -> (
	int,
	Error,
	quic.Connection_Error,
) {
	n, err, _ := encode_message(ep, id, dst, fields, body, kind)

	if err != nil {
		return 0, err, .None
	}

	wn, qerr := write_stream(ep, id, dst[:n], fin)

	return wn, {}, qerr
}

write_frame :: proc(
	ep: ^Endpoint,
	id: u64,
	type: u64,
	payload: []u8,
	fin: bool,
) -> (int, Error, quic.Connection_Error) {
	if ep == nil {
		return 0, .Invalid_Config, .None
	}

	buf: [STREAM_CAP]u8
	n, err := frame_encode(buf[:], type, payload)

	if err != nil {
		return 0, err, .None
	}

	wn, qerr := write_stream(ep, id, buf[:n], fin)

	return wn, {}, qerr
}

accept_frame :: proc(
	ep: ^Endpoint,
	id: u64,
	fields: []Field,
	storage: []u8,
	data_dst: []u8,
	settings_dst: []Setting,
	scratch: []u8,
	kind: Section_Kind,
) -> (
	Inbound,
	quic.Connection_Error,
) {
	if ep == nil || ep.quic == nil {
		return { error = .Invalid_Config }, .Invalid
	}

	if qerr := read_stream(ep, id); qerr != .None {
		return {}, qerr
	}

	return decode_one(ep, id, fields, storage, data_dst, settings_dst, scratch, kind), .None
}

drive_slot :: proc(ep: ^Endpoint, id: u64, create: bool) -> ^Drive_Stream {
	if ep == nil {
		return nil
	}

	for &slot in ep.streams {
		if slot.used && slot.id == id {
			return &slot
		}
	}

	if !create {
		return nil
	}

	for &slot in ep.streams {
		if !slot.used {
			slot = {}
			slot.used = true
			slot.id = id
			return &slot
		}
	}

	return nil
}

read_stream :: proc(ep: ^Endpoint, id: u64) -> quic.Connection_Error {
	slot := drive_slot(ep, id, true)

	if slot == nil {
		return .Capacity
	}

	free := STREAM_CAP - slot.n

	if free == 0 && slot.parsed > 0 {
		remain := slot.n - slot.parsed
		copy(slot.raw[:remain], slot.raw[slot.parsed:slot.n])
		slot.n = remain
		slot.parsed = 0
		free = STREAM_CAP - slot.n
	}

	dst := slot.raw[slot.n:][:free]
	n, fin, err := quic.read(ep.quic, id, dst)

	if err != .None {
		if slot.n == 0 && !slot.opened {
			slot.used = false
		}

		return err
	}

	if n == 0 && !fin && slot.n == 0 && !slot.opened {
		slot.used = false
		return .None
	}

	slot.n += n

	if fin {
		slot.fin = true
	}

	return .None
}

peer_role :: proc(role: Role) -> Role {
	if role == .Client {
		return .Server
	}

	return .Client
}

decode_one :: proc(
	ep: ^Endpoint,
	id: u64,
	fields: []Field,
	storage: []u8,
	data_dst: []u8,
	settings_dst: []Setting,
	scratch: []u8,
	kind: Section_Kind,
) -> Inbound {
	slot := drive_slot(ep, id, false)

	if slot == nil {
		return { error = .Need_Input }
	}

	if slot.parsed == slot.n {
		out: Inbound
		out.fin = slot.fin

		if !slot.fin {
			out.error = .Need_Input
		}

		return out
	}

	if !slot.opened {
		if id % 4 <= 1 {
			slot.recv.class = .Request
			slot.opened = true
		} else {
			class, _, consumed, error := uni_preamble(slot.raw[slot.parsed:slot.n])

			if error != nil {
				return { error = error }
			}

			if accept, accept_scope := uni_accept(&ep.ends, class); accept != nil {
				return { error = accept, scope = accept_scope }
			}

			if class == .Push && ep.role == .Server {
				refused, refused_scope := connection_error(.H3_Stream_Creation_Error)

				return { error = refused, scope = refused_scope }
			}

			slot.recv.class = class
			slot.parsed += consumed
			slot.opened = true

			if class == .Grease {
				slot.discard = true
			}
		}
	}

	if slot.discard {
		taken := slot.n - slot.parsed
		slot.parsed = slot.n
		return { consumed = taken, fin = slot.fin }
	}

	if slot.parsed == slot.n {
		return {fin = slot.fin, error = {} if slot.fin else .Need_Input}
	}

	rest := slot.raw[slot.parsed:slot.n]

	switch slot.recv.class {
	case .Encoder:
		n, error, scope := encoder_stream_decode(&ep.dec.table, rest, scratch, ep.limits, slot.fin)

		if error != nil {
			return { error = error, scope = scope }
		}

		slot.parsed += n
		return { consumed = n, fin = slot.fin && slot.parsed == slot.n }
	case .Decoder:
		n, error, scope := decoder_instruction(&ep.enc, rest, slot.fin)

		if error != nil {
			return { error = error, scope = scope }
		}

		slot.parsed += n
		return { consumed = n, fin = slot.fin && slot.parsed == slot.n }
	case .Grease:
		taken := slot.n - slot.parsed
		slot.parsed = slot.n
		return { consumed = taken, fin = slot.fin }
	case .Control, .Request, .Push:
		return decode_frame(ep, slot, fields, storage, data_dst, settings_dst, kind)
	}

	return { error = .Invalid_Input }
}

decode_frame :: proc(
	ep: ^Endpoint,
	slot: ^Drive_Stream,
	fields: []Field,
	storage: []u8,
	data_dst: []u8,
	settings_dst: []Setting,
	kind: Section_Kind,
) -> Inbound {
	rest := slot.raw[slot.parsed:slot.n]
	frame, consumed, error, scope := frame_decode(rest, ep.limits.max_frame_payload)

	if error == .Need_Input {
		if _, length, header, header_error := normal_frame_header(rest); header_error == nil {
			if length > u64(STREAM_CAP - header) {
				return { error = .Limit_Exceeded, scope = .Connection }
			}
		}
	}

	if error != nil {
		return { error = error, scope = scope }
	}

	trial := slot.recv

	if error, scope = stream_frame(&trial, peer_role(ep.role), frame.type); error != nil {
		return { error = error, scope = scope }
	}

	out := Inbound {
		type = frame.type,
	}

	switch frame.type {
	case FRAME_HEADERS:
		count, _, _, acknowledge, decoded, decoded_scope := headers_decode(
			&ep.dec,
			slot.id,
			frame.payload,
			fields,
			storage,
			kind,
			true,
		)

		if decoded != nil && decoded != Error_Code.H3_Message_Error {
			return { error = decoded, scope = decoded_scope }
		}

		out.headers = count
		out.acknowledge = acknowledge
		out.error = decoded
	case FRAME_DATA:
		if len(data_dst) < len(frame.payload) {
			return { error = .Destination_Undersized }
		}

		if len(frame.payload) > 0 {
			copy(data_dst[:len(frame.payload)], frame.payload)
		}

		out.data = len(frame.payload)
	case FRAME_SETTINGS:
		count, decoded, decoded_scope := settings_decode(frame.payload, settings_dst)

		if decoded != nil {
			return { error = decoded, scope = decoded_scope }
		}

		applied, aerr, aerr_scope := settings_apply(settings_dst[:count])

		if aerr != nil {
			return { error = aerr, scope = aerr_scope }
		}

		ep.peer = applied
		out.settings = count
	}

	slot.recv = trial
	slot.parsed += consumed
	out.consumed = consumed
	out.fin = slot.fin && slot.parsed == slot.n
	return out
}
