package quic

import "base:intrinsics"
import "base:runtime"
import "core:bytes"
import "core:crypto"
import "core:crypto/x509"
import "core:mem"
import "core:time"
import "shared:async/budget"
import "shared:async/tls"

CONNECTION_STREAMS :: 152
STREAM_RESIDENT :: 16
STREAM_PAGE :: 8
STREAM_PAGES :: (CONNECTION_STREAMS - STREAM_RESIDENT) / STREAM_PAGE

#assert(STREAM_RESIDENT > 6)
#assert(STREAM_RESIDENT % STREAM_PAGE == 0)
#assert(STREAM_RESIDENT + STREAM_PAGES * STREAM_PAGE == CONNECTION_STREAMS)
#assert(STREAM_PAGE == 8 * size_of(u8))
#assert(USED_WORDS == STREAM_ACTIVE_WORDS)

CONNECTION_STREAM_BYTES :: 256
CONNECTION_PACKETS :: 64
CONNECTION_CRYPTO_BYTES :: 2048
CONNECTION_MAX_DATAGRAM :: K_MAX_DATAGRAM
CONNECTION_MAX_RECEIVE :: 4096
CID_CAP :: 20
CLOSING_FRAME_MAX :: 11
CLOSING_PACKET_MAX :: 1 + 4 + 2 * (1 + CID_CAP) + 1 + 4 + CLOSING_FRAME_MAX + 16

SCRATCH_BUFFERS :: 5

Datagram_Scratch :: struct {
	buffers: [SCRATCH_BUFFERS][]u8,
	taken:   bit_set[0 ..< SCRATCH_BUFFERS],
	holders: [SCRATCH_BUFFERS]runtime.Source_Code_Location,
}

@(thread_local)
thread_scratch: Datagram_Scratch

@(init)
scratch_init :: proc "contextless" () {
	runtime.add_thread_local_cleaner(scratch_release)
}

scratch_take :: proc(location := #caller_location) -> []u8 {
	s := &thread_scratch

	for &buffer, i in s.buffers {
		if i in s.taken {
			continue
		}

		if buffer == nil {
			made, failed := mem.alloc_bytes_non_zeroed(
				CONNECTION_MAX_DATAGRAM,
				allocator = runtime.heap_allocator(),
			)

			if failed != nil {
				return nil
			}

			buffer = made
		}

		s.taken += { i }
		s.holders[i] = location

		return buffer
	}

	for holder in s.holders {
		runtime.print_caller_location(holder)
		runtime.print_string("\n")
	}

	panic("more scratch buffers taken at once than SCRATCH_BUFFERS", location)
}

scratch_give :: proc(buffer: []u8) {
	s := &thread_scratch

	for b, i in s.buffers {
		if raw_data(b) == raw_data(buffer) {
			assert(i in s.taken)
			s.taken -= { i }
			return
		}
	}

	panic("a scratch buffer this thread did not give")
}

scratch_release :: proc() {
	s := &thread_scratch
	assert(s.taken == {})

	for &buffer in s.buffers {
		delete(buffer, runtime.heap_allocator())
		buffer = nil
	}
}

PATH_RESPONSE_SLOTS :: 16

AEAD_CONFIDENTIALITY_LIMIT :: u64(1) << 23
AEAD_KEY_UPDATE_AT :: AEAD_CONFIDENTIALITY_LIMIT / 2
AEAD_INTEGRITY_LIMIT_AES_GCM :: u64(1) << 52
AEAD_INTEGRITY_LIMIT_CHACHA20 :: u64(1) << 36
AEAD_LIMIT_REACHED :: u64(0xf)

Connection_Error :: enum {
	None,
	Invalid,
	Capacity,
	Flow_Control,
	Congestion,
	Anti_Amplification,
	Closed,
	Protocol,
	Cancelled,
	Failed,
	Handshake,
	Allocation,
	Not_Ready,
	Truncated,
	Pending,
	Discarded,
	Stateless_Reset,
	Unsupported,
	Stream_Order,
}

Connection_Phase :: enum {
	Handshake,
	Established,
	Draining,
	Closed,
	Failed,
}

Connection_Material :: struct {
	shared:                                            [32]u8,
	client_hello, server_hello, server_flight, params: []u8,
	server_name:                                       string,
	roots:                                             []^x509.Certificate,
	now:                                               time.Time,
}

Connection_Config :: struct {
	role:                Role,
	local_cid, peer_cid: []u8,
	material:            Connection_Material,
	limits:              Recovery_Limits,
	windows:             Stream_Windows,
	raise_stream_limits: bool,
	recv_streams:        [2]u64,
	local_uni_streams:   u64,
	most:                Credit_Limits,
	refused_packets:     ^u64,
	keys:                ^Key_Cache,
	max_datagram:        int,
	full_size:           bool,
}

Connection_Timer :: struct {
	idle:  bool,
	armed: bool,
	at:    i64,
	kind:  Recovery_Timer_Kind,
	space: Space,
}

Buf :: struct {
	id:                                                             u64,
	user:                                                           rawptr,
	n:                                                              int,
	sent:                                                           int,
	recv_n:                                                         int,
	reset_final:                                                    u64,
	reset_error, recv_reset_error, received_stop_error, stop_error: u64,
	send_base:                                                      u64,
	send_head, recv_head:                                           int,
	held:                                                           [Direction]int,
	near:                                                           [Direction]Near_Blocks,
	table:                                                          [Direction][^]u32,
	send_acked:                                                     int,
	recv_held:                                                      int,
	recv_base, recv_final, recv_written:                            u64,
	send_limit:                                                     u64,
	recv_credit:                                                    u64,
	blocked_at:                                                     u64,
	used:                                                           bool,
	fin, fin_sent, reset, reset_sent:                               bool,
	recv_fin, recv_reset:                                           bool,
	want_stop, stop_sent, stop_retry, stop_acked:                   bool,
	stop:                                                           bool,
	retry_pending:                                                  bool,
	fin_acked, fin_retry, reset_retry, reset_acked:                 bool,
	credit_dirty:                                                   bool,
	blocked, blocked_dirty:                                         bool,
	fin_read, reset_read:                                           bool,
	delivered:                                                      bool,
	slot:                                                           u8,
}

Connection :: struct {
	idle:                                        Idle_State,
	idle_hold:                                   bool,
	idle_expired:                                bool,
	idle_expiry_pto:                             i64,
	output_eliciting:                            bool,
	migration:                                   Migration,
	post_handshake:                              Post_Handshake_State,
	stateless_reset:                             bool,
	early_state:                                 Early_State,
	ecn:                                         ECN_Transport,
	initialized:                                 bool,
	role:                                        Role,
	phase:                                       Connection_Phase,
	reason:                                      string,
	full_size:                                   bool,
	max_datagram:                                int,
	material:                                    Connection_Material,
	shared:                                      [32]u8,
	hs:                                          Handshake,
	keys:                                        ^Key_Cache,
	key_slot:                                    ^Key_Slot,
	model:                                       Recovery,
	spaces:                                      ^Handshake_Spaces,
	spaces_allocator:                            mem.Allocator,
	discarded_spaces:                            [2][1]Recovery_Packet,
	floor:                                       Connection_Floor,
	flight:                                      ^Connection_Flight,
	tx:                                          []Tx_Packet,
	tx_order_pn:                                 []u64,
	tx_order_slot:                               []u16,
	flight_earn_from:                            u64,
	unacked_since:                               i64,
	unacked_held:                                bool,
	flight_pool:                                 ^budget.Block_Pool,
	flight_allocator:                            mem.Allocator,
	model_streams:                               [STREAM_RESIDENT]Recovery_Stream,
	streams:                                     Stream_Pool,
	reader:                                      Stream_Reader,
	bufs:                                        [STREAM_RESIDENT]Buf,
	pages:                                       [STREAM_PAGES]^Stream_Page,
	page_count:                                  int,
	buf_index:                                   Id_Index,
	used_slots:                                  [CONNECTION_STREAMS]u8,
	used_mask:                                   [USED_WORDS]u64,
	used_at:                                     [CONNECTION_STREAMS]u8,
	used_count:                                  int,
	reap_slots:                                  [CONNECTION_STREAMS]u8,
	reap_listed:                                 [CONNECTION_STREAMS]bool,
	reap_count:                                  int,
	pmtu:                                        Path_MTU,
	output_mtu_probe:                            bool,
	stop_pending:                                bool,
	send_next:                                   int,
	cid_shard:                                   Maybe(u8),
	local_cid, peer_cid:                         [CID_CAP]u8,
	local_cid_len:                               int,
	peer_cid_len:                                int,
	expected_finished:                           [tls.FINISHED_MESSAGE_SIZE]u8,
	ch_off, sh_off:                              int,
	flight_off, fin_off:                         int,
	server_keys:                                 bool,
	accepted:                                    bool,
	authed:                                      bool,
	finished_marked:                             bool,
	got_handshake:                               bool,
	got_finished:                                bool,
	seen_done:                                   bool,
	done_sent:                                   bool,
	noted_send:                                  bool,
	noted_recv:                                  bool,
	want_close:                                  bool,
	close_application:                           bool,
	close_error:                                 u64,
	close_sent:                                  bool,
	peer_closed:                                 bool,
	peer_close_application:                      bool,
	peer_close_error:                            u64,
	fail_code:                                   u64,
	fail_close_pending:                          bool,
	cancelled:                                   bool,
	force_probe:                                 bool,
	draining_until:                              i64,
	closing_packet:                              [CLOSING_PACKET_MAX]u8,
	closing_len:                                 int,
	closing_received:                            int,
	closing_due:                                 bool,
	pings:                                       int,
	update_from:                                 u64,
	previous_keys_until:                         i64,
	await_update:                                bool,
	follow_peer_update:                          bool,
	aead_sealed:                                 u64,
	aead_sealed_phase:                           u8,
	aead_failed:                                 u64,
	tx_active:                                   [TX_FRAMES / 64]u64,
	tx_end, tx_used:                             int,
	tx_order_lo, tx_order_n:                     int,
	path_responses:                              Path_Responses,
	directional_limits:                          bool,
	peer_bidi_local, peer_bidi_remote, peer_uni: u64,
	peer_bidi_streams, peer_uni_streams:         u64,
	opened:                                      [4]u64,
	max_data_dirty:                              bool,
	max_data_sent:                               u64,
	raise_stream_limits:                         bool,
	recv_streams:                                [2]u64,
	credit:                                      Credit,
	max_streams_dirty:                           [2]bool,
	data_blocked_at:                             u64,
	data_blocked, data_blocked_dirty:            bool,
	streams_blocked_at:                          [2]u64,
	streams_blocked, streams_blocked_dirty:      [2]bool,
}

Path_Response :: struct {
	token: [8]u8,
	path:  u8,
}

Path_Responses :: struct {
	items: [PATH_RESPONSE_SLOTS]Path_Response,
	n:     int,
}

path_response_push :: proc(queue: ^Path_Responses, path: int, token: [8]u8) -> bool {
	if queue.n == len(queue.items) {
		return false
	}

	queue.items[queue.n] = { token = token, path = u8(path) }
	queue.n += 1
	return true
}

path_response_owed :: proc(queue: ^Path_Responses, path: int) -> int {
	for item, i in queue.items[:queue.n] {
		if int(item.path) == path {
			return i
		}
	}

	return -1
}

path_response_drop :: proc(queue: ^Path_Responses, at: int) {
	assert(at >= 0 && at < queue.n)
	copy(queue.items[at:], queue.items[at + 1:queue.n])
	queue.n -= 1
	queue.items[queue.n] = {}
}

path_responses_forget :: proc(queue: ^Path_Responses, path: int) {
	for at := path_response_owed(queue, path); at >= 0; at = path_response_owed(queue, path) {
		path_response_drop(queue, at)
	}
}

Stream_Page :: struct {
	bufs:  [STREAM_PAGE]Buf,
	model: [STREAM_PAGE]Recovery_Stream,
}

buf_slots :: #force_inline proc(c: ^Connection) -> int {
	return STREAM_RESIDENT + c.page_count * STREAM_PAGE
}

buf_at :: #force_inline proc(c: ^Connection, slot: int) -> ^Buf {
	if slot < STREAM_RESIDENT {
		return &c.bufs[slot]
	}

	paged := slot - STREAM_RESIDENT

	return &c.pages[paged / STREAM_PAGE].bufs[paged % STREAM_PAGE]
}

stream_pages_take :: proc(c: ^Connection, slots: int) -> bool {
	if slots > CONNECTION_STREAMS {
		return false
	}

	for buf_slots(c) < slots {
		if !stream_page_take(c) {
			return false
		}
	}

	return true
}

stream_page_take :: proc(c: ^Connection) -> bool {
	assert(c.page_count < STREAM_PAGES)
	page: ^Stream_Page

	if pool := c.streams.store.pages; pool != nil {
		block, failed := budget.block_take(pool)

		if failed != nil {
			return false
		}

		mem.zero(block, size_of(budget.Block_Link))
		page = cast(^Stream_Page)block
	} else {
		assert(c.streams.allocator.procedure != nil)
		made, failed := new(Stream_Page, c.streams.allocator)

		if failed != nil {
			return false
		}

		page = made
	}

	when ODIN_TEST {
		assert(mem.check_zero(mem.ptr_to_bytes(page)), "a page of stream records came used")
	}

	c.pages[c.page_count] = page
	c.page_count += 1
	c.model.pages = c.pages[:c.page_count]

	return true
}

stream_page_give :: proc(c: ^Connection) {
	assert(c.page_count > 0)
	c.page_count -= 1
	c.model.pages = c.pages[:c.page_count]
	page := c.pages[c.page_count]
	c.pages[c.page_count] = nil
	mem.zero(page, size_of(Stream_Page))

	if pool := c.streams.store.pages; pool != nil {
		budget.block_give(pool, cast([^]u8)page)
	} else {
		free(page, c.streams.allocator)
	}
}

stream_page_used :: proc(c: ^Connection, page: int) -> bool {
	slot := STREAM_RESIDENT + page * STREAM_PAGE
	bits := c.used_mask[slot / 64] | c.model.stream_active[slot / 64]

	return u8(bits >> uint(slot % 64)) != 0
}

stream_pages_settle :: proc(c: ^Connection) {
	if c.page_count == 0 {
		return
	}

	granted := credit_records(c) if credit_grows(c) else 0

	for c.page_count > 0 && buf_slots(c) - STREAM_PAGE >= granted {
		if stream_page_used(c, c.page_count - 1) {
			return
		}

		stream_page_give(c)
	}
}

stream_pages_give :: proc(c: ^Connection) {
	for c.page_count > 0 {
		stream_page_give(c)
	}
}

stream_pages_extend :: proc(m: ^Recovery) -> bool {
	c := container_of(m, Connection, "model")

	return stream_pages_take(c, buf_slots(c) + 1)
}

stream_pages_wire :: proc(c: ^Connection) {
	c.model.extend = stream_pages_extend
	c.model.streams_limit = CONNECTION_STREAMS
}

Handshake_Spaces :: struct {
	initial_pkts:   [CONNECTION_PACKETS]Recovery_Packet,
	handshake_pkts: [CONNECTION_PACKETS]Recovery_Packet,
	crypto_mem:     [3][CONNECTION_CRYPTO_BYTES]u8,
	levels:         Handshake_Levels,
	closing_packet: [K_MIN_INITIAL_DATAGRAM]u8,
}

spaces_take :: proc(c: ^Connection, allocator: mem.Allocator) -> bool {
	assert(c.spaces == nil)
	spaces, failed := new(Handshake_Spaces, allocator)

	if failed != nil {
		return false
	}

	c.spaces = spaces
	c.spaces_allocator = allocator

	return true
}

spaces_release :: proc(c: ^Connection) {
	if c.spaces == nil {
		return
	}

	crypto.zero_explicit(c.spaces, size_of(Handshake_Spaces))
	free(c.spaces, c.spaces_allocator)
	c.spaces = nil
}

connection_init :: proc(c: ^Connection, cfg: Connection_Config) -> (result: Connection_Error) {
	if c == nil || c.initialized {
		return .Invalid
	}

	c^ = {}
	defer if result != .None {
		spaces_release(c)
	}

	if cfg.role != .Client && cfg.role != .Server {
		return .Invalid
	}

	if len(cfg.local_cid) > CID_CAP || len(cfg.peer_cid) > CID_CAP {
		return .Invalid
	}

	max_datagram := cfg.max_datagram

	if max_datagram == 0 {
		max_datagram = K_MIN_INITIAL_DATAGRAM
	}

	if max_datagram < K_MIN_INITIAL_DATAGRAM || max_datagram > CONNECTION_MAX_DATAGRAM {
		return .Invalid
	}

	if len(cfg.material.client_hello) == 0 { return .Invalid }
	if len(cfg.material.server_hello) == 0 { return .Invalid }
	if len(cfg.material.server_flight) == 0 { return .Invalid }
	if len(cfg.material.client_hello) > CONNECTION_CRYPTO_BYTES { return .Capacity }
	if len(cfg.material.server_hello) > CONNECTION_CRYPTO_BYTES { return .Capacity }
	if len(cfg.material.server_flight) > CONNECTION_CRYPTO_BYTES { return .Capacity }

	c.role = cfg.role
	c.phase = .Handshake
	c.full_size = cfg.full_size
	c.max_datagram = max_datagram
	c.material = cfg.material
	c.shared = cfg.material.shared
	c.keys = cfg.keys
	c.local_cid_len = len(cfg.local_cid)
	c.peer_cid_len = len(cfg.peer_cid)
	copy(c.local_cid[:], cfg.local_cid)
	copy(c.peer_cid[:], cfg.peer_cid)
	if !spaces_take(c, context.allocator) {
		c.reason = "handshake spaces"
		return .Allocation
	}

	if handshake_init(
		   &c.hs,
		   &c.spaces.levels,
		   cfg.role,
		   []string{ "h3" },
		   c.spaces.crypto_mem[0][:],
		   c.spaces.crypto_mem[1][:],
		   c.spaces.crypto_mem[2][:],
	   ) !=
	   .None {
		c.reason = "handshake init"
		return .Handshake
	}

	original := cfg.peer_cid if cfg.role == .Client else cfg.local_cid

	if _, se := handshake_install_initial(&c.hs, original); se != .None {
		handshake_fail(&c.hs)
		c.reason = "initial keys"
		return .Handshake
	}

	hrole := Recovery_Role.Client if cfg.role == .Client else Recovery_Role.Server

	if err := recovery_init(
		&c.model,
		hrole,
		cfg.local_cid,
		cfg.peer_cid,
		c.spaces.initial_pkts[:],
		c.spaces.handshake_pkts[:],
		c.floor.app_pkts[:],
		c.model_streams[:],
		max_datagram,
	); err != .None {
		handshake_fail(&c.hs)
		c.reason = "harness init"
		return map_recovery(err)
	}

	stream_pages_wire(c)
	flight_wire(c)

	if err := recovery_configure(&c.model, cfg.limits); err != .None {
		recovery_destroy(&c.model)
		handshake_fail(&c.hs)
		c.reason = "limits"
		return map_recovery(err)
	}

	streams, valid := credit_stream_limits(cfg.recv_streams, cfg.limits.recv_max_streams)
	credit: Credit
	setup := Connection_Error.Invalid

	if valid {
		credit, valid = credit_begin(
			credit_limits(cfg.limits, streams),
			cfg.most,
			cfg.local_uni_streams,
		)
	}

	if valid {
		setup = pool_setup(c, cfg.windows, cfg.limits.recv_max_data)
	}

	if setup != .None {
		recovery_destroy(&c.model)
		handshake_fail(&c.hs)
		c.reason = "stream windows"
		return setup
	}

	c.raise_stream_limits = cfg.raise_stream_limits
	c.recv_streams = streams
	c.credit = credit
	c.credit.refused_packets = cfg.refused_packets
	c.initialized = true
	return .None
}

connection_destroy :: proc(c: ^Connection) {
	if c == nil {
		return
	}

	migration_release_secrets(c)
	post_handshake_clear(c)
	if c.initialized {
		recovery_destroy(&c.model)
	}

	handshake_fail(&c.hs)
	ciphers_give(c)
	crypto.zero_explicit(&c.shared, size_of(c.shared))
	crypto.zero_explicit(&c.expected_finished, size_of(c.expected_finished))
	crypto.zero_explicit(&c.material.shared, size_of(c.material.shared))
	pool_release(c)
	spaces_release(c)
	flight_give(c)
	early_controls_give(c)
	c^ = {}
}

established :: proc(c: ^Connection) -> bool {
	return c != nil && c.initialized && c.phase == .Established && !early(c)
}

connection_stats :: proc(c: ^Connection) -> Recovery_Stats {
	if c == nil || !c.initialized {
		return {}
	}

	return recovery_stats(&c.model)
}

connection_pending_ack :: proc(c: ^Connection, space: Space) -> (u64, u64, bool) {
	if c == nil || !c.initialized {
		return 0, 0, false
	}

	return recovery_pending_ack(&c.model, space)
}

when ODIN_TEST {
	connection_inject_allocation_failure :: proc(c: ^Connection, count: int) -> Connection_Error {
		if c == nil || !c.initialized {
			return .Invalid
		}

		return map_recovery(recovery_inject_allocation_failure(&c.model, count))
	}
}

refuse_zero_rtt :: proc(c: ^Connection) -> Connection_Error {
	if c == nil || !c.initialized {
		return .Invalid
	}

	if handshake_install_zero_rtt(&c.hs, nil) != .Zero_RTT_Disabled {
		return .Handshake
	}

	return .None
}

update_keys :: proc(c: ^Connection) -> Connection_Error {
	if c == nil || !c.initialized || c.phase != .Established {
		return .Not_Ready
	}

	if !connection_confirmed(c) {
		return .Not_Ready
	}

	if advance_write_keys(c) != .None {
		return .Handshake
	}

	c.update_from = c.model.spaces[int(Space.Application)].next_send
	c.await_update = true
	return .None
}

advance_write_keys :: proc(c: ^Connection) -> Session_Error {
	if e := handshake_advance_one_rtt(&c.hs); e != .None {
		return e
	}

	if ciphers := ciphers_held(c); ciphers != nil {
		packet_cipher_key(&ciphers.write, &c.hs.one_rtt_write)
	}

	return .None
}

queue_ping :: proc(c: ^Connection) -> Connection_Error {
	if c == nil || !c.initialized || c.cancelled {
		return .Invalid
	}

	if c.phase != .Established {
		return .Not_Ready
	}

	if c.pings == max(int) {
		return .Capacity
	}

	c.pings += 1
	return .None
}

write :: proc(c: ^Connection, id: u64, data: []u8, fin: bool) -> (int, Connection_Error) {
	if e := usable(c); e != .None {
		return 0, e
	}

	if !send_direction(c, id) {
		return 0, .Protocol
	}

	fresh := find_buf(c, id) == nil
	limit, count := send_limits(c, id)

	if fresh && id % 2 == u64(c.role) && id >> 2 >= count {
		if id >> 2 > c.opened[id & 3] {
			return 0, .Stream_Order
		}

		note_streams_blocked(c, id, count)
		return 0, .Flow_Control
	}

	buf, e := open_local(c, id)

	if e != .None {
		return 0, e
	}

	if buf.reset || buf.fin || buf.stop {
		return 0, .Protocol
	}

	assert(send_frontier_open(c, buf))
	end := buf.send_base + u64(buf.n)

	has := len(data) <= c.streams.window[.Send] - buf.n
	own := false

	if has {
		need := win_need(c, buf, .Send, end, end + u64(len(data)))
		has, own = pool_has(c, .Send, need)
	}

	if !has {
		if fresh {
			unopen(c, buf)
		}

		return 0, .Capacity
	}

	if buf.send_limit > limit {
		limit = buf.send_limit
	}

	if e := recovery_stream_send_admit(&c.model, id, len(data), fin, limit, count); e != .None {
		if e == .Flow_Control {
			note_blocked(c, buf, end, len(data), limit)
		}

		if fresh && e != .Flow_Control {
			unopen(c, buf)
		}

		return 0, map_recovery(e)
	}

	buf.send_limit = limit
	if !win_fill(c, buf, .Send, end, end + u64(len(data)), own) {
		fail(c, "stream send pool", 0x1)
		return 0, .Failed
	}

	win_write(c, buf, .Send, end, data)
	buf.n += len(data)
	if fin {
		buf.fin = true
	}

	return len(data), .None
}

read :: proc(c: ^Connection, id: u64, dst: []u8) -> (int, bool, Connection_Error) {
	if c == nil || !c.initialized {
		return 0, false, .Invalid
	}

	if c.cancelled {
		return 0, false, .Cancelled
	}

	if c.phase == .Failed {
		return 0, false, .Failed
	}

	buf := find_buf(c, id)

	if buf == nil {
		return 0, false, .None
	}

	if buf.recv_reset {
		buf.reset_read = true
		reap_mark(c, buf)
		reap(c)
		return 0, false, .Protocol
	}

	n := min(buf.recv_n, len(dst))
	buf.delivered = false

	if n > 0 {
		released, e := stream_release(c, id, n)

		if e != .None {
			return 0, false, e
		}

		win_read(c, buf, .Recv, buf.recv_base, dst[:n])
		buf.recv_n -= n
		buf.recv_held -= n
		stream_advance(c, buf, n, released)
	}

	fin := buf.recv_fin && buf.recv_base == buf.recv_final && buf.recv_n == 0

	if fin {
		buf.fin_read = true
		reap_mark(c, buf)
		reap(c)
	}

	return n, fin, .None
}

peer_close :: proc(c: ^Connection) -> (code: u64, application, closed: bool) {
	if c == nil || !c.initialized || !c.peer_closed {
		return 0, false, false
	}

	return c.peer_close_error, c.peer_close_application, true
}

recv_pending :: proc(c: ^Connection, id: u64) -> bool {
	if c == nil || !c.initialized {
		return false
	}

	buf := find_buf(c, id)

	if buf == nil {
		return false
	}

	return buf.recv_n > 0 || buf.recv_fin && !buf.fin_read || buf.recv_reset && !buf.reset_read
}

reset_stream :: proc(
	c: ^Connection,
	id: u64,
) -> Connection_Error { return reset_stream_with_error(c, id, 0) }

reset_stream_with_error :: proc(c: ^Connection, id, code: u64) -> Connection_Error {
	if code >= u64(1) << 62 {
		return .Invalid
	}

	if e := usable(c); e != .None {
		return e
	}

	if stream_closed(c, id) {
		return .None
	}

	if id % 2 != u64(c.role) && id & 2 != 0 {
		return .Protocol
	}

	buf, err := open_local(c, id)

	if err != .None {
		return err
	}

	if buf.reset || buf.fin && buf.fin_acked && buf.n == 0 {
		return .Protocol
	}

	buf.reset = true
	buf.reset_error = code
	buf.reset_final = buf.send_base + u64(buf.n)
	own_model_stream(c, id)
	_ = recovery_stream_send_reset(&c.model, id, buf.reset_final)
	return .None
}

own_model_stream :: proc(c: ^Connection, id: u64) {
	if find_stream(&c.model, id) >= 0 || id % 2 != u64(c.role) {
		return
	}

	limit, count := send_limits(c, id)
	_ = recovery_stream_send_admit(&c.model, id, 0, false, limit, count)
}

close :: proc(c: ^Connection) -> Connection_Error {
	if c == nil || !c.initialized {
		return .Invalid
	}

	if c.cancelled || c.phase == .Failed {
		return .Failed if c.phase == .Failed else .Cancelled
	}

	if c.phase == .Closed || c.phase == .Draining {
		return .Closed
	}

	c.want_close = true
	return .None
}

cancel :: proc(c: ^Connection) {
	if c == nil || !c.initialized {
		return
	}

	migration_release_secrets(c)
	post_handshake_clear(c)
	c.cancelled = true
	c.phase = .Closed
	c.model.closed = true
	closing_end(c)
	handshake_fail(&c.hs)
	ciphers_give(c)
	crypto.zero_explicit(&c.shared, size_of(c.shared))
	streams_clear(c)
}

pacer_wake :: proc(c: ^Connection, now: i64) -> bool {
	if due := recovery_loss_detection_timer(&c.model, now, connection_confirmed(c));
	   due.armed && due.at <= now {
		return false
	}

	if at, armed := recovery_pacing_timer(&c.model); armed && now >= at {
		c.model.pacer_blocked = false
		c.model.pacer_probe = false
	}

	return true
}

connection_timer :: proc(c: ^Connection, now: i64) -> Connection_Timer {
	if c != nil && c.initialized && !c.cancelled && c.phase == .Failed && c.closing_len > 0 {
		return { armed = now < c.draining_until, at = c.draining_until }
	}

	if c == nil || !c.initialized || c.cancelled || c.phase == .Closed || c.phase == .Failed {
		return {}
	}

	if c.phase == .Draining {
		return { armed = now < c.draining_until, at = c.draining_until }
	}

	if idle_tick(c, now) {
		return {}
	}

	got := recovery_loss_detection_timer(&c.model, now, connection_confirmed(c))

	loss_due := got.armed && got.at <= now

	if at, armed := recovery_pacing_timer(&c.model);
	   armed && !loss_due && (!got.armed || at < got.at) {
		got = { armed = true, at = at, kind = .Pacing, space = .Application }
	}

	if at, armed := liveness_deadline(c); armed && (!got.armed || at < got.at) {
		return { armed = true, at = at, idle = true }
	}

	return { armed = got.armed, at = got.at, kind = got.kind, space = got.space }
}

liveness_deadline :: proc(c: ^Connection) -> (at: i64, armed: bool) {
	at, armed = idle_deadline(&c.idle, recovery_base_pto(&c.model))

	if unacknowledged, held := ack_deadline(c); held && (!armed || unacknowledged < at) {
		return unacknowledged, true
	}

	return at, armed
}

ack_deadline :: proc(c: ^Connection) -> (at: i64, armed: bool) {
	m := &c.model
	space := int(Space.Application)

	if m.order_n[space] == 0 { return 0, false }
	if !m.handshake_confirmed { return 0, false }
	if !connection_confirmed(c) { return 0, false }

	period := idle_period(&c.idle, recovery_base_pto(m))

	if period == 0 {
		return 0, false
	}

	oldest, held := ack_eliciting_oldest(c)

	if !held {
		return 0, false
	}

	if c.unacked_held {
		oldest = min(oldest, c.unacked_since)
	}

	return idle_saturating_add(oldest, period), true
}

ack_eliciting_oldest :: proc(c: ^Connection) -> (sent_at: i64, held: bool) {
	m := &c.model
	space := int(Space.Application)

	for k in 0 ..< m.order_n[space] {
		p := &m.packets[space][m.order_slot[space][k]]

		if p.ack_eliciting {
			return p.sent_at, true
		}
	}

	return 0, false
}

connection_held_timer :: proc(c: ^Connection, now: i64) -> Connection_Timer {
	timer := connection_timer(c, now)

	if !timer.armed || timer.kind != .Pacing {
		return timer
	}

	got := recovery_loss_detection_timer(&c.model, now, connection_confirmed(c))
	held := Connection_Timer {
		armed = got.armed,
		at    = got.at,
		kind  = got.kind,
		space = got.space,
	}

	if at, armed := liveness_deadline(c); armed && (!held.armed || at < held.at) {
		return { armed = true, at = at, idle = true }
	}

	return held
}

connection_on_timeout :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error) {
	if c == nil || !c.initialized {
		return 0, .Invalid
	}

	if c.cancelled {
		return 0, .Cancelled
	}

	if c.phase == .Failed {
		if c.closing_len > 0 && now >= c.draining_until {
			closing_end(c)
		}

		return 0, .Failed
	}

	if c.phase == .Closed {
		return 0, .Closed
	}

	if c.phase == .Draining {
		if now >= c.draining_until {
			c.phase = .Closed
			closing_end(c)
		}

		return 0, .None
	}

	if idle_tick(c, now) {
		return 0, .Closed
	}

	due := recovery_loss_detection_timer(&c.model, now, connection_confirmed(c))

	if at, armed := recovery_pacing_timer(&c.model);
	   armed && now >= at && (!due.armed || now < due.at) {
		c.model.pacer_blocked = false
		c.model.pacer_probe = false
		return pump(c, now, dst)
	}

	lost: [CONNECTION_PACKETS]u64
	lost_n, kind, err := recovery_on_timeout(&c.model, now, lost[:], connection_confirmed(c))

	if err == .Invalid_Input || err == .Invalid_State {
		return 0, .Not_Ready
	}

	if err != .None {
		return 0, map_recovery(err)
	}

	demoted := kind == .Probe && due.space == .Application && flight_silent(c)

	if demoted {
		lost_n += recovery_abandon_application(&c.model, now, lost[lost_n:])
	}

	app_lost := lost[:lost_n] if due.space == .Application else nil
	journal_lost(c, app_lost)
	post_handshake_lost(c, app_lost)

	if demoted {
		flight_demote(c)
	}

	if due.space == .Application {
		retry_oldest(c)
		if c.role == .Client && !c.seen_done {
			c.fin_off = 0
		}
	}

	rewind(c, due.space)
	c.force_probe = true
	return pump(c, now, dst)
}

take_ack :: proc(
	c: ^Connection,
	now: i64,
	level: Encryption_Level,
	space: Space,
	parsed: ^Parsed,
) -> Connection_Error {
	ecn_ack(c, now, int(space), parsed)
	if level == .One_RTT {
		post_handshake_ack(c, parsed)
		migration_ack(c, parsed^)
		pmtu_ack(c, parsed)
	}

	if space == .Application {
		acknowledge_tx(c, parsed^)
	}

	defer if space == .Application && c.unacked_held && flight_earned(c) {
		c.unacked_held = false
	}

	peer_delay := ack_sample_delay(c, space, parsed^)
	lost: [K_MAX_PACKETS_PER_SPACE]u64 = ---
	lost_n := 0

	if parsed.ack_n > 0 {
		n, ae := recovery_acknowledge_ranges(
			&c.model,
			now,
			space,
			parsed.ack_ranges[:parsed.ack_n],
			peer_delay,
			false,
			0,
			lost[:],
		)

		if ae == .Discarded {
			return .Discarded
		}

		if ae != .None && !(ae == .Closed && c.model.closed) {
			fail(c, "ACK range accounting", 0x1)
			return map_recovery(ae)
		}

		lost_n = n
	}

	if c.model.closed {
		sync_tx(c)
		post_handshake_sync(c)
		return .None
	}

	app_lost := lost[:lost_n] if space == .Application else nil
	journal_lost(c, app_lost)
	post_handshake_lost(c, app_lost)
	return .None
}

when ODIN_TEST {
	@(thread_local)
	ack_steps: int
}

ack_step :: #force_inline proc(n := 1) {
	when ODIN_TEST {
		ack_steps += n
	}
}

ack_sample_delay :: proc(c: ^Connection, space: Space, parsed: Parsed) -> i64 {
	if !parsed.ack || space == .Initial {
		return 0
	}

	return ack_delay_micros(parsed.ack_delay, c.model.peer_ack_delay_exponent)
}

level_permits_frames :: proc(level: Encryption_Level, parsed: Parsed) -> bool {
	if level == .One_RTT {
		return true
	}

	if parsed.new_id_n > 0 { return false }
	if parsed.retire_id_n > 0 { return false }
	if parsed.path_n > 0 { return false }
	if parsed.stream { return false }
	if parsed.reset { return false }
	if parsed.stop { return false }
	if parsed.max_data { return false }
	if parsed.max_stream_data { return false }
	if parsed.max_streams_bidi { return false }
	if parsed.max_streams_uni { return false }
	if parsed.data_blocked_n > 0 { return false }
	if parsed.data_blocked_frame { return false }
	if parsed.streams_blocked_frame { return false }
	if parsed.new_token { return false }
	if parsed.handshake_done { return false }
	if parsed.close && parsed.close_application { return false }

	return true
}

ingest :: proc(c: ^Connection, now: i64, path: u32, datagram: []u8) -> Connection_Error {
	e := ingest_datagram(c, now, path, datagram)

	if c != nil {
		post_handshake_settle(c)

		if c.model.closed {
			flight_settle(c)
		}
	}

	return e
}

ingest_datagram :: proc(
	c: ^Connection,
	now: i64,
	path: u32,
	datagram: []u8,
) -> Connection_Error {
	if idle_tick(c, now) {
		return .Closed
	}

	if c == nil || !c.initialized {
		return .Invalid
	}

	if c.cancelled {
		return .Cancelled
	}

	if c.phase == .Failed {
		if c.closing_len > 0 && len(datagram) > 0 {
			note_unparsed(c, path, len(datagram))
			closing_received(c, now)
		}

		return .Failed
	}

	if c.phase == .Closed {
		return .Closed
	}

	if now < 0 || len(datagram) == 0 || len(datagram) > CONNECTION_MAX_DATAGRAM {
		return .Invalid
	}

	if c.phase == .Draining {
		note_unparsed(c, path, len(datagram))
		closing_received(c, now)
		return .None
	}

	inv, ierr := invariant_decode(datagram, c.local_cid_len)

	if ierr != .None {
		return discard_reset(c, datagram)
	}

	if !accepts_destination_id(c, inv.destination_id) {
		if inv.long_header &&
		   inv.version == 1 &&
		   (inv.first_byte >> 4) & 3 == 1 &&
		   c.hs.have_zero_rtt {
			return early_ingest(c, now, path, datagram)
		}

		return discard_reset(c, datagram)
	}

	if inv.long_header && (inv.version == 0 || inv.version != 1) {
		note_unparsed(c, path, len(datagram))
		c.reason = "version negotiation not implemented" if inv.version == 0 else c.reason
		return discard_reset(c, datagram)
	}

	view, consumed, derr := packet_decode_v1(datagram, c.local_cid_len)

	if derr != .None {
		note_unparsed(c, path, len(datagram))
		return discard_reset(c, datagram)
	}

	if view.kind == .Zero_RTT {
		return early_ingest(c, now, path, datagram)
	}

	if early(c) {
		return .Discarded
	}

	if consumed != len(datagram) ||
	   view.kind == .Retry ||
	   view.kind == .Version_Negotiation ||
	   view.kind == .Zero_RTT {
		note_unparsed(c, path, len(datagram))
		return discard_reset(c, datagram)
	}

	level := level_of(view.kind)

	if c.model.spaces[int(space_of(level))].discarded {
		return discard_reset(c, datagram)
	}

	previous_keys_tick(c, now)
	packet := scratch_take()

	if packet == nil {
		return .Capacity
	}

	defer scratch_give(packet)
	unprotected := consumed
	ciphers := ciphers_take(c, level)

	if level == .One_RTT {
		unprotected = min(consumed, 1 + c.local_cid_len + 4 + 16)
	}

	copy(packet[:unprotected], datagram[:unprotected])
	if handshake_header_protection_remove(
		&c.hs,
		packet[:unprotected],
		level,
		c.local_cid_len,
		ciphers = ciphers,
	) != .None {
		note_unparsed(c, path, len(datagram))
		c.reason = "header protection"
		return discard_reset(c, datagram)
	}

	fields, ferr := unprotected_fields_decode(
		view_from(packet[:unprotected], c.local_cid_len),
		packet[:unprotected],
	)

	if ferr != .None {
		note_unparsed(c, path, len(datagram))
		return discard_reset(c, datagram)
	}

	space := space_of(level)
	sp := c.model.spaces[int(space)]
	full, pok := pn_decode(
		sp.has_largest_recv,
		sp.largest_recv,
		u64(fields.packet_number),
		fields.packet_number_length * 8,
	)
	hf, he := handshake_reconstruct_pn(
		&c.hs,
		level,
		u64(fields.packet_number),
		fields.packet_number_length * 8,
	)

	if !pok || he != .None || hf != full {
		note_unparsed(c, path, len(datagram))
		c.reason = "packet number"
		return discard_reset(c, datagram)
	}

	header_end := fields_header_end(packet[:unprotected], c.local_cid_len)

	if header_end <= 0 || header_end >= consumed {
		return discard_reset(c, datagram)
	}

	plain := scratch_take()

	if plain == nil {
		return .Capacity
	}

	defer scratch_give(plain)
	defer crypto.zero_explicit(raw_data(plain), consumed - header_end)
	pn, oerr := handshake_payload_open(
		&c.hs,
		plain,
		packet[:header_end],
		datagram[header_end:consumed],
		level,
		full,
		ciphers = ciphers,
	)
	if oerr != .None {
		if oerr == .Invalid_Header && fields.reserved_bits != 0 {
			fail(c, "authenticated reserved bits")
			return .Protocol
		}

		note_unparsed(c, path, len(datagram))
		c.reason = "decrypt"
		result := discard_reset(c, datagram)

		if result == .Discarded && oerr == .Authentication_Failed && aead_open_failed(c) {
			return .Protocol
		}

		return result
	}

	counted := false
	defer if !counted {
		note_unparsed(c, path, len(datagram))
	}

	if fields.reserved_bits != 0 {
		fail(c, "authenticated reserved bits")
		return .Protocol
	}

	if pn == 0 {
		fail(c, "packet without frames")
		return .Protocol
	}

	refuse := early_refused(c) if level == .One_RTT else {}
	parsed, ok := parse_frames(plain[:pn], &c.model, int(space), refuse)

	if !ok {
		fail(c, "frame", 0xa if parsed.datagram else 0x7)
		return .Protocol
	}

	if level == .One_RTT && !early_ack_valid(c, parsed) {
		fail(c, "ACK rejected 0RTT")
		return .Protocol
	}

	if parsed.ack && parsed.ack_largest >= sp.next_send {
		fail(c, "ACK of unsent packet")
		return .Protocol
	}

	if !level_permits_frames(level, parsed) {
		fail(c, "application frame before 1-RTT")
		return .Protocol
	}

	if streams_beyond_credit(c, &parsed) {
		fail(c, "stream flow control", 0x3)
		return .Flow_Control
	}

	if !stream_room_for(c, &parsed) {
		return .Discarded
	}

	if e := streams_deliver(c, &parsed); e != .None {
		return e
	}

	if !streams_fit(c, &parsed) {
		credit_refuse(c)
		return .Discarded
	}

	dup := already_received(sp, full)

	if !dup {
		if e := migration_receive(c, now, path, level, full, &parsed, inv.destination_id);
		   e != .None {
			return e
		}
	}

	if c.migration.enabled {
		p := &c.migration.paths[c.migration.receiving]

		if p.used {
			p.received += len(datagram)
		}
	}

	received_before := c.model.path_received
	model_path := path

	if c.migration.enabled {
		model_path = c.model.path
	}

	req := shadow_from_parsed(parsed)
	req.stream = false
	req.reset = false
	req.stop_sending = false
	req.max_data = false
	req.attach_ack = false
	req.ping =
		req.ping ||
		parsed.control_eliciting ||
		parsed.stream ||
		parsed.reset ||
		parsed.stop ||
		parsed.max_data ||
		parsed.max_stream_data ||
		parsed.max_streams_bidi ||
		parsed.max_streams_uni
	shadow := scratch_take()

	if shadow == nil {
		return .Capacity
	}

	defer scratch_give(shadow)
	if len(datagram) > len(shadow) ||
	   !shadow_packet(
			   c,
			   shadow[:len(datagram)],
			   space,
			   fields.packet_number_length,
			   u64(fields.packet_number),
			   req,
			   parsed.stream_off,
		   ) {
		fail(c, "shadow")
		return .Protocol
	}

	counted = true
	if err := recovery_receive(&c.model, now, model_path, shadow[:len(datagram)]);
	   err != .None && err != .Closed {
		if err == .Discarded {
			return .None
		}

		code: u64 = 0xa
		#partial switch err {
		case .Flow_Control:
			code = 0x4 if stream_limit_exceeded(c, &parsed) else 0x3
		case .Capacity, .Allocation:
			code = 0x1
		}

		fail(c, "harness receive", code)
		return map_recovery(err)
	} else if err == .Closed {
		enter_drain(c, now)
	}

	if c.migration.enabled && c.migration.receiving != c.migration.active {
		c.model.path_received = received_before
	}

	if !dup {
		idle_received(&c.idle, now)
		ecn_received(c, int(space))
		if e := take_ack(c, now, level, space, &parsed); e != .None {
			return e
		}

		if e := apply_parsed(c, level, &parsed); e != .None {
			return e
		}

		handshake_note_authenticated_pn(&c.hs, level, full)
		if level == .Handshake && c.role == .Server && !c.noted_recv {
			if handshake_note_handshake_packet(&c.hs, false) == .None {
				c.noted_recv = true
			}
		}
	}

	if c.hs.one_rtt_read.update_pending {
		if c.hs.one_rtt_write.phase != c.hs.one_rtt_read.phase {
			c.follow_peer_update = true
		}

		_ = packet_keys_confirm_update(&c.hs.one_rtt_read)
		c.previous_keys_until = three_ptos_after(c, now)
	}

	if c.await_update {
		app := c.model.spaces[int(Space.Application)]

		if app.has_largest_acked && app.largest_acked >= c.update_from {
			if handshake_confirm_one_rtt(&c.hs) == .None {
				c.await_update = false
			}
		}
	}

	if c.follow_peer_update && !c.hs.one_rtt_write.update_pending {
		if advance_write_keys(c) != .None {
			fail(c, "key update", 0x1)
			return .Protocol
		}

		c.follow_peer_update = false
		c.update_from = c.model.spaces[int(Space.Application)].next_send
		c.await_update = true
	}

	if e := advance_crypto(c); e != .None {
		return e
	}

	if c.model.handshake_confirmed && c.phase == .Handshake {
		c.phase = .Established
	}

	if c.model.closed && c.phase != .Draining && c.phase != .Closed {
		enter_drain(c, now)
	}

	return .None
}

pump :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error) {
	stream_pages_settle(c)
	post_handshake_settle(c)
	blocked := c.model.pacer_blocked && !c.model.pacer_probe
	n, e := pump_next(c, now, dst)

	if n == 0 && e != .Congestion {
		flight_settle(c)
	}

	if c.initialized && c.model.pacer_blocked && !c.model.pacer_probe && !blocked {
		pacer_batch(&c.model, send_ready_bytes(c, PACER_BATCH * c.model.max_datagram_size))
	}

	return n, e
}

send_ready_bytes :: proc(c: ^Connection, limit: int) -> int {
	ready := 0

	for slot in used_records(c) {
		b := buf_at(c, int(slot))

		if b.reset {
			continue
		}

		ready += b.n - b.sent

		if ready >= limit {
			return limit
		}
	}

	return ready
}

pump_next :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error) {
	if idle_tick(c, now) {
		return 0, .Closed
	}

	if c == nil || !c.initialized {
		return 0, .Invalid
	}

	if c.cancelled {
		return 0, .Cancelled
	}

	if c.phase == .Failed {
		if !c.fail_close_pending {
			if n, sent := closing_resend(c, now, dst); sent {
				return n, .None
			}

			return 0, .Failed
		}

		c.fail_close_pending = false
		reason := c.reason
		n, err := send_close_with(c, now, dst, c.fail_code, false)
		c.reason = reason
		c.model.closed = true
		if err != .None {
			return 0, .Failed
		}

		return n, .None
	}

	if c.phase == .Draining {
		if n, sent := closing_resend(c, now, dst); sent {
			return n, .None
		}
	}

	if c.phase == .Closed || c.model.closed && c.close_sent {
		return 0, .Closed
	}

	if c.phase == .Draining || c.model.closed {
		if c.phase != .Draining {
			enter_drain(c, now)
		}

		return 0, .None
	}

	if c.ecn.sender.state == .Testing &&
	   now - c.ecn.started >= 9 * max(c.model.smoothed_rtt, K_INITIAL_RTT) {
		ecn_timeout(&c.ecn.sender)
	}

	early_tick(c, now)
	previous_keys_tick(c, now)
	pmtu_black_hole(c)
	if c.phase == .Failed {
		return 0, .Protocol
	}

	if early(c) {
		return early_pump(c, now, dst)
	}

	if c.want_close && !c.close_sent {
		return send_close(c, now, dst)
	}

	if c.role == .Client && !c.accepted {
		return send_crypto(c, now, dst, .Initial, c.material.client_hello, &c.ch_off)
	}

	if c.role == .Server && c.server_keys && c.sh_off < len(c.material.server_hello) {
		return send_crypto(c, now, dst, .Initial, c.material.server_hello, &c.sh_off)
	}

	if c.role == .Server &&
	   c.server_keys &&
	   c.sh_off >= len(c.material.server_hello) &&
	   c.flight_off < len(c.material.server_flight) {
		return send_crypto(c, now, dst, .Handshake, c.material.server_flight, &c.flight_off)
	}

	if c.role == .Client && c.authed && c.fin_off < c.hs.client_finished_len {
		flight, e := handshake_client_finished(&c.hs)

		if e != .None {
			return 0, .Handshake
		}

		return send_crypto(c, now, dst, .Handshake, flight, &c.fin_off)
	}

	if c.force_probe && !c.model.handshake_confirmed {
		n, err := send_probe(c, now, dst)

		if err != .None || n > 0 {
			return n, err
		}
	}

	held := Connection_Error.None

	if c.phase == .Established || c.model.handshake_confirmed {
		n, e, sent := pump_established(c, now, dst)

		if sent && send_held(c, n, e) {
			held = e
		}

		if sent && held == .None {
			return n, e
		}
	}

	n, err, sent := send_ack_only(c, now, dst)

	if held != .None && (!sent || err != .None) {
		return 0, held
	}

	if sent {
		return n, err
	}

	return 0, .None
}

send_held :: proc(c: ^Connection, n: int, e: Connection_Error) -> bool {
	return n == 0 && c.phase != .Failed && (e == .Capacity || e == .Congestion)
}

pump_established :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error, bool) {
	if !c.migration.enabled && c.path_responses.n > 0 {
		n, e := send_path_response(c, now, dst)

		return n, e, true
	}

	if n, e, sent := migration_control(c, now, dst); sent {
		return n, e, true
	}

	if c.role == .Server && !c.done_sent {
		n, e := send_done(c, now, dst)

		return n, e, true
	}

	if n, e, sent := post_handshake_pump(c, now, dst); sent {
		return n, e, true
	}

	if n, e, sent := send_stop_progress(c, now, dst); sent {
		return n, e, true
	}

	if n, e, sent := pmtu_send(c, now, dst); sent {
		return n, e, true
	}

	if n, err, sent := send_stream_progress(c, now, dst); sent {
		if err == .Congestion && limits_due(c) {
			if ln, le, alone := send_connection_limits(c, now, dst); alone {
				return ln, le, true
			}
		}

		return n, err, true
	}

	if n, e, sent := send_connection_limits(c, now, dst); sent {
		return n, e, true
	}

	if c.pings > 0 || c.force_probe {
		n, e := send_ping(c, now, dst)

		return n, e, true
	}

	return 0, .None, false
}

usable :: proc(c: ^Connection) -> Connection_Error {
	if c == nil || !c.initialized {
		return .Invalid
	}

	if c.cancelled {
		return .Cancelled
	}

	if c.phase == .Failed {
		return .Failed
	}

	if c.phase == .Closed || c.phase == .Draining {
		return .Closed
	}

	return .None
}

fail :: proc(c: ^Connection, reason: string, code: u64 = 0xa) {
	migration_release_secrets(c)
	post_handshake_clear(c)
	c.phase = .Failed
	c.reason = reason
	c.fail_code = code
	if !c.model.closed {
		c.fail_close_pending = true
	} else {
		c.model.closed = true
	}
}

our_stream :: proc(c: ^Connection, id: u64) -> bool {
	want: u64 = 0 if c.role == .Client else 1
	return id % 4 == want
}

buf_index :: proc(c: ^Connection, buf: ^Buf) -> int {
	slot := int(buf.slot)
	assert(buf.used && buf_at(c, slot) == buf, "a record in use stands at its number")

	return slot
}

buf_id :: proc(c: ^Connection, slot: int) -> u64 {
	return buf_at(c, slot).id
}

find_buf :: proc(c: ^Connection, id: u64) -> ^Buf {
	slot := id_index_find(&c.buf_index, c, id, buf_id)

	if slot < 0 {
		return nil
	}

	buf := buf_at(c, slot)
	assert(buf.used && buf.id == id)

	return buf
}

release_record :: proc(c: ^Connection, buf: ^Buf) {
	assert(buf.held == {})

	if buf.used {
		id_index_remove(&c.buf_index, c, buf.id, buf_id)
		slot := u8(buf_index(c, buf))
		at := c.used_at[slot]
		last := c.used_slots[c.used_count - 1]
		c.used_slots[at] = last
		c.used_at[last] = at
		c.used_count -= 1
		used_mark(c, int(slot), false)
	}

	buf^ = {}
}

used_records :: proc(c: ^Connection) -> []u8 {
	return c.used_slots[:c.used_count]
}

stream_room_for :: proc(c: ^Connection, parsed: ^Parsed) -> bool {
	if c.page_count == STREAM_PAGES {
		return true
	}

	highest: [4]u64
	streams_walk: Parsed_Walk = ---
	walk_start(&streams_walk, parsed)

	for f in walk_streams(&streams_walk) {
		if f.id >= u64(1) << 62 || f.id % 2 == u64(c.role) {
			continue
		}

		index := f.id >> 2

		if index < c.recv_streams[f.id >> 1 & 1] {
			highest[f.id & 3] = max(highest[f.id & 3], index + 1)
		}
	}

	wanted := 0

	for type in 0 ..< 4 {
		if highest[type] > c.opened[type] {
			wanted += int(highest[type] - c.opened[type])
		}
	}

	if wanted == 0 {
		return true
	}

	room := stream_pages_take(c, min(c.used_count + wanted, CONNECTION_STREAMS))

	when ODIN_TEST {
		assert(c.model.live_streams <= c.used_count, "a stream in recovery without its record")
		assert(room || !credit_grows(c), "a connection lacks a record its limits allow")
	}

	return room
}

records_reserve :: proc(c: ^Connection, wanted: int) -> bool {
	assert(wanted > 0)

	return stream_pages_take(c, c.used_count + wanted)
}

new_record :: proc(c: ^Connection, id: u64) -> ^Buf {
	for w in 0 ..< len(c.used_mask) {
		free := ~c.used_mask[w]

		if free == 0 {
			continue
		}

		i := w * 64 + int(intrinsics.count_trailing_zeros(free))

		if !stream_pages_take(c, i + 1) {
			break
		}

		buf := buf_at(c, i)
		assert(!buf.used)
		buf^ = { used = true, id = id, slot = u8(i) }
		id_index_insert(&c.buf_index, c, id, i, buf_id)
		c.used_at[i] = u8(c.used_count)
		c.used_slots[c.used_count] = u8(i)
		c.used_count += 1
		used_mark(c, i, true)
		return buf
	}

	return nil
}

stream_closed :: proc(c: ^Connection, id: u64) -> bool {
	return id < u64(1) << 62 && id >> 2 < c.opened[id & 3] && find_buf(c, id) == nil
}

open_local :: proc(c: ^Connection, id: u64) -> (^Buf, Connection_Error) {
	buf := find_buf(c, id)

	if id >= u64(1) << 62 || id % 2 != u64(c.role) {
		return buf, .None if buf != nil else .Protocol
	}

	next := c.opened[id & 3]

	if id >> 2 < next {
		return buf, .None if buf != nil else .Protocol
	}

	if id >> 2 > next {
		return nil, .Stream_Order
	}

	if buf == nil && !credit_opens(c, id) {
		return nil, .Capacity
	}

	if buf == nil {
		buf = new_record(c, id)
		if buf == nil {
			return nil, .Capacity
		}
	}

	c.opened[id & 3] = next + 1
	return buf, .None
}

unopen :: proc(c: ^Connection, buf: ^Buf) {
	c.opened[buf.id & 3] -= 1
	release_record(c, buf)
}

peer_record :: proc(c: ^Connection, id: u64) -> (buf: ^Buf, closed: bool, err: Connection_Error) {
	if buf = find_buf(c, id); buf != nil {
		return buf, false, .None
	}

	if id >= u64(1) << 62 {
		return nil, false, .Protocol
	}

	index := id >> 2
	next := c.opened[id & 3]

	if index < next {
		return nil, true, .None
	}

	if id % 2 == u64(c.role) {
		fail(c, "frame for an unopened local stream", 0x5)
		return nil, false, .Protocol
	}

	if index >= c.recv_streams[id >> 1 & 1] {
		fail(c, "stream limit", 0x4)
		return nil, false, .Flow_Control
	}

	if !records_reserve(c, int(index - next) + 1) {
		return nil, false, .Capacity
	}

	for i in next ..= index {
		buf = new_record(c, i << 2 | id & 3)
	}

	c.opened[id & 3] = index + 1
	credit_opened(c, int(id >> 1 & 1))
	return buf, false, .None
}

stream_limit_exceeded :: proc(c: ^Connection, parsed: ^Parsed) -> bool {
	beyond :: proc(c: ^Connection, id: u64) -> bool {
		return id % 2 != u64(c.role) &&
			id >> 2 >= c.recv_streams[id >> 1 & 1] &&
			find_buf(c, id) == nil
	}

	streams_walk: Parsed_Walk = ---
	walk_start(&streams_walk, parsed)

	for f in walk_streams(&streams_walk) {
		if beyond(c, f.id) {
			return true
		}
	}

	resets_walk: Parsed_Walk = ---
	walk_start(&resets_walk, parsed)

	for f in walk_resets(&resets_walk) {
		if beyond(c, f.id) {
			return true
		}
	}

	stops_walk: Parsed_Walk = ---
	walk_start(&stops_walk, parsed)

	for f in walk_stops(&stops_walk) {
		if f.id & 2 == 0 && beyond(c, f.id) {
			return true
		}
	}

	credits_walk: Parsed_Walk = ---
	walk_start(&credits_walk, parsed)

	for f in walk_credits(&credits_walk) {
		if f.id & 2 == 0 && beyond(c, f.id) {
			return true
		}
	}

	return false
}

reap :: proc(c: ^Connection) {
	for i in 0 ..< c.reap_count {
		slot := c.reap_slots[i]
		c.reap_listed[slot] = false
		b := buf_at(c, int(slot))

		if !b.used {
			continue
		}

		if !reap_ready(c, b) {
			continue
		}

		local := b.id % 2 == u64(c.role)
		kind := int(b.id >> 1 & 1)

		if credit, _ := recovery_stream_release(&c.model, b.id); credit > 0 {
			max_data_owe(c)
		}

		c.credit.reaped[b.id & 3] += 1

		if c.raise_stream_limits &&
		   !local &&
		   c.recv_streams[kind] < u64(1) << 60 &&
		   credit_reap_grants(c, kind) {
			c.recv_streams[kind] += 1
			c.max_streams_dirty[kind] = true
			c.model.max_streams_recv = max(c.recv_streams[0], c.recv_streams[1])
		}

		win_clear(c, b, .Send)
		win_clear(c, b, .Recv)
		release_record(c, b)
		assert(credit_covered(c), "a connection grants streams it holds no records for")
	}

	c.reap_count = 0

	when ODIN_TEST {
		for slot in used_records(c) {
			assert(!reap_ready(c, buf_at(c, int(slot))), "a record ready to release was not marked")
		}
	}
}

reap_mark :: proc(c: ^Connection, b: ^Buf) {
	slot := buf_index(c, b)

	if !c.reap_listed[slot] {
		assert(c.reap_count < CONNECTION_STREAMS)
		c.reap_listed[slot] = true
		c.reap_slots[c.reap_count] = u8(slot)
		c.reap_count += 1
	}
}

reap_ready :: proc(c: ^Connection, b: ^Buf) -> bool {
	local := b.id % 2 == u64(c.role)
	uni := b.id & 2 != 0

	if !uni || local {
		if !(b.reset && b.reset_acked || b.fin && b.fin_acked && b.n == 0) {
			return false
		}
	}

	if !uni || !local {
		read := b.recv_reset && b.reset_read || b.recv_fin && b.fin_read

		if !read && !(b.want_stop && stream_whole(b)) {
			return false
		}
	}

	return true
}

map_recovery :: proc(err: Recovery_Error) -> Connection_Error {
	switch err {
	case .None:
		return .None
	case .Capacity:
		return .Capacity
	case .Flow_Control:
		return .Flow_Control
	case .Congestion_Limited:
		return .Congestion
	case .Anti_Amplification:
		return .Anti_Amplification
	case .Closed:
		return .Closed
	case .Allocation:
		return .Allocation
	case .Discarded:
		return .Discarded
	case .Invalid_State, .Invalid_Input, .Datagram_Too_Small, .Protocol, .Destination_Undersized,
		.Overlap:
		return .Protocol
	}

	return .Protocol
}

level_of :: proc(kind: Packet_Kind) -> Encryption_Level {
	switch kind {
	case .Initial:
		return .Initial
	case .Handshake:
		return .Handshake
	case .One_RTT, .Zero_RTT:
		return .One_RTT
	case .Retry, .Version_Negotiation:
		return .Initial
	}

	return .Initial
}

space_of :: proc(level: Encryption_Level) -> Space {
	switch level {
	case .Initial:
		return .Initial
	case .Handshake:
		return .Handshake
	case .One_RTT:
		return .Application
	}

	return .Initial
}

cid_equal :: proc(a, b: []u8) -> bool {
	return len(a) == len(b) && bytes.equal(a, b)
}

note_unparsed :: proc(c: ^Connection, path: u32, n: int) {
	if c.migration.enabled {
		return
	}

	m := &c.model

	if !m.has_path || path != m.path {
		m.has_path = true
		m.path = path
		m.address_validated = false
		m.path_received = 0
		m.path_sent = 0
	}

	if n < 0 || m.path_received > max(int) - n {
		return
	}

	m.path_received += n
}

enter_drain :: proc(c: ^Connection, now: i64) {
	if c.phase == .Closed || c.phase == .Failed {
		return
	}

	c.phase = .Draining
	until := closing_deadline(c, now)

	if c.draining_until == 0 || until < c.draining_until {
		c.draining_until = until
	}
}

closing_deadline :: proc(c: ^Connection, now: i64) -> i64 {
	return three_ptos_after(c, now)
}

three_ptos_after :: proc(c: ^Connection, now: i64) -> i64 {
	pto := recovery_base_pto(&c.model, .Application)
	period := pto * 3 if pto <= max(i64) / 3 else max(i64)

	return recovery_saturating_add(now, period)
}

previous_keys_tick :: proc(c: ^Connection, now: i64) {
	if c.hs.one_rtt_read.has_prev && c.previous_keys_until != 0 && now >= c.previous_keys_until {
		packet_keys_discard_previous(&c.hs.one_rtt_read)

		if ciphers := ciphers_held(c); ciphers != nil {
			packet_generations_discard_previous(&ciphers.read_generations)
		}

		c.previous_keys_until = 0
	}
}

closing_received :: proc(c: ^Connection, now: i64) {
	if c.closing_len == 0 || now >= c.draining_until {
		return
	}

	if c.closing_received < max(int) {
		c.closing_received += 1
	}

	if c.closing_received & (c.closing_received - 1) == 0 {
		c.closing_due = true
	}
}

closing_resend :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, bool) {
	if !c.closing_due || c.closing_len == 0 {
		return 0, false
	}

	if now >= c.draining_until {
		closing_end(c)
		return 0, false
	}

	if len(dst) < c.closing_len {
		return 0, false
	}

	c.closing_due = false
	m := &c.model

	if m.role == .Server && !m.address_validated {
		if recovery_amplification_budget(m) < c.closing_len {
			return 0, false
		}

		m.path_sent += c.closing_len
	}

	c.output_eliciting = false
	return copy(dst, closing_octets(c)), true
}

closing_octets :: proc(c: ^Connection) -> []u8 {
	if c.closing_len <= len(c.closing_packet) {
		return c.closing_packet[:c.closing_len]
	}

	assert(c.spaces != nil, "a connection past its handshake sent a long CONNECTION_CLOSE")
	return c.spaces.closing_packet[:c.closing_len]
}

closing_end :: proc(c: ^Connection) {
	closing_wipe(c)
	c.closing_due = false
}

closing_wipe :: proc(c: ^Connection) {
	octets := closing_octets(c)
	crypto.zero_explicit(raw_data(octets), len(octets))
	c.closing_len = 0
}

rewind :: proc(c: ^Connection, space: Space) {
	switch space {
	case .Initial:
		if c.role == .Client && !c.accepted {
			c.ch_off = 0
		}

		if c.role == .Server && !c.got_handshake {
			c.sh_off = 0
		}
	case .Handshake:
		if c.role == .Server && !c.got_finished {
			c.flight_off = 0
		}

		if c.role == .Client && !c.seen_done {
			c.fin_off = 0
		}
	case .Application:
		post_handshake_rewind(c)
	}
}

prefix_ok :: proc(buf, expect: []u8) -> bool {
	return len(buf) >= len(expect) && bytes.equal(buf[:len(expect)], expect)
}

advance_crypto :: proc(c: ^Connection) -> Connection_Error {
	if c.role == .Server && !c.server_keys {
		got, err := handshake_crypto_bytes(&c.hs, .Initial)

		if err == .None && prefix_ok(got, c.material.client_hello) {
			if e := install_server_keys(c); e != .None {
				return e
			}
		}
	}

	if c.role == .Client && !c.accepted {
		got, err := handshake_crypto_bytes(&c.hs, .Initial)

		if err == .None && prefix_ok(got, c.material.server_hello) {
			keys_before: Handshake_Saved
			handshake_save(&keys_before, &c.hs)
			defer crypto.zero_explicit(&keys_before, size_of(keys_before))
			he := handshake_accept_client_hello(
				&c.hs,
				c.shared,
				c.material.client_hello,
				c.material.server_hello,
				c.material.params,
			)
			if he != nil {
				handshake_copy(&c.hs, &keys_before.handshake)
				fail(c, "client hello", tls.quic_crypto_error(he))
				return .Handshake
			}

			if recovery_arm_handshake(&c.model) != .None {
				fail(c, "arm")
				return .Handshake
			}

			c.accepted = true
		}
	}

	if c.role == .Client && c.accepted && !c.authed {
		got, err := handshake_crypto_bytes(&c.hs, .Handshake)

		if err == .None && prefix_ok(got, c.material.server_flight) {
			keys_before: Handshake_Saved
			handshake_save(&keys_before, &c.hs)
			defer crypto.zero_explicit(&keys_before, size_of(keys_before))
			ae := handshake_authenticate_server(
				&c.hs,
				c.material.client_hello,
				c.material.server_hello,
				c.material.server_flight,
				c.material.server_name,
				c.material.roots,
				c.material.now,
				c.material.params,
			)
			if ae != nil {
				handshake_copy(&c.hs, &keys_before.handshake)
				fail(c, "authenticate", tls.quic_crypto_error(ae))
				return .Handshake
			}

			ciphers_renew(c)

			c.authed = true
		}
	}

	if c.role == .Server && c.server_keys && !c.got_finished {
		got, err := handshake_crypto_bytes(&c.hs, .Handshake)
		expect := c.expected_finished[:tls.FINISHED_MESSAGE_SIZE]

		if err == .None && prefix_ok(got, expect) {
			if recovery_confirm_handshake(&c.model) != .None {
				fail(c, "confirm")
				return .Handshake
			}

			handshake_server_confirm(&c.hs)
			c.got_finished = true
			if c.phase == .Handshake {
				c.phase = .Established
			}
		}
	}

	return .None
}

install_server_keys :: proc(c: ^Connection) -> Connection_Error {
	shared := c.shared
	defer crypto.zero_explicit(&shared, size_of(shared))
	hs, he := tls.quic_handshake_secrets(
		shared,
		c.material.client_hello,
		c.material.server_hello,
		c.material.params,
	)
	defer tls.quic_handshake_keys_clear(&hs)
	if he != nil {
		fail(c, "server handshake secrets")
		return .Handshake
	}

	if packet_keys_set_aes(
		   &c.hs.handshake_write,
		   hs.server.key[:],
		   hs.server.iv[:],
		   hs.server.hp[:],
		   hs.server.secret[:],
		   false,
	   ) !=
		   .None ||
	   packet_keys_set_aes(
		   &c.hs.handshake_read,
		   hs.client.key[:],
		   hs.client.iv[:],
		   hs.client.hp[:],
		   hs.client.secret[:],
		   false,
	   ) !=
		   .None {
		fail(c, "server handshake keys")
		return .Handshake
	}

	c.hs.handshake_secret = hs.handshake_secret
	c.hs.have_handshake = true
	c.hs.local_parameters = c.material.params
	app, finished, ae := tls.quic_application_secrets(
		hs.handshake_secret,
		c.material.client_hello,
		c.material.server_hello,
		c.material.server_flight,
		c.material.server_name,
		c.material.roots,
		c.material.now,
		c.material.params,
		c.material.params,
	)
	defer tls.quic_application_keys_clear(&app)
	defer crypto.zero_explicit(&finished, size_of(finished))
	if ae != nil {
		fail(c, "server application secrets")
		return .Handshake
	}

	if packet_keys_set_aes(
		   &c.hs.one_rtt_write,
		   app.server.key[:],
		   app.server.iv[:],
		   app.server.hp[:],
		   app.server.secret[:],
		   true,
	   ) !=
		   .None ||
	   packet_keys_set_aes(
		   &c.hs.one_rtt_read,
		   app.client.key[:],
		   app.client.iv[:],
		   app.client.hp[:],
		   app.client.secret[:],
		   true,
	   ) !=
		   .None {
		fail(c, "server application keys")
		return .Handshake
	}

	ciphers_renew(c)

	c.expected_finished = finished
	c.hs.have_one_rtt = true
	c.hs.peer_authenticated = true
	c.hs.handshake_complete = true
	if recovery_arm_handshake(&c.model) != .None {
		fail(c, "server arm")
		return .Handshake
	}

	c.server_keys = true
	return .None
}

shadow_from_parsed :: proc(parsed: Parsed) -> Recovery_Emit {
	req: Recovery_Emit
	req.attach_ack = parsed.ack
	req.ack_largest = parsed.ack_largest
	req.ack_smallest = parsed.ack_smallest
	req.ping = parsed.ping || parsed.crypto || parsed.handshake_done
	req.stream = parsed.stream
	req.stream_id = parsed.stream_id
	req.stream_len = len(parsed.stream_data)
	req.fin = parsed.fin
	req.reset = parsed.reset
	if parsed.reset {
		req.stream_id = parsed.reset_id
		req.reset_final = parsed.reset_final
	}

	req.stop_sending = parsed.stop
	if parsed.stop {
		req.stream_id = parsed.stop_id
	}

	req.max_data = parsed.max_data
	req.max_data_value = parsed.max_data_v
	req.connection_close = parsed.close
	req.handshake_confirmed = parsed.handshake_done
	return req
}

stream_news :: proc(c: ^Connection, f: Stream_Frame) -> (b: ^Buf, from, end: u64, fresh: bool) {
	b = find_buf(c, f.id)
	base := b.recv_base if b != nil else 0
	from = max(f.offset, base)
	end = f.offset + u64(len(f.data))

	if end <= base { return }
	if b != nil && b.recv_reset { return }
	if b == nil && stream_closed(c, f.id) { return }
	if f.id % 2 == u64(c.role) && f.id & 2 != 0 { return }

	return b, from, end, true
}

streams_beyond_credit :: proc(c: ^Connection, parsed: ^Parsed) -> bool {
	streams_walk: Parsed_Walk = ---
	walk_start(&streams_walk, parsed)

	for f in walk_streams(&streams_walk) {
		if stream_beyond_credit(c, f) {
			return true
		}
	}

	return false
}

stream_beyond_credit :: proc(c: ^Connection, f: Stream_Frame) -> bool {
	b, _, end, fresh := stream_news(c, f)

	if !fresh {
		return false
	}

	if b != nil && b.recv_credit != 0 {
		return end > b.recv_credit
	}

	return end > recovery_receive_start(&c.model, f.id)
}

streams_fit :: proc(c: ^Connection, parsed: ^Parsed) -> bool {
	need := 0
	streams_walk: Parsed_Walk = ---
	walk_start(&streams_walk, parsed)

	for f in walk_streams(&streams_walk) {
		blocks, fits := stream_need(c, f)

		if !fits {
			return false
		}

		need += blocks
	}

	has, _ := pool_has(c, .Recv, need)

	return has
}

stream_need :: proc(c: ^Connection, f: Stream_Frame) -> (blocks: int, fits: bool) {
	b, from, end, fresh := stream_news(c, f)

	if !fresh || b != nil && b.want_stop {
		return 0, true
	}

	base := b.recv_base if b != nil else 0

	if end - base > u64(c.streams.window[.Recv]) {
		return 0, false
	}

	return win_need(c, b, .Recv, from, end), true
}

apply_parsed :: proc(c: ^Connection, level: Encryption_Level, parsed: ^Parsed) -> Connection_Error {
	streams_walk: Parsed_Walk = ---
	walk_start(&streams_walk, parsed)

	for f in walk_streams(&streams_walk) {
		if e := receive_stream(c, f); e != .None {
			return stream_receive_failed(c, e)
		}
	}

	if !early(c) && !c.migration.enabled && parsed.path_n > 0 {
		for i in 0 ..< parsed.path_n {
			frame := parsed.paths[i]

			if frame.response {
				continue
			}

			_ = path_response_push(&c.path_responses, 0, frame.token)
		}
	}

	if parsed.max_data {
		c.model.max_data = max(c.model.max_data, parsed.max_data_v)
	}

	credits_walk: Parsed_Walk = ---
	walk_start(&credits_walk, parsed)

	for credit in walk_credits(&credits_walk) {
		buf, closed, err := sending_record(c, credit.id, false)

		if err != .None {
			return err
		}

		if !closed {
			buf.send_limit = max(buf.send_limit, credit.value)
		}
	}

	if parsed.max_streams_bidi {
		c.peer_bidi_streams = max(c.peer_bidi_streams, parsed.max_streams_bidi_value)
	}

	if parsed.max_streams_uni {
		c.peer_uni_streams = max(c.peer_uni_streams, parsed.max_streams_uni_value)
	}

	cryptos_walk: Parsed_Walk = ---
	walk_start(&cryptos_walk, parsed)

	for f in walk_cryptos(&cryptos_walk) {
		if level == .One_RTT {
			if e := post_handshake_received(c, f.off, f.data); e != .None {
				code: u64 = 0xa
				#partial switch e {
				case .Capacity:
					code = 0xd
				case .Handshake:
					code = 0x100 + 10
				}

				fail(c, "post-handshake crypto", code)
				return e
			}

		} else if c.hs.levels == nil {
			continue
		} else {
			if handshake_ingest_crypto(&c.hs, level, f.off, f.data) != .None {
				fail(c, "crypto")
				return .Handshake
			}
		}
	}

	resets_walk: Parsed_Walk = ---
	walk_start(&resets_walk, parsed)

	for f in walk_resets(&resets_walk) {
		if f.id % 2 == u64(c.role) && f.id & 2 != 0 {
			fail(c, "RESET_STREAM for a send-only stream", 0x5)
			return .Protocol
		}

		buf, closed, err := peer_record(c, f.id)

		if err != .None {
			if c.phase != .Failed {
				fail(c, "reset stream", 0x5)
			}

			return err
		}

		if !closed {
			if buf.recv_fin && f.final != buf.recv_final {
				fail(c, "RESET_STREAM final size", 0x6)
				return .Protocol
			}

			if buf.recv_fin && stream_whole(buf) {
				continue
			}

			if e := recovery_stream_receive_reset(&c.model, f.id, f.final); e != .None {
				credit := buf.recv_credit

				if credit == 0 {
					credit = recovery_receive_start(&c.model, f.id)
				}

				code: u64 = 0x3 if e == .Flow_Control || f.final > credit else 0x6
				fail(c, "RESET_STREAM", code)
				return map_recovery(e)
			}

			buf.recv_reset = true
			reap_mark(c, buf)
			buf.recv_reset_error = f.error
			buf.recv_final = f.final
			buf.recv_n = 0
			buf.recv_held = 0
			win_clear(c, buf, .Recv)
		}
	}

	if parsed.data_blocked_frame {
		credit_peer_waits(c)
	}

	blocked_walk: Parsed_Walk = ---
	walk_start(&blocked_walk, parsed)

	for id in walk_data_blocked(&blocked_walk) {
		if id >= u64(1) << 62 || id % 2 == u64(c.role) && id & 2 != 0 {
			fail(c, "STREAM_DATA_BLOCKED for a send-only stream", 0x5)
			return .Protocol
		}

		_, _, err := peer_record(c, id)

		if err == .Capacity {
			continue
		}

		if err != .None {
			return err
		}
	}

	stops_walk: Parsed_Walk = ---
	walk_start(&stops_walk, parsed)

	for f in walk_stops(&stops_walk) {
		buf, closed, err := sending_record(c, f.id, true)

		if err != .None {
			return err
		}

		if closed {
			continue
		}

		buf.stop = true
		buf.received_stop_error = f.error
		if buf.fin && buf.fin_acked && buf.n == 0 {
			continue
		}

		if !buf.reset {
			buf.reset_error = f.error
		}

		buf.reset = true
		buf.reset_final = buf.send_base + u64(buf.n)
		own_model_stream(c, buf.id)
		_ = recovery_stream_send_reset(&c.model, buf.id, buf.reset_final)
	}

	if parsed.new_token && c.role != .Client {
		fail(c, "NEW_TOKEN from a client")
		return .Protocol
	}

	if parsed.handshake_done {
		if c.role != .Client {
			fail(c, "HANDSHAKE_DONE direction")
			return .Protocol
		}

		c.fin_off = c.hs.client_finished_len
		_ = recovery_discard_space(&c.model, .Handshake)
		_ = handshake_discard_handshake_keys(&c.hs)
		c.seen_done = true
	}

	if parsed.close {
		c.peer_closed = true
		c.peer_close_application = parsed.close_application
		c.peer_close_error = parsed.close_error
		c.reason = "peer close"
	}

	reap(c)
	return .None
}

sending_record :: proc(
	c: ^Connection,
	id: u64,
	stop: bool,
) -> (buf: ^Buf, closed: bool, err: Connection_Error) {
	local := id % 2 == u64(c.role)

	if id >= u64(1) << 62 || !local && id & 2 != 0 {
		fail(
			c,
			"STOP_SENDING for a receive-only stream" if stop else
				"MAX_STREAM_DATA for a receive-only stream",
			0x5,
		)
		return nil, false, .Protocol
	}

	if buf = find_buf(c, id); buf != nil {
		return buf, false, .None
	}

	if stream_closed(c, id) {
		return nil, true, .None
	}

	if local {
		fail(
			c,
			"STOP_SENDING for unopened stream" if stop else "MAX_STREAM_DATA for unopened stream",
			0x5,
		)
		return nil, false, .Protocol
	}

	buf, closed, err = peer_record(c, id)
	if err != .None && c.phase != .Failed {
		fail(
			c,
			"STOP_SENDING stream" if stop else "MAX_STREAM_DATA stream",
			0x1 if err == .Capacity else 0xa,
		)
	}

	return
}

view_from :: proc(packet: []u8, dcid: int) -> Packet_View {
	view, _, _ := packet_decode_v1(packet, dcid)

	return view
}

fields_header_end :: proc(packet: []u8, dcid: int) -> int {
	view, _, err := packet_decode_v1(packet, dcid)

	if err != .None {
		return 0
	}

	fields, ferr := unprotected_fields_decode(view, packet)

	if ferr != .None {
		return 0
	}

	return view.packet_number_offset + fields.packet_number_length
}

send_crypto :: proc(
	c: ^Connection,
	now: i64,
	dst: []u8,
	level: Encryption_Level,
	data: []u8,
	off: ^int,
) -> (
	int,
	Connection_Error,
) {
	if off^ > len(data) {
		return 0, .Protocol
	}

	if off^ == len(data) {
		return 0, .None
	}

	chunk := len(data) - off^

	if chunk > c.max_datagram / 2 {
		chunk = c.max_datagram / 2
	}

	space := space_of(level)
	req := Recovery_Emit {
		space     = space,
		ping      = true,
		more_data = off^ + chunk < len(data),
		probe     = c.force_probe,
	}

	attach_ack(c, &req, space, now)
	frame := scratch_take()

	if frame == nil {
		return 0, .Capacity
	}

	defer scratch_give(frame)
	at := 0
	aok: bool
	at, aok = encode_ack_if(c, frame[:], at, req)
	if !aok {
		return 0, .Protocol
	}

	cok: bool
	at, cok = encode_crypto(frame[:], at, u64(off^), data[off^:off^ + chunk])
	if !cok {
		return 0, .Protocol
	}

	n, err := seal_and_emit(c, now, dst, req, frame[:at], 0)

	if err != .None {
		return 0, err
	}

	off^ += chunk
	c.force_probe = false
	if level == .Handshake && c.role == .Client && !c.noted_send {
		if handshake_note_handshake_packet(&c.hs, true) == .None {
			c.noted_send = true
		}
	}

	if level == .Handshake && c.role == .Client && off^ == len(data) && !c.finished_marked {
		if handshake_note_finished_sent(&c.hs) == .None {
			c.finished_marked = true
		}
	}

	if level == .Handshake && c.role == .Server {
		c.got_handshake = true
	}

	return n, .None
}

send_done :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error) {
	if !journal_room(c) {
		return 0, .Capacity
	}

	req := Recovery_Emit {
		space               = .Application,
		handshake_confirmed = true,
		probe               = c.force_probe,
		urgent              = true,
	}

	attach_ack(c, &req, .Application, now)
	frame: [ACK_FRAME_MAX + 64]u8
	at, ok := encode_ack_if(c, frame[:], 0, req)

	if !ok {
		return 0, .Protocol
	}

	at, ok = encode_done(frame[:], at)
	if !ok {
		return 0, .Protocol
	}

	pn := c.model.spaces[2].next_send
	n, err := seal_and_emit(c, now, dst, req, frame[:at], 0)

	if err != .None {
		return 0, err
	}

	recorded := record_tx(c, { pn = pn, done = true })
	assert(recorded, "a packet was sealed with no journal entry reserved for it")

	c.done_sent = true
	c.force_probe = false
	c.seen_done = true
	return n, .None
}

send_probe :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error) {
	if !c.model.spaces[int(Space.Initial)].discarded {
		return send_ping_in(c, now, dst, .Initial)
	}

	if c.model.handshake_armed && !c.model.spaces[int(Space.Handshake)].discarded {
		return send_ping_in(c, now, dst, .Handshake)
	}

	return 0, .None
}

send_ping :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error) {
	return send_ping_in(c, now, dst, .Application)
}

send_ping_in :: proc(c: ^Connection, now: i64, dst: []u8, space: Space) -> (int, Connection_Error) {
	req := Recovery_Emit {
		space     = space,
		ping      = true,
		more_data = c.pings > 1,
		probe     = c.force_probe,
	}

	attach_ack(c, &req, space, now)
	frame: [ACK_FRAME_MAX + 64]u8
	at, ok := encode_ack_if(c, frame[:], 0, req)

	if !ok {
		return 0, .Protocol
	}

	at, ok = encode_ping(frame[:], at)
	if !ok {
		return 0, .Protocol
	}

	n, err := seal_and_emit(c, now, dst, req, frame[:at], 0)

	if err != .None {
		return 0, err
	}

	if c.pings > 0 {
		c.pings -= 1
	}

	c.force_probe = false
	return n, .None
}

send_close :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error) {
	return send_close_with(c, now, dst, c.close_error, c.close_application)
}

send_close_with :: proc(
	c: ^Connection,
	now: i64,
	dst: []u8,
	code: u64,
	application: bool,
) -> (int, Connection_Error) {
	space := Space.Initial

	if application || c.model.handshake_confirmed {
		space = .Application
	} else if c.model.handshake_armed {
		space = .Handshake
	}

	req := Recovery_Emit {
		space            = space,
		connection_close = true,
	}

	frame: [CLOSING_FRAME_MAX]u8
	at, ok := encode_close(frame[:], 0, 0 if application else code)

	if application {
		frame[0] = 0x1d
		at, ok = put_varint(frame[:], 1, code)
		if ok {
			at, ok = put_varint(frame[:], at, 0)
		}
	}

	if !ok {
		return 0, .Protocol
	}

	n, err := seal_and_emit(c, now, dst, req, frame[:at], 0)

	if err != .None {
		return 0, err
	}

	c.close_sent = true
	sync_tx(c)
	flight_settle(c)
	closing_wipe(c)
	c.closing_len = n
	copy(closing_octets(c), dst[:n])
	c.closing_received = 0
	c.closing_due = false
	if c.phase == .Failed {
		c.draining_until = closing_deadline(c, now)
	} else {
		enter_drain(c, now)
	}

	return n, .None
}

send_ack_only :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error, bool) {
	spaces := [?]Space{ .Application, .Handshake, .Initial }

	for space in spaces {
		if c.model.spaces[int(space)].discarded {
			continue
		}

		lo, hi, ready := recovery_pending_ack(&c.model, space)

		if !ready {
			continue
		}

		assert(hi >= lo && hi - lo < K_RECV_WINDOW)

		if space == .Application && !c.model.handshake_confirmed {
			continue
		}

		req := Recovery_Emit {
			space        = space,
			attach_ack   = true,
			ack_largest  = hi,
			ack_smallest = lo,
			ack_delay    = recovery_pending_ack_delay(&c.model, space, now),
		}

		frame: [ACK_FRAME_MAX]u8
		at, ok := encode_transport_ack(
			c,
			frame[:],
			0,
			int(space),
			hi,
			lo,
			ack_delay_field(req.ack_delay),
		)

		if !ok {
			return 0, .Protocol, true
		}

		n, err := seal_and_emit(c, now, dst, req, frame[:at], 0)

		return n, err, true
	}

	return 0, .None, false
}

send_stream_progress :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error, bool) {
	return send_owned_stream(c, now, dst)
}

attach_ack :: proc(c: ^Connection, req: ^Recovery_Emit, space: Space, now: i64) {
	lo, hi, ready := recovery_pending_ack(&c.model, space)

	if !ready || c.model.spaces[int(space)].discarded {
		return
	}

	req.attach_ack = true
	req.ack_smallest = lo
	req.ack_largest = hi
	req.ack_delay = recovery_pending_ack_delay(&c.model, space, now)
}

encode_ack_if :: proc(c: ^Connection, dst: []u8, at: int, req: Recovery_Emit) -> (int, bool) {
	if !req.attach_ack {
		return at, true
	}

	return encode_transport_ack(
		c,
		dst,
		at,
		int(req.space),
		req.ack_largest,
		req.ack_smallest,
		ack_delay_field(req.ack_delay),
	)
}

ack_delay_field :: proc(micros: i64) -> u64 {
	if micros <= 0 {
		return 0
	}

	return u64(min(micros, i64(1) << 50)) >> K_ACK_DELAY_EXPONENT
}

ack_delay_micros :: proc(field, exponent: u64) -> i64 {
	if exponent > 20 {
		return 0
	}

	return i64(min(field, u64(1) << 40) << exponent)
}

seal_and_emit :: proc(
	c: ^Connection,
	now: i64,
	dst: []u8,
	req: Recovery_Emit,
	content: []u8,
	stream_off: u64,
) -> (
	int,
	Connection_Error,
) {
	if early(c) {
		return early_seal_and_emit(c, now, dst, req, content)
	}

	if req.space == .Application &&
	   c.migration.enabled &&
	   c.migration.peer_blocked &&
	   !c.migration.peer_override {
		return 0, .Not_Ready
	}

	if c.model.spaces[int(req.space)].discarded {
		return 0, .Discarded
	}

	natural, pn_len, trunc, ok := recovery_natural(c, req)

	if !ok {
		c.reason = "datagram size"
		return 0, .Protocol
	}

	structured := structured_size(req)
	min_plain := len(content)

	if min_plain < 4 {
		min_plain = 4
	}

	if min_plain + 16 < structured {
		min_plain = structured - 16
	}

	goal := max(natural, req.bytes)

	if req.space == .Application && c.full_size && !req.connection_close && c.max_datagram > goal {
		goal = c.max_datagram
	}

	if goal > c.max_datagram {
		goal = c.max_datagram
	}

	total := 0
	header := 0
	plain_len := min_plain
	fitted := false

	for _ in 0 ..< 6 {
		header = send_header_len(c, req.space, pn_len, plain_len)
		if header <= 0 || header > max(int) - 16 {
			c.reason = "header length"
			return 0, .Protocol
		}

		overhead := header + 16

		if goal < overhead + min_plain {
			goal = overhead + min_plain
			if goal > c.max_datagram {
				return 0, .Capacity
			}
		}

		next := goal - overhead

		if next < min_plain {
			c.reason = "datagram size"
			return 0, .Protocol
		}

		total = overhead + next
		if next == plain_len && total == goal {
			fitted = true
			break
		}

		plain_len = next
	}

	if !fitted ||
	   total != goal ||
	   total > c.max_datagram ||
	   total > len(dst) ||
	   total > CONNECTION_MAX_DATAGRAM {
		if total > c.max_datagram || total > len(dst) || total > CONNECTION_MAX_DATAGRAM {
			return 0, .Capacity
		}

		c.reason = "datagram size"
		return 0, .Protocol
	}

	level := Encryption_Level.Initial
	full := c.model.spaces[int(req.space)].next_send

	if req.space == .Handshake {
		level = .Handshake
	} else if req.space == .Application {
		level = .One_RTT
	}

	sent := req
	sent.bytes = total
	sent.caller_writes = true
	n, err := recovery_emit(&c.model, now, dst, sent)

	if err != .None {
		c.reason = "harness emit"
		#partial switch err {case .Congestion_Limited:
			c.reason = "harness congestion"
			case .Datagram_Too_Small:
			c.reason = "harness datagram size"
			case .Invalid_Input:
			c.reason = "harness invalid input"
			case .Protocol:
			c.reason = "harness protocol"
		}

		return 0, map_recovery(err)
	}

	if n != total {
		fail(c, "size")
		return 0, .Protocol
	}

	plaintext := content

	plain: []u8
	defer if plain != nil {
		scratch_give(plain)
	}

	if plain_len != len(content) {
		plain = scratch_take()

		if plain == nil {
			fail(c, "seal scratch")
			return 0, .Capacity
		}

		copy(plain[:len(content)], content)
		mem.zero_slice(plain[len(content):plain_len])
		plaintext = plain[:plain_len]
	}

	packet := dst[:total]

	if req.space == .Application {
		hn, _, herr := short_header_encode_v1(
			packet,
			{
				destination_id = c.peer_cid[:c.peer_cid_len],
				packet_number = u32(trunc),
				packet_number_length = pn_len,
				key_phase = c.hs.one_rtt_write.phase != 0,
			},
		)
		if herr != .None || hn != header {
			fail(c, "short header")
			return 0, .Protocol
		}

	} else {
		kind := Packet_Kind.Initial

		if req.space == .Handshake {
			kind = .Handshake
		}

		hn, _, herr := long_header_encode_v1(
			packet,
			{
				kind = kind,
				destination_id = c.peer_cid[:c.peer_cid_len],
				source_id = c.local_cid[:c.local_cid_len],
				packet_number = u32(trunc),
				packet_number_length = pn_len,
				ciphertext_length = u64(plain_len + 16),
			},
		)
		if herr != .None || hn != header {
			fail(c, "long header")
			return 0, .Protocol
		}
	}

	ciphers := ciphers_take(c, level)
	sealed, serr := handshake_payload_seal(
		&c.hs,
		packet[header:],
		packet[:header],
		plaintext,
		level,
		full,
		ciphers = ciphers,
	)
	crypto.zero_explicit(raw_data(plaintext), len(plaintext))
	crypto.zero_explicit(raw_data(content), len(content))

	if serr != .None || sealed != plain_len + 16 {
		fail(c, "seal")
		return 0, .Handshake
	}

	if handshake_header_protection_apply(
		   &c.hs,
		   packet,
		   level,
		   c.peer_cid_len,
		   ciphers = ciphers,
	   ) !=
	   .None {
		fail(c, "header protection")
		return 0, .Handshake
	}

	c.output_mtu_probe = false
	c.ecn.output = ecn_mark(&c.ecn.sender)
	ecn_sent(&c.ecn.sender, int(req.space), c.ecn.output)
	c.output_eliciting = false
	if slot := recovery_last_packet(&c.model, int(req.space), full); slot >= 0 {
		p := &c.model.packets[int(req.space)][slot]
		p.ecn_mark = u8(c.ecn.output)
		c.output_eliciting = p.ack_eliciting
	}

	if level == .One_RTT {
		aead_packet_sealed(c)
	}

	_ = stream_off
	return total, .None
}

aead_packet_sealed :: proc(c: ^Connection) {
	keys := &c.hs.one_rtt_write

	if keys.phase != c.aead_sealed_phase {
		c.aead_sealed_phase = keys.phase
		c.aead_sealed = 0
	}

	c.aead_sealed += 1
	if keys.aead != .AES_128_GCM || c.phase != .Established {
		return
	}

	if c.aead_sealed >= AEAD_KEY_UPDATE_AT && !keys.update_pending && !c.follow_peer_update {
		if update_keys(c) == .None {
			c.aead_sealed_phase = keys.phase
			c.aead_sealed = 0
			return
		}
	}

	if c.aead_sealed >= AEAD_CONFIDENTIALITY_LIMIT - 1 {
		fail(c, "AEAD confidentiality limit", AEAD_LIMIT_REACHED)
	}
}

aead_open_failed :: proc(c: ^Connection) -> bool {
	c.aead_failed += 1
	limit := AEAD_INTEGRITY_LIMIT_AES_GCM

	if c.hs.one_rtt_read.initialized && c.hs.one_rtt_read.aead == .ChaCha20_Poly1305 {
		limit = AEAD_INTEGRITY_LIMIT_CHACHA20
	}

	if c.aead_failed < limit {
		return false
	}

	fail(c, "AEAD integrity limit", AEAD_LIMIT_REACHED)
	return true
}

send_header_len :: proc(c: ^Connection, space: Space, pn_len, plain_len: int) -> int {
	if space == .Application && c.hs.have_one_rtt {
		return 1 + c.peer_cid_len + pn_len
	}

	n, ok := long_header_len(c, space, pn_len, plain_len + 16)

	if !ok {
		return 0
	}

	return n
}

remaining_stream_records :: proc(c: ^Connection) -> int {
	if c == nil || !c.initialized {
		return 0
	}

	records := CONNECTION_STREAMS - c.used_count
	streams := c.model.streams_limit - c.model.live_streams

	return min(records, streams)
}

stream_admission :: proc(c: ^Connection, id: u64) -> Connection_Error {
	if e := usable(c); e != .None {
		return e
	}

	if id >= u64(1) << 62 {
		return .Invalid
	}

	if !our_stream(c, id) {
		if find_buf(c, id) != nil {
			return .None
		}

		return .Invalid
	}

	if id >> 2 < c.opened[id & 3] {
		if find_buf(c, id) != nil {
			return .None
		}

		return .Protocol
	}

	if id >> 2 > c.opened[id & 3] {
		return .Stream_Order
	}

	_, limit := send_limits(c, id)

	if id / 4 >= limit {
		note_streams_blocked(c, id, limit)
		return .Flow_Control
	}

	if find_buf(c, id) == nil && remaining_stream_records(c) <= 0 {
		return .Capacity
	}

	return .None
}

close_with_application_error :: proc(c: ^Connection, code: u64) -> Connection_Error {
	if e := usable(c); e != .None {
		return e
	}

	if code >= u64(1) << 62 || !c.hs.have_one_rtt || !c.hs.one_rtt_write.initialized {
		return .Invalid
	}

	c.close_application = true
	c.close_error = code
	c.want_close = true
	return .None
}

drain_complete :: proc(c: ^Connection, now: i64) -> bool {
	return(
		c != nil &&
		c.initialized &&
		(c.phase == .Closed ||
				c.phase == .Failed && (c.closing_len == 0 || now >= c.draining_until) ||
				c.phase == .Draining && now >= c.draining_until) \
	)
}

stop_sending_with_error :: proc(c: ^Connection, id, code: u64) -> Connection_Error {
	if e := usable(c); e != .None {
		return e
	}

	if code >= u64(1) << 62 {
		return .Invalid
	}

	if stream_closed(c, id) {
		return .None
	}

	b := find_buf(c, id)

	if b == nil {
		return .Protocol
	}

	if b.want_stop {
		if b.stop_error == code {
			return .None
		}

		return .Protocol
	}

	b.want_stop = true
	b.stop_error = code
	b.stop_acked = stream_whole(b)
	c.stop_pending = true
	stream_discard(c, b)
	reap_mark(c, b)
	reap(c)
	return .None
}

receive_reset_error :: proc(c: ^Connection, id: u64) -> (u64, bool) {
	if c != nil {
		if b := find_buf(c, id); b != nil && b.recv_reset {
			return b.recv_reset_error, true
		}
	}

	return 0, false
}

receive_stop_error :: proc(c: ^Connection, id: u64) -> (u64, bool) {
	if c != nil {
		if b := find_buf(c, id); b != nil && b.stop {
			return b.received_stop_error, true
		}
	}

	return 0, false
}

send_stop_progress :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error, bool) {
	if !c.stop_pending || !journal_room(c) {
		return 0, .None, false
	}

	for slot in 0 ..< buf_slots(c) {
		b := buf_at(c, slot)

		if !b.used || !b.want_stop || b.stop_acked || b.stop_sent && !b.stop_retry {
			continue
		}

		frame: [64]u8
		frame[0] = 0x05
		at, ok := put_varint(frame[:], 1, b.id)

		if ok {
			at, ok = put_varint(frame[:], at, b.stop_error)
		}

		if !ok {
			return 0, .Capacity, true
		}

		pn := c.model.spaces[2].next_send
		n, e := seal_and_emit(
			c,
			now,
			dst,
			Recovery_Emit{ space = .Application, ping = true, probe = c.force_probe },
			frame[:at],
			0,
		)
		if e != .None {
			return n, e, true
		}

		c.force_probe = false
		recorded := record_tx(c, { pn = pn, id = b.id, stop = true })
		assert(recorded, "a packet was sealed with no journal entry reserved for it")

		b.stop_sent = true
		b.stop_retry = false
		return n, .None, true
	}

	c.stop_pending = false

	return 0, .None, false
}

Timing_Stats :: struct {
	negotiated_timeout_ms:                           u64,
	effective_timeout_ms, remaining_ms, base_pto_ms: i64,
	expired:                                         bool,
}

configure_timing :: proc(
	c: ^Connection,
	state: Idle_State,
	peer_max_ack_delay_ms: u64 = 25,
	peer_ack_delay_exponent: u64 = K_ACK_DELAY_EXPONENT,
) -> Connection_Error {
	if c == nil { return .Invalid }
	if !c.initialized { return .Invalid }
	if peer_max_ack_delay_ms >= 1 << 14 { return .Invalid }
	if peer_ack_delay_exponent > 20 { return .Invalid }

	c.idle = idle_rescaled(state, MICROS)
	c.model.max_ack_delay = i64(peer_max_ack_delay_ms) * MICROS
	c.model.peer_ack_delay_exponent = peer_ack_delay_exponent
	return .None
}

timing_stats :: proc(c: ^Connection, now: i64) -> Timing_Stats {
	if c == nil {
		return {}
	}

	pto := recovery_base_pto(&c.model)

	if c.idle_expired {
		pto = c.idle_expiry_pto
	}

	result := Timing_Stats {
		negotiated_timeout_ms = idle_negotiated(&c.idle),
		effective_timeout_ms  = idle_period(&c.idle, pto) / MICROS,
		base_pto_ms           = pto / MICROS,
		expired               = c.idle_expired,
	}

	if at, armed := idle_deadline(&c.idle, pto); armed {
		result.remaining_ms = max(0, at - now) / MICROS
	}

	return result
}

output_sent :: proc(c: ^Connection, now: i64, ack_eliciting: bool) {
	if c != nil && !idle_tick(c, now) && !c.idle_expired {
		idle_sent(&c.idle, now, ack_eliciting)
	}
}

output_ack_eliciting :: proc(c: ^Connection) -> bool { return c != nil && c.output_eliciting }

idle_tick :: proc(c: ^Connection, now: i64) -> bool {
	if c == nil || !c.initialized {
		return false
	}

	if c.idle_expired {
		return true
	}

	if c.phase == .Closed || c.phase == .Draining || c.phase == .Failed || c.want_close {
		return false
	}

	if c.idle_hold {
		return false
	}

	pto := recovery_base_pto(&c.model)
	reason := "idle timeout"

	if !idle_expired(&c.idle, pto, now) {
		at, armed := ack_deadline(c)

		if !armed || now < at {
			return false
		}

		reason = "no acknowledgment"
	}

	clock := c.idle
	connection_destroy(c)
	c.idle = clock
	c.idle_expired = true
	c.idle_expiry_pto = pto
	c.initialized = true
	c.phase = .Closed
	c.reason = reason
	return true
}

connection_confirmed :: proc(c: ^Connection) -> bool {
	return c != nil && !early(c) && (c.role == .Server || c.seen_done)
}

reset_now :: proc() -> i64 {
	return time.to_unix_nanoseconds(turn_clock_wall()) / i64(time.Millisecond)
}

migration_release_local :: proc(c: ^Connection, entry: ^CID_Local) {
	if c.migration.reset_secrets != nil && entry.reset_lease.held {
		_ = reset_cid_release(c.migration.reset_secrets, &entry.reset_lease, reset_now())
	}
}

migration_release_secrets :: proc(c: ^Connection) {
	for &entry in c.migration.local { migration_release_local(c, &entry) }
}

was_stateless_reset :: proc(c: ^Connection) -> bool { return c != nil && c.stateless_reset }

reset_terminal :: proc(c: ^Connection) {
	cancel(c)
	recovery_destroy(&c.model)
	crypto.zero_explicit(&c.migration, size_of(c.migration))
	spaces_release(c)
	flight_give(c)
	early_controls_give(c)
	crypto.zero_explicit(&c.material.shared, size_of(c.material.shared))
	c.stateless_reset = true
}

discard_reset :: proc(c: ^Connection, packet: []u8) -> Connection_Error {
	if observe_unrouted_reset(c, packet) {
		return .Stateless_Reset
	}

	return .Discarded
}

observe_unrouted_reset :: proc(c: ^Connection, packet: []u8) -> bool {
	if c == nil { return false }
	if !c.initialized { return false }
	if c.phase != .Established { return false }
	if !c.hs.have_one_rtt { return false }
	if len(packet) < 21 { return false }
	if len(packet) > CONNECTION_MAX_DATAGRAM { return false }
	if packet[0] & 0xc0 != 0x40 { return false }

	tokens: [CID_SLOTS][16]u8
	n := peer_reset_tokens(c, tokens[:])

	if n == 0 {
		return false
	}

	if reset_packet_authenticated(c, packet) {
		return false
	}

	matched := 0

	for i in 0 ..< n {
		matched |= crypto.compare_constant_time(packet[len(packet) - 16:], tokens[i][:])
	}

	crypto.zero_explicit(&tokens, size_of(tokens))
	if matched != 0 {
		reset_terminal(c)
		return true
	}

	return false
}

reset_packet_authenticated :: proc(c: ^Connection, packet: []u8) -> bool {
	keys := c.hs.one_rtt_read
	defer packet_keys_clear(&keys)
	buf := scratch_take()

	if buf == nil {
		return false
	}

	defer scratch_give(buf)
	copy(buf, packet)
	raw := buf[:len(packet)]

	if header_protection_remove(raw, &keys, .One_RTT, c.local_cid_len) != .None {
		return false
	}

	view, consumed, e := packet_decode_v1(raw, c.local_cid_len)

	if e != .None || consumed != len(raw) || view.kind != .One_RTT {
		return false
	}

	fields, fe := unprotected_fields_decode(view, raw)

	if fe != .None {
		return false
	}

	pn, pe := handshake_reconstruct_pn(
		&c.hs,
		.One_RTT,
		u64(fields.packet_number),
		fields.packet_number_length * 8,
	); if pe != .None {
		return false
	}

	end := fields_header_end(raw, c.local_cid_len)

	if end <= 0 || end >= len(raw) {
		return false
	}

	plain := scratch_take()

	if plain == nil {
		return false
	}

	defer scratch_give(plain)
	defer crypto.zero_explicit(raw_data(plain), len(raw) - end)
	_, oe := payload_open(plain, raw[:end], raw[end:], &keys, pn)

	return oe == .None || oe == .Invalid_Header && fields.reserved_bits != 0
}

structured_size :: proc(req: Recovery_Emit) -> int {
	n := 6

	if req.attach_ack {
		n += 33
	}

	if req.stream {
		n += 19 + req.stream_len
	}

	if req.reset {
		n += 16
	}

	if req.max_data {
		n += 8
	}

	if req.stop_sending {
		n += 8
	}

	return n
}

long_header_len :: proc(c: ^Connection, space: Space, pn_len, body: int) -> (int, bool) {
	token := 0

	if space == .Initial {
		token = 1
	}

	length := u64(pn_len + body)
	lw, err := varint_size(length)

	if err != .None {
		return 0, false
	}

	return 7 + c.model.peer_cid_len + c.model.local_cid_len + token + lw + pn_len, true
}

recovery_natural :: proc(c: ^Connection, req: Recovery_Emit) -> (int, int, u64, bool) {
	sp := c.model.spaces[int(req.space)]
	pn_len, trunc, err := pn_wire_length(sp.next_send, sp.has_largest_acked, sp.largest_acked)

	if err != .None {
		return 0, 0, 0, false
	}

	structured := structured_size(req)
	eliciting :=
		req.ping ||
		req.stream ||
		req.reset ||
		req.stop_sending ||
		req.max_data ||
		req.handshake_confirmed
	min_size := 0

	if req.space == .Initial && (c.model.role == .Client || eliciting) {
		min_size = K_MIN_INITIAL_DATAGRAM
	}

	if req.space == .Application && (c.model.handshake_confirmed||req.connection_close) {
		header := 1 + c.model.peer_cid_len + pn_len
		natural := header + structured

		if natural < min_size {
			natural = min_size
		}

		return natural, pn_len, trunc, natural <= c.model.max_datagram_size &&
			natural >= header + structured
	}

	body := structured

	for _ in 0 ..< 4 {
		header, ok := long_header_len(c, req.space, pn_len, body)

		if !ok {
			return 0, 0, 0, false
		}

		natural := header + body
		want := natural

		if want < min_size {
			want = min_size
		}

		if want > c.model.max_datagram_size {
			want = c.model.max_datagram_size
		}

		if want < min_size || want < header + structured || want > c.model.max_datagram_size {
			return 0, 0, 0, false
		}

		if natural == want {
			return want, pn_len, trunc, true
		}

		body = want - header
	}

	return 0, 0, 0, false
}

put_u16 :: proc(dst: []u8, v: u16) {
	dst[0] = u8(v >> 8)
	dst[1] = u8(v)
}

put_u32 :: proc(dst: []u8, v: u32) {
	for i in 0 ..< 4 {
		dst[i] = u8((v >> uint((3 - i) * 8)) & 255)
	}
}

put_u64 :: proc(dst: []u8, v: u64) {
	for i in 0 ..< 8 {
		dst[i] = u8((v >> uint((7 - i) * 8)) & 255)
	}
}

write_body :: proc(dst: []u8, req: Recovery_Emit, stream_off: u64) -> (int, bool) {
	need := structured_size(req)

	if len(dst) < need {
		return 0, false
	}

	for i in 0 ..< need {
		dst[i] = 0
	}

	put_u32(dst, RECOVERY_WIRE_MAGIC)
	dst[4] = RECOVERY_WIRE_VERSION
	flags: u8
	at := 6

	if req.attach_ack {
		flags |= RECOVERY_FLAG_ACK
		put_u64(dst[at:], req.ack_largest)
		put_u64(dst[at + 8:], req.ack_smallest)
		put_u64(dst[at + 16:], u64(req.ack_delay))
		dst[at + 24] = 0
		put_u64(dst[at + 25:], 0)
		at += 33
	}

	if req.ping {
		flags |= RECOVERY_FLAG_PING
	}

	if req.stream {
		flags |= RECOVERY_FLAG_STREAM
		put_u64(dst[at:], req.stream_id)
		put_u64(dst[at + 8:], stream_off)
		put_u16(dst[at + 16:], u16(req.stream_len))
		dst[at + 18] = 1 if req.fin else 0
		at += 19 + req.stream_len
	}

	if req.reset {
		flags |= RECOVERY_FLAG_RESET
		put_u64(dst[at:], req.stream_id)
		put_u64(dst[at + 8:], req.reset_final)
		at += 16
	}

	if req.max_data {
		flags |= RECOVERY_FLAG_MAX_DATA
		put_u64(dst[at:], req.max_data_value)
		at += 8
	}

	if req.stop_sending {
		flags |= RECOVERY_FLAG_STOP
		put_u64(dst[at:], req.stream_id)
		at += 8
	}

	if req.connection_close {
		flags |= RECOVERY_FLAG_CLOSE
	}

	if req.handshake_confirmed {
		flags |= RECOVERY_FLAG_CONFIRM
	}

	dst[5] = flags
	return need, true
}

already_received :: proc(sp: Recovery_Space_State, pn: u64) -> bool {
	if !sp.has_recv {
		return false
	}

	if pn < sp.recv_base {
		return sp.largest_recv - pn >= u64(K_RECV_WINDOW)
	}

	if pn >= sp.recv_base + u64(K_RECV_WINDOW) {
		return false
	}

	bit := uint(pn - sp.recv_base)

	return sp.recv_bits & (u64(1) << bit) != 0
}

shadow_packet :: proc(
	c: ^Connection,
	dst: []u8,
	space: Space,
	pn_len: int,
	truncated: u64,
	req: Recovery_Emit,
	stream_off: u64,
) -> bool {
	if len(dst) == 0 || pn_len < 1 || pn_len > 4 {
		return false
	}

	header := 0

	if space == .Application {
		n, _, err := short_header_encode_v1(dst, {
			destination_id = c.local_cid[:c.local_cid_len],
			packet_number = u32(truncated),
			packet_number_length = pn_len,
		})
		if err != .None || n >= len(dst) {
			return false
		}

		header = n
	} else {
		kind := Packet_Kind.Initial

		if space == .Handshake {
			kind = .Handshake
		}

		solved := 0

		for _ in 0 ..< 4 {
			if solved >= len(dst) {
				return false
			}

			next, ok := long_header_len(c, space, pn_len, len(dst) - solved)

			if !ok {
				return false
			}

			if next == solved && solved != 0 {
				break
			}

			solved = next
		}

		if solved <= 0 || solved >= len(dst) {
			return false
		}

		n, _, err := long_header_encode_v1(dst, {
			kind = kind,
			destination_id = c.local_cid[:c.local_cid_len],
			source_id = c.peer_cid[:c.peer_cid_len],
			packet_number = u32(truncated),
			packet_number_length = pn_len,
			ciphertext_length = u64(len(dst) - solved),
		})
		if err != .None || n != solved {
			return false
		}

		header = n
	}

	written, ok := write_body(dst[header:], req, stream_off)

	if !ok {
		return false
	}

	for i in header + written ..< len(dst) {
		dst[i] = 0
	}

	return true
}

POST_HANDSHAKE_CAP :: 4096

Post_Handshake_Packet :: struct {
	active:     bool,
	pn, offset: u64,
	n:          int,
}

Post_Handshake_Buffers :: struct {
	send, receive:  [POST_HANDSHAKE_CAP]u8,
	acked, present: [POST_HANDSHAKE_CAP]bool,
	packets:        [CONNECTION_PACKETS]Post_Handshake_Packet,
}

Post_Handshake_State :: struct {
	using buffers:           ^Post_Handshake_Buffers,
	pool:                    ^budget.Block_Pool,
	allocator:               mem.Allocator,
	send_base, receive_base: u64,
	receive_end:             u64,
	send_n, send_off:        int,
	send_head:               int,
	packets_lo, packets_n:   int,
	checked:                 u64,
}

post_handshake_take :: proc(c: ^Connection) -> bool {
	state := &c.post_handshake

	if state.buffers != nil {
		return true
	}

	if pool := c.streams.store.post_handshakes; pool != nil {
		block, failed := budget.block_take(pool)

		if failed != nil {
			return false
		}

		mem.zero(block, size_of(budget.Block_Link))
		state.buffers = cast(^Post_Handshake_Buffers)block
		state.pool = pool
	} else {
		allocator := c.streams.allocator

		if allocator.procedure == nil {
			allocator = context.allocator
		}

		made, failed := new(Post_Handshake_Buffers, allocator)

		if failed != nil {
			return false
		}

		state.buffers = made
		state.allocator = allocator
	}

	when ODIN_TEST {
		assert(post_handshake_buffers_zero(state.buffers))
	}

	return true
}

post_handshake_give :: proc(state: ^Post_Handshake_State) {
	buffers := state.buffers

	if buffers == nil {
		return
	}

	state.buffers = nil
	crypto.zero_explicit(buffers, size_of(Post_Handshake_Buffers))

	if state.pool != nil {
		budget.block_give(state.pool, cast([^]u8)buffers)
	} else {
		free(buffers, state.allocator)
	}

	state.pool = nil
	state.allocator = {}
}

post_handshake_settle :: proc(c: ^Connection) {
	state := &c.post_handshake

	if state.buffers == nil { return }
	if state.send_n > 0 { return }
	if state.packets_n > 0 { return }
	if state.receive_end > state.receive_base { return }

	post_handshake_give(state)
}

post_handshake_buffers_zero :: proc(buffers: ^Post_Handshake_Buffers) -> bool {
	bytes := (cast([^]u8)buffers)[:size_of(Post_Handshake_Buffers)]

	for b in bytes {
		if b != 0 {
			return false
		}
	}

	return true
}

queue_post_handshake :: proc(c: ^Connection, bytes: []u8) -> Connection_Error {
	if c == nil || !c.initialized {
		return .Invalid
	}

	if c.cancelled || c.phase == .Closed || c.phase == .Failed {
		return .Closed
	}

	state := &c.post_handshake

	if len(bytes) > POST_HANDSHAKE_CAP - (state.send_n - state.send_head) { return .Capacity }
	if u64(len(bytes)) > max(u64) - state.send_base - u64(state.send_n) { return .Capacity }
	if !post_handshake_take(c) { return .Allocation }

	if len(bytes) > POST_HANDSHAKE_CAP - state.send_n {
		post_handshake_drop_head(state)
	}

	copy(state.send[state.send_n:], bytes)
	state.send_n += len(bytes)
	return .None
}

peek_post_handshake :: proc(c: ^Connection) -> []u8 {
	if c == nil || !c.initialized || c.cancelled {
		return nil
	}

	state := &c.post_handshake
	n := 0

	if state.buffers == nil {
		return nil
	}

	for n < POST_HANDSHAKE_CAP && state.present[n] { n += 1 }
	if state.checked >= state.receive_base {
		at := state.checked - state.receive_base

		if at < u64(n) && at + 4 > u64(n) {
			n = int(at)
		}
	}

	return state.receive[:n]
}

consume_post_handshake :: proc(c: ^Connection, n: int) -> Connection_Error {
	if n < 0 || n > len(peek_post_handshake(c)) {
		return .Invalid
	}

	if n == 0 {
		return .None
	}

	state := &c.post_handshake
	copy(state.receive[:], state.receive[n:])
	copy(state.present[:], state.present[n:])
	for i in POST_HANDSHAKE_CAP - n ..< POST_HANDSHAKE_CAP {
		state.receive[i] = 0; state.present[i] = false
	}

	state.receive_base += u64(n)
	return .None
}

post_handshake_clear :: proc(c: ^Connection) {
	post_handshake_give(&c.post_handshake)
	c.post_handshake = {}
}

post_handshake_rewind :: proc(c: ^Connection) { c.post_handshake.send_off = 0 }

post_handshake_received :: proc(c: ^Connection, offset: u64, data: []u8) -> Connection_Error {
	state := &c.post_handshake
	off := offset
	rest := data

	if u64(len(rest)) > max(u64) - off {
		return .Protocol
	}

	if off < state.receive_base {
		skip := min(u64(len(rest)), state.receive_base - off)
		rest = rest[int(skip):]
		off += skip
	}

	if len(rest) == 0 {
		return .None
	}

	if off - state.receive_base > POST_HANDSHAKE_CAP { return .Capacity }
	if u64(len(rest)) > POST_HANDSHAKE_CAP - (off - state.receive_base) { return .Capacity }
	if c.role != .Client { return .Handshake }
	if !post_handshake_take(c) { return .Capacity }

	start := int(off - state.receive_base)
	state.receive_end = max(state.receive_end, off + u64(len(rest)))

	for b, i in rest {
		at := start + i

		if state.present[at] && state.receive[at] != b {
			return .Protocol
		}
	}

	for b, i in rest { at := start + i; state.receive[at] = b; state.present[at] = true }
	return post_handshake_check(c)
}

post_handshake_check :: proc(c: ^Connection) -> Connection_Error {
	state := &c.post_handshake

	for state.checked >= state.receive_base {
		at := state.checked - state.receive_base

		if at >= POST_HANDSHAKE_CAP || !state.present[at] {
			break
		}

		if c.role != .Client || state.receive[at] != 4 {
			return .Handshake
		}

		if at + 4 > POST_HANDSHAKE_CAP { break }
		if !state.present[at + 1] { break }
		if !state.present[at + 2] { break }
		if !state.present[at + 3] { break }

		size :=
			u64(state.receive[at + 1]) << 16 |
			u64(state.receive[at + 2]) << 8 |
			u64(state.receive[at + 3])
		state.checked += 4 + size
	}

	return .None
}

post_handshake_ack :: proc(c: ^Connection, p: ^Parsed) {
	state := &c.post_handshake

	if !p.ack || state.packets_lo == state.packets_n {
		return
	}

	when ODIN_TEST {
		expected := post_handshake_acked_by_scan(state, p)
	}

	acked := 0
	at := state.packets_lo

	for ri := p.ack_n - 1; ri >= 0; ri -= 1 {
		r := p.ack_ranges[ri]
		assert(r[0] <= r[1])
		assert(ri == p.ack_n - 1 || r[0] > p.ack_ranges[ri + 1][1])
		at = post_handshake_search(state, at, r[0])

		for ; at < state.packets_n && state.packets[at].pn <= r[1]; at += 1 {
			ack_step()
			sent := &state.packets[at]

			if !sent.active {
				continue
			}

			lo := max(sent.offset, state.send_base)
			hi := min(sent.offset + u64(sent.n), state.send_base + u64(state.send_n))

			for off := lo; off < hi; off += 1 {
				ack_step()
				state.acked[int(off - state.send_base)] = true
			}

			sent.active = false
			acked += 1
		}
	}

	when ODIN_TEST {
		assert(acked == expected, "the search missed an acknowledged entry")
	}

	post_handshake_trim(state)
	for state.send_head < state.send_n && state.acked[state.send_head] {
		ack_step()
		state.send_head += 1
	}

	if state.send_head > 0 && state.send_head == state.send_n {
		post_handshake_drop_head(state)
	}
}

post_handshake_drop_head :: proc(state: ^Post_Handshake_State) {
	head, n := state.send_head, state.send_n
	assert(head > 0 && head <= n)
	ack_step(n)
	copy(state.send[:n - head], state.send[head:n])
	copy(state.acked[:n - head], state.acked[head:n])
	crypto.zero_explicit(&state.send[n - head], head)
	mem.zero_slice(state.acked[n - head:n])
	state.send_n = n - head
	state.send_off = max(0, state.send_off - head)
	state.send_base += u64(head)
	state.send_head = 0
}

post_handshake_lost :: proc(c: ^Connection, lost: []u64) {
	state := &c.post_handshake

	for pn in lost {
		k := post_handshake_search(state, state.packets_lo, pn)

		if k < state.packets_n && state.packets[k].pn == pn && state.packets[k].active {
			post_handshake_resend(state, &state.packets[k])
		}
	}

	post_handshake_trim(state)
	when ODIN_TEST {
		assert(post_handshake_unheld(c) == 0, "an entry of a lost packet was kept")
	}
}

post_handshake_sync :: proc(c: ^Connection) {
	state := &c.post_handshake

	for k in state.packets_lo ..< state.packets_n {
		sent := &state.packets[k]

		if sent.active && recovery_find_packet(&c.model, int(Space.Application), sent.pn) < 0 {
			post_handshake_resend(state, sent)
		}
	}

	post_handshake_trim(state)
}

post_handshake_resend :: proc(state: ^Post_Handshake_State, sent: ^Post_Handshake_Packet) {
	assert(sent.active)
	at := 0

	if sent.offset > state.send_base {
		at = int(min(sent.offset - state.send_base, u64(state.send_n)))
	}

	state.send_off = min(state.send_off, at)
	sent.active = false
}

post_handshake_search :: proc(state: ^Post_Handshake_State, at: int, pn: u64) -> int {
	assert(at >= state.packets_lo && at <= state.packets_n)
	lo, hi := at, state.packets_n

	for lo < hi {
		ack_step()
		mid := lo + (hi - lo) / 2

		if state.packets[mid].pn < pn {
			lo = mid + 1
		} else {
			hi = mid
		}
	}

	assert(lo == state.packets_n || state.packets[lo].pn >= pn)
	return lo
}

post_handshake_trim :: proc(state: ^Post_Handshake_State) {
	for state.packets_lo < state.packets_n && !state.packets[state.packets_lo].active {
		ack_step()
		state.packets_lo += 1
	}

	if state.packets_lo == state.packets_n {
		state.packets_lo = 0
		state.packets_n = 0
	}
}

post_handshake_room :: proc(state: ^Post_Handshake_State) -> bool {
	if state.packets_n == len(state.packets) {
		kept := 0

		for k in state.packets_lo ..< state.packets_n {
			if state.packets[k].active {
				state.packets[kept] = state.packets[k]
				kept += 1
			}
		}

		for k in kept ..< state.packets_n {
			state.packets[k] = {}
		}

		state.packets_lo = 0
		state.packets_n = kept
	}

	return state.packets_n < len(state.packets)
}

post_handshake_add :: proc(state: ^Post_Handshake_State, sent: Post_Handshake_Packet) {
	n := state.packets_n
	assert(sent.active && n < len(state.packets))
	assert(
		n == state.packets_lo || state.packets[n - 1].pn < sent.pn,
		"a packet numbered out of order",
	)
	state.packets[n] = sent
	state.packets_n = n + 1
}

when ODIN_TEST {
	post_handshake_acked_by_scan :: proc(state: ^Post_Handshake_State, p: ^Parsed) -> int {
		count := 0

		for sent in state.packets {
			for r in p.ack_ranges[:p.ack_n] {
				if sent.active && sent.pn >= r[0] && sent.pn <= r[1] {
					count += 1
				}
			}
		}

		return count
	}

	post_handshake_unheld :: proc(c: ^Connection) -> int {
		count := 0

		if c.post_handshake.buffers == nil {
			return 0
		}

		for sent in c.post_handshake.packets {
			held := false

			for packet in c.model.packets[int(Space.Application)] {
				held ||= packet.active && packet.number == sent.pn
			}

			count += 1 if sent.active && !held else 0
		}

		return count
	}
}

post_handshake_pump :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error, bool) {
	state := &c.post_handshake

	for state.send_off < state.send_n && state.acked[state.send_off] { state.send_off += 1 }
	if state.send_off == state.send_n {
		return 0, .None, false
	}

	for k in state.packets_lo ..< state.packets_n {
		sent := &state.packets[k]

		if sent.active && recovery_find_packet(&c.model, int(Space.Application), sent.pn) < 0 {
			sent.active = false
		}
	}

	post_handshake_trim(state)
	if !post_handshake_room(state) {
		return 0, .Capacity, true
	}

	n := min(state.send_n - state.send_off, c.max_datagram / 2)

	for i in 1 ..< n {
		if state.acked[state.send_off + i] {
			n = i
			break
		}
	}

	request := Recovery_Emit {
		space     = .Application,
		ping      = true,
		more_data = state.send_off + n < state.send_n,
		probe     = c.force_probe,
	}

	attach_ack(c, &request, .Application, now)
	frame := scratch_take()

	if frame == nil {
		return 0, .Capacity, true
	}

	defer scratch_give(frame)
	at, ok := encode_ack_if(c, frame[:], 0, request)

	if !ok {
		return 0, .Protocol, true
	}

	offset := state.send_base + u64(state.send_off)
	at, ok = encode_crypto(frame[:], at, offset, state.send[state.send_off:state.send_off + n])
	if !ok {
		return 0, .Protocol, true
	}

	pn := c.model.spaces[int(Space.Application)].next_send
	written, e := seal_and_emit(c, now, dst, request, frame[:at], 0)

	if e != .None {
		return 0, e, true
	}

	post_handshake_add(state, { active = true, pn = pn, offset = offset, n = n })
	state.send_off += n
	c.force_probe = false
	return written, .None, true
}
