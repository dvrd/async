// QUIC v1 connection. Recovery, flow control, congestion and anti-amplification
// are the recovery model (recovery_model.odin). The connection owns UDP, packet
// protection and stream bytes. 0-RTT stays refused unless a caller opts in elsewhere. This
// connection does not enable it. There is no replay policy on this path.
//
// Not implemented here: preferred address, coalesced packets, multipath, and
// more streams open at once than the bounded stream table holds. Version
// negotiation and Retry belong to the listener (listener.odin). STREAM
// bytes and FIN/RESET are retained until acknowledged and retransmitted on loss.
// Receive fragments are buffered inside a sliding window; consumed bytes return
// MAX_DATA/MAX_STREAM_DATA credit. CRYPTO retries remain handshake-driver owned.
// Anti-amplification stays on until a Handshake packet is accepted. A UDP send
// is not a peer acknowledgment.
// Two connections on the simulated link (tests/support/quic_sim) are not an
// independent peer. Linux is not run
// from this tree.
//
// Do not copy a Connection after connection_init. The recovery model borrows its
// packet tables.
// Caller-owned datagram buffers are borrowed only for the call that uses them.

package quic

import "base:intrinsics"
import "base:runtime"
import "core:bytes"
import "core:crypto"
import "core:crypto/x509"
import "core:mem"
import "core:time"
import "shared:async/tls"

// Stream records, each holding one stream in both directions until it is
// closed. HTTP/3 lets its peer hold up to 128 bidirectional streams
// (http/v3 MAX_REQUEST_STREAMS) and 16 unidirectional ones at once and opens
// three unidirectional streams of its own, 147 in all; a peer within those
// limits must never meet a full table.
CONNECTION_STREAMS :: 152

// Default per-stream window. Stream_Windows raises it for one connection.
CONNECTION_STREAM_BYTES :: 256
CONNECTION_PACKETS :: 64
CONNECTION_CRYPTO_BYTES :: 2048
// The largest datagram a connection seals or opens. What it sends is held to
// the peer's max_udp_payload_size and to what the path carries (pmtu.odin).
CONNECTION_MAX_DATAGRAM :: K_MAX_DATAGRAM
// The largest datagram an endpoint's socket takes in, which it advertises as
// its max_udp_payload_size: a receive buffer of this size holds any datagram
// a peer may send it.
CONNECTION_MAX_RECEIVE :: 4096
// The largest datagram that carries a CONNECTION_CLOSE, which the closing
// state keeps to send again: an Initial padded to the floor. A close is never
// padded further (seal_and_emit).
CLOSING_DATAGRAM_MAX :: K_MIN_INITIAL_DATAGRAM
CID_CAP :: 20

// The buffers of the largest datagram that building, sealing and opening a
// packet work in, taken from the thread rather than the stack. On the stack
// they took about 450 KiB on the send path, more than a small thread's stack
// holds (512 KiB on macOS). A thread takes a buffer from the heap the first
// time it needs that many at once and keeps it for the next packet; a thread
// of core:thread frees them when it ends (scratch_release). No path holds
// more than four at once: on the send path the frames, the padded plaintext
// and the recovery model's two, or a client's own datagram with the frames
// and the model's two; on the receive path the packet and its plaintext with
// a reset check's two, or with the model's encoding. SCRATCH_BUFFERS keeps
// one to spare; a path that took more would be one counted wrong
// (scratch_take asserts it).
SCRATCH_BUFFERS :: 5

Datagram_Scratch :: struct {
	buffers: [SCRATCH_BUFFERS][]u8,
	taken:   bit_set[0 ..< SCRATCH_BUFFERS],
	// Where each taken buffer was taken, which the assertion names.
	holders: [SCRATCH_BUFFERS]runtime.Source_Code_Location,
}

@(thread_local)
thread_scratch: Datagram_Scratch

@(init)
scratch_init :: proc "contextless" () {
	runtime.add_thread_local_cleaner(scratch_release)
}

// A buffer of CONNECTION_MAX_DATAGRAM bytes, the thread's until
// scratch_give. Nil when the heap cannot give one. More than SCRATCH_BUFFERS
// taken at once is a path that holds more than it was counted for: an
// assertion.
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

// Frees the thread's buffers, none of which may still be taken.
scratch_release :: proc() {
	s := &thread_scratch
	assert(s.taken == {})

	for &buffer in s.buffers {
		delete(buffer, runtime.heap_allocator())
		buffer = nil
	}
}

PATH_RESPONSE_SLOTS :: 16

// AEAD limits (RFC 9001 section 6.6). A connection seals at most
// AEAD_CONFIDENTIALITY_LIMIT packets under one AES-GCM 1-RTT key: it starts a
// key update at AEAD_KEY_UPDATE_AT, and closes with AEAD_LIMIT_REACHED if the
// key is still in use at the limit. ChaCha20-Poly1305 has no practical
// confidentiality limit. At the integrity limit of packets that failed
// authentication, across every key, it closes with AEAD_LIMIT_REACHED.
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
	// The caller opened one of its own streams out of order. Streams of one
	// kind (the low two bits of the ID) must be opened lowest ID first, each
	// exactly four above the last. The stream was not opened.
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
	// See Adopt_Config.
	raise_stream_limits: bool,
	max_datagram:        int,
	// Pad 1-RTT packets to max_datagram. Handshake packets stay natural size,
	// except Initial datagrams, which stay at the 1200-byte floor, and so
	// does a CONNECTION_CLOSE (CLOSING_DATAGRAM_MAX).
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
	n:                                                              int,
	// Bytes accepted by the recovery model. A freed stream reports offset 0; this does not.
	sent:                                                           int,
	recv_n:                                                         int,
	reset_final:                                                    u64,
	reset_error, recv_reset_error, received_stop_error, stop_error: u64,
	send_base:                                                      u64,
	// Ring positions of the blocks that hold send_base and recv_base.
	send_head, recv_head:                                           int,
	// Blocks the record's rings hold, so win_clear stops at the last one.
	held:                                                           [Direction]int,
	// Retained bytes acknowledged out of order: the Acked bits set in
	// [send_base, send_base + n). The acknowledged prefix is compacted away
	// as it grows, so send_base is the frontier below which every byte is
	// acknowledged; while this is zero, an acknowledgment from send_base on
	// moves the frontier without touching the bitmaps (send_ack).
	send_acked:                                                     int,
	// Received bytes held at or above recv_base, in order or not.
	recv_held:                                                      int,
	recv_base, recv_final:                                          u64,
	send_limit:                                                     u64,
	recv_credit:                                                    u64,
	// The stream's send limit at which a write was refused; blocked and
	// blocked_dirty below say whether one was and whether
	// STREAM_DATA_BLOCKED for it is still to be sent (RFC 9000 section 4.1).
	blocked_at:                                                     u64,
	// The flags last, together, so that no flag pads a record to the next
	// word: the records are a large part of a connection.
	used:                                                           bool,
	fin, fin_sent, reset, reset_sent:                               bool,
	recv_fin, recv_reset:                                           bool,
	want_stop, stop_sent, stop_retry, stop_acked:                   bool,
	stop:                                                           bool,
	// Some retained byte may be marked for retransmission.
	retry_pending:                                                  bool,
	fin_acked, fin_retry, reset_retry, reset_acked:                 bool,
	credit_dirty:                                                   bool,
	blocked, blocked_dirty:                                         bool,
	// The application has been handed the end of the receive side.
	fin_read, reset_read:                                           bool,
}

Connection :: struct {
	idle:                                        Idle_State,
	// While set, idle_tick does not judge the idle timer: the owner is
	// still taking in datagrams that were queued for it, which may carry
	// the peer's activity from before the deadline (I/O before timers). The
	// owner bounds the hold (the HTTP/3 server clears it when its socket is
	// found empty and after PHASE_RECEIVE_BACKLOG datagrams in a row); a
	// timer that already expired stays expired.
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
	// hs's 1-RTT keys' AES contexts, keyed when the keys are installed
	// (connection_keys_installed) or updated.
	ciphers:                                     One_RTT_Ciphers,
	model:                                       Recovery,
	initial_pkts:                                [CONNECTION_PACKETS]Recovery_Packet,
	handshake_pkts:                              [CONNECTION_PACKETS]Recovery_Packet,
	app_pkts:                                    [CONNECTION_PACKETS]Recovery_Packet,
	model_streams:                               [CONNECTION_STREAMS]Recovery_Stream,
	crypto_mem:                                  [3][CONNECTION_CRYPTO_BYTES]u8,
	streams:                                     Stream_Pool,
	bufs:                                        [CONNECTION_STREAMS]Buf,
	// Each used record's slot in bufs by stream id (find_buf), and the used
	// slots themselves (used_records), with each one's place among them.
	buf_index:                                   Id_Index,
	used_slots:                                  [CONNECTION_STREAMS]u8,
	// A bit per slot of bufs whose record is used, so that the send path
	// walks the streams there are rather than every slot (used_step).
	used_mask:                                   [USED_WORDS]u64,
	used_at:                                     [CONNECTION_STREAMS]u8,
	used_count:                                  int,
	// The records whose state changed in a way that may let reap release them
	// (reap_mark), each listed once: reap looks at these, not at every record.
	reap_slots:                                  [CONNECTION_STREAMS]u8,
	reap_listed:                                 [CONNECTION_STREAMS]bool,
	reap_count:                                  int,
	pmtu:                                        Path_MTU,
	// The datagram pump last returned is a path MTU probe.
	output_mtu_probe:                            bool,
	// A record may have a STOP_SENDING to send or send again: set where one
	// is wanted or lost, cleared by a send_stop_progress pass that found none.
	stop_pending:                                bool,
	// The slot send_owned_stream scans first: the one after the last served.
	send_next:                                   int,
	// Marks the connection ids it issues (cid_mark); Adopt_Config.cid_shard.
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
	// The peer's authenticated CONNECTION_CLOSE. Stream bytes already buffered
	// stay readable after it (read).
	peer_closed:                                 bool,
	peer_close_application:                      bool,
	peer_close_error:                            u64,
	// The transport error code a failed connection reports in its one
	// CONNECTION_CLOSE, and whether that close still has to go out.
	fail_code:                                   u64,
	fail_close_pending:                          bool,
	cancelled:                                   bool,
	force_probe:                                 bool,
	draining_until:                              i64,
	// The closing state (RFC 9000 section 10.2.1): the datagram that carried
	// this endpoint's CONNECTION_CLOSE, sent again in answer to the peer's
	// packets until draining_until; the datagrams received since it went
	// out; and whether an answer is owed.
	closing_packet:                              [CLOSING_DATAGRAM_MAX]u8,
	closing_len:                                 int,
	closing_received:                            int,
	closing_due:                                 bool,
	pings:                                       int,
	update_from:                                 u64,
	// When the previous generation's 1-RTT read keys are discarded: three
	// PTOs after the first packet of a new key phase (RFC 9001 section 6.5).
	previous_keys_until:                         i64,
	await_update:                                bool,
	// The peer moved to a key phase our send keys must still follow.
	follow_peer_update:                          bool,
	// 1-RTT packets sealed under the current write key, the key phase they
	// count, and packets of any level that failed authentication.
	aead_sealed:                                 u64,
	aead_sealed_phase:                           u8,
	aead_failed:                                 u64,
	// The frames of the application packets in flight, an entry each
	// (record_tx): JOURNAL_PACKET_FRAMES per packet the recovery model holds
	// on average, up to PACKET_STREAM_FRAMES for one packet, which takes no
	// more than are free. Entries past tx_end are all free; tx_used are in
	// use.
	tx:                                          [TX_FRAMES]Tx_Packet,
	tx_end, tx_used:                             int,
	// The journal's entries by packet number, in the order record_tx made
	// them, so an ACK range finds its entries by search, not by a scan of
	// the journal (acknowledge_tx): entry k is tx[tx_order_slot[k]], made for
	// packet tx_order_pn[k]. Entries [tx_order_lo, tx_order_n) are kept; one
	// whose journal entry was dropped or reused is skipped and squeezed out
	// when the arrays fill (journal_order_add).
	tx_order_pn:                                 [TX_ORDER]u64,
	tx_order_slot:                               [TX_ORDER]u16,
	tx_order_lo, tx_order_n:                     int,
	path_response_pending:                       bool,
	path_response_token:                         [8]u8,
	path_response_queue:                         [PATH_RESPONSE_SLOTS][8]u8,
	path_response_n:                             int,
	directional_limits:                          bool,
	peer_bidi_local, peer_bidi_remote, peer_uni: u64,
	peer_bidi_streams, peer_uni_streams:         u64,
	// Streams opened so far of each kind (ID & 3). An ID below this mark with
	// no record is a closed stream whose record was released.
	opened:                                      [4]u64,
	// MAX_DATA must be sent although no stream record carries the credit.
	max_data_dirty:                              bool,
	// Streams the peer may open, bidirectional then unidirectional, as last
	// advertised; and whether MAX_STREAMS for each must be sent.
	raise_stream_limits:                         bool,
	recv_streams:                                [2]u64,
	max_streams_dirty:                           [2]bool,
	// The peer's limits at which a write or a new stream was refused: the
	// connection's data and each kind's stream count (bidirectional, then
	// unidirectional), and whether DATA_BLOCKED or STREAMS_BLOCKED for each
	// is still to be sent (RFC 9000 sections 4.1 and 19.14).
	data_blocked_at:                             u64,
	data_blocked, data_blocked_dirty:            bool,
	streams_blocked_at:                          [2]u64,
	streams_blocked, streams_blocked_dirty:      [2]bool,
}

path_response_push :: proc(queue: ^[PATH_RESPONSE_SLOTS][8]u8, n: ^int, token: [8]u8) -> bool {
	if n^ < 0 || n^ >= PATH_RESPONSE_SLOTS {
		return false
	}

	queue[n^] = token
	n^ += 1
	return true
}

path_response_pop :: proc(queue: ^[PATH_RESPONSE_SLOTS][8]u8, n: ^int) -> (token: [8]u8, ok: bool) {
	if n^ <= 0 || n^ > PATH_RESPONSE_SLOTS {
		n^ = 0
		return
	}

	token = queue[0]
	for i in 0 ..< n^ - 1 {
		queue[i] = queue[i + 1]
	}

	queue[n^ - 1] = {}
	n^ -= 1
	return token, true
}

connection_init :: proc(c: ^Connection, cfg: Connection_Config) -> Connection_Error {
	if c == nil || c.initialized {
		return .Invalid
	}

	c^ = {}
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
	c.local_cid_len = len(cfg.local_cid)
	c.peer_cid_len = len(cfg.peer_cid)
	copy(c.local_cid[:], cfg.local_cid)
	copy(c.peer_cid[:], cfg.peer_cid)
	if handshake_init(
		   &c.hs,
		   cfg.role,
		   []string{ "h3" },
		   c.crypto_mem[0][:],
		   c.crypto_mem[1][:],
		   c.crypto_mem[2][:],
	   ) !=
	   .None {
		c.reason = "handshake init"
		return .Handshake
	}

	// Initial secrets are derived from the client's original Destination CID.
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
		c.initial_pkts[:],
		c.handshake_pkts[:],
		c.app_pkts[:],
		c.model_streams[:],
		max_datagram,
	); err != .None {
		handshake_fail(&c.hs)
		c.reason = "harness init"
		return map_recovery(err)
	}

	if err := recovery_configure(&c.model, cfg.limits); err != .None {
		recovery_destroy(&c.model)
		handshake_fail(&c.hs)
		c.reason = "limits"
		return map_recovery(err)
	}

	if err := pool_setup(c, cfg.windows, cfg.limits.recv_max_data); err != .None {
		recovery_destroy(&c.model)
		handshake_fail(&c.hs)
		c.reason = "stream windows"
		return err
	}

	c.raise_stream_limits = cfg.raise_stream_limits
	c.recv_streams = cfg.limits.recv_max_streams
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
	one_rtt_ciphers_wipe(&c.ciphers)
	crypto.zero_explicit(&c.shared, size_of(c.shared))
	crypto.zero_explicit(&c.expected_finished, size_of(c.expected_finished))
	crypto.zero_explicit(&c.material.shared, size_of(c.material.shared))
	pool_release(c)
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

// Advances the 1-RTT write keys one phase and keys their cipher.
advance_write_keys :: proc(c: ^Connection) -> Session_Error {
	if e := handshake_advance_one_rtt(&c.hs); e != .None {
		return e
	}

	packet_cipher_key(&c.ciphers.write, &c.hs.one_rtt_write)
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
	// Refused by the peer's stream limit, a new stream is not opened at all.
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

	if len(data) > c.streams.window[.Send] - buf.n ||
	   win_missing(c, buf, .Send, end, end + u64(len(data))) > pool_room(c, .Send) {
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

		// A stream that only waits for flow-control credit stays open, so the
		// caller's next stream of this kind is still in order.
		if fresh && e != .Flow_Control {
			unopen(c, buf)
		}

		return 0, map_recovery(e)
	}

	buf.send_limit = limit
	if !win_reserve(c, buf, .Send, end, end + u64(len(data))) {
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

	if n > 0 {
		// A close drops the recovery model's stream slot. The bytes were admitted
		// before that, and no window update will be sent, so the read stands.
		released := true

		if e := recovery_stream_receive_release(&c.model, id, n); e != .None {
			if !c.model.closed && c.phase != .Draining && c.phase != .Closed {
				return 0, false, map_recovery(e)
			}

			released = false
		}

		win_read(c, buf, .Recv, buf.recv_base, dst[:n])
		// The bytes after a contiguous prefix stay contiguous.
		buf.recv_n -= n
		buf.recv_held -= n
		if buf.recv_held <= 0 {
			win_clear(c, buf, .Recv)
		} else {
			win_advance(c, buf, .Recv, buf.recv_base + u64(n))
		}

		buf.recv_base += u64(n)
		if released {
			buf.recv_credit += u64(n)
			// With the final size known the stream needs no more credit (RFC
			// 9000 section 13.3); the connection's still goes out in MAX_DATA.
			if buf.recv_fin || buf.recv_reset {
				c.max_data_dirty = true
			} else {
				buf.credit_dirty = true
			}
		}
	}

	fin := buf.recv_fin && buf.recv_base == buf.recv_final && buf.recv_n == 0

	if fin {
		buf.fin_read = true
		reap_mark(c, buf)
		reap(c)
	}

	return n, fin, .None
}

// The peer's CONNECTION_CLOSE, once one was authenticated. code is the
// transport error, or the application error when application is set.
peer_close :: proc(c: ^Connection) -> (code: u64, application, closed: bool) {
	if c == nil || !c.initialized || !c.peer_closed {
		return 0, false, false
	}

	return c.peer_close_error, c.peer_close_application, true
}

// id still has bytes, a fin or a reset that read has not returned.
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

	// A stream that already closed has nothing left to reset.
	if stream_closed(c, id) {
		return .None
	}

	// A unidirectional stream of the peer has no sending part here; the peer
	// would close the connection over its RESET_STREAM (RFC 9000 section 19.4).
	if id % 2 != u64(c.role) && id & 2 != 0 {
		return .Protocol
	}

	buf, err := open_local(c, id)

	if err != .None {
		return err
	}

	// RESET_STREAM abandons a stream in Ready, Send or Data Sent (RFC 9000
	// section 3.1): a FIN on the wire that the peer has not acknowledged with
	// every byte before it can still be reset, and the reset replaces the
	// data's retransmission. Once all of it is acknowledged (Data Recvd) or a
	// reset is under way there is nothing to abandon.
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

// A stream this endpoint resets before writing a byte has no record in the
// recovery model yet. The RESET_STREAM alone would create one the model frees
// once it is acknowledged, while the receive half of a bidirectional stream
// is still open: the peer's data or RESET_STREAM on it would then be refused
// as if the stream were never opened. Admitting it with no bytes makes the
// record the connection's, released with the stream (reap).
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
	one_rtt_ciphers_wipe(&c.ciphers)
	crypto.zero_explicit(&c.shared, size_of(c.shared))
	for &buf in c.bufs {
		buf = {}
	}

	id_index_clear(&c.buf_index)
	c.used_count = 0
	c.used_mask = {}
	c.reap_count = 0
	c.reap_listed = {}
	pool_reset(c)
}

// The pacer's timer is due: the packet it held back may go, and the timer is
// disarmed until a packet waits for the pacer again. For a caller that pumps
// next, so the release goes out with whatever else is ready rather than as a
// datagram of its own. False, and nothing changed, when a loss or PTO timer
// is due as well: the caller serves it with connection_on_timeout first.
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

	// A loss or PTO timer already due is reported as itself even when the
	// pacer's time came first: the caller serves it (connection_on_timeout)
	// before any paced data goes.
	loss_due := got.armed && got.at <= now

	if at, armed := recovery_pacing_timer(&c.model);
	   armed && !loss_due && (!got.armed || at < got.at) {
		got = { armed = true, at = at, kind = .Pacing, space = .Application }
	}

	if at, armed := idle_deadline(&c.idle, recovery_base_pto(&c.model));
	   armed && (!got.armed || at < got.at) {
		return { armed = true, at = at, idle = true }
	}

	return { armed = got.armed, at = got.at, kind = got.kind, space = got.space }
}

// The timer of a connection whose owner holds a datagram the socket did not
// take: connection_timer without the pacer's, which waits for the socket as
// the held datagram does. Its idle timeout and its loss and PTO timers stay
// armed, so a socket that never takes the datagram does not keep the
// connection alive for good.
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

	if at, armed := idle_deadline(&c.idle, recovery_base_pto(&c.model));
	   armed && (!held.armed || at < held.at) {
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
	// The pacer's timer only lets the next packet go: no loss, no probe.
	if at, armed := recovery_pacing_timer(&c.model);
	   armed && now >= at && (!due.armed || now < due.at) {
		c.model.pacer_blocked = false
		c.model.pacer_probe = false
		return pump(c, now, dst)
	}

	lost: [CONNECTION_PACKETS]u64
	lost_n, _, err := recovery_on_timeout(&c.model, now, lost[:], connection_confirmed(c))

	if err == .Invalid_Input || err == .Invalid_State {
		return 0, .Not_Ready
	}

	if err != .None {
		return 0, map_recovery(err)
	}

	// The timer's packets declared lost, or the one a probe took the slot
	// of: their entries are sent again, as an ACK's losses are.
	app_lost := lost[:lost_n] if due.space == .Application else nil
	journal_lost(c, app_lost)
	post_handshake_lost(c, app_lost)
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

// Takes what a packet's ACK frame acknowledges, or the packets it shows
// lost, in every table that holds sent packets: ECN, post-handshake CRYPTO,
// path migration, the path MTU probe, the journal and the recovery model.
// The peer chooses the ranges, so no table compares its entries with each
// of them: a table in packet-number order takes a search per range and a
// step per entry a range holds, the others a search of the ranges per entry,
// and the packets the model declares lost a search each. ack_steps counts
// the work in test builds.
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

	// The journal holds application packets (0-RTT and 1-RTT) by
	// number; an Initial or Handshake ACK numbers other packets.
	if space == .Application {
		acknowledge_tx(c, parsed^)
	}

	peer_delay := ack_sample_delay(c, space, parsed^)
	// The packets this ACK shows lost: only lost[:lost_n] is read, written
	// first by recovery_acknowledge_ranges.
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

	// A closed model let every packet go, neither acknowledged nor lost: the
	// sweeps find their entries.
	if c.model.closed {
		sync_tx(c)
		post_handshake_sync(c)
		return .None
	}

	// Another space's ACK shows no application packet lost.
	app_lost := lost[:lost_n] if space == .Application else nil
	journal_lost(c, app_lost)
	post_handshake_lost(c, app_lost)
	return .None
}

when ODIN_TEST {
	// The steps the ACKs on this thread took: a search's probes, an entry
	// or packet visited, a range compared. Tests bound what an ACK, whose
	// ranges the peer chooses, can cost.
	@(thread_local)
	ack_steps: int
}

ack_step :: #force_inline proc(n := 1) {
	when ODIN_TEST {
		ack_steps += n
	}
}

// The peer's ACK Delay, which comes out of the frame's one RTT sample (RFC
// 9002 sections 5.1 and 5.3). The Initial space's is ignored: those
// acknowledgements are not delayed and the peer may not have read our
// ack_delay_exponent yet (section 5.3 allows it). A Handshake or 1-RTT frame's
// delay is taken; update_rtt caps it at the peer's max_ack_delay once the
// handshake is confirmed.
ack_sample_delay :: proc(c: ^Connection, space: Space, parsed: Parsed) -> i64 {
	if !parsed.ack || space == .Initial {
		return 0
	}

	return ack_delay_micros(parsed.ack_delay, c.model.peer_ack_delay_exponent)
}

// Whether an Initial or Handshake packet may carry the frames parsed from it
// (RFC 9000 section 12.4, Table 3). Stream, flow-control, connection-ID and
// path frames, NEW_TOKEN, HANDSHAKE_DONE and the application close (0x1d)
// belong to 1-RTT packets alone; a frame in a packet type that does not permit
// it is a PROTOCOL_VIOLATION (section 12.5). 0-RTT packets never reach here.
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
	copy(packet, datagram)
	if handshake_header_protection_remove(
		&c.hs,
		packet[:consumed],
		level,
		c.local_cid_len,
		ciphers = &c.ciphers,
	) != .None {
		note_unparsed(c, path, len(datagram))
		c.reason = "header protection"
		return discard_reset(c, datagram)
	}

	fields, ferr := unprotected_fields_decode(
		view_from(packet[:consumed], c.local_cid_len),
		packet[:consumed],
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

	header_end := fields_header_end(packet[:consumed], c.local_cid_len)

	if header_end <= 0 || header_end >= consumed {
		return discard_reset(c, datagram)
	}

	plain := scratch_take()

	if plain == nil {
		return .Capacity
	}

	defer scratch_give(plain)
	// The plaintext is wiped before the buffer goes back: it stays the
	// thread's, held on the heap.
	defer crypto.zero_explicit(raw_data(plain), consumed - header_end)
	pn, oerr := handshake_payload_open(
		&c.hs,
		plain,
		packet[:header_end],
		packet[header_end:consumed],
		level,
		full,
		ciphers = &c.ciphers,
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

	// An authenticated datagram's bytes count toward the peer's address
	// validation budget (RFC 9000 section 8.1) whether or not its packet is
	// taken, so a server that refuses the client's first flight can still
	// afford its CONNECTION_CLOSE; recovery_receive counts the ones it admits.
	counted := false
	defer if !counted {
		note_unparsed(c, path, len(datagram))
	}

	if fields.reserved_bits != 0 {
		fail(c, "authenticated reserved bits")
		return .Protocol
	}

	// A packet with no frames is a PROTOCOL_VIOLATION (RFC 9000 section 12.4).
	if pn == 0 {
		fail(c, "packet without frames")
		return .Protocol
	}

	// A 1-RTT ACK must not acknowledge a rejected 0-RTT packet; its runs
	// are checked as they are parsed, since those packets are no longer
	// held and their runs not kept.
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

	recv_blocks := 0
	streams_walk: Parsed_Walk = ---
	walk_start(&streams_walk, &parsed)

	for f in walk_streams(&streams_walk) {
		fits, beyond_credit := stream_fits_recv(c, f, &recv_blocks)

		if beyond_credit {
			// Bytes past the MAX_STREAM_DATA this endpoint granted (RFC 9000
			// section 4.1). Credit never exceeds the receive window, so a
			// retransmission within the credit is never here.
			fail(c, "stream flow control", 0x3)
			return .Flow_Control
		}

		if !fits {
			return .Discarded
		}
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
	// Payload ownership is accounted once by the real stream owner, not by a
	// shadow packet or every retransmission.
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
			// A stream the peer may not open yet is STREAM_LIMIT_ERROR, not
			// FLOW_CONTROL_ERROR (RFC 9000 section 4.6).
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
		// The peer moved to a new key phase. If our send keys are not on it,
		// follow it (RFC 9001 section 6.2), as soon as our own previous
		// update is confirmed.
		if c.hs.one_rtt_write.phase != c.hs.one_rtt_read.phase {
			c.follow_peer_update = true
		}

		_ = packet_keys_confirm_update(&c.hs.one_rtt_read)
		// The keys it replaced still open packets reordered across the
		// update, for three PTOs (RFC 9001 section 6.5).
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

// Seals the next datagram the connection owes. One the pacer holds back waits
// for a batch of the stream bytes ready (pacer_batch), so a paced sender is
// woken once per batch.
pump :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error) {
	blocked := c.model.pacer_blocked && !c.model.pacer_probe
	n, e := pump_next(c, now, dst)

	if c.initialized && c.model.pacer_blocked && !c.model.pacer_probe && !blocked {
		pacer_batch(&c.model, send_ready_bytes(c, PACER_BATCH * c.model.max_datagram_size))
	}

	return n, e
}

// The stream bytes ready to send, fresh ones only, counted up to limit.
send_ready_bytes :: proc(c: ^Connection, limit: int) -> int {
	ready := 0

	for slot in used_records(c) {
		b := &c.bufs[slot]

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

		// One CONNECTION_CLOSE tells the peer why; then the model closes for good.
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

	// A PTO with nothing left to rewind still has to send an ack-eliciting probe.
	// Before confirmation that probe is Initial (1200 bytes) or Handshake.
	if c.force_probe && !c.model.handshake_confirmed {
		n, err := send_probe(c, now, dst)

		if err != .None || n > 0 {
			return n, err
		}
	}

	if c.phase == .Established || c.model.handshake_confirmed {
		if !c.migration.enabled && c.path_response_pending {
			return send_path_response(c, now, dst)
		}

		if n, e, sent := migration_control(c, now, dst); sent {
			return n, e
		}

		if c.role == .Server && !c.done_sent {
			return send_done(c, now, dst)
		}

		if n, e, sent := post_handshake_pump(c, now, dst); sent {
			return n, e
		}

		if n, e, sent := send_stop_progress(c, now, dst); sent {
			return n, e
		}

		if n, e, sent := pmtu_send(c, now, dst); sent {
			return n, e
		}

		// A stream packet takes the connection's limits along
		// (send_owned_stream); they go in a packet of their own when no
		// stream has a frame to send, or when the congestion window or the
		// pacer refused the stream packet: the limits' packet is smaller, and
		// urgent, as it was before they rode with the streams.
		if n, err, sent := send_stream_progress(c, now, dst); sent {
			if err == .Congestion && limits_due(c) {
				if ln, le, alone := send_connection_limits(c, now, dst); alone {
					return ln, le
				}
			}

			return n, err
		}

		if n, e, sent := send_connection_limits(c, now, dst); sent {
			return n, e
		}

		if c.pings > 0 || c.force_probe {
			return send_ping(c, now, dst)
		}
	}

	if n, err, sent := send_ack_only(c, now, dst); sent {
		return n, err
	}

	return 0, .None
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
	// The model stays open until pump sends one CONNECTION_CLOSE (RFC 9000
	// section 10.2). send_close_with seals it in the highest space with keys:
	// Initial keys exist from the first packet on, so a server that refuses
	// the client's first flight still tells it why (section 10.2.3).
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
	return int((uintptr(buf) - uintptr(&c.bufs[0])) / size_of(Buf))
}

find_buf :: proc(c: ^Connection, id: u64) -> ^Buf {
	slot := id_index_find(&c.buf_index, id)

	if slot < 0 {
		return nil
	}

	buf := &c.bufs[slot]
	assert(buf.used && buf.id == id)

	return buf
}

// Releases a record: zero again, and out of the index.
release_record :: proc(c: ^Connection, buf: ^Buf) {
	// A released record gives its blocks back first (win_clear).
	assert(buf.held == {})

	if buf.used {
		id_index_remove(&c.buf_index, buf.id)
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

// The slots in bufs of the used records, in no particular order. Valid until
// a record is claimed or released.
used_records :: proc(c: ^Connection) -> []u8 {
	return c.used_slots[:c.used_count]
}

free_records :: proc(c: ^Connection) -> int {
	return len(c.bufs) - c.used_count
}

new_record :: proc(c: ^Connection, id: u64) -> ^Buf {
	// The first free record by the used bits (used_mark), not by a look at
	// each record.
	for w in 0 ..< len(c.used_mask) {
		free := ~c.used_mask[w]

		if free == 0 {
			continue
		}

		i := w * 64 + int(intrinsics.count_trailing_zeros(free))

		if i >= len(c.bufs) {
			break
		}

		buf := &c.bufs[i]
		// A record not in use is all zero (release_record).
		assert(!buf.used)
		buf^ = { used = true, id = id }
		id_index_insert(&c.buf_index, id, i)
		c.used_at[i] = u8(c.used_count)
		c.used_slots[c.used_count] = u8(i)
		c.used_count += 1
		used_mark(c, i, true)
		return buf
	}

	return nil
}

// The stream was opened and its record has been released.
stream_closed :: proc(c: ^Connection, id: u64) -> bool {
	return id < u64(1) << 62 && id >> 2 < c.opened[id & 3] && find_buf(c, id) == nil
}

// The record for a stream this endpoint may open, opening it if it is next.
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

	// The peer may have granted credit before the stream was opened.
	if buf == nil {
		buf = new_record(c, id)
		if buf == nil {
			return nil, .Capacity
		}
	}

	c.opened[id & 3] = next + 1
	return buf, .None
}

// Undoes open_local for a stream that then could not be used.
unopen :: proc(c: ^Connection, buf: ^Buf) {
	c.opened[buf.id & 3] -= 1
	release_record(c, buf)
}

// The record a frame from the peer refers to. A stream the peer opens also
// opens every lower stream of its kind, so each gets a record now and frames
// that arrive out of order find theirs. closed means the frame is stale.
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
		// STREAM_STATE_ERROR (RFC 9000 sections 19.4, 19.8).
		fail(c, "frame for an unopened local stream", 0x5)
		return nil, false, .Protocol
	}

	if index >= c.recv_streams[id >> 1 & 1] {
		// STREAM_LIMIT_ERROR (RFC 9000 section 4.6).
		fail(c, "stream limit", 0x4)
		return nil, false, .Flow_Control
	}

	if index - next >= u64(free_records(c)) {
		return nil, false, .Capacity
	}

	for i in next ..= index {
		buf = new_record(c, i << 2 | id & 3)
	}

	c.opened[id & 3] = index + 1
	return buf, false, .None
}

// A frame of parsed names a stream of the peer beyond the limit this endpoint
// advertised for its kind.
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

	// STOP_SENDING and MAX_STREAM_DATA address this endpoint's sending
	// side: for a stream of the peer only a bidirectional one has one (on a
	// unidirectional one they are a stream state error, not a limit).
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

// Releases every record whose stream is closed in both directions: all sent
// bytes and the FIN or RESET_STREAM acknowledged, and the received end handed
// to the application or abandoned by it with STOP_SENDING.
reap :: proc(c: ^Connection) {
	for i in 0 ..< c.reap_count {
		slot := c.reap_slots[i]
		c.reap_listed[slot] = false
		b := &c.bufs[slot]

		if !b.used {
			continue
		}

		if !reap_ready(c, b) {
			continue
		}

		local := b.id % 2 == u64(c.role)

		// Bytes the application never read still return their connection credit.
		if credit, _ := recovery_stream_release(&c.model, b.id); credit > 0 {
			c.max_data_dirty = true
		}

		// A closed peer stream makes room for one more of its kind, so the
		// peer always has the configured number available at once.
		if kind := b.id >> 1 & 1;
		   c.raise_stream_limits && !local && c.recv_streams[kind] < u64(1) << 60 {
			c.recv_streams[kind] += 1
			c.max_streams_dirty[kind] = true
			c.model.max_streams_recv = max(c.recv_streams[0], c.recv_streams[1])
		}

		win_clear(c, b, .Send)
		win_clear(c, b, .Recv)
		release_record(c, b)
	}

	c.reap_count = 0

	when ODIN_TEST {
		for slot in used_records(c) {
			assert(!reap_ready(c, &c.bufs[slot]), "a record ready to release was not marked")
		}
	}
}

// Lists the record for reap: its state changed in a way that may let it be
// released (a FIN or reset acknowledged, read or received, a STOP_SENDING
// asked, its sent bytes compacted away).
reap_mark :: proc(c: ^Connection, b: ^Buf) {
	slot := buf_index(c, b)

	if !c.reap_listed[slot] {
		assert(c.reap_count < CONNECTION_STREAMS)
		c.reap_listed[slot] = true
		c.reap_slots[c.reap_count] = u8(slot)
		c.reap_count += 1
	}
}

// Whether the record's stream is done on every side it has: its sending part
// acknowledged to the end or reset, its receiving part read to the end or
// reset, or stopped once complete.
reap_ready :: proc(c: ^Connection, b: ^Buf) -> bool {
	local := b.id % 2 == u64(c.role)
	uni := b.id & 2 != 0

	if !uni || local {
		if !(b.reset && b.reset_acked || b.fin && b.fin_acked && b.n == 0) {
			return false
		}
	}

	if !uni || !local {
		complete := b.recv_fin && b.recv_base + u64(b.recv_n) == b.recv_final

		if !(b.recv_reset && (b.reset_read || b.want_stop) ||
			   b.recv_fin && (b.fin_read || b.want_stop && complete)) {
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

// The end of the closing or draining period: three times the current PTO,
// the peer's max_ack_delay included (RFC 9000 section 10.2).
closing_deadline :: proc(c: ^Connection, now: i64) -> i64 {
	return three_ptos_after(c, now)
}

three_ptos_after :: proc(c: ^Connection, now: i64) -> i64 {
	pto := recovery_base_pto(&c.model, .Application)
	period := pto * 3 if pto <= max(i64) / 3 else max(i64)

	return recovery_saturating_add(now, period)
}

// Discards the previous generation's read keys once their period is over
// (RFC 9001 section 6.5).
previous_keys_tick :: proc(c: ^Connection, now: i64) {
	if c.hs.one_rtt_read.has_prev && c.previous_keys_until != 0 && now >= c.previous_keys_until {
		packet_keys_discard_previous(&c.hs.one_rtt_read)
		packet_generations_discard_previous(&c.ciphers.read_generations)
		c.previous_keys_until = 0
	}
}

// A datagram for a closing connection. The answers are rate-limited (RFC
// 9000 section 10.2.1): the 1st, 2nd, 4th, 8th, ... datagram since the
// close went out is answered, so a peer that keeps sending gets fewer.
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

// Writes the retained CONNECTION_CLOSE datagram again when an answer is
// owed. RFC 9000 section 10.2.1 allows the same packet, packet number
// included, to be sent again. A server that has not validated the
// client's address stays within the anti-amplification limit.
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
	return copy(dst, c.closing_packet[:c.closing_len]), true
}

// Clears the retained datagram. The bytes past closing_len are already zero,
// so only those it used are wiped: the buffer is as large as any datagram.
closing_end :: proc(c: ^Connection) {
	closing_wipe(c)
	c.closing_due = false
}

closing_wipe :: proc(c: ^Connection) {
	if c.closing_len > 0 {
		crypto.zero_explicit(&c.closing_packet, c.closing_len)
	}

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
			// A refusal discards every key; the CONNECTION_CLOSE that reports
			// it as CRYPTO_ERROR (RFC 9001 section 4.8) is sealed with the keys
			// held before the call.
			keys_before := c.hs
			defer crypto.zero_explicit(&keys_before, size_of(keys_before))
			he := handshake_accept_client_hello(
				&c.hs,
				c.shared,
				c.material.client_hello,
				c.material.server_hello,
				c.material.params,
			)
			if he != nil {
				c.hs = keys_before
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
			keys_before := c.hs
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
				c.hs = keys_before
				fail(c, "authenticate", tls.quic_crypto_error(ae))
				return .Handshake
			}

			one_rtt_ciphers_key(&c.ciphers, &c.hs)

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

	one_rtt_ciphers_key(&c.ciphers, &c.hs)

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

// Whether the stream window and the pool can take this frame. need carries the
// blocks earlier frames of the same packet already claimed. beyond_credit is
// set when the frame ends past the stream data limit this endpoint has
// granted, which no retransmission can do.
stream_fits_recv :: proc(
	c: ^Connection,
	f: Stream_Frame,
	need: ^int,
) -> (fits: bool, beyond_credit: bool) {
	if u64(len(f.data)) > max(u64) - f.offset {
		return false, false
	}

	buf := find_buf(c, f.id)
	base: u64
	if buf != nil {
		base = buf.recv_base
	}

	end := f.offset + u64(len(f.data))

	if end <= base || buf != nil && buf.recv_reset || stream_closed(c, f.id) {
		return true, false
	}

	// A send-only stream of this endpoint has no receive credit; receive_stream
	// refuses the frame as a stream state error.
	if !(f.id % 2 == u64(c.role) && f.id & 2 != 0) {
		// recv_credit is what read has released so far; MAX_STREAM_DATA
		// advertises it later, so the peer's limit is never above it.
		credit := c.model.max_stream_data_recv

		if buf != nil && buf.recv_credit != 0 {
			credit = buf.recv_credit
		}

		if end > credit {
			return false, true
		}
	}

	if end - base > u64(c.streams.window[.Recv]) {
		return false, false
	}

	need^ += win_missing(c, buf, .Recv, max(f.offset, base), end)
	return need^ <= pool_room(c, .Recv), false
}

apply_parsed :: proc(c: ^Connection, level: Encryption_Level, parsed: ^Parsed) -> Connection_Error {
	streams_walk: Parsed_Walk = ---
	walk_start(&streams_walk, parsed)

	for f in walk_streams(&streams_walk) {
		if e := receive_stream(c, f); e != .None {
			if c.reason == "" {
				c.reason = "receive stream"
			}

			if c.phase != .Failed && e != .Discarded {
				code: u64 = 0xa
				#partial switch e {
				case .Flow_Control:
					code = 0x3
				case .Capacity, .Allocation:
					code = 0x1
				}

				fail(c, c.reason, code)
			}

			return e
		}
	}

	if !early(c) && !c.migration.enabled && parsed.path_n > 0 {
		for i in 0 ..< parsed.path_n {
			frame := parsed.paths[i]

			if frame.response {
				continue
			}

			if path_response_push(&c.path_response_queue, &c.path_response_n, frame.token) {
				c.path_response_pending = true
				c.path_response_token = c.path_response_queue[0]
			}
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
				// CRYPTO_BUFFER_EXCEEDED, unexpected_message for a
				// message QUIC does not carry, PROTOCOL_VIOLATION for bytes
				// that change ones already received (RFC 9000 section 7.5).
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

		} else if c.hs.crypto[int(level)].released {
			// The handshake took this level's octets and its storage is the
			// caller's again: a peer retransmitting them (its Finished,
			// until HANDSHAKE_DONE reaches it) has them dropped, the packet
			// still acknowledged.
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
		// A stream this endpoint only sends on has no receive side to reset.
		if f.id % 2 == u64(c.role) && f.id & 2 != 0 {
			fail(c, "RESET_STREAM for a send-only stream", 0x5)
			return .Protocol
		}

		buf, closed, err := peer_record(c, f.id)

		if err != .None {
			// peer_record failed the connection with its own code already.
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

			// Every byte up to the FIN is already buffered ("Data Recvd"):
			// RFC 9000 section 3.2 leaves the choice to the receiver, and the
			// data is delivered, so an HTTP/3 client does not discard a
			// complete response (RFC 9114 section 4.1).
			if buf.recv_fin && buf.recv_base + u64(buf.recv_n) == buf.recv_final {
				continue
			}

			if e := recovery_stream_receive_reset(&c.model, f.id, f.final); e != .None {
				// A final size beyond the stream's credit is a flow control
				// error; one below the bytes received, or a changed one, is a
				// final size error (RFC 9000 section 4.5).
				credit := buf.recv_credit if buf.recv_credit != 0 else c.model.max_stream_data_recv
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

	blocked_walk: Parsed_Walk = ---
	walk_start(&blocked_walk, parsed)

	for id in walk_data_blocked(&blocked_walk) {
		// STREAM_DATA_BLOCKED names a receiving part: a stream this endpoint
		// only sends on has none (RFC 9000 section 19.13). For a stream of the
		// peer not seen yet it opens the stream, as STREAM would (section 3.2).
		if id >= u64(1) << 62 || id % 2 == u64(c.role) && id & 2 != 0 {
			fail(c, "STREAM_DATA_BLOCKED for a send-only stream", 0x5)
			return .Protocol
		}

		_, _, err := peer_record(c, id)

		if err == .Capacity {
			// Advisory: with no record free it is only dropped.
			continue
		}

		if err != .None {
			// peer_record failed the connection with its own code.
			return err
		}
	}

	stops_walk: Parsed_Walk = ---
	walk_start(&stops_walk, parsed)

	for f in walk_stops(&stops_walk) {
		// STOP_SENDING implicitly opens a bidirectional stream of the peer
		// (RFC 9000 section 3.2).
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
			// The sending part is in "Data Recvd", a terminal state (RFC
			// 9000 section 3.1): a RESET_STREAM is owed only from "Ready",
			// "Send" or "Data Sent" (section 3.5), and the stream the
			// application saw complete does not become a reset one.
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
		// Only a server sends NEW_TOKEN: PROTOCOL_VIOLATION (RFC 9000
		// section 19.7).
		fail(c, "NEW_TOKEN from a client")
		return .Protocol
	}

	if parsed.handshake_done {
		if c.role != .Client {
			// PROTOCOL_VIOLATION (RFC 9000 section 19.20).
			fail(c, "HANDSHAKE_DONE direction")
			return .Protocol
		}

		// The peer has authenticated the entire client flight. Stop pending
		// CRYPTO replay before discarding its packet space, otherwise a large
		// flight repeatedly returns Discarded and starves application output.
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

// The record of the sending part a MAX_STREAM_DATA or STOP_SENDING frame
// names. A frame for a bidirectional stream of the peer not seen yet opens it,
// as a STREAM frame would, within the advertised limit (RFC 9000 sections 3.2,
// 19.5, 19.10). A frame for a stream with no sending part here, or for a
// stream of this endpoint not yet opened, fails the connection with
// STREAM_STATE_ERROR. closed means the frame is stale.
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

	if !record_tx(c, { pn = pn, done = true }) {
		fail(c, "retention journal full", 0x1)
		return 0, .Failed
	}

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

// Sends one CONNECTION_CLOSE: a transport close (0x1c) carrying code, or an
// application close (0x1d) when application is set.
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

	frame: [32]u8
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
	// Kept for the closing state, which a failed connection enters too.
	closing_wipe(c)
	assert(n <= len(c.closing_packet))
	c.closing_len = copy(c.closing_packet[:], dst[:n])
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

// ack_delay_field is the ACK Delay field for a delay of micros microseconds,
// scaled down by our ack_delay_exponent, which we never advertise and so is
// the default (RFC 9000 sections 18.2 and 19.3).
ack_delay_field :: proc(micros: i64) -> u64 {
	if micros <= 0 {
		return 0
	}

	// 2^50 microseconds is decades: past it the value only has to stay a
	// varint.
	return u64(min(micros, i64(1) << 50)) >> K_ACK_DELAY_EXPONENT
}

// ack_delay_micros is a peer's ACK Delay field in microseconds, scaled up by
// the exponent it advertised.
ack_delay_micros :: proc(field, exponent: u64) -> i64 {
	if exponent > 20 {
		return 0
	}

	// Past 2^40 units the delay is longer than any max_ack_delay; the
	// receiver caps it once the handshake is confirmed.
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

	// The recovery model admits the packet first: one the congestion window,
	// the pacer or the anti-amplification limit holds back is never sealed,
	// a cost that grows with the datagram.
	sent := req
	sent.bytes = total
	// The model's encoding goes to dst, which the sealed packet then
	// overwrites.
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

	// The packet is sealed into dst. Its plaintext is content, padded with
	// zeros to plain_len in a copy only when it is shorter.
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

	sealed, serr := handshake_payload_seal(
		&c.hs,
		packet[header:],
		packet[:header],
		plaintext,
		level,
		full,
		ciphers = &c.ciphers,
	)
	// The plaintext, in the caller's frames or the padded copy, is wiped once
	// sealed: those buffers are the thread's, held on the heap.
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
		   ciphers = &c.ciphers,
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

	// After recovery_emit, so a key update this starts counts from the next
	// packet number.
	if level == .One_RTT {
		aead_packet_sealed(c)
	}

	_ = stream_off
	return total, .None
}

// Counts a 1-RTT packet sealed under the current write key. Halfway to the
// confidentiality limit it starts a key update, which the peer's
// acknowledgment of the last update must have allowed; a key still in use at
// the limit closes the connection with AEAD_LIMIT_REACHED (RFC 9001 section
// 6.6).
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

	// The CONNECTION_CLOSE still goes out under this key.
	if c.aead_sealed >= AEAD_CONFIDENTIALITY_LIMIT - 1 {
		fail(c, "AEAD confidentiality limit", AEAD_LIMIT_REACHED)
	}
}

// Counts a received packet that failed authentication, and reports whether
// that reached the integrity limit, which fails the connection with
// AEAD_LIMIT_REACHED (RFC 9001 section 6.6).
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

// Records free for streams that are open at the same time. A stream gives its
// record back once it is closed in both directions and acknowledged.
remaining_stream_records :: proc(c: ^Connection) -> int {
	if c == nil || !c.initialized {
		return 0
	}

	return min(free_records(c), free_stream_slots(&c.model))
}

// Admission is read-only. A closed ID reports Protocol; an ID that would skip
// the next stream of its kind reports Stream_Order.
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

// Read-only terminal deadline query for event loops that poll at/after expiry.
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

	// A closed stream has nothing left to stop.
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

	// The receive side may already have ended; then nothing else holds the record.
	b.want_stop = true
	b.stop_error = code
	c.stop_pending = true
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

	for &b in c.bufs {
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
		if !record_tx(c, { pn = pn, id = b.id, stop = true }) {
			fail(c, "stop retention", 0x1)
			return 0, .Failed, true
		}

		b.stop_sent = true
		b.stop_retry = false
		return n, .None, true
	}

	c.stop_pending = false

	return 0, .None, false
}

// In milliseconds, rounded down.
Timing_Stats :: struct {
	negotiated_timeout_ms:                           u64,
	effective_timeout_ms, remaining_ms, base_pto_ms: i64,
	expired:                                         bool,
}

// Transfer the wire driver's clock without restarting activity at TLS adoption.
// state counts its times in state.units_per_ms (milliseconds, as the wire
// driver does, or microseconds); the connection takes it in microseconds.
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

// Call only after successful datagram transmission; output preparation is not I/O.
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

	if !idle_expired(&c.idle, pto, now) {
		return false
	}

	clock := c.idle
	connection_destroy(c)
	c.idle = clock
	c.idle_expired = true
	c.idle_expiry_pto = pto
	c.initialized = true
	c.phase = .Closed
	c.reason = "idle timeout"
	return true
}

// RFC 9001 section 4.1.2: a server's handshake is confirmed once complete, a
// client's once HANDSHAKE_DONE arrived. 0-RTT is never confirmed.
connection_confirmed :: proc(c: ^Connection) -> bool {
	return c != nil && !early(c) && (c.role == .Server || c.seen_done)
}

reset_now :: proc() -> i64 {
	return time.to_unix_nanoseconds(turn_clock_wall()) / i64(time.Millisecond)
}

migration_release_local :: proc(c: ^Connection, entry: ^CID_Entry) {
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
	crypto.zero_explicit(&c.crypto_mem, size_of(c.crypto_mem))
	crypto.zero_explicit(&c.tx, size_of(c.tx))
	c.tx_end = 0
	c.tx_used = 0
	c.tx_order_lo = 0
	c.tx_order_n = 0
	crypto.zero_explicit(&c.material.shared, size_of(c.material.shared))
	c.stateless_reset = true
}

discard_reset :: proc(c: ^Connection, packet: []u8) -> Connection_Error {
	if observe_unrouted_reset(c, packet) {
		return .Stateless_Reset
	}

	return .Discarded
}

// Unknown CID prefixes are normal in stateless resets. Authentication is tried
// with copied read keys first: valid packets never trigger suffix matching and
// an unknown-CID key update must not change the live read generation.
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

// Shadow datagrams exist only so recovery_receive/emit can account for a real
// UDP length. They are not sent and they are not a second recovery model.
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

// Size recovery_emit would accept for req.bytes == 0, including the Initial floor.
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

	// A 2-byte length varint can push the Initial floor from 1200 to 1201.
	// Clamp to max_datagram and solve again. recovery_emit accepts 1200.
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

// already_received mirrors the recovery model's receive window without mutating it.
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

// Unprotected datagram of exactly len(dst) bytes. Destination CID is local.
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

Post_Handshake_State :: struct {
	send, receive:           [POST_HANDSHAKE_CAP]u8,
	acked, present:          [POST_HANDSHAKE_CAP]bool,
	send_base, receive_base: u64,
	send_n, send_off:        int,
	// send[:send_head] is acknowledged, and dropped once the rest is or when
	// queue_post_handshake needs its room (post_handshake_drop_head), so an
	// ACK does not move the bytes still in flight.
	send_head:               int,
	// The packets that carry these bytes, by packet number: entries
	// [packets_lo, packets_n) in the order post_handshake_pump sent them, so
	// an ACK range or a lost packet finds its entry by search. A retired
	// entry stays, inactive, until it is trimmed from the start or squeezed
	// out when the table fills.
	packets:                 [CONNECTION_PACKETS]Post_Handshake_Packet,
	packets_lo, packets_n:   int,
	// The stream offset of the next received message whose type is not
	// checked yet.
	checked:                 u64,
}

// Copies Application-level TLS handshake bytes. Capacity failure is atomic;
// accepted bytes remain owned until their containing packets are acknowledged.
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

	if len(bytes) > POST_HANDSHAKE_CAP - state.send_n {
		post_handshake_drop_head(state)
	}

	copy(state.send[state.send_n:], bytes)
	state.send_n += len(bytes)
	return .None
}

// Borrow until the next connection mutation. Consumption, never this query,
// advances the Application CRYPTO stream; retransmitted bytes are not
// redelivered. A message whose four-byte header is not yet whole is held back:
// post_handshake_check reads the type and length from the buffer, so nothing
// may consume part of a header before it is checked.
peek_post_handshake :: proc(c: ^Connection) -> []u8 {
	if c == nil || !c.initialized || c.cancelled {
		return nil
	}

	state := &c.post_handshake
	n := 0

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

post_handshake_clear :: proc(
	c: ^Connection,
) { crypto.zero_explicit(&c.post_handshake, size_of(c.post_handshake)) }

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

	start := int(off - state.receive_base)
	// Validate every overlap before changing any bytes.
	for b, i in rest {
		at := start + i

		if state.present[at] && state.receive[at] != b {
			return .Protocol
		}
	}

	for b, i in rest { at := start + i; state.receive[at] = b; state.present[at] = true }
	return post_handshake_check(c)
}

// The only TLS message QUIC carries after the handshake is a server's
// NewSessionTicket. A KeyUpdate is forbidden (RFC 9001 section 6) and so is
// post-handshake client authentication (section 4.4): any other message, or
// any message from a client, is .Handshake, which closes the connection
// with unexpected_message (0x010a). Each message is checked as soon as its
// type byte arrives, whether or not anything reads it.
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

// Takes the post-handshake CRYPTO bytes each ACK range acknowledges as
// delivered. The ranges are descending and disjoint (ack_range_add), so they
// are taken from the lowest up and each one's entries are found by a search
// from where the last range ended: a search per range and a step per entry,
// at most CONNECTION_PACKETS, however the peer splits its ranges.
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

			// The entry's bytes still held: a resent entry may overlap others.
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

// Drops the acknowledged bytes send[:send_head]: the bytes after them move
// to the front, and the room they leave is wiped.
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

// Sends again the post-handshake CRYPTO bytes of the packets the recovery
// model declared lost, lost: a search per packet (RFC 9000 section 13.3).
// Without this only a PTO would resend them.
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

// post_handshake_lost for every entry whose packet the model no longer
// holds, for when the lost packets are not known, a closed model (take_ack):
// post_handshake_ack already dropped the acknowledged ones, so such an
// entry's packet was lost.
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

// Moves the send position back to a lost entry's bytes and retires it.
post_handshake_resend :: proc(state: ^Post_Handshake_State, sent: ^Post_Handshake_Packet) {
	assert(sent.active)
	at := 0

	if sent.offset > state.send_base {
		at = int(min(sent.offset - state.send_base, u64(state.send_n)))
	}

	state.send_off = min(state.send_off, at)
	sent.active = false
}

// The first entry from at on whose packet number is at least pn, or
// packets_n.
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

// Starts the entries at the first active one.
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

// Whether an entry can be added: a full table squeezes out its inactive
// entries first.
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

// Adds an entry after the others, for a packet numbered after theirs, where
// post_handshake_room found room.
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
	// What post_handshake_ack found by its search, found by the scan of
	// every entry against every range that it replaced.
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

	// The active entries whose packet the model no longer holds, found by a
	// scan of the model: post_handshake_lost leaves none.
	post_handshake_unheld :: proc(c: ^Connection) -> int {
		count := 0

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

	// Retire lost journal entries; their bytes remain queued for PTO replay.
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
