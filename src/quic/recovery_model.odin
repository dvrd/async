// Deterministic QUIC transport model: loss recovery, congestion control, flow
// control and packet-number state. Every Connection runs on it, and the
// simulated link (tests/support/quic_sim) drives it in tests. Ticks are explicit
// and count microseconds (MICROS to the millisecond), so a round trip below a
// millisecond is measured. Storage is the
// caller's fixed packet and stream tables (at most 64 packets in each number
// space and 32 streams). Datagram bytes are not retained.

package quic

import "core:bytes"
import "core:mem"

K_PACKET_THRESHOLD :: 3
K_TIME_NUM :: 9
K_TIME_DEN :: 8
// A connection keeps time in microseconds: every now, timer and RTT of the
// recovery model, the idle timer and the paths. A smoothed RTT under a
// millisecond (a LAN, loopback) is then measured rather than read as 0, and
// the pacer releases packets by the microsecond. Durations in the protocol's
// own milliseconds (max_ack_delay, max_idle_timeout) are scaled by MICROS.
MICROS :: i64(1000)
K_GRANULARITY :: 1 * MICROS
K_INITIAL_RTT :: 333 * MICROS
K_PERSISTENT_CONGESTION_THRESHOLD :: 3
K_MAX_ACK_DELAY :: 25 * MICROS
// The ack_delay_exponent both sides use while neither advertises one (RFC 9000
// section 18.2): the ACK Delay field counts units of 8 microseconds.
K_ACK_DELAY_EXPONENT :: u64(3)
K_ANTI_AMPLIFICATION :: 3
K_MIN_INITIAL_DATAGRAM :: 1200
K_INITIAL_WINDOW_PACKETS :: 10
K_MINIMUM_WINDOW_PACKETS :: 2
K_INITIAL_WINDOW_BYTE_CAP :: 14720
K_MAX_PACKETS_PER_SPACE :: 64
#assert(K_MAX_PACKETS_PER_SPACE <= 1 << 8)
#assert(3 * K_MAX_PACKETS_PER_SPACE < 1 << 8)
K_MAX_STREAMS :: CONNECTION_STREAMS
STREAM_ACTIVE_WORDS :: (K_MAX_STREAMS + 63) / 64
// The largest UDP payload (RFC 9000 section 18.2, max_udp_payload_size): the
// most a datagram may carry, sent or received. Path MTU discovery (pmtu.odin)
// finds how much of it a path carries; on loopback that is nearly all of it.
K_MAX_DATAGRAM :: 65527
K_RECV_WINDOW :: 64

// Linux has no independent QUIC peer in this tree. The Darwin-vs-Linux gate
// must not treat a loopback of this model as that peer.
LINUX_PEER_UNSUPPORTED :: true

Recovery_Error :: enum {
	None,
	Invalid_State,
	Invalid_Input,
	Capacity,
	Allocation,
	Congestion_Limited,
	Flow_Control,
	Anti_Amplification,
	Datagram_Too_Small,
	Discarded,
	Closed,
	Protocol,
	Destination_Undersized,
	Overlap,
}

Recovery_Role :: enum u8 {
	Client,
	Server,
}

Space :: enum u8 {
	Initial,
	Handshake,
	Application,
}

Recovery_Send_State :: enum u8 {
	Empty,
	Send,
	Data_Sent,
	Reset_Sent,
	Data_Recvd,
	Reset_Recvd,
}

Recovery_Recv_State :: enum u8 {
	Empty,
	Recv,
	Size_Known,
	Data_Recvd,
	Reset_Recvd,
}

Recovery_Packet :: struct {
 path_epoch:u64, path:u32, ecn_mark:u8,
	active:        bool,
	number:        u64,
	sent_at:       i64,
	sent_bytes:    int,
	ack_eliciting: bool,
	in_flight:     bool,
	zero_rtt:      bool,
	stream_slot:   int,
	stream_bytes:  int,
	retires_reset: bool,
	// Some packet sent after this one was acknowledged, the earliest of
	// them at acked_after_at: a loss of this packet and a later loss sent
	// after that time do not form one persistent-congestion period (RFC
	// 9002 section 7.6.2).
	acked_after:    bool,
	acked_after_at: i64,
	// A path MTU probe (pmtu_send): its loss is no congestion signal.
	mtu_probe:      bool,
	// Sent to an address other than the active path's (off_network), a path
	// probe or response: its CE marks say nothing of the active path.
	off_network:    bool,
}

Recovery_Stream :: struct {
	active:                       bool,
	id:                           u64,
	send:                         Recovery_Send_State,
	recv:                         Recovery_Recv_State,
	max_send:                     u64,
	next_offset:                  u64,
	acked:                        u64,
	fin_sent:                     bool,
	recv_max:                     u64,
	recv_got:                     u64,
	recv_final:                   u64,
	recv_fin:                     bool,
	retained:                     int,
	send_retained, recv_retained: int,
	recv_highest:                 u64,
	fin_acked:                    bool,
	externally_owned:             bool,
	// The packets held whose stream_slot is this stream's: it is not
	// released while one is in flight (maybe_free_stream). At most the three
	// spaces' tables, in the padding after the flags.
	packets:                      u8,
	// Absolute receive bytes released by the local application. Directional
	// retention stays separate when both halves of a bidi stream are live.
	consumed:                     u64,
}

Recovery_Space_State :: struct {
	discarded:             bool,
	next_send:             u64,
	largest_acked:         u64,
	has_largest_acked:     bool,
	largest_recv:          u64,
	has_largest_recv:      bool,
	// When largest_recv arrived: an ACK reports the time since then as its
	// ACK Delay (RFC 9000 section 19.3).
	largest_recv_at:       i64,
	has_largest_recv_at:   bool,
	last_ack_eliciting_at: i64,
	ack_eliciting_flight:  int,
	loss_at:               i64,
	has_loss_at:           bool,
	recv_base:             u64,
	recv_bits:             u64,
	has_recv:              bool,
	// The first packet number of the current path epoch: numbers rise
	// across migrations, so one below it was sent before the change of
	// network (recovery_migrate_path). A port-only rebind keeps the epoch and
	// its congestion state, and so the packets it numbered.
	path_first:            u64,
}

// Noncopyable after init: packet and stream slices borrow caller storage.
Recovery :: struct {
 path_epoch:u64,
	initialized:              bool,
	role:                     Recovery_Role,
	local_cid, peer_cid:      [20]u8,
	local_cid_len:            int,
	peer_cid_len:             int,
	max_datagram_size:        int,
	granularity:              i64,
	max_ack_delay:            i64,
	// The peer's ack_delay_exponent, which scales the ACK Delay it sends.
	peer_ack_delay_exponent:  u64,
	packets:                  [3][]Recovery_Packet,
	// The slots of each space's packets held, by number: recovery_emit
	// appends, since every packet is numbered after the last, and
	// retire_packet removes. An ACK range finds its packets by search, not by
	// a scan of the table (Packet_Walk).
	order_slot:               [3][K_MAX_PACKETS_PER_SPACE]u8,
	order_n:                  [3]int,
	streams:                  []Recovery_Stream,
	// Each active stream's slot in streams by id (find_stream).
	stream_index:             Id_Index,
	// A bit for each active stream of streams, which alloc_stream takes the
	// first free one by (nginx pops a free list; a scan of the streams looked
	// at each in turn).
	stream_active:            [STREAM_ACTIVE_WORDS]u64,
	spaces:                   [3]Recovery_Space_State,
	latest_rtt:               i64,
	smoothed_rtt:             i64,
	rttvar:                   i64,
	min_rtt:                  i64,
	first_rtt_sample:         i64,
	has_first_rtt:            bool,
	handshake_confirmed:      bool,
	handshake_armed:          bool,
	peer_validated_us:        bool,
	pto_count:                int,
	// Packets larger than K_MIN_INITIAL_DATAGRAM, path MTU probes aside,
	// declared lost since one of them was last acknowledged: the path MTU
	// black-hole signal (pmtu_black_hole, RFC 8899 section 4.3).
	oversize_lost:            int,
	// The latest time an event procedure was handed, and the time of the last
	// event at which RFC 9002 calls SetLossDetectionTimer (a packet sent in
	// flight, an ACK that acknowledged packets, a timeout handled, keys
	// discarded, the handshake armed). The anti-deadlock timer runs from that
	// event (RFC 9002 section 6.2.2.1, Appendix A.8), not from the query.
	clock:                    i64,
	timer_anchor:             i64,
	has_timer_anchor:         bool,
	congestion_window:        int,
	bytes_in_flight:          int,
	// The pacer (RFC 9002 section 7.7): a token bucket of bytes that holds at
	// most the initial window, so no burst is larger, and refills at 5/4 of
	// the congestion window per smoothed RTT. pacer_at is when it was last
	// refilled (-1 before the first packet); pacer_blocked is set while a
	// packet waits for it, and pacer_need is how many tokens it waits for:
	// the packet itself, or a batch of the packets ready (pacer_batch).
	pacer_tokens:             int,
	pacer_at:                 i64,
	pacer_blocked:            bool,
	pacer_need:               int,
	pacer_urgent:             bool,
	// pacer_need is a path MTU probe's, which waits for a full bucket
	// (recovery_mtu_probe_wait): a packet the pacer holds takes the wait over
	// with its own need.
	pacer_probe:              bool,
	ssthresh:                 i64,
	in_recovery:              bool,
	// Congestion events the peer's ECN-CE counts started (RFC 9002 section
	// 7.1). Losses start events too; these are not counted here.
	ecn_congestion_events:    int,
	recovery_start:           i64,
	// Each space's first packet number sent after recovery_start (RFC 9002
	// Appendix B.6: a packet sent at recovery_start itself is sent during the
	// period). RECOVERY_FIRST_UNSET until recovery_emit numbers one: every
	// number then counts as sent during the period.
	recovery_first:           [3]u64,
	app_limited:              bool,
	flow_limited:             bool,
	max_data:                 u64,
	data_sent:                u64,
	recv_max_data:            u64,
	recv_data:                u64,
	max_streams_send:         u64,
	max_streams_recv:         u64,
	max_stream_data_send:     u64,
	max_stream_data_recv:     u64,
	next_send_stream:         u64,
	next_recv_stream:         u64,
	path:                     u32,
	has_path:                 bool,
	address_validated:        bool,
	path_received, path_sent: int,
	closed:                   bool,
	retained:                 int,
	live_packets:             int,
	live_streams:             int,
	peak_packets:             int,
	peak_streams:             int,
	peak_retained:            int,
	allocation_failures:      int,
	ecn_ce:                   [3]u64,
	ack_pending:              [3]bool,
	// Set by a sender while it emits a packet to an address other than the
	// active path's; recovery_emit marks the packet so (Recovery_Packet).
	off_network:              bool,
}

RECOVERY_FIRST_UNSET :: max(u64)

Recovery_Limits :: struct {
	max_data, max_stream_data, max_streams:                u64,
	recv_max_data, recv_max_stream_data, recv_max_streams: u64,
}

Recovery_Stats :: struct {
	live_packets, live_streams, retained:          int,
	peak_packets, peak_streams, peak_retained:     int,
	bytes_in_flight, congestion_window:            int,
	path_received, path_sent:                      int,
	address_validated, closed:                     bool,
	pto_count:                                     int,
	app_limited, in_recovery, handshake_confirmed: bool,
	smoothed_rtt, rttvar, latest_rtt:              i64,
}

Recovery_Emit :: struct {
	space:               Space,
	bytes:               int,
	probe:               bool,
	zero_rtt:            bool,
	more_data:           bool,
	ping:                bool,
	padding:             bool,
	attach_ack:          bool,
	ack_largest:         u64,
	ack_smallest:        u64,
	ack_delay:           i64,
	ack_ecn:             bool,
	ack_ecn_ce:          u64,
	stream:              bool,
	stream_id:           u64,
	stream_len:          int,
	fin:                 bool,
	reset:               bool,
	reset_final:         u64,
	stop_sending:        bool,
	// The packet carries a frame the peer may be waiting on (flow control
	// credit, HANDSHAKE_DONE, PATH_RESPONSE, NEW_CONNECTION_ID): held by the
	// pacer, it waits only for its own tokens, never for a batch.
	urgent:              bool,
	max_data:            bool,
	max_data_value:      u64,
	connection_close:    bool,
	handshake_confirmed: bool,
	// A path MTU probe (pmtu_send): sent only once recovery_mtu_probe_ready
	// allows it, so the pacer does not hold it back, though it takes its
	// tokens.
	mtu_probe:           bool,
}

Recovery_Timer_Kind :: enum u8 {
	None,
	Loss,
	Probe,
	Anti_Deadlock_Initial,
	Anti_Deadlock_Handshake,
	// The pacer holds a packet back (RFC 9002 section 7.7): nothing is lost
	// or probed, the connection only sends again.
	Pacing,
}

Recovery_Timer :: struct {
	armed: bool,
	at:    i64,
	space: Space,
	kind:  Recovery_Timer_Kind,
}

recovery_init :: proc(
	m: ^Recovery,
	role: Recovery_Role,
	local_cid, peer_cid: []u8,
	initial_packets, handshake_packets, application_packets: []Recovery_Packet,
	streams: []Recovery_Stream,
	max_datagram_size: int,
) -> Recovery_Error {
	if m == nil || m.initialized {
		return .Invalid_State
	}

	if len(local_cid) > 20 { return .Invalid_Input }
	if len(peer_cid) > 20 { return .Invalid_Input }
	if max_datagram_size < K_MIN_INITIAL_DATAGRAM { return .Invalid_Input }
	if max_datagram_size > K_MAX_DATAGRAM { return .Invalid_Input }
	if len(initial_packets) == 0 { return .Capacity }
	if len(initial_packets) > K_MAX_PACKETS_PER_SPACE { return .Capacity }
	if len(handshake_packets) == 0 { return .Capacity }
	if len(handshake_packets) > K_MAX_PACKETS_PER_SPACE { return .Capacity }
	if len(application_packets) == 0 { return .Capacity }
	if len(application_packets) > K_MAX_PACKETS_PER_SPACE { return .Capacity }
	if len(streams) > K_MAX_STREAMS { return .Capacity }

	owner := (cast([^]u8)m)[:size_of(Recovery)]
	tables := [4][]u8 {
		mem.slice_to_bytes(initial_packets),
		mem.slice_to_bytes(handshake_packets),
		mem.slice_to_bytes(application_packets),
		mem.slice_to_bytes(streams),
	}

	for t, i in tables {
		if bytes.alias(owner, t) {
			return .Overlap
		}

		for u in tables[i + 1:] {
			if bytes.alias(t, u) {
				return .Overlap
			}
		}
	}

	for &p in initial_packets {p = {}; p.stream_slot = -1}
	for &p in handshake_packets {p = {}; p.stream_slot = -1}
	for &p in application_packets {p = {}; p.stream_slot = -1}
	for &s in streams {s = {}}
	cwnd := initial_window(max_datagram_size)

	if cwnd <= 0 {
		return .Invalid_Input
	}

	m^ = {
		initialized       = true,
		role              = role,
		local_cid_len     = len(local_cid),
		peer_cid_len      = len(peer_cid),
		max_datagram_size = max_datagram_size,
		granularity       = K_GRANULARITY,
		max_ack_delay     = K_MAX_ACK_DELAY,
		smoothed_rtt      = K_INITIAL_RTT,
		rttvar            = K_INITIAL_RTT / 2,
		ssthresh          = -1,
		congestion_window = cwnd,
		pacer_tokens      = cwnd,
		pacer_at          = -1,
		next_send_stream  = 0 if role == .Client else 1,
		next_recv_stream  = 1 if role == .Client else 0,
	}

	m.peer_ack_delay_exponent = K_ACK_DELAY_EXPONENT
	copy(m.local_cid[:], local_cid)
	copy(m.peer_cid[:], peer_cid)
	m.packets[0] = initial_packets
	m.packets[1] = handshake_packets
	m.packets[2] = application_packets
	m.streams = streams
	// No stream is active: every one was zeroed above. The model was zeroed
	// whole too; the mask is cleared here as well, beside the streams it
	// describes, so alloc_stream's first take is right whatever came before.
	m.stream_active = {}
	id_index_clear(&m.stream_index)
	return .None
}

recovery_destroy :: proc(m: ^Recovery) {
	if m == nil {
		return
	}

	if m.initialized {
		release_all(m)
	}

	m^ = {}
}

when ODIN_TEST {
	recovery_inject_allocation_failure :: proc(m: ^Recovery, count: int) -> Recovery_Error {
		if m == nil || !m.initialized || count < 0 {
			return .Invalid_State
		}

		if count > max(int) - m.allocation_failures {
			return .Invalid_Input
		}

		m.allocation_failures += count
		return .None
	}
}

recovery_stats :: proc(m: ^Recovery) -> Recovery_Stats {
	return {
		live_packets = m.live_packets,
		live_streams = m.live_streams,
		retained = m.retained,
		peak_packets = m.peak_packets,
		peak_streams = m.peak_streams,
		peak_retained = m.peak_retained,
		bytes_in_flight = m.bytes_in_flight,
		congestion_window = m.congestion_window,
		path_received = m.path_received,
		path_sent = m.path_sent,
		address_validated = m.address_validated,
		closed = m.closed,
		pto_count = m.pto_count,
		app_limited = m.app_limited,
		in_recovery = m.in_recovery,
		handshake_confirmed = m.handshake_confirmed,
		smoothed_rtt = m.smoothed_rtt,
		rttvar = m.rttvar,
		latest_rtt = m.latest_rtt,
	}
}

recovery_audit :: proc(m: ^Recovery) -> bool {
	if m == nil || !m.initialized {
		return false
	}

	if m.retained < 0 || m.live_packets < 0 || m.live_streams < 0 || m.bytes_in_flight < 0 {
		return false
	}

	if m.peak_packets < m.live_packets { return false }
	if m.peak_streams < m.live_streams { return false }
	if m.peak_retained < m.retained { return false }

	if m.live_packets > K_MAX_PACKETS_PER_SPACE * 3 || m.live_streams > len(m.streams) {
		return false
	}

	live, retained, streams := 0, 0, 0

	for space in 0 ..< 3 {
		if len(m.packets[space]) > K_MAX_PACKETS_PER_SPACE || !packet_order_valid(m, space) {
			return false
		}

		for p in m.packets[space] {
			if p.active {
				live += 1
				if p.sent_bytes < 0 || p.stream_bytes < 0 || p.stream_slot < -1 {
					return false
				}
			}
		}
	}

	for s in m.streams {
		if s.active {
			streams += 1
			if s.retained < 0 {
				return false
			}

			retained += s.retained
		}
	}

	return live == m.live_packets && streams == m.live_streams && retained == m.retained
}

// RFC 9002 §7.2. min(10 * max_datagram_size, max(14720, 2 * max_datagram_size)).
initial_window :: proc(max_datagram_size: int) -> int {
	if max_datagram_size <= 0 || max_datagram_size > max(int) / K_INITIAL_WINDOW_PACKETS {
		return 0
	}

	ten := K_INITIAL_WINDOW_PACKETS * max_datagram_size
	twice := K_MINIMUM_WINDOW_PACKETS * max_datagram_size
	limit := K_INITIAL_WINDOW_BYTE_CAP

	if twice > limit {
		limit = twice
	}

	if ten < limit {
		return ten
	}

	return limit
}

minimum_window :: proc(max_datagram_size: int) -> int {
	if max_datagram_size <= 0 || max_datagram_size > max(int) / K_MINIMUM_WINDOW_PACKETS {
		return 0
	}

	return K_MINIMUM_WINDOW_PACKETS * max_datagram_size
}

// Pseudocode order: rttvar = kInitialRtt/2, then smoothed + max(4*rttvar, 1ms):
// 999 ms, which the RFC text calls "1 second".
initial_handshake_pto :: proc() -> i64 {
	rttvar := K_INITIAL_RTT / 2
	varied := 4 * rttvar

	if varied < K_GRANULARITY {
		varied = K_GRANULARITY
	}

	return K_INITIAL_RTT + varied
}

// RFC 9002 §7.6.3 published arithmetic, in the example's own time units.
persistent_congestion_example :: proc() -> (period, duration: int, persistent: bool) {
	period = 8 - 1
	duration = 2 * K_PERSISTENT_CONGESTION_THRESHOLD
	persistent = period > duration
	return
}

recovery_self_check :: proc() -> bool {
	n, trunc, err := pn_wire_length(0xac5c02, true, 0xabe8b3)

	if err != .None || n != 2 || trunc != 0x5c02 {
		return false
	}

	n, trunc, err = pn_wire_length(0xace8fe, true, 0xabe8b3)
	if err != .None || n != 3 || trunc != 0xace8fe {
		return false
	}

	full, ok := pn_decode(true, 0xa82f30ea, 0x9b32, 16)

	if !ok || full != 0xa82f9b32 {
		return false
	}

	if initial_window(1200) != 12000 { return false }
	if minimum_window(1200) != 2400 { return false }
	if initial_window(2000) != 14720 { return false }

	period, duration, persistent := persistent_congestion_example()

	if period != 7 || duration != 6 || !persistent || initial_handshake_pto() != 999 * MICROS {
		return false
	}

	return(
		K_PACKET_THRESHOLD == 3 &&
		K_MAX_ACK_DELAY == 25 * MICROS &&
		K_ANTI_AMPLIFICATION == 3 &&
		LINUX_PEER_UNSUPPORTED \
	)
}

// peer_compared is always false: Linux is unsupported and this process is not a peer.
// harness_ok is false only when the local RFC vectors do not match.
darwin_vs_linux_gate :: proc() -> (peer_compared, harness_ok: bool) {
	peer_compared = false
	harness_ok = recovery_self_check()
	return
}

// A validated change of network starts a new congestion epoch. Retained packets
// and packet numbers survive, but old-path ACK/loss cannot tune the new path.
recovery_migrate_path :: proc(m: ^Recovery, now: i64) {
	if m == nil || !m.initialized {
		return
	}

	observe_time(m, now)
	m.path_epoch += 1

	for &sp in m.spaces {
		sp.path_first = sp.next_send
	}

	m.bytes_in_flight = 0
	m.congestion_window = initial_window(m.max_datagram_size)
	m.ssthresh = -1
	m.latest_rtt = 0
	m.smoothed_rtt = K_INITIAL_RTT
	m.rttvar = K_INITIAL_RTT / 2
	m.min_rtt = 0
	m.has_first_rtt = false
	m.first_rtt_sample = now
	m.in_recovery = false
	m.recovery_start = 0
	m.pto_count = 0
}

// Apply an increase of the peer's validated ECN-CE count, reported by an ACK
// of space whose Largest Acknowledged is largest. Whether it started a
// congestion event (on_ecn_congestion).
recovery_ecn_congestion :: proc(m: ^Recovery, now: i64, space: int, largest: u64) -> bool {
	return m != nil && m.initialized && on_ecn_congestion(m, now, space, largest)
}

// The smallest n with 2^n >= v; 0 for v <= 1.
ceil_log2 :: proc(v: u64) -> int {
	n := 0

	for n < 64 && u64(1) << uint(n) < v {
		n += 1
	}

	return n
}

// RFC 9000 Appendix A.2. Truncation keeps the least significant nbytes.
pn_wire_length :: proc(
	full_pn: u64,
	has_largest_acked: bool,
	largest_acked: u64,
) -> (nbytes: int, truncated: u64, err: Recovery_Error) {
	if full_pn >= u64(1) << 62 {
		return 0, 0, .Invalid_Input
	}

	unacked: u64
	if !has_largest_acked {
		unacked = full_pn + 1
	} else if full_pn <= largest_acked || largest_acked >= u64(1) << 62 {
		return 0, 0, .Invalid_Input
	} else {
		unacked = full_pn - largest_acked
	}

	// RFC 9000 A.2 takes the exact logarithm, so the bits round up: the
	// encoding must span more than twice the unacknowledged range (section
	// 17.1), and one bit too few lets the peer decode another packet number.
	min_bits := ceil_log2(unacked) + 1
	nbytes = (min_bits + 7) / 8
	if nbytes < 1 {
		nbytes = 1
	}

	if nbytes > 4 {
		return 0, 0, .Invalid_Input
	}

	truncated = full_pn & ((u64(1) << uint(nbytes * 8)) - 1)
	return nbytes, truncated, .None
}

// RFC 9000 Appendix A.3. has_largest false means no packet has been processed
// (expected number 0). Time 0 and "no sample" are not overloaded onto one sentinel.
pn_decode :: proc(has_largest: bool, largest, truncated: u64, pn_nbits: int) -> (u64, bool) {
	if pn_nbits != 8 && pn_nbits != 16 && pn_nbits != 24 && pn_nbits != 32 {
		return 0, false
	}

	pn_win := u64(1) << uint(pn_nbits)

	if truncated >= pn_win {
		return 0, false
	}

	expected: u64
	if has_largest {
		if largest >= (u64(1) << 62) - 1 {
			return 0, false
		}

		expected = largest + 1
	}

	pn_hwin := pn_win / 2
	pn_mask := pn_win - 1
	candidate := (expected & ~pn_mask) | truncated
	limit := (u64(1) << 62) - pn_win

	if expected >= pn_hwin && candidate <= expected - pn_hwin && candidate < limit {
		candidate += pn_win
	} else if expected <= max(u64) - pn_hwin &&
	          candidate > expected + pn_hwin &&
	          candidate >= pn_win {
		candidate -= pn_win
	}

	if candidate >= u64(1) << 62 {
		return 0, false
	}

	return candidate, true
}

// Rejection abandons only pre-confirmation Application packets, preserving the
// shared packet-number sequence and caller-owned stream offset accounting.
recovery_reject_early_packets :: proc(model: ^Recovery) -> Recovery_Error {
	if model == nil || !model.initialized {
		return .Invalid_State
	}

	for i in 0 ..< len(model.packets[int(Space.Application)]) {
		if model.packets[int(Space.Application)][i].active {
			retire_packet(model, int(Space.Application), i)
		}
	}

	model.spaces[int(Space.Application)].has_loss_at = false
	model.spaces[int(Space.Application)].ack_eliciting_flight = 0
	model.pto_count = 0
	rearm_timer(model)
	return .None
}

// Use the same variance/ACK-delay/backoff policy as recovery, with saturating
// arithmetic, when retaining server early keys for reordered packets.
recovery_early_key_discard_at :: proc(model: ^Recovery, now: i64) -> i64 {
	duration := pto_duration(model, .Application)

	return recovery_saturating_add(
		now,
		recovery_saturating_add(duration, recovery_saturating_add(duration, duration)),
	)
}
