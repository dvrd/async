package quic

import "core:bytes"
import "core:mem"

K_PACKET_THRESHOLD :: 3
K_TIME_NUM :: 9
K_TIME_DEN :: 8
MICROS :: i64(1000)
K_GRANULARITY :: 1 * MICROS
K_INITIAL_RTT :: 333 * MICROS
K_PERSISTENT_CONGESTION_THRESHOLD :: 3
K_MAX_ACK_DELAY :: 25 * MICROS
K_ACK_DELAY_EXPONENT :: u64(3)
K_ANTI_AMPLIFICATION :: 3
K_MIN_INITIAL_DATAGRAM :: 1200
K_INITIAL_WINDOW_PACKETS :: 10
K_MINIMUM_WINDOW_PACKETS :: 2
K_INITIAL_WINDOW_BYTE_CAP :: 14720
K_MAX_PACKETS_PER_SPACE :: 64
#assert(K_MAX_PACKETS_PER_SPACE <= 64)
#assert(K_MAX_PACKETS_PER_SPACE <= 1 << 8)
#assert(3 * K_MAX_PACKETS_PER_SPACE < 1 << 8)
K_MAX_STREAMS :: CONNECTION_STREAMS
STREAM_ACTIVE_WORDS :: (K_MAX_STREAMS + 63) / 64
K_MAX_DATAGRAM :: 65527
K_RECV_WINDOW :: 64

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
	path_epoch:    u64,
	path:          u32,
	ecn_mark:      u8,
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
	acked_after:    bool,
	acked_after_at: i64,
	mtu_probe:      bool,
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
	packets:                      u8,
	consumed:                     u64,
}

Recovery_Space_State :: struct {
	discarded:             bool,
	next_send:             u64,
	largest_acked:         u64,
	has_largest_acked:     bool,
	acked_eliciting_end:   u64,
	largest_recv:          u64,
	has_largest_recv:      bool,
	largest_recv_at:       i64,
	has_largest_recv_at:   bool,
	last_ack_eliciting_at: i64,
	ack_eliciting_flight:  int,
	loss_at:               i64,
	has_loss_at:           bool,
	recv_base:             u64,
	recv_bits:             u64,
	has_recv:              bool,
	path_first:            u64,
}

Recovery :: struct {
	path_epoch:               u64,
	initialized:              bool,
	role:                     Recovery_Role,
	local_cid, peer_cid:      [20]u8,
	local_cid_len:            int,
	peer_cid_len:             int,
	max_datagram_size:        int,
	granularity:              i64,
	max_ack_delay:            i64,
	peer_ack_delay_exponent:  u64,
	packets:                  [3][]Recovery_Packet,
	order_slot:               [3][K_MAX_PACKETS_PER_SPACE]u8,
	order_n:                  [3]int,
	streams:                  []Recovery_Stream,
	streams_extension:        []Recovery_Stream,
	streams_limit:            int,
	extend:                   proc(m: ^Recovery) -> bool,
	packets_take:             proc(m: ^Recovery) -> bool,
	stream_index:             Id_Index,
	stream_active:            [STREAM_ACTIVE_WORDS]u64,
	packet_active:            [3]u64,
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
	oversize_lost:            int,
	clock:                    i64,
	timer_anchor:             i64,
	has_timer_anchor:         bool,
	congestion_window:        int,
	bytes_in_flight:          int,
	pacer_tokens:             int,
	pacer_at:                 i64,
	pacer_blocked:            bool,
	pacer_need:               int,
	pacer_urgent:             bool,
	pacer_probe:              bool,
	ssthresh:                 i64,
	in_recovery:              bool,
	ecn_congestion_events:    int,
	recovery_start:           i64,
	recovery_first:           [3]u64,
	app_limited:              bool,
	flow_limited:             bool,
	max_data:                 u64,
	data_sent:                u64,
	recv_max_data:            u64,
	recv_withheld:            u64,
	recv_data:                u64,
	max_streams_send:         u64,
	max_streams_recv:         u64,
	max_stream_data_send:     u64,
	max_stream_data_recv:     u64,
	max_uni_stream_data_recv: u64,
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
	off_network:              bool,
}

RECOVERY_FIRST_UNSET :: max(u64)

Recovery_Limits :: struct {
	max_data, max_stream_data, max_streams:                u64,
	recv_max_data, recv_max_stream_data, recv_max_streams: u64,
	recv_max_uni_stream_data:                              u64,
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
	urgent:              bool,
	caller_writes:       bool,
	max_data:            bool,
	max_data_value:      u64,
	connection_close:    bool,
	handshake_confirmed: bool,
	mtu_probe:           bool,
}

Recovery_Timer_Kind :: enum u8 {
	None,
	Loss,
	Probe,
	Anti_Deadlock_Initial,
	Anti_Deadlock_Handshake,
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
	m.streams_extension = nil
	m.streams_limit = len(streams)
	m.stream_active = {}
	m.packet_active = {}
	id_index_clear(&m.stream_index)
	return .None
}

stream_slots :: #force_inline proc(m: ^Recovery) -> int {
	return len(m.streams) + len(m.streams_extension)
}

stream_at :: #force_inline proc(m: ^Recovery, slot: int) -> ^Recovery_Stream {
	if slot < len(m.streams) {
		return &m.streams[slot]
	}

	return &m.streams_extension[slot - len(m.streams)]
}

stream_slot_of :: proc(m: ^Recovery, s: ^Recovery_Stream) -> int {
	at := uintptr(s)
	resident := uintptr(raw_data(m.streams))

	if at >= resident && at < resident + uintptr(len(m.streams) * size_of(Recovery_Stream)) {
		return int((at - resident) / size_of(Recovery_Stream))
	}

	extension := uintptr(raw_data(m.streams_extension))
	assert(at >= extension)
	slot := int((at - extension) / size_of(Recovery_Stream))
	assert(slot < len(m.streams_extension))

	return len(m.streams) + slot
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

	if m.live_packets > K_MAX_PACKETS_PER_SPACE * 3 || m.live_streams > stream_slots(m) {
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

	for slot in 0 ..< stream_slots(m) {
		if s := stream_at(m, slot); s.active {
			streams += 1
			if s.retained < 0 {
				return false
			}

			retained += s.retained
		}
	}

	return live == m.live_packets && streams == m.live_streams && retained == m.retained
}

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

initial_handshake_pto :: proc() -> i64 {
	rttvar := K_INITIAL_RTT / 2
	varied := 4 * rttvar

	if varied < K_GRANULARITY {
		varied = K_GRANULARITY
	}

	return K_INITIAL_RTT + varied
}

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

darwin_vs_linux_gate :: proc() -> (peer_compared, harness_ok: bool) {
	peer_compared = false
	harness_ok = recovery_self_check()
	return
}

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

recovery_ecn_congestion :: proc(m: ^Recovery, now: i64, space: int, largest: u64) -> bool {
	return m != nil && m.initialized && on_ecn_congestion(m, now, space, largest)
}

ceil_log2 :: proc(v: u64) -> int {
	n := 0

	for n < 64 && u64(1) << uint(n) < v {
		n += 1
	}

	return n
}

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

recovery_early_key_discard_at :: proc(model: ^Recovery, now: i64) -> i64 {
	duration := pto_duration(model, .Application)

	return recovery_saturating_add(
		now,
		recovery_saturating_add(duration, recovery_saturating_add(duration, duration)),
	)
}
