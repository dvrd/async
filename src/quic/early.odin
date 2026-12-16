package quic

import "core:crypto"
import "core:mem"
import "core:net"

Early_State :: struct {
	active, confirmed, accepted, pumping: bool,
	first_pn, rejected_end:               u64,
	original:                             [CID_CAP]u8,
	original_n:                           int,
	retire_at:                            i64,
	incoming, endpoint:                   net.Endpoint,
	controls:                             [EARLY_CONTROL_CAP]Early_Control,
	control_n:                            int,
}

early :: proc(c: ^Connection) -> bool {
	return c != nil && c.initialized && c.early_state.active && !c.early_state.confirmed
}

// Copies only early keys; the wire TLS driver continues to own its independent
// handshake. Provisional transport bytes/stream state move nowhere on confirm.
adopt_early :: proc(
	c: ^Connection,
	owner: ^Handshake,
	cfg: Adopt_Config,
	original_destination_id: []u8 = nil,
) -> Connection_Error {
	if c == nil { return .Invalid }
	if owner == nil { return .Invalid }
	if owner.failed { return .Invalid }
	if !owner.have_zero_rtt { return .Invalid }
	if owner.role != cfg.role { return .Invalid }
	if len(original_destination_id) > CID_CAP { return .Invalid }
	if cfg.role == .Client && !owner.zero_rtt_write.initialized { return .Invalid }
	if cfg.role == .Server && !owner.zero_rtt_read.initialized { return .Invalid }

	provisional := Handshake {
		role                = cfg.role,
		have_one_rtt        = true,
		handshake_complete  = true,
		peer_authenticated  = true,
		have_zero_rtt       = true,
		zero_rtt_write      = owner.zero_rtt_write,
		zero_rtt_read       = owner.zero_rtt_read,
		handshake_discarded = true,
	}

	e := adopt_established(c, &provisional, cfg)

	if e != .None {
		handshake_fail(&provisional)
		return e
	}

	c.early_state = {
		active     = true,
		first_pn   = cfg.next_send_pn,
		original_n = len(original_destination_id),
	}

	copy(c.early_state.original[:], original_destination_id)
	c.authed = false
	c.done_sent = true
	c.seen_done = false
	return .None
}

early_update_peer_id :: proc(c: ^Connection, id: []u8) -> Connection_Error {
	if !early(c) || len(id) > CID_CAP {
		return .Invalid
	}

	c.peer_cid = {}
	copy(c.peer_cid[:], id)
	c.peer_cid_len = len(id)
	c.model.peer_cid = {}
	copy(c.model.peer_cid[:], id)
	c.model.peer_cid_len = len(id)
	return .None
}

// accepted=false preserves client bytes for normal 1RTT retransmission at
// the same STREAM offsets. Packet numbers never reset, including after Retry.
confirm_early :: proc(
	c: ^Connection,
	owner: ^Handshake,
	cfg: Adopt_Config,
	accepted: bool,
	now: i64,
	endpoint: net.Endpoint = {},
) -> Connection_Error {
	if !early(c) { return .Invalid }
	if owner == nil { return .Invalid }
	if owner.failed { return .Invalid }
	if !owner.have_one_rtt { return .Invalid }
	if !owner.handshake_complete { return .Invalid }
	if !owner.peer_authenticated { return .Invalid }
	if owner.role != c.role { return .Invalid }
	if now < 0 { return .Invalid }

	if len(cfg.local_cid) > CID_CAP { return .Invalid }
	if len(cfg.peer_cid) > CID_CAP { return .Invalid }
	if cfg.next_send_pn >= u64(1) << 62 { return .Invalid }

	if !accepted && c.role == .Server {
		return .Invalid
	}

	if !accepted {
		c.early_state.rejected_end = c.model.spaces[2].next_send
		_ = recovery_reject_early_packets(&c.model)
		journal_clear(c)
		retransmit_unacknowledged(c)
	}

	early_read := c.hs.zero_rtt_read
	handshake_fail(&c.hs)
	c.hs = owner^
	one_rtt_ciphers_key(&c.ciphers, &c.hs)
	owner^ = {}
	if accepted && c.role == .Server {
		c.hs.zero_rtt_read = early_read
		c.hs.have_zero_rtt = true
	} else {
		crypto.zero_explicit(&early_read, size_of(early_read))
		handshake_discard_zero_rtt(&c.hs)
	}

	c.early_state.endpoint = endpoint
	if endpoint.address == nil {
		c.early_state.endpoint = c.early_state.incoming
	}

	c.early_state.confirmed = true
	c.early_state.accepted = accepted
	c.early_state.retire_at = recovery_early_key_discard_at(&c.model, now)
	c.authed = true
	c.got_finished = true
	c.finished_marked = true
	c.server_keys = true
	c.accepted = true
	c.done_sent = c.role == .Client
	c.seen_done = c.role == .Server || c.hs.handshake_discarded
	c.local_cid = {}
	c.peer_cid = {}
	copy(c.local_cid[:], cfg.local_cid)
	copy(c.peer_cid[:], cfg.peer_cid)
	c.local_cid_len = len(cfg.local_cid)
	c.peer_cid_len = len(cfg.peer_cid)
	c.model.local_cid = c.local_cid
	c.model.peer_cid = c.peer_cid
	c.model.local_cid_len = c.local_cid_len
	c.model.peer_cid_len = c.peer_cid_len
	if c.seen_done {
		c.fin_off = c.hs.client_finished_len
	}

	c.model.spaces[2].next_send = max(c.model.spaces[2].next_send, cfg.next_send_pn)
	if c.model.spaces[2].has_largest_recv {
		c.hs.largest_pn[2] = c.model.spaces[2].largest_recv
		c.hs.have_largest[2] = true
	}

	if c.role == .Client && !c.hs.handshake_discarded {
		c.model.handshake_armed = true
		c.model.spaces[1].discarded = false
		c.model.spaces[1].next_send = cfg.next_handshake_send_pn
	}

	if cfg.directional_limits {
		c.directional_limits = true
		c.model.max_data = cfg.peer_max_data
		c.peer_bidi_local = cfg.peer_bidi_local
		c.peer_bidi_remote = cfg.peer_bidi_remote
		c.peer_uni = cfg.peer_uni
		c.peer_bidi_streams = cfg.peer_bidi_streams
		c.peer_uni_streams = cfg.peer_uni_streams
	}

	return .None
}

early_tick :: proc(c: ^Connection, now: i64) {
	if c.early_state.confirmed && c.hs.have_zero_rtt && now >= c.early_state.retire_at {
		handshake_discard_zero_rtt(&c.hs)
	}

	if e := early_flush_control(c); e != .None {
		fail(c, "early control")
	}
}

// The packet numbers [from, end) of the 0-RTT packets the server rejected,
// which a 1-RTT ACK must not acknowledge, or none.
early_refused :: proc(c: ^Connection) -> [2]u64 {
	state := c.early_state

	if !state.confirmed || state.accepted || state.rejected_end <= state.first_pn {
		return {}
	}

	return { state.first_pn, state.rejected_end }
}

// Whether a 1-RTT ACK leaves the rejected 0-RTT packets alone. A parse given
// early_refused noted any run that touched them, kept or not
// (Parsed.ack_refused); the runs kept are checked too, for a parse that was
// not.
early_ack_valid :: proc(c: ^Connection, p: Parsed) -> bool {
	refused := early_refused(c)

	if !p.ack || refused[1] <= refused[0] {
		return true
	}

	if p.ack_refused {
		return false
	}

	for i in 0 ..< p.ack_n {
		interval := p.ack_ranges[i]

		if interval[0] < refused[1] && interval[1] >= refused[0] {
			return false
		}
	}

	return true
}

early_pump :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error) {
	if c.role == .Server {
		return 0, .None
	}

	c.early_state.pumping = true
	defer c.early_state.pumping = false
	// 0RTT cannot acknowledge packets or carry post-handshake CRYPTO/control.
	c.model.ack_pending[2] = false
	if n, e, sent := send_stream_progress(c, now, dst); sent {
		return n, e
	}

	return 0, .None
}

early_seal_and_emit :: proc(
	c: ^Connection,
	now: i64,
	dst: []u8,
	request: Recovery_Emit,
	content: []u8,
) -> (
	int,
	Connection_Error,
) {
	if !early(c) || c.role != .Client || request.space != .Application || request.attach_ack {
		return 0, .Protocol
	}

	space := c.model.spaces[2]
	pn_len, truncated, pe := pn_wire_length(
		space.next_send,
		space.has_largest_acked,
		space.largest_acked,
	)

	if pe != .None {
		return 0, map_recovery(pe)
	}

	plain_n := max(4, len(content))
	header_n := 7 + c.local_cid_len + c.peer_cid_len + 2 + pn_len
	total := header_n + plain_n + 16

	if total > c.max_datagram || total > len(dst) {
		return 0, .Capacity
	}

	// The recovery model admits the packet first, its encoding written to
	// dst, which the sealed packet then overwrites: one it holds back is
	// never sealed.
	req := request
	req.bytes = total
	written, err := recovery_emit(&c.model, now, dst, req)

	if err != .None {
		return 0, map_recovery(err)
	}

	if written != total {
		fail(c, "size")
		return 0, .Protocol
	}

	plain := scratch_take()

	if plain == nil {
		fail(c, "seal scratch")
		return 0, .Capacity
	}

	defer scratch_give(plain)
	copy(plain, content)
	mem.zero_slice(plain[len(content):plain_n])
	packet := dst[:total]
	hn, _, he := long_header_encode_v1(
		packet,
		{
			kind = .Zero_RTT,
			destination_id = c.peer_cid[:c.peer_cid_len],
			source_id = c.local_cid[:c.local_cid_len],
			packet_number = u32(truncated),
			packet_number_length = pn_len,
			ciphertext_length = u64(plain_n + 16),
			length_width = 2,
		},
	)
	if he != .None || hn != header_n {
		fail(c, "long header")
		return 0, .Protocol
	}

	n, e := handshake_zero_rtt_payload_seal(
		&c.hs,
		packet[hn:],
		packet[:hn],
		plain[:plain_n],
		space.next_send,
	)
	// The plaintext is wiped once sealed: the buffers are the thread's.
	crypto.zero_explicit(raw_data(plain), plain_n)
	crypto.zero_explicit(raw_data(content), len(content))

	if e != .None || n != plain_n + 16 {
		fail(c, "seal")
		return 0, .Handshake
	}

	if handshake_zero_rtt_header_protection_apply(&c.hs, packet) != .None {
		fail(c, "header protection")
		return 0, .Handshake
	}

	c.output_eliciting = false
	if slot := recovery_last_packet(&c.model, 2, space.next_send); slot >= 0 {
		c.output_eliciting = c.model.packets[2][slot].ack_eliciting
	}

	return total, .None
}

early_ingest :: proc(c: ^Connection, now: i64, path: u32, datagram: []u8) -> Connection_Error {
	if c.role != .Server { return .Discarded }
	if !c.hs.have_zero_rtt { return .Discarded }
	if c.early_state.confirmed && !c.early_state.accepted { return .Discarded }

	early_tick(c, now)
	if c.phase == .Failed {
		return .Protocol
	}

	if !c.hs.have_zero_rtt {
		return .Discarded
	}

	view, size, e := packet_decode_v1(datagram, c.local_cid_len)

	if e != .None ||
	   view.kind != .Zero_RTT ||
	   size != len(datagram) ||
	   size > CONNECTION_MAX_DATAGRAM {
		c.reason = "early packet shape"
		return .Discarded
	}

	destination := view.invariant.destination_id

	if !accepts_destination_id(c, destination) &&
	   string(destination) != string(c.early_state.original[:c.early_state.original_n]) {
		c.reason = "early destination"
		return .Discarded
	}

	packet := scratch_take()

	if packet == nil {
		return .Capacity
	}

	defer scratch_give(packet)
	copy(packet, datagram)
	if handshake_zero_rtt_header_protection_remove(&c.hs, packet[:size]) != .None {
		c.reason = "early header protection"
		return .Discarded
	}

	decoded, _, de := packet_decode_v1(packet[:size], c.local_cid_len)

	if de != .None {
		return .Discarded
	}

	fields, fe := unprotected_fields_decode(decoded, packet[:size])

	if fe != .None {
		return .Discarded
	}

	sp := c.model.spaces[2]
	full, valid := pn_decode(
		sp.has_largest_recv,
		sp.largest_recv,
		u64(fields.packet_number),
		fields.packet_number_length * 8,
	); if !valid {
		return .Discarded
	}

	header := fields_header_end(packet[:size], c.local_cid_len)

	if header <= 0 || header >= size {
		return .Discarded
	}

	plain := scratch_take()

	if plain == nil {
		return .Capacity
	}

	defer scratch_give(plain)
	// The plaintext is wiped before the buffer goes back: it stays the
	// thread's, held on the heap.
	defer crypto.zero_explicit(raw_data(plain), size - header)
	n, oe := handshake_zero_rtt_payload_open(
		&c.hs,
		plain,
		packet[:header],
		packet[header:size],
		full,
	)

	if oe == .Invalid_Header {
		fail(c, "early reserved bits")
		return .Protocol
	}

	if oe != .None {
		c.reason = "early decrypt"
		return .Discarded
	}

	parsed, ok := parse_frames(plain[:n])
	paths_walk: Parsed_Walk = ---
	walk_start(&paths_walk, &parsed)

	for frame in walk_paths(&paths_walk) {
		if frame.response {
			ok = false
		}
	}

	retire_walk: Parsed_Walk = ---
	walk_start(&retire_walk, &parsed)

	if _, retiring := walk_retire_ids(&retire_walk); retiring {
		ok = false
	}

	if n == 0 || !ok || parsed.new_token || parsed.ack || parsed.crypto || parsed.handshake_done {
		fail(c, "0RTT frame")
		return .Protocol
	}

	duplicate := already_received(sp, full)
	recv_blocks := 0
	streams_walk: Parsed_Walk = ---
	walk_start(&streams_walk, &parsed)

	for stream in walk_streams(&streams_walk) {
		fits, beyond_credit := stream_fits_recv(
			c,
			{ stream_id = stream.id, stream_off = stream.offset, stream_data = stream.data },
			&recv_blocks,
		)
		if beyond_credit {
			fail(c, "early stream flow control", 0x3)
			return .Flow_Control
		}

		if !fits {
			return .Capacity
		}
	}

	req := shadow_from_parsed(parsed)
	req.stream = false
	req.reset = false
	req.stop_sending = false
	req.max_data = false
	req.attach_ack = false
	req.ping =
		parsed.ping ||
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
	if !shadow_packet(
		c,
		shadow[:size],
		.Application,
		fields.packet_number_length,
		u64(fields.packet_number),
		req,
		0,
	) {
		return .Protocol
	}

	model_path := path

	if c.migration.enabled {
		model_path = c.model.path
	}

	if re := recovery_receive(&c.model, now, model_path, shadow[:size]); re != .None {
		return map_recovery(re)
	}

	if !duplicate {
		if re := early_defer_control(c, &parsed, destination); re != .None {
			fail(c, "early control capacity", 0x1)
			return re
		}

		ecn_received(c, 2)
		payload := parsed
		payload.path_challenge = false
		if re := apply_parsed(c, .One_RTT, &payload); re != .None {
			return re
		}

		handshake_note_authenticated_pn(&c.hs, .One_RTT, full)
		idle_received(&c.idle, now)
	}

	return .None
}

// Metadata belongs to this authenticated datagram only. 0RTT replay never
// validates or switches a path; late packets use the already validated endpoint.
ingest_early_ecn :: proc(
	c: ^Connection,
	now: i64,
	from: net.Endpoint,
	datagram: []u8,
	mark: net.ECN_Codepoint,
	valid: bool,
) -> Connection_Error {
	if c == nil {
		return .Invalid
	}

	c.early_state.incoming = from
	if c.migration.enabled {
		if from != c.migration.paths[c.migration.active].endpoint {
			return .Discarded
		}

		return ingest_from_ecn(c, now, from, datagram, mark, valid)
	}

	c.ecn.incoming = mark
	c.ecn.incoming_valid = valid
	defer c.ecn.incoming_valid = false
	return ingest(c, now, 0, datagram)
}

// Routing hint only; packet authentication and endpoint policy remain mandatory.
accepts_zero_rtt_destination :: proc(c: ^Connection, id: []u8) -> bool {
	if c == nil { return false }
	if !c.initialized { return false }
	if c.role != .Server { return false }
	if !c.hs.have_zero_rtt { return false }
	if !c.hs.zero_rtt_read.initialized { return false }
	if !c.early_state.active { return false }
	if c.early_state.confirmed && !c.early_state.accepted { return false }

	return accepts_destination_id(c, id) ||
		string(id) == string(c.early_state.original[:c.early_state.original_n])
}

// Authentication can precede authenticated transport-parameter admission.
// These records own every borrowed frame byte until migration initialization.
EARLY_CONTROL_CAP :: 64

Early_Control :: struct {
	kind:            enum {
		New_ID,
		Challenge,
	},
	sequence, prior: u64,
	id:              [CID_CAP]u8,
	id_n:            int,
	token:           [16]u8,
	destination:     [CID_CAP]u8,
	destination_n:   int,
	origin:          net.Endpoint,
}

early_defer_control :: proc(c: ^Connection, p: ^Parsed, destination: []u8) -> Connection_Error {
	if p.new_id_n > 0 && c.peer_cid_len == 0 {
		return .Protocol
	}

	state := &c.early_state
	pending := state.controls
	n := state.control_n
	new_ids_walk: Parsed_Walk = ---
	walk_start(&new_ids_walk, p)

	paths_walk: Parsed_Walk = ---
	walk_start(&paths_walk, p)

	for {
		item := Early_Control {
			destination_n = len(destination),
			origin        = state.incoming,
		}

		copy(item.destination[:], destination)
		if f, more := walk_new_ids(&new_ids_walk); more {
			item.kind = .New_ID
			item.sequence = f.sequence
			item.prior = f.retire_prior_to
			item.id_n = len(f.id)
			item.token = f.token
			copy(item.id[:], f.id)
		} else if path, more_path := walk_paths(&paths_walk); more_path {
			item.kind = .Challenge
			copy(item.token[:], path.token[:])
		} else {
			break
		}

		duplicate := false

		for j in 0 ..< n {
			if pending[j] == item {
				duplicate = true
				break
			}
		}

		if duplicate {
			continue
		}

		if n == len(pending) {
			return .Protocol
		}

		pending[n] = item
		n += 1
	}

	state.controls = pending
	state.control_n = n
	return early_flush_control(c)
}

early_flush_control :: proc(c: ^Connection) -> Connection_Error {
	if !c.early_state.confirmed {
		return .None
	}

	state := &c.early_state
	at := 0

	for at < state.control_n {
		item := &state.controls[at]

		if item.kind == .Challenge && !c.migration.enabled {
			// A zero-length CID disables migration, but not path challenge responses.
			if c.local_cid_len != 0 && c.peer_cid_len != 0 {
				at += 1
				continue
			}

			if state.endpoint.address == nil { return .Protocol }
			if item.origin.address != nil && item.origin != state.endpoint { return .Protocol }

			token: [8]u8
			copy(token[:], item.token[:8])
			if !path_response_push(&c.path_response_queue, &c.path_response_n, token) {
				at += 1
				continue
			}

			c.path_response_pending = true
			c.path_response_token = c.path_response_queue[0]
		} else if item.kind == .Challenge {
			// Never create or promote a path from replayable traffic. The caller must
			// already have admitted this exact endpoint through the initial handshake.
			origin := item.origin

			if origin.address == nil {
				origin = c.migration.paths[c.migration.active].endpoint
			}

			index := path_index(c, origin)

			if index != c.migration.active || index < 0 {
				return .Protocol
			}

			path := &c.migration.paths[index]

			if !path.validated {
				return .Protocol
			}

			token: [8]u8
			copy(token[:], item.token[:8])
			if !path_response_push(&path.responses, &path.response_n, token) {
				at += 1
				continue
			}

			path.response_pending = true
		} else {
			if !c.migration.enabled {
				at += 1
				continue
			}

			parsed := Parsed {
				new_id_n = 1,
			}

			parsed.new_ids[0] = {
				sequence        = item.sequence,
				retire_prior_to = item.prior,
				id              = item.id[:item.id_n],
				token           = item.token,
			}

			if e := apply_ids(c, &parsed, item.destination[:item.destination_n]); e != .None {
				return e
			}
		}

		for j in at ..< state.control_n - 1 { state.controls[j] = state.controls[j + 1] }
		state.control_n -= 1
		state.controls[state.control_n] = {}
	}

	return .None
}
