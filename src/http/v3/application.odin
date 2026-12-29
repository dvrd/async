package http3

import "core:net"
import "shared:async/quic"
import "shared:async/tls"
import "core:time"
import "core:fmt"
import "core:crypto/x509"
import "shared:async/http"

Server_Request :: struct {
	early:                     bool,
	trailers:                  []Field,
	protocol:                  string,
	connect:                   ^Connect_Stream,
	peer_identity:             tls.Peer_Identity,
	id:                        u64,
	completed:                 bool,
	peer:                      net.Endpoint,
	deadline:                  time.Time,
	method, target, authority: string,
	scheme:                    string,
	headers:                   []Field,
	refusal:                   http.HTTP_Status,
	user_data:                 rawptr,
	connection:                u64,
	response_min_rate:         int,
	body_min_rate:             int,
	release_reason:            Release_Reason,
	hold:                      ^Held_Memory,
	live:                      ^Live,
}

Release_Reason :: enum u8 {
	Completed,
	Peer_Reset,
	Deadline,
	Handler,
	Local,
	Malformed,
	Connection,
	Peer_Closed,
	Rejected,
}

Response_Status :: enum {
	Pending,
	Ready,
	Failed,
}

Stream_Status :: enum {
	Chunk,
	Pending,
	Done,
	Failed,
}

Response_Stream :: struct {
	data: rawptr,
	next: proc(data: rawptr, destination: []u8) -> (n: int, status: Stream_Status),
	drop: proc(data: rawptr),
}

Server_Response :: struct {
	response_timeout: time.Duration,
	trailers:         []Field,
	duplex:           Duplex_Handler,
	status:           http.HTTP_Status,
	headers:          []Field,
	body:             []u8,
	stream:           Response_Stream,
}

Request_Handler :: #type proc(
	user: rawptr,
	request: ^Server_Request,
	response: ^Server_Response,
) -> Response_Status
Request_Release :: #type proc(user: rawptr, request: ^Server_Request)
Request_Arrival :: #type proc(user: rawptr, request: ^Server_Request)

Upload_Status :: enum {
	Data,
	Pending,
	End,
	Failed,
}

Upload_Source :: struct {
	data:           rawptr,
	read:           proc(data: rawptr, destination: []u8) -> (n: int, ok: bool),
	content_length: i64,
	next:           proc(data: rawptr, destination: []u8) -> (int, Upload_Status),
	trailers:       proc(data: rawptr) -> []Field,
}

Lane_Route :: struct {
	host:                string,
	address_policy:      tls.Address_Policy,
	address_policy_user: rawptr,
}

Client_Request :: struct {
	route:                     Lane_Route,
	body_sink:                 ^Body_Sink,
	early_data:                bool,
	session_cache:             ^tls.Session_Cache,
	trailers:                  []Field,
	protocol:                  string,
	ecn:                       bool,
	certificates:                []^tls.Certificate,
	get_client_certificate:      tls.Get_Client_Certificate,
	get_client_certificate_user: rawptr,
	qpack:                     Qpack_Config,
	method, target, authority: string,
	headers:                   []Field,
	body:                      []u8,
	upload:                    ^Upload_Source,
	max_response_bytes:        int,
	max_head_bytes:            int,
	max_informational:         int,
	receive_buffer_bytes:      int,
	cancel:                    proc(data: rawptr) -> bool,
	cancel_data:               rawptr,
}

transport_output_wait :: proc(error: quic.Connection_Error) -> bool {
	#partial switch error {
	case .Congestion, .Anti_Amplification, .Capacity, .Not_Ready, .Discarded:
		return true
	}

	return false
}

Body_Status :: enum {
	Ready,
	Pending,
	Failed,
}

Body_Sink :: struct {
	data:  rawptr,
	write: proc(data: rawptr, chunk: []u8, final: bool) -> (int, Body_Status),
}

body_deliver :: proc(c: ^Client, s: ^Client_Stream, chunk: []u8) -> int {
	if c.request.max_response_bytes > 0 &&
	u64(len(chunk)) >
		u64(c.request.max_response_bytes) -
			min(u64(c.request.max_response_bytes), c.received_bytes) {
		client_exchange_error(c, s, .Body_Limit, "body cap", .H3_Excessive_Load)
		return 0
	}

	n := len(chunk)
	status := Body_Status.Ready

	if c.request.body_sink != nil {
		n, status = c.request.body_sink.write(c.request.body_sink.data, chunk, false)
	} else {
		if n > len(c.body) - c.body_len {
			client_exchange_error(c, s, .Body_Limit, "inline body cap", .H3_Excessive_Load)
			return 0
		}

		copy(c.body[c.body_len:], chunk)
		c.body_len += n
	}

	if n < 0 || n > len(chunk) {
		client_exchange_error(c, s, .Source, "sink consumed invalid length", .H3_Request_Cancelled)
		return 0
	}

	c.received_bytes += u64(n)

	if status == .Failed {
		client_exchange_error(c, s, .Source, "body sink", .H3_Request_Cancelled)
		return n
	}

	s.body_backpressure = status == .Pending || n < len(chunk)

	return n
}

body_finish :: proc(c: ^Client, s: ^Client_Stream) -> bool {
	if s.body_final || c.request.body_sink == nil {
		return true
	}

	n, status := c.request.body_sink.write(c.request.body_sink.data, nil, true)

	if n != 0 || status == .Failed {
		client_exchange_error(c, s, .Source, "body sink final", .H3_Request_Cancelled)
		return false
	}

	s.body_backpressure = status == .Pending

	if s.body_backpressure {
		return false
	}

	s.body_final = true

	return true
}

body_resume :: proc(c: ^Client, s: ^Client_Stream) -> bool {
	if !s.body_backpressure {
		return true
	}

	if s.frame_remaining > 0 && s.parsed < s.n {
		s.body_backpressure = false
		return true
	}

	if s.fin && s.parsed == s.n {
		s.body_backpressure = false
		return true
	}

	if c.request.body_sink == nil {
		s.body_backpressure = false
		return true
	}

	n, status := c.request.body_sink.write(c.request.body_sink.data, nil, false)

	if n != 0 || status == .Failed {
		client_exchange_error(c, s, .Source, "body sink resume", .H3_Request_Cancelled)
		return false
	}

	s.body_backpressure = status == .Pending

	return !s.body_backpressure
}

normal_frame_header :: proc(src: []u8) -> (u64, u64, int, Error) {
	kind, kn, e := varint_decode(src)

	if e != nil {
		return 0, 0, 0, e
	}

	length, ln, le := varint_decode(src[kn:])

	return kind, length, kn + ln, le
}

normal_incremental :: proc(kind: u64) -> bool {
	if kind == FRAME_DATA {
		return true
	}

	switch kind {
	case FRAME_HEADERS, FRAME_SETTINGS, FRAME_GOAWAY, FRAME_CANCEL_PUSH, FRAME_PUSH_PROMISE,
		FRAME_MAX_PUSH_ID:
		return false
	}

	return true
}

transport_now :: proc() -> i64 {
	return i64(time.tick_diff({}, quic.turn_clock_tick())) / i64(time.Millisecond)
}

transport_now_us :: proc() -> i64 {
	return i64(time.tick_diff({}, quic.turn_clock_tick())) / i64(time.Microsecond)
}

duration_us :: proc(d: time.Duration) -> i64 {
	us := i64(d / time.Microsecond)

	if d % time.Microsecond > 0 {
		us += 1
	}

	return us
}

transport_ms :: proc(at_us: i64) -> i64 {
	if at_us > max(i64) - quic.MICROS {
		return max(i64) / quic.MICROS
	}

	return (max(at_us, 0) + quic.MICROS - 1) / quic.MICROS
}

transport_us :: proc(at_ms: i64) -> i64 {
	if at_ms > max(i64) / quic.MICROS {
		return max(i64)
	}

	return at_ms * quic.MICROS
}

transport_timer_us :: proc(c: ^quic.Connection) -> (at: i64, armed: bool) {
	timer := quic.connection_timer(c, transport_now_us())

	return timer.at, timer.armed
}

pending_due_us :: proc(c: ^quic.Connection, pending: ^Pending_Datagram) -> (at: i64, armed: bool) {
	at = max(i64)

	if pending.retry_at > 0 {
		at, armed = pending.retry_at, true
	}

	if timer := quic.connection_held_timer(c, transport_now_us()); timer.armed && timer.at < at {
		at, armed = timer.at, true
	}

	return
}

pending_timers_serve :: proc(c: ^quic.Connection) -> bool {
	now := transport_now_us()
	timer := quic.connection_held_timer(c, now)

	if !timer.armed || timer.at > now || timer.idle {
		return true
	}

	packet := quic.scratch_take()

	if packet == nil {
		return false
	}

	defer quic.scratch_give(packet)
	_, e := quic.connection_on_timeout(c, now, packet)

	return e == .None || transport_output_wait(e)
}

when ODIN_TEST {
	@(thread_local)
	adopt_ticket_fault: quic.Connection_Error
}

INTERNAL_ERROR :: 0x01

live_adoption_refused :: proc(s: ^Live, failure: quic.Connection_Error, reason: string) {
	assert(failure != .None)
	assert(failure != .Capacity, "a connection asked for room it was not given")
	assert(!s.adopted)
	frames := [4]u8{ 0x1c, INTERNAL_ERROR, 0, 0 }
	_ = live_send_close(s, frames[:])
	die(s, reason)
}

live_adopt :: proc(s: ^Live) -> bool {
	if s.early_started && s.complete {
		return live_early_confirm(s)
	}

	if s.adopted {
		return true
	}

	if !s.complete || !s.hs.have_one_rtt {
		return false
	}

	adoption_error := quic.adopt_established(&s.transport, &s.hs, live_adopt_config(s))

	if adoption_error != .None {
		live_adoption_refused(s, adoption_error, "application adoption")
		return false
	}

	if s.send_n[2] > 0 {
		ticket_error: quic.Connection_Error

		when ODIN_TEST {
			ticket_error, adopt_ticket_fault = adopt_ticket_fault, .None
		}

		if ticket_error == .None {
			ticket_error = quic.queue_post_handshake(&s.transport, s.crypto.send[2][:s.send_n[2]])
		}

		if ticket_error != .None && ticket_error != .Allocation {
			die(s, "ticket queue")
			return false
		}

		s.send_at[2] = s.send_n[2]
	}

	s.adopted = true

	if !live_timing_adopt(s) {
		die(s, "timing adoption")
		return false
	}

	if migration_error := quic.migration_enable(
		&s.transport,
		s.peer,
		s.peer_active_cid,
		s.peer_disables_migration,
		nil,
		nil,
		s.config.reset,
	); migration_error != .None {
		die(s, "migration config")
		return false
	}

	s.migration_ready = true
	quic.ecn_enable(&s.transport, s.config.ecn && s.ecn_capable, transport_now_us())
	handshake_ecn_adopt(&s.handshake_ecn, &s.transport)
	live_handshake_free(s)

	return true
}

live_recycle_streams :: proc(s: ^Live) {
	if !s.adopted {
		return
	}

	after: ^In_Stream

	for slot := s.requests.first; slot != nil; slot = after {
		after = slot.next

		if !slot.released || slot.cancel_pending {
			continue
		}

		if quic.find_buf(&s.transport, slot.id) == nil {
			live_slot_clear(s, slot)
		}
	}

	for &stream in s.uni_streams {
		if stream.used && quic.find_buf(&s.transport, stream.id) == nil {
			live_uni_free(s, &stream)
		}
	}
}

live_request_refuse :: proc(s: ^Live, id: u64) -> bool {
	code := u64(Error_Code.H3_Request_Rejected)
	_ = quic.reset_stream_with_error(&s.transport, id, code)
	_ = quic.stop_sending_with_error(&s.transport, id, code)
	live_stream_settle(s, id)

	if qpack_cancel_section(&s.qpack, &s.dec, &s.decoder, id) != nil {
		die_h3(s, "refused requests", connection_error(.H3_Excessive_Load))
		return false
	}

	return true
}

live_stream_settle :: proc(s: ^Live, id: u64) {
	_, _, _ = quic.read(&s.transport, id, nil)
}

live_requests_open :: proc(s: ^Live, now: i64) -> bool {
	first := s.requests_seen
	over := s.draining || s.wait_until != 0 && now >= s.wait_until

	for ; s.requests_seen < s.transport.opened[0]; s.requests_seen += 1 {
		id := s.requests_seen << 2

		if quic.find_buf(&s.transport, id) == nil {
			continue
		}

		slot := live_slot_find(s, id)
		given_up := slot == nil && live_request_given_up(s, id)

		if given_up && !live_unproductive_spend(s) {
			return false
		}

		if slot == nil && !given_up {
			slot = live_request_open(s, id, 1 if over else REQUEST_BLOCKS)
		}

		if slot != nil {
			request_phase_begin(s, slot, .Header, s.config.request_phases.header, now)
		} else if !given_up && !over {
			live_request_wait(s, now, s.requests_seen > first)
			return true
		} else if !live_request_refuse(s, id) {
			return false
		}
	}

	live_request_wait_end(s)

	return true
}

live_request_given_up :: proc(s: ^Live, id: u64) -> bool {
	_, stopped := quic.receive_stop_error(&s.transport, id)

	return stopped || quic.receive_reset(&s.transport, id)
}

live_request_wait :: proc(s: ^Live, now: i64, went_on: bool) {
	if s.wait_until == 0 && s.server != nil {
		s.server.waiting += 1
	}

	if s.wait_until == 0 || went_on {
		s.wait_until = now + i64(REQUEST_WAIT / time.Millisecond)
	}

	s.wait_next = now if went_on else min(now + live_request_retry(s), s.wait_until)
}

live_request_wait_end :: proc(s: ^Live) {
	if s.wait_until != 0 && s.server != nil {
		s.server.waiting -= 1
		assert(s.server.waiting >= 0)
	}

	s.wait_until = 0
}

live_request_retry :: proc(s: ^Live) -> i64 {
	waiting := s.server.waiting if s.server != nil else 0

	return i64(REQUEST_RETRY / time.Millisecond) * i64(1 + waiting / REQUEST_RETRY_CROWD)
}

critical_stream_stopped :: proc(transport: ^quic.Connection, ids: ..u64) -> bool {
	for id in ids {
		if id & 2 == 0 {
			continue
		}

		if _, stopped := quic.receive_stop_error(transport, id); stopped {
			return true
		}
	}

	return false
}

live_stream_take :: proc(user: rawptr, id: u64, octets: []u8) -> int {
	s := cast(^Live)user

	if s.dead || s.timeout_closing {
		return len(octets)
	}

	if id & 2 != 0 {
		return live_uni_take(s, id, octets)
	}

	slot := live_slot_find(s, id)

	if slot == nil && s.wait_until == 0 {
		slot = live_request_open(s, id, REQUEST_BLOCKS)
	}

	if slot == nil {
		return 0
	}

	if slot.released || slot.discard {
		return len(octets)
	}

	assert(len(slot.buf) > 0, "an open request has a buffer")

	if len(slot.buf) - slot.contig < len(octets) {
		live_slot_compact(slot)
	}

	taken := copy(slot.buf[slot.contig:], octets)
	slot.contig += taken

	return taken
}

live_uni_take :: proc(s: ^Live, id: u64, octets: []u8) -> int {
	stream := live_uni_claim(s, id)

	if stream == nil || !live_uni_buffer(s, stream) {
		return 0
	}

	assert(!stream.discard, "octets of a stream that is not read any more")

	if len(stream.buf) - stream.contig < len(octets) {
		live_uni_compact(stream)
	}

	taken := copy(stream.buf[stream.contig:], octets)
	stream.contig += taken

	return taken
}

live_stream_credit :: proc(s: ^Live, slot: ^In_Stream) {
	quic.stream_allow(&s.transport, slot.id, slot.contig - slot.parsed, live_body_rest(slot))
}

live_slot_compact :: proc(slot: ^In_Stream) {
	if slot.parsed == 0 {
		return
	}

	copy(slot.buf, slot.buf[slot.parsed:slot.contig])
	slot.contig -= slot.parsed
	slot.parsed = 0
}

live_uni_compact :: proc(stream: ^Uni_Stream) {
	if stream.parsed == 0 {
		return
	}

	copy(stream.buf, stream.buf[stream.parsed:stream.contig])
	stream.contig -= stream.parsed
	stream.parsed = 0
}

live_receive_application :: proc(s: ^Live) {
	now := transport_now()

	if !request_phase_tick_at(s, now) {
		return
	}

	if critical_stream_stopped(&s.transport, s.control.id, s.encoder.id, s.decoder.id) {
		die_h3(s, "critical stream stopped", connection_error(.H3_Closed_Critical_Stream))
		return
	}

	live_recycle_streams(s)

	if !live_requests_open(s, now) {
		return
	}

	readable: [quic.CONNECTION_STREAMS]u64 = ---

	for id in quic.unsettled_ids(&s.transport, readable[:]) {
		received := live_uni_receive(s, id) if id & 2 != 0 else live_request_receive(s, id)

		if !received {
			return
		}
	}
}

live_uni_receive :: proc(s: ^Live, id: u64) -> bool {
	if !quic.stream_readable(&s.transport, id) {
		return true
	}

	stream := live_uni_claim(s, id)
	assert(stream != nil, "a client has no more one-way streams open than it was allowed")

	if quic.receive_reset(&s.transport, id) {
		if stream.opened && qpack_critical_stream(stream.msg.class) {
			die_h3(s, "critical stream reset", connection_error(.H3_Closed_Critical_Stream))
			return false
		}

		stream.discard = true
	}

	if stream.discard {
		live_stream_settle(s, id)
		return true
	}

	if !live_uni_buffer(s, stream) {
		die(s, "stream allocation")
		return false
	}

	for {
		if !live_uni_advance(s, stream) {
			return false
		}

		live_uni_compact(stream)

		if stream.fin || stream.contig == len(stream.buf) {
			return true
		}

		n, fin, e := quic.read(&s.transport, id, stream.buf[stream.contig:])

		if e != .None {
			die(s, "stream read")
			return false
		}

		stream.contig += n
		stream.fin = fin

		if n == 0 && !fin {
			return true
		}
	}
}

live_request_receive :: proc(s: ^Live, id: u64) -> bool {
	slot := live_slot_find(s, id)

	if slot == nil && id >> 2 >= s.requests_seen {
		return true
	}

	if slot == nil || slot.released {
		live_stream_settle(s, id)
		return true
	}

	if _, stopped := quic.receive_stop_error(&s.transport, id); stopped {
		return live_unproductive_spend(s) && live_cancel_request(s, slot, .Peer_Reset)
	}

	if quic.receive_reset(&s.transport, id) {
		if !live_unproductive_spend(s) || !live_cancel_request(s, slot, .Peer_Reset) {
			return false
		}

		_ = quic.reset_stream_with_error(&s.transport, id, u64(Error_Code.H3_Request_Cancelled))
		live_stream_settle(s, id)
		return true
	}

	if live_body_open(slot) {
		if live_body_grew(s, slot) {
			live_body_arrived(s, slot)
		}

		return true
	}

	for {
		if slot.qpack_waiting || slot.connect_backpressure {
			if !live_h3_stream(s, slot) {
				return false
			}

			if slot.qpack_waiting || slot.connect_backpressure {
				return true
			}
		}

		assert(len(slot.buf) > 0, "an open request has a buffer")
		live_slot_compact(slot)

		if slot.contig == len(slot.buf) {
			if !live_h3_stream(s, slot) {
				return false
			}

			if slot.qpack_waiting || slot.connect_backpressure || live_body_open(slot) {
				return true
			}

			if slot.released {
				live_stream_settle(s, id)
				return true
			}

			live_slot_compact(slot)
		}

		if slot.contig == len(slot.buf) && !live_frame_grow(s, slot) {
			return server_reject_request(s, slot)
		}

		n, fin, e := quic.read(&s.transport, id, slot.buf[slot.contig:])

		if e != .None {
			die(s, "stream read")
			return false
		}

		slot.contig += n
		slot.fin = fin

		if !live_h3_stream(s, slot) {
			return false
		}

		if slot.qpack_waiting || slot.connect_backpressure || n == 0 || fin {
			return true
		}

		if live_body_open(slot) {
			return true
		}
	}
}

live_request_frames :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	if !slot.opened && s.draining {
		return server_reject_request(s, slot)
	}

	if !slot.opened {
		slot.opened = true
		slot.msg.class = .Request
		slot.request.id = slot.id
		slot.request.connection = s.serial
		slot.request.live = s
		server_request_admitted(s, slot.id)
		slot.request.peer = s.peer
		slot.request.early = s.early_started && !s.complete
		slot.request.peer_identity = s.peer_identity
		live_request_deadline(s, slot)
	}

	if !slot.dispatched && !live_request_head(s, slot) {
		return false
	}

	if !slot.extended || slot.released {
		return true
	}

	if slot.parsed < slot.contig && !extended_server_frames(s, slot) {
		return false
	}

	if slot.fin && slot.parsed == slot.contig {
		if slot.connect.frame_remaining != 0 {
			die_h3(s, "truncated frame", connection_error(.H3_Frame_Error))
			return false
		}

		slot.connect.remote_fin = true
	}

	return true
}

live_request_head :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	largest := stream_buffer_size(s.config^)

	for slot.parsed < slot.contig {
		if slot.frame_active {
			amount := int(min(slot.frame_remaining, u64(slot.contig - slot.parsed)))
			slot.parsed += amount
			slot.frame_remaining -= u64(amount)
			slot.frame_active = slot.frame_remaining > 0
			continue
		}

		kind, length, header, he := normal_frame_header(slot.buf[slot.parsed:slot.contig])

		if he == .Need_Input {
			break
		}

		if he != nil {
			die_h3(s, "request frame", he, .None)
			return false
		}

		if kind == FRAME_HEADERS && length > u64(largest - header) {
			return live_refuse_request(s, slot, .Request_Header_Fields_Too_Large)
		}

		message := slot.msg

		if e, e_scope := stream_frame(&message, .Client, kind); e != nil {
			die_h3(s, "request sequence", e, e_scope)
			return false
		}

		if normal_incremental(kind) {
			slot.msg = message
			slot.parsed += header
			slot.frame_kind = kind
			slot.frame_remaining = length
			slot.frame_active = length > 0
			continue
		}

		assert(kind == FRAME_HEADERS, "the frames a request starts with are its header section")
		frame, n, e, e_scope := frame_decode(slot.buf[slot.parsed:slot.contig], u64(largest))

		if e == .Need_Input {
			break
		}

		if e != nil {
			die_h3(s, "request frame", e, e_scope)
			return false
		}

		return live_request_section(s, slot, message, frame.payload, n)
	}

	if !slot.fin {
		return true
	}

	if slot.frame_active || slot.parsed != slot.contig {
		die_h3(s, "incomplete request", connection_error(.H3_Frame_Error))
		return false
	}

	return live_stream_error(s, slot, .H3_Request_Incomplete, .Malformed)
}

live_request_section :: proc(
	s: ^Live,
	slot: ^In_Stream,
	message: Stream,
	payload: []u8,
	consumed: int,
) -> bool {
	if !qpack_out_room(&s.qpack, &s.decoder, 16) {
		slot.qpack_waiting = true
		return true
	}

	live_buffer_trim(slot)
	section, header_error, header_error_scope := live_section_decode(s, slot, payload, .Request)

	if section.exhausted {
		return server_reject_request(s, slot)
	}

	if header_error == .Blocked {
		if !slot.qpack_waiting {
			s.qpack.stats.blocked_sections += 1
		}

		slot.qpack_waiting = true
		return true
	}

	if header_error == .Destination_Undersized || header_error == .Limit_Exceeded {
		return live_refuse_request(s, slot, .Request_Header_Fields_Too_Large)
	}

	if header_error != nil {
		if header_error_scope == .Stream {
			return live_message_error(s, slot)
		}

		die_h3(s, "request headers", header_error, header_error_scope)
		return false
	}

	slot.qpack_waiting = false

	if section.acknowledge {
		if unsent := qpack_ack_section(&s.qpack, &s.decoder, slot.id); unsent != nil {
			die_h3(s, "header ack", unsent, .None)
			return false
		}
	}

	summary := section.summary
	slot.msg = message
	slot.msg.final_headers = true
	slot.parsed += consumed
	live_frame_settle(slot)
	slot.request.method = summary.method
	slot.request.target = summary.path
	slot.request.authority = summary.authority
	slot.request.scheme = summary.scheme
	slot.request.protocol = summary.protocol
	slot.request.headers = section.fields[summary.pseudo:]

	if slot.request.authority == "" && summary.host_present {
		slot.request.authority = summary.host
	}

	if !request_phase_headers(s, slot, transport_now()) {
		return false
	}

	if slot.released {
		return true
	}

	if slot.request.method == "CONNECT" && slot.request.protocol == "" {
		return live_refuse_request(s, slot, .Not_Implemented)
	}

	if summary.content_length > i64(live_request_body_limit(s)) {
		return live_refuse_request(s, slot, .Content_Too_Large)
	}

	if slot.request.protocol != "" {
		return live_tunnel_begin(s, slot)
	}

	if slot.request.target == "" {
		return live_stream_error(s, slot, .H3_Request_Incomplete, .Malformed)
	}

	live_body_begin(s, slot, summary.content_length)

	return live_body_settle(s, slot)
}

live_tunnel_begin :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	tunnel, failed := new(Connect_Stream, live_allocator(s))

	if failed != nil {
		return live_stream_error(s, slot, .H3_Internal_Error, .Local)
	}

	tunnel.transport = &s.transport
	tunnel.id = slot.id
	tunnel.peer_known = true
	slot.extended = true
	slot.connect = tunnel
	slot.request.connect = tunnel
	slot.dispatched = true
	slot.unhandled = true
	s.request_decoded = true
	request_phase_begin(
		s,
		slot,
		.Connect_Accept,
		s.config.request_phases.connect_accept,
		transport_now(),
	)

	return true
}

live_request_body_limit :: proc(s: ^Live) -> int {
	limit := s.config.max_request_body

	return limit if limit > 0 else http.DEFAULT_MAX_BODY_SIZE
}

live_refuse_request :: proc(s: ^Live, slot: ^In_Stream, status: http.HTTP_Status) -> bool {
	if slot.dispatched || slot.ready || slot.extended {
		return live_message_error(s, slot)
	}

	if e := qpack_cancel_section(&s.qpack, &s.dec, &s.decoder, slot.id); e != nil {
		return live_message_error(s, slot)
	}

	slot.refused = int(status)
	slot.discard = true
	slot.qpack_waiting = false
	slot.frame_active = false
	slot.parsed = slot.contig
	live_frame_settle(slot)

	return true
}

live_release :: proc(s: ^Live, slot: ^In_Stream, reason: Release_Reason) {
	if slot.released {
		return
	}

	s.open_requests -= 1
	assert(s.open_requests >= 0)

	if !live_request_handled(slot) {
		live_request_unfresh(s)
	}

	if !slot.fin {
		code := Error_Code.H3_No_Error if reason == .Completed else .H3_Request_Cancelled
		_ = quic.stop_sending_with_error(&s.transport, slot.id, u64(code))
	}

	slot.released = true
	slot.request.release_reason = reason

	if reason == .Connection && live_peer_closed_cleanly(s) {
		slot.request.release_reason = .Peer_Closed
	}

	if s.config.request_phases.enabled {
		slot.phase = .Terminal
	}

	extended_release(s, slot)

	if slot.response.stream.drop != nil {
		slot.response.stream.drop(slot.response.stream.data)
		slot.response.stream.drop = nil
	}

	if slot.dispatched && !slot.unhandled && s.on_request_release != nil {
		s.on_request_release(s.on_request_user, &slot.request)
	}
}

RESPONSE_FIELDS :: 63
RESPONSE_BLOCK_BYTES :: 7000

live_prepare_response :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	if !request_phase_tick_slot_at(s, slot, transport_now()) {
		return false
	}

	if !s.config.request_phases.enabled &&
	   !slot.dispatched &&
	   !slot.released &&
	   !slot.cancel_pending &&
	   !slot.discard &&
	   transport_now_us() >= slot.deadline_us {
		if !live_stream_reset(s, slot, .H3_Request_Cancelled) {
			return false
		}

		return live_cancel_request(s, slot, .Deadline)
	}

	if (!slot.dispatched && slot.refused == 0) { return true }
	if slot.ready { return true }
	if slot.released { return true }
	if slot.cancel_pending { return true }

	if slot.refused == 0 &&
	   !s.config.request_phases.enabled &&
	   !slot.extended &&
	   transport_now_us() >= slot.deadline_us {
		if !live_stream_reset(s, slot, .H3_Request_Cancelled) {
			return false
		}

		return live_cancel_request(s, slot, .Deadline)
	}

	if slot.request.early && s.complete && !slot.early_policy_checked {
		slot.request.early = false
	}

	if slot.request.early && !slot.early_policy_checked {
		slot.early_policy_checked = true
		slot.early_authorized =
			s.config.early_request_policy != nil &&
			s.config.early_request_policy(s.config.early_request_data, &slot.request)
	}

	if slot.request.early && !slot.early_authorized {
		if !s.complete {
			return true
		}

		slot.request.early = false
	}

	if slot.refused != 0 {
		slot.response = {
			status = http.HTTP_Status(slot.refused),
		}

	} else if s.on_request != nil {
		if slot.unhandled {
			slot.unhandled = false
			live_request_unfresh(s)
		}

		verdict := s.on_request(s.on_request_user, &slot.request, &slot.response)

		if s.rate_waiting > 0 {
			quic.turn_refresh()
		}

		if !live_body_settle(s, slot) {
			return false
		}

		if slot.released {
			return true
		}

		switch verdict {
		case .Pending:
			return true
		case .Failed:
			return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
		case .Ready:
		}

	} else {
		body := CURL_BODY

		if s.on_path != nil {
			body = s.on_path(slot.request.target, s.on_path_user)
		} else if len(s.reply) > 0 {
			body = s.reply
		}

		slot.response = {
			status = .OK,
			body   = transmute([]u8)body,
		}
	}

	if slot.response.response_timeout < 0 || slot.response.response_timeout > 24 * time.Hour {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	if checked, _ := trailers_check(slot.response.trailers); checked != nil {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	if int(slot.response.status) < 200 {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	if int(slot.response.status) > 599 {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	if len(slot.response.headers) > RESPONSE_FIELDS {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	fields: [RESPONSE_FIELDS + 1]Field = ---
	code := slot.response.status
	value := int(code)
	status := [3]u8{ '0' + u8(value / 100), '0' + u8(value / 10 % 10), '0' + u8(value % 10) }
	fields[0] = { ":status", string(status[:]), false }
	copy(fields[1:], slot.response.headers)
	count := len(slot.response.headers) + 1
	date_buffer: [http.DATE_LENGTH]u8
	dated := count == len(fields)

	for field in slot.response.headers {
		dated = dated || http.ascii_equal_fold(field.name, "date")
	}

	if !dated {
		fields[count] = { "date", http.date_format(date_buffer[:], quic.turn_clock_wall()), false }
		count += 1
	}

	if e, _ := section_check(fields[:count], .Response); e != nil {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	if e := qpack_prepare_fields(&s.qpack, &s.enc, &s.encoder, fields[:count]);
	   e != nil {
		die_h3(s, "response compression", e, .None)
		return false
	}

	HEADERS_HEADER :: 3
	#assert(RESPONSE_BLOCK_BYTES < 1 << 14)
	bound := min(section_bound(fields[:count]), RESPONSE_BLOCK_BYTES)

	if !live_response_room(s, slot, HEADERS_HEADER + bound) {
		return live_stream_error(s, slot, .H3_Internal_Error, .Local)
	}

	block := slot.response_wire[HEADERS_HEADER:][:bound]
	bn, e := block_encode(&s.enc, slot.id, block, fields[:count])

	if e == .Limit_Exceeded || e == .Destination_Undersized {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	if e != nil {
		die_h3(s, "response headers", e, .None)
		return false
	}

	header: [HEADERS_HEADER]u8
	header_n, he := frame_header_encode(header[:], FRAME_HEADERS, u64(bn))

	if he != nil {
		die_h3(s, "response frame", he, .None)
		return false
	}

	copy(slot.response_wire[:header_n], header[:header_n])
	if header_n < HEADERS_HEADER {
		copy(slot.response_wire[header_n:], slot.response_wire[HEADERS_HEADER:][:bn])
	}

	slot.response_n = header_n + bn
	slot.ready = true
	s.response_built = true

	if !slot.extended || slot.response.duplex.resume == nil || int(slot.response.status) >= 300 {
		duration := s.config.request_phases.response

		if slot.response.response_timeout > 0 {
			duration = slot.response.response_timeout
		}

		request_phase_begin(s, slot, .Response, duration, transport_now())
	}

	return true
}

request_expects_continue :: proc(headers: []Field) -> bool {
	for field in headers {
		if field.name == "expect" && http.ascii_equal_fold(field.value, "100-continue") {
			return true
		}
	}

	return false
}

live_owes_continue :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	return(
		!s.config.no_continue &&
		slot.request.protocol == "" &&
		!slot.fin &&
		request_expects_continue(slot.request.headers)
	)
}

live_interim_continue :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	fields := [1]Field{{ ":status", "100", false }}

	if e := qpack_prepare_fields(&s.qpack, &s.enc, &s.encoder, fields[:]); e != nil {
		die_h3(s, "interim compression", e, .None)
		return false
	}

	block: [8]u8
	bn, e, e_scope := headers_encode(&s.enc, slot.id, block[:], fields[:], .Response)

	if e != nil {
		die_h3(s, "interim headers", e, e_scope)
		return false
	}

	n, fe := frame_encode(slot.interim[:], FRAME_HEADERS, block[:bn])

	if fe != nil {
		die_h3(s, "interim frame", fe, .None)
		return false
	}

	slot.interim_n, slot.interim_at = n, 0

	return true
}

live_write_interim :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	if slot.request_body.sends_continue && !slot.ready {
		slot.request_body.sends_continue = false

		if !live_interim_continue(s, slot) {
			return false
		}
	}

	if slot.interim_at >= slot.interim_n {
		return true
	}

	if slot.interim_at == 0 && (slot.ready || slot.discard) {
		slot.interim_n = 0
		return true
	}

	n, e := bounded_stream_write(
		&s.transport,
		slot.id,
		slot.interim[slot.interim_at:slot.interim_n],
		false,
	)

	if e != .None && !stream_write_wait(e) {
		if _, stopped := quic.receive_stop_error(&s.transport, slot.id); stopped {
			_ = live_cancel_request(s, slot, .Peer_Reset)
			return false
		}

		die(s, "interim write")
		return false
	}

	slot.interim_at += n

	return slot.interim_at >= slot.interim_n
}

live_write_out :: proc(s: ^Live, out: ^Out_Stream) {
	if out.sent >= out.n {
		return
	}

	n, e := bounded_stream_write(
		&s.transport,
		out.id,
		out_waiting(out, quic.CONNECTION_STREAM_BYTES),
		false,
	)

	if e != .None && !stream_write_wait(e) {
		if critical_stream_stopped(&s.transport, out.id) {
			die_h3(s, "critical stream stopped", connection_error(.H3_Closed_Critical_Stream))
			return
		}

		die(s, "control write")
		return
	}

	out_advance(&s.qpack, out, n)
}

live_write_critical :: proc(s: ^Live) {
	for out in ([3]^Out_Stream{ &s.control, &s.encoder, &s.decoder }) {
		live_write_out(s, out)

		if s.dead || !out.opened {
			return
		}
	}
}

STREAM_WRITE_STEPS :: 320

live_write_response :: proc(s: ^Live, slot: ^In_Stream) {
	if slot.released {
		return
	}

	if !live_write_interim(s, slot) || !slot.ready {
		return
	}

	slot.rate_blocked = false
	if slot.request.method == "HEAD" ||
	   slot.response.status == .No_Content ||
	   slot.response.status == .Not_Modified {
		slot.body_at = len(slot.response.body)
		slot.stream_done = true
	}

	duplex := slot.extended && slot.response.duplex.resume != nil && int(slot.response.status) < 300

	for _ in 0 ..< STREAM_WRITE_STEPS {
		if !duplex {
			switch live_response_fill(s, slot) {
			case .Failed:
				return
			case .More:
				continue
			case .Held, .Full:
			}
		}

		if slot.response_at < slot.response_n {
			to := min(slot.response_n, slot.response_at + quic.CONNECTION_STREAM_BYTES)
			fin := to == slot.response_n && live_response_ended(slot) && !duplex
			n, e := bounded_stream_write(
				&s.transport,
				slot.id,
				slot.response_wire[slot.response_at:to],
				fin,
			)

			if e != .None && !stream_write_wait(e) {
				if _, stopped := quic.receive_stop_error(&s.transport, slot.id); stopped {
					_ = live_cancel_request(s, slot, .Peer_Reset)
					return
				}

				die(s, "response write")
				return
			}

			slot.response_at += n

			if slot.response_at < to {
				slot.rate_blocked = true
				return
			}

			if slot.response_at < slot.response_n {
				continue
			}

			slot.response_at = 0
			slot.response_n = 0

			if fin && n > 0 {
				live_response_sent(s, slot)
				return
			}
		}

		if duplex {
			if s.config.request_phases.enabled && slot.phase == .Connect_Accept {
				slot.phase = .Tunnel
				slot.phase_until = 0
			}

			_ = extended_server_step(s, slot)
			return
		}

		if !live_response_ended(slot) {
			switch live_response_fill(s, slot) {
			case .Held, .Failed:
				return
			case .More, .Full:
			}

			continue
		}

		_, e := bounded_stream_write(&s.transport, slot.id, nil, true)

		if stream_write_wait(e) {
			slot.rate_blocked = true
			return
		}

		if e != .None {
			if _, stopped := quic.receive_stop_error(&s.transport, slot.id); stopped {
				_ = live_cancel_request(s, slot, .Peer_Reset)
				return
			}

			die(s, "response fin")
			return
		}

		live_response_sent(s, slot)
		return
	}
}

Response_Fill :: enum u8 {
	More,
	Full,
	Held,
	Failed,
}

live_response_ended :: proc(slot: ^In_Stream) -> bool {
	if !slot.stream_done {
		return false
	}

	return slot.response_trailers_sent || len(slot.response.trailers) == 0
}

live_response_fill :: proc(s: ^Live, slot: ^In_Stream) -> Response_Fill {
	DATA_HEADER :: RESPONSE_PIECE_HEADER
	#assert(DATA_HEADER >= 1 + 2)
	CHUNK :: RESPONSE_PIECE

	if live_response_ended(slot) {
		return .Held
	}

	if slot.stream_done {
		if slot.response_n > 0 {
			return .Full
		}

		if !live_response_room(s, slot, trailer_frame_bound(slot.response.trailers)) {
			_ = live_stream_error(s, slot, .H3_Internal_Error, .Local)
			return .Failed
		}

		frame_n, trailer_error, trailer_error_scope := trailer_frame(
			&s.qpack,
			&s.enc,
			&s.encoder,
			slot.id,
			slot.response_wire[:],
			slot.response.trailers,
		)

		if trailer_error == .Limit_Exceeded || trailer_error == .Destination_Undersized {
			_ = live_stream_error(s, slot, .H3_Internal_Error, .Handler)
			return .Failed
		}

		if trailer_error != nil {
			die_h3(s, "response trailers", trailer_error, trailer_error_scope)
			return .Failed
		}

		slot.response_n = frame_n
		slot.response_trailers_sent = true
		return .More
	}

	if slot.response_n == 0 && !live_response_room(s, slot, DATA_HEADER + CHUNK) {
		_ = live_stream_error(s, slot, .H3_Internal_Error, .Local)
		return .Failed
	}

	if len(slot.response_wire) - slot.response_n < DATA_HEADER + CHUNK {
		return .Full
	}

	payload := slot.response_wire[slot.response_n + DATA_HEADER:][:CHUNK]
	count := 0

	if slot.body_at < len(slot.response.body) {
		count = copy(payload, slot.response.body[slot.body_at:])
		slot.body_at += count
	} else if slot.response.stream.next != nil {
		status: Stream_Status
		count, status = slot.response.stream.next(slot.response.stream.data, payload)

		if count < 0 || count > len(payload) {
			_ = live_stream_error(s, slot, .H3_Internal_Error, .Handler)
			return .Failed
		}

		switch status {
		case .Pending:
			if count != 0 {
				_ = live_stream_error(s, slot, .H3_Internal_Error, .Handler)
				return .Failed
			}

			return .Held
		case .Failed:
			_ = live_stream_error(s, slot, .H3_Internal_Error, .Handler)
			return .Failed
		case .Done:
			slot.stream_done = true
		case .Chunk:
			if count == 0 {
				_ = live_stream_error(s, slot, .H3_Internal_Error, .Handler)
				return .Failed
			}
		}

	} else {
		slot.stream_done = true
	}

	if count == 0 {
		return .More
	}

	header: [DATA_HEADER]u8
	header_n, e := frame_header_encode(header[:], FRAME_DATA, u64(count))

	if e != nil {
		die_h3(s, "response data", e, .None)
		return .Failed
	}

	at := slot.response_n + DATA_HEADER - header_n
	copy(slot.response_wire[at:], header[:header_n])

	if at > slot.response_n {
		copy(slot.response_wire[slot.response_n:], slot.response_wire[at:][:header_n + count])
	}

	slot.response_n += header_n + count
	return .More
}

live_response_sent :: proc(s: ^Live, slot: ^In_Stream) {
	unread := !slot.extended && !slot.request_body.done
	slot.request.completed = true
	slot.sent = true
	live_release(s, slot, .Completed)

	if unread && slot.refused == 0 {
		_ = live_cancel_request(s, slot, .Completed)
	}
}

live_send_application :: proc(s: ^Live) {
	live_receive_application(s)

	if s.dead || !live_requests_fit(s) {
		return
	}

	if _, e, e_scope := qpack_feed_encoder(&s.qpack, &s.dec, &s.decoder, nil); e != nil {
		die_h3(s, "encoder feedback", e, e_scope)
		return
	}

	for &stream in s.uni_streams {
		if stream.opened && stream.parsed < stream.contig {
			if !live_uni_advance(s, &stream) {
				return
			}
		}
	}

	for slot := s.requests.first; slot != nil; slot = slot.next {
		if slot.cancel_pending {
			if !live_cancel_request(s, slot, .Local) {
				return
			}
		}

		if slot.released {
			continue
		}

		if slot.qpack_waiting && !slot.dispatched {
			if !live_h3_stream(s, slot) {
				return
			}
		}

		if slot.qpack_waiting && live_body_open(slot) {
			live_body_unblock(s, slot)
		}

		if !live_body_settle(s, slot) {
			return
		}

		if slot.connect_backpressure {
			if !live_h3_stream(s, slot) {
				return
			}
		}
	}

	if !goaway_write_pending(&s.shutdown, .Server, &s.control) {
		die(s, "goaway queue")
		return
	}

	live_write_critical(s)

	for slot := s.requests.first; slot != nil; slot = slot.next {
		handler :=
			slot.dispatched &&
			slot.refused == 0 &&
			!slot.ready &&
			!slot.released &&
			!slot.cancel_pending

		if handler {
			live_rate_accounts(s, LIVE_NOW_LAZY, false)
		}

		prepared := live_prepare_response(s, slot)

		if handler {
			live_rate_accounts(s, LIVE_NOW_LAZY, true)
		}

		if !prepared {
			return
		}

		live_write_response(s, slot)

		if s.dead || !live_body_settle(s, slot) {
			return
		}

		if !live_response_rate(s, slot, LIVE_NOW_LAZY) {
			return
		}

		if !live_body_rate(s, slot, LIVE_NOW_LAZY) {
			return
		}

		if slot.released {
			live_slot_free(s, slot)
		}
	}

	server_shutdown_progress(s)

	if !s.dead && s.shutdown.pending && !s.shutdown.close_started {
		if !goaway_write_pending(&s.shutdown, .Server, &s.control) {
			die(s, "goaway queue")
			return
		}

		live_write_out(s, &s.control)
	}

	if !udp_flush(s.socket, &s.pending_output) {
		die(s, "pending send")
		return
	}

	if s.pending_output.n > 0 {
		if !pending_timers_serve(&s.transport) {
			die(s, "held timeout")
		}

		return
	}

	if s.shutdown.close_started &&
	   (s.transport.phase == .Draining || s.transport.phase == .Closed) {
		return
	}

	live_pump_application(s)

	if !s.dead && live_close_due(s) {
		if quic.close_with_application_error(&s.transport, u64(Error_Code.H3_No_Error)) == .None {
			s.shutdown.close_started = true
			live_pump_application(s)
		}
	}
}

live_pump_application :: proc(s: ^Live) {
	if s.pending_output.n > 0 {
		return
	}

	batch := udp_batch_take()

	if batch == nil {
		die(s, "send batch")
		return
	}

	now := transport_now_us()
	timer := quic.connection_timer(&s.transport, now)

	paced := timer.armed && timer.at <= now && timer.kind == .Pacing
	released := paced && quic.pacer_wake(&s.transport, now)

	if !released && timer.armed && timer.at <= now {
		packet := batch_slot(batch)
		n, e := quic.connection_on_timeout(&s.transport, now, packet)

		if e != .None && !transport_output_wait(e) {
			die(s, "application timeout")
			return
		}

		if n > 0 {
			if !udp_submit(
				s.socket,
				&s.pending_output,
				packet[:n],
				application_destination(&s.transport, s.migration_ready, s.peer),
				quic.output_ecn(&s.transport),
				&s.transport,
			) {
				die(s, "timeout send")
				return
			}
		}
	}

	for _ in 0 ..< 64 {
		if s.pending_output.n > 0 {
			break
		}

		slot := batch_slot(batch)
		n, destination, e := application_pump(
			&s.transport,
			s.migration_ready,
			s.peer,
			now,
			slot,
		)

		if transport_output_wait(e) || e == .Closed && s.shutdown.close_started {
			break
		}

		if e != .None {
			batch.count, batch.used = 0, 0
			die(s, "application pump")
			return
		}

		if n == 0 {
			break
		}

		ecn := quic.output_ecn(&s.transport)
		eliciting := quic.output_ack_eliciting(&s.transport)

		if quic.output_mtu_probe(&s.transport) {
			probe := quic.scratch_take()

			if probe == nil {
				batch.count, batch.used = 0, 0
				die(s, "send scratch")
				return
			}

			defer quic.scratch_give(probe)
			copy(probe[:n], slot[:n])

			if !batch_send_probe(
				s.socket,
				batch,
				&s.pending_output,
				&s.transport,
				probe[:n],
				destination,
				ecn,
			) {
				die(s, "application send")
				return
			}

			if s.pending_output.n > 0 {
				break
			}

			continue
		}

		if !batch_joins(batch, n, destination, ecn) {
			if !batch_flush(s.socket, batch, &s.pending_output, &s.transport, n) {
				die(s, "application send")
				return
			}

			if s.pending_output.n > 0 {
				break
			}
		}

		batch_add(batch, n, destination, ecn, eliciting)
	}

	if !batch_flush(s.socket, batch, &s.pending_output, &s.transport) {
		die(s, "application send")
	}
}

LIVE_NOW_LAZY :: min(i64)

live_rate_tick :: proc(s: ^Live, account: ^http.Rate_Account, at: i64, waiting: bool) {
	before := account.waiting
	http.rate_tick(account, at, waiting)
	live_rate_counted(s, before, waiting)
}

live_rate_pay :: proc(s: ^Live, slot: ^In_Stream) {
	buf := quic.find_buf(&s.transport, slot.id)

	if buf == nil {
		return
	}

	assert(buf.send_base >= slot.rate_paid)
	http.rate_pay(&slot.rate, i64(buf.send_base - slot.rate_paid))
	slot.rate_paid = buf.send_base
}

live_rate_clear :: proc(s: ^Live, account: ^http.Rate_Account) {
	live_rate_counted(s, account.waiting, false)
	account^ = {}
}

live_rate_counted :: proc(s: ^Live, before, after: bool) {
	if before && !after {
		assert(s.rate_waiting > 0)
		s.rate_waiting -= 1
	}

	if after && !before {
		s.rate_waiting += 1
	}
}

live_rate_accounts :: proc(s: ^Live, now: i64, skip: bool) {
	if s.rate_waiting == 0 {
		return
	}

	now := transport_now() if now == LIVE_NOW_LAZY else now
	assert(!s.rate_walked || now >= s.rate_walked_ms)

	if s.rate_walked && now == s.rate_walked_ms {
		return
	}

	s.rate_walked = true
	s.rate_walked_ms = now
	at := now * i64(time.Millisecond)

	for slot := s.requests.first; slot != nil; slot = slot.next {
		for account in ([2]^http.Rate_Account{ &slot.rate, &slot.request_body.rate }) {
			if skip {
				http.rate_skip(account, at)
			} else if account.waiting {
				http.rate_tick(account, at, true)
			}
		}
	}
}

live_response_rate :: proc(s: ^Live, slot: ^In_Stream, now: i64) -> bool {
	if !slot.ready || slot.extended || slot.cancel_pending {
		return true
	}

	tail: ^quic.Buf

	if slot.released {
		if !slot.sent {
			return true
		}

		tail = quic.find_buf(&s.transport, slot.id)

		if tail == nil || tail.reset {
			return true
		}

		if tail.n == 0 && (!tail.fin || tail.fin_acked) {
			return true
		}

		slot.rate_blocked = true
	}

	rate := i64(s.config.response_min_rate)

	if slot.request.response_min_rate != 0 {
		rate = i64(slot.request.response_min_rate)
	}

	if rate == 0 {
		rate = RESPONSE_MIN_RATE
	}

	if rate < 0 {
		live_rate_clear(s, &slot.rate)
		return true
	}

	slot.rate.rate = rate
	slot.rate.grace =
		s.config.response_rate_grace if s.config.response_rate_grace > 0 else RESPONSE_RATE_GRACE
	if !slot.rate_blocked && !slot.rate.waiting {
		return true
	}

	at := transport_now() if now == LIVE_NOW_LAZY else now
	live_rate_tick(s, &slot.rate, at * i64(time.Millisecond), slot.rate_blocked)
	live_rate_pay(s, slot)

	if !http.rate_failed(slot.rate) {
		return true
	}

	if tail == nil {
		return live_stream_error(s, slot, .H3_Request_Cancelled, .Deadline)
	}

	if quic.reset_stream_with_error(
		&s.transport,
		slot.id,
		u64(Error_Code.H3_Request_Cancelled),
	) == .None {
		slot.sent = false
		return true
	}

	live_deadline_close(s)

	return !s.dead
}

live_unproductive_spend :: proc(s: ^Live) -> bool {
	burst := s.config.unproductive_frames

	if burst < 0 {
		return true
	}

	if burst == 0 {
		burst = UNPRODUCTIVE_FRAMES
	}

	refill := i64(
		s.config.unproductive_refill if s.config.unproductive_refill > 0 else UNPRODUCTIVE_REFILL,
	)
	now := transport_now()

	if !s.unproductive_ready {
		s.unproductive_ready = true
		s.unproductive_left = burst
		s.unproductive_at = now
	}

	if earned := (now - s.unproductive_at) * refill / 1000; earned > 0 {
		s.unproductive_left = int(min(i64(burst), i64(s.unproductive_left) + earned))
		s.unproductive_at += earned * 1000 / refill
	}

	if s.unproductive_left > 0 {
		s.unproductive_left -= 1
		return true
	}

	die_h3(s, "unproductive streams", connection_error(.H3_Excessive_Load))

	return false
}

live_cancel_request :: proc(s: ^Live, slot: ^In_Stream, reason: Release_Reason) -> bool {
	slot.cancel_pending = true
	slot.qpack_waiting = false
	slot.discard = true
	live_release(s, slot, reason)
	assert(slot.released, "a request that waits for its cancellation is released")
	e := qpack_cancel_section(&s.qpack, &s.dec, &s.decoder, slot.id)

	if e == .Destination_Undersized {
		return true
	}

	if e != nil {
		die_h3(s, "section cancellation", e, .None)
		return false
	}

	slot.cancel_pending = false

	return true
}

live_adopt_config :: proc(s: ^Live) -> quic.Adopt_Config {
	credit := live_credit(s.config^)

	return {
		role = .Server,
		local_cid = s.scid[:],
		peer_cid = s.client_scid[:s.client_scid_len],
		limits = {
			max_data = s.peer_max_data,
			max_stream_data = s.peer_bidi_local,
			max_streams = 32,
			recv_max_data = credit.start.window,
			recv_max_stream_data = credit.start.stream_window,
			recv_max_uni_stream_data = credit.start.uni_stream_window,
			recv_max_streams = max(credit.start.streams[0], credit.start.streams[1]),
		},
		recv_streams = credit.start.streams,
		local_uni_streams = SERVER_UNI_STREAMS,
		most = credit.most,
		refused_packets = &s.server.refused_packets if s.server != nil else nil,
		windows = {
			send = SEND_STREAM_WINDOW,
			recv = RECEIVE_STREAM_WINDOW,
			send_pool = RECEIVE_CONNECTION_WINDOW,
			recv_pool = 0,
			allocator = live_allocator(s),
			store = s.config.stream_store,
			own = live_slot_own_block(s),
		},
		max_datagram = 1200,
		next_send_pn = s.next_pn[2],
		next_handshake_send_pn = s.next_pn[1],
		largest_recv_pn = s.ack_win[2].base,
		have_largest_recv = s.ack_win[2].have,
		recv_bits = s.ack_win[2].bits,
		directional_limits = true,
		peer_max_data = s.peer_max_data,
		peer_bidi_local = s.peer_bidi_local,
		peer_uni = s.peer_uni,
		peer_uni_streams = s.peer_uni_streams,
		raise_stream_limits = true,
		cid_shard = s.cid_shard,
		reader = { take = live_stream_take, user = s, holds = true },
		keys = &s.server.ln.keys if s.server != nil else nil,
	}
}

client_result_header :: proc(result: ^Client_Result, index: int) -> (Field, bool) {
	if result == nil || index < 0 || index >= result.header_count {
		return {}, false
	}

	h := result.header_offsets[index]

	return {
			name = string(result.header_storage[h.name:h.name + h.length_name]),
			value = string(result.header_storage[h.value:h.value + h.length_value]),
		},
		true
}

client_head_bytes :: proc(request: Client_Request) -> int {
	return request.max_head_bytes if request.max_head_bytes > 0 else CLIENT_HEAD_BYTES
}

client_save_header :: proc(c: ^Client, f: Field) -> bool {
	if c.header_count >= len(c.header_offsets) { return false }
	if len(f.name) + len(f.value) > len(c.header_storage) - c.header_bytes { return false }

	h := Header_Offset {
		name         = c.header_bytes,
		length_name  = len(f.name),
		value        = c.header_bytes + len(f.name),
		length_value = len(f.value),
	}

	copy(c.header_storage[h.name:], f.name)
	copy(c.header_storage[h.value:], f.value)
	c.header_bytes += len(f.name) + len(f.value)
	c.header_offsets[c.header_count] = h
	c.header_count += 1

	return true
}

client_request_valid :: proc(r: Client_Request) -> bool {
	if r.body_sink != nil && r.body_sink.write == nil {
		return false
	}

	if !qpack_config_valid(r.qpack) || len(r.trailers) > 32 {
		return false
	}

	if checked, _ := trailers_check(r.trailers); checked != nil {
		return false
	}

	if len(r.method) == 0 { return false }
	if len(r.method) > 16 { return false }
	if len(r.target) == 0 { return false }
	if len(r.target) > 256 { return false }
	if r.target[0] != '/' { return false }
	if len(r.authority) == 0 { return false }
	if len(r.authority) > 300 { return false }
	if len(r.headers) > 60 { return false }
	if r.max_response_bytes < 0 { return false }
	if r.max_head_bytes < 0 { return false }
	if r.max_head_bytes > CLIENT_HEAD_BYTES { return false }
	if r.max_informational < 0 { return false }
	if !receive_buffer_valid(r.receive_buffer_bytes) { return false }

	if r.upload != nil {
		if len(r.body) > 0 {
			return false
		}

		if r.upload.next != nil {
			if r.upload.content_length < -1 {
				return false
			}

		} else if r.upload.read == nil || r.upload.content_length < 0 {
			return false
		}
	}

	fields: [64]Field
	fields[0] = { ":method", r.method, false }
	fields[1] = { ":scheme", "https", false }
	fields[2] = { ":authority", r.authority, false }
	fields[3] = { ":path", r.target, false }
	copy(fields[4:], r.headers)

	if checked, _ := section_check(fields[:4 + len(r.headers)], .Request); checked != nil {
		return false
	}

	total := len(r.method) + len(r.target) + len(r.authority) + 64

	for f in r.headers {
		if len(f.name) == 0 || f.name[0] == ':' {
			return false
		}

		if f.name == "content-length" {
			value, valid := content_length_value(f.value)

			if !valid {
				return false
			}

			want := i64(len(r.body))

			if r.upload != nil {
				want = r.upload.content_length
			}

			if value != want {
				return false
			}
		}

		total += len(f.name) + len(f.value) + 32
	}

	return total <= 6500
}

client_exchange_request :: proc(
	result: ^Client_Result,
	address: net.Endpoint,
	name: string,
	request: Client_Request,
	roots: []^x509.Certificate,
	deadline: time.Time,
) {
	pool: Pool
	defer pool_close(&pool)
	pool_exchange_request(result, &pool, address, name, request, roots, deadline)
}

client_keys :: proc(c: ^Client) -> ^quic.Key_Cache {
	if c.keys.count == 0 {
		quic.key_cache_add(&c.keys, &c.key_slot)
	}

	return &c.keys
}

client_adopt :: proc(c: ^Client) -> bool {
	if c.early_started && c.finished_sent && quic.early(&c.transport) {
		return client_early_confirm(c)
	}

	if c.adopted {
		return true
	}

	if !c.finished_sent {
		return client_fail(c, .Protocol, "application before finished")
	}

	e := quic.adopt_established(
		&c.transport,
		&c.hs,
		{
			role = .Client,
			local_cid = c.scid[:c.scid_len],
			peer_cid = c.dcid[:c.dcid_len],
			limits = {
				max_data = c.peer_data,
				max_stream_data = c.peer_bidi,
				max_streams = 32,
				recv_max_data = RECEIVE_CONNECTION_WINDOW,
				recv_max_stream_data = RECEIVE_STREAM_WINDOW,
				recv_max_streams = max(CLIENT_BIDI_STREAMS, CLIENT_UNI_STREAMS),
			},
			windows = {
				send = SEND_STREAM_WINDOW,
				recv = RECEIVE_STREAM_WINDOW,
				send_pool = RECEIVE_CONNECTION_WINDOW,
				recv_pool = 0,
				allocator = context.allocator,
			},
			max_datagram = 1200,
			next_send_pn = c.next_pn[2],
			next_handshake_send_pn = c.next_pn[1],
			largest_recv_pn = c.ack_win[2].base,
			recv_bits = c.ack_win[2].bits,
			have_largest_recv = c.ack_win[2].have,
			directional_limits = true,
			peer_max_data = c.peer_data,
			peer_bidi_remote = c.peer_bidi,
			peer_uni = c.peer_uni,
			peer_bidi_streams = c.peer_bidi_n,
			peer_uni_streams = c.peer_uni_n,
			keys = client_keys(c),
		},
	)

	if e != .None {
		return client_fail(c, .Protocol, "application adoption")
	}; c.adopted = true
	client_receive_limits(c)
	if !client_timing_adopt(c) {
		return client_fail(c, .Protocol, "timing adoption")
	}

	{
		token: []u8
		if c.have_peer_reset_token {
			token = c.peer_reset_token[:]
		}

		if migration_error := quic.migration_enable(
			&c.transport,
			c.peer,
			c.peer_active_cid,
			c.peer_disables_migration,
			nil,
			token,
		); migration_error != .None {
			return client_fail(c, .Protocol, "migration config")
		}

		c.migration_ready = true
	}

	if !client_decline_preferred_address(c) {
		return false
	}

	quic.ecn_enable(&c.transport, c.request.ecn && c.ecn_capable, transport_now_us())
	handshake_ecn_adopt(&c.handshake_ecn, &c.transport)

	if !c.codec_ready {
		c.head_bytes = client_head_bytes(c.request)

		if e := qpack_transport_init(
			&c.qpack,
			&c.enc,
			&c.dec,
			c.qpack.config,
			u64(c.head_bytes),
			c.head_bytes,
			CLIENT_HEAD_FIELDS,
		);
		   e != nil {
			return client_fail(c, .Protocol, "codec")
		}

		c.codec_ready = true
	}

	c.control.id = 2
	c.encoder_out.id = 6
	c.decoder_out.id = 10
	settings := [?]Setting {
		{ SETTING_QPACK_MAX_TABLE_CAPACITY, u64(c.qpack.config.table_capacity) },
		{ SETTING_QPACK_BLOCKED_STREAMS, u64(c.qpack.config.blocked_streams) },
		{ SETTING_MAX_FIELD_SECTION_SIZE, u64(c.head_bytes) },
	}

	n, e2, _ := encode_control(c.control.small[:], settings[:])

	if e2 != nil {
		return client_fail(c, .Protocol, "control")
	}; c.control.n = n
	c.encoder_out.small[0] = u8(STREAM_ENCODER)
	c.encoder_out.n = 1
	c.decoder_out.small[0] = u8(STREAM_DECODER)
	c.decoder_out.n = 1

	return true
}

client_application_receive :: proc(c: ^Client) -> bool {
	if critical_stream_stopped(&c.transport, c.control.id, c.encoder_out.id, c.decoder_out.id) {
		return client_fail_code(c, .Protocol, "critical stream stopped", .H3_Closed_Critical_Stream)
	}

	readable: [quic.CONNECTION_STREAMS]u64

	for id in quic.readable_ids(&c.transport, readable[:]) {
		if !quic.stream_readable(&c.transport, id) {
			continue
		}

		if id & 3 == 1 {
			return client_fail_code(
				c,
				.Protocol,
				"server bidirectional stream",
				.H3_Stream_Creation_Error,
			)
		}

		if id & 3 == 0 && id != c.want_id && client_connect_find(c, id) == nil {
			if id >= c.next_bidi {
				return client_fail(c, .Protocol, "unopened response stream")
			}

			discarded: [1024]u8

			for _ in 0 ..< 8 {
				n, fin, read_error := quic.read(&c.transport, id, discarded[:])

				if read_error != .None || n == 0 || fin {
					break
				}
			}

			continue
		}

		stream := client_stream(c, id)

		if stream == nil {
			return client_fail(c, .Protocol, "stream capacity")
		}

		if stream.discard {
			if quic.receive_reset(&c.transport, id) {
				stream.fin = true
			}

			scratch: [1024]u8

			for _ in 0 ..< 8 {
				n, fin, error := quic.read(&c.transport, id, scratch[:])

				if fin {
					stream.fin = true
				}

				if error != .None || n == 0 || fin {
					break
				}
			}

			continue
		}

		if quic.receive_reset(&c.transport, id) {
			if code, reported := quic.receive_reset_error(&c.transport, id); reported {
				stream.reset_code = code
				if id == c.want_id {
					c.reset_code = code
				}
			}

			if id & 2 != 0 && (!stream.opened || !qpack_critical_stream(stream.class)) {
				stream.discard = true
				continue
			}

			if id & 2 == 0 {
				handled, connect_ok := extended_client_receive(c, stream)

				if !connect_ok {
					return false
				}

				if handled {
					continue
				}

				if code, _ := quic.receive_reset_error(&c.transport, id);
				   code == u64(Error_Code.H3_Request_Rejected) {
					client_exchange_error(
						c,
						stream,
						.Request_Rejected,
						"request rejected",
						.H3_Request_Cancelled,
					)
					continue
				}

				client_exchange_error(
					c,
					stream,
					.Peer_Reset,
					"response reset",
					.H3_Request_Cancelled,
				)
				continue
			}

			return client_fail_code(
				c,
				.Protocol,
				"critical stream reset",
				.H3_Closed_Critical_Stream,
			)
		}

		for {
			if stream.qpack_waiting || stream.connect_backpressure || stream.body_backpressure {
				handled, connect_ok := extended_client_receive(c, stream)

				if !connect_ok {
					return false
				}

				if !handled {
					client_parse_response(c, stream)
				}

				if c.dead {
					return false
				}

				if stream.qpack_waiting || stream.connect_backpressure || stream.body_backpressure {
					break
				}
			}

			if stream.parsed > 0 {
				copy(stream.buf[:], stream.buf[stream.parsed:stream.n])
				stream.n -= stream.parsed
				stream.parsed = 0
			}

			if stream.n == len(stream.buf) {
				return client_fail(c, .Body_Limit, "frame limit")
			}

			n, fin, e := quic.read(&c.transport, id, stream.buf[stream.n:])

			if e != .None {
				return client_fail(c, .Protocol, "stream read")
			}

			stream.n += n
			stream.fin = fin
			handled, connect_ok := extended_client_receive(c, stream)

			if !connect_ok {
				return false
			}

			if handled {} else if id == c.want_id {
				client_parse_response(c, stream)
			} else if id & 2 != 0 {
				if !client_application_uni(c, stream) {
					return false
				}
			}

			if c.dead {
				return false
			}

			if stream.qpack_waiting { break }
			if stream.connect_backpressure { break }
			if stream.body_backpressure { break }
			if n == 0 { break }
			if fin { break }
		}
	}

	if _, e, e_scope := qpack_feed_encoder(&c.qpack, &c.dec, &c.decoder_out, nil); e != nil {
		return client_fail_code(
			c,
			.Protocol,
			"encoder feedback",
			error_code_or(e, e_scope, .Qpack_Encoder_Stream_Error),
		)
	}

	for &stream in c.streams {
		if !stream.used {
			continue
		}

		if stream.qpack_waiting || stream.connect_backpressure || stream.body_backpressure {
			handled, ok := extended_client_receive(c, &stream)

			if !ok {
				return false
			}

			if !handled {
				client_parse_response(c, &stream)
			}

			if c.dead {
				return false
			}
		}

		if stream.opened && stream.id & 2 != 0 && stream.parsed < stream.n {
			if !client_application_uni(c, &stream) {
				return false
			}
		}
	}

	return true
}

client_application_out :: proc(c: ^Client, out: ^Out_Stream) -> bool {
	if out.sent >= out.n {
		return true
	}

	n, e := bounded_stream_write(
		&c.transport,
		out.id,
		out_waiting(out, quic.CONNECTION_STREAM_BYTES),
		false,
	)

	if e != .None && !stream_write_wait(e) {
		if critical_stream_stopped(&c.transport, out.id) {
			return client_fail_code(
				c,
				.Protocol,
				"critical stream stopped",
				.H3_Closed_Critical_Stream,
			)
		}

		return client_fail(c, .Protocol, "control write")
	}

	out_advance(&c.qpack, out, n)

	return true
}

client_application_request :: proc(c: ^Client) -> bool {
	if !c.request_queued || c.request_fin {
		return true
	}

	if !c.request_headers_ready {
		fields: [65]Field
		fields[0] = { ":method", c.request.method, false }
		fields[1] = { ":scheme", "https", false }
		fields[2] = { ":authority", c.request.authority, false }
		fields[3] = { ":path", c.request.target, false }
		copy(fields[4:], c.request.headers)
		count := 4 + len(c.request.headers)
		length: [24]u8
		have_length := false

		for f in c.request.headers {
			if f.name == "content-length" {
				have_length = true
			}
		}

		pushed := c.request.upload != nil && c.request.upload.next != nil

		if !have_length && !(pushed && c.request.upload.content_length < 0) {
			n := i64(len(c.request.body))

			if c.request.upload != nil {
				n = c.request.upload.content_length
			}

			fields[count] = { "content-length", fmt.bprintf(length[:], "%d", n), false }
			count += 1
		}

		block: [7000]u8

		if e, _ := section_check(fields[:count], .Request); e != nil {
			return client_fail(c, .Invalid_Request, "request headers")
		}

		if e := qpack_prepare_fields(&c.qpack, &c.enc, &c.encoder_out, fields[:count]); e != nil {
			return client_fail(c, .Protocol, "request compression")
		}

		bn, e, _ := headers_encode(&c.enc, c.want_id, block[:], fields[:count], .Request)

		if e != nil {
			if stream := client_stream(c, c.want_id); stream != nil && c.adopted {
				client_exchange_error(
					c,
					stream,
					.Invalid_Request,
					"request header encoding",
					.H3_Request_Cancelled,
				)
				return true
			}

			return client_fail(c, .Invalid_Request, "request header encoding")
		}

		hn, he := frame_encode(c.request_wire[:], FRAME_HEADERS, block[:bn])

		if he != nil {
			return client_fail(c, .Invalid_Request, "request header frame")
		}

		c.request_n = hn
		c.request_headers_ready = true
	}

	pulled := false

	for _ in 0 ..< STREAM_WRITE_STEPS {
		if c.request_at < c.request_n {
			piece := c.request_wire[c.request_at:min(c.request_n, c.request_at +
				quic.CONNECTION_STREAM_BYTES)]
			n, e :=
				bounded_stream_write(&c.transport, c.want_id, piece, false); if e != .None &&
				!stream_write_wait(e) {
				if _, stopped := quic.receive_stop_error(&c.transport, c.want_id); stopped {
					c.request_fin = true
					return true
				}

				return client_fail(c, .Protocol, "request write")
			}

			if n > 0 {
				c.request_on_wire = true
			}

			c.request_at += n

			if n < len(piece) {
				return true
			}

			if c.request_at < c.request_n {
				continue
			}
		}

		c.request_at = 0
		c.request_n = 0
		chunk: [1024]u8
		n := 0

		if upload := c.request.upload; upload != nil && upload.next != nil {
			if !c.upload_ended {
				status: Upload_Status
				n, status = upload.next(upload.data, chunk[:])
				failed := status == .Failed || n < 0 || n > len(chunk)

				if !failed && upload.content_length >= 0 {
					failed = i64(n) > upload.content_length - c.upload_read
				}

				if !failed && status == .End && upload.content_length >= 0 {
					failed = c.upload_read + i64(n) != upload.content_length
				}

				if failed {
					if stream := client_stream(c, c.want_id); stream != nil && c.adopted {
						client_exchange_error(
							c,
							stream,
							.Source,
							"upload source",
							.H3_Request_Cancelled,
						)
						c.request_fin = true
						return true
					}

					return client_fail(c, .Source, "upload source")
				}

				if n == 0 && status != .End {
					return true
				}

				if status == .End {
					c.upload_ended = true
				}

				c.upload_read += i64(n)
			}

		} else if c.request.upload != nil {
			left := c.request.upload.content_length - c.upload_read

			if left > 0 && pulled {
				return true
			}

			if left > 0 {
				pulled = true
				ok: bool
				n, ok = c.request.upload.read(
					c.request.upload.data,
					chunk[:min(i64(len(chunk)), left)],
				)

				if !ok || n <= 0 || i64(n) > left || n > len(chunk) {
					if stream := client_stream(c, c.want_id); stream != nil && c.adopted {
						client_exchange_error(
							c,
							stream,
							.Source,
							"upload source",
							.H3_Request_Cancelled,
						)
						c.request_fin = true
						return true
					}

					return client_fail(c, .Source, "upload source")
				}

				c.upload_read += i64(n)
			}

		} else if c.request_body_at < len(c.request.body) {
			n = copy(chunk[:], c.request.body[c.request_body_at:])
			c.request_body_at += n
		}

		if n > 0 {
			fn, e := frame_encode(c.request_wire[:], FRAME_DATA, chunk[:n])

			if e != nil {
				return client_fail(c, .Protocol, "request data")
			}

			c.request_n = fn
			continue
		}

		trailers := c.request.trailers

		if upload := c.request.upload;
		   upload != nil &&
		       upload.next != nil &&
		       upload.trailers != nil &&
		       !c.request_trailers_sent {
			trailers = upload.trailers(upload.data)
		}

		if !c.request_trailers_sent && len(trailers) > 0 {
			frame_n, trailer_error, _ := trailer_frame(
				&c.qpack,
				&c.enc,
				&c.encoder_out,
				c.want_id,
				c.request_wire[:],
				trailers,
			)

			if trailer_error != nil {
				if stream := client_stream(c, c.want_id); stream != nil && c.adopted {
					client_exchange_error(
						c,
						stream,
						.Invalid_Request,
						"request trailers",
						.H3_Request_Cancelled,
					)
					return true
				}

				return client_fail(c, .Invalid_Request, "request trailers")
			}

			c.request_n = frame_n
			c.request_trailers_sent = true
			continue
		}

		_, e := quic.write(&c.transport, c.want_id, nil, true)

		if e == .Capacity {
			return true
		}

		if e != .None {
			if _, stopped := quic.receive_stop_error(&c.transport, c.want_id); stopped {
				c.request_fin = true
				return true
			}

			return client_fail(c, .Protocol, "request fin")
		}

		c.request_fin = true
		return true
	}

	return true
}

client_application_drive :: proc(c: ^Client) -> bool {
	if !client_adopt(c) {
		return false
	}

	if !client_cancel_sections(c) || !extended_client_pump(c) || !client_application_receive(c) {
		return false
	}

	if client_peer_draining(c) {
		if c.response_ready || client_response_buffered(c) {
			return true
		}

		return client_fail(c, .Peer_Closed, "peer closed")
	}

	if !client_application_out(c, &c.control) { return false }
	if !client_application_out(c, &c.encoder_out) { return false }
	if !client_application_out(c, &c.decoder_out) { return false }
	if !client_application_request(c) { return false }

	if !goaway_write_pending(&c.shutdown, .Client, &c.control) {
		return client_fail(c, .Protocol, "goaway queue")
	}

	if !client_application_out(c, &c.control) {
		return false
	}

	if !udp_flush(c.socket, &c.pending_output) {
		return client_fail(c, .Network, "pending send")
	}

	if c.pending_output.n > 0 {
		if !pending_timers_serve(&c.transport) {
			return client_fail(c, .Protocol, "held timeout")
		}

		return true
	}

	packet := quic.scratch_take()

	if packet == nil {
		return client_fail(c, .Network, "send scratch")
	}

	defer quic.scratch_give(packet)
	now := transport_now_us()
	timer := quic.connection_timer(&c.transport, now)

	paced := timer.armed && timer.at <= now && timer.kind == .Pacing
	released := paced && quic.pacer_wake(&c.transport, now)

	if !released && timer.armed && timer.at <= now {
		n, e := quic.connection_on_timeout(&c.transport, now, packet[:])

		if e != .None && !transport_output_wait(e) {
			return client_fail(c, .Protocol, "application timeout")
		}

		if n > 0 {
			if !udp_submit(
				c.socket,
				&c.pending_output,
				packet[:n],
				application_destination(&c.transport, c.migration_ready, c.peer),
				quic.output_ecn(&c.transport),
				&c.transport,
			) {
				return client_fail(c, .Network, "send")
			}
		}
	}

	for _ in 0 ..< 64 {
		if c.pending_output.n > 0 {
			break
		}

		n, destination, e := application_pump(
			&c.transport,
			c.migration_ready,
			c.peer,
			now,
			packet[:],
		)

		if transport_output_wait(e) {
			break
		}

		if e != .None {
			return client_fail(c, .Protocol, "application pump")
		}

		if n == 0 {
			break
		}

		if !udp_submit(
			c.socket,
			&c.pending_output,
			packet[:n],
			destination,
			quic.output_ecn(&c.transport),
			&c.transport,
		) {
			return client_fail(c, .Network, "send")
		}
	}

	return true
}

client_application_uni :: proc(c: ^Client, s: ^Client_Stream) -> bool {
	if s.discard {
		s.parsed = s.n
		return true
	}

	if !s.opened {
		class, _, n, e := uni_preamble(s.buf[s.parsed:s.n])

		if e == .Need_Input {
			return true
		}

		if e != nil {
			return client_fail_code(
				c,
				.Protocol,
				"uni preface",
				error_code_or(e, .Connection, .H3_Frame_Error),
			)
		}

		if e, _ = uni_accept(&c.ends, class); e != nil {
			return client_fail_code(
				c,
				.Protocol,
				"duplicate critical stream",
				error_code_or(e, .Connection, .H3_Stream_Creation_Error),
			)
		}

		if class == .Push {
			return client_fail_code(c, .Protocol, "push without grant", .H3_Id_Error)
		}

		s.class = class
		s.message.class = class
		s.opened = true
		s.parsed += n
	}

	if s.class == .Grease {
		s.discard = true
		s.parsed = s.n
		return true
	}

	if s.fin {
		return client_fail_code(c, .Protocol, "critical stream closed", .H3_Closed_Critical_Stream)
	}

	if s.class == .Encoder {
		n, e, e_scope := qpack_feed_encoder(&c.qpack, &c.dec, &c.decoder_out, s.buf[s.parsed:s.n])
		s.parsed += n

		if e != nil {
			return client_fail_code(
				c,
				.Protocol,
				"encoder stream",
				error_code_or(e, e_scope, .Qpack_Encoder_Stream_Error),
			)
		}

		return true
	}

	if s.class == .Decoder {
		n, e, e_scope := qpack_feed_decoder(&c.qpack, &c.enc, s.buf[s.parsed:s.n])
		s.parsed += n

		if e != nil {
			return client_fail_code(
				c,
				.Protocol,
				"decoder stream",
				error_code_or(e, e_scope, .Qpack_Decoder_Stream_Error),
			)
		}

		return true
	}

	for s.parsed < s.n {
		f, used, whole, e, e_scope := control_next(
			s.buf[s.parsed:s.n],
			&s.message,
			.Server,
			&s.frame_remaining,
		)

		if e == .Need_Input {
			return true
		}

		if e != nil {
			return client_control_failure(c, e, e_scope)
		}

		s.parsed += used

		if !whole {
			continue
		}

		if f.type == FRAME_GOAWAY {
			if !client_goaway_frame(c, f.payload) {
				return false
			}
		}

		if f.type == FRAME_SETTINGS {
			settings: [64]Setting
			count, settings_error, settings_scope := settings_decode(f.payload, settings[:])

			if settings_error != nil {
				return client_fail_code(
					c,
					.Protocol,
					"settings",
					error_code_or(settings_error, settings_scope, .H3_Settings_Error),
				)
			}

			peer, apply_error, apply_scope := settings_apply(settings[:count])

			if apply_error != nil {
				return client_fail_code(
					c,
					.Protocol,
					"settings values",
					error_code_or(apply_error, apply_scope, .H3_Settings_Error),
				)
			}

			if !early_client_peer_settings(c, peer) {
				return false
			}

			c.connect_allowed = peer.enable_connect_protocol

			if e, e_scope = qpack_peer_settings(&c.qpack, &c.enc, &c.encoder_out, peer); e != nil {
				return client_fail_code(
					c,
					.Protocol,
					"qpack settings",
					error_code_or(e, e_scope, .H3_Settings_Error),
				)
			}
		}
	}

	return true
}

Early_Request_Policy :: proc(data: rawptr, request: ^Server_Request) -> bool
live_early_policy_valid :: proc(
	tickets: ^tls.Server_Ticket_Config,
	policy: Early_Request_Policy,
) -> bool {
	if tickets == nil {
		return true
	}

	if policy == nil && tickets.early_data != nil && tickets.early_data.no_anti_replay {
		return false
	}

	copy := tickets^
	early: tls.Server_Early_Data_Config
	profile := [1]u8{ 1 }

	if policy == nil {
		copy.early_data = nil
	} else if tickets.early_data != nil {
		early = tickets.early_data^
		early.profile = profile[:]
		early.compatible = early_profile_compatible
		copy.early_data = &early
	}

	return tls.server_ticket_config_valid(&copy)
}

live_early_configure :: proc(s: ^Live) -> ^tls.Server_Ticket_Config {
	if s.config.tickets == nil {
		return nil
	}

	s.ticket_policy = s.config.tickets^

	if s.config.early_request_policy == nil || s.config.tickets.early_data == nil {
		s.ticket_policy.early_data = nil
		return &s.ticket_policy
	}

	s.early_policy = s.config.tickets.early_data^
	parameters: [256]u8
	credit := live_credit(s.config^)
	n := live_transport_parameters(
		parameters[:],
		nil,
		nil,
		idle_config_ms(s.config.idle),
		credit.start,
	)
	settings := Peer_Settings {
		qpack_max_table         = u64(s.config.qpack.table_capacity),
		qpack_blocked_streams   = u32(s.config.qpack.blocked_streams),
		max_field_section       = request_section_size(s.config^),
		enable_connect_protocol = s.config.enable_connect_protocol,
	}

	size, ok := early_profile_context(parameters[:n], settings, s.early_profile[:])

	if !ok {
		s.early_policy.profile = nil
	} else {
		s.early_policy.profile = s.early_profile[:size]
	}

	s.early_policy.compatible = early_profile_compatible
	s.ticket_policy.early_data = &s.early_policy

	return &s.ticket_policy
}

live_early_start :: proc(s: ^Live, secret: []u8) -> bool {
	if s.early_started ||
	   !tls.server_handshake_early_accepted(&s.owner) ||
	   s.config.early_request_policy == nil {
		die(s, "early secret state")
		return false
	}

	if quic.handshake_install_zero_rtt_read(&s.hs, secret) != .None {
		die(s, "early read keys")
		return false
	}

	destination := s.odcid[:s.odcid_len]

	if s.retry.validated {
		destination = s.retry.claims.retry_source_id[:s.retry.claims.retry_source_id_len]
	}

	if e := quic.adopt_early(&s.transport, &s.hs, live_adopt_config(s), destination); e != .None {
		live_adoption_refused(s, e, "early receive adoption")
		return false
	}

	s.early_started = true

	if !live_timing_adopt(s) {
		die(s, "early timing")
		return false
	}

	s.peer_identity = tls.server_handshake_early_identity(&s.owner)

	return true
}

live_early_ingest :: proc(s: ^Live, packet: []u8) -> bool {
	if !s.early_started && !s.early_confirmed {
		return true
	}

	from := s.incoming_peer

	if from.address == nil {
		from = s.peer
	}

	if e := quic.ingest_early_ecn(
		&s.transport,
		transport_now_us(),
		from,
		packet,
		s.incoming_metadata.ecn,
		s.incoming_metadata.ecn_valid && !s.incoming_metadata.control_truncated,
	); e != .None && e != .Discarded {
		die_num(s, "early packet", u64(e))
		return false
	}

	if code, application, closed := quic.peer_close(&s.transport); closed {
		live_peer_closed(s, code, application)
		return false
	}

	live_receive_application(s)

	if s.dead {
		return false
	}

	for slot := s.requests.first; slot != nil; slot = slot.next {
		if slot.dispatched && !slot.ready && !slot.released {
			if !live_prepare_response(s, slot) {
				return false
			}
		}
	}

	return !s.dead
}

live_early_confirm :: proc(s: ^Live) -> bool {
	if !s.early_started || !s.complete {
		return false
	}

	if e := quic.confirm_early(
		&s.transport,
		&s.hs,
		live_adopt_config(s),
		true,
		transport_now_us(),
		s.peer,
	);
	   e != .None {
		die(s, "early receive confirmation")
		return false
	}

	s.adopted = true

	if !live_timing_adopt(s) {
		die(s, "early timing"); return false
	}; s.early_started = false; s.early_confirmed = true
	if s.send_n[2] > 0 {
		tickets := s.crypto.send[2][:s.send_n[2]]

		if e := quic.queue_post_handshake(&s.transport, tickets); e != .None && e != .Allocation {
			die(s, "early ticket queue"); return false
		}; s.send_at[2] = s.send_n[2]
	}

	if e := quic.migration_enable(
		&s.transport,
		s.peer,
		s.peer_active_cid,
		s.peer_disables_migration,
		nil,
		nil,
		s.config.reset,
	); e != .None {
		die(s, "early migration config"); return false
	}; s.migration_ready = true
	quic.ecn_enable(&s.transport, s.config.ecn && s.ecn_capable, transport_now_us())
	handshake_ecn_adopt(&s.handshake_ecn, &s.transport)
	live_handshake_free(s)

	return true
}

Request_Phase_Policy :: struct {
	enabled:                                                           bool,
	header, body, large_body, response, connect_accept, connect_close: time.Duration,
	large_body_threshold:                                              int,
}

Request_Phase :: enum {
	None,
	Header,
	Body,
	Handler,
	Response,
	Connect_Accept,
	Tunnel,
	Connect_Closing,
	Terminal,
}

request_phases_valid :: proc(policy: Request_Phase_Policy) -> bool {
	if !policy.enabled {
		return true
	}

	if policy.large_body_threshold < 0 {
		return false
	}

	for duration in ([6]time.Duration {
			policy.header,
			policy.body,
			policy.large_body,
			policy.response,
			policy.connect_accept,
			policy.connect_close,
		}) {
		if duration <= 0 || duration > 24 * time.Hour {
			return false
		}
	}

	return true
}

request_phase_begin :: proc(
	s: ^Live,
	slot: ^In_Stream,
	phase: Request_Phase,
	duration: time.Duration,
	now: i64,
) {
	if !s.config.request_phases.enabled || slot.released {
		return
	}

	slot.phase = phase
	slot.phase_until = quic.idle_saturating_add(now, handshake_budget_ms(duration))
}

request_phase_headers :: proc(s: ^Live, slot: ^In_Stream, now: i64) -> bool {
	if !s.config.request_phases.enabled {
		return true
	}

	duration := s.config.request_phases.body

	for field in slot.request.headers {
		if field.name != "content-length" {
			continue
		}

		length, valid := content_length_value(field.value)

		if !valid {
			return live_message_error(s, slot)
		}

		if length > i64(s.config.request_phases.large_body_threshold) {
			duration = s.config.request_phases.large_body
		}
	}

	request_phase_begin(s, slot, .Body, duration, now)

	return true
}

request_phase_tick_at :: proc(s: ^Live, now: i64) -> bool {
	if !s.config.request_phases.enabled {
		return true
	}

	for slot := s.requests.first; slot != nil; slot = slot.next {
		if !request_phase_tick_slot_at(s, slot, now) {
			return false
		}
	}

	return !s.dead
}

request_phase_tick_slot_at :: proc(s: ^Live, slot: ^In_Stream, now: i64) -> bool {
	if !s.config.request_phases.enabled { return true }
	if slot.released { return true }
	if slot.phase == .None { return true }
	if slot.phase == .Tunnel { return true }
	if slot.phase == .Terminal { return true }

	if now < slot.phase_until || s.phase_hold {
		return true
	}

	slot.phase = .Terminal

	if !live_stream_reset(s, slot, .H3_Request_Cancelled) {
		return false
	}

	return live_cancel_request(s, slot, .Deadline)
}

stream_write_wait :: proc(error: quic.Connection_Error) -> bool {
	return error == .Capacity || error == .Flow_Control
}

bounded_stream_write :: proc(
	transport: ^quic.Connection,
	id: u64,
	data: []u8,
	fin: bool,
) -> (int, quic.Connection_Error) {
	if len(data) == 0 {
		return quic.write(transport, id, data, fin)
	}

	assert(len(data) <= quic.CONNECTION_STREAM_BYTES)
	#assert(quic.CONNECTION_STREAM_BYTES <= 256)
	n, error := quic.write(transport, id, data, fin)

	if error != .Flow_Control || n != 0 || len(data) == 1 {
		return n, error
	}

	amount := max(1, len(data) / 2)

	for _ in 0 ..< 8 {
		n, error = quic.write(transport, id, data[:amount], false)

		if error != .Flow_Control || n != 0 || amount == 1 {
			assert(n < len(data))
			return n, error
		}

		amount = max(1, amount / 2)
	}

	return 0, .Flow_Control
}

request_phase_handler_start :: proc(s: ^Live, slot: ^In_Stream, duration: time.Duration, now: i64) {
	if s.config.request_phases.enabled {
		slot.handler_until = quic.idle_saturating_add(now, handshake_budget_ms(duration))
	}
}

Goaway_State :: struct {
	received, sent, pending, local_draining: bool,
	received_id, sent_id, pending_id:        u64,
	have_admitted:                           bool,
	highest_admitted:                        u64,
	close_started:                           bool,
	final_at:                                i64,
	close_at:                                i64,
}

GOAWAY_SERVER_MAX :: MAX_VARINT - 3

goaway_id_valid :: proc(sender: Role, id: u64) -> bool {
	return id <= MAX_VARINT && (sender == .Client || (sender == .Server && id & 3 == 0))
}

goaway_decode :: proc(src: []u8, sender: Role) -> (u64, Error, Error_Scope) {
	id, n, e := varint_decode(src)

	if e != nil || n != len(src) {
		return 0, connection_error(.H3_Frame_Error)
	}

	if !goaway_id_valid(sender, id) {
		return 0, connection_error(.H3_Id_Error)
	}

	return id, {}, .None
}

goaway_receive :: proc(state: ^Goaway_State, sender: Role, src: []u8) -> (Error, Error_Scope) {
	id, e, e_scope := goaway_decode(src, sender)

	if e != nil {
		return e, e_scope
	}

	if state.received && id > state.received_id {
		return connection_error(.H3_Id_Error)
	}

	state.received = true
	state.received_id = id

	return {}, .None
}

goaway_queue :: proc(state: ^Goaway_State, sender: Role, id: u64) -> (Error, Error_Scope) {
	if !goaway_id_valid(sender, id) { return connection_error(.H3_Id_Error) }
	if (state.sent && id > state.sent_id) { return connection_error(.H3_Id_Error) }
	if (state.pending && id > state.pending_id) { return connection_error(.H3_Id_Error) }

	state.pending = true
	state.pending_id = id
	state.local_draining = true

	return {}, .None
}

goaway_encode :: proc(dst: []u8, sender: Role, id: u64) -> (int, Error, Error_Scope) {
	if !goaway_id_valid(sender, id) {
		return 0, connection_error(.H3_Id_Error)
	}

	payload: [8]u8
	n, e := varint_encode(payload[:], id)

	if e != nil {
		return 0, e, .None
	}

	return frame_encode(dst, FRAME_GOAWAY, payload[:n]), .None
}

goaway_write_pending :: proc(state: ^Goaway_State, sender: Role, out: ^Out_Stream) -> bool {
	if !state.pending {
		return true
	}

	out_compact(out)
	frame: [16]u8
	n, e, _ := goaway_encode(frame[:], sender, state.pending_id)

	if e != nil {
		return false
	}

	if n > len(out_free(out)) {
		return true
	}

	out.n += copy(out_free(out), frame[:n])
	state.sent = true
	state.sent_id = state.pending_id
	state.pending = false

	return true
}

client_accepts_new :: proc(c: ^Client) -> bool {
	return c != nil && !c.dead && !c.shutdown.received && !c.shutdown.local_draining
}

server_request_admitted :: proc(s: ^Live, id: u64) {
	if !s.shutdown.have_admitted || id > s.shutdown.highest_admitted {
		s.shutdown.highest_admitted = id
		s.shutdown.have_admitted = true
	}
}

live_begin_shutdown :: proc(s: ^Live) -> bool {
	if s == nil || s.dead {
		return false
	}

	if s.shutdown.local_draining {
		return true
	}

	queued, _ := goaway_queue(&s.shutdown, .Server, GOAWAY_SERVER_MAX)
	s.shutdown.final_at = transport_now() + transport_ms(quic.recovery_base_pto(&s.transport.model))
	server_ready_enter(s)

	return queued == nil
}

live_goaway_tick :: proc(s: ^Live, now: i64) -> bool {
	if s.dead {
		return false
	}

	if s.draining { return true }
	if !s.shutdown.local_draining { return true }
	if s.shutdown.pending { return true }
	if !s.shutdown.sent { return true }
	if now < s.shutdown.final_at { return true }

	s.draining = true
	boundary := u64(0)

	if s.shutdown.have_admitted {
		boundary = min(GOAWAY_SERVER_MAX, s.shutdown.highest_admitted + 4)
	}

	if queued, scope := goaway_queue(&s.shutdown, .Server, boundary); queued != nil {
		live_die(s, "goaway", queued, error_code(queued, scope))
		return false
	}

	s.shutdown.close_at = transport_now_us() + quic.recovery_base_pto(&s.transport.model)

	return true
}

server_goaway_frame :: proc(s: ^Live, src: []u8) -> bool {
	if e, e_scope := goaway_receive(&s.shutdown, .Client, src); e != nil {
		return server_control_failure(s, e, e_scope)
	}

	return live_begin_shutdown(s)
}

server_reject_request :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	return live_stream_error(s, slot, .H3_Request_Rejected, .Rejected)
}

live_peer_closed_cleanly :: proc(s: ^Live) -> bool {
	code, application, closed := quic.peer_close(&s.transport)

	if !closed {
		return false
	}

	if application {
		return code == u64(Error_Code.H3_No_Error)
	}

	return code == 0
}

client_goaway_frame :: proc(c: ^Client, src: []u8) -> bool {
	if e, e_scope := goaway_receive(&c.shutdown, .Server, src); e != nil {
		return client_control_failure(c, e, e_scope)
	}

	client_begin_shutdown(c)
	cutoff := c.shutdown.received_id

	for t in c.tunnels {
		if t == nil || t.stream.id < cutoff {
			continue
		}

		t.error = .Request_Rejected
		t.ready = true
		connect_reset(&t.stream)
	}

	if c.request_queued && !c.response_ready && c.want_id >= cutoff {
		_ = quic.stop_sending_with_error(
			&c.transport,
			c.want_id,
			u64(Error_Code.H3_Request_Cancelled),
		)
		_ = quic.reset_stream_with_error(
			&c.transport,
			c.want_id,
			u64(Error_Code.H3_Request_Cancelled),
		)
		c.request_queued = false
		c.response_ready = true
		c.err = .Request_Rejected
	}

	return true
}

client_close_application :: proc(c: ^Client, code: Error_Code) {
	if quic.close_with_application_error(&c.transport, u64(code)) != .None &&
	   c.transport.phase != .Failed {
		return
	}

	packet := quic.scratch_take()

	if packet == nil {
		return
	}

	defer quic.scratch_give(packet)
	n, to, _ := application_pump(
		&c.transport,
		c.migration_ready,
		c.peer,
		transport_now_us(),
		packet[:],
	)

	if n > 0 {
		_ = udp_submit(
			c.socket,
			&c.pending_output,
			packet[:n],
			to,
			quic.output_ecn(&c.transport),
			&c.transport,
		)
	}
}

client_close_transport :: proc(c: ^Client, code: u64, reason: string) {
	quic.fail(&c.transport, reason, code)
	packet := quic.scratch_take()

	if packet == nil {
		return
	}

	defer quic.scratch_give(packet)
	n, to, _ := application_pump(
		&c.transport,
		c.migration_ready,
		c.peer,
		transport_now_us(),
		packet[:],
	)

	if n > 0 {
		_ = udp_submit(
			c.socket,
			&c.pending_output,
			packet[:n],
			to,
			quic.output_ecn(&c.transport),
			&c.transport,
		)
	}
}

client_closing :: proc(c: ^Client) -> bool {
	return(
		c != nil &&
		c.adopted &&
		c.have_socket &&
		(c.dead || c.shutdown.close_started) &&
		(c.transport.phase == .Draining || c.transport.phase == .Failed) &&
		!quic.drain_complete(&c.transport, transport_now_us()) \
	)
}

client_closing_service :: proc(c: ^Client) {
	if c != nil && c.dead && !c.adopted && c.have_socket {
		client_close(c)
		return
	}

	if c == nil || !c.adopted || !c.have_socket || !c.dead && !c.shutdown.close_started {
		return
	}

	if !client_closing(c) {
		if c.transport.phase == .Draining ||
		   c.transport.phase == .Failed ||
		   c.transport.phase == .Closed {
			client_close(c)
		}

		return
	}

	if !c.nonblocking && !c.closing_nonblocking {
		if net.set_blocking(c.socket, false) != nil {
			client_close(c)
			return
		}

		c.closing_nonblocking = true
	}

	buf: [RECEIVE_DATAGRAM_CAP]u8

	for _ in 0 ..< CLIENT_DRAIN_DATAGRAMS {
		n, _, e := net.recv_udp(c.socket, buf[:])

		if e == .Excess_Truncated || e == nil && n <= 0 {
			continue
		}

		if e != nil {
			break
		}

		_ = quic.ingest(&c.transport, transport_now_us(), c.transport.model.path, buf[:n])
	}

	if !udp_flush(c.socket, &c.pending_output) {
		return
	}

	packet := quic.scratch_take()

	if packet == nil {
		return
	}

	defer quic.scratch_give(packet)
	n, to, _ := application_pump(
		&c.transport,
		c.migration_ready,
		c.peer,
		transport_now_us(),
		packet[:],
	)

	if n > 0 {
		_ = udp_submit(
			c.socket,
			&c.pending_output,
			packet[:n],
			to,
			quic.output_ecn(&c.transport),
			&c.transport,
		)
	}
}

client_control_failure :: proc(c: ^Client, error: Error, scope: Error_Scope) -> bool {
	code := error_code(error, scope)

	if code == .None {
		code = .H3_Frame_Error
	}

	return client_fail_code(c, .Protocol, "control error", code)
}

server_control_failure :: proc(s: ^Live, error: Error, scope: Error_Scope) -> bool {
	code := error_code(error, scope)

	if code == .None {
		code = .H3_Frame_Error
	}

	live_die(s, "control error", error, code)

	return false
}

pool_drain :: proc(pool: ^Pool) {
	if pool == nil {
		return
	}

	pool.draining = true

	for slot in pool.slots {
		client_begin_shutdown(slot.client)
	}
}

client_begin_shutdown :: proc(c: ^Client) {
	if c != nil && !c.dead && !c.shutdown.local_draining {
		c.drain_started = quic.turn_clock_tick()
		_, _ = goaway_queue(&c.shutdown, .Client, 0)
	}
}

client_drain_overdue :: proc(c: ^Client) -> bool {
	return time.tick_diff(c.drain_started, quic.turn_clock_tick()) >= POOL_DRAIN_PATIENCE
}

client_retire_ready :: proc(c: ^Client) -> bool {
	return(
		c == nil ||
		!client_has_tunnels(c) &&
			(c.dead ||
					c.shutdown.close_started &&
						c.pending_output.n == 0 &&
						(c.transport.phase == .Draining || c.transport.phase == .Closed)) \
	)
}

client_shutdown_pending :: proc(c: ^Client) -> bool {
	return c != nil &&
		(c.shutdown.pending || c.shutdown.local_draining && !c.shutdown.close_started)
}

pool_pending :: proc(pool: ^Pool) -> bool {
	if pool == nil {
		return false
	}

	for slot in pool.slots {
		c := slot.client

		if c == nil || c.dead {
			continue
		}

		if client_has_tunnels(c) { return true }
		if client_shutdown_pending(c) { return true }
		if c.pending_output.n > 0 { return true }
		if c.control.sent < c.control.n { return true }

		if c.shutdown.close_started &&
		   c.transport.phase != .Draining &&
		   c.transport.phase != .Closed {
			return true
		}

		if c.adopted {
			for record in 0 ..< quic.buf_slots(&c.transport) {
				b := quic.buf_at(&c.transport, record)

				if b.used &&
				   (
					b.n > 0 ||
						b.fin && !b.fin_acked ||
						b.reset && !b.reset_sent ||
						b.want_stop && !b.stop_acked
				) {
					return true
				}
			}
		}
	}

	return false
}

pool_maintain :: proc(pool: ^Pool, deadline: time.Time) -> Client_Error {
	if pool == nil {
		return .Invalid_Request
	}

	context.allocator = pool_allocator(pool)

	if tick_passed(deadline_tick(deadline)) {
		return .Deadline
	}

	first := Client_Error.None

	for slot in pool.slots {
		c := slot.client

		if c == nil || slot.holds > 0 {
			continue
		}

		if c.dead || c.shutdown.close_started && c.transport.phase != .Established {
			client_closing_service(c)
			continue
		}

		if c.nonblocking && !c.adopted {
			client_abandon_handshake(c)
			continue
		}

		if !client_timing_tick(c) || !c.nonblocking && !c.shutdown.local_draining {
			continue
		}

		if c.shutdown.close_started {
			if e := client_close_send(c); e != .None {
				_ = client_fail(c, e, "close")
				first = first if first != .None else e
			}

			continue
		}

		ready := c.response_ready
		c.response_ready = false
		c.deadline = time.tick_add(quic.turn_clock_tick(), time.Second)
		c.request.cancel = nil
		c.request.cancel_data = nil
		ok := client_pump(c)
		c.response_ready = ready || c.response_ready

		if !ok {
			if pool.draining && client_has_tunnels(c) && first == .None {
				first = c.err
			}

			continue
		}

		if c.shutdown.local_draining &&
		   !client_has_tunnels(c) &&
		   !c.shutdown.close_started {
			retained := c.shutdown.pending || c.control.sent < c.control.n

			for record in 0 ..< quic.buf_slots(&c.transport) {
				if retained {
					break
				}

				b := quic.buf_at(&c.transport, record)

				if b.used &&
				   (b.n > 0 ||
						   b.fin && !b.fin_acked ||
						   b.reset && !b.reset_sent ||
						   b.want_stop && !b.stop_acked ||
						   b.id & 3 == 0 && (b.fin || b.reset) && !b.recv_fin && !b.recv_reset) {
					retained = true
				}
			}

			if !retained || client_drain_overdue(c) {
				if quic.close_with_application_error(
					&c.transport,
					u64(Error_Code.H3_No_Error),
				) == .None {
					c.shutdown.close_started = true

					if e := client_close_send(c); e != .None {
						_ = client_fail(c, e, "close")
						first = first if first != .None else e
					}
				}
			}
		}
	}

	return first
}

client_close_send :: proc(c: ^Client) -> Client_Error {
	if !udp_flush(c.socket, &c.pending_output) {
		return .Network
	}

	if c.pending_output.n > 0 { return .None }
	if c.transport.phase == .Draining { return .None }
	if c.transport.phase == .Closed { return .None }

	packet := quic.scratch_take()

	if packet == nil {
		return .Network
	}

	defer quic.scratch_give(packet)
	n, to, e := application_pump(
		&c.transport,
		c.migration_ready,
		c.peer,
		transport_now_us(),
		packet[:],
	)

	if n > 0 {
		if !udp_submit(
			c.socket,
			&c.pending_output,
			packet[:n],
			to,
			quic.output_ecn(&c.transport),
			&c.transport,
		) {
			return .Network
		}
	}

	if e != .None && e != .Closed && !transport_output_wait(e) {
		return .Protocol
	}

	return .None
}

server_shutdown_progress :: proc(s: ^Live) {
	if !s.shutdown.local_draining &&
	   s.adopted &&
	   quic.remaining_stream_records(&s.transport) <= 4 {
		_ = live_begin_shutdown(s)
	}

	if !live_goaway_tick(s, transport_now()) {
		return
	}

	if !live_close_due(s) {
		return
	}

	if quic.close_with_application_error(&s.transport, u64(Error_Code.H3_No_Error)) == .None {
		s.shutdown.close_started = true
	}
}

live_close_due :: proc(s: ^Live) -> bool {
	if !s.draining { return false }
	if !s.adopted { return false }
	if s.shutdown.pending { return false }
	if !s.shutdown.sent { return false }
	if s.shutdown.close_started { return false }
	if s.control.sent < s.control.n { return false }

	for slot := s.requests.first; slot != nil; slot = slot.next {
		if live_slot_busy(s, slot) {
			return false
		}
	}

	for record in 0 ..< quic.buf_slots(&s.transport) {
		b := quic.buf_at(&s.transport, record)

		if b.used &&
		   b.id == s.control.id &&
		   b.sent >= b.n &&
		   !b.fin &&
		   transport_now_us() >= s.shutdown.close_at {
			continue
		}

		if b.used &&
		   (
		       b.n > 0 ||
		           b.fin && !b.fin_acked ||
		           b.reset && !b.reset_sent ||
		           b.want_stop && !b.stop_acked
		   ) {
			return false
		}
	}

	return true
}
