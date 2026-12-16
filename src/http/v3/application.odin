package http3

import "core:net"
import "shared:async/quic"
import "shared:async/tls"
import "core:time"
import "core:fmt"
import "core:crypto/x509"
import "shared:async/http"

// Request fields remain stable until on_request_release. Callbacks run only on
// the caller of live_step/listener_step; user_data belongs to the application.
Server_Request :: struct {
	early:                     bool,
	trailers:                  []Field,
	protocol:                  string,
	connect:                   ^Connect_Stream,
	peer_identity:             tls.Peer_Identity,
	id:                        u64,
	completed:                 bool,
	peer:                      net.Endpoint,
	// When the request's deadline (request_timeout) passes, on the wall
	// clock: the handler's view of it, set by the capsule. The capsule
	// keeps the deadline on its monotonic clock (In_Stream.deadline_us),
	// so a write here changes nothing.
	deadline:                  time.Time,
	method, target, authority: string,
	// :scheme as the client sent it; empty for a CONNECT without :protocol.
	scheme:                    string,
	headers:                   []Field,
	body:                      []u8,
	user_data:                 rawptr,
	// The listener's number for the connection the request came on
	// (Live.serial): requests with the same number share a connection.
	connection:                u64,
	// This response's minimum rate in octets a second (Live_Config.
	// response_min_rate): zero is the connection's, negative turns the rule
	// off for it (a response that streams by design, such as server-sent
	// events). The application may change it until the request is released.
	response_min_rate:         int,
	// Why the request ended; set before on_request_release.
	release_reason:            Release_Reason,
}

// Why the listener released a request (Server_Request.release_reason).
Release_Reason :: enum u8 {
	// The response finished, or the tunnel ended both ways.
	Completed,
	// The peer cancelled: STOP_SENDING or RESET_STREAM.
	Peer_Reset,
	// A deadline of this side: the request timer, a phase budget, the
	// response rate, the handshake or an idle expiry.
	Deadline,
	// The application's response failed: its handler, its stream or a
	// response the capsule refused.
	Handler,
	// This side could not get memory or a buffer.
	Local,
	// The peer sent invalid or incomplete data.
	Malformed,
	// The connection or the stream's transport failed under the request:
	// the peer closed it with an error, a stateless reset, a transport error.
	Connection,
	// The peer closed the connection cleanly (CONNECTION_CLOSE with
	// H3_NO_ERROR, or NO_ERROR) while the request was open.
	Peer_Closed,
	// This side refused the request before processing it
	// (H3_REQUEST_REJECTED while the connection drains).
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
	// Positive finite total response phase budget; zero inherits policy. No timer when phases
	// disabled.
	response_timeout: time.Duration,
	trailers:         []Field,
	duplex:           Duplex_Handler,
	status:           int,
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

// A source must produce exactly content_length bytes. False or early EOF fails
// the request; the transport never retries the producer for bytes it accepted.
//
// With next set, read is not used and the body is pushed: next returns .Data
// with bytes, .Pending when it has none yet (the request waits, and next is
// asked again on a later pump), .End once the body is whole (bytes returned
// with it are sent first), .Failed to cancel the request. content_length may
// then be -1 (unknown): no content-length field is added, and the request's
// own fields carry one or none. A known length must be met exactly. trailers,
// when set, is asked once after .End and replaces Client_Request.trailers.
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

Client_Request :: struct {
	body_sink:                 ^Body_Sink,
	// Send the request in 0-RTT when the session allows it; only a safe
	// method (GET, HEAD, OPTIONS, TRACE) is, as RFC 8470 section 4.1
	// requires. Another waits for the handshake.
	early_data:                bool,
	session_cache:             ^tls.Session_Cache,
	trailers:                  []Field,
	protocol:                  string,
	ecn:                       bool,
	// The client's certificates and the callback choosing among them, as
	// tls.Config's (at most MAX_CLIENT_CERTIFICATES). The certificates must
	// outlive every lane they open; a lane copies the list.
	certificates:                []^tls.Certificate,
	get_client_certificate:      tls.Get_Client_Certificate,
	get_client_certificate_user: rawptr,
	qpack:                     Qpack_Config,
	method, target, authority: string,
	headers:                   []Field,
	body:                      []u8,
	upload:                    ^Upload_Source,
	max_response_bytes:        int,
	// The octets of names and values a response head, or its trailers, may
	// hold, advertised in SETTINGS_MAX_FIELD_SECTION_SIZE when this request
	// opens a connection; a larger section fails the exchange. Zero is
	// CLIENT_HEAD_BYTES (64 KiB), the most; a negative value or one above it
	// is refused.
	max_head_bytes:            int,
	// The interim (1xx) heads skipped before the final one; one more fails
	// the exchange with Capacity. Zero is MAX_INFORMATIONAL (16); a negative
	// value is refused.
	max_informational:         int,
	// The UDP receive buffer the client's socket asks for, in bytes, when
	// this request opens a connection: a burst of response datagrams waits
	// there while the client is busy, and what does not fit is dropped
	// (Linux's default is about 208 KiB). Zero is RECEIVE_BUFFER (4 MiB);
	// RECEIVE_BUFFER_OFF leaves the system's default; any other negative
	// value, or one over RECEIVE_BUFFER_MAX, is refused. Best effort: the
	// system caps it (net.core.rmem_max on Linux), and a refusal is no
	// error. A pool's lanes take Pool_Config.receive_buffer_bytes instead.
	receive_buffer_bytes:      int,
	cancel:                    proc(data: rawptr) -> bool,
	cancel_data:               rawptr,
}

// A full congestion/recovery window pauses output while receive/timer progress
// continues. It does not turn an accepted retained flight into a failed request.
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

// Chunks are borrowed for this call. Return exactly how many bytes were accepted.
// Pending pauses native reads; the callback is polled again with retained bytes,
// or an empty non-final chunk if it accepted the entire previous chunk.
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

// The monotonic clock of this package's own deadlines, in milliseconds;
// wall-clock adjustments must not affect them.
transport_now :: proc() -> i64 {
	return i64(time.tick_diff({}, quic.turn_clock_tick())) / i64(time.Millisecond)
}

// The same clock in a QUIC connection's microseconds (quic.MICROS to one of
// transport_now's milliseconds): every time a quic.Connection is handed or
// returns.
transport_now_us :: proc() -> i64 {
	return i64(time.tick_diff({}, quic.turn_clock_tick())) / i64(time.Microsecond)
}

// A duration in transport_now_us's microseconds, rounded up: a deadline taken
// from a wall clock or a tick is never judged early.
duration_us :: proc(d: time.Duration) -> i64 {
	us := i64(d / time.Microsecond)

	if d % time.Microsecond > 0 {
		us += 1
	}

	return us
}

// A time of a connection's clock on transport_now's, rounded up: a wait for
// it never ends before it.
transport_ms :: proc(at_us: i64) -> i64 {
	if at_us > max(i64) - quic.MICROS {
		return max(i64) / quic.MICROS
	}

	return (max(at_us, 0) + quic.MICROS - 1) / quic.MICROS
}

// A time of transport_now's clock on a connection's (transport_now_us);
// max(i64) stays max(i64), the time that never comes.
transport_us :: proc(at_ms: i64) -> i64 {
	if at_ms > max(i64) / quic.MICROS {
		return max(i64)
	}

	return at_ms * quic.MICROS
}

// The connection's earliest timer, on transport_now_us's clock: a pacer that
// releases its next datagram within the millisecond is woken then, not at the
// next whole millisecond.
transport_timer_us :: proc(c: ^quic.Connection) -> (at: i64, armed: bool) {
	timer := quic.connection_timer(c, transport_now_us())

	return timer.at, timer.armed
}

// When a connection holding pending output is next due: the time to try
// the datagram again after the kernel was short of buffers (none while it
// waits for write readiness), and its idle, loss and PTO timers, which stay
// armed (quic.connection_held_timer).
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

// Serves a due idle, loss or PTO timer of a connection that holds pending
// output. The idle timeout ends the transport (connection_held_timer); a
// PTO's probe cannot go while the datagram waits, so it is sealed and
// dropped, and recovery finds it lost. False when the transport failed.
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
	// Set on a test's own thread: live_adopt finds the session ticket's
	// queue refused, after the transport took the handshake over.
	@(thread_local)
	adopt_ticket_fault: bool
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
		die(s, "application adoption")
		return false
	}

	live_stream_limits(s)

	if s.send_n[2] > 0 {
		ticket_error := quic.queue_post_handshake(&s.transport, s.crypto.send[2][:s.send_n[2]])

		when ODIN_TEST {
			if adopt_ticket_fault {
				ticket_error = .Capacity
			}
		}

		if ticket_error != .None {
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

// A slot is reused once its stream is finished on both sides: released here,
// and no longer among the transport's records, which the transport drops when
// every sent octet is acknowledged and the received end has been read. After
// that the transport reports nothing more for the ID, so no view of the slot
// is live: the application's request was returned by live_release, QPACK
// state is keyed by stream ID, and response output has left the slot.
//
// A unidirectional stream of the peer has no release of its own: its slot is
// reused once its record is gone. The transport raises that limit too as such
// streams close, so a slot kept for each would run the table out. A critical
// stream never gets here, because closing one ends the connection.
live_recycle_streams :: proc(s: ^Live) {
	if !s.adopted {
		return
	}

	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(s, slot_at) or_continue

		if !slot.used || slot.cancel_pending {
			continue
		}

		if slot.id & 3 == 0 && !slot.released || slot.id & 3 != 0 && slot.id & 3 != 2 {
			continue
		}

		// A unidirectional stream this endpoint asked to stop (an unknown
		// type) is read no further: its slot goes back now, and what still
		// arrives is dropped (live_stream_abandoned).
		if buffer := quic.find_buf(&s.transport, slot.id);
		   buffer != nil && (slot.id & 2 == 0 || !buffer.want_stop) {
			continue
		}

		live_slot_free(s, slot)
		live_slot_clear(s, slot)
	}
}

// A stream of the peer this endpoint gave up and holds no slot for: a
// request it reset and asked to stop (refused or given up), or a
// unidirectional stream of an unknown type it asked to stop.
live_stream_abandoned :: proc(s: ^Live, id: u64) -> bool {
	if live_slot_find(s, id) != nil {
		return false
	}

	buffer := quic.find_buf(&s.transport, id)

	if buffer == nil {
		return false
	}

	if id & 2 != 0 {
		return buffer.want_stop
	}

	return buffer.reset && buffer.want_stop
}

// Reads and discards what the transport holds for a stream without a slot.
live_stream_drop :: proc(s: ^Live, id: u64) {
	discarded: [1024]u8

	for _ in 0 ..< 8 {
		n, fin, e := quic.read(&s.transport, id, discarded[:])

		if e != .None || n == 0 || fin {
			break
		}
	}
}

// Whether the peer sent STOP_SENDING for one of this endpoint's own
// unidirectional streams among ids. Neither endpoint may ask the other to
// close its control or QPACK streams (RFC 9114 section 6.2.1, RFC 9204
// section 4.2), and the transport answers a STOP_SENDING with a reset, so such
// a stream is closed: H3_CLOSED_CRITICAL_STREAM, whether or not anything more
// is written on it. An id not yet opened (zero) names no local stream.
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

live_receive_application :: proc(s: ^Live) {
	if !request_phase_tick_at(s, transport_now()) {
		return
	}

	if critical_stream_stopped(&s.transport, s.control.id, s.encoder.id, s.decoder.id) {
		die_h3(s, "critical stream stopped", connection_error(.H3_Closed_Critical_Stream))
		return
	}

	live_recycle_streams(s)
	// readable_ids writes the ids it returns, and only those are read.
	readable: [quic.CONNECTION_STREAMS]u64 = ---

	for id in quic.readable_ids(&s.transport, readable[:]) {
		if !quic.stream_readable(&s.transport, id) {
			continue
		}

		// A request already turned away, or reset and given up, stays so, as
		// does a unidirectional stream of an unknown type: what still arrives
		// for it is dropped, and it never gets a slot again, even when one
		// has become free in the meantime.
		if live_stream_abandoned(s, id) {
			live_stream_drop(s, id)
			continue
		}

		slot, exhausted := live_slot_claim(s, id)

		// No slot for one more request (slots of cancelled ones wait for their
		// QPACK cancellation to be written): that request is turned away as
		// not processed. The connection and its other streams go on, within
		// the glitch budget. A slot page the listener's pool did not have is
		// the server's memory, not the peer's doing: refused the same way, but
		// not charged to the peer, as an empty request pool is not
		// (live_slot_buffer).
		if slot == nil && id & 2 == 0 {
			if !exhausted && !live_unproductive_spend(s) {
				return
			}

			_ = quic.reset_stream_with_error(&s.transport, id, u64(Error_Code.H3_Request_Rejected))
			_ = quic.stop_sending_with_error(&s.transport, id, u64(Error_Code.H3_Request_Rejected))
			live_stream_drop(s, id)
			continue
		}

		// Nor for one more unidirectional stream: reading it is aborted with
		// H3_STREAM_CREATION_ERROR, as for a stream of an unknown type (RFC
		// 9114 section 6.2), within the same budget. A peer's control and
		// QPACK streams open long before it could fill the table with
		// cancellations; a peer that keeps it full pays with H3_EXCESSIVE_LOAD.
		if slot == nil {
			if !exhausted && !live_unproductive_spend(s) {
				return
			}

			_ = quic.stop_sending_with_error(
				&s.transport,
				id,
				u64(Error_Code.H3_Stream_Creation_Error),
			)
			live_stream_drop(s, id)
			continue
		}

		if slot.released {
			// The transport keeps a stream's record until its received end has
			// been taken. What still arrives for a finished request is read
			// and dropped so the record, and with it this slot, can be reused.
			if id & 2 == 0 {
				scratch: [1024]u8

				for _ in 0 ..< 64 {
					n, fin, e := quic.read(&s.transport, id, scratch[:])

					if e != .None || fin || n == 0 {
						break
					}
				}
			}

			continue
		}

		if _, stopped := quic.receive_stop_error(&s.transport, id); stopped && id & 2 == 0 {
			if !live_unproductive_spend(s) || !live_cancel_request(s, slot, .Peer_Reset) {
				return
			}

			continue
		}

		if quic.receive_reset(&s.transport, id) {
			if id & 2 != 0 {
				if slot.opened && qpack_critical_stream(slot.class) {
					die_h3(s, "critical stream reset", connection_error(.H3_Closed_Critical_Stream))
					return
				}

				slot.discard = true
				live_release(s, slot, .Peer_Reset)
				// Taking the reset is what lets the transport drop the record:
				// nothing else reads a unidirectional stream that was released.
				taken: [1]u8
				_, _, _ = quic.read(&s.transport, id, taken[:])
				continue
			}

			if !live_unproductive_spend(s) || !live_cancel_request(s, slot, .Peer_Reset) {
				return
			}

			// The peer ended its direction by reset. This one ends too (an
			// answer has no reader), and the reset is taken, so that both
			// transports can drop the stream's record.
			_ = quic.reset_stream_with_error(&s.transport, id, u64(Error_Code.H3_Request_Cancelled))
			taken: [1]u8
			_, _, _ = quic.read(&s.transport, id, taken[:])
			continue
		}

		for {
			if slot.qpack_waiting || slot.connect_backpressure {
				if !live_h3_stream(s, slot) {
					return
				}

				if slot.qpack_waiting || slot.connect_backpressure {
					break
				}
			}

			// A request that finds no request block left is refused
			// unprocessed (H3_REQUEST_REJECTED, plan 148 section 4.4): the
			// listener's requests hold them all, and the peer may retry it.
			// The pool counts each such refusal (budget.Block_Pool_Stats
			// exhausted).
			if !live_slot_buffer(s, slot) {
				if slot.id & 2 == 0 {
					_ = server_reject_request(s, slot)
					break
				}

				die(s, "stream allocation")
				return
			}

			if slot.parsed > 0 {
				copy(slot.buf[:], slot.buf[slot.parsed:slot.contig])
				slot.contig -= slot.parsed
				slot.parsed = 0
			}

			// A full buffer the parser could not consume: the peer's input
			// passed a bound of this endpoint (H3_EXCESSIVE_LOAD, as the
			// codec reports its own bounds), not a fault of this stack.
			if slot.contig == len(slot.buf) {
				die_h3(s, "frame limit", HTTP3_Error.Limit_Exceeded, .Connection)
				return
			}

			n, fin, e := quic.read(&s.transport, id, slot.buf[slot.contig:])

			if e != .None {
				die(s, "stream read")
				return
			}

			slot.contig += n
			slot.fin = fin
			slot.final = slot.contig
			used_mark(&slot.buf_used, slot.contig)

			if !live_h3_stream(s, slot) {
				return
			}

			if slot.qpack_waiting || slot.connect_backpressure || n == 0 || fin {
				break
			}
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
		server_request_admitted(s, slot.id)
		slot.request.peer = s.peer
		slot.request.early = s.early_started && !s.complete
		slot.request.peer_identity = s.peer_identity
		duration := s.config.request_timeout

		if duration <= 0 {
			duration = 30 * time.Second
		}

		slot.request.deadline = time.time_add(quic.turn_clock_wall(), duration)
		slot.deadline_us = transport_now_us() + duration_us(duration)
		request_phase_handler_start(s, slot, duration, transport_now())
	}

	for slot.parsed < slot.contig {
		if !slot.extended && slot.frame_active {
			amount := int(min(slot.frame_remaining, u64(slot.contig - slot.parsed)))

			if slot.frame_kind == FRAME_DATA {
				if amount > live_request_body_limit(s) - len(slot.request_body) {
					return live_refuse_request(s, slot, 413)
				}

				if !wiped_append(&slot.request_body, slot.buf[slot.parsed:slot.parsed + amount]) {
					return live_stream_error(s, slot, .H3_Internal_Error, .Local)
				}
			}

			slot.parsed += amount
			slot.frame_remaining -= u64(amount)

			if slot.frame_remaining == 0 {
				slot.frame_active = false
			}

			continue
		}

		if !slot.extended {
			kind, length, header, he := normal_frame_header(slot.buf[slot.parsed:slot.contig])

			if he == .Need_Input {
				break
			}

			if he != nil {
				die_h3(s, "request frame", he, .None)
				return false
			}

			// A HEADERS frame is decoded whole. One that cannot fit the stream
			// buffer is a field section over the configured bounds.
			if kind == FRAME_HEADERS && length > u64(len(slot.buf) - header) {
				return live_refuse_request(s, slot, 431)
			}

			if normal_incremental(kind) {
				trial := slot.msg

				if e, e_scope := stream_frame(&trial, .Client, kind); e != nil {
					die_h3(s, "request sequence", e, e_scope)
					return false
				}

				slot.msg = trial
				slot.parsed += header
				slot.frame_kind = kind
				slot.frame_remaining = length
				slot.frame_active = length > 0
				continue
			}

			// The type is admitted before its payload is read: a frame this
			// stream may not carry is H3_FRAME_UNEXPECTED whatever it holds
			// (SETTINGS or GOAWAY on a request stream, RFC 9114 section 7.2).
			probe := slot.msg

			if e, e_scope := stream_frame(&probe, .Client, kind); e != nil {
				die_h3(s, "request sequence", e, e_scope)
				return false
			}
		}

		if slot.extended {
			if !extended_server_frames(s, slot) {
				return false
			}

			break
		}

		frame, n, e, e_scope := frame_decode(slot.buf[slot.parsed:slot.contig], u64(len(slot.buf)))

		if e == .Need_Input {
			break
		}

		if e != nil {
			die_h3(s, "request frame", e, e_scope)
			return false
		}

		trial := slot.msg

		if e, e_scope = stream_frame(&trial, .Client, frame.type); e != nil {
			die_h3(s, "request sequence", e, e_scope)
			return false
		}

		// DATA never gets here: it is read incrementally above (normal_incremental),
		// within max_request_body, and a tunnel's frames go to extended_server_frames.
		switch frame.type {
		case FRAME_HEADERS:
			if !qpack_out_room(&s.decoder, 16) {
				slot.qpack_waiting = true
				return true
			}

			kind := Section_Kind.Request

			if slot.request.method != "" {
				kind = .Trailer
			}

			if !live_slot_fields(s, slot, kind == .Trailer) {
				return live_stream_error(s, slot, .H3_Internal_Error, .Local)
			}

			fields := slot.request_fields
			storage := slot.request_storage

			if kind == .Trailer {
				fields = slot.request_trailers
				storage = slot.trailer_storage
			}

			if slot.extended && kind == .Trailer {
				die_h3(s, "tunnel trailers", connection_error(.H3_Frame_Unexpected))
				return false
			}

			section, summary, header_error, header_error_scope := headers_decode_section(
				&s.dec,
				slot.id,
				frame.payload,
				fields,
				storage,
				kind,
				true,
				s.config.enable_connect_protocol,
			)
			count, stored, ack := section.count, section.stored, section.acknowledge

			// What the section wrote, failed or not: a decode that fails
			// reports the storage it wrote, a validation failure its fields.
			if kind == .Request {
				used_mark(&slot.fields_used, count)
				used_mark(&slot.storage_used, stored)
			}

			if header_error == .Blocked {
				if !slot.qpack_waiting {
					s.qpack.stats.blocked_sections += 1
				}

				slot.qpack_waiting = true
				return true
			}

			// More fields or octets than this endpoint stores, or than its QPACK
			// decoder admits. Decoding a section changes no shared state (the
			// rest of it is still checked), so the connection is intact. A
			// request head or its trailers (held to the head's bounds) is
			// answered 431, as HTTP/1.1 and HTTP/2 answer both; a request
			// already handed to its handler fails its stream instead
			// (live_refuse_request).
			if header_error == .Destination_Undersized || header_error == .Limit_Exceeded {
				return live_refuse_request(s, slot, 431)
			}

			if header_error != nil {
				if header_error_scope == .Stream {
					return live_message_error(s, slot)
				}

				die_h3(s, "request headers", header_error, header_error_scope)
				return false
			}

			slot.qpack_waiting = false

			if ack {
				if feedback_error := qpack_ack_section(&s.qpack, &s.decoder, slot.id);
				   feedback_error != nil {
					die_h3(s, "header ack", feedback_error, .None)
					return false
				}
			}

			if kind == .Trailer {
				if checked, _ := trailers_check(
					fields[:count],
					request_field_limit(s.config),
					request_field_bytes(s.config),
				);
				   checked != nil {
					return live_message_error(s, slot)
				}

				slot.request.trailers = fields[:count]
				slot.msg = trial
				slot.parsed += n
				continue
			}

			trial.final_headers = true
			// Validation found the pseudo-headers, which come first.
			slot.request.method = summary.method
			slot.request.target = summary.path
			slot.request.authority = summary.authority
			slot.request.scheme = summary.scheme
			slot.request.protocol = summary.protocol
			slot.request.headers = slot.request_fields[summary.pseudo:count]

			// A request may name its authority in Host alone (RFC 9114 section
			// 4.3.1); validation made both agree when both are present.
			if slot.request.authority == "" && summary.host_present {
				slot.request.authority = summary.host
			}

			if !request_phase_headers(s, slot, transport_now()) {
				return false
			}

			if slot.released {
				return true
			}

			// A plain CONNECT (no :protocol) asks for a TCP tunnel to its
			// :authority (RFC 9114 section 4.4), which no handler of this
			// library can open: it is answered 501 (Not Implemented) at once,
			// before any FIN, as the HTTP/1.1 and HTTP/2 servers answer it.
			// An extended CONNECT reaches the handler below.
			if slot.request.method == "CONNECT" && slot.request.protocol == "" {
				return live_refuse_request(s, slot, 501)
			}

			if summary.content_length > i64(live_request_body_limit(s)) {
				return live_refuse_request(s, slot, 413)
			}

			// The handler sees the request once its body is whole, so a client
			// that waits for 100 (Continue) before it sends the body is told to
			// send it now (RFC 9110 section 10.1.1).
			if live_owes_continue(s, slot) {
				if !live_interim_continue(s, slot) {
					return false
				}
			}

			if slot.request.protocol != "" {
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
			}
		}

		slot.msg = trial
		slot.parsed += n
	}

	if slot.extended {
		if slot.fin && slot.parsed == slot.contig {
			// The end may arrive on its own, after part of a frame.
			if slot.connect.frame_remaining != 0 {
				die_h3(s, "truncated frame", connection_error(.H3_Frame_Error))
				return false
			}

			slot.connect.remote_fin = true
		}

		return true
	}

	if slot.fin {
		// A stream that ends inside a frame is H3_FRAME_ERROR (RFC 9114
		// section 7.1), as the CONNECT path above reports it.
		if slot.frame_active || slot.parsed != slot.contig {
			die_h3(s, "incomplete request", connection_error(.H3_Frame_Error))
			return false
		}

		// A stream that ends before its request is whole fails alone (RFC 9114
		// section 4.1).
		if slot.request.method == "" || slot.request.target == "" {
			return live_stream_error(s, slot, .H3_Request_Incomplete, .Malformed)
		}

		slot.request.body = slot.request_body[:]

		for h in slot.request.headers {
			if h.name == "content-length" {
				value, valid := content_length_value(h.value)

				// A request whose content does not match its Content-Length is
				// malformed (RFC 9114 section 4.1.2): its own stream fails.
				if !valid || value != i64(len(slot.request.body)) {
					slot.request.body = nil
					return live_message_error(s, slot)
				}
			}
		}

		// The handler's budget runs from the moment the request is complete.
		// The header and body phases have budgets of their own, and an upload
		// they allow must not hand the handler a deadline already in the past.
		if s.config.request_phases.enabled && !slot.dispatched {
			duration := s.config.request_timeout

			if duration <= 0 {
				duration = 30 * time.Second
			}

			slot.request.deadline = time.time_add(quic.turn_clock_wall(), duration)
			slot.deadline_us = transport_now_us() + duration_us(duration)
			request_phase_handler_start(s, slot, duration, transport_now())
			slot.phase = .Handler
			slot.phase_until = slot.handler_until
		}

		if !slot.dispatched {
			slot.unhandled = true
		}

		slot.dispatched = true
		s.request_decoded = true
	}

	return true
}

// The largest request body this connection takes (Live_Config.max_request_body; zero is 64 KiB).
live_request_body_limit :: proc(s: ^Live) -> int {
	return s.config.max_request_body if s.config.max_request_body > 0 else 64 * 1024
}

// Answers a request with a final status without reading the rest of it or
// calling the handler: the remainder of the stream is discarded and the
// response is built by live_prepare_response. The abandoned field section is
// cancelled toward the peer's QPACK encoder first; when that cannot be queued
// the stream is reset instead.
live_refuse_request :: proc(s: ^Live, slot: ^In_Stream, status: int) -> bool {
	if slot.dispatched || slot.ready || slot.extended {
		return live_message_error(s, slot)
	}

	if e := qpack_cancel_section(&s.qpack, &s.dec, &s.decoder, slot.id); e != nil {
		return live_message_error(s, slot)
	}

	slot.refused = status
	slot.discard = true
	slot.qpack_waiting = false
	slot.frame_active = false
	slot.parsed = slot.contig
	wiped_delete_dynamic(&slot.request_body)

	return true
}

live_release :: proc(s: ^Live, slot: ^In_Stream, reason: Release_Reason) {
	if slot.released {
		return
	}

	if live_slot_open(slot) {
		s.open_requests -= 1
		assert(s.open_requests >= 0)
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

	// Released to the application only if the application was given it: a
	// request can be complete, and end, before its handler first runs.
	if slot.dispatched && !slot.unhandled && s.on_request_release != nil {
		s.on_request_release(s.on_request_user, &slot.request)
		quic.turn_refresh()
	}

	// Nothing more is written for a released stream. Its request block stays
	// until the slot is reused: the application's views borrowed it.
	wiped_delete_dynamic(&slot.request_body)
}

// The fields a response head carries besides :status: a section of at most
// 64 fields, date among them unless the head fills it.
RESPONSE_FIELDS :: 63
// The octets of a response head's encoded field section (the QPACK block);
// a head whose section does not fit resets its stream.
RESPONSE_BLOCK_BYTES :: 7000

live_prepare_response :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	if !request_phase_tick_slot_at(s, slot, transport_now()) {
		return false
	}

	// Without phases the request deadline still bounds a request the peer
	// opened and never finished. Only that stream is cancelled.
	if !s.config.request_phases.enabled &&
	   slot.used &&
	   slot.opened &&
	   slot.id & 3 == 0 &&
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

	// A dispatched request whose handler has not answered by the deadline:
	// its stream alone is reset and the request released, as an unfinished
	// request above and a request past its phase budget are. The other
	// requests on the connection go on.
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
			status = slot.refused,
		}

	} else if s.on_request != nil {
		slot.unhandled = false

		verdict := s.on_request(s.on_request_user, &slot.request, &slot.response)
		// The handler's run is the server's time: what follows reads past it.
		quic.turn_refresh()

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
			status = 200,
			body   = transmute([]u8)body,
		}
	}

	if slot.response.response_timeout < 0 || slot.response.response_timeout > 24 * time.Hour {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	if checked, _ := trailers_check(slot.response.trailers); checked != nil {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	// A response the handler built wrongly is that request's failure. Nothing
	// has been written for the stream yet, so it is reset and its peers on the
	// connection continue.
	if slot.response.status < 200 {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	if slot.response.status > 599 {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	if len(slot.response.headers) > RESPONSE_FIELDS {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	// Left unset: only fields[:count] and block[:bn] are read, and setting
	// the rest to zero cost about 9.5 KB of memset a response.
	fields: [RESPONSE_FIELDS + 1]Field = ---
	// Three digits: the status is within 200..599 (checked above).
	code := slot.response.status
	status := [3]u8{ '0' + u8(code / 100), '0' + u8(code / 10 % 10), '0' + u8(code % 10) }
	fields[0] = { ":status", string(status[:]), false }
	copy(fields[1:], slot.response.headers)
	count := len(slot.response.headers) + 1
	// An origin server with a clock MUST send Date in a final response (RFC
	// 9110 section 6.6.1), unless the handler gave one. A handler that fills
	// the 64-field section (63 fields beside :status) leaves no room for it:
	// the section stays within the 64 fields this server and the library's
	// client bound it to.
	date_buffer: [http.DATE_LENGTH]u8
	dated := count == len(fields)

	for field in slot.response.headers {
		dated = dated || http.ascii_equal_fold(field.name, "date")
	}

	if !dated {
		fields[count] = { "date", http.date_format(date_buffer[:], quic.turn_clock_wall()), false }
		count += 1
	}

	block: [RESPONSE_BLOCK_BYTES]u8 = ---

	// Checked once, before the encoder may index any of it; block_encode
	// then encodes the checked section.
	if e, _ := section_check(fields[:count], .Response); e != nil {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	if e := qpack_prepare_fields(&s.qpack, &s.enc, &s.encoder, fields[:count]);
	   e != nil {
		die_h3(s, "response compression", e, .None)
		return false
	}

	bn, e := block_encode(&s.enc, slot.id, block[:], fields[:count])

	// block_encode sizes the section before it writes or records a reference,
	// so a section too large for the block leaves the encoder untouched.
	if e == .Limit_Exceeded || e == .Destination_Undersized {
		return live_stream_error(s, slot, .H3_Internal_Error, .Handler)
	}

	if e != nil {
		die_h3(s, "response headers", e, .None)
		return false
	}

	if !live_slot_response_wire(s, slot) {
		return live_stream_error(s, slot, .H3_Internal_Error, .Local)
	}

	hn, he := frame_encode(slot.response_wire[:], FRAME_HEADERS, block[:bn])

	if he != nil {
		die_h3(s, "response frame", he, .None)
		return false
	}

	slot.response_n = hn
	used_mark(&slot.wire_used, hn)
	slot.ready = true
	s.response_built = true

	if !slot.extended || slot.response.duplex.resume == nil || slot.response.status >= 300 {
		duration := s.config.request_phases.response

		if slot.response.response_timeout > 0 {
			duration = slot.response.response_timeout
		}

		request_phase_begin(s, slot, .Response, duration, transport_now())
	}

	return true
}

// A request field section that asks for 100 (Continue): an expect field whose
// value is 100-continue, without case (RFC 9110 section 10.1.1).
request_expects_continue :: proc(headers: []Field) -> bool {
	for field in headers {
		if field.name == "expect" && http.ascii_equal_fold(field.value, "100-continue") {
			return true
		}
	}

	return false
}

// Whether slot's request, whose head was just decoded, gets a 100 (Continue):
// it carries expect: 100-continue, its body has not ended with the head, it
// is no tunnel, and the listener sends 100 (Live_Config.no_continue).
live_owes_continue :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	return(
		!s.config.no_continue &&
		slot.request.protocol == "" &&
		!slot.fin &&
		request_expects_continue(slot.request.headers)
	)
}

// Encodes the 100 (Continue) head of slot's request into slot.interim, which
// live_write_interim sends ahead of the response.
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

// Writes what is left of slot's 100 (Continue) head. True once nothing of it
// is left, so the response may follow. Not one octet of it sent yet, a body
// that already began or a response ready make it moot (RFC 9110 section
// 10.1.1), and it is dropped.
live_write_interim :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	if slot.interim_at >= slot.interim_n {
		return true
	}

	if slot.interim_at == 0 &&
	   (slot.ready || slot.fin || slot.discard || len(slot.request_body) > 0) {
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
		out.data[out.sent:min(out.n, out.sent + quic.CONNECTION_STREAM_BYTES)],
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

	out.sent += n
}

// Steps a request or response body writer takes on one drive: each writes a
// quic.CONNECTION_STREAM_BYTES piece of a DATA frame or encodes the next frame, five to a
// 1 KiB frame, so some 64 KiB. Writing until the drive's pump runs fills whole
// packets; a writer that stopped after one piece sent a packet per piece. A
// blocking read source still gives one chunk a drive.
STREAM_WRITE_STEPS :: 320

live_write_response :: proc(s: ^Live, slot: ^In_Stream) {
	if slot.released {
		return
	}

	if !live_write_interim(s, slot) || !slot.ready {
		return
	}

	if !live_slot_response_wire(s, slot) {
		_ = live_stream_error(s, slot, .H3_Internal_Error, .Local)
		return
	}

	slot.rate_blocked = false
	// A response to HEAD, and a 204 or 304, carries no content (RFC 9110
	// section 6.4.1): none is written, whatever the handler supplied.
	if slot.request.method == "HEAD" ||
	   slot.response.status == 204 ||
	   slot.response.status == 304 {
		slot.body_at = len(slot.response.body)
		slot.stream_done = true
	}

	// Only a 2xx answer opens the tunnel: a duplex handler set on a refusal
	// is never resumed (it is dropped with the request).
	duplex := slot.extended && slot.response.duplex.resume != nil && slot.response.status < 300

	for _ in 0 ..< STREAM_WRITE_STEPS {
		// The wire takes the body's frames behind the head while it has room,
		// so a head, a short body and the stream's end leave in one write, as
		// nginx sends a response's header and body as one chain.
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
			// The end goes with the last octets when nothing else is to come.
			fin := to == slot.response_n && live_response_ended(slot) && !duplex
			n, e := bounded_stream_write(
				&s.transport,
				slot.id,
				slot.response_wire[slot.response_at:to],
				fin,
			)

			if slot.rate_started {
				slot.rate_octets += i64(n)
			}

			if e != .None && !stream_write_wait(e) {
				// A peer that asked for this one response to stop (it may do so
				// without ending or resetting its request) cancelled a stream.
				if _, stopped := quic.receive_stop_error(&s.transport, slot.id); stopped {
					_ = live_cancel_request(s, slot, .Peer_Reset)
					return
				}

				die(s, "response write")
				return
			}

			slot.response_at += n

			// The stream took less than offered: it is full until the peer
			// acknowledges or grants more.
			if slot.response_at < to {
				slot.rate_blocked = true
				slot.rate_started = true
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
			// The wire went out whole and the response goes on: the next
			// frame, unless the producer has nothing now.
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
			slot.rate_started = true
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

// What live_response_fill did: put a frame on the wire (More), found no room
// for the next (Full), found nothing to put now or the response complete
// (Held), or failed the stream or the connection (Failed).
Response_Fill :: enum u8 {
	More,
	Full,
	Held,
	Failed,
}

// Whether every frame of the response is on the wire, so the stream's end
// may follow its last octets.
live_response_ended :: proc(slot: ^In_Stream) -> bool {
	if !slot.stream_done {
		return false
	}

	return slot.response_trailers_sent || len(slot.response.trailers) == 0
}

// Puts the response's next frame behind what the wire holds: a DATA frame of
// the next body chunk (at most 1 KiB) when the wire has room for it, the
// trailers once the body is done and the wire is empty.
live_response_fill :: proc(s: ^Live, slot: ^In_Stream) -> Response_Fill {
	DATA_HEADER :: 3
	#assert(DATA_HEADER >= 1 + 2)
	CHUNK :: 1024

	if live_response_ended(slot) {
		return .Held
	}

	if slot.stream_done {
		// The trailers' frame takes the whole wire.
		if slot.response_n > 0 {
			return .Full
		}

		frame_n, trailer_error, trailer_error_scope := trailer_frame(
			&s.qpack,
			&s.enc,
			&s.encoder,
			slot.id,
			slot.response_wire[:],
			slot.response.trailers,
		)

		// A trailer section that failed may have written part of itself: the
		// whole wire is wiped with the block.
		used_mark(&slot.wire_used, frame_n if trailer_error == nil else len(slot.response_wire))

		// Trailers the peer's field section limit does not admit are the
		// handler's to answer for, on its stream.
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

	if len(slot.response_wire) - slot.response_n < DATA_HEADER + CHUNK {
		return .Full
	}

	// The chunk is placed past the frame header's room, then the header is
	// written before it: one copy of the body into the wire.
	payload := slot.response_wire[slot.response_n + DATA_HEADER:][:CHUNK]
	count := 0

	if slot.body_at < len(slot.response.body) {
		count = copy(payload, slot.response.body[slot.body_at:])
		slot.body_at += count
	} else if slot.response.stream.next != nil {
		// The producer may write anywhere in payload, whatever it reports
		// (Pending, Failed, a contract fault): all of payload is marked
		// written, so the block's give-back wipes it.
		used_mark(&slot.wire_used, slot.response_n + DATA_HEADER + CHUNK)
		status: Stream_Status
		count, status = slot.response.stream.next(slot.response.stream.data, payload)

		// A producer that breaks its contract is a fault of its own response,
		// like one that reports failure.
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
		// A shorter header: the frame moves down to follow what the wire holds.
		copy(slot.response_wire[slot.response_n:], slot.response_wire[at:][:header_n + count])
	}

	slot.response_n += header_n + count
	used_mark(&slot.wire_used, slot.response_n + DATA_HEADER - header_n)
	return .More
}

// The response's last octets and its end were taken: the request is done.
live_response_sent :: proc(s: ^Live, slot: ^In_Stream) {
	// A refused request was answered without reading the rest of it: with the
	// response complete, the client is asked to stop sending what is left
	// (RFC 9114 section 4.1, H3_NO_ERROR).
	if slot.refused != 0 && !slot.fin {
		_ = quic.stop_sending_with_error(&s.transport, slot.id, u64(Error_Code.H3_No_Error))
	}

	slot.request.completed = true
	slot.sent = true
	live_release(s, slot, .Completed)
}

live_send_application :: proc(s: ^Live) {
	live_receive_application(s)

	// A receive pass that ended the connection leaves nothing to start:
	// nothing written after it reaches the peer, and a handler called for a
	// request on it would answer nobody.
	if s.dead {
		return
	}

	if _, e, e_scope := qpack_feed_encoder(&s.qpack, &s.dec, &s.decoder, nil); e != nil {
		die_h3(s, "encoder feedback", e, e_scope)
		return
	}

	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(s, slot_at) or_continue

		if !slot.used {
			continue
		}

		if slot.cancel_pending {
			if !live_cancel_request(s, slot, .Local) {
				return
			}
		}

		if slot.released {
			continue
		}

		if slot.qpack_waiting {
			if !live_request_frames(s, slot) {
				return
			}
		}

		// Octets a full tunnel queue left in the slot are parsed once the
		// handler has made room; no further arrival would bring them up.
		if slot.connect_backpressure {
			if !live_h3_stream(s, slot) {
				return
			}
		}

		if slot.opened && slot.id & 2 != 0 && slot.parsed < slot.contig {
			if !live_h3_stream(s, slot) {
				return
			}
		}
	}

	if !goaway_write_pending(&s.shutdown, .Server, &s.control) {
		die(s, "goaway queue")
		return
	}

	live_write_out(s, &s.control)
	live_write_out(s, &s.encoder)
	live_write_out(s, &s.decoder)

	// Lowest stream ID first: requests waiting for a handler's place
	// (H3_CONNECTION_HANDLERS in the facade) get it in arrival order.
	// Only order[:count] is read, each entry written by the insertion first.
	order: [LIVE_STREAMS]int = ---
	count := 0

	for i in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(s, i) or_continue

		if !slot.used {
			continue
		}

		at := count
		count += 1

		for at > 0 && slot_id(s, order[at - 1]) > slot.id {
			order[at] = order[at - 1]
			at -= 1
		}

		order[at] = i
	}

	slot_id :: proc(s: ^Live, index: int) -> u64 {
		slot, _ := live_slot_at(s, index)

		return slot.id
	}

	for index in order[:count] {
		slot, _ := live_slot_at(s, index)
		// The handler's time is the server's, never the client's: the
		// response accounts are ticked up to its start and skip its run.
		handler :=
			slot.used &&
			slot.dispatched &&
			slot.refused == 0 &&
			!slot.ready &&
			!slot.released &&
			!slot.cancel_pending

		if handler {
			live_rate_accounts(s, transport_now(), false)
		}

		prepared := live_prepare_response(s, slot)

		if handler {
			live_rate_accounts(s, transport_now(), true)
		}

		if !prepared {
			return
		}

		live_write_response(s, slot)

		if s.dead {
			return
		}

		if !live_response_rate(s, slot, transport_now()) {
			return
		}
	}

	// The pass wrote the control stream before it judged the shutdown: a
	// GOAWAY queued just now (the first, when the shutdown began here, or
	// the second, which fell due) is written here, or it would wait for the
	// next wake of the connection (a datagram, a transport timer, or
	// LISTENER_MAX_WAIT; listener_next_due names no time for it). A closing
	// connection writes nothing more.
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

	// The peer's acknowledgment of the second GOAWAY, or its PTO having
	// passed, may have made the close due after the pass judged it: it starts
	// now, for the same reason.
	if !s.dead && live_close_due(s) {
		if quic.close_with_application_error(&s.transport, u64(Error_Code.H3_No_Error)) == .None {
			s.shutdown.close_started = true
			live_pump_application(s)
		}
	}
}

// Sends what the transport has for the connection: a due timer's packet,
// then up to 64 datagrams in one batch.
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

	// A pacer's release is not served here, a datagram on its own: the pump
	// below sends what the pacer's tokens allow, in one batch with the rest.
	paced := timer.armed && timer.at <= now && timer.kind == .Pacing
	released := paced && quic.pacer_wake(&s.transport, now)

	if !released && timer.armed && timer.at <= now {
		// The timer's packet is written where the batch's first one goes,
		// and sent before the batch starts.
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

		// A path MTU probe goes alone: the socket may refuse it.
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

			// The socket had no room: this datagram is lost with the rest.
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

// Ticks each response account of the connection up to now, its gate as it
// is (before a handler runs), or skips the time since that tick (after it):
// a handler's run is the server's time, not the client's, as HTTP/1.1
// (h1_transfer_resume) and HTTP/2 (h2_server_rate_accounts) keep it out.
//
// A walk at the millisecond of the last walk changes nothing, and is not
// made: an account the walk would change is one waited on (waiting) whose
// last tick is before now. waiting is set only by a tick, which sets last to
// its own time, and every tick since the last walk was at its millisecond or
// later, as was the walk itself; so each waiting account was ticked at now or
// later already. The handlers of one pass mostly run within one millisecond,
// so the pass walks the slots about once, not twice a handler.
live_rate_accounts :: proc(s: ^Live, now: i64, skip: bool) {
	// The argument holds on a clock that never goes back.
	assert(!s.rate_walked || now >= s.rate_walked_ms)

	if s.rate_walked && now == s.rate_walked_ms {
		return
	}

	s.rate_walked = true
	s.rate_walked_ms = now
	at := now * i64(time.Millisecond)

	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(s, slot_at) or_continue

		if !slot.used || !slot.rate_started {
			continue
		}

		if skip {
			http.rate_skip(&slot.rate, at)
		} else {
			http.rate_tick(&slot.rate, at, slot.rate.waiting)
		}
	}
}

// The minimum-progress rule for responses (Live_Config.response_min_rate):
// ticks the response's account (http.Rate_Account) after a write pass. The
// interval since the last tick is charged when the transport refused part of
// the response at that tick, at most http.RATE_TICK of it however late this
// pass ran; the octets the transport took since, once the response first
// waited, pay it down at the rate. A response whose balance passes the grace
// is reset with H3_REQUEST_CANCELLED and released. False only when the
// connection failed.
live_response_rate :: proc(s: ^Live, slot: ^In_Stream, now: i64) -> bool {
	if !slot.used || !slot.ready || slot.extended || slot.cancel_pending || slot.id & 3 != 0 {
		return true
	}

	// A response whose FIN the transport took is released, but its tail may
	// still wait in the transport, unsent or unacknowledged: it is measured
	// until it is acknowledged, its octets as the peer acknowledges them.
	tail: ^quic.Buf

	if slot.released {
		if !slot.sent {
			return true
		}

		tail = quic.find_buf(&s.transport, slot.id)

		if tail == nil { return true }

		if !(tail.n > 0 || tail.fin && !tail.fin_acked || tail.reset && !tail.reset_acked) {
			return true
		}

		if !slot.rate_tail {
			slot.rate_tail = true
			slot.rate_held = i64(tail.n)
		}

		slot.rate_octets += max(slot.rate_held - i64(tail.n), 0)
		slot.rate_held = i64(tail.n)
		slot.rate_blocked = true
		slot.rate_started = true
	}

	rate := i64(s.config.response_min_rate)

	if slot.request.response_min_rate != 0 {
		rate = i64(slot.request.response_min_rate)
	}

	if rate == 0 {
		rate = RESPONSE_MIN_RATE
	}

	if rate < 0 {
		slot.rate = {}
		slot.rate_octets = 0
		return true
	}

	// A listener steps a connection that holds anything at least every
	// LISTENER_MAX_WAIT, which is http.RATE_TICK: a longer gap between ticks
	// is this side's own stall (an overloaded host, a held thread), charged
	// one tick, not the time lost. A peer ahead of the rate banks at most one
	// grace of credit, so one that read fast and then stopped is held to the
	// rate within about two grace periods.
	slot.rate.rate = rate
	slot.rate.grace =
		s.config.response_rate_grace if s.config.response_rate_grace > 0 else RESPONSE_RATE_GRACE
	http.rate_tick(&slot.rate, now * i64(time.Millisecond), slot.rate_blocked)
	http.rate_pay(&slot.rate, slot.rate_octets)
	slot.rate_octets = 0

	if !http.rate_failed(slot.rate) {
		return true
	}

	if tail == nil {
		return live_stream_error(s, slot, .H3_Request_Cancelled, .Deadline)
	}

	// The tail of a released response is reset: RESET_STREAM abandons a
	// stream in Ready, Send or Data Sent (RFC 9000 section 3.1), so a FIN on
	// the wire that the peer has not acknowledged is no bar. Only a tail the
	// transport refuses to reset (one already under reset) closes the
	// connection as for a request deadline.
	if quic.reset_stream_with_error(
		&s.transport,
		slot.id,
		u64(Error_Code.H3_Request_Cancelled),
	) == .None {
		// Measured no more: the reset ends what it owed.
		slot.sent = false
		return true
	}

	live_deadline_close(s)

	return !s.dead
}

// Spends one token of the glitch budget (Live_Config.unproductive_frames)
// for work the peer provoked that serves no request, refilling it first for
// the time since the last refill. False when the budget is exhausted: the
// connection is then closed with H3_EXCESSIVE_LOAD.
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

// Application ownership is retired promptly, independently of feedback credit.
// A queued cancellation remains bounded by the admitted request slot and is
// retried after the independent decoder stream makes output progress.
live_cancel_request :: proc(s: ^Live, slot: ^In_Stream, reason: Release_Reason) -> bool {
	slot.cancel_pending = true
	slot.qpack_waiting = false
	slot.discard = true
	live_release(s, slot, reason)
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

// The stream limits a peer of s may open to, as advertised: the adoption
// takes one recv_max_streams for both kinds, and the transport raises each
// kind from its own as streams close.
live_stream_limits :: proc(s: ^Live) {
	s.transport.recv_streams = { u64(request_stream_limit(s.config)), PEER_UNI_STREAMS }
}

live_adopt_config :: proc(s: ^Live) -> quic.Adopt_Config {
	return {
		role = .Server,
		local_cid = s.scid[:],
		peer_cid = s.client_scid[:s.client_scid_len],
		limits = {
			max_data = s.peer_max_data,
			max_stream_data = s.peer_bidi_local,
			max_streams = 32,
			recv_max_data = RECEIVE_CONNECTION_WINDOW,
			recv_max_stream_data = RECEIVE_STREAM_WINDOW,
			// The larger of the two; live_stream_limits narrows the
			// unidirectional one.
			recv_max_streams = u64(max(request_stream_limit(s.config), PEER_UNI_STREAMS)),
		},
		windows = {
			send = SEND_STREAM_WINDOW,
			recv = RECEIVE_STREAM_WINDOW,
			send_pool = RECEIVE_CONNECTION_WINDOW,
			// Automatic sizing is bounded by recv_max_data and cannot run out.
			recv_pool = 0,
			allocator = live_allocator(s),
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
		// recv_max_streams bounds the streams the peer has open at once.
		// Slots are reused as streams close (live_recycle_streams), so the
		// connection serves any number of requests over its life.
		raise_stream_limits = true,
		cid_shard = s.cid_shard,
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

// The head bound a connection advertises, from the request that opens it.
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

	// A field the section rules refuse is the caller's mistake, found before
	// a connection is involved and not when the request is written on one.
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
				// Automatic sizing is bounded by recv_max_data and cannot run out.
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

	n, e2, _ := encode_control(c.control.data[:], settings[:])

	if e2 != nil {
		return client_fail(c, .Protocol, "control")
	}; c.control.n = n
	c.encoder_out.data[0] = 2
	c.encoder_out.n = 1
	c.decoder_out.data[0] = 3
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

			// A late reset/data packet for an already retired exchange cannot
			// become the error or response of the current request.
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

				// A request the server says it did not process may be retried.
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

				// Any other reset is the server's (RFC 9114 section 4.1.1), not a
				// malformed response: a request still being sent is cancelled
				// with H3_REQUEST_CANCELLED (section 4.1.1), and no STOP_SENDING
				// answers a direction the server has already reset (RFC 9000
				// section 3.5).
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

	// An exhausted peer window is a wait (the server side writes the same way).
	n, e := bounded_stream_write(
		&c.transport,
		out.id,
		out.data[out.sent:min(out.n, out.sent + quic.CONNECTION_STREAM_BYTES)],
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

	out.sent += n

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

		// A section the peer's SETTINGS_MAX_FIELD_SECTION_SIZE does not admit
		// is this request's failure (RFC 9114 section 4.2.2).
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

	// A read source may block for each chunk: it gives one chunk a drive, so
	// what it gave is sent before it is asked again.
	pulled := false

	for _ in 0 ..< STREAM_WRITE_STEPS {
		if c.request_at < c.request_n {
			piece := c.request_wire[c.request_at:min(c.request_n, c.request_at +
				quic.CONNECTION_STREAM_BYTES)]
			n, e :=
				bounded_stream_write(&c.transport, c.want_id, piece, false); if e != .None &&
				!stream_write_wait(e) {
				// A server may answer before the request is complete and ask
				// for the rest not to be sent (RFC 9114 section 4.1.2). The
				// upload stops; the response is still read.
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

			// The stream took less than offered: it is full until the peer
			// acknowledges or grants more.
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

				// Nothing yet: the request waits for the source.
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

				// The caller's source failed: its request is cancelled, and
				// the connection serves the next one. During early data the
				// stream cannot be reset yet, so the connection ends with it.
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

	// The peer has closed. Nothing further will arrive, and a send on a
	// closed transport fails the exchange. Keep delivering the buffered tail.
	if client_peer_draining(c) {
		if c.response_ready || client_response_buffered(c) {
			return true
		}

		// client_peer_draining holds only for a clean close.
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

	// A pacer's release is left to the pump below, as on the server.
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

	// A stream of a type this client does not know is read and dropped; once
	// it ends, client_stream gives its slot back (it frees a unidirectional
	// slot only when it is both finished and discarded).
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
		// Unknown frames are skipped as they arrive, whatever their size;
		// frame_remaining holds what is left of the one being skipped.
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
// Validate binding-owned profile construction before opening any socket. The
// application supplies replay ownership/age; HTTP3 supplies compatibility data.
live_early_policy_valid :: proc(
	tickets: ^tls.Server_Ticket_Config,
	policy: Early_Request_Policy,
) -> bool {
	if tickets == nil {
		return true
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
	n := live_transport_parameters(
		parameters[:],
		nil,
		nil,
		idle_config_ms(s.config.idle),
		u64(request_stream_limit(s.config)),
	)
	settings := Peer_Settings {
		qpack_max_table         = u64(s.config.qpack.table_capacity),
		qpack_blocked_streams   = u32(s.config.qpack.blocked_streams),
		max_field_section       = request_section_size(s.config),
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
		die(s, "early receive adoption")
		return false
	}

	live_stream_limits(s)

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

	// A client that gives up before its handshake completed closes in 0-RTT
	// (RFC 9000 section 10.2.3): the connection ends with what it said, its
	// early requests unanswered.
	if code, application, closed := quic.peer_close(&s.transport); closed {
		live_peer_closed(s, code, application)
		return false
	}

	live_receive_application(s)

	if s.dead {
		return false
	}

	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(s, slot_at) or_continue

		if slot.used && slot.dispatched && !slot.ready && !slot.released {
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

	live_stream_limits(s)

	s.adopted = true

	if !live_timing_adopt(s) {
		die(s, "early timing"); return false
	}; s.early_started = false; s.early_confirmed = true
	if s.send_n[2] > 0 {
		tickets := s.crypto.send[2][:s.send_n[2]]

		if e := quic.queue_post_handshake(&s.transport, tickets); e != .None {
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

// Disabled preserves legacy request_timeout behavior. Enabled budgets are total
// phase deadlines. A successful response ends at local Core FIN handoff, not ACK.
// CONNECT has acceptance and closing budgets; an accepted tunnel has no lifetime cap.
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

request_phase_observe :: proc(s: ^Live, now: i64) -> bool {
	for &buffer in s.transport.bufs {
		if !buffer.used || buffer.id % 4 != 0 {
			continue
		}

		slot := live_slot_find(s, buffer.id)

		if slot == nil {
			// A request this endpoint reset and asked to stop holds no slot
			// (live_stream_abandoned).
			if buffer.reset && buffer.want_stop {
				continue
			}

			slot = live_in_stream(s, buffer.id)
		}

		// The receive path turns such a request away.
		if slot == nil {
			continue
		}

		if slot.phase != .None || slot.released {
			continue
		}

		request_phase_begin(s, slot, .Header, s.config.request_phases.header, now)
	}

	return true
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

// Called on every owner timing pass, independently of readable bytes or output
// fairness selection. Core's fixed receive-buffer table includes sparse ranges.
request_phase_tick_at :: proc(s: ^Live, now: i64) -> bool {
	if !s.config.request_phases.enabled {
		return true
	}

	if !request_phase_observe(s, now) {
		return false
	}

	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(s, slot_at) or_continue

		if !request_phase_tick_slot_at(s, slot, now) {
			return false
		}
	}

	return !s.dead
}

request_phase_tick_slot_at :: proc(s: ^Live, slot: ^In_Stream, now: i64) -> bool {
	if !s.config.request_phases.enabled { return true }
	if !slot.used { return true }
	if slot.released { return true }
	if slot.phase == .None { return true }
	if slot.phase == .Tunnel { return true }
	if slot.phase == .Terminal { return true }

	// Octets the peer sent in time may still wait in the socket
	// (PHASE_RECEIVE_BACKLOG): they are taken in first.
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

// quic.write admits all bytes or none. A peer can advertise less than one
// HTTP output chunk; probe bounded prefixes without inspecting private credit.
// The stream's end (fin) goes only with the whole of data: a prefix taken
// alone leaves it for a later write, so fewer octets than data were taken
// means the end was not.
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

// GOAWAY values are cumulative upper bounds, not the last processed stream.
// Servers send client-initiated bidirectional stream IDs; clients send Push IDs.
Goaway_State :: struct {
	received, sent, pending, local_draining: bool,
	received_id, sent_id, pending_id:        u64,
	have_admitted:                           bool,
	highest_admitted:                        u64,
	close_started:                           bool,
	// Server: when the GOAWAY with the real boundary follows the first one
	// (transport_now milliseconds; live_goaway_tick).
	final_at:                                i64,
	// Server: when the close may follow the second GOAWAY although the peer
	// has not acknowledged it, one PTO after it was queued (transport_now
	// milliseconds; live_close_due).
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

	if out.sent > 0 {
		copy(out.data[:], out.data[out.sent:out.n])
		out.n -= out.sent
		out.sent = 0
	}

	frame: [16]u8
	n, e, _ := goaway_encode(frame[:], sender, state.pending_id)

	if e != nil {
		return false
	}

	if n > len(out.data) - out.n {
		return true
	}

	out.n += copy(out.data[out.n:], frame[:n])
	state.sent = true
	state.sent_id = state.pending_id
	state.pending = false

	return true
}

client_accepts_new :: proc(c: ^Client) -> bool {
	return c != nil && !c.dead && !c.shutdown.received && !c.shutdown.local_draining
}

// Existing request/duplex owners are admitted before this high-water mark moves.
server_request_admitted :: proc(s: ^Live, id: u64) {
	if !s.shutdown.have_admitted || id > s.shutdown.highest_admitted {
		s.shutdown.highest_admitted = id
		s.shutdown.have_admitted = true
	}
}

// Per-peer shutdown leaves the listener free to accept a replacement connection.
// It takes two GOAWAY frames (RFC 9114 section 5.2, as RFC 9113 section 6.8
// recommends for HTTP/2): the first carries the largest request stream ID, so
// a request the client sent before it arrived is still served instead of
// refused; one PTO later live_goaway_tick sends the real boundary and turns
// away what comes after it.
live_begin_shutdown :: proc(s: ^Live) -> bool {
	if s == nil || s.dead {
		return false
	}

	if s.shutdown.local_draining {
		return true
	}

	queued, _ := goaway_queue(&s.shutdown, .Server, GOAWAY_SERVER_MAX)
	s.shutdown.final_at = transport_now() + transport_ms(quic.recovery_base_pto(&s.transport.model))
	// Called from outside a service pass too (a host's own shutdown of one
	// connection): the listener's next pass sends the GOAWAY.
	server_ready_enter(s)

	return queued == nil
}

// The second step of live_begin_shutdown: once the first GOAWAY went out
// and a PTO passed, new requests are refused and GOAWAY names the first
// request stream not admitted. False once the connection is dead.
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

	s.shutdown.close_at = now + transport_ms(quic.recovery_base_pto(&s.transport.model))

	return true
}

server_goaway_frame :: proc(s: ^Live, src: []u8) -> bool {
	if e, e_scope := goaway_receive(&s.shutdown, .Client, src); e != nil {
		return server_control_failure(s, e, e_scope)
	}

	return live_begin_shutdown(s)
}

server_reject_request :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	_ = quic.stop_sending_with_error(&s.transport, slot.id, u64(Error_Code.H3_Request_Rejected))
	_ = quic.reset_stream_with_error(&s.transport, slot.id, u64(Error_Code.H3_Request_Rejected))
	slot.discard = true
	slot.parsed = slot.contig
	live_release(s, slot, .Rejected)

	return true
}

// The peer closed the connection with no error: H3_NO_ERROR, or the
// transport's NO_ERROR (RFC 9114 section 8.1, RFC 9000 section 20.1).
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

// Closes an established lane with an application error and sends the packet
// that says so. A transport that has already failed sends its own
// CONNECTION_CLOSE, with its transport error, instead; one that closed or
// drains refuses, and nothing is sent.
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

// Closes an established lane with a transport error (quic.fail) and sends the
// packet that says so.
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

// A lane that closed its connection keeps its closing state (RFC 9000 section
// 10.2) until quic.drain_complete, about three probe timeouts: the pool reads
// its socket on each service turn (client_closing_service) and sends what the
// transport owes, the retained CONNECTION_CLOSE on the peer's 1st, 2nd, 4th,
// ... datagram (section 10.2.1), so a lost close costs the peer one round
// trip, not its idle timeout. The lane still counts as retired
// (client_retire_ready): a newcomer that finds no free slot takes its slot.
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

// One service turn of a lane in its closing state: at most
// CLIENT_DRAIN_DATAGRAMS datagrams are read, without waiting (the socket is
// made non-blocking), and what the transport owes is sent, so a closing lane
// never holds up a live one. A lane whose closing period ended gives back its
// socket and transport (client_close).
client_closing_service :: proc(c: ^Client) {
	// A lane that failed its handshake has no closing period to serve.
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

	// The buffer takes the largest datagram this client advertised
	// (RECEIVE_DATAGRAM_CAP, its max_udp_payload_size), as client_pump's
	// does. An empty datagram, or one too large for it, is no packet of this
	// connection and is dropped, not the turn: the datagrams behind it still
	// count toward the closing rule (RFC 9000 section 10.2.1).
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

// A pool drain is global admission shutdown. Per-peer GOAWAY instead allows
// another bounded lane to carry future requests while old WebSockets stay live.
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
			for &b in c.transport.bufs {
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

// Serves the lanes no exchange holds: on a non-blocking pool their input,
// their timers and their output; on any pool drain progress for a draining
// lane. It never retries an application request. A non-blocking pool whose
// owner does not call it between exchanges (when pool_next_wait says) leaves
// an idle lane's timers unserved: its acknowledgments wait, its losses are not
// probed and its idle timeout is found only at its next use. Owner-serialized.
// An expired deadline leaves the pool intact for explicit caller close/abort.
pool_maintain :: proc(pool: ^Pool, deadline: time.Time) -> Client_Error {
	if pool == nil {
		return .Invalid_Request
	}

	context.allocator = pool_allocator(pool)

	if tick_passed(deadline_tick(deadline)) {
		return .Deadline
	}

	// The first lane failure of the pass; the pass serves every lane.
	first := Client_Error.None

	for slot in pool.slots {
		c := slot.client

		// A held lane is its holder's to drive.
		if c == nil || slot.holds > 0 {
			continue
		}

		// A lane that closed answers its peer until its closing period ends.
		if c.dead || c.shutdown.close_started && c.transport.phase != .Established {
			client_closing_service(c)
			continue
		}

		// A non-blocking lane no exchange or tunnel holds before its handshake
		// completed was abandoned by its holder, whose roots, certificates and
		// session cache it borrowed: it is closed, never driven on.
		if c.nonblocking && !c.adopted {
			client_abandon_handshake(c)
			continue
		}

		// An idle lane of a non-blocking pool, draining or not, is served
		// here: what it received is taken in, its timers (delayed ACK, PTO,
		// idle, key update) are served and what it owes is sent. Nothing else
		// drives a lane no exchange holds. A blocking pool's lane is served
		// only while it drains: its pump would wait out the socket's receive
		// timeout (40 ms) on every idle lane of every pass, and its owner
		// waits in its exchanges, not between them.
		if !client_timing_tick(c) || !c.nonblocking && !c.shutdown.local_draining {
			continue
		}

		if c.shutdown.close_started {
			// A lane whose socket fails ends; the pass goes on to the
			// others, which a return here would leave unserved while their
			// due timers kept the keeper busy.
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
		   !c.shutdown.pending &&
		   !client_has_tunnels(c) &&
		   !c.shutdown.close_started {
			if c.control.sent < c.control.n {
				continue
			}

			retained := false

			for &b in c.transport.bufs {
				if b.used &&
				   (b.n > 0 ||
						   b.fin && !b.fin_acked ||
						   b.reset && !b.reset_sent ||
						   b.want_stop && !b.stop_acked ||
						   b.id & 3 == 0 && (b.fin || b.reset) && !b.recv_fin && !b.recv_reset) {
					retained = true
					break
				}
			}

			if !retained {
				if quic.close_with_application_error(
					&c.transport,
					u64(Error_Code.H3_No_Error),
				) == .None {
					c.shutdown.close_started = true

					// The CONNECTION_CLOSE goes now, not at the next
					// pool_maintain, as the server's does
					// (live_send_application).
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

// Sends a draining lane's CONNECTION_CLOSE: what the socket held back first,
// then the close itself while the transport has not sent it.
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
		// Stream records are reused as streams close, so this is reached only
		// when the peer holds nearly every record open at once.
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

// Whether a connection draining after its second GOAWAY may close: that
// GOAWAY went out, no request is open, and the transport holds nothing the
// peer has yet to acknowledge but that GOAWAY.
live_close_due :: proc(s: ^Live) -> bool {
	if !s.draining { return false }
	if !s.adopted { return false }
	if s.shutdown.pending { return false }
	if !s.shutdown.sent { return false }
	if s.shutdown.close_started { return false }
	if s.control.sent < s.control.n { return false }

	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(s, slot_at) or_continue

		if slot.used &&
		   !slot.released &&
		   (
			slot.opened && slot.msg.class == .Request ||
				s.config.request_phases.enabled && slot.phase != .None
		) {
			return false
		}
	}

	for &b in s.transport.bufs {
		// The control stream's last frame is the second GOAWAY, sent a PTO
		// after the first. The close waits for its acknowledgment, so that a
		// client whose datagram with it was lost does not see the close with
		// only the first GOAWAY and cannot tell which requests went
		// unprocessed; but a client whose requests are all answered may no
		// longer read, so it waits one PTO from when the GOAWAY was queued at
		// most (close_at, which listener_next_due names).
		if b.used &&
		   b.id == s.control.id &&
		   b.sent >= b.n &&
		   !b.fin &&
		   transport_now() >= s.shutdown.close_at {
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
