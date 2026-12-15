package http3

import "shared:async/quic"
import "core:crypto"
import "core:mem"
import "core:net"
import "base:runtime"
import "shared:async/tls"
import "core:time"

Handshake_ACK :: struct {
	largest, minimum, count: u64,
	first:                   [2]u64,
	ranges_wire:             []u8,
	counts:                  quic.ECN_Counts,
}

Handshake_ACK_Cursor :: struct {
	index:    u64,
	at:       int,
	smallest: u64,
}

// Borrow the encoded ranges after validating their complete grammar. The legal
// range count is bounded by the actual packet bytes, never by a small ACK array.
handshake_ack_decode :: proc(
	src: []u8,
	has_ecn: bool,
) -> (ack: Handshake_ACK, consumed: int, valid: bool) {
	largest, ok := live_read_var(src, &consumed)

	if !ok {
		return
	}

	if _, ok = live_read_var(src, &consumed); !ok {
		return
	}

	count, count_ok := live_read_var(src, &consumed)
	first, first_ok := live_read_var(src, &consumed)

	if !count_ok || !first_ok || first > largest || count > u64((len(src) - consumed) / 2) {
		return
	}

	ack.largest = largest
	ack.first = { largest - first, largest }
	ack.count = count + 1
	smallest := largest - first
	start := consumed

	for _ in 0 ..< count {
		gap, gap_ok := live_read_var(src, &consumed)
		length, length_ok := live_read_var(src, &consumed)

		if !gap_ok || !length_ok || smallest < 2 || gap > smallest - 2 {
			return
		}

		next := smallest - gap - 2

		if length > next {
			return
		}

		smallest = next - length
	}

	ack.minimum = smallest
	ack.ranges_wire = src[start:consumed]

	if has_ecn {
		ack.counts.ect0, ok = live_read_var(src, &consumed)

		if !ok {
			return
		}

		ack.counts.ect1, ok = live_read_var(src, &consumed)

		if !ok {
			return
		}

		ack.counts.ce, ok = live_read_var(src, &consumed)

		if !ok {
			return
		}
	}

	valid = true

	return
}

handshake_ack_next :: proc(
	ack: Handshake_ACK,
	cursor: ^Handshake_ACK_Cursor,
) -> (interval: [2]u64, ok: bool) {
	if cursor.index >= ack.count {
		return
	}

	if cursor.index == 0 {
		interval = ack.first
	} else {
		gap, good := live_read_var(ack.ranges_wire, &cursor.at)

		if !good {
			return
		}

		length, valid := live_read_var(ack.ranges_wire, &cursor.at)

		if !valid || cursor.smallest < 2 || gap > cursor.smallest - 2 {
			return
		}

		upper := cursor.smallest - gap - 2

		if length > upper {
			return
		}

		interval = { upper - length, upper }
	}

	cursor.smallest = interval[0]
	cursor.index += 1

	return interval, true
}

handshake_ack_contains :: proc(ack: Handshake_ACK, pn: u64) -> bool {
	if pn > ack.largest || pn < ack.minimum {
		return false
	}

	cursor: Handshake_ACK_Cursor

	for {
		interval, ok := handshake_ack_next(ack, &cursor)

		if !ok {
			break
		}

		if pn >= interval[0] && pn <= interval[1] {
			return true
		}
	}

	return false
}

Handshake_Frame_Check :: struct {
	error_code, frame_type: u64,
	eliciting, close:       bool,
	close_payload:          []u8,
}

// The storage a packet's CRYPTO frames are previewed in
// (handshake_frames_validate), LIVE_CAP octets of data followed by their
// LIVE_COVERAGE octets of coverage, taken from the thread rather than the
// stack: on the stack its data made the client's receive path overflow a
// 512 KiB thread. A thread takes it from the heap the first time a packet
// carries CRYPTO frames and keeps it; a thread of core:thread frees it when
// it ends (handshake_preview_release).
@(thread_local)
handshake_preview: []u8

@(init)
handshake_preview_init :: proc "contextless" () {
	runtime.add_thread_local_cleaner(handshake_preview_release)
}

// Frees the thread's preview storage.
handshake_preview_release :: proc() {
	delete(handshake_preview, runtime.heap_allocator())
	handshake_preview = nil
}

// Validate a complete authenticated Initial/Handshake packet before publishing
// CID/PN/ACK/ECN, reassembly or TLS effects. Reassembly preview owns its bytes,
// including consistency between several CRYPTO frames in this same packet.
handshake_frames_validate :: proc(
	plain: []u8,
	level: int,
	next_sent: u64,
	base: ^quic.Crypto_Reassembly,
) -> (
	check: Handshake_Frame_Check,
) {
	if level < 0 || level > 1 {
		check.error_code = 1
		return
	}

	if len(plain) == 0 {
		check.error_code = 0x0a
		return
	}

	preview: quic.Crypto_Reassembly
	preview_ready, previewed := false, false
	defer if previewed {
		crypto.zero_explicit(raw_data(handshake_preview), len(handshake_preview))
	}

	at := 0

	for at < len(plain) {
		kind, width, error := quic.varint_decode(plain[at:])
		check.frame_type = kind
		minimum, me := quic.varint_size(kind)

		if error != .None || me != .None || width != minimum {
			check.error_code = 7
			return
		}

		at += width

		switch kind {
		case 0:
		case 1:
			check.eliciting = true
		case 2, 3:
			ack, used, ok := handshake_ack_decode(plain[at:], kind == 3)

			if !ok {
				check.error_code = 7
				return
			}

			if ack.largest >= next_sent {
				check.error_code = 0x0a
				return
			}

			at += used
		case 6:
			offset, ok := live_read_var(plain, &at)
			length, good := live_read_var(plain, &at)

			if !ok || !good || length > quic.MAX_VARINT - offset || length > u64(len(plain) - at) {
				check.error_code = 7
				return
			}

			check.eliciting = true

			if length > 0 {
				if !preview_ready {
					if base == nil {
						check.error_code = 1
						return
					}

					if len(base.buf) > LIVE_CAP {
						check.error_code = 0x0d
						return
					}

					if handshake_preview == nil {
						made, failed := mem.alloc_bytes_non_zeroed(
							LIVE_CAP + LIVE_COVERAGE,
							allocator = runtime.heap_allocator(),
						)

						if failed != nil {
							check.error_code = 1
							return
						}

						handshake_preview = made
					}

					// The storage, then the coverage bits of a LIVE_CAP buffer.
					assert(len(handshake_preview) == LIVE_CAP + LIVE_COVERAGE)
					previewed = true
					cloned := quic.crypto_reassembly_clone(
						&preview,
						base,
						handshake_preview[:LIVE_CAP],
						handshake_preview[LIVE_CAP:],
					)

					if cloned != .None {
						check.error_code = 1
						return
					}

					preview_ready = true
				}

				result := quic.crypto_reassembly_write(&preview, offset, plain[at:at + int(length)])

				if result != .None {
					check.error_code = 0x0d

					if result == .Overlap_Mismatch {
						check.error_code = 0x0a
					}

					if result == .Invalid_Input || result == .Discarded {
						check.error_code = 1
					}

					return
				}
			}

			at += int(length)
		case 0x1c:
			start := at

			if _, ok := live_read_var(plain, &at); !ok {
				check.error_code = 7
				return
			}

			if _, ok := live_read_var(plain, &at); !ok {
				check.error_code = 7
				return
			}

			length, ok := live_read_var(plain, &at)

			if !ok || length > u64(len(plain) - at) {
				check.error_code = 7
				return
			}

			at += int(length)
			check.close = true
			check.close_payload = plain[start:at]
			return
		case:
			check.error_code = 7

			if kind <= 0x1e {
				check.error_code = 0x0a
			}

			return
		}
	}

	check.frame_type = 0
	return
}

handshake_close_encode :: proc(dst: []u8, code, frame_type: u64) -> int {
	if len(dst) == 0 {
		return 0
	}

	dst[0] = 0x1c
	at := 1

	for value in ([3]u64{ code, frame_type, 0 }) {
		n, e := quic.varint_encode(dst[at:], value)

		if e != .None {
			return 0
		}

		at += n
	}

	return at
}

client_handshake_error :: proc(c: ^Client, check: Handshake_Frame_Check) -> bool {
	client_send_close(c, check.error_code, check.frame_type)

	return client_fail(c, .Protocol, "handshake frame")
}

client_send_close :: proc(c: ^Client, code, frame_type: u64) {
	if !c.have_socket || !(c.hs.have_initial || c.hs.have_handshake) {
		return
	}

	flight := Client_Flight {
		used = true,
	}

	flight.n = handshake_close_encode(flight.frames[:], code, frame_type)

	if c.hs.have_handshake && !c.hs.handshake_discarded {
		flight.level = 1
	} else {
		flight.pad = true
	}

	if flight.n > 0 {
		_ = client_transmit(c, &flight)
	}
}

// live_send_close sends frames, a CONNECTION_CLOSE, before the connection is
// adopted. Until a Handshake packet of the client arrives the server cannot
// know whether the client has Handshake keys yet, so a server that has them
// sends the close in both an Initial and a Handshake packet, coalesced in one
// datagram (RFC 9000 section 10.2.3); afterwards in a Handshake packet alone.
// The Initial packet pads the datagram to 1200 bytes when the
// anti-amplification budget allows.
live_send_close :: proc(s: ^Live, frames: []u8) -> bool {
	if len(frames) == 0 {
		return false
	}

	budget := max(int) if s.validated else s.bytes_in * 3 - s.bytes_out
	handshake: [1200]u8
	hn := 0

	if s.have_handshake {
		hn = live_seal_long(s, handshake[:], .Handshake, frames, 0)

		if hn <= 0 {
			return false
		}
	}

	packet: [1200]u8
	n := 0

	if !s.handshake_seen && s.hs.have_initial {
		room := len(packet) - hn
		n = live_seal_long(s, packet[:room], .Initial, frames, room if budget >= len(packet) else 0)

		if n <= 0 {
			return false
		}
	}

	if n + hn == 0 || n + hn > budget {
		return false
	}

	if n > 0 {
		s.next_pn[0] += 1
	}

	if hn > 0 {
		s.next_pn[1] += 1
	}

	n += copy(packet[n:], handshake[:hn])

	return live_send_datagram(s, packet[:n], &budget)
}

// live_crypto_error ends a handshake that TLS refused, and tells the client
// why: CRYPTO_ERROR, 0x0100 plus the TLS alert (RFC 9001 section 4.8), in a
// CONNECTION_CLOSE at each level it may read. The client then reports
// certificate_required, no_application_protocol and the like at once instead
// of waiting out its handshake timeout.
live_crypto_error :: proc(s: ^Live, reason: string, code: u64) {
	if !s.dead && !s.adopted && s.installed && s.have_peer {
		frames: [32]u8
		n := handshake_close_encode(frames[:], code, 0x06)
		_ = live_send_close(s, frames[:n])
	}

	die(s, reason)
}

live_handshake_error :: proc(s: ^Live, check: Handshake_Frame_Check) {
	if s.installed && s.have_peer {
		frames: [32]u8
		n := handshake_close_encode(frames[:], check.error_code, check.frame_type)
		_ = live_send_close(s, frames[:n])
	}

	die(s, "handshake frame")
}

// Two ClientHellos: the first, and the one that answers a HelloRetryRequest
// with a larger key share and the retry's cookie.
CLIENT_HELLO_CAP :: 16384
HANDSHAKE_PACKET_HISTORY :: 8
#assert(
	CLIENT_HELLO_CAP >= 2 * (tls.MAX_RESUMPTION_EXTENSION + 2048) + 6 + tls.MAX_RETRY_COOKIE_SIZE,
)

// Initials stay within1200 bytes even with the largest supported Retry token.
// CRYPTO offset/length varints and an optional ACK share the plaintext budget.
client_initial_room :: proc(c: ^Client) -> int {
	dcid_len := c.odcid_len

	if c.have_dcid {
		dcid_len = c.dcid_len
	}

	token := client_retry_token(c, 0)
	width, error := quic.varint_size(u64(len(token)))

	if error != .None {
		return 0
	}

	header := 7 + dcid_len + c.scid_len + width + len(token) + 2 + CLIENT_PN

	return max(0, 1200 - header - 16)
}

client_initial_progress :: proc(c: ^Client) -> bool {
	if c.initial_sent {
		return true
	}

	if c.hello_len <= 0 || c.initial_at < 0 || c.initial_at > c.hello_len {
		return client_fail(c, .Protocol, "ClientHello bounds")
	}

	for _ in 0 ..< 2 {
		if c.initial_at == c.hello_len {
			c.initial_sent = true
			break
		}

		// Keep unacknowledged representations until an ACK for ANY transmission.
		// A full bounded journal waits for receive/PTO progress instead of failing.
		available := false

		for flight in c.flights {
			if !flight.used || flight.acked {
				available = true
				break
			}
		}

		if !available {
			return true
		}

		frames: [1400]u8
		room := client_initial_room(c)

		if room <= 0 {
			return client_fail(c, .Protocol, "Initial token budget")
		}

		ack_n := handshake_ecn_write_ack(&c.handshake_ecn, 0, frames[:room], &c.ack_win[0])
		offset_width, offset_error := quic.varint_size(u64(c.initial_at))

		if offset_error != .None {
			return client_fail(c, .Protocol, "Initial offset")
		}

		amount := min(900, c.hello_len - c.initial_at)

		for amount > 0 {
			length_width, length_error := quic.varint_size(u64(amount))

			if length_error == .None && ack_n + 1 + offset_width + length_width + amount <= room {
				break
			}

			amount -= 1
		}

		if amount == 0 {
			return client_fail(c, .Protocol, "Initial CRYPTO budget")
		}

		n := live_write_crypto(
			frames[ack_n:room],
			u64(c.initial_at),
			c.hello[c.initial_at:c.initial_at + amount],
		)

		if n <= 0 {
			return client_fail(c, .Protocol, "Initial CRYPTO encoding")
		}

		flight := client_new_flight(c, 0, frames[:ack_n + n], true)

		if flight == nil {
			return true
		}

		if !client_transmit(c, flight) {
			return false
		}

		c.initial_at += amount

		if ack_n > 0 {
			c.ack_dirty[0] = false
		}
	}

	c.initial_sent = c.initial_at == c.hello_len

	return true
}

client_transmit_owned :: proc(c: ^Client, flight: ^Client_Flight) -> bool {
	if flight.sent_count == HANDSHAKE_PACKET_HISTORY {
		return client_fail(c, .Network, "handshake retransmission budget")
	}

	packet: [1200]u8
	flight.pn = c.next_pn[flight.level]
	n := client_seal(c, packet[:], flight)

	if n <= 0 {
		return client_fail(c, .Protocol, "seal")
	}

	mark := handshake_ecn_mark(&c.handshake_ecn, flight.level)
	written, error := net.send_udp_ecn(c.socket, packet[:n], c.peer, mark)

	// A non-blocking socket with a full send buffer loses the packet, as the
	// network might: the flight is retransmitted on its timer.
	if c.nonblocking && error == .Would_Block {
		written, error = n, nil
	}

	if error != nil || written != n {
		return client_fail(c, .Network, "send")
	}

	flight.sent_pn[flight.sent_count] = flight.pn
	flight.sent_count += 1
	flight.sent_at_ms = transport_now()
	eliciting := frames_eliciting(flight.frames[:flight.n])
	quic.idle_sent(&c.idle, flight.sent_at_ms, eliciting)

	if c.early_started {
		quic.idle_sent(&c.transport.idle, transport_now_us(), eliciting)
	}

	handshake_ecn_sent(&c.handshake_ecn, flight.level, flight.pn, mark)
	c.next_pn[flight.level] += 1

	if flight.level == 1 && !client_discard_initial(c) {
		return false
	}

	return true
}

client_retransmit_due :: proc(c: ^Client) -> bool {
	now := transport_now()

	// With Handshake keys but the server's flight incomplete, nothing of the
	// client's own is outstanding, and a server that has not validated this
	// address may have spent its amplification budget. A Handshake packet
	// (the acknowledgement owed, and a PING) proves the address and asks for
	// the rest; it is repeated with backoff until the flight is whole
	// (RFC 9002 section 6.2.2.1).
	// Without Handshake keys the same holds one level down: the ClientHello
	// was acknowledged, the ServerHello was lost, and nothing is outstanding.
	// A padded Initial PING unblocks the server.
	if !c.hs.have_handshake && !c.accepted && c.initial_sent && !c.dead && !c.early_started {
		outstanding := false

		for &flight in c.flights {
			outstanding = outstanding || flight.used && !flight.acked && flight.level == 0
		}

		wait := i64(1000) << uint(min(c.handshake_probes, 6))

		if !outstanding && c.initial_probe_at != 0 && now - c.initial_probe_at >= wait {
			frames := [4]u8{ 0x01, 0, 0, 0 }

			if flight := client_new_flight(c, 0, frames[:], true); flight != nil {
				if !client_transmit(c, flight) {
					return false
				}

				flight.acked = true
				c.handshake_probes += 1
				c.initial_probe_at = now
			}

		} else if !outstanding && c.initial_probe_at == 0 {
			c.initial_probe_at = now
		}
	}

	if c.hs.have_handshake && !c.finished_started && !c.dead {
		wait := i64(1000) << uint(min(c.handshake_probes, 6))

		if c.ack_dirty[1] || c.handshake_probe_at == 0 || now - c.handshake_probe_at >= wait {
			frames: [64]u8
			fn := 0

			// The ACK goes along only when an ack-eliciting packet is owed
			// one. Packets of PADDING or ACK frames alone are recorded but
			// acknowledged with the next ACK sent for another reason, the
			// Finished flight's (RFC 9000 section 13.2.1).
			if c.ack_dirty[1] {
				fn = handshake_ecn_write_ack(&c.handshake_ecn, 1, frames[:], &c.ack_win[1])
			}

			frames[fn] = 0x01
			fn += 1

			// Header protection samples past the packet number: a packet with
			// less than four octets of frames cannot be protected. PADDING
			// frames (zero octets) fill it.
			fn = max(fn, 4)

			if flight := client_new_flight(c, 1, frames[:fn], false); flight != nil {
				if !client_transmit(c, flight) {
					return false
				}

				// A probe is not retransmitted itself: the next one replaces it.
				flight.acked = true

				if !c.ack_dirty[1] && c.handshake_probe_at != 0 {
					c.handshake_probes += 1
				}

				c.ack_dirty[1] = false
				c.handshake_probe_at = now
			}
		}
	}

	for &flight in c.flights {
		if !flight.used || flight.acked {
			continue
		}

		if flight.level == 0 && c.initial_dropped || flight.level == 1 && c.hs.handshake_discarded {
			flight.acked = true
			continue
		}

		// Initial QUIC PTO is 1 s. Backoff bounds network load while blocked CH
		// flights still allow ACKs to retire their original packet numbers.
		shift := min(max(0, flight.sent_count - 1), 6)
		pto := i64(1000) << uint(shift)

		if flight.sent_count > 0 && (now < flight.sent_at_ms || now - flight.sent_at_ms < pto) {
			continue
		}

		if !client_transmit(c, &flight) {
			return false
		}
	}

	return !c.dead
}

client_ack_flights :: proc(c: ^Client, level: int, lo, hi: u64) {
	for &flight in c.flights {
		if !flight.used || flight.acked || flight.level != level {
			continue
		}

		for pn in flight.sent_pn[:flight.sent_count] {
			if pn >= lo && pn <= hi {
				flight.acked = true
				break
			}
		}
	}
}

HANDSHAKE_ECN_PACKETS :: 256
Handshake_ECN_Packet :: struct {
	used, acked: bool,
	pn:          u64,
	mark:        net.ECN_Codepoint,
}

Handshake_ECN_Receive :: struct {
	have:          bool,
	largest, bits: u64,
}

// Initial and Handshake accounting is separate from the established Core
// connection. History is bounded; exhaustion falls back to unmarked traffic.
Handshake_ECN :: struct {
	sender:             quic.ECN_Sender,
	received:           [2]quic.ECN_Counts,
	seen:               [2]Handshake_ECN_Receive,
	packets:            [2][HANDSHAKE_ECN_PACKETS]Handshake_ECN_Packet,
	metadata_supported: bool,
	probe_started:      bool,
	probe_start:        i64,
}

handshake_ecn_init :: proc(h: ^Handshake_ECN, enabled, metadata_supported: bool) {
	h^ = {}
	h.metadata_supported = metadata_supported
	quic.ecn_init(&h.sender, enabled && metadata_supported)
}

// Hands the Initial and Handshake spaces' accounting to the connection that
// adopted the handshake, right after its quic.ecn_enable: it numbers those
// spaces on from here, and the peer's counts there include every packet this
// side sent and received in them before.
handshake_ecn_adopt :: proc(h: ^Handshake_ECN, transport: ^quic.Connection) {
	if h == nil {
		return
	}

	for level in 0 ..< 2 {
		quic.ecn_continue_space(
			transport,
			level,
			h.sender.spaces[level],
			h.received[level],
			h.metadata_supported,
		)
	}
}

handshake_ecn_mark :: proc(h: ^Handshake_ECN, level: int) -> net.ECN_Codepoint {
	if h == nil || level < 0 || level >= 2 {
		return .Not_ECT
	}

	for p in h.packets[level] {
		if !p.used || p.acked {
			return quic.ecn_mark(&h.sender)
		}
	}

	h.sender.state = .Failed

	return .Not_ECT
}

handshake_ecn_sent :: proc(h: ^Handshake_ECN, level: int, pn: u64, mark: net.ECN_Codepoint) {
	if h == nil || level < 0 || level >= 2 || mark == .Not_ECT {
		return
	}

	for p in h.packets[level] {
		if p.used && p.pn == pn {
			return
		}
	}

	for &p in h.packets[level] {
		if !p.used || p.acked {
			p = {
				used = true,
				pn   = pn,
				mark = mark,
			}

			quic.ecn_sent(&h.sender, level, mark)
			return
		}
	}

	h.sender.state = .Failed
}

// Invoked only after authentication and frame admission. The bounded packet
// window additionally prevents repeated datagrams from inflating counters.
handshake_ecn_receive :: proc(h: ^Handshake_ECN, level: int, pn: u64, metadata: net.UDP_Metadata) {
	if h == nil || level < 0 || level >= 2 {
		return
	}

	w := &h.seen[level]

	if !w.have {
		w.have = true
		w.largest = pn
		w.bits = 1
	} else if pn > w.largest {
		delta := pn - w.largest
		w.bits = 1 if delta >= 64 else (w.bits << uint(delta)) | 1
		w.largest = pn
	} else {
		delta := w.largest - pn

		if delta >= 64 || (w.bits & (u64(1) << uint(delta))) != 0 {
			return
		}

		w.bits |= u64(1) << uint(delta)
	}

	quic.ecn_receive(
		&h.received[level],
		metadata.ecn,
		metadata.ecn_valid && !metadata.control_truncated,
	)
}

// A borrowed ACK view can contain every range legal in the received packet.
// Aggregate once, rather than resetting ECN feedback for bounded range batches.
handshake_ecn_ack :: proc(
	h: ^Handshake_ECN,
	level: int,
	ack: Handshake_ACK,
	present: bool,
) -> quic.ECN_Feedback {
	if h == nil || level < 0 || level >= 2 {
		return {}
	}

	newly: quic.ECN_Counts

	for &p in h.packets[level] {
		if !p.used || p.acked || !handshake_ack_contains(ack, p.pn) {
			continue
		}

		quic.ecn_receive(&newly, p.mark, true)
		p.acked = true
	}

	return quic.ecn_validate(&h.sender, level, ack.largest, newly, present, ack.counts)
}

handshake_ecn_write_ack :: proc(h: ^Handshake_ECN, level: int, dst: []u8, w: ^Ack_Window) -> int {
	// Reserve worst-case three 8-byte counters before the existing writer.
	if h == nil || level < 0 || level >= 2 || !h.metadata_supported {
		return live_write_ack(dst, w)
	}

	if len(dst) < 24 {
		return 0
	}

	n := live_write_ack(dst[:len(dst) - 24], w)

	if n == 0 {
		return 0
	}

	dst[0] = 0x03
	c := h.received[level]

	for value in ([3]u64{ c.ect0, c.ect1, c.ce }) {
		wrote, error := quic.varint_encode(dst[n:], value)

		if error != .None {
			return 0
		}

		n += wrote
	}

	return n
}

// now and pto use the caller's monotonic transport-clock units. Invoke before
// handshake progress; the initial QUIC PTO is 1000 milliseconds until measured.
handshake_ecn_tick :: proc(h: ^Handshake_ECN, now, pto: i64) {
	if h == nil || now < 0 || pto <= 0 || h.sender.state != .Testing {
		return
	}

	if !h.probe_started {
		h.probe_started = true
		h.probe_start = now
		return
	}

	if now >= h.probe_start && (now - h.probe_start) / 3 >= pto {
		quic.ecn_timeout(&h.sender)
	}
}

// Filter the first datagram before allocating a listener peer or binding its
// endpoint. Initial keys authenticate packet integrity, not a client identity.
initial_packet_authenticated :: proc(packet: []u8, datagram_size: int) -> bool {
	if datagram_size < 1200 || len(packet) > 4096 {
		return false
	}

	view, consumed, decode_error := quic.packet_decode_v1(packet)

	if decode_error != .None { return false }
	if consumed != len(packet) { return false }
	if view.kind != .Initial { return false }
	if len(view.invariant.destination_id) < 8 { return false }

	handshake: quic.Handshake
	buffers: [3][1]u8

	if quic.handshake_init(
		&handshake,
		.Server,
		[]string{ "h3" },
		buffers[0][:],
		buffers[1][:],
		buffers[2][:],
	) != .None {
		return false
	}

	defer quic.handshake_fail(&handshake)
	protection_error, session_error := quic.handshake_install_initial(
		&handshake,
		view.invariant.destination_id,
	)

	if protection_error != .None || session_error != .None {
		return false
	}

	local: [4096]u8
	copy(local[:], packet)

	if quic.handshake_header_protection_remove(&handshake, local[:len(packet)], .Initial) != .None {
		return false
	}

	opened, _, reopen_error := quic.packet_decode_v1(local[:len(packet)])

	if reopen_error != .None {
		return false
	}

	fields, fields_error := quic.unprotected_fields_decode(opened, local[:len(packet)])

	if fields_error != .None {
		return false
	}

	packet_number, number_error := quic.handshake_reconstruct_pn(
		&handshake,
		.Initial,
		u64(fields.packet_number),
		fields.packet_number_length * 8,
	)

	if number_error != .None {
		return false
	}

	header_size := opened.packet_number_offset + fields.packet_number_length
	plain: [4096]u8
	defer crypto.zero_explicit(&plain, size_of(plain))
	_, open_error := quic.handshake_payload_open(
		&handshake,
		plain[:],
		local[:header_size],
		local[header_size:len(packet)],
		.Initial,
		packet_number,
	)

	return open_error == .None
}

// Scan independently complete packets before peer allocation. A failed tag on
// one Initial must not hide a later authenticated Initial in the same datagram.
RECEIVE_DATAGRAM_CAP :: quic.CONNECTION_MAX_RECEIVE
// RFC 9000's max_udp_payload_size for a peer that does not advertise one.
PEER_MAX_UDP_PAYLOAD :: 65527
initial_datagram_authenticated :: proc(datagram: []u8) -> (quic.Packet_View, bool) {
	if len(datagram) < 1200 || len(datagram) > RECEIVE_DATAGRAM_CAP {
		return {}, false
	}

	at := 0
	first_destination: []u8

	for at < len(datagram) {
		view, n, e := quic.packet_decode_v1(datagram[at:])

		if e != .None || n <= 0 {
			return {}, false
		}

		if at == 0 {
			first_destination = view.invariant.destination_id
		}

		packet := datagram[at:at + n]
		at += n

		if string(view.invariant.destination_id) != string(first_destination) {
			continue
		}

		if view.kind == .Initial && initial_packet_authenticated(packet, len(datagram)) {
			return view, true
		}
	}

	return {}, false
}

TRANSPORT_PARAMETER_ERROR :: 0x08

transport_parameter_error_code :: proc(error: quic.Transport_Parameter_Error) -> u8 {
	#partial switch error {
	case .Limit:
		return 0x0d
	case .Invalid_Context, .None:
		return 0x01
	}

	return TRANSPORT_PARAMETER_ERROR
}

client_parameter_error :: proc(
	c: ^Client,
	error: quic.Transport_Parameter_Error = .Malformed,
) -> bool {
	client_send_close(c, u64(transport_parameter_error_code(error)), 0)

	return client_fail(c, .Protocol, "transport parameters")
}

live_parameter_error :: proc(s: ^Live, error: quic.Transport_Parameter_Error = .Malformed) {
	if s.installed && s.have_peer {
		frames := [4]u8{ 0x1c, transport_parameter_error_code(error), 0, 0 }
		_ = live_send_close(s, frames[:])
	}

	die(s, "transport parameters")
}

live_accept_peer_parameters :: proc(s: ^Live, src: []u8) -> bool {
	params_context := quic.Transport_Parameter_Context {
		sender            = .Client,
		initial_source_id = s.client_scid[:s.client_scid_len],
	}

	validation := quic.transport_parameters_validate(src, params_context)

	if validation == .None && len(src) > PEER_TRANSPORT_PARAMETERS_MAX {
		validation = .Limit
	}

	if validation != .None {
		live_parameter_error(s, validation)
		return false
	}

	live_parse_params(s, src)

	return !s.dead
}

// Choosing not to migrate does not discard ownership of the CID carried by the
// preferred-address parameter. Retire its reserved sequence before normal I/O.
client_decline_preferred_address :: proc(c: ^Client) -> bool {
	if c.peer_preferred_cid_len == 0 || c.peer_preferred_retired {
		return true
	}

	if e := quic.decline_preferred_address(
		&c.transport,
		c.peer_preferred_cid[:c.peer_preferred_cid_len],
		c.peer_preferred_token[:],
	); e != .None {
		return client_fail(c, .Protocol, "preferred address cid")
	}

	c.peer_preferred_retired = true

	return true
}

// A UDP write can wait after Core has emitted a retained packet. Keep its
// endpoint and codepoint with the bytes so path changes cannot redirect it.
// A datagram of up to PENDING_INLINE bytes waits in bytes; a larger one, which
// only a path that carries large datagrams gives, in large: taken from
// allocator (the owner's, which it sets) the first time one waits and kept
// until pending_release, so a connection holds no buffer for the largest
// datagram unless it needed one.
Pending_Datagram :: struct {
	bytes:     [PENDING_INLINE]u8,
	large:     []u8,
	allocator: mem.Allocator,
	n:         int,
	peer:      net.Endpoint,
	ecn:       net.ECN_Codepoint,
	transport: ^quic.Connection,
	eliciting: bool,
	mtu_probe: bool,
	// When to send it again (transport_now_us) after the kernel was short
	// of buffers (ENOBUFS, ENOMEM), which no write readiness announces; zero
	// while it waits for the socket to have room (EAGAIN).
	retry_at:  i64,
}

// How long a datagram the kernel had no buffers for waits before the next
// try.
PENDING_RETRY_US :: 1000

when ODIN_TEST {
	// A send failure a test injects on its own thread: the next
	// send_fault_sends datagram sends fail with send_fault.
	@(thread_local)
	send_fault: net.UDP_Send_Error
	@(thread_local)
	send_fault_sends: int
}

// udp_socket_open creates an unbound UDP socket of family. core:net creates
// it close-on-exec, so a child process started with exec does not inherit it.
// False when it fails.
udp_socket_open :: proc(family: net.Address_Family) -> (net.UDP_Socket, bool) {
	socket, error := net.make_unbound_udp_socket(family)

	if error != nil {
		return {}, false
	}

	return socket, true
}

// The UDP receive buffer a socket asks for when its receive_buffer_bytes is
// zero (4 MiB), the largest it may ask for (1 GiB), and the value that leaves
// the system's default. The same values as the LISTENER_RECEIVE_BUFFER
// names, for a listener, a client (Client_Request) and a pool's lanes
// (Pool_Config).
RECEIVE_BUFFER :: LISTENER_RECEIVE_BUFFER
RECEIVE_BUFFER_MAX :: LISTENER_RECEIVE_BUFFER_MAX
RECEIVE_BUFFER_OFF :: LISTENER_RECEIVE_BUFFER_OFF

// Whether bytes is a receive_buffer_bytes setting: RECEIVE_BUFFER_OFF, or
// zero up to RECEIVE_BUFFER_MAX.
receive_buffer_valid :: proc(bytes: int) -> bool {
	return bytes == RECEIVE_BUFFER_OFF || bytes >= 0 && bytes <= RECEIVE_BUFFER_MAX
}

// The UDP receive buffer a socket set to bytes asks for: RECEIVE_BUFFER for
// zero, nothing (zero) for RECEIVE_BUFFER_OFF.
receive_buffer_wanted :: proc(bytes: int) -> int {
	if bytes == RECEIVE_BUFFER_OFF {
		return 0
	}

	return bytes if bytes > 0 else RECEIVE_BUFFER
}

// Asks socket for a receive buffer of wanted bytes (nothing for zero). Best
// effort: the system caps the size, or refuses it, and the socket works with
// what it has.
udp_ask_receive_buffer :: proc(socket: net.UDP_Socket, wanted: int) {
	if wanted > 0 {
		_ = net.set_option(socket, .Receive_Buffer_Size, wanted)
	}
}

PENDING_INLINE :: quic.CONNECTION_MAX_RECEIVE

// The datagram that waits, n bytes.
pending_datagram :: proc(pending: ^Pending_Datagram) -> []u8 {
	if pending.n > len(pending.bytes) {
		return pending.large[:pending.n]
	}

	return pending.bytes[:pending.n]
}

// Frees the buffer a large datagram waited in. Safe to call again.
pending_release :: proc(pending: ^Pending_Datagram) {
	if pending.large != nil {
		delete(pending.large, pending.allocator)
		pending.large = nil
	}
}

udp_flush :: proc(socket: net.UDP_Socket, pending: ^Pending_Datagram) -> bool {
	if pending.n == 0 {
		return true
	}

	return udp_send_pending(socket, pending, pending_datagram(pending))
}

// Sends the datagram pending describes, its bytes in datagram: the pending
// bytes, or a packet not yet copied there. Only a datagram the socket has no
// room for is copied into pending, to wait for the next flush.
udp_send_pending :: proc(
	socket: net.UDP_Socket,
	pending: ^Pending_Datagram,
	datagram: []u8,
) -> bool {
	assert(pending.n == len(datagram))

	when ODIN_TEST {
		if send_fault_sends > 0 {
			send_fault_sends -= 1
			return udp_sent(pending, datagram, 0, send_fault)
		}
	}

	n, send_error := net.send_udp_ecn(socket, datagram, pending.peer, pending.ecn)

	return udp_sent(pending, datagram, n, send_error)
}

// What a send of the datagram pending describes came to: n bytes sent or
// send_error. False when the socket failed.
udp_sent :: proc(
	pending: ^Pending_Datagram,
	datagram: []u8,
	n: int,
	send_error: net.UDP_Send_Error,
) -> bool {
	// The socket has no room now: its buffer is full (EAGAIN), or the
	// kernel's queue or buffers are (ENOBUFS or ENOMEM, which the fork
	// reports as .Insufficient_Resources). Only the first is announced by
	// write readiness: the second is tried again after PENDING_RETRY_US.
	full := send_error == .Would_Block || send_error == .Insufficient_Resources
	pending.retry_at = 0

	if send_error == .Insufficient_Resources {
		pending.retry_at = transport_now_us() + PENDING_RETRY_US
	}

	// A path MTU probe never waits in pending, so the connection never waits
	// on it. One the socket had no room for says nothing of the path: the
	// search tries it again (pmtu_unsent). One the socket refused with
	// .Invalid_Argument marks its size too large at once (pmtu_refused): the
	// fork reports EMSGSIZE so, together with EACCES, EBADF, EFAULT and the
	// like, which it does not tell apart, but those fail every send of the
	// socket, not a probe alone. Any other failure loses it, as recovery
	// finds.
	if send_error != nil && pending.mtu_probe {
		if pending.transport != nil && full {
			quic.pmtu_unsent(pending.transport)
		} else if pending.transport != nil && send_error == .Invalid_Argument {
			quic.pmtu_refused(pending.transport, pending.n)
		}

		pending.n = 0
		return true
	}

	if full {
		udp_keep_pending(pending, datagram)
		return true
	}

	// A datagram above the floor that the socket refuses is larger than the
	// path now carries (the kernel took a smaller MTU from an ICMP message,
	// and the fork reports EMSGSIZE as .Invalid_Argument). It is lost, the
	// connection falls back to the floor, and recovery sends its frames
	// again in smaller datagrams. A refused datagram at the floor is a
	// socket fault.
	if send_error == .Invalid_Argument &&
	   pending.transport != nil &&
	   pending.n > quic.K_MIN_INITIAL_DATAGRAM {
		quic.pmtu_too_large(pending.transport, pending.n)
		pending.n = 0
		return true
	}

	if send_error != nil || n != pending.n {
		udp_keep_pending(pending, datagram)
		return false
	}

	if pending.transport != nil {
		quic.output_sent(pending.transport, transport_now_us(), pending.eliciting)
	}

	pending.n = 0

	return true
}

// Copies a datagram that stays pending into pending, unless it is already
// there. One larger than bytes goes to large, taken from pending.allocator
// the first time; when that fails (or no allocator was set) the datagram is
// lost, as one the socket dropped would be, and recovery sends its frames
// again.
udp_keep_pending :: proc(pending: ^Pending_Datagram, datagram: []u8) {
	if raw_data(datagram) == raw_data(pending.bytes[:]) {
		return
	}

	if pending.large != nil && raw_data(datagram) == raw_data(pending.large) {
		return
	}

	if len(datagram) <= len(pending.bytes) {
		copy(pending.bytes[:], datagram)
		return
	}

	if pending.large == nil {
		if pending.allocator.procedure == nil {
			pending.n = 0
			return
		}

		large, failed := make([]u8, quic.CONNECTION_MAX_DATAGRAM, pending.allocator)

		if failed != nil {
			pending.n = 0
			return
		}

		pending.large = large
	}

	copy(pending.large, datagram)
}

udp_submit :: proc(
	socket: net.UDP_Socket,
	pending: ^Pending_Datagram,
	packet: []u8,
	peer: net.Endpoint,
	mark: net.ECN_Codepoint,
	transport: ^quic.Connection = nil,
) -> bool {
	return udp_submit_as(
		socket,
		pending,
		packet,
		peer,
		mark,
		transport,
		quic.output_ack_eliciting(transport),
		quic.output_mtu_probe(transport),
	)
}

// udp_submit for a datagram that is not the last one transport sealed (a
// batch's): its own ack-eliciting and probe flags come with it.
udp_submit_as :: proc(
	socket: net.UDP_Socket,
	pending: ^Pending_Datagram,
	packet: []u8,
	peer: net.Endpoint,
	mark: net.ECN_Codepoint,
	transport: ^quic.Connection,
	eliciting, mtu_probe: bool,
) -> bool {
	if pending.n != 0 || len(packet) > quic.CONNECTION_MAX_DATAGRAM {
		return false
	}

	pending.n = len(packet)
	pending.peer = peer
	pending.ecn = mark
	pending.transport = transport
	pending.eliciting = eliciting
	pending.mtu_probe = mtu_probe
	return udp_send_pending(socket, pending, packet)
}

application_destination :: proc(
	transport: ^quic.Connection,
	migration: bool,
	original: net.Endpoint,
) -> net.Endpoint {
	if migration {
		return quic.active_endpoint(transport)
	}

	return original
}

application_pump :: proc(
	transport: ^quic.Connection,
	migration: bool,
	original: net.Endpoint,
	now: i64,
	packet: []u8,
) -> (
	int,
	net.Endpoint,
	quic.Connection_Error,
) {
	if migration {
		return quic.pump_to(transport, now, packet)
	}

	n, error := quic.pump(transport, now, packet)

	return n, original, error
}

// Migrate an established origin to a fresh local UDP port. The pool remains
// caller-serialized, as it is during exchange. TLS, streams, QPACK, credentials
// and retained output survive; the next exchange pumps path validation.
pool_migrate :: proc(pool: ^Pool, origin: string, port: int) -> Client_Error {
	if pool == nil || len(origin) == 0 || port <= 0 {
		return .Invalid_Request
	}

	for &slot in pool.slots {
		if slot.used && slot.port == port && string(slot.origin[:slot.origin_len]) == origin {
			return client_migrate(slot.client)
		}
	}

	return .Invalid_Request
}

client_migrate :: proc(c: ^Client) -> Client_Error {
	if c == nil || !c.have_socket || !c.adopted || c.dead {
		return .Invalid_Request
	}

	family := net.family_from_endpoint(c.peer)
	local := net.Endpoint{ net.IP4_Any, 0 }

	if family == .IP6 {
		local.address = net.IP6_Any
	}

	socket, opened := udp_socket_open(family)

	if !opened {
		return .Network
	}

	success := false

	defer if !success {
		net.close(socket)
	}

	if policy := net.udp_disable_fragmentation(socket, family); policy.status != .Configured {
		return .Network
	}

	udp_ask_receive_buffer(socket, c.receive_buffer)

	if net.bind(socket, local) != .None { return .Network }
	if net.set_option(socket, .Receive_Timeout, 40 * time.Millisecond) != nil { return .Network }

	capable := net.udp_enable_ecn(socket, family)

	if e := quic.migrate(&c.transport, transport_now_us(), c.peer); e != .None {
		return .Invalid_Request
	}

	net.close(c.socket)
	c.socket = socket
	c.ecn_capable = capable
	success = true

	if !capable {
		quic.ecn_enable(&c.transport, false, transport_now_us())
	}

	return .None
}

// Zero preserves the default30s preference. disable explicitly advertises zero;
// a nonzero peer preference still applies. Request deadlines are independent.
Idle_Config :: struct {
	timeout: time.Duration,
	disable: bool,
}

idle_config_valid :: proc(config: Idle_Config) -> bool {
	return config.timeout >= 0 && !(config.disable && config.timeout > 0)
}

idle_config_ms :: proc(config: Idle_Config) -> u64 {
	if config.disable {
		return 0
	}

	if config.timeout == 0 {
		return 30000
	}

	return u64((config.timeout - 1) / time.Millisecond + 1)
}

handshake_budget_ms :: proc(duration: time.Duration) -> i64 {
	if duration <= 0 {
		return 30000
	}

	return i64((duration - 1) / time.Millisecond + 1)
}

frames_eliciting :: proc(frames: []u8) -> bool {
	at := 0

	for at < len(frames) {
		kind, ok := live_read_var(frames, &at)

		if !ok {
			return false
		}

		switch kind {
		case 0:
			continue
		case 2, 3:
			_, used, valid := handshake_ack_decode(frames[at:], kind == 3)

			if !valid {
				return false
			}

			at += used
		case 0x1c, 0x1d:
			return false
		case:
			return true
		}
	}

	return false
}

client_timing_tick :: proc(c: ^Client) -> bool {
	if c == nil || c.dead {
		return false
	}

	now := transport_now()

	if !idle_expired(&c.transport, &c.idle, c.adopted || c.early_started, now) {
		return true
	}

	if c.adopted || c.early_started {
		c.last_timing = quic.timing_stats(&c.transport, transport_now_us())
	} else {
		c.last_timing = {
			negotiated_timeout_ms = quic.idle_negotiated(&c.idle),
			effective_timeout_ms  = quic.idle_period(&c.idle, 1000),
			base_pto_ms           = 1000,
		}
	}

	c.last_timing.expired = true
	client_lane_lost(c)
	client_fail(c, .Deadline, "idle timeout")

	if c.have_socket || c.adopted || c.early_started {
		client_close(c)
	}

	return false
}

idle_expired :: proc(
	transport: ^quic.Connection,
	idle: ^quic.Idle_State,
	established: bool,
	now: i64,
) -> bool {
	if established {
		return quic.idle_tick(transport, now * quic.MICROS)
	}

	return quic.idle_expired(idle, 1000, now)
}

// The idle state a connection adopts: the wire driver's timeouts, with the
// activity the connection already counted, if any, kept in its own units so it
// is not rounded to the millisecond.
timing_idle :: proc(idle, transport: quic.Idle_State) -> quic.Idle_State {
	result := idle

	if transport.initialized {
		result.last_activity = transport.last_activity
		result.units_per_ms = transport.units_per_ms
		result.sent_after_receive = transport.sent_after_receive
	}

	return result
}

client_timing_adopt :: proc(c: ^Client) -> bool {
	quic.pmtu_configure(&c.transport, c.peer_max_udp_payload)

	return quic.configure_timing(
		&c.transport,
		timing_idle(c.idle, c.transport.idle),
		c.peer_ack_delay_ms,
		c.peer_ack_delay_exponent,
	) == .None
}

live_timing_start :: proc(s: ^Live, now: i64) {
	if !s.idle.initialized {
		_ = quic.idle_configure(&s.idle, idle_config_ms(s.config.idle), s.peer_idle_ms, now)
		s.handshake_deadline = quic.idle_saturating_add(
			now,
			handshake_budget_ms(s.config.handshake_timeout),
		)
	}
}

live_timing_tick :: proc(s: ^Live) -> bool {
	if s == nil || s.dead {
		return false
	}

	if !request_phase_tick_at(s, transport_now()) {
		return false
	}

	if !s.have_peer {
		return true
	}

	now := transport_now()

	if s.timeout_closing {
		if s.adopted {
			if quic.drain_complete(&s.transport, transport_now_us()) {
				die(s, "deadline")
				live_close(s)
				return false
			}

		} else if now >= s.timeout_until {
			die(s, "handshake deadline")
			live_close(s)
			return false
		}

		return true
	}

	// While the socket still gives the peer's datagrams (phase_hold), the
	// handshake deadline, the idle timeout and the no-request limit wait for
	// them: a deadline that passed while this side was not scheduled is not
	// charged to a peer whose input is already there, such as a request
	// queued behind the datagram just taken. An established connection's
	// idle timer is the transport's, which every quic entry point judges
	// first; live_hold holds it too (quic.Connection.idle_hold). The age
	// limit runs from admission, whatever the peer sends.
	if s.phase_hold {
		live_duration_tick(s)
		return true
	}

	if idle_expired(&s.transport, &s.idle, s.adopted || s.early_started, now) {
		s.release_reason = .Deadline
		die(s, "idle timeout")

		if s.have_socket || s.tls_ready || s.hs_ready || s.adopted || s.early_started {
			live_close(s)
		}

		return false
	}

	if !s.complete && s.idle.initialized && now >= s.handshake_deadline {
		live_deadline_close(s)
		return !s.dead
	}

	live_duration_tick(s)

	return live_request_idle_tick(s, now)
}

// The age limit (Live_Config.max_connection_duration), from the connection's
// admission: past it GOAWAY goes out once and server_shutdown_progress closes
// with H3_NO_ERROR once nothing is in flight, as for request_idle_timeout.
live_duration_tick :: proc(s: ^Live) {
	if s.duration_closing { return }
	if !s.adopted { return }
	if s.dead { return }
	if s.config.max_connection_duration <= 0 { return }
	if s.admitted_us == 0 { return }

	if transport_now_us() < s.admitted_us + duration_us(s.config.max_connection_duration) {
		return
	}

	s.duration_closing = true
	_ = live_begin_shutdown(s)
}

// Live_Config.request_idle_timeout in milliseconds; zero when off.
request_idle_ms :: proc(config: Live_Config) -> i64 {
	if config.request_idle_timeout < 0 {
		return 0
	}

	if config.request_idle_timeout > 0 {
		return handshake_budget_ms(config.request_idle_timeout)
	}

	if config.idle.disable {
		return 0
	}

	return i64(idle_config_ms(config.idle))
}

// The no-request limit (Live_Config.request_idle_timeout). Only an open
// request moves request_quiet_at: PINGs and other frames do not. At the limit
// GOAWAY goes out and server_shutdown_progress closes with H3_NO_ERROR once
// nothing is in flight; a connection still held at twice the limit is closed
// at once. False once the connection is dead.
live_request_idle_tick :: proc(s: ^Live, now: i64) -> bool {
	if !s.adopted || s.dead {
		return !s.dead
	}

	if s.request_quiet_at == 0 || live_requests_in_flight(s) {
		s.request_quiet_at = now
		return true
	}

	limit := request_idle_ms(s.config)

	if limit <= 0 || now - s.request_quiet_at < limit {
		return true
	}

	if !s.request_idle_closing {
		s.request_idle_closing = true
		_ = live_begin_shutdown(s)
		return true
	}

	if now - s.request_quiet_at < 2 * limit {
		return true
	}

	live_close_notify(s, .H3_No_Error)
	s.reason = "request idle"
	s.dead = true

	return false
}

live_timing_adopt :: proc(s: ^Live) -> bool {
	quic.pmtu_configure(&s.transport, s.peer_max_udp_payload)

	return quic.configure_timing(
		&s.transport,
		timing_idle(s.idle, s.transport.idle),
		s.peer_ack_delay_ms,
		s.peer_ack_delay_exponent,
	) == .None
}

// Closing is explicit for local budgets; idle expiry instead releases silently.
live_deadline_close :: proc(s: ^Live) {
	if s.timeout_closing || s.dead {
		return
	}

	s.timeout_closing = true
	s.draining = true

	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(s, slot_at) or_continue
		live_release(s, slot, .Deadline)
	}

	if s.adopted {
		if quic.close_with_application_error(
			&s.transport,
			u64(Error_Code.H3_Request_Cancelled),
		) != .None {
			die(s, "deadline close")
		}

		return
	}

	s.timeout_until = quic.idle_saturating_add(transport_now(), 3000)
	live_deadline_send(s)
}

live_deadline_send :: proc(s: ^Live) {
	if s.adopted {
		if !udp_flush(s.socket, &s.pending_output) {
			die(s, "deadline send")
			return
		}

		if s.pending_output.n > 0 {
			return
		}

		packet := quic.scratch_take()

		if packet == nil {
			die(s, "send scratch")
			return
		}

		defer quic.scratch_give(packet)
		n, to, e := application_pump(
			&s.transport,
			s.migration_ready,
			s.peer,
			transport_now_us(),
			packet[:],
		)

		if n > 0 {
			_ = udp_submit(
				s.socket,
				&s.pending_output,
				packet[:n],
				to,
				quic.output_ecn(&s.transport),
				&s.transport,
			)
		}

		if e != .None && e != .Closed && !transport_output_wait(e) {
			die(s, "deadline close")
		}

		return
	}

	if !s.installed || s.timeout_sent && transport_now() - s.timeout_last_sent < 1000 {
		return
	}

	frames := [4]u8{ 0x1c, 0x0c, 0, 0 }

	if live_send_close(s, frames[:]) {
		s.timeout_sent = true
		s.timeout_last_sent = transport_now()
	}
}

client_deadline_close :: proc(c: ^Client) -> bool {
	if c.adopted {
		client_close_application(c, .H3_Request_Cancelled)
	} else if c.have_socket && (c.hs.have_initial || c.hs.have_handshake) {
		flight := Client_Flight {
			used = true,
			n    = 4,
			pad  = true,
		}

		flight.frames[0] = 0x1c
		flight.frames[1] = 0x0c

		if c.hs.have_handshake && !c.hs.handshake_discarded {
			flight.level = 1
			flight.pad = false
		}

		_ = client_transmit(c, &flight)
	}

	client_fail(c, .Deadline, "deadline")
	client_close(c)

	return false
}

reset_wall_now :: proc() -> i64 {
	return time.to_unix_nanoseconds(quic.turn_clock_wall()) / i64(time.Millisecond)
}

reset_config_valid :: proc(reset: ^quic.Reset_Secrets, retry: ^quic.Retry_Tokens) -> bool {
	if reset == nil {
		return true
	}

	retention := quic.reset_secrets_retention_ms(reset)

	return retention > 0 && retention >= quic.retry_tokens_max_age(retry) * 1000
}

// Called after Retry selected its final server CID, before ServerHello/TP output.
live_reset_bind :: proc(s: ^Live) -> bool {
	if s.config.reset == nil {
		return true
	}

	if s.reset_lease.held {
		return true
	}

	e: quic.Reset_Error

	if s.retry.validated {
		s.reset_lease, e = quic.reset_cid_acquire(s.config.reset, s.scid[:], reset_wall_now())
	} else {
		s.reset_lease, e = quic.reset_cid_issue(
			s.config.reset,
			s.scid[:],
			reset_wall_now(),
			s.cid_shard,
		)
	}

	if e != .None {
		die(s, "stateless reset policy")
		return false
	}

	return true
}

live_reset_release :: proc(s: ^Live) {
	if s != nil && s.config.reset != nil && s.reset_lease.held {
		_ = quic.reset_cid_release(s.config.reset, &s.reset_lease, reset_wall_now())
	}
}

live_reset_parameters :: proc(s: ^Live, dst: []u8, n: int) -> int {
	if !s.reset_lease.held {
		return n
	}

	at := n
	live_put_param(dst, &at, 0x02, s.reset_lease.token[:])

	return at
}

retry_reset_source :: proc(reset: ^quic.Reset_Secrets, dst: []u8) -> bool {
	if reset == nil {
		crypto.rand_bytes(dst)
		return true
	}

	return quic.reset_cid_random(reset, dst, reset_wall_now()) == .None
}

client_reset_terminal :: proc(c: ^Client) -> bool {
	client_lane_lost(c)
	client_fail(c, .Network, "stateless reset")
	client_close(c)

	return false
}

live_reset_terminal :: proc(s: ^Live) {
	die(s, "stateless reset")
	live_close(s)
}

// Retry is an address-validation exchange, not a new application request or TLS
// transcript. The original ClientHello and private key survive a valid Retry.
CLIENT_RETRY_TOKEN_CAP :: 1024
Client_Retry :: struct {
	accepted:      bool,
	token:         [CLIENT_RETRY_TOKEN_CAP]u8,
	token_len:     int,
	source_id:     [20]u8,
	source_id_len: int,
	saw_parameter: bool,
}

// Runs before allocating peer TLS/QUIC state. A returned token that
// authenticates but has expired is answered with a stateless
// CONNECTION_CLOSE(INVALID_TOKEN) (RFC 9000 section 8.1.2,
// quic.retry_token_refuse); any other invalid token is discarded in silence.
// Initial datagrams smaller than 1200 elicit no reply.
retry_admit :: proc(
	tokens: ^quic.Retry_Tokens,
	socket: net.UDP_Socket,
	view: quic.Packet_View,
	peer: net.Endpoint,
	datagram_size: int,
	reset: ^quic.Reset_Secrets = nil,
	shard: Maybe(u8) = nil,
) -> (
	quic.Retry_Admission,
	bool,
) {
	if tokens == nil {
		return {}, true
	}

	if view.kind != .Initial { return {}, false }
	if datagram_size < 1200 { return {}, false }
	if len(view.invariant.destination_id) < 8 { return {}, false }
	if len(view.invariant.destination_id) > 20 { return {}, false }

	now := time.to_unix_seconds(quic.turn_clock_wall())

	if len(view.token) > 0 {
		claims, e := quic.retry_token_open(
			tokens,
			view.token,
			peer,
			view.invariant.destination_id,
			now,
		)

		// The client must ignore a second Retry (RFC 9000 section
		// 17.2.5.2), so a fresh challenge would leave it waiting out its
		// handshake timeout: it is told at once.
		if e == .Expired {
			reply: [128]u8
			rn, re := quic.retry_token_refuse(
				tokens,
				reply[:],
				view.invariant.destination_id,
				view.invariant.source_id,
				now,
			)

			if re == .None {
				_, _ = net.send_udp(socket, reply[:rn], peer)
			}

			return { refused = true }, false
		}

		if e != .None || claims.retry_source_id_len != LIVE_SCID_LEN {
			return {}, false
		}

		return { validated = true, claims = claims }, true
	}

	source: [LIVE_SCID_LEN]u8
	if !retry_reset_source(reset, source[:]) {
		return {}, false
	}

	quic.cid_mark(source[:], shard)

	token: [quic.RETRY_TOKEN_CAP]u8
	n, e := quic.retry_token_issue(
		tokens,
		token[:],
		peer,
		view.invariant.destination_id,
		source[:],
		now,
	)

	if e != .None {
		return {}, false
	}

	packet: [256]u8
	tag: [16]u8
	pn, pe := quic.retry_encode_v1(
		packet[:],
		view.invariant.source_id,
		source[:],
		token[:n],
		tag[:],
	)

	if pe != .None || pn <= 16 || pn > datagram_size {
		return {}, false
	}

	if quic.retry_integrity_tag(tag[:], view.invariant.destination_id, packet[:pn - 16]) != .None {
		return {}, false
	}

	copy(packet[pn - 16:pn], tag[:])
	_, _ = net.send_udp(socket, packet[:pn], peer)
	return {}, false
}

// Standalone Live also supports Retry. Server users arrive with an already
// verified claim so no second challenge or token verification is necessary.
live_retry_initial :: proc(state: ^Live, view: quic.Packet_View, datagram_size: int) -> bool {
	if state.retry.validated &&
	   string(view.invariant.destination_id) !=
		   string(state.retry.claims.retry_source_id[:state.retry.claims.retry_source_id_len]) {
		return false
	}

	if state.installed || state.config.retry == nil {
		return true
	}

	if !state.retry.validated {
		admission, ok := retry_admit(
			state.config.retry,
			state.socket,
			view,
			state.peer,
			datagram_size,
			state.config.reset,
			state.cid_shard,
		)

		if !ok {
			return false
		}

		state.retry = admission
	}

	if state.retry.validated {
		if string(view.invariant.destination_id) !=
		   string(state.retry.claims.retry_source_id[:state.retry.claims.retry_source_id_len]) {
			return false
		}

		copy(
			state.scid[:],
			state.retry.claims.retry_source_id[:state.retry.claims.retry_source_id_len],
		)
		state.validated = true
	}

	return true
}

live_retry_original_id :: proc(state: ^Live, initial_destination: []u8) {
	state.odcid_len = copy(state.odcid[:], initial_destination)

	if state.retry.validated {
		state.odcid_len = copy(
			state.odcid[:],
			state.retry.claims.original_destination_id[:
				state.retry.claims.original_destination_id_len],
		)
	}
}

live_retry_parameters :: proc(state: ^Live, dst: []u8, n: int) -> int {
	if !state.retry.validated {
		return n
	}

	at := n
	live_put_param(
		dst,
		&at,
		0x10,
		state.retry.claims.retry_source_id[:state.retry.claims.retry_source_id_len],
	)

	return at
}

client_receive_retry :: proc(c: ^Client, packet: []u8, view: quic.Packet_View) -> bool {
	// Retry is ignored after a successfully processed server Initial/Handshake,
	// or after the first valid Retry. An unauthenticated/tampered Retry is a drop.
	if c.retry.accepted || c.accepted || c.authed || c.hs.have_largest[0] || c.hs.have_handshake {
		return true
	}

	if view.kind != .Retry { return true }
	if view.invariant.version != 1 { return true }
	if string(view.invariant.destination_id) != string(c.scid[:c.scid_len]) { return true }
	if len(view.invariant.source_id) == 0 { return true }
	if len(view.invariant.source_id) > 20 { return true }
	if string(view.invariant.source_id) == string(c.odcid[:c.odcid_len]) { return true }
	if len(view.token) == 0 { return true }
	if len(view.token) > CLIENT_RETRY_TOKEN_CAP { return true }

	if quic.retry_integrity_verify(c.odcid[:c.odcid_len], packet) != .None {
		return true
	}

	c.retry.accepted = true
	c.retry.token_len = copy(c.retry.token[:], view.token)
	c.retry.source_id_len = copy(c.retry.source_id[:], view.invariant.source_id)
	c.dcid_len = copy(c.dcid[:], view.invariant.source_id)
	c.have_dcid = true
	quic.handshake_fail(&c.hs)
	if quic.handshake_init(
		   &c.hs,
		   .Client,
		   []string{ "h3" },
		   c.crypto_buf[0][:],
		   c.crypto_buf[1][:],
		   c.crypto_buf[2][:],
		   client_crypto_coverage(c),
	   ) !=
	   .None {
		return client_fail(c, .Protocol, "retry handshake init")
	}

	if p, e := quic.handshake_install_initial(&c.hs, c.dcid[:c.dcid_len]);
	   p != .None || e != .None {
		return client_fail(c, .Protocol, "retry initial keys")
	}

	c.flights = {}
	c.ack_win = {}
	c.ack_dirty = {}
	c.initial_sent = false
	c.initial_dropped = false
	c.held_n = 0
	c.initial_at = 0

	if !client_early_retry(c) {
		return false
	}

	return client_send_initial(c)
}

client_retry_token :: proc(c: ^Client, level: int) -> []u8 {
	if level == 0 && c.retry.accepted {
		return c.retry.token[:c.retry.token_len]
	}

	return nil
}

client_retry_peer_parameter :: proc(c: ^Client, value: []u8) -> bool {
	if !c.retry.accepted { return client_fail(c, .Protocol, "retry source id") }
	if c.retry.saw_parameter { return client_fail(c, .Protocol, "retry source id") }

	if string(value) != string(c.retry.source_id[:c.retry.source_id_len]) {
		return client_fail(c, .Protocol, "retry source id")
	}

	c.retry.saw_parameter = true

	return true
}

EARLY_PROFILE_SIZE :: 128
early_put64 :: proc(dst: []u8, value: u64) {
	for i in 0 ..< 8 {
		dst[i] = u8(value >> u64(56 - 8 * i))
	}
}

early_get64 :: proc(src: []u8) -> (value: u64) {
	for b in src[:8] {
		value = value << 8 | u64(b)
	}

	return
}

// The profile a 0-RTT session remembers: 16 big-endian u64 words. 0 version
// (1); 1 max_idle_timeout; 2 max_udp_payload_size; 3 initial_max_data; 4
// initial_max_stream_data_bidi_local; 5 initial_max_stream_data_bidi_remote;
// 6 initial_max_stream_data_uni; 7 initial_max_streams_bidi; 8
// initial_max_streams_uni; 9 active_connection_id_limit; 10
// disable_active_migration (0/1); 11 SETTINGS_QPACK_MAX_TABLE_CAPACITY; 12
// SETTINGS_QPACK_BLOCKED_STREAMS; 13 SETTINGS_MAX_FIELD_SECTION_SIZE
// (default 2^62-1); 14 SETTINGS_ENABLE_CONNECT_PROTOCOL (0/1). Connection IDs,
// tokens and the ACK delay are left out: they belong to one connection.
early_profile_context :: proc(parameters: []u8, settings: Peer_Settings, dst: []u8) -> (int, bool) {
	if len(dst) < EARLY_PROFILE_SIZE {
		return 0, false
	}

	values: [16]u64
	values[0] = 1
	values[2] = 65527
	values[9] = 2
	values[13] = (u64(1) << 62) - 1
	at := 0

	for at < len(parameters) {
		id, ok := live_read_var(parameters, &at)
		size, valid := live_read_var(parameters, &at)

		if !ok || !valid || size > u64(len(parameters) - at) {
			return 0, false
		}

		data := parameters[at:at + int(size)]
		at += int(size)
		value, n, e := quic.varint_decode(data)
		whole := e == .None && n == len(data)
		index := -1

		switch id {
		case 1:
			index = 1
		case 3:
			index = 2
		case 4:
			index = 3
		case 5:
			index = 4
		case 6:
			index = 5
		case 7:
			index = 6
		case 8:
			index = 7
		case 9:
			index = 8
		case 14:
			index = 9
		case 12:
			if len(data) != 0 {
				return 0, false
			}

			values[10] = 1
		}

		if index >= 0 {
			if !whole {
				return 0, false
			}

			values[index] = value
		}
	}

	values[11] = u64(settings.qpack_max_table)
	values[12] = u64(settings.qpack_blocked_streams)

	if field, has := settings.max_field_section.?; has {
		values[13] = field
	}

	if settings.enable_connect_protocol {
		values[14] = 1
	}

	for value, i in values {
		early_put64(dst[i * 8:], value)
	}

	return EARLY_PROFILE_SIZE, true
}

early_profile_valid :: proc(profile: []u8) -> bool {
	return len(profile) == EARLY_PROFILE_SIZE && early_get64(profile) == 1
}

early_profile_words_kept :: proc(previous, current: []u8, first, last: int) -> bool {
	if !early_profile_valid(previous) || !early_profile_valid(current) {
		return false
	}

	for i in first ..= last {
		if early_get64(current[i * 8:]) < early_get64(previous[i * 8:]) {
			return false
		}
	}

	return true
}

// RFC 9000 section 7.4.1: a server that accepts 0-RTT does not lower the
// remembered flow-control, stream and connection-ID limits (words 3-9).
early_profile_transport_compatible :: proc(previous, current: []u8) -> bool {
	return early_profile_words_kept(previous, current, 3, 9)
}

// RFC 9114 section 7.2.4.2 and RFC 9204 section 3.2.3: nor the SETTINGS the
// client relied on (words 11-14).
early_profile_settings_compatible :: proc(previous, current: []u8) -> bool {
	return early_profile_words_kept(previous, current, 11, 14)
}

early_profile_compatible :: proc(previous, current: []u8) -> bool {
	return(
		early_profile_valid(previous) &&
		early_profile_valid(current) &&
		early_profile_transport_compatible(previous, current) &&
		early_profile_settings_compatible(previous, current) \
	)
}

client_session_scope :: proc(c: ^Client, profile: []u8 = nil) -> tls.Quic_Session_Scope {
	early_put64(c.early_local_profile[:], u64(c.qpack.config.table_capacity))
	early_put64(c.early_local_profile[8:], u64(c.qpack.config.blocked_streams))
	early_put64(c.early_local_profile[16:], 8192)
	return {
		server_name = c.name,
		roots = c.roots,
		certificates = c.client_certificates[:c.client_certificate_count],
		get_client_certificate = c.get_client_certificate,
		get_client_certificate_user = c.get_client_certificate_user,
		profile = profile,
		local_profile = c.early_local_profile[:],
		port = u16(c.peer.port),
		has_roots_identity = true,
		roots_identity = c.roots_identity,
	}
}

client_offered_session :: proc(c: ^Client) -> ^tls.Session {
	if c.have_session {
		return &c.offered_session
	}

	return nil
}

client_early_choose :: proc(c: ^Client) -> bool {
	if c.session_cache == nil {
		return true
	}

	// A copy taken under the cache's lock: another connection may replace or
	// clear the slot while this one still offers the session.
	if !tls.session_cache_get(c.session_cache, c.name, quic.turn_clock_wall(), &c.offered_session) {
		return true
	}

	session := &c.offered_session
	scope := client_session_scope(c)

	if !tls.quic_session_scope_matches(session, scope, quic.turn_clock_wall()) {
		tls.session_clear(session)
		return true
	}

	c.have_session = true
	c.early_offered =
		c.request.early_data &&
		client_early_permission(c.request.method) &&
		tls.quic_session_early_scope_matches(session, scope, quic.turn_clock_wall())

	return true
}

client_early_setup :: proc(c: ^Client) -> bool {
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
			return client_fail(c, .Protocol, "early codec")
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

	n, e, _ := encode_control(c.control.data[:], settings[:])

	if e != nil {
		return client_fail(c, .Protocol, "early control")
	}

	c.control.n = n
	c.encoder_out.data[0] = 2
	c.encoder_out.n = 1
	c.decoder_out.data[0] = 3
	c.decoder_out.n = 1

	return true
}

// Bidirectional streams the client lets the server open, as its transport
// parameters advertise them (initial_max_streams_bidi).
CLIENT_BIDI_STREAMS :: 16

// The transport enforces the stream limits the client advertised, so a server
// that opens more streams of a kind than it was allowed meets
// STREAM_LIMIT_ERROR (RFC 9000 section 4.6). Adopt_Config carries one
// receive limit, the larger, which the recovery model keeps; the connection
// holds one per kind, and the unidirectional one is lowered here after each
// adoption.
client_receive_limits :: proc(c: ^Client) {
	c.transport.recv_streams = { CLIENT_BIDI_STREAMS, CLIENT_UNI_STREAMS }
}

client_early_config :: proc(c: ^Client) -> quic.Adopt_Config {
	return {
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
		peer_bidi_local = c.peer_bidi_local,
		peer_bidi_remote = c.peer_bidi,
		peer_uni = c.peer_uni,
		peer_bidi_streams = c.peer_bidi_n,
		peer_uni_streams = c.peer_uni_n,
	}
}

// Whether a request may go out in 0-RTT: only a safe method (RFC 9110
// section 9.2.1), as RFC 8470 section 4.1 requires of a client that knows
// nothing more of the server.
client_early_permission :: proc(method: string) -> bool {
	return method == "GET" || method == "HEAD" || method == "OPTIONS" || method == "TRACE"
}

client_early_start :: proc(c: ^Client, request: Client_Request) -> bool {
	profile := c.offered_session.quic_profile[:c.offered_session.quic_profile_len]

	if len(profile) != EARLY_PROFILE_SIZE {
		c.early_offered = false
		return client_fail(c, .Protocol, "early profile")
	}

	c.peer_data = early_get64(profile[24:])
	c.peer_bidi_local = early_get64(profile[32:])
	c.peer_bidi = early_get64(profile[40:])
	c.peer_uni = early_get64(profile[48:])
	c.peer_bidi_n = early_get64(profile[56:])
	c.peer_uni_n = early_get64(profile[64:])
	c.peer_active_cid = early_get64(profile[72:])
	policy := tls.Early_Data_Policy {
		allow = client_early_permission,
	}

	secret, ok := tls.session_early_secret(&c.offered_session)
	defer crypto.zero_explicit(&secret, size_of(secret))

	if !ok { return client_fail(c, .Protocol, "early keys") }

	if quic.handshake_install_zero_rtt(&c.hs, secret[:], &policy, c.hello[:c.hello_len]) != .None {
		return client_fail(c, .Protocol, "early keys")
	}

	c.dcid_len = copy(c.dcid[:], c.odcid[:c.odcid_len])

	if e := quic.adopt_early(&c.transport, &c.hs, client_early_config(c)); e != .None {
		return client_fail(c, .Protocol, "early adoption")
	}

	client_receive_limits(c)

	c.early_started = true

	if !client_timing_adopt(c) {
		return client_fail(c, .Protocol, "early timing")
	}

	if !client_early_setup(c) {
		return false
	}

	c.request = request
	c.want_id = c.next_bidi
	c.next_bidi += 4
	c.request_queued = true
	c.early_request_queued = true
	c.requests += 1
	c.method_len = copy(c.method_buf[:], request.method)
	c.path_len = copy(c.path_buf[:], request.target)
	c.auth_len = copy(c.auth_buf[:], request.authority)
	stream := client_stream(c, c.want_id)

	if stream == nil {
		return client_fail(c, .Protocol, "early stream")
	}

	stream^ = {
		used = true,
		id   = c.want_id,
	}

	return client_early_drive(c)
}

// Early data is not permitted after a HelloRetryRequest (RFC 8446 section
// 4.1.2), and a server that sent one rejects 0-RTT and processes no 0-RTT
// packet (RFC 9001 section 4.6.2): once the client answered a retry, nothing
// more goes out in 0-RTT. What the request wrote in 0-RTT before the retry is
// sent again in 1-RTT when the handshake completes (client_early_confirm,
// quic.confirm_early with accepted=false) and the rest once the lane is
// adopted (client_application_drive).
client_early_drive :: proc(c: ^Client) -> bool {
	if !c.early_started || c.finished_sent || c.hello_retried {
		return true
	}

	if !client_application_out(c, &c.control) { return false }
	if !client_application_out(c, &c.encoder_out) { return false }
	if !client_application_out(c, &c.decoder_out) { return false }
	if !client_application_request(c) { return false }

	if !udp_flush(c.socket, &c.pending_output) {
		return client_fail(c, .Network, "early pending")
	}

	packet := quic.scratch_take()

	if packet == nil {
		return client_fail(c, .Network, "send scratch")
	}

	defer quic.scratch_give(packet)

	if c.pending_output.n == 0 {
		now := transport_now_us()
		timer := quic.connection_timer(&c.transport, now)

		if timer.armed && timer.at <= now {
			n, e := quic.connection_on_timeout(&c.transport, now, packet[:])

			if e != .None && !transport_output_wait(e) {
				return client_fail(c, .Protocol, "early timeout")
			}

			if n > 0 {
				c.early_sent = true
				c.next_pn[2] = c.transport.model.spaces[2].next_send

				if !udp_submit(
					c.socket,
					&c.pending_output,
					packet[:n],
					c.peer,
					.Not_ECT,
					&c.transport,
				) {
					return client_fail(c, .Network, "early retransmit")
				}
			}
		}
	}

	for _ in 0 ..< 16 {
		if c.pending_output.n > 0 {
			break
		}

		n, e := quic.pump(&c.transport, transport_now_us(), packet[:])

		if transport_output_wait(e) {
			break
		}

		if e != .None {
			return client_fail(c, .Protocol, "early pump")
		}

		if n == 0 {
			break
		}

		c.early_sent = true
		c.next_pn[2] = c.transport.model.spaces[2].next_send

		if !udp_submit(c.socket, &c.pending_output, packet[:n], c.peer, .Not_ECT, &c.transport) {
			return client_fail(c, .Network, "early send")
		}
	}

	return true
}

client_early_confirm :: proc(c: ^Client) -> bool {
	if !c.finished_sent || !c.early_started {
		return client_fail(c, .Protocol, "early confirm state")
	}

	if e := quic.confirm_early(
		&c.transport,
		&c.hs,
		client_early_config(c),
		c.hs.early_accepted,
		transport_now_us(),
	);
	   e != .None {
		return client_fail(c, .Protocol, "early confirmation")
	}

	c.adopted = true
	c.early_started = false

	if !client_timing_adopt(c) {
		return client_fail(c, .Protocol, "early timing")
	}

	token: []u8

	if c.have_peer_reset_token {
		token = c.peer_reset_token[:]
	}

	if e := quic.migration_enable(
		&c.transport,
		c.peer,
		c.peer_active_cid,
		c.peer_disables_migration,
		nil,
		token,
	);
	   e != .None {
		return client_fail(c, .Protocol, "early migration")
	}; c.migration_ready = true
	if !client_decline_preferred_address(c) {
		return false
	}

	quic.ecn_enable(&c.transport, c.request.ecn && c.ecn_capable, transport_now_us())
	handshake_ecn_adopt(&c.handshake_ecn, &c.transport)

	return true
}

client_early_retry :: proc(c: ^Client) -> bool {
	if !c.early_started {
		return true
	}

	c.hs.zero_rtt_write = c.transport.hs.zero_rtt_write
	c.hs.have_zero_rtt = true

	if e := quic.early_update_peer_id(&c.transport, c.dcid[:c.dcid_len]); e != .None {
		return client_fail(c, .Protocol, "early retry cid")
	}

	// Rewind only retained stream bytes. Retry never rewinds Application PN.
	quic.retransmit_unacknowledged(&c.transport)

	c.next_pn[2] = c.transport.model.spaces[2].next_send

	return true
}

early_client_peer_settings :: proc(c: ^Client, settings: Peer_Settings) -> bool {
	c.early_settings = settings
	c.early_settings_ready = true

	if c.early_offered && c.adopted && c.transport.hs.early_accepted {
		profile: [EARLY_PROFILE_SIZE]u8
		n, ok := early_profile_context(
			c.early_parameters[:c.early_parameters_n],
			settings,
			profile[:],
		)

		if !ok { return client_fail(c, .Protocol, "incompatible early settings") }

		previous := c.offered_session.quic_profile[:c.offered_session.quic_profile_len]

		if !early_profile_transport_compatible(previous, profile[:n]) {
			if c.have_socket && !c.dead {
				_ = udp_flush(c.socket, &c.pending_output)
				client_close_transport(c, 0x0a, "0-RTT limits reduced")
			}

			return client_fail(c, .Protocol, "0-RTT limits reduced")
		}

		if !early_profile_settings_compatible(previous, profile[:n]) {
			return client_fail_code(c, .Protocol, "incompatible early settings", .H3_Settings_Error)
		}
	}

	return true
}

client_early_capture :: proc(c: ^Client) -> bool {
	if !c.adopted {
		return true
	}

	// Without a session cache a ticket has nowhere to go: each one is
	// dropped once whole, so tickets never fill the post-handshake buffer.
	// The transport refuses any other message as it arrives.
	if c.session_cache == nil {
		for {
			size := client_message_len(quic.peek_post_handshake(&c.transport))

			if size <= 0 {
				return true
			}

			if quic.consume_post_handshake(&c.transport, size) != .None {
				return client_fail(c, .Protocol, "ticket consume")
			}
		}
	}

	if !c.early_settings_ready {
		return true
	}

	for _ in 0 ..< 8 {
		bytes := quic.peek_post_handshake(&c.transport)

		if len(bytes) < 4 {
			return true
		}

		size := client_message_len(bytes)

		if size <= 0 {
			return true
		}

		if bytes[0] != 4 {
			return client_fail(c, .Protocol, "post handshake type")
		}

		profile: [EARLY_PROFILE_SIZE]u8
		n, ok := early_profile_context(
			c.early_parameters[:c.early_parameters_n],
			c.early_settings,
			profile[:],
		)

		if !ok {
			return client_fail(c, .Protocol, "ticket profile")
		}

		session: tls.Session
		scope := client_session_scope(c, profile[:n])
		e := quic.handshake_remember_ticket(
			&c.transport.hs,
			bytes[:size],
			&session,
			scope,
			quic.turn_clock_wall(),
		)

		// A ticket that cannot be kept (a lifetime of zero means "discard",
		// RFC 8446 section 4.6.1) is skipped; it is no fault of the connection.
		if e != nil {
			tls.session_clear(&session)

			if quic.consume_post_handshake(&c.transport, size) != .None {
				return client_fail(c, .Protocol, "ticket consume")
			}

			continue
		}

		_ = tls.session_cache_put(c.session_cache, &session)
		tls.session_clear(&session)

		if quic.consume_post_handshake(&c.transport, size) != .None {
			return client_fail(c, .Protocol, "ticket consume")
		}
	}

	return true
}

client_hold_application :: proc(c: ^Client, packet: []u8) -> bool {
	// These packets are not authenticated yet and QUIC retransmits what is
	// lost: one that does not fit is dropped, not made a connection failure
	// that anyone who knows the connection ID could cause.
	if len(packet) > 65535 || len(packet) + 2 > len(c.held_application) - c.held_application_n {
		return true
	}

	at := c.held_application_n
	c.held_application[at], c.held_application[at + 1] = u8(len(packet) >> 8), u8(len(packet) & 255)
	copy(c.held_application[at + 2:], packet)
	c.held_application_n += 2 + len(packet)

	return true
}

client_drain_held_application :: proc(c: ^Client) -> bool {
	if c.held_application_n == 0 {
		return true
	}

	held: [8192]u8
	size := c.held_application_n
	copy(held[:size], c.held_application[:size])
	c.held_application_n = 0
	at := 0

	for at < size {
		n := int(held[at]) << 8 | int(held[at + 1])
		at += 2

		if n > size - at {
			return client_fail(c, .Protocol, "held application")
		}

		if !client_ingest(c, held[at:at + n]) {
			return false
		}

		at += n
	}

	return true
}
