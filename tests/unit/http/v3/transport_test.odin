package http3

import "core:crypto"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:testing"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

// Early data is not permitted after a HelloRetryRequest (RFC 8446 section
// 4.1.2): once the client answered one, the 0-RTT drive sends nothing more
// and fails nothing. The request goes out in 1-RTT once the handshake ends.
@(test)
h3_client_sends_no_early_data_after_a_hello_retry_request :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.early_started = true
	c.early_request_queued = true
	c.request_queued = true
	c.hello_retried = true
	testing.expect(t, client_early_drive(c))
	testing.expectf(t, !c.dead && !c.early_sent, "dead %v (%q) early_sent %v", c.dead, string(c.reason_buf[:c.reason_len]), c.early_sent)
}

@(test)
early_profile_filters_connection_values_and_rejects_reduced_limits :: proc(t: ^testing.T) {
	first, second: [256]u8
	a := live_transport_parameters(first[:], []u8{1, 2}, []u8{3, 4})
	b := live_transport_parameters(second[:], []u8{8, 9, 10}, []u8{4, 5, 6, 7})
	// ACK delay and reset tokens must never become remembered early context.
	token: [16]u8
	live_put_param_int(second[:], &b, 0x0a, 9)
	live_put_param(second[:], &b, 0x02, token[:])
	settings := Peer_Settings {
		qpack_max_table         = 4096,
		qpack_blocked_streams   = 4,
		max_field_section       = u64(8192),
		enable_connect_protocol = true,
	}

	old, current: [EARLY_PROFILE_SIZE]u8
	n, ok := early_profile_context(first[:a], settings, old[:])
	testing.expect(t, ok)
	m, valid := early_profile_context(second[:b], settings, current[:])
	testing.expect(t, valid)
	testing.expect_value(t, string(old[:n]), string(current[:m]))

	for index in ([]int{3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14}) {
		changed := old
		value := early_get64(changed[index * 8:])
		assert(value > 0)
		early_put64(changed[index * 8:], value - 1)
		testing.expect(t, !early_profile_compatible(old[:], changed[:]))
		early_put64(changed[index * 8:], value + 1)
		testing.expect(t, early_profile_compatible(old[:], changed[:]))
	}

	// The idle timeout, the datagram size and the migration flag constrain
	// nothing the client sent in 0-RTT (RFC 9000 section 7.4.1).
	for index in ([]int{1, 2}) {
		changed := old
		value := early_get64(changed[index * 8:])
		early_put64(changed[index * 8:], value + 1)
		testing.expectf(t, early_profile_compatible(old[:], changed[:]), "word %d raised", index)

		if value > 0 {
			early_put64(changed[index * 8:], value - 1)
			testing.expectf(t, early_profile_compatible(old[:], changed[:]), "word %d lowered", index)
		}
	}

	for flag in ([]u64{1, 0}) {
		changed := old
		early_put64(changed[10 * 8:], flag)
		testing.expectf(t, early_profile_compatible(old[:], changed[:]), "migration flag %d", flag)
	}
}

@(test)
early_profile_reduction_names_its_layer :: proc(t: ^testing.T) {
	parameters: [256]u8
	n := live_transport_parameters(parameters[:], []u8{1, 2}, []u8{3, 4})
	settings := Peer_Settings {
		qpack_max_table       = 4096,
		qpack_blocked_streams = 4,
	}
	old: [EARLY_PROFILE_SIZE]u8
	_, ok := early_profile_context(parameters[:n], settings, old[:])
	testing.expect(t, ok)

	limits := old
	early_put64(limits[3 * 8:], early_get64(limits[3 * 8:]) - 1)
	testing.expect(t, !early_profile_transport_compatible(old[:], limits[:]))
	testing.expect(t, early_profile_settings_compatible(old[:], limits[:]))

	table := old
	early_put64(table[11 * 8:], early_get64(table[11 * 8:]) - 1)
	testing.expect(t, early_profile_transport_compatible(old[:], table[:]))
	testing.expect(t, !early_profile_settings_compatible(old[:], table[:]))
}

@(test)
handshake_ecn_auth_unique_counts_and_ack_wire :: proc(t: ^testing.T) {
	h: Handshake_ECN
	handshake_ecn_init(&h, false, true)
	handshake_ecn_receive(&h, 0, 3, {ecn = .CE, ecn_valid = true})
	handshake_ecn_receive(&h, 0, 3, {ecn = .CE, ecn_valid = true})
	handshake_ecn_receive(&h, 1, 3, {ecn = .ECT_0, ecn_valid = true})
	handshake_ecn_receive(&h, 0, 2, {ecn = .ECT_1, ecn_valid = true})
	handshake_ecn_receive(&h, 0, 1, {ecn = .ECT_0, ecn_valid = false})
	testing.expect_value(t, h.received[0], quic.ECN_Counts{ect1 = 1, ce = 1})
	testing.expect_value(t, h.received[1], quic.ECN_Counts{ect0 = 1})
	w := Ack_Window {
		base = 2,
		bits = 3,
		have = true,
	}

	dst: [128]u8
	n := handshake_ecn_write_ack(&h, 0, dst[:], &w)
	testing.expect(t, n > 0 && dst[0] == 3 && live_skip_ack(dst[1:n], true) == n - 1)
	at := n - 3
	expected := [3]u8{0, 1, 1}
	testing.expect_value(t, string(dst[at:n]), string(expected[:]))
	handshake_ecn_init(&h, false, false)
	n = handshake_ecn_write_ack(&h, 0, dst[:], &w)
	testing.expect(t, n > 0 && dst[0] == 2)
}
@(test)
handshake_ecn_exact_sent_ranges_and_fallback :: proc(t: ^testing.T) {
	h: Handshake_ECN
	handshake_ecn_init(&h, true, true)

	for pn in 0 ..< 3 {
		handshake_ecn_sent(&h, 0, u64(pn), handshake_ecn_mark(&h, 0))
	}

	// Ranges {0, 0} and {2, 2}.
	both, _, both_valid := handshake_ack_decode({2, 0, 1, 0, 0, 0}, false)
	testing.expect(t, both_valid)
	both.counts = {
		ect0 = 1,
		ce   = 1,
	}
	f := handshake_ecn_ack(&h, 0, both, true)
	testing.expect(t, f.accepted && f.congestion)
	// Older ACK with nonsensical counters is ignored for validation.
	older, _, older_valid := handshake_ack_decode({1, 0, 0, 0}, false)
	testing.expect(t, older_valid)
	older.counts = {
		ce = 999,
	}
	f = handshake_ecn_ack(&h, 0, older, true)
	testing.expect(t, !f.disabled && !f.congestion)
	handshake_ecn_sent(&h, 0, 3, handshake_ecn_mark(&h, 0))
	fresh, _, fresh_valid := handshake_ack_decode({3, 0, 0, 0}, false)
	testing.expect(t, fresh_valid)
	f = handshake_ecn_ack(&h, 0, fresh, false)
	testing.expect(t, f.disabled && handshake_ecn_mark(&h, 0) == .Not_ECT)
}
@(test)
handshake_ecn_history_exhaustion_is_bounded_unmarked :: proc(t: ^testing.T) {
	h: Handshake_ECN
	handshake_ecn_init(&h, true, true)

	for pn in 0 ..< HANDSHAKE_ECN_PACKETS {
		handshake_ecn_sent(&h, 1, u64(pn), handshake_ecn_mark(&h, 1))
	}

	testing.expect_value(t, handshake_ecn_mark(&h, 1), .Not_ECT)
	testing.expect_value(t, h.sender.state, .Failed)
}

@(test)
handshake_ecn_three_pto_probe_timeout_is_unmarked :: proc(t: ^testing.T) {
	h: Handshake_ECN
	handshake_ecn_init(&h, true, true)
	handshake_ecn_tick(&h, 100, 1000)
	handshake_ecn_tick(&h, 3099, 1000)
	testing.expect_value(t, handshake_ecn_mark(&h, 0), .ECT_0)
	handshake_ecn_tick(&h, 3100, 1000)
	testing.expect_value(t, handshake_ecn_mark(&h, 0), .Not_ECT)
}

// The connection that adopts the handshake numbers the Handshake space on
// from where the handshake stopped, and the peer's ACKs there count every
// packet of the space: it takes over what the handshake sent and received, so
// a late Handshake ACK that reports the handshake's packets is accepted. It
// failed validation before (counts above what the connection had sent), and
// a connection marked by a relay then ignored the CE marks that followed.
@(test)
handshake_ecn_adopt_carries_the_handshake_spaces :: proc(t: ^testing.T) {
	h: Handshake_ECN
	handshake_ecn_init(&h, true, true)
	for pn in 0 ..< 3 {
		handshake_ecn_sent(&h, 1, u64(pn), handshake_ecn_mark(&h, 1))
	}
	handshake_ecn_sent(&h, 0, 0, handshake_ecn_mark(&h, 0))
	handshake_ecn_receive(&h, 1, 0, {ecn = .ECT_0, ecn_valid = true})
	handshake_ecn_receive(&h, 1, 1, {ecn = .CE, ecn_valid = true})

	transport := new(quic.Connection)
	defer free(transport)
	quic.ecn_enable(transport, true, 0)
	handshake_ecn_adopt(&h, transport)
	testing.expect_value(t, transport.ecn.sender.spaces[0].sent, quic.ECN_Counts{ect0 = 1})
	testing.expect_value(t, transport.ecn.sender.spaces[1].sent, quic.ECN_Counts{ect0 = 3})
	testing.expect_value(t, transport.ecn.received[1], quic.ECN_Counts{ect0 = 1, ce = 1})
	testing.expect(t, transport.ecn.receive_valid[1], "the adopted Handshake ACKs carry ECN counts")
	testing.expect(t, !transport.ecn.receive_valid[2], "the application space starts empty")
	testing.expect_value(t, transport.ecn.sender.state, quic.ECN_State.Testing)

	// The connection sends one Handshake packet of its own, then reads a
	// Handshake ACK of the handshake's first two packets: two ECT(0) counted.
	quic.ecn_sent(&transport.ecn.sender, 1, .ECT_0)
	f := quic.ecn_validate(&transport.ecn.sender, 1, 1, {}, true, {ect0 = 2})
	testing.expect(t, f.accepted && !f.disabled, "the late Handshake ACK is valid")
	testing.expect_value(t, transport.ecn.sender.state, quic.ECN_State.Testing)

	// Without the handshake's accounting the same ACK reports more packets
	// than the connection sent.
	fresh := new(quic.Connection)
	defer free(fresh)
	quic.ecn_enable(fresh, true, 0)
	quic.ecn_sent(&fresh.ecn.sender, 1, .ECT_0)
	f = quic.ecn_validate(&fresh.ecn.sender, 1, 1, {}, true, {ect0 = 2})
	testing.expect(t, f.disabled, "a connection that starts the space over fails it")
}

grammar_test_var :: proc(dst: []u8, at: ^int, value: u64) {
	n, e := quic.varint_encode(dst[at^:], value)
	assert(e == .None)
	at^ += n
}

@(test)
handshake_frame_grammar_minimality_levels_close_and_crypto_ranges :: proc(t: ^testing.T) {
	storage: [128]u8
	r: quic.Crypto_Reassembly
	assert(quic.crypto_reassembly_init(&r, storage[:]) == .None)
	cases := []struct {
		bytes: []u8,
		code:  u64,
	} {
		{nil, 10},
		{[]u8{0x40, 0}, 7},
		{[]u8{0x40, 1}, 7},
		{[]u8{0x40, 6, 0, 0}, 7},
		{[]u8{0x1d, 0, 0}, 10},
		{[]u8{0x08}, 10},
		{[]u8{0x1e}, 10},
		{[]u8{0x40, 0x40}, 7},
		{[]u8{0x1c}, 7},
		{[]u8{0x1c, 0}, 7},
		{[]u8{0x1c, 0, 0}, 7},
		{[]u8{0x1c, 0, 0, 2, 65}, 7},
		{[]u8{2, 3, 0, 0, 0}, 10},
		{[]u8{2, 2, 0, 0, 3}, 7},
		{[]u8{6, 0, 2, 65}, 7},
		{[]u8{6, 0, 1, 65, 6, 0, 1, 66}, 10},
	}

	for item in cases {
		for level in 0 ..< 2 {
			check := handshake_frames_validate(item.bytes, level, 3, &r)
			testing.expect_value(t, check.error_code, item.code)
			testing.expect_value(t, r.contiguous, 0)
			testing.expect_value(t, storage[0], u8(0))
		}
	}

	bytes: [32]u8
	bytes[0] = 6
	at := 1
	grammar_test_var(bytes[:], &at, quic.MAX_VARINT)
	grammar_test_var(bytes[:], &at, 1)
	bytes[at] = 65
	at += 1
	testing.expect_value(t, handshake_frames_validate(bytes[:at], 1, 3, &r).error_code, u64(7))
	at = 1
	grammar_test_var(bytes[:], &at, quic.MAX_VARINT)
	grammar_test_var(bytes[:], &at, 0)
	check := handshake_frames_validate(bytes[:at], 1, 3, &r)
	testing.expect_value(t, check.error_code, u64(0))
	testing.expect(t, check.eliciting)
	at = 1
	grammar_test_var(bytes[:], &at, 128)
	grammar_test_var(bytes[:], &at, 1)
	bytes[at] = 65
	at += 1
	testing.expect_value(t, handshake_frames_validate(bytes[:at], 1, 3, &r).error_code, u64(13))
	close := handshake_frames_validate([]u8{0x1c, 0, 0, 2, 65, 66}, 1, 3, &r)
	testing.expect(t, close.close && !close.eliciting)
	testing.expect_value(t, close.error_code, u64(0))

	for i in 0 ..< quic.CRYPTO_SPAN_CAP {
		assert(quic.crypto_reassembly_write(&r, u64(i * 2), []u8{65}) == .None)
	}

	bytes[0] = 6
	at = 1
	grammar_test_var(bytes[:], &at, 64)
	grammar_test_var(bytes[:], &at, 1)
	bytes[at] = 65
	at += 1
	testing.expect_value(t, handshake_frames_validate(bytes[:at], 1, 3, &r).error_code, u64(0))
	testing.expect_value(t, r.span_count, quic.CRYPTO_SPAN_CAP)
	testing.expect_value(t, storage[0], u8(65))
	testing.expect_value(t, storage[64], u8(0))
}

@(test)
handshake_protected_sparse_crypto_accepts_minimum_and_preview_is_independent :: proc(t: ^testing.T) {
	fmt.printf(
		"CRYPTO owner=%d Handshake=%d Client=%d Live=%d transactional_preview=%d\n",
		size_of(quic.Crypto_Reassembly),
		size_of(quic.Handshake),
		size_of(Client),
		size_of(Live),
		size_of(quic.Crypto_Reassembly) + LIVE_CAP,
	)

	for server in ([]bool{false, true}) {
		c := grammar_test_client()
		s := grammar_test_live()
		defer {
			quic.handshake_fail(&c.hs)
			quic.handshake_fail(&s.hs)
			live_handshake_free(s)
			free(c)
			free(s)
		}

		r := &c.hs.crypto[1]

		if server {
			r = &s.crypto_in[1]
		}

		packet: [4096]u8
		plain: [2048]u8

		for batch in 0 ..< 32 {
			at := 0

			for j in 0 ..< 128 {
				i := batch * 128 + j
				plain[at] = 6
				at += 1
				grammar_test_var(plain[:], &at, u64(4096 + i * 2))
				grammar_test_var(plain[:], &at, 1)
				plain[at] = 65
				at += 1
			}

			if server {
				n := grammar_test_packet(
					&s.hs,
					s.scid[:],
					s.client_scid[:s.client_scid_len],
					plain[:at],
					packet[:],
					u64(batch),
				); testing.expect(t, live_open_protected(s, packet[:n], .Handshake, 0) && !s.dead)
			} else {
				n := grammar_test_packet(
					&c.hs,
					c.scid[:c.scid_len],
					c.dcid[:c.dcid_len],
					plain[:at],
					packet[:],
					u64(batch),
				)
				testing.expect(t, client_ingest(c, packet[:n]) && !c.dead)
			}
		}

		testing.expect_value(t, r.received_bytes, 4096)
		testing.expect_value(t, r.span_count, 4096)
		testing.expect_value(t, r.contiguous, 0)
		// A new byte followed by a conflicting overlap must leave all original
		// payload and coverage intact: preview owns independent bitmap metadata.
		at := 0
		plain[at] = 6
		at += 1
		grammar_test_var(plain[:], &at, 4097)
		grammar_test_var(plain[:], &at, 1)
		plain[at] = 65
		at += 1
		plain[at] = 6
		at += 1
		grammar_test_var(plain[:], &at, 4096)
		grammar_test_var(plain[:], &at, 1)
		plain[at] = 66
		at += 1
		check := handshake_frames_validate(plain[:at], 1, 3, r)
		testing.expect_value(t, check.error_code, u64(10))
		testing.expect_value(t, r.received_bytes, 4096)
		testing.expect_value(t, r.span_count, 4096)
		testing.expect_value(t, r.buf[4097], u8(0))
		testing.expect_value(t, r.buf[4096], u8(65))
	}
}

@(test)
h3_idle_parameters_are_truthful_and_config_is_explicit :: proc(t: ^testing.T) {
	testing.expect(
		t,
		idle_config_ms({}) == 30000 &&
		idle_config_ms({disable = true}) == 0 &&
		idle_config_ms({timeout = 1234 * time.Millisecond}) == 1234,
	)
	testing.expect(
		t,
		!idle_config_valid({timeout = -1}) && !idle_config_valid({disable = true, timeout = time.Second}),
	)

	for value in ([]u64{0, 1234, 30000}) {
		bytes: [256]u8
		n := client_transport_parameters(bytes[:], []u8{1, 2}, value)
		found := false
		at := 0

		for at < n {
			id, ok := live_read_var(bytes[:n], &at)
			assert(ok)
			size, valid := live_read_var(bytes[:n], &at)
			assert(valid)

			if id == 1 {
				got, _, e := quic.varint_decode(bytes[at:at + int(size)])
				assert(e == .None)
				testing.expect(t, got == value)
				found = true
			}

			at += int(size)
		}

		testing.expect(t, found)
	}
}

@(test)
h3_pending_udp_failure_does_not_confirm_activity :: proc(t: ^testing.T) {
	// The pending layer may retain bytes without sending them; a failed write
	// must not report that as activity to the associated Core owner.
	c := new(Client)
	defer free(c)
	assert(quic.idle_configure(&c.transport.idle, 30000, 0, 10))
	pending := Pending_Datagram {
		n         = 1,
		transport = &c.transport,
		eliciting = true,
	}

	testing.expect(
		t,
		!udp_flush(net.UDP_Socket(-1), &pending) && pending.n == 1 && c.transport.idle.last_activity == 10,
	)
}

// The peer's ack_delay_exponent transport parameter reaches the transport on
// both sides: a peer advertising 5 counts its ACK Delay in units of 32
// microseconds, not the default 8.
@(test)
h3_peer_ack_delay_exponent_scales_its_ack_delay :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.peer_ack_delay_ms = 25
	c.peer_ack_delay_exponent = 3
	c.odcid_len = copy(c.odcid[:], "original")
	c.dcid_len = copy(c.dcid[:], "serverid")
	parameters: [512]u8
	n := live_transport_parameters(parameters[:], c.odcid[:c.odcid_len], c.dcid[:c.dcid_len])
	live_put_param_int(parameters[:], &n, 0x0a, 5)
	testing.expect(t, client_check_peer_params(c, parameters[:n]) && !c.dead)
	testing.expect_value(t, c.peer_ack_delay_exponent, 5)
	c.transport.initialized = true
	testing.expect(t, client_timing_adopt(c))
	testing.expect_value(t, c.transport.model.peer_ack_delay_exponent, 5)
	testing.expect_value(t, quic.ack_delay_micros(1000, c.transport.model.peer_ack_delay_exponent), i64(32000))

	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.peer_ack_delay_ms = 25
	s.peer_ack_delay_exponent = 3
	client_parameters: [512]u8
	m := client_transport_parameters(client_parameters[:], []u8{1, 2})
	live_parse_params(s, client_parameters[:m])
	testing.expect_value(t, s.peer_ack_delay_exponent, 3)
	live_put_param_int(client_parameters[:], &m, 0x0a, 5)
	live_parse_params(s, client_parameters[:m])
	testing.expect_value(t, s.peer_ack_delay_exponent, 5)
	s.transport.initialized = true
	testing.expect(t, live_timing_adopt(s))
	testing.expect_value(t, s.transport.model.peer_ack_delay_exponent, 5)
}

// A connection adopted again (0-RTT confirmed) keeps its last activity to the
// microsecond: rounded down to the millisecond, its idle deadline would come
// up to 999 microseconds early.
@(test)
h3_timing_adopt_keeps_last_activity_in_microseconds :: proc(t: ^testing.T) {
	activity := i64(5_000_999)

	c := new(Client)
	defer free(c)
	_ = quic.idle_configure(&c.idle, 30_000, 30_000, 4_000)
	c.transport.initialized = true
	c.transport.idle = c.idle
	c.transport.idle.last_activity = activity
	c.transport.idle.units_per_ms = quic.MICROS
	testing.expect(t, client_timing_adopt(c))
	testing.expect_value(t, c.transport.idle.last_activity, activity)
	testing.expect_value(t, c.transport.idle.units_per_ms, quic.MICROS)

	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	_ = quic.idle_configure(&s.idle, 30_000, 30_000, 4_000)
	s.transport.initialized = true
	s.transport.idle = s.idle
	s.transport.idle.last_activity = activity
	s.transport.idle.units_per_ms = quic.MICROS
	testing.expect(t, live_timing_adopt(s))
	testing.expect_value(t, s.transport.idle.last_activity, activity)
	testing.expect_value(t, s.transport.idle.units_per_ms, quic.MICROS)
}

@(test)
h3_reset_key_retention_must_cover_retry_token_lifetime :: proc(t: ^testing.T) {
	key: [32]u8
	crypto.rand_bytes(key[:])
	secrets: quic.Reset_Secrets
	retry: quic.Retry_Tokens
	assert(quic.reset_secrets_init(&secrets, key[:], 1, {retention_ms = 1000}, reset_wall_now()) == .None)
	defer quic.reset_secrets_destroy(&secrets)
	assert(quic.retry_tokens_init(&retry, key[:], 1, 30, time.to_unix_seconds(time.now())) == .None)
	defer quic.retry_tokens_destroy(&retry)
	testing.expect(t, !reset_config_valid(&secrets, &retry))
	testing.expect(t, reset_config_valid(&secrets, nil))
	testing.expect(t, reset_config_valid(nil, &retry))
}


// The client's transport enforces the stream limits its transport parameters
// advertise, one per kind, so a server over either meets STREAM_LIMIT_ERROR.
@(test)
h3_client_enforces_the_stream_limits_it_advertises :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	client_receive_limits(c)
	testing.expect_value(t, c.transport.recv_streams, [2]u64{CLIENT_BIDI_STREAMS, CLIENT_UNI_STREAMS})
	testing.expect_value(t, client_early_config(c).limits.recv_max_streams, u64(CLIENT_BIDI_STREAMS))
	params: [256]u8
	n := client_transport_parameters(params[:], []u8{1, 2, 3, 4})
	bidi, uni: u64
	at := 0

	for at < n {
		id, _ := live_read_var(params[:n], &at)
		length, _ := live_read_var(params[:n], &at)
		value, _, _ := quic.varint_decode(params[at:at + int(length)])
		at += int(length)

		switch id {
		case 0x08:
			bidi = value
		case 0x09:
			uni = value
		}
	}

	testing.expect_value(t, bidi, u64(CLIENT_BIDI_STREAMS))
	testing.expect_value(t, uni, u64(CLIENT_UNI_STREAMS))
}

@(test)
early_choose_offers_a_copy_the_cache_cannot_change :: proc(t: ^testing.T) {
	cache: tls.Session_Cache
	session: tls.Session
	session.usable = true
	session.is_quic = true
	session.quic_port = 443
	copy(session.alpn[:], "h3")
	session.alpn_len = 2
	copy(session.name[:], "example.test")
	session.name_len = len("example.test")
	session.ticket_len = 1
	session.lifetime_sec = 3600
	session.received = time.now()
	session.peer_not_after = time.time_add(time.now(), time.Hour)
	testing.expect(t, tls.session_cache_put(&cache, &session))

	c: Client
	c.session_cache = &cache
	c.name = "example.test"
	c.peer = {net.IP4_Loopback, 443}
	testing.expect(t, client_early_choose(&c))
	testing.expect(t, c.have_session)

	// Another connection replacing or clearing the slot leaves this offer alone.
	tls.session_cache_clear(&cache)
	testing.expect(t, client_offered_session(&c) != nil)
	testing.expect_value(t, c.offered_session.ticket_len, 1)
	testing.expect_value(t, string(c.offered_session.name[:c.offered_session.name_len]), "example.test")
}

@(test)
early_choose_clears_a_session_out_of_scope :: proc(t: ^testing.T) {
	cache: tls.Session_Cache
	session: tls.Session
	session.usable = true
	session.is_quic = true
	session.quic_port = 8443
	copy(session.alpn[:], "h3")
	session.alpn_len = 2
	copy(session.name[:], "example.test")
	session.name_len = len("example.test")
	session.ticket_len = 1
	session.lifetime_sec = 3600
	session.received = time.now()
	session.peer_not_after = time.time_add(time.now(), time.Hour)
	testing.expect(t, tls.session_cache_put(&cache, &session))

	c: Client
	c.session_cache = &cache
	c.name = "example.test"
	c.peer = {net.IP4_Loopback, 443}
	testing.expect(t, client_early_choose(&c))
	testing.expect(t, !c.have_session)
	testing.expect_value(t, c.offered_session.ticket_len, 0)
}

// Live_Config.max_connection_duration: an adopted connection admitted longer
// ago than it starts its shutdown (GOAWAY) once; a younger one, one not
// adopted yet, and a zero duration (off) are left alone.
@(test)
live_duration_tick_drains_an_old_connection :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.adopted = true
	s.config.max_connection_duration = 50 * time.Millisecond
	s.admitted_us = transport_now_us()
	live_duration_tick(s)
	testing.expect(t, !s.duration_closing && !s.draining, "a young connection keeps taking requests")
	s.admitted_us = transport_now_us() - 1_000_000
	s.adopted = false
	live_duration_tick(s)
	testing.expect(t, !s.duration_closing, "not before the connection is adopted")
	s.adopted = true
	s.config.max_connection_duration = 0
	live_duration_tick(s)
	testing.expect(t, !s.duration_closing, "zero is off")
	s.config.max_connection_duration = 50 * time.Millisecond
	live_duration_tick(s)
	testing.expect(t, s.duration_closing && s.shutdown.local_draining, "an old connection drains")
	// The first of the two GOAWAY frames: requests already sent are still
	// taken (live_goaway_tick refuses later ones).
	testing.expect(t, s.shutdown.pending && s.shutdown.pending_id == GOAWAY_SERVER_MAX && !s.draining)
}

// A client without a session cache drops each NewSessionTicket once it is
// whole, so a server that sends many never fills the post-handshake buffer
// (CRYPTO_BUFFER_EXCEEDED); a ticket still arriving stays.
@(test)
client_without_a_session_cache_drops_each_ticket :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.adopted = true
	c.transport.initialized = true
	stream := [?]u8{4, 0, 0, 2, 7, 7, 4, 0, 0, 3, 1}
	for b, i in stream {
		c.transport.post_handshake.receive[i] = b
		c.transport.post_handshake.present[i] = true
	}
	testing.expect(t, client_early_capture(c))
	testing.expect_value(t, string(quic.peek_post_handshake(&c.transport)), string(stream[6:]))
}

// A NewSessionTicket the client cannot keep (a lifetime of zero means
// "discard", RFC 8446 section 4.6.1) is skipped, not a connection error, and
// the ticket after it is still cached.
@(test)
client_skips_a_ticket_it_cannot_keep :: proc(t: ^testing.T) {
	ticket :: proc(dst: []u8, lifetime: u32) -> int {
		body := [?]u8 {
			u8(lifetime >> 24), u8(lifetime >> 16), u8(lifetime >> 8), u8(lifetime),
			0, 0, 0, 7, // ticket_age_add
			1, 9, // nonce
			0, 3, 'a', 'b', 'c', // ticket
			0, 0, // extensions
		}
		dst[0] = 4
		dst[1], dst[2], dst[3] = 0, 0, u8(len(body))
		return 4 + copy(dst[4:], body[:])
	}
	cache: tls.Session_Cache
	defer tls.session_cache_clear(&cache)
	c := new(Client)
	defer free(c)
	c.adopted = true
	c.session_cache = &cache
	c.early_settings_ready = true
	c.name = "example.test"
	c.peer = {net.IP4_Loopback, 443}
	c.transport.initialized = true
	c.transport.hs.peer_authenticated = true
	c.transport.hs.have_resumption_master = true
	c.transport.hs.resumption_master[0] = 1
	c.transport.hs.peer_not_after = time.time_add(time.now(), time.Hour)
	stream: [64]u8
	n := ticket(stream[:], 0)
	n += ticket(stream[n:], 3600)
	for i in 0 ..< n {
		c.transport.post_handshake.receive[i] = stream[i]
		c.transport.post_handshake.present[i] = true
	}
	testing.expect(t, client_early_capture(c))
	testing.expect(t, !c.dead)
	testing.expect_value(t, len(quic.peek_post_handshake(&c.transport)), 0)
	cached: tls.Session
	defer tls.session_clear(&cached)
	testing.expect(t, tls.session_cache_get(&cache, "example.test", time.now(), &cached))
	testing.expect_value(t, cached.lifetime_sec, u32(3600))
}

// Only a safe method goes out in 0-RTT (RFC 8470 section 4.1).
@(test)
client_early_permission_allows_safe_methods_only :: proc(t: ^testing.T) {
	for method in ([]string{"GET", "HEAD", "OPTIONS", "TRACE"}) {
		testing.expectf(t, client_early_permission(method), "%s is safe", method)
	}

	for method in ([]string{"POST", "PUT", "DELETE", "PATCH", "CONNECT", "FOO", "get", ""}) {
		testing.expectf(t, !client_early_permission(method), "%q is not sent early", method)
	}
}

// A datagram larger than PENDING_INLINE that has to wait (a path that
// carries large datagrams, a socket with no room) waits in a buffer taken
// then from the owner's allocator, and kept for the next one until
// pending_release. A connection that never needed it holds none. When the
// allocator refuses, or none was set, the datagram is lost, as one the
// socket dropped.
@(test)
h3_pending_holds_a_large_datagram_in_a_buffer_taken_when_needed :: proc(t: ^testing.T) {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	context.allocator = mem.tracking_allocator(&tracker)

	pending := Pending_Datagram {
		allocator = context.allocator,
	}
	small := [?]u8{1, 2, 3}
	pending.n = len(small)
	udp_keep_pending(&pending, small[:])
	testing.expect(t, pending.large == nil, "a small datagram waits inline")
	testing.expect_value(t, string(pending_datagram(&pending)), string(small[:]))

	large: [PENDING_INLINE + 100]u8
	for &octet, i in large {
		octet = u8(i)
	}
	pending.n = len(large)
	udp_keep_pending(&pending, large[:])
	testing.expect(t, pending.large != nil)
	testing.expect_value(t, string(pending_datagram(&pending)), string(large[:]))
	testing.expect_value(t, len(tracker.allocation_map), 1)

	// Kept where it waits: nothing is copied or taken again.
	udp_keep_pending(&pending, pending_datagram(&pending))
	testing.expect_value(t, len(tracker.allocation_map), 1)

	pending_release(&pending)
	pending_release(&pending)
	testing.expect(t, pending.large == nil)
	testing.expect_value(t, len(tracker.allocation_map), 0)

	refused := Pending_Datagram {
		n         = len(large),
		allocator = {procedure = proc(_: rawptr, _: mem.Allocator_Mode, _, _: int, _: rawptr, _: int, _ := #caller_location) -> ([]byte, mem.Allocator_Error) {
				return nil, .Out_Of_Memory
			}},
	}
	udp_keep_pending(&refused, large[:])
	testing.expect_value(t, refused.n, 0)
	testing.expect(t, refused.large == nil)

	unset := Pending_Datagram {
		n = len(large),
	}
	udp_keep_pending(&unset, large[:])
	testing.expect_value(t, unset.n, 0)
}

// A path MTU probe never waits in the pending output. One the socket had no
// room for (EAGAIN, or ENOBUFS) says nothing of the path: the search tries it
// again, none of its losses counted. One the socket refused as larger than
// the path carries (EMSGSIZE) marks its size too large at once. An ordinary
// datagram the socket had no room for, for either reason, waits.
@(test)
h3_probe_send_failures_tell_room_from_size :: proc(t: ^testing.T) {
	datagram: [2000]u8
	transport := new(quic.Connection)
	defer free(transport)
	quic.pmtu_configure(transport, 65527)

	for no_room in ([?]net.UDP_Send_Error{.Would_Block, .Insufficient_Resources}) {
		transport.pmtu.probe = len(datagram)
		probe := Pending_Datagram {
			n         = len(datagram),
			mtu_probe = true,
			transport = transport,
			allocator = context.allocator,
		}
		testing.expect(t, udp_sent(&probe, datagram[:], 0, no_room))
		testing.expect_value(t, probe.n, 0)
		testing.expect_value(t, transport.pmtu.probe, 0)
		testing.expect_value(t, transport.pmtu.lost, 0)
		testing.expect_value(t, transport.pmtu.high, 65528)

		data := Pending_Datagram {
			n         = len(datagram),
			allocator = context.allocator,
		}
		testing.expect(t, udp_sent(&data, datagram[:], 0, no_room))
		testing.expect_value(t, data.n, len(datagram))
		// A full socket announces room by write readiness; a kernel short of
		// buffers announces nothing, so the datagram is tried on a timer.
		if no_room == .Insufficient_Resources {
			testing.expect(t, data.retry_at > transport_now_us())
		} else {
			testing.expect_value(t, data.retry_at, i64(0))
		}
	}

	transport.pmtu.probe = len(datagram)
	refused := Pending_Datagram {
		n         = len(datagram),
		mtu_probe = true,
		transport = transport,
	}
	testing.expect(t, udp_sent(&refused, datagram[:], 0, .Invalid_Argument))
	testing.expect_value(t, refused.n, 0)
	testing.expect_value(t, transport.pmtu.high, len(datagram))
	testing.expect_value(t, transport.pmtu.probe, 0)
}
