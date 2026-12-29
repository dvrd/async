package quic

import "core:bytes"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"

@(test)
retry_tokens_bind_endpoint_original_and_retry_ids :: proc(t: ^testing.T) {
	store: Retry_Tokens
	secret: [32]u8
	secret[0] = 17
	testing.expect_value(t, retry_tokens_init(&store, secret[:], 7, 30, 100), .None)
	defer retry_tokens_destroy(&store)
	original := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
	retry := [8]u8{8, 7, 6, 5, 4, 3, 2, 1}
	peer := net.Endpoint{net.IP4_Loopback, 43210}
	token: [RETRY_TOKEN_CAP]u8
	n, e := retry_token_issue(&store, token[:], peer, original[:], retry[:], 100)
	testing.expect_value(t, e, .None)
	claims, opened := retry_token_open(&store, token[:n], peer, retry[:], 101)
	testing.expect_value(t, opened, .None)
	testing.expect_value(
		t,
		string(claims.original_destination_id[:claims.original_destination_id_len]),
		string(original[:]),
	)
	testing.expect_value(t, string(claims.retry_source_id[:claims.retry_source_id_len]), string(retry[:]))
	for bad in ([]net.Endpoint {
			{net.IP4_Loopback, 43211},
			{net.IP4_Address{127, 0, 0, 2}, 43210},
			{net.IP6_Loopback, 43210},
		}) {
		_, err := retry_token_open(&store, token[:n], bad, retry[:], 101)
		testing.expect_value(t, err, .Authentication)
	}
	wrong := retry
	wrong[0] ~= 1
	_, wrong_e := retry_token_open(&store, token[:n], peer, wrong[:], 101)
	testing.expect_value(t, wrong_e, .Authentication)
	for i in 0 ..< n {
		tampered := token
		tampered[i] ~= 1
		_, err := retry_token_open(&store, tampered[:n], peer, retry[:], 101)
		testing.expect(t, err != .None)
	}
}

@(test)
retry_tokens_expiry_rotation_and_clock_are_bounded :: proc(t: ^testing.T) {
	store: Retry_Tokens
	one, two, three: [32]u8
	one[0] = 1
	two[0] = 2
	three[0] = 3
	testing.expect_value(t, retry_tokens_init(&store, one[:], 1, 30, 100), .None)
	defer retry_tokens_destroy(&store)
	original: [8]u8
	original[0] = 1
	retry: [8]u8
	retry[0] = 2
	peer := net.Endpoint{net.IP6_Loopback, 54321}
	token: [RETRY_TOKEN_CAP]u8
	n, e := retry_token_issue(&store, token[:], peer, original[:], retry[:], 100)
	testing.expect_value(t, e, .None)
	testing.expect_value(t, retry_tokens_rotate(&store, two[:], 2, 105), .None)
	_, before := retry_token_open(&store, token[:n], peer, retry[:], 129)
	testing.expect_value(t, before, .None)
	_, expired := retry_token_open(&store, token[:n], peer, retry[:], 130)
	testing.expect_value(t, expired, .Expired)
	_, rollback := retry_token_open(&store, token[:n], peer, retry[:], 129)
	testing.expect_value(t, rollback, .Expired)
	testing.expect_value(t, retry_tokens_rotate(&store, three[:], 3, 130), .None)
	_, evicted := retry_token_open(&store, token[:n], peer, retry[:], 130)
	testing.expect_value(t, evicted, .Authentication)
	retry_tokens_destroy(&store)
	_, destroyed := retry_token_open(&store, token[:n], peer, retry[:], 130)
	testing.expect_value(t, destroyed, .Invalid)
}

@(test)
retry_tokens_survive_a_backward_clock_step :: proc(t: ^testing.T) {
	store: Retry_Tokens
	one, two: [32]u8
	one[0] = 1
	two[0] = 2
	testing.expect_value(t, retry_tokens_init(&store, one[:], 1, 30, 100), .None)
	defer retry_tokens_destroy(&store)
	original: [8]u8
	original[0] = 1
	retry: [8]u8
	retry[0] = 2
	peer := net.Endpoint{net.IP4_Loopback, 4242}
	first, second: [RETRY_TOKEN_CAP]u8
	n, e := retry_token_issue(&store, first[:], peer, original[:], retry[:], 120)
	testing.expect_value(t, e, .None)
	_, e = retry_token_issue(&store, second[:], peer, original[:], retry[:], 50)
	testing.expect_value(t, e, .None)
	_, opened := retry_token_open(&store, first[:n], peer, retry[:], 60)
	testing.expect_value(t, opened, .None)
	out: [64]u8
	_, e = retry_token_refuse(&store, out[:], original[:], retry[:], 40)
	testing.expect_value(t, e, .None)
	testing.expect_value(t, retry_tokens_rotate(&store, two[:], 2, 10), .None)
}

@(test)
reset_secrets_survive_a_backward_clock_step :: proc(t: ^testing.T) {
	s: Reset_Secrets
	k := reset_test_key()
	assert(reset_secrets_init(&s, k[:], 4, {}, 1000) == .None)
	defer reset_secrets_destroy(&s)
	cid: [16]u8
	_, e := reset_cid_issue(&s, cid[:], 2000)
	testing.expect_value(t, e, .None)
	random: [16]u8
	testing.expect_value(t, reset_cid_random(&s, random[:], 500), .None)
	_, e = reset_cid_acquire(&s, random[:], 500)
	testing.expect_value(t, e, .None)
	trigger: [100]u8
	trigger[0] = 0x40
	copy(trigger[1:17], cid[:])
	out: [64]u8
	_, e = reset_packet(&s, out[:], trigger[:], {net.IP4_Address{127, 0, 0, 9}, 1}, 500)
	testing.expect_value(t, e, .None)
}

@(test)
reset_packet_after_a_backward_clock_step_does_not_refill_the_peer_bucket :: proc(t: ^testing.T) {
	s: Reset_Secrets
	k := reset_test_key()
	assert(reset_secrets_init(&s, k[:], 4, {peer_burst = 1, peer_per_second = 1}, 1000) == .None)
	defer reset_secrets_destroy(&s)
	cid: [16]u8
	assert(reset_cid_random(&s, cid[:], 2000) == .None)
	trigger: [100]u8
	trigger[0] = 0x40
	copy(trigger[1:17], cid[:])
	out: [64]u8
	peer := net.Endpoint{net.IP4_Loopback, 77}
	_, e := reset_packet(&s, out[:], trigger[:], peer, 2000)
	testing.expect_value(t, e, .None)
	_, e = reset_packet(&s, out[:], trigger[:], peer, 500)
	testing.expect_value(t, e, .Limited)
}

@(test)
reset_packet_limits_an_ipv6_prefix_as_one_peer :: proc(t: ^testing.T) {
	s: Reset_Secrets
	k := reset_test_key()
	assert(reset_secrets_init(&s, k[:], 4, {peer_burst = 1, peer_per_second = 1}, 1000) == .None)
	defer reset_secrets_destroy(&s)
	cid: [16]u8
	assert(reset_cid_random(&s, cid[:], 2000) == .None)
	trigger: [100]u8
	trigger[0] = 0x40
	copy(trigger[1:17], cid[:])
	out: [64]u8
	first := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 2, 0, 0, 0, 1}, 77}
	second := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 2, 5, 6, 7, 8}, 78}
	elsewhere := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 3, 0, 0, 0, 1}, 77}
	_, e := reset_packet(&s, out[:], trigger[:], first, 2000)
	testing.expect_value(t, e, .None)
	_, e = reset_packet(&s, out[:], trigger[:], second, 2000)
	testing.expect_value(t, e, .Limited)
	_, e = reset_packet(&s, out[:], trigger[:], elsewhere, 2000)
	testing.expect_value(t, e, .None)
	_, e = reset_packet(&s, out[:], trigger[:], {net.IP4_Address{10, 0, 0, 1}, 77}, 2000)
	testing.expect_value(t, e, .None)
	_, e = reset_packet(&s, out[:], trigger[:], {net.IP4_Address{10, 0, 0, 2}, 77}, 2000)
	testing.expect_value(t, e, .None)
	_, e = reset_packet(&s, out[:], trigger[:], {net.IP4_Address{10, 0, 0, 1}, 78}, 2000)
	testing.expect_value(t, e, .Limited)
}

@(test)
retry_tokens_reject_invalid_input_without_writing :: proc(t: ^testing.T) {
	store: Retry_Tokens
	secret: [32]u8
	testing.expect_value(t, retry_tokens_init(&store, secret[:], 1, 0, 100), .Invalid)
	testing.expect_value(t, retry_tokens_init(&store, secret[:], 1, 30, 100), .None)
	defer retry_tokens_destroy(&store)
	buffer := [4]u8{9, 9, 9, 9}
	original: [8]u8
	original[0] = 1
	retry: [8]u8
	retry[0] = 2
	n, e := retry_token_issue(&store, buffer[:], {net.IP4_Loopback, 1}, original[:], retry[:], 100)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, e, .Destination_Undersized)
	testing.expect_value(t, buffer, [4]u8{9, 9, 9, 9})
	invalid: [60]u8
	for size in 0 ..< 60 {
		_, err := retry_token_open(&store, invalid[:size], {net.IP4_Loopback, 1}, retry[:], 100)
		testing.expect(t, err != .None)
	}
}

Retry_Token_Worker :: struct {
	store:  ^Retry_Tokens,
	ready:  ^int,
	failed: bool,
}

@(test)
retry_tokens_shared_store_rotation_is_serialized :: proc(t: ^testing.T) {
	store: Retry_Tokens
	secret, next: [32]u8
	secret[0] = 1
	next[0] = 2
	assert(retry_tokens_init(&store, secret[:], 1, 30, 100) == .None)
	defer retry_tokens_destroy(&store)
	ready := 0
	workers: [4]Retry_Token_Worker
	threads: [4]^thread.Thread
	for &worker, i in workers {
		worker = {
			store = &store,
			ready = &ready,
		}
		threads[i] = thread.create_and_start_with_poly_data(&worker, proc(w: ^Retry_Token_Worker) {
			sync.atomic_add(w.ready, 1)
			original: [8]u8
			original[0] = 1
			retry: [8]u8
			retry[0] = 2
			for _ in 0 ..< 200 {
				bytes: [RETRY_TOKEN_CAP]u8
				n, e := retry_token_issue(w.store, bytes[:], {net.IP4_Loopback, 1234}, original[:], retry[:], 100)
				if e != .None {
					w.failed = true
					break
				}
				_, opened := retry_token_open(w.store, bytes[:n], {net.IP4_Loopback, 1234}, retry[:], 100)
				if opened != .None {
					w.failed = true
					break
				}
			}
		})
	}
	for sync.atomic_load(&ready) < len(workers) {thread.yield()}
	testing.expect_value(t, retry_tokens_rotate(&store, next[:], 2, 100), .None)
	for i in 0 ..< len(
		workers,
	) {thread.join(threads[i]); thread.destroy(threads[i]); testing.expect(t, !workers[i].failed)}
}

@(test)
retry_tokens_reject_authenticated_future_timestamp :: proc(t: ^testing.T) {
	issuing, receiving: Retry_Tokens
	secret: [32]u8
	secret[0] = 7
	assert(retry_tokens_init(&issuing, secret[:], 1, 30, 120) == .None)
	defer retry_tokens_destroy(&issuing)
	assert(retry_tokens_init(&receiving, secret[:], 1, 30, 100) == .None)
	defer retry_tokens_destroy(&receiving)
	original: [8]u8
	original[0] = 1
	retry: [8]u8
	retry[0] = 2
	token: [RETRY_TOKEN_CAP]u8
	n, e := retry_token_issue(&issuing, token[:], {net.IP4_Loopback, 1}, original[:], retry[:], 120)
	assert(e == .None)
	_, opened := retry_token_open(&receiving, token[:n], {net.IP4_Loopback, 1}, retry[:], 100)
	testing.expect_value(t, opened, .Clock)
}

reset_test_key :: proc() -> [32]u8 {return [32]u8{0 = 1, 31 = 7}}

@(test)
reset_keys_keep_live_and_recent_cid_generations :: proc(t: ^testing.T) {
	s: Reset_Secrets
	k := reset_test_key()
	assert(reset_secrets_init(&s, k[:], 7, {retention_ms = 1000}, 0) == .None)
	cid: [16]u8
	lease, e := reset_cid_issue(&s, cid[:], 0)
	assert(e == .None)
	testing.expect_value(t, reset_secrets_destroy(&s), .Busy)
	k[0] = 2
	testing.expect_value(t, reset_secrets_rotate(&s, k[:], 8, 1), .None)
	k[0] = 3
	testing.expect_value(t, reset_secrets_rotate(&s, k[:], 9, 2000), .Busy)
	copied := lease
	testing.expect_value(t, reset_cid_release(&s, &lease, 2000), .None)
	testing.expect_value(t, reset_cid_release(&s, &copied, 2000), .Invalid)
	testing.expect_value(t, reset_secrets_rotate(&s, k[:], 9, 2999), .Busy)
	testing.expect_value(t, reset_secrets_rotate(&s, k[:], 9, 3000), .None)
	testing.expect_value(t, reset_secrets_destroy(&s), .None)
}

@(test)
reset_response_reproduces_cid_token_after_connection_release_and_rotation :: proc(t: ^testing.T) {
	s: Reset_Secrets
	k := reset_test_key()
	assert(reset_secrets_init(&s, k[:], 17, {retention_ms = 1000}, 0) == .None)
	defer reset_secrets_destroy(&s)
	cid: [16]u8
	lease, e := reset_cid_issue(&s, cid[:], 0)
	assert(e == .None)
	token := lease.token
	assert(reset_cid_release(&s, &lease, 10) == .None)
	k[0] = 9
	assert(reset_secrets_rotate(&s, k[:], 18, 20) == .None)
	trigger: [100]u8
	trigger[0] = 0x40
	copy(trigger[1:17], cid[:])
	out: [64]u8
	n, re := reset_packet(&s, out[:], trigger[:], {net.IP4_Loopback, 1234}, 21)
	testing.expect_value(t, re, .None)
	testing.expect(t, n >= 21 && n <= 43 && n < len(trigger))
	testing.expect(t, bytes.equal(out[n - 16:n], token[:]))
	inplace := trigger
	n, re = reset_packet(&s, inplace[:], inplace[:], {net.IP4_Loopback, 1234}, 22)
	testing.expect_value(t, re, .None)
	testing.expect(t, bytes.equal(inplace[n - 16:n], token[:]))
	trigger[10] ~= 1
	n, re = reset_packet(&s, out[:], trigger[:], {net.IP4_Loopback, 1234}, 22)
	testing.expect_value(t, re, .None)
	testing.expect(t, !bytes.equal(out[n - 16:n], token[:]))
}

@(test)
reset_generation_limits_ports_and_rejects_loops_long_headers_and_clock_rollback :: proc(t: ^testing.T) {
	s: Reset_Secrets
	k := reset_test_key()
	assert(reset_secrets_init(&s, k[:], 4, {peer_burst = 2, peer_per_second = 1}, 100) == .None)
	defer reset_secrets_destroy(&s)
	cid: [16]u8
	assert(reset_cid_random(&s, cid[:], 100) == .None)
	trigger: [100]u8
	trigger[0] = 0x40
	copy(trigger[1:17], cid[:])
	out: [64]u8
	for port in 2000 ..< 2002 {
		n, e := reset_packet(&s, out[:], trigger[:], {net.IP4_Loopback, port}, 100)
		testing.expect_value(t, e, .None)
		testing.expect(t, n > 0)
	}
	_, e := reset_packet(&s, out[:], trigger[:], {net.IP4_Loopback, 9999}, 100)
	testing.expect_value(t, e, .Limited)
	_, e = reset_packet(&s, out[:], trigger[:21], {net.IP4_Loopback, 9999}, 100)
	testing.expect_value(t, e, .Discarded)
	trigger[0] = 0xc0
	_, e = reset_packet(&s, out[:], trigger[:], {net.IP4_Loopback, 9999}, 100)
	testing.expect_value(t, e, .Discarded)
	trigger[0] = 0x40
	_, e = reset_packet(&s, out[:], trigger[:], {net.IP4_Loopback, 9999}, 99)
	testing.expect_value(t, e, .Limited)
	_, e = reset_packet(&s, out[:], trigger[:], {net.IP4_Loopback, 9999}, 1100)
	testing.expect_value(t, e, .None)
}

@(test)
reset_lease_capacity_and_wrong_owner_release_are_bounded :: proc(t: ^testing.T) {
	s, other: Reset_Secrets
	k := reset_test_key()
	assert(reset_secrets_init(&s, k[:], 4, {}, 0) == .None)
	assert(reset_secrets_init(&other, k[:], 4, {}, 0) == .None)
	defer reset_secrets_destroy(&s)
	defer reset_secrets_destroy(&other)
	leases: [RESET_LEASES]Reset_CID_Lease
	cid: [16]u8
	for &lease in leases {
		e: Reset_Error
		lease, e = reset_cid_issue(&s, cid[:], 0)
		assert(e == .None)
	}
	_, e := reset_cid_issue(&s, cid[:], 0)
	testing.expect_value(t, e, .Capacity)
	testing.expect_value(t, reset_cid_release(&other, &leases[0], 0), .Invalid)
	for &lease in leases {testing.expect_value(t, reset_cid_release(&s, &lease, 0), .None)}
}

@(test)
reset_unleased_retry_cid_prevents_early_key_eviction :: proc(t: ^testing.T) {
	s: Reset_Secrets
	k := reset_test_key()
	assert(reset_secrets_init(&s, k[:], 1, {retention_ms = 1000}, 0) == .None)
	defer reset_secrets_destroy(&s)
	cid: [16]u8
	assert(reset_cid_random(&s, cid[:], 900) == .None)
	k[0] = 2
	assert(reset_secrets_rotate(&s, k[:], 2, 1000) == .None)
	k[0] = 3
	testing.expect_value(t, reset_secrets_rotate(&s, k[:], 3, 1500), .Busy)
	lease, e := reset_cid_acquire(&s, cid[:], 1500)
	testing.expect_value(t, e, .None)
	assert(reset_cid_release(&s, &lease, 1500) == .None)
}

@(test)
reset_global_budget_cannot_be_bypassed_by_new_addresses :: proc(t: ^testing.T) {
	s: Reset_Secrets
	k := reset_test_key()
	assert(reset_secrets_init(&s, k[:], 4, {burst = 2, per_second = 1, peer_burst = 100}, 0) == .None)
	defer reset_secrets_destroy(&s)
	cid: [16]u8
	assert(reset_cid_random(&s, cid[:], 0) == .None)
	trigger: [64]u8
	trigger[0] = 0x40
	copy(trigger[1:], cid[:])
	response: [43]u8
	for i in 1 ..< 40 {
		_, e := reset_packet(&s, response[:], trigger[:], {net.IP4_Address{127, 0, 0, u8(i)}, 4000 + i}, 0)
		if i <= 2 {
			testing.expect_value(t, e, .None)
		} else {
			testing.expect_value(t, e, .Limited)
		}
	}
}

@(test)
retry_token_refuse_closes_with_invalid_token_within_a_budget :: proc(t: ^testing.T) {
	store: Retry_Tokens
	secret: [32]u8
	testing.expect_value(t, retry_tokens_init(&store, secret[:], 1, 30, 100), .None)
	defer retry_tokens_destroy(&store)
	destination := [8]u8{9, 9, 9, 9, 1, 2, 3, 4}
	source := [4]u8{5, 6, 7, 8}
	packet: [128]u8
	n, e := retry_token_refuse(&store, packet[:], destination[:], source[:], 100)
	testing.expect_value(t, e, Retry_Token_Error.None)
	view, consumed, de := packet_decode_v1(packet[:n])
	testing.expect(t, de == .None && consumed == n && view.kind == .Initial)
	testing.expect_value(t, string(view.invariant.destination_id), string(source[:]))
	testing.expect_value(t, string(view.invariant.source_id), string(destination[:]))
	pair, ke := initial_keys_derive_v1(destination[:])
	defer initial_key_pair_clear(&pair)
	testing.expect_value(t, ke, Protection_Error.None)
	testing.expect_value(t, initial_header_protection_remove(packet[:n], &pair.server), Protection_Error.None)
	pn_at := view.packet_number_offset
	header_end := pn_at + int(packet[0] & 3) + 1
	plain: [64]u8
	pn, oe := initial_payload_open(plain[:], packet[:header_end], packet[header_end:n], &pair.server, 0)
	testing.expect_value(t, oe, Protection_Error.None)
	parsed, ok := frames_parsed(plain[:pn])
	testing.expect(t, ok && parsed.close && !parsed.close_application)
	testing.expect_value(t, parsed.close_error, u64(0x0b))

	for _ in 1 ..< RETRY_REFUSAL_BURST {
		_, e = retry_token_refuse(&store, packet[:], destination[:], source[:], 100)
		testing.expect_value(t, e, Retry_Token_Error.None)
	}
	n, e = retry_token_refuse(&store, packet[:], destination[:], source[:], 100)
	testing.expect(t, n == 0 && e == .Limited)
	_, e = retry_token_refuse(&store, packet[:], destination[:], source[:], 101)
	testing.expect_value(t, e, Retry_Token_Error.None)
	_, e = retry_token_refuse(&store, packet[:20], destination[:], source[:], 101)
	testing.expect_value(t, e, Retry_Token_Error.Destination_Undersized)
	_, e = retry_token_refuse(nil, packet[:], destination[:], source[:], 101)
	testing.expect_value(t, e, Retry_Token_Error.Invalid)
}

@(test)
reset_cid_issue_marks_the_shard_and_keeps_its_token :: proc(t: ^testing.T) {
	s: Reset_Secrets
	k := reset_test_key()
	assert(reset_secrets_init(&s, k[:], 17, {retention_ms = 1000}, 0) == .None)
	defer reset_secrets_destroy(&s)
	cid: [16]u8
	lease, e := reset_cid_issue(&s, cid[:], 0, u8(5))
	assert(e == .None)
	defer reset_cid_release(&s, &lease, 0)
	testing.expect_value(t, cid[LISTENER_SHARD_BYTE], u8(5))

	trigger: [100]u8
	trigger[0] = 0x40
	copy(trigger[1:17], cid[:])
	out: [64]u8
	n, re := reset_packet(&s, out[:], trigger[:], {net.IP4_Loopback, 1234}, 1)
	testing.expect_value(t, re, .None)
	testing.expect(t, bytes.equal(out[n - 16:n], lease.token[:]))
}

@(test)
reset_leases_follow_what_listeners_reserve :: proc(t: ^testing.T) {
	s: Reset_Secrets
	k := reset_test_key()
	assert(reset_secrets_init(&s, k[:], 4, {}, 0) == .None)
	testing.expect_value(t, reset_secrets_reserve(&s, 0), .Invalid)
	testing.expect_value(t, reset_secrets_reserve(&s, RESET_RESERVE_MAX + 1), .Invalid)
	testing.expect_value(t, reset_secrets_unreserve(&s, 1), .Invalid)
	cid: [16]u8
	first: [RESET_LEASES]Reset_CID_Lease

	for &lease in first {
		e: Reset_Error
		lease, e = reset_cid_issue(&s, cid[:], 0)
		assert(e == .None)
	}

	testing.expect_value(t, reset_secrets_reserve(&s, 1000), .None)
	testing.expect_value(t, reset_secrets_reserve(&s, 500), .None)
	more := make([]Reset_CID_Lease, 1500)
	defer delete(more)

	for &lease in more {
		e: Reset_Error
		lease, e = reset_cid_issue(&s, cid[:], 0)
		testing.expect_value(t, e, .None)
	}

	_, full := reset_cid_issue(&s, cid[:], 0)
	testing.expect_value(t, full, .Capacity)
	copied := first[7]
	testing.expect_value(t, reset_cid_release(&s, &first[7], 0), .None)
	testing.expect_value(t, reset_cid_release(&s, &copied, 0), .Invalid)
	again, reissued := reset_cid_issue(&s, cid[:], 0)
	testing.expect_value(t, reissued, .None)
	testing.expect_value(t, again.slot, copied.slot)
	testing.expect_value(t, reset_cid_release(&s, &copied, 0), .Invalid)
	testing.expect_value(t, reset_cid_release(&s, &again, 0), .None)
	testing.expect_value(t, reset_secrets_unreserve(&s, 1500), .None)
	testing.expect_value(t, reset_secrets_unreserve(&s, 1), .Invalid)
	testing.expect_value(t, reset_secrets_destroy(&s), .Busy)

	for &lease, i in first {
		if i != 7 {
			testing.expect_value(t, reset_cid_release(&s, &lease, 0), .None)
		}
	}

	for &lease in more {
		testing.expect_value(t, reset_cid_release(&s, &lease, 0), .None)
	}

	testing.expect_value(t, reset_secrets_destroy(&s), .None)
}
