package async_runtime

import "core:log"
import "core:net"
import "core:testing"
import "core:time"

DNS_Test_State :: struct {
	q:       DNS_Query,
	tx:      [512]u8,
	rx:      [4096]u8,
	aliases: [9]DNS_Name,
	results: [8]net.Endpoint,
	ids:     [4]u16,
}

dns_test_init :: proc(s: ^DNS_Test_State) {
	s^ = {}
	s.ids = {0x1234, 0x5678, 0x8765, 0x4321}
	s.q._work = {
		tx      = s.tx[:],
		rx      = s.rx[:],
		aliases = s.aliases[:],
		results = s.results[:],
	}

	s.q._ids = s.ids[:]
	s.q._port = 443
	s.q._lane_count = 1
	s.q._alias_count = 1
	s.q._lanes[0] = {
		_type             = 1,
		_id               = s.ids[0],
		_aliases          = 1,
		_question_aliases = 1,
	}
	assert(dns_host("test.invalid", &s.aliases[0]))
	dns_encode(&s.q, 0)
}

dns_test_response :: proc(s: ^DNS_Test_State, answers: int) -> int {
	copy(s.rx[:], s.tx[:s.q._lanes[0]._tx_count])
	dns_put16(s.rx[:], 2, 0x8180)
	dns_put16(s.rx[:], 6, answers)

	return s.q._lanes[0]._tx_count
}

dns_test_address :: proc(p: []u8, at: int, owner: int = 12) -> int {
	p[at] = 0xc0 | u8(owner >> 8)
	p[at + 1] = u8(owner)
	dns_put16(p, at + 2, 1)
	dns_put16(p, at + 4, 1)
	for i in at + 6 ..< at + 10 {p[i] = 0}; dns_put16(p, at + 10, 4)
	p[at + 12] = 127
	p[at + 13] = 0
	p[at + 14] = 0
	p[at + 15] = 42

	return at + 16
}

dns_test_alias :: proc(p: []u8, at: int, target: string) -> (int, int) {
	p[at] = 0xc0
	p[at + 1] = 12
	dns_put16(p, at + 2, 5)
	dns_put16(p, at + 4, 1)

	for i in at + 6 ..< at + 10 {
		p[i] = 0
	}

	rdata := at + 12
	p[rdata] = u8(len(target))
	copy(p[rdata + 1:], transmute([]u8)target)
	p[rdata + 1 + len(target)] = 0
	dns_put16(p, at + 10, len(target) + 2)

	return rdata + len(target) + 2, rdata
}

@(test)
dns_wire_question_flags_bounds_and_unrelated_records :: proc(t: ^testing.T) {
	s: DNS_Test_State
	dns_test_init(&s)
	n := dns_test_response(&s, 1)
	n = dns_test_address(s.rx[:], n)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), .Success)
	testing.expect_value(t, s.q._count, 1)

	for cut in 2 ..< n {
		dns_test_init(&s)
		n = dns_test_response(&s, 1)
		n = dns_test_address(s.rx[:], n)
		testing.expect_value(t, dns_decode(&s.q, s.rx[:cut], 0), .Malformed)
	}

	for mode in 0 ..< 7 {
		dns_test_init(&s)
		n = dns_test_response(&s, 1)
		n = dns_test_address(s.rx[:], n)
		expected := DNS_Status.Malformed

		switch mode {
		case 0:
			s.rx[0] = 99
			expected = .Ignore
		case 1:
			s.rx[13] = 'x'
			expected = .Ignore
		case 2:
			s.rx[s.q._lanes[0]._tx_count - 1] = 2
			expected = .Ignore
		case 3:
			dns_put16(s.rx[:], 2, 0x8380)
			expected = .Truncated
		case 4:
			dns_put16(s.rx[:], 2, 0x8980)
		case 5:
			s.rx[s.q._lanes[0]._tx_count + 1] = 0xff
		case 6:
			// 65 records claimed, one present: the structural walk runs out of
			// message, as the count alone is no longer a limit.
			dns_put16(s.rx[:], 6, 65)
		}

		testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), expected)
	}

	// An additional-section address cannot satisfy the question.
	dns_test_init(&s)
	n = dns_test_response(&s, 0)
	dns_put16(s.rx[:], 10, 1)
	n = dns_test_address(s.rx[:], n)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), .No_Data)
	// A valid answer with an unrelated root owner also cannot satisfy it.
	dns_test_init(&s)
	n = dns_test_response(&s, 1)
	s.rx[4] = 0 // header byte is a valid root name
	n = dns_test_address(s.rx[:], n, 4)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), .No_Data)
}

// TC asks for the answer again over TCP. Over TCP no transport is left and
// RFC 7766 gives the bit no meaning: the answer is decoded (Go, c-ares).
@(test)
dns_wire_tc_is_ignored_over_tcp :: proc(t: ^testing.T) {
	s: DNS_Test_State
	dns_test_init(&s)
	n := dns_test_response(&s, 1)
	n = dns_test_address(s.rx[:], n)
	dns_put16(s.rx[:], 2, 0x8380)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Truncated)
	testing.expect_value(t, s.q._count, 0)
	// Only the handle's runtime is read, to tell the transport.
	r: Runtime
	s.q._lanes[0]._tcp._socket._runtime = &r
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
	testing.expect_value(t, s.q._count, 1)
}

// Several records of the asked type each give a result, in answer order.
@(test)
dns_wire_every_address_record_is_a_result :: proc(t: ^testing.T) {
	s: DNS_Test_State
	dns_test_init(&s)
	n := dns_test_response(&s, 3)
	for last in ([]u8{1, 2, 3}) {
		n = dns_test_address(s.rx[:], n)
		s.rx[n - 1] = last
	}
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
	testing.expect_value(t, s.q._count, 3)
	for last, i in ([]u8{1, 2, 3}) {
		testing.expect_value(t, s.results[i], net.Endpoint{net.IP4_Address{127, 0, 0, last}, 443})
	}
}

// Records of other types owned by the name (TXT, HINFO, a private-use type
// 65280) are skipped: with the A record after them the answer gives that
// address; alone they are No_Data.
// A record whose owner is not a host name (a label with a space, a dot or a
// binary byte, RFC 2181 section 11) is checked for structure only, in any
// section: it is skipped and the answer stands. '_' names are followed. A
// CNAME target joins the chain, so it must be a host name.
@(test)
dns_wire_records_off_the_chain_get_the_structural_check_only :: proc(t: ^testing.T) {
	odd :: proc(p: []u8, at: int) -> int {
		label := "a b\x01."
		p[at] = u8(len(label))
		copy(p[at + 1:], transmute([]u8)label)
		p[at + 1 + len(label)] = 0
		h := at + 2 + len(label)
		dns_put16(p, h, 1)
		dns_put16(p, h + 2, 1)
		for i in h + 4 ..< h + 8 {
			p[i] = 0
		}
		dns_put16(p, h + 8, 4)
		p[h + 10], p[h + 11], p[h + 12], p[h + 13] = 10, 0, 0, 1
		return h + 14
	}
	for section in 0 ..< 3 {
		s: DNS_Test_State
		dns_test_init(&s)
		n := dns_test_response(&s, 2 if section == 0 else 1)
		n = dns_test_address(s.rx[:], n)
		if section > 0 {
			dns_put16(s.rx[:], 8 if section == 1 else 10, 1)
		}
		n = odd(s.rx[:], n)
		testing.expectf(t, dns_decode(&s.q, s.rx[:n], 0) == .Success, "section %d", section)
		testing.expect_value(t, s.q._count, 1)
		testing.expect_value(t, s.results[0], net.Endpoint{net.IP4_Address{127, 0, 0, 42}, 443})
	}

	s: DNS_Test_State
	dns_test_init(&s)
	n := dns_test_response(&s, 2)
	at, target := dns_test_alias(s.rx[:], n, "_svc")
	n = dns_test_address(s.rx[:], at, target)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
	testing.expect_value(t, s.q._count, 1)

	dns_test_init(&s)
	n = dns_test_response(&s, 1)
	n, _ = dns_test_alias(s.rx[:], n, "a b")
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Malformed)

	// The question echo must be the name asked, a host name.
	dns_test_init(&s)
	assert(dns_host("_srv._tcp.test", &s.aliases[0]))
	dns_encode(&s.q, 0)
	n = dns_test_response(&s, 1)
	n = dns_test_address(s.rx[:], n)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
}

@(test)
dns_wire_unknown_record_types_are_skipped :: proc(t: ^testing.T) {
	other :: proc(p: []u8, at: int, kind: int) -> int {
		p[at], p[at + 1] = 0xc0, 12
		dns_put16(p, at + 2, kind)
		dns_put16(p, at + 4, 1)
		for i in at + 6 ..< at + 10 {
			p[i] = 0
		}
		dns_put16(p, at + 10, 3)
		p[at + 12], p[at + 13], p[at + 14] = 2, 'h', 'i'
		return at + 15
	}
	kinds := []int{16, 13, 65280}
	s: DNS_Test_State
	dns_test_init(&s)
	n := dns_test_response(&s, len(kinds) + 1)
	for kind in kinds {
		n = other(s.rx[:], n, kind)
	}
	n = dns_test_address(s.rx[:], n)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
	testing.expect_value(t, s.q._count, 1)
	testing.expect_value(t, s.results[0], net.Endpoint{net.IP4_Address{127, 0, 0, 42}, 443})

	for kind in kinds {
		dns_test_init(&s)
		n = dns_test_response(&s, 1)
		n = other(s.rx[:], n, kind)
		testing.expectf(t, dns_decode(&s.q, s.rx[:n], 0) == .No_Data, "type %d alone", kind)
		testing.expect_value(t, s.q._count, 0)
	}
}

@(test)
dns_wire_alias_order_cycles_conflicts_and_result_exhaustion :: proc(t: ^testing.T) {
	s: DNS_Test_State
	dns_test_init(&s)
	n := dns_test_response(&s, 2)
	at, target := dns_test_alias(s.rx[:], n, "alias")
	n = dns_test_address(s.rx[:], at, target)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), .Success)
	testing.expect_value(t, s.q._lanes[0]._aliases, 2)
	// A CNAME to the original question is a cycle.
	dns_test_init(&s)
	n = dns_test_response(&s, 1)
	s.rx[n] = 0xc0
	s.rx[n + 1] = 12
	dns_put16(s.rx[:], n + 2, 5)
	dns_put16(s.rx[:], n + 4, 1)
	dns_put16(s.rx[:], n + 10, 2)
	s.rx[n + 12] = 0xc0
	s.rx[n + 13] = 12
	n += 14
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), .Alias_Cycle)
	dns_test_init(&s)
	n = dns_test_response(&s, 2)
	at, _ = dns_test_alias(s.rx[:], n, "alias")
	n = dns_test_address(s.rx[:], at)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), .Malformed)
	dns_test_init(&s)
	n = dns_test_response(&s, 1)
	n, _ = dns_test_alias(s.rx[:], n, "alias")
	s.q._work.aliases = s.aliases[:1]
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), .Limit)
}

// More address records than the results hold: the first are kept and the
// answer succeeds. With both families asked, the first to answer leaves half
// of the results to the other while it has not answered; once it has failed,
// or with one family, all of them are there.
@(test)
dns_wire_more_addresses_than_results_keeps_the_first :: proc(t: ^testing.T) {
	answer :: proc(s: ^DNS_Test_State, count: int) -> int {
		n := dns_test_response(s, count)
		for k in 0 ..< count {
			n = dns_test_address(s.rx[:], n)
			s.rx[n - 1] = u8(k + 1)
		}
		return n
	}
	s: DNS_Test_State
	dns_test_init(&s)
	n := answer(&s, 20)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
	testing.expect_value(t, s.q._count, len(s.results))
	for e, k in s.results {
		testing.expect_value(t, e, net.Endpoint{net.IP4_Address{127, 0, 0, u8(k + 1)}, 443})
	}

	dns_test_init(&s)
	n = answer(&s, 2)
	s.q._work.results = s.results[:1]
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
	testing.expect_value(t, s.q._count, 1)

	dns_test_init(&s)
	s.q._lane_count = 2
	s.q._lanes[1] = {_type = 28, _phase = .Receiving}
	n = answer(&s, 20)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
	testing.expect_value(t, s.q._count, len(s.results) / 2)

	dns_test_init(&s)
	s.q._lane_count = 2
	s.q._lanes[1] = {_type = 28, _phase = .Done, _error = {status = .Timeout}}
	n = answer(&s, 20)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
	testing.expect_value(t, s.q._count, len(s.results))

	// More than 64 records is no limit: the first addresses are kept.
	for count in ([]int{65, 200}) {
		dns_test_init(&s)
		n = answer(&s, count)
		testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
		testing.expect_value(t, s.q._count, len(s.results))
		testing.expect_value(t, s.results[0], net.Endpoint{net.IP4_Address{127, 0, 0, 1}, 443})
	}

	// Additional records beyond 64 are checked for structure and never used.
	dns_test_init(&s)
	n = answer(&s, 1)
	for _ in 0 ..< 70 {
		n = dns_test_address(s.rx[:], n)
	}
	dns_put16(s.rx[:], 10, 70)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
	testing.expect_value(t, s.q._count, 1)
}

@(test)
dns_wire_compression_and_name_boundary_parity :: proc(t: ^testing.T) {
	p: [300]u8
	out: DNS_Name
	p[0] = 0xc0
	p[1] = 0
	_, ok, _ := dns_read_name(p[:2], 0, &out)
	testing.expect(t, !ok)
	p[0] = 0xff
	p[1] = 0xff
	_, ok, _ = dns_read_name(p[:2], 0, &out)
	testing.expect(t, !ok)
	p[0] = 1
	p[1] = 'a'
	p[2] = 0
	p[3] = 0xc0
	p[4] = 0
	used, valid, host := dns_read_name(p[:5], 3, &out)
	testing.expect(t, valid && host && used == 2 && out.count == 1)
	at := 0
	for size in ([4]int{63, 63, 63, 61}) {p[at] = u8(size); at += 1; for i in 0 ..< size {p[at + i] = 'a'}; at += size}
	p[at] = 0
	_, ok, _ = dns_read_name(p[:at + 1], 0, &out)
	testing.expect(t, ok && out.count == 253)
	p[at - 61 - 1] = 62
	p[at] = 'a'
	p[at + 1] = 0
	_, ok, _ = dns_read_name(p[:at + 2], 0, &out)
	testing.expect(t, !ok)
}

@(test)
dns_wire_out_of_order_chain_and_label_boundaries :: proc(t: ^testing.T) {
	s: DNS_Test_State
	dns_test_init(&s)
	at := dns_test_response(&s, 2)
	end := dns_test_address(s.rx[:], at)
	copy(s.rx[at + 7:at + 21], s.rx[at + 2:end])
	s.rx[at] = 5
	copy(s.rx[at + 1:at + 6], transmute([]u8)string("alias"))
	s.rx[at + 6] = 0
	n, _ := dns_test_alias(s.rx[:], at + 21, "alias")
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), .Success)
	dns_test_init(&s)
	at = dns_test_response(&s, 2)
	end, _ = dns_test_alias(s.rx[:], at, "first")
	n, _ = dns_test_alias(s.rx[:], end, "second")
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), .Malformed)
	// The joined text must not erase DNS label boundaries.
	dns_test_init(&s)
	at = dns_test_response(&s, 0)
	s.rx[12] = 12
	copy(s.rx[13:25], transmute([]u8)string("test.invalid"))
	s.rx[25] = 0
	dns_put16(s.rx[:], 26, 1)
	dns_put16(s.rx[:], 28, 1)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:30], 0), .Malformed)
	p: [300]u8
	p[256] = 1
	p[257] = 'a'
	p[258] = 0
	p[270] = 0xc1
	p[271] = 0
	name: DNS_Name
	used, ok, host := dns_read_name(p[:272], 270, &name)
	testing.expect(t, ok && host && used == 2 && name.count == 1)
}

// RFC 2181 section 11: a label may hold any byte. Such a name reads as
// structurally valid but not a host name, and '_' is a host name's byte.
@(test)
dns_wire_names_with_any_label_bytes_are_structurally_valid :: proc(t: ^testing.T) {
	name: DNS_Name
	for label in ([]string{"a.b", "a b", "\x00", "\xff", "a/b"}) {
		p: [16]u8
		p[0] = u8(len(label))
		copy(p[1:], transmute([]u8)label)
		used, ok, host := dns_read_name(p[:len(label) + 2], 0, &name)
		testing.expectf(t, ok && !host && used == len(label) + 2, "label %q: ok %v host %v", label, ok, host)
	}
	p := [?]u8{4, '_', 's', 'r', 'v', 1, 'x', 0}
	used, ok, host := dns_read_name(p[:], 0, &name)
	testing.expect(t, ok && host && used == len(p) && string(name.bytes[:name.count]) == "_srv.x")
}

dns_test_typed_address :: proc(p: []u8, at, kind, size, owner: int) -> int {
	p[at] = 0xc0 | u8(owner >> 8)
	p[at + 1] = u8(owner)
	dns_put16(p, at + 2, kind)
	dns_put16(p, at + 4, 1)

	for i in at + 6 ..< at + 10 {
		p[i] = 0
	}

	dns_put16(p, at + 10, size)

	for i in at + 12 ..< at + 12 + size {
		p[i] = 0
	}

	return at + 12 + size
}

@(test)
dns_cname_conflicts_with_either_address_family :: proc(t: ^testing.T) {
	for requested in ([2]int{1, 28}) {
		for mode in 0 ..< 3 {
			s: DNS_Test_State
			dns_test_init(&s)
			s.q._lanes[0]._type = requested
			dns_encode(&s.q, 0)
			opposite := 28 if requested == 1 else 1
			at := dns_test_response(&s, 1 if mode == 2 else 3)

			if mode == 2 {
				end := dns_test_typed_address(s.rx[:], at, opposite, 16 if opposite == 28 else 4, 12)
				testing.expect_value(t, dns_decode(&s.q, s.rx[:end], 0), .No_Data)
				continue
			}

			next, target := dns_test_alias(s.rx[:], at, "alias")
			size := 16 if opposite == 28 else 4

			if mode == 1 {
				size = 4 if opposite == 28 else 16
			}

			next = dns_test_typed_address(s.rx[:], next, opposite, size, 12)
			next = dns_test_typed_address(s.rx[:], next, requested, 4 if requested == 1 else 16, target)
			testing.expect_value(t, dns_decode(&s.q, s.rx[:next], 0), .Malformed)
		}
	}
}

@(test)
dns_entropy_rejects_worker_cleanup_tls :: proc(t: ^testing.T) {
	previous_runtime, previous_task := _worker_runtime, _current_task
	r: Runtime
	_worker_runtime = &r
	_current_task = nil
	ids := [1]u16{0xa55a}
	observed := prepare_dns_ids(ids[:])
	_worker_runtime, _current_task = previous_runtime, previous_task
	// Check after restoring TLS, outside any callback/panic-allocator scope.
	testing.expect_value(t, observed, .Current_Worker_Active)
	testing.expect_value(t, ids[0], u16(0xa55a))
}

@(test)
dns_entropy_rejects_real_on_done_worker :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	defer destroy(&r)
	State :: struct {
		observed:        Error,
		ids:             [1]u16,
		worker, no_task: bool,
	}

	s := State {
		ids = {0xa55a},
	}

	task := Task {
		data = &s,
		resume = proc(_: rawptr) -> Resume_Result {return .Done},
		on_done = proc(p: rawptr) {
			s := cast(^State)p
			s.worker = _worker_runtime != nil
			s.no_task = _current_task == nil
			s.observed = prepare_dns_ids(s.ids[:])
		},
	}

	assert(register(&r, &task) == nil)
	assert(wake(&r, &task))
	assert(start(&r) == nil)
	wait_idle(&r)
	// on_done has finished before these assertions and logging can allocate.
	testing.expect(t, s.worker && s.no_task)
	testing.expect_value(t, s.observed, .Current_Worker_Active)
	testing.expect_value(t, s.ids[0], u16(0xa55a))
}

@(test)
dns_only_plain_address_literals_skip_resolution :: proc(t: ^testing.T) {
	for host in ([]string{"127.0.0.1", "0.0.0.0", "255.255.255.255", "10.0.200.9"}) {
		_, literal := dns_literal4(host)
		testing.expectf(t, literal, "%q is an IPv4 literal", host)
	}

	// A port, brackets, short forms, a trailing dot, octal and hexadecimal.
	for host in ([]string {
			"127.0.0.1:9999",
			"[10.0.0.1]:1",
			"100.100",
			"10.10.10",
			"1.2.3.4.",
			".1.2.3.4",
			"1..2.3",
			"010.0.0.1",
			"0x7f.0.0.1",
			"1.2.3.256",
			"1.2.3.4.5",
			"",
		}) {
		_, literal := dns_literal4(host)
		testing.expectf(t, !literal, "%q is not an IPv4 literal", host)
	}

	for host in ([]string{"::1", "2001:db8::1", "::ffff:1.2.3.4"}) {
		_, literal := dns_literal6(host)
		testing.expectf(t, literal, "%q is an IPv6 literal", host)
	}

	for host in ([]string{"[::1]:9999", "[::1]", "1.2.3.4", "localhost", ""}) {
		_, literal := dns_literal6(host)
		testing.expectf(t, !literal, "%q is not an IPv6 literal", host)
	}
}

// RFC 1035 section 2.3.4: a name is at most 255 octets on the wire, so 253
// characters without the root's dot (254 with it), and a label at most 63.
// An empty name or label, a NUL and bytes outside letters, digits, hyphen and
// underscore are refused.
@(test)
dns_host_bounds_names_and_labels :: proc(t: ^testing.T) {
	label :: proc(buffer: []u8, at, size: int, c: u8) -> int {
		for i in at ..< at + size {
			buffer[i] = c
		}
		return at + size
	}
	// 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253.
	long: [256]u8
	at := label(long[:], 0, 63, 'a')
	for _ in 0 ..< 2 {
		long[at] = '.'
		at = label(long[:], at + 1, 63, 'b')
	}
	long[at] = '.'
	at = label(long[:], at + 1, 61, 'c')
	name: DNS_Name
	testing.expect_value(t, at, 253)
	testing.expect(t, dns_host(string(long[:253]), &name), "253 characters")
	testing.expect_value(t, name.count, 253)
	long[253] = '.'
	testing.expect(t, dns_host(string(long[:254]), &name), "253 characters and the root's dot")
	long[253] = 'c'
	testing.expect(t, !dns_host(string(long[:254]), &name), "254 characters")
	long[254] = '.'
	testing.expect(t, !dns_host(string(long[:255]), &name), "254 characters and the root's dot")

	sixty_three: [64]u8
	label(sixty_three[:], 0, 64, 'x')
	testing.expect(t, dns_host(string(sixty_three[:63]), &name), "a 63-octet label")
	testing.expect(t, !dns_host(string(sixty_three[:64]), &name), "a 64-octet label")

	for host in ([]string{"", ".", "a..b", ".a", "a.b..", "a b", "a\x00b", "a!b", "a/b", "a@b.c", "a\u00e9.c"}) {
		testing.expectf(t, !dns_host(host, &name), "%q is not a host name", host)
	}
	for host in ([]string{"a", "a.", "a-b.example", "0.example", "x1.Y2.z3", "_srv._tcp.example", "a_b.c", "_"}) {
		testing.expectf(t, dns_host(host, &name), "%q is a host name", host)
	}
}

// RFC 1123 section 2.1: a label neither starts nor ends with a hyphen, and a
// name of digits and dots alone (10.0.0, neither an IPv4 literal nor a name to
// ask the servers for) is not a host name, as Go's isDomainName refuses. An
// underscore or a hyphen makes a name non-numeric, as there.
@(test)
dns_host_refuses_hyphen_edges_and_all_numeric_names :: proc(t: ^testing.T) {
	name: DNS_Name
	for host in ([]string{"-a", "-a.example", "a-", "a-.example", "a.-b", "a.b-", "a.b-.", "-", "0", "123", "1.2.3", "10.0.0", "1.2.3.4.5", "1.2.3.4.5."}) {
		testing.expectf(t, !dns_host(host, &name), "%q is not a host name", host)
	}
	for host in ([]string{"a-b", "a--b.example", "0-0.example", "1.2.3.a", "a.1", "1a", "_1", "1-2.3", "1.2.3.4.a."}) {
		testing.expectf(t, dns_host(host, &name), "%q is a host name", host)
	}
}

// RFC 6761 section 6.3: "localhost" and the names under it, in any case and
// with or without the root's dot; not a name that only starts or ends with it.
@(test)
dns_localhost_names_match_the_localhost_domain :: proc(t: ^testing.T) {
	name: DNS_Name
	for host in ([]string{"localhost", "localhost.", "LOCALHOST", "LocalHost.", "foo.localhost", "a.b.localhost.", "x.LOCALHOST"}) {
		testing.expectf(t, dns_host(host, &name) && dns_localhost(&name), "%q is localhost", host)
	}

	for host in ([]string{"localhostx", "xlocalhost", "foo-localhost", "localhost.example", "localhost.localdomain", "local", "host"}) {
		testing.expectf(t, dns_host(host, &name) && !dns_localhost(&name), "%q is not localhost", host)
	}

	// Not names at all: begin_dns refuses them before the localhost check.
	for host in ([]string{".localhost", "foo..localhost", "localhost..", ""}) {
		testing.expectf(t, !dns_host(host, &name), "%q is not a host name", host)
	}
}

// RFC 7686 section 2: a name whose last label is "onion", in any case and with
// or without the root's dot, is a Tor name; the bare TLD and names that only
// contain the word are not.
@(test)
dns_onion_names_match_the_onion_domain :: proc(t: ^testing.T) {
	name: DNS_Name
	for host in ([]string{"foo.onion", "foo.onion.", "a.b.ONION.", "x.OnIoN", "expyuzz4wqqyqhjn.onion"}) {
		testing.expectf(t, dns_host(host, &name) && dns_onion(&name), "%q is under onion", host)
	}

	for host in ([]string{"onion", "onion.", "foo.onionx", "foo-onion", "onion.example", "xonion"}) {
		testing.expectf(t, dns_host(host, &name) && !dns_onion(&name), "%q is not under onion", host)
	}
}

@(test)
dns_header_only_refusal_moves_to_the_next_server :: proc(t: ^testing.T) {
	s: DNS_Test_State
	dns_test_init(&s)
	header := [12]u8{}
	header[0], header[1] = u8(s.q._lanes[0]._id >> 8), u8(s.q._lanes[0]._id)

	// SERVFAIL and REFUSED without a question section.
	for rcode in ([]u8{2, 5}) {
		header[2], header[3] = 0x81, 0x80 | rcode
		testing.expect_value(t, dns_decode(&s.q, header[:], 0), DNS_Status.Retry)
	}

	// Any other header-only answer, or one for another query, is not accepted.
	header[3] = 0x80
	testing.expect_value(t, dns_decode(&s.q, header[:], 0), DNS_Status.Malformed)
	header[3] = 0x83
	testing.expect_value(t, dns_decode(&s.q, header[:], 0), DNS_Status.Malformed)
	header[3] = 0x82
	header[1] ~= 1
	testing.expect_value(t, dns_decode(&s.q, header[:], 0), DNS_Status.Ignore)
}

// A refusal without the question moves on whatever follows its header: an
// EDNS OPT record in the additional section, or more than one question count.
// A refusal for another question is still not this query's.
@(test)
dns_refusal_with_records_but_no_question_moves_to_the_next_server :: proc(t: ^testing.T) {
	s: DNS_Test_State
	dns_test_init(&s)
	// Header with ARCOUNT 1, then an OPT pseudo-record: root name, type 41,
	// class 1232 (payload size), TTL 0, RDLENGTH 0.
	reply := [23]u8{}
	reply[0], reply[1] = u8(s.q._lanes[0]._id >> 8), u8(s.q._lanes[0]._id)
	reply[11] = 1
	reply[13], reply[14], reply[15], reply[16] = 0, 41, 0x04, 0xd0

	for rcode in ([]u8{2, 5}) {
		reply[2], reply[3] = 0x81, 0x80 | rcode
		testing.expect_value(t, dns_decode(&s.q, reply[:], 0), DNS_Status.Retry)
		reply[5] = 2
		testing.expect_value(t, dns_decode(&s.q, reply[:], 0), DNS_Status.Retry)
		reply[5] = 0
	}

	// Any other server failure moves on the same way (NOTIMP here). The same
	// reply as a success or NXDOMAIN is malformed, and one that is not a
	// response, or not for this query, is not accepted.
	reply[2], reply[3] = 0x81, 0x84
	testing.expect_value(t, dns_decode(&s.q, reply[:], 0), DNS_Status.Retry)
	reply[3] = 0x80
	testing.expect_value(t, dns_decode(&s.q, reply[:], 0), DNS_Status.Malformed)
	reply[3] = 0x83
	testing.expect_value(t, dns_decode(&s.q, reply[:], 0), DNS_Status.Malformed)
	reply[2], reply[3] = 0x01, 0x82
	testing.expect_value(t, dns_decode(&s.q, reply[:], 0), DNS_Status.Malformed)
	reply[2] = 0x81
	reply[1] ~= 1
	testing.expect_value(t, dns_decode(&s.q, reply[:], 0), DNS_Status.Ignore)
}

// With the question present, NXDOMAIN says the name does not exist, and
// every rcode but NOERROR and NXDOMAIN says only that this server cannot
// answer: the family moves to the next server (RFC 1034 section 5.3.3).
// Running out of servers after SERVFAIL or REFUSED is a server failure, after
// any other rcode a response error.
@(test)
dns_rcode_with_the_question_names_the_next_step :: proc(t: ^testing.T) {
	s: DNS_Test_State

	for rcode in 1 ..< 16 {
		dns_test_init(&s)
		n := dns_test_response(&s, 0)
		dns_put16(s.rx[:], 2, 0x8180 | rcode)
		want := DNS_Status.Name_Error if rcode == 3 else .Retry
		testing.expectf(t, dns_decode(&s.q, s.rx[:n], 0) == want, "rcode %d: want %v", rcode, want)
		testing.expect_value(t, s.q._count, 0)

		exhausted := DNS_Status.Server_Failure if rcode == 2 || rcode == 5 else .Response_Error
		testing.expectf(t, dns_retry_error(s.rx[:n]).status == exhausted, "rcode %d: exhausted %v", rcode, exhausted)
	}
}

// An authority-section record of kind (NS 2, SOA 6) owned by the question
// name, with rdata of size zero bytes; returns the end.
dns_test_authority :: proc(p: []u8, at, kind, size: int) -> int {
	p[at], p[at + 1] = 0xc0, 12
	dns_put16(p, at + 2, kind)
	dns_put16(p, at + 4, 1)
	for i in at + 6 ..< at + 10 {
		p[i] = 0
	}
	dns_put16(p, at + 10, size)
	for i in at + 12 ..< at + 12 + size {
		p[i] = 0
	}

	return at + 12 + size
}

// No answer from a server that is neither authoritative nor recursive, and no
// SOA, is a referral elsewhere (a lame server in the list), not NODATA: the
// family moves to the next server. An SOA in the authority section, the AA
// bit or the RA bit makes it NODATA (RFC 2308 section 2.2).
@(test)
dns_lame_referral_moves_to_the_next_server :: proc(t: ^testing.T) {
	s: DNS_Test_State
	Case :: struct {
		flags:    int,
		ns, soa:  bool,
		want:     DNS_Status,
	}
	for c in ([]Case {
			{0x8100, true, false, .Retry},
			{0x8100, false, false, .Retry},
			{0x8100, true, true, .No_Data},
			{0x8100, false, true, .No_Data},
			{0x8500, true, false, .No_Data},
			{0x8180, true, false, .No_Data},
			{0x8180, false, false, .No_Data},
		}) {
		dns_test_init(&s)
		n := dns_test_response(&s, 0)
		dns_put16(s.rx[:], 2, c.flags)
		authority := 0
		if c.ns {
			n = dns_test_authority(s.rx[:], n, 2, 4)
			authority += 1
		}
		if c.soa {
			n = dns_test_authority(s.rx[:], n, 6, 22)
			authority += 1
		}
		dns_put16(s.rx[:], 8, authority)
		testing.expectf(t, dns_decode(&s.q, s.rx[:n], 0) == c.want, "%v: want %v", c, c.want)
	}

	// A referral that moved past every server fails as a response error.
	dns_test_init(&s)
	n := dns_test_response(&s, 0)
	dns_put16(s.rx[:], 2, 0x8100)
	testing.expect_value(t, dns_retry_error(s.rx[:n]).status, DNS_Status.Response_Error)

	// An answer from the same kind of server is still taken.
	dns_test_init(&s)
	n = dns_test_response(&s, 1)
	dns_put16(s.rx[:], 2, 0x8100)
	n = dns_test_address(s.rx[:], n)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
}

// Both families follow one CNAME chain in the workspace: the second family to
// meet a link reads it from there, and a different link is malformed for that
// family alone.
@(test)
dns_families_share_one_alias_chain :: proc(t: ^testing.T) {
	s: DNS_Test_State
	dns_test_init(&s)
	n := dns_test_response(&s, 2)
	at, target := dns_test_alias(s.rx[:], n, "alias")
	n = dns_test_address(s.rx[:], at, target)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
	testing.expect_value(t, s.q._alias_count, 2)

	for link in ([]string{"alias", "other"}) {
		s.q._lane_count = 2
		s.q._lanes[1] = {
			_type             = 28,
			_id               = s.ids[1],
			_aliases          = 1,
			_question_aliases = 1,
		}
		dns_encode(&s.q, 1)
		copy(s.rx[:], s.tx[:s.q._lanes[1]._tx_count])
		dns_put16(s.rx[:], 2, 0x8180)
		dns_put16(s.rx[:], 6, 2)
		at, target = dns_test_alias(s.rx[:], s.q._lanes[1]._tx_count, link)
		n = dns_test_typed_address(s.rx[:], at, 28, 16, target)
		count := s.q._count

		if link == "alias" {
			testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 1), DNS_Status.Success)
			testing.expect_value(t, s.q._lanes[1]._aliases, 2)
			testing.expect_value(t, s.q._count, count + 1)
		} else {
			testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 1), DNS_Status.Malformed)
		}
		testing.expect_value(t, s.q._alias_count, 2)
	}

	// An answer to one family's question is not the other's.
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Ignore)
}

// An answer rejected after it advanced the chain leaves the chain where it
// was, so the next server and the other family are not sent after its alias.
@(test)
dns_rejected_answer_leaves_the_alias_chain :: proc(t: ^testing.T) {
	// The question name is a CNAME to alias; alias is a CNAME to other and has
	// an address too, which is malformed. The records start at `at`.
	rejected :: proc(s: ^DNS_Test_State, at: int, kind: int) -> int {
		dns_put16(s.rx[:], 6, 3)
		next, target := dns_test_alias(s.rx[:], at, "alias")
		second := next
		next, _ = dns_test_alias(s.rx[:], next, "other")
		s.rx[second] = 0xc0 | u8(target >> 8)
		s.rx[second + 1] = u8(target)

		return dns_test_typed_address(s.rx[:], next, kind, 4 if kind == 1 else 16, target)
	}

	s: DNS_Test_State
	dns_test_init(&s)
	n := dns_test_response(&s, 3)
	n = rejected(&s, n, 1)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Malformed)
	testing.expect_value(t, s.q._lanes[0]._aliases, 1)
	testing.expect_value(t, s.q._alias_count, 1)

	// The first family already recorded the link to alias: it stays.
	dns_test_init(&s)
	n = dns_test_response(&s, 2)
	at, target := dns_test_alias(s.rx[:], n, "alias")
	n = dns_test_address(s.rx[:], at, target)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Success)
	testing.expect_value(t, s.q._alias_count, 2)

	s.q._lane_count = 2
	s.q._lanes[1] = {
		_type             = 28,
		_id               = s.ids[1],
		_aliases          = 1,
		_question_aliases = 1,
	}
	dns_encode(&s.q, 1)
	copy(s.rx[:], s.tx[:s.q._lanes[1]._tx_count])
	dns_put16(s.rx[:], 2, 0x8180)
	n = rejected(&s, s.q._lanes[1]._tx_count, 28)
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 1), DNS_Status.Malformed)
	testing.expect_value(t, s.q._lanes[1]._aliases, 1)
	testing.expect_value(t, s.q._alias_count, 2)

	// An answer that only follows the alias keeps the advanced chain.
	dns_test_init(&s)
	n = dns_test_response(&s, 1)
	n, _ = dns_test_alias(s.rx[:], n, "alias")
	testing.expect_value(t, dns_decode(&s.q, s.rx[:n], 0), DNS_Status.Follow_Alias)
	testing.expect_value(t, s.q._lanes[0]._aliases, 2)
	testing.expect_value(t, s.q._alias_count, 2)
}

// The preferred family's addresses come first whichever family answered first,
// and a failed query shows none.
@(test)
dns_success_puts_the_preferred_family_first :: proc(t: ^testing.T) {
	s: DNS_Test_State
	dns_test_init(&s)
	v6 := net.Endpoint{net.IP6_Loopback, 443}
	v4 := net.Endpoint{net.IP4_Loopback, 443}
	s.q._lane_count = 2
	s.results[0], s.results[1], s.results[2] = v6, v6, v4
	s.q._count = 3
	s.q._lanes[1]._first, s.q._lanes[1]._count = 0, 2
	s.q._lanes[0]._first, s.q._lanes[0]._count = 2, 1
	testing.expect_value(t, dns_terminal(&s.q, {}).status, DNS_Status.Success)
	testing.expect_value(t, s.q._count, 3)
	testing.expect_value(t, s.results[0], v4)
	testing.expect_value(t, s.results[1], v6)
	testing.expect_value(t, s.results[2], v6)

	// Already in order: unchanged.
	s.q._lanes[0]._first, s.q._lanes[1]._first, s.q._lanes[1]._count = 0, 1, 2
	testing.expect_value(t, dns_terminal(&s.q, {}).status, DNS_Status.Success)
	testing.expect_value(t, s.results[0], v4)
	testing.expect_value(t, s.results[2], v6)

	testing.expect_value(t, dns_terminal(&s.q, {status = .Timeout}).status, DNS_Status.Timeout)
	testing.expect_value(t, s.q._count, 0)
}

// With both families failed, the preferred family's error is the query's,
// unless it only had no address of its family.
@(test)
dns_failure_reports_the_preferred_family_unless_it_had_no_data :: proc(t: ^testing.T) {
	s: DNS_Test_State
	dns_test_init(&s)
	s.q._lane_count = 2
	Case :: struct {
		preferred, other, want: DNS_Status,
	}
	for c in ([]Case {
			{.Timeout, .Truncated, .Timeout},
			{.Response_Error, .Timeout, .Response_Error},
			{.No_Data, .Timeout, .Timeout},
			{.No_Data, .Truncated, .Truncated},
			{.No_Data, .No_Data, .No_Data},
		}) {
		s.q._lanes[0]._error = {status = c.preferred}
		s.q._lanes[1]._error = {status = c.other}
		testing.expect_value(t, dns_failure(&s.q).status, c.want)
	}

	// One family: its own error.
	s.q._lane_count = 1
	s.q._lanes[0]._error = {status = .No_Data}
	testing.expect_value(t, dns_failure(&s.q).status, DNS_Status.No_Data)
}

// Each connect attempt gets an even share of what is left of the deadline, at
// least DNS_CONNECT_MIN_ATTEMPT, or all that is left when that is less.
@(test)
dns_connect_attempts_share_the_deadline :: proc(t: ^testing.T) {
	second := i64(time.Second)
	now := 100 * second
	deadline := Deadline{epoch = 7, at = now + 10 * second}
	Case :: struct {
		left:      i64,
		remaining: int,
		want:      i64,
	}
	for c in ([]Case {
			{10 * second, 1, 10 * second},
			{10 * second, 2, 5 * second},
			{10 * second, 4, 5 * second / 2},
			{10 * second, 10, 2 * second},
			{3 * second, 2, 2 * second},
			{second, 3, second},
			{second, 0, second},
		}) {
		deadline.at = now + c.left
		attempt := dns_connect_deadline(now, deadline, c.remaining)
		testing.expect_value(t, attempt.epoch, deadline.epoch)
		testing.expectf(t, attempt.at - now == c.want, "%v: got %v", c, attempt.at - now)
	}

	// Past the deadline: the deadline itself, which the connect reports as passed.
	deadline.at = now - second
	testing.expect_value(t, dns_connect_deadline(now, deadline, 2), deadline)
}

// RFC 8305 section 4: the connect attempts take the two families in turn, one
// address each (a First Address Family Count of 1), the preferred family
// first; the larger family's rest follows, each family in its own order.
@(test)
dns_connect_order_interleaves_the_families :: proc(t: ^testing.T) {
	a1 := net.Endpoint{net.IP4_Address{192, 0, 2, 1}, 443}
	a2 := net.Endpoint{net.IP4_Address{192, 0, 2, 2}, 443}
	a3 := net.Endpoint{net.IP4_Address{192, 0, 2, 3}, 443}
	b1 := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 0, 0, 0, 0, 0, 1}, 443}
	b2 := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 0, 0, 0, 0, 0, 2}, 443}
	Case :: struct {
		addresses:  []net.Endpoint,
		prefer_ip6: bool,
		want:       []net.Endpoint,
	}
	for c in ([]Case {
			{{a1, a2, a3, b1, b2}, false, {a1, b1, a2, b2, a3}},
			{{b1, b2, a1, a2, a3}, true, {b1, a1, b2, a2, a3}},
			// The preferred family comes first wherever it sits in the list.
			{{a1, a2, a3, b1, b2}, true, {b1, a1, b2, a2, a3}},
			{{a1, b1, b2}, false, {a1, b1, b2}},
			{{a1, b1, b2}, true, {b1, a1, b2}},
			// No address of the preferred family: the other one in order.
			{{a1, a2}, true, {a1, a2}},
			{{b1, b2}, false, {b1, b2}},
			{{a1}, false, {a1}},
		}) {
		for want, k in c.want {
			i := dns_connect_order(c.addresses, c.prefer_ip6, k)
			testing.expectf(t, i >= 0 && c.addresses[i] == want, "%v prefer_ip6=%v, attempt %d: index %d", c.addresses, c.prefer_ip6, k, i)
		}
		testing.expect_value(t, dns_connect_order(c.addresses, c.prefer_ip6, len(c.addresses)), -1)
		testing.expect_value(t, dns_connect_order(c.addresses, c.prefer_ip6, -1), -1)
	}
	testing.expect_value(t, dns_connect_order(nil, false, 0), -1)
}

// The Connection Attempt Delay: zero is the RFC 8305 default of 250 ms, a
// shorter one than 10 ms is raised to that floor, and a negative one is
// refused.
@(test)
dns_connect_attempt_delay_defaults_and_floor :: proc(t: ^testing.T) {
	s := new(DNS_Test_State)
	defer free(s)
	dns_test_init(s)
	s.q._self = &s.q
	d: DNS_Connect
	Case :: struct {
		delay, want: time.Duration,
	}
	for c in ([]Case {
			{0, DNS_CONNECT_ATTEMPT_DELAY},
			{time.Millisecond, DNS_CONNECT_MIN_ATTEMPT_DELAY},
			{100 * time.Millisecond, 100 * time.Millisecond},
			{2 * time.Second, 2 * time.Second},
		}) {
		d = {}
		testing.expect_value(t, begin_dns_connect(&d, &s.q, c.delay).status, DNS_Status.Success)
		testing.expect_value(t, d._delay, c.want)
	}
	d = {}
	testing.expect_value(t, begin_dns_connect(&d, &s.q, -time.Millisecond).status, DNS_Status.Invalid_Config)
	testing.expect_value(t, DNS_CONNECT_ATTEMPT_DELAY, 250 * time.Millisecond)
}

FUZZ_ROUNDS :: 100_000

fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

// Applies one of the five mutations of the pattern to input in place: it
// stays as it is, one bit flips, one byte is overwritten, it is truncated, or
// it becomes noise of a random length. The result reports whether it was
// changed.
fuzz_mutate_bytes :: proc(state: ^u64, input: []u8) -> (out: []u8, mutated: bool) {
	out = input
	if len(input) == 0 do return
	switch fuzz_next(state) % 5 {
	case 0:
		return input, false
	case 1:
		input[fuzz_next(state) % u64(len(input))] ~= u8(1) << (fuzz_next(state) % 8)
	case 2:
		input[fuzz_next(state) % u64(len(input))] = u8(fuzz_next(state))
	case 3:
		out = input[:fuzz_next(state) % u64(len(input) + 1)]
	case:
		for i in 0 ..< len(input) {
			input[i] = u8(fuzz_next(state))
		}
		out = input[:fuzz_next(state) % u64(len(input) + 1)]
	}
	return out, true
}

// Fixed seed, bounded rounds: answers from dns_test_response with an optional
// alias record and one to nine address records, then flipped, overwritten,
// truncated and noise copies, each decoded against a freshly initialised
// query. The decoder must return a status, keep the result count within the
// result array and the alias count within the alias array, and leave the
// alias chain as it was when it rejects the answer; the unmutated seed must
// succeed.
@(test)
dns_decode_survives_mutated_and_random_answers :: proc(t: ^testing.T) {
	state := u64(0x94d049bb133111eb)
	accepted := 0
	for _ in 0 ..< FUZZ_ROUNDS {
		s: DNS_Test_State
		dns_test_init(&s)
		addresses := 1 + int(fuzz_next(&state) % 9)
		alias := fuzz_next(&state) % 2 == 0
		n := dns_test_response(&s, addresses + (1 if alias else 0))
		owner := 12
		if alias {
			at, target := dns_test_alias(s.rx[:], n, "alias")
			n, owner = at, target
		}
		for _ in 0 ..< addresses {
			n = dns_test_address(s.rx[:], n, owner)
		}
		input, mutated := fuzz_mutate_bytes(&state, s.rx[:n])
		status := dns_decode(&s.q, input, 0)
		if !mutated do testing.expect_value(t, status, DNS_Status.Success)
		testing.expect(t, s.q._count >= 0 && s.q._count <= len(s.results))
		testing.expect(t, s.q._alias_count >= 1 && s.q._alias_count <= len(s.aliases))
		testing.expect(t, s.q._lanes[0]._aliases >= 1 && s.q._lanes[0]._aliases <= s.q._alias_count)
		if status == .Success {
			accepted += 1
		} else if status != .Follow_Alias {
			testing.expect_value(t, s.q._lanes[0]._aliases, 1)
			testing.expect_value(t, s.q._alias_count, 1)
		}
	}
	log.infof("dns_decode: %d of %d rounds succeeded", accepted, FUZZ_ROUNDS)
}
