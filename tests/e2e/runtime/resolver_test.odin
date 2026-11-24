#+build darwin, linux
package async_test

import async "shared:async"
import "base:intrinsics"
import "core:mem"
import "core:net"
import "core:testing"
import "core:thread"
import "core:time"

DNS_State :: struct {
	query:       async.DNS_Query,
	task:        async.Task,
	tx:          [512]u8,
	rx:          [512]u8,
	aliases:     [9]async.DNS_Name,
	results:     [4]net.Endpoint,
	ids:         [8]u16,
	count, done: int,
	status:      async.DNS_Status,
	calls:       int,
}

dns_setup :: proc(s: ^DNS_State, r: ^async.Runtime) {
	s.ids = {1, 2, 3, 4, 5, 6, 7, 8}
	s.task = async.Task {
		data = s,
		resume = proc(p: rawptr) -> async.Resume_Result {
			s := cast(^DNS_State)p
			s.calls += 1
			original := context
			defer context = original
			context.allocator = mem.panic_allocator()
			context.temp_allocator = mem.panic_allocator()
			state, error := async.finish_dns(&s.query)

			if state == .Done {
				s.status = error.status
				s.count = len(async.dns_results(&s.query))
			}

			return state
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^DNS_State)p).done, 1)},
	}

	assert(async.register(r, &s.task).kind == .None)
}
dns_work :: proc(s: ^DNS_State) -> async.DNS_Workspace {
	return {s.tx[:], s.rx[:], s.aliases[:], s.results[:]}
}
dns_config :: proc(
	s: ^DNS_State,
	servers: []net.Endpoint,
	attempt_timeout: time.Duration = time.Second,
) -> async.DNS_Config {
	return {
		nameservers = servers,
		ids = s.ids[:],
		max_queries = 8,
		rounds = 1,
		attempt_timeout = attempt_timeout,
		max_messages = 16,
	}
}
dns_wait :: proc(s: ^DNS_State) {
	start := time.tick_now()
	for intrinsics.atomic_load(&s.done) == 0 {assert(time.tick_since(start) < 2 * time.Second); thread.yield()}
}
DNS_Answer_Error :: struct {
	kind:    enum {
		None,
		Receive,
		Short_Packet,
		Send,
	},
	receive: net.UDP_Recv_Error,
	send:    net.UDP_Send_Error,
	count:   int,
}

// Return fixture failures instead of trapping while Runtime workers still own
// the test's stack. The caller joins them before reporting an expectation.
dns_answer :: proc(peer: net.UDP_Socket, mode: int = 0) -> DNS_Answer_Error {
	packet: [1024]u8
	n, from, error := net.recv_udp(peer, packet[:])
	if error != nil {
		return {kind = .Receive, receive = error, count = n}
	}
	if n < 17 {
		return {kind = .Short_Packet, count = n}
	}
	packet[2] = 0x81
	packet[3] = 0x80
	packet[6] = 0
	packet[7] = 1

	if mode == 1 {
		packet[2] = 0x83
	} // TC
	if mode == 2 {
		packet[0] = 99
	} // wrong ID; caller sends a valid response next
	if mode == 3 {
		packet[13] = 'x'
	} // wrong question
	at := n
	packet[at] = 0xc0
	packet[at + 1] = 12
	packet[at + 2] = 0
	packet[at + 3] = 1
	packet[at + 4] = 0
	packet[at + 5] = 1
	packet[at + 6] = 0
	packet[at + 7] = 0
	packet[at + 8] = 0
	packet[at + 9] = 0
	packet[at + 10] = 0
	packet[at + 11] = 4
	packet[at + 12] = 127
	packet[at + 13] = 0
	packet[at + 14] = 0
	packet[at + 15] = 42

	if mode == 5 {
		spoof, _ := udp_peer()
		_, se := net.send_udp(spoof, packet[:at + 16], from)
		net.close(spoof)
		if se != nil {
			return {kind = .Send, send = se}
		}
	}

	size := at + 16

	if mode == 4 {
		size = 700
	}

	_, se := net.send_udp(peer, packet[:size], from)
	if se != nil {
		return {kind = .Send, send = se}
	}

	if mode == 2 || mode == 3 {
		packet[0] = 1
		packet[1] = 0 // restore little test ID below
		packet[0] = 0
		packet[1] = 1
		packet[13] = 't'
		_, se = net.send_udp(peer, packet[:at + 16], from)
		if se != nil {
			return {kind = .Send, send = se}
		}
	}

	return {}
}

dns_answer_or_cleanup :: proc(t: ^testing.T, runtime: ^async.Runtime, peer: net.UDP_Socket, mode: int = 0) -> bool {
	return dns_peer_result(t, runtime, dns_answer(peer, mode))
}

dns_peer_result :: proc(t: ^testing.T, runtime: ^async.Runtime, error: DNS_Answer_Error) -> bool {
	if error.kind == .None {
		return true
	}
	// Fatal assertions bypass Odin defers. Join first so the next test cannot
	// reuse stack storage still referenced by a scheduler or reactor worker.
	cleanup := async.destroy(runtime)
	testing.expect_value(t, cleanup.kind, .None)
	testing.expectf(
		t,
		false,
		"DNS peer failure: kind=%v receive=%v send=%v count=%d",
		error.kind,
		error.receive,
		error.send,
		error.count,
	)

	return false
}

@(test)
dns_numeric_path_capacity_and_overlap :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	defer async.destroy(&r)
	s: DNS_State
	dns_setup(&s, &r)
	deadline := async.deadline_after(&r, time.Second)
	e := async.begin_dns(&r, &s.task, &s.query, "127.0.0.1", 443, .A_Only, {}, dns_work(&s), deadline)
	testing.expect_value(t, e.status, .Success)
	testing.expect_value(t, len(async.dns_results(&s.query)), 1)
	// Result storage remains valid after query completion.
	testing.expect_value(t, s.results[0], net.Endpoint{net.IP4_Loopback, 443})
	e = async.begin_dns(
		&r,
		&s.task,
		&s.query,
		"test.invalid",
		443,
		.A_Only,
		dns_config(&s, []net.Endpoint{{net.IP4_Loopback, 53}}),
		dns_work(&s),
		deadline,
	)
	testing.expect_value(t, e.status, .Network)
	testing.expect_value(t, e.cause.kind, .Capacity)
	work := dns_work(&s)
	work.rx = work.tx
	e = async.begin_dns(&r, &s.task, &s.query, "127.0.0.1", 443, .A_Only, {}, work, deadline)
	testing.expect_value(t, e.status, .Invalid_Config)
	e = async.begin_dns(&r, &s.task, &s.query, "127.0.0.1", 65536, .A_Only, {}, dns_work(&s), deadline)
	testing.expect_value(t, e.status, .Invalid_Config)
}

@(test)
dns_loopback_success_tc_wrong_id_question_and_whole_query_visibility :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)

	for mode in 0 ..< 6 {
		r: async.Runtime
		assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}).kind == .None)
		defer if r.epoch != 0 {
			async.destroy(&r)
		}
		peer, ep := udp_peer()
		defer net.close(peer)
		assert(net.set_option(peer, .Receive_Timeout, 5 * time.Second) == nil)
		s: DNS_State
		dns_setup(&s, &r)
		// Success-path timing includes sanitizer worker startup, not just wire I/O.
		config := dns_config(&s, []net.Endpoint{ep})
		e := async.begin_dns(
			&r,
			&s.task,
			&s.query,
			"test.invalid",
			443,
			.A_Only,
			config,
			dns_work(&s),
			async.deadline_after(&r, 5 * time.Second),
		)
		assert(e.status == .Success)
		assert(len(async.dns_results(&s.query)) == 0)
		async.wake(&r, &s.task)
		async.start(&r)
		if !dns_answer_or_cleanup(t, &r, peer, mode) {
			return
		}
		dns_wait(&s)
		async.wait_idle(&r)

		if mode == 1 || mode == 4 {
			testing.expect_value(t, s.status, .Truncated)
			testing.expect_value(t, s.count, 0)
		} else {
			testing.expect_value(t, s.status, .Success)
			testing.expect_value(t, s.count, 1)
		}

		testing.expect_value(t, async.close_dns(&s.query).status, s.status)
		async.destroy(&r)
	}
}

@(test)
dns_silence_deadline_cancel_capacity_and_stale_copy :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)

	for mode in 0 ..< 3 {
		r: async.Runtime
		assert(async.init(&r, {workers = 1, task_capacity = 2, io_capacity = 1}).kind == .None)
		peer, ep := udp_peer()
		s, other: DNS_State
		dns_setup(&s, &r)
		dns_setup(&other, &r)
		deadline := async.deadline_after(&r, 40 * time.Millisecond)
		config := dns_config(&s, []net.Endpoint{ep}, 20 * time.Millisecond)
		assert(
			async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .A_Only, config, dns_work(&s), deadline).status ==
			.Success,
		)
		copy_query := s.query
		testing.expect_value(t, async.close_dns(&copy_query).status, .Invalid_Config)
		e := async.begin_dns(
			&r,
			&other.task,
			&other.query,
			"test.invalid",
			443,
			.A_Only,
			dns_config(&other, []net.Endpoint{ep}, 20 * time.Millisecond),
			dns_work(&other),
			deadline,
		)
		testing.expect_value(t, e.cause.kind, .Capacity)
		async.wake(&r, &s.task)
		async.start(&r)
		async.wait_idle(&r)

		if mode == 1 {
			async.cancel(&r, &s.task)
		}

		if mode == 2 {
			testing.expect_value(t, async.close_dns(&s.query).status, .Cancelled)
		}

		dns_wait(&s)
		async.wait_idle(&r)

		if mode == 0 {
			testing.expect_value(t, s.status, .Timeout)
		}

		testing.expect_value(t, len(async.dns_results(&s.query)), 0)
		// The one slot is reclaimed even when scheduler cancellation omitted resume.
		other.query = {}
		e = async.begin_dns(
			&r,
			&other.task,
			&other.query,
			"test.invalid",
			443,
			.A_Only,
			dns_config(&other, []net.Endpoint{ep}, 20 * time.Millisecond),
			dns_work(&other),
			async.deadline_after(&r, time.Second),
		)
		testing.expect_value(t, e.status, .Success)
		async.close_dns(&other.query)
		net.close(peer)
		async.destroy(&r)
	}
}

@(test)
dns_two_queries_have_independent_owned_workspaces :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 2, io_capacity = 2}).kind == .None)
	defer if r.epoch != 0 {
		async.destroy(&r)
	}
	a, ap := udp_peer()
	defer net.close(a)
	b, bp := udp_peer()
	defer net.close(b)
	assert(net.set_option(a, .Receive_Timeout, 5 * time.Second) == nil)
	assert(net.set_option(b, .Receive_Timeout, 5 * time.Second) == nil)
	x, y: DNS_State
	dns_setup(&x, &r)
	dns_setup(&y, &r)

	for s, i in ([2]^DNS_State{&x, &y}) {
		ep := ap if i == 0 else bp
		config := dns_config(s, []net.Endpoint{ep})
		assert(
			async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .A_Only, config, dns_work(s), async.deadline_after(&r, 5 * time.Second)).status ==
			.Success,
		)
		async.wake(&r, &s.task)
	}

	async.start(&r)
	if !dns_answer_or_cleanup(t, &r, b) {
		return
	}
	if !dns_answer_or_cleanup(t, &r, a) {
		return
	}
	dns_wait(&x)
	dns_wait(&y)
	async.wait_idle(&r)
	testing.expect_value(t, x.status, .Success)
	testing.expect_value(t, y.status, .Success)
	x.results[0].port = 123
	testing.expect_value(t, y.results[0].port, 443)
}

@(test)
dns_both_families_reject_second_family_tc_without_partial_results :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer if r.epoch != 0 {
		async.destroy(&r)
	}
	peer, ep := udp_peer()
	defer net.close(peer)
	assert(net.set_option(peer, .Receive_Timeout, 5 * time.Second) == nil)
	s: DNS_State
	dns_setup(&s, &r)
	config := dns_config(&s, []net.Endpoint{ep})
	config.attempt_timeout = time.Second
	assert(
		async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .Both_A_First, config, dns_work(&s), async.deadline_after(&r, 5 * time.Second)).status ==
		.Success,
	)
	async.wake(&r, &s.task)
	async.start(&r)
	if !dns_answer_or_cleanup(t, &r, peer) {
		return
	}
	if !dns_answer_or_cleanup(t, &r, peer, 1) {
		return
	}
	dns_wait(&s)
	async.wait_idle(&r)
	testing.expect_value(t, s.status, .Truncated)
	testing.expect_value(t, len(async.dns_results(&s.query)), 0)
}

@(test)
dns_connect_numeric_same_deadline_and_no_application_writes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	listener, endpoint := connect_listener(net.IP4_Loopback)
	defer net.close(listener)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&r)
	State :: struct {
		dns:    DNS_State,
		dial:   async.DNS_Connect,
		stream: async.Socket,
		done:   int,
		error:  async.DNS_Error,
	}

	s: State
	dns_setup(&s.dns, &r)
	s.dns.task.data = &s
	s.dns.task.resume = proc(p: rawptr) -> async.Resume_Result {
		s := cast(^State)p
		original := context
		defer context = original
		context.allocator = mem.panic_allocator()
		context.temp_allocator = mem.panic_allocator()
		stream, result, error := async.finish_dns_connect(&s.dial)

		if result == .Done {
			s.stream = stream
			s.error = error
		}

		return result
	}

	s.dns.task.on_done = proc(p: rawptr) {
		intrinsics.atomic_store(&(cast(^State)p).done, 1)
	}

	assert(
		async.begin_dns(&r, &s.dns.task, &s.dns.query, "127.0.0.1", endpoint.port, .A_Only, {}, dns_work(&s.dns), async.deadline_after(&r, time.Second)).status ==
		.Success,
	)
	assert(async.begin_dns_connect(&s.dial, &s.dns.query).status == .Success)
	async.wake(&r, &s.dns.task)
	async.start(&r)
	peer, _, error := net.accept_tcp(listener)
	assert(error == nil)
	defer net.close(peer)
	start := time.tick_now()

	for intrinsics.atomic_load(&s.done) == 0 {
		assert(time.tick_since(start) < time.Second)
		thread.yield()
	}

	async.wait_idle(&r)
	testing.expect_value(t, s.error.status, .Success)
	assert(net.set_option(peer, .Receive_Timeout, time.Second) == nil)
	bytes: [1]u8
	n, cause := net.recv_tcp(peer, bytes[:])
	testing.expect_value(t, n, 0)
	testing.expect(t, cause == nil)
}

@(test)
dns_explicit_query_and_message_caps_fail_without_partial_results :: proc(t: ^testing.T) {
	for mode in 0 ..< 2 {
		r: async.Runtime
		assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
		defer if r.epoch != 0 {
			async.destroy(&r)
		}
		peer, ep := udp_peer()
		defer net.close(peer)
		assert(net.set_option(peer, .Receive_Timeout, 5 * time.Second) == nil)
		s: DNS_State
		dns_setup(&s, &r)
		config := dns_config(&s, []net.Endpoint{ep})
		family := async.DNS_Family.A_Only

		if mode == 0 {
			config.max_queries = 1
			family = .Both_A_First
		} else {
			config.max_messages = 1
		}

		assert(
			async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, family, config, dns_work(&s), async.deadline_after(&r, 5 * time.Second)).status ==
			.Success,
		)
		async.wake(&r, &s.task)
		async.start(&r)
		if !dns_answer_or_cleanup(t, &r, peer, 0 if mode == 0 else 2) {
			return
		}
		dns_wait(&s)
		async.wait_idle(&r)
		testing.expect_value(t, s.status, .Limit)
		testing.expect_value(t, len(async.dns_results(&s.query)), 0)
		async.destroy(&r)
	}
}

@(test)
dns_connect_fallback_absolute_budget_and_parked_abandonment :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)

	for mode in 0 ..< 3 {
		r: async.Runtime
		assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
		defer if r.epoch != 0 {
			async.destroy(&r)
		}
		reserved, reserve_error := net.create_socket(.IP4, .TCP)
		assert(reserve_error == nil)
		assert(net.bind(reserved, {net.IP4_Loopback, 0}) == nil)
		reserved_closed := false
		defer if !reserved_closed {
			net.close(reserved)
		}
		reserved_endpoint, bound_error := net.bound_endpoint(reserved)
		assert(bound_error == nil)
		listener, listen_error := net.listen_tcp({net.IP6_Loopback, reserved_endpoint.port})
		assert(listen_error == nil)
		defer net.close(listener)
		endpoint := net.Endpoint{net.IP6_Loopback, reserved_endpoint.port}
		peer, ep := udp_peer()
		defer net.close(peer)

		if mode == 0 {
			assert(net.set_option(peer, .Receive_Timeout, 5 * time.Second) == nil)
		}

		State :: struct {
			dns:   DNS_State,
			dial:  async.DNS_Connect,
			done:  int,
			error: async.DNS_Error,
		}

		s: State
		dns_setup(&s.dns, &r)
		s.dns.task.data = &s
		s.dns.task.resume = proc(p: rawptr) -> async.Resume_Result {
			s := cast(^State)p
			original := context
			defer context = original
			context.allocator = mem.panic_allocator()
			context.temp_allocator = mem.panic_allocator()
			_, result, error := async.finish_dns_connect(&s.dial)

			if result == .Done {
				s.error = error
			}

			return result
		}

		s.dns.task.on_done = proc(p: rawptr) {
			intrinsics.atomic_store(&(cast(^State)p).done, 1)
		}

		config := dns_config(&s.dns, []net.Endpoint{ep})
		config.attempt_timeout = time.Second
		host := "test.invalid" if mode == 0 || mode == 2 else "127.0.0.1"
		duration := 5 * time.Second if mode == 0 else time.Millisecond if mode == 1 else time.Second
		deadline := async.deadline_after(&r, duration)
		family := async.DNS_Family.Both_A_First if mode == 0 else .A_Only
		assert(
			async.begin_dns(&r, &s.dns.task, &s.dns.query, host, endpoint.port, family, config, dns_work(&s.dns), deadline).status ==
			.Success,
		)
		assert(async.begin_dns_connect(&s.dial, &s.dns.query).status == .Success)

		if mode == 1 {
			time.sleep(3 * time.Millisecond)
		}

		async.wake(&r, &s.dns.task)
		async.start(&r)

		if mode == 0 {
			for family_index in 0 ..< 2 {
				packet: [512]u8
				n, from, error := net.recv_udp(peer, packet[:])

				if error != nil || n < 17 {
					if !dns_peer_result(t, &r, {kind = .Receive, receive = error, count = n}) {
						return
					}
				}

				if family_index == 1 {
					net.close(reserved)
					reserved_closed = true
				}

				packet[2] = 0x81
				packet[3] = 0x80
				packet[6] = 0
				packet[7] = 1
				at := n
				packet[at] = 0xc0
				packet[at + 1] = 12
				packet[at + 2] = 0
				packet[at + 3] = 1 if family_index == 0 else 28
				packet[at + 4] = 0
				packet[at + 5] = 1

				for i in at + 6 ..< at + 11 {
					packet[i] = 0
				}

				size := 4 if family_index == 0 else 16
				packet[at + 11] = u8(size)

				if family_index == 0 {
					packet[at + 12] = 127
					packet[at + 15] = 1
				} else {
					packet[at + 27] = 1
				}

				_, send_error := net.send_udp(peer, packet[:at + 12 + size], from)

				if send_error != nil {
					if !dns_peer_result(t, &r, {kind = .Send, send = send_error}) {
						return
					}
				}
			}
		}

		if mode == 2 {
			async.wait_idle(&r)
			testing.expect_value(t, async.close_dns_connect(&s.dial).status, .Cancelled)
		}

		start := time.tick_now()
		for intrinsics.atomic_load(&s.done) == 0 {assert(time.tick_since(start) < 2 * time.Second); thread.yield()}
		async.wait_idle(&r)
		expected := async.DNS_Status.Success if mode == 0 else .Timeout if mode == 1 else .Cancelled
		testing.expect_value(t, s.error.status, expected)

		if mode == 0 && s.error.status == .Success {
			accepted, _, error := net.accept_tcp(listener)
			assert(error == nil)
			net.close(accepted)
		}

		async.destroy(&r)
	}
}

@(test)
dns_cname_followup_consumes_fresh_id_and_copies_nameservers :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer if r.epoch != 0 {
		async.destroy(&r)
	}
	peer, ep := udp_peer()
	defer net.close(peer)
	assert(net.set_option(peer, .Receive_Timeout, 5 * time.Second) == nil)
	s: DNS_State
	dns_setup(&s, &r)
	servers := [1]net.Endpoint{ep}
	config := dns_config(&s, servers[:])
	config.attempt_timeout = time.Second
	assert(
		async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .A_Only, config, dns_work(&s), async.deadline_after(&r, 5 * time.Second)).status ==
		.Success,
	)
	servers[0] = {}
	async.wake(&r, &s.task)
	async.start(&r)
	packet: [512]u8
	n, from, error := net.recv_udp(peer, packet[:])

	if error != nil || n < 17 {
		if !dns_peer_result(t, &r, {kind = .Receive, receive = error, count = n}) {
			return
		}
	}

	packet[2] = 0x81
	packet[3] = 0x80
	packet[6] = 0
	packet[7] = 1
	packet[n] = 0xc0
	packet[n + 1] = 12
	packet[n + 2] = 0
	packet[n + 3] = 5
	packet[n + 4] = 0
	packet[n + 5] = 1

	for i in n + 6 ..< n + 11 {
		packet[i] = 0
	}

	packet[n + 11] = 7
	packet[n + 12] = 5
	alias := "alias"
	copy(packet[n + 13:n + 18], transmute([]u8)alias)
	packet[n + 18] = 0
	_, send_error := net.send_udp(peer, packet[:n + 19], from)

	if send_error != nil {
		if !dns_peer_result(t, &r, {kind = .Send, send = send_error}) {
			return
		}
	}

	if !dns_answer_or_cleanup(t, &r, peer) {
		return
	}
	dns_wait(&s)
	async.wait_idle(&r)
	testing.expect_value(t, s.status, .Success)
	testing.expect_value(t, s.query._sent, 2)
	testing.expect_value(t, s.query._id, u16(2))
	testing.expect_value(t, s.count, 1)
}

// 0.0.0.1 cannot be sent to: the kernel refuses the datagram at once.
DNS_UNREACHABLE :: net.Endpoint{net.IP4_Address{0, 0, 0, 1}, 53}

@(test)
dns_unreachable_nameserver_fails_over_to_the_next_one :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer if r.epoch != 0 {
		async.destroy(&r)
	}
	peer, ep := udp_peer()
	defer net.close(peer)
	assert(net.set_option(peer, .Receive_Timeout, 5 * time.Second) == nil)
	s: DNS_State
	dns_setup(&s, &r)
	config := dns_config(&s, []net.Endpoint{DNS_UNREACHABLE, ep})
	e := async.begin_dns(
		&r,
		&s.task,
		&s.query,
		"test.invalid",
		443,
		.A_Only,
		config,
		dns_work(&s),
		async.deadline_after(&r, 5 * time.Second),
	)
	assert(e.status == .Success)
	async.wake(&r, &s.task)
	async.start(&r)
	if !dns_answer_or_cleanup(t, &r, peer) {
		return
	}
	dns_wait(&s)
	async.wait_idle(&r)
	testing.expect_value(t, s.status, async.DNS_Status.Success)
	testing.expect_value(t, s.count, 1)
	async.destroy(&r)
}

@(test)
dns_reports_the_network_failure_when_every_nameserver_is_unreachable :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer if r.epoch != 0 {
		async.destroy(&r)
	}
	s: DNS_State
	dns_setup(&s, &r)
	config := dns_config(&s, []net.Endpoint{DNS_UNREACHABLE, DNS_UNREACHABLE})
	config.rounds = 2
	e := async.begin_dns(
		&r,
		&s.task,
		&s.query,
		"test.invalid",
		443,
		.A_Only,
		config,
		dns_work(&s),
		async.deadline_after(&r, 5 * time.Second),
	)
	assert(e.status == .Success)
	async.wake(&r, &s.task)
	async.start(&r)
	dns_wait(&s)
	async.wait_idle(&r)

	// Two servers, two rounds: each was tried before the lookup gave up.
	testing.expect_value(t, s.status, async.DNS_Status.Network)
	testing.expect_value(t, s.count, 0)
	testing.expect_value(t, s.query._sent, 4)
	async.destroy(&r)
}

@(test)
dns_host_with_a_port_or_a_short_numeric_form_is_not_an_address :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&r)
	s: DNS_State
	dns_setup(&s, &r)

	// Without nameservers only a literal can succeed; nothing here may be
	// taken for 127.0.0.1:443 or 100.0.0.100:443.
	for host in ([]string{"127.0.0.1:9999", "[::1]:9999", "100.100", "10.10.10", "1.2.3.4."}) {
		e := async.begin_dns(&r, &s.task, &s.query, host, 443, .Both_A_First, {}, dns_work(&s), async.deadline_after(&r, time.Second))
		testing.expectf(t, e.status == .Invalid_Config, "%q: %v", host, e.status)
		testing.expect_value(t, len(async.dns_results(&s.query)), 0)
	}

	e := async.begin_dns(&r, &s.task, &s.query, "127.0.0.1", 443, .Both_A_First, {}, dns_work(&s), async.deadline_after(&r, time.Second))
	testing.expect_value(t, e.status, async.DNS_Status.Success)
	testing.expect_value(t, len(async.dns_results(&s.query)), 1)
}
