#+build darwin, linux
package async_test

import async ".."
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
			s := cast(^DNS_State)p; s.calls += 1
			original := context; defer context = original
			context.allocator = mem.panic_allocator()
			context.temp_allocator = mem.panic_allocator()
			state, error := async.finish_dns(&s.query)
			if state == .Done {
				s.status = error.status; s.count = len(async.dns_results(&s.query))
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
dns_config :: proc(s: ^DNS_State, servers: []net.Endpoint) -> async.DNS_Config {
	return {
		nameservers = servers,
		ids = s.ids[:],
		max_queries = 8,
		rounds = 1,
		attempt_timeout = 20 * time.Millisecond,
		max_messages = 16,
	}
}
dns_wait :: proc(s: ^DNS_State) {
	start := time.tick_now()
	for intrinsics.atomic_load(&s.done) ==
	    0 {assert(time.tick_since(start) < 2 * time.Second); thread.yield()}
}
dns_answer :: proc(peer: net.UDP_Socket, mode: int = 0) {
	packet: [1024]u8; n, from, error := net.recv_udp(peer, packet[:])
	assert(error == nil && n >= 17)
	packet[2] = 0x81; packet[3] = 0x80; packet[6] = 0; packet[7] = 1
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
	packet[at] = 0xc0; packet[at + 1] = 12; packet[at + 2] = 0; packet[at + 3] = 1
	packet[at + 4] = 0; packet[at + 5] = 1
	packet[at + 6] = 0; packet[at + 7] = 0; packet[at + 8] = 0; packet[at + 9] = 0
	packet[at + 10] = 0; packet[at + 11] = 4
	packet[at + 12] = 127; packet[at + 13] = 0; packet[at + 14] = 0; packet[at + 15] = 42
	if mode == 5 {
		spoof, _ := udp_peer(); _, se := net.send_udp(spoof, packet[:at + 16], from)
		assert(se == nil); net.close(spoof)
	}
	size := at + 16
	if mode == 4 {
		size = 700
	}
	_, se := net.send_udp(peer, packet[:size], from); assert(se == nil)
	if mode == 2 || mode == 3 {
		packet[0] = 1; packet[1] = 0 // restore little test ID below
		packet[0] = 0; packet[1] = 1; packet[13] = 't'
		_, se = net.send_udp(peer, packet[:at + 16], from); assert(se == nil)
	}
}

@(test)
dns_numeric_path_capacity_and_overlap :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	defer async.destroy(&r)
	s: DNS_State; dns_setup(&s, &r)
	deadline := async.deadline_after(&r, time.Second)
	e := async.begin_dns(
		&r,
		&s.task,
		&s.query,
		"127.0.0.1",
		443,
		.A_Only,
		{},
		dns_work(&s),
		deadline,
	)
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
	testing.expect_value(t, e.status, .Network); testing.expect_value(t, e.cause.kind, .Capacity)
	work := dns_work(&s); work.rx = work.tx
	e = async.begin_dns(&r, &s.task, &s.query, "127.0.0.1", 443, .A_Only, {}, work, deadline)
	testing.expect_value(t, e.status, .Invalid_Config)
	e = async.begin_dns(
		&r,
		&s.task,
		&s.query,
		"127.0.0.1",
		65536,
		.A_Only,
		{},
		dns_work(&s),
		deadline,
	)
	testing.expect_value(t, e.status, .Invalid_Config)
}

@(test)
dns_loopback_success_tc_wrong_id_question_and_whole_query_visibility :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	for mode in 0 ..< 6 {
		r: async.Runtime
		assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}).kind == .None)
		peer, ep := udp_peer()
		s: DNS_State; dns_setup(&s, &r)
		e := async.begin_dns(
			&r,
			&s.task,
			&s.query,
			"test.invalid",
			443,
			.A_Only,
			dns_config(&s, []net.Endpoint{ep}),
			dns_work(&s),
			async.deadline_after(&r, time.Second),
		)
		assert(e.status == .Success); assert(len(async.dns_results(&s.query)) == 0)
		async.wake(&r, &s.task); async.start(&r)
		dns_answer(peer, mode); dns_wait(&s); async.wait_idle(&r)
		if mode == 1 || mode == 4 {
			testing.expect_value(t, s.status, .Truncated); testing.expect_value(t, s.count, 0)
		} else {
			testing.expect_value(t, s.status, .Success); testing.expect_value(t, s.count, 1)
		}
		testing.expect_value(t, async.close_dns(&s.query).status, s.status)
		net.close(peer); async.destroy(&r)
	}
}

@(test)
dns_silence_deadline_cancel_capacity_and_stale_copy :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	for mode in 0 ..< 3 {
		r: async.Runtime
		assert(async.init(&r, {workers = 1, task_capacity = 2, io_capacity = 1}).kind == .None)
		peer, ep := udp_peer()
		s, other: DNS_State; dns_setup(&s, &r); dns_setup(&other, &r)
		deadline := async.deadline_after(&r, 40 * time.Millisecond)
		config := dns_config(&s, []net.Endpoint{ep})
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
			dns_config(&other, []net.Endpoint{ep}),
			dns_work(&other),
			deadline,
		)
		testing.expect_value(t, e.cause.kind, .Capacity)
		async.wake(&r, &s.task); async.start(&r); async.wait_idle(&r)
		if mode == 1 {
			async.cancel(&r, &s.task)
		}
		if mode == 2 {
			testing.expect_value(t, async.close_dns(&s.query).status, .Cancelled)
		}
		dns_wait(&s); async.wait_idle(&r)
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
			dns_config(&other, []net.Endpoint{ep}),
			dns_work(&other),
			async.deadline_after(&r, time.Second),
		)
		testing.expect_value(t, e.status, .Success); async.close_dns(&other.query)
		net.close(peer); async.destroy(&r)
	}
}

@(test)
dns_two_queries_have_independent_owned_workspaces :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 2, io_capacity = 2}).kind == .None)
	defer async.destroy(&r)
	a, ap := udp_peer(); defer net.close(a); b, bp := udp_peer(); defer net.close(b)
	x, y: DNS_State; dns_setup(&x, &r); dns_setup(&y, &r)
	for s, i in ([2]^DNS_State{&x, &y}) {
		ep := ap if i == 0 else bp
		assert(
			async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .A_Only, dns_config(s, []net.Endpoint{ep}), dns_work(s), async.deadline_after(&r, time.Second)).status ==
			.Success,
		)
		async.wake(&r, &s.task)
	}
	async.start(&r); dns_answer(b); dns_answer(a); dns_wait(&x); dns_wait(&y); async.wait_idle(&r)
	testing.expect_value(t, x.status, .Success); testing.expect_value(t, y.status, .Success)
	x.results[0].port = 123
	testing.expect_value(t, y.results[0].port, 443)
}

@(test)
dns_both_families_reject_second_family_tc_without_partial_results :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&r)
	peer, ep := udp_peer(); defer net.close(peer)
	s: DNS_State; dns_setup(&s, &r)
	config := dns_config(&s, []net.Endpoint{ep}); config.attempt_timeout = time.Second
	assert(
		async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .Both_A_First, config, dns_work(&s), async.deadline_after(&r, time.Second)).status ==
		.Success,
	)
	async.wake(&r, &s.task); async.start(&r)
	dns_answer(peer); dns_answer(peer, 1); dns_wait(&s); async.wait_idle(&r)
	testing.expect_value(t, s.status, .Truncated)
	testing.expect_value(t, len(async.dns_results(&s.query)), 0)
}

@(test)
dns_connect_numeric_same_deadline_and_no_application_writes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	listener, endpoint := connect_listener(net.IP4_Loopback); defer net.close(listener)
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
	s: State; dns_setup(&s.dns, &r)
	s.dns.task.data = &s
	s.dns.task.resume = proc(p: rawptr) -> async.Resume_Result {
		s := cast(^State)p
		original := context; defer context = original
		context.allocator = mem.panic_allocator(); context.temp_allocator = mem.panic_allocator()
		stream, result, error := async.finish_dns_connect(&s.dial)
		if result == .Done {
			s.stream = stream; s.error = error
		}
		return result
	}
	s.dns.task.on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)}
	assert(
		async.begin_dns(&r, &s.dns.task, &s.dns.query, "127.0.0.1", endpoint.port, .A_Only, {}, dns_work(&s.dns), async.deadline_after(&r, time.Second)).status ==
		.Success,
	)
	assert(async.begin_dns_connect(&s.dial, &s.dns.query).status == .Success)
	async.wake(&r, &s.dns.task); async.start(&r)
	peer, _, error := net.accept_tcp(listener); assert(error == nil); defer net.close(peer)
	start := time.tick_now()
	for intrinsics.atomic_load(&s.done) == 0 {
		assert(time.tick_since(start) < time.Second); thread.yield()
	}
	async.wait_idle(&r); testing.expect_value(t, s.error.status, .Success)
	assert(net.set_option(peer, .Receive_Timeout, time.Second) == nil)
	bytes: [1]u8; n, cause := net.recv_tcp(peer, bytes[:]); testing.expect_value(t, n, 0)
	testing.expect(t, cause == nil)
}

@(test)
dns_explicit_query_and_message_caps_fail_without_partial_results :: proc(t: ^testing.T) {
	for mode in 0 ..< 2 {
		r: async.Runtime
		assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
		peer, ep := udp_peer()
		s: DNS_State; dns_setup(&s, &r)
		config := dns_config(&s, []net.Endpoint{ep})
		family := async.DNS_Family.A_Only
		if mode == 0 {
			config.max_queries = 1; family = .Both_A_First
		} else {
			config.max_messages = 1
		}
		assert(
			async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, family, config, dns_work(&s), async.deadline_after(&r, time.Second)).status ==
			.Success,
		)
		async.wake(&r, &s.task); async.start(&r)
		dns_answer(peer, 0 if mode == 0 else 2)
		dns_wait(&s); async.wait_idle(&r)
		testing.expect_value(t, s.status, .Limit)
		testing.expect_value(t, len(async.dns_results(&s.query)), 0)
		net.close(peer); async.destroy(&r)
	}
}

@(test)
dns_connect_fallback_absolute_budget_and_parked_abandonment :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	for mode in 0 ..< 3 {
		r: async.Runtime
		assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
		reserved, reserve_error := net.create_socket(.IP4, .TCP); assert(reserve_error == nil)
		assert(net.bind(reserved, {net.IP4_Loopback, 0}) == nil)
		reserved_closed := false
		reserved_endpoint, bound_error := net.bound_endpoint(reserved); assert(bound_error == nil)
		listener, listen_error := net.listen_tcp({net.IP6_Loopback, reserved_endpoint.port})
		assert(listen_error == nil)
		endpoint := net.Endpoint{net.IP6_Loopback, reserved_endpoint.port}
		peer, ep := udp_peer()
		State :: struct {
			dns:   DNS_State,
			dial:  async.DNS_Connect,
			done:  int,
			error: async.DNS_Error,
		}
		s: State; dns_setup(&s.dns, &r)
		s.dns.task.data = &s
		s.dns.task.resume = proc(p: rawptr) -> async.Resume_Result {
			s := cast(^State)p
			original := context; defer context = original
			context.allocator = mem.panic_allocator()
			context.temp_allocator = mem.panic_allocator()
			_, result, error := async.finish_dns_connect(&s.dial)
			if result == .Done {
				s.error = error
			}
			return result
		}
		s.dns.task.on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)}
		config := dns_config(&s.dns, []net.Endpoint{ep}); config.attempt_timeout = time.Second
		host := "test.invalid" if mode == 0 || mode == 2 else "127.0.0.1"
		deadline := async.deadline_after(&r, time.Second if mode != 1 else time.Millisecond)
		family := async.DNS_Family.Both_A_First if mode == 0 else .A_Only
		assert(
			async.begin_dns(&r, &s.dns.task, &s.dns.query, host, endpoint.port, family, config, dns_work(&s.dns), deadline).status ==
			.Success,
		)
		assert(async.begin_dns_connect(&s.dial, &s.dns.query).status == .Success)
		if mode == 1 {
			time.sleep(3 * time.Millisecond)
		}
		async.wake(&r, &s.dns.task); async.start(&r)
		if mode == 0 {
			for family_index in 0 ..< 2 {
				packet: [512]u8
				n, from, error := net.recv_udp(peer, packet[:]); assert(error == nil)
				if family_index == 1 {
					net.close(reserved); reserved_closed = true
				}
				packet[2] = 0x81; packet[3] = 0x80; packet[6] = 0; packet[7] = 1
				at := n; packet[at] = 0xc0; packet[at + 1] = 12
				packet[at + 2] = 0; packet[at + 3] = 1 if family_index == 0 else 28
				packet[at + 4] = 0; packet[at + 5] = 1
				for i in at + 6 ..< at + 11 {packet[i] = 0}
				size := 4 if family_index == 0 else 16; packet[at + 11] = u8(size)
				if family_index == 0 {
					packet[at + 12] = 127; packet[at + 15] = 1
				} else {
					packet[at + 27] = 1
				}
				_, send_error := net.send_udp(peer, packet[:at + 12 + size], from)
				assert(send_error == nil)
			}
		}
		if mode == 2 {
			async.wait_idle(&r)
			testing.expect_value(t, async.close_dns_connect(&s.dial).status, .Cancelled)
		}
		start := time.tick_now()
		for intrinsics.atomic_load(&s.done) ==
		    0 {assert(time.tick_since(start) < 2 * time.Second); thread.yield()}
		async.wait_idle(&r)
		expected :=
			async.DNS_Status.Success if mode == 0 else .Timeout if mode == 1 else .Cancelled
		testing.expect_value(t, s.error.status, expected)
		if mode == 0 && s.error.status == .Success {
			accepted, _, error := net.accept_tcp(listener); assert(error == nil)
			net.close(accepted)
		}
		net.close(peer); net.close(listener); if !reserved_closed {
			net.close(reserved)
		}; async.destroy(&r)
	}
}

@(test)
dns_cname_followup_consumes_fresh_id_and_copies_nameservers :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&r)
	peer, ep := udp_peer(); defer net.close(peer)
	s: DNS_State; dns_setup(&s, &r)
	servers := [1]net.Endpoint{ep}
	config := dns_config(&s, servers[:]); config.attempt_timeout = time.Second
	assert(
		async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .A_Only, config, dns_work(&s), async.deadline_after(&r, time.Second)).status ==
		.Success,
	)
	servers[0] = {}
	async.wake(&r, &s.task); async.start(&r)
	packet: [512]u8
	n, from, error := net.recv_udp(peer, packet[:]); assert(error == nil)
	packet[2] = 0x81; packet[3] = 0x80; packet[6] = 0; packet[7] = 1
	packet[n] = 0xc0; packet[n + 1] = 12; packet[n + 2] = 0; packet[n + 3] = 5; packet[n + 4] = 0
	packet[n + 5] = 1
	for i in n + 6 ..< n + 11 {packet[i] = 0}
	packet[n + 11] = 7; packet[n + 12] = 5
	alias := "alias"; copy(packet[n + 13:n + 18], transmute([]u8)alias); packet[n + 18] = 0
	_, send_error := net.send_udp(peer, packet[:n + 19], from); assert(send_error == nil)
	dns_answer(peer)
	dns_wait(&s); async.wait_idle(&r)
	testing.expect_value(t, s.status, .Success)
	testing.expect_value(t, s.query._sent, 2)
	testing.expect_value(t, s.query._id, u16(2))
	testing.expect_value(t, s.count, 1)
}
