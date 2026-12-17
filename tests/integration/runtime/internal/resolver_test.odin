package async_runtime

import "base:intrinsics"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

DNS_Test_State :: struct {
	q:       DNS_Query,
	tx:      [512]u8,
	rx:      [4096]u8,
	aliases: [9]DNS_Name,
	results: [8]net.Endpoint,
	ids:     [4]u16,
}

@(test)
dns_socket_generations_close_exactly_once_without_heap :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
		defer destroy(&r)
		task := Task {
			resume = proc(_: rawptr) -> Resume_Result {return .Done},
		}

		assert(register(&r, &task) == nil)
		silent, silent_ok := dns_fake_open()
		if !silent_ok {
			testing.fail_now(t, "no silent nameserver")
		}
		defer net.close(silent.socket)
		s: DNS_Test_State
		config := DNS_Config {
			nameservers     = []net.Endpoint{silent.endpoint},
			ids             = s.ids[:],
			max_queries     = 4,
			rounds          = 1,
			attempt_timeout = time.Second,
			max_messages    = 4,
		}

		work := DNS_Workspace{s.tx[:], s.rx[:], s.aliases[:], s.results[:]}

		for _ in 0 ..< 32 {
			original := context
			context.allocator = mem.panic_allocator()
			context.temp_allocator = mem.panic_allocator()
			e := begin_dns(
				&r,
				&task,
				&s.q,
				"test.invalid",
				443,
				.A_Only,
				config,
				work,
				deadline_after(&r, time.Second),
			)
			assert(e.status == .Success)
			slot, _, error := lookup_socket_locked(s.q._lanes[0]._socket._socket)
			assert(error == nil)
			fd := slot.socket
			bound, bound_error := net.bound_endpoint(fd)
			assert(bound_error == nil && bound.port != 0)
			old := s.q._lanes[0]._socket
			assert(close_dns(&s.q).status == .Cancelled)
			assert(close(old) == .Handle_Closed)
			context = original
			reused, cause := net.bound_endpoint(fd)
			testing.expect(t, cause != nil || reused != bound)
			testing.expect_value(t, r.reactors[0].free_count, 1)
			testing.expect_value(t, r.reactors[0].deadline_waiters, 0)
		}
	}
}

@(test)
dns_open_failure_that_is_not_the_servers_ends_the_query :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
		defer destroy(&r)
		task := Task {
			resume = proc(_: rawptr) -> Resume_Result {return .Done},
		}

		assert(register(&r, &task) == nil)
		silent, silent_ok := dns_fake_open()
		other, other_ok := dns_fake_open()
		if !silent_ok || !other_ok {
			testing.fail_now(t, "no silent nameservers")
		}
		defer net.close(silent.socket)
		defer net.close(other.socket)
		s: DNS_Test_State
		config := DNS_Config {
			nameservers     = []net.Endpoint{silent.endpoint, other.endpoint},
			ids             = s.ids[:],
			max_queries     = 4,
			rounds          = 1,
			attempt_timeout = time.Second,
			max_messages    = 4,
		}
		work := DNS_Workspace{s.tx[:], s.rx[:], s.aliases[:], s.results[:]}

		r.reactors[0].enabled = false
		e := begin_dns(&r, &task, &s.q, "test.invalid", 443, .A_Only, config, work, deadline_after(&r, time.Second))
		r.reactors[0].enabled = true
		testing.expect_value(t, e.status, DNS_Status.Network)
		testing.expect_value(t, e.cause, Error(General_Error.Unsupported_Operation))
		testing.expect(t, s.q._phase == .Done)
		testing.expect_value(t, s.q._error.status, DNS_Status.Network)
		testing.expect_value(t, r.reactors[0].free_count, 1)

		again := begin_dns(&r, &task, &s.q, "test.invalid", 443, .A_Only, config, work, deadline_after(&r, time.Second))
		testing.expect_value(t, again.status, DNS_Status.Success)
		testing.expect_value(t, close_dns(&s.q).status, DNS_Status.Cancelled)
	}
}

@(test)
dns_no_slot_after_one_family_resolved_ends_that_family_alone :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
		defer destroy(&r)
		task := Task {
			resume = proc(_: rawptr) -> Resume_Result {return .Done},
		}

		assert(register(&r, &task) == nil)
		silent, silent_ok := dns_fake_open()
		if !silent_ok {
			testing.fail_now(t, "no silent nameserver")
		}
		defer net.close(silent.socket)
		s: DNS_Test_State
		config := DNS_Config {
			nameservers     = []net.Endpoint{silent.endpoint},
			ids             = s.ids[:],
			max_queries     = 4,
			rounds          = 1,
			attempt_timeout = time.Second,
			max_messages    = 4,
		}
		work := DNS_Workspace{s.tx[:], s.rx[:], s.aliases[:], s.results[:]}
		e := begin_dns(&r, &task, &s.q, "test.invalid", 443, .Both_A_First, config, work, deadline_after(&r, time.Second))
		testing.expect_value(t, e.status, DNS_Status.Success)
		testing.expect(t, s.q._lanes[0]._phase == .Sending)
		testing.expect(t, s.q._lanes[1]._phase == .Empty)
		testing.expect_value(t, r.reactors[0].free_count, 0)
		s.results[0] = {DNS_Fake_V4, 443}
		s.q._count = 1
		s.q._lanes[0]._first, s.q._lanes[0]._count = 0, 1
		dns_lane_end(&s.q, 0, {})
		testing.expect_value(t, r.reactors[0].free_count, 1)
		taken, bind_error := bind_udp(&r, &task, {net.IP4_Loopback, 0})
		testing.expect_value(t, bind_error, nil)
		defer _ = close(taken)
		testing.expect_value(t, r.reactors[0].free_count, 0)
		testing.expect(t, dns_lane_step(&s.q, 1))
		testing.expect(t, s.q._lanes[1]._phase == .Done)
		testing.expect_value(t, s.q._lanes[1]._error.status, DNS_Status.Network)
		testing.expect_value(t, s.q._lanes[1]._error.cause, Error(General_Error.Capacity))
		testing.expect(t, dns_settle(&s.q))
		testing.expect_value(t, s.q._error.status, DNS_Status.Success)
		results := dns_results(&s.q)
		testing.expect_value(t, len(results), 1)
		if len(results) == 1 {
			testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V4, 443})
		}
	}
}

DNS_Fake :: struct {
	socket:   net.UDP_Socket,
	endpoint: net.Endpoint,
}
DNS_Fake_Question :: struct {
	packet: [512]u8,
	size:   int,
	from:   net.Endpoint,
	type:   int,
}
DNS_Fake_V4 :: net.IP4_Address{127, 0, 0, 42}
DNS_Fake_V6 :: net.IP6_Address{0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42}

dns_fake_open :: proc() -> (f: DNS_Fake, ok: bool) {
	socket, error := net.make_unbound_udp_socket(.IP4)
	if error != nil {
		return
	}
	if net.bind(socket, {net.IP4_Loopback, 0}) != nil || net.set_option(socket, .Receive_Timeout, 3 * time.Second) != nil {
		net.close(socket)
		return
	}
	endpoint, bound := net.bound_endpoint(socket)
	if bound != nil {
		net.close(socket)
		return
	}

	return {socket, endpoint}, true
}

dns_fake_receive :: proc(f: ^DNS_Fake, q: ^DNS_Fake_Question) -> bool {
	n, from, error := net.recv_udp(f.socket, q.packet[:])
	if error != nil || n < 17 {
		return false
	}
	at := 12
	for at < n && q.packet[at] != 0 {
		at += int(q.packet[at]) + 1
	}
	if at + 5 > n {
		return false
	}
	q.size = at + 5
	q.from = from
	q.type = dns_u16(q.packet[:], at + 1)

	return true
}

dns_fake_answer :: proc(f: ^DNS_Fake, q: ^DNS_Fake_Question, rcode: int, address: bool, flags := 0x8180) -> bool {
	_, error := net.send_udp(f.socket, dns_fake_message(q, rcode, address, flags), q.from)

	return error == nil
}

dns_fake_message :: proc(q: ^DNS_Fake_Question, rcode: int, address: bool, flags := 0x8180) -> []u8 {
	p := q.packet[:]
	dns_put16(p, 2, flags | rcode)
	dns_put16(p, 6, 1 if address else 0)
	at := q.size

	if address {
		size := 4 if q.type == 1 else 16
		p[at], p[at + 1] = 0xc0, 12
		dns_put16(p, at + 2, q.type)
		dns_put16(p, at + 4, 1)
		for i in at + 6 ..< at + 10 {
			p[i] = 0
		}
		dns_put16(p, at + 10, size)
		if q.type == 1 {
			v4 := DNS_Fake_V4
			copy(p[at + 12:], v4[:])
		} else {
			v6 := DNS_Fake_V6
			copy(p[at + 12:], mem.slice_to_bytes(v6[:]))
		}
		at += 12 + size
	}

	return p[:at]
}

dns_fake_tcp_listen :: proc(f: ^DNS_Fake) -> (net.TCP_Socket, bool) {
	socket, error := net.listen_tcp(f.endpoint)
	if error != nil {
		return {}, false
	}
	if net.set_blocking(socket, false) != nil {
		net.close(socket)
		return {}, false
	}

	return socket, true
}

dns_fake_tcp_accept :: proc(listener: net.TCP_Socket, q: ^DNS_Fake_Question) -> (client: net.TCP_Socket, ok: bool) {
	start := time.tick_now()
	for {
		accepted, _, error := net.accept_tcp(listener)
		if error == nil {
			client = accepted
			break
		}
		if error != .Would_Block || time.tick_since(start) > 3 * time.Second {
			return
		}
		time.sleep(time.Millisecond)
	}
	if net.set_blocking(client, true) != nil || net.set_option(client, .Receive_Timeout, 3 * time.Second) != nil {
		net.close(client)
		return
	}
	length: [2]u8
	have, size := 0, 0
	for have < 2 + size {
		dst := length[have:] if have < 2 else q.packet[have - 2:size]
		n, error := net.recv_tcp(client, dst)
		if error != nil || n == 0 {
			net.close(client)
			return
		}
		have += n
		if have == 2 {
			size = dns_u16(length[:], 0)
			if size < 17 || size > len(q.packet) {
				net.close(client)
				return
			}
		}
	}
	at := 12
	for at < size && q.packet[at] != 0 {
		at += int(q.packet[at]) + 1
	}
	if at + 5 > size {
		net.close(client)
		return
	}
	q.size = at + 5
	q.type = dns_u16(q.packet[:], at + 1)

	return client, true
}

DNS_Run :: struct {
	using state: DNS_Test_State,
	runtime:     Runtime,
	task:        Task,
	fake:        DNS_Fake,
	listener:    net.TCP_Socket,
	listening:   bool,
	status:      DNS_Status,
	finished:    time.Tick,
	done:        int,
}

dns_run_begin :: proc(
	s: ^DNS_Run,
	family: DNS_Family,
	attempt: time.Duration,
	delay: time.Duration = 0,
	next: ^DNS_Fake = nil,
	tcp := false,
) -> bool {
	for _ in 0 ..< 64 {
		fake, ok := dns_fake_open()
		if !ok {
			return false
		}
		if !tcp {
			s.fake = fake
			break
		}
		s.listener, s.listening = dns_fake_tcp_listen(&fake)
		if s.listening {
			s.fake = fake
			break
		}
		net.close(fake.socket)
	}
	if s.fake == {} {
		return false
	}
	assert(init(&s.runtime, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
	s.ids = {1, 2, 3, 4}
	s.task = Task {
		data = s,
		resume = proc(p: rawptr) -> Resume_Result {
			s := cast(^DNS_Run)p
			state, error := finish_dns(&s.q)
			if state == .Done {
				s.status = error.status
				s.finished = time.tick_now()
			}

			return state
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^DNS_Run)p).done, 1)},
	}
	assert(register(&s.runtime, &s.task) == nil)
	servers := [2]net.Endpoint{s.fake.endpoint, {}}
	count := 1
	if next != nil {
		servers[1] = next.endpoint
		count = 2
	}
	config := DNS_Config {
		nameservers      = servers[:count],
		ids              = s.ids[:],
		max_queries      = 4,
		rounds           = 1,
		attempt_timeout  = attempt,
		max_messages     = 8,
		resolution_delay = delay,
	}
	work := DNS_Workspace{s.tx[:], s.rx[:], s.aliases[:], s.results[:]}
	e := begin_dns(&s.runtime, &s.task, &s.q, "test.invalid", 443, family, config, work, deadline_after(&s.runtime, time.Hour))
	assert(e.status == .Success)
	wake(&s.runtime, &s.task)
	start(&s.runtime)

	return true
}

dns_run_questions :: proc(s: ^DNS_Run, a, aaaa: ^DNS_Fake_Question) -> bool {
	first, second: DNS_Fake_Question
	if !dns_fake_receive(&s.fake, &first) || !dns_fake_receive(&s.fake, &second) {
		return false
	}
	if first.type == second.type || (first.type != 1 && first.type != 28) || (second.type != 1 && second.type != 28) {
		return false
	}
	a^, aaaa^ = first, second
	if first.type == 28 {
		a^, aaaa^ = second, first
	}

	return true
}

dns_run_wait :: proc(s: ^DNS_Run) {
	start := time.tick_now()
	for intrinsics.atomic_load(&s.done) == 0 && time.tick_since(start) < 60 * time.Second {
		thread.yield()
	}
	wait_idle(&s.runtime)
}

dns_run_end :: proc(t: ^testing.T, s: ^DNS_Run, ok: bool) {
	if !ok {
		testing.expect(t, false, "the fake nameserver did not get both questions")
	} else {
		testing.expect_value(t, intrinsics.atomic_load(&s.done), 1)
		testing.expect_value(t, s.runtime.reactors[0].free_count, 2)
		testing.expect_value(t, s.runtime.reactors[0].deadline_waiters, 0)
	}
	destroy(&s.runtime)
	net.close(s.fake.socket)
	if s.listening {
		net.close(s.listener)
	}
}

dns_run_results :: proc(s: ^DNS_Run) -> []net.Endpoint {
	return dns_results(&s.q)
}

dns_run_lane :: proc(s: ^DNS_Run, type: int) -> ^DNS_Lane {
	for &l in s.q._lanes {
		if l._type == type {
			return &l
		}
	}
	panic("no lane asks that type")
}

dns_run_wait_receiving :: proc(s: ^DNS_Run, type, at: int) -> bool {
	l := dns_run_lane(s, type)
	began := time.tick_now()
	for time.tick_since(began) < 30 * time.Second {
		if intrinsics.atomic_load(&l._phase) == .Receiving && intrinsics.atomic_load(&l._tcp_at) >= at {
			return true
		}
		time.sleep(time.Millisecond)
	}

	return false
}

dns_run_wait_answered :: proc(s: ^DNS_Run, type: int) -> bool {
	l := dns_run_lane(s, type)
	began := time.tick_now()
	for time.tick_since(began) < 30 * time.Second {
		if intrinsics.atomic_load(&l._phase) == .Done {
			return true
		}
		time.sleep(time.Millisecond)
	}

	return false
}

@(test)
dns_both_families_keep_a_when_aaaa_is_silent :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 120 * time.Second)

		for delay in ([]time.Duration{0, 300 * time.Millisecond}) {
			s := new(DNS_Run)
			defer free(s)
			if !dns_run_begin(s, .Both_A_First, time.Minute, delay) {
				testing.fail_now(t, "no fake nameserver")
			}
			a, aaaa: DNS_Fake_Question
			ok := dns_run_questions(s, &a, &aaaa)
			answered := time.tick_now()
			ok = ok && dns_fake_answer(&s.fake, &a, 0, true)
			if ok {
				dns_run_wait(s)
				elapsed := time.tick_diff(answered, s.finished)
				testing.expect_value(t, s.status, DNS_Status.Success)
				results := dns_run_results(s)
				testing.expect_value(t, len(results), 1)
				if len(results) == 1 {
					testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V4, 443})
				}
				testing.expectf(t, elapsed < 30 * time.Second, "finished %v after A", elapsed)
				if delay > 0 {
					testing.expectf(t, elapsed >= delay - 10 * time.Millisecond, "finished %v after A, before the delay", elapsed)
				}
			}
			dns_run_end(t, s, ok)
		}
	}
}

@(test)
dns_both_families_keep_aaaa_when_a_is_silent :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 120 * time.Second)
		s := new(DNS_Run)
		defer free(s)
		if !dns_run_begin(s, .Both_A_First, time.Minute) {
			testing.fail_now(t, "no fake nameserver")
		}
		a, aaaa: DNS_Fake_Question
		ok := dns_run_questions(s, &a, &aaaa)
		answered := time.tick_now()
		ok = ok && dns_fake_answer(&s.fake, &aaaa, 0, true)
		if ok {
			dns_run_wait(s)
			testing.expect_value(t, s.status, DNS_Status.Success)
			results := dns_run_results(s)
			testing.expect_value(t, len(results), 1)
			if len(results) == 1 {
				testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V6, 443})
			}
			elapsed := time.tick_diff(answered, s.finished)
			testing.expectf(t, elapsed < 30 * time.Second, "finished %v after AAAA", elapsed)
		}
		dns_run_end(t, s, ok)
	}
}

@(test)
dns_both_families_survive_one_familys_servfail :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 20 * time.Second)
		s := new(DNS_Run)
		defer free(s)
		if !dns_run_begin(s, .Both_A_First, 2 * time.Second) {
			testing.fail_now(t, "no fake nameserver")
		}
		a, aaaa: DNS_Fake_Question
		ok := dns_run_questions(s, &a, &aaaa)
		ok = ok && dns_fake_answer(&s.fake, &a, 2, false)
		ok = ok && dns_fake_answer(&s.fake, &aaaa, 0, true)
		if ok {
			dns_run_wait(s)
			testing.expect_value(t, s.status, DNS_Status.Success)
			results := dns_run_results(s)
			testing.expect_value(t, len(results), 1)
			if len(results) == 1 {
				testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V6, 443})
			}
			testing.expect_value(t, s.q._lanes[0]._error.status, DNS_Status.Server_Failure)
		}
		dns_run_end(t, s, ok)
	}
}

@(test)
dns_both_families_end_on_nxdomain :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 120 * time.Second)

		for a_answers in ([]bool{false, true}) {
			s := new(DNS_Run)
			defer free(s)
			if !dns_run_begin(s, .Both_A_First, time.Minute, 10 * time.Second) {
				testing.fail_now(t, "no fake nameserver")
			}
			a, aaaa: DNS_Fake_Question
			ok := dns_run_questions(s, &a, &aaaa)
			start := time.tick_now()
			if a_answers {
				ok = ok && dns_fake_answer(&s.fake, &a, 0, true)
			}
			ok = ok && dns_fake_answer(&s.fake, &aaaa, 3, false)
			if ok {
				dns_run_wait(s)
				testing.expect_value(t, s.status, DNS_Status.Name_Error)
				testing.expect_value(t, len(dns_run_results(s)), 0)
				elapsed := time.tick_diff(start, s.finished)
				testing.expectf(t, elapsed < 5 * time.Second, "finished %v after NXDOMAIN", elapsed)
			}
			dns_run_end(t, s, ok)
		}
	}
}

@(test)
dns_both_families_time_out_together :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 120 * time.Second)
		s := new(DNS_Run)
		defer free(s)
		if !dns_run_begin(s, .Both_AAAA_First, 5 * time.Second) {
			testing.fail_now(t, "no fake nameserver")
		}
		a, aaaa: DNS_Fake_Question
		ok := dns_run_questions(s, &a, &aaaa)
		asked := time.tick_now()
		if ok {
			dns_run_wait(s)
			testing.expect_value(t, s.status, DNS_Status.Timeout)
			testing.expect_value(t, len(dns_run_results(s)), 0)
			elapsed := time.tick_diff(asked, s.finished)
			testing.expectf(t, elapsed >= 4500 * time.Millisecond && elapsed < 9 * time.Second, "timed out %v after both questions", elapsed)
		}
		dns_run_end(t, s, ok)
	}
}

@(test)
dns_both_families_order_the_preferred_family_first :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 20 * time.Second)

		for family in ([]DNS_Family{.Both_A_First, .Both_AAAA_First}) {
			s := new(DNS_Run)
			defer free(s)
			if !dns_run_begin(s, family, 2 * time.Second, time.Second) {
				testing.fail_now(t, "no fake nameserver")
			}
			a, aaaa: DNS_Fake_Question
			ok := dns_run_questions(s, &a, &aaaa)
			if family == .Both_A_First {
				ok = ok && dns_fake_answer(&s.fake, &aaaa, 0, true)
				ok = ok && dns_fake_answer(&s.fake, &a, 0, true)
			} else {
				ok = ok && dns_fake_answer(&s.fake, &a, 0, true)
				ok = ok && dns_fake_answer(&s.fake, &aaaa, 0, true)
			}
			if ok {
				dns_run_wait(s)
				testing.expect_value(t, s.status, DNS_Status.Success)
				results := dns_run_results(s)
				testing.expect_value(t, len(results), 2)
				if len(results) == 2 {
					v4, v6 := net.Endpoint{DNS_Fake_V4, 443}, net.Endpoint{DNS_Fake_V6, 443}
					first, second := v4, v6
					if family == .Both_AAAA_First {
						first, second = v6, v4
					}
					testing.expect_value(t, results[0], first)
					testing.expect_value(t, results[1], second)
				}
			}
			dns_run_end(t, s, ok)
		}
	}
}

@(test)
dns_both_families_close_both_sockets_on_cancel :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 20 * time.Second)

		for by_task in ([]bool{false, true}) {
			s := new(DNS_Run)
			defer free(s)
			if !dns_run_begin(s, .Both_A_First, 2 * time.Second) {
				testing.fail_now(t, "no fake nameserver")
			}
			a, aaaa: DNS_Fake_Question
			ok := dns_run_questions(s, &a, &aaaa)
			if ok {
				wait_idle(&s.runtime)
				testing.expect_value(t, s.runtime.reactors[0].free_count, 0)
				if by_task {
					cancel(&s.runtime, &s.task)
				} else {
					testing.expect_value(t, close_dns(&s.q).status, DNS_Status.Cancelled)
				}
				dns_run_wait(s)
				testing.expect_value(t, len(dns_run_results(s)), 0)
			}
			dns_run_end(t, s, ok)
		}
	}
}

@(test)
dns_server_failure_rcode_moves_to_the_next_server :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 20 * time.Second)

		for rcode in ([]int{1, 4, 2, 5}) {
			for second_answers in ([]bool{true, false}) {
				s := new(DNS_Run)
				defer free(s)
				next, opened := dns_fake_open()
				if !opened {
					testing.fail_now(t, "no second fake nameserver")
				}
				defer net.close(next.socket)
				if !dns_run_begin(s, .A_Only, 2 * time.Second, 0, &next) {
					testing.fail_now(t, "no fake nameserver")
				}
				first, second: DNS_Fake_Question
				ok := dns_fake_receive(&s.fake, &first) && dns_fake_answer(&s.fake, &first, rcode, false)
				ok = ok && dns_fake_receive(&next, &second)
				if second_answers {
					ok = ok && dns_fake_answer(&next, &second, 0, true)
				} else {
					ok = ok && dns_fake_answer(&next, &second, rcode, false)
				}
				if ok {
					dns_run_wait(s)
					results := dns_run_results(s)
					if second_answers {
						testing.expect_value(t, s.status, DNS_Status.Success)
						testing.expect_value(t, len(results), 1)
						if len(results) == 1 {
							testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V4, 443})
						}
					} else {
						want := DNS_Status.Server_Failure if rcode == 2 || rcode == 5 else .Response_Error
						testing.expectf(t, s.status == want, "rcode %d: %v, want %v", rcode, s.status, want)
						testing.expect_value(t, len(results), 0)
					}
				}
				dns_run_end(t, s, ok)
			}
		}
	}
}

@(test)
dns_lame_referral_moves_to_the_next_server :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 20 * time.Second)
		s := new(DNS_Run)
		defer free(s)
		next, opened := dns_fake_open()
		if !opened {
			testing.fail_now(t, "no second fake nameserver")
		}
		defer net.close(next.socket)
		if !dns_run_begin(s, .A_Only, 2 * time.Second, 0, &next) {
			testing.fail_now(t, "no fake nameserver")
		}
		first, second: DNS_Fake_Question
		ok := dns_fake_receive(&s.fake, &first) && dns_fake_answer(&s.fake, &first, 0, false, 0x8100)
		ok = ok && dns_fake_receive(&next, &second) && dns_fake_answer(&next, &second, 0, true)
		if ok {
			dns_run_wait(s)
			testing.expect_value(t, s.status, DNS_Status.Success)
			results := dns_run_results(s)
			testing.expect_value(t, len(results), 1)
			if len(results) == 1 {
				testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V4, 443})
			}
		}
		dns_run_end(t, s, ok)
	}
}

@(test)
dns_malformed_answer_moves_to_the_next_server :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 30 * time.Second)
		Fault :: enum {
			Short_Rdata,
			Trailing_Byte,
			Not_A_Response,
			Z_Bit,
		}

		for fault in Fault {
			for second_answers in ([]bool{true, false}) {
				s := new(DNS_Run)
				defer free(s)
				next, opened := dns_fake_open()
				if !opened {
					testing.fail_now(t, "no second fake nameserver")
				}
				defer net.close(next.socket)
				if !dns_run_begin(s, .A_Only, 2 * time.Second, 0, &next) {
					testing.fail_now(t, "no fake nameserver")
				}
				first, second: DNS_Fake_Question
				ok := dns_fake_receive(&s.fake, &first)
				if ok {
					reply: []u8
					switch fault {
					case .Short_Rdata:
						reply = dns_fake_message(&first, 0, true)
						reply = reply[:len(reply) - 1]
					case .Trailing_Byte:
						size := len(dns_fake_message(&first, 0, true))
						first.packet[size] = 0
						reply = first.packet[:size + 1]
					case .Not_A_Response:
						reply = dns_fake_message(&first, 0, true, 0x0180)
					case .Z_Bit:
						reply = dns_fake_message(&first, 0, true, 0x81c0)
					}
					_, error := net.send_udp(s.fake.socket, reply, first.from)
					ok = error == nil
				}
				ok = ok && dns_fake_receive(&next, &second)
				if second_answers {
					ok = ok && dns_fake_answer(&next, &second, 0, true)
				} else {
					ok = ok && dns_fake_answer(&next, &second, 0, true, 0x0180)
				}
				if ok {
					dns_run_wait(s)
					results := dns_run_results(s)
					if second_answers {
						testing.expectf(t, s.status == .Success, "%v: %v", fault, s.status)
						testing.expect_value(t, len(results), 1)
						if len(results) == 1 {
							testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V4, 443})
						}
					} else {
						testing.expectf(t, s.status == .Malformed, "%v: %v", fault, s.status)
						testing.expect_value(t, len(results), 0)
					}
				}
				dns_run_end(t, s, ok)
			}
		}
	}
}

DNS_Connect_Run :: struct {
	using state: DNS_Test_State,
	task:        Task,
	dial:        DNS_Connect,
	stream:      Socket,
	error:       DNS_Error,
	finished:    time.Tick,
	done:        int,
	in_use:      int,
}

@(test)
dns_connect_gives_a_silent_address_only_its_share_of_the_deadline :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 60 * time.Second)
		listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
		if listen_error != nil {
			testing.fail_now(t, "no listener")
		}
		defer net.close(listener)
		live, _ := net.bound_endpoint(listener)
		s := new(DNS_Connect_Run)
		defer free(s)
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
		defer destroy(&r)
		s.task = Task {
			data = s,
			resume = proc(p: rawptr) -> Resume_Result {
				s := cast(^DNS_Connect_Run)p
				stream, result, error := finish_dns_connect(&s.dial)
				if result == .Done {
					s.stream, s.error = stream, error
					s.finished = time.tick_now()
				}

				return result
			},
			on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^DNS_Connect_Run)p).done, 1)},
		}
		assert(register(&r, &s.task) == nil)
		work := DNS_Workspace{s.tx[:], s.rx[:], s.aliases[:], s.results[:]}
		deadline := deadline_after(&r, 10 * time.Second)
		e := begin_dns(&r, &s.task, &s.q, "192.0.2.1", live.port, .A_Only, {}, work, deadline)
		assert(e.status == .Success)
		s.results[1] = live
		s.q._count = 2
		assert(begin_dns_connect(&s.dial, &s.q).status == .Success)
		started := time.tick_now()
		wake(&r, &s.task)
		start(&r)
		for intrinsics.atomic_load(&s.done) == 0 && time.tick_since(started) < 30 * time.Second {
			thread.yield()
		}
		wait_idle(&r)
		testing.expect_value(t, intrinsics.atomic_load(&s.done), 1)
		testing.expect_value(t, s.error.status, DNS_Status.Success)
		testing.expect_value(t, s.dial._index, 2)
		elapsed := time.tick_diff(started, s.finished)
		testing.expectf(t, elapsed < 30 * time.Second, "connected %v after the dial began", elapsed)
		if s.error.status == .Success {
			accepted, _, accept_error := net.accept_tcp(listener)
			if accept_error == nil {
				net.close(accepted)
			}
			_ = close(s.stream)
		}
	}
}

dns_race_slots :: proc(r: ^Runtime) -> int {
	sync.lock(&r.reactors[0].mu)
	defer sync.unlock(&r.reactors[0].mu)

	return len(r.reactors[0].slots) - r.reactors[0].free_count
}

dns_race_resume :: proc(p: rawptr) -> Resume_Result {
	s := cast(^DNS_Connect_Run)p
	stream, result, error := finish_dns_connect(&s.dial)
	if result == .Done {
		s.stream, s.error = stream, error
		s.finished = time.tick_now()
		s.in_use = dns_race_slots(s.q._runtime)
	}

	return result
}

dns_race_start :: proc(
	s: ^DNS_Connect_Run,
	r: ^Runtime,
	family: DNS_Family,
	addresses: []net.Endpoint,
	deadline: time.Duration,
	attempt_delay: time.Duration = 0,
) -> time.Tick {
	s.task = Task {
		data      = s,
		resume    = dns_race_resume,
		on_cancel = dns_race_resume,
		on_done   = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^DNS_Connect_Run)p).done, 1)},
	}
	assert(register(r, &s.task) == nil)
	work := DNS_Workspace{s.tx[:], s.rx[:], s.aliases[:], s.results[:]}
	e := begin_dns(r, &s.task, &s.q, "192.0.2.1", 443, family, {}, work, deadline_after(r, deadline))
	assert(e.status == .Success)
	s.q._count = copy(s.results[:], addresses)
	assert(begin_dns_connect(&s.dial, &s.q, attempt_delay).status == .Success)
	started := time.tick_now()
	wake(r, &s.task)

	return started
}

dns_race_wait :: proc(s: ^DNS_Connect_Run, r: ^Runtime, limit: time.Duration) -> bool {
	started := time.tick_now()
	for intrinsics.atomic_load(&s.done) == 0 && time.tick_since(started) < limit {
		thread.yield()
	}
	wait_idle(r)

	return intrinsics.atomic_load(&s.done) == 1
}

@(test)
dns_connect_races_the_next_address_after_the_attempt_delay :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 3 * time.Minute)
		listener, listen_error := net.listen_tcp({net.IP6_Loopback, 0})
		if listen_error != nil {
			testing.fail_now(t, "no IPv6 loopback listener")
		}
		defer net.close(listener)
		live, _ := net.bound_endpoint(listener)
		s := new(DNS_Connect_Run)
		defer free(s)
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
		defer destroy(&r)
		addresses := []net.Endpoint{{net.IP4_Address{192, 0, 2, 1}, 443}, {net.IP4_Address{192, 0, 2, 2}, 443}, live}
		started := dns_race_start(s, &r, .Both_A_First, addresses, time.Hour)
		start(&r)
		testing.expect(t, dns_race_wait(s, &r, 30 * time.Second))
		testing.expect_value(t, s.error.status, DNS_Status.Success)
		testing.expect_value(t, s.dial._index, 2)
		testing.expect_value(t, s.in_use, 1)
		elapsed := time.tick_diff(started, s.finished)
		testing.expectf(t, elapsed < 30 * time.Second, "connected %v after the dial began", elapsed)
		if s.error.status == .Success {
			accepted, _, accept_error := net.accept_tcp(listener)
			if accept_error == nil {
				net.close(accepted)
			}
		}
		testing.expect_value(t, dns_race_slots(&r), 0)
	}
}

@(test)
dns_connect_failed_attempt_starts_the_next_at_once :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 120 * time.Second)
		refusing, refusing_error := net.listen_tcp({net.IP4_Loopback, 0})
		assert(refusing_error == nil)
		refused, _ := net.bound_endpoint(refusing)
		net.close(refusing)
		listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
		assert(listen_error == nil)
		defer net.close(listener)
		live, _ := net.bound_endpoint(listener)
		s := new(DNS_Connect_Run)
		defer free(s)
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 8}) == nil)
		defer destroy(&r)
		addresses := []net.Endpoint{{net.IP4_Address{192, 0, 2, 1}, 443}, refused, live}
		started := dns_race_start(s, &r, .A_Only, addresses, time.Hour, 5 * time.Second)
		start(&r)
		testing.expect(t, dns_race_wait(s, &r, 60 * time.Second))
		testing.expect_value(t, s.error.status, DNS_Status.Success)
		testing.expect_value(t, s.dial._index, 3)
		testing.expect_value(t, s.in_use, 1)
		elapsed := time.tick_diff(started, s.finished)
		testing.expectf(t, elapsed >= 4500 * time.Millisecond && elapsed < 9 * time.Second, "connected %v after the dial began", elapsed)
		accepted, _, accept_error := net.accept_tcp(listener)
		if accept_error == nil {
			net.close(accepted)
		}
	}
}

@(test)
dns_connect_fails_when_every_address_fails :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 120 * time.Second)
		addresses: [3]net.Endpoint
		for &a in addresses {
			listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
			assert(listen_error == nil)
			a, _ = net.bound_endpoint(listener)
			net.close(listener)
		}
		{
			s := new(DNS_Connect_Run)
			defer free(s)
			r: Runtime
			assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 8}) == nil)
			defer destroy(&r)
			started := dns_race_start(s, &r, .A_Only, addresses[:], time.Hour, 10 * time.Second)
			start(&r)
			testing.expect(t, dns_race_wait(s, &r, 60 * time.Second))
			testing.expect_value(t, s.error.status, DNS_Status.Network)
			testing.expect_value(t, s.error.cause, Error(net.Dial_Error.Refused))
			testing.expect_value(t, s.dial._index, 3)
			testing.expect_value(t, s.in_use, 0)
			elapsed := time.tick_diff(started, s.finished)
			testing.expectf(t, elapsed < 5 * time.Second, "failed %v after the dial began", elapsed)
		}
		{
			s := new(DNS_Connect_Run)
			defer free(s)
			r: Runtime
			assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 8}) == nil)
			defer destroy(&r)
			silent := []net.Endpoint{{net.IP4_Address{192, 0, 2, 1}, 443}, {net.IP4_Address{192, 0, 2, 2}, 443}}
			started := dns_race_start(s, &r, .A_Only, silent, 800 * time.Millisecond)
			start(&r)
			testing.expect(t, dns_race_wait(s, &r, 60 * time.Second))
			testing.expect_value(t, s.error.status, DNS_Status.Timeout)
			testing.expect_value(t, s.dial._index, 2)
			testing.expect_value(t, s.in_use, 0)
			elapsed := time.tick_diff(started, s.finished)
			testing.expectf(t, elapsed >= 700 * time.Millisecond && elapsed < 30 * time.Second, "failed %v after the dial began", elapsed)
		}
	}
}

@(test)
dns_connect_synchronous_failure_moves_to_the_next_address :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 120 * time.Second)
		Case :: struct {
			bad:      net.Address,
			loopback: net.Address,
		}
		cases := []Case {
			{net.IP4_Address{255, 255, 255, 255}, net.IP4_Loopback},
			{net.IP4_Address{224, 0, 0, 1}, net.IP4_Loopback},
			{net.IP6_Address{0xff00, 0, 0, 0, 0, 0, 0, 1}, net.IP6_Loopback},
		}
		for c in cases {
			listener, listen_error := net.listen_tcp({c.loopback, 0})
			if listen_error != nil {
				testing.fail_now(t, "no loopback listener")
			}
			defer net.close(listener)
			live, _ := net.bound_endpoint(listener)
			s := new(DNS_Connect_Run)
			defer free(s)
			r: Runtime
			assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 8}) == nil)
			defer destroy(&r)
			addresses := []net.Endpoint{{c.bad, live.port}, live}
			started := dns_race_start(s, &r, .A_Only, addresses, time.Hour, 10 * time.Second)
			start(&r)
			testing.expect(t, dns_race_wait(s, &r, 60 * time.Second))
			testing.expectf(t, s.error.status == .Success, "%v: %v %v", c.bad, s.error.status, s.error.cause)
			testing.expect_value(t, s.dial._index, 2)
			testing.expect_value(t, s.in_use, 1)
			elapsed := time.tick_diff(started, s.finished)
			testing.expectf(t, elapsed < 5 * time.Second, "%v: connected %v after the dial began", c.bad, elapsed)
			if s.error.status == .Success {
				accepted, _, accept_error := net.accept_tcp(listener)
				if accept_error == nil {
					net.close(accepted)
				}
				_ = close(s.stream)
			}
			wait_idle(&r)
			testing.expect_value(t, dns_race_slots(&r), 0)
		}
	}
}

@(test)
dns_connect_bounds_the_attempts_in_flight :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 60 * time.Second)
		s := new(DNS_Connect_Run)
		defer free(s)
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 8}) == nil)
		defer destroy(&r)
		silent: [5]net.Endpoint
		for &e, i in silent {
			e = {net.IP4_Address{192, 0, 2, u8(i + 1)}, 443}
		}
		_ = dns_race_start(s, &r, .A_Only, silent[:], 3 * time.Minute)
		start(&r)
		began := time.tick_now()
		for dns_race_slots(&r) < DNS_CONNECT_RACE && time.tick_since(began) < 30 * time.Second {
			time.sleep(time.Millisecond)
		}
		testing.expect_value(t, dns_race_slots(&r), DNS_CONNECT_RACE)
		time.sleep(2 * DNS_CONNECT_ATTEMPT_DELAY)
		testing.expect_value(t, dns_race_slots(&r), DNS_CONNECT_RACE)
		assert(cancel(&r, &s.task) == nil)
		testing.expect(t, dns_race_wait(s, &r, 30 * time.Second))
		testing.expect_value(t, s.error.status, DNS_Status.Cancelled)
		testing.expect_value(t, s.dial._index, DNS_CONNECT_RACE)
		testing.expect_value(t, s.in_use, 0)
	}
}

@(test)
dns_connect_cancel_closes_every_attempt :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 20 * time.Second)
		silent := []net.Endpoint{{net.IP4_Address{192, 0, 2, 1}, 443}, {net.IP4_Address{192, 0, 2, 2}, 443}}
		for outside in ([]bool{false, true}) {
			s := new(DNS_Connect_Run)
			defer free(s)
			r: Runtime
			assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 8}) == nil)
			defer destroy(&r)
			_ = dns_race_start(s, &r, .A_Only, silent, time.Minute)
			start(&r)
			began := time.tick_now()
			for dns_race_slots(&r) < 2 && time.tick_since(began) < 30 * time.Second {
				time.sleep(time.Millisecond)
			}
			wait_idle(&r)
			testing.expect_value(t, dns_race_slots(&r), 2)
			if outside {
				testing.expect_value(t, close_dns_connect(&s.dial).status, DNS_Status.Cancelled)
				testing.expect_value(t, dns_race_slots(&r), 0)
			} else {
				assert(cancel(&r, &s.task) == nil)
			}
			testing.expect(t, dns_race_wait(s, &r, 8 * time.Second))
			testing.expect_value(t, s.error.status, DNS_Status.Cancelled)
			testing.expect_value(t, s.dial._index, 2)
			testing.expect_value(t, s.in_use, 0)
		}
	}
}

@(test)
dns_truncated_family_asks_again_over_tcp_while_the_other_answers :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 20 * time.Second)
		s := new(DNS_Run)
		defer free(s)
		if !dns_run_begin(s, .Both_A_First, 2 * time.Second, time.Second, tcp = true) {
			testing.fail_now(t, "no fake nameserver")
		}
		listener := s.listener
		a, aaaa, again: DNS_Fake_Question
		ok := dns_run_questions(s, &a, &aaaa)
		ok = ok && dns_fake_answer(&s.fake, &aaaa, 0, false, 0x8380)
		client: net.TCP_Socket
		accepted := false
		if ok {
			client, accepted = dns_fake_tcp_accept(listener, &again)
		}
		ok = ok && accepted
		if ok {
			defer net.close(client)
			testing.expect_value(t, again.type, 28)
			testing.expect_value(t, dns_u16(again.packet[:], 0), dns_u16(aaaa.packet[:], 0))
			framed: [600]u8
			message := dns_fake_message(&again, 0, true)
			dns_put16(framed[:], 0, len(message))
			copy(framed[2:], message)
			all := framed[:2 + len(message)]
			_, first := net.send_tcp(client, all[:9])
			ok = first == nil
			testing.expect(t, ok && dns_run_wait_receiving(s, 28, 9), "AAAA read the start of its answer")
			ok = ok && dns_fake_answer(&s.fake, &a, 0, true)
			testing.expect(t, ok && dns_run_wait_answered(s, 1), "A read its answer")
			_, rest := net.send_tcp(client, all[9:])
			ok = ok && rest == nil
		}
		if ok {
			dns_run_wait(s)
			testing.expect_value(t, s.status, DNS_Status.Success)
			results := dns_run_results(s)
			testing.expect_value(t, len(results), 2)
			if len(results) == 2 {
				testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V4, 443})
				testing.expect_value(t, results[1], net.Endpoint{DNS_Fake_V6, 443})
			}
		}
		dns_run_end(t, s, ok)
	}
}

@(test)
dns_udp_answer_is_read_while_the_other_familys_tcp_answer_holds_rx :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 20 * time.Second)
		s := new(DNS_Run)
		defer free(s)
		if !dns_run_begin(s, .Both_A_First, 2 * time.Second, 200 * time.Millisecond, tcp = true) {
			testing.fail_now(t, "no fake nameserver")
		}
		listener := s.listener
		a, aaaa, again: DNS_Fake_Question
		ok := dns_run_questions(s, &a, &aaaa)
		ok = ok && dns_fake_answer(&s.fake, &aaaa, 0, false, 0x8380)
		client: net.TCP_Socket
		accepted := false
		if ok {
			client, accepted = dns_fake_tcp_accept(listener, &again)
		}
		ok = ok && accepted
		if ok {
			defer net.close(client)
			framed: [600]u8
			message := dns_fake_message(&again, 0, true)
			dns_put16(framed[:], 0, len(message))
			copy(framed[2:], message)
			_, first := net.send_tcp(client, framed[:9])
			ok = first == nil
			testing.expect(t, ok && dns_run_wait_receiving(s, 28, 9), "AAAA read the start of its answer")
			ok = ok && dns_fake_answer(&s.fake, &a, 0, true)
			if ok {
				dns_run_wait(s)
				testing.expect_value(t, s.status, DNS_Status.Success)
				results := dns_run_results(s)
				testing.expect_value(t, len(results), 1)
				if len(results) == 1 {
					testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V4, 443})
				}
			}
		}
		dns_run_end(t, s, ok)
	}
}

@(test)
dns_both_families_over_tcp_read_their_answers_one_at_a_time :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 20 * time.Second)
		s := new(DNS_Run)
		defer free(s)
		if !dns_run_begin(s, .Both_A_First, 2 * time.Second, time.Second, tcp = true) {
			testing.fail_now(t, "no fake nameserver")
		}
		listener := s.listener
		a, aaaa: DNS_Fake_Question
		ok := dns_run_questions(s, &a, &aaaa)
		ok = ok && dns_fake_answer(&s.fake, &a, 0, false, 0x8380) && dns_fake_answer(&s.fake, &aaaa, 0, false, 0x8380)
		clients: [2]net.TCP_Socket
		again: [2]DNS_Fake_Question
		accepted := 0
		for ok && accepted < 2 {
			client, one := dns_fake_tcp_accept(listener, &again[accepted])
			ok = one
			if one {
				clients[accepted] = client
				accepted += 1
			}
		}
		if ok && again[0].type != 28 {
			clients[0], clients[1] = clients[1], clients[0]
			again[0], again[1] = again[1], again[0]
		}
		if ok {
			testing.expect_value(t, again[0].type, 28)
			testing.expect_value(t, again[1].type, 1)
			framed: [2][600]u8
			all: [2][]u8
			for k in 0 ..< 2 {
				message := dns_fake_message(&again[k], 0, true)
				dns_put16(framed[k][:], 0, len(message))
				copy(framed[k][2:], message)
				all[k] = framed[k][:2 + len(message)]
			}
			_, first := net.send_tcp(clients[0], all[0][:9])
			ok = ok && first == nil
			testing.expect(t, ok && dns_run_wait_receiving(s, 28, 9), "AAAA read the start of its answer")
			_, second := net.send_tcp(clients[1], all[1][:9])
			ok = ok && second == nil
			testing.expect(t, ok && dns_run_wait_receiving(s, 1, 2), "A read the length of its answer")
			testing.expect_value(t, intrinsics.atomic_load(&dns_run_lane(s, 1)._tcp_at), 2)
			_, rest := net.send_tcp(clients[0], all[0][9:])
			ok = ok && rest == nil
			testing.expect(t, ok && dns_run_wait_answered(s, 28), "AAAA read its answer")
			_, last := net.send_tcp(clients[1], all[1][9:])
			ok = ok && last == nil
		}
		for client in clients[:accepted] {
			net.close(client)
		}
		if ok {
			dns_run_wait(s)
			testing.expect_value(t, s.status, DNS_Status.Success)
			results := dns_run_results(s)
			testing.expect_value(t, len(results), 2)
			if len(results) == 2 {
				testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V4, 443})
				testing.expect_value(t, results[1], net.Endpoint{DNS_Fake_V6, 443})
			}
		}
		dns_run_end(t, s, ok)
	}
}

@(test)
dns_failed_tcp_answer_moves_to_the_next_server :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 30 * time.Second)
		for wrong_id in ([]bool{true, false}) {
			s := new(DNS_Run)
			defer free(s)
			next, opened := dns_fake_open()
			if !opened {
				testing.fail_now(t, "no second fake nameserver")
			}
			defer net.close(next.socket)
			if !dns_run_begin(s, .A_Only, 2 * time.Second, 0, &next, tcp = true) {
				testing.fail_now(t, "no fake nameserver")
			}
			listener := s.listener
			first, again, second: DNS_Fake_Question
			ok := dns_fake_receive(&s.fake, &first)
			ok = ok && dns_fake_answer(&s.fake, &first, 0, false, 0x8380)
			client: net.TCP_Socket
			accepted := false
			if ok {
				client, accepted = dns_fake_tcp_accept(listener, &again)
			}
			ok = ok && accepted
			if ok {
				framed: [600]u8
				message := dns_fake_message(&again, 0, true)
				dns_put16(framed[:], 0, len(message))
				copy(framed[2:], message)
				sent: net.Network_Error
				if wrong_id {
					dns_put16(framed[:], 2, dns_u16(framed[:], 2) ~ 0xffff)
					_, sent = net.send_tcp(client, framed[:2 + len(message)])
				} else {
					_, sent = net.send_tcp(client, framed[:2])
				}
				ok = sent == nil
				net.close(client)
			}
			ok = ok && dns_fake_receive(&next, &second) && dns_fake_answer(&next, &second, 0, true)
			if ok {
				dns_run_wait(s)
				testing.expectf(t, s.status == .Success, "wrong id %v: %v", wrong_id, s.status)
				results := dns_run_results(s)
				testing.expect_value(t, len(results), 1)
				if len(results) == 1 {
					testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V4, 443})
				}
			}
			dns_run_end(t, s, ok)
		}
	}
}

@(test)
dns_tcp_answer_ignores_tc_and_is_truncated_only_past_rx :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 30 * time.Second)
		for oversize in ([]bool{false, true}) {
			s := new(DNS_Run)
			defer free(s)
			if !dns_run_begin(s, .A_Only, 2 * time.Second, tcp = true) {
				testing.fail_now(t, "no fake nameserver")
			}
			listener := s.listener
			first, again: DNS_Fake_Question
			ok := dns_fake_receive(&s.fake, &first)
			ok = ok && dns_fake_answer(&s.fake, &first, 0, false, 0x8380)
			client: net.TCP_Socket
			accepted := false
			if ok {
				client, accepted = dns_fake_tcp_accept(listener, &again)
			}
			ok = ok && accepted
			if ok {
				defer net.close(client)
				framed: [600]u8
				message := dns_fake_message(&again, 0, true, 0x8380)
				dns_put16(framed[:], 0, len(s.rx) + 1 if oversize else len(message))
				copy(framed[2:], message)
				_, sent := net.send_tcp(client, framed[:2 + len(message)])
				ok = sent == nil
				if ok {
					dns_run_wait(s)
				}
			}
			if ok {
				if oversize {
					testing.expect_value(t, s.status, DNS_Status.Truncated)
				} else {
					testing.expect_value(t, s.status, DNS_Status.Success)
					results := dns_run_results(s)
					testing.expect_value(t, len(results), 1)
					if len(results) == 1 {
						testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V4, 443})
					}
				}
			}
			dns_run_end(t, s, ok)
		}
	}
}

@(test)
dns_close_and_cancel_close_a_family_on_tcp :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 20 * time.Second)

		for by_task in ([]bool{false, true}) {
			s := new(DNS_Run)
			defer free(s)
			if !dns_run_begin(s, .A_Only, 2 * time.Second, tcp = true) {
				testing.fail_now(t, "no fake nameserver")
			}
			listener := s.listener
			a, again: DNS_Fake_Question
			ok := dns_fake_receive(&s.fake, &a) && dns_fake_answer(&s.fake, &a, 0, false, 0x8380)
			client: net.TCP_Socket
			accepted := false
			if ok {
				client, accepted = dns_fake_tcp_accept(listener, &again)
			}
			ok = ok && accepted
			if ok {
				defer net.close(client)
				wait_idle(&s.runtime)
				testing.expect_value(t, s.runtime.reactors[0].free_count, 1)
				testing.expect(t, dns_lane_tcp(&s.q._lanes[0]))
				if by_task {
					cancel(&s.runtime, &s.task)
				} else {
					testing.expect_value(t, close_dns(&s.q).status, DNS_Status.Cancelled)
				}
				dns_run_wait(s)
				testing.expect_value(t, len(dns_run_results(s)), 0)
				peek: [1]u8
				n, _ := net.recv_tcp(client, peek[:])
				testing.expect_value(t, n, 0)
			}
			dns_run_end(t, s, ok)
		}
	}
}

@(test)
dns_localhost_is_loopback_without_a_query :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		fake, opened := dns_fake_open()
		if !opened {
			testing.fail_now(t, "no fake nameserver")
		}
		defer net.close(fake.socket)
		assert(net.set_option(fake.socket, .Receive_Timeout, 100 * time.Millisecond) == nil)
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
		defer destroy(&r)
		task := Task {
			resume = proc(_: rawptr) -> Resume_Result {return .Done},
		}
		assert(register(&r, &task) == nil)
		s: DNS_Test_State
		config := DNS_Config {
			nameservers     = []net.Endpoint{fake.endpoint},
			ids             = s.ids[:],
			max_queries     = 4,
			rounds          = 1,
			attempt_timeout = time.Second,
			max_messages    = 4,
		}
		v4, v6 := net.Endpoint{net.IP4_Loopback, 443}, net.Endpoint{net.IP6_Loopback, 443}
		Case :: struct {
			family:   DNS_Family,
			capacity: int,
			want:     []net.Endpoint,
		}
		cases := []Case {
			{.A_Only, 8, {v4}},
			{.AAAA_Only, 8, {v6}},
			{.Both_A_First, 8, {v4, v6}},
			{.Both_AAAA_First, 8, {v6, v4}},
			{.Both_A_First, 1, {v4}},
			{.Both_AAAA_First, 1, {v6}},
		}

		for host in ([]string{"localhost", "LocalHost.", "foo.localhost", "a.b.LOCALHOST."}) {
			for c in cases {
				work := DNS_Workspace{s.tx[:], s.rx[:], s.aliases[:], s.results[:c.capacity]}
				e := begin_dns(&r, &task, &s.q, host, 443, c.family, config, work, deadline_after(&r, time.Second))
				testing.expectf(t, e.status == .Success, "%q %v: %v", host, c.family, e.status)
				testing.expect_value(t, r.reactors[0].free_count, 2)
				results := dns_results(&s.q)
				testing.expectf(t, len(results) == len(c.want), "%q %v: %v", host, c.family, results)
				for want, i in c.want {
					if i < len(results) {
						testing.expectf(t, results[i] == want, "%q %v: result %d is %v", host, c.family, i, results[i])
					}
				}
				testing.expect_value(t, close_dns(&s.q).status, DNS_Status.Success)
			}
		}

		question: DNS_Fake_Question
		testing.expect(t, !dns_fake_receive(&fake, &question))
	}
}

@(test)
dns_onion_is_name_error_without_a_query :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		fake, opened := dns_fake_open()
		if !opened {
			testing.fail_now(t, "no fake nameserver")
		}
		defer net.close(fake.socket)
		assert(net.set_option(fake.socket, .Receive_Timeout, 100 * time.Millisecond) == nil)
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
		defer destroy(&r)
		task := Task {
			resume = proc(_: rawptr) -> Resume_Result {return .Done},
		}
		assert(register(&r, &task) == nil)
		s: DNS_Test_State
		config := DNS_Config {
			nameservers     = []net.Endpoint{fake.endpoint},
			ids             = s.ids[:],
			max_queries     = 4,
			rounds          = 1,
			attempt_timeout = time.Second,
			max_messages    = 4,
		}
		work := DNS_Workspace{s.tx[:], s.rx[:], s.aliases[:], s.results[:]}

		for host in ([]string{"foo.onion", "foo.ONION.", "a.b.onion"}) {
			for family in ([]DNS_Family{.A_Only, .AAAA_Only, .Both_A_First, .Both_AAAA_First}) {
				e := begin_dns(&r, &task, &s.q, host, 443, family, config, work, deadline_after(&r, time.Second))
				testing.expectf(t, e.status == .Name_Error, "%q %v: %v", host, family, e.status)
				testing.expect_value(t, r.reactors[0].free_count, 2)
				testing.expect(t, s.q._phase == .Done)
				testing.expect_value(t, len(dns_results(&s.q)), 0)
				testing.expect_value(t, close_dns(&s.q).status, DNS_Status.Name_Error)
			}
		}

		empty := config
		empty.nameservers = nil
		e := begin_dns(&r, &task, &s.q, "foo.onion", 443, .A_Only, empty, work, deadline_after(&r, time.Second))
		testing.expect_value(t, e.status, DNS_Status.Name_Error)
		_ = close_dns(&s.q)

		question: DNS_Fake_Question
		testing.expect(t, !dns_fake_receive(&fake, &question))

		e = begin_dns(&r, &task, &s.q, "onion", 443, .A_Only, config, work, deadline_after(&r, time.Second))
		testing.expect_value(t, e.status, DNS_Status.Success)
		testing.expect(t, s.q._phase != .Done)
		testing.expect_value(t, r.reactors[0].free_count, 1)
		testing.expect_value(t, close_dns(&s.q).status, DNS_Status.Cancelled)
	}
}

@(test)
dns_stray_datagrams_do_not_end_the_family :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		testing.set_fail_timeout(t, 30 * time.Second)
		s := new(DNS_Run)
		defer free(s)
		if !dns_run_begin(s, .A_Only, 2 * time.Second, 0, nil) {
			testing.fail_now(t, "no fake nameserver")
		}
		other, opened := dns_fake_open()
		if !opened {
			testing.fail_now(t, "no second socket")
		}
		defer net.close(other.socket)

		q: DNS_Fake_Question
		ok := dns_fake_receive(&s.fake, &q)
		if ok {
			question := q.packet
			for _ in 0 ..< 20 {
				_, error := net.send_udp(other.socket, question[:q.size], q.from)
				ok = ok && error == nil
			}

			wrong := dns_fake_message(&q, 0, true)
			stray: [512]u8
			copy(stray[:], wrong)
			stray[0] ~= 0xff
			for _ in 0 ..< 20 {
				_, error := net.send_udp(s.fake.socket, stray[:len(wrong)], q.from)
				ok = ok && error == nil
			}
			ok = ok && dns_fake_answer(&s.fake, &q, 0, true)
		}
		if ok {
			dns_run_wait(s)
			testing.expect_value(t, s.status, DNS_Status.Success)
			results := dns_run_results(s)
			testing.expect_value(t, len(results), 1)
			if len(results) == 1 {
				testing.expect_value(t, results[0], net.Endpoint{DNS_Fake_V4, 443})
			}
		}
		dns_run_end(t, s, ok)
	}
}
