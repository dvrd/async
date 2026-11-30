package async_runtime

import "core:mem"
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

@(test)
dns_socket_generations_close_exactly_once_without_heap :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
		defer destroy(&r)
		task := Task {
			resume = proc(_: rawptr) -> Resume_Result {return .Done},
		}

		assert(register(&r, &task).kind == .None)
		s: DNS_Test_State
		config := DNS_Config {
			nameservers     = []net.Endpoint{{net.IP4_Loopback, 53001}},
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
			slot, _, error := lookup_socket_locked(s.q._socket._socket)
			assert(error.kind == .None)
			fd := slot.socket
			bound, bound_error := net.bound_endpoint(fd)
			assert(bound_error == nil && bound.port != 0)
			old := s.q._socket
			assert(close_dns(&s.q).status == .Cancelled)
			assert(close(old).kind == .Closed)
			context = original
			// Another test may already hold the descriptor number: only the socket bound here must be gone.
			reused, cause := net.bound_endpoint(fd)
			testing.expect(t, cause != nil || reused != bound)
			testing.expect_value(t, r.reactor.free_count, 1)
			testing.expect_value(t, r.reactor.deadline_waiters, 0)
		}
	}
}
