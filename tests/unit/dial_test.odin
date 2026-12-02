package async

import "core:net"
import "core:testing"

@(test)
dial_declares_dial_and_resolve :: proc(t: ^testing.T) {
	config: Dial_Config
	_, chosen := config.family.?
	testing.expect(t, !chosen) // nil resolves .Both_A_First
	_, secure := config.tls.?
	testing.expect(t, !secure) // nil dials plain TCP
	config.tls = Dial_TLS{server_name = "synthetic.invalid", next_protos = {ALPN_H2, ALPN_HTTP1}}
	testing.expect(t, config.tls.?.server_name == "synthetic.invalid")

	begin: proc(_: ^Stream, _: ^Task, _: Dial_Config) -> Error = dial_begin
	finish: proc(_: ^Stream) -> Error = dial_finish
	dial_waits: proc(_: ^Stream) -> Error = dial_wait
	testing.expect(t, begin != nil && finish != nil && dial_waits != nil)

	resolve: proc(_: ^Resolve, _: ^Task, _: Dial_Config) -> Error = resolve_begin
	resolved: proc(_: ^Resolve) -> ([]net.Endpoint, Error) = resolve_finish
	wait: proc(_: ^Resolve) -> Error = resolve_wait
	end: proc(_: ^Resolve) = resolve_destroy
	testing.expect(t, resolve != nil && resolved != nil && wait != nil && end != nil)

	policy: Address_Policy = address_public_only
	testing.expect(t, policy != nil)
}

@(test)
address_public_only_refuses_internal_addresses :: proc(t: ^testing.T) {
	allow :: proc(address: net.Address) -> bool {
		endpoints := []net.Endpoint{{address, 443}}
		return address_public_only("example.test", endpoints, nil)
	}
	ip6 :: proc(words: [8]u16) -> net.IP6_Address {
		result: net.IP6_Address
		for w, i in words {
			result[i] = u16be(w)
		}
		return result
	}

	testing.expect(t, allow(net.IP4_Address{93, 184, 216, 34}))
	testing.expect(t, allow(ip6({0x2606, 0x2800, 0x220, 1, 0x248, 0x1893, 0x25c8, 0x1946})))
	// The forms that carry a public IPv4 address stand for it.
	testing.expect(t, allow(ip6({0, 0, 0, 0, 0, 0xffff, 0x5db8, 0xd822})))
	testing.expect(t, allow(ip6({0x2002, 0x5db8, 0xd822, 0, 0, 0, 0, 1})))
	testing.expect(t, allow(net.IP4_Address{198, 20, 0, 1}))
	testing.expect(t, allow(net.IP4_Address{192, 0, 3, 1}))
	// Next to 3fff::/20 (documentation, RFC 9637) but outside it.
	testing.expect(t, allow(ip6({0x3fff, 0x1000, 0, 0, 0, 0, 0, 1})))
	testing.expect(t, allow(ip6({0x3ffe, 0, 0, 0, 0, 0, 0, 1})))
	testing.expect(t, allow(ip6({0x3ff0, 0, 0, 0, 0, 0, 0, 1})))

	refused4 := []net.IP4_Address {
		{127, 0, 0, 1},
		{10, 1, 2, 3},
		{172, 16, 0, 1},
		{192, 168, 1, 1},
		{169, 254, 169, 254},
		{100, 64, 0, 1},
		{0, 0, 0, 0},
		{224, 0, 0, 1},
		{255, 255, 255, 255},
		{192, 0, 0, 170},
		{192, 0, 2, 1},
		{192, 88, 99, 1},
		{198, 18, 0, 1},
		{198, 19, 255, 254},
		{198, 51, 100, 1},
		{203, 0, 113, 1},
	}
	for address in refused4 {
		testing.expectf(t, !allow(address), "%v allowed", address)
	}
	refused6 := []net.IP6_Address {
		ip6({}),
		net.IP6_Loopback,
		ip6({0xfe80, 0, 0, 0, 0, 0, 0, 1}),
		ip6({0xfd00, 0, 0, 0, 0, 0, 0, 1}),
		ip6({0xff02, 0, 0, 0, 0, 0, 0, 1}),
		ip6({0x64, 0xff9b, 0, 0, 0, 0, 0x7f00, 1}),
		ip6({0, 0, 0, 0, 0, 0xffff, 0x7f00, 1}),
		// IPv4-compatible, IPv4-translated, local-use NAT64.
		ip6({0, 0, 0, 0, 0, 0, 0x5db8, 0xd822}),
		ip6({0, 0, 0, 0, 0xffff, 0, 0x5db8, 0xd822}),
		ip6({0x64, 0xff9b, 1, 0, 0, 0, 0x5db8, 0xd822}),
		// 6to4 of 10.0.0.1 and of 127.0.0.1.
		ip6({0x2002, 0x0a00, 0x0001, 0, 0, 0, 0, 1}),
		ip6({0x2002, 0x7f00, 0x0001, 0, 0, 0, 0, 1}),
		// Discard, dummy, Teredo, benchmarking, documentation, SRv6, site-local.
		ip6({0x100, 0, 0, 0, 0, 0, 0, 1}),
		ip6({0x100, 0, 0, 1, 0, 0, 0, 1}),
		ip6({0x2001, 0, 0x4136, 0xe378, 0x8000, 0x63bf, 0x3fff, 0xfdd2}),
		ip6({0x2001, 2, 0, 0, 0, 0, 0, 1}),
		ip6({0x2001, 0xdb8, 0, 0, 0, 0, 0, 1}),
		ip6({0x3fff, 0x0abc, 0, 0, 0, 0, 0, 1}),
		ip6({0x3fff, 0x0fff, 0xffff, 0, 0, 0, 0, 1}),
		ip6({0x3fff, 0, 0, 0, 0, 0, 0, 0}),
		ip6({0x5f00, 1, 0, 0, 0, 0, 0, 1}),
		ip6({0xfec0, 0, 0, 0, 0, 0, 0, 1}),
	}
	for address in refused6 {
		testing.expectf(t, !allow(address), "%v allowed", address)
	}

	// One refused address refuses the set; so does an empty set.
	mixed := []net.Endpoint{{net.IP4_Address{93, 184, 216, 34}, 443}, {net.IP4_Loopback, 443}}
	testing.expect(t, !address_public_only("example.test", mixed, nil))
	testing.expect(t, !address_public_only("example.test", nil, nil))
}

@(test)
dns_errors_map_to_runtime_errors :: proc(t: ^testing.T) {
	testing.expect_value(t, error_from_dns({status = .Success}), nil)
	testing.expect_value(t, error_from_dns({status = .Timeout}), .Deadline_Exceeded)
	testing.expect_value(t, error_from_dns({status = .Cancelled}), .Host_Cancelled)
	testing.expect_value(t, error_from_dns({status = .Invalid_Config}), General_Error.Invalid_Config)
	// Every query slot taken: a bound reached (docs/errors.md, row 7), not the
	// caller's configuration.
	testing.expect_value(t, error_from_dns({status = .Busy}), .Capacity)
	missing := error_from_dns({status = .Name_Error})
	testing.expect_value(t, missing, net.Resolve_Error.Unable_To_Resolve)
	// Servers that all answered SERVFAIL or REFUSED: not the deadline.
	refused := error_from_dns({status = .Server_Failure})
	testing.expect_value(t, refused, net.Resolve_Error.Unable_To_Resolve)
	cause := Platform_Error(1)
	testing.expect_value(t, error_from_dns({status = .Network, cause = cause}), cause)
}

// resolve_destroy from a task that does not own the Resolve keeps the
// workspace: the query it would close belongs to the other task, whose
// resolver still writes into those buffers. Before, it ignored close_dns's
// refusal and freed them anyway (a use after free for the open query); now it
// reaches wrong_task (a panic outside this test).
@(test)
resolve_destroy_from_another_task_keeps_the_workspace :: proc(t: ^testing.T) {
	wrong_task_observe_begin()
	_, _, kept := run_on_task(t, proc(p: ^Wait_Probe) {
		owner := new(Task)
		defer free(owner)
		r := new(Resolve)
		defer free(r)
		r._self = r
		r._task = owner
		r._allocator = context.allocator
		r._query._self = &r._query
		assert(resolve_workspace(r) == nil)
		resolve_destroy(r)
		p.flag = r._self == r && r._workspace.tx != nil
		r._query = {}
		resolve_free(r)
	})
	seen := wrong_task_observe_end()
	testing.expect_value(t, seen.calls, 1)
	testing.expect_value(t, seen.name, "resolve_destroy")
	testing.expect(t, kept, "the Resolve and its workspace were left alone")
}
