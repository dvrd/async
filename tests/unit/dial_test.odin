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
	testing.expect_value(t, error_from_dns({status = .Success}).kind, Error_Kind.None)
	testing.expect_value(t, error_from_dns({status = .Timeout}).kind, Error_Kind.Timeout)
	testing.expect_value(t, error_from_dns({status = .Cancelled}).kind, Error_Kind.Cancelled)
	testing.expect_value(t, error_from_dns({status = .Invalid_Config}).kind, Error_Kind.Invalid_Config)
	// Every query slot taken: a bound reached (docs/errors.md, row 7), not the
	// caller's configuration.
	testing.expect_value(t, error_from_dns({status = .Busy}).kind, Error_Kind.Capacity)
	missing := error_from_dns({status = .Name_Error})
	testing.expect_value(t, missing.kind, Error_Kind.Network_Error)
	testing.expect_value(t, missing.network_cause, net.Network_Error(net.Resolve_Error.Unable_To_Resolve))
	cause := Error {
		kind = .System_Error,
		system_code = 1,
	}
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
		assert(resolve_workspace(r).kind == .None)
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
