#+build darwin, linux
package async

import "core:net"
import "core:testing"

@(test)
udp_fragmentation_borrow_checks_kind_generation_and_closure :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}).kind == .None)
	owner := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Waiting},
	}

	assert(register(&r, &owner).kind == .None)

	for endpoint in ([]net.Endpoint{{net.IP4_Loopback, 0}, {net.IP6_Loopback, 0}}) {
		socket, error := bind_udp(&r, &owner, endpoint)
		assert(error.kind == .None)
		family := net.family_from_endpoint(endpoint)
		policy, pe := udp_disable_fragmentation(socket, family)
		testing.expect(t, pe.kind == .None && policy.status == .Configured)
		observed, qe := udp_fragmentation_policy(socket, family)
		testing.expect(t, qe.kind == .None && observed == policy)
		_, invalid := udp_disable_fragmentation(socket, net.Address_Family(17))
		testing.expect(t, invalid.kind == .Invalid_Config)
		assert(close_udp(socket).kind == .None)
		replacement, re := bind_udp(&r, &owner, endpoint)
		assert(re.kind == .None)
		_, stale := udp_disable_fragmentation(socket, family)
		testing.expect(t, stale.kind == .Closed)
		assert(close_udp(replacement).kind == .None)
	}

	tcp, create_error := net.create_socket(.IP4, .TCP)
	assert(create_error == nil)
	handle, adopt_error := adopt(&r, &owner, tcp.(net.TCP_Socket))
	assert(adopt_error.kind == .None)
	_, wrong_kind := udp_disable_fragmentation({_socket = handle}, .IP4)
	testing.expect(t, wrong_kind.kind == .Invalid_Socket)
	assert(close(handle).kind == .None)
	assert(unregister(&r, &owner).kind == .None)
	assert(destroy(&r).kind == .None)
	_, closed := udp_disable_fragmentation({}, .IP4)
	testing.expect(t, closed.kind == .Closed)
}
