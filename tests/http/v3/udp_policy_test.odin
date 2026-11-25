package http3

import "core:net"
import "core:testing"
import credential_store "shared:async/tls/credentials/store"

@(test)
h3_listener_and_standalone_publish_nonfragmenting_sockets :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	endpoints := [?]net.Endpoint{{net.IP4_Loopback, 0}, {net.IP6_Loopback, 0}}

	for endpoint in endpoints {
		listener := new(Listener)
		defer free(listener)
		listener.config = {
			endpoint    = endpoint,
			credentials = store,
		}

		_, ok := listener_listen(listener)
		assert(ok)
		defer listener_close(listener)
		family := net.family_from_endpoint(endpoint)
		testing.expect_value(t, net.udp_fragmentation_policy(listener.socket, family).status, .Configured)
		live := new(Live)
		defer free(live)
		live.config = {
			endpoint    = endpoint,
			credentials = store,
		}

		_, opened := live_listen(live)
		assert(opened)
		defer live_close(live)
		testing.expect_value(t, net.udp_fragmentation_policy(live.socket, family).status, .Configured)
	}
}
