package http3

import "core:fmt"
import "core:testing"
import "core:time"

// A request deadline shorter than the round trip, on a lane that carries a tunnel.
@(test)
probe_short_deadline_keeps_tunnels :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {enable_connect_protocol = true, max_request_body = 1 << 20}) {
		return
	}

	defer e2e_stop(f)
	relay := new(E2E_Relay)
	defer free(relay)
	e2e_relay_start(relay, f, 7, 0, 0, 1000)
	relay.delay_min, relay.delay_max = 100 * time.Millisecond, 100 * time.Millisecond
	defer e2e_relay_stop(relay)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	assert(pool_init(pool, {max_lanes = 1}, context.allocator) == .None)
	result := new(Client_Result)
	defer free(result)
	tunnel := new(Client_Connect)
	defer free(tunnel)

	if !testing.expect_value(t, e2e_tunnel_open(f, pool, "/tunnel/echo", tunnel, 10 * time.Second), Client_Error.None) {
		return
	}

	r := e2e_tunnel_run(tunnel, 100, 100, false, false, 10 * time.Second)
	testing.expectf(t, r.error == .None && r.received == 100, "tunnel before: %v", r)
	// Let the lane go quiet.
	quiet := time.tick_now()

	for time.tick_since(quiet) < 1500 * time.Millisecond {
		e2e_pump(pool)
	}

	before := pool.slots[0].client.datagrams_in
	fmt.printfln("PROBE datagrams before=%d", before)
	e2e_exchange(f, pool, {method = "GET", target = "/fix/10"}, budget = 60 * time.Millisecond, result = result)
	fmt.printfln("PROBE exchange error=%v reason=%q", result.error, e2e_reason(result))
	testing.expect_value(t, result.error, Client_Error.Deadline)
	fmt.printfln("PROBE datagrams after=%d dead=%v", pool.slots[0].client.datagrams_in, pool.slots[0].client.dead)
	fmt.printfln("PROBE tunnel owner=%v cancelled=%v", tunnel.owner != nil, tunnel.stream.cancelled)
	r = e2e_tunnel_run(tunnel, 100, 100, false, false, 10 * time.Second, 100, 100)
	fmt.printfln("PROBE tunnel after: %v", r)
	testing.expectf(t, r.error == .None && r.received == 100, "tunnel after a request deadline: %v", r)
}
