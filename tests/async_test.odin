package async

import "core:net"
import "core:testing"
import "core:time"
import rt "runtime"
import tls_api "tls"
import credential_store "tls/credentials/store"

// A name missing from src/async.odin fails to compile here; a name that
// aliases a different declaration fails the type checks.
@(test)
root_reexports_the_runtime :: proc(t: ^testing.T) {
	// runtime.odin
	r: Runtime
	runtime_view: ^rt.Runtime = &r
	testing.expect(t, init(runtime_view, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	deadline: rt.Deadline = deadline_after(&r, time.Second)
	testing.expect(t, deadline.epoch == r.epoch)
	testing.expect(t, DEFAULT_CONFIG == rt.DEFAULT_CONFIG)
	result: rt.Resume_Result = Resume_Result.Done
	testing.expect(t, result == .Done)
	testing.expect(t, destroy(&r).kind == .None)

	// reactor.odin and the platform reactor files
	directions: rt.Directions = Directions{.Read, Direction.Write}
	testing.expect(t, card(directions) == 2)
	_ = rt.reactor_kernel_init == reactor_kernel_init
	_ = rt.reactor_now == reactor_now

	// resolver.odin
	address, literal := dns_literal4("127.0.0.1")
	testing.expect(t, literal && address == net.IP4_Address{127, 0, 0, 1})
	family: rt.DNS_Family = DNS_Family.Both_A_First
	testing.expect(t, family == .Both_A_First)
	query: DNS_Query
	_ = &query
	_ = rt.begin_dns == begin_dns

	// scheduler.odin
	testing.expect(t, SCHEDULER_POLL_BUDGET == rt.SCHEDULER_POLL_BUDGET)
	scheduler_error: rt.Scheduler_Error = Scheduler_Error.None
	testing.expect(t, scheduler_error == .None)

	// socket.odin
	testing.expect(t, MAX_DATAGRAM_PAYLOAD == rt.MAX_DATAGRAM_PAYLOAD)
	socket: rt.Socket = Socket{}
	datagram: rt.Datagram_Socket = Datagram_Socket{}
	probe: rt.Stream_Probe = Stream_Probe.Empty
	testing.expect(t, probe == .Empty)
	testing.expect(t, close(socket).kind == .Closed)
	testing.expect(t, close(datagram).kind == .Closed)
	_ = rt.read == read
	_ = rt.write == write
}

// The transport facade's TLS names alias the capsules' declarations.
@(test)
root_aliases_the_transport_tls_names :: proc(t: ^testing.T) {
	failure: tls_api.Error = TLS_Error(nil)
	testing.expect(t, failure == nil)
	peer: tls_api.Peer_Identity = Peer_Identity{authenticated = true}
	testing.expect(t, peer.authenticated)
	auth: tls_api.Client_Auth_Config = Client_Auth_Config{mode = Client_Auth_Mode.Disabled}
	testing.expect(t, auth.mode == tls_api.Client_Auth_Mode.Disabled)
	tickets: ^tls_api.Server_Ticket_Config = (^Server_Ticket_Config)(nil)
	keys: ^tls_api.Server_Ticket_Keys = (^Server_Ticket_Keys)(nil)
	session: ^tls_api.Session = (^Session)(nil)
	cache: ^tls_api.Session_Cache = (^Session_Cache)(nil)
	pool: ^tls_api.Root_Pool = (^Root_Pool)(nil)
	store: ^credential_store.Store = (^Credential_Store)(nil)
	testing.expect(t, tickets == nil && keys == nil && session == nil && cache == nil && pool == nil && store == nil)
	policy: tls_api.Address_Policy = Address_Policy(proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {return true})
	testing.expect(t, policy != nil)
	store_error: credential_store.Error = Credential_Error{kind = .Busy}
	testing.expect(t, store_error.kind == .Busy)
	_ = tls_api.server_ticket_keys_init == server_ticket_keys_init
	_ = tls_api.server_ticket_keys_rotate == server_ticket_keys_rotate
	_ = tls_api.server_ticket_keys_close == server_ticket_keys_close
	_ = tls_api.root_pool_parse == root_pool_parse
	_ = tls_api.root_pool_load_file == root_pool_load_file
	_ = tls_api.root_pool_load_system == root_pool_load_system
	_ = tls_api.root_pool_destroy == root_pool_destroy
}
