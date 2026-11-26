// shared:async is the library's one import. It re-exports the runtime
// (src/runtime) and the names its facades need, and composes the modules into
// facades: transport, the per-protocol HTTP facades, and on top of them one
// server (server.odin) and one client (client.odin) that pick the protocol.
// Capsules never import this package (docs/architecture.md).
package async

// Relative, so the root builds under any collection name (vendored copies,
// the fixture: collection).
import rt "runtime"
import tls_api "tls"
import credential_store "tls/credentials/store"
import "budget"
import http_api "http"
import exchange_api "http/exchange"
import http2_api "http/v2"
import http3_api "http/v3"
import offload_api "offload"
import owned_api "owned"
import signal_api "signal"
import websocket_api "websocket"

// runtime/reactor.odin
Direction :: rt.Direction
Directions :: rt.Directions
Socket_Kind :: rt.Socket_Kind
Waiter :: rt.Waiter
Reactor :: rt.Reactor
Ready_Event :: rt.Ready_Event
reactor_init :: rt.reactor_init
reactor_now :: rt.reactor_now
deadline_token :: rt.deadline_token
remove_deadline_locked :: rt.remove_deadline_locked
set_wait_deadline_locked :: rt.set_wait_deadline_locked
clear_wait_locked :: rt.clear_wait_locked
remove_timer_locked :: rt.remove_timer_locked
reactor_prepare_task :: rt.reactor_prepare_task
close_slot_locked :: rt.close_slot_locked
reactor_release_task_locked :: rt.reactor_release_task_locked
reactor_release_task :: rt.reactor_release_task
reactor_wait_locked :: rt.reactor_wait_locked
reactor_sleep :: rt.reactor_sleep
reactor_interrupt :: rt.reactor_interrupt
reactor_poll :: rt.reactor_poll
reactor_destroy :: rt.reactor_destroy

// runtime/reactor_bsd.odin, reactor_linux.odin, reactor_unsupported.odin:
// every platform defines these five.
reactor_kernel_init :: rt.reactor_kernel_init
reactor_kernel_attach :: rt.reactor_kernel_attach
reactor_kernel_interrupt :: rt.reactor_kernel_interrupt
reactor_kernel_wait :: rt.reactor_kernel_wait
reactor_kernel_destroy :: rt.reactor_kernel_destroy

// runtime/resolver.odin
DNS_Family :: rt.DNS_Family
DNS_Status :: rt.DNS_Status
DNS_Error :: rt.DNS_Error
DNS_Config :: rt.DNS_Config
DNS_Workspace :: rt.DNS_Workspace
DNS_Query :: rt.DNS_Query
prepare_dns_ids :: rt.prepare_dns_ids
DNS_Region :: rt.DNS_Region
dns_region :: rt.dns_region
dns_overlap :: rt.dns_overlap
dns_workspace_valid :: rt.dns_workspace_valid
begin_dns :: rt.begin_dns
dns_literal4 :: rt.dns_literal4
dns_literal6 :: rt.dns_literal6
dns_terminal :: rt.dns_terminal
dns_open :: rt.dns_open
dns_open_server :: rt.dns_open_server
dns_server_failure :: rt.dns_server_failure
dns_retry :: rt.dns_retry
dns_results :: rt.dns_results
finish_dns :: rt.finish_dns
close_dns :: rt.close_dns
dns_close_locked :: rt.dns_close_locked
DNS_Name :: rt.DNS_Name
dns_u16 :: rt.dns_u16
dns_put16 :: rt.dns_put16
dns_lower :: rt.dns_lower
dns_label_byte :: rt.dns_label_byte
dns_equal :: rt.dns_equal
dns_host :: rt.dns_host
dns_read_name :: rt.dns_read_name
dns_encode :: rt.dns_encode
DNS_RR :: rt.DNS_RR
dns_rr :: rt.dns_rr
dns_decode :: rt.dns_decode
DNS_Connect :: rt.DNS_Connect
begin_dns_connect :: rt.begin_dns_connect
finish_dns_connect :: rt.finish_dns_connect
dns_connect_failure :: rt.dns_connect_failure
close_dns_connect :: rt.close_dns_connect

// runtime/runtime.odin
Error_Kind :: rt.Error_Kind
Error :: rt.Error
Config :: rt.Config
DEFAULT_CONFIG :: rt.DEFAULT_CONFIG
Runtime :: rt.Runtime
Deadline :: rt.Deadline
init :: rt.init
register :: rt.register
spawn :: rt.spawn
wake :: rt.wake
register_group :: rt.register_group
retire_group_unstarted :: rt.retire_group_unstarted
cancel :: rt.cancel
cancelled :: rt.cancelled
unregister :: rt.unregister
start :: rt.start
run :: rt.run
shutdown :: rt.shutdown
join :: rt.join
wait_idle :: rt.wait_idle
task_state :: rt.task_state
deadline_after :: rt.deadline_after
sleep_until :: rt.sleep_until
sleep_until_earlier :: rt.sleep_until_earlier
destroy :: rt.destroy
Task_State :: rt.Task_State
Resume_Result :: rt.Resume_Result
Task :: rt.Task
Capacity :: rt.Capacity
capacity :: rt.capacity
reserve :: rt.reserve
Reserve_Metrics :: rt.Reserve_Metrics
reserve_measured :: rt.reserve_measured
Runtime_Snapshot :: rt.Runtime_Snapshot
runtime_snapshot :: rt.runtime_snapshot
pin_current_task :: rt.pin_current_task
is_current_task :: rt.is_current_task
worker_thread_active :: rt.worker_thread_active

// runtime/scheduler.odin
Scheduler_Error :: rt.Scheduler_Error
SCHEDULER_POLL_BUDGET :: rt.SCHEDULER_POLL_BUDGET
Driver :: rt.Driver
Scheduler :: rt.Scheduler
_scheduler_init :: rt._scheduler_init
_scheduler_register_locked :: rt._scheduler_register_locked
_scheduler_unregister_locked :: rt._scheduler_unregister_locked
_scheduler_wake :: rt._scheduler_wake
_scheduler_start :: rt._scheduler_start
_scheduler_set_driver :: rt._scheduler_set_driver
_scheduler_driver_awake :: rt._scheduler_driver_awake
_scheduler_run_current :: rt._scheduler_run_current
_scheduler_request_stop :: rt._scheduler_request_stop
_scheduler_join :: rt._scheduler_join
_scheduler_destroy :: rt._scheduler_destroy

// runtime/socket.odin
Socket :: rt.Socket
adopt :: rt.adopt
adopt_socket :: rt.adopt_socket
listen :: rt.listen
lookup_socket_locked :: rt.lookup_socket_locked
owned_socket_locked :: rt.owned_socket_locked
deadline_valid :: rt.deadline_valid
operation_socket :: rt.operation_socket
wait_socket :: rt.wait_socket
accept :: rt.accept
read :: rt.read
write :: rt.write
close_stream :: rt.close_stream
close_datagram :: rt.close_datagram
close :: rt.close
close_socket_kind :: rt.close_socket_kind
bound_endpoint :: rt.bound_endpoint
set_option :: rt.set_option
socket_admission_locked :: rt.socket_admission_locked
Connecting_Socket :: rt.Connecting_Socket
begin_connect :: rt.begin_connect
finish_connect :: rt.finish_connect
close_connect :: rt.close_connect
connect_bound_endpoint :: rt.connect_bound_endpoint
connect_operation_deadline :: rt.connect_operation_deadline
Datagram_Socket :: rt.Datagram_Socket
MAX_DATAGRAM_PAYLOAD :: rt.MAX_DATAGRAM_PAYLOAD
adopt_udp :: rt.adopt_udp
bind_udp :: rt.bind_udp
receive_udp :: rt.receive_udp
send_udp :: rt.send_udp
udp_bound_endpoint :: rt.udp_bound_endpoint
udp_set_option :: rt.udp_set_option
receive_udp_metadata :: rt.receive_udp_metadata
send_udp_ecn :: rt.send_udp_ecn
udp_enable_ecn :: rt.udp_enable_ecn
udp_disable_fragmentation :: rt.udp_disable_fragmentation
udp_fragmentation_policy :: rt.udp_fragmentation_policy
udp_fragmentation_policy_locked :: rt.udp_fragmentation_policy_locked
wait_stream :: rt.wait_stream
wait_datagram :: rt.wait_datagram
stream_wait_locked :: rt.stream_wait_locked
check_stream_owner :: rt.check_stream_owner
Stream_Probe :: rt.Stream_Probe
probe_stream :: rt.probe_stream
connect_supported :: rt.connect_supported
connect_native_begin :: rt.connect_native_begin
connect_native_poll :: rt.connect_native_poll
callback_transport_supported :: rt.callback_transport_supported
udp_supported :: rt.udp_supported

// The transport facade's TLS and credential names (transport.odin, dial.odin,
// accept.odin). A consumer builds trust roots, credentials and ticket keys with
// these and never imports the tls capsule itself. The build-tagged
// root_pool_*_darwin procedures stay inside the capsule.
TLS_Error :: tls_api.Error
// Decides whether a dial may connect to host's resolved addresses (dial.odin
// and the TLS capsule's dial_until). Returning false refuses every address;
// user is Dial_Config.policy_user. It runs on the dialing task and must not
// block.
Address_Policy :: tls_api.Address_Policy
Peer_Identity :: tls_api.Peer_Identity
Client_Auth_Mode :: tls_api.Client_Auth_Mode
Client_Auth_Config :: tls_api.Client_Auth_Config
Server_Ticket_Config :: tls_api.Server_Ticket_Config
Server_Ticket_Keys :: tls_api.Server_Ticket_Keys
server_ticket_keys_init :: tls_api.server_ticket_keys_init
server_ticket_keys_rotate :: tls_api.server_ticket_keys_rotate
server_ticket_keys_close :: tls_api.server_ticket_keys_close
Session :: tls_api.Session
Session_Cache :: tls_api.Session_Cache
Root_Pool :: tls_api.Root_Pool
root_pool_parse :: tls_api.root_pool_parse
root_pool_load_file :: tls_api.root_pool_load_file
root_pool_load_system :: tls_api.root_pool_load_system
root_pool_destroy :: tls_api.root_pool_destroy
Credential_Store :: credential_store.Store
Credential_Error :: credential_store.Error

// ---- Budgets, owned chunks, signals and the offload pool (plan 025) ----
// The capsules a host otherwise imports as shared:async/budget, owned, signal
// and offload, prefixed so they cannot collide with the runtime's names. The
// helpers built on them are in deferred.odin and coding.odin.

// budget/scope.odin
Budget_Scope :: budget.Scope
Budget_Error :: budget.Error
Budget_Lease :: budget.Lease
Budget_Limits :: budget.Limits
Budget_Cost :: budget.Cost
Budget_Snapshot :: budget.Snapshot
BUDGET_MAX_DEPTH :: budget.MAX_DEPTH
budget_close :: budget.close
budget_cost_of :: budget.cost_of
budget_covers :: budget.covers
budget_create_child :: budget.create_child
budget_create_root :: budget.create_root
budget_phase_of :: budget.phase_of
budget_release :: budget.release
budget_release_scope :: budget.release_scope
budget_reserve :: budget.reserve
budget_retain_scope :: budget.retain_scope
budget_same_root :: budget.same_root
budget_same_scope :: budget.same_scope
budget_scope_of :: budget.scope_of
budget_snapshot :: budget.snapshot
budget_managed :: budget.managed

// budget/allocator.odin
Budget_Binding :: budget.Binding
Budget_Allocator_Error :: budget.Allocator_Error
budget_allocate :: budget.allocate
budget_allocation_info :: budget.allocation_info
budget_allocator :: budget.allocator
budget_allocator_scope :: budget.allocator_scope
budget_binding_create :: budget.create
budget_is_managed_allocator :: budget.is_managed_allocator
budget_binding_release :: budget.binding_release
budget_retain_allocator :: budget.retain_allocator
budget_stats :: budget.stats
budget_allocate_pinned :: budget.allocate_pinned
budget_pin_allocator :: budget.pin_allocator

// budget/tree.odin
Scope_Tree :: budget.Scope_Tree
scope_tree_open_connection :: budget.scope_tree_open_connection
scope_tree_share_connection :: budget.scope_tree_share_connection
scope_tree_open_operation :: budget.scope_tree_open_operation
scope_tree_adopt_operation :: budget.scope_tree_adopt_operation
scope_tree_connection_allocator :: budget.scope_tree_connection_allocator
scope_tree_close_operation :: budget.scope_tree_close_operation
scope_tree_close :: budget.scope_tree_close

// owned/chunk.odin
Owned_Chunk :: owned_api.Chunk
Owned_Error :: owned_api.Error
owned_allocate :: owned_api.allocate
owned_copy_bounded :: owned_api.copy_bounded
owned_destroy :: owned_api.destroy
owned_move :: owned_api.move
owned_take_dynamic :: owned_api.take_dynamic
owned_valid :: owned_api.valid

// signal/signal.odin
Signal :: signal_api.Signal
signal_create :: signal_api.create
signal_detach :: signal_api.detach
signal_release :: signal_api.release
signal_retain :: signal_api.retain
signal_wake :: signal_api.wake

// offload/pool.odin
Offload_Error :: offload_api.Error
Offload_Handle :: offload_api.Handle
Offload_Notification :: offload_api.Notification
Offload_Pool :: offload_api.Pool
Offload_Work :: offload_api.Work
Offload_Work_Context :: offload_api.Work_Context
offload_cancel :: offload_api.cancel
offload_cancelled :: offload_api.cancelled
offload_init :: offload_api.init
offload_shutdown :: offload_api.shutdown
offload_join :: offload_api.join
offload_destroy :: offload_api.destroy
offload_poll :: offload_api.poll
offload_release :: offload_api.release
offload_submit_scoped :: offload_api.submit_scoped

// ---- HTTP vocabulary (plan 027) ----
// The names a handler of the unified server (server.odin) or a caller of the
// unified client (client.odin) needs, so a consumer never imports
// shared:async/http or shared:async/http/exchange itself.

// http/http.odin
Http_Request :: http_api.Request
Http_Header :: http_api.Header
Http_Method :: http_api.Method
Http_URL :: http_api.URL
Http_Error :: http_api.Error
Http_Error_Kind :: http_api.Error_Kind
Http_Response_Head :: http_api.Response_Head
http_url_parse :: http_api.url_parse

// http/exchange/exchange.odin: a response body a handler produces. Named
// Exchange_Body because Exchange alone would read as the client's exchange.
Exchange_Body :: exchange_api.Exchange
Exchange_State :: exchange_api.State
Exchange_Config :: exchange_api.Config
Exchange_Error :: exchange_api.Error
Exchange_Error_Kind :: exchange_api.Error_Kind
Exchange_Submit_Result :: exchange_api.Submit_Result
exchange_init :: exchange_api.init
exchange_respond :: exchange_api.respond
exchange_submit :: exchange_api.submit
exchange_finish :: exchange_api.finish
exchange_head :: exchange_api.head
exchange_cancel :: exchange_api.cancel
exchange_fail :: exchange_api.fail
exchange_destroy :: exchange_api.destroy

// ---- HTTP vocabulary and TLS errors (plan 032) ----
// What a client built on the unified client still needs besides plan 027's
// names: the protocol limits, the status and method vocabulary and the
// validators, and the TLS error kinds a caller switches on.

// http/http.odin
HTTP_MAX_HEADER_SIZE :: http_api.MAX_HEADER_SIZE
HTTP_MAX_HEADERS :: http_api.MAX_HEADERS
HTTP_MAX_BODY_SIZE :: http_api.MAX_BODY_SIZE
HTTP_DEFAULT_MAX_BODY_SIZE :: http_api.DEFAULT_MAX_BODY_SIZE
HTTP_MAX_REDIRECTS :: http_api.MAX_REDIRECTS
Http_Status :: http_api.HTTP_Status
http_status_text :: http_api.status_text
http_method_text :: http_api.method_text
http_header_name_valid :: http_api.header_name_valid
http_header_value_valid :: http_api.header_value_valid
http_request_body_allowed :: http_api.request_body_allowed

// tls/api.odin
TLS_General_Error :: tls_api.General_Error

// ---- Protocol errors that root failures carry ----
// H2_Failure.engine, H3_Failure.client, WS_Close, WS_Refusal and
// ws_dial_failure hand a caller these; the harness fails a root declaration
// that uses a capsule type without a root name.

// http/v2
H2_Engine_Error :: http2_api.Error

// http/v3
H3_Client_Error :: http3_api.Client_Error

// websocket
WS_Frame_Error :: websocket_api.Frame_Error
WS_Message_Error :: websocket_api.Message_Error
WS_Upgrade_Error :: websocket_api.Upgrade_Error
