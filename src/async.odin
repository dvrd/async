// shared:async is the library's one import. It re-exports the runtime
// (src/runtime) and the names its facades need, and composes the modules into
// facades: transport, the per-protocol HTTP facades, and on top of them one
// server (server.odin) and one client (client.odin) that pick the protocol.
// Capsules never import this package (docs/architecture.md).
//
// Every re-export lives in this file, under one header per capsule. The
// runtime's names keep their own; a capsule's names take its prefix (Budget_,
// Owned_, Offload_, Http_ and HTTP_, Exchange_, H2_, H3_, QUIC_, Coding_, WS_,
// TLS_), so they cannot collide with the runtime's or the facades'. A few
// established names predate the rule and keep it: Signal, Scope_Tree, the
// tls names a transport caller builds, Coding and coding_token. Every type a
// public root declaration uses has a root name here; the harness fails the run
// otherwise, and api/async.txt records the public names.
package async

// Relative, so the root builds under any collection name (vendored copies,
// the fixture: collection).
import rt "runtime"
import tls_api "tls"
import "budget"
import owned_api "owned"
import http_api "http"
import v1_api "http/v1"
import hpack_api "http/hpack"
import http2_api "http/v2"
import http3_api "http/v3"
import quic_api "quic"
import compress_api "compress"
import websocket_api "websocket"

// ---- runtime (shared:async/runtime) ----
// What a facade's caller needs. The reactor, kernel, scheduler, DNS wire codec,
// lock-held helpers, platform probes and raw UDP stay public in
// shared:async/runtime for the few hosts that drive them directly.

// runtime/resolver.odin
DNS_Family :: rt.DNS_Family
DNS_Status :: rt.DNS_Status
DNS_Error :: rt.DNS_Error
DNS_Config :: rt.DNS_Config
DNS_RESOLUTION_DELAY :: rt.DNS_RESOLUTION_DELAY
DNS_Workspace :: rt.DNS_Workspace
DNS_Query :: rt.DNS_Query
prepare_dns_ids :: rt.prepare_dns_ids
begin_dns :: rt.begin_dns
dns_results :: rt.dns_results
finish_dns :: rt.finish_dns
close_dns :: rt.close_dns
DNS_Name :: rt.DNS_Name
DNS_Connect :: rt.DNS_Connect
begin_dns_connect :: rt.begin_dns_connect
finish_dns_connect :: rt.finish_dns_connect
close_dns_connect :: rt.close_dns_connect
DNS_CONNECT_ATTEMPT_DELAY :: rt.DNS_CONNECT_ATTEMPT_DELAY
DNS_CONNECT_MIN_ATTEMPT_DELAY :: rt.DNS_CONNECT_MIN_ATTEMPT_DELAY
DNS_CONNECT_RACE :: rt.DNS_CONNECT_RACE

// runtime/runtime.odin
// The runtime's own causes, which are the facades' too: the root's Error
// (errors.odin) holds them, so err == .Pending reads the same everywhere.
General_Error :: rt.General_Error
// A system call's error number (posix.Errno, linux.Errno).
Platform_Error :: rt.Platform_Error
// What the runtime's procedures below return (init, spawn, read, accept, ...):
// a union of General_Error, net.Network_Error, mem.Allocator_Error and
// Platform_Error. The root's Error holds every variant of it;
// error_from_runtime converts one.
Runtime_Error :: rt.Error
Config :: rt.Config
DEFAULT_CONFIG :: rt.DEFAULT_CONFIG
DEFAULT_TEMP_BYTES :: rt.DEFAULT_TEMP_BYTES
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

// runtime/socket.odin
Socket :: rt.Socket
adopt :: rt.adopt
listen :: rt.listen
deadline_valid :: rt.deadline_valid
accept :: rt.accept
read :: rt.read
write :: rt.write
write_parts :: rt.write_parts
WRITE_PARTS_MAX :: rt.WRITE_PARTS_MAX
close_stream :: rt.close_stream
close :: rt.close
bound_endpoint :: rt.bound_endpoint
Connecting_Socket :: rt.Connecting_Socket
begin_connect :: rt.begin_connect
finish_connect :: rt.finish_connect
close_connect :: rt.close_connect
connect_bound_endpoint :: rt.connect_bound_endpoint
Datagram_Socket :: rt.Datagram_Socket
adopt_udp :: rt.adopt_udp
wait_stream :: rt.wait_stream
wait_datagram :: rt.wait_datagram
check_stream_owner :: rt.check_stream_owner
Stream_Probe :: rt.Stream_Probe
probe_stream :: rt.probe_stream

// runtime/socket_posix.odin (a no-op where the runtime has no reactor)
set_close_on_exec :: rt.set_close_on_exec

// ---- tls (shared:async/tls) ----
// The transport facade's TLS names (transport.odin, dial.odin, accept.odin),
// after Go's crypto/tls. A consumer builds trust roots, certificates and ticket
// keys with these and never imports the tls capsule itself. The build-tagged
// cert_pool_*_darwin procedures stay inside the capsule.

// tls/api.odin
TLS_Error :: tls_api.Error
TLS_General_Error :: tls_api.General_Error
TLS_Protocol_Error :: tls_api.Protocol_Error
// The areas of the TLS engine's causes, each a variant of TLS_Error. The
// facade's procedures return the variants above; no member name repeats
// across these enums.
TLS_Client_Error :: tls_api.Client_Error
TLS_Hello_Error :: tls_api.Hello_Error
TLS_Record_Error :: tls_api.Record_Error
TLS_Handshake_Error :: tls_api.Handshake_Error
TLS_Authentication_Error :: tls_api.Authentication_Error
TLS_Cert_Pool_Error :: tls_api.Cert_Pool_Error
TLS_Server_Handshake_Error :: tls_api.Server_Handshake_Error
TLS_IO_Error :: tls_api.IO_Error
// Decides whether a dial may connect to host's resolved addresses (dial.odin
// and the TLS capsule's dial_until). Returning false refuses every address;
// user is Dial_Config.address_policy_user. It runs on the dialing task and must not
// block.
Address_Policy :: tls_api.Address_Policy
Peer_Identity :: tls_api.Peer_Identity
Client_Auth_Type :: tls_api.Client_Auth_Type
Client_Auth_Config :: tls_api.Client_Auth_Config
Server_Ticket_Config :: tls_api.Server_Ticket_Config
TLS_Records :: tls_api.Server_Async_Records
TLS_Record_Wait :: tls_api.Server_Async_Record_Wait
TLS_Try_Read :: tls_api.Server_Async_Try_Read
TLS_Try_Read_Result :: tls_api.Server_Async_Try_Read_Result
TLS_Try_Write :: tls_api.Server_Async_Try_Write
TLS_Try_Write_Result :: tls_api.Server_Async_Try_Write_Result
TLS_Server_Early_Data_Config :: tls_api.Server_Early_Data_Config
Server_Ticket_Keys :: tls_api.Server_Ticket_Keys
server_ticket_keys_init :: tls_api.server_ticket_keys_init
server_ticket_keys_rotate :: tls_api.server_ticket_keys_rotate
server_ticket_keys_destroy :: tls_api.server_ticket_keys_close
Session :: tls_api.Session
Session_Cache :: tls_api.Session_Cache
Cert_Pool :: tls_api.Cert_Pool
cert_pool_parse :: tls_api.cert_pool_parse
cert_pool_load_file :: tls_api.cert_pool_load_file
cert_pool_load_system :: tls_api.cert_pool_load_system
cert_pool_destroy :: tls_api.cert_pool_destroy

// tls/certificate.odin: a chain and its key, replaceable while connections
// run. The server picks one per ClientHello (Accept_TLS_Config.certificates,
// get_certificate), the client per CertificateRequest (Dial_TLS).
Certificate :: tls_api.Certificate
Certificate_Error :: tls_api.Certificate_Error
Certificate_Stats :: tls_api.Certificate_Stats
certificate_from_pem :: tls_api.certificate_from_pem
certificate_replace :: tls_api.certificate_replace
certificate_destroy :: tls_api.certificate_destroy
certificate_fingerprint :: tls_api.certificate_fingerprint
certificate_stats :: tls_api.certificate_stats
// tls/server.odin, tls/handshake.odin
Client_Hello_Info :: tls_api.Client_Hello_Info
Get_Certificate :: tls_api.Get_Certificate
client_hello_supports_certificate :: tls_api.client_hello_supports_certificate
Certificate_Request_Info :: tls_api.Certificate_Request_Info
Get_Client_Certificate :: tls_api.Get_Client_Certificate
// The non-blocking socket handshake the transport drives.
TLS_Async_Conn :: tls_api.Async_Conn
TLS_Async_Handshake_Operation :: tls_api.Async_Handshake_Operation
TLS_Server_Async_Conn :: tls_api.Server_Async_Conn
TLS_Server_Async_Handshake_Operation :: tls_api.Server_Async_Handshake_Operation

// ---- budget (shared:async/budget) ----
// The helpers built on budgets, owned chunks, signals and the offload pool are
// in deferred.odin and coding.odin.

// budget/scope.odin
Budget_Scope :: budget.Scope
Budget_Scope_Error :: budget.Scope_Error
Budget_Lease :: budget.Lease
Budget_Limits :: budget.Limits
Budget_Cost :: budget.Cost
Budget_Snapshot :: budget.Snapshot
Budget_Job_Phase :: budget.Job_Phase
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
Budget_Error :: budget.Error
Budget_Allocator_Error :: budget.Allocator_Error
Budget_Binding_Config :: budget.Config
Budget_Block_Pool :: budget.Block_Pool
Budget_Block_Pool_Stats :: budget.Block_Pool_Stats
BUDGET_BLOCK_ALIGNMENT :: budget.BLOCK_ALIGNMENT
Budget_Block_Waiter :: budget.Block_Waiter
Budget_Arena_Guard :: budget.Arena_Guard
Budget_Stats :: budget.Stats
Budget_Allocation_Info :: budget.Allocation_Info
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

// budget/region.odin
Budget_Pool_Spec :: budget.Pool_Spec
Budget_Pool_View :: budget.Pool_View
Budget_Memory_Plan :: budget.Memory_Plan
Budget_Region :: budget.Region
// Block_Pools, a root record, holds two.
Budget_Sharded_Pool :: budget.Sharded_Pool

// budget/tree.odin
Scope_Tree :: budget.Scope_Tree
scope_tree_open_connection :: budget.scope_tree_open_connection
scope_tree_share_connection :: budget.scope_tree_share_connection
scope_tree_open_operation :: budget.scope_tree_open_operation
scope_tree_adopt_operation :: budget.scope_tree_adopt_operation
scope_tree_connection_allocator :: budget.scope_tree_connection_allocator
scope_tree_close_operation :: budget.scope_tree_close_operation
scope_tree_close :: budget.scope_tree_close

// ---- owned (shared:async/owned) ----

// owned/chunk.odin
Owned_Chunk :: owned_api.Chunk
// The package's causes (owned.Owned_Error), and the union its chunk
// procedures return (owned.Error): an Owned_Error or an allocator's error.
Owned_Error :: owned_api.Owned_Error
Owned_Chunk_Error :: owned_api.Error
owned_allocate :: owned_api.allocate
owned_copy_bounded :: owned_api.copy_bounded
owned_destroy :: owned_api.destroy
owned_move :: owned_api.move
owned_take_dynamic :: owned_api.take_dynamic
owned_valid :: owned_api.valid

// ---- http (shared:async/http) ----
// The names a handler of the unified server (server.odin) or a caller of the
// unified client (client.odin) needs, so a consumer never imports
// shared:async/http itself: the request vocabulary, the protocol limits, the
// status and method vocabulary, the validators, Alt-Svc and content codings.

// http/http.odin
HTTP_Request :: http_api.Request
HTTP_Header :: http_api.Header
HTTP_Method :: http_api.Method
HTTP_URL :: http_api.URL
// The package's causes (http.HTTP_Error), a variant of the root's Error, and
// the union http_url_parse and http_alt_svc_parse return (http.Error): an
// HTTP_Error or an allocator's error.
HTTP_Error :: http_api.HTTP_Error
HTTP_Parse_Error :: http_api.Error
HTTP_Response_Head :: http_api.Response_Head
HTTP_Date_Cache :: http_api.Date_Cache
http_url_parse :: http_api.url_parse
http_url_is_websocket :: http_api.url_is_websocket
HTTP_MAX_HEADER_SIZE :: http_api.MAX_HEADER_SIZE
HTTP_MAX_HEADERS :: http_api.MAX_HEADERS
HTTP_MAX_RECEIVED_HEADER_SIZE :: http_api.MAX_RECEIVED_HEADER_SIZE
HTTP_MAX_RECEIVED_HEADERS :: http_api.MAX_RECEIVED_HEADERS
HTTP_MAX_BODY_SIZE :: http_api.MAX_BODY_SIZE
HTTP_DEFAULT_MAX_BODY_SIZE :: http_api.DEFAULT_MAX_BODY_SIZE
HTTP_MAX_REDIRECTS :: http_api.MAX_REDIRECTS
HTTP_Status :: http_api.HTTP_Status
http_status_text :: http_api.status_text
http_method_text :: http_api.method_text
http_header_name_valid :: http_api.header_name_valid
http_header_value_valid :: http_api.header_value_valid
http_request_body_allowed :: http_api.request_body_allowed
HTTP_Rate_Account :: http_api.Rate_Account

// http/alt_svc.odin: an Alt-Svc header value, every alternative with clear,
// ma and persist.
HTTP_Alt_Svc :: http_api.Alt_Svc
http_alt_svc_parse :: http_api.alt_svc_parse

// http/coding.odin: the content codings coding.odin encodes and decodes. Named
// for the coding helpers, before the prefix rule.
// A content coding this library encodes and decodes: Identity, Gzip or Brotli.
Coding :: http_api.Content_Coding
// The coding's Content-Encoding token: "identity", "gzip" or "br".
coding_token :: http_api.content_coding_token

// ---- http/v1 (shared:async/http/v1) ----

H1_Request_Profile :: v1_api.Request_Profile

// ---- http/hpack (shared:async/http/hpack) ----

Hpack_Field :: hpack_api.Field

// ---- http/v2 (shared:async/http/v2) ----

// The engine's resource limits for one HTTP/2 connection (H2_Server_Config,
// H2_Client_Config).
H2_Limits :: http2_api.Limits
// The engine's own causes (http2.HTTP2_Error): a bad argument, a call in the
// wrong state, a bound of its own. Both are variants of the root's Error.
// Limit_Exceeded, Closed and Invalid_Config are also names of other variants:
// compare with them by their type (HTTP2_Error.Closed).
HTTP2_Error :: http2_api.HTTP2_Error
// The RFC 9113 error codes (section 7): the code of the peer's violation the
// engine found, and the code GOAWAY and RST_STREAM carry.
H2_Error_Code :: http2_api.Error_Code
H2_Connection :: http2_api.Connection
H2_Data_Event :: http2_api.Data_Event
H2_Engine_Options :: http2_api.Engine_Options
H2_Error :: http2_api.Error
H2_Event_Payload :: http2_api.Event_Payload
H2_Ready_Event :: http2_api.Ready_Event
H2_Stream_End_Event :: http2_api.Stream_End_Event
H2_Reset_Event :: http2_api.Reset_Event
H2_Promise_Event :: http2_api.Promise_Event
H2_Peer_Settings_Event :: http2_api.Peer_Settings_Event
H2_Ping_Ack_Event :: http2_api.Ping_Ack_Event
H2_Goaway_Event :: http2_api.Goaway_Event
H2_Terminal_Event :: http2_api.Terminal_Event
H2_Not_Processed_Event :: http2_api.Not_Processed_Event
H2_Event_View :: http2_api.Event_View
H2_Header_Summary :: http2_api.Header_Summary
H2_Headers_Event :: http2_api.Headers_Event
H2_Role :: http2_api.Role
H2_Stream_Handle :: http2_api.Stream_Handle
H2_Stream_Output :: http2_api.Stream_Output

// ---- http/v3 (shared:async/http/v3) ----
// The names a host needs to configure a listener or a pool.

H3_Idle_Config :: http3_api.Idle_Config
H3_MAX_RESPONSE_HEAD_BYTES :: http3_api.CLIENT_HEAD_BYTES
H3_Qpack_Config :: http3_api.Qpack_Config
H3_Request_Phases :: http3_api.Request_Phase_Policy
// The HTTP/3 client's causes. The root reports each as the root's Error
// (h3_exchange_failure), because Capacity and Peer_Reset are names of
// General_Error too.
H3_Client_Error :: http3_api.Client_Error
H3_Body_Status :: http3_api.Body_Status
H3_Client :: http3_api.Client
H3_Client_Request :: http3_api.Client_Request
H3_Connect_IO_Status :: http3_api.Connect_IO_Status
H3_Connect_Stream :: http3_api.Connect_Stream
H3_Duplex_Status :: http3_api.Duplex_Status
H3_Field :: http3_api.Field
H3_Live_Config :: http3_api.Live_Config
H3_Response_Status :: http3_api.Response_Status
H3_Server_Request :: http3_api.Server_Request
H3_Server_Response :: http3_api.Server_Response
H3_Stream_Status :: http3_api.Stream_Status
H3_Upload_Status :: http3_api.Upload_Status

// ---- quic (shared:async/quic) ----
// Retry tokens and stateless reset secrets a listener host keeps across
// listeners (H3_Server_Config).

QUIC_Retry_Tokens :: quic_api.Retry_Tokens
QUIC_Retry_Token_Error :: quic_api.Retry_Token_Error
quic_retry_tokens_init :: quic_api.retry_tokens_init
quic_retry_tokens_rotate :: quic_api.retry_tokens_rotate
quic_retry_tokens_destroy :: quic_api.retry_tokens_destroy
QUIC_Reset_Secrets :: quic_api.Reset_Secrets
QUIC_Reset_Config :: quic_api.Reset_Config
QUIC_Reset_Error :: quic_api.Reset_Error
quic_reset_secrets_init :: quic_api.reset_secrets_init
quic_reset_secrets_rotate :: quic_api.reset_secrets_rotate
quic_reset_secrets_destroy :: quic_api.reset_secrets_destroy

// ---- compress (shared:async/compress) ----
// A Body_Decoder step's result and failure (coding.odin). Coding_Decode_Error
// is a variant of the root's Error.

Coding_Decode_Result :: compress_api.Decode_Result
Coding_Decode_Status :: compress_api.Decode_Status
Coding_Decode_Error :: compress_api.Decode_Error
Coding_Brotli_Level :: compress_api.Brotli_Level

// ---- websocket (shared:async/websocket) ----
// The failures that WS_Close and WS_Refusal carry. WS_Upgrade_Error is a
// variant of the root's Error (ws_dial_failure); WS_Error is the union
// WS_Close.message holds.

WS_Frame_Error :: websocket_api.Frame_Error
WS_Error :: websocket_api.Error
WS_Message_Error :: websocket_api.Message_Error
WS_Upgrade_Error :: websocket_api.Upgrade_Error
WS_Frame_Header :: websocket_api.Frame_Header
WS_Opcode :: websocket_api.Opcode
WS_Upgrade_Request :: websocket_api.Upgrade_Request
