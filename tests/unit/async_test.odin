package async

import "core:net"
import "core:testing"
import "core:time"
import rt "runtime"
import tls_api "tls"
import "budget"
import http_api "http"
import http2_api "http/v2"
import http3_api "http/v3"
import owned_api "owned"
import quic_api "quic"
import compress_api "compress"
import websocket_api "websocket"

// A name missing from src/async.odin fails to compile here; a name that
// aliases a different declaration fails the type checks.
@(test)
root_reexports_the_runtime :: proc(t: ^testing.T) {
	// runtime.odin
	r: Runtime
	runtime_view: ^rt.Runtime = &r
	testing.expect(t, init(runtime_view, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	deadline: rt.Deadline = deadline_after(&r, time.Second)
	testing.expect(t, deadline.epoch == r.epoch)
	testing.expect(t, DEFAULT_CONFIG == rt.DEFAULT_CONFIG)
	result: rt.Resume_Result = Resume_Result.Done
	testing.expect(t, result == .Done)
	testing.expect(t, destroy(&r) == nil)

	state: rt.Task_State = Task_State.Done
	testing.expect(t, state == .Done)
	_ = rt.task_state == task_state
	_ = rt.spawn == spawn
	_ = rt.runtime_snapshot == runtime_snapshot

	// resolver.odin
	family: rt.DNS_Family = DNS_Family.Both_A_First
	testing.expect(t, family == .Both_A_First)
	query: DNS_Query
	_ = &query
	_ = rt.begin_dns == begin_dns
	_ = rt.finish_dns == finish_dns
	_ = rt.begin_dns_connect == begin_dns_connect

	// socket.odin
	socket: rt.Socket = Socket{}
	datagram: rt.Datagram_Socket = Datagram_Socket{}
	probe: rt.Stream_Probe = Stream_Probe.Empty
	testing.expect(t, probe == .Empty)
	testing.expect(t, close(socket) == General_Error.Closed)
	testing.expect(t, close(datagram) == General_Error.Closed)
	_ = rt.read == read
	_ = rt.write == write
	_ = rt.wait_datagram == wait_datagram
}

// The transport facade's TLS names alias the capsules' declarations.
@(test)
root_aliases_the_transport_tls_names :: proc(t: ^testing.T) {
	failure: tls_api.Error = TLS_Error(nil)
	testing.expect(t, failure == nil)
	peer: tls_api.Peer_Identity = Peer_Identity{authenticated = true}
	testing.expect(t, peer.authenticated)
	auth: tls_api.Client_Auth_Config = Client_Auth_Config{client_auth = Client_Auth_Type.No_Client_Cert}
	testing.expect(t, auth.client_auth == tls_api.Client_Auth_Type.No_Client_Cert)
	tickets: ^tls_api.Server_Ticket_Config = (^Server_Ticket_Config)(nil)
	keys: ^tls_api.Server_Ticket_Keys = (^Server_Ticket_Keys)(nil)
	session: ^tls_api.Session = (^Session)(nil)
	cache: ^tls_api.Session_Cache = (^Session_Cache)(nil)
	pool: ^tls_api.Cert_Pool = (^Cert_Pool)(nil)
	store: ^tls_api.Certificate = (^Certificate)(nil)
	testing.expect(t, tickets == nil && keys == nil && session == nil && cache == nil && pool == nil && store == nil)
	policy: tls_api.Address_Policy = Address_Policy(proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {return true})
	testing.expect(t, policy != nil)
	store_error: tls_api.Error = Certificate_Error.Busy
	testing.expect(t, store_error == .Busy)
	_ = tls_api.server_ticket_keys_init == server_ticket_keys_init
	_ = tls_api.server_ticket_keys_rotate == server_ticket_keys_rotate
	_ = tls_api.server_ticket_keys_close == server_ticket_keys_destroy
	_ = tls_api.cert_pool_parse == cert_pool_parse
	_ = tls_api.cert_pool_load_file == cert_pool_load_file
	_ = tls_api.cert_pool_load_system == cert_pool_load_system
	_ = tls_api.cert_pool_destroy == cert_pool_destroy
}

// The budget, owned, signal and offload names alias the capsules'
// declarations (plan 025's block of src/async.odin).
@(test)
root_aliases_the_budget_owned_signal_and_offload_names :: proc(t: ^testing.T) {
	scope: budget.Scope = Budget_Scope{}
	testing.expect(t, !budget_managed(scope))
	limits: budget.Limits = Budget_Limits{}
	cost: budget.Cost = Budget_Cost{}
	lease: budget.Lease = Budget_Lease{}
	snapshot: budget.Snapshot = Budget_Snapshot{}
	failure: budget.Scope_Error = Budget_Scope_Error.None
	binding: budget.Binding = Budget_Binding{}
	allocation: budget.Error = Budget_Error{}
	tree: budget.Scope_Tree = Scope_Tree{}
	_, _, _, _, _, _, _, _ = limits, cost, lease, snapshot, failure, binding, allocation, tree
	testing.expect(t, BUDGET_MAX_DEPTH == budget.MAX_DEPTH)
	_ = budget.close == budget_close
	_ = budget.cost_of == budget_cost_of
	_ = budget.covers == budget_covers
	_ = budget.create_child == budget_create_child
	_ = budget.create_root == budget_create_root
	_ = budget.phase_of == budget_phase_of
	_ = budget.release == budget_release
	_ = budget.release_scope == budget_release_scope
	_ = budget.reserve == budget_reserve
	_ = budget.retain_scope == budget_retain_scope
	_ = budget.same_root == budget_same_root
	_ = budget.same_scope == budget_same_scope
	_ = budget.scope_of == budget_scope_of
	_ = budget.snapshot == budget_snapshot
	_ = budget.allocate == budget_allocate
	_ = budget.allocation_info == budget_allocation_info
	_ = budget.allocator == budget_allocator
	_ = budget.allocator_scope == budget_allocator_scope
	_ = budget.create == budget_binding_create
	_ = budget.is_managed_allocator == budget_is_managed_allocator
	_ = budget.binding_release == budget_binding_release
	_ = budget.retain_allocator == budget_retain_allocator
	_ = budget.stats == budget_stats
	_ = budget.allocate_pinned == budget_allocate_pinned
	_ = budget.pin_allocator == budget_pin_allocator
	_ = budget.scope_tree_open_connection == scope_tree_open_connection
	_ = budget.scope_tree_share_connection == scope_tree_share_connection
	_ = budget.scope_tree_open_operation == scope_tree_open_operation
	_ = budget.scope_tree_adopt_operation == scope_tree_adopt_operation
	_ = budget.scope_tree_connection_allocator == scope_tree_connection_allocator
	_ = budget.scope_tree_close_operation == scope_tree_close_operation
	_ = budget.scope_tree_close == scope_tree_close

	chunk: owned_api.Chunk = Owned_Chunk{}
	testing.expect(t, !owned_valid(&chunk))
	owned_failure: owned_api.Error = Owned_Chunk_Error{}
	owned_cause: owned_api.Owned_Error = Owned_Error.Limit_Exceeded
	_ = owned_cause
	_ = owned_failure
	_ = owned_api.allocate == owned_allocate
	_ = owned_api.copy_bounded == owned_copy_bounded
	_ = owned_api.destroy == owned_destroy
	_ = owned_api.move == owned_move
	_ = owned_api.take_dynamic == owned_take_dynamic

	s: Signal = Signal{}
	testing.expect(t, !signal_wake(s))
	_ = signal_create == signal_create
	_ = signal_detach == signal_detach
	_ = signal_release == signal_release
	_ = signal_retain == signal_retain

	pool: ^Offload_Pool = (^Offload_Pool)(nil)
	handle: Offload_Handle = Offload_Handle{}
	work: Offload_Work = Offload_Work{}
	notice: Offload_Notification = Offload_Notification{}
	context_view: Offload_Work_Context = Offload_Work_Context{}
	offload_failure: Offload_Error = Offload_Error.None
	_, _, _, _, _ = handle, work, notice, context_view, offload_failure
	testing.expect(t, pool == nil)
	_ = offload_cancel == offload_cancel
	_ = offload_cancelled == offload_cancelled
	_ = offload_init == offload_init
	_ = offload_shutdown == offload_shutdown
	_ = offload_join == offload_join
	_ = offload_destroy == offload_destroy
	_ = offload_poll == offload_poll
	_ = offload_release == offload_release
	_ = offload_submit_scoped == offload_submit_scoped
}

// The HTTP names a handler or a client caller needs alias the http capsule's
// declarations (plan 027); the exchange names are the root's own (exchange.odin).
@(test)
root_aliases_the_http_names :: proc(t: ^testing.T) {
	request: http_api.Request = HTTP_Request{method = HTTP_Method.GET, url = "https://example.invalid/"}
	header: http_api.Header = HTTP_Header{"accept", "*/*"}
	head: http_api.Response_Head = HTTP_Response_Head{status = 204}
	failure: http_api.Error = HTTP_Parse_Error(HTTP_Error.Invalid_URL)
	url, parse_error := http_url_parse(request.url)
	testing.expect(t, parse_error == nil && url.secure && url.host == "example.invalid")
	alias: http_api.URL = HTTP_URL(url)
	_, _, _, _ = header, head, failure, alias
	_ = http_api.url_parse == http_url_parse
	_ = http_api.url_is_websocket == http_url_is_websocket
	testing.expect(t, !http_url_is_websocket(url))

	x: Exchange_Body = Exchange_Body{}
	state: Exchange_State = Exchange_State.Uninitialized
	config: Exchange_Config = Exchange_Config{}
	error: Error = nil
	submitted: Exchange_Submit_Result = Exchange_Submit_Result.Accepted
	_, _, _, _ = state, config, error, submitted
	testing.expect(t, exchange_init(&x, .GET) == nil)
	testing.expect(t, exchange_respond(&x, {status = 200, content_length = 0}) == nil)
	testing.expect(t, exchange_finish(&x) == nil)
	_, committed := exchange_head(&x)
	testing.expect(t, committed)
	exchange_destroy(&x)
	_ = exchange_submit == exchange_submit
	_ = exchange_cancel == exchange_cancel
	_ = exchange_fail == exchange_fail
}

// The limits, the status and method vocabulary, the validators and the TLS
// error kinds a client built on the unified client needs alias their sources
// (plan 032).
@(test)
root_aliases_the_http_vocabulary_and_tls_errors :: proc(t: ^testing.T) {
	testing.expect_value(t, HTTP_MAX_HEADER_SIZE, 16384)
	testing.expect_value(t, HTTP_MAX_HEADERS, 128)
	testing.expect_value(t, HTTP_MAX_BODY_SIZE, 64 << 20)
	testing.expect_value(t, HTTP_DEFAULT_MAX_BODY_SIZE, 8 << 20)
	testing.expect_value(t, HTTP_MAX_REDIRECTS, 5)
	testing.expect(t, HTTP_MAX_HEADER_SIZE == http_api.MAX_HEADER_SIZE)
	testing.expect(t, HTTP_MAX_HEADERS == http_api.MAX_HEADERS)
	testing.expect(t, HTTP_MAX_BODY_SIZE == http_api.MAX_BODY_SIZE)
	testing.expect(t, HTTP_DEFAULT_MAX_BODY_SIZE == http_api.DEFAULT_MAX_BODY_SIZE)
	testing.expect(t, HTTP_MAX_REDIRECTS == http_api.MAX_REDIRECTS)

	status: http_api.HTTP_Status = HTTP_Status.Not_Found
	testing.expect_value(t, int(status), 404)
	testing.expect_value(t, http_status_text(.OK), http_api.status_text(.OK))
	testing.expect_value(t, http_status_text(.Not_Found), http_api.status_text(.Not_Found))
	testing.expect(t, http_status_text(.OK) != "")
	testing.expect_value(t, http_method_text(.GET), "GET")
	testing.expect_value(t, http_method_text(.OPTIONS), "OPTIONS")

	testing.expect(t, http_header_name_valid("content-type"))
	testing.expect(t, !http_header_name_valid("bad name") && !http_header_name_valid(""))
	testing.expect(t, http_header_value_valid("text/plain") && !http_header_value_valid("a\r\nb"))
	testing.expect(t, http_request_body_allowed(.POST) && !http_request_body_allowed(.GET) && !http_request_body_allowed(.HEAD))

	general: tls_api.General_Error = TLS_General_Error.Cancelled
	testing.expect(t, general == .Cancelled)
	testing.expect(t, tls_api.General_Error.Invalid_Config == TLS_General_Error.Invalid_Config)
}

// The re-exports that moved into src/async.odin keep their targets; the two
// renamed groups take their capsule's prefix.
@(test)
root_aliases_the_coding_http2_http3_and_quic_names :: proc(t: ^testing.T) {
	result: compress_api.Decode_Result = Coding_Decode_Result{status = Coding_Decode_Status.Done, err = Coding_Decode_Error.None}
	testing.expect(t, result.status == compress_api.Decode_Status.Done && result.err == .None)
	coding: http_api.Content_Coding = Coding.Gzip
	testing.expect_value(t, coding_token(coding), "gzip")

	out: [2]HTTP_Alt_Svc
	view: []http_api.Alt_Svc = out[:]
	count, clear, error := http_alt_svc_parse(`h3=":8443"; ma=60`, view)
	testing.expect(t, count == 1 && !clear && error == nil && out[0].port == 8443 && out[0].max_age == 60)
	_ = http_api.alt_svc_parse == http_alt_svc_parse

	limits: http2_api.Limits = H2_Limits{}
	_ = limits
	idle: http3_api.Idle_Config = H3_Idle_Config{timeout = time.Second}
	qpack: http3_api.Qpack_Config = H3_Qpack_Config{table_capacity = 4096}
	phases: http3_api.Request_Phase_Policy = H3_Request_Phases{enabled = false}
	testing.expect(t, idle.timeout == time.Second && qpack.table_capacity == 4096 && !phases.enabled)

	tokens: ^quic_api.Retry_Tokens = (^QUIC_Retry_Tokens)(nil)
	secrets: ^quic_api.Reset_Secrets = (^QUIC_Reset_Secrets)(nil)
	reset_config: quic_api.Reset_Config = QUIC_Reset_Config{}
	token_error: quic_api.Retry_Token_Error = QUIC_Retry_Token_Error(0)
	reset_error: quic_api.Reset_Error = QUIC_Reset_Error(0)
	_, _, _ = reset_config, token_error, reset_error
	testing.expect(t, tokens == nil && secrets == nil)
	_ = quic_api.retry_tokens_init == quic_retry_tokens_init
	_ = quic_api.retry_tokens_rotate == quic_retry_tokens_rotate
	_ = quic_api.retry_tokens_destroy == quic_retry_tokens_destroy
	_ = quic_api.reset_secrets_init == quic_reset_secrets_init
	_ = quic_api.reset_secrets_rotate == quic_reset_secrets_rotate
	_ = quic_api.reset_secrets_destroy == quic_reset_secrets_destroy
}

// The protocol causes the *_failure procedures, WS_Close and WS_Refusal
// report have root names, and each is a variant of the root's Error.
@(test)
root_names_the_protocol_errors_of_its_failures :: proc(t: ^testing.T) {
	engine: http2_api.HTTP2_Error = HTTP2_Error.Closed
	code: http2_api.Error_Code = H2_Error_Code.Protocol_Error
	h2: Error = engine
	client: http3_api.Client_Error = H3_Client_Error(0)
	frame: websocket_api.Frame_Error = WS_Frame_Error(0)
	message: websocket_api.Error = WS_Error(WS_Message_Error.None)
	upgrade: websocket_api.Upgrade_Error = WS_Upgrade_Error(0)
	closed: WS_Close = {frame = frame, message = message, upgrade = upgrade}
	refusal: WS_Refusal = {upgrade = upgrade}
	testing.expect(t, h2 == HTTP2_Error.Closed && Error(code) == H2_Error_Code.Protocol_Error)
	testing.expect(t, client == .None)
	testing.expect(t, closed.frame == frame && closed.upgrade == upgrade && refusal.upgrade == upgrade)
}
