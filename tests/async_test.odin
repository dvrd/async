package async

import "core:net"
import "core:testing"
import "core:time"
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
import quic_api "quic"
import signal_api "signal"
import step_api "compress/step"
import websocket_api "websocket"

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
	testing.expect(t, close(socket).kind == .Closed)
	testing.expect(t, close(datagram).kind == .Closed)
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
	_ = tls_api.server_ticket_keys_close == server_ticket_keys_destroy
	_ = tls_api.root_pool_parse == root_pool_parse
	_ = tls_api.root_pool_load_file == root_pool_load_file
	_ = tls_api.root_pool_load_system == root_pool_load_system
	_ = tls_api.root_pool_destroy == root_pool_destroy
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
	failure: budget.Error = Budget_Error.None
	binding: budget.Binding = Budget_Binding{}
	allocation: budget.Allocator_Error = Budget_Allocator_Error{}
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
	owned_failure: owned_api.Error = Owned_Error{}
	_ = owned_failure
	_ = owned_api.allocate == owned_allocate
	_ = owned_api.copy_bounded == owned_copy_bounded
	_ = owned_api.destroy == owned_destroy
	_ = owned_api.move == owned_move
	_ = owned_api.take_dynamic == owned_take_dynamic

	s: signal_api.Signal = Signal{}
	testing.expect(t, !signal_wake(s))
	_ = signal_api.create == signal_create
	_ = signal_api.detach == signal_detach
	_ = signal_api.release == signal_release
	_ = signal_api.retain == signal_retain

	pool: ^offload_api.Pool = (^Offload_Pool)(nil)
	handle: offload_api.Handle = Offload_Handle{}
	work: offload_api.Work = Offload_Work{}
	notice: offload_api.Notification = Offload_Notification{}
	context_view: offload_api.Work_Context = Offload_Work_Context{}
	offload_failure: offload_api.Error = Offload_Error.None
	_, _, _, _, _ = handle, work, notice, context_view, offload_failure
	testing.expect(t, pool == nil)
	_ = offload_api.cancel == offload_cancel
	_ = offload_api.cancelled == offload_cancelled
	_ = offload_api.init == offload_init
	_ = offload_api.shutdown == offload_shutdown
	_ = offload_api.join == offload_join
	_ = offload_api.destroy == offload_destroy
	_ = offload_api.poll == offload_poll
	_ = offload_api.release == offload_release
	_ = offload_api.submit_scoped == offload_submit_scoped
}

// The HTTP names a handler or a client caller needs alias the http and
// exchange capsules' declarations (plan 027).
@(test)
root_aliases_the_http_names :: proc(t: ^testing.T) {
	request: http_api.Request = Http_Request{method = Http_Method.GET, url = "https://example.invalid/"}
	header: http_api.Header = Http_Header{"accept", "*/*"}
	head: http_api.Response_Head = Http_Response_Head{status = 204}
	failure: http_api.Error = Http_Error{kind = Http_Error_Kind.Invalid_URL}
	url, parse_error := http_url_parse(request.url)
	testing.expect(t, parse_error.kind == .None && url.secure && url.host == "example.invalid")
	alias: http_api.URL = Http_URL(url)
	_, _, _, _ = header, head, failure, alias
	_ = http_api.url_parse == http_url_parse
	_ = http_api.url_is_websocket == http_url_is_websocket
	testing.expect(t, !http_url_is_websocket(url))

	x: exchange_api.Exchange = Exchange_Body{}
	state: exchange_api.State = Exchange_State.Uninitialized
	config: exchange_api.Config = Exchange_Config{}
	error: exchange_api.Error = Exchange_Error{kind = Exchange_Error_Kind.None}
	submitted: exchange_api.Submit_Result = Exchange_Submit_Result.Accepted
	_, _, _, _ = state, config, error, submitted
	testing.expect(t, exchange_init(&x, .GET).kind == .None)
	testing.expect(t, exchange_respond(&x, {status = 200, content_length = 0}).kind == .None)
	testing.expect(t, exchange_finish(&x).kind == .None)
	_, committed := exchange_head(&x)
	testing.expect(t, committed)
	exchange_destroy(&x)
	_ = exchange_api.submit == exchange_submit
	_ = exchange_api.cancel == exchange_cancel
	_ = exchange_api.fail == exchange_fail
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

	status: http_api.HTTP_Status = Http_Status.Not_Found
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
	result: step_api.Decode_Result = Coding_Decode_Result{status = Coding_Decode_Status.Done, err = Coding_Decode_Error.None}
	testing.expect(t, result.status == step_api.Decode_Status.Done && result.err == .None)
	coding: http_api.Content_Coding = Coding.Gzip
	testing.expect_value(t, coding_token(coding), "gzip")

	out: [2]Http_Alt_Svc
	view: []http_api.Alt_Svc = out[:]
	count, clear, error := http_alt_svc_parse(`h3=":8443"; ma=60`, view)
	testing.expect(t, count == 1 && !clear && error.kind == .None && out[0].port == 8443 && out[0].max_age == 60)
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

// The protocol errors that H2_Failure, H3_Failure, WS_Close, WS_Refusal and
// ws_dial_failure carry have root names.
@(test)
root_names_the_protocol_errors_of_its_failures :: proc(t: ^testing.T) {
	engine: http2_api.Error = H2_Engine_Error{}
	h2: H2_Failure = {engine = engine}
	client: http3_api.Client_Error = H3_Client_Error(0)
	h3: H3_Failure = {client = client}
	frame: websocket_api.Frame_Error = WS_Frame_Error(0)
	message: websocket_api.Message_Error = WS_Message_Error{}
	upgrade: websocket_api.Upgrade_Error = WS_Upgrade_Error(0)
	closed: WS_Close = {frame = frame, message = message, upgrade = upgrade}
	refusal: WS_Refusal = {upgrade = upgrade}
	_ = h2
	testing.expect(t, h3.client == client)
	testing.expect(t, closed.frame == frame && closed.upgrade == upgrade && refusal.upgrade == upgrade)
}
