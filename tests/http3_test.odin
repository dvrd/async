package async

import "core:net"
import "core:testing"
import "core:time"
import http "http"
import exchange "http/exchange"
import http3 "http/v3"
import quic "quic"

// The configuration names alias the capsules' declarations.
@(test)
h3_aliases_name_the_capsule_declarations :: proc(t: ^testing.T) {
	idle: http3.Idle_Config = H3_Idle_Config{timeout = time.Second}
	qpack: http3.Qpack_Config = H3_Qpack_Config{table_capacity = 4096}
	phases: http3.Request_Phase_Policy = H3_Request_Phases{enabled = false}
	testing.expect(t, idle.timeout == time.Second && qpack.table_capacity == 4096 && !phases.enabled)
	tokens: ^quic.Retry_Tokens = (^QUIC_Retry_Tokens)(nil)
	secrets: ^quic.Reset_Secrets = (^QUIC_Reset_Secrets)(nil)
	testing.expect(t, tokens == nil && secrets == nil)
	reset_config: quic.Reset_Config = QUIC_Reset_Config{}
	_ = reset_config
	token_error: quic.Retry_Token_Error = QUIC_Retry_Token_Error(0)
	reset_error: quic.Reset_Error = QUIC_Reset_Error(0)
	_, _ = token_error, reset_error
	_ = quic.retry_tokens_init == quic_retry_tokens_init
	_ = quic.retry_tokens_rotate == quic_retry_tokens_rotate
	_ = quic.retry_tokens_destroy == quic_retry_tokens_destroy
	_ = quic.reset_secrets_init == quic_reset_secrets_init
	_ = quic.reset_secrets_rotate == quic_reset_secrets_rotate
	_ = quic.reset_secrets_destroy == quic_reset_secrets_destroy

	out: [2]Alt_Svc
	count, clear, error := alt_svc_parse(`h3=":8443"; ma=60`, out[:])
	parsed: http.Alt_Svc = out[0]
	testing.expect(t, count == 1 && !clear && error.kind == .None && parsed.port == 8443 && parsed.max_age == 60)
}

// Zero fields take the capsule's defaults; set fields pass through; what the
// capsule would refuse is refused before binding.
@(test)
h3_listen_config_resolves_defaults :: proc(t: ^testing.T) {
	store := (^Credential_Store)(uintptr(8))
	endpoint := net.Endpoint{net.IP4_Loopback, 0}
	live, valid := h3_listen_config_resolve({endpoint = endpoint, credentials = store})
	testing.expect(t, valid, "endpoint and credentials suffice")
	want := http3.listener_config_default()
	testing.expect_value(t, live.max_connections, want.max_connections)
	testing.expect_value(t, live.max_request_fields, want.max_request_fields)
	testing.expect_value(t, live.max_request_field_bytes, want.max_request_field_bytes)
	testing.expect_value(t, live.idle, want.idle)
	testing.expect_value(t, live.handshake_timeout, want.handshake_timeout)
	testing.expect_value(t, live.request_timeout, want.request_timeout)
	testing.expect(t, live.endpoint == endpoint && live.credentials == store)
	testing.expect(t, live.on_request == nil && live.early_request_policy == nil, "the facade installs its callbacks at begin")

	live, valid = h3_listen_config_resolve(
		{
			endpoint = endpoint,
			credentials = store,
			idle = {timeout = 5 * time.Second},
			handshake_timeout = 2 * time.Second,
			request_timeout = 3 * time.Second,
			max_connections = 8,
			max_connections_per_address = 2,
			retry_above = 4,
			max_request_body = 1 << 20,
			max_request_fields = 64,
			max_request_field_bytes = 8192,
			qpack = {table_capacity = 4096, blocked_streams = 8},
			ecn = true,
			enable_connect_protocol = true,
		},
	)
	testing.expect(t, valid)
	testing.expect(t, live.idle.timeout == 5 * time.Second && live.handshake_timeout == 2 * time.Second && live.request_timeout == 3 * time.Second)
	testing.expect(t, live.max_connections == 8 && live.max_connections_per_address == 2 && live.retry_above == 4)
	testing.expect(t, live.max_request_body == 1 << 20 && live.max_request_fields == 64 && live.max_request_field_bytes == 8192)
	testing.expect(t, live.qpack.table_capacity == 4096 && live.ecn && live.enable_connect_protocol)

	for bad in ([]H3_Listen_Config {
			{endpoint = endpoint},
			{credentials = store},
			{endpoint = endpoint, credentials = store, max_connections = 257},
			{endpoint = endpoint, credentials = store, max_connections = -1},
			{endpoint = endpoint, credentials = store, request_timeout = -time.Second},
			{endpoint = endpoint, credentials = store, handshake_timeout = -time.Second},
			{endpoint = endpoint, credentials = store, max_request_body = -1},
			{endpoint = endpoint, credentials = store, max_request_fields = 1000},
			{endpoint = endpoint, credentials = store, idle = {timeout = time.Second, disable = true}},
			{endpoint = {net.IP4_Loopback, 70000}, credentials = store},
		}) {
		_, refused := h3_listen_config_resolve(bad)
		testing.expectf(t, !refused, "refused: %v", bad)
	}
}

// Response fields: names lowercased, forbidden fields and content-length
// dropped, content-length written from the head where a body is allowed, and
// an invalid name or value refused.
@(test)
h3_response_fields_filter_and_check :: proc(t: ^testing.T) {
	fields: [8]http3.Field
	names: [128]u8
	headers := []http.Header {
		{"Content-Type", "text/plain"},
		{"Connection", "close"},
		{"Content-Length", "99"},
		{"X-Trace", "a b"},
		{":status", "500"},
	}
	count, ok := h3_response_fields(fields[:], names[:], headers, 12, 200, "GET", true)
	testing.expect(t, ok)
	testing.expect_value(t, count, 3)
	testing.expect(t, fields[0].name == "content-type" && fields[0].value == "text/plain")
	testing.expect(t, fields[1].name == "x-trace" && fields[1].value == "a b")
	testing.expect(t, fields[2].name == "content-length" && fields[2].value == "12")

	count, ok = h3_response_fields(fields[:], names[:], headers[:1], 12, 204, "GET", true)
	testing.expect(t, ok && count == 1, "no content-length on a 204")
	count, ok = h3_response_fields(fields[:], names[:], headers[:1], 12, 200, "HEAD", true)
	testing.expect(t, ok && count == 2, "HEAD keeps the length of the body it does not carry")
	count, ok = h3_response_fields(fields[:], names[:], headers[:1], -1, 200, "GET", true)
	testing.expect(t, ok && count == 1, "no length without one")
	count, ok = h3_response_fields(fields[:], names[:], headers[:1], 12, 200, "", false)
	testing.expect(t, ok && count == 1, "a tunnel head takes no length")

	for bad in ([]http.Header{{"bad name", "x"}, {"x-ok", "line\r\nbreak"}, {"", "x"}, {"x-nul", "a\x00b"}}) {
		_, refused := h3_response_fields(fields[:], names[:], []http.Header{bad}, -1, 200, "GET", true)
		testing.expectf(t, !refused, "refused %q: %q", bad.name, bad.value)
	}
	many: [9]http.Header
	for &header in many {
		header = {"x-many", "1"}
	}
	_, ok = h3_response_fields(fields[:], names[:], many[:], -1, 200, "GET", true)
	testing.expect(t, !ok, "more fields than fit")
}

// The calls refuse a listener that never began, and begin refuses bad
// arguments without touching the listener.
@(test)
h3_calls_refuse_a_listener_that_never_began :: proc(t: ^testing.T) {
	l: H3_Listener
	_, error := h3_request_read(&l, {}, nil)
	testing.expect_value(t, error.kind, Error_Kind.Invalid_Config)
	x: exchange.Exchange
	testing.expect_value(t, h3_respond(&l, {}, &x).kind, Error_Kind.Invalid_Config)
	_, error = h3_request_defer(&l, {})
	testing.expect_value(t, error.kind, Error_Kind.Invalid_Config)
	tunnel: H3_Server_Tunnel
	_, error = h3_tunnel_read(&tunnel, nil)
	testing.expect_value(t, error.kind, Error_Kind.Invalid_Config)
	_, error = h3_tunnel_write(&tunnel, nil)
	testing.expect_value(t, error.kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, h3_tunnel_finish(&tunnel).kind, Error_Kind.Invalid_Config)
	bytes, fin := h3_tunnel_readable(&tunnel)
	testing.expect(t, bytes == 0 && !fin)
	testing.expect_value(t, h3_tunnel_writable(&tunnel), 0)
	h3_tunnel_reset(&tunnel, 0x10c)
	h3_tunnel_attach(&tunnel, nil, nil)
	testing.expect_value(t, h3_listener_port(&l), 0)
	testing.expect_value(t, h3_listener_resume(&l), Resume_Result.Done)
	h3_listener_wake(&l)
	h3_listener_close(&l)
	testing.expect(t, h3_request_trailers(&l, {}) == nil)

	handler := proc(_: ^H3_Listener, _: ^H3_Request, _: rawptr) -> Resume_Result {return .Done}
	testing.expect_value(t, h3_listen_begin(nil, nil, {}, handler, nil).kind, Error_Kind.Invalid_Config)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}).kind == .None)
	defer destroy(&r)
	task: Task
	task.runtime = &r
	testing.expect_value(t, h3_listen_begin(&l, &task, {}, nil, nil).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, h3_listen_begin(&l, &task, {}, handler, nil).kind, Error_Kind.Wrong_Task)
	testing.expect(t, l._self == nil, "nothing kept")
}
