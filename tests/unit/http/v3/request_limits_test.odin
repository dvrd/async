package http3

import "shared:async/tls"
import credential_store "shared:async/tls/credentials/store"
import "core:fmt"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Limits_Probe :: struct {
	calls, fields, cookie: int,
}

@(private = "file")
limits_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	probe := cast(^Limits_Probe)user
	probe.calls += 1
	probe.fields = len(r.headers)
	probe.cookie = 0

	for field in r.headers {
		if field.name == "cookie" {
			probe.cookie = len(field.value)
		}
	}

	response^ = {
		status = 200,
		body   = transmute([]u8)string("within-limits"),
	}

	return .Ready
}

@(private = "file")
Limits_Fixture :: struct {
	server: ^Retry_Server,
	worker: ^thread.Thread,
	store:  ^credential_store.Store,
	roots:  tls.Root_Pool,
	pool:   ^Pool,
	port:   int,
}

@(private = "file")
limits_start :: proc(t: ^testing.T, f: ^Limits_Fixture, probe: ^Limits_Probe, fields, octets: int) {
	f.store = retry_test_store(t)
	f.server = new(Retry_Server)
	f.server.listener.config = {
		endpoint                = {net.IP4_Loopback, 0},
		credentials             = f.store,
		on_request              = limits_handler,
		on_request_user         = probe,
		max_request_fields      = fields,
		max_request_field_bytes = octets,
	}

	port, ok := listener_listen(&f.server.listener)
	assert(ok)
	f.port = port
	f.worker = thread.create_and_start_with_poly_data(
		f.server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	assert(tls.root_pool_parse(&f.roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")) == nil)
	f.pool = new(Pool)
}

@(private = "file")
limits_stop :: proc(f: ^Limits_Fixture) {
	pool_close(f.pool)
	free(f.pool)
	sync.atomic_store(&f.server.stop, true)
	thread.join(f.worker)
	thread.destroy(f.worker)
	listener_close(&f.server.listener)
	tls.root_pool_destroy(&f.roots)
	free(f.server)
	credential_store.destroy(&f.store)
}

@(private = "file")
limits_exchange :: proc(f: ^Limits_Fixture, headers: []Field) -> Client_Result {
	return pool_exchange_request(
		f.pool,
		{net.IP4_Loopback, f.port},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid", headers = headers},
		f.roots.roots[:f.roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)
}

@(private = "file")
limits_connections :: proc(f: ^Limits_Fixture) -> int {
	count := 0

	for peer in f.server.listener.peers {
		if peer != nil {
			count += 1
		}
	}

	return count
}

// What browsers send: dozens of fields and a cookie of several kilobytes.
@(test)
h3_request_with_many_fields_or_a_large_cookie_is_served :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 40 * time.Second)
	probe: Limits_Probe
	fixture: Limits_Fixture
	limits_start(t, &fixture, &probe, 0, 0)
	defer limits_stop(&fixture)
	names: [40][16]u8
	many: [40]Field

	for &field, index in many {
		field = {fmt.bprintf(names[index][:], "x-field-%d", index), "value", false}
	}

	result := limits_exchange(&fixture, many[:])
	testing.expect_value(t, result.error, Client_Error.None)
	testing.expect_value(t, result.status, 200)
	// The client adds a field of its own.
	testing.expect(t, probe.fields >= 40 && probe.fields <= 42)

	cookie := make([]u8, 6000)
	defer delete(cookie)

	for &octet, index in cookie {
		octet = u8('a' + index % 26)
	}

	result = limits_exchange(&fixture, {{"cookie", string(cookie), false}})
	testing.expect_value(t, result.error, Client_Error.None)
	testing.expect_value(t, result.status, 200)
	testing.expect_value(t, probe.cookie, 6000)
	testing.expect_value(t, probe.calls, 2)
	testing.expect_value(t, limits_connections(&fixture), 1)
}

// A request over the configured bounds is answered 431 on its own stream. The
// handler never sees it and the connection goes on serving.
@(test)
h3_request_over_the_field_limits_fails_alone :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 40 * time.Second)
	probe: Limits_Probe
	fixture: Limits_Fixture
	limits_start(t, &fixture, &probe, 8, 1024)
	defer limits_stop(&fixture)

	first := limits_exchange(&fixture, {{"x-one", "1", false}})
	testing.expect(t, first.error == .None && first.status == 200 && probe.calls == 1)

	// Twelve fields beside the four pseudo-header fields: over the count of
	// eight, though well inside the advertised section size.
	names: [12][8]u8
	many: [12]Field

	for &field, index in many {
		field = {fmt.bprintf(names[index][:], "x-%d", index), "1", false}
	}

	refused := limits_exchange(&fixture, many[:])
	testing.expect_value(t, refused.error, Client_Error.None)
	testing.expect_value(t, refused.status, 431)
	testing.expect_value(t, probe.calls, 1)

	after := limits_exchange(&fixture, {{"x-two", "2", false}})
	testing.expect(t, after.error == .None && after.status == 200 && probe.calls == 2)
	testing.expect_value(t, limits_connections(&fixture), 1)
	server := fixture.server.listener.peers[0]
	testing.expect(t, server != nil && !server.dead)

	// The advertised SETTINGS_MAX_FIELD_SECTION_SIZE follows the bounds: this
	// library's own client declines to send a section larger than it.
	large: [1500]u8

	for &octet in large {
		octet = 'v'
	}

	unsent := limits_exchange(&fixture, {{"x-large", string(large[:]), false}})
	testing.expect_value(t, unsent.error, Client_Error.Invalid_Request)
	testing.expect_value(t, probe.calls, 2)
}

@(test)
h3_request_field_limits_are_validated_and_advertised :: proc(t: ^testing.T) {
	testing.expect(t, request_field_limits_valid({}))
	testing.expect(t, !request_field_limits_valid({max_request_fields = -1}))
	testing.expect(t, !request_field_limits_valid({max_request_fields = MAX_REQUEST_FIELDS + 1}))
	testing.expect(t, !request_field_limits_valid({max_request_field_bytes = MAX_REQUEST_FIELD_BYTES + 1}))
	testing.expect_value(t, request_field_limit({}), 128)
	testing.expect_value(t, request_field_bytes({}), 16 * 1024)
	testing.expect_value(t, request_section_size({}), u64(16 * 1024 + 32 * 128))
	testing.expect_value(t, request_section_size({max_request_fields = 8, max_request_field_bytes = 1024}), u64(1280))
	testing.expect(t, stream_buffer_size({}) >= 16 * 1024 + 128 * 16)
}
