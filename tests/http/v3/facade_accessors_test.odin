package http3

// The accessors and checks the root's HTTP/3 facade uses instead of the
// capsule's raw fields: listener_config_default and live_config_valid,
// listener_socket, listener_step_drained and listener_next_wait,
// Server_Request.scheme, connect_stream_status and connect_reset_code, the
// Client_Connect accessors and pool_lookup.

import credentials "shared:async/tls/credentials"
import credential_store "shared:async/tls/credentials/store"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import "shared:async/quic"
import "shared:async/quic/conn"

@(test)
listener_config_default_is_valid_once_credentials_and_endpoint_are_set :: proc(t: ^testing.T) {
	config := listener_config_default()
	testing.expect_value(t, config.max_connections, LISTENER_CONNECTIONS)
	testing.expect_value(t, config.max_request_fields, REQUEST_FIELDS)
	testing.expect_value(t, config.max_request_field_bytes, REQUEST_FIELD_BYTES)
	testing.expect_value(t, idle_config_ms(config.idle), u64(30000))
	testing.expect_value(t, config.handshake_timeout, 30 * time.Second)
	testing.expect_value(t, config.request_timeout, 30 * time.Second)
	testing.expect(t, config.credentials == nil, "credentials are unset")
	testing.expect(t, !live_config_valid(config), "no credentials: refused")

	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	config.credentials = store
	config.endpoint = {net.IP4_Loopback, 0}
	testing.expect(t, live_config_valid(config), "with credentials and an endpoint")

	bad := config
	bad.max_connections = MAX_LISTENER_CONNECTIONS + 1
	testing.expect(t, !live_config_valid(bad), "too many connections")
	bad = config
	bad.max_connections = -1
	testing.expect(t, !live_config_valid(bad), "negative connections")
	bad = config
	bad.endpoint.port = 65536
	testing.expect(t, !live_config_valid(bad), "port out of range")
	bad = config
	bad.retry_above = -1
	testing.expect(t, live_config_valid(bad), "a negative threshold turns the listener's own Retry off")
	tokens: quic.Retry_Tokens
	bad.retry = &tokens
	testing.expect(t, !live_config_valid(bad), "negative retry threshold with retry")
	bad = config
	bad.max_request_fields = MAX_REQUEST_FIELDS + 1
	testing.expect(t, !live_config_valid(bad), "too many request fields")
	bad = config
	bad.qpack.blocked_streams = MAX_BLOCKED_STREAMS + 1
	testing.expect(t, !live_config_valid(bad), "QPACK out of range")

	// listener_listen refuses what the check refuses and accepts the default.
	refused: Listener
	refused.config = bad
	_, listened := listener_listen(&refused)
	testing.expect(t, !listened, "listener_listen refuses an invalid config")
	listener_close(&refused)

	l: Listener
	l.config = config
	_, socket_before := listener_socket(&l)
	testing.expect(t, !socket_before, "no socket before listener_listen")
	port, ok := listener_listen(&l)
	testing.expect(t, ok && port > 0, "listener_listen accepts the default")
	socket, have := listener_socket(&l)
	testing.expect(t, have && socket == l.socket, "listener_socket lends the bound socket")
	wait, armed, write := listener_next_wait(&l)
	testing.expectf(t, !armed && !write && wait == 0, "an empty listener has no timer: %v %v %v", wait, armed, write)
	alive, drained := listener_step_drained(&l)
	testing.expect(t, alive && drained, "an empty socket drains at once")
	listener_close(&l)
	_, have = listener_socket(&l)
	testing.expect(t, !have, "no socket after listener_close")
}

@(test)
connect_stream_status_matches_connect_write :: proc(t: ^testing.T) {
	transport: conn.Connection
	data: [CONNECT_BUFFER + 64]u8

	for queued in ([]int{0, 1, 100, 1024, 4000, 8000, 8170, 8180, 8186, 8187, 8188, CONNECT_BUFFER}) {
		for flushed in ([]int{0, 1, queued / 2, queued}) {
			if flushed > queued {
				continue
			}
			s: Connect_Stream
			s.transport = &transport
			s.output_n = queued
			s.output_at = flushed
			readable, writable, remote_fin, cancelled := connect_stream_status(&s)
			testing.expect(t, readable == 0 && !remote_fin && !cancelled)

			total := 0
			for total < writable {
				n, status := connect_write(&s, data[:writable - total])
				if status != .None || n == 0 {
					break
				}
				total += n
			}
			testing.expectf(t, total == writable, "queued %d flushed %d: wrote %d of %d writable", queued, flushed, total, writable)
			n, status := connect_write(&s, data[:1])
			testing.expectf(t, n == 0 && status == .Pending, "queued %d flushed %d: one more octet is refused (%d %v)", queued, flushed, n, status)
			_, after, _, _ := connect_stream_status(&s)
			testing.expect_value(t, after, 0)
		}
	}

	s: Connect_Stream
	s.transport = &transport
	s.input_n = 7
	s.remote_fin = true
	readable, writable, remote_fin, cancelled := connect_stream_status(&s)
	testing.expect(t, readable == 7 && writable > 0 && remote_fin && !cancelled)
	_ = connect_finish(&s)
	_, writable, _, _ = connect_stream_status(&s)
	testing.expect_value(t, writable, 0)
	connect_reset_code(&s, 0x10c)
	_, _, _, cancelled = connect_stream_status(&s)
	testing.expect(t, cancelled && s.cancelled, "reset cancels the stream")
	_, _, _, cancelled = connect_stream_status(nil)
	testing.expect(t, cancelled, "no stream reads as cancelled")

	tunnel: Client_Connect
	testing.expect(t, !client_connect_open(&tunnel) && !client_connect_open(nil), "a detached handle is not open")
	testing.expect(t, client_connect_stream(&tunnel) == &tunnel.stream && client_connect_stream(nil) == nil)
	status, headers := client_connect_headers(&tunnel)
	testing.expect(t, status == 0 && headers == nil, "no answer yet")
	tunnel.ready = true
	tunnel.status = 200
	tunnel.headers[0] = {":status", "200", false}
	tunnel.headers[1] = {"sec-websocket-protocol", "chat", false}
	tunnel.header_count = 2
	status, headers = client_connect_headers(&tunnel)
	testing.expect(t, status == 200 && len(headers) == 1 && headers[0].name == "sec-websocket-protocol", "the regular fields")
}

@(private = "file")
Facade_Seen :: struct {
	f:      ^E2E,
	mu:     sync.Mutex,
	scheme: [16]u8,
	length: int,
}

@(private = "file")
facade_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	seen := cast(^Facade_Seen)user
	sync.lock(&seen.mu)
	seen.length = copy(seen.scheme[:], r.scheme)
	sync.unlock(&seen.mu)
	return e2e_handler(seen.f, r, response)
}

@(private = "file")
facade_release :: proc(user: rawptr, r: ^Server_Request) {
	seen := cast(^Facade_Seen)user
	e2e_release(seen.f, r)
}

@(test)
pool_lookup_reads_the_pool_without_changing_it :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(E2E)
	defer free(f)
	seen := new(Facade_Seen)
	defer free(seen)
	seen.f = f
	if !e2e_start(t, f, {on_request = facade_handler, on_request_user = seen, on_request_release = facade_release}) {
		return
	}
	defer e2e_stop(f)
	// Destroyed once the pool closed: until then its lane holds a lease on
	// the identity, and destroy refuses a store with leases (.Busy).
	identity := retry_test_store(t)
	defer testing.expect_value(t, credential_store.destroy(&identity).kind, credential_store.Error_Kind.None)
	pool := new(Pool)
	defer free(pool)
	assert(pool_init(pool, {max_lanes = 2}, context.allocator) == .None)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)

	roots := f.roots.roots[:f.roots.count]
	request := Client_Request {
		method             = "GET",
		target             = "/fix/10",
		authority          = "synthetic.invalid",
		client_credentials = identity,
	}
	port := e2e_endpoint(f).port

	testing.expect(t, !pool_lookup(pool, "synthetic.invalid", port, request, roots), "miss before any lane")
	e2e_exchange(f, pool, request, result = result)
	if !testing.expectf(t, result.error == .None && result.status == 200, "exchange: %v %d %q", result.error, result.status, e2e_reason(result)) {
		return
	}
	before := pool.slots
	testing.expect(t, pool_lookup(pool, "synthetic.invalid", port, request, roots), "hit on the lane the exchange left")
	testing.expect(t, pool_lookup(pool, "synthetic.invalid", port, request, roots, tunnel = true), "hit for a tunnel too")
	testing.expect(t, !pool_lookup(pool, "other.invalid", port, request, roots), "miss for another origin")
	testing.expect(t, !pool_lookup(pool, "synthetic.invalid", port + 1, request, roots), "miss for another port")
	plain := request
	plain.client_credentials = nil
	testing.expect(t, !pool_lookup(pool, "synthetic.invalid", port, plain, roots), "miss without the credentials")
	testing.expect(t, !pool_lookup(pool, "synthetic.invalid", port, request, nil), "miss for other roots")
	for slot, i in pool.slots {
		testing.expectf(t, slot.used == before[i].used && slot.client == before[i].client, "slot %d unchanged", i)
	}
	if lane := pool.slots[0].client; lane != nil {
		testing.expect(t, !lane.shutdown.local_draining, "the lane was not drained")
	}

	// A new credential generation is a different lane.
	credential, created := credentials.create(
		#load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem"),
		#load("../../../tests/e2e/http/v3/testdata/rsa2048.pem"),
		{},
		context.allocator,
	)
	assert(created == .None)
	assert(credential_store.replace(identity, &credential).kind == .None)
	testing.expect(t, !pool_lookup(pool, "synthetic.invalid", port, request, roots), "miss after a credential generation change")

	sync.lock(&f.lock)
	wait, armed, _ := listener_next_wait(&f.listener)
	alive, _ := listener_step_drained(&f.listener)
	sync.unlock(&f.lock)
	testing.expectf(t, armed && wait <= LISTENER_MAX_WAIT, "a held connection arms a timer within the cap: %v %v", wait, armed)
	testing.expect(t, alive, "the listener steps")
	sync.lock(&seen.mu)
	testing.expect_value(t, string(seen.scheme[:seen.length]), "https")
	sync.unlock(&seen.mu)
}
