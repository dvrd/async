package main

// The QUIC 0-RTT interop program. As "server" it runs this library's HTTP/3
// listener (async.H3_Server) with session tickets, an early-data policy, Retry
// tokens or client certificates as the scenario asks, counts the requests it
// served and how many arrived as early data, and prints READY and RESULT lines
// for the harness. Otherwise it is the client: two requests through the http/v3
// pool, the second resuming the first's session with early data.

import "base:intrinsics"
import "base:runtime"
import "core:crypto"
import "core:fmt"
import "core:net"
import "core:os"
import "core:sync"
import "core:time"
import async "shared:async"
import http "shared:async/http"
import http3 "shared:async/http/v3"
import "shared:async/quic"
import "shared:async/tls"

State :: struct {
	runtime:                          async.Runtime,
	task:                             async.Task,
	listener:                         async.H3_Server,
	config:                           async.H3_Server_Config,
	begun, stopping:                  bool,
	begin_error:                      async.Error,
	port:                             int,
	stop:                             bool,
	ready, done:                      sync.Sema,
	calls, early_calls, normal_calls: i32,
	expected:                         i32,
}

// One request's response: a two-octet body, "OK".
Reply :: struct {
	x:         async.Exchange_Body,
	responded: bool,
}

early_policy :: proc(request: ^async.H3_Request, user: rawptr) -> bool {
	return request.method == "GET" && request.path == "/allow"
}

handler :: proc(l: ^async.H3_Server, request: ^async.H3_Request, user: rawptr) -> async.Resume_Result {
	s := cast(^State)user
	q := cast(^Reply)request.user
	if q == nil {
		q = new(Reply, runtime.heap_allocator())
		request.user = q
		if request.early {
			assert(request.path == "/allow")
			sync.atomic_add(&s.early_calls, 1)
		} else {
			sync.atomic_add(&s.normal_calls, 1)
		}
		sync.atomic_add(&s.calls, 1)
	}
	if request.closed {
		async.exchange_destroy(&q.x)
		free(q, runtime.heap_allocator())
		request.user = nil
		return .Done
	}
	if !q.responded {
		q.responded = true
		assert(async.exchange_init(&q.x, .GET, {}, runtime.heap_allocator()) == nil)
		assert(async.exchange_respond(&q.x, http.Response_Head{status = 200, content_length = 2}) == nil)
		assert(async.h3_respond(l, request.id, &q.x) == nil)
		chunk, error := async.owned_allocate(2, runtime.heap_allocator())
		assert(error == nil)
		copy(chunk.data, "OK")
		assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
		assert(async.exchange_finish(&q.x) == nil)
	}

	return .Waiting
}

server_resume :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^State)data
	if !s.begun {
		s.begun = true
		s.begin_error = async.h3_server_begin(&s.listener, &s.task, s.config, handler, s)
		if s.begin_error == nil {
			s.port = async.h3_server_port(&s.listener)
		}
		sync.post(&s.ready)
		if s.begin_error != nil {
			return .Done
		}
	}
	if intrinsics.atomic_load(&s.stop) && !s.stopping {
		// Let the last response reach the client, as a drain does.
		s.stopping = true
		async.h3_server_shutdown(&s.listener, async.deadline_after(&s.runtime, time.Second))
	}

	// The listener ends on its own after the shutdown; its owner destroys it.
	result := async.h3_server_resume(&s.listener)
	if result == .Done {
		async.h3_server_destroy(&s.listener)
	}
	return result
}

server_done :: proc(data: rawptr) {
	s := cast(^State)data
	sync.post(&s.done)
}

server :: proc(directory, scenario: string) {
	cert, e := os.read_entire_file(fmt.tprintf("%s/server.pem", directory), context.allocator)
	assert(e == nil)
	defer delete(cert)
	key, ke := os.read_entire_file(fmt.tprintf("%s/server-key.pem", directory), context.allocator)
	assert(ke == nil)
	defer delete(key)
	identity, ce := async.certificate_from_pem(cert, key, runtime.heap_allocator())
	assert(ce == nil)
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	replay: tls.Anti_Replay
	assert(tls.anti_replay_init(&replay) == nil)
	defer tls.anti_replay_close(&replay)
	early := tls.Server_Early_Data_Config {
		replay  = &replay,
		max_age = time.Minute,
	}
	tickets := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &early,
	}
	state := new(State, runtime.heap_allocator())
	defer free(state, runtime.heap_allocator())
	state.expected = 3 if scenario == "replay" else 2
	identities := [1]^async.Certificate{identity}
	state.config = {
		endpoint     = {net.IP4_Loopback, 0},
		certificates = identities[:],
		tickets     = &tickets,
		early       = early_policy,
		early_user  = state,
		allocator   = runtime.heap_allocator(),
	}
	if scenario == "default" {
		state.config.early = nil
	}
	retry: quic.Retry_Tokens
	defer quic.retry_tokens_destroy(&retry)
	if scenario == "retry" || scenario == "large-retry" {
		secret: [32]u8
		crypto.rand_bytes(secret[:])
		assert(quic.retry_tokens_init(&retry, secret[:], 1, 60, time.to_unix_seconds(time.now())) == .None)
		crypto.zero_explicit(&secret, size_of(secret))
		state.config.retry = &retry
	}
	roots: tls.Cert_Pool
	defer tls.cert_pool_destroy(&roots)
	auth: tls.Client_Auth_Config
	if scenario == "mtls" {
		// The listener refuses a handshake without a client certificate that
		// chains to root.pem. H3_Request carries no peer identity, so the
		// leaf's digest is not checked here.
		if added, roots_error := tls.cert_pool_load_file(&roots, fmt.tprintf("%s/root.pem", directory)); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		auth = {
			client_auth  = .Require_And_Verify_Client_Cert,
			client_cas = roots.roots[:roots.count],
		}
		state.config.client_auth = &auth
	}

	r := &state.runtime
	assert(async.init(r, {workers = 2, task_capacity = 8, io_capacity = 8}) == nil)
	assert(async.start(r) == nil)
	state.task = {
		data    = state,
		resume  = server_resume,
		on_done = server_done,
	}
	assert(async.register(r, &state.task) == nil)
	assert(async.wake(r, &state.task))
	assert(sync.sema_wait_with_timeout(&state.ready, 10 * time.Second))
	assert(state.begin_error == nil && state.port > 0)
	fmt.printf("READY 127.0.0.1:%d\n", state.port)
	until := time.tick_add(time.tick_now(), 20 * time.Second)
	for sync.atomic_load(&state.calls) < state.expected && time.tick_diff(time.tick_now(), until) > 0 {
		time.sleep(5 * time.Millisecond)
	}
	intrinsics.atomic_store(&state.stop, true)
	async.h3_server_wake(&state.listener)
	assert(sync.sema_wait_with_timeout(&state.done, 10 * time.Second))
	assert(async.wait_idle(r) == nil)
	async.shutdown(r)
	assert(async.join(r) == nil)
	assert(async.destroy(r) == nil)
	fmt.printf("RESULT calls=%d early=%d normal=%d\n", state.calls, state.early_calls, state.normal_calls)
	assert(state.calls == state.expected)
	if scenario == "accepted" ||
	   scenario == "replay" ||
	   scenario == "retry" ||
	   scenario == "mtls" ||
	   scenario == "zero" {
		assert(state.early_calls == 1)
	} else {
		assert(state.early_calls == 0)
	}
	stats, stats_error := tls.certificate_stats(identity)
	assert(stats_error == nil && stats.active_leases == 0)
	assert(async.certificate_destroy(identity) == nil)
}

main :: proc() {
	assert(len(os.args) == 4)
	directory, endpoint, scenario := os.args[1], os.args[2], os.args[3]
	if endpoint == "server" {
		server(directory, scenario)
		return
	}
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_load_file(&roots, fmt.tprintf("%s/root.pem", directory)); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	address, valid := net.parse_endpoint(endpoint)
	assert(valid)
	cache: tls.Session_Cache
	defer tls.session_cache_clear(&cache)
	for i in 0 ..< 2 {
		pool: http3.Pool
		request := http3.Client_Request {
			method        = "GET",
			target        = "/allow",
			authority     = "localhost",
			session_cache = &cache,
			early_data    = i == 1,
		}
		result: http3.Client_Result
		http3.pool_exchange_request(
			&result,
			&pool,
			address,
			"localhost",
			request,
			roots.roots[:roots.count],
			time.time_add(time.now(), 8 * time.Second),
		)
		fmt.printf(
			"RESULT %d error=%v reason=%s resumed=%v sentearly=%v accepted=%v status=%d\n",
			i,
			result.error,
			string(result.reason[:result.reason_len]),
			result.resumed,
			result.early_sent,
			result.early_accepted,
			result.status,
		)
		assert(result.error == .None && result.status == 200 && string(result.body[:result.body_len]) == "OK")
		if i == 0 {
			assert(!result.resumed)
			saved := tls.session_cache_lookup(&cache, "localhost", time.now())
			assert(saved != nil)
			if scenario == "large" || scenario == "large-retry" {
				saved.ticket_len = tls.SESSION_TICKET_MAX
				for &b in saved.ticket {b = 0x55}
			}
		} else {
			expected := scenario != "reject" && scenario != "large" && scenario != "large-retry"
			assert(result.early_sent)
			assert(result.resumed == expected)
			assert(result.early_accepted == expected)
		}
		http3.pool_close(&pool)
	}
}
