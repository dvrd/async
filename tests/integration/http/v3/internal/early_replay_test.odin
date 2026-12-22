package http3

import "core:sync"
import "core:testing"
import "core:time"
import "shared:async/tls"

early_replay_policy :: proc(data: rawptr, request: ^Server_Request) -> bool {
	sync.atomic_add(cast(^int)data, 1)
	return request.method == "GET"
}

early_replay_run :: proc(t: ^testing.T, no_anti_replay: bool) {
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	replay: tls.Anti_Replay
	defer tls.anti_replay_close(&replay)
	early := tls.Server_Early_Data_Config {
		no_anti_replay = no_anti_replay,
		max_age        = 10 * time.Second,
	}

	if !no_anti_replay {
		assert(tls.anti_replay_init(&replay) == nil)
		early.replay = &replay
	}

	tickets := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &early,
	}
	asked := new(int)
	defer free(asked)
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {tickets = &tickets, early_request_policy = early_replay_policy, early_request_data = asked}) {
		return
	}

	defer e2e_stop(f)
	cache: tls.Session_Cache
	defer tls.session_cache_clear(&cache)
	result := new(Client_Result)
	defer free(result)
	first := new(Pool)
	defer free(first)
	e2e_exchange(f, first, {method = "GET", target = "/fix/300", session_cache = &cache, early_data = true}, E2E_EXCHANGE_WAIT, result)
	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for tls.session_cache_lookup(&cache, "synthetic.invalid", time.now()) == nil && time.diff(time.now(), until) > 0 {
		e2e_pump(first)
		time.sleep(2 * time.Millisecond)
	}

	pool_close(first)
	ticket: tls.Session
	defer tls.session_clear(&ticket)

	if !testing.expect(t, tls.session_cache_get(&cache, "synthetic.invalid", time.now(), &ticket), "a ticket reached the cache") {
		return
	}

	for use in 1 ..= 3 {
		testing.expectf(t, tls.session_cache_put(&cache, &ticket), "use %d: the ticket went back into the cache", use)
		pool := new(Pool)
		defer free(pool)
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300", session_cache = &cache, early_data = true}, E2E_EXCHANGE_WAIT, result)
		pool_close(pool)
		accepted := use == 1 || no_anti_replay
		testing.expectf(
			t,
			result.error == .None && result.status == .OK && result.body_len == 300 && result.resumed,
			"use %d: error %v (%s) status %d body %d resumed %v",
			use,
			result.error,
			e2e_reason(result),
			result.status,
			result.body_len,
			result.resumed,
		)
		testing.expectf(t, result.early_sent && result.early_accepted == accepted, "use %d: early_sent %v early_accepted %v", use, result.early_sent, result.early_accepted)
		testing.expect_value(t, sync.atomic_load(asked), use if no_anti_replay else 1)
	}

	testing.expectf(t, f.death_count == 0, "the server ended a connection: %v", f.deaths[:f.death_count])
}

@(test)
h3_early_data_without_the_anti_replay_table_asks_the_policy_for_each_use_of_a_ticket :: proc(t: ^testing.T) {
	early_replay_run(t, true)
}

@(test)
h3_early_data_with_the_anti_replay_table_accepts_a_ticket_once :: proc(t: ^testing.T) {
	early_replay_run(t, false)
}
