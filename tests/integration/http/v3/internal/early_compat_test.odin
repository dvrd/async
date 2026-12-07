package http3

// A server that accepts 0-RTT may change what RFC 9000 section 7.4.1 and RFC
// 9114 section 7.2.4.2 leave free, but must not lower a remembered transport
// limit or SETTINGS value. The client edits the profile its cached session
// remembers; the server's own ticket context is untouched, so it accepts
// 0-RTT and only the client's comparison sees the change.

import "core:sync"
import "core:testing"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

Early_Compat_Close :: struct {
	code:        u64,
	application: bool,
	closed:      bool,
}

// Records the first CONNECTION_CLOSE a server connection took from its client
// that is not a graceful one (NO_ERROR, H3_NO_ERROR).
early_compat_hook :: proc(f: ^E2E) {
	seen := cast(^Early_Compat_Close)f.hook_data

	if seen.closed {
		return
	}

	for c in f.listener.peers {
		p := live_of(c)

		if p == nil {
			continue
		}

		code, application, closed := quic.peer_close(&p.transport)

		if !closed || application && code == u64(Error_Code.H3_No_Error) || !application && code == 0 {
			continue
		}

		seen^ = {code, application, true}
	}
}

Early_Compat_Case :: struct {
	target:      string,
	word:        int,
	raise:       u64,
	error:       Client_Error,
	code:        u64,
	application: bool,
}

@(test)
h3_client_early_compatibility_follows_the_rfcs :: proc(t: ^testing.T) {
	cases := []Early_Compat_Case {
		// max_idle_timeout: free to change.
		{target = "/fix/300", word = 1, raise = 1000, error = .None},
		// The check runs when the server's SETTINGS arrive, which may come
		// after a quick response: the request of a failing case is answered
		// only after the exchange's hang guard, so only the check ends it.
		// SETTINGS_QPACK_MAX_TABLE_CAPACITY lowered: H3_SETTINGS_ERROR.
		{
			target = "/wait/120000",
			word = 11,
			raise = 1,
			error = .Protocol,
			code = u64(Error_Code.H3_Settings_Error),
			application = true,
		},
		// initial_max_data lowered: PROTOCOL_VIOLATION.
		{target = "/wait/120000", word = 3, raise = 1, error = .Protocol, code = 0x0a, application = false},
	}

	for test_case in cases {
		keys: tls.Server_Ticket_Keys
		assert(tls.server_ticket_keys_init(&keys) == nil)
		defer tls.server_ticket_keys_close(&keys)
		replay: tls.Anti_Replay
		assert(tls.anti_replay_init(&replay) == nil)
		defer tls.anti_replay_close(&replay)
		early := tls.Server_Early_Data_Config {
			replay  = &replay,
			max_age = 10 * time.Second,
		}
		tickets := tls.Server_Ticket_Config {
			keys         = &keys,
			lifetime     = time.Hour,
			policy_epoch = 1,
			early_data   = &early,
		}
		seen := new(Early_Compat_Close)
		defer free(seen)
		f := new(E2E)
		defer free(f)
		f.hook = early_compat_hook
		f.hook_data = seen

		if !e2e_start(t, f, {tickets = &tickets, early_request_policy = e2e_early_policy}) {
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
		session := tls.session_cache_lookup(&cache, "synthetic.invalid", time.now())

		if !testing.expectf(t, session != nil, "word %d: a ticket reached the cache", test_case.word) {
			continue
		}

		profile := session.quic_profile[:session.quic_profile_len]

		if !testing.expectf(t, len(profile) == EARLY_PROFILE_SIZE, "word %d: profile of %d octets", test_case.word, len(profile)) {
			continue
		}

		at := test_case.word * 8
		early_put64(profile[at:], early_get64(profile[at:]) + test_case.raise)
		pool := new(Pool)
		defer free(pool)
		e2e_exchange(f, pool, {method = "GET", target = test_case.target, session_cache = &cache, early_data = true}, E2E_EXCHANGE_WAIT, result)
		testing.expectf(
			t,
			result.error == test_case.error && result.early_sent && result.early_accepted,
			"word %d: error %v (%s) early_sent %v early_accepted %v",
			test_case.word,
			result.error,
			e2e_reason(result),
			result.early_sent,
			result.early_accepted,
		)

		if test_case.error == .None {
			testing.expectf(t, result.status == 200, "word %d: status %d", test_case.word, result.status)
			pool_close(pool)
			continue
		}

		// The server reads the close well before any idle timeout.
		for deadline := time.tick_now(); time.tick_since(deadline) < 2 * time.Second; {
			sync.lock(&f.lock)
			closed := seen.closed
			sync.unlock(&f.lock)

			if closed {
				break
			}

			time.sleep(5 * time.Millisecond)
		}

		sync.lock(&f.lock)
		close := seen^
		sync.unlock(&f.lock)
		testing.expectf(
			t,
			close.closed && close.application == test_case.application && close.code == test_case.code,
			"word %d: the server saw closed=%v application=%v code=0x%x, want application=%v code=0x%x",
			test_case.word,
			close.closed,
			close.application,
			close.code,
			test_case.application,
			test_case.code,
		)
		pool_close(pool)
	}
}
