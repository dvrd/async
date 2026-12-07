package async_e2e

// The minimum-progress rule for request bodies (H2_Server_Config.body_min_rate,
// plan 079): a body that stops, or trickles, is reset once it was measured
// for the grace, though each octet keeps body_timeout from firing; a slow
// application that leaves the stream's window full is not the client's
// fault and is never measured; a slow but steady upload above the rate
// passes. And a handler that answers without reading the body gives its
// connection credit back, so other requests go on.

import "base:runtime"
import "core:log"
import "core:strings"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import http2 "shared:async/http/v2"

H2P_RATE :: 16 << 10
H2P_GRACE :: time.Second

// Pumps the client for d.
h2p_pump_for :: proc(cl: ^H2E_Client, d: time.Duration) {
	start := time.tick_now()
	for time.tick_since(start) < d {
		h2e_client_pump(cl)
	}
}

@(test)
h2_server_body_min_rate :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	// body_timeout is long: only the rate rule can end these streams soon.
	h2e_app_start(&app, &r, {body_min_rate = H2P_RATE, body_rate_grace = H2P_GRACE, body_timeout = time.Minute})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	// A body that stops after 1 KiB is reset once measured for the grace, not
	// before. How soon after it is not measured: a loaded host runs the task
	// late, and 30 s is only a guard against a body never reset.
	stops := h2e_client_open(&cl, "POST", "/echo", false)
	assert(stops != nil)
	kib := strings.repeat("a", 1024, context.temp_allocator)
	testing.expect(t, h2e_client_send(&cl, stops, kib, false))
	began := time.tick_now()
	testing.expect(t, h2e_client_until(&cl, stops, h2e_ended, 30 * time.Second), "the stopped body was not reset")
	took := time.tick_since(began)
	log.infof("a body that stopped: reset after %v (code %v)", took, stops.reset_code)
	testing.expect(t, stops.reset && stops.reset_code == .Cancel, "the stopped body was not reset with CANCEL")
	testing.expectf(t, took >= H2P_GRACE - 100 * time.Millisecond, "reset after %v", took)

	// One octet every 100 ms keeps body_timeout from firing, not the rate:
	// the stream is reset (30 s is a hang guard).
	trickle := h2e_client_open(&cl, "POST", "/echo", false)
	assert(trickle != nil)
	began = time.tick_now()
	for !trickle.reset && time.tick_since(began) < 30 * time.Second {
		if !h2e_client_send(&cl, trickle, "a", false) {
			break
		}
		h2p_pump_for(&cl, 100 * time.Millisecond)
	}
	took = time.tick_since(began)
	log.infof("a one-octet trickle: reset after %v (code %v)", took, trickle.reset_code)
	testing.expect(t, trickle.reset && trickle.reset_code == .Cancel, "the trickle was not reset")

	// A handler that does not read (/hold): the client fills the 64 KiB
	// stream window and has no room; the stream is not reset, however long.
	held := h2e_client_open(&cl, "POST", "/hold", false)
	assert(held != nil)
	block := strings.repeat("b", 16384, context.temp_allocator)
	for _ in 0 ..< 4 {
		testing.expect(t, h2e_client_send(&cl, held, block, false))
	}
	// More than the window: it waits in the client for credit that does not come.
	testing.expect(t, h2e_client_send(&cl, held, block, false))
	h2p_pump_for(&cl, 3 * H2P_GRACE)
	testing.expect(t, !held.reset, "a stream the application left unread was reset")
	testing.expect(t, !app.hold_reset, "the held handler saw a reset")
	_ = http2.connection_reset(&cl.c, held.handle, .Cancel)

	// 2 KiB every 50 ms (40 KiB/s) for 3 s, above the 16 KiB/s rate: it
	// passes, and the echo comes back whole. The pieces keep to the clock: a
	// pass of this loop that runs late (a loaded host stretched one to
	// 200 ms, 10 KiB/s, which the rule rightly resets) sends the pieces it
	// owes, so the upload keeps its rate however this thread is scheduled.
	steady := h2e_client_open(&cl, "POST", "/echo", false)
	assert(steady != nil)
	piece := strings.repeat("c", 2048, context.temp_allocator)
	sent := 0
	began = time.tick_now()
	for time.tick_since(began) < 3 * H2P_GRACE && !steady.reset {
		owed := (int(time.tick_since(began) / (50 * time.Millisecond)) + 1) * len(piece)
		for sent < owed && !steady.reset {
			testing.expect(t, h2e_client_send(&cl, steady, piece, false))
			sent += len(piece)
		}
		h2p_pump_for(&cl, 50 * time.Millisecond)
	}
	testing.expect(t, h2e_client_send(&cl, steady, "", true))
	testing.expect(t, h2e_client_until(&cl, steady, h2e_ended, 10 * time.Second))
	log.infof("a steady upload: %d octets in %v, reset %v, %d echoed", sent, time.tick_since(began), steady.reset, len(steady.data))
	testing.expect(t, !steady.reset, "a steady upload above the rate was reset")
	testing.expect_value(t, len(steady.data), sent)

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// 16 uploads whose handler answers at once without reading them hold up to
// 64 KiB each, the server's whole 1 MiB budget, until each stream is reset
// with NO_ERROR after its answer and its octets dropped: their connection
// credit comes back, and a 4 MiB upload read after them completes. It uses
// h2u_state: h2_reads_one_stream_while_others_stay_unread runs it.
h2u_ignored_case :: proc(t: ^testing.T) {
	body := ub_fill(4 << 20)
	defer delete(body, runtime.heap_allocator())
	state := new(H2U_State, runtime.heap_allocator())
	defer free(state, runtime.heap_allocator())
	state.body = body
	for tls in ([2]bool{false, true}) {
		jobs := make([]UC_Job, 17, runtime.heap_allocator())
		defer delete(jobs, runtime.heap_allocator())
		for i in 0 ..< 16 {
			jobs[i] = {method = .POST, path = "/ignore", body = body[:2 << 20], timeout = H2U_READ_DEADLINE}
		}
		jobs[16] = {method = .POST, path = "/sink", body = body, timeout = H2U_READ_DEADLINE, delay = 500 * time.Millisecond}
		state^ = {body = body}
		h2u_run(t, tls, jobs, state)
		defer uc_free(&UC_Runner{jobs = jobs})
		sink := &jobs[16]
		took := time.tick_diff(sink.began, sink.ended)
		log.infof("tls %v: 16 unread bodies answered, then a 4 MiB upload in %v", tls, took)
		testing.expectf(t, state.sunk == 4 << 20, "tls %v: the upload after the ignored ones: %d octets in %v", tls, state.sunk, took)
		testing.expectf(t, state.ignored == 16, "tls %v: %d of 16 answered without reading", tls, state.ignored)
	}
}

// A one-octet trickle on /echo against an app of config, reset within the
// bound; returns whether it was.
h2p_trickle_reset :: proc(t: ^testing.T, config: async.H2_Server_Config, label: string) -> bool {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, config)
	cl: H2E_Client
	h2e_client_init(&cl, app.port)
	trickle := h2e_client_open(&cl, "POST", "/echo", false)
	assert(trickle != nil)
	began := time.tick_now()
	// A rule that never measured never resets it; 30 s is a hang guard.
	for !trickle.reset && time.tick_since(began) < 30 * time.Second {
		if !h2e_client_send(&cl, trickle, "a", false) {
			break
		}
		h2p_pump_for(&cl, 100 * time.Millisecond)
	}
	took := time.tick_since(began)
	log.infof("%s: a one-octet trickle reset %v after %v", label, trickle.reset, took)
	reset := trickle.reset && trickle.reset_code == .Cancel
	testing.expectf(t, reset, "%s: the trickle was not reset (%v, %v)", label, trickle.reset, took)
	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	return reset
}

// The rule measures whenever the client can send at the rate, also when a
// frame is larger than the stream window (frame_payload_bytes 65536 with the
// 64 KiB window) and when the stream window is smaller than a frame (1024):
// before, "room" asked for a whole frame of window on both, which a trickle
// never gave back, and the rule never measured.
@(test)
h2_server_body_min_rate_with_other_windows :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	big_frames := async.H2_SERVER_DEFAULT_LIMITS
	big_frames.frame_payload_bytes = 65536
	h2p_trickle_reset(t, {body_min_rate = H2P_RATE, body_rate_grace = H2P_GRACE, body_timeout = time.Minute, limits = big_frames}, "65536-octet frames")
	small_window := async.H2_SERVER_DEFAULT_LIMITS
	small_window.stream_receive_window_bytes = 1024
	h2p_trickle_reset(t, {body_min_rate = H2P_RATE, body_rate_grace = H2P_GRACE, body_timeout = time.Minute, limits = small_window}, "a 1024-octet stream window")
}

// A body that streams by design: the client sends a message, waits three
// graces for nothing, then sends the rest. With the rule turned off for the
// request (h2_request_body_min_rate, /nolimit) it is not reset and echoes
// whole; the same on /echo is reset.
@(test)
h2_server_body_min_rate_per_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {body_min_rate = H2P_RATE, body_rate_grace = H2P_GRACE, body_timeout = time.Minute})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)
	message := strings.repeat("m", 1024, context.temp_allocator)
	streaming := h2e_client_open(&cl, "POST", "/nolimit", false)
	plain := h2e_client_open(&cl, "POST", "/echo", false)
	assert(streaming != nil && plain != nil)
	testing.expect(t, h2e_client_send(&cl, streaming, message, false))
	testing.expect(t, h2e_client_send(&cl, plain, message, false))
	h2p_pump_for(&cl, 3 * H2P_GRACE)
	testing.expect(t, !streaming.reset, "a request with the rule off was reset")
	testing.expect(t, plain.reset && plain.reset_code == .Cancel, "the same body under the rule was not reset")
	testing.expect(t, h2e_client_send(&cl, streaming, message, true))
	testing.expect(t, h2e_client_until(&cl, streaming, h2e_ended, 10 * time.Second))
	testing.expect(t, !streaming.reset, "a request with the rule off was reset")
	testing.expect_value(t, len(streaming.data), 2 * len(message))
	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// Two requests whose handler never reads (/hold) fill a 128 KiB connection
// budget but for 300 octets: no request has room, so the minimum-rate rule
// measures none. The client trickles one octet every 100 ms into them: DATA
// a request holds unread does not move body_timeout (1 s here), so both are
// reset about a second after their bodies stopped being read, whatever
// trickles in. Before, each octet re-armed body_timeout and the two held
// the budget for as long as the 300 octets lasted (30 s at this pace, hours
// at one octet every 29 s). Then a request that is read completes.
//
// The cause is body_timeout's answer, 408. The time is the claim too (the
// trickle must not move the timeout), so the bound stays, ten times
// body_timeout, under where the trickle would have run out; the loop's own
// limit is a hang guard past both.
H2P_UNREAD_BOUND :: 10 * time.Second
@(test)
h2_server_unread_requests_do_not_hold_the_budget :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	limits := async.H2_SERVER_DEFAULT_LIMITS
	limits.receive_window_bytes = 128 << 10
	limits.retained_body_bytes = 128 << 10
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {body_min_rate = H2P_RATE, body_rate_grace = H2P_GRACE, body_timeout = time.Second, limits = limits})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)
	fill := strings.repeat("f", (64 << 10) - 150, context.temp_allocator)
	held: [2]^H2E_Client_Stream
	for &st in held {
		st = h2e_client_open(&cl, "POST", "/hold", false)
		assert(st != nil)
		testing.expect(t, h2e_client_send(&cl, st, fill, false))
	}
	h2p_pump_for(&cl, 200 * time.Millisecond)
	began := time.tick_now()
	for time.tick_since(began) < 4 * H2P_UNREAD_BOUND && !(held[0].reset && held[1].reset) {
		for st in held {
			if !st.reset {
				_ = h2e_client_send(&cl, st, "a", false)
			}
		}
		h2p_pump_for(&cl, 100 * time.Millisecond)
	}
	took := time.tick_since(began)
	log.infof("two unread requests trickled into: reset %v and %v after %v", held[0].reset, held[1].reset, took)
	testing.expect(t, held[0].reset && held[1].reset, "the unread requests were not reset")
	for st, i in held {
		testing.expectf(t, st.status == 408, "unread request %d: answered %d, not body_timeout's 408", i, st.status)
	}
	testing.expectf(t, took < H2P_UNREAD_BOUND, "the unread requests were reset after %v", took)
	reader := h2e_client_open(&cl, "POST", "/echo", false)
	assert(reader != nil)
	body := strings.repeat("r", 256 << 10, context.temp_allocator)
	testing.expect(t, h2e_client_send(&cl, reader, body, true))
	testing.expect(t, h2e_client_until(&cl, reader, h2e_ended, 10 * time.Second))
	testing.expect_value(t, len(reader.data), len(body))
	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// The server holds a body back by not running, not the client by not sending
// (Kestrel's starvation rule, http.Rate_Account): an upload at twice
// body_min_rate with a 2 s grace passes though the server's one worker, which
// also polls its sockets, is held for 5 s in the middle of it, and the echo
// comes back whole. The hold is charged one tick (1 s), within the credit the
// upload banked; charged whole, 5 s, it passes the grace.
@(test)
h2_server_body_min_rate_spares_an_upload_while_the_server_is_held :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 16, io_capacity = 32}) == nil)
	assert(async.start(&r) == nil)
	app: H2E_App
	h2e_app_start(&app, &r, {body_min_rate = H2P_RATE, body_rate_grace = 2 * time.Second, body_timeout = time.Minute})
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	hog := H2O_Hog{hold = 5 * time.Second}
	hog.task = {data = &hog, resume = h2o_hog_resume}
	upload := h2e_client_open(&cl, "POST", "/echo", false)
	assert(upload != nil)
	piece := strings.repeat("d", 2048, context.temp_allocator)
	sent := 0
	held := false
	began := time.tick_now()
	// 2 KiB every 62.5 ms by the clock: 32 KiB/s, twice the rate, for 10 s,
	// the hold from 2 s to 7 s.
	for time.tick_since(began) < 10 * time.Second && !upload.reset {
		if !held && time.tick_since(began) >= 2 * time.Second {
			assert(async.spawn(&r, &hog.task) == nil)
			held = true
		}
		owed := (int(time.tick_since(began) / (62500 * time.Microsecond)) + 1) * len(piece)
		for sent < owed && !upload.reset {
			if !h2e_client_send(&cl, upload, piece, false) {
				break
			}
			sent += len(piece)
		}
		h2p_pump_for(&cl, 20 * time.Millisecond)
	}
	testing.expect(t, h2e_client_send(&cl, upload, "", true))
	testing.expect(t, h2e_client_until(&cl, upload, h2e_ended, 10 * time.Second))
	log.infof("an upload at twice the rate, the server held 5 s: %d octets, reset %v, %d echoed", sent, upload.reset, len(upload.data))
	testing.expect(t, !upload.reset, "an upload at twice the rate was reset")
	testing.expect_value(t, len(upload.data), sent)

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}
