package async_e2e

// The HTTP/2 server's response deadlines: response_timeout bounds the wait for
// a response head alone; once the head was sent, response_idle_timeout bounds
// the silence between the stream's frames, so server-sent events that pause
// longer than response_timeout are not reset; h2_response_deadline replaces
// both for one request (zero: none), as Go's
// http.ResponseController.SetWriteDeadline.

import "base:intrinsics"
import "core:strings"
import "core:testing"
import "core:time"
import async "shared:async"
import http2 "shared:async/http/v2"

H2Q_Result :: struct {
	status:     int,
	data:       string,
	ended:      bool,
	reset:      bool,
	reset_code: http2.Error_Code,
	// From the request's open to its end, and from its head to its end.
	elapsed:    time.Duration,
	after_head: time.Duration,
	// What the handler saw (H2E_App).
	deadline_error: async.Error,
	quiet_reset:    bool,
	quiet_read:     async.Error,
}

// Runs one GET of path on a server with config, the handler silent for quiet
// and setting its deadline as mode says.
h2q_run :: proc(
	t: ^testing.T,
	config: async.H2_Server_Config,
	path: string,
	quiet: time.Duration,
	mode: H2E_Deadline = .Keep,
	deadline: time.Duration = 0,
) -> (result: H2Q_Result) {
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	app.quiet, app.deadline_mode, app.deadline = quiet, mode, deadline
	h2e_app_start(&app, &r, config)
	cl: H2E_Client
	h2e_client_init(&cl, app.port)

	st := h2e_client_open(&cl, "GET", path, true)
	testing.expect(t, st != nil, "opened the GET")
	if st != nil {
		start := time.tick_now()
		testing.expect(t, h2e_client_until(&cl, st, h2e_headed, 10 * time.Second), "a head or a reset came")
		headed := time.tick_now()
		testing.expect(t, h2e_client_until(&cl, st, h2e_ended, 10 * time.Second), "the stream ended")
		result.elapsed = time.tick_since(start)
		result.after_head = time.tick_since(headed)
		result.status, result.ended, result.reset, result.reset_code = st.status, st.ended, st.reset, st.reset_code
		result.data = strings.clone(string(st.data[:]), context.temp_allocator)
	}
	testing.expect(t, !cl.eof && !cl.goaway, "the connection stayed open")
	// The worker writes the app's flag: it must be done before the app goes.
	for !intrinsics.atomic_load(&app.quiet_worked) {
		time.sleep(10 * time.Millisecond)
	}

	h2e_client_destroy(&cl)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	result.deadline_error, result.quiet_reset, result.quiet_read = app.deadline_error, app.quiet_reset, app.quiet_read
	return
}

// An event stream silent for longer than response_timeout, but within
// response_idle_timeout, between its first and second event is not reset:
// response_timeout bounds the wait for the head alone.
@(test)
h2_server_events_outlast_the_response_timeout :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	result := h2q_run(t, {response_timeout = 300 * time.Millisecond, response_idle_timeout = 5 * time.Second}, "/events", time.Second)
	testing.expect(t, result.ended && !result.reset, "the stream ended without a reset")
	testing.expect_value(t, result.status, 200)
	testing.expect_value(t, result.data, "data: 1\n\ndata: 2\n\n")
	testing.expectf(t, result.elapsed >= 900 * time.Millisecond, "the silence lasted (%v)", result.elapsed)
	testing.expect(t, !result.quiet_reset, "the handler saw no reset")
}

// An event stream silent past response_idle_timeout after its first event is
// reset with CANCEL, and its handler reads .Deadline_Exceeded.
@(test)
h2_server_events_silent_past_the_idle_timeout_are_reset :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	result := h2q_run(t, {response_timeout = 5 * time.Second, response_idle_timeout = 400 * time.Millisecond}, "/events", 1500 * time.Millisecond)
	testing.expect(t, result.reset, "the stream was reset")
	testing.expect_value(t, result.reset_code, http2.Error_Code.Cancel)
	testing.expect_value(t, result.status, 200)
	testing.expect_value(t, result.data, "data: 1\n\n")
	testing.expectf(t, result.after_head >= 300 * time.Millisecond && result.after_head < 1400 * time.Millisecond, "reset %v after the head", result.after_head)
	testing.expect(t, result.quiet_reset, "the handler saw the reset")
	testing.expect_value(t, result.quiet_read, async.Error(.Deadline_Exceeded))
}

// A long poll that answers later than response_timeout is reset, as before,
// unless its handler sets a later deadline (h2_response_deadline) or clears it.
@(test)
h2_response_deadline_lets_a_long_poll_outwait_the_response_timeout :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	config := async.H2_Server_Config{response_timeout = 300 * time.Millisecond}

	kept := h2q_run(t, config, "/poll", time.Second)
	testing.expect(t, kept.reset, "without a deadline of its own the poll is reset")
	testing.expect_value(t, kept.reset_code, http2.Error_Code.Cancel)
	testing.expect_value(t, kept.status, 0)
	testing.expectf(t, kept.elapsed >= 250 * time.Millisecond && kept.elapsed < 900 * time.Millisecond, "reset after %v", kept.elapsed)
	testing.expect_value(t, kept.quiet_read, async.Error(.Deadline_Exceeded))

	for mode in ([]H2E_Deadline{.After, .Clear}) {
		result := h2q_run(t, config, "/poll", time.Second, mode, 5 * time.Second)
		testing.expect_value(t, result.deadline_error, nil)
		testing.expectf(t, result.ended && !result.reset, "%v: answered without a reset", mode)
		testing.expect_value(t, result.status, 200)
		testing.expect_value(t, result.data, "data: 2\n\n")
		testing.expect(t, !result.quiet_reset, "the handler saw no reset")
	}
}

// A deadline the handler sets bounds the response whatever it sends: the
// event it sends after the call does not move it, as the idle timeout would.
@(test)
h2_response_deadline_is_not_moved_by_the_response :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	result := h2q_run(t, {}, "/events", 1500 * time.Millisecond, .After, 400 * time.Millisecond)
	testing.expect_value(t, result.deadline_error, nil)
	testing.expect(t, result.reset, "the stream was reset at the handler's deadline")
	testing.expect_value(t, result.reset_code, http2.Error_Code.Cancel)
	testing.expect_value(t, result.data, "data: 1\n\n")
	testing.expectf(t, result.elapsed >= 300 * time.Millisecond && result.elapsed < 1400 * time.Millisecond, "reset after %v", result.elapsed)
	testing.expect_value(t, result.quiet_read, async.Error(.Deadline_Exceeded))
}
