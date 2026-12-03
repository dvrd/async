package async_e2e

// The HTTP/2 server's response deadlines: response_timeout bounds the wait for
// a response head alone; once the head was sent, response_idle_timeout bounds
// the silence between the stream's frames, so server-sent events that pause
// longer than response_timeout are not reset; h2_response_deadline replaces
// both for one request (zero: none), as Go's
// http.ResponseController.SetWriteDeadline. A client that grants no
// flow-control credit, or credit below the smallest DATA frame, holds a
// stream at most response_idle_timeout; one that lets octets out every half
// timeout holds it as long as it likes.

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
	// On the server's clock (H2E_App): from the handler's first call to its
	// seeing the request closed, and from the head it handed over to then.
	// Lower bounds hold on it: a timer starts no sooner than those calls. Read
	// from this client, an interval came out shorter by however late this
	// thread read its start.
	elapsed:    time.Duration,
	after_head: time.Duration,
	// On this client's clock, from before the request was sent to the
	// stream's end: a timer the server arms when the request arrives
	// (response_timeout) fires no sooner than its bound after the send, and
	// a late read of the end only lengthens it. The handler's first call
	// (elapsed) comes after that arming, so it is no lower bound for it.
	since_sent: time.Duration,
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

	sent := time.tick_now()
	st := h2e_client_open(&cl, "GET", path, true)
	testing.expect(t, st != nil, "opened the GET")
	if st != nil {
		testing.expect(t, h2e_client_until(&cl, st, h2e_headed, 10 * time.Second), "a head or a reset came")
		testing.expect(t, h2e_client_until(&cl, st, h2e_ended, 10 * time.Second), "the stream ended")
		result.since_sent = time.tick_since(sent)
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
	opened, head, closed := intrinsics.atomic_load(&app.opened_at), intrinsics.atomic_load(&app.head_at), intrinsics.atomic_load(&app.closed_at)
	if opened != 0 && closed != 0 {
		result.elapsed = time.Duration(closed - opened)
	}
	if head != 0 && closed != 0 {
		result.after_head = time.Duration(closed - head)
	}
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
	testing.expectf(t, result.after_head >= 400 * time.Millisecond, "reset %v after the head", result.after_head)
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
	testing.expectf(t, kept.since_sent >= 300 * time.Millisecond, "reset %v after the send", kept.since_sent)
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
	testing.expectf(t, result.elapsed >= 400 * time.Millisecond, "reset after %v", result.elapsed)
	testing.expect_value(t, result.quiet_read, async.Error(.Deadline_Exceeded))
}

// A WINDOW_UPDATE frame for stream with increment.
h2q_window_update :: proc(stream, increment: u32) -> string {
	frame := [13]u8 {
		0, 0, 4, 0x08, 0,
		u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream),
		u8(increment >> 24), u8(increment >> 16), u8(increment >> 8), u8(increment),
	}
	return strings.clone(string(frame[:]), context.temp_allocator)
}

// A client whose SETTINGS_INITIAL_WINDOW_SIZE is zero and that never grants
// a stream credit gets the head of an event stream and none of its body: the
// stream is reset with CANCEL once response_idle_timeout passed after the
// head, the handler reads .Deadline_Exceeded, and the connection stays open.
@(test)
h2_server_resets_a_response_that_flow_control_holds_past_the_idle_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	app.quiet = 1500 * time.Millisecond
	h2e_app_start(&app, &r, {response_timeout = 5 * time.Second, response_idle_timeout = 400 * time.Millisecond})

	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_SHUT + H2O_WINDOW_WIDE) && h2i_send(p, h2i_get(1, "/events")))
	began := time.tick_now()
	for p.frames[1] == 0 && !p.eof && time.tick_since(began) < 10 * time.Second {
		h2i_pump(p)
	}
	testing.expect(t, p.frames[1] == 1, "the head came")
	for !h2i_ended(p, 1) && !p.eof && time.tick_since(began) < 10 * time.Second {
		h2i_pump(p)
	}
	testing.expect(t, p.frames[3] == 1, "the stream was reset")
	testing.expect_value(t, p.reset, u32(http2.Error_Code.Cancel))
	testing.expect_value(t, p.data, 0)
	h2q_reset_after_head(t, &app, 400 * time.Millisecond)
	// The connection outlives the stream.
	h2i_pump_for(p, 300 * time.Millisecond)
	testing.expect(t, !p.eof && p.frames[7] == 0, "the connection stayed open")
	for !intrinsics.atomic_load(&app.quiet_worked) {
		time.sleep(10 * time.Millisecond)
	}
	h2i_close(p)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
	testing.expect(t, app.quiet_reset, "the handler saw the reset")
	testing.expect_value(t, app.quiet_read, async.Error(.Deadline_Exceeded))
}

// The stream was reset no sooner than idle after its head, on the server's
// clock: the handler handed the head over at head_at, before the server sent
// it and armed the timer, and saw the stream closed at closed_at, after the
// reset. Measured from when this client read the head, the interval was
// shorter by however late this thread read it (125 ns when the head and the
// reset came in one read). How long after the timeout the reset came is not
// a property: the hang guards bound it.
h2q_reset_after_head :: proc(t: ^testing.T, app: ^H2E_App, idle: time.Duration) {
	waited := time.tick_now()
	for intrinsics.atomic_load(&app.closed_at) == 0 && time.tick_since(waited) < 10 * time.Second {
		time.sleep(10 * time.Millisecond)
	}
	head, closed := intrinsics.atomic_load(&app.head_at), intrinsics.atomic_load(&app.closed_at)
	after := time.Duration(closed - head)
	testing.expectf(t, head != 0 && closed != 0 && after >= idle, "reset %v after the head on the server's clock (head %d, closed %d)", after, head, closed)
}

// A response whose body leaves every quarter response_idle_timeout, as the
// client grants its stream piece octets of credit at a time, is never reset
// however long it lasts: each grant lets octets out and so restarts the
// timer. Over three timeouts of trickling it is not reset, and it then ends
// whole. The timeout is 2 s, a grant every 500 ms: this thread may stall for
// most of a second on a loaded host and still grant in time, while a timer
// the grants did not restart resets the stream a few grants in.
h2q_trickle :: proc(t: ^testing.T, piece: int) {
	IDLE :: 2 * time.Second
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {response_timeout = 5 * time.Second, response_idle_timeout = IDLE})

	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_SHUT + H2O_WINDOW_WIDE) && h2i_send(p, h2i_get(1, "/big")))
	began := time.tick_now()
	rounds := 0
	for time.tick_since(began) < 3 * IDLE + IDLE / 2 && !p.eof && !h2i_ended(p, 1) {
		assert(h2i_send(p, h2q_window_update(1, u32(piece))))
		rounds += 1
		wait := time.tick_now()
		for time.tick_since(wait) < IDLE / 4 {
			h2i_pump(p)
		}
	}
	// The octets of the last grant may still be on their way: wait for them
	// (a hang guard; a stream reset or ended meanwhile stops the wait).
	for p.data < rounds * piece && !p.eof && !h2i_ended(p, 1) && p.frames[3] == 0 && time.tick_since(began) < 30 * time.Second {
		h2i_pump(p)
	}
	trickled := p.data
	testing.expectf(t, !h2i_ended(p, 1) && p.frames[3] == 0, "%d: not reset while its body kept coming (%d octets)", piece, trickled)
	testing.expectf(t, trickled == rounds * piece, "%d: each grant let its octets out: %d octets over %d grants", piece, trickled, rounds)

	assert(h2i_send(p, h2q_window_update(1, u32(H2E_BIG))))
	for !h2i_ended(p, 1) && !p.eof && time.tick_since(began) < 45 * time.Second {
		h2i_pump(p)
	}
	testing.expect(t, h2i_ended(p, 1) && p.frames[3] == 0, "the stream ended without a reset")
	testing.expect_value(t, p.data, H2E_BIG)
	testing.expect(t, !p.eof, "the connection stayed open")
	h2i_close(p)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

// Credit of one DATA frame, one of /big's chunks (H2E_CHUNK), at a time: each
// chunk the Stream takes restarts the timer.
@(test)
h2_server_keeps_a_response_whose_chunks_keep_coming :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	h2q_trickle(t, 16384)
}

// Credit of less than a chunk at a time: the engine sends parts of one chunk,
// its chunks and frames held stay the same from pass to pass, and the octets
// it lets out restart the timer.
@(test)
h2_server_keeps_a_response_whose_frames_keep_coming :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	h2q_trickle(t, 2000)
}

// A client that grants credit below the smallest DATA frame (1 KiB) every
// half timeout gets no octet of the body (CVE-2019-9511, data dribble), and
// its WINDOW_UPDATEs do not count as the response moving: the stream is reset
// with CANCEL about response_idle_timeout after the head, as one that grants
// nothing is.
@(test)
h2_server_resets_a_response_whose_client_dribbles_credit :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	IDLE :: 400 * time.Millisecond
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {response_timeout = 5 * time.Second, response_idle_timeout = IDLE})

	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_SHUT + H2O_WINDOW_WIDE) && h2i_send(p, h2i_get(1, "/big")))
	began := time.tick_now()
	for p.frames[1] == 0 && !p.eof && time.tick_since(began) < 10 * time.Second {
		h2i_pump(p)
	}
	headed := time.tick_now()
	testing.expect(t, p.frames[1] == 1, "the head came")
	for !h2i_ended(p, 1) && !p.eof && time.tick_since(headed) < 5 * time.Second {
		assert(h2i_send(p, h2q_window_update(1, 100)))
		wait := time.tick_now()
		for time.tick_since(wait) < IDLE / 4 && !h2i_ended(p, 1) {
			h2i_pump(p)
		}
	}
	testing.expect(t, p.frames[3] == 1, "the stream was reset")
	testing.expect_value(t, p.reset, u32(http2.Error_Code.Cancel))
	testing.expect_value(t, p.data, 0)
	h2q_reset_after_head(t, &app, IDLE)
	testing.expect(t, !p.eof, "the connection stayed open")
	h2i_close(p)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}
