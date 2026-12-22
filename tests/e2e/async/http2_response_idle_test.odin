package async_e2e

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
	elapsed:    time.Duration,
	after_head: time.Duration,
	since_sent: time.Duration,
	deadline_error: async.Error,
	quiet_reset:    bool,
	quiet_read:     async.Error,
}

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

h2q_window_update :: proc(stream, increment: u32) -> string {
	frame := [13]u8 {
		0, 0, 4, 0x08, 0,
		u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream),
		u8(increment >> 24), u8(increment >> 16), u8(increment >> 8), u8(increment),
	}
	return strings.clone(string(frame[:]), context.temp_allocator)
}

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

h2q_reset_after_head :: proc(t: ^testing.T, app: ^H2E_App, idle: time.Duration) {
	waited := time.tick_now()
	for intrinsics.atomic_load(&app.closed_at) == 0 && time.tick_since(waited) < 10 * time.Second {
		time.sleep(10 * time.Millisecond)
	}
	head, closed := intrinsics.atomic_load(&app.head_at), intrinsics.atomic_load(&app.closed_at)
	after := time.Duration(closed - head)
	testing.expectf(t, head != 0 && closed != 0 && after >= idle, "reset %v after the head on the server's clock (head %d, closed %d)", after, head, closed)
}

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

@(test)
h2_server_keeps_a_response_whose_chunks_keep_coming :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	h2q_trickle(t, 16384)
}

@(test)
h2_server_keeps_a_response_whose_frames_keep_coming :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	h2q_trickle(t, 2000)
}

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

@(test)
h2_server_resets_a_response_whose_credit_comes_under_the_rate :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	IDLE :: 400 * time.Millisecond
	PIECE :: 2000
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {response_timeout = 5 * time.Second, response_idle_timeout = IDLE, response_min_rate = 1 << 20})

	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_SHUT + H2O_WINDOW_WIDE) && h2i_send(p, h2i_get(1, "/big")))
	began := time.tick_now()
	for p.frames[1] == 0 && !p.eof && time.tick_since(began) < 10 * time.Second {
		h2i_pump(p)
	}
	headed := time.tick_now()
	testing.expect(t, p.frames[1] == 1, "the head came")
	for !h2i_ended(p, 1) && !p.eof && time.tick_since(headed) < 5 * time.Second {
		assert(h2i_send(p, h2q_window_update(1, PIECE)))
		wait := time.tick_now()
		for time.tick_since(wait) < IDLE / 4 && !h2i_ended(p, 1) {
			h2i_pump(p)
		}
	}
	testing.expect(t, p.frames[3] == 1, "the stream was reset")
	testing.expect_value(t, p.reset, u32(http2.Error_Code.Cancel))
	testing.expectf(t, p.data >= PIECE && p.data < H2E_BIG, "its grants let %d octets out", p.data)
	h2q_reset_after_head(t, &app, IDLE)
	testing.expect(t, !p.eof, "the connection stayed open")
	h2i_close(p)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}
