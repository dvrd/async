package async_e2e

import "core:log"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

H2O_FOUR :: 4 * 1024 * 1024
H2O_SIXTY_FOUR :: 64 * 1024 * 1024

H2O_SETTINGS_WIDE :: "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x7f\xff\xff\xff"
H2O_WINDOW_WIDE :: "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\x00\x00"

h2o_slow_read :: proc(port: int, path: string, piece: int, interval: time.Duration, whole := H2O_FOUR, receive_buffer := 0, progress: ^int = nil) -> (data: int, cut: bool, after: time.Duration) {
	p := h2i_dial(port)
	defer h2i_close(p)

	if receive_buffer > 0 {
		_ = net.set_option(p.socket, .Receive_Buffer_Size, receive_buffer)
	}

	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_WIDE + H2O_WINDOW_WIDE) && h2i_send(p, h2i_get(1, path)))
	began := time.tick_now()
	for time.tick_since(began) < 90 * time.Second {
		owed := (int(time.tick_since(began) / interval) + 1) * piece
		for p.data < owed {
			n := h2i_pump(p)
			if progress != nil {
				sync.atomic_store(progress, p.data)
			}
			if p.data >= whole {
				return p.data, false, time.tick_since(began)
			}
			if p.eof {
				return p.data, true, time.tick_since(began)
			}
			if n == 0 {
				break
			}
		}
		if p.eof {
			return p.data, true, time.tick_since(began)
		}
		time.sleep(10 * time.Millisecond)
	}
	return p.data, false, time.tick_since(began)
}

@(test)
h2_server_output_rate_cuts_a_slow_reader :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {response_min_rate = 4 << 20, response_rate_grace = time.Second})

	data, cut, after := h2o_slow_read(app.port, "/sixty-four", 256 * 1024, 500 * time.Millisecond, H2O_SIXTY_FOUR, 2 * H2O_FOUR)
	log.infof("a slow reader: %d octets, cut %v, after %v", data, cut, after)
	testing.expectf(t, cut, "the slow reader's connection was closed (%d octets after %v)", data, after)
	data, cut, after = h2o_slow_read(app.port, "/four-free", 512 * 1024, 500 * time.Millisecond)
	log.infof("a slow reader of a response with the rule off: %d octets, cut %v, after %v", data, cut, after)
	testing.expectf(t, !cut && data == H2O_FOUR && after > 3 * time.Second, "the response with the rule off arrived whole (%d octets after %v)", data, after)
	h2e_app_stop(t, &app)
	testing.expect_value(t, app.failures[0], async.Error(.Deadline_Exceeded))

	steady: H2E_App
	h2e_app_start(&steady, &r, {response_min_rate = 100 * 1024, response_rate_grace = time.Second})
	data, cut, after = h2o_slow_read(steady.port, "/four", 512 * 1024, 500 * time.Millisecond)
	log.infof("a steady reader above the rate: %d octets, cut %v, after %v", data, cut, after)
	testing.expectf(t, !cut && data == H2O_FOUR, "the steady reader got the whole response (%d octets after %v)", data, after)
	h2e_app_stop(t, &steady)
	end_runtime(t, &r)
}

H2O_SETTINGS_SHUT :: "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00"

h2o_read_for :: proc(p: ^H2I_Raw, piece: int, interval, d: time.Duration, upto := 0) -> bool {
	began := time.tick_now()
	for time.tick_since(began) < d && (upto == 0 || p.data < upto) {
		for burst := 0; burst < piece; {
			n := h2i_pump(p)
			if p.eof {
				return true
			}
			if n == 0 {
				break
			}
			burst += n
		}
		time.sleep(interval)
	}
	return p.eof
}

@(test)
h2_server_output_rate_with_an_opted_out_response_beside :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {response_min_rate = 4 << 20, response_rate_grace = time.Second, response_timeout = 30 * time.Second})

	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_WIDE + H2O_WINDOW_WIDE))
	assert(h2i_send(p, h2i_get(1, "/four-free")) && h2i_send(p, h2i_get(3, "/sixty-four")))
	began := time.tick_now()
	closed := h2o_read_for(p, 256 * 1024, 500 * time.Millisecond, 60 * time.Second, H2O_FOUR + H2O_SIXTY_FOUR)
	log.infof("opted out beside a normal response, both read slowly: closed %v after %v, %d octets", closed, time.tick_since(began), p.data)
	testing.expectf(t, closed && p.data < H2O_FOUR + H2O_SIXTY_FOUR, "the connection was closed with the opted-out response on it (%d octets)", p.data)
	h2i_close(p)

	q := h2i_dial(app.port)
	assert(h2i_send(q, H2I_PREFACE + H2O_SETTINGS_SHUT + H2O_WINDOW_WIDE))
	assert(h2i_send(q, h2i_get(1, "/four-free")) && h2i_send(q, h2i_get(3, "/four")))
	assert(h2i_send(q, "\x00\x00\x04\x08\x00\x00\x00\x00\x01\x7f\xff\xff\xff"))
	began = time.tick_now()
	closed = h2o_read_for(q, 256 * 1024, 500 * time.Millisecond, 4 * time.Second)
	log.infof("opted out beside a response flow control holds: closed %v after %v, %d octets", closed, time.tick_since(began), q.data)
	testing.expectf(t, !closed && q.data > 0, "the connection stayed open (%d octets)", q.data)
	h2i_close(q)

	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}

H2O_Hog :: struct {
	task: async.Task,
	hold: time.Duration,
}

h2o_hog_resume :: proc(data: rawptr) -> async.Resume_Result {
	hog := cast(^H2O_Hog)data
	time.sleep(hog.hold)
	return .Done
}

@(test)
h2_server_output_rate_spares_a_reader_while_the_server_is_held :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 16, io_capacity = 32}) == nil)
	assert(async.start(&r) == nil)
	app: H2E_App
	h2e_app_start(&app, &r, {response_min_rate = 256 * 1024, response_rate_grace = 2 * time.Second})

	hog := H2O_Hog{hold = 5 * time.Second}
	hog.task = {data = &hog, resume = h2o_hog_resume}
	read: int
	holder := thread.create_and_start_with_poly_data3(&r, &hog, &read, proc(r: ^async.Runtime, hog: ^H2O_Hog, read: ^int) {
		began := time.tick_now()
		for sync.atomic_load(read) < 1024 * 1024 && time.tick_since(began) < 30 * time.Second {
			time.sleep(time.Millisecond)
		}
		assert(async.spawn(r, &hog.task) == nil)
	})
	data, cut, after := h2o_slow_read(app.port, "/four", 64 * 1024, 125 * time.Millisecond, progress = &read)
	thread.join(holder)
	thread.destroy(holder)
	log.infof("a reader at twice the rate, the server held 5 s: %d octets, cut %v, after %v", data, cut, after)
	testing.expectf(t, !cut && data == H2O_FOUR, "the reader got the whole response (%d octets after %v)", data, after)
	h2e_app_stop(t, &app)
	end_runtime(t, &r)
}
