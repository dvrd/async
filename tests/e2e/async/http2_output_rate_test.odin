package async_e2e

// The HTTP/2 server's output rule (plan 082, audit 080 finding F5): once
// measured for response_rate_grace, the connection's output must average
// response_min_rate while the server has frames queued and the Stream takes
// none. The rule is the connection's: a stream is never reset for another's
// octets, and a connection whose open streams all turned the rule off
// (h2_response_min_rate), or are tunnels, is not measured.

import "core:log"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

// /four and /four-free answer this many octets.
H2O_FOUR :: 4 * 1024 * 1024
// /sixty-four answers this many: more than any host's sockets hold.
H2O_SIXTY_FOUR :: 64 * 1024 * 1024

// SETTINGS_INITIAL_WINDOW_SIZE 2^31-1, and a WINDOW_UPDATE of the connection
// window by as much: flow control never holds the server back, only the
// client's reading does.
H2O_SETTINGS_WIDE :: "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x7f\xff\xff\xff"
H2O_WINDOW_WIDE :: "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\x00\x00"

// GETs path over a raw HTTP/2 connection and reads piece octets every
// interval, by the clock: a pass of this thread that runs late reads what it
// owes, so the client keeps its rate however it is scheduled, until whole
// DATA octets arrived. The DATA octets received, whether the server closed
// before then, and when.
// The receive buffer is the system's unless receive_buffer grows it: shrunk
// after the connection advertised its window, it sometimes stalled the
// connection's TCP for seconds on a loaded host (the server's socket full,
// this one's empty).
h2o_slow_read :: proc(port: int, path: string, piece: int, interval: time.Duration, whole := H2O_FOUR, receive_buffer := 0, progress: ^int = nil) -> (data: int, cut: bool, after: time.Duration) {
	p := h2i_dial(port)
	defer h2i_close(p)

	if receive_buffer > 0 {
		_ = net.set_option(p.socket, .Receive_Buffer_Size, receive_buffer)
	}

	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_WIDE + H2O_WINDOW_WIDE) && h2i_send(p, h2i_get(1, path)))
	began := time.tick_now()
	// A hang guard, long past the slowest reader's response.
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

// A client that reads 256 KiB every half second from a server whose output
// rate is 4 MiB a second is cut once the output was measured for its 1 s
// grace (an eighth of the rate: a loaded host that runs the server slowly
// still fills the socket faster than this client empties it); the same
// response with the rule turned off for it reaches a client reading 512 KiB
// every half second whole, over more than three graces; and a server whose
// rate that client keeps (100 KiB a second) sends it whole too.
//
// The reader that is cut asks for a 64 MiB response and reads until the
// server closed: a 4 MiB response can fit whole in the sockets' buffers, as
// it did on Linux under the address sanitizer, and a server whose output
// never waits on the client has nothing to measure. The reader's receive
// buffer is 8 MiB, so that case holds here on every host. What the server
// wrote before the cut still reaches the client before the close; 90 s
// bounds a server that never cuts.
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

// SETTINGS_INITIAL_WINDOW_SIZE 0: no stream may send until the client grants
// it credit of its own.
H2O_SETTINGS_SHUT :: "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00"

// Reads at most piece octets every interval for d, or until the server
// closed, or, when upto is set, until upto DATA octets arrived; true when the
// server closed.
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

// The output rule on a connection with an opted-out response beside a normal
// one (review of plan 082). Both read slowly: the normal one keeps the rule,
// so the connection is closed, the opted-out response with it, as
// documented. With the normal one held by flow control instead (the client
// grants it no credit), no frame of a stream that keeps the rule waits on the
// Stream: the slow reading is the opted-out response's alone and the rule
// does not fire (response_timeout is what bounds a stream flow control holds).
//
// The first case reads until the connection closes or both responses
// arrived, which a rule that never fires lets happen: not for a time window.
// The normal response is 64 MiB: with 4 MiB, the rule that fired after 14 s
// on Linux found the client had read nearly all of it and the sockets held
// the rest (Linux grows a socket's buffers to megabytes), so the close came
// with both responses whole. The rule counts the time the task waited on the client, less what the
// client's reads cover; on a loaded host the task spends more of each read's
// interval running or ready to run, and less waiting, so the rule fires
// later: after 2.5 s on an idle host, after 5 to 11.7 s under the address
// sanitizer on a loaded one, and past 8 s with eight copies of the suite
// running. 60 s bounds a server that neither closes nor sends.

@(test)
h2_server_output_rate_with_an_opted_out_response_beside :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {response_min_rate = 4 << 20, response_rate_grace = time.Second, response_timeout = 30 * time.Second})

	// Both flowing: stream 1 /four-free, stream 3 /sixty-four.
	p := h2i_dial(app.port)
	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_WIDE + H2O_WINDOW_WIDE))
	assert(h2i_send(p, h2i_get(1, "/four-free")) && h2i_send(p, h2i_get(3, "/sixty-four")))
	began := time.tick_now()
	closed := h2o_read_for(p, 256 * 1024, 500 * time.Millisecond, 60 * time.Second, H2O_FOUR + H2O_SIXTY_FOUR)
	log.infof("opted out beside a normal response, both read slowly: closed %v after %v, %d octets", closed, time.tick_since(began), p.data)
	testing.expectf(t, closed && p.data < H2O_FOUR + H2O_SIXTY_FOUR, "the connection was closed with the opted-out response on it (%d octets)", p.data)
	h2i_close(p)

	// The normal one held by flow control: credit for stream 1 only.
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

// A task that holds the runtime's one worker for hold: while it runs, no other
// task on the runtime resumes, as when the host does not schedule the server.
H2O_Hog :: struct {
	task: async.Task,
	hold: time.Duration,
}

h2o_hog_resume :: proc(data: rawptr) -> async.Resume_Result {
	hog := cast(^H2O_Hog)data
	time.sleep(hog.hold)
	return .Done
}

// The server holds the client's response back by not running, not the client
// by not reading (Kestrel's starvation rule, http.Rate_Account): a client that
// reads 512 KiB a second by the clock from a server whose output rate is 256
// KiB a second, with a 2 s grace, gets the whole 4 MiB response though the
// server's one worker, which also polls its sockets, is held for 5 s in the
// middle of it. The hold is charged one tick (1 s), within the credit the
// client banked; charged whole, 5 s, it passes the grace. The client's own
// thread may stall up to some 3 s without being cut.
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
		// The response is flowing by now: the reader has taken a megabyte of
		// it (two seconds at its rate), and the server's output is held to
		// the reader's pace by the sockets. 30 s is the hang guard.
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
