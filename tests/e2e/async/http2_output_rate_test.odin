package async_e2e

// The HTTP/2 server's output rule (plan 082, audit 080 finding F5): once
// measured for response_rate_grace, the connection's output must average
// response_min_rate while the server has frames queued and the Stream takes
// none. The rule is the connection's: a stream is never reset for another's
// octets, and a connection whose open streams all turned the rule off
// (h2_response_min_rate), or are tunnels, is not measured.

import "core:log"
import "core:net"
import "core:testing"
import "core:time"
import async "shared:async"

// /four and /four-free answer this many octets.
H2O_FOUR :: 4 * 1024 * 1024

// SETTINGS_INITIAL_WINDOW_SIZE 2^31-1, and a WINDOW_UPDATE of the connection
// window by as much: flow control never holds the server back, only the
// client's reading does.
H2O_SETTINGS_WIDE :: "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x7f\xff\xff\xff"
H2O_WINDOW_WIDE :: "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\x00\x00"

// GETs path over a raw HTTP/2 connection with a 32 KiB receive buffer and
// reads at most piece octets every interval, in bursts: the DATA octets
// received, whether the server closed before the response ended, and when.
h2o_slow_read :: proc(port: int, path: string, piece: int, interval: time.Duration) -> (data: int, cut: bool, after: time.Duration) {
	p := h2i_dial(port)
	defer h2i_close(p)
	_ = net.set_option(p.socket, .Receive_Buffer_Size, 32 * 1024)
	assert(h2i_send(p, H2I_PREFACE + H2O_SETTINGS_WIDE + H2O_WINDOW_WIDE) && h2i_send(p, h2i_get(1, path)))
	began := time.tick_now()
	// Long enough to see the end after the machine stalled for a while.
	for time.tick_since(began) < 60 * time.Second {
		for burst := 0; burst < piece; {
			n := h2i_pump(p)
			if p.data >= H2O_FOUR {
				return p.data, false, time.tick_since(began)
			}
			if p.eof {
				return p.data, true, time.tick_since(began)
			}
			if n == 0 {
				break
			}
			burst += n
		}
		time.sleep(interval)
	}
	return p.data, false, time.tick_since(began)
}

// A client that reads 256 KiB every half second from a server whose output
// rate is 4 MiB a second is cut once the output was measured for its 1 s
// grace; the same response with the rule turned off for it reaches a client
// reading 512 KiB every half second whole, over more than three graces; and a
// server whose rate that client keeps (100 KiB a second) sends it whole too.
@(test)
h2_server_output_rate_cuts_a_slow_reader :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	h2e_runtime(&r)
	app: H2E_App
	h2e_app_start(&app, &r, {response_min_rate = 4 << 20, response_rate_grace = time.Second})

	data, cut, after := h2o_slow_read(app.port, "/four", 256 * 1024, 500 * time.Millisecond)
	log.infof("a slow reader: %d octets, cut %v, after %v", data, cut, after)
	testing.expectf(t, cut && data < H2O_FOUR, "the slow reader's connection was closed (%d octets after %v)", data, after)
	data, cut, after = h2o_slow_read(app.port, "/four-free", 512 * 1024, 500 * time.Millisecond)
	log.infof("a slow reader of a response with the rule off: %d octets, cut %v, after %v", data, cut, after)
	testing.expectf(t, !cut && data == H2O_FOUR && after > 3 * time.Second, "the response with the rule off arrived whole (%d octets after %v)", data, after)
	h2e_app_stop(t, &app)
	testing.expect_value(t, app.failures[0].error.kind, async.Error_Kind.Timeout)

	steady: H2E_App
	h2e_app_start(&steady, &r, {response_min_rate = 100 * 1024, response_rate_grace = time.Second})
	data, cut, after = h2o_slow_read(steady.port, "/four", 512 * 1024, 500 * time.Millisecond)
	log.infof("a steady reader above the rate: %d octets, cut %v, after %v", data, cut, after)
	testing.expectf(t, !cut && data == H2O_FOUR, "the steady reader got the whole response (%d octets after %v)", data, after)
	h2e_app_stop(t, &steady)
	end_runtime(t, &r)
}
