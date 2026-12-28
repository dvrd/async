#+build linux
package async

import "core:net"
import "core:testing"
import "core:time"
import "http"
import rt "runtime"

Confirmed_Clocks :: struct {
	clock:  Runtime,
	tls:    Stream_TLS,
	stream: Stream,
	h1:     H1_Server,
	h2:     H2_Driver,
	ws:     WS_Session,
}

confirmed_clocks_second :: proc(k: ^Confirmed_Clocks) -> (h1, h2, ws: bool) {
	_ = h1_transfer_wait(&k.h1, &k.h1._write, h1_transfer_rate(&k.h1, 0))
	k.clock.started._nsec -= i64(time.Second)
	h1_transfer_resume(&k.h1, &k.h1._write)
	h1 = h1_write_refused(&k.h1, .Pending) == .Pending
	h2_driver_write_stall(&k.h2)
	h2_driver_output_rate(&k.h2)
	ws_check_deadlines(&k.ws)

	return h1, !k.h2.peer_gone, k.ws._phase == .Open
}

@(test)
no_write_limit_cuts_a_client_whose_machine_confirms_octets :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	p := new(Confirmed_Pair)
	defer free(p)
	confirmed_pair_open(t, p)
	defer confirmed_pair_close(t, p)
	k := new(Confirmed_Clocks)
	defer free(k)
	assert(init(&k.clock, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer assert(destroy(&k.clock) == nil)
	k.tls.write_started = true
	k.stream = {kind = .TLS_Server, _tls = &k.tls, _socket = p.conn.socket, _sent = p.sent}
	queued := confirmed_pair_settle(t, p)
	yes := proc(_: rawptr) -> bool { return true }

	k.h1._self, k.h1._runtime, k.h1._stream = &k.h1, &k.clock, &k.stream
	limit := 1500 * time.Millisecond
	k.h1._config.write_timeout, k.h1._config.min_transfer_rate = limit, 500
	h1_write_begin(&k.h1)
	k.h2.runtime, k.h2.engine_ready, k.h2.stream = &k.clock, true, &k.stream
	k.h2.close_timeout, k.h2.output_rate, k.h2.output_grace = limit, 500, limit
	k.h2.output_blocked, k.h2.hooks.busy, k.h2.hooks.rated = true, yes, yes
	http.rate_begin(&k.h2.output, k.h2.output_rate, k.h2.output_grace)
	k.ws._self, k.ws._runtime, k.ws._transport, k.ws._phase = &k.ws, &k.clock, .Stream, .Open
	k.ws._tunnel = H1_Upgrade{stream = &k.stream}
	k.ws._ops.abort = proc(_: ^WS_Session) {}
	k.ws._config.write_timeout = limit
	k.ws._write_deadline = deadline_after(&k.clock, limit)
	ws_write_refused(&k.ws)

	piece: [4096]u8
	seconds := 0
	for queued > 0 && seconds < 10 {
		for before := queued; queued == before; {
			n, failed := net.recv_tcp(p.client, piece[:])
			assert(failed == nil && n > 0)
			unconfirmed, error := rt.unconfirmed(p.conn.socket)
			assert(error == nil)
			queued = unconfirmed
		}
		seconds += 1
		h1, h2, ws := confirmed_clocks_second(k)
		testing.expectf(t, h1 && h2 && ws, "cut in second %d: HTTP/1.1 %v, HTTP/2 %v, WebSocket %v", seconds, !h1, !h2, !ws)
	}
	testing.expectf(t, seconds >= 3, "the client confirmed everything in %d steps", seconds)

	confirmed_pair_settle(t, p)
	last := [3]int{}
	for second in 1 ..= 10 {
		h1, h2, ws := confirmed_clocks_second(k)
		for goes_on, i in ([3]bool{h1, h2, ws}) {
			if goes_on do last[i] = second
		}
	}
	for name, i in ([3]string{"HTTP/1.1", "HTTP/2", "a WebSocket"}) {
		testing.expectf(t, last[i] >= 1 && last[i] <= 3, "%s went on for %d s", name, last[i])
	}
}
