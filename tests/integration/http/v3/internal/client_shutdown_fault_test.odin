package http3

import "core:fmt"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

Goaway_Fault :: enum {
	Reject,
	Wrong_ID,
	Increasing,
	Trailing,
	Decreasing,
	Graceful,
}

Goaway_Server :: struct {
	listener:       Server,
	stop:           bool,
	fault:          Goaway_Fault,
	calls, posts:   int,
	injected:       ^Live,
	client_goaway:  bool,
}

goaway_server_live :: proc(s: ^Goaway_Server, r: ^Server_Request) -> ^Live {
	for p in s.listener.peers {
		if p != nil && uintptr(r) >= uintptr(p) && uintptr(r) < uintptr(p) + size_of(Live) {
			return live_of(p)
		}
	}

	return nil
}

goaway_server_append :: proc(live: ^Live, frames: ..[]u8) {
	for f in frames {
		live.control.n += copy(live.control.data[live.control.n:], f)
	}
}

goaway_server_record :: proc(live: ^Live, id: u64) {
	live.shutdown.sent = true
	live.shutdown.sent_id = id
	live.shutdown.local_draining = true
	live.draining = true
}

goaway_frame :: proc(id: u64, buf: []u8) -> []u8 {
	n, e, _ := goaway_encode(buf, .Client, id)
	assert(e == nil)

	return buf[:n]
}

goaway_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Goaway_Server)user
	live := goaway_server_live(s, r)

	if live == nil {
		return .Failed
	}

	first := s.injected != live

	if first {
		s.calls += 1

		if r.method == "POST" {
			s.posts += 1
		}
	}

	a, b, c: [16]u8

	switch s.fault {
	case .Reject:
		if r.method == "POST" {
			if first {
				s.injected = live
				goaway_server_append(live, goaway_frame(0, a[:]))
				goaway_server_record(live, 0)
			}

			return .Pending
		}
	case .Wrong_ID, .Increasing, .Trailing:
		if first {
			s.injected = live

			switch s.fault {
			case .Wrong_ID:
				goaway_server_append(live, goaway_frame(1, a[:]))
			case .Increasing:
				goaway_server_append(live, goaway_frame(GOAWAY_SERVER_MAX, a[:]), goaway_frame(8, b[:]), goaway_frame(12, c[:]))
			case .Trailing:
				goaway_server_append(live, []u8{u8(FRAME_GOAWAY), 0x02, 0x00, 0x00})
			case .Reject, .Decreasing, .Graceful:
			}
		}

		return .Pending
	case .Decreasing:
		if first {
			s.injected = live
			goaway_server_append(live, goaway_frame(GOAWAY_SERVER_MAX, a[:]), goaway_frame(8, b[:]), goaway_frame(4, c[:]))
			goaway_server_record(live, 4)
		}

		if live.control.sent < live.control.n || goaway_control_unsent(live) {
			return .Pending
		}
	case .Graceful:
	}

	response^ = {
		status = .OK,
		body   = transmute([]u8)string("http-ok"),
	}

	return .Ready
}

goaway_control_unsent :: proc(live: ^Live) -> bool {
	for record in 0 ..< quic.buf_slots(&live.transport) {
		b := quic.buf_at(&live.transport, record)^
		if b.used && b.id == live.control.id {
			return b.sent < b.n
		}
	}

	return false
}

goaway_server_run :: proc(s: ^Goaway_Server) {
	for !sync.atomic_load(&s.stop) {
		listener_step(&s.listener)

		for c in s.listener.peers {
			p := live_of(c)

			if p != nil && p.shutdown.received {
				s.client_goaway = true
			}
		}

		thread.yield()
	}
}

goaway_lane_close :: proc(pool: ^Pool) -> (code: u64, application, closed: bool) {
	for slot in pool.slots {
		if slot.used && slot.client != nil && slot.client.transport.close_sent {
			return slot.client.transport.close_error, slot.client.transport.close_application, true
		}
	}

	return
}

goaway_lane_peer_close :: proc(pool: ^Pool) -> (code: u64, application, closed: bool) {
	for slot in pool.slots {
		if slot.used && slot.client != nil {
			if c, a, done := quic.peer_close(&slot.client.transport); done {
				return c, a, true
			}
		}
	}

	return
}

@(test)
h3_client_goaway_faults :: proc(t: ^testing.T) {

	for fault in Goaway_Fault {
		s := new(Goaway_Server)
		defer free(s)
		s.fault = fault
		store := retry_test_store(t)
		s.listener.config = {
			endpoint        = {net.IP4_Loopback, 0},
			get_certificate     = h3_test_get_certificate,
			get_certificate_user = store,
			on_request      = goaway_handler,
			on_request_user = s,
		}
		port, ok := listener_listen(&s.listener)
		assert(ok)
		worker := thread.create_and_start_with_poly_data(s, goaway_server_run)
		roots: tls.Cert_Pool
		if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		pool := new(Pool)
		endpoint := net.Endpoint{net.IP4_Loopback, port}
		request := Client_Request {
			method    = "GET",
			target    = "/health",
			authority = "synthetic.invalid",
		}

		if fault == .Reject {
			request.method = "POST"
			request.body = transmute([]u8)string("never-replay")
		}

		start := time.tick_now()
		result: Client_Result
		pool_exchange_request(
			&result,
			pool,
			endpoint,
			"synthetic.invalid",
			request,
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)
		elapsed := time.tick_since(start)
		reason := string(result.reason[:result.reason_len])
		code, application, closed := goaway_lane_close(pool)

		switch fault {
		case .Reject:
			testing.expectf(
				t,
				result.error == .Request_Rejected && result.rejected && result.sent,
				"%v: error=%v rejected=%v sent=%v reason=%s",
				fault,
				result.error,
				result.rejected,
				result.sent,
				reason,
			)
			goaway, have := result.goaway.?
			testing.expectf(t, have && goaway == 0, "%v: goaway=%v", fault, result.goaway)
			next: Client_Result
			pool_exchange_request(
				&next,
				pool,
				endpoint,
				"synthetic.invalid",
				{method = "GET", target = "/health", authority = "synthetic.invalid"},
				roots.roots[:roots.count],
				time.time_add(time.now(), E2E_EXCHANGE_WAIT),
			)
			testing.expectf(
				t,
				next.error == .None && string(next.body[:next.body_len]) == "http-ok",
				"%v: next error=%v status=%d",
				fault,
				next.error,
				next.status,
			)
			testing.expectf(t, s.posts == 1, "%v: the POST reached the server %d times", fault, s.posts)
			testing.expect_value(t, s.listener.admitted, 2)
		case .Wrong_ID, .Increasing, .Trailing:
			want := u64(0x106) if fault == .Trailing else u64(0x108)
			testing.expectf(t, result.error == .Protocol, "%v: error=%v reason=%s", fault, result.error, reason)
			testing.expectf(
				t,
				closed && application && code == want,
				"%v: closed=%v application=%v code=0x%x, want 0x%x",
				fault,
				closed,
				application,
				code,
				want,
			)
		case .Decreasing:
			goaway, have := result.goaway.?
			testing.expectf(
				t,
				result.error == .None && result.status == .OK && have && goaway == 4,
				"%v: error=%v status=%d goaway=%v reason=%s",
				fault,
				result.error,
				result.status,
				result.goaway,
				reason,
			)
		case .Graceful:
			testing.expectf(t, result.error == .None && result.status == .OK, "%v: error=%v", fault, result.error)
			pool_drain(pool)
			deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

			peer_code: u64
			peer_application, peer_closed: bool

			for pool_pending(pool) && time.diff(time.now(), deadline) > 0 {
				if c, a, done := goaway_lane_peer_close(pool); done {
					peer_code, peer_application, peer_closed = c, a, done
				}

				_ = pool_maintain(pool, deadline)

				if c, a, done := goaway_lane_close(pool); done {
					code, application, closed = c, a, done
				}

				if c, a, done := goaway_lane_peer_close(pool); done {
					peer_code, peer_application, peer_closed = c, a, done
				}
			}

			testing.expectf(t, !pool_pending(pool), "%v: the pool did not drain", fault)
			lane_state: string
			for slot in pool.slots {
				if slot.used && slot.client != nil {
					c := slot.client
					lane_state = fmt.tprintf("dead=%v phase=%v close_started=%v err=%v reason=%s", c.dead, c.transport.phase, c.shutdown.close_started, c.err, string(c.reason_buf[:c.reason_len]))
				}
			}
			testing.expectf(
				t,
				closed && application && code == 0x100 || peer_closed && peer_application && peer_code == 0x100,
				"%v: sent closed=%v application=%v code=0x%x, received closed=%v application=%v code=0x%x; lane %s",
				fault,
				closed,
				application,
				code,
				peer_closed,
				peer_application,
				peer_code,
				lane_state,
			)
			for until := time.tick_now(); !sync.atomic_load(&s.client_goaway) && time.tick_since(until) < E2E_EXCHANGE_WAIT; {
				time.sleep(time.Millisecond)
			}

			testing.expectf(t, sync.atomic_load(&s.client_goaway), "%v: the server never read the client's GOAWAY", fault)
		}

		testing.expectf(t, elapsed < E2E_PROMPT, "%v: took %v", fault, elapsed)
		pool_close(pool)
		free(pool)
		tls.cert_pool_destroy(&roots)
		sync.atomic_store(&s.stop, true)
		thread.join(worker)
		thread.destroy(worker)
		listener_close(&s.listener)
		tls.certificate_destroy(store)
	}
}
