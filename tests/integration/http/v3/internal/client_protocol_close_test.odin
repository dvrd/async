package http3

// The HTTP/3 client tells the server about a connection error it finds in
// the server's input (RFC 9114 section 8): it closes the QUIC connection with
// the error's code, as the server's live_die tells a client, and does not
// leave the server to find the connection gone at its idle timeout. The
// server is this package's listener; its request handler, on the listener's
// thread, appends a frame to the connection's control stream that the
// listener itself never writes.
//
// data_on_control, second_settings: a DATA frame, or a second SETTINGS frame,
// on the control stream is H3_FRAME_UNEXPECTED (RFC 9114 sections 7.2.1 and
// 7.2.4).

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

Control_Fault :: enum {
	Data_On_Control,
	Second_Settings,
}

Control_Fault_Server :: struct {
	using goaway:     Goaway_Server,
	control_fault:    Control_Fault,
	// The CONNECTION_CLOSE the server took from the client.
	peer_code:        u64,
	peer_application: bool,
	peer_closed:      bool,
}

control_fault_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Control_Fault_Server)user
	live := goaway_server_live(&s.goaway, r)

	if live == nil {
		return .Failed
	}

	if s.injected != live {
		s.injected = live

		switch s.control_fault {
		case .Data_On_Control:
			goaway_server_append(live, []u8{u8(FRAME_DATA), 0x00})
		case .Second_Settings:
			goaway_server_append(live, []u8{u8(FRAME_SETTINGS), 0x00})
		}
	}

	// Never answered: the client ends the connection first.
	return .Pending
}

control_fault_server_run :: proc(s: ^Control_Fault_Server) {
	for !sync.atomic_load(&s.stop) {
		listener_step(&s.listener)

		for p in s.listener.peers {
			if p == nil || sync.atomic_load(&s.peer_closed) {
				continue
			}

			if code, application, closed := quic.peer_close(&p.transport); closed {
				s.peer_code = code
				s.peer_application = application
				sync.atomic_store(&s.peer_closed, true)
			}
		}

		thread.yield()
	}
}

@(test)
h3_client_closes_the_connection_on_a_control_stream_error :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)

	for fault in Control_Fault {
		s := new(Control_Fault_Server)
		defer free(s)
		s.control_fault = fault
		store := retry_test_store(t)
		s.listener.config = {
			endpoint             = {net.IP4_Loopback, 0},
			get_certificate      = h3_test_get_certificate,
			get_certificate_user = store,
			on_request           = control_fault_handler,
			on_request_user      = s,
		}
		port, ok := listener_listen(&s.listener)
		assert(ok)
		worker := thread.create_and_start_with_poly_data(s, control_fault_server_run)
		roots: tls.Cert_Pool
		if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		pool := new(Pool)
		result := pool_exchange_request(
			pool,
			{net.IP4_Loopback, port},
			"synthetic.invalid",
			{method = "GET", target = "/health", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), 5 * time.Second),
		)
		reason := string(result.reason[:result.reason_len])
		code, application, closed := goaway_lane_close(pool)
		want := u64(Error_Code.H3_Frame_Unexpected)
		testing.expectf(t, result.error == .Protocol, "%v: error=%v reason=%s", fault, result.error, reason)
		testing.expectf(
			t,
			closed && application && code == want,
			"%v: the client closed=%v application=%v code=0x%x, want 0x%x",
			fault,
			closed,
			application,
			code,
			want,
		)

		// The server reads the close well before any idle timeout.
		for deadline := time.tick_now(); !sync.atomic_load(&s.peer_closed) && time.tick_since(deadline) < 2 * time.Second; {
			time.sleep(5 * time.Millisecond)
		}
		testing.expectf(
			t,
			sync.atomic_load(&s.peer_closed) && s.peer_application && s.peer_code == want,
			"%v: the server saw closed=%v application=%v code=0x%x",
			fault,
			sync.atomic_load(&s.peer_closed),
			s.peer_application,
			s.peer_code,
		)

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
