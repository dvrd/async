package async_e2e

// The unified client sends a request once more when the server cannot have
// processed it (client_retry): an idempotent request on a reused HTTP/1.1
// connection that the server closed before answering (RFC 9112 section
// 9.3.1), and a request HTTP/2 refused (RFC 9113 section 8.7). Raw peers on a
// thread play the server.

import "core:fmt"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

// An HTTP/1.1 server that answers each request "ok" with keep-alive, except
// request drop_at of its first connection (counted from one), which it reads
// and then closes the connection on without an answer.
UR_H1_Peer :: struct {
	listener:    net.TCP_Socket,
	worker:      ^thread.Thread,
	drop_at:     int,
	stop:        bool,
	connections: int,
	requests:    int,
}

ur_h1_start :: proc(p: ^UR_H1_Peer, drop_at: int) -> int {
	listener, port := loopback_listener()
	p.listener, p.drop_at = listener, drop_at
	p.worker = thread.create_and_start_with_poly_data(p, proc(p: ^UR_H1_Peer) {
		for {
			conn, _, accepted := e2e_accept_tcp(p.listener)
			if accepted != nil || sync.atomic_load(&p.stop) {
				if accepted == nil {
					net.close(conn)
				}
				return
			}
			sync.atomic_add(&p.connections, 1)
			ur_h1_serve(p, conn, sync.atomic_load(&p.connections) == 1)
			e2e_close_tcp(conn)
		}
	})

	return port
}

ur_h1_serve :: proc(p: ^UR_H1_Peer, conn: net.TCP_Socket, first: bool) {
	_ = net.set_option(conn, .Receive_Timeout, 10 * time.Second)
	input: [4096]u8
	have := 0
	served := 0
	for {
		end := strings.index(string(input[:have]), "\r\n\r\n")
		if end < 0 {
			if have == len(input) {
				return
			}
			n, error := net.recv_tcp(conn, input[have:])
			if error != nil || n <= 0 {
				return
			}
			have += n
			continue
		}
		// The requests carry no body the peer answers; a POST's is dropped
		// with its connection.
		served += 1
		sync.atomic_add(&p.requests, 1)
		if first && served == p.drop_at {
			return
		}
		answer := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
		if _, error := net.send_tcp(conn, transmute([]u8)answer); error != nil {
			return
		}
		rest := have - (end + 4)
		copy(input[:], input[end + 4:have])
		have = rest
	}
}

ur_h1_stop :: proc(p: ^UR_H1_Peer, port: int) {
	sync.atomic_store(&p.stop, true)
	// Wakes the blocked accept.
	if conn, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port}); error == nil {
		net.close(conn)
	}
	thread.join(p.worker)
	thread.destroy(p.worker)
	net.close(p.listener)
}

// One run of two requests on one HTTP/1.1 client: the first, a GET, is
// answered; the second goes out on the same connection once the first is
// done, and the peer drops the connection on request drop_at.
ur_h1_run :: proc(t: ^testing.T, second: async.HTTP_Method, body: []u8, drop_at: int) -> (jobs: [2]UC_Job, connections, requests: int) {
	r: async.Runtime
	us_runtime(&r)
	peer := new(UR_H1_Peer)
	defer free(peer)
	port := ur_h1_start(peer, drop_at)
	configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = port}, protocols = {.HTTP1}}}
	jobs = {
		{client = 0, method = .GET, path = "/first", timeout = 5 * time.Second},
		{client = 0, method = second, path = "/second", body = body, timeout = 5 * time.Second, after = 1},
	}
	run := UC_Runner {
		port      = port,
		configs   = configs[:],
		jobs      = jobs[:],
		cleartext = true,
		gap       = 50 * time.Millisecond,
	}
	uc_run(t, &run, &r)
	ur_h1_stop(peer, port)
	end_runtime(t, &r)
	connections = sync.atomic_load(&peer.connections)
	requests = sync.atomic_load(&peer.requests)
	for &j in jobs {
		delete(j.received)
		j.received = nil
	}

	return
}

// The server closes the reused connection as the second GET reaches it: the
// client sends the GET once more on a new connection, which answers it.
@(test)
client_retries_an_idempotent_request_on_a_reused_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	jobs, connections, requests := ur_h1_run(t, .GET, nil, 2)
	testing.expectf(t, jobs[0].error == nil && jobs[0].status == 200, "the first request: %v %d", jobs[0].error, jobs[0].status)
	testing.expectf(t, jobs[1].error == nil && jobs[1].status == 200, "the retried request: %v %d (%v)", jobs[1].error, jobs[1].status, jobs[1].failure)
	testing.expect_value(t, connections, 2)
	testing.expect_value(t, requests, 3)
}

// The same race for a POST with a body: not idempotent, so the failure is
// the caller's and nothing is sent again.
@(test)
client_does_not_retry_a_post :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	jobs, connections, requests := ur_h1_run(t, .POST, transmute([]u8)string("abc"), 2)
	testing.expectf(t, jobs[0].error == nil && jobs[0].status == 200, "the first request: %v %d", jobs[0].error, jobs[0].status)
	testing.expectf(t, jobs[1].error != nil, "the POST failed: %v %d", jobs[1].error, jobs[1].status)
	testing.expect_value(t, connections, 1)
	testing.expect_value(t, requests, 2)
}

// A fresh connection closed before its first answer is not the keep-alive
// race: the first GET fails and is not sent again. The second, begun after
// it, goes out on a new connection as a request of its own.
@(test)
client_does_not_retry_on_a_fresh_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	jobs, connections, requests := ur_h1_run(t, .GET, nil, 1)
	testing.expectf(t, jobs[0].error != nil, "the first request failed: %v %d", jobs[0].error, jobs[0].status)
	testing.expectf(t, jobs[1].error == nil && jobs[1].status == 200, "the second request: %v %d", jobs[1].error, jobs[1].status)
	testing.expect_value(t, connections, 2)
	testing.expect_value(t, requests, 2)
}

// An HTTP/2 server that refuses (REFUSED_STREAM) the first request it sees
// and answers 200 to every other. It refuses the first only once that
// request has ended (END_STREAM on its HEADERS or on a DATA frame), so a
// body the client sent is on the wire, and counted as written by the client,
// before the refusal reaches it: a refusal that overtook the body would be
// retried, rightly, and a test of the body case would see two requests.
UR_H2_Peer :: struct {
	listener: net.TCP_Socket,
	worker:   ^thread.Thread,
	requests: int,
	refused:  int,
	// The status the server sends on the first request before it refuses it;
	// zero refuses it without an answer.
	answer_first: int,
	// Every request is refused, not only the first.
	refuse_all: bool,
}

ur_h2_serve :: proc(p: ^UR_H2_Peer) {
	conn, _, accepted := e2e_accept_tcp(p.listener)
	if accepted != nil {
		return
	}
	defer e2e_close_tcp(conn)
	_ = net.set_option(conn, .Receive_Timeout, 10 * time.Second)
	h2c_script_send(conn, 4, 0, 0, nil)
	input: [65536]u8
	have := 0
	PREFACE :: 24
	skipped := false
	// The first request's stream, refused once it ends.
	first: u32
	for {
		n, error := net.recv_tcp(conn, input[have:])
		if error != nil || n <= 0 {
			return
		}
		have += n
		at := 0
		if !skipped {
			if have < PREFACE {
				continue
			}
			at, skipped = PREFACE, true
		}
		for at + 9 <= have {
			length := int(input[at]) << 16 | int(input[at + 1]) << 8 | int(input[at + 2])
			if at + 9 + length > have {
				break
			}
			kind, flags := input[at + 3], input[at + 4]
			stream := (u32(input[at + 5]) & 0x7f) << 24 | u32(input[at + 6]) << 16 | u32(input[at + 7]) << 8 | u32(input[at + 8])
			at += 9 + length
			switch kind {
			case 4:
				if flags & 1 == 0 {
					h2c_script_send(conn, 4, 1, 0, nil)
				}
			case 1:
				count := sync.atomic_add(&p.requests, 1) + 1
				if count == 1 || p.refuse_all {
					// Refused once the request ends: here, or on the DATA
					// frame that ends it.
					first = stream
					if flags & 1 != 0 {
						ur_h2_refuse(p, conn, stream)
					}
				} else {
					h2c_script_status(conn, stream, 200, true)
				}
			case 0:
				if stream == first && flags & 1 != 0 {
					ur_h2_refuse(p, conn, stream)
				}
			}
		}
		copy(input[:], input[at:have])
		have -= at
	}
}

// REFUSED_STREAM (0x7): not processed.
ur_h2_refuse :: proc(p: ^UR_H2_Peer, conn: net.TCP_Socket, stream: u32) {
	code := [4]u8{0, 0, 0, 7}
	if p.answer_first != 0 {
		h2c_script_status(conn, stream, p.answer_first, false)
	}
	h2c_script_send(conn, 3, 0, stream, code[:])
	sync.atomic_add(&p.refused, 1)
}

ur_h2_run :: proc(t: ^testing.T, method: async.HTTP_Method, body: []u8, answer_first := 0, headers: []async.HTTP_Header = nil, unbounded := false, refuse_all := false) -> (job: UC_Job, requests: int) {
	r: async.Runtime
	us_runtime(&r)
	peer := new(UR_H2_Peer)
	defer free(peer)
	peer.answer_first = answer_first
	peer.refuse_all = refuse_all
	listener, port := loopback_listener()
	peer.listener = listener
	peer.worker = thread.create_and_start_with_poly_data(peer, ur_h2_serve)
	configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = port}, protocols = {.HTTP2}}}
	jobs := [?]UC_Job{{client = 0, method = method, path = "/refused", body = body, headers = headers, unbounded = unbounded, timeout = 5 * time.Second}}
	run := UC_Runner {
		port      = port,
		configs   = configs[:],
		jobs      = jobs[:],
		cleartext = true,
	}
	uc_run(t, &run, &r)
	end_runtime(t, &r)
	thread.join(peer.worker)
	thread.destroy(peer.worker)
	net.close(listener)
	job = jobs[0]
	delete(job.received)
	job.received = nil

	return job, sync.atomic_load(&peer.requests)
}

// HTTP/2 refuses the request with REFUSED_STREAM: not processed, so even a
// POST whose caller has pushed no body yet (here, none) is sent once more,
// and the second stream is answered.
@(test)
client_retries_a_refused_http2_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	job, requests := ur_h2_run(t, .POST, nil)
	testing.expectf(t, job.error == nil && job.status == 200, "the retried request: %v %d (%v)", job.error, job.status, job.failure)
	testing.expect_value(t, requests, 2)
}

// A server that answers and then refuses did process the request: a response
// head makes REFUSED_STREAM no proof that it did not (RFC 9113 section 8.7),
// so even a request with no body is not sent again, and its caller sees the
// reset.
@(test)
client_does_not_retry_a_request_refused_after_its_head :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	job, requests := ur_h2_run(t, .POST, nil, 200)
	testing.expectf(t, job.error != nil, "the refusal after the head: %v %d", job.error, job.status)
	testing.expectf(t, job.error == .Peer_Reset, "the error: %v (%v)", job.error, job.failure)
	testing.expect_value(t, requests, 1)
}

// The same with an interim head: a 103 is an answer too.
@(test)
client_does_not_retry_a_request_refused_after_an_interim_head :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	job, requests := ur_h2_run(t, .GET, nil, 103)
	testing.expectf(t, job.error != nil, "the refusal after the interim head: %v %d", job.error, job.status)
	testing.expect_value(t, requests, 1)
}

// A request whose field section is over the client's header_fields cannot be
// sent on any connection: it fails at once as the caller's request, as over
// HTTP/1.1 and HTTP/3, and does not wait for a connection with room (with no
// deadline, forever). No request reaches the server.
@(test)
client_fails_an_http2_request_with_too_many_fields_at_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	headers := make([]async.HTTP_Header, 129)
	defer delete(headers)
	for i in 0 ..< len(headers) {
		headers[i] = {strings.clone(fmt.tprintf("x-f%d", i)), "v"}
	}
	defer for header in headers {
		delete(header.name)
	}
	job, requests := ur_h2_run(t, .GET, nil, 0, headers, true)
	testing.expectf(t, job.error == async.General_Error.Invalid_Config, "the request: %v %d (%v)", job.error, job.status, job.failure)
	testing.expectf(t, job.failure == async.HTTP_Error.Header_Limit, "the reason: %v", job.failure)
	testing.expect_value(t, requests, 0)
}

// A refused request whose caller already pushed body octets cannot be pushed
// again: the refusal is the caller's, not processed, and sent once.
@(test)
client_does_not_retry_a_refused_request_with_a_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	job, requests := ur_h2_run(t, .POST, transmute([]u8)string("abc"))
	testing.expectf(t, job.error == .Peer_Reset, "the refusal: %v %d", job.error, job.status)
	testing.expect_value(t, requests, 1)
}

// An HTTP/2 server whose first connection takes two streams, answers the
// first, then sends GOAWAY naming it as the last processed and closes: the
// second was not processed. Later connections answer every stream 200.
UR_H2_Goaway_Peer :: struct {
	listener:    net.TCP_Socket,
	worker:      ^thread.Thread,
	stop:        bool,
	connections: int,
	requests:    int,
}

ur_h2_goaway_serve :: proc(p: ^UR_H2_Goaway_Peer, conn: net.TCP_Socket, first: bool) {
	_ = net.set_option(conn, .Receive_Timeout, 10 * time.Second)
	h2c_script_send(conn, 4, 0, 0, nil)
	input: [65536]u8
	have := 0
	PREFACE :: 24
	skipped := false
	streams: [2]u32
	seen := 0
	for {
		n, error := net.recv_tcp(conn, input[have:])
		if error != nil || n <= 0 {
			return
		}
		have += n
		at := 0
		if !skipped {
			if have < PREFACE {
				continue
			}
			at, skipped = PREFACE, true
		}
		for at + 9 <= have {
			length := int(input[at]) << 16 | int(input[at + 1]) << 8 | int(input[at + 2])
			if at + 9 + length > have {
				break
			}
			kind, flags := input[at + 3], input[at + 4]
			stream := (u32(input[at + 5]) & 0x7f) << 24 | u32(input[at + 6]) << 16 | u32(input[at + 7]) << 8 | u32(input[at + 8])
			at += 9 + length
			switch kind {
			case 4:
				if flags & 1 == 0 {
					h2c_script_send(conn, 4, 1, 0, nil)
				}
			case 1:
				sync.atomic_add(&p.requests, 1)
				if !first {
					h2c_script_status(conn, stream, 200, true)
					continue
				}
				streams[seen] = stream
				seen += 1
				if seen == 2 {
					low := min(streams[0], streams[1])
					h2c_script_status(conn, low, 200, true)
					goaway := [8]u8{u8(low >> 24), u8(low >> 16), u8(low >> 8), u8(low), 0, 0, 0, 0}
					h2c_script_send(conn, 7, 0, 0, goaway[:])
					return
				}
			}
		}
		copy(input[:], input[at:have])
		have -= at
	}
}

// RFC 9113 section 8.7: a request on a stream above the GOAWAY's last stream
// identifier was not processed and is safe to send again. Two POSTs without
// a body share the first connection; the server answers the lower stream and
// leaves the other past its GOAWAY. The client sends that one once more on a
// new connection, and both succeed; the answered one is not sent again.
@(test)
client_retries_a_request_left_past_a_goaway :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	peer := new(UR_H2_Goaway_Peer)
	defer free(peer)
	listener, port := loopback_listener()
	peer.listener = listener
	peer.worker = thread.create_and_start_with_poly_data(peer, proc(p: ^UR_H2_Goaway_Peer) {
		for {
			conn, _, accepted := e2e_accept_tcp(p.listener)
			if accepted != nil || sync.atomic_load(&p.stop) {
				if accepted == nil {
					net.close(conn)
				}
				return
			}
			first := sync.atomic_add(&p.connections, 1) == 0
			ur_h2_goaway_serve(p, conn, first)
			e2e_close_tcp(conn)
		}
	})
	configs := [?]async.Client_Config{{dial = {host = "127.0.0.1", port = port}, protocols = {.HTTP2}}}
	jobs := [?]UC_Job {
		{client = 0, method = .POST, path = "/a", timeout = 5 * time.Second},
		{client = 0, method = .POST, path = "/b", timeout = 5 * time.Second},
	}
	run := UC_Runner {
		port      = port,
		configs   = configs[:],
		jobs      = jobs[:],
		cleartext = true,
	}
	uc_run(t, &run, &r)
	end_runtime(t, &r)
	sync.atomic_store(&peer.stop, true)
	if conn, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port}); error == nil {
		net.close(conn)
	}
	thread.join(peer.worker)
	thread.destroy(peer.worker)
	net.close(listener)

	for &job, i in jobs {
		testing.expectf(t, job.error == nil && job.status == 200, "request %d: %v %d (%v)", i, job.error, job.status, job.failure)
		delete(job.received)
	}
	testing.expect_value(t, sync.atomic_load(&peer.connections), 2)
	testing.expect_value(t, sync.atomic_load(&peer.requests), 3)
}

// client_exchange_peer_code and client_exchange_not_processed over HTTP/2: a
// server that refuses the request again after the client's one retry leaves
// the second REFUSED_STREAM (code 7) as the failure, and the request was not
// processed.
@(test)
client_reports_a_refused_http2_request_as_not_processed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	job, requests := ur_h2_run(t, .GET, nil, refuse_all = true)
	testing.expect_value(t, job.error, async.Error(.Peer_Reset))
	testing.expect_value(t, job.peer_code, u64(7))
	testing.expect(t, job.not_processed, "a request refused twice was not processed")
	testing.expect_value(t, requests, 2)
}

// A refusal after the response head says its code, and no longer promises
// that the request was not processed.
@(test)
client_reports_the_peer_code_of_a_reset_after_the_head :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	job, _ := ur_h2_run(t, .POST, nil, 200)
	testing.expect_value(t, job.error, async.Error(.Peer_Reset))
	testing.expect_value(t, job.peer_code, u64(7))
	testing.expect(t, !job.not_processed, "an answered request was processed")
}

// An exchange the server answered has no peer code and was processed.
@(test)
client_reports_no_peer_code_for_an_answered_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	job, _ := ur_h2_run(t, .GET, nil)
	testing.expect_value(t, job.error, nil)
	testing.expect_value(t, job.status, 200)
	testing.expect_value(t, job.peer_code, u64(0))
	testing.expect(t, !job.not_processed, "an answered request was processed")
}
