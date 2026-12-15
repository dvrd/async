package async

// Codecs and the unified server's coding limit over real sockets: a client's
// response decoder driven from inside a handler, and an offloaded encode that
// outlives its request.

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import http "http"

CODING_WIDE_BROTLI :: #load("../tests/testdata/compress/brotli/text.q5.w24.br")
CODING_WIDE_TEXT :: #load("../tests/testdata/compress/brotli/text.bin", string)

// An HTTP/1.1 exchange a handler drives on its own connection task, and what
// it saw. One request at a time.
Coding_Fetch :: struct {
	origin:   int,
	began:    bool,
	socket:   Socket,
	stream:   Stream,
	x:        H1_Exchange,
	request:  http.Request,
	step:     enum {
		Finish,
		Head,
		Body,
		Done,
	},
	// What the exchange saw, and the most places the server's coding limit
	// held while it ran.
	error:    Error,
	coding:   Coding,
	failure:  Coding_Decode_Error,
	received: [8192]u8,
	n:        int,
	counted:  int,
}

coding_fetch: Coding_Fetch

// Fetches the origin's response from inside the handler: the exchange runs on
// the server connection's task, so its decoder is created within
// server_handler_run, where coding_server_limit is the server's.
coding_fetch_handler :: proc(r: ^Server_Request, w: ^Server_Response, user: rawptr) -> Resume_Result {
	f := &coding_fetch
	if request_closed(r) {
		return .Done
	}
	via := r._via.(Server_H1)
	task := h1_server_task(via.connection)
	if !f.began {
		f.began = true
		socket, dialed := net.dial_tcp(net.Endpoint{net.IP4_Loopback, f.origin})
		assert(dialed == nil)
		adopted: Runtime_Error
		f.socket, adopted = adopt(r._server._runtime, task, socket)
		assert(adopted == nil)
		f.request = {
			method = .GET,
			url    = "http://example.test/wide",
		}
		assert(accept_tcp(&f.stream, task, f.socket, {}) == nil)
		assert(h1_exchange_begin(&f.x, task, &f.stream, &f.request, 0, {decode = {.Brotli}}) == nil)
	} else if error := stream_drive(&f.stream); error != nil && f.error == nil {
		f.error, f.step = error, .Done
	}
	for f.step != .Done {
		f.counted = max(f.counted, coding_limit_active(request_coding_limit(r)))
		error: Error
		switch f.step {
		case .Finish:
			if error = h1_exchange_finish(&f.x, nil); error == nil {
				f.step = .Head
				continue
			}
		case .Head:
			response: H1_Response
			if response, error = h1_exchange_head(&f.x); error == nil {
				f.coding = response.coding
				f.step = .Body
				continue
			}
		case .Body:
			n: int
			n, error = h1_exchange_read(&f.x, f.received[f.n:])
			if error == nil {
				f.n += n
				continue
			}
			if error == .EOF {
				f.step = .Done
				continue
			}
		case .Done:
		}
		if error != .Pending {
			f.error, f.step = error, .Done
			break
		}
		wait := h1_exchange_wait(&f.x)
		if wait == .Pending {
			return .Waiting
		}
		if wait != nil {
			f.error, f.step = wait, .Done
		}
	}
	f.failure = f.x._decode_failure
	_ = stream_close(&f.stream, {})
	stream_destroy(&f.stream)
	h1_exchange_destroy(&f.x)
	_ = response_text(w, 200, "fetched")

	return .Done
}

// Answers one request with the 24-bit Brotli body, then reads until the
// client closes.
coding_origin_serve :: proc(listener: net.TCP_Socket) {
	peer, _, accepted := net.accept_tcp(listener)
	if accepted != nil {
		return
	}
	defer net.close(peer)
	_ = net.set_option(peer, .Receive_Timeout, 10 * time.Second)
	buffer: [2048]u8
	got := 0
	for got < len(buffer) {
		n, error := net.recv_tcp(peer, buffer[got:])
		if error != nil || n <= 0 {
			return
		}
		got += n
		if got >= 4 && string(buffer[got - 4:got]) == "\r\n\r\n" {
			break
		}
	}
	head := "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: "
	length: [16]u8
	digits := len(CODING_WIDE_BROTLI)
	at := len(length)
	for {
		at -= 1
		length[at] = u8('0' + digits % 10)
		digits /= 10
		if digits == 0 {
			break
		}
	}
	_, _ = net.send_tcp(peer, transmute([]u8)head)
	_, _ = net.send_tcp(peer, length[at:])
	_, _ = net.send_tcp(peer, transmute([]u8)string("\r\n\r\n"))
	_, _ = net.send_tcp(peer, CODING_WIDE_BROTLI)
	for {
		n, error := net.recv_tcp(peer, buffer[:])
		if error != nil || n <= 0 {
			return
		}
	}
}

// Sends one GET to the server at port and returns what came back.
coding_get :: proc(port: int, out: []u8) -> string {
	client, dialed := net.dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	if dialed != nil {
		return ""
	}
	defer net.close(client)
	_ = net.set_option(client, .Receive_Timeout, 10 * time.Second)
	_, _ = net.send_tcp(client, transmute([]u8)string("GET /fetch HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	got := 0
	for got < len(out) {
		n, error := net.recv_tcp(client, out[got:])
		if error != nil || n <= 0 {
			break
		}
		got += n
	}

	return string(out[:got])
}

// A client's response decoder is bounded by the client's own limits and
// counts against no server's, even when a handler drives the exchange on its
// connection task. Before, its nil limit became the server's there: the
// 24-bit window passed what a counted decoder may take, the response failed
// with .Memory_Limit, and it took one of max_encoders' places.
@(test)
h1_client_in_a_handler_decodes_a_wide_brotli_response :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	coding_fetch = {}
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 8, io_capacity = 16}) == nil)
	assert(start(&r) == nil)
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, _ := net.bound_endpoint(listener)
	coding_fetch.origin = endpoint.port
	origin := thread.create_and_start_with_poly_data(listener, coding_origin_serve)

	site := new(Client_Test_Site)
	defer free(site)
	client_test_site_spawn(t, &r, site, coding_fetch_handler)
	out: [512]u8
	answer := coding_get(site.port, out[:])
	testing.expectf(t, len(answer) >= 12 && answer[:12] == "HTTP/1.1 200", "the handler answered: %q", answer)

	f := &coding_fetch
	testing.expectf(t, f.error == nil, "the exchange ended cleanly: %v (%v)", f.error, f.failure)
	testing.expect_value(t, f.coding, Coding.Brotli)
	testing.expect(t, string(f.received[:f.n]) == CODING_WIDE_TEXT, "the 24-bit body decoded to its text")
	testing.expect_value(t, f.counted, 0)

	server_shutdown(&site.server, deadline_after(&r, time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&site.done, 10 * time.Second), "the server finished")
	thread.join(origin)
	thread.destroy(origin)
	net.close(listener)
	testing.expect_value(t, wait_idle(&r), nil)
	shutdown(&r)
	testing.expect_value(t, join(&r), nil)
	testing.expect_value(t, destroy(&r), nil)
}

// A job a handler offloads with the server's coding limit
// (offload_submit_scoped's coding_limit), whose codecs pass a nil limit:
// - Place: holds a Body_Encoder's place until the test opens the gate;
// - Between: runs coding_encode_smaller before and after the gate, holding no
//   place in between;
// - Queued: waits behind a blocking job on the pool's one worker and is
//   released on the request's closing call, so it never runs;
// - Refused: its submit finds the pool full.
Coding_Job_Mode :: enum {
	Place,
	Between,
	Queued,
	Refused,
}

Coding_Slow_Job :: struct {
	mode:     Coding_Job_Mode,
	pool:     Offload_Pool,
	handle:   Offload_Handle,
	submit:   Error,
	started:  sync.Sema,
	gate:     sync.Sema,
	error:    Error,
	second:   Error,
	ran:      bool,
	ended:    bool,
	// The job that keeps the pool's one worker busy (Queued, Refused).
	blocker:  Offload_Handle,
	blocked:  sync.Sema,
	unblock:  sync.Sema,
	// The handler's closing call released the job.
	closed:   sync.Sema,
}

CODING_SLOW_TEXT :: "a line the job compresses, a line the job compresses, a line the job compresses\n"

coding_slow_run :: proc(data: rawptr, ctx: Offload_Work_Context) -> bool {
	job := cast(^Coding_Slow_Job)data
	sync.atomic_store(&job.ran, true)
	heap := context.allocator
	switch job.mode {
	case .Between:
		encoded: []u8
		encoded, job.error = coding_encode_smaller(.Gzip, transmute([]u8)string(CODING_SLOW_TEXT), heap)
		delete(encoded, heap)
		sync.post(&job.started)
		_ = sync.sema_wait_with_timeout(&job.gate, 20 * time.Second)
		encoded, job.second = coding_encode_smaller(.Gzip, transmute([]u8)string(CODING_SLOW_TEXT), heap)
		delete(encoded, heap)
	case .Place, .Queued, .Refused:
		e: Body_Encoder
		job.error = body_encoder_init(&e, {coding = .Gzip})
		sync.post(&job.started)
		_ = sync.sema_wait_with_timeout(&job.gate, 20 * time.Second)
		body_encoder_destroy(&e)
	}
	sync.atomic_store(&job.ended, true)

	return true
}

coding_blocker_run :: proc(data: rawptr, ctx: Offload_Work_Context) -> bool {
	job := cast(^Coding_Slow_Job)data
	sync.post(&job.blocked)
	_ = sync.sema_wait_with_timeout(&job.unblock, 20 * time.Second)

	return true
}

// Offloads the job with the server's limit and never answers; on its closing
// call it releases the job, which goes on (or, still queued, never runs).
coding_slow_handler :: proc(r: ^Server_Request, w: ^Server_Response, user: rawptr) -> Resume_Result {
	job := cast(^Coding_Slow_Job)user
	if request_closed(r) {
		_ = offload_release(&job.handle)
		sync.post(&job.closed)
		return .Done
	}
	if r.user == nil {
		r.user = job
		work := Offload_Work {
			data = job,
			run  = coding_slow_run,
			drop = proc(data: rawptr) {},
		}
		job.handle, job.submit = offload_submit_scoped(&job.pool, &work, coding_limit = request_coding_limit(r))
		if job.mode != .Place && job.mode != .Between {
			sync.post(&job.started)
		}
	}

	return .Waiting
}

// Starts the job through a request, stops the server mid-job (cancel, or a
// shutdown whose deadline cuts the request), and checks that the server ends
// only once the job let go of the limit, and at once when no job holds it.
coding_slow_serve :: proc(t: ^testing.T, mode: Coding_Job_Mode, graceful: bool) {
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 8, io_capacity = 16}) == nil)
	assert(start(&r) == nil)
	job := new(Coding_Slow_Job)
	defer free(job)
	job.mode = mode
	capacity := 1 if mode == .Refused else 2
	assert(offload_init(&job.pool, {workers = 1, capacity = capacity}) == nil)
	if mode == .Queued || mode == .Refused {
		blocker := Offload_Work {
			data = job,
			run  = coding_blocker_run,
			drop = proc(data: rawptr) {},
		}
		handle, error := offload_submit(&job.pool, &blocker)
		assert(error == nil)
		job.blocker = handle
		assert(sync.sema_wait_with_timeout(&job.blocked, 10 * time.Second))
	}

	site := new(Client_Test_Site)
	defer free(site)
	site.user = job
	client_test_site_spawn(t, &r, site, coding_slow_handler)
	client, dialed := net.dial_tcp(net.Endpoint{net.IP4_Loopback, site.port})
	assert(dialed == nil)
	_, _ = net.send_tcp(client, transmute([]u8)string("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n"))
	started := sync.sema_wait_with_timeout(&job.started, 10 * time.Second)
	testing.expect(t, started, "the job was submitted")
	testing.expect_value(t, job.submit, Error(.Capacity) if mode == .Refused else nil)
	testing.expect_value(t, job.error, nil)

	if graceful {
		server_shutdown(&site.server, deadline_after(&r, 100 * time.Millisecond))
	} else {
		_ = cancel(&r, &site.task)
	}
	early := false
	if mode == .Refused {
		// A refused submit takes no lease: nothing holds the server, which
		// ends with the gates still shut. A leaked lease never ends it, and
		// the 5 s stall assert reports that first.
		early = sync.sema_wait_with_timeout(&site.done, 10 * time.Second)
		testing.expect(t, early, "the server ended with the job still blocked")
	} else {
		early = sync.sema_wait_with_timeout(&site.done, 500 * time.Millisecond)
		testing.expect(t, !early, "the server waits while the job holds its place or lease")
		testing.expect(t, !sync.atomic_load(&job.ended), "the job did not end")
	}

	if mode == .Queued {
		// The job is released before the worker can reach it.
		testing.expect(t, sync.sema_wait_with_timeout(&job.closed, 10 * time.Second), "the handler released the job")
	}
	sync.post(&job.gate)
	sync.post(&job.unblock)
	if !early {
		testing.expect(t, sync.sema_wait_with_timeout(&site.done, 10 * time.Second), "the server finished once the job let go")
	}
	testing.expect_value(t, job.second, nil)
	if mode == .Queued {
		testing.expect(t, !sync.atomic_load(&job.ran), "the released job never ran")
	}
	net.close(client)
	_ = offload_release(&job.blocker)
	offload_shutdown(&job.pool)
	testing.expect_value(t, offload_join(&job.pool), nil)
	testing.expect_value(t, offload_destroy(&job.pool), nil)
	testing.expect_value(t, wait_idle(&r), nil)
	shutdown(&r)
	testing.expect_value(t, join(&r), nil)
	testing.expect_value(t, destroy(&r), nil)
}

// A job a handler offloaded with the server's limit may outlive its request:
// the server is cancelled mid-job and the handler releases the job on its
// closing call. The server must not finish while the job's encoder holds a
// place in its limit, which points at the server. Before, server_cancel
// returned .Done at once and server_destroy found the place still held (in a
// release build, the job's release then wrote to a freed limit).
@(test)
server_cancel_waits_for_an_offloaded_codec :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	coding_slow_serve(t, .Place, false)
}

// The same through server_shutdown: its deadline cuts the request, and the
// drain (server_resume) waits for the job's place.
@(test)
server_shutdown_waits_for_an_offloaded_codec :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	coding_slow_serve(t, .Place, true)
}

// A job that keeps the limit between codecs holds no place in the gap: only
// the pool's lease, taken at the submit, keeps the server, and the limit,
// alive for its second encode. The server is cancelled during the gap.
@(test)
server_waits_for_a_lease_between_codecs :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	coding_slow_serve(t, .Between, false)
}

// A job released while still queued never runs, only its drop: the pool
// drops its lease when it disposes of the job, so the server ends once the
// worker reached it. With the lease paired inside run, it was never dropped
// and the server waited forever.
@(test)
server_ends_after_a_queued_job_was_released :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	coding_slow_serve(t, .Queued, false)
}

// A submit the pool refuses takes no lease, so the server ends at once. With
// the lease taken before the submit, a refusal leaked it.
@(test)
server_ends_after_a_refused_submit :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	coding_slow_serve(t, .Refused, false)
}
