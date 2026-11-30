package async

import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import owned "owned"

// A server task and a client task on one runtime: two requests one after the
// other take the same HTTP/1.1 connection.
Client_Test_Site :: struct {
	r:        ^Runtime,
	task:     Task,
	server:   Server,
	handler:  Handler,
	begun:    bool,
	port:     int,
	ready:    sync.Sema,
	done:     sync.Sema,
}

// Starts an HTTP/1.1 server with handler on a task of r, and waits until it
// listens.
client_test_site_spawn :: proc(t: ^testing.T, r: ^Runtime, site: ^Client_Test_Site, handler: Handler) {
	site.r = r
	site.handler = handler
	site.task = {
		data = site,
		resume = proc(data: rawptr) -> Resume_Result {
			site := cast(^Client_Test_Site)data
			if !site.begun {
				site.begun = true
				config := Server_Config {
					endpoint  = {net.IP4_Loopback, 0},
					protocols = {.HTTP1},
				}
				assert(server_begin(&site.server, &site.task, config, site.handler, nil).kind == .None)
				site.port = server_port(&site.server)
				sync.post(&site.ready)
			}
			return server_resume(&site.server)
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return server_cancel(&(cast(^Client_Test_Site)data).server)
		},
		on_done = proc(data: rawptr) {
			site := cast(^Client_Test_Site)data
			server_destroy(&site.server)
			sync.post(&site.done)
		},
	}
	assert(spawn(r, &site.task).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&site.ready, 5 * time.Second), "the server began")
}

Client_Test_Answer :: struct {
	x: Exchange_Body,
}

client_test_handler :: proc(r: ^Server_Request, w: ^Server_Response, user: rawptr) -> Resume_Result {
	a := cast(^Client_Test_Answer)r.user
	if request_closed(r) {
		if a != nil {
			exchange_destroy(&a.x)
			free(a)
		}
		return .Done
	}
	if a == nil {
		a = new(Client_Test_Answer)
		r.user = a
		assert(response_exchange_init(w, &a.x).kind == .None)
		assert(exchange_respond(&a.x, {status = 200, content_length = 2}).kind == .None)
		chunk, copied := owned.copy_bounded(transmute([]u8)string("ok"), 2)
		assert(copied.kind == .None)
		assert(exchange_submit(&a.x, &chunk) == .Accepted)
		assert(exchange_finish(&a.x).kind == .None)
		assert(response_send(w, &a.x).kind == .None)
	}

	return .Waiting
}

Client_Test_Runner :: struct {
	r:        ^Runtime,
	task:     Task,
	port:     int,
	client:   Client,
	begun:    bool,
	request:  Http_Request,
	x:        Client_Exchange,
	round:    int,
	active:   bool,
	statuses: [2]int,
	conns:    [2]int,
	idle:     bool,
	closing:  bool,
	done:     sync.Sema,
}

client_test_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^Client_Test_Runner)data
	c := &run.client
	if !run.begun {
		run.begun = true
		assert(client_begin(c, &run.task, {dial = {host = "127.0.0.1", port = run.port}, protocols = {.HTTP1}}).kind == .None)
	}
	for run.round < 2 && !run.closing {
		if !run.active {
			run.request = {method = .GET, url = "http://127.0.0.1/"}
			assert(client_exchange_begin(c, &run.x, &run.request).kind == .None)
			run.active = true
		}
		if error := client_exchange_finish(&run.x); error.kind == .Pending {
			break
		}
		head, error := client_exchange_head(&run.x)
		if error.kind == .Pending {
			break
		}
		buffer: [8]u8
		n, read := client_exchange_read(&run.x, buffer[:])
		for read.kind == .None {
			n, read = client_exchange_read(&run.x, buffer[:])
		}
		if read.kind == .Pending {
			break
		}
		_ = n
		run.statuses[run.round] = head.status
		client_exchange_destroy(&run.x)
		run.conns[run.round] = len(c._conns)
		run.idle = len(c._conns) == 1 && c._conns[0].state == .Idle
		run.active = false
		run.round += 1
	}
	if run.round == 2 && !run.closing {
		run.closing = true
		_ = client_shutdown(c, {})
	}

	return client_resume(c)
}

// The server side of client_uploads_a_body_of_unknown_length_over_http1:
// reads the request body whole and answers with it.
Client_Echo :: struct {
	body: [256]u8,
	n:    int,
}

client_echo_handler :: proc(r: ^Server_Request, w: ^Server_Response, user: rawptr) -> Resume_Result {
	e := cast(^Client_Echo)r.user
	if request_closed(r) {
		free(e)
		return .Done
	}
	if e == nil {
		e = new(Client_Echo)
		r.user = e
	}
	for {
		n, error := request_body_read(r, e.body[e.n:])
		#partial switch error.kind {
		case .None:
			e.n += n
			continue
		case .Pending:
			return .Waiting
		case .Peer_Closed:
			_ = response_bytes(w, 200, e.body[:e.n])
		}
		free(e)
		r.user = nil
		return .Done
	}
}

Client_Upload_Run :: struct {
	task:     Task,
	port:     int,
	client:   Client,
	begun:    bool,
	step:     enum {
		Begin,
		Write,
		Finish,
		Head,
		Body,
		Done,
	},
	request:  Http_Request,
	x:        Client_Exchange,
	pieces:   []string,
	piece:    int,
	sent:     int,
	trailers: []Http_Header,
	error:    Error,
	status:   int,
	length:   i64,
	body:     [256]u8,
	body_n:   int,
	idle:     bool,
	done:     sync.Sema,
}

client_upload_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^Client_Upload_Run)data
	c := &run.client
	if !run.begun {
		run.begun = true
		assert(client_begin(c, &run.task, {dial = {host = "127.0.0.1", port = run.port}, protocols = {.HTTP1}}).kind == .None)
	}
	loop: for run.step != .Done {
		error: Error
		switch run.step {
		case .Begin:
			run.request = {method = .POST, url = "http://127.0.0.1/echo"}
			error = client_exchange_begin(c, &run.x, &run.request, -1)
			run.step = .Write
		case .Write:
			if run.piece == len(run.pieces) {
				run.step = .Finish
				continue
			}
			n: int
			n, error = client_exchange_write(&run.x, transmute([]u8)run.pieces[run.piece][run.sent:])
			if error.kind == .None {
				run.sent += n
				if run.sent == len(run.pieces[run.piece]) {
					run.piece, run.sent = run.piece + 1, 0
				}
			}
		case .Finish:
			if error = client_exchange_finish(&run.x, run.trailers); error.kind == .None {
				run.step = .Head
			}
		case .Head:
			head: Client_Response
			if head, error = client_exchange_head(&run.x); error.kind == .None {
				run.status, run.length = head.status, head.content_length
				run.step = .Body
			}
		case .Body:
			n: int
			n, error = client_exchange_read(&run.x, run.body[run.body_n:])
			run.body_n += n
			if error.kind == .Peer_Closed {
				error = {}
				client_exchange_destroy(&run.x)
				run.idle = len(c._conns) == 1 && c._conns[0].state == .Idle
				run.step = .Done
				_ = client_shutdown(c, {})
			}
		case .Done:
		}
		#partial switch error.kind {
		case .None:
		case .Pending:
			break loop
		case:
			run.error = error
			client_exchange_destroy(&run.x)
			run.step = .Done
			_ = client_shutdown(c, {})
		}
	}

	return client_resume(c)
}

@(test)
client_reuses_an_idle_http1_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 8, io_capacity = 16}).kind == .None)
	assert(start(&r).kind == .None)

	site := new(Client_Test_Site)
	defer free(site)
	client_test_site_spawn(t, &r, site, client_test_handler)

	run := new(Client_Test_Runner)
	defer free(run)
	run.r, run.port = &r, site.port
	run.task = {
		data = run,
		resume = client_test_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return client_cancel(&(cast(^Client_Test_Runner)data).client)
		},
		on_done = proc(data: rawptr) {
			run := cast(^Client_Test_Runner)data
			client_destroy(&run.client)
			sync.post(&run.done)
		},
	}
	assert(spawn(&r, &run.task).kind == .None)
	finished := sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	testing.expect(t, finished, "the client finished")
	if !finished {
		_ = cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
	}
	testing.expect(t, run.statuses == {200, 200}, "both requests answered")
	testing.expect(t, run.conns == {1, 1}, "one connection carried both")
	testing.expect(t, run.idle, "and went back to the client idle")

	server_shutdown(&site.server, deadline_after(&r, time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&site.done, 10 * time.Second), "the server finished")
	testing.expect_value(t, wait_idle(&r).kind, Error_Kind.None)
	shutdown(&r)
	testing.expect_value(t, join(&r).kind, Error_Kind.None)
	testing.expect_value(t, destroy(&r).kind, Error_Kind.None)
}

// The unified client sends a body of unknown length over HTTP/1.1 chunked,
// with a trailer: the server reads it whole, and the connection goes back to
// the client idle.
@(test)
client_uploads_a_body_of_unknown_length_over_http1 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 8, io_capacity = 16}).kind == .None)
	assert(start(&r).kind == .None)

	site := new(Client_Test_Site)
	defer free(site)
	client_test_site_spawn(t, &r, site, client_echo_handler)

	run := new(Client_Upload_Run)
	defer free(run)
	run.port = site.port
	run.pieces = {"hello ", "", "chunked ", "world"}
	run.trailers = {{"X-Checksum", "abc"}}
	run.task = {
		data = run,
		resume = client_upload_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return client_cancel(&(cast(^Client_Upload_Run)data).client)
		},
		on_done = proc(data: rawptr) {
			run := cast(^Client_Upload_Run)data
			client_destroy(&run.client)
			sync.post(&run.done)
		},
	}
	assert(spawn(&r, &run.task).kind == .None)
	finished := sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	testing.expect(t, finished, "the client finished")
	if !finished {
		_ = cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
	}
	testing.expect_value(t, run.error.kind, Error_Kind.None)
	testing.expect_value(t, run.status, 200)
	testing.expect_value(t, run.length, i64(len("hello chunked world")))
	testing.expect_value(t, string(run.body[:run.body_n]), "hello chunked world")
	testing.expect(t, run.idle, "the connection went back to the client idle")

	server_shutdown(&site.server, deadline_after(&r, time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&site.done, 10 * time.Second), "the server finished")
	testing.expect_value(t, wait_idle(&r).kind, Error_Kind.None)
	shutdown(&r)
	testing.expect_value(t, join(&r).kind, Error_Kind.None)
	testing.expect_value(t, destroy(&r).kind, Error_Kind.None)
}
