package async

import "core:fmt"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:sys/posix"
import "core:time"
import http3 "http/v3"
import owned "owned"
import rt "runtime"

Client_Test_Site :: struct {
	r:        ^Runtime,
	task:     Task,
	server:   Server,
	handler:  Handler,
	user:     rawptr,
	begun:    bool,
	port:     int,
	ready:    sync.Sema,
	done:     sync.Sema,
}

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
				assert(server_begin(&site.server, &site.task, config, site.handler, site.user) == nil)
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
	assert(spawn(r, &site.task) == nil)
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
		assert(response_exchange_init(w, &a.x) == nil)
		assert(exchange_respond(&a.x, {status = .OK, content_length = 2}) == nil)
		chunk, copied := owned.copy_bounded(transmute([]u8)string("ok"), 2)
		assert(copied == nil)
		assert(exchange_submit(&a.x, &chunk) == .Accepted)
		assert(exchange_finish(&a.x) == nil)
		assert(response_send(w, &a.x) == nil)
	}

	return .Waiting
}

Client_Test_Runner :: struct {
	r:        ^Runtime,
	task:     Task,
	port:     int,
	client:   Client,
	begun:    bool,
	request:  HTTP_Request,
	x:        Client_Exchange,
	round:    int,
	active:   bool,
	statuses: [2]int,
	conns:    [2]int,
	idle:     bool,
	closing:  bool,
	refuse:   bool,
	refusing: bool,
	refused:  Error,
	done:     sync.Sema,
	close:    bool,
	served:   [2]int,
	bad_first: bool,
	errors:   [2]Error,
	skip_body: bool,
	max_drain: i64,
	headers:   []HTTP_Header,
}

client_test_descriptor :: proc(socket: rt.Socket) -> net.TCP_Socket {
	rx := rt.socket_reactor(socket)
	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, _, error := rt.lookup_socket_locked(socket)
	assert(error == nil)

	return slot.socket
}

client_test_wait_for_body :: proc(x: ^Client_Exchange) {
	socket := client_test_descriptor(x._conn.stream._socket)
	began := time.tick_now()
	for time.tick_since(began) < 30 * time.Second {
		buffered := u64(x._h1._in_used - x._h1._in_at)
		if buffered + u64(client_test_tcp_queued(socket)) >= x._h1._remaining {
			return
		}
		time.sleep(time.Millisecond)
	}
}

client_test_wait_for_end :: proc(socket: net.TCP_Socket) -> bool {
	began := time.tick_now()
	for time.tick_since(began) < 30 * time.Second {
		octet: u8
		if posix.recv(posix.FD(socket), &octet, 1, {.PEEK}) == 0 {
			return true
		}
		time.sleep(time.Millisecond)
	}

	return false
}

client_test_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^Client_Test_Runner)data
	c := &run.client
	if !run.begun {
		run.begun = true
		assert(client_begin(c, &run.task, {dial = {host = "127.0.0.1", port = run.port}, protocols = {.HTTP1}, http1 = {close = run.close, max_drain_bytes = run.max_drain}}) == nil)
	}
	for run.round < 2 && !run.closing {
		if run.refuse && run.round == 1 && run.refused == nil {
			@(static) bad := []HTTP_Header{{"x-bad", "a\rb"}}
			if !run.refusing {
				run.request = {method = .GET, url = "http://127.0.0.1/", headers = bad}
				run.refused = client_exchange_begin(c, &run.x, &run.request)
				run.refusing = run.refused == nil
			}
			if run.refusing {
				error := client_exchange_finish(&run.x)
				if error == nil {
					_, error = client_exchange_head(&run.x)
				}
				if error == .Pending {
					break
				}
				run.refused = error if error != nil else General_Error.Invalid_Config
				run.refusing = false
				client_exchange_destroy(&run.x)
			}
			if run.refused == nil {
				break
			}
		}
		if !run.active {
			run.request = {method = .GET, url = "http://127.0.0.1/", headers = run.headers}
			if run.bad_first && run.round == 0 {
				run.request.headers = {{"Connection", "x"}}
			}
			if error := client_exchange_begin(c, &run.x, &run.request); error != nil {
				run.errors[run.round] = error
				client_exchange_destroy(&run.x)
				run.round += 1
				continue
			}
			run.active = true
		}
		finished := client_exchange_finish(&run.x)
		if finished == .Pending {
			break
		}
		head, error := client_exchange_head(&run.x)
		if error == .Pending {
			break
		}
		if error != nil || finished != nil {
			run.errors[run.round] = error if error != nil else finished
			client_exchange_destroy(&run.x)
			run.active = false
			run.round += 1
			continue
		}
		if run.skip_body {
			client_test_wait_for_body(&run.x)
		} else {
			buffer: [8]u8
			n, read := client_exchange_read(&run.x, buffer[:])
			for read == nil {
				n, read = client_exchange_read(&run.x, buffer[:])
			}
			if read == .Pending {
				break
			}
			_ = n
		}
		run.statuses[run.round] = int(head.status)
		if run.x._conn != nil {
			run.served[run.round] = run.x._conn.served
		}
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
		switch error {
		case nil:
			e.n += n
			continue
		case .Pending:
			return .Waiting
		case .EOF:
			_ = response_bytes(w, .OK, e.body[:e.n])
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
	request:  HTTP_Request,
	x:        Client_Exchange,
	pieces:   []string,
	piece:    int,
	sent:     int,
	trailers: []HTTP_Header,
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
		assert(client_begin(c, &run.task, {dial = {host = "127.0.0.1", port = run.port}, protocols = {.HTTP1}}) == nil)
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
			if error == nil {
				run.sent += n
				if run.sent == len(run.pieces[run.piece]) {
					run.piece, run.sent = run.piece + 1, 0
				}
			}
		case .Finish:
			if error = client_exchange_finish(&run.x, run.trailers); error == nil {
				run.step = .Head
			}
		case .Head:
			head: Client_Response
			if head, error = client_exchange_head(&run.x); error == nil {
				run.status, run.length = int(head.status), head.content_length
				run.step = .Body
			}
		case .Body:
			n: int
			n, error = client_exchange_read(&run.x, run.body[run.body_n:])
			run.body_n += n
			if error == .EOF {
				error = {}
				client_exchange_destroy(&run.x)
				run.idle = len(c._conns) == 1 && c._conns[0].state == .Idle
				run.step = .Done
				_ = client_shutdown(c, {})
			}
		case .Done:
		}
		switch error {
		case nil:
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
	run := client_test_two_requests(t, false)
	defer free(run)
	testing.expect(t, run.statuses == {200, 200}, "both requests answered")
	testing.expect(t, run.conns == {1, 1}, "one connection carried both")
	testing.expect(t, run.served == {1, 2}, "the second request rode the first's connection")
	testing.expect(t, run.idle, "and went back to the client idle")
}

@(test)
client_drains_an_unread_http1_body_and_keeps_the_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	run := client_test_two_requests(t, false, skip_body = true)
	defer free(run)
	testing.expect(t, run.statuses == {200, 200}, "both requests answered")
	testing.expect(t, run.served == {1, 2}, "the second request rode the first's connection")

	off := client_test_two_requests(t, false, skip_body = true, max_drain = H1_DRAIN_OFF)
	defer free(off)
	testing.expect(t, off.statuses == {200, 200}, "both requests answered")
	testing.expect(t, off.served == {1, 1}, "without draining each request had a connection of its own")
}

@(test)
client_with_http1_close_never_reuses_a_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	run := client_test_two_requests(t, true)
	defer free(run)
	testing.expect(t, run.statuses == {200, 200}, "both requests answered")
	testing.expect(t, run.served == {1, 1}, "each request had a connection of its own")
	testing.expect(t, !run.idle, "no connection went back to the client idle")
}

@(test)
client_maps_connection_fields_instead_of_refusing :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	closing := client_test_two_requests(t, false, headers = {{"Connection", "close"}, {"Transfer-Encoding", "chunked"}})
	defer free(closing)
	testing.expect(t, closing.errors == {nil, nil}, "both requests ran")
	testing.expect(t, closing.statuses == {200, 200}, "both requests answered")
	testing.expect(t, closing.served == {1, 1}, "close made each connection the request's last")

	keeping := client_test_two_requests(t, false, headers = {{"connection", "Keep-Alive, "}})
	defer free(keeping)
	testing.expect(t, keeping.errors == {nil, nil}, "both requests ran")
	testing.expect(t, keeping.served == {1, 2}, "keep-alive left the connection pooled")
}

@(test)
client_refused_request_leaves_the_pool_usable :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	run := client_test_two_requests(t, false, true)
	defer free(run)
	testing.expect_value(t, run.errors[0], Error(General_Error.Invalid_Config))
	testing.expect_value(t, run.errors[1], nil)
	testing.expect_value(t, run.statuses[1], 200)
	testing.expect_value(t, run.served[1], 1)
	testing.expect(t, run.idle, "the connection went back to the client idle")
}

client_test_two_requests :: proc(t: ^testing.T, close: bool, bad_first := false, skip_body := false, max_drain: i64 = 0, headers: []HTTP_Header = nil) -> ^Client_Test_Runner {
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 8, io_capacity = 16}) == nil)
	assert(start(&r) == nil)

	site := new(Client_Test_Site)
	defer free(site)
	client_test_site_spawn(t, &r, site, client_test_handler)

	run := new(Client_Test_Runner)
	run.r, run.port, run.close, run.bad_first = &r, site.port, close, bad_first
	run.skip_body, run.max_drain, run.headers = skip_body, max_drain, headers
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
	assert(spawn(&r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	testing.expect(t, finished, "the client finished")
	if !finished {
		_ = cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
	}

	server_shutdown(&site.server, deadline_after(&r, time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&site.done, 10 * time.Second), "the server finished")
	testing.expect_value(t, wait_idle(&r), nil)
	shutdown(&r)
	testing.expect_value(t, join(&r), nil)
	testing.expect_value(t, destroy(&r), nil)

	return run
}

@(test)
client_refused_request_releases_its_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 8, io_capacity = 16}) == nil)
	assert(start(&r) == nil)

	site := new(Client_Test_Site)
	defer free(site)
	client_test_site_spawn(t, &r, site, client_test_handler)

	run := new(Client_Test_Runner)
	defer free(run)
	run.r, run.port, run.refuse = &r, site.port, true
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
	assert(spawn(&r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	testing.expect(t, finished, "the client finished")
	if !finished {
		_ = cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
	}
	testing.expectf(t, run.refused != nil, "the request with a CR in a header was refused")
	testing.expect(t, run.statuses == {200, 200}, "both valid requests answered")
	testing.expect(t, run.conns == {1, 1}, "one connection carried both")
	testing.expect(t, run.idle, "and went back to the client idle")

	server_shutdown(&site.server, deadline_after(&r, time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&site.done, 10 * time.Second), "the server finished")
	testing.expect_value(t, wait_idle(&r), nil)
	shutdown(&r)
	testing.expect_value(t, join(&r), nil)
	testing.expect_value(t, destroy(&r), nil)
}

Client_Stale_Runner :: struct {
	task:     Task,
	port:     int,
	client:   Client,
	begun:    bool,
	request:  HTTP_Request,
	x:        Client_Exchange,
	round:    int,
	active:   bool,
	statuses: [2]int,
	bodies:   [2][8]u8,
	errors:   [2]Error,
	closing:  bool,
	go:       bool,
	idle:     sync.Sema,
	done:     sync.Sema,
}

client_stale_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^Client_Stale_Runner)data
	c := &run.client
	if !run.begun {
		run.begun = true
		assert(client_begin(c, &run.task, {dial = {host = "127.0.0.1", port = run.port}, protocols = {.HTTP1}}) == nil)
	}
	for run.round < 2 && !run.closing {
		if run.round == 1 && !sync.atomic_load(&run.go) {
			break
		}
		if !run.active {
			run.request = {method = .GET, url = "http://127.0.0.1/"}
			assert(client_exchange_begin(c, &run.x, &run.request) == nil)
			run.active = true
		}
		if error := client_exchange_finish(&run.x); error == .Pending {
			break
		}
		head, error := client_exchange_head(&run.x)
		if error == .Pending {
			break
		}
		body := run.bodies[run.round][:]
		n, read := 0, error
		for read == nil {
			got: int
			got, read = client_exchange_read(&run.x, body[n:])
			n += got
		}
		if read == .Pending {
			break
		}
		run.statuses[run.round] = int(head.status)
		run.errors[run.round] = read == .EOF ? nil : read
		client_exchange_destroy(&run.x)
		run.active = false
		run.round += 1
		if run.round == 1 {
			sync.post(&run.idle)
		}
	}
	if run.round == 2 && !run.closing {
		run.closing = true
		_ = client_shutdown(c, {})
	}

	return client_resume(c)
}

client_stale_serve :: proc(t: ^testing.T, conn: net.TCP_Socket) -> string {
	@(static) request: [4096]u8
	n := 0
	for !strings.contains(string(request[:n]), "\r\n\r\n") {
		got, error := net.recv_tcp(conn, request[n:])
		if error != nil || got <= 0 {
			break
		}
		n += got
	}
	_, _ = net.send_tcp(conn, transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	return string(request[:n])
}

@(test)
client_drops_an_idle_http1_connection_the_server_closed_or_wrote_to :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for stray in ([]bool{false, true}) {
		r: Runtime
		assert(init(&r, {workers = 2, task_capacity = 8, io_capacity = 16}) == nil)
		assert(start(&r) == nil)

		listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
		assert(listen_error == nil)
		endpoint, _ := net.bound_endpoint(listener)

		run := new(Client_Stale_Runner)
		defer free(run)
		run.port = endpoint.port
		run.task = {
			data = run,
			resume = client_stale_resume,
			on_cancel = proc(data: rawptr) -> Resume_Result {
				return client_cancel(&(cast(^Client_Stale_Runner)data).client)
			},
			on_done = proc(data: rawptr) {
				run := cast(^Client_Stale_Runner)data
				client_destroy(&run.client)
				sync.post(&run.done)
			},
		}
		assert(spawn(&r, &run.task) == nil)

		first, _, accept_error := net.accept_tcp(listener)
		assert(accept_error == .None)
		assert(net.set_option(first, .Receive_Timeout, 5 * time.Second) == .None)
		testing.expectf(t, strings.has_prefix(client_stale_serve(t, first), "GET / "), "stray %v: first request", stray)
		testing.expectf(t, sync.sema_wait_with_timeout(&run.idle, 10 * time.Second), "stray %v: first answer read", stray)

		stale := client_test_descriptor(run.client._conns[0].stream._socket)
		if stray {
			answer := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nxx"
			_, _ = net.send_tcp(first, transmute([]u8)answer)
			began := time.tick_now()
			for client_test_tcp_queued(stale) < len(answer) && time.tick_since(began) < 30 * time.Second {
				time.sleep(time.Millisecond)
			}
			testing.expectf(t, client_test_tcp_queued(stale) >= len(answer), "stray %v: the answer reached the client's socket", stray)
		} else {
			net.close(first)
			testing.expectf(t, client_test_wait_for_end(stale), "stray %v: the end reached the client's socket", stray)
		}
		sync.atomic_store(&run.go, true)
		assert(wake(&r, &run.task))

		assert(net.set_blocking(listener, false) == nil)
		second: net.TCP_Socket
		second_error := net.Accept_Error.Would_Block
		for wait := time.tick_now(); time.tick_since(wait) < 5 * time.Second; {
			second, _, second_error = net.accept_tcp(listener)
			if second_error != .Would_Block {
				break
			}
			time.sleep(5 * time.Millisecond)
		}
		if second_error == .None {
			assert(net.set_blocking(second, true) == nil)
		}
		testing.expectf(t, second_error == .None, "stray %v: a second connection: %v", stray, second_error)
		if second_error == .None {
			assert(net.set_option(second, .Receive_Timeout, 5 * time.Second) == .None)
			testing.expectf(t, strings.has_prefix(client_stale_serve(t, second), "GET / "), "stray %v: second request", stray)
		}
		net.close(listener)

		finished := sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
		testing.expectf(t, finished, "stray %v: the client finished", stray)
		if !finished {
			_ = cancel(&r, &run.task)
			_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
		}
		testing.expectf(t, run.statuses == {200, 200}, "stray %v: statuses %v", stray, run.statuses)
		testing.expectf(t, run.errors == {nil, nil}, "stray %v: errors %v", stray, run.errors)
		testing.expectf(t, string(run.bodies[1][:2]) == "ok", "stray %v: second body %q", stray, string(run.bodies[1][:2]))

		if stray {
			scratch: [256]u8
			n, _ := net.recv_tcp(first, scratch[:])
			testing.expectf(t, n <= 0, "stray %v: %d bytes on the stale connection", stray, n)
			net.close(first)
		}
		if second_error == .None {
			net.close(second)
		}

		testing.expect_value(t, wait_idle(&r), nil)
		shutdown(&r)
		testing.expect_value(t, join(&r), nil)
		testing.expect_value(t, destroy(&r), nil)
	}
}

@(test)
client_uploads_a_body_of_unknown_length_over_http1 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 8, io_capacity = 16}) == nil)
	assert(start(&r) == nil)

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
	assert(spawn(&r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
	testing.expect(t, finished, "the client finished")
	if !finished {
		_ = cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
	}
	testing.expect_value(t, run.error, nil)
	testing.expect_value(t, run.status, 200)
	testing.expect_value(t, run.length, i64(len("hello chunked world")))
	testing.expect_value(t, string(run.body[:run.body_n]), "hello chunked world")
	testing.expect(t, run.idle, "the connection went back to the client idle")

	server_shutdown(&site.server, deadline_after(&r, time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&site.done, 10 * time.Second), "the server finished")
	testing.expect_value(t, wait_idle(&r), nil)
	shutdown(&r)
	testing.expect_value(t, join(&r), nil)
	testing.expect_value(t, destroy(&r), nil)
}

H3_Reject_Server :: struct {
	listener: http3.Server,
	stop:     bool,
	calls:    int,
	first:    ^http3.Live,
}

h3_reject_handler :: proc(user: rawptr, r: ^http3.Server_Request, response: ^http3.Server_Response) -> http3.Response_Status {
	s := cast(^H3_Reject_Server)user
	if r.user_data == nil {
		sync.atomic_add(&s.calls, 1)
		r.user_data = rawptr(uintptr(1))
	}
	live: ^http3.Live
	for p in s.listener.peers {
		if p != nil && uintptr(r) >= uintptr(p) && uintptr(r) < uintptr(p) + size_of(http3.Live) {
			live = http3.live_of(p)
		}
	}
	if live == nil {
		return .Failed
	}
	if s.first == nil {
		s.first = live
		goaway: [16]u8
		n, e, _ := http3.goaway_encode(goaway[:], .Client, 0)
		assert(e == nil)
		live.control.n += copy(live.control.data[live.control.n:], goaway[:n])
	}
	if live == s.first {
		return .Pending
	}
	response^ = {status = .OK, body = transmute([]u8)string("ok")}

	return .Ready
}

H3_Retry_Run :: struct {
	task:    Task,
	client:  Client,
	pool:    H3_Pool,
	roots:   Cert_Pool,
	port:    int,
	begun:   bool,
	url:     [64]u8,
	request: HTTP_Request,
	x:       Client_Exchange,
	stage:   int,
	status:  int,
	body:    [8]u8,
	body_n:  int,
	error:   Error,
	h3:      bool,
	done:    sync.Sema,
}

h3_retry_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^H3_Retry_Run)data
	c := &run.client
	if !run.begun {
		run.begun = true
		dial := Dial_Config {
			host = "127.0.0.1",
			port = run.port,
			tls  = Dial_TLS{server_name = "synthetic.invalid", root_cas = &run.roots},
		}
		assert(client_begin(c, &run.task, {dial = dial, protocols = {.HTTP3}, h3_pool = &run.pool}) == nil)
		run.request = {method = .GET, url = fmt.bprintf(run.url[:], "https://synthetic.invalid:%d/", run.port)}
		if error := client_exchange_begin(c, &run.x, &run.request); error != nil {
			run.error, run.stage = error, 3
			_ = client_shutdown(c, {})
		}
	}
	loop: for run.stage < 3 {
		error: Error
		switch run.stage {
		case 0:
			if error = client_exchange_finish(&run.x); error == nil {
				run.stage = 1
			}
		case 1:
			head: Client_Response
			if head, error = client_exchange_head(&run.x); error == nil {
				run.status, run.h3 = int(head.status), head.protocol == .HTTP3
				run.stage = 2
			}
		case 2:
			n: int
			n, error = client_exchange_read(&run.x, run.body[run.body_n:])
			run.body_n += n
			if error == .EOF {
				error = nil
				run.stage = 3
				client_exchange_destroy(&run.x)
				_ = client_shutdown(c, {})
			}
		}
		switch error {
		case nil:
		case .Pending:
			break loop
		case:
			run.error, run.stage = error, 3
			client_exchange_destroy(&run.x)
			_ = client_shutdown(c, {})
		}
	}

	return client_resume(c)
}

@(test)
client_retries_a_request_http3_did_not_process :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	store, loaded := certificate_from_pem(
		#load("../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../tests/testdata/credentials/rsa2048.pem"),
		context.allocator,
	)
	testing.expectf(t, loaded == nil, "credentials: %v", loaded)
	defer certificate_destroy(store)

	server := new(H3_Reject_Server)
	defer free(server)
	server.listener.config = http3.listener_config_default()
	server.listener.config.endpoint = {net.IP4_Loopback, 0}
	server.listener.config.get_certificate = proc(hello: ^Client_Hello_Info, user: rawptr) -> ^Certificate {
		return cast(^Certificate)user
	}
	server.listener.config.get_certificate_user = store
	server.listener.config.on_request = h3_reject_handler
	server.listener.config.on_request_user = server
	port, listening := http3.listener_listen(&server.listener)
	testing.expect(t, listening, "the listener began")
	if !listening {
		return
	}
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^H3_Reject_Server) {
		for !sync.atomic_load(&s.stop) {
			http3.listener_step(&s.listener)
			thread.yield()
		}
	})

	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 8, io_capacity = 16}) == nil)
	assert(start(&r) == nil)
	run := new(H3_Retry_Run)
	defer free(run)
	run.port = port
	if added, roots_error := cert_pool_parse(&run.roots, #load("../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	assert(h3_pool_init(&run.pool, {}) == nil)
	run.task = {
		data = run,
		resume = h3_retry_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return client_cancel(&(cast(^H3_Retry_Run)data).client)
		},
		on_done = proc(data: rawptr) {
			run := cast(^H3_Retry_Run)data
			client_destroy(&run.client)
			sync.post(&run.done)
		},
	}
	assert(spawn(&r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, 20 * time.Second)
	testing.expect(t, finished, "the client finished")
	if !finished {
		_ = cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
	}
	testing.expect_value(t, run.error, nil)
	testing.expect_value(t, run.status, 200)
	testing.expect(t, run.h3, "the answer came over HTTP/3")
	testing.expect_value(t, string(run.body[:run.body_n]), "ok")
	testing.expect_value(t, sync.atomic_load(&server.calls), 2)

	testing.expect_value(t, wait_idle(&r), nil)
	shutdown(&r)
	testing.expect_value(t, join(&r), nil)
	testing.expect_value(t, destroy(&r), nil)
	_ = h3_pool_destroy(&run.pool)
	cert_pool_destroy(&run.roots)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	http3.listener_close(&server.listener)
}

H3_Hold_Server :: struct {
	listener: http3.Server,
	stop:     bool,
}

H3_Whole_Run :: struct {
	task:     Task,
	client:   Client,
	pool:     H3_Pool,
	roots:    Cert_Pool,
	port:     int,
	begun:    bool,
	url:      [64]u8,
	request:  HTTP_Request,
	x:        Client_Exchange,
	left:     time.Duration,
	whole:    time.Duration,
	measured: bool,
	error:    Error,
	done:     sync.Sema,
}

H3_WHOLE_DEADLINE :: 60 * time.Second

h3_whole_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^H3_Whole_Run)data
	c := &run.client
	if !run.begun {
		run.begun = true
		dial := Dial_Config {
			host = "127.0.0.1",
			port = run.port,
			tls  = Dial_TLS{server_name = "synthetic.invalid", root_cas = &run.roots},
		}
		assert(client_begin(c, &run.task, {dial = dial, protocols = {.HTTP1, .HTTP3}, h3_pool = &run.pool}) == nil)
		run.request = {method = .GET, url = fmt.bprintf(run.url[:], "https://synthetic.invalid:%d/", run.port)}
		config := Client_Exchange_Config {
			deadline = deadline_after(run.task.runtime, H3_WHOLE_DEADLINE),
		}
		if error := client_exchange_begin(c, &run.x, &run.request, -1, config); error != nil {
			run.error = error
			_ = client_shutdown(c, {})
			return client_resume(c)
		}
		_ = client_exchange_finish(&run.x)
	}
	if !run.measured && run.error == nil {
		on_wire, _ := client_exchange_sent(&run.x)
		if lane := run.x._h3._px.client; on_wire && lane != nil {
			run.left = time.tick_diff(time.tick_now(), lane.deadline)
			run.whole = time.Duration(run.x._deadline.at - deadline_after(run.task.runtime, 0).at)
			run.measured = true
			client_exchange_destroy(&run.x)
			_ = client_shutdown(c, {})
		} else if _, error := client_exchange_head(&run.x); error != .Pending {
			run.error = error
			client_exchange_destroy(&run.x)
			_ = client_shutdown(c, {})
		}
	}

	return client_resume(c)
}

@(test)
client_h3_attempt_gets_the_whole_deadline_once_on_the_wire :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	store, loaded := certificate_from_pem(
		#load("../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../tests/testdata/credentials/rsa2048.pem"),
		context.allocator,
	)
	testing.expectf(t, loaded == nil, "credentials: %v", loaded)
	defer certificate_destroy(store)

	server := new(H3_Hold_Server)
	defer free(server)
	server.listener.config = http3.listener_config_default()
	server.listener.config.endpoint = {net.IP4_Loopback, 0}
	server.listener.config.get_certificate = proc(hello: ^Client_Hello_Info, user: rawptr) -> ^Certificate {
		return cast(^Certificate)user
	}
	server.listener.config.get_certificate_user = store
	server.listener.config.on_request = proc(user: rawptr, r: ^http3.Server_Request, response: ^http3.Server_Response) -> http3.Response_Status {
		return .Pending
	}
	port, listening := http3.listener_listen(&server.listener)
	testing.expect(t, listening, "the listener began")
	if !listening {
		return
	}
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^H3_Hold_Server) {
		for !sync.atomic_load(&s.stop) {
			http3.listener_step(&s.listener)
			thread.yield()
		}
	})

	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 8, io_capacity = 16}) == nil)
	assert(start(&r) == nil)
	run := new(H3_Whole_Run)
	defer free(run)
	run.port = port
	if added, roots_error := cert_pool_parse(&run.roots, #load("../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	assert(h3_pool_init(&run.pool, {}) == nil)
	run.task = {
		data = run,
		resume = h3_whole_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return client_cancel(&(cast(^H3_Whole_Run)data).client)
		},
		on_done = proc(data: rawptr) {
			run := cast(^H3_Whole_Run)data
			client_destroy(&run.client)
			sync.post(&run.done)
		},
	}
	assert(spawn(&r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, 40 * time.Second)
	testing.expect(t, finished, "the client finished")
	if !finished {
		_ = cancel(&r, &run.task)
		_ = sync.sema_wait_with_timeout(&run.done, 5 * time.Second)
	}
	testing.expect_value(t, run.error, nil)
	testing.expect(t, run.measured, "the request reached the wire")
	testing.expectf(t, run.left > run.whole * 3 / 4, "the lane's deadline once on the wire: %v left, the caller's %v", run.left, run.whole)

	testing.expect_value(t, wait_idle(&r), nil)
	shutdown(&r)
	testing.expect_value(t, join(&r), nil)
	testing.expect_value(t, destroy(&r), nil)
	_ = h3_pool_destroy(&run.pool)
	cert_pool_destroy(&run.roots)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	http3.listener_close(&server.listener)
}
