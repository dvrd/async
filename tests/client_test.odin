package async

import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import owned "owned"

// Defaults, and the pool HTTP/3 needs.
@(test)
client_config_fills_defaults :: proc(t: ^testing.T) {
	ids := []u16{1, 2, 3}
	resolved, valid := client_config_resolve({dial = {host = "127.0.0.1", port = 80, dns_ids = ids}})
	testing.expect(t, valid, "valid")
	testing.expect_value(t, resolved.protocols, bit_set[Protocol]{.HTTP1, .H2})
	testing.expect_value(t, resolved.max_connections, CLIENT_DEFAULT_CONNECTIONS)
	testing.expect_value(t, resolved.dial_timeout, CLIENT_DEFAULT_DIAL_TIMEOUT)
	testing.expect(t, resolved.dial.dns_ids == nil, "dns_ids are ignored: each dial draws its own")

	// A nested field the client sets itself is refused, never overwritten.
	alpn := []string{ALPN_H2}
	for config in ([]Client_Config {
			{dial = {host = "127.0.0.1", port = 80, deadline = {at = 5, epoch = 1}}},
			{dial = {host = "127.0.0.1", port = 443, tls = Dial_TLS{server_name = "a", alpn = alpn}}},
			{dial = {host = "127.0.0.1", port = 80}, http1 = {deadline = {at = 5, epoch = 1}}},
		}) {
		_, refused := client_config_resolve(config)
		testing.expectf(t, !refused, "%v is refused", config)
	}

	_, valid = client_config_resolve({dial = {host = "127.0.0.1", port = 443}, protocols = {.H3}})
	testing.expect(t, !valid, "HTTP/3 needs a pool")
	_, valid = client_config_resolve({dial = {port = 443}})
	testing.expect(t, !valid, "a host is required")
	_, valid = client_config_resolve({dial = {host = "127.0.0.1"}})
	testing.expect(t, !valid, "a port is required")
}

// surf's rule: only a GET or HEAD without a body or trailers, nothing on the
// wire, not cancelled, within its deadline, and with TCP to fall back to.
@(test)
client_fallback_follows_surfs_rule :: proc(t: ^testing.T) {
	c := Client {
		_config = {protocols = {.HTTP1, .H3}},
	}
	get := Http_Request {
		method = .GET,
	}
	post := Http_Request {
		method = .POST,
	}
	fresh :: proc(request: ^Http_Request) -> Client_Exchange {
		return {_request = request, _content_length = -1}
	}
	x := fresh(&get)
	testing.expect(t, client_fallback_allowed(&c, &x, false), "a GET that sent nothing")
	testing.expect(t, !client_fallback_allowed(&c, &x, true), "not once anything was on the wire")
	x._content_length = 0
	testing.expect(t, client_fallback_allowed(&c, &x, false), "a declared empty body")

	x = fresh(&post)
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not a POST")
	x = fresh(&get)
	x._content_length = 5
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not with a body")
	x = fresh(&get)
	x._written = 1
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not once body bytes were pushed")
	x = fresh(&get)
	x._trailers = true
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not with trailers")
	x = fresh(&get)
	x._cancelled = true
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not when cancelled")
	x = fresh(&get)
	x._fell_back = true
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "only once")
	x = fresh(&get)
	x._tcp_deadline = {at = 1, epoch = 7}
	testing.expect(t, !client_fallback_allowed(&c, &x, false), "not past the deadline")

	only := Client {
		_config = {protocols = {.H3}},
	}
	x = fresh(&get)
	testing.expect(t, !client_fallback_allowed(&only, &x, false), "not without TCP")
	testing.expect(t, client_tcp(&c) && !client_tcp(&only), "TCP follows the protocols")

	plain := Client {
		_config = {protocols = {.H2}},
	}
	testing.expect(t, client_prior_knowledge(&plain), "cleartext HTTP/2 alone is prior knowledge")
	plain._config.protocols = {.HTTP1, .H2}
	testing.expect(t, !client_prior_knowledge(&plain), "not when HTTP/1.1 is offered too")
	plain._secure = true
	plain._config.protocols = {.H2}
	testing.expect(t, !client_prior_knowledge(&plain), "TLS uses ALPN")
}

// HTTP/3 gets half of what remains of the request's deadline.
@(test)
client_h3_gets_half_the_deadline :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer destroy(&r)
	now := deadline_after(&r, 0)
	half := client_h3_deadline(&r, deadline_after(&r, 10 * time.Second))
	left := time.Duration(half.at - now.at)
	testing.expectf(t, left > 4 * time.Second && left <= 5 * time.Second + 100 * time.Millisecond, "half: %v", left)
	none := client_h3_deadline(&r, {})
	left = time.Duration(none.at - now.at)
	testing.expectf(t, left >= CLIENT_H3_TIMEOUT - time.Second, "no deadline: %v", left)
}

// A request without a deadline keeps the client's head_timeout over HTTP/1.1
// and HTTP/2, CLIENT_DEFAULT_TIMEOUT unless set, as HTTP/3 keeps its own; one
// with a deadline keeps it. A negative head_timeout is refused.
@(test)
client_tcp_gets_the_default_deadline :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer destroy(&r)
	config := Client_Config {
		dial = {host = "127.0.0.1", port = 80},
	}
	settings, valid := client_config_resolve(config)
	testing.expect(t, valid)
	testing.expect_value(t, settings.head_timeout, CLIENT_DEFAULT_TIMEOUT)
	c := Client {
		_runtime = &r,
		_config  = settings,
	}
	now := deadline_after(&r, 0)
	none := client_tcp_deadline(&c, {})
	left := time.Duration(none.at - now.at)
	testing.expectf(t, left >= CLIENT_DEFAULT_TIMEOUT - time.Second && left <= CLIENT_DEFAULT_TIMEOUT + time.Second, "no deadline: %v", left)
	given := deadline_after(&r, 3 * time.Second)
	testing.expect_value(t, client_tcp_deadline(&c, given), given)
	testing.expect_value(t, CLIENT_H3_TIMEOUT, CLIENT_DEFAULT_TIMEOUT)
	testing.expect_value(t, CLIENT_DEFAULT_TIMEOUT, 30 * time.Second)

	config.head_timeout = 2 * time.Second
	c._config, valid = client_config_resolve(config)
	testing.expect(t, valid)
	now = deadline_after(&r, 0)
	left = time.Duration(client_tcp_deadline(&c, {}).at - now.at)
	testing.expectf(t, left >= time.Second && left <= 2 * time.Second + 100 * time.Millisecond, "head_timeout 2 s: %v", left)

	config.head_timeout = -time.Second
	_, valid = client_config_resolve(config)
	testing.expect(t, !valid, "a negative head_timeout is refused")
}

// The client dials one connection until it knows the origin's protocol, none
// while an HTTP/2 connection is up, and never more than max_connections.
@(test)
client_dials_within_its_limits :: proc(t: ^testing.T) {
	c := Client {
		_config = {protocols = {.HTTP1, .H2}, max_connections = 2},
	}
	get := Http_Request {
		method = .GET,
	}
	queued := [2]Client_Exchange{{_state = .Queued, _request = &get}, {_state = .Queued, _request = &get}}
	dialing := Client_Connection {
		state = .Dialing,
	}
	append(&c._exchanges, &queued[0], &queued[1])
	append(&c._conns, &dialing)
	defer delete(c._exchanges)
	defer delete(c._conns)

	testing.expect_value(t, client_dial_more(&c).kind, Error_Kind.None)
	testing.expect_value(t, len(c._conns), 1)

	// An HTTP/2 connection that takes new streams (a draining one does not
	// hold the requests back: client_dials_past_a_goaway).
	dialing.state = .H2
	dialing.h2._driver.engine_ready = true
	testing.expect(t, h2_client_open_allowed(&dialing.h2))
	testing.expect_value(t, client_dial_more(&c).kind, Error_Kind.None)
	testing.expect_value(t, len(c._conns), 1)

	busy := Client_Connection {
		state = .Busy,
	}
	dialing.state = .Busy
	c._known = true
	append(&c._conns, &busy)
	testing.expect_value(t, client_dial_more(&c).kind, Error_Kind.None)
	testing.expect_value(t, len(c._conns), 2)
}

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

// A wait the HTTP/1.1 exchange cannot arm fails the exchange with the
// Stream's error, once: the client does not resume in a loop.
@(test)
client_h1_wait_fails_the_exchange_when_its_wait_fails :: proc(t: ^testing.T) {
	yields, error, _ := run_on_task(t, proc(p: ^Wait_Probe) {
		stream: Stream
		failing_wait_stream(&stream)
		c := new(Client)
		defer free(c)
		x := new(Client_Exchange)
		defer free(x)
		x._state = .HTTP1
		h1 := &x._h1
		h1._self = h1
		h1._stream = &stream
		h1._request_finished = true
		for _ in 0 ..< 8 {
			if client_h1_wait(c, x) == .Yield {
				p.yields += 1
			}
		}
		p.error = h1._error
	})
	testing.expectf(t, yields <= 1, "yielded %d times", yields)
	testing.expect_value(t, error.kind, Error_Kind.Not_Initialized)
}

// client_exchange_destroy from a task that does not run the client is a
// programming error: it reaches wrong_task (a panic outside this test) and
// leaves the exchange alone. Before, it returned silently and the exchange
// stayed registered on the client.
@(test)
client_exchange_destroy_from_another_task_is_refused :: proc(t: ^testing.T) {
	wrong_task_observe_begin()
	_, _, kept := run_on_task(t, proc(p: ^Wait_Probe) {
		owner := new(Task)
		defer free(owner)
		c := new(Client)
		defer free(c)
		x := new(Client_Exchange)
		defer free(x)
		c._self = c
		c._task = owner
		x._self = x
		x._client = c
		client_exchange_destroy(x)
		p.flag = x._self == x
	})
	seen := wrong_task_observe_end()
	testing.expect_value(t, seen.calls, 1)
	testing.expect_value(t, seen.name, "client_exchange_destroy")
	testing.expect(t, kept, "the exchange was left alone")
}

Client_Refusal_Run :: struct {
	r:       ^Runtime,
	task:    Task,
	client:  Client,
	begun:   bool,
	request: Http_Request,
	x:       Client_Exchange,
	error:   Error,
	http:    Http_Error_Kind,
	done:    sync.Sema,
}

// http_url_parse accepts ws:// and wss://, but they are not HTTP requests: the
// unified client refuses them with .Invalid_Config and an .Invalid_URL http
// kind, as it refuses any URL it cannot send.
@(test)
client_refuses_websocket_urls :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 4, io_capacity = 8}).kind == .None)
	assert(start(&r).kind == .None)

	run := new(Client_Refusal_Run)
	defer free(run)
	run.r = &r
	run.task = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^Client_Refusal_Run)data
			c := &run.client
			if !run.begun {
				run.begun = true
				assert(client_begin(c, &run.task, {dial = {host = "127.0.0.1", port = 80}, protocols = {.HTTP1}}).kind == .None)
				for url in ([]string{"ws://127.0.0.1/", "wss://127.0.0.1/", "WS://127.0.0.1/"}) {
					run.request = {
						method = .GET,
						url    = url,
					}
					run.error = client_exchange_begin(c, &run.x, &run.request)
					run.http = client_exchange_failure(&run.x).http.kind
					if run.error.kind != .Invalid_Config || run.http != .Invalid_URL {
						break
					}
					client_exchange_destroy(&run.x)
				}
				_ = client_shutdown(c, {})
			}

			return client_resume(c)
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return client_cancel(&(cast(^Client_Refusal_Run)data).client)
		},
		on_done = proc(data: rawptr) {
			run := cast(^Client_Refusal_Run)data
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
	testing.expect_value(t, run.error.kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, run.http, Http_Error_Kind.Invalid_URL)

	testing.expect_value(t, wait_idle(&r).kind, Error_Kind.None)
	shutdown(&r)
	testing.expect_value(t, join(&r).kind, Error_Kind.None)
	testing.expect_value(t, destroy(&r).kind, Error_Kind.None)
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
