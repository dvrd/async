package async

import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import budget "budget"
import rt "runtime"

STREAMED_BYTES :: 300_000
STREAMED_CHUNK :: 16 << 10
STREAMED_UNREAD :: 6
STREAMED_UNREAD_BYTES :: 8 << 20

Streamed_Site :: struct {
	r:           Runtime,
	run:         Pool_Server,
	credentials: Pool_Credentials,
	store:       [1]^Certificate,
	h3:          H3_Pool,
	drain:       Pool_Drain,
	pools:       [1]^budget.Sharded_Pool,
	starved:     int,
	calls:       int,
	short:       sync.Sema,
	taken_back:  Exchange_Body,
	answered:    bool,
}

Streamed_Answer :: struct {
	x:               Exchange_Body,
	at, most, bytes: int,
}

Streamed_Client :: struct {
	task:      Task,
	client:    Client,
	config:    Client_Config,
	url:       string,
	begun:     bool,
	unread:    bool,
	leaving:   bool,
	requests:  [STREAMED_UNREAD]HTTP_Request,
	exchanges: [STREAMED_UNREAD]Client_Exchange,
	asked:     int,
	heads:     int,
	received:  int,
	wrong:     int,
	error:     Error,
	left:      bool,
	done:      sync.Sema,
}

streamed_octet :: proc(at: int) -> u8 {
	return u8(at * 7 + at / 251)
}

streamed_site_start :: proc(t: ^testing.T, site: ^Streamed_Site, handler: Handler, secure: bool) -> bool {
	testing.set_fail_timeout(t, 120 * time.Second)
	if !pool_credentials_load(t, &site.credentials) {
		return false
	}
	assert(h3_pool_init(&site.h3, {max_lanes = STREAMED_UNREAD}) == nil)
	assert(init(&site.r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	assert(start(&site.r) == nil)
	site.run.body = make([]u8, STREAMED_BYTES)
	for &octet, at in site.run.body do octet = streamed_octet(at)
	site.run.custom = handler
	site.store = { site.credentials.store }
	site.run.config = {protocols = {.HTTP1}, max_connections = 32}
	if secure {
		site.run.config.protocols = {.HTTP1, .HTTP2, .HTTP3}
		site.run.config.tls = Accept_TLS_Config{certificates = site.store[:]}
	}
	if !pool_server_start(t, &site.r, &site.run) {
		return false
	}
	site.pools = { &site.run.s._blocks.blocks }
	site.drain.pools = site.pools[:]
	return true
}

streamed_site_stop :: proc(t: ^testing.T, site: ^Streamed_Site) {
	pool_server_stop(t, &site.r, &site.run)
	testing.expect_value(t, h3_pool_destroy(&site.h3), nil)
	pool_drain_destroy(&site.drain)
	delete(site.run.body)
	pool_credentials_destroy(t, &site.credentials)
}

streamed_handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
	site := container_of(cast(^Pool_Server)user, Streamed_Site, "run")
	answer := cast(^Streamed_Answer)request.user
	sync.atomic_add(&site.calls, 1)
	if request_closed(request) {
		if answer != nil do exchange_destroy(&answer.x)
		return .Done
	}
	if answer == nil {
		answer = new(Streamed_Answer, request_allocator(request))
		request.user = answer
		switch request_path(request) {
		case "/unread":
			answer.bytes, answer.most = STREAMED_UNREAD_BYTES, STREAMED_UNREAD_BYTES
		case "/waiting":
			answer.bytes, answer.most = 2, 1
		case:
			answer.bytes, answer.most = STREAMED_BYTES, STREAMED_BYTES
		}
		assert(response_exchange_init(response, &answer.x) == nil)
		assert(exchange_respond(&answer.x, {status = .OK, content_length = i64(answer.bytes)}) == nil)
		assert(response_send(response, &answer.x) == nil)
		if request_path(request) == "/starved" {
			site.drain.give = false
			_ = pool_drain_resume(&site.drain)
		}
	}
	for answer.at < answer.most {
		rest := site.run.body[answer.at % STREAMED_BYTES:]
		piece := rest[:min(len(rest), answer.most - answer.at, STREAMED_CHUNK)]
		chunk, failed := owned_copy_bounded(piece, len(piece))
		assert(failed == nil)
		if exchange_submit(&answer.x, &chunk) != .Accepted {
			owned_destroy(&chunk)
			if exchange_retained_bytes(&answer.x) == 0 {
				if sync.atomic_add(&site.starved, 1) == 0 do sync.post(&site.short)
			}
			return .Waiting
		}
		answer.at += len(piece)
	}
	if answer.at == answer.bytes do _ = exchange_finish(&answer.x)

	return .Waiting
}

streamed_client_read :: proc(c: ^Streamed_Client) -> Error {
	buffer: [8192]u8
	for {
		n, error := client_exchange_read(&c.exchanges[0], buffer[:])
		for octet in buffer[:n] {
			c.wrong += int(octet != streamed_octet(c.received))
			sync.atomic_add(&c.received, 1)
		}
		if error != nil do return error
	}
}

streamed_client_resume :: proc(data: rawptr) -> Resume_Result {
	c := cast(^Streamed_Client)data
	if !c.begun {
		c.begun = true
		assert(client_begin(&c.client, &c.task, c.config) == nil)
	}
	wanted := STREAMED_UNREAD if c.unread else 1
	for !c.left {
		if c.heads == c.asked && c.asked < wanted {
			c.requests[c.asked] = {method = .GET, url = c.url}
			c.error = client_exchange_begin(&c.client, &c.exchanges[c.asked], &c.requests[c.asked])
			c.asked += 1
		}
		if c.error == nil && c.heads < c.asked {
			x := &c.exchanges[c.heads]
			_ = client_exchange_finish(x)
			_, c.error = client_exchange_head(x)
			if c.error == nil {
				c.heads += 1
				continue
			}
		} else if c.error == nil && !c.unread {
			c.error = streamed_client_read(c)
		}
		if c.error == .Pending do c.error = {}
		c.left = c.error != nil || sync.atomic_load(&c.leaving)
		if c.left {
			for &x in c.exchanges[:c.asked] do client_exchange_destroy(&x)
			_ = client_shutdown(&c.client, {})
		}
		break
	}

	return client_resume(&c.client)
}

streamed_client_start :: proc(site: ^Streamed_Site, c: ^Streamed_Client, protocol: Protocol) {
	c.config = {
		protocols = {protocol},
		max_connections = STREAMED_UNREAD,
		h3_pool = &site.h3,
		dial = {
			host = "127.0.0.1",
			port = server_quic_port(&site.run.s) if protocol == .HTTP3 else site.run.port,
			tls = Dial_TLS{server_name = "synthetic.invalid", root_cas = &site.credentials.roots},
		},
	}
	c.task = {
		data = c,
		resume = streamed_client_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return client_cancel(&(cast(^Streamed_Client)data).client)
		},
		on_done = proc(data: rawptr) {
			c := cast(^Streamed_Client)data
			client_destroy(&c.client)
			sync.post(&c.done)
		},
	}
	assert(spawn(&site.r, &c.task) == nil)
}

streamed_blocks :: proc(site: ^Streamed_Site) -> int {
	return server_memory(&site.run.s).pools[SERVER_POOL_REQUEST_BLOCK].used
}

@(test)
a_streamed_answer_goes_on_once_there_is_memory_again :: proc(t: ^testing.T) {
	site := new(Streamed_Site)
	defer free(site)
	if !streamed_site_start(t, site, streamed_handler, true) do return
	defer streamed_site_stop(t, site)

	for protocol in Protocol {
		site.starved = 0
		c := new(Streamed_Client)
		defer free(c)
		c.url = "https://127.0.0.1/starved"
		streamed_client_start(site, c, protocol)
		short := sync.sema_wait_with_timeout(&site.short, 10 * time.Second)
		testing.expectf(t, short, "%v: the answer never ran out of memory", protocol)
		time.sleep(3 * EXCHANGE_STORE_RETRY)
		began := time.tick_now()
		assert(pool_drain_run(t, &site.r, &site.drain, true))
		ended := sync.sema_wait_with_timeout(&c.done, 20 * time.Second)
		if !testing.expectf(t, ended, "%v: the answer never went on", protocol) {
			sync.atomic_store(&c.leaving, true)
			assert(cancel(&site.r, &c.task) == nil)
			sync.wait(&c.done)
		}
		testing.expectf(t, time.tick_since(began) < 5 * time.Second, "%v: the answer went on late", protocol)
		testing.expectf(t, c.error == .EOF, "%v: the answer ended with %v", protocol, c.error)
		testing.expectf(t, c.received == STREAMED_BYTES, "%v: %d octets arrived", protocol, c.received)
		testing.expectf(t, c.wrong == 0, "%v: %d octets were wrong", protocol, c.wrong)
	}
}

@(test)
streamed_answers_nobody_reads_count_and_come_back :: proc(t: ^testing.T) {
	site := new(Streamed_Site)
	defer free(site)
	if !streamed_site_start(t, site, streamed_handler, true) do return
	defer streamed_site_stop(t, site)
	each := EXCHANGE_DEFAULT_MAX_RETAINED_BYTES / REQUEST_BLOCK_BYTES

	for protocol in Protocol {
		before := streamed_blocks(site)
		c := new(Streamed_Client)
		defer free(c)
		c.url, c.unread = "https://127.0.0.1/unread", true
		streamed_client_start(site, c, protocol)
		held := 0
		for _ in 0 ..< 9000 {
			held = streamed_blocks(site) - before
			if held >= STREAMED_UNREAD * each do break
			time.sleep(5 * time.Millisecond)
		}
		testing.expectf(t, held >= STREAMED_UNREAD * each, "%v: only %d blocks are counted (%v, %d of %d answers)", protocol, held, c.error, c.heads, c.asked)
		testing.expectf(t, held <= STREAMED_UNREAD * budget.BLOCK_TALLY_KEPT.blocks, "%v: %d blocks are held", protocol, held)
		sync.atomic_store(&c.leaving, true)
		_ = wake(&site.r, &c.task)
		sync.wait(&c.done)
		for _ in 0 ..< 2000 {
			held = streamed_blocks(site) - before
			if held <= 0 do break
			time.sleep(5 * time.Millisecond)
		}
		testing.expectf(t, held <= 0, "%v: %d blocks never came back", protocol, held)
	}
}

@(test)
a_handler_that_waits_is_not_asked_again_and_again :: proc(t: ^testing.T) {
	site := new(Streamed_Site)
	defer free(site)
	if !streamed_site_start(t, site, streamed_handler, true) do return
	defer streamed_site_stop(t, site)

	for protocol in Protocol {
		c := new(Streamed_Client)
		defer free(c)
		c.url = "https://127.0.0.1/waiting"
		streamed_client_start(site, c, protocol)
		for _ in 0 ..< 2000 {
			if sync.atomic_load(&c.received) == 1 do break
			time.sleep(5 * time.Millisecond)
		}
		testing.expectf(t, sync.atomic_load(&c.received) == 1, "%v: the first octet never came", protocol)
		time.sleep(100 * time.Millisecond)
		before := sync.atomic_load(&site.calls)
		time.sleep(400 * time.Millisecond)
		calls := sync.atomic_load(&site.calls) - before
		testing.expectf(t, calls <= 2, "%v: the handler was called %d times for nothing", protocol, calls)
		sync.atomic_store(&c.leaving, true)
		_ = wake(&site.r, &c.task)
		sync.wait(&c.done)
	}
}

STREAMED_SOCKET_STAYS_FULL :: 500 * time.Millisecond

streamed_socket_fill :: proc(socket: Socket) {
	raw := rt.socket_reactor(socket).slots[u32(socket._token) - 1].socket
	junk: [16 << 10]u8
	full := time.tick_now()
	for time.tick_since(full) < STREAMED_SOCKET_STAYS_FULL {
		sent, error := net.send_tcp(raw, junk[:])
		if sent > 0 do full = time.tick_now()
		if error != nil do time.sleep(time.Millisecond)
	}
}

streamed_taking_back_handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
	site := container_of(cast(^Pool_Server)user, Streamed_Site, "run")
	x := &site.taken_back
	if request_closed(request) {
		exchange_destroy(x)
		x.state = .Finishing
		sync.post(&site.short)
		return .Done
	}
	if !site.answered {
		site.answered = true
		streamed_socket_fill(request._via.(Server_H1).connection._stream._socket)
		assert(response_exchange_init(response, x) == nil)
		assert(exchange_respond(x, {status = .OK, content_length = 0}) == nil)
		assert(response_send(response, x) == nil)
		assert(exchange_cancel(x))
	}

	return .Waiting
}

@(test)
an_exchange_its_handler_took_back_is_not_touched_again :: proc(t: ^testing.T) {
	site := new(Streamed_Site)
	defer free(site)
	if !streamed_site_start(t, site, streamed_taking_back_handler, false) do return
	defer streamed_site_stop(t, site)
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, site.run.port})
	assert(dialed == nil)
	defer net.close(socket)
	assert(net.set_option(socket, .Receive_Timeout, 10 * time.Second) == nil)
	_, asked := net.send_tcp(socket, transmute([]u8)string("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
	assert(asked == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&site.short, 10 * time.Second), "the handler heard of the end")

	buffer := make([]u8, 1 << 16)
	defer delete(buffer)
	for {
		n, error := net.recv_tcp(socket, buffer)
		if n <= 0 || error != nil do break
	}
	for _ in 0 ..< 1000 {
		if server_memory(&site.run.s).pools[SERVER_POOL_CONNECTION].used == 0 do break
		time.sleep(5 * time.Millisecond)
	}
	testing.expect_value(t, site.taken_back.state, Exchange_State.Finishing)
}
