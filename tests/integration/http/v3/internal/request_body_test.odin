package http3

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

UPLOAD_SITE_BODY :: 1 << 20

Upload_Site :: struct {
	server:  Abuse_Server,
	store:   ^tls.Certificate,
	roots:   ^tls.Cert_Pool,
	pool:    ^Pool,
	client:  ^Client,
	open:    bool,
	taken:   int,
	bad_at:  int,
	done:    int,
	cut:     int,
	reasons: [Release_Reason]int,
}

upload_site_handler :: proc(
	user: rawptr,
	r: ^Server_Request,
	response: ^Server_Response,
) -> Response_Status {
	site := cast(^Upload_Site)user
	response^ = {
		status = .OK,
		body   = transmute([]u8)string("ok"),
	}

	if r.target == "/echo" {
		response^ = {
			status = .OK,
			stream = {data = r, next = upload_site_echo},
		}
		return .Ready
	}

	if r.target != "/held" {
		return .Ready
	}

	if !site.open {
		return .Pending
	}

	octets: [1024]u8

	for {
		taken, status := request_body_read(r, octets[:])

		for octet, at in octets[:taken] {
			if octet != e2e_byte(site.taken + at) && site.bad_at < 0 {
				site.bad_at = site.taken + at
			}
		}

		site.taken += taken

		if status == .Done {
			site.done += 1
			return .Ready
		}

		if status != .Chunk {
			return .Pending if status == .Pending else .Failed
		}
	}
}

upload_site_echo :: proc(data: rawptr, destination: []u8) -> (int, Stream_Status) {
	taken, status := request_body_read(cast(^Server_Request)data, destination)

	switch status {
	case .Chunk:
		return taken, .Chunk
	case .Pending:
		return 0, .Pending
	case .Done:
		return 0, .Done
	case .Refused, .Failed:
	}

	return 0, .Failed
}

upload_site_release :: proc(user: rawptr, r: ^Server_Request) {
	site := cast(^Upload_Site)user
	site.reasons[r.release_reason] += 1
	site.cut += int(!r.completed)
}

upload_site_begin :: proc(t: ^testing.T, site: ^Upload_Site, config: Live_Config) -> int {
	site.bad_at = -1
	site.store = retry_test_store(t)
	site.roots = abuse_roots()
	server := &site.server
	server.listener.config = config
	server.listener.config.endpoint = {net.IP4_Loopback, 0}
	server.listener.config.get_certificate = h3_test_get_certificate
	server.listener.config.get_certificate_user = site.store
	server.listener.config.on_request = upload_site_handler
	server.listener.config.on_request_user = site
	server.listener.config.on_request_release = upload_site_release
	port, ok := listener_listen(&server.listener)
	assert(ok)

	return port
}

upload_site_join :: proc(t: ^testing.T, site: ^Upload_Site, port: int) {
	site.pool = new(Pool)
	site.client = abuse_connect(t, &site.server, site.pool, port, site.roots)
}

upload_site_end :: proc(site: ^Upload_Site) {
	if site.pool != nil {
		pool_close(site.pool)
		free(site.pool)
	}

	listener_close(&site.server.listener)
	abuse_roots_free(site.roots)
	tls.certificate_destroy(site.store)
}

upload_site_step :: proc(site: ^Upload_Site) {
	abuse_drive(site.client, false)
	listener_step(&site.server.listener)
	thread.yield()
}

upload_site_live :: proc(site: ^Upload_Site) -> ^Live {
	for c in site.server.listener.peers {
		if live := live_of(c); live != nil && live.adopted && !live.dead {
			return live
		}
	}

	return nil
}

upload_site_unread :: proc(site: ^Upload_Site, id: u64) -> (octets: int) {
	live := upload_site_live(site)

	if live == nil {
		return 0
	}

	if slot := live_slot_find(live, id); slot != nil {
		octets = slot.contig - slot.parsed
	}

	if buffer := quic.find_buf(&live.transport, id); buffer != nil {
		octets += buffer.recv_n
	}

	return octets
}

Upload_Stream :: struct {
	id:    u64,
	size:  int,
	sent:  int,
	out:   [quic.CONNECTION_STREAM_BYTES]u8,
	at, n: int,
}

upload_stream :: proc(id: u64, target: string, size: int) -> (u: Upload_Stream) {
	block: [64]u8
	at := copy(block[:], []u8{0x00, 0x00, 0xd4, 0xd7, 0x51, u8(len(target))})
	at += copy(block[at:], target)
	at += copy(block[at:], []u8{0x50, 0x01, 'a'})
	u = {
		id   = id,
		size = size,
	}
	head, head_error := frame_encode(u.out[:], FRAME_HEADERS, block[:at])
	body, body_error := frame_header_encode(u.out[head:], FRAME_DATA, u64(size))
	assert(head_error == nil && body_error == nil)
	u.n = head + body

	return u
}

upload_stream_push :: proc(c: ^Client, u: ^Upload_Stream) {
	for {
		if u.at == u.n {
			if u.sent == u.size {
				return
			}

			u.at = 0
			u.n = min(len(u.out), u.size - u.sent)
			e2e_fill(u.out[:u.n], u.sent)
			u.sent += u.n
		}

		n, _ := bounded_stream_write(&c.transport, u.id, u.out[u.at:u.n], u.sent == u.size)
		u.at += n

		if n == 0 {
			return
		}
	}
}

upload_site_answer :: proc(site: ^Upload_Site, id: u64) -> (ended: bool) {
	scratch: [512]u8

	for {
		n, fin, error := quic.read(&site.client.transport, id, scratch[:])

		if error != .None || n == 0 {
			return fin
		}

		if fin {
			return true
		}
	}
}

upload_site_until :: proc(
	site: ^Upload_Site,
	u: ^Upload_Stream,
	wait: time.Duration,
	done: proc(site: ^Upload_Site, u: ^Upload_Stream) -> bool,
) -> bool {
	for began := time.tick_now(); time.tick_since(began) < wait; {
		if u != nil {
			upload_stream_push(site.client, u)
		}

		upload_site_step(site)

		if done(site, u) {
			return true
		}
	}

	return false
}

upload_site_held_body :: proc(t: ^testing.T, site: ^Upload_Site) {
	upload := upload_stream(4, "/held", UPLOAD_SITE_BODY)
	filled := upload_site_until(site, &upload, ABUSE_WAIT, proc(site: ^Upload_Site, u: ^Upload_Stream) -> bool {
		return upload_site_unread(site, u.id) > RECEIVE_STREAM_WINDOW - 4096
	})
	testing.expectf(t, filled, "the window of the held body never filled: %d octets of %d wait", upload_site_unread(site, 4), upload.sent)

	for _ in 0 ..< 200 {
		upload_stream_push(site.client, &upload)
		upload_site_step(site)
	}

	testing.expectf(t, upload_site_unread(site, 4) <= RECEIVE_STREAM_WINDOW, "%d octets wait for a handler that reads nothing", upload_site_unread(site, 4))
	testing.expectf(t, upload.sent < UPLOAD_SITE_BODY / 2, "the client sent %d octets nobody read", upload.sent)
	testing.expect_value(t, site.taken, 0)

	for id := u64(8); id < 48; id += 4 {
		testing.expect(t, abuse_get(site.client, id, "/"))
		answered := false

		for began := time.tick_now(); !answered && time.tick_since(began) < ABUSE_WAIT; {
			upload_site_step(site)
			answered = upload_site_answer(site, id)
		}

		if !testing.expectf(t, answered, "request %d waits for the body beside it", id / 4) {
			return
		}
	}

	site.open = true
	read := upload_site_until(site, &upload, ABUSE_WAIT, proc(site: ^Upload_Site, u: ^Upload_Stream) -> bool {
		return site.done > 0 && upload_site_answer(site, u.id)
	})
	testing.expectf(t, read, "the body ended at %d of %d octets", site.taken, upload.size)
	testing.expect_value(t, site.taken, UPLOAD_SITE_BODY)
	testing.expectf(t, site.bad_at < 0, "another octet at %d", site.bad_at)
	testing.expect_value(t, site.cut, 0)
	testing.expect(t, upload_site_live(site) != nil, "the connection ended")
}

@(test)
h3_a_body_nobody_reads_holds_its_client_and_nobody_else :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	site := new(Upload_Site)
	defer free(site)
	port := upload_site_begin(t, site, {})
	defer upload_site_end(site)
	upload_site_join(t, site, port)
	upload_site_held_body(t, site)
}

@(test)
h3_a_body_nobody_reads_leaves_a_resident_window_to_its_neighbours :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	blocks := pool_test_blocks(16, credit_test_resident(CREDIT_TEST_M))
	defer pool_test_blocks_free(blocks)
	site := new(Upload_Site)
	defer free(site)
	config := listener_config_default()
	config.resident_window_bytes = CREDIT_TEST_M.window
	config.resident_request_streams = CREDIT_TEST_M.requests
	config.resident_uni_streams = CREDIT_TEST_M.uni
	config.max_window_bytes = 1 << 20
	config.request_pool = &blocks.pool
	config.page_pool = &blocks.pages
	config.stream_store = {
		pool       = &blocks.streams,
		base       = raw_data(blocks.stream_region),
		blocks     = POOL_TEST_STREAM_BLOCKS,
		rings      = &blocks.rings,
		extensions = &blocks.extensions,
		flights    = &blocks.flights,
	}
	config.connection_pool = &blocks.connections
	port := upload_site_begin(t, site, config)
	defer upload_site_end(site)
	upload_site_join(t, site, port)
	pool_test_handover(blocks)
	upload_site_held_body(t, site)
}

@(test)
h3_octets_a_handler_leaves_unread_are_told_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	site := new(Upload_Site)
	defer free(site)
	port := upload_site_begin(t, site, {})
	defer upload_site_end(site)
	upload_site_join(t, site, port)
	upload := upload_stream(4, "/held", UPLOAD_SITE_BODY)
	filled := upload_site_until(site, &upload, ABUSE_WAIT, proc(site: ^Upload_Site, u: ^Upload_Stream) -> bool {
		return upload_site_unread(site, u.id) > RECEIVE_STREAM_WINDOW - 4096
	})

	if !testing.expect(t, filled, "the window of the held body never filled") {
		return
	}

	for _ in 0 ..< 200 {
		upload_stream_push(site.client, &upload)
		upload_site_step(site)
	}

	live := upload_site_live(site)
	slot := live_slot_find(live, upload.id)
	testing.expect(t, request_body_ready(&slot.request), "octets that arrived were not told")
	octet: [1]u8
	taken, status := request_body_read(&slot.request, octet[:])
	testing.expect(t, taken == 1 && status == .Chunk)
	received := live.transport.model.spaces[2].largest_recv

	for _ in 0 ..< 50 {
		abuse_drive(site.client, true)
		upload_site_step(site)

		if !testing.expect(t, !request_body_ready(&slot.request), "octets already told were told again") {
			return
		}
	}

	testing.expect(t, live.transport.model.spaces[2].largest_recv > received, "the connection had no pass")
}

@(test)
h3_a_client_that_falls_silent_in_its_body_loses_the_request_alone :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	GRACE :: time.Second
	site := new(Upload_Site)
	defer free(site)
	port := upload_site_begin(t, site, {body_min_rate = 1000, body_rate_grace = GRACE})
	defer upload_site_end(site)
	upload_site_join(t, site, port)
	silent := upload_stream(4, "/held", UPLOAD_SITE_BODY)
	n, error := quic.write(&site.client.transport, silent.id, silent.out[:silent.n], false)
	testing.expect(t, error == .None && n == silent.n)

	parked := time.tick_now()

	for time.tick_since(parked) < 2 * GRACE {
		upload_site_step(site)
	}

	testing.expect_value(t, site.cut, 0)
	site.open = true
	waited := time.tick_now()
	cut := upload_site_until(site, nil, ABUSE_WAIT, proc(site: ^Upload_Site, u: ^Upload_Stream) -> bool {
		_, reset := quic.receive_reset_error(&site.client.transport, 4)
		return reset
	})
	took := time.tick_since(waited)
	testing.expectf(t, cut && took >= GRACE, "cut %v after %v of silence", cut, took)
	code, _ := quic.receive_reset_error(&site.client.transport, 4)
	testing.expect_value(t, code, u64(Error_Code.H3_Request_Cancelled))
	testing.expect_value(t, site.reasons[.Deadline], 1)

	testing.expect(t, abuse_get(site.client, 8, "/"))
	answered := upload_site_until(site, nil, ABUSE_WAIT, proc(site: ^Upload_Site, u: ^Upload_Stream) -> bool {
		return upload_site_answer(site, 8)
	})
	testing.expect(t, answered && upload_site_live(site) != nil, "the connection ended with its request")
}

UPLOAD_SITE_ROUNDS :: 40

@(test)
h3_answers_before_the_bodies_end_leave_the_connection_whole :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	f := new(E2E)
	defer free(f)
	site := new(Upload_Site)
	defer free(site)
	config := Live_Config {
		max_request_body   = 1 << 20,
		on_request         = upload_site_handler,
		on_request_user    = site,
		on_request_release = upload_site_release,
	}

	if !e2e_start(t, f, config) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	assert(pool_init(pool, {max_lanes = 1}, context.allocator) == .None)
	result := new(Client_Result)
	defer free(result)

	for round in 0 ..< UPLOAD_SITE_ROUNDS {
		source := E2E_Upload {
			total    = 1 << 20,
			fail_at  = -1,
			short_at = -1,
		}
		upload := Upload_Source {
			data           = &source,
			read           = e2e_upload_read,
			content_length = 1 << 20,
		}

		if round % 2 == 1 {
			upload.read, upload.next = nil, e2e_upload_next
			upload.content_length = -1
		}

		e2e_exchange(f, pool, {method = "POST", target = "/", upload = &upload}, result = result)
		testing.expectf(t, result.error == .None && result.status == .OK && string(result.body[:result.body_len]) == "ok", "round %d: %v %q status %d", round, result.error, e2e_reason(result), result.status)
		testing.expectf(t, result.handshakes == 1, "round %d: another connection", round)
	}

	e2e_expect_idle(t, f, pool, "after answers before the bodies end")
	testing.expect_value(t, f.listener.admitted, u64(1))
	testing.expectf(t, f.death_count == 0, "the server ended a connection: %v", f.deaths[:f.death_count])
	sync.lock(&f.lock)
	testing.expect_value(t, site.reasons[.Completed], UPLOAD_SITE_ROUNDS)
	sync.unlock(&f.lock)
}

Upload_Echo :: struct {
	at:     int,
	back:   int,
	bad_at: int,
	ahead:  int,
}

upload_echo_next :: proc(data: rawptr, destination: []u8) -> (int, Upload_Status) {
	echo := cast(^Upload_Echo)data

	if echo.at == UPLOAD_SITE_BODY {
		return 0, .End
	}

	if echo.at - echo.back > RECEIVE_STREAM_WINDOW {
		return 0, .Pending
	}

	n := min(len(destination), UPLOAD_SITE_BODY - echo.at)
	e2e_fill(destination[:n], echo.at)
	echo.at += n

	return n, .Data
}

upload_echo_write :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, Body_Status) {
	echo := cast(^Upload_Echo)data

	for octet, at in chunk {
		if octet != e2e_byte(echo.back + at) && echo.bad_at < 0 {
			echo.bad_at = echo.back + at
		}
	}

	echo.back += len(chunk)
	echo.ahead = max(echo.ahead, UPLOAD_SITE_BODY - echo.at)

	return len(chunk), .Ready
}

@(test)
h3_an_answer_may_be_made_of_the_body_it_reads :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	f := new(E2E)
	defer free(f)
	site := new(Upload_Site)
	defer free(site)
	config := Live_Config {
		on_request         = upload_site_handler,
		on_request_user    = site,
		on_request_release = upload_site_release,
	}

	if !e2e_start(t, f, config) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	echo := Upload_Echo {
		bad_at = -1,
	}
	upload := Upload_Source {
		data           = &echo,
		next           = upload_echo_next,
		content_length = -1,
	}
	sink := Body_Sink {
		data  = &echo,
		write = upload_echo_write,
	}
	request := Client_Request {
		method             = "POST",
		target             = "/echo",
		upload             = &upload,
		body_sink          = &sink,
		max_response_bytes = 2 * UPLOAD_SITE_BODY,
	}
	e2e_exchange(f, pool, request, result = result)
	testing.expectf(t, result.error == .None && result.status == .OK, "%v %q status %d after %d octets", result.error, e2e_reason(result), result.status, echo.back)
	testing.expect_value(t, echo.back, UPLOAD_SITE_BODY)
	testing.expectf(t, echo.bad_at < 0, "another octet at %d", echo.bad_at)
	testing.expect(t, echo.ahead > 0, "the answer waited for the whole body")
	e2e_expect_idle(t, f, pool, "after an echo")
}
