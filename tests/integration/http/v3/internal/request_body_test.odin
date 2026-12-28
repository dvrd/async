package http3

import "core:fmt"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/budget"
import "shared:async/quic"
import "shared:async/tls"
import raw "../../../tests/support/quic_raw"

UPLOAD_SITE_BODY :: 1 << 20
UPLOAD_SITE_STORE :: 1024 * quic.STREAM_STORE_SHARE

Upload_Site :: struct {
	server:  Abuse_Server,
	store:   ^tls.Certificate,
	roots:   ^tls.Cert_Pool,
	pool:    ^Pool,
	client:  ^Client,
	open:    bool,
	first:   int,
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

	octets: [1024]u8

	for {
		if !site.open && int(uintptr(r.user_data)) >= site.first {
			return .Pending
		}

		taken, status := request_body_read(r, octets[:])
		r.user_data = rawptr(uintptr(r.user_data) + uintptr(taken))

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

upload_head :: proc(destination: []u8, target: string, size: int, declared: bool) -> int {
	block: [64]u8
	at := copy(block[:], []u8{0x00, 0x00, 0xd4, 0xd7, 0x51, u8(len(target))})
	at += copy(block[at:], target)
	at += copy(block[at:], []u8{0x50, 0x01, 'a'})

	if declared {
		text: [16]u8
		length := fmt.bprintf(text[:], "%d", size)
		at += copy(block[at:], []u8{0x54, u8(len(length))})
		at += copy(block[at:], length)
	}

	n, error := frame_encode(destination, FRAME_HEADERS, block[:at])
	assert(error == nil)

	return n
}

upload_stream :: proc(
	id: u64,
	target: string,
	size: int,
	declared := false,
) -> (u: Upload_Stream) {
	u = {
		id   = id,
		size = size,
	}
	head := upload_head(u.out[:], target, size, declared)
	body, error := frame_header_encode(u.out[head:], FRAME_DATA, u64(size))
	assert(error == nil)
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

upload_site_filled :: proc(site: ^Upload_Site, uploads: []Upload_Stream) -> int {
	QUIET :: 100
	last, quiet := -1, 0

	for began := time.tick_now(); quiet < QUIET && time.tick_since(began) < ABUSE_WAIT; {
		unread := 0

		for &upload in uploads {
			upload_stream_push(site.client, &upload)
			unread += upload_site_unread(site, upload.id)
		}

		upload_site_step(site)
		quiet = quiet + 1 if unread == last && unread > 0 else 0
		last = unread
	}

	return last
}

upload_site_beside :: proc(t: ^testing.T, site: ^Upload_Site, first: u64) {
	for id := first; id < first + 40; id += 4 {
		testing.expect(t, abuse_get(site.client, id, "/"))
		answered := false

		for began := time.tick_now(); !answered && time.tick_since(began) < ABUSE_WAIT; {
			upload_site_step(site)
			answered = upload_site_answer(site, id)
		}

		if !testing.expectf(t, answered, "request %d waits for the bodies beside it", id / 4) {
			return
		}
	}
}

upload_site_held_bodies :: proc(t: ^testing.T, site: ^Upload_Site, count, least, most: int) {
	uploads := make([]Upload_Stream, count)
	defer delete(uploads)

	for &upload, index in uploads {
		upload = upload_stream(4 + 4 * u64(index), "/held", UPLOAD_SITE_BODY)
	}

	unread := upload_site_filled(site, uploads)
	testing.expectf(
		t,
		unread >= least && unread <= most,
		"%d octets wait for handlers that do not read, not %d to %d",
		unread,
		least,
		most,
	)
	upload_site_beside(t, site, 4 + 4 * u64(count))
	site.open = true

	for began := time.tick_now(); site.done < count && time.tick_since(began) < ABUSE_WAIT; {
		for &upload in uploads {
			upload_stream_push(site.client, &upload)
		}

		upload_site_step(site)
	}

	testing.expect_value(t, site.done, count)
	testing.expect_value(t, site.taken, count * UPLOAD_SITE_BODY)
	testing.expectf(t, count > 1 || site.bad_at < 0, "another octet at %d", site.bad_at)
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
	held := STREAM_WINDOW_START
	upload_site_held_bodies(t, site, 1, held - 64, held)
}

upload_site_store :: proc(blocks: ^Pool_Test_Blocks) -> Live_Config {
	config := listener_config_default()
	config.request_pool = &blocks.pool
	config.record_pool = &blocks.records
	config.stream_store = {
		pool       = &blocks.streams,
		base       = raw_data(blocks.stream_region),
		blocks     = blocks.stream_blocks,
		pages      = &blocks.pages,
		flights    = &blocks.flights,
	}
	config.connection_pool = &blocks.connections

	return config
}

upload_site_on_store :: proc(t: ^testing.T, stream_blocks, count, first, least, most: int) {
	testing.set_fail_timeout(t, 180 * time.Second)
	blocks := pool_test_blocks(count + 16, stream_blocks = stream_blocks)
	defer pool_test_blocks_free(blocks)
	site := new(Upload_Site)
	defer free(site)
	site.first = first
	port := upload_site_begin(t, site, upload_site_store(blocks))
	defer upload_site_end(site)
	upload_site_join(t, site, port)
	pool_test_handover(blocks)
	upload_site_held_bodies(t, site, count, least, most)
	testing.expect_value(t, site.server.listener.refused_packets, u64(0))

	for began := time.tick_now(); time.tick_since(began) < ABUSE_WAIT; {
		if budget.block_pool_out(&blocks.streams) == 0 {
			break
		}

		upload_site_step(site)
	}

	testing.expect_value(t, budget.block_pool_out(&blocks.streams), 0)
}

@(test)
h3_bodies_nobody_reads_from_the_start_let_other_requests_pass :: proc(t: ^testing.T) {
	COUNT :: 8
	HELD :: STREAM_WINDOW_START
	upload_site_on_store(t, POOL_TEST_STREAM_BLOCKS, 1, 0, HELD - 64, HELD)
	upload_site_on_store(t, UPLOAD_SITE_STORE, COUNT, 0, COUNT * (HELD - 64), COUNT * HELD)
}

@(test)
h3_bodies_their_handlers_leave_behind_let_other_requests_pass :: proc(t: ^testing.T) {
	READ :: 100 << 10
	COUNT :: 3
	SHARE :: POOL_TEST_STREAM_BLOCKS / quic.STREAM_STORE_SHARE * quic.POOL_BLOCK
	LEAST :: STREAM_WINDOW_START
	upload_site_on_store(t, POOL_TEST_STREAM_BLOCKS, 1, READ, SHARE / 4, SHARE)
	upload_site_on_store(t, UPLOAD_SITE_STORE, COUNT, READ, COUNT * LEAST, COUNT * (LEAST + READ + 1024))
}

@(test)
h3_an_upload_that_says_its_length_is_told_no_limit_after_its_end :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	UPLOADS :: 60
	sizes := [?]int{52 << 10, 60 << 10, 110 << 10, 200 << 10, 400 << 10}
	site := new(Upload_Site)
	defer free(site)
	site.open = true
	port := upload_site_begin(t, site, {})
	defer upload_site_end(site)
	upload_site_join(t, site, port)
	late, told := 0, 0

	for round in 0 ..< UPLOADS {
		upload := upload_stream(4 * u64(round + 1), "/held", sizes[round % len(sizes)], true)
		began := time.tick_now()

		for site.done == round && time.tick_since(began) < ABUSE_WAIT {
			for _ in 0 ..< 2 {
				upload_stream_push(site.client, &upload)
				abuse_flush(site.client)
				listener_step(&site.server.listener)
			}

			buffer := quic.find_buf(&site.client.transport, upload.id)
			limit := buffer.send_limit
			ended := buffer.fin_sent
			abuse_drive(site.client, false)
			buffer = quic.find_buf(&site.client.transport, upload.id)

			if buffer != nil && buffer.send_limit > limit {
				told += 1
				late += int(ended)
			}
		}

		if !testing.expectf(t, site.done == round + 1, "upload %d did not end", round) {
			return
		}
	}

	testing.expect(t, told > 0, "no upload was told a limit")
	testing.expect_value(t, late, 0)
}

Held_Request :: enum {
	Never_Started,
	Answered_Early,
	Given_Up,
}

HELD_REQUEST :: 8
HELD_REQUEST_GAP :: 3 * quic.POOL_BLOCK
HELD_REQUEST_TIMEOUT :: 500 * time.Millisecond

held_request_send :: proc(c: ^Client, frame: []u8) {
	packet: [quic.K_MIN_INITIAL_DATAGRAM]u8
	credit_test_send(c, packet[:raw.application_seal(&c.transport, packet[:], frame)])
}

held_stream_octets :: proc(c: ^Client, id, offset: u64, octets: []u8, fin: bool) {
	frame: [quic.K_MIN_INITIAL_DATAGRAM]u8
	n, fitted := quic.encode_stream(frame[:], 0, id, offset, octets, fin)
	assert(fitted)
	held_request_send(c, frame[:n])
}

held_request_octets :: proc(c: ^Client, offset: int, octets: []u8, fin: bool) {
	held_stream_octets(c, HELD_REQUEST, u64(offset), octets, fin)
}

held_request_blocks :: proc(site: ^Upload_Site, wanted: bool, wait: time.Duration) -> (held: int) {
	live := upload_site_live(site)

	for began := time.tick_now(); time.tick_since(began) < wait; {
		listener_step(&site.server.listener)
		thread.yield()
		held = live.transport.streams.held[.Recv]

		if held > 0 == wanted {
			break
		}
	}

	return held
}

held_request_beside :: proc(t: ^testing.T, site: ^Upload_Site, id: u64) {
	testing.expect(t, abuse_get(site.client, id, "/"))
	answered := false

	for began := time.tick_now(); !answered && time.tick_since(began) < ABUSE_WAIT; {
		upload_site_step(site)
		answered = upload_site_answer(site, id)
	}

	testing.expect(t, answered, "a request whose stream a later one opened is not answered")
}

held_request_run :: proc(t: ^testing.T, kind: Held_Request) {
	LATE :: 1 << 14
	octets: [600]u8
	blocks := pool_test_blocks(16)
	defer pool_test_blocks_free(blocks)
	site := new(Upload_Site)
	defer free(site)
	config := upload_site_store(blocks)
	config.request_timeout = HELD_REQUEST_TIMEOUT if kind == .Never_Started else ABUSE_WAIT * 10
	port := upload_site_begin(t, site, config)
	defer upload_site_end(site)
	upload_site_join(t, site, port)
	pool_test_handover(blocks)
	client := site.client
	live := upload_site_live(site)
	began := time.tick_now()
	held_request_octets(client, HELD_REQUEST_GAP, octets[:], kind == .Answered_Early)
	testing.expectf(t, held_request_blocks(site, true, ABUSE_WAIT) > 0, "%v: nothing was held", kind)
	held_request_beside(t, site, HELD_REQUEST - 4)

	if kind != .Never_Started {
		wire: [128]u8
		target := "/held" if kind == .Given_Up else "/"
		head := upload_head(wire[:], target, 0, false)
		rest := HELD_REQUEST_GAP + len(octets) - head
		header, error := frame_header_encode(wire[head:], FRAME_DATA, u64(rest - 3))
		assert(error == nil && header == 3)
		held_request_octets(client, 0, wire[:head + header], false)
	}

	if kind == .Given_Up {
		slot := live_slot_find(live, HELD_REQUEST)

		for turned := time.tick_now(); time.tick_since(turned) < ABUSE_WAIT; {
			if slot.dispatched && !slot.unhandled {
				break
			}

			listener_step(&site.server.listener)
			thread.yield()
		}

		stop := [4]u8{0x05, HELD_REQUEST, 0x41, 0x0c}
		held_request_send(client, stop[:])
	}

	left := held_request_blocks(site, false, 4 * HELD_REQUEST_TIMEOUT)
	testing.expectf(t, left == 0, "%v: %d blocks are still held", kind, left)
	waited := time.tick_since(began)
	testing.expectf(
		t,
		kind != .Never_Started || waited >= HELD_REQUEST_TIMEOUT,
		"%v: cut after %v",
		kind,
		waited,
	)

	if kind != .Answered_Early {
		held_request_octets(client, LATE, octets[:], false)
	}

	held_request_octets(client, 0, octets[:100], false)
	_ = held_request_blocks(site, true, HELD_REQUEST_TIMEOUT / 4)
	left = live.transport.streams.held[.Recv]
	testing.expectf(t, left == 0, "%v: octets that came late take %d blocks", kind, left)
	over := live_slot_find(live, HELD_REQUEST)
	testing.expectf(t, over != nil && over.released, "%v: the client acknowledged the end", kind)
	testing.expectf(t, over == nil || over.memory.first == nil, "%v: the request keeps its own block", kind)
	testing.expect_value(t, live.open_requests, 0)
	testing.expectf(t, upload_site_live(site) != nil, "%v: the connection ended: %s", kind, live.reason)
	testing.expect_value(t, site.reasons[.Peer_Reset], int(kind == .Given_Up))
}

@(test)
h3_a_request_that_is_over_holds_nothing_though_its_client_sends_no_more :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)

	for kind in Held_Request {
		held_request_run(t, kind)
	}
}

@(test)
h3_gaps_in_the_one_way_streams_of_a_client_hold_little :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	LEAST :: PEER_UNI_STREAMS * 8
	MOST :: PEER_UNI_STREAMS * (10 + 1)
	blocks := pool_test_blocks(16)
	defer pool_test_blocks_free(blocks)
	site := new(Upload_Site)
	defer free(site)
	port := upload_site_begin(t, site, upload_site_store(blocks))
	defer upload_site_end(site)
	upload_site_join(t, site, port)
	pool_test_handover(blocks)
	client, live := site.client, upload_site_live(site)
	octet: [1]u8
	limit: u64

	for stream in u64(0) ..< PEER_UNI_STREAMS {
		id := stream << 2 | 2
		buffer := quic.find_buf(&live.transport, id)
		limit = uni_stream_window(live.config^)
		first := u64(1)

		if buffer != nil {
			limit = buffer.recv_credit
			first += buffer.recv_base
		}

		for at := first; at < limit; at += quic.POOL_BLOCK {
			held_stream_octets(client, id, at, octet[:], false)
		}

		held_stream_octets(client, id, limit - 1, octet[:], false)
	}

	held := 0

	for began := time.tick_now(); time.tick_since(began) < ABUSE_WAIT; {
		listener_step(&site.server.listener)
		thread.yield()

		if now := live.transport.streams.held[.Recv]; now > held {
			held = now
			began = time.tick_now()
		} else if held >= LEAST && time.tick_since(began) > 50 * time.Millisecond {
			break
		}
	}

	testing.expectf(t, held >= LEAST && held <= MOST, "%d blocks are held", held)
	testing.expect(t, upload_site_live(site) == live, "octets within the limits ended the connection")
	held_stream_octets(client, PEER_UNI_STREAMS << 2 - 2, limit, octet[:], false)

	for began := time.tick_now(); upload_site_live(site) != nil && time.tick_since(began) < ABUSE_WAIT; {
		listener_step(&site.server.listener)
		thread.yield()
	}

	testing.expect(t, upload_site_live(site) == nil, "an octet past the limit is taken")
}

Upload_Pieces :: struct {
	id:       u64,
	sent:     u64,
	wire:     [dynamic]u8,
	ends:     [dynamic]int,
	at, next: int,
	goes_on:  bool,
}

upload_piece_frame :: proc(u: ^Upload_Pieces, kind: u64, payload: []u8) {
	header: [16]u8
	n, error := frame_header_encode(header[:], kind, u64(len(payload)))
	assert(error == nil)
	append(&u.wire, ..header[:n])
	append(&u.wire, ..payload)
	append(&u.ends, len(u.wire))
}

upload_pieces :: proc(id: u64, size, frame, trailer: int, declared: bool) -> (u: Upload_Pieces) {
	head: [128]u8
	u.id = id
	append(&u.wire, ..head[:upload_head(head[:], "/held", size, declared)])
	append(&u.ends, len(u.wire))
	payload := make([]u8, max(frame, trailer + 5))
	defer delete(payload)

	for sent := 0; sent < size; {
		n := min(frame, size - sent)
		e2e_fill(payload[:n], sent)
		upload_piece_frame(&u, FRAME_DATA, payload[:n])
		sent += n
	}

	if trailer > 0 {
		assert(trailer >= 255 && trailer < 127 + 1 << 14)
		over := trailer - 127
		start := copy(payload, []u8{0x00, 0x00, 0x52, 0x7f, u8(over & 127 | 128), u8(over >> 7)})
		mem.set(raw_data(payload[start:]), 'a', trailer)
		upload_piece_frame(&u, FRAME_HEADERS, payload[:start + trailer])
	}

	return u
}

upload_pieces_free :: proc(u: ^Upload_Pieces) {
	delete(u.wire)
	delete(u.ends)
}

upload_pieces_push :: proc(c: ^Client, u: ^Upload_Pieces) {
	for u.next < len(u.ends) {
		end := u.ends[u.next]
		buffer := quic.find_buf(&c.transport, u.id)

		if buffer != nil && u.sent + u64(end) > buffer.send_limit {
			return
		}

		out := u.wire[u.at:min(end, u.at + quic.CONNECTION_STREAM_BYTES)]
		fin := !u.goes_on && u.at + len(out) == len(u.wire)
		n, _ := bounded_stream_write(&c.transport, u.id, out, fin)

		if n == 0 {
			return
		}

		u.at += n
		u.next += int(u.at == end)
	}
}

upload_pieces_arrive :: proc(t: ^testing.T, site: ^Upload_Site, round, size, frame, trailer: int, declared: bool) -> bool {
	upload := upload_pieces(4 * u64(round + 1), size, frame, trailer, declared)
	defer upload_pieces_free(&upload)
	site.taken = 0
	began := time.tick_now()

	for site.done == round && time.tick_since(began) < ABUSE_WAIT {
		upload_pieces_push(site.client, &upload)
		upload_site_step(site)
	}

	return testing.expectf(
		t,
		site.done == round + 1 && site.taken == size && site.bad_at < 0,
		"%d octets in frames of %d, a trailer of %d: the client waits at %d of %d",
		size,
		frame,
		trailer,
		upload.at,
		len(upload.wire),
	)
}

@(test)
h3_a_client_that_sends_whole_frames_is_never_left_waiting :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	blocks := pool_test_blocks(16)
	defer pool_test_blocks_free(blocks)
	site := new(Upload_Site)
	defer free(site)
	site.open = true
	port := upload_site_begin(t, site, upload_site_store(blocks))
	defer upload_site_end(site)
	upload_site_join(t, site, port)
	pool_test_handover(blocks)
	round := 0

	for declared in ([2]bool{false, true}) {
		for frame in ([4]int{100, 1000, 5000, 16 << 10}) {
			if !upload_pieces_arrive(t, site, round, 300 << 10, frame, 0, declared) {
				return
			}

			round += 1
		}
	}
}

@(test)
h3_a_client_that_sends_whole_control_frames_is_never_left_waiting :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	GREASE :: 0x21
	site := new(Upload_Site)
	defer free(site)
	port := upload_site_begin(t, site, {})
	defer upload_site_end(site)
	upload_site_join(t, site, port)
	control := quic.find_buf(&site.client.transport, site.client.control.id)
	pieces := Upload_Pieces {
		id      = control.id,
		sent    = control.send_base + u64(control.n),
		goes_on = true,
	}
	defer upload_pieces_free(&pieces)
	payload: [MAX_CONTROL_FRAME_PAYLOAD]u8

	for size := len(payload); size > 0; size -= 97 {
		upload_piece_frame(&pieces, GREASE, payload[:size])
	}

	all := pieces.sent + u64(len(pieces.wire))
	arrived, most := u64(0), u64(0)

	for began := time.tick_now(); arrived < all && time.tick_since(began) < ABUSE_WAIT; {
		upload_pieces_push(site.client, &pieces)
		upload_site_step(site)
		live := upload_site_live(site)

		if live == nil {
			break
		}

		buffer := quic.find_buf(&live.transport, pieces.id)
		arrived = buffer.recv_base
		most = max(most, buffer.recv_credit - arrived)
	}

	testing.expectf(t, arrived == all, "the client waits at %d of %d", arrived, all)
	testing.expect_value(t, most, uni_stream_window(listener_config_default()))
}

@(test)
h3_a_client_that_sends_whole_trailers_is_never_left_waiting :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	site := new(Upload_Site)
	defer free(site)
	site.open = true
	port := upload_site_begin(t, site, {})
	defer upload_site_end(site)
	upload_site_join(t, site, port)
	round := 0

	for declared in ([2]bool{false, true}) {
		for size := STREAM_WINDOW_START - 4 << 10; size <= STREAM_WINDOW_START; size += 512 {
			if !upload_pieces_arrive(t, site, round, size, 16 << 10, 3000, declared) {
				return
			}

			round += 1
		}
	}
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
		return upload_site_unread(site, u.id) >= STREAM_WINDOW_START - 64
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
