package async

import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import budget "budget"
import http2 "http/v2"

UPLOADS :: 24
UPLOADS_FRAME :: 16384
UPLOADS_WINDOW :: 1 << 20

Upload_Site :: struct {
	r:       Runtime,
	run:     Pool_Server,
	drain:   Pool_Drain,
	pools:   [1]^budget.Sharded_Pool,
	reading: bool,
	begun:   int,
	taken:   int,
}

Upload_Stream :: struct {
	window:   int,
	sent:     int,
	received: int,
	answered: bool,
	reset:    bool,
	code:     http2.Error_Code,
}

Upload_Peer :: struct {
	socket:  net.TCP_Socket,
	text:    [dynamic]u8,
	window:  int,
	sent:    int,
	credits: int,
	streams: [2 * UPLOADS]Upload_Stream,
	closed:  bool,
}

uploads_handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
	site := container_of(cast(^Pool_Server)user, Upload_Site, "run")
	if request_path(request) == "/ws" do return pool_server_ws(&site.run, request, response)
	if request_closed(request) do return .Done
	if request.user == nil {
		request.user = site
		sync.atomic_add(&site.begun, 1)
	}
	if !sync.atomic_load(&site.reading) do return .Waiting
	buffer: [4096]u8
	for {
		n, error := request_body_read(request, buffer[:])
		sync.atomic_add(&site.taken, n)
		if error == .Pending do return .Waiting
		if error != nil do break
	}
	assert(response_bytes(response, .OK, nil) == nil)
	return .Done
}

uploads_start :: proc(t: ^testing.T, site: ^Upload_Site, peer: ^Upload_Peer) {
	testing.set_fail_timeout(t, 120 * time.Second)
	assert(init(&site.r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	assert(start(&site.r) == nil)
	site.run.custom = uploads_handler
	site.run.config = {protocols = {.HTTP2}, max_connections = 8, websocket = true}
	assert(pool_server_start(t, &site.r, &site.run))
	site.pools = { &site.run.s._blocks.blocks }
	site.drain.pools = site.pools[:]

	socket, failed := net.dial_tcp(net.Endpoint{net.IP4_Loopback, site.run.port})
	assert(failed == nil)
	peer.socket, peer.window = socket, int(http2.INITIAL_WINDOW_SIZE)
	assert(net.set_option(socket, .Receive_Timeout, 20 * time.Millisecond) == nil)
	for &stream in peer.streams do stream.window = int(http2.INITIAL_WINDOW_SIZE)
	wire: [dynamic]u8
	defer delete(wire)
	append(&wire, ..transmute([]u8)string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	pool_h2_frame(&wire, 4, 0, 0, nil)
	upload_write(peer, wire[:])
	upload_read(peer, 100 * time.Millisecond)
}

uploads_stop :: proc(t: ^testing.T, site: ^Upload_Site, peer: ^Upload_Peer) {
	net.close(peer.socket)
	delete(peer.text)
	for _ in 0 ..< 1000 {
		if upload_blocks(site) == 0 && upload_pledged(site) == 0 do break
		time.sleep(5 * time.Millisecond)
	}
	testing.expect_value(t, upload_blocks(site), 0)
	testing.expect_value(t, upload_pledged(site), 0)
	pool_server_stop(t, &site.r, &site.run)
	pool_drain_destroy(&site.drain)
}

upload_blocks :: proc(site: ^Upload_Site) -> int {
	return server_memory(&site.run.s).pools[SERVER_POOL_REQUEST_BLOCK].used
}

upload_pledged :: proc(site: ^Upload_Site) -> int {
	return sync.atomic_load(&site.run.s._blocks.blocks.pools[0].pledged)
}

upload_connection :: proc(site: ^Upload_Site) -> ^H2_Server {
	return site.run.s._connections[0].h2
}

upload_write :: proc(peer: ^Upload_Peer, wire: []u8) {
	sent, error := net.send_tcp(peer.socket, wire)
	peer.closed ||= error != nil || sent != len(wire)
}

UPLOAD_HEAD :: "\x83\x86\x84\x41\x09localhost"
UPLOAD_WEBSOCKET_HEAD :: "\x02\x07CONNECT\x86\x04\x03/ws\x01\x09localhost\x00\x09:protocol\x09websocket\x00\x15sec-websocket-version\x0213"

upload_open :: proc(peer: ^Upload_Peer, index: int, head := UPLOAD_HEAD) {
	wire: [dynamic]u8
	defer delete(wire)
	pool_h2_frame(&wire, 1, 4, u32(2 * index + 1), transmute([]u8)head)
	upload_write(peer, wire[:])
}

upload_send :: proc(peer: ^Upload_Peer, index, most: int, end := false, first := "") -> int {
	stream := &peer.streams[index]
	total := 0
	for total < most || end && total == most {
		n := min(most - total, stream.window, peer.window, UPLOADS_FRAME)
		last := end && total + n == most
		if n <= 0 && !last || peer.closed do break
		payload: [UPLOADS_FRAME]u8
		copy(payload[:], first)
		wire: [dynamic]u8
		defer delete(wire)
		pool_h2_frame(&wire, 0, u8(last), u32(2 * index + 1), payload[:n])
		upload_write(peer, wire[:])
		peer.window -= n
		stream.window -= n
		stream.sent += n
		peer.sent += n
		total += n
		if last do break
	}
	return total
}

upload_read :: proc(peer: ^Upload_Peer, patience: time.Duration) {
	buffer: [16384]u8
	began := time.tick_now()
	for time.tick_since(began) < patience && !peer.closed {
		n, error := net.recv_tcp(peer.socket, buffer[:])
		peer.closed = error == nil && n == 0
		append(&peer.text, ..buffer[:n])
		for len(peer.text) >= 9 {
			b := peer.text[:]
			size := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
			if len(b) < 9 + size do break
			upload_heard(peer, b[3], b[4], int(b[7]) << 8 | int(b[8]), b[9:][:size])
			remove_range(&peer.text, 0, 9 + size)
		}
	}
}

upload_heard :: proc(peer: ^Upload_Peer, kind, flags: u8, id: int, payload: []u8) {
	stream := &peer.streams[id / 2]
	switch kind {
	case 0:
		stream.received += len(payload)
	case 1:
		stream.answered = true
	case 3:
		stream.reset, stream.code = true, http2.Error_Code(payload[3])
	case 4:
		if flags & 1 != 0 do return
		wire: [dynamic]u8
		defer delete(wire)
		pool_h2_frame(&wire, 4, 1, 0, nil)
		upload_write(peer, wire[:])
	case 7:
		peer.closed = true
	case 8:
		credit := int(payload[0]) << 24 | int(payload[1]) << 16 | int(payload[2]) << 8 | int(payload[3])
		if id != 0 {
			stream.window += credit
			return
		}
		peer.window += credit
		peer.credits += 1
	}
}

upload_fill :: proc(peer: ^Upload_Peer, streams: int) {
	for quiet := 0; quiet < 5; quiet += 1 {
		before := peer.sent
		for i in 0 ..< streams do _ = upload_send(peer, i, UPLOADS_WINDOW)
		upload_read(peer, 40 * time.Millisecond)
		if peer.sent > before do quiet = 0
	}
}

@(test)
uploads_nobody_reads_come_out_of_the_blocks_of_requests :: proc(t: ^testing.T) {
	site, peer := new(Upload_Site), new(Upload_Peer)
	defer free(site)
	defer free(peer)
	uploads_start(t, site, peer)
	defer uploads_stop(t, site, peer)

	for i in 0 ..< UPLOADS do upload_open(peer, i)
	upload_fill(peer, UPLOADS)
	testing.expect_value(t, peer.sent, UPLOADS_WINDOW)
	s := upload_connection(site)
	held := upload_blocks(site)
	least := UPLOADS_WINDOW / http2.RECEIVE_CHUNK_MAX
	testing.expectf(t, held >= least && held <= least + 4 * UPLOADS, "%d blocks for %d octets", held, peer.sent)
	testing.expect_value(t, budget.block_tally_read(&s._tally).blocks, held)
	pledged := (UPLOADS_WINDOW - int(http2.INITIAL_WINDOW_SIZE)) / http2.RECEIVE_CHUNK_MAX
	testing.expectf(t, abs(upload_pledged(site) - pledged) <= 1, "%d blocks are pledged", upload_pledged(site))

	assert(pool_drain_run(t, &site.r, &site.drain, false))
	for _ in 0 ..< 100 {
		if 4 * budget.block_tally_read(&s._tally).blocks <= held do break
		upload_read(peer, 40 * time.Millisecond)
	}
	kept := budget.block_tally_read(&s._tally).blocks
	testing.expectf(t, 4 * kept <= held, "with nothing left for others the uploads keep %d blocks", kept)
	upload_read(peer, 200 * time.Millisecond)
	resets := 0
	for stream, i in peer.streams[:UPLOADS] {
		if !stream.reset do continue
		resets += 1
		testing.expectf(t, stream.code == .Cancel, "upload %d was reset with %v", i, stream.code)
	}
	testing.expect(t, !peer.closed && !peer.streams[0].reset, "the oldest upload has to stay")
	testing.expectf(t, resets >= UPLOADS / 2, "%d uploads were reset", resets)

	assert(pool_drain_run(t, &site.r, &site.drain, true))
	sync.atomic_store(&site.reading, true)
	octets := 0
	for i in 0 ..< UPLOADS {
		if peer.streams[i].reset do continue
		octets += peer.streams[i].sent
		_ = upload_send(peer, i, 0, end = true)
	}
	upload_read(peer, 300 * time.Millisecond)
	for stream, i in peer.streams[:UPLOADS] {
		testing.expectf(t, stream.reset || stream.answered, "upload %d was left alone", i)
	}
	testing.expect_value(t, sync.atomic_load(&site.taken), octets)
}

UPLOADS_PATIENCE :: 500

@(test)
an_upload_that_finds_no_memory_ends_alone :: proc(t: ^testing.T) {
	site, peer := new(Upload_Site), new(Upload_Peer)
	defer free(site)
	defer free(peer)
	uploads_start(t, site, peer)
	defer uploads_stop(t, site, peer)

	REFUSED :: 12
	for i in 0 ..= REFUSED do upload_open(peer, i)
	testing.expect_value(t, upload_send(peer, 0, 1000), 1000)
	for _ in 0 ..< UPLOADS_PATIENCE {
		if sync.atomic_load(&site.begun) == REFUSED + 1 do break
		upload_read(peer, 20 * time.Millisecond)
	}
	testing.expect_value(t, sync.atomic_load(&site.begun), REFUSED + 1)

	for i in 1 ..= REFUSED {
		assert(pool_drain_run(t, &site.r, &site.drain, false))
		testing.expect_value(t, upload_send(peer, i, UPLOADS_FRAME), UPLOADS_FRAME)
		for _ in 0 ..< UPLOADS_PATIENCE {
			if peer.streams[i].reset do break
			upload_read(peer, 20 * time.Millisecond)
		}
		testing.expectf(t, peer.streams[i].reset, "upload %d was not told", i)
		testing.expect_value(t, peer.streams[i].code, http2.Error_Code.Cancel)
	}
	testing.expect(t, !peer.closed && !peer.streams[0].reset, "an upload that held its octets was reset")
	inbound := &upload_connection(site)._driver.engine._state._inbound
	testing.expect_value(t, inbound._window - inbound._receive_window - inbound._receive_held, 1000)
	testing.expect_value(t, i64(peer.window), inbound._receive_window)

	assert(pool_drain_run(t, &site.r, &site.drain, true))
	sync.atomic_store(&site.reading, true)
	last := REFUSED + 1
	upload_open(peer, last)
	testing.expect_value(t, upload_send(peer, last, UPLOADS_FRAME, end = true), UPLOADS_FRAME)
	testing.expect_value(t, upload_send(peer, 0, 500, end = true), 500)
	for _ in 0 ..< UPLOADS_PATIENCE {
		if peer.streams[0].answered && peer.streams[last].answered do break
		upload_read(peer, 20 * time.Millisecond)
	}
	testing.expect(t, peer.streams[0].answered && peer.streams[last].answered, "the connection serves no more")
	testing.expect_value(t, sync.atomic_load(&site.taken), 1500 + UPLOADS_FRAME)
}

@(test)
a_connection_waits_quietly_until_it_may_send_more :: proc(t: ^testing.T) {
	site, peer := new(Upload_Site), new(Upload_Peer)
	defer free(site)
	defer free(peer)
	uploads_start(t, site, peer)
	defer uploads_stop(t, site, peer)

	assert(pool_drain_run(t, &site.r, &site.drain, false))
	assert(pool_drain_run(t, &site.r, &site.drain, true, 2 * budget.BLOCK_TALLY_KEPT.blocks))
	upload_open(peer, 0)
	upload_open(peer, 1)
	upload_fill(peer, 2)
	testing.expect_value(t, peer.sent, int(http2.INITIAL_WINDOW_SIZE))
	testing.expect_value(t, peer.credits, 0)
	s := upload_connection(site)
	passes := sync.atomic_load(&s._stats.passes)
	time.sleep(500 * time.Millisecond)
	passes = sync.atomic_load(&s._stats.passes) - passes
	testing.expectf(t, passes > 0 && passes <= 40, "%d passes in half a second", passes)

	assert(pool_drain_run(t, &site.r, &site.drain, true))
	upload_read(peer, 4 * EXCHANGE_STORE_RETRY)
	testing.expect_value(t, peer.credits, 1)
	testing.expect(t, upload_send(peer, 1, UPLOADS_FRAME) == UPLOADS_FRAME, "the second upload still waits")
	sync.atomic_store(&site.reading, true)
	for i in 0 ..< 2 do _ = upload_send(peer, i, 0, end = true)
	upload_read(peer, 300 * time.Millisecond)
	testing.expect(t, peer.streams[0].answered && peer.streams[1].answered)
	testing.expect_value(t, sync.atomic_load(&site.taken), peer.sent)
}

@(test)
a_websocket_that_finds_no_memory_ends_alone :: proc(t: ^testing.T) {
	site, peer := new(Upload_Site), new(Upload_Peer)
	defer free(site)
	defer free(peer)
	uploads_start(t, site, peer)
	defer uploads_stop(t, site, peer)
	sessions := proc(site: ^Upload_Site) -> int {
		return server_memory(&site.run.s).pools[SERVER_POOL_WS_SESSION].used
	}

	MESSAGE :: "\x82\xfe\x3e\x80\x00\x00\x00\x00"
	OCTETS :: len(MESSAGE) + 16000
	upload_open(peer, 0, UPLOAD_WEBSOCKET_HEAD)
	upload_read(peer, 200 * time.Millisecond)
	testing.expect(t, peer.streams[0].answered && sessions(site) == 1, "the WebSocket did not open")
	testing.expect_value(t, upload_send(peer, 0, OCTETS, first = MESSAGE), OCTETS)
	upload_read(peer, 200 * time.Millisecond)
	testing.expect(t, peer.streams[0].received > 16000, "the message did not come back")

	assert(pool_drain_run(t, &site.r, &site.drain, false))
	testing.expect_value(t, upload_send(peer, 0, OCTETS, first = MESSAGE), OCTETS)
	upload_read(peer, 200 * time.Millisecond)
	testing.expect(t, peer.streams[0].reset && peer.streams[0].code == .Cancel, "the WebSocket was not reset")
	testing.expect_value(t, sessions(site), 0)

	assert(pool_drain_run(t, &site.r, &site.drain, true))
	sync.atomic_store(&site.reading, true)
	upload_open(peer, 1)
	testing.expect_value(t, upload_send(peer, 1, UPLOADS_FRAME, end = true), UPLOADS_FRAME)
	upload_read(peer, 200 * time.Millisecond)
	testing.expect(t, peer.streams[1].answered && !peer.closed, "the connection serves no more")
}
