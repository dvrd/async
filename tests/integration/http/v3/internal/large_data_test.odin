package http3
import "shared:async/tls"
import "core:fmt"
import "core:os"
import "core:net"
import "shared:async/quic"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Raw_Body_Server :: struct {
	listener:                            Server,
	stop:                                bool,
	header:                              [16]u8,
	header_n, header_at, body_at, drops: int,
	headers:                             [1]Field,
}
raw_body_handler :: proc(data: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Raw_Body_Server)data
	s.headers = {{"content-length", "131072", false}}
	response^ = {
		status = 200,
		headers = s.headers[:],
		stream = {
			data = s,
			next = proc(data: rawptr, dst: []u8) -> (int, Stream_Status) {return 0, .Pending},
			drop = proc(data: rawptr) {p := cast(^Raw_Body_Server)data; p.drops += 1},
		},
	}

	return .Ready
}
raw_body_worker :: proc(s: ^Raw_Body_Server) {
	for !sync.atomic_load(&s.stop) {
		listener_step(&s.listener)

		for c in s.listener.peers {
			p := live_of(c)

			if p == nil || !p.adopted || p.dead {
				continue
			}

			for slot_at in 0 ..< LIVE_STREAMS {
				slot := live_slot_at(p, slot_at) or_continue
				if !slot.ready || slot.released || slot.response_at < slot.response_n {
					continue
				}

				if s.header_at < s.header_n {
					n, e := quic.write(&p.transport, slot.id, s.header[s.header_at:s.header_n], false)

					if e != .None && e != .Capacity {
						die(p, "raw header")
					}

					s.header_at += n
					continue
				}

				if s.body_at < 128 * 1024 {
					chunk: [256]u8

					for &v in chunk {
						v = 1
					}

					n, e := quic.write(&p.transport, slot.id, chunk[:], false)

					if e != .None && e != .Capacity {
						die(p, "raw data")
					}

					s.body_at += n
					continue
				}

				_, e := quic.write(&p.transport, slot.id, nil, true)

				if e == .None {
					slot.request.completed = true; slot.sent = true; live_release(p, slot, .Completed)
				}
			}
		}

		thread.yield()
	}
}
Large_Sink :: struct {
	bytes:          u64,
	finals, pauses: int,
	valid:          bool,
}
large_sink_write :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, Body_Status) {
	p := cast(^Large_Sink)data

	if final {
		p.finals += 1; return 0, .Ready
	}

	if p.pauses > 0 {
		p.pauses -= 1; return 0, .Pending
	}

	for v in chunk {
		if v != 1 {
			p.valid = false
		}
	}; p.bytes += u64(len(chunk)); return len(chunk), .Ready
}
// How long a 128 KiB exchange of these tests may take, and how long the
// incremental upload may go without moving its body on: hang guards, not
// throughput bounds. The incremental upload writes 256 octets a turn and a
// turn waits up to the lane's receive timeout (40 ms) for the server's ACKs,
// so a loaded host stretches its 512 turns from 1.6 s to over 20 s (at load
// 330-390 it moved about 5.5 KiB/s, 45 ms a turn) while every turn makes
// progress. curl gets 60 s (--max-time) for the same reason.
LARGE_DATA_WAIT :: 30 * time.Second

@(test)
h3_native_wire_streams_single_128k_data_frame_into_pending_sink :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	s := new(Raw_Body_Server)
	defer free(s)
	s.header_n, _ = varint_encode(s.header[:], FRAME_DATA)
	ln, e := varint_encode(s.header[s.header_n:], 128 * 1024)
	assert(e == nil)
	s.header_n += ln
	s.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = raw_body_handler,
		on_request_user = s,
	}

	port, ok := listener_listen(&s.listener)
	assert(ok)
	defer listener_close(&s.listener)
	worker := thread.create_and_start_with_poly_data(s, raw_body_worker)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&s.stop, true); thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	p := Large_Sink {
		valid  = true,
		pauses = 2,
	}

	sink := Body_Sink {
		data  = &p,
		write = large_sink_write,
	}

	result: Client_Result
	client_exchange_request(
		&result,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{
			method = "GET",
			target = "/",
			authority = "synthetic.invalid",
			body_sink = &sink,
			max_response_bytes = 256 * 1024,
		},
		roots.roots[:roots.count],
		time.time_add(time.now(), LARGE_DATA_WAIT),
	)
	sync.atomic_store(&s.stop, true)
	thread.join(worker)
	joined = true
	testing.expect_value(t, result.error, .None)
	testing.expect_value(t, result.received_bytes, 128 * 1024)
	testing.expect_value(t, result.body_len, 0)
	testing.expect(t, p.valid)
	testing.expect_value(t, p.bytes, 128 * 1024)
	testing.expect_value(t, p.finals, 1)
	testing.expect_value(t, s.drops, 1)
}

@(test)
h3_independent_curl_reads_single_large_data_frame :: proc(t: ^testing.T) {
	// curl's --max-time is 90 s for each of its runs, a hang guard.
	testing.set_fail_timeout(t, 240 * time.Second)
	peer_path, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	s := new(Raw_Body_Server)
	defer free(s)
	s.header_n, _ = varint_encode(s.header[:], FRAME_DATA)
	ln, e := varint_encode(s.header[s.header_n:], 128 * 1024)
	assert(e == nil)
	s.header_n += ln
	s.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = raw_body_handler,
		on_request_user = s,
	}

	port, ok := listener_listen(&s.listener)
	assert(ok)
	defer listener_close(&s.listener)
	worker := thread.create_and_start_with_poly_data(s, raw_body_worker)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&s.stop, true); thread.join(worker)
	}

	path := temp_path(fmt.tprintf("webtools392-large-%d.bin", port))
	output, oe := os.open(path, {.Read, .Write, .Create, .Trunc})
	assert(oe == nil)
	defer os.close(output)
	urlbuf: [100]u8
	url := fmt.bprintf(urlbuf[:], "https://127.0.0.1:%d/", port)
	process, pe := os.process_start(
		{
			command = []string {
				peer_path,
				"--http3-only",
				"--insecure",
				"--noproxy",
				"*",
				"--max-time",
				"90",
				"--connect-timeout",
				"60",
				"-sS",
				url,
			},
			stdout = output,
			stderr = output,
		},
	)
	assert(pe == nil)
	status, we := os.process_wait(process)
	sync.atomic_store(&s.stop, true)
	thread.join(worker)
	joined = true
	size, seek_error := os.seek(output, 0, .End)
	testing.expect(t, we == nil && status.exit_code == 0 && seek_error == nil)
	testing.expect_value(t, size, 128 * 1024)
}

Large_Request_Server :: struct {
	listener: Server,
	stop:     bool,
	calls:    int,
	valid:    bool,
}
large_request_handler :: proc(data: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Large_Request_Server)data
	s.calls += 1

	if r.method == "POST" {
		s.valid = len(r.body) == 128 * 1024

		for value in r.body {
			if value != 1 {
				s.valid = false
			}
		}
	}

	response^ = {
		status = 200,
		body   = transmute([]u8)string("upload-ok"),
	}

	return .Ready
}
@(test)
h3_native_wire_accepts_large_single_request_data_frame_incrementally :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	s := new(Large_Request_Server)
	defer free(s)
	s.listener.config = {
		endpoint         = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		max_request_body = 256 * 1024,
		// Not under test: the upload's own guard (LARGE_DATA_WAIT without
		// progress) bounds it, and at 5.5 KiB/s or less under load it can
		// outlast the default 30 s request budget.
		request_timeout  = 10 * LARGE_DATA_WAIT,
		on_request       = large_request_handler,
		on_request_user  = s,
	}

	port, ok := listener_listen(&s.listener)
	assert(ok)
	defer listener_close(&s.listener)
	worker := thread.create_and_start_with_poly_data(
		s,
		proc(p: ^Large_Request_Server) {for !sync.atomic_load(&p.stop) {listener_step(&p.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&s.stop, true); thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool: Pool
	defer pool_close(&pool)
	first: Client_Result
	pool_exchange_request(
		&first,
		&pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), LARGE_DATA_WAIT),
	)
	assert(first.error == .None)
	c := pool.slots[0].client
	c.want_id = c.next_bidi
	c.next_bidi += 4
	c.response_ready = false
	c.request_queued = false
	c.request_fin = true
	c.have_status = false
	c.status = 0
	c.header_count = 0
	c.header_bytes = 0
	c.body_len = 0
	c.received_bytes = 0
	c.request = {
		method    = "POST",
		target    = "/",
		authority = "synthetic.invalid",
	}

	c.deadline = time.tick_add(time.tick_now(), LARGE_DATA_WAIT)
	fields := []Field {
		{":method", "POST", false},
		{":scheme", "https", false},
		{":authority", "synthetic.invalid", false},
		{":path", "/", false},
		{"content-length", "131072", false},
	}

	block: [2048]u8
	bn, be, _ := headers_encode(&c.enc, c.want_id, block[:], fields, .Request)
	assert(be == nil)
	header: [4096]u8
	hn, he := frame_encode(header[:], FRAME_HEADERS, block[:bn])
	assert(he == nil)
	n, e := varint_encode(header[hn:], FRAME_DATA)
	assert(e == nil)
	hn += n
	n, e = varint_encode(header[hn:], 128 * 1024)
	assert(e == nil)
	hn += n
	at, body := 0, 0
	fin := false

	for !c.response_ready && !c.dead && !client_due(c) {
		before := at + body + int(fin)

		if at < hn {
			w, we := quic.write(&c.transport, c.want_id, header[at:min(hn, at + 256)], false)
			assert(we == .None || we == .Capacity)
			at += w
		} else if body < 128 * 1024 {
			chunk: [256]u8
			for &v in chunk {v = 1}
			w, we := quic.write(&c.transport, c.want_id, chunk[:], false)
			assert(we == .None || we == .Capacity)
			body += w
		} else if !fin {
			_, fe := quic.write(&c.transport, c.want_id, nil, true)

			if fe == .None {
				fin = true
			} else {
				assert(fe == .Capacity)
			}
		}

		// The guard counts from the last turn that moved the upload on.
		if at + body + int(fin) != before {
			c.deadline = time.tick_add(time.tick_now(), LARGE_DATA_WAIT)
		}

		if !client_pump(c) {
			break
		}
	}

	sync.atomic_store(&s.stop, true)
	thread.join(worker)
	joined = true
	testing.expect_value(t, c.err, .None)
	testing.expect(t, c.response_ready && s.valid)
	testing.expect_value(t, s.calls, 2)
	testing.expect_value(t, string(c.body[:c.body_len]), "upload-ok")
}
