package async_e2e

// What an idle TLS connection holds through the server's allocator, measured
// over 1,000 of them, each served one request and then left open: HTTP/1.1
// and HTTP/2. The load test (plan 143) found 32,181 bytes per idle HTTP/1.1
// connection and 198,505 per HTTP/2 connection at develop 1b10c4f1, enough
// to have an HTTP/2 server killed for memory on its way to 100k connections.

import "base:runtime"
import "core:log"
import "core:mem"
import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:time"
import "base:intrinsics"
import async "shared:async"
import hpack "shared:async/http/hpack"
import http2 "shared:async/http/v2"
import tls "shared:async/tls"

SIM_CONNECTIONS :: 1000
// The servers' memory_limit. The gauge counts what the connections hold on
// the heap, about 93 MB for SIM_CONNECTIONS idle HTTP/2 connections, past
// the stop line of the suites' 64 MiB default, beside the prefaulted pools
// (about two thirds of the limit). The connection share, a fifth of it,
// holds SIM_CONNECTIONS TLS connection slots (about 72 KB each, with their
// four reserve records). Both stay under the 95% shed line.
SIM_MEMORY_LIMIT :: 512 * 1024 * 1024

// What a block through the counting allocator (async.load_alloc) costs past
// its own bytes: the header and the padding that aligns it.
SIM_BLOCK :: size_of(async.Load_Header) + align_of(async.Load_Header) - 1
// What every idle TLS connection holds through the counting allocator: the
// TLS keys and engine, the Stream's bridge and its TLS state.
SIM_TLS_REQUIRED ::
	size_of(tls.Server_Async_Keys) + SIM_BLOCK +
	size_of(tls.Server_Async_Conn) + SIM_BLOCK +
	size_of(async.Stream_Bridge) + SIM_BLOCK +
	size_of(async.Stream_TLS) + SIM_BLOCK
// What an idle HTTP/1.1 TLS connection must hold: TLS and the
// Server_Connection. Its input and output buffers are a request block's,
// taken from the worker's pool at a request's first octet and given back
// once its response is written (h1_head_open).
SIM_H1_REQUIRED :: SIM_TLS_REQUIRED + size_of(async.Server_Connection)
// What an idle HTTP/2 TLS connection holds today, besides its engine
// (sim_h2_engine_bytes):
// - TLS, the Server_Connection, the H2_Server, its request record and one
//   spare stream record;
// - the driver's scratch as it starts: H2_FIELDS_INITIAL fields,
//   H2_NAMES_INITIAL name octets, H2_REAP_INITIAL handles to reap and
//   H2_REQUESTS_INITIAL request slots;
// - the output schedule, reserved at the start from the stream limit
//   (h2_server_reserve): its deadline heap and its index of the engine's
//   stream slots, one entry each for each of the 2 * streams requests the
//   connection may hold, in one block;
// - the three HPACK tables (the decoder's and the encoder's live table and
//   shadow), empty in a new engine, at most at their first growth:
//   TABLE_INITIAL_BYTES octets and TABLE_INITIAL_ENTRIES slots, for the
//   fields one request and its response indexed.
SIM_H2_REQUIRED_BESIDE_ENGINE ::
	SIM_TLS_REQUIRED +
	size_of(async.Server_Connection) + size_of(async.H2_Server) + size_of(async.Server_Request) +
	size_of(async.H2_Server_Stream) + SIM_BLOCK +
	async.H2_FIELDS_INITIAL * size_of(hpack.Field) + SIM_BLOCK +
	async.H2_NAMES_INITIAL + SIM_BLOCK +
	async.H2_REAP_INITIAL * size_of(http2.Stream_Handle) + SIM_BLOCK +
	async.H2_REQUESTS_INITIAL * size_of(rawptr) + SIM_BLOCK +
	2 * 2 * async.H2_SERVER_DEFAULT_LIMITS.streams * size_of(rawptr) + SIM_BLOCK +
	3 * (hpack.TABLE_INITIAL_BYTES + SIM_BLOCK) +
	3 * (hpack.TABLE_INITIAL_ENTRIES * size_of(hpack.Table_Entry) + SIM_BLOCK)

// What an idle HTTP/2 server engine holds once it served a request: what a
// new one holds, as the server's driver begins it (h2_driver_init: the
// default limits, up to 8 streams' metadata), its stream metadata, receive
// buffer and HPACK stage and wire, measured by beginning one; and the
// request header section the first request made and the engine keeps for
// the next (lifecycle's Detached_Pool, empty in a new engine):
// header_list_bytes octets and header_fields fields. Each block goes
// through the counting allocator. The bound so follows the engine's layout
// and defaults.
sim_h2_engine_bytes :: proc() -> int {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	limits := async.H2_SERVER_DEFAULT_LIMITS
	config := http2.Config {
		role                    = .Server,
		limits                  = limits,
		initial_stream_capacity = min(8, max(2, 2 * limits.streams)),
	}
	engine := new(http2.Connection, runtime.heap_allocator())
	defer free(engine, runtime.heap_allocator())
	assert(http2.connection_init(engine, config, {}, mem.tracking_allocator(&track)) == nil)
	bytes := int(track.current_memory_allocated) + len(track.allocation_map) * SIM_BLOCK
	_ = http2.connection_destroy(engine)
	section := limits.header_list_bytes + SIM_BLOCK + limits.header_fields * size_of(hpack.Field) + SIM_BLOCK
	return bytes + section
}

// Margin for the odd larger block: 2 KiB.
SIM_MARGIN :: 2048

// The connections the test opens under the address sanitizer, where each
// handshake costs several times as much: enough for the per-connection
// figure, in a minute rather than five.
SIM_CONNECTIONS_ASAN :: 200

// How many connections the test opens. Both tests of this file may run at
// once in one process, and each connection takes two descriptors (the
// server's socket and the client's): each test takes at most an eighth of
// the open-file limit, so the two together leave half of it to the rest of
// the process. The soft limit is raised toward 8 * SIM_CONNECTIONS when the
// hard limit allows.
sim_connections :: proc() -> int {
	want := posix.rlim_t(8 * SIM_CONNECTIONS)
	limit: posix.rlimit
	if posix.getrlimit(.NOFILE, &limit) != .OK {
		return 0
	}
	if limit.rlim_cur < want {
		limit.rlim_cur = min(want, limit.rlim_max)
		_ = posix.setrlimit(.NOFILE, &limit)
		_ = posix.getrlimit(.NOFILE, &limit)
	}
	count := min(SIM_CONNECTIONS, int(limit.rlim_cur) / 8)
	when .Address in ODIN_SANITIZER_FLAGS {
		count = min(count, SIM_CONNECTIONS_ASAN)
	}
	return count
}

// One client: a TLS connection that sent one request, was answered, and stays
// open. Its transport and Conn live with it.
Sim_Client :: struct {
	transport: net.TCP_Connection,
	conn:      tls.Conn,
	open:      bool,
}

// Reads HTTP/2 frames from conn until stream 1 ends: SETTINGS are acked,
// everything else is skipped. False on an end or a failure.
sim_h2_until_end :: proc(conn: ^tls.Conn) -> bool {
	buffer: [16384]u8
	have := 0
	for {
		for have >= 9 {
			length := int(buffer[0]) << 16 | int(buffer[1]) << 8 | int(buffer[2])
			if have < 9 + length {
				break
			}
			kind, flags := buffer[3], buffer[4]
			stream := (u32(buffer[5]) & 0x7f) << 24 | u32(buffer[6]) << 16 | u32(buffer[7]) << 8 | u32(buffer[8])
			if kind == 4 && flags & 1 == 0 {
				_, _ = tls.write(conn, transmute([]u8)string(H2I_SETTINGS_ACK))
			}
			if stream == 1 && (kind == 0 || kind == 1) && flags & 1 != 0 {
				return true
			}
			if kind == 3 || kind == 7 {
				return false
			}
			copy(buffer[:], buffer[9 + length:have])
			have -= 9 + length
		}
		n, error := tls.read(conn, buffer[have:])
		if error != nil || n <= 0 {
			return false
		}
		have += n
	}
}

// Opens count TLS connections to app, each served one GET (HTTP/1.1, or
// HTTP/2 when h2), and returns the server's tracked bytes per connection once
// they are all idle. Each idle connection must hold none of the record pool's
// buffers, which come from outside the tracked allocator: no staging, no
// ingress, no record.
sim_idle_bytes :: proc(t: ^testing.T, h2: bool, count: int) -> int {
	m := new(H2M_Tracker, runtime.heap_allocator())
	defer free(m, runtime.heap_allocator())
	mem.tracking_allocator_init(&m.track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&m.track)

	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = count + 64, io_capacity = 2 * count + 64}) == nil)
	assert(async.start(&r) == nil)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	protocol: async.Protocol = .HTTP2 if h2 else .HTTP1
	config := async.Server_Config {
		tls          = us_tls(app),
		protocols    = {protocol},
		allocator    = h2m_allocator(m),
		memory_limit = SIM_MEMORY_LIMIT,
		max_connections = count,
		http1        = {idle_timeout = 5 * time.Minute},
		http2        = {idle_timeout = 5 * time.Minute},
	}
	if !us_start(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
		return 0
	}
	roots := usl_roots()
	defer usl_roots_destroy(roots)
	alpn := [1]string{"h2" if h2 else "http/1.1"}
	client_config := tls.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
		next_protos = alpn[:],
	}
	base := h2m_settle_unpumped(m)
	clients := make([]Sim_Client, count, runtime.heap_allocator())
	defer delete(clients, runtime.heap_allocator())
	served := 0
	for &c, i in clients {
		socket, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
		if dialed != nil {
			// The cause, and no more dials: the connections so far are
			// closed below and the test fails on served.
			testing.expectf(t, false, "dial %d of %d failed: %v", i + 1, count, dialed)
			break
		}
		_ = net.set_option(socket, .Receive_Timeout, 2 * time.Second)
		c.transport.socket = socket
		if tls.client(&c.conn, net.tcp_connection(&c.transport), client_config, runtime.heap_allocator()) != nil {
			e2e_close_tcp(socket)
			continue
		}
		if tls.handshake_until(&c.conn, time.time_add(time.now(), 10 * time.Second)) != nil {
			_ = tls.abort(&c.conn)
			continue
		}
		c.open = true
		ok := false
		if h2 {
			_, _ = tls.write(&c.conn, transmute([]u8)string(H2I_PREFACE + H2I_SETTINGS))
			_, _ = tls.write(&c.conn, transmute([]u8)h2i_get(1, "/hello"))
			ok = sim_h2_until_end(&c.conn)
		} else {
			request := "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"
			_, _ = tls.write(&c.conn, transmute([]u8)request)
			buffer: [512]u8
			n, _ := tls.read(&c.conn, buffer[:])
			ok = n > 0 && string(buffer[:min(n, 12)]) == "HTTP/1.1 200"
		}
		if ok {
			served += 1
		}
		free_all(context.temp_allocator)
	}
	testing.expect_value(t, served, count)
	idle := h2m_settle_unpumped(m)
	per := (idle - base) / count
	holding, listed := 0, 0
	sync.lock(&app.server._mutex)
	for conn in app.server._connections {
		listed += 1
		holding += int(intrinsics.atomic_load(&conn._records.held) != 0)
	}
	sync.unlock(&app.server._mutex)
	testing.expect_value(t, listed, count)
	testing.expectf(t, holding == 0, "%d idle connections hold a pooled buffer", holding)
	for &c in clients {
		if c.open {
			_ = tls.abort(&c.conn)
		}
	}
	us_stop(t, app)
	us_end(t, app)
	testing.expect_value(t, h2m_current(m), 0)
	return per
}

// The heap an idle HTTP/1.1 TLS connection holds is what it requires
// (SIM_H1_REQUIRED, about 12.8 KB on 64-bit) and the margin. The TLS
// staging buffer, 16,439 octets of the 32,181 it held, is taken only while
// a read has plaintext, and the start buffers, a pooled request block, only
// while a request is read and answered, until the connection waits for the
// next.
@(test)
server_idle_http1_tls_connection_holds_what_it_requires :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	count := sim_connections()
	if !testing.expectf(t, count >= 100, "the open-file limit allows %d connections, fewer than 100", count) {
		return
	}
	per := sim_idle_bytes(t, false, count)
	log.infof("an idle HTTP/1.1 TLS connection holds %d bytes (required %d, bound %d)", per, SIM_H1_REQUIRED, SIM_H1_REQUIRED + SIM_MARGIN)
	testing.expectf(t, per <= SIM_H1_REQUIRED + SIM_MARGIN, "%d bytes per idle HTTP/1.1 connection", per)
}

// The heap an idle HTTP/2 TLS connection holds is what it requires
// (SIM_H2_REQUIRED_BESIDE_ENGINE and its engine) and the margin: its
// ingress is taken per read, its response scratch, request slots and reap
// list start small, the HPACK encoder's stage and the decoder's wire start
// at hpack.STAGE_INITIAL octets, and its HPACK tables grow only as fields
// are indexed.
@(test)
server_idle_http2_tls_connection_holds_what_it_requires :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	count := sim_connections()
	if !testing.expectf(t, count >= 100, "the open-file limit allows %d connections, fewer than 100", count) {
		return
	}
	per := sim_idle_bytes(t, true, count)
	required := SIM_H2_REQUIRED_BESIDE_ENGINE + sim_h2_engine_bytes()
	log.infof("an idle HTTP/2 TLS connection holds %d bytes (required %d, bound %d)", per, required, required + SIM_MARGIN)
	testing.expectf(t, per <= required + SIM_MARGIN, "%d bytes per idle HTTP/2 connection", per)
}
