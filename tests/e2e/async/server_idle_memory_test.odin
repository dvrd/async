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
import async "shared:async"
import tls "shared:async/tls"

SIM_CONNECTIONS :: 1000

// What an idle HTTP/1.1 TLS connection must hold, from plan 143's heap profile
// at 1,000 idle connections (each block through the counting allocator
// carries its header): the Server_Connection (3,128), the HTTP/1.1 input and
// output buffers (2,048 and 1,024), the TLS keys (4,455), the TLS engine
// (3,463), the Stream's bridge (1,167) and its TLS state (463).
SIM_H1_REQUIRED :: 3128 + 2048 + 1024 + 4455 + 3463 + 1167 + 463
// What an idle HTTP/2 TLS connection holds today, from the same profile:
// - TLS: keys 4,455, engine 3,463, bridge 1,167, Stream_TLS 463;
// - the server: Server_Connection 3,128, H2_Server 1,496, its record 552, one
//   spare request record 735;
// - the driver's scratch as it starts: fields 695, names 567, reap 183,
//   request slots 87;
// - HPACK: the encoder's stage and the decoder's wire at their initial size,
//   567 each; the three tables, 3 x (4,151 + 1,591);
// - the engine's request header section (lifecycle's Detached_Pool), 16,439
//   and 5,175;
// - the engine's receive buffer 16,439 and stream metadata 30,598
//   (src/http/v2/connection.odin, next to be made lazy).
SIM_H2_REQUIRED ::
	4455 + 3463 + 1167 + 463 +
	3128 + 1496 + 552 + 735 +
	695 + 567 + 183 + 87 +
	2 * 567 + 3 * (4151 + 1591) +
	16439 + 5175 +
	16439 + 30598
// Margin for allocator headers and the odd larger block: 2 KiB.
SIM_MARGIN :: 2048

// The soft limit of open files raised to n, for the server's and the
// clients' sockets; false when the hard limit is lower.
sim_raise_files :: proc(n: posix.rlim_t) -> bool {
	limit: posix.rlimit
	if posix.getrlimit(.NOFILE, &limit) != .OK {
		return false
	}
	if limit.rlim_cur >= n {
		return true
	}
	if limit.rlim_max < n {
		return false
	}
	limit.rlim_cur = n
	return posix.setrlimit(.NOFILE, &limit) == .OK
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

// Opens SIM_CONNECTIONS TLS connections to app, each served one GET (HTTP/1.1,
// or HTTP/2 when h2), and returns the server's tracked bytes per connection
// once they are all idle.
sim_idle_bytes :: proc(t: ^testing.T, h2: bool) -> int {
	m := new(H2M_Tracker, runtime.heap_allocator())
	defer free(m, runtime.heap_allocator())
	mem.tracking_allocator_init(&m.track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&m.track)

	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = SIM_CONNECTIONS + 64, io_capacity = 2 * SIM_CONNECTIONS + 64}) == nil)
	assert(async.start(&r) == nil)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	protocol: async.Protocol = .HTTP2 if h2 else .HTTP1
	if !us_start(t, app, &r, {tls = us_tls(app), protocols = {protocol}, allocator = h2m_allocator(m), http1 = {idle_timeout = 5 * time.Minute}, http2 = {idle_timeout = 5 * time.Minute}}) {
		us_stop(t, app)
		us_end(t, app)
		return 0
	}
	roots := usl_roots()
	defer usl_roots_destroy(roots)
	alpn := [1]string{"h2" if h2 else "http/1.1"}
	config := tls.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
		next_protos = alpn[:],
	}
	base := h2m_settle_unpumped(m)
	clients := make([]Sim_Client, SIM_CONNECTIONS, runtime.heap_allocator())
	defer delete(clients, runtime.heap_allocator())
	served := 0
	for &c in clients {
		socket := usl_dial(app.port)
		c.transport.socket = socket
		if tls.client(&c.conn, net.tcp_connection(&c.transport), config, runtime.heap_allocator()) != nil {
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
	testing.expect_value(t, served, SIM_CONNECTIONS)
	idle := h2m_settle_unpumped(m)
	per := (idle - base) / SIM_CONNECTIONS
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
// (SIM_H1_REQUIRED, 15,748 octets) and the margin: the TLS staging buffer,
// 16,439 octets of the 32,181 it held, is taken only while a read has
// plaintext.
@(test)
server_idle_http1_tls_connection_holds_what_it_requires :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	if !sim_raise_files(4 * SIM_CONNECTIONS) {
		log.warnf("the open-file limit is below %d: skipped", 4 * SIM_CONNECTIONS)
		return
	}
	per := sim_idle_bytes(t, false)
	log.infof("an idle HTTP/1.1 TLS connection holds %d bytes (required %d, bound %d)", per, SIM_H1_REQUIRED, SIM_H1_REQUIRED + SIM_MARGIN)
	testing.expectf(t, per <= SIM_H1_REQUIRED + SIM_MARGIN, "%d bytes per idle HTTP/1.1 connection", per)
}

// The heap an idle HTTP/2 TLS connection holds (SIM_H2_REQUIRED and the
// margin): its ingress is taken per read, its response scratch, request
// slots and reap list start small, and the HPACK encoder's stage and the
// decoder's wire start at hpack.STAGE_INITIAL octets.
@(test)
server_idle_http2_tls_connection_holds_what_it_requires :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	if !sim_raise_files(4 * SIM_CONNECTIONS) {
		log.warnf("the open-file limit is below %d: skipped", 4 * SIM_CONNECTIONS)
		return
	}
	per := sim_idle_bytes(t, true)
	log.infof("an idle HTTP/2 TLS connection holds %d bytes (required %d, bound %d)", per, SIM_H2_REQUIRED, SIM_H2_REQUIRED + SIM_MARGIN)
	testing.expectf(t, per <= SIM_H2_REQUIRED + SIM_MARGIN, "%d bytes per idle HTTP/2 connection", per)
}
