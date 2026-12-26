package async_e2e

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
import tls "shared:async/tls"

SIM_CONNECTIONS :: 1000
SIM_CONNECTIONS_ASAN :: 100
SIM_MEMORY_LIMIT :: 256 * 1024 * 1024
SIM_HEAP_MOST :: 2048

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

Sim_Client :: struct {
	transport: net.TCP_Connection,
	conn:      tls.Conn,
	open:      bool,
}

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
	store, store_error := async.certificate_from_pem(USL_P256_CERT, USL_P256_KEY, runtime.heap_allocator())
	assert(store_error == nil)
	app.store = store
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
	roots := usl_roots(USL_P256_CERT)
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
			testing.expectf(t, false, "dial %d of %d failed: %v", i + 1, count, dialed)
			break
		}
		_ = net.set_option(socket, .Receive_Timeout, UC_GUARD)
		c.transport.socket = socket
		if tls.client(&c.conn, net.tcp_connection(&c.transport), client_config, runtime.heap_allocator()) != nil {
			e2e_close_tcp(socket)
			continue
		}
		if tls.handshake_until(&c.conn, time.time_add(time.now(), UC_GUARD)) != nil {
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

@(test)
server_idle_http1_tls_connection_holds_what_it_requires :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	count := sim_connections()
	if !testing.expectf(t, count >= 100, "the open-file limit allows %d connections, fewer than 100", count) {
		return
	}
	per := sim_idle_bytes(t, false, count)
	log.infof("an idle HTTP/1.1 TLS connection holds %d bytes beside the plan (at most %d)", per, SIM_HEAP_MOST)
	testing.expectf(t, per <= SIM_HEAP_MOST, "%d bytes per idle HTTP/1.1 connection", per)
}

@(test)
server_idle_http2_tls_connection_holds_what_it_requires :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	count := sim_connections()
	if !testing.expectf(t, count >= 100, "the open-file limit allows %d connections, fewer than 100", count) {
		return
	}
	per := sim_idle_bytes(t, true, count)
	log.infof("an idle HTTP/2 TLS connection holds %d bytes beside the plan (at most %d)", per, SIM_HEAP_MOST)
	testing.expectf(t, per <= SIM_HEAP_MOST, "%d bytes per idle HTTP/2 connection", per)
}
