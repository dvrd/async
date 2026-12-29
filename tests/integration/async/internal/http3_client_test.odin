package async

import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import http "http"
import http3 "http/v3"
import quic "quic"
import rt "runtime"
import tls_api "tls"

Wrong_Task_Seen :: struct {
	calls: int,
	name:  string,
}

wrong_task_seen: Wrong_Task_Seen

wrong_task_lock: sync.Mutex

wrong_task_observe_begin :: proc() {
	sync.lock(&wrong_task_lock)
	wrong_task_seen = {}
	wrong_task_probe = proc(name: string) {
		wrong_task_seen.name = name
		sync.atomic_add(&wrong_task_seen.calls, 1)
	}
}

wrong_task_observe_end :: proc() -> Wrong_Task_Seen {
	seen := wrong_task_seen
	wrong_task_probe = nil
	sync.unlock(&wrong_task_lock)

	return seen
}

H3_Close_Probe :: struct {
	r:            ^Runtime,
	task:         Task,
	pool:         ^H3_Pool,
	begun:        Error,
	opened:       Error,
	kept:         bool,
	kept_one:     bool,
	refused:      Error,
	after_one:    Error,
	tunnel_freed: bool,
	done:         sync.Sema,
}

H3_Foreign_Destroy_Probe :: struct {
	r:      ^Runtime,
	owner:  Task,
	other:  Task,
	pool:   ^H3_Pool,
	tunnel: ^H3_Client_Tunnel,
	opened: Error,
	kept:   bool,
	done:   sync.Sema,
}

@(test)
h3_pool_destroy_refuses_live_users :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 2, io_capacity = 4}) == nil)
	testing.expect(t, start(&r) == nil)
	pool := new(H3_Pool)
	defer free(pool)
	testing.expect(t, h3_pool_init(pool, {}) == nil)
	p := new(H3_Close_Probe)
	defer free(p)
	p.r, p.pool = &r, pool
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Close_Probe)data
			dial := Dial_Config {
				host     = "127.0.0.1",
				port     = 443,
				deadline = deadline_after(p.r, 30 * time.Second),
				tls      = Dial_TLS{server_name = "example.invalid"},
			}
			x := new(H3_Exchange)
			defer free(x)
			request := http.Request {
				method = .GET,
				url    = "https://example.invalid/",
			}
			p.begun = h3_exchange_begin(p.pool, x, &p.task, &request, -1, dial)
			tunnel := new(H3_Client_Tunnel)
			defer free(tunnel)
			p.opened = h3_tunnel_open(p.pool, tunnel, &p.task, "example.invalid", "/chat", "websocket", nil, dial)

			p.refused = h3_pool_destroy(p.pool)
			p.kept = p.pool._self == p.pool
			h3_exchange_destroy(x)
			p.after_one = h3_pool_destroy(p.pool)
			p.kept_one = p.pool._self == p.pool
			h3_tunnel_destroy(tunnel)
			p.tunnel_freed = tunnel._self == nil
			h3_tunnel_destroy(tunnel)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Close_Probe)data).done)},
	}
	testing.expect(t, spawn(&r, &p.task) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the task finished")
	testing.expect_value(t, p.begun, nil)
	testing.expect_value(t, p.opened, nil)
	testing.expect(t, p.kept, "the pool stays while an exchange and a tunnel are on it")
	testing.expect(t, p.kept_one, "and while the tunnel is")
	testing.expect_value(t, p.refused, .Task_Busy)
	testing.expect_value(t, p.after_one, .Task_Busy)
	testing.expect(t, p.tunnel_freed, "h3_tunnel_destroy freed the open tunnel")
	testing.expect_value(t, h3_pool_destroy(pool), nil)
	testing.expect(t, pool._self == nil, "closed once both ended")
	testing.expect(t, wait_idle(&r) == nil)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

@(test)
h3_tunnel_destroy_from_another_task_is_refused :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 2, io_capacity = 4}) == nil)
	testing.expect(t, start(&r) == nil)
	pool := new(H3_Pool)
	defer free(pool)
	testing.expect(t, h3_pool_init(pool, {}) == nil)
	p := new(H3_Foreign_Destroy_Probe)
	defer free(p)
	p.r, p.pool = &r, pool
	p.tunnel = new(H3_Client_Tunnel)
	defer free(p.tunnel)
	p.owner = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Foreign_Destroy_Probe)data
			dial := Dial_Config {
				host     = "127.0.0.1",
				port     = 443,
				deadline = deadline_after(p.r, 30 * time.Second),
				tls      = Dial_TLS{server_name = "example.invalid"},
			}
			p.opened = h3_tunnel_open(p.pool, p.tunnel, &p.owner, "example.invalid", "/chat", "websocket", nil, dial)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Foreign_Destroy_Probe)data).done)},
	}
	p.other = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Foreign_Destroy_Probe)data
			h3_tunnel_destroy(p.tunnel)
			p.kept = p.tunnel._self == p.tunnel
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Foreign_Destroy_Probe)data).done)},
	}
	testing.expect(t, spawn(&r, &p.owner) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the owner ran")
	testing.expect_value(t, p.opened, nil)

	wrong_task_observe_begin()
	testing.expect(t, spawn(&r, &p.other) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the other task ran")
	seen := wrong_task_observe_end()
	testing.expect_value(t, seen.calls, 1)
	testing.expect_value(t, seen.name, "h3_tunnel_destroy")
	testing.expect(t, p.kept, "the other task's destroy left the tunnel alone")

	h3_tunnel_destroy(p.tunnel)
	testing.expect(t, p.tunnel._self == nil, "destroyed from no task")
	testing.expect_value(t, h3_pool_destroy(pool), nil)
	testing.expect(t, wait_idle(&r) == nil)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

H3_KEEPER_GUARD :: 45 * time.Second
H3_KEEPER_PINGS :: 16

h3_keeper_pool_destroy :: proc(t: ^testing.T, pool: ^H3_Pool) {
	start := time.tick_now()
	error := h3_pool_destroy(pool)
	for error == .Task_Busy && time.tick_since(start) < H3_KEEPER_GUARD {
		time.sleep(time.Millisecond)
		error = h3_pool_destroy(pool)
	}
	testing.expect_value(t, error, nil)
}

H3_Keeper_Server :: struct {
	listener: http3.Server,
	silent:   bool,
	quiet:    bool,
	stop:     bool,
	thread:   ^thread.Thread,
	store:    ^Certificate,
}

h3_keeper_server_start :: proc(t: ^testing.T, s: ^H3_Keeper_Server) -> (port: int, ok: bool) {
	store, loaded := certificate_from_pem(
		#load("../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../tests/testdata/credentials/rsa2048.pem"),
		context.allocator,
	)
	testing.expectf(t, loaded == nil, "credentials: %v", loaded)
	if loaded != nil {
		return 0, false
	}

	s.store = store
	s.listener.config = http3.listener_config_default()
	s.listener.config.endpoint = {net.IP4_Loopback, 0}
	s.listener.config.get_certificate = proc(hello: ^Client_Hello_Info, user: rawptr) -> ^Certificate {
		return cast(^Certificate)user
	}
	s.listener.config.get_certificate_user = store
	s.listener.config.on_request = proc(
		user: rawptr,
		r: ^http3.Server_Request,
		response: ^http3.Server_Response,
	) -> http3.Response_Status {
		response^ = {status = .OK, body = transmute([]u8)string("ok")}
		return .Ready
	}
	port, ok = http3.listener_listen(&s.listener)
	testing.expect(t, ok, "the listener began")
	if !ok {
		certificate_destroy(store)
		return 0, false
	}

	s.thread = thread.create_and_start_with_poly_data(s, proc(s: ^H3_Keeper_Server) {
		for !sync.atomic_load(&s.stop) {
			if sync.atomic_load(&s.silent) {
				sync.atomic_store(&s.quiet, true)
			} else {
				http3.listener_step(&s.listener)
			}
			thread.yield()
		}
	})

	return port, true
}

h3_keeper_server_silence :: proc(s: ^H3_Keeper_Server) {
	sync.atomic_store(&s.silent, true)
	for !sync.atomic_load(&s.quiet) {
		thread.yield()
	}
}

h3_keeper_server_stop :: proc(s: ^H3_Keeper_Server) {
	sync.atomic_store(&s.stop, true)
	thread.join(s.thread)
	thread.destroy(s.thread)
	http3.listener_close(&s.listener)
	certificate_destroy(s.store)
}

H3_Keeper_Run :: struct {
	r:               ^Runtime,
	task:            Task,
	pool:            ^H3_Pool,
	roots:           ^Cert_Pool,
	port:            int,
	url:             [64]u8,
	request:         http.Request,
	x:               H3_Exchange,
	stage:           int,
	status:          int,
	body:            [8]u8,
	body_n:          int,
	error:           Error,
	destroy_on_task: bool,
	cache:           ^Session_Cache,
	first_destroy:   Error,
	destroy_tries:   int,
	destroyed:       Error,
	done:            sync.Sema,
}

h3_keeper_run_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^H3_Keeper_Run)data
	x := &run.x
	if run.stage == 0 {
		dial := Dial_Config {
			host     = "127.0.0.1",
			port     = run.port,
			deadline = deadline_after(run.r, H3_KEEPER_GUARD),
			tls      = Dial_TLS{server_name = "synthetic.invalid", root_cas = run.roots, client_session_cache = run.cache},
		}
		url := fmt.bprintf(run.url[:], "https://synthetic.invalid:%d/", run.port)
		run.request = {method = .GET, url = url}
		if error := h3_exchange_begin(run.pool, x, &run.task, &run.request, -1, dial); error != nil {
			run.error = error
			return .Done
		}
		if error := h3_exchange_finish(x); error != nil {
			run.error = error
			h3_exchange_destroy(x)
			return .Done
		}
		run.stage = 1
	}

	for run.stage == 1 {
		if head, error := h3_exchange_head(x); error == nil {
			run.status = int(head.status)
			for {
				n, read := h3_exchange_read(x, run.body[run.body_n:])
				run.body_n += n
				if read == .EOF {
					h3_exchange_destroy(x)
					run.stage = 2
					break
				}
				if read == .Pending {
					break
				}
				if read != nil {
					run.error = read
					h3_exchange_destroy(x)
					return .Done
				}
			}
		} else if error != .Pending {
			run.error = error
			h3_exchange_destroy(x)
			return .Done
		}

		if run.stage == 1 {
			if result := h3_exchange_resume(x); result != .Done {
				return result
			}
		}
	}

	if !run.destroy_on_task {
		return .Done
	}

	error := h3_pool_destroy(run.pool)
	if run.destroy_tries == 0 {
		run.first_destroy = error
	}
	run.destroy_tries += 1
	if error == .Task_Busy {
		return .Yield
	}
	run.destroyed = error

	return .Done
}

h3_keeper_destroy_run :: proc(t: ^testing.T, destroy_on_task: bool) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
	server := new(H3_Keeper_Server)
	defer free(server)
	port, listening := h3_keeper_server_start(t, server)
	if !listening {
		return
	}
	defer h3_keeper_server_stop(server)

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 4, io_capacity = 8}) == nil)
	testing.expect(t, start(&r) == nil)
	roots: Cert_Pool
	added, roots_error := cert_pool_parse(&roots, #load("../tests/testdata/credentials/rsa2048-valid.pem"))
	testing.expect(t, added && roots_error == nil, "the trust roots loaded")
	defer cert_pool_destroy(&roots)
	pool := new(H3_Pool)
	defer free(pool)
	testing.expect_value(t, h3_pool_init(pool, {allocator = mem.tracking_allocator(&track)}), nil)

	run := new(H3_Keeper_Run)
	defer free(run)
	run.r, run.pool, run.roots, run.port = &r, pool, &roots, port
	run.destroy_on_task = destroy_on_task
	run.task = {
		data    = run,
		resume  = h3_keeper_run_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Keeper_Run)data).done)},
	}
	testing.expect(t, spawn(&r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, H3_KEEPER_GUARD)
	testing.expect(t, finished, "the exchange finished")
	testing.expect_value(t, run.error, nil)
	testing.expect_value(t, run.status, 200)
	testing.expect_value(t, string(run.body[:run.body_n]), "ok")

	if destroy_on_task {
		testing.expect_value(t, run.first_destroy, Error(.Task_Busy))
		testing.expect_value(t, run.destroyed, nil)
	} else {
		first := h3_pool_destroy(pool)
		testing.expect_value(t, first, Error(.Task_Busy))
		testing.expect(t, pool._self == pool, "a refused destroy closed nothing")
		h3_keeper_pool_destroy(t, pool)
	}

	testing.expect(t, pool._self == nil, "the pool was destroyed")
	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect_value(t, len(track.bad_free_array), 0)
	testing.expect(t, wait_idle(&r) == nil)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

@(test)
h3_pool_destroy_waits_for_the_keeper_from_a_thread :: proc(t: ^testing.T) {
	h3_keeper_destroy_run(t, false)
}

@(test)
h3_pool_destroy_waits_for_the_keeper_from_a_task :: proc(t: ^testing.T) {
	h3_keeper_destroy_run(t, true)
}

@(test)
h3_pool_keeper_serves_an_idle_lane :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 4 * H3_KEEPER_GUARD)
	server := new(H3_Keeper_Server)
	defer free(server)
	port, listening := h3_keeper_server_start(t, server)
	if !listening {
		return
	}
	defer h3_keeper_server_stop(server)

	r: Runtime
	testing.expect(t, init(&r, {workers = 2, task_capacity = 4, io_capacity = 8}) == nil)
	testing.expect(t, start(&r) == nil)
	roots: Cert_Pool
	added, roots_error := cert_pool_parse(&roots, #load("../tests/testdata/credentials/rsa2048-valid.pem"))
	testing.expect(t, added && roots_error == nil, "the trust roots loaded")
	defer cert_pool_destroy(&roots)
	pool := new(H3_Pool)
	defer free(pool)
	idle :: 1500 * time.Millisecond
	out_of_reach :: time.Hour
	testing.expect_value(t, h3_pool_init(pool, {idle = {timeout = out_of_reach}}), nil)

	run := new(H3_Keeper_Run)
	defer free(run)
	defer {
		h3_keeper_pool_destroy(t, pool)
		testing.expect(t, wait_idle(&r) == nil)
		shutdown(&r)
		testing.expect(t, join(&r) == nil)
		testing.expect(t, destroy(&r) == nil)
	}
	run.r, run.pool, run.roots, run.port = &r, pool, &roots, port
	run.task = {
		data    = run,
		resume  = h3_keeper_run_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Keeper_Run)data).done)},
	}
	testing.expect(t, spawn(&r, &run.task) == nil)
	sync.sema_wait(&run.done)
	testing.expect_value(t, run.error, nil)
	testing.expect_value(t, run.status, 200)

	h3_keeper_server_silence(server)
	sync.lock(&pool._mutex)
	lane: ^http3.Client
	for slot in pool._pool.slots {
		if slot.client != nil && !slot.client.dead {
			lane = slot.client
		}
	}
	testing.expect(t, lane != nil, "the exchange left an open lane")
	if lane != nil {
		lane.transport.idle.peer_ms = u64(out_of_reach / time.Millisecond)
		testing.expect_value(t, quic.queue_ping(&lane.transport), quic.Connection_Error.None)
	}
	if k := pool._keeper; k != nil {
		k._at = rt.clock_tick()
		_ = wake(k._runtime, &k._task)
	}
	sync.unlock(&pool._mutex)
	if lane == nil {
		return
	}

	probes := 0
	open := true
	start := time.tick_now()
	for probes == 0 && open && time.tick_since(start) < H3_KEEPER_GUARD {
		time.sleep(time.Millisecond)
		sync.lock(&pool._mutex)
		open = false
		for slot in pool._pool.slots {
			if slot.client == lane && !lane.dead {
				open = true
				probes = lane.transport.model.pto_count
			}
		}
		sync.unlock(&pool._mutex)
	}
	testing.expect(t, probes > 0, "the lane's probe timeout fired with no exchange on it")
	testing.expect(t, open, "the lane stayed open under an idle timeout out of its reach")
	if probes == 0 || !open {
		return
	}

	sync.lock(&pool._mutex)
	lane.transport.idle.peer_ms = u64(idle / time.Millisecond)
	if k := pool._keeper; k != nil {
		k._at = rt.clock_tick()
		_ = wake(k._runtime, &k._task)
	}
	sync.unlock(&pool._mutex)

	closed := false
	ended := false
	start = time.tick_now()
	for !(closed && ended) && time.tick_since(start) < H3_KEEPER_GUARD {
		time.sleep(time.Millisecond)
		sync.lock(&pool._mutex)
		closed = true
		for slot in pool._pool.slots {
			if slot.client == lane && !lane.dead {
				closed = false
			}
		}
		ended = pool._keeper != nil && pool._keeper._live && pool._keeper._parked
		sync.unlock(&pool._mutex)
	}
	testing.expect(t, closed, "the idle timeout closed the lane")
	testing.expect(t, ended, "the keeper parked once no lane was open")
}

H3_Keeper_Site :: struct {
	r:     Runtime,
	roots: Cert_Pool,
	pool:  ^H3_Pool,
}

h3_keeper_site_start :: proc(
	t: ^testing.T,
	site: ^H3_Keeper_Site,
	config: H3_Pool_Config = {},
	workers := 2,
) {
	testing.expect(t, init(&site.r, {workers = workers, task_capacity = 4, io_capacity = 8}) == nil)
	testing.expect(t, start(&site.r) == nil)
	added, roots_error := cert_pool_parse(&site.roots, #load("../tests/testdata/credentials/rsa2048-valid.pem"))
	testing.expect(t, added && roots_error == nil, "the trust roots loaded")
	site.pool = new(H3_Pool)
	testing.expect_value(t, h3_pool_init(site.pool, config), nil)
}

h3_keeper_site_stop :: proc(t: ^testing.T, site: ^H3_Keeper_Site) {
	h3_keeper_pool_destroy(t, site.pool)
	free(site.pool)
	testing.expect(t, wait_idle(&site.r) == nil)
	shutdown(&site.r)
	testing.expect(t, join(&site.r) == nil)
	testing.expect(t, destroy(&site.r) == nil)
	cert_pool_destroy(&site.roots)
}

h3_keeper_site_get :: proc(t: ^testing.T, site: ^H3_Keeper_Site, port: int, r: ^Runtime = nil) -> bool {
	run := new(H3_Keeper_Run)
	defer free(run)
	run.r = r if r != nil else &site.r
	run.pool, run.roots, run.port = site.pool, &site.roots, port
	run.task = {
		data    = run,
		resume  = h3_keeper_run_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Keeper_Run)data).done)},
	}
	testing.expect(t, spawn(run.r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, H3_KEEPER_GUARD)

	return testing.expectf(t, finished && run.status == 200, "the exchange: %v %d", run.error, run.status)
}

h3_keeper_lane :: proc(site: ^H3_Keeper_Site, port: int) -> ^http3.Client {
	for slot in site.pool._pool.slots {
		if c := slot.client; c != nil && !c.dead && c.peer.port == port {
			return c
		}
	}

	return nil
}

@(test)
h3_pool_keeper_serves_past_a_failing_lane :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
	servers: [2]^H3_Keeper_Server
	ports: [2]int
	for &server, i in servers {
		server = new(H3_Keeper_Server)
		listening: bool
		ports[i], listening = h3_keeper_server_start(t, server)
		if !listening {
			return
		}
	}
	defer for server in servers {
		h3_keeper_server_stop(server)
		free(server)
	}

	site := new(H3_Keeper_Site)
	defer free(site)
	h3_keeper_site_start(t, site, {max_lanes = 2})
	defer h3_keeper_site_stop(t, site)
	if !h3_keeper_site_get(t, site, ports[0]) || !h3_keeper_site_get(t, site, ports[1]) {
		return
	}

	h3_keeper_server_silence(servers[1])
	sync.lock(&site.pool._mutex)
	probed := h3_keeper_lane(site, ports[1])
	testing.expect(t, probed != nil, "the second lane is open")
	if probed != nil {
		testing.expect_value(t, quic.queue_ping(&probed.transport), quic.Connection_Error.None)
	}
	sync.unlock(&site.pool._mutex)
	if probed == nil {
		return
	}
	_ = wake(&site.r, &site.pool._keeper._task)
	time.sleep(100 * time.Millisecond)

	sync.lock(&site.pool._mutex)
	failing := h3_keeper_lane(site, ports[0])
	testing.expect(t, failing != nil, "the first lane is open")
	if failing != nil {
		null := posix.open("/dev/null", {.WRONLY})
		testing.expect(t, null >= 0, "/dev/null opened")
		testing.expect(t, posix.dup2(null, posix.FD(failing.socket)) >= 0, "the lane's socket is replaced")
		posix.close(null)
		failing.pending_output.n = 1
		http3.udp_keep_pending(&failing.pending_output, []u8{0})
		failing.pending_output.peer = failing.peer
		failing.pending_output.mtu_probe = false
		testing.expect_value(t, failing.pending_output.n, 1)
		failing.shutdown.close_started = true
	}
	probes := probed.transport.model.pto_count
	site.pool._keeper._at = rt.clock_tick()
	sync.unlock(&site.pool._mutex)
	_ = wake(&site.r, &site.pool._keeper._task)

	failed, probed_since := false, false
	start := time.tick_now()
	for !(failed && probed_since) && time.tick_since(start) < H3_KEEPER_GUARD {
		time.sleep(10 * time.Millisecond)
		sync.lock(&site.pool._mutex)
		failed = failing == nil || failing.dead
		probed_since = probed.dead || probed.transport.model.pto_count > probes
		sync.unlock(&site.pool._mutex)
	}
	testing.expect(t, failed, "the lane that cannot send ended")
	testing.expect(t, probed_since, "the lane after it was served: its probe timeout fired")

	sync.lock(&site.pool._mutex)
	passes := site.pool._keeper._passes
	sync.unlock(&site.pool._mutex)
	time.sleep(time.Second)
	sync.lock(&site.pool._mutex)
	ran := site.pool._keeper._passes - passes
	sync.unlock(&site.pool._mutex)
	testing.expectf(t, ran < 200, "the keeper ran %d passes in a second", ran)
}

@(test)
h3_pool_closes_a_lane_whose_handshake_was_abandoned :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
	server := new(H3_Keeper_Server)
	defer free(server)
	sync.atomic_store(&server.silent, true)
	port, listening := h3_keeper_server_start(t, server)
	if !listening {
		return
	}
	defer h3_keeper_server_stop(server)

	site := new(H3_Keeper_Site)
	defer free(site)
	h3_keeper_site_start(t, site)
	defer h3_keeper_site_stop(t, site)

	roots := new(Cert_Pool)
	added, roots_error := cert_pool_parse(roots, #load("../tests/testdata/credentials/rsa2048-valid.pem"))
	testing.expect(t, added && roots_error == nil, "the trust roots loaded")
	run := new(H3_Abandon_Run)
	defer free(run)
	run.r, run.pool, run.roots, run.port = &site.r, site.pool, roots, port
	run.task = {
		data    = run,
		resume  = h3_abandon_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Abandon_Run)data).done)},
	}
	testing.expect(t, spawn(&site.r, &run.task) == nil)
	time.sleep(200 * time.Millisecond)
	sync.atomic_store(&run.stop, true)
	_ = wake(&site.r, &run.task)
	testing.expect(t, sync.sema_wait_with_timeout(&run.done, H3_KEEPER_GUARD), "the exchange was abandoned")
	testing.expect(t, run.begun, "the exchange took a lane")

	sync.lock(&site.pool._mutex)
	for slot in site.pool._pool.slots {
		if c := slot.client; c != nil {
			testing.expect(t, c.dead, "the abandoned lane closed with its exchange")
		}
	}
	sync.unlock(&site.pool._mutex)
	cert_pool_destroy(roots)
	free(roots)
	time.sleep(300 * time.Millisecond)
}

H3_Abandon_Run :: struct {
	r:       ^Runtime,
	task:    Task,
	pool:    ^H3_Pool,
	roots:   ^Cert_Pool,
	port:    int,
	url:     [64]u8,
	request: http.Request,
	x:       H3_Exchange,
	started: bool,
	begun:   bool,
	stop:    bool,
	done:    sync.Sema,
}

h3_abandon_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^H3_Abandon_Run)data
	if !run.started {
		run.started = true
		dial := Dial_Config {
			host     = "127.0.0.1",
			port     = run.port,
			deadline = deadline_after(run.r, H3_KEEPER_GUARD),
			tls      = Dial_TLS{server_name = "synthetic.invalid", root_cas = run.roots},
		}
		run.request = {method = .GET, url = fmt.bprintf(run.url[:], "https://synthetic.invalid:%d/", run.port)}
		if h3_exchange_begin(run.pool, &run.x, &run.task, &run.request, -1, dial) != nil {
			return .Done
		}
		_ = h3_exchange_finish(&run.x)
	}
	run.begun = run.begun || run.x._begun
	if sync.atomic_load(&run.stop) {
		h3_exchange_destroy(&run.x)
		return .Done
	}

	return h3_exchange_resume(&run.x)
}

@(test)
h3_pool_keeper_moves_off_a_stopping_runtime :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
	server := new(H3_Keeper_Server)
	defer free(server)
	port, listening := h3_keeper_server_start(t, server)
	if !listening {
		return
	}
	defer h3_keeper_server_stop(server)

	site := new(H3_Keeper_Site)
	defer free(site)
	h3_keeper_site_start(t, site)
	defer h3_keeper_site_stop(t, site)
	other: Runtime
	testing.expect(t, init(&other, {workers = 1, task_capacity = 4, io_capacity = 8}) == nil)
	testing.expect(t, start(&other) == nil)
	if !h3_keeper_site_get(t, site, port, &other) {
		shutdown(&other)
		_ = join(&other)
		_ = destroy(&other)
		return
	}

	sync.lock(&site.pool._mutex)
	testing.expect(t, site.pool._keeper != nil && site.pool._keeper._live && site.pool._keeper._runtime == &other, "the keeper runs on the exchange's runtime")
	shutdown(&other)
	h3_keeper_arm(site.pool, &site.r)
	sync.unlock(&site.pool._mutex)
	testing.expect(t, join(&other) == nil)

	sync.lock(&site.pool._mutex)
	moved := site.pool._keeper != nil && site.pool._keeper._live && site.pool._keeper._runtime == &site.r
	sync.unlock(&site.pool._mutex)
	testing.expect(t, moved, "the keeper moved to the runtime that gave the lane back")
	testing.expect(t, destroy(&other) == nil)
}

@(test)
h3_pool_keeper_keeps_an_idle_lane_s_rtt :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
	server := new(H3_Keeper_Server)
	defer free(server)
	port, listening := h3_keeper_server_start(t, server)
	if !listening {
		return
	}
	defer h3_keeper_server_stop(server)

	site := new(H3_Keeper_Site)
	defer free(site)
	h3_keeper_site_start(t, site)
	defer h3_keeper_site_stop(t, site)

	rounds :: 2
	pings: [rounds]int
	latest: [rounds]i64
	smoothed: [rounds]i64
	for round in 0 ..< rounds {
		if !h3_keeper_site_get(t, site, port) {
			return
		}
		arrived := false
		for !arrived && pings[round] < H3_KEEPER_PINGS {
			pings[round] += 1
			acknowledged: bool
			arrived, acknowledged = h3_keeper_ping(site, port)
			if !testing.expectf(t, acknowledged, "round %d: the idle lane took in the acknowledgment of ping %d", round, pings[round]) {
				return
			}
		}
		sync.lock(&site.pool._mutex)
		if lane := h3_keeper_lane(site, port); lane != nil {
			latest[round] = lane.transport.model.latest_rtt
			smoothed[round] = lane.transport.model.smoothed_rtt
		}
		sync.unlock(&site.pool._mutex)
		if !testing.expectf(t, arrived, "round %d: the keeper served the idle lane only at its timers while %d pings were acknowledged, so the lane's RTT takes in the wait for a timer: latest %d us, smoothed %d us", round, pings[round], latest[round], smoothed[round]) {
			return
		}
	}
	log.infof("after each exchange the keeper served the idle lane's input as it arrived within %v pings; the lane's RTT then: latest %v us, smoothed %v us", pings, latest, smoothed)
}

h3_keeper_ping :: proc(site: ^H3_Keeper_Site, port: int) -> (arrived, acknowledged: bool) {
	application :: int(quic.Space.Application)
	sync.lock(&site.pool._mutex)
	lane := h3_keeper_lane(site, port)
	keeper := site.pool._keeper
	if lane == nil || keeper == nil || quic.queue_ping(&lane.transport) != .None {
		sync.unlock(&site.pool._mutex)
		return false, false
	}
	first := lane.transport.model.spaces[application].next_send
	arrivals := keeper._arrivals
	keeper._at = rt.clock_tick()
	_ = wake(keeper._runtime, &keeper._task)
	sync.unlock(&site.pool._mutex)

	start := time.tick_now()
	for lane != nil && !acknowledged && time.tick_since(start) < H3_KEEPER_GUARD {
		time.sleep(time.Millisecond)
		sync.lock(&site.pool._mutex)
		lane = h3_keeper_lane(site, port)
		if lane != nil {
			space := lane.transport.model.spaces[application]
			acknowledged = space.has_largest_acked && space.largest_acked >= first
		}
		arrived = keeper._arrivals > arrivals
		sync.unlock(&site.pool._mutex)
	}

	return
}

@(test)
h3_pool_keeper_watches_the_lane_that_took_its_slot :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
	server := new(H3_Keeper_Server)
	defer free(server)
	port, listening := h3_keeper_server_start(t, server)
	if !listening {
		return
	}
	defer h3_keeper_server_stop(server)

	site := new(H3_Keeper_Site)
	defer free(site)
	h3_keeper_site_start(t, site, {max_lanes = 1})
	defer h3_keeper_site_stop(t, site)
	if !h3_keeper_site_get(t, site, port) || !h3_keeper_watched(site, port) {
		return
	}

	sync.lock(&site.pool._mutex)
	site.pool._pool.lanes += 1
	site.pool._pool.slots[0].lane = site.pool._pool.lanes
	_ = wake(site.pool._keeper._runtime, &site.pool._keeper._task)
	sync.unlock(&site.pool._mutex)
	testing.expect(t, h3_keeper_watched(site, port), "the keeper watches the lane now in the slot")
}

h3_keeper_watched :: proc(site: ^H3_Keeper_Site, port: int) -> bool {
	start := time.tick_now()
	for time.tick_since(start) < H3_KEEPER_GUARD {
		sync.lock(&site.pool._mutex)
		watched := false
		if k := site.pool._keeper; k != nil {
			for slot, i in site.pool._pool.slots {
				c := slot.client
				if c != nil && !c.dead && c.peer.port == port {
					watched = k._watches[i]._watched && k._watches[i]._lane == slot.lane
				}
			}
		}
		sync.unlock(&site.pool._mutex)
		if watched {
			return true
		}
		time.sleep(5 * time.Millisecond)
	}

	return false
}

@(test)
h3_pool_exchange_takes_a_watched_lane_with_one_io_slot :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
	server := new(H3_Keeper_Server)
	defer free(server)
	port, listening := h3_keeper_server_start(t, server)
	if !listening {
		return
	}
	defer h3_keeper_server_stop(server)

	site := new(H3_Keeper_Site)
	defer free(site)
	testing.expect(t, init(&site.r, {workers = 1, task_capacity = 4, io_capacity = 1}) == nil)
	testing.expect(t, start(&site.r) == nil)
	added, roots_error := cert_pool_parse(&site.roots, #load("../tests/testdata/credentials/rsa2048-valid.pem"))
	testing.expect(t, added && roots_error == nil, "the trust roots loaded")
	site.pool = new(H3_Pool)
	testing.expect_value(t, h3_pool_init(site.pool, {}), nil)
	defer h3_keeper_site_stop(t, site)

	if !h3_keeper_site_get(t, site, port) {
		return
	}

	testing.expect(t, h3_keeper_watched(site, port), "the keeper watches the idle lane")
	for round in 0 ..< 3 {
		if !h3_keeper_site_get(t, site, port) {
			testing.expectf(t, false, "round %d", round)
			break
		}
	}
}

@(test)
h3_pool_lane_returns_the_session_cache :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
	server := new(H3_Keeper_Server)
	defer free(server)
	port, listening := h3_keeper_server_start(t, server)
	if !listening {
		return
	}
	defer h3_keeper_server_stop(server)

	site := new(H3_Keeper_Site)
	defer free(site)
	h3_keeper_site_start(t, site)
	defer h3_keeper_site_stop(t, site)
	cache := new(Session_Cache)
	defer free(cache)
	run := new(H3_Keeper_Run)
	defer free(run)
	run.r, run.pool, run.roots, run.port = &site.r, site.pool, &site.roots, port
	run.cache = cache
	run.task = {
		data    = run,
		resume  = h3_keeper_run_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Keeper_Run)data).done)},
	}
	testing.expect(t, spawn(&site.r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, H3_KEEPER_GUARD)
	testing.expectf(t, finished && run.status == 200, "the exchange: %v %d", run.error, run.status)

	sync.lock(&site.pool._mutex)
	lane := h3_keeper_lane(site, port)
	testing.expect(t, lane != nil, "the lane is open")
	if lane != nil {
		testing.expect(t, lane.session_cache != cache, "the lane gave the exchange's cache back")
		testing.expect(t, lane.session_cache == &site.pool._pool.sessions, "tickets go to the pool's own cache")
	}
	sync.unlock(&site.pool._mutex)
	tls_api.session_cache_clear(cache)
}

@(test)
h3_pool_closes_a_lane_whose_tunnel_was_abandoned :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
	server := new(H3_Keeper_Server)
	defer free(server)
	sync.atomic_store(&server.silent, true)
	port, listening := h3_keeper_server_start(t, server)
	if !listening {
		return
	}
	defer h3_keeper_server_stop(server)

	site := new(H3_Keeper_Site)
	defer free(site)
	h3_keeper_site_start(t, site, {}, 1)
	defer h3_keeper_site_stop(t, site)
	run := new(H3_Tunnel_Abandon_Run)
	defer free(run)
	run.r, run.pool, run.roots, run.port = &site.r, site.pool, &site.roots, port
	run.task = {
		data    = run,
		resume  = h3_tunnel_abandon_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Tunnel_Abandon_Run)data).done)},
	}
	testing.expect(t, spawn(&site.r, &run.task) == nil)
	time.sleep(200 * time.Millisecond)
	sync.atomic_store(&run.stop, true)
	_ = wake(&site.r, &run.task)
	testing.expect(t, sync.sema_wait_with_timeout(&run.done, H3_KEEPER_GUARD), "the tunnel was abandoned")
	testing.expect(t, run.opened, "the tunnel took a lane")
	testing.expect(t, run.closed_lanes, "the lane closed with its tunnel")
}

H3_Tunnel_Abandon_Run :: struct {
	r:            ^Runtime,
	task:         Task,
	pool:         ^H3_Pool,
	roots:        ^Cert_Pool,
	port:         int,
	tunnel:       H3_Client_Tunnel,
	started:      bool,
	opened:       bool,
	stop:         bool,
	closed_lanes: bool,
	done:         sync.Sema,
}

h3_tunnel_abandon_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^H3_Tunnel_Abandon_Run)data
	if !run.started {
		run.started = true
		dial := Dial_Config {
			host     = "127.0.0.1",
			port     = run.port,
			deadline = deadline_after(run.r, H3_KEEPER_GUARD),
			tls      = Dial_TLS{server_name = "synthetic.invalid", root_cas = run.roots},
		}
		if h3_tunnel_open(run.pool, &run.tunnel, &run.task, "synthetic.invalid", "/chat", "websocket", nil, dial) != nil {
			return .Done
		}
	}
	if !sync.atomic_load(&run.stop) {
		return h3_tunnel_resume(&run.tunnel)
	}

	sync.lock(&run.pool._mutex)
	run.opened = false
	for slot in run.pool._pool.slots {
		run.opened = run.opened || slot.client != nil
	}
	sync.unlock(&run.pool._mutex)
	h3_tunnel_destroy(&run.tunnel)
	sync.lock(&run.pool._mutex)
	run.closed_lanes = true
	for slot in run.pool._pool.slots {
		if c := slot.client; c != nil && !c.dead {
			run.closed_lanes = false
		}
	}
	sync.unlock(&run.pool._mutex)

	return .Done
}

@(test)
h3_pool_keeper_sleeps_while_the_lock_is_held :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
	server := new(H3_Keeper_Server)
	defer free(server)
	port, listening := h3_keeper_server_start(t, server)
	if !listening {
		return
	}
	defer h3_keeper_server_stop(server)

	site := new(H3_Keeper_Site)
	defer free(site)
	h3_keeper_site_start(t, site)
	defer h3_keeper_site_stop(t, site)
	if !h3_keeper_site_get(t, site, port) || !h3_keeper_watched(site, port) {
		return
	}

	sync.lock(&site.pool._mutex)
	k := site.pool._keeper
	before := sync.atomic_load(&k._contended)
	_ = wake(k._runtime, &k._task)
	time.sleep(200 * time.Millisecond)
	runs := sync.atomic_load(&k._contended) - before
	sync.unlock(&site.pool._mutex)
	testing.expect(t, runs > 0, "the keeper found the lock held")
	testing.expectf(t, runs < 100, "the keeper ran %d times while the lock was held", runs)
}

@(test)
h3_pool_keeper_drops_the_watch_of_a_lane_its_pass_ended :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
	servers: [2]^H3_Keeper_Server
	ports: [2]int
	for &server, i in servers {
		server = new(H3_Keeper_Server)
		listening: bool
		ports[i], listening = h3_keeper_server_start(t, server)
		if !listening {
			return
		}
	}
	defer for server in servers {
		h3_keeper_server_stop(server)
		free(server)
	}

	site := new(H3_Keeper_Site)
	defer free(site)
	h3_keeper_site_start(t, site, {max_lanes = 2})
	defer h3_keeper_site_stop(t, site)
	if !h3_keeper_site_get(t, site, ports[0]) || !h3_keeper_site_get(t, site, ports[1]) {
		return
	}
	if !h3_keeper_watched(site, ports[0]) || !h3_keeper_watched(site, ports[1]) {
		return
	}
	time.sleep(300 * time.Millisecond)

	sync.lock(&site.pool._mutex)
	failing := h3_keeper_lane(site, ports[0])
	if failing != nil {
		null := posix.open("/dev/null", {.WRONLY})
		testing.expect(t, posix.dup2(null, posix.FD(failing.socket)) >= 0, "the lane's socket is replaced")
		posix.close(null)
		failing.pending_output.n = 1
		http3.udp_keep_pending(&failing.pending_output, []u8{0})
		failing.pending_output.peer = failing.peer
		failing.pending_output.mtu_probe = false
		testing.expect_value(t, failing.pending_output.n, 1)
		failing.shutdown.close_started = true
	}
	site.pool._keeper._at = rt.clock_tick()
	_ = wake(site.pool._keeper._runtime, &site.pool._keeper._task)
	sync.unlock(&site.pool._mutex)
	if !testing.expect(t, failing != nil, "the first lane is open") {
		return
	}

	failed, watched := false, false
	start := time.tick_now()
	for !failed && time.tick_since(start) < H3_KEEPER_GUARD {
		time.sleep(time.Millisecond)
		sync.lock(&site.pool._mutex)
		failed = failing.dead
		if failed {
			for &k in site.pool._keeper_records {
				watched = watched || k._watches[0]._watched
			}
		}
		sync.unlock(&site.pool._mutex)
	}
	testing.expect(t, failed, "the lane that cannot send ended")
	testing.expect(t, !watched, "the pass that ended it dropped its watch")
}
