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

// What wrong_task_probe saw while a test observed it.
Wrong_Task_Seen :: struct {
	calls: int,
	name:  string,
}

wrong_task_seen: Wrong_Task_Seen

// Tests that observe wrong_task take this for their whole run: the probe is
// one global.
wrong_task_lock: sync.Mutex

// Replaces wrong_task's panic with a record until wrong_task_observe_end.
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

// h3_pool_destroy refuses while an exchange or a tunnel is still on the pool,
// and leaves the pool (its mutex and lanes) as it was; once both ended it
// closes.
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
			// The task frees the tunnel it no longer wants; a second destroy
			// does nothing.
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

// h3_tunnel_destroy from a task that does not own the tunnel is a programming
// error: it reaches wrong_task (a panic outside this test) and leaves the
// tunnel alone. Before, it returned silently and the tunnel, its lane and the
// pool's user count leaked, so h3_pool_destroy refused forever. From no task
// (here the test's thread, as from on_done) it frees the tunnel.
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

// A hang guard for the keeper tests, sized as UC_GUARD (tests/e2e/async):
// what takes a second alone may take twenty when a runnable thread gets 5 % of
// a core, and a hang still fails.
H3_KEEPER_GUARD :: 45 * time.Second
// How late an RTT sample may be, in the transport's microseconds: under the
// 25 ms max_ack_delay that a probe timeout, and so a read at the lane's next
// timer, always adds.
H3_KEEPER_LATE :: 20_000

// h3_pool_destroy until it returns nil: the first try cancels a running
// keeper and is refused.
h3_keeper_pool_destroy :: proc(t: ^testing.T, pool: ^H3_Pool) {
	start := time.tick_now()
	error := h3_pool_destroy(pool)
	for error == .Task_Busy && time.tick_since(start) < H3_KEEPER_GUARD {
		time.sleep(time.Millisecond)
		error = h3_pool_destroy(pool)
	}
	testing.expect_value(t, error, nil)
}

// An HTTP/3 server on a thread of its own (the capsule's listener) that
// answers every request "ok", stepped until silent is set: from then on it
// reads and answers nothing, as a server that went away.
H3_Keeper_Server :: struct {
	listener: http3.Server,
	silent:   bool,
	// The stepping thread saw silent: no step of it runs any more.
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
		response^ = {status = 200, body = transmute([]u8)string("ok")}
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

// Silences the server and waits until its thread runs no step any more, so
// nothing the client sends next is answered.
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

// One GET on an H3_Pool, driven by its own task; then, from destroy_on_task,
// h3_pool_destroy on the same task until it returns nil, a later resume per
// try.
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
	// A session cache the exchange lends its lane, when set.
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

	// The exchange's resume returns .Done once the response ended; what it
	// took in is read after it on the same resume.
	for run.stage == 1 {
		if head, error := h3_exchange_head(x); error == nil {
			run.status = head.status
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

	// The keeper ends on this worker too, between two tries.
	error := h3_pool_destroy(run.pool)
	if run.destroy_tries == 0 {
		run.first_destroy = error
	}
	run.destroy_tries += 1
	if error == .Task_Busy {
		// Bounded by the test's own guard: the keeper ends on this worker.
		return .Yield
	}
	run.destroyed = error

	return .Done
}

// Runs one exchange to its end on a runtime of one worker, the pool's memory
// tracked; then destroys the pool, from the exchange's task or from this
// thread, while its keeper serves the lane the exchange gave back.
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
		// The lane is open and idle: its keeper runs, so the first try is
		// refused with nothing closed, and cancels the keeper.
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

// h3_pool_destroy while the keeper serves an idle lane is refused with
// .Task_Busy and cancels the keeper; once it ended a retry closes the pool
// and frees all it held. From the test's thread here.
@(test)
h3_pool_destroy_waits_for_the_keeper_from_a_thread :: proc(t: ^testing.T) {
	h3_keeper_destroy_run(t, false)
}

// The same from a task on the keeper's own runtime of one worker: the task
// retries on later resumes, and the keeper ends on the worker in between.
@(test)
h3_pool_destroy_waits_for_the_keeper_from_a_task :: proc(t: ^testing.T) {
	h3_keeper_destroy_run(t, true)
}

// A lane no exchange holds is served by the pool's keeper: with its server
// gone silent and a PING outstanding, its probe timeout fires and resends,
// and its idle timeout closes it, all with no exchange on the pool. Before
// the keeper nothing drove such a lane: the PING stayed unsent, and the lane
// was found dead only at its next use. Then the keeper parks.
@(test)
h3_pool_keeper_serves_an_idle_lane :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * H3_KEEPER_GUARD)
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
	testing.expect_value(t, h3_pool_init(pool, {idle = {timeout = idle}}), nil)

	run := new(H3_Keeper_Run)
	defer free(run)
	run.r, run.pool, run.roots, run.port = &r, pool, &roots, port
	run.task = {
		data    = run,
		resume  = h3_keeper_run_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Keeper_Run)data).done)},
	}
	testing.expect(t, spawn(&r, &run.task) == nil)
	finished := sync.sema_wait_with_timeout(&run.done, H3_KEEPER_GUARD)
	testing.expect(t, finished, "the exchange finished")
	testing.expect_value(t, run.status, 200)

	// The server goes silent; the idle lane gets a PING to send, which
	// nothing will acknowledge.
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
		testing.expect_value(t, quic.queue_ping(&lane.transport), quic.Connection_Error.None)
	}
	// The keeper's next pass sends it now, not at the lane's next timer.
	if k := pool._keeper; k != nil {
		k._at = rt.clock_tick()
		_ = wake(k._runtime, &k._task)
	}
	sync.unlock(&pool._mutex)
	if lane == nil {
		shutdown(&r)
		_ = join(&r)
		_ = destroy(&r)
		return
	}

	probes := 0
	closed := false
	ended := false
	// The lane closes about idle after its PING; H3_KEEPER_GUARD only bounds
	// a hang, so a starved host cannot fail the test.
	start := time.tick_now()
	for time.tick_since(start) < H3_KEEPER_GUARD {
		sync.lock(&pool._mutex)
		open := false
		for slot in pool._pool.slots {
			if slot.client == lane && !lane.dead {
				open = true
				probes = max(probes, lane.transport.model.pto_count)
			}
		}
		sync.unlock(&pool._mutex)
		closed = !open
		sync.lock(&pool._mutex)
		ended = pool._keeper != nil && pool._keeper._live && pool._keeper._parked
		sync.unlock(&pool._mutex)
		if closed && ended {
			break
		}
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, probes > 0, "the lane's probe timeout fired with no exchange on it")
	testing.expect(t, closed, "the idle timeout closed the lane")
	testing.expect(t, ended, "the keeper parked once no lane was open")

	h3_keeper_pool_destroy(t, pool)
	testing.expect(t, wait_idle(&r) == nil)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

// A runtime with a pool, its trust roots, and the keeper server(s) the tests
// below share.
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

// One exchange on the site's pool to port, on runtime r, to its end.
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

// The site's open lane to port, under the pool's lock.
h3_keeper_lane :: proc(site: ^H3_Keeper_Site, port: int) -> ^http3.Client {
	for slot in site.pool._pool.slots {
		if c := slot.client; c != nil && !c.dead && c.peer.port == port {
			return c
		}
	}

	return nil
}

// A lane whose socket fails while it closes (a held datagram it can never
// flush) does not stop the keeper's pass:
// it ends, and the lane after it is served (its probe timeout fires) without
// the keeper spinning. Before, pool_maintain returned at the failing lane, so
// the next lane was never served, its due probe timer made the keeper look
// again at once, and it ran at full speed.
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
	// The failing lane takes the first slot, so a pass meets it first.
	if !h3_keeper_site_get(t, site, ports[0]) || !h3_keeper_site_get(t, site, ports[1]) {
		return
	}

	// The second lane's server goes silent and the lane sends a PING, so
	// its probe timer runs.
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

	// The first lane starts its close on a socket that refuses every send.
	sync.lock(&site.pool._mutex)
	failing := h3_keeper_lane(site, ports[0])
	testing.expect(t, failing != nil, "the first lane is open")
	if failing != nil {
		null := posix.open("/dev/null", {.WRONLY})
		testing.expect(t, null >= 0, "/dev/null opened")
		testing.expect(t, posix.dup2(null, posix.FD(failing.socket)) >= 0, "the lane's socket is replaced")
		posix.close(null)
		// A datagram the socket held back, which every flush now fails to
		// send.
		failing.pending_output.n = 1
		failing.pending_output.peer = failing.peer
		failing.shutdown.close_started = true
	}
	probes := probed.transport.model.pto_count
	// The next pass serves the lanes at once.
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

	// A probe timer backs off from tens of milliseconds: a second holds a
	// few dozen passes at most, where a spinning keeper made thousands.
	sync.lock(&site.pool._mutex)
	passes := site.pool._keeper._passes
	sync.unlock(&site.pool._mutex)
	time.sleep(time.Second)
	sync.lock(&site.pool._mutex)
	ran := site.pool._keeper._passes - passes
	sync.unlock(&site.pool._mutex)
	testing.expectf(t, ran < 200, "the keeper ran %d passes in a second", ran)
}

// An exchange that ends while its lane is still in its handshake closes the
// lane: the handshake borrowed the exchange's roots (and certificates and
// session cache), which the caller frees once it ended. Before, the keeper
// drove the handshake on with them; under the address sanitizer that was a
// use after free.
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

	// The roots live on the heap, as a caller's that frees them would.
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
	// The handshake waits on the silent server.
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
	// The keeper runs its passes with the roots gone.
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

// A lane given back while the keeper's runtime stops (it refuses the wake)
// gets a keeper on the runtime that gave it back, started at once in the
// pool's other keeper record. Before, the refused wake was dropped and the
// lane's timers went unserved until its next exchange.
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
	// The keeper's runtime stops while the pool's lock holds its on_cancel
	// back; a lane given back meanwhile on the site's runtime finds the
	// wake refused.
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

// Exchanges on one lane with idle gaps between them: the keeper reads what
// the idle lane receives when it arrives, so its RTT estimate stays near the
// path's. Before it watched the lane's socket, the server's acknowledgment of
// the lane's last packets waited in the socket until the lane's next timer
// (about a probe timeout, 25 ms and more on loopback), and every gap added a
// sample that late: the smoothed RTT grew from under a millisecond to ten
// within four exchanges.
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

	r: Runtime
	testing.expect(t, init(&r, {workers = 2, task_capacity = 4, io_capacity = 8}) == nil)
	testing.expect(t, start(&r) == nil)
	roots: Cert_Pool
	added, roots_error := cert_pool_parse(&roots, #load("../tests/testdata/credentials/rsa2048-valid.pem"))
	testing.expect(t, added && roots_error == nil, "the trust roots loaded")
	defer cert_pool_destroy(&roots)
	pool := new(H3_Pool)
	defer free(pool)
	testing.expect_value(t, h3_pool_init(pool, {}), nil)

	rounds :: 6
	smoothed: [rounds]i64
	latest: [rounds]i64
	least: i64
	for round in 0 ..< rounds {
		run := new(H3_Keeper_Run)
		defer free(run)
		run.r, run.pool, run.roots, run.port = &r, pool, &roots, port
		run.task = {
			data    = run,
			resume  = h3_keeper_run_resume,
			on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Keeper_Run)data).done)},
		}
		testing.expect(t, spawn(&r, &run.task) == nil)
		finished := sync.sema_wait_with_timeout(&run.done, H3_KEEPER_GUARD)
		if !testing.expectf(t, finished && run.status == 200, "round %d: %v %d", round, run.error, run.status) {
			break
		}
		// The idle gap: long past the lane's acknowledgment and probe timers.
		time.sleep(300 * time.Millisecond)
		sync.lock(&pool._mutex)
		for slot in pool._pool.slots {
			if c := slot.client; c != nil && !c.dead {
				smoothed[round] = c.transport.model.smoothed_rtt
				latest[round] = c.transport.model.latest_rtt
				least = c.transport.model.min_rtt
			}
		}
		sync.unlock(&pool._mutex)
	}
	log.infof("min RTT %d us; after each gap, smoothed %v us, latest %v us", least, smoothed, latest)
	// Every sample here is the path's (well under a millisecond on loopback)
	// plus how late the client and the server's threads ran; the late reads
	// added a probe timeout, 25 ms or more, to one sample a gap.
	for round in 0 ..< rounds {
		testing.expectf(t, latest[round] < least + H3_KEEPER_LATE, "round %d: an RTT sample of %d us against a least of %d us", round, latest[round], least)
	}
	testing.expectf(t, smoothed[rounds - 1] < least + H3_KEEPER_LATE, "the smoothed RTT reached %d us against a least of %d us", smoothed[rounds - 1], least)

	h3_keeper_pool_destroy(t, pool)
	testing.expect(t, wait_idle(&r) == nil)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

// The keeper's watch follows the lane, not the slot: when a new lane takes
// a slot (here its number changes, as pool_admit numbers the lane it opens
// there), the keeper drops the old watch and watches the new lane. A client's
// address and its socket's descriptor are reused across lanes, so before,
// when the watch was known by them, the keeper kept the old lane's socket and
// never watched the new one.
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

	// The slot now holds what the keeper must take for another lane.
	sync.lock(&site.pool._mutex)
	site.pool._pool.lanes += 1
	site.pool._pool.slots[0].lane = site.pool._pool.lanes
	_ = wake(site.pool._keeper._runtime, &site.pool._keeper._task)
	sync.unlock(&site.pool._mutex)
	testing.expect(t, h3_keeper_watched(site, port), "the keeper watches the lane now in the slot")
}

// Whether the keeper watches the open lane to port, within the hang guard.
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

// An exchange that takes a lane the keeper watches never runs out of io
// slots for its own watch: the keeper drops its watch as the lane is taken.
// The runtime has one io slot, as the docs size it for one lane. Before, the
// keeper held its watch until its next pass, and the exchange failed with
// .Capacity.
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

// When an exchange ends, its lane gives the exchange's session cache back:
// a ticket the server sends later goes to the pool's own cache, never to one
// the caller may have freed.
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

// A tunnel closed while its lane is still in its handshake closes the lane
// at once, as an exchange does: the handshake borrowed the tunnel's roots.
// Before, the lane closed only at the keeper's next pass.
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
	// One worker: the keeper cannot run between the close and the check.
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
	// Checked right after the close, before the keeper could run.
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

// A keeper that finds the pool's lock held sleeps, backing off, instead of
// returning to its worker at once: a lock held for 200 ms costs a few dozen
// of its runs, not one per scheduling round.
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
	// 50 µs doubling to 5 ms: about 47 runs over 200 ms.
	testing.expect(t, runs > 0, "the keeper found the lock held")
	testing.expectf(t, runs < 100, "the keeper ran %d times while the lock was held", runs)
}

// A lane a timer pass ends gives its watch back in that pass: its duplicate
// socket, port and io slot go at once, not at the keeper's next pass, which
// another idle lane's timer may put a second away.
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
	// The lanes' acknowledgment timers settle: the second lane's next timer
	// is its idle check, up to a second away.
	time.sleep(300 * time.Millisecond)

	// The first lane starts its close on a socket that refuses every send,
	// and the next pass runs on the keeper's timer, with no input.
	sync.lock(&site.pool._mutex)
	failing := h3_keeper_lane(site, ports[0])
	if failing != nil {
		null := posix.open("/dev/null", {.WRONLY})
		testing.expect(t, posix.dup2(null, posix.FD(failing.socket)) >= 0, "the lane's socket is replaced")
		posix.close(null)
		failing.pending_output.n = 1
		failing.pending_output.peer = failing.peer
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
