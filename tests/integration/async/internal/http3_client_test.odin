package async

import "core:sync"
import "core:testing"
import "core:time"
import http "http"

// What wrong_task_probe saw while a test observed it.
@(private)
Wrong_Task_Seen :: struct {
	calls: int,
	name:  string,
}

@(private)
wrong_task_seen: Wrong_Task_Seen

// Tests that observe wrong_task take this for their whole run: the probe is
// one global.
@(private)
wrong_task_lock: sync.Mutex

// Replaces wrong_task's panic with a record until wrong_task_observe_end.
@(private)
wrong_task_observe_begin :: proc() {
	sync.lock(&wrong_task_lock)
	wrong_task_seen = {}
	wrong_task_probe = proc(name: string) {
		wrong_task_seen.name = name
		sync.atomic_add(&wrong_task_seen.calls, 1)
	}
}

@(private)
wrong_task_observe_end :: proc() -> Wrong_Task_Seen {
	seen := wrong_task_seen
	wrong_task_probe = nil
	sync.unlock(&wrong_task_lock)

	return seen
}

@(private = "file")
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

@(private = "file")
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
	testing.expect(t, init(&r, {workers = 1, task_capacity = 2, io_capacity = 4}).kind == .None)
	testing.expect(t, start(&r).kind == .None)
	pool := new(H3_Pool)
	defer free(pool)
	testing.expect(t, h3_pool_init(pool, {}).kind == .None)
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
	testing.expect(t, spawn(&r, &p.task).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the task finished")
	testing.expect_value(t, p.begun.kind, Error_Kind.None)
	testing.expect_value(t, p.opened.kind, Error_Kind.None)
	testing.expect(t, p.kept, "the pool stays while an exchange and a tunnel are on it")
	testing.expect(t, p.kept_one, "and while the tunnel is")
	testing.expect_value(t, p.refused.kind, Error_Kind.Task_Busy)
	testing.expect_value(t, p.after_one.kind, Error_Kind.Task_Busy)
	testing.expect(t, p.tunnel_freed, "h3_tunnel_destroy freed the open tunnel")
	testing.expect_value(t, h3_pool_destroy(pool).kind, Error_Kind.None)
	testing.expect(t, pool._self == nil, "closed once both ended")
	testing.expect(t, wait_idle(&r).kind == .None)
	shutdown(&r)
	testing.expect(t, join(&r).kind == .None)
	testing.expect(t, destroy(&r).kind == .None)
}

// h3_tunnel_destroy from a task that does not own the tunnel is a programming
// error: it reaches wrong_task (a panic outside this test) and leaves the
// tunnel alone. Before, it returned silently and the tunnel, its lane and the
// pool's user count leaked, so h3_pool_destroy refused forever. From no task
// (here the test's thread, as from on_done) it frees the tunnel.
@(test)
h3_tunnel_destroy_from_another_task_is_refused :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 2, io_capacity = 4}).kind == .None)
	testing.expect(t, start(&r).kind == .None)
	pool := new(H3_Pool)
	defer free(pool)
	testing.expect(t, h3_pool_init(pool, {}).kind == .None)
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
	testing.expect(t, spawn(&r, &p.owner).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the owner ran")
	testing.expect_value(t, p.opened.kind, Error_Kind.None)

	wrong_task_observe_begin()
	testing.expect(t, spawn(&r, &p.other).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the other task ran")
	seen := wrong_task_observe_end()
	testing.expect_value(t, seen.calls, 1)
	testing.expect_value(t, seen.name, "h3_tunnel_destroy")
	testing.expect(t, p.kept, "the other task's destroy left the tunnel alone")

	h3_tunnel_destroy(p.tunnel)
	testing.expect(t, p.tunnel._self == nil, "destroyed from no task")
	testing.expect_value(t, h3_pool_destroy(pool).kind, Error_Kind.None)
	testing.expect(t, wait_idle(&r).kind == .None)
	shutdown(&r)
	testing.expect(t, join(&r).kind == .None)
	testing.expect(t, destroy(&r).kind == .None)
}
