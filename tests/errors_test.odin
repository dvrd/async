package async

import "core:sync"
import "core:testing"
import "core:time"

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
Owner_Probe :: struct {
	r:           Runtime,
	owner:       Task,
	other:       Task,
	from_owner:  bool,
	from_other:  bool,
	done:        sync.Sema,
}

// owner_or_idle lets the handle's task and no task through, and reports any
// other task through wrong_task.
@(test)
owner_or_idle_refuses_only_another_task :: proc(t: ^testing.T) {
	p := new(Owner_Probe)
	defer free(p)
	testing.expect(t, init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 0}).kind == .None)
	testing.expect(t, start(&p.r).kind == .None)
	p.owner = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^Owner_Probe)data
			p.from_owner = owner_or_idle(&p.owner, "owner_probe")
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^Owner_Probe)data).done)},
	}
	p.other = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^Owner_Probe)data
			p.from_other = owner_or_idle(&p.owner, "owner_probe")
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^Owner_Probe)data).done)},
	}

	wrong_task_observe_begin()
	testing.expect(t, spawn(&p.r, &p.owner).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 5 * time.Second), "the owner ran")
	testing.expect(t, spawn(&p.r, &p.other).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 5 * time.Second), "the other task ran")
	from_none := owner_or_idle(&p.owner, "owner_probe")
	seen := wrong_task_observe_end()

	testing.expect(t, p.from_owner, "the owner passes")
	testing.expect(t, from_none, "no task passes")
	testing.expect(t, !p.from_other, "another task is refused")
	testing.expect_value(t, seen.calls, 1)
	testing.expect_value(t, seen.name, "owner_probe")
	testing.expect(t, wait_idle(&p.r).kind == .None)
	shutdown(&p.r)
	testing.expect(t, join(&p.r).kind == .None)
	testing.expect(t, destroy(&p.r).kind == .None)
}
