#+build darwin,linux
package async

import "core:testing"
import "core:time"

// Synthetic slots isolate index invariants; descriptor adoption and real wake
// races are exercised separately by the public networking suites.
@(test)
deadline_index_survives_growth_and_all_unlink_positions :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 4}).kind == .None)
	defer destroy(&r)
	task: Task
	for &slot in r.reactor.slots {
		slot.task = &task; slot.waiting = {.Read}
		set_wait_deadline_locked(&r.reactor, &slot, reactor_now(&r.reactor) + i64(time.Hour))
	}
	testing.expect_value(t, r.reactor.deadline_head, u32(4))
	testing.expect_value(t, r.reactor.deadline_waiters, 4)
	assert(reserve(&r, {tasks = 1, io = 65536}).kind == .None)
	// Remove middle, tail, head and final singleton after the backing moved.
	for index in ([?]int{1, 0, 3, 2}) {
		clear_wait_locked(&r.reactor, &r.reactor.slots[index])
		r.reactor.slots[index].task = nil
	}
	testing.expect_value(t, r.reactor.deadline_head, u32(0))
	testing.expect_value(t, r.reactor.deadline_waiters, 0)
	when size_of(rawptr) == 8 {
		testing.expect_value(t, size_of(Waiter), 56)
		testing.expect_value(t, size_of(Runtime), 328)
	}
}

@(test)
deadline_index_tracks_armed_interests_not_connecting_cutoffs :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer destroy(&r)
	slot := &r.reactor.slots[0]
	task: Task
	slot.task = &task; slot.kind = .Connecting
	future := reactor_now(&r.reactor) + i64(time.Hour)
	set_wait_deadline_locked(&r.reactor, slot, future)
	testing.expect_value(t, r.reactor.deadline_waiters, 0)
	slot.waiting = {.Write}; set_wait_deadline_locked(&r.reactor, slot, future)
	set_wait_deadline_locked(&r.reactor, slot, future - 1)
	testing.expect_value(t, r.reactor.deadline_waiters, 1)
	clear_wait_locked(&r.reactor, slot)
	testing.expect_value(t, slot.deadline_ns, future - 1)
	testing.expect_value(t, r.reactor.deadline_waiters, 0)
	slot.waiting = {.Write}; set_wait_deadline_locked(&r.reactor, slot, future - 1)
	set_wait_deadline_locked(&r.reactor, slot, 0)
	testing.expect_value(t, r.reactor.deadline_head, u32(0))
	testing.expect_value(t, r.reactor.deadline_waiters, 0)
	clear_wait_locked(&r.reactor, slot); clear_wait_locked(&r.reactor, slot)
	slot.task = nil
}

@(test)
deadline_index_poll_expires_multiple_entries_without_skipping_neighbors :: proc(t: ^testing.T) {
	for capacity in ([?]int{4, 4096}) {
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 4}).kind == .None)
		defer destroy(&r)
		assert(reserve(&r, {tasks = 1, io = capacity}).kind == .None)
		tasks: [4]Task
		for &slot, i in r.reactor.slots[:4] {
			slot.task = &tasks[i]; slot.waiting = {.Read}
			set_wait_deadline_locked(
				&r.reactor,
				&slot,
				1 if i != 2 else reactor_now(&r.reactor) + i64(time.Hour),
			)
		}
		reactor_poll(&r.reactor, false)
		testing.expect_value(t, r.reactor.deadline_waiters, 1)
		testing.expect_value(t, r.reactor.deadline_head, u32(3))
		for &slot, i in r.reactor.slots[:4] {
			testing.expect(t, (.Read in slot.expired) == (i != 2))
			clear_wait_locked(&r.reactor, &slot); slot.task = nil
		}
		testing.expect_value(t, r.reactor.deadline_waiters, 0)
	}
}
