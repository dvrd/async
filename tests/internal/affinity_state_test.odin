package async

import "core:testing"

@(test)
affinity_queue_selects_earliest_eligible_without_reordering_skipped_tasks :: proc(t: ^testing.T) {
	tasks := [5]Task {
		{affinity_worker = 11},
		{affinity_worker = 22},
		{},
		{affinity_worker = 22},
		{affinity_worker = 11},
	}

	storage: [7]^Task
	s := Scheduler {
		ready = storage[:],
		head  = 5,
		count = 5,
	}

	for &task, i in tasks {
		s.ready[(s.head + i) % len(s.ready)] = &task
	}
	testing.expect_value(t, take_ready_locked(&s, 33), &tasks[2])
	testing.expect_value(t, take_ready_locked(&s, 22), &tasks[1])
	testing.expect_value(t, take_ready_locked(&s, 22), &tasks[3])
	testing.expect_value(t, take_ready_locked(&s, 22), nil)
	testing.expect_value(t, s.count, 2)
	testing.expect_value(t, take_ready_locked(&s, 11), &tasks[0])
	testing.expect_value(t, take_ready_locked(&s, 11), &tasks[4])
	testing.expect_value(t, s.count, 0)
	for task in storage {
		testing.expect_value(t, task, nil)
	}
}

@(test)
stream_union_retains_directions_and_accounts_earliest_wake_once :: proc(t: ^testing.T) {
	slot: Waiter
	// The deadline index requires real slot-relative addresses.
	storage := [1]Waiter{slot}
	r := Reactor {
		slots = storage[:],
	}

	p := &storage[0]
	e := stream_wait_locked(&r, p, {.Read, .Write}, 100)
	testing.expect_value(t, e.kind, .Pending)
	testing.expect_value(t, p.waiting, bit_set[Direction]{.Read, .Write})
	testing.expect_value(t, r.deadline_waiters, 1)
	e = stream_wait_locked(&r, p, {.Read}, 90)
	testing.expect_value(t, e.kind, .Pending)
	testing.expect_value(t, p.waiting, bit_set[Direction]{.Read})
	testing.expect_value(t, r.deadline_waiters, 1)
	p.ready = {.Write}
	e = stream_wait_locked(&r, p, {.Read, .Write}, 100)
	testing.expect_value(t, e.kind, .None)
	testing.expect_value(t, p.ready, bit_set[Direction]{})
	p.expired = {.Read, .Write}
	e = stream_wait_locked(&r, p, {.Read}, 100)
	testing.expect_value(t, e.kind, .Timeout)
	testing.expect_value(t, p.expired, bit_set[Direction]{.Write})
	clear_wait_locked(&r, p)
	testing.expect_value(t, r.deadline_waiters, 0)
}

@(test)
affinity_retains_existing_hot_task_offsets_and_adds_one_pointer :: proc(t: ^testing.T) {
	when size_of(rawptr) == 8 {
		testing.expect_value(t, size_of(Task), 128)
		testing.expect_value(t, offset_of(Task, state), uintptr(24))
		testing.expect_value(t, offset_of(Task, affinity_worker), uintptr(36))
		testing.expect_value(t, offset_of(Task, cancel_requested), uintptr(56))
		testing.expect_value(t, offset_of(Task, on_cancel), uintptr(120))
	}
}
