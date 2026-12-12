#+build darwin, linux
package async_runtime

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:time"

// Synthetic slots isolate index invariants; descriptor adoption and real wake
// races are exercised separately by the public networking suites.
@(test)
deadline_index_survives_growth_and_all_unlink_positions :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 4}) == nil)
	defer destroy(&r)
	task: Task

	for &slot in r.reactors[0].slots {
		slot.task = &task
		set_wait_locked(&r.reactors[0], &slot, {.Read}, reactor_now(&r.reactors[0]) + i64(time.Hour))
	}

	testing.expect_value(t, r.reactors[0].deadline_head, u32(4))
	testing.expect_value(t, r.reactors[0].deadline_waiters, 4)
	assert(reserve(&r, {tasks = 1, io = 65536}) == nil)
	// Remove middle, tail, head and final singleton after the backing moved.
	for index in ([?]int{1, 0, 3, 2}) {
		clear_wait_locked(&r.reactors[0], &r.reactors[0].slots[index])
		r.reactors[0].slots[index].task = nil
	}

	testing.expect_value(t, r.reactors[0].deadline_head, u32(0))
	testing.expect_value(t, r.reactors[0].deadline_waiters, 0)

	when size_of(rawptr) == 8 {
		// 56 before it recorded the cutoff of an expiry (expired_at).
		testing.expect_value(t, size_of(Waiter), 64)
		// 328 before the scheduler gained its dedicated poller thread handle
		// and its count of parked workers; 344 before last_error became a
		// union; 352 before the workers' temp arenas; 376 before the
		// reactor counted interrupts and published the poller's wake time;
		// 392 before the scheduler counted the workers it signalled; 400
		// before each worker had its own queue and reactor, held in slices.
		testing.expect_value(t, size_of(Runtime), 216)
	}
}

@(test)
deadline_index_tracks_armed_interests_not_connecting_cutoffs :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	slot := &r.reactors[0].slots[0]
	task: Task
	slot.task = &task
	slot.kind = .Connecting
	future := reactor_now(&r.reactors[0]) + i64(time.Hour)
	set_wait_deadline_locked(&r.reactors[0], slot, future)
	testing.expect_value(t, r.reactors[0].deadline_waiters, 0)
	set_wait_locked(&r.reactors[0], slot, {.Write}, future)
	set_wait_deadline_locked(&r.reactors[0], slot, future - 1)
	testing.expect_value(t, r.reactors[0].deadline_waiters, 1)
	clear_wait_locked(&r.reactors[0], slot)
	testing.expect_value(t, slot.deadline_ns, future - 1)
	testing.expect_value(t, r.reactors[0].deadline_waiters, 0)
	set_wait_locked(&r.reactors[0], slot, {.Write}, future - 1)
	set_wait_deadline_locked(&r.reactors[0], slot, 0)
	testing.expect_value(t, r.reactors[0].deadline_head, u32(0))
	testing.expect_value(t, r.reactors[0].deadline_waiters, 0)
	clear_wait_locked(&r.reactors[0], slot)
	clear_wait_locked(&r.reactors[0], slot)
	slot.task = nil
}

@(test)
deadline_index_poll_expires_multiple_entries_without_skipping_neighbors :: proc(t: ^testing.T) {
	for capacity in ([?]int{4, 4096}) {
		r: Runtime
		assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 4}) == nil)
		defer destroy(&r)
		assert(reserve(&r, {tasks = 1, io = capacity}) == nil)
		tasks: [4]Task

		for &slot, i in r.reactors[0].slots[:4] {
			slot.task = &tasks[i]
			set_wait_locked(&r.reactors[0], &slot, {.Read}, 1 if i != 2 else reactor_now(&r.reactors[0]) + i64(time.Hour))
		}

		reactor_poll(&r.reactors[0], false)
		testing.expect_value(t, r.reactors[0].deadline_waiters, 1)
		testing.expect_value(t, r.reactors[0].deadline_head, u32(3))

		for &slot, i in r.reactors[0].slots[:4] {
			testing.expect(t, (.Read in slot.expired) == (i != 2))
			testing.expect_value(t, slot.expired_at, i64(1) if i != 2 else 0)
			clear_wait_locked(&r.reactors[0], &slot)
			slot.task = nil
		}

		testing.expect_value(t, r.reactors[0].deadline_waiters, 0)
	}
}

@(test)
composed_timer_preserves_earlier_cutoff_and_io_state :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 2, io_capacity = 1}) == nil)
	defer destroy(&r)
	task, other: Task
	task.io_head, other.io_head = -1, -1
	first := reactor_now(&r.reactors[0]) + i64(time.Hour)
	assert(reactor_sleep(&r.reactors[0], &task, first, true) == .Pending)
	assert(reactor_sleep(&r.reactors[0], &other, first + 100, true) == .Pending)
	slot := r.reactors[0].slots[0]
	testing.expect_value(t, reactor_sleep(&r.reactors[0], &task, first + 1, true), .Pending)
	testing.expect_value(t, task.timer_deadline, first)
	testing.expect_value(t, r.reactors[0].timer_heap[0], &task)
	testing.expect_value(t, reactor_sleep(&r.reactors[0], &task, first - 1, true), .Pending)
	testing.expect_value(t, task.timer_deadline, first - 1)
	testing.expect_value(t, r.reactors[0].timer_heap[0], &task)
	testing.expect_value(t, r.reactors[0].slots[0], slot)
	// Existing replacement semantics remain available explicitly.
	assert(reactor_sleep(&r.reactors[0], &task, first + 50) == .Pending)
	testing.expect_value(t, task.timer_deadline, first + 50)
	reactor_prepare_task(&r.reactors[0], &task)
	testing.expect(t, !task.timer_active)
	// The disarmed entry stays until it comes due, then goes unwoken.
	testing.expect_value(t, r.reactors[0].timer_heap[0], &task)
	sync.lock(&r.reactors[0].mu)
	expire_timers_locked(&r.reactors[0], first)
	sync.unlock(&r.reactors[0].mu)
	testing.expect_value(t, task.timer_heap_index, u32(0))
	testing.expect_value(t, r.reactors[0].timer_heap[0], &other)
	testing.expect_value(t, r.reactors[0].timer_count, 1)
}

// A task that re-arms its timer on every resume keeps one heap entry. A
// later deadline moves nothing: when the entry's earlier key comes due, the
// entry is re-sorted by the later deadline and the task is not woken, and it
// is woken when that deadline comes. An earlier deadline moves the entry up
// at once and fires then. A disarmed entry is dropped unwoken.
@(test)
task_timer_entry_follows_a_later_and_an_earlier_deadline :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 2, io_capacity = 1}) == nil)
	defer destroy(&r)
	rx := &r.reactors[0]
	task, other: Task
	task.io_head, other.io_head = -1, -1
	base := reactor_now(rx) + i64(time.Hour)
	expire :: proc(rx: ^Reactor, now: i64) {
		sync.lock(&rx.mu)
		expire_timers_locked(rx, now)
		sync.unlock(&rx.mu)
	}

	// Extended: armed at base + 10, then (a new resume) at base + 30.
	assert(reactor_sleep(rx, &task, base + 10) == .Pending)
	assert(reactor_sleep(rx, &other, base + 20) == .Pending)
	index := task.timer_heap_index
	reactor_prepare_task(rx, &task)
	assert(reactor_sleep(rx, &task, base + 30) == .Pending)
	testing.expect_value(t, task.timer_heap_index, index)
	testing.expect_value(t, task.timer_key, base + 10)
	testing.expect_value(t, rx.timer_count, 2)
	expire(rx, base + 10)
	testing.expect(t, task.timer_active, "not woken at the key it moved past")
	testing.expect_value(t, task.timer_key, base + 30)
	testing.expect_value(t, rx.timer_heap[0], &other)
	expire(rx, base + 29)
	testing.expect(t, task.timer_active, "not woken before its deadline")
	testing.expect(t, !other.timer_active, "the other timer fired at its own deadline")
	expire(rx, base + 30)
	testing.expect(t, !task.timer_active, "woken at its deadline")
	testing.expect_value(t, task.timer_heap_index, u32(0))
	testing.expect_value(t, rx.timer_count, 0)

	// Shortened: armed at base + 100, then (a new resume) at base + 50.
	assert(reactor_sleep(rx, &other, base + 70) == .Pending)
	assert(reactor_sleep(rx, &task, base + 100) == .Pending)
	reactor_prepare_task(rx, &task)
	assert(reactor_sleep(rx, &task, base + 50) == .Pending)
	testing.expect_value(t, task.timer_key, base + 50)
	testing.expect_value(t, rx.timer_heap[0], &task)
	expire(rx, base + 49)
	testing.expect(t, task.timer_active, "not woken before its deadline")
	expire(rx, base + 50)
	testing.expect(t, !task.timer_active, "woken at the earlier deadline")
	testing.expect(t, other.timer_active)

	// Disarmed: the entry is dropped when it comes due, without a wake.
	reactor_prepare_task(rx, &other)
	testing.expect_value(t, rx.timer_count, 1)
	expire(rx, base + 70)
	testing.expect_value(t, rx.timer_count, 0)
	testing.expect_value(t, other.timer_heap_index, u32(0))
}

@(test)
task_timer_heap_expires_in_order_after_indexed_removal :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 8, io_capacity = 1}) == nil)
	defer destroy(&r)
	tasks: [8]Task
	base := reactor_now(&r.reactors[0]) + i64(time.Hour)
	offsets := [?]i64{8, 1, 5, 2, 7, 3, 6, 4}

	for &task, i in tasks {
		task.io_head = -1
		assert(reactor_sleep(&r.reactors[0], &task, base + offsets[i]) == .Pending)
	}
	testing.expect_value(t, r.reactors[0].timer_heap[0], &tasks[1])
	reactor_prepare_task(&r.reactors[0], &tasks[5])
	testing.expect(t, !tasks[5].timer_active)
	sync.lock(&r.reactors[0].mu)
	expire_timers_locked(&r.reactors[0], base + 4)
	sync.unlock(&r.reactors[0].mu)

	for &task, i in tasks {
		if offsets[i] == 1 || offsets[i] == 2 || offsets[i] == 4 || offsets[i] == 3 {
			testing.expect(t, !task.timer_active)
		} else {
			testing.expect(t, task.timer_active)
		}
	}
	testing.expect_value(t, r.reactors[0].timer_count, 4)
	testing.expect_value(t, r.reactors[0].timer_heap[0], &tasks[2])
}

@(test)
composed_timer_validates_owner_epoch_cancellation_and_backend :: proc(t: ^testing.T) {
	r, cpu: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	assert(init(&cpu, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	defer destroy(&cpu)
	testing.expect_value(t, sleep_until_earlier(&r, deadline_after(&r, time.Hour)), .Wrong_Task)
	task := Task {
		owner           = &r.scheduler,
		affinity_worker = 1,
		io_head         = -1,
	}

	previous := _current_task
	_current_task = &task
	defer {
		_current_task = previous
	}

	deadline := deadline_after(&r, time.Hour)
	testing.expect_value(t, sleep_until_earlier(&r, deadline), .Pending)
	original := task.timer_deadline
	testing.expect_value(t, sleep_until_earlier(&r, deadline_after(&cpu, time.Hour)), .Invalid_Config)
	testing.expect_value(t, task.timer_deadline, original)
	testing.expect_value(t, sleep_until_earlier(&r, {epoch = r.epoch, at = 0}), nil)
	// A cancelled task may still sleep with a deadline: its on_cancel waits
	// for teardown instead of yielding (docs/errors.md, section 5). Without
	// one it is refused.
	intrinsics.atomic_store(&task.cancel_requested, true)
	testing.expect_value(t, sleep_until_earlier(&r, deadline), .Pending)
	testing.expect_value(t, sleep_until_earlier(&r, {}), .Host_Cancelled)
	intrinsics.atomic_store(&task.cancel_requested, false)
	task.owner = &cpu.scheduler
	testing.expect_value(t, sleep_until_earlier(&cpu, deadline_after(&cpu, time.Hour)), .Unsupported_Operation)
}

Timer_Composition_Probe :: struct {
	r:                       Runtime,
	task:                    Task,
	done:                    sync.Sema,
	phase:                   int,
	early, later:            Deadline,
	first_tick, second_tick: time.Tick,
}

composed_timer_probe_resume :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Timer_Composition_Probe)data
	assert(!p.task.timer_active)

	if p.phase == 0 {
		p.early = deadline_after(&p.r, 20 * time.Millisecond)
		p.later = deadline_after(&p.r, 10 * time.Second)
		assert(sleep_until_earlier(&p.r, p.early) == .Pending)
		assert(sleep_until_earlier(&p.r, p.later) == .Pending)
		p.phase = 1
		return .Waiting
	}

	if p.phase == 1 {
		p.first_tick = time.tick_now()
		assert(deadline_after(&p.r, 0).at >= p.early.at)
		p.early = deadline_after(&p.r, 20 * time.Millisecond)
		assert(sleep_until_earlier(&p.r, p.early) == .Pending)
		p.phase = 2
		return .Waiting
	}

	p.second_tick = time.tick_now()
	assert(deadline_after(&p.r, 0).at >= p.early.at)

	return .Done
}

@(test)
composed_timer_wakes_at_the_earliest_cutoff_then_rearms :: proc(t: ^testing.T) {
	p: Timer_Composition_Probe
	assert(init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&p.r)
	p.task = {
		data = &p,
		resume = composed_timer_probe_resume,
		on_done = proc(data: rawptr) {
			probe := cast(^Timer_Composition_Probe)data
			shutdown(&probe.r)
			sync.post(&probe.done)
		},
	}

	assert(register(&p.r, &p.task) == nil)
	assert(wake(&p.r, &p.task))
	assert(start(&p.r) == nil)
	completed := sync.sema_wait_with_timeout(&p.done, 2 * time.Second)

	if !completed {
		shutdown(&p.r)
	}

	assert(join(&p.r) == nil)
	testing.expect(t, completed, "Later operation timer extended the protocol cutoff")
	testing.expect_value(t, p.phase, 2)
	testing.expect(t, time.tick_diff(p.first_tick, p.second_tick) > 0)
}

Full_Sleep_Probe :: struct {
	r:        Runtime,
	refusing: bool,
	tasks:    [64]Task,
	until:    Deadline,
	sleeping: int,
	done:     int,
}

@(test)
every_admitted_task_sleeps_at_once :: proc(t: ^testing.T) {
	p := new(Full_Sleep_Probe)
	defer free(p)
	// Once the runtime is up, its allocator refuses: no sleep may allocate.
	refusing := mem.Allocator {
		data = p,
		procedure = proc(
			data: rawptr,
			mode: mem.Allocator_Mode,
			size, alignment: int,
			old: rawptr,
			old_size: int,
			location := #caller_location,
		) -> ([]u8, mem.Allocator_Error) {
			p := cast(^Full_Sleep_Probe)data
			if sync.atomic_load(&p.refusing) && (mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed) {
				return nil, .Out_Of_Memory
			}
			return runtime.heap_allocator_proc(nil, mode, size, alignment, old, old_size, location)
		},
	}
	assert(init(&p.r, {workers = 2, task_capacity = len(p.tasks), io_capacity = 1, allocator = refusing}) == nil)
	assert(start(&p.r) == nil)
	p.until = deadline_after(&p.r, time.Hour)
	sync.atomic_store(&p.refusing, true)
	for &task in p.tasks {
		task = {
			data = p,
			resume = proc(data: rawptr) -> Resume_Result {
				p := cast(^Full_Sleep_Probe)data
				assert(sleep_until(&p.r, p.until) == .Pending)
				sync.atomic_add(&p.sleeping, 1)
				return .Waiting
			},
			on_cancel = proc(data: rawptr) -> Resume_Result {return .Done},
			on_done = proc(data: rawptr) {sync.atomic_add(&(cast(^Full_Sleep_Probe)data).done, 1)},
		}
		testing.expect_value(t, spawn(&p.r, &task), nil)
	}
	extra := Task {
		resume = proc(data: rawptr) -> Resume_Result {return .Done},
	}
	testing.expect_value(t, spawn(&p.r, &extra), Error(.Capacity))

	for start := time.tick_now(); sync.atomic_load(&p.sleeping) < len(p.tasks) && time.tick_since(start) < time.Minute; {
		time.sleep(time.Millisecond)
	}
	sleeping := 0

	for &rx in p.r.reactors {
		sync.lock(&rx.mu)
		sleeping += rx.timer_count
		sync.unlock(&rx.mu)
	}

	testing.expect_value(t, sleeping, len(p.tasks))

	for &task in p.tasks {
		testing.expect_value(t, cancel(&p.r, &task), nil)
	}
	for start := time.tick_now(); sync.atomic_load(&p.done) < len(p.tasks) && time.tick_since(start) < time.Minute; {
		time.sleep(time.Millisecond)
	}
	testing.expect_value(t, sync.atomic_load(&p.done), len(p.tasks))
	sync.atomic_store(&p.refusing, false)
	shutdown(&p.r)
	testing.expect_value(t, join(&p.r), nil)
	testing.expect_value(t, destroy(&p.r), nil)
}

@(test)
deadline_interrupts_only_a_poller_sleeping_past_it :: proc(t: ^testing.T) {
	r: Reactor
	testing.expect(t, !reactor_deadline_needs_interrupt_locked(&r, 1))
	testing.expect(t, !reactor_deadline_needs_interrupt_locked(&r, max(i64)))
	r.poll_until = max(i64)
	testing.expect(t, reactor_deadline_needs_interrupt_locked(&r, 1))
	testing.expect(t, reactor_deadline_needs_interrupt_locked(&r, max(i64) - 1))
	r.poll_until = 1000
	testing.expect(t, reactor_deadline_needs_interrupt_locked(&r, 999))
	testing.expect(t, !reactor_deadline_needs_interrupt_locked(&r, 1000))
	testing.expect(t, !reactor_deadline_needs_interrupt_locked(&r, 1001))
}

// A task counts its armed waits: reactor_prepare_task takes the reactor's
// lock only for a task with a wait or a timer to clear (it returns here while
// the test holds the lock), and the count follows every arm, clear and
// published event.
@(test)
prepare_task_locks_only_for_an_armed_task :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	task := Task {
		io_head = 0,
	}
	slot := &r.reactors[0].slots[0]
	slot.task = &task
	defer slot.task = nil
	sync.lock(&r.reactors[0].mu)
	reactor_prepare_task(&r.reactors[0], &task)
	sync.unlock(&r.reactors[0].mu)
	set_wait_locked(&r.reactors[0], slot, {.Read}, reactor_now(&r.reactors[0]) + i64(time.Hour))
	set_wait_locked(&r.reactors[0], slot, {.Read, .Write}, 0)
	testing.expect_value(t, task.io_waiting, u32(1))
	testing.expect(t, reactor_task_armed(&r.reactors[0], &task))
	reactor_prepare_task(&r.reactors[0], &task)
	testing.expect_value(t, task.io_waiting, u32(0))
	testing.expect_value(t, slot.waiting, Directions{})
	testing.expect(t, !reactor_task_armed(&r.reactors[0], &task))
	set_wait_locked(&r.reactors[0], slot, {.Read}, 0)
	testing.expect(t, reactor_publish_locked(&r.reactors[0], slot, {directions = {.Read}}))
	testing.expect_value(t, task.io_waiting, u32(0))
	clear_wait_locked(&r.reactors[0], slot)
	testing.expect_value(t, task.io_waiting, u32(0))
}
