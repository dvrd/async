package async_runtime

import "base:intrinsics"
import "core:mem"
import "core:net"
import "core:sync"
import "core:time"

Direction :: enum {
	Read,
	Write,
}

Directions :: bit_set[Direction]

Socket_Kind :: enum u8 {
	Stream,
	Listener,
	Datagram,
	Connecting,
}

Waiter :: struct {
	task:                             ^Task,
	socket:                           net.TCP_Socket,
	generation:                       u32,
	ready, waiting, expired:          Directions,
	kind:                             Socket_Kind,
	deadline_ns:                      i64,
	expired_at:                       i64,
	previous, next:                   u32,
	deadline_previous, deadline_next: u32,
	probing, drained:                 Directions,
	closed:                           bool,
	farewell_until:                   u32,
}

Reactor :: struct #align(128) {
	mu:               sync.Mutex,
	runtime:          ^Runtime,
	worker:           ^Worker,
	slots:            []Waiter,
	free_slots:       []int,
	free_count:       int,
	kernel, wake_fd:  i32,
	allocator:        mem.Allocator,
	enabled:          bool,
	deadline_waiters: int,
	timer_heap:       []^Task,
	timer_count:      int,
	wake_error:       i32,
	deadline_head:    u32,
	interrupts:       u64,
	poll_until:       i64,
	pwait2_refused:   bool,
}

Ready_Event :: struct {
	token:      u64,
	directions: Directions,
	closed:     bool,
}

reactor_init :: proc(
	r: ^Reactor,
	owner: ^Runtime,
	w: ^Worker,
	capacity: int,
	task_capacity: int,
	enabled: bool,
	allocator: mem.Allocator,
) -> Error {
	r.runtime = owner
	r.worker = w
	r.allocator = allocator
	r.kernel = -1
	r.wake_fd = -1
	if !enabled {
		return {}
	}

	var_err: mem.Allocator_Error
	r.timer_heap, var_err = mem.make_slice([]^Task, task_capacity, allocator)
	if var_err != nil {
		return var_err
	}

	r.slots, var_err = mem.make_slice([]Waiter, capacity, allocator)
	if var_err != nil {
		delete(r.timer_heap, allocator)
		r.timer_heap = nil
		return var_err
	}

	r.free_slots, var_err = mem.make_slice([]int, capacity, allocator)

	if var_err != nil {
		delete(r.slots, allocator)
		delete(r.timer_heap, allocator)
		r.slots = nil
		r.timer_heap = nil
		return var_err
	}

	r.free_count = capacity
	for &index, i in r.free_slots {
		index = capacity - 1 - i
	}

	if err := reactor_kernel_init(r); err != nil {
		reactor_kernel_destroy(r)
		delete(r.slots, allocator)
		delete(r.free_slots, allocator)
		delete(r.timer_heap, allocator)
		r.slots = nil
		r.free_slots = nil
		r.timer_heap = nil
		return err
	}

	r.enabled = true

	return {}
}

reactor_now :: proc(r: ^Reactor) -> i64 {
	return runtime_now(r.runtime)
}

deadline_token :: proc(r: ^Reactor, slot: ^Waiter) -> u32 {
	return u32((uintptr(slot) - uintptr(raw_data(r.slots))) / size_of(Waiter)) + 1
}

remove_deadline_locked :: proc(r: ^Reactor, slot: ^Waiter) {
	token := deadline_token(r, slot)

	if slot.deadline_previous == 0 && slot.deadline_next == 0 && r.deadline_head != token {
		return
	}

	if slot.deadline_previous != 0 {
		r.slots[int(slot.deadline_previous) - 1].deadline_next = slot.deadline_next
	} else {
		r.deadline_head = slot.deadline_next
	}

	if slot.deadline_next != 0 {
		r.slots[int(slot.deadline_next) - 1].deadline_previous = slot.deadline_previous
	}

	slot.deadline_previous = 0
	slot.deadline_next = 0
	r.deadline_waiters -= 1
}

set_wait_deadline_locked :: proc(r: ^Reactor, slot: ^Waiter, deadline: i64) {
	remove_deadline_locked(r, slot)
	slot.deadline_ns = deadline

	if slot.waiting == {} || deadline <= 0 {
		return
	}

	token := deadline_token(r, slot)
	slot.deadline_next = r.deadline_head

	if r.deadline_head != 0 {
		r.slots[int(r.deadline_head) - 1].deadline_previous = token
	}

	r.deadline_head = token
	r.deadline_waiters += 1
}

set_wait_locked :: proc(r: ^Reactor, slot: ^Waiter, directions: Directions, deadline_ns: i64) {
	assert(directions != {})
	clear_wait_locked(r, slot)
	slot.waiting = directions
	intrinsics.atomic_add_explicit(&slot.task.io_waiting, 1, .Relaxed)
	set_wait_deadline_locked(r, slot, deadline_ns)
}

clear_wait_locked :: proc(r: ^Reactor, slot: ^Waiter) {
	remove_deadline_locked(r, slot)
	if slot.waiting != {} {
		intrinsics.atomic_sub_explicit(&slot.task.io_waiting, 1, .Relaxed)
	}

	slot.waiting = {}
	if slot.kind != .Connecting {
		slot.deadline_ns = 0
	}
}

swap_timer_heap_locked :: proc(r: ^Reactor, a, b: int) {
	r.timer_heap[a], r.timer_heap[b] = r.timer_heap[b], r.timer_heap[a]
	r.timer_heap[a].timer_heap_index = u32(a + 1)
	r.timer_heap[b].timer_heap_index = u32(b + 1)
}

sift_timer_heap_up_locked :: proc(r: ^Reactor, index: int) -> int {
	i := index

	for i > 0 {
		parent := (i - 1) / 2

		if r.timer_heap[parent].timer_key <= r.timer_heap[i].timer_key {
			break
		}

		swap_timer_heap_locked(r, parent, i)
		i = parent
	}

	return i
}

sift_timer_heap_down_locked :: proc(r: ^Reactor, index: int) {
	i := index

	for {
		left := i * 2 + 1

		if left >= r.timer_count {
			break
		}

		soonest := left
		right := left + 1

		if right < r.timer_count &&
		   r.timer_heap[right].timer_key < r.timer_heap[left].timer_key {
			soonest = right
		}

		if r.timer_heap[i].timer_key <= r.timer_heap[soonest].timer_key {
			break
		}

		swap_timer_heap_locked(r, i, soonest)
		i = soonest
	}
}

remove_timer_locked :: proc(r: ^Reactor, task: ^Task) {
	if task.timer_heap_index == 0 {
		return
	}

	index := int(task.timer_heap_index) - 1
	last := r.timer_count - 1

	if index != last {
		r.timer_heap[index] = r.timer_heap[last]
		r.timer_heap[index].timer_heap_index = u32(index + 1)
	}

	r.timer_heap[last] = nil
	r.timer_count = last
	task.timer_heap_index = 0
	intrinsics.atomic_store_explicit(&task.timer_active, false, .Relaxed)
	if index < r.timer_count {
		index = sift_timer_heap_up_locked(r, index)
		sift_timer_heap_down_locked(r, index)
	}
}

reactor_prepare_task :: proc(r: ^Reactor, task: ^Task) {
	if !r.enabled {
		return
	}

	if intrinsics.atomic_load_explicit(&task.io_waiting, .Relaxed) == 0 &&
	   !intrinsics.atomic_load_explicit(&task.timer_active, .Relaxed) {
		return
	}

	sync.lock(&r.mu)
	defer sync.unlock(&r.mu)
	for index := task.io_head; index >= 0; index = int(r.slots[index].next) - 1 {
		clear_wait_locked(r, &r.slots[index])
	}

	intrinsics.atomic_store_explicit(&task.timer_active, false, .Relaxed)
}

reactor_task_armed :: proc(r: ^Reactor, task: ^Task) -> bool {
	if !r.enabled {
		return false
	}

	sync.lock(&r.mu)
	defer sync.unlock(&r.mu)

	return task.timer_active || task.io_waiting > 0
}

close_slot_locked :: proc(r: ^Reactor, index: int) {
	slot := &r.slots[index]
	owner := slot.task
	clear_wait_locked(r, slot)
	slot.deadline_ns = 0
	if slot.previous != 0 {
		r.slots[slot.previous - 1].next = slot.next
	} else {
		owner.io_head = int(slot.next) - 1
	}

	if slot.next != 0 {
		r.slots[slot.next - 1].previous = slot.previous
	}

	if owner.read_emptied == u32(index + 1) {
		owner.read_emptied = 0
	}

	if owner.read_dry == u32(index + 1) {
		owner.read_dry = 0
	}

	reactor_kernel_detach(r, slot.socket)
	net.close(slot.socket)
	slot.task = nil
	r.free_slots[r.free_count] = index
	r.free_count += 1
	intrinsics.atomic_sub_explicit(&r.runtime.io_used, 1, .Relaxed)
}

reactor_grow_locked :: proc(r: ^Reactor) -> Error {
	assert(r.free_count == 0)
	old_count := len(r.slots)
	count := min(max(old_count * 2, 8), r.runtime.io_capacity)
	assert(count > old_count, "the io capacity has room for the socket")
	slots, slots_error := mem.make_slice([]Waiter, count, r.allocator)

	if slots_error != nil {
		return slots_error
	}

	free_slots, free_error := mem.make_slice([]int, count, r.allocator)

	if free_error != nil {
		delete(slots, r.allocator)
		return free_error
	}

	copy(slots, r.slots)
	for i in 0 ..< count - old_count {
		free_slots[i] = count - 1 - i
	}

	delete(r.slots, r.allocator)
	delete(r.free_slots, r.allocator)
	r.slots, r.free_slots = slots, free_slots
	r.free_count = count - old_count

	return {}
}

reactor_release_task_locked :: proc(r: ^Reactor, task: ^Task) {
	for task.io_head >= 0 {
		close_slot_locked(r, task.io_head)
	}

	remove_timer_locked(r, task)
}

reactor_release_task :: proc(r: ^Reactor, task: ^Task) {
	if !r.enabled {
		return
	}

	sync.lock(&r.mu)
	reactor_release_task_locked(r, task)
	sync.unlock(&r.mu)
}

take_expiry_locked :: proc(slot: ^Waiter, directions: Directions, deadline_ns: i64) -> bool {
	expired := slot.expired & directions

	if expired == {} {
		return false
	}

	slot.expired -= expired
	return deadline_ns != 0 && deadline_ns <= slot.expired_at
}

slot_token :: proc(r: ^Reactor, slot: ^Waiter) -> u64 {
	return u64(slot.generation) << 32 | u64(deadline_token(r, slot))
}

arm_write_locked :: proc(r: ^Reactor, slot: ^Waiter, directions: Directions) -> Error {
	if .Write not_in directions {
		return .Pending
	}

	if error := reactor_kernel_arm_write(r, slot.socket, slot_token(r, slot)); error != nil {
		clear_wait_locked(r, slot)
		return error
	}

	return .Pending
}

reactor_wait_locked :: proc(
	r: ^Reactor,
	slot: ^Waiter,
	direction: Direction,
	deadline_ns: i64,
	now: i64,
) -> Error {
	if take_expiry_locked(slot, { direction }, deadline_ns) {
		return .Deadline_Exceeded
	}

	if deadline_ns > 0 && now >= deadline_ns {
		return .Deadline_Exceeded
	}

	if direction in slot.ready {
		slot.ready -= { direction }
		return {}
	}

	set_wait_locked(r, slot, { direction }, deadline_ns)

	return .Pending
}

reactor_sleep :: proc(
	r: ^Reactor,
	task: ^Task,
	deadline_ns: i64,
	preserve_earlier := false,
) -> Error {
	sync.lock(&r.mu)

	if preserve_earlier && task.timer_active && task.timer_deadline <= deadline_ns {
		sync.unlock(&r.mu)
		return .Pending
	}

	task.timer_deadline = deadline_ns
	intrinsics.atomic_store_explicit(&task.timer_active, true, .Relaxed)
	if task.timer_heap_index == 0 {
		assert(
			r.timer_count < len(r.timer_heap),
			"more sleeping tasks than the runtime's task capacity",
		)
		r.timer_heap[r.timer_count] = task
		r.timer_count += 1
		task.timer_heap_index = u32(r.timer_count)
		task.timer_key = deadline_ns
		_ = sift_timer_heap_up_locked(r, r.timer_count - 1)
	} else if deadline_ns < task.timer_key {
		task.timer_key = deadline_ns
		_ = sift_timer_heap_up_locked(r, int(task.timer_heap_index) - 1)
	}

	interrupt := reactor_deadline_needs_interrupt_locked(r, deadline_ns)
	sync.unlock(&r.mu)

	if interrupt {
		reactor_interrupt(r)
	}

	return .Pending
}

reactor_deadline_needs_interrupt_locked :: proc(r: ^Reactor, deadline_ns: i64) -> bool {
	return r.poll_until != 0 && deadline_ns < r.poll_until
}

reactor_interrupt :: proc(data: rawptr) {
	r := cast(^Reactor)data
	intrinsics.atomic_add(&r.interrupts, 1)

	if err := reactor_kernel_interrupt(r); err != nil {
		code := i32(err.(Platform_Error) or_else .NONE)
		intrinsics.atomic_store(&r.wake_error, code if code != 0 else -1)
	}
}

reactor_poll :: proc(data: rawptr, block: bool) {
	r := cast(^Reactor)data
	timeout := time.Duration(-1) if block else time.Duration(0)

	if block {
		now := reactor_now(r)
		sync.lock(&r.mu)
		if r.deadline_waiters > len(r.slots) / 4 {
			for &slot in r.slots {
				if slot.waiting != {} && slot.deadline_ns > 0 {
					left := time.Duration(max(slot.deadline_ns - now, 0))

					if timeout < 0 || left < timeout {
						timeout = left
					}
				}
			}

		} else {
			for token := r.deadline_head;
			    token != 0;
			    token = r.slots[int(token) - 1].deadline_next {
				slot := &r.slots[int(token) - 1]
				left := time.Duration(max(slot.deadline_ns - now, 0))

				if timeout < 0 || left < timeout {
					timeout = left
				}
			}
		}

		if r.timer_count > 0 {
			task := r.timer_heap[0]
			left := time.Duration(max(task.timer_key - now, 0))

			if timeout < 0 || left < timeout {
				timeout = left
			}
		}

		r.poll_until = max(i64) if timeout < 0 else now + min(i64(timeout), max(i64) - now)
		sync.unlock(&r.mu)
	}

	events: [128]Ready_Event = ---
	n, err := reactor_kernel_wait(r, events[:], timeout)
	_scheduler_driver_awake(r.worker)

	if err != nil {
		sync.lock(&r.mu)
		r.poll_until = 0
		sync.unlock(&r.mu)
		sync.lock(&r.runtime.scheduler.mu)
		r.runtime.last_error = err
		sync.unlock(&r.runtime.scheduler.mu)
		shutdown(r.runtime)
		return
	}

	now := reactor_now(r)
	sync.lock(&r.mu)
	defer sync.unlock(&r.mu)
	r.poll_until = 0
	ready_tasks: [128]^Task = ---
	count := 0

	for event in events[:n] {
		if event.token == 0 {
			continue
		}

		index := int(u32(event.token)) - 1

		if index < 0 || index >= len(r.slots) {
			continue
		}

		slot := &r.slots[index]

		if slot.task == nil || slot.generation != u32(event.token >> 32) {
			continue
		}

		if reactor_publish_locked(r, slot, event) {
			ready_tasks[count] = slot.task
			count += 1
		}
	}

	sync.lock(&r.worker.mu)
	for task in ready_tasks[:count] {
		wake_locked(r.worker, task)
	}

	sync.unlock(&r.worker.mu)

	if r.deadline_waiters > len(r.slots) / 4 {
		for &slot in r.slots {
			if slot.waiting != {} && slot.deadline_ns > 0 && slot.deadline_ns <= now {
				slot.expired += slot.waiting
				slot.expired_at = slot.deadline_ns
				clear_wait_locked(r, &slot)
				wake(r.runtime, slot.task)
			}
		}

	} else {
		for token := r.deadline_head; token != 0; {
			slot := &r.slots[int(token) - 1]
			next := slot.deadline_next

			if slot.deadline_ns <= now {
				slot.expired += slot.waiting
				slot.expired_at = slot.deadline_ns
				clear_wait_locked(r, slot)
				wake(r.runtime, slot.task)
			}

			token = next
		}
	}

	expire_timers_locked(r, now)
}

reactor_publish_locked :: proc(r: ^Reactor, slot: ^Waiter, event: Ready_Event) -> bool {
	directions := event.directions
	slot.ready += directions
	slot.probing -= directions
	slot.drained -= directions
	if event.closed {
		slot.closed = true
	}

	if slot.waiting & directions == {} {
		return false
	}

	clear_wait_locked(r, slot)

	return true
}

expire_timers_locked :: proc(r: ^Reactor, now: i64) {
	for r.timer_count > 0 && r.timer_heap[0].timer_key <= now {
		task := r.timer_heap[0]

		if task.timer_active && task.timer_deadline > now {
			task.timer_key = task.timer_deadline
			sift_timer_heap_down_locked(r, 0)
			continue
		}

		armed := task.timer_active
		remove_timer_locked(r, task)
		if armed {
			wake(r.runtime, task)
		}
	}
}

reactor_destroy :: proc(r: ^Reactor) {
	if r.enabled {
		assert(r.free_count == len(r.slots))
		reactor_kernel_destroy(r)
	}

	delete(r.slots, r.allocator)
	delete(r.free_slots, r.allocator)
	delete(r.timer_heap, r.allocator)
	r.timer_heap = nil
	r.timer_count = 0
	r.enabled = false
}
