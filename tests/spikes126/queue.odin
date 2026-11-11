#+build darwin
package spikes126

import "base:intrinsics"
import "core:mem"
import "core:sync"
import "core:thread"
import "core:time"

// Experimental queues only. Production scheduler.odin is unchanged unless the
// adoption gate passes. Admission is a counter, not the ring's length: the
// ring still uses len(slots) as its storage, matching today's coupling, while
// the intrusive queue stores the limit separately.

Q_State :: enum u8 {
	Waiting,
	Queued,
	Running,
	Done,
}

Q_Task :: struct {
	id:           int,
	state:        Q_State,
	wake_pending: bool,
	cancel:       bool,
	member:       bool,
	ready_next:   ^Q_Task,
}

Ring_Queue :: struct {
	slots:               []^Q_Task,
	head, count:         int,
	registered:          int,
	retiring:            int,
	stopping:            bool,
	trace:               ^[dynamic]int,
	mu:                  sync.Mutex,
	changed:             sync.Cond,
}

Intrusive_Queue :: struct {
	head, tail:          ^Q_Task,
	count:               int,
	admission_limit:     int,
	registered:          int,
	retiring:            int,
	stopping:            bool,
	trace:               ^[dynamic]int,
	mu:                  sync.Mutex,
	changed:             sync.Cond,
}

ring_init :: proc(q: ^Ring_Queue, limit: int, allocator: mem.Allocator) -> mem.Allocator_Error {
	slots, err := make([]^Q_Task, limit, allocator)
	if err != nil do return err
	q.slots = slots
	return nil
}

ring_destroy :: proc(q: ^Ring_Queue, allocator: mem.Allocator) {
	delete(q.slots, allocator)
	q^ = {}
}

ring_admission :: proc(q: ^Ring_Queue) -> int {
	return len(q.slots)
}

intrusive_init :: proc(q: ^Intrusive_Queue, limit: int) {
	q.admission_limit = limit
}

ring_register :: proc(q: ^Ring_Queue, task: ^Q_Task) -> bool {
	if q.stopping || task.state != .Waiting || task.member do return false
	if q.registered + q.retiring >= len(q.slots) do return false
	q.registered += 1
	return true
}

intrusive_register :: proc(q: ^Intrusive_Queue, task: ^Q_Task) -> bool {
	if q.stopping || task.state != .Waiting || task.member do return false
	if q.registered + q.retiring >= q.admission_limit do return false
	q.registered += 1
	return true
}

ring_enqueue :: proc(q: ^Ring_Queue, task: ^Q_Task) {
	assert(q.count < len(q.slots))
	assert(!task.member)
	task.state = .Queued
	task.member = true
	q.slots[(q.head + q.count) % len(q.slots)] = task
	q.count += 1
	if q.trace != nil {
		_ = append(q.trace, task.id)
	}
}

intrusive_enqueue :: proc(q: ^Intrusive_Queue, task: ^Q_Task) {
	assert(q.count < q.admission_limit)
	assert(!task.member && task.ready_next == nil)
	task.state = .Queued
	task.member = true
	if q.tail != nil {
		q.tail.ready_next = task
	} else {
		q.head = task
	}
	q.tail = task
	q.count += 1
	if q.trace != nil {
		_ = append(q.trace, task.id)
	}
}

ring_wake :: proc(q: ^Ring_Queue, task: ^Q_Task) -> bool {
	if q.stopping || task.state == .Done do return false
	switch task.state {
	case .Waiting:
		ring_enqueue(q, task)
		sync.cond_signal(&q.changed)
	case .Queued:
	case .Running:
		task.wake_pending = true
	case .Done:
		return false
	}
	return true
}

intrusive_wake :: proc(q: ^Intrusive_Queue, task: ^Q_Task) -> bool {
	if q.stopping || task.state == .Done do return false
	switch task.state {
	case .Waiting:
		intrusive_enqueue(q, task)
		sync.cond_signal(&q.changed)
	case .Queued:
	case .Running:
		task.wake_pending = true
	case .Done:
		return false
	}
	return true
}

ring_dequeue :: proc(q: ^Ring_Queue) -> ^Q_Task {
	if q.count == 0 do return nil
	task := q.slots[q.head]
	q.slots[q.head] = nil
	q.head = (q.head + 1) % len(q.slots)
	q.count -= 1
	task.member = false
	return task
}

intrusive_dequeue :: proc(q: ^Intrusive_Queue) -> ^Q_Task {
	task := q.head
	if task == nil do return nil
	q.head = task.ready_next
	if q.head == nil do q.tail = nil
	task.ready_next = nil
	task.member = false
	q.count -= 1
	return task
}

// Grow storage only. Callers keep the admission check separate for the
// intrusive queue; the ring's admission remains its buffer length, as today.
ring_grow :: proc(q: ^Ring_Queue, limit: int, allocator: mem.Allocator) -> bool {
	if limit <= len(q.slots) do return true
	next, err := make([]^Q_Task, limit, allocator)
	if err != nil do return false
	for i in 0 ..< q.count {
		next[i] = q.slots[(q.head + i) % len(q.slots)]
	}
	delete(q.slots, allocator)
	q.slots = next
	q.head = 0
	return true
}

intrusive_grow :: proc(q: ^Intrusive_Queue, limit: int) -> bool {
	if limit < q.admission_limit do return false
	q.admission_limit = limit
	return true
}

ring_retire_waiting :: proc(q: ^Ring_Queue, task: ^Q_Task) -> bool {
	if task.member || task.state != .Waiting do return false
	task.state = .Done
	q.registered -= 1
	return true
}

intrusive_retire_waiting :: proc(q: ^Intrusive_Queue, task: ^Q_Task) -> bool {
	if task.member || task.state != .Waiting do return false
	task.state = .Done
	q.registered -= 1
	return true
}

ring_shutdown :: proc(q: ^Ring_Queue, tasks: []^Q_Task) {
	q.stopping = true
	for task in tasks {
		if task.state == .Done do continue
		task.cancel = true
		if task.state == .Waiting do ring_enqueue(q, task)
		else if task.state == .Running do task.wake_pending = true
	}
}

intrusive_shutdown :: proc(q: ^Intrusive_Queue, tasks: []^Q_Task) {
	q.stopping = true
	for task in tasks {
		if task.state == .Done do continue
		task.cancel = true
		if task.state == .Waiting do intrusive_enqueue(q, task)
		else if task.state == .Running do task.wake_pending = true
	}
}

ring_ids :: proc(q: ^Ring_Queue, dst: []int) -> int {
	n := q.count
	for i in 0 ..< n {
		dst[i] = q.slots[(q.head + i) % len(q.slots)].id
	}
	return n
}

intrusive_ids :: proc(q: ^Intrusive_Queue, dst: []int) -> int {
	n := 0
	for task := q.head; task != nil; task = task.ready_next {
		dst[n] = task.id
		n += 1
	}
	return n
}

// Locked-section cost of one batch of enqueues plus dequeues. Excludes the
// condition variable so the representation itself is visible.

measure_ring_locked :: proc(samples: []i64, batch: int, allocator: mem.Allocator) {
	q: Ring_Queue
	assert(ring_init(&q, batch, allocator) == nil)
	defer ring_destroy(&q, allocator)
	tasks := make([]Q_Task, batch) or_else panic("queue tasks")
	defer delete(tasks)
	for i in 0 ..< batch {
		tasks[i].id = i
		assert(ring_register(&q, &tasks[i]))
	}
	for &sample in samples {
		start := time.tick_now()
		for i in 0 ..< batch {
			tasks[i].state = .Waiting
			ring_enqueue(&q, &tasks[i])
		}
		for _ in 0 ..< batch {
			task := ring_dequeue(&q)
			assert(task != nil)
			task.state = .Waiting
		}
		sample = i64(time.tick_diff(start, time.tick_now()))
	}
}

measure_intrusive_locked :: proc(samples: []i64, batch: int) {
	q: Intrusive_Queue
	intrusive_init(&q, batch)
	tasks := make([]Q_Task, batch) or_else panic("queue tasks")
	defer delete(tasks)
	for i in 0 ..< batch {
		tasks[i].id = i
		assert(intrusive_register(&q, &tasks[i]))
	}
	for &sample in samples {
		start := time.tick_now()
		for i in 0 ..< batch {
			tasks[i].state = .Waiting
			tasks[i].ready_next = nil
			intrusive_enqueue(&q, &tasks[i])
		}
		for _ in 0 ..< batch {
			task := intrusive_dequeue(&q)
			assert(task != nil)
			task.state = .Waiting
		}
		sample = i64(time.tick_diff(start, time.tick_now()))
	}
}

measure_ring_growth :: proc(samples: []i64, from, to: int, allocator: mem.Allocator) {
	for &sample in samples {
		q: Ring_Queue
		assert(ring_init(&q, from, allocator) == nil)
		tasks := make([]Q_Task, from) or_else panic("growth tasks")
		for i in 0 ..< from {
			tasks[i].id = i
			assert(ring_register(&q, &tasks[i]))
			ring_enqueue(&q, &tasks[i])
		}
		sync.lock(&q.mu)
		start := time.tick_now()
		ok := ring_grow(&q, to, allocator)
		sample = i64(time.tick_diff(start, time.tick_now()))
		sync.unlock(&q.mu)
		assert(ok && q.count == from && q.head == 0)
		for i in 0 ..< from {
			assert(ring_dequeue(&q).id == i)
		}
		delete(tasks)
		ring_destroy(&q, allocator)
	}
}

measure_intrusive_growth :: proc(samples: []i64, from, to: int) {
	for &sample in samples {
		q: Intrusive_Queue
		intrusive_init(&q, from)
		tasks := make([]Q_Task, from) or_else panic("growth tasks")
		for i in 0 ..< from {
			tasks[i].id = i
			assert(intrusive_register(&q, &tasks[i]))
			intrusive_enqueue(&q, &tasks[i])
		}
		sync.lock(&q.mu)
		start := time.tick_now()
		ok := intrusive_grow(&q, to)
		sample = i64(time.tick_diff(start, time.tick_now()))
		sync.unlock(&q.mu)
		assert(ok && q.count == from && q.admission_limit == to)
		for i in 0 ..< from {
			assert(intrusive_dequeue(&q).id == i)
		}
		delete(tasks)
	}
}

Ping_Kind :: enum {
	Ring,
	Intrusive,
}

Ping :: struct {
	kind:      Ping_Kind,
	samples:   []i64,
	produced:  int,
	consumed:  int,
	stop:      int,
	ring:      Ring_Queue,
	intrusive: Intrusive_Queue,
	task:      Q_Task,
}

ping_producer :: proc(p: ^Ping) {
	for i in 0 ..< len(p.samples) {
		p.task.state = .Waiting
		p.task.ready_next = nil
		p.task.member = false
		start := time.tick_now()
		if p.kind == .Ring {
			sync.lock(&p.ring.mu)
			ring_wake(&p.ring, &p.task)
			sync.unlock(&p.ring.mu)
		} else {
			sync.lock(&p.intrusive.mu)
			intrusive_wake(&p.intrusive, &p.task)
			sync.unlock(&p.intrusive.mu)
		}
		for intrinsics.atomic_load(&p.consumed) == i {
			if intrinsics.atomic_load(&p.stop) != 0 do return
		}
		p.samples[i] = i64(time.tick_diff(start, time.tick_now()))
		intrinsics.atomic_add(&p.produced, 1)
	}
}

ping_consumer :: proc(p: ^Ping) {
	for _ in 0 ..< len(p.samples) {
		task: ^Q_Task
		if p.kind == .Ring {
			sync.lock(&p.ring.mu)
			for p.ring.count == 0 && intrinsics.atomic_load(&p.stop) == 0 {
				sync.cond_wait(&p.ring.changed, &p.ring.mu)
			}
			task = ring_dequeue(&p.ring)
			sync.unlock(&p.ring.mu)
		} else {
			sync.lock(&p.intrusive.mu)
			for p.intrusive.count == 0 && intrinsics.atomic_load(&p.stop) == 0 {
				sync.cond_wait(&p.intrusive.changed, &p.intrusive.mu)
			}
			task = intrusive_dequeue(&p.intrusive)
			sync.unlock(&p.intrusive.mu)
		}
		if task == nil do return
		task.state = .Waiting
		intrinsics.atomic_add(&p.consumed, 1)
	}
}

measure_ping :: proc(kind: Ping_Kind, samples: []i64, allocator: mem.Allocator) -> bool {
	p := new(Ping)
	defer free(p)
	p.kind = kind
	p.samples = samples
	if kind == .Ring {
		if ring_init(&p.ring, 4, allocator) != nil do return false
		defer ring_destroy(&p.ring, allocator)
		assert(ring_register(&p.ring, &p.task))
		return run_ping(p)
	}
	intrusive_init(&p.intrusive, 4)
	assert(intrusive_register(&p.intrusive, &p.task))
	return run_ping(p)
}

run_ping :: proc(p: ^Ping) -> bool {
	consumer := thread.create_and_start_with_poly_data(p, ping_consumer)
	producer := thread.create_and_start_with_poly_data(p, ping_producer)
	if consumer == nil || producer == nil {
		intrinsics.atomic_store(&p.stop, 1)
		if p.kind == .Ring {
			sync.lock(&p.ring.mu)
			sync.cond_broadcast(&p.ring.changed)
			sync.unlock(&p.ring.mu)
		} else {
			sync.lock(&p.intrusive.mu)
			sync.cond_broadcast(&p.intrusive.changed)
			sync.unlock(&p.intrusive.mu)
		}
		if consumer != nil do thread.destroy(consumer)
		if producer != nil do thread.destroy(producer)
		return false
	}
	thread.destroy(producer)
	intrinsics.atomic_store(&p.stop, 1)
	if p.kind == .Ring {
		sync.lock(&p.ring.mu)
		sync.cond_broadcast(&p.ring.changed)
		sync.unlock(&p.ring.mu)
	} else {
		sync.lock(&p.intrusive.mu)
		sync.cond_broadcast(&p.intrusive.changed)
		sync.unlock(&p.intrusive.mu)
	}
	thread.destroy(consumer)
	return p.consumed == len(p.samples)
}

Queue_Bytes :: struct {
	ring_67, intrusive_links_67:         int,
	ring_4096, intrusive_links_4096:     int,
	ring_after_drain_two_tasks:          int,
	intrusive_after_drain_two_tasks:     int,
}

// Ring storage follows admission capacity. Intrusive links live only in caller
// Task objects, so a drained runtime keeps the grown ring and drops task links
// with the tasks. 107's post-drain snapshot still has task capacity 67.
queue_bytes :: proc() -> Queue_Bytes {
	pointer := size_of(^Q_Task)
	return {
		ring_67 = 67 * pointer,
		intrusive_links_67 = 67 * pointer,
		ring_4096 = 4096 * pointer,
		intrusive_links_4096 = 4096 * pointer,
		ring_after_drain_two_tasks = 67 * pointer,
		intrusive_after_drain_two_tasks = 2 * pointer,
	}
}
