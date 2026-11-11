#+build darwin
package spikes126

import async "../../"
import "base:runtime"
import "core:mem"
import "core:slice"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Fail_Alloc :: struct {
	backing:     mem.Allocator,
	fail_on, calls, live: int,
}

fail_alloc_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Fail_Alloc)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.calls += 1
		if state.calls == state.fail_on do return nil, .Out_Of_Memory
	}
	result, err := state.backing.procedure(
		state.backing.data,
		mode,
		size,
		alignment,
		old_memory,
		old_size,
		location,
	)
	if err == nil {
		if (mode == .Alloc || mode == .Alloc_Non_Zeroed) && len(result) > 0 do state.live += 1
		if mode == .Free && old_memory != nil do state.live -= 1
	}
	return result, err
}

@(test)
ring_preserves_wrapped_fifo_across_growth :: proc(t: ^testing.T) {
	q: Ring_Queue
	assert(ring_init(&q, 4, context.allocator) == nil)
	defer ring_destroy(&q, context.allocator)
	tasks: [4]Q_Task
	for i in 0 ..< 4 {
		tasks[i].id = i
		assert(ring_register(&q, &tasks[i]))
		ring_enqueue(&q, &tasks[i])
	}
	assert(ring_dequeue(&q).id == 0)
	assert(ring_dequeue(&q).id == 1)
	// Head is near the end. Growth must replay C, D in FIFO order.
	tasks[0].state = .Waiting
	tasks[0].member = false
	tasks[1].state = .Waiting
	tasks[1].member = false
	// Only two admission slots are free in the task counter, but the ring
	// still holds C and D. Re-register is not required: the same tasks were
	// not retired. Enqueue the two already-registered tasks again.
	q.registered = 2
	ring_enqueue(&q, &tasks[0])
	ring_enqueue(&q, &tasks[1])
	assert(ring_grow(&q, 8, context.allocator))
	got: [4]int
	for i in 0 ..< 4 do got[i] = ring_dequeue(&q).id
	testing.expect_value(t, got, [4]int{2, 3, 0, 1})
	testing.expect_value(t, q.count, 0)
	testing.expect_value(t, ring_admission(&q), 8)
}

@(test)
ring_growth_failure_keeps_the_old_ring :: proc(t: ^testing.T) {
	state := Fail_Alloc {
		backing = runtime.heap_allocator(),
		fail_on = 1,
	}
	allocator := mem.Allocator{fail_alloc_proc, &state}
	q: Ring_Queue
	assert(ring_init(&q, 2, runtime.heap_allocator()) == nil)
	defer ring_destroy(&q, runtime.heap_allocator())
	tasks: [2]Q_Task
	for i in 0 ..< 2 {
		tasks[i].id = i
		assert(ring_register(&q, &tasks[i]))
		ring_enqueue(&q, &tasks[i])
	}
	before := raw_data(q.slots)
	testing.expect(t, !ring_grow(&q, 8, allocator))
	testing.expect(t, raw_data(q.slots) == before && q.count == 2 && q.head == 0)
	testing.expect_value(t, ring_dequeue(&q).id, 0)
	testing.expect_value(t, ring_dequeue(&q).id, 1)
	testing.expect_value(t, state.live, 0)
}

@(test)
intrusive_admission_is_not_a_ring_allocation :: proc(t: ^testing.T) {
	q: Intrusive_Queue
	intrusive_init(&q, 2)
	tasks: [3]Q_Task
	assert(intrusive_register(&q, &tasks[0]))
	assert(intrusive_register(&q, &tasks[1]))
	testing.expect(t, !intrusive_register(&q, &tasks[2]))
	testing.expect(t, intrusive_grow(&q, 3))
	testing.expect(t, intrusive_register(&q, &tasks[2]))
	testing.expect_value(t, q.admission_limit, 3)
	testing.expect_value(t, q.registered, 3)
}

@(test)
wakes_coalesce_to_one_membership :: proc(t: ^testing.T) {
	q: Intrusive_Queue
	intrusive_init(&q, 4)
	task: Q_Task
	assert(intrusive_register(&q, &task))
	testing.expect(t, intrusive_wake(&q, &task))
	testing.expect(t, intrusive_wake(&q, &task))
	testing.expect_value(t, q.count, 1)
	testing.expect(t, task.member)
	found := intrusive_dequeue(&q)
	testing.expect(t, found == &task && !task.member && q.count == 0)
	task.state = .Running
	testing.expect(t, intrusive_wake(&q, &task))
	testing.expect(t, intrusive_wake(&q, &task))
	testing.expect(t, q.count == 0 && task.wake_pending)
	task.state = .Done
	testing.expect(t, !intrusive_wake(&q, &task))
}

@(test)
shutdown_enqueues_waiting_tasks_once :: proc(t: ^testing.T) {
	q: Ring_Queue
	assert(ring_init(&q, 4, context.allocator) == nil)
	defer ring_destroy(&q, context.allocator)
	tasks: [3]Q_Task
	ptrs: [3]^Q_Task
	for i in 0 ..< 3 {
		tasks[i].id = i
		ptrs[i] = &tasks[i]
		assert(ring_register(&q, &tasks[i]))
	}
	ring_enqueue(&q, &tasks[0])
	tasks[2].state = .Running
	ring_shutdown(&q, ptrs[:])
	testing.expect(t, tasks[0].member && tasks[1].member && tasks[1].cancel)
	testing.expect(t, tasks[2].wake_pending && !tasks[2].member)
	testing.expect_value(t, q.count, 2)
	testing.expect_value(t, ring_dequeue(&q).id, 0)
	testing.expect_value(t, ring_dequeue(&q).id, 1)
	testing.expect_value(t, q.count, 0)
}

@(test)
retire_waiting_frees_admission_and_refuses_queued :: proc(t: ^testing.T) {
	q: Intrusive_Queue
	intrusive_init(&q, 1)
	task, extra: Q_Task
	assert(intrusive_register(&q, &task))
	testing.expect(t, !intrusive_register(&q, &extra))
	intrusive_enqueue(&q, &task)
	testing.expect(t, !intrusive_retire_waiting(&q, &task))
	assert(intrusive_dequeue(&q) == &task)
	task.state = .Waiting
	testing.expect(t, intrusive_retire_waiting(&q, &task))
	testing.expect_value(t, q.registered, 0)
	testing.expect(t, intrusive_register(&q, &extra))
}

Consumer :: struct {
	queue: ^Intrusive_Queue,
	got:   ^[dynamic]int,
	n:     int,
}

consume_fifo :: proc(c: ^Consumer) {
	for len(c.got) < c.n {
		sync.lock(&c.queue.mu)
		for c.queue.count == 0 {
			sync.cond_wait(&c.queue.changed, &c.queue.mu)
		}
		task := intrusive_dequeue(c.queue)
		_ = append(c.got, task.id)
		sync.unlock(&c.queue.mu)
	}
}

Producer :: struct {
	queue: ^Intrusive_Queue,
	tasks: []^Q_Task,
}

produce_fifo :: proc(p: ^Producer) {
	for task in p.tasks {
		sync.lock(&p.queue.mu)
		intrusive_wake(p.queue, task)
		sync.unlock(&p.queue.mu)
	}
}

@(test)
concurrent_producers_preserve_enqueue_order :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	N :: 200
	q: Intrusive_Queue
	intrusive_init(&q, N)
	trace: [dynamic]int
	defer delete(trace)
	q.trace = &trace
	tasks := make([]Q_Task, N) or_else panic("tasks")
	defer delete(tasks)
	ptrs := make([]^Q_Task, N) or_else panic("pointers")
	defer delete(ptrs)
	for i in 0 ..< N {
		tasks[i].id = i
		ptrs[i] = &tasks[i]
		assert(intrusive_register(&q, &tasks[i]))
	}
	got: [dynamic]int
	defer delete(got)
	consumer_state := Consumer{&q, &got, N}
	consumer := thread.create_and_start_with_poly_data(&consumer_state, consume_fifo)
	testing.expect(t, consumer != nil)
	producers: [4]^thread.Thread
	states: [4]Producer
	share := N / 4
	for i in 0 ..< 4 {
		states[i] = {&q, ptrs[i * share:(i + 1) * share]}
		producers[i] = thread.create_and_start_with_poly_data(&states[i], produce_fifo)
		testing.expect(t, producers[i] != nil)
	}
	for producer in producers do thread.destroy(producer)
	thread.destroy(consumer)
	testing.expect(t, slice.equal(got[:], trace[:]))
	testing.expect_value(t, len(got), N)
	testing.expect_value(t, q.count, 0)
}

@(test)
vector_growth_keeps_handles_and_rolls_back :: proc(t: ^testing.T) {
	v: Vector_Slots
	assert(vector_init(&v, 4, context.allocator))
	defer vector_destroy(&v, context.allocator)
	first, ok := vector_alloc(&v)
	testing.expect(t, ok)
	assert(vector_grow(&v, 8, context.allocator))
	pointer, found := vector_lookup(&v, first)
	testing.expect(t, found && read_u32(pointer, OFF_GEN) == u32(first.token >> 32))
	testing.expect(t, vector_cancel(&v, first))
	testing.expect(t, vector_close(&v, first))
	_, closed := vector_lookup(&v, first)
	testing.expect(t, !closed)
	again, again_ok := vector_alloc(&v)
	testing.expect(t, again_ok && again.token != first.token)
	state := Fail_Alloc {
		backing = runtime.heap_allocator(),
		fail_on = 2,
	}
	allocator := mem.Allocator{fail_alloc_proc, &state}
	before := v.capacity
	testing.expect(t, !vector_grow(&v, 32, allocator))
	testing.expect_value(t, v.capacity, before)
	testing.expect_value(t, state.live, 0)
	vector_shutdown(&v)
	testing.expect_value(t, v.live, 0)
	testing.expect_value(t, v.free_count, v.capacity)
}

@(test)
segment_pages_stay_put_and_reject_stale_handles :: proc(t: ^testing.T) {
	s: Segmented_Slots
	assert(segment_init(&s, 4, context.allocator))
	defer segment_destroy(&s)
	base := raw_data(s.pages[0])
	first, ok := segment_alloc(&s)
	testing.expect(t, ok)
	assert(segment_append(&s, context.allocator))
	testing.expect(t, raw_data(s.pages[0]) == base)
	_, found := segment_lookup(&s, first)
	testing.expect(t, found)
	testing.expect(t, segment_cancel(&s, first))
	testing.expect(t, segment_close(&s, first))
	_, closed := segment_lookup(&s, first)
	testing.expect(t, !closed)
	state := Fail_Alloc {
		backing = runtime.heap_allocator(),
		fail_on = 1,
	}
	allocator := mem.Allocator{fail_alloc_proc, &state}
	pages := len(s.pages)
	testing.expect(t, !segment_append(&s, allocator))
	testing.expect_value(t, len(s.pages), pages)
	testing.expect_value(t, state.live, 0)
	live, live_ok := segment_alloc(&s)
	testing.expect(t, live_ok)
	segment_shutdown(&s)
	testing.expect_value(t, s.live, 0)
	_, gone := segment_lookup(&s, live)
	testing.expect(t, !gone)
}

@(test)
arenas_and_owned_chunks_release_exactly :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	for strategy in ([]Strategy{.Arena, .Owned}) {
		holder: Holder
		slab: Slab
		testing.expect(t, acquire(strategy, &holder, PLAIN_BYTES, allocator, &slab))
		testing.expect(t, track.current_memory_allocated > 0)
		release(strategy, &holder, allocator, &slab)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
	}
}

@(test)
bounded_slab_retains_until_destroy_and_worker_local_cache_strands_bytes :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	slab: Slab
	slab_init(&slab, true, allocator)
	holder: Holder
	testing.expect(t, acquire(.Slab_Bounded, &holder, TLS_BYTES, allocator, &slab))
	release(.Slab_Bounded, &holder, allocator, &slab)
	testing.expect(t, track.current_memory_allocated >= i64(TLS_BYTES))
	slab_destroy(&slab)
	testing.expect_value(t, track.current_memory_allocated, i64(0))

	cross := measure_cross_worker()
	testing.expect_value(t, cross.owned_retained, i64(0))
	testing.expect(t, cross.local_retained >= i64(8 * TLS_BYTES))
	testing.expect(t, cross.shared_retained >= i64(TLS_BYTES))
	testing.expect(t, cross.shared_retained < i64(8 * TLS_BYTES))
	testing.expect_value(t, cross.owned_final, i64(0))
	testing.expect_value(t, cross.local_final, i64(0))
	testing.expect_value(t, cross.shared_final, i64(0))
}

@(test)
production_waiter_copy_is_the_model_slot_size :: proc(t: ^testing.T) {
	r: async.Runtime
	testing.expect_value(t, async.init(&r, {workers = 1, task_capacity = 4, io_capacity = 4}).kind, .None)
	defer {
		destroy_error := async.destroy(&r)
		testing.expect_value(t, destroy_error.kind, .None)
	}
	_, metrics := async.reserve_measured(&r, {tasks = 4, io = 8})
	testing.expect(t, metrics.copied_io_bytes % 4 == 0)
	testing.expect_value(t, int(metrics.copied_io_bytes / 4), SLOT_BYTES)
}
