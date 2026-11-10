package async

import "core:mem"
import "core:sync"
import "core:time"

Capacity :: struct {
	tasks, io: int,
}

// A synchronized storage snapshot. Runtime lifetime must be externally owned;
// neither this call nor reserve may race init/destroy.
capacity :: proc(r: ^Runtime) -> Capacity {
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	sync.lock(&r.scheduler.mu)
	defer sync.unlock(&r.scheduler.mu)
	return {len(r.scheduler.ready), len(r.reactor.slots)}
}

// Grow bookkeeping while workers and producers run. Never shrinks or changes
// worker count. Both capacities commit together; allocation failure leaves all
// old storage intact. Existing socket tokens, waits and queue order survive.
// Allocators must support cross-thread allocation/free and must not reenter this
// runtime. Wake/read/write never allocate as a consequence of this operation.
reserve :: proc(r: ^Runtime, requested: Capacity) -> Error {
 return reserve_internal(r,requested,nil)
}

@(private)
reserve_internal :: proc(r: ^Runtime, requested: Capacity, metrics:^Reserve_Metrics) -> Error {
	if requested.tasks <= 0 ||
	   requested.io < 0 ||
	   requested.tasks > max(int) / size_of(^Task) ||
	   requested.io > max(int) / size_of(Waiter) ||
	   u64(requested.io) > u64(max(u32)) - 1 {
		return {kind = .Invalid_Config}
	}
	// Follow the reactor -> scheduler order used by adoption/close/readiness.
	reactor_wait, scheduler_wait, held:time.Tick
	if metrics!=nil {reactor_wait=time.tick_now()}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	if metrics!=nil {
	 metrics.reactor_wait_ns=i64(time.tick_diff(reactor_wait,time.tick_now()))
	 scheduler_wait=time.tick_now()
	}
	sync.lock(&r.scheduler.mu)
	if metrics!=nil {
	 held=time.tick_now()
	 metrics.scheduler_wait_ns=i64(time.tick_diff(scheduler_wait,held))
	 metrics.before={len(r.scheduler.ready),len(r.reactor.slots)}
	 metrics.after=metrics.before
	}
	defer {
	 // Staged storage is freed first, preserving the existing locked lifecycle.
	 if metrics!=nil {metrics.both_locked_ns=i64(time.tick_diff(held,time.tick_now()))}
	 sync.unlock(&r.scheduler.mu)
	}
	if !r.scheduler.initialized do return {kind = .Not_Initialized}
	if r.scheduler.stopping do return {kind = .Stopping}
	if requested.io > len(r.reactor.slots) && !r.reactor.enabled {
		return {kind = .Unsupported}
	}
	staged: Capacity_Storage
	defer {
	 start:time.Tick
	 if metrics!=nil {start=time.tick_now()}
	 capacity_storage_free(&staged,r.allocator)
	 if metrics!=nil {metrics.free_ns=i64(time.tick_diff(start,time.tick_now()))}
	}
	start:time.Tick
	if metrics!=nil {start=time.tick_now()}
	err := capacity_storage_allocate(r, requested, &staged)
	if metrics!=nil {metrics.allocation_ns=i64(time.tick_diff(start,time.tick_now()))}
	if err != nil do return {kind = .Allocation_Failed, allocation_cause = err}
	if metrics!=nil {start=time.tick_now()}
	capacity_storage_commit(r, &staged,metrics)
	if metrics!=nil {
	 metrics.copy_commit_ns=i64(time.tick_diff(start,time.tick_now()))
	 metrics.after={len(r.scheduler.ready),len(r.reactor.slots)}
	 metrics.changed=metrics.before!=metrics.after
	}
	return {}
}

@(private)
Capacity_Storage :: struct {
	ready:      []^Task,
	slots:      []Waiter,
	free_slots: []int,
}

@(private)
capacity_storage_allocate :: proc(
	r: ^Runtime,
	requested: Capacity,
	staged: ^Capacity_Storage,
) -> mem.Allocator_Error {
	err: mem.Allocator_Error
	if requested.tasks > len(r.scheduler.ready) {
		staged.ready, err = make([]^Task, requested.tasks, r.allocator)
		if err != nil do return err
	}
	if requested.io > len(r.reactor.slots) {
		staged.slots, err = make([]Waiter, requested.io, r.allocator)
		if err != nil do return err
		staged.free_slots, err = make([]int, requested.io, r.allocator)
		if err != nil do return err
	}
	return nil
}

@(private)
capacity_storage_commit :: proc(r: ^Runtime, staged: ^Capacity_Storage, metrics:^Reserve_Metrics=nil) {
	s := &r.scheduler
	rx := &r.reactor
	if staged.ready != nil {
		if metrics!=nil {metrics.copied_ready_bytes=u64(s.count)*u64(size_of(^Task))}
		for i in 0 ..< s.count {
			staged.ready[i] = s.ready[(s.head + i) % len(s.ready)]
		}
		// Swap old buffers into staged so the caller frees them after commit.
		s.ready, staged.ready = staged.ready, s.ready
		s.head = 0
	}
	if staged.slots != nil {
		old_count := len(rx.slots)
		if metrics!=nil {
		 metrics.copied_io_bytes=u64(old_count)*u64(size_of(Waiter))
		 metrics.copied_free_index_bytes=u64(rx.free_count)*u64(size_of(int))
		 metrics.initialized_io_slots=len(staged.slots)-old_count
		 metrics.initialized_free_indices=len(staged.slots)-old_count
		}
		copy(staged.slots, rx.slots)
		copy(staged.free_slots, rx.free_slots[:rx.free_count])
		for i in old_count ..< len(staged.slots) {
			staged.free_slots[rx.free_count] = i
			rx.free_count += 1
		}
		rx.slots, staged.slots = staged.slots, rx.slots
		rx.free_slots, staged.free_slots = staged.free_slots, rx.free_slots
	}
}

@(private)
capacity_storage_free :: proc(staged: ^Capacity_Storage, allocator: mem.Allocator) {
	delete(staged.ready, allocator)
	delete(staged.slots, allocator)
	delete(staged.free_slots, allocator)
}
