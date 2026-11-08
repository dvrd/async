package offload

import async ".."
import rt "base:runtime"
import "core:mem"
import charged "core:mem/budget"
import "core:sync"
import budget "core:sync/budget"
import "core:thread"
import "core:time"

MAX_WORKERS :: 64
MAX_CAPACITY :: 65_536

Error :: enum {
	None,
	Invalid_Config,
	Not_Initialized,
	Already_Initialized,
	Full,
	Stopped,
	Invalid_Handle,
	Busy,
	Wrong_Context,
	Allocation_Failed,
	Thread_Failed,
	Identity_Exhausted,
	Expired,
	Resource_Limit,
	Resources_Closed,
	Invalid_Resources,
}
Outcome :: enum {
	Pending,
	Succeeded,
	Failed,
	Cancelled,
	Expired,
}
Config :: struct {
	workers, capacity: int,
	// Zero selects the process heap, never a transient callback allocator.
	allocator:         mem.Allocator,
}

// Success transfers this data to the pool and clears the source. run may block;
// drop must be bounded, thread-safe memory cleanup with no external IO. Both run
// outside locks. context.temp_allocator expires when run returns; result storage
// must belong to data and survive until drop. Data and all transitive borrows
// must be independent of a request arena. Host dependencies stay alive until
// every job handle and the pool retire.
Work :: struct {
	data: rawptr,
	run:  proc(data: rawptr, ctx: Work_Context) -> bool,
	drop: proc(data: rawptr),
}

// Optional owned signal, not an application completion callback. wake may run
// on any submitting/cancelling/pool thread and must be bounded/thread-safe. Never
// use raw task/request data: an adapter must detach its independently retained
// target before freeing it. drop releases that signal's owner exactly once.
Notification :: struct {
	data: rawptr,
	wake: proc(data: rawptr),
	drop: proc(data: rawptr),
}

// Copies are aliases, not extra ownership. Release exactly one owner. Pool storage
// remains stable through all operations; use after freeing Pool is not supported.
Handle :: struct {
	_pool:               ^Pool,
	_epoch, _generation: u64,
	_index:              int,
}
// Borrowed only during Work.run; do not retain this context or its pointers.
Work_Context :: struct {
	_pool:       ^Pool,
	_generation: u64,
	_index:      int,
}

// Data is immutable after Succeeded and borrowed until release. It is never
// exposed for cancelled/expired/failed or still-running work. A host still checks
// its request budget before delivery: job completion is not response delivery.
View :: struct {
	outcome: Outcome,
	data:    rawptr,
}
Stats :: struct {
	workers, capacity, queued, running, retained, held, retired: int,
	accepted, disposed, notifications:                           u64,
}
Pool :: struct {
	_resources: budget.Scope,
	_self:                                                             ^Pool,
	_epoch:                                                            u64,
	_mu:                                                               sync.Mutex,
	_changed:                                                          sync.Cond,
	_allocator:                                                        mem.Allocator,
	_threads:                                                          []^thread.Thread,
	_slots:                                                            []Slot,
	_ready, _free:                                                     []int,
	_head, _count, _free_count, _live, _running, _retired, _callbacks: int,
	_stopping, _joined:                                                bool,
	_accepted, _disposed, _notifications:                              u64,
}
@(private)
Slot :: struct {
	generation:                              u64,
	live, leased, done, cancelled, notified: bool,
	notifying:                               int,
	outcome:                                 Outcome,
	deadline:                                time.Tick,
	work:                                    Work,
	notification:                            Notification,
	resources: budget.Lease,
}
@(private)
Disposal :: struct {
	work:         Work,
	notification: Notification,
	active:       bool,
	resources: budget.Lease,
}
@(thread_local, private)
_worker_pool: ^Pool
@(thread_local, private)
_callback_pool: ^Pool
@(private)
_epoch_mu: sync.Mutex
@(private)
_next_epoch: u64 = 1

@(private)
blocking_forbidden :: proc() -> bool {
	return async.worker_thread_active() || _worker_pool != nil || _callback_pool != nil
}

// Configure fixed workers and retained-job slots before accepting requests.
// Creation and joining never run on a network/pool worker or pool callback.
init_scoped :: proc(p: ^Pool, config: Config, resources: budget.Scope) -> Error {
	if blocking_forbidden() do return .Wrong_Context
	if p == nil do return .Invalid_Config
	if p._self != nil do return .Already_Initialized
	if config.workers < 1 ||
	   config.workers > MAX_WORKERS ||
	   config.capacity < config.workers ||
	   config.capacity > MAX_CAPACITY {
		return .Invalid_Config
	}
	sync.lock(&_epoch_mu)
	if _next_epoch == max(u64) {
		sync.unlock(&_epoch_mu); return .Identity_Exhausted
	}
	epoch := _next_epoch; _next_epoch += 1
	sync.unlock(&_epoch_mu)
	allocator := config.allocator
	if allocator.procedure == nil do allocator = rt.heap_allocator()
	retained: budget.Scope
	if budget.same_scope(resources, resources) {
		owner, error := budget.retain_scope(resources)
		if error != .None do return .Invalid_Resources
		retained = owner
	}
	p._resources = retained
	p._self, p._epoch, p._allocator = p, epoch, allocator
	if error := allocate_storage(p, config); error != .None {
		free_storage(p); budget.release_scope(&p._resources); p^ = {}; return error
	}
	for i in 0 ..< len(p._slots) do p._free[i] = len(p._slots) - 1 - i
	p._free_count = len(p._slots)
	for &handle in p._threads {
		previous := context.allocator; context.allocator = allocator
		handle = thread.create_and_start_with_poly_data(p, worker_loop)
		context.allocator = previous
		if handle == nil {
			shutdown(p); _ = join(p); free_storage(p)
			budget.release_scope(&p._resources); p^ = {}; return .Thread_Failed
		}
	}
	return .None
}

@(private)
allocate_storage :: proc(p: ^Pool, config: Config) -> Error {
	error: mem.Allocator_Error
	p._threads, error = make([]^thread.Thread, config.workers, p._allocator)
	if error != nil do return .Allocation_Failed
	p._slots, error = make([]Slot, config.capacity, p._allocator)
	if error != nil do return .Allocation_Failed
	p._ready, error = make([]int, config.capacity, p._allocator)
	if error != nil do return .Allocation_Failed
	p._free, error = make([]int, config.capacity, p._allocator)
	if error != nil do return .Allocation_Failed
	return .None
}

@(private)
free_storage :: proc(p: ^Pool) {
	delete(p._threads, p._allocator); delete(p._slots, p._allocator)
	delete(p._ready, p._allocator); delete(p._free, p._allocator)
}

// Deadline is an absolute core:time monotonic Tick, not an async epoch-relative
// Deadline. Rejection preserves both source owners. Retained completed results
// consume slots too, so callers cannot create unbounded unclaimed output.
submit_scoped :: proc(
	p: ^Pool,
	work: ^Work,
	notification: ^Notification = nil,
	deadline: time.Tick = {},
	resources: budget.Scope = {},
	unmanaged_bytes: u64 = 0,
) -> (
	Handle,
	Error,
) {
	if p == nil || p._self != p do return {}, .Not_Initialized
	if work == nil || work.run == nil || (work.data != nil && work.drop == nil) {
		return {}, .Invalid_Config
	}
	notice := Notification{}
	if notification != nil do notice = notification^
	if (notice.data != nil && notice.drop == nil) ||
	   (notice.wake == nil && (notice.data != nil || notice.drop != nil)) {
		return {}, .Invalid_Config
	}
	sync.lock(&p._mu); defer sync.unlock(&p._mu)
	if p._stopping do return {}, .Stopped
	if expired(deadline) do return {}, .Expired
	if p._free_count == 0 do return {}, .Full
	lease, admission := admit_resources(p, resources, unmanaged_bytes)
	if admission != .None do return {}, admission
	p._free_count -= 1; index := p._free[p._free_count]
	slot := &p._slots[index]
	assert(!slot.live && slot.generation < max(u64))
	slot.generation += 1
	slot.live, slot.leased = true, true
	slot.work, slot.notification, slot.deadline = work^, notice, deadline
	slot.resources = lease
	work^ = {}; if notification != nil do notification^ = {}
	p._ready[(p._head + p._count) % len(p._ready)] = index
	p._count += 1; p._live += 1; p._accepted += 1
	sync.cond_signal(&p._changed)
	return {p, p._epoch, slot.generation, index}, .None
}

// Soft cancellation cannot interrupt host IO/crypto. A released running job keeps
// its independent data until run returns. No result is replayed or delivered then.
shutdown :: proc(p: ^Pool) {
	assert(p != nil && p._self == p)
	sync.lock(&p._mu)
	if p._stopping {
		sync.unlock(&p._mu); return
	}
	p._stopping = true
	for &slot in p._slots {
		if slot.live && slot.outcome == .Pending {
			slot.cancelled = true; slot.outcome = .Cancelled
		}
	}
	sync.cond_broadcast(&p._changed)
	sync.unlock(&p._mu)
	// Retain each signal across its call, without holding the pool lock. An
	// owner can detach/release immediately even while its function is blocked.
	for index in 0 ..< len(p._slots) {
		sync.lock(&p._mu)
		slot := &p._slots[index]
		notice: Notification; needed := false; generation := slot.generation
		if slot.live do notice, needed = prepare_notice_locked(p, slot)
		sync.unlock(&p._mu)
		if needed do deliver_notice(p, index, generation, notice)
	}
}

// May block for non-interruptible work; must follow shutdown. Handles/results
// remain owned after join and must be released before destroy succeeds.
join :: proc(p: ^Pool) -> Error {
	if blocking_forbidden() do return .Wrong_Context
	if p == nil || p._self != p do return .Not_Initialized
	sync.lock(&p._mu)
	stopping, joined := p._stopping, p._joined
	sync.unlock(&p._mu)
	if !stopping do return .Busy
	if joined do return .None
	for &handle in p._threads {
		if handle != nil {
			thread.join(handle); thread.destroy(handle); handle = nil
		}
	}
	sync.lock(&p._mu); p._joined = true; sync.unlock(&p._mu)
	return .None
}

// Init/join/destroy have one externally serialized owner. Destruction refuses
// outstanding leases/callbacks rather than invalidating borrowed result storage.
destroy :: proc(p: ^Pool) -> Error {
	if blocking_forbidden() do return .Wrong_Context
	if p == nil || p._self != p do return .Not_Initialized
	sync.lock(&p._mu)
	if !p._joined || p._live != 0 || p._callbacks != 0 {
		sync.unlock(&p._mu); return .Busy
	}
	sync.unlock(&p._mu)
	free_storage(p); budget.release_scope(&p._resources); p^ = {}
	return .None
}

stats :: proc(p: ^Pool) -> Stats {
	assert(p != nil && p._self == p)
	sync.lock(&p._mu); defer sync.unlock(&p._mu)
	return {
		workers = len(p._threads),
		capacity = len(p._slots),
		queued = p._count,
		running = p._running,
		retained = p._live,
		held = p._live - p._count - p._running,
		retired = p._retired,
		accepted = p._accepted,
		disposed = p._disposed,
		notifications = p._notifications,
	}
}

@(private)
expired :: proc(deadline: time.Tick) -> bool {
	return deadline != (time.Tick{}) && time.tick_diff(time.tick_now(), deadline) <= 0
}

@(private)
worker_loop :: proc(p: ^Pool) {
	_worker_pool = p
	defer {_worker_pool = nil}
	for {
		sync.lock(&p._mu)
		for p._count == 0 && !p._stopping do sync.cond_wait(&p._changed, &p._mu)
		if p._count == 0 && p._stopping {
			sync.unlock(&p._mu); return
		}
		index := p._ready[p._head]
		p._head = (p._head + 1) % len(p._ready); p._count -= 1; p._running += 1
		slot := &p._slots[index]; generation := slot.generation
		resource_phase(slot, .Running)
		if slot.outcome == .Pending && expired(slot.deadline) do slot.outcome = .Expired
		run := slot.outcome == .Pending
		work := slot.work
		sync.unlock(&p._mu)
		success := false
		if run {
			success = run_work(p, work, {p, generation, index})
		}
		finish_work(p, index, generation, success)
	}
}

@(private)
finish_work :: proc(p: ^Pool, index: int, generation: u64, success: bool) {
	sync.lock(&p._mu)
	slot := &p._slots[index]
	assert(slot.live && slot.generation == generation && !slot.done)
	slot.done = true; p._running -= 1
	resource_phase(slot, .Held)
	if slot.outcome == .Pending {
		slot.outcome = .Expired if expired(slot.deadline) else (.Succeeded if success else .Failed)
	}
	notice, needed := prepare_notice_locked(p, slot)
	disposal := take_disposal_locked(p, index)
	sync.unlock(&p._mu)
	dispose(p, disposal)
	if needed do deliver_notice(p, index, generation, notice)
}

// Temporary allocations cannot accumulate across unrelated jobs. Returned data
// must belong to the work owner, never to this per-call temporary arena.
@(private)
run_work :: proc(p: ^Pool, work: Work, ctx: Work_Context) -> bool {
	backing := p._allocator
	binding: charged.Binding
	scope := resources(ctx)
	if budget.same_scope(scope, scope) {
		owner, error := charged.create(scope)
		if error.kind != .None do return false
		binding = owner; backing = charged.allocator(owner)
	}
	defer charged.release(&binding)
	temporary: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&temporary,
		block_allocator = backing,
		array_allocator = backing,
		block_size = 16 * mem.Kilobyte,
		out_band_size = 8 * mem.Kilobyte,
	)
	defer mem.dynamic_arena_destroy(&temporary)
	saved := context; defer context = saved
	context.allocator = p._allocator
	context.temp_allocator = mem.dynamic_arena_allocator(&temporary)
	context.user_ptr = nil
	return work.run(work.data, ctx)
}
