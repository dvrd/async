package async

import async_runtime "runtime"
import rt "base:runtime"
import "core:mem"
import "budget"
import "core:sync"
import "core:thread"
import "core:time"

OFFLOAD_MAX_WORKERS :: 64
OFFLOAD_MAX_CAPACITY :: 65_536

Offload_Error :: enum {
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
	// Offload_Config.max_abandoned is exceeded: released jobs still occupy workers.
	Abandoned_Limit,
}

Offload_Outcome :: enum {
	Pending,
	Succeeded,
	Failed,
	Cancelled,
	Expired,
}

Offload_Config :: struct {
	workers, capacity: int,
	// Zero selects the process heap, never a transient callback allocator.
	allocator:         mem.Allocator,
	// Zero is unlimited. Otherwise offload_submit returns Abandoned_Limit while more
	// than this many jobs are abandoned (see Offload_Stats.abandoned). At most workers
	// jobs can be abandoned, so a limit of workers or more could never apply
	// and is rejected.
	max_abandoned:     int,
}

// Success transfers this data to the pool and clears the source. run may block;
// drop must be bounded, thread-safe memory cleanup with no external IO. Both run
// outside locks. context.temp_allocator expires when run returns; result storage
// must belong to data and survive until drop. Data and all transitive borrows
// must be independent of a request arena. Host dependencies stay alive until
// every job handle and the pool retire.
Offload_Work :: struct {
	data: rawptr,
	run:  proc(data: rawptr, ctx: Offload_Work_Context) -> bool,
	drop: proc(data: rawptr),
}

// Optional owned signal, not an application completion callback. wake may run
// on any submitting/cancelling/pool thread and must be bounded/thread-safe. Never
// use raw task/request data: an adapter must detach its independently retained
// target before freeing it. drop releases that signal's owner exactly once.
Offload_Notification :: struct {
	data: rawptr,
	wake: proc(data: rawptr),
	drop: proc(data: rawptr),
}

// Copies are aliases, not extra ownership. Release exactly one owner. Offload_Pool storage
// remains stable through all operations; use after freeing Offload_Pool is not supported.
Offload_Handle :: struct {
	_pool:               ^Offload_Pool,
	_epoch, _generation: u64,
	_index:              int,
}

// Borrowed only during Offload_Work.run; do not retain this context or its pointers.
Offload_Work_Context :: struct {
	_pool:       ^Offload_Pool,
	_generation: u64,
	_index:      int,
}

// Data is immutable after Succeeded and borrowed until offload_release. It is never
// exposed for cancelled/expired/failed or still-running work. A host still checks
// its request budget before delivery: job completion is not response delivery.
Offload_View :: struct {
	outcome: Offload_Outcome,
	data:    rawptr,
}

Offload_Stats :: struct {
	workers, capacity, queued, running, retained, held, retired: int,
	accepted, disposed, notifications:                           u64,
	// Running jobs whose handle was released. Cancellation cannot interrupt them:
	// each keeps its slot and its worker until run returns. Included in running.
	// A job released an instant before it returns counts until it has returned.
	// A job released while still queued is not counted: it never runs, but it
	// keeps its slot until a worker reaches it.
	abandoned:                                                   int,
}

Offload_Pool :: struct {
	_resources:                                                        budget.Scope,
	_self:                                                             ^Offload_Pool,
	_epoch:                                                            u64,
	_mu:                                                               sync.Mutex,
	_changed:                                                          sync.Cond,
	_allocator:                                                        mem.Allocator,
	_threads:                                                          []^thread.Thread,
	_slots:                                                            []Offload_Slot,
	_ready, _free:                                                     []int,
	_head, _count, _free_count, _live, _running, _retired, _callbacks: int,
	_abandoned, _max_abandoned:                                        int,
	// offload_shutdown calls still walking the slots after the lock is released.
	_walking_shutdowns:                                                int,
	_stopping, _joined:                                                bool,
	_accepted, _disposed, _notifications:                              u64,
}

@(private)
Offload_Slot :: struct {
	generation:                              u64,
	live, leased, done, cancelled, notified: bool,
	// running spans Offload_Work.run; abandoned marks a offload_release during that span.
	running, abandoned:                      bool,
	notifying:                               int,
	outcome:                                 Offload_Outcome,
	deadline:                                time.Tick,
	work:                                    Offload_Work,
	notification:                            Offload_Notification,
	resources:                               budget.Lease,
	// The job's charged allocator for a managed lease, created at
	// submission (offload_bind_resources); the worker takes it out of the
	// slot for the run. Zero for an unmanaged job.
	binding:                                 budget.Binding,
}

@(private)
Offload_Disposal :: struct {
	work:         Offload_Work,
	notification: Offload_Notification,
	active:       bool,
	resources:    budget.Lease,
	// A binding no worker took: a job disposed of before it was dequeued.
	binding:      budget.Binding,
}

@(thread_local, private)
_worker_pool: ^Offload_Pool
@(thread_local, private)
_callback_pool: ^Offload_Pool
@(private)
_epoch_mu: sync.Mutex
@(private)
_next_epoch: u64 = 1

@(private)
offload_blocking_forbidden :: proc() -> bool {
	return async_runtime.worker_thread_active() || _worker_pool != nil || _callback_pool != nil
}

// Configure fixed workers and retained-job slots before accepting requests.
// Creation and joining never run on a network/pool worker or pool callback.
offload_init_scoped :: proc(p: ^Offload_Pool, config: Offload_Config, resources: budget.Scope) -> Offload_Error {
	if offload_blocking_forbidden() {
		return .Wrong_Context
	}

	if p == nil {
		return .Invalid_Config
	}

	if p._self != nil {
		return .Already_Initialized
	}

	if config.workers < 1 { return .Invalid_Config }
	if config.workers > OFFLOAD_MAX_WORKERS { return .Invalid_Config }
	if config.capacity < config.workers { return .Invalid_Config }
	if config.capacity > OFFLOAD_MAX_CAPACITY { return .Invalid_Config }
	if config.max_abandoned < 0 { return .Invalid_Config }
	if config.max_abandoned >= config.workers { return .Invalid_Config }

	sync.lock(&_epoch_mu)

	if _next_epoch == max(u64) {
		sync.unlock(&_epoch_mu)
		return .Identity_Exhausted
	}

	epoch := _next_epoch
	_next_epoch += 1
	sync.unlock(&_epoch_mu)
	allocator := config.allocator

	if allocator.procedure == nil {
		allocator = rt.heap_allocator()
	}

	retained: budget.Scope

	if offload_scope_managed(resources) {
		owner, error := budget.retain_scope(resources)

		if error != .None {
			return .Invalid_Resources
		}

		retained = owner
	}

	p._resources = retained
	p._self, p._epoch, p._allocator = p, epoch, allocator
	p._max_abandoned = config.max_abandoned

	if error := offload_allocate_storage(p, config); error != .None {
		offload_free_storage(p)
		budget.release_scope(&p._resources)
		p^ = {}
		return error
	}

	for i in 0 ..< len(p._slots) {
		p._free[i] = len(p._slots) - 1 - i
	}

	p._free_count = len(p._slots)

	for &handle in p._threads {
		previous := context.allocator
		context.allocator = allocator
		handle = thread.create_and_start_with_poly_data(p, offload_worker_loop)
		context.allocator = previous

		if handle == nil {
			offload_shutdown(p)
			_ = offload_join(p)
			offload_free_storage(p)
			budget.release_scope(&p._resources)
			p^ = {}
			return .Thread_Failed
		}
	}

	return .None
}

@(private)
offload_allocate_storage :: proc(p: ^Offload_Pool, config: Offload_Config) -> Offload_Error {
	error: mem.Allocator_Error
	p._threads, error = make([]^thread.Thread, config.workers, p._allocator)
	if error != nil {
		return .Allocation_Failed
	}

	p._slots, error = make([]Offload_Slot, config.capacity, p._allocator)
	if error != nil {
		return .Allocation_Failed
	}

	p._ready, error = make([]int, config.capacity, p._allocator)
	if error != nil {
		return .Allocation_Failed
	}

	p._free, error = make([]int, config.capacity, p._allocator)
	if error != nil {
		return .Allocation_Failed
	}

	return .None
}

@(private)
offload_free_storage :: proc(p: ^Offload_Pool) {
	delete(p._threads, p._allocator)
	delete(p._slots, p._allocator)
	delete(p._ready, p._allocator)
	delete(p._free, p._allocator)
}

// Deadline is an absolute core:time monotonic Tick, not an async epoch-relative
// Deadline. Rejection preserves both source owners. Retained completed results
// consume slots too, so callers cannot create unbounded unclaimed output.
// Abandoned_Limit is temporary: it clears as abandoned jobs return.
offload_submit_scoped :: proc(
	p: ^Offload_Pool,
	work: ^Offload_Work,
	notification: ^Offload_Notification = nil,
	deadline: time.Tick = {},
	resources: budget.Scope = {},
	unmanaged_bytes: u64 = 0,
) -> (
	Offload_Handle,
	Offload_Error,
) {
	if p == nil || p._self != p {
		return {}, .Not_Initialized
	}

	if work == nil || work.run == nil || (work.data != nil && work.drop == nil) {
		return {}, .Invalid_Config
	}

	notice := Offload_Notification{}

	if notification != nil {
		notice = notification^
	}

	if (notice.data != nil && notice.drop == nil) { return {}, .Invalid_Config }

	if (notice.wake == nil && (notice.data != nil || notice.drop != nil)) {
		return {}, .Invalid_Config
	}

	// A lease taken and then refused is released after the unlock, as a
	// disposal's is: a release may call the scope's allocator back.
	refused: budget.Lease
	defer budget.release(&refused)
	sync.lock(&p._mu)
	defer sync.unlock(&p._mu)
	if p._stopping {
		return {}, .Stopped
	}

	if offload_expired(deadline) {
		return {}, .Expired
	}

	if p._max_abandoned > 0 && p._abandoned > p._max_abandoned {
		return {}, .Abandoned_Limit
	}

	if p._free_count == 0 {
		return {}, .Full
	}

	lease, admission := offload_admit_resources(p, resources, unmanaged_bytes)

	if admission != .None {
		return {}, admission
	}

	binding, bound := offload_bind_resources(p, lease)

	if bound != .None {
		// The job never enters the queue: the caller keeps its work and
		// learns why, instead of a Failed outcome for a function that never
		// ran.
		refused = lease
		return {}, bound
	}

	p._free_count -= 1
	index := p._free[p._free_count]
	slot := &p._slots[index]
	assert(!slot.live && slot.generation < max(u64))
	slot.generation += 1
	slot.live, slot.leased = true, true
	slot.work, slot.notification, slot.deadline = work^, notice, deadline
	slot.resources = lease
	slot.binding = binding
	work^ = {}

	if notification != nil {
		notification^ = {}
	}

	p._ready[(p._head + p._count) % len(p._ready)] = index
	p._count += 1
	p._live += 1
	p._accepted += 1
	sync.cond_signal(&p._changed)
	return { p, p._epoch, slot.generation, index }, .None
}

// Soft cancellation cannot interrupt host IO/crypto. A released running job keeps
// its independent data until run returns. No result is replayed or delivered then.
offload_shutdown :: proc(p: ^Offload_Pool) {
	assert(p != nil && p._self == p)
	sync.lock(&p._mu)

	if p._stopping {
		sync.unlock(&p._mu)
		return
	}

	p._stopping = true
	// offload_destroy refuses while this walk runs: it would free the slots it indexes.
	p._walking_shutdowns += 1

	for &slot in p._slots {
		if slot.live && slot.outcome == .Pending {
			slot.cancelled = true
			slot.outcome = .Cancelled
		}
	}

	sync.cond_broadcast(&p._changed)
	sync.unlock(&p._mu)
	// Retain each signal across its call, without holding the pool lock. An
	// owner can detach/offload_release immediately even while its function is blocked.
	for index in 0 ..< len(p._slots) {
		sync.lock(&p._mu)
		slot := &p._slots[index]
		notice: Offload_Notification
		needed := false
		generation := slot.generation

		if slot.live {
			notice, needed = offload_prepare_notice_locked(p, slot)
		}

		sync.unlock(&p._mu)
		if needed {
			offload_deliver_notice(p, index, generation, notice)
		}
	}

	sync.lock(&p._mu)
	p._walking_shutdowns -= 1
	sync.unlock(&p._mu)
}

// May block for non-interruptible work; must follow offload_shutdown. Handles/results
// remain owned after offload_join and must be released before offload_destroy succeeds.
offload_join :: proc(p: ^Offload_Pool) -> Offload_Error {
	if offload_blocking_forbidden() {
		return .Wrong_Context
	}

	if p == nil || p._self != p {
		return .Not_Initialized
	}

	sync.lock(&p._mu)
	stopping, joined := p._stopping, p._joined
	sync.unlock(&p._mu)
	if !stopping {
		return .Busy
	}

	if joined {
		return .None
	}

	for &handle in p._threads {
		if handle != nil {
			thread.join(handle)
			thread.destroy(handle)
			handle = nil
		}
	}

	sync.lock(&p._mu)
	p._joined = true
	sync.unlock(&p._mu)

	return .None
}

// Init/offload_join/offload_destroy have one externally serialized owner. Destruction refuses
// outstanding leases/callbacks rather than invalidating borrowed result storage.
offload_destroy :: proc(p: ^Offload_Pool) -> Offload_Error {
	if offload_blocking_forbidden() {
		return .Wrong_Context
	}

	if p == nil || p._self != p {
		return .Not_Initialized
	}

	sync.lock(&p._mu)

	if !p._joined || p._live != 0 || p._callbacks != 0 || p._walking_shutdowns != 0 {
		sync.unlock(&p._mu)
		return .Busy
	}

	sync.unlock(&p._mu)
	offload_free_storage(p)
	budget.release_scope(&p._resources)
	p^ = {}

	return .None
}

offload_stats :: proc(p: ^Offload_Pool) -> Offload_Stats {
	assert(p != nil && p._self == p)
	sync.lock(&p._mu)
	defer sync.unlock(&p._mu)

	return {
		workers = len(p._threads),
		capacity = len(p._slots),
		queued = p._count,
		running = p._running,
		retained = p._live,
		held = p._live - p._count - p._running,
		retired = p._retired,
		abandoned = p._abandoned,
		accepted = p._accepted,
		disposed = p._disposed,
		notifications = p._notifications,
	}
}

@(private)
offload_expired :: proc(deadline: time.Tick) -> bool {
	return deadline != (time.Tick{}) && time.tick_diff(time.tick_now(), deadline) <= 0
}

@(private)
offload_worker_loop :: proc(p: ^Offload_Pool) {
	_worker_pool = p
	defer {
		_worker_pool = nil
	}

	for {
		sync.lock(&p._mu)
		for p._count == 0 && !p._stopping {
			sync.cond_wait(&p._changed, &p._mu)
		}

		if p._count == 0 && p._stopping {
			sync.unlock(&p._mu)
			return
		}

		index := p._ready[p._head]
		p._head = (p._head + 1) % len(p._ready)
		p._count -= 1
		p._running += 1
		slot := &p._slots[index]
		generation := slot.generation
		offload_resource_phase(slot, .Running)
		if slot.outcome == .Pending && offload_expired(slot.deadline) {
			slot.outcome = .Expired
		}

		run := slot.outcome == .Pending
		slot.running = run
		work := slot.work
		binding := slot.binding
		slot.binding = {}
		sync.unlock(&p._mu)
		success := false

		if run {
			success = offload_run_work(p, work, binding, { p, generation, index })
		} else {
			budget.binding_release(&binding)
		}

		offload_finish_work(p, index, generation, success)
	}
}

@(private)
offload_finish_work :: proc(p: ^Offload_Pool, index: int, generation: u64, success: bool) {
	sync.lock(&p._mu)
	slot := &p._slots[index]
	assert(slot.live && slot.generation == generation && !slot.done)
	slot.done = true
	slot.running = false
	p._running -= 1

	if slot.abandoned {
		slot.abandoned = false
		p._abandoned -= 1
	}

	offload_resource_phase(slot, .Held)

	if slot.outcome == .Pending {
		slot.outcome = .Expired if offload_expired(slot.deadline) else (.Succeeded if success else .Failed)
	}

	notice, needed := offload_prepare_notice_locked(p, slot)
	disposal := offload_take_disposal_locked(p, index)
	sync.unlock(&p._mu)
	offload_dispose(p, disposal)
	if needed {
		offload_deliver_notice(p, index, generation, notice)
	}
}

// Temporary allocations cannot accumulate across unrelated jobs. Returned data
// must belong to the work owner, never to this per-call temporary arena.
// binding is the job's charged allocator (offload_bind_resources), released
// here once run returns; zero for an unmanaged job.
@(private)
offload_run_work :: proc(p: ^Offload_Pool, work: Offload_Work, binding: budget.Binding, ctx: Offload_Work_Context) -> bool {
	backing := p._allocator
	binding := binding

	if charged := budget.allocator(binding); charged.procedure != nil {
		backing = charged
	}

	defer budget.binding_release(&binding)
	temporary: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&temporary,
		block_allocator = backing,
		array_allocator = backing,
		block_size = 16 * mem.Kilobyte,
		out_band_size = 8 * mem.Kilobyte,
	)
	defer mem.dynamic_arena_destroy(&temporary)
	saved := context
	defer context = saved
	context.allocator = backing
	context.temp_allocator = mem.dynamic_arena_allocator(&temporary)
	context.user_ptr = nil

	return work.run(work.data, ctx)
}

// Polling may observe expiry before a non-interruptible function returns. Data is
// still never exposed then. A caller with a deadline must arm its own timer/wake;
// the pool does not create a separate timer thread for blocked workers.
offload_poll :: proc(handle: Offload_Handle) -> (Offload_View, Offload_Error) {
	p := handle._pool

	if p == nil || p._self != p {
		return {}, .Invalid_Handle
	}

	sync.lock(&p._mu)
	slot, valid := offload_lookup_locked(handle)

	if !valid {
		sync.unlock(&p._mu)
		return {}, .Invalid_Handle
	}

	if slot.outcome == .Pending && offload_expired(slot.deadline) {
		slot.outcome, slot.cancelled = .Expired, true
	}

	view := Offload_View {
		outcome = slot.outcome,
	}

	if slot.done && slot.outcome == .Succeeded {
		view.data = slot.work.data
	}

	notice, needed := offload_prepare_notice_locked(p, slot)
	sync.unlock(&p._mu)
	if needed {
		offload_deliver_notice(p, handle._index, handle._generation, notice)
	}

	return view, .None
}

offload_cancel :: proc(handle: Offload_Handle) -> Offload_Error {
	p := handle._pool

	if p == nil || p._self != p {
		return .Invalid_Handle
	}

	sync.lock(&p._mu)
	slot, valid := offload_lookup_locked(handle)

	if !valid {
		sync.unlock(&p._mu)
		return .Invalid_Handle
	}

	if slot.outcome == .Pending {
		slot.outcome, slot.cancelled = .Cancelled, true
	}

	notice, needed := offload_prepare_notice_locked(p, slot)
	sync.unlock(&p._mu)
	if needed {
		offload_deliver_notice(p, handle._index, handle._generation, notice)
	}

	return .None
}

// Clears this handle even if a copied alias was already released. Successful
// offload_release abandons result ownership; the running worker's reference remains.
// An already-retained notification may still run on its independent signal.
// Detach the signal's target before freeing a task/request, never pass raw owners.
offload_release :: proc(handle: ^Offload_Handle) -> Offload_Error {
	if handle == nil {
		return .Invalid_Handle
	}

	old := handle^
	handle^ = {}
	p := old._pool

	if p == nil || p._self != p {
		return .Invalid_Handle
	}

	sync.lock(&p._mu)
	slot, valid := offload_lookup_locked(old)

	if !valid {
		sync.unlock(&p._mu)
		return .Invalid_Handle
	}

	slot.leased = false
	if slot.outcome == .Pending {
		slot.outcome, slot.cancelled = .Cancelled, true
	}

	if slot.running {
		slot.abandoned = true
		p._abandoned += 1
	}

	disposal := offload_take_disposal_locked(p, old._index)
	sync.unlock(&p._mu)
	offload_dispose(p, disposal)

	return .None
}

// This context borrows its slot only during run. Cancellation remains cooperative;
// dropping the request does not free work data while the function is active.
offload_cancelled :: proc(ctx: Offload_Work_Context) -> bool {
	p := ctx._pool
	assert(p != nil && p._self == p)
	sync.lock(&p._mu)
	defer sync.unlock(&p._mu)
	assert(ctx._index >= 0 && ctx._index < len(p._slots))
	slot := &p._slots[ctx._index]
	assert(slot.live && slot.generation == ctx._generation && !slot.done)

	return slot.cancelled || slot.outcome != .Pending || offload_expired(slot.deadline)
}

@(private)
offload_lookup_locked :: proc(handle: Offload_Handle) -> (^Offload_Slot, bool) {
	p := handle._pool

	if p._epoch != handle._epoch || handle._generation == 0 || handle._index < 0 || handle._index >= len(p._slots) {
		return nil, false
	}

	slot := &p._slots[handle._index]

	return slot, slot.live && slot.leased && slot.generation == handle._generation
}

@(private)
offload_prepare_notice_locked :: proc(p: ^Offload_Pool, slot: ^Offload_Slot) -> (Offload_Notification, bool) {
	if slot.outcome == .Pending || slot.notified {
		return {}, false
	}

	slot.notified = true
	if !slot.leased || slot.notification.wake == nil {
		return {}, false
	}

	slot.notifying += 1
	p._notifications += 1

	return slot.notification, true
}

@(private)
offload_deliver_notice :: proc(p: ^Offload_Pool, index: int, generation: u64, notice: Offload_Notification) {
	previous := _callback_pool
	_callback_pool = p
	notice.wake(notice.data) // May offload_release its handle; slot/data remain retained here.
	_callback_pool = previous
	sync.lock(&p._mu)
	slot := &p._slots[index]
	assert(slot.live && slot.generation == generation && slot.notifying > 0)
	slot.notifying -= 1
	disposal := offload_take_disposal_locked(p, index)
	sync.unlock(&p._mu)
	offload_dispose(p, disposal)
}

@(private)
offload_take_disposal_locked :: proc(p: ^Offload_Pool, index: int) -> Offload_Disposal {
	slot := &p._slots[index]

	if slot.leased || !slot.done || slot.notifying != 0 {
		return {}
	}

	assert(slot.live)
	disposal := Offload_Disposal {
		work         = slot.work,
		notification = slot.notification,
		active       = true,
		resources    = slot.resources,
		binding      = slot.binding,
	}

	generation := slot.generation
	slot^ = {
		generation = generation,
	}

	p._live -= 1
	p._disposed += 1
	p._callbacks += 1

	if generation < max(u64) {
		p._free[p._free_count] = index
		p._free_count += 1
	} else {
		p._retired += 1
	}

	return disposal
}

@(private)
offload_dispose :: proc(p: ^Offload_Pool, disposal: Offload_Disposal) {
	if !disposal.active {
		return
	}

	previous := _callback_pool
	_callback_pool = p
	if disposal.work.drop != nil {
		disposal.work.drop(disposal.work.data)
	}

	if disposal.notification.drop != nil {
		disposal.notification.drop(disposal.notification.data)
	}

	binding := disposal.binding
	budget.binding_release(&binding)
	lease := disposal.resources
	budget.release(&lease)
	_callback_pool = previous
	sync.lock(&p._mu)
	p._callbacks -= 1
	sync.unlock(&p._mu)
}

// A zero scope explicitly preserves legacy unmanaged accounting. With a pool
// scope, a submitted operation must already include that pool scope in its
// ancestor path, so another hierarchy cannot bypass the configured limit.
// Called with the pool lock held: reserve and phase changes execute no allocator
// callbacks. Releases are deferred to disposal outside the pool lock.
// A zero Scope is unmanaged; same_scope(scope, scope) is exactly "scope is set".
@(private)
offload_scope_managed :: proc(scope: budget.Scope) -> bool {
	return budget.same_scope(scope, scope)
}

@(private)
offload_admit_resources :: proc(p: ^Offload_Pool, requested: budget.Scope, bytes: u64) -> (budget.Lease, Offload_Error) {
	scope := requested

	if !offload_scope_managed(scope) {
		scope = p._resources
	}

	if !offload_scope_managed(scope) {
		if bytes != 0 {
			return {}, .Invalid_Resources
		}

		return {}, .None
	}

	if offload_scope_managed(p._resources) && !budget.covers(scope, p._resources) {
		return {}, .Invalid_Resources
	}

	lease, error := budget.reserve(scope, { bytes = bytes, jobs = 1 }, .Queued)

	if error == .Closed {
		return {}, .Resources_Closed
	}

	if error == .Limit_Exceeded || error == .Overflow {
		return {}, .Resource_Limit
	}

	if error != .None {
		return {}, .Invalid_Resources
	}

	return lease, .None
}

// The job's charged allocator for a managed lease, created at submission so
// that a job whose Binding cannot be created never enters the queue: the
// submit is refused with the cause (Resources_Closed for a scope that closed
// since the lease, Allocation_Failed for its metadata) instead of the job
// ending Failed as if its function had run. The binding's metadata comes
// from the pool's allocator, which the workers' arenas already share; the
// backing stays the process heap. Called with the pool lock held: creating
// it retains the scope and allocates one block from the pool's allocator,
// no scope allocator callback. Zero for an unmanaged lease.
@(private)
offload_bind_resources :: proc(p: ^Offload_Pool, lease: budget.Lease) -> (budget.Binding, Offload_Error) {
	scope := budget.scope_of(lease)

	if !offload_scope_managed(scope) {
		return {}, .None
	}

	binding, error := budget.create(scope, { metadata_allocator = p._allocator })

	switch cause in error {
	case nil:
		return binding, .None
	case budget.Scope_Error:
		if cause == .Closed {
			return {}, .Resources_Closed
		}
	case budget.Allocator_Error:
	case mem.Allocator_Error:
		return {}, .Allocation_Failed
	}

	return {}, .Invalid_Resources
}

@(private)
offload_resource_phase :: proc(slot: ^Offload_Slot, phase: budget.Job_Phase) {
	if !offload_scope_managed(budget.scope_of(slot.resources)) {
		return
	}

	// Not inside the assert: a build without assertions would drop the call.
	error := budget.set_job_phase(&slot.resources, phase)
	assert(error == .None)
}

// Borrowed only until Offload_Work.run returns. Retain explicitly before publishing an
// independent owner. A closed scope does not interrupt work already running.
offload_resources :: proc(ctx: Offload_Work_Context) -> Budget_Scope {
	p := ctx._pool
	assert(p != nil && p._self == p)
	assert(ctx._index >= 0 && ctx._index < len(p._slots))
	slot := &p._slots[ctx._index]
	// A running slot cannot be disposed until this function returns; its lease
	// does not change scope during execution. Other slot fields remain locked.
	assert(slot.generation == ctx._generation)

	return budget.scope_of(slot.resources)
}

// Preserve the original callable procedure types for hosts storing these entry
// points in callback tables. Managed callers opt into the explicitly scoped API.
offload_init :: proc(p: ^Offload_Pool, config: Offload_Config) -> Offload_Error {
	return offload_init_scoped(p, config, {})
}

offload_submit :: proc(p: ^Offload_Pool, work: ^Offload_Work, notification: ^Offload_Notification = nil, deadline: time.Tick = {}) -> (Offload_Handle, Offload_Error) {
	return offload_submit_scoped(p, work, notification, deadline)
}
