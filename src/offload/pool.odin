package offload

import async "shared:async/runtime"
import rt "base:runtime"
import "core:mem"
import charged "shared:async/mem/budget"
import "core:sync"
import budget "shared:async/sync/budget"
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
	// Config.max_abandoned is exceeded: released jobs still occupy workers.
	Abandoned_Limit,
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
	// Zero is unlimited. Otherwise submit returns Abandoned_Limit while more
	// than this many jobs are abandoned (see Stats.abandoned). At most workers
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
	// Running jobs whose handle was released. Cancellation cannot interrupt them:
	// each keeps its slot and its worker until run returns. Included in running.
	// A job released an instant before it returns counts until it has returned.
	// A job released while still queued is not counted: it never runs, but it
	// keeps its slot until a worker reaches it.
	abandoned:                                                   int,
}
Pool :: struct {
	_resources:                                                        budget.Scope,
	_self:                                                             ^Pool,
	_epoch:                                                            u64,
	_mu:                                                               sync.Mutex,
	_changed:                                                          sync.Cond,
	_allocator:                                                        mem.Allocator,
	_threads:                                                          []^thread.Thread,
	_slots:                                                            []Slot,
	_ready, _free:                                                     []int,
	_head, _count, _free_count, _live, _running, _retired, _callbacks: int,
	_abandoned, _max_abandoned:                                        int,
	// shutdown calls still walking the slots after the lock is released.
	_walking_shutdowns:                                                int,
	_stopping, _joined:                                                bool,
	_accepted, _disposed, _notifications:                              u64,
}
@(private)
Slot :: struct {
	generation:                              u64,
	live, leased, done, cancelled, notified: bool,
	// running spans Work.run; abandoned marks a release during that span.
	running, abandoned:                      bool,
	notifying:                               int,
	outcome:                                 Outcome,
	deadline:                                time.Tick,
	work:                                    Work,
	notification:                            Notification,
	resources:                               budget.Lease,
}
@(private)
Disposal :: struct {
	work:         Work,
	notification: Notification,
	active:       bool,
	resources:    budget.Lease,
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
	if blocking_forbidden() {
		return .Wrong_Context
	}
	if p == nil {
		return .Invalid_Config
	}
	if p._self != nil {
		return .Already_Initialized
	}
	if config.workers < 1 ||
	   config.workers > MAX_WORKERS ||
	   config.capacity < config.workers ||
	   config.capacity > MAX_CAPACITY ||
	   config.max_abandoned < 0 ||
	   config.max_abandoned >= config.workers {
		return .Invalid_Config
	}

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

	if scope_managed(resources) {
		owner, error := budget.retain_scope(resources)
		if error != .None {
			return .Invalid_Resources
		}
		retained = owner
	}

	p._resources = retained
	p._self, p._epoch, p._allocator = p, epoch, allocator
	p._max_abandoned = config.max_abandoned

	if error := allocate_storage(p, config); error != .None {
		free_storage(p)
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
		handle = thread.create_and_start_with_poly_data(p, worker_loop)
		context.allocator = previous

		if handle == nil {
			shutdown(p)
			_ = join(p)
			free_storage(p)
			budget.release_scope(&p._resources)
			p^ = {}
			return .Thread_Failed
		}
	}

	return .None
}

@(private)
allocate_storage :: proc(p: ^Pool, config: Config) -> Error {
	error: mem.Allocator_Error
	p._threads, error = make([]^thread.Thread, config.workers, p._allocator)
	if error != nil {
		return .Allocation_Failed
	}
	p._slots, error = make([]Slot, config.capacity, p._allocator)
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
free_storage :: proc(p: ^Pool) {
	delete(p._threads, p._allocator)
	delete(p._slots, p._allocator)
	delete(p._ready, p._allocator)
	delete(p._free, p._allocator)
}

// Deadline is an absolute core:time monotonic Tick, not an async epoch-relative
// Deadline. Rejection preserves both source owners. Retained completed results
// consume slots too, so callers cannot create unbounded unclaimed output.
// Abandoned_Limit is temporary: it clears as abandoned jobs return.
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
	if p == nil || p._self != p {
		return {}, .Not_Initialized
	}
	if work == nil || work.run == nil || (work.data != nil && work.drop == nil) {
		return {}, .Invalid_Config
	}
	notice := Notification{}
	if notification != nil {
		notice = notification^
	}
	if (notice.data != nil && notice.drop == nil) ||
	   (notice.wake == nil && (notice.data != nil || notice.drop != nil)) {
		return {}, .Invalid_Config
	}

	sync.lock(&p._mu)
	defer sync.unlock(&p._mu)
	if p._stopping {
		return {}, .Stopped
	}
	if expired(deadline) {
		return {}, .Expired
	}
	if p._max_abandoned > 0 && p._abandoned > p._max_abandoned {
		return {}, .Abandoned_Limit
	}
	if p._free_count == 0 {
		return {}, .Full
	}
	lease, admission := admit_resources(p, resources, unmanaged_bytes)
	if admission != .None {
		return {}, admission
	}
	p._free_count -= 1
	index := p._free[p._free_count]
	slot := &p._slots[index]
	assert(!slot.live && slot.generation < max(u64))
	slot.generation += 1
	slot.live, slot.leased = true, true
	slot.work, slot.notification, slot.deadline = work^, notice, deadline
	slot.resources = lease
	work^ = {}

	if notification != nil {
		notification^ = {}
	}
	p._ready[(p._head + p._count) % len(p._ready)] = index
	p._count += 1
	p._live += 1
	p._accepted += 1
	sync.cond_signal(&p._changed)
	return {p, p._epoch, slot.generation, index}, .None
}

// Soft cancellation cannot interrupt host IO/crypto. A released running job keeps
// its independent data until run returns. No result is replayed or delivered then.
shutdown :: proc(p: ^Pool) {
	assert(p != nil && p._self == p)
	sync.lock(&p._mu)

	if p._stopping {
		sync.unlock(&p._mu)
		return
	}

	p._stopping = true
	// destroy refuses while this walk runs: it would free the slots it indexes.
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
	// owner can detach/release immediately even while its function is blocked.
	for index in 0 ..< len(p._slots) {
		sync.lock(&p._mu)
		slot := &p._slots[index]
		notice: Notification
		needed := false
		generation := slot.generation
		if slot.live {
			notice, needed = prepare_notice_locked(p, slot)
		}
		sync.unlock(&p._mu)
		if needed {
			deliver_notice(p, index, generation, notice)
		}
	}

	sync.lock(&p._mu)
	p._walking_shutdowns -= 1
	sync.unlock(&p._mu)
}

// May block for non-interruptible work; must follow shutdown. Handles/results
// remain owned after join and must be released before destroy succeeds.
join :: proc(p: ^Pool) -> Error {
	if blocking_forbidden() {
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

// Init/join/destroy have one externally serialized owner. Destruction refuses
// outstanding leases/callbacks rather than invalidating borrowed result storage.
destroy :: proc(p: ^Pool) -> Error {
	if blocking_forbidden() {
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
	free_storage(p)
	budget.release_scope(&p._resources)
	p^ = {}

	return .None
}

stats :: proc(p: ^Pool) -> Stats {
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
expired :: proc(deadline: time.Tick) -> bool {
	return deadline != (time.Tick{}) && time.tick_diff(time.tick_now(), deadline) <= 0
}

@(private)
worker_loop :: proc(p: ^Pool) {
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
		resource_phase(slot, .Running)
		if slot.outcome == .Pending && expired(slot.deadline) {
			slot.outcome = .Expired
		}
		run := slot.outcome == .Pending
		slot.running = run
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
	slot.done = true
	slot.running = false
	p._running -= 1

	if slot.abandoned {
		slot.abandoned = false
		p._abandoned -= 1
	}

	resource_phase(slot, .Held)

	if slot.outcome == .Pending {
		slot.outcome = .Expired if expired(slot.deadline) else (.Succeeded if success else .Failed)
	}

	notice, needed := prepare_notice_locked(p, slot)
	disposal := take_disposal_locked(p, index)
	sync.unlock(&p._mu)
	dispose(p, disposal)
	if needed {
		deliver_notice(p, index, generation, notice)
	}
}

// Temporary allocations cannot accumulate across unrelated jobs. Returned data
// must belong to the work owner, never to this per-call temporary arena.
@(private)
run_work :: proc(p: ^Pool, work: Work, ctx: Work_Context) -> bool {
	backing := p._allocator
	binding: charged.Binding
	scope := resources(ctx)

	if scope_managed(scope) {
		owner, error := charged.create(scope)
		if error.kind != .None {
			return false
		}
		binding = owner
		backing = charged.allocator(owner)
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
poll :: proc(handle: Handle) -> (View, Error) {
	p := handle._pool
	if p == nil || p._self != p {
		return {}, .Invalid_Handle
	}
	sync.lock(&p._mu)
	slot, valid := lookup_locked(handle)

	if !valid {
		sync.unlock(&p._mu)
		return {}, .Invalid_Handle
	}

	if slot.outcome == .Pending && expired(slot.deadline) {
		slot.outcome, slot.cancelled = .Expired, true
	}

	view := View {
		outcome = slot.outcome,
	}

	if slot.done && slot.outcome == .Succeeded {
		view.data = slot.work.data
	}
	notice, needed := prepare_notice_locked(p, slot)
	sync.unlock(&p._mu)
	if needed {
		deliver_notice(p, handle._index, handle._generation, notice)
	}

	return view, .None
}

cancel :: proc(handle: Handle) -> Error {
	p := handle._pool
	if p == nil || p._self != p {
		return .Invalid_Handle
	}
	sync.lock(&p._mu)
	slot, valid := lookup_locked(handle)

	if !valid {
		sync.unlock(&p._mu)
		return .Invalid_Handle
	}

	if slot.outcome == .Pending {
		slot.outcome, slot.cancelled = .Cancelled, true
	}
	notice, needed := prepare_notice_locked(p, slot)
	sync.unlock(&p._mu)
	if needed {
		deliver_notice(p, handle._index, handle._generation, notice)
	}

	return .None
}

// Clears this handle even if a copied alias was already released. Successful
// release abandons result ownership; the running worker's reference remains.
// An already-retained notification may still run on its independent signal.
// Detach the signal's target before freeing a task/request, never pass raw owners.
release :: proc(handle: ^Handle) -> Error {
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
	slot, valid := lookup_locked(old)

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

	disposal := take_disposal_locked(p, old._index)
	sync.unlock(&p._mu)
	dispose(p, disposal)

	return .None
}

// This context borrows its slot only during run. Cancellation remains cooperative;
// dropping the request does not free work data while the function is active.
cancelled :: proc(ctx: Work_Context) -> bool {
	p := ctx._pool
	assert(p != nil && p._self == p)
	sync.lock(&p._mu)
	defer sync.unlock(&p._mu)
	assert(ctx._index >= 0 && ctx._index < len(p._slots))
	slot := &p._slots[ctx._index]
	assert(slot.live && slot.generation == ctx._generation && !slot.done)

	return slot.cancelled || slot.outcome != .Pending || expired(slot.deadline)
}

@(private)
lookup_locked :: proc(handle: Handle) -> (^Slot, bool) {
	p := handle._pool

	if p._epoch != handle._epoch || handle._generation == 0 || handle._index < 0 || handle._index >= len(p._slots) {
		return nil, false
	}

	slot := &p._slots[handle._index]

	return slot, slot.live && slot.leased && slot.generation == handle._generation
}

@(private)
prepare_notice_locked :: proc(p: ^Pool, slot: ^Slot) -> (Notification, bool) {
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
deliver_notice :: proc(p: ^Pool, index: int, generation: u64, notice: Notification) {
	previous := _callback_pool
	_callback_pool = p
	notice.wake(notice.data) // May release its handle; slot/data remain retained here.
	_callback_pool = previous
	sync.lock(&p._mu)
	slot := &p._slots[index]
	assert(slot.live && slot.generation == generation && slot.notifying > 0)
	slot.notifying -= 1
	disposal := take_disposal_locked(p, index)
	sync.unlock(&p._mu)
	dispose(p, disposal)
}

@(private)
take_disposal_locked :: proc(p: ^Pool, index: int) -> Disposal {
	slot := &p._slots[index]
	if slot.leased || !slot.done || slot.notifying != 0 {
		return {}
	}
	assert(slot.live)
	disposal := Disposal {
		work         = slot.work,
		notification = slot.notification,
		active       = true,
		resources    = slot.resources,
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
dispose :: proc(p: ^Pool, disposal: Disposal) {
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
scope_managed :: proc(scope: budget.Scope) -> bool {
	return budget.same_scope(scope, scope)
}

@(private)
admit_resources :: proc(p: ^Pool, requested: budget.Scope, bytes: u64) -> (budget.Lease, Error) {
	scope := requested

	if !scope_managed(scope) {
		scope = p._resources
	}

	if !scope_managed(scope) {
		if bytes != 0 {
			return {}, .Invalid_Resources
		}
		return {}, .None
	}

	if scope_managed(p._resources) && !budget.covers(scope, p._resources) {
		return {}, .Invalid_Resources
	}

	lease, error := budget.reserve(scope, {bytes = bytes, jobs = 1}, .Queued)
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

@(private)
resource_phase :: proc(slot: ^Slot, phase: budget.Job_Phase) {
	if !scope_managed(budget.scope_of(slot.resources)) {
		return
	}

	// Not inside the assert: a build without assertions would drop the call.
	error := budget.set_job_phase(&slot.resources, phase)
	assert(error == .None)
}

// Borrowed only until Work.run returns. Retain explicitly before publishing an
// independent owner. A closed scope does not interrupt work already running.
resources :: proc(ctx: Work_Context) -> budget.Scope {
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
init :: proc(p: ^Pool, config: Config) -> Error {
	return init_scoped(p, config, {})
}
submit :: proc(p: ^Pool, work: ^Work, notification: ^Notification = nil, deadline: time.Tick = {}) -> (Handle, Error) {
	return submit_scoped(p, work, notification, deadline)
}
