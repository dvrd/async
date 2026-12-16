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

Offload_Outcome :: enum {
	Pending,
	Succeeded,
	Failed,
	Cancelled,
	Expired,
}

Offload_Config :: struct {
	workers:       int,
	capacity:      int,
	allocator:     mem.Allocator,
	max_abandoned: int,
}

Offload_Work :: struct {
	data: rawptr,
	run:  proc(data: rawptr, ctx: Offload_Work_Context) -> bool,
	drop: proc(data: rawptr),
}

Offload_Notification :: struct {
	data: rawptr,
	wake: proc(data: rawptr),
	drop: proc(data: rawptr),
}

Offload_Handle :: struct {
	_pool:               ^Offload_Pool,
	_epoch, _generation: u64,
	_index:              int,
}

Offload_Work_Context :: struct {
	_pool:       ^Offload_Pool,
	_generation: u64,
	_index:      int,
}

Offload_View :: struct {
	outcome: Offload_Outcome,
	data:    rawptr,
}

Offload_Stats :: struct {
	workers, capacity, queued, running, retained, held, retired: int,
	accepted, disposed, notifications:                           u64,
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
	_walking_shutdowns:                                                int,
	_stopping, _joined:                                                bool,
	_accepted, _disposed, _notifications:                              u64,
}

Offload_Slot :: struct {
	generation:                              u64,
	live, leased, done, cancelled, notified: bool,
	running, abandoned:                      bool,
	notifying:                               int,
	outcome:                                 Offload_Outcome,
	deadline:                                time.Tick,
	work:                                    Offload_Work,
	notification:                            Offload_Notification,
	resources:                               budget.Lease,
	binding:                                 budget.Binding,
	coding_limit:                            ^Coding_Limit,
}

Offload_Disposal :: struct {
	work:         Offload_Work,
	notification: Offload_Notification,
	active:       bool,
	resources:    budget.Lease,
	binding:      budget.Binding,
	coding_limit: ^Coding_Limit,
}

@(thread_local)
_worker_pool: ^Offload_Pool
@(thread_local)
_callback_pool: ^Offload_Pool
_epoch_mu: sync.Mutex
_next_epoch: u64 = 1

offload_blocking_forbidden :: proc() -> bool {
	return async_runtime.worker_thread_active() || _worker_pool != nil || _callback_pool != nil
}

offload_init_scoped :: proc(
	p: ^Offload_Pool,
	config: Offload_Config,
	resources: budget.Scope,
) -> Error {
	if offload_blocking_forbidden() {
		return .Would_Deadlock
	}

	if p == nil {
		return General_Error.Invalid_Config
	}

	if p._self != nil {
		return General_Error.Already_Initialized
	}

	if config.workers < 1 { return General_Error.Invalid_Config }
	if config.workers > OFFLOAD_MAX_WORKERS { return General_Error.Invalid_Config }
	if config.capacity < config.workers { return General_Error.Invalid_Config }
	if config.capacity > OFFLOAD_MAX_CAPACITY { return General_Error.Invalid_Config }
	if config.max_abandoned < 0 { return General_Error.Invalid_Config }
	if config.max_abandoned >= config.workers { return General_Error.Invalid_Config }

	sync.lock(&_epoch_mu)

	if _next_epoch == max(u64) {
		sync.unlock(&_epoch_mu)
		return .Capacity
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
			return General_Error.Invalid_Config
		}

		retained = owner
	}

	p._resources = retained
	p._self, p._epoch, p._allocator = p, epoch, allocator
	p._max_abandoned = config.max_abandoned

	if error := offload_allocate_storage(p, config); error != nil {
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
			return General_Error.Thread_Creation_Failed
		}
	}

	return nil
}

offload_allocate_storage :: proc(p: ^Offload_Pool, config: Offload_Config) -> Error {
	error: mem.Allocator_Error
	p._threads, error = make([]^thread.Thread, config.workers, p._allocator)
	if error != nil {
		return error
	}

	p._slots, error = make([]Offload_Slot, config.capacity, p._allocator)
	if error != nil {
		return error
	}

	p._ready, error = make([]int, config.capacity, p._allocator)
	if error != nil {
		return error
	}

	p._free, error = make([]int, config.capacity, p._allocator)
	if error != nil {
		return error
	}

	return nil
}

offload_free_storage :: proc(p: ^Offload_Pool) {
	delete(p._threads, p._allocator)
	delete(p._slots, p._allocator)
	delete(p._ready, p._allocator)
	delete(p._free, p._allocator)
}

offload_submit_scoped :: proc(
	p: ^Offload_Pool,
	work: ^Offload_Work,
	notification: ^Offload_Notification = nil,
	deadline: time.Tick = {},
	resources: budget.Scope = {},
	unmanaged_bytes: u64 = 0,
	coding_limit: ^Coding_Limit = nil,
) -> (
	Offload_Handle,
	Error,
) {
	if p == nil || p._self != p {
		return {}, .Not_Initialized
	}

	if work == nil || work.run == nil || (work.data != nil && work.drop == nil) {
		return {}, General_Error.Invalid_Config
	}

	notice := Offload_Notification{}

	if notification != nil {
		notice = notification^
	}

	if (notice.data != nil && notice.drop == nil) { return {}, General_Error.Invalid_Config }

	if (notice.wake == nil && (notice.data != nil || notice.drop != nil)) {
		return {}, General_Error.Invalid_Config
	}

	refused: budget.Lease
	defer budget.release(&refused)
	sync.lock(&p._mu)
	defer sync.unlock(&p._mu)
	if p._stopping {
		return {}, .Handle_Closed
	}

	if offload_expired(deadline) {
		return {}, .Deadline_Exceeded
	}

	if p._max_abandoned > 0 && p._abandoned > p._max_abandoned {
		return {}, .Capacity
	}

	if p._free_count == 0 {
		return {}, .Capacity
	}

	lease, admission := offload_admit_resources(p, resources, unmanaged_bytes)

	if admission != nil {
		return {}, admission
	}

	binding, bound := offload_bind_resources(p, lease)

	if bound != nil {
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
	slot.coding_limit = coding_limit_hold(coding_limit)
	work^ = {}

	if notification != nil {
		notification^ = {}
	}

	p._ready[(p._head + p._count) % len(p._ready)] = index
	p._count += 1
	p._live += 1
	p._accepted += 1
	sync.cond_signal(&p._changed)
	return { p, p._epoch, slot.generation, index }, nil
}

offload_shutdown :: proc(p: ^Offload_Pool) {
	assert(p != nil && p._self == p)
	sync.lock(&p._mu)

	if p._stopping {
		sync.unlock(&p._mu)
		return
	}

	p._stopping = true
	p._walking_shutdowns += 1

	for &slot in p._slots {
		if slot.live && slot.outcome == .Pending {
			slot.cancelled = true
			slot.outcome = .Cancelled
		}
	}

	sync.cond_broadcast(&p._changed)
	sync.unlock(&p._mu)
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

offload_join :: proc(p: ^Offload_Pool) -> Error {
	if offload_blocking_forbidden() {
		return .Would_Deadlock
	}

	if p == nil || p._self != p {
		return .Not_Initialized
	}

	sync.lock(&p._mu)
	stopping, joined := p._stopping, p._joined
	sync.unlock(&p._mu)
	if !stopping {
		return .Wrong_Phase
	}

	if joined {
		return nil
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

	return nil
}

offload_destroy :: proc(p: ^Offload_Pool) -> Error {
	if offload_blocking_forbidden() {
		return .Would_Deadlock
	}

	if p == nil || p._self != p {
		return .Not_Initialized
	}

	sync.lock(&p._mu)

	if !p._joined || p._live != 0 || p._callbacks != 0 || p._walking_shutdowns != 0 {
		sync.unlock(&p._mu)
		return .Wrong_Phase
	}

	sync.unlock(&p._mu)
	offload_free_storage(p)
	budget.release_scope(&p._resources)
	p^ = {}

	return nil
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

offload_expired :: proc(deadline: time.Tick) -> bool {
	return deadline != (time.Tick{}) && time.tick_diff(async_runtime.clock_tick(), deadline) <= 0
}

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
		slot_limit := slot.coding_limit
		binding := slot.binding
		slot.binding = {}
		sync.unlock(&p._mu)
		success := false

		if run {
			success = offload_run_work(p, work, binding, { p, generation, index }, slot_limit)
		} else {
			budget.binding_release(&binding)
		}

		offload_finish_work(p, index, generation, success)
	}
}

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
		slot.outcome =
			.Expired if offload_expired(slot.deadline) else (.Succeeded if success else .Failed)
	}

	notice, needed := offload_prepare_notice_locked(p, slot)
	disposal := offload_take_disposal_locked(p, index)
	sync.unlock(&p._mu)
	offload_dispose(p, disposal)
	if needed {
		offload_deliver_notice(p, index, generation, notice)
	}
}

offload_run_work :: proc(
	p: ^Offload_Pool,
	work: Offload_Work,
	binding: budget.Binding,
	ctx: Offload_Work_Context,
	coding_limit: ^Coding_Limit = nil,
) -> bool {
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
	outer := coding_server_limit
	coding_server_limit = coding_limit
	defer coding_server_limit = outer

	return work.run(work.data, ctx)
}

offload_poll :: proc(handle: Offload_Handle) -> (Offload_View, Error) {
	p := handle._pool

	if p == nil || p._self != p {
		return {}, .Not_Initialized
	}

	sync.lock(&p._mu)
	slot, valid := offload_lookup_locked(handle)

	if !valid {
		sync.unlock(&p._mu)
		return {}, .Not_Initialized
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

	return view, nil
}

offload_cancel :: proc(handle: Offload_Handle) -> Error {
	p := handle._pool

	if p == nil || p._self != p {
		return .Not_Initialized
	}

	sync.lock(&p._mu)
	slot, valid := offload_lookup_locked(handle)

	if !valid {
		sync.unlock(&p._mu)
		return .Not_Initialized
	}

	if slot.outcome == .Pending {
		slot.outcome, slot.cancelled = .Cancelled, true
	}

	notice, needed := offload_prepare_notice_locked(p, slot)
	sync.unlock(&p._mu)
	if needed {
		offload_deliver_notice(p, handle._index, handle._generation, notice)
	}

	return nil
}

offload_release :: proc(handle: ^Offload_Handle) -> Error {
	if handle == nil {
		return .Not_Initialized
	}

	old := handle^
	handle^ = {}
	p := old._pool

	if p == nil || p._self != p {
		return .Not_Initialized
	}

	sync.lock(&p._mu)
	slot, valid := offload_lookup_locked(old)

	if !valid {
		sync.unlock(&p._mu)
		return .Not_Initialized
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

	return nil
}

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

offload_lookup_locked :: proc(handle: Offload_Handle) -> (^Offload_Slot, bool) {
	p := handle._pool

	if p._epoch != handle._epoch { return nil, false }
	if handle._generation == 0 { return nil, false }
	if handle._index < 0 { return nil, false }
	if handle._index >= len(p._slots) { return nil, false }

	slot := &p._slots[handle._index]

	return slot, slot.live && slot.leased && slot.generation == handle._generation
}

offload_prepare_notice_locked :: proc(
	p: ^Offload_Pool,
	slot: ^Offload_Slot,
) -> (Offload_Notification, bool) {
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

offload_deliver_notice :: proc(
	p: ^Offload_Pool,
	index: int,
	generation: u64,
	notice: Offload_Notification,
) {
	previous := _callback_pool
	_callback_pool = p
	notice.wake(notice.data)
	_callback_pool = previous
	sync.lock(&p._mu)
	slot := &p._slots[index]
	assert(slot.live && slot.generation == generation && slot.notifying > 0)
	slot.notifying -= 1
	disposal := offload_take_disposal_locked(p, index)
	sync.unlock(&p._mu)
	offload_dispose(p, disposal)
}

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
		coding_limit = slot.coding_limit,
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
	coding_limit_drop(disposal.coding_limit)
	_callback_pool = previous
	sync.lock(&p._mu)
	p._callbacks -= 1
	sync.unlock(&p._mu)
}

offload_scope_managed :: proc(scope: budget.Scope) -> bool {
	return budget.same_scope(scope, scope)
}

offload_admit_resources :: proc(
	p: ^Offload_Pool,
	requested: budget.Scope,
	bytes: u64,
) -> (budget.Lease, Error) {
	scope := requested

	if !offload_scope_managed(scope) {
		scope = p._resources
	}

	if !offload_scope_managed(scope) {
		if bytes != 0 {
			return {}, General_Error.Invalid_Config
		}

		return {}, nil
	}

	if offload_scope_managed(p._resources) && !budget.covers(scope, p._resources) {
		return {}, General_Error.Invalid_Config
	}

	lease, error := budget.reserve(scope, { bytes = bytes, jobs = 1 }, .Queued)

	if error == .Closed {
		return {}, .Capacity
	}

	if error == .Limit_Exceeded || error == .Overflow {
		return {}, .Capacity
	}

	if error != .None {
		return {}, General_Error.Invalid_Config
	}

	return lease, nil
}

offload_bind_resources :: proc(p: ^Offload_Pool, lease: budget.Lease) -> (budget.Binding, Error) {
	scope := budget.scope_of(lease)

	if !offload_scope_managed(scope) {
		return {}, nil
	}

	binding, error := budget.create(scope, { metadata_allocator = p._allocator })

	switch cause in error {
	case nil:
		return binding, nil
	case budget.Scope_Error:
		if cause == .Closed {
			return {}, .Capacity
		}
	case budget.Allocator_Error:
	case mem.Allocator_Error:
		return {}, cause
	}

	return {}, General_Error.Invalid_Config
}

offload_resource_phase :: proc(slot: ^Offload_Slot, phase: budget.Job_Phase) {
	if !offload_scope_managed(budget.scope_of(slot.resources)) {
		return
	}

	error := budget.set_job_phase(&slot.resources, phase)
	assert(error == .None)
}

offload_resources :: proc(ctx: Offload_Work_Context) -> Budget_Scope {
	p := ctx._pool
	assert(p != nil && p._self == p)
	assert(ctx._index >= 0 && ctx._index < len(p._slots))
	slot := &p._slots[ctx._index]
	assert(slot.generation == ctx._generation)

	return budget.scope_of(slot.resources)
}

offload_init :: proc(p: ^Offload_Pool, config: Offload_Config) -> Error {
	return offload_init_scoped(p, config, {})
}

offload_submit :: proc(
	p: ^Offload_Pool,
	work: ^Offload_Work,
	notification: ^Offload_Notification = nil,
	deadline: time.Tick = {},
) -> (Offload_Handle, Error) {
	return offload_submit_scoped(p, work, notification, deadline)
}
