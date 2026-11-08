package offload

import "core:sync"
import budget "core:sync/budget"

// Polling may observe expiry before a non-interruptible function returns. Data is
// still never exposed then. A caller with a deadline must arm its own timer/wake;
// the pool does not create a separate timer thread for blocked workers.
poll :: proc(handle: Handle) -> (View, Error) {
	p := handle._pool
	if p == nil || p._self != p do return {}, .Invalid_Handle
	sync.lock(&p._mu)
	slot, valid := lookup_locked(handle)
	if !valid {
		sync.unlock(&p._mu); return {}, .Invalid_Handle
	}
	if slot.outcome == .Pending && expired(slot.deadline) {
		slot.outcome, slot.cancelled = .Expired, true
	}
	view := View {
		outcome = slot.outcome,
	}
	if slot.done && slot.outcome == .Succeeded do view.data = slot.work.data
	notice, needed := prepare_notice_locked(p, slot)
	sync.unlock(&p._mu)
	if needed do deliver_notice(p, handle._index, handle._generation, notice)
	return view, .None
}

cancel :: proc(handle: Handle) -> Error {
	p := handle._pool
	if p == nil || p._self != p do return .Invalid_Handle
	sync.lock(&p._mu)
	slot, valid := lookup_locked(handle)
	if !valid {
		sync.unlock(&p._mu); return .Invalid_Handle
	}
	if slot.outcome == .Pending do slot.outcome, slot.cancelled = .Cancelled, true
	notice, needed := prepare_notice_locked(p, slot)
	sync.unlock(&p._mu)
	if needed do deliver_notice(p, handle._index, handle._generation, notice)
	return .None
}

// Clears this handle even if a copied alias was already released. Successful
// release abandons result ownership; the running worker's reference remains.
// An already-retained notification may still run on its independent signal.
// Detach the signal's target before freeing a task/request, never pass raw owners.
release :: proc(handle: ^Handle) -> Error {
	if handle == nil do return .Invalid_Handle
	old := handle^; handle^ = {}; p := old._pool
	if p == nil || p._self != p do return .Invalid_Handle
	sync.lock(&p._mu)
	slot, valid := lookup_locked(old)
	if !valid {
		sync.unlock(&p._mu); return .Invalid_Handle
	}
	slot.leased = false
	if slot.outcome == .Pending do slot.outcome, slot.cancelled = .Cancelled, true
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
	sync.lock(&p._mu); defer sync.unlock(&p._mu)
	assert(ctx._index >= 0 && ctx._index < len(p._slots))
	slot := &p._slots[ctx._index]
	assert(slot.live && slot.generation == ctx._generation && !slot.done)
	return slot.cancelled || slot.outcome != .Pending || expired(slot.deadline)
}

@(private)
lookup_locked :: proc(handle: Handle) -> (^Slot, bool) {
	p := handle._pool
	if p._epoch != handle._epoch ||
	   handle._generation == 0 ||
	   handle._index < 0 ||
	   handle._index >= len(p._slots) {
		return nil, false
	}
	slot := &p._slots[handle._index]
	return slot, slot.live && slot.leased && slot.generation == handle._generation
}

@(private)
prepare_notice_locked :: proc(p: ^Pool, slot: ^Slot) -> (Notification, bool) {
	if slot.outcome == .Pending || slot.notified do return {}, false
	slot.notified = true
	if !slot.leased || slot.notification.wake == nil do return {}, false
	slot.notifying += 1; p._notifications += 1
	return slot.notification, true
}

@(private)
deliver_notice :: proc(p: ^Pool, index: int, generation: u64, notice: Notification) {
	previous := _callback_pool; _callback_pool = p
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
	if slot.leased || !slot.done || slot.notifying != 0 do return {}
	assert(slot.live)
	disposal := Disposal{
		work = slot.work, notification = slot.notification,
		active = true, resources = slot.resources,
	}
	generation := slot.generation
	slot^ = {
		generation = generation,
	}
	p._live -= 1; p._disposed += 1; p._callbacks += 1
	if generation < max(u64) {
		p._free[p._free_count] = index; p._free_count += 1
	} else {
		p._retired += 1
	}
	return disposal
}

@(private)
dispose :: proc(p: ^Pool, disposal: Disposal) {
	if !disposal.active do return
	previous := _callback_pool; _callback_pool = p
	if disposal.work.drop != nil do disposal.work.drop(disposal.work.data)
	if disposal.notification.drop != nil do disposal.notification.drop(disposal.notification.data)
	lease := disposal.resources; budget.release(&lease)
	_callback_pool = previous
	sync.lock(&p._mu); p._callbacks -= 1; sync.unlock(&p._mu)
}
