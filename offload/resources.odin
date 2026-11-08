package offload

import budget "core:sync/budget"
import "core:time"

// A zero scope explicitly preserves legacy unmanaged accounting. With a pool
// scope, a submitted operation must already include that pool scope in its
// ancestor path, so another hierarchy cannot bypass the configured limit.
// Called with the pool lock held: reserve and phase changes execute no allocator
// callbacks. Releases are deferred to disposal outside the pool lock.
@(private)
admit_resources :: proc(p: ^Pool, requested: budget.Scope, bytes: u64) -> (budget.Lease, Error) {
	scope := requested
	if !budget.same_scope(scope, scope) do scope = p._resources
	if !budget.same_scope(scope, scope) {
		if bytes != 0 do return {}, .Invalid_Resources
		return {}, .None
	}
	if budget.same_scope(p._resources, p._resources) && !budget.covers(scope, p._resources) {
		return {}, .Invalid_Resources
	}
	lease, error := budget.reserve(scope, {bytes = bytes, jobs = 1}, .Queued)
	if error == .Closed do return {}, .Resources_Closed
	if error == .Limit_Exceeded || error == .Overflow do return {}, .Resource_Limit
	if error != .None do return {}, .Invalid_Resources
	return lease, .None
}

@(private)
resource_phase :: proc(slot: ^Slot, phase: budget.Job_Phase) {
	if !budget.same_scope(budget.scope_of(slot.resources), budget.scope_of(slot.resources)) do return
	assert(budget.set_job_phase(&slot.resources, phase) == .None)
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
init :: proc(p: ^Pool, config: Config) -> Error {return init_scoped(p, config, {})}
submit :: proc(
	p: ^Pool,
	work: ^Work,
	notification: ^Notification = nil,
	deadline: time.Tick = {},
) -> (
	Handle,
	Error,
) {
	return submit_scoped(p, work, notification, deadline)
}
