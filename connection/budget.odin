package connection

import async ".."

// Replace the request cap only at an idle adapter boundary on its owning task.
// Zero clears this cap; it never clears the immutable init_executor budget.
// The caller must separately establish protocol/application quiescence: empty
// raw slots cannot prove that a TLS owner has no accepted operation of its own.
set_request_budget :: proc(e: ^Executor, budget: async.Deadline) -> async.Error {
	if e == nil || e._self != e do return {kind = .Invalid_Config}
	if !owns_executor(e) do return {kind = .Wrong_Task}
	if async.cancelled(e._task) do return {kind = .Cancelled}
	if e._driving || e._count != 0 do return {kind = .Task_Busy}
	s := e._active
	if e._bound && s == nil do return {kind = .Closed}
	if s != nil {
		if s._closing || s._closed do return {kind = .Closed}
		// A completed slot is still borrowed until its callback is emitted.
		if s._read.op != nil || s._write.op != nil || s._close.op != nil {
			return {kind = .Task_Busy}
		}
	}

	now := async.deadline_after(e._runtime, 0)
	if (budget.epoch == 0 && budget.at != 0) ||
	   (budget.epoch != 0 && (budget.epoch != now.epoch || budget.at <= 0)) {
		return {kind = .Invalid_Config}
	}
	// An expired old request can be replaced after drain; an expired lifetime
	// cannot. No accepted operation deadline or cancellation state is changed.
	if (e._budget.epoch != 0 && e._budget.at <= now.at) ||
	   (budget.epoch != 0 && budget.at <= now.at) {
		return {kind = .Timeout}
	}
	e._request_budget = budget
	return {}
}

@(private)
effective_budget :: proc(e: ^Executor) -> async.Deadline {
	budget := e._budget
	request := e._request_budget
	if request.epoch != 0 && (budget.epoch == 0 || request.at < budget.at) {
		budget = request
	}
	return budget
}
