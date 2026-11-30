package async

import "core:fmt"
import "core:mem"
import "core:net"
import "budget"
import rt "runtime"

// The helpers behind the facades' error model (docs/errors.md).

// Invalid data from the peer (docs/errors.md, row 19): a malformed frame or
// head, a framing conflict, a coding error, a truncated body. The handle's
// failure says what was wrong.
@(private)
protocol_failed :: proc() -> Error {
	return {kind = .Network_Error, network_cause = net.Connection_Error.Protocol_Failed}
}

// A fault in the library's own contract (docs/errors.md, row 21): a capsule
// refusing what the facade built, a bridge fault, an unreachable branch.
@(private)
internal_fault :: proc(cause := net.Connection_Error.Invalid_Operation) -> Error {
	return {kind = .Network_Error, network_cause = cause}
}

// A body decoder's error as the runtime's Error: the peer's coded body (row
// 19), a limit reached (row 7), an allocation (row 9), or a decoder the facade
// misused (row 21). The Coding_Decode_Error itself goes in the failure.
@(private)
decode_failure :: proc(failure: Coding_Decode_Error) -> Error {
	switch failure {
	case .None:
		return {}
	case .Malformed, .Truncated, .Checksum_Mismatch, .Size_Mismatch, .Trailing_Data:
		return protocol_failed()
	case .Encoded_Limit, .Decoded_Limit, .Metadata_Limit, .Member_Limit, .Memory_Limit:
		return {kind = .Capacity}
	case .Allocation_Failed:
		return {kind = .Allocation_Failed, allocation_cause = .Out_Of_Memory}
	case .Invalid_State, .Invalid_Config, .Overlapping_Buffers:
		return internal_fault()
	}

	return protocol_failed()
}

// A budget's answer as the runtime's Error (docs/errors.md, rows 1, 8, 9): a
// refusal is .Capacity, a backing failure .Allocation_Failed, a misused scope
// .Invalid_Config. The budget.Error itself belongs in the failure's budget.
@(private)
budget_failure :: proc(error: budget.Error) -> Error {
	switch error {
	case .None:
		return {}
	case .Invalid_Config, .Invalid_Handle, .Foreign_Root:
		return {kind = .Invalid_Config}
	case .Limit_Exceeded, .Closed, .Depth_Exceeded, .Overflow:
		return {kind = .Capacity}
	case .Allocation_Failed:
		return {kind = .Allocation_Failed, allocation_cause = .Out_Of_Memory}
	}

	return {kind = .Capacity}
}

// A budget allocator's answer as the runtime's Error, as budget_failure.
@(private)
budget_allocator_failure :: proc(error: budget.Allocator_Error) -> Error {
	switch error.kind {
	case .None:
		return {}
	case .Budget_Rejected, .Overflow:
		return {kind = .Capacity}
	case .Allocation_Failed, .Backing_Failed:
		cause := error.allocation
		if cause == nil {
			cause = .Out_Of_Memory
		}
		return {kind = .Allocation_Failed, allocation_cause = cause}
	case .Invalid_Config, .Invalid_Handle, .Invalid_Argument, .Invalid_Pointer:
		return {kind = .Invalid_Config}
	case .Unsupported_Mode:
		return {kind = .Unsupported}
	}

	return {kind = .Invalid_Config}
}

// The refusals a budget allocator counted so far; zero for any other
// allocator. Read it before an allocation, then pass it to allocation_failure.
@(private)
budget_rejections :: proc(allocator: mem.Allocator) -> u64 {
	binding, error := budget.retain_allocator(allocator)
	if error.kind != .None {
		return 0
	}
	defer budget.binding_release(&binding)

	return budget.stats(binding).rejected
}

// An allocation through allocator that failed with cause: .Capacity when a
// budget allocator refused it (its refusal count moved past before, read by
// budget_rejections), .Allocation_Failed with the allocator's own cause
// otherwise (docs/errors.md, rows 8 and 9). A budget allocator reports both as
// .Out_Of_Memory, so the count is what tells them apart. A failure struct
// with a budget field takes allocation_failure_budget's second result.
@(private)
allocation_failure :: proc(allocator: mem.Allocator, cause: mem.Allocator_Error, before: u64) -> Error {
	error, _ := allocation_failure_budget(allocator, cause, before)

	return error
}

// allocation_failure, and for a refusal the scope's reason (the binding's
// last_rejection: Limit_Exceeded, Closed, ...), which row 8 puts in the
// failure's budget. .None when the budget did not refuse.
@(private)
allocation_failure_budget :: proc(
	allocator: mem.Allocator,
	cause: mem.Allocator_Error,
	before: u64,
) -> (
	Error,
	budget.Error,
) {
	if budget.is_managed_allocator(allocator) {
		binding, retained := budget.retain_allocator(allocator)
		if retained.kind == .None {
			stats := budget.stats(binding)
			budget.binding_release(&binding)
			if stats.rejected > before {
				return {kind = .Capacity}, stats.last_rejection
			}
		}
	}
	if cause == nil {
		return {kind = .Allocation_Failed, allocation_cause = .Out_Of_Memory}, .None
	}

	return {kind = .Allocation_Failed, allocation_cause = cause}, .None
}

// A teardown or query proc on a handle may run on the handle's task or on no
// task at all (the host's thread, on_done); a call from another task is a
// programming error. Such a proc returns no Error to report it in, and it
// cannot be made safe: the owner may run at the same moment. It panics
// (docs/errors.md, section 4).
@(private)
owner_or_idle :: proc(task: ^Task, name: string) -> bool {
	// A handle no task owns yet (never bound) takes any caller.
	if task == nil || rt.task_caller(task) != .Other {
		return true
	}
	wrong_task(name)

	return false
}

// The check of an I/O or state-changing proc (docs/errors.md, section 4):
// .Wrong_Task unless the handle's task is the one running. A handle no task
// owns yet (task nil) takes any caller. Nothing is touched before it.
@(private)
task_check :: proc(task: ^Task) -> Error {
	if task != nil && !is_current_task(task) {
		return {kind = .Wrong_Task}
	}

	return {}
}

// The check of a resume or on_cancel driver: true on the owning task. From
// another task it is a programming error, reported as wrong_task's panic; the
// handle is left alone.
@(private)
owner_resume :: proc(task: ^Task, name: string) -> bool {
	if task == nil || is_current_task(task) {
		return true
	}
	wrong_task(name)

	return false
}

// Panics for a void or query proc called from a task that does not own its
// handle. Under `odin test` a test may install wrong_task_probe to observe the
// call instead; the proc then returns without touching the handle.
@(private)
wrong_task :: proc(name: string, loc := #caller_location) {
	when ODIN_TEST {
		if wrong_task_probe != nil {
			wrong_task_probe(name)
			return
		}
	}
	buffer: [160]u8
	message := fmt.bprintf(buffer[:], "async: %s called from a task that does not own its handle", name)
	ensure(false, message, loc)
}

when ODIN_TEST {
	// Set only by tests, which serialise on it; nil panics as in a release.
	@(private)
	wrong_task_probe: proc(name: string)
}
