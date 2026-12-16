package async

import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import "budget"

// Row 8 and 9 of docs/errors.md: a budget's refusal is .Capacity, a backing
// failure mem.Allocator_Error.Out_Of_Memory, a misused scope .Invalid_Config.
@(test)
budget_answers_map_to_their_rows :: proc(t: ^testing.T) {
	testing.expect_value(t, budget_failure(.None), nil)
	for refusal in ([]budget.Scope_Error{.Limit_Exceeded, .Closed, .Depth_Exceeded, .Overflow}) {
		testing.expect_value(t, budget_failure(refusal), .Capacity)
	}
	for misuse in ([]budget.Scope_Error{.Invalid_Config, .Invalid_Handle, .Foreign_Root}) {
		testing.expect_value(t, budget_failure(misuse), General_Error.Invalid_Config)
	}
	testing.expect_value(t, budget_failure(.Allocation_Failed), mem.Allocator_Error.Out_Of_Memory)

	testing.expect_value(t, budget_allocator_failure(budget.Scope_Error.Limit_Exceeded), .Capacity)
	testing.expect_value(
		t,
		budget_allocator_failure(mem.Allocator_Error.Mode_Not_Implemented),
		mem.Allocator_Error.Mode_Not_Implemented,
	)
	testing.expect_value(t, budget_allocator_failure(budget.Allocator_Error.Invalid_Handle), General_Error.Invalid_Config)
	testing.expect_value(t, budget_allocator_failure(.Unsupported_Mode), .Unsupported_Operation)
	// An empty fixed pool is a limit reached, not the process out of memory.
	testing.expect_value(t, budget_allocator_failure(budget.Allocator_Error.Exhausted), .Capacity)

	testing.expect_value(t, protocol_failed(), net.Connection_Error.Protocol_Failed)
	testing.expect_value(t, internal_fault(), net.Connection_Error.Invalid_Operation)
}

// A make through a budget allocator fails with .Out_Of_Memory whether the
// budget refused or the backing did; allocation_failure tells them apart by
// this thread's refusal count.
@(test)
allocation_failure_tells_a_refusal_from_out_of_memory :: proc(t: ^testing.T) {
	scope, created := budget.create_root({bytes = 64})
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	testing.expect_value(t, bound, nil)
	defer budget.binding_release(&binding)
	allocator := budget.allocator(binding)

	before := budget_rejections(allocator)
	data, cause := make([]u8, 4096, allocator)
	testing.expect(t, data == nil && cause != nil, "the budget refused")
	testing.expect_value(t, allocation_failure(allocator, cause, before), .Capacity)

	plain := allocation_failure(context.allocator, .Out_Of_Memory, 0)
	testing.expect_value(t, plain, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, budget_rejections(mem.nil_allocator()), u64(0))
}

// A refused make names the scope's reason (row 8): the byte limit of an open
// scope, Closed once the scope is closed. Out of memory names none.
@(test)
allocation_failure_names_the_budget_refusal :: proc(t: ^testing.T) {
	scope, created := budget.create_root({bytes = 64})
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	testing.expect_value(t, bound, nil)
	defer budget.binding_release(&binding)
	allocator := budget.allocator(binding)

	before := budget_rejections(allocator)
	data, cause := make([]u8, 4096, allocator)
	testing.expect(t, data == nil && cause != nil, "the budget refused")
	error, refusal := allocation_failure_budget(allocator, cause, before)
	testing.expect_value(t, error, .Capacity)
	testing.expect_value(t, refusal, budget.Scope_Error.Limit_Exceeded)

	testing.expect_value(t, budget.close(scope), budget.Scope_Error.None)
	before = budget_rejections(allocator)
	data, cause = make([]u8, 8, allocator)
	testing.expect(t, data == nil && cause != nil, "the closed scope refused")
	error, refusal = allocation_failure_budget(allocator, cause, before)
	testing.expect_value(t, error, .Capacity)
	testing.expect_value(t, refusal, budget.Scope_Error.Closed)

	// No refusal since before: out of memory, and no budget reason.
	error, refusal = allocation_failure_budget(allocator, .Out_Of_Memory, budget_rejections(allocator))
	testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, refusal, budget.Scope_Error.None)
}

// What wrong_task_probe saw while a test observed it.
Wrong_Task_Seen :: struct {
	calls: int,
	name:  string,
}

wrong_task_seen: Wrong_Task_Seen

// Tests that observe wrong_task take this for their whole run: the probe is
// one global.
wrong_task_lock: sync.Mutex

// Replaces wrong_task's panic with a record until wrong_task_observe_end.
wrong_task_observe_begin :: proc() {
	sync.lock(&wrong_task_lock)
	wrong_task_seen = {}
	wrong_task_probe = proc(name: string) {
		wrong_task_seen.name = name
		sync.atomic_add(&wrong_task_seen.calls, 1)
	}
}

wrong_task_observe_end :: proc() -> Wrong_Task_Seen {
	seen := wrong_task_seen
	wrong_task_probe = nil
	sync.unlock(&wrong_task_lock)

	return seen
}

Errors_Owner_Probe :: struct {
	r:           Runtime,
	owner:       Task,
	other:       Task,
	from_owner:  bool,
	from_other:  bool,
	done:        sync.Sema,
}

// owner_or_idle lets the handle's task and no task through, and reports any
// other task through wrong_task.
@(test)
owner_or_idle_refuses_only_another_task :: proc(t: ^testing.T) {
	p := new(Errors_Owner_Probe)
	defer free(p)
	testing.expect(t, init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 0}) == nil)
	testing.expect(t, start(&p.r) == nil)
	p.owner = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^Errors_Owner_Probe)data
			p.from_owner = owner_or_idle(&p.owner, "owner_probe")
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^Errors_Owner_Probe)data).done)},
	}
	p.other = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^Errors_Owner_Probe)data
			p.from_other = owner_or_idle(&p.owner, "owner_probe")
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^Errors_Owner_Probe)data).done)},
	}

	wrong_task_observe_begin()
	testing.expect(t, spawn(&p.r, &p.owner) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 5 * time.Second), "the owner ran")
	testing.expect(t, spawn(&p.r, &p.other) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 5 * time.Second), "the other task ran")
	from_none := owner_or_idle(&p.owner, "owner_probe")
	seen := wrong_task_observe_end()

	testing.expect(t, p.from_owner, "the owner passes")
	testing.expect(t, from_none, "no task passes")
	testing.expect(t, !p.from_other, "another task is refused")
	testing.expect_value(t, seen.calls, 1)
	testing.expect_value(t, seen.name, "owner_probe")
	testing.expect(t, wait_idle(&p.r) == nil)
	shutdown(&p.r)
	testing.expect(t, join(&p.r) == nil)
	testing.expect(t, destroy(&p.r) == nil)
}

// Every task-bound proc refuses a task that does not own its handle
// (docs/errors.md, section 4): an I/O proc returns .Wrong_Task and changes
// nothing; a void proc, which has no Error to return, reaches wrong_task (a
// panic outside this test). Before plan 036 the HTTP/1.1 exchange took both
// calls from any task.
@(test)
task_bound_procs_refuse_another_task :: proc(t: ^testing.T) {
	wrong_task_observe_begin()
	_, _, refused := run_on_task(t, proc(p: ^Wait_Probe) {
		owner := new(Task)
		defer free(owner)
		stream := new(Stream)
		defer free(stream)
		stream^ = {
			_self    = stream,
			_runtime = &p.r,
			_task    = owner,
			_phase   = .Open,
		}
		_, read := stream_read(stream, nil, {})
		x := new(H1_Exchange)
		defer free(x)
		x._self, x._task, x._stream = x, owner, stream
		_, write := h1_exchange_write(x, {1})
		h1_exchange_cancel(x)
		p.flag = read == .Wrong_Task && write == .Wrong_Task && x._error == nil
	})
	seen := wrong_task_observe_end()
	testing.expect(t, refused, "the I/O procs answered .Wrong_Task and the cancel changed nothing")
	testing.expect_value(t, seen.calls, 1)
	testing.expect_value(t, seen.name, "h1_exchange_cancel")
}

// error_is matches a General_Error value only: nil, another value and the
// same ordinal in another variant (a send's Timeout) do not.
@(test)
error_is_matches_a_general_error_value :: proc(t: ^testing.T) {
	testing.expect(t, error_is(General_Error.Pending, .Pending))
	testing.expect(t, error_is(General_Error.EOF, .EOF))
	testing.expect(t, !error_is(General_Error.EOF, .Pending))
	testing.expect(t, !error_is(nil, .Pending))
	testing.expect(t, !error_is(net.TCP_Send_Error.Timeout, .Deadline_Exceeded))
	pending := General_Error.Pending
	testing.expect(t, !error_is(net.TCP_Recv_Error(pending), .Pending), "another variant with the same ordinal")
}
