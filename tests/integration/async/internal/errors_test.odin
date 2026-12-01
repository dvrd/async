package async

import "budget"
import "core:mem"
import "core:testing"
import "core:thread"

// Another thread's refusal on a shared Binding between the count and the
// failure does not turn this thread's out-of-memory into a refusal.
@(test)
allocation_failure_ignores_another_threads_refusal :: proc(t: ^testing.T) {
	scope, created := budget.create_root({bytes = 64})
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	testing.expect_value(t, bound, nil)
	defer budget.binding_release(&binding)
	allocator := budget.allocator(binding)

	before := budget_rejections(allocator)
	other := thread.create_and_start_with_poly_data(allocator, proc(allocator: mem.Allocator) {
		data, cause := make([]u8, 4096, allocator)
		assert(data == nil && cause != nil)
	})
	thread.join(other)
	thread.destroy(other)
	testing.expect_value(t, budget.stats(binding).rejected, u64(1))

	error, refusal := allocation_failure_budget(allocator, .Out_Of_Memory, before)
	testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, refusal, budget.Scope_Error.None)
}
