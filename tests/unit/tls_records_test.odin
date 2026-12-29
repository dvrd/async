package async

import "base:sanitizer"
import "core:mem"
import "core:testing"
import "core:time"
import "budget"
import rt "runtime"

pool_region_free :: proc(region: []u8) {
	sanitizer.address_unpoison(region)
	mem.free_bytes(region)
}

tls_records_test_pool :: proc(
	t: ^testing.T,
	pool: ^TLS_Record_Pool,
	gauge: ^Load_Gauge,
	records, batches: int,
) -> []u8 {
	size := records * TLS_RECORD_STRIDE + batches * TLS_BATCH_STRIDE
	region, error := mem.alloc_bytes(size, budget.BLOCK_ALIGNMENT)
	testing.expect_value(t, error, nil)
	initialized := tls_record_pool_init(
		pool,
		gauge,
		1,
		region[:records * TLS_RECORD_STRIDE],
		region[records * TLS_RECORD_STRIDE:],
		context.allocator,
	)
	testing.expect_value(t, initialized, nil)
	return region
}

@(test)
tls_record_wait_is_overdue_until_woken :: proc(t: ^testing.T) {
	source: TLS_Record_Source
	limit := i64(10 * time.Second)
	testing.expect(t, !tls_record_wait_overdue(&source, 2 * limit, limit), "no wait")
	source.wait_since = 1
	testing.expect(t, !tls_record_wait_overdue(&source, limit, limit), "not yet")
	testing.expect(t, tls_record_wait_overdue(&source, limit + 2, limit), "past the limit")
	testing.expect(t, !tls_record_source_wake(&source), "no task to wake")
	testing.expect(t, source.wait_woken, "woken")
	testing.expect(t, !tls_record_wait_overdue(&source, 2 * limit, limit), "its unit handed to it")
}

@(test)
tls_record_pool_refuses_at_exhaustion :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS, 2)
	defer pool_region_free(region)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(len(region)))
	first, second: TLS_Record_Source
	records := tls_record_source_init(&first, &pool, context.allocator)
	other := tls_record_source_init(&second, &pool, context.allocator)
	saved := rt._worker_number
	defer rt._worker_number = saved

	rt._worker_number = 0
	testing.expect(t, records.take(records.user, TLS_RECORD_BYTES) == nil, "no take off the workers")
	rt._worker_number = 1

	held: [TLS_UNIT_RECORDS][^]u8
	held[0] = records.take(records.user, TLS_RECORD_BYTES)
	testing.expect(t, held[0] != nil, "the unit taken")
	testing.expect_value(t, first.unit_size, TLS_UNIT_RECORDS)
	testing.expect_value(t, budget.sharded_pool_view(&pool.records, "").used, TLS_UNIT_RECORDS)
	testing.expect(t, other.take(other.user, TLS_RECORD_BYTES) == nil, "no unit left")
	testing.expect(t, second.exhausted && second.unit_size == 0, "exhausted, holding none")
	for i in 1 ..< TLS_UNIT_RECORDS {
		held[i] = records.take(records.user, TLS_RECORD_BYTES)
		testing.expect(t, held[i] != nil, "from the unit")
	}
	testing.expect_value(t, first.held, TLS_UNIT_RECORDS * TLS_RECORD_BYTES)
	batch_a := records.take(records.user, TLS_BATCH_BYTES)
	batch_b := records.take(records.user, TLS_BATCH_BYTES)
	testing.expect(t, batch_a != nil && batch_b != nil && batch_a != batch_b, "two batches")
	testing.expect(t, records.take(records.user, TLS_BATCH_BYTES) == nil, "every batch out")
	testing.expect(t, !first.exhausted, "a batch refused is not waited for")
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(len(region)))

	records.give(records.user, held[2], TLS_RECORD_BYTES)
	testing.expect(t, first.unit_size == TLS_UNIT_RECORDS, "the unit stays while records are out")
	testing.expect(t, records.take(records.user, TLS_RECORD_BYTES) == held[2], "the record given back")
	for buffer in held {
		records.give(records.user, buffer, TLS_RECORD_BYTES)
	}
	testing.expect(t, first.unit_size == 0, "every record home: the unit went back")
	records.give(records.user, batch_a, TLS_BATCH_BYTES)
	records.give(records.user, batch_b, TLS_BATCH_BYTES)
	testing.expect_value(t, first.held, 0)
	testing.expect_value(t, budget.sharded_pool_view(&pool.records, "").used, 0)
	taken := other.take(other.user, TLS_RECORD_BYTES)
	testing.expect(t, taken != nil && second.unit_size > 0, "the second connection's unit")
	other.give(other.user, taken, TLS_RECORD_BYTES)
	tls_record_source_end(&first)
	tls_record_source_end(&second)

	tls_record_pool_destroy(&pool)
	testing.expect_value(t, load_gauge_bytes(&gauge), 0)
}

@(test)
tls_record_pool_without_slots_refuses_every_take :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	testing.expect_value(t, tls_record_pool_init(&pool, &gauge, 2, nil, nil, context.allocator), nil)
	defer tls_record_pool_destroy(&pool)
	testing.expect(t, pool.storage == nil, "nothing initialized")
	source: TLS_Record_Source
	records := tls_record_source_init(&source, &pool, context.allocator)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	testing.expect(t, records.take(records.user, TLS_RECORD_BYTES) == nil, "refused")
	testing.expect_value(t, load_gauge_bytes(&gauge), 0)
}

@(test)
tls_record_take_charges_the_connections_scope :: proc(t: ^testing.T) {
	scope, created := budget.create_root({ bytes = 2 * TLS_RECORD_BYTES })
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	testing.expect_value(t, bound, nil)
	defer budget.binding_release(&binding)

	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS, 2)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	source: TLS_Record_Source
	records := tls_record_source_init(&source, &pool, budget.allocator(binding))
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved

	testing.expect(t, records.take(records.user, TLS_BATCH_BYTES) == nil, "no room for a batch")
	first := records.take(records.user, TLS_RECORD_BYTES)
	second := records.take(records.user, TLS_RECORD_BYTES)
	testing.expect(t, first != nil && second != nil, "within the limit")
	used, _ := budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, u64(2 * TLS_RECORD_BYTES))
	testing.expect(t, records.take(records.user, TLS_RECORD_BYTES) == nil, "the scope refuses a third")
	testing.expect_value(t, source.held, 2 * TLS_RECORD_BYTES)

	records.give(records.user, first, TLS_RECORD_BYTES)
	records.give(records.user, second, TLS_RECORD_BYTES)
	used, _ = budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, 0)
	testing.expect(t, source.lease == {}, "the lease released")
}

@(test)
tls_record_pool_leaves_a_hosts_allocator_alone :: proc(t: ^testing.T) {
	scope, created := budget.create_root({ bytes = 1024 })
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	testing.expect_value(t, bound, nil)
	defer budget.binding_release(&binding)

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	testing.expect(t, tls_record_pooled({}), "no allocator set")
	testing.expect(t, tls_record_pooled(budget.allocator(binding)), "a budget allocator")
	testing.expect(t, !tls_record_pooled(mem.tracking_allocator(&track)), "the host's own")
}

@(test)
tls_record_standing_charge_covers_a_take_under_a_full_scope :: proc(t: ^testing.T) {
	scope, created := budget.create_root({ bytes = 3 * TLS_RECORD_BYTES })
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	testing.expect_value(t, bound, nil)
	defer budget.binding_release(&binding)

	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS, 2)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	source: TLS_Record_Source
	records := tls_record_source_init(&source, &pool, budget.allocator(binding))
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved

	testing.expect(t, tls_record_stand(records, TLS_RECORD_BYTES), "the standing charge")
	used, _ := budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, u64(TLS_RECORD_BYTES))

	outgoing := records.take(records.user, TLS_RECORD_BYTES)
	testing.expect(t, outgoing != nil, "an outgoing record")
	used, _ = budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, u64(2 * TLS_RECORD_BYTES))

	filler, filled := budget.reserve(scope, {bytes = TLS_RECORD_BYTES})
	testing.expect_value(t, filled, budget.Scope_Error.None)
	defer budget.release(&filler)
	testing.expect(t, !tls_record_stand(records, TLS_RECORD_BYTES), "no room for more standing")

	staging := tls_record_take_standing(records, TLS_RECORD_BYTES)
	testing.expect(t, staging != nil, "the staging, in its reserved room")
	testing.expect(t, tls_record_take_standing(records, TLS_RECORD_BYTES) == nil, "one staging a standing charge")
	ingress := tls_record_take_uncharged(records, TLS_RECORD_BYTES)
	testing.expect(t, ingress != nil, "an uncharged take")
	testing.expect(t, records.take(records.user, TLS_RECORD_BYTES) == nil, "no room for another record")
	used, _ = budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, u64(3 * TLS_RECORD_BYTES))

	tls_record_give_uncharged(records, ingress, TLS_RECORD_BYTES)
	tls_record_give_standing(records, staging, TLS_RECORD_BYTES)
	used, _ = budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, u64(3 * TLS_RECORD_BYTES))
	records.give(records.user, outgoing, TLS_RECORD_BYTES)
	used, _ = budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, u64(2 * TLS_RECORD_BYTES))
	tls_record_unstand(records)
	used, _ = budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, u64(TLS_RECORD_BYTES))
	testing.expect(t, source.lease == {}, "the lease released")
}

@(test)
tls_record_charged_bytes_leave_the_gauge :: proc(t: ^testing.T) {
	scope, created := budget.create_root({ bytes = 4 * TLS_RECORD_BYTES })
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	testing.expect_value(t, bound, nil)
	defer budget.binding_release(&binding)
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, 2 * TLS_UNIT_RECORDS, 2)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	whole := i64(len(region))

	source: TLS_Record_Source
	records := tls_record_source_init(&source, &pool, budget.allocator(binding))
	buffer := records.take(records.user, TLS_RECORD_BYTES)
	testing.expect(t, buffer != nil, "taken")
	testing.expect_value(t, load_gauge_bytes(&gauge), whole - TLS_RECORD_BYTES)
	ingress := tls_record_take_uncharged(records, TLS_RECORD_BYTES)
	testing.expect_value(t, load_gauge_bytes(&gauge), whole - TLS_RECORD_BYTES)
	tls_record_give_uncharged(records, ingress, TLS_RECORD_BYTES)
	records.give(records.user, buffer, TLS_RECORD_BYTES)
	testing.expect_value(t, load_gauge_bytes(&gauge), whole)

	plain: TLS_Record_Source
	unmanaged := tls_record_source_init(&plain, &pool, context.allocator)
	held := unmanaged.take(unmanaged.user, TLS_RECORD_BYTES)
	testing.expect_value(t, load_gauge_bytes(&gauge), whole)
	unmanaged.give(unmanaged.user, held, TLS_RECORD_BYTES)
}

@(test)
tls_record_wait_waits_only_for_an_empty_pool :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	holder, waiter: TLS_Record_Source
	records := tls_record_source_init(&holder, &pool, context.allocator)
	other := tls_record_source_init(&waiter, &pool, context.allocator)
	first := records.take(records.user, TLS_RECORD_BYTES)
	testing.expect(t, first != nil, "the only unit")
	testing.expect(t, other.take(other.user, TLS_RECORD_BYTES) == nil, "none left")
	testing.expect(t, waiter.exhausted, "the pool was short")
	testing.expect_value(t, other.wait(other.user, TLS_RECORD_BYTES, 1), TLS_Record_Wait.Refused)
	waiter.task = cast(^Task)uintptr(1)
	records.give(records.user, first, TLS_RECORD_BYTES)
	testing.expect_value(t, other.wait(other.user, TLS_RECORD_BYTES, 1), TLS_Record_Wait.Retry)
	again := other.take(other.user, TLS_RECORD_BYTES)
	testing.expect(t, again != nil, "the unit taken")
	testing.expect(t, waiter.wait_pool == nil, "the wait ended with the take")
	other.give(other.user, again, TLS_RECORD_BYTES)
	tls_record_source_end(&holder)
	tls_record_source_end(&waiter)
}

@(test)
tls_record_unit_goes_to_the_waiter_before_a_newcomer :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	holder, waiter, newcomer: TLS_Record_Source
	held := tls_record_source_init(&holder, &pool, context.allocator)
	waits := tls_record_source_init(&waiter, &pool, context.allocator)
	late := tls_record_source_init(&newcomer, &pool, context.allocator)
	task: Task
	waiter.runtime, waiter.task = &r, &task
	first := held.take(held.user, TLS_RECORD_BYTES)
	testing.expect(t, first != nil, "the only unit")
	testing.expect(t, waits.take(waits.user, TLS_RECORD_BYTES) == nil, "none left")
	testing.expect_value(t, waits.wait(waits.user, TLS_RECORD_BYTES, 1), TLS_Record_Wait.Waiting)
	waiter.waiter.wake = proc(user: rawptr) -> bool { return true }
	held.give(held.user, first, TLS_RECORD_BYTES)
	testing.expect(t, late.take(late.user, TLS_RECORD_BYTES) == nil, "the newcomer barged")
	testing.expect(t, newcomer.exhausted, "the newcomer may wait")
	mine := waits.take(waits.user, TLS_RECORD_BYTES)
	testing.expect(t, mine != nil, "the waiter took its unit")
	testing.expect(t, waiter.wait_pool == nil, "the wait ended with the take")
	waits.give(waits.user, mine, TLS_RECORD_BYTES)
	again := late.take(late.user, TLS_RECORD_BYTES)
	testing.expect(t, again != nil, "the newcomer's turn once no one waits")
	late.give(late.user, again, TLS_RECORD_BYTES)
	tls_record_source_end(&holder)
	tls_record_source_end(&waiter)
	tls_record_source_end(&newcomer)
}

@(test)
tls_record_unit_keeps_only_the_record_a_blocked_write_sends :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS + 1, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	first, second: TLS_Record_Source
	records := tls_record_source_init(&first, &pool, context.allocator)
	other := tls_record_source_init(&second, &pool, context.allocator)
	first.settles, second.settles = true, true
	used :: proc(pool: ^TLS_Record_Pool) -> int {
		return budget.sharded_pool_view(&pool.records, "").used
	}

	sealed := records.take(records.user, TLS_RECORD_BYTES)
	tls_record_source_settle(&first, false)
	testing.expect_value(t, used(&pool), TLS_UNIT_RECORDS)
	testing.expect(t, other.take(other.user, TLS_RECORD_BYTES) == nil, "a unit out of one record")
	tls_record_source_settle(&first, true)
	testing.expect_value(t, used(&pool), 1)

	unit := other.take(other.user, TLS_RECORD_BYTES)
	testing.expect(t, unit != nil, "the spare records did not go back")
	testing.expect_value(t, used(&pool), TLS_UNIT_RECORDS + 1)
	testing.expect(t, records.take(records.user, TLS_RECORD_BYTES) == nil && first.exhausted)
	testing.expect_value(t, first.unit_size, 1)
	other.give(other.user, unit, TLS_RECORD_BYTES)
	testing.expect_value(t, second.unit_size, TLS_UNIT_RECORDS)
	tls_record_source_settle(&second, false)
	testing.expect_value(t, used(&pool), 1)

	shard := tls_record_shard(&pool, 1, TLS_RECORD_BYTES)
	loan: [2][^]u8
	testing.expect_value(t, budget.block_take_all(shard, loan[:]), nil)
	testing.expect(t, records.take(records.user, TLS_RECORD_BYTES) == nil && first.exhausted)
	budget.block_give(shard, loan[0])
	task: Task
	first.task = &task
	answer := records.wait(records.user, TLS_RECORD_BYTES, 1)
	testing.expect_value(t, answer, TLS_Record_Wait.Retry)
	read := records.take(records.user, TLS_RECORD_BYTES)
	budget.block_give(shard, loan[1])
	testing.expect(t, read != nil && first.unit_size == TLS_UNIT_RECORDS, "the rest of a unit")
	tls_record_source_settle(&first, true)
	testing.expect(t, first.unit_size == TLS_UNIT_RECORDS, "two records out are more than a write")
	records.give(records.user, read, TLS_RECORD_BYTES)
	tls_record_source_settle(&first, true)
	records.give(records.user, sealed, TLS_RECORD_BYTES)
	testing.expect_value(t, used(&pool), 0)
	testing.expect_value(t, first.unit_size, 0)
	tls_record_source_end(&first)
	tls_record_source_end(&second)
}

@(test)
tls_record_wait_admits_once_a_wait :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	source: TLS_Record_Source
	records := tls_record_source_init(&source, &pool, context.allocator)
	task: Task
	source.runtime, source.task, source.worker = &r, &task, 1
	@(static) asked: int
	asked = 0
	source.wait_admit = proc(user: rawptr) -> bool {
		asked += 1
		return true
	}
	source.exhausted = true
	testing.expect_value(t, records.wait(records.user, TLS_RECORD_BYTES, 1), TLS_Record_Wait.Retry)
	source.exhausted = true
	testing.expect_value(t, records.wait(records.user, TLS_RECORD_BYTES, 1), TLS_Record_Wait.Retry)
	testing.expect_value(t, asked, 1)
	tls_record_source_end(&source)
	testing.expect(t, !source.admitted, "the next wait would not be asked")
}
