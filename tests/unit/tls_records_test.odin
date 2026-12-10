package async

import "core:mem"
import "core:testing"
import "budget"
import rt "runtime"

// A buffer counts on the gauge from its take until it is freed: held or
// spare. One given back on a worker joins its spares, and the next take there
// reuses it; past TLS_SPARE_RECORDS, and off the workers, it is freed.
@(test)
tls_record_gauge_counts_held_and_spare_buffers :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	testing.expect_value(t, tls_record_pool_init(&pool, &gauge, 1, context.allocator), nil)
	source: TLS_Record_Source
	records := tls_record_source_init(&source, &pool, context.allocator)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved

	buffer := records.take(records.user)
	testing.expect(t, buffer != nil, "taken")
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(TLS_RECORD_BYTES))
	records.give(records.user, buffer)
	testing.expect_value(t, pool.spares[0].count, 1)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(TLS_RECORD_BYTES))
	testing.expect(t, records.take(records.user) == buffer, "the spare reused")
	records.give(records.user, buffer)

	held: [TLS_SPARE_RECORDS + 1][^]u8
	for &taken in held {
		taken = records.take(records.user)
	}
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(len(held) * TLS_RECORD_BYTES))
	for taken in held {
		records.give(records.user, taken)
	}
	testing.expect_value(t, pool.spares[0].count, TLS_SPARE_RECORDS)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(TLS_SPARE_RECORDS * TLS_RECORD_BYTES))

	rt._worker_number = 0
	buffer = records.take(records.user)
	records.give(records.user, buffer)
	testing.expect_value(t, pool.spares[0].count, TLS_SPARE_RECORDS)

	tls_record_pool_destroy(&pool)
	testing.expect_value(t, load_gauge_bytes(&gauge), 0)
}

// A buffer held is charged to the scope of the connection's budget allocator
// until it is given back, and a scope at its limit refuses the take.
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
	testing.expect_value(t, tls_record_pool_init(&pool, &gauge, 1, context.allocator), nil)
	defer tls_record_pool_destroy(&pool)
	source: TLS_Record_Source
	records := tls_record_source_init(&source, &pool, budget.allocator(binding))

	first := records.take(records.user)
	second := records.take(records.user)
	testing.expect(t, first != nil && second != nil, "within the limit")
	used, _ := budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, u64(2 * TLS_RECORD_BYTES))
	testing.expect(t, records.take(records.user) == nil, "the scope refuses a third")
	testing.expect_value(t, source.held, 2)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(2 * TLS_RECORD_BYTES))

	records.give(records.user, first)
	records.give(records.user, second)
	used, _ = budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, 0)
	testing.expect(t, source.lease == {}, "the lease released")
}

// The pool serves a stream whose host set no allocator or a budget one; a
// host's own allocator keeps its record buffers.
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
