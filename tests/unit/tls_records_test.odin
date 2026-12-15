package async

import "core:mem"
import "core:testing"
import "budget"
import rt "runtime"

// A buffer counts on the gauge from its take until it is freed: held or
// spare. One given back on a worker joins its spares of its size, and the
// next take of that size there reuses it; past the cap, and off the workers,
// it is freed.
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

	buffer := records.take(records.user, TLS_RECORD_BYTES)
	testing.expect(t, buffer != nil, "taken")
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(TLS_RECORD_BYTES))
	records.give(records.user, buffer, TLS_RECORD_BYTES)
	testing.expect_value(t, pool.spares[0].record_count, 1)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(TLS_RECORD_BYTES))
	testing.expect(t, records.take(records.user, TLS_RECORD_BYTES) == buffer, "the spare reused")
	batch := records.take(records.user, TLS_BATCH_BYTES)
	testing.expect(t, batch != nil && batch != buffer, "a batch is its own size")
	total := i64(TLS_RECORD_BYTES + TLS_BATCH_BYTES)
	testing.expect_value(t, load_gauge_bytes(&gauge), total)
	records.give(records.user, buffer, TLS_RECORD_BYTES)
	records.give(records.user, batch, TLS_BATCH_BYTES)
	testing.expect_value(t, pool.spares[0].batch_count, 1)
	testing.expect(t, records.take(records.user, TLS_BATCH_BYTES) == batch, "the batch reused")
	records.give(records.user, batch, TLS_BATCH_BYTES)

	held: [TLS_SPARE_RECORDS + 1][^]u8
	for &taken in held {
		taken = records.take(records.user, TLS_RECORD_BYTES)
	}
	for taken in held {
		records.give(records.user, taken, TLS_RECORD_BYTES)
	}
	testing.expect_value(t, pool.spares[0].record_count, TLS_SPARE_RECORDS)
	spare := i64(TLS_SPARE_RECORDS * TLS_RECORD_BYTES + TLS_BATCH_BYTES)
	testing.expect_value(t, load_gauge_bytes(&gauge), spare)

	rt._worker_number = 0
	buffer = records.take(records.user, TLS_RECORD_BYTES)
	records.give(records.user, buffer, TLS_RECORD_BYTES)
	testing.expect_value(t, load_gauge_bytes(&gauge), spare)

	tls_record_pool_destroy(&pool)
	testing.expect_value(t, load_gauge_bytes(&gauge), 0)
}

// The bytes held are charged to the scope of the connection's budget
// allocator until they are given back, and a scope at its limit refuses the
// take: a batch the scope has no room for while a record still fits.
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

	testing.expect(t, records.take(records.user, TLS_BATCH_BYTES) == nil, "no room for a batch")
	first := records.take(records.user, TLS_RECORD_BYTES)
	second := records.take(records.user, TLS_RECORD_BYTES)
	testing.expect(t, first != nil && second != nil, "within the limit")
	used, _ := budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, u64(2 * TLS_RECORD_BYTES))
	testing.expect(t, records.take(records.user, TLS_RECORD_BYTES) == nil, "the scope refuses a third")
	testing.expect_value(t, source.held, 2 * TLS_RECORD_BYTES)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(2 * TLS_RECORD_BYTES))

	records.give(records.user, first, TLS_RECORD_BYTES)
	records.give(records.user, second, TLS_RECORD_BYTES)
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

// A standing charge reserves its bytes of the scope whether a staging is
// held or not: the other buffers are charged beside it, never in its room.
// So with a write in flight (an outgoing record held) and the scope since
// filled, the staging is still taken, through tls_record_take_standing,
// which takes and gives back nothing of the scope; an uncharged take needs
// nothing of it either, while any other take needs room of its own. Both
// count on the gauge, and unstanding leaves only what is held charged.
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
	testing.expect_value(t, tls_record_pool_init(&pool, &gauge, 1, context.allocator), nil)
	defer tls_record_pool_destroy(&pool)
	source: TLS_Record_Source
	records := tls_record_source_init(&source, &pool, budget.allocator(binding))

	testing.expect(t, tls_record_stand(records, TLS_RECORD_BYTES), "the standing charge")
	used, _ := budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, u64(TLS_RECORD_BYTES))

	// A write in flight: charged beside the standing charge.
	outgoing := records.take(records.user, TLS_RECORD_BYTES)
	testing.expect(t, outgoing != nil, "an outgoing record")
	used, _ = budget.snapshot(scope)
	testing.expect_value(t, used.used.bytes, u64(2 * TLS_RECORD_BYTES))

	// The rest of the scope fills: queued output, say.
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
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(3 * TLS_RECORD_BYTES))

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
