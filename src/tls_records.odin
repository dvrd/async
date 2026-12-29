package async

import "core:mem"
import "core:sync"
import "budget"
import rt "runtime"
import tls_api "tls"

TLS_RECORD_BYTES :: tls_api.SERVER_ASYNC_RECORD_BYTES
TLS_BATCH_BYTES :: tls_api.SERVER_ASYNC_BATCH_BYTES
TLS_BATCH_RECORDS :: tls_api.SERVER_ASYNC_BATCH_RECORDS
TLS_MAX_PLAINTEXT :: tls_api.MAX_PLAINTEXT_SIZE
TLS_RECORD_STRIDE ::
	(TLS_RECORD_BYTES + BUDGET_BLOCK_ALIGNMENT - 1) &~ (BUDGET_BLOCK_ALIGNMENT - 1)
TLS_BATCH_STRIDE :: (TLS_BATCH_BYTES + BUDGET_BLOCK_ALIGNMENT - 1) &~ (BUDGET_BLOCK_ALIGNMENT - 1)
TLS_UNIT_RECORDS :: 6
#assert(TLS_RECORD_STRIDE >= TLS_RECORD_BYTES && TLS_RECORD_STRIDE - TLS_RECORD_BYTES < 64)
#assert(TLS_BATCH_STRIDE >= TLS_BATCH_BYTES && TLS_BATCH_STRIDE - TLS_BATCH_BYTES < 64)

TLS_Record_Pool :: struct {
	gauge:     ^Load_Gauge,
	records:   budget.Sharded_Pool,
	batches:   budget.Sharded_Pool,
	storage:   []budget.Block_Pool,
	allocator: mem.Allocator,
	counted:   i64,
}

TLS_Record_Source :: struct {
	pool:      ^TLS_Record_Pool,
	scope:     budget.Scope,
	lease:     budget.Lease,
	held:      int,
	standing:  int,
	uncharged: int,
	standing_held: int,
	worker: int,
	unit:      [TLS_UNIT_RECORDS][^]u8,
	unit_home: int,
	unit_size: int,
	exhausted: bool,
	waiter:    Budget_Block_Waiter,
	wait_pool: ^budget.Block_Pool,
	runtime:   ^Runtime,
	task:      ^Task,
	ungauged:  int,
	wait_since: i64,
	wait_woken: bool,
	wait_begun:      proc(user: rawptr, begins: bool),
	wait_admit:      proc(user: rawptr) -> bool,
	admitted:        bool,
	wait_begun_user: rawptr,
	established:     bool,
	settles:         bool,
}

tls_record_pool_init :: proc(
	pool: ^TLS_Record_Pool,
	gauge: ^Load_Gauge,
	workers: int,
	records, batches: []u8,
	allocator: mem.Allocator,
) -> budget.Error {
	assert(workers > 0)
	assert((len(records) == 0) == (len(batches) == 0))
	pool^ = { gauge = gauge, allocator = allocator }

	if len(records) == 0 {
		return nil
	}

	storage := make([]budget.Block_Pool, 2 * workers, allocator) or_return
	initialized := budget.sharded_pool_init_shared(
		&pool.records,
		records,
		TLS_RECORD_STRIDE,
		storage[:workers],
	)

	if initialized == .None {
		initialized = budget.sharded_pool_init(
			&pool.batches,
			batches,
			TLS_BATCH_STRIDE,
			storage[workers:],
		)
	}

	if initialized != .None {
		delete(storage, allocator)
		pool^ = {}
		return initialized
	}

	pool.storage = storage
	pool.counted = i64(len(records) + len(batches))
	sync.atomic_add(&gauge.shards[0].bytes, pool.counted)
	return nil
}

tls_record_pool_destroy :: proc(pool: ^TLS_Record_Pool) {
	if pool.storage == nil {
		pool^ = {}
		return
	}

	budget.sharded_pool_destroy(&pool.records)
	budget.sharded_pool_destroy(&pool.batches)
	sync.atomic_sub(&pool.gauge.shards[0].bytes, pool.counted)
	delete(pool.storage, pool.allocator)
	pool^ = {}
}

tls_record_pooled :: proc(allocator: mem.Allocator) -> bool {
	return allocator.procedure == nil || budget.is_managed_allocator(allocator)
}

tls_record_source_init :: proc(
	source: ^TLS_Record_Source,
	pool: ^TLS_Record_Pool,
	allocator: mem.Allocator,
) -> tls_api.Server_Async_Records {
	scope, _ := budget.allocator_scope(allocator)
	source^ = { pool = pool, scope = scope }
	return { take = tls_record_take, give = tls_record_give, wait = tls_record_wait, user = source }
}

tls_record_source_waits :: proc(
	source: ^TLS_Record_Source,
	records: ^tls_api.Server_Async_Records,
	runtime: ^Runtime,
	task: ^Task,
	control: []u8,
) {
	assert(records.user == source)
	source.runtime, source.task = runtime, task
	records.control = control
}

tls_record_wait :: proc(user: rawptr, size, count: int) -> TLS_Record_Wait {
	source := cast(^TLS_Record_Source)user

	if !source.exhausted || source.task == nil || source.worker == 0 {
		return .Refused
	}

	missing := TLS_UNIT_RECORDS - source.unit_size
	assert(source.unit_home == 0 && missing > 0)
	pool := tls_record_shard(source.pool, source.worker, TLS_RECORD_BYTES)

	if source.wait_pool != nil && source.wait_pool != pool {
		budget.block_pool_wait_end(source.wait_pool, &source.waiter)
	}

	begins := source.wait_since == 0

	if source.waiter.ticket == 0 {
		source.waiter.class = 0 if source.established else 1
	}

	if begins && !source.admitted && source.wait_admit != nil {
		if !source.wait_admit(source.wait_begun_user) {
			return .Refused
		}

		source.admitted = true
	}

	source.wait_pool = pool
	source.waiter.wake, source.waiter.user = tls_record_source_wake, source
	sync.atomic_store(&source.wait_woken, false)

	if !budget.block_pool_wait(pool, &source.waiter, missing, ordered = true) {
		return .Retry
	}

	if begins do sync.atomic_store(&source.wait_since, i64(rt.clock_tick()._nsec))
	if source.wait_begun != nil do source.wait_begun(source.wait_begun_user, begins)

	return .Waiting
}

tls_record_source_wake :: proc(user: rawptr) -> bool {
	source := cast(^TLS_Record_Source)user
	sync.atomic_store(&source.wait_woken, true)

	return wake(source.runtime, source.task)
}

tls_record_wait_overdue :: proc(source: ^TLS_Record_Source, now, limit: i64) -> bool {
	since := sync.atomic_load(&source.wait_since)

	if since == 0 || sync.atomic_load(&source.wait_woken) {
		return false
	}

	return now - since > limit
}

tls_record_wait_end :: proc(source: ^TLS_Record_Source) {
	if source.wait_pool == nil {
		return
	}

	budget.block_pool_wait_end(source.wait_pool, &source.waiter)
	source.wait_pool = nil
	source.admitted = false
	sync.atomic_store(&source.wait_since, 0)
	sync.atomic_store(&source.wait_woken, false)
}

tls_record_source_end :: proc(source: ^TLS_Record_Source) {
	tls_record_wait_end(source)
	assert(source.unit_home == source.unit_size)
	tls_record_unit_give(source)
}

tls_record_shard :: proc(pool: ^TLS_Record_Pool, worker, size: int) -> ^budget.Block_Pool {
	assert(size == TLS_RECORD_BYTES || size == TLS_BATCH_BYTES)
	sharded := &pool.records if size == TLS_RECORD_BYTES else &pool.batches

	assert(worker >= 1)
	assert(worker <= len(sharded.pools))
	return &sharded.pools[worker - 1]
}

tls_record_take :: proc(user: rawptr, size: int) -> [^]u8 {
	assert(size == TLS_RECORD_BYTES || size == TLS_BATCH_BYTES)
	source := cast(^TLS_Record_Source)user
	source.exhausted = false

	if !tls_record_charge(source, tls_record_charged(source) + size) {
		return nil
	}

	buffer := tls_record_grant(source, size)

	if buffer == nil {
		tls_record_charge(source, tls_record_charged(source))
	}

	return buffer
}

tls_record_charged :: proc(source: ^TLS_Record_Source) -> int {
	return source.held - source.uncharged - source.standing_held
}

tls_record_grant :: proc(source: ^TLS_Record_Source, size: int) -> [^]u8 {
	pool := source.pool
	worker := int(rt.current_worker())

	if pool.storage == nil || worker < 1 || worker > len(pool.records.pools) {
		return nil
	}

	if source.worker == 0 {
		source.worker = worker
	}

	assert(source.worker == worker)
	source.exhausted = false

	if size == TLS_BATCH_BYTES {
		buffer, error := budget.block_take(tls_record_shard(pool, worker, size))

		if error != nil {
			return nil
		}

		source.held += size
		tls_record_gauge(source)
		return buffer
	}

	if source.unit_home == 0 && !tls_record_unit_take(source) {
		source.exhausted = true
		return nil
	}

	source.unit_home -= 1
	buffer := source.unit[source.unit_home]
	source.unit[source.unit_home] = nil
	source.held += size
	tls_record_gauge(source)
	return buffer
}

tls_record_unit_take :: proc(source: ^TLS_Record_Source) -> bool {
	assert(source.unit_home == 0)
	missing := TLS_UNIT_RECORDS - source.unit_size
	assert(missing > 0, "a connection uses no more records at once than a unit has")
	shard := tls_record_shard(source.pool, source.worker, TLS_RECORD_BYTES)

	if !budget.block_pool_turn(shard, &source.waiter) {
		return false
	}

	if budget.block_take_all(shard, source.unit[:missing]) != nil {
		return false
	}

	source.unit_home, source.unit_size = missing, TLS_UNIT_RECORDS
	tls_record_wait_end(source)
	return true
}

tls_record_unit_give :: proc(source: ^TLS_Record_Source) {
	if source.unit_home == 0 {
		return
	}

	shard := tls_record_shard(source.pool, source.worker, TLS_RECORD_BYTES)
	home := source.unit[:source.unit_home]
	budget.block_give_all(shard, home)
	mem.zero_slice(home)
	source.unit_size -= source.unit_home
	source.unit_home = 0
}

tls_record_gauge :: proc(source: ^TLS_Record_Source) {
	want := 0

	if budget.managed(source.scope) {
		want = tls_record_charged(source) + source.standing
	}

	if want == source.ungauged {
		return
	}

	shard := &source.pool.gauge.shards[source.worker % LOAD_GAUGE_SHARDS].bytes
	budget.gauge_add(shard, i64(source.ungauged - want))
	source.ungauged = want
}

tls_record_give :: proc(user: rawptr, buffer: [^]u8, size: int) {
	assert(size == TLS_RECORD_BYTES || size == TLS_BATCH_BYTES)
	source := cast(^TLS_Record_Source)user

	assert(tls_record_charged(source) >= size)
	source.held -= size
	tls_record_charge(source, tls_record_charged(source))
	tls_record_shelve(source, buffer, size)
}

tls_record_shelve :: proc(source: ^TLS_Record_Source, buffer: [^]u8, size: int) {
	assert(buffer != nil)
	assert(source.worker >= 1)
	tls_record_gauge(source)

	if size == TLS_BATCH_BYTES {
		budget.block_give(tls_record_shard(source.pool, source.worker, size), buffer)
		return
	}

	assert(source.unit_home < source.unit_size)
	source.unit[source.unit_home] = buffer
	source.unit_home += 1

	stays := source.settles && source.unit_size == TLS_UNIT_RECORDS

	if source.unit_home == source.unit_size && !stays {
		tls_record_unit_give(source)
	}
}

tls_record_source_settle :: proc(source: ^TLS_Record_Source, sends_one: bool, waits := false) {
	out := source.unit_size - source.unit_home

	if out == 0 || out == 1 && sends_one || waits {
		tls_record_unit_give(source)
	}
}

tls_records_ample :: proc(source: ^TLS_Record_Source) -> bool {
	if source.pool.storage == nil || source.worker == 0 {
		return true
	}

	shard := tls_record_shard(source.pool, source.worker, TLS_RECORD_BYTES)

	return 4 * budget.block_pool_reach(shard) >= budget.block_pool_capacity(shard)
}

tls_record_charge :: proc(source: ^TLS_Record_Source, charged: int) -> bool {
	if !budget.managed(source.scope) {
		return true
	}

	bytes := charged + source.standing

	if bytes == 0 {
		budget.release(&source.lease)
		return true
	}

	cost := budget.Cost {
		bytes = u64(bytes),
	}

	if source.lease == {} {
		lease, error := budget.reserve(source.scope, cost)

		if error != .None {
			return false
		}

		source.lease = lease
		return true
	}

	return budget.replace(&source.lease, cost) == .None
}

tls_record_source :: proc(records: TLS_Records) -> ^TLS_Record_Source {
	if records.take != tls_record_take {
		return nil
	}

	return cast(^TLS_Record_Source)records.user
}

tls_record_stand :: proc(records: TLS_Records, bytes: int) -> bool {
	source := tls_record_source(records)

	if source == nil {
		return true
	}

	source.standing += bytes

	if !tls_record_charge(source, tls_record_charged(source)) {
		source.standing -= bytes
		return false
	}

	tls_record_gauge(source)
	return true
}

tls_record_unstand :: proc(records: TLS_Records) {
	if source := tls_record_source(records); source != nil && source.standing > 0 {
		source.standing = 0
		tls_record_charge(source, tls_record_charged(source))
		tls_record_gauge(source)
	}
}

tls_record_take_uncharged :: proc(records: TLS_Records, size: int) -> [^]u8 {
	assert(size == TLS_RECORD_BYTES || size == TLS_BATCH_BYTES)
	source := tls_record_source(records)
	buffer := tls_record_grant(source, size)

	if buffer != nil {
		source.uncharged += size
		tls_record_gauge(source)
	}

	return buffer
}

tls_record_give_uncharged :: proc(records: TLS_Records, buffer: [^]u8, size: int) {
	source := tls_record_source(records)
	assert(source.uncharged >= size)
	source.uncharged -= size
	source.held -= size
	tls_record_shelve(source, buffer, size)
}

tls_record_take_standing :: proc(records: TLS_Records, size: int) -> [^]u8 {
	source := tls_record_source(records)

	if source == nil || source.standing_held + size > source.standing {
		return nil
	}

	buffer := tls_record_grant(source, size)

	if buffer != nil {
		source.standing_held += size
		tls_record_gauge(source)
	}

	return buffer
}

tls_record_give_standing :: proc(records: TLS_Records, buffer: [^]u8, size: int) {
	source := tls_record_source(records)
	assert(source.standing_held >= size)
	source.standing_held -= size
	source.held -= size
	tls_record_shelve(source, buffer, size)
}
