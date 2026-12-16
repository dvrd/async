package async

// The record buffers of a server's TLS connections (tls_api.Server_Async_Records)
// and the plaintext of their Streams' writes (stream_tls_outgoing_take). A
// connection holds one only while a record or a write uses it. There are two
// sizes: one record (TLS_RECORD_BYTES) and a batch of them (TLS_BATCH_BYTES),
// each a fixed pool on the server's region (plan 148): tls.record and
// tls.batch, sharded by worker, so a take or a give on the connection's
// worker is a pointer pop or push, and nothing is allocated after startup.
// Records go to a connection as a unit (plan 148, 4.4): when it holds none,
// its first take takes TLS_UNIT_RECORDS records from the pool at once, as
// many as it ever holds together (its read's wire, plaintext and staging,
// its write's record and outgoing plaintext, an HTTP/2 driver's ingress),
// and its takes and gives are served from them until every one is back,
// when the unit goes back whole. So a connection never waits while it holds
// a record, and no two connections can each hold some and wait for the
// other's: the waits cannot deadlock, and an idle connection holds none. An
// empty pool refuses the unit's first take and the connection waits (holding
// nothing) on the pool's waiter FIFO (tls_record_wait) until a unit's
// records are free; meanwhile the engine reads nothing more, a Stream's
// write is .Pending and an HTTP/2 driver reads nothing. Batches are taken
// one at a time when the pool has one, never waited for: a refused one falls
// back to a record of the unit. The engine's control records (an alert,
// close_notify, a KeyUpdate) are sealed in the connection's own control
// buffer (tls_api.Server_Async_Records.control), so a connection can always
// send them. A scope's refusal still fails the connection.
//
// The pools' bytes count on the server's load gauge from startup, since the
// region holds them all along. One a connection holds is also charged to the
// budget scope of the connection's allocator, when that is a budget
// allocator, as an allocation from it would be; a refused charge refuses the
// take as a failed allocation would.

import "core:mem"
import "core:sync"
import "budget"
import rt "runtime"
import tls_api "tls"

TLS_RECORD_BYTES :: tls_api.SERVER_ASYNC_RECORD_BYTES
TLS_BATCH_BYTES :: tls_api.SERVER_ASYNC_BATCH_BYTES
// A batch's records, and the plaintext one record carries.
TLS_BATCH_RECORDS :: tls_api.SERVER_ASYNC_BATCH_RECORDS
TLS_MAX_PLAINTEXT :: tls_api.MAX_PLAINTEXT_SIZE
// The slot of each pool: its buffer rounded up to a block's alignment.
TLS_RECORD_STRIDE ::
	(TLS_RECORD_BYTES + BUDGET_BLOCK_ALIGNMENT - 1) &~ (BUDGET_BLOCK_ALIGNMENT - 1)
TLS_BATCH_STRIDE :: (TLS_BATCH_BYTES + BUDGET_BLOCK_ALIGNMENT - 1) &~ (BUDGET_BLOCK_ALIGNMENT - 1)
// The records one connection holds at most at once, taken and given back
// together: its read's wire and plaintext, its Stream's staging and outgoing
// plaintext, its engine's sealed record, and an HTTP/2 driver's ingress.
TLS_UNIT_RECORDS :: 6
#assert(TLS_RECORD_STRIDE >= TLS_RECORD_BYTES && TLS_RECORD_STRIDE - TLS_RECORD_BYTES < 64)
#assert(TLS_BATCH_STRIDE >= TLS_BATCH_BYTES && TLS_BATCH_STRIDE - TLS_BATCH_BYTES < 64)

// A server's: records.pools[w - 1] and batches.pools[w - 1] are worker w's.
// A server without TLS plans both empty and initializes neither (storage
// nil): every take refuses.
TLS_Record_Pool :: struct {
	gauge:     ^Load_Gauge,
	records:   budget.Sharded_Pool,
	batches:   budget.Sharded_Pool,
	storage:   []budget.Block_Pool,
	allocator: mem.Allocator,
	counted:   i64,
}

// One connection's: the user of its tls_api.Server_Async_Records. scope is
// the connection allocator's budget scope (zero when it has none), charged
// through lease the bytes it holds charged beside the staging and standing
// (tls_record_charged): a reservation, so the scope never lends the
// staging's room to the other buffers. Do not move it while the connection
// runs.
//
// standing is charged for the connection's life whether held or not: a lazy
// Stream's staging (tls_record_stand), charged once at accept as the
// buffer it held for its life was, so a read under a full scope never needs
// more of it than before. uncharged is held bytes no scope pays for: an
// HTTP/2 driver's ingress, which its own allocator paid for before
// (tls_record_take_uncharged).
TLS_Record_Source :: struct {
	pool:      ^TLS_Record_Pool,
	scope:     budget.Scope,
	lease:     budget.Lease,
	held:      int,
	standing:  int,
	uncharged: int,
	// Held bytes the standing charge pays for: a staging taken through
	// tls_record_take_standing, which neither takes nor gives back any of
	// the scope.
	standing_held: int,
	// The worker whose shards the connection takes from, from its first
	// take on: a connection's task stays on its worker, and each buffer goes
	// back to the shard it came from. Zero before the first take.
	worker: int,
	// The connection's unit of records (TLS_UNIT_RECORDS), taken when it held
	// none (unit_held): unit[:unit_home] are the ones at home, which its
	// takes are served from. All home again, the unit goes back to the pool.
	unit:      [TLS_UNIT_RECORDS][^]u8,
	unit_home: int,
	unit_held: bool,
	// The last take found its shard and the overflow empty; the connection
	// may wait (tls_record_wait). waiter is queued on wait_pool while it
	// waits; its wake wakes task on runtime (tls_record_source_wake).
	exhausted: bool,
	waiter:    Budget_Block_Waiter,
	wait_pool: ^budget.Block_Pool,
	runtime:   ^Runtime,
	task:      ^Task,
	// Budget-charged bytes the gauge leaves out (tls_record_gauge).
	ungauged:  int,
	// When its current wait for a unit began, by the runtime's clock tick
	// (nanoseconds); zero while it does not wait. Written by the
	// connection's task, read by others (the server's tend). Atomic.
	wait_since: i64,
	// Called on the connection's task each time it is left waiting for a
	// unit, begins saying whether the wait began then: the server looks for
	// a unit to free (server_records_tend).
	wait_begun:      proc(user: rawptr, begins: bool),
	// Asked before a wait for a unit begins: false sheds the connection
	// instead (the wait is .Refused). wait_begun_user is its user too.
	wait_admit:      proc(user: rawptr) -> bool,
	// The current wait was admitted: asked once a wait, however many
	// rounds of wait and take it takes. Reset as the wait ends.
	admitted:        bool,
	wait_begun_user: rawptr,
	// The connection's waits queue in the established class (ahead of new
	// connections, budget.Block_Waiter.class) while set: the server sets it
	// once the connection completed a request or is in the middle of one.
	established:     bool,
	// The unit goes back at tls_record_source_settle, not as its last record
	// comes home: the server's connections settle as each resume ends, so a
	// unit taken after a wait serves the whole resume (a read that finds
	// nothing and gives its record back does not hand the unit on before the
	// write the connection waited for).
	settles:         bool,
}

// Carves the pools: records and batches are the region's tls.record and
// tls.batch slices, of TLS_RECORD_STRIDE and TLS_BATCH_STRIDE slots. Both
// empty initializes nothing: a server without TLS. storage, for the
// workers' shards, comes from allocator; the region's bytes go on the
// gauge's shard 0 until tls_record_pool_destroy.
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
	// A unit's records are taken at once: with worker caches, a unit coming
	// back could split between them and leave a waiter of each short.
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

// Destroys the pools; the region stays its owner's. No connection may hold
// a buffer of the pool.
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

// Whether a TLS stream whose host set allocator (Accept_TLS_Config's
// stream.allocator) takes its record buffers from the pool: when the host
// set none, or a budget allocator, whose scope the pool charges. A host's own
// allocator gives them as before.
tls_record_pooled :: proc(allocator: mem.Allocator) -> bool {
	return allocator.procedure == nil || budget.is_managed_allocator(allocator)
}

// The records of a connection whose TLS stream allocates from allocator.
tls_record_source_init :: proc(
	source: ^TLS_Record_Source,
	pool: ^TLS_Record_Pool,
	allocator: mem.Allocator,
) -> tls_api.Server_Async_Records {
	scope, _ := budget.allocator_scope(allocator)
	source^ = { pool = pool, scope = scope }
	return { take = tls_record_take, give = tls_record_give, wait = tls_record_wait, user = source }
}

// Lets source wait for buffers (tls_record_wait): its wake wakes task, the
// connection's, on runtime. control is the connection's own buffer for its
// control records (tls_api.Server_Async_Records.control).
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

// After take refused (tls_api.Server_Async_Records.wait): when the
// connection held no record and the pool had no unit for it, queues it until
// a unit's TLS_UNIT_RECORDS records are free and returns .Waiting, or .Retry
// when they came back meanwhile (take again). .Refused for a refusal no wait
// helps (the scope's, a batch's), or a source that cannot wake its task.
// size and count are the take's; the wait is always for a unit. On the
// connection's task.
tls_record_wait :: proc(user: rawptr, size, count: int) -> TLS_Record_Wait {
	source := cast(^TLS_Record_Source)user

	if !source.exhausted || source.task == nil || source.worker == 0 {
		return .Refused
	}

	// A connection that holds records never waits: its unit serves it.
	assert(!source.unit_held)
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

	if !budget.block_pool_wait(pool, &source.waiter, TLS_UNIT_RECORDS, ordered = true) {
		return .Retry
	}

	if begins do sync.atomic_store(&source.wait_since, i64(rt.clock_tick()._nsec))
	if source.wait_begun != nil do source.wait_begun(source.wait_begun_user, begins)

	return .Waiting
}

// A buffer came back to the pool the connection waits on: its task runs
// again. false when the task cannot run, so the buffer goes to the next
// waiter. Any thread, under the pool's lock.
tls_record_source_wake :: proc(user: rawptr) -> bool {
	source := cast(^TLS_Record_Source)user

	return wake(source.runtime, source.task)
}

// Ends the connection's wait for a buffer, if it waits: on its task, before
// the source goes.
tls_record_wait_end :: proc(source: ^TLS_Record_Source) {
	if source.wait_pool == nil {
		return
	}

	budget.block_pool_wait_end(source.wait_pool, &source.waiter)
	source.wait_pool = nil
	source.admitted = false
	sync.atomic_store(&source.wait_since, 0)
}

// Ends the source: its wait, and its unit, which must be home whole.
tls_record_source_end :: proc(source: ^TLS_Record_Source) {
	tls_record_wait_end(source)
	if source.unit_held {
		assert(source.unit_home == TLS_UNIT_RECORDS)
		tls_record_unit_give(source)
	}
}

// The shard of size octets' pool that worker (from 1) takes from.
tls_record_shard :: proc(pool: ^TLS_Record_Pool, worker, size: int) -> ^budget.Block_Pool {
	assert(size == TLS_RECORD_BYTES || size == TLS_BATCH_BYTES)
	sharded := &pool.records if size == TLS_RECORD_BYTES else &pool.batches

	assert(worker >= 1)
	assert(worker <= len(sharded.pools))
	return &sharded.pools[worker - 1]
}

// A buffer of size octets, TLS_RECORD_BYTES or TLS_BATCH_BYTES; nil when the
// connection's scope refuses it or the pool has none.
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

// The held bytes the scope is charged for one by one: not the uncharged
// ones, nor the staging the standing charge pays for.
tls_record_charged :: proc(source: ^TLS_Record_Source) -> int {
	return source.held - source.uncharged - source.standing_held
}

// A buffer of size octets from the calling worker's shard, held by source,
// charged to nothing; nil when the pool has none, or off the workers (a
// server's connections run on them).
tls_record_grant :: proc(source: ^TLS_Record_Source, size: int) -> [^]u8 {
	pool := source.pool
	worker := int(rt.current_worker())

	if pool.storage == nil || worker < 1 || worker > len(pool.records.pools) {
		return nil
	}

	if source.worker == 0 {
		source.worker = worker
	}

	// A connection's task never leaves its worker.
	assert(source.worker == worker)
	source.exhausted = false

	if size == TLS_BATCH_BYTES {
		// Taken when the pool has one, never waited for.
		buffer, error := budget.block_take(tls_record_shard(pool, worker, size))

		if error != nil {
			return nil
		}

		source.held += size
		tls_record_gauge(source)
		return buffer
	}

	if !source.unit_held && !tls_record_unit_take(source) {
		source.exhausted = true
		return nil
	}

	// More records than a unit holds at once: no connection asks for them.
	assert(source.unit_home > 0)
	source.unit_home -= 1
	buffer := source.unit[source.unit_home]
	source.unit[source.unit_home] = nil
	source.held += size
	tls_record_gauge(source)
	return buffer
}

// Takes the connection's unit of records at once, or none: false when the
// worker's shard and the overflow have fewer, or when connections that
// waited longer come first (budget.block_pool_turn: a connection that never
// waited queues behind them). A wait ends with it.
tls_record_unit_take :: proc(source: ^TLS_Record_Source) -> bool {
	assert(!source.unit_held)
	assert(source.unit_home == 0)
	shard := tls_record_shard(source.pool, source.worker, TLS_RECORD_BYTES)

	if !budget.block_pool_turn(shard, &source.waiter) {
		return false
	}

	if !budget.block_pool_ready(shard, TLS_UNIT_RECORDS) {
		return false
	}

	for &record in source.unit {
		buffer, error := budget.block_take(shard)

		// block_pool_ready found them.
		assert(error == nil)
		record = buffer
	}

	source.unit_home, source.unit_held = TLS_UNIT_RECORDS, true
	tls_record_wait_end(source)
	return true
}

// Gives the connection's unit back whole, every record home.
tls_record_unit_give :: proc(source: ^TLS_Record_Source) {
	assert(source.unit_held)
	assert(source.unit_home == TLS_UNIT_RECORDS)
	shard := tls_record_shard(source.pool, source.worker, TLS_RECORD_BYTES)

	for &record in source.unit {
		budget.block_give(shard, record)
		record = nil
	}

	source.unit_home, source.unit_held = 0, false
}

// Under a managed scope, the bytes the scope is charged for are left out of
// the gauge, which counts the pools' region whole, so memory_limit sees each
// octet once (as h1_buffer_charge does): the held ones it charges one by
// one, and the standing charge for the staging (tls_record_stand), held or
// not, which would otherwise count the staging's room twice.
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

// The connection zeroed what of buffer may hold plaintext.
tls_record_give :: proc(user: rawptr, buffer: [^]u8, size: int) {
	assert(size == TLS_RECORD_BYTES || size == TLS_BATCH_BYTES)
	source := cast(^TLS_Record_Source)user

	assert(tls_record_charged(source) >= size)
	source.held -= size
	tls_record_charge(source, tls_record_charged(source))
	tls_record_shelve(source, buffer, size)
}

// Gives a buffer back: a batch to the shard it came from, a record to the
// connection's unit, which goes back whole once every record is home. On
// the connection's task.
tls_record_shelve :: proc(source: ^TLS_Record_Source, buffer: [^]u8, size: int) {
	assert(buffer != nil)
	assert(source.worker >= 1)
	tls_record_gauge(source)

	if size == TLS_BATCH_BYTES {
		budget.block_give(tls_record_shard(source.pool, source.worker, size), buffer)
		return
	}

	assert(source.unit_held)
	assert(source.unit_home < TLS_UNIT_RECORDS)
	source.unit[source.unit_home] = buffer
	source.unit_home += 1

	if source.unit_home == TLS_UNIT_RECORDS && !source.settles {
		tls_record_unit_give(source)
	}
}

// Gives the unit back if every record of it is home: for a source that
// settles (TLS_Record_Source.settles), as the connection's resume ends.
tls_record_source_settle :: proc(source: ^TLS_Record_Source) {
	if source.unit_held && source.unit_home == TLS_UNIT_RECORDS {
		tls_record_unit_give(source)
	}
}

// Charges the source's scope for charged held bytes and the standing ones;
// true without a scope. Fewer bytes than charged always succeeds.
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

// The source behind records when they are a TLS_Record_Pool's
// (tls_record_source_init); nil for any other records.
tls_record_source :: proc(records: TLS_Records) -> ^TLS_Record_Source {
	if records.take != tls_record_take {
		return nil
	}

	return cast(^TLS_Record_Source)records.user
}

// Charges bytes more of records' scope for the connection's life, held or
// not (TLS_Record_Source.standing): false, and nothing charged, when the
// scope refuses. True for records that are not a pool's, which charge as
// they choose.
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

// Ends what tls_record_stand charged: the scope keeps only what is held.
tls_record_unstand :: proc(records: TLS_Records) {
	if source := tls_record_source(records); source != nil && source.standing > 0 {
		source.standing = 0
		tls_record_charge(source, tls_record_charged(source))
		tls_record_gauge(source)
	}
}

// A record buffer from records' pool charged to no scope
// (TLS_Record_Source.uncharged); nil when the pool has none. records must be
// a pool's (tls_record_source).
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

// Gives back a buffer of tls_record_take_uncharged, zeroed where it may hold
// plaintext.
tls_record_give_uncharged :: proc(records: TLS_Records, buffer: [^]u8, size: int) {
	source := tls_record_source(records)
	assert(source.uncharged >= size)
	source.uncharged -= size
	source.held -= size
	tls_record_shelve(source, buffer, size)
}

// A record buffer for a lazy staging the standing charge pays for: no charge
// is taken, nor given back by tls_record_give_standing. nil when records are
// no pool's, when the standing charge already pays for a held staging, or
// when the pool has none; the caller then takes as any buffer is taken.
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

// Gives back a buffer of tls_record_take_standing, zeroed where it may hold
// plaintext.
tls_record_give_standing :: proc(records: TLS_Records, buffer: [^]u8, size: int) {
	source := tls_record_source(records)
	assert(source.standing_held >= size)
	source.standing_held -= size
	source.held -= size
	tls_record_shelve(source, buffer, size)
}
