package async

// The record buffers of a server's TLS connections (tls_api.Server_Async_Records)
// and the plaintext of their Streams' writes (stream_tls_outgoing_take). A
// connection holds one only while a record or a write uses it; one given back
// joins its worker's spares, and the next take on that worker reuses it
// without the allocator or a fill. A worker's tasks stay on its thread, so
// its spares need no lock. There are two sizes: one record
// (TLS_RECORD_BYTES) and a batch of them (TLS_BATCH_BYTES).
//
// Every buffer, held or spare, counts on the server's load gauge: the process
// holds it. One a connection holds is also charged to the budget scope of the
// connection's allocator, when that is a budget allocator, as an allocation
// from it would be; a refused charge refuses the take as a failed allocation
// would.

import "base:runtime"
import "core:mem"
import "budget"
import rt "runtime"
import tls_api "tls"

TLS_RECORD_BYTES :: tls_api.SERVER_ASYNC_RECORD_BYTES
TLS_BATCH_BYTES :: tls_api.SERVER_ASYNC_BATCH_BYTES
// A batch's records, and the plaintext one record carries.
TLS_BATCH_RECORDS :: tls_api.SERVER_ASYNC_BATCH_RECORDS
TLS_MAX_PLAINTEXT :: tls_api.MAX_PLAINTEXT_SIZE
// The most buffers of each size one worker keeps spare, about 520 KiB each:
// the ones a burst gives back past it are freed.
TLS_SPARE_RECORDS :: 32
TLS_SPARE_BATCHES :: 8

// One worker's spares, on cache lines of its own.
TLS_Record_Spares :: struct #align (64) {
	records:      [TLS_SPARE_RECORDS][^]u8,
	batches:      [TLS_SPARE_BATCHES][^]u8,
	record_count: int,
	batch_count:  int,
}

// A server's: spares[w - 1] is worker w's. A thread that is no worker of the
// runtime frees what it gives back.
TLS_Record_Pool :: struct {
	gauge:     ^Load_Gauge,
	spares:    []TLS_Record_Spares,
	allocator: mem.Allocator,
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
// (tls_record_take_uncharged). The gauge counts both, as every buffer.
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
}

tls_record_pool_init :: proc(
	pool: ^TLS_Record_Pool,
	gauge: ^Load_Gauge,
	workers: int,
	allocator: mem.Allocator,
) -> mem.Allocator_Error {
	spares, error := make([]TLS_Record_Spares, workers, allocator)

	if error != nil {
		return error
	}

	pool^ = { gauge = gauge, spares = spares, allocator = allocator }
	return nil
}

// Frees the spares. No connection may hold a buffer of the pool.
tls_record_pool_destroy :: proc(pool: ^TLS_Record_Pool) {
	for &spares in pool.spares {
		for buffer in spares.records[:spares.record_count] {
			tls_record_free(pool, buffer, TLS_RECORD_BYTES)
		}

		for buffer in spares.batches[:spares.batch_count] {
			tls_record_free(pool, buffer, TLS_BATCH_BYTES)
		}
	}

	delete(pool.spares, pool.allocator)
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
	return { take = tls_record_take, give = tls_record_give, user = source }
}

tls_record_spares :: proc(pool: ^TLS_Record_Pool) -> ^TLS_Record_Spares {
	worker := int(rt.current_worker())

	if worker < 1 || worker > len(pool.spares) {
		return nil
	}

	return &pool.spares[worker - 1]
}

// A worker's spares of size octets and their count.
tls_record_shelf :: proc(spares: ^TLS_Record_Spares, size: int) -> ([][^]u8, ^int) {
	if size == TLS_RECORD_BYTES {
		return spares.records[:], &spares.record_count
	}

	return spares.batches[:], &spares.batch_count
}

// A buffer of size octets, TLS_RECORD_BYTES or TLS_BATCH_BYTES; nil when the
// connection's scope refuses it or the heap has none.
tls_record_take :: proc(user: rawptr, size: int) -> [^]u8 {
	assert(size == TLS_RECORD_BYTES || size == TLS_BATCH_BYTES)
	source := cast(^TLS_Record_Source)user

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

// A buffer of size octets from the pool, counted on the gauge and held by
// source, charged to nothing; nil when the heap has none.
tls_record_grant :: proc(source: ^TLS_Record_Source, size: int) -> [^]u8 {
	pool := source.pool

	if spares := tls_record_spares(pool); spares != nil {
		shelf, count := tls_record_shelf(spares, size)

		if count^ > 0 {
			count^ -= 1
			buffer := shelf[count^]
			shelf[count^] = nil
			source.held += size
			return buffer
		}
	}

	grant, error := mem.alloc_bytes_non_zeroed(size, 16, runtime.heap_allocator())

	if error != nil || len(grant) != size {
		if raw_data(grant) != nil {
			runtime.mem_free_bytes(grant, runtime.heap_allocator())
		}

		return nil
	}

	load_gauge_add(pool.gauge, i64(size))
	source.held += size
	return raw_data(grant)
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

// Puts a buffer given back on its worker's spares, or frees it past them.
tls_record_shelve :: proc(source: ^TLS_Record_Source, buffer: [^]u8, size: int) {
	if spares := tls_record_spares(source.pool); spares != nil {
		shelf, count := tls_record_shelf(spares, size)

		if count^ < len(shelf) {
			shelf[count^] = buffer
			count^ += 1
			return
		}
	}

	tls_record_free(source.pool, buffer, size)
}

tls_record_free :: proc(pool: ^TLS_Record_Pool, buffer: [^]u8, size: int) {
	runtime.mem_free_bytes(buffer[:size], runtime.heap_allocator())
	load_gauge_add(pool.gauge, -i64(size))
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

	return true
}

// Ends what tls_record_stand charged: the scope keeps only what is held.
tls_record_unstand :: proc(records: TLS_Records) {
	if source := tls_record_source(records); source != nil && source.standing > 0 {
		source.standing = 0
		tls_record_charge(source, tls_record_charged(source))
	}
}

// A record buffer from records' pool charged to no scope
// (TLS_Record_Source.uncharged); nil when the heap has none. records must be
// a pool's (tls_record_source).
tls_record_take_uncharged :: proc(records: TLS_Records, size: int) -> [^]u8 {
	assert(size == TLS_RECORD_BYTES || size == TLS_BATCH_BYTES)
	source := tls_record_source(records)
	buffer := tls_record_grant(source, size)

	if buffer != nil {
		source.uncharged += size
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
// when the heap has none; the caller then takes as any buffer is taken.
tls_record_take_standing :: proc(records: TLS_Records, size: int) -> [^]u8 {
	source := tls_record_source(records)

	if source == nil || source.standing_held + size > source.standing {
		return nil
	}

	buffer := tls_record_grant(source, size)

	if buffer != nil {
		source.standing_held += size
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
