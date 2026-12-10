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
// the held bytes through lease. Do not move it while the connection runs.
TLS_Record_Source :: struct {
	pool:  ^TLS_Record_Pool,
	scope: budget.Scope,
	lease: budget.Lease,
	held:  int,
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

	if !tls_record_charge(source, source.held + size) {
		return nil
	}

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

		tls_record_charge(source, source.held)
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

	assert(source.held >= size)
	source.held -= size
	tls_record_charge(source, source.held)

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

// Charges the source's scope for held bytes; true without a scope. Fewer
// bytes than charged always succeeds.
tls_record_charge :: proc(source: ^TLS_Record_Source, held: int) -> bool {
	if !budget.managed(source.scope) {
		return true
	}

	if held == 0 {
		budget.release(&source.lease)
		return true
	}

	cost := budget.Cost {
		bytes = u64(held),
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
