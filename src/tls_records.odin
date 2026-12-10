package async

// The record buffers of a server's TLS connections (tls_api.Server_Async_Records).
// A connection holds one only while a record uses it; one given back joins
// its worker's spares, and the next take on that worker reuses it without the
// allocator or a 16 KiB fill. A worker's tasks stay on its thread, so its
// spares need no lock.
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
// The most record buffers one worker keeps spare, about 520 KiB: the ones a
// burst gives back past it are freed.
TLS_SPARE_RECORDS :: 32

// One worker's spares, on cache lines of its own.
TLS_Record_Spares :: struct #align (64) {
	buffers: [TLS_SPARE_RECORDS][^]u8,
	count:   int,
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
// held buffers through lease. Do not move it while the connection runs.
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
		for buffer in spares.buffers[:spares.count] {
			tls_record_free(pool, buffer)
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

tls_record_take :: proc(user: rawptr) -> [^]u8 {
	source := cast(^TLS_Record_Source)user

	if !tls_record_charge(source, source.held + 1) {
		return nil
	}

	pool := source.pool
	spares := tls_record_spares(pool)

	if spares != nil && spares.count > 0 {
		spares.count -= 1
		buffer := spares.buffers[spares.count]
		spares.buffers[spares.count] = nil
		source.held += 1
		return buffer
	}

	grant, error := mem.alloc_bytes_non_zeroed(
		TLS_RECORD_BYTES,
		16,
		runtime.heap_allocator(),
	)

	if error != nil || len(grant) != TLS_RECORD_BYTES {
		if raw_data(grant) != nil {
			runtime.mem_free_bytes(grant, runtime.heap_allocator())
		}

		tls_record_charge(source, source.held)
		return nil
	}

	load_gauge_add(pool.gauge, TLS_RECORD_BYTES)
	source.held += 1
	return raw_data(grant)
}

// The connection zeroed what of buffer may hold plaintext.
tls_record_give :: proc(user: rawptr, buffer: [^]u8) {
	source := cast(^TLS_Record_Source)user

	assert(source.held > 0)
	source.held -= 1
	tls_record_charge(source, source.held)
	spares := tls_record_spares(source.pool)

	if spares != nil && spares.count < len(spares.buffers) {
		spares.buffers[spares.count] = buffer
		spares.count += 1
		return
	}

	tls_record_free(source.pool, buffer)
}

tls_record_free :: proc(pool: ^TLS_Record_Pool, buffer: [^]u8) {
	runtime.mem_free_bytes(buffer[:TLS_RECORD_BYTES], runtime.heap_allocator())
	load_gauge_add(pool.gauge, -TLS_RECORD_BYTES)
}

// Charges the source's scope for held buffers; true without a scope. Fewer
// buffers than charged always succeeds.
tls_record_charge :: proc(source: ^TLS_Record_Source, held: int) -> bool {
	if !budget.managed(source.scope) {
		return true
	}

	if held == 0 {
		budget.release(&source.lease)
		return true
	}

	cost := budget.Cost {
		bytes = u64(held * TLS_RECORD_BYTES),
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
