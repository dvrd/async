package async

// A per-server count of bytes no budget scope charges: TLS, Stream staging,
// an unmanaged HTTP/2 connection and HTTP/3. mem.free does not pass the size,
// so each block carries its size in a header placed immediately before the
// pointer the caller sees. Free is then one subtraction and one backing free.
// A linked list of allocations would be the budget Binding's find_header walk,
// which stays per connection and is not used here.
//
// The header records the backing allocator. A Load_Source's backing may change
// after a block was allocated (a connection's stream and its HTTP/2 facade can
// use different allocators); free follows the header, not the source.
// The requested size is what the gauge counts, not the alignment padding.

import "core:mem"
import "core:sync"
import "budget"
import rt "runtime"

// Shards of a Load_Gauge: one per worker up to this many, each on a cache
// line of its own.
LOAD_GAUGE_SHARDS :: 16

// Bytes held, the sum of the shards (load_gauge_bytes). A thread adds and
// subtracts atomically on the shard of the worker it runs: every allocation
// of every connection counts here, and on one counter the workers spent much
// of their time handing its cache line around. A block freed on another
// worker than its allocation's leaves one shard high and the other low, and
// the sum exact. Do not move it while a source or a header still points at
// it.
Load_Gauge :: struct {
	shards: [LOAD_GAUGE_SHARDS]Load_Gauge_Shard,
}

Load_Gauge_Shard :: struct #align (64) {
	bytes: i64,
}

// One counting allocator. Do not move it while an allocator's data points at
// it. gauge is the server's counter; backing allocates the real blocks.
Load_Source :: struct {
	gauge:   ^Load_Gauge,
	backing: mem.Allocator,
}

Load_Header :: struct {
	base:      rawptr,
	size:      int,
	alignment: int,
	gauge:     ^Load_Gauge,
	backing:   mem.Allocator,
}

load_allocator :: proc(source: ^Load_Source) -> mem.Allocator {
	return { procedure = load_allocator_proc, data = source }
}

load_gauge_add :: proc(gauge: ^Load_Gauge, n: i64) {
	if gauge != nil && n != 0 {
		shard := &gauge.shards[rt.current_worker() % LOAD_GAUGE_SHARDS]
		sync.atomic_add(&shard.bytes, n)
	}
}

// The bytes the gauge holds, approximately. The shards are read one at a
// time, so a block freed on another worker while they are read may be
// counted on one shard and not yet taken off the other, or the reverse: the
// sum may be off by the blocks moving meanwhile, and is never below zero.
// Admission (server_load_reached) judges it again on every connection it
// takes, so a sum off for one read only moves one decision by those blocks.
load_gauge_bytes :: proc(gauge: ^Load_Gauge) -> i64 {
	n: i64

	for &shard in gauge.shards {
		n += sync.atomic_load(&shard.bytes)
	}

	return max(n, 0)
}

load_header :: proc(user: rawptr) -> ^Load_Header {
	return cast(^Load_Header)(uintptr(user) - size_of(Load_Header))
}

// total is the backing allocation: the header, the caller's bytes and enough
// padding to align the pointer the caller sees (and, with it, the header).
load_span :: proc(size, alignment: int) -> (total, user_align: int, ok: bool) {
	if size < 0 || alignment < 1 || !mem.is_power_of_two(uintptr(alignment)) {
		return 0, 0, false
	}

	user_align = max(alignment, align_of(Load_Header))
	overhead := size_of(Load_Header) + user_align - 1

	if size > max(int) - overhead {
		return 0, user_align, false
	}

	return size + overhead, user_align, true
}

load_alloc :: proc(
	source: ^Load_Source,
	size,
	alignment: int,
	zeroed: bool,
) -> ([]u8, mem.Allocator_Error) {
	if source == nil || source.backing.procedure == nil {
		return nil, .Invalid_Argument
	}

	if size == 0 {
		return nil, nil
	}

	total, user_align, ok := load_span(size, alignment)

	if !ok {
		return nil, .Invalid_Argument if size < 0 ||
			alignment < 1 ||
			!mem.is_power_of_two(uintptr(alignment)) else .Out_Of_Memory
	}

	storage: []u8
	allocation: mem.Allocator_Error
	if zeroed {
		storage, allocation = mem.alloc_bytes(total, align_of(Load_Header), source.backing)
	} else {
		storage, allocation = mem.alloc_bytes_non_zeroed(
			total,
			align_of(Load_Header),
			source.backing,
		)
		if allocation == .Mode_Not_Implemented {
			storage, allocation = mem.alloc_bytes(total, align_of(Load_Header), source.backing)
		}
	}

	base := raw_data(storage)

	if allocation != nil || base == nil || len(storage) < total {
		if base != nil {
			mem.free(base, source.backing)
		}

		return nil, .Out_Of_Memory if allocation == nil else allocation
	}

	user := mem.align_forward(rawptr(uintptr(base) + size_of(Load_Header)), uintptr(user_align))
	header := load_header(user)
	header^ = {
		base      = base,
		size      = size,
		alignment = alignment,
		gauge     = source.gauge,
		backing   = source.backing,
	}

	// A zeroed request came zeroed from the backing (.Alloc).
	result := ([^]u8)(user)[:size]
	load_gauge_add(source.gauge, i64(size))

	return result, nil
}

load_free :: proc(user: rawptr) -> mem.Allocator_Error {
	if user == nil {
		return nil
	}

	header := load_header(user)
	size := header.size
	gauge := header.gauge
	base := header.base
	backing := header.backing
	load_gauge_add(gauge, -i64(size))
	if error := mem.free(base, backing); error != nil {
		// A backing free that fails does not take the block. Put the bytes back.
		load_gauge_add(gauge, i64(size))
		return error
	}

	return nil
}

load_resize :: proc(
	source: ^Load_Source,
	old_memory: rawptr,
	old_size,
	size,
	alignment: int,
	zeroed: bool,
) -> ([]u8, mem.Allocator_Error) {
	if old_memory == nil {
		if old_size != 0 {
			return nil, .Invalid_Argument
		}

		return load_alloc(source, size, alignment, zeroed)
	}

	if size == 0 {
		return nil, load_free(old_memory)
	}

	if alignment < 1 || !mem.is_power_of_two(uintptr(alignment)) {
		return nil, .Invalid_Argument
	}

	header := load_header(old_memory)

	if old_size != 0 && old_size != header.size {
		return nil, .Invalid_Argument
	}

	if size == header.size && uintptr(old_memory) % uintptr(alignment) == 0 {
		return ([^]u8)(old_memory)[:size], nil
	}

	grown, error := load_alloc(source, size, alignment, zeroed)

	if error != nil {
		return nil, error
	}

	kept := min(header.size, size)
	mem.copy(raw_data(grown), old_memory, kept)
	if error = load_free(old_memory); error != nil {
		_ = load_free(raw_data(grown))
		return nil, error
	}

	return grown, nil
}

load_allocator_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	_ = loc
	source := cast(^Load_Source)data

	switch mode {
	case .Query_Features:
		if old_memory == nil {
			return nil, .Invalid_Argument
		}

		(cast(^mem.Allocator_Mode_Set)old_memory)^ = {
			.Alloc,
			.Alloc_Non_Zeroed,
			.Free,
			.Resize,
			.Resize_Non_Zeroed,
			.Query_Features,
			.Query_Info,
		}

		return nil, nil
	case .Query_Info:
		if old_memory == nil {
			return nil, .Invalid_Argument
		}

		info := cast(^mem.Allocator_Query_Info)old_memory

		if info.pointer == nil {
			return nil, .Invalid_Pointer
		}

		header := load_header(info.pointer)
		info.size = header.size
		info.alignment = header.alignment
		return nil, nil
	case .Free_All:
		return nil, .Mode_Not_Implemented
	case .Free:
		return nil, load_free(old_memory)
	case .Alloc:
		return load_alloc(source, size, alignment, true)
	case .Alloc_Non_Zeroed:
		return load_alloc(source, size, alignment, false)
	case .Resize:
		return load_resize(source, old_memory, old_size, size, alignment, true)
	case .Resize_Non_Zeroed:
		return load_resize(source, old_memory, old_size, size, alignment, false)
	}

	return nil, .Mode_Not_Implemented
}

// A request's first arena block, and the size of every block of the request
// pools. Measured per request (plan 138, A.1): HTTP/1.1 holds its header
// table (175 B for curl's 6 fields; about 700 B for a browser's 20) and its
// path; HTTP/2 about 1.6 KiB of records, fields and exchange slots; HTTP/3
// about 1.7 KiB once its response field array is sized to the fields sent.
// A page holds all of them with room for a small response body, and at 100k
// idle-between-requests connections it is 400 MiB only while each holds a
// request; a request that needs more spills into further blocks.
REQUEST_BLOCK_BYTES :: 4096

// A server's request pools (plan 148): request.block, the
// REQUEST_BLOCK_BYTES blocks of the HTTP/1.1 head buffers and request arenas,
// request.large, one request_bytes slot for each arena block larger than a
// block, and h1.buffer, one slot for each HTTP/1.1 buffer that outgrew its
// start region (H1_Server_Config.buffers). Each is a fixed pool over the
// server's region, sharded: blocks.pools[w - 1], large.pools[w - 1] and
// buffers.pools[w - 1] are worker w's, and an overflow serves whichever
// worker ran out. Nothing is allocated for a block; an empty pool is
// .Exhausted.
//
// The region's bytes are resident from startup (budget.region_reserve
// prefaults them), so the gauge counts them all from init to destroy
// (counted), on shard 0: the memory a host sees. An arena or a buffer that
// charges a scope takes what it holds off its worker's shard meanwhile.
Block_Pools :: struct {
	blocks:    budget.Sharded_Pool,
	large:     budget.Sharded_Pool,
	buffers:   budget.Sharded_Pool,
	storage:   []budget.Block_Pool,
	allocator: mem.Allocator,
	gauge:     ^Load_Gauge,
	counted:   i64,
}

// The region's slices of the request pools (block_pools must not outlive
// it): large of request_bytes slots, buffers of buffer_bytes slots.
Block_Pools_Regions :: struct {
	blocks, large, buffers:      []u8,
	request_bytes, buffer_bytes: int,
}

// storage, for the workers' pools, comes from allocator.
block_pools_init :: proc(
	p: ^Block_Pools,
	gauge: ^Load_Gauge,
	workers: int,
	regions: Block_Pools_Regions,
	allocator: mem.Allocator,
) -> budget.Error {
	assert(workers > 0)
	assert(regions.request_bytes >= REQUEST_BLOCK_BYTES)
	assert(regions.buffer_bytes >= H1_OUT_BYTES)
	storage := make([]budget.Block_Pool, 3 * workers, allocator) or_return
	p^ = { storage = storage, allocator = allocator, gauge = gauge }
	initialized := budget.sharded_pool_init(
		&p.blocks,
		regions.blocks,
		REQUEST_BLOCK_BYTES,
		storage[:workers],
	)

	if initialized == .None {
		initialized = budget.sharded_pool_init(
			&p.large,
			regions.large,
			regions.request_bytes,
			storage[workers:][:workers],
		)
	}

	if initialized == .None {
		initialized = budget.sharded_pool_init(
			&p.buffers,
			regions.buffers,
			regions.buffer_bytes,
			storage[2 * workers:],
		)
	}

	if initialized != .None {
		delete(storage, allocator)
		p^ = {}
		return initialized
	}

	for &pool, index in p.blocks.pools {
		shard := &gauge.shards[(index + 1) % LOAD_GAUGE_SHARDS].bytes
		pool.gauge = shard
		pool.large = &p.large.pools[index]
		p.large.pools[index].gauge = shard
		p.buffers.pools[index].gauge = shard
	}

	p.counted = i64(len(regions.blocks) + len(regions.large) + len(regions.buffers))
	sync.atomic_add(&gauge.shards[0].bytes, p.counted)
	return nil
}

// Destroys the pools; the region stays its owner's. No block may be out.
block_pools_destroy :: proc(p: ^Block_Pools) {
	if p.storage == nil {
		return
	}

	budget.sharded_pool_destroy(&p.blocks)
	budget.sharded_pool_destroy(&p.large)
	budget.sharded_pool_destroy(&p.buffers)
	sync.atomic_sub(&p.gauge.shards[0].bytes, p.counted)
	delete(p.storage, p.allocator)
	p^ = {}
}

// The calling worker's request.block pool; nil on a thread that is no
// worker. Its large is the worker's request.large pool.
block_pools_current :: proc(p: ^Block_Pools) -> ^budget.Block_Pool {
	worker := int(rt.current_worker())

	if worker < 1 || worker > len(p.blocks.pools) {
		return nil
	}

	return &p.blocks.pools[worker - 1]
}

// The calling worker's h1.buffer pool; nil on a thread that is no worker.
block_pools_buffers :: proc(p: ^Block_Pools) -> ^budget.Block_Pool {
	worker := int(rt.current_worker())

	if worker < 1 || worker > len(p.buffers.pools) {
		return nil
	}

	return &p.buffers.pools[worker - 1]
}
