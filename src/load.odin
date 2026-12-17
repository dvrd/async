package async

import "core:mem"
import "core:sync"
import "budget"
import http2 "http/v2"
import rt "runtime"

LOAD_GAUGE_SHARDS :: 16

Load_Gauge :: struct {
	shards: [LOAD_GAUGE_SHARDS]Load_Gauge_Shard,
}

Load_Gauge_Shard :: struct #align (64) {
	bytes: i64,
}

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

REQUEST_BLOCK_BYTES :: 4096

Block_Pools :: struct {
	blocks:    budget.Sharded_Pool,
	large:     budget.Sharded_Pool,
	buffers:   budget.Sharded_Pool,
	pairs:     budget.Sharded_Pool,
	h2_buffers: budget.Sharded_Pool,
	h2_extensions: budget.Sharded_Pool,
	storage:   []budget.Block_Pool,
	allocator: mem.Allocator,
	gauge:     ^Load_Gauge,
	counted:   i64,
}

Block_Pools_Regions :: struct {
	blocks, large, buffers, pairs: []u8,
	h2_buffers:                    []u8,
	h2_extensions:                 []u8,
	request_bytes, buffer_bytes:   int,
	h2_buffer_bytes:               int,
}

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
	storage := make([]budget.Block_Pool, 6 * workers, allocator) or_return
	p^ = { storage = storage, allocator = allocator, gauge = gauge }
	initialized := budget.sharded_pool_init(
		&p.blocks,
		regions.blocks,
		REQUEST_BLOCK_BYTES,
		storage[:workers],
		len(regions.blocks) / REQUEST_BLOCK_BYTES,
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
			storage[2 * workers:][:workers],
		)
	}

	if initialized == .None {
		initialized = budget.sharded_pool_init(
			&p.pairs,
			regions.pairs,
			http2.LIFETIME_PAIR_BYTES,
			storage[3 * workers:][:workers],
			len(regions.pairs) / http2.LIFETIME_PAIR_BYTES,
		)
	}

	if initialized == .None && len(regions.h2_buffers) > 0 {
		initialized = budget.sharded_pool_init(
			&p.h2_buffers,
			regions.h2_buffers,
			regions.h2_buffer_bytes,
			storage[4 * workers:][:workers],
			len(regions.h2_buffers) / regions.h2_buffer_bytes,
		)
	}

	if initialized == .None && len(regions.h2_extensions) > 0 {
		initialized = budget.sharded_pool_init(
			&p.h2_extensions,
			regions.h2_extensions,
			SERVER_H2_EXTENSION_BYTES,
			storage[5 * workers:],
			len(regions.h2_extensions) / SERVER_H2_EXTENSION_BYTES,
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
		p.pairs.pools[index].gauge = shard
		if p.h2_buffers.pools != nil do p.h2_buffers.pools[index].gauge = shard
		if p.h2_extensions.pools != nil do p.h2_extensions.pools[index].gauge = shard
	}

	p.counted = i64(len(regions.blocks) + len(regions.large) + len(regions.buffers))
	p.counted += i64(len(regions.pairs) + len(regions.h2_buffers) + len(regions.h2_extensions))
	sync.atomic_add(&gauge.shards[0].bytes, p.counted)
	return nil
}

block_pools_destroy :: proc(p: ^Block_Pools) {
	if p.storage == nil {
		return
	}

	budget.sharded_pool_destroy(&p.blocks)
	budget.sharded_pool_destroy(&p.large)
	budget.sharded_pool_destroy(&p.buffers)
	budget.sharded_pool_destroy(&p.pairs)
	if p.h2_buffers.pools != nil do budget.sharded_pool_destroy(&p.h2_buffers)
	if p.h2_extensions.pools != nil do budget.sharded_pool_destroy(&p.h2_extensions)
	sync.atomic_sub(&p.gauge.shards[0].bytes, p.counted)
	delete(p.storage, p.allocator)
	p^ = {}
}

block_pools_current :: proc(p: ^Block_Pools) -> ^budget.Block_Pool {
	worker := int(rt.current_worker())

	if worker < 1 || worker > len(p.blocks.pools) {
		return nil
	}

	return &p.blocks.pools[worker - 1]
}

block_pools_pairs :: proc(p: ^Block_Pools) -> ^budget.Block_Pool {
	worker := int(rt.current_worker())

	if worker < 1 || worker > len(p.pairs.pools) {
		return nil
	}

	return &p.pairs.pools[worker - 1]
}

block_pools_h2_buffers :: proc(p: ^Block_Pools) -> ^budget.Block_Pool {
	worker := int(rt.current_worker())

	if worker < 1 || worker > len(p.h2_buffers.pools) {
		return nil
	}

	return &p.h2_buffers.pools[worker - 1]
}

block_pools_h2_extensions :: proc(p: ^Block_Pools) -> ^budget.Block_Pool {
	worker := int(rt.current_worker())

	if worker < 1 || worker > len(p.h2_extensions.pools) {
		return nil
	}

	return &p.h2_extensions.pools[worker - 1]
}

block_pools_buffers :: proc(p: ^Block_Pools) -> ^budget.Block_Pool {
	worker := int(rt.current_worker())

	if worker < 1 || worker > len(p.buffers.pools) {
		return nil
	}

	return &p.buffers.pools[worker - 1]
}
