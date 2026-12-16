package budget

import "base:sanitizer"
import "core:mem"

// A bump allocator over blocks of a Block_Pool, for state that lives and dies
// together: a request's, a connection's. Allocation moves an offset; nothing
// is freed alone; arena_reset frees everything but the first block, which the
// arena keeps for the next use, and arena_destroy gives every block back.
//
// The arena charges per block, when it takes it, never per allocation:
// - with a scope, the scope, through one lease, refused at the scope's limit
//   (the block is then not taken, and the allocation fails);
// - without one, the pool's gauge, which already counts pool blocks, and
//   which counts a large block too.
// So the scope or the gauge sees the bytes the arena holds, at most one
// block more than its allocations use. A block is one of the pool's, or, for
// an allocation that does not fit one, a large block of its own from the
// pool's backing, freed at reset.
//
// limit_bytes, when set, caps the bytes the arena holds in blocks: a block
// that would pass it is refused with .Limit_Exceeded, as a scope's limit
// is, so a request arena never holds more than its server's request_bytes.
// Over a fixed pool (block_pool_init_fixed) a large block is one slot of the
// pool's large pool, and an empty pool is .Exhausted: the arena calls no
// allocator.
//
// Under the address sanitizer the bytes no allocation holds are poisoned, so
// a use after reset or rewind fails there as a use after free does.
//
// One thread uses an arena: the owner of its pool. Not safe to move while its
// allocator is in use.
Arena :: struct {
	pool:    ^Block_Pool,
	scope:   Scope,
	lease:   Lease,
	first:   ^Arena_Block,
	current: ^Arena_Block,
	// Bytes of current in use, from the start of the block.
	offset:  int,
	// The last allocation, so a resize of it grows in place.
	last:    rawptr,
	// The most bytes held in blocks; zero is no cap.
	limit_bytes: int,
	// The arena's refusals and allocation failures.
	stats:   Arena_Stats,
}

// What arena_guarded_allocator checks before each call: check(guard) false
// refuses an allocation and ignores a free. serial and user are the
// owner's, for check to tell one use of the arena from another (a request
// from the next), since an allocator kept past its use still points here.
Arena_Guard :: struct {
	arena:  ^Arena,
	check:  proc(guard: ^Arena_Guard) -> bool,
	user:   rawptr,
	serial: u64,
}

Arena_Stats :: struct {
	blocks, large_blocks: int,
	// Bytes held in blocks, charged to the scope or counted on the gauge.
	held_bytes:           u64,
	rejected:             u64,
	last_rejection:       Scope_Error,
}

// At the start of every block.
Arena_Block :: struct {
	next:  ^Arena_Block,
	bytes: int,
	large: bool,
}

ARENA_BLOCK_HEADER :: (size_of(Arena_Block) + BLOCK_ALIGNMENT - 1) &~ (BLOCK_ALIGNMENT - 1)

// A position of an arena to rewind to.
Arena_Mark :: struct {
	block:  ^Arena_Block,
	offset: int,
}

// scope may be zero: the arena is then unmanaged and counts on the pool's
// gauge. limit_bytes caps the bytes it holds (zero: none; negative is
// .Invalid_Config). Takes no block until the first allocation.
arena_init :: proc(
	arena: ^Arena,
	pool: ^Block_Pool,
	scope: Scope = {},
	limit_bytes: int = 0,
) -> Scope_Error {
	if arena == nil || pool == nil do return .Invalid_Handle
	if limit_bytes < 0 do return .Invalid_Config
	arena^ = { pool = pool, limit_bytes = limit_bytes }
	if !managed(scope) do return .None
	retained, error := retain_scope(scope)

	if error != .None do return error
	arena.scope = retained
	return .None
}

arena_destroy :: proc(arena: ^Arena) {
	if arena == nil || arena.pool == nil do return
	arena_release_after(arena, nil)
	release(&arena.lease)
	release_scope(&arena.scope)
	arena^ = {}
}

// Frees every allocation and every block but the first, which the arena
// keeps, still charged or counted, for its next use: a reset arena holds one
// block, or one large block, while it waits. arena_clear gives that back too.
arena_reset :: proc(arena: ^Arena) {
	if arena.first == nil do return
	arena_release_after(arena, arena.first)
	arena.current, arena.offset, arena.last = arena.first, ARENA_BLOCK_HEADER, nil
	arena_poison(arena.first, ARENA_BLOCK_HEADER)
}

// Frees every allocation and gives every block back, the first too, keeping
// the arena's pool and scope for its next use: an arena idle between uses
// holds no memory. The next allocation takes a block from the pool again.
arena_clear :: proc(arena: ^Arena) {
	arena_release_after(arena, nil)
}

// Clears the arena and hands its first block back to the caller instead of
// the pool, uncharged: the seed for its next use (arena_seed), which the
// caller holds whole, addressable, as block_take hands one out. nil, and
// the arena cleared, when its first block is a large one or it holds none.
arena_unseed :: proc(arena: ^Arena) -> [^]u8 {
	first := arena.first

	if first == nil || first.large {
		arena_clear(arena)
		return nil
	}

	arena_release_after(arena, first)
	bytes := first.bytes
	assert(bytes == arena.pool.block_bytes)
	arena.first, arena.current, arena.offset, arena.last = nil, nil, 0, nil
	arena.stats.blocks -= 1
	arena.stats.held_bytes -= u64(bytes)
	// Back on the gauge, off the scope, as a block given to the pool is.
	if managed(arena.scope) do gauge_add(arena.pool.gauge, i64(bytes))
	arena_uncharge(arena, bytes)
	storage := cast([^]u8)first
	sanitizer.address_unpoison(storage[:bytes])
	return storage
}

arena_mark :: proc(arena: ^Arena) -> Arena_Mark {
	return { arena.current, arena.offset }
}

// Frees what was allocated after mark, and the blocks taken for it. A mark
// taken before the first block was rewinds to an empty arena that keeps its
// first block.
arena_rewind :: proc(arena: ^Arena, mark: Arena_Mark) {
	if mark.block == nil {
		arena_reset(arena)
		return
	}

	arena_release_after(arena, mark.block)
	arena.current, arena.offset, arena.last = mark.block, mark.offset, nil
	arena_poison(mark.block, mark.offset)
}

// size bytes aligned to alignment, zeroed when zeroed. The Error says who
// refused: the scope (Scope_Error) or the backing (mem.Allocator_Error).
arena_alloc :: proc(
	arena: ^Arena,
	size: int,
	alignment: int = mem.DEFAULT_ALIGNMENT,
	zeroed := true,
) -> ([]u8, Error) {
	if size < 0 || alignment < 1 || !mem.is_power_of_two(uintptr(alignment)) {
		return nil, Allocator_Error.Invalid_Argument
	}

	if alignment > BLOCK_ALIGNMENT do return nil, Allocator_Error.Invalid_Argument
	if size == 0 do return nil, nil
	result := arena_bump(arena, size, alignment)

	if result == nil {
		if error := arena_grow(arena, size, alignment); error != nil do return nil, error
		result = arena_bump(arena, size, alignment)
		assert(result != nil)
	}

	arena.last = raw_data(result)
	if zeroed do mem.zero_slice(result)
	return result, nil
}

// The bytes from the current block, nil when they do not fit.
arena_bump :: proc(arena: ^Arena, size, alignment: int) -> []u8 {
	block := arena.current

	if block == nil do return nil
	start := (arena.offset + alignment - 1) &~ (alignment - 1)

	if start > block.bytes || size > block.bytes - start do return nil
	arena.offset = start + size
	result := (cast([^]u8)block)[start:][:size]

	sanitizer.address_unpoison(result)
	return result
}

// Takes a block that holds size and makes it current. current is always the
// arena's last block.
arena_grow :: proc(arena: ^Arena, size, alignment: int) -> Error {
	if size > max(int) - ARENA_BLOCK_HEADER - alignment do return Allocator_Error.Overflow
	block, error := arena_take_block(arena, ARENA_BLOCK_HEADER + size + alignment - 1)

	if error != nil do return error
	if arena.current == nil do arena.first = block
	else do arena.current.next = block
	arena.current, arena.offset = block, ARENA_BLOCK_HEADER
	return nil
}

arena_take_block :: proc(arena: ^Arena, need: int) -> (^Arena_Block, Error) {
	pool := arena.pool
	large := need > pool.block_bytes
	bytes := pool.block_bytes

	if large {
		if need > max(int) - (pool.block_bytes - 1) do return nil, Allocator_Error.Overflow
		bytes = (need + pool.block_bytes - 1) / pool.block_bytes * pool.block_bytes
	}

	if refused := arena_charge(arena, bytes); refused != .None do return nil, refused
	storage, error := arena_take_storage(arena, bytes, large)

	if error != nil {
		arena_uncharge(arena, bytes)
		// An empty fixed pool is memory_limit's share reached: a refusal, as
		// a scope's limit is, so the caller answers it as one.
		if error == Allocator_Error.Exhausted do arena_refused(arena, .Limit_Exceeded)
		return nil, error
	}

	return arena_block_begin(arena, storage, bytes, large), nil
}

// Charges a block of bytes before it is taken: refused past limit_bytes, or
// by the scope, each counted as a refusal.
arena_charge :: proc(arena: ^Arena, bytes: int) -> Scope_Error {
	if arena.limit_bytes > 0 && bytes > arena.limit_bytes - int(arena.stats.held_bytes) {
		arena_refused(arena, .Limit_Exceeded)
		return .Limit_Exceeded
	}

	if !managed(arena.scope) do return .None
	_, refused := extend(&arena.lease, arena.scope, u64(bytes), u64(bytes))

	if refused != .None do arena_refused(arena, refused)
	return refused
}

arena_block_begin :: proc(arena: ^Arena, storage: [^]u8, bytes: int, large: bool) -> ^Arena_Block {
	block := cast(^Arena_Block)storage
	block^ = { bytes = bytes, large = large }
	arena_poison(block, ARENA_BLOCK_HEADER)
	arena.stats.blocks += 1
	arena.stats.held_bytes += u64(bytes)
	return block
}

// Makes block, one the caller took from the arena's pool beforehand, the
// first block of an arena that holds none, charged as a block it took itself
// would be. A connection that takes it with its head buffers so never finds
// the pool empty once a head is read (plan 148, 4.4: a fixed pool's empty
// is backpressure before the head, not a 503 after). On a refusal (the cap,
// the scope) the block is the caller's still.
arena_seed :: proc(arena: ^Arena, block: [^]u8) -> Scope_Error {
	assert(arena.first == nil)
	assert(block != nil)
	bytes := arena.pool.block_bytes

	if refused := arena_charge(arena, bytes); refused != .None do return refused
	// Charged to the scope now: off the gauge while the arena holds it.
	if managed(arena.scope) do gauge_add(arena.pool.gauge, -i64(bytes))
	first := arena_block_begin(arena, block, bytes, false)
	arena.first, arena.current, arena.offset, arena.last = first, first, ARENA_BLOCK_HEADER, nil
	return .None
}

// bytes for a block: one of the pool's, or a large block, from the pool's
// large pool when it is fixed and from its backing otherwise. Counted on the
// gauge as arena_take_block describes.
arena_take_storage :: proc(arena: ^Arena, bytes: int, large: bool) -> ([^]u8, Error) {
	pool := arena.pool

	if !large || pool.fixed {
		from := pool

		if large {
			if pool.large == nil || bytes > pool.large.block_bytes {
				return nil, Allocator_Error.Exhausted
			}

			from = pool.large
		}

		storage, error := block_take(from)

		if error != nil do return nil, error
		// The slot past bytes is not the arena's: poisoned while it holds it.
		sanitizer.address_poison(storage[bytes:from.block_bytes])
		// Charged to the scope now: off the gauge while the arena holds it.
		if managed(arena.scope) do gauge_add(pool.gauge, -i64(bytes))
		if large do arena.stats.large_blocks += 1
		return storage, nil
	}

	grant, error := mem.alloc_bytes_non_zeroed(bytes, BLOCK_ALIGNMENT, pool.backing)

	if error != nil || len(grant) != bytes || raw_data(grant) == nil {
		if raw_data(grant) != nil do _ = mem.free_bytes(grant, pool.backing)
		if error == nil do error = .Out_Of_Memory
		return nil, error
	}

	if !managed(arena.scope) do gauge_add(pool.gauge, i64(bytes))
	arena.stats.large_blocks += 1
	return raw_data(grant), nil
}

arena_uncharge :: proc(arena: ^Arena, bytes: int) {
	if !managed(arena.scope) do return
	held := cost_of(arena.lease)
	refunded := replace(&arena.lease, { bytes = held.bytes - u64(bytes) })

	// A smaller charge is always admitted.
	assert(refunded == .None)
}

arena_refused :: proc(arena: ^Arena, error: Scope_Error) {
	if arena.stats.rejected < max(u64) do arena.stats.rejected += 1
	arena.stats.last_rejection = error
	if thread_refusals.count < max(u64) do thread_refusals.count += 1
	thread_refusals.last = error
}

// Gives back every block after keep (all of them when keep is nil).
arena_release_after :: proc(arena: ^Arena, keep: ^Arena_Block) {
	block: ^Arena_Block

	if keep == nil {
		block = arena.first
		arena.first, arena.current, arena.offset, arena.last = nil, nil, 0, nil
	} else {
		block = keep.next
		keep.next = nil
	}

	pool := arena.pool
	refund := 0

	for block != nil {
		next := block.next
		bytes := block.bytes

		if block.large && !pool.fixed {
			// To the backing whole.
			sanitizer.address_unpoison((cast([^]u8)block)[:bytes])
			_ = mem.free_bytes((cast([^]u8)block)[:bytes], pool.backing)
			if !managed(arena.scope) do gauge_add(pool.gauge, -i64(bytes))
			arena.stats.large_blocks -= 1
		} else {
			if managed(arena.scope) do gauge_add(pool.gauge, i64(bytes))
			// Spare in the pool, whose link sits in the header's place: what
			// the arena's allocations held stays poisoned, so a pointer kept
			// past the clear fails under the sanitizer.
			sanitizer.address_unpoison((cast([^]u8)block)[:ARENA_BLOCK_HEADER])
			arena_poison(block, ARENA_BLOCK_HEADER)
			if block.large {
				arena.stats.large_blocks -= 1
				block_give(pool.large, cast([^]u8)block)
			} else {
				block_give(pool, cast([^]u8)block)
			}
		}

		arena.stats.blocks -= 1
		arena.stats.held_bytes -= u64(bytes)
		refund += bytes
		block = next
	}

	if refund != 0 do arena_uncharge(arena, refund)
}

arena_allocator :: proc(arena: ^Arena) -> mem.Allocator {
	return { arena_allocator_proc, arena }
}

// Free releases nothing but the last allocation's bytes; Free_All is
// arena_reset. A resize of the last allocation grows or shrinks in place.
arena_allocator_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	arena := cast(^Arena)data

	switch mode {
	case .Alloc, .Alloc_Non_Zeroed:
		bytes, error := arena_alloc(arena, size, alignment, mode == .Alloc)

		return bytes, allocator_error(error)
	case .Free:
		if old_memory != nil && old_memory == arena.last do arena_pop(arena, old_memory)
		return nil, nil
	case .Free_All:
		arena_reset(arena)
		return nil, nil
	case .Resize, .Resize_Non_Zeroed:
		return arena_resize(arena, old_memory, old_size, size, alignment, mode == .Resize)
	case .Query_Features:
		if old_memory == nil do return nil, .Invalid_Argument
		(cast(^mem.Allocator_Mode_Set)old_memory)^ = {
			.Alloc,
			.Alloc_Non_Zeroed,
			.Free,
			.Free_All,
			.Resize,
			.Resize_Non_Zeroed,
			.Query_Features,
		}

		return nil, nil
	case .Query_Info:
		return nil, .Mode_Not_Implemented
	}

	return nil, .Mode_Not_Implemented
}

// Rolls the offset back to the start of the last allocation.
arena_pop :: proc(arena: ^Arena, memory: rawptr) {
	arena.offset = int(uintptr(memory) - uintptr(arena.current))
	arena.last = nil
	arena_poison(arena.current, arena.offset)
}

// Poisons block from offset to its end for the address sanitizer.
arena_poison :: proc(block: ^Arena_Block, offset: int) {
	sanitizer.address_poison((cast([^]u8)block)[offset:block.bytes])
}

// guard's arena's allocator behind guard (Arena_Guard): for storage handed
// to code whose lifetime the arena's owner does not control, such as a
// request handler. It is an arena allocator for every check
// (is_arena_allocator), so admit_chunk refuses its storage too. Free_All is
// refused: the arena holds its owner's storage too. An arena destroyed since
// (no pool) refuses every allocation.
arena_guarded_allocator :: proc(guard: ^Arena_Guard) -> mem.Allocator {
	assert(guard != nil)
	assert(guard.arena != nil)
	assert(guard.check != nil)
	return { arena_guarded_allocator_proc, guard }
}

arena_guarded_allocator_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	guard := cast(^Arena_Guard)data
	arena := guard.arena

	switch mode {
	case .Query_Info:
		return arena_allocator_proc(arena, mode, size, alignment, old_memory, old_size, location)
	case .Query_Features:
		result, error := arena_allocator_proc(
			arena,
			mode,
			size,
			alignment,
			old_memory,
			old_size,
			location,
		)
		// The arena's, less what the guard refuses.
		if set := (^mem.Allocator_Mode_Set)(old_memory); set != nil do set^ -= { .Free_All }
		return result, error
	case .Free_All:
		return nil, .Mode_Not_Implemented
	case .Free:
		if !guard.check(guard) || arena.pool == nil do return nil, nil
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		if !guard.check(guard) || arena.pool == nil do return nil, .Out_Of_Memory
	}

	return arena_allocator_proc(arena, mode, size, alignment, old_memory, old_size, location)
}

is_arena_allocator :: proc(allocator: mem.Allocator) -> bool {
	if allocator.data == nil do return false
	if allocator.procedure == arena_allocator_proc do return true
	return allocator.procedure == arena_guarded_allocator_proc
}

// The scope an arena allocator charges, and whether allocator is one. The
// zero Scope for an unmanaged arena.
arena_allocator_scope :: proc(allocator: mem.Allocator) -> (Scope, bool) {
	if !is_arena_allocator(allocator) do return {}, false
	return (cast(^Arena)allocator.data).scope, true
}

arena_resize :: proc(
	arena: ^Arena,
	old_memory: rawptr,
	old_size, size, alignment: int,
	zeroed: bool,
) -> ([]u8, mem.Allocator_Error) {
	if old_memory == nil {
		bytes, error := arena_alloc(arena, size, alignment, zeroed)

		return bytes, allocator_error(error)
	}

	if size == 0 {
		if old_memory == arena.last do arena_pop(arena, old_memory)
		return nil, nil
	}

	aligned := uintptr(old_memory) % uintptr(alignment) == 0

	if old_memory == arena.last && aligned {
		start := int(uintptr(old_memory) - uintptr(arena.current))

		if size <= arena.current.bytes - start {
			arena.offset = start + size
			grown := (cast([^]u8)old_memory)[:size]

			sanitizer.address_unpoison(grown)
			if size < old_size do arena_poison(arena.current, arena.offset)

			if zeroed && size > old_size do mem.zero_slice(grown[old_size:])
			return grown, nil
		}
	}

	bytes, error := arena_alloc(arena, size, alignment, false)

	if error != nil do return nil, allocator_error(error)
	kept := min(old_size, size)
	mem.copy(raw_data(bytes), old_memory, kept)
	if zeroed && size > kept do mem.zero_slice(bytes[kept:])
	return bytes, nil
}
