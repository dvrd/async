package budget

import "base:sanitizer"
import "core:mem"

Arena :: struct {
	pool:    ^Block_Pool,
	scope:   Scope,
	lease:   Lease,
	first:   ^Arena_Block,
	current: ^Arena_Block,
	offset:  int,
	last:    rawptr,
	limit_bytes: int,
	tally:   ^Block_Tally,
	stats:   Arena_Stats,
}

Arena_Guard :: struct {
	arena:  ^Arena,
	check:  proc(guard: ^Arena_Guard) -> bool,
	user:   rawptr,
	serial: u64,
}

Arena_Stats :: struct {
	blocks, large_blocks: int,
	held_bytes:           u64,
	rejected:             u64,
	last_rejection:       Scope_Error,
}

Arena_Block :: struct {
	next:  ^Arena_Block,
	bytes: int,
	used:  int,
	large: bool,
}

ARENA_BLOCK_HEADER :: (size_of(Arena_Block) + BLOCK_ALIGNMENT - 1) &~ (BLOCK_ALIGNMENT - 1)

Arena_Mark :: struct {
	block:  ^Arena_Block,
	offset: int,
}

arena_init :: proc(
	arena: ^Arena,
	pool: ^Block_Pool,
	scope: Scope = {},
	limit_bytes: int = 0,
	tally: ^Block_Tally = nil,
) -> Scope_Error {
	if arena == nil || pool == nil do return .Invalid_Handle
	if limit_bytes < 0 do return .Invalid_Config
	arena^ = { pool = pool, limit_bytes = limit_bytes, tally = tally }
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

arena_reset :: proc(arena: ^Arena) {
	if arena.first == nil do return
	arena_release_after(arena, arena.first)
	arena.current, arena.offset, arena.last = arena.first, ARENA_BLOCK_HEADER, nil
	arena_poison(arena.first, ARENA_BLOCK_HEADER)
}

arena_clear :: proc(arena: ^Arena) {
	arena_release_after(arena, nil)
}

arena_note_used :: proc(arena: ^Arena) {
	if block := arena.current; block != nil {
		assert(arena.offset >= ARENA_BLOCK_HEADER && arena.offset <= block.bytes)
		block.used = max(block.used, arena.offset)
	}
}

arena_block_wipe :: proc(block: ^Arena_Block) {
	used := (cast([^]u8)block)[ARENA_BLOCK_HEADER:block.used]
	sanitizer.address_unpoison(used)
	mem.zero_slice(used)
	block.used = ARENA_BLOCK_HEADER
}

arena_block_holds :: proc(block: ^Arena_Block, memory: rawptr) -> bool {
	at, start := uintptr(memory), uintptr(block)

	return at >= start && at - start < uintptr(block.bytes)
}

arena_unseed :: proc(arena: ^Arena) -> [^]u8 {
	first := arena.first

	if first == nil || first.large {
		arena_clear(arena)
		return nil
	}

	arena_release_after(arena, first)
	arena_block_wipe(first)
	bytes := first.bytes
	assert(bytes == arena.pool.block_bytes)
	arena.first, arena.current, arena.offset, arena.last = nil, nil, 0, nil
	arena.stats.blocks -= 1
	arena.stats.held_bytes -= u64(bytes)
	block_tally_add(arena.tally, false, -1)
	if managed(arena.scope) do gauge_add(arena.pool.gauge, i64(bytes))
	arena_uncharge(arena, bytes)
	storage := cast([^]u8)first
	sanitizer.address_unpoison(storage[:bytes])
	return storage
}

arena_mark :: proc(arena: ^Arena) -> Arena_Mark {
	return { arena.current, arena.offset }
}

arena_rewind :: proc(arena: ^Arena, mark: Arena_Mark) {
	if mark.block == nil {
		arena_reset(arena)
		return
	}

	arena_release_after(arena, mark.block)
	arena.current, arena.offset, arena.last = mark.block, mark.offset, nil
	arena_poison(mark.block, mark.offset)
}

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

arena_room :: proc(arena: ^Arena, alignment: int = mem.DEFAULT_ALIGNMENT) -> int {
	if arena.current == nil do return 0
	start := (arena.offset + alignment - 1) &~ (alignment - 1)

	return max(arena.current.bytes - start, 0)
}

arena_alloc_rest :: proc(
	arena: ^Arena,
	least: int,
	alignment: int = mem.DEFAULT_ALIGNMENT,
	most: int = max(int),
) -> ([]u8, Error) {
	if least < 1 || most < least || alignment < 1 || alignment > BLOCK_ALIGNMENT {
		return nil, Allocator_Error.Invalid_Argument
	}

	if arena_room(arena, alignment) < least {
		if error := arena_grow(arena, least, alignment); error != nil do return nil, error
	}

	rest := arena_bump(arena, min(arena_room(arena, alignment), most), alignment)
	assert(len(rest) >= least)
	arena.last = raw_data(rest)

	return rest, nil
}

arena_trim :: proc(arena: ^Arena, memory: []u8, size: int) -> []u8 {
	assert(arena.last != nil && raw_data(memory) == arena.last, "only the last piece can shrink")
	assert(size >= 0 && size <= len(memory))
	kept, error := arena_resize(arena, raw_data(memory), len(memory), size, 1, false)
	assert(error == nil && len(kept) == size)

	return kept
}

Arena_Piece :: struct {
	next: ^Arena_Piece,
	data: []u8,
}

Arena_Pieces :: struct {
	piece:  ^Arena_Piece,
	offset: int,
}

ARENA_PIECE_LEAST :: 1024

arena_store :: proc(
	arena: ^Arena,
	data: []u8,
	header: int = size_of(Arena_Piece),
) -> (
	pieces: Arena_Pieces,
	error: Error,
) {
	assert(header >= size_of(Arena_Piece) && header % align_of(Arena_Piece) == 0)
	block_bytes := arena.pool.block_bytes
	room := block_bytes - ARENA_BLOCK_HEADER - header
	assert(room >= ARENA_PIECE_LEAST)
	mark, limit := arena_mark(arena), arena.limit_bytes
	left, link := data, &pieces.piece

	if limit > 0 do arena.limit_bytes += (len(data) / room + 1) * block_bytes

	for len(left) > 0 {
		least := len(left) if len(left) <= room else ARENA_PIECE_LEAST
		most := header + len(left)
		storage, failed := arena_alloc_rest(arena, header + least, align_of(Arena_Piece), most)

		if failed != nil {
			arena_rewind(arena, mark)
			arena.limit_bytes = limit
			return {}, failed
		}

		mem.zero_slice(storage[:header])
		piece := cast(^Arena_Piece)raw_data(storage)
		piece.data = storage[header:]
		left = left[copy(piece.data, left):]
		link^ = piece
		link = &piece.next
	}

	return pieces, nil
}

arena_pieces_part :: proc(pieces: Arena_Pieces) -> []u8 {
	if pieces.piece == nil do return nil
	return pieces.piece.data[pieces.offset:]
}

arena_pieces_left :: proc(pieces: Arena_Pieces, most: int) -> int {
	left := -pieces.offset

	for piece := pieces.piece; piece != nil && left < most; piece = piece.next {
		left += len(piece.data)
	}

	return min(left, most)
}

arena_pieces_skip :: proc(pieces: ^Arena_Pieces, octets: int) {
	assert(octets >= 0)
	pieces.offset += octets

	for pieces.piece != nil && pieces.offset >= len(pieces.piece.data) {
		pieces.offset -= len(pieces.piece.data)
		pieces.piece = pieces.piece.next
	}

	assert(pieces.piece != nil || pieces.offset == 0, "no more can be skipped than is left")
}

arena_pieces_parts :: proc(
	pieces: Arena_Pieces,
	parts: [][]u8,
	most: int = max(int),
) -> (
	count: int,
) {
	at, left := pieces, most

	for at.piece != nil && count < len(parts) && left > 0 {
		part := arena_pieces_part(at)
		parts[count] = part[:min(len(part), left)]
		left -= len(parts[count])
		at = { piece = at.piece.next }
		count += 1
	}

	return count
}

arena_pieces_read :: proc(pieces: ^Arena_Pieces, to: []u8) -> (n: int) {
	for n < len(to) && pieces.piece != nil {
		taken := copy(to[n:], arena_pieces_part(pieces^))
		arena_pieces_skip(pieces, taken)
		n += taken
	}

	return n
}

arena_grow :: proc(arena: ^Arena, size, alignment: int) -> Error {
	#assert(ARENA_BLOCK_HEADER % BLOCK_ALIGNMENT == 0)
	assert(alignment <= BLOCK_ALIGNMENT, "a new block starts aligned")
	if size > max(int) - ARENA_BLOCK_HEADER do return Allocator_Error.Overflow
	block, error := arena_take_block(arena, ARENA_BLOCK_HEADER + size)

	if error != nil do return error
	arena_note_used(arena)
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
		if error == Allocator_Error.Exhausted do arena_refused(arena, .Limit_Exceeded)
		return nil, error
	}

	return arena_block_begin(arena, storage, bytes, large), nil
}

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
	block^ = { bytes = bytes, used = ARENA_BLOCK_HEADER, large = large }
	arena_poison(block, ARENA_BLOCK_HEADER)
	arena.stats.blocks += 1
	arena.stats.held_bytes += u64(bytes)
	block_tally_add(arena.tally, large, 1)
	return block
}

arena_seed :: proc(arena: ^Arena, block: [^]u8) -> Scope_Error {
	assert(arena.first == nil)
	assert(block != nil)
	bytes := arena.pool.block_bytes

	if refused := arena_charge(arena, bytes); refused != .None do return refused
	if managed(arena.scope) do gauge_add(arena.pool.gauge, -i64(bytes))
	first := arena_block_begin(arena, block, bytes, false)
	arena.first, arena.current, arena.offset, arena.last = first, first, ARENA_BLOCK_HEADER, nil
	return .None
}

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

		if block_tally_refuses(arena.tally, from, large) {
			return nil, Allocator_Error.Exhausted
		}

		storage, error := block_take(from)

		if error != nil do return nil, error
		sanitizer.address_poison(storage[bytes:from.block_bytes])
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

	assert(refunded == .None)
}

arena_refused :: proc(arena: ^Arena, error: Scope_Error) {
	if arena.stats.rejected < max(u64) do arena.stats.rejected += 1
	arena.stats.last_rejection = error
	if thread_refusals.count < max(u64) do thread_refusals.count += 1
	thread_refusals.last = error
}

arena_release_after :: proc(arena: ^Arena, keep: ^Arena_Block) {
	arena_note_used(arena)
	given: ^Arena_Block

	if keep == nil {
		given = arena.first
		arena.first, arena.current, arena.offset, arena.last = nil, nil, 0, nil
	} else {
		given = keep.next
		keep.next = nil
	}

	arena_give(arena, given)
}

arena_release_before :: proc(arena: ^Arena, memory: rawptr) {
	prior: ^Arena_Block
	keep := arena.first

	for !arena_block_holds(keep, memory) {
		prior, keep = keep, keep.next
		assert(keep != nil, "only memory of the arena can keep a block")
	}

	if prior == nil do return
	given := arena.first
	prior.next = nil
	arena.first = keep
	arena_give(arena, given)
}

arena_give :: proc(arena: ^Arena, given: ^Arena_Block) {
	block, pool := given, arena.pool
	refund := 0

	for block != nil {
		next := block.next
		bytes := block.bytes
		arena_block_wipe(block)
		block_tally_add(arena.tally, block.large, -1)

		if block.large && !pool.fixed {
			sanitizer.address_unpoison((cast([^]u8)block)[:bytes])
			_ = mem.free_bytes((cast([^]u8)block)[:bytes], pool.backing)
			if !managed(arena.scope) do gauge_add(pool.gauge, -i64(bytes))
			arena.stats.large_blocks -= 1
		} else {
			if managed(arena.scope) do gauge_add(pool.gauge, i64(bytes))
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

arena_pop :: proc(arena: ^Arena, memory: rawptr) {
	arena_note_used(arena)
	arena.offset = int(uintptr(memory) - uintptr(arena.current))
	arena.last = nil
	arena_poison(arena.current, arena.offset)
}

arena_poison :: proc(block: ^Arena_Block, offset: int) {
	sanitizer.address_poison((cast([^]u8)block)[offset:block.bytes])
}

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

arena_allocator_scope :: proc(allocator: mem.Allocator) -> (Scope, bool) {
	if !is_arena_allocator(allocator) do return {}, false
	arena := cast(^Arena)allocator.data

	if allocator.procedure == arena_guarded_allocator_proc {
		arena = (cast(^Arena_Guard)allocator.data).arena
	}

	return arena.scope, true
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
			arena_note_used(arena)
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
