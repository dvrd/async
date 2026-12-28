package async

import "budget"
import "core:time"

EXCHANGE_STORE_RETRY :: 100 * time.Millisecond
EXCHANGE_STORE_NEIGHBOR_BLOCKS :: 3

Exchange_Store :: struct {
	arena:          budget.Arena,
	oldest, newest: ^Exchange_Piece,
	unsent:         budget.Arena_Pieces,
	waits, held:    int,
	most:           int,
	chunks:         int,
	room, refused:  bool,
	ended:          bool,
	owner:          rawptr,
}

Exchange_Piece :: struct {
	using piece: budget.Arena_Piece,
	store:       ^Exchange_Store,
	frames:      i32,
	ends_chunk:  bool,
}

exchange_store_make :: proc(
	exchange: ^Exchange_Body,
	request: ^budget.Arena,
	owner: rawptr = nil,
) -> (
	^Exchange_Store,
	budget.Error,
) {
	mark := budget.arena_mark(request)

	if request.limit_bytes > 0 {
		request.limit_bytes += request.pool.block_bytes
	}

	store, failed := new(Exchange_Store, budget.arena_allocator(request))
	error := budget.Error(failed)

	if failed == nil {
		store.owner = owner
		error = exchange_store_fill(store, exchange, request)
	}

	if error != nil {
		exchange_store_undo(store, request, mark)
		return nil, error
	}

	return store, nil
}

exchange_store_fill :: proc(
	store: ^Exchange_Store,
	exchange: ^Exchange_Body,
	request: ^budget.Arena,
) -> budget.Error {
	scope, queue := exchange._config.scope, &exchange._body

	if refused := budget.arena_init(&store.arena, request.pool, scope, 0, request.tally);
	   refused != .None {
		return refused
	}

	store.most = exchange_store_most(request.pool)

	for i in 0 ..< queue.count {
		chunk := &queue.slots[(queue.head + i) % len(queue.slots)]

		if refused := exchange_store_add(store, chunk.data); refused != nil {
			return refused
		}
	}

	return nil
}

exchange_store_most :: proc(pool: ^budget.Block_Pool) -> int {
	blocks := budget.block_tally_most(pool)

	if blocks == max(int) {
		return blocks
	}

	piece := pool.block_bytes - budget.ARENA_BLOCK_HEADER - size_of(Exchange_Piece)

	return max(blocks - EXCHANGE_STORE_NEIGHBOR_BLOCKS, 1) * piece
}

exchange_store_undo :: proc(
	store: ^Exchange_Store,
	request: ^budget.Arena,
	mark: budget.Arena_Mark,
) {
	exchange_store_end(store)
	budget.arena_rewind(request, mark)

	if request.limit_bytes > 0 {
		request.limit_bytes -= request.pool.block_bytes
	}
}

exchange_store_add :: proc(store: ^Exchange_Store, data: []u8) -> budget.Error {
	assert(!store.ended, "an answer that is over takes no octets")

	if len(data) == 0 {
		store.room = true
		return nil
	}

	pieces, refused := budget.arena_store(&store.arena, data, size_of(Exchange_Piece))

	if refused != nil {
		if store.oldest == nil {
			budget.arena_clear(&store.arena)
		}

		return refused
	}

	last: ^Exchange_Piece

	for at := pieces.piece; at != nil; at = at.next {
		last = cast(^Exchange_Piece)at
		last.store = store
	}

	last.ends_chunk = true

	if store.newest == nil {
		store.oldest = cast(^Exchange_Piece)pieces.piece
	} else {
		store.newest.next = pieces.piece
	}

	store.newest = last

	if store.unsent.piece == nil {
		store.unsent = pieces
	}

	store.waits += len(data)
	store.held += len(data)
	store.chunks += 1
	store.refused = false

	return nil
}

exchange_store_waits :: proc(store: ^Exchange_Store) -> bool {
	return store != nil && store.waits > 0
}

exchange_store_starved :: proc(store: ^Exchange_Store) -> bool {
	return store != nil && store.refused && store.held == 0
}

exchange_store_heard :: proc(store: ^Exchange_Store) {
	if store != nil {
		store.room, store.refused = false, false
	}
}

exchange_store_read :: proc(store: ^Exchange_Store, to: []u8) -> int {
	n := budget.arena_pieces_read(&store.unsent, to)
	store.waits -= n
	exchange_store_settle(store)

	return n
}

exchange_store_sent :: proc(store: ^Exchange_Store, octets: int) {
	exchange_store_skip(store, octets)
	exchange_store_settle(store)
}

exchange_store_skip :: proc(store: ^Exchange_Store, octets: int) {
	assert(octets >= 0 && octets <= store.waits, "more was sent than waited")
	budget.arena_pieces_skip(&store.unsent, octets)
	store.waits -= octets
}

exchange_store_frame_left :: proc(piece: ^Exchange_Piece) {
	assert(piece.frames > 0, "a frame that never began here has left")
	piece.frames -= 1
	exchange_store_settle(piece.store)
}

exchange_store_settle :: proc(store: ^Exchange_Store) {
	kept := store.oldest

	for kept != nil && &kept.piece != store.unsent.piece && kept.frames == 0 {
		store.held -= len(kept.data)

		if kept.ends_chunk {
			store.chunks -= 1
			store.room = true
		}

		kept = cast(^Exchange_Piece)kept.next
	}

	if kept == store.oldest {
		return
	}

	store.oldest = kept

	if kept != nil {
		budget.arena_wipe(&store.arena, kept)
		budget.arena_release_before(&store.arena, kept)
		return
	}

	assert(store.held == 0 && store.chunks == 0 && store.waits == 0)
	store.newest = nil
	budget.arena_wipe(&store.arena)

	if store.ended {
		budget.arena_destroy(&store.arena)
	} else {
		budget.arena_clear(&store.arena)
	}
}

exchange_store_end :: proc(store: ^Exchange_Store) {
	if store == nil || store.ended {
		return
	}

	store.ended = true
	store.unsent, store.waits = {}, 0
	exchange_store_heard(store)

	if store.oldest == nil {
		budget.arena_destroy(&store.arena)
	} else {
		exchange_store_settle(store)
	}
}
