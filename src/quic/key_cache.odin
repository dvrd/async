package quic

import "core:mem"
import "shared:async/budget"

KEY_SLOTS :: 128

#assert(KEY_SLOTS >= RECEIVE_BATCH)

Key_Slot :: struct {
	next:    ^Key_Slot,
	holder:  ^Connection,
	ciphers: One_RTT_Ciphers,
}

#assert(size_of(budget.Block_Link) <= offset_of(Key_Slot, holder))

Key_Cache :: struct {
	pool:      ^budget.Block_Pool,
	allocator: mem.Allocator,
	last:      ^Key_Slot,
	count:     int,
	most:      int,
}

key_slot_bytes :: proc() -> int {
	bytes := size_of(Key_Slot) + budget.BLOCK_ALIGNMENT - 1

	return bytes / budget.BLOCK_ALIGNMENT * budget.BLOCK_ALIGNMENT
}

key_cache_init :: proc(
	cache: ^Key_Cache,
	pool: ^budget.Block_Pool,
	allocator: mem.Allocator,
	connections: int,
) {
	assert(connections > 0)
	assert(pool == nil || pool.block_bytes >= size_of(Key_Slot))
	most := connections if pool != nil else min(connections, KEY_SLOTS)
	cache^ = { pool = pool, allocator = allocator, most = most }
}

key_cache_destroy :: proc(cache: ^Key_Cache) {
	slot := cache.last

	for _ in 0 ..< cache.count {
		next := slot.next
		assert(slot.holder == nil, "a connection outlived the keys of its listener")

		if cache.pool != nil {
			budget.block_give(cache.pool, cast([^]u8)slot)
		} else {
			free(slot, cache.allocator)
		}

		slot = next
	}

	cache^ = {}
}

key_cache_add :: proc(cache: ^Key_Cache, slot: ^Key_Slot) {
	slot.next = slot

	if cache.last != nil {
		slot.next = cache.last.next
		cache.last.next = slot
	}

	cache.last = slot
	cache.count += 1
}

key_cache_grow :: proc(cache: ^Key_Cache) -> bool {
	if cache.count >= cache.most {
		return false
	}

	slot: ^Key_Slot

	if cache.pool != nil {
		block, _ := budget.block_take(cache.pool)
		slot = cast(^Key_Slot)block
	} else {
		slot, _ = new(Key_Slot, cache.allocator)
	}

	if slot == nil {
		cache.most = cache.count
		return false
	}

	key_cache_add(cache, slot)

	return true
}

ciphers_held :: proc(c: ^Connection) -> ^One_RTT_Ciphers {
	slot := c.key_slot

	return &slot.ciphers if slot != nil && slot.holder == c else nil
}

ciphers_take :: proc(c: ^Connection, level: Encryption_Level) -> ^One_RTT_Ciphers {
	cache := c.keys

	if level != .One_RTT || cache == nil {
		return nil
	}

	if ciphers := ciphers_held(c); ciphers != nil {
		return ciphers
	}

	if !key_cache_grow(cache) {
		if cache.last == nil {
			return nil
		}

		cache.last = cache.last.next
	}

	slot := cache.last
	c.key_slot = slot
	slot.holder = c
	one_rtt_ciphers_key(&slot.ciphers, &c.hs)

	return &slot.ciphers
}

ciphers_renew :: proc(c: ^Connection) {
	if ciphers := ciphers_held(c); ciphers != nil {
		one_rtt_ciphers_key(ciphers, &c.hs)
	}
}

ciphers_give :: proc(c: ^Connection) {
	if ciphers := ciphers_held(c); ciphers != nil {
		one_rtt_ciphers_wipe(ciphers)
		c.key_slot.holder = nil
	}

	c.key_slot = nil
}
