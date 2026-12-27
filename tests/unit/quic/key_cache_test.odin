package quic

import "base:sanitizer"
import "core:mem"
import "core:testing"
import "shared:async/budget"

key_cache_connection :: proc(t: ^testing.T, cache: ^Key_Cache, seed: u8) -> ^Connection {
	c := new(Connection)
	c.keys = cache
	key: [16]u8 = seed
	hp: [16]u8 = seed + 1
	iv: [12]u8 = seed + 2
	secret: [32]u8 = seed + 3

	for keys in ([?]^Packet_Keys{&c.hs.one_rtt_write, &c.hs.one_rtt_read}) {
		e := packet_keys_set_aes(keys, key[:], iv[:], hp[:], secret[:], true)
		testing.expect_value(t, e, Protection_Error.None)
	}

	return c
}

key_slot_wiped :: proc(slot: ^Key_Slot) -> bool {
	return slot.holder == nil && mem.check_zero(mem.ptr_to_bytes(&slot.ciphers))
}

@(test)
key_cache_expands_keys_once_for_the_packets_of_a_connection :: proc(t: ^testing.T) {
	cache: Key_Cache
	key_cache_init(&cache, nil, context.allocator, 2)
	defer key_cache_destroy(&cache)
	c: [3]^Connection

	for &connection, i in c {
		connection = key_cache_connection(t, &cache, u8(16 * i + 1))
	}

	defer for connection in c {
		free(connection)
	}

	before := aes_keyings
	first := ciphers_take(c[0], .One_RTT)
	testing.expect(t, first != nil && first.write.keyed && first.read.keyed)
	testing.expect(t, first.read_generations.has_next, "the next keys were not expanded with the others")
	testing.expect_value(t, aes_keyings - before, 5)
	testing.expect(t, ciphers_take(c[0], .One_RTT) == first)
	testing.expect_value(t, aes_keyings - before, 5)

	second := ciphers_take(c[1], .One_RTT)
	testing.expect(t, second != first && ciphers_held(c[0]) == first)
	testing.expect_value(t, aes_keyings - before, 10)

	third := ciphers_take(c[2], .One_RTT)
	testing.expect(t, third == first, "the slot filled longest ago goes to the next connection")
	testing.expect(t, ciphers_held(c[0]) == nil && ciphers_held(c[1]) == second)
	testing.expect_value(t, third.write.key, [16]u8{0 ..= 15 = 33})
	testing.expect(t, ciphers_take(c[0], .One_RTT) == second && cache.count == 2)
	testing.expect_value(t, second.read.key, [16]u8{0 ..= 15 = 1})
	testing.expect_value(t, aes_keyings - before, 20)
	slots := [2]^Key_Slot{c[0].key_slot, c[2].key_slot}

	for connection in c {
		ciphers_give(connection)
	}

	testing.expect(t, key_slot_wiped(slots[0]) && key_slot_wiped(slots[1]))
}

@(test)
key_cache_a_connection_gives_back_only_its_own_slot :: proc(t: ^testing.T) {
	cache: Key_Cache
	slot: Key_Slot
	key_cache_add(&cache, &slot)
	a := key_cache_connection(t, &cache, 1)
	b := key_cache_connection(t, &cache, 100)
	defer free(a)
	defer free(b)
	_ = ciphers_take(a, .One_RTT)
	held := ciphers_take(b, .One_RTT)
	testing.expect(t, held == &slot.ciphers, "a cache with one slot gave another")
	before := aes_keyings
	ciphers_renew(a)
	ciphers_give(a)
	testing.expect(t, ciphers_held(b) == held && held.read.keyed, "a slot was taken from its holder")
	testing.expect_value(t, aes_keyings - before, 0)
	ciphers_renew(b)
	testing.expect_value(t, aes_keyings - before, 5)
	ciphers_give(b)
	testing.expect(t, key_slot_wiped(&slot) && b.key_slot == nil)
}

@(test)
key_cache_serves_only_packets_with_application_keys :: proc(t: ^testing.T) {
	cache: Key_Cache
	slot: Key_Slot
	key_cache_add(&cache, &slot)
	c := key_cache_connection(t, &cache, 1)
	defer free(c)
	testing.expect(t, ciphers_take(c, .Initial) == nil && ciphers_take(c, .Handshake) == nil)
	testing.expect(t, key_slot_wiped(&slot))
	cache = {}
	testing.expect(t, ciphers_take(c, .One_RTT) == nil, "a cache without slots gave one")
	c.keys = nil
	testing.expect(t, ciphers_take(c, .One_RTT) == nil && ciphers_held(c) == nil)
}

@(test)
key_cache_takes_slots_from_its_pool_while_there_are_any :: proc(t: ^testing.T) {
	region, _ := mem.make_aligned([]u8, 3 * key_slot_bytes(), budget.BLOCK_ALIGNMENT)
	defer delete(region)
	pool: budget.Block_Pool
	testing.expect_value(t, budget.block_pool_init_fixed(&pool, region, key_slot_bytes(), 3, nil), nil)
	defer budget.block_pool_destroy(&pool)
	cache: Key_Cache
	key_cache_init(&cache, &pool, context.allocator, 100)
	testing.expect(t, cache.most == 100 && budget.block_pool_out(&pool) == 0)
	c: [4]^Connection

	for &connection, i in c {
		connection = key_cache_connection(t, &cache, u8(16 * i + 1))
		testing.expect(t, ciphers_take(connection, .One_RTT) != nil)
		testing.expect_value(t, budget.block_pool_out(&pool), min(i + 1, 3))
	}

	defer for connection in c {
		free(connection)
	}

	testing.expect(t, cache.count == 3 && cache.most == 3, "an empty pool is asked again and again")
	testing.expect(t, ciphers_held(c[0]) == nil && ciphers_held(c[1]) != nil)
	testing.expect(t, c[3].key_slot == c[0].key_slot)

	for connection in c {
		ciphers_give(connection)
	}

	key_cache_destroy(&cache)
	testing.expect(t, cache.last == nil && budget.block_pool_out(&pool) == 0)
	sanitizer.address_unpoison(region)

	for offset in ([?]int{0, 1, 2}) {
		block := region[offset * key_slot_bytes():][:key_slot_bytes()]
		testing.expect(t, mem.check_zero(block[size_of(budget.Block_Link):]), "a key stayed behind")
	}
}

@(test)
key_cache_without_a_pool_holds_no_more_slots_than_it_may :: proc(t: ^testing.T) {
	cache: Key_Cache
	key_cache_init(&cache, nil, context.allocator, 5000)
	testing.expect(t, cache.most == KEY_SLOTS && cache.count == 0)
	key_cache_init(&cache, nil, {stream_room_failing_allocator, nil}, 5)
	testing.expect_value(t, cache.most, 5)
	c := key_cache_connection(t, &cache, 1)
	defer free(c)
	testing.expect(t, ciphers_take(c, .One_RTT) == nil, "no memory for a slot")
	testing.expect(t, cache.count == 0 && ciphers_held(c) == nil)
	key_cache_destroy(&cache)
}
