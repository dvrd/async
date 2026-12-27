package budget

import rt "base:runtime"
import "base:sanitizer"
import "core:sync"
import "core:testing"
import "core:thread"

Demand_Pool :: struct {
	region:  Region,
	sharded: Sharded_Pool,
	pools:   [DEMAND_RACERS]Block_Pool,
	next:    []u32,
	gauge:   i64,
}

demand_pool_open :: proc(d: ^Demand_Pool, count, stride, keep: int, shards := 1) {
	specs := []Pool_Spec{{name = "demand", stride = stride, count = count, on_demand = true}}
	plan := Memory_Plan{specs = specs, region_bytes = 1 << 30}
	assert(region_reserve(&d.region, plan) == nil)
	d.next = make([]u32, count, rt.heap_allocator())
	slots := region_slice(&d.region, plan, 0)
	initialized := sharded_pool_init_on_demand(&d.sharded, slots, stride, d.pools[:shards], d.next, keep, &d.gauge)
	assert(initialized == .None)
}

demand_pool_close :: proc(d: ^Demand_Pool) {
	sharded_pool_destroy(&d.sharded)
	delete(d.next, rt.heap_allocator())
	region_release(&d.region)
}

demand_model_bytes :: proc(d: ^Demand_Pool) -> (bytes: i64) {
	demand := &d.sharded.overflow.demand
	page_bytes, block_bytes := uintptr(demand.page_bytes), uintptr(demand.block_bytes)
	base := uintptr(raw_data(demand.region))
	end := base + uintptr(len(demand.region))
	page := base
	if page % page_bytes != 0 do page += page_bytes - page % page_bytes
	for ; page + page_bytes <= end; page += page_bytes {
		for state, index in demand.next {
			if state != BLOCK_PRESENT do continue
			block := base + uintptr(index) * block_bytes
			if block < page + page_bytes && block + block_bytes > page {
				bytes += i64(page_bytes)
				break
			}
		}
	}

	return bytes
}

@(test)
a_block_on_demand_holds_memory_only_while_it_is_out :: proc(t: ^testing.T) {
	STRIDE :: 136_512
	d := new(Demand_Pool, rt.heap_allocator())
	defer free(d, rt.heap_allocator())
	demand_pool_open(d, 4, STRIDE, 0)
	defer demand_pool_close(d)
	pool := &d.pools[0]
	testing.expect_value(t, d.gauge, i64(0))
	testing.expect_value(t, d.region.prefaulted_bytes, i64(0))
	testing.expect_value(t, block_pool_reach(pool), 4)
	testing.expect_value(t, block_pool_capacity(pool), 4)
	block, error := block_take(pool)
	testing.expect_value(t, error, nil)
	testing.expect(t, d.gauge >= STRIDE, "the block's pages are counted")
	testing.expect(t, d.gauge <= STRIDE + i64(2 * system_page_bytes()), "and no others")
	for &octet in block[:STRIDE] do octet = 0xa5
	block_give(pool, block)
	testing.expect_value(t, d.gauge, i64(0))
	testing.expect_value(t, block_pool_out(pool), 0)
	testing.expect_value(t, block_pool_reach(pool), 4)
	again, _ := block_take(pool)
	testing.expect(t, again == block, "the block given last is the first to go out")
	testing.expect_value(t, again[STRIDE / 2], 0)
	block_give(pool, again)
}

@(test)
a_block_in_use_keeps_the_pages_it_shares :: proc(t: ^testing.T) {
	COUNT :: 24
	STEPS :: 1200
	Shape :: struct {
		stride, keep, page_scale: int,
	}
	shapes := [?]Shape{{4288, 0, 1}, {4288, 3, 1}, {14_976, 0, 1}, {62_400, 2, 1}, {1024, 0, 1}, {4288, 0, 4}, {62_400, 1, 4}}
	for shape, which in shapes {
		d := new(Demand_Pool, rt.heap_allocator())
		defer free(d, rt.heap_allocator())
		demand_pool_open(d, COUNT, shape.stride, shape.keep)
		defer demand_pool_close(d)
		demand := &d.sharded.overflow.demand
		demand.page_bytes *= shape.page_scale
		pool := &d.pools[0]
		held: [dynamic][^]u8
		held.allocator = rt.heap_allocator()
		defer delete(held)
		seed := u64(which + 1)
		same := true
		for step := 0; step < STEPS && same; step += 1 {
			draining := (step / 100) % 2 == 1
			taking := block_stress_next(&seed) % 10 < (3 if draining else 7)
			if taking && len(held) < COUNT {
				block, error := block_take(pool)
				same &&= testing.expect_value(t, error, nil)
				for &octet in block[:shape.stride] do octet = u8(uintptr(block) / uintptr(shape.stride)) | 1
				append(&held, block)
			} else if len(held) > 0 {
				index := int(block_stress_next(&seed)) % len(held)
				block := held[index]
				unordered_remove(&held, index)
				whole := true
				for octet in block[:shape.stride] {
					whole &&= octet == u8(uintptr(block) / uintptr(shape.stride)) | 1
				}
				same &&= testing.expectf(t, whole, "shape %d step %d: a block in use lost its content", which, step)
				block_give(pool, block)
			}
			same &&= testing.expectf(
				t,
				d.gauge == demand_model_bytes(d),
				"shape %d step %d: %d octets counted, the pages hold %d",
				which,
				step,
				d.gauge,
				demand_model_bytes(d),
			)
			free_present := COUNT - len(held) - demand.absents
			same &&= testing.expectf(t, free_present <= shape.keep, "shape %d step %d: %d kept", which, step, free_present)
		}
		for block in held do block_give(pool, block)
		testing.expect_value(t, demand.absents, COUNT - shape.keep)
	}
}

@(test)
blocks_kept_present_go_out_before_absent_ones :: proc(t: ^testing.T) {
	d := new(Demand_Pool, rt.heap_allocator())
	defer free(d, rt.heap_allocator())
	demand_pool_open(d, 8, 65_536, 2)
	defer demand_pool_close(d)
	pool := &d.pools[0]
	blocks: [5][^]u8
	testing.expect_value(t, block_take_all(pool, blocks[:]), nil)
	full := d.gauge
	block_give_all(pool, blocks[:])
	testing.expect_value(t, d.gauge, full / 5 * 2)
	kept := d.gauge
	testing.expect_value(t, block_take_all(pool, blocks[:2]), nil)
	testing.expect_value(t, d.gauge, kept)
	third, _ := block_take(pool)
	testing.expect_value(t, d.gauge, full / 5 * 3)
	block_give(pool, third)
	block_give_all(pool, blocks[:2])
	testing.expect_value(t, d.gauge, kept)
}

@(test)
a_block_another_thread_gives_goes_back_without_its_owner :: proc(t: ^testing.T) {
	d := new(Demand_Pool, rt.heap_allocator())
	defer free(d, rt.heap_allocator())
	demand_pool_open(d, 2, 65_536, 0)
	defer demand_pool_close(d)
	pool := &d.pools[0]
	log: Wake_Log
	waiter: Logged_Waiter
	logged_waiter(&waiter, &log, 1)
	Given :: struct {
		pool:   ^Block_Pool,
		blocks: [2][^]u8,
	}
	given := Given{pool = pool}
	testing.expect_value(t, block_take_all(pool, given.blocks[:]), nil)
	testing.expect(t, block_pool_wait(pool, &waiter.waiter, 1), "no block is spare")
	giver := thread.create_and_start_with_poly_data(&given, proc(given: ^Given) {
		for block in given.blocks do block_give(given.pool, block)
	})
	thread.join(giver)
	thread.destroy(giver)
	testing.expect_value(t, d.gauge, i64(0))
	testing.expect_value(t, d.sharded.overflow.demand.absents, 2)
	testing.expect_value(t, block_pool_out(pool), 0)
	testing.expect_value(t, log.count, 1)
	block_pool_wait_end(pool, &waiter.waiter)
}

DEMAND_RACERS :: 4
DEMAND_RACE_BLOCKS :: 24
DEMAND_RACE_STRIDE :: 4288
DEMAND_RACE_STEPS :: 3000
DEMAND_RACE_HELD :: 5

Demand_Racer :: struct {
	pool: ^Block_Pool,
	mark: u8,
	lost: int,
	seed: u64,
}

@(test)
threads_that_share_pages_never_lose_a_block :: proc(t: ^testing.T) {
	d := new(Demand_Pool, rt.heap_allocator())
	defer free(d, rt.heap_allocator())
	demand_pool_open(d, DEMAND_RACE_BLOCKS, DEMAND_RACE_STRIDE, 1, DEMAND_RACERS)
	defer demand_pool_close(d)
	racers: [DEMAND_RACERS]Demand_Racer
	threads: [DEMAND_RACERS]^thread.Thread
	for &racer, index in racers {
		racer = {pool = &d.pools[index], mark = u8(index + 1), seed = u64(index + 7)}
		threads[index] = thread.create_and_start_with_poly_data(&racer, demand_race)
	}
	for runner in threads {
		thread.join(runner)
		thread.destroy(runner)
	}
	for racer in racers do testing.expectf(t, racer.lost == 0, "racer %d lost %d blocks", racer.mark, racer.lost)
	testing.expect_value(t, sync.atomic_load(&d.gauge), demand_model_bytes(d))
	testing.expect_value(t, d.sharded.overflow.spares, DEMAND_RACE_BLOCKS)
}

demand_race :: proc(racer: ^Demand_Racer) {
	held: [DEMAND_RACE_HELD][^]u8
	for step in 0 ..< DEMAND_RACE_STEPS {
		slot := &held[int(block_stress_next(&racer.seed)) % DEMAND_RACE_HELD]
		if slot^ == nil {
			block, error := block_take(racer.pool)
			assert(error == nil)
			for &octet in block[:DEMAND_RACE_STRIDE] do octet = racer.mark
			slot^ = block
			continue
		}
		demand_race_give(racer, slot^)
		slot^ = nil
		if step % 16 == 0 do thread.yield()
	}
	for block in held {
		if block != nil do demand_race_give(racer, block)
	}
}

demand_race_give :: proc(racer: ^Demand_Racer, block: [^]u8) {
	for octet in block[:DEMAND_RACE_STRIDE] {
		if octet != racer.mark {
			racer.lost += 1
			break
		}
	}
	block_give(racer.pool, block)
}

@(test)
a_pool_on_demand_refuses_a_shape_it_cannot_hold :: proc(t: ^testing.T) {
	region := fixed_region(4, 4096)
	defer fixed_region_free(region)
	overflow: Block_Overflow
	next: [4]u32
	refused := Allocator_Error.Invalid_Argument
	testing.expect_value(t, block_overflow_init_on_demand(nil, region, 4096, next[:], 0, nil), Allocator_Error.Invalid_Handle)
	testing.expect_value(t, block_overflow_init_on_demand(&overflow, region, 4096, next[:3], 0, nil), refused)
	testing.expect_value(t, block_overflow_init_on_demand(&overflow, region, 4096, next[:], -1, nil), refused)
	testing.expect_value(t, block_overflow_init_on_demand(&overflow, region[:100], 64, next[:], 0, nil), refused)
	testing.expect_value(t, block_overflow_init_on_demand(&overflow, nil, 4096, nil, 0, nil), refused)
	sharded: Sharded_Pool
	testing.expect_value(t, sharded_pool_init_on_demand(&sharded, region, 4096, nil, next[:], 0, nil), refused)
	testing.expect(t, !block_demand_on(&overflow.demand), "nothing begun")
}

@(test)
an_absent_block_is_poisoned :: proc(t: ^testing.T) {
	when .Address in ODIN_SANITIZER_FLAGS {
		d := new(Demand_Pool, rt.heap_allocator())
		defer free(d, rt.heap_allocator())
		demand_pool_open(d, 2, 65_536, 0)
		defer demand_pool_close(d)
		slots := d.sharded.overflow.demand.region
		testing.expect(t, sanitizer.address_is_poisoned(&slots[0]), "never taken")
		block, _ := block_take(&d.pools[0])
		testing.expect(t, !sanitizer.address_is_poisoned(&block[65_535]), "out")
		block_give(&d.pools[0], block)
		testing.expect(t, sanitizer.address_is_poisoned(&block[0]), "given back")
		testing.expect(t, sanitizer.address_is_poisoned(&block[65_535]), "to its end")
	}
}
