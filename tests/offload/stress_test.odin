package offload_test

import pool "shared:async/offload"
import "base:intrinsics"
import rt "base:runtime"
import "core:mem"
import "core:testing"
import "core:thread"
import "core:time"

Stress :: struct {
	lane:               ^pool.Pool,
	allocator:          mem.Allocator,
	counts:             Counts,
	accepted, rejected: int,
}

stress_producer :: proc(state: ^Stress) {
	for index in 0 ..< 1000 {
		work := new_work(state.allocator, &state.counts)
		notice := pool.Notification{&state.counts, wake_count, drop_notice}

		for {
			handle, error := pool.submit(state.lane, &work, &notice)

			if error == .Full {
				thread.yield()
				continue
			}

			if error == .Stopped {
				assert(work.data != nil && notice.data != nil)
				work.drop(work.data)
				notice.drop(notice.data)
				intrinsics.atomic_add(&state.rejected, 1)
				break
			}

			assert(error == .None && work.data == nil && notice.data == nil)
			intrinsics.atomic_add(&state.accepted, 1)
			if index % 2 == 0 {
				assert(pool.cancel(handle) == .None)
			}
			view, polled := pool.poll(handle)
			assert(polled == .None)

			if view.outcome == .Succeeded {
				assert(view.data != nil && (cast(^Payload)view.data).result == 42)
			} else {
				assert(view.data == nil)
			}

			assert(pool.release(&handle) == .None)
			break
		}
	}
}

@(test)
concurrent_admission_cancellation_and_shutdown_dispose_every_source_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	lane: pool.Pool
	assert(pool.init(&lane, {workers = 3, capacity = 16, allocator = allocator}) == .None)
	state := Stress {
		lane      = &lane,
		allocator = allocator,
	}

	producers: [4]^thread.Thread

	for &producer in producers {
		producer = thread.create_and_start_with_poly_data(&state, stress_producer)
		assert(producer != nil)
	}

	start := time.tick_now()

	for intrinsics.atomic_load(&state.accepted) < 64 {
		assert(time.tick_since(start) < time.Second)
		thread.yield()
	}

	pool.shutdown(&lane)

	for producer in producers {
		thread.join(producer)
		thread.destroy(producer)
	}

	assert(pool.join(&lane) == .None)
	stats := pool.stats(&lane)
	testing.expect_value(t, state.accepted + state.rejected, 4000)
	testing.expect(t, state.accepted >= 64 && state.rejected > 0)
	testing.expect_value(t, stats.accepted, u64(state.accepted))
	testing.expect_value(t, stats.disposed, stats.accepted)
	testing.expect_value(t, stats.retained, 0)
	testing.expect_value(t, state.counts.drops, 4000)
	testing.expect_value(t, state.counts.notice_drops, 4000)
	testing.expect_value(t, stats.notifications, u64(state.counts.wakes))
	testing.expect(t, state.counts.runs <= state.accepted)
	assert(pool.destroy(&lane) == .None)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}
