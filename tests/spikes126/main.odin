#+build darwin
package spikes126

import async "../../"
import "base:intrinsics"
import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:time"

REPS :: 3
LOCKED_BATCH :: 128
LOCKED_SAMPLES :: 800
E2E_SAMPLES :: 1500
GROWTH_SAMPLES :: 80
LOOKUP_SAMPLES :: 80
LOOKUP_OPS :: 1500
PLAIN_SAMPLES :: 160
TLS_SAMPLES :: 96
WS_SAMPLES :: 24
LARGE_SAMPLES :: 24
REAL_WAKE_SAMPLES :: 800
REAL_RESERVES :: 24

// 107-shaped bookkeeping growth: task/io 35/33 -> 67/65.
BASE_TASKS :: 35
BASE_IO :: 33
GROWN_TASKS :: 67
GROWN_IO :: 65

Real_Wake :: struct {
	samples: []i64,
	target:  int,
	done:    int,
	stamp:   time.Tick,
}

real_wake_resume :: proc(raw: rawptr) -> async.Resume_Result {
	state := cast(^Real_Wake)raw
	n := intrinsics.atomic_load(&state.done)
	if n > 0 {
		state.samples[n - 1] = i64(time.tick_diff(state.stamp, time.tick_now()))
	}
	next := n + 1
	intrinsics.atomic_store(&state.done, next)
	if next > state.target do return .Done
	return .Waiting
}

measure_real_wake :: proc(samples: []i64) -> bool {
	state := Real_Wake {
		samples = samples,
		target = len(samples),
	}
	r: async.Runtime
	if async.init(&r, {workers = 1, task_capacity = 4, io_capacity = 0}).kind != .None {
		return false
	}
	defer async.destroy(&r)
	task := async.Task {
		data = &state,
		resume = real_wake_resume,
	}
	if async.register(&r, &task).kind != .None do return false
	if async.start(&r).kind != .None do return false
	if !async.wake(&r, &task) do return false
	spin_until(&state.done, 1)
	for i in 0 ..< len(samples) {
		state.stamp = time.tick_now()
		if !async.wake(&r, &task) do return false
		spin_until(&state.done, i + 2)
	}
	async.shutdown(&r)
	return async.join(&r).kind == .None
}

spin_until :: proc(done: ^int, want: int) {
	for intrinsics.atomic_load(done) != want {
	}
}

Yield_State :: struct {
	stop: int,
}

yield_until_stop :: proc(raw: rawptr) -> async.Resume_Result {
	state := cast(^Yield_State)raw
	if intrinsics.atomic_load(&state.stop) != 0 do return .Done
	return .Yield
}

measure_real_reserve :: proc(samples: []async.Reserve_Metrics, resident_delta: []u64) -> bool {
	for i in 0 ..< len(samples) {
		before := rss_now()
		r: async.Runtime
		config := async.Config {
			workers = 2,
			task_capacity = BASE_TASKS,
			io_capacity = BASE_IO,
		}
		if async.init(&r, config).kind != .None do return false
		if async.start(&r).kind != .None {
			async.destroy(&r)
			return false
		}
		state: Yield_State
		tasks: [4]async.Task
		for &task in tasks {
			task = {data = &state, resume = yield_until_stop}
			if async.spawn(&r, &task).kind != .None {
				async.shutdown(&r)
				async.join(&r)
				async.destroy(&r)
				return false
			}
		}
		error, metrics := async.reserve_measured(&r, {tasks = GROWN_TASKS, io = GROWN_IO})
		samples[i] = metrics
		after := rss_now()
		if before.ok && after.ok && after.resident >= before.resident {
			resident_delta[i] = after.resident - before.resident
		}
		intrinsics.atomic_store(&state.stop, 1)
		_ = async.wait_idle(&r)
		async.shutdown(&r)
		_ = async.join(&r)
		_ = async.destroy(&r)
		if error.kind != .None do return false
	}
	return true
}

print_metrics :: proc(metrics: []async.Reserve_Metrics) {
	both := make([]i64, len(metrics)) or_else panic("metrics")
	defer delete(both)
	copy_ns := make([]i64, len(metrics)) or_else panic("metrics")
	defer delete(copy_ns)
	ready: u64
	io: u64
	for metric, i in metrics {
		both[i] = metric.both_locked_ns
		copy_ns[i] = metric.copy_commit_ns
		if metric.copied_ready_bytes > ready do ready = metric.copied_ready_bytes
		if metric.copied_io_bytes > io do io = metric.copied_io_bytes
		fmt.printf(
			"real_reserve i=%d both_locked_ns=%d alloc_ns=%d copy_commit_ns=%d free_ns=%d copied_ready=%d copied_io=%d copied_free=%d init_slots=%d\n",
			i,
			metric.both_locked_ns,
			metric.allocation_ns,
			metric.copy_commit_ns,
			metric.free_ns,
			metric.copied_ready_bytes,
			metric.copied_io_bytes,
			metric.copied_free_index_bytes,
			metric.initialized_io_slots,
		)
	}
	print_summary("real_reserve_both_locked", 0, summarize(both))
	print_summary("real_reserve_copy_commit", 0, summarize(copy_ns))
	fmt.printf("real_reserve_max_copied_ready=%d real_reserve_max_copied_io=%d\n", ready, io)
}

strategy_name :: proc(strategy: Strategy) -> string {
	switch strategy {
	case .Arena:
		return "arena"
	case .Owned:
		return "owned"
	case .Slab_Bounded:
		return "slab_bounded"
	case .Slab_Unbounded:
		return "slab_unbounded"
	}
	return ""
}

run_memory :: proc(label: string, strategy: Strategy, count: int, script: proc(strategy: Strategy, samples: []i64, allocator: mem.Allocator, slab: ^Slab, holders: ^[MAX_HELD]Holder) -> (i64, int)) -> [REPS]Mem_Observation {
	out: [REPS]Mem_Observation
	for rep in 0 ..< REPS {
		samples := make([]i64, count) or_else panic("memory samples")
		observation := observe(label, strategy, samples, script)
		delete(samples)
		observation.name = fmt.tprintf("%s/%s", label, strategy_name(strategy))
		print_summary(observation.name, rep, observation.timing)
		fmt.printf(
			"%s rep=%d requested=%d peak=%d retained=%d allocs=%d rss_before=%d rss_peak=%d rss_after=%d\n",
			observation.name,
			rep,
			observation.requested,
			observation.peak,
			observation.retained,
			observation.allocs,
			observation.resident_before,
			observation.resident_peak,
			observation.resident_after,
		)
		out[rep] = observation
	}
	return out
}

// #assert cannot call procs. The strings above are the names compared below.

decide_queue :: proc(ring, intrusive: []Summary, ring_bytes, intrusive_bytes: i64) -> string {
	if latency_better(ring, intrusive) || intrusive_bytes + CLEAR_RETAINED_BYTES <= ring_bytes {
		return "adopt"
	}
	if latency_worse(ring, intrusive) {
		return "reject"
	}
	return "defer"
}

decide_slots :: proc(vector, segment: []Summary, vector_pause, segment_pause: i64) -> string {
	pause_better := vector_pause - segment_pause >= CLEAR_LATENCY_ABSOLUTE_NS &&
		segment_pause * CLEAR_LATENCY_DENOMINATOR <= vector_pause * CLEAR_LATENCY_NUMERATOR
	if latency_better(vector, segment) || pause_better {
		return "adopt"
	}
	if latency_worse(vector, segment) {
		return "reject"
	}
	return "defer"
}

decide_pool :: proc(baseline, alternative: []Mem_Observation) -> string {
	if len(baseline) != REPS || len(alternative) != REPS do return "defer"
	base_timing, alt_timing: [REPS]Summary
	retained_win := true
	retained_loss := true
	for rep in 0 ..< REPS {
		base_timing[rep] = baseline[rep].timing
		alt_timing[rep] = alternative[rep].timing
		if alternative[rep].retained + CLEAR_RETAINED_BYTES > baseline[rep].retained {
			retained_win = false
		}
		if alternative[rep].retained < baseline[rep].retained + CLEAR_RETAINED_BYTES {
			retained_loss = false
		}
	}
	if (latency_better(base_timing[:], alt_timing[:]) && !retained_loss) || retained_win {
		return "adopt"
	}
	if retained_loss || latency_worse(base_timing[:], alt_timing[:]) {
		return "reject"
	}
	return "defer"
}

when !ODIN_TEST {
	main :: proc() {
		fmt.println("spikes126 darwin arm64")
		fmt.println("gate latency=20% and 100us absolute; retained=16KiB; reps=3")
		allocator := runtime.heap_allocator()
		ring_locked, intr_locked: [REPS]Summary
		ring_e2e, intr_e2e: [REPS]Summary
		ring_grow, intr_grow: [REPS]Summary
		for rep in 0 ..< REPS {
			samples := make([]i64, LOCKED_SAMPLES) or_else panic("samples")
			measure_ring_locked(samples, LOCKED_BATCH, allocator)
			ring_locked[rep] = summarize(samples)
			print_summary("ring_locked_batch", rep, ring_locked[rep])
			measure_intrusive_locked(samples, LOCKED_BATCH)
			intr_locked[rep] = summarize(samples)
			print_summary("intrusive_locked_batch", rep, intr_locked[rep])
			delete(samples)

			e2e := make([]i64, E2E_SAMPLES) or_else panic("samples")
			assert(measure_ping(.Ring, e2e, allocator))
			ring_e2e[rep] = summarize(e2e)
			print_summary("ring_e2e", rep, ring_e2e[rep])
			assert(measure_ping(.Intrusive, e2e, allocator))
			intr_e2e[rep] = summarize(e2e)
			print_summary("intrusive_e2e", rep, intr_e2e[rep])
			delete(e2e)

			growth := make([]i64, GROWTH_SAMPLES) or_else panic("samples")
			measure_ring_growth(growth, BASE_TASKS, GROWN_TASKS, allocator)
			ring_grow[rep] = summarize(growth)
			print_summary("ring_growth_35_67", rep, ring_grow[rep])
			measure_intrusive_growth(growth, BASE_TASKS, GROWN_TASKS)
			intr_grow[rep] = summarize(growth)
			print_summary("intrusive_growth_35_67", rep, intr_grow[rep])
			delete(growth)
		}
		bytes := queue_bytes()
		fmt.printf(
			"queue_bytes ring67=%d intrusive_full67=%d ring_drain=%d intrusive_drain=%d\n",
			bytes.ring_after_drain_two_tasks,
			bytes.intrusive_links_67,
			bytes.ring_after_drain_two_tasks,
			bytes.intrusive_after_drain_two_tasks,
		)
		fmt.printf(
			"decision_126 locked=%s e2e=%s growth=%s\n",
			decide_queue(ring_locked[:], intr_locked[:], 0, 1),
			decide_queue(ring_e2e[:], intr_e2e[:], i64(bytes.ring_after_drain_two_tasks), i64(bytes.intrusive_after_drain_two_tasks)),
			decide_queue(ring_grow[:], intr_grow[:], i64(bytes.ring_after_drain_two_tasks), i64(bytes.intrusive_after_drain_two_tasks)),
		)

		wake_samples := make([]i64, REAL_WAKE_SAMPLES) or_else panic("samples")
		assert(measure_real_wake(wake_samples))
		print_summary("production_wake", 0, summarize(wake_samples))
		delete(wake_samples)

		reserves := make([]async.Reserve_Metrics, REAL_RESERVES) or_else panic("reserves")
		deltas := make([]u64, REAL_RESERVES) or_else panic("rss")
		assert(measure_real_reserve(reserves, deltas))
		print_metrics(reserves)
		delta_i := make([]i64, REAL_RESERVES) or_else panic("rss")
		for delta, i in deltas do delta_i[i] = i64(delta)
		print_summary("real_reserve_rss_delta", 0, summarize(delta_i))
		delete(delta_i)
		delete(deltas)
		delete(reserves)

		vector_grow_s, seg256_s, seg1024_s: [REPS]Summary
		vector_look, seg256_look, seg1024_look: [REPS]Summary
		for rep in 0 ..< REPS {
			growth := make([]i64, GROWTH_SAMPLES) or_else panic("samples")
			measure_vector_growth(growth, BASE_IO, GROWN_IO, allocator)
			vector_grow_s[rep] = summarize(growth)
			print_summary("vector_growth_33_65", rep, vector_grow_s[rep])
			measure_segment_growth(growth, 256, GROWN_IO, allocator)
			seg256_s[rep] = summarize(growth)
			print_summary("segment256_growth_to_65", rep, seg256_s[rep])
			measure_segment_growth(growth, 1024, GROWN_IO, allocator)
			seg1024_s[rep] = summarize(growth)
			print_summary("segment1024_growth_to_65", rep, seg1024_s[rep])
			delete(growth)

			wide := make([]i64, 40) or_else panic("samples")
			measure_vector_growth(wide, 64, 4096, allocator)
			print_summary("vector_growth_64_4096", rep, summarize(wide))
			measure_segment_growth(wide, 256, 4096, allocator)
			print_summary("segment256_growth_64_4096", rep, summarize(wide))
			measure_segment_growth(wide, 1024, 4096, allocator)
			print_summary("segment1024_growth_64_4096", rep, summarize(wide))
			delete(wide)

			look := make([]i64, LOOKUP_SAMPLES) or_else panic("samples")
			sink := measure_vector_lookup(look, 4096, LOOKUP_OPS, allocator)
			vector_look[rep] = summarize(look)
			print_summary("vector_lookup_scan_4096", rep, vector_look[rep])
			sink += measure_segment_lookup(look, 256, 4096, LOOKUP_OPS, allocator)
			seg256_look[rep] = summarize(look)
			print_summary("segment256_lookup_scan_4096", rep, seg256_look[rep])
			sink += measure_segment_lookup(look, 1024, 4096, LOOKUP_OPS, allocator)
			seg1024_look[rep] = summarize(look)
			print_summary("segment1024_lookup_scan_4096", rep, seg1024_look[rep])
			fmt.printf("lookup_sink=%d\n", sink)
			delete(look)
		}
		vector_sparse, segment_sparse, found := measure_sparse(256, allocator)
		fmt.printf(
			"sparse_4096_live64 vector_ns=%d segment256_ns=%d found=%d\n",
			vector_sparse,
			segment_sparse,
			found,
		)
		fmt.printf(
			"decision_127 growth33=%s lookup=%s\n",
			decide_slots(vector_grow_s[:], seg256_s[:], vector_grow_s[0].p99, seg256_s[0].p99),
			decide_slots(vector_look[:], seg256_look[:], 0, 1),
		)
		_ = seg1024_s
		_ = seg1024_look

		names := [4]Strategy{.Arena, .Owned, .Slab_Bounded, .Slab_Unbounded}
		plain: [4][REPS]Mem_Observation
		tls: [4][REPS]Mem_Observation
		ws: [4][REPS]Mem_Observation
		large: [4][REPS]Mem_Observation
		for strategy, index in names {
			plain[index] = run_memory("plain", strategy, PLAIN_SAMPLES, script_plain)
			tls[index] = run_memory("tls", strategy, TLS_SAMPLES, script_tls)
			ws[index] = run_memory("websocket", strategy, WS_SAMPLES, script_websocket)
			large[index] = run_memory("large", strategy, LARGE_SAMPLES, script_large)
		}
		for index in 1 ..< 4 {
			fmt.printf(
				"decision_128 %s plain=%s tls=%s websocket=%s large=%s\n",
				strategy_name(names[index]),
				decide_pool(plain[0][:], plain[index][:]),
				decide_pool(tls[0][:], tls[index][:]),
				decide_pool(ws[0][:], ws[index][:]),
				decide_pool(large[0][:], large[index][:]),
			)
		}
		cross := measure_cross_worker()
		fmt.printf(
			"cross_worker owned_retained=%d local_retained=%d shared_retained=%d owned_final=%d local_final=%d shared_final=%d\n",
			cross.owned_retained,
			cross.local_retained,
			cross.shared_retained,
			cross.owned_final,
			cross.local_final,
			cross.shared_final,
		)
		fmt.println("spikes126 done")
	}
}
