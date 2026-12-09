#+build darwin
package main

import async "shared:async"
import "base:intrinsics"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strconv"
import "core:sys/posix"
import "core:thread"
import "core:time"

count_fds :: proc() -> int {
	count := 0

	for fd in 0 ..< 1024 {
		if posix.fcntl(posix.FD(fd), .GETFD) >= 0 {
			count += 1
		}
	}

	return count
}

main :: proc() {
	assert(len(os.args) >= 2)
	mode := os.args[1]
	external: net.Endpoint

	if mode == "backlog" {
		port, ok := strconv.parse_int(os.args[2])
		assert(ok)
		external = {net.IP4_Loopback, port}
	}

	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	before := count_fds()
	pending_count, successes, failures, timeouts, cancellations := 0, 0, 0, 0, 0

	for iteration in 0 ..< 12 {
		endpoint := external
		listener: net.TCP_Socket

		if mode != "backlog" {
			error: net.Network_Error
			listener, error = net.listen_tcp({net.IP4_Loopback, 0})
			assert(error == nil)
			endpoint, _ = net.bound_endpoint(listener)

			if mode == "refusal" {
				net.close(listener)
			}
		}

		r: async.Runtime
		assert(
			async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1, allocator = mem.tracking_allocator(&tracker)}) ==
			nil,
		)
		State :: struct {
			connecting:    async.Connecting_Socket,
			stream:        async.Socket,
			done, pending: int,
			result:        async.Runtime_Error,
		}

		state: State
		task := async.Task {
			data = &state,
			resume = proc(p: rawptr) -> async.Resume_Result {
				v := cast(^State)p
				stream, error := async.finish_connect(v.connecting)

				if error == .Pending {
					v.pending += 1
					return .Waiting
				}

				v.result = error

				if error == nil {
					v.stream = stream
				}

				return .Done
			},
			on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
		}

		assert(async.register(&r, &task) == nil)
		duration := time.Second

		if mode == "elapsed" {
			duration = time.Millisecond
		}

		if mode == "backlog" {
			duration = 20 * time.Millisecond
		}

		connecting, error := async.begin_connect(&r, &task, endpoint, async.deadline_after(&r, duration))
		state.connecting = connecting

		if error == nil {
			if mode == "elapsed" {
				time.sleep(2 * time.Millisecond)
			}

			if mode == "cancel" {
				async.cancel(&r, &task)
			} else {
				async.wake(&r, &task)
			}

			async.start(&r)
			started := time.tick_now()
			// A hang guard: the program fails, and its test with it, only if the
			// task never finished. A loaded host may take longer than any
			// speed bound.
			for intrinsics.atomic_load(&state.done) == 0 {
				if time.tick_since(started) >= 30 * time.Second {
					fmt.eprintfln("%s: the connect task never finished", mode)
					os.exit(1)
				}
				thread.yield()
			}
			async.wait_idle(&r)

			if mode == "cancel" {
				assert(async.close_connect(connecting) == .Handle_Closed)
			} else if mode == "elapsed" {
				assert(state.result == .Deadline_Exceeded)
			} else if mode == "success" {
				assert(state.result == nil)
			} else if mode == "refusal" {
				assert(async.is_network_error(async.error_from_runtime(state.result)))
			}

			pending_count += state.pending

			if mode == "cancel" {
				cancellations += 1
			} else if state.result == nil {
				successes += 1
			} else {
				failures += 1
			}

			if state.result == .Deadline_Exceeded {
				timeouts += 1
			}
		} else {
			assert(async.is_network_error(async.error_from_runtime(error)) && (mode == "refusal" || mode == "backlog"))
			failures += 1
		}

		assert(len(r.scheduler.workers) == 2, "connect changed fixed worker count")
		async.destroy(&r)

		if mode != "refusal" && mode != "backlog" {
			net.close(listener)
		}

		assert(count_fds() == before, "connect lifecycle leaked a native descriptor")
		assert(tracker.current_memory_allocated == 0, "connect lifecycle retained allocator storage")
	}

	fmt.println(
		mode,
		"attempts",
		12,
		"pending",
		pending_count,
		"success",
		successes,
		"failure",
		failures,
		"timeout",
		timeouts,
		"cancelled",
		cancellations,
		"fd_delta",
		count_fds() - before,
		"retained",
		tracker.current_memory_allocated,
	)
}
