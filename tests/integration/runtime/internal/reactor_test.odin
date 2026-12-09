#+build darwin, linux
package async_runtime

import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"

// close_slot_locked detaches a descriptor before it closes it. A dup of a
// socket that stays open (the HTTP/3 client watches its lane through one)
// otherwise keeps its epoll interest, and the next dup, which usually gets the
// same number, fails to adopt with EEXIST.
@(test)
closing_an_adopted_dup_lets_the_next_dup_adopt :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	owner := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Waiting},
	}

	assert(register(&r, &owner) == nil)
	socket, socket_error := net.make_unbound_udp_socket(.IP4)
	assert(socket_error == nil)

	for round in 0 ..< 8 {
		duplicate := posix.dup(posix.FD(socket))
		assert(duplicate >= 0)
		handle, error := adopt_udp(&r, &owner, net.UDP_Socket(duplicate))

		if !testing.expectf(t, error == nil, "round %d: %v", round, error) {
			break
		}

		assert(close(handle) == nil)
	}

	net.close(socket)
	assert(unregister(&r, &owner) == nil)
	assert(destroy(&r) == nil)
}

Lost_Wake_Case :: struct {
	runtime:     Runtime,
	task:        Task,
	uses_socket: bool,
	socket:      Datagram_Socket,
	deadline:    Deadline,
	armed:       bool,
	result:      Error,
	done:        bool,
}

// Spins until the worker's dedicated poller sleeps in the kernel with no
// deadline: its timeout was computed before the deadline this task arms next.
// Without a dedicated poller only the worker polls its reactor, between
// callbacks, so it computes the timeout after the callback armed it.
wait_for_blocked_poller :: proc(r: ^Runtime) {
	for {
		sync.lock(&r.reactors[0].mu)
		blocked := r.reactors[0].poll_until == max(i64)
		sync.unlock(&r.reactors[0].mu)

		if blocked {
			return
		}

		thread.yield()
	}
}

run_lost_wake_case :: proc(t: ^testing.T, c: ^Lost_Wake_Case) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r := &c.runtime
	assert(init(r, {workers = 1, task_capacity = 2, io_capacity = 2, dedicated_poller = true}) == nil)
	c.task.data = c
	assert(register(r, &c.task) == nil)

	if c.uses_socket {
		socket, error := bind_udp(r, &c.task, {net.IP4_Loopback, 0})
		assert(error == nil)
		c.socket = socket
	}

	assert(wake(r, &c.task))
	assert(start(r) == nil)

	for !sync.atomic_load(&c.done) {
		thread.yield()
	}

	shutdown(r)
	assert(destroy(r) == nil)
}

lost_wake_sleep_resume :: proc(data: rawptr) -> Resume_Result {
	c := cast(^Lost_Wake_Case)data

	if !c.armed {
		wait_for_blocked_poller(&c.runtime)
		c.armed = true
		c.deadline = deadline_after(&c.runtime, 20 * time.Millisecond)
		c.result = sleep_until(&c.runtime, c.deadline)

		if c.result == .Pending {
			return .Waiting
		}
	} else {
		c.result = sleep_until(&c.runtime, c.deadline)
	}

	sync.atomic_store(&c.done, true)
	return .Done
}

lost_wake_socket_resume :: proc(data: rawptr) -> Resume_Result {
	c := cast(^Lost_Wake_Case)data

	if !c.armed {
		wait_for_blocked_poller(&c.runtime)
		c.armed = true
		c.deadline = deadline_after(&c.runtime, 20 * time.Millisecond)
		c.result = wait_datagram(c.socket, true, false, c.deadline)

		if c.result == .Pending {
			return .Waiting
		}
	} else {
		buffer: [1]u8
		_, _, c.result = receive_udp(c.socket, buffer[:], c.deadline)
	}

	assert(close_datagram(c.socket) == nil)
	sync.atomic_store(&c.done, true)
	return .Done
}

// The poller computed an infinite timeout before the sleep existed.
// Only the interrupt the sleep issues ends that wait; without it the deadline
// never fires and the test hangs to its fail timeout.
@(test)
sleep_interrupts_a_poller_blocked_without_a_deadline :: proc(t: ^testing.T) {
	c := Lost_Wake_Case {
		task = { resume = lost_wake_sleep_resume },
	}
	run_lost_wake_case(t, &c)
	testing.expectf(t, c.result == nil, "%v", c.result)
}

@(test)
socket_wait_interrupts_a_poller_blocked_without_a_deadline :: proc(t: ^testing.T) {
	c := Lost_Wake_Case {
		task        = { resume = lost_wake_socket_resume },
		uses_socket = true,
	}
	run_lost_wake_case(t, &c)
	testing.expectf(t, c.result == General_Error.Deadline_Exceeded, "%v", c.result)
}

Sleep_Rounds :: struct {
	r:          ^Runtime,
	deadline:   Deadline,
	armed:      bool,
	rounds:     int,
	interrupts: u64,
	done:       bool,
}

// With one worker nobody polls while the task runs, so arming a deadline has
// no poller to wake.
@(test)
sleeping_with_one_worker_issues_no_interrupt :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	rounds := Sleep_Rounds {
		r = &r,
	}
	task := Task {
		data = &rounds,
		resume = proc(data: rawptr) -> Resume_Result {
			s := cast(^Sleep_Rounds)data

			if s.rounds == 0 && !s.armed {
				s.interrupts = sync.atomic_load(&s.r.reactors[0].interrupts)
			}

			for s.rounds < 100 {
				if !s.armed {
					s.deadline = deadline_after(s.r, time.Millisecond)
					s.armed = true
				}

				error := sleep_until(s.r, s.deadline)

				if error == .Pending {
					return .Waiting
				}

				assert(error == nil)
				s.armed = false
				s.rounds += 1
			}

			s.interrupts = sync.atomic_load(&s.r.reactors[0].interrupts) - s.interrupts
			sync.atomic_store(&s.done, true)
			return .Done
		},
	}
	assert(register(&r, &task) == nil)
	assert(wake(&r, &task))
	assert(start(&r) == nil)

	for !sync.atomic_load(&rounds.done) {
		thread.yield()
	}

	testing.expect_value(t, rounds.interrupts, 0)
	shutdown(&r)
	assert(destroy(&r) == nil)
}
