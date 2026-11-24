package async_test

import async "shared:async"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"

Expiry_Probe :: struct {
	r:        async.Runtime,
	task:     async.Task,
	socket:   async.Datagram_Socket,
	deadline: async.Deadline,
	buffer:   [16]u8,
	phase:    int,
	results:  [4]async.Error_Kind,
	finished: sync.Sema,
}

// One expired wait reports one Timeout. The operation after it starts clean.
@(test)
socket_timeout_is_reported_once_and_does_not_fail_the_next_operation :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	p := new(Expiry_Probe)
	defer free(p)
	assert(async.init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> async.Resume_Result {
			p := cast(^Expiry_Probe)data

			if p.phase == 0 {
				// A deadline that is not from this runtime's clock is refused.
				_, _, error := async.receive_udp(p.socket, p.buffer[:], async.Deadline{at = 5})
				p.results[0] = error.kind
				p.deadline = async.deadline_after(&p.r, 30 * time.Millisecond)
				p.phase = 1
			}

			if p.phase == 1 {
				_, _, error := async.receive_udp(p.socket, p.buffer[:], p.deadline)
				if error.kind == .Pending {
					return .Waiting
				}
				p.results[1] = error.kind
				p.phase = 2
			}

			// No datagram ever arrives: with no deadline these can only wait.
			for index in 2 ..< 4 {
				_, _, error := async.receive_udp(p.socket, p.buffer[:])
				p.results[index] = error.kind
			}

			sync.post(&p.finished)

			return .Done
		},
	}

	assert(async.register(&p.r, &p.task).kind == .None)
	bound: async.Error
	p.socket, bound = async.bind_udp(&p.r, &p.task, {net.IP4_Loopback, 0})
	assert(bound.kind == .None)
	assert(async.wake(&p.r, &p.task))
	assert(async.start(&p.r).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.finished, 5 * time.Second))
	assert(async.wait_idle(&p.r).kind == .None)
	testing.expect_value(t, p.results[0], async.Error_Kind.Invalid_Config)
	testing.expect_value(t, p.results[1], async.Error_Kind.Timeout)
	testing.expect_value(t, p.results[2], async.Error_Kind.Pending)
	testing.expect_value(t, p.results[3], async.Error_Kind.Pending)
	testing.expect_value(t, async.destroy(&p.r).kind, async.Error_Kind.None)
}
