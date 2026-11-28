#+build darwin, linux
package async_test

import "base:intrinsics"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import rt "shared:async/runtime"

Exec_State :: struct {
	runtime:   ^rt.Runtime,
	task:      ^rt.Task,
	// listener, accepted, connecting, datagram, then the control.
	fds:       [5]i32,
	// The child's answer, copied: the worker's allocator is not the test's.
	inherited: [64]u8,
	length:    int,
	failure:   string,
	done:      int,
}

// exec_inherited runs a shell that prints each of fds still open in it.
exec_inherited :: proc(fds: []i32) -> (string, bool) {
	command := make([dynamic]string, context.temp_allocator)
	append(&command, "/bin/sh", "-c", `for fd in "$@"; do if [ -e /dev/fd/$fd ]; then echo $fd; fi; done`, "sh")
	for fd in fds {
		append(&command, fmt.tprint(fd))
	}
	state, out, _, error := os.process_exec({command = command[:]}, context.temp_allocator)
	if error != nil || !state.exited || state.exit_code != 0 {
		return "", false
	}
	return strings.trim_space(string(out)), true
}

exec_resume :: proc(data: rawptr) -> rt.Resume_Result {
	s := cast(^Exec_State)data
	defer intrinsics.atomic_store(&s.done, 1)
	task := s.task

	listener, listen_error := rt.listen(s.runtime, task, {net.IP4_Loopback, 0})
	if listen_error.kind != .None {
		s.failure = "listen"
		return .Done
	}
	defer rt.close(listener)
	endpoint, _ := rt.bound_endpoint(listener)
	peer, dial_error := net.dial_tcp(endpoint)
	if dial_error != nil {
		s.failure = "dial"
		return .Done
	}
	defer net.close(peer)
	// Until the connection is in the accept queue, so accept answers at once.
	listener_fd, _ := rt.operation_socket(listener, {}, .Listener, .Read)
	ready := [1]posix.pollfd{{fd = posix.FD(listener_fd), events = {.IN}}}
	if posix.poll(raw_data(ready[:]), 1, 5000) != 1 {
		s.failure = "poll"
		return .Done
	}
	accepted, accept_error := rt.accept(listener, rt.deadline_after(s.runtime, time.Second))
	if accept_error.kind != .None {
		s.failure = "accept"
		return .Done
	}
	defer net.close(accepted)
	connecting, connect_error := rt.begin_connect(s.runtime, task, endpoint, rt.deadline_after(s.runtime, time.Second))
	if connect_error.kind != .None {
		s.failure = "begin_connect"
		return .Done
	}
	defer rt.close_connect(connecting)
	datagram, bind_error := rt.bind_udp(s.runtime, task, {net.IP4_Loopback, 0})
	if bind_error.kind != .None {
		s.failure = "bind_udp"
		return .Done
	}
	defer rt.close(datagram)
	// The control: a descriptor without the flag, which the child must see.
	control, create_error := net.make_unbound_udp_socket(.IP4)
	if create_error != nil || posix.fcntl(posix.FD(control), .SETFD, i32(0)) != 0 {
		s.failure = "control"
		return .Done
	}
	defer net.close(control)

	connecting_fd, _ := rt.operation_socket(connecting._socket, {}, .Connecting, .Write)
	datagram_fd, _ := rt.operation_socket(datagram._socket, {}, .Datagram, .Read)
	s.fds = {i32(listener_fd), i32(accepted), i32(connecting_fd), i32(datagram_fd), i32(control)}
	inherited, ran := exec_inherited(s.fds[:])
	if !ran {
		s.failure = "exec"
		return .Done
	}
	s.length = copy(s.inherited[:], inherited)
	return .Done
}

@(test)
a_child_process_inherits_none_of_the_sockets_the_runtime_creates :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	r: rt.Runtime
	assert(rt.init(&r, {workers = 1, task_capacity = 1, io_capacity = 4}).kind == .None)
	defer rt.destroy(&r)
	s := Exec_State {
		runtime = &r,
	}
	task := rt.Task {
		data   = &s,
		resume = exec_resume,
	}
	s.task = &task
	assert(rt.register(&r, &task).kind == .None)
	assert(rt.wake(&r, &task))
	assert(rt.start(&r).kind == .None)
	began := time.tick_now()
	for intrinsics.atomic_load(&s.done) == 0 {
		assert(time.tick_since(began) < 5 * time.Second)
		thread.yield()
	}
	assert(rt.wait_idle(&r).kind == .None)

	testing.expect_value(t, s.failure, "")
	// Only the control descriptor reaches the child.
	testing.expect_value(t, string(s.inherited[:s.length]), fmt.tprint(s.fds[4]))
}
