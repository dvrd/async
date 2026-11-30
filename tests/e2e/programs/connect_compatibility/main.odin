package main
import "core:net"
import async "fixture:async/runtime"
main :: proc() {
	assert(!async.connect_supported())
	runtime: async.Runtime
	error := async.init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 1})
	assert(error == nil)
	defer async.destroy(&runtime)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	error = async.register(&runtime, &task)
	assert(error == nil)
	_, error = async.begin_connect(&runtime, &task, {net.IP4_Loopback, 80})
	assert(error == .Unsupported_Operation)
	tcp, tcp_error := async.listen(&runtime, &task, {net.IP4_Loopback, 0})
	assert(tcp_error == nil)
	error = async.close(tcp)
	assert(error == nil)

	if async.udp_supported() {
		udp, udp_error := async.bind_udp(&runtime, &task, {net.IP4_Loopback, 0})
		assert(udp_error == nil)
		error = async.close(udp)
		assert(error == nil)
	}

	async.wake(&runtime, &task)
	error = async.start(&runtime)
	assert(error == nil)
	error = async.wait_idle(&runtime)
	assert(error == nil)
}
