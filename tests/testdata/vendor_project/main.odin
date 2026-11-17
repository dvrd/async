package main
import async "deps/async"
Job :: struct {
	count: int,
}
advance :: proc(data: rawptr) -> async.Resume_Result {
	job := cast(^Job)data
	job.count += 1

	return .Yield if job.count < 100 else .Done
}
main :: proc() {
	runtime: async.Runtime
	error := async.init(&runtime, {workers = 2, task_capacity = 1, io_capacity = 0})
	assert(error.kind == .None)
	defer async.destroy(&runtime)
	job: Job
	task := async.Task {
		data   = &job,
		resume = advance,
	}

	error = async.spawn(&runtime, &task)
	assert(error.kind == .None)
	error = async.start(&runtime)
	assert(error.kind == .None)
	error = async.wait_idle(&runtime)
	assert(error.kind == .None)
	assert(job.count == 100)
	error = async.unregister(&runtime, &task)
	assert(error.kind == .None)
	async.shutdown(&runtime)
	error = async.join(&runtime)
	assert(error.kind == .None)
}
