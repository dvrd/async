package async

import "core:fmt"
import rt "runtime"

// The helpers behind the facades' error model (docs/errors.md).

// A teardown or query proc on a handle may run on the handle's task or on no
// task at all (the host's thread, on_done); a call from another task is a
// programming error. Such a proc returns no Error to report it in, and it
// cannot be made safe: the owner may run at the same moment. It panics
// (docs/errors.md, section 4).
@(private)
owner_or_idle :: proc(task: ^Task, name: string) -> bool {
	if rt.task_caller(task) != .Other {
		return true
	}
	wrong_task(name)

	return false
}

// Panics for a void or query proc called from a task that does not own its
// handle. Under `odin test` a test may install wrong_task_probe to observe the
// call instead; the proc then returns without touching the handle.
@(private)
wrong_task :: proc(name: string, loc := #caller_location) {
	when ODIN_TEST {
		if wrong_task_probe != nil {
			wrong_task_probe(name)
			return
		}
	}
	buffer: [160]u8
	message := fmt.bprintf(buffer[:], "async: %s called from a task that does not own its handle", name)
	ensure(false, message, loc)
}

when ODIN_TEST {
	// Set only by tests, which serialise on it; nil panics as in a release.
	@(private)
	wrong_task_probe: proc(name: string)
}
