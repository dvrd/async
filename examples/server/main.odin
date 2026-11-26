package main

import "core:fmt"
import "core:net"
import "core:os"
import "core:sync"
import async "shared:async"

Site :: struct {
	task:   async.Task,
	server: async.Server,
	begun:  bool,
	ready:  sync.Sema,
	done:   sync.Sema,
	error:  async.Error,
}

handle :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	body := fmt.tprintf("hello %s\n", async.request_path(r))
	// The body is copied and the server sends it: the handler is done. On an
	// error nothing was answered, and .Done answers 500 or resets the stream.
	_ = async.response_text(w, 200, body)
	return .Done
}

resume :: proc(data: rawptr) -> async.Resume_Result {
	site := cast(^Site)data
	if !site.begun {
		site.begun = true
		config := async.Server_Config {
			endpoint = {net.IP4_Loopback, 8080},
		}
		site.error = async.server_begin(&site.server, &site.task, config, handle, site)
		sync.post(&site.ready)
		if site.error.kind != .None {
			return .Done
		}
	}
	return async.server_resume(&site.server)
}

main :: proc() {
	runtime: async.Runtime
	if err := async.init(&runtime, {workers = 2, task_capacity = 256, io_capacity = 512}); err.kind != .None {
		fmt.eprintln(err)
		return
	}
	defer async.destroy(&runtime)
	async.start(&runtime)

	site := new(Site)
	defer free(site)
	site.task = {
		data = site,
		resume = resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.server_cancel(&(cast(^Site)data).server)
		},
		on_done = proc(data: rawptr) {
			site := cast(^Site)data
			async.server_destroy(&site.server)
			sync.post(&site.done)
		},
	}
	async.spawn(&runtime, &site.task)
	sync.wait(&site.ready)
	if site.error.kind != .None {
		fmt.eprintln(site.error)
		return
	}
	fmt.println("serving http://127.0.0.1:8080/, press enter to stop")
	stop: [1]byte
	os.read(os.stdin, stop[:])

	async.server_shutdown(&site.server, async.deadline_after(&runtime, 2e9))
	sync.wait(&site.done)
	async.shutdown(&runtime)
	async.join(&runtime)
}
