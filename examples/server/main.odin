package main

import "core:fmt"
import "core:net"
import "core:os"
import "core:sync"
import async "shared:async"

// One request's state, kept in request.user until the request closes.
Request :: struct {
	exchange: async.Exchange_Body,
	answered: bool,
}

Site :: struct {
	task:   async.Task,
	server: async.Server,
	begun:  bool,
	ready:  sync.Sema,
	done:   sync.Sema,
	error:  async.Error,
}

handle :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	state := cast(^Request)r.user
	if async.request_closed(r) {
		if state != nil {
			async.exchange_destroy(&state.exchange)
			free(state)
			r.user = nil
		}
		return .Done
	}
	if state == nil {
		state = new(Request)
		r.user = state
	}
	if state.answered {
		return .Waiting
	}
	body := fmt.tprintf("hello %s\n", async.request_path(r))
	if async.response_exchange_init(w, &state.exchange).kind != .None {
		return .Done
	}
	async.exchange_respond(&state.exchange, {status = 200, content_length = i64(len(body))})
	chunk, _ := async.owned_copy_bounded(transmute([]u8)body, len(body))
	async.exchange_submit(&state.exchange, &chunk)
	async.exchange_finish(&state.exchange)
	async.response_send(w, &state.exchange)
	state.answered = true
	return .Waiting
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
