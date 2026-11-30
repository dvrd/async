package main

import "core:fmt"
import "core:net"
import "core:os"
import "core:sync"
import async "shared:async"

// A websocket echo server at ws://127.0.0.1:8081/ws (HTTP/1.1 upgrade). Set
// websocket = true in the Server_Config and serve TLS to accept the same
// sessions over HTTP/2 and HTTP/3 too.
Session :: struct {
	session: async.WS_Session,
	open:    bool,
}

Site :: struct {
	task:   async.Task,
	server: async.Server,
	begun:  bool,
	ready:  sync.Sema,
	done:   sync.Sema,
	error:  async.Error,
}

echo :: proc(s: ^async.WS_Session, message: ^async.WS_Message, user: rawptr) {
	async.ws_session_message_send(s, message.kind, message.payload)
}

handle :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	state := cast(^Session)r.user
	if async.request_closed(r) {
		if state != nil {
			if state.open {
				async.ws_session_destroy(&state.session)
			}
			free(state)
			r.user = nil
		}
		return .Done
	}
	if async.request_path(r) != "/ws" {
		return .Done
	}
	if state == nil {
		state = new(Session)
		r.user = state
	}
	if state.open {
		return .Waiting
	}
	error := async.server_websocket_accept(r, w, {}, &state.session, {events = {on_message = echo}})
	#partial switch error.kind {
	case .None:
		state.open = true
	case .Pending:
	case:
		return .Done
	}
	return .Waiting
}

resume :: proc(data: rawptr) -> async.Resume_Result {
	site := cast(^Site)data
	if !site.begun {
		site.begun = true
		config := async.Server_Config {
			endpoint = {net.IP4_Loopback, 8081},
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
	fmt.println("echoing at ws://127.0.0.1:8081/ws, press enter to stop")
	stop: [1]byte
	os.read(os.stdin, stop[:])

	async.server_shutdown(&site.server, async.deadline_after(&runtime, 2e9))
	sync.wait(&site.done)
	async.shutdown(&runtime)
	async.join(&runtime)
}
