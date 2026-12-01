package main

// The server that the conformance suites run against (task interop:h2spec,
// task interop:autobahn). It serves through the root facade, as Saba does:
//
//   conform h2 ADDRESS   HTTP/2 over cleartext with prior knowledge, for
//                        h2spec. Every request's body is read to its end, then
//                        answered 200 with a short text body.
//   conform ws ADDRESS   HTTP/1.1 with websocket upgrades on every path, for
//                        Autobahn|Testsuite: each message is echoed back.
//
// ADDRESS is an IPv4 address; the port is picked. The program prints
// "READY ADDRESS:PORT" once it listens and stops at end of input.

import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:sync"
import "core:time"
import async "shared:async"

Mode :: enum {
	H2,
	WS,
}

Site :: struct {
	task:     async.Task,
	server:   async.Server,
	runtime:  ^async.Runtime,
	mode:     Mode,
	endpoint: net.Endpoint,
	begun:    bool,
	ready:    sync.Sema,
	done:     sync.Sema,
	error:    async.Error,
}

Session :: struct {
	session: async.WS_Session,
	open:    bool,
}

// A body big enough that a flow-control window of one octet splits it
// (h2spec 6.9.1, 6.9.2).
H2_BODY :: "conformance response body: h2spec reads this over HTTP/2.\n"

// Autobahn's largest case (9.x) sends 16 MiB in one message and in one
// frame; the echo holds one such message queued. 9.3.1 and 9.4.1 split a
// 4 MiB message into 64-octet fragments, 65537 frames in all; max_fragments
// may reach max_message_bytes, so the program allows one per byte.
WS_BYTES :: 16 * mem.Megabyte + 64 * mem.Kilobyte
WS_FRAGMENTS :: WS_BYTES

handle_h2 :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	if async.request_closed(r) {
		return .Done
	}
	buffer: [4096]u8
	for {
		_, error := async.request_body_read(r, buffer[:])
		switch error {
		case nil:
			continue
		case .Pending:
			return .Waiting
		case .EOF:
		case:
			return .Done
		}
		break
	}
	if async.response_text(w, 200, H2_BODY) != nil {
		return .Done
	}
	return .Waiting
}

echo :: proc(s: ^async.WS_Session, message: ^async.WS_Message, user: rawptr) {
	async.ws_session_message_send(s, message.kind, message.payload)
}

any_origin :: proc(origin: string, user: rawptr) -> bool {
	return true
}

handle_ws :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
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
	if state == nil {
		state = new(Session)
		r.user = state
	}
	if state.open {
		return .Waiting
	}
	config := async.WS_Session_Config {
		max_frame_bytes   = WS_BYTES,
		max_message_bytes = WS_BYTES,
		max_output_bytes  = WS_BYTES,
		max_fragments     = WS_FRAGMENTS,
		events            = {on_message = echo},
	}
	switch async.ws_accept(r, w, {origin = any_origin}, &state.session, config) {
	case nil:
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
			endpoint = site.endpoint,
		}
		handler: async.Handler = handle_ws
		if site.mode == .H2 {
			config.protocols = {.H2}
			config.http2.limits = async.H2_SERVER_DEFAULT_LIMITS
			// h2spec checks that a window of one octet still moves one
			// octet of DATA; the default would hold the body back until
			// the window reaches DATA_FRAME_MIN.
			config.http2.limits.data_frame_min_bytes = 1
			handler = handle_h2
		}
		site.error = async.server_begin(&site.server, &site.task, config, handler, site)
		sync.post(&site.ready)
		if site.error != nil {
			return .Done
		}
	}
	return async.server_resume(&site.server)
}

main :: proc() {
	if len(os.args) != 3 || (os.args[1] != "h2" && os.args[1] != "ws") {
		fmt.eprintln("usage: conform h2|ws ADDRESS")
		os.exit(2)
	}
	address, parsed := net.parse_ip4_address(os.args[2])
	if !parsed {
		fmt.eprintln("conform: not an IPv4 address:", os.args[2])
		os.exit(2)
	}

	runtime: async.Runtime
	if err := async.init(&runtime, {workers = 2, task_capacity = 512, io_capacity = 1024}); err != nil {
		fmt.eprintln(err)
		os.exit(1)
	}
	defer async.destroy(&runtime)
	async.start(&runtime)

	site := new(Site)
	defer free(site)
	site.runtime = &runtime
	site.mode = .H2 if os.args[1] == "h2" else .WS
	site.endpoint = {address, 0}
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
	if site.error != nil {
		fmt.eprintln("conform: server_begin:", site.error)
		os.exit(1)
	}
	fmt.printfln("READY %s:%d", os.args[2], async.server_port(&site.server))
	os.flush(os.stdout)

	input: [256]u8
	for {
		n, err := os.read(os.stdin, input[:])
		if n <= 0 || err != nil {
			break
		}
	}
	async.server_shutdown(&site.server, async.deadline_after(&runtime, 2 * time.Second))
	sync.wait(&site.done)
	async.shutdown(&runtime)
	async.join(&runtime)
}
