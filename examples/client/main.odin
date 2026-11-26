package main

import "core:fmt"
import "core:sync"
import "core:time"
import async "shared:async"

// Fetches http://127.0.0.1:8080/hello (the server example) and prints it.
Fetch :: struct {
	runtime:  ^async.Runtime,
	task:     async.Task,
	client:   async.Client,
	exchange: async.Client_Exchange,
	request:  async.Http_Request,
	begun:    bool,
	status:   int,
	body:     [dynamic]u8,
	error:    async.Error,
	done:     sync.Sema,
}

resume :: proc(data: rawptr) -> async.Resume_Result {
	f := cast(^Fetch)data
	if !f.begun {
		f.begun = true
		config := async.Client_Config {
			dial = {host = "127.0.0.1", port = 8080},
		}
		f.error = async.client_begin(&f.client, &f.task, config)
		if f.error.kind == .None {
			f.request = {
				method = .GET,
				url    = "http://127.0.0.1:8080/hello",
			}
			deadline := async.deadline_after(f.runtime, 10 * time.Second)
			f.error = async.client_exchange_begin(&f.client, &f.exchange, &f.request, -1, deadline)
		}
		if f.error.kind != .None {
			return .Done
		}
	}
	if f.status == 0 {
		head, err := async.client_exchange_head(&f.exchange)
		if err.kind == .Pending {
			return async.client_resume(&f.client)
		}
		if err.kind != .None {
			f.error = err
			return .Done
		}
		f.status = head.status
	}
	buffer: [1024]u8
	for {
		n, err := async.client_exchange_read(&f.exchange, buffer[:])
		#partial switch err.kind {
		case .None:
			append(&f.body, ..buffer[:n])
			continue
		case .Pending:
			return async.client_resume(&f.client)
		case .Peer_Closed:
		case:
			f.error = err
		}
		return .Done
	}
}

main :: proc() {
	runtime: async.Runtime
	if err := async.init(&runtime, {workers = 2, task_capacity = 64, io_capacity = 128}); err.kind != .None {
		fmt.eprintln(err)
		return
	}
	defer async.destroy(&runtime)
	async.start(&runtime)

	f := new(Fetch)
	defer free(f)
	f.runtime = &runtime
	f.task = {
		data = f,
		resume = resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.client_cancel(&(cast(^Fetch)data).client)
		},
		on_done = proc(data: rawptr) {
			f := cast(^Fetch)data
			async.client_exchange_destroy(&f.exchange)
			async.client_destroy(&f.client)
			sync.post(&f.done)
		},
	}
	async.spawn(&runtime, &f.task)
	sync.wait(&f.done)
	if f.error.kind != .None {
		fmt.eprintln(f.error)
	} else {
		fmt.printf("%d %s", f.status, string(f.body[:]))
	}
	delete(f.body)
	async.shutdown(&runtime)
	async.join(&runtime)
}
