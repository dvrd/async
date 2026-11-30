package async

import "core:net"
import "core:sync"
import "core:testing"
import "core:time"

@(private = "file")
H3_Watch_Probe :: struct {
	r:           Runtime,
	task:        Task,
	l:           H3_Listener,
	store:       ^Certificate,
	begun:       bool,
	begin_error: Error,
	resumes:     int,
	yields:      int,
	ended:       bool,
	error:       Error,
	kept:        bool,
	cleared:     bool,
	done:        sync.Sema,
}

@(private = "file")
H3_Cancel_Probe :: struct {
	r:           Runtime,
	task:        Task,
	l:           H3_Listener,
	store:       ^Certificate,
	begin_error: Error,
	cancelled:   Resume_Result,
	kept:        bool,
	resumed:     Resume_Result,
	waiting:     bool,
	freed:       bool,
	began:       sync.Sema,
	done:        sync.Sema,
}

// The listener's watched socket closed under it: the wait fails, and the
// listener closes instead of yielding in a loop. It stays a listener until
// h3_listener_destroy, which clears h3_listener_failure with the rest.
@(test)
h3_listener_ends_when_its_wait_fails :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	p := new(H3_Watch_Probe)
	defer free(p)
	store, loaded := certificate_from_pem(
		#load("../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../tests/testdata/credentials/rsa2048.pem"),
		context.allocator,
	)
	testing.expectf(t, loaded == nil, "credentials: %v", loaded)
	p.store = store
	testing.expect(t, init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 8}).kind == .None)
	testing.expect(t, start(&p.r).kind == .None)
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Watch_Probe)data
			if !p.begun {
				p.begun = true
				config := H3_Listener_Config {
					endpoint    = {net.IP4_Loopback, 0},
					get_certificate      = probe_certificate,
					get_certificate_user = p.store,
				}
				handler :: proc(l: ^H3_Listener, request: ^H3_Request, user: rawptr) -> Resume_Result {
					return .Done
				}
				p.begin_error = h3_listener_begin(&p.l, &p.task, config, handler, nil)
				if p.begin_error.kind != .None {
					return .Done
				}
				_ = close(p.l._watch)
			}
			p.resumes += 1
			if p.resumes > 200 {
				h3_listener_destroy(&p.l)
				return .Done
			}
			result := h3_listener_resume(&p.l)
			switch result {
			case .Yield:
				p.yields += 1
			case .Done:
				p.ended = true
				p.error = h3_listener_failure(&p.l).error
				p.kept = p.l._self == &p.l
				h3_listener_destroy(&p.l)
				p.cleared = h3_listener_failure(&p.l).error.kind == .None && p.l._self == nil
			case .Waiting:
			}
			return result
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			h3_listener_destroy(&(cast(^H3_Watch_Probe)data).l)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3_Watch_Probe)data).done)},
	}
	testing.expect(t, spawn(&p.r, &p.task).kind == .None)
	finished := sync.sema_wait_with_timeout(&p.done, 10 * time.Second)
	testing.expect(t, finished, "the listener task finished")
	if !finished {
		_ = cancel(&p.r, &p.task)
		_ = sync.sema_wait_with_timeout(&p.done, 5 * time.Second)
	}
	testing.expect_value(t, p.begin_error.kind, Error_Kind.None)
	testing.expectf(t, p.ended, "the listener ended (%d resumes, %d yields)", p.resumes, p.yields)
	testing.expectf(t, p.yields <= 4, "yielded %d times", p.yields)
	testing.expectf(t, p.error.kind != .None, "h3_listener_failure says why: %v", p.error)
	testing.expect(t, p.kept, "the failed listener stays until h3_listener_destroy")
	testing.expect(t, p.cleared, "h3_listener_destroy clears it, its error included")
	testing.expect(t, wait_idle(&p.r).kind == .None)
	shutdown(&p.r)
	testing.expect(t, join(&p.r).kind == .None)
	testing.expect(t, destroy(&p.r).kind == .None)
	testing.expect(t, certificate_destroy(store) == nil)
}

// h3_listener_cancel, the task's on_cancel, closes the listener at once and
// leaves it for h3_listener_destroy, which on_done calls: the listener stays
// valid in between and its resume says .Done.
@(test)
h3_listener_cancel_closes_and_destroy_frees :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	p := new(H3_Cancel_Probe)
	defer free(p)
	store, loaded := certificate_from_pem(
		#load("../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../tests/testdata/credentials/rsa2048.pem"),
		context.allocator,
	)
	testing.expectf(t, loaded == nil, "credentials: %v", loaded)
	p.store = store
	testing.expect(t, init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 8}).kind == .None)
	testing.expect(t, start(&p.r).kind == .None)
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Cancel_Probe)data
			if p.l._self == nil {
				config := H3_Listener_Config {
					endpoint    = {net.IP4_Loopback, 0},
					get_certificate      = probe_certificate,
					get_certificate_user = p.store,
				}
				handler :: proc(l: ^H3_Listener, request: ^H3_Request, user: rawptr) -> Resume_Result {
					return .Done
				}
				p.begin_error = h3_listener_begin(&p.l, &p.task, config, handler, nil)
				if p.begin_error.kind != .None {
					sync.post(&p.began)
					return .Done
				}
			}
			result := h3_listener_resume(&p.l)
			// Cancel once the listener waits on its socket: a cancelled task's
			// wait fails, and the listener would close itself instead.
			if result == .Waiting && !p.waiting {
				p.waiting = true
				sync.post(&p.began)
			}
			return result
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			p := cast(^H3_Cancel_Probe)data
			p.cancelled = h3_listener_cancel(&p.l)
			p.kept = p.l._self == &p.l
			p.resumed = h3_listener_resume(&p.l)
			return p.cancelled
		},
		on_done = proc(data: rawptr) {
			p := cast(^H3_Cancel_Probe)data
			h3_listener_destroy(&p.l)
			p.freed = p.l._self == nil
			sync.post(&p.done)
		},
	}
	testing.expect(t, spawn(&p.r, &p.task).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.began, 10 * time.Second), "the listener began")
	testing.expect_value(t, p.begin_error.kind, Error_Kind.None)
	testing.expect_value(t, cancel(&p.r, &p.task).kind, Error_Kind.None)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 10 * time.Second), "the listener task finished")
	testing.expect_value(t, p.cancelled, Resume_Result.Done)
	testing.expect(t, p.kept, "the listener stays until h3_listener_destroy")
	testing.expect_value(t, p.resumed, Resume_Result.Done)
	testing.expect(t, p.freed, "h3_listener_destroy zeroed the listener")
	testing.expect(t, wait_idle(&p.r).kind == .None)
	shutdown(&p.r)
	testing.expect(t, join(&p.r).kind == .None)
	testing.expect(t, destroy(&p.r).kind == .None)
	testing.expect(t, certificate_destroy(store) == nil)
}

// Serves the certificate get_certificate_user points at: the probes build
// their listener config in a resume, which no slice of theirs outlives.
probe_certificate :: proc(hello: ^Client_Hello_Info, user: rawptr) -> ^Certificate {
	return cast(^Certificate)user
}
