package async_e2e

import "base:runtime"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"
import tls "shared:async/tls"

TLS_H1_Counter :: struct {
	task:     async.Task,
	r:        ^async.Runtime,
	socket:   async.Socket,
	accept:   async.Accept_TLS_Config,
	stream:   async.Stream,
	conn:     async.H1_Server,
	step:     enum { Begin, Handshake, Serve, Done },
	resumes:  int,
	requests: int,
	hold, shut:       bool,
	calls, closed:    int,
	staging_held:     int,
	finished: sync.Sema,
	pool:     ^async.TLS_Record_Pool,
	records:  async.TLS_Record_Source,
}

tls_h1_counter_handler :: proc(c: ^async.H1_Server, request: ^async.H1_Request, user: rawptr) -> async.Resume_Result {
	s := cast(^TLS_H1_Counter)user
	if request.closed {
		s.closed += 1
		return .Done
	}
	if s.hold {
		s.calls += 1
		if !s.shut {
			s.shut = true
			async.h1_server_shutdown(c, async.deadline_after(s.r, time.Millisecond))
			time.sleep(5 * time.Millisecond)
		}
		return .Waiting
	}
	if s.stream._tls != nil && s.stream._tls.staging != nil {
		s.staging_held += 1
	}
	s.requests += 1
	_, _ = async.h1_respond_bytes(c, 200, nil, transmute([]u8)string("hello"))
	return .Done
}

tls_h1_counter_resume :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^TLS_H1_Counter)data
	for {
		switch s.step {
		case .Begin:
			records: async.TLS_Records
			if s.pool != nil {
				records = async.tls_record_source_init(&s.records, s.pool, {})
			}
			assert(async.accept_tls_begin_records(&s.stream, &s.task, s.socket, s.accept, records) == nil)
			s.step = .Handshake
		case .Handshake:
			error := async.accept_tls_finish(&s.stream)
			if error == .Pending {
				switch async.accept_tls_wait(&s.stream) {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				}
				continue
			}
			assert(error == nil)
			assert(async.h1_server_begin(&s.conn, &s.task, &s.stream, {}, tls_h1_counter_handler, s) == nil)
			s.step = .Serve
		case .Serve:
			sync.atomic_add(&s.resumes, 1)
			result := async.h1_server_resume(&s.conn)
			if result != .Done {
				return result
			}
			async.h1_server_destroy(&s.conn)
			s.step = .Done
		case .Done:
			if result := async.stream_teardown(&s.stream); result != .Done {
				return result
			}
			async.stream_destroy(&s.stream)
			sync.post(&s.finished)
			return .Done
		}
	}
}

@(test)
h1_over_tls_serves_a_pipelined_burst_in_about_one_resume :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	defer testing.expect(t, async.certificate_destroy(store) == nil)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()
	gauge: async.Load_Gauge
	pool: async.TLS_Record_Pool
	pool_region := tls_pool_test_begin(&pool, &gauge, 4)
	defer free_pool_region(pool_region)
	defer async.tls_record_pool_destroy(&pool)
	s := new(TLS_H1_Counter, allocator)
	defer free(s, allocator)
	s.r = &r
	s.pool = &pool
	s.accept = {certificates = {store}, next_protos = []string{async.ALPN_HTTP1}}
	s.task = {data = s, resume = tls_h1_counter_resume, on_cancel = proc(_: rawptr) -> async.Resume_Result {return .Done}}
	assert(async.register(&r, &s.task) == nil)
	adopted: async.Runtime_Error
	s.socket, adopted = async.adopt(&r, &s.task, accepted)
	assert(adopted == nil)
	assert(async.wake(&r, &s.task))

	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator)
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(roots)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = client
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	config := tls.Config{server_name = SERVER_NAME, root_cas = roots.roots[:roots.count], next_protos = []string{"http/1.1"}}
	assert(tls.client(conn, net.tcp_connection(transport), config, allocator) == nil)
	assert(tls.handshake_until(conn, time.time_add(time.now(), 5 * time.Second)) == nil)

	BURST :: 8
	request := "GET /a HTTP/1.1\r\nHost: a\r\n\r\n"
	read_answers :: proc(conn: ^tls.Conn, count: int) -> int {
		buffer: [8192]u8
		got := 0
		text: [dynamic]u8
		defer delete(text)
		for got < count {
			n, error := tls.read(conn, buffer[:])
			if error != nil || n <= 0 do break
			append(&text, ..buffer[:n])
			got = strings.count(string(text[:]), "hello")
		}
		return got
	}
	_, _ = tls.write(conn, transmute([]u8)request)
	testing.expect_value(t, read_answers(conn, 1), 1)
	time.sleep(50 * time.Millisecond)
	before := sync.atomic_load(&s.resumes)
	burst := strings.repeat(request, BURST, allocator)
	defer delete(burst, allocator)
	_, _ = tls.write(conn, transmute([]u8)burst)
	testing.expect_value(t, read_answers(conn, BURST), BURST)
	time.sleep(50 * time.Millisecond)
	resumes := sync.atomic_load(&s.resumes) - before
	testing.expectf(t, resumes <= 3, "%d resumes for a burst of %d", resumes, BURST)
	tls.conn_close(conn)
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second))
	testing.expect_value(t, s.requests, BURST + 1)
	testing.expect_value(t, s.staging_held, 0)
	end_runtime(t, &r)
}

@(test)
h1_over_tls_past_the_shutdown_deadline_calls_the_handler_at_most_once_more :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	defer testing.expect(t, async.certificate_destroy(store) == nil)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()
	s := new(TLS_H1_Counter, allocator)
	defer free(s, allocator)
	s.r, s.hold = &r, true
	s.accept = {certificates = {store}, next_protos = []string{async.ALPN_HTTP1}}
	s.task = {data = s, resume = tls_h1_counter_resume, on_cancel = proc(_: rawptr) -> async.Resume_Result {return .Done}}
	assert(async.register(&r, &s.task) == nil)
	adopted: async.Runtime_Error
	s.socket, adopted = async.adopt(&r, &s.task, accepted)
	assert(adopted == nil)
	assert(async.wake(&r, &s.task))

	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator)
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(roots)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	transport := new(net.TCP_Connection, allocator)
	defer free(transport, allocator)
	transport.socket = client
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	config := tls.Config{server_name = SERVER_NAME, root_cas = roots.roots[:roots.count], next_protos = []string{"http/1.1"}}
	assert(tls.client(conn, net.tcp_connection(transport), config, allocator) == nil)
	assert(tls.handshake_until(conn, time.time_add(time.now(), 5 * time.Second)) == nil)
	_, _ = tls.write(conn, transmute([]u8)string("GET /held HTTP/1.1\r\nHost: a\r\n\r\n"))
	buffer: [64]u8
	for {
		n, error := tls.read(conn, buffer[:])
		if error != nil || n <= 0 do break
	}
	tls.conn_close(conn)
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second))
	testing.expectf(t, s.calls <= 2, "%d handler calls", s.calls)
	testing.expect_value(t, s.closed, 1)
	end_runtime(t, &r)
}
