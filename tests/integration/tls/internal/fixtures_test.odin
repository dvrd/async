package tls

// Copies of unit-suite helpers (tests/unit/tls) that the in-package
// integration tests use: this suite compiles apart from the unit suite.

import "core:net"
import "core:testing"
import "core:time"
import credentials "credentials"
import credential_store "credentials/store"
import store "credentials/store"

matrix_server_store :: proc(t: ^testing.T, ecdsa: bool) -> ^credential_store.Store {
	if ecdsa {
		return mtls_store(
			t,
			#load("../../tests/testdata/credentials/p256-valid.pem"),
			#load("../../tests/testdata/credentials/p256.pem"),
		)
	}
	return mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
}

matrix_roots :: proc(roots: ^Root_Pool, ecdsa: bool) {
	trust := #load("../../tests/testdata/mtls/root.pem")
	if ecdsa {
		// A self-signed leaf, trusted as its own anchor.
		trust = #load("../../tests/testdata/credentials/p256-valid.pem")
	}

	parsed := engine_root_pool_parse(roots, trust)
	assert(parsed.kind == .None)
}

mtls_store :: proc(t: ^testing.T, cert, key: []u8) -> ^store.Store {
	credential, e := credentials.create(cert, key, {}, context.allocator)
	assert(e == .None)
	owner, se := store.create({}, context.allocator)
	assert(se.kind == .None)
	assert(store.replace(owner, &credential).kind == .None)
	return owner
}

TCP_Test_Work :: struct {
	callback: proc(rawptr),
	data:     rawptr,
}

TCP_Test_Stream :: struct {
	work:                            [dynamic]TCP_Test_Work,
	at:                              int,
	input, output:                   [dynamic]u8,
	input_at:                        int,
	read, write:                     ^net.Async_Operation,
	destination, source:             []u8,
	read_queued, hold_write, closed: bool,
	fragment, max_write:             int,
	read_error, write_error:         net.Network_Error,
	close_calls:                     int,
}

TCP_Test_Result :: struct {
	calls, count: int,
	error:        net.Network_Error,
	detail:       Server_Async_Failure,
}

tcp_test_schedule :: proc(data: rawptr, callback: proc(rawptr), argument: rawptr) {
	s := cast(^TCP_Test_Stream)data
	append(&s.work, TCP_Test_Work{callback, argument})
}

tcp_test_complete :: proc(data: rawptr) {
	op := cast(^net.Async_Operation)data
	op.pending, op._owner = false, nil
	op.callback(op)
}

tcp_test_receive :: proc(data: rawptr) {
	s := cast(^TCP_Test_Stream)data
	s.read_queued = false
	if s.read == nil {
		return
	}
	op := s.read
	n := min(len(s.destination), len(s.input) - s.input_at)
	if s.fragment > 0 {
		n = min(n, s.fragment)
	}
	copy(s.destination, s.input[s.input_at:s.input_at + n])
	s.input_at += n
	op.result.count = n
	if s.input_at == len(s.input) {
		op.result.err = s.read_error
	}
	s.read, s.destination = nil, nil
	tcp_test_complete(op)
}

tcp_test_wake :: proc(s: ^TCP_Test_Stream) {
	if s.read != nil && !s.read_queued && (s.input_at < len(s.input) || s.read_error != nil) {
		s.read_queued = true
		tcp_test_schedule(s, tcp_test_receive, s)
	}
}

tcp_test_send :: proc(s: ^TCP_Test_Stream) {
	op := s.write
	assert(op != nil)
	n := len(s.source)
	if s.max_write > 0 {
		n = min(n, s.max_write)
	}
	append(&s.output, ..s.source[:n])
	op.result = {
		count = n,
		err   = s.write_error,
	}
	s.write, s.source = nil, nil
	tcp_test_schedule(s, tcp_test_complete, op)
}

tcp_test_submit :: proc(
	data: rawptr,
	op: ^net.Async_Operation,
	kind: net.Async_Operation_Kind,
	buffer: []u8,
	deadline: time.Tick,
) -> net.Network_Error {
	s := cast(^TCP_Test_Stream)data
	op.kind, op.pending, op.result, op._owner = kind, true, {}, s
	switch kind {
	case .Read:
		assert(s.read == nil)
		s.read, s.destination = op, buffer
		tcp_test_wake(s)
	case .Write:
		assert(s.write == nil)
		s.write, s.source = op, buffer
		if !s.hold_write {
			tcp_test_send(s)
		}
	case .Close:
		assert(s.read == nil && s.write == nil)
		s.close_calls += 1
		s.closed = true
		tcp_test_schedule(s, tcp_test_complete, op)
	}
	return {}
}

tcp_test_cancel :: proc(data: rawptr, op: ^net.Async_Operation) -> net.Network_Error {
	s := cast(^TCP_Test_Stream)data
	if op == s.read {
		s.read_error = net.Connection_Error.Cancelled
		tcp_test_wake(s)
	} else if op == s.write {
		s.max_write = 1
		s.write_error = net.Connection_Error.Cancelled
		tcp_test_send(s)
	}
	return {}
}

tcp_test_run :: proc(s: ^TCP_Test_Stream) {
	for s.at < len(s.work) {assert(s.at < 100000); w := s.work[s.at]; s.at += 1; w.callback(w.data)}
}

tcp_test_destroy :: proc(s: ^TCP_Test_Stream) {delete(s.work); delete(s.input); delete(s.output)}

tcp_test_io :: proc(op: ^net.Async_Operation) {
	r := cast(^TCP_Test_Result)op.user_data
	r.calls += 1
	r.count = op.result.count
	r.error = op.result.err
}

tcp_test_handshake :: proc(op: ^Server_Async_Handshake_Operation) {
	r := cast(^TCP_Test_Result)op.user_data
	r.calls += 1
	r.error = op.err
	r.detail = op.result
}

tcp_test_op :: proc(r: ^TCP_Test_Result) -> net.Async_Operation {return {callback = tcp_test_io, user_data = r}}
