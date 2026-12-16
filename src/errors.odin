package async

import "base:runtime"
import "core:crypto/x509"
import "core:fmt"
import "core:io"
import "core:mem"
import "core:net"
import "budget"
import http "http"
import http2 "http/v2"
import rt "runtime"
import tls_api "tls"

// The helpers behind the facades' error model (docs/errors.md).

// Every failure a facade of the root reports, as Odin's packages report
// theirs: the variant says where the error came from, its value says what.
// The runtime's variants come first (Runtime_Error's, plus the core:net
// enums only the facades produce); the others are the causes of the packages
// under the facades, which the handles' *_failure procedures return.
//
// core:net's causes are its per-call enums, listed one by one and kept as
// core:net reported them: compare them with their enum
// (err == net.Dial_Error.Network_Unreachable), because core:net repeats its
// names across them. is_timeout tells any timeout. General_Error's
// Invalid_Config and Already_Initialized are names of a capsule's enum too:
// write them with their type (General_Error.Invalid_Config). Every other
// General_Error member compares bare: err == .Pending, .EOF, .Handle_Closed,
// .Deadline_Exceeded, .Capacity, .Peer_Reset, ...
Error :: union #shared_nil {
	General_Error,
	net.Create_Socket_Error,
	net.Dial_Error,
	net.Listen_Error,
	net.Accept_Error,
	net.Bind_Error,
	net.TCP_Send_Error,
	net.UDP_Send_Error,
	net.TCP_Recv_Error,
	net.UDP_Recv_Error,
	net.Socket_Info_Error,
	net.Socket_Option_Error,
	net.Set_Blocking_Error,
	net.Shutdown_Error,
	net.Connection_Error,
	// A name the resolver could not resolve.
	net.Resolve_Error,
	mem.Allocator_Error,
	Platform_Error,
	// HTTP/1.1 parsing and encoding, and the HTTP-level reasons of HTTP/2 and
	// HTTP/3 (a body over its limit, an invalid status, a lost connection).
	HTTP_Error,
	// The HTTP/2 engine's own refusal, and the RFC 9113 code of a violation
	// it found in the peer's frames.
	HTTP2_Error,
	H2_Error_Code,
	// A content coding the body decoder could not decode.
	Coding_Decode_Error,
	// A budget scope's refusal (Limit_Exceeded, Closed, Depth_Exceeded, ...).
	Budget_Scope_Error,
	// The field of a websocket upgrade answer that was wrong.
	WS_Upgrade_Error,
	// The TLS engine's causes: an alert, a certificate, a handshake message.
	TLS_General_Error,
	TLS_Protocol_Error,
	TLS_Client_Error,
	TLS_Hello_Error,
	TLS_Record_Error,
	TLS_Handshake_Error,
	TLS_Authentication_Error,
	TLS_Cert_Pool_Error,
	TLS_Server_Handshake_Error,
	TLS_IO_Error,
	// A Certificate's: a chain or key that cannot be used, none to serve, a
	// refused call.
	Certificate_Error,
	// A certificate's own validity, as core:crypto/x509 names it: a leaf
	// that expired, is not valid yet or does not allow its use, a
	// certificate that does not parse.
	x509.Error,
}

// A runtime error as the root's Error: the same value, in the union that
// holds the runtime's variants and the facades' causes.
error_from_runtime :: proc(e: Runtime_Error) -> Error {
	if e == nil {
		return nil
	}

	switch cause in e {
	case General_Error:
		return cause
	case net.Create_Socket_Error:
		return cause
	case net.Dial_Error:
		return cause
	case net.Listen_Error:
		return cause
	case net.Accept_Error:
		return cause
	case net.Bind_Error:
		return cause
	case net.TCP_Send_Error:
		return cause
	case net.UDP_Send_Error:
		return cause
	case net.TCP_Recv_Error:
		return cause
	case net.UDP_Recv_Error:
		return cause
	case net.Socket_Info_Error:
		return cause
	case net.Socket_Option_Error:
		return cause
	case net.Set_Blocking_Error:
		return cause
	case net.Shutdown_Error:
		return cause
	case net.Connection_Error:
		return cause
	case mem.Allocator_Error:
		return cause
	case Platform_Error:
		return cause
	}

	return nil
}

// Whether e is General_Error value, which must not be .None (that is the
// nil Error). A tag check and one compare, where e == value compares the
// whole union through a generated procedure: the HTTP/1.1 server asks this
// of every read and write result.
error_is :: #force_inline proc "contextless" (e: Error, value: General_Error) -> bool {
	general, ok := e.(General_Error)

	return ok && general == value
}

// True for any timeout, as Go's net.Error.Timeout() is: this library's
// deadline (.Deadline_Exceeded), every Timeout core:net reports
// (dial, accept, TCP and UDP send and receive), the HTTP-level
// Deadline_Failed, HTTP/2's SETTINGS_TIMEOUT and a TLS server's handshake
// deadline (TLS_IO_Error.Handshake_Timeout).
is_timeout :: proc(e: Error) -> bool {
	#partial switch cause in e {
	case General_Error:
		return rt.is_timeout(cause)
	case net.Dial_Error:
		return rt.is_timeout(cause)
	case net.Accept_Error:
		return rt.is_timeout(cause)
	case net.TCP_Send_Error:
		return rt.is_timeout(cause)
	case net.UDP_Send_Error:
		return rt.is_timeout(cause)
	case net.TCP_Recv_Error:
		return rt.is_timeout(cause)
	case net.UDP_Recv_Error:
		return rt.is_timeout(cause)
	case HTTP_Error:
		return cause == .Deadline_Failed
	case H2_Error_Code:
		return cause == .Settings_Timeout
	case TLS_IO_Error:
		return cause == .Handshake_Timeout
	}

	return false
}

// True when e is a cause core:net reported (one of its per-call enums), as
// core:os's is_platform_error tells a Platform_Error. The runtime's list is
// the one for the socket enums; a resolver failure is only a root cause.
is_network_error :: proc(e: Error) -> bool {
	#partial switch cause in e {
	case net.Create_Socket_Error:
		return rt.is_network_error(cause)
	case net.Dial_Error:
		return rt.is_network_error(cause)
	case net.Listen_Error:
		return rt.is_network_error(cause)
	case net.Accept_Error:
		return rt.is_network_error(cause)
	case net.Bind_Error:
		return rt.is_network_error(cause)
	case net.TCP_Send_Error:
		return rt.is_network_error(cause)
	case net.UDP_Send_Error:
		return rt.is_network_error(cause)
	case net.TCP_Recv_Error:
		return rt.is_network_error(cause)
	case net.UDP_Recv_Error:
		return rt.is_network_error(cause)
	case net.Socket_Info_Error:
		return rt.is_network_error(cause)
	case net.Socket_Option_Error:
		return rt.is_network_error(cause)
	case net.Set_Blocking_Error:
		return rt.is_network_error(cause)
	case net.Connection_Error:
		return rt.is_network_error(cause)
	case net.Shutdown_Error:
		return rt.is_network_error(cause)
	case net.Resolve_Error:
		return true
	}

	return false
}

// An http.Error as the root's Error: its HTTP_Error, or the allocator's error.
http_cause :: proc(e: http.Error) -> Error {
	switch cause in e {
	case HTTP_Error:
		return cause
	case mem.Allocator_Error:
		return cause
	}

	return nil
}

// The HTTP/2 engine's error as the root's Error: each variant is one of the
// root's.
http2_cause :: proc(e: http2.Error) -> Error {
	switch cause in e {
	case HTTP2_Error:
		return cause
	case H2_Error_Code:
		return cause
	case mem.Allocator_Error:
		return cause
	case budget.Scope_Error:
		return cause
	}

	return nil
}

// A TLS error as the root's Error, keeping the engine's cause: its area enum,
// its alert, the transport's or the allocator's error. What has no variant of
// its own here (an io.Error, a certificate or key file's pem or os error) is
// error_from_tls's translation.
tls_cause :: proc(e: TLS_Error) -> Error {
	#partial switch cause in e {
	case nil:
		return nil
	case runtime.Allocator_Error:
		return cause
	case net.TCP_Send_Error:
		return error_from_net(cause)
	case net.TCP_Recv_Error:
		return error_from_net(cause)
	case net.Dial_Error:
		return error_from_net(cause)
	case net.Network_Error:
		return error_from_net(cause)
	case tls_api.General_Error:
		return cause
	case tls_api.Protocol_Error:
		return cause
	case tls_api.Client_Error:
		return cause
	case tls_api.Hello_Error:
		return cause
	case tls_api.Record_Error:
		return cause
	case tls_api.Handshake_Error:
		return cause
	case tls_api.Authentication_Error:
		return cause
	case tls_api.Cert_Pool_Error:
		return cause
	case tls_api.Server_Handshake_Error:
		return cause
	case tls_api.IO_Error:
		return cause
	case tls_api.Certificate_Error:
		return cause
	case x509.Error:
		return cause
	case io.Error:
		if cause == .None {
			return nil
		}
	}

	return error_from_tls(e)
}

// Invalid data from the peer (docs/errors.md, row 19): a malformed frame or
// head, a framing conflict, a coding error, a truncated body. The handle's
// failure says what was wrong.
protocol_failed :: proc() -> Error {
	return net.Connection_Error.Protocol_Failed
}

// A fault in the library's own contract (docs/errors.md, row 21): a capsule
// refusing what the facade built, a bridge fault, an unreachable branch.
internal_fault :: proc(cause := net.Connection_Error.Invalid_Operation) -> Error {
	return error_from_net(cause)
}

// A body decoder's error as the runtime's Error: the peer's coded body (row
// 19), a limit reached (row 7), an allocation (row 9), or a decoder the facade
// misused (row 21). The Coding_Decode_Error itself goes in the failure.
decode_failure :: proc(failure: Coding_Decode_Error) -> Error {
	switch failure {
	case .None:
		return {}
	case .Malformed, .Truncated, .Checksum_Mismatch, .Size_Mismatch, .Trailing_Data:
		return protocol_failed()
	case .Encoded_Limit, .Decoded_Limit, .Metadata_Limit, .Member_Limit, .Memory_Limit:
		return .Capacity
	case .Allocation_Failed:
		return mem.Allocator_Error.Out_Of_Memory
	case .Invalid_State, .Invalid_Config, .Overlapping_Buffers:
		return internal_fault()
	}

	return protocol_failed()
}

// A budget's answer as the runtime's Error (docs/errors.md, rows 1, 8, 9): a
// refusal is .Capacity, a backing failure mem.Allocator_Error.Out_Of_Memory, a
// misused scope .Invalid_Config. The budget.Scope_Error itself belongs in the failure's budget.
budget_failure :: proc(error: budget.Scope_Error) -> Error {
	switch error {
	case .None:
		return {}
	case .Invalid_Config, .Invalid_Handle, .Foreign_Root:
		return General_Error.Invalid_Config
	case .Limit_Exceeded, .Closed, .Depth_Exceeded, .Overflow:
		return .Capacity
	case .Allocation_Failed:
		return mem.Allocator_Error.Out_Of_Memory
	}

	return .Capacity
}

// A budget allocator's answer as the runtime's Error, as budget_failure.
budget_allocator_failure :: proc(error: budget.Error) -> Error {
	switch cause in error {
	case budget.Scope_Error:
		return budget_failure(cause)
	case mem.Allocator_Error:
		return cause
	case budget.Allocator_Error:
		switch cause {
		case .None:
			return {}
		case .Overflow, .Exhausted:
			return .Capacity
		case .Invalid_Config, .Invalid_Handle, .Invalid_Argument, .Invalid_Pointer:
			return General_Error.Invalid_Config
		case .Unsupported_Mode:
			return .Unsupported_Operation
		}
	}

	return {}
}

// The refusals budget allocators made on this thread so far; zero for any
// other allocator. Read it before an allocation, then pass it to
// allocation_failure on the same thread, with no yield between. The count is
// the thread's and not the Binding's: a Binding shared with another thread
// counts that thread's refusals too, which would make its out-of-memory read
// as a refusal here.
budget_rejections :: proc(allocator: mem.Allocator) -> u64 {
	if !budget_charging_allocator(allocator) {
		return 0
	}

	return budget.thread_rejections().count
}

// Whether a scope's refusal can fail allocator's allocations: a Binding's or
// an Arena's allocator.
budget_charging_allocator :: proc(allocator: mem.Allocator) -> bool {
	return budget.is_managed_allocator(allocator) || budget.is_arena_allocator(allocator)
}

// An allocation through allocator that failed with cause: .Capacity when a
// budget allocator refused it (this thread's refusal count moved past before,
// read by budget_rejections), the allocator's own mem.Allocator_Error
// otherwise (.Out_Of_Memory when it gave none; docs/errors.md, rows 8 and 9).
// A budget allocator reports both as .Out_Of_Memory, so the count is what
// tells them apart. A failure struct
// with a budget field takes allocation_failure_budget's second result.
allocation_failure :: proc(
	allocator: mem.Allocator,
	cause: mem.Allocator_Error,
	before: u64,
) -> Error {
	error, _ := allocation_failure_budget(allocator, cause, before)

	return error
}

// allocation_failure, and for a refusal the scope's reason (Limit_Exceeded,
// Closed, ...), which row 8 puts in the failure's budget. .None when the
// budget did not refuse.
allocation_failure_budget :: proc(
	allocator: mem.Allocator,
	cause: mem.Allocator_Error,
	before: u64,
) -> (
	Error,
	budget.Scope_Error,
) {
	if budget_charging_allocator(allocator) {
		refusals := budget.thread_rejections()

		if refusals.count > before {
			return .Capacity, refusals.last
		}
	}

	if cause == nil {
		return mem.Allocator_Error.Out_Of_Memory, .None
	}

	return cause, .None
}

// A teardown or query proc on a handle may run on the handle's task or on no
// task at all (the host's thread, on_done); a call from another task is a
// programming error. Such a proc returns no Error to report it in, and it
// cannot be made safe: the owner may run at the same moment. It panics
// (docs/errors.md, section 4).
owner_or_idle :: proc(task: ^Task, name: string) -> bool {
	// A handle no task owns yet (never bound) takes any caller.
	if task == nil || rt.task_caller(task) != .Other {
		return true
	}

	wrong_task(name)

	return false
}

// The check of an I/O or state-changing proc (docs/errors.md, section 4):
// .Wrong_Task unless the handle's task is the one running. A handle no task
// owns yet (task nil) takes any caller. Nothing is touched before it.
task_check :: proc(task: ^Task) -> Error {
	if task != nil && !is_current_task(task) {
		return .Wrong_Task
	}

	return {}
}

// The check of a resume or on_cancel driver: true on the owning task. From
// another task it is a programming error, reported as wrong_task's panic; the
// handle is left alone.
owner_resume :: proc(task: ^Task, name: string) -> bool {
	if task == nil || is_current_task(task) {
		return true
	}

	wrong_task(name)

	return false
}

// Panics for a void or query proc called from a task that does not own its
// handle. Under `odin test` a test may install wrong_task_probe to observe the
// call instead; the proc then returns without touching the handle.
wrong_task :: proc(name: string, loc := #caller_location) {
	when ODIN_TEST {
		if wrong_task_probe != nil {
			wrong_task_probe(name)
			return
		}
	}

	buffer: [160]u8
	message := fmt.bprintf(
		buffer[:],
		"async: %s called from a task that does not own its handle",
		name,
	)
	ensure(false, message, loc)
}

when ODIN_TEST {
	// Set only by tests, which serialise on it; nil panics as in a release.
	wrong_task_probe: proc(name: string)
}
