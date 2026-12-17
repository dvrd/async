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
	net.Resolve_Error,
	mem.Allocator_Error,
	Platform_Error,
	HTTP_Error,
	HTTP2_Error,
	H2_Error_Code,
	Coding_Decode_Error,
	Budget_Scope_Error,
	WS_Upgrade_Error,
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
	Certificate_Error,
	x509.Error,
}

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

error_is :: #force_inline proc "contextless" (e: Error, value: General_Error) -> bool {
	general, ok := e.(General_Error)

	return ok && general == value
}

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

http_cause :: proc(e: http.Error) -> Error {
	switch cause in e {
	case HTTP_Error:
		return cause
	case mem.Allocator_Error:
		return cause
	}

	return nil
}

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

protocol_failed :: proc() -> Error {
	return net.Connection_Error.Protocol_Failed
}

internal_fault :: proc(cause := net.Connection_Error.Invalid_Operation) -> Error {
	return error_from_net(cause)
}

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

budget_rejections :: proc(allocator: mem.Allocator) -> u64 {
	if !budget_charging_allocator(allocator) {
		return 0
	}

	return budget.thread_rejections().count
}

budget_charging_allocator :: proc(allocator: mem.Allocator) -> bool {
	return budget.is_managed_allocator(allocator) || budget.is_arena_allocator(allocator)
}

allocation_failure :: proc(
	allocator: mem.Allocator,
	cause: mem.Allocator_Error,
	before: u64,
) -> Error {
	error, _ := allocation_failure_budget(allocator, cause, before)

	return error
}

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

owner_or_idle :: proc(task: ^Task, name: string) -> bool {
	if task == nil || rt.task_caller(task) != .Other {
		return true
	}

	wrong_task(name)

	return false
}

task_check :: proc(task: ^Task) -> Error {
	if task != nil && !is_current_task(task) {
		return .Wrong_Task
	}

	return {}
}

owner_resume :: proc(task: ^Task, name: string) -> bool {
	if task == nil || is_current_task(task) {
		return true
	}

	wrong_task(name)

	return false
}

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
	wrong_task_probe: proc(name: string)
}
