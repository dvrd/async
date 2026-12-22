package tls

import "base:runtime"
import "core:crypto/x509"
import "core:io"
import "core:net"
import "core:os"
import "core:sync"
import "core:sys/posix"
import "core:time"

@(require_results)
client_handshake :: proc(
	socket:               ^Socket,
	net_socket:           net.TCP_Socket,
	host_name:            string,
	trust_roots:          []^x509.Certificate,
	alpn_protocols:       []Alpn_Protocols = nil,
	unsafe_skip_verify:   bool = false,
	unsafe_secret_logger: ^os.File = nil,
	allocator:            runtime.Allocator = context.allocator,
	handshake_timeout:    time.Duration = 0,
) -> Error {
	if handshake_timeout < 0 {
		return General_Error.Invalid_Config
	}

	if err := net.set_blocking(net_socket, true); err != nil {
		return General_Error.Nonblocking_Socket
	}

	err := socket_engine_handshake(
		socket,
		net_socket,
		host_name,
		trust_roots,
		alpn_protocols,
		unsafe_skip_verify,
		unsafe_secret_logger,
		allocator,
		handshake_timeout,
	)
	return socket_set_error(socket, err)
}

@(require_results)
socket_engine_handshake :: proc(
	socket:               ^Socket,
	net_socket:           net.TCP_Socket,
	host_name:            string,
	trust_roots:          []^x509.Certificate,
	alpn_protocols:       []Alpn_Protocols,
	unsafe_skip_verify:   bool,
	unsafe_secret_logger: ^os.File,
	allocator:            runtime.Allocator,
	handshake_timeout:    time.Duration,
) -> Error {
	assert(handshake_timeout >= 0)

	if len(host_name) > SNI_MAX_HOSTNAME_SIZE {
		return General_Error.Invalid_SNI_Hostname
	}

	state := &socket._state
	socket.fd = net_socket
	socket.alpn_protocol = .None
	state.allocator = allocator
	state.err = nil
	state.handshaked = false
	state.rx_closed = false
	state.conn = nil
	state.read_deadline = {}
	state.write_deadline = {}
	state.read_timeout_caller = socket_timeout_read(net_socket, .RCVTIMEO)
	state.write_timeout_caller = socket_timeout_read(net_socket, .SNDTIMEO)
	sync.atomic_store(&state.closing, false)
	sync.atomic_store(&state.closed, false)
	sync.atomic_store(&state.key_update_owed, false)
	sync.atomic_store(&state.rx_dead, false)
	sync.atomic_store(&state.tx_dead, false)

	names := make([]string, len(alpn_protocols), allocator) or_return
	defer delete(names, allocator)
	for protocol, i in alpn_protocols {
		names[i] = ALPN_STRINGS[protocol]

		if len(names[i]) == 0 {
			return io.Error.Short_Buffer
		}
	}

	conn := new(Conn, allocator) or_return
	conn.transport = {
		data = socket,
		read = socket_transport_read,
		write = socket_transport_write,
		close = socket_transport_close,
		set_read_deadline = socket_transport_set_read_deadline,
		set_write_deadline = socket_transport_set_write_deadline,
	}

	conn.config = {
		server_name          = host_name,
		root_cas             = trust_roots,
		next_protos          = names,
		offer                = .Upstream,
		insecure_skip_verify = unsafe_skip_verify,
		key_log_writer       = unsafe_secret_logger,
		no_system_roots      = true,
		handshake_timeout    = handshake_timeout,
	}

	conn.phase = .Handshake_Pending
	conn.allocator = allocator
	conn.upstream_client = true
	conn.defer_key_updates = true

	if failure := engine_handshake(conn); failure != nil {
		socket_engine_release(conn, allocator)
		return socket_handshake_error(failure)
	}

	socket.cipher_suite = conn.server_parameters.cipher_suite
	selected := string(conn.alpn_selected[:conn.alpn_selected_size])

	for candidate in alpn_protocols {
		if selected == ALPN_STRINGS[candidate] {
			socket.alpn_protocol = candidate
			break
		}
	}

	conn.config = { offer = .Upstream }
	state.conn = conn
	state.handshaked = true
	return nil
}

socket_engine_release :: proc(conn: ^Conn, allocator: runtime.Allocator) {
	if conn == nil {
		return
	}

	application_clear(&conn.application)
	handshake_keys_clear(conn)
	free(conn, allocator)
}

@(require_results)
socket_engine_send :: proc(socket: ^Socket, buf: []byte) -> (n: int, err: Error) {
	state := &socket._state
	sync.guard(&state.tx_lock)

	if state.conn == nil {
		return 0, io.Error.Closed
	}

	if sync.atomic_load(&state.tx_dead) {
		return 0, io.Error.Unknown
	}

	for n < len(buf) {
		socket_engine_owed_key_update(socket) or_return

		count := min(MAX_PLAINTEXT_SIZE, len(buf) - n)
		written, failure := application_write_records(state.conn, buf[n:][:count])
		n += written
		if failure != nil {
			return n, socket_engine_failure(socket, socket_io_error(failure))
		}
	}

	return n, nil
}

@(require_results)
socket_engine_recv :: proc(socket: ^Socket, buf: []byte) -> (n: int, err: Error) {
	state := &socket._state
	sync.guard(&state.rx_lock)

	conn := state.conn

	if conn == nil {
		return 0, io.Error.Closed
	}

	if sync.atomic_load(&state.rx_dead) {
		return 0, io.Error.Unknown
	}

	received, failure := application_read_records(conn, buf)

	if conn.application.key_update_pending {
		conn.application.key_update_pending = false
		sync.atomic_store(&state.key_update_owed, true)
		if sync.mutex_try_lock(&state.tx_lock) {
			update := socket_engine_owed_key_update(socket)
			sync.mutex_unlock(&state.tx_lock)
			if update != nil && failure == nil {
				return received, update
			}
		}
	}

	if failure == nil && socket_peer_rekey_due(state, &conn.application.receive) {
		sync.atomic_store(&state.peer_key_update_owed, true)
		if sync.mutex_try_lock(&state.tx_lock) {
			update := socket_engine_owed_key_update(socket)
			sync.mutex_unlock(&state.tx_lock)
			if update != nil {
				return received, update
			}
		}
	}

	if failure == nil {
		return received, nil
	}

	switch failure {
	case .Close_Notify:
		return 0, Protocol_Error.Close_Notify
	case io.Error.No_Progress:
		sync.atomic_store(&state.rx_dead, true)
		return 0, io.Error.No_Progress
	case .Invalid_Post_Handshake, .Post_Handshake_Oversized:
		if conn.application.post_handshake[0] != u8(Handshake_Type.Key_Update) {
			socket_engine_alert(socket, .Internal_Error)
			sync.atomic_store(&state.rx_dead, true)
			sync.atomic_store(&state.tx_dead, true)
			return 0, io.Error.Unknown
		}
	}

	err = socket_recv_error(conn, failure)
	socket_engine_alert(socket, error_to_alert(err))
	return 0, socket_engine_failure(socket, err)
}

@(require_results)
socket_peer_rekey_due :: proc(state: ^Socket_State, receive: ^Record_Protection) -> bool {
	if !receive.initialized { return false }
	if receive.seq < record_protection_limit(receive) { return false }
	if !record_protection_can_rekey(receive) { return false }

	if state.peer_key_update_asked && state.peer_key_update_gen == receive.gen {
		return false
	}

	state.peer_key_update_asked = true
	state.peer_key_update_gen = receive.gen
	return true
}

@(require_results)
socket_engine_owed_key_update :: proc(socket: ^Socket) -> Error {
	state := &socket._state
	answer := sync.atomic_exchange(&state.key_update_owed, false)
	prod := sync.atomic_exchange(&state.peer_key_update_owed, false)

	if !answer && !prod {
		return nil
	}

	update_requested: Key_Update_Request = .Update_Requested if prod else .Update_Not_Requested
	if failure := application_send_key_update(state.conn, update_requested); failure != nil {
		return socket_engine_failure(socket, socket_io_error(failure))
	}

	return nil
}

socket_engine_alert :: proc(socket: ^Socket, alert: Alert_Description) {
	state := &socket._state

	if sync.atomic_load(&state.closing) || !sync.mutex_try_lock(&state.tx_lock) {
		return
	}

	content := [2]u8{ u8(alert_to_level(alert)), u8(alert) }
	application_record_write(state.conn, .Alert, content[:])
	state.conn.send_ended = true
	sync.mutex_unlock(&state.tx_lock)
}

@(require_results)
socket_engine_failure :: proc(socket: ^Socket, err: Error) -> Error {
	if sync.atomic_load(&socket._state.closing) {
		return io.Error.Closed
	}

	return socket_set_error(socket, err)
}

socket_engine_close :: proc(socket: ^Socket, max_close_wait: time.Duration) {
	state := &socket._state

	sending := socket_lock_within(&state.tx_lock, max_close_wait)
	sync.atomic_store(&state.closing, true)

	if sending {
		net.shutdown(socket.fd, .Receive)
	} else {
		net.shutdown(socket.fd, .Both)
		sync.lock(&state.tx_lock)
	}

	sync.lock(&state.rx_lock)

	if state.conn != nil {
		engine_close(state.conn)
		free(state.conn, state.allocator)
		state.conn = nil
	}

	sync.unlock(&state.rx_lock)
	sync.unlock(&state.tx_lock)
}

@(require_results)
socket_lock_within :: proc(lock: ^sync.Mutex, wait: time.Duration) -> bool {
	start := time.tick_now()

	for {
		if sync.mutex_try_lock(lock) {
			return true
		}

		if time.tick_since(start) >= wait {
			return false
		}

		time.sleep(time.Millisecond)
	}
}

Socket_Deadline_Step :: enum {
	Caller_Timeout,
	Deadline_Timeout,
	Deadline_Passed,
}

socket_deadline_step :: proc(
	deadline,
	now: time.Time,
	caller_timeout: time.Duration,
) -> (
	Socket_Deadline_Step,
	time.Duration,
) {
	assert(caller_timeout >= 0)

	if deadline == (time.Time{}) {
		return .Caller_Timeout, 0
	}

	remaining := time.diff(now, deadline)

	if remaining <= 0 {
		return .Deadline_Passed, 0
	}

	if caller_timeout > 0 && caller_timeout <= remaining {
		return .Caller_Timeout, 0
	}

	return .Deadline_Timeout, max(remaining, time.Millisecond)
}

socket_timeout_read :: proc(fd: net.TCP_Socket, option: posix.Sock_Option) -> time.Duration {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		value: posix.timeval
		size := posix.socklen_t(size_of(value))

		if posix.getsockopt(posix.FD(fd), posix.SOL_SOCKET, option, &value, &size) != .OK {
			return 0
		}

		seconds := time.Duration(value.tv_sec) * time.Second

		return seconds + time.Duration(value.tv_usec) * time.Microsecond
	} else {
		return 0
	}
}

socket_transport_set_read_deadline :: proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
	socket := cast(^Socket)data
	state := &socket._state
	state.read_deadline = deadline

	if deadline != (time.Time{}) {
		return nil
	}

	return net.set_option(socket.fd, .Receive_Timeout, state.read_timeout_caller)
}

socket_transport_set_write_deadline :: proc(
	data: rawptr,
	deadline: time.Time,
) -> net.Network_Error {
	socket := cast(^Socket)data
	state := &socket._state
	state.write_deadline = deadline

	if deadline != (time.Time{}) {
		return nil
	}

	return net.set_option(socket.fd, .Send_Timeout, state.write_timeout_caller)
}

socket_transport_read :: proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {
	socket := cast(^Socket)data
	state := &socket._state

	for {
		step, timeout := socket_deadline_step(
			state.read_deadline,
			time.now(),
			state.read_timeout_caller,
		)

		switch step {
		case .Deadline_Passed:
			return 0, net.TCP_Recv_Error.Timeout
		case .Deadline_Timeout:
			if failure := net.set_option(socket.fd, .Receive_Timeout, timeout); failure != nil {
				return 0, failure
			}
		case .Caller_Timeout:
		}

		n, err := net.recv_tcp(socket.fd, dst)

		if step == .Deadline_Timeout && socket_timeout_fired(err) {
			continue
		}

		if err != nil {
			return n, err
		}

		if n == 0 && len(dst) > 0 {
			return 0, net.Connection_Error.Peer_Closed
		}

		return n, nil
	}
}

socket_transport_write :: proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
	socket := cast(^Socket)data
	state := &socket._state
	sent := 0

	for {
		step, timeout := socket_deadline_step(
			state.write_deadline,
			time.now(),
			state.write_timeout_caller,
		)

		switch step {
		case .Deadline_Passed:
			return sent, net.TCP_Send_Error.Timeout
		case .Deadline_Timeout:
			if failure := net.set_option(socket.fd, .Send_Timeout, timeout); failure != nil {
				return sent, failure
			}
		case .Caller_Timeout:
		}

		n, err := net.send_tcp(socket.fd, src[sent:])
		sent += n

		if step == .Deadline_Timeout && socket_timeout_fired(err) {
			continue
		}

		if err != nil {
			return sent, err
		}

		return sent, nil
	}
}

socket_timeout_fired :: proc(failure: net.Network_Error) -> bool {
	#partial switch e in failure {
	case net.TCP_Recv_Error:
		return e == .Would_Block
	case net.TCP_Send_Error:
		return e == .Would_Block
	}

	return false
}

socket_transport_close :: proc(data: rawptr) -> net.Network_Error {
	socket := cast(^Socket)data
	net.close(socket.fd)
	return nil
}

@(require_results)
socket_transport_error :: proc(failure: net.Network_Error) -> Error {
	#partial switch e in failure {
	case net.TCP_Send_Error:
		return e
	case net.TCP_Recv_Error:
		return e
	case net.Connection_Error:
		if e == .Peer_Closed {
			return net.TCP_Recv_Error.Connection_Closed
		}
	}

	return io.Error.Unknown
}

@(require_results)
socket_encrypted_extensions_check :: proc(
	message: []u8,
	host_name: string,
	offers: []string,
) -> Error {
	body := message[4:]

	if len(body) < 2 || int(hello_u16(body, 0)) != len(body) - 2 {
		return .Malformed_Message
	}

	sni_sent := len(host_name) > 0 && net.parse_address(host_name) == nil
	got_sni, got_alpn: bool
	at := 2

	for len(body) - at >= 4 {
		extension := Extension_Type(hello_u16(body, at))
		size := int(hello_u16(body, at + 2))
		at += 4
		if size > len(body) - at {
			return .Extensions_Overrun
		}

		data := body[at:at + size]
		at += size

		#partial switch extension {
		case .Server_Name:
			if got_sni || !sni_sent || len(data) != 0 {
				return .Unexpected_Extension
			}

			got_sni = true
		case .Application_Layer_Protocol_Negotiation:
			if len(data) < 3 || len(offers) == 0 {
				return .Malformed_Message
			}

			if got_alpn {
				return .Unoffered_ALPN
			}

			if int(hello_u16(data, 0)) != len(data) - 2 || int(data[2]) != len(data) - 3 {
				return .Malformed_Message
			}

			if !socket_alpn_offered(offers, string(data[3:])) {
				return .Unoffered_ALPN
			}

			got_alpn = true
		case:
			return .Unexpected_Extension
		}
	}

	if at != len(body) {
		return .Malformed_Message
	}

	return {}
}

@(require_results)
socket_certificate_request_check :: proc(message: []u8) -> Error {
	body := message[4:]

	if len(body) < 1 || len(body) < 3 + int(body[0]) {
		return .Malformed_Message
	}

	at := 1 + int(body[0])

	if int(hello_u16(body, at)) != len(body) - at - 2 {
		return .Malformed_Message
	}

	at += 2

	got_signature_algorithms, got_duplicate: bool
	seen: bit_set[0 ..< 7]
	extension_loop: for len(body) - at >= 4 {
		extension := Extension_Type(hello_u16(body, at))
		size := int(hello_u16(body, at + 2))
		at += 4
		if size > len(body) - at {
			return .Malformed_Message
		}

		data := body[at:at + size]
		at += size
		if socket_certificate_request_forbids(extension) {
			return Protocol_Error.Unsupported_Extension
		}

		index := -1
		#partial switch extension {
		case .Signature_Algorithms:
			if got_signature_algorithms {
				got_signature_algorithms = false
				break extension_loop
			}

			got_signature_algorithms = true
			if size % 2 != 0 || size < 4 || int(hello_u16(data, 0)) != size - 2 {
				return .Malformed_Message
			}
		case .Status_Request:
			index = 0
		case .Compress_Certificate:
			index = 1
		case .Delegated_Credential:
			index = 2
		case .Certificate_Authorities:
			index = 3
		case .Oid_Filters:
			index = 4
		case .Signature_Algorithms_Cert:
			index = 5
		case .Transparency_Info:
			index = 6
		}

		if index >= 0 {
			if index in seen {
				got_duplicate = true
				break extension_loop
			}

			seen += { index }
		}
	}

	if !got_signature_algorithms {
		return Protocol_Error.Missing_Extension
	}

	if got_duplicate {
		return Protocol_Error.Illegal_Parameter
	}

	if at != len(body) {
		return .Malformed_Message
	}

	return {}
}

@(require_results)
socket_certificate_request_forbids :: proc(extension: Extension_Type) -> bool {
	for known in Extension_Type {
		if known == extension {
			return CERTIFICATE_FORBIDDEN_EXTENSIONS[extension]
		}
	}

	return false
}

@(require_results)
socket_alpn_offered :: proc(offers: []string, protocol: string) -> bool {
	for offer in offers {
		if offer == protocol {
			return true
		}
	}

	return false
}

@(require_results)
socket_handshake_alert :: proc(
	failure: Error,
	peer_alerted := false,
) -> (alert: Alert_Description, plaintext: bool, send: bool) {
	if failure == nil || peer_alerted {
		return
	}

	if _, lost := failure.(net.Network_Error); lost {
		return
	}

	switch failure {
	case .Invalid_State, .Seal_Failed, .Unprotected_Alert:
		return
	case .Failed_Key_Share_Generation, .Invalid_Server_Name, .Invalid_ALPN, .Destination_Undersized,
		.Invalid_Retry:
		return
	case .Certificate_Verify_Length_Mismatch:
		return .Decrypt_Error, false, true
	case .Extensions_Overrun:
		plaintext = true
	}

	return error_to_alert(socket_handshake_error(failure)), plaintext, true
}

@(require_results)
socket_handshake_error :: proc(failure: Error) -> Error {
	#partial switch cause in failure {
	case nil:
		return nil
	case net.Network_Error:
		return socket_transport_error(cause)
	case runtime.Allocator_Error, Protocol_Error:
		return failure
	case Hello_Error:
		return socket_server_hello_error(failure)
	case Authentication_Error, x509.Error:
		return socket_authentication_error(failure)
	}

	switch failure {
	case .Unexpected_Handshake_Message, .Client_Authentication_Unsupported, .Not_A_Finished:
		return Protocol_Error.Unexpected_Message
	case .Malformed_Message, .Extensions_Overrun, .Truncated, .Length_Mismatch, .Message_Oversized:
		return Protocol_Error.Decode_Error
	case .Key_Derivation_Failed, .Unexpected_Extension, .Unoffered_ALPN, .Early_Data_Disabled:
		return Protocol_Error.Illegal_Parameter
	case .Invalid_Shared_Secret, .Invalid_Client_Hello, .Invalid_Server_Hello,
		.Invalid_Secret_Length,
	     .Invalid_Label_Length, .Context_Oversized, .Output_Oversized:
		return Protocol_Error.Illegal_Parameter
	case .Invalid_Finished_Length, .Verification_Failed:
		return Protocol_Error.Decrypt_Error
	case .Failed_Key_Share_Generation:
		return General_Error.Failed_Key_Share_Generation
	case .Invalid_Server_Name, .Invalid_SNI_Hostname:
		return General_Error.Invalid_SNI_Hostname
	case .Invalid_ALPN, .Destination_Undersized:
		return io.Error.Short_Buffer
	case .Record_Oversized:
		return Protocol_Error.Record_Overflow
	case .Empty_Handshake, .Flight_Change_Cipher_Spec_Length:
		return Protocol_Error.Decode_Error
	case .Unknown_Content_Type, .Unexpected_Content_Type, .Invalid_Alert_Length,
		.Invalid_Change_Cipher_Spec_Length,
	     .Invalid_Header, .Unprotected_Alert, .Too_Many_Change_Cipher_Specs, .Interleaved_Record,
	     .Record_Boundary_Violation, .Invalid_Change_Cipher_Spec:
		return Protocol_Error.Unexpected_Message
	case .Key_Usage_Limit, .Overlapping_Buffers, .Header_Incomplete, .Unexpected_Outer_Content_Type,
	.Invalid_Record_Version, .Record_Length_Mismatch, .Ciphertext_Too_Short, .Ciphertext_Oversized,
	.Inner_Plaintext_Oversized, .Tag_Mismatch, .Missing_Content_Type,
		.Unexpected_Inner_Content_Type,
	     .Empty_Inner_Handshake, .Invalid_Inner_Alert_Length:
		return socket_protection_error(failure, .Unexpected_Message)
	case .Seal_Failed:
		return io.Error.Unknown
	case .Invalid_Trust_Roots:
		return Protocol_Error.Unknown_Ca
	}

	return Protocol_Error.Internal_Error
}

@(require_results)
socket_client_hello_error :: proc(failure: Error) -> Error {
	if cause, lost := failure.(net.Network_Error); lost {
		return socket_transport_error(cause)
	}

	switch failure {
	case .Failed_Key_Share_Generation:
		return General_Error.Failed_Key_Share_Generation
	case .Invalid_Server_Name:
		return General_Error.Invalid_SNI_Hostname
	case .Invalid_ALPN, .Destination_Undersized:
		return io.Error.Short_Buffer
	}

	return Protocol_Error.Internal_Error
}

@(require_results)
socket_server_hello_error :: proc(failure: Error) -> Error {
	switch failure {
	case .Invalid_Compatibility_Record:
		return Protocol_Error.Unexpected_Message
	case .Server_Hello_Unaligned:
		return Protocol_Error.Decode_Error
	case .Server_Hello_Unreadable:
		return Protocol_Error.Decode_Error
	case .Invalid_Key_Share:
		return Protocol_Error.General_Error
	case .Invalid_Retry:
		return Protocol_Error.Internal_Error
	}

	return socket_server_hello_decode_error(failure)
}

@(require_results)
socket_server_hello_decode_error :: proc(failure: Error) -> Error {
	switch failure {
	case nil:
		return nil
	case .Truncated, .Length_Mismatch, .Extension_Length_Mismatch, .Invalid_Key_Share_Length:
		return Protocol_Error.Decode_Error
	case .Not_A_Server_Hello, .Hello_Retry_Unsupported, .Invalid_Hello_Retry_Request,
		.Missing_Retry_Cookie,
	.Invalid_Retry_Cookie, .Retry_Cookie_Oversized, .Invalid_Retry_Group, .Repeated_Hello_Retry,
	     .Invalid_Retry_Client_Hello:
		return Protocol_Error.Unexpected_Message
	case .Invalid_Legacy_Version:
		return Protocol_Error.Protocol_Version
	case .Unsolicited_Extension:
		return Protocol_Error.Unsupported_Extension
	case .Missing_Key_Share:
		return Protocol_Error.Missing_Extension
	case .Unoffered_Group, .Key_Share_Size_Mismatch:
		return Protocol_Error.General_Error
	}

	return Protocol_Error.Illegal_Parameter
}

@(require_results)
socket_protection_error :: proc(failure: Error, empty_handshake: Protocol_Error) -> Error {
	switch failure {
	case .Ciphertext_Too_Short:
		return Protocol_Error.Decode_Error
	case .Ciphertext_Oversized, .Inner_Plaintext_Oversized:
		return Protocol_Error.Record_Overflow
	case .Unexpected_Inner_Content_Type:
		return Protocol_Error.Unexpected_Message
	case .Empty_Inner_Handshake:
		return empty_handshake
	case .Invalid_State, .Key_Usage_Limit, .Destination_Undersized, .Overlapping_Buffers:
		return Protocol_Error.Internal_Error
	}

	return Protocol_Error.Bad_Record_Mac
}

@(require_results)
socket_authentication_error :: proc(failure: Error) -> Error {
	if cause, chain := failure.(x509.Error); chain {
		return socket_chain_error(cause)
	}

	switch failure {
	case .Invalid_Certificate_Usage, .Empty_Certificate:
		return Protocol_Error.Bad_Certificate
	case .Invalid_Trust_Roots:
		return Protocol_Error.Unknown_Ca
	case .Empty_Certificate_List, .Invalid_Certificate_Context, .Unsupported_Certificate_Extension:
		return Protocol_Error.Illegal_Parameter
	case .Truncated, .Length_Mismatch, .Certificate_Verify_Length_Mismatch, .Message_Oversized,
		.Too_Many_Certificates:
		return Protocol_Error.Decode_Error
	case .Unexpected_Handshake_Type:
		return Protocol_Error.Unexpected_Message
	case .Invalid_SNI_Hostname:
		return General_Error.Invalid_SNI_Hostname
	case .Unsupported_Signature_Scheme, .Signature_Key_Mismatch, .Invalid_Public_Key,
		.Invalid_Signature:
		return Protocol_Error.Decrypt_Error
	}

	return Protocol_Error.Internal_Error
}

@(require_results)
socket_chain_error :: proc(failure: x509.Error) -> Error {
	alert: Alert_Description
	#partial switch failure {
	case .Unsupported_Algorithm:
		alert = .Unsupported_Certificate
	case .Not_Yet_Valid, .Expired:
		alert = .Certificate_Expired
	case .Unknown_Authority:
		alert = .Unknown_Ca
	case .Unhandled_Critical_Extension, .Incompatible_Usage:
		alert = .Certificate_Unknown
	case:
		alert = .Bad_Certificate
	}

	return alert_to_error(.Fatal, alert)
}

@(require_results)
socket_recv_error :: proc(conn: ^Conn, failure: Error) -> Error {
	switch failure {
	case .Invalid_Post_Handshake:
		state := &conn.application

		if state.post_used >= 5 && state.post_expected == 5 && state.post_handshake[4] > 1 {
			return Protocol_Error.Illegal_Parameter
		}

		return Protocol_Error.Decode_Error
	case .Key_Usage_Limit, .Overlapping_Buffers, .Header_Incomplete, .Unexpected_Outer_Content_Type,
	.Invalid_Record_Version, .Record_Length_Mismatch, .Ciphertext_Too_Short, .Ciphertext_Oversized,
	.Inner_Plaintext_Oversized, .Tag_Mismatch, .Missing_Content_Type,
		.Unexpected_Inner_Content_Type,
	     .Empty_Inner_Handshake, .Invalid_Inner_Alert_Length:
		return socket_protection_error(failure, .Decode_Error)
	}

	return socket_io_error(failure)
}

@(require_results)
socket_io_error :: proc(failure: Error) -> Error {
	#partial switch cause in failure {
	case nil:
		return nil
	case net.Network_Error:
		return socket_transport_error(cause)
	case io.Error, Protocol_Error:
		return failure
	}

	switch failure {
	case .Record_Oversized:
		return Protocol_Error.Record_Overflow
	case .Unknown_Content_Type, .Unexpected_Content_Type, .Invalid_Alert_Length:
		return Protocol_Error.Unexpected_Message
	case .Interleaved_Record, .Record_Boundary_Violation, .Invalid_Post_Handshake,
		.Post_Handshake_Oversized:
		return Protocol_Error.Decode_Error
	case .Key_Usage_Limit, .Overlapping_Buffers, .Header_Incomplete, .Unexpected_Outer_Content_Type,
	.Invalid_Record_Version, .Record_Length_Mismatch, .Ciphertext_Too_Short, .Ciphertext_Oversized,
	.Inner_Plaintext_Oversized, .Tag_Mismatch, .Missing_Content_Type,
		.Unexpected_Inner_Content_Type,
	     .Empty_Inner_Handshake, .Invalid_Inner_Alert_Length:
		return Protocol_Error.Bad_Record_Mac
	}

	return Protocol_Error.Internal_Error
}
