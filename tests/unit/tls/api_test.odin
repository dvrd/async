package tls

import "core:fmt"
import "core:net"
import "core:testing"

// Every failure the engine can name reaches the caller as an error, and no
// failure reaches it as nil: a mapping that forgot a case would report success.
// The engine's causes are one union, so each mapping takes every cause.
@(test)
error_mappings_report_every_failure_and_only_failures :: proc(t: ^testing.T) {
	check :: proc(t: ^testing.T, none: bool, err: Error, name: string, loc := #caller_location) {
		testing.expectf(t, none == (err == nil), "%s maps to %v", name, err, loc = loc)
	}
	every :: proc(t: ^testing.T, failure: Error, loc := #caller_location) {
		none := failure == nil
		name := fmt.tprintf("%v", failure)
		check(t, none, handshake_error(failure), name, loc)
		check(t, none, io_error(failure), name, loc)
		check(t, none, server_handshake_error(failure), name, loc)
		check(t, none, server_async_failure_error(failure), name, loc)
		check(t, none, root_error(failure), name, loc)
		check(t, none, quic_secret_error(failure), name, loc)
		check(t, none, key_schedule_error(failure), name, loc)
		check(t, none, finished_error(failure), name, loc)
		check(t, none, client_hello_encode_error(failure), name, loc)
		check(t, none, client_hello_send_error(failure), name, loc)
		check(t, none, authentication_error(failure), name, loc)
		check(t, none, record_protection_error(failure), name, loc)
		check(t, none, socket_server_hello_decode_error(failure), name, loc)
	}

	for kind in Client_Error {
		check(t, kind == .None, client_error(kind), "Client_Error")
		every(t, kind)
	}
	for kind in General_Error {
		every(t, kind)
	}
	for kind in Hello_Error {
		every(t, kind)
	}
	for kind in Record_Error {
		every(t, kind)
	}
	for kind in Handshake_Error {
		every(t, kind)
	}
	for kind in Authentication_Error {
		every(t, kind)
	}
	for kind in Cert_Pool_Error {
		every(t, kind)
	}
	for kind in Server_Handshake_Error {
		every(t, kind)
	}
	for kind in IO_Error {
		every(t, kind)
	}
	// An alert the peer sent.
	for kind in Protocol_Error {
		every(t, kind)
	}
	for kind in Server_Ticket_Error {
		check(t, kind == .None, ticket_error(kind), "Server_Ticket_Error")
	}
	for kind in Anti_Replay_Error {
		check(t, kind == .None, anti_replay_error(kind), "Anti_Replay_Error")
	}
	for kind in Server_Async_Init_Error {
		check(t, kind == .None, server_async_init_error(kind), "Server_Async_Init_Error")
	}
}

// The values a caller is most likely to branch on.
@(test)
error_mappings_name_the_conditions_callers_branch_on :: proc(t: ^testing.T) {
	testing.expect_value(t, io_error(.Close_Notify), Error(Protocol_Error.Close_Notify))
	testing.expect_value(t, client_error(.Missing_Trust_Roots), Error(General_Error.Invalid_Trust_Roots))
	testing.expect_value(t, client_error(.Invalid_Server_Name), Error(General_Error.Invalid_SNI_Hostname))
	testing.expect_value(t, server_handshake_error(.No_Common_Protocol), Error(Protocol_Error.No_Application_Protocol))
	testing.expect_value(t, server_handshake_error(.Event_Identity_Exhausted), Error(General_Error.Limit_Exceeded))
	testing.expect_value(t, anti_replay_error(.Replayed), Error(General_Error.Early_Data_Rejected))
	testing.expect_value(t, handshake_error(.Unexpected_Extension), Error(Protocol_Error.Unsupported_Extension))
	testing.expect_value(t, transport_error(net.TCP_Recv_Error.Timeout), Error(net.TCP_Recv_Error.Timeout))
	testing.expect_value(t, transport_error(net.Connection_Error.Cancelled), Error(General_Error.Cancelled))
	// A Server_Async_Conn whose handshake deadline passed reports the
	// timeout itself, not an internal error of the server's.
	testing.expect_value(t, server_async_failure_error(IO_Error.Handshake_Timeout), Error(IO_Error.Handshake_Timeout))
	testing.expect_value(t, server_async_failure_error(IO_Error.Invalid_Post_Handshake), Error(Protocol_Error.Decode_Error))
}

// read and write take a nil Conn as every other call of the Conn does: an
// error, the same one, and no dereference.
@(test)
read_and_write_refuse_a_nil_conn :: proc(t: ^testing.T) {
	buffer: [4]u8
	received, read_error := read(nil, buffer[:])
	written, write_error := write(nil, buffer[:])
	testing.expect_value(t, received, 0)
	testing.expect_value(t, written, 0)
	testing.expect(t, read_error != nil)
	testing.expect_value(t, read_error, write_error)
}
