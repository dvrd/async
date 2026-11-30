package http2

import rt "base:runtime"
import "shared:async/http/hpack"
import "core:testing"

@(test)
h2_extended_connect_setting_range_and_monotonicity :: proc(t: ^testing.T) {
	peer, _ := initial_peer_settings(.Server)
	next, e := settings_preview(peer, .Server, []Setting{{.Enable_Connect_Protocol, 1}}, 4)
	testing.expect_value(t, e.kind, .None)
	testing.expect(t, next.next.enable_connect_protocol)
	_, bad := settings_preview(next.next, .Server, []Setting{{.Enable_Connect_Protocol, 0}}, 4)
	testing.expect_value(t, bad.code, Error_Code.Protocol_Error)
	_, range_error := settings_preview(peer, .Server, []Setting{{.Enable_Connect_Protocol, 2}}, 4)
	testing.expect_value(t, range_error.code, Error_Code.Protocol_Error)
	// Clients may send the setting but it grants no permission to a server.
	_, client_setting := settings_preview(peer, .Client, []Setting{{.Enable_Connect_Protocol, 1}}, 4)
	testing.expect_value(t, client_setting.kind, .None)
}

@(private)
connect_test_fields :: proc() -> [6]hpack.Field {
	return {
		{":method", "CONNECT", false},
		{":protocol", "websocket", false},
		{":scheme", "https", false},
		{":authority", "example.test", false},
		{":path", "/socket", false},
		{"sec-websocket-version", "13", false},
	}
}
@(test)
h2_extended_connect_waits_for_directional_peer_permission :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
	defer assert(connection_destroy(&c).kind == .None)
	fields := connect_test_fields()
	test_send_start(t, &c, .Client)
	_, blocked := connection_open(&c, fields[:], false)
	testing.expect_value(t, blocked.kind, Error_Kind.Invalid_Input)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, 0, 0, []u8{0, 8, 0, 0, 0, 1})
	capture: Test_Receive_Capture
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error.kind, .None)
	send, receive, valid := connection_connect_protocol(&c)
	testing.expect(t, valid && send && !receive)
	stream, opened := connection_open(&c, fields[:], false)
	testing.expect(t, opened.kind == .None && stream.stream_id == 1)
}
@(test)
h2_extended_connect_server_advertises_and_accepts_protocol :: proc(t: ^testing.T) {
	connect_test_server(t, true)
	connect_test_server(t, false)
}
@(private)
connect_test_server :: proc(t: ^testing.T, initial: bool) {
	c: Connection
	assert(
		connection_init(&c, test_receive_config(.Server), {enable_connect_protocol = initial}, rt.heap_allocator()).kind ==
		.None,
	)
	defer assert(connection_destroy(&c).kind == .None)
	send, receive, valid := connection_connect_protocol(&c)
	testing.expect(t, valid && !send && receive == initial)
	capture: Test_Receive_Capture
	preface: Test_Receive_Wire
	test_receive_preface(&preface, .Server)
	result := test_receive_drive(t, &c, &capture, preface.bytes[:preface.n])
	testing.expect_value(t, result.error.kind, .None)

	if !initial {
		_, submitted := connection_submit_settings(&c, []Setting{{.Enable_Connect_Protocol, 1}})
		testing.expect_value(t, submitted.kind, .None)
		tape: Test_Send_Tape
		test_send_output(t, &c, &tape)
		_, enabled, ok := connection_connect_protocol(&c)
		testing.expect(t, ok && enabled)
	}

	// Literal HPACK (without indexing), independent of the engine encoder.
	// :method CONNECT, :protocol websocket, :scheme https, :authority, :path.
	block := []u8 {
		0x02,
		7,
		'C',
		'O',
		'N',
		'N',
		'E',
		'C',
		'T',
		0,
		9,
		':',
		'p',
		'r',
		'o',
		't',
		'o',
		'c',
		'o',
		'l',
		9,
		'w',
		'e',
		'b',
		's',
		'o',
		'c',
		'k',
		'e',
		't',
		0x87,
		0x01,
		12,
		'e',
		'x',
		'a',
		'm',
		'p',
		'l',
		'e',
		'.',
		't',
		'e',
		's',
		't',
		0x04,
		7,
		'/',
		's',
		'o',
		'c',
		'k',
		'e',
		't',
	}

	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 4, 1, block)
	result = test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error.kind, .None)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.resets, 0)
	testing.expect_value(t, string(capture.method[:capture.method_n]), "CONNECT")
}
