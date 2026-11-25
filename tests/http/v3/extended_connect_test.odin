package http3
import "core:testing"
import "shared:async/quic/conn"

@(test)
extended_connect_settings_and_explicit_directional_codec :: proc(t: ^testing.T) {
	fields := [5]Field {
		{":method", "CONNECT", false},
		{":protocol", "websocket", false},
		{":scheme", "https", false},
		{":authority", "example.invalid", false},
		{":path", "/socket", false},
	}

	testing.expect(t, section_check(fields[:], .Request).kind != .None)
	testing.expect_value(t, section_check(fields[:], .Request, true).kind, .None)
	fields[0].value = "GET"
	testing.expect(t, section_check(fields[:], .Request, true).kind != .None)
	fields[0].value = "CONNECT"
	fields[1].value = ""
	testing.expect(t, section_check(fields[:], .Request, true).kind != .None)
	ordinary := [2]Field{{":method", "CONNECT", false}, {":authority", "example.invalid:443", false}}
	testing.expect_value(t, section_check(ordinary[:], .Request).kind, .None)

	for value in 0 ..< 3 {
		settings := [1]Setting{{SETTING_ENABLE_CONNECT_PROTOCOL, u64(value)}}
		_, e := settings_apply(settings[:])
		testing.expect(t, (e.kind == .None) == (value < 2))
	}
}
@(test)
extended_stream_bounded_buffers_empty_data_halfclose_and_cancel :: proc(t: ^testing.T) {
	transport: conn.Connection
	s := Connect_Stream {
		transport = &transport,
	}

	testing.expect(t, connect_receive(&s, nil))
	buffer: [16]u8
	n, status := connect_read(&s, buffer[:])
	testing.expect(t, n == 0 && status == .Pending)
	payload: [CONNECT_BUFFER]u8
	testing.expect(t, connect_receive(&s, payload[:]))
	testing.expect(t, !connect_receive(&s, []u8{1}))
	s.remote_fin = true
	n, status = connect_read(&s, buffer[:])
	testing.expect(t, n == 16 && status == .None)
	for s.input_n > 0 {_, _ = connect_read(&s, buffer[:])}; _, status = connect_read(&s, buffer[:])
	testing.expect_value(t, status, .End)

	for {
		_, status = connect_write(&s, payload[:])

		if status == .Pending {
			break
		}

		assert(status == .None)
	}

	testing.expect(t, s.output_n <= CONNECT_BUFFER)
	_ = connect_finish(&s)
	_, status = connect_write(&s, []u8{1})
	testing.expect_value(t, status, .End)
	s.cancelled = true
	_, status = connect_read(&s, buffer[:])
	testing.expect_value(t, status, .Cancelled)
}

@(test)
extended_tunnel_large_data_header_is_incremental_and_bounded :: proc(t: ^testing.T) {
	transport: conn.Connection
	s := Connect_Stream {
		transport = &transport,
	}

	bytes: [4105]u8
	bytes[0] = 0
	length := [4]u8{0x80, 0x10, 0, 0}
	copy(bytes[1:], length[:])
	at := 0
	blocked, ok := connect_parse_tunnel(&s, bytes[:2], &at)
	testing.expect(t, ok && !blocked && at == 0)
	blocked, ok = connect_parse_tunnel(&s, bytes[:4101], &at)
	testing.expect(t, ok && !blocked && at == 4101 && s.input_n == 4096 && s.frame_remaining == 1048576 - 4096)
	chunk: [4096]u8
	at = 0
	blocked, ok = connect_parse_tunnel(&s, chunk[:], &at)
	testing.expect(t, ok && !blocked && s.input_n == CONNECT_BUFFER)
	one := [1]u8{1}
	at = 0
	blocked, ok = connect_parse_tunnel(&s, one[:], &at)
	testing.expect(t, ok && blocked && at == 0)
	_, _ = connect_read(&s, one[:])
	blocked, ok = connect_parse_tunnel(&s, one[:], &at)
	testing.expect(t, ok && !blocked && at == 1 && s.input_n == CONNECT_BUFFER)
}
