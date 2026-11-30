package v1

import http "shared:async/http"
import "core:strings"
import "core:testing"

@(test)
stream_response_framing_is_explicit_and_bounded :: proc(t: ^testing.T) {
	buffer: [4096]u8

	for profile in ([]Response_Profile{.Close, .Keep_Alive}) {
		for method in ([]http.Method{.GET, .HEAD}) {
			for length in ([]i64{-1, 0, 4096}) {
				n, e := response_stream_head_encode(
					buffer[:],
					{status = 200, content_length = length},
					profile,
					method,
				)
				testing.expect_value(t, e.kind, .None)
				text := string(buffer[:n])
				testing.expect_value(
					t,
					strings.contains(text, "Transfer-Encoding: chunked\r\n"),
					length < 0 && method != .HEAD,
				)
				testing.expect_value(t, strings.contains(text, "Content-Length:"), length >= 0)
				_, e = response_stream_head_encode(
					buffer[:n - 1],
					{status = 200, content_length = length},
					profile,
					method,
				)
				testing.expect_value(t, e.kind, .Destination_Undersized)
			}
		}
	}

	for status in ([]int{204, 304}) {
		n, e := response_stream_head_encode(buffer[:], {status = status, content_length = -1}, .Keep_Alive)
		testing.expect_value(t, e.kind, .None)
		testing.expect(t, !strings.contains(string(buffer[:n]), "Transfer-Encoding:"))
		testing.expect(t, !strings.contains(string(buffer[:n]), "Content-Length:"))
	}

	_, e := response_head_encode_profile(buffer[:], {status = 200, content_length = -1}, .Keep_Alive)
	testing.expect_value(t, e.kind, .Invalid_Config)

	for field in ([]http.Header{{"Content-Length", "1"}, {"Transfer-Encoding", "chunked"}, {"Connection", "close"}}) {
		buffer[0] = 42
		_, e = response_stream_head_encode(
			buffer[:],
			{status = 200, content_length = -1, headers = {field}},
			.Keep_Alive,
		)
		testing.expect_value(t, e.kind, .Reserved_Header)
		testing.expect_value(t, buffer[0], u8(42))
	}
}
