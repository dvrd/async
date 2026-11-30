package async

import "core:mem"
import "core:testing"
import "core:time"
import tls_api "tls"

@(test)
accept_declares_tcp_and_tls :: proc(t: ^testing.T) {
	config := Accept_TLS_Config {
		next_protos = {ALPN_H2, ALPN_HTTP1},
	}
	testing.expect(t, config.certificates == nil && config.get_certificate == nil && len(config.next_protos) == 2)

	tcp: proc(_: ^Stream, _: ^Task, _: Socket, _: Stream_Config) -> Error = accept_tcp
	begin: proc(_: ^Stream, _: ^Task, _: Socket, _: Accept_TLS_Config, _: Deadline) -> Error = accept_tls_begin
	finish: proc(_: ^Stream) -> Error = accept_tls_finish
	accept_waits: proc(_: ^Stream) -> Error = accept_tls_wait
	testing.expect(t, tcp != nil && begin != nil && finish != nil && accept_waits != nil)

	from_pem: proc(_, _: []u8, _: mem.Allocator) -> (^Certificate, TLS_Error) = certificate_from_pem
	destroy: proc(_: ^Certificate) -> TLS_Error = certificate_destroy
	testing.expect(t, from_pem != nil && destroy != nil)
}

// The documented zero values are the TLS server's own defaults, and the
// facade fills them itself.
@(test)
accept_defaults_are_the_tls_servers :: proc(t: ^testing.T) {
	testing.expect_value(t, ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT, 10 * time.Second)
	testing.expect_value(t, ACCEPT_DEFAULT_CLOSE_TIMEOUT, time.Second)
	testing.expect_value(t, ACCEPT_DEFAULT_MAX_OWNED_BYTES, tls_api.SERVER_ASYNC_MAX_OWNED_BYTES)
	testing.expect_value(t, accept_default(time.Duration(0), ACCEPT_DEFAULT_CLOSE_TIMEOUT), time.Second)
	testing.expect_value(t, accept_default(3, ACCEPT_DEFAULT_HANDSHAKE_RECORDS), 3)
}
