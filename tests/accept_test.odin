package async

import "core:mem"
import "core:testing"

@(test)
accept_declares_tcp_and_tls :: proc(t: ^testing.T) {
	config := Accept_TLS_Config {
		alpn = {ALPN_H2, ALPN_HTTP1},
	}
	testing.expect(t, config.store == nil && len(config.alpn) == 2)

	tcp: proc(_: ^Stream, _: ^Task, _: Socket, _: Stream_Config) -> Error = accept_tcp
	begin: proc(_: ^Stream, _: ^Task, _: Socket, _: Accept_TLS_Config, _: Deadline) -> Error = accept_tls_begin
	finish: proc(_: ^Stream) -> Error = accept_tls_finish
	accept_waits: proc(_: ^Stream) -> Error = accept_tls_wait
	testing.expect(t, tcp != nil && begin != nil && finish != nil && accept_waits != nil)

	from_pem: proc(_, _: []u8, _: mem.Allocator) -> (^Credential_Store, Credential_Error) = credential_store_from_pem
	destroy: proc(_: ^Credential_Store) -> Credential_Error = credential_store_destroy
	testing.expect(t, from_pem != nil && destroy != nil)
}
