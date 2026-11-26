package async

import "core:net"
import "core:testing"

@(test)
dial_declares_dial_and_resolve :: proc(t: ^testing.T) {
	config: Dial_Config
	testing.expect(t, config.family == .A_Only) // the facade reads zero as .Both_A_First
	_, plain := config.tls.?
	testing.expect(t, !plain)
	config.tls = Dial_TLS{server_name = "synthetic.invalid", alpn = {ALPN_H2, ALPN_HTTP1}}
	testing.expect(t, config.tls.?.server_name == "synthetic.invalid")

	begin: proc(_: ^Stream, _: ^Task, _: Dial_Config) -> Error = dial_begin
	finish: proc(_: ^Stream) -> Error = dial_finish
	testing.expect(t, begin != nil && finish != nil)

	resolve: proc(_: ^Resolve, _: ^Task, _: Dial_Config) -> Error = resolve_begin
	resolved: proc(_: ^Resolve) -> ([]net.Endpoint, Error) = resolve_finish
	wait: proc(_: ^Resolve) -> Error = resolve_wait
	end: proc(_: ^Resolve) = resolve_end
	testing.expect(t, resolve != nil && resolved != nil && wait != nil && end != nil)

	policy: Address_Policy = address_public_only
	testing.expect(t, policy != nil)
}
