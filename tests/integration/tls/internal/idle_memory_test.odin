package tls

// An established TLS server holds a record buffer only while it uses it
// (plan 084): once a record was read and answered, what it owns is its keys,
// not three record buffers of 16 KiB.

import "core:testing"
import "core:time"

@(test)
server_async_idle_holds_no_record_buffer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)
	config := Config{root_cas = roots.roots[:roots.count], offer = .Upstream}

	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Echo) {
		return
	}
	conn := new(Conn)
	defer free(conn)
	dialed := dial_until(conn, "localhost", server.endpoint.port, config, time.time_add(time.now(), 10 * time.Second), nil, nil)
	if !testing.expect_value(t, dialed, nil) {
		socket_test_join(&server)
		return
	}
	_, sent := write(conn, transmute([]u8)string("ping"))
	testing.expect_value(t, sent, nil)
	reply: [16]u8
	n, received := read(conn, reply[:])
	testing.expectf(t, received == nil && string(reply[:n]) == "ping", "read %q, %v", string(reply[:n]), received)
	testing.expect_value(t, conn_close(conn), nil)
	socket_test_join(&server)

	testing.expect_value(t, server.echoed, 4)
	testing.expectf(
		t,
		server.echo_live_bytes >= 0 && server.echo_live_bytes < RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE,
		"an idle server owns %d bytes",
		server.echo_live_bytes,
	)
}
