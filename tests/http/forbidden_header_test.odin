package http

import "core:testing"

@(test)
response_header_forbidden_h2_h3_names_each_connection_field :: proc(t: ^testing.T) {
	for name in ([]string{"connection", "proxy-connection", "keep-alive", "upgrade", "transfer-encoding", "te"}) {
		testing.expectf(t, response_header_forbidden_h2_h3(name), "%q is forbidden", name)
	}
}

@(test)
response_header_forbidden_h2_h3_ignores_case :: proc(t: ^testing.T) {
	for name in ([]string{"Connection", "Transfer-Encoding", "KEEP-ALIVE", "Te", "uPgRaDe", "Proxy-Connection"}) {
		testing.expectf(t, response_header_forbidden_h2_h3(name), "%q is forbidden", name)
	}
}

@(test)
response_header_forbidden_h2_h3_rejects_pseudo_headers :: proc(t: ^testing.T) {
	for name in ([]string{":status", ":path", ":"}) {
		testing.expectf(t, response_header_forbidden_h2_h3(name), "%q is forbidden", name)
	}
}

// content-length is left to each adapter, and ordinary fields, including
// names that merely start like a forbidden one, pass.
@(test)
response_header_forbidden_h2_h3_allows_other_fields :: proc(t: ^testing.T) {
	for name in ([]string{"content-length", "content-type", "set-cookie", "tes", "trailer", "upgrade-insecure-requests", "x-connection", ""}) {
		testing.expectf(t, !response_header_forbidden_h2_h3(name), "%q is allowed", name)
	}
}
