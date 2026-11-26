package async

// Accepting: a Stream over a socket the runtime already accepted and adopted,
// plain or with a non-blocking TLS server handshake.

import "core:time"

// What a TLS server Stream offers. Everything borrowed must outlive the Stream.
Accept_TLS_Config :: struct {
	// The certificate chain and key, from credential_store_from_pem or a store
	// the host rotates. Required.
	store:                                  ^Credential_Store,
	// ALPN protocols in server preference order, such as {ALPN_H2, ALPN_HTTP1}.
	// Nil negotiates none. With require_alpn a client that offers none of them
	// fails the handshake.
	alpn:                                   []string,
	require_alpn:                           bool,
	// Zero uses ten seconds. The handshake also ends at the accept_tls_begin
	// deadline when that is earlier.
	handshake_timeout, close_timeout:       time.Duration,
	// Zero uses the TLS server's defaults (tls.SERVER_ASYNC_MAX_OWNED_BYTES).
	max_owned_bytes, max_handshake_records: int,
	// Optional client certificates and session tickets. Borrowed.
	client_auth:                            ^Client_Auth_Config,
	tickets:                                ^Server_Ticket_Config,
	stream:                                 Stream_Config,
}

// A plain TCP Stream over socket. task is the task running this call and owns
// socket (adopt). Nothing is exchanged; the Stream is open on return.
accept_tcp :: proc(s: ^Stream, task: ^Task, socket: Socket, config: Stream_Config) -> Error {
	unimplemented()
}

// Starts a TLS server handshake over socket. task is the task running this call,
// owns socket and has on_cancel set. deadline bounds the handshake (zero: only
// handshake_timeout). On success the Stream owns socket; on failure the socket
// is still the caller's.
accept_tls_begin :: proc(s: ^Stream, task: ^Task, socket: Socket, config: Accept_TLS_Config, deadline: Deadline = {}) -> Error {
	unimplemented()
}

// Advances the handshake. Call it after stream_drive on each resume until it
// stops returning .Pending; on .Pending call stream_wait(s, false, false,
// deadline) and return what it asks for. .None means established: s.protocol
// holds the negotiated ALPN protocol and stream_peer the client identity. A
// TLS failure is .Network_Error; stream_tls_error has the alert.
accept_tls_finish :: proc(s: ^Stream) -> Error {
	unimplemented()
}

// A credential store holding one certificate chain and its private key, both
// PEM, for Accept_TLS_Config.store or Dial_TLS.client_credentials. The PEM is
// copied. Destroy it with credential_store_destroy once no Stream uses it.
credential_store_from_pem :: proc(chain_pem, key_pem: []u8, allocator := context.allocator) -> (^Credential_Store, Credential_Error) {
	unimplemented()
}

// Closes and frees a store from credential_store_from_pem. .Busy while a TLS
// connection still holds a lease on it.
credential_store_destroy :: proc(s: ^Credential_Store) -> Credential_Error {
	unimplemented()
}
