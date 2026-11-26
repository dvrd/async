package async

// Dialing: DNS, an address policy, TCP connect and an optional TLS client
// handshake, all non-blocking, as one Stream.

import "core:mem"
import "core:net"
import "core:time"

// What Dial_Config.tls offers when dialing TLS.
Dial_TLS :: struct {
	// The name sent as SNI and checked against the certificate. Empty uses
	// Dial_Config.host, which must then be a name, not an address.
	server_name:        string,
	// Trust anchors. Nil uses the platform's roots. Borrowed until the
	// handshake completes.
	roots:              ^Root_Pool,
	// ALPN protocols in preference order, such as {ALPN_H2, ALPN_HTTP1}. Nil
	// offers none. Borrowed until the handshake completes.
	alpn:               []string,
	// Resumption: a ticket to offer and, with remember_tickets, where new
	// tickets are stored. Both borrowed and optional.
	session:            ^Session,
	session_cache:      ^Session_Cache,
	remember_tickets:   bool,
	// The identity sent when the server asks for a client certificate.
	client_credentials: ^Credential_Store,
}

Dial_Config :: struct {
	// A DNS name or an IP literal, and the TCP port.
	host:                string,
	port:                int,
	// Bounds DNS, connect and the TLS handshake together. Required.
	deadline:            Deadline,
	// For a name: 1 to 8 nameservers, and query IDs prepared beforehand with
	// prepare_dns_ids (which may block, so not from a callback). Not needed
	// for an IP literal. Borrowed until the dial completes.
	nameservers:         []net.Endpoint,
	dns_ids:             []u16,
	// Zero uses the resolver's defaults.
	dns_rounds:          int,
	dns_attempt_timeout: time.Duration,
	// Which address families to resolve. Unlike DNS_Family's zero value
	// (A_Only), zero here means .Both_A_First: a caller who wants only one
	// family says so. An address policy always sees both families.
	family:              DNS_Family,
	// Refuses resolved addresses before any connect. Nil allows all.
	address_policy:      Address_Policy,
	policy_user:         rawptr,
	// Nil dials plain TCP.
	tls:                 Maybe(Dial_TLS),
	stream:              Stream_Config,
}

// DNS plus the address policy without connecting, for transports that are not
// TCP (the HTTP/3 client). Never copy or move it between resolve_begin and
// resolve_end.
Resolve :: struct {
	_self:      ^Resolve,
	_task:      ^Task,
	_query:     DNS_Query,
	_workspace: DNS_Workspace,
	_storage:   []u8,
	_allocator: mem.Allocator,
	_family:    DNS_Family,
	_policy:    Address_Policy,
	_user:      rawptr,
	_host:      string,
	_error:     Error,
	// What the last finish_dns asked of the task, for resolve_wait.
	_resume:    Resume_Result,
	_done:      bool,
}

// Dial state of a Stream between dial_begin and the end of the handshake.
@(private)
Stream_Dial :: struct {
	resolve:    Resolve,
	connect:    DNS_Connect,
	connecting: bool,
	tls:        Maybe(Dial_TLS),
	deadline:   Deadline,
}

// Starts dialing config.host. task is the task running this call; with TLS it
// must have on_cancel set. s becomes a TCP or TLS_Client Stream; never copy or
// move it from here on (see transport.odin). Returns an error and leaves s
// quiescent when the dial cannot start.
dial_begin :: proc(s: ^Stream, task: ^Task, config: Dial_Config) -> Error {
	unimplemented()
}

// Advances the dial: DNS, the address policy, connect, then the TLS handshake.
// Call it after stream_drive on each resume until it stops returning .Pending;
// on .Pending call stream_wait(s, false, false, deadline), which has armed the
// wait the dial needs (.Pending: return .Waiting) or asks to run again (.None:
// return .Yield).
// .None means connected (and handshaken: s.protocol holds the ALPN result). An
// address policy refusal is .Invalid_Config with no connection made; the
// deadline is .Timeout.
dial_finish :: proc(s: ^Stream) -> Error {
	unimplemented()
}

// Starts resolving config.host with config's DNS settings, family and address
// policy; config.tls and config.stream (but its allocator) are ignored. task is
// the task running this call.
resolve_begin :: proc(r: ^Resolve, task: ^Task, config: Dial_Config) -> Error {
	unimplemented()
}

// .Pending until the query finished: call resolve_wait and return what it
// says. On success the addresses passed the address policy; they borrow
// the Resolve until resolve_end. A refusal is .Invalid_Config.
resolve_finish :: proc(r: ^Resolve) -> (addresses: []net.Endpoint, error: Error) {
	unimplemented()
}

// After resolve_finish returned .Pending: .Pending means the resolver armed its
// wait, return .Waiting; .None means return .Yield and call resolve_finish again.
resolve_wait :: proc(r: ^Resolve) -> Error {
	unimplemented()
}

// Closes the query and frees the workspace. Call it once, also after a failure
// or before completion.
resolve_end :: proc(r: ^Resolve) {
	unimplemented()
}

// Decides whether a dial may connect to host's resolved addresses. Returning
// false refuses every address. user is Dial_Config.policy_user. The policy
// runs on the dialing task and must not block.
Address_Policy :: proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool

// An address policy that refuses loopback, private, link-local, shared,
// multicast, reserved and unspecified addresses, IPv4 and IPv6 (with
// IPv4-mapped and NAT64 forms), so a dial reaches only the public internet. One
// refused address refuses the whole set.
address_public_only :: proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool {
	unimplemented()
}

// Ends a dial's DNS query and connect attempt. Dialing arrives with dial_begin;
// until then a Stream has no dial state to release.
@(private)
stream_dial_release :: proc(s: ^Stream) {
}
