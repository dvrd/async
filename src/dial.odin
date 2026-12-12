package async

// Dialing: DNS, an address policy, TCP connect and an optional TLS client
// handshake, all non-blocking, as one Stream.

import "core:crypto"
import "core:crypto/x509"
import "core:mem"
import "core:net"
import "core:time"
import tls_api "tls"

// What Dial_Config.tls offers when dialing TLS.
Dial_TLS :: struct {
	// The name sent as SNI and checked against the certificate. Empty uses
	// Dial_Config.host, which must then be a name, not an address.
	server_name:        string,
	// Trust anchors (Go's RootCAs). Nil uses the platform's roots (on Unix
	// other than Darwin, SSL_CERT_FILE and SSL_CERT_DIR override them, as in
	// Go). Borrowed until the handshake completes.
	root_cas:                    ^Cert_Pool,
	// ALPN protocols in preference order (Go's NextProtos), such as
	// { ALPN_H2, ALPN_HTTP1 }. Nil offers none. Borrowed until the handshake
	// completes.
	next_protos:                 []string,
	// Resumption: a ticket to offer and, with remember_tickets, where new
	// tickets are stored (Go's ClientSessionCache). Both borrowed and optional.
	// Over HTTP/3 the cache is borrowed until the exchange or tunnel that
	// opened the lane ends: tickets the server sends later go to the pool's
	// own cache.
	session:                     ^Session,
	client_session_cache:        ^Session_Cache,
	remember_tickets:            bool,
	// The client's certificates (Go's Certificates): when the server asks for
	// one, the first whose key signs with a scheme the server accepts is
	// sent, else none. The list is borrowed as next_protos is: until the
	// handshake completes, and for a Client's life when it is in its
	// Client_Config (an HTTP/3 lane copies it). The certificates themselves
	// must outlive every connection that may present them.
	certificates:                []^Certificate,
	// Chooses the certificate instead (Go's GetClientCertificate), called with
	// what the server asked for and get_client_certificate_user; nil sends none.
	get_client_certificate:      Get_Client_Certificate,
	get_client_certificate_user: rawptr,
}

Dial_Config :: struct {
	// A DNS name or an IP literal, and the TCP port.
	host:                  string,
	port:                  int,
	// Bounds DNS, connect and the TLS handshake together. Required.
	deadline:              Deadline,
	// For a name: 1 to 8 nameservers. dns_ids are the query IDs, prepared
	// beforehand with prepare_dns_ids (which may block, so not from a
	// callback) and borrowed until the dial completes. Empty: the dial draws
	// DIAL_DNS_IDS fresh IDs of its own from the system's CSPRNG, as a TLS
	// handshake draws its random. Not needed for an IP literal.
	nameservers:           []net.Endpoint,
	dns_ids:               []u16,
	// Rounds over the nameservers, and the wait for one answer. Zero is
	// DIAL_DEFAULT_DNS_ROUNDS and DIAL_DEFAULT_DNS_ATTEMPT_TIMEOUT.
	dns_rounds:            int,
	dns_attempt_timeout:   time.Duration,
	// With both families: how long the lookup waits for the second family
	// once the first has answered with addresses. Zero is DNS_RESOLUTION_DELAY
	// (50 ms, RFC 8305 section 3).
	dns_resolution_delay:  time.Duration,
	// Which address families to resolve. Nil means .Both_A_First; a caller who
	// wants one family only says so (DNS_Family's own zero value is A_Only, so
	// the field is a Maybe). .Both_A_First and .Both_AAAA_First ask A and AAAA
	// at once, each over its own walk of the nameservers: the lookup succeeds
	// with whichever families answered with addresses, the named family's
	// first, and one family's failure (a timeout, SERVFAIL, a truncated answer)
	// no longer fails it while the other has addresses. NXDOMAIN from either
	// fails it. An address policy sees every resolved family.
	family:                Maybe(DNS_Family),
	// The TCP connect races the resolved addresses as RFC 8305 (Happy
	// Eyeballs v2) sections 4 and 5 do: the families interleaved, the
	// preferred one first; each next attempt starts once the one before has
	// been pending for this delay, or at once when it fails; the first
	// connection wins and the others are closed. Zero is
	// DNS_CONNECT_ATTEMPT_DELAY (250 ms); below DNS_CONNECT_MIN_ATTEMPT_DELAY
	// (10 ms) is raised to it; negative is invalid. A dial holds up to
	// DNS_CONNECT_RACE sockets (reactor slots) while it races; the TLS
	// handshake runs over the winner alone.
	connect_attempt_delay: time.Duration,
	// Refuses resolved addresses before any connect, called with
	// address_policy_user. Nil allows all.
	address_policy:        Address_Policy,
	address_policy_user:   rawptr,
	// Nil dials plain TCP.
	tls:                   Maybe(Dial_TLS),
	stream:                Stream_Config,
}

// Backs the empty, non-nil root_cas that asks the TLS capsule for the platform's
// roots. Nothing reads or writes it.
dial_platform_roots: [1]^x509.Certificate

// The query IDs a dial draws for itself when Dial_Config.dns_ids is empty:
// enough for every round, nameserver and family it may query, and the CNAME
// follow-ups.
DIAL_DNS_IDS :: 64

// Resolver defaults when Dial_Config leaves them zero (surf's values).
DIAL_DEFAULT_DNS_ROUNDS :: 2
DIAL_DEFAULT_DNS_ATTEMPT_TIMEOUT :: time.Second
DIAL_DNS_MESSAGES :: 64

// The resolver workspace a Resolve allocates.
DIAL_DNS_TX :: 512
DIAL_DNS_RX :: 2048
DIAL_DNS_ALIASES :: 8
DIAL_DNS_RESULTS :: 16

// The longest DNS name.
DIAL_HOST_MAX :: 253

// DNS plus the address policy without connecting, for transports that are not
// TCP (the HTTP/3 client). Never copy or move it between resolve_begin and
// resolve_destroy.
Resolve :: struct {
	_self:      ^Resolve,
	_task:      ^Task,
	_query:     DNS_Query,
	_workspace: DNS_Workspace,
	_allocator: mem.Allocator,
	_policy:    Address_Policy,
	_user:      rawptr,
	_host:      string,
	_error:     Error,
	// The resolver's status when the query failed.
	_dns_error: DNS_Error,
	_addresses: []net.Endpoint,
	// What the last finish_dns asked of the task, for resolve_wait.
	_resume:    Resume_Result,
	_done:      bool,
	_host_data: [DIAL_HOST_MAX]u8,
	// The fresh query IDs, when the config brought none.
	_id_data:   [DIAL_DNS_IDS]u16,
}

// Dial state of a Stream between dial_begin and the end of the handshake.
Stream_Dial :: struct {
	resolve:     Resolve,
	connect:     DNS_Connect,
	resolving:   bool,
	connecting:  bool,
	delay:       time.Duration,
	tls:         Maybe(Dial_TLS),
	// Dial_Config.deadline as given: stored by dial_begin and read by
	// nothing, since the per-attempt deadline in dial_finish and the
	// Stream's own bound the dial. Known and kept as is (adversarial review
	// 2026-12): removing it changes nothing a consumer sees.
	deadline:    Deadline,
	server_name: [DIAL_HOST_MAX]u8,
	name_size:   int,
}

// Starts dialing config.host. task is the task running this call; with TLS it
// must have on_cancel set. s becomes a TCP or TLS_Client Stream; never copy or
// move it from here on (see transport.odin). Returns an error and leaves s
// quiescent when the dial cannot start.
dial_begin :: proc(s: ^Stream, task: ^Task, config: Dial_Config) -> Error {
	if error := stream_begin_check(s, task); error != nil {
		return error
	}

	r := task.runtime
	settings, valid := stream_config(r, config.stream)
	_, secure := config.tls.?

	if !valid || (secure && task.on_cancel == nil) || config.connect_attempt_delay < 0 {
		return General_Error.Invalid_Config
	}

	s^ = {
		kind       = .TLS_Client if secure else .TCP,
		_self      = s,
		_runtime   = r,
		_task      = task,
		_phase     = .Resolving,
		_allocator = settings.allocator,
		_config    = settings,
		_deadline  = config.deadline,
		_resume    = .Yield,
	}

	d, allocation := new(Stream_Dial, settings.allocator)

	if allocation != nil {
		return stream_unwind(s, allocation)
	}

	s._dial = d
	d.tls, d.deadline, d.delay = config.tls, config.deadline, config.connect_attempt_delay

	if options, ok := config.tls.?; ok {
		name := options.server_name if options.server_name != "" else config.host

		if len(name) == 0 || len(name) > DIAL_HOST_MAX {
			return stream_unwind(s, General_Error.Invalid_Config)
		}

		d.name_size = copy(d.server_name[:], name)
	}

	resolve := config
	resolve.stream.allocator = settings.allocator

	if error := resolve_begin(&d.resolve, task, resolve); error != nil {
		return stream_unwind(s, error)
	}

	d.resolving = true

	return {}
}

// Advances the dial: DNS, the address policy, connect, then the TLS handshake.
// Call it on each resume until it stops returning .Pending; it drives the
// Stream itself (stream_drive). On .Pending call dial_wait and return what it
// asks for. .None means connected (and handshaken: s.protocol holds the ALPN
// result); later calls return .None again. An address policy refusal is
// .Policy_Refused with no connection made; the deadline is .Deadline_Exceeded; a DNS failure
// keeps the resolver's status for stream_dns_status.
dial_finish :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(s._task); error != nil {
		return error
	}

	if s.kind == .TLS_Server {
		return General_Error.Invalid_Config
	}

	if error := stream_drive(s); error != nil {
		return error
	}

	d := s._dial

	if s._phase == .Resolving {
		_, error := resolve_finish(&d.resolve)

		if error == .Pending {
			s._resume = d.resolve._resume
			return error
		}

		if error != nil {
			s._dns_error = d.resolve._dns_error
			stream_dial_release(s)
			return stream_fail(s, error)
		}

		// Connect to the very set the policy accepted, racing its addresses.
		if begin := begin_dns_connect(&d.connect, &d.resolve._query, d.delay);
		   begin.status != .Success {
			s._dns_error = begin
			stream_dial_release(s)
			return stream_fail(s, error_from_dns(begin))
		}

		d.connecting = true
		s._phase = .Connecting
	}

	if s._phase == .Connecting {
		socket, result, error := finish_dns_connect(&d.connect)

		if result != .Done {
			s._resume = result
			return .Pending
		}

		d.connecting = false
		stream_dial_release(s)

		if error.status != .Success {
			s._dns_error = error
			return stream_fail(s, error_from_dns(error))
		}

		s._socket = socket

		if _, secure := d.tls.?; !secure {
			s._phase, s._deadline = .Open, {}
			return {}
		}

		s._phase = .Handshaking

		if error := stream_dial_tls(s); error != nil {
			return error
		}

		s._yield_requested = true
		return .Pending
	}

	if s._phase == .Handshaking {
		t, b := s._tls, s._bridge

		if !t.handshake_done && deadline_expired(s._runtime, s._deadline) {
			// I/O before timers, as accept_tls_finish: what the socket held
			// when the deadline was found passed is taken in and the
			// handshake driven with it; only one that still waits on the
			// server fails.
			for _ in 0 ..< HANDSHAKE_DEADLINE_PASSES {
				if t.handshake_done || !connection_local_work(&b.executor) {
					break
				}

				if error := stream_drive(s); error != nil {
					return error
				}
			}
		}

		if !t.handshake_done {
			if deadline_expired(s._runtime, s._deadline) {
				return stream_fail(s, .Deadline_Exceeded)
			}

			return .Pending
		}

		b.executor._input_first = false
		if error := stream_handshake_error(s); error != nil {
			return error
		}

		state := tls_api.async_connection_state(t.client)
		stream_set_protocol(s, state.negotiated_protocol)
		s._phase, s._deadline = .Open, {}
		return {}
	}

	return stream_phase_error(s)
}

// Arms what dial_finish waits for, with the dial's deadline: .Pending means
// return .Waiting, .None return .Yield, as every *_wait call.
dial_wait :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(s._task); error != nil {
		return error
	}

	if s.kind == .TLS_Server {
		return General_Error.Invalid_Config
	}

	return stream_wait(s, false, false, s._deadline)
}

// Starts the TLS client over the connected socket.
// A failure closes the socket and leaves the Stream failed and quiescent.
stream_dial_tls :: proc(s: ^Stream) -> Error {
	d := s._dial
	options := d.tls.?
	failed :: proc(s: ^Stream, error: Error, failure: TLS_Error = nil) -> Error {
		allocator := s._allocator

		if t := s._tls; t != nil {
			if t.client != nil {
				tls_api.async_abandon(t.client)
			}

			stream_tls_free(t, allocator)
			s._tls = nil
		}

		if b := s._bridge; b != nil {
			free(b, allocator)
			s._bridge = nil
		}

		_ = close_stream(s._socket)
		s._socket = {}
		return stream_fail(s, error, failure)
	}

	if error := stream_tls_new(s); error != nil {
		return failed(s, error)
	}

	if error := stream_bind(s); error != nil {
		return failed(s, error)
	}

	t, b := s._tls, s._bridge
	allocation: mem.Allocator_Error
	t.client, allocation = new(tls_api.Async_Conn, s._allocator)

	if allocation != nil {
		return failed(s, allocation)
	}

	left := time.Duration(s._deadline.at - deadline_after(s._runtime, 0).at)

	if left <= 0 {
		return failed(s, .Deadline_Exceeded)
	}

	config := tls_api.Config {
		server_name        = string(d.server_name[:d.name_size]),
		handshake_timeout  = left,
		next_protos                 = options.next_protos,
		session                     = options.session,
		client_session_cache        = options.client_session_cache,
		remember_tickets            = options.remember_tickets,
		certificates                = options.certificates,
		get_client_certificate      = options.get_client_certificate,
		get_client_certificate_user = options.get_client_certificate_user,
	}

	if options.root_cas != nil {
		config.root_cas = options.root_cas.roots[:options.root_cas.count]
		config.no_system_roots = true
	} else {
		// The TLS capsule loads the platform's anchors for a non-nil empty
		// slice; a nil slice is omitted trust and fails the dial.
		config.root_cas = dial_platform_roots[:0]
	}

	if failure := tls_api.async_client(
		t.client,
		connection_stream(&b.transport),
		connection_executor(&b.executor),
		config,
		s._allocator,
	); failure != nil {
		free(t.client, s._allocator)
		t.client = nil
		// Trust roots, certificates, the server name: .Invalid_Config, and an
		// allocation failure its own kind; stream_failure(s) says which.
		return failed(s, stream_tls_error(s, failure), failure)
	}

	t.client_handshake = {
		callback  = stream_client_handshake_done,
		user_data = s,
	}

	// The handshake's reads and writes end at the dial's deadline, but take
	// in what the socket holds first: the client does not charge the server
	// for the time its own task waited to be scheduled.
	b.executor._input_first = true

	if failure := tls_api.async_handshake(
		t.client,
		&t.client_handshake,
		deadline_to_time(s._runtime, s._deadline),
	);
	   failure != nil {
		return failed(s, stream_tls_error(s, failure), failure)
	}

	return {}
}

stream_client_handshake_done :: proc(op: ^tls_api.Async_Handshake_Operation) {
	s := cast(^Stream)op.user_data
	t := s._tls
	t.handshake_done = true
	t.handshake_error = op.err
	t.handshake_failed = tls_api.async_handshake_error(op)
	// A handshake that completed is not failed for completing past the
	// deadline: it completed from input the socket held when the client
	// looked (_input_first).
}

// Ends the dial's DNS query and connect attempts, if any, and frees the
// resolver workspace. The Stream keeps its dial state for the server name.
stream_dial_release :: proc(s: ^Stream) {
	d := s._dial

	if d == nil {
		return
	}

	if d.connecting {
		_ = close_dns_connect(&d.connect)
		d.connecting = false
	}

	if d.resolving {
		resolve_destroy(&d.resolve)
		d.resolving = false
	}
}

// Starts resolving config.host with config's DNS settings, family and address
// policy; config.tls and config.stream (but its allocator) are ignored. task is
// the task running this call.
resolve_begin :: proc(r: ^Resolve, task: ^Task, config: Dial_Config) -> Error {
	if r == nil || task == nil || task.runtime == nil {
		return General_Error.Invalid_Config
	}

	if r._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	runtime := task.runtime

	if config.deadline == {} || !deadline_valid(runtime, config.deadline) {
		return General_Error.Invalid_Config
	}

	if len(config.host) == 0 { return General_Error.Invalid_Config }
	if len(config.host) > DIAL_HOST_MAX { return General_Error.Invalid_Config }
	if config.port <= 0 { return General_Error.Invalid_Config }
	if config.port > 65535 { return General_Error.Invalid_Config }

	allocator := config.stream.allocator

	if allocator.procedure == nil {
		allocator = context.allocator
	}

	r^ = {
		_self      = r,
		_task      = task,
		_allocator = allocator,
		_policy    = config.address_policy,
		_user      = config.address_policy_user,
		_resume    = .Yield,
	}

	r._host = string(r._host_data[:copy(r._host_data[:], config.host)])

	if error := resolve_workspace(r); error != nil {
		resolve_free(r)
		return error
	}

	family := config.family.? or_else DNS_Family.Both_A_First
	ids := config.dns_ids

	if len(ids) == 0 {
		// Unpredictable and new for every dial. crypto.rand_bytes does not
		// block once the system's entropy pool is ready (only Linux's
		// getrandom can, early in boot); TLS handshakes call it on tasks too.
		crypto.rand_bytes(mem.slice_to_bytes(r._id_data[:]))
		ids = r._id_data[:]
	}

	dns := DNS_Config {
		nameservers      = config.nameservers,
		ids              = ids,
		max_queries      = len(ids),
		rounds           = config.dns_rounds if config.dns_rounds != 0 else DIAL_DEFAULT_DNS_ROUNDS,
		attempt_timeout  =
			config.dns_attempt_timeout if config.dns_attempt_timeout != 0 else
			DIAL_DEFAULT_DNS_ATTEMPT_TIMEOUT,
		max_messages     = DIAL_DNS_MESSAGES,
		resolution_delay = config.dns_resolution_delay,
	}

	if error := begin_dns(
		runtime,
		task,
		&r._query,
		r._host,
		config.port,
		family,
		dns,
		r._workspace,
		config.deadline,
	);
	   error.status != .Success {
		resolve_free(r)
		return error_from_dns(error)
	}

	return {}
}

// .Pending until the query finished: call resolve_wait and return what it
// says. On success the addresses passed the address policy; they borrow
// the Resolve until resolve_destroy. A refusal is .Policy_Refused. On the resolving
// task only: another task gets .Wrong_Task and the query goes on.
resolve_finish :: proc(r: ^Resolve) -> (addresses: []net.Endpoint, error: Error) {
	if r == nil || r._self != r {
		return nil, .Not_Initialized
	}

	if r._done {
		return r._addresses, r._error
	}

	if !is_current_task(r._task) {
		return nil, .Wrong_Task
	}

	result, failure := finish_dns(&r._query)
	r._resume = result

	if result != .Done {
		return nil, .Pending
	}

	r._done = true

	if failure.status != .Success {
		r._dns_error = failure
		r._error = error_from_dns(failure)
		return nil, r._error
	}

	results := dns_results(&r._query)

	// One refused address refuses the set.
	if r._policy != nil && !r._policy(r._host, results, r._user) {
		r._error = .Policy_Refused
		return nil, r._error
	}

	r._addresses = results

	return results, {}
}

// After resolve_finish returned .Pending: .Pending means the resolver armed its
// wait, return .Waiting; .None means return .Yield and call resolve_finish again.
resolve_wait :: proc(r: ^Resolve) -> Error {
	if r == nil || r._self != r {
		return .Not_Initialized
	}

	if error := task_check(r._task); error != nil {
		return error
	}

	if r._done || r._resume != .Waiting {
		return {}
	}

	return .Pending
}

// Closes the query and frees the workspace. Call it once, also after a failure
// or before completion, on the resolving task or on no task once that task no
// longer runs (on_done). A call from another task, or while the task runs
// elsewhere, panics (docs/errors.md, section 4): the query still borrows the
// workspace, which cannot be freed under it.
resolve_destroy :: proc(r: ^Resolve) {
	if r == nil || r._self != r || !owner_or_idle(r._task, "resolve_destroy") {
		return
	}

	if r._query._self == &r._query {
		if closed := close_dns(&r._query); closed.status == .Network && closed.cause == .Task_Busy {
			wrong_task("resolve_destroy")
			return
		}
	}

	resolve_free(r)
}

resolve_workspace :: proc(r: ^Resolve) -> Error {
	allocation: mem.Allocator_Error
	w := &r._workspace
	w.tx, allocation = make([]u8, DIAL_DNS_TX, r._allocator)
	if allocation == nil {
		w.rx, allocation = make([]u8, DIAL_DNS_RX, r._allocator)
	}

	if allocation == nil {
		w.aliases, allocation = make([]DNS_Name, DIAL_DNS_ALIASES, r._allocator)
	}

	if allocation == nil {
		w.results, allocation = make([]net.Endpoint, DIAL_DNS_RESULTS, r._allocator)
	}

	if allocation != nil {
		return allocation
	}

	return {}
}

resolve_free :: proc(r: ^Resolve) {
	w := r._workspace
	allocator := r._allocator
	delete(w.tx, allocator)
	delete(w.rx, allocator)
	delete(w.aliases, allocator)
	delete(w.results, allocator)
	r^ = {}
}

// A resolver failure as the runtime's Error. A name without addresses, and
// servers that all answered SERVFAIL or REFUSED (.Server_Failure, which
// stream_dns_status tells apart), are net.Resolve_Error.Unable_To_Resolve;
// only a lookup that ran out of time is .Deadline_Exceeded.
error_from_dns :: proc(e: DNS_Error) -> Error {
	#partial switch e.status {
	case .Success:
		return {}
	case .Pending:
		return .Pending
	case .Timeout:
		return .Deadline_Exceeded
	case .Cancelled:
		return .Host_Cancelled
	case .Invalid_Config:
		return General_Error.Invalid_Config
	case .Busy:
		// Every query slot is taken: a bound reached, not a wake to wait for.
		return .Capacity
	case .Network:
		if e.cause != nil {
			return error_from_runtime(e.cause)
		}
	}

	return net.Resolve_Error.Unable_To_Resolve
}

// An address policy that refuses every address the IANA special-purpose
// registries do not mark globally reachable, and the forms that embed or
// route to one, IPv4 and IPv6, so a dial reaches only the public internet. One
// refused address refuses the whole set, and so does an empty set.
//
// IPv4: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
// 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24 (6to4 relays),
// 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4
// and 240.0.0.0/4.
//
// IPv6: ::/96 (unspecified, loopback and IPv4-compatible), ::ffff:0:0/96
// (IPv4-mapped) and 2002::/16 (6to4) by the IPv4 address they carry,
// ::ffff:0:0:0/96 (IPv4-translated), 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64),
// 100::/64 (discard), 100:0:0:1::/64 (dummy), 2001::/32 (Teredo), 2001:2::/48
// (benchmarking), 2001:db8::/32 and 3fff::/20 (documentation), 5f00::/16
// (SRv6), fc00::/7, fe80::/10, fec0::/10 and ff00::/8.
address_public_only :: proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool {
	ip4_refused :: proc(ip: net.IP4_Address) -> bool {
		switch {
		case ip[0] == 0 || ip[0] == 10 || ip[0] == 127:
			return true
		case ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127:
			return true
		case ip[0] == 169 && ip[1] == 254:
			return true
		case ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31:
			return true
		case ip[0] == 192 && ip[1] == 0 && (ip[2] == 0 || ip[2] == 2):
			return true
		case ip[0] == 192 && ip[1] == 88 && ip[2] == 99:
			return true
		case ip[0] == 192 && ip[1] == 168:
			return true
		case ip[0] == 198 && (ip[1] == 18 || ip[1] == 19):
			return true
		case ip[0] == 198 && ip[1] == 51 && ip[2] == 100:
			return true
		case ip[0] == 203 && ip[1] == 0 && ip[2] == 113:
			return true
		case ip[0] >= 224:
			return true
		}

		return false
	}

	ip6_refused :: proc(ip: net.IP6_Address) -> bool {
		w: [8]u16
		for word, i in ip {
			w[i] = u16(word)
		}

		embedded :: proc(hi, lo: u16) -> net.IP4_Address {
			return { u8(hi >> 8), u8(hi), u8(lo >> 8), u8(lo) }
		}

		switch {
		case w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0:
			switch w[5] {
			case 0:
				// ::/96: unspecified, loopback, IPv4-compatible.
				return true
			case 0xffff:
				return ip4_refused(embedded(w[6], w[7]))
			}

			return false
		case w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0xffff && w[5] == 0:
			return true
		case w[0] == 0x0064 && w[1] == 0xff9b && w[2] == 0 && w[3] == 0 && w[4] == 0 && w[5] == 0:
			return true
		case w[0] == 0x0064 && w[1] == 0xff9b && w[2] == 1:
			return true
		case w[0] == 0x0100 && w[1] == 0 && w[2] == 0 && (w[3] == 0 || w[3] == 1):
			return true
		case w[0] == 0x2001 && (w[1] == 0 || w[1] == 0x0db8):
			return true
		case w[0] == 0x2001 && w[1] == 2 && w[2] == 0:
			return true
		case w[0] == 0x2002:
			return ip4_refused(embedded(w[1], w[2]))
		case w[0] == 0x3fff && w[1] & 0xf000 == 0:
			// 3fff::/20, documentation (RFC 9637).
			return true
		case w[0] == 0x5f00:
			return true
		case w[0] & 0xfe00 == 0xfc00 || w[0] & 0xff80 == 0xfe80 || w[0] & 0xff00 == 0xff00:
			// fc00::/7; fe80::/10 and fec0::/10; ff00::/8.
			return true
		}

		return false
	}

	if len(addresses) == 0 {
		return false
	}

	for address in addresses {
		switch ip in address.address {
		case net.IP4_Address:
			if ip4_refused(ip) {
				return false
			}
		case net.IP6_Address:
			if ip6_refused(ip) {
				return false
			}
		case:
			return false
		}
	}

	return true
}
