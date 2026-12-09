package async_runtime

import "core:crypto"
import "core:mem"
import "core:net"
import "core:slice"
import "core:sync"
import "core:time"

DNS_Family :: enum {
	A_Only,
	AAAA_Only,
	Both_A_First,
	Both_AAAA_First,
}

DNS_Status :: enum {
	Success,
	Pending,
	Invalid_Config,
	Busy,
	Network,
	Timeout,
	Cancelled,
	No_Data,
	Name_Error,
	Response_Error,
	// Every server asked answered SERVFAIL or REFUSED: a temporary failure of
	// the servers, not of the deadline (Timeout) or of the name.
	Server_Failure,
	Malformed,
	Truncated,
	Limit,
	Alias_Cycle,
	Ignore,
	Retry,
	Follow_Alias,
}

DNS_Error :: struct {
	status: DNS_Status,
	cause:  Error,
}

DNS_Config :: struct {
	nameservers:      []net.Endpoint,
	// Immutable trusted cryptographic random values, consumed once per send.
	ids:              []u16,
	max_queries:      int,
	rounds:           int,
	attempt_timeout:  time.Duration,
	// Answers to the query's questions it reads at most, over UDP and TCP;
	// datagrams from another address or for another question are not counted.
	max_messages:     int,
	// For Both_A_First and Both_AAAA_First: once one family has answered with
	// addresses, how long the query waits for the other before it completes
	// without it (RFC 8305 section 3's Resolution Delay). Zero is
	// DNS_RESOLUTION_DELAY; a negative value is invalid.
	resolution_delay: time.Duration,
}

// RFC 8305 section 3's recommended Resolution Delay.
DNS_RESOLUTION_DELAY :: 50 * time.Millisecond
DNS_Workspace :: struct {
	tx, rx:  []u8,
	aliases: []DNS_Name,
	results: []net.Endpoint,
}

// One address family's question within a DNS_Query: its own walk over the
// servers and rounds, its socket and attempt deadline, its place in the CNAME
// chain and its outcome. Empty is a question not yet sent because its socket
// found no free reactor slot; it starts when the other family's socket closes.
// A truncated UDP answer moves the question to TCP on the same server
// (Connecting, then Sending and Receiving over _tcp), as RFC 7766 section 5
// asks; the family holds one socket either way.
DNS_Lane :: struct {
	_socket:                                       Datagram_Socket,
	_tcp:                                          Connecting_Socket,
	// Over TCP: the bytes of the message (its 2-byte length, then the question
	// or the answer) sent or received so far, and the answer's length.
	_tcp_at, _tcp_size:                            int,
	_tcp_length:                                   [2]u8,
	_server, _round:                               int,
	_attempt:                                      Deadline,
	_type, _tx_count, _aliases, _question_aliases: int,
	// The addresses this family added to the results.
	_first, _count:                                int,
	_id:                                           u16,
	_phase:                                        enum {
		Empty,
		Sending,
		Receiving,
		Connecting,
		Done,
	},
	_error:                                        DNS_Error,
}

// A query of both families asks them at once, each on its own socket (RFC 8305
// section 3). _lanes[0] is the preferred family, whose addresses come first.
DNS_Query :: struct {
	_self:                                                 ^DNS_Query,
	_runtime:                                              ^Runtime,
	_owner:                                                ^Task,
	_epoch, _generation:                                   u64,
	_work:                                                 DNS_Workspace,
	_ids:                                                  []u16,
	_servers:                                              [8]net.Endpoint,
	_server_count, _rounds:                                int,
	_max_queries, _max_messages, _messages, _sent:         int,
	_timeout, _delay:                                      time.Duration,
	// _settle is when the query completes without a family still asking,
	// zero until one family has addresses.
	_deadline, _settle:                                    Deadline,
	_family:                                               DNS_Family,
	_lanes:                                                [2]DNS_Lane,
	// The names in the workspace's alias chain, which both families share.
	_lane_count, _alias_count, _port, _count:              int,
	// Sending while any family's question is live.
	_phase:                                                enum {
		Empty,
		Sending,
		Receiving,
		Done,
	},
	_error:                                                DNS_Error,
}

// Call before starting worker callbacks: the native entropy source may block
// during boot and treats system entropy failure as fatal, matching core:crypto.
prepare_dns_ids :: proc(ids: []u16) -> Error {
	if _worker_runtime != nil || _current_task != nil {
		return .Current_Worker_Active
	}

	crypto.rand_bytes(mem.slice_to_bytes(ids))

	return {}
}

DNS_Region :: struct {
	start, size: uintptr,
}

dns_region :: proc(p: rawptr, n: int) -> DNS_Region {
	return { uintptr(p), uintptr(n) }
}

dns_overlap :: proc(a, b: DNS_Region) -> bool {
	if a.size == 0 || b.size == 0 {
		return false
	}

	return (a.start <= b.start && b.start - a.start < a.size) ||
		(b.start < a.start && a.start - b.start < b.size)
}

dns_workspace_valid :: proc(q: ^DNS_Query, c: DNS_Config, w: DNS_Workspace) -> bool {
	if len(w.tx) < 271 { return false }
	if len(w.tx) > 4096 { return false }
	if len(w.rx) < 512 { return false }
	if len(w.rx) > 4096 { return false }
	if len(w.aliases) < 1 { return false }
	if len(w.aliases) > 9 { return false }
	if len(w.results) < 1 { return false }
	if len(w.results) > 64 { return false }

	regions := [4]DNS_Region {
		dns_region(raw_data(w.tx), len(w.tx)),
		dns_region(raw_data(w.rx), len(w.rx)),
		dns_region(raw_data(w.aliases), len(w.aliases) * size_of(DNS_Name)),
		dns_region(raw_data(w.results), len(w.results) * size_of(net.Endpoint)),
	}

	protected := [3]DNS_Region {
		dns_region(q, size_of(DNS_Query)),
		dns_region(raw_data(c.ids), len(c.ids) * size_of(u16)),
		dns_region(raw_data(c.nameservers), len(c.nameservers) * size_of(net.Endpoint)),
	}

	for a, i in regions {
		if a.start == 0 {
			return false
		}

		for b in regions[:i] {
			if dns_overlap(a, b) {
				return false
			}
		}

		for b in protected {
			if dns_overlap(a, b) {
				return false
			}
		}
	}

	// Query writes must not corrupt borrowed IDs or source nameservers.
	for b in protected[1:] {
		if dns_overlap(protected[0], b) {
			return false
		}
	}

	return true
}

// Stable Query and exclusive backing storage are borrowed until terminal/close.
// Numeric addresses, and "localhost" and the names under it (RFC 6761 section
// 6.3: 127.0.0.1 and ::1 by the family, the preferred first), use results only
// and require no nameservers or entropy. A name under "onion" ends at once with
// Name_Error, without a question (RFC 7686 section 2).
// Both_A_First and Both_AAAA_First ask A and AAAA at once, each on its own
// socket (two reactor slots; with one free, the second family waits for the
// first's to close) and over its own walk of the servers and rounds, as RFC
// 8305 section 3 does. The query succeeds with every family that has answered
// with addresses, the named family's first; once one has, the other gets
// config.resolution_delay before the query completes without it. NXDOMAIN from
// either family is Name_Error; see dns_failure for a query whose families all
// failed. An answer with more addresses than work.results holds gives the
// first of them; while the other family has not answered, the first to answer
// leaves half of results to it. A UDP answer that is truncated (TC) or too large for rx is asked
// again over TCP on the same server, in the family's one socket slot (RFC 7766
// section 5); a TC bit over TCP is ignored, and the family ends with Truncated
// only when the TCP answer is too large for rx or TCP connect is unsupported
// here.
begin_dns :: proc(
	r: ^Runtime,
	owner: ^Task,
	q: ^DNS_Query,
	host: string,
	port: int,
	family: DNS_Family,
	config: DNS_Config,
	work: DNS_Workspace,
	deadline: Deadline,
) -> DNS_Error {
	if q == nil || r == nil || !r.scheduler.initialized {
		return { status = .Invalid_Config }
	}

	if q._self != nil && q._phase != .Done && q._phase != .Empty {
		return { status = .Busy }
	}

	if port <= 0 || port > 65535 || deadline.epoch != r.epoch || deadline.at <= 0 {
		return { status = .Invalid_Config }
	}

	if !dns_workspace_valid(q, config, work) {
		return { status = .Invalid_Config }
	}

	if family != .A_Only &&
	   family != .AAAA_Only &&
	   family != .Both_A_First &&
	   family != .Both_AAAA_First {
		return { status = .Invalid_Config }
	}

	// Parse before mutating any caller storage, including a hostname borrowed
	// from a previous result/name buffer.
	name: DNS_Name
	a4, ip4 := dns_literal4(host)
	a6, ip6 := dns_literal6(host)

	if !ip4 && !ip6 && !dns_host(host, &name) {
		return { status = .Invalid_Config }
	}

	localhost := !ip4 && !ip6 && dns_localhost(&name)
	onion := !ip4 && !ip6 && dns_onion(&name)

	if !ip4 && !ip6 && !localhost && !onion {
		if len(config.nameservers) < 1 { return { status = .Invalid_Config } }
		if len(config.nameservers) > 8 { return { status = .Invalid_Config } }
		if config.rounds < 1 { return { status = .Invalid_Config } }
		if config.rounds > 4 { return { status = .Invalid_Config } }
		if config.max_queries < 1 { return { status = .Invalid_Config } }
		if config.max_queries > 576 { return { status = .Invalid_Config } }
		if len(config.ids) < config.max_queries { return { status = .Invalid_Config } }
		if config.max_messages < 1 { return { status = .Invalid_Config } }
		if config.max_messages > 1024 { return { status = .Invalid_Config } }
		if config.attempt_timeout <= 0 { return { status = .Invalid_Config } }
		if config.resolution_delay < 0 { return { status = .Invalid_Config } }

		for ep in config.nameservers {
			if ep.address == nil || ep.port <= 0 || ep.port > 65535 {
				return { status = .Invalid_Config }
			}
		}
	}

	w, locked := lock_task_worker(r, owner)
	valid :=
		locked == nil &&
		owner.state != .Done &&
		owner.state != .Queued &&
		(owner.state != .Running || owner == _current_task)
	stopped := locked == nil && (w.stopping || cancelled(owner))

	if locked == nil {
		sync.unlock(&w.mu)
	}

	if !valid {
		return { status = .Invalid_Config }
	}

	if stopped {
		return { status = .Cancelled }
	}

	if runtime_now(r) >= deadline.at {
		return { status = .Timeout }
	}

	generation := q._generation + 1

	if generation == 0 {
		generation = 1
	}

	q^ = DNS_Query {
		_generation   = generation,
		_self         = q,
		_runtime      = r,
		_owner        = owner,
		_epoch        = r.epoch,
		_work         = work,
		_deadline     = deadline,
		_family       = family,
		_port         = port,
		_ids          = config.ids,
		_server_count = len(config.nameservers),
		_rounds       = config.rounds,
		_max_queries  = config.max_queries,
		_max_messages = config.max_messages,
		_timeout      = config.attempt_timeout,
		_delay        =
			config.resolution_delay if config.resolution_delay != 0 else DNS_RESOLUTION_DELAY,
	}

	if ip4 || ip6 {
		q._phase = .Done

		if (ip4 && family == .AAAA_Only) || (ip6 && family == .A_Only) {
			q._error = {
				status = .No_Data,
			}; return q._error
		}

		address: net.Address

		if ip4 {
			address = a4
		} else {
			address = a6
		}

		q._work.results[0] = { address, port }
		q._count = 1
		return {}
	}

	if localhost {
		// RFC 6761 section 6.3: loopback, never asked of a nameserver. Both
		// families give both addresses, the preferred first, as many as the
		// results hold.
		q._phase = .Done
		v4 := net.Endpoint{ net.IP4_Loopback, port }
		v6 := net.Endpoint{ net.IP6_Loopback, port }
		first, second := v4, v6

		if family == .AAAA_Only || family == .Both_AAAA_First {
			first, second = v6, v4
		}

		q._work.results[0] = first
		q._count = 1
		if (family == .Both_A_First || family == .Both_AAAA_First) && len(q._work.results) > 1 {
			q._work.results[1] = second
			q._count = 2
		}

		return {}
	}

	if onion {
		// RFC 7686 section 2: a .onion name is never asked of a nameserver,
		// so it does not leak to one; it does not exist here (NXDOMAIN).
		q._phase = .Done
		q._error = {
			status = .Name_Error,
		}

		return q._error
	}

	copy(q._servers[:], config.nameservers)
	q._work.aliases[0] = name
	q._alias_count = 1
	q._lane_count = 2 if family == .Both_A_First || family == .Both_AAAA_First else 1
	preferred := 28 if family == .AAAA_Only || family == .Both_AAAA_First else 1
	q._lanes[0] = {
		_type    = preferred,
		_aliases = 1,
	}

	q._lanes[1] = {
		_type    = 1 if preferred == 28 else 28,
		_aliases = 1,
	}

	q._phase = .Sending

	for i in 0 ..< q._lane_count {
		dns_lane_open(q, i)

		if q._phase == .Done {
			return q._error
		}
	}

	if dns_settle(q) {
		return q._error
	}

	return {}
}

// Only a plain address literal skips DNS. core:net also accepts a port
// ("127.0.0.1:9999", "[::1]:9999"), which would be dropped here, and the
// short and non-decimal IPv4 forms ("100.100" is 100.0.0.100), which a caller's
// host filter would not read as that address. Those are host names or invalid.
dns_literal4 :: proc(host: string) -> (net.IP4_Address, bool) {
	parts, digits := 1, 0

	for c, i in transmute([]u8)host {
		switch c {
		case '.':
			if digits == 0 {
				return {}, false
			}

			parts += 1
			digits = 0
		case '0' ..= '9':
			// A leading zero selects octal in the permissive parser.
			if digits == 1 && host[i - 1] == '0' {
				return {}, false
			}

			digits += 1
		case:
			return {}, false
		}
	}

	if parts != 4 || digits == 0 {
		return {}, false
	}

	return net.parse_ip4_address(host)
}

// RFC 6761 section 6.3: "localhost" and every name under it are loopback.
// name is as dns_host leaves it: lower case, without the root's dot.
dns_localhost :: proc(name: ^DNS_Name) -> bool {
	LOCALHOST :: "localhost"
	n := name.count

	if n < len(LOCALHOST) || string(name.bytes[n - len(LOCALHOST):n]) != LOCALHOST {
		return false
	}

	return n == len(LOCALHOST) || name.bytes[n - len(LOCALHOST) - 1] == '.'
}

// RFC 7686 section 2: names whose last label is "onion" are Tor rendezvous
// names, which resolvers answer with NXDOMAIN instead of asking a nameserver.
// name is as dns_host leaves it: lower case, without the root's dot. The bare
// name "onion" is the TLD itself, not a service, and goes to DNS as Go sends
// it.
dns_onion :: proc(name: ^DNS_Name) -> bool {
	ONION :: ".onion"
	n := name.count

	return n > len(ONION) && string(name.bytes[n - len(ONION):n]) == ONION
}

dns_literal6 :: proc(host: string) -> (net.IP6_Address, bool) {
	colon := false

	for c in transmute([]u8)host {
		if c == '[' || c == ']' {
			return {}, false
		}

		colon ||= c == ':'
	}

	if !colon {
		return {}, false
	}

	return net.parse_ip6_address(host)
}

// Ends the query: every family's socket closes, and a late answer is dropped.
// On success the preferred family's addresses come first, whichever answered
// first.
dns_terminal :: proc(q: ^DNS_Query, error: DNS_Error) -> DNS_Error {
	for &l in q._lanes {
		dns_lane_close(&l)
	}

	q._phase = .Done
	q._error = error
	if error.status != .Success {
		q._count = 0
		return error
	}

	preferred, other := &q._lanes[0], &q._lanes[1]

	if preferred._count > 0 && other._count > 0 && other._first < preferred._first {
		dns_rotate(q._work.results[:q._count], other._count)
	}

	return error
}

// Moves s[:k] behind s[k:] in place.
dns_rotate :: proc(s: []net.Endpoint, k: int) {
	slice.reverse(s[:k])
	slice.reverse(s[k:])
	slice.reverse(s)
}

// Ends one family's question. The query goes on while another family's does;
// dns_settle decides when it ends.
dns_lane_end :: proc(q: ^DNS_Query, i: int, error: DNS_Error) {
	l := &q._lanes[i]
	dns_lane_close(l)
	l._phase = .Done
	l._error = error
}

// Closes the family's socket, UDP or TCP.
dns_lane_close :: proc(l: ^DNS_Lane) {
	_ = close(l._socket)
	l._socket = {}
	if dns_lane_tcp(l) {
		_ = close(l._tcp._socket)
	}

	l._tcp = {}
	l._tcp_at, l._tcp_size = 0, 0
}

// True while the family's question goes over TCP.
dns_lane_tcp :: proc(l: ^DNS_Lane) -> bool {
	return l._tcp._socket._runtime != nil
}

// True while the family's question is out: sent or about to be, on either
// transport.
dns_lane_live :: proc(l: ^DNS_Lane) -> bool {
	return l._phase == .Sending || l._phase == .Receiving || l._phase == .Connecting
}

// True while the other family holds rx: part of its TCP answer is there, and
// the rest is still to be read. Only one family's answer is in rx at a time,
// whichever transport each reads it over.
dns_rx_held :: proc(q: ^DNS_Query, i: int) -> bool {
	other := &q._lanes[1 - i]

	return dns_lane_tcp(other) && other._phase == .Receiving && other._tcp_at > 2
}

// The query's deadline passed: whatever a family has resolved is the answer.
dns_expire :: proc(q: ^DNS_Query) -> DNS_Error {
	for l in q._lanes[:q._lane_count] {
		if l._phase == .Done && l._error.status == .Success {
			return dns_terminal(q, {})
		}
	}

	return dns_terminal(q, { status = .Timeout })
}

// Ends the query once its families allow it, and says whether it has ended.
// NXDOMAIN from either family ends it: the name does not exist. With every
// family done it succeeds if one has addresses, and fails with dns_failure
// otherwise. Once one family has addresses the others get the Resolution
// Delay, then the query completes without them (RFC 8305 section 3).
dns_settle :: proc(q: ^DNS_Query) -> bool {
	if q._phase == .Done {
		return true
	}

	live, succeeded, deferred := 0, false, false

	for &l in q._lanes[:q._lane_count] {
		switch l._phase {
		case .Done:
			if l._error.status == .Name_Error {
				dns_terminal(q, l._error)
				return true
			}

			succeeded ||= l._error.status == .Success
		case .Empty:
			live += 1
			deferred = true
		case .Sending, .Receiving, .Connecting:
			live += 1
		}
	}

	if live == 0 {
		dns_terminal(q, {} if succeeded else dns_failure(q))
		return true
	}

	// A family still waiting for a socket slot has not been asked yet: its
	// delay starts once it is.
	if !succeeded || deferred {
		return false
	}

	now := runtime_now(q._runtime)

	if q._settle.at == 0 {
		q._settle = {
			epoch = q._epoch,
			at    = min(q._deadline.at, now + min(i64(q._delay), max(i64) - now)),
		}
	}

	if now >= q._settle.at {
		dns_terminal(q, {})
		return true
	}

	return false
}

// The error of a query whose every family failed: the preferred family's,
// unless it only found no address of its family (No_Data), then the other's.
// So No_Data means that neither family has an address, and a timeout or a
// server failure of the other family is not hidden behind it.
dns_failure :: proc(q: ^DNS_Query) -> DNS_Error {
	error := q._lanes[0]._error

	if error.status == .No_Data && q._lane_count == 2 {
		error = q._lanes[1]._error
	}

	return error
}

// Opens family i's current server, moving past servers that cannot be opened.
dns_lane_open :: proc(q: ^DNS_Query, i: int) {
	error, skip := dns_open_server(q, i)

	if skip {
		dns_lane_retry(q, i, error)
	}
}

// A failure of this one server alone (skip) leaves the family's question live
// for the next server. A family out of query IDs ends with Limit, and one that
// finds no reactor slot once the other family has ended ends alone with
// Capacity. Every other failure ends the query.
dns_open_server :: proc(q: ^DNS_Query, i: int) -> (error: DNS_Error, skip: bool) {
	l := &q._lanes[i]

	if runtime_now(q._runtime) >= q._deadline.at {
		return dns_expire(q), false
	}

	if q._sent >= q._max_queries {
		dns_lane_end(q, i, { status = .Limit })
		return l._error, false
	}

	r := q._runtime
	admission: Error = General_Error.Not_Registered

	if rx := task_reactor(r, q._owner); rx != nil {
		sync.lock(&rx.mu)
		sync.lock(&rx.worker.mu)
		admission = socket_admission_locked(r, rx, q._owner)
		sync.unlock(&rx.worker.mu)
		sync.unlock(&rx.mu)
	}

	// Each family holds a socket. Without a free slot for the second, it waits
	// for the first family's to close, and the families are asked in turn. A
	// family that finds no slot once the other has ended ends alone: the
	// addresses the other found stand, and dns_settle ends the query.
	if admission == General_Error.Capacity && q._lane_count == 2 {
		other := &q._lanes[1 - i]

		if dns_lane_live(other) {
			l._phase = .Empty
			return {}, false
		}

		if other._phase == .Done {
			dns_lane_end(q, i, { status = .Network, cause = admission })
			return l._error, false
		}
	}

	if admission != nil {
		return dns_terminal(q, { status = .Network, cause = admission }), false
	}

	ep := q._servers[l._server]
	bind: net.Endpoint
	switch _ in ep.address {case net.IP4_Address:
		bind = { net.IP4_Any, 0 }
	case net.IP6_Address:
		bind = { net.IP6_Any, 0 }
	}

	socket, bind_error := bind_udp(q._runtime, q._owner, bind)

	if bind_error != nil {
		// For example no IPv6 on this host: a server of the other family may work.
		// Any other failure (the task cancelled, the runtime without a reactor)
		// ends the query, as the admission check above does.
		if dns_server_failure(bind_error) {
			return { status = .Network, cause = bind_error }, true
		}

		return dns_terminal(q, { status = .Network, cause = bind_error }), false
	}

	l._socket = socket
	now := runtime_now(q._runtime)
	l._attempt = {
		epoch = q._epoch,
		at    = min(q._deadline.at, now + min(i64(q._timeout), max(i64) - now)),
	}

	l._id = q._ids[q._sent]
	q._sent += 1
	l._question_aliases = l._aliases
	l._phase = .Sending

	return {}, false
}

// True for an error that concerns the one server tried (unreachable, refused,
// no route for its family), not the query, the task or the runtime.
dns_server_failure :: proc(error: Error) -> bool {
	_, system := error.(Platform_Error)

	return system || is_network_error(error)
}

// Moves family i to the next server, and to the next round after the last one.
// With every round spent the family ends with exhausted: Timeout unless the
// last server failed in its own way.
dns_lane_retry :: proc(q: ^DNS_Query, i: int, exhausted: DNS_Error = { status = .Timeout }) {
	l := &q._lanes[i]
	dns_lane_close(l)
	last := exhausted

	for {
		l._server += 1

		if l._server == q._server_count {
			l._server = 0
			l._round += 1
		}

		if l._round >= q._rounds {
			dns_lane_end(q, i, last)
			return
		}

		error, skip := dns_open_server(q, i)

		if !skip {
			return
		}

		last = error
	}
}

// The resolved addresses, visible only once the query has completed with
// success: those of every family that answered before it completed, the
// preferred family's first. A family that failed, or had not answered within
// the Resolution Delay, adds none.
dns_results :: proc(q: ^DNS_Query) -> []net.Endpoint {
	if q == nil || q._self != q || q._phase != .Done || q._error.status != .Success {
		return nil
	}

	return q._work.results[:q._count]
}

finish_dns :: proc(q: ^DNS_Query) -> (Resume_Result, DNS_Error) {
	if q == nil || q._self != q || q._runtime == nil {
		return .Done, { status = .Invalid_Config }
	}

	r := q._runtime

	if q._epoch != r.epoch || !r.scheduler.initialized {
		return .Done, { status = .Invalid_Config }
	}

	if _current_task != q._owner {
		return .Done, { status = .Network, cause = .Wrong_Task }
	}

	if q._phase == .Done {
		return .Done, q._error
	}

	if cancelled(q._owner) {
		return .Done, dns_terminal(q, { status = .Cancelled })
	}

	if runtime_now(r) >= q._deadline.at {
		return .Done, dns_expire(q)
	}

	// Each pass steps every live family once. Waiting needs every live family
	// armed in this run: the scheduler clears the waits before each one.
	for _ in 0 ..< 4 {
		progress := false

		for i in 0 ..< q._lane_count {
			if q._lanes[i]._phase == .Done {
				continue
			}

			if dns_lane_step(q, i) {
				progress = true
			}

			if dns_settle(q) {
				return .Done, q._error
			}
		}

		if !progress {
			return .Waiting, { status = .Pending }
		}
	}

	return .Yield, { status = .Pending }
}

// One step of family i. True when it changed something (a datagram consumed,
// a server moved past, the family or the query ended); false when it waits:
// its socket armed, or (Empty) a socket slot that the other family holds, or
// (over TCP) rx that the other family's TCP answer is being read into.
dns_lane_step :: proc(q: ^DNS_Query, i: int) -> bool {
	l := &q._lanes[i]

	if l._phase == .Empty {
		if dns_lane_live(&q._lanes[1 - i]) {
			return false
		}

		dns_lane_open(q, i)
		return true
	}

	// After one family answered, the other's wait ends at the Resolution Delay.
	wait := l._attempt

	if q._settle.at != 0 && q._settle.at < wait.at {
		wait.at = q._settle.at
	}

	if dns_lane_tcp(l) {
		return dns_lane_tcp_step(q, i, wait)
	}

	if l._phase == .Sending {
		// The families share tx: write the question just before its send.
		dns_encode(q, i)
		_, error := send_udp(l._socket, q._servers[l._server], q._work.tx[:l._tx_count], wait)

		if error == .Pending {
			return false
		}

		if is_timeout(error) {
			return dns_lane_expired(q, i)
		}

		if dns_server_failure(error) {
			dns_lane_retry(q, i, { status = .Network, cause = error })
			return true
		}

		if error != nil {
			dns_terminal(q, { status = .Network, cause = error })
			return true
		}

		l._phase = .Receiving
	}

	// The message cap is the query's, but a family it stops ends alone, so the
	// addresses another family already has still stand. It counts answers to
	// this query's questions: a stray datagram costs only its receive, and the
	// attempt deadline and the step's pass limit bound them.
	if q._messages >= q._max_messages {
		dns_lane_end(q, i, { status = .Limit })
		return true
	}

	// The families share rx. While the other family has part of its TCP answer
	// there, the datagram arrives in tx, which is idle between sends (each
	// send encodes its question first): left in the socket, it would be lost
	// at this family's attempt deadline. One too large for tx is asked again
	// over TCP, as one too large for rx is.
	buffer := q._work.rx

	if dns_rx_held(q, i) {
		buffer = q._work.tx
	}

	n, peer, error := receive_udp(l._socket, buffer, wait)

	if error == .Pending {
		return false
	}

	if is_timeout(error) {
		return dns_lane_expired(q, i)
	}

	if dns_server_failure(error) {
		dns_lane_retry(q, i, { status = .Network, cause = error })
		return true
	}

	if error != nil && error != .Datagram_Truncated {
		dns_terminal(q, { status = .Network, cause = error })
		return true
	}

	if peer != q._servers[l._server] {
		return true
	}

	if error == .Datagram_Truncated && n >= 2 && dns_u16(buffer[:n], 0) != int(l._id) {
		return true
	}

	// An answer too large for the buffer, or one the server truncated (TC):
	// ask again over TCP.
	if error == .Datagram_Truncated {
		q._messages += 1
		dns_lane_tcp_open(q, i)
		return true
	}

	before := q._count
	status := dns_decode(q, buffer[:n], i)

	if status != .Ignore {
		q._messages += 1
	}

	if status == .Truncated {
		dns_lane_tcp_open(q, i)
		return true
	}

	dns_lane_answer(q, i, status, before, buffer[:n])

	return true
}

// Acts on the decoded answer p to family i's question.
dns_lane_answer :: proc(q: ^DNS_Query, i: int, status: DNS_Status, before: int, p: []u8) {
	l := &q._lanes[i]

	if status != .Success {
		// A decode that stopped part way (Limit) keeps none of its addresses.
		q._count = before
	}

	#partial switch status {
	case .Ignore:
	case .Retry:
		dns_lane_retry(q, i, dns_retry_error(p))
	case .Follow_Alias:
		dns_lane_close(l)
		l._server = 0
		l._round = 0
		dns_lane_open(q, i)
	case .Success:
		l._first = before
		l._count = q._count - before
		dns_lane_end(q, i, {} if l._count > 0 else { status = .No_Data })
	case .Malformed:
		// "Bizarre contents" from this server: ask the next one (RFC 1034
		// section 5.3.3 step 4), as Go does. The family ends Malformed when
		// none is left. Alias_Cycle and Limit are the data's, not one
		// server's, and end it at once.
		dns_lane_retry(q, i, { status = .Malformed })
	case:
		dns_lane_end(q, i, { status = status })
	}
}

// Moves family i's question to TCP on the same server, after a truncated UDP
// answer (RFC 7766 section 5, RFC 1123 section 6.1.3.2). The same question
// and ID go out with a fresh attempt deadline, within the query's. Without TCP
// connect on this platform the family ends with Truncated.
dns_lane_tcp_open :: proc(q: ^DNS_Query, i: int) {
	l := &q._lanes[i]
	dns_lane_close(l)
	now := runtime_now(q._runtime)

	if now >= q._deadline.at {
		dns_expire(q)
		return
	}

	l._attempt = {
		epoch = q._epoch,
		at    = min(q._deadline.at, now + min(i64(q._timeout), max(i64) - now)),
	}

	connecting, error := begin_connect(q._runtime, q._owner, q._servers[l._server], l._attempt)

	switch {
	case error == nil:
		l._tcp = connecting
		l._phase = .Connecting
	case error == .Unsupported_Operation:
		dns_lane_end(q, i, { status = .Truncated })
	case is_timeout(error) || dns_server_failure(error):
		dns_lane_retry(q, i, { status = .Network, cause = error })
	case:
		dns_terminal(q, { status = .Network, cause = error })
	}
}

// One step of family i over TCP: connect, send the question with its 2-byte
// length, read the answer's length and then the answer into rx.
dns_lane_tcp_step :: proc(q: ^DNS_Query, i: int, wait: Deadline) -> bool {
	l := &q._lanes[i]

	if l._phase == .Connecting {
		_, error := finish_connect(l._tcp, wait)

		if error == .Pending {
			return false
		}

		if error != nil {
			return dns_lane_tcp_failed(q, i, error)
		}

		l._phase = .Sending
		l._tcp_at = 0
	}

	if l._phase == .Sending {
		// The families share tx: write the question before each send.
		dns_encode(q, i)
		length: [2]u8
		dns_put16(length[:], 0, l._tx_count)
		for l._tcp_at < 2 + l._tx_count {
			parts := [2][]u8{
				length[min(l._tcp_at, 2):],
				q._work.tx[max(l._tcp_at - 2, 0):l._tx_count],
			}

			n, error := write_parts(l._tcp._socket, parts[:], wait)

			if error == .Pending {
				return false
			}

			if error != nil {
				return dns_lane_tcp_failed(q, i, error)
			}

			l._tcp_at += n
		}

		l._phase = .Receiving
		l._tcp_at, l._tcp_size = 0, 0
	}

	if l._tcp_at == 0 && q._messages >= q._max_messages {
		dns_lane_end(q, i, { status = .Limit })
		return true
	}

	for l._tcp_at < 2 || l._tcp_at - 2 < l._tcp_size {
		// The 2-byte length has its own storage; the answer goes into rx,
		// which the families share: it waits while the other family has part
		// of its TCP answer there, as a datagram does. That family's socket
		// wakes the task, and this family's bytes stay in its socket.
		if l._tcp_at >= 2 && dns_rx_held(q, i) {
			return false
		}

		dst := l._tcp_length[l._tcp_at:] if l._tcp_at < 2 else q._work.rx[l._tcp_at - 2:l._tcp_size]
		n, error := read(l._tcp._socket, dst, wait)

		if error == .Pending {
			return false
		}

		if error != nil {
			return dns_lane_tcp_failed(q, i, error)
		}

		l._tcp_at += n
		if l._tcp_at == 2 {
			l._tcp_size = dns_u16(l._tcp_length[:], 0)
			// An answer that rx cannot hold stays truncated.
			if l._tcp_size > len(q._work.rx) {
				dns_lane_end(q, i, { status = .Truncated })
				return true
			}
		}
	}

	q._messages += 1
	n := l._tcp_size
	before := q._count
	status := dns_decode(q, q._work.rx[:n], i)
	#partial switch status {
	case .Ignore:
		// Nothing else comes on this connection: the server answered another
		// question.
		q._count = before
		dns_lane_retry(q, i, { status = .Malformed })
		return true
	}

	dns_lane_answer(q, i, status, before, q._work.rx[:n])

	return true
}

// A TCP step of family i failed with error. A timeout is the attempt's, as on
// UDP; a refused, reset or closed connection moves to the next server; any
// other failure ends the query.
dns_lane_tcp_failed :: proc(q: ^DNS_Query, i: int, error: Error) -> bool {
	if is_timeout(error) {
		return dns_lane_expired(q, i)
	}

	if error == .EOF || dns_server_failure(error) {
		dns_lane_retry(q, i, { status = .Network, cause = error })
		return true
	}

	dns_terminal(q, { status = .Network, cause = error })

	return true
}

// What a family that this answer moved past ends with if no server is left: a
// SERVFAIL or REFUSED is the servers' temporary trouble, Server_Failure (Go's
// DNSError with IsTemporary, not IsTimeout); any other rcode (FORMERR, NOTIMP,
// ...) and a lame referral are Response_Error. Timeout stays for attempts that
// ran out of time.
dns_retry_error :: proc(p: []u8) -> DNS_Error {
	rcode := int(p[3]) & 15 if len(p) >= 4 else 0

	if rcode == 2 || rcode == 5 {
		return { status = .Server_Failure }
	}

	return { status = .Response_Error }
}

// Family i's wait ran out. At the Resolution Delay that is the query's to
// settle; at the attempt deadline the family moves to the next server.
dns_lane_expired :: proc(q: ^DNS_Query, i: int) -> bool {
	if q._settle.at != 0 && runtime_now(q._runtime) >= q._settle.at {
		return false
	}

	dns_lane_retry(q, i)

	return true
}

// Publish abandonment while scheduler ownership is locked, before close wakes
// a parked owner. A callback on another worker must leave Query untouched.
close_dns :: proc(q: ^DNS_Query) -> DNS_Error {
	if q == nil || q._self != q || q._runtime == nil {
		return { status = .Invalid_Config }
	}

	r := q._runtime

	if _current_task != nil && _current_task != q._owner {
		return { status = .Network, cause = .Wrong_Task }
	}

	rx := task_reactor(r, q._owner)

	if rx == nil {
		// The owner left the runtime: a query it ended holds no socket.
		if q._phase == .Done {
			return q._error
		}

		return { status = .Network, cause = .Not_Registered }
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	sync.lock(&rx.worker.mu)
	defer sync.unlock(&rx.worker.mu)
	if q._owner.state == .Running && q._owner != _current_task {
		return { status = .Network, cause = .Task_Busy }
	}

	return dns_close_locked(q)
}

// Closes every family's socket. Both are checked before either is closed, so a
// refusal leaves the query as it was.
dns_close_locked :: proc(q: ^DNS_Query) -> DNS_Error {
	if q._phase == .Done {
		return q._error
	}

	indices: [len(q._lanes)]int
	exists: [len(q._lanes)]bool
	waiting := false

	for &l, i in q._lanes {
		tcp := dns_lane_tcp(&l)
		slot, index, error := lookup_socket_locked(l._tcp._socket if tcp else l._socket._socket)

		if error != nil && error != .Handle_Closed {
			return { status = .Network, cause = error }
		}

		if error == nil {
			// Over TCP the socket is connecting, or the stream it became.
			kind :=
				slot.kind == .Connecting ||
				slot.kind == .Stream if tcp else slot.kind == .Datagram

			if !kind || slot.task != q._owner {
				return { status = .Network, cause = .Bad_Socket }
			}
		}

		if error == nil {
			indices[i] = index
			exists[i] = true
			waiting ||= slot.waiting != {}
		}
	}

	for &l in q._lanes {
		l._socket = {}
		l._tcp = {}
		l._tcp_at, l._tcp_size = 0, 0
	}

	q._count = 0
	q._phase = .Done
	q._error = {
		status = .Cancelled,
	}

	rx := task_reactor(q._runtime, q._owner)

	for index, i in indices {
		if exists[i] {
			close_slot_locked(rx, index)
		}
	}

	if waiting && q._owner != _current_task && q._owner.state != .Done {
		wake_locked(rx.worker, q._owner)
	}

	return q._error
}

DNS_Name :: struct {
	bytes: [255]u8,
	count: int,
}

dns_u16 :: proc(p: []u8, i: int) -> int {
	return int(p[i]) << 8 | int(p[i + 1])
}

dns_put16 :: proc(p: []u8, i, v: int) {
	p[i] = u8(v >> 8)
	p[i + 1] = u8(v)
}

dns_lower :: proc(c: u8) -> u8 {
	return c + 32 if c >= 'A' && c <= 'Z' else c
}

// The bytes of a host name's labels: letters, digits, hyphen (RFC 1123) and
// underscore, which service and attribute names carry (_srv.example.com,
// RFC 8552), as Go's isDomainName allows. RFC 2181 section 11 lets a label hold
// any byte; only a name the query asks for or follows must be a host name.
dns_label_byte :: proc(c: u8) -> bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '-' ||
		c == '_'
}

dns_equal :: proc(a, b: ^DNS_Name) -> bool {
	if a.count != b.count {
		return false
	}

	for i in 0 ..< a.count {
		if dns_lower(a.bytes[i]) != dns_lower(b.bytes[i]) {
			return false
		}
	}

	return true
}

// Whether host is a host name, and its labels in out: lower case, without the
// root's dot. RFC 1123 section 2.1: a label is letters, digits and hyphens
// (dns_label_byte) and neither starts nor ends with a hyphen; a name of digits
// and dots alone is not a host name but a failed IP literal, which the servers
// would only answer NXDOMAIN. Go's isDomainName refuses both too.
dns_host :: proc(host: string, out: ^DNS_Name) -> bool {
	name := host

	if len(name) > 0 && name[len(name) - 1] == '.' {
		name = name[:len(name) - 1]
	}

	if len(name) == 0 || len(name) > 253 {
		return false
	}

	label, last, non_numeric := 0, u8('.'), false

	for c, i in transmute([]u8)name {
		if c == '.' {
			if label == 0 || label > 63 || last == '-' {
				return false
			}

			label = 0
		} else {
			if !dns_label_byte(c) || (c == '-' && last == '.') {
				return false
			}

			non_numeric ||= c < '0' || c > '9'
			label += 1
		}

		last = c
		out.bytes[i] = dns_lower(c)
	}

	if label == 0 || label > 63 || last == '-' {
		return false
	}

	out.count = len(name)

	return non_numeric
}

// A bounded, allocation-free decoder. Backward pointers plus a step cap reject
// indirect compression cycles and keep attacker-controlled work finite. ok
// checks the wire structure only; host also says every label byte is one
// dns_label_byte accepts, so the dotted text in out is the name's labels. A
// name that is not a host name is never on the query's alias chain.
dns_read_name :: proc(p: []u8, start: int, out: ^DNS_Name) -> (used: int, ok: bool, host: bool) {
	if start < 0 || start >= len(p) {
		return 0, false, false
	}

	host = true
	cur, n, expanded := start, 0, 0
	jumped := false

	for _ in 0 ..< 256 {
		if cur >= len(p) {
			return 0, false, false
		}

		v := int(p[cur])

		if v == 0 {
			if !jumped {
				used += 1
			}

			out.count = n
			if expanded + 1 > 255 {
				return 0, false, false
			}

			return used, true, host
		}

		if v & 0xc0 == 0xc0 {
			if cur + 1 >= len(p) {
				return 0, false, false
			}

			target := (v & 63) << 8 | int(p[cur + 1])

			if target >= cur {
				return 0, false, false
			}

			if !jumped {
				used += 2
			}

			cur = target
			jumped = true
			continue
		}

		if v > 63 || v > len(p) - cur - 1 {
			return 0, false, false
		}

		expanded += v + 1
		if expanded >= 255 {
			return 0, false, false
		}

		if n > 0 {
			out.bytes[n] = '.'
			n += 1
		}

		if n + v > 253 {
			return 0, false, false
		}

		for c in p[cur + 1:cur + 1 + v] {
			host &&= dns_label_byte(c)
		}

		copy(out.bytes[n:n + v], p[cur + 1:cur + 1 + v])
		n += v
		if !jumped {
			used += v + 1
		}

		cur += v + 1
	}

	return 0, false, false
}

// Writes family i's question with its query ID into tx.
dns_encode :: proc(q: ^DNS_Query, i: int) {
	l := &q._lanes[i]
	p := q._work.tx
	dns_put16(p, 0, int(l._id))
	dns_put16(p, 2, 0x100)

	for k in 4 ..< 12 {
		p[k] = 0
	}

	p[5] = 1
	n := &q._work.aliases[l._aliases - 1]
	at, label := 12, 0
	p[at] = 0
	at += 1

	for c in n.bytes[:n.count] {
		if c == '.' {
			p[at - label - 1] = u8(label)
			label = 0
			p[at] = 0
		} else {
			label += 1
			p[at] = c
		}; at += 1
	}

	p[at - label - 1] = u8(label)
	p[at] = 0
	at += 1
	dns_put16(p, at, l._type)
	dns_put16(p, at + 2, 1)
	l._tx_count = at + 4
}

DNS_RR :: struct {
	owner:                  DNS_Name,
	kind, class, data, end: int,
	// The owner is a host name (dns_read_name), so it can be on the chain.
	owner_host:             bool,
}

// Answer records the chain and address scans read; the rest are checked for
// structure only.
DNS_ANSWERS_SCANNED :: 64

dns_rr :: proc(p: []u8, at: int) -> (DNS_RR, bool) {
	r: DNS_RR
	n, ok, host := dns_read_name(p, at, &r.owner)
	r.owner_host = host
	if !ok || n > len(p) - at || len(p) - at - n < 10 {
		return {}, false
	}

	h := at + n
	r.kind = dns_u16(p, h)
	r.class = dns_u16(p, h + 2)
	r.data = h + 10
	size := dns_u16(p, h + 8)

	if size > len(p) - r.data {
		return {}, false
	}

	r.end = r.data + size

	return r, true
}

// Decodes an answer to family i's question. Ignore means the datagram does not
// belong to this question. A matching but malformed response is Malformed:
// none of it is used, and the family asks the next server.
// Authority/additional records, and answers off the alias chain, get the
// structural check only (any label bytes, RFC 2181 section 11) and never supply
// addresses: one odd record does not fail the lookup. The families share one alias chain, as a
// CNAME applies to every type: a link the other family already recorded must be the same name, and
// a different one is Malformed for this family.
dns_decode :: proc(q: ^DNS_Query, p: []u8, i: int) -> DNS_Status {
	l := &q._lanes[i]
	aliases, alias_count := l._aliases, q._alias_count
	status := dns_decode_answer(q, p, i)

	// A chain advanced by an answer that is then rejected would make the next
	// server, and the other family, follow the rejected answer's alias.
	if status != .Success && status != .Follow_Alias {
		l._aliases, q._alias_count = aliases, alias_count
	}

	return status
}

dns_decode_answer :: proc(q: ^DNS_Query, p: []u8, i: int) -> DNS_Status {
	l := &q._lanes[i]

	if len(p) < 2 || dns_u16(p, 0) != int(l._id) {
		return .Ignore
	}

	if len(p) < 12 {
		return .Malformed
	}

	flags := dns_u16(p, 2)

	if flags & 0x8000 == 0 || flags & 0x7800 != 0 || flags & 0x0040 != 0 {
		return .Malformed
	}

	// Every rcode but NOERROR and NXDOMAIN (SERVFAIL, REFUSED, FORMERR, NOTIMP
	// and the rest) says this server cannot answer, not that the name lacks an
	// address: try the next server (RFC 1034 section 5.3.3 step 4). Some
	// servers and rate limiters answer so without the question, with the header
	// alone or with an EDNS OPT record after it.
	rcode := flags & 15
	failed := rcode != 0 && rcode != 3

	if dns_u16(p, 4) != 1 {
		return .Retry if failed else .Malformed
	}

	question: DNS_Name
	n, ok, host := dns_read_name(p, 12, &question)

	if !ok || !host || len(p) - 12 - n < 4 {
		return .Retry if failed else .Malformed
	}

	if !dns_equal(&question, &q._work.aliases[l._aliases - 1]) { return .Ignore }
	if dns_u16(p, 12 + n) != l._type { return .Ignore }
	if dns_u16(p, 14 + n) != 1 { return .Ignore }

	// TC asks for the answer again over TCP. Over TCP itself RFC 7766 gives it
	// no meaning and no transport is left: the answer that arrived is decoded,
	// as Go and c-ares do.
	if flags & 0x200 != 0 && !dns_lane_tcp(l) {
		return .Truncated
	}

	if rcode == 3 {
		return .Name_Error
	}

	if failed {
		return .Retry
	}

	answers, authority := dns_u16(p, 6), dns_u16(p, 8)
	total := answers + authority + dns_u16(p, 10)

	start := 16 + n
	cur := start
	soa := false

	for k in 0 ..< total {
		rr, valid := dns_rr(p, cur)

		if !valid {
			return .Malformed
		}

		if k >= answers && k < answers + authority && rr.kind == 6 {
			soa = true
		}

		cur = rr.end
	}

	if cur != len(p) {
		return .Malformed
	}

	// No answer from a server that is neither authoritative (AA) nor recursive
	// (RA), and no SOA to say the name has no record of this type: a lame
	// referral to other servers, not NODATA (RFC 2308 section 2.2). Try the
	// next server, as Go and libresolv do.
	if answers == 0 && flags & 0x0480 == 0 && !soa {
		return .Retry
	}

	// Re-scan the first answers for each link: answer ordering is not trusted
	// and no record table allocation is needed. The rest were checked for
	// structure above and are never read.
	scanned := min(answers, DNS_ANSWERS_SCANNED)

	for _ in 0 ..< 9 {
		current := &q._work.aliases[l._aliases - 1]
		alias: DNS_Name
		have_alias, have_address, have_requested_address := false, false, false
		cur = start

		for _ in 0 ..< scanned {
			rr, _ := dns_rr(p, cur)
			cur = rr.end
			if rr.class != 1 || !rr.owner_host || !dns_equal(&rr.owner, current) {
				continue
			}

			if rr.kind == 5 {
				target: DNS_Name
				// The target joins the chain: it must be a host name.
				size, valid, target_host := dns_read_name(p, rr.data, &target)

				if !valid || !target_host || rr.data + size != rr.end || target.count == 0 {
					return .Malformed
				}

				if have_alias && !dns_equal(&alias, &target) {
					return .Malformed
				}

				alias = target
				have_alias = true
			}

			// CNAME coexistence is invalid with either address family,
			// independently of which family this question can collect.
			if rr.kind == 1 || rr.kind == 28 {
				expected := 4 if rr.kind == 1 else 16

				if rr.end - rr.data != expected {
					return .Malformed
				}

				have_address = true
				if rr.kind == l._type {
					have_requested_address = true
				}
			}
		}

		if have_alias && have_address {
			return .Malformed
		}

		if have_alias {
			for k in 0 ..< l._aliases {
				if dns_equal(&alias, &q._work.aliases[k]) {
					return .Alias_Cycle
				}
			}

			if l._aliases >= len(q._work.aliases) || l._aliases >= 9 {
				return .Limit
			}

			if l._aliases < q._alias_count {
				if !dns_equal(&alias, &q._work.aliases[l._aliases]) {
					return .Malformed
				}

			} else {
				q._work.aliases[l._aliases] = alias
				q._alias_count = l._aliases + 1
			}

			l._aliases += 1
			continue
		}

		if !have_requested_address {
			return .Follow_Alias if l._aliases > l._question_aliases else .No_Data
		}

		// More addresses than the results hold: keep the first and succeed,
		// as a connect needs only a few (Go and c-ares return them all). While
		// the other family has not answered, half the results stay its room.
		room := len(q._work.results)

		if q._lane_count == 2 && q._lanes[1 - i]._phase != .Done {
			room -= len(q._work.results) / 2
		}

		cur = start

		for _ in 0 ..< scanned {
			rr, _ := dns_rr(p, cur)
			cur = rr.end
			if rr.class != 1 { continue }
			if rr.kind != l._type { continue }
			if !rr.owner_host { continue }
			if !dns_equal(&rr.owner, current) { continue }

			if q._count >= room {
				break
			}

			address: net.Address

			if l._type == 1 {
				a: net.IP4_Address
				copy(mem.slice_to_bytes(a[:]), p[rr.data:rr.end])
				address = a
			} else {
				a: net.IP6_Address
				copy(mem.slice_to_bytes(a[:]), p[rr.data:rr.end])
				address = a
			}

			q._work.results[q._count] = { address, q._port }
			q._count += 1
		}

		return .Success
	}

	return .Limit
}

// Borrows Query and its workspace through completion. Only numeric connect
// attempts are made. No application reads/writes occur in this helper.
//
// The addresses race as RFC 8305 (Happy Eyeballs v2) sections 4 and 5 ask:
// in the order dns_connect_order gives (the families interleaved, the
// preferred one first), the first attempt starts at once and each next one a
// Connection Attempt Delay after the one before, while the earlier ones are
// still pending; a failed attempt starts the next at once. The first connect
// to succeed wins, and every other attempt still in flight is closed. At most
// DNS_CONNECT_RACE attempts are in flight together, so a dial holds up to that
// many reactor slots (fewer when the runtime has fewer free: the next attempt
// then waits for one of this dial's own to end). Each attempt is also bounded
// by its share of the query's deadline (dns_connect_deadline), so a silent
// address frees its slot for the next when the race cannot hold both.
DNS_Connect :: struct {
	_self:             ^DNS_Connect,
	_query:            ^DNS_Query,
	_attempts:         [DNS_CONNECT_RACE]DNS_Connect_Attempt,
	// When the next attempt may start while others are pending.
	_next:             Deadline,
	_delay:            time.Duration,
	// The attempts started (or that failed to start), in dns_connect_order.
	_index:            int,
	_query_generation: u64,
	_done:             bool,
	_error:            DNS_Error,
}

// One connect attempt of a DNS_Connect race.
DNS_Connect_Attempt :: struct {
	_connecting: Connecting_Socket,
	_deadline:   Deadline,
	_active:     bool,
}

// RFC 8305 section 5's recommended Connection Attempt Delay: how long an
// attempt is pending before the next address is tried beside it.
DNS_CONNECT_ATTEMPT_DELAY :: 250 * time.Millisecond

// The shortest Connection Attempt Delay; a shorter one is raised to it (RFC
// 8305 section 5: the delay MUST have a lower bound, which SHOULD be no less
// than 10 ms).
DNS_CONNECT_MIN_ATTEMPT_DELAY :: 10 * time.Millisecond

// The most connect attempts one DNS_Connect has in flight at once, and so the
// most reactor slots it holds.
DNS_CONNECT_RACE :: 4

// The shortest share of the deadline one connect attempt gets, unless less
// than that is left.
DNS_CONNECT_MIN_ATTEMPT :: 2 * time.Second

// The deadline of a connect attempt started at now with remaining addresses
// left to start, the current one included: an even share of what is left of
// deadline, but at least DNS_CONNECT_MIN_ATTEMPT (all that is left when it is
// less), as Go's partialDeadline gives. Racing does not need it while slots
// are free, but an address whose SYNs are dropped (a broken IPv6 route, a
// firewall) so ends its attempt and frees its slot for the next when the race
// is full or the runtime has a single free slot, instead of spending the whole
// deadline.
dns_connect_deadline :: proc(now: i64, deadline: Deadline, remaining: int) -> Deadline {
	left := deadline.at - now

	if left <= 0 {
		return deadline
	}

	share := left / i64(max(remaining, 1))

	if floor := i64(DNS_CONNECT_MIN_ATTEMPT); share < floor {
		share = min(left, floor)
	}

	return { epoch = deadline.epoch, at = now + share }
}

// The index in addresses of the k-th address to try, RFC 8305 section 4: the
// two families interleaved, one address of each in turn (a First Address
// Family Count of 1), the preferred family (IPv6 with prefer_ip6, else IPv4)
// first, each family in its own order; the rest of the larger family follows.
// -1 when k is past the end.
dns_connect_order :: proc(addresses: []net.Endpoint, prefer_ip6: bool, k: int) -> int {
	preferred :: proc(e: net.Endpoint, prefer_ip6: bool) -> bool {
		_, ip6 := e.address.(net.IP6_Address)

		return ip6 == prefer_ip6
	}

	if k < 0 || k >= len(addresses) {
		return -1
	}

	first := 0

	for e in addresses {
		if preferred(e, prefer_ip6) {
			first += 1
		}
	}

	second := len(addresses) - first
	pairs := min(first, second)
	// The family and the rank within it of the k-th attempt.
	from_first: bool
	rank: int
	if k < 2 * pairs {
		from_first, rank = k % 2 == 0, k / 2
	} else {
		from_first, rank = first > second, k - pairs
	}

	for e, i in addresses {
		if preferred(e, prefer_ip6) != from_first {
			continue
		}

		if rank == 0 {
			return i
		}

		rank -= 1
	}

	return -1
}

// attempt_delay is the Connection Attempt Delay: zero is
// DNS_CONNECT_ATTEMPT_DELAY, a value below DNS_CONNECT_MIN_ATTEMPT_DELAY is
// raised to it, and a negative one is invalid.
begin_dns_connect :: proc(
	d: ^DNS_Connect,
	q: ^DNS_Query,
	attempt_delay: time.Duration = 0,
) -> DNS_Error {
	if d == nil || q == nil || q._self != q || attempt_delay < 0 {
		return { status = .Invalid_Config }
	}

	if d._self != nil && !d._done {
		return { status = .Busy }
	}

	region := dns_region(d, size_of(DNS_Connect))
	borrowed := [6]DNS_Region {
		dns_region(q, size_of(DNS_Query)),
		dns_region(raw_data(q._work.tx), len(q._work.tx)),
		dns_region(raw_data(q._work.rx), len(q._work.rx)),
		dns_region(raw_data(q._work.aliases), len(q._work.aliases) * size_of(DNS_Name)),
		dns_region(raw_data(q._work.results), len(q._work.results) * size_of(net.Endpoint)),
		dns_region(raw_data(q._ids), len(q._ids) * size_of(u16)),
	}

	for b in borrowed {
		if dns_overlap(region, b) {
			return { status = .Invalid_Config }
		}
	}

	delay := attempt_delay

	if delay == 0 {
		delay = DNS_CONNECT_ATTEMPT_DELAY
	}

	d^ = DNS_Connect {
		_self             = d,
		_query            = q,
		_query_generation = q._generation,
		_delay            = max(delay, DNS_CONNECT_MIN_ATTEMPT_DELAY),
	}; return {}
}

finish_dns_connect :: proc(d: ^DNS_Connect) -> (Socket, Resume_Result, DNS_Error) {
	if d == nil || d._self != d {
		return {}, .Done, { status = .Invalid_Config }
	}

	q := d._query

	if q._self != q || q._generation != d._query_generation {
		return {}, .Done, { status = .Invalid_Config }
	}

	if _current_task != q._owner {
		return {}, .Done, { status = .Network, cause = .Wrong_Task }
	}

	if d._done {
		return {}, .Done, d._error
	}

	if q._phase != .Done {
		state, error := finish_dns(q)

		if state != .Done {
			return {}, state, error
		}

		if error.status != .Success {
			d._done = true
			d._error = error
			return {}, .Done, error
		}
	}

	r := q._runtime
	results := dns_results(q)
	prefer_ip6 := q._family == .AAAA_Only || q._family == .Both_AAAA_First

	if cancelled(q._owner) {
		return dns_connect_end(d, { status = .Cancelled })
	}

	for {
		// Every attempt in flight is polled, which arms its socket again: the
		// scheduler clears the waits before each run.
		active := 0

		for &a in d._attempts {
			if !a._active {
				continue
			}

			socket, error := finish_connect(a._connecting, a._deadline)

			if error == .Pending {
				active += 1
				continue
			}

			if error == nil {
				a._active = false
				d._error = {}
				dns_connect_end(d, {})
				return socket, .Done, {}
			}

			// finish_connect closed it on a timeout or a refusal; any other
			// failure leaves it to close here.
			_ = close_connect(a._connecting)
			a._active = false
			if _, result, failure := dns_connect_failure(d, error); result == .Done {
				return {}, result, failure
			}
		}

		now := runtime_now(r)

		if now >= q._deadline.at {
			return dns_connect_end(d, { status = .Timeout })
		}

		// The next address, once the one before has been pending for the
		// delay, or at once when none is pending.
		blocked := false

		if d._index < len(results) &&
		   active < DNS_CONNECT_RACE &&
		   (active == 0 || now >= d._next.at) {
			address := results[dns_connect_order(results, prefer_ip6, d._index)]
			attempt := dns_connect_deadline(now, q._deadline, len(results) - d._index)
			connecting, error := begin_connect(r, q._owner, address, attempt)

			if error == General_Error.Capacity && active > 0 {
				// No free reactor slot: wait for one of this dial's attempts
				// to end.
				blocked = true
			} else {
				d._index += 1
				if error != nil {
					if _, result, failure := dns_connect_failure(d, error); result == .Done {
						return {}, result, failure
					}

					continue
				}

				for &a in d._attempts {
					if !a._active {
						a = {
							_connecting = connecting,
							_deadline   = attempt,
							_active     = true,
						}

						break
					}
				}

				d._next = {
					epoch = q._epoch,
					at    = min(q._deadline.at, now + min(i64(d._delay), max(i64) - now)),
				}

				continue
			}
		}

		if active == 0 {
			// Every address was tried and failed: the last failure.
			if d._error.status == .Success {
				d._error = { status = .No_Data }
			}

			return dns_connect_end(d, d._error)
		}

		if !blocked && d._index < len(results) && active < DNS_CONNECT_RACE {
			switch error := sleep_until_earlier(r, d._next); error {
			case nil:
				continue
			case .Pending:
			case:
				return dns_connect_end(d, { status = .Network, cause = error })
			}
		}

		return {}, .Waiting, { status = .Pending }
	}
}

// Records a failed attempt. A refused or unreachable address, or one whose
// share of the deadline ran out while the query's has not, gives way to the
// next at once: the result is .Yield while the dial goes on. Any other
// failure ends the dial (.Done), closing every attempt still in flight.
dns_connect_failure :: proc(d: ^DNS_Connect, error: Error) -> (Socket, Resume_Result, DNS_Error) {
	d._error = {
		status = .Network,
		cause  = error,
	}

	if is_timeout(error) {
		d._error.status = .Timeout
	} else if error == .Host_Cancelled {
		d._error.status = .Cancelled
	}

	q := d._query
	now := runtime_now(q._runtime)

	if is_network_error(error) || (is_timeout(error) && now < q._deadline.at) {
		d._next = {
			epoch = q._epoch,
			at    = now,
		}

		return {}, .Yield, { status = .Pending }
	}

	return dns_connect_end(d, d._error)
}

// Ends the dial with error: every attempt still in flight is closed.
dns_connect_end :: proc(d: ^DNS_Connect, error: DNS_Error) -> (Socket, Resume_Result, DNS_Error) {
	for &a in d._attempts {
		if a._active {
			_ = close_connect(a._connecting)
			a._active = false
		}
	}

	d._done = true
	d._error = error

	return {}, .Done, error
}

close_dns_connect :: proc(d: ^DNS_Connect) -> DNS_Error {
	if d == nil || d._self != d {
		return { status = .Invalid_Config }
	}

	q := d._query

	if q == nil || q._runtime == nil || q._self != q || q._generation != d._query_generation {
		return { status = .Invalid_Config }
	}

	if _current_task != nil && _current_task != q._owner {
		return { status = .Network, cause = .Wrong_Task }
	}

	r := q._runtime
	rx := task_reactor(r, q._owner)

	if rx == nil {
		// The owner left the runtime: a dial it ended holds no socket.
		if d._done {
			return d._error
		}

		return { status = .Network, cause = .Not_Registered }
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	sync.lock(&rx.worker.mu)
	defer sync.unlock(&rx.worker.mu)
	if q._owner.state == .Running && q._owner != _current_task {
		return { status = .Network, cause = .Task_Busy }
	}

	if d._done {
		return d._error
	}

	slots: [DNS_CONNECT_RACE]int
	count := 0
	waiting := false

	for a in d._attempts {
		if !a._active {
			continue
		}

		slot, slot_index, error := lookup_socket_locked(a._connecting._socket)

		if error != nil && error != .Handle_Closed {
			return { status = .Network, cause = error }
		}

		if error == nil {
			if slot.kind != .Connecting || slot.task != q._owner {
				return { status = .Network, cause = .Bad_Socket }
			}

			slots[count] = slot_index
			count += 1
			waiting ||= slot.waiting != {}
		}
	}

	// Publish dial state before either descriptor close can make the task runnable.
	d._done = true
	for &a in d._attempts {
		a._active = false
	}

	d._error = {
		status = .Cancelled,
	}

	for index in slots[:count] {
		close_slot_locked(rx, index)
	}

	e := dns_close_locked(q)

	if waiting && q._owner != _current_task && q._owner.state != .Done {
		wake_locked(rx.worker, q._owner)
	}

	if e.status != .Success && e.status != .Cancelled {
		d._error = e
	}

	return d._error
}
