package async_runtime

import "core:crypto"
import "core:mem"
import "core:net"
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
	nameservers:     []net.Endpoint,
	// Immutable trusted cryptographic random values, consumed once per send.
	ids:             []u16,
	max_queries:     int,
	rounds:          int,
	attempt_timeout: time.Duration,
	max_messages:    int,
}
DNS_Workspace :: struct {
	tx, rx:  []u8,
	aliases: []DNS_Name,
	results: []net.Endpoint,
}
DNS_Query :: struct {
	_self:                                                        ^DNS_Query,
	_runtime:                                                     ^Runtime,
	_owner:                                                       ^Task,
	_epoch, _generation:                                          u64,
	_socket:                                                      Datagram_Socket,
	_work:                                                        DNS_Workspace,
	_ids:                                                         []u16,
	_servers:                                                     [8]net.Endpoint,
	_server_count, _server, _rounds, _round:                      int,
	_max_queries, _max_messages, _messages, _sent:                int,
	_timeout:                                                     time.Duration,
	_deadline, _attempt:                                          Deadline,
	_family:                                                      DNS_Family,
	_second:                                                      bool,
	_type, _port, _tx_count, _aliases, _question_aliases, _count: int,
	_id:                                                          u16,
	_phase:                                                       enum {
		Empty,
		Sending,
		Receiving,
		Done,
	},
	_error:                                                       DNS_Error,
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
	return {uintptr(p), uintptr(n)}
}
dns_overlap :: proc(a, b: DNS_Region) -> bool {
	if a.size == 0 || b.size == 0 {
		return false
	}

	return (a.start <= b.start && b.start - a.start < a.size) || (b.start < a.start && a.start - b.start < b.size)
}
dns_workspace_valid :: proc(q: ^DNS_Query, c: DNS_Config, w: DNS_Workspace) -> bool {
	if len(w.tx) < 271 || len(w.tx) > 4096 || len(w.rx) < 512 || len(w.rx) > 4096 || len(w.aliases) < 1 || len(w.aliases) > 9 || len(w.results) < 1 || len(w.results) > 64 {
		return false
	}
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
// Numeric addresses use results only and require no nameservers or entropy.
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
		return {status = .Invalid_Config}
	}
	if q._self != nil && q._phase != .Done && q._phase != .Empty {
		return {status = .Busy}
	}
	if port <= 0 || port > 65535 || deadline.epoch != r.epoch || deadline.at <= 0 {
		return {status = .Invalid_Config}
	}
	if !dns_workspace_valid(q, config, work) {
		return {status = .Invalid_Config}
	}
	if family != .A_Only && family != .AAAA_Only && family != .Both_A_First && family != .Both_AAAA_First {
		return {status = .Invalid_Config}
	}
	// Parse before mutating any caller storage, including a hostname borrowed
	// from a previous result/name buffer.
	name: DNS_Name
	a4, ip4 := dns_literal4(host)
	a6, ip6 := dns_literal6(host)
	if !ip4 && !ip6 && !dns_host(host, &name) {
		return {status = .Invalid_Config}
	}
	if !ip4 && !ip6 {
		if len(config.nameservers) < 1 || len(config.nameservers) > 8 || config.rounds < 1 || config.rounds > 4 || config.max_queries < 1 || config.max_queries > 576 || len(config.ids) < config.max_queries || config.max_messages < 1 || config.max_messages > 1024 || config.attempt_timeout <= 0 {
			return {status = .Invalid_Config}
		}

		for ep in config.nameservers {
			if ep.address == nil || ep.port <= 0 || ep.port > 65535 {
				return {status = .Invalid_Config}
			}
		}
	}

	sync.lock(&r.reactor.mu)
	sync.lock(&r.scheduler.mu)
	valid :=
		owner != nil &&
		owner.owner == &r.scheduler &&
		owner.state != .Done &&
		owner.state != .Queued &&
		(owner.state != .Running || owner == _current_task)
	stopped := r.scheduler.stopping || (owner != nil && cancelled(owner))
	sync.unlock(&r.scheduler.mu)
	sync.unlock(&r.reactor.mu)
	if !valid {
		return {status = .Invalid_Config}
	}
	if stopped {
		return {status = .Cancelled}
	}
	if reactor_now(&r.reactor) >= deadline.at {
		return {status = .Timeout}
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
	}
	q._type = 28 if family == .AAAA_Only || family == .Both_AAAA_First else 1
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

		q._work.results[0] = {address, port}
		q._count = 1
		return {}
	}
	copy(q._servers[:], config.nameservers)
	q._work.aliases[0] = name
	q._aliases = 1
	q._phase = .Sending
	return dns_open(q)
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

dns_terminal :: proc(q: ^DNS_Query, error: DNS_Error) -> DNS_Error {
	_ = close(q._socket)
	q._socket = {}
	q._phase = .Done
	q._error = error
	if error.status != .Success {
		q._count = 0
	}

	return error
}
// Opens the current server, moving past servers that cannot be opened.
dns_open :: proc(q: ^DNS_Query) -> DNS_Error {
	error, skip := dns_open_server(q)
	if skip {
		return dns_retry(q, error)
	}

	return error
}

// A failure of this one server alone (skip) leaves the query live for the next
// server. Every other failure is terminal.
dns_open_server :: proc(q: ^DNS_Query) -> (error: DNS_Error, skip: bool) {
	if reactor_now(&q._runtime.reactor) >= q._deadline.at {
		return dns_terminal(q, {status = .Timeout}), false
	}
	if q._sent >= q._max_queries {
		return dns_terminal(q, {status = .Limit}), false
	}
	r := q._runtime
	sync.lock(&r.reactor.mu)
	sync.lock(&r.scheduler.mu)
	admission := socket_admission_locked(r, q._owner)
	sync.unlock(&r.scheduler.mu)
	sync.unlock(&r.reactor.mu)
	if admission != nil {
		return dns_terminal(q, {status = .Network, cause = admission}), false
	}
	ep := q._servers[q._server]
	bind: net.Endpoint
	switch _ in ep.address {case net.IP4_Address:
		bind = {net.IP4_Any, 0}
	case net.IP6_Address:
		bind = {net.IP6_Any, 0}
	}

	socket, bind_error := bind_udp(q._runtime, q._owner, bind)
	if bind_error != nil {
		// For example no IPv6 on this host: a server of the other family may work.
		// Any other failure (the task cancelled, the runtime without a reactor)
		// ends the query, as the admission check above does.
		if dns_server_failure(bind_error) {
			return {status = .Network, cause = bind_error}, true
		}
		return dns_terminal(q, {status = .Network, cause = bind_error}), false
	}
	q._socket = socket
	now := reactor_now(&q._runtime.reactor)
	q._attempt = {
		epoch = q._epoch,
		at    = min(q._deadline.at, now + min(i64(q._timeout), max(i64) - now)),
	}

	q._question_aliases = q._aliases
	dns_encode(q)
	q._phase = .Sending

	return {}, false
}

// True for an error that concerns the one server tried (unreachable, refused,
// no route for its family), not the query, the task or the runtime.
dns_server_failure :: proc(error: Error) -> bool {
	_, system := error.(Platform_Error)

	return system || is_network_error(error)
}

// Moves to the next server, and to the next round after the last one. With
// every round spent the query ends with exhausted: Timeout unless the last
// server failed in its own way.
dns_retry :: proc(q: ^DNS_Query, exhausted: DNS_Error = {status = .Timeout}) -> DNS_Error {
	_ = close(q._socket)
	q._socket = {}
	last := exhausted

	for {
		q._server += 1

		if q._server == q._server_count {
			q._server = 0
			q._round += 1
		}

		if q._round >= q._rounds {
			return dns_terminal(q, last)
		}

		error, skip := dns_open_server(q)
		if !skip {
			return error
		}
		last = error
	}
}

// Returned results become visible only after validated whole-query success.
dns_results :: proc(q: ^DNS_Query) -> []net.Endpoint {
	if q == nil || q._self != q || q._phase != .Done || q._error.status != .Success {
		return nil
	}

	return q._work.results[:q._count]
}

finish_dns :: proc(q: ^DNS_Query) -> (Resume_Result, DNS_Error) {
	if q == nil || q._self != q || q._runtime == nil {
		return .Done, {status = .Invalid_Config}
	}
	r := q._runtime
	if q._epoch != r.epoch || !r.scheduler.initialized {
		return .Done, {status = .Invalid_Config}
	}
	if _current_task != q._owner {
		return .Done, {status = .Network, cause = .Wrong_Task}
	}
	if q._phase == .Done {
		return .Done, q._error
	}
	if cancelled(q._owner) {
		return .Done, dns_terminal(q, {status = .Cancelled})
	}
	if reactor_now(&r.reactor) >= q._deadline.at {
		return .Done, dns_terminal(q, {status = .Timeout})
	}

	for _ in 0 ..< 4 {
		if q._phase == .Sending {
			_, error := send_udp(q._socket, q._servers[q._server], q._work.tx[:q._tx_count], q._attempt)
			if error == .Pending {
				return .Waiting, {status = .Pending}
			}

			if is_timeout(error) {
				e := dns_retry(q)

				if e.status != .Success {
					return .Done, e
				}

				return .Yield, {status = .Pending}
			}

			if dns_server_failure(error) {
				e := dns_retry(q, {status = .Network, cause = error})

				if e.status != .Success {
					return .Done, e
				}

				return .Yield, {status = .Pending}
			}

			if error != nil {
				return .Done, dns_terminal(q, {status = .Network, cause = error})
			}
			q._phase = .Receiving
		}

		if q._messages >= q._max_messages {
			return .Done, dns_terminal(q, {status = .Limit})
		}
		n, peer, error := receive_udp(q._socket, q._work.rx, q._attempt)
		if error == .Pending {
			return .Waiting, {status = .Pending}
		}

		if is_timeout(error) {
			e := dns_retry(q)

			if e.status != .Success {
				return .Done, e
			}

			return .Yield, {status = .Pending}
		}

		if dns_server_failure(error) {
			e := dns_retry(q, {status = .Network, cause = error})

			if e.status != .Success {
				return .Done, e
			}

			return .Yield, {status = .Pending}
		}

		if error != nil && error != .Datagram_Truncated {
			return .Done, dns_terminal(q, {status = .Network, cause = error})
		}
		q._messages += 1
		if q._messages > q._max_messages {
			return .Done, dns_terminal(q, {status = .Limit})
		}
		if peer != q._servers[q._server] {
			continue
		}
		if error == .Datagram_Truncated && n >= 2 && dns_u16(q._work.rx[:n], 0) != int(q._id) {
			continue
		}
		if error == .Datagram_Truncated {
			return .Done, dns_terminal(q, {status = .Truncated})
		}
		status := dns_decode(q, q._work.rx[:n])
		#partial switch status {
		case .Ignore:
			continue
		case .Retry:
			e := dns_retry(q)

			if e.status != .Success {
				return .Done, e
			}
			return .Yield, {status = .Pending}
		case .Follow_Alias:
			_ = close(q._socket)
			q._socket = {}
			q._server = 0
			q._round = 0
			e := dns_open(q)

			if e.status != .Success {
				return .Done, e
			}
			return .Yield, {status = .Pending}
		case .Success, .No_Data:
			if !q._second && (q._family == .Both_A_First || q._family == .Both_AAAA_First) {
				_ = close(q._socket)
				q._socket = {}
				q._second = true
				q._type = 28 if q._type == 1 else 1
				q._aliases = 1
				q._server = 0
				q._round = 0
				e := dns_open(q)

				if e.status != .Success {
					return .Done, e
				}

				return .Yield, {status = .Pending}
			}
			if q._count == 0 {
				return .Done, dns_terminal(q, {status = .No_Data})
			}
			return .Done, dns_terminal(q, {})
		case:
			return .Done, dns_terminal(q, {status = status})
		}
	}

	return .Yield, {status = .Pending}
}

// Publish abandonment while scheduler ownership is locked, before close wakes
// a parked owner. A callback on another worker must leave Query untouched.
close_dns :: proc(q: ^DNS_Query) -> DNS_Error {
	if q == nil || q._self != q || q._runtime == nil {
		return {status = .Invalid_Config}
	}
	r := q._runtime
	if _current_task != nil && _current_task != q._owner {
		return {status = .Network, cause = .Wrong_Task}
	}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	sync.lock(&r.scheduler.mu)
	defer sync.unlock(&r.scheduler.mu)
	if q._owner.state == .Running && q._owner != _current_task {
		return {status = .Network, cause = .Task_Busy}
	}

	return dns_close_locked(q)
}

dns_close_locked :: proc(q: ^DNS_Query) -> DNS_Error {
	if q._phase == .Done {
		return q._error
	}
	slot, index, error := lookup_socket_locked(q._socket._socket)
	if error != nil && error != .Handle_Closed {
		return {status = .Network, cause = error}
	}
	if error == nil && (slot.kind != .Datagram || slot.task != q._owner) {
		return {status = .Network, cause = .Bad_Socket}
	}
	waiting := error == nil && slot.waiting != {}
	q._socket = {}
	q._count = 0
	q._phase = .Done
	q._error = {
		status = .Cancelled,
	}

	if error == nil {
		close_slot_locked(&q._runtime.reactor, index)
	}
	if waiting && q._owner != _current_task && q._owner.state != .Done {
		wake_locked(&q._runtime.scheduler, q._owner)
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
dns_label_byte :: proc(c: u8) -> bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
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
dns_host :: proc(host: string, out: ^DNS_Name) -> bool {
	name := host
	if len(name) > 0 && name[len(name) - 1] == '.' {
		name = name[:len(name) - 1]
	}
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	label := 0

	for c, i in transmute([]u8)name {
		if c == '.' {
			if label == 0 || label > 63 {
				return false
			}

			label = 0
		} else {
			if !dns_label_byte(c) {
				return false
			}
			label += 1
		}

		out.bytes[i] = dns_lower(c)
	}

	if label == 0 || label > 63 {
		return false
	}
	out.count = len(name)

	return true
}

// A bounded, allocation-free decoder. Backward pointers plus a step cap reject
// indirect compression cycles and keep attacker-controlled work finite.
dns_read_name :: proc(p: []u8, start: int, out: ^DNS_Name) -> (int, bool) {
	if start < 0 || start >= len(p) {
		return 0, false
	}
	cur, used, n, expanded := start, 0, 0, 0
	jumped := false

	for _ in 0 ..< 256 {
		if cur >= len(p) {
			return 0, false
		}
		v := int(p[cur])

		if v == 0 {
			if !jumped {
				used += 1
			}

			out.count = n
			return used, expanded + 1 <= 255
		}

		if v & 0xc0 == 0xc0 {
			if cur + 1 >= len(p) {
				return 0, false
			}
			target := (v & 63) << 8 | int(p[cur + 1])

			if target >= cur {
				return 0, false
			}

			if !jumped {
				used += 2
			}
			cur = target
			jumped = true
			continue
		}

		if v > 63 || v > len(p) - cur - 1 {
			return 0, false
		}
		expanded += v + 1
		if expanded >= 255 {
			return 0, false
		}

		if n > 0 {
			out.bytes[n] = '.'
			n += 1
		}

		if n + v > 253 {
			return 0, false
		}

		for c in p[cur + 1:cur + 1 + v] {
			if !dns_label_byte(c) {
				return 0, false
			}
		}

		copy(out.bytes[n:n + v], p[cur + 1:cur + 1 + v])
		n += v
		if !jumped {
			used += v + 1
		}
		cur += v + 1
	}

	return 0, false
}

dns_encode :: proc(q: ^DNS_Query) {
	p := q._work.tx
	dns_put16(p, 0, int(q._ids[q._sent]))
	dns_put16(p, 2, 0x100)

	for i in 4 ..< 12 {
		p[i] = 0
	}

	p[5] = 1
	n := &q._work.aliases[q._aliases - 1]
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
	dns_put16(p, at, q._type)
	dns_put16(p, at + 2, 1)
	q._tx_count = at + 4
	q._id = q._ids[q._sent]
	q._sent += 1
}

DNS_RR :: struct {
	owner:                  DNS_Name,
	kind, class, data, end: int,
}
dns_rr :: proc(p: []u8, at: int) -> (DNS_RR, bool) {
	r: DNS_RR
	n, ok := dns_read_name(p, at, &r.owner)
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

// Ignore means the datagram does not belong to this question. Matching but
// malformed responses fail closed. Authority/additional records are validated
// structurally but never supply addresses.
dns_decode :: proc(q: ^DNS_Query, p: []u8) -> DNS_Status {
	if len(p) < 2 || dns_u16(p, 0) != int(q._id) {
		return .Ignore
	}
	if len(p) < 12 {
		return .Malformed
	}
	flags := dns_u16(p, 2)
	if flags & 0x8000 == 0 || flags & 0x7800 != 0 || flags & 0x0040 != 0 {
		return .Malformed
	}
	// Some servers and rate limiters refuse without the question, with the
	// header alone or with an EDNS OPT record after it. That says nothing about
	// the name: try the next server, as for a full refusal.
	refused := flags & 15 == 2 || flags & 15 == 5
	if dns_u16(p, 4) != 1 {
		return .Retry if refused else .Malformed
	}
	question: DNS_Name
	n, ok := dns_read_name(p, 12, &question)
	if !ok || len(p) - 12 - n < 4 {
		return .Retry if refused else .Malformed
	}
	if !dns_equal(&question, &q._work.aliases[q._aliases - 1]) || dns_u16(p, 12 + n) != q._type || dns_u16(p, 14 + n) != 1 {
		return .Ignore
	}
	if flags & 0x200 != 0 {
		return .Truncated
	}
	rcode := flags & 15
	if rcode == 3 {
		return .Name_Error
	}
	if refused {
		return .Retry
	}
	if rcode != 0 {
		return .Response_Error
	}
	answers := dns_u16(p, 6)
	total := answers + dns_u16(p, 8) + dns_u16(p, 10)
	if total > 64 {
		return .Limit
	}
	start := 16 + n
	cur := start

	for _ in 0 ..< total {
		rr, valid := dns_rr(p, cur)

		if !valid {
			return .Malformed
		}

		cur = rr.end
	}

	if cur != len(p) {
		return .Malformed
	}
	// Re-scan the bounded answer section for each link: answer ordering is not
	// trusted and no record table allocation is needed.
	for _ in 0 ..< 9 {
		current := &q._work.aliases[q._aliases - 1]
		alias: DNS_Name
		have_alias, have_address, have_requested_address := false, false, false
		cur = start

		for _ in 0 ..< answers {
			rr, _ := dns_rr(p, cur)
			cur = rr.end
			if rr.class != 1 || !dns_equal(&rr.owner, current) {
				continue
			}

			if rr.kind == 5 {
				target: DNS_Name
				size, valid := dns_read_name(p, rr.data, &target)
				if !valid || rr.data + size != rr.end || target.count == 0 {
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
				if rr.kind == q._type {
					have_requested_address = true
				}
			}
		}

		if have_alias && have_address {
			return .Malformed
		}

		if have_alias {
			for i in 0 ..< q._aliases {
				if dns_equal(&alias, &q._work.aliases[i]) {
					return .Alias_Cycle
				}
			}

			if q._aliases >= len(q._work.aliases) || q._aliases >= 9 {
				return .Limit
			}
			q._work.aliases[q._aliases] = alias
			q._aliases += 1
			continue
		}

		if !have_requested_address {
			return .Follow_Alias if q._aliases > q._question_aliases else .No_Data
		}

		cur = start

		for _ in 0 ..< answers {
			rr, _ := dns_rr(p, cur)
			cur = rr.end
			if rr.class != 1 || rr.kind != q._type || !dns_equal(&rr.owner, current) {
				continue
			}
			if q._count >= len(q._work.results) {
				return .Limit
			}
			address: net.Address

			if q._type == 1 {
				a: net.IP4_Address
				copy(mem.slice_to_bytes(a[:]), p[rr.data:rr.end])
				address = a
			} else {
				a: net.IP6_Address
				copy(mem.slice_to_bytes(a[:]), p[rr.data:rr.end])
				address = a
			}

			q._work.results[q._count] = {address, q._port}
			q._count += 1
		}

		return .Success
	}

	return .Limit
}

// Borrows Query and its workspace through completion. Only numeric connect
// attempts are retried. No application reads/writes occur in this helper.
DNS_Connect :: struct {
	_self:             ^DNS_Connect,
	_query:            ^DNS_Query,
	_connecting:       Connecting_Socket,
	_index:            int,
	_query_generation: u64,
	_active, _done:    bool,
	_error:            DNS_Error,
}

begin_dns_connect :: proc(d: ^DNS_Connect, q: ^DNS_Query) -> DNS_Error {
	if d == nil || q == nil || q._self != q {
		return {status = .Invalid_Config}
	}
	if d._self != nil && !d._done {
		return {status = .Busy}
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
			return {status = .Invalid_Config}
		}
	}

	d^ = DNS_Connect {
		_self             = d,
		_query            = q,
		_query_generation = q._generation,
	}; return {}
}

finish_dns_connect :: proc(d: ^DNS_Connect) -> (Socket, Resume_Result, DNS_Error) {
	if d == nil || d._self != d {
		return {}, .Done, {status = .Invalid_Config}
	}
	q := d._query
	if q._self != q || q._generation != d._query_generation {
		return {}, .Done, {status = .Invalid_Config}
	}
	if _current_task != q._owner {
		return {}, .Done, {status = .Network, cause = .Wrong_Task}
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

	results := dns_results(q)

	if d._index >= len(results) {
		d._done = true

		if q._error.status != .Success {
			d._error = q._error
		} else if d._error.status == .Success {
			d._error = {
				status = .No_Data,
			}
		}

		return {}, .Done, d._error
	}

	if !d._active {
		connecting, error := begin_connect(q._runtime, q._owner, results[d._index], q._deadline)

		if error != nil {
			return dns_connect_failure(d, error)
		}

		d._connecting = connecting
		d._active = true
	}

	socket, error := finish_connect(d._connecting, q._deadline)
	if error == .Pending {
		return {}, .Waiting, {status = .Pending}
	}
	if error != nil {
		return dns_connect_failure(d, error)
	}
	d._active = false
	d._done = true
	d._error = {}

	return socket, .Done, {}
}

dns_connect_failure :: proc(d: ^DNS_Connect, error: Error) -> (Socket, Resume_Result, DNS_Error) {
	if d._active {
		_ = close_connect(d._connecting)
		d._active = false
	}

	d._error = {
		status = .Network,
		cause  = error,
	}

	if is_timeout(error) {
		d._error.status = .Timeout
	} else if error == .Host_Cancelled {
		d._error.status = .Cancelled
	}

	if is_network_error(error) {
		d._index += 1
		if d._index < len(dns_results(d._query)) {
			return {}, .Yield, {status = .Pending}
		}
	}

	d._done = true

	return {}, .Done, d._error
}

close_dns_connect :: proc(d: ^DNS_Connect) -> DNS_Error {
	if d == nil || d._self != d {
		return {status = .Invalid_Config}
	}
	q := d._query
	if q == nil || q._runtime == nil || q._self != q || q._generation != d._query_generation {
		return {status = .Invalid_Config}
	}
	if _current_task != nil && _current_task != q._owner {
		return {status = .Network, cause = .Wrong_Task}
	}
	r := q._runtime
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	sync.lock(&r.scheduler.mu)
	defer sync.unlock(&r.scheduler.mu)
	if q._owner.state == .Running && q._owner != _current_task {
		return {status = .Network, cause = .Task_Busy}
	}
	if d._done {
		return d._error
	}
	index := 0
	waiting := false
	exists := false

	if d._active {
		slot, slot_index, error := lookup_socket_locked(d._connecting._socket)
		if error != nil && error != .Handle_Closed {
			return {status = .Network, cause = error}
		}

		if error == nil {
			if slot.kind != .Connecting || slot.task != q._owner {
				return {status = .Network, cause = .Bad_Socket}
			}
			index = slot_index
			waiting = slot.waiting != {}
			exists = true
		}
	}

	// Publish dial state before either descriptor close can make the task runnable.
	d._done = true
	d._active = false
	d._error = {
		status = .Cancelled,
	}

	if exists {
		close_slot_locked(&r.reactor, index)
	}
	e := dns_close_locked(q)
	if waiting && q._owner != _current_task && q._owner.state != .Done {
		wake_locked(&r.scheduler, q._owner)
	}

	if e.status != .Success && e.status != .Cancelled {
		d._error = e
	}

	return d._error
}
