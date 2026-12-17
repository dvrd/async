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
	ids:              []u16,
	max_queries:      int,
	rounds:           int,
	attempt_timeout:  time.Duration,
	max_messages:     int,
	resolution_delay: time.Duration,
}

DNS_RESOLUTION_DELAY :: 50 * time.Millisecond
DNS_Workspace :: struct {
	tx, rx:  []u8,
	aliases: []DNS_Name,
	results: []net.Endpoint,
}

DNS_Lane :: struct {
	_socket:                                       Datagram_Socket,
	_tcp:                                          Connecting_Socket,
	_tcp_at, _tcp_size:                            int,
	_tcp_length:                                   [2]u8,
	_server, _round:                               int,
	_attempt:                                      Deadline,
	_type, _tx_count, _aliases, _question_aliases: int,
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
	_deadline, _settle:                                    Deadline,
	_family:                                               DNS_Family,
	_lanes:                                                [2]DNS_Lane,
	_lane_count, _alias_count, _port, _count:              int,
	_phase:                                                enum {
		Empty,
		Sending,
		Receiving,
		Done,
	},
	_error:                                                DNS_Error,
}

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

	for b in protected[1:] {
		if dns_overlap(protected[0], b) {
			return false
		}
	}

	return true
}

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

dns_localhost :: proc(name: ^DNS_Name) -> bool {
	LOCALHOST :: "localhost"
	n := name.count

	if n < len(LOCALHOST) || string(name.bytes[n - len(LOCALHOST):n]) != LOCALHOST {
		return false
	}

	return n == len(LOCALHOST) || name.bytes[n - len(LOCALHOST) - 1] == '.'
}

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

dns_rotate :: proc(s: []net.Endpoint, k: int) {
	slice.reverse(s[:k])
	slice.reverse(s[k:])
	slice.reverse(s)
}

dns_lane_end :: proc(q: ^DNS_Query, i: int, error: DNS_Error) {
	l := &q._lanes[i]
	dns_lane_close(l)
	l._phase = .Done
	l._error = error
}

dns_lane_close :: proc(l: ^DNS_Lane) {
	_ = close(l._socket)
	l._socket = {}
	if dns_lane_tcp(l) {
		_ = close(l._tcp._socket)
	}

	l._tcp = {}
	l._tcp_at, l._tcp_size = 0, 0
}

dns_lane_tcp :: proc(l: ^DNS_Lane) -> bool {
	return l._tcp._socket._runtime != nil
}

dns_lane_live :: proc(l: ^DNS_Lane) -> bool {
	return l._phase == .Sending || l._phase == .Receiving || l._phase == .Connecting
}

dns_rx_held :: proc(q: ^DNS_Query, i: int) -> bool {
	other := &q._lanes[1 - i]

	return dns_lane_tcp(other) && other._phase == .Receiving && other._tcp_at > 2
}

dns_expire :: proc(q: ^DNS_Query) -> DNS_Error {
	for l in q._lanes[:q._lane_count] {
		if l._phase == .Done && l._error.status == .Success {
			return dns_terminal(q, {})
		}
	}

	return dns_terminal(q, { status = .Timeout })
}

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

dns_failure :: proc(q: ^DNS_Query) -> DNS_Error {
	error := q._lanes[0]._error

	if error.status == .No_Data && q._lane_count == 2 {
		error = q._lanes[1]._error
	}

	return error
}

dns_lane_open :: proc(q: ^DNS_Query, i: int) {
	error, skip := dns_open_server(q, i)

	if skip {
		dns_lane_retry(q, i, error)
	}
}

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

dns_server_failure :: proc(error: Error) -> bool {
	_, system := error.(Platform_Error)

	return system || is_network_error(error)
}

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

dns_lane_step :: proc(q: ^DNS_Query, i: int) -> bool {
	l := &q._lanes[i]

	if l._phase == .Empty {
		if dns_lane_live(&q._lanes[1 - i]) {
			return false
		}

		dns_lane_open(q, i)
		return true
	}

	wait := l._attempt

	if q._settle.at != 0 && q._settle.at < wait.at {
		wait.at = q._settle.at
	}

	if dns_lane_tcp(l) {
		return dns_lane_tcp_step(q, i, wait)
	}

	if l._phase == .Sending {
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

	if q._messages >= q._max_messages {
		dns_lane_end(q, i, { status = .Limit })
		return true
	}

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

dns_lane_answer :: proc(q: ^DNS_Query, i: int, status: DNS_Status, before: int, p: []u8) {
	l := &q._lanes[i]

	if status != .Success {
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
		dns_lane_retry(q, i, { status = .Malformed })
	case:
		dns_lane_end(q, i, { status = status })
	}
}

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
		q._count = before
		dns_lane_retry(q, i, { status = .Malformed })
		return true
	}

	dns_lane_answer(q, i, status, before, q._work.rx[:n])

	return true
}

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

dns_retry_error :: proc(p: []u8) -> DNS_Error {
	rcode := int(p[3]) & 15 if len(p) >= 4 else 0

	if rcode == 2 || rcode == 5 {
		return { status = .Server_Failure }
	}

	return { status = .Response_Error }
}

dns_lane_expired :: proc(q: ^DNS_Query, i: int) -> bool {
	if q._settle.at != 0 && runtime_now(q._runtime) >= q._settle.at {
		return false
	}

	dns_lane_retry(q, i)

	return true
}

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
	owner_host:             bool,
}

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

dns_decode :: proc(q: ^DNS_Query, p: []u8, i: int) -> DNS_Status {
	l := &q._lanes[i]
	aliases, alias_count := l._aliases, q._alias_count
	status := dns_decode_answer(q, p, i)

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

	if answers == 0 && flags & 0x0480 == 0 && !soa {
		return .Retry
	}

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

DNS_Connect :: struct {
	_self:             ^DNS_Connect,
	_query:            ^DNS_Query,
	_attempts:         [DNS_CONNECT_RACE]DNS_Connect_Attempt,
	_next:             Deadline,
	_delay:            time.Duration,
	_index:            int,
	_query_generation: u64,
	_done:             bool,
	_error:            DNS_Error,
}

DNS_Connect_Attempt :: struct {
	_connecting: Connecting_Socket,
	_deadline:   Deadline,
	_active:     bool,
}

DNS_CONNECT_ATTEMPT_DELAY :: 250 * time.Millisecond

DNS_CONNECT_MIN_ATTEMPT_DELAY :: 10 * time.Millisecond

DNS_CONNECT_RACE :: 4

DNS_CONNECT_MIN_ATTEMPT :: 2 * time.Second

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

		blocked := false

		if d._index < len(results) &&
		   active < DNS_CONNECT_RACE &&
		   (active == 0 || now >= d._next.at) {
			address := results[dns_connect_order(results, prefer_ip6, d._index)]
			attempt := dns_connect_deadline(now, q._deadline, len(results) - d._index)
			connecting, error := begin_connect(r, q._owner, address, attempt)

			if error == General_Error.Capacity && active > 0 {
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
