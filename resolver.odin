package async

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
	if _worker_runtime != nil || _current_task != nil do return {kind = .Current_Worker_Active}
	crypto.rand_bytes(mem.slice_to_bytes(ids)); return {}
}

@(private)
DNS_Region :: struct {
	start, size: uintptr,
}
@(private)
dns_region :: proc(p: rawptr, n: int) -> DNS_Region {return {uintptr(p), uintptr(n)}}
@(private)
dns_overlap :: proc(a, b: DNS_Region) -> bool {
	if a.size == 0 || b.size == 0 do return false
	return(
		(a.start <= b.start && b.start - a.start < a.size) ||
		(b.start < a.start && a.start - b.start < b.size) \
	)
}
@(private)
dns_workspace_valid :: proc(q: ^DNS_Query, c: DNS_Config, w: DNS_Workspace) -> bool {
	if len(w.tx) < 271 || len(w.tx) > 4096 || len(w.rx) < 512 || len(w.rx) > 4096 || len(w.aliases) < 1 || len(w.aliases) > 9 || len(w.results) < 1 || len(w.results) > 64 do return false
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
		if a.start == 0 do return false
		for b in regions[:i] {if dns_overlap(a, b) do return false}
		for b in protected {if dns_overlap(a, b) do return false}
	}
	// Query writes must not corrupt borrowed IDs or source nameservers.
	for b in protected[1:] {if dns_overlap(protected[0], b) do return false}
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
	if q == nil || r == nil || !r.scheduler.initialized do return {status = .Invalid_Config}
	if q._self != nil && q._phase != .Done && q._phase != .Empty do return {status = .Busy}
	if port <= 0 || port > 65535 || deadline.epoch != r.epoch || deadline.at <= 0 do return {status = .Invalid_Config}
	if !dns_workspace_valid(q, config, work) do return {status = .Invalid_Config}
	if family != .A_Only && family != .AAAA_Only && family != .Both_A_First && family != .Both_AAAA_First do return {status = .Invalid_Config}
	// Parse before mutating any caller storage, including a hostname borrowed
	// from a previous result/name buffer.
	name: DNS_Name
	a4, ip4 := net.parse_ip4_address(host); a6, ip6 := net.parse_ip6_address(host)
	if !ip4 && !ip6 && !dns_host(host, &name) do return {status = .Invalid_Config}
	if !ip4 && !ip6 {
		if len(config.nameservers) < 1 || len(config.nameservers) > 8 || config.rounds < 1 || config.rounds > 4 || config.max_queries < 1 || config.max_queries > 576 || len(config.ids) < config.max_queries || config.max_messages < 1 || config.max_messages > 1024 || config.attempt_timeout <= 0 do return {status = .Invalid_Config}
		for ep in config.nameservers {if ep.address == nil || ep.port <= 0 || ep.port > 65535 do return {status = .Invalid_Config}}
	}
	sync.lock(&r.reactor.mu); sync.lock(&r.scheduler.mu)
	valid :=
		owner != nil &&
		owner.owner == &r.scheduler &&
		owner.state != .Done &&
		owner.state != .Queued &&
		(owner.state != .Running || owner == _current_task)
	stopped := r.scheduler.stopping || (owner != nil && cancelled(owner))
	sync.unlock(&r.scheduler.mu); sync.unlock(&r.reactor.mu)
	if !valid do return {status = .Invalid_Config}
	if stopped do return {status = .Cancelled}
	if reactor_now(&r.reactor) >= deadline.at do return {status = .Timeout}
	generation := q._generation + 1; if generation == 0 do generation = 1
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
		q._work.results[0] = {address, port}; q._count = 1; return {}
	}
	copy(q._servers[:], config.nameservers); q._work.aliases[0] = name; q._aliases = 1
	q._phase = .Sending
	return dns_open(q)
}

@(private)
dns_terminal :: proc(q: ^DNS_Query, error: DNS_Error) -> DNS_Error {
	_ = close_udp(q._socket); q._socket = {}; q._phase = .Done; q._error = error
	if error.status != .Success do q._count = 0
	return error
}
@(private)
dns_open :: proc(q: ^DNS_Query) -> DNS_Error {
	if reactor_now(&q._runtime.reactor) >= q._deadline.at do return dns_terminal(q, {status = .Timeout})
	if q._sent >= q._max_queries do return dns_terminal(q, {status = .Limit})
	r := q._runtime
	sync.lock(&r.reactor.mu); sync.lock(&r.scheduler.mu)
	admission := socket_admission_locked(r, q._owner)
	sync.unlock(&r.scheduler.mu); sync.unlock(&r.reactor.mu)
	if admission.kind != .None do return dns_terminal(q, {status = .Network, cause = admission})
	ep := q._servers[q._server]; bind: net.Endpoint
	switch _ in ep.address {case net.IP4_Address:
		bind = {net.IP4_Any, 0}; case net.IP6_Address:
		bind = {net.IP6_Any, 0}
	}
	socket, error := bind_udp(q._runtime, q._owner, bind)
	if error.kind != .None do return dns_terminal(q, {status = .Network, cause = error})
	q._socket = socket
	now := reactor_now(&q._runtime.reactor)
	q._attempt = {
		epoch = q._epoch,
		at    = min(q._deadline.at, now + min(i64(q._timeout), max(i64) - now)),
	}
	q._question_aliases = q._aliases; dns_encode(q); q._phase = .Sending
	return {}
}
@(private)
dns_retry :: proc(q: ^DNS_Query) -> DNS_Error {
	_ = close_udp(q._socket); q._socket = {}; q._server += 1
	if q._server == q._server_count {
		q._server = 0; q._round += 1
	}
	if q._round >= q._rounds do return dns_terminal(q, {status = .Timeout})
	return dns_open(q)
}

// Returned results become visible only after validated whole-query success.
dns_results :: proc(q: ^DNS_Query) -> []net.Endpoint {
	if q == nil || q._self != q || q._phase != .Done || q._error.status != .Success do return nil
	return q._work.results[:q._count]
}

finish_dns :: proc(q: ^DNS_Query) -> (Resume_Result, DNS_Error) {
	if q == nil || q._self != q || q._runtime == nil do return .Done, {status = .Invalid_Config}
	r := q._runtime
	if q._epoch != r.epoch || !r.scheduler.initialized do return .Done, {status = .Invalid_Config}
	if _current_task != q._owner do return .Done, {status = .Network, cause = {kind = .Wrong_Task}}
	if q._phase == .Done do return .Done, q._error
	if cancelled(q._owner) do return .Done, dns_terminal(q, {status = .Cancelled})
	if reactor_now(&r.reactor) >= q._deadline.at do return .Done, dns_terminal(q, {status = .Timeout})
	for _ in 0 ..< 4 {
		if q._phase == .Sending {
			_, error := send_udp(
				q._socket,
				q._servers[q._server],
				q._work.tx[:q._tx_count],
				q._attempt,
			)
			if error.kind == .Pending do return .Waiting, {status = .Pending}
			if error.kind == .Timeout {
				e := dns_retry(q); if e.status != .Success do return .Done, e
				return .Yield, {status = .Pending}
			}
			if error.kind != .None do return .Done, dns_terminal(q, {status = .Network, cause = error})
			q._phase = .Receiving
		}
		if q._messages >= q._max_messages do return .Done, dns_terminal(q, {status = .Limit})
		n, peer, error := receive_udp(q._socket, q._work.rx, q._attempt)
		if error.kind == .Pending do return .Waiting, {status = .Pending}
		if error.kind == .Timeout {
			e := dns_retry(q); if e.status != .Success do return .Done, e
			return .Yield, {status = .Pending}
		}
		if error.kind != .None && error.kind != .Datagram_Truncated do return .Done, dns_terminal(q, {status = .Network, cause = error})
		q._messages += 1
		if q._messages > q._max_messages do return .Done, dns_terminal(q, {status = .Limit})
		if peer != q._servers[q._server] do continue
		if error.kind == .Datagram_Truncated && n >= 2 && dns_u16(q._work.rx[:n], 0) != int(q._id) do continue
		if error.kind == .Datagram_Truncated do return .Done, dns_terminal(q, {status = .Truncated})
		status := dns_decode(q, q._work.rx[:n])
		#partial switch status {
		case .Ignore:
			continue
		case .Retry:
			e := dns_retry(q); if e.status != .Success do return .Done, e
			return .Yield, {status = .Pending}
		case .Follow_Alias:
			_ = close_udp(q._socket); q._socket = {}; q._server = 0; q._round = 0
			e := dns_open(q); if e.status != .Success do return .Done, e
			return .Yield, {status = .Pending}
		case .Success, .No_Data:
			if !q._second && (q._family == .Both_A_First || q._family == .Both_AAAA_First) {
				_ = close_udp(q._socket); q._socket = {}; q._second = true
				q._type = 28 if q._type == 1 else 1
				q._aliases = 1; q._server = 0; q._round = 0
				e := dns_open(q); if e.status != .Success do return .Done, e
				return .Yield, {status = .Pending}
			}
			if q._count == 0 do return .Done, dns_terminal(q, {status = .No_Data})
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
	if q == nil || q._self != q || q._runtime == nil do return {status = .Invalid_Config}
	r := q._runtime
	if _current_task != nil && _current_task != q._owner do return {status = .Network, cause = {kind = .Wrong_Task}}
	sync.lock(&r.reactor.mu); defer sync.unlock(&r.reactor.mu)
	sync.lock(&r.scheduler.mu); defer sync.unlock(&r.scheduler.mu)
	if q._owner.state == .Running && q._owner != _current_task do return {status = .Network, cause = {kind = .Task_Busy}}
	return dns_close_locked(q)
}

@(private)
dns_close_locked :: proc(q: ^DNS_Query) -> DNS_Error {
	if q._phase == .Done do return q._error
	slot, index, error := lookup_socket_locked(q._socket._socket)
	if error.kind != .None && error.kind != .Closed do return {status = .Network, cause = error}
	if error.kind == .None && (slot.kind != .Datagram || slot.task != q._owner) do return {status = .Network, cause = {kind = .Invalid_Socket}}
	waiting := error.kind == .None && slot.waiting != {}
	q._socket = {}; q._count = 0; q._phase = .Done; q._error = {
		status = .Cancelled,
	}
	if error.kind == .None do close_slot_locked(&q._runtime.reactor, index)
	if waiting && q._owner != _current_task && q._owner.state != .Done do wake_locked(&q._runtime.scheduler, q._owner)
	return q._error
}
