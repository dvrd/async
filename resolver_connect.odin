package async

import "core:sync"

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
	if d == nil || q == nil || q._self != q do return {status = .Invalid_Config}
	if d._self != nil && !d._done do return {status = .Busy}
	region := dns_region(d, size_of(DNS_Connect))
	if dns_overlap(region, dns_region(q, size_of(DNS_Query))) ||
	   dns_overlap(region, dns_region(raw_data(q._work.tx), len(q._work.tx))) ||
	   dns_overlap(region, dns_region(raw_data(q._work.rx), len(q._work.rx))) ||
	   dns_overlap(
		   region,
		   dns_region(raw_data(q._work.aliases), len(q._work.aliases) * size_of(DNS_Name)),
	   ) ||
	   dns_overlap(
		   region,
		   dns_region(
			   raw_data(q._work.results),
			   len(q._work.results) * size_of(q._work.results[0]),
		   ),
	   ) ||
	   dns_overlap(region, dns_region(raw_data(q._ids), len(q._ids) * size_of(u16))) {
		return {status = .Invalid_Config}
	}
	d^ = DNS_Connect {
		_self             = d,
		_query            = q,
		_query_generation = q._generation,
	}; return {}
}

finish_dns_connect :: proc(d: ^DNS_Connect) -> (Socket, Resume_Result, DNS_Error) {
	if d == nil || d._self != d do return {}, .Done, {status = .Invalid_Config}
	q := d._query
	if q._self != q || q._generation != d._query_generation do return {}, .Done, {status = .Invalid_Config}
	if _current_task != q._owner do return {}, .Done, {status = .Network, cause = {kind = .Wrong_Task}}
	if d._done do return {}, .Done, d._error
	if q._phase != .Done {
		state, error := finish_dns(q)
		if state != .Done do return {}, state, error
		if error.status != .Success {
			d._done = true; d._error = error; return {}, .Done, error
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
		if error.kind != .None {
			return dns_connect_failure(d, error)
		}
		d._connecting = connecting; d._active = true
	}
	socket, error := finish_connect(d._connecting, q._deadline)
	if error.kind == .Pending do return {}, .Waiting, {status = .Pending}
	if error.kind != .None do return dns_connect_failure(d, error)
	d._active = false; d._done = true; d._error = {}; return socket, .Done, {}
}

@(private)
dns_connect_failure :: proc(d: ^DNS_Connect, error: Error) -> (Socket, Resume_Result, DNS_Error) {
	if d._active {
		_ = close_connect(d._connecting); d._active = false
	}
	d._error = {
		status = .Network,
		cause  = error,
	}
	if error.kind == .Timeout {
		d._error.status = .Timeout
	} else if error.kind == .Cancelled {
		d._error.status = .Cancelled
	}
	if error.kind == .Network_Error {
		d._index += 1
		if d._index < len(dns_results(d._query)) do return {}, .Yield, {status = .Pending}
	}
	d._done = true; return {}, .Done, d._error
}

close_dns_connect :: proc(d: ^DNS_Connect) -> DNS_Error {
	if d == nil || d._self != d do return {status = .Invalid_Config}
	q := d._query
	if q == nil || q._runtime == nil || q._self != q || q._generation != d._query_generation do return {status = .Invalid_Config}
	if _current_task != nil && _current_task != q._owner do return {status = .Network, cause = {kind = .Wrong_Task}}
	r := q._runtime
	sync.lock(&r.reactor.mu); defer sync.unlock(&r.reactor.mu)
	sync.lock(&r.scheduler.mu); defer sync.unlock(&r.scheduler.mu)
	if q._owner.state == .Running && q._owner != _current_task do return {status = .Network, cause = {kind = .Task_Busy}}
	if d._done do return d._error
	index := 0; waiting := false; exists := false
	if d._active {
		slot, slot_index, error := lookup_socket_locked(d._connecting._socket)
		if error.kind != .None && error.kind != .Closed do return {status = .Network, cause = error}
		if error.kind == .None {
			if slot.kind != .Connecting || slot.task != q._owner do return {status = .Network, cause = {kind = .Invalid_Socket}}
			index = slot_index; waiting = slot.waiting != {}; exists = true
		}
	}
	// Publish dial state before either descriptor close can make the task runnable.
	d._done = true; d._active = false; d._error = {
		status = .Cancelled,
	}
	if exists do close_slot_locked(&r.reactor, index)
	e := dns_close_locked(q)
	if waiting && q._owner != _current_task && q._owner.state != .Done do wake_locked(&r.scheduler, q._owner)
	if e.status != .Success && e.status != .Cancelled {
		d._error = e
	}
	return d._error
}
