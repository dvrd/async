package quic

import "core:mem"
import "core:net"
import "core:time"

LISTENER_LINE :: 1024
LISTENER_LINE_EACH :: 2
LISTENER_LINE_WAIT :: 5 * time.Second
LISTENER_LINE_RETRY :: 5 * time.Millisecond

Listener_Waiter :: struct {
	next:     ^Listener_Waiter,
	from:     net.Endpoint,
	local:    net.Address,
	metadata: net.UDP_Metadata,
	since:    time.Tick,
	bytes:    int,
}

Listener_Line :: struct {
	first, last: ^Listener_Waiter,
	count:       int,
	deferred_at: time.Tick,
	turn:        bool,
	called:      bool,
	admitted:    bool,
	reserved:    bool,
}

listener_waiter_datagram :: proc(waiter: ^Listener_Waiter) -> []u8 {
	return ([^]u8)(waiter)[size_of(Listener_Waiter):][:waiter.bytes]
}

listener_waiter_id :: proc(waiter: ^Listener_Waiter) -> []u8 {
	view, error := invariant_decode(listener_waiter_datagram(waiter))
	assert(error == .None, "only a datagram that was read waits in line")

	return view.destination_id
}

listener_line_join :: proc(
	s: ^Listener,
	datagram: []u8,
	from: net.Endpoint,
	local: net.Address,
	metadata: net.UDP_Metadata,
) -> bool {
	line := &s.line

	if line.count >= min(LISTENER_LINE, LISTENER_LINE_EACH * (s.capacity - listener_occupied(s))) {
		return false
	}

	bytes := size_of(Listener_Waiter) + len(datagram)
	block, error := mem.alloc_bytes_non_zeroed(bytes, align_of(Listener_Waiter), s.allocator)

	if error != nil {
		return false
	}

	waiter := cast(^Listener_Waiter)raw_data(block)
	waiter^ = {
		from     = from,
		local    = local,
		metadata = metadata,
		since    = turn_clock_tick(),
		bytes    = len(datagram),
	}

	copy(listener_waiter_datagram(waiter), datagram)

	if line.last == nil {
		line.first = waiter
	} else {
		line.last.next = waiter
	}

	line.last = waiter
	line.count += 1

	return true
}

listener_line_leave :: proc(s: ^Listener) {
	line := &s.line
	waiter := line.first
	assert(waiter != nil)
	assert(line.count > 0)
	line.first = waiter.next
	line.count -= 1

	if line.first == nil {
		assert(line.count == 0)
		line.last = nil
	}

	block := ([^]u8)(waiter)[:size_of(Listener_Waiter) + waiter.bytes]
	delete(block, s.allocator)
}

listener_line_end :: proc(s: ^Listener) {
	assert(!s.line.admitted, "a handshake place is held for nobody")

	for s.line.first != nil {
		listener_line_leave(s)
	}

	s.line = {}
}

listener_line_gather :: proc(line: ^Listener_Line) {
	called := line.first
	id := string(listener_waiter_id(called))
	together := called
	before := called

	for before.next != nil {
		waiter := before.next

		if string(listener_waiter_id(waiter)) != id {
			before = waiter
			continue
		}

		if before != together {
			before.next = waiter.next
			waiter.next = together.next
			together.next = waiter
		} else {
			before = waiter
		}

		together = waiter
	}

	line.last = before
}

listener_line_take :: proc(
	s: ^Listener,
	buf: []u8,
) -> (
	n: int,
	from: net.Endpoint,
	local: net.Address,
	metadata: net.UDP_Metadata,
	taken: bool,
) {
	line := &s.line

	if line.first == nil {
		return
	}

	now := turn_clock_tick()

	for line.first != nil && time.tick_diff(line.first.since, now) >= LISTENER_LINE_WAIT {
		listener_line_leave(s)
	}

	if line.first == nil || !listener_line_call(s, now) {
		return
	}

	waiter := line.first
	datagram := listener_waiter_datagram(waiter)
	assert(len(datagram) <= len(buf))
	n = copy(buf, datagram)
	from, local, metadata = waiter.from, waiter.local, waiter.metadata
	listener_line_leave(s)
	line.called = true

	return n, from, local, metadata, true
}

listener_line_call :: proc(s: ^Listener, now: time.Tick) -> bool {
	line := &s.line
	assert(!line.called)
	assert(!line.admitted)

	if line.deferred_at != {} && time.tick_diff(line.deferred_at, now) < LISTENER_LINE_RETRY {
		return false
	}

	line.deferred_at = {}

	if listener_line_routed(s, line.first) {
		return true
	}

	switch s.hooks.may_admit(s.hooks.user, &line.reserved) {
	case .Admitted:
		line.admitted = true
		listener_line_gather(line)
	case .Deferred:
		line.deferred_at = now

		return false
	case .Refused:
	}

	return true
}

listener_line_routed :: proc(s: ^Listener, waiter: ^Listener_Waiter) -> bool {
	view, _, error := packet_decode_v1(listener_waiter_datagram(waiter), SERVER_CID_LEN)
	assert(error == .None, "only an Initial that was read waits in line")
	index, _ := listener_route(s, view.invariant.destination_id, view.kind, waiter.from)

	return index >= 0
}

listener_line_admits :: proc(
	s: ^Listener,
	validated: bool,
	reserved: ^bool,
) -> Handshake_Admission {
	line := &s.line

	if line.admitted {
		reserved^ = line.reserved
		line.admitted, line.reserved = false, false

		return .Admitted
	}

	if validated && line.count > 0 && !line.called {
		return .Deferred
	}

	return s.hooks.may_admit(s.hooks.user, reserved)
}

listener_line_settle :: proc(s: ^Listener) {
	line := &s.line
	unused := line.admitted && line.reserved
	line.called, line.admitted, line.reserved = false, false, false

	if unused && s.hooks.release_reservation != nil {
		s.hooks.release_reservation(s.hooks.user, true)
	}
}

listener_line_wake :: proc(s: ^Listener) {
	s.line.deferred_at = {}
}

listener_line_due :: proc(s: ^Listener) -> (wait: time.Duration, waits: bool) {
	line := &s.line

	if line.first == nil {
		return 0, false
	}

	if line.deferred_at == {} {
		return 0, true
	}

	since := time.tick_diff(line.deferred_at, turn_clock_tick())

	return max(LISTENER_LINE_RETRY - since, 0), true
}
