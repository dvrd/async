package tls

import "core:mem"
import "core:net"
import "core:testing"
import "core:time"

idle_test_submit :: proc(
	_: rawptr,
	_: ^net.Async_Operation,
	_: net.Async_Operation_Kind,
	_: []u8,
	_: time.Time,
) -> net.Network_Error {panic("classification performed IO")}

idle_test_cancel :: proc(_: rawptr, _: ^net.Async_Operation) -> net.Network_Error {
	panic("classification cancelled IO")
}

idle_test_schedule :: proc(_: rawptr, _: proc(rawptr), _: rawptr) {panic("classification scheduled work")}

// A local-state fixture, not a claim that a cryptographic handshake occurred.
idle_test_ready :: proc() -> Async_Conn {
	result: Async_Conn
	result.initialized = true
	result.transport = {
		submit = idle_test_submit,
		cancel = idle_test_cancel,
	}
	result.executor = {
		schedule = idle_test_schedule,
	}
	result.protocol.phase = .Established
	result.protocol.handshake_complete = true
	result.protocol.application.initialized = true
	record_protection_init(&result.protocol.application.send, [16]u8{}, [12]u8{})
	record_protection_init(&result.protocol.application.receive, [16]u8{}, [12]u8{})
	return result
}

idle_test_expect :: proc(t: ^testing.T, c: ^Async_Conn, want: Async_Idle_State) {
	before := c^
	previous := context
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	actual := async_idle_state(c)
	context = previous
	testing.expect_value(t, actual, want)
	testing.expect_value(t, mem.compare(mem.byte_slice(c, size_of(c^)), mem.byte_slice(&before, size_of(before))), 0)
}

@(test)
async_idle_local_ready_is_pure_and_ignores_consumed_history :: proc(t: ^testing.T) {
	c := idle_test_ready()
	idle_test_expect(t, &c, .Ready)
	c.finishing = true
	c.flight_used = 37
	c.tx_size = 87
	c.tx_plain_count = 19
	c.read_cancel = true
	c.write_cancel = true
	c.read_deadline = {
		_nsec = 9,
	}
	c.write_deadline = {
		_nsec = 17,
	}
	c.rx.result = {
		count = 5,
		err = net.Connection_Error.Cancelled,
	}
	c.tx.result = {
		count = 7,
	}
	c.shutdown.result = {
		err = net.TCP_Send_Error.Timeout,
	}
	c.protocol.application.inbound_at = 13
	c.protocol.application.inbound_size = 13
	c.rx_wire[0] = 91
	c.rx_plain[0] = 73
	c.tx_wire[0] = 37
	idle_test_expect(t, &c, .Ready)
}

@(test)
async_idle_invalid_local_shapes_and_unauthenticated_state_fail_closed :: proc(t: ^testing.T) {
	testing.expect_value(t, async_idle_state(nil), .Invalid)
	zero: Async_Conn
	idle_test_expect(t, &zero, .Invalid)
	c := idle_test_ready()
	c.transport.submit = nil
	idle_test_expect(t, &c, .Invalid)
	c = idle_test_ready()
	c.executor.schedule = nil
	idle_test_expect(t, &c, .Invalid)
	c = idle_test_ready()
	c.protocol.handshake_complete = false
	idle_test_expect(t, &c, .Invalid)
	c = idle_test_ready()
	c.protocol.application.initialized = false
	idle_test_expect(t, &c, .Invalid)
	c = idle_test_ready()
	c.protocol.application.receive.initialized = false
	idle_test_expect(t, &c, .Invalid)
	for field in 0 ..< 7 {
		c = idle_test_ready()
		switch field {
		case 0:
			c.rx_used = -1
		case 1:
			c.rx_expected = len(c.rx_wire) + 1
		case 2:
			c.tx_size = len(c.tx_wire) + 1
		case 3:
			c.protocol.application.inbound_at = 1
		case 4:
			c.protocol.application.inbound_size = len(c.protocol.application.inbound) + 1
		case 5:
			c.protocol.application.post_used = -1
		case 6:
			c.protocol.application.post_expected = len(c.protocol.application.post_handshake) + 1
		}
		idle_test_expect(t, &c, .Invalid)
	}
}

@(test)
async_idle_pending_callbacks_and_protocol_work_are_busy :: proc(t: ^testing.T) {
	c := idle_test_ready()
	operation: net.Async_Operation
	handshake: Async_Handshake_Operation
	for field in 0 ..< 9 {
		c = idle_test_ready()
		switch field {
		case 0:
			c.handshake_op = &handshake
		case 1:
			c.read_op = &operation
		case 2:
			c.write_op = &operation
		case 3:
			c.close_op = &operation
		case 4:
			c.rx.pending = true
		case 5:
			c.tx.pending = true
		case 6:
			c.shutdown.pending = true
		case 7:
			c.queued = true
		case 8:
			c.tx_done = true
		}
		idle_test_expect(t, &c, .Busy)
	}
	c = idle_test_ready()
	c.protocol.phase = .Handshake_Pending
	c.protocol.handshake_complete = false
	c.protocol.application = {}
	idle_test_expect(t, &c, .Busy)
}

@(test)
async_idle_partial_plaintext_records_control_and_key_update_are_buffered :: proc(t: ^testing.T) {
	c := idle_test_ready()
	storage: [8]u8
	for field in 0 ..< 16 {
		c = idle_test_ready()
		switch field {
		case 0:
			c.protocol.application.inbound_size = 1
		case 1:
			c.protocol.application.post_used = 1
		case 2:
			c.protocol.application.post_expected = 4
		case 3:
			c.protocol.application.key_update_pending = true
		case 4:
			c.rx_used = 1
		case 5:
			c.rx_expected = 5
		case 6:
			c.rx_error = net.Connection_Error.Cancelled
		case 7:
			c.tx_kind = .Key_Update
		case 8:
			c.read_buffer = storage[:0]
		case 9:
			c.write_buffer = storage[:0]
		case 10:
			c.flight = storage[:0]
		case 11:
			c.hello_used = 1
		case 12:
			c.protocol.server_handshake_header_used = 1
		case 13:
			c.protocol.server_handshake_remaining = 1
		case 14:
			c.protocol.handshake_receive.initialized = true
		case 15:
			c.protocol.application.send.seq = AEAD_REKEY_SEQ[.AES_GCM_128] - 1
		}
		idle_test_expect(t, &c, .Buffered)
	}
}

@(test)
async_idle_terminal_state_precedes_busy_and_never_means_callbacks_drained :: proc(t: ^testing.T) {
	c := idle_test_ready()
	for field in 0 ..< 9 {
		c = idle_test_ready()
		c.rx.pending = true
		switch field {
		case 0:
			c.closing = true
		case 1:
			c.transport_closing = true
		case 2:
			c.transport_closed = true
		case 3:
			c.protocol.phase = .Failed
		case 4:
			c.protocol.application.peer_closed = true
		case 5:
			c.failure = net.Connection_Error.Cancelled
		case 6:
			c.close_error = net.TCP_Send_Error.Timeout
		case 7:
			c.protocol.application.send.seq = AEAD_REKEY_SEQ[.AES_GCM_128]
		case 8:
			c.protocol.application.receive.seq = AEAD_REKEY_SEQ[.AES_GCM_128]
		}
		idle_test_expect(t, &c, .Closed)
	}
}

@(test)
async_abandon_releases_a_client_without_io_scheduling_or_callbacks :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	// Nothing to release before initialization.
	blank: Async_Conn
	engine_async_abandon(nil)
	engine_async_abandon(&blank)
	testing.expect(t, !blank.abandoned)

	// The fixture's transport and executor panic when used.
	c := new(Async_Conn)
	defer free(c)
	c^ = idle_test_ready()
	c.allocator = mem.tracking_allocator(&track)
	c.flight = make([]u8, 512, c.allocator)
	for &b in c.flight {b = 0xa5}
	for &b in c.rx_plain[:64] {b = 0xa5}
	for &b in c.tx_wire[:64] {b = 0xa5}

	calls := 0
	count :: proc(op: ^net.Async_Operation) {(cast(^int)op.user_data)^ += 1}
	rop := net.Async_Operation{callback = count, user_data = &calls, kind = .Read, pending = true, _owner = c}
	wop := net.Async_Operation{callback = count, user_data = &calls, kind = .Write, pending = true, _owner = c}
	hop := Async_Handshake_Operation{callback = proc(_: ^Async_Handshake_Operation) {panic("handshake callback")}, pending = true}
	c.read_op, c.write_op, c.handshake_op = &rop, &wop, &hop
	c.rx.pending, c.tx.pending, c.tx_done = true, true, true

	engine_async_abandon(c)
	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect_value(t, len(track.bad_free_array), 0)
	testing.expect(t, raw_data(c.flight) == nil)
	testing.expect(t, mem.check_zero(c.rx_plain[:]) && mem.check_zero(c.tx_wire[:]) && mem.check_zero(c.rx_wire[:]))
	testing.expect(t, !c.protocol.application.initialized)
	testing.expect_value(t, calls, 0)
	testing.expect(t, !rop.pending && !wop.pending && !hop.pending)
	testing.expect(t, rop._owner == nil && wop._owner == nil)
	testing.expect(t, !c.rx.pending && !c.tx.pending && !c.shutdown.pending)
	testing.expect_value(t, async_idle_state(c), Async_Idle_State.Closed)

	// Refused without reaching the transport or the executor, close included.
	api := async_connection(c)
	buffer: [8]u8
	late := net.Async_Operation{callback = count, user_data = &calls}
	testing.expect(t, net.async_read(api, &late, buffer[:]) == net.Connection_Error.Closed)
	testing.expect(t, net.async_write(api, &late, buffer[:]) == net.Connection_Error.Closed)
	testing.expect(t, net.async_close(api, &late) == net.Connection_Error.Closed)
	testing.expect(t, engine_async_handshake(c, &hop) == net.Connection_Error.Closed)
	testing.expect(t, !late.pending && !hop.pending)

	// Again, and a pump the dead executor still held, change nothing.
	engine_async_abandon(c)
	async_pump(c)
	testing.expect_value(t, calls, 0)
	testing.expect_value(t, len(track.allocation_map), 0)
}
