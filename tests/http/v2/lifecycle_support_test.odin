package http2

import rt "base:runtime"
import "core:mem"
import "core:sync"
import "core:testing"
import scopes "shared:async/sync/budget"
import charged "shared:async/mem/budget"

Support_Witness_Owner :: struct {
	witness: ^Stream_Retirement,
}
Support_Disposal :: struct {
	backing: mem.Allocator,
	scope:   scopes.Scope,
	owner:   ^Support_Witness_Owner,
	monitor: ^Stream_Retirement,
	armed:   bool,
	calls:   int,
}
support_disposal_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	d := cast(^Support_Disposal)data
	if mode == .Free && d.armed {
		d.armed = false
		d.calls += 1
		view, error := scopes.snapshot(d.scope)
		assert(error == .None && view.used.streams == 1)
		assert(!stream_retirement_retired(d.monitor))
		owner := d.owner
		d.owner = nil
		stream_retirement_release(&owner.witness)
		free(owner, d.backing)
	}
	return d.backing.procedure(d.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h2_retirement_witness :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&track)
	root, e := scopes.create_root({bytes = 1_000_000, streams = 1}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a).kind == .None)
	cell, witness, error := stream_lifetime_create_tracked(&resources, true)
	assert(error.kind == .None)
	testing.expect(
		t,
		stream_lifetime_admitted(cell) && !stream_retirement_retired(witness) && !stream_retirement_retired(nil),
	)
	extra, retained := stream_lifetime_retain(cell)
	assert(retained.kind == .None)
	monitor, watched := stream_retirement_retain(witness)
	assert(watched.kind == .None)
	resources_destroy(&resources)
	stream_lifetime_release(&cell)
	stream_retirement_release(&witness)
	view, _ := scopes.snapshot(root)
	testing.expect(t, view.used.streams == 1 && !stream_retirement_retired(monitor))
	stream_lifetime_release(&extra)
	view, _ = scopes.snapshot(root)
	testing.expect(t, view.used.streams == 0 && view.used.bytes > 0 && stream_retirement_retired(monitor))
	stream_retirement_release(&monitor)
	stream_retirement_release(&monitor)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	scopes.release_scope(&root)
	// The physical cell-free callback can dispose the runtime's witness owner.
	// Its separate cell ref keeps the witness safe until lease refund is complete.
	callback_root, cre := scopes.create_root({bytes = 1_000_000, streams = 1}, a)
	assert(cre == .None)
	d := Support_Disposal {
		backing = a,
		scope   = callback_root,
	}

	callback_allocator := mem.Allocator{support_disposal_allocator, &d}
	assert(resources_init(&resources, callback_root, callback_allocator).kind == .None)
	callback_cell, callback_witness, cc := stream_lifetime_create_tracked(&resources, true)
	assert(cc.kind == .None)
	d.owner = new(Support_Witness_Owner, a)
	d.owner.witness = callback_witness
	callback_monitor, cm := stream_retirement_retain(callback_witness)
	assert(cm.kind == .None)
	d.monitor = callback_monitor
	resources_destroy(&resources)
	d.armed = true
	stream_lifetime_release(&callback_cell)
	testing.expect(t, d.calls == 1 && d.owner == nil && stream_retirement_retired(callback_monitor))
	stream_retirement_release(&callback_monitor)
	callback_view, _ := scopes.snapshot(callback_root)
	testing.expect_value(t, callback_view.used, scopes.Usage{})
	scopes.release_scope(&callback_root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_reserved_activation :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&track)
	root, e := scopes.create_root({bytes = 1_000_000, streams = 1}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a).kind == .None)
	active, ae := stream_lifetime_create(&resources)
	assert(ae.kind == .None)
	reserved, witness, re := stream_lifetime_create_tracked(&resources, false)
	assert(re.kind == .None)
	testing.expect(t, !stream_lifetime_admitted(reserved))
	blocked := stream_lifetime_activate(reserved)
	testing.expect(t, blocked.kind == .Budget_Rejected && !stream_lifetime_admitted(reserved))
	stream_lifetime_release(&active)
	resources_destroy(&resources)
	testing.expect(t, stream_lifetime_activate(reserved).kind == .None && stream_lifetime_admitted(reserved))
	count := track.total_allocation_count
	testing.expect(t, stream_lifetime_activate(reserved).kind != .None && track.total_allocation_count == count)
	view, _ := scopes.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	stream_lifetime_release(&reserved)
	testing.expect(t, stream_retirement_retired(witness))
	stream_retirement_release(&witness)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	// Closed-scope rejection cannot activate or leak the still-reserved cell.
	assert(resources_init(&resources, root, a).kind == .None)
	closed, closed_witness, ce := stream_lifetime_create_tracked(&resources, false)
	assert(ce.kind == .None)
	assert(scopes.close(root) == .None)
	rejected := stream_lifetime_activate(closed)
	testing.expect(
		t,
		rejected.kind == .Budget_Rejected && rejected.budget == .Closed && !stream_lifetime_admitted(closed),
	)
	_, _, factory_rejected := stream_lifetime_create_tracked(&resources, false)
	testing.expect(t, factory_rejected.kind == .Budget_Rejected && factory_rejected.budget == .Closed)
	resources_destroy(&resources)
	stream_lifetime_release(&closed)
	stream_retirement_release(&closed_witness)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	scopes.release_scope(&root)
	// A binding charged only to an ancestor cannot satisfy child admission.
	// Reject that configuration before any reserved owner can be published.
	parent, pre := scopes.create_root({bytes = 1_000_000, streams = 1}, a)
	assert(pre == .None)
	child, ch := scopes.create_child(parent, {bytes = 1_000_000, streams = 1})
	assert(ch == .None)
	binding, be := charged.create(parent, {backing = a})
	assert(be.kind == .None)
	testing.expect(t, resources_init(&resources, child, charged.allocator(binding)).kind == .Invalid_Config)
	assert(scopes.close(child) == .None)
	child_cell, child_witness, child_error := stream_lifetime_create_tracked(&resources, false)
	testing.expect(t, child_error.kind == .Invalid_State && child_cell == nil && child_witness == nil)
	stream_lifetime_release(&child_cell)
	stream_retirement_release(&child_witness)
	resources_destroy(&resources)
	charged.release(&binding)
	parent_view, _ := scopes.snapshot(parent)
	testing.expect_value(t, parent_view.used, scopes.Usage{})
	scopes.release_scope(&child)
	scopes.release_scope(&parent)
	// Scope{} still has a real activation state despite its zero lease.
	assert(resources_init(&resources, {}, a).kind == .None)
	unscoped, unscoped_witness, ue := stream_lifetime_create_tracked(&resources, false)
	assert(ue.kind == .None)
	resources_destroy(&resources)
	assert(stream_lifetime_activate(unscoped).kind == .None)
	testing.expect(t, stream_lifetime_admitted(unscoped) && stream_lifetime_activate(unscoped).kind != .None)
	stream_lifetime_release(&unscoped)
	testing.expect(t, stream_retirement_retired(unscoped_witness))
	stream_retirement_release(&unscoped_witness)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_mandatory_control :: proc(t: ^testing.T) {
	for disabled in ([]bool{false, true}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		a := mem.tracking_allocator(&track)
		config := test_receive_config(.Client)

		if disabled {
			limits, _ := config.limits.?
			limits.pending_pings = 0
			config.limits = limits
		}

		c: Connection
		assert(connection_init(&c, config, {}, a).kind == .None)
		test_send_start(t, &c, .Client)
		test_local_ack(t, &c)
		s := c._state
		// An earlier exact ACK arriving later cannot establish observation after a
		// command that was serialized after that barrier.
		old: Ping_Token

		if !disabled {
			token, error := connection_submit_ping(&c)
			assert(error.kind == .None)
			old = token
		}

		tape: Test_Send_Tape
		test_send_output(t, &c, &tape)
		opaque := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
		assert(control_enqueue_state(s, {kind = .Ping, length = 8}, opaque[:]).kind == .None)
		command := s._output._group
		test_send_output(t, &c, &tape)

		if !disabled {
			assert(test_ping_ack(t, &c, old.opaque) == 1)
			testing.expect(t, !control_checkpoint_after(s, command))
		}

		count := track.total_allocation_count
		assert(control_mandatory_acquire(s).kind == .None)
		testing.expect(t, output_control_pending(s) && !output_control_pending(s, false))
		_, app_ping := connection_submit_ping(&c)
		_, app_settings := connection_submit_settings(&c, nil)
		testing.expect(t, app_ping.kind != .None && app_settings.kind != .None)
		barrier: Control_Barrier
		fresh: Ping_Token
		token, pe := control_submit_ping_state(s, true)

		if disabled {
			testing.expect(t, pe.kind == .Limit_Exceeded)
			b, se := control_submit_settings_state(s, nil, nil, true)
			assert(se.kind == .None)
			barrier = b
		} else {
			assert(pe.kind == .None)
			fresh = token
			barrier = token.barrier
		}

		testing.expect(t, track.total_allocation_count == count && !control_checkpoint_after(s, command))
		control_mandatory_release(s)
		testing.expect(t, !output_control_pending(s) && s._send.wake)
		test_send_output(t, &c, &tape)

		if disabled {
			test_local_ack(t, &c)
		} else {
			assert(test_ping_ack(t, &c, fresh.opaque) == 1)
		}

		observed, oe := connection_barrier_observed(&c, barrier)
		testing.expect(t, oe.kind == .None && observed && control_checkpoint_after(s, command))
		// Priority must still reject an incoming atomic-control reservation.
		assert(control_mandatory_acquire(s).kind == .None)
		s._output._reserved = 1
		_, hard_ping := control_submit_ping_state(s, true)
		_, hard_settings := control_submit_settings_state(s, nil, nil, true)
		testing.expect(t, hard_ping.kind != .None && hard_settings.kind != .None)
		s._output._reserved = 0
		control_mandatory_release(s)
		assert(connection_destroy(&c).kind == .None)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
h2_prepared_activation :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&track)
	root, e := scopes.create_root({bytes = 1_000_000, streams = 1}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a).kind == .None)
	cell, witness, ce := stream_lifetime_create_tracked(&resources, false)
	assert(ce.kind == .None)
	before := track.total_allocation_count
	first, prepared := stream_lifetime_activation_prepare(cell)
	assert(prepared.kind == .None)
	view, _ := scopes.snapshot(root)
	testing.expect(t, view.used.streams == 1 && !stream_lifetime_admitted(cell))
	_, duplicate := stream_lifetime_activation_prepare(cell)
	testing.expect(t, duplicate.kind != .None)
	stream_lifetime_activation_cancel(&first)
	stream_lifetime_activation_cancel(&first)
	view, _ = scopes.snapshot(root)
	testing.expect(t, view.used.streams == 0 && !stream_lifetime_admitted(cell))
	second, retry := stream_lifetime_activation_prepare(cell)
	assert(retry.kind == .None)
	stream_lifetime_activation_commit(&second)
	testing.expect(
		t,
		second.cell == nil &&
		!second.active &&
		stream_lifetime_admitted(cell) &&
		track.total_allocation_count == before,
	)
	stream_lifetime_release(&cell)
	testing.expect(t, stream_retirement_retired(witness))
	stream_retirement_release(&witness)
	// Cancellation owns its temporary cell through physical disposal even if the
	// runtime base and Resources are already gone.
	cancelled, cancelled_witness, cc := stream_lifetime_create_tracked(&resources, false)
	assert(cc.kind == .None)
	guard, ge := stream_lifetime_activation_prepare(cancelled)
	assert(ge.kind == .None)
	stream_lifetime_release(&cancelled)
	resources_destroy(&resources)
	testing.expect(t, !stream_retirement_retired(cancelled_witness))
	stream_lifetime_activation_cancel(&guard)
	testing.expect(t, stream_retirement_retired(cancelled_witness))
	stream_retirement_release(&cancelled_witness)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	scopes.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

stream_lifetime_create :: proc(resources: ^Resources) -> (^Stream_Lifetime, Error) {
	allocator := resources_allocator(resources)

	if allocator.procedure == nil {
		return nil, {kind = .Invalid_State}
	}

	lease, error := resources_stream_acquire(resources)

	if error.kind != .None {
		return nil, error
	}

	storage, allocation := stream_metadata_allocate(Stream_Lifetime, 1, allocator)

	if allocation != nil {
		scopes.release(&lease)
		return nil, {kind = .Allocation_Failed, allocation = allocation}
	}

	cell := &storage[0]
	cell._references = 1
	cell._allocator = allocator
	cell._lease = lease
	cell._admitted = true

	return cell, {}
}


stream_lifetime_activate :: proc(cell: ^Stream_Lifetime) -> Error {
	guard, error := stream_lifetime_activation_prepare(cell)

	if error.kind != .None {
		return error
	}

	stream_lifetime_activation_commit(&guard)

	return {}
}


stream_lifetime_admitted :: proc(cell: ^Stream_Lifetime) -> bool {
	if cell == nil {
		return false
	}

	sync.mutex_lock(&cell._mu)
	admitted := cell._admitted
	sync.mutex_unlock(&cell._mu)

	return admitted
}


stream_retirement_retain :: proc(source: ^Stream_Retirement) -> (^Stream_Retirement, Error) {
	if source == nil {
		return nil, {}
	}

	sync.mutex_lock(&source._mu)

	if source._references == 0 || source._references == max(u64) {
		sync.mutex_unlock(&source._mu)
		return nil, {kind = .Limit_Exceeded}
	}

	source._references += 1
	sync.mutex_unlock(&source._mu)

	return source, {}
}
