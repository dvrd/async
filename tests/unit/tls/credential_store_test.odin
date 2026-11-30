package tls

import "base:intrinsics"
import "core:crypto/hash"
import "core:fmt"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

credential_store_test_fixture_key :: #load("../../tests/testdata/credentials/rsa2048.pem")
credential_store_test_fixture_cert :: #load("../../tests/testdata/credentials/rsa2048-valid.pem")

credential_store_test_make_credential :: proc(allocator := context.allocator) -> ^Credential {
	credential, error := credential_create(credential_store_test_fixture_cert, credential_store_test_fixture_key, {}, allocator)
	assert(error == .None)
	return credential
}

credential_store_test_make_store :: proc(config: Credential_Store_Config = {}, allocator := context.allocator) -> ^Credential_Store {
	store, error := credential_store_create(config, allocator)
	assert(error.kind == .None)
	return store
}

@(test)
store_rotation_keeps_lease_borrows_and_signatures_until_release :: proc(t: ^testing.T) {
	store := credential_store_test_make_store()
	defer credential_store_destroy(&store)
	first := credential_store_test_make_credential()
	assert(credential_store_replace(store, &first).kind == .None && first == nil)
	old, e := credential_store_acquire(store)
	assert(e.kind == .None)
	der, de := credential_store_certificate_der(store, old, 0)
	assert(de.kind == .None)
	before, fe := credential_store_fingerprint(store, old)
	assert(fe.kind == .None)
	second, second_error := credential_create(
		#load("../../tests/testdata/credentials/rsa4096-valid.pem"),
		#load("../../tests/testdata/credentials/rsa4096.pem"),
		{},
		context.allocator,
	)
	assert(second_error == .None)
	assert(credential_store_replace(store, &second).kind == .None && second == nil)
	snapshot, _ := credential_store_stats(store)
	testing.expect_value(t, snapshot.generations, 2)
	testing.expect_value(t, snapshot.retired_generations, 1)
	testing.expect_value(t, snapshot.active_leases, 1)
	digest: [32]u8
	hash.hash_string_to_buffer(.SHA256, "leased credential", digest[:])
	output: [512]u8
	n, se := credential_store_sign_digest_pss_sha256(store, old, digest, output[:])
	testing.expect(t, se.kind == .None && n == 256)
	after: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, der, after[:])
	testing.expect_value(t, before, after)
	testing.expect_value(t, credential_store_check_server_leaf(store, old, time.from_nanoseconds(1790000000 * 1000000000)).kind, .None)
	newer, ne := credential_store_acquire(store)
	assert(ne.kind == .None)
	testing.expect(t, newer._generation != old._generation)
	newer_n, newer_sign := credential_store_sign_digest_pss_sha256(store, newer, digest, output[:])
	testing.expect(t, newer_sign.kind == .None && newer_n == 512)
	_, bad_index := credential_store_certificate_der(store, old, 1)
	testing.expect(t, bad_index.kind == .Credential_Failed && bad_index.credential == .Invalid_Index)
	_, too_small := credential_store_sign_digest_pss_sha256(store, old, digest, output[:1])
	testing.expect(t, too_small.kind == .Credential_Failed && too_small.credential == .Output_Too_Small)
	early := credential_store_check_server_leaf(store, old, time.from_nanoseconds(min(i64)))
	testing.expect(t, early.kind == .Credential_Failed && early.credential == .Not_Yet_Valid)
	testing.expect_value(t, credential_store_destroy(&store).kind, .Busy)
	still_open, _ := credential_store_stats(store)
	testing.expect(t, !still_open.closed)
	assert(credential_store_release(store, &old).kind == .None)
	snapshot, _ = credential_store_stats(store)
	testing.expect_value(t, snapshot.generations, 1)
	testing.expect_value(t, credential_store_close(store).kind, .None)
	_, closed := credential_store_acquire(store)
	testing.expect_value(t, closed.kind, .Closed)
	count, count_error := credential_store_certificate_count(store, newer)
	testing.expect(t, count_error.kind == .None && count == 1)
	testing.expect_value(t, credential_store_release(store, &newer).kind, .None)
	testing.expect_value(t, credential_store_release(store, &newer).kind, .None)
	snapshot, _ = credential_store_stats(store)
	testing.expect(t, snapshot.closed && snapshot.generations == 0 && snapshot.retained_bytes == 0)
	testing.expect_value(t, credential_store_destroy(&store).kind, .None)
	testing.expect(t, store == nil)
	testing.expect_value(t, credential_store_destroy(&store).kind, .None)
}

@(test)
store_capacity_and_foreign_stale_handles_preserve_owners :: proc(t: ^testing.T) {
	store := credential_store_test_make_store({max_generations = 2, max_leases = 1})
	defer credential_store_destroy(&store)
	other := credential_store_test_make_store()
	defer credential_store_destroy(&other)
	first := credential_store_test_make_credential()
	assert(credential_store_replace(store, &first).kind == .None)
	old, _ := credential_store_acquire(store)
	stale := old
	_, full := credential_store_acquire(store)
	testing.expect_value(t, full.kind, .Capacity)
	testing.expect_value(t, credential_store_release(other, &old).kind, .Invalid_Lease)
	testing.expect_value(t, old, stale)
	candidate := credential_store_test_make_credential()
	assert(credential_store_replace(store, &candidate).kind == .None)
	blocked := credential_store_test_make_credential()
	defer credential_destroy(&blocked)
	original := blocked
	before, _ := credential_store_stats(store)
	testing.expect_value(t, credential_store_replace(store, &blocked).kind, .Capacity)
	testing.expect_value(t, blocked, original)
	after, _ := credential_store_stats(store)
	testing.expect_value(t, before, after)
	assert(credential_store_release(store, &old).kind == .None)
	current, _ := credential_store_acquire(store)
	testing.expect_value(t, current._slot, stale._slot)
	testing.expect(t, current._id != stale._id)
	testing.expect_value(t, credential_store_release(store, &stale).kind, .Invalid_Lease)
	forged := current
	forged._generation += 1
	_, wrong := credential_store_certificate_der(store, forged, 0)
	testing.expect_value(t, wrong.kind, .Invalid_Lease)
	assert(credential_store_release(store, &current).kind == .None)
	// A zero-lease generation also requires overlap headroom until destruction.
	one := credential_store_test_make_store({max_generations = 1})
	defer credential_store_destroy(&one)
	first = credential_store_test_make_credential()
	assert(credential_store_replace(one, &first).kind == .None)
	testing.expect_value(t, credential_store_replace(one, &blocked).kind, .Capacity)
	testing.expect_value(t, blocked, original)
	tiny := credential_store_test_make_store({max_retained_bytes = 1})
	defer credential_store_destroy(&tiny)
	testing.expect_value(t, credential_store_replace(tiny, &blocked).kind, .Capacity)
	testing.expect_value(t, blocked, original)
	assert(credential_store_close(store).kind == .None)
	testing.expect_value(t, credential_store_replace(store, &blocked).kind, .Closed)
	testing.expect_value(t, blocked, original)
}

@(test)
store_identity_exhaustion_does_not_wrap_into_live_aliases :: proc(t: ^testing.T) {
	isolated := max(u64) - 1
	final, ok := credential_store_next_identity(&isolated)
	testing.expect(t, ok && final == max(u64))
	exhausted, no := credential_store_next_identity(&isolated)
	testing.expect(t, !no && exhausted == 0 && isolated == max(u64))
	store := credential_store_test_make_store()
	defer credential_store_destroy(&store)
	owner := cast(^Credential_Store_Owner)store
	owner.next_generation = max(u64) - 1
	first := credential_store_test_make_credential()
	assert(credential_store_replace(store, &first).kind == .None)
	owner.next_lease = max(u64) - 1
	lease, e := credential_store_acquire(store)
	assert(e.kind == .None)
	testing.expect_value(t, lease._id, max(u64))
	assert(credential_store_release(store, &lease).kind == .None)
	_, le := credential_store_acquire(store)
	testing.expect_value(t, le.kind, .Identity_Exhausted)
	candidate := credential_store_test_make_credential()
	defer credential_destroy(&candidate)
	before, _ := credential_store_stats(store)
	testing.expect_value(t, credential_store_replace(store, &candidate).kind, .Identity_Exhausted)
	after, _ := credential_store_stats(store)
	testing.expect_value(t, before, after)
	testing.expect(t, candidate != nil)
}

Credential_Store_Test_Audit_Mode :: enum {
	Normal,
	OOM,
	Nil_Success,
	Undergrant,
	Overgrant,
	Error_Grant,
}

Credential_Store_Test_Grant :: struct {
	pointer:         rawptr,
	size, alignment: int,
	freeing:         bool,
}

Credential_Store_Test_Audit :: struct {
	mutex:                                                                             sync.Mutex,
	backing:                                                                           mem.Allocator,
	grants:                                                                            [256]Credential_Store_Test_Grant,
	mode:                                                                              Credential_Store_Test_Audit_Mode,
	fail_at, calls, live, peak, dirty_frees, bad_frees, lock_violations, observations: int,
	store_ref:                                                                         ^^Credential_Store,
	block_next_free, blocked:                                                          bool,
	entered, proceed:                                                                  sync.Sema,
}

credential_store_test_audit_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	a := cast(^Credential_Store_Test_Audit)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		sync.mutex_lock(&a.mutex)
		a.calls += 1
		failing := a.calls == a.fail_at
		kind := a.mode
		sync.mutex_unlock(&a.mutex)
		if failing && kind == .OOM {
			return nil, .Out_Of_Memory
		}
		if failing && kind == .Nil_Success {
			return nil, .None
		}
		requested := size
		if failing && kind == .Undergrant {
			requested = max(size - 1, 0)
		}
		if failing && kind == .Overgrant {
			requested = size + 7
		}
		result, error := a.backing.procedure(a.backing.data, .Alloc, requested, alignment, nil, 0, loc)
		if error != nil {
			return result, error
		}
		if raw_data(result) != nil {
			sync.mutex_lock(&a.mutex)
			stored := false
			for &grant in a.grants {
				if grant.pointer == nil {
					grant = {
						pointer   = raw_data(result),
						size      = len(result),
						alignment = alignment,
					}
					stored = true
					break
				}
			}
			assert(stored)
			for &b in result {b = 0xa5}
			a.live += len(result)
			a.peak = max(a.peak, a.live)
			sync.mutex_unlock(&a.mutex)
		}
		if failing && kind == .Error_Grant {
			return result, .Out_Of_Memory
		}
		return result, .None
	}
	if mode == .Free && old != nil {
		sync.mutex_lock(&a.mutex)
		slot := -1
		for grant, index in a.grants {
			if grant.pointer == old && !grant.freeing {
				slot = index
				break
			}
		}
		assert(slot >= 0)
		grant := a.grants[slot]
		// A concurrent allocation may reuse this address after the backing free
		// returns but before our final bookkeeping lock. Do not mistake that new
		// owner's subsequent free for this still-finishing record.
		a.grants[slot].freeing = true
		if grant.size != old_size || grant.alignment != alignment {
			a.bad_frees += 1
		}
		for b in (cast([^]u8)old)[:grant.size] {
			if b != 0 {
				a.dirty_frees += 1
				break
			}
		}
		watching := a.store_ref != nil && a.store_ref^ != nil
		store: ^Credential_Store
		if watching {
			store = a.store_ref^
		}
		block := a.block_next_free && !a.blocked
		if block {
			a.blocked = true
		}
		sync.mutex_unlock(&a.mutex)
		if watching {
			owner := cast(^Credential_Store_Owner)store
			if sync.mutex_try_lock(&owner.mutex) {
				sync.mutex_unlock(&owner.mutex)
				snapshot, error := credential_store_stats(store)
				assert(error.kind == .None && snapshot.destroying_generations > 0)
				sync.mutex_lock(&a.mutex)
				a.observations += 1
				sync.mutex_unlock(&a.mutex)
			} else {
				sync.mutex_lock(&a.mutex)
				a.lock_violations += 1
				sync.mutex_unlock(&a.mutex)
			}
		}
		if block {
			sync.sema_post(&a.entered)
			sync.sema_wait(&a.proceed)
		}
		result, error := a.backing.procedure(a.backing.data, .Free, 0, grant.alignment, old, grant.size, loc)
		sync.mutex_lock(&a.mutex)
		a.live -= grant.size
		a.grants[slot] = {}
		sync.mutex_unlock(&a.mutex)
		return result, error
	}
	return a.backing.procedure(a.backing.data, mode, size, alignment, old, old_size, loc)
}

credential_store_test_audit_allocator :: proc(a: ^Credential_Store_Test_Audit) -> mem.Allocator {return {credential_store_test_audit_proc, a}}

credential_store_test_audit_clean :: proc(t: ^testing.T, a: ^Credential_Store_Test_Audit) {
	testing.expect_value(t, a.live, 0)
	testing.expect_value(t, a.dirty_frees, 0)
	testing.expect_value(t, a.bad_frees, 0)
	testing.expect_value(t, a.lock_violations, 0)
}

@(test)
store_metadata_allocation_failures_clean_every_grant :: proc(t: ^testing.T) {
	for mode in Credential_Store_Test_Audit_Mode {
		if mode == .Normal {
			continue
		}
		for position in 1 ..= 3 {
			audit := Credential_Store_Test_Audit {
				backing = context.allocator,
				mode    = mode,
				fail_at = position,
			}
			store, error := credential_store_create({}, credential_store_test_audit_allocator(&audit))
			testing.expect(t, store == nil && error.kind == .Allocation_Failed)
			credential_store_test_audit_clean(t, &audit)
		}
	}
	audit := Credential_Store_Test_Audit {
		backing = context.allocator,
	}
	store := credential_store_test_make_store({}, credential_store_test_audit_allocator(&audit))
	snapshot, _ := credential_store_stats(store)
	testing.expect_value(t, snapshot.metadata_bytes, audit.live)
	_, empty := credential_store_acquire(store)
	testing.expect_value(t, empty.kind, .Empty)
	credential := credential_store_test_make_credential()
	assert(credential_store_replace(store, &credential).kind == .None)
	allocations := audit.calls
	for _ in 0 ..< 256 {
		lease, error := credential_store_acquire(store)
		assert(error.kind == .None)
		assert(credential_store_release(store, &lease).kind == .None)
	}
	testing.expect_value(t, audit.calls, allocations)
	fmt.printfln(
		"STORE owner_bytes=%d generation_bytes=%d lease_record_bytes=%d lease_bytes=%d metadata_bytes=%d",
		size_of(Credential_Store_Owner),
		size_of(Credential_Store_Generation),
		size_of(Credential_Lease_Record),
		size_of(Credential_Lease),
		snapshot.metadata_bytes,
	)
	assert(credential_store_destroy(&store).kind == .None)
	credential_store_test_audit_clean(t, &audit)
	for config in ([]Credential_Store_Config {
			{max_generations = -1},
			{max_leases = -1},
			{max_retained_bytes = -1},
			{max_generations = max(int)},
			{max_leases = max(int)},
		}) {
		invalid, error := credential_store_create(config, context.allocator)
		testing.expect(t, invalid == nil && error.kind == .Invalid_Config)
	}
}

@(test)
store_retirement_callbacks_run_unlocked_and_erase_owned_storage :: proc(t: ^testing.T) {
	audit := Credential_Store_Test_Audit {
		backing = context.allocator,
	}
	store := credential_store_test_make_store()
	first := credential_store_test_make_credential(credential_store_test_audit_allocator(&audit))
	assert(credential_store_replace(store, &first).kind == .None)
	lease, _ := credential_store_acquire(store)
	second := credential_store_test_make_credential(credential_store_test_audit_allocator(&audit))
	audit.store_ref = &store
	assert(credential_store_replace(store, &second).kind == .None)
	testing.expect_value(t, audit.observations, 0)
	assert(credential_store_release(store, &lease).kind == .None)
	testing.expect(t, audit.observations > 0)
	assert(credential_store_destroy(&store).kind == .None)
	credential_store_test_audit_clean(t, &audit)
}

@(test)
store_destroying_generation_stays_charged_until_free_completes :: proc(t: ^testing.T) {
	for maximum in ([?]int{2, 3}) {
		audit := Credential_Store_Test_Audit {
			backing = context.allocator,
		}
		first := credential_store_test_make_credential(credential_store_test_audit_allocator(&audit))
		bytes := credential_storage_usage(first).retained_bytes
		second := credential_store_test_make_credential(credential_store_test_audit_allocator(&audit))
		candidate := credential_store_test_make_credential()
		defer credential_destroy(&candidate)
		store := credential_store_test_make_store({max_generations = maximum, max_retained_bytes = 2 * bytes})
		audit.store_ref = &store
		assert(credential_store_replace(store, &first).kind == .None)
		lease, _ := credential_store_acquire(store)
		assert(credential_store_replace(store, &second).kind == .None)
		audit.block_next_free = true
		work := struct {
			store: ^Credential_Store,
			lease: Credential_Lease,
			error: Credential_Error,
		}{store, lease, {}}
		lease = {}
		worker := thread.create_and_start_with_poly_data(&work, proc(w: ^struct {
				store: ^Credential_Store,
				lease: Credential_Lease,
				error: Credential_Error,
			}) {w.error = credential_store_release(w.store, &w.lease)})
		assert(worker != nil)
		assert(sync.sema_wait_with_timeout(&audit.entered, 5 * time.Second))
		snapshot, _ := credential_store_stats(store)
		testing.expect_value(t, snapshot.destroying_generations, 1)
		testing.expect_value(t, snapshot.generations, 2)
		testing.expect_value(t, snapshot.retained_bytes, 2 * bytes)
		testing.expect_value(t, credential_store_destroy(&store).kind, .Busy)
		preserved := candidate
		testing.expect_value(t, credential_store_replace(store, &candidate).kind, .Capacity)
		testing.expect_value(t, candidate, preserved)
		current, error := credential_store_acquire(store)
		testing.expect_value(t, error.kind, .None)
		testing.expect_value(t, credential_store_release(store, &current).kind, .None)
		sync.sema_post(&audit.proceed)
		thread.join(worker)
		thread.destroy(worker)
		testing.expect_value(t, work.error.kind, .None)
		snapshot, _ = credential_store_stats(store)
		testing.expect_value(t, snapshot.retained_bytes, bytes)
		testing.expect_value(t, snapshot.destroying_generations, 0)
		assert(credential_store_replace(store, &candidate).kind == .None && candidate == nil)
		assert(credential_store_destroy(&store).kind == .None)
		credential_store_test_audit_clean(t, &audit)
	}
}

Credential_Store_Test_Epoch_Work :: struct {
	counter: ^u64,
	ids:     [32]u64,
}

credential_store_test_epoch_worker :: proc(work: ^Credential_Store_Test_Epoch_Work) {
	for &id in work.ids {id, _ = credential_store_next_identity(work.counter)}
}

@(test)
store_epoch_counter_saturates_under_concurrent_allocation :: proc(t: ^testing.T) {
	counter := max(u64) - 100
	work: [4]Credential_Store_Test_Epoch_Work
	threads: [4]^thread.Thread
	for &job, index in work {
		job.counter = &counter
		threads[index] = thread.create_and_start_with_poly_data(&job, credential_store_test_epoch_worker)
		assert(threads[index] != nil)
	}
	for worker in threads {thread.join(worker); thread.destroy(worker)}
	seen: [100]bool
	count := 0
	for job in work {
		for id in job.ids {
			if id == 0 {
				continue
			}
			offset := int(id - (max(u64) - 99))
			testing.expect(t, offset >= 0 && offset < 100)
			testing.expect(t, !seen[offset])
			seen[offset] = true
			count += 1
		}
	}
	testing.expect_value(t, count, 100)
	testing.expect_value(t, counter, max(u64))
}

Credential_Store_Test_Race_Work :: struct {
	store:               ^Credential_Store,
	start, held, finish: ^sync.Sema,
	successes, failures: int,
}

credential_store_test_race_reader :: proc(work: ^Credential_Store_Test_Race_Work) {
	sync.sema_wait(work.start)
	digest: [32]u8
	hash.hash_string_to_buffer(.SHA256, "racing lease", digest[:])
	for attempt in 0 ..< 128 {
		lease, error := credential_store_acquire(work.store)
		if error.kind == .Closed {
			return
		}
		if error.kind == .Capacity {
			continue
		}
		if error.kind != .None {
			work.failures += 1
			return
		}
		der, de := credential_store_certificate_der(work.store, lease, 0)
		fingerprint, fe := credential_store_fingerprint(work.store, lease)
		if de.kind != .None || fe.kind != .None {
			work.failures += 1
		} else {
			actual: [32]u8
			hash.hash_bytes_to_buffer(.SHA256, der, actual[:])
			if actual != fingerprint {
				work.failures += 1
			}
		}
		if attempt % 16 == 0 {
			output: [512]u8
			n, se := credential_store_sign_digest_pss_sha256(work.store, lease, digest, output[:])
			if se.kind != .None || n != 256 {
				work.failures += 1
			}
		}
		time.sleep(200 * time.Microsecond)
		if credential_store_release(work.store, &lease).kind != .None {
			work.failures += 1
		}
		work.successes += 1
	}
	// Keep eight distinct pins live while close races half the final readers;
	// the other half resumes only after close has completed.
	final, error := credential_store_acquire(work.store)
	assert(error.kind == .None)
	sync.sema_post(work.held)
	sync.sema_wait(work.finish)
	der, de := credential_store_certificate_der(work.store, final, 0)
	expected, fe := credential_store_fingerprint(work.store, final)
	actual: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, der, actual[:])
	if de.kind != .None || fe.kind != .None || actual != expected {
		work.failures += 1
	}
	if credential_store_release(work.store, &final).kind != .None {
		work.failures += 1
	}
	work.successes += 1
}

@(test)
store_races_distinct_leases_rotation_and_close_with_bounded_storage :: proc(t: ^testing.T) {
	audit := Credential_Store_Test_Audit {
		backing = context.allocator,
	}
	store := credential_store_test_make_store({max_generations = 4, max_leases = 16}, credential_store_test_audit_allocator(&audit))
	first := credential_store_test_make_credential(credential_store_test_audit_allocator(&audit))
	assert(credential_store_replace(store, &first).kind == .None)
	start, held, racing_finish, closed_finish: sync.Sema
	work: [8]Credential_Store_Test_Race_Work
	threads: [8]^thread.Thread
	for &job, index in work {
		job.store = store
		job.start = &start
		job.held = &held
		job.finish = &racing_finish if index % 2 == 0 else &closed_finish
		threads[index] = thread.create_and_start_with_poly_data(&job, credential_store_test_race_reader)
		assert(threads[index] != nil)
	}
	sync.sema_post(&start, len(work))
	accepted := 0
	for _ in 0 ..< 16 {
		candidate := credential_store_test_make_credential(credential_store_test_audit_allocator(&audit))
		error := credential_store_replace(store, &candidate)
		testing.expect(t, error.kind == .None || error.kind == .Capacity)
		if error.kind == .None {
			accepted += 1
		}
		credential_destroy(&candidate)
		snapshot, _ := credential_store_stats(store)
		testing.expect(
			t,
			snapshot.generations <= 4 &&
			snapshot.active_leases <= 16 &&
			snapshot.retained_bytes <= snapshot.config.max_retained_bytes,
		)
	}
	for _ in 0 ..< len(work) {assert(sync.sema_wait_with_timeout(&held, 5 * time.Second))}
	pinned, _ := credential_store_stats(store)
	testing.expect_value(t, pinned.active_leases, len(work))
	sync.sema_post(&racing_finish, len(work) / 2)
	assert(credential_store_close(store).kind == .None)
	sync.sema_post(&closed_finish, len(work) / 2)
	for worker in threads {thread.join(worker); thread.destroy(worker)}
	total := 0
	for job in work {testing.expect_value(t, job.failures, 0); total += job.successes}
	testing.expect(t, total > 0 && accepted > 0)
	snapshot, _ := credential_store_stats(store)
	testing.expect(
		t,
		snapshot.closed && snapshot.generations == 0 && snapshot.active_leases == 0 && snapshot.retained_bytes == 0,
	)
	assert(credential_store_destroy(&store).kind == .None)
	credential_store_test_audit_clean(t, &audit)
	fmt.printfln("STORE race rotations=%d lease_cycles=%d zero_retained_bytes=true", accepted, total)
}

@(test)
store_typed_algorithms_survive_cross_algorithm_rotation_and_close :: proc(t: ^testing.T) {
	store := credential_store_test_make_store()
	defer credential_store_destroy(&store)
	ec, e := credential_create(
		#load("../../tests/testdata/credentials/p256-valid.pem"),
		#load("../../tests/testdata/credentials/p256.pem"),
		{},
		context.allocator,
	); assert(e == .None)
	assert(credential_store_replace(store, &ec).kind == .None && ec == nil)
	old, ae := credential_store_acquire(store)
	assert(ae.kind == .None)
	scheme, se := credential_store_signature_scheme(store, old)
	testing.expect_value(t, se.kind, .None)
	testing.expect_value(t, scheme, .ECDSA_SECP256R1_SHA256)
	before, _ := credential_store_fingerprint(store, old)
	rsa := credential_store_test_make_credential()
	assert(credential_store_replace(store, &rsa).kind == .None)
	newer, ne := credential_store_acquire(store)
	assert(ne.kind == .None)
	rs, re := credential_store_signature_scheme(store, newer)
	testing.expect_value(t, re.kind, .None)
	testing.expect_value(t, rs, .RSA_PSS_RSAE_SHA256)
	assert(credential_store_close(store).kind == .None)
	out: [512]u8
	for lease in ([]Credential_Lease{old, newer}) {
		sc, ce := credential_store_signature_scheme(store, lease)
		testing.expect_value(t, ce.kind, .None)
		n, sign_error := credential_store_sign_sha256(store, lease, sc, []u8{1, 2, 3}, out[:])
		testing.expect_value(t, sign_error.kind, .None)
		testing.expect(t, n > 0)
	}
	after, _ := credential_store_fingerprint(store, old)
	testing.expect_value(t, before, after)
	_, wrong := credential_store_sign_sha256(store, old, .RSA_PSS_RSAE_SHA256, []u8{1}, out[:])
	testing.expect_value(t, wrong.credential, .Unsupported_Signature_Scheme)
	stale := old
	assert(credential_store_release(store, &old).kind == .None)
	assert(credential_store_release(store, &newer).kind == .None)
	_, stale_error := credential_store_signature_scheme(store, stale)
	testing.expect(t, stale_error.kind != .None)
	for &b in out {b = 0xa5}
	_, stale_sign := credential_store_sign_sha256(store, stale, .ECDSA_SECP256R1_SHA256, []u8{1}, out[:])
	testing.expect(t, stale_sign.kind != .None)
	for b in out {testing.expect_value(t, b, u8(0xa5))}
	stats, _ := credential_store_stats(store)
	testing.expect_value(t, stats.generations, 0)
	testing.expect_value(t, stats.active_leases, 0)
}

@(test)
store_pss_parameters_follow_pinned_generation_without_borrows :: proc(t: ^testing.T) {
	store := credential_store_test_make_store()
	defer credential_store_destroy(&store)
	pss, e := credential_create(
		#load("../../tests/testdata/credentials/pss-rsa-chain.pem"),
		credential_store_test_fixture_key,
		{},
		context.allocator,
	); assert(e == .None)
	assert(credential_store_replace(store, &pss).kind == .None)
	lease, le := credential_store_acquire(store)
	assert(le.kind == .None)
	metadata, me := credential_store_certificate_pss_parameters(store, lease, 0)
	testing.expect_value(t, me.kind, .None)
	testing.expect_value(t, metadata, Credential_Certificate_PSS_Parameters{.SHA256, .SHA256, 32})
	next := credential_store_test_make_credential()
	assert(credential_store_replace(store, &next).kind == .None)
	newer, ne := credential_store_acquire(store)
	assert(ne.kind == .None)
	_, not_pss := credential_store_certificate_pss_parameters(store, newer, 0)
	testing.expect_value(t, not_pss.credential, .Unsupported_Signature_Scheme)
	assert(credential_store_close(store).kind == .None)
	again, ae := credential_store_certificate_pss_parameters(store, lease, 0)
	testing.expect_value(t, ae.kind, .None)
	testing.expect_value(t, again, metadata)
	_, invalid := credential_store_certificate_pss_parameters(store, lease, 2)
	testing.expect_value(t, invalid.credential, .Invalid_Index)
	stale := lease
	assert(credential_store_release(store, &lease).kind == .None)
	assert(credential_store_release(store, &newer).kind == .None)
	_, gone := credential_store_certificate_pss_parameters(store, stale, 0)
	testing.expect(t, gone.kind != .None)
	stats, _ := credential_store_stats(store)
	testing.expect_value(t, stats.active_leases, 0)
	testing.expect_value(t, stats.generations, 0)
}
