package tls

import "base:intrinsics"
import "core:bytes"
import "core:crypto/hash"
import "core:encoding/pem"
import "core:fmt"
import "core:mem"
import "core:sync"
import "core:crypto/x509"
import "core:testing"
import "core:thread"
import "core:time"

certificate_test_fixture_key :: #load("../../tests/testdata/credentials/rsa2048.pem")
certificate_test_fixture_cert :: #load("../../tests/testdata/credentials/rsa2048-valid.pem")

// The generation operations through a lease, as a handshake reaches them:
// certificate_borrow, then the generation's own procedure.
certificate_test_certificate_count :: proc(store: ^Certificate, lease: Certificate_Lease) -> (int, Error) {
	credential, error := certificate_borrow(store, lease)
	if error != nil {
		return 0, error
	}
	return credential_certificate_count(credential), nil
}

certificate_test_certificate_der :: proc(store: ^Certificate, lease: Certificate_Lease, index: int) -> ([]u8, Error) {
	credential, error := certificate_borrow(store, lease)
	if error != nil {
		return nil, error
	}
	return credential_certificate_der(credential, index)
}

certificate_test_certificate_pss_parameters :: proc(
	store: ^Certificate,
	lease: Certificate_Lease,
	index: int,
) -> (
	Credential_Certificate_PSS_Parameters,
	Error,
) {
	credential, error := certificate_borrow(store, lease)
	if error != nil {
		return {}, error
	}
	return credential_certificate_pss_parameters(credential, index)
}

certificate_test_check_server_leaf :: proc(store: ^Certificate, lease: Certificate_Lease, now: time.Time) -> Error {
	credential, error := certificate_borrow(store, lease)
	if error != nil {
		return error
	}
	return credential_check_server_leaf(credential, now)
}

certificate_test_fingerprint :: proc(store: ^Certificate, lease: Certificate_Lease) -> ([32]u8, Error) {
	credential, error := certificate_borrow(store, lease)
	if error != nil {
		return {}, error
	}
	return credential_fingerprint(credential)
}

certificate_test_sign_digest_pss_sha256 :: proc(store: ^Certificate, lease: Certificate_Lease, digest: [32]u8, out: []u8) -> (int, Error) {
	credential, error := certificate_borrow(store, lease)
	if error != nil {
		return 0, error
	}
	return credential_sign_digest_pss_sha256(credential, digest, out)
}

certificate_test_sign_sha256 :: proc(
	store: ^Certificate,
	lease: Certificate_Lease,
	scheme: Credential_Signature_Scheme,
	message, out: []u8,
) -> (
	int,
	Error,
) {
	credential, error := certificate_borrow(store, lease)
	if error != nil {
		return 0, error
	}
	return credential_sign_sha256(credential, scheme, message, out)
}

certificate_test_signature_scheme :: proc(store: ^Certificate, lease: Certificate_Lease) -> (Credential_Signature_Scheme, Error) {
	credential, error := certificate_borrow(store, lease)
	if error != nil {
		return .None, error
	}
	return credential_signature_scheme(credential), nil
}

certificate_test_make_credential :: proc(allocator := context.allocator) -> ^Credential {
	credential, error := credential_create(certificate_test_fixture_cert, certificate_test_fixture_key, {}, allocator)
	assert(error == nil)
	return credential
}

certificate_test_make_store :: proc(config: Certificate_Config = {}, allocator := context.allocator) -> ^Certificate {
	store, error := certificate_create(config, allocator)
	assert(error == nil)
	return store
}

@(test)
store_rotation_keeps_lease_borrows_and_signatures_until_release :: proc(t: ^testing.T) {
	store := certificate_test_make_store()
	defer certificate_destroy(store)
	first := certificate_test_make_credential()
	assert(certificate_publish(store, &first) == nil && first == nil)
	old, e := certificate_acquire(store)
	assert(e == nil)
	der, de := certificate_test_certificate_der(store, old, 0)
	assert(de == nil)
	before, fe := certificate_test_fingerprint(store, old)
	assert(fe == nil)
	second, second_error := credential_create(
		#load("../../tests/testdata/credentials/rsa4096-valid.pem"),
		#load("../../tests/testdata/credentials/rsa4096.pem"),
		{},
		context.allocator,
	)
	assert(second_error == nil)
	assert(certificate_publish(store, &second) == nil && second == nil)
	snapshot, _ := certificate_stats(store)
	testing.expect_value(t, snapshot.generations, 2)
	testing.expect_value(t, snapshot.retired_generations, 1)
	testing.expect_value(t, snapshot.active_leases, 1)
	digest: [32]u8
	hash.hash_string_to_buffer(.SHA256, "leased credential", digest[:])
	output: [512]u8
	n, se := certificate_test_sign_digest_pss_sha256(store, old, digest, output[:])
	testing.expect(t, se == nil && n == 256)
	after: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, der, after[:])
	testing.expect_value(t, before, after)
	testing.expect_value(t, certificate_test_check_server_leaf(store, old, time.from_nanoseconds(1790000000 * 1000000000)), nil)
	newer, ne := certificate_acquire(store)
	assert(ne == nil)
	testing.expect(t, newer._generation != old._generation)
	newer_n, newer_sign := certificate_test_sign_digest_pss_sha256(store, newer, digest, output[:])
	testing.expect(t, newer_sign == nil && newer_n == 512)
	_, bad_index := certificate_test_certificate_der(store, old, 1)
	testing.expect(t, bad_index == Certificate_Error.Invalid_Index)
	_, too_small := certificate_test_sign_digest_pss_sha256(store, old, digest, output[:1])
	testing.expect(t, too_small == Certificate_Error.Output_Too_Small)
	early := certificate_test_check_server_leaf(store, old, time.from_nanoseconds(min(i64)))
	testing.expect(t, early == x509.Error.Not_Yet_Valid)
	testing.expect_value(t, certificate_destroy(store), .Busy)
	still_open, _ := certificate_stats(store)
	testing.expect(t, !still_open.closed)
	assert(certificate_release(store, &old) == nil)
	snapshot, _ = certificate_stats(store)
	testing.expect_value(t, snapshot.generations, 1)
	testing.expect_value(t, certificate_close(store), nil)
	_, closed := certificate_acquire(store)
	testing.expect_value(t, closed, Certificate_Error.Certificate_Closed)
	count, count_error := certificate_test_certificate_count(store, newer)
	testing.expect(t, count_error == nil && count == 1)
	testing.expect_value(t, certificate_release(store, &newer), nil)
	testing.expect_value(t, certificate_release(store, &newer), nil)
	snapshot, _ = certificate_stats(store)
	testing.expect(t, snapshot.closed && snapshot.generations == 0 && snapshot.retained_bytes == 0)
	testing.expect_value(t, certificate_destroy(store), nil)
	// Destroy takes the handle, not the variable: a nil one is no error.
	store = nil
	testing.expect_value(t, certificate_destroy(store), nil)
}

@(test)
store_capacity_and_foreign_stale_handles_preserve_owners :: proc(t: ^testing.T) {
	store := certificate_test_make_store({max_generations = 2, max_leases = 1})
	defer certificate_destroy(store)
	other := certificate_test_make_store()
	defer certificate_destroy(other)
	first := certificate_test_make_credential()
	assert(certificate_publish(store, &first) == nil)
	old, _ := certificate_acquire(store)
	stale := old
	_, full := certificate_acquire(store)
	testing.expect_value(t, full, .Too_Many_Generations)
	testing.expect_value(t, certificate_release(other, &old), .Invalid_Lease)
	testing.expect_value(t, old, stale)
	candidate := certificate_test_make_credential()
	assert(certificate_publish(store, &candidate) == nil)
	blocked := certificate_test_make_credential()
	defer credential_destroy(&blocked)
	original := blocked
	before, _ := certificate_stats(store)
	testing.expect_value(t, certificate_publish(store, &blocked), .Too_Many_Generations)
	testing.expect_value(t, blocked, original)
	after, _ := certificate_stats(store)
	testing.expect_value(t, before, after)
	assert(certificate_release(store, &old) == nil)
	current, _ := certificate_acquire(store)
	testing.expect_value(t, current._slot, stale._slot)
	testing.expect(t, current._id != stale._id)
	testing.expect_value(t, certificate_release(store, &stale), .Invalid_Lease)
	forged := current
	forged._generation += 1
	_, wrong := certificate_test_certificate_der(store, forged, 0)
	testing.expect_value(t, wrong, .Invalid_Lease)
	assert(certificate_release(store, &current) == nil)
	// A zero-lease generation also requires overlap headroom until destruction.
	one := certificate_test_make_store({max_generations = 1})
	defer certificate_destroy(one)
	first = certificate_test_make_credential()
	assert(certificate_publish(one, &first) == nil)
	testing.expect_value(t, certificate_publish(one, &blocked), .Too_Many_Generations)
	testing.expect_value(t, blocked, original)
	tiny := certificate_test_make_store({max_retained_bytes = 1})
	defer certificate_destroy(tiny)
	testing.expect_value(t, certificate_publish(tiny, &blocked), .Too_Many_Generations)
	testing.expect_value(t, blocked, original)
	assert(certificate_close(store) == nil)
	testing.expect_value(t, certificate_publish(store, &blocked), Certificate_Error.Certificate_Closed)
	testing.expect_value(t, blocked, original)
}

@(test)
store_identity_exhaustion_does_not_wrap_into_live_aliases :: proc(t: ^testing.T) {
	isolated := max(u64) - 1
	final, ok := certificate_next_identity(&isolated)
	testing.expect(t, ok && final == max(u64))
	exhausted, no := certificate_next_identity(&isolated)
	testing.expect(t, !no && exhausted == 0 && isolated == max(u64))
	store := certificate_test_make_store()
	defer certificate_destroy(store)
	owner := cast(^Certificate_Owner)store
	owner.next_generation = max(u64) - 1
	first := certificate_test_make_credential()
	assert(certificate_publish(store, &first) == nil)
	owner.next_lease = max(u64) - 1
	lease, e := certificate_acquire(store)
	assert(e == nil)
	testing.expect_value(t, lease._id, max(u64))
	assert(certificate_release(store, &lease) == nil)
	_, le := certificate_acquire(store)
	testing.expect_value(t, le, .Identity_Exhausted)
	candidate := certificate_test_make_credential()
	defer credential_destroy(&candidate)
	before, _ := certificate_stats(store)
	testing.expect_value(t, certificate_publish(store, &candidate), .Identity_Exhausted)
	after, _ := certificate_stats(store)
	testing.expect_value(t, before, after)
	testing.expect(t, candidate != nil)
}

Certificate_Test_Audit_Mode :: enum {
	Normal,
	OOM,
	Nil_Success,
	Undergrant,
	Overgrant,
	Error_Grant,
}

Certificate_Test_Grant :: struct {
	pointer:         rawptr,
	size, alignment: int,
	freeing:         bool,
}

Certificate_Test_Audit :: struct {
	mutex:                                                                             sync.Mutex,
	backing:                                                                           mem.Allocator,
	grants:                                                                            [256]Certificate_Test_Grant,
	mode:                                                                              Certificate_Test_Audit_Mode,
	fail_at, calls, live, peak, dirty_frees, bad_frees, lock_violations, observations: int,
	store_ref:                                                                         ^^Certificate,
	block_next_free, blocked:                                                          bool,
	entered, proceed:                                                                  sync.Sema,
}

certificate_test_audit_proc :: proc(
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
	a := cast(^Certificate_Test_Audit)data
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
		store: ^Certificate
		if watching {
			store = a.store_ref^
		}
		block := a.block_next_free && !a.blocked
		if block {
			a.blocked = true
		}
		sync.mutex_unlock(&a.mutex)
		if watching {
			owner := cast(^Certificate_Owner)store
			if sync.mutex_try_lock(&owner.mutex) {
				sync.mutex_unlock(&owner.mutex)
				snapshot, error := certificate_stats(store)
				assert(error == nil && snapshot.destroying_generations > 0)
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

certificate_test_audit_allocator :: proc(a: ^Certificate_Test_Audit) -> mem.Allocator {return {certificate_test_audit_proc, a}}

certificate_test_audit_clean :: proc(t: ^testing.T, a: ^Certificate_Test_Audit) {
	testing.expect_value(t, a.live, 0)
	testing.expect_value(t, a.dirty_frees, 0)
	testing.expect_value(t, a.bad_frees, 0)
	testing.expect_value(t, a.lock_violations, 0)
}

@(test)
store_metadata_allocation_failures_clean_every_grant :: proc(t: ^testing.T) {
	for mode in Certificate_Test_Audit_Mode {
		if mode == .Normal {
			continue
		}
		for position in 1 ..= 3 {
			audit := Certificate_Test_Audit {
				backing = context.allocator,
				mode    = mode,
				fail_at = position,
			}
			store, error := certificate_create({}, certificate_test_audit_allocator(&audit))
			_, from_allocator := error.(mem.Allocator_Error)
			testing.expect(t, store == nil && from_allocator)
			certificate_test_audit_clean(t, &audit)
		}
	}
	audit := Certificate_Test_Audit {
		backing = context.allocator,
	}
	store := certificate_test_make_store({}, certificate_test_audit_allocator(&audit))
	snapshot, _ := certificate_stats(store)
	testing.expect_value(t, snapshot.metadata_bytes, audit.live)
	_, empty := certificate_acquire(store)
	testing.expect_value(t, empty, Certificate_Error.No_Certificates)
	credential := certificate_test_make_credential()
	assert(certificate_publish(store, &credential) == nil)
	allocations := audit.calls
	for _ in 0 ..< 256 {
		lease, error := certificate_acquire(store)
		assert(error == nil)
		assert(certificate_release(store, &lease) == nil)
	}
	testing.expect_value(t, audit.calls, allocations)
	fmt.printfln(
		"STORE owner_bytes=%d generation_bytes=%d lease_record_bytes=%d lease_bytes=%d metadata_bytes=%d",
		size_of(Certificate_Owner),
		size_of(Certificate_Generation),
		size_of(Certificate_Lease_Record),
		size_of(Certificate_Lease),
		snapshot.metadata_bytes,
	)
	assert(certificate_destroy(store) == nil)
	certificate_test_audit_clean(t, &audit)
	for config in ([]Certificate_Config {
			{max_generations = -1},
			{max_leases = -1},
			{max_retained_bytes = -1},
			{max_generations = max(int)},
			{max_leases = max(int)},
		}) {
		invalid, error := certificate_create(config, context.allocator)
		testing.expect(t, invalid == nil && error == General_Error.Invalid_Config)
	}
}

@(test)
store_retirement_callbacks_run_unlocked_and_erase_owned_storage :: proc(t: ^testing.T) {
	audit := Certificate_Test_Audit {
		backing = context.allocator,
	}
	store := certificate_test_make_store()
	first := certificate_test_make_credential(certificate_test_audit_allocator(&audit))
	assert(certificate_publish(store, &first) == nil)
	lease, _ := certificate_acquire(store)
	second := certificate_test_make_credential(certificate_test_audit_allocator(&audit))
	audit.store_ref = &store
	assert(certificate_publish(store, &second) == nil)
	testing.expect_value(t, audit.observations, 0)
	assert(certificate_release(store, &lease) == nil)
	testing.expect(t, audit.observations > 0)
	assert(certificate_destroy(store) == nil)
	certificate_test_audit_clean(t, &audit)
}

@(test)
store_destroying_generation_stays_charged_until_free_completes :: proc(t: ^testing.T) {
	for maximum in ([?]int{2, 3}) {
		audit := Certificate_Test_Audit {
			backing = context.allocator,
		}
		first := certificate_test_make_credential(certificate_test_audit_allocator(&audit))
		bytes := credential_storage_usage(first).retained_bytes
		second := certificate_test_make_credential(certificate_test_audit_allocator(&audit))
		candidate := certificate_test_make_credential()
		defer credential_destroy(&candidate)
		store := certificate_test_make_store({max_generations = maximum, max_retained_bytes = 2 * bytes})
		audit.store_ref = &store
		assert(certificate_publish(store, &first) == nil)
		lease, _ := certificate_acquire(store)
		assert(certificate_publish(store, &second) == nil)
		audit.block_next_free = true
		work := struct {
			store: ^Certificate,
			lease: Certificate_Lease,
			error: Error,
		}{store, lease, {}}
		lease = {}
		worker := thread.create_and_start_with_poly_data(&work, proc(w: ^struct {
				store: ^Certificate,
				lease: Certificate_Lease,
				error: Error,
			}) {w.error = certificate_release(w.store, &w.lease)})
		assert(worker != nil)
		assert(sync.sema_wait_with_timeout(&audit.entered, 5 * time.Second))
		snapshot, _ := certificate_stats(store)
		testing.expect_value(t, snapshot.destroying_generations, 1)
		testing.expect_value(t, snapshot.generations, 2)
		testing.expect_value(t, snapshot.retained_bytes, 2 * bytes)
		testing.expect_value(t, certificate_destroy(store), .Busy)
		preserved := candidate
		testing.expect_value(t, certificate_publish(store, &candidate), .Too_Many_Generations)
		testing.expect_value(t, candidate, preserved)
		current, error := certificate_acquire(store)
		testing.expect_value(t, error, nil)
		testing.expect_value(t, certificate_release(store, &current), nil)
		sync.sema_post(&audit.proceed)
		thread.join(worker)
		thread.destroy(worker)
		testing.expect_value(t, work.error, nil)
		snapshot, _ = certificate_stats(store)
		testing.expect_value(t, snapshot.retained_bytes, bytes)
		testing.expect_value(t, snapshot.destroying_generations, 0)
		assert(certificate_publish(store, &candidate) == nil && candidate == nil)
		assert(certificate_destroy(store) == nil)
		certificate_test_audit_clean(t, &audit)
	}
}

Certificate_Test_Epoch_Work :: struct {
	counter: ^u64,
	ids:     [32]u64,
}

certificate_test_epoch_worker :: proc(work: ^Certificate_Test_Epoch_Work) {
	for &id in work.ids {id, _ = certificate_next_identity(work.counter)}
}

@(test)
store_epoch_counter_saturates_under_concurrent_allocation :: proc(t: ^testing.T) {
	counter := max(u64) - 100
	work: [4]Certificate_Test_Epoch_Work
	threads: [4]^thread.Thread
	for &job, index in work {
		job.counter = &counter
		threads[index] = thread.create_and_start_with_poly_data(&job, certificate_test_epoch_worker)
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

Certificate_Test_Race_Work :: struct {
	store:               ^Certificate,
	start, held, finish: ^sync.Sema,
	successes, failures: int,
}

certificate_test_race_reader :: proc(work: ^Certificate_Test_Race_Work) {
	sync.sema_wait(work.start)
	digest: [32]u8
	hash.hash_string_to_buffer(.SHA256, "racing lease", digest[:])
	for attempt in 0 ..< 128 {
		lease, error := certificate_acquire(work.store)
		if error == Certificate_Error.Certificate_Closed {
			return
		}
		if error == .Too_Many_Generations {
			continue
		}
		if error != nil {
			work.failures += 1
			return
		}
		der, de := certificate_test_certificate_der(work.store, lease, 0)
		fingerprint, fe := certificate_test_fingerprint(work.store, lease)
		if de != nil || fe != nil {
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
			n, se := certificate_test_sign_digest_pss_sha256(work.store, lease, digest, output[:])
			if se != nil || n != 256 {
				work.failures += 1
			}
		}
		time.sleep(200 * time.Microsecond)
		if certificate_release(work.store, &lease) != nil {
			work.failures += 1
		}
		work.successes += 1
	}
	// Keep eight distinct pins live while close races half the final readers;
	// the other half resumes only after close has completed.
	final, error := certificate_acquire(work.store)
	assert(error == nil)
	sync.sema_post(work.held)
	sync.sema_wait(work.finish)
	der, de := certificate_test_certificate_der(work.store, final, 0)
	expected, fe := certificate_test_fingerprint(work.store, final)
	actual: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, der, actual[:])
	if de != nil || fe != nil || actual != expected {
		work.failures += 1
	}
	if certificate_release(work.store, &final) != nil {
		work.failures += 1
	}
	work.successes += 1
}

@(test)
store_races_distinct_leases_rotation_and_close_with_bounded_storage :: proc(t: ^testing.T) {
	audit := Certificate_Test_Audit {
		backing = context.allocator,
	}
	store := certificate_test_make_store({max_generations = 4, max_leases = 16}, certificate_test_audit_allocator(&audit))
	first := certificate_test_make_credential(certificate_test_audit_allocator(&audit))
	assert(certificate_publish(store, &first) == nil)
	start, held, racing_finish, closed_finish: sync.Sema
	work: [8]Certificate_Test_Race_Work
	threads: [8]^thread.Thread
	for &job, index in work {
		job.store = store
		job.start = &start
		job.held = &held
		job.finish = &racing_finish if index % 2 == 0 else &closed_finish
		threads[index] = thread.create_and_start_with_poly_data(&job, certificate_test_race_reader)
		assert(threads[index] != nil)
	}
	sync.sema_post(&start, len(work))
	accepted := 0
	for _ in 0 ..< 16 {
		candidate := certificate_test_make_credential(certificate_test_audit_allocator(&audit))
		error := certificate_publish(store, &candidate)
		testing.expect(t, error == nil || error == .Too_Many_Generations)
		if error == nil {
			accepted += 1
		}
		credential_destroy(&candidate)
		snapshot, _ := certificate_stats(store)
		testing.expect(
			t,
			snapshot.generations <= 4 &&
			snapshot.active_leases <= 16 &&
			snapshot.retained_bytes <= (cast(^Certificate_Owner)store).config.max_retained_bytes,
		)
	}
	for _ in 0 ..< len(work) {assert(sync.sema_wait_with_timeout(&held, 5 * time.Second))}
	pinned, _ := certificate_stats(store)
	testing.expect_value(t, pinned.active_leases, len(work))
	sync.sema_post(&racing_finish, len(work) / 2)
	assert(certificate_close(store) == nil)
	sync.sema_post(&closed_finish, len(work) / 2)
	for worker in threads {thread.join(worker); thread.destroy(worker)}
	total := 0
	for job in work {testing.expect_value(t, job.failures, 0); total += job.successes}
	testing.expect(t, total > 0 && accepted > 0)
	snapshot, _ := certificate_stats(store)
	testing.expect(
		t,
		snapshot.closed && snapshot.generations == 0 && snapshot.active_leases == 0 && snapshot.retained_bytes == 0,
	)
	assert(certificate_destroy(store) == nil)
	certificate_test_audit_clean(t, &audit)
	fmt.printfln("STORE race rotations=%d lease_cycles=%d zero_retained_bytes=true", accepted, total)
}

@(test)
store_typed_algorithms_survive_cross_algorithm_rotation_and_close :: proc(t: ^testing.T) {
	store := certificate_test_make_store()
	defer certificate_destroy(store)
	ec, e := credential_create(
		#load("../../tests/testdata/credentials/p256-valid.pem"),
		#load("../../tests/testdata/credentials/p256.pem"),
		{},
		context.allocator,
	); assert(e == nil)
	assert(certificate_publish(store, &ec) == nil && ec == nil)
	old, ae := certificate_acquire(store)
	assert(ae == nil)
	scheme, se := certificate_test_signature_scheme(store, old)
	testing.expect_value(t, se, nil)
	testing.expect_value(t, scheme, .ECDSA_SECP256R1_SHA256)
	before, _ := certificate_test_fingerprint(store, old)
	rsa := certificate_test_make_credential()
	assert(certificate_publish(store, &rsa) == nil)
	newer, ne := certificate_acquire(store)
	assert(ne == nil)
	rs, re := certificate_test_signature_scheme(store, newer)
	testing.expect_value(t, re, nil)
	testing.expect_value(t, rs, .RSA_PSS_RSAE_SHA256)
	assert(certificate_close(store) == nil)
	out: [512]u8
	for lease in ([]Certificate_Lease{old, newer}) {
		sc, ce := certificate_test_signature_scheme(store, lease)
		testing.expect_value(t, ce, nil)
		n, sign_error := certificate_test_sign_sha256(store, lease, sc, []u8{1, 2, 3}, out[:])
		testing.expect_value(t, sign_error, nil)
		testing.expect(t, n > 0)
	}
	after, _ := certificate_test_fingerprint(store, old)
	testing.expect_value(t, before, after)
	_, wrong := certificate_test_sign_sha256(store, old, .RSA_PSS_RSAE_SHA256, []u8{1}, out[:])
	testing.expect_value(t, wrong, Certificate_Error.Unsupported_Signing_Scheme)
	stale := old
	assert(certificate_release(store, &old) == nil)
	assert(certificate_release(store, &newer) == nil)
	_, stale_error := certificate_test_signature_scheme(store, stale)
	testing.expect(t, stale_error != nil)
	for &b in out {b = 0xa5}
	_, stale_sign := certificate_test_sign_sha256(store, stale, .ECDSA_SECP256R1_SHA256, []u8{1}, out[:])
	testing.expect(t, stale_sign != nil)
	for b in out {testing.expect_value(t, b, u8(0xa5))}
	stats, _ := certificate_stats(store)
	testing.expect_value(t, stats.generations, 0)
	testing.expect_value(t, stats.active_leases, 0)
}

@(test)
store_pss_parameters_follow_pinned_generation_without_borrows :: proc(t: ^testing.T) {
	store := certificate_test_make_store()
	defer certificate_destroy(store)
	pss, e := credential_create(
		#load("../../tests/testdata/credentials/pss-rsa-chain.pem"),
		certificate_test_fixture_key,
		{},
		context.allocator,
	); assert(e == nil)
	assert(certificate_publish(store, &pss) == nil)
	lease, le := certificate_acquire(store)
	assert(le == nil)
	metadata, me := certificate_test_certificate_pss_parameters(store, lease, 0)
	testing.expect_value(t, me, nil)
	testing.expect_value(t, metadata, Credential_Certificate_PSS_Parameters{.SHA256, .SHA256, 32})
	next := certificate_test_make_credential()
	assert(certificate_publish(store, &next) == nil)
	newer, ne := certificate_acquire(store)
	assert(ne == nil)
	_, not_pss := certificate_test_certificate_pss_parameters(store, newer, 0)
	testing.expect_value(t, not_pss, Certificate_Error.Unsupported_Signing_Scheme)
	assert(certificate_close(store) == nil)
	again, ae := certificate_test_certificate_pss_parameters(store, lease, 0)
	testing.expect_value(t, ae, nil)
	testing.expect_value(t, again, metadata)
	_, invalid := certificate_test_certificate_pss_parameters(store, lease, 2)
	testing.expect_value(t, invalid, Certificate_Error.Invalid_Index)
	stale := lease
	assert(certificate_release(store, &lease) == nil)
	assert(certificate_release(store, &newer) == nil)
	_, gone := certificate_test_certificate_pss_parameters(store, stale, 0)
	testing.expect(t, gone != nil)
	stats, _ := certificate_stats(store)
	testing.expect_value(t, stats.active_leases, 0)
	testing.expect_value(t, stats.generations, 0)
}

@(test)
retained_lease_preserves_exact_generation_after_rotation :: proc(t: ^testing.T) {
	owner := certificate_test_make_store({max_generations = 2, max_leases = 3})
	defer certificate_destroy(owner)
	credential := certificate_test_make_credential()
	assert(certificate_publish(owner, &credential) == nil)
	original, e := certificate_acquire(owner)
	assert(e == nil)
	generation, ge := certificate_lease_generation(owner, original)
	assert(ge == nil)
	clone, ce := certificate_lease_retain(owner, original)
	assert(ce == nil)
	testing.expect(t, clone != original)
	credential = certificate_test_make_credential()
	assert(certificate_publish(owner, &credential) == nil)
	current, _ := certificate_stats(owner)
	testing.expect(t, current.current_generation != generation)
	retired_clone, re := certificate_lease_retain(owner, original)
	assert(re == nil)
	retired_generation, rge := certificate_lease_generation(owner, retired_clone)
	testing.expect(t, rge == nil && retired_generation == generation)
	actual, ae := certificate_lease_generation(owner, clone)
	testing.expect(t, ae == nil && actual == generation)
	assert(certificate_release(owner, &original) == nil)
	actual, ae = certificate_lease_generation(owner, clone)
	testing.expect(t, ae == nil && actual == generation)
	latest, le := certificate_acquire(owner)
	assert(le == nil)
	latest_generation, lge := certificate_lease_generation(owner, latest)
	testing.expect(t, lge == nil && latest_generation == current.current_generation)
	assert(certificate_release(owner, &clone) == nil)
	assert(certificate_release(owner, &retired_clone) == nil)
	assert(certificate_release(owner, &latest) == nil)
	final, _ := certificate_stats(owner)
	testing.expect_value(t, final.active_leases, 0)
	testing.expect_value(t, final.retired_generations, 0)
}

@(test)
lease_retain_rejects_capacity_stale_foreign_and_closed_without_consuming_source :: proc(t: ^testing.T) {
	owner := certificate_test_make_store({max_leases = 1})
	defer certificate_destroy(owner)
	other := certificate_test_make_store()
	defer certificate_destroy(other)
	credential := certificate_test_make_credential()
	assert(certificate_publish(owner, &credential) == nil)
	original, e := certificate_acquire(owner)
	assert(e == nil)
	_, capacity := certificate_lease_retain(owner, original)
	testing.expect_value(t, capacity, Certificate_Error.Too_Many_Generations)
	_, foreign_error := certificate_lease_generation(other, original)
	testing.expect_value(t, foreign_error, Certificate_Error.Invalid_Lease)
	testing.expect_value(t, certificate_close(owner), Certificate_Error.None)
	_, closed := certificate_lease_retain(owner, original)
	testing.expect_value(t, closed, Certificate_Error.Certificate_Closed)
	_, valid := certificate_lease_generation(owner, original)
	testing.expect_value(t, valid, Certificate_Error.None)
	stale := original
	testing.expect_value(t, certificate_release(owner, &original), Certificate_Error.None)
	_, invalid := certificate_lease_generation(owner, stale)
	testing.expect_value(t, invalid, Certificate_Error.Invalid_Lease)
}

@(test)
lease_procedures_reject_a_nil_store :: proc(t: ^testing.T) {
	generation, generation_error := certificate_lease_generation(nil, {})
	testing.expect_value(t, generation, 0)
	testing.expect_value(t, generation_error, Certificate_Error.Invalid_Handle)
	lease, retain_error := certificate_lease_retain(nil, {})
	testing.expect_value(t, lease, Certificate_Lease{})
	testing.expect_value(t, retain_error, Certificate_Error.Invalid_Handle)
}

// The public handle: load, read, replace, close and destroy.
@(test)
certificate_public_operations_read_the_current_generation :: proc(t: ^testing.T) {
	audit := Certificate_Test_Audit {
		backing = context.allocator,
	}
	cert, error := certificate_from_pem(
		certificate_test_fixture_cert,
		certificate_test_fixture_key,
		certificate_test_audit_allocator(&audit),
	)
	testing.expect_value(t, error, nil)
	count, ce := certificate_count(cert)
	testing.expect(t, ce == nil && count == 1)
	der, de := certificate_der(cert, 0)
	testing.expect_value(t, de, nil)
	defer delete(der)
	expected: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, der, expected[:])
	fingerprint, fe := certificate_fingerprint(cert)
	testing.expect(t, fe == nil && fingerprint == expected)
	_, index_error := certificate_der(cert, 1)
	testing.expect_value(t, index_error, Certificate_Error.Invalid_Index)

	// A chain or key that cannot be used leaves the certificate as it was.
	testing.expect_value(t, certificate_replace(cert, certificate_test_fixture_cert, []u8{'x'}), Certificate_Error.No_Key_PEM)
	testing.expect_value(
		t,
		certificate_replace(
			cert,
			#load("../../tests/testdata/credentials/rsa4096-valid.pem"),
			certificate_test_fixture_key,
		),
		Certificate_Error.Key_Mismatch,
	)
	unchanged, _ := certificate_fingerprint(cert)
	testing.expect_value(t, unchanged, expected)

	testing.expect_value(
		t,
		certificate_replace(
			cert,
			#load("../../tests/testdata/credentials/rsa4096-valid.pem"),
			#load("../../tests/testdata/credentials/rsa4096.pem"),
		),
		nil,
	)
	replaced, _ := certificate_fingerprint(cert)
	testing.expect(t, replaced != expected)
	// The DER copied before the replacement is the caller's own.
	again: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, der, again[:])
	testing.expect_value(t, again, expected)
	stats, _ := certificate_stats(cert)
	testing.expect_value(t, stats.generations, 1)
	testing.expect_value(t, stats.current_generation, 2)

	testing.expect_value(t, certificate_close(cert), nil)
	_, closed := certificate_fingerprint(cert)
	testing.expect_value(t, closed, Certificate_Error.Certificate_Closed)
	testing.expect_value(
		t,
		certificate_replace(cert, certificate_test_fixture_cert, certificate_test_fixture_key),
		Certificate_Error.Certificate_Closed,
	)
	testing.expect_value(t, certificate_destroy(cert), nil)
	certificate_test_audit_clean(t, &audit)

	nothing: ^Certificate
	_, nil_error := certificate_fingerprint(nothing)
	testing.expect_value(t, nil_error, Certificate_Error.Invalid_Handle)
	testing.expect_value(t, certificate_replace(nothing, certificate_test_fixture_cert, certificate_test_fixture_key), Certificate_Error.Invalid_Handle)
	testing.expect_value(t, certificate_destroy(nothing), nil)
	_, malformed := certificate_from_pem([]u8{'x'}, certificate_test_fixture_key)
	testing.expect_value(t, malformed, Certificate_Error.No_Certificate_PEM)
}

Certificate_Test_Signer :: struct {
	cert:                ^Certificate,
	start, stop:         ^sync.Sema,
	running:             ^bool,
	handshakes, failures: int,
}

// One handshake's use of a certificate: pin the current generation, sign
// with it and read its leaf, then end.
certificate_test_signer :: proc(work: ^Certificate_Test_Signer) {
	sync.sema_wait(work.start)
	message := transmute([]u8)string("certificate replaced under load")
	for intrinsics.atomic_load(work.running) {
		lease, credential, error := certificate_pin(work.cert)
		if error == .Too_Many_Generations {
			continue
		}
		if error != nil {
			work.failures += 1
			break
		}
		fingerprint, fe := credential_fingerprint(credential)
		output: [512]u8
		n, se := credential_sign_sha256(credential, credential_signature_scheme(credential), message, output[:])
		again, _ := credential_fingerprint(credential)
		if fe != nil || se != nil || n == 0 || again != fingerprint {
			work.failures += 1
		}
		if certificate_release(work.cert, &lease) != nil {
			work.failures += 1
		}
		work.handshakes += 1
	}
	sync.sema_post(work.stop)
}

// certificate_replace while handshakes run: a handshake keeps the generation
// it started with until it ends, and a retired generation is wiped when its
// last handshake has ended.
@(test)
certificate_replace_under_load_keeps_each_handshake_on_its_generation :: proc(t: ^testing.T) {
	audit := Certificate_Test_Audit {
		backing = context.allocator,
	}
	cert, error := certificate_from_pem(
		certificate_test_fixture_cert,
		certificate_test_fixture_key,
		certificate_test_audit_allocator(&audit),
	)
	assert(error == nil)
	first, _ := certificate_fingerprint(cert)

	// A server handshake in flight on the first generation.
	a := Owner_Test_Audit {
		backing = context.allocator,
	}
	o: Server_Handshake
	storage: [1024]u8
	hello, _ := flight_test_hello(storage[:])
	flight_test_start(t, &o, &a, cert, hello)

	chains := [2][]u8 {
		#load("../../tests/testdata/mtls/server.pem"),
		certificate_test_fixture_cert,
	}
	keys := [2][]u8 {
		#load("../../tests/testdata/mtls/server-key.pem"),
		certificate_test_fixture_key,
	}
	start, stop: sync.Sema
	running := true
	work: [4]Certificate_Test_Signer
	threads: [4]^thread.Thread
	for &w, i in work {
		w = {cert = cert, start = &start, stop = &stop, running = &running}
		threads[i] = thread.create_and_start_with_poly_data(&w, certificate_test_signer)
		assert(threads[i] != nil)
	}
	sync.sema_post(&start, len(work))
	replacements := 0
	for round in 0 ..< 24 {
		if certificate_replace(cert, chains[round % 2], keys[round % 2]) == nil {
			replacements += 1
		}
		time.sleep(500 * time.Microsecond)
	}
	intrinsics.atomic_store(&running, false)
	for _ in work {sync.sema_wait(&stop)}
	for worker in threads {thread.join(worker); thread.destroy(worker)}
	// Once the handshakes have ended, a replacement always fits.
	testing.expect_value(t, certificate_replace(cert, chains[0], keys[0]), nil)
	handshakes := 0
	for w in work {
		testing.expect_value(t, w.failures, 0)
		handshakes += w.handshakes
	}
	testing.expect(t, replacements > 0 && handshakes > 0)

	// The handshake in flight still holds the first generation: it is
	// retired, not freed, and the flight sends its leaf.
	stats, _ := certificate_stats(cert)
	testing.expect_value(t, stats.retired_generations, 1)
	testing.expect_value(t, stats.active_leases, 1)
	current, _ := certificate_fingerprint(cert)
	testing.expect(t, current != first)
	sent: [dynamic]u8
	defer delete(sent)
	for _ in 0 ..< 100 {
		event, _ := engine_server_handshake_peek(&o)
		if event.kind == .None {
			break
		}
		testing.expect(t, event.kind != .Fatal)
		if event.kind == .Handshake_Bytes {
			append(&sent, ..event.bytes)
		}
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
	}
	testing.expect_value(t, o._phase, .Await_Client_Finished)
	leaf := #load("../../tests/testdata/credentials/rsa2048-valid.pem")
	block, _, _ := pem.decode(leaf)
	testing.expect(t, block != nil && bytes.contains(sent[:], block.data[:]))
	pem.block_delete(block)

	// The flight ended its pin: the first generation was wiped and freed.
	stats, _ = certificate_stats(cert)
	testing.expect_value(t, stats.retired_generations, 0)
	testing.expect_value(t, stats.active_leases, 0)
	testing.expect_value(t, stats.generations, 1)
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
	testing.expect_value(t, certificate_destroy(cert), nil)
	certificate_test_audit_clean(t, &audit)
	fmt.printfln("CERTIFICATE replace under load: replacements=%d handshakes=%d", replacements, handshakes)
}
