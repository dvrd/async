// Bounded publication and lifetime pins for immutable credential owners.
package tls

import "base:intrinsics"
import "core:crypto"
import "core:mem"
import "core:sync"
import "core:time"

Credential_Store :: struct {}

Credential_Store_Config :: struct {
	max_generations, max_leases, max_retained_bytes: int,
}

CREDENTIAL_STORE_DEFAULT_CONFIG :: Credential_Store_Config{4, 1024, 16 << 20}

Credential_Error_Kind :: enum {
	None,
	Invalid_Config,
	Invalid_Input,
	Invalid_Store,
	Invalid_Lease,
	Allocation_Failed,
	Closed,
	Empty,
	Busy,
	Capacity,
	Identity_Exhausted,
	Credential_Failed,
}

Credential_Error :: struct {
	kind:       Credential_Error_Kind,
	credential: Credential_Fault,
	allocation: mem.Allocator_Error,
}

// An owning value. Do not copy, forge or release it while its borrows/signers
// are active. Distinct leases may be used concurrently on the same store.
Credential_Lease :: struct {
	_epoch, _id, _generation: u64,
	_slot:                    int,
}

Credential_Store_Stats :: struct {
	config:                                                                  Credential_Store_Config,
	closed:                                                                  bool,
	current_generation:                                                      u64,
	generations, retired_generations, destroying_generations, active_leases: int,
	retained_bytes, metadata_bytes:                                          int,
}

@(private)
Credential_Store_Generation_State :: enum u8 {
	Free,
	Current,
	Retired,
	Destroying,
}

@(private)
Credential_Store_Generation :: struct {
	owner:         ^Credential,
	id:            u64,
	leases, bytes: int,
	state:         Credential_Store_Generation_State,
}

@(private)
Credential_Lease_Record :: struct {
	id, generation: u64,
	index:          int,
	active:         bool,
}

@(private)
Credential_Store_Owner :: struct {
	mutex:                                                                                          sync.Mutex,
	allocator:                                                                                      mem.Allocator,
	config:                                                                                         Credential_Store_Config,
	epoch, next_generation, next_lease:                                                             u64,
	generations:                                                                                    []Credential_Store_Generation,
	leases:                                                                                         []Credential_Lease_Record,
	current, free_lease:                                                                            int,
	closed:                                                                                         bool,
	generation_count, retired_count, destroying_count, lease_count, retained_bytes, metadata_bytes: int,
}

@(private)
_next_credential_store_epoch: u64

// Saturating CAS allocation: exhaustion never wraps into a live identity.
// The counter argument also permits testing exhaustion without resetting globals.
@(private)
credential_store_next_identity :: proc(counter: ^u64) -> (u64, bool) {
	for {
		prior := intrinsics.atomic_load(counter)
		if prior == max(u64) {
			return 0, false
		}
		_, changed := intrinsics.atomic_compare_exchange_strong(counter, prior, prior + 1)
		if changed {
			return prior + 1, true
		}
	}
}

@(private)
credential_store_next_local_identity :: proc(counter: ^u64) -> (u64, bool) {
	if counter^ == max(u64) {
		return 0, false
	}
	counter^ += 1
	return counter^, true
}

@(private)
credential_store_normalize :: proc(config: Credential_Store_Config) -> (Credential_Store_Config, bool) {
	out := config
	if out.max_generations == 0 {
		out.max_generations = CREDENTIAL_STORE_DEFAULT_CONFIG.max_generations
	}
	if out.max_leases == 0 {
		out.max_leases = CREDENTIAL_STORE_DEFAULT_CONFIG.max_leases
	}
	if out.max_retained_bytes == 0 {
		out.max_retained_bytes = CREDENTIAL_STORE_DEFAULT_CONFIG.max_retained_bytes
	}
	if out.max_generations < 1 || out.max_leases < 1 || out.max_retained_bytes < 1 {
		return out, false
	}
	if out.max_generations > (max(int) - size_of(Credential_Store_Owner)) / size_of(Credential_Store_Generation) {
		return out, false
	}
	remaining := max(int) - size_of(Credential_Store_Owner) - out.max_generations * size_of(Credential_Store_Generation)
	return out, out.max_leases <= remaining / size_of(Credential_Lease_Record)
}

@(private)
credential_store_wipe_free :: proc(allocator: mem.Allocator, data: []u8, alignment: int) {
	if raw_data(data) == nil {
		return
	}
	crypto.zero_explicit(raw_data(data), len(data))
	_, _ = allocator.procedure(allocator.data, .Free, 0, alignment, raw_data(data), len(data))
}

@(private)
credential_store_allocate :: proc(allocator: mem.Allocator, size, alignment: int) -> ([]u8, mem.Allocator_Error) {
	data, error := allocator.procedure(allocator.data, .Alloc, size, alignment, nil, 0)
	if error != nil || len(data) != size || raw_data(data) == nil {
		credential_store_wipe_free(allocator, data, alignment)
		return nil, .Out_Of_Memory if error == nil else error
	}
	for &b in data {b = 0}
	return data, .None
}

// Allocates all store metadata up front. This does not load files, parse a key,
// choose a clock/policy or take ownership of any credential.
credential_store_create :: proc(config: Credential_Store_Config, allocator: mem.Allocator) -> (^Credential_Store, Credential_Error) {
	normalized, valid := credential_store_normalize(config)
	if !valid || allocator.procedure == nil {
		return nil, {kind = .Invalid_Config}
	}
	storage, allocation := credential_store_allocate(allocator, size_of(Credential_Store_Owner), align_of(Credential_Store_Owner))
	if allocation != nil {
		return nil, {kind = .Allocation_Failed, allocation = allocation}
	}
	owner := cast(^Credential_Store_Owner)raw_data(storage)
	owner.allocator = allocator
	owner.config = normalized
	owner.current = -1
	success := false
	defer if !success {
		credential_store_wipe_free(allocator, mem.slice_data_cast([]u8, owner.generations), align_of(Credential_Store_Generation))
		credential_store_wipe_free(allocator, mem.slice_data_cast([]u8, owner.leases), align_of(Credential_Lease_Record))
		credential_store_wipe_free(allocator, storage, align_of(Credential_Store_Owner))
	}
	generation_storage, ge := credential_store_allocate(
		allocator,
		normalized.max_generations * size_of(Credential_Store_Generation),
		align_of(Credential_Store_Generation),
	)
	if ge != nil {
		return nil, {kind = .Allocation_Failed, allocation = ge}
	}
	owner.generations = mem.slice_data_cast([]Credential_Store_Generation, generation_storage)
	lease_storage, le := credential_store_allocate(allocator, normalized.max_leases * size_of(Credential_Lease_Record), align_of(Credential_Lease_Record))
	if le != nil {
		return nil, {kind = .Allocation_Failed, allocation = le}
	}
	owner.leases = mem.slice_data_cast([]Credential_Lease_Record, lease_storage)
	for &record, index in owner.leases {record.index = index + 1 if index + 1 < len(owner.leases) else -1}
	epoch, available := credential_store_next_identity(&_next_credential_store_epoch)
	if !available {
		return nil, {kind = .Identity_Exhausted}
	}
	owner.epoch = epoch
	owner.metadata_bytes = size_of(Credential_Store_Owner) + len(generation_storage) + len(lease_storage)
	success = true
	return cast(^Credential_Store)owner, {}
}

credential_store_stats :: proc(store: ^Credential_Store) -> (Credential_Store_Stats, Credential_Error) {
	if store == nil {
		return {}, {kind = .Invalid_Store}
	}
	owner := cast(^Credential_Store_Owner)store
	sync.mutex_lock(&owner.mutex)
	defer sync.mutex_unlock(&owner.mutex)
	current: u64
	if owner.current >= 0 {
		current = owner.generations[owner.current].id
	}
	return {
		config = owner.config,
		closed = owner.closed,
		current_generation = current,
		generations = owner.generation_count,
		retired_generations = owner.retired_count,
		destroying_generations = owner.destroying_count,
		active_leases = owner.lease_count,
		retained_bytes = owner.retained_bytes,
		metadata_bytes = owner.metadata_bytes,
	}, {}
}

// Called under the metadata lock only. The record remains charged/unavailable
// until credential_destroy completes outside the lock and credential_store_finish_destroy clears it.
@(private)
credential_store_mark_destroying :: proc(owner: ^Credential_Store_Owner, index: int) {
	generation := &owner.generations[index]
	assert(generation.state == .Retired && generation.leases == 0)
	generation.state = .Destroying
	owner.retired_count -= 1
	owner.destroying_count += 1
}

@(private)
credential_store_finish_destroy :: proc(owner: ^Credential_Store_Owner, index: int) {
	generation := &owner.generations[index]
	// No other operation can reuse/change a Destroying record.
	credential := generation.owner
	credential_destroy(&credential)
	sync.mutex_lock(&owner.mutex)
	assert(generation.state == .Destroying && generation.leases == 0)
	owner.retained_bytes -= generation.bytes
	owner.generation_count -= 1
	owner.destroying_count -= 1
	generation^ = {}
	sync.mutex_unlock(&owner.mutex)
}

// Consumes candidate only on success. Existing current/retired owners and the
// incoming candidate must fit simultaneously, including any in-flight destroys.
credential_store_replace :: proc(store: ^Credential_Store, candidate: ^^Credential) -> Credential_Error {
	if store == nil {
		return {kind = .Invalid_Store}
	}
	if candidate == nil || candidate^ == nil {
		return {kind = .Invalid_Input}
	}
	owner := cast(^Credential_Store_Owner)store
	incoming := candidate^
	usage := credential_storage_usage(incoming)
	sync.mutex_lock(&owner.mutex)
	if owner.closed {
		sync.mutex_unlock(&owner.mutex)
		return {kind = .Closed}
	}
	slot := -1
	for generation, index in owner.generations {
		if generation.state != .Free && generation.owner == incoming {
			sync.mutex_unlock(&owner.mutex)
			return {kind = .Invalid_Input}
		}
		if generation.state == .Free && slot < 0 {
			slot = index
		}
	}
	if slot < 0 || usage.retained_bytes > owner.config.max_retained_bytes - owner.retained_bytes {
		sync.mutex_unlock(&owner.mutex)
		return {kind = .Capacity}
	}
	identity, available := credential_store_next_local_identity(&owner.next_generation)
	if !available {
		sync.mutex_unlock(&owner.mutex)
		return {kind = .Identity_Exhausted}
	}
	prior := owner.current
	owner.generations[slot] = {
		owner = incoming,
		id    = identity,
		bytes = usage.retained_bytes,
		state = .Current,
	}
	owner.current = slot
	owner.generation_count += 1
	owner.retained_bytes += usage.retained_bytes
	candidate^ = nil
	dispose := -1
	if prior >= 0 {
		owner.generations[prior].state = .Retired
		owner.retired_count += 1
		if owner.generations[prior].leases == 0 {
			credential_store_mark_destroying(owner, prior)
			dispose = prior
		}
	}
	sync.mutex_unlock(&owner.mutex)
	if dispose >= 0 {
		credential_store_finish_destroy(owner, dispose)
	}
	return {}
}

credential_store_acquire :: proc(store: ^Credential_Store) -> (Credential_Lease, Credential_Error) {
	if store == nil {
		return {}, {kind = .Invalid_Store}
	}
	owner := cast(^Credential_Store_Owner)store
	sync.mutex_lock(&owner.mutex)
	defer sync.mutex_unlock(&owner.mutex)
	if owner.closed {
		return {}, {kind = .Closed}
	}
	if owner.current < 0 {
		return {}, {kind = .Empty}
	}
	slot := owner.free_lease
	if slot < 0 {
		return {}, {kind = .Capacity}
	}
	identity, available := credential_store_next_local_identity(&owner.next_lease)
	if !available {
		return {}, {kind = .Identity_Exhausted}
	}
	owner.free_lease = owner.leases[slot].index
	generation := &owner.generations[owner.current]
	generation.leases += 1
	owner.lease_count += 1
	owner.leases[slot] = {
		id         = identity,
		generation = generation.id,
		index      = owner.current,
		active     = true,
	}
	return {_epoch = owner.epoch, _id = identity, _generation = generation.id, _slot = slot}, {}
}

@(private)
credential_store_lookup_lease :: proc(owner: ^Credential_Store_Owner, lease: Credential_Lease) -> (int, Credential_Error) {
	if lease._epoch != owner.epoch || lease._id == 0 || lease._slot < 0 || lease._slot >= len(owner.leases) {
		return -1, {kind = .Invalid_Lease}
	}
	record := owner.leases[lease._slot]
	if !record.active || record.id != lease._id || record.generation != lease._generation {
		return -1, {kind = .Invalid_Lease}
	}
	generation := &owner.generations[record.index]
	if generation.id != lease._generation || (generation.state != .Current && generation.state != .Retired) {
		return -1, {kind = .Invalid_Lease}
	}
	return record.index, {}
}

// Failure preserves the input lease (e.g. retry on its correct store). Success
// clears it before any destruction callback; an already cleared lease is a no-op.
credential_store_release :: proc(store: ^Credential_Store, lease: ^Credential_Lease) -> Credential_Error {
	if lease == nil {
		return {kind = .Invalid_Input}
	}
	if lease^ == (Credential_Lease{}) {
		return {}
	}
	if store == nil {
		return {kind = .Invalid_Store}
	}
	owner := cast(^Credential_Store_Owner)store
	sync.mutex_lock(&owner.mutex)
	index, error := credential_store_lookup_lease(owner, lease^)
	if error.kind != .None {
		sync.mutex_unlock(&owner.mutex)
		return error
	}
	slot := lease._slot
	owner.leases[slot] = {
		index = owner.free_lease,
	}
	owner.free_lease = slot
	lease^ = {}
	generation := &owner.generations[index]
	generation.leases -= 1
	owner.lease_count -= 1
	dispose := generation.state == .Retired && generation.leases == 0
	if dispose {
		credential_store_mark_destroying(owner, index)
	}
	sync.mutex_unlock(&owner.mutex)
	if dispose {
		credential_store_finish_destroy(owner, index)
	}
	return {}
}

// Stop publication/admission. Existing leases remain usable until release.
// Closing is idempotent and may race ordinary lease operations.
credential_store_close :: proc(store: ^Credential_Store) -> Credential_Error {
	if store == nil {
		return {kind = .Invalid_Store}
	}
	owner := cast(^Credential_Store_Owner)store
	sync.mutex_lock(&owner.mutex)
	owner.closed = true
	if owner.current >= 0 {
		owner.generations[owner.current].state = .Retired
		owner.retired_count += 1
		owner.current = -1
	}
	sync.mutex_unlock(&owner.mutex)
	for {
		sync.mutex_lock(&owner.mutex)
		dispose := -1
		for generation, index in owner.generations {
			if generation.state == .Retired && generation.leases == 0 {
				credential_store_mark_destroying(owner, index)
				dispose = index
				break
			}
		}
		sync.mutex_unlock(&owner.mutex)
		if dispose < 0 {
			return {}
		}
		credential_store_finish_destroy(owner, dispose)
	}
}

// Host must quiesce API calls before destruction. Busy preserves the store and
// its open/closed state. credential_store_close is a separate explicit admission decision.
credential_store_destroy :: proc(store: ^^Credential_Store) -> Credential_Error {
	if store == nil {
		return {kind = .Invalid_Input}
	}
	if store^ == nil {
		return {}
	}
	owner := cast(^Credential_Store_Owner)store^
	sync.mutex_lock(&owner.mutex)
	busy := owner.lease_count > 0 || owner.destroying_count > 0
	sync.mutex_unlock(&owner.mutex)
	if busy {
		return {kind = .Busy}
	}
	if error := credential_store_close(store^); error.kind != .None {
		return error
	}
	assert(owner.generation_count == 0)
	allocator := owner.allocator
	generations := owner.generations
	leases := owner.leases
	store^ = nil
	credential_store_wipe_free(allocator, mem.slice_data_cast([]u8, generations), align_of(Credential_Store_Generation))
	credential_store_wipe_free(allocator, mem.slice_data_cast([]u8, leases), align_of(Credential_Lease_Record))
	credential_store_wipe_free(allocator, (cast([^]u8)owner)[:size_of(Credential_Store_Owner)], align_of(Credential_Store_Owner))
	return {}
}

// Internal borrow only: caller keeps this owning lease live through the entire
// forwarded call and every returned DER borrow. No owning pointer is published.
@(private)
credential_store_borrow :: proc(store: ^Credential_Store, lease: Credential_Lease) -> (^Credential, Credential_Error) {
	if store == nil {
		return nil, {kind = .Invalid_Store}
	}
	owner := cast(^Credential_Store_Owner)store
	sync.mutex_lock(&owner.mutex)
	defer sync.mutex_unlock(&owner.mutex)
	index, error := credential_store_lookup_lease(owner, lease)
	if error.kind != .None {
		return nil, error
	}
	return owner.generations[index].owner, {}
}

credential_store_certificate_count :: proc(store: ^Credential_Store, lease: Credential_Lease) -> (int, Credential_Error) {
	credential, error := credential_store_borrow(store, lease)
	if error.kind != .None {
		return 0, error
	}
	return credential_certificate_count(credential), {}
}

credential_store_certificate_der :: proc(store: ^Credential_Store, lease: Credential_Lease, index: int) -> ([]u8, Credential_Error) {
	credential, error := credential_store_borrow(store, lease)
	if error.kind != .None {
		return nil, error
	}
	data, cause := credential_certificate_der(credential, index)
	return data, Credential_Error{} if cause == .None else Credential_Error{kind = .Credential_Failed, credential = cause}
}

credential_store_fingerprint :: proc(store: ^Credential_Store, lease: Credential_Lease) -> ([32]u8, Credential_Error) {
	credential, error := credential_store_borrow(store, lease)
	if error.kind != .None {
		return {}, error
	}
	digest, cause := credential_fingerprint(credential)
	return digest, Credential_Error{} if cause == .None else Credential_Error{kind = .Credential_Failed, credential = cause}
}

credential_store_check_server_leaf :: proc(store: ^Credential_Store, lease: Credential_Lease, now: time.Time) -> Credential_Error {
	credential, error := credential_store_borrow(store, lease)
	if error.kind != .None {
		return error
	}
	cause := credential_check_server_leaf(credential, now)
	return {} if cause == .None else Credential_Error{kind = .Credential_Failed, credential = cause}
}

credential_store_check_client_leaf :: proc(store: ^Credential_Store, lease: Credential_Lease, now: time.Time) -> Credential_Error {
	credential, error := credential_store_borrow(store, lease)
	if error.kind != .None {
		return error
	}
	cause := credential_check_client_leaf(credential, now)
	return {} if cause == .None else Credential_Error{kind = .Credential_Failed, credential = cause}
}

credential_store_sign_digest_pss_sha256 :: proc(store: ^Credential_Store, lease: Credential_Lease, digest: [32]u8, out: []u8) -> (int, Credential_Error) {
	credential, error := credential_store_borrow(store, lease)
	if error.kind != .None {
		return 0, error
	}
	n, cause := credential_sign_digest_pss_sha256(credential, digest, out)
	return n, Credential_Error{} if cause == .None else Credential_Error{kind = .Credential_Failed, credential = cause}
}

credential_store_certificate_algorithms :: proc(
	store: ^Credential_Store,
	lease: Credential_Lease,
	index: int,
) -> (
	Credential_Certificate_Algorithms,
	Credential_Error,
) {
	credential, error := credential_store_borrow(store, lease)
	if error.kind != .None {
		return {}, error
	}
	metadata, cause := credential_certificate_algorithms(credential, index)
	return metadata, Credential_Error{} if cause == .None else Credential_Error{kind = .Credential_Failed, credential = cause}
}

// Scheme identity and signing are valid only while this owning lease is live.
credential_store_signature_scheme :: proc(store: ^Credential_Store, lease: Credential_Lease) -> (Credential_Signature_Scheme, Credential_Error) {
	credential, error := credential_store_borrow(store, lease)
	if error.kind != .None {
		return .None, error
	}
	return credential_signature_scheme(credential), {}
}

credential_store_sign_sha256 :: proc(
	store: ^Credential_Store,
	lease: Credential_Lease,
	scheme: Credential_Signature_Scheme,
	message, out: []u8,
) -> (
	int,
	Credential_Error,
) {
	credential, error := credential_store_borrow(store, lease)
	if error.kind != .None {
		return 0, error
	}
	n, cause := credential_sign_sha256(credential, scheme, message, out)
	return n, Credential_Error{} if cause == .None else Credential_Error{kind = .Credential_Failed, credential = cause}
}

credential_store_certificate_pss_parameters :: proc(
	store: ^Credential_Store,
	lease: Credential_Lease,
	index: int,
) -> (
	Credential_Certificate_PSS_Parameters,
	Credential_Error,
) {
	credential, error := credential_store_borrow(store, lease)
	if error.kind != .None {
		return {}, error
	}
	metadata, cause := credential_certificate_pss_parameters(credential, index)
	return metadata, Credential_Error{} if cause == .None else Credential_Error{kind = .Credential_Failed, credential = cause}
}
