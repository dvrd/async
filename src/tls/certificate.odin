package tls

import "base:intrinsics"
import "core:crypto"
import "core:mem"
import "core:slice"
import "core:sync"

CERTIFICATE_MAX_GENERATIONS :: 4
CERTIFICATE_MAX_HANDSHAKES :: 1024
CERTIFICATE_MAX_RETAINED_BYTES :: 16 << 20

Certificate :: struct {}

Certificate_Error :: enum {
	None,

	Invalid_Limits,
	Input_Limit,
	Storage_Limit,
	No_Certificate_PEM,
	No_Key_PEM,
	Key_PEM_Is_Certificate,
	Malformed_PEM,
	Malformed_Key,
	Unsupported_Key,
	Key_Mismatch,
	Key_Type_Mismatch,

	Invalid_Handle,
	Invalid_Index,

	Output_Too_Small,
	Output_Aliases_Owner,
	Unsupported_Signing_Scheme,

	Invalid_Lease,
	Certificate_Closed,
	No_Certificates,
	Busy,
	Too_Many_Generations,
	Identity_Exhausted,
}

Certificate_Stats :: struct {
	closed:                                                                  bool,
	current_generation:                                                      u64,
	generations, retired_generations, destroying_generations, active_leases: int,
	retained_bytes, metadata_bytes:                                          int,
}

Certificate_Config :: struct {
	max_generations, max_leases, max_retained_bytes: int,
}

CERTIFICATE_DEFAULT_CONFIG :: Certificate_Config {
	CERTIFICATE_MAX_GENERATIONS,
	CERTIFICATE_MAX_HANDSHAKES,
	CERTIFICATE_MAX_RETAINED_BYTES,
}

Certificate_Lease :: struct {
	_epoch, _id, _generation: u64,
	_slot:                    int,
}

Certificate_Generation_State :: enum u8 {
	Free,
	Current,
	Retired,
	Destroying,
}

Certificate_Generation :: struct {
	owner:         ^Credential,
	id:            u64,
	leases, bytes: int,
	state:         Certificate_Generation_State,
}

Certificate_Lease_Record :: struct {
	id, generation: u64,
	index:          int,
	active:         bool,
}

Certificate_Owner :: struct {
	mutex:                              sync.Mutex,
	allocator:                          mem.Allocator,
	config:                             Certificate_Config,
	epoch, next_generation, next_lease: u64,
	generations:                        []Certificate_Generation,
	leases:                             []Certificate_Lease_Record,
	current, free_lease:                int,
	closed:                             bool,
	generation_count, retired_count, destroying_count, lease_count, retained_bytes,
		metadata_bytes: int,
}

_next_certificate_epoch: u64

certificate_next_identity :: proc(counter: ^u64) -> (u64, bool) {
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

certificate_next_local_identity :: proc(counter: ^u64) -> (u64, bool) {
	if counter^ == max(u64) {
		return 0, false
	}

	counter^ += 1
	return counter^, true
}

certificate_config_normalize :: proc(config: Certificate_Config) -> (Certificate_Config, bool) {
	out := config

	if out.max_generations == 0 {
		out.max_generations = CERTIFICATE_DEFAULT_CONFIG.max_generations
	}

	if out.max_leases == 0 {
		out.max_leases = CERTIFICATE_DEFAULT_CONFIG.max_leases
	}

	if out.max_retained_bytes == 0 {
		out.max_retained_bytes = CERTIFICATE_DEFAULT_CONFIG.max_retained_bytes
	}

	if out.max_generations < 1 || out.max_leases < 1 || out.max_retained_bytes < 1 {
		return out, false
	}

	if out.max_generations >
	   (max(int) - size_of(Certificate_Owner)) / size_of(Certificate_Generation) {
		return out, false
	}

	remaining :=
		max(int) -
		size_of(Certificate_Owner) -
		out.max_generations * size_of(Certificate_Generation)

	return out, out.max_leases <= remaining / size_of(Certificate_Lease_Record)
}

certificate_wipe_free :: proc(allocator: mem.Allocator, data: []u8, alignment: int) {
	if raw_data(data) == nil {
		return
	}

	crypto.zero_explicit(raw_data(data), len(data))
	_, _ = allocator.procedure(allocator.data, .Free, 0, alignment, raw_data(data), len(data))
}

certificate_allocate :: proc(
	allocator: mem.Allocator,
	size,
	alignment: int,
) -> ([]u8, mem.Allocator_Error) {
	data, error := allocator.procedure(allocator.data, .Alloc, size, alignment, nil, 0)

	if error != nil || len(data) != size || raw_data(data) == nil {
		certificate_wipe_free(allocator, data, alignment)
		return nil, .Out_Of_Memory if error == nil else error
	}

	for &b in data { b = 0 }
	return data, .None
}

certificate_create :: proc(
	config: Certificate_Config,
	allocator: mem.Allocator,
) -> (^Certificate, Error) {
	normalized, valid := certificate_config_normalize(config)

	if !valid || allocator.procedure == nil {
		return nil, .Invalid_Config
	}

	storage, allocation := certificate_allocate(
		allocator,
		size_of(Certificate_Owner),
		align_of(Certificate_Owner),
	)

	if allocation != nil {
		return nil, allocation
	}

	owner := cast(^Certificate_Owner)raw_data(storage)
	owner.allocator = allocator
	owner.config = normalized
	owner.current = -1
	success := false
	defer if !success {
		certificate_wipe_free(
			allocator,
			mem.slice_data_cast([]u8, owner.generations),
			align_of(Certificate_Generation),
		)
		certificate_wipe_free(
			allocator,
			mem.slice_data_cast([]u8, owner.leases),
			align_of(Certificate_Lease_Record),
		)
		certificate_wipe_free(allocator, storage, align_of(Certificate_Owner))
	}

	generation_storage, ge := certificate_allocate(
		allocator,
		normalized.max_generations * size_of(Certificate_Generation),
		align_of(Certificate_Generation),
	)
	if ge != nil {
		return nil, ge
	}

	owner.generations = mem.slice_data_cast([]Certificate_Generation, generation_storage)
	lease_storage, le := certificate_allocate(
		allocator,
		normalized.max_leases * size_of(Certificate_Lease_Record),
		align_of(Certificate_Lease_Record),
	)

	if le != nil {
		return nil, le
	}

	owner.leases = mem.slice_data_cast([]Certificate_Lease_Record, lease_storage)
	for &record, index in owner.leases {
		record.index = index + 1 if index + 1 < len(owner.leases) else -1
	}

	epoch, available := certificate_next_identity(&_next_certificate_epoch)

	if !available {
		return nil, .Identity_Exhausted
	}

	owner.epoch = epoch
	owner.metadata_bytes = size_of(Certificate_Owner) + len(generation_storage) + len(lease_storage)
	success = true
	return cast(^Certificate)owner, {}
}

@(require_results)
certificate_stats :: proc(cert: ^Certificate) -> (Certificate_Stats, Error) {
	if cert == nil {
		return {}, .Invalid_Handle
	}

	owner := cast(^Certificate_Owner)cert
	sync.mutex_lock(&owner.mutex)
	defer sync.mutex_unlock(&owner.mutex)
	current: u64
	if owner.current >= 0 {
		current = owner.generations[owner.current].id
	}

	return {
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

certificate_mark_destroying :: proc(owner: ^Certificate_Owner, index: int) {
	generation := &owner.generations[index]
	assert(generation.state == .Retired && generation.leases == 0)
	generation.state = .Destroying
	owner.retired_count -= 1
	owner.destroying_count += 1
}

certificate_finish_destroy :: proc(owner: ^Certificate_Owner, index: int) {
	generation := &owner.generations[index]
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

certificate_publish :: proc(cert: ^Certificate, candidate: ^^Credential) -> Error {
	if cert == nil {
		return .Invalid_Handle
	}

	if candidate == nil || candidate^ == nil {
		return .Invalid_Input
	}

	owner := cast(^Certificate_Owner)cert
	incoming := candidate^
	usage := credential_storage_usage(incoming)
	sync.mutex_lock(&owner.mutex)
	if owner.closed {
		sync.mutex_unlock(&owner.mutex)
		return .Certificate_Closed
	}

	slot := -1

	for generation, index in owner.generations {
		if generation.state != .Free && generation.owner == incoming {
			sync.mutex_unlock(&owner.mutex)
			return .Invalid_Input
		}

		if generation.state == .Free && slot < 0 {
			slot = index
		}
	}

	if slot < 0 || usage.retained_bytes > owner.config.max_retained_bytes - owner.retained_bytes {
		sync.mutex_unlock(&owner.mutex)
		return .Too_Many_Generations
	}

	identity, available := certificate_next_local_identity(&owner.next_generation)

	if !available {
		sync.mutex_unlock(&owner.mutex)
		return .Identity_Exhausted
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
			certificate_mark_destroying(owner, prior)
			dispose = prior
		}
	}

	sync.mutex_unlock(&owner.mutex)
	if dispose >= 0 {
		certificate_finish_destroy(owner, dispose)
	}

	return {}
}

certificate_acquire :: proc(cert: ^Certificate) -> (Certificate_Lease, Error) {
	if cert == nil {
		return {}, .Invalid_Handle
	}

	owner := cast(^Certificate_Owner)cert
	sync.mutex_lock(&owner.mutex)
	defer sync.mutex_unlock(&owner.mutex)
	if owner.closed {
		return {}, .Certificate_Closed
	}

	if owner.current < 0 {
		return {}, .No_Certificates
	}

	slot := owner.free_lease

	if slot < 0 {
		return {}, .Too_Many_Generations
	}

	identity, available := certificate_next_local_identity(&owner.next_lease)

	if !available {
		return {}, .Identity_Exhausted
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

	return { _epoch = owner.epoch, _id = identity, _generation = generation.id, _slot = slot }, {}
}

certificate_lookup_lease :: proc(
	owner: ^Certificate_Owner,
	lease: Certificate_Lease,
) -> (int, Error) {
	if lease._epoch != owner.epoch { return -1, .Invalid_Lease }
	if lease._id == 0 { return -1, .Invalid_Lease }
	if lease._slot < 0 { return -1, .Invalid_Lease }
	if lease._slot >= len(owner.leases) { return -1, .Invalid_Lease }

	record := owner.leases[lease._slot]

	if !record.active || record.id != lease._id || record.generation != lease._generation {
		return -1, .Invalid_Lease
	}

	generation := &owner.generations[record.index]

	if generation.id != lease._generation { return -1, .Invalid_Lease }
	if (generation.state != .Current && generation.state != .Retired) { return -1, .Invalid_Lease }

	return record.index, {}
}

certificate_release :: proc(cert: ^Certificate, lease: ^Certificate_Lease) -> Error {
	if lease == nil {
		return .Invalid_Input
	}

	if lease^ == (Certificate_Lease{}) {
		return {}
	}

	if cert == nil {
		return .Invalid_Handle
	}

	owner := cast(^Certificate_Owner)cert
	sync.mutex_lock(&owner.mutex)
	index, error := certificate_lookup_lease(owner, lease^)

	if error != nil {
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
		certificate_mark_destroying(owner, index)
	}

	sync.mutex_unlock(&owner.mutex)
	if dispose {
		certificate_finish_destroy(owner, index)
	}

	return {}
}

certificate_close :: proc(cert: ^Certificate) -> Error {
	if cert == nil {
		return .Invalid_Handle
	}

	owner := cast(^Certificate_Owner)cert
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
				certificate_mark_destroying(owner, index)
				dispose = index
				break
			}
		}

		sync.mutex_unlock(&owner.mutex)
		if dispose < 0 {
			return {}
		}

		certificate_finish_destroy(owner, dispose)
	}
}

certificate_destroy :: proc(cert: ^Certificate) -> Error {
	if cert == nil {
		return {}
	}

	owner := cast(^Certificate_Owner)cert
	sync.mutex_lock(&owner.mutex)
	if owner.lease_count > 0 || owner.destroying_count > 0 {
		sync.mutex_unlock(&owner.mutex)
		return .Busy
	}

	owner.closed = true
	if owner.current >= 0 {
		owner.generations[owner.current].state = .Retired
		owner.retired_count += 1
		owner.current = -1
	}

	sync.mutex_unlock(&owner.mutex)
	if error := certificate_close(cert); error != nil {
		return error
	}

	assert(owner.generation_count == 0)
	allocator := owner.allocator
	generations := owner.generations
	leases := owner.leases
	certificate_wipe_free(
		allocator,
		mem.slice_data_cast([]u8, generations),
		align_of(Certificate_Generation),
	)
	certificate_wipe_free(
		allocator,
		mem.slice_data_cast([]u8, leases),
		align_of(Certificate_Lease_Record),
	)
	certificate_wipe_free(
		allocator,
		(cast([^]u8)owner)[:size_of(Certificate_Owner)],
		align_of(Certificate_Owner),
	)
	return {}
}

certificate_borrow :: proc(cert: ^Certificate, lease: Certificate_Lease) -> (^Credential, Error) {
	if cert == nil {
		return nil, .Invalid_Handle
	}

	owner := cast(^Certificate_Owner)cert
	sync.mutex_lock(&owner.mutex)
	defer sync.mutex_unlock(&owner.mutex)
	index, error := certificate_lookup_lease(owner, lease)

	if error != nil {
		return nil, error
	}

	return owner.generations[index].owner, {}
}

@(require_results)
certificate_from_pem :: proc(
	chain_pem,
	key_pem: []u8,
	allocator := context.allocator,
) -> (^Certificate, Error) {
	return certificate_from_pem_config(chain_pem, key_pem, CERTIFICATE_DEFAULT_CONFIG, allocator)
}

@(require_results)
certificate_from_pem_config :: proc(
	chain_pem, key_pem: []u8,
	config: Certificate_Config,
	allocator: mem.Allocator,
) -> (
	^Certificate,
	Error,
) {
	credential, failure := credential_create(chain_pem, key_pem, {}, allocator)

	if failure != nil {
		return nil, failure
	}

	result, error := certificate_create(config, allocator)

	if error != nil {
		credential_destroy(&credential)
		return nil, error
	}

	if error = certificate_publish(result, &credential); error != nil {
		credential_destroy(&credential)
		_ = certificate_destroy(result)
		return nil, error
	}

	return result, nil
}

@(require_results)
certificate_replace :: proc(cert: ^Certificate, chain_pem, key_pem: []u8) -> Error {
	if cert == nil {
		return .Invalid_Handle
	}

	owner := cast(^Certificate_Owner)cert
	credential, failure := credential_create(chain_pem, key_pem, {}, owner.allocator)

	if failure != nil {
		return failure
	}

	if error := certificate_publish(cert, &credential); error != nil {
		credential_destroy(&credential)
		return error
	}

	return nil
}

@(require_results)
certificate_fingerprint :: proc(cert: ^Certificate) -> ([32]u8, Error) {
	lease, error := certificate_acquire(cert)

	if error != nil {
		return {}, error
	}

	defer _ = certificate_release(cert, &lease)
	credential, _ := certificate_borrow(cert, lease)

	return credential_fingerprint(credential)
}

@(require_results)
certificate_count :: proc(cert: ^Certificate) -> (int, Error) {
	lease, error := certificate_acquire(cert)

	if error != nil {
		return 0, error
	}

	defer _ = certificate_release(cert, &lease)
	credential, _ := certificate_borrow(cert, lease)

	return credential_certificate_count(credential), nil
}

@(require_results)
certificate_der :: proc(
	cert: ^Certificate,
	index: int,
	allocator := context.allocator,
) -> ([]u8, Error) {
	lease, error := certificate_acquire(cert)

	if error != nil {
		return nil, error
	}

	defer _ = certificate_release(cert, &lease)
	credential, _ := certificate_borrow(cert, lease)
	der, de := credential_certificate_der(credential, index)

	if de != nil {
		return nil, de
	}

	out, ae := slice.clone(der, allocator)

	if ae != nil {
		return nil, ae
	}

	return out, nil
}

certificate_pin :: proc(cert: ^Certificate) -> (Certificate_Lease, ^Credential, Error) {
	lease, error := certificate_acquire(cert)

	if error != nil {
		return {}, nil, error
	}

	credential, _ := certificate_borrow(cert, lease)

	return lease, credential, nil
}

certificate_lease_generation :: proc(cert: ^Certificate, lease: Certificate_Lease) -> (u64, Error) {
	if cert == nil {
		return 0, .Invalid_Handle
	}

	owner := cast(^Certificate_Owner)cert
	sync.mutex_lock(&owner.mutex)
	defer sync.mutex_unlock(&owner.mutex)
	index, e := certificate_lookup_lease(owner, lease)

	if e != nil {
		return 0, e
	}

	return owner.generations[index].id, {}
}

certificate_lease_retain :: proc(
	cert: ^Certificate,
	source: Certificate_Lease,
) -> (Certificate_Lease, Error) {
	if cert == nil {
		return {}, .Invalid_Handle
	}

	owner := cast(^Certificate_Owner)cert
	sync.mutex_lock(&owner.mutex)
	defer sync.mutex_unlock(&owner.mutex)
	index, e := certificate_lookup_lease(owner, source)

	if e != nil {
		return {}, e
	}

	if owner.closed {
		return {}, .Certificate_Closed
	}

	slot := owner.free_lease

	if slot < 0 {
		return {}, .Too_Many_Generations
	}

	identity, available := certificate_next_local_identity(&owner.next_lease)

	if !available {
		return {}, .Identity_Exhausted
	}

	owner.free_lease = owner.leases[slot].index
	generation := &owner.generations[index]
	generation.leases += 1
	owner.lease_count += 1
	owner.leases[slot] = {
		id         = identity,
		generation = generation.id,
		index      = index,
		active     = true,
	}

	return { _epoch = owner.epoch, _id = identity, _generation = generation.id, _slot = slot }, {}
}
