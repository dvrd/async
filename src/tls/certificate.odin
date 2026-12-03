/*
Certificates: a chain and its private key, as Go's tls.Certificate.

A `Certificate` is the one handle a host holds. certificate_from_pem loads it,
certificate_replace swaps in a new chain and key while connections run, and
certificate_destroy frees it once no handshake uses it.

Inside, a Certificate keeps generations: certificate_replace publishes a new
generation and retires the previous one. A handshake pins the generation it
started with (a lease, private to the package), so a rotation never changes the
chain or the key in the middle of a handshake; a retired generation is wiped
and freed when its last handshake ends. A Certificate holds at most
CERTIFICATE_MAX_GENERATIONS generations and CERTIFICATE_MAX_HANDSHAKES pinned
handshakes at once, and at most 16 MiB of parsed chains and keys.
*/
package tls

import "base:intrinsics"
import "core:crypto"
import "core:mem"
import "core:slice"
import "core:sync"

// The bounds certificate_from_pem gives a Certificate: generations alive at
// once (the current one and those retired while a handshake still uses them),
// handshakes pinning a generation at once, and bytes of parsed chains and keys.
CERTIFICATE_MAX_GENERATIONS :: 4
CERTIFICATE_MAX_HANDSHAKES :: 1024
CERTIFICATE_MAX_RETAINED_BYTES :: 16 << 20

// Opaque. Never construct, dereference or copy its storage.
Certificate :: struct {}

// Certificate_Error is a chain or key that could not be loaded or used, or a
// Certificate that refused a call.
Certificate_Error :: enum {
	None,

	// Loading a chain and its key (certificate_from_pem,
	// certificate_replace): one member per problem, named after Go's
	// X509KeyPair messages. A certificate x509 cannot parse is its
	// x509.Error.
	Invalid_Limits,
	Input_Limit,
	Storage_Limit,
	// "failed to find any PEM data in certificate input"
	No_Certificate_PEM,
	// "failed to find any PEM data in key input"
	No_Key_PEM,
	// "found a certificate rather than a key in the PEM for the private key"
	Key_PEM_Is_Certificate,
	// PEM framing this loader refuses where Go would skip: a block that does
	// not open what is left of its input, data after the key's block, a block
	// other than CERTIFICATE in the chain.
	Malformed_PEM,
	// A key block whose DER is not a PKCS#1, SEC 1 or PKCS#8 key.
	Malformed_Key,
	// A key of a type or size this engine does not sign with (RSA 2048 to
	// 4096 bits, ECDSA P-256).
	Unsupported_Key,
	// "private key does not match public key"
	Key_Mismatch,
	// "private key type does not match public key type"
	Key_Type_Mismatch,

	// A nil Certificate, or an index past the chain.
	Invalid_Handle,
	Invalid_Index,

	// Signing a handshake.
	Output_Too_Small,
	Output_Aliases_Owner,
	Signing_Failed,
	Unsupported_Signing_Scheme,

	// The generations of a Certificate.
	Invalid_Lease,
	// certificate_close ran: no new handshake may use it.
	Certificate_Closed,
	// No certificate to serve: none configured, get_certificate returned nil,
	// or the Certificate has no current generation (Go's errNoCertificates,
	// "tls: no certificates configured").
	No_Certificates,
	// certificate_destroy while a handshake still uses a generation.
	Busy,
	// Every generation or handshake slot is taken, or a new chain does not
	// fit the retained bytes.
	Too_Many_Generations,
	Identity_Exhausted,
}

// What a Certificate holds now.
Certificate_Stats :: struct {
	closed:                                                                  bool,
	// The generation new handshakes use; 0 once closed.
	current_generation:                                                      u64,
	generations, retired_generations, destroying_generations, active_leases: int,
	retained_bytes, metadata_bytes:                                          int,
}

@(private)
Certificate_Config :: struct {
	max_generations, max_leases, max_retained_bytes: int,
}

@(private)
CERTIFICATE_DEFAULT_CONFIG :: Certificate_Config {
	CERTIFICATE_MAX_GENERATIONS,
	CERTIFICATE_MAX_HANDSHAKES,
	CERTIFICATE_MAX_RETAINED_BYTES,
}

// A pin on one generation. An owning value: do not copy, forge or release it
// while what it borrows is in use. Distinct leases may be used concurrently.
@(private)
Certificate_Lease :: struct {
	_epoch, _id, _generation: u64,
	_slot:                    int,
}

@(private)
Certificate_Generation_State :: enum u8 {
	Free,
	Current,
	Retired,
	Destroying,
}

@(private)
Certificate_Generation :: struct {
	owner:         ^Credential,
	id:            u64,
	leases, bytes: int,
	state:         Certificate_Generation_State,
}

@(private)
Certificate_Lease_Record :: struct {
	id, generation: u64,
	index:          int,
	active:         bool,
}

@(private)
Certificate_Owner :: struct {
	mutex:                                                                                          sync.Mutex,
	allocator:                                                                                      mem.Allocator,
	config:                                                                                         Certificate_Config,
	epoch, next_generation, next_lease:                                                             u64,
	generations:                                                                                    []Certificate_Generation,
	leases:                                                                                         []Certificate_Lease_Record,
	current, free_lease:                                                                            int,
	closed:                                                                                         bool,
	generation_count, retired_count, destroying_count, lease_count, retained_bytes, metadata_bytes: int,
}

@(private)
_next_certificate_epoch: u64

// Saturating CAS allocation: exhaustion never wraps into a live identity.
// The counter argument also permits testing exhaustion without resetting globals.
@(private)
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

@(private)
certificate_next_local_identity :: proc(counter: ^u64) -> (u64, bool) {
	if counter^ == max(u64) {
		return 0, false
	}

	counter^ += 1
	return counter^, true
}

@(private)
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

	if out.max_generations > (max(int) - size_of(Certificate_Owner)) / size_of(Certificate_Generation) {
		return out, false
	}

	remaining := max(int) - size_of(Certificate_Owner) - out.max_generations * size_of(Certificate_Generation)

	return out, out.max_leases <= remaining / size_of(Certificate_Lease_Record)
}

@(private)
certificate_wipe_free :: proc(allocator: mem.Allocator, data: []u8, alignment: int) {
	if raw_data(data) == nil {
		return
	}

	crypto.zero_explicit(raw_data(data), len(data))
	_, _ = allocator.procedure(allocator.data, .Free, 0, alignment, raw_data(data), len(data))
}

@(private)
certificate_allocate :: proc(allocator: mem.Allocator, size, alignment: int) -> ([]u8, mem.Allocator_Error) {
	data, error := allocator.procedure(allocator.data, .Alloc, size, alignment, nil, 0)

	if error != nil || len(data) != size || raw_data(data) == nil {
		certificate_wipe_free(allocator, data, alignment)
		return nil, .Out_Of_Memory if error == nil else error
	}

	for &b in data { b = 0 }
	return data, .None
}

// Allocates all certificate metadata up front. This does not load files, parse a key,
// choose a clock/policy or take ownership of any credential.
@(private)
certificate_create :: proc(config: Certificate_Config, allocator: mem.Allocator) -> (^Certificate, Error) {
	normalized, valid := certificate_config_normalize(config)

	if !valid || allocator.procedure == nil {
		return nil, .Invalid_Config
	}

	storage, allocation := certificate_allocate(allocator, size_of(Certificate_Owner), align_of(Certificate_Owner))

	if allocation != nil {
		return nil, allocation
	}

	owner := cast(^Certificate_Owner)raw_data(storage)
	owner.allocator = allocator
	owner.config = normalized
	owner.current = -1
	success := false
	defer if !success {
		certificate_wipe_free(allocator, mem.slice_data_cast([]u8, owner.generations), align_of(Certificate_Generation))
		certificate_wipe_free(allocator, mem.slice_data_cast([]u8, owner.leases), align_of(Certificate_Lease_Record))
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
	lease_storage, le := certificate_allocate(allocator, normalized.max_leases * size_of(Certificate_Lease_Record), align_of(Certificate_Lease_Record))

	if le != nil {
		return nil, le
	}

	owner.leases = mem.slice_data_cast([]Certificate_Lease_Record, lease_storage)
	for &record, index in owner.leases { record.index = index + 1 if index + 1 < len(owner.leases) else -1 }
	epoch, available := certificate_next_identity(&_next_certificate_epoch)

	if !available {
		return nil, .Identity_Exhausted
	}

	owner.epoch = epoch
	owner.metadata_bytes = size_of(Certificate_Owner) + len(generation_storage) + len(lease_storage)
	success = true
	return cast(^Certificate)owner, {}
}

// certificate_stats reports the generations and handshakes cert holds.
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

// Called under the metadata lock only. The record remains charged/unavailable
// until credential_destroy completes outside the lock and certificate_finish_destroy clears it.
@(private)
certificate_mark_destroying :: proc(owner: ^Certificate_Owner, index: int) {
	generation := &owner.generations[index]
	assert(generation.state == .Retired && generation.leases == 0)
	generation.state = .Destroying
	owner.retired_count -= 1
	owner.destroying_count += 1
}

@(private)
certificate_finish_destroy :: proc(owner: ^Certificate_Owner, index: int) {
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
@(private)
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

@(private)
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

@(private)
certificate_lookup_lease :: proc(owner: ^Certificate_Owner, lease: Certificate_Lease) -> (int, Error) {
	if lease._epoch != owner.epoch || lease._id == 0 || lease._slot < 0 || lease._slot >= len(owner.leases) {
		return -1, .Invalid_Lease
	}

	record := owner.leases[lease._slot]

	if !record.active || record.id != lease._id || record.generation != lease._generation {
		return -1, .Invalid_Lease
	}

	generation := &owner.generations[record.index]

	if generation.id != lease._generation || (generation.state != .Current && generation.state != .Retired) {
		return -1, .Invalid_Lease
	}

	return record.index, {}
}

// Failure preserves the input lease (e.g. retry on its correct certificate). Success
// clears it before any destruction callback; an already cleared lease is a no-op.
@(private)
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

// certificate_close stops cert: no handshake that starts afterwards may use it
// (.Certificate_Closed), and certificate_replace is refused.
// Handshakes in progress keep their generation until they end. Idempotent.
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

// certificate_destroy closes cert and frees it, wiping every key it holds.
// It is .Busy, and changes nothing, while a handshake still uses a
// generation: call it again once those handshakes have ended. A nil cert is
// no error. The caller must not use cert while this runs, nor afterwards.
certificate_destroy :: proc(cert: ^Certificate) -> Error {
	if cert == nil {
		return {}
	}

	owner := cast(^Certificate_Owner)cert
	// The check and the close are one step: a handshake that pins a
	// generation between them would leave it alive in freed storage.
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
	// No lease exists and none can be taken: this only frees what is retired.
	if error := certificate_close(cert); error != nil {
		return error
	}

	assert(owner.generation_count == 0)
	allocator := owner.allocator
	generations := owner.generations
	leases := owner.leases
	certificate_wipe_free(allocator, mem.slice_data_cast([]u8, generations), align_of(Certificate_Generation))
	certificate_wipe_free(allocator, mem.slice_data_cast([]u8, leases), align_of(Certificate_Lease_Record))
	certificate_wipe_free(allocator, (cast([^]u8)owner)[:size_of(Certificate_Owner)], align_of(Certificate_Owner))
	return {}
}

// Internal borrow only: caller keeps this owning lease live through the entire
// forwarded call and every returned DER borrow. No owning pointer is published.
@(private)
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

// certificate_from_pem loads a chain (leaf first) and its unencrypted private
// key (RSA PKCS#1 or PKCS#8, P-256 SEC1 or PKCS#8), both PEM, as Go's
// tls.X509KeyPair. The PEM is copied. The chain is checked for structure and
// the key against the leaf; trust and validity are checked when a handshake
// uses it. Free it with certificate_destroy.
@(require_results)
certificate_from_pem :: proc(chain_pem, key_pem: []u8, allocator := context.allocator) -> (^Certificate, Error) {
	return certificate_from_pem_config(chain_pem, key_pem, CERTIFICATE_DEFAULT_CONFIG, allocator)
}

@(private, require_results)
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

// certificate_replace loads a new chain and key into cert, for every handshake
// that starts afterwards. Handshakes in progress keep the chain and key they
// started with, which are wiped when the last of them ends. On failure cert is
// unchanged.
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

// certificate_fingerprint is the SHA-256 of the current leaf's DER.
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

// certificate_count is the number of certificates in the current chain.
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

// certificate_der copies the DER of the current chain's certificate at index
// (0 is the leaf) into allocator: a later certificate_replace does not change it.
@(require_results)
certificate_der :: proc(cert: ^Certificate, index: int, allocator := context.allocator) -> ([]u8, Error) {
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

// Selects a generation for a handshake: the current one, pinned until the
// handshake releases the lease.
@(private)
certificate_pin :: proc(cert: ^Certificate) -> (Certificate_Lease, ^Credential, Error) {
	lease, error := certificate_acquire(cert)

	if error != nil {
		return {}, nil, error
	}

	credential, _ := certificate_borrow(cert, lease)

	return lease, credential, nil
}

// Identifies the exact pinned credential snapshot, including a retired
// generation. Reading the certificate's current stats is not a substitute: publication
// may rotate between selecting a connection's identity and signing its handshake.
@(private)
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

// Creates an independent owner of the same generation, never silently the
// current replacement. Copies of a Certificate_Lease are aliases; this consumes one
// of the certificate's bounded lease slots. Failure leaves the borrowed source unchanged.
@(private)
certificate_lease_retain :: proc(cert: ^Certificate, source: Certificate_Lease) -> (Certificate_Lease, Error) {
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
