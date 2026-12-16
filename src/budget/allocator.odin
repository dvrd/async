package budget

import rt "base:runtime"
import "core:crypto/siphash"
import "core:encoding/endian"
import "core:mem"
import "core:sync"

// What the allocator itself refuses.
Allocator_Error :: enum {
	None,
	Invalid_Config,
	Invalid_Handle,
	Invalid_Pointer,
	Invalid_Argument,
	Overflow,
	Unsupported_Mode,
	// A fixed pool (block_pool_init_fixed) has no free slot: the share of
	// memory_limit planned for it is in use. A normal, counted event, never a
	// failure of the process.
	Exhausted,
}

// The package's error. The variant says who refused: the scope
// (Scope_Error: Limit_Exceeded, Closed, ...), the allocator bound to it
// (Allocator_Error) or the backing or metadata allocator behind that
// (mem.Allocator_Error). The scope procedures return Scope_Error alone. Some
// member names exist in more than one variant (Invalid_Handle, Overflow,
// Invalid_Pointer, ...): compare those with the enum's name, as in
// error == Allocator_Error.Overflow.
Error :: union #shared_nil {
	Scope_Error,
	Allocator_Error,
	mem.Allocator_Error,
}

// The granularity at which a Binding charges its default scope when its
// Config sets none.
DEFAULT_CHARGE_BLOCK :: 4096

Config :: struct {
	// Zero selects the process heap. backing must provide thread-safe alloc/free
	// and individually release valid storage. Metadata survives every allocation.
	backing, metadata_allocator: mem.Allocator,
	// The Binding charges its default scope in blocks of this many bytes and
	// serves allocations from what it charged, so the scope's lock is taken
	// once per block, not twice per allocation. Zero selects
	// DEFAULT_CHARGE_BLOCK. See State.
	charge_block:                u64,
}

// Copies are aliases. Retain a separate owner before publishing a Binding to
// another thread. Each allocation also retains it until actual backing release.
Binding :: struct {
	_state: ^State,
}

Stats :: struct {
	allocations, backing_bytes, peak_backing_bytes: u64,
	rejected, allocation_failures, metadata_bytes:  u64,
	// Charged to the default scope beyond what the allocations hold: at most
	// one charge block.
	spare_bytes:                                    u64,
	// Why the scope refused the latest rejected allocation (Limit_Exceeded,
	// Closed, ...); .None until one is refused. mem.Allocator reports every
	// refusal as Out_Of_Memory, so this is the reason a plain make lost.
	last_rejection:                                 Scope_Error,
}

// The refusals that budget allocators made on one thread: how many so far and
// why the latest was refused. Stats.rejected counts every thread that shares a
// Binding, so a count read before and after an allocation can move for another
// thread's refusal; this one moves only for the calling thread's.
Thread_Rejections :: struct {
	count: u64,
	last:  Scope_Error,
}

@(thread_local)
thread_refusals: Thread_Rejections
// The calling thread's refusals, of every budget allocator. Read it before an
// allocation and after: a larger count means a scope refused that allocation,
// for the reason in last.
thread_rejections :: proc() -> Thread_Rejections {
	return thread_refusals
}

// scope is borrowed until this allocation is freed/rebound/resized. Independent
// operations on one allocation must be externally serialized, like ordinary free.
Allocation_Info :: struct {
	scope:           Scope,
	size, alignment: int,
	backing_bytes:   u64,
}

// A Binding's state. An allocation in the default scope is charged through
// credit, one lease on that scope that covers every such allocation plus
// spare bytes charged ahead. An allocation takes its cost from spare; when
// spare is short, credit grows by whole charge blocks in one section under the
// scope's root lock, or by just the shortfall when a block no longer fits, so
// a limit refuses at the same byte it would if each allocation were charged
// alone. A free gives its cost back to spare, and spare beyond one block is
// refunded. The scope therefore sees the bytes the Binding's allocations
// hold, rounded up by at most one charge block. An allocation in any other
// scope (resize after a rebind) carries a lease of its own, as does one moved
// by rebind_allocation.
//
// Under mu: references, credit, spare, the registry (first, registered) and
// stats.
State :: struct {
	references:                  i64,
	mu:                          sync.Mutex,
	backing, metadata_allocator: mem.Allocator,
	default_scope:               Scope,
	first:                       ^Header,
	registered:                  int,
	stats:                       Stats,
	credit:                      Lease,
	spare, block:                u64,
	// Set when the Binding's owner closed it (binding_close): allocating from
	// it after that breaks the owner's contract, which test and debug builds
	// stop. Atomic.
	closed:                      bool,
	// The key of every header's check, from the system's entropy source, so
	// a header the Binding did not write (forged, or the bytes in front of a
	// wrong pointer) fails header_of, and one leaked header does not give the
	// key away.
	cookie:                      [2]u64,
}

// Sits immediately before the pointer the caller sees, so free and resize
// find it in one step. The registry list serves only the lookups that take
// an arbitrary pointer (allocation_info, query_info), which never read memory
// before a pointer they have not found in it.
Header :: struct {
	previous, next:  ^Header,
	// nil once the allocation is being freed.
	binding:         ^State,
	storage:         []u8,
	data:            rawptr,
	size, alignment: int,
	cost:            u64,
	// Zero when the allocation is charged through the Binding's credit.
	lease:           Lease,
	// header_check of every field above; header_seal rewrites it after each
	// change, under the Binding's mu.
	check:           u64,
}

create :: proc(scope: Scope, config: Config = {}) -> (Binding, Error) {
	retained, error := retain_scope(scope)

	if error != .None do return {}, error
	backing, metadata := config.backing, config.metadata_allocator

	if backing.procedure == nil do backing = rt.heap_allocator()
	if metadata.procedure == nil do metadata = rt.heap_allocator()
	if backing.procedure == allocator_proc {
		release_scope(&retained); return {}, Allocator_Error.Invalid_Config
	}

	state, ae := new(State, metadata)

	if ae != nil || state == nil {
		release_scope(&retained)
		if ae == nil do ae = .Out_Of_Memory
		return {}, ae
	}

	state.references, state.backing, state.metadata_allocator = 1, backing, metadata
	state.default_scope = retained
	state.block = config.charge_block
	if state.block == 0 do state.block = DEFAULT_CHARGE_BLOCK
	state.cookie = binding_key(state)
	state.stats.metadata_bytes = u64(size_of(State))
	return { state }, {}
}

// Marks the Binding closed by its owner: no allocation may come from it
// after this, from any holder of its allocator, though what it gave may
// still be freed. Test and debug builds stop a later allocation with ensure.
binding_close :: proc(source: Binding) {
	if source._state != nil do sync.atomic_store(&source._state.closed, true)
}

retain :: proc(source: Binding) -> (Binding, Error) {
	if source._state == nil do return {}, Allocator_Error.Invalid_Handle
	if !retain_state(source._state) do return {}, Allocator_Error.Overflow
	return source, {}
}

binding_release :: proc(owner: ^Binding) {
	if owner == nil do return
	state := owner._state; owner^ = {}

	if state != nil do release_state(state)
}

allocator :: proc(source: Binding) -> mem.Allocator {
	if source._state == nil do return {}
	return { allocator_proc, source._state }
}

is_managed_allocator :: proc(source: mem.Allocator) -> bool {
	return source.procedure == allocator_proc && source.data != nil
}

default_scope :: proc(source: Binding) -> Scope {
	if source._state == nil do return {}
	return source._state.default_scope
}

stats :: proc(source: Binding) -> Stats {
	if source._state == nil do return {}
	state := source._state
	sync.lock(&state.mu); defer sync.unlock(&state.mu)
	result := state.stats
	result.spare_bytes = state.spare
	return result
}

retain_state :: proc(state: ^State) -> bool {
	sync.lock(&state.mu); defer sync.unlock(&state.mu)
	return retain_locked(state)
}

retain_locked :: proc(state: ^State) -> bool {
	assert(state.references > 0)
	if state.references == max(i64) do return false
	state.references += 1
	return true
}

release_state :: proc(state: ^State) {
	sync.lock(&state.mu)
	assert(state.references > 0)
	state.references -= 1
	last := state.references == 0
	sync.unlock(&state.mu)
	if !last do return
	assert(state.registered == 0 && state.stats.allocations == 0)
	assert(state.stats.backing_bytes == 0)
	assert(cost_of(state.credit).bytes == state.spare)
	release(&state.credit)
	scope, metadata := state.default_scope, state.metadata_allocator
	state.default_scope = {}
	release_scope(&scope)
	free(state, metadata)
}

// Takes cost from spare, charging more blocks when spare is short. Under mu.
// A closed scope refuses even when spare would cover cost, as it refuses a
// charge.
take_credit :: proc(state: ^State, cost: u64) -> Scope_Error {
	if state.spare >= cost && !path_closed(state.default_scope._node) {
		state.spare -= cost
		return .None
	}

	need := cost - min(cost, state.spare)
	want := need

	if need <= max(u64) - (state.block - 1) {
		want = (need + state.block - 1) / state.block * state.block
	}

	added, error := extend(&state.credit, state.default_scope, max(need, 1), max(want, 1))

	if error != .None do return error
	state.spare = state.spare + added - cost
	return .None
}

// Gives cost back to spare and refunds what passes one block. Under mu.
give_credit :: proc(state: ^State, cost: u64) {
	state.spare += cost
	if state.spare <= state.block do return
	held := cost_of(state.credit)
	refund := state.spare - state.block
	refunded := replace(&state.credit, { bytes = held.bytes - refund })

	// A smaller charge is always admitted, closed scope or not.
	assert(refunded == .None)
	state.spare = state.block
}

// The header in front of pointer when pointer is a live allocation of
// state's; nil for one of another Binding's, or one being freed. pointer
// must come from a Binding's allocator. Bytes that name state but were not
// sealed by it (a forged header, an interior pointer into an allocation whose
// data looks like one, a header overwritten since) fail the check: memory
// corruption, which ensure stops even with assertions off. Read under mu,
// because registering a neighbour rewrites a header's links and seal.
header_of :: proc(state: ^State, pointer: rawptr) -> ^Header {
	if pointer == nil do return nil
	header := cast(^Header)(uintptr(pointer) - size_of(Header))
	sync.lock(&state.mu)
	defer sync.unlock(&state.mu)
	if header.binding != state do return nil
	ensure(header_valid(state, header, pointer), "budget: a corrupt allocation header")
	return header
}

// Whether header is one state sealed for pointer.
header_valid :: proc(state: ^State, header: ^Header, pointer: rawptr) -> bool {
	return header.data == pointer && header.check == header_check(state, header)
}

// The process's secret, from the system's entropy source once, and how many
// times it was drawn (once). A process that forks shares it with its child:
// the child's Bindings still get keys of their own (serial and address), and
// neither process learns the other's keys without the secret.
binding_secret: [siphash.KEY_SIZE]u8
binding_secret_once: sync.Once
binding_secret_draws: int
// Counts Bindings, so no two derive the same key.
binding_serial: u64

// A Binding's header key: SipHash-2-4 keyed by the process secret over the
// Binding's serial number, address and the key half. A keyed PRF, so a
// leaked key with a guess of its inputs does not give the secret away; no
// system call after the first draw, so a Binding per request or stream
// costs none.
binding_key :: proc(state: ^State) -> [2]u64 {
	sync.once_do(&binding_secret_once, proc() {
		rt.rand_bytes(binding_secret[:])
		binding_secret_draws += 1
	})
	serial := sync.atomic_add(&binding_serial, 1)

	return {
		binding_prf(binding_secret, serial, u64(uintptr(state)), 0),
		binding_prf(binding_secret, serial, u64(uintptr(state)), 1),
	}
}

binding_prf :: proc(secret: [siphash.KEY_SIZE]u8, serial, address: u64, half: u8) -> u64 {
	secret := secret
	message: [17]u8
	endian.unchecked_put_u64le(message[0:8], serial)
	endian.unchecked_put_u64le(message[8:16], address)
	message[16] = half
	return siphash.sum_bytes_2_4(message[:], secret[:])
}

header_seal :: proc(state: ^State, header: ^Header) {
	header.check = header_check(state, header)
}

// A keyed, non-linear mix of every field of header but check: each word is
// folded in with a multiply and shifts, between the two halves of the
// Binding's key.
header_check :: proc(state: ^State, header: ^Header) -> u64 {
	words := [?]u64{
		u64(uintptr(header.previous)),
		u64(uintptr(header.next)),
		u64(uintptr(header.binding)),
		u64(uintptr(raw_data(header.storage))),
		u64(len(header.storage)),
		u64(uintptr(header.data)),
		u64(header.size),
		u64(header.alignment),
		header.cost,
		u64(uintptr(header.lease._node)),
		header.lease._cost.bytes,
		header.lease._cost.streams,
		header.lease._cost.jobs,
		u64(header.lease._phase),
	}

	h := state.cookie[0]

	for word in words {
		h = (h ~ word) * 0x9e3779b97f4a7c15
		h ~= h >> 29
		h = (h << 23) | (h >> 41)
	}

	h ~= state.cookie[1]
	h *= 0xbf58476d1ce4e5b9
	return h ~ (h >> 31)
}

header_scope :: proc(state: ^State, header: ^Header) -> Scope {
	if header.lease._node == nil do return state.default_scope
	return scope_of(header.lease)
}

// Registry lookup never probes memory before an arbitrary/interior input pointer.
// The allocation owner serializes free/rebind/resize and preserves its lifetime.
find_header :: proc(state: ^State, pointer: rawptr) -> ^Header {
	sync.lock(&state.mu); defer sync.unlock(&state.mu)
	header := state.first

	for _ in 0 ..< state.registered {
		assert(header != nil)
		if header.data == pointer do return header
		header = header.next
	}

	assert(header == nil)
	return nil
}

allocation_info :: proc(source: mem.Allocator, whole_base: rawptr) -> (Allocation_Info, bool) {
	if !is_managed_allocator(source) || whole_base == nil do return {}, false
	header := find_header(cast(^State)source.data, whole_base)

	if header == nil do return {}, false
	return {
			header_scope(cast(^State)source.data, header),
			header.size,
			header.alignment,
			header.cost,
		},
		true
}

allocation_scope :: proc(source: mem.Allocator, whole_base: rawptr) -> (Scope, bool) {
	info, valid := allocation_info(source, whole_base)

	return info.scope, valid
}

allocation_covers :: proc(
	source: mem.Allocator,
	whole_base: rawptr,
	required: Scope,
) -> bool {
	scope, valid := allocation_scope(source, whole_base)

	return valid && covers(scope, required)
}

rebind_allocation :: proc(
	source: mem.Allocator,
	whole_base: rawptr,
	destination: Scope,
) -> Error {
	if !is_managed_allocator(source) do return Allocator_Error.Invalid_Handle
	state := cast(^State)source.data
	header := find_header(state, whole_base)

	if header == nil do return Allocator_Error.Invalid_Pointer
	if header.lease._node != nil {
		error := rebind(&header.lease, destination)

		sync.lock(&state.mu)
		header_seal(state, header)
		sync.unlock(&state.mu)
		if error != .None do return error
		return {}
	}

	// Charged through credit: move its cost into a lease of its own first.
	sync.lock(&state.mu)
	defer sync.unlock(&state.mu)
	own, split_error := split(&state.credit, { bytes = header.cost })

	if split_error != .None do return split_error
	error := rebind(&own, destination)

	if error != .None {
		joined := join(&state.credit, &own)

		assert(joined == .None)
		return error
	}

	header.lease = own
	header_seal(state, header)
	return {}
}

// How a chunk's storage relates to its budget. At most one field is set. A
// chunk without a release callback leaves it zero, unless its storage is
// already charged within allocator_scope.
Chunk_Backing :: struct {
	allocator:             mem.Allocator, // the allocator release returns storage to
	allocator_scope:       Scope, // storage already charged within this scope
	release_frees_storage: bool, // release physically frees the whole storage
}

Admission_Error :: enum {
	None,
	Invalid,
	Budget_Rejected,
}

// Decides how a chunk's whole storage is charged to scope. Arena storage
// is never admitted: an exchange could outlive the arena's next clear. An unscoped caller
// or empty storage is accepted without charge, as is storage already charged
// within a scope that covers scope. A managed whole allocation is rebound to
// scope: previous is its old scope, retained so the caller can release it once
// it has taken the chunk. Other storage is charged with a new lease for its
// length. budget is set only when error is .Budget_Rejected.
admit_chunk :: proc(
	scope: Scope,
	storage: []u8,
	allocator: mem.Allocator,
	has_release: bool,
	backing: Chunk_Backing,
) -> (
	lease: Lease,
	previous: Scope,
	error: Admission_Error,
	budget: Scope_Error,
) {
	modes := 0

	if backing.allocator.procedure != nil do modes += 1
	if backing.allocator_scope != (Scope{}) do modes += 1
	if backing.release_frees_storage do modes += 1
	if modes > 1 do return {}, {}, .Invalid, .None
	// Arena storage lives until the arena clears, to which no exchange's
	// lifetime is tied: a chunk could outlive it, whatever scope charges it,
	// managed or not. Never admitted.
	if is_arena_allocator(allocator) || is_arena_allocator(backing.allocator) {
		return {}, {}, .Invalid, .None
	}

	if scope == (Scope{}) || (len(storage) == 0 && raw_data(storage) == nil) {
		return {}, {}, .None, .None
	}

	if backing.allocator_scope != (Scope{}) {
		// A managed allocation carries its own scope; it cannot also claim one.
		if is_managed_allocator(allocator) || !covers(backing.allocator_scope, scope) {
			return {}, {}, .Invalid, .None
		}

		return {}, {}, .None, .None
	}

	owner := allocator

	if has_release {
		if modes == 0 do return {}, {}, .Invalid, .None
		owner = backing.allocator
	} else if modes != 0 {
		return {}, {}, .Invalid, .None
	}

	if is_managed_allocator(owner) {
		info, valid := allocation_info(owner, raw_data(storage))

		if !valid || info.size != len(storage) do return {}, {}, .Invalid, .None
		if covers(info.scope, scope) do return {}, {}, .None, .None
		old, retained := retain_scope(info.scope)

		if retained != .None do return {}, {}, .Budget_Rejected, retained
		failure := rebind_allocation(owner, raw_data(storage), scope)

		if failure != nil {
			release_scope(&old)
			if refusal, refused := failure.(Scope_Error);
			   refused {
				return {}, {}, .Budget_Rejected, refusal
			}

			return {}, {}, .Invalid, .None
		}

		// Hold the old scope through the caller's infallible commit, preventing
		// metadata-free callback reentry before the source owner moves.
		return {}, old, .None, .None
	}

	if has_release && !backing.release_frees_storage do return {}, {}, .Invalid, .None
	if !has_release && is_cached_allocator(owner) do return {}, {}, .Invalid, .None
	charge, reserved := reserve(scope, { bytes = u64(len(storage)) })

	if reserved != .None do return {}, {}, .Budget_Rejected, reserved
	return charge, {}, .None, .None
}

// Callback-free identities for common aggregating allocators, whose free does
// not return a single allocation's storage. Other allocators are trusted to
// release individual whole allocations.
is_cached_allocator :: proc(allocator: mem.Allocator) -> bool {
	return(
		allocator.procedure == mem.arena_allocator_proc ||
		allocator.procedure == mem.dynamic_arena_allocator_proc ||
		allocator.procedure == mem.scratch_allocator_proc ||
		allocator.procedure == mem.stack_allocator_proc ||
		allocator.procedure == arena_allocator_proc \
	)
}

// Recognizes a direct managed allocator only. The returned default scope is
// borrowed; keep an allocator owner/allocation alive or retain_allocator first.
allocator_scope :: proc(source: mem.Allocator) -> (Scope, bool) {
	if !is_managed_allocator(source) do return {}, false
	return (cast(^State)source.data).default_scope, true
}

retain_allocator :: proc(source: mem.Allocator) -> (Binding, Error) {
	if !is_managed_allocator(source) do return {}, Allocator_Error.Invalid_Handle
	state := cast(^State)source.data

	if !retain_state(state) do return {}, Allocator_Error.Overflow
	return { state }, {}
}

// Retains allocator's Binding if it is a Binding's allocator; the zero Binding
// and no error otherwise. Release it with binding_release.
pin_allocator :: proc(allocator: mem.Allocator) -> (Binding, Error) {
	if !is_managed_allocator(allocator) do return {}, {}
	return retain_allocator(allocator)
}

// Allocates size zeroed bytes from allocator and says why it failed.
// - For a Binding's allocator it retains the Binding for the call and charges
//   through allocate. A refusal then is the scope's error
//   (the Scope_Error variant) instead of the Out_Of_Memory that mem.Allocator
//   reports. The allocation holds its own reference to the Binding, so the
//   caller may release its handle first; free it through the Binding's
//   allocator or deallocate.
// - Any other allocator is called directly. A grant that comes with an error,
//   or has the wrong length or alignment, is freed and reported as the
//   allocator's mem.Allocator_Error (.Out_Of_Memory when it gave none).
// Zero size returns nil and no error. Negative size, a non-power-of-two
// alignment or an allocator without a procedure returns .Invalid_Argument.
allocate_pinned :: proc(
	allocator: mem.Allocator,
	size: int,
	alignment: int = mem.DEFAULT_ALIGNMENT,
) -> ([]u8, Error) {
	if size < 0 { return nil, Allocator_Error.Invalid_Argument }
	if alignment < 1 { return nil, Allocator_Error.Invalid_Argument }
	if !mem.is_power_of_two(uintptr(alignment)) { return nil, Allocator_Error.Invalid_Argument }
	if allocator.procedure == nil { return nil, Allocator_Error.Invalid_Argument }

	if size == 0 do return nil, {}
	if is_arena_allocator(allocator) {
		return arena_alloc(cast(^Arena)allocator.data, size, alignment)
	}

	if is_managed_allocator(allocator) {
		binding, error := retain_allocator(allocator)

		if error != nil do return nil, error
		defer binding_release(&binding)
		return allocate(binding, size, alignment)
	}

	storage, error := mem.alloc_bytes(size, alignment, allocator)

	if error != nil ||
	   len(storage) != size ||
	   raw_data(storage) == nil ||
	   uintptr(raw_data(storage)) % uintptr(alignment) != 0 {
		// A failed allocator may still report storage: return that exact extent.
		if raw_data(storage) != nil do _ = mem.free_bytes(storage, allocator)
		if error == nil do error = .Out_Of_Memory
		return nil, error
	}

	return storage, {}
}

// The standard allocator enum cannot carry budget errors. Both a denied budget
// and backing OOM map to Out_Of_Memory; use typed allocate/resize for attribution.
allocator_proc :: proc(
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
	// Empty moved owners may be destroyed after their Binding owner retires.
	if mode == .Free && old_memory == nil do return nil, nil
	if mode == .Query_Features {
		if old_memory == nil do return nil, .Invalid_Argument
		(cast(^mem.Allocator_Mode_Set)old_memory)^ = {
			.Alloc,
			.Alloc_Non_Zeroed,
			.Free,
			.Resize,
			.Resize_Non_Zeroed,
			.Query_Features,
			.Query_Info,
		}

		return nil, nil
	}

	if mode == .Free_All do return nil, .Mode_Not_Implemented
	if data == nil do return nil, .Invalid_Argument
	state := cast(^State)data

	switch mode {
	case .Alloc, .Alloc_Non_Zeroed:
		bytes, error := allocate_in_scope(
			state,
			state.default_scope,
			size,
			alignment,
			mode == .Alloc,
		)
		return bytes, allocator_error(error)
	case .Free:
		header := header_of(state, old_memory)

		if header == nil do return nil, .Invalid_Pointer
		return nil, allocator_error(free_header(state, header))
	case .Resize, .Resize_Non_Zeroed:
		if old_memory == nil {
			if old_size != 0 do return nil, .Invalid_Argument
			bytes, error := allocate_in_scope(
				state,
				state.default_scope,
				size,
				alignment,
				mode == .Resize,
			)
			return bytes, allocator_error(error)
		}

		header := header_of(state, old_memory)

		if header == nil do return nil, .Invalid_Pointer
		if old_size != header.size do return nil, .Invalid_Argument
		bytes, error := resize_header(state, header, size, alignment, mode == .Resize)

		return bytes, allocator_error(error)
	case .Query_Info:
		return nil, query_info(state, old_memory)
	case .Free_All, .Query_Features:
		unreachable()
	}

	return nil, .Mode_Not_Implemented
}

query_info :: proc(state: ^State, data: rawptr) -> mem.Allocator_Error {
	if data == nil do return .Invalid_Argument
	info := cast(^mem.Allocator_Query_Info)data
	header := find_header(state, info.pointer)

	if header == nil do return .Invalid_Pointer
	info.size, info.alignment = header.size, header.alignment
	return nil
}

allocator_error :: proc(error: Error) -> mem.Allocator_Error {
	switch cause in error {
	case Scope_Error:
		return .Out_Of_Memory
	case mem.Allocator_Error:
		return cause
	case Allocator_Error:
		switch cause {
		case .None:
			return nil
		case .Invalid_Pointer:
			return .Invalid_Pointer
		case .Exhausted:
			return .Out_Of_Memory
		case .Unsupported_Mode:
			return .Mode_Not_Implemented
		case .Invalid_Argument, .Invalid_Config, .Invalid_Handle, .Overflow:
			return .Invalid_Argument
		}
	}

	if error == nil do return nil
	return .Invalid_Argument
}

// A zero-byte request returns nil without charge. Backing cost includes the full
// requested payload, inline header and maximum alignment padding, not RSS.
allocation_cost :: proc(size, alignment: int) -> (u64, Error) {
	if size < 0 || alignment < 1 || !mem.is_power_of_two(uintptr(alignment)) {
		return 0, Allocator_Error.Invalid_Argument
	}

	if size == 0 do return 0, {}
	if alignment - 1 > max(int) - size_of(Header) do return 0, Allocator_Error.Overflow
	overhead := size_of(Header) + alignment - 1

	if size > max(int) - overhead {
		return 0, Allocator_Error.Overflow
	}

	return u64(size + overhead), {}
}

allocate :: proc(
	source: Binding,
	size: int,
	alignment: int = mem.DEFAULT_ALIGNMENT,
) -> ([]u8, Error) {
	if source._state == nil do return nil, Allocator_Error.Invalid_Handle
	return allocate_in_scope(source._state, source._state.default_scope, size, alignment, true)
}

allocate_in_scope :: proc(
	state: ^State,
	scope: Scope,
	size,
	alignment: int,
	zeroed: bool,
) -> ([]u8, Error) {
	cost, validation := allocation_cost(size, alignment)

	if validation != nil || cost == 0 do return nil, validation
	when ODIN_DEBUG || ODIN_TEST {
		ensure(!sync.atomic_load(&state.closed), "budget: an allocation from a closed Binding")
	}

	credited := same_scope(scope, state.default_scope)
	lease: Lease
	admission: Scope_Error
	sync.lock(&state.mu)
	if !retain_locked(state) {
		sync.unlock(&state.mu)
		return nil, Allocator_Error.Overflow
	}

	if credited do admission = take_credit(state, cost)
	sync.unlock(&state.mu)
	if !credited do lease, admission = reserve(scope, { bytes = cost })
	if admission != .None {
		record_failure(state, false, admission)
		release_state(state)
		return nil, admission
	}

	storage, ae := mem.alloc_bytes_non_zeroed(
		int(cost),
		max(alignment, align_of(Header)),
		state.backing,
	)

	if ae != nil ||
	   len(storage) != int(cost) ||
	   raw_data(storage) == nil ||
	   uintptr(raw_data(storage)) % uintptr(max(alignment, align_of(Header))) != 0 {
		// An error does not transfer disposal responsibility back to the
		// allocator. Release every reported grant before dropping its charge.
		if raw_data(storage) != nil do delete(storage, state.backing)
		if ae == nil do ae = .Out_Of_Memory
		refund(state, &lease, cost)
		record_failure(state, true, .None)
		release_state(state)
		return nil, ae
	}

	data := mem.align_forward(
		rawptr(uintptr(raw_data(storage)) + size_of(Header)),
		uintptr(alignment),
	)
	header := cast(^Header)(uintptr(data) - size_of(Header))
	header^ = {
		binding   = state,
		storage   = storage,
		data      = data,
		size      = size,
		alignment = alignment,
		cost      = cost,
		lease     = lease,
	}

	register_header(state, header, cost)
	result := (cast([^]u8)data)[:size]

	if zeroed do mem.zero_slice(result)
	return result, {}
}

// Returns cost to credit, or releases lease when the allocation had one.
refund :: proc(state: ^State, lease: ^Lease, cost: u64) {
	if lease._node != nil {
		release(lease)
		return
	}

	sync.lock(&state.mu)
	give_credit(state, cost)
	sync.unlock(&state.mu)
}

register_header :: proc(state: ^State, header: ^Header, cost: u64) {
	sync.lock(&state.mu)
	defer sync.unlock(&state.mu)
	assert(state.registered < max(int))
	header.next = state.first
	if state.first != nil {
		state.first.previous = header
		header_seal(state, state.first)
	}

	header_seal(state, header)
	state.first = header
	state.registered += 1
	state.stats.allocations += 1
	state.stats.backing_bytes += cost
	state.stats.peak_backing_bytes = max(state.stats.peak_backing_bytes, state.stats.backing_bytes)
}

record_failure :: proc(state: ^State, allocation: bool, rejection: Scope_Error) {
	sync.lock(&state.mu)
	defer sync.unlock(&state.mu)
	if allocation {
		if state.stats.allocation_failures < max(u64) do state.stats.allocation_failures += 1
	} else {
		if state.stats.rejected < max(u64) do state.stats.rejected += 1
		state.stats.last_rejection = rejection
		if thread_refusals.count < max(u64) do thread_refusals.count += 1
		thread_refusals.last = rejection
	}
}

// Successful free removes provenance before calling the backing allocator, then
// releases its lease after the backing has actually been returned. A valid
// backing Free must succeed; non-consuming operational errors preserve ownership.
deallocate :: proc(source: Binding, whole_base: rawptr) -> Error {
	if whole_base == nil do return {}
	if source._state == nil do return Allocator_Error.Invalid_Handle
	state := source._state
	header := header_of(state, whole_base)

	if header == nil do return Allocator_Error.Invalid_Pointer
	return free_header(state, header)
}

free_header :: proc(state: ^State, header: ^Header) -> Error {
	storage, lease := header.storage, header.lease
	cost := header.cost
	unregister_header(state, header)
	error := delete(storage, state.backing)

	if error != nil {
		// Standard backing failure is non-consuming. Keep header/lease/ref alive.
		reregister_header(state, header)
		return error
	}

	sync.lock(&state.mu)
	state.stats.allocations -= 1
	state.stats.backing_bytes -= cost
	if lease._node == nil do give_credit(state, cost)
	sync.unlock(&state.mu)
	if lease._node != nil do release(&lease)
	release_state(state)
	return {}
}

unregister_header :: proc(state: ^State, header: ^Header) {
	sync.lock(&state.mu)
	defer sync.unlock(&state.mu)
	if header.previous != nil {
		header.previous.next = header.next
		header_seal(state, header.previous)
	} else {
		state.first = header.next
	}

	if header.next != nil {
		header.next.previous = header.previous
		header_seal(state, header.next)
	}

	header.previous, header.next, header.binding = nil, nil, nil
	header_seal(state, header)
	state.registered -= 1
}

reregister_header :: proc(state: ^State, header: ^Header) {
	sync.lock(&state.mu)
	defer sync.unlock(&state.mu)
	header.binding = state
	header.next = state.first
	if state.first != nil {
		state.first.previous = header
		header_seal(state, state.first)
	}

	header_seal(state, header)
	state.first = header
	state.registered += 1
}

// Resizing uses allocate/copy/free, charging the complete temporary overlap.
// Failed admission/allocation preserves the original bytes, owner and scope.
resize :: proc(
	source: Binding,
	previous: []u8,
	size: int,
	alignment: int = mem.DEFAULT_ALIGNMENT,
) -> ([]u8, Error) {
	if source._state == nil do return nil, Allocator_Error.Invalid_Handle
	if raw_data(previous) == nil {
		if len(previous) != 0 do return nil, Allocator_Error.Invalid_Argument
		return allocate(source, size, alignment)
	}

	header := header_of(source._state, raw_data(previous))

	if header == nil do return nil, Allocator_Error.Invalid_Pointer
	if len(previous) != header.size do return nil, Allocator_Error.Invalid_Argument
	return resize_header(source._state, header, size, alignment, true)
}

resize_header :: proc(
	state: ^State,
	header: ^Header,
	size,
	alignment: int,
	zeroed: bool,
) -> ([]u8, Error) {
	_, validation := allocation_cost(size, alignment)

	if validation != nil do return nil, validation
	if size == 0 do return nil, free_header(state, header)
	result, error := allocate_in_scope(state, header_scope(state, header), size, alignment, zeroed)

	if error != nil do return nil, error
	copy(result, (cast([^]u8)header.data)[:header.size])
	freed := free_header(state, header)

	if freed != nil {
		// A backing allocator that cannot release valid storage is unsuitable
		// for transactional resize. Failure to discard this temporary is fatal.
		temporary := header_of(state, raw_data(result))
		discarded := free_header(state, temporary)

		ensure(discarded == nil, "budget: a backing that cannot free a fresh allocation")
		return nil, freed
	}

	return result, {}
}
