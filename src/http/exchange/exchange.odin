package exchange

import http "shared:async/http"
import "core:mem"
import charged "shared:async/mem/budget"
import owned "shared:async/mem/owned"
import scopes "shared:async/sync/budget"

State :: enum {
	Uninitialized,
	Awaiting_Head,
	Producing,
	Finishing,
	Complete,
	Cancelled,
	Failed,
}
Error_Kind :: enum {
	None,
	Invalid_State,
	Invalid_Config,
	Invalid_Head,
	Allocation_Failed,
	Length_Mismatch,
	Pending_Body,
	Budget_Rejected,
}
Error :: struct {
	kind:       Error_Kind,
	protocol:   http.Error,
	allocation: mem.Allocator_Error,
	budget:     scopes.Error,
}
Submit_Result :: enum {
	Accepted,
	Backpressure,
	Closed,
	Invalid,
	Body_Forbidden,
	Length_Exceeded,
	Limit_Exceeded,
	Budget_Rejected,
}

Config :: struct {
	// Zero selects four slots, 64 KiB retained backing, 8 MiB total body,
	// 16 KiB header bytes and 128 headers. These are independent limits.
	chunk_capacity:                int,
	max_retained_bytes:            int,
	max_body_bytes:                i64,
	max_header_bytes, max_headers: int,
	// Optional retained hierarchy; zero preserves unmanaged compatibility.
	scope:                         scopes.Scope,
}

// One serialized application request/response lifetime. It stores only the
// request method; no borrowed request arena, socket or stream table is retained.
// Do not copy owning values, mutate internal fields or call concurrently.
Exchange :: struct {
	state:            State,
	request_method:   http.Method,
	response_status:  int,
	produced_bytes:   i64,
	failure:          http.Error,
	_config:          Config,
	_allocator:       mem.Allocator,
	_head:            http.Response_Head,
	_head_storage:    []u8,
	_body:            owned.Queue,
	_body_allowed:    bool,
	_managed:         bool,
	_binding:         charged.Binding,
	_stream:          scopes.Lease,
	_charges:         []scopes.Lease,
	_admission_error: scopes.Error,
}

init :: proc(exchange: ^Exchange, method: http.Method, config: Config = {}, allocator := context.allocator) -> Error {
	if exchange == nil || exchange.state != .Uninitialized {
		return {kind = .Invalid_State}
	}

	if http.method_text(method) == "" || allocator.procedure == nil {
		return {kind = .Invalid_Config}
	}

	limits := config

	if limits.chunk_capacity == 0 {
		limits.chunk_capacity = 4
	}

	if limits.max_retained_bytes == 0 {
		limits.max_retained_bytes = 64 * 1024
	}

	if limits.max_body_bytes == 0 {
		limits.max_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	}

	if limits.max_header_bytes == 0 {
		limits.max_header_bytes = http.MAX_HEADER_SIZE
	}

	if limits.max_headers == 0 {
		limits.max_headers = http.MAX_HEADERS
	}

	if limits.chunk_capacity < 1 ||
	   limits.max_retained_bytes < 0 ||
	   limits.max_body_bytes < 0 ||
	   limits.max_header_bytes < 0 ||
	   limits.max_header_bytes > http.MAX_HEADER_SIZE ||
	   limits.max_headers < 0 ||
	   limits.max_headers > http.MAX_HEADERS {
		return {kind = .Invalid_Config}
	}

	if limits.chunk_capacity > max(int) / size_of(owned.Chunk) ||
	   limits.chunk_capacity > max(int) / size_of(scopes.Lease) {
		return {kind = .Invalid_Config}
	}

	candidate := Exchange {
		state          = .Awaiting_Head,
		request_method = method,
		_config        = limits,
		_allocator     = allocator,
	}

	if error := prepare_resources(&candidate); error.kind != .None {
		release_storage(&candidate)
		return error
	}

	slots, error := allocate_slice(&candidate, owned.Chunk, limits.chunk_capacity)

	if error.kind != .None {
		release_storage(&candidate)
		return error
	}

	candidate._body = {
		slots      = slots,
		byte_limit = limits.max_retained_bytes,
		allocator  = candidate._allocator,
	}

	if candidate._managed {
		charges, allocation := allocate_slice(&candidate, scopes.Lease, limits.chunk_capacity)

		if allocation.kind != .None {
			release_storage(&candidate)
			return allocation
		}

		candidate._charges = charges
	}

	exchange^ = candidate

	return {}
}

// Commit one final response head. Both header table and strings are copied into
// bounded storage, so the application's request/header arena can end afterward.
// Invalid input or allocation failure leaves exchange Awaiting_Head, unchanged.
respond :: proc(exchange: ^Exchange, head: http.Response_Head) -> Error {
	if exchange == nil || exchange.state != .Awaiting_Head {
		return {kind = .Invalid_State}
	}

	if head.status < 200 {
		return {kind = .Invalid_Head, protocol = {kind = .Invalid_Status}}
	}

	// A 426 names the protocols it requires in Upgrade (RFC 9110 section
	// 15.5.22). The HTTP/1 encoders require the field and write it; an adapter
	// for a later version leaves it out, as it does every connection field.
	if error := http.response_head_validate(
		head,
		exchange._config.max_header_bytes,
		exchange._config.max_headers,
		head.status == 426,
	); error.kind != .None {
		return {kind = .Invalid_Head, protocol = error}
	}

	body_allowed := http.response_body_allowed(head.status, http.method_text(exchange.request_method))

	if body_allowed && head.content_length > exchange._config.max_body_bytes {
		return {kind = .Invalid_Head, protocol = {kind = .Body_Oversized}}
	}

	// Validation has bounded the sum to max_header_bytes, before any allocation.
	bytes := 0

	for header in head.headers {
		bytes += len(header.name) + len(header.value)
	}

	headers, header_error := allocate_slice(exchange, http.Header, len(head.headers))
	if header_error.kind != .None {
		return header_error
	}
	storage, storage_error := allocate_slice(exchange, u8, bytes)

	if storage_error.kind != .None {
		delete(headers, exchange._allocator)
		return storage_error
	}

	at := 0

	for header, index in head.headers {
		name_at := at
		at += copy(storage[at:], header.name)
		value_at := at
		at += copy(storage[at:], header.value)
		headers[index] = {string(storage[name_at:value_at]), string(storage[value_at:at])}
	}

	exchange._head = {
		status         = head.status,
		headers        = headers,
		content_length = head.content_length,
	}

	exchange._head_storage = storage
	exchange._body_allowed = body_allowed
	exchange.response_status = head.status
	exchange.state = .Producing

	return {}
}

// All rejection paths preserve the caller's owner. Total content length counts
// payload bytes, while the underlying queue separately charges retained backing.
submit :: proc(exchange: ^Exchange, chunk: ^owned.Chunk) -> Submit_Result {
	return submit_backing(exchange, chunk, {})
}

submit_backing :: proc(exchange: ^Exchange, chunk: ^owned.Chunk, backing: Backing) -> Submit_Result {
	if exchange == nil || chunk == nil {
		return .Invalid
	}

	exchange._admission_error = .None

	if exchange.state != .Producing {
		return .Closed
	}

	if !owned.valid(chunk) {
		return .Invalid
	}

	if !exchange._body_allowed {
		return .Body_Forbidden
	}

	bytes := i64(len(chunk.data))

	if bytes > exchange._config.max_body_bytes - exchange.produced_bytes {
		return .Limit_Exceeded
	}

	if exchange._head.content_length >= 0 && bytes > exchange._head.content_length - exchange.produced_bytes {
		return .Length_Exceeded
	}

	queue := &exchange._body
	if queue.closed || len(queue.slots) == 0 {
		return .Closed
	}

	// A chunk larger than the queue ever holds is refused outright: draining
	// would never make room for it, so backpressure would never end.
	if len(chunk.storage) > queue.byte_limit {
		return .Limit_Exceeded
	}

	if queue.count == len(queue.slots) || len(chunk.storage) > queue.byte_limit - queue.retained_bytes {
		return .Backpressure
	}

	admission, result := admit_backing(exchange, chunk, backing)
	if result != .Accepted {
		return result
	}
	// No callback, allocation or fallible admission follows the budget change.
	// Serialized ownership and the validated free slot make this move infallible.
	index := (queue.head + queue.count) % len(queue.slots)
	cost := len(chunk.storage)
	// The move stays outside the assertion: a disabled assert drops its
	// argument, and the chunk with it.
	moved := owned.move(&queue.slots[index], chunk)
	assert(moved)
	queue.count += 1
	queue.retained_bytes += cost
	if exchange._managed {
		exchange._charges[index] = admission.lease
	}
	exchange.produced_bytes += bytes
	scopes.release_scope(&admission.previous)

	return .Accepted
}

// Production completion is distinct from transport completion. Retained chunks
// are not released here; a consumer must explicitly release its final-use data.
finish :: proc(exchange: ^Exchange) -> Error {
	if exchange == nil {
		return {kind = .Invalid_State}
	}

	if exchange.state == .Finishing {
		return {}
	}

	if exchange.state != .Producing {
		return {kind = .Invalid_State}
	}

	if exchange._body_allowed &&
	   exchange._head.content_length >= 0 &&
	   exchange.produced_bytes != exchange._head.content_length {
		fail(exchange, {kind = .Invalid_Content_Length})
		return {kind = .Length_Mismatch}
	}

	exchange.state = .Finishing

	return {}
}

// These views are borrowed and immutable. They expire on complete, cancel, fail
// or destroy; a body view additionally expires on release_body. Copying the
// returned head does not transfer ownership of its headers/strings.
head :: proc(exchange: ^Exchange) -> (http.Response_Head, bool) {
	if !serving(exchange) {
		return {}, false
	}

	return exchange._head, true
}
body :: proc(exchange: ^Exchange) -> ([]u8, bool) {
	if !serving(exchange) {
		return nil, false
	}

	return owned.queue_front(&exchange._body)
}
release_body :: proc(exchange: ^Exchange) -> bool {
	if !serving(exchange) {
		return false
	}

	if exchange._body.count == 0 {
		return false
	}

	charge: scopes.Lease

	if exchange._managed {
		index := exchange._body.head
		charge = exchange._charges[index]
		exchange._charges[index] = {}
	}

	// Release callbacks may reenter terminal teardown. Touch no exchange after
	// invoking them; the detached charge persists through physical release.
	released := owned.queue_release_front(&exchange._body)
	scopes.release(&charge)

	return released
}

@(private)
serving :: proc(exchange: ^Exchange) -> bool {
	return exchange != nil && (exchange.state == .Producing || exchange.state == .Finishing)
}

retained_bytes :: proc(exchange: ^Exchange) -> int {
	if exchange == nil {
		return 0
	}

	return exchange._body.retained_bytes
}

// The driver calls complete only after consuming the head and finishing final
// use of all chunks. This is not itself evidence of remote application delivery.
complete :: proc(exchange: ^Exchange) -> Error {
	if exchange == nil || exchange.state != .Finishing {
		return {kind = .Invalid_State}
	}

	if exchange._body.count != 0 {
		return {kind = .Pending_Body}
	}

	exchange.state = .Complete
	release_storage(exchange)

	return {}
}
cancel :: proc(exchange: ^Exchange) -> bool {
	if !active(exchange) {
		return false
	}

	exchange.state = .Cancelled
	release_storage(exchange)

	return true
}
fail :: proc(exchange: ^Exchange, reason: http.Error) -> bool {
	if !active(exchange) || reason.kind == .None {
		return false
	}

	exchange.failure = reason
	exchange.state = .Failed
	release_storage(exchange)

	return true
}
destroy :: proc(exchange: ^Exchange) {
	if exchange == nil {
		return
	}

	// Move ownership to locals before callbacks. Reentrant teardown sees an
	// empty owner and cannot release accepted chunks or metadata twice.
	old := exchange^
	exchange^ = {}
	release_storage(&old)
}

@(private)
active :: proc(exchange: ^Exchange) -> bool {
	return(
		exchange != nil &&
		(exchange.state == .Awaiting_Head || exchange.state == .Producing || exchange.state == .Finishing) \
	)
}
@(private)
release_storage :: proc(exchange: ^Exchange) {
	queue := exchange._body
	headers, storage, allocator := exchange._head.headers, exchange._head_storage, exchange._allocator
	charges, binding, stream := exchange._charges, exchange._binding, exchange._stream
	exchange._body = {}
	exchange._head = {}
	exchange._head_storage = nil
	exchange._allocator = {}
	exchange._charges = nil
	exchange._binding = {}
	exchange._stream = {}
	exchange._managed = false
	// All owners detach before callbacks; reentrant teardown is harmless.
	owned.queue_destroy(&queue)

	for &charge in charges {
		scopes.release(&charge)
	}

	if allocator.procedure != nil {
		delete(headers, allocator)
		delete(storage, allocator)
		delete(charges, allocator)
	}

	charged.release(&binding)
	scopes.release(&stream)
}

// Custom chunks identify individually charged whole backing, or assert that
// release physically frees the entire storage. Return-to-pool is not a free.
// Normal allocator-owned chunks carry provenance and use the default value.
Backing :: struct {
	allocator:             mem.Allocator,
	allocator_scope:       scopes.Scope,
	release_frees_storage: bool,
}

@(private)
prepare_resources :: proc(item: ^Exchange) -> Error {
	if item._config.scope == (scopes.Scope{}) {
		return {}
	}
	item._managed = true
	lease, error := scopes.reserve(item._config.scope, {streams = 1})
	if error != .None {
		return {kind = .Budget_Rejected, budget = error}
	}
	item._stream = lease
	binding: charged.Binding
	allocation: charged.Error

	if charged.is_managed_allocator(item._allocator) {
		scope, valid := charged.allocator_scope(item._allocator)
		if !valid || !scopes.covers(scope, item._config.scope) {
			return {kind = .Invalid_Config}
		}
		binding, allocation = charged.retain_allocator(item._allocator)
	} else {
		if .Free not_in mem.query_features(item._allocator) {
			return {kind = .Invalid_Config}
		}
		binding, allocation = charged.create(item._config.scope, {backing = item._allocator})
	}

	if allocation.kind != .None {
		return resource_error(allocation)
	}
	item._binding, item._allocator = binding, charged.allocator(binding)

	return {}
}

@(private)
allocate_slice :: proc(item: ^Exchange, $T: typeid, count: int) -> ([]T, Error) {
	if count < 0 || count > max(int) / size_of(T) {
		return nil, {kind = .Invalid_Config}
	}

	if item._managed {
		bytes, error := charged.allocate(item._binding, count * size_of(T), align_of(T))
		if error.kind != .None {
			return nil, resource_error(error)
		}
		return (cast([^]T)raw_data(bytes))[:count], {}
	}

	data, error := make([]T, count, item._allocator)
	if error != nil {
		return nil, {kind = .Allocation_Failed, allocation = error}
	}

	if count > 0 && raw_data(data) == nil {
		return nil, {kind = .Allocation_Failed, allocation = .Out_Of_Memory}
	}

	return data, {}
}

@(private)
resource_error :: proc(error: charged.Error) -> Error {
	if error.kind == .Budget_Rejected {
		return {kind = .Budget_Rejected, budget = error.budget}
	}
	if error.kind == .Overflow {
		return {kind = .Budget_Rejected, budget = .Overflow}
	}

	if error.kind == .Invalid_Config || error.kind == .Invalid_Argument || error.kind == .Invalid_Handle {
		return {kind = .Invalid_Config}
	}

	return {kind = .Allocation_Failed, allocation = error.allocation}
}

@(private)
Chunk_Admission :: struct {
	lease:    scopes.Lease,
	previous: scopes.Scope,
}

@(private)
admit_backing :: proc(item: ^Exchange, chunk: ^owned.Chunk, backing: Backing) -> (Chunk_Admission, Submit_Result) {
	modes := 0
	if backing.allocator.procedure != nil {
		modes += 1
	}
	if backing.allocator_scope != (scopes.Scope{}) {
		modes += 1
	}
	if backing.release_frees_storage {
		modes += 1
	}
	if modes > 1 {
		return {}, .Invalid
	}
	zero_backing := len(chunk.storage) == 0 && raw_data(chunk.storage) == nil
	if !item._managed || zero_backing {
		return {}, .Accepted
	}
	allocator := chunk.allocator

	if backing.allocator_scope != (scopes.Scope{}) {
		if charged.is_managed_allocator(allocator) {
			return {}, .Invalid
		}
		if !scopes.covers(backing.allocator_scope, item._config.scope) {
			return {}, .Invalid
		}
		return {}, .Accepted
	}

	if chunk.release != nil {
		if modes == 0 {
			return {}, .Invalid
		}
		allocator = backing.allocator
	} else if modes != 0 {
		return {}, .Invalid
	}

	if charged.is_managed_allocator(allocator) {
		return admit_managed(item, chunk, allocator)
	}
	if chunk.release != nil && !backing.release_frees_storage {
		return {}, .Invalid
	}
	if chunk.release == nil && known_cached_allocator(allocator) {
		return {}, .Invalid
	}
	lease, error := scopes.reserve(item._config.scope, {bytes = u64(len(chunk.storage))})

	if error != .None {
		item._admission_error = error
		return {}, .Budget_Rejected
	}

	return {lease = lease}, .Accepted
}

@(private)
admit_managed :: proc(
	item: ^Exchange,
	chunk: ^owned.Chunk,
	allocator: mem.Allocator,
) -> (
	Chunk_Admission,
	Submit_Result,
) {
	if len(chunk.storage) == 0 && raw_data(chunk.storage) == nil {
		return {}, .Accepted
	}
	info, valid := charged.allocation_info(allocator, raw_data(chunk.storage))
	if !valid || info.size != len(chunk.storage) {
		return {}, .Invalid
	}
	if scopes.covers(info.scope, item._config.scope) {
		return {}, .Accepted
	}
	previous, retained := scopes.retain_scope(info.scope)
	if retained != .None {
		item._admission_error = retained
		return {}, .Budget_Rejected
	}
	error := charged.rebind_allocation(allocator, raw_data(chunk.storage), item._config.scope)
	if error.kind != .None {
		scopes.release_scope(&previous)
		item._admission_error = error.budget
		return {}, .Budget_Rejected
	}
	// Hold old scope through the infallible commit, preventing metadata-free
	// callback reentry after validation but before the source owner moves.
	return {previous = previous}, .Accepted
}

// Last scope rejection; local payload/queue limits remain separate results.
admission_error :: proc(item: ^Exchange) -> scopes.Error {
	if item == nil {
		return .Invalid_Handle
	}

	return item._admission_error
}

// Callback-free identities for common aggregating allocators. Other normal
// allocators still promise individually/physically released whole backing.
@(private)
known_cached_allocator :: proc(allocator: mem.Allocator) -> bool {
	return(
		allocator.procedure == mem.arena_allocator_proc ||
		allocator.procedure == mem.dynamic_arena_allocator_proc ||
		allocator.procedure == mem.scratch_allocator_proc ||
		allocator.procedure == mem.stack_allocator_proc \
	)
}
