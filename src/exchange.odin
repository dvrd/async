package async

import "http"
import "core:mem"
import "budget"
import "owned"

Exchange_State :: enum {
	Uninitialized,
	Awaiting_Head,
	Producing,
	Finishing,
	Complete,
	Cancelled,
	Failed,
}

Exchange_Submit_Result :: enum {
	Accepted,
	Backpressure,
	Closed,
	Invalid,
	Body_Forbidden,
	Length_Exceeded,
	Limit_Exceeded,
	Budget_Rejected,
}

// Slots of an Exchange_Body when Exchange_Config.chunk_capacity is zero.
EXCHANGE_DEFAULT_CHUNK_CAPACITY :: 4

// Retained backing bytes of an Exchange_Body when
// Exchange_Config.max_retained_bytes is zero.
EXCHANGE_DEFAULT_MAX_RETAINED_BYTES :: 64 * 1024

// The limits of one Exchange_Body. They are independent of each other.
Exchange_Config :: struct {
	// Body chunks held at once, at least one. Zero is
	// EXCHANGE_DEFAULT_CHUNK_CAPACITY.
	chunk_capacity:         int,
	// Body bytes held at once. Negative is refused. Zero is
	// EXCHANGE_DEFAULT_MAX_RETAINED_BYTES.
	max_retained_bytes:     int,
	// Body bytes the response may produce in all, declared or sent. Negative
	// is refused. Zero is HTTP_DEFAULT_MAX_BODY_SIZE.
	max_response_body_bytes: i64,
	// Bytes of the response's header names and values, at most
	// HTTP_MAX_HEADER_SIZE. Negative is refused. Zero is HTTP_MAX_HEADER_SIZE.
	max_header_bytes:       int,
	// Header fields of the response, at most HTTP_MAX_HEADERS. Negative is
	// refused. Zero is HTTP_MAX_HEADERS.
	max_headers:            int,
	// The retained hierarchy that charges the exchange. Zero is unmanaged:
	// nothing is charged.
	scope:                  budget.Scope,
}

// A response body a handler produces. Named Exchange_Body because Exchange
// alone would read as the client's exchange.
//
// One serialized application request/response lifetime. It stores only the
// request method; no borrowed request arena, socket or stream table is retained.
// Do not copy owning values, mutate internal fields or call concurrently.
Exchange_Body :: struct {
	state:            Exchange_State,
	request_method:   http.Method,
	response_status:  int,
	produced_bytes:   i64,
	// Why exchange_fail ended it: an HTTP_Error such as Invalid_Content_Length.
	failure:          Error,
	_config:          Exchange_Config,
	_allocator:       mem.Allocator,
	_head:            http.Response_Head,
	_head_storage:    []u8,
	_body:            owned.Queue,
	_body_allowed:    bool,
	_managed:         bool,
	// The exchange's operation: its scope and the Binding that charges it.
	_tree:            budget.Scope_Tree,
	_stream:          budget.Lease,
	_charges:         []budget.Lease,
	_admission_error: budget.Scope_Error,
	// Told when the producer gives the consumer something to act on
	// (exchange_notify_set); nil tells nobody.
	_notify:          Exchange_Notify,
	_notify_user:     rawptr,
}

// Called when an exchange's producer committed its head, submitted a chunk,
// finished, cancelled or failed it.
Exchange_Notify :: #type proc(user: rawptr)

// Asks for notify(user) whenever the producer gives the consumer something to
// act on: exchange_respond, an accepted exchange_submit, exchange_finish,
// exchange_cancel or exchange_fail. A consumer that serves many exchanges
// learns which ones moved, wherever the producer ran, instead of looking at
// every one. The consumer's own calls (release, take, complete) tell nobody.
// nil stops it; exchange_destroy clears it.
exchange_notify_set :: proc(exchange: ^Exchange_Body, notify: Exchange_Notify, user: rawptr) {
	exchange._notify, exchange._notify_user = notify, user
}

// Tells the consumer (exchange_notify_set) the exchange moved.
exchange_notify :: proc(exchange: ^Exchange_Body) {
	if exchange._notify != nil {
		exchange._notify(exchange._notify_user)
	}
}

exchange_init :: proc(
	exchange: ^Exchange_Body,
	method: http.Method,
	config: Exchange_Config = {},
	allocator := context.allocator,
) -> Error {
	if exchange == nil || exchange.state != .Uninitialized {
		return .Wrong_Phase
	}

	if http.method_text(method) == "" || allocator.procedure == nil {
		return General_Error.Invalid_Config
	}

	limits := config

	if limits.chunk_capacity == 0 {
		limits.chunk_capacity = EXCHANGE_DEFAULT_CHUNK_CAPACITY
	}

	if limits.max_retained_bytes == 0 {
		limits.max_retained_bytes = EXCHANGE_DEFAULT_MAX_RETAINED_BYTES
	}

	if limits.max_response_body_bytes == 0 {
		limits.max_response_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	}

	if limits.max_header_bytes == 0 {
		limits.max_header_bytes = http.MAX_HEADER_SIZE
	}

	if limits.max_headers == 0 {
		limits.max_headers = http.MAX_HEADERS
	}

	if limits.chunk_capacity < 1 { return General_Error.Invalid_Config }
	if limits.max_retained_bytes < 0 { return General_Error.Invalid_Config }
	if limits.max_response_body_bytes < 0 { return General_Error.Invalid_Config }
	if limits.max_header_bytes < 0 { return General_Error.Invalid_Config }
	if limits.max_header_bytes > http.MAX_HEADER_SIZE { return General_Error.Invalid_Config }
	if limits.max_headers < 0 { return General_Error.Invalid_Config }
	if limits.max_headers > http.MAX_HEADERS { return General_Error.Invalid_Config }

	if limits.chunk_capacity > max(int) / size_of(owned.Chunk) {
		return General_Error.Invalid_Config
	}

	if limits.chunk_capacity > max(int) / size_of(budget.Lease) {
		return General_Error.Invalid_Config
	}

	candidate := Exchange_Body {
		state          = .Awaiting_Head,
		request_method = method,
		_config        = limits,
		_allocator     = allocator,
	}

	if error := exchange_prepare_resources(&candidate); error != nil {
		exchange_release_storage(&candidate)
		return error
	}

	slots, error := exchange_allocate_slice(&candidate, owned.Chunk, limits.chunk_capacity)

	if error != nil {
		exchange_release_storage(&candidate)
		return error
	}

	candidate._body = {
		slots      = slots,
		byte_limit = limits.max_retained_bytes,
		allocator  = candidate._allocator,
	}

	if candidate._managed {
		charges, allocation := exchange_allocate_slice(
			&candidate,
			budget.Lease,
			limits.chunk_capacity,
		)

		if allocation != nil {
			exchange_release_storage(&candidate)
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
exchange_respond :: proc(exchange: ^Exchange_Body, head: http.Response_Head) -> Error {
	if exchange == nil || exchange.state != .Awaiting_Head {
		return .Wrong_Phase
	}

	if head.status < 200 {
		return HTTP_Error.Invalid_Status
	}

	// A 426 names the protocols it requires in Upgrade (RFC 9110 section
	// 15.5.22). The HTTP/1 encoders require the field and write it; an adapter
	// for a later version leaves it out, as it does every connection field.
	if error := http.response_head_validate(
		head,
		exchange._config.max_header_bytes,
		exchange._config.max_headers,
		head.status == 426,
	); error != nil {
		return http_cause(error)
	}

	body_allowed := http.response_body_allowed(
		head.status,
		http.method_text(exchange.request_method),
	)

	if body_allowed && head.content_length > exchange._config.max_response_body_bytes {
		return HTTP_Error.Body_Oversized
	}

	// Validation has bounded the sum to max_header_bytes, before any allocation.
	bytes := 0

	for header in head.headers {
		bytes += len(header.name) + len(header.value)
	}

	headers, header_error := exchange_allocate_slice(exchange, http.Header, len(head.headers))

	if header_error != nil {
		return header_error
	}

	storage, storage_error := exchange_allocate_slice(exchange, u8, bytes)

	if storage_error != nil {
		delete(headers, exchange._allocator)
		return storage_error
	}

	at := 0

	for header, index in head.headers {
		name_at := at
		at += copy(storage[at:], header.name)
		value_at := at
		at += copy(storage[at:], header.value)
		headers[index] = { string(storage[name_at:value_at]), string(storage[value_at:at]) }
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
	exchange_notify(exchange)

	return {}
}

// All rejection paths preserve the caller's owner. Total content length counts
// payload bytes, while the underlying queue separately charges retained backing.
exchange_submit :: proc(exchange: ^Exchange_Body, chunk: ^owned.Chunk) -> Exchange_Submit_Result {
	return exchange_submit_backing(exchange, chunk, {})
}

exchange_submit_backing :: proc(
	exchange: ^Exchange_Body,
	chunk: ^owned.Chunk,
	backing: Exchange_Backing,
) -> Exchange_Submit_Result {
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

	if bytes > exchange._config.max_response_body_bytes - exchange.produced_bytes {
		return .Limit_Exceeded
	}

	if exchange._head.content_length >= 0 &&
	   bytes > exchange._head.content_length - exchange.produced_bytes {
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

	if queue.count == len(queue.slots) { return .Backpressure }
	if len(chunk.storage) > queue.byte_limit - queue.retained_bytes { return .Backpressure }

	admission, result := exchange_admit_backing(exchange, chunk, backing)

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
	// Before the old scope's release, whose callbacks may destroy the
	// exchange: nothing touches it after that.
	exchange_notify(exchange)
	budget.release_scope(&admission.previous)

	return .Accepted
}

// Production completion is distinct from transport completion. Retained chunks
// are not released here; a consumer must explicitly release its final-use data.
exchange_finish :: proc(exchange: ^Exchange_Body) -> Error {
	if exchange == nil {
		return .Wrong_Phase
	}

	if exchange.state == .Finishing {
		return {}
	}

	if exchange.state != .Producing {
		return .Wrong_Phase
	}

	if exchange._body_allowed &&
	   exchange._head.content_length >= 0 &&
	   exchange.produced_bytes != exchange._head.content_length {
		exchange_fail(exchange, .Invalid_Content_Length)
		return HTTP_Error.Invalid_Content_Length
	}

	exchange.state = .Finishing
	exchange_notify(exchange)

	return {}
}

// These views are borrowed and immutable. They expire on exchange_complete, exchange_cancel,
// exchange_fail or exchange_destroy; a body view additionally expires on exchange_release_body.
// Copying the returned head does not transfer ownership of its headers/strings.
exchange_head :: proc(exchange: ^Exchange_Body) -> (http.Response_Head, bool) {
	if !exchange_serving(exchange) {
		return {}, false
	}

	return exchange._head, true
}

exchange_body :: proc(exchange: ^Exchange_Body) -> ([]u8, bool) {
	if !exchange_serving(exchange) {
		return nil, false
	}

	return owned.queue_front(&exchange._body)
}

exchange_release_body :: proc(exchange: ^Exchange_Body) -> bool {
	if !exchange_serving(exchange) {
		return false
	}

	if exchange._body.count == 0 {
		return false
	}

	charge: budget.Lease

	if exchange._managed {
		index := exchange._body.head
		charge = exchange._charges[index]
		exchange._charges[index] = {}
	}

	// Release callbacks may reenter terminal teardown. Touch no exchange after
	// invoking them; the detached charge persists through physical release.
	released := owned.queue_release_front(&exchange._body)
	budget.release(&charge)

	return released
}

// The front body chunk itself, borrowed as exchange_body's view is: for a
// consumer that decides by its storage and allocator whether to take it
// (exchange_take_body). False when no chunk waits.
exchange_body_chunk :: proc(exchange: ^Exchange_Body) -> (^owned.Chunk, bool) {
	if !exchange_serving(exchange) || exchange._body.count == 0 {
		return nil, false
	}

	return &exchange._body.slots[exchange._body.head], true
}

// Moves the front body chunk into destination, which must hold none, instead
// of releasing it: the consumer sends the chunk's own storage and frees it
// when sent. charge is the exchange's charge for it, now the caller's: release
// it once the chunk is charged elsewhere, or give it back with
// exchange_return_body. False, nothing moved, when no chunk waits.
exchange_take_body :: proc(
	exchange: ^Exchange_Body,
	destination: ^owned.Chunk,
) -> (
	charge: budget.Lease,
	ok: bool,
) {
	if !exchange_serving(exchange) || exchange._body.count == 0 {
		return {}, false
	}

	index := exchange._body.head

	if !owned.queue_take_front(&exchange._body, destination) {
		return {}, false
	}

	if exchange._managed {
		charge = exchange._charges[index]
		exchange._charges[index] = {}
	}

	return charge, true
}

// Puts back a chunk exchange_take_body took, with its charge, in front of the
// body: the consumer could not send it. Always room, as the chunk left it.
exchange_return_body :: proc(
	exchange: ^Exchange_Body,
	source: ^owned.Chunk,
	charge: budget.Lease,
) {
	returned := owned.queue_return_front(&exchange._body, source)
	assert(returned == .Accepted)

	if exchange._managed {
		exchange._charges[exchange._body.head] = charge
	}
}

exchange_serving :: proc(exchange: ^Exchange_Body) -> bool {
	return exchange != nil && (exchange.state == .Producing || exchange.state == .Finishing)
}

exchange_retained_bytes :: proc(exchange: ^Exchange_Body) -> int {
	if exchange == nil {
		return 0
	}

	return exchange._body.retained_bytes
}

// The driver calls exchange_complete only after consuming the head and finishing final
// use of all chunks. This is not itself evidence of remote application delivery.
exchange_complete :: proc(exchange: ^Exchange_Body) -> Error {
	if exchange == nil || exchange.state != .Finishing {
		return .Wrong_Phase
	}

	if exchange._body.count != 0 {
		return .Wrong_Phase
	}

	exchange.state = .Complete
	exchange_release_storage(exchange)

	return {}
}

exchange_cancel :: proc(exchange: ^Exchange_Body) -> bool {
	if !exchange_active(exchange) {
		return false
	}

	exchange.state = .Cancelled
	// Before the release, whose callbacks may destroy the exchange.
	exchange_notify(exchange)
	exchange_release_storage(exchange)

	return true
}

exchange_fail :: proc(exchange: ^Exchange_Body, reason: Error) -> bool {
	if !exchange_active(exchange) || reason == nil {
		return false
	}

	exchange.failure = reason
	exchange.state = .Failed
	// Before the release, whose callbacks may destroy the exchange.
	exchange_notify(exchange)
	exchange_release_storage(exchange)

	return true
}

exchange_destroy :: proc(exchange: ^Exchange_Body) {
	if exchange == nil {
		return
	}

	// Move ownership to locals before callbacks. Reentrant teardown sees an
	// empty owner and cannot release accepted chunks or metadata twice.
	old := exchange^
	exchange^ = {}
	exchange_release_storage(&old)
}

exchange_active :: proc(exchange: ^Exchange_Body) -> bool {
	return(
		exchange != nil &&
		(
			exchange.state == .Awaiting_Head ||
				exchange.state == .Producing ||
				exchange.state == .Finishing
		) \
	)
}

exchange_release_storage :: proc(exchange: ^Exchange_Body) {
	queue := exchange._body
	headers, storage, allocator := exchange._head.headers, exchange._head_storage,
		exchange._allocator
	charges, tree, stream := exchange._charges, exchange._tree, exchange._stream
	exchange._body = {}
	exchange._head = {}
	exchange._head_storage = nil
	exchange._allocator = {}
	exchange._charges = nil
	exchange._tree = {}
	exchange._stream = {}
	exchange._managed = false
	// All owners detach before callbacks; reentrant teardown is harmless.
	owned.queue_destroy(&queue)

	for &charge in charges {
		budget.release(&charge)
	}

	if allocator.procedure != nil {
		delete(headers, allocator)
		delete(storage, allocator)
		delete(charges, allocator)
	}

	budget.scope_tree_close(&tree)
	budget.release(&stream)
}

// Custom chunks identify individually charged whole backing, or assert that
// release physically frees the entire storage. Return-to-pool is not a free.
// Storage already charged within a scope covering the exchange's scope, such
// as an arena charged to it, sets allocator_scope and is not charged again.
Exchange_Backing :: budget.Chunk_Backing

exchange_prepare_resources :: proc(item: ^Exchange_Body) -> Error {
	if item._config.scope == (budget.Scope{}) {
		return {}
	}

	item._managed = true
	lease, error := budget.reserve(item._config.scope, { streams = 1 })

	if error != .None {
		return error
	}

	item._stream = lease
	// A managed allocator must already charge a scope covering the exchange's;
	// any other allocator gets a Binding on the exchange's scope.
	allocator, allocation := budget.scope_tree_adopt_operation(
		&item._tree,
		item._config.scope,
		item._allocator,
	)

	if allocation != nil {
		return exchange_resource_error(allocation)
	}

	item._allocator = allocator

	return {}
}

exchange_allocate_slice :: proc(item: ^Exchange_Body, $T: typeid, count: int) -> ([]T, Error) {
	if count < 0 || count > max(int) / size_of(T) {
		return nil, General_Error.Invalid_Config
	}

	// A managed allocator reports the scope's refusal rather than Out_Of_Memory.
	bytes, error := budget.allocate_pinned(item._allocator, count * size_of(T), align_of(T))

	if error != nil {
		return nil, exchange_resource_error(error)
	}

	return (cast([^]T)raw_data(bytes))[:count], {}
}

exchange_resource_error :: proc(error: budget.Error) -> Error {
	switch cause in error {
	case budget.Scope_Error:
		// A scope the caller configured wrongly is not a refusal, nor is the
		// scope's own allocation.
		#partial switch cause {
		case .Invalid_Config, .Invalid_Handle, .Foreign_Root:
			return General_Error.Invalid_Config
		case .Allocation_Failed:
			return mem.Allocator_Error.Out_Of_Memory
		}

		return cause
	case mem.Allocator_Error:
		return cause
	case budget.Allocator_Error:
		#partial switch cause {
		case .Overflow:
			return Budget_Scope_Error.Overflow
		case .Invalid_Config, .Invalid_Argument, .Invalid_Handle:
			return General_Error.Invalid_Config
		}
	}

	return mem.Allocator_Error.Out_Of_Memory
}

Exchange_Chunk_Admission :: struct {
	lease:    budget.Lease,
	previous: budget.Scope,
}

exchange_admit_backing :: proc(
	item: ^Exchange_Body,
	chunk: ^owned.Chunk,
	backing: Exchange_Backing,
) -> (Exchange_Chunk_Admission, Exchange_Submit_Result) {
	scope: budget.Scope
	if item._managed {
		scope = item._config.scope
	}

	lease, previous, error, rejection := budget.admit_chunk(
		scope,
		chunk.storage,
		chunk.allocator,
		chunk.release != nil,
		backing,
	)
	switch error {
	case .None:
	case .Invalid:
		return {}, .Invalid
	case .Budget_Rejected:
		item._admission_error = rejection
		return {}, .Budget_Rejected
	}

	return { lease = lease, previous = previous }, .Accepted
}

// Last scope rejection; local payload/queue limits remain separate results.
exchange_admission_error :: proc(item: ^Exchange_Body) -> budget.Scope_Error {
	if item == nil {
		return .Invalid_Handle
	}

	return item._admission_error
}
