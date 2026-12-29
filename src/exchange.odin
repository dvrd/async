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

EXCHANGE_DEFAULT_CHUNK_CAPACITY :: 4

EXCHANGE_DEFAULT_MAX_RETAINED_BYTES :: 64 * 1024

Exchange_Config :: struct {
	chunk_capacity:         int,
	max_retained_bytes:     int,
	max_response_body_bytes: i64,
	max_header_bytes:       int,
	max_headers:            int,
	scope:                  budget.Scope,
}

Exchange_Body :: struct {
	state:            Exchange_State,
	request_method:   http.Method,
	response_status:  HTTP_Status,
	produced_bytes:   i64,
	failure:          Error,
	_config:          Exchange_Config,
	_allocator:       mem.Allocator,
	_head:            http.Response_Head,
	_head_storage:    []u8,
	_body:            owned.Queue,
	_body_allowed:    bool,
	_managed:         bool,
	_tree:            budget.Scope_Tree,
	_stream:          budget.Lease,
	_charges:         []budget.Lease,
	_admission_error: budget.Scope_Error,
	_store:           ^Exchange_Store,
	_notify:          Exchange_Notify,
	_notify_user:     rawptr,
}

Exchange_Notify :: #type proc(user: rawptr)

exchange_notify_set :: proc(exchange: ^Exchange_Body, notify: Exchange_Notify, user: rawptr) {
	exchange._notify, exchange._notify_user = notify, user
}

exchange_bind :: proc(exchange: ^Exchange_Body, store: ^Exchange_Store) {
	assert(exchange_bindable(exchange))
	assert(store != nil && !store.ended)
	exchange._store = store

	for exchange_release_body(exchange) {}
}

exchange_bindable :: proc(exchange: ^Exchange_Body) -> bool {
	return exchange_serving(exchange) && exchange._store == nil
}

exchange_unbind :: proc(exchange: ^Exchange_Body) {
	exchange._store = nil
}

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

exchange_respond :: proc(exchange: ^Exchange_Body, head: http.Response_Head) -> Error {
	if exchange == nil || exchange.state != .Awaiting_Head {
		return .Wrong_Phase
	}

	if int(head.status) < 200 {
		return HTTP_Error.Invalid_Status
	}

	if error := http.response_head_validate(
		head,
		exchange._config.max_header_bytes,
		exchange._config.max_headers,
		head.status == .Upgrade_Required,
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

	if len(chunk.storage) > queue.byte_limit {
		return .Limit_Exceeded
	}

	if exchange._store != nil {
		return exchange_submit_copy(exchange, chunk, backing)
	}

	if queue.count == len(queue.slots) { return .Backpressure }
	if len(chunk.storage) > queue.byte_limit - queue.retained_bytes { return .Backpressure }

	admission, result := exchange_admit_backing(exchange, chunk, backing)

	if result != .Accepted {
		return result
	}

	index := (queue.head + queue.count) % len(queue.slots)
	cost := len(chunk.storage)
	moved := owned.move(&queue.slots[index], chunk)
	assert(moved)
	queue.count += 1
	queue.retained_bytes += cost
	if exchange._managed {
		exchange._charges[index] = admission.lease
	}

	exchange.produced_bytes += bytes
	exchange_notify(exchange)
	budget.release_scope(&admission.previous)

	return .Accepted
}

exchange_submit_copy :: proc(
	exchange: ^Exchange_Body,
	chunk: ^owned.Chunk,
	backing: Exchange_Backing,
) -> Exchange_Submit_Result {
	store, queue := exchange._store, &exchange._body
	releases := chunk.release != nil

	if _, _, error, _ := budget.admit_chunk({}, chunk.storage, chunk.allocator, releases, backing);
	   error != .None {
		return .Invalid
	}

	if len(chunk.data) > store.most { return .Limit_Exceeded }
	if store.chunks >= len(queue.slots) { return .Backpressure }
	if len(chunk.data) > queue.byte_limit - store.held { return .Backpressure }

	if store.held > 0 && budget.block_tally_left(store.arena.pool) <= 0 {
		return .Backpressure
	}

	if refused := exchange_store_add(store, chunk.data); refused != nil {
		if rejection, scoped := refused.(budget.Scope_Error); scoped {
			exchange._admission_error = rejection
			return .Budget_Rejected
		}

		store.refused = true
		exchange_notify(exchange)
		return .Backpressure
	}

	exchange.produced_bytes += i64(len(chunk.data))
	exchange_notify(exchange)
	owned.destroy(chunk)

	return .Accepted
}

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

	released := owned.queue_release_front(&exchange._body)
	budget.release(&charge)

	return released
}

exchange_serving :: proc(exchange: ^Exchange_Body) -> bool {
	return exchange != nil && (exchange.state == .Producing || exchange.state == .Finishing)
}

exchange_retained_bytes :: proc(exchange: ^Exchange_Body) -> int {
	if exchange == nil {
		return 0
	}

	if exchange._store != nil {
		return exchange._store.held
	}

	return exchange._body.retained_bytes
}

exchange_complete :: proc(exchange: ^Exchange_Body) -> Error {
	if exchange == nil || exchange.state != .Finishing {
		return .Wrong_Phase
	}

	if exchange._body.count != 0 || exchange_store_waits(exchange._store) {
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
	exchange_notify(exchange)
	exchange_release_storage(exchange)

	return true
}

exchange_destroy :: proc(exchange: ^Exchange_Body) {
	if exchange == nil {
		return
	}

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
	exchange._store = nil
	exchange._tree = {}
	exchange._stream = {}
	exchange._managed = false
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

	bytes, error := budget.allocate_pinned(item._allocator, count * size_of(T), align_of(T))

	if error != nil {
		return nil, exchange_resource_error(error)
	}

	return (cast([^]T)raw_data(bytes))[:count], {}
}

exchange_resource_error :: proc(error: budget.Error) -> Error {
	switch cause in error {
	case budget.Scope_Error:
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

exchange_admission_error :: proc(item: ^Exchange_Body) -> budget.Scope_Error {
	if item == nil {
		return .Invalid_Handle
	}

	return item._admission_error
}
