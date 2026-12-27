package async

import "base:intrinsics"
import "base:sanitizer"
import "budget"
import "core:mem"
import "core:net"
import "core:strconv"
import "core:sync"
import "core:sys/posix"
import "core:time"
import http "http"
import http3 "http/v3"
import "quic"
import rt "runtime"

H3_Stream_Id :: struct {
	_state:      rawptr,
	_generation: u64,
}

H3_Early_Policy :: #type proc(request: ^H3_Request, user: rawptr) -> bool

H3_DEFAULT_TIMEOUT :: 30 * time.Second
H3_DEFAULT_CONNECTIONS :: http3.LISTENER_CONNECTIONS
H3_DEFAULT_REQUEST_FIELDS :: http3.REQUEST_FIELDS
H3_DEFAULT_REQUEST_FIELD_BYTES :: http3.REQUEST_FIELD_BYTES
H3_DEFAULT_RECEIVE_BUFFER_BYTES :: http3.LISTENER_RECEIVE_BUFFER
H3_MAX_RECEIVE_BUFFER_BYTES :: http3.LISTENER_RECEIVE_BUFFER_MAX
H3_RECEIVE_BUFFER_OFF :: http3.LISTENER_RECEIVE_BUFFER_OFF
H3_DEFAULT_REQUEST_BODY_BYTES :: http.DEFAULT_MAX_BODY_SIZE
H3_DEFAULT_RESIDENT_WINDOW_BYTES :: 15 * mem.Kilobyte
H3_DEFAULT_RESIDENT_REQUEST_STREAMS :: 9
H3_DEFAULT_RESIDENT_UNI_STREAMS :: 4
H3_DEFAULT_MAX_WINDOW_BYTES :: mem.Megabyte
H3_DEFAULT_RESPONSE_MIN_RATE :: http3.RESPONSE_MIN_RATE
H3_DEFAULT_RESPONSE_RATE_GRACE :: http3.RESPONSE_RATE_GRACE
H3_DEFAULT_BODY_MIN_RATE :: http3.BODY_MIN_RATE
H3_DEFAULT_BODY_RATE_GRACE :: http3.BODY_RATE_GRACE
H3_DEFAULT_UNPRODUCTIVE_FRAMES :: http3.UNPRODUCTIVE_FRAMES
H3_DEFAULT_UNPRODUCTIVE_REFILL :: http3.UNPRODUCTIVE_REFILL
H3_DEFAULT_REQUEST_STREAMS :: http3.REQUEST_STREAMS
H3_MAX_REQUEST_STREAMS :: http3.MAX_REQUEST_STREAMS
H3_MAX_WINDOW_BYTES :: http3.MAX_RESIDENT_WINDOW
H3_MAX_SEND_FLOOR_BLOCKS :: http3.MAX_SEND_FLOOR_BLOCKS
H3_CONNECTION_HANDLERS :: H3_DEFAULT_REQUEST_STREAMS

H3_MAX_LISTENERS :: 256

H3_Server_Config :: struct {
	endpoint:                    net.Endpoint,
	certificates:                []^Certificate,
	get_certificate:             Get_Certificate,
	get_certificate_user:        rawptr,
	idle:                        H3_Idle_Config,
	handshake_timeout:           time.Duration,
	request_timeout:             time.Duration,
	request_phases:              H3_Request_Phases,
	request_idle_timeout:        time.Duration,
	max_connection_duration:     time.Duration,
	response_min_rate:           int,
	response_rate_grace:         time.Duration,
	body_min_rate:               int,
	body_rate_grace:             time.Duration,
	unproductive_frames:         int,
	unproductive_refill:         int,
	max_request_streams:         int,
	resident_window_bytes:       int,
	resident_request_streams:    int,
	resident_uni_streams:        int,
	max_window_bytes:            int,
	send_floor_blocks:           int,
	max_connections:             int,
	listeners:                   int,
	max_connections_per_address: int,
	retry_above:                 int,
	receive_buffer_bytes:        int,
	max_request_body_bytes:      i64,
	max_request_fields:          int,
	max_request_field_bytes:     int,
	tickets:                     ^Server_Ticket_Config,
	client_auth:                 ^Client_Auth_Config,
	reset:                       ^QUIC_Reset_Secrets,
	retry:                       ^QUIC_Retry_Tokens,
	early:                       H3_Early_Policy,
	early_user:                  rawptr,
	qpack:                       H3_Qpack_Config,
	ecn:                         bool,
	enable_connect_protocol:     bool,
	no_continue:                 bool,
	allocator:                   mem.Allocator,
	handshake_admit:             proc(user: rawptr) -> QUIC_Handshake_Admission,
	handshake_release:           proc(user: rawptr),
	handshake_limit:             proc(user: rawptr, timeout: time.Duration) -> time.Duration,
	handshake_pressed:           proc(user: rawptr) -> bool,
	handshake_user:              rawptr,
	request_pools:               ^H3_Request_Pools,
	record_blocks:               ^Block_Pools,
}

H3_Request_Pools :: struct {
	requests:  budget.Sharded_Pool,
	pages:     budget.Sharded_Pool,
	streams:   budget.Sharded_Pool,
	rings:     budget.Sharded_Pool,
	connections: budget.Sharded_Pool,
	extensions: budget.Sharded_Pool,
	post_handshakes: budget.Sharded_Pool,
	flights:   budget.Sharded_Pool,
	early_controls: budget.Sharded_Pool,
	pendings:  budget.Sharded_Pool,
	region:    []u8,
	storage:   []budget.Block_Pool,
	next:      []u32,
	allocator: mem.Allocator,
	gauge:     ^Load_Gauge,
	counted:   i64,
}

h3_request_pools_init :: proc(
	p: ^H3_Request_Pools,
	gauge: ^Load_Gauge,
	listeners: int,
	requests: []u8,
	stride: int,
	pages: []u8,
	streams: []u8,
	rings: []u8,
	ring_stride: int,
	connections: []u8,
	connection_stride: int,
	extensions: []u8,
	extension_stride: int,
	post_handshakes: []u8,
	post_handshake_stride: int,
	flights: []u8,
	flight_stride: int,
	early_controls: []u8,
	early_control_stride: int,
	pendings: []u8,
	pending_stride: int,
	allocator: mem.Allocator,
) -> budget.Error {
	assert(listeners > 0)
	assert(stride % budget.BLOCK_ALIGNMENT == 0)
	storage := make([]budget.Block_Pool, 10 * listeners, allocator) or_return
	next, failed := make([]u32, len(connections) / connection_stride, allocator)

	if failed != nil {
		delete(storage, allocator)
		return failed
	}

	p^ = { storage = storage, next = next, allocator = allocator, gauge = gauge, region = streams }
	initialized := budget.sharded_pool_init(
		&p.requests,
		requests,
		stride,
		storage[:listeners],
		len(requests) / stride,
	)

	if initialized == .None {
		initialized = budget.sharded_pool_init(
			&p.pages,
			pages,
			http3.SLOT_PAGE_BYTES,
			storage[listeners:2 * listeners],
			len(pages) / http3.SLOT_PAGE_BYTES,
		)
	}

	if initialized == .None && len(streams) > 0 {
		initialized = budget.sharded_pool_init(
			&p.streams,
			streams,
			quic.STREAM_STORE_STRIDE,
			storage[2 * listeners:3 * listeners],
			len(streams) / quic.STREAM_STORE_STRIDE,
		)
	}

	if initialized == .None && len(rings) > 0 {
		initialized = budget.sharded_pool_init(
			&p.rings,
			rings,
			ring_stride,
			storage[3 * listeners:4 * listeners],
			len(rings) / ring_stride,
		)
	}

	if initialized == .None && len(connections) > 0 {
		initialized = budget.sharded_pool_init_on_demand(
			&p.connections,
			connections,
			connection_stride,
			storage[4 * listeners:5 * listeners],
			next,
			SERVER_CONNECTIONS_KEPT,
			&gauge.shards[0].bytes,
		)
	}

	if initialized == .None && len(extensions) > 0 {
		initialized = budget.sharded_pool_init(
			&p.extensions,
			extensions,
			extension_stride,
			storage[5 * listeners:6 * listeners],
			len(extensions) / extension_stride,
		)
	}

	if initialized == .None && len(post_handshakes) > 0 {
		initialized = budget.sharded_pool_init(
			&p.post_handshakes,
			post_handshakes,
			post_handshake_stride,
			storage[6 * listeners:7 * listeners],
			len(post_handshakes) / post_handshake_stride,
		)
	}

	if initialized == .None && len(flights) > 0 {
		initialized = budget.sharded_pool_init(
			&p.flights,
			flights,
			flight_stride,
			storage[7 * listeners:8 * listeners],
			len(flights) / flight_stride,
		)
	}

	if initialized == .None && len(early_controls) > 0 {
		initialized = budget.sharded_pool_init(
			&p.early_controls,
			early_controls,
			early_control_stride,
			storage[8 * listeners:9 * listeners],
			len(early_controls) / early_control_stride,
		)
	}

	if initialized == .None && len(pendings) > 0 {
		initialized = budget.sharded_pool_init(
			&p.pendings,
			pendings,
			pending_stride,
			storage[9 * listeners:],
			len(pendings) / pending_stride,
		)
	}

	if initialized != .None {
		delete(storage, allocator)
		delete(next, allocator)
		p^ = {}
		return initialized
	}

	p.counted = i64(len(requests) + len(pages) + len(streams) + len(rings))
	p.counted += i64(len(extensions) + len(post_handshakes))
	p.counted += i64(len(flights) + len(early_controls) + len(pendings))
	sync.atomic_add(&gauge.shards[0].bytes, p.counted)
	return nil
}

h3_request_pools_destroy :: proc(p: ^H3_Request_Pools) {
	if p.storage == nil {
		return
	}

	budget.sharded_pool_destroy(&p.requests)
	budget.sharded_pool_destroy(&p.pages)
	if p.streams.pools != nil {
		budget.sharded_pool_destroy(&p.streams)
	}

	if p.rings.pools != nil {
		budget.sharded_pool_destroy(&p.rings)
	}

	if p.connections.pools != nil {
		budget.sharded_pool_destroy(&p.connections)
	}

	if p.extensions.pools != nil {
		budget.sharded_pool_destroy(&p.extensions)
	}

	if p.post_handshakes.pools != nil {
		budget.sharded_pool_destroy(&p.post_handshakes)
	}

	if p.flights.pools != nil {
		budget.sharded_pool_destroy(&p.flights)
	}

	if p.early_controls.pools != nil {
		budget.sharded_pool_destroy(&p.early_controls)
	}

	if p.pendings.pools != nil {
		budget.sharded_pool_destroy(&p.pendings)
	}

	sync.atomic_sub(&p.gauge.shards[0].bytes, p.counted)
	delete(p.storage, p.allocator)
	delete(p.next, p.allocator)
	p^ = {}
}

h3_request_pool_of :: proc(
	p: ^H3_Request_Pools,
	shard: int,
) -> (
	requests, pages: ^budget.Block_Pool,
	streams: quic.Stream_Store,
	connections: ^budget.Block_Pool,
) {
	if p == nil || p.storage == nil {
		return nil, nil, {}, nil
	}

	assert(shard >= 0)
	assert(shard < len(p.requests.pools))

	if p.streams.pools != nil {
		streams = {
			pool   = &p.streams.pools[shard],
			base   = raw_data(p.region),
			blocks = len(p.region) / quic.STREAM_STORE_STRIDE,
		}
	}

	if p.streams.pools != nil && p.rings.pools != nil {
		streams.rings = &p.rings.pools[shard]
	}

	if p.streams.pools != nil && p.extensions.pools != nil {
		streams.extensions = &p.extensions.pools[shard]
	}

	if p.streams.pools != nil && p.post_handshakes.pools != nil {
		streams.post_handshakes = &p.post_handshakes.pools[shard]
	}

	if p.streams.pools != nil && p.flights.pools != nil {
		streams.flights = &p.flights.pools[shard]
	}

	if p.streams.pools != nil && p.early_controls.pools != nil {
		streams.early_controls = &p.early_controls.pools[shard]
	}

	if p.connections.pools != nil {
		connections = &p.connections.pools[shard]
	}

	return &p.requests.pools[shard], &p.pages.pools[shard], streams, connections
}

h3_pending_pool_of :: proc(p: ^H3_Request_Pools, shard: int) -> ^budget.Block_Pool {
	if p == nil || p.pendings.pools == nil {
		return nil
	}

	assert(shard >= 0 && shard < len(p.pendings.pools))
	return &p.pendings.pools[shard]
}

h3_record_request_bytes :: proc(config: H3_Server_Config) -> int {
	live, _ := h3_listen_config_resolve(config)
	limit := http3.request_field_limit(live)
	octets := http3.request_field_bytes(live)
	copies := 2 * octets + 2 * limit + len("cookie")
	table := limit * size_of(http.Header)
	answer := max(http.MAX_HEADER_SIZE + 20, H3_RESPONSE_FIELDS * size_of(http3.Field))
	largest := max(copies, table, answer)
	need := budget.ARENA_BLOCK_HEADER + largest + budget.BLOCK_ALIGNMENT - 1

	return server_request_bytes(need)
}

h3_request_block_bytes :: proc(config: H3_Server_Config) -> int {
	live, _ := h3_listen_config_resolve(config)

	return http3.request_block_bytes(live)
}

h3_credit_unset :: proc(config: H3_Server_Config) -> bool {
	return(
		config.resident_window_bytes == 0 &&
		config.resident_request_streams == 0 &&
		config.resident_uni_streams == 0 &&
		config.max_window_bytes == 0 \
	)
}

h3_credit_valid :: proc(config: H3_Server_Config) -> bool {
	live, _ := h3_listen_config_resolve(config)

	return http3.live_credit_valid(live)
}

h3_resident :: proc(config: H3_Server_Config) -> quic.Stream_Resident {
	live, _ := h3_listen_config_resolve(config)

	if !http3.live_credit_valid(live) {
		return {}
	}

	return http3.live_credit(live).resident
}

H3_Server :: struct {
	_live:       http3.Server,
	_self:       ^H3_Server,
	_runtime:    ^Runtime,
	_task:       ^Task,
	_watch:      Datagram_Socket,
	_signal:     Signal,
	_handler:    H3_Handler,
	_user:       rawptr,
	_config:     H3_Server_Config,
	_blocks:     budget.Block_Pool,
	_records:    [dynamic]^H3_Record,
	_handling:   ^H3_Record,
	_frees:      u64,
	_handlers:   H3_Handler_Table,
	_started:    int,
	_generation: u64,
	_port:       int,
	_granted:    int,
	_wake:       bool,
	_again:      bool,
	_due:        int,
	_due_at:     i64,
	_shutdown:   bool,
	_stop_at:    i64,
	_stop_epoch: u64,
	_draining:   bool,
	_error:      Error,
	_stopped:    bool,
	_first:      ^H3_Server,
	_shards:     []^H3_Server,
	_running:    int,
	_mutex:      sync.Mutex,
	_gate:       Any_Thread_Gate,
}

#assert(offset_of(H3_Server, _live) == 0)

H3_Shard :: struct {
	server:    H3_Server,
	task:      Task,
	allocator: mem.Allocator,
}

H3_Request :: struct {
	id:             H3_Stream_Id,
	method:         string,
	scheme:         string,
	authority:      string,
	path:           string,
	protocol:       string,
	headers:        []http.Header,
	trailers:       []http.Header,
	content_length: i64,
	peer:           net.Endpoint,
	peer_identity:  Peer_Identity,
	early:          bool,
	allocator:      mem.Allocator,
	user:           rawptr,
	closed:         bool,
	reset:          bool,
}

H3_Handler :: #type proc(l: ^H3_Server, request: ^H3_Request, user: rawptr) -> Resume_Result

H3_Server_Tunnel :: struct {
	_listener:   ^H3_Server,
	_record:     ^H3_Record,
	_generation: u64,
}

H3_Server_Tunnel_Step :: #type proc(t: ^H3_Server_Tunnel, user: rawptr) -> Resume_Result

h3_thread_buffers_release :: proc() {
	quic.scratch_release()
	http3.udp_batch_release()
	http3.handshake_preview_release()
}

h3_server_begin :: proc(
	l: ^H3_Server,
	task: ^Task,
	config: H3_Server_Config,
	handler: H3_Handler,
	user: rawptr,
) -> Error {
	if l == nil || task == nil || task.runtime == nil || handler == nil {
		return General_Error.Invalid_Config
	}

	if l._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	l._error = {}
	settings := config

	if settings.allocator.procedure == nil {
		settings.allocator = context.allocator
	}

	live, valid := h3_listen_config_resolve(settings)
	count := h3_listener_count(settings, task.runtime)

	if !valid || count < 1 {
		return General_Error.Invalid_Config
	}

	if !h3_resident_housed(settings, live) {
		return General_Error.Invalid_Config
	}

	if error := h3_server_open(l, task, settings, live, handler, user, 0, count); error != nil {
		return error
	}

	if count > 1 {
		h3_shards_start(l, task, settings, live, count)
	}

	return {}
}

h3_resident_housed :: proc(settings: H3_Server_Config, live: http3.Live_Config) -> bool {
	if http3.live_credit(live).resident == {} {
		return true
	}

	housed := live
	housed.request_pool, housed.page_pool, housed.stream_store, housed.connection_pool =
		h3_request_pool_of(settings.request_pools, 0)

	return http3.live_resident_housed(housed) && http3.request_pool_valid(housed)
}

h3_listener_count :: proc(settings: H3_Server_Config, runtime: ^Runtime) -> int {
	if settings.listeners == 0 {
		return 1
	}

	most := min(rt.worker_count(runtime), H3_MAX_LISTENERS)

	if settings.listeners < 0 || settings.listeners > most {
		return 0
	}

	return settings.listeners
}

h3_listener_connections :: proc(settings: H3_Server_Config, listeners: int) -> int {
	assert(listeners >= 1)
	per_listener := settings.max_connections
	per_listener = per_listener if per_listener != 0 else H3_DEFAULT_CONNECTIONS
	pools := settings.request_pools

	if pools == nil || pools.connections.pools == nil {
		return per_listener
	}

	return per_listener * listeners
}

H3_LISTENER_MARGIN_NUMERATOR :: 5
H3_LISTENER_MARGIN_DENOMINATOR :: 4

h3_planned_connections :: proc(settings: H3_Server_Config) -> int {
	share := settings.max_connections if settings.max_connections != 0 else H3_DEFAULT_CONNECTIONS

	return h3_listener_reserve(share)
}

h3_listener_reserve :: proc(share: int) -> int {
	margin := H3_LISTENER_MARGIN_NUMERATOR

	return (share * margin + H3_LISTENER_MARGIN_DENOMINATOR - 1) / H3_LISTENER_MARGIN_DENOMINATOR
}

h3_default_listeners :: proc(runtime: ^Runtime) -> int {
	return h3_listeners_for(rt.worker_count(runtime))
}

h3_listeners_for :: proc(workers: int) -> int {
	when ODIN_OS == .Linux {
		return min(workers, H3_MAX_LISTENERS)
	} else {
		return 1
	}
}

h3_server_open :: proc(
	l: ^H3_Server,
	task: ^Task,
	settings: H3_Server_Config,
	live_config: http3.Live_Config,
	handler: H3_Handler,
	user: rawptr,
	shard, count: int,
) -> Error {
	live := live_config
	l^ = {}
	l._self = l
	l._runtime = task.runtime
	l._task = task
	l._handler = handler
	l._user = user
	l._config = settings
	if settings.record_blocks == nil {
		blocks := budget.Block_Pool_Config {
			block_bytes = REQUEST_BLOCK_BYTES,
			keep        = H3_RECORD_SPARES,
			backing     = settings.allocator,
		}

		initialized := budget.block_pool_init(&l._blocks, blocks)
		assert(initialized == .None)
	}

	l._records = make([dynamic]^H3_Record, settings.allocator)
	connections := h3_listener_connections(settings, count)
	live.max_connections = connections

	if failed := h3_handler_table_init(&l._handlers, connections, settings.allocator);
	   failed != nil {
		delete(l._records)
		l^ = {}
		return failed
	}

	live.on_request = h3_on_request
	live.on_request_user = l
	live.on_request_release = h3_on_release
	live.on_request_body = h3_on_body
	if settings.early != nil {
		live.early_request_policy = h3_on_early
		live.early_request_data = l
	}

	live.request_pool, live.page_pool, live.stream_store, live.connection_pool = h3_request_pool_of(
		settings.request_pools,
		shard,
	)
	live.pending_pool = h3_pending_pool_of(settings.request_pools, shard)
	l._live.config = live
	l._live.pressed = l._config.handshake_pressed
	l._live.shard = shard
	l._live.shards = count

	context.allocator = settings.allocator
	port, listening := http3.listener_listen(&l._live)
	planned := settings.request_pools != nil && settings.request_pools.connections.pools != nil

	if listening && planned && !http3.listener_reserve(&l._live, h3_planned_connections(settings)) {
		listening = false
	}

	if !listening {
		http3.listener_close(&l._live)
		delete(l._records)
		h3_handler_table_destroy(&l._handlers, settings.allocator)
		l^ = {}
		return net.Bind_Error.Unknown
	}

	if count > 1 {
		l._live.hooks.forward = h3_forward
		l._live.hooks.address_count = h3_address_count
	}

	socket, _ := http3.listener_socket(&l._live)
	watch, watched := h3_duplicate(socket)

	if watched != nil {
		http3.listener_close(&l._live)
		delete(l._records)
		h3_handler_table_destroy(&l._handlers, settings.allocator)
		l^ = {}
		return watched
	}

	adopted, adopt_error := adopt_udp(l._runtime, task, watch)

	if adopt_error != nil {
		http3.listener_close(&l._live)
		delete(l._records)
		h3_handler_table_destroy(&l._handlers, settings.allocator)
		l^ = {}
		return error_from_runtime(adopt_error)
	}

	signal_error: Error
	l._signal, signal_error = signal_create(l._runtime, task)
	if signal_error != nil {
		http3.listener_close(&l._live)
		_ = close(adopted)
		delete(l._records)
		h3_handler_table_destroy(&l._handlers, settings.allocator)
		l^ = {}
		return signal_error
	}

	l._watch = adopted
	l._port = port
	l._granted = l._live.ln.receive_granted

	return {}
}

h3_shards_start :: proc(
	first: ^H3_Server,
	task: ^Task,
	settings: H3_Server_Config,
	live: http3.Live_Config,
	count: int,
) {
	assert(count > 1)

	shards, failed := make([]^H3_Server, count, settings.allocator)

	if failed != nil {
		return
	}

	first._shards = shards
	first._shards[0] = first
	first._first = first
	workers := rt.worker_count(first._runtime)
	config := settings
	config.endpoint.port = first._port
	bound := live
	bound.endpoint.port = first._port

	for index in 1 ..< count {
		shard, allocation := new(H3_Shard, settings.allocator)

		if allocation != nil {
			continue
		}

		shard.allocator = settings.allocator
		shard.task = {
			data      = shard,
			resume    = h3_shard_resume,
			on_cancel = h3_shard_cancel,
			on_done   = h3_shard_done,
		}

		worker := (int(task.affinity_worker) - 1 + index) % workers + 1

		if rt.register_on(first._runtime, &shard.task, worker) != nil {
			free(shard, settings.allocator)
			continue
		}

		server := &shard.server
		error := h3_server_open(
			server,
			&shard.task,
			config,
			bound,
			first._handler,
			first._user,
			index,
			count,
		)

		if error != nil {
			_ = rt.unregister(first._runtime, &shard.task)
			free(shard, settings.allocator)
			continue
		}

		server._first = first
		first._granted = min(first._granted, server._granted)
		sync.lock(&first._mutex)
		first._shards[index] = server
		first._running += 1
		sync.unlock(&first._mutex)
		wake(first._runtime, &shard.task)
	}
}

h3_shard_resume :: proc(data: rawptr) -> Resume_Result {
	shard := cast(^H3_Shard)data

	return h3_server_resume(&shard.server)
}

h3_shard_cancel :: proc(data: rawptr) -> Resume_Result {
	shard := cast(^H3_Shard)data

	return h3_server_cancel(&shard.server)
}

h3_shard_done :: proc(data: rawptr) {
	shard := cast(^H3_Shard)data
	first := shard.server._first
	allocator := shard.allocator
	h3_server_destroy(&shard.server)
	free(shard, allocator)
	sync.lock(&first._mutex)
	first._running -= 1
	_ = signal_wake(first._signal)
	sync.unlock(&first._mutex)
}

h3_shards_ended :: proc(l: ^H3_Server) -> bool {
	if l._shards == nil {
		return true
	}

	sync.lock(&l._mutex)
	defer sync.unlock(&l._mutex)

	return l._running == 0
}

h3_forward :: proc(
	user: rawptr,
	shard: int,
	packet: []u8,
	from: net.Endpoint,
	local: net.Address,
	metadata: net.UDP_Metadata,
) -> bool {
	l := cast(^H3_Server)user
	first := l._first

	if first == nil {
		return false
	}

	sync.lock(&first._mutex)
	defer sync.unlock(&first._mutex)
	target := first._shards[shard]

	if target == nil {
		return false
	}

	if quic.listener_deliver(&target._live.ln, packet, from, local, metadata) {
		_ = signal_wake(target._signal)
	}

	return true
}

h3_address_count :: proc(user: rawptr, mark: u32) -> int {
	l := cast(^H3_Server)user
	first := l._first

	if first == nil {
		return 0
	}

	sync.lock(&first._mutex)
	defer sync.unlock(&first._mutex)
	count := 0

	for other in first._shards {
		if other != nil && other != l {
			count += quic.listener_address_marked(&other._live.ln, mark)
		}
	}

	return count
}

H3_Server_Stats :: struct {
	receive_buffer_wanted:  int,
	receive_buffer_granted: int,
	leases_refused:         int,
	lease_blocks:           int,
}

h3_server_stats :: proc(l: ^H3_Server) -> H3_Server_Stats {
	if l == nil || !any_thread_enter(&l._gate) {
		return {}
	}

	defer any_thread_leave(&l._gate)
	if l._self != l {
		return {}
	}

	refused, lent := h3_leases(l)

	return {
		receive_buffer_wanted = l._live.ln.receive_wanted,
		receive_buffer_granted = l._granted,
		leases_refused = refused,
		lease_blocks = lent,
	}
}

h3_leases :: proc(l: ^H3_Server) -> (refused, lent: int) {
	own := quic.credit_stats_read(&l._live.credit)
	refused, lent = int(own.refused), own.lent

	if l._shards == nil {
		return refused, lent
	}

	sync.lock(&l._mutex)
	defer sync.unlock(&l._mutex)

	for shard in l._shards {
		if shard == nil || shard == l {
			continue
		}

		other := quic.credit_stats_read(&shard._live.credit)
		refused += int(other.refused)
		lent += other.lent
	}

	return refused, lent
}

h3_server_port :: proc(l: ^H3_Server) -> int {
	if !h3_server_valid(l) {
		return 0
	}

	return l._port
}

h3_server_resume :: proc(l: ^H3_Server) -> Resume_Result {
	if !h3_server_valid(l) {
		return .Done
	}

	if !owner_resume(l._task, "h3_server_resume") {
		return .Done
	}

	if l._stopped {
		return h3_server_finish(l)
	}

	context.allocator = l._config.allocator
	h3_take_wake(l)

	stop: Deadline
	if intrinsics.atomic_load_explicit(&l._shutdown, .Acquire) {
		stop = {
			at    = intrinsics.atomic_load_explicit(&l._stop_at, .Relaxed),
			epoch = intrinsics.atomic_load_explicit(&l._stop_epoch, .Relaxed),
		}

		if !l._draining {
			l._draining = true
			http3.listener_drain(&l._live)
			for rec in l._records {
				if rec.tunnel && rec.step != nil && !rec.step_done {
					rec.step_again = true
					h3_record_mark(rec)
				}
			}
		}
	}

	for pass in 0 ..< H3_PASSES {
		l._again = false
		alive, drained := http3.listener_step_drained(&l._live)

		if !alive {
			if l._error == nil {
				l._error = net.Connection_Error.Invalid_Connection
			}

			return h3_server_finish(l)
		}

		h3_idle_blocks_return(l)
		ran := h3_run_changed(l)

		if h3_tunnels_due(l) {
			ran = true
		}

		if drained && !ran && !l._again {
			break
		}

		if pass == H3_PASSES - 1 {
			return .Yield
		}
	}

	if l._draining {
		finished := len(l._records) == 0 && !http3.listener_pending(&l._live)

		if finished && h3_shards_ended(l) { return h3_server_finish(l) }
		if stop != {} && deadline_expired(l._runtime, stop) { return h3_server_finish(l) }
	}

	due, armed, write := http3.listener_next_due(&l._live)
	wait: time.Duration

	if armed {
		wait = time.Duration(max(due - http3.transport_now_us(), 0)) * time.Microsecond
	}

	for rec in l._records {
		if rec.wake_at != {} {
			left := h3_deadline_left(l._runtime, rec.wake_at)

			if !armed || left < wait {
				wait, armed = left, true
			}
		}
	}

	if stop != {} {
		left := h3_deadline_left(l._runtime, stop)

		if !armed || left < wait {
			wait, armed = left, true
		}
	}

	if armed && wait <= 0 {
		if h3_due_again(l, due) {
			return .Yield
		}

		wait = time.Millisecond
	} else {
		l._due = 0
	}

	deadline: Deadline
	if armed {
		deadline = deadline_after(l._runtime, wait)
	}

	if intrinsics.atomic_load_explicit(&l._wake, .Relaxed) {
		return .Yield
	}

	error := wait_datagram(l._watch, true, write, deadline)

	switch error {
	case .Pending:
		return .Waiting
	case nil, .Deadline_Exceeded:
		return .Yield
	}

	l._error = error_from_runtime(error)

	return h3_server_finish(l)
}

h3_server_finish :: proc(l: ^H3_Server) -> Resume_Result {
	h3_server_stop(l)

	return .Done if h3_shards_ended(l) else .Waiting
}

h3_shards_leave :: proc(l: ^H3_Server) {
	first := l._first

	if first == nil {
		return
	}

	sync.lock(&first._mutex)
	defer sync.unlock(&first._mutex)
	first._shards[l._live.shard] = nil

	if l != first {
		return
	}

	for shard in first._shards {
		if shard != nil {
			_ = cancel(first._runtime, shard._task)
		}
	}
}

h3_take_wake :: proc(l: ^H3_Server) {
	if intrinsics.atomic_exchange_explicit(&l._wake, false, .Relaxed) {
		for rec in l._records {
			h3_record_mark(rec)
		}
	}
}

h3_server_failure :: proc(l: ^H3_Server) -> Error {
	if l == nil {
		return nil
	}

	if l._self == l && !owner_or_idle(l._task, "h3_server_failure") {
		return nil
	}

	return l._error
}

h3_server_wake :: proc(l: ^H3_Server) {
	if l == nil || !any_thread_enter(&l._gate) {
		return
	}

	defer any_thread_leave(&l._gate)
	if l._self != l {
		return
	}

	intrinsics.atomic_store_explicit(&l._wake, true, .Relaxed)
	_ = signal_wake(l._signal)
}

h3_server_shutdown :: proc(l: ^H3_Server, deadline: Deadline) {
	if l == nil || !any_thread_enter(&l._gate) {
		return
	}

	defer any_thread_leave(&l._gate)
	if l._self != l {
		return
	}

	if !intrinsics.atomic_load_explicit(&l._shutdown, .Acquire) {
		intrinsics.atomic_store_explicit(&l._stop_at, deadline.at, .Relaxed)
		intrinsics.atomic_store_explicit(&l._stop_epoch, deadline.epoch, .Relaxed)
		intrinsics.atomic_store_explicit(&l._shutdown, true, .Release)
	}

	h3_server_wake(l)

	if l._first == l {
		sync.lock(&l._mutex)
		defer sync.unlock(&l._mutex)

		for shard in l._shards[1:] {
			if shard != nil {
				h3_server_shutdown(shard, deadline)
			}
		}
	}
}

h3_request_body_min_rate :: proc(l: ^H3_Server, id: H3_Stream_Id, rate: int) -> Error {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return error
	}

	if rec.request.closed || rec.capsule == nil {
		return h3_record_closed_error(rec)
	}

	rec.capsule.body_min_rate = rate

	return {}
}

h3_response_min_rate :: proc(l: ^H3_Server, id: H3_Stream_Id, rate: int) -> Error {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return error
	}

	if rec.request.closed {
		return h3_record_closed_error(rec)
	}

	rec.rate_override = rate
	if rec.capsule != nil {
		rec.capsule.response_min_rate = rate
		h3_record_mark(rec)
	}

	return {}
}

h3_server_open_requests :: proc(l: ^H3_Server) -> int {
	if !h3_server_valid(l) || !owner_or_idle(l._task, "h3_server_open_requests") {
		return 0
	}

	return len(l._records)
}

h3_server_cancel :: proc(l: ^H3_Server) -> Resume_Result {
	if l == nil || l._self != l {
		return .Done
	}

	if !owner_resume(l._task, "h3_server_cancel") {
		return .Done
	}

	return h3_server_finish(l)
}

h3_server_destroy :: proc(l: ^H3_Server) {
	if l == nil || l._self != l {
		return
	}

	if !owner_or_idle(l._task, "h3_server_destroy") {
		return
	}

	any_thread_close(&l._gate)
	h3_server_stop(l)
	assert(h3_shards_ended(l))
	context.allocator = l._config.allocator
	budget.block_pool_destroy(&l._blocks)
	delete(l._records)
	h3_handler_table_destroy(&l._handlers, l._config.allocator)
	delete(l._shards)
	if l._signal != {} {
		signal_detach(l._signal)
		signal_release(&l._signal)
	}

	any_thread_zero(l, offset_of(H3_Server, _gate))
}

h3_server_stop :: proc(l: ^H3_Server) {
	if l._stopped {
		return
	}

	l._stopped = true
	context.allocator = l._config.allocator
	h3_shards_leave(l)
	http3.listener_close(&l._live)
	_ = close(l._watch)
	for len(l._records) > 0 {
		rec := l._records[0]
		h3_record_closed(rec, true)
		if rec.reason == nil {
			rec.reason = l._error if l._error != nil else .Host_Cancelled
		}

		if !rec.handler_done && l._handler != nil {
			_ = l._handler(l, &rec.request, l._user)
		}

		h3_record_free(l, rec)
	}
}

h3_request_read :: proc(l: ^H3_Server, id: H3_Stream_Id, buffer: []u8) -> (int, Error) {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return 0, error
	}

	if rec.request.closed || rec.capsule == nil {
		return 0, h3_record_closed_error(rec)
	}

	if rec.request.protocol != "" {
		return 0, .Wrong_Phase
	}

	waited := rec.body_waiting && !http3.request_body_ready(rec.capsule)
	taken, status := http3.request_body_read(rec.capsule, buffer)
	rec.body_waiting = status == .Pending

	if l._handling != rec && !(waited && rec.body_waiting) {
		h3_record_mark(rec)
	}

	switch status {
	case .Chunk:
		return taken, {}
	case .Pending:
		return 0, .Pending
	case .Refused:
		return 0, .Capacity
	case .Failed:
		return 0, h3_release_error(l, rec.capsule)
	case .Done:
	}

	if copied := h3_record_trailers(rec); copied != nil {
		return 0, copied
	}

	return 0, .EOF
}

h3_record_trailers :: proc(rec: ^H3_Record) -> Error {
	fields := rec.capsule.trailers

	if len(fields) == len(rec.request.trailers) {
		return nil
	}

	allocator := budget.arena_allocator(&rec._arena)
	bytes := 0

	for field in fields {
		bytes += len(field.name) + len(field.value)
	}

	storage := make([]u8, bytes, allocator) or_return
	trailers := make([]http.Header, len(fields), allocator) or_return
	at := 0

	for field, i in fields {
		name := storage[at:][:copy(storage[at:], field.name)]
		at += len(name)
		value := storage[at:][:copy(storage[at:], field.value)]
		at += len(value)
		trailers[i] = { string(name), string(value) }
	}

	rec.request.trailers = trailers

	return nil
}

h3_request_trailers :: proc(l: ^H3_Server, id: H3_Stream_Id) -> []http.Header {
	if h3_server_valid(l) && !owner_or_idle(l._task, "h3_request_trailers") {
		return nil
	}

	rec, error := h3_record_get(l, id)

	if error != nil {
		return nil
	}

	return rec.request.trailers
}

h3_request_defer :: proc(l: ^H3_Server, id: H3_Stream_Id) -> (Deferred_Producer, Error) {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return {}, error
	}

	if rec.request.closed {
		return {}, h3_record_closed_error(rec)
	}

	if !rec.deferred_begun {
		if begun := deferred_begin(&rec.deferred, l._runtime, l._task); begun != nil {
			return {}, begun
		}

		rec.deferred_begun = true
	}

	return deferred_producer(&rec.deferred)
}

h3_respond :: proc(l: ^H3_Server, id: H3_Stream_Id, x: ^Exchange_Body) -> Error {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return error
	}

	if x == nil {
		return General_Error.Invalid_Config
	}

	if rec.request.closed || rec.capsule == nil {
		return h3_record_closed_error(rec)
	}

	if rec.capsule.refusal != {} {
		return .Capacity
	}

	if rec.exchange != nil || rec.answered {
		return .Wrong_Phase
	}

	if x.state != .Producing && x.state != .Finishing {
		return .Wrong_Phase
	}

	head, have := exchange_head(x)

	if !have {
		return .Wrong_Phase
	}

	if int(head.status) < 200 || int(head.status) > 599 {
		return General_Error.Invalid_Config
	}

	if built := h3_record_fields(
		rec,
		head.headers,
		head.content_length,
		head.status,
		rec.request.method,
		true,
	);
	   built != nil {
		return built
	}

	rec.exchange = x
	rec.status = head.status
	rec.answered = true
	rec.offset = 0
	h3_record_mark(rec)

	return {}
}

H3_BODY_PIECE :: 1024

h3_respond_bytes :: proc(
	l: ^H3_Server,
	id: H3_Stream_Id,
	status: HTTP_Status,
	body: []u8,
	headers: []http.Header,
) -> Error {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return error
	}

	if rec.request.closed || rec.capsule == nil {
		return h3_record_closed_error(rec)
	}

	if rec.capsule.refusal != {} {
		return .Capacity
	}

	if rec.exchange != nil || rec.answered {
		return .Wrong_Phase
	}

	if int(status) < 200 {
		return General_Error.Invalid_Config
	}

	if int(status) > 599 {
		return General_Error.Invalid_Config
	}

	head := http.Response_Head {
		status         = status,
		headers        = headers,
		content_length = i64(len(body)),
	}

	upgrade := status == .Upgrade_Required

	if invalid := http.response_head_validate(head, upgrade = upgrade); invalid != nil {
		return server_exchange_error(http_cause(invalid))
	}

	if built := h3_record_fields(rec, headers, i64(len(body)), status, rec.request.method, true);
	   built != nil {
		return built
	}

	pieces: [][]u8

	inline: []u8
	allowed := len(body) > 0 && http.response_body_allowed(status, rec.request.method)

	if allowed && len(body) <= H3_BODY_PIECE {
		copied, failed := mem.alloc_bytes_non_zeroed(
			len(body),
			1,
			budget.arena_allocator(&rec._arena),
		)

		if failed != nil {
			return .Capacity
		}

		copy(copied, body)
		inline = copied
	} else if allowed {
		pool := h3_record_pool(l)

		if pool == nil {
			return .Capacity
		}

		h3_record_body_free(rec)

		count := (len(body) + H3_BODY_PIECE - 1) / H3_BODY_PIECE
		table := count * size_of([]u8)
		limit := (count + 2) * pool.block_bytes + table

		if budget.arena_init(&rec._body_arena, pool, {}, limit) != .None {
			return .Capacity
		}

		allocator := budget.arena_allocator(&rec._body_arena)
		made, failed := make([][]u8, count, allocator)

		if failed != nil {
			return .Capacity
		}

		for &piece, i in made {
			at := i * H3_BODY_PIECE
			piece, failed = mem.alloc_bytes_non_zeroed(
				min(H3_BODY_PIECE, len(body) - at),
				1,
				allocator,
			)

			if failed != nil {
				return .Capacity
			}

			copy(piece, body[at:])
		}

		pieces = made
	}

	rec.pieces = pieces
	rec.pieces_at = 0
	rec.inline = inline
	rec.whole = true
	rec.status = status
	rec.answered = true
	h3_record_mark(rec)

	return {}
}

h3_pieces_next :: proc(data: rawptr, dst: []u8) -> (int, http3.Stream_Status) {
	rec := cast(^H3_Record)data

	if rec.pieces_at == len(rec.pieces) {
		return 0, .Done
	}

	piece := rec.pieces[rec.pieces_at]
	assert(len(piece) <= len(dst))
	n := copy(dst, piece)
	rec.pieces_at += 1

	return n, .Chunk
}

h3_tunnel_accept :: proc(
	l: ^H3_Server,
	id: H3_Stream_Id,
	status: HTTP_Status,
	headers: []http.Header,
	out: ^H3_Server_Tunnel,
) -> Error {
	rec, error := h3_record_get(l, id)

	if error != nil {
		return error
	}

	if out == nil || int(status) < 200 || int(status) > 299 {
		return General_Error.Invalid_Config
	}

	if rec.request.protocol == "" {
		return .Wrong_Phase
	}

	if rec.request.closed || rec.capsule == nil || rec.connect == nil {
		return h3_record_closed_error(rec)
	}

	if rec.exchange != nil || rec.answered {
		return .Wrong_Phase
	}

	if built := h3_record_fields(rec, headers, -1, status, "", false); built != nil {
		return built
	}

	rec.status = status
	rec.answered = true
	rec.tunnel = true
	rec.view = {
		_listener   = l,
		_record     = rec,
		_generation = rec.generation,
	}

	out^ = rec.view
	h3_record_mark(rec)

	return {}
}

h3_server_tunnel_read :: proc(t: ^H3_Server_Tunnel, buffer: []u8) -> (int, Error) {
	rec, error := h3_tunnel_record(t)

	if error != nil {
		return 0, error
	}

	n, status := http3.connect_read(rec.connect, buffer)

	if n > 0 {
		h3_record_mark(rec)
	}

	if status == .End {
		return 0, .EOF
	}

	return n, h3_tunnel_error(rec, status)
}

h3_server_tunnel_write :: proc(t: ^H3_Server_Tunnel, data: []u8) -> (int, Error) {
	rec, error := h3_tunnel_record(t)

	if error != nil {
		return 0, error
	}

	if rec.finished {
		return 0, .Handle_Closed
	}

	total := 0

	for total < len(data) {
		n, status := http3.connect_write(rec.connect, data[total:])

		if status == .Pending || (status == .None && n == 0) {
			break
		}

		if status != .None {
			if total > 0 {
				break
			}

			return 0, h3_tunnel_error(rec, status)
		}

		total += n
	}

	if total == 0 && len(data) > 0 {
		return 0, .Pending
	}

	h3_record_mark(rec)

	return total, {}
}

h3_server_tunnel_finish :: proc(t: ^H3_Server_Tunnel) -> Error {
	rec, error := h3_tunnel_record(t)

	if error != nil {
		return error
	}

	if rec.finished {
		return {}
	}

	if status := http3.connect_finish(rec.connect); status != .None {
		return h3_tunnel_error(rec, status)
	}

	rec.finished = true
	h3_record_mark(rec)

	return {}
}

h3_server_tunnel_reset :: proc(t: ^H3_Server_Tunnel, code: u64) {
	if !h3_server_tunnel_owner_or_idle(t, "h3_server_tunnel_reset") {
		return
	}

	rec, error := h3_tunnel_record(t)

	if error != nil {
		return
	}

	rec.reset_sent = true
	http3.connect_reset_code(rec.connect, code)
	h3_record_mark(rec)
}

h3_server_tunnel_readable :: proc(t: ^H3_Server_Tunnel) -> (bytes: int, remote_fin: bool) {
	if !h3_server_tunnel_owner_or_idle(t, "h3_server_tunnel_readable") {
		return 0, false
	}

	rec, error := h3_tunnel_record(t)

	if error != nil {
		return 0, false
	}

	readable, _, fin, _ := http3.connect_stream_status(rec.connect)

	return readable, fin
}

h3_server_tunnel_writable :: proc(t: ^H3_Server_Tunnel) -> int {
	if !h3_server_tunnel_owner_or_idle(t, "h3_server_tunnel_writable") {
		return 0
	}

	rec, error := h3_tunnel_record(t)

	if error != nil || rec.finished {
		return 0
	}

	_, writable, _, _ := http3.connect_stream_status(rec.connect)

	return writable
}

h3_server_tunnel_attach :: proc(t: ^H3_Server_Tunnel, step: H3_Server_Tunnel_Step, user: rawptr) {
	if !h3_server_tunnel_owner_or_idle(t, "h3_server_tunnel_attach") {
		return
	}

	rec, error := h3_tunnel_record(t)

	if error != nil {
		return
	}

	rec.step, rec.step_user = step, user
	rec.step_again = true
	h3_record_mark(rec)
}

h3_server_tunnel_wake_at :: proc(t: ^H3_Server_Tunnel, deadline: Deadline) {
	if !h3_server_tunnel_owner_or_idle(t, "h3_server_tunnel_wake_at") {
		return
	}

	rec, error := h3_tunnel_record(t)

	if error != nil {
		return
	}

	rec.wake_at = deadline
	if deadline != {} && deadline_expired(rec.listener._runtime, deadline) {
		h3_record_mark(rec)
	}
}

h3_tunnel_read :: proc {
	h3_server_tunnel_read,
	h3_client_tunnel_read,
}

h3_tunnel_write :: proc {
	h3_server_tunnel_write,
	h3_client_tunnel_write,
}

h3_tunnel_finish :: proc {
	h3_server_tunnel_finish,
	h3_client_tunnel_finish,
}

h3_tunnel_reset :: proc {
	h3_server_tunnel_reset,
	h3_client_tunnel_reset,
}

h3_tunnel_readable :: proc {
	h3_server_tunnel_readable,
	h3_client_tunnel_readable,
}

h3_tunnel_writable :: proc {
	h3_server_tunnel_writable,
	h3_client_tunnel_writable,
}

h3_tunnel_attach :: proc {
	h3_server_tunnel_attach,
	h3_client_tunnel_attach,
}

h3_tunnel_wake_at :: proc {
	h3_server_tunnel_wake_at,
	h3_client_tunnel_wake_at,
}

H3_PASSES :: 8
H3_HANDLER_YIELDS :: 4
H3_DUE_YIELDS :: 4
H3_RESPONSE_FIELDS :: http3.RESPONSE_FIELDS
H3_RECORD_ARENA_BYTES :: 256 * 1024
H3_RECORD_SPARES :: 64

h3_record_pool :: proc(l: ^H3_Server) -> ^budget.Block_Pool {
	if l._config.record_blocks != nil {
		return block_pools_current(l._config.record_blocks)
	}

	return &l._blocks
}

h3_request_allocator :: proc(request: ^H3_Request) -> mem.Allocator {
	rec := container_of(request, H3_Record, "request")

	assert(rec.listener != nil)
	return budget.arena_allocator(&rec._arena)
}

H3_Record :: struct {
	_arena:              budget.Arena,
	_body_arena:         budget.Arena,
	listener:            ^H3_Server,
	generation:          u64,
	request:             H3_Request,
	capsule:             ^http3.Server_Request,
	connect:             ^http3.Connect_Stream,
	held:                http3.Held_Block,
	storage:             []u8,
	headers:             []http.Header,
	body_waiting:        bool,
	whole:               bool,
	inline:              []u8,
	pieces:              [][]u8,
	pieces_at:           int,
	fields:              []http3.Field,
	names:               []u8,
	status:              HTTP_Status,
	answered:            bool,
	ready:               bool,
	exchange:            ^Exchange_Body,
	offset:              int,
	tunnel:              bool,
	view:                H3_Server_Tunnel,
	step:                H3_Server_Tunnel_Step,
	step_user:           rawptr,
	step_again:          bool,
	step_done:           bool,
	finished:            bool,
	reset_sent:          bool,
	reason:              Error,
	readiness:           H3_Readiness,
	dirty:               bool,
	drained:             bool,
	handler_done:        bool,
	abandoned:           bool,
	deferred_begun:      bool,
	wake_at:             Deadline,
	deferred:            Deferred,
	rate_override:       int,
	connection:          u64,
	counted:             bool,
}

H3_Readiness :: struct {
	readable, writable:            int,
	remote_fin, cancelled, closed: bool,
}

h3_tunnel_listener_draining :: proc(t: ^H3_Server_Tunnel) -> bool {
	rec, error := h3_tunnel_record(t)

	return error == nil && rec.listener._draining
}

h3_idle_blocks_return :: proc(l: ^H3_Server) {
	store := l._live.config.stream_store.pool

	if store == nil {
		return
	}

	vacant := http3.listener_occupied(&l._live) == 0
	_ = budget.block_pool_spill_idle(store, http3.transport_now_us(), vacant)
}

h3_due_again :: proc(l: ^H3_Server, due: i64) -> bool {
	if due != l._due_at {
		l._due_at = due
		l._due = 0
	}

	if l._due < H3_DUE_YIELDS {
		l._due += 1
		return true
	}

	return false
}

h3_tunnels_due :: proc(l: ^H3_Server) -> bool {
	due := false

	for rec in l._records {
		if rec.wake_at == {} || !deadline_expired(l._runtime, rec.wake_at) {
			continue
		}

		rec.wake_at = {}
		due = true
		if rec.step != nil && !rec.step_done {
			rec.step_again = true
			h3_record_mark(rec)
		} else {
			rec.dirty = true
		}
	}

	return due
}

h3_deadline_left :: proc(r: ^Runtime, d: Deadline) -> time.Duration {
	if deadline_expired(r, d) {
		return 0
	}

	now := deadline_after(r, 0)

	return time.Duration(max(d.at - now.at, 0))
}

h3_listen_config_resolve :: proc(config: H3_Server_Config) -> (http3.Live_Config, bool) {
	live := http3.listener_config_default()
	live.endpoint = config.endpoint
	live.certificates = config.certificates
	live.get_certificate = config.get_certificate
	live.get_certificate_user = config.get_certificate_user
	if config.idle != {} {
		live.idle = config.idle
	}

	live.handshake_timeout =
		config.handshake_timeout if config.handshake_timeout != 0 else H3_DEFAULT_TIMEOUT
	live.request_timeout =
		config.request_timeout if config.request_timeout != 0 else H3_DEFAULT_TIMEOUT
	live.request_phases = config.request_phases
	live.request_idle_timeout = config.request_idle_timeout
	live.max_connection_duration = config.max_connection_duration
	live.response_min_rate = config.response_min_rate
	live.response_rate_grace = config.response_rate_grace
	live.body_min_rate = config.body_min_rate
	live.body_rate_grace = config.body_rate_grace
	live.unproductive_frames = config.unproductive_frames
	live.unproductive_refill = config.unproductive_refill
	live.max_connections =
		config.max_connections if config.max_connections != 0 else H3_DEFAULT_CONNECTIONS
	live.max_connections_per_address = config.max_connections_per_address
	live.retry_above = config.retry_above
	live.receive_buffer_bytes = config.receive_buffer_bytes
	body :=
		config.max_request_body_bytes if config.max_request_body_bytes != 0 else
		H3_DEFAULT_REQUEST_BODY_BYTES
	live.max_request_body = int(min(max(body, 0), http.MAX_BODY_SIZE))
	live.max_request_fields =
		config.max_request_fields if config.max_request_fields != 0 else H3_DEFAULT_REQUEST_FIELDS
	live.max_request_field_bytes =
		config.max_request_field_bytes if config.max_request_field_bytes != 0 else
		H3_DEFAULT_REQUEST_FIELD_BYTES
	live.max_request_streams =
		config.max_request_streams if config.max_request_streams != 0 else
		H3_DEFAULT_REQUEST_STREAMS
	live.resident_window_bytes = config.resident_window_bytes
	live.resident_request_streams = config.resident_request_streams
	live.resident_uni_streams = config.resident_uni_streams
	live.max_window_bytes = config.max_window_bytes
	live.send_floor_blocks = config.send_floor_blocks
	live.tickets = config.tickets
	live.client_auth = config.client_auth
	live.reset = config.reset
	live.retry = config.retry
	live.qpack = config.qpack
	live.ecn = config.ecn
	live.enable_connect_protocol = config.enable_connect_protocol
	live.no_continue = config.no_continue
	live.handshake_admit = config.handshake_admit
	live.handshake_release = config.handshake_release
	live.handshake_limit = config.handshake_limit
	live.handshake_user = config.handshake_user
	live.marks_changes = true
	if config.early != nil {
		live.early_request_policy = h3_on_early
	}

	valid :=
		config.endpoint.address != nil &&
		config.request_timeout >= 0 &&
		config.max_request_body_bytes >= 0 &&
		config.max_request_body_bytes <= http.MAX_BODY_SIZE &&
		http3.live_config_valid(live)
	live.early_request_policy = nil

	return live, valid
}

h3_request_streams :: proc(config: H3_Server_Config) -> int {
	return config.max_request_streams if config.max_request_streams > 0 else
		H3_DEFAULT_REQUEST_STREAMS
}

h3_handlers_max :: proc(l: ^H3_Server) -> int {
	connections := l._live.config.max_connections

	if connections == 0 {
		connections = h3_listener_connections(l._config, 1)
	}

	return connections * h3_request_streams(l._config)
}

h3_server_valid :: proc(l: ^H3_Server) -> bool {
	return l != nil && l._self == l
}

h3_duplicate :: proc(socket: net.UDP_Socket) -> (net.UDP_Socket, Error) {
	when ODIN_OS == .Windows {
		return {}, .Unsupported_Operation
	} else {
		fd := posix.fcntl(posix.FD(socket), .DUPFD_CLOEXEC, i32(0))

		if fd < 0 {
			return {}, Platform_Error(i32(posix.errno()))
		}

		return net.UDP_Socket(fd), {}
	}
}

h3_record_get :: proc(l: ^H3_Server, id: H3_Stream_Id) -> (^H3_Record, Error) {
	if !h3_server_valid(l) {
		return nil, .Not_Initialized
	}

	if !is_current_task(l._task) {
		return nil, .Wrong_Task
	}

	if running := l._handling; running != nil {
		if rawptr(running) == id._state && running.generation == id._generation {
			return running, {}
		}
	}

	if id._state != nil {
		for rec in l._records {
			if rawptr(rec) == id._state && rec.generation == id._generation {
				return rec, {}
			}
		}
	}

	return nil, .Not_Initialized
}

h3_record_closed_error :: proc(rec: ^H3_Record) -> Error {
	if !rec.request.reset || rec.reset_sent {
		return .Handle_Closed
	}

	if rec.reason != nil {
		return rec.reason
	}

	return .Peer_Reset
}

h3_release_error :: proc(l: ^H3_Server, r: ^http3.Server_Request) -> Error {
	if r.refusal != {} {
		return .Capacity
	}

	switch r.release_reason {
	case .Completed:
		return nil
	case .Peer_Reset:
		return .Peer_Reset
	case .Deadline:
		return .Deadline_Exceeded
	case .Handler:
		return .Host_Cancelled
	case .Local:
		return mem.Allocator_Error.Out_Of_Memory
	case .Malformed:
		return protocol_failed()
	case .Peer_Closed:
		return .EOF
	case .Rejected:
		return .Host_Cancelled
	case .Connection:
		if l._stopped {
			return l._error if l._error != nil else .Host_Cancelled
		}

		return net.UDP_Recv_Error.Connection_Refused
	}

	return nil
}

h3_server_tunnel_owner_or_idle :: proc(t: ^H3_Server_Tunnel, name: string) -> bool {
	if t == nil || !h3_server_valid(t._listener) {
		return true
	}

	return owner_or_idle(t._listener._task, name)
}

h3_tunnel_record :: proc(t: ^H3_Server_Tunnel) -> (^H3_Record, Error) {
	if t == nil {
		return nil, .Not_Initialized
	}

	rec, error := h3_record_get(t._listener, { t._record, t._generation })

	if error != nil {
		return nil, error
	}

	if !rec.tunnel {
		return nil, .Wrong_Phase
	}

	if rec.connect == nil {
		return nil, h3_record_closed_error(rec)
	}

	return rec, {}
}

h3_tunnel_error :: proc(rec: ^H3_Record, status: http3.Connect_IO_Status) -> Error {
	switch status {
	case .None:
		return {}
	case .Pending:
		return .Pending
	case .End:
		if rec.finished {
			return .Wrong_Phase
		}

		return .EOF
	case .Cancelled:
		if rec.reset_sent {
			return .Handle_Closed
		}

		return .Peer_Reset
	case .Failed:
	}

	return internal_fault(.Invalid_Connection)
}

h3_record_open :: proc(l: ^H3_Server, r: ^http3.Server_Request) -> ^H3_Record {
	rec := h3_record_new(l)

	if rec == nil {
		return nil
	}

	allocator := budget.arena_allocator(&rec._arena)

	count := 0

	for field in r.headers {
		if field.name != "cookie" {
			count += 1
		}
	}

	cookies, joined := request_cookies_size(r.headers)

	if cookies > 0 {
		count += 1
	}

	storage, storage_failed := make([]u8, joined if cookies > 1 else 0, allocator)
	headers, headers_failed := make([]http.Header, count, allocator)

	if storage_failed != nil || headers_failed != nil {
		h3_record_arena_free(rec)
		return nil
	}

	at := 0
	l._generation += 1
	rec.listener = l
	rec.generation = l._generation
	rec.connection = r.connection

	if !h3_handler_started(l, rec) {
		h3_record_arena_free(rec)
		return nil
	}

	rec.capsule = r
	rec.connect = r.connect
	rec.storage, rec.headers = storage, headers
	rec.request = {
		id             = { rec, rec.generation },
		method         = r.method,
		path           = r.target,
		authority      = r.authority,
		scheme         = r.scheme,
		protocol       = r.protocol,
		content_length = -1,
		peer           = r.peer,
		peer_identity  = r.peer_identity,
		early          = r.early,
		allocator      = l._config.allocator,
	}

	index := 0
	cookie := false

	for field in r.headers {
		if field.name == "cookie" {
			if !cookie && cookies > 0 {
				cookie = true
				value := field.value

				if cookies > 1 {
					value = request_cookies_join(storage, &at, r.headers)
				} else if len(value) == 0 {
					value = h3_only_cookie(r.headers)
				}

				headers[index] = { field.name, value }
				index += 1
			}

			continue
		}

		headers[index] = { field.name, field.value }
		index += 1
		if field.name == "content-length" {
			if value, ok := strconv.parse_i64_of_base(field.value, 10); ok && value >= 0 {
				rec.request.content_length = value
			}
		}
	}

	rec.request.headers = headers

	if _, listed := append(&l._records, rec); listed != nil {
		h3_handler_finished(l, rec)
		h3_record_arena_free(rec)
		return nil
	}

	http3.held_block_take(&rec.held, r)
	return rec
}

h3_only_cookie :: proc(fields: []http3.Field) -> string {
	for field in fields {
		if field.name == "cookie" && len(field.value) > 0 {
			return field.value
		}
	}

	unreachable()
}

h3_record_new :: proc(l: ^H3_Server) -> ^H3_Record {
	pool := h3_record_pool(l)

	if pool == nil {
		return nil
	}

	arena: budget.Arena

	if budget.arena_init(&arena, pool, {}, H3_RECORD_ARENA_BYTES) != .None {
		return nil
	}

	rec, failed := new(H3_Record, budget.arena_allocator(&arena))

	if failed != nil {
		budget.arena_destroy(&arena)
		return nil
	}

	rec._arena = arena
	return rec
}

h3_record_arena_free :: proc(rec: ^H3_Record) {
	h3_record_body_free(rec)
	arena := rec._arena
	h3_arena_wipe(rec, false)
	budget.arena_destroy(&arena)
}

h3_record_body_free :: proc(rec: ^H3_Record) {
	if rec._body_arena.pool != nil {
		h3_arena_wipe(rec, true)
		budget.arena_destroy(&rec._body_arena)
	}
}

h3_arena_wipe :: proc(rec: ^H3_Record, body: bool) {
	arena := rec._body_arena if body else rec._arena

	for block := arena.first; block != nil; block = block.next {
		end := block.bytes if block != arena.current else arena.offset
		assert(end >= budget.ARENA_BLOCK_HEADER)
		assert(end <= block.bytes)
		data := (cast([^]u8)block)[budget.ARENA_BLOCK_HEADER:end]
		sanitizer.address_unpoison(data)
		mem.zero_explicit(raw_data(data), len(data))
		if block == arena.current do break
	}
}

h3_record_closed :: proc(rec: ^H3_Record, reset: bool) {
	if !rec.request.closed {
		rec.request.closed = true
		rec.request.reset = reset
	}

	rec.capsule = nil
	rec.connect = nil
	rec.exchange = nil
	rec.dirty = true
}

h3_record_free :: proc(l: ^H3_Server, rec: ^H3_Record) {
	for entry, i in l._records {
		if entry == rec {
			ordered_remove(&l._records, i)
			break
		}
	}

	h3_record_release(l, rec)
}

h3_record_release :: proc(l: ^H3_Server, rec: ^H3_Record) {
	if l._handling == rec {
		l._handling = nil
	}

	l._frees += 1
	h3_handler_finished(l, rec)
	h3_record_mark(rec)
	if rec.deferred_begun {
		deferred_destroy(&rec.deferred)
	}

	http3.held_block_give(&rec.held)
	h3_record_arena_free(rec)
}

h3_record_fields :: proc(
	rec: ^H3_Record,
	headers: []http.Header,
	content_length: i64,
	status: HTTP_Status,
	method: string,
	with_length: bool,
) -> Error {
	allocator := budget.arena_allocator(&rec._arena)
	bytes := 0

	for header in headers {
		bytes += len(header.name) + len(header.value)
		if bytes > http.MAX_HEADER_SIZE {
			return .Capacity
		}
	}

	bytes += 20
	capacity := min(len(headers) + 1, H3_RESPONSE_FIELDS)
	fields, fields_failed := make([]http3.Field, capacity, allocator)
	names, names_failed := make([]u8, bytes, allocator)

	if fields_failed != nil || names_failed != nil {
		delete(fields, allocator)
		delete(names, allocator)
		cause := fields_failed if fields_failed != nil else names_failed

		return cause
	}

	count, ok := h3_response_fields(
		fields,
		names,
		headers,
		content_length,
		status,
		method,
		with_length,
	)

	if !ok {
		delete(fields, allocator)
		delete(names, allocator)
		if len(headers) + 2 >= H3_RESPONSE_FIELDS {
			return .Capacity
		}

		return General_Error.Invalid_Config
	}

	if h3_response_block_bound(fields[:count]) > http3.RESPONSE_BLOCK_BYTES {
		delete(fields, allocator)
		delete(names, allocator)
		return .Capacity
	}

	delete(rec.fields, allocator)
	delete(rec.names, allocator)
	rec.fields = fields[:count]
	rec.names = names

	return {}
}

h3_response_block_bound :: proc(fields: []http3.Field) -> int {
	H3_FIELD_OVERHEAD :: 6
	bound :=
		8 +
		len(":status") +
		3 +
		H3_FIELD_OVERHEAD +
		len("date") +
		http.DATE_LENGTH +
		H3_FIELD_OVERHEAD

	for field in fields {
		bound += len(field.name) + len(field.value) + H3_FIELD_OVERHEAD
	}

	return bound
}

h3_response_fields :: proc(
	fields: []http3.Field,
	names: []u8,
	headers: []http.Header,
	content_length: i64,
	status: HTTP_Status,
	method: string,
	with_length: bool,
) -> (
	int,
	bool,
) {
	count, used := 0, 0

	for header in headers {
		if len(header.name) + len(header.value) > len(names) - used {
			return 0, false
		}

		start := used

		for c in transmute([]u8)header.name {
			names[used] = c + 32 if c >= 'A' && c <= 'Z' else c
			used += 1
		}

		lower := string(names[start:used])

		if http.response_header_forbidden_h2_h3(lower) || lower == "content-length" {
			used = start
			continue
		}

		value := http.header_value_trim(header.value)

		if !http.header_name_valid(lower) { return 0, false }
		if !http.header_value_valid(value) { return 0, false }
		if count == len(fields) { return 0, false }

		value_at := used
		used += copy(names[used:], value)
		fields[count] = { lower, string(names[value_at:used]), false }
		count += 1
	}

	if with_length &&
	   content_length >= 0 &&
	   int(status) >= 200 &&
	   status != .No_Content &&
	   status != .Not_Modified &&
	   (http.response_body_allowed(status, method) || method == "HEAD") {
		if count == len(fields) || len(names) - used < 20 {
			return 0, false
		}

		text := strconv.write_int(names[used:], content_length, 10)
		used += len(text)
		fields[count] = { "content-length", text, false }
		count += 1
	}

	return count, true
}

h3_record_run :: proc(l: ^H3_Server, rec: ^H3_Record) {
	for call in 0 ..< H3_HANDLER_YIELDS {
		outer, frees := l._handling, l._frees
		l._handling = rec
		result := l._handler(l, &rec.request, l._user)
		l._handling = outer if l._frees == frees else nil

		if result == .Done {
			rec.handler_done = true
			h3_handler_finished(l, rec)
			h3_record_mark(rec)
			if !rec.request.closed && !rec.whole {
				rec.abandoned = true
			}

			return
		}

		if result == .Waiting {
			return
		}

		if call == H3_HANDLER_YIELDS - 1 {
			rec.dirty = true
			l._again = true
		}
	}
}

h3_record_mark :: proc(rec: ^H3_Record) {
	rec.listener._again = true

	if rec.capsule != nil && rec.capsule.live != nil {
		http3.request_mark(rec.capsule)
		return
	}

	http3.listener_mark(&rec.listener._live, rec.connection)
}

h3_run_changed :: proc(l: ^H3_Server) -> bool {
	ran := false

	for i := 0; i < len(l._records); i += 1 {
		rec := l._records[i]

		if rec.deferred_begun && deferred_poll(&rec.deferred) {
			rec.dirty = true
		}

		if rec.dirty && !rec.handler_done {
			rec.dirty = false
			ran = true
			h3_record_run(l, rec)
			if rec.tunnel && rec.connect != nil {
				rec.readiness = h3_record_readiness(rec, rec.connect)
			}

			h3_record_mark(rec)
		}

		if rec.drained && h3_exchange_moved(rec) {
			rec.drained = false
			h3_record_mark(rec)
		}
	}

	kept := 0

	for rec in l._records {
		if rec.handler_done && rec.request.closed {
			h3_record_release(l, rec)
			continue
		}

		l._records[kept] = rec
		kept += 1
	}

	resize(&l._records, kept)
	return ran
}

h3_exchange_moved :: proc(rec: ^H3_Record) -> bool {
	x := rec.exchange

	if x == nil {
		return false
	}

	if x.state != .Producing {
		return true
	}

	_, have := exchange_body(x)

	return have
}

H3_Handler_Table :: struct {
	entries: []H3_Handler_Count,
	used:    int,
}

H3_Handler_Count :: struct {
	connection: u64,
	count:      int,
}

H3_HANDLER_TABLE_MIN :: 64

h3_handler_table_init :: proc(
	t: ^H3_Handler_Table,
	connections: int,
	allocator: mem.Allocator,
) -> mem.Allocator_Error {
	size := H3_HANDLER_TABLE_MIN

	for size < 2 * connections {
		size *= 2
	}

	t.entries = make([]H3_Handler_Count, size, allocator) or_return
	t.used = 0
	return nil
}

h3_handler_table_destroy :: proc(t: ^H3_Handler_Table, allocator: mem.Allocator) {
	delete(t.entries, allocator)
	t^ = {}
}

h3_handler_home :: proc(t: ^H3_Handler_Table, connection: u64) -> int {
	return int((connection * 0x9e3779b97f4a7c15) >> 32) & (len(t.entries) - 1)
}

h3_handler_find :: proc(t: ^H3_Handler_Table, connection: u64) -> int {
	assert(connection != 0)
	if t.used == 0 {
		return -1
	}

	mask := len(t.entries) - 1

	for at := h3_handler_home(t, connection); t.entries[at].connection != 0; at = (at + 1) & mask {
		if t.entries[at].connection == connection {
			return at
		}
	}

	return -1
}

h3_handler_insert :: proc(t: ^H3_Handler_Table, connection: u64) -> (int, bool) {
	assert(connection != 0)
	if 2 * (t.used + 1) > len(t.entries) {
		return -1, false
	}

	mask := len(t.entries) - 1
	at := h3_handler_home(t, connection)

	for t.entries[at].connection != 0 {
		assert(t.entries[at].connection != connection)
		at = (at + 1) & mask
	}

	t.entries[at] = { connection = connection }
	t.used += 1
	return at, true
}

h3_handler_remove :: proc(t: ^H3_Handler_Table, at: int) {
	mask := len(t.entries) - 1
	hole := at

	for next := (hole + 1) & mask; t.entries[next].connection != 0; next = (next + 1) & mask {
		home := h3_handler_home(t, t.entries[next].connection)

		if (next - home) & mask >= (next - hole) & mask {
			t.entries[hole] = t.entries[next]
			hole = next
		}
	}

	t.entries[hole] = {}
	t.used -= 1
}

h3_connection_handlers :: proc(l: ^H3_Server, connection: u64) -> int {
	at := h3_handler_find(&l._handlers, connection)

	return l._handlers.entries[at].count if at >= 0 else 0
}

h3_connection_handlers_scan :: proc(l: ^H3_Server, connection: u64) -> int {
	count := 0

	for rec in l._records {
		if rec.connection == connection && !rec.handler_done {
			count += 1
		}
	}

	return count
}

h3_handler_started :: proc(l: ^H3_Server, rec: ^H3_Record) -> bool {
	if rec.connection == 0 || rec.counted {
		return true
	}

	at := h3_handler_find(&l._handlers, rec.connection)

	if at < 0 {
		inserted, ok := h3_handler_insert(&l._handlers, rec.connection)

		if !ok {
			return false
		}

		at = inserted
	}

	l._handlers.entries[at].count += 1
	l._started += 1
	rec.counted = true

	return true
}

h3_handler_finished :: proc(l: ^H3_Server, rec: ^H3_Record) {
	if !rec.counted {
		return
	}

	rec.counted = false
	l._started -= 1
	assert(l._started >= 0)
	at := h3_handler_find(&l._handlers, rec.connection)
	assert(at >= 0)
	entry := &l._handlers.entries[at]
	entry.count -= 1
	assert(entry.count >= 0)

	if entry.count == 0 {
		h3_handler_remove(&l._handlers, at)
	}
}

h3_on_request :: proc(
	user: rawptr,
	r: ^http3.Server_Request,
	response: ^http3.Server_Response,
) -> http3.Response_Status {
	l := cast(^H3_Server)user
	rec := cast(^H3_Record)r.user_data

	if rec == nil {
		if r.connection != 0 &&
		   h3_connection_handlers(l, r.connection) >= h3_request_streams(l._config) {
			return .Pending
		}

		if l._started >= h3_handlers_max(l) {
			response^ = { status = .Service_Unavailable }
			return .Ready
		}

		rec = h3_record_open(l, r)
		if rec == nil {
			response^ = { status = .Service_Unavailable }
			return .Ready
		}

		r.user_data = rec
	}

	if !rec.answered && !rec.handler_done {
		rec.dirty = false
		h3_record_run(l, rec)
	}

	if r.refusal != {} {
		rec.exchange = nil
		response^ = { status = r.refusal }
		return .Ready
	}

	if rec.abandoned {
		return .Failed
	}

	if !rec.answered {
		return .Pending
	}

	if !rec.tunnel && !rec.whole {
		x := rec.exchange

		if x == nil || (x.state != .Producing && x.state != .Finishing) {
			return .Failed
		}
	}

	rec.ready = true
	r.response_min_rate = rec.rate_override
	response.status = rec.status
	response.headers = rec.fields
	if rec.tunnel {
		response.duplex = {
			data   = rec,
			resume = h3_duplex_resume,
			drop   = h3_duplex_drop,
		}

	} else if rec.whole && rec.pieces == nil {
		response.body = rec.inline

	} else if rec.whole {
		response.stream = {
			data = rec,
			next = h3_pieces_next,
		}

	} else {
		response.stream = {
			data = rec,
			next = h3_stream_next,
			drop = h3_stream_drop,
		}
	}

	return .Ready
}

h3_on_body :: proc(user: rawptr, r: ^http3.Server_Request) {
	if rec := cast(^H3_Record)r.user_data; rec != nil {
		rec.dirty = true
	}
}

h3_on_release :: proc(user: rawptr, r: ^http3.Server_Request) {
	l := cast(^H3_Server)user
	rec := cast(^H3_Record)r.user_data
	r.user_data = nil
	if rec == nil {
		return
	}

	h3_record_closed(rec, !r.completed || r.refusal != {})
	rec.reason = h3_release_error(l, r)

	l._again = true
}

h3_on_early :: proc(data: rawptr, r: ^http3.Server_Request) -> bool {
	l := cast(^H3_Server)data

	if l._config.early == nil {
		return false
	}

	view := H3_Request {
		method         = r.method,
		path           = r.target,
		authority      = r.authority,
		scheme         = r.scheme,
		protocol       = r.protocol,
		content_length = -1,
		peer           = r.peer,
		early          = true,
		allocator      = l._config.allocator,
	}

	return l._config.early(&view, l._config.early_user)
}

h3_stream_next :: proc(data: rawptr, dst: []u8) -> (int, http3.Stream_Status) {
	rec := cast(^H3_Record)data

	if rec.abandoned {
		return 0, .Failed
	}

	x := rec.exchange

	if x == nil {
		return 0, .Failed
	}

	#partial switch x.state {
	case .Producing, .Finishing:
	case:
		return 0, .Failed
	}

	for {
		body, have := exchange_body(x)

		if !have {
			break
		}

		if len(body) > rec.offset {
			n := copy(dst, body[rec.offset:])
			rec.offset += n
			if rec.offset == len(body) {
				rec.offset = 0
				_ = exchange_release_body(x)
				rec.dirty = true
			}

			rec.drained = false
			h3_record_mark(rec)
			return n, .Chunk
		}

		rec.offset = 0
		_ = exchange_release_body(x)
		rec.dirty = true
	}

	if x.state == .Finishing {
		_ = exchange_complete(x)
		rec.exchange = nil
		rec.dirty = true
		rec.drained = false
		return 0, .Done
	}

	rec.drained = true

	return 0, .Pending
}

h3_stream_drop :: proc(data: rawptr) {
	rec := cast(^H3_Record)data
	rec.exchange = nil
}

h3_duplex_resume :: proc(data: rawptr, endpoint: ^http3.Connect_Stream) -> http3.Duplex_Status {
	rec := cast(^H3_Record)data

	if rec.abandoned {
		return .Failed
	}

	if rec.capsule != nil {
		rec.connect = endpoint
	}

	readiness := h3_record_readiness(rec, endpoint)
	remote_fin := readiness.remote_fin
	changed := readiness != rec.readiness
	rec.readiness = readiness

	if rec.step != nil && !rec.step_done {
		if changed || rec.step_again {
			rec.step_again = false
			for call in 0 ..< H3_HANDLER_YIELDS {
				result := rec.step(&rec.view, rec.step_user)

				if result == .Done {
					rec.step_done = true
					rec.finished = true
					return .Done
				}

				if result == .Waiting {
					break
				}

				if call == H3_HANDLER_YIELDS - 1 {
					rec.step_again = true
					h3_record_mark(rec)
				}
			}

			rec.readiness = h3_record_readiness(rec, endpoint)
		}

	} else if changed {
		rec.dirty = true
	}

	if rec.finished && remote_fin && endpoint.input_n == 0 {
		return .Done
	}

	return .Pending
}

h3_record_readiness :: proc(rec: ^H3_Record, endpoint: ^http3.Connect_Stream) -> H3_Readiness {
	readable, writable, remote_fin, cancelled := http3.connect_stream_status(endpoint)

	return {
		readable = readable,
		writable = writable,
		remote_fin = remote_fin,
		cancelled = cancelled,
		closed = rec.request.closed,
	}
}

h3_duplex_drop :: proc(data: rawptr) {
}
