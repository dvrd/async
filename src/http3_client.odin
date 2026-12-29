package async

import "core:crypto/x509"
import "core:mem"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:time"
import http "http"
import http3 "http/v3"
import rt "runtime"

H3_DEFAULT_LANES :: http3.DEFAULT_POOL_LANES
H3_DEFAULT_INFORMATIONAL :: http3.MAX_INFORMATIONAL

H3_Pool_Config :: struct {
	max_lanes:               int,
	idle:                    H3_Idle_Config,
	qpack:                   H3_Qpack_Config,
	ecn:                     bool,
	receive_buffer_bytes:    int,
	max_response_body_bytes: i64,
	max_decoded_bytes:       i64,
	max_head_bytes:          int,
	max_informational:       int,
	decode:                  bit_set[Coding],
	body_idle_timeout:       time.Duration,
	allocator:               mem.Allocator,
}

H3_Pool :: struct {
	_pool:              http3.Pool,
	_mutex:             sync.Mutex,
	_system_roots:      Cert_Pool,
	_have_system_roots: bool,
	_load_system_roots: proc(pool: ^Cert_Pool) -> (bool, TLS_Error),
	_config:            H3_Pool_Config,
	_allocator:         mem.Allocator,
	_self:              ^H3_Pool,
	_users:             int,
	_keeper:            ^H3_Keeper,
	_keeper_records:    [2]H3_Keeper,
	_drops_pending:     bool,
	_keepers:           int,
}

H3_Keeper :: struct {
	_task:    Task,
	_pool:    ^H3_Pool,
	_runtime: ^Runtime,
	_busy:    bool,
	_live:    bool,
	_at:      time.Tick,
	_parked:  bool,
	_passes:     int,
	_contended:  int,
	_arrivals:   int,
	_backoff:    time.Duration,
	_watches: [http3.POOL_CAP]H3_Keeper_Watch,
}

H3_Keeper_Watch :: struct {
	_drop:    bool,
	_lane:    u64,
	_socket:  Datagram_Socket,
	_watched: bool,
}

H3_Response :: struct {
	status:         HTTP_Status,
	headers:        []http.Header,
	content_length: i64,
	coding:         Coding,
}

H3_Failure_Detail :: struct {
	error:         Error,
	http:          http.Error,
	client:        http3.Client_Error,
	decode:        Coding_Decode_Error,
	tls:           TLS_Error,
	peer_code:     u64,
	not_processed: bool,
	lane_lost:     bool,
}

H3_NO_DEADLINE :: time.Time{ _nsec = max(i64) }

h3_failure_cause :: proc(f: H3_Failure_Detail) -> Error {
	if f.error == nil {
		return nil
	}

	if f.decode != .None {
		return f.decode
	}

	if f.http != nil && f.http != .IO_Failed && f.http != .Deadline_Failed {
		return http_cause(f.http)
	}

	if f.tls != nil {
		return tls_cause(f.tls)
	}

	#partial switch f.client {
	case .Certificate:
		return TLS_Protocol_Error.Bad_Certificate
	case .Body_Limit:
		return HTTP_Error.Body_Oversized
	}

	return f.error
}

H3_Exchange :: struct {
	_self:            ^H3_Exchange,
	_pool:            ^H3_Pool,
	_task:            ^Task,
	_runtime:         ^Runtime,
	_allocator:       mem.Allocator,
	_state:           H3_Client_State,
	_target:          H3_Target,
	_resolve:         Resolve,
	_resolving:       bool,
	_px:              http3.Pool_Exchange,
	_begun:           bool,
	_watch:           Datagram_Socket,
	_watched:         bool,
	_request:         http3.Client_Request,
	_upload:          http3.Upload_Source,
	_sink:            http3.Body_Sink,
	_method:          http.Method,
	_content_length:  i64,
	_written:         i64,
	_finished:        bool,
	_out:             []u8,
	_out_n:           int,
	_request_trailers: []http3.Field,
	_trailer_names:   []u8,
	_in:              []u8,
	_in_at, _in_n:    int,
	_in_end:          bool,
	_head:            bool,
	_started:         bool,
	_response:        H3_Response,
	_header_storage:  []u8,
	_trailers:        []http.Header,
	_trailer_storage: []u8,
	_decoder:         Body_Decoder,
	_decoding:        bool,
	_decode_off:      bool,
	_decode_done:     bool,
	_coded_seen:      bool,
	_on_wire:         bool,
	_idle_timeout:    time.Duration,
	_idle:            Idle_Clock,
	_head_bound:      bool,
	_error:           Error,
	_failure:         H3_Failure_Detail,
}

H3_Client_Tunnel :: struct {
	_self:           ^H3_Client_Tunnel,
	_pool:           ^H3_Pool,
	_task:           ^Task,
	_runtime:        ^Runtime,
	_allocator:      mem.Allocator,
	_state:          H3_Client_State,
	_target:         H3_Target,
	_resolve:        Resolve,
	_resolving:      bool,
	_connect:        ^http3.Client_Connect,
	_request:        http3.Client_Request,
	_watch:          Datagram_Socket,
	_watched:        bool,
	_status:         HTTP_Status,
	_headers:        []http.Header,
	_header_storage: []u8,
	_step:           H3_Client_Tunnel_Step,
	_step_user:      rawptr,
	_step_again:     bool,
	_step_done:      bool,
	_again:          bool,
	_readiness:      H3_Readiness,
	_finished:       bool,
	_reset_sent:     bool,
	_wake_at:        Deadline,
	_error:          Error,
	_failure:        H3_Failure_Detail,
}

H3_Client_Tunnel_Step :: #type proc(t: ^H3_Client_Tunnel, user: rawptr) -> Resume_Result

h3_pool_init :: proc(p: ^H3_Pool, config: H3_Pool_Config) -> Error {
	if p == nil {
		return General_Error.Invalid_Config
	}

	if p._self != nil {
		return General_Error.Already_Initialized
	}

	settings, valid := h3_pool_config_resolve(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	allocator := settings.allocator
	p^ = {}
	pool_config := http3.Pool_Config {
		max_lanes            = settings.max_lanes,
		idle                 = settings.idle,
		nonblocking          = true,
		receive_buffer_bytes = settings.receive_buffer_bytes,
	}

	if http3.pool_init(&p._pool, pool_config, allocator) != .None {
		p^ = {}
		return General_Error.Invalid_Config
	}

	p._config = settings
	p._allocator = allocator
	p._self = p

	return {}
}

h3_pool_destroy :: proc(p: ^H3_Pool) -> Error {
	if p == nil || p._self != p {
		return .Not_Initialized
	}

	if sync.atomic_load(&p._users) > 0 {
		return .Task_Busy
	}

	sync.lock(&p._mutex)
	if sync.atomic_load(&p._keepers) > 0 {
		for &k in p._keeper_records {
			if k._live {
				_ = cancel(k._runtime, &k._task)
			}
		}

		sync.unlock(&p._mutex)
		return .Task_Busy
	}

	http3.pool_close(&p._pool)
	if p._have_system_roots {
		cert_pool_destroy(&p._system_roots)
	}

	sync.unlock(&p._mutex)
	p^ = {}

	return {}
}

h3_keeper_arm :: proc(p: ^H3_Pool, r: ^Runtime) {
	h3_keeper_drop_held(p)
	wait, armed := http3.pool_next_wait(&p._pool)

	if !armed {
		return
	}

	at := time.tick_add(rt.clock_tick(), wait)

	if k := p._keeper; k != nil && k._live && !rt.cancelled(&k._task) {
		if k._parked || time.tick_diff(at, k._at) > 0 {
			k._at = at
		}

		if wake(k._runtime, &k._task) {
			return
		}
	}

	for &k in p._keeper_records {
		if !k._busy {
			h3_keeper_spawn(p, &k, r, at)
			return
		}
	}
}

h3_keeper_spawn :: proc(p: ^H3_Pool, k: ^H3_Keeper, r: ^Runtime, at: time.Tick) {
	assert(!k._busy)
	k^ = {
		_task = {
			data      = k,
			resume    = h3_keeper_resume,
			on_cancel = h3_keeper_cancel,
			on_done   = h3_keeper_done,
		},
		_pool = p,
		_runtime = r,
		_at = at,
	}

	sync.atomic_add(&p._keepers, 1)
	if spawn(r, &k._task) != nil {
		sync.atomic_sub(&p._keepers, 1)
		return
	}

	k._busy, k._live = true, true
	p._keeper = k
}

h3_keeper_drop_held :: proc(p: ^H3_Pool) {
	for &slot, i in p._pool.slots {
		if slot.holds == 0 {
			continue
		}

		for &k in p._keeper_records {
			if h3_keeper_watch_drop(&k._watches[i]) {
				p._drops_pending = true
			}
		}
	}
}

h3_keeper_watch_drop :: proc(w: ^H3_Keeper_Watch) -> (busy: bool) {
	if !w._watched {
		return false
	}

	if close(w._socket) == .Task_Busy {
		w._drop = true
		return true
	}

	w^ = {}

	return false
}

h3_pool_unlock :: proc(p: ^H3_Pool) {
	pending := p._drops_pending
	sync.unlock(&p._mutex)

	for spins := 0; pending; spins += 1 {
		if spins < 64 {
			sync.cpu_relax()
		} else {
			time.sleep(50 * time.Microsecond)
		}

		sync.lock(&p._mutex)
		pending = false
		for &k in p._keeper_records {
			for &w in k._watches {
				if w._drop && h3_keeper_watch_drop(&w) {
					pending = true
				}
			}
		}

		p._drops_pending = pending
		sync.unlock(&p._mutex)
	}
}

h3_keeper_watch_close :: proc(w: ^H3_Keeper_Watch) {
	if w._watched {
		_ = close(w._socket)
	}

	w^ = {}
}

h3_keeper_contended :: proc(k: ^H3_Keeper) -> Resume_Result {
	sync.atomic_add(&k._contended, 1)
	k._backoff = clamp(2 * k._backoff, 50 * time.Microsecond, 5 * time.Millisecond)
	error := sleep_until(k._runtime, deadline_after(k._runtime, k._backoff))

	if error == .Pending {
		return .Waiting
	}

	return .Yield
}

h3_keeper_resume :: proc(data: rawptr) -> Resume_Result {
	k := cast(^H3_Keeper)data
	p := k._pool

	if !sync.try_lock(&p._mutex) {
		return h3_keeper_contended(k)
	}

	k._passes += 1
	k._backoff = 0

	if p._keeper != k {
		h3_keeper_unwatch(k)
		sync.unlock(&p._mutex)
		return .Waiting
	}

	now := rt.clock_tick()
	due := time.tick_diff(k._at, now) >= 0
	served := false
	input := h3_keeper_watch(k)

	if input || due {
		bound := time.time_add(rt.clock_wall(), http3.CLIENT_MAX_WAIT)
		_ = http3.pool_maintain(&p._pool, bound)
		served = true
	}

	if served && !due {
		k._arrivals += 1
	}

	wait, armed := http3.pool_next_wait(&p._pool)
	k._parked = !armed

	if !armed {
		h3_keeper_unwatch(k)
		sync.unlock(&p._mutex)
		return .Waiting
	}

	if served && h3_keeper_watch(k) {
		sync.unlock(&p._mutex)
		return .Yield
	}

	if served && wait <= 0 {
		wait = time.Millisecond
	}

	k._at = time.tick_add(now, wait)
	r := k._runtime
	sync.unlock(&p._mutex)

	error := sleep_until(r, deadline_after(r, wait))

	if error == .Pending {
		return .Waiting
	}

	assert(error == nil, "the keeper sleeps on its own runtime")

	return .Yield
}

h3_keeper_watch :: proc(k: ^H3_Keeper) -> (ready: bool) {
	p := k._pool

	for &slot, i in p._pool.slots {
		w := &k._watches[i]
		c := slot.client
		_, open := http3.client_socket(c)
		want := open && slot.holds == 0 && c.adopted

		if w._watched && (w._drop || !want || w._lane != slot.lane) {
			h3_keeper_watch_close(w)
		}

		if !want {
			continue
		}

		if !w._watched {
			if h3_watch_open(&w._socket, &w._watched, &k._task, c) != nil {
				continue
			}

			w._lane = slot.lane
		}

		switch wait_datagram(w._socket, true, c.pending_output.n > 0) {
		case nil:
			ready = true
		case .Pending:
		case:
			h3_keeper_watch_close(w)
		}
	}

	return
}

h3_keeper_unwatch :: proc(k: ^H3_Keeper) {
	for &w in k._watches {
		h3_keeper_watch_close(&w)
	}
}

h3_keeper_cancel :: proc(data: rawptr) -> Resume_Result {
	k := cast(^H3_Keeper)data
	p := k._pool

	if !sync.try_lock(&p._mutex) {
		return h3_keeper_contended(k)
	}

	h3_keeper_unwatch(k)
	k._live = false
	sync.unlock(&p._mutex)

	return .Done
}

h3_keeper_done :: proc(data: rawptr) {
	k := cast(^H3_Keeper)data
	p := k._pool
	sync.lock(&p._mutex)
	assert(!k._live)
	k._busy = false
	if p._keeper == k {
		p._keeper = nil
	}

	sync.unlock(&p._mutex)
	sync.atomic_sub(&p._keepers, 1)
}

h3_exchange_begin :: proc(
	p: ^H3_Pool,
	x: ^H3_Exchange,
	task: ^Task,
	request: ^http.Request,
	content_length: i64,
	dial: Dial_Config,
) -> Error {
	if p == nil || x == nil || request == nil || task == nil || task.runtime == nil {
		return General_Error.Invalid_Config
	}

	if p._self != p {
		return .Not_Initialized
	}

	if x._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	if content_length < -1 {
		return h3_exchange_begin_failed(x, General_Error.Invalid_Config, {})
	}

	if url, parsed := http.url_parse(request.url); parsed == nil && http.url_is_websocket(url) {
		return h3_exchange_begin_failed(x, General_Error.Invalid_Config, { http = .Invalid_URL })
	}

	x^ = {
		_self           = x,
		_pool           = p,
		_task           = task,
		_runtime        = task.runtime,
		_allocator      = p._allocator,
		_method         = request.method,
		_content_length = content_length,
		_idle_timeout   = p._config.body_idle_timeout,
	}

	context.allocator = x._allocator
	sync.atomic_add(&p._users, 1)

	if error, tls := h3_target_init(&x._target, p, task.runtime, dial); error != nil {
		h3_exchange_free(x)
		return h3_exchange_begin_failed(x, error, { tls = tls })
	}

	pushed_length, built := h3_exchange_fields(x, request^, content_length)

	if built != nil {
		h3_exchange_free(x)
		error: Error = General_Error.Invalid_Config
		if allocation, failed := built.(mem.Allocator_Error); failed {
			error = allocation
		}

		return h3_exchange_begin_failed(x, error, { http = built })
	}

	out, out_error := make([]u8, H3_UPLOAD_BUFFER, x._allocator)
	input, in_error := make([]u8, H3_RESPONSE_BUFFER, x._allocator)
	x._out, x._in = out, input
	if out_error != nil || in_error != nil {
		h3_exchange_free(x)
		cause := out_error if out_error != nil else in_error

		return h3_exchange_begin_failed(x, cause, {})
	}

	x._upload = {
		data           = x,
		content_length = pushed_length,
		next           = h3_upload_next,
		trailers       = h3_upload_trailers,
	}

	x._sink = {
		data  = x,
		write = h3_sink_write,
	}

	x._request.upload = &x._upload
	x._request.body_sink = &x._sink
	x._request.max_response_bytes = int(p._config.max_response_body_bytes)
	x._request.qpack = p._config.qpack
	x._request.max_head_bytes = p._config.max_head_bytes
	x._request.max_informational = p._config.max_informational
	x._request.ecn = p._config.ecn
	h3_target_request(&x._target, &x._request)
	if !http3.client_request_valid(x._request) {
		h3_exchange_free(x)
		return h3_exchange_begin_failed(x, General_Error.Invalid_Config, {})
	}

	sync.lock(&p._mutex)
	if http3.pool_lanes_held(&p._pool) {
		h3_pool_unlock(p)
		h3_exchange_free(x)
		return h3_exchange_begin_failed(x, .Capacity, { client = .Capacity })
	}

	target := &x._target
	hit := http3.pool_lookup(&p._pool, target.name, target.port, x._request, target.roots)

	if hit {
		e := http3.pool_exchange_begin(
			&p._pool,
			&x._px,
			{ port = target.port },
			target.name,
			x._request,
			target.roots,
			deadline_to_time(x._runtime, target.deadline),
			true,
			x,
		)
		h3_keeper_arm(p, x._runtime)
		if e == .None {
			x._begun = true
			x._state = .Running
		} else if e != .Capacity {
			h3_pool_unlock(p)
			h3_exchange_free(x)
			return h3_exchange_begin_failed(x, h3_client_error(e), { client = e })
		}
	}

	h3_pool_unlock(p)
	if x._begun {
		return {}
	}

	if error := resolve_begin(&x._resolve, task, dial); error != nil {
		h3_exchange_free(x)
		return h3_exchange_begin_failed(x, error, {})
	}

	x._resolving = true
	x._state = .Resolving

	return {}
}

h3_exchange_resume :: proc(x: ^H3_Exchange) -> Resume_Result {
	if x == nil || x._self != x {
		return .Done
	}

	if !owner_resume(x._task, "h3_exchange_resume") {
		return .Done
	}

	context.allocator = x._allocator

	if x._state == .Resolving {
		addresses, error := resolve_finish(&x._resolve)

		if error == .Pending {
			if resolve_wait(&x._resolve) == .Pending {
				return .Waiting
			}

			return .Yield
		}

		if error == nil && len(addresses) == 0 {
			error = net.Resolve_Error.Unable_To_Resolve
		}

		if error != nil {
			h3_exchange_fail(x, error, .None)
			return .Done
		}

		address := addresses[0]
		resolve_destroy(&x._resolve)
		x._resolving = false
		p := x._pool
		target := &x._target
		sync.lock(&p._mutex)
		e := http3.pool_exchange_begin(
			&p._pool,
			&x._px,
			address,
			target.name,
			x._request,
			target.roots,
			deadline_to_time(x._runtime, target.deadline),
			false,
			x,
		)
		h3_keeper_arm(p, x._runtime)
		h3_pool_unlock(p)
		if e != .None {
			h3_exchange_fail(x, h3_client_error(e), e)
			return .Done
		}

		x._begun = true
		x._state = .Running
	}

	if x._state != .Running {
		return .Done
	}

	p := x._pool
	sync.lock(&p._mutex)
	done, idle, e := http3.pool_exchange_step(&x._px)
	c := x._px.client
	reset_code: Maybe(u64)
	if c != nil {
		reset_code = c.reset_code
		x._on_wire = x._on_wire || c.request_on_wire
		if !x._head {
			if status, ready := http3.client_response_status(c); ready {
				h3_exchange_on_head(x, c, status)
			}
		}

		x._started = x._started || x._head || c.informational > 0
	}

	if x._state == .Done {
		http3.pool_exchange_end(&x._px)
		h3_keeper_arm(p, x._runtime)
		x._begun = false
		h3_pool_unlock(p)
		h3_watch_close(&x._watch, &x._watched)
		return .Done
	}

	if done {
		if e == .None && c != nil {
			h3_exchange_on_trailers(x, c)
			x._in_end = x._error == nil
		}

		too_many := e == .Capacity && http3.client_informational_exceeded(c)
		lane_lost := e != .None && c != nil && h3_exchange_lane_lost(x, c)
		http3.pool_exchange_end(&x._px)
		h3_keeper_arm(p, x._runtime)
		x._begun = false
		h3_pool_unlock(p)
		h3_watch_close(&x._watch, &x._watched)
		if e != .None {
			first := x._error == nil
			code, reset := reset_code.?
			h3_exchange_fail(x, h3_client_error(e), e, code if reset else 0)
			if first {
				x._failure.lane_lost = lane_lost
			}

			if first && too_many {
				x._failure.http = .Too_Many_Informational
			}
		}

		x._state = .Done
		return .Done
	}

	if idle_clock_expired(&x._idle, x._runtime) {
		h3_pool_unlock(p)
		h3_exchange_release(x)
		h3_exchange_fail(x, .Deadline_Exceeded, .Deadline)
		return .Done
	}

	if !idle {
		h3_pool_unlock(p)
		return .Yield
	}

	if !x._watched {
		if error := h3_watch_open(&x._watch, &x._watched, x._task, c); error != nil {
			if x._begun {
				http3.pool_exchange_end(&x._px)
				h3_keeper_arm(p, x._runtime)
				x._begun = false
			}

			h3_pool_unlock(p)
			h3_exchange_fail(x, error, .None)
			return .Done
		}
	}

	wait, armed, write := http3.client_next_wait(c)
	h3_pool_unlock(p)

	result, error := h3_wait(
		x._runtime,
		x._watch,
		x._watched,
		wait,
		armed,
		write,
		idle_clock_deadline(&x._idle, x._runtime),
	)

	if error != nil {
		h3_exchange_release(x)
		h3_exchange_fail(x, error, .None)
		return .Done
	}

	return result
}

h3_exchange_write :: proc(x: ^H3_Exchange, data: []u8) -> (int, Error) {
	if error := h3_exchange_check(x); error != nil {
		return 0, error
	}

	if x._error != nil {
		return 0, x._error
	}

	if x._finished {
		return 0, .Wrong_Phase
	}

	if x._state == .Done {
		return 0, .Handle_Closed
	}

	if x._content_length >= 0 && i64(len(data)) > x._content_length - x._written {
		return 0, General_Error.Invalid_Config
	}

	n := copy(x._out[x._out_n:], data)
	x._out_n += n
	x._written += i64(n)
	if n == 0 && len(data) > 0 {
		return 0, .Pending
	}

	return n, {}
}

h3_exchange_finish :: proc(x: ^H3_Exchange, trailers: []http.Header = nil) -> Error {
	if error := h3_exchange_check(x); error != nil {
		return error
	}

	if x._error != nil {
		return x._error
	}

	if x._finished {
		return {}
	}

	if x._content_length >= 0 && x._written != x._content_length {
		return .Wrong_Phase
	}

	if len(trailers) > 0 {
		bytes := 0

		for header in trailers {
			bytes += len(header.name) + len(header.value)
		}

		fields, fields_error := make([]http3.Field, len(trailers), x._allocator)
		names, names_error := make([]u8, bytes, x._allocator)

		if fields_error != nil || names_error != nil {
			delete(fields, x._allocator)
			delete(names, x._allocator)
			cause := fields_error if fields_error != nil else names_error

			return cause
		}

		used := 0

		for header, i in trailers {
			start := used

			for c in transmute([]u8)header.name {
				names[used] = c + 32 if c >= 'A' && c <= 'Z' else c
				used += 1
			}

			name := string(names[start:used])
			value := http.header_value_trim(header.value)

			if !http.header_name_valid(name) || !http.header_value_valid(value) {
				delete(fields, x._allocator)
				delete(names, x._allocator)
				return General_Error.Invalid_Config
			}

			value_start := used
			used += copy(names[used:], value)
			fields[i] = { name, string(names[value_start:used]), false }
		}

		x._request_trailers, x._trailer_names = fields, names
	}

	x._finished = true

	return {}
}

h3_exchange_head :: proc(x: ^H3_Exchange) -> (H3_Response, Error) {
	if error := h3_exchange_check(x); error != nil {
		return {}, error
	}

	if x._head {
		return x._response, {}
	}

	if x._error != nil {
		return {}, x._error
	}

	if x._state == .Done {
		return {}, .Handle_Closed
	}

	return {}, .Pending
}

h3_exchange_read :: proc(x: ^H3_Exchange, buffer: []u8) -> (int, Error) {
	if error := h3_exchange_check(x); error != nil {
		return 0, error
	}

	if x._error != nil {
		return 0, x._error
	}

	if !x._head {
		if x._state == .Done {
			return 0, .Handle_Closed
		}

		return 0, .Pending
	}

	if x._decoding {
		n, read := h3_exchange_decode(x, buffer)

		if read == .Pending {
			h3_exchange_idle_arm(x)
		}

		return n, read
	}

	n := copy(buffer, x._in[x._in_at:x._in_n])
	x._in_at += n
	if n > 0 {
		return n, {}
	}

	if x._in_end {
		return 0, .EOF
	}

	if len(buffer) == 0 {
		return 0, {}
	}

	h3_exchange_idle_arm(x)

	return 0, .Pending
}

h3_exchange_idle_arm :: proc(x: ^H3_Exchange) {
	if !x._idle.armed && x._idle_timeout > 0 && x._state == .Running && !x._in_end {
		idle_clock_arm(&x._idle, x._runtime, x._idle_timeout)
	}
}

h3_exchange_trailers :: proc(x: ^H3_Exchange) -> []http.Header {
	if x != nil && x._self == x && !owner_or_idle(x._task, "h3_exchange_trailers") {
		return nil
	}

	if h3_exchange_check(x) != nil {
		return nil
	}

	return x._trailers
}

h3_exchange_sent :: proc(x: ^H3_Exchange) -> (on_wire: bool, response_started: bool) {
	if x != nil && x._self == x && !owner_or_idle(x._task, "h3_exchange_sent") {
		return false, false
	}

	if h3_exchange_check(x) != nil {
		return false, false
	}

	return x._on_wire, x._started
}

h3_exchange_failure :: proc(x: ^H3_Exchange) -> Error {
	return h3_failure_cause(h3_exchange_detail(x, "h3_exchange_failure"))
}

h3_exchange_peer_code :: proc(x: ^H3_Exchange) -> u64 {
	return h3_exchange_detail(x, "h3_exchange_peer_code").peer_code
}

h3_exchange_not_processed :: proc(x: ^H3_Exchange) -> bool {
	return h3_exchange_detail(x, "h3_exchange_not_processed").not_processed
}

h3_exchange_detail :: proc(x: ^H3_Exchange, name: string) -> H3_Failure_Detail {
	if x == nil {
		return {}
	}

	if x._self == x && !owner_or_idle(x._task, name) {
		return {}
	}

	failure := x._failure
	failure.error = x._error

	return failure
}

h3_exchange_begin_failed :: proc(
	x: ^H3_Exchange,
	error: Error,
	failure: H3_Failure_Detail,
) -> Error {
	x._error = error
	x._failure = failure

	return error
}

h3_exchange_cancel :: proc(x: ^H3_Exchange) {
	if x != nil && x._self == x && !owner_or_idle(x._task, "h3_exchange_cancel") {
		return
	}

	if h3_exchange_check(x) != nil || x._state == .Done {
		return
	}

	h3_exchange_release(x)
	h3_exchange_fail(x, .Host_Cancelled, .Cancelled)
}

h3_exchange_destroy :: proc(x: ^H3_Exchange) {
	if x == nil || x._self != x {
		return
	}

	if !owner_or_idle(x._task, "h3_exchange_destroy") {
		return
	}

	h3_exchange_release(x)
	h3_exchange_free(x)
}

h3_tunnel_open :: proc(
	p: ^H3_Pool,
	t: ^H3_Client_Tunnel,
	task: ^Task,
	authority, path, protocol: string,
	headers: []http.Header,
	dial: Dial_Config,
) -> Error {
	if p == nil || t == nil || task == nil || task.runtime == nil || protocol == "" {
		return General_Error.Invalid_Config
	}

	if p._self != p {
		return .Not_Initialized
	}

	if t._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	t^ = {
		_self      = t,
		_pool      = p,
		_task      = task,
		_runtime   = task.runtime,
		_allocator = p._allocator,
		_readiness = { readable = -1 },
	}

	context.allocator = t._allocator
	sync.atomic_add(&p._users, 1)
	if error, tls := h3_target_init(&t._target, p, task.runtime, dial); error != nil {
		h3_tunnel_free(t)
		t._error = error
		t._failure = { tls = tls }
		return error
	}

	url, url_error := strings.concatenate({ "https://", authority, path }, t._allocator)

	if url_error != nil {
		h3_tunnel_free(t)
		t._error = url_error
		return url_error
	}

	request := http.Request {
		method  = .GET,
		url     = url,
		headers = headers,
	}

	built := h3_target_fields(&t._target, request, -1, protocol, "")
	delete(url, t._allocator)
	if built != nil {
		h3_tunnel_free(t)
		t._failure.http = built
		t._error = General_Error.Invalid_Config
		if allocation, failed := built.(mem.Allocator_Error); failed {
			t._error = allocation
		}

		return t._error
	}

	connect, connect_error := new(http3.Client_Connect, t._allocator)

	if connect_error != nil {
		h3_tunnel_free(t)
		t._error = connect_error
		return t._error
	}

	t._connect = connect
	t._request.qpack = p._config.qpack
	t._request.max_head_bytes = p._config.max_head_bytes
	t._request.max_informational = p._config.max_informational
	t._request.ecn = p._config.ecn
	h3_target_request(&t._target, &t._request)

	sync.lock(&p._mutex)
	target := &t._target

	if http3.pool_lookup(&p._pool, target.name, target.port, t._request, target.roots, true) {
		e := http3.pool_connect_begin(
			&p._pool,
			{ port = target.port },
			target.name,
			t._request,
			target.roots,
			deadline_to_time(t._runtime, target.deadline),
			t._connect,
			true,
			t,
		)
		h3_keeper_arm(p, t._runtime)
		if e == .None {
			t._state = .Running
		} else if e != .Capacity {
			h3_pool_unlock(p)
			h3_tunnel_free(t)
			t._error = h3_client_error(e)
			t._failure.client = e
			return t._error
		}
	}

	h3_pool_unlock(p)
	if t._state == .Running {
		return {}
	}

	if error := resolve_begin(&t._resolve, task, dial); error != nil {
		h3_tunnel_free(t)
		t._error = error
		return error
	}

	t._resolving = true
	t._state = .Resolving

	return {}
}

h3_tunnel_resume :: proc(t: ^H3_Client_Tunnel) -> Resume_Result {
	if t == nil || t._self != t {
		return .Done
	}

	if !owner_resume(t._task, "h3_tunnel_resume") {
		return .Done
	}

	context.allocator = t._allocator

	if t._state == .Resolving {
		addresses, error := resolve_finish(&t._resolve)

		if error == .Pending {
			if resolve_wait(&t._resolve) == .Pending {
				return .Waiting
			}

			return .Yield
		}

		if error == nil && len(addresses) == 0 {
			error = net.Resolve_Error.Unable_To_Resolve
		}

		if error != nil {
			h3_tunnel_close(t, error, .None)
			return .Done
		}

		address := addresses[0]
		resolve_destroy(&t._resolve)
		t._resolving = false
		p := t._pool
		target := &t._target
		sync.lock(&p._mutex)
		e := http3.pool_connect_begin(
			&p._pool,
			address,
			target.name,
			t._request,
			target.roots,
			deadline_to_time(t._runtime, target.deadline),
			t._connect,
			false,
			t,
		)
		h3_keeper_arm(p, t._runtime)
		h3_pool_unlock(p)
		if e != .None {
			h3_tunnel_close(t, h3_client_error(e), e)
			return .Done
		}

		t._state = .Running
	}

	if t._state != .Running {
		return .Done
	}

	for pass in 0 ..< H3_PASSES {
		p := t._pool
		sync.lock(&p._mutex)
		ready, idle, e := http3.client_connect_poll(
			t._connect,
			deadline_to_time(t._runtime, t._target.deadline),
		)

		if ready && t._headers == nil && t._status == .None && !h3_tunnel_head(t) {
			h3_pool_unlock(p)
			h3_tunnel_close(t, mem.Allocator_Error.Out_Of_Memory, .None)
			return .Done
		}

		if e != .None {
			h3_pool_unlock(p)
			error := Error(.Unsupported_Operation) if e == .Invalid_Request else h3_client_error(e)
			h3_tunnel_close(t, error, e)
			return .Done
		}

		readiness: H3_Readiness
		ended := false

		if ready {
			stream := http3.client_connect_stream(t._connect)
			readiness = h3_client_tunnel_readiness(t)
			ended =
				readiness.cancelled ||
				stream.fin_sent && readiness.remote_fin && readiness.readable == 0
			if code, reset := stream.reset_code.?; reset && !t._reset_sent {
				t._failure.peer_code = code
			}
		}

		h3_pool_unlock(p)

		if ready {
			if t._wake_at != {} && deadline_expired(t._runtime, t._wake_at) {
				t._wake_at = {}
				t._step_again = true
			}

			changed := readiness != t._readiness
			t._readiness = readiness
			if t._step != nil && !t._step_done && (changed || t._step_again || ended) {
				t._step_again = false
				for call in 0 ..< H3_HANDLER_YIELDS {
					result := t._step(t, t._step_user)

					if t._self != t {
						return .Done
					}

					if result == .Done {
						t._step_done = true
						_ = h3_client_tunnel_finish(t)
						break
					}

					if result == .Waiting {
						break
					}

					if call == H3_HANDLER_YIELDS - 1 {
						t._step_again = true
					}
				}

				sync.lock(&p._mutex)
				t._readiness = h3_client_tunnel_readiness(t)
				h3_pool_unlock(p)
			}

			if ended {
				error := Error{}
				failure := http3.Client_Error.None

				if readiness.cancelled {
					error = .Peer_Reset
				}

				h3_tunnel_close(t, error, failure)
				return .Done
			}
		}

		again := t._again
		t._again = false
		if h3_tunnel_pass_again(ready, idle, t._step_again, again) {
			if pass == H3_PASSES - 1 {
				t._again = t._again || again
				return .Yield
			}

			continue
		}

		sync.lock(&p._mutex)
		c := t._connect.owner

		if c == nil {
			h3_pool_unlock(p)
			continue
		}

		if !t._watched {
			if error := h3_watch_open(&t._watch, &t._watched, t._task, c); error != nil {
				h3_pool_unlock(p)
				h3_tunnel_close(t, error, .None)
				return .Done
			}
		}

		wait, armed, write := http3.client_next_wait(c)
		h3_pool_unlock(p)

		result, error := h3_wait(t._runtime, t._watch, t._watched, wait, armed, write, t._wake_at)

		if error != nil {
			h3_tunnel_close(t, error, .None)
			return .Done
		}

		return result
	}

	return .Yield
}

h3_tunnel_pass_again :: proc(ready, idle, step_again, again: bool) -> bool {
	return !idle || (ready && step_again) || again
}

h3_tunnel_response :: proc(t: ^H3_Client_Tunnel) -> (status: HTTP_Status, headers: []http.Header) {
	if t == nil {
		return .None, nil
	}

	if t._self == t && !owner_or_idle(t._task, "h3_tunnel_response") {
		return .None, nil
	}

	if t._self != t {
		return t._status, nil
	}

	return t._status, t._headers
}

h3_tunnel_failure :: proc(t: ^H3_Client_Tunnel) -> Error {
	return h3_failure_cause(h3_tunnel_detail(t, "h3_tunnel_failure"))
}

h3_tunnel_peer_code :: proc(t: ^H3_Client_Tunnel) -> u64 {
	return h3_tunnel_detail(t, "h3_tunnel_peer_code").peer_code
}

h3_tunnel_not_processed :: proc(t: ^H3_Client_Tunnel) -> bool {
	return h3_tunnel_detail(t, "h3_tunnel_not_processed").not_processed
}

h3_tunnel_detail :: proc(t: ^H3_Client_Tunnel, name: string) -> H3_Failure_Detail {
	if t == nil {
		return {}
	}

	if t._self == t && !owner_or_idle(t._task, name) {
		return {}
	}

	if t._self == t && t._state != .Done {
		return {}
	}

	failure := t._failure
	failure.error = t._error

	return failure
}

h3_client_tunnel_read :: proc(t: ^H3_Client_Tunnel, buffer: []u8) -> (int, Error) {
	stream, error := h3_client_tunnel_stream(t)

	if error != nil {
		return 0, error
	}

	p := t._pool
	sync.lock(&p._mutex)
	n, status := http3.connect_read(stream, buffer)
	h3_pool_unlock(p)
	if n > 0 {
		t._again = true
	}

	if status == .End {
		return 0, .EOF
	}

	return n, h3_client_tunnel_error(t, status)
}

h3_client_tunnel_write :: proc(t: ^H3_Client_Tunnel, data: []u8) -> (int, Error) {
	stream, error := h3_client_tunnel_stream(t)

	if error != nil {
		return 0, error
	}

	if t._finished {
		return 0, .Handle_Closed
	}

	p := t._pool
	sync.lock(&p._mutex)
	defer h3_pool_unlock(p)
	total := 0

	for total < len(data) {
		n, status := http3.connect_write(stream, data[total:])

		if status == .Pending || (status == .None && n == 0) {
			break
		}

		if status != .None {
			if total > 0 {
				break
			}

			return 0, h3_client_tunnel_error(t, status)
		}

		total += n
	}

	if total == 0 && len(data) > 0 {
		return 0, .Pending
	}

	t._again = true

	return total, {}
}

h3_client_tunnel_finish :: proc(t: ^H3_Client_Tunnel) -> Error {
	stream, error := h3_client_tunnel_stream(t)

	if error != nil {
		return error
	}

	if t._finished {
		return {}
	}

	p := t._pool
	sync.lock(&p._mutex)
	status := http3.connect_finish(stream)
	h3_pool_unlock(p)
	if status != .None {
		return h3_client_tunnel_error(t, status)
	}

	t._finished = true
	t._again = true

	return {}
}

h3_client_tunnel_reset :: proc(t: ^H3_Client_Tunnel, code: u64) {
	h3_tunnel_reset_as(t, code, "h3_client_tunnel_reset")
}

h3_tunnel_destroy :: proc(t: ^H3_Client_Tunnel) {
	h3_tunnel_reset_as(t, u64(http3.Error_Code.H3_Request_Cancelled), "h3_tunnel_destroy")
}

h3_tunnel_reset_as :: proc(t: ^H3_Client_Tunnel, code: u64, name: string) {
	if t == nil || t._self != t || !owner_or_idle(t._task, name) {
		return
	}

	if t._connect != nil && t._state == .Running {
		p := t._pool
		sync.lock(&p._mutex)
		http3.connect_reset_code(http3.client_connect_stream(t._connect), code)
		h3_pool_unlock(p)
	}

	t._reset_sent = true
	h3_tunnel_close(t, .Handle_Closed, .None)
}

h3_client_tunnel_readable :: proc(t: ^H3_Client_Tunnel) -> (bytes: int, remote_fin: bool) {
	if t != nil && t._self == t && !owner_or_idle(t._task, "h3_client_tunnel_readable") {
		return 0, false
	}

	stream, error := h3_client_tunnel_stream(t)

	if error != nil {
		return 0, false
	}

	p := t._pool
	sync.lock(&p._mutex)
	readable, _, fin, _ := http3.connect_stream_status(stream)
	h3_pool_unlock(p)

	return readable, fin
}

h3_client_tunnel_writable :: proc(t: ^H3_Client_Tunnel) -> int {
	if t != nil && t._self == t && !owner_or_idle(t._task, "h3_client_tunnel_writable") {
		return 0
	}

	stream, error := h3_client_tunnel_stream(t)

	if error != nil || t._finished {
		return 0
	}

	p := t._pool
	sync.lock(&p._mutex)
	_, writable, _, _ := http3.connect_stream_status(stream)
	h3_pool_unlock(p)

	return writable
}

h3_client_tunnel_attach :: proc(t: ^H3_Client_Tunnel, step: H3_Client_Tunnel_Step, user: rawptr) {
	if t == nil || t._self != t {
		return
	}

	if !owner_or_idle(t._task, "h3_client_tunnel_attach") {
		return
	}

	t._step, t._step_user = step, user
	t._step_done = false
	t._step_again = true
}

h3_client_tunnel_wake_at :: proc(t: ^H3_Client_Tunnel, deadline: Deadline) {
	if t == nil || t._self != t {
		return
	}

	if !owner_or_idle(t._task, "h3_client_tunnel_wake_at") {
		return
	}

	t._wake_at = deadline
	if deadline != {} && deadline_expired(t._runtime, deadline) {
		t._step_again = true
	}
}

H3_UPLOAD_BUFFER :: 16 * 1024
H3_RESPONSE_BUFFER :: 64 * 1024
H3_REQUEST_FIELDS :: 64
H3_REQUEST_NAMES :: 8 * 1024

H3_Client_State :: enum {
	Idle,
	Resolving,
	Running,
	Done,
}

H3_Target :: struct {
	name:     string,
	port:     int,
	deadline: Deadline,
	roots:    []^x509.Certificate,
	tls:      Dial_TLS,
	host:     string,
	address_policy:      Address_Policy,
	address_policy_user: rawptr,
	storage:  []u8,
	fields:   []http3.Field,
	method:   string,
	path:     string,
	authority: string,
	protocol: string,
}

h3_target_init :: proc(
	target: ^H3_Target,
	p: ^H3_Pool,
	r: ^Runtime,
	dial: Dial_Config,
) -> (Error, TLS_Error) {
	if dial.deadline == {} { return General_Error.Invalid_Config, nil }
	if !deadline_valid(r, dial.deadline) { return General_Error.Invalid_Config, nil }
	if dial.port <= 0 { return General_Error.Invalid_Config, nil }
	if dial.port > 65535 { return General_Error.Invalid_Config, nil }
	if dial.host == "" { return General_Error.Invalid_Config, nil }
	if len(dial.host) > DIAL_HOST_MAX { return General_Error.Invalid_Config, nil }

	settings := dial.tls.? or_else Dial_TLS{}
	name := settings.server_name if settings.server_name != "" else dial.host

	if len(name) > DIAL_HOST_MAX {
		return General_Error.Invalid_Config, nil
	}

	target.tls = settings
	target.host = dial.host
	target.address_policy = dial.address_policy
	target.address_policy_user = dial.address_policy_user
	target.port = dial.port
	target.deadline = dial.deadline
	if settings.root_cas != nil {
		target.roots = settings.root_cas.roots[:settings.root_cas.count]
	} else {
		sync.lock(&p._mutex)
		defer h3_pool_unlock(p)
		if !p._have_system_roots {
			load := p._load_system_roots if p._load_system_roots != nil else cert_pool_load_system
			added, failure := load(&p._system_roots)

			if failure != nil || !added {
				cert_pool_destroy(&p._system_roots)
				p._system_roots = {}
				if failure == nil {
					failure = TLS_General_Error.Invalid_Trust_Roots
				}

				return General_Error.Invalid_Config, failure
			}

			p._have_system_roots = true
		}

		target.roots = p._system_roots.roots[:p._system_roots.count]
	}

	target.name = name

	return {}, nil
}

h3_target_fields :: proc(
	target: ^H3_Target,
	request: http.Request,
	content_length: i64,
	protocol: string,
	accept: string,
) -> http.Error {
	headers: [H3_REQUEST_FIELDS]http.Header
	scratch: [H3_REQUEST_NAMES]u8
	count, error := http.request_fields(
		request,
		scratch[:],
		headers[:H3_REQUEST_FIELDS - 1],
		content_length,
		protocol,
	)

	if error != nil {
		return error
	}

	if accept != "" {
		present := false

		for header in headers[:count] {
			if header.name == "accept-encoding" {
				present = true
				break
			}
		}

		if !present {
			headers[count] = { "accept-encoding", accept }
			count += 1
		}
	}

	bytes := len(target.name)

	for header in headers[:count] {
		bytes += len(header.name) + len(header.value)
	}

	storage, storage_error := make([]u8, bytes, context.allocator)
	fields, fields_error := make([]http3.Field, count, context.allocator)

	if storage_error != nil || fields_error != nil {
		delete(storage)
		delete(fields)
		return .Out_Of_Memory
	}

	at := 0
	clone :: proc(storage: []u8, at: ^int, value: string) -> string {
		start := at^
		at^ += copy(storage[start:], value)
		return string(storage[start:at^])
	}

	target.name = clone(storage, &at, target.name)
	regular := 0

	for header in headers[:count] {
		name := clone(storage, &at, header.name)
		value := clone(storage, &at, header.value)

		switch name {
		case ":method":
			target.method = value
		case ":path":
			target.path = value
		case ":authority":
			target.authority = value
		case ":protocol":
			target.protocol = value
		case ":scheme":
			if value != "https" {
				delete(storage)
				delete(fields)
				return .Invalid_URL
			}
		case:
			fields[regular] = {
				name          = name,
				value         = value,
				never_indexed =
					name == "authorization" ||
					name == "proxy-authorization" ||
					name == "cookie",
			}

			regular += 1
		}
	}

	target.storage = storage
	target.fields = fields[:regular]

	return {}
}

h3_target_request :: proc(target: ^H3_Target, request: ^http3.Client_Request) {
	request.method = target.method
	request.target = target.path
	request.authority = target.authority
	request.protocol = target.protocol
	request.headers = target.fields
	request.certificates = target.tls.certificates
	request.get_client_certificate = target.tls.get_client_certificate
	request.get_client_certificate_user = target.tls.get_client_certificate_user
	request.session_cache = target.tls.client_session_cache
	request.route = {
		host                = target.host,
		address_policy      = target.address_policy,
		address_policy_user = target.address_policy_user,
	}
}

h3_target_free :: proc(target: ^H3_Target, allocator: mem.Allocator) {
	delete(target.storage, allocator)
	delete(target.fields, allocator)
	target^ = {}
}

h3_exchange_fields :: proc(
	x: ^H3_Exchange,
	request: http.Request,
	content_length: i64,
) -> (i64, http.Error) {
	caller_accept, ranged := http.request_coding_fields(request.headers)
	x._decode_off = caller_accept
	accept := h2_request_accept(ranged, h2_accept_encoding(x._pool._config.decode))

	if error := h3_target_fields(&x._target, request, content_length, "", accept); error != nil {
		return -1, error
	}

	for field in x._target.fields {
		if field.name == "content-length" {
			return content_length, {}
		}
	}

	return -1, {}
}

h3_client_error :: proc(e: http3.Client_Error) -> Error {
	switch e {
	case .None:
		return {}
	case .Deadline:
		return .Deadline_Exceeded
	case .Invalid_Request:
		return General_Error.Invalid_Config
	case .Source:
		return internal_fault()
	case .Cancelled:
		return .Host_Cancelled
	case .Capacity, .Body_Limit:
		return .Capacity
	case .Certificate, .Protocol:
		return protocol_failed()
	case .Request_Rejected, .Peer_Reset:
		return .Peer_Reset
	case .Network:
		return net.UDP_Recv_Error.Connection_Refused
	case .Peer_Closed:
		return .EOF
	}

	return internal_fault()
}

h3_exchange_lane_lost :: proc(x: ^H3_Exchange, c: ^http3.Client) -> bool {
	assert(x != nil)
	assert(c != nil)

	if !c.lost || c.request_acknowledged || x._head {
		return false
	}

	if c.received_bytes > 0 || c.informational > 0 {
		return false
	}

	return c.requests > 1
}

h3_exchange_check :: proc(x: ^H3_Exchange) -> Error {
	if x == nil || x._self != x {
		return .Not_Initialized
	}

	if !is_current_task(x._task) {
		return .Wrong_Task
	}

	return {}
}

h3_exchange_fail :: proc(
	x: ^H3_Exchange,
	error: Error,
	client: http3.Client_Error,
	peer_code: u64 = 0,
) {
	if x._error == nil {
		x._error = error
		x._failure.client = client
		x._failure.not_processed = !x._started && (client == .Request_Rejected || !x._on_wire)
		if error == .Peer_Reset {
			x._failure.peer_code = peer_code
			if peer_code == 0 && client == .Request_Rejected {
				x._failure.peer_code = u64(http3.Error_Code.H3_Request_Rejected)
			}
		}
	}

	if x._resolving {
		resolve_destroy(&x._resolve)
		x._resolving = false
	}

	x._state = .Done
}

h3_exchange_release :: proc(x: ^H3_Exchange) {
	if x._begun {
		p := x._pool
		sync.lock(&p._mutex)
		http3.pool_exchange_end(&x._px)
		h3_keeper_arm(p, x._runtime)
		h3_pool_unlock(p)
		x._begun = false
	}

	h3_watch_close(&x._watch, &x._watched)
	if x._resolving {
		resolve_destroy(&x._resolve)
		x._resolving = false
	}
}

h3_exchange_free :: proc(x: ^H3_Exchange) {
	allocator := x._allocator

	if x._resolving {
		resolve_destroy(&x._resolve)
	}

	if x._decoding {
		body_decoder_destroy(&x._decoder)
	}

	h3_target_free(&x._target, allocator)
	delete(x._out, allocator)
	delete(x._in, allocator)
	delete(x._request_trailers, allocator)
	delete(x._trailer_names, allocator)
	delete(x._response.headers, allocator)
	delete(x._header_storage, allocator)
	delete(x._trailers, allocator)
	delete(x._trailer_storage, allocator)
	if x._pool != nil {
		sync.atomic_sub(&x._pool._users, 1)
	}

	x^ = {}
}

h3_exchange_deadline :: proc(x: ^H3_Exchange, deadline: Deadline) {
	if h3_exchange_check(x) != nil {
		return
	}

	x._target.deadline = deadline

	if !x._begun {
		return
	}

	p := x._pool
	sync.lock(&p._mutex)
	http3.pool_exchange_deadline(&x._px, deadline_to_time(x._runtime, deadline))
	h3_pool_unlock(p)
}

h3_exchange_on_head :: proc(x: ^H3_Exchange, c: ^http3.Client, status: HTTP_Status) {
	headers, storage, ok := h3_lane_fields(c, http3.client_response_field, x._allocator)

	if !ok {
		h3_exchange_fail(x, mem.Allocator_Error.Out_Of_Memory, .None)
		return
	}

	x._head = true
	if x._head_bound {
		http3.pool_exchange_deadline(&x._px, H3_NO_DEADLINE)
	}

	x._header_storage = storage
	x._response = {
		status         = status,
		headers        = headers,
		content_length = -1,
	}

	for header in headers {
		if header.name == "content-length" {
			if value, valid := strconv.parse_i64_of_base(header.value, 10); valid && value >= 0 {
				x._response.content_length = value
			}
		}
	}

	method := "HEAD" if x._method == .HEAD else ""
	decode := x._pool._config.decode

	if decode == {} { return }
	if x._decode_off { return }
	if status == .Partial_Content { return }
	if !http.response_body_allowed(status, method) { return }
	if !h2_one_content_encoding(headers) { return }

	for header in headers {
		if header.name != "content-encoding" {
			continue
		}

		coding, known := http.content_encoding_parse(header.value)

		if !known || coding == .Identity || coding not_in decode {
			break
		}

		config := Body_Decoder_Config {
			coding            = coding,
			max_encoded_bytes = x._pool._config.max_response_body_bytes,
			max_decoded_bytes = x._pool._config.max_decoded_bytes,
			brotli_window     = BODY_DECODER_MAX_BROTLI_WINDOW,
			uncounted         = true,
			allocator         = x._allocator,
		}

		if error := body_decoder_init(&x._decoder, config); error != nil {
			h3_exchange_fail(x, error, .None)
			return
		}

		x._decoding = true
		x._response.coding = coding
		x._response.content_length = -1
		break
	}
}

h3_exchange_on_trailers :: proc(x: ^H3_Exchange, c: ^http3.Client) {
	if _, have := http3.client_trailer_field(c, 0); !have {
		return
	}

	trailers, storage, ok := h3_lane_fields(c, http3.client_trailer_field, x._allocator)

	if !ok {
		h3_exchange_fail(x, mem.Allocator_Error.Out_Of_Memory, .None)
		return
	}

	x._trailers, x._trailer_storage = trailers, storage
}

h3_lane_fields :: proc(
	c: ^http3.Client,
	field: proc(c: ^http3.Client, index: int) -> (http3.Field, bool),
	allocator: mem.Allocator,
) -> (
	[]http.Header,
	[]u8,
	bool,
) {
	count, bytes := 0, 0

	for {
		f, have := field(c, count)

		if !have {
			break
		}

		count += 1
		bytes += len(f.name) + len(f.value)
	}

	headers, headers_error := make([]http.Header, count, allocator)
	storage, storage_error := make([]u8, bytes, allocator)

	if headers_error != nil || storage_error != nil {
		delete(headers, allocator)
		delete(storage, allocator)
		return nil, nil, false
	}

	at := 0

	for i in 0 ..< count {
		f, _ := field(c, i)
		name_at := at
		at += copy(storage[at:], f.name)
		value_at := at
		at += copy(storage[at:], f.value)
		headers[i] = { string(storage[name_at:value_at]), string(storage[value_at:at]) }
	}

	return headers, storage, true
}

h3_exchange_decode :: proc(x: ^H3_Exchange, buffer: []u8) -> (int, Error) {
	read := 0

	for read < len(buffer) && !x._decode_done {
		input := x._in[x._in_at:x._in_n]

		if len(input) == 0 && !x._in_end {
			break
		}

		if len(input) == 0 && !x._coded_seen {
			x._decode_done = true
			break
		}

		x._coded_seen = true
		r := body_decoder_step(&x._decoder, input, buffer[read:], x._in_end)

		if r.err != .None {
			x._failure.decode = r.err
			x._failure.http = .Content_Decoding_Failed
			h3_exchange_release(x)
			h3_exchange_fail(x, decode_failure(r.err), .None)
			return 0, x._error
		}

		x._in_at += r.consumed
		read += r.produced
		if r.status == .Done {
			x._decode_done = true
		} else if r.consumed == 0 && r.produced == 0 {
			break
		}
	}

	if x._decode_done && x._in_at < x._in_n {
		x._failure.http = .Content_Decoding_Failed
		x._failure.decode = .Trailing_Data
		h3_exchange_release(x)
		h3_exchange_fail(x, protocol_failed(), .None)
		return 0, x._error
	}

	if read > 0 {
		return read, {}
	}

	if x._decode_done && x._in_end {
		return 0, .EOF
	}

	if len(buffer) == 0 {
		return 0, {}
	}

	return 0, .Pending
}

h3_upload_next :: proc(data: rawptr, dst: []u8) -> (int, http3.Upload_Status) {
	x := cast(^H3_Exchange)data
	n := copy(dst, x._out[:x._out_n])

	if n > 0 {
		copy(x._out, x._out[n:x._out_n])
		x._out_n -= n
		return n, .Data
	}

	if x._finished {
		return 0, .End
	}

	return 0, .Pending
}

h3_upload_trailers :: proc(data: rawptr) -> []http3.Field {
	x := cast(^H3_Exchange)data

	return x._request_trailers
}

h3_sink_write :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, http3.Body_Status) {
	x := cast(^H3_Exchange)data

	if final {
		x._in_end = true
		return 0, .Ready
	}

	if x._in_at > 0 {
		copy(x._in, x._in[x._in_at:x._in_n])
		x._in_n -= x._in_at
		x._in_at = 0
	}

	room := len(x._in) - x._in_n

	if len(chunk) == 0 {
		return 0, .Ready if room > 0 else .Pending
	}

	n := copy(x._in[x._in_n:], chunk)
	x._in_n += n
	if n > 0 {
		idle_clock_stop(&x._idle)
	}

	if n < len(chunk) {
		return n, .Pending
	}

	return n, .Ready
}

h3_watch_open :: proc(
	watch: ^Datagram_Socket,
	watched: ^bool,
	task: ^Task,
	c: ^http3.Client,
) -> Error {
	socket, ok := http3.client_socket(c)

	if !ok {
		return .Handle_Closed
	}

	dup, duplicated := h3_duplicate(socket)

	if duplicated != nil {
		return duplicated
	}

	adopted, error := adopt_udp(task.runtime, task, dup)

	if error != nil {
		return error_from_runtime(error)
	}

	watch^ = adopted
	watched^ = true

	return {}
}

h3_watch_close :: proc(watch: ^Datagram_Socket, watched: ^bool) {
	if watched^ {
		_ = close(watch^)
		watch^ = {}
		watched^ = false
	}
}

h3_wait :: proc(
	r: ^Runtime,
	watch: Datagram_Socket,
	watched: bool,
	wait: time.Duration,
	armed, write: bool,
	extra: Deadline,
) -> (Resume_Result, Error) {
	deadline := extra

	if armed {
		timer := deadline_after(r, wait)

		if deadline == {} || timer.at < deadline.at {
			deadline = timer
		}
	}

	if !watched {
		if deadline != {} {
			if sleep_until_earlier(r, deadline) == .Pending {
				return .Waiting, {}
			}
		}

		return .Yield, {}
	}

	error := wait_datagram(watch, true, write, deadline)

	switch error {
	case .Pending:
		return .Waiting, {}
	case nil, .Deadline_Exceeded:
		return .Yield, {}
	}

	return .Done, error_from_runtime(error)
}

h3_client_tunnel_readiness :: proc(t: ^H3_Client_Tunnel) -> H3_Readiness {
	stream := http3.client_connect_stream(t._connect)
	readable, writable, remote_fin, cancelled := http3.connect_stream_status(stream)

	if t._finished {
		writable = 0
	}

	return { readable, writable, remote_fin, cancelled, false }
}

h3_tunnel_head :: proc(t: ^H3_Client_Tunnel) -> bool {
	status, fields := http3.client_connect_headers(t._connect)
	bytes := 0

	for f in fields {
		bytes += len(f.name) + len(f.value)
	}

	headers, headers_error := make([]http.Header, len(fields), t._allocator)
	storage, storage_error := make([]u8, bytes, t._allocator)

	if headers_error != nil || storage_error != nil {
		delete(headers, t._allocator)
		delete(storage, t._allocator)
		return false
	}

	at := 0

	for f, i in fields {
		name_at := at
		at += copy(storage[at:], f.name)
		value_at := at
		at += copy(storage[at:], f.value)
		headers[i] = { string(storage[name_at:value_at]), string(storage[value_at:at]) }
	}

	t._status = status
	t._headers, t._header_storage = headers, storage

	return true
}

h3_client_tunnel_stream :: proc(t: ^H3_Client_Tunnel) -> (^http3.Connect_Stream, Error) {
	if t == nil {
		return nil, .Not_Initialized
	}

	if t._self != t || t._state == .Done {
		if t._error != nil {
			return nil, t._error
		}

		return nil, .Handle_Closed
	}

	if !is_current_task(t._task) {
		return nil, .Wrong_Task
	}

	if t._state != .Running || t._connect == nil || t._connect.opening || !t._connect.ready {
		return nil, .Pending
	}

	return http3.client_connect_stream(t._connect), {}
}

h3_client_tunnel_error :: proc(t: ^H3_Client_Tunnel, status: http3.Connect_IO_Status) -> Error {
	switch status {
	case .None:
		return {}
	case .Pending:
		return .Pending
	case .End:
		if t._finished {
			return .Wrong_Phase
		}

		return .EOF
	case .Cancelled:
		if t._reset_sent {
			return .Handle_Closed
		}

		return .Peer_Reset
	case .Failed:
	}

	return internal_fault(.Invalid_Connection)
}

h3_tunnel_close :: proc(t: ^H3_Client_Tunnel, error: Error, client: http3.Client_Error) {
	p := t._pool

	if t._connect != nil && t._state == .Running {
		sync.lock(&p._mutex)
		if t._connect.owner != nil {
			stream := http3.client_connect_stream(t._connect)

			if stream.fin_sent && stream.remote_fin {
				http3.client_connect_detach(t._connect)
			} else {
				http3.client_connect_abort(t._connect)
			}

		} else {
			http3.client_connect_release(t._connect)
		}

		h3_keeper_arm(p, t._runtime)
		h3_pool_unlock(p)
	}

	final := error

	if final == nil {
		final = .Handle_Closed
	}

	t._state = .Done
	t._error = final
	t._failure.client = client
	t._failure.not_processed = client == .Request_Rejected
	if t._step != nil && !t._step_done {
		t._step_done = true
		_ = t._step(t, t._step_user)
	}

	failure, status := t._failure, t._status
	h3_tunnel_free(t)
	t._error = final
	t._failure = failure
	t._status = status
}

h3_tunnel_free :: proc(t: ^H3_Client_Tunnel) {
	allocator := t._allocator
	h3_watch_close(&t._watch, &t._watched)
	if t._resolving {
		resolve_destroy(&t._resolve)
	}

	if t._connect != nil {
		free(t._connect, allocator)
	}

	h3_target_free(&t._target, allocator)
	delete(t._headers, allocator)
	delete(t._header_storage, allocator)
	if t._pool != nil {
		sync.atomic_sub(&t._pool._users, 1)
	}

	t^ = {}
}

h3_pool_config_resolve :: proc(config: H3_Pool_Config) -> (H3_Pool_Config, bool) {
	result := config

	if result.max_response_body_bytes == 0 {
		result.max_response_body_bytes = http.DEFAULT_MAX_BODY_SIZE
	}

	if result.max_decoded_bytes == 0 {
		result.max_decoded_bytes = result.max_response_body_bytes
	}

	if result.max_informational == 0 {
		result.max_informational = H3_DEFAULT_INFORMATIONAL
	}

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	idle, idle_valid := client_body_idle_resolve(result.body_idle_timeout)
	result.body_idle_timeout = idle
	valid :=
		idle_valid &&
		result.max_lanes >= 0 &&
		result.max_lanes <= http3.POOL_CAP &&
		http3.receive_buffer_valid(result.receive_buffer_bytes) &&
		result.max_response_body_bytes > 0 &&
		result.max_response_body_bytes <= http.MAX_BODY_SIZE &&
		result.max_decoded_bytes > 0 &&
		result.max_decoded_bytes <= http.MAX_BODY_SIZE &&
		result.max_head_bytes >= 0 &&
		result.max_head_bytes <= http3.CLIENT_HEAD_BYTES &&
		result.max_informational > 0

	return result, valid
}
