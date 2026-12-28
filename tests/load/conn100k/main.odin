package main

import "core:fmt"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:time"
import async "shared:async"

CERT :: #load("../../testdata/credentials/p256-valid.pem")
KEY :: #load("../../testdata/credentials/p256.pem")
BODY :: "hello, world 16\n"
IDLE :: 30 * time.Minute
PAGE_BYTES :: 30 * 1024
PAGE_RESOURCES :: 30
PAGE_HEAD :: "<!doctype html><html><head><title>page</title></head><body>\n"
PAGE_TAIL :: "</p></body></html>\n"
RESOURCE_BYTES :: 2 * 1024
RESOURCE_PREFIX :: "/r/"
UPLOAD_CHUNK :: 16 * 1024
STREAM_CHUNK :: 16 * 1024

Options :: struct {
	port:            int,
	workers:         int,
	connections:     int,
	h3:              int,
	limit:           i64,
	stop:            string,
	protocols:       bit_set[async.Protocol],
	derive:          bool,
	idle:            time.Duration,
	request_timeout: time.Duration,
	body:            i64,
	max_window:      int,
	large:           int,
}

Site :: struct {
	task:         async.Task,
	server:       async.Server,
	options:      Options,
	certificate:  [1]^async.Certificate,
	begun:        bool,
	error:        async.Error,
	ready, done:  sync.Sema,
	page:         [PAGE_BYTES]u8,
	resource:     [RESOURCE_BYTES]u8,
	large:        []u8,
	uploads:      i64,
	upload_bytes: i64,
	requests:     i64,
}

handle :: proc(
	r: ^async.Server_Request,
	w: ^async.Server_Response,
	user: rawptr,
) -> async.Resume_Result {
	site := cast(^Site)user
	path := async.request_path(r)

	switch {
	case path == "/page":
		_ = async.response_bytes(w, .OK, site.page[:], { { "content-type", "text/html" } })
	case strings.has_prefix(path, RESOURCE_PREFIX):
		_ = async.response_bytes(w, .OK, site.resource[:])
	case path == "/up":
		return upload(site, r, w)
	case path == "/hold":
		return .Done if async.request_closed(r) else .Waiting
	case path == "/stream":
		return stream(site, r, w)
	case path == "/large":
		if async.response_bytes(w, .OK, site.large) == .Capacity {
			_ = async.response_text(w, .Service_Unavailable, BODY)
		}
	case:
		_ = async.response_text(w, .OK, BODY)
	}

	sync.atomic_add(&site.requests, 1)
	return .Done
}

upload :: proc(
	site: ^Site,
	r: ^async.Server_Request,
	w: ^async.Server_Response,
) -> async.Resume_Result {
	chunk: [UPLOAD_CHUNK]u8

	for {
		n, error := async.request_body_read(r, chunk[:])

		switch error {
		case nil:
			sync.atomic_add(&site.upload_bytes, i64(n))
		case .Pending:
			return .Waiting
		case .EOF:
			sync.atomic_add(&site.uploads, 1)
			sync.atomic_add(&site.requests, 1)
			_ = async.response_text(w, .OK, BODY)
			return .Done
		case:
			return .Done
		}
	}
}

Stream :: struct {
	body: async.Exchange_Body,
	made: int,
}

stream :: proc(
	site: ^Site,
	r: ^async.Server_Request,
	w: ^async.Server_Response,
) -> async.Resume_Result {
	s := cast(^Stream)r.user

	if async.request_closed(r) {
		if s != nil {
			async.exchange_destroy(&s.body)
		}

		return .Done
	}

	if s == nil {
		made, failed := new(Stream, async.request_allocator(r))
		size := i64(len(site.large))

		if failed != nil ||
		   async.response_exchange_init(w, &made.body) != nil ||
		   async.exchange_respond(&made.body, { status = .OK, content_length = size }) != nil ||
		   async.response_send(w, &made.body) != nil {
			return .Done
		}

		r.user, s = made, made
	}

	for s.made < len(site.large) {
		size := min(len(site.large) - s.made, STREAM_CHUNK)
		chunk, failed := async.owned_copy_bounded(site.large[s.made:][:size], size)

		if failed != nil {
			return .Done
		}

		if async.exchange_submit(&s.body, &chunk) != .Accepted {
			async.owned_destroy(&chunk)
			return .Waiting
		}

		s.made += size
	}

	_ = async.exchange_finish(&s.body)
	return .Waiting
}

page_fill :: proc(site: ^Site) {
	b := strings.builder_from_bytes(site.page[:])
	strings.write_string(&b, PAGE_HEAD)

	for index in 0 ..< PAGE_RESOURCES {
		fmt.sbprintf(&b, "<img src=\"%s%d\" alt=\"\">\n", RESOURCE_PREFIX, index)
	}

	strings.write_string(&b, "<p>")

	for strings.builder_len(b) < PAGE_BYTES - len(PAGE_TAIL) {
		strings.write_byte(&b, 'p')
	}

	strings.write_string(&b, PAGE_TAIL)
	assert(strings.builder_len(b) == PAGE_BYTES)

	for &octet in site.resource {
		octet = 'r'
	}

	site.large = make([]u8, site.options.large)

	for &octet in site.large {
		octet = 'l'
	}
}

options_parse :: proc() -> Options {
	o := Options {
		port        = 8443,
		workers     = 4,
		connections = 100_000,
		h3          = 100_000,
		stop        = "/tmp/conn100k.stop",
		protocols   = { .HTTP1, .HTTP2, .HTTP3 },
		idle        = IDLE,
	}

	for arg in os.args[1:] {
		key, _, value := strings.partition(arg, "=")
		number, _ := strconv.parse_i64(value)

		switch key {
		case "port":
			o.port = int(number)
		case "workers":
			o.workers = int(number)
		case "conns":
			o.connections = int(number)
		case "h3":
			o.h3 = int(number)
		case "limit":
			o.limit = number
		case "stop":
			o.stop = value
		case "derive":
			o.derive = number != 0
		case "idle":
			o.idle = time.Duration(number) * time.Second
		case "request_timeout":
			o.request_timeout = time.Duration(number) * time.Second
		case "body":
			o.body = number
		case "max_window":
			o.max_window = int(number)
		case "large":
			o.large = int(max(number, 0))
		case "protocols":
			o.protocols = {}
			if strings.contains(value, "h1") do o.protocols += { .HTTP1 }
			if strings.contains(value, "h2") do o.protocols += { .HTTP2 }
			if strings.contains(value, "h3") do o.protocols += { .HTTP3 }
		case:
			fmt.eprintln("unknown option", arg)
			os.exit(2)
		}
	}

	return o
}

server_config :: proc(site: ^Site) -> async.Server_Config {
	o := site.options
	listeners := o.workers
	per_listener := (o.h3 + listeners - 1) / listeners

	config := async.Server_Config {
		endpoint = { net.IP4_Any, o.port },
		quic_port = o.port,
		backlog = 65_535,
		protocols = o.protocols,
		tls = async.Accept_TLS_Config { certificates = site.certificate[:] },
		max_connections = 0 if o.derive else o.connections,
		memory_limit = o.limit,
	}

	config.http1.idle_timeout = o.idle
	config.http2.idle_timeout = o.idle
	config.http3.idle = { timeout = o.idle }
	config.http1.max_request_body_bytes = o.body
	config.http2.max_request_body_bytes = o.body
	config.http3.max_request_body_bytes = o.body
	config.http3.request_timeout = o.request_timeout
	config.http3.max_connections = per_listener * 5 / 4
	config.http3.listeners = listeners
	config.http3.max_window_bytes = o.max_window

	return config
}

memory_shape :: proc(site: ^Site) -> async.Server_Memory_Shape {
	config, valid := async.server_config_resolve(nil, server_config(site))
	fmt.assertf(valid, "the options make no valid configuration: %v", site.options)

	return async.server_memory_shape(config, site.options.workers)
}

resume :: proc(data: rawptr) -> async.Resume_Result {
	site := cast(^Site)data

	if !site.begun {
		site.begun = true
		site.error = async.server_begin(
			&site.server,
			&site.task,
			server_config(site),
			handle,
			site,
		)
		sync.post(&site.ready)

		if site.error != nil {
			return .Done
		}
	}

	return async.server_resume(&site.server)
}

rss_bytes :: proc() -> i64 {
	data, error := os.read_entire_file("/proc/self/statm", context.temp_allocator)

	if error != nil {
		return 0
	}

	fields := strings.fields(string(data), context.temp_allocator)

	if len(fields) < 2 {
		return 0
	}

	pages, _ := strconv.parse_i64(fields[1])
	return pages * 4096
}

cpu_microseconds :: proc() -> i64 {
	usage: posix.rusage

	if posix.getrusage(.SELF, &usage) != .OK {
		return 0
	}

	user := i64(usage.ru_utime.tv_sec) * 1_000_000 + i64(usage.ru_utime.tv_usec)
	system := i64(usage.ru_stime.tv_sec) * 1_000_000 + i64(usage.ru_stime.tv_usec)

	return user + system
}

Store_Traffic :: struct {
	taken, stolen, spilled, exhausted, given_away: int,
}

store_traffic :: proc(s: ^async.Server) -> Store_Traffic {
	traffic: Store_Traffic

	for &pool in s._h3_requests.streams.pools {
		traffic.taken += pool.stats.reused
		traffic.stolen += pool.stats.stolen
		traffic.spilled += pool.stats.spilled
		traffic.exhausted += pool.stats.exhausted
		traffic.given_away += sync.atomic_load(&pool.stats.given_away)
	}

	return traffic
}

store_free :: proc(b: ^strings.Builder, s: ^async.Server) {
	streams := &s._h3_requests.streams

	for &pool, index in streams.pools {
		separator := "," if index > 0 else " store_spares="
		fmt.sbprintf(b, "%s%d", separator, sync.atomic_load(&pool.spares))
	}

	fmt.sbprintf(b, " store_shared=%d", sync.atomic_load(&streams.overflow.spares))
}

h3_connections :: proc(s: ^async.Server) -> int {
	total := 0
	h3 := &s._h3

	if len(h3._shards) == 0 {
		return sync.atomic_load(&h3._live.ln.occupied)
	}

	for shard in h3._shards {
		total += sync.atomic_load(&shard._live.ln.occupied)
	}

	return total
}

report :: proc(site: ^Site, label: string, started: time.Tick) {
	m := async.server_memory(&site.server)
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(
		&b,
		"%s t=%.1f rss=%d used=%d tcp=%d h3=%d",
		label,
		time.duration_seconds(time.tick_since(started)),
		rss_bytes(),
		m.used_bytes,
		m.pools[async.SERVER_POOL_CONNECTION].used,
		h3_connections(&site.server),
	)

	refused: u64

	for shard, index in site.server._h3._shards {
		separator := "," if index > 0 else " h3s="
		fmt.sbprintf(&b, "%s%d", separator, sync.atomic_load(&shard._live.ln.occupied))
		refused += shard._live.ln.refused_capacity
	}

	fmt.sbprintf(&b, " h3_refused=%d", refused)

	for pool in m.pools {
		if pool.count == 0 {
			continue
		}

		fmt.sbprintf(&b, " %s=%d/%d/%d", pool.name, pool.used, pool.peak, pool.count)
	}

	fmt.sbprintf(
		&b,
		" waits=%d evictions=%d cuts=%d sheds=%d uploads=%d upload_bytes=%d",
		m.record_waits,
		m.record_evictions,
		m.record_wait_cuts,
		m.record_wait_sheds,
		sync.atomic_load(&site.uploads),
		sync.atomic_load(&site.upload_bytes),
	)
	traffic := store_traffic(&site.server)
	fmt.sbprintf(
		&b,
		" requests=%d cpu_us=%d store_taken=%d store_stolen=%d store_spilled=%d",
		sync.atomic_load(&site.requests),
		cpu_microseconds(),
		traffic.taken,
		traffic.stolen,
		traffic.spilled,
	)
	fmt.sbprintf(
		&b,
		" store_exhausted=%d store_given_away=%d",
		traffic.exhausted,
		traffic.given_away,
	)
	fmt.sbprintf(
		&b,
		" packets_unstored=%d",
		async.server_h3_stats(&site.server).packets_unstored,
	)
	store_free(&b, &site.server)
	fmt.println(strings.to_string(b))
	free_all(context.temp_allocator)
}

main :: proc() {
	site := new(Site)
	site.options = options_parse()
	page_fill(site)
	o := site.options
	certificate, cert_error := async.certificate_from_pem(CERT, KEY)

	if cert_error != nil {
		fmt.eprintln("certificate:", cert_error)
		os.exit(1)
	}

	site.certificate[0] = certificate
	shape := memory_shape(site)
	required := async.server_memory_required(shape)
	fmt.printfln(
		"plan connections=%d h3=%d workers=%d required=%d stride=%d",
		o.connections,
		o.h3,
		o.workers,
		required,
		async.server_connection_stride(shape),
	)

	if site.options.limit == 0 {
		site.options.limit = required
	}

	runtime: async.Runtime
	capacity := o.connections + o.h3 + 4096
	init_error := async.init(
		&runtime,
		{ workers = o.workers, task_capacity = capacity, io_capacity = capacity },
	)

	if init_error != nil {
		fmt.eprintln("init:", init_error)
		os.exit(1)
	}

	async.start(&runtime)
	site.task = {
		data = site,
		resume = resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.server_cancel(&(cast(^Site)data).server)
		},
		on_done = proc(data: rawptr) {
			site := cast(^Site)data
			sync.post(&site.done)
		},
	}

	started := time.tick_now()
	async.spawn(&runtime, &site.task)
	sync.wait(&site.ready)

	if site.error != nil {
		fmt.eprintln("server_begin:", site.error)
		os.exit(1)
	}

	m := async.server_memory(&site.server)
	fmt.printfln(
		"begin limit=%d reserved=%d prefaulted=%d prefault_ms=%.1f max_connections=%d h3_per_listener=%d port=%d quic=%d",
		m.limit_bytes,
		m.reserved_bytes,
		m.prefaulted_bytes,
		time.duration_milliseconds(m.prefault_duration),
		site.server._config.max_connections,
		site.server._config.http3.max_connections,
		async.server_port(&site.server),
		async.server_quic_port(&site.server),
	)
	_ = os.remove(o.stop)

	for !os.exists(o.stop) {
		report(site, "stat", started)
		time.sleep(time.Second)
	}

	report(site, "stop", started)
	async.server_shutdown(&site.server, async.deadline_after(&runtime, 5 * time.Second))
	sync.wait(&site.done)
	report(site, "done", started)
	async.server_destroy(&site.server)
	async.shutdown(&runtime)
	_ = async.join(&runtime)
	async.certificate_destroy(certificate)
	fmt.println("exit clean")
}
