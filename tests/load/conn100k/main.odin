package main

import "core:fmt"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:time"
import async "shared:async"

CERT :: #load("../../testdata/credentials/p256-valid.pem")
KEY :: #load("../../testdata/credentials/p256.pem")
BODY :: "hello, world 16\n"
IDLE :: 30 * time.Minute

Options :: struct {
	port:        int,
	workers:     int,
	connections: int,
	h3:          int,
	limit:       i64,
	stop:        string,
	protocols:   bit_set[async.Protocol],
	derive:      bool,
}

Site :: struct {
	task:        async.Task,
	server:      async.Server,
	options:     Options,
	certificate: [1]^async.Certificate,
	begun:       bool,
	error:       async.Error,
	ready, done: sync.Sema,
}

handle :: proc(
	r: ^async.Server_Request,
	w: ^async.Server_Response,
	user: rawptr,
) -> async.Resume_Result {
	_ = async.response_text(w, 200, BODY)
	return .Done
}

options_parse :: proc() -> Options {
	o := Options {
		port        = 8443,
		workers     = 4,
		connections = 100_000,
		h3          = 100_000,
		stop        = "/tmp/conn100k.stop",
		protocols   = { .HTTP1, .HTTP2, .HTTP3 },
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

	config.http1.idle_timeout = IDLE
	config.http2.idle_timeout = IDLE
	config.http3.idle = { timeout = IDLE }
	config.http3.max_connections = per_listener * 5 / 4
	config.http3.listeners = listeners

	return config
}

memory_shape :: proc(site: ^Site) -> async.Server_Memory_Shape {
	config := server_config(site)
	config.request_bytes = async.SERVER_DEFAULT_REQUEST_BYTES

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
		" waits=%d evictions=%d cuts=%d sheds=%d",
		m.record_waits,
		m.record_evictions,
		m.record_wait_cuts,
		m.record_wait_sheds,
	)
	fmt.println(strings.to_string(b))
	free_all(context.temp_allocator)
}

main :: proc() {
	site := new(Site)
	site.options = options_parse()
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
		async.server_connection_stride(shape.protocols, shape.tls),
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
