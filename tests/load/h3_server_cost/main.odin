package main

// What one datagram costs the HTTP/3 server as it holds more connections and
// more open requests (task load:h3-server-cost). Three modes:
//
//   server [phases]   an H3_Server on loopback; prints "ready <port>", then
//                     answers 'r' with "rusage <user_us> <system_us>" and
//                     stops at 's'.
//   client PORT N M   N connections: N-1 idle ones, each holding M open
//                     requests (up to 4 tunnels and one unanswered /hold),
//                     and one probe connection. Prints "setup <N>", then runs
//                     "p RATE SECONDS" lines from stdin as probe loops and
//                     prints "probe <count> <p50_us> <p99_us> <elapsed_us>".
//   micro ...         in-process timings of the per-datagram procedures; one
//                     "micro <op> <size> <phases> <ns_per_op>" line each.

import "base:runtime"
import "core:crypto/x509"
import "core:fmt"
import "core:net"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:time"
import async "shared:async"
import http3 "shared:async/http/v3"
import owned "shared:async/owned"
import quic "shared:async/quic"
import rt "shared:async/runtime"

CERT :: #load("../../testdata/credentials/rsa2048-valid.pem")
KEY :: #load("../../testdata/credentials/rsa2048.pem")
NAME :: "synthetic.invalid"
LONG :: time.Hour
PROBE_BODY :: "0123456789abcdef"
TUNNELS :: 4

main :: proc() {
	if len(os.args) < 2 {
		fmt.eprintln("usage: h3_server_cost server [phases] | client PORT N M | micro ...")
		os.exit(2)
	}

	switch os.args[1] {
	case "server":
		server_main(len(os.args) > 2 && os.args[2] == "phases")
	case "client":
		client_main()
	case "micro":
		micro_main()
	case:
		fmt.eprintln("unknown mode")
		os.exit(2)
	}
}

phases_policy :: proc() -> async.H3_Request_Phases {
	return {
		enabled = true,
		header = LONG,
		body = LONG,
		large_body = LONG,
		response = LONG,
		connect_accept = LONG,
		connect_close = LONG,
	}
}

Server_App :: struct {
	task:        async.Task,
	listener:    async.H3_Server,
	config:      async.H3_Server_Config,
	begun:       bool,
	begin_error: async.Error,
	port:        int,
	stop:        bool,
	ready, done: sync.Sema,
}

Held :: struct {
	x:         async.Exchange_Body,
	tunnel:    async.H3_Server_Tunnel,
	responded: bool,
	accepted:  bool,
}

certificate :: proc(hello: ^async.Client_Hello_Info, user: rawptr) -> ^async.Certificate {
	return cast(^async.Certificate)user
}

server_main :: proc(phases: bool) {
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 8, io_capacity = 8}) == nil)
	assert(async.start(&r) == nil)
	store, store_error := async.certificate_from_pem(CERT, KEY, runtime.heap_allocator())
	assert(store_error == nil)

	app := new(Server_App)
	app.config = {
		endpoint                = {net.IP4_Loopback, 0},
		get_certificate         = certificate,
		get_certificate_user    = store,
		idle                    = {timeout = LONG},
		handshake_timeout       = LONG,
		request_timeout         = LONG,
		max_connections         = 256,
		enable_connect_protocol = true,
		response_min_rate       = -1,
	}
	if phases {
		app.config.request_phases = phases_policy()
	}

	app.task = {
		data    = app,
		resume  = server_resume,
		on_done = server_done,
	}
	assert(async.register(&r, &app.task) == nil)
	assert(async.wake(&r, &app.task))
	assert(sync.sema_wait_with_timeout(&app.ready, 10 * time.Second))
	assert(app.begin_error == nil)
	fmt.printf("ready %d\n", app.port)
	os.flush(os.stdout)

	command: [1]u8

	for {
		count, read_error := os.read(os.stdin, command[:])

		if count != 1 || read_error != nil || command[0] == 's' {
			break
		}

		if command[0] == 'r' {
			usage: posix.rusage
			assert(posix.getrusage(.SELF, &usage) == .OK)
			user := i64(usage.ru_utime.tv_sec) * 1000000 + i64(usage.ru_utime.tv_usec)
			system := i64(usage.ru_stime.tv_sec) * 1000000 + i64(usage.ru_stime.tv_usec)
			fmt.printf("rusage %d %d\n", user, system)
			os.flush(os.stdout)
		}
	}

	sync.atomic_store(&app.stop, true)
	async.h3_server_wake(&app.listener)
	assert(sync.sema_wait_with_timeout(&app.done, 10 * time.Second))
	async.shutdown(&r)
	assert(async.join(&r) == nil)
	fmt.println("stopped")
	os.flush(os.stdout)
}

server_resume :: proc(data: rawptr) -> async.Resume_Result {
	app := cast(^Server_App)data

	if !app.begun {
		app.begun = true
		app.begin_error = async.h3_server_begin(&app.listener, &app.task, app.config, server_handler, app)
		if app.begin_error == nil {
			app.port = async.h3_server_port(&app.listener)
		}
		sync.post(&app.ready)
		if app.begin_error != nil {
			return .Done
		}
	}

	if sync.atomic_load(&app.stop) {
		async.h3_server_destroy(&app.listener)
		return .Done
	}

	return async.h3_server_resume(&app.listener)
}

server_done :: proc(data: rawptr) {
	app := cast(^Server_App)data
	sync.post(&app.done)
}

// /probe answers 16 octets; /hold and tunnels stay open until the listener
// stops.
server_handler :: proc(l: ^async.H3_Server, request: ^async.H3_Request, user: rawptr) -> async.Resume_Result {
	q := cast(^Held)request.user

	if q == nil {
		q = new(Held, runtime.heap_allocator())
		request.user = q
	}

	if request.closed {
		if q.responded {
			async.exchange_destroy(&q.x)
		}
		free(q, runtime.heap_allocator())
		request.user = nil
		return .Done
	}

	if request.protocol != "" {
		if !q.accepted {
			if async.h3_tunnel_accept(l, request.id, 200, nil, &q.tunnel) != nil {
				return .Done
			}
			q.accepted = true
		}
		return .Waiting
	}

	if request.path != "/probe" || q.responded {
		return .Waiting
	}

	if async.exchange_init(&q.x, .GET, {}, runtime.heap_allocator()) != nil {
		return .Done
	}
	q.responded = true
	if async.exchange_respond(&q.x, {status = 200, content_length = len(PROBE_BODY)}) != nil {
		return .Done
	}
	if async.h3_respond(l, request.id, &q.x) != nil {
		return .Done
	}
	chunk, error := owned.allocate(len(PROBE_BODY), runtime.heap_allocator())
	if error != nil {
		return .Done
	}
	copy(chunk.data, PROBE_BODY)
	if async.exchange_submit(&q.x, &chunk) != .Accepted {
		owned.destroy(&chunk)
		return .Done
	}
	_ = async.exchange_finish(&q.x)

	return .Waiting
}

Lane :: struct {
	pool:    http3.Pool,
	tunnels: [TUNNELS]http3.Client_Connect,
	hold:    http3.Pool_Exchange,
}

Client :: struct {
	port:  int,
	roots: []^x509.Certificate,
}

lane_client :: proc(lane: ^Lane) -> ^http3.Client {
	return lane.pool.slots[0].client
}

// Waits for the lane's socket or its next timer, at most 5 ms.
lane_wait :: proc(c: ^http3.Client) {
	if c == nil {
		time.sleep(time.Millisecond)
		return
	}

	wait, armed, write := http3.client_next_wait(c)
	socket, ok := http3.client_socket(c)

	if !ok {
		time.sleep(time.Millisecond)
		return
	}

	limit := 5 * time.Millisecond
	if armed && wait < limit {
		limit = max(wait, 0)
	}

	fd := posix.pollfd {
		fd     = posix.FD(socket),
		events = {.IN},
	}
	if write {
		fd.events += {.OUT}
	}
	posix.poll(&fd, 1, i32(limit / time.Millisecond))
}

lane_request :: proc(path: string) -> http3.Client_Request {
	return {method = "GET", target = path, authority = NAME}
}

lane_exchange :: proc(c: ^Client, lane: ^Lane, path: string) -> bool {
	x: http3.Pool_Exchange
	deadline := time.time_add(time.now(), 30 * time.Second)
	error := http3.pool_exchange_begin(
		&lane.pool,
		&x,
		{net.IP4_Loopback, c.port},
		NAME,
		lane_request(path),
		c.roots,
		deadline,
		false,
		lane,
	)

	if error != .None {
		return false
	}

	for {
		done, idle, failure := http3.pool_exchange_step(&x)

		if done {
			status, _ := http3.client_response_status(x.client)
			http3.pool_exchange_end(&x)
			return failure == .None && status == 200
		}

		if idle {
			lane_wait(x.client)
		}
	}
}

// Pumps the lane for span, so what the server sent is acknowledged.
lane_settle :: proc(lane: ^Lane, span: time.Duration) {
	c := lane_client(lane)
	until := time.tick_add(time.tick_now(), span)

	for c != nil && !c.dead && time.tick_diff(time.tick_now(), until) > 0 {
		_, idle := http3.client_pump_once(c)
		if idle {
			lane_wait(c)
		}
	}
}

lane_open :: proc(c: ^Client, lane: ^Lane, held: int) -> bool {
	config := http3.Pool_Config {
		max_lanes   = 1,
		nonblocking = true,
		idle        = {timeout = LONG},
	}
	if http3.pool_init(&lane.pool, config, context.allocator) != .None {
		return false
	}

	if !lane_exchange(c, lane, "/probe") {
		return false
	}

	deadline := time.time_add(time.now(), 30 * time.Second)

	for i in 0 ..< min(held, TUNNELS) {
		tunnel := &lane.tunnels[i]
		request := http3.Client_Request {
			method    = "CONNECT",
			protocol  = "websocket",
			target    = "/tunnel",
			authority = NAME,
		}
		if http3.pool_connect_begin(&lane.pool, {net.IP4_Loopback, c.port}, NAME, request, c.roots, deadline, tunnel, false, lane) != .None {
			return false
		}

		for {
			ready, idle, failure := http3.client_connect_poll(tunnel, deadline)

			if failure != .None {
				return false
			}

			if ready {
				break
			}

			if idle {
				lane_wait(lane_client(lane))
			}
		}
	}

	if held > TUNNELS {
		error := http3.pool_exchange_begin(
			&lane.pool,
			&lane.hold,
			{net.IP4_Loopback, c.port},
			NAME,
			lane_request("/hold"),
			c.roots,
			deadline,
			false,
			lane,
		)
		if error != .None {
			return false
		}

		until := time.tick_add(time.tick_now(), 50 * time.Millisecond)

		for time.tick_diff(time.tick_now(), until) > 0 {
			done, idle, _ := http3.pool_exchange_step(&lane.hold)
			if done {
				return false
			}
			if idle {
				lane_wait(lane_client(lane))
			}
		}
	}

	lane_settle(lane, 20 * time.Millisecond)

	return true
}

client_main :: proc() {
	if len(os.args) < 5 {
		fmt.eprintln("usage: h3_server_cost client PORT N M")
		os.exit(2)
	}

	port, port_ok := strconv.parse_int(os.args[2])
	connections, connections_ok := strconv.parse_int(os.args[3])
	held, held_ok := strconv.parse_int(os.args[4])
	assert(port_ok && connections_ok && held_ok && connections >= 1 && held >= 0 && held <= TUNNELS + 1)

	roots: async.Cert_Pool
	added, roots_error := async.cert_pool_parse(&roots, CERT)
	assert(added && roots_error == nil)
	c := Client {
		port  = port,
		roots = roots.roots[:roots.count],
	}

	lanes := make([]^Lane, connections)

	for i in 0 ..< connections {
		lanes[i] = new(Lane)
		// The last lane probes; it holds nothing.
		if !lane_open(&c, lanes[i], 0 if i == connections - 1 else held) {
			fmt.eprintf("connection %d failed to open\n", i)
			os.exit(1)
		}
	}

	// What the server sent while later lanes opened is acknowledged.
	for lane in lanes {
		lane_settle(lane, 2 * time.Millisecond)
	}

	fmt.printf("setup %d\n", connections)
	os.flush(os.stdout)

	probe := lanes[connections - 1]
	line: [dynamic]u8
	byte: [1]u8

	for {
		count, read_error := os.read(os.stdin, byte[:])

		if count != 1 || read_error != nil {
			break
		}

		if byte[0] != '\n' {
			append(&line, byte[0])
			continue
		}

		words := strings.fields(string(line[:]))
		defer delete(words)
		clear(&line)

		if len(words) == 3 && words[0] == "p" {
			rate, rate_ok := strconv.parse_int(words[1])
			seconds, seconds_ok := strconv.parse_int(words[2])
			assert(rate_ok && seconds_ok && rate > 0 && seconds > 0)
			probe_run(&c, probe, rate, seconds)
			// The idle lanes take what the server sent them meanwhile.
			for lane in lanes {
				lane_settle(lane, 0)
			}
		} else if len(words) == 1 && words[0] == "q" {
			break
		}
	}

	fmt.println("stopped")
	os.flush(os.stdout)
	os.exit(0)
}

// Sequential GET /probe on one connection, paced at rate a second.
probe_run :: proc(c: ^Client, lane: ^Lane, rate, seconds: int) {
	samples := make([dynamic]i64)
	defer delete(samples)
	interval := time.Second / time.Duration(rate)
	start := time.tick_now()
	stop := time.tick_add(start, time.Duration(seconds) * time.Second)
	next := start

	for time.tick_diff(time.tick_now(), stop) > 0 {
		if ahead := time.tick_diff(time.tick_now(), next); ahead > 0 {
			time.accurate_sleep(ahead)
		}

		began := time.tick_now()
		if !lane_exchange(c, lane, "/probe") {
			fmt.eprintln("probe failed")
			os.exit(1)
		}
		append(&samples, i64(time.tick_since(began) / time.Microsecond))
		next = time.tick_add(next, interval)

		// Behind: pace from now, do not burst.
		if time.tick_diff(next, time.tick_now()) > interval {
			next = time.tick_now()
		}
	}

	elapsed := time.tick_since(start)
	slice.sort(samples[:])
	p50, p99: i64
	if len(samples) > 0 {
		p50 = samples[(len(samples) - 1) * 50 / 100]
		p99 = samples[(len(samples) - 1) * 99 / 100]
	}
	fmt.printf("probe %d %d %d %d\n", len(samples), p50, p99, i64(elapsed / time.Microsecond))
	os.flush(os.stdout)
}

// The micro timings. Arguments: --streams K..., --peers P..., --records R...,
// --ms MS (the least each timing runs).
micro_main :: proc() {
	streams := micro_values("--streams", {0, 16, 128})
	peers := micro_values("--peers", {1, 64, 256})
	records := micro_values("--records", {16, 256, 1280})
	least := micro_values("--ms", {1000})[0]
	span := time.Duration(least) * time.Millisecond

	for phases in ([]bool{false, true}) {
		for k in streams {
			p := micro_live(k, phases)
			ns := micro_time(span, p, proc(p: rawptr, i: int) {
				assert(http3.live_timing_tick(cast(^http3.Live)p))
			})
			micro_print("live_timing_tick", k, phases, ns)
			micro_live_free(p)
		}
	}

	for count in peers {
		s := micro_server(count, 0)
		ns := micro_time(span, s, proc(s: rawptr, i: int) {
			http3.server_received(s, i % 32 != 31)
		})
		micro_print("server_received", count, false, ns)
		ns = micro_time(span, s, proc(s: rawptr, i: int) {
			http3.server_service(&(cast(^http3.Server)s).ln, false)
		})
		micro_print("server_service", count, false, ns)
		micro_server_free(s)
	}

	task: async.Task
	rt._current_task = &task

	for count in records {
		l := micro_listener(&task, count)
		ns := micro_time(span, l, proc(l: rawptr, i: int) {
			l := cast(^async.H3_Server)l
			rec := l._records[micro_random(i, len(l._records))]
			got, error := async.h3_record_get(l, rec.request.id)
			assert(error == nil && got == rec)
		})
		micro_print("h3_record_get", count, false, ns)
		ns = micro_time(span, l, proc(l: rawptr, i: int) {
			l := cast(^async.H3_Server)l
			async.h3_record_free(l, l._records[micro_random(i, len(l._records))])
			request: http3.Server_Request
			request.connection = u64(i % 64 + 1)
			assert(async.h3_record_open(l, &request) != nil)
		})
		micro_print("h3_record_free_open", count, false, ns)
		ns = micro_time(span, l, proc(l: rawptr, i: int) {
			l := cast(^async.H3_Server)l
			async.h3_run_changed(l)
			async.h3_tunnels_due(l)
		})
		micro_print("h3_pass", count, false, ns)
		micro_listener_free(l)
	}

	rt._current_task = nil
	fmt.println("done")
	os.flush(os.stdout)
}

micro_values :: proc(name: string, fallback: []int) -> []int {
	values: [dynamic]int

	for arg, index in os.args {
		if arg != name || index + 1 >= len(os.args) {
			continue
		}

		for word in strings.split(os.args[index + 1], ",") {
			value, ok := strconv.parse_int(word)
			assert(ok && value >= 0)
			append(&values, value)
		}
	}

	if len(values) == 0 {
		append(&values, ..fallback)
	}

	return values[:]
}

micro_print :: proc(op: string, size: int, phases: bool, ns: f64) {
	fmt.printf("micro %s %d %d %.1f\n", op, size, 1 if phases else 0, ns)
	os.flush(os.stdout)
}

// A fixed pseudo-random index below n for iteration i.
micro_random :: proc(i, n: int) -> int {
	x := u64(i) * 6364136223846793005 + 1442695040888963407
	x ~= x >> 33
	return int(x % u64(n))
}

// ns per call of step, run in batches until span passed.
micro_time :: proc(span: time.Duration, data: rawptr, step: proc(data: rawptr, i: int)) -> f64 {
	for i in 0 ..< 64 {
		step(data, i)
	}

	start := time.tick_now()
	calls := 0
	batch := 64

	for time.tick_since(start) < span {
		for i in 0 ..< batch {
			step(data, calls + i)
		}
		calls += batch
		batch = min(batch * 2, 1 << 16)
	}

	return f64(time.tick_since(start)) / f64(calls)
}

// An established connection, its datagrams being received (phase_hold),
// with k open request streams: a slot and a transport buffer each.
micro_live :: proc(k: int, phases: bool) -> ^http3.Live {
	p := new(http3.Live)
	p.allocator = context.allocator
	p.config = http3.listener_config_default()
	if phases {
		p.config.request_phases = phases_policy()
	}
	p.adopted = true
	p.have_peer = true
	p.complete = true
	p.phase_hold = true
	p.transport.idle_hold = true
	p.request_quiet_at = http3.transport_now()
	p.user = p

	for i in 0 ..< k {
		slot := http3.live_in_stream(p, u64(4 * i))
		assert(slot != nil)
		p.transport.bufs[i].used = true
		p.transport.bufs[i].id = u64(4 * i)
	}

	return p
}

micro_live_free :: proc(p: ^http3.Live) {
	free(p)
}

micro_server :: proc(count, k: int) -> ^http3.Server {
	s := new(http3.Server)
	s.allocator = context.allocator
	s.config = http3.listener_config_default()
	s.peers = make([]^quic.Server_Conn, count)

	for i in 0 ..< count {
		p := micro_live(k, false)
		s.peers[i] = &p.conn
	}

	return s
}

micro_server_free :: proc(s: ^http3.Server) {
	for c in s.peers {
		if c != nil {
			free(http3.live_of(c))
		}
	}

	delete(s.peers)
	free(s)
}

micro_listener :: proc(task: ^async.Task, count: int) -> ^async.H3_Server {
	l := new(async.H3_Server)
	l._self = l
	l._task = task
	l._config.allocator = context.allocator

	for i in 0 ..< count {
		request: http3.Server_Request
		request.connection = u64(i % 64 + 1)
		assert(async.h3_record_open(l, &request) != nil)
	}

	return l
}

micro_listener_free :: proc(l: ^async.H3_Server) {
	for len(l._records) > 0 {
		async.h3_record_free(l, l._records[len(l._records) - 1])
	}

	delete(l._records)
	delete(l._handlers)
	free(l)
}
