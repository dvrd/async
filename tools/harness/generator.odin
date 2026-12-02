package main

import "base:intrinsics"
import j "core:encoding/json"
import "core:fmt"
import "core:net"
import "core:os"
import "core:path/filepath"

import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"

Request_Row :: struct {
	id:                             u64,
	connection:                     int,
	sequence:                       u32,
	route:                          string,
	scheduled_ns, start_ns, end_ns: i64,
	bytes_expected, bytes_received: int,
	error:                          string,
	payload_ok:                     bool,
}
Generator_Peer :: struct {
	socket:   net.TCP_Socket,
	id:       int,
	sequence: u32,
	body:     []u8,
	last_end: i64,
}
Generator :: struct {
	port:     int,
	protocol: string,
	payload:  []u8,
	origin:   i64,
	peers:    [dynamic]^Generator_Peer,
	next_id:  u64,
	// Where measure acknowledges the start of its measurement window; nil is
	// stdout, the controller's pipe. A test gives each generator its own
	// file instead of swapping the process-wide os.stdout under tests that
	// run in parallel.
	control:  ^os.File,
}
Aggregate :: struct {
	requests, received, errors, payload_errors, bytes: i64,
	latencies:                                         [dynamic]i64,
}
Measure :: struct {
	generator:                                     ^Generator,
	phase, output:                                 string,
	mixed:                                         bool,
	duration_ms, warmup_ms, think_us, start, stop: i64,
	file:                                          ^os.File,
	mutex:                                         sync.Mutex,
	all, cheap, block:                             Aggregate,
	aborted, writer_failed, warmup:                bool,
	warmup_errors:                                 i64,
}
Worker :: struct {
	measure: ^Measure,
	peer:    ^Generator_Peer,
}

socket_deadline :: proc(socket: net.TCP_Socket, at: i64) -> bool {
	remaining := at - now_ns()

	if remaining <= 0 {
		return false
	}

	value := time.Duration(max(remaining, i64(time.Millisecond)))

	return(
		net.set_option(socket, .Receive_Timeout, value) == nil &&
		net.set_option(socket, .Send_Timeout, value) == nil \
	)
}
wire_write :: proc(socket: net.TCP_Socket, data: []u8, until: i64) -> bool {
	offset := 0

	for offset < len(data) {
		if !socket_deadline(socket, until) {
			return false
		}

		count, error := net.send_tcp(socket, data[offset:])

		if error != nil || count == 0 {
			return false
		}; offset += count
	}

	return true
}
wire_read :: proc(socket: net.TCP_Socket, data: []u8, until: i64) -> (int, bool) {
	offset := 0

	for offset < len(data) {
		if !socket_deadline(socket, until) {
			return offset, false
		}

		count, error := net.recv_tcp(socket, data[offset:])

		if error != nil || count == 0 {
			return offset, false
		}; offset += count
	}

	return offset, true
}
response_head_valid :: proc(head: string, payload: int) -> bool {
	if len(head) > 4096 || !strings.has_prefix(head, "HTTP/1.1 200 OK\r\n") || !strings.has_suffix(head, "\r\n\r\n") {
		return false
	}

	lines := strings.split(head, "\r\n")
	defer delete(lines)
	length_seen := false

	for line, index in lines {
		if index == 0 || line == "" {
			continue
		}

		colon := strings.index(line, ":")

		if colon < 1 {
			return false
		}

		name, value := line[:colon], strings.trim_space(line[colon + 1:])
		if strings.equal_fold(name, "Transfer-Encoding") ||
		   strings.equal_fold(name, "Connection") && strings.equal_fold(value, "close") {
			return false
		}

		if strings.equal_fold(name, "Content-Length") {
			n, valid := strconv.parse_i64(value)

			if !valid || length_seen || n != i64(payload) {
				return false
			}; length_seen = true
		}
	}

	return length_seen
}
response_head :: proc(socket: net.TCP_Socket, payload: int, until: i64) -> bool {
	bytes: [4096]u8
	used := 0

	for used < len(bytes) {
		count, valid := wire_read(socket, bytes[used:used + 1], until)

		if !valid || count != 1 {
			return false
		}; used += 1
		if used >= 4 && string(bytes[used - 4:used]) == "\r\n\r\n" {
			return response_head_valid(string(bytes[:used]), payload)
		}
	}

	return false
}
exchange :: proc(g: ^Generator, p: ^Generator_Peer, mixed: bool, scheduled, admitted: i64) -> Request_Row {
	sequence := p.sequence
	p.sequence += 1
	blocking := mixed && (u64(sequence) + u64(p.id)) % 10 == 0
	route := "cheap"

	if blocking {
		route = "block"
	}

	row := Request_Row {
		connection     = p.id,
		sequence       = sequence,
		route          = route,
		scheduled_ns   = scheduled - g.origin,
		start_ns       = admitted - g.origin,
		bytes_expected = len(g.payload),
	}

	until := admitted + 5 * i64(time.Second)
	sent := false

	if g.protocol == "tcp" {
		frame := [8]u8 {
			u8(sequence >> 24),
			u8(sequence >> 16),
			u8(sequence >> 8),
			u8(sequence),
			0,
			0,
			0,
			u8(1 if blocking else 0),
		}

		sent = wire_write(p.socket, frame[:], until)
	} else {
		request := fmt.aprintf("GET /%s HTTP/1.1\r\nHost: loopback\r\nContent-Length: 0\r\n\r\n", route)
		defer delete(request)
		sent = wire_write(p.socket, transmute([]u8)request, until)

		if sent {
			sent = response_head(p.socket, len(g.payload), until)
		}
	}

	if sent {
		row.bytes_received, sent = wire_read(p.socket, p.body, until)
	}

	row.payload_ok = sent && slice.equal(p.body, g.payload)

	if !sent {
		row.error = "transport failure"
	} else if !row.payload_ok {
		row.error = "payload mismatch"
	}

	p.last_end = now_ns()
	row.end_ns = p.last_end - g.origin

	return row
}
set_connections :: proc(g: ^Generator, count: int) -> bool {
	if count < 0 || count > 64 {
		return false
	}

	for len(g.peers) > count {
		p := pop(&g.peers)
		net.close(p.socket)
		delete(p.body)
		free(p)
	}

	for len(g.peers) < count {
		if len(g.peers) > 0 {
			time.sleep(time.Millisecond)
		}

		socket, error := net.dial_tcp_until(
			{net.IP4_Loopback, g.port},
			{_nsec = time.now()._nsec + 5 * i64(time.Second)},
		)

		if error != nil {
			return false
		}

		if net.set_option(socket, .TCP_Nodelay, true) != nil {
			net.close(socket)
			return false
		}

		p := new(Generator_Peer)
		p^ = {
			socket = socket,
			id     = len(g.peers),
			body   = make([]u8, len(g.payload)),
		}; append(&g.peers, p)
	}

	return true
}
aggregate_add :: proc(a: ^Aggregate, row: Request_Row) {
	a.requests += 1
	a.bytes += i64(row.bytes_received)
	append(&a.latencies, row.end_ns - row.start_ns)

	if row.error != "" || !row.payload_ok || row.bytes_received != row.bytes_expected {
		a.errors += 1

		if row.error == "payload mismatch" {
			a.payload_errors += 1
		}
	} else {
		a.received += 1
	}
}
nearest_rank :: proc(values: []i64, percent: int) -> i64 {
	if len(values) == 0 {
		return 0
	}

	slice.sort(values)

	return values[max(0, (len(values) * percent + 99) / 100 - 1)]
}
aggregate_summary :: proc(a: ^Aggregate, elapsed: i64) -> j.Object {
	out := object()
	put(&out, "requests", I(a.requests))
	put(&out, "requested", I(a.requests))
	put(&out, "received", I(a.received))
	put(&out, "error_count", I(a.errors))
	put(&out, "errors", I(a.errors))
	put(&out, "payload_error_count", I(a.payload_errors))
	put(&out, "bytes_received", I(a.bytes))
	for p in ([]int{50, 95, 99}) {put(&out, fmt.tprintf("p%d_ns", p), I(nearest_rank(a.latencies[:], p)))}
	rate: f64

	if elapsed > 0 {
		rate = f64(a.received) * 1e9 / f64(elapsed)
	}; put(&out, "throughput_rps", N(rate)); return out
}
// A phase whose errors pass a tenth of its requests is aborted. The bound is
// over the whole phase: while the phase runs it is checked only once this
// many requests are in, so that one early error does not end it, and it is
// checked again when the phase ends. A corrupt payload is no load error but a
// wrong answer, and aborts at once.
GENERATOR_ERROR_SAMPLE_MIN :: 100

measure_should_abort :: proc(a: ^Aggregate, ended: bool) -> bool {
	if a.payload_errors > 0 {
		return true
	}

	return (ended || a.requests >= GENERATOR_ERROR_SAMPLE_MIN) && a.errors * 10 > a.requests
}

measure_worker :: proc(w: ^Worker) {
	m, p := w.measure, w.peer
	g := m.generator
	think := m.think_us * 1000
	scheduled := max(m.start, p.last_end + think)

	for !intrinsics.atomic_load(&m.aborted) && scheduled < m.stop {
		delay := scheduled - now_ns()

		if delay > 0 {
			time.sleep(time.Duration(delay))
		}

		admitted := now_ns()

		if admitted >= m.stop || intrinsics.atomic_load(&m.aborted) {
			break
		}

		row := exchange(g, p, m.mixed, scheduled, admitted)

		if m.warmup {
			if row.error != "" {
				intrinsics.atomic_add(&m.warmup_errors, 1)
				break
			}
		} else {
			row.id = intrinsics.atomic_add(&g.next_id, 1) + 1
			bytes, error := j.marshal(row)
			sync.lock(&m.mutex)

			if error != nil || m.all.requests >= 1000000 {
				m.writer_failed = true
				intrinsics.atomic_store(&m.aborted, true)
			} else {
				count, write_error := os.write(m.file, bytes)
				_, newline_error := os.write(m.file, []u8{'\n'})

				if write_error != nil || count != len(bytes) || newline_error != nil {
					m.writer_failed = true
					intrinsics.atomic_store(&m.aborted, true)
				}

				aggregate_add(&m.all, row)

				if row.route == "block" {
					aggregate_add(&m.block, row)
				} else {
					aggregate_add(&m.cheap, row)
				}

				if measure_should_abort(&m.all, false) {
					intrinsics.atomic_store(&m.aborted, true)
				}
			}

			sync.unlock(&m.mutex)
			delete(bytes)
		}

		scheduled = p.last_end + think
	}
}
measure_workers :: proc(m: ^Measure) {
	workers: [64]Worker
	threads: [64]^thread.Thread

	for p, index in m.generator.peers {
		workers[index] = {m, p}
		threads[index] = thread.create_and_start_with_poly_data(&workers[index], measure_worker)
		require(threads[index] != nil, "generator thread creation")
	}

	for index in 0 ..< len(m.generator.peers) {thread.join(threads[index]); thread.destroy(threads[index])}
}
measure :: proc(g: ^Generator, options: j.Value) -> (j.Value, string) {
	m := Measure {
		generator   = g,
		phase       = text(get(options, "phase")),
		output      = text(get(options, "output")),
		mixed       = boolean(get(options, "mixed")),
		duration_ms = integer(get(options, "duration_ms")),
		warmup_ms   = integer(get(options, "warmup_ms")),
		think_us    = integer(get(options, "think_us")),
	}

	if m.phase == "" ||
	   m.output == "" ||
	   len(g.peers) == 0 ||
	   m.duration_ms < 1 ||
	   m.duration_ms > 60000 ||
	   m.warmup_ms < 0 ||
	   m.warmup_ms > 10000 ||
	   m.think_us < 1 ||
	   m.think_us > 1000000 {
		return {}, "invalid measurement configuration"
	}

	error := os.make_directory_all(filepath.dir(m.output))

	if error != nil && error != .Exist {
		return {}, "output directory failed"
	}

	m.file, error = os.open(m.output, {.Create, .Excl, .Write}, {.Read_User, .Write_User})

	if error != nil {
		return {}, "raw output exists or cannot be created"
	}; defer os.close(m.file)
	defer {
		delete(m.all.latencies)
		delete(m.cheap.latencies)
		delete(m.block.latencies)
	}

	m.warmup = true
	m.start = now_ns()
	m.stop = m.start + m.warmup_ms * 1000000
	measure_workers(&m)

	if remaining := m.stop - now_ns(); remaining > 0 {
		time.sleep(time.Duration(remaining))
	}

	m.warmup = false
	m.start = now_ns()
	m.stop = m.start + m.duration_ms * 1000000
	ack := object()
	defer j.destroy_value(ack)
	put(&ack, "phase", S(m.phase))
	put(&ack, "measurement_start_ns", I(m.start - g.origin))
	put(&ack, "requested_duration_ns", I(m.duration_ms * 1000000))
	emit("measuring", ack, g.control)

	if m.warmup_errors > 0 {
		m.aborted = true
	}

	measure_workers(&m)
	// Keep the denominator through the requested cutoff even during a think gap.
	if !m.aborted {
		if remaining := m.stop - now_ns(); remaining > 0 {
			time.sleep(time.Duration(remaining))
		}
	}

	ended := now_ns()
	elapsed := ended - m.start

	if measure_should_abort(&m.all, true) {
		m.aborted = true
	}

	if m.writer_failed {
		return {}, "raw output failure or row bound exceeded"
	}

	out := aggregate_summary(&m.all, elapsed)
	put(&out, "phase", S(m.phase))
	put(&out, "connections", I(i64(len(g.peers))))
	put(&out, "measurement_start_ns", I(m.start - g.origin))
	put(&out, "measurement_end_ns", I(ended - g.origin))
	put(&out, "elapsed_ns", I(elapsed))
	put(&out, "duration_ns", I(elapsed))
	put(&out, "requested_duration_ns", I(m.duration_ms * 1000000))
	put(&out, "warmup_ms", I(m.warmup_ms))
	put(&out, "think_us", I(m.think_us))
	put(&out, "mixed", B(m.mixed))
	put(&out, "warmup_error_count", I(m.warmup_errors))
	put(&out, "aborted", B(m.aborted))
	put(&out, "clock", S("odin.monotonic_since_process_start_ns"))
	put(&out, "output", S(m.output))
	routes := object()
	put(&routes, "cheap", aggregate_summary(&m.cheap, elapsed))
	put(&routes, "block", aggregate_summary(&m.block, elapsed))
	put(&out, "per_route", routes)

	return out, ""
}
generator_main :: proc() {
	g := Generator {
		port     = int(number("--port", 0)),
		protocol = option("--protocol", "tcp"),
		origin   = now_ns(),
	}

	length := int(number("--payload", 1024))
	require(
		g.port > 0 &&
		g.port <= 65535 &&
		(length == 1024 || length == 65536) &&
		(g.protocol == "tcp" || g.protocol == "http1"),
		"invalid generator configuration",
	)
	g.payload = make([]u8, length)
	defer delete(g.payload)
	defer delete(g.peers)
	defer set_connections(&g, 0)

	for &byte, index in g.payload {
		byte = u8(index % 251)
	}

	ready := object()
	defer j.destroy_value(ready)
	put(&ready, "implementation", S("odin-generator"))
	put(&ready, "pid", I(i64(os.get_pid())))
	put(&ready, "port", I(i64(g.port)))
	put(&ready, "protocol", S(g.protocol))
	put(&ready, "payload", I(i64(length)))
	put(&ready, "clock", S("odin.monotonic_since_process_start_ns"))
	put(&ready, "request_timeout_ms", I(5000))
	put(&ready, "ramp_interval_us", I(1000))
	put(&ready, "max_connections", I(64))
	put(&ready, "coordinated_omission_correction", B(false))
	emit("ready", ready)

	for {
		line, valid := read_line(os.stdin, 65536)

		if !valid {
			break
		}

		pieces := strings.split_n(line, " ", 2)
		command := pieces[0]
		rest := ""

		if len(pieces) > 1 {
			rest = pieces[1]
		}

		switch command {
		case "set", "drain":
			count, ok := strconv.parse_int(strings.trim_space(rest))
			out := object()

			if !ok || !set_connections(&g, count) {
				put(&out, "error", S("connection count/dial failure"))
				emit("error", out)
			} else {
				put(&out, "connections", I(i64(len(g.peers))))
				put(&out, "command", S(command))
				emit("connections", out)
			}

			j.destroy_value(out)
		case "measure":
			options := value_json(rest)
			result, error := measure(&g, options)

			if error != "" {
				out := object()
				put(&out, "error", S(error))
				emit("error", out)
				j.destroy_value(out)
			} else {
				emit("measured", result)
				j.destroy_value(result)
			}

			j.destroy_value(options)
		case "stop":
			set_connections(&g, 0)
			out := object()
			put(&out, "connections", I(0))
			put(&out, "clean_shutdown", B(true))
			emit("stopped", out)
			j.destroy_value(out)
			delete(pieces)
			delete(line)
			return
		case:
			out := object()
			put(&out, "error", S("unsupported control command"))
			emit("error", out)
			j.destroy_value(out)
		}

		delete(pieces)
		delete(line)
	}
}
