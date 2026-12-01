package main

import "base:intrinsics"
import j "core:encoding/json"
import "core:fmt"
import "core:net"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:thread"
import "core:time"

counts_option :: proc(fallback: string = "1,16,256", maximum: int = 256) -> []int {
	words := strings.split(option("--counts", fallback), ",")
	defer delete(words)
	values: [dynamic]int

	for word in words {
		n, valid := strconv.parse_int(word)
		require(valid && n >= 1 && n <= maximum, "invalid connection count")
		append(&values, n)
	}

	require(len(values) > 0, "empty connection counts")

	return values[:]
}
build_fixture :: proc(path, binary, work, label: string, extra: []string = nil) {
	command := make([dynamic]string)
	defer delete(command)
	append(
		&command,
		compiler(),
		"build",
		path,
		"-warnings-as-errors",
		"-vet",
		"-vet-packages:async,main",
		"-thread-count:1",
		fmt.tprintf("-out:%s", binary),
	)
	sanitizer := option("--sanitize")
	require(sanitizer == "" || sanitizer == "address" || sanitizer == "thread", "invalid sanitizer")
	append(&command, "-o:speed" if sanitizer == "" else fmt.tprintf("-sanitize:%s", sanitizer))
	append(&command, ..extra)
	run(command[:], work, label)
}
parse_rows :: proc(output: string) -> (j.Array, j.Value) {
	rows := array()
	lines := strings.split(strings.trim_space(output), "\n")
	defer delete(lines)
	require(len(lines) >= 2, "missing session/memory rows")

	for line, index in lines {
		if index < len(lines) - 1 {
			append(&rows, value_json(line))
		}
	}

	return rows, value_json(lines[len(lines) - 1])
}
record_tls :: proc(
	cells: ^j.Array,
	role: string,
	count: int,
	sessions: j.Array,
	memory: j.Value,
	scenario: string,
	repetition: int,
) {
	require(
		len(sessions) == count && integer(get(memory, "memory_final")) == 0 && integer(get(memory, "workers")) == 4,
		"TLS memory/session invariant",
	)
	latency := make([]i64, len(sessions))
	defer delete(latency)
	for session, index in sessions {
		require(
			integer(get(session, "handshakes")) == 1 &&
			integer(get(session, "closes")) == 1 &&
			integer(get(session, "queue_hops")) == integer(get(session, "resumes")) - 1,
			"TLS lifecycle invariant",
		)
		latency[index] = integer(get(session, "elapsed_ns"))
	}
	slice.sort(latency)
	cell := object()
	put(&cell, "role", S(role))
	put(&cell, "connections", I(i64(count)))
	put(&cell, "sessions", sessions)
	put(&cell, "memory", memory)
	put(&cell, "scenario", S(scenario))
	put(&cell, "repetition", I(i64(repetition)))
	put(&cell, "passed", B(true))
	put(&cell, "p95_ns", I(latency[max(0, (95 * count + 99) / 100 - 1)]))
	put(&cell, "p99_ns", I(latency[max(0, (99 * count + 99) / 100 - 1)]))
	append(cells, cell)
	fmt.printf("%s %d %s PASS\n", role, count, scenario)
}
tls_main :: proc() {
	server_reference, client_reference := option("--reference-server"), option("--reference-client")
	require(
		server_reference != "" && client_reference != "",
		"TLS gate requires independently supplied --reference-server and --reference-client binaries implementing the established peer CLI",
	)
	counts := counts_option()
	defer delete(counts)
	repetitions := int(number("--repetitions", 1))
	require(repetitions >= 1 && repetitions <= 7, "repetition bounds")
	report_path := option("--report")
	require(report_path != "", "--report required")
	report := object()
	watch_report(cast(rawptr)&report, report_path)
	defer j.destroy_value(report); put(&report, "passed", B(false))
	defer save(report_path, report)
	put(
		&report,
		"scope",
		S("Owned loopback TLS13 against independently supplied reference binaries; no production certification"),
	); put(&report, "reference_server", witness(server_reference))
	put(&report, "reference_client", witness(client_reference))
	put(&report, "compiler", witness(compiler()))
	put(&report, "sanitizer", S(option("--sanitize")))
	work := workspace()
	defer delete(work)
	defer os.remove_all(work)
	inputs := gate_inputs(&report, work)
	client, server := join(work, "client"), join(work, "server")
	build_fixture(join(ROOT, "tests/interop/connection/client"), client, work, "build-client")
	build_fixture(join(ROOT, "tests/interop/connection/server"), server, work, "build-server")
	credentials := join(ROOT, "tests/testdata/credentials")
	cells := array()
	put(&report, "cells", cells)
	iteration := 0

	for repetition in 0 ..< repetitions {
		for count in counts {
			peer := child_start(
				{server_reference, "-dir", credentials},
				work,
				fmt.tprintf("client-peer-%d", iteration),
			); defer child_stop(peer)
			endpoint := child_line(peer)
			require(strings.has_prefix(endpoint, "127.0.0.1:"), "reference bound unexpected interface")
			output := run(
				{client, endpoint, fmt.tprintf("%d", count), "admitted", "normal"},
				work,
				fmt.tprintf("client-%d", iteration),
				45 * time.Second,
			)
			sessions, memory := parse_rows(output)

			for session in sessions {
				require(
					integer(get(session, "writes")) == 1 &&
					integer(get(session, "reads")) >= 3 &&
					integer(get(session, "buffered_reads")) == 1,
					"TLS buffered client invariant",
				)
			}

			record_tls(&cells, "client", count, sessions, memory, "normal", repetition)
			report["cells"] = cells
			delete(output)
			delete(endpoint)
			child_stop(peer)
			iteration += 1
		}
	}

	for scenario in ([]string{"wrong-host", "wrong-root", "timeout", "cancel", "read-cancel"}) {
		command := make([dynamic]string)
		append(&command, server_reference, "-dir", credentials)

		if scenario == "timeout" || scenario == "cancel" {
			append(&command, "-delay-ms", "100")
		}

		if scenario == "read-cancel" {
			append(&command, "-split-headers")
		}

		peer := child_start(command[:], work, fmt.tprintf("scenario-peer-%s", scenario))
		delete(command)
		endpoint := child_line(peer)
		require(strings.has_prefix(endpoint, "127.0.0.1:"), "reference interface")
		output := run(
			{client, endpoint, "1", "admitted", scenario},
			work,
			fmt.tprintf("scenario-%s", scenario),
			45 * time.Second,
		)
		sessions, memory := parse_rows(output)
		session := sessions[0]

		if scenario == "read-cancel" {
			require(
				integer(get(session, "writes")) == 1 &&
				integer(get(session, "read_cancels")) == 1 &&
				integer(get(session, "partial_rx")) > 0 &&
				integer(get(session, "partial_rx")) < 5,
				"read cancellation invariant",
			)
		} else {
			require(
				integer(get(session, "writes")) == 0 &&
				integer(get(session, "reads")) == 0 &&
				text(get(session, "hs_error")) != "None",
				"unauthenticated writes",
			)
		}

		switch scenario {
		case "wrong-host":
			require(text(get(session, "tls_error")) == "Bad_Certificate", "hostname verification")
		case "wrong-root":
			require(text(get(session, "tls_error")) == "Unknown_Ca", "root verification")
		case "timeout":
			require(
				text(get(session, "hs_error")) == "Timeout" && text(get(session, "request_error")) == "Timeout",
				"handshake timeout",
			)
		case "cancel":
			require(text(get(session, "request_error")) == "Cancelled", "handshake cancellation")
		}

		record_tls(&cells, "client", 1, sessions, memory, scenario, 0)
		report["cells"] = cells
		delete(endpoint)
		delete(output)
		child_stop(peer)
	}

	for repetition in 0 ..< repetitions {
		for count in counts {
			host := child_start(
				{
					server,
					join(credentials, "pss-ec-chain.pem"),
					join(credentials, "p256.pem"),
					fmt.tprintf("%d", count),
				},
				work,
				fmt.tprintf("server-%d", iteration),
			)
			ready := child_line(host)
			require(strings.has_prefix(ready, "READY 127.0.0.1:"), "server readiness")
			output := run(
				{
					client_reference,
					"-endpoint",
					ready[6:],
					"-root",
					join(credentials, "pss-root.pem"),
					"-count",
					fmt.tprintf("%d", count),
					"-admission-stdin",
				},
				work,
				fmt.tprintf("server-peer-%d", iteration),
				45 * time.Second,
				host.output,
			)
			result := value_json(strings.trim_space(output))
			require(
				integer(get(result, "authenticated")) == i64(count) &&
				integer(get(result, "completed")) == i64(count) &&
				boolean(get(result, "issuer_root_only")),
				"independent client authentication",
			); j.destroy_value(result)
			sessions := array()

			for _ in 0 ..< count {
				line := child_line(host)
				append(&sessions, value_json(line))
				delete(line)
			}

			line := child_line(host)
			memory := value_json(line)
			delete(line)
			child_finish(host)

			for session in sessions {
				require(
					integer(get(session, "writes")) == 1 &&
					integer(get(session, "reads")) > 0 &&
					integer(get(session, "tls_final")) == 0,
					"server lifecycle",
				)
			}

			record_tls(&cells, "server", count, sessions, memory, "normal", repetition)
			report["cells"] = cells
			delete(ready)
			delete(output)
			iteration += 1
		}
	}

	verify_manifest(inputs)
	put(&report, "passed", B(true))
	emit("", report)
}

DNS_Peer :: struct {
	socket:                  net.UDP_Socket,
	endpoint:                net.Endpoint,
	worker:                  ^thread.Thread,
	stop:                    bool,
	delay:                   int,
	failure, drop, multiple: bool,
	messages:                j.Array,
	error:                   string,
}
Proxy :: struct {
	socket:                 net.TCP_Socket,
	endpoint, target:       net.Endpoint,
	worker:                 ^thread.Thread,
	stop:                   bool,
	accepted, client_bytes: int,
	error:                  string,
}
readable :: proc(socket: net.Socket, ms: i32 = 50) -> bool {
	fd := posix.pollfd {
		fd     = posix.FD(socket),
		events = {.IN},
	}

	return posix.poll(&fd, 1, ms) > 0
}
peer_delay :: proc(stop: ^bool, ms: int) -> bool {
	for _ in 0 ..< ms {
		if intrinsics.atomic_load(stop) {
			return false
		}; time.sleep(time.Millisecond)
	}

	return !intrinsics.atomic_load(stop)
}
// The longest a DNS peer serves: past the run timeout of a fixture, so that a
// slow fixture (a sanitizer build) still gets its answer. dns_stop ends it
// sooner, once the cell is over.
DNS_SERVE_MAX :: 60 * time.Second

dns_serve :: proc(p: ^DNS_Peer) {
	start := time.tick_now()

	for time.tick_since(start) < DNS_SERVE_MAX {
		if intrinsics.atomic_load(&p.stop) {
			return
		}

		if !readable(net.Socket(p.socket)) {
			continue
		}

		bytes: [4096]u8
		n, client, error := net.recv_udp(p.socket, bytes[:])

		if error != nil {
			p.error = "DNS read failed"
			return
		}

		query := bytes[:n]

		if n < 17 || string(query[2:12]) != "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" {
			p.error = "DNS query header"
			return
		}

		at := 12
		labels := make([dynamic]u8)

		for at < n && query[at] != 0 {
			size := int(query[at])

			if size < 1 || size > 63 || at + size + 1 >= n {
				p.error = "DNS label bounds"
				delete(labels)
				return
			}

			if len(labels) > 0 {
				append(&labels, '.')
			}; append(&labels, ..query[at + 1:at + 1 + size]); at += size + 1
		}

		if string(labels[:]) != "localhost" || at + 5 != n {
			p.error = "DNS exact question"
			delete(labels)
			return
		}; delete(labels); at += 1
		qtype := int(query[at]) * 256 + int(query[at + 1])
		qclass := int(query[at + 2]) * 256 + int(query[at + 3])

		if qclass != 1 || (qtype != 1 && !(p.multiple && qtype == 28)) {
			p.error = "DNS type/class"
			return
		}

		row := object()
		put(&row, "question", S("localhost"))
		put(&row, "id", S(fmt.tprintf("%02x%02x", query[0], query[1])))
		addresses := array()

		if !p.failure {
			append(&addresses, S("::1" if qtype == 28 else "127.0.0.1"))
		}; put(&row, "addresses", addresses); append(&p.messages, row)
		if p.drop {
			continue
		}; if !peer_delay(&p.stop, p.delay) {
			return
		}

		response := make([dynamic]u8)
		append(
			&response,
			query[0],
			query[1],
			0x81,
			u8(0x83 if p.failure else 0x80),
			0,
			1,
			0,
			u8(0 if p.failure else 1),
			0,
			0,
			0,
			0,
		); append(&response, ..query[12:])

		if !p.failure {
			length := 4

			if qtype == 28 {
				length = 16
			}

			append(&response, 0xc0, 0x0c, u8(qtype >> 8), u8(qtype), 0, 1, 0, 0, 0, 0, 0, u8(length))

			if length == 4 {
				append(&response, 127, 0, 0, 1)
			} else {
				for index in 0 ..< 16 {
					append(&response, u8(1 if index == 15 else 0))
				}
			}
		}

		sent, se := net.send_udp(p.socket, response[:], client)

		if se != nil || sent != len(response) {
			p.error = "DNS response failed"
		}; delete(response); if p.error != "" {
			return
		}
	}
}
dns_start :: proc(delay: int, failure, drop, multiple: bool) -> ^DNS_Peer {
	p := new(DNS_Peer)
	p^ = {
		delay    = delay,
		failure  = failure,
		drop     = drop,
		multiple = multiple,
		messages = array(),
	}

	error: net.Network_Error
	p.socket, error = net.make_bound_udp_socket(net.IP4_Loopback, 0)
	require(error == nil, "owned DNS bind")
	endpoint, ee := net.bound_endpoint(p.socket)
	require(ee == nil, "DNS endpoint")
	p.endpoint = endpoint
	p.worker = thread.create_and_start_with_poly_data(p, dns_serve)
	require(p.worker != nil, "DNS worker")

	return p
}
dns_stop :: proc(p: ^DNS_Peer) {
	intrinsics.atomic_store(&p.stop, true)
	thread.join(p.worker)
	thread.destroy(p.worker)
	net.close(p.socket)
	require(p.error == "", p.error)
}
proxy_serve :: proc(p: ^Proxy) {
	for !intrinsics.atomic_load(&p.stop) {
		if !readable(net.Socket(p.socket)) {
			continue
		}

		client, _, ce := net.accept_tcp(p.socket)

		if ce != nil {
			p.error = "proxy accept"
			return
		}; defer net.close(client); p.accepted += 1
		upstream, ue := net.dial_tcp_until(p.target, {_nsec = time.now()._nsec + 2 * i64(time.Second)}); if ue != nil {
			p.error = "proxy upstream"
			return
		}; defer net.close(upstream)
		sockets := [2]net.TCP_Socket{client, upstream}

		for !intrinsics.atomic_load(&p.stop) {
			fds := [2]posix.pollfd{{fd = posix.FD(client), events = {.IN}}, {fd = posix.FD(upstream), events = {.IN}}}
			count := posix.poll(&fds[0], 2, 50)

			if count <= 0 {
				continue
			}

			for fd, index in fds {
				if fd.revents == {} {
					continue
				}

				bytes: [65536]u8
				n, error := net.recv_tcp(sockets[index], bytes[:])

				if error != nil || n == 0 {
					return
				}

				if index == 0 {
					p.client_bytes += n
				}

				if !wire_write(sockets[1 - index], bytes[:n], now_ns() + 2 * i64(time.Second)) {
					return
				}
			}
		}

		return
	}
}
proxy_start :: proc(target: net.Endpoint) -> ^Proxy {
	p := new(Proxy)
	p.target = target
	listener, error := net.listen_tcp({net.IP4_Loopback, 0}, 4)
	require(error == nil, "owned proxy listen")
	p.socket = listener
	endpoint, ee := net.bound_endpoint(listener)
	require(ee == nil, "proxy endpoint")
	p.endpoint = endpoint
	// Verify the IPv6 candidate really refuses before multi-address fallback.
	six, se := net.listen_tcp({net.IP6_Loopback, endpoint.port}, 1)
	require(se == nil, "reserve IPv6 refusal")
	net.close(six)
	probe, pe := net.dial_tcp_until(
		{net.IP6_Loopback, endpoint.port},
		{_nsec = time.now()._nsec + 500 * i64(time.Millisecond)},
	)

	if pe == nil {
		net.close(probe)
	}; require(pe != nil, "IPv6 candidate did not refuse")
	p.worker = thread.create_and_start_with_poly_data(p, proxy_serve)
	require(p.worker != nil, "proxy worker")

	return p
}
proxy_stop :: proc(p: ^Proxy) {
	intrinsics.atomic_store(&p.stop, true)
	thread.join(p.worker)
	thread.destroy(p.worker)
	net.close(p.socket)
	require(p.error == "", p.error)
}
// How long after the original budget a timed-out request may end: a deadline
// rebased at the TLS step ends later by the time spent before it.
OUTBOUND_LATE_MAX :: 100 * i64(time.Millisecond)

// The timing oracle of a TLS timeout: the request ends at the original budget,
// not at one restarted for the TLS step. `deadline` false leaves it out, for
// the rebased control, which must fail it and nothing else.
outbound_valid :: proc(r: j.Value, expectation: string, p: ^Proxy, d: ^DNS_Peer, deadline := true) -> bool {
	if integer(get(r, "memory_final")) != 0 ||
	   integer(get(r, "fds_before")) != integer(get(r, "fds_after")) ||
	   integer(get(r, "fds_runtime_before")) != integer(get(r, "fds_runtime_after")) ||
	   integer(get(r, "heartbeats")) < 1 ||
	   len(d.messages) < 1 ||
	   len(d.messages) > 4 {
		return false
	}

	mode := text(get(r, "mode"))

	if mode == "multiple" {
		if integer(get(r, "connect_yields")) != 1 || len(d.messages) != 2 {
			return false
		}

		for expected, index in ([]string{"::1", "127.0.0.1"}) {
			v, ok := get(d.messages[index], "addresses").(j.Array)

			if !ok || len(v) != 1 || text(v[0]) != expected {
				return false
			}
		}
	}

	if expectation == "success" {
		if !boolean(get(r, "authenticated")) ||
		   integer(get(r, "writes")) != 1 ||
		   integer(get(r, "closes")) != 1 ||
		   integer(get(r, "hs_calls")) != 1 ||
		   integer(get(r, "auth_at")) > integer(get(r, "budget_at")) {
			return false
		}

		if integer(get(r, "dns_heartbeat_at")) <= 0 ||
		   integer(get(r, "dns_heartbeat_at")) > integer(get(r, "dns_at")) ||
		   integer(get(r, "tls_heartbeat_at")) <= 0 ||
		   integer(get(r, "tls_heartbeat_at")) > integer(get(r, "auth_at")) {
			return false
		}
	} else {
		if boolean(get(r, "authenticated")) || integer(get(r, "writes")) != 0 {
			return false
		}

		switch expectation {
		case "dns-timeout":
			if text(get(r, "dns")) != "Timeout" {
				return false
			}
		case "dns-failure":
			if text(get(r, "dns")) != "Name_Error" {
				return false
			}
		case "refused":
			if text(get(r, "connect")) != "Network_Error" {
				return false
			}
		case "gap":
			if text(get(r, "connect" if mode == "dns-gap" else "handoff")) != "Timeout" ||
			   integer(get(r, "hs_calls")) != 0 {
				return false
			}
		case "tls-timeout":
			if text(get(r, "handshake")) != "Timeout" ||
			   text(get(r, "request")) != "Timeout" ||
			   integer(get(r, "closes")) != 1 ||
			   integer(get(r, "hs_calls")) != 1 {
				return false
			}

			start := integer(get(r, "budget_at")) - integer(get(r, "duration_ns"))
			remaining := integer(get(r, "budget_at")) - integer(get(r, "tls_at"))
			late := integer(get(r, "end_at")) - integer(get(r, "budget_at"))

			if deadline &&
			   (late < 0 ||
					   late >= OUTBOUND_LATE_MAX ||
					   integer(get(r, "dns_at")) - start < 120000000 ||
					   remaining <= 0 ||
					   remaining >= 300000000) {
				return false
			}
		case "cancel":
			if text(get(r, "request")) != "Cancelled" {
				return false
			}
		case "auth":
			if integer(get(r, "hs_calls")) != 1 ||
			   integer(get(r, "closes")) != 1 ||
			   text(get(r, "tls")) != "Bad_Certificate" {
				return false
			}
		}
	}

	if p != nil {
		before :=
			expectation == "dns-timeout" || expectation == "dns-failure" || mode == "dns-gap" || mode == "cancel-dns"

		if before {
			if p.accepted != 0 || p.client_bytes != 0 {
				return false
			}
		} else if mode == "tls-gap" {
			if p.accepted != 1 || p.client_bytes != 0 {
				return false
			}
		} else if p.accepted != 1 || p.client_bytes <= 0 {
			return false
		}
	}

	return true
}
Outbound_Case :: struct {
	mode, expectation: string,
	dns, tls, budget:  int,
}
outbound_main :: proc() {
	reference := option("--reference-server")
	require(reference != "", "--reference-server required: independently supplied TLS peer CLI")
	path := option("--report")
	require(path != "", "--report required")
	report := object()
	watch_report(cast(rawptr)&report, path)
	defer j.destroy_value(report)
	defer save(path, report); put(&report, "passed", B(false))
	put(
		&report,
		"scope",
		S("Owned native DNS/TCP peers and independent external TLS reference; original monotonic budget"),
	); put(&report, "compiler", witness(compiler())); put(&report, "reference", witness(reference))
	work := workspace()
	defer delete(work)
	defer os.remove_all(work)
	inputs := gate_inputs(&report, work)
	fixture, control := join(work, "fixture"), join(work, "rebased-control")
	build_fixture(join(ROOT, "tests/interop/connection/outbound"), fixture, work, "build-fixture")
	build_fixture(
		join(ROOT, "tests/interop/connection/outbound"),
		control,
		work,
		"build-control",
		{"-define:REBASE_TLS_FOR_TEST_ONLY=true"},
	)
	cases := []Outbound_Case {
		{"success", "success", 20, 0, 1000},
		{"multiple", "success", 20, 0, 1000},
		{"dns-timeout", "dns-timeout", 0, 0, 80},
		{"dns-failure", "dns-failure", 0, 0, 1000},
		{"refused", "refused", 0, 0, 1000},
		{"dns-gap", "gap", 0, 0, 80},
		{"tls-gap", "gap", 0, 0, 80},
		{"tls-timeout", "tls-timeout", 150, 300, 400},
		{"wrong-host", "auth", 20, 0, 1000},
		{"cancel-dns", "cancel", 0, 0, 1000},
		{"cancel-tls", "cancel", 20, 300, 1000},
		// The TLS peer outlasts both the original budget and one restarted
		// after the 250 ms DNS step, so the rebased control times out too,
		// 250 ms late: only the timing oracle tells it apart.
		{"tls-timeout", "control", 250, 1500, 400},
	}

	cells := array()
	put(&report, "cells", cells)

	for cell, index in cases {
		peer := child_start(
			{
				reference,
				"-dir",
				join(ROOT, "tests/testdata/credentials"),
				"-delay-ms",
				fmt.tprintf("%d", cell.tls),
			},
			work,
			fmt.tprintf("peer-%d", index),
		); endpoint := child_line(peer)
		require(strings.has_prefix(endpoint, "127.0.0.1:"), "TLS peer interface")
		target_port, valid := strconv.parse_int(endpoint[10:])
		require(valid, "TLS peer port")
		proxy := proxy_start({net.IP4_Loopback, target_port})
		dns := dns_start(
			cell.dns,
			cell.mode == "dns-failure",
			cell.mode == "dns-timeout" || cell.mode == "cancel-dns",
			cell.mode == "multiple",
		)
		port := proxy.endpoint.port

		if cell.mode == "refused" {
			s, se := net.listen_tcp({net.IP4_Loopback, 0}, 1)
			require(se == nil, "refusal reservation")
			ep, ee := net.bound_endpoint(s)
			require(ee == nil, "refusal endpoint")
			port = ep.port
			net.close(s)
			probe, pe := net.dial_tcp_until(ep, {_nsec = time.now()._nsec + 500 * i64(time.Millisecond)})

			if pe == nil {
				net.close(probe)
			}; require(pe != nil, "candidate did not refuse")
		}

		output := run(
			{
				control if cell.expectation == "control" else fixture,
				fmt.tprintf("127.0.0.1:%d", dns.endpoint.port),
				fmt.tprintf("%d", port),
				cell.mode,
				fmt.tprintf("%d", cell.budget),
			},
			work,
			fmt.tprintf("fixture-%d", index),
			20 * time.Second,
		)
		result := value_json(strings.trim_space(output))
		time.sleep(50 * time.Millisecond)
		proxy_stop(proxy)
		dns_stop(dns)
		child_stop(peer)

		if cell.expectation == "control" {
			// The control restarted its budget at the TLS step: it ran a whole
			// budget from there, past the original one.
			require(
				boolean(get(result, "rebased_control")) &&
				integer(get(result, "end_at")) - integer(get(result, "tls_at")) >= integer(get(result, "duration_ns")) * 9 / 10,
				"rebased positive control",
			)
			// It looks like a timeout in every other respect, so the oracle
			// rejects it on the time alone.
			require(
				outbound_valid(result, "tls-timeout", proxy, dns, deadline = false),
				"rebased control differs from a timeout beyond its timing",
			)
			require(!outbound_valid(result, "tls-timeout", proxy, dns), "timeout oracle accepted rebased control")
			put(&report, "rebased_control_caught", B(true))
		} else {
			require(
				outbound_valid(result, cell.expectation, nil if cell.mode == "refused" else proxy, dns),
				fmt.tprintf("outbound invariant: %s", cell.mode),
			)
		}

		row := object()
		put(&row, "mode", S(cell.mode))
		put(&row, "expectation", S(cell.expectation))
		put(&row, "result", result)
		put(&row, "dns", dns.messages)
		put(&row, "tcp_accepts", I(i64(proxy.accepted)))
		put(&row, "client_bytes", I(i64(proxy.client_bytes)))
		put(&row, "passed", B(true))
		append(&cells, row)
		report["cells"] = cells
		fmt.printf("%s PASS\n", cell.mode)
		free(proxy)
		free(dns)
		delete(endpoint)
		delete(output)
	}

	verify_manifest(inputs)
	put(&report, "passed", B(true))
	emit("", report)
}
