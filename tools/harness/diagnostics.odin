package main

import metrics "../../tests/load/load107/metrics"
import j "core:encoding/json"
import "core:fmt"
import "core:net"
import "core:os"
import "core:path/filepath"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:thread"
import "core:time"

Echo_Check :: struct {
	endpoint: net.Endpoint,
	index:    int,
	valid:    bool,
}
echo_check :: proc(c: ^Echo_Check) {
	socket, error := net.dial_tcp_until(c.endpoint, {_nsec = time.now()._nsec + 5 * i64(time.Second)})

	if error != nil {
		return
	}; defer net.close(socket)
	payload := make([]u8, 12000 + c.index)
	defer delete(payload)
	received := make([]u8, len(payload))
	defer delete(received)

	for &byte, index in payload {
		byte = u8((c.index + index) & 255)
	}

	until := now_ns() + 5 * i64(time.Second)

	if !wire_write(socket, payload[:3], until) || !wire_write(socket, payload[3:], until) {
		return
	}

	count, valid := wire_read(socket, received, until)
	c.valid = valid && count == len(payload) && slice.equal(payload, received)
}
// copy_runtime copies the whole library tree (src/): the root composes the
// capsules (tls, quic and the rest), and those import each other as
// shared:async/<capsule>, so a vendored copy is all of src/ under a shared
// collection named async. Unit tests stay behind; data files a capsule loads
// with #load come along.
copy_runtime :: proc(source, destination: string) {
	require(os.make_directory_all(destination) == nil, "cannot make runtime copy")
	files, error := os.read_directory_by_path(source, -1, context.allocator)
	require(error == nil, "cannot inspect runtime source")
	defer os.file_info_slice_delete(files, context.allocator)

	for file in files {
		#partial switch file.type {
		case .Directory:
			copy_runtime(file.fullpath, join(destination, file.name))
		case .Regular:
			if !strings.has_suffix(file.name, "_test.odin") {
				require(os.copy_file(join(destination, file.name), file.fullpath) == nil, "runtime copy failed")
			}
		}
	}
}
// compiler returns the absolute path of the selected compiler: reports hash
// it, and children run it from other working directories.
compiler_path: string
compiler :: proc() -> string {
	if compiler_path != "" {
		return compiler_path
	}

	value := option("--odin")

	if value == "" {
		value = os.get_env("ODIN", context.temp_allocator)
	}

	if value == "" {
		value = "odin"
	}

	if !strings.contains(value, "/") {
		search := os.get_env("PATH", context.temp_allocator)

		for directory in strings.split_iterator(&search, ":") {
			candidate := join(directory if directory != "" else ".", value)

			if os.is_file(candidate) {
				value = candidate
				break
			}
		}
	}

	absolute, error := os.get_absolute_path(value, context.allocator)
	compiler_path = absolute if error == nil else strings.clone(value)

	return compiler_path
}
// library_source reports whether path is a library source folder: the src/
// directory of a checkout, which a load benchmark copies as shared:async.
library_source :: proc(path: string) -> bool {
	return os.exists(join(path, "async.odin")) && os.is_dir(join(path, "runtime"))
}

require_library_source :: proc(option_name, path: string) {
	require(
		library_source(path),
		fmt.tprintf("%s %s is not a library source folder: give the src/ directory of a checkout", option_name, path),
	)
}

workspace :: proc() -> string {
	path, error := os.make_directory_temp("", "async-native-tools-", context.allocator)
	require(error == nil, "temporary directory failed")

	return path
}
ready_port :: proc(c: ^Child, prefix: string) -> int {
	line := child_line(c)
	defer delete(line)
	require(strings.has_prefix(line, prefix), "invalid owned readiness line")
	value, valid := strconv.parse_int(strings.trim_space(line[len(prefix):]))
	require(valid && value > 0 && value <= 65535, "invalid loopback port")

	return value
}
vendor_main :: proc() {
	work := workspace()
	defer delete(work)
	defer os.remove_all(work)
	dependency := join(work, "deps/async")
	copy_runtime(SOURCE, dependency)
	example := join(dependency, "examples/echo")
	require(os.make_directory_all(example) == nil, "example directory")
	require(os.copy_file(join(example, "main.odin"), join(ROOT, "examples/echo/main.odin")) == nil, "example source")
	require(
		os.copy_file(join(work, "main.odin"), join(ROOT, "tests/e2e/programs/vendor_project/main.odin")) == nil,
		"CPU fixture source",
	)
	cpu := join(work, "jobs")
	echo := join(work, "echo")
	run(
		{
			compiler(),
			"build",
			work,
			"-thread-count:1",
			fmt.tprintf("-collection:shared=%s", join(work, "deps")),
			fmt.tprintf("-out:%s", cpu),
		},
		work,
		"build-cpu",
	)
	run({cpu}, work, "cpu")
	run(
		{
			compiler(),
			"build",
			example,
			"-o:speed",
			"-thread-count:1",
			fmt.tprintf("-collection:shared=%s", join(work, "deps")),
			fmt.tprintf("-out:%s", echo),
		},
		work,
		"build-echo",
	)
	c := child_start({echo}, work, "echo")
	defer child_stop(c)
	port := ready_port(c, "ready ")
	checks: [32]Echo_Check
	threads: [8]^thread.Thread

	for batch in 0 ..< 4 {
		for index in 0 ..< 8 {
			at := batch * 8 + index
			checks[at] = {{net.IP4_Loopback, port}, at, false}
			threads[index] = thread.create_and_start_with_poly_data(&checks[at], echo_check)
			require(threads[index] != nil, "echo checker thread")
		}

		for index in 0 ..< 8 {
			thread.join(threads[index])
			thread.destroy(threads[index])
			require(checks[batch * 8 + index].valid, "fragmented echo corruption")
		}
	}

	held, error := net.dial_tcp_until({net.IP4_Loopback, port}, {_nsec = time.now()._nsec + 5 * i64(time.Second)})
	require(error == nil, "held client setup"); defer net.close(held)
	require(socket_deadline(held, now_ns() + 5 * i64(time.Second)), "held client deadline")
	// One echoed byte proves the server accepted the connection: a connection
	// still in the listener's backlog is reset when the listener closes, which
	// says nothing about how the shutdown treats an accepted one.
	probe: [1]u8 = {'x'}
	require(wire_write(held, probe[:], now_ns() + 5 * i64(time.Second)), "held client write")
	echoed, echo_error := net.recv_tcp(held, probe[:])
	require(echoed == 1 && echo_error == nil, "held client echo")
	child_send(c, "")
	// Read while the server shuts down, before waiting for it to exit: once
	// it has exited the OS has closed every socket it had, so a close seen
	// then says nothing about the shutdown. A timeout is not a close.
	byte: [1]u8
	count, recv_error := net.recv_tcp(held, byte[:])
	require(count == 0 && recv_error == nil, "shutdown left suspended connection alive")
	child_finish(c)
	result := object()
	defer j.destroy_value(result)
	put(&result, "valid", B(true))
	put(&result, "clients", I(32))
	put(&result, "fragmented_bytes_min", I(12000))
	put(&result, "shutdown_closed_suspended_client", B(true))
	emit("", result)
}
connect_lifecycle_main :: proc() {
	work := workspace()
	defer delete(work)
	defer os.remove_all(work)
	binary := join(work, "fixture")
	// The program imports shared:async, and src imports its capsules as
	// shared:async/<capsule>: a collection whose async is this checkout's src/
	// gives both one copy of the library.
	collection := join(work, "shared")
	require(os.make_directory_all(collection) == nil, "shared collection folder")
	require(os.symlink(SOURCE, join(collection, LIBRARY)) == nil, "library staging failed")
	run(
		{
			compiler(),
			"build",
			join(ROOT, "tests/e2e/programs/connect_lifecycle"),
			fmt.tprintf("-collection:shared=%s", collection),
			"-sanitize:address",
			"-thread-count:1",
			"-warnings-as-errors",
			fmt.tprintf("-out:%s", binary),
		},
		work,
		"build",
	)

	for mode in ([]string {
			"success",
			"refusal",
			"elapsed",
			"cancel",
		}) {run({binary, mode}, work, mode, 10 * time.Second)}
	listener, error := net.listen_tcp({net.IP4_Loopback, 0}, 1)
	require(error == nil, "owned backlog listen")
	defer net.close(listener)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	require(endpoint_error == nil, "owned backlog endpoint")
	sockets: [dynamic]net.TCP_Socket
	defer delete(sockets)

	defer for socket in sockets {
		net.close(socket)
	}

	saturated := false

	for _ in 0 ..< 256 {
		socket, dial_error := net.dial_tcp_until(endpoint, {_nsec = time.now()._nsec + 20 * i64(time.Millisecond)})

		if dial_error != nil {
			saturated = true
			break
		}; append(&sockets, socket)
	}

	if saturated {
		run({binary, "backlog", fmt.tprintf("%d", endpoint.port)}, work, "backlog", 10 * time.Second)
	}

	result := object()
	defer j.destroy_value(result)
	put(&result, "passed", B(true))
	put(&result, "backlog_saturated", B(saturated))
	put(&result, "backlog_verdict", S("observed" if saturated else "not executed: listen queue did not saturate"))
	emit("", result)
}
profile_main :: proc() {
	raw := option("--stdout")
	report := option("--report")
	require(raw != "" && report != "", "profile-report requires --stdout and --report")
	bytes, error := os.read_entire_file(raw, context.allocator)
	require(error == nil, "profile stdout missing")
	defer delete(bytes)
	lines := strings.split(string(bytes), "\n")
	defer delete(lines)
	rows, churn := array(), array()

	for line in lines {
		if !strings.has_prefix(line, "TIMER ") && !strings.has_prefix(line, "CHURN ") {
			continue
		}

		words := strings.split(line, " ")
		item := object()

		for word, index in words {
			if index == 0 {
				continue
			}; fields := strings.split_n(word, "=", 2); if len(fields) == 2 {
				n, valid := strconv.parse_i64(fields[1])
				require(valid, "profile field not integer")
				put(&item, fields[0], I(n))
			}; delete(fields)
		}

		delete(words)

		if strings.has_prefix(line, "TIMER ") {
			append(&rows, item)
		} else {
			append(&churn, item)
		}
	}

	require(len(rows) == 36 && len(churn) == 3, "profile fixture row count changed")
	medians := array()
	seen := make(map[[2]i64]bool)
	defer delete(seen)

	for value in rows {
		pair := [2]i64{integer(get(value, "capacity")), integer(get(value, "active"))}

		if seen[pair] {
			continue
		}; seen[pair] = true
		cell := object()
		put(&cell, "capacity", I(pair[0]))
		put(&cell, "active", I(pair[1]))

		for metric in ([]string{"p50_ns", "p95_ns", "p99_ns", "mean_ns"}) {
			values: [dynamic]i64

			for row in rows {
				if integer(get(row, "capacity")) == pair[0] && integer(get(row, "active")) == pair[1] {
					append(&values, integer(get(row, metric)))
				}
			}

			require(len(values) == 3, "profile repetition count")
			slice.sort(values[:])
			put(&cell, metric, I(values[1]))
			delete(values)
		}

		append(&medians, cell)
	}

	out := object()
	defer j.destroy_value(out)
	put(&out, "rows", rows)
	put(&out, "medians", medians)
	put(&out, "arm_clear_churn", churn)
	put(&out, "compiler", witness(compiler()))
	put(&out, "source", S(option("--package-root", SOURCE)))
	put(
		&out,
		"caveats",
		S(
			"Synthetic owned reactor waits and timer churn; no HTTP latency, server throughput or production-memory claim.",
		),
	); save(report, out); emit("", out)
}

Deadline_Peer :: struct {
	socket:              net.TCP_Socket,
	started:             i64,
	received, completed: int,
	response:            [4]u8,
}
deadline_state :: proc(host: ^Child, command: u8 = 'p') -> j.Object {
	written, error := os.write(host.input, []u8{command})
	require(error == nil && written == 1, "deadline controller command")
	line := child_line(host)
	defer delete(line)
	words := strings.split(line, " ")
	defer delete(words); require(len(words) == 4 && words[0] == "state", "deadline state framing")
	out := object()

	for key, index in ([]string{"task_capacity", "io_capacity", "live"}) {
		value, valid := strconv.parse_i64(words[index + 1])
		require(valid && value >= 0, "deadline state field")
		put(&out, key, I(value))
	}; return out
}
deadline_wait :: proc(host: ^Child, count: int) -> j.Object {
	until := now_ns() + 10 * i64(time.Second)

	for {
		state := deadline_state(host)

		if integer(get(state, "live")) == i64(count) {
			return state
		}; j.destroy_value(state); require(now_ns() < until, "deadline live count did not settle")
		time.sleep(10 * time.Millisecond)
	}
}
deadline_ping :: proc(p: ^Deadline_Peer) {
	p.started = now_ns()
	p.received = 0
	require(
		wire_write(p.socket, transmute([]u8)string("ping"), p.started + 30 * i64(time.Second)),
		"deadline ping write",
	)
}
deadline_rounds :: proc(peers: []Deadline_Peer, iterations: int) -> j.Object {
	require(len(peers) > 0 && iterations > 0, "empty round trips")
	samples := make([dynamic]i64, 0, len(peers) * iterations)
	defer delete(samples)
	fds := make([]posix.pollfd, len(peers))
	defer delete(fds)
	began := now_ns()
	until := began + 30 * i64(time.Second)

	for &peer, index in peers {
		peer.completed = 0
		deadline_ping(&peer)
		fds[index] = {
			fd     = posix.FD(peer.socket),
			events = {.IN},
		}
	}

	outstanding := len(peers)

	for outstanding > 0 {
		require(now_ns() < until, "deadline round trip timeout")
		count := posix.poll(raw_data(fds), posix.nfds_t(len(fds)), 100)

		if count < 0 && posix.errno() == .EINTR {
			continue
		}; require(count >= 0, "deadline poll")
		for &peer, index in peers {
			if peer.completed >= iterations || fds[index].revents == {} {
				continue
			}

			n, error := net.recv_tcp(peer.socket, peer.response[peer.received:])
			require(error == nil && n > 0, "deadline peer closed")
			peer.received += n

			if peer.received < 4 {
				continue
			}; require(string(peer.response[:]) == "pong", "deadline payload corruption")
			append(&samples, now_ns() - peer.started)
			peer.completed += 1

			if peer.completed == iterations {
				outstanding -= 1
				fds[index].fd = -1
			} else {
				deadline_ping(&peer)
			}
		}
	}

	elapsed := now_ns() - began
	out := object()
	put(&out, "requests", I(i64(len(samples))))
	put(&out, "elapsed_ns", I(elapsed))
	put(&out, "requests_per_second", N(f64(len(samples)) * 1e9 / f64(elapsed)))

	for percentile in ([]int {
			50,
			95,
			99,
		}) {put(&out, fmt.tprintf("p%d_ns", percentile), I(nearest_rank(samples[:], percentile)))}
	return out
}
deadline_close :: proc(p: ^Deadline_Peer) {
	require(
		wire_write(p.socket, transmute([]u8)string("quit"), now_ns() + 10 * i64(time.Second)),
		"deadline drain write",
	)
	socket_deadline(p.socket, now_ns() + 10 * i64(time.Second))
	byte: [1]u8
	n, error := net.recv_tcp(p.socket, byte[:])
	// A receive timeout also returns no bytes: only an orderly end is a close.
	require(n == 0 && error == nil, "server not active closer")
	net.close(p.socket)
}
deadline_cycle :: proc(binary, mode, work, path: string, repetition: int, loads: []int, report: ^j.Object) {
	host := child_start({binary}, work, fmt.tprintf("%s-%d", mode, repetition))
	defer child_stop(host); port := ready_port(host, "ready ")
	peers := make([dynamic]Deadline_Peer)
	defer delete(peers)

	defer for peer in peers {
		net.close(peer.socket)
	}

	first, error := net.dial_tcp_until({net.IP4_Loopback, port}, {_nsec = time.now()._nsec + 5 * i64(time.Second)})
	require(error == nil, "initial deadline peer")
	append(&peers, Deadline_Peer{socket = first})
	state := deadline_wait(host, 1)
	j.destroy_value(state)
	phases := len(loads) + 2

	for phase in 0 ..< phases {
		if phase == 1 {
			grown := deadline_state(host, 'g')
			require(
				integer(get(grown, "io_capacity")) == 65537 && integer(get(grown, "task_capacity")) == 65540,
				"deadline reserve mismatch",
			); j.destroy_value(grown)
		}

		if phase > 0 && phase <= len(loads) {
			target := loads[phase - 1]

			for len(peers) < target {
				batch := min(64, target - len(peers))

				for _ in 0 ..< batch {
					socket, se := net.dial_tcp_until(
						{net.IP4_Loopback, port},
						{_nsec = time.now()._nsec + 5 * i64(time.Second)},
					); require(se == nil, "deadline peer ramp")
					append(&peers, Deadline_Peer{socket = socket})
				}

				settled := deadline_wait(host, len(peers))
				j.destroy_value(settled)
			}
		}

		if phase == phases - 1 {
			for &peer in peers[1:] {deadline_close(&peer)}; resize(&peers, 1)
		}

		warm := deadline_rounds(peers[:], 1)
		j.destroy_value(warm)
		measured := deadline_rounds(peers[:], max(8, (2048 + len(peers) - 1) / len(peers)))
		current := deadline_wait(host, len(peers))
		for key, value in current {put(&measured, key, value)}; j.destroy_value(current)
		sample, sample_error := metrics.Read_Sample(host.process.pid)
		require(sample_error == "", sample_error)
		put(&measured, "mode", S(mode))
		put(&measured, "repetition", I(i64(repetition)))
		put(&measured, "connections", I(i64(len(peers))))
		put(&measured, "server_rss_bytes", I(i64(sample.rss_bytes)))
		put(
			&measured,
			"phase",
			S("before_growth" if phase == 0 else "after_load_drain" if phase == phases - 1 else "after_growth"),
		)
		rows := report^["rows"].(j.Array)
		append(&rows, measured)
		report^["rows"] = rows
		save(path, report^)
	}

	deadline_close(&peers[0])
	resize(&peers, 0)
	drained := deadline_wait(host, 0)
	require(integer(get(drained, "io_capacity")) == 65537, "highwater capacity lost")
	j.destroy_value(drained)
	written, we := os.write(host.input, []u8{'s'})
	require(we == nil && written == 1, "deadline stop")
	line := child_line(host)
	require(line == "stopped", "deadline shutdown marker")
	delete(line)
	child_finish(host)
}
deadline_main :: proc() {
	baseline, candidate, path := option("--baseline"), option("--candidate", SOURCE), option("--report")
	require(baseline != "" && path != "", "--baseline and --report required")
	require_library_source("--baseline", baseline)
	require_library_source("--candidate", candidate)
	repetitions := int(number("--repetitions", 3))
	require(repetitions >= 3 && repetitions <= 100, "at least 3 bounded repetitions required")
	words := argument_values("--loads", {"1", "16", "128", "1024", "4096"})
	defer delete(words)
	loads := make([]int, len(words))
	defer delete(loads)

	for word, index in words {
		n, valid := strconv.parse_int(word)
		require(
			valid && n >= 1 && n <= 4096 && (index == 0 && n == 1 || index > 0 && n > loads[index - 1]),
			"sorted unique loads 1..4096 required",
		); loads[index] = n
	}

	limits: posix.rlimit
	require(posix.getrlimit(.NOFILE, &limits) == .OK, "descriptor limit probe")
	required := u64(loads[len(loads) - 1] + 128)

	if u64(limits.rlim_cur) < required {
		require(u64(limits.rlim_max) >= required, "descriptor limit too low")
		limits.rlim_cur = cast(posix.rlim_t)required
		require(posix.setrlimit(.NOFILE, &limits) == .OK, "descriptor limit raise")
	}

	error := os.make_directory_all(filepath.dir(path))
	require(error == nil || error == .Exist, "report folder")
	work := workspace()
	defer delete(work)
	defer os.remove_all(work)
	report := object()
	watch_report(cast(rawptr)&report, path)
	defer j.destroy_value(report)
	defer save(path, report); put(&report, "complete", B(false))
	put(&report, "compiler", witness(compiler()))
	put(&report, "workers", I(2))
	put(&report, "repetitions", I(i64(repetitions)))
	put(&report, "rows", array())
	put(
		&report,
		"caveats",
		S(
			"Four-byte TCP ping/pong; native poll client shares host; warm diagnostic, no HTTP or capacity SLO claim. RSS is current server RSS, not heap ownership or peak RSS.",
		),
	)
	binaries: [2]string

	for source, index in ([]string{baseline, candidate}) {
		name := "baseline" if index == 0 else "candidate"
		// Each copy is its own shared collection, so its capsules resolve to it.
		collection := join(work, name)
		copied := join(collection, "async")
		copy_runtime(source, copied)
		entry := join(copied, "tests/load/deadline_load")
		require(os.make_directory_all(entry) == nil, "deadline fixture folder")
		require(
			os.copy_file(join(entry, "main.odin"), join(ROOT, "tests/load/deadline_load/main.odin")) == nil,
			"deadline fixture copy",
		)
		binaries[index] = strings.clone(join(work, fmt.tprintf("%s.bin", name)))
		run(
			{
				compiler(),
				"build",
				entry,
				"-o:speed",
				"-thread-count:1",
				"-warnings-as-errors",
				fmt.tprintf("-collection:shared=%s", collection),
				fmt.tprintf("-out:%s", binaries[index]),
			},
			work,
			fmt.tprintf("build-%s", name),
		)
	}

	defer for binary in binaries {
		delete(binary)
	}

	for repetition in 0 ..< repetitions {
		for offset in 0 ..< 2 {
			index := (repetition + offset) % 2
			deadline_cycle(
				binaries[index],
				"baseline" if index == 0 else "candidate",
				work,
				path,
				repetition,
				loads,
				&report,
			)
		}
	}

	require(len(report["rows"].(j.Array)) == 2 * repetitions * (len(loads) + 2), "deadline row count")
	put(&report, "complete", B(true))
	fmt.printf("%d measured rows saved to %s\n", len(report["rows"].(j.Array)), path)
}

profile_run_main :: proc() {
	path := option("--report")
	require(path != "", "--report required")
	directory_error := os.make_directory_all(filepath.dir(path))
	require(directory_error == nil || directory_error == .Exist, "profile report folder")
	source := option("--package-root", SOURCE)
	work := workspace()
	defer delete(work)
	defer os.remove_all(work)
	copied := join(work, "async")
	copy_runtime(source, copied)
	require(
		os.copy_file(
			join(copied, "deadline_profile_test.odin"),
			join(ROOT, "tests/load/deadline_profile/fixture.odin.txt"),
		) ==
		nil,
		"profile fixture copy",
	)
	binary := join(work, "profile")
	run(
		{
			compiler(),
			"build",
			copied,
			"-thread-count:1",
			"-build-mode:test",
			"-o:speed",
			"-warnings-as-errors",
			"-define:ODIN_TEST_THREADS=1",
			"-define:ODIN_TEST_NAMES=async.deadline_growth_profile",
			fmt.tprintf("-collection:shared=%s", work),
			fmt.tprintf("-out:%s", binary),
		},
		work,
		"build-profile",
	)
	output: string

	when ODIN_OS == .Darwin {
		output = run({"/usr/bin/time", "-l", binary}, work, "profile", 180 * time.Second)
	} else {output = run({binary}, work, "profile", 180 * time.Second)}

	defer delete(output)
	stdout := fmt.tprintf("%s.stdout.log", path)
	stderr := fmt.tprintf("%s.stderr.log", path)
	require(os.write_entire_file(stdout, transmute([]u8)output) == nil, "profile stdout write")
	require(os.copy_file(stderr, join(work, "profile.stderr")) == nil, "profile stderr write")
	self, error := os.get_executable_path(context.allocator)
	require(error == nil, "self executable")
	defer delete(self)
	encoded := run(
		{self, "profile-report", "--odin", compiler(), "--report", path, "--package-root", source, "--stdout", stdout},
		work,
		"summarize-profile",
	)
	delete(encoded)
	fmt.printf("36 timer and 3 churn rows saved to %s\n", path)
}
