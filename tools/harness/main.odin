package main

import "core:crypto/sha2"
import "core:encoding/hex"
import j "core:encoding/json"
import "core:fmt"
import "core:math"
import "core:os"
import "core:path/filepath"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:time"

ROOT :: #directory + "/../.."
SOURCE :: ROOT + "/src"

failed_report: ^j.Object
failed_path: string
watch_report :: proc(report: rawptr, path: string) {
	failed_report = cast(^j.Object)report
	failed_path = path
}

option :: proc(name: string, fallback: string = "") -> string {
	for value, index in os.args {
		if value == name && index + 1 < len(os.args) {
			return os.args[index + 1]
		}
	}

	return fallback
}
flag :: proc(name: string) -> bool {
	for value in os.args {
		if value == name {
			return true
		}
	}; return false
}
number :: proc(name: string, fallback: i64) -> i64 {
	value := option(name)

	if value == "" {
		return fallback
	}

	parsed, valid := strconv.parse_i64(value)
	require(valid, fmt.tprintf("invalid integer: %s", name))

	return parsed
}
require :: proc(condition: bool, message: string) {
	if !condition {
		fmt.eprintln(message)

		if failed_report != nil {
			report := failed_report
			failed_report = nil
			put(report, "error", S(message))
			save(failed_path, report^)
		}

		quit(1)
	}
}
// The harness's clock for deadlines and durations: time the machine was
// awake. A suite's timeout bounds the time its tests ran, and nothing runs
// while the machine sleeps; on macOS time.tick_now (CLOCK_MONOTONIC_RAW) keeps
// counting through a sleep, so a suite that was running when the lid closed
// was killed as a timeout the moment the machine woke, with its slowest tests
// "left undone". CLOCK_UPTIME_RAW stops during a sleep. Linux's
// CLOCK_MONOTONIC_RAW, which time.tick_now reads there, already does.
when ODIN_OS == .Darwin {
	AWAKE_CLOCK :: posix.Clock(8) // CLOCK_UPTIME_RAW
}

now_ns :: proc() -> i64 {
	when ODIN_OS == .Darwin {
		t: posix.timespec
		posix.clock_gettime(AWAKE_CLOCK, &t)
		return i64(t.tv_sec) * 1e9 + i64(t.tv_nsec)
	} else {
		return time.tick_now()._nsec
	}
}
// Published report objects share a map value with their parent. Reserve their
// bounded field set before publishing so later updates cannot invalidate it.
OBJECT_FIELDS_MAX :: 64
object :: proc() -> j.Object {
	return make(j.Object, 2 * OBJECT_FIELDS_MAX)
}
array :: proc() -> j.Array {
	return make(j.Array)
}
I :: proc(v: i64) -> j.Value {
	return j.Integer(v)
}
S :: proc(v: string) -> j.Value {
	return j.String(strings.clone(v))
}
B :: proc(v: bool) -> j.Value {
	return j.Boolean(v)
}
N :: proc(v: f64) -> j.Value {
	return j.Float(v)
}
put :: proc(o: ^j.Object, key: string, value: j.Value) {
	if previous, present := o^[key]; present {
		j.destroy_value(previous)
		o^[key] = value
	} else {
		require(len(o^) < OBJECT_FIELDS_MAX, "tool report object field limit")
		o^[strings.clone(key)] = value
	}
}
get :: proc(v: j.Value, key: string) -> j.Value {
	o, valid := v.(j.Object)

	if valid {
		return o[key]
	}; return j.Null(nil)
}
text :: proc(v: j.Value) -> string {
	s, _ := v.(j.String)

	return string(s)
}
integer :: proc(v: j.Value) -> i64 {
	n, _ := v.(j.Integer)

	return i64(n)
}
boolean :: proc(v: j.Value) -> bool {
	b, _ := v.(j.Boolean)

	return bool(b)
}
valid_json :: proc(data: string) -> bool {
	if len(data) > 16 << 20 || !j.is_valid(transmute([]u8)data, .JSON, true) {
		return false
	}

	tokens := j.make_tokenizer(data, .JSON, true)
	depth := 0
	seen, complete := false, false
	previous: j.Token_Kind

	for {
		token, error := j.get_token(&tokens)

		if token.kind == .EOF {
			return (error == .None || error == .EOF) && seen && depth == 0
		}

		if error != .None || complete {
			return false
		}

		if previous == .Comma && (token.kind == .Close_Brace || token.kind == .Close_Bracket) {
			return false
		}

		seen = true
		#partial switch token.kind {
		case .Open_Brace, .Open_Bracket:
			depth += 1
		case .Close_Brace, .Close_Bracket:
			depth -= 1; if depth == 0 {
				complete = true
			}
		case .Integer:
			_, valid := strconv.parse_i64(token.text); if !valid {
				return false
			}; if depth == 0 {
				complete = true
			}
		case .Float:
			value, valid := strconv.parse_f64(token.text); if !valid || math.is_inf(value) || math.is_nan(value) {
				return false
			}; if depth == 0 {
				complete = true
			}
		case .NaN, .Infinity:
			return false
		case .String, .True, .False, .Null:
			if depth == 0 {
				complete = true
			}
		}

		if depth < 0 || depth > 32 {
			return false
		}

		previous = token.kind
	}
}
value_json :: proc(data: string) -> j.Value {
	require(valid_json(data), "invalid or oversized JSON")
	value, error := j.parse(data, .JSON, true)
	require(error == .None, "JSON parse failed")

	return value
}
json_bytes :: proc(value: j.Value) -> []u8 {
	bytes, error := j.marshal(value)
	require(error == nil, "JSON encode failed")

	return bytes
}
// emit writes one control line, to stdout unless a destination is given.
emit :: proc(prefix: string, value: j.Value, to: ^os.File = nil) {
	bytes := json_bytes(value)
	defer delete(bytes)
	destination := to if to != nil else os.stdout

	if prefix != "" {
		fmt.fprintf(destination, "%s ", prefix)
	}

	fmt.fprintln(destination, string(bytes))
}
save :: proc(path: string, value: j.Value) {
	bytes := json_bytes(value)
	defer delete(bytes)
	error := os.write_entire_file(path, bytes)
	require(error == nil, fmt.tprintf("report write failed: %s", path))
}
sha :: proc(path: string) -> string {
	bytes, error := os.read_entire_file(path, context.allocator)
	require(error == nil, fmt.tprintf("cannot hash file: %s", path))
	defer delete(bytes)
	state: sha2.Context_256
	sha2.init_256(&state)
	sha2.update(&state, bytes)
	digest: [32]u8
	sha2.final(&state, digest[:])
	encoded := hex.encode(digest[:])

	return string(encoded)
}
witness :: proc(path: string) -> j.Value {
	out := object()
	put(&out, "path", S(path))
	put(&out, "sha256", j.String(sha(path)))

	return out
}
join :: proc(a, b: string) -> string {
	value, error := filepath.join({a, b}, context.temp_allocator)
	require(error == nil, "path allocation failed")

	return value
}
read_line :: proc(file: ^os.File, limit := 1 << 20) -> (string, bool) {
	bytes: [dynamic]u8
	defer delete(bytes)

	for len(bytes) < limit {
		byte: [1]u8
		count, error := os.read(file, byte[:])

		if count == 0 || error != nil {
			return strings.clone(string(bytes[:])), len(bytes) > 0
		}

		if byte[0] == '\n' {
			return strings.clone(string(bytes[:])), true
		}

		append(&bytes, byte[0])
	}

	return "", false
}
main :: proc() {
	require(len(os.args) >= 2, "expected a tool command")

	if flag("--help") || flag("-h") || os.args[1] == "help" {
		fmt.println(
			"Native async tools: test, api-update, style, style-check, connect-compatibility, generator, vendor-project, connect-lifecycle, profile-run, profile-report, deadline-growth-load, h3-server-cost, interop-tls-flight, interop-tls-tcp, interop-tls-offer, interop-tls-signing, interop-tls-hello, interop-tls-mtls, interop-tls-resumption, interop-tls-alpn, interop-tls-verify, interop-quic-ecn, interop-quic-cross-path, interop-quic-zero-rtt, interop-h2spec, interop-h2specd, interop-autobahn, interop-autobahn-client, tls-gate, outbound-gate, request-budget-gate, load107, validate.",
		)
		fmt.println(
			"Test: [--package async|consumer|PACKAGE] [--unit] [--integration] [--e2e] [--shared DIR] [--root DIR] [-- Odin flags]. Connect compatibility: --old-core-root PATH.",
		)
		fmt.println(
			"Common: --odin PATH --report PATH [--sanitize address|thread]. TLS: --reference-server PATH --reference-client PATH [--counts 1,16,256]. Outbound: --reference-server PATH. References are independently supplied executables implementing the established owned TLS peer CLI.",
		)
		fmt.println(
			"Load107: --reference-go PATH --reference-tokio PATH [--shared-root PATH] [--core-root PATH] [--smoke --smoke-all] [--repetitions 3 --duration-ms 2000 --warmup-ms 250]. Reference hosts implement --protocol, --payload, --workers, --capacity and ready/state/growth/stopped JSON controls. Deadline: --baseline PATH [--candidate PATH --loads 1 16 128 1024 4096 --repetitions 3]. H3 server cost: --baseline PATH --report PATH [--candidate PATH --repetitions 3 --connections 1 64 256 --held 0 5 --phases off on --rates 200 2000 --seconds 10 --idle-seconds 5 --micro-streams 0,16,128 --micro-peers 1,64,256 --micro-records 16,256,1280 --micro-ms 1000].",
		)
		return
	}

	// Children inherit the selected Core source root and C toolchain.
	if core := option("--core-root"); core != "" {
		require(os.set_env("ODIN_ROOT", core) == nil, "Core source root selection failed")
	}

	if clang := option("--clang-dir"); clang != "" {
		path := fmt.tprintf("%s:%s", clang, os.get_env("PATH", context.temp_allocator))
		require(os.set_env("PATH", path) == nil, "C toolchain selection failed")
	}

	job_begin()
	defer job_end()
	defer cleanup_children()

	switch os.args[1] {
	case "test":
		test_main()
	case "api-update":
		api_update_main()
	case "style":
		style_main(true)
	case "style-check":
		style_main(false)
	case "connect-compatibility":
		compatibility_main()
	case "generator":
		generator_main()
	case "vendor-project":
		vendor_main()
	case "connect-lifecycle":
		connect_lifecycle_main()
	case "profile-run":
		profile_run_main()
	case "profile-report":
		profile_main()
	case "interop-tls-flight", "interop-tls-tcp", "interop-tls-offer", "interop-tls-signing", "interop-tls-hello", "interop-tls-mtls", "interop-tls-resumption", "interop-tls-alpn", "interop-tls-verify", "interop-quic-ecn", "interop-quic-cross-path", "interop-quic-zero-rtt":
		interop_main()
	case "interop-h2spec", "interop-h2specd", "interop-autobahn", "interop-autobahn-client":
		conform_main()
	case "tls-gate":
		tls_main()
	case "outbound-gate":
		outbound_main()
	case "request-budget-gate":
		budget_main()
	case "load107":
		load_main()
	case "validate":
		validate_main()
	case "deadline-growth-load":
		deadline_main()
	case "h3-server-cost":
		h3_cost_main()
	case:
		require(false, "unknown native tool command")
	}
}

Child :: struct {
	process:               os.Process,
	input, output, errors: ^os.File,
	transcript:            ^os.File,
	closed:                bool,
	record:                j.Object,
	began:                 i64,
}
children: [dynamic]^Child
cleaning_children: bool
cleanup_children :: proc() {
	if cleaning_children {
		return
	}

	cleaning_children = true

	for child in children {
		child_stop(child)
		free(child)
	}

	delete(children)
	children = nil
	cleaning_children = false
}
child_start :: proc(command: []string, folder, label: string, feed: ^os.File = nil) -> ^Child {
	input, child_input, ie := os.pipe()
	require(ie == nil, "input pipe failed")
	output, child_output, oe := os.pipe()
	require(oe == nil, "output pipe failed")
	errors, ee := os.open(join(folder, fmt.tprintf("%s.stderr", label)), {.Create, .Excl, .Write})
	require(ee == nil, "stderr creation failed")
	transcript, te := os.open(join(folder, fmt.tprintf("%s.stdout", label)), {.Create, .Excl, .Write})
	require(te == nil, "stdout creation failed")
	// os.pipe returns read,write. Parents retain the input writer/output reader.
	process, error := os.process_start(
		{command = command, stdin = input if feed == nil else feed, stdout = child_output, stderr = errors},
	)
	os.close(input)
	os.close(child_output)
	require(error == nil, "child launch failed")
	child := new(Child)
	child^ = {
		process    = process,
		input      = child_input,
		output     = output,
		errors     = errors,
		transcript = transcript,
		began      = now_ns(),
	}

	if failed_report != nil {
		record := object()
		args := array()

		for arg in command {
			append(&args, S(arg))
		}

		put(&record, "command", args)
		put(&record, "stderr_path", S(join(folder, fmt.tprintf("%s.stderr", label))))
		put(&record, "stdout_path", S(join(folder, fmt.tprintf("%s.stdout", label))))
		child.record = record
	}

	append(&children, child)

	return child
}
child_record :: proc(c: ^Child, exit_code: int) {
	if c.record == nil {
		return
	}

	put(&c.record, "returncode", I(i64(exit_code)))
	put(&c.record, "seconds", N(f64(now_ns() - c.began) / 1e9))

	for kind in ([]string{"stdout", "stderr"}) {
		path := text(get(c.record, fmt.tprintf("%s_path", kind)))
		info, error := os.stat(path, context.allocator)

		if error == nil {
			if info.size <= 8 << 20 {
				data, read_error := os.read_entire_file(path, context.allocator)

				if read_error == nil {
					put(&c.record, kind, S(string(data)))
					delete(data)
				}
			}; os.file_info_delete(info, context.allocator)
		}
	}

	if failed_report != nil {
		commands, valid := failed_report^["commands"].(j.Array)

		if !valid {
			commands = array()
		}

		append(&commands, c.record)

		if valid {
			failed_report^["commands"] = commands
		} else {
			put(failed_report, "commands", commands)
		}
	} else {
		j.destroy_value(c.record)
	}

	c.record = nil
}
child_stop :: proc(c: ^Child) {
	if c.closed {
		return
	}

	_, status := os.process_wait(c.process, 0)

	if status != nil {
		_ = os.process_terminate(c.process)
		_, status = os.process_wait(c.process, 2 * time.Second)
	}

	if status != nil {
		_ = os.process_kill(c.process)
		_, _ = os.process_wait(c.process, 2 * time.Second)
	}

	if c.input != nil {
		os.close(c.input)
	}

	os.close(c.output)
	os.close(c.errors)
	os.close(c.transcript)
	c.closed = true
	child_record(c, -1)
}
child_send :: proc(c: ^Child, line: string) {
	data := fmt.aprintf("%s\n", line)
	defer delete(data)
	n, error := os.write(c.input, transmute([]u8)data)
	require(error == nil && n == len(data), "child control write failed")
}
child_line :: proc(c: ^Child, timeout := 15 * time.Second) -> string {
	until := now_ns() + i64(timeout)
	buffer: [dynamic]u8
	defer delete(buffer)

	for len(buffer) < 1 << 20 {
		remaining := until - now_ns()
		require(remaining > 0, "child readiness timeout")
		fd := posix.pollfd {
			fd     = posix.FD(os.fd(c.output)),
			events = {.IN},
		}

		count := posix.poll(&fd, 1, i32(max(1, remaining / 1000000)))

		if count < 0 && posix.errno() == .EINTR {
			continue
		}

		require(count > 0, "child output timeout")
		byte: [1]u8
		n, error := os.read(c.output, byte[:])
		require(n == 1 && error == nil, "child output closed")

		if byte[0] == '\n' {
			out := strings.clone(string(buffer[:]))
			os.write(c.transcript, transmute([]u8)out)
			os.write(c.transcript, []u8{'\n'})
			return out
		}

		append(&buffer, byte[0])
	}

	require(false, "child output line exceeded limit")

	return ""
}
child_receive :: proc(c: ^Child, prefix: string, timeout := 15 * time.Second) -> j.Value {
	line := child_line(c, timeout)
	defer delete(line)
	require(strings.has_prefix(line, fmt.tprintf("%s ", prefix)), fmt.tprintf("unexpected child record: %s", line))

	return value_json(line[len(prefix) + 1:])
}
child_ask :: proc(c: ^Child, command, prefix: string) -> j.Value {
	child_send(c, command)

	return child_receive(c, prefix)
}
child_finish :: proc(c: ^Child) {
	state, error := os.process_wait(c.process, 10 * time.Second)
	require(error == nil && state.exit_code == 0, "child failed orderly shutdown")
	os.close(c.input)
	os.close(c.output)
	os.close(c.errors)
	os.close(c.transcript)
	c.closed = true
	child_record(c, int(state.exit_code))
}
run :: proc(command: []string, folder, label: string, timeout := 120 * time.Second, feed: ^os.File = nil) -> string {
	// Bounded pipe collection shares the same child and cleanup path as controllers.
	c := child_start(command, folder, label, feed)
	defer child_stop(c)
	os.close(c.input)
	c.input = nil
	out: [dynamic]u8
	defer delete(out)
	until := now_ns() + i64(timeout)

	for len(out) < 8 << 20 {
		fd := posix.pollfd {
			fd     = posix.FD(os.fd(c.output)),
			events = {.IN},
		}

		remaining := until - now_ns()
		require(remaining > 0, "command timed out")
		count := posix.poll(&fd, 1, i32(min(100, max(1, remaining / 1000000))))

		if count < 0 && posix.errno() == .EINTR {
			continue
		}

		if count == 0 {
			continue
		}

		bytes: [4096]u8
		n, error := os.read(c.output, bytes[:])

		if n > 0 {
			append(&out, ..bytes[:n])
			os.write(c.transcript, bytes[:n])
		}

		if n == 0 {
			break
		}

		require(error == nil, "child read failed")
	}

	require(len(out) < 8 << 20, "command output limit")
	state, error := os.process_wait(c.process, time.Second)

	if error != nil || state.exit_code != 0 {
		// The job folder holding the command's stderr goes when the tool
		// stops: the message and the report carry it instead.
		child_record(c, int(state.exit_code))
		stderr_path := join(folder, fmt.tprintf("%s.stderr", label))
		require(false, command_failure(label, int(state.exit_code), error, stderr_path))
	}

	os.close(c.output)
	os.close(c.errors)
	os.close(c.transcript)
	c.closed = true
	child_record(c, int(state.exit_code))

	return strings.clone(string(out[:]))
}

// The most of a failed command's stderr that command_failure repeats: its end,
// where a compiler or a test runner says what went wrong.
COMMAND_FAILURE_STDERR :: 4096

// command_failure says which command failed, how it ended, and the end of what
// it wrote to stderr_path.
command_failure :: proc(label: string, exit_code: int, error: os.Error, stderr_path: string) -> string {
	message := fmt.tprintf("command failed: %s (exit=%d, wait=%v)", label, exit_code, error)
	data, read := os.read_entire_file(stderr_path, context.temp_allocator)

	if read != nil || len(strings.trim_space(string(data))) == 0 {
		return message
	}

	tail := string(data[max(len(data) - COMMAND_FAILURE_STDERR, 0):])

	return fmt.tprintf("%s\n%s", message, strings.trim_right_space(tail))
}

source_extension :: proc(path: string) -> bool {
	for extension in ([]string {
			".odin",
			".s",
			".S",
			".asm",
			".c",
			".h",
			".inc",
			".bin",
			".pem",
			".json",
			".txt",
		}) {
		if strings.has_suffix(path, extension) {
			return true
		}
	}

	return false
}
collect_sources :: proc(root: string, paths: ^[dynamic]string) {
	files, error := os.read_directory_by_path(root, -1, context.allocator)
	require(error == nil, fmt.tprintf("source inventory: %s", root))
	defer os.file_info_slice_delete(files, context.allocator)

	for file in files {
		// Metrics qualification tests are not compiled into these controllers.
		if strings.has_suffix(root, "/tests/load/load107/metrics") && file.name == "tests" {
			continue
		}

		if strings.has_prefix(file.name, ".") || file.name == "target" {
			continue
		}

		if file.type == .Directory {
			collect_sources(file.fullpath, paths)
		} else if file.type == .Regular && source_extension(file.name) {
			append(paths, strings.clone(file.fullpath))
		}
	}
}
manifest :: proc(roots: []string) -> j.Array {
	paths: [dynamic]string
	defer delete(paths)

	defer for path in paths {
		delete(path)
	}

	for root in roots {collect_sources(root, &paths)}; slice.sort(paths[:]); out := array()
	for path in paths {append(&out, witness(path))}; return out
}
verify_copy :: proc(source, copy: string, items: j.Array) {
	copied := manifest({copy})
	defer j.destroy_value(copied)
	require(len(copied) == len(items), "physical-copy source count mismatch")

	for item in items {
		relative, error := filepath.rel(source, text(get(item, "path")), context.temp_allocator)
		require(error == .None, "relative source path")
		require(sha(join(copy, relative)) == text(get(item, "sha256")), "physical-copy source differs")
	}
}
verify_manifest :: proc(items: j.Array) {
	for item in items {
		require(
			sha(text(get(item, "path"))) == text(get(item, "sha256")),
			"source/binary inventory changed during qualification",
		)
	}
}
copy_tree :: proc(source, destination: string) {
	error := os.make_directory_all(destination)
	require(error == nil || error == .Exist, "copy directory")
	files, re := os.read_directory_by_path(source, -1, context.allocator)
	require(re == nil, "source copy read")
	defer os.file_info_slice_delete(files, context.allocator)

	for file in files {
		if strings.has_prefix(file.name, ".") || file.name == "target" {
			continue
		}

		target := join(destination, file.name)

		if file.type == .Directory {
			copy_tree(file.fullpath, target)
		} else if file.type == .Regular && source_extension(file.name) {
			require(os.copy_file(target, file.fullpath) == nil, "physical copy failed")
		}
	}
}
argument_values :: proc(name: string, fallback: []string) -> []string {
	values: [dynamic]string

	for value, index in os.args {
		if value == name {
			for item in os.args[index + 1:] {
				if strings.has_prefix(item, "--") {
					break
				}; append(&values, item)
			}; break
		}
	}

	if len(values) == 0 {
		append(&values, ..fallback)
	}; return values[:]
}
// The tests the request budget gate runs: src/connection.odin's in
// tests/unit/connection_test.odin and tests/e2e/async/connection_test.odin.
BUDGET_UNIT_TESTS ::
	"async.fresh_operation_deadlines_follow_current_clock_pair," +
	"async.request_and_lifetime_caps_compose_without_rebasing"
BUDGET_E2E_TESTS ::
	"async_e2e.transport_deferred_overlap_empty_cancel_deadline_close_and_runtime_cancel," +
	"async_e2e.raw_close_callback_may_free_transport_while_task_data_survives," +
	"async_e2e.transport_probe_preserves_live_owner_bytes_then_real_accepted_read_and_close," +
	"async_e2e.transport_probe_rejects_nil_zero_and_moved_headers_without_mutation," +
	"async_e2e.request_leases_preserve_session_and_pending_operation_deadlines"
budget_main :: proc() {
	path := option("--report")
	require(path != "", "--report required")
	error := os.make_directory_all(filepath.dir(path))
	require(error == nil || error == .Exist, "report directory")
	work := workspace()
	defer delete(work)
	defer os.remove_all(work)
	copy := join(work, "shared/async")
	copy_tree(ROOT, copy)
	source := manifest({ROOT})
	defer j.destroy_value(source)
	verify_copy(ROOT, copy, source)
	core_output := run({compiler(), "root"}, work, "compiler-root")
	defer delete(core_output)
	core := strings.trim_space(core_output)
	standard := manifest({join(core, "core"), join(core, "base")})
	defer j.destroy_value(standard)
	compiler_hash := sha(compiler())
	defer delete(compiler_hash)
	tool, tool_error := os.get_executable_path(context.allocator)
	require(tool_error == nil, "tool path")
	defer delete(tool)
	sanitizers := argument_values("--sanitizers", {"address", "thread"})
	defer delete(sanitizers)
	report := object()
	watch_report(cast(rawptr)&report, path)
	defer j.destroy_value(report)
	defer save(path, report)
	put(&report, "passed", B(false))
	put(&report, "scope", S("Physical-copy request budget and raw transport regressions; no Surf pool certification"))
	put(&report, "compiler", witness(compiler())); put(&report, "source_root", S(ROOT))
	put(&report, "physical_copy", S(copy))
	cells := array()
	put(&report, "cells", cells)

	for sanitizer in sanitizers {
		require(sanitizer == "address" || sanitizer == "thread", "unsupported sanitizer")

		// The bridge's request budget and raw transport tests, by name: they
		// are part of the root package's unit and public API suites.
		for names, index in ([]string{BUDGET_UNIT_TESTS, BUDGET_E2E_TESTS}) {
			expected := 2 if index == 0 else 5
			label := fmt.tprintf("%s-%d", sanitizer, index)
			binary := join(work, label)
			command := make([dynamic]string)
			append(
				&command,
				tool,
				"test",
				"--root",
				copy,
				"--odin",
				compiler(),
				"--package",
				"async",
				"--unit" if index == 0 else "--e2e",
				"--",
				fmt.tprintf("-define:ODIN_TEST_NAMES=%s", names),
			)

			append(
				&command,
				fmt.tprintf("-sanitize:%s", sanitizer),
				"-define:ODIN_TEST_THREADS=1",
				"-keep-executable",
				fmt.tprintf("-out:%s", binary),
			)
			began := now_ns()
			output := run(command[:], work, label, 60 * time.Second)
			delete(command)
			stderr, re := os.read_entire_file(join(work, fmt.tprintf("%s.stderr", label)), context.allocator)
			require(re == nil, "test stderr")
			log := fmt.aprintf("%s%s", output, string(stderr))
			delete(stderr)
			delete(output)
			defer delete(log)
			count := 0
			finished := 0
			remaining := log

			for line in strings.split_lines_iterator(&remaining) {
				at := strings.index(line, "Finished ")

				if at < 0 {
					continue
				}; rest := line[at + 9:]; words := strings.split(rest, " "); if len(words) > 0 {
					n, valid := strconv.parse_int(words[0])
					if valid {
						finished = n
						count += 1
					}
				}; delete(words)
			}

			require(
				count == 1 &&
				finished == expected &&
				(strings.contains(log, "test was successful") || strings.contains(log, "tests were successful")) &&
				!strings.contains(log, "+++ leak") &&
				!strings.contains(log, "+++ bad free"),
				"test count/success/memory gate",
			)
			logfile := join(filepath.dir(path), fmt.tprintf("%s.log", label))
			require(os.write_entire_file(logfile, transmute([]u8)log) == nil, "test log write")
			cell := object()
			put(&cell, "sanitizer", S(sanitizer))
			put(&cell, "tests", I(i64(expected)))
			put(&cell, "seconds", N(f64(now_ns() - began) / 1e9))
			put(&cell, "log", S(logfile))
			put(&cell, "log_sha256", j.String(sha(logfile)))
			put(&cell, "binary_sha256", j.String(sha(binary)))
			put(&cell, "returncode", I(0))
			append(&cells, cell)
			report["cells"] = cells
		}
	}

	verify_manifest(source)
	verify_copy(ROOT, copy, source)
	verify_manifest(standard)
	require(sha(compiler()) == compiler_hash, "compiler changed")
	// Preserve the complete source and standard-library witnesses in the report.
	source_json := json_bytes(source)
	standard_json := json_bytes(standard)
	defer delete(source_json); defer delete(standard_json)
	put(&report, "source_inputs", value_json(string(source_json)))
	put(&report, "stdlib_inputs", value_json(string(standard_json)))
	put(&report, "passed", B(true))
	save(path, report)
	emit("", report)
}

gate_inputs :: proc(report: ^j.Object, work: string) -> j.Array {
	output := run({compiler(), "root"}, work, "core-root")
	defer delete(output)
	core := strings.trim_space(output)
	inputs := manifest({ROOT, join(core, "core/net"), join(core, "core/crypto/tls")})
	put(report, "inputs", inputs)

	return inputs
}
