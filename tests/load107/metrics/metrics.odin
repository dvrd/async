#+feature dynamic-literals
package metrics

import "core:crypto/sha2"
import "core:encoding/hex"
import "core:encoding/json"
import "core:fmt"
import "core:math"
import "core:mem"
import "core:os"
import "core:path/filepath"
import "core:slice"
import "core:strconv"
import "core:strings"

PHASES :: [6]string{"low1", "below16", "at32", "above33", "above64", "drained_low1"}
CONNECTIONS :: [6]i64{1, 16, 32, 33, 64, 1}
OPAQUE :: [7]string {
	"task_capacity",
	"io_capacity",
	"registered_tasks",
	"retiring_tasks",
	"ready_tasks",
	"running_callbacks",
	"io_reserved",
}
REPORT_BYTES_MAX :: 64 << 20
ROWS_MAX :: 1000000

Check :: struct {
	failure: string,
}
V :: json.Value
O :: json.Object
A :: json.Array
I :: proc(v: i64) -> V {return json.Integer(v)}
F :: proc(v: f64) -> V {return json.Float(v)}
S :: proc(v: string) -> V {return json.String(v)}
B :: proc(v: bool) -> V {return json.Boolean(v)}
N :: proc() -> V {return json.Null(nil)}

require :: proc(c: ^Check, valid: bool, message: string) -> bool {
	if !valid && c.failure == "" {
		c.failure = message
	}
	return valid
}
object :: proc(c: ^Check, v: V) -> O {
	value, valid := v.(O)
	require(c, valid, "object required")
	return value
}
array :: proc(c: ^Check, v: V) -> A {
	value, valid := v.(A)
	require(c, valid && len(value) <= ROWS_MAX, "bounded array required")
	return value
}
get :: proc(v: V, key: string) -> V {
	if o, valid := v.(O); valid {
		if value, found := o[key]; found {
			return value
		}
	}
	return N()
}
text :: proc(c: ^Check, v: V) -> string {
	value, valid := v.(json.String)
	require(c, valid, "string required")
	return string(value)
}
integer :: proc(v: V, minimum: i64 = 0) -> bool {
	value, valid := v.(json.Integer)
	return valid && i64(value) >= minimum
}
number :: proc(c: ^Check, v: V) -> f64 {
	#partial switch n in v {
	case json.Integer:
		return f64(n)
	case json.Float:
		if require(c, !math.is_nan(f64(n)) && !math.is_inf(f64(n)), "finite number required") {
			return f64(n)
		}
	case:
		require(c, false, "number required")
	}
	return 0
}
whole :: proc(c: ^Check, v: V, minimum: i64 = 0) -> i64 {
	if !require(c, integer(v, minimum), "integer required") {
		return 0
	}
	return i64(v.(json.Integer))
}
flag :: proc(c: ^Check, v: V) -> bool {
	value, valid := v.(json.Boolean)
	require(c, valid, "boolean required")
	return bool(value)
}
truth :: proc(v: V) -> bool {
	#partial switch x in v {
	case json.Null:
		return false
	case json.String:
		return len(x) > 0
	case json.Boolean:
		return bool(x)
	case json.Integer:
		return x != 0
	case O:
		return len(x) > 0
	case A:
		return len(x) > 0
	case:
		return false
	}
}
is_null :: proc(v: V) -> bool {_, ok := v.(json.Null); return ok}

read_bytes :: proc(c: ^Check, path: string, limit := REPORT_BYTES_MAX) -> []u8 {
	info, stat_error := os.stat(path, context.allocator)
	if !require(c, stat_error == nil, "input read failed") {
		return nil
	}
	defer os.file_info_delete(info, context.allocator)
	if !require(
		c,
		info.type == .Regular && info.size >= 0 && info.size <= i64(limit),
		"input too large or not regular",
	) {
		return nil
	}
	data, read_error := os.read_entire_file(path, context.allocator)
	if !require(c, read_error == nil && len(data) <= limit, "input read failed") {
		return nil
	}
	return data
}
parse :: proc(c: ^Check, data: []u8) -> V {
	if !require(c, json.is_valid(data, .JSON, true), "invalid JSON") {
		return N()
	}
	tokenizer := json.make_tokenizer(string(data), .JSON, true)
	depth := 0
	complete := false
	previous: json.Token_Kind
	for {
		token, failure := json.get_token(&tokenizer)
		if token.kind == .EOF && (failure == .None || failure == .EOF) {
			break
		}
		if !require(c, failure == .None, "invalid JSON token") {
			return N()
		}
		if !require(c, !complete, "multiple JSON documents") {
			return N()
		}
		if previous == .Comma && (token.kind == .Close_Brace || token.kind == .Close_Bracket) {
			require(c, false, "trailing JSON comma"); return N()
		}
		#partial switch token.kind {
		case .Open_Brace, .Open_Bracket:
			depth += 1
		case .Close_Brace, .Close_Bracket:
			depth -= 1
		case .Integer:
			_, valid := strconv.parse_i64(token.text)
			if !require(c, valid, "integer overflow") {
				return N()
			}
		case .Float:
			value, valid := strconv.parse_f64(token.text)
			if !require(
				c,
				valid && !math.is_inf(value) && !math.is_nan(value),
				"nonfinite number",
			) {
				return N()
			}
		case .Infinity, .NaN:
			require(c, false, "nonfinite number"); return N()
		}
		if !require(c, depth >= 0 && depth <= 32, "JSON nesting limit") {
			return N()
		}
		complete = depth == 0
		previous = token.kind
	}
	value, failure := json.parse(data, .JSON, true)
	require(c, failure == nil, "invalid JSON")
	return value
}

join :: proc(root, path: string) -> string {
	if os.is_absolute_path(path) {
		return path
	}
	joined, err := filepath.join([]string{root, path})
	return joined if err == nil else ""
}
hash :: proc(data: []u8) -> string {
	h: sha2.Context_256
	sha2.init_256(&h); sha2.update(&h, data)
	digest: [32]u8
	sha2.final(&h, digest[:])
	encoded, err := hex.encode(digest[:])
	if err != nil {
		return ""
	}
	return string(encoded)
}
read_rows :: proc(c: ^Check, path: string) -> A {
	data := read_bytes(c, path)
	out := make(A, 0, 1024)
	remaining := string(data)
	for line in strings.split_lines_iterator(&remaining) {
		if strings.trim_space(line) == "" {
			continue
		}
		if !require(c, len(out) < ROWS_MAX, "too many rows") {
			break
		}
		append(&out, parse(c, transmute([]u8)line))
		if c.failure != "" {
			break
		}
	}
	return out
}

Percentile :: proc(values: []f64, fraction: f64) -> f64 {
	assert(len(values) > 0 && fraction > 0 && fraction <= 1)
	copy := slice.clone(values)
	defer delete(copy)
	slice.sort(copy)
	return copy[int(math.ceil(f64(len(copy)) * fraction)) - 1]
}
Distribution :: proc(values: []f64) -> V {
	assert(len(values) > 0)
	sorted := slice.clone(values); defer delete(sorted); slice.sort(sorted)
	mean: f64
	for v in values {mean += v}
	mean /= f64(len(values))
	variance: f64
	for v in values {variance += (v - mean) * (v - mean)}
	sd := math.sqrt(variance / f64(len(values) - 1)) if len(values) > 1 else 0
	middle := len(sorted) / 2
	median := sorted[middle] if len(sorted) % 2 != 0 else (sorted[middle - 1] + sorted[middle]) / 2
	cv := F(sd / mean) if mean != 0 else N()
	return O {
		"n" = I(i64(len(values))),
		"median" = F(median),
		"minimum" = F(sorted[0]),
		"maximum" = F(sorted[len(sorted) - 1]),
		"mean" = F(mean),
		"sample_sd" = F(sd),
		"cv" = cv,
	}
}

validate_state :: proc(c: ^Check, state: V, runtime: string, connections: i64) {
	require(c, text(c, get(state, "runtime")) == runtime, "state runtime mismatch")
	require(
		c,
		whole(c, get(state, "active_connections")) == connections,
		"connection barrier mismatch",
	)
	require(c, whole(c, get(state, "workers_configured")) == 2, "worker configuration mismatch")
	na := get(state, "metrics_not_applicable")
	for key in OPAQUE {
		value := get(state, key)
		require(
			c,
			integer(value) if runtime == "odin" else is_null(value) && truth(get(na, key)),
			"opaque/native metric missing or fabricated",
		)
	}
	live, peak := get(state, "allocator_live_bytes"), get(state, "allocator_peak_live_bytes")
	require(c, integer(live), "allocator live ownership missing")
	require(
		c,
		integer(peak) && number(c, peak) >= number(c, live) ||
		runtime == "go" && is_null(peak) && truth(get(na, "allocator_peak_live_bytes")),
		"allocator high-water missing",
	)
	require(c, truth(get(state, "allocator_metric_scope")), "allocator metric scope absent")
	retained := get(state, "allocator_backend_retained_bytes")
	require(
		c,
		integer(retained) ||
		is_null(retained) && truth(get(na, "allocator_backend_retained_bytes")),
		"backend retention missing",
	)
	if runtime == "odin" {
		require(
			c,
			whole(c, get(state, "io_reserved")) >= connections,
			"reserved IO below connections",
		)
		require(
			c,
			whole(c, get(state, "io_capacity")) >= whole(c, get(state, "io_reserved")),
			"IO capacity below reservation",
		)
		require(
			c,
			whole(c, get(state, "task_capacity")) >=
			whole(c, get(state, "registered_tasks")) + whole(c, get(state, "retiring_tasks")),
			"task capacity below ownership",
		)
	}
}

tails :: proc(values: []f64) -> O {
	return O {
		"p50_ns" = F(Percentile(values, .5)),
		"p95_ns" = F(Percentile(values, .95)),
		"p99_ns" = F(Percentile(values, .99)),
	}
}
request_summary :: proc(c: ^Check, rows: A, payload: i64, workload: string, elapsed: i64) -> V {
	if !require(c, len(rows) > 0 && elapsed > 0, "missing requests/denominator") {
		return N()
	}
	ids, sequences := make(map[i64]bool), make(map[[2]i64]bool)
	latencies := make([dynamic]f64)
	routes := make(map[string][dynamic]f64)
	errors := make(O)
	failed: i64
	for row in rows {
		id := whole(c, get(row, "id"))
		sequence := [2]i64{whole(c, get(row, "connection")), whole(c, get(row, "sequence"))}
		if !require(c, !ids[id] && !sequences[sequence], "duplicate ID/connection sequence") {
			return N()
		}
		ids[id] = true; sequences[sequence] = true
		a, b, d :=
			whole(c, get(row, "scheduled_ns")),
			whole(c, get(row, "start_ns")),
			whole(c, get(row, "end_ns"))
		require(c, a <= b && b <= d, "bad request timestamps")
		require(
			c,
			whole(c, get(row, "bytes_expected")) == payload && integer(get(row, "bytes_received")),
			"payload size mismatch",
		)
		error := text(c, get(row, "error")); valid_payload := flag(c, get(row, "payload_ok"))
		route := text(c, get(row, "route"))
		require(c, route == "cheap" || route == "block", "unknown route")
		require(
			c,
			workload == "mixed" || route == "cheap",
			"cheap workload contains blocking route",
		)
		if error != "" {
			old := errors[error]; count: i64; if integer(old) {
				count = i64(old.(json.Integer))
			}; errors[error] = I(count + 1); failed += 1
		} else {
			require(
				c,
				valid_payload && whole(c, get(row, "bytes_received")) == payload,
				"unreported payload corruption",
			)
		}
		append(&latencies, f64(d - b)); list := routes[route]; append(&list, f64(d - b))
		routes[route] = list
		if c.failure != "" {
			return N()
		}
	}
	require(
		c,
		workload != "mixed" || len(routes) == 2 && "cheap" in routes && "block" in routes,
		"mixed workload missing route",
	)
	out := tails(latencies[:]); route_values := make(O)
	for name, values in routes {
		entry := tails(values[:]); entry["n"] = I(i64(len(values))); route_values[name] = entry
	}
	out["requests"] = I(i64(len(rows))); out["successful"] = I(i64(len(rows)) - failed)
	out["errors"] = errors
	out["error_rate"] = F(f64(failed) / f64(len(rows))); out["elapsed_ns"] = I(elapsed)
	out["throughput"] = F(f64(i64(len(rows)) - failed) * 1e9 / f64(elapsed))
	out["attempted_throughput"] = F(f64(len(rows)) * 1e9 / f64(elapsed))
	out["routes"] = route_values
	return out
}

sample_summary :: proc(c: ^Check, rows: A, role: string, pid, start, end: i64) -> V {
	selected := make(A, 0, 128)
	for row in rows {
		if text(c, get(row, "role")) == role {
			append(&selected, row)
		}
	}
	if !require(c, len(selected) >= 2, "process samples missing") {
		return N()
	}
	identity := whole(c, get(selected[0], "process_start_abstime"), 1)
	previous: V = N(); left: V = N(); right: V = N()
	for row in selected {
		require(
			c,
			whole(c, get(row, "schema_version")) == 1 && whole(c, get(row, "pid"), 1) == pid,
			"sample process mismatch",
		)
		require(
			c,
			whole(c, get(row, "process_start_abstime"), 1) == identity,
			"PID identity changed",
		)
		numer, denom :=
			whole(c, get(row, "timebase_numer"), 1), whole(c, get(row, "timebase_denom"), 1)
		if c.failure != "" {
			return N()
		}
		for pair in ([2][2]string {
				{"user_cpu_ticks", "user_cpu_ns"},
				{"system_cpu_ticks", "system_cpu_ns"},
			}) {
			ticks := whole(c, get(row, pair[0])); scaled := u128(ticks) * u128(numer) / u128(denom)
			require(
				c,
				scaled <= u128(max(i64)) && whole(c, get(row, pair[1])) == i64(scaled),
				"CPU tick conversion mismatch",
			)
		}
		stamp := whole(c, get(row, "sample_ns"), 1)
		for key in ([4]string {
				"user_cpu_ns",
				"system_cpu_ns",
				"rss_bytes",
				"physical_footprint_bytes",
			}) {_ = whole(c, get(row, key))}
		_ = whole(c, get(row, "os_threads"), 1)
		if !is_null(previous) {
			prior := whole(c, get(previous, "sample_ns"), 1)
			require(
				c,
				stamp > prior && stamp - prior <= 250000000,
				"sample coverage gap/clock order",
			)
			require(
				c,
				whole(c, get(row, "user_cpu_ns")) >= whole(c, get(previous, "user_cpu_ns")) &&
				whole(c, get(row, "system_cpu_ns")) >= whole(c, get(previous, "system_cpu_ns")),
				"CPU counters decreased",
			)
		}
		previous = row
		if stamp <= start {
			left = row
		}
		if stamp >= end && is_null(right) {
			right = row
		}
		if c.failure != "" {
			return N()
		}
	}
	if !require(c, !is_null(left) && !is_null(right), "samples do not bracket phase") {
		return N()
	}
	a, b := whole(c, get(left, "sample_ns"), 1), whole(c, get(right, "sample_ns"), 1)
	if !require(
		c,
		start - a <= 250000000 && b - end <= 250000000 && b > a,
		"phase sampling boundary too far",
	) {
		return N()
	}
	cpu :=
		whole(c, get(right, "user_cpu_ns")) +
		whole(c, get(right, "system_cpu_ns")) -
		whole(c, get(left, "user_cpu_ns")) -
		whole(c, get(left, "system_cpu_ns"))
	rss, footprint, threads_max: i64; threads_min := max(i64)
	for row in selected {
		stamp := whole(c, get(row, "sample_ns"), 1)
		if stamp < a || stamp > b {
			continue
		}
		rss = max(rss, whole(c, get(row, "rss_bytes")))
		footprint = max(footprint, whole(c, get(row, "physical_footprint_bytes")))
		threads := whole(c, get(row, "os_threads"), 1); threads_min = min(threads_min, threads)
		threads_max = max(threads_max, threads)
	}
	return O {
		"cpu_window_start_ns" = I(a),
		"cpu_window_end_ns" = I(b),
		"cpu_ns" = I(cpu),
		"cpu_one_core_percent" = F(100 * f64(cpu) / f64(b - a)),
		"sampled_max_rss_bytes" = I(rss),
		"sampled_max_physical_footprint_bytes" = I(footprint),
		"os_threads_min" = I(threads_min),
		"os_threads_max" = I(threads_max),
	}
}

validate_growth :: proc(c: ^Check, run: V, cells: A) {
	growth := get(run, "growth")
	cell := cells[2]
	start, end :=
		whole(c, get(growth, "command_start_ns")), whole(c, get(growth, "command_end_ns"))
	require(
		c,
		whole(c, get(cell, "start_ns")) < start &&
		start <= end &&
		end < whole(c, get(cell, "end_ns")),
		"growth outside active at32 phase",
	)
	require(
		c,
		whole(c, get(cell, "measurement_start_ack_ns")) < start,
		"growth preceded measurement acknowledgement",
	)
	runtime := text(c, get(run, "runtime"))
	applicable := flag(c, get(growth, "applicable"))
	if runtime != "odin" {
		require(
			c,
			!applicable && truth(get(growth, "reason")),
			"baseline growth must be explicitly inapplicable",
		); return
	}
	e := get(growth, "error")
	require(
		c,
		applicable && (is_null(e) || text(c, e) == "" || text(c, e) == "None"),
		"native growth failed",
	)
	before, after, m := get(growth, "before"), get(growth, "after"), get(growth, "metrics")
	tasks0, tasks1 := whole(c, get(before, "tasks")), whole(c, get(after, "tasks"))
	io0, io1 := whole(c, get(before, "io")), whole(c, get(after, "io"))
	require(c, tasks1 > tasks0 && io1 > io0, "native storage did not grow")
	require(c, flag(c, get(m, "changed")), "growth change missing")
	total := whole(c, get(m, "total_ns"))
	held := whole(c, get(m, "both_locked_ns"), 1)
	require(c, total >= held, "invalid lock hold timing")
	for key in ([]string {
			"reactor_wait_ns",
			"scheduler_wait_ns",
			"both_locked_ns",
			"allocation_ns",
			"copy_commit_ns",
			"free_ns",
			"total_ns",
		}) {
		require(c, total >= whole(c, get(m, key)), "growth component exceeds total")
	}
	for key in ([]string {
			"copied_ready_bytes",
			"copied_io_bytes",
			"copied_free_index_bytes",
		}) {_ = whole(c, get(m, key))}
	require(c, whole(c, get(m, "copied_io_bytes")) > 0, "growth copy measurement absent")
	require(
		c,
		whole(c, get(m, "initialized_io_slots")) == io1 - io0 &&
		whole(c, get(m, "initialized_free_indices")) == io1 - io0,
		"growth initialization count mismatch",
	)
	require(
		c,
		whole(c, get(get(cells[5], "state_after"), "io_capacity")) == io1,
		"drain lost high-water capacity",
	)
}

witness :: proc(c: ^Check, root: string, item: V, message: string) {
	path := join(root, text(c, get(item, "path")))
	expected := text(c, get(item, "sha256"))
	if c.failure != "" {
		return
	}
	require(c, len(expected) == 64 && hash(read_bytes(c, path, 128 << 20)) == expected, message)
}
exact_keys :: proc(c: ^Check, value: V, expected: []string, message: string) {
	o := object(c, value)
	if !require(c, len(o) == len(expected), message) {
		return
	}
	for name in expected {_, exists := o[name]; require(c, exists, message)}
}
clone_into :: proc(v: V, allocator: mem.Allocator) -> V {
	bytes, e := json.marshal(v)
	if e != nil {
		return N()
	}
	copy, err := json.parse(bytes, .JSON, true, allocator = allocator)
	return copy if err == nil else N()
}

measure_requests :: proc(
	c: ^Check,
	root: string,
	cell: V,
	payload: i64,
	workload: string,
	begin, planned, finish, elapsed: i64,
) -> V {
	previous := context
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	defer mem.dynamic_arena_destroy(&arena)
	context.allocator = mem.dynamic_arena_allocator(&arena)
	defer context = previous
	raw := read_bytes(c, join(root, text(c, get(cell, "requests_path"))))
	require(c, hash(raw) == text(c, get(cell, "requests_sha256")), "raw requests changed")
	rows := make(A, 0, 128)
	remaining := string(raw)
	for line in strings.split_lines_iterator(&remaining) {
		if strings.trim_space(line) == "" {
			continue
		}
		if !require(c, len(rows) < ROWS_MAX, "too many request rows") {
			return N()
		}
		append(&rows, parse(c, transmute([]u8)line))
	}
	require(c, begin <= max(i64) - planned, "request window overflow")
	for row in rows {
		scheduled := whole(c, get(row, "scheduled_ns"))
		started := whole(c, get(row, "start_ns"))
		ended := whole(c, get(row, "end_ns"))
		require(
			c,
			begin <= scheduled &&
			scheduled <= started &&
			started <= begin + planned &&
			ended <= finish,
			"raw requests outside measurement window",
		)
	}
	if c.failure != "" {
		return N()
	}
	result := request_summary(c, rows, payload, workload, elapsed)
	if c.failure != "" {
		return N()
	}
	return clone_into(result, previous.allocator)
}

inspect :: proc(c: ^Check, path: string) -> V {
	root := filepath.dir(path)
	report := parse(c, read_bytes(c, path))
	version := whole(c, get(report, "schema_version"))
	require(
		c,
		(version == 1 || version == 2) && flag(c, get(report, "complete")),
		"incomplete or unsupported report",
	)
	repetitions := whole(c, get(report, "repetitions"), 3)
	require(c, repetitions <= 4096, "too many repetitions")
	if version == 1 {
		require(c, text(c, get(report, "clock")) == "python.monotonic_ns", "unknown sampler clock")
		require(
			c,
			text(c, get(report, "request_clock")) == "go.monotonic_since_process_start_ns",
			"unknown request clock",
		)
		require(
			c,
			text(c, get(report, "boundary_method")) == "python-command-to-measured-line",
			"unknown phase boundary method",
		)
	} else {
		require(c, text(c, get(report, "clock")) == "odin.monotonic_ns", "unknown sampler clock")
		require(
			c,
			text(c, get(report, "request_clock")) == "odin.monotonic_since_process_start_ns",
			"unknown request clock",
		)
		require(
			c,
			text(c, get(report, "boundary_method")) == "odin-command-to-measured-line",
			"unknown phase boundary method",
		)
		require(
			c,
			flag(c, get(report, "references_external")),
			"external reference identity required",
		)
	}
	budgets := get(report, "budgets")
	expected_budgets := [7]struct {
		key:   string,
		value: i64,
	} {
		{"initial_capacity", 32},
		{"max_connections", 64},
		{"workers", 2},
		{"think_us", 1000},
		{"request_timeout_ms", 5000},
		{"blocking_us", 2000},
		{"sample_interval_ms", 50},
	}
	for b in expected_budgets {
		require(c, whole(c, get(budgets, b.key)) == b.value, "workload budget mismatch")
	}
	duration := whole(c, get(budgets, "duration_ms"), 2000)
	_ = whole(c, get(budgets, "warmup_ms"), 250)
	require(c, duration <= max(i64) / 1000000, "measurement duration overflow")
	require(c, number(c, get(budgets, "max_error_fraction")) == .1, "error stop budget mismatch")
	require(c, flag(c, get(report, "inputs_unchanged")), "source inventory guard missing")
	inputs := array(c, get(report, "inputs"))
	require(c, len(inputs) > 0, "input provenance missing")
	paths := make(map[string]bool)
	for item in inputs {
		input_path := join(root, text(c, get(item, "path")))
		require(c, !paths[input_path], "duplicate input provenance"); paths[input_path] = true
		witness(c, root, item, "input changed")
	}
	binaries := get(report, "binaries")
	exact_keys(
		c,
		binaries,
		[]string{"odin", "go", "tokio", "generator"},
		"missing host/generator binary",
	)
	tools := get(report, "tool_binaries")
	if version == 1 {
		exact_keys(c, tools, []string{"go", "cargo", "rustc"}, "missing compiler tool binaries")
	} else {
		exact_keys(
			c,
			tools,
			[]string{"odin", "go", "tokio"},
			"missing native/reference tool binaries",
		)
	}
	dependencies := array(c, get(report, "dependency_inputs"))
	require(c, version != 1 || len(dependencies) > 0, "registry dependency provenance missing")
	witness(c, root, get(report, "compiler"), "compiler changed")
	for _, item in object(c, binaries) {witness(c, root, item, "binary changed")}
	for _, item in object(c, tools) {witness(c, root, item, "tool binary changed")}
	for item in dependencies {witness(c, root, item, "dependency changed")}
	if version == 2 {
		references := get(report, "reference_commands")
		exact_keys(c, references, []string{"go", "tokio"}, "reference commands missing")
		for name in ([]string{"go", "tokio"}) {
			command, binary := get(references, name), get(binaries, name)
			require(
				c,
				text(c, get(command, "path")) == text(c, get(binary, "path")) &&
				text(c, get(command, "sha256")) == text(c, get(binary, "sha256")),
				"reference identity mismatch",
			)
		}
	}
	if c.failure != "" {
		return N()
	}
	runs := array(c, get(report, "runs"))
	if !require(c, len(runs) == 24 * int(repetitions), "missing run cells") {
		return N()
	}
	seen := make(map[string]bool)
	measurements := make(A, 0, len(runs) * 6)
	groups := make(map[string]A)
	group_keys := make(map[string]A)
	growths, comparisons := make(A, 0, len(runs)), make(A, 0, len(runs))
	phases, connections := PHASES, CONNECTIONS
	for run in runs {
		runtime, protocol, workload :=
			text(c, get(run, "runtime")),
			text(c, get(run, "protocol")),
			text(c, get(run, "workload"))
		payload, repetition := whole(c, get(run, "payload")), whole(c, get(run, "repetition"))
		valid :=
			(runtime == "odin" || runtime == "go" || runtime == "tokio") &&
			(protocol == "tcp" || protocol == "http1") &&
			(payload == 1024 || payload == 65536) &&
			(workload == "cheap" || workload == "mixed") &&
			repetition < repetitions
		key := fmt.aprintf("%s/%s/%d/%s/%d", runtime, protocol, payload, workload, repetition)
		if !require(c, valid && !seen[key], "unexpected/duplicate run") {
			return N()
		}; seen[key] = true
		ready := get(run, "ready")
		require(
			c,
			text(c, get(ready, "runtime")) == runtime &&
			text(c, get(ready, "protocol")) == protocol &&
			whole(c, get(ready, "payload")) == payload,
			"ready configuration mismatch",
		)
		require(
			c,
			whole(c, get(ready, "workers")) == 2 &&
			whole(c, get(ready, "initial_capacity")) == 32 &&
			whole(c, get(ready, "max_connections")) == 64,
			"ready capacity/worker mismatch",
		)
		cells := array(c, get(run, "cells"))
		if !require(c, len(cells) == 6, "missing/misordered phases") {
			return N()
		}
		samples := read_rows(c, join(root, text(c, get(run, "samples_path"))))
		role_set := make(map[string]bool)
		for row in samples {role_set[text(c, get(row, "role"))] = true}
		require(
			c,
			len(role_set) == 2 && role_set["host"] && role_set["generator"],
			"sample roles mismatch",
		)
		last_end: i64 = -1
		run_rows: [6]V
		for cell, idx in cells {
			phase := phases[idx]
			require(
				c,
				text(c, get(cell, "phase")) == phase &&
				whole(c, get(cell, "connections")) == connections[idx],
				"phase order/connection mismatch",
			)
			start, end := whole(c, get(cell, "start_ns")), whole(c, get(cell, "end_ns"))
			require(c, last_end < start && start < end, "invalid phase bounds/order")
			last_end = end
			ack, terminal := get(cell, "measurement_start_ack"), get(cell, "generator_summary")
			ack_at := whole(c, get(cell, "measurement_start_ack_ns"))
			require(
				c,
				text(c, get(ack, "phase")) == phase && start <= ack_at && ack_at < end,
				"measurement acknowledgement mismatch",
			)
			begin, finish :=
				whole(c, get(terminal, "measurement_start_ns")),
				whole(c, get(terminal, "measurement_end_ns"))
			planned := duration * 1000000
			require(
				c,
				finish >= begin && finish - begin >= planned,
				"truncated generator measurement window",
			)
			require(
				c,
				whole(c, get(ack, "measurement_start_ns")) == begin &&
				whole(c, get(ack, "requested_duration_ns")) == planned,
				"acknowledgement/terminal window mismatch",
			)
			elapsed := whole(c, get(cell, "measurement_elapsed_ns"), 1)
			require(
				c,
				whole(c, get(terminal, "elapsed_ns")) == finish - begin &&
				elapsed == finish - begin,
				"throughput denominator mismatch",
			)
			aborted := get(terminal, "aborted")
			require(c, is_null(aborted) || !flag(c, aborted), "generator aborted measurement")
			validate_state(c, get(cell, "state_before"), runtime, connections[idx])
			validate_state(c, get(cell, "state_after"), runtime, connections[idx])
			measured := object(
				c,
				measure_requests(
					c,
					root,
					cell,
					payload,
					workload,
					begin,
					planned,
					finish,
					elapsed,
				),
			)
			errors := object(c, get(measured, "errors")); failed: i64
			for _, count in errors {failed += whole(c, count)}
			require(
				c,
				whole(c, get(terminal, "requests")) == whole(c, get(measured, "requests")) &&
				whole(c, get(terminal, "error_count")) == failed,
				"terminal request/error counts differ",
			)
			require(
				c,
				number(c, get(measured, "error_rate")) <=
				number(c, get(budgets, "max_error_fraction")),
				"error stop budget exceeded",
			)
			processes := make(O)
			for role in ([]string {
					"host",
					"generator",
				}) {processes[role] = sample_summary(c, samples, role, whole(c, get(run, fmt.aprintf("%s_pid", role)), 1), start, end)}
			if c.failure != "" {
				return N()
			}
			measured["run_id"] = get(run, "id"); measured["phase"] = S(phase)
			measured["processes"] = processes
			measured["state_before"] = get(cell, "state_before")
			measured["state_after"] = get(cell, "state_after")
			append(&measurements, measured); run_rows[idx] = measured
			group := fmt.aprintf("%s/%s/%d/%s/%s", runtime, protocol, payload, workload, phase)
			list := groups[group]; append(&list, measured); groups[group] = list
			group_keys[group] = A{S(runtime), S(protocol), I(payload), S(workload), S(phase)}
		}
		validate_growth(c, run, cells)
		stopped := get(run, "stopped")
		require(
			c,
			text(c, get(stopped, "runtime")) == runtime &&
			whole(c, get(stopped, "active_connections")) == 0 &&
			flag(c, get(stopped, "clean_shutdown")),
			"unclean shutdown/outstanding connections",
		)
		growth := make(O); growth["run_id"] = get(run, "id")
		for k, v in object(c, get(run, "growth")) {growth[k] = v}; append(&growths, growth)
		before, after := run_rows[0], run_rows[5]
		deltas := make(O)
		for name in ([]string {
				"bookkeeping_storage_bytes",
				"allocator_live_bytes",
				"allocator_peak_live_bytes",
			}) {
			a, b := get(get(before, "state_after"), name), get(get(after, "state_after"), name)
			if integer(a) && integer(b) {
				deltas[name] = I(i64(b.(json.Integer)) - i64(a.(json.Integer)))
			}
		}
		before_rate, before_p99 :=
			number(c, get(before, "throughput")), number(c, get(before, "p99_ns"))
		rate := F(number(c, get(after, "throughput")) / before_rate) if before_rate != 0 else N()
		p99 := F(number(c, get(after, "p99_ns")) / before_p99) if before_p99 != 0 else N()
		rss0 := whole(c, get(get(get(before, "processes"), "host"), "sampled_max_rss_bytes"))
		rss1 := whole(c, get(get(get(after, "processes"), "host"), "sampled_max_rss_bytes"))
		append(
			&comparisons,
			O {
				"run_id" = get(run, "id"),
				"throughput_ratio" = rate,
				"p99_ratio" = p99,
				"host_sampled_max_rss_delta_bytes" = I(rss1 - rss0),
				"owned_state_deltas" = deltas,
			},
		)
		if c.failure != "" {
			return N()
		}
	}
	variance := make(A, 0, len(groups)); keys := make([dynamic]string)
	for key in groups {append(&keys, key)}; slice.sort(keys[:])
	for key in keys {
		group := groups[key]; metrics := make(O); unavailable := make(O)
		for name in ([]string{"throughput", "p50_ns", "p95_ns", "p99_ns", "error_rate"}) {
			values := make([]f64, len(group))
			for row, i in group {values[i] = number(c, get(row, name))}
			metrics[name] = Distribution(values)
		}
		for role in ([]string{"host", "generator"}) {
			for name in ([]string {
					"cpu_one_core_percent",
					"sampled_max_rss_bytes",
					"sampled_max_physical_footprint_bytes",
					"os_threads_max",
				}) {
				values := make([]f64, len(group))
				for row, i in group {
					values[i] = number(c, get(get(get(row, "processes"), role), name))
				}
				metrics[fmt.aprintf("%s.%s", role, name)] = Distribution(values)
			}
		}
		for moment in ([]string{"state_before", "state_after"}) {
			for name in ([]string {
					"task_capacity",
					"io_capacity",
					"registered_tasks",
					"retiring_tasks",
					"ready_tasks",
					"running_callbacks",
					"io_reserved",
					"bookkeeping_storage_bytes",
					"allocator_live_bytes",
					"allocator_peak_live_bytes",
					"allocator_backend_retained_bytes",
				}) {
				values := make([]f64, len(group)); valid := true; reasons := make(map[string]bool)
				for row, i in group {
					state := get(row, moment); value := get(state, name)
					if integer(value) {
						values[i] = number(c, value)
					} else {
						valid = false
					}
					reason := get(get(state, "metrics_not_applicable"), name)
					reasons[text(c, reason) if !is_null(reason) else "not exposed by this runtime"] =
						true
				}
				label := fmt.aprintf("%s.%s", moment, name)
				if valid {
					metrics[label] = Distribution(values)
				} else {
					names := make([dynamic]string)
					for reason_text in reasons {append(&names, reason_text)}; slice.sort(names[:])
					entries := make(A, 0, len(names))
					for reason_text in names {append(&entries, S(reason_text))}
					unavailable[label] = entries
				}
			}
		}
		append(
			&variance,
			O{"cell" = group_keys[key], "metrics" = metrics, "unavailable_metrics" = unavailable},
		)
	}
	return O {
		"acceptance" = B(true),
		"parity_claim" = B(false),
		"regression_claim" = B(false),
		"percentile_method" = S("nearest-rank"),
		"latency_mode" = S("closed-loop, no coordinated-omission correction"),
		"runs" = I(i64(len(seen))),
		"cells" = I(i64(len(measurements))),
		"measurements" = measurements,
		"variance" = variance,
		"growths" = growths,
		"low_load_after_growth" = comparisons,
	}
}

Inspect_Report :: proc(path: string) -> (json.Value, string) {
	previous := context
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	defer mem.dynamic_arena_destroy(&arena)
	context.allocator = mem.dynamic_arena_allocator(&arena)
	defer context = previous
	c: Check
	result := inspect(&c, path)
	if c.failure != "" {
		return N(), c.failure
	}
	copied := clone_into(result, previous.allocator)
	if is_null(copied) {
		return N(), "summary allocation failed"
	}
	return copied, ""
}
Validate_Report :: Inspect_Report
