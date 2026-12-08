package main

// The HTTP/3 server cost benchmark (task load:h3-server-cost): builds a
// baseline and a candidate copy of the library with
// tests/load/h3_server_cost, runs each configuration on both, alternating
// which goes first, and writes the per-run rows and their medians.

import j "core:encoding/json"
import "core:fmt"
import "core:os"
import "core:path/filepath"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:time"

h3_cost_copies := [2]string{"baseline", "candidate"}

H3_Cost_Config :: struct {
	connections: int,
	held:        int,
	phases:      bool,
}

H3_Cost_Plan :: struct {
	configs:      [dynamic]H3_Cost_Config,
	rates:        []int,
	seconds:      int,
	idle_seconds: int,
	micro:        [dynamic]string,
}

h3_cost_numbers :: proc(name: string, fallback: []string, least, most: int) -> []int {
	words := argument_values(name, fallback)
	defer delete(words)
	values := make([]int, len(words))

	for word, index in words {
		value, valid := strconv.parse_int(word)
		require(valid && value >= least && value <= most, fmt.tprintf("%s: %d..%d required", name, least, most))
		values[index] = value
	}

	return values
}

h3_cost_rusage :: proc(server: ^Child) -> i64 {
	child_send(server, "r")
	line := child_line(server)
	defer delete(line)
	words := strings.fields(line)
	defer delete(words)
	require(len(words) == 3 && words[0] == "rusage", fmt.tprintf("unexpected server line: %s", line))
	user, user_valid := strconv.parse_i64(words[1])
	system, system_valid := strconv.parse_i64(words[2])
	require(user_valid && system_valid, "invalid rusage")

	return user + system
}

h3_cost_cycle :: proc(binary, copy, work: string, repetition: int, config: H3_Cost_Config, plan: ^H3_Cost_Plan) -> j.Object {
	label := fmt.tprintf(
		"%s-%d-n%d-m%d-%s",
		copy,
		repetition,
		config.connections,
		config.held,
		"phases" if config.phases else "plain",
	)
	command := []string{binary, "server", "phases"} if config.phases else []string{binary, "server"}
	server := child_start(command, work, fmt.tprintf("%s-server", label))
	defer child_stop(server)
	port := ready_port(server, "ready ")
	client := child_start(
		{
			binary,
			"client",
			fmt.tprintf("%d", port),
			fmt.tprintf("%d", config.connections),
			fmt.tprintf("%d", config.held),
		},
		work,
		fmt.tprintf("%s-client", label),
	)
	defer child_stop(client)
	setup := child_line(client, 600 * time.Second)
	require(setup == fmt.tprintf("setup %d", config.connections), fmt.tprintf("client setup: %s", setup))
	delete(setup)

	row := object()
	put(&row, "copy", S(copy))
	put(&row, "repetition", I(i64(repetition)))
	put(&row, "connections", I(i64(config.connections)))
	put(&row, "held_per_connection", I(i64(config.held)))
	put(&row, "phases", B(config.phases))

	// Let the setup's retransmissions and acknowledgements settle.
	time.sleep(time.Second)
	before := h3_cost_rusage(server)
	began := now_ns()
	time.sleep(time.Duration(plan.idle_seconds) * time.Second)
	after := h3_cost_rusage(server)
	put(&row, "idle_cpu_percent", N(f64(after - before) * 100 / (f64(now_ns() - began) / 1e3)))

	probes := array()

	for rate in plan.rates {
		before = h3_cost_rusage(server)
		child_send(client, fmt.tprintf("p %d %d", rate, plan.seconds))
		line := child_line(client, time.Duration(plan.seconds + 120) * time.Second)
		after = h3_cost_rusage(server)
		words := strings.fields(line)
		require(len(words) == 5 && words[0] == "probe", fmt.tprintf("unexpected client line: %s", line))
		values: [4]i64

		for &value, index in values {
			parsed, valid := strconv.parse_i64(words[index + 1])
			require(valid, "invalid probe line")
			value = parsed
		}

		delete(words)
		delete(line)
		count := max(values[0], 1)
		probe := object()
		put(&probe, "rate", I(i64(rate)))
		put(&probe, "requests", I(values[0]))
		put(&probe, "achieved_per_second", N(f64(values[0]) * 1e6 / f64(max(values[3], 1))))
		put(&probe, "p50_us", I(values[1]))
		put(&probe, "p99_us", I(values[2]))
		put(&probe, "server_cpu_us_per_request", N(f64(after - before) / f64(count)))
		append(&probes, probe)
	}

	put(&row, "probes", probes)
	child_send(client, "q")
	stopped := child_line(client)
	require(stopped == "stopped", "client stop marker")
	delete(stopped)
	child_finish(client)
	written, error := os.write(server.input, []u8{'s'})
	require(error == nil && written == 1, "server stop")
	stopped = child_line(server)
	require(stopped == "stopped", "server stop marker")
	delete(stopped)
	child_finish(server)

	return row
}

h3_cost_micro :: proc(binary, copy, work: string, repetition: int, plan: ^H3_Cost_Plan, rows: ^j.Array) {
	command := make([dynamic]string)
	defer delete(command)
	append(&command, binary, "micro")
	append(&command, ..plan.micro[:])
	output := run(command[:], work, fmt.tprintf("%s-%d-micro", copy, repetition), 1800 * time.Second)
	defer delete(output)
	lines := output
	done := false

	for line in strings.split_lines_iterator(&lines) {
		if line == "done" {
			done = true
			continue
		}

		words := strings.fields(line)
		defer delete(words)
		require(len(words) == 5 && words[0] == "micro", fmt.tprintf("unexpected micro line: %s", line))
		size, size_valid := strconv.parse_i64(words[2])
		ns, ns_valid := strconv.parse_f64(words[4])
		require(size_valid && ns_valid, "invalid micro line")
		row := object()
		put(&row, "copy", S(copy))
		put(&row, "repetition", I(i64(repetition)))
		put(&row, "op", S(words[1]))
		put(&row, "size", I(size))
		put(&row, "phases", B(words[3] == "1"))
		put(&row, "ns_per_op", N(ns))
		append(rows, row)
	}

	require(done, "micro run incomplete")
}

// Median, least and most of values.
h3_cost_spread :: proc(values: []f64) -> j.Object {
	slice.sort(values)
	out := object()
	put(&out, "median", N(values[len(values) / 2] if len(values) % 2 == 1 else (values[len(values) / 2 - 1] + values[len(values) / 2]) / 2))
	put(&out, "min", N(values[0]))
	put(&out, "max", N(values[len(values) - 1]))

	return out
}

h3_cost_median :: proc(spread: j.Value) -> f64 {
	value, _ := get(spread, "median").(j.Float)

	return f64(value)
}

// One summary entry per configuration and metric: both copies' spreads, and
// the ratio of their medians (candidate over baseline).
h3_cost_summary :: proc(report: ^j.Object, plan: ^H3_Cost_Plan) {
	summary := array()
	rows := report^["rows"].(j.Array)
	micro := report^["micro"].(j.Array)
	largest := 0.0

	entry :: proc(summary: ^j.Array, name: string, spreads: [2]j.Object, largest: ^f64) {
		out := object()
		put(&out, "metric", S(name))
		base, candidate := h3_cost_median(spreads[0]), h3_cost_median(spreads[1])
		put(&out, "baseline", spreads[0])
		put(&out, "candidate", spreads[1])
		ratio := candidate / base if base > 0 else 0
		put(&out, "candidate_over_baseline", N(ratio))
		append(summary, out)
		fmt.printf(
			"%-48s baseline %12.1f  candidate %12.1f  ratio %.2f\n",
			name,
			base,
			candidate,
			ratio,
		)
		if base > 0 && candidate > 0 {
			largest^ = max(largest^, ratio, 1 / ratio)
		}
	}

	for config in plan.configs {
		name := fmt.tprintf("n%d m%d %s", config.connections, config.held, "phases" if config.phases else "plain")
		metrics := make([dynamic]string)
		defer delete(metrics)
		append(&metrics, "idle_cpu_percent")
		for rate in plan.rates {
			append(&metrics, fmt.tprintf("r%d server_cpu_us_per_request", rate))
			append(&metrics, fmt.tprintf("r%d p50_us", rate))
			append(&metrics, fmt.tprintf("r%d p99_us", rate))
			append(&metrics, fmt.tprintf("r%d achieved_per_second", rate))
		}

		for metric in metrics {
			spreads: [2]j.Object

			for copy, index in h3_cost_copies {
				values := make([dynamic]f64)
				defer delete(values)

				for row in rows {
					if text(get(row, "copy")) != copy { continue }
					if integer(get(row, "connections")) != i64(config.connections) { continue }
					if integer(get(row, "held_per_connection")) != i64(config.held) { continue }
					if boolean(get(row, "phases")) != config.phases { continue }

					if metric == "idle_cpu_percent" {
						value, _ := get(row, metric).(j.Float)
						append(&values, f64(value))
						continue
					}

					parts := strings.fields(metric)
					defer delete(parts)
					rate, _ := strconv.parse_i64(parts[0][1:])

					for probe in get(row, "probes").(j.Array) {
						if integer(get(probe, "rate")) != rate { continue }
						#partial switch value in get(probe, parts[1]) {
						case j.Float:
							append(&values, f64(value))
						case j.Integer:
							append(&values, f64(value))
						}
					}
				}

				require(len(values) > 0, "summary without rows")
				spreads[index] = h3_cost_spread(values[:])
			}

			entry(&summary, fmt.tprintf("%s %s", name, metric), spreads, &largest)
		}
	}

	seen := make(map[string]bool)
	defer delete(seen)

	for row in micro {
		key := fmt.tprintf("micro %s %d %s", text(get(row, "op")), integer(get(row, "size")), "phases" if boolean(get(row, "phases")) else "plain")
		if seen[key] { continue }
		seen[strings.clone(key)] = true
		spreads: [2]j.Object

		for copy, index in h3_cost_copies {
			values := make([dynamic]f64)
			defer delete(values)

			for other in micro {
				if text(get(other, "copy")) != copy { continue }
				if text(get(other, "op")) != text(get(row, "op")) { continue }
				if integer(get(other, "size")) != integer(get(row, "size")) { continue }
				if boolean(get(other, "phases")) != boolean(get(row, "phases")) { continue }
				value, _ := get(other, "ns_per_op").(j.Float)
				append(&values, f64(value))
			}

			require(len(values) > 0, "micro summary without rows")
			spreads[index] = h3_cost_spread(values[:])
		}

		entry(&summary, key, spreads, &largest)
	}

	put(report, "summary", summary)
	put(report, "largest_copy_ratio", N(largest))
	fmt.printf("largest ratio between the copies' medians: %.2f\n", largest)
}

h3_cost_main :: proc() {
	baseline, candidate, path := option("--baseline"), option("--candidate", SOURCE), option("--report")
	require(baseline != "" && path != "", "--baseline and --report required")
	require_library_source("--baseline", baseline)
	require_library_source("--candidate", candidate)
	repetitions := int(number("--repetitions", 3))
	require(repetitions >= 3 && repetitions <= 100, "at least 3 bounded repetitions required")

	plan: H3_Cost_Plan
	connections := h3_cost_numbers("--connections", {"1", "64", "256"}, 1, 256)
	defer delete(connections)
	held := h3_cost_numbers("--held", {"0", "5"}, 0, 5)
	defer delete(held)
	phases := argument_values("--phases", {"off", "on"})
	defer delete(phases)
	plan.rates = h3_cost_numbers("--rates", {"200", "2000"}, 1, 100000)
	defer delete(plan.rates)
	plan.seconds = int(number("--seconds", 10))
	plan.idle_seconds = int(number("--idle-seconds", 5))
	require(plan.seconds >= 1 && plan.idle_seconds >= 1, "--seconds and --idle-seconds at least 1")
	defer delete(plan.configs)

	for n in connections {
		for m in held {
			for phase in phases {
				require(phase == "off" || phase == "on", "--phases takes off and on")
				append(&plan.configs, H3_Cost_Config{connections = n, held = m, phases = phase == "on"})
			}
		}
	}

	defer delete(plan.micro)
	for name in ([]string{"--micro-streams", "--micro-peers", "--micro-records", "--micro-ms"}) {
		if value := option(name); value != "" {
			append(&plan.micro, strings.concatenate({"--", name[len("--micro-"):]}), value)
		}
	}

	// One UDP socket per client connection, in the client.
	limits: posix.rlimit
	require(posix.getrlimit(.NOFILE, &limits) == .OK, "descriptor limit probe")
	required := u64(4096)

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
	defer save(path, report)
	put(&report, "complete", B(false))
	put(&report, "compiler", witness(compiler()))
	put(&report, "repetitions", I(i64(repetitions)))
	put(&report, "probe_seconds", I(i64(plan.seconds)))
	put(&report, "idle_seconds", I(i64(plan.idle_seconds)))
	put(&report, "rows", array())
	put(&report, "micro", array())
	put(
		&report,
		"caveats",
		S(
			"Loopback UDP on one host: the client and the server share the CPU, and the probe is one sequential request at a time, so achieved rates below the target mean the round trip bounds them. Server CPU is the server process's getrusage (user + system) over each probe run, divided by its requests, and over the idle window for idle_cpu_percent (of one core). connections counts the probe connection: connections - 1 idle ones each hold held_per_connection open requests (up to 4 tunnels and one unanswered GET). Micro timings are in-process with built Live values, not a live listener.",
		),
	)
	binaries: [2]string

	for source, index in ([]string{baseline, candidate}) {
		name := h3_cost_copies[index]
		// Each copy is its own shared collection, so its capsules resolve to it.
		collection := join(work, name)
		copied := join(collection, "async")
		copy_runtime(source, copied)
		entry := join(copied, "tests/load/h3_server_cost")
		require(os.make_directory_all(entry) == nil, "benchmark folder")
		require(
			os.copy_file(join(entry, "main.odin"), join(ROOT, "tests/load/h3_server_cost/main.odin")) == nil,
			"benchmark copy",
		)
		credentials := join(copied, "tests/testdata/credentials")
		require(os.make_directory_all(credentials) == nil, "credentials folder")

		for file in ([]string{"rsa2048-valid.pem", "rsa2048.pem"}) {
			require(
				os.copy_file(join(credentials, file), join(ROOT, fmt.tprintf("tests/testdata/credentials/%s", file))) == nil,
				"credentials copy",
			)
		}

		binaries[index] = strings.clone(join(work, fmt.tprintf("%s.bin", name)))
		output := run(
			{
				compiler(),
				"build",
				entry,
				"-o:speed",
				"-warnings-as-errors",
				fmt.tprintf("-collection:shared=%s", collection),
				fmt.tprintf("-out:%s", binaries[index]),
			},
			work,
			fmt.tprintf("build-%s", name),
			600 * time.Second,
		)
		delete(output)
	}

	defer for binary in binaries {
		delete(binary)
	}

	for repetition in 0 ..< repetitions {
		for offset in 0 ..< 2 {
			index := (repetition + offset) % 2
			micro := report["micro"].(j.Array)
			h3_cost_micro(binaries[index], h3_cost_copies[index], work, repetition, &plan, &micro)
			report["micro"] = micro
			save(path, report)
		}

		for config, number in plan.configs {
			for offset in 0 ..< 2 {
				index := (repetition + number + offset) % 2
				row := h3_cost_cycle(binaries[index], h3_cost_copies[index], work, repetition, config, &plan)
				rows := report["rows"].(j.Array)
				append(&rows, row)
				report["rows"] = rows
				save(path, report)
			}
		}
	}

	h3_cost_summary(&report, &plan)
	put(&report, "complete", B(true))
	fmt.printf(
		"%d configuration rows and %d micro rows saved to %s\n",
		len(report["rows"].(j.Array)),
		len(report["micro"].(j.Array)),
		path,
	)
}
