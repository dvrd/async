package main

import metrics "../load107/metrics"
import j "core:encoding/json"
import "core:fmt"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:sys/posix"
import "core:time"

load_settled :: proc(state: j.Value, runtime: string, count: int) -> bool {
	if integer(get(state, "active_connections")) != i64(count) {
		return false
	}

	if runtime == "odin" {
		return(
			integer(get(state, "registered_tasks")) == i64(count + 1) &&
			integer(get(state, "retiring_tasks")) == 0 &&
			integer(get(state, "io_reserved")) == i64(count + 1) \
		)
	}

	return true
}
load_wait :: proc(host: ^Child, runtime: string, count: int) -> j.Value {
	until := now_ns() + 10 * i64(time.Second)

	for {
		state := child_ask(host, "p", "state")

		if load_settled(state, runtime, count) {
			return state
		}; j.destroy_value(state)
		require(now_ns() < until, "host connection count did not settle")
		time.sleep(20 * time.Millisecond)
	}
}
load_run :: proc(
	directory, runtime, protocol, workload: string,
	payload, repetition: int,
	binaries: j.Object,
	report: ^j.Object,
	duration, warmup: i64,
) {
	id := fmt.tprintf("%s-%d-%s-r%d-%s", protocol, payload, workload, repetition, runtime)
	folder := join(directory, id)
	require(os.make_directory(folder) == nil, "fresh run folder required")
	row := object()
	put(&row, "id", S(id))
	put(&row, "runtime", S(runtime))
	put(&row, "protocol", S(protocol))
	put(&row, "payload", I(i64(payload)))
	put(&row, "workload", S(workload))
	put(&row, "repetition", I(i64(repetition)))
	cells := array()
	put(&row, "cells", cells)
	runs := report^["runs"].(j.Array)
	append(&runs, row)
	report^["runs"] = runs
	host := child_start(
		{
			text(get(binaries[runtime], "path")),
			"--protocol",
			protocol,
			"--payload",
			fmt.tprintf("%d", payload),
			"--workers",
			"2",
			"--capacity",
			"32",
		},
		folder,
		"host",
	); defer child_stop(host)
	ready := child_receive(host, "ready")
	put(&row, "ready", ready)
	put(&row, "host_pid", I(i64(host.process.pid)))
	generator := child_start(
		{
			text(get(binaries["generator"], "path")),
			"generator",
			"--port",
			fmt.tprintf("%d", integer(get(ready, "port"))),
			"--protocol",
			protocol,
			"--payload",
			fmt.tprintf("%d", payload),
		},
		folder,
		"generator",
	); defer child_stop(generator)
	put(&row, "generator_ready", child_receive(generator, "ready"))
	put(&row, "generator_pid", I(i64(generator.process.pid)))
	samples := join(folder, "samples.jsonl")
	put(&row, "samples_path", S(samples))
	sampler, se := metrics.Start(host.process.pid, generator.process.pid, samples)
	require(se == "", se)
	phase_counts := metrics.CONNECTIONS
	for phase, index in metrics.PHASES {
		count := int(phase_counts[index])
		connections := child_ask(
			generator,
			fmt.tprintf("%s %d", "drain" if index == 5 else "set", count),
			"connections",
		)
		require(integer(get(connections, "connections")) == i64(count), "generator connection admission")
		j.destroy_value(connections)
		before := load_wait(host, runtime, count)
		requests := join(folder, fmt.tprintf("%s-requests.jsonl", phase))
		cell := object()
		put(&cell, "phase", S(phase))
		put(&cell, "connections", I(i64(count)))
		put(&cell, "state_before", before)
		put(&cell, "requests_path", S(requests))
		put(&cell, "request_clock", S("odin.monotonic_since_process_start_ns"))
		put(&cell, "boundary_method", S("odin-command-to-measured-line"))
		append(&cells, cell)
		row["cells"] = cells
		command := object()
		put(&command, "phase", S(phase))
		put(&command, "duration_ms", I(duration))
		put(&command, "warmup_ms", I(warmup))
		put(&command, "think_us", I(1000))
		put(&command, "mixed", B(workload == "mixed"))
		put(&command, "output", S(requests))
		bytes := json_bytes(command)
		put(&cell, "start_ns", I(now_ns()))
		child_send(generator, fmt.tprintf("measure %s", string(bytes)))
		delete(bytes)
		j.destroy_value(command)
		put(&cell, "measurement_start_ack", child_receive(generator, "measuring"))
		put(&cell, "measurement_start_ack_ns", I(now_ns()))

		if index == 2 {
			time.sleep(time.Duration(min(500, duration / 2)) * time.Millisecond)
			began := now_ns()
			growth := child_ask(host, "g64", "growth").(j.Object)
			put(&growth, "command_start_ns", I(began))
			put(&growth, "command_end_ns", I(now_ns()))
			put(&row, "growth", growth)
		}

		measured := child_receive(generator, "measured", time.Duration(duration) * time.Millisecond + 15 * time.Second)
		put(&cell, "end_ns", I(now_ns())); put(&cell, "generator_summary", measured)
		put(&cell, "measurement_elapsed_ns", get(measured, "elapsed_ns"))
		put(&cell, "state_after", child_ask(host, "p", "state"))
		put(&cell, "requests_sha256", j.String(sha(requests)))
		cells[len(cells) - 1] = cell
		row["cells"] = cells
		runs[len(runs) - 1] = row
		report^["runs"] = runs
		save(option("--report"), report^)
		require(
			!boolean(get(measured, "aborted")) &&
			integer(get(measured, "payload_error_count")) == 0 &&
			integer(get(measured, "error_count")) * 10 <= integer(get(measured, "requests")),
			"generator aborted, corruption or >10% errors",
		)
		fmt.printf("%s %s collected\n", id, phase)
	}
	connections := child_ask(generator, "drain 0", "connections")
	j.destroy_value(connections)
	state := load_wait(host, runtime, 0)
	j.destroy_value(state)
	stop_error := metrics.Stop(sampler)
	require(stop_error == "", stop_error)
	put(&row, "generator_stopped", child_ask(generator, "stop", "stopped"))
	put(&row, "stopped", child_ask(host, "s", "stopped"))
	child_finish(generator)
	child_finish(host)
	runs[len(runs) - 1] = row
	report^["runs"] = runs
}
load_main :: proc() {
	path := option("--report")
	require(path != "", "--report required")
	directory := filepath.dir(path)
	require(!os.exists(path) && !os.exists(directory), "fresh report directory required")
	require(os.make_directory_all(directory) == nil, "report directory creation")
	repetitions := int(number("--repetitions", 3))
	duration, warmup := number("--duration-ms", 2000), number("--warmup-ms", 250)
	smoke := flag("--smoke")
	require(!flag("--smoke-all") || smoke, "--smoke-all requires --smoke")
	require(
		repetitions >= 1 &&
		repetitions <= 4096 &&
		duration >= 1 &&
		duration <= 60000 &&
		warmup >= 0 &&
		warmup <= 10000,
		"load bounds",
	)
	require(
		smoke || (repetitions >= 3 && duration >= 2000 && warmup >= 250),
		"acceptance requires 3 repetitions, 2-second phases and 250ms warmup",
	)
	go_ref, tokio_ref := option("--reference-go"), option("--reference-tokio")
	require(
		go_ref != "" && tokio_ref != "",
		"independently supplied --reference-go and --reference-tokio host binaries required",
	)
	core := option("--core-root")

	if core == "" {
		out := run({compiler(), "root"}, directory, "compiler-root")
		core = strings.clone(strings.trim_space(out))
		delete(out)
	}

	shared := option("--shared-root")
	require(shared != "", "--shared-root required")
	inputs := manifest({ROOT, join(shared, "async"), join(shared, "http"), join(core, "core"), join(core, "base")})
	// De-duplicate paths when operating directly in the canonical async repository.
	unique := array()
	seen := make(map[string]bool)

	for item in inputs {
		key := text(get(item, "path"))

		if seen[key] {
			j.destroy_value(item)
		} else {
			seen[key] = true
			append(&unique, item)
		}
	}; delete(inputs); delete(seen); inputs = unique
	disk: posix.statvfs_t
	folder_c := strings.clone_to_cstring(directory, context.temp_allocator)
	require(posix.statvfs(folder_c, &disk) == .OK, "disk budget probe")
	estimated := i64(20) * (1 << 30) * i64(repetitions) / 3 * duration / 2000
	free_bytes := i64(disk.f_bavail) * i64(disk.f_frsize)
	require(smoke || free_bytes >= estimated + 2 * (1 << 30), "insufficient space for lossless evidence")
	report := object()
	watch_report(cast(rawptr)&report, path)
	defer j.destroy_value(report)
	defer save(path, report)
	put(&report, "host", S(fmt.tprintf("%v/%v", ODIN_OS, ODIN_ARCH)))
	environment := object()
	put(&environment, "architecture", S(fmt.tprintf("%v", ODIN_ARCH)))
	put(&environment, "logical_cpus", I(i64(os.get_processor_core_count())))
	put(&environment, "monotonic_clock", S("Odin time.tick_now (Darwin CLOCK_MONOTONIC_RAW nanoseconds)"))
	put(&report, "environment", environment)
	put(&report, "schema_version", I(2))
	put(&report, "complete", B(false))
	put(&report, "acceptance", B(false))
	put(&report, "references_external", B(true))
	put(&report, "repetitions", I(i64(repetitions)))
	put(&report, "clock", S("odin.monotonic_ns"))
	put(&report, "request_clock", S("odin.monotonic_since_process_start_ns"))
	put(&report, "boundary_method", S("odin-command-to-measured-line"))
	put(&report, "inputs", inputs)
	put(&report, "dependency_inputs", array())
	put(&report, "compiler", witness(compiler()))
	put(&report, "runs", array())
	budgets := object()

	for b in ([]struct {
			key:   string,
			value: i64,
		} {
			{"initial_capacity", 32},
			{"max_connections", 64},
			{"workers", 2},
			{"duration_ms", duration},
			{"warmup_ms", warmup},
			{"think_us", 1000},
			{"request_timeout_ms", 5000},
			{"blocking_us", 2000},
			{"sample_interval_ms", 50},
		}) {put(&budgets, b.key, I(b.value))}; put(&budgets, "max_error_fraction", N(.1))
	put(&report, "budgets", budgets)
	disk_budget := object()
	put(&disk_budget, "free_bytes_before", I(free_bytes))
	put(&disk_budget, "estimated_raw_bytes", I(estimated))
	put(&report, "disk_budget", disk_budget)
	limitations := array()

	for item in ([]string {
			"Closed-loop coordinated omission",
			"Same-host generator may limit offered load",
			"TCP/HTTP1 only; no TLS measurements",
			"Collection establishes no performance parity or regression claim",
			"Go/Tokio reference source and toolchain are supplied independently",
		}) {append(&limitations, S(item))}; put(&report, "limitations", limitations)
	bin := join(directory, "bin")
	require(os.make_directory(bin) == nil, "binary folder")
	odin := join(bin, "odin")
	run(
		{
			compiler(),
			"build",
			join(ROOT, "tests/load107"),
			"-o:speed",
			"-thread-count:1",
			"-warnings-as-errors",
			fmt.tprintf("-collection:shared=%s", shared),
			fmt.tprintf("-out:%s", odin),
		},
		directory,
		"build-host",
	)
	self, exe_error := os.get_executable_path(context.allocator)
	require(exe_error == nil, "self executable")
	defer delete(self)
	generator := join(bin, "generator")
	require(os.copy_file(generator, self) == nil, "generator binary copy")
	binaries := object()
	put(&binaries, "odin", witness(odin))
	put(&binaries, "generator", witness(generator))
	put(&binaries, "go", witness(go_ref))
	put(&binaries, "tokio", witness(tokio_ref))
	put(&report, "binaries", binaries)
	tools := object()
	put(&tools, "odin", witness(compiler()))
	put(&tools, "go", witness(go_ref))
	put(&tools, "tokio", witness(tokio_ref))
	put(&report, "tool_binaries", tools)
	refs := object()
	put(&refs, "go", witness(go_ref))
	put(&refs, "tokio", witness(tokio_ref))
	put(&report, "reference_commands", refs)

	for repetition in 0 ..< repetitions {
		configuration := 0

		for protocol in ([]string{"tcp", "http1"}) {
			for payload in ([]int{1024, 65536}) {
				for workload in ([]string{"cheap", "mixed"}) {
					if !smoke || flag("--smoke-all") || configuration == 0 {
						runtimes := [3]string{"odin", "go", "tokio"}

						for offset in 0 ..< 3 {
							runtime := runtimes[(configuration + repetition + offset) % 3]
							load_run(
								directory,
								runtime,
								protocol,
								workload,
								payload,
								repetition,
								binaries,
								&report,
								duration,
								warmup,
							)
						}
					}; configuration += 1
				}
			}
		}
	}

	verify_manifest(inputs)

	for _, item in binaries {
		require(sha(text(get(item, "path"))) == text(get(item, "sha256")), "binary changed")
	}

	put(&report, "inputs_unchanged", B(true))
	put(&report, "complete", B(!smoke))
	save(path, report)

	if !smoke {
		summary, error := metrics.Inspect_Report(path)
		require(error == "", error)
		defer j.destroy_value(summary); summary_path := join(directory, "summary.json")
		save(summary_path, summary)
		put(&report, "summary", witness(summary_path))
		put(&report, "acceptance", B(true))
	}

	result := object()
	defer j.destroy_value(result)
	put(&result, "report", S(path))
	put(&result, "acceptance", B(!smoke))
	emit("", result)
}
validate_main :: proc() {
	path := option("--report")
	require(path != "", "--report required")
	summary, error := metrics.Inspect_Report(path)
	require(error == "", error)
	defer j.destroy_value(summary); emit("", summary)

	if output := option("--summary"); output != "" {
		save(output, summary)
	}
}
