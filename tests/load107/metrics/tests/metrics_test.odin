#+feature dynamic-literals
package metrics_test

import m ".."
import "core:encoding/json"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:strings"
import "core:testing"

Fixture :: struct {
	root:             string,
	report:           m.V,
	output_allocator: mem.Allocator,
}
put :: proc(v: m.V, key: string, value: m.V) {
	o := v.(m.O)
	o[key] = value
}
arr :: proc(v: m.V) -> m.A {
	return v.(m.A)
}
obj :: proc(v: m.V) -> m.O {
	return v.(m.O)
}
get :: m.get
I :: m.I
S :: m.S
B :: m.B
N :: m.N
save :: proc(path: string, v: m.V) {
	bytes, e := json.marshal(v)
	assert(e == nil)
	write_error := os.write_entire_file(path, bytes)
	assert(write_error == nil)
}
rows_file :: proc(root, name: string, rows: m.A) -> string {
	b: strings.Builder
	strings.builder_init(&b)

	for row in rows {
		bytes, e := json.marshal(row)
		assert(e == nil)
		strings.write_bytes(&b, bytes)
		strings.write_byte(&b, '\n')
	}

	path := fmt.aprintf("%s/%s", root, name)
	write_error := os.write_entire_file(path, strings.to_string(b))
	assert(write_error == nil)

	return m.hash(transmute([]u8)strings.to_string(b))
}
state :: proc(runtime: string, connections: i64, index: int) -> m.V {
	na := m.O {
		"allocator_backend_retained_bytes" = S("backend opaque"),
	}

	out := m.O {
		"runtime"                          = S(runtime),
		"active_connections"               = I(connections),
		"workers_configured"               = I(2),
		"allocator_live_bytes"             = I(100),
		"allocator_peak_live_bytes"        = I(200),
		"allocator_backend_retained_bytes" = N(),
		"allocator_metric_scope"           = S("tracked runtime grants"),
		"metrics_not_applicable"           = na,
	}

	for key in m.OPAQUE {
		out[key] = I(0) if runtime == "odin" else N()

		if runtime != "odin" {
			na[key] = S("runtime opaque")
		}
	}

	if runtime == "odin" {
		out["io_reserved"] = I(connections + 1)
		out["io_capacity"] = I(33 if index < 2 else 65)
		out["task_capacity"] = I(36 if index < 2 else 68)
		out["registered_tasks"] = I(connections + 1)
	}

	out["metrics_not_applicable"] = na

	return out
}
copy_witness :: proc(v: m.V) -> m.V {
	o := make(m.O)

	for k, value in obj(v) {
		o[k] = value
	}

	return o
}

fixture :: proc(allocator: mem.Allocator) -> Fixture {
	root, e := os.make_directory_temp("", "load107-native-", context.allocator)
	assert(e == nil)
	write_error := os.write_entire_file(fmt.aprintf("%s/source.txt", root), "fixed source witness\n")
	assert(write_error == nil)
	witness := m.O {
		"path"   = S("source.txt"),
		"sha256" = S(m.hash(transmute([]u8)string("fixed source witness\n"))),
	}

	samples := make(m.A, 0, 740)

	for i in 1 ..< 371 {
		for role, index in ([]string{"host", "generator"}) {
			append(
				&samples,
				m.O {
					"schema_version" = I(1),
					"role" = S(role),
					"pid" = I(11 + i64(index)),
					"process_start_abstime" = I(123),
					"sample_ns" = I(i64(i) * 50000000),
					"user_cpu_ticks" = I(i64(i) * 100),
					"system_cpu_ticks" = I(i64(i) * 20),
					"timebase_numer" = I(1),
					"timebase_denom" = I(1),
					"user_cpu_ns" = I(i64(i) * 100),
					"system_cpu_ns" = I(i64(i) * 20),
					"rss_bytes" = I(4096),
					"physical_footprint_bytes" = I(8192),
					"os_threads" = I(3),
				},
			)
		}
	}

	_ = rows_file(root, "samples.jsonl", samples)
	hashes := make(map[string]string)

	for payload in ([]i64{1024, 65536}) {
		for workload in ([]string{"cheap", "mixed"}) {
			rows := make(m.A, 0, 10)

			for i in 0 ..< 10 {
				append(
					&rows,
					m.O {
						"id" = I(i64(i)),
						"connection" = I(0),
						"sequence" = I(i64(i)),
						"route" = S("block" if workload == "mixed" && i == 0 else "cheap"),
						"scheduled_ns" = I(i64(i) * 100),
						"start_ns" = I(i64(i) * 100 + 1),
						"end_ns" = I(i64(i) * 100 + 11),
						"bytes_expected" = I(payload),
						"bytes_received" = I(payload),
						"error" = S(""),
						"payload_ok" = B(true),
					},
				)
			}

			name := fmt.aprintf("%d-%s.jsonl", payload, workload)
			hashes[name] = rows_file(root, name, rows)
		}
	}

	runs := make(m.A, 0, 72)
	phases, connections := m.PHASES, m.CONNECTIONS

	for runtime in ([]string{"odin", "go", "tokio"}) {
		for protocol in ([]string{"tcp", "http1"}) {
			for payload in ([]i64{1024, 65536}) {
				for workload in ([]string{"cheap", "mixed"}) {
					for repetition in 0 ..< 3 {
						cells := make(m.A, 0, 6)

						for phase, index in phases {
							path := fmt.aprintf("%d-%s.jsonl", payload, workload)
							append(
								&cells,
								m.O {
									"phase" = S(phase),
									"connections" = I(connections[index]),
									"start_ns" = I(i64(index) * 3000000000 + 100000000),
									"end_ns" = I(i64(index) * 3000000000 + 2400000000),
									"measurement_elapsed_ns" = I(2000000000),
									"measurement_start_ack_ns" = I(i64(index) * 3000000000 + 200000000),
									"measurement_start_ack" = m.O {
										"phase" = S(phase),
										"measurement_start_ns" = I(0),
										"requested_duration_ns" = I(2000000000),
									},
									"generator_summary" = m.O {
										"measurement_start_ns" = I(0),
										"measurement_end_ns" = I(2000000000),
										"elapsed_ns" = I(2000000000),
										"requests" = I(10),
										"error_count" = I(0),
									},
									"requests_path" = S(path),
									"requests_sha256" = S(hashes[path]),
									"state_before" = state(runtime, connections[index], index),
									"state_after" = state(runtime, connections[index], index),
								},
							)
						}

						growth := m.O {
							"applicable" = B(runtime == "odin"),
							"error" = S(""),
							"command_start_ns" = I(6600000000),
							"command_end_ns" = I(6700000000),
							"reason" = S("runtime opaque"),
							"before" = m.O{"tasks" = I(36), "io" = I(33)},
							"after" = m.O{"tasks" = I(68), "io" = I(65)},
							"metrics" = m.O {
								"changed" = B(true),
								"reactor_wait_ns" = I(1),
								"scheduler_wait_ns" = I(1),
								"both_locked_ns" = I(10),
								"allocation_ns" = I(2),
								"copy_commit_ns" = I(3),
								"free_ns" = I(2),
								"total_ns" = I(12),
								"copied_ready_bytes" = I(8),
								"copied_io_bytes" = I(64),
								"copied_free_index_bytes" = I(8),
								"initialized_io_slots" = I(32),
								"initialized_free_indices" = I(32),
							},
						}

						append(
							&runs,
							m.O {
								"id" = S(fmt.aprintf("%d", len(runs))),
								"runtime" = S(runtime),
								"protocol" = S(protocol),
								"payload" = I(payload),
								"workload" = S(workload),
								"repetition" = I(i64(repetition)),
								"host_pid" = I(11),
								"generator_pid" = I(12),
								"samples_path" = S("samples.jsonl"),
								"growth" = growth,
								"cells" = cells,
								"ready" = m.O {
									"runtime" = S(runtime),
									"protocol" = S(protocol),
									"payload" = I(payload),
									"workers" = I(2),
									"initial_capacity" = I(32),
									"max_connections" = I(64),
								},
								"stopped" = m.O {
									"runtime" = S(runtime),
									"active_connections" = I(0),
									"clean_shutdown" = B(true),
								},
							},
						)
					}
				}
			}
		}
	}

	binaries := m.O {
		"odin"      = copy_witness(witness),
		"go"        = copy_witness(witness),
		"tokio"     = copy_witness(witness),
		"generator" = copy_witness(witness),
	}

	report := m.O {
		"schema_version" = I(1),
		"complete" = B(true),
		"repetitions" = I(3),
		"clock" = S("python.monotonic_ns"),
		"request_clock" = S("go.monotonic_since_process_start_ns"),
		"boundary_method" = S("python-command-to-measured-line"),
		"inputs" = m.A{copy_witness(witness)},
		"inputs_unchanged" = B(true),
		"compiler" = witness,
		"binaries" = binaries,
		"tool_binaries" = m.O {
			"go" = copy_witness(witness),
			"cargo" = copy_witness(witness),
			"rustc" = copy_witness(witness),
		},
		"dependency_inputs" = m.A{copy_witness(witness)},
		"runs" = runs,
		"budgets" = m.O {
			"initial_capacity" = I(32),
			"max_connections" = I(64),
			"workers" = I(2),
			"think_us" = I(1000),
			"request_timeout_ms" = I(5000),
			"blocking_us" = I(2000),
			"sample_interval_ms" = I(50),
			"duration_ms" = I(2000),
			"warmup_ms" = I(250),
			"max_error_fraction" = m.F(.1),
		},
	}

	return {root, report, allocator}
}

inspect_case :: proc(t: ^testing.T, f: ^Fixture, accept: bool) -> m.V {
	path := fmt.aprintf("%s/report.json", f.root)
	save(path, f.report)
	old := context
	context.allocator = f.output_allocator
	defer context = old
	summary, failure := m.Inspect_Report(path)
	testing.expect(t, (failure == "") == accept, failure)

	if !accept {
		if failure == "" {
			json.destroy_value(summary)
		}; return N()
	}

	return summary
}

case_run :: proc(t: ^testing.T, kind: int) {
	previous := context
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	context.allocator = mem.dynamic_arena_allocator(&arena)
	defer {
		context = previous
		mem.dynamic_arena_destroy(&arena)
	}

	f := fixture(previous.allocator)
	defer os.remove_all(f.root)
	runs := arr(get(f.report, "runs"))
	run := runs[0]
	cells := arr(get(run, "cells"))
	cell := cells[0]

	switch kind {
	case 0:
		summary := inspect_case(t, &f, true)
		defer json.destroy_value(summary, allocator = previous.allocator)

		if _, valid := summary.(m.O); !valid {
			return
		}

		testing.expect_value(t, m.whole(&m.Check{}, get(summary, "runs")), i64(72))
		testing.expect_value(t, m.whole(&m.Check{}, get(summary, "cells")), i64(432))
		measured := arr(get(summary, "measurements"))
		testing.expect_value(t, m.number(&m.Check{}, get(measured[0], "throughput")), f64(5))
		variance := arr(get(summary, "variance"))
		testing.expect(t, "host.cpu_one_core_percent" in obj(get(variance[0], "metrics")))
		testing.expect_value(t, len(arr(get(summary, "growths"))), 72)
		low := arr(get(summary, "low_load_after_growth"))
		testing.expect_value(t, len(low), 72)
		testing.expect_value(t, m.number(&m.Check{}, get(low[0], "throughput_ratio")), f64(1))
		testing.expect(t, !bool(get(summary, "parity_claim").(json.Boolean)))
	case 1:
		put(f.report, "complete", B(false))
		_ = inspect_case(t, &f, false)
	case 2:
		put(f.report, "repetitions", I(2))
		_ = inspect_case(t, &f, false)
	case 3:
		shortened := runs
		resize(&shortened, len(shortened) - 1)
		put(f.report, "runs", shortened)
		_ = inspect_case(t, &f, false)
	case 4:
		put(arr(get(f.report, "inputs"))[0], "sha256", S(strings.repeat("0", 64)))
		_ = inspect_case(t, &f, false)
	case 5:
		put(get(get(f.report, "tool_binaries"), "cargo"), "sha256", S(strings.repeat("0", 64)))
		_ = inspect_case(t, &f, false)
	case 6:
		put(arr(get(f.report, "dependency_inputs"))[0], "sha256", S(strings.repeat("0", 64)))
		_ = inspect_case(t, &f, false)
	case 7:
		put(get(cell, "measurement_start_ack"), "phase", S("other"))
		_ = inspect_case(t, &f, false)
	case 8:
		put(cell, "measurement_start_ack_ns", I(0))
		_ = inspect_case(t, &f, false)
	case 9:
		put(get(cell, "measurement_start_ack"), "measurement_start_ns", I(1))
		_ = inspect_case(t, &f, false)
	case 10:
		put(get(cell, "generator_summary"), "measurement_start_ns", I(100))
		_ = inspect_case(t, &f, false)
	case 11:
		put(get(cell, "generator_summary"), "measurement_end_ns", I(999))
		_ = inspect_case(t, &f, false)
	case 12:
		put(get(cell, "generator_summary"), "elapsed_ns", I(1))
		_ = inspect_case(t, &f, false)
	case 13:
		put(get(cell, "generator_summary"), "requests", I(9))
		_ = inspect_case(t, &f, false)
	case 14:
		put(get(cell, "generator_summary"), "error_count", I(1))
		_ = inspect_case(t, &f, false)
	case 15:
		put(get(cell, "generator_summary"), "aborted", B(true))
		_ = inspect_case(t, &f, false)
	case 16:
		put(cells[2], "measurement_start_ack_ns", I(6650000000))
		_ = inspect_case(t, &f, false)
	case 17:
		put(get(get(run, "growth"), "after"), "io", I(33))
		_ = inspect_case(t, &f, false)
	case 18:
		put(get(run, "growth"), "command_start_ns", I(1))
		_ = inspect_case(t, &f, false)
	case 19:
		put(get(get(run, "growth"), "metrics"), "copied_io_bytes", I(0))
		_ = inspect_case(t, &f, false)
	case 20:
		put(get(cells[5], "state_after"), "io_capacity", I(33))
		_ = inspect_case(t, &f, false)
	case 21:
		put(get(cell, "state_after"), "active_connections", I(0))
		_ = inspect_case(t, &f, false)
	case 22:
		foreign_cells := arr(get(runs[24], "cells"))
		put(get(foreign_cells[0], "state_before"), "io_capacity", I(0))
		_ = inspect_case(t, &f, false)
	case 23:
		witness := get(f.report, "compiler")
		put(f.report, "schema_version", I(2))
		put(f.report, "clock", S("odin.monotonic_ns"))
		put(f.report, "request_clock", S("odin.monotonic_since_process_start_ns"))
		put(f.report, "boundary_method", S("odin-command-to-measured-line"))
		put(f.report, "references_external", B(true))
		put(f.report, "tool_binaries", m.O{"odin" = witness, "go" = witness, "tokio" = witness})
		put(f.report, "dependency_inputs", m.A{})
		put(f.report, "reference_commands", m.O{"go" = witness, "tokio" = witness})
		summary := inspect_case(t, &f, true)
		defer json.destroy_value(summary, allocator = previous.allocator)
	case 24:
		check: m.Check
		rows := m.read_rows(&check, fmt.aprintf("%s/1024-cheap.jsonl", f.root))
		put(rows[0], "end_ns", I(2000000001))
		digest := rows_file(f.root, "outside.jsonl", rows)
		put(cell, "requests_path", S("outside.jsonl"))
		put(cell, "requests_sha256", S(digest))
		_ = inspect_case(t, &f, false)
	}
}

@(test)
complete_matrix_and_variance :: proc(t: ^testing.T) {
	case_run(t, 0)
}
@(test)
incomplete_matrix_rejected :: proc(t: ^testing.T) {
	for n in 1 ..= 3 {
		case_run(t, n)
	}
}
@(test)
input_hash_rejected :: proc(t: ^testing.T) {
	case_run(t, 4)
}
@(test)
tool_dependency_hash_rejected :: proc(t: ^testing.T) {
	for n in 5 ..= 6 {
		case_run(t, n)
	}
}
@(test)
acknowledgement_windows_and_denominators :: proc(t: ^testing.T) {
	for n in 7 ..= 16 {
		case_run(t, n)
	}
}
@(test)
growth_and_drain_constraints :: proc(t: ^testing.T) {
	for n in 17 ..= 21 {
		case_run(t, n)
	}
}
@(test)
opaque_metrics_not_fabricated :: proc(t: ^testing.T) {
	case_run(t, 22)
}
@(test)
native_clock_external_reference_schema :: proc(t: ^testing.T) {
	case_run(t, 23)
}
@(test)
fresh_hash_does_not_hide_out_of_window_rows :: proc(t: ^testing.T) {
	case_run(t, 24)
}
@(test)
nearest_rank_and_variance :: proc(t: ^testing.T) {
	values: [100]f64

	for &value, i in values {
		value = f64(i + 1)
	}

	testing.expect_value(t, m.Percentile(values[:], .5), f64(50))
	testing.expect_value(t, m.Percentile(values[:], .95), f64(95))
	testing.expect_value(t, m.Percentile(values[:], .99), f64(99))
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	old := context
	context.allocator = mem.dynamic_arena_allocator(&arena)
	defer {
		context = old
		mem.dynamic_arena_destroy(&arena)
	}

	result := m.Distribution([]f64{1, 1, 100})
	check: m.Check
	testing.expect(t, m.number(&check, get(result, "cv")) > 1)
}
