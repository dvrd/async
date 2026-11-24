#+feature dynamic-literals
package metrics_test

import m ".."
import "core:encoding/json"
import "core:mem"
import "core:os"
import "core:strings"
import "core:testing"
import "core:time"

request_rows :: proc() -> m.A {
	rows := make(m.A, 0, 2)

	for i in 0 ..< 2 {
		append(
			&rows,
			m.O {
				"id" = I(i64(i)),
				"connection" = I(0),
				"sequence" = I(i64(i)),
				"route" = S("cheap"),
				"scheduled_ns" = I(1),
				"start_ns" = I(2),
				"end_ns" = I(3),
				"bytes_expected" = I(1024),
				"bytes_received" = I(1024),
				"error" = S(""),
				"payload_ok" = B(true),
			},
		)
	}

	return rows
}

@(test)
raw_request_integrity_and_failed_latency :: proc(t: ^testing.T) {
	for kind in 0 ..< 8 {
		arena: mem.Dynamic_Arena
		mem.dynamic_arena_init(&arena)
		old := context
		context.allocator = mem.dynamic_arena_allocator(&arena)
		rows := request_rows()
		row := obj(rows[1])

		switch kind {
		case 0:
			row["id"] = I(0)
		case 1:
			row["sequence"] = I(0)
		case 2:
			row["payload_ok"] = B(false)
		case 3:
			row["bytes_received"] = I(1)
		case 4:
			row["end_ns"] = I(0)
		case 5:
			delete_key(&row, "error")
		case 6, 7:
			row["error"] = S("timeout")
			row["payload_ok"] = B(false)
			row["bytes_received"] = I(0)
			row["end_ns"] = I(100)
		}

		check: m.Check
		result := m.request_summary(&check, rows, 1024, "cheap", 100)
		testing.expect(t, (check.failure == "") == (kind >= 6), check.failure)

		if kind >= 6 && check.failure == "" {
			testing.expect_value(t, m.number(&check, get(result, "error_rate")), f64(.5))
			testing.expect_value(t, m.whole(&check, get(result, "requests")), i64(2))
			testing.expect_value(t, m.number(&check, get(result, "p99_ns")), f64(98))
		}

		context = old
		mem.dynamic_arena_destroy(&arena)
	}
}

sample_rows :: proc() -> m.A {
	rows := make(m.A, 0, 3)

	for i in 0 ..< 3 {
		append(
			&rows,
			m.O {
				"schema_version" = I(1),
				"role" = S("host"),
				"pid" = I(11),
				"process_start_abstime" = I(5),
				"user_cpu_ticks" = I(i64(i)),
				"system_cpu_ticks" = I(i64(i)),
				"timebase_numer" = I(1),
				"timebase_denom" = I(1),
				"sample_ns" = I(1 + i64(i) * 50000000),
				"user_cpu_ns" = I(i64(i)),
				"system_cpu_ns" = I(i64(i)),
				"rss_bytes" = I(4096),
				"physical_footprint_bytes" = I(4096),
				"os_threads" = I(2),
			},
		)
	}

	return rows
}

@(test)
process_identity_counters_coverage_and_scaling :: proc(t: ^testing.T) {
	for kind in 0 ..< 8 {
		arena: mem.Dynamic_Arena
		mem.dynamic_arena_init(&arena)
		old := context
		context.allocator = mem.dynamic_arena_allocator(&arena)
		rows := sample_rows()
		last := rows[2]
		start, end: i64 = 2, 99000000

		switch kind {
		case 0:
			put(last, "pid", I(12))
		case 1:
			put(last, "process_start_abstime", I(6))
		case 2:
			put(last, "user_cpu_ns", I(-1))
		case 3:
			put(last, "timebase_numer", I(125))
		case 4:
			put(last, "sample_ns", I(900000000))
		case 5:
			start = 0
			end = 200000000
		case 6:
			put(last, "user_cpu_ticks", I(0))
			put(last, "user_cpu_ns", I(0))
		case 7:
		}

		check: m.Check
		_ = m.sample_summary(&check, rows, "host", 11, start, end)
		testing.expect(t, (check.failure == "") == (kind == 7), check.failure)
		context = old
		mem.dynamic_arena_destroy(&arena)
	}
}

@(test)
go_exact_peak_requires_explanation :: proc(t: ^testing.T) {
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	old := context
	context.allocator = mem.dynamic_arena_allocator(&arena)
	defer {
		context = old
		mem.dynamic_arena_destroy(&arena)
	}

	value := state("go", 1, 0)
	put(value, "allocator_peak_live_bytes", N())
	na := obj(get(value, "metrics_not_applicable"))
	na["allocator_peak_live_bytes"] = S("MemStats has no exact peak")
	put(value, "metrics_not_applicable", na)
	check: m.Check
	m.validate_state(&check, value, "go", 1)
	testing.expect_value(t, check.failure, "")
	delete_key(&na, "allocator_peak_live_bytes")
	put(value, "metrics_not_applicable", na)
	check = {}
	m.validate_state(&check, value, "go", 1)
	testing.expect(t, check.failure != "")
}

@(test)
strict_json_rejects_overflow_and_ambiguous_documents :: proc(t: ^testing.T) {
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	old := context
	context.allocator = mem.dynamic_arena_allocator(&arena)
	defer {
		context = old
		mem.dynamic_arena_destroy(&arena)
	}

	for input in ([]string {
			"{\"n\":9223372036854775808}",
			"[1,]",
			"{} {}",
			"[1e999]",
			"{x:1}",
			strings.concatenate({strings.repeat("[", 33), strings.repeat("]", 33)}),
		}) {
		check: m.Check
		_ = m.parse(&check, transmute([]u8)input)
		testing.expect(t, check.failure != "", input)
	}

	check: m.Check
	_ = m.parse(&check, transmute([]u8)string("{\"n\":1}"))
	testing.expect_value(t, check.failure, "")
}

fake_reader :: proc(pid: int) -> (m.Sample, string) {
	return {
			process_start_abstime = u64(pid),
			user_cpu_ns = 1,
			system_cpu_ns = 1,
			user_cpu_ticks = 1,
			system_cpu_ticks = 1,
			timebase_numer = 1,
			timebase_denom = 1,
			rss_bytes = 4096,
			physical_footprint_bytes = 4096,
			os_threads = 1,
		},
		""
}
failed_reader :: proc(pid: int) -> (m.Sample, string) {
	return {}, "synthetic read failure"
}
changed_reader :: proc(pid: int) -> (m.Sample, string) {
	row, failure := fake_reader(pid)
	row.process_start_abstime = u64(time.tick_now()._nsec)

	return row, failure
}

@(test)
sampler_abi_exclusive_output_and_reader_failures :: proc(t: ^testing.T) {
	testing.expect_value(t, size_of(m.Rusage), 96)
	testing.expect_value(t, size_of(m.Task_Info), 96)
	root, e := os.make_directory_temp("", "native-sampler-", context.allocator)
	testing.expect(t, e == nil)
	defer {
		os.remove_all(root)
		delete(root)
	}

	path := strings.concatenate({root, "/nested/samples.jsonl"})
	defer delete(path)
	sampler, failure := m.Start(11, 12, path, reader = fake_reader)
	testing.expect_value(t, failure, "")

	if sampler == nil {
		return
	}

	testing.expect_value(t, m.Stop(sampler), "")
	bytes, read_error := os.read_entire_file(path, context.allocator)
	testing.expect(t, read_error == nil)
	defer delete(bytes)
	lines := strings.count(string(bytes), "\n")
	testing.expect(t, lines >= 4 && lines % 2 == 0)
	sampler, failure = m.Start(11, 12, path, reader = fake_reader)
	testing.expect(t, sampler == nil && failure != "")
	failed_path := strings.concatenate({root, "/failed.jsonl"})
	defer delete(failed_path)
	sampler, failure = m.Start(11, 12, failed_path, reader = failed_reader)
	testing.expect(t, sampler == nil && failure == "synthetic read failure")
	changed_path := strings.concatenate({root, "/changed.jsonl"})
	defer delete(changed_path)
	sampler, failure = m.Start(11, 12, changed_path, reader = changed_reader)
	testing.expect_value(t, failure, "")

	if sampler != nil {
		testing.expect_value(t, m.Stop(sampler), "process identity changed")
	}

	sampler, failure = m.Start(-1, 12, path, reader = fake_reader)
	testing.expect(t, sampler == nil && failure != "")

	when ODIN_OS == .Darwin {
		row, read_failure := m.Read_Sample(int(os.get_pid()))
		testing.expect_value(t, read_failure, "")
		testing.expect(t, row.process_start_abstime > 0 && row.os_threads > 0)
	}

	_ = json.Null
}
