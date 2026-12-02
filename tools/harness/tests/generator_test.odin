package tools_tests

import tool ".."
import j "core:encoding/json"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Fixture :: struct {
	listener:  net.TCP_Socket,
	worker:    ^thread.Thread,
	delay:     time.Duration,
	corrupt:   bool,
	generator: tool.Generator,
}
serve :: proc(f: ^Fixture) {
	socket, _, error := net.accept_tcp(f.listener)

	if error != nil {
		return
	}; defer net.close(socket)
	payload: [1024]u8

	for &byte, index in payload {
		byte = u8(index % 251)
	}

	if f.corrupt {
		payload[0] ~= 1
	}

	for {
		frame: [8]u8
		_, valid := tool.wire_read(socket, frame[:], tool.now_ns() + 5 * i64(time.Second))

		if !valid {
			return
		}

		time.sleep(f.delay)

		if !tool.wire_write(socket, payload[:], tool.now_ns() + 5 * i64(time.Second)) {
			return
		}
	}
}
fixture :: proc(delay: time.Duration = 0, corrupt: bool = false) -> ^Fixture {
	f := new(Fixture)
	f.delay = delay
	f.corrupt = corrupt
	listener, error := net.listen_tcp({net.IP4_Loopback, 0}, 1)
	assert(error == nil)
	f.listener = listener
	endpoint, ee := net.bound_endpoint(listener)
	assert(ee == nil)
	f.worker = thread.create_and_start_with_poly_data(f, serve)
	assert(f.worker != nil)
	f.generator = {
		port     = endpoint.port,
		protocol = "tcp",
		origin   = tool.now_ns(),
		payload  = make([]u8, 1024),
	}

	for &byte, index in f.generator.payload {
		byte = u8(index % 251)
	}

	connected := tool.set_connections(&f.generator, 1)
	assert(connected)

	return f
}
finish :: proc(f: ^Fixture) {
	tool.set_connections(&f.generator, 0)
	thread.join(f.worker)
	thread.destroy(f.worker)
	net.close(f.listener)
	delete(f.generator.payload)
	delete(f.generator.peers)
	free(f)
}
window :: proc(t: ^testing.T, f: ^Fixture, folder, name: string, duration, think: i64) -> (j.Value, j.Array) {
	output := tool.join(folder, fmt.tprintf("%s.jsonl", name))
	control, error := os.open(tool.join(folder, fmt.tprintf("%s-control", name)), {.Create, .Excl, .Write})
	assert(error == nil)
	f.generator.control = control
	options := tool.object()
	tool.put(&options, "phase", tool.S(name))
	tool.put(&options, "output", tool.S(output))
	tool.put(&options, "duration_ms", tool.I(duration))
	tool.put(&options, "warmup_ms", tool.I(0))
	tool.put(&options, "think_us", tool.I(think))
	defer j.destroy_value(options)
	result, failure := tool.measure(&f.generator, options)
	f.generator.control = nil
	os.close(control)
	testing.expect_value(t, failure, "")
	raw, re := os.read_entire_file(output, context.allocator)
	assert(re == nil)
	defer delete(raw)
	rows := tool.array()
	lines := strings.split(strings.trim_space(string(raw)), "\n")
	defer delete(lines)

	for line in lines {
		if line == "" {
			continue
		}; row := tool.value_json(line); append(&rows, row)
		testing.expect(
			t,
			tool.integer(tool.get(row, "start_ns")) >= tool.integer(tool.get(result, "measurement_start_ns")) &&
			tool.integer(tool.get(row, "end_ns")) <= tool.integer(tool.get(result, "measurement_end_ns")),
		)
	}

	testing.expect_value(t, tool.integer(tool.get(result, "requests")), i64(len(rows)))
	testing.expect_value(
		t,
		tool.integer(tool.get(result, "measurement_end_ns")) - tool.integer(tool.get(result, "measurement_start_ns")),
		tool.integer(tool.get(result, "elapsed_ns")),
	)
	ack, ae := os.read_entire_file(tool.join(folder, fmt.tprintf("%s-control", name)), context.allocator)
	assert(ae == nil); defer delete(ack)
	if !testing.expect(t, strings.has_prefix(string(ack), "measuring ")) {
		return result, rows
	}
	ackrow := tool.value_json(strings.trim_space(string(ack[len("measuring "):])))
	defer j.destroy_value(ackrow)
	testing.expect_value(
		t,
		tool.integer(tool.get(ackrow, "measurement_start_ns")),
		tool.integer(tool.get(result, "measurement_start_ns")),
	)

	return result, rows
}
@(test)
measurement_waits_through_think_gap :: proc(t: ^testing.T) {
	f := fixture()
	defer finish(f)
	folder := tool.workspace()
	defer delete(folder)
	defer os.remove_all(folder)
	first, rows := window(t, f, folder, "first", 200, 300000)
	defer j.destroy_value(first)
	defer j.destroy_value(rows)
	testing.expect(
		t,
		!tool.boolean(tool.get(first, "aborted")) &&
		tool.integer(tool.get(first, "error_count")) == 0 &&
		len(rows) == 1 &&
		tool.integer(tool.get(first, "elapsed_ns")) >= 200000000,
	)
	second, none := window(t, f, folder, "second", 200, 1000000)
	defer j.destroy_value(second)
	defer j.destroy_value(none)
	testing.expect(
		t,
		!tool.boolean(tool.get(second, "aborted")) &&
		len(none) == 0 &&
		tool.integer(tool.get(second, "elapsed_ns")) >= 200000000,
	)
}
@(test)
measurement_retains_response_overrun :: proc(t: ^testing.T) {
	f := fixture(250 * time.Millisecond)
	defer finish(f)
	folder := tool.workspace()
	defer delete(folder); defer os.remove_all(folder)
	result, rows := window(t, f, folder, "overrun", 100, 1000)
	defer j.destroy_value(result)
	defer j.destroy_value(rows)
	testing.expect(
		t,
		!tool.boolean(tool.get(result, "aborted")) &&
		tool.integer(tool.get(result, "error_count")) == 0 &&
		len(rows) == 1 &&
		tool.boolean(tool.get(rows[0], "payload_ok")) &&
		tool.integer(tool.get(result, "elapsed_ns")) >= 250000000,
	)
}
@(test)
measurement_corruption_aborts_promptly :: proc(t: ^testing.T) {
	f := fixture(0, true)
	defer finish(f)
	folder := tool.workspace()
	defer delete(folder)
	defer os.remove_all(folder)
	result, rows := window(t, f, folder, "corrupt", 1000, 1000)
	defer j.destroy_value(result)
	defer j.destroy_value(rows)
	testing.expect(
		t,
		tool.boolean(tool.get(result, "aborted")) &&
		tool.integer(tool.get(result, "error_count")) == 1 &&
		len(rows) == 1 &&
		tool.text(tool.get(rows[0], "error")) == "payload mismatch" &&
		!tool.boolean(tool.get(rows[0], "payload_ok")) &&
		tool.integer(tool.get(result, "elapsed_ns")) < 500000000,
	)
}
@(test)
measurement_bounds_errors_over_the_whole_phase :: proc(t: ^testing.T) {
	// One early transport error does not end a phase while it runs...
	early := tool.Aggregate{requests = 5, errors = 1}
	testing.expect(t, !tool.measure_should_abort(&early, false))
	// ...but a phase that ends with more than a tenth of errors is aborted.
	testing.expect(t, tool.measure_should_abort(&early, true))
	sparse := tool.Aggregate{requests = 200, errors = 20}
	testing.expect(t, !tool.measure_should_abort(&sparse, false) && !tool.measure_should_abort(&sparse, true))
	dense := tool.Aggregate{requests = tool.GENERATOR_ERROR_SAMPLE_MIN, errors = tool.GENERATOR_ERROR_SAMPLE_MIN / 10 + 1}
	testing.expect(t, tool.measure_should_abort(&dense, false))
	// A wrong answer aborts at once.
	corrupt := tool.Aggregate{requests = 1, errors = 1, payload_errors = 1}
	testing.expect(t, tool.measure_should_abort(&corrupt, false))
}
@(test)
exchange_preserves_admission_and_cutoff :: proc(t: ^testing.T) {
	f := fixture()
	defer finish(f)
	admitted := tool.now_ns()
	time.sleep(30 * time.Millisecond)
	row := tool.exchange(&f.generator, f.generator.peers[0], false, admitted, admitted)
	testing.expect(
		t,
		row.error == "" &&
		row.payload_ok &&
		row.start_ns == admitted - f.generator.origin &&
		row.end_ns - row.start_ns >= 30000000,
	)
	expired := tool.now_ns() - 6 * i64(time.Second)
	row = tool.exchange(&f.generator, f.generator.peers[0], false, expired, expired)
	testing.expect(t, row.error == "transport failure" && row.start_ns == expired - f.generator.origin)
}
@(test)
response_framing_rejects_ambiguous_streams :: proc(t: ^testing.T) {
	testing.expect(t, tool.response_head_valid("HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n", 1024))

	for head in ([]string {
			"HTTP/1.1 500 Bad\r\nContent-Length: 1024\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Length: 1023\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nContent-Length: 1024\r\n\r\n",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1024\r\n\r\n",
			"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1024\r\n\r\n",
		}) {testing.expect(t, !tool.response_head_valid(head, 1024))}
}

@(test)
completed_child_records_remain_owned :: proc(t: ^testing.T) {
	sync.guard(&children_lock)
	folder := tool.workspace()
	defer delete(folder)
	defer os.remove_all(folder)
	report := tool.object()
	defer j.destroy_value(report)
	tool.watch_report(cast(rawptr)&report, tool.join(folder, "unused.json"))
	defer {
		tool.failed_report = nil
		tool.cleanup_children()
	}

	output := tool.run({"/bin/sh", "-c", "printf ok"}, folder, "trace")
	defer delete(output)
	testing.expect_value(t, output, "ok")
	bytes := tool.json_bytes(report)
	defer delete(bytes)
	parsed := tool.value_json(string(bytes))
	defer j.destroy_value(parsed)
	commands := tool.get(parsed, "commands").(j.Array)
	testing.expect_value(t, len(commands), 1)
	testing.expect_value(t, tool.text(tool.get(commands[0], "stdout")), "ok")
	testing.expect_value(t, tool.integer(tool.get(commands[0], "returncode")), i64(0))
}

@(test)
control_json_is_one_bounded_document :: proc(t: ^testing.T) {
	testing.expect(t, tool.valid_json("{\"duration_ms\":100,\"mixed\":true}"))

	for invalid in ([]string {
			"{} {}",
			"[] true",
			"{\"x\":1,}",
			"[1,]",
			"{\"n\":9223372036854775808}",
			"{\"n\":1e999}",
			"",
		}) {
		testing.expect(t, !tool.valid_json(invalid))
	}
}
