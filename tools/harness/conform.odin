package main

import j "core:encoding/json"
import "core:encoding/xml"
import "core:fmt"
import "core:net"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:time"

CONFORM_SOURCE :: ROOT + "/tests/interop/conform"

AUTOBAHN_IMAGE :: "async-autobahn-testsuite:pypy2.7-7.3.20-wstest-25.10.1"

AUTOBAHN_TIMER_SCALE :: 10

conform_autobahn_image :: proc() -> (image, platform: string) {
	platform = "linux/arm64" when ODIN_ARCH == .arm64 else "linux/amd64"
	return option("--autobahn-image", AUTOBAHN_IMAGE), option("--autobahn-platform", platform)
}

AUTOBAHN_CLIENT_OPTIONS :: `"openHandshakeTimeout": 50, "closeHandshakeTimeout": 10, "serverConnectionDropTimeout": 10`
AUTOBAHN_SERVER_OPTIONS :: `"openHandshakeTimeout": 50, "closeHandshakeTimeout": 10`

AUTOBAHN_PROGRESS :: `(last=; while sleep 10; do now=$(cat /sys/class/net/*/statistics/rx_bytes /sys/class/net/*/statistics/tx_bytes 2>/dev/null | awk '{s += $1} END {print s}'); if [ "$now" != "$last" ]; then echo "progress $now" >&2; last=$now; fi; done) &
`

AUTOBAHN_STALL_LIMIT :: 5 * time.Minute

AUTOBAHN_HANG_LIMIT :: 3 * time.Hour

AUTOBAHN_SCRIPT :: AUTOBAHN_PROGRESS + `cat > /tmp/spec.json && wstest -m fuzzingclient -s /tmp/spec.json >&2 && python -c '
import json, os
from autobahntestsuite.case import Cases, CaseCategories, CaseSubCategories, CaseSetname, CaseBasename
from autobahntestsuite.caseset import CaseSet
spec = json.load(open("/tmp/spec.json"))
expected = CaseSet(CaseSetname, CaseBasename, Cases, CaseCategories, CaseSubCategories).parseSpecCases(spec)
cases = {}
if os.path.exists("/tmp/reports/index.json"):
    cases = json.load(open("/tmp/reports/index.json")).get("async", {})
out = {}
for name, case in cases.items():
    report = json.load(open("/tmp/reports/" + case["reportfile"]))
    out[name] = {"behavior": case["behavior"], "behaviorClose": case["behaviorClose"], "description": report["description"], "expectation": report["expectation"], "result": report["result"], "resultClose": report["resultClose"]}
print(json.dumps({"expected": expected, "cases": out}))
'`

AUTOBAHN_CLIENT_SCRIPT :: AUTOBAHN_PROGRESS + `echo "$SPEC" > /tmp/spec.json
wstest -m fuzzingserver -s /tmp/spec.json -u 0 >&2 &
tool=$!
python -c '
import json, socket, time
from autobahntestsuite.case import Cases, CaseCategories, CaseSubCategories, CaseSetname, CaseBasename
from autobahntestsuite.caseset import CaseSet
for _ in range(600):
    try:
        socket.create_connection(("127.0.0.1", 9001), 1).close()
        break
    except Exception:
        time.sleep(0.5)
spec = json.load(open("/tmp/spec.json"))
print("READY " + json.dumps(CaseSet(CaseSetname, CaseBasename, Cases, CaseCategories, CaseSubCategories).parseSpecCases(spec)))
'
while read line; do
if kill -0 $tool 2>/dev/null; then echo RUNNING; else wait $tool; echo "EXITED $?"; fi
python -c '
import json, os
cases = {}
if os.path.exists("/tmp/reports/index.json"):
    cases = json.load(open("/tmp/reports/index.json")).get("async", {})
out = {}
for name, case in cases.items():
    row = {"behavior": case["behavior"], "behaviorClose": case["behaviorClose"]}
    if row["behavior"] not in ("OK", "NON-STRICT", "INFORMATIONAL") or row["behaviorClose"] not in ("OK", "NON-STRICT", "INFORMATIONAL"):
        report = json.load(open("/tmp/reports/" + case["reportfile"]))
        for key in ("description", "expectation", "result", "resultClose"):
            row[key] = report[key]
    out[name] = row
print(json.dumps(out))
'; done`


Conform_Case :: struct {
	id, outcome, detail: string,
}

CONFORM_H2SPEC_CASES :: 146
CONFORM_H2SPECD_CASES :: 57
CONFORM_AUTOBAHN_CASES :: 301
CONFORM_AUTOBAHN_CLIENT_CASES :: 301

conform_main :: proc() {
	work := job_directory
	report := object()
	put(&report, "passed", B(false))
	path := option("--report")
	if path != "" {
		watch_report(&report, path)
		save(path, report)
	}
	binary := join(work, "conform")
	build_program(CONFORM_SOURCE, binary, work, interop_label("build"), {"-vet", "-warnings-as-errors"})
	cases: []Conform_Case
	expected_file: string
	total: int
	switch os.args[1] {
	case "interop-h2spec":
		cases = conform_h2spec(work, binary)
		expected_file = "h2spec.expected"
		total = CONFORM_H2SPEC_CASES
	case "interop-h2specd":
		cases = conform_h2specd(work, binary)
		expected_file = "h2specd.expected"
		total = CONFORM_H2SPECD_CASES
	case "interop-autobahn":
		cases = conform_autobahn(work, binary)
		expected_file = "autobahn.expected"
		total = CONFORM_AUTOBAHN_CASES
	case "interop-autobahn-client":
		cases = conform_autobahn_client(work, binary)
		expected_file = "autobahn-client.expected"
		total = CONFORM_AUTOBAHN_CLIENT_CASES
	}
	expected := conform_expected(join(CONFORM_SOURCE, expected_file))
	rows := array()
	passed, listed, unexpected := 0, 0, 0
	for c in cases {
		row := object()
		put(&row, "id", S(c.id))
		put(&row, "outcome", S(c.outcome))
		if c.detail != "" {
			put(&row, "detail", S(c.detail))
		}
		append(&rows, row)
		is_listed := slice.contains(expected, c.id)
		switch {
		case c.outcome == "pass":
			passed += 1
			if is_listed {
				fmt.printfln("%s: listed as expected to fail, passed", c.id)
			}
		case is_listed:
			listed += 1
			fmt.printfln("%s: expected failure (%s)", c.id, c.outcome)
		case:
			unexpected += 1
			fmt.printfln("%s: FAILED (%s)\n%s\n", c.id, c.outcome, c.detail)
		}
	}
	for id in expected {
		found := false
		for c in cases {
			found = found || c.id == id
		}
		require(found, fmt.tprintf("%s names %s, which the suite did not run", expected_file, id))
	}
	put(&report, "cases", rows)
	fmt.printfln(
		"%s: %d cases, %d passed, %d expected failures, %d unexpected failures",
		os.args[1],
		len(cases),
		passed,
		listed,
		unexpected,
	)
	require(len(cases) == total, fmt.tprintf("the suite ran %d of its %d cases", len(cases), total))
	require(unexpected == 0, fmt.tprintf("%d unexpected failures", unexpected))
	put(&report, "passed", B(true))
	if path != "" {
		save(path, report)
	}
}

conform_expected :: proc(path: string) -> []string {
	data, err := os.read_entire_file(path, context.allocator)
	require(err == nil, fmt.tprintf("read %s", path))
	ids := make([dynamic]string)
	content := string(data)
	for line in strings.split_lines_iterator(&content) {
		entry := line
		if hash := strings.index_byte(entry, '#'); hash >= 0 {
			entry = entry[:hash]
		}
		fields := strings.fields(entry, context.temp_allocator)
		if len(fields) == 0 {
			continue
		}
		require(len(fields) == 1, fmt.tprintf("%s: one case id per line: %s", path, line))
		require(!slice.contains(ids[:], fields[0]), fmt.tprintf("%s lists %s twice", path, fields[0]))
		append(&ids, fields[0])
	}
	return ids[:]
}

conform_server :: proc(work, binary, mode, address: string) -> (^Child, string) {
	server := child_start({binary, mode, address}, work, interop_label("server"))
	line := child_line(server, 30 * time.Second)
	require(strings.has_prefix(line, "READY "), fmt.tprintf("conformance server: %s", line))
	endpoint := strings.trim_space(line[len("READY "):])
	colon := strings.last_index_byte(endpoint, ':')
	require(colon > 0, fmt.tprintf("conformance server endpoint: %s", endpoint))
	return server, endpoint[colon + 1:]
}

conform_server_stop :: proc(work: string, server: ^Child) {
	_, code := child_drain(server, 30 * time.Second)
	if code != 0 {
		log, _ := os.read_entire_file(join(work, fmt.tprintf("%s.stderr", interop_label("server"))), context.temp_allocator)
		require(false, fmt.tprintf("conformance server exited %d: %s", code, string(log)))
	}
}

conform_h2spec :: proc(work, binary: string) -> []Conform_Case {
	h2spec := option("--h2spec", "h2spec")
	server, port := conform_server(work, binary, "h2", "127.0.0.1")
	junit := join(work, "h2spec.xml")
	label := interop_label("h2spec")
	run_child := child_start({h2spec, "-h", "127.0.0.1", "-p", port, "-j", junit}, work, label)
	output, _ := child_drain(run_child, 600 * time.Second)
	conform_server_stop(work, server)
	require(os.exists(junit), fmt.tprintf("h2spec wrote no report: %s", output))
	if summary := strings.last_index(output, "\nFinished in"); summary >= 0 {
		fmt.println(strings.trim_space(output[summary:]))
	}

	data, read_error := os.read_entire_file(junit, context.allocator)
	require(read_error == nil, "read the h2spec report")
	for &octet in data {
		if octet < 0x20 && octet != '\t' && octet != '\n' && octet != '\r' {
			octet = '?'
		}
	}
	doc, err := xml.parse(data)
	require(err == nil, fmt.tprintf("parse the h2spec report: %v", err))
	cases := make([dynamic]Conform_Case)
	for nth := 0; ; nth += 1 {
		suite, found := xml.find_child_by_ident(doc, 0, "testsuite", nth)
		if !found {
			break
		}
		group, _ := xml.find_attribute_val_by_key(doc, suite, "package")
		for index := 0; ; index += 1 {
			test, present := xml.find_child_by_ident(doc, suite, "testcase", index)
			if !present {
				break
			}
			name, _ := xml.find_attribute_val_by_key(doc, test, "classname")
			c := Conform_Case {
				id      = fmt.aprintf("%s/%d", group, index + 1),
				outcome = "pass",
			}
			for kind in ([]string{"error", "failure", "skipped"}) {
				if verdict, failed := xml.find_child_by_ident(doc, test, kind); failed {
					c.outcome = "skipped" if kind == "skipped" else "fail"
					text := ""
					for value in doc.elements[verdict].value {
						if s, is_text := value.(string); is_text {
							text = s
						}
					}
					lines := strings.split_lines(strings.trim_space(text), context.temp_allocator)
					c.detail = fmt.aprintf(
						"  %s\n  expected one of:\n    %s\n  actual:\n    %s",
						name,
						strings.join(lines[:len(lines) - 1], "\n    ", context.temp_allocator),
						lines[len(lines) - 1],
					)
				}
			}
			append(&cases, c)
		}
	}
	return cases[:]
}

conform_h2specd :: proc(work, binary: string) -> []Conform_Case {
	h2specd := option("--h2specd", "h2specd")
	from := option("--from-port", "30000")
	label := interop_label("h2specd")
	command := fmt.tprintf("%s h2-client", binary)
	require(strings.index_byte(command, ' ') == len(binary), fmt.tprintf("h2specd splits its command at spaces: %s", binary))
	run_child := child_start({h2specd, "-h", "127.0.0.1", "-f", from, "-e", command}, work, label)
	output, _ := child_drain(run_child, 600 * time.Second)
	if summary := strings.last_index(output, "\nFinished in"); summary >= 0 {
		fmt.println(strings.trim_space(output[summary:]))
	}
	listing := output
	if failures := strings.index(listing, "\nFailures:"); failures >= 0 {
		listing = listing[:failures]
	}

	cases := make([dynamic]Conform_Case)
	section := ""
	current := -1
	for raw in strings.split_lines_iterator(&listing) {
		line := strings.trim_space(strings.trim(raw, "\r"))
		if line == "" {
			current = -1
			continue
		}
		mark, rest := "", line
		for prefix in ([]string{"\u2714 ", "\u00d7 "}) {
			if strings.has_prefix(line, prefix) {
				mark, rest = prefix, line[len(prefix):]
			}
		}
		colon := strings.index(rest, ": ")
		number := colon > 0
		for c in rest[:max(colon, 0)] {
			number = number && c >= '0' && c <= '9'
		}
		if number {
			c := Conform_Case {
				id      = fmt.aprintf("client/%s/%s", section, rest[:colon]),
				outcome = "pass",
			}
			switch mark {
			case "":
				c.outcome = "skipped"
			case "\u00d7 ":
				c.outcome = "fail"
				c.detail = fmt.aprintf("  %s", rest[colon + 2:])
			}
			append(&cases, c)
			current = len(cases) - 1
			continue
		}
		if dot := strings.index(line, ". "); dot > 0 && line[0] >= '0' && line[0] <= '9' {
			section = strings.clone(line[:dot])
			current = -1
			continue
		}
		if current >= 0 && cases[current].outcome == "fail" {
			cases[current].detail = fmt.aprintf("%s\n  %s", cases[current].detail, line)
		}
	}
	return cases[:]
}

conform_autobahn :: proc(work, binary: string) -> []Conform_Case {
	docker := option("--docker", "docker")
	image, platform := conform_autobahn_image()
	network := []string{"--network", "host"}
	host := "127.0.0.1"
	when ODIN_OS != .Linux {
		network = {"--add-host", "host.docker.internal:host-gateway"}
		host = "host.docker.internal"
	}
	host = option("--autobahn-host", host)
	server, port := conform_server(work, binary, "ws", "127.0.0.1")
	selection := `"cases": ["*"], "exclude-cases": ["12.*", "13.*"]`
	label := interop_label("autobahn")
	expected, results := conform_autobahn_run(work, docker, image, platform, network, host, port, selection, label, server)
	conform_server_stop(work, server)
	missing := make([dynamic]string, context.temp_allocator)
	for id in expected {
		if id not_in results {
			append(&missing, id)
		}
	}
	require(
		len(missing) == 0,
		fmt.tprintf(
			"Autobahn ran %d of its %d cases (%s); missing: %s",
			len(expected) - len(missing),
			len(expected),
			conform_autobahn_stop_reason(work, label),
			strings.join(missing[:], " ", context.temp_allocator),
		),
	)
	return conform_autobahn_cases(results)
}

conform_autobahn_cases :: proc(results: j.Object) -> []Conform_Case {
	ids := make([dynamic]string)
	for id in results {
		append(&ids, id)
	}
	slice.sort_by(ids[:], conform_case_less)
	cases := make([dynamic]Conform_Case)
	for id in ids {
		result := results[id]
		behavior, close := text(get(result, "behavior")), text(get(result, "behaviorClose"))
		c := Conform_Case {
			id      = id,
			outcome = "pass",
		}
		if !conform_autobahn_passed(behavior) || !conform_autobahn_passed(close) {
			c.outcome = fmt.aprintf("%s, close %s", behavior, close)
			c.detail = fmt.aprintf(
				"  %s\n  expected: %s\n  result: %s\n  close: %s",
				text(get(result, "description")),
				text(get(result, "expectation")),
				text(get(result, "result")),
				text(get(result, "resultClose")),
			)
		}
		append(&cases, c)
	}
	return cases[:]
}

conform_autobahn_client :: proc(work, binary: string) -> []Conform_Case {
	docker := option("--docker", "docker")
	image, platform := conform_autobahn_image()
	name := fmt.tprintf("async-autobahn-client-%d", os.get_pid())
	spec := `SPEC={"url": "ws://0.0.0.0:9001", "outdir": "/tmp/reports", "options": {"failByDrop": false, ` + AUTOBAHN_SERVER_OPTIONS + `}, "cases": ["*"], "exclude-cases": ["12.*", "13.*"], "exclude-agent-cases": {}}`
	container := child_start(
		{
			docker,
			"run",
			"-i",
			"--rm",
			"--init",
			"--platform",
			platform,
			"--name",
			name,
			"-p",
			"127.0.0.1::9001",
			"-e",
			spec,
			"-e",
			fmt.tprintf("WSTEST_TIMER_SCALE=%d", AUTOBAHN_TIMER_SCALE),
			image,
			"sh",
			"-c",
			AUTOBAHN_CLIENT_SCRIPT,
		},
		work,
		interop_label("autobahn-server"),
	)
	ready := child_line(container, 600 * time.Second)
	require(strings.has_prefix(ready, "READY "), fmt.tprintf("Autobahn fuzzing server: %s", ready))
	listed, is_list := value_json(ready[len("READY "):]).(j.Array)
	require(is_list, "Autobahn printed no case list")
	expected := make([dynamic]string)
	for id in listed {
		append(&expected, text(id))
	}
	published := strings.trim_space(run({docker, "port", name, "9001/tcp"}, work, interop_label("port")))
	if newline := strings.index_byte(published, '\n'); newline >= 0 {
		published = strings.trim_space(published[:newline])
	}
	require(strings.has_prefix(published, "127.0.0.1:"), fmt.tprintf("Autobahn's published port: %s", published))

	label := interop_label("client")
	client := child_start({binary, "ws-client", published, "localhost:9001"}, work, label)
	client_output, client_code, client_end := child_drain_watched(client, AUTOBAHN_STALL_LIMIT, AUTOBAHN_HANG_LIMIT, container)
	delete(client_output)
	conform_autobahn_watch(client_end, "the websocket client against Autobahn's fuzzing server")
	child_send(container, "report")
	tool := child_line(container, 120 * time.Second)
	if tool != "RUNNING" {
		code, _ := strconv.parse_int(strings.trim_prefix(tool, "EXITED "))
		signal := conform_tool_crash_signal(code)
		require(
			false,
			fmt.tprintf(
				"Autobahn's fuzzing server (wstest) %s (exit %d, %s) while the websocket client ran; the client exited %d",
				fmt.tprintf("crashed (%s)", signal) if signal != "" else "exited",
				code,
				platform,
				client_code,
			),
		)
	}
	if client_code != 0 {
		log, _ := os.read_entire_file(join(work, fmt.tprintf("%s.stderr", label)), context.temp_allocator)
		require(false, fmt.tprintf("websocket client exited %d with wstest running: %s", client_code, string(log)))
	}
	results, valid := value_json(child_line(container, 120 * time.Second)).(j.Object)
	require(valid, "Autobahn printed no result object")
	missing := make([dynamic]string, context.temp_allocator)
	for id in expected {
		if id not_in results {
			append(&missing, id)
		}
	}
	output, code := child_drain(container, 60 * time.Second)
	require(code == 0, fmt.tprintf("Autobahn fuzzing server exited %d: %s", code, output))
	require(
		len(missing) == 0,
		fmt.tprintf(
			"Autobahn reported %d of its %d cases; missing: %s",
			len(expected) - len(missing),
			len(expected),
			strings.join(missing[:], " ", context.temp_allocator),
		),
	)
	return conform_autobahn_cases(results)
}

conform_autobahn_run :: proc(
	work, docker, image, platform: string,
	network: []string,
	host, port, selection, label: string,
	server: ^Child,
) -> (
	expected: []string,
	cases: j.Object,
) {
	spec := fmt.tprintf(
		`{{"outdir": "/tmp/reports", "options": {{%s}}, "servers": [{{"agent": "async", "url": "ws://%s:%s/ws"}}], %s, "exclude-agent-cases": {{}}}}`,
		AUTOBAHN_CLIENT_OPTIONS,
		host,
		port,
		selection,
	)
	feed := interop_feed(work, fmt.tprintf("%s-spec", label), spec)
	command := make([dynamic]string, context.temp_allocator)
	append(&command, docker, "run", "-i", "--rm", "--init", "--platform", platform)
	append(&command, "-e", fmt.tprintf("WSTEST_TIMER_SCALE=%d", AUTOBAHN_TIMER_SCALE))
	append(&command, "-e", "WSTEST_SEQUENTIAL_PORTS=1")
	append(&command, ..network)
	append(&command, image, "sh", "-c", AUTOBAHN_SCRIPT)
	run_child := child_start(command[:], work, label, feed)
	output, code, end := child_drain_watched(run_child, AUTOBAHN_STALL_LIMIT, AUTOBAHN_HANG_LIMIT)
	os.close(feed)
	conform_autobahn_watch(end, "Autobahn's fuzzing client against the websocket server")
	if code != 0 {
		log, _ := os.read_entire_file(join(work, fmt.tprintf("%s.stderr", label)), context.temp_allocator)
		if signal := conform_tool_crash_signal(code); signal != "" {
			answering := conform_server_answers(port)
			conform_server_stop(work, server)
			require(
				false,
				fmt.tprintf(
					"Autobahn's wstest crashed (%s, exit %d, %s); the websocket server %s: %s",
					signal,
					code,
					platform,
					"still answered" if answering else "no longer answered",
					string(log),
				),
			)
		}
		conform_server_stop(work, server)
		require(false, fmt.tprintf("Autobahn exited %d: %s", code, string(log)))
	}
	result := value_json(strings.trim_space(output))
	ids, listed := get(result, "expected").(j.Array)
	object, valid := get(result, "cases").(j.Object)
	require(listed && valid, "Autobahn printed no result object")
	selected := make([dynamic]string)
	for id in ids {
		append(&selected, text(id))
	}
	return selected[:], object
}

conform_tool_crash_signal :: proc(code: int) -> string {
	switch code {
	case 128 + 4:
		return "SIGILL"
	case 128 + 7:
		return "SIGBUS"
	case 128 + 11:
		return "SIGSEGV"
	}
	return ""
}

conform_server_answers :: proc(port: string) -> bool {
	number, valid := strconv.parse_int(port)
	if !valid {
		return false
	}
	socket, error := net.dial_tcp_until({net.IP4_Loopback, number}, time.time_add(time.now(), 2 * time.Second))
	if error != nil {
		return false
	}
	net.close(socket)
	return true
}

conform_autobahn_stop_reason :: proc(work, label: string) -> string {
	log, _ := os.read_entire_file(join(work, fmt.tprintf("%s.stderr", label)), context.temp_allocator)
	content := string(log)
	for line in strings.split_lines_iterator(&content) {
		if strings.has_prefix(line, "Connection to ") {
			return strings.clone(line, context.temp_allocator)
		}
	}
	return "wstest printed no connection failure"
}

conform_autobahn_watch :: proc(end: Drain_End, what: string) {
	switch end {
	case .Exited:
	case .Stalled:
		require(false, fmt.tprintf("%s made no progress for %v: no output and no network traffic", what, AUTOBAHN_STALL_LIMIT))
	case .Hung:
		require(false, fmt.tprintf("%s was still running after %v", what, AUTOBAHN_HANG_LIMIT))
	}
}

conform_autobahn_passed :: proc(behavior: string) -> bool {
	return behavior == "OK" || behavior == "NON-STRICT" || behavior == "INFORMATIONAL"
}

conform_case_less :: proc(a, b: string) -> bool {
	x, y := strings.split(a, ".", context.temp_allocator), strings.split(b, ".", context.temp_allocator)
	for i in 0 ..< min(len(x), len(y)) {
		if len(x[i]) != len(y[i]) {
			return len(x[i]) < len(y[i])
		}
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}
