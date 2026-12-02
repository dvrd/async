package main

// The conformance suites: h2spec against the HTTP/2 server facade, h2spec's
// client mode (h2specd) against the root Client, Autobahn|Testsuite's fuzzing
// client against the websocket echo, all through tests/interop/conform, and
// Autobahn's fuzzing server against the websocket client that the same
// program runs. A case that fails is a failure of the command unless
// the suite's expected list (tests/interop/conform/*.expected) names it with
// its reason. A listed case that passes is reported, not failed: some of them
// depend on timing.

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

// Autobahn|Testsuite (wstest 25.10.1, Autobahn 0.10.9) as
// tests/interop/conform/autobahn/Dockerfile builds it for the host's own
// architecture (`task tools:autobahn`, which the interop:autobahn tasks run
// first): the published image, pinned there by digest, is linux/amd64 only,
// and under amd64 emulation on an arm64 host its wstest, PyPy, a JIT, now
// and then died of SIGSEGV. The build has the published image's packages and
// wheel. Taskfile.yml's AUTOBAHN_IMAGE is the same tag.
AUTOBAHN_IMAGE :: "async-autobahn-testsuite:pypy2.7-7.3.20-wstest-25.10.1"

// What WSTEST_TIMER_SCALE multiplies wstest's per-case wall-clock budgets by
// (killAfter: 0.5 to 10 s; closeAfter: 1 to 3 s), and the 1 s close and 5 s
// opening handshake timeouts of its Autobahn protocol options. With the
// published budgets a loaded machine failed cases whose protocol exchange
// was right: the tool's 0.5 s budget for 6.x fired before a starved wstest
// read the echo or the Close it was waiting for. Ten times the budget keeps
// a peer that never answers bounded and leaves the verdicts to protocol
// behaviour; a passing run takes about four minutes instead of one.
AUTOBAHN_TIMER_SCALE :: 10

// The Autobahn image and the platform it runs as, the host's own.
// --autobahn-image and --autobahn-platform override them.
conform_autobahn_image :: proc() -> (image, platform: string) {
	platform = "linux/arm64" when ODIN_ARCH == .arm64 else "linux/amd64"
	return option("--autobahn-image", AUTOBAHN_IMAGE), option("--autobahn-platform", platform)
}

// wstest's Autobahn protocol options, scaled as its case budgets are.
AUTOBAHN_CLIENT_OPTIONS :: `"openHandshakeTimeout": 50, "closeHandshakeTimeout": 10, "serverConnectionDropTimeout": 10`
AUTOBAHN_SERVER_OPTIONS :: `"openHandshakeTimeout": 50, "closeHandshakeTimeout": 10`

// Runs in the Autobahn container: the spec comes on stdin, and one JSON object
// goes to stdout: "expected", every case id the spec selects (wstest's own
// selection), and "cases", every case's verdict and texts.
// Runs first in each Autobahn container, in the background: every 10 s it
// prints "progress BYTES" to stderr when the bytes the container's network
// interfaces moved changed since the last line. A case whose peer is slow,
// such as 9.6.2's 1 MiB sent in 128-octet chops to a starved peer, prints
// nothing for minutes but moves bytes all the time; a run where nothing
// answers moves none. child_drain_watched reads the stderr's growth as
// progress.
AUTOBAHN_PROGRESS :: `(last=; while sleep 10; do now=$(cat /sys/class/net/*/statistics/rx_bytes /sys/class/net/*/statistics/tx_bytes 2>/dev/null | awk '{s += $1} END {print s}'); if [ "$now" != "$last" ]; then echo "progress $now" >&2; last=$now; fi; done) &
`

// How long an Autobahn run may go without progress: no output from wstest
// or the websocket client and no bytes moved by the container. A passing
// case sits silent at most for one of wstest's scaled budgets, the longest
// killAfter(10) * AUTOBAHN_TIMER_SCALE = 100 s, while the traffic of a
// slow case shows as progress every 10 s (9.6.2 moved about 1 KiB/s under
// 30 busy loops, when it took over 20 minutes). Five minutes is three
// times that longest silence.
AUTOBAHN_STALL_LIMIT :: 5 * time.Minute

// The backstop for a run that keeps progressing but never ends: well above
// the longest run measured (the client suite under 30 busy loops, past
// 30 minutes) and only reached by a livelock.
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

// Runs in the Autobahn container for the client suite: the fuzzing server
// listens on 9001 with the spec in $SPEC. Once it accepts connections the
// script prints "READY" and every case id the spec selects, in the order of
// the server's case numbers; then, for each line on stdin, "RUNNING" or
// "EXITED <status>" for wstest, which runs in the background, followed by
// one JSON object of the cases the server has reported: the verdicts of
// each, and the texts of those that did not pass. End of input stops it.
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

// The case counts of the pinned h2spec (v2.6.0) and Autobahn|Testsuite
// (0.10.9, 12.* and 13.* excluded) runs; change them with the pins.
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
	// Every case the pinned suite runs. A suite that stops early (its peer
	// crashed, a container was cut short) reports only the cases it reached,
	// so a smaller count fails the run instead of passing on a partial set.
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

// The case ids of an expected list: the first word of each line, after
// comments (#) are removed.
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

// Starts the conformance server in mode and returns it with its port.
conform_server :: proc(work, binary, mode, address: string) -> (^Child, string) {
	server := child_start({binary, mode, address}, work, interop_label("server"))
	line := child_line(server, 30 * time.Second)
	require(strings.has_prefix(line, "READY "), fmt.tprintf("conformance server: %s", line))
	endpoint := strings.trim_space(line[len("READY "):])
	colon := strings.last_index_byte(endpoint, ':')
	require(colon > 0, fmt.tprintf("conformance server endpoint: %s", endpoint))
	return server, endpoint[colon + 1:]
}

// Stops the server: end of input asks for an orderly shutdown, which must
// finish and exit 0.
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
	// h2spec exits non-zero when a case fails: its verdicts come from the
	// JUnit report, and only a missing report fails the run here.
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
	// The report quotes frame payloads as they came, control octets
	// included, which XML 1.0 does not allow.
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
				// The id h2spec takes on its command line: http2/5.1/8.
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
					// The expected events, one per line, then the actual one.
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

// h2spec's client mode: h2specd listens on one port per case, from
// --from-port on, and runs `conform h2-client URL` once per case. It writes
// no JUnit report in this mode, so the verdicts come from its output: a
// section title ("4.1. Frame Format") names the group, and each case line
// below it starts with a check mark (passed), a cross (failed, its
// requirement and the expected and actual frames on the lines after it), or
// with its number alone (skipped). The listing ends before "Failures:",
// which repeats the failed cases. A case whose client never connected stops
// h2specd at once, so a short run fails on the case count.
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
				// The id h2specd takes on its command line: client/4.1/2.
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
	// The container reaches the server on the host's loopback: through the
	// host network on Linux, through host.docker.internal elsewhere (Docker
	// Desktop, Colima).
	network := []string{"--network", "host"}
	host := "127.0.0.1"
	when ODIN_OS != .Linux {
		network = {"--add-host", "host.docker.internal:host-gateway"}
		host = "host.docker.internal"
	}
	host = option("--autobahn-host", host)
	server, port := conform_server(work, binary, "ws", "127.0.0.1")
	// 12.* and 13.* are permessage-deflate (RFC 7692), which the library
	// does not negotiate.
	selection := `"cases": ["*"], "exclude-cases": ["12.*", "13.*"]`
	label := interop_label("autobahn")
	expected, results := conform_autobahn_run(work, docker, image, platform, network, host, port, selection, label, server)
	conform_server_stop(work, server)
	// wstest opens one connection per case and abandons every case after
	// the first connection that fails to open, so a missing case is a
	// connection the server did not take.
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

// Each case's outcome from Autobahn's results, by case id.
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
	// The client dials the container's port 9001, published on the host's
	// loopback at a port Docker picks; the container needs no access to the
	// host. 12.* and 13.* are permessage-deflate, as for the server.
	name := fmt.tprintf("async-autobahn-client-%d", os.get_pid())
	spec := `SPEC={"url": "ws://0.0.0.0:9001", "outdir": "/tmp/reports", "options": {"failByDrop": false, ` + AUTOBAHN_SERVER_OPTIONS + `}, "cases": ["*"], "exclude-cases": ["12.*", "13.*"], "exclude-agent-cases": {}}`
	// --init: the script runs as process 1, which ignores the SIGTERM that
	// stopping the docker client forwards to it.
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
	// One line per address family; the first is the loopback asked for.
	if newline := strings.index_byte(published, '\n'); newline >= 0 {
		published = strings.trim_space(published[:newline])
	}
	require(strings.has_prefix(published, "127.0.0.1:"), fmt.tprintf("Autobahn's published port: %s", published))

	label := interop_label("client")
	// The server checks that Host names the port it listens on.
	client := child_start({binary, "ws-client", published, "localhost:9001"}, work, label)
	client_output, client_code, client_end := child_drain_watched(client, AUTOBAHN_STALL_LIMIT, AUTOBAHN_HANG_LIMIT, container)
	delete(client_output)
	conform_autobahn_watch(client_end, "the websocket client against Autobahn's fuzzing server")
	// The fuzzing server reports whether wstest still runs before its
	// verdicts: a client that failed because wstest died is the tool's
	// failure, not the client's.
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

// Runs the Autobahn container once over the cases that selection names and
// returns the ids it selected and the result of each case it ran.
conform_autobahn_run :: proc(
	work, docker, image, platform: string,
	network: []string,
	host, port, selection, label: string,
	server: ^Child,
) -> (
	expected: []string,
	cases: j.Object,
) {
	// fmt reads {{ and }} as literal braces.
	spec := fmt.tprintf(
		`{{"outdir": "/tmp/reports", "options": {{%s}}, "servers": [{{"agent": "async", "url": "ws://%s:%s/ws"}}], %s, "exclude-agent-cases": {{}}}}`,
		AUTOBAHN_CLIENT_OPTIONS,
		host,
		port,
		selection,
	)
	feed := interop_feed(work, fmt.tprintf("%s-spec", label), spec)
	command := make([dynamic]string, context.temp_allocator)
	// --init, as for the client suite: stopping a stalled run stops the
	// container too.
	append(&command, docker, "run", "-i", "--rm", "--init", "--platform", platform)
	append(&command, "-e", fmt.tprintf("WSTEST_TIMER_SCALE=%d", AUTOBAHN_TIMER_SCALE))
	// One source port per connection (tests/interop/conform/autobahn/
	// patch_wstest.py): Colima's proxy to the host drops the SYN of a
	// connection that reuses the ports of one the server closed in the last
	// 60 s.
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
			// The tool died of a fault in its own process, which runs in
			// the container; the server runs natively outside it. Whether
			// the server still answers says whether it went down too. It
			// fails the command either way: a crashing tool judged nothing.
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

// The fault that killed the Autobahn container's process, from the exit
// status that sh or docker reports for it (128 + the signal), or "".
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

// Whether the conformance server on the host's loopback accepts a
// connection: a server that crashed or hung its listener does not.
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

// Why wstest stopped short: the line it printed when a case's connection
// failed to open, after which it runs no further case.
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

// Fails a watched Autobahn run that stalled or hung.
conform_autobahn_watch :: proc(end: Drain_End, what: string) {
	switch end {
	case .Exited:
	case .Stalled:
		require(false, fmt.tprintf("%s made no progress for %v: no output and no network traffic", what, AUTOBAHN_STALL_LIMIT))
	case .Hung:
		require(false, fmt.tprintf("%s was still running after %v", what, AUTOBAHN_HANG_LIMIT))
	}
}

// Autobahn's own passing verdicts.
conform_autobahn_passed :: proc(behavior: string) -> bool {
	return behavior == "OK" || behavior == "NON-STRICT" || behavior == "INFORMATIONAL"
}

// Orders dotted case ids by their numbers: 1.1.2 before 1.1.10.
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
