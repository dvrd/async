package http2_interop_test

import "core:fmt"
import "core:log"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:testing"
import "core:time"

// The engine against HTTP/2 implementations this package did not write: curl
// (libcurl on nghttp2) as the client of tests/v2/server, and a libnghttp2
// server (tests/v2/peer_nghttp2.c) for tests/v2/client. Both run cleartext
// HTTP/2 with prior knowledge on loopback, so no TLS stands between the codecs.
//
// The suite needs a curl built with nghttp2, clang and libnghttp2. A missing
// tool skips its test with a warning, or fails it under CI or ASYNC_STRICT=1. HTTP2_TEST_CURL and HTTP2_TEST_NGHTTP2
// name a curl binary and a libnghttp2 prefix other than Homebrew's.

DEFAULT_CURL :: "/opt/homebrew/opt/curl/bin/curl"
DEFAULT_NGHTTP2 :: "/opt/homebrew/opt/libnghttp2"
UPLOAD_BYTES :: 131072
STREAM_BYTES :: 262144
LARGE_FIELD :: 50000

// strict_tools is true under CI or ASYNC_STRICT=1: a missing tool or library
// then fails the test instead of skipping it.
@(private)
strict_tools :: proc() -> bool {
	return os.get_env("CI", context.temp_allocator) != "" || os.get_env("ASYNC_STRICT", context.temp_allocator) == "1"
}

// tool_missing reports a missing tool: a failure under strict_tools, a logged
// skip otherwise. The caller returns after it.
@(private)
tool_missing :: proc(t: ^testing.T, format: string, args: ..any) {
	message := fmt.tprintf(format, ..args)

	if strict_tools() {
		testing.expectf(t, false, "%s", message)
		return
	}

	log.warnf("Skipping: %s", message)
}

@(private)
setting :: proc(name, fallback: string) -> string {
	if value, found := os.lookup_env(name, context.temp_allocator); found && value != "" {
		return value
	}

	return fallback
}

@(private)
execute :: proc(command: []string) -> (exit: int, output: string, ok: bool) {
	state, stdout, stderr, err := os.process_exec({command = command}, context.temp_allocator)

	if err != nil || !state.exited {
		return -1, string(stderr), false
	}

	return state.exit_code, strings.concatenate({string(stdout), string(stderr)}, context.temp_allocator), true
}

// Builds one of the native programs beside this suite. The runner's compiler
// wrapper supplies the staged shared collection.
@(private)
build_native :: proc(t: ^testing.T, role, binary: string) -> bool {
	source := strings.concatenate({#directory, "/../", role}, context.temp_allocator)
	out := strings.concatenate({"-out:", binary}, context.temp_allocator)
	exit, output, ok := execute({setting("ODIN", "odin"), "build", source, "-thread-count:1", "-warnings-as-errors", out})

	return testing.expectf(t, ok && exit == 0, "building tests/v2/%s: %s", role, output)
}

// Starts a peer whose stdout, one JSON event per line, goes to log_path.
@(private)
spawn :: proc(t: ^testing.T, command: []string, log_path: string) -> (process: os.Process, ok: bool) {
	events, created := os.create(log_path)

	if !testing.expect(t, created == nil, "peer log") {
		return {}, false
	}

	defer os.close(events)
	started: os.Error
	process, started = os.process_start({command = command, stdout = events, stderr = os.stderr})

	return process, testing.expectf(t, started == nil, "starting %s: %v", command[0], started)
}

@(private)
contents :: proc(path: string) -> string {
	data, err := os.read_entire_file_from_path(path, context.temp_allocator)

	if err != nil {
		return ""
	}

	return string(data)
}

// The port a peer announced in its ready event.
@(private)
ready_port :: proc(t: ^testing.T, log_path: string) -> (port: string, ok: bool) {
	marker :: "\"address\":\"127.0.0.1:"

	for _ in 0 ..< 1500 {
		text := contents(log_path)

		if at := strings.index(text, marker); at >= 0 {
			rest := text[at + len(marker):]

			if end := strings.index_byte(rest, '"'); end > 0 {
				return rest[:end], true
			}
		}

		time.sleep(10 * time.Millisecond)
	}

	testing.expect(t, false, "the peer never reported ready")

	return "", false
}

@(private)
finish :: proc(t: ^testing.T, process: os.Process, name: string) -> bool {
	state, err := os.process_wait(process, 30 * time.Second)

	if err != nil || !state.exited {
		_ = os.process_kill(process)
		_, _ = os.process_wait(process, 5 * time.Second)
		testing.expectf(t, false, "%s did not exit", name)
		return false
	}

	return testing.expectf(t, state.exit_code == 0, "%s exited with %d", name, state.exit_code)
}

@(private)
patterned :: proc(data: string) -> bool {
	for octet, index in transmute([]u8)data {
		if octet != u8('a' + index % 23) {
			return false
		}
	}

	return true
}

@(test)
curl_client_exchanges_multiplexed_streams_with_the_native_server :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	curl := setting("HTTP2_TEST_CURL", DEFAULT_CURL)

	if exit, version, ok := execute({curl, "--version"}); !ok || exit != 0 || !strings.contains(version, "nghttp2/") {
		tool_missing(t, "%s is not a curl built with nghttp2 (set HTTP2_TEST_CURL)", curl)
		return
	}

	work, made := os.make_directory_temp("", "http2-interop-curl-*", context.temp_allocator)

	if !testing.expect(t, made == nil, "work directory") {
		return
	}

	defer os.remove_all(work)
	path :: proc(work, name: string) -> string {
		return strings.concatenate({work, "/", name}, context.temp_allocator)
	}

	upload := make([]u8, UPLOAD_BYTES, context.temp_allocator)

	for &octet, index in upload {
		octet = u8('a' + index % 23)
	}

	if !testing.expect(t, os.write_entire_file(path(work, "upload"), upload) == nil, "upload file") ||
	   !build_native(t, "server", path(work, "server")) {
		return
	}

	// The server takes one connection and exits once four streams have finished.
	server, started := spawn(t, {path(work, "server"), "0", "matrix", "4"}, path(work, "server.log"))

	if !started {
		return
	}

	port, announced := ready_port(t, path(work, "server.log"))

	if !announced {
		_ = os.process_kill(server)
		_, _ = os.process_wait(server, 5 * time.Second)
		return
	}

	base := strings.concatenate({"http://127.0.0.1:", port}, context.temp_allocator)
	url :: proc(base, target: string) -> string {
		return strings.concatenate({base, target}, context.temp_allocator)
	}

	// --next resets the per-transfer options, so each transfer repeats them.
	// One connection carries all four: an upload echoed back, a 50000 octet
	// response field, a 256 KiB download, and a download curl abandons.
	command := [?]string {
		curl, "--parallel", "--parallel-max", "4",
		"-sS", "--http2-prior-knowledge", "--max-time", "30", "-X", "CUSTOM", "-H", "Content-Type:",
		"--data-binary", strings.concatenate({"@", path(work, "upload")}, context.temp_allocator),
		"-o", path(work, "echo"), url(base, "/echo?delay=200"),
		"--next", "-sS", "--http2-prior-knowledge", "--max-time", "30",
		"-D", path(work, "headers"), "-o", path(work, "headers.body"), url(base, "/headers"),
		"--next", "-sS", "--http2-prior-knowledge", "--max-time", "30",
		"-o", path(work, "stream"), url(base, "/stream"),
		"--next", "-sS", "--http2-prior-knowledge", "--max-time", "30", "--max-filesize", "1024",
		"-o", path(work, "cancel"), url(base, "/cancel"),
	}

	_, output, ran := execute(command[:])
	testing.expectf(t, ran, "curl did not run: %s", output)
	finished := finish(t, server, "the native server")
	events := contents(path(work, "server.log"))

	if !finished {
		log.errorf("curl: %s\nserver: %s", output, events)
		return
	}

	testing.expect(t, contents(path(work, "echo")) == string(upload), "the echoed upload differs")
	stream := contents(path(work, "stream"))
	testing.expect(t, len(stream) == STREAM_BYTES && patterned(stream), "the streamed download differs")
	head := contents(path(work, "headers"))
	testing.expectf(t, strings.has_prefix(head, "HTTP/2 200") && len(head) >= LARGE_FIELD, "response head of %d octets", len(head))
	testing.expect(t, len(contents(path(work, "cancel"))) < 8 * 1024 * 1024, "the abandoned download completed")
	// Curl exceeding --max-filesize resets its stream; the server counts it.
	testing.expectf(
		t,
		strings.contains(events, "\"success\":true,\"completed\":4,\"expected\":4") &&
		strings.contains(events, "\"resets\":1,"),
		"server result: %s",
		events,
	)
}

@(test)
native_client_completes_its_matrix_against_an_nghttp2_server :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	prefix := setting("HTTP2_TEST_NGHTTP2", DEFAULT_NGHTTP2)
	library := strings.concatenate({prefix, "/lib/libnghttp2.a"}, context.temp_allocator)

	if !os.exists(library) {
		tool_missing(t, "no %s (set HTTP2_TEST_NGHTTP2 to a libnghttp2 prefix)", library)
		return
	}

	work, made := os.make_directory_temp("", "http2-interop-nghttp2-*", context.temp_allocator)

	if !testing.expect(t, made == nil, "work directory") {
		return
	}

	defer os.remove_all(work)
	peer := strings.concatenate({work, "/peer"}, context.temp_allocator)
	client := strings.concatenate({work, "/client"}, context.temp_allocator)
	peer_log := strings.concatenate({work, "/peer.log"}, context.temp_allocator)
	exit, output, ok := execute(
		{
			"clang",
			"-std=c11",
			"-O2",
			strings.concatenate({"-I", prefix, "/include"}, context.temp_allocator),
			#directory + "/../peer_nghttp2.c",
			library,
			"-o",
			peer,
		},
	)

	if !testing.expectf(t, ok && exit == 0, "building the nghttp2 peer: %s", output) || !build_native(t, "client", client) {
		return
	}

	// The peer starts a graceful shutdown when the sixth request arrives, while
	// the earlier exchanges are still in flight.
	server, started := spawn(t, {peer, "server", "6"}, peer_log)

	if !started {
		return
	}

	port, announced := ready_port(t, peer_log)

	if !announced {
		_ = os.process_kill(server)
		_, _ = os.process_wait(server, 5 * time.Second)
		return
	}

	// The client asserts its own matrix: body patterns and lengths, response
	// trailers, the request trailer the peer saw, a 50000 octet field, a held
	// flow-control window that does not stall a sibling stream, and a reset.
	exit, output, ok = execute({client, port, "matrix"})
	testing.expectf(t, ok && exit == 0, "the native client failed: %s", output)
	finished := finish(t, server, "the nghttp2 peer")
	events := contents(peer_log)
	testing.expectf(
		t,
		strings.contains(output, "\"success\":true,\"completed\":6,\"expected\":6") &&
		strings.contains(output, fmt.tprintf("\"large_header\":%d", LARGE_FIELD)) &&
		goaways(output) > 0,
		"client result: %s",
		output,
	)
	testing.expectf(
		t,
		finished && strings.contains(events, "\"success\":true,\"requests\":6,\"closed\":6,\"resets\":1,\"goaway\":true"),
		"peer result: %s",
		events,
	)
}

@(private)
goaways :: proc(output: string) -> int {
	marker :: "\"goaways\":"
	at := strings.index(output, marker)

	if at < 0 {
		return 0
	}

	rest := output[at + len(marker):]
	end := 0

	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end += 1
	}

	count, _ := strconv.parse_int(rest[:end])

	return count
}
