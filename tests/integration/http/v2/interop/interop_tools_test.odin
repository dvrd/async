package http2_interop_test

// The same file is in tests/integration/http/v3/internal, tests/e2e/async and
// tests/integration/http/v2/interop; only the package line differs. Keep them
// equal.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"

// The independent peers the interop tests run, found on any platform.
//
// curl (HTTP/2 and WebSocket): ASYNC_CURL (or the older HTTP2_TEST_CURL), else
// Homebrew's curl (`brew --prefix curl`), then curl on PATH; the first whose
// `curl -V` lists HTTP2.
//
// curl with WebSocket (ws:// URLs): ASYNC_WS_CURL, else the same candidates;
// the first whose `curl -V` lists the ws protocol.
//
// curl with HTTP/3: ASYNC_HTTP3_CURL (or the older WEBTOOLS_HTTP3_CURL and
// HTTP3_TEST_CURL), else the same candidates; the first whose `curl -V` lists
// HTTP3.
//
// libnghttp2 and libnghttp3 (headers and library for the C peers):
// ASYNC_NGHTTP2_PREFIX (or the older HTTP2_TEST_NGHTTP2) and
// ASYNC_NGHTTP3_PREFIX, each a prefix with include/ and lib/, else
// `pkg-config`, then `brew --prefix`.
//
// A variable that is set is the only candidate: a wrong path is reported, not
// replaced by another one.
//
// A missing tool skips its test with a numbered `Skipping:` warning, so the
// run shows how many interop tests did not run and why (the test runner exits
// without running @(fini) procedures, so there is no end-of-run summary).
// Under CI, ASYNC_STRICT=1 or ASYNC_REQUIRE_INTEROP=1 it fails the test
// instead, unless the variable that names the tool is set to `none`, which
// declares the tool absent on purpose.

Interop_Tool :: enum {
	Curl,
	Curl_WebSocket,
	Curl_HTTP3,
	Nghttp2,
	Nghttp3,
}

@(private = "file")
Found_Tool :: struct {
	once:     sync.Once,
	// The curl path, or the clang arguments that compile and link against
	// the library.
	value:    [dynamic]string,
	reason:   string,
	declined: bool,
}

@(private = "file")
Tool_Spec :: struct {
	variables: []string,
	feature:   string, // curl: the feature or protocol `curl -V` must list
	formula:   string, // the Homebrew formula and the pkg-config module
	header:    string, // a library: its header under include/
	library:   string, // a library: its file name without extension
}

@(private = "file")
SPECS := [Interop_Tool]Tool_Spec {
	.Curl = {variables = {"ASYNC_CURL", "HTTP2_TEST_CURL"}, feature = "HTTP2", formula = "curl"},
	.Curl_WebSocket = {variables = {"ASYNC_WS_CURL"}, feature = "ws", formula = "curl"},
	.Curl_HTTP3 = {
		variables = {"ASYNC_HTTP3_CURL", "WEBTOOLS_HTTP3_CURL", "HTTP3_TEST_CURL"},
		feature = "HTTP3",
		formula = "curl",
	},
	.Nghttp2 = {
		variables = {"ASYNC_NGHTTP2_PREFIX", "HTTP2_TEST_NGHTTP2"},
		formula = "libnghttp2",
		header = "nghttp2/nghttp2.h",
		library = "libnghttp2",
	},
	.Nghttp3 = {
		variables = {"ASYNC_NGHTTP3_PREFIX"},
		formula = "libnghttp3",
		header = "nghttp3/nghttp3.h",
		library = "libnghttp3",
	},
}

@(private = "file")
found: [Interop_Tool]Found_Tool
@(private = "file")
skipped: int

// interop_strict is true when a missing tool must fail its test.
interop_strict :: proc() -> bool {
	ci := os.get_env("CI", context.temp_allocator)
	strict := os.get_env("ASYNC_STRICT", context.temp_allocator)
	required := os.get_env("ASYNC_REQUIRE_INTEROP", context.temp_allocator)

	return ci != "" || strict == "1" || required == "1"
}

// interop_missing reports a tool the test needs and cannot find: a failure
// when strict and not declined, a counted, logged skip otherwise. The caller
// returns after it.
interop_missing :: proc(t: ^testing.T, declined: bool, reason: string, loc := #caller_location) {
	if interop_strict() && !declined {
		testing.expectf(t, false, "interop tool missing: %s", reason, loc = loc)
		return
	}

	count := sync.atomic_add(&skipped, 1) + 1
	log.warnf("Skipping: interop test %d of this package without its tool: %s", count, reason, location = loc)
}

// interop_curl returns a curl with the protocol the test needs, or reports it
// missing.
interop_curl :: proc(t: ^testing.T, tool: Interop_Tool, loc := #caller_location) -> (path: string, ok: bool) {
	assert(tool == .Curl || tool == .Curl_WebSocket || tool == .Curl_HTTP3)
	value := interop_find(t, tool, loc) or_return

	return value[0], true
}

// interop_library returns the clang arguments that compile and link a program
// against the library, after its source files, or reports the library missing.
interop_library :: proc(t: ^testing.T, tool: Interop_Tool, loc := #caller_location) -> (flags: []string, ok: bool) {
	assert(tool == .Nghttp2 || tool == .Nghttp3)

	return interop_find(t, tool, loc)
}

@(private = "file")
interop_find :: proc(t: ^testing.T, tool: Interop_Tool, loc: runtime.Source_Code_Location) -> ([]string, bool) {
	entry := &found[tool]
	sync.once_do_with_data(&entry.once, proc(data: rawptr) {
		context.allocator = runtime.heap_allocator()
		tool := Interop_Tool(uintptr(data))
		tool_find(&found[tool], SPECS[tool])
	}, rawptr(uintptr(tool)))

	if len(entry.value) == 0 {
		interop_missing(t, entry.declined, entry.reason, loc)
		return nil, false
	}

	return entry.value[:], true
}

@(private = "file")
tool_find :: proc(entry: ^Found_Tool, spec: Tool_Spec) {
	for name in spec.variables {
		value := os.get_env(name, context.temp_allocator)

		if value == "none" {
			entry.declined = true
			what := spec.formula if spec.feature == "" else fmt.tprintf("curl with %s", spec.feature)
			entry.reason = fmt.aprintf("%s=none: no %s on this host", name, what)
			return
		}
		if value == "" {
			continue
		}

		if spec.feature != "" {
			if curl_has(value, spec.feature) {
				append(&entry.value, strings.clone(value))
				return
			}
			entry.reason = fmt.aprintf("%s=%s is not a curl with %s", name, value, spec.feature)
			return
		}

		if library_use(entry, spec, fmt.tprintf("%s/include", value), fmt.tprintf("%s/lib", value)) {
			return
		}
		entry.reason = fmt.aprintf("%s=%s has no include/%s and lib/%s", name, value, spec.header, spec.library)
		return
	}

	if spec.feature != "" {
		tried := make([dynamic]string, context.temp_allocator)

		if prefix, ok := brew_prefix(spec.formula); ok {
			append(&tried, fmt.tprintf("%s/bin/curl", prefix))
		}
		if path, ok := path_lookup("curl"); ok {
			append(&tried, path)
		}

		for candidate in tried {
			if curl_has(candidate, spec.feature) {
				append(&entry.value, strings.clone(candidate))
				return
			}
		}

		entry.reason = fmt.aprintf(
			"no curl with %s among %v (set %s, or %s=none to skip)",
			spec.feature,
			tried[:],
			spec.variables[0],
			spec.variables[0],
		)
		return
	}

	if include, ok := run_line({"pkg-config", "--variable=includedir", spec.formula}); ok {
		if libdir, has_libdir := run_line({"pkg-config", "--variable=libdir", spec.formula}); has_libdir {
			if library_use(entry, spec, include, libdir) {
				return
			}
		}
	}
	if prefix, ok := brew_prefix(spec.formula); ok {
		if library_use(entry, spec, fmt.tprintf("%s/include", prefix), fmt.tprintf("%s/lib", prefix)) {
			return
		}
	}

	entry.reason = fmt.aprintf(
		"no %s from pkg-config or Homebrew (set %s, or %s=none to skip)",
		spec.formula,
		spec.variables[0],
		spec.variables[0],
	)
}

@(private = "file")
curl_has :: proc(curl, feature: string) -> bool {
	state, stdout, _, err := os.process_exec({command = {curl, "-V"}}, context.temp_allocator)

	if err != nil || !state.exited || state.exit_code != 0 {
		return false
	}

	text := string(stdout)

	for line in strings.split_lines_iterator(&text) {
		if !strings.has_prefix(line, "Features:") && !strings.has_prefix(line, "Protocols:") {
			continue
		}

		words := line

		for word in strings.fields_iterator(&words) {
			if word == feature {
				return true
			}
		}
	}

	return false
}

// library_use records the flags for headers in include and the library in
// libdir: the static archive when there is one, the shared library otherwise.
@(private = "file")
library_use :: proc(entry: ^Found_Tool, spec: Tool_Spec, include, libdir: string) -> bool {
	if !os.exists(fmt.tprintf("%s/%s", include, spec.header)) {
		return false
	}

	archive := fmt.tprintf("%s/%s.a", libdir, spec.library)

	if os.exists(archive) {
		append(&entry.value, fmt.aprintf("-I%s", include), strings.clone(archive))
		return true
	}

	for extension in ([]string{"so", "dylib"}) {
		if os.exists(fmt.tprintf("%s/%s.%s", libdir, spec.library, extension)) {
			append(
				&entry.value,
				fmt.aprintf("-I%s", include),
				fmt.aprintf("-L%s", libdir),
				fmt.aprintf("-Wl,-rpath,%s", libdir),
				fmt.aprintf("-l%s", spec.library[len("lib"):]),
			)
			return true
		}
	}

	return false
}

// brew_prefix asks Homebrew, when it is installed, where a formula lives.
@(private = "file")
brew_prefix :: proc(formula: string) -> (prefix: string, ok: bool) {
	brew := path_lookup("brew") or_return
	prefix = run_line({brew, "--prefix", formula}) or_return

	return prefix, os.exists(prefix)
}

// run_line runs a command and returns the first line it prints.
@(private = "file")
run_line :: proc(command: []string) -> (line: string, ok: bool) {
	state, stdout, _, err := os.process_exec({command = command}, context.temp_allocator)

	if err != nil || !state.exited || state.exit_code != 0 {
		return "", false
	}

	line = strings.trim_space(string(stdout))

	if end := strings.index_byte(line, '\n'); end >= 0 {
		line = line[:end]
	}

	return strings.clone(line, context.temp_allocator), line != ""
}

// path_lookup finds an executable on PATH.
@(private = "file")
path_lookup :: proc(name: string) -> (path: string, ok: bool) {
	search := os.get_env("PATH", context.temp_allocator)

	for dir in strings.split_iterator(&search, ":") {
		if dir == "" {
			continue
		}

		candidate := fmt.tprintf("%s/%s", dir, name)

		if os.exists(candidate) && !os.is_dir(candidate) {
			return candidate, true
		}
	}

	return "", false
}
