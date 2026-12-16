package main

import "core:fmt"
import "core:os"
import "core:path/filepath"
import "core:slice"
import "core:strings"
import "core:sys/posix"
import "core:time"

// The suite runner tests the library in its src/ layout without modifying the
// checkout. The staged src/ provides the shared:async self-imports; every
// other shared:<dependency> is copied from the shared collection.
LIBRARY :: "async"
// A suite's deadline is a hang guard, not a speed bound, so it is counted in
// the CPU time its process group uses (SUITE_CPU_BUDGET), which a loaded host
// does not inflate the way it inflates wall time: the compress unit suite
// used 113 s of CPU in 265 s of wall time at load 420-680, and the former
// 300 s wall-time deadline failed it under such load. The heaviest suite of a
// full run used 134 s of CPU (compress; next e2e/async at 67 s), so the
// budget is about seven times that. A suite that spins exhausts it; one that
// blocks uses little CPU (an idle test runner about a quarter of a core), so
// SUITE_HANG_LIMIT, in awake time, stops it: about seven times the slowest
// suite measured under load, and inside CI's 60 minute job.
SUITE_CPU_BUDGET :: 15 * time.Minute
SUITE_HANG_LIMIT :: 30 * time.Minute
// A sanitizer makes the code 5 to 20 times slower: under the address
// sanitizer on CI the compress and tls unit suites used SUITE_CPU_BUDGET in
// 4 to 5 minutes of wall time, still running their tests, and were stopped.
// A sanitized suite gets this many times the budget; SUITE_HANG_LIMIT still
// stops one that blocks.
SUITE_SANITIZER_SCALE :: 4
#assert(SUITE_SANITIZER_SCALE > 1)
// A root suite's server memory_limit when its test sets none (the library's
// ASYNC_MEMORY_LIMIT): 64 MiB holds the least plan of a server of up to 40
// workers (server_memory_required) and prefaults about 15 MiB of request
// pools per server.
SUITE_MEMORY_LIMIT :: 64 * 1024 * 1024

// The CPU budget of a suite built with flags.
suite_cpu_budget :: proc(flags: []string) -> time.Duration {
	for flag in flags {
		if strings.has_prefix(flag, "-sanitize:") {
			return SUITE_SANITIZER_SCALE * SUITE_CPU_BUDGET
		}
	}

	return SUITE_CPU_BUDGET
}

// Packages whose unit suite holds exactly one <source>_test.odin for each
// source file (layout_valid); the harness and load107 metrics tests have
// their own tasks.
SUITE_OWNERS :: [?]string {
	"",
	"runtime",
	"http/v3",
	"tls",
	"quic",
	"budget",
	"owned",
	"http",
	"http/hpack",
	"http/v1",
	"websocket",
	"compress",
	"http/v2",
	"http/v2/interop",
}

// Test directories that no suite owner selects but another task runs.
UNOWNED_TEST_DIRECTORIES :: [?]string{"tests/load/load107/metrics/tests"} // task test:metrics

// Capsule layers (docs/architecture.md). Only the root composes every layer.
Layer :: struct {
	name:  string,
	layer: int,
}
LAYERS :: [?]Layer {
	{"budget", 0},
	{"compress", 0},
	{"http", 0},
	{"http/hpack", 0},
	{"owned", 0},
	{"runtime", 0},
	{"http/v1", 1},
	{"websocket", 1},
	{"http/v2", 1},
	{"tls", 1},
	{"quic", 2},
	{"http/v3", 3},
}

Layer_Exception :: struct {from, to: string}
LAYER_EXCEPTIONS :: [?]Layer_Exception{}

// suite_owners lists every package that owns a suite.
suite_owners :: proc() -> []string {
	@(static) owners := SUITE_OWNERS

	return owners[:]
}

// The kinds of suite (docs/testing.md), in the order a run takes them.
Suite_Kind :: enum {
	Unit,        // tests/unit/<package>/, compiled inside the package
	Internal,    // tests/integration/<package>/internal/, compiled inside the package
	Integration, // tests/integration/<package>/, a package over the capsule's public names
	E2E,         // tests/e2e/async/ and tests/e2e/consumer/, over shared:async
}
Suite_Kinds :: bit_set[Suite_Kind]

Suite :: struct {
	relative: string,
	owner:    string,
	kind:     Suite_Kind,
}

// An in-package suite declares the package it tests and reaches its private
// declarations: the runner compiles it inside a staged copy of src/<package>.
in_package :: proc(kind: Suite_Kind) -> bool {
	return kind == .Unit || kind == .Internal
}

// The job directory owns every temporary file of one tool invocation. TMPDIR
// points at its tmp/ subdirectory for the invocation and every process it
// starts, test runs included: two runs on one host (two worktrees, parallel
// stress copies) then never share a scratch path, and the files a suite
// leaves go with the job. The subdirectory keeps them apart from the staged
// repository and the binaries beside it.
job_directory: string
job_begin :: proc() {
	temporaries: string
	job_directory, temporaries = job_make()
	defer delete(temporaries)
	require(os.set_env("TMPDIR", temporaries) == nil, "temporary directory selection failed")
}
// job_make creates a job directory and its tmp/ subdirectory and returns both
// paths; it reads TMPDIR but does not change it.
job_make :: proc() -> (path, temporaries: string) {
	error: os.Error
	path, error = os.make_directory_temp("", "async-native-tools-", context.allocator)
	require(error == nil, "temporary directory failed")
	temporaries = strings.concatenate({path, "/tmp"})
	require(os.make_directory(temporaries) == nil, "temporary directory failed")
	return
}
job_end :: proc() {
	if job_directory != "" {
		os.remove_all(job_directory)
		job_directory = ""
	}
}
quit :: proc(code: int) -> ! {
	cleanup_children()
	job_end()
	os.exit(code)
}
stop :: proc(code: int, format: string, args: ..any) -> ! {
	fmt.eprintfln(format, ..args)
	quit(code)
}

// shared_root selects the collection that provides dependencies.
shared_root :: proc(selected: string = "") -> string {
	if selected != "" {
		return selected
	}

	if value := option("--shared-root"); value != "" {
		return value
	}

	if value := os.get_env("WEBTOOLS_SHARED", context.allocator); value != "" {
		return value
	}

	return strings.concatenate({compiler_root(), "/shared"})
}
compiler_root :: proc() -> string {
	state, output, errors, error := os.process_exec({command = {compiler(), "root"}}, context.allocator)
	defer delete(errors)

	if error != nil || state.exit_code != 0 {
		stop(2, "Cannot run the Odin compiler: %s", compiler())
	}

	return strings.trim_right(strings.trim_space(string(output)), "/")
}

// run_text runs a command and returns its trimmed standard output.
run_text :: proc(command: []string) -> (string, bool) {
	state, output, errors, error := os.process_exec({command = command}, context.allocator)
	defer delete(errors)

	if error != nil || state.exit_code != 0 {
		return "", false
	}

	return strings.trim_space(string(output)), true
}

// binary_sha extracts the commit after the colon in `odin version`.
binary_sha :: proc(version: string) -> string {
	index := strings.last_index_byte(version, ':')

	if index < 0 {
		return ""
	}

	return version[index + 1:]
}

binary_matches :: proc(version, pin: string) -> bool {
	sha := binary_sha(version)
	return sha != "" && strings.has_prefix(pin, sha)
}

// odin_pin_check says whether the Odin fork and compiler match the commit in
// <repository>/ODIN_COMMIT, which CI tests with. ASYNC_STRICT_ODIN=1 makes a
// mismatch fatal.
odin_pin_check :: proc(repository: string) {
	strict := os.get_env("ASYNC_STRICT_ODIN", context.temp_allocator) == "1"

	data, read_error := os.read_entire_file(join(repository, "ODIN_COMMIT"), context.allocator)

	if read_error != nil {
		fmt.println("No ODIN_COMMIT: the Odin fork commit is not pinned")
		return
	}

	pin := strings.trim_space(string(data))
	fork := compiler_root()
	head, known := run_text({"git", "-C", fork, "rev-parse", "HEAD"})

	if !known {
		fmt.printfln("Odin fork commit unknown; pinned %s", pin)
		return
	}

	message: string

	if head != pin {
		message = fmt.tprintf("Odin fork at %s, pinned %s: results may differ from CI", head, pin)
	} else if version, ok := run_text({compiler(), "version"}); ok && !binary_matches(version, pin) {
		message = fmt.tprintf("Odin binary built from %s, pinned %s: rebuild the compiler", binary_sha(version), pin)
	} else if status, _ := run_text({"git", "-C", fork, "status", "--porcelain", "--untracked-files=no"}); status != "" {
		message = fmt.tprintf("Odin fork at %s with uncommitted changes", pin)
	}

	if message == "" {
		fmt.printfln("Odin fork at %s (pinned)", pin)
	} else if strict {
		stop(2, "%s", message)
	} else {
		fmt.println(message)
	}
}

// A child in its own process group, so a timeout or an interrupt also stops
// the test binary that the compiler started.
interrupt: posix.Signal
group: posix.pid_t
on_interrupt :: proc "c" (signal: posix.Signal) {
	interrupt = signal
}
group_stop :: proc() {
	if group <= 0 {
		return
	}

	status: i32
	posix.kill(-group, .SIGTERM)

	for _ in 0 ..< 250 {
		if posix.waitpid(group, &status, {.NOHANG}) != 0 {
			group = 0
			return
		}

		time.sleep(20 * time.Millisecond)
	}

	posix.kill(-group, .SIGKILL)
	posix.waitpid(group, &status, {})
	group = 0
}
// group_run runs command in a process group of its own and waits for it: for
// at most timeout of awake time and, when cpu_budget is positive, at most
// cpu_budget of CPU time summed over the group's processes.
group_run :: proc(command: []string, directory: string, timeout: time.Duration, label: string, cpu_budget: time.Duration = 0) -> int {
	arguments := make([]cstring, len(command) + 1)
	defer delete(arguments)

	for argument, index in command {
		arguments[index] = strings.clone_to_cstring(argument, context.temp_allocator)
	}

	folder := strings.clone_to_cstring(directory, context.temp_allocator)
	pid := posix.fork()

	if pid < 0 {
		stop(2, "Cannot start %s", label)
	}

	if pid == 0 {
		posix.setpgid(0, 0)

		if posix.chdir(folder) != .OK {
			posix._exit(127)
		}

		if null := posix.open("/dev/null", {}); null >= 0 {
			posix.dup2(null, 0)
		}

		posix.execvp(arguments[0], raw_data(arguments))
		posix._exit(127)
	}

	posix.setpgid(pid, pid)
	group = pid
	until := now_ns() + i64(timeout)
	status: i32
	used := make(map[posix.pid_t]i64)
	defer delete(used)
	sampled := now_ns()

	for {
		if posix.waitpid(pid, &status, {.NOHANG}) == pid {
			group = 0
			break
		}

		if interrupt != .NONE {
			group_stop()
			quit(128 + int(interrupt))
		}

		if now_ns() > until {
			fmt.eprintfln("Test timeout: %s ran %v without finishing", label, timeout)
			group_stop()
			return 124
		}

		if cpu_budget > 0 && now_ns() - sampled >= i64(time.Second) {
			sampled = now_ns()
			group_cpu_sample(pid, &used)
			total: i64

			for _, cpu in used {
				total += cpu
			}

			if total > i64(cpu_budget) {
				fmt.eprintfln("Test timeout: %s used %v of CPU without finishing", label, time.Duration(total))
				group_stop()
				return 124
			}
		}

		time.sleep(20 * time.Millisecond)
	}

	if posix.WIFEXITED(status) {
		return int(posix.WEXITSTATUS(status))
	}

	return 128 + int(posix.WTERMSIG(status))
}

// stage_tree copies the tracked and untracked unignored files of a Git
// checkout, or every non-hidden file of a plain directory (an imported copy).
stage_tree :: proc(source, target: string) {
	if os.exists(join(source, ".git")) {
		state, listing, errors, error := os.process_exec(
			{command = {"git", "-C", source, "ls-files", "--cached", "--others", "--exclude-standard", "-z"}},
			context.allocator,
		)
		defer delete(listing)
		defer delete(errors)

		if error != nil || state.exit_code != 0 {
			stop(2, "Cannot list the files of %s", source)
		}

		remaining := string(listing)

		for path in strings.split_iterator(&remaining, "\x00") {
			from := join(source, path)

			if path == "" || !os.is_file(from) {
				continue
			}

			to := join(target, path)
			made := os.make_directory_all(filepath.dir(to))

			if (made != nil && made != .Exist) || os.copy_file(to, from) != nil {
				stop(2, "Cannot stage %s", from)
			}
		}

		return
	}

	made := os.make_directory_all(target)

	if made != nil && made != .Exist {
		stop(2, "Cannot stage %s", source)
	}

	files, error := os.read_directory_by_path(source, -1, context.allocator)

	if error != nil {
		stop(2, "Cannot read %s", source)
	}

	defer os.file_info_slice_delete(files, context.allocator)

	for file in files {
		if strings.has_prefix(file.name, ".") {
			continue
		}

		if os.is_directory(file.fullpath) {
			stage_tree(file.fullpath, join(target, file.name))
		} else if os.is_file(file.fullpath) && os.copy_file(join(target, file.name), file.fullpath) != nil {
			stop(2, "Cannot stage %s", file.fullpath)
		}
	}
}

// import_path returns the quoted path of an import declaration.
import_path :: proc(line: string) -> (string, bool) {
	rest := strings.trim_left(line, " \t")

	if !strings.has_prefix(rest, "import ") && !strings.has_prefix(rest, "import\t") {
		return "", false
	}

	open := strings.index_byte(rest, '"')

	if open < 0 {
		return "", false
	}

	close := strings.index_byte(rest[open + 1:], '"')

	if close < 0 {
		return "", false
	}

	return rest[open + 1:][:close], true
}

Import :: struct {
	file, path: string,
}

// collect_imports gathers the import declarations of every Odin file in a
// tree. An SDK scan skips its test packages.
collect_imports :: proc(root: string, imports: ^[dynamic]Import, sdk := false) {
	files, error := os.read_directory_by_path(root, -1, context.allocator)

	if error != nil {
		return
	}

	defer os.file_info_slice_delete(files, context.allocator)

	for file in files {
		if strings.has_prefix(file.name, ".") {
			continue
		}

		if os.is_directory(file.fullpath) {
			if !sdk || file.name != "tests" {
				collect_imports(file.fullpath, imports, sdk)
			}

			continue
		}

		if !strings.has_suffix(file.name, ".odin") || (sdk && strings.has_suffix(file.name, "_test.odin")) {
			continue
		}

		data, read_error := os.read_entire_file(file.fullpath, context.allocator)

		if read_error != nil {
			continue
		}

		defer delete(data)
		remaining := string(data)

		for line in strings.split_lines_iterator(&remaining) {
			if path, found := import_path(line); found {
				append(imports, Import{strings.clone(file.fullpath), strings.clone(path)})
			}
		}
	}
}
imports_delete :: proc(imports: ^[dynamic]Import) {
	for item in imports {
		delete(item.file)
		delete(item.path)
	}

	delete(imports^)
}

// shared_name returns the library that a shared:<name> import selects.
shared_name :: proc(path: string) -> (string, bool) {
	if !strings.has_prefix(path, "shared:") {
		return "", false
	}

	name := path[len("shared:"):]

	if slash := strings.index_byte(name, '/'); slash >= 0 {
		name = name[:slash]
	}

	return name, name != ""
}

// relative_target resolves a relative import lexically against its file.
relative_target :: proc(item: Import) -> (string, bool) {
	if !strings.has_prefix(item.path, "./") && !strings.has_prefix(item.path, "../") {
		return "", false
	}

	resolved, _ := filepath.clean(join(filepath.dir(item.file), item.path), context.temp_allocator)

	return resolved, true
}
inside :: proc(path, tree: string) -> bool {
	return path == tree || (strings.has_prefix(path, tree) && path[len(tree)] == '/')
}

// escapes reports the relative imports of a scan that leave a tree. The
// library's own sources must reach other libraries through shared:<name>.
escapes :: proc(tree, scan: string) -> bool {
	imports: [dynamic]Import
	defer imports_delete(&imports)
	collect_imports(scan, &imports)
	found := false

	for item in imports {
		if resolved, relative := relative_target(item); relative && !inside(resolved, tree) {
			if !found {
				fmt.eprintln("Relative imports leave the repository; use shared:<library> instead:")
			}

			fmt.eprintfln("%s\t%s", item.file, resolved)
			found = true
		}
	}

	return found
}

// The suite that imports the library as a consumer does.
CONSUMER_SUITE :: "tests/e2e/consumer"

// A consumer needs no subpackage: every import of the consumer suite is
// shared:async itself, core: or base:. One of shared:async/<package>, or a
// relative path into the library's sources, reports the file and fails the
// run once the whole suite was scanned.
consumer_imports_valid :: proc(repository, shared: string) -> bool {
	imports: [dynamic]Import
	defer imports_delete(&imports)
	collect_imports(join(repository, CONSUMER_SUITE), &imports)
	library := join(shared, LIBRARY)
	valid := true

	for item in imports {
		reaches := strings.has_prefix(item.path, strings.concatenate({"shared:", LIBRARY, "/"}, context.temp_allocator))
		if resolved, relative := relative_target(item); relative {
			reaches ||= inside(resolved, join(repository, "src")) || inside(resolved, library)
		}
		if reaches {
			fmt.eprintfln("Consumer test imports %s; use the facade (%s)", item.path, item.file)
			valid = false
		}
	}

	return valid
}

// stage_dependencies copies the transitive closure of shared:<name> imports
// from the shared collection. The library itself resolves to its staged src/.
stage_dependencies :: proc(repository, shared, source, sdk: string) -> string {
	pending: [dynamic]string
	seen: [dynamic]string
	defer delete(pending)
	defer delete(seen)
	imports: [dynamic]Import
	collect_imports(join(repository, "src"), &imports)
	collect_imports(join(repository, "tests"), &imports)
	// The compiler's own packages may import shared:<name> too (core:net/quic
	// imports shared:async); those dependencies are staged as well.
	collect_imports(join(sdk, "core"), &imports, true)
	collect_imports(join(sdk, "vendor"), &imports, true)

	for item in imports {
		if name, valid := shared_name(item.path); valid {
			append(&pending, strings.clone(name))
		}
	}

	imports_delete(&imports)
	append(&seen, LIBRARY)
	names := strings.builder_make()

	for len(pending) > 0 {
		name := pop(&pending)

		if slice.contains(seen[:], name) {
			continue
		}

		append(&seen, name)
		origin := join(source, name)

		if !os.is_directory(origin) {
			stop(2, "Missing dependency shared:%s in %s", name, source)
		}

		target := strings.clone(join(shared, name))
		stage_tree(origin, target)
		fmt.sbprintf(&names, " %s", name)
		nested: [dynamic]Import
		collect_imports(target, &nested)

		for item in nested {
			if next, valid := shared_name(item.path); valid {
				append(&pending, strings.clone(next))
			} else if resolved, relative := relative_target(item); relative && !inside(resolved, target) {
				// Old-layout libraries import their siblings as "../surf".
				if !inside(resolved, shared) || resolved == shared {
					stop(2, "shared:%s imports outside the collection: %s", name, resolved)
				}

				sibling := resolved[len(shared) + 1:]

				if slash := strings.index_byte(sibling, '/'); slash >= 0 {
					sibling = sibling[:slash]
				}

				append(&pending, strings.clone(sibling))
			}
		}

		imports_delete(&nested)
	}

	return strings.to_string(names)
}

// unit_directory holds the unit tests of a package: one <source>_test.odin
// for each source file of a runtime package. Unit tests compile inside their
// package.
unit_directory :: proc(owner: string) -> string {
	return "tests/unit" if owner == "" else strings.concatenate({"tests/unit/", owner})
}

// integration_directory holds the integration suite of a capsule: a package
// of its own over the capsule's public names, with real sockets, threads and
// processes. The root package has none: its public API is tested in
// tests/e2e/async (E2E_SUITE).
integration_directory :: proc(owner: string) -> string {
	return strings.concatenate({"tests/integration/", owner if owner != "" else LIBRARY})
}

// internal_directory holds the in-package integration suite of a package:
// tests that need its private declarations and also sockets or threads. It
// compiles inside the package like a unit suite, is exempt from the
// one-test-file-per-source rule, and runs with the integration suites.
internal_directory :: proc(owner: string) -> string {
	return strings.concatenate({integration_directory(owner), "/internal"})
}

// The root package's public API suite.
E2E_SUITE :: "tests/e2e/async"
odin_files :: proc(directory: string, tests: bool) -> [dynamic]string {
	names: [dynamic]string
	files, error := os.read_directory_by_path(directory, -1, context.allocator)

	if error != nil {
		return names
	}

	defer os.file_info_slice_delete(files, context.allocator)

	for file in files {
		if strings.has_suffix(file.name, ".odin") && strings.has_suffix(file.name, "_test.odin") == tests {
			append(&names, strings.clone(file.name))
		}
	}

	slice.sort(names[:])

	return names
}

// layout_valid requires exactly one unit test file for each source file of a
// package in SUITE_OWNERS, which lists every package.
layout_valid :: proc(root: string) -> bool {
	valid := true

	for owner in SUITE_OWNERS {
		source := "src" if owner == "" else strings.concatenate({"src/", owner})
		unit := unit_directory(owner)
		sources := odin_files(join(root, source), false)
		tests := odin_files(join(root, unit), true)

		for name in sources {
			expected := strings.concatenate({strings.trim_suffix(name, ".odin"), "_test.odin"})

			if !slice.contains(tests[:], expected) {
				fmt.eprintfln("Missing unit tests for %s/%s: expected %s/%s", source, name, unit, expected)
				valid = false
			}
		}

		for name in tests {
			expected := strings.concatenate({strings.trim_suffix(name, "_test.odin"), ".odin"})

			if !slice.contains(sources[:], expected) {
				fmt.eprintfln("Missing source for %s/%s: expected %s/%s", unit, name, source, expected)
				valid = false
			}
		}
	}

	return valid
}

capsule_layer :: proc(name: string) -> int {
	for entry in LAYERS {
		if entry.name == name {
			return entry.layer
		}
	}
	return -1
}

capsule_name :: proc(src, directory: string) -> string {
	if directory == src {
		return ""
	}
	return directory[len(src) + 1:] if inside(directory, src) else directory
}

capsule_display :: proc(name: string) -> string {
	return "(root)" if name == "" else name
}

// suites_complete fails when a directory under tests/ holds a *_test.odin file
// that no suite owner selects: select_suites would never run it, silently.
suites_complete :: proc(root: string) -> bool {
	owned: [dynamic]string
	defer delete(owned)

	for owner in suite_owners() {
		append(&owned, unit_directory(owner), internal_directory(owner))

		if owner != "" {
			append(&owned, integration_directory(owner))
		}
	}

	append(&owned, E2E_SUITE, CONSUMER_SUITE)

	for allowed in UNOWNED_TEST_DIRECTORIES {
		append(&owned, allowed)
	}

	orphans: [dynamic]string
	defer delete(orphans)
	find_orphan_suites(root, "tests", owned[:], &orphans)
	slice.sort(orphans[:])

	for orphan in orphans {
		fmt.eprintfln("Test directory %s belongs to no suite and would never run; add its package to SUITE_OWNERS", orphan)
	}

	return len(orphans) == 0
}

find_orphan_suites :: proc(root, directory: string, owned: []string, orphans: ^[dynamic]string) {
	files, error := os.read_directory_by_path(join(root, directory), -1, context.allocator)

	if error != nil {
		return
	}

	defer os.file_info_slice_delete(files, context.allocator)
	holds_tests := false

	for file in files {
		if file.type == .Directory {
			find_orphan_suites(root, strings.concatenate({directory, "/", file.name}, context.temp_allocator), owned, orphans)
		} else if strings.has_suffix(file.name, "_test.odin") {
			holds_tests = true
		}
	}

	if holds_tests && !slice.contains(owned, directory) {
		append(orphans, strings.clone(directory))
	}
}

layers_valid :: proc(root: string) -> bool {
	src := join(root, "src")
	imports: [dynamic]Import
	defer imports_delete(&imports)
	collect_imports(src, &imports)

	exceptions := LAYER_EXCEPTIONS
	matched: [len(LAYER_EXCEPTIONS)]bool
	violations := 0
	for item in imports {
		directory := filepath.dir(item.file)
		from := capsule_name(src, directory)
		if from == "" {
			continue
		}

		from_layer := capsule_layer(from)
		to := item.path
		reason: string
		switch {
		case from_layer < 0:
			reason = "package has no layer"
		case strings.has_prefix(to, "base:"), strings.has_prefix(to, "core:"), strings.has_prefix(to, "vendor:"):
			continue
		case to == "shared:async":
			to = ""
		case strings.has_prefix(to, "shared:async/"):
			to = strings.trim_prefix(to, "shared:async/")
		case strings.contains(to, ":"):
			reason = "capsules depend only on core and lower capsules"
		case:
			resolved, _ := filepath.clean(join(directory, to), context.temp_allocator)
			to = capsule_name(src, resolved)
		}

		if reason == "" {
			if to == from { // A doc-comment example can name its own package.
				continue
			}
			to_layer := capsule_layer(to)
			if to != "" && to_layer < 0 {
				reason = "target has no layer"
			} else if index, found := slice.linear_search(exceptions[:], Layer_Exception{from, to}); found {
				matched[index] = true
				continue
			} else if to == "" {
				reason = "capsules never import the root package"
			} else if to_layer >= from_layer {
				reason = fmt.tprintf("layer %d may only import lower layers, %s is %d", from_layer, to, to_layer)
			} else {
				continue
			}
		}

		fmt.eprintfln("Capsule violation: %s imports %s (%s)", from, capsule_display(to), reason)
		violations += 1
	}

	for entry, i in LAYER_EXCEPTIONS {
		if !matched[i] {
			fmt.eprintfln("Stale capsule exception: %s -> %s; delete it", entry.from, capsule_display(entry.to))
			violations += 1
		}
	}
	return violations == 0
}

// select_suites lists the test directories of the selected package.
select_suites :: proc(root, selected: string, kinds: Suite_Kinds) -> [dynamic]Suite {
	suites: [dynamic]Suite

	for owner in suite_owners() {
		if selected != "all" && selected != owner {
			continue
		}

		candidates := [?]Suite {
			{unit_directory(owner), owner, .Unit},
			{internal_directory(owner), owner, .Internal},
			{integration_directory(owner) if owner != "" else E2E_SUITE, owner, .Integration if owner != "" else .E2E},
		}

		for candidate in candidates {
			if tests := odin_files(join(root, candidate.relative), true); candidate.kind in kinds && len(tests) > 0 {
				append(&suites, candidate)
			}
		}
	}

	// The consumer suite: a program that imports only shared:async, as Saba
	// and surf will (consumer_imports_valid checks it).
	if .E2E in kinds && (selected == "all" || selected == "consumer") {
		append(&suites, Suite{CONSUMER_SUITE, "", .E2E})
	}

	slice.sort_by(suites[:], proc(a, b: Suite) -> bool {return a.relative < b.relative if a.kind == b.kind else a.kind < b.kind})

	return suites
}
package_directory :: proc(repository, owner: string) -> string {
	return join(repository, "src" if owner == "" else strings.concatenate({"src/", owner}))
}

// test_main stages the checkout and runs the selected suites.
test_main :: proc() {
	root := strings.clone(ROOT)
	selected := "all"
	dependency_source := ""
	kinds: Suite_Kinds
	flags: [dynamic]string
	arguments := os.args[2:]

	for index := 0; index < len(arguments); index += 1 {
		argument := arguments[index]
		value := arguments[index + 1] if index + 1 < len(arguments) else ""

		switch argument {
		case "--odin":
			index += 1
		case "--shared", "--shared-root":
			dependency_source = value
			index += 1
		case "--package":
			selected = value
			index += 1
		case "--root":
			root = value
			index += 1
		case "--unit":
			kinds += {.Unit}
		case "--integration":
			kinds += {.Internal, .Integration}
		case "--e2e":
			kinds += {.E2E}
		case "--":
		case:
			if strings.has_prefix(argument, "-collection:shared=") {
				dependency_source = argument[len("-collection:shared="):]
			} else {
				append(&flags, argument)
			}
		}
	}

	if selected == LIBRARY || selected == "." {
		selected = ""
	}

	absolute, root_error := os.get_absolute_path(root, context.allocator)

	if root_error != nil || !os.is_directory(join(absolute, "src")) {
		stop(2, "No src/ in %s", root)
	}

	root, _ = filepath.clean(absolute)
	dependency_source = shared_root(dependency_source)

	if !os.is_directory(dependency_source) {
		stop(2, "No shared collection at %s", dependency_source)
	}

	if !layout_valid(root) {
		quit(2)
	}

	if !layers_valid(root) {
		quit(2)
	}

	if !suites_complete(root) {
		quit(2)
	}

	if !zero_none_valid(root) || !root_names_valid(root) || !api_snapshot_valid(root) || !api_stable_names_valid(root) {
		quit(2)
	}

	if kinds == {} {
		kinds = ~Suite_Kinds{}
	}

	suites := select_suites(root, selected, kinds)

	if len(suites) == 0 {
		stop(2, "No matching test suites")
	}

	posix.signal(.SIGINT, on_interrupt)
	posix.signal(.SIGTERM, on_interrupt)
	posix.signal(.SIGHUP, on_interrupt)

	// Stage the repository with its geometry intact (src/ beside tests/), so
	// paths relative to tests/<package>/ resolve as they do in the checkout.
	// Symbolic links are resolved first: the compiler reports resolved paths.
	work, work_error := os.get_absolute_path(job_directory, context.allocator)
	require(work_error == nil, "temporary directory path")

	if resolved := posix.realpath(strings.clone_to_cstring(work, context.temp_allocator)); resolved != nil {
		work = strings.clone_from_cstring(resolved)
		posix.free(rawptr(resolved))
	}

	repository := strings.concatenate({work, "/repository"})
	// The collection is the staged repository itself, with the library linked
	// beside src/ at the same depth. A unit test compiled through the
	// collection (shared:async/<package>) then resolves a relative #load the
	// same way it does when compiled through src/<package>.
	shared := repository
	stage_tree(root, repository)
	require(
		os.symlink(strings.concatenate({repository, "/src"}), strings.concatenate({shared, "/", LIBRARY})) == nil,
		"library staging failed",
	)

	if escapes(join(repository, "src"), join(repository, "src")) || escapes(repository, join(repository, "tests")) {
		quit(2)
	}

	if !consumer_imports_valid(repository, shared) {
		quit(2)
	}

	names := stage_dependencies(repository, shared, dependency_source, compiler_root())
	fmt.printfln("Library %s from %s/src; dependencies from %s:%s", LIBRARY, root, dependency_source, names)
	odin_pin_check(root)

	// A suite that builds its own fixture programs invokes $ODIN: give it a
	// compiler that sees the staged collection.
	real := compiler()
	wrapper := strings.concatenate({work, "/odin"})
	script := fmt.aprintf(
		"#!/bin/sh\ncase \"$1\" in version|root) exec '%s' \"$@\" ;; esac\nexec '%s' \"$@\" '-collection:shared=%s'\n",
		real,
		real,
		shared,
	)
	require(os.write_entire_file(wrapper, transmute([]u8)script) == nil, "compiler wrapper write")
	require(posix.chmod(strings.clone_to_cstring(wrapper), {.IRUSR, .IWUSR, .IXUSR}) == .OK, "compiler wrapper mode")
	require(os.set_env("ODIN", wrapper) == nil, "compiler wrapper selection")

	// The library itself is vetted before any test file is staged into it.
	vet_library(join(repository, "src"), repository, shared)

	for suite in suites {
		target := join(repository, suite.relative)
		// An in-package suite is staged into its package for its own run
		// only, so a unit and an internal suite of one package build apart:
		// tests/unit/ into src/, tests/unit/<package>/ and
		// tests/integration/<package>/internal/ into src/<package>/.
		staged: [dynamic]string
		defer {
			for path in staged {
				os.remove(path)
				delete(path)
			}
			delete(staged)
		}

		if in_package(suite.kind) {
			directory := strings.clone(target)
			defer delete(directory)
			target = package_directory(repository, suite.owner)

			for name in odin_files(directory, true) {
				to := strings.clone(join(target, name))

				if os.exists(to) || os.copy_file(to, join(directory, name)) != nil {
					stop(2, "Cannot stage %s/%s into %s", suite.relative, name, target)
				}

				append(&staged, to)
			}
		}

		command, valid := suite_command(compiler(), target, shared, suite.owner, work, flags[:])
		defer delete(command)

		if !valid {
			stop(2, "A suite always fails on a tracked leak or bad free: drop the flag that turns it off")
		}

		fmt.printfln("Testing %s", suite.relative)
		status := group_run(command[:], repository, SUITE_HANG_LIMIT, suite.relative, suite_cpu_budget(flags[:]))

		if status != 0 {
			quit(status)
		}
	}
}

// Without this define the test runner of core:testing only logs a leak or a
// bad free that its tracking allocator saw, and the suite passes.
SUITE_BAD_MEMORY_DEFINE :: "-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true"

// suite_command builds the command with which odin compiles and runs one
// suite, with flags and SUITE_BAD_MEMORY_DEFINE once. It is not valid when a
// flag turns memory tracking or its failures off.
suite_command :: proc(
	odin, target, shared, owner, work: string,
	flags: []string,
	allocator := context.allocator,
) -> (
	command: [dynamic]string,
	valid: bool,
) {
	command = make([dynamic]string, allocator)
	collection := fmt.aprintf("-collection:shared=%s", shared, allocator = allocator)
	append(&command, odin, "test", target, collection)
	append(&command, ..flags)
	has_output := false
	has_define := false
	valid = true

	for flag in flags {
		has_output ||= strings.has_prefix(flag, "-out:")
		has_define ||= flag == SUITE_BAD_MEMORY_DEFINE

		if strings.has_prefix(flag, "-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=") {
			valid &&= flag == SUITE_BAD_MEMORY_DEFINE
		}

		if strings.has_prefix(flag, "-define:ODIN_TEST_TRACK_MEMORY=") {
			valid &&= flag == "-define:ODIN_TEST_TRACK_MEMORY=true"
		}
	}

	if !has_define {
		append(&command, SUITE_BAD_MEMORY_DEFINE)
	}

	// Every server prefaults its pools at startup, and a zero
	// memory_limit is three quarters of the machine: the root's suites,
	// which begin hundreds of servers, build with a small default.
	if owner == "" {
		append(&command, fmt.aprintf("-define:ASYNC_MEMORY_LIMIT=%d", SUITE_MEMORY_LIMIT, allocator = allocator))
	}

	if !has_output {
		append(&command, fmt.aprintf("-out:%s/tests", work, allocator = allocator))
	}

	return command, valid
}

// vet_library checks every package under directory with -vet, tests excluded:
// an unused import or a shadowed declaration fails the run. The packages are
// checked one by one because odin check takes a single package.
vet_library :: proc(directory, repository, shared: string) {
	if len(odin_files(directory, false)) > 0 {
		command := []string{compiler(), "check", directory, "-vet", "-no-entry-point", fmt.aprintf("-collection:shared=%s", shared)}
		label := strings.trim_prefix(directory, repository)
		fmt.printfln("Vetting %s", label)
		status := group_run(command, repository, SUITE_HANG_LIMIT, strings.concatenate({"vet ", label}), SUITE_CPU_BUDGET)

		if status != 0 {
			quit(status)
		}
	}

	files, error := os.read_directory_by_path(directory, -1, context.allocator)

	if error != nil {
		return
	}

	defer os.file_info_slice_delete(files, context.allocator)

	for file in files {
		if os.is_directory(file.fullpath) && !strings.has_prefix(file.name, ".") {
			vet_library(file.fullpath, repository, shared)
		}
	}
}

// compatibility_main proves that an older Core source root reports connect as
// Unsupported while existing TCP and available UDP remain usable.
compatibility_main :: proc() {
	old_core := option("--old-core-root")

	if !os.is_directory(join(old_core, "core")) || !os.is_directory(join(old_core, "base")) {
		stop(2, "A selected older Core source root is required: --old-core-root PATH")
	}

	posix.signal(.SIGINT, on_interrupt)
	posix.signal(.SIGTERM, on_interrupt)
	posix.signal(.SIGHUP, on_interrupt)
	packages := strings.concatenate({job_directory, "/packages"})
	probe := strings.concatenate({job_directory, "/probe"})
	require(os.make_directory_all(packages) == nil, "fixture collection staging failed")
	require(os.symlink(SOURCE, strings.concatenate({packages, "/", LIBRARY})) == nil, "library staging failed")
	require(os.set_env("ODIN_ROOT", old_core) == nil, "older Core selection failed")
	status := group_run(
		{
			compiler(),
			"build",
			ROOT + "/tests/e2e/programs/connect_compatibility",
			fmt.tprintf("-collection:fixture=%s", packages),
			"-thread-count:1",
			"-sanitize:address",
			"-warnings-as-errors",
			fmt.tprintf("-out:%s", probe),
		},
		ROOT,
		120 * time.Second,
		"connect compatibility build",
	)

	if status == 0 {
		status = group_run({probe}, ROOT, 120 * time.Second, "connect compatibility probe")
	}

	if status != 0 {
		quit(status)
	}

	fmt.println("Older-Core connect Unsupported; existing TCP and available UDP remain usable")
}
