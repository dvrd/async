package main

import j "core:encoding/json"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:sys/posix"
import "core:time"

interop_collection :: proc(work, others: string) -> string {
	shared := join(work, "shared")
	if os.is_dir(shared) {
		return shared
	}
	require(os.make_directory(shared) == nil, "create interop collection")
	require(os.symlink(SOURCE, join(shared, "async")) == nil, "stage async")
	if others != "" {
		root, err := os.get_absolute_path(others, context.temp_allocator)
		require(err == nil, "resolve shared collection")
		files, read_error := os.read_directory_by_path(root, -1, context.allocator)
		require(read_error == nil, "read shared collection")
		defer os.file_info_slice_delete(files, context.allocator)
		for entry in files {
			if entry.name != "async" {
				require(os.symlink(entry.fullpath, join(shared, entry.name)) == nil, "stage dependency")
			}
		}
	}
	return shared
}

build_program :: proc(path, binary, work, label: string, flags: []string, others := "") {
	collection := interop_collection(work, others)
	command := make([dynamic]string)
	append(&command, compiler(), "build", path, fmt.tprintf("-collection:shared=%s", collection), fmt.tprintf("-out:%s", binary))
	defer delete(command)
	append(&command, ..flags)
	delete(run(command[:], work, label))
}

child_drain :: proc(c: ^Child, timeout: time.Duration) -> (stdout: string, exit_code: int) {
	if c.input != nil {
		os.close(c.input)
		c.input = nil
	}
	until := now_ns() + i64(timeout)
	out: [dynamic]u8
	defer delete(out)
	for {
		remaining := until - now_ns()
		require(remaining > 0, "child completion timeout")
		fd := posix.pollfd{fd = posix.FD(os.fd(c.output)), events = {.IN}}
		count := posix.poll(&fd, 1, i32(max(1, remaining / 1_000_000)))
		if count < 0 && posix.errno() == .EINTR {
			continue
		}
		require(count > 0, "child output timeout")
		buffer: [4096]u8
		n, err := os.read(c.output, buffer[:])
		if n == 0 {
			break
		}
		require(err == nil && len(out) + n <= 8 << 20, "child output read failed")
		append(&out, ..buffer[:n])
		os.write(c.transcript, buffer[:n])
	}
	state, err := os.process_wait(c.process, time.Duration(max(0, until - now_ns())))
	require(err == nil, "child completion timeout")
	os.close(c.output)
	os.close(c.errors)
	os.close(c.transcript)
	c.closed = true
	child_record(c, int(state.exit_code))
	return strings.clone(string(out[:])), int(state.exit_code)
}

interop_env :: proc(key, value: string) {
	require(os.set_env(key, value) == nil, fmt.tprintf("set %s", key))
}

interop_feed :: proc(work, label, input: string) -> ^os.File {
	path := join(work, fmt.tprintf("%s.stdin", label))
	require(os.write_entire_file(path, transmute([]u8)input) == nil, "write interop input")
	file, err := os.open(path, {.Read})
	require(err == nil, "open interop input")
	return file
}

interop_main :: proc() {
	require(option("--report") != "" || os.args[1] == "interop-tls-hello" || os.args[1] == "interop-tls-alpn", fmt.tprintf("%s requires --report", os.args[1]))
	work := job_directory
	report := object()
	put(&report, "passed", B(false))
	path := option("--report")
	if path != "" {
		save(path, report)
	}
	switch os.args[1] {
	case "interop-tls-flight":
		interop_flight(work, &report)
	case:
		require(false, "interop command pending")
	}
	put(&report, "passed", B(true))
	if path != "" {
		save(path, report)
	}
}

interop_label :: proc(name: string) -> string {
	return fmt.tprintf("%s-%s", os.args[1], name)
}

interop_output :: proc(args: []string, work, name: string, timeout := 120 * time.Second) -> string {
	label := interop_label(name)
	stdout := run(args, work, label, timeout)
	defer delete(stdout)
	stderr, err := os.read_entire_file(join(work, fmt.tprintf("%s.stderr", label)), context.temp_allocator)
	require(err == nil, "read interop diagnostics")
	return strings.trim_space(fmt.tprintf("%s%s", stdout, string(stderr)))
}

interop_go :: proc(work: string) -> string {
	go := option("--go", "go")
	interop_env("GOTOOLCHAIN", "local")
	root := option("--go-root")
	if root == "" {
		root = interop_output({go, "env", "GOROOT"}, work, "go-root")
	}
	interop_env("GOROOT", root)
	interop_env("GOPROXY", "off")
	interop_env("GOSUMDB", "off")
	return go
}

interop_case :: proc(report: ^j.Object, name, output: string) -> j.Object {
	row := object()
	put(&row, "name", S(name))
	put(&row, "result", S("pass"))
	put(&row, "output", S(output))
	cases, _ := report^["cases"].(j.Array)
	append(&cases, row)
	report^["cases"] = cases
	fmt.printfln("%s: pass", name)
	return row
}

interop_chain :: proc(work, peer, fixtures: string) -> string {
	large := join(work, "large.pem")
	interop_output({peer, "--large-cert", join(fixtures, "rsa2048.pem"), large}, work, "large-cert")
	cert, err := os.read_entire_file(large, context.temp_allocator)
	require(err == nil, "read large certificate")
	chain := join(work, "chain.pem")
	require(os.write_entire_file(chain, transmute([]u8)strings.repeat(string(cert), 16, context.temp_allocator)) == nil, "write certificate chain")
	return chain
}

interop_openssl_client :: proc(work, source, binary: string) {
	flags := strings.fields(interop_output({"pkg-config", "--cflags", "--libs", "openssl"}, work, "openssl-flags"), context.temp_allocator)
	cmd := make([dynamic]string)
	defer delete(cmd)
	append(&cmd, "clang", "-Wall", "-Wextra", "-Werror", source, "-o", binary)
	append(&cmd, ..flags)
	interop_output(cmd[:], work, "build-openssl-client")
}

interop_cpu :: proc() -> (user, system: f64) {
	usage: posix.rusage
	require(posix.getrusage(.CHILDREN, &usage) == .OK, "read child CPU time")
	return f64(usage.ru_utime.tv_sec) + f64(usage.ru_utime.tv_usec) / 1e6,
	       f64(usage.ru_stime.tv_sec) + f64(usage.ru_stime.tv_usec) / 1e6
}

interop_nullable :: proc(value: string) -> j.Value {
	if value == "" {
		return j.Null(nil)
	}
	return S(value)
}

interop_flight :: proc(work: string, report: ^j.Object) {
	source := ROOT + "/tests/e2e/tls/server_flight"
	fixtures := ROOT + "/tests/e2e/tls/credentials/testdata"
	go := interop_go(work)
	put(report, "odin", S(interop_output({compiler(), "version"}, work, "odin-version")))
	put(report, "odin_sha256", j.String(sha(compiler())))
	put(report, "go", S(interop_output({go, "version"}, work, "go-version")))
	sanitize := option("--sanitize")
	put(report, "sanitize", interop_nullable(sanitize))
	flags := make([dynamic]string)
	defer delete(flags)
	if sanitize != "" {
		append(&flags, fmt.tprintf("-sanitize:%s", sanitize))
	}
	binary, peer := join(work, "flight"), join(work, "peer")
	build_program(source, binary, work, interop_label("build"), flags[:])
	interop_output({go, "build", "-o", peer, join(source, "peer.go"), join(source, "quic_peer.go"), join(source, "openssl_peer.go")}, work, "build-go")
	chain := interop_chain(work, peer, fixtures)
	cert, key := join(fixtures, "rsa2048-valid.pem"), join(fixtures, "rsa2048.pem")
	cert4096, key4096 := join(fixtures, "rsa4096-valid.pem"), join(fixtures, "rsa4096.pem")
	for name in ([]string{"rsa2048","rsa4096","large16","altered-client-finished","alpn","opaque","quic","p256","retry","retry-p256","retry-opaque","retry-bad-finished","go-reject-trust","go-reject-hostname","go-reject-time","go-reject-before"}) {
		env, value := "", ""
		switch name {
		case "altered-client-finished": env, value = "WEBTOOLS_BAD_FINISHED", "1"
		case "alpn", "opaque", "quic": env, value = "WEBTOOLS_PARAMETERS", name
		case "p256", "retry", "retry-p256": env, value = "WEBTOOLS_CURVE", name
		case "retry-opaque", "retry-bad-finished":
			env = "WEBTOOLS_PARAMETERS" if name == "retry-opaque" else "WEBTOOLS_BAD_FINISHED"
			value = "opaque" if name == "retry-opaque" else "1"
		case:
			if strings.has_prefix(name, "go-reject-") {
				env, value = "WEBTOOLS_NEGATIVE", name[len("go-reject-"):]
			}
		}
		if env != "" { interop_env(env, value) }
		if name == "retry-opaque" || name == "retry-bad-finished" { interop_env("WEBTOOLS_CURVE", "retry") }
		start := now_ns()
		u, s := interop_cpu()
		c := chain if name == "large16" else cert4096 if name == "rsa4096" else cert
		k := key4096 if name == "rsa4096" else key
		out := interop_output({peer, binary, c, k, work}, work, name)
		row := interop_case(report, name, out)
		if name == "rsa2048" || name == "rsa4096" || name == "large16" {
			after_u, after_s := interop_cpu()
			put(&row, "wall_seconds", N(f64(now_ns()-start)/1e9))
			put(&row, "child_user_cpu_seconds", N(after_u-u))
			put(&row, "child_system_cpu_seconds", N(after_s-s))
		}
		if env != "" { os.unset_env(env) }
		if name == "retry-opaque" || name == "retry-bad-finished" { os.unset_env("WEBTOOLS_CURVE") }
	}
	if openssl := option("--openssl"); openssl != "" {
		put(report, "openssl", S(interop_output({openssl, "version"}, work, "openssl-version")))
		put(report, "openssl_pkg_config", S(interop_output({"pkg-config", "--modversion", "openssl"}, work, "pkg-version")))
		client := join(work, "openssl-large-client")
		interop_openssl_client(work, join(source, "openssl_large_client.c"), client)
		interop_env("WEBTOOLS_OPENSSL", openssl)
		defer os.unset_env("WEBTOOLS_OPENSSL")
		interop_env("WEBTOOLS_OPENSSL_LARGE_CLIENT", client)
		defer os.unset_env("WEBTOOLS_OPENSSL_LARGE_CLIENT")
		for mode in ([]string{"x25519","rsa4096","large16","p256","retry","retry-p256","alpn","trust","hostname","time","before"}) {
			interop_env("WEBTOOLS_OPENSSL_CASE", mode)
			defer os.unset_env("WEBTOOLS_OPENSSL_CASE")
			name := fmt.tprintf("openssl-%s", mode)
			c := chain if mode == "large16" else cert4096 if mode == "rsa4096" else cert
			k := key4096 if mode == "rsa4096" else key
			interop_case(report, name, interop_output({peer, binary, c, k, work}, work, name))
		}
	}
}
