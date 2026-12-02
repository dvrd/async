package main

import j "core:encoding/json"
import "core:fmt"
import "core:net"
import "core:path/filepath"
import "core:os"
import "core:strings"
import "core:strconv"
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

// build_in_package builds a program that declares `name`, a package of src/,
// to reach its private declarations: the program's files are compiled inside a
// copy of src/<name>, and that copy's tree is the shared collection.
build_in_package :: proc(path, name, binary, work, label: string, flags: []string) {
	staged := join(work, "in-package")
	library := join(staged, "async")
	copy_tree(SOURCE, library)
	target := join(library, name)
	files, read_error := os.read_directory_by_path(path, -1, context.allocator)
	require(read_error == nil, "read in-package program")
	defer os.file_info_slice_delete(files, context.allocator)
	for file in files {
		if file.type == .Regular && strings.has_suffix(file.name, ".odin") {
			to := join(target, file.name)
			require(!os.exists(to) && os.copy_file(to, file.fullpath) == nil, "stage in-package program")
		}
	}
	command := make([dynamic]string)
	defer delete(command)
	append(&command, compiler(), "build", target, fmt.tprintf("-collection:shared=%s", staged), fmt.tprintf("-out:%s", binary))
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

// How a watched child ended (child_drain_watched).
Drain_End :: enum {
	Exited,
	// Neither its output nor that of the watched companion grew for the
	// stall limit.
	Stalled,
	// It kept making progress past the hang limit.
	Hung,
}

// child_drain for a child that may run long but must keep making progress:
// its stdout, its stderr or the stderr of companion (another child it talks
// to) must grow within every stall interval, and the whole run must end
// within hang. A child that stalls or hangs is stopped and its end says
// which; the caller decides what that fails.
child_drain_watched :: proc(
	c: ^Child,
	stall, hang: time.Duration,
	companion: ^Child = nil,
) -> (
	stdout: string,
	exit_code: int,
	end: Drain_End,
) {
	if c.input != nil {
		os.close(c.input)
		c.input = nil
	}
	sizes :: proc(c, companion: ^Child) -> (total: i64) {
		n, _ := os.file_size(c.errors)
		total += n
		if companion != nil && !companion.closed {
			m, _ := os.file_size(companion.errors)
			total += m
		}
		return
	}
	until := now_ns() + i64(hang)
	moved := now_ns()
	seen := sizes(c, companion)
	out: [dynamic]u8
	defer delete(out)
	for {
		now := now_ns()
		if now >= until || now - moved >= i64(stall) {
			end = .Hung if now >= until else .Stalled
			child_stop(c)
			return strings.clone(string(out[:])), -1, end
		}
		fd := posix.pollfd{fd = posix.FD(os.fd(c.output)), events = {.IN}}
		count := posix.poll(&fd, 1, 1000)
		if count < 0 && posix.errno() == .EINTR {
			continue
		}
		require(count >= 0, "child output poll failed")
		if size := sizes(c, companion); size != seen {
			seen = size
			moved = now_ns()
		}
		if count == 0 {
			continue
		}
		buffer: [4096]u8
		n, err := os.read(c.output, buffer[:])
		if n == 0 {
			break
		}
		require(err == nil && len(out) + n <= 8 << 20, "child output read failed")
		append(&out, ..buffer[:n])
		os.write(c.transcript, buffer[:n])
		moved = now_ns()
	}
	state, err := os.process_wait(c.process, 30 * time.Second)
	require(err == nil, "child completion timeout")
	os.close(c.output)
	os.close(c.errors)
	os.close(c.transcript)
	c.closed = true
	child_record(c, int(state.exit_code))
	return strings.clone(string(out[:])), int(state.exit_code), .Exited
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
	if os.args[1] == "interop-quic-ecn" {
		work := job_directory
		source := join(ROOT, "tests/interop/quic/ecn")
		fixture, peer := join(work, "fixture"), join(work, "peer")
		build_program(source, fixture, work, interop_label("build-fixture"), {})
		interop_output({"clang", "-std=c11", "-Wall", "-Wextra", "-Werror", join(source, "peer.c"), "-o", peer}, work, "build-peer")
		fmt.println(interop_output({peer, fixture}, work, "ecn"))
		return
	}
	require(option("--report") != "" || os.args[1] == "interop-tls-hello" || os.args[1] == "interop-tls-alpn", fmt.tprintf("%s requires --report", os.args[1]))
	work := job_directory
	report := object()
	put(&report, "passed", B(false))
	path := option("--report")
	if path != "" {
		save(path, report)
	}
	switch os.args[1] {
	case "interop-quic-cross-path":
		interop_cross_path(work, &report)
	case "interop-quic-zero-rtt":
		interop_zero_rtt(work, &report)
	case "interop-tls-verify":
		interop_verify(work, &report)
	case "interop-tls-resumption":
		interop_resumption(work, &report)
	case "interop-tls-mtls":
		interop_mtls(work, &report)
	case "interop-tls-alpn":
		interop_alpn(work)
	case "interop-tls-hello":
		interop_hello(work)
	case "interop-tls-signing":
		interop_signing(work, &report)
	case "interop-tls-offer":
		interop_offer(work, &report)
	case "interop-tls-tcp":
		interop_tcp(work, &report)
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
	source := ROOT + "/tests/interop/tls/server_flight"
	fixtures := ROOT + "/tests/testdata/credentials"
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

Interop_TCP_Case :: struct {
	name, cert, key, groups, mode: string,
	count: int,
}

INTEROP_TCP_CASES := [?]Interop_TCP_Case{
	{"go-x25519", "rsa2048-valid.pem", "rsa2048.pem", "", "normal", 1},
	{"go-rsa4096", "rsa4096-valid.pem", "rsa4096.pem", "", "normal", 1},
	{"go-chain16", "@chain", "rsa2048.pem", "", "normal", 1},
	{"go-p256", "rsa2048-valid.pem", "rsa2048.pem", "", "p256", 1},
	{"go-retry", "rsa2048-valid.pem", "rsa2048.pem", "", "retry", 1},
	{"go-retry-p256", "rsa2048-valid.pem", "rsa2048.pem", "", "retry-p256", 1},
	{"go-concurrent", "rsa2048-valid.pem", "rsa2048.pem", "", "normal", 8},
	{"go-key-update", "rsa2048-valid.pem", "rsa2048.pem", "", "key-update", 1},
	{"go-fragment", "rsa2048-valid.pem", "rsa2048.pem", "", "fragment", 1},
	{"go-backpressure", "rsa2048-valid.pem", "rsa2048.pem", "", "backpressure", 1},
	{"go-rotate", "rsa2048-valid.pem", "rsa2048.pem", "", "rotate", 8},
	{"go-raw-oversize", "rsa2048-valid.pem", "rsa2048.pem", "", "raw-oversize", 1},
	{"go-raw-type", "rsa2048-valid.pem", "rsa2048.pem", "", "raw-type", 1},
	{"go-raw-truncate", "rsa2048-valid.pem", "rsa2048.pem", "", "raw-truncate", 1},
	{"go-timeout", "rsa2048-valid.pem", "rsa2048.pem", "", "timeout", 1},
	{"go-cancel", "rsa2048-valid.pem", "rsa2048.pem", "", "cancel", 1},
	{"go-close-active", "rsa2048-valid.pem", "rsa2048.pem", "", "close-active", 1},
	{"go-trust", "rsa2048-valid.pem", "rsa2048.pem", "", "trust", 1},
	{"go-hostname", "rsa2048-valid.pem", "rsa2048.pem", "", "hostname", 1},
	{"go-time", "rsa2048-valid.pem", "rsa2048.pem", "", "time", 1},
	{"go-before", "rsa2048-valid.pem", "rsa2048.pem", "", "before", 1},
	{"go-no-alpn", "rsa2048-valid.pem", "rsa2048.pem", "", "no-alpn", 1},
	{"go-no-overlap", "rsa2048-valid.pem", "rsa2048.pem", "", "no-overlap", 1},
	{"go-bad-record", "rsa2048-valid.pem", "rsa2048.pem", "", "bad-record", 1},
	{"go-ecdsa", "p256-valid.pem", "p256.pem", "", "normal", 1},
	{"go-ecdsa-sec1", "p256-valid.pem", "p256-sec1.pem", "", "normal", 1},
	{"go-ecdsa-p256", "p256-valid.pem", "p256.pem", "", "p256", 1},
	{"go-ecdsa-retry", "p256-valid.pem", "p256.pem", "", "retry", 1},
	{"go-ecdsa-retry-p256", "p256-valid.pem", "p256.pem", "", "retry-p256", 1},
	{"go-ecdsa-key-update", "p256-valid.pem", "p256.pem", "", "key-update", 1},
	{"go-ecdsa-fragment", "p256-valid.pem", "p256.pem", "", "fragment", 1},
	{"go-ecdsa-backpressure", "p256-valid.pem", "p256.pem", "", "backpressure", 1},
	{"go-ecdsa-rotate", "p256-valid.pem", "p256.pem", "", "rotate", 8},
	{"go-ecdsa-concurrent", "p256-valid.pem", "p256.pem", "", "normal", 8},
	{"go-ecdsa-bad-record", "p256-valid.pem", "p256.pem", "", "bad-record", 1},
	{"go-ecdsa-trust", "p256-valid.pem", "p256.pem", "", "trust", 1},
	{"go-ecdsa-hostname", "p256-valid.pem", "p256.pem", "", "hostname", 1},
	{"go-ecdsa-time", "p256-valid.pem", "p256.pem", "", "time", 1},
	{"go-ecdsa-before", "p256-valid.pem", "p256.pem", "", "before", 1},
	{"go-ecdsa-no-overlap", "p256-valid.pem", "p256.pem", "", "no-overlap", 1},
	{"go-pss-rsa", "pss-rsa-chain.pem", "rsa2048.pem", "", "normal", 1},
	{"go-pss-ec", "pss-ec-chain.pem", "p256.pem", "", "normal", 1},
	{"go-pss-rsa-p256", "pss-rsa-chain.pem", "rsa2048.pem", "", "p256", 1},
	{"go-pss-ec-retry", "pss-ec-chain.pem", "p256.pem", "", "retry", 1},
	{"go-pss-rsa-fragment", "pss-rsa-chain.pem", "rsa2048.pem", "", "fragment", 1},
	{"go-pss-ec-key-update", "pss-ec-chain.pem", "p256.pem", "", "key-update", 1},
	// The server sends a chain whatever signature_algorithms_cert names and
	// the client's verification decides (RFC 8446 section 4.4.2.2, as Go's
	// crypto/tls; commit 4a51291 "fix(tls): serve the certificate chain
	// whatever signature_algorithms_cert names"). Go's x509 verifies
	// PSS-SHA384, and refuses a salt other than the hash length, an MGF1
	// digest other than the outer one, and a leaf its configured anchor (the
	// file's last certificate) did not sign: those fail in verification.
	{"go-pss-salt20", "pss-salt20-chain.pem", "rsa2048.pem", "", "bad-chain", 1},
	{"go-pss-sha384", "pss-sha384-chain.pem", "rsa2048.pem", "", "normal", 1},
	{"go-pss-mgf384", "pss-mgf384-chain.pem", "rsa2048.pem", "", "bad-chain", 1},
	{"go-pss-wrong-issuer", "pss-wrong-issuer-chain.pem", "rsa2048.pem", "", "bad-chain", 1},
	{"go-pss-tampered", "pss-tampered-chain.pem", "rsa2048.pem", "", "bad-chain", 1},
	{"openssl-x25519", "rsa2048-valid.pem", "rsa2048.pem", "X25519", "normal", 1},
	{"openssl-rsa4096", "rsa4096-valid.pem", "rsa4096.pem", "X25519", "normal", 1},
	{"openssl-chain16", "@chain", "rsa2048.pem", "X25519", "normal", 1},
	{"openssl-p256", "rsa2048-valid.pem", "rsa2048.pem", "P-256", "normal", 1},
	{"openssl-retry", "rsa2048-valid.pem", "rsa2048.pem", "P-256:X25519", "normal", 1},
	{"openssl-retry-p256", "rsa2048-valid.pem", "rsa2048.pem", "P-384:P-256", "normal", 1},
	{"openssl-key-update", "rsa2048-valid.pem", "rsa2048.pem", "X25519", "key-update-peer", 1},
	{"openssl-trust", "rsa2048-valid.pem", "rsa2048.pem", "X25519", "peer-reject", 1},
	{"openssl-hostname", "rsa2048-valid.pem", "rsa2048.pem", "X25519", "peer-reject", 1},
	{"openssl-time", "rsa2048-valid.pem", "rsa2048.pem", "X25519", "peer-reject", 1},
	{"openssl-before", "rsa2048-valid.pem", "rsa2048.pem", "X25519", "peer-reject", 1},
	{"openssl-ecdsa", "p256-valid.pem", "p256.pem", "X25519", "normal", 1},
	{"openssl-ecdsa-sec1", "p256-valid.pem", "p256-sec1.pem", "X25519", "normal", 1},
	{"openssl-ecdsa-p256", "p256-valid.pem", "p256.pem", "P-256", "normal", 1},
	{"openssl-ecdsa-retry", "p256-valid.pem", "p256.pem", "P-256:X25519", "normal", 1},
	{"openssl-ecdsa-retry-p256", "p256-valid.pem", "p256.pem", "P-384:P-256", "normal", 1},
	{"openssl-ecdsa-key-update", "p256-valid.pem", "p256.pem", "X25519", "key-update-peer", 1},
	{"openssl-ecdsa-trust", "p256-valid.pem", "p256.pem", "X25519", "peer-reject", 1},
	{"openssl-ecdsa-hostname", "p256-valid.pem", "p256.pem", "X25519", "peer-reject", 1},
	{"openssl-ecdsa-time", "p256-valid.pem", "p256.pem", "X25519", "peer-reject", 1},
	{"openssl-ecdsa-before", "p256-valid.pem", "p256.pem", "X25519", "peer-reject", 1},
	{"openssl-pss-rsa", "pss-rsa-chain.pem", "rsa2048.pem", "X25519", "normal", 1},
	{"openssl-pss-ec", "pss-ec-chain.pem", "p256.pem", "X25519", "normal", 1},
	{"openssl-pss-rsa-p256", "pss-rsa-chain.pem", "rsa2048.pem", "P-256", "normal", 1},
	{"openssl-pss-ec-retry", "pss-ec-chain.pem", "p256.pem", "P-256:X25519", "normal", 1},
	{"openssl-pss-ec-key-update", "pss-ec-chain.pem", "p256.pem", "X25519", "key-update-peer", 1},
	// The same chains reach OpenSSL (commit 4a51291), which verifies PSS with
	// a 20-byte salt and with SHA-384, builds the wrong-issuer leaf's path from
	// its CA file (the PSS root) past the stray certificate, and fails the
	// MGF384 signature.
	{"openssl-pss-salt20", "pss-salt20-chain.pem", "rsa2048.pem", "X25519", "normal", 1},
	{"openssl-pss-sha384", "pss-sha384-chain.pem", "rsa2048.pem", "X25519", "normal", 1},
	{"openssl-pss-mgf384", "pss-mgf384-chain.pem", "rsa2048.pem", "X25519", "peer-reject", 1},
	{"openssl-pss-wrong-issuer", "pss-wrong-issuer-chain.pem", "rsa2048.pem", "X25519", "normal", 1},
	// The client lists ecdsa_secp256r1_sha256 alone, which signs the P-256
	// leaf's CertificateVerify but not the RSA-PSS chain: the server sends the
	// chain anyway (commit 4a51291) and OpenSSL verifies it.
	{"openssl-pss-ec-no-offer", "pss-ec-chain.pem", "p256.pem", "X25519", "normal", 1},
	{"openssl-pss-tampered", "pss-tampered-chain.pem", "rsa2048.pem", "X25519", "peer-reject", 1},
}

interop_tcp :: proc(work: string, report: ^j.Object) {
	source := ROOT + "/tests/interop/tls/server_tcp"
	fixtures := ROOT + "/tests/testdata/credentials"
	go, openssl := interop_go(work), option("--openssl", "openssl")
	sanitize, filter := option("--sanitize"), option("--case")
	put(report, "scope", S("actual native async TCP record adapter; owned peers, not broad platform/performance certification"))
	put(report, "sanitizer", interop_nullable(sanitize))
	put(report, "case_filter", interop_nullable(filter))
	put(report, "compiler_sha256", j.String(sha(compiler())))
	put(report, "compiler", S(interop_output({compiler(), "version"}, work, "odin-version")))
	put(report, "go", S(interop_output({go, "version"}, work, "go-version")))
	put(report, "openssl", S(interop_output({openssl, "version"}, work, "openssl-version")))
	flags := make([dynamic]string)
	defer delete(flags)
	append(&flags, "-warnings-as-errors")
	if sanitize != "" { append(&flags, fmt.tprintf("-sanitize:%s", sanitize)) }
	native, peer, client := join(work, "server"), join(work, "peer"), join(work, "openssl-client")
	build_program(source, native, work, interop_label("build"), flags[:])
	interop_output({go,"build","-o",peer,join(source,"peer.go")}, work, "build-go", 100*time.Second)
	interop_openssl_client(work, join(source, "openssl_client.c"), client)
	chain := interop_chain(work, peer, fixtures)
	matched := 0
	for spec in INTEROP_TCP_CASES {
		if !strings.has_prefix(spec.name, filter) { continue }
		matched += 1
		cert := chain if spec.cert == "@chain" else join(fixtures, spec.cert)
		key := join(fixtures, spec.key)
		if spec.groups == "" {
			args := make([dynamic]string)
			defer delete(args)
			append(&args, peer, native, cert, key, fmt.tprintf("%d", spec.count), spec.mode)
			if spec.mode == "rotate" {
				ec := strings.has_prefix(spec.name, "go-ecdsa")
				append(&args, join(fixtures, "p256-other-valid.pem" if ec else "rsa4096-valid.pem"), join(fixtures, "p256-other.pem" if ec else "rsa4096.pem"))
			}
			start := now_ns()
			output := interop_output(args[:], work, spec.name, 100*time.Second)
			row := interop_case(report, spec.name, output)
			put(&row, "seconds", N(f64(now_ns()-start)/1e9))
		} else {
			label := interop_label(fmt.tprintf("%s-server", spec.name))
			server := child_start({native, cert, key, "1", spec.mode}, work, label)
			defer child_stop(server)
			line := child_line(server, 5*time.Second)
			require(strings.has_prefix(line, "READY "), line)
			name := spec.name[len("openssl-"):]
			ca := join(fixtures, "rsa4096-valid.pem") if strings.has_suffix(name, "trust") else join(fixtures, "pss-root.pem") if strings.has_prefix(name, "pss-") else cert
			output := interop_output({client, strings.trim_space(line[6:]), ca, spec.groups, name}, work, spec.name, 100*time.Second)
			stdout, code := child_drain(server, 25*time.Second)
			require(code == 0 && strings.contains(stdout, "DONE 1"), fmt.tprintf("%s: %s", spec.name, stdout))
			stderr, err := os.read_entire_file(join(work, fmt.tprintf("%s.stderr", label)), context.temp_allocator)
			require(err == nil, "read server diagnostics")
			interop_case(report, spec.name, fmt.tprintf("%s\n%s%s", output, stdout, string(stderr)))
		}
	}
	require(matched > 0, "no matching cases")
}

Interop_Cred :: struct { cert, key, roots, host: string }
OFFER_SUITES := [?]string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}
OFFER_GROUPS := [?]string{"X25519MLKEM768", "X448", "P-384", "X25519", "P-256"}

offer_row :: proc(report: ^j.Object, name, output: string) {
	row := object()
	put(&row, "name", S(name))
	put(&row, "output", S(strings.trim_space(output)))
	cases, _ := report^["cases"].(j.Array)
	append(&cases, row)
	report^["cases"] = cases
	fmt.printfln("%s: pass", name)
}

offer_client :: proc(work: string, report: ^j.Object, name, program, suite, group, sigalg: string, cred: Interop_Cred) {
	listener, err := net.listen_tcp({net.IP4_Loopback, 0})
	require(err == nil, "allocate loopback port")
	ep, endpoint_error := net.bound_endpoint(listener)
	net.close(listener)
	require(endpoint_error == nil, "read loopback port")
	port := fmt.tprintf("%d", ep.port)
	args := make([dynamic]string)
	defer delete(args)
	append(&args, option("--openssl","openssl"), "s_server", "-accept", fmt.tprintf("127.0.0.1:%s",port), "-cert",cred.cert,"-key",cred.key,"-tls1_3","-ciphersuites",suite)
	if program == "socket" {
		append(&args, "-alpn","http/1.1")
	} else {
		append(&args, "-groups",group)
	}
	append(&args, "-rev","-quiet")
	if sigalg != "" { append(&args, "-sigalgs",sigalg) }
	server := child_start(args[:], work, interop_label(fmt.tprintf("%s-listen",name)))
	defer child_stop(server)
	os.close(server.input)
	server.input = nil
	ready := false
	for _ in 0..<200 {
		socket, dial_error := net.dial_tcp_until(ep, time.time_add(time.now(),200*time.Millisecond))
		if dial_error == nil {
			net.close(socket)
			ready = true
			break
		}
		time.sleep(20*time.Millisecond)
	}
	require(ready, "OpenSSL server never listened")
	resize(&args,0)
	append(&args,join(work,program),"127.0.0.1",port,cred.roots,cred.host)
	if program == "client" { append(&args,suite,group) }
	output := strings.trim_space(run(args[:], work, interop_label(name),30*time.Second))
	if program == "client" {
		require(strings.has_prefix(output,"OK "), output)
	} else {
		require(output == fmt.tprintf("OK %s Http_1_1",suite), output)
	}
	offer_row(report,name,output)
}

offer_server :: proc(work: string, report: ^j.Object, name, suite, group: string, cred: Interop_Cred, hellos := 1) {
	server := child_start({join(work,"server"),cred.cert,cred.key},work,interop_label(fmt.tprintf("%s-listen",name)))
	defer child_stop(server)
	line := child_line(server)
	require(strings.has_prefix(line,"READY "),line)
	feed := interop_feed(work,name,"from openssl\n")
	defer os.close(feed)
	client := child_start({option("--openssl","openssl"),"s_client","-connect",strings.trim_space(line[6:]),"-tls1_3","-ciphersuites",suite,"-groups",group,"-CAfile",cred.roots,"-verify_return_error","-servername",cred.host,"-ign_eof","-msg"},work,interop_label(name),feed)
	out, _ := child_drain(client,30*time.Second)
	log, code := child_drain(server,30*time.Second)
	require(code == 0 && strings.contains(out,"served by odin") && strings.contains(out,"Verify return code: 0 (ok)") && strings.count(out,", ClientHello") == hellos && strings.contains(out,suite),fmt.tprintf("offer failed: %s",name))
	last := strings.trim_space(log)
	if idx := strings.last_index(last,"\n"); idx >= 0 { last = last[idx+1:] }
	offer_row(report,name,last)
}

interop_offer :: proc(work: string, report: ^j.Object) {
	base :: ROOT + "/tests/interop/tls"
	fix :: ROOT + "/tests/testdata/credentials"
	mtls :: ROOT + "/tests/testdata/mtls"
	for program in ([]string{"client","server","socket"}) {
		build_program(join(base+"/offer_matrix",program),join(work,program),work,interop_label(fmt.tprintf("build-%s",program)),{})
	}
	put(report,"openssl",S(interop_output({option("--openssl","openssl"),"version"},work,"openssl-version")))
	ed := Interop_Cred{fix+"/leaf.pem",fix+"/key.pem",fix+"/root.pem","localhost"}
	rsa := Interop_Cred{mtls+"/server.pem",mtls+"/server-key.pem",mtls+"/root.pem","localhost"}
	p256 := Interop_Cred{fix+"/p256-valid.pem",fix+"/p256.pem",fix+"/p256-valid.pem","synthetic.invalid"}
	p384 := Interop_Cred{fix+"/p384-valid.pem",fix+"/p384.pem",fix+"/p384-valid.pem","synthetic.invalid"}
	for suite in OFFER_SUITES {
		for group in OFFER_GROUPS {
			offer_client(work,report,fmt.tprintf("client %s %s ed25519",suite,group),"client",suite,group,"ed25519",ed)
		}
	}
	for sig, i in ([]string{"rsa_pss_rsae_sha256","rsa_pss_rsae_sha384","rsa_pss_rsae_sha512","ecdsa_secp256r1_sha256","ecdsa_secp384r1_sha384"}) {
		for suite in OFFER_SUITES {
			offer_client(work,report,fmt.tprintf("client %s X25519 %s",suite,sig),"client",suite,"X25519",sig,rsa if i<3 else p256 if i==3 else p384)
		}
	}
	for cred,i in ([]Interop_Cred{ed,rsa,p256,p384}) {
		labels := [4]string{"ed25519","rsa","ecdsa-p256","ecdsa-p384"}
		label := labels[i]
		for suite in OFFER_SUITES {
			offer_client(work,report,fmt.tprintf("socket %s %s",suite,label),"socket",suite,"","",cred)
		}
	}
	for suite in OFFER_SUITES {
		for group in OFFER_GROUPS {
			offer_server(work,report,fmt.tprintf("server %s %s rsa",suite,group),suite,group,rsa)
		}
		offer_server(work,report,fmt.tprintf("server %s X25519 ecdsa-p256",suite),suite,"X25519",p256)
	}
	for groups in ([]string{"P-521:X25519MLKEM768","P-521:X448","P-521:P-384:P-256"}) {
		offer_server(work,report,fmt.tprintf("server retry %s",groups),OFFER_SUITES[1],groups,rsa,2)
	}
}

interop_signing :: proc(work: string, report: ^j.Object) {
	fixture :: ROOT + "/tests/testdata/credentials"
	go, openssl := interop_go(work), option("--openssl","openssl")
	interop_env("GO111MODULE","off")
	interop_env("GOTMPDIR",work)
	sanitizer := option("--sanitize","address")
	put(report,"sanitizer",S(sanitizer))
	put(report,"compiler_sha256",j.String(sha(compiler())))
	put(report,"compiler",S(interop_output({compiler(),"version"},work,"odin-version")))
	put(report,"go",S(interop_output({go,"version"},work,"go-version")))
	put(report,"openssl",S(interop_output({openssl,"version"},work,"openssl-version")))
	program :: ROOT + "/tests/interop/tls/signing"
	binary, peer := join(work,"native"), join(work,"peer")
	build_in_package(program,"tls",binary,work,interop_label("build"),{fmt.tprintf("-sanitize:%s",sanitizer),"-thread-count:1","-warnings-as-errors"})
	interop_output({go,"build","-o",peer,program+"/verify.go"},work,"build-go",180*time.Second)
	results := array()
	for profile in ([]string{"rsa2048","rsa4096","p256"}) {
		target := join(work,profile)
		require(os.make_directory(target)==nil,"create signing directory")
		cert := join(fixture,fmt.tprintf("%s-valid.pem",profile))
		key := join(fixture,fmt.tprintf("%s.pem",profile))
		native := interop_output({binary,cert,key,target},work,profile,180*time.Second)
		files, err := os.glob(join(target,"*.sig"),context.temp_allocator)
		require(err == nil && len(files)==64,"expected 64 signatures")
		hashes := make(map[string]bool)
		defer delete(hashes)
		for file in files { hashes[sha(file)] = true }
		require(len(hashes)==64,"hedged signing repeated signatures")
		cmd := make([dynamic]string)
		defer delete(cmd)
		append(&cmd,peer,cert)
		append(&cmd,..files)
		go_result := interop_output(cmd[:],work,fmt.tprintf("%s-go",profile),180*time.Second)
		public := join(target,"public.pem")
		pem := fmt.tprintf("%s\n",interop_output({openssl,"x509","-in",cert,"-pubkey","-noout"},work,fmt.tprintf("%s-public",profile),180*time.Second))
		require(os.write_entire_file(public,transmute([]u8)pem)==nil,"write public key")
		message := join(target,"message")
		require(os.write_entire_file(message,transmute([]u8)string("credential-concurrency-fixture"))==nil,"write signing message")
		for file,i in files {
			resize(&cmd,0)
			append(&cmd,openssl,"dgst","-sha256","-verify",public,"-signature",file)
			if strings.has_prefix(profile,"rsa") { append(&cmd,"-sigopt","rsa_padding_mode:pss","-sigopt","rsa_pss_saltlen:32","-sigopt","rsa_mgf1_md:sha256") }
			append(&cmd,message)
			output := interop_output(cmd[:],work,fmt.tprintf("%s-verify-%d",profile,i),180*time.Second)
			require(output=="Verified OK", output)
		}
		row := object()
		put(&row,"profile",S(profile))
		put(&row,"native",S(native))
		put(&row,"go",S(go_result))
		put(&row,"signatures",I(i64(len(files))))
		put(&row,"unique_signatures",I(i64(len(hashes))))
		put(&row,"openssl_verified",I(i64(len(files))))
		append(&results,row)
	}
	put(report,"results",results)
}

interop_hello :: proc(work: string) {
	generators :: ROOT + "/tests/testdata/tls"
	go := interop_go(work)
	interop_env("GOTMPDIR",work)
	captures := join(work,"tests/testdata/tls")
	require(os.make_directory_all(captures)==nil,"create capture directory")
	previous,err := os.get_working_directory(context.temp_allocator)
	require(err==nil && os.set_working_directory(work)==nil,"enter capture directory")
	defer os.set_working_directory(previous)
	interop_output({go,"version"},work,"go-version",60*time.Second)
	interop_output({go,"run",generators+"/generate_server_go_hello.go"},work,"go-capture",60*time.Second)
	flags := strings.fields(interop_output({"pkg-config","--cflags","--libs","openssl"},work,"openssl-flags",10*time.Second),context.temp_allocator)
	cmd := make([dynamic]string)
	defer delete(cmd)
	capture := join(work,"openssl-capture")
	append(&cmd,"cc",generators+"/generate_server_openssl_hello.c","-o",capture)
	append(&cmd,..flags)
	interop_output(cmd[:],work,"build-openssl",60*time.Second)
	interop_output({capture},work,"openssl-capture",60*time.Second)
	binary := join(work,"check")
	build_program(ROOT+"/tests/interop/tls/server_hello",binary,work,interop_label("build"),{"-sanitize:address","-warnings-as-errors"})
	fmt.println(interop_output({binary,join(captures,"server_go_client_hello.wire"),join(captures,"server_openssl_client_hello.wire")},work,"check",60*time.Second))
}

interop_files :: proc(inventory: ^j.Object, dir: string, recursive, absolute: bool) {
	entries, err := os.read_directory_by_path(dir,-1,context.allocator)
	require(err==nil,fmt.tprintf("inventory %s",dir))
	defer os.file_info_slice_delete(entries,context.allocator)
	for entry in entries {
		path := join(dir,entry.name)
		if entry.type == .Directory && recursive {
			interop_files(inventory,path,true,absolute)
		} else if entry.type == .Regular && (!recursive || strings.has_suffix(entry.name,".odin")) {
			interop_hash(inventory,path,absolute)
		}
	}
}

interop_hash :: proc(inventory: ^j.Object,path: string,absolute: bool) {
	key := path
	if !absolute {
		relative, err := filepath.rel(ROOT,path,context.temp_allocator)
		require(err == .None,"relative manifest path")
		key = relative
	}
	inventory^[strings.clone(key)] = j.String(sha(path))
}

interop_manifest :: proc(source, fixture, command: string) -> j.Object {
	out := object()
	quic := strings.has_prefix(command,"interop-quic")
	interop_files(&out,source,false,quic)
	interop_files(&out,fixture,false,quic)
	interop_files(&out,join(ROOT,"src/tls"),true,quic)
	switch command {
	case "interop-tls-mtls":
		for path in ([]string{"src/quic/handshake.odin","src/quic/connection.odin"}) {
			interop_hash(&out,join(ROOT,path),false)
		}
	case "interop-tls-resumption":
		if path := join(ROOT,"src/quic/post_handshake.odin"); os.is_file(path) {
			interop_hash(&out,path,false)
		}
	case "interop-quic-cross-path":
		interop_files(&out,join(ROOT,"src"),true,true)
		interop_hash(&out,join(ROOT,"tools/harness/interop.odin"),true)
	case "interop-quic-zero-rtt":
		for dir in ([]string{join(ROOT,"src/quic"),join(ROOT,"src/http/v3")}) {
			interop_files(&out,dir,true,true)
		}
		interop_hash(&out,join(ROOT,"tools/harness/interop.odin"),true)
	}
	return out
}

interop_check_manifest :: proc(report: ^j.Object,before: j.Object,source,fixture: string) {
	after := interop_manifest(source,fixture,os.args[1])
	unchanged := len(before)==len(after)
	for key, value in before {
		unchanged = unchanged && text(value)==text(after[key])
	}
	put(report,"source_unchanged",B(unchanged))
	require(unchanged,"source changed during interop matrix")
	put(report,"source_sha256",before)
}

interop_record_child :: proc(report: ^j.Object,c: ^Child,args: []string,work,label: string,timeout: time.Duration,prefix := "") -> string {
	out,code := child_drain(c,timeout)
	errlog, err := os.read_entire_file(join(work,fmt.tprintf("%s.stderr",label)),context.temp_allocator)
	require(err==nil,"read peer diagnostics")
	stdout := fmt.tprintf("%s%s",prefix,out)
	row := object()
	argv := array()
	for arg in args { append(&argv,S(arg)) }
	put(&row,"command",argv)
	put(&row,"returncode",I(i64(code)))
	put(&row,"stdout",S(stdout))
	put(&row,"stderr",S(string(errlog)))
	commands,_ := report^["commands"].(j.Array)
	append(&commands,row)
	report^["commands"] = commands
	if code!=0 { save(option("--report"),report^) }
	require(code==0,fmt.tprintf("%s: %s%s",label,stdout,string(errlog)))
	return stdout
}

interop_record :: proc(report: ^j.Object,args: []string,work,name: string,timeout: time.Duration,feed: ^os.File=nil) -> string {
	label := interop_label(name)
	c := child_start(args,work,label,feed)
	return interop_record_child(report,c,args,work,label,timeout)
}

interop_matrix_build :: proc(report: ^j.Object,source,binary,work: string,vet: bool,timeout: time.Duration) {
	sanitize := option("--sanitize")
	put(report,"sanitize",interop_nullable(sanitize))
	put(report,"compiler_sha256",j.String(sha(compiler())))
	args := make([dynamic]string)
	defer delete(args)
	append(&args,compiler(),"build",source)
	if vet { append(&args,"-vet") }
	append(&args,"-warnings-as-errors",fmt.tprintf("-collection:shared=%s",interop_collection(work,shared_root())),fmt.tprintf("-out:%s",binary))
	if sanitize!="" { append(&args,fmt.tprintf("-sanitize:%s",sanitize)) }
	interop_record(report,args[:],work,"build",timeout)
}

interop_mtls :: proc(work: string,report: ^j.Object) {
	source := join(ROOT,"tests/interop/tls/mtls")
	fixtures := join(ROOT,"tests/testdata/mtls")
	before := interop_manifest(source,fixtures,os.args[1])
	native,peer := join(work,"native"),join(work,"peer")
	interop_matrix_build(report,source,native,work,false,180*time.Second)
	interop_record(report,{interop_go(work),"build","-o",peer,join(source,"peer.go")},work,"build-go",180*time.Second)
	output := interop_record(report,{peer,native,fixtures},work,"matrix",180*time.Second)
	cases := array()
	for line in strings.split_lines_iterator(&output) {
		if strings.has_prefix(line,"PASS Go-") || strings.has_prefix(line,"PASS native-Client/") { append(&cases,S(line)) }
	}
	put(report,"cases",cases)
	require(len(cases)==25,"expected 25 mTLS cases")
	interop_check_manifest(report,before,source,fixtures)
}

Interop_Pair :: struct {
	server: ^Child,
	args: []string,
	work, name, label, line, endpoint: string,
}

interop_pair :: proc(work,name: string,args: []string,timeout: time.Duration) -> Interop_Pair {
	clean, _ := strings.replace_all(name,"/","-",context.temp_allocator)
	label := interop_label(fmt.tprintf("%s-server",clean))
	c := child_start(args,work,label)
	line := child_line(c,timeout)
	require(strings.has_prefix(line,"READY "),fmt.tprintf("%s: %s",name,line))
	return {c,args,work,name,label,line,strings.trim_space(line[6:])}
}

interop_paired :: proc(report: ^j.Object,pair: Interop_Pair,timeout: time.Duration) {
	interop_record_child(report,pair.server,pair.args,pair.work,pair.label,timeout,fmt.tprintf("%s\n",pair.line))
	cases,_ := report^["cases"].(j.Array)
	append(&cases,S(pair.name))
	report^["cases"] = cases
}

interop_resumption :: proc(work: string, report: ^j.Object) {
	source := join(ROOT,"tests/interop/tls/resumption_wire")
	fixture := join(ROOT,"tests/testdata/mtls")
	before := interop_manifest(source,fixture,os.args[1])
	native,peer := join(work,"native"),join(work,"peer")
	interop_matrix_build(report,source,native,work,false,45*time.Second)
	interop_record(report,{interop_go(work),"build","-o",peer,join(source,"peer.go")},work,"build-go",120*time.Second)
	for mode in ([]string{"normal","rotate","credential","policy"}) {
		for policy in ([]string{"anonymous","mtls"}) {
			pair := interop_pair(work,fmt.tprintf("Go-client/async/%s/%s",mode,policy),{native,fixture,mode,policy},30*time.Second)
			expected := "full" if mode=="credential" || mode=="policy" else "resume"
			interop_record(report,{peer,"client",pair.endpoint,fixture,policy,expected},work,fmt.tprintf("%s-%s-client",mode,policy),45*time.Second)
			interop_paired(report,pair,30*time.Second)
		}
	}
	for kind in ([]string{"blocking","async"}) {
		for policy in ([]string{"anonymous","mtls"}) {
			mode := fmt.tprintf("client%s%s","-async" if kind=="async" else "","-mtls" if policy=="mtls" else "")
			pair := interop_pair(work,fmt.tprintf("native-%s/Go-server/%s",kind,policy),{peer,"server","-",fixture,policy},30*time.Second)
			interop_record(report,{native,fixture,mode,pair.endpoint},work,fmt.tprintf("%s-%s-client",kind,policy),45*time.Second)
			interop_paired(report,pair,30*time.Second)
		}
	}
	for policy in ([]string{"anonymous","mtls"}) {
		pair := interop_pair(work,fmt.tprintf("OpenSSL-client/async/%s",policy),{native,fixture,"normal",policy},30*time.Second)
		session := join(work,fmt.tprintf("session-%s.pem",policy))
		for i in 0..<2 {
			args := make([dynamic]string)
			defer delete(args)
			append(&args,option("--openssl","openssl"),"s_client","-connect",pair.endpoint,"-servername","localhost","-CAfile",join(fixture,"root.pem"),"-verify_return_error","-tls1_3","-alpn","http/1.1","-quiet","-sess_out" if i==0 else "-sess_in",session)
			if policy=="mtls" { append(&args,"-cert",join(fixture,"client.pem"),"-key",join(fixture,"client-key.pem")) }
			name := fmt.tprintf("openssl-%s-%d",policy,i)
			input := interop_feed(work,name,"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
			defer os.close(input)
			out := interop_record(report,args[:],work,name,45*time.Second,input)
			require(strings.has_suffix(out,"OK"),out)
		}
		interop_paired(report,pair,30*time.Second)
	}
	interop_check_manifest(report,before,source,fixture)
}

interop_alpn :: proc(work: string) {
	source :: ROOT + "/tests/interop/tls/alpn"
	fixtures :: ROOT + "/tests/testdata/credentials"
	go := interop_go(work)
	interop_env("GOTMPDIR",work)
	peer, binary := join(work,"peer"), join(work,"checks")
	interop_output({go,"build","-o",peer,source+"/peer.go"},work,"build-go")
	build_program(source,binary,work,interop_label("build"),{"-thread-count:1","-warnings-as-errors","-sanitize:address"})
	server := child_start({peer,"-dir",fixtures},work,interop_label("peer"))
	defer child_stop(server)
	endpoints := value_json(child_line(server,3*time.Second))
	cmd := make([dynamic]string)
	defer delete(cmd)
	append(&cmd,binary)
	for name in ([]string{"ordered","none","incompatible","http1"}) {
		address := text(get(endpoints,name))
		require(address!="",fmt.tprintf("missing %s endpoint",name))
		append(&cmd,address)
	}
	c := child_start(cmd[:],work,interop_label("checks"))
	output,code := child_drain(c,20*time.Second)
	fmt.print(output)
	if code!=0 {
		log,_ := os.read_entire_file(join(work,fmt.tprintf("%s.stderr",interop_label("checks"))),context.temp_allocator)
		require(false,fmt.tprintf("ALPN checks exited %d: %s",code,string(log)))
	}
	require(strings.contains(output,"14 sync/async native TLS +4 Client ALPN cases passed"),"expected 14 TLS and 4 Client ALPN cases")
}

interop_verify_check :: proc(report: ^j.Object, work, name: string, command: []string) -> string {
	label := interop_label(name)
	started := now_ns()
	child := child_start(command, work, label)
	stdout, code := child_drain(child, 600 * time.Second)
	stderr, err := os.read_entire_file(join(work, fmt.tprintf("%s.stderr", label)), context.temp_allocator)
	require(err == nil, "read verification stderr")
	row := object()
	args := array()
	for arg in command { append(&args, S(arg)) }
	put(&row, "name", S(name))
	put(&row, "command", args)
	put(&row, "seconds", j.Float(f64(now_ns() - started) / 1e9))
	put(&row, "returncode", I(i64(code)))
	put(&row, "stdout", S(stdout))
	put(&row, "stderr", S(string(stderr)))
	checks := report^["checks"].(j.Array)
	append(&checks, row)
	report^["checks"] = checks
	save(option("--report"), report^)
	require(code == 0, fmt.tprintf("%s failed: %s\n%s", name, stdout, string(stderr)))
	fmt.printfln("%s: pass", name)
	return strings.trim_space(stdout)
}

interop_measurements :: proc(output, prefix, middle, suffix: string) -> (i64, i64) {
	start := strings.index(output, prefix)
	require(start >= 0, "missing server memory measurement evidence")
	line := output[start + len(prefix):]
	split := strings.index(line, middle)
	require(split > 0, "missing measurement separator")
	first, ok := strconv.parse_i64(line[:split])
	require(ok, "invalid first measurement")
	rest := line[split + len(middle):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' { end += 1 }
	second, valid := strconv.parse_i64(rest[:end])
	require(valid && strings.has_prefix(rest[end:], suffix), "invalid second measurement")
	return first, second
}

interop_verify :: proc(work: string, report: ^j.Object) {
	sanitize := option("--sanitize", "address")
	require(sanitize == "address" || sanitize == "thread", "expected address or thread sanitizer")
	flag := fmt.tprintf("-sanitize:%s", sanitize)
	openssl := option("--openssl", "openssl")
	put(report, "checks", array())
	put(report, "scope", S("native credentials/recordless engine/async TCP correctness and ownership; no platform/throughput certification"))
	put(report, "platform", S(interop_output({"uname", "-srm"}, work, "platform")))
	put(report, "machine", S(interop_output({"uname", "-m"}, work, "machine")))
	put(report, "compiler_sha256", j.String(sha(compiler())))
	put(report, "sanitizer", S(sanitize))
	put(report, "compiler_version", S(interop_verify_check(report, work, "compiler", {compiler(), "version"})))
	put(report, "openssl_version", S(interop_verify_check(report, work, "OpenSSL", {openssl, "version"})))
	// The tls suites hold the credential and credential store tests.
	server := interop_verify_check(report, work, "server", {os.args[0], "test", "--odin", compiler(), "--package", "tls", "--",
		"-warnings-as-errors", flag, "-define:ODIN_TEST_THREADS=1", "-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true"})
	interop_verify_check(report, work, "public-owner", {compiler(), "run", ROOT + "/tests/interop/tls/server_owner",
		"-warnings-as-errors", flag, fmt.tprintf("-collection:shared=%s", interop_collection(work, "")), fmt.tprintf("-out:%s", join(work, "owner"))})
	go := interop_go(work)
	keys := [3]string{"peers", "signing", "tcp"}
	checks := [3]string{"independent-peers", "concurrent-signing", "async-tcp"}
	for cmd, i in ([]string{"interop-tls-flight", "interop-tls-signing", "interop-tls-tcp"}) {
		key := keys[i]
		name := checks[i]
		path := join(work, fmt.tprintf("%s.json", key))
		interop_verify_check(report, work, name, {os.args[0], cmd, "--odin", compiler(), "--go", go,
			"--go-root", os.get_env("GOROOT", context.temp_allocator), "--openssl", openssl, "--sanitize", sanitize, "--report", path})
		raw, err := os.read_entire_file(path, context.temp_allocator)
		require(err == nil, "read verification subreport")
		put(report, key, value_json(string(raw)))
	}
	owner, event := interop_measurements(server, "retry fixed owner=", " event=", "")
	peak, grants := interop_measurements(server, "retry max first+second hello+scratch=", " bytes/", " grants")
	measured := object()
	put(&measured, "owner_bytes", I(owner))
	put(&measured, "event_bytes", I(event))
	put(&measured, "retry_peak_grant_bytes", I(peak))
	put(&measured, "simultaneous_grants", I(grants))
	put(report, "measured_engine", measured)
}

interop_quic_peer :: proc(work, source: string, report: ^j.Object) -> string {
	put(report, "sanitize", interop_nullable(option("--sanitize")))
	put(report, "compiler_sha256", j.String(sha(compiler())))
	put(report, "commands", array())
	versions := interop_record(report, {"pkg-config", "--modversion", "libngtcp2", "libnghttp3", "openssl"}, work, "library-versions", 10*time.Second)
	put(report, "library_versions", S(versions))
	peer := join(work, "peer")
	flags := strings.fields(interop_output({"pkg-config", "--cflags", "--libs", "libngtcp2", "libngtcp2_crypto_ossl", "libnghttp3", "openssl"}, work, "peer-flags"), context.temp_allocator)
	cmd := make([dynamic]string)
	append(&cmd, "clang", "-std=c11", "-Wall", "-Wextra", "-Werror", join(source, "peer.c"), "-o", peer)
	defer delete(cmd)
	append(&cmd, ..flags)
	interop_record(report, cmd[:], work, "build-peer", 60*time.Second)
	return peer
}

interop_cross_path :: proc(work: string, report: ^j.Object) {
	source := join(ROOT, "tests/interop/quic/cross_path")
	fixtures := join(ROOT, "tests/testdata/mtls")
	before := interop_manifest(source, fixtures, os.args[1])
	peer := interop_quic_peer(work, source, report)
	native := join(work, "native")
	interop_matrix_build(report, source, native, work, true, 120*time.Second)
	pair := interop_pair(work, "cross-path", {peer, "--fixtures", fixtures}, 20*time.Second)
	addresses := strings.fields(pair.endpoint, context.temp_allocator)
	require(len(addresses) == 2, "expected two peer addresses")
	interop_record(report, {native, fixtures, addresses[0], addresses[1]}, work, "native", 40*time.Second)
	interop_record_child(report, pair.server, pair.args, work, pair.label, 25*time.Second, fmt.tprintf("%s\n", pair.line))
	interop_check_manifest(report, before, source, fixtures)
}

interop_zero_rtt :: proc(work: string, report: ^j.Object) {
	source := join(ROOT, "tests/interop/quic/zero_rtt")
	fixtures := join(ROOT, "tests/testdata/mtls")
	before := interop_manifest(source, fixtures, os.args[1])
	put(report, "cases", array())
	peer := interop_quic_peer(work, source, report)
	native := join(work, "native")
	interop_matrix_build(report, source, native, work, true, 120*time.Second)
	// Families name client/server: nativeHTTP3 is the http/v3 pool as a client
	// and the async H3_Listener as a server.
	for family in ([]string{"nativeHTTP3/ngtcp2", "ngtcp2/nativeHTTP3", "nativeHTTP3/nativeHTTP3"}) {
		scenarios: []string
		switch family {
		case "nativeHTTP3/ngtcp2": scenarios = {"accepted", "reject", "retry", "large", "large-retry"}
		case "ngtcp2/nativeHTTP3": scenarios = {"accepted", "replay", "deny", "default", "mtls", "zero"}
		case "nativeHTTP3/nativeHTTP3": scenarios = {"retry", "large", "large-retry"}
		}
		for scenario in scenarios {
			name := fmt.tprintf("%s/%s", family, scenario)
			server: []string = {native, fixtures, "server", scenario}
			if strings.has_suffix(family, "/ngtcp2") {
				server = {peer, "server", "--fixtures", fixtures, "--scenario", scenario}
			}
			pair := interop_pair(work, name, server, 20*time.Second)
			client: []string = {native, fixtures, pair.endpoint, scenario}
			if strings.has_prefix(family, "ngtcp2/") {
				port := strings.last_index(pair.endpoint, ":")
				require(port >= 0, "missing listener port")
				client = {peer, "client", "--fixtures", fixtures, "--port", pair.endpoint[port+1:], "--scenario", scenario}
			}
			label, _ := strings.replace_all(name, "/", "-", context.temp_allocator)
			interop_record(report, client, work, fmt.tprintf("%s-client", label), 40*time.Second)
			interop_paired(report, pair, 25*time.Second)
		}
	}
	require(len(report^["cases"].(j.Array)) == 14, "expected 14 QUIC 0-RTT cases")
	interop_check_manifest(report, before, source, fixtures)
}
