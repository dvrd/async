package tls

import "core:bytes"
import "core:crypto/x509"
import "core:log"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

ROOTS_TEST_ROOT :: #load("../../tests/tls/testdata/mtls/root.pem")
ROOTS_TEST_SERVER :: #load("../../tests/tls/testdata/mtls/server.pem")
ROOTS_TEST_CLIENT :: #load("../../tests/tls/testdata/mtls/client.pem")

// Not PEM: a body line whose length is not a multiple of four.
ROOTS_TEST_BAD_PEM :: "-----BEGIN CERTIFICATE-----\nnot*base64\n-----END CERTIFICATE-----\n"
// Valid PEM whose body ("hello") is no certificate.
ROOTS_TEST_BAD_DER :: "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n"

roots_test_bundle :: proc(parts: ..string) -> []u8 {
	size := 0
	for part in parts do size += len(part)
	out := make([]u8, size)
	at := 0
	for part in parts {
		copy(out[at:], part)
		at += len(part)
	}
	return out
}

// One malformed block between two good certificates: the good ones load,
// the bad one is counted, and the strict application parser still refuses
// the same bundle whole.
@(test)
system_bundle_skips_a_malformed_block :: proc(t: ^testing.T) {
	for bad in ([]string{ROOTS_TEST_BAD_PEM, ROOTS_TEST_BAD_DER}) {
		bundle := roots_test_bundle(string(ROOTS_TEST_ROOT), bad, string(ROOTS_TEST_SERVER))
		defer delete(bundle)

		pool := new(Root_Pool)
		defer free(pool)
		added, skipped, failure := root_pool_append_tolerant(pool, bundle)
		testing.expect_value(t, failure.kind, Root_Error_Kind.None)
		testing.expect_value(t, added, 2)
		testing.expect_value(t, skipped, 1)
		testing.expect_value(t, pool.count, 2)
		root_pool_destroy(pool)

		strict := new(Root_Pool)
		defer free(strict)
		testing.expect(t, engine_root_pool_parse(strict, bundle).kind != .None)
		testing.expect_value(t, strict.count, 0)
	}
}

// The same certificate twice is kept once and is not counted as skipped.
@(test)
system_bundle_drops_duplicates :: proc(t: ^testing.T) {
	bundle := roots_test_bundle(string(ROOTS_TEST_ROOT), string(ROOTS_TEST_CLIENT), string(ROOTS_TEST_ROOT))
	defer delete(bundle)
	pool := new(Root_Pool)
	defer free(pool)
	defer root_pool_destroy(pool)
	added, skipped, failure := root_pool_append_tolerant(pool, bundle)
	testing.expect_value(t, failure.kind, Root_Error_Kind.None)
	testing.expect_value(t, added, 2)
	testing.expect_value(t, skipped, 0)
}

// A bundle with nothing usable leaves the pool fresh, so a later load into it works.
@(test)
system_bundle_without_certificates_leaves_the_pool_fresh :: proc(t: ^testing.T) {
	bundle := roots_test_bundle(ROOTS_TEST_BAD_PEM, ROOTS_TEST_BAD_DER)
	defer delete(bundle)
	pool := new(Root_Pool)
	defer free(pool)
	added, skipped, failure := root_pool_append_tolerant(pool, bundle)
	testing.expect_value(t, failure.kind, Root_Error_Kind.None)
	testing.expect_value(t, added, 0)
	testing.expect_value(t, skipped, 2)
	testing.expect(t, pool.allocator.procedure == nil)
	testing.expect_value(t, engine_root_pool_parse(pool, ROOTS_TEST_ROOT).kind, Root_Error_Kind.None)
	root_pool_destroy(pool)
}

// The default bundle paths, where the system has one (macOS ships
// /etc/ssl/cert.pem, Debian /etc/ssl/certs/ca-certificates.crt).
@(test)
system_bundle_paths_load :: proc(t: ^testing.T) {
	pool := new(Root_Pool)
	defer free(pool)
	defer root_pool_destroy(pool)
	failure, _ := root_pool_load_system_files(pool)
	if failure.kind == .Read_Failed {
		testing.expect_value(t, pool.count, 0)
		return
	}
	testing.expect_value(t, failure.kind, Root_Error_Kind.None)
	testing.expect(t, pool.count > 0)
}

ROOTS_TEST_ROGUE :: #load("../../tests/tls/testdata/mtls/rogue.pem")
ROOTS_TEST_WRONG_EKU :: #load("../../tests/tls/testdata/mtls/wrong-eku.pem")

roots_test_write :: proc(t: ^testing.T, dir, name: string, data: []u8) -> string {
	path, join_err := os.join_path({dir, name}, context.allocator)
	testing.expect(t, join_err == nil)
	testing.expect(t, os.write_entire_file(path, data) == nil)
	return path
}

// SSL_CERT_FILE replaces the bundle paths: only its certificates load, and
// a missing file does not fall back to the distribution bundle.
@(test)
ssl_cert_file_replaces_the_bundle_paths :: proc(t: ^testing.T) {
	dir, dir_err := os.make_directory_temp("", "roots-file-*", context.allocator)
	testing.expect(t, dir_err == nil)
	defer delete(dir)
	defer os.remove_all(dir)

	bundle := roots_test_bundle(string(ROOTS_TEST_ROOT), ROOTS_TEST_BAD_DER, string(ROOTS_TEST_CLIENT))
	defer delete(bundle)
	file := roots_test_write(t, dir, "bundle.pem", bundle)
	defer delete(file)

	pool := new(Root_Pool)
	defer free(pool)
	failure, skipped := root_pool_load_system_files(pool, file, "")
	testing.expect_value(t, failure.kind, Root_Error_Kind.None)
	testing.expect_value(t, pool.count, 2)
	testing.expect_value(t, skipped, 1)
	root_pool_destroy(pool)

	missing, _ := os.join_path({dir, "missing.pem"}, context.allocator)
	defer delete(missing)
	failure, skipped = root_pool_load_system_files(pool, missing, "")
	testing.expect_value(t, failure.kind, Root_Error_Kind.Read_Failed)
	testing.expect_value(t, pool.count, 0)
	testing.expect(t, pool.allocator.procedure == nil)
}

// SSL_CERT_DIR names directories separated by ':'. Each adds its *.pem,
// *.crt and hash-named files after the bundle; other names, a missing
// directory and a hash link to a certificate already loaded add nothing.
@(test)
ssl_cert_dir_adds_its_certificate_files :: proc(t: ^testing.T) {
	a, a_err := os.make_directory_temp("", "roots-dir-a-*", context.allocator)
	testing.expect(t, a_err == nil)
	defer delete(a)
	defer os.remove_all(a)
	b, b_err := os.make_directory_temp("", "roots-dir-b-*", context.allocator)
	testing.expect(t, b_err == nil)
	defer delete(b)
	defer os.remove_all(b)

	file := roots_test_write(t, a, "bundle.txt", ROOTS_TEST_CLIENT)
	defer delete(file)
	root := roots_test_write(t, a, "root.pem", ROOTS_TEST_ROOT)
	defer delete(root)
	link, _ := os.join_path({a, "5ad8a5d6.0"}, context.allocator)
	defer delete(link)
	testing.expect(t, os.symlink(root, link) == nil)
	delete(roots_test_write(t, a, "0a1b2c3d.1", ROOTS_TEST_WRONG_EKU))
	delete(roots_test_write(t, a, "notes.txt", ROOTS_TEST_ROGUE))
	delete(roots_test_write(t, a, "0a1b2c3d.r0", ROOTS_TEST_ROGUE))
	delete(roots_test_write(t, b, "server.crt", ROOTS_TEST_SERVER))
	missing, _ := os.join_path({b, "missing"}, context.allocator)
	defer delete(missing)

	dirs := strings.join({a, missing, b}, ":", context.allocator)
	defer delete(dirs)

	pool := new(Root_Pool)
	defer free(pool)
	defer root_pool_destroy(pool)
	failure, skipped := root_pool_load_system_files(pool, file, dirs)
	testing.expect_value(t, failure.kind, Root_Error_Kind.None)
	testing.expect_value(t, skipped, 0)
	// client (the file), then a in name order: wrong-eku (0a1b2c3d.1), root
	// (5ad8a5d6.0; root.pem repeats it), then b: server.
	testing.expect_value(t, pool.count, 4)
	want := [?][]u8{ROOTS_TEST_CLIENT, ROOTS_TEST_WRONG_EKU, ROOTS_TEST_ROOT, ROOTS_TEST_SERVER}
	for expected, i in want {
		parsed := new(Root_Pool)
		defer free(parsed)
		testing.expect_value(t, engine_root_pool_parse(parsed, expected).kind, Root_Error_Kind.None)
		testing.expect(t, bytes.equal(root_pool_der(pool, i), root_pool_der(parsed, 0)))
		root_pool_destroy(parsed)
	}
}

@(test)
ssl_cert_dir_file_names :: proc(t: ^testing.T) {
	for name in ([]string{"a.pem", "b.crt", "5ad8a5d6.0", "0A1B2C3D.12"}) {
		testing.expectf(t, root_file_name_admitted(name), "%s should be read", name)
	}
	for name in ([]string{"a.txt", "README", "5ad8a5d6.r0", "5ad8a5d6.", "5ad8a5dz.0", "5ad8a5d.0", "pem"}) {
		testing.expectf(t, !root_file_name_admitted(name), "%s should not be read", name)
	}
}

// Calls of the loaders below. One counter per test: tests run in parallel.
roots_cache_test_concurrent_calls: int
roots_cache_test_retry_calls: int

// A slow load, so that concurrent first uses overlap it.
roots_cache_test_load_concurrent :: proc(pool: ^Root_Pool) -> (Root_Error, int) {
	sync.atomic_add(&roots_cache_test_concurrent_calls, 1)
	time.sleep(20 * time.Millisecond)
	_, skipped, failure := root_pool_append_tolerant(pool, ROOTS_TEST_ROOT)
	return failure, skipped
}

// Fails the first time, as a store that is not there yet.
roots_cache_test_load_retry :: proc(pool: ^Root_Pool) -> (Root_Error, int) {
	if sync.atomic_add(&roots_cache_test_retry_calls, 1) == 0 {
		return {kind = .Read_Failed}, 0
	}
	_, skipped, failure := root_pool_append_tolerant(pool, ROOTS_TEST_ROOT)
	return failure, skipped
}

Roots_Cache_Getter :: struct {
	cache:   ^System_Roots_Cache,
	start:   ^sync.Barrier,
	results: [64]^Root_Pool,
}

// Eight threads ask for the roots at once, then 64 times each: one load,
// and every caller gets the same pool.
@(test)
system_roots_load_once_under_concurrent_first_use :: proc(t: ^testing.T) {
	cache: System_Roots_Cache
	defer root_pool_destroy(&cache.pool)
	start: sync.Barrier
	sync.barrier_init(&start, 8)
	getters: [8]Roots_Cache_Getter
	workers: [8]^thread.Thread
	for &getter, i in getters {
		getter.cache = &cache
		getter.start = &start
		workers[i] = thread.create_and_start_with_poly_data(&getter, proc(g: ^Roots_Cache_Getter) {
			sync.barrier_wait(g.start)
			for &result in g.results {
				result = system_roots_cache_get(g.cache, roots_cache_test_load_concurrent)
			}
		})
	}
	for worker in workers {thread.join(worker); thread.destroy(worker)}

	testing.expect_value(t, sync.atomic_load(&roots_cache_test_concurrent_calls), 1)
	testing.expect_value(t, cache.attempts, 1)
	testing.expect_value(t, cache.loads, 1)
	testing.expect_value(t, cache.pool.count, 1)
	for getter in getters {
		for result in getter.results {
			testing.expect(t, result == &cache.pool)
		}
	}
}

// A failed load is not kept: the next use loads again, then keeps that.
@(test)
system_roots_failed_load_is_retried :: proc(t: ^testing.T) {
	cache: System_Roots_Cache
	defer root_pool_destroy(&cache.pool)
	testing.expect(t, system_roots_cache_get(&cache, roots_cache_test_load_retry) == nil)
	testing.expect_value(t, cache.pool.count, 0)
	testing.expect(t, system_roots_cache_get(&cache, roots_cache_test_load_retry) == &cache.pool)
	testing.expect(t, system_roots_cache_get(&cache, roots_cache_test_load_retry) == &cache.pool)
	testing.expect_value(t, cache.attempts, 2)
	testing.expect_value(t, cache.loads, 1)
	testing.expect_value(t, sync.atomic_load(&roots_cache_test_retry_calls), 2)
}

// Client connections that ask for platform roots borrow the one process
// pool instead of loading their own, and closing one leaves it intact.
@(test)
client_connections_share_the_system_roots :: proc(t: ^testing.T) {
	// Non-nil and empty: the request for platform roots.
	backing: [1]^x509.Certificate
	no_roots := backing[:0]
	testing.expect(t, raw_data(no_roots) != nil)
	config := Config {
		server_name = "example.com",
		root_cas    = no_roots,
	}
	first, first_roots, first_err := client_trust(config, context.allocator)
	if first_err == .Missing_Trust_Roots {
		log.info("Skipping: this system has no trust store")
		return
	}
	testing.expect_value(t, first_err, Client_Error.None)
	second, second_roots, second_err := client_trust(config, context.allocator)
	testing.expect_value(t, second_err, Client_Error.None)

	testing.expect(t, first_roots == &system_roots_cache.pool)
	testing.expect(t, second_roots == first_roots)
	testing.expect(t, raw_data(first.root_cas) == raw_data(second.root_cas))
	testing.expect(t, len(first.root_cas) == system_roots_cache.pool.count)
	testing.expect_value(t, system_roots_cache.loads, 1)

	conn: Conn
	conn.config = first
	conn.system_roots = first_roots
	system_roots_release(&conn)
	testing.expect(t, conn.config.root_cas == nil)
	testing.expect(t, conn.system_roots == nil)
	testing.expect(t, system_roots_cache.pool.count == len(second.root_cas))
	testing.expect(t, second.root_cas[0] == &system_roots_cache.pool.certificates[0])
}
