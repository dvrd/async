package tls

import "core:bytes"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

ROOTS_TEST_ROOT :: #load("../../tests/testdata/mtls/root.pem")

ROOTS_TEST_SERVER :: #load("../../tests/testdata/mtls/server.pem")

ROOTS_TEST_CLIENT :: #load("../../tests/testdata/mtls/client.pem")

// Not PEM: a body line whose length is not a multiple of four.
ROOTS_TEST_BAD_PEM :: "-----BEGIN CERTIFICATE-----\nnot*base64\n-----END CERTIFICATE-----\n"

// Valid PEM whose body ("hello") is no certificate.
ROOTS_TEST_BAD_DER :: "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n"

// trust_store_required is true where a missing system trust store is a broken
// host, not a reason to skip: under CI, ASYNC_STRICT=1 or
// ASYNC_REQUIRE_INTEROP=1, as for the interop tools.
trust_store_required :: proc() -> bool {
	ci := os.get_env("CI", context.temp_allocator)
	strict := os.get_env("ASYNC_STRICT", context.temp_allocator)
	required := os.get_env("ASYNC_REQUIRE_INTEROP", context.temp_allocator)

	return ci != "" || strict == "1" || required == "1"
}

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

		pool := new(Cert_Pool)
		defer free(pool)
		added, skipped, failure := cert_pool_append_tolerant(pool, bundle)
		testing.expect_value(t, failure, nil)
		testing.expect_value(t, added, 2)
		testing.expect_value(t, skipped, 1)
		testing.expect_value(t, pool.count, 2)
		cert_pool_destroy(pool)

		strict := new(Cert_Pool)
		defer free(strict)
		_, strict_failure := engine_cert_pool_parse(strict, bundle)
		testing.expect(t, strict_failure != nil)
		testing.expect_value(t, strict.count, 0)
	}
}

// The same certificate twice is kept once and is not counted as skipped.
@(test)
system_bundle_drops_duplicates :: proc(t: ^testing.T) {
	bundle := roots_test_bundle(string(ROOTS_TEST_ROOT), string(ROOTS_TEST_CLIENT), string(ROOTS_TEST_ROOT))
	defer delete(bundle)
	pool := new(Cert_Pool)
	defer free(pool)
	defer cert_pool_destroy(pool)
	added, skipped, failure := cert_pool_append_tolerant(pool, bundle)
	testing.expect_value(t, failure, nil)
	testing.expect_value(t, added, 2)
	testing.expect_value(t, skipped, 0)
}

// A bundle with nothing usable leaves the pool fresh, so a later load into it works.
@(test)
system_bundle_without_certificates_leaves_the_pool_fresh :: proc(t: ^testing.T) {
	bundle := roots_test_bundle(ROOTS_TEST_BAD_PEM, ROOTS_TEST_BAD_DER)
	defer delete(bundle)
	pool := new(Cert_Pool)
	defer free(pool)
	added, skipped, failure := cert_pool_append_tolerant(pool, bundle)
	testing.expect_value(t, failure, nil)
	testing.expect_value(t, added, 0)
	testing.expect_value(t, skipped, 2)
	testing.expect(t, pool.allocator.procedure == nil)
	root_added, root_failure := engine_cert_pool_parse(pool, ROOTS_TEST_ROOT)
	testing.expect(t, root_added)
	testing.expect_value(t, root_failure, nil)
	cert_pool_destroy(pool)
}

// The default bundle paths, where the system has one (macOS ships
// /etc/ssl/cert.pem, Debian /etc/ssl/certs/ca-certificates.crt).
@(test)
system_bundle_paths_load :: proc(t: ^testing.T) {
	pool := new(Cert_Pool)
	defer free(pool)
	defer cert_pool_destroy(pool)
	failure, _ := cert_pool_load_system_files(pool)
	// No bundle at any path, or one that could not be read.
	if _, unread := failure.(os.Error); unread || (failure == nil && pool.count == 0) {
		testing.expect_value(t, pool.count, 0)
		return
	}
	testing.expect_value(t, failure, nil)
	testing.expect(t, pool.count > 0)
}

ROOTS_TEST_ROGUE :: #load("../../tests/testdata/mtls/rogue.pem")

ROOTS_TEST_WRONG_EKU :: #load("../../tests/testdata/mtls/wrong-eku.pem")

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

	pool := new(Cert_Pool)
	defer free(pool)
	failure, skipped := cert_pool_load_system_files(pool, file, "")
	testing.expect_value(t, failure, nil)
	testing.expect_value(t, pool.count, 2)
	testing.expect_value(t, skipped, 1)
	cert_pool_destroy(pool)

	missing, _ := os.join_path({dir, "missing.pem"}, context.allocator)
	defer delete(missing)
	failure, skipped = cert_pool_load_system_files(pool, missing, "")
	_, unread := failure.(os.Error)
	testing.expectf(t, unread, "a missing file is the file system's error: %v", failure)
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

	pool := new(Cert_Pool)
	defer free(pool)
	defer cert_pool_destroy(pool)
	failure, skipped := cert_pool_load_system_files(pool, file, dirs)
	testing.expect_value(t, failure, nil)
	testing.expect_value(t, skipped, 0)
	// client (the file), then a in name order: wrong-eku (0a1b2c3d.1), root
	// (5ad8a5d6.0; root.pem repeats it), then b: server.
	testing.expect_value(t, pool.count, 4)
	want := [?][]u8{ROOTS_TEST_CLIENT, ROOTS_TEST_WRONG_EKU, ROOTS_TEST_ROOT, ROOTS_TEST_SERVER}
	for expected, i in want {
		parsed := new(Cert_Pool)
		defer free(parsed)
		parsed_added, parsed_failure := engine_cert_pool_parse(parsed, expected)
		testing.expect(t, parsed_added)
		testing.expect_value(t, parsed_failure, nil)
		testing.expect(t, bytes.equal(cert_pool_der(pool, i), cert_pool_der(parsed, 0)))
		cert_pool_destroy(parsed)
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
roots_cache_test_load_concurrent :: proc(pool: ^Cert_Pool) -> (Error, int) {
	sync.atomic_add(&roots_cache_test_concurrent_calls, 1)
	time.sleep(20 * time.Millisecond)
	_, skipped, failure := cert_pool_append_tolerant(pool, ROOTS_TEST_ROOT)
	return failure, skipped
}

// Fails the first time, as a store that is not there yet.
roots_cache_test_load_retry :: proc(pool: ^Cert_Pool) -> (Error, int) {
	if sync.atomic_add(&roots_cache_test_retry_calls, 1) == 0 {
		return os.Error(os.General_Error.Not_Exist), 0
	}
	_, skipped, failure := cert_pool_append_tolerant(pool, ROOTS_TEST_ROOT)
	return failure, skipped
}

Roots_Cache_Getter :: struct {
	cache:   ^System_Roots_Cache,
	start:   ^sync.Barrier,
	results: [64]^Cert_Pool,
}

// Eight threads ask for the roots at once, then 64 times each: one load,
// and every caller gets the same pool.
@(test)
system_roots_load_once_under_concurrent_first_use :: proc(t: ^testing.T) {
	cache: System_Roots_Cache
	defer cert_pool_destroy(&cache.pool)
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
	defer cert_pool_destroy(&cache.pool)
	testing.expect(t, system_roots_cache_get(&cache, roots_cache_test_load_retry) == nil)
	testing.expect_value(t, cache.pool.count, 0)
	testing.expect(t, system_roots_cache_get(&cache, roots_cache_test_load_retry) == &cache.pool)
	testing.expect(t, system_roots_cache_get(&cache, roots_cache_test_load_retry) == &cache.pool)
	testing.expect_value(t, cache.attempts, 2)
	testing.expect_value(t, cache.loads, 1)
	testing.expect_value(t, sync.atomic_load(&roots_cache_test_retry_calls), 2)
}

// cert_pool_parse adds, as Go's AppendCertsFromPEM: a second bundle joins the
// first, a bundle that fails leaves both in place, and only another
// allocator is refused.
@(test)
cert_pool_parse_adds_bundle_after_bundle :: proc(t: ^testing.T) {
	pool := new(Cert_Pool)
	defer free(pool)
	defer cert_pool_destroy(pool)

	added, failure := cert_pool_parse(pool, ROOTS_TEST_ROOT)
	testing.expect(t, added && failure == nil)
	added, failure = cert_pool_parse(pool, ROOTS_TEST_SERVER)
	testing.expect_value(t, failure, nil)
	testing.expect(t, added)
	testing.expect_value(t, pool.count, 2)

	// A bundle whose second certificate is malformed adds neither.
	bad := roots_test_bundle(string(ROOTS_TEST_CLIENT), ROOTS_TEST_BAD_DER)
	defer delete(bad)
	added, failure = cert_pool_parse(pool, bad)
	testing.expect(t, !added && failure != nil)
	testing.expect_value(t, pool.count, 2)

	// No certificate in it: false, no error, nothing changed.
	added, failure = cert_pool_parse(pool, transmute([]u8)string("no pem here"))
	testing.expect(t, !added && failure == nil)
	testing.expect_value(t, pool.count, 2)

	other := context.temp_allocator
	added, failure = cert_pool_parse(pool, ROOTS_TEST_CLIENT, other)
	testing.expect_value(t, failure, Error(General_Error.Invalid_State))
	testing.expect_value(t, pool.count, 2)

	dir, dir_err := os.make_directory_temp("", "roots-add-*", context.allocator)
	testing.expect(t, dir_err == nil)
	defer delete(dir)
	defer os.remove_all(dir)
	path := roots_test_write(t, dir, "client.pem", ROOTS_TEST_CLIENT)
	defer delete(path)
	added, failure = cert_pool_load_file(pool, path)
	testing.expect_value(t, failure, nil)
	testing.expect(t, added)
	testing.expect_value(t, pool.count, 3)
	for i in 0 ..< pool.count {
		testing.expect(t, pool.roots[i] == &pool.certificates[i])
	}
}

@(test)
cert_pool_add_der_reports_invalid_certificate_for_an_empty_or_oversized_der :: proc(t: ^testing.T) {
	pool: Cert_Pool
	defer cert_pool_destroy(&pool)
	oversized := make([]u8, (1 << 16) + 1)
	defer delete(oversized)
	testing.expect_value(t, cert_pool_add_der(&pool, nil), Error(Cert_Pool_Error.Invalid_Certificate))
	testing.expect_value(t, cert_pool_add_der(&pool, oversized), Error(Cert_Pool_Error.Invalid_Certificate))
	testing.expect_value(t, pool.count, 0)
}

// The pool holds MAX_ROOT_CERTIFICATES: the next one is refused before its
// bytes are looked at.
@(test)
cert_pool_add_der_reports_certificate_limit :: proc(t: ^testing.T) {
	pool: Cert_Pool
	pool.count = MAX_ROOT_CERTIFICATES
	testing.expect_value(t, cert_pool_add_der(&pool, []u8{1, 2, 3}), Error(Cert_Pool_Error.Certificate_Limit))
	testing.expect_value(t, pool.count, MAX_ROOT_CERTIFICATES)
}
