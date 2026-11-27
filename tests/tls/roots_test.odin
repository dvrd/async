package tls

import "core:bytes"
import "core:os"
import "core:strings"
import "core:testing"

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
