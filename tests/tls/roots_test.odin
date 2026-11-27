package tls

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
