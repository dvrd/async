package tls

import "core:bytes"
import "core:crypto/ecdsa"
import "core:crypto/hash"
import "core:crypto/rsa"
import "core:encoding/asn1"
import "core:encoding/pem"
import "core:fmt"
import "core:mem"
import "core:slice"
import "core:strings"
import "core:crypto/x509"
import "core:testing"
import "core:time"

credential_test_fixture_key :: #load("../../tests/testdata/credentials/rsa2048.pem")
credential_test_fixture_pkcs1 :: #load("../../tests/testdata/credentials/rsa2048-pkcs1.pem")
credential_test_fixture_cert :: #load("../../tests/testdata/credentials/rsa2048-valid.pem")

Credential_Test_Audit_Mode :: enum {
	Normal,
	OOM,
	Nil_Success,
	Undergrant,
	Overgrant,
	Error_Grant,
}

Credential_Test_Audit :: struct {
	backing:                                            mem.Allocator,
	mode:                                               Credential_Test_Audit_Mode,
	fail_at, calls, live, peak, dirty_frees, bad_frees: int,
	grants:                                             [128]Credential_Allocation,
}

credential_test_audit_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	a := cast(^Credential_Test_Audit)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		a.calls += 1
		failing := a.calls == a.fail_at
		if failing && a.mode == .OOM {
			return nil, .Out_Of_Memory
		}
		if failing && a.mode == .Nil_Success {
			return nil, .None
		}
		granted := size
		if failing && a.mode == .Undergrant {
			granted = max(size - 1, 0)
		}
		if failing && a.mode == .Overgrant {
			granted = size + 7
		}
		out, error := a.backing.procedure(a.backing.data, .Alloc, granted, alignment, nil, 0, loc)
		if error != nil {
			return out, error
		}
		if raw_data(out) != nil {
			for &record in a.grants {
				if record.pointer == nil {
					record = {raw_data(out), len(out), alignment}
					break
				}
			}
			for &b in out {b = 0xa5}
			a.live += len(out)
			a.peak = max(a.peak, a.live)
		}
		if failing && a.mode == .Error_Grant {
			return out, .Out_Of_Memory
		}
		return out, .None
	}
	if mode == .Free && old != nil {
		for &record in a.grants {
			if record.pointer == old {
				if old_size != record.size || alignment != record.alignment {
					a.bad_frees += 1
				}
				for b in (cast([^]u8)old)[:record.size] {
					if b != 0 {
						a.dirty_frees += 1
						break
					}
				}
				a.live -= record.size
				result, error := a.backing.procedure(a.backing.data, .Free, 0, record.alignment, old, record.size, loc)
				record = {}
				return result, error
			}
		}
		a.bad_frees += 1
		return nil, .Invalid_Pointer
	}
	return a.backing.procedure(a.backing.data, mode, size, alignment, old, old_size, loc)
}

credential_test_audit_allocator :: proc(a: ^Credential_Test_Audit) -> mem.Allocator {return {credential_test_audit_proc, a}}

credential_test_audit_clean :: proc(t: ^testing.T, a: ^Credential_Test_Audit) {
	testing.expect_value(t, a.live, 0)
	testing.expect_value(t, a.dirty_frees, 0)
	testing.expect_value(t, a.bad_frees, 0)
}

@(test)
credential_construction_owns_inputs_and_matches_key :: proc(t: ^testing.T) {
	chain := slice.clone(credential_test_fixture_cert) or_else panic("fixture allocation")
	defer delete(chain)
	key := slice.clone(credential_test_fixture_key) or_else panic("fixture allocation")
	defer delete(key)
	a := Credential_Test_Audit {
		backing = context.allocator,
	}
	handle, error := credential_create(chain, key, {}, credential_test_audit_allocator(&a))
	assert(error == nil)
	testing.expect_value(t, credential_certificate_count(handle), 1)
	der, de := credential_certificate_der(handle, 0)
	assert(de == nil)
	expected: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, der, expected[:])
	actual, fe := credential_fingerprint(handle)
	testing.expect(t, fe == nil && actual == expected)
	for &b in chain {b = 0}
	for &b in key {b = 0}
	after, _ := credential_fingerprint(handle)
	testing.expect_value(t, after, expected)
	usage := credential_storage_usage(handle)
	testing.expect_value(t, usage.retained_bytes, a.live)
	testing.expect_value(t, usage.peak_bytes, a.peak)
	fmt.printfln(
		"CREDENTIAL owner_bytes=%d retained_bytes=%d peak_bytes=%d allocations=%d",
		size_of(Credential_Owner),
		a.live,
		a.peak,
		a.calls,
	)
	credential_destroy(&handle)
	credential_destroy(&handle)
	testing.expect(t, handle == nil)
	credential_test_audit_clean(t, &a)
	pkcs1, e := credential_create(credential_test_fixture_cert, credential_test_fixture_pkcs1, {}, context.allocator)
	testing.expect_value(t, e, nil)
	credential_destroy(&pkcs1)
}

@(test)
credential_every_allocation_failure_erases_full_grants :: proc(t: ^testing.T) {
	baseline := Credential_Test_Audit {
		backing = context.allocator,
	}
	h, e := credential_create(credential_test_fixture_cert, credential_test_fixture_key, {}, credential_test_audit_allocator(&baseline))
	assert(e == nil)
	credential_destroy(&h)
	credential_test_audit_clean(t, &baseline)
	for mode in Credential_Test_Audit_Mode {
		if mode == .Normal {
			continue
		}
		for fail_at in 1 ..= baseline.calls {
			a := Credential_Test_Audit {
				backing = context.allocator,
				mode    = mode,
				fail_at = fail_at,
			}
			owner, error := credential_create(credential_test_fixture_cert, credential_test_fixture_key, {}, credential_test_audit_allocator(&a))
			testing.expect(
				t,
				owner == nil && error == mem.Allocator_Error.Out_Of_Memory,
				fmt.tprintf("mode=%v allocation=%d error=%v", mode, fail_at, error),
			)
			credential_destroy(&owner)
			credential_test_audit_clean(t, &a)
		}
	}
}

@(test)
credential_storage_and_input_limits_are_independent :: proc(t: ^testing.T) {
	a := Credential_Test_Audit {
		backing = context.allocator,
	}
	h, e := credential_create(credential_test_fixture_cert, credential_test_fixture_key, {}, credential_test_audit_allocator(&a))
	assert(e == nil)
	peak := credential_storage_usage(h).peak_bytes
	credential_destroy(&h)
	exact, ee := credential_create(credential_test_fixture_cert, credential_test_fixture_key, {max_storage_bytes = peak}, context.allocator)
	testing.expect_value(t, ee, nil)
	credential_destroy(&exact)
	below, be := credential_create(credential_test_fixture_cert, credential_test_fixture_key, {max_storage_bytes = peak - 1}, context.allocator)
	testing.expect(t, below == nil && be == .Storage_Limit)
	for limit in ([]Credential_Limits {
			{max_storage_bytes = size_of(Credential_Owner) - 1},
			{max_der_bytes = 1},
			{max_chain_pem_bytes = 1},
			{max_key_pem_bytes = 1},
			{max_certificates = -1},
			{max_storage_bytes = (4 << 20) + 1},
		}) {
		owner, error := credential_create(credential_test_fixture_cert, credential_test_fixture_key, limit, context.allocator)
		testing.expect(t, owner == nil && error != nil)
		credential_destroy(&owner)
	}
	builder: strings.Builder
	defer strings.builder_destroy(&builder)
	for _ in 0 ..< 16 {strings.write_string(&builder, string(credential_test_fixture_cert))}
	full, full_error := credential_create(transmute([]u8)strings.to_string(builder), credential_test_fixture_key, {}, context.allocator)
	testing.expect_value(t, full_error, nil)
	testing.expect_value(t, credential_certificate_count(full), 16)
	credential_destroy(&full)
	strings.write_string(&builder, string(credential_test_fixture_cert))
	many, me := credential_create(transmute([]u8)strings.to_string(builder), credential_test_fixture_key, {}, context.allocator)
	testing.expect(t, many == nil && me == .Input_Limit)
	credential_destroy(&many)
}

@(test)
credential_malformed_wrong_and_unsupported_keys_fail_closed :: proc(t: ^testing.T) {
	for c in ([]struct {
			chain, key: []u8,
			want:       Error,
		} {
			{credential_test_fixture_cert, #load("../../tests/testdata/credentials/rsa4096.pem"), Certificate_Error.Key_Mismatch},
			{
				#load("../../tests/testdata/credentials/rsa1024-valid.pem"),
				#load("../../tests/testdata/credentials/rsa1024.pem"),
				Certificate_Error.Unsupported_Key,
			},
			{transmute([]u8)string("garbage"), credential_test_fixture_key, Certificate_Error.No_Certificate_PEM},
			{credential_test_fixture_cert, transmute([]u8)string("garbage"), Certificate_Error.No_Key_PEM},
			// The certificate where the key belongs.
			{credential_test_fixture_cert, credential_test_fixture_cert, Certificate_Error.Key_PEM_Is_Certificate},
			// An ECDSA key for an RSA leaf.
			{
				credential_test_fixture_cert,
				#load("../../tests/testdata/credentials/p256.pem"),
				Certificate_Error.Key_Type_Mismatch,
			},
			// A second block that is not a certificate.
			{
				transmute([]u8)string(string(credential_test_fixture_cert) + string(credential_test_fixture_key)),
				credential_test_fixture_key,
				Certificate_Error.Malformed_PEM,
			},
			{
				credential_test_fixture_cert,
				transmute([]u8)string(
					"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAA==\n-----END ENCRYPTED PRIVATE KEY-----\n",
				),
				Certificate_Error.Unsupported_Key,
			},
			// A certificate x509 cannot parse is x509's.
			{
				transmute([]u8)string("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"),
				credential_test_fixture_key,
				x509.Error.Malformed,
			},
		}) {
		a := Credential_Test_Audit {
			backing = context.allocator,
		}
		handle, error := credential_create(c.chain, c.key, {}, credential_test_audit_allocator(&a))
		testing.expect(t, handle == nil)
		testing.expect_value(t, error, c.want)
		credential_destroy(&handle)
		credential_test_audit_clean(t, &a)
	}
	for suffix in ([]string{"trailing", string(credential_test_fixture_key)}) {
		text := fmt.aprintf("%s%s", string(credential_test_fixture_key), suffix)
		defer delete(text)
		h, e := credential_create(credential_test_fixture_cert, transmute([]u8)text, {}, context.allocator)
		testing.expect(t, h == nil && e == .Malformed_PEM)
		credential_destroy(&h)
	}
	// The shared native decoder must not skip a malformed first block and let
	// later valid material turn the complete input into an accepted credential.
	for first in ([]string {
			"-----BEGIN PRIVATE KEY-----\nAA==\n",
			"-----BEGIN PRIVATE KEY-----\n",
			"-----BEGIN PRIVATE KEY-----\nAA==\n-----END CERTIFICATE-----\n",
			"-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n",
			"-----BEGIN PRIVATE KEY-----garbage\n",
		}) {
		text := fmt.aprintf("%s%s", first, string(credential_test_fixture_key))
		defer delete(text)
		owner, error := credential_create(credential_test_fixture_cert, transmute([]u8)text, {}, context.allocator)
		testing.expect(t, owner == nil && error != nil)
		credential_destroy(&owner)
	}
	for first in ([]string {
			"-----BEGIN CERTIFICATE-----\nAA==\n",
			"-----BEGIN CERTIFICATE-----\n",
			"-----BEGIN CERTIFICATE-----\nAA==\n-----END PRIVATE KEY-----\n",
			"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
			"-----BEGIN CERTIFICATE-----garbage\n",
		}) {
		text := fmt.aprintf("%s%s", first, string(credential_test_fixture_cert))
		defer delete(text)
		owner, error := credential_create(transmute([]u8)text, credential_test_fixture_key, {}, context.allocator)
		testing.expect(t, owner == nil && error != nil)
		credential_destroy(&owner)
	}
	crlf_chain, _ := strings.replace_all(string(credential_test_fixture_cert), "\n", "\r\n")
	defer delete(crlf_chain)
	crlf_key, _ := strings.replace_all(string(credential_test_fixture_key), "\n", "\r\n")
	defer delete(crlf_key)
	wrapped_chain := fmt.aprintf(" \t\r\n%s \t\r\n", crlf_chain)
	defer delete(wrapped_chain)
	wrapped_key := fmt.aprintf(" \t\r\n%s \t\r\n", crlf_key)
	defer delete(wrapped_key)
	owner, error := credential_create(transmute([]u8)wrapped_chain, transmute([]u8)wrapped_key, {}, context.allocator)
	testing.expect_value(t, error, nil)
	credential_destroy(&owner)
}

@(test)
credential_leaf_policy_uses_explicit_inclusive_clock :: proc(t: ^testing.T) {
	for item in ([]struct {
			chain: []u8,
			want:  x509.Error,
		} {
			{credential_test_fixture_cert, .None},
			{#load("../../tests/testdata/credentials/rsa2048-badku.pem"), .Incompatible_Usage},
			{#load("../../tests/testdata/credentials/rsa2048-badeku.pem"), .Incompatible_Usage},
			{
				#load("../../tests/testdata/credentials/rsa2048-critical.pem"),
				.Unhandled_Critical_Extension,
			},
			{#load("../../tests/testdata/credentials/rsa2048-absent.pem"), .None},
			{#load("../../tests/testdata/credentials/rsa2048-any.pem"), .None},
		}) {
		h, e := credential_create(item.chain, credential_test_fixture_key, {}, context.allocator)
		assert(e == nil)
		owner := cast(^Credential_Owner)h
		leaf := &owner.certs[0]
		testing.expect_value(t, credential_check_server_leaf(h, leaf.not_before), Error(item.want))
		testing.expect_value(t, credential_check_server_leaf(h, leaf.not_after), Error(item.want))
		testing.expect_value(t, credential_check_server_leaf(h, time.from_nanoseconds(min(i64))), x509.Error.Not_Yet_Valid)
		testing.expect_value(t, credential_check_server_leaf(h, time.from_nanoseconds(max(i64))), x509.Error.Expired)
		credential_destroy(&h)
	}
}

@(test)
credential_signing_is_transactional_and_rejects_owned_aliases :: proc(t: ^testing.T) {
	h, e := credential_create(credential_test_fixture_cert, credential_test_fixture_key, {}, context.allocator)
	assert(e == nil)
	defer credential_destroy(&h)
	digest: [32]u8
	hash.hash_string_to_buffer(.SHA256, "credential fixture", digest[:])
	out: [512]u8
	for &b in out {b = 0xa5}
	_, short := credential_sign_digest_pss_sha256(h, digest, out[:255])
	testing.expect_value(t, short, .Output_Too_Small)
	for b in out {testing.expect_value(t, b, u8(0xa5))}
	der, _ := credential_certificate_der(h, 0)
	before, _ := credential_fingerprint(h)
	_, alias := credential_sign_digest_pss_sha256(h, digest, der)
	testing.expect_value(t, alias, .Output_Aliases_Owner)
	after, _ := credential_fingerprint(h)
	testing.expect_value(t, before, after)
	owner := cast(^Credential_Owner)h
	_, owner_alias := credential_sign_digest_pss_sha256(h, digest, (cast([^]u8)owner)[:size_of(Credential_Owner)])
	testing.expect_value(t, owner_alias, .Output_Aliases_Owner)
	n, se := credential_sign_digest_pss_sha256(h, digest, out[:])
	testing.expect(t, se == nil && n == 256)
	pub: rsa.Public_Key
	assert(rsa.public_key_set_bytes(&pub, owner.certs[0].rsa_n, owner.certs[0].rsa_e))
	testing.expect(t, rsa.verify_pss(&pub, .SHA256, 32, digest[:], out[:n], is_prehashed = true, mgf1_algo = .SHA256))
	for b in out[n:] {testing.expect_value(t, b, u8(0xa5))}
	_, nilerr := credential_sign_digest_pss_sha256(nil, digest, out[:])
	testing.expect_value(t, nilerr, .Invalid_Handle)
	_, indexerr := credential_certificate_der(h, 1)
	testing.expect_value(t, indexerr, .Invalid_Index)
	testing.expect(t, bytes.equal(der, owner.certs[0].raw))
}

credential_test_ec_cert :: #load("../../tests/testdata/credentials/p256-valid.pem")
credential_test_ec_key :: #load("../../tests/testdata/credentials/p256.pem")
credential_test_ec_sec1 :: #load("../../tests/testdata/credentials/p256-sec1.pem")

@(test)
p256_credentials_formats_signatures_and_budgets :: proc(t: ^testing.T) {
	for input in ([]string{string(credential_test_ec_key), string(credential_test_ec_sec1)}) {
		a := Credential_Test_Audit {
			backing = context.allocator,
		}
		h, e := credential_create(credential_test_ec_cert, transmute([]u8)input, {}, credential_test_audit_allocator(&a))
		testing.expect_value(t, e, nil)
		assert(h != nil)
		testing.expect_value(t, credential_signature_scheme(h), .ECDSA_SECP256R1_SHA256)
		owner := cast(^Credential_Owner)h
		before := credential_storage_usage(h)
		fmt.printf(
			"P256 credential owner=%d key union=%d native EC=%d retained=%d peak=%d allocations=%d\n",
			size_of(Credential_Owner),
			size_of(owner.private),
			size_of(ecdsa.Private_Key),
			before.retained_bytes,
			before.peak_bytes,
			a.calls,
		)
		message := []u8{1, 2, 3, 4, 5}
		out: [80]u8
		for &b in out {b = 0xa5}
		for _ in 0 ..< 8 {
			n: int
			se: Error
			{
				context.allocator = mem.panic_allocator()
				n, se = credential_sign_sha256(h, .ECDSA_SECP256R1_SHA256, message, out[:])
			}
			testing.expect_value(t, se, nil)
			testing.expect(t, n >= 8 && n <= 72)
			pub: ecdsa.Public_Key
			assert(ecdsa.public_key_set_bytes(&pub, .SECP256R1, owner.certs[0].ec_point))
			testing.expect(t, ecdsa.verify_asn1(&pub, .SHA256, message, out[:n]))
			changed := []u8{1, 2, 3, 4, 6}
			testing.expect(t, !ecdsa.verify_asn1(&pub, .SHA256, changed, out[:n]))
			ecdsa.public_key_clear(&pub)
			cursor := asn1.Cursor {
				data = out[:n],
			}
			seq, qe := asn1.read_sequence(&cursor)
			testing.expect_value(t, qe, .None)
			for _ in 0 ..< 2 {
				value, ie := asn1.read_unsigned_integer_bytes(&seq)
				testing.expect_value(t, ie, .None)
				testing.expect(t, len(value) > 0 && len(value) <= 32)
			}
			testing.expect_value(t, asn1.done(&seq), .None)
			testing.expect_value(t, asn1.done(&cursor), .None)
			for b in out[n:] {testing.expect_value(t, b, u8(0xa5))}
			for &b in out {b = 0xa5}
		}
		_, small := credential_sign_sha256(h, .ECDSA_SECP256R1_SHA256, message, out[:71])
		testing.expect_value(t, small, .Output_Too_Small)
		_, wrong := credential_sign_sha256(h, .RSA_PSS_RSAE_SHA256, message, out[:])
		testing.expect_value(t, wrong, .Unsupported_Signing_Scheme)
		_, legacy := credential_sign_digest_pss_sha256(h, {}, out[:])
		testing.expect_value(t, legacy, .Unsupported_Key)
		for b in out {testing.expect_value(t, b, u8(0xa5))}
		der, _ := credential_certificate_der(h, 0)
		before_der, _ := slice.clone(der)
		defer delete(before_der)
		_, alias := credential_sign_sha256(h, .ECDSA_SECP256R1_SHA256, message, der)
		testing.expect_value(t, alias, .Output_Aliases_Owner)
		testing.expect(t, bytes.equal(der, before_der))
		_, oa := credential_sign_sha256(h, .ECDSA_SECP256R1_SHA256, message, (cast([^]u8)owner)[:size_of(Credential_Owner)])
		testing.expect_value(t, oa, .Output_Aliases_Owner)
		testing.expect_value(t, credential_storage_usage(h), before)
		attempts := a.calls
		credential_destroy(&h)
		credential_test_audit_clean(t, &a)
		for mode in ([]Credential_Test_Audit_Mode{.OOM, .Nil_Success, .Undergrant, .Overgrant, .Error_Grant}) {
			for fail_at in 1 ..= attempts {
				b := Credential_Test_Audit {
					backing = context.allocator,
					mode    = mode,
					fail_at = fail_at,
				}
				bad, be := credential_create(credential_test_ec_cert, transmute([]u8)input, {}, credential_test_audit_allocator(&b))
				testing.expect(t, bad == nil && be == mem.Allocator_Error.Out_Of_Memory)
				credential_destroy(&bad)
				credential_test_audit_clean(t, &b)
			}
		}
		exact, xe := credential_create(credential_test_ec_cert, transmute([]u8)input, {max_storage_bytes = before.peak_bytes}, context.allocator)
		testing.expect_value(t, xe, nil)
		credential_destroy(&exact)
		limited, le := credential_create(
			credential_test_ec_cert,
			transmute([]u8)input,
			{max_storage_bytes = before.peak_bytes - 1},
			context.allocator,
		); testing.expect(t, limited == nil && le == .Storage_Limit); credential_destroy(&limited)
	}
}

// Build SEC1 framing only; native primitives validate all scalars/points.
credential_test_ec_test_der :: proc(scalar, point, curve: []u8, version := u8(1), duplicate := false) -> []u8 {
	v := [1]u8{version}
	fields: [5]asn1.Value
	fields[0] = asn1.integer_raw(v[:])
	fields[1] = asn1.octet_string(scalar)
	n := 2
	curve_value := [1]asn1.Value{asn1.object_identifier(curve)}
	point_value := [1]asn1.Value{asn1.bit_string_octets(point)}
	if curve != nil {
		fields[n] = asn1.context_explicit(0, curve_value[:])
		n += 1
	}
	if point != nil {
		fields[n] = asn1.context_explicit(1, point_value[:])
		n += 1
	}
	if duplicate {
		fields[n] = asn1.context_explicit(1, point_value[:])
		n += 1
	}
	der, e := asn1.marshal(asn1.sequence(fields[:n]))
	assert(e == .None)
	return der
}

@(test)
p256_key_import_scalar_point_profile_rejections :: proc(t: ^testing.T) {
	one: [32]u8
	one[31] = 1
	key: ecdsa.Private_Key
	assert(ecdsa.private_key_set_bytes(&key, .SECP256R1, one[:]))
	defer ecdsa.private_key_clear(&key)
	public: [65]u8
	ecdsa.private_key_public_bytes(&key, public[:])
	order := [32]u8 {
		0xff,
		0xff,
		0xff,
		0xff,
		0,
		0,
		0,
		0,
		0xff,
		0xff,
		0xff,
		0xff,
		0xff,
		0xff,
		0xff,
		0xff,
		0xbc,
		0xe6,
		0xfa,
		0xad,
		0xa7,
		0x17,
		0x9e,
		0x84,
		0xf3,
		0xb9,
		0xca,
		0xc2,
		0xfc,
		0x63,
		0x25,
		0x51,
	}
	for mode in 0 ..< 14 {
		scalar := one
		point := public
		curve := CREDENTIAL_P256_OID
		version := u8(1)
		length := 32
		point_length := 65
		if mode == 0 {
			scalar = {}
		}
		if mode == 1 {
			scalar = order
		}
		if mode == 2 {
			for &b in scalar {b = 0xff}
		}
		if mode == 3 {
			length = 31
		}
		if mode == 4 {
			point[0] = 0
		}
		if mode == 5 {
			point[1] ~= 1
		}
		if mode == 6 {
			point[0] = 2
			point_length = 33
		}
		if mode == 7 {
			curve = []u8{0x2b, 0x81, 4, 0, 0x22}
		}
		if mode == 8 {
			curve = nil
		}
		if mode == 9 {
			version = 2
		}
		original := credential_test_ec_test_der(scalar[:length], point[:point_length], curve, version, mode == 10)
		defer delete(original)
		der := original
		if mode == 11 {
			appended := credential_test_append_copy(der, 0)
			defer delete(appended)
			der = appended
		}
		if mode == 12 {
			der[1] = 0x80
		}
		if mode == 13 {
			der = der[:len(der) - 1]
		}
		a := Credential_Test_Audit {
			backing = context.allocator,
		}
		owner: Credential_Owner
		cause := credential_parse_ec_key(&owner, der, false)
		testing.expect(t, cause != nil, fmt.tprintf("mode%d", mode))
		// Full construction must also reject and erase all unpublished grants.
		text, pe := pem.encode("EC PRIVATE KEY", der)
		assert(pe == nil)
		defer delete(text)
		h, e := credential_create(credential_test_ec_cert, text, {}, credential_test_audit_allocator(&a))
		testing.expect(t, h == nil && e != nil)
		credential_destroy(&h)
		credential_test_audit_clean(t, &a)
	}
	for c in ([]struct {
			cert, key: []u8,
		} {
			{credential_test_ec_cert, #load("../../tests/testdata/credentials/p256-other.pem")},
			{credential_test_fixture_cert, credential_test_ec_key},
			{credential_test_ec_cert, credential_test_fixture_key},
			{
				#load("../../tests/testdata/credentials/p384-valid.pem"),
				#load("../../tests/testdata/credentials/p384.pem"),
			},
		}) {
		a := Credential_Test_Audit {
			backing = context.allocator,
		}
		h, e := credential_create(c.cert, c.key, {}, credential_test_audit_allocator(&a))
		testing.expect(t, h == nil && e != nil)
		credential_destroy(&h)
		credential_test_audit_clean(t, &a)
	}
	// SEC1 public point may be omitted, but named curve may not.
	der := credential_test_ec_test_der(one[:], nil, CREDENTIAL_P256_OID)
	defer delete(der)
	owner: Credential_Owner
	testing.expect_value(t, credential_parse_ec_key(&owner, der, false), nil)
}

credential_test_append_copy :: proc(input: []u8, b: u8) -> []u8 {
	result := make([]u8, len(input) + 1)
	copy(result, input)
	result[len(input)] = b
	return result
}

@(test)
rsa_typed_message_signing_matches_legacy_digest_contract :: proc(t: ^testing.T) {
	h, e := credential_create(credential_test_fixture_cert, credential_test_fixture_key, {}, context.allocator)
	assert(e == nil)
	defer credential_destroy(&h)
	testing.expect_value(t, credential_signature_scheme(h), .RSA_PSS_RSAE_SHA256)
	out: [512]u8
	n, se := credential_sign_sha256(h, .RSA_PSS_RSAE_SHA256, []u8{1, 2, 3}, out[:])
	testing.expect_value(t, se, nil)
	// Existing RSA verification hashes the message once, not twice.
	digest: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, []u8{1, 2, 3}, digest[:])
	owner := cast(^Credential_Owner)h
	pub: rsa.Public_Key
	assert(rsa.public_key_set_bytes(&pub, owner.certs[0].rsa_n, owner.certs[0].rsa_e))
	defer rsa.public_key_clear(&pub)
	testing.expect(t, rsa.verify_pss(&pub, .SHA256, 32, digest[:], out[:n], is_prehashed = true, mgf1_algo = .SHA256))
	testing.expect_value(t, n, 256)
	{
		context.allocator = mem.panic_allocator()
		_, sign_error := credential_sign_sha256(h, .RSA_PSS_RSAE_SHA256, []u8{1, 2, 3}, out[:])
		testing.expect_value(t, sign_error, nil)
	}
}

@(test)
p256_pkcs8_outer_inner_policy_and_exact_der :: proc(t: ^testing.T) {
	one: [32]u8
	one[31] = 1
	key: ecdsa.Private_Key
	assert(ecdsa.private_key_set_bytes(&key, .SECP256R1, one[:]))
	defer ecdsa.private_key_clear(&key)
	public: [65]u8
	ecdsa.private_key_public_bytes(&key, public[:])
	for mode in 0 ..< 11 {
		curve := CREDENTIAL_P256_OID
		oid := CREDENTIAL_EC_KEY_OID
		version := [1]u8{0}
		inner_version := u8(1)
		inner_curve: []u8
		if mode == 1 {
			version[0] = 1
		}
		if mode == 2 {
			curve = []u8{0x2b, 0x81, 4, 0, 0x22}
		}
		if mode == 3 {
			oid = CREDENTIAL_RSA_KEY_OID
		}
		if mode == 7 {
			inner_curve = []u8{0x2b, 0x81, 4, 0, 0x22}
		}
		if mode == 8 {
			inner_version = 2
		}
		point := public
		if mode == 9 {
			point[64] ~= 1
		}
		inner := credential_test_ec_test_der(one[:], point[:], inner_curve, inner_version)
		defer delete(inner)
		algorithm := [2]asn1.Value{asn1.object_identifier(oid), asn1.object_identifier(curve)}
		if mode == 4 {
			algorithm[1] = asn1.null()
		}
		algorithm_size := 2
		if mode == 6 {
			algorithm_size = 1
		}
		fields := [4]asn1.Value {
			asn1.integer_raw(version[:]),
			asn1.sequence(algorithm[:algorithm_size]),
			asn1.octet_string(inner),
			asn1.null(),
		}
		n := 3
		if mode == 5 {
			n = 4
		}
		original, e := asn1.marshal(asn1.sequence(fields[:n]))
		assert(e == .None)
		defer delete(original)
		der := original
		if mode == 10 {
			appended := credential_test_append_copy(der, 0)
			defer delete(appended)
			der = appended
		}
		text, pe := pem.encode("PRIVATE KEY", der)
		assert(pe == nil)
		defer delete(text)
		a := Credential_Test_Audit {
			backing = context.allocator,
		}
		h, ce := credential_create(credential_test_ec_cert, text, {}, credential_test_audit_allocator(&a))
		if mode == 0 {
			testing.expect_value(t, ce, nil)
			testing.expect(t, h != nil)
		} else {
			testing.expect(t, h == nil && ce != nil, fmt.tprintf("pkcs8 mode%d", mode))
		}
		credential_destroy(&h)
		credential_test_audit_clean(t, &a)
	}
}

@(test)
pss_certificate_parameters_are_immutable_bounded_metadata :: proc(t: ^testing.T) {
	for c in ([]struct {
			chain:      []u8,
			parameters: Credential_Certificate_PSS_Parameters,
		} {
			{
				#load("../../tests/testdata/credentials/pss-rsa-chain.pem"),
				{.SHA256, .SHA256, 32},
			},
			{
				#load("../../tests/testdata/credentials/pss-salt20-chain.pem"),
				{.SHA256, .SHA256, 20},
			},
			{
				#load("../../tests/testdata/credentials/pss-sha384-chain.pem"),
				{.SHA384, .SHA384, 48},
			},
			{
				#load("../../tests/testdata/credentials/pss-mgf384-chain.pem"),
				{.SHA256, .SHA384, 32},
			},
		}) {
		a := Credential_Test_Audit {
			backing = context.allocator,
		}
		h, e := credential_create(c.chain, credential_test_fixture_key, {}, credential_test_audit_allocator(&a))
		testing.expect_value(t, e, nil)
		assert(h != nil)
		before := credential_storage_usage(h)
		p, pe := credential_certificate_pss_parameters(h, 0)
		testing.expect_value(t, pe, nil)
		testing.expect_value(t, p, c.parameters)
		// Returned fields are values, never a view into the immutable owner.
		p.salt_length = 0
		again, _ := credential_certificate_pss_parameters(h, 0)
		testing.expect_value(t, again, c.parameters)
		root, re := credential_certificate_pss_parameters(h, 1)
		testing.expect_value(t, re, nil)
		testing.expect_value(t, root, Credential_Certificate_PSS_Parameters{.SHA256, .SHA256, 32})
		_, invalid := credential_certificate_pss_parameters(h, 2)
		testing.expect_value(t, invalid, .Invalid_Index)
		testing.expect_value(t, credential_storage_usage(h), before)
		calls := a.calls
		credential_destroy(&h)
		credential_test_audit_clean(t, &a)
		for mode in ([]Credential_Test_Audit_Mode{.OOM, .Nil_Success, .Undergrant, .Overgrant, .Error_Grant}) {
			for fail_at in 1 ..= calls {
				b := Credential_Test_Audit {
					backing = context.allocator,
					mode    = mode,
					fail_at = fail_at,
				}
				bad, be := credential_create(c.chain, credential_test_fixture_key, {}, credential_test_audit_allocator(&b))
				testing.expect(t, bad == nil && be == mem.Allocator_Error.Out_Of_Memory)
				credential_destroy(&bad)
				credential_test_audit_clean(t, &b)
			}
		}
	}
	_, nil_error := credential_certificate_pss_parameters(nil, 0)
	testing.expect_value(t, nil_error, .Invalid_Handle)
	h, e := credential_create(credential_test_fixture_cert, credential_test_fixture_key, {}, context.allocator)
	assert(e == nil)
	defer credential_destroy(&h)
	_, wrong := credential_certificate_pss_parameters(h, 0)
	testing.expect_value(t, wrong, .Unsupported_Signing_Scheme)
	for malformed in ([][]u8 {
			#load("../../tests/testdata/credentials/pss-malformed-chain.pem"),
			#load("../../tests/testdata/credentials/pss-hash-params-chain.pem"),
			#load("../../tests/testdata/credentials/pss-mgf-params-chain.pem"),
		}) {
		a := Credential_Test_Audit {
			backing = context.allocator,
		}
		bad, be := credential_create(malformed, credential_test_fixture_key, {}, credential_test_audit_allocator(&a))
		testing.expect(t, bad == nil)
		// A certificate x509 cannot parse is x509's error.
		_, unparsed := be.(x509.Error)
		testing.expectf(t, unparsed, "%v", be)
		credential_destroy(&bad)
		credential_test_audit_clean(t, &a)
	}
}

@(test)
credential_create_reports_invalid_limits :: proc(t: ^testing.T) {
	for limit in ([]Credential_Limits{{max_certificates = -1}, {max_certificates = 17}, {max_storage_bytes = (4 << 20) + 1}}) {
		owner, error := credential_create(credential_test_fixture_cert, credential_test_fixture_key, limit, context.allocator)
		testing.expect_value(t, error, Error(Certificate_Error.Invalid_Limits))
		testing.expect(t, owner == nil)
	}
}

// A key that is the right kind of PEM block and the wrong DER.
@(test)
credential_create_reports_malformed_key :: proc(t: ^testing.T) {
	labels := [?]string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"}
	for label in labels {
		key := fmt.tprintf("-----BEGIN %s-----\naGVsbG8=\n-----END %s-----\n", label, label)
		owner, error := credential_create(credential_test_fixture_cert, transmute([]u8)key, {}, context.allocator)
		testing.expect_value(t, error, Error(Certificate_Error.Malformed_Key))
		testing.expect(t, owner == nil)
	}
}
