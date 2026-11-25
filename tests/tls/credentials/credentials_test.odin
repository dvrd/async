package credentials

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
import "core:testing"
import "core:time"

fixture_key :: #load("../../../tests/e2e/tls/credentials/testdata/rsa2048.pem")
fixture_pkcs1 :: #load("../../../tests/e2e/tls/credentials/testdata/rsa2048-pkcs1.pem")
fixture_cert :: #load("../../../tests/e2e/tls/credentials/testdata/rsa2048-valid.pem")

Audit_Mode :: enum {
	Normal,
	OOM,
	Nil_Success,
	Undergrant,
	Overgrant,
	Error_Grant,
}

Audit :: struct {
	backing:                                            mem.Allocator,
	mode:                                               Audit_Mode,
	fail_at, calls, live, peak, dirty_frees, bad_frees: int,
	grants:                                             [128]Allocation,
}

audit_proc :: proc(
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
	a := cast(^Audit)data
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

audit_allocator :: proc(a: ^Audit) -> mem.Allocator {return {audit_proc, a}}

audit_clean :: proc(t: ^testing.T, a: ^Audit) {
	testing.expect_value(t, a.live, 0)
	testing.expect_value(t, a.dirty_frees, 0)
	testing.expect_value(t, a.bad_frees, 0)
}

@(test)
credential_construction_owns_inputs_and_matches_key :: proc(t: ^testing.T) {
	chain := slice.clone(fixture_cert) or_else panic("fixture allocation")
	defer delete(chain)
	key := slice.clone(fixture_key) or_else panic("fixture allocation")
	defer delete(key)
	a := Audit {
		backing = context.allocator,
	}
	handle, error := create(chain, key, {}, audit_allocator(&a))
	assert(error == .None)
	testing.expect_value(t, certificate_count(handle), 1)
	der, de := certificate_der(handle, 0)
	assert(de == .None)
	expected: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, der, expected[:])
	actual, fe := fingerprint(handle)
	testing.expect(t, fe == .None && actual == expected)
	for &b in chain {b = 0}
	for &b in key {b = 0}
	after, _ := fingerprint(handle)
	testing.expect_value(t, after, expected)
	usage := storage_usage(handle)
	testing.expect_value(t, usage.retained_bytes, a.live)
	testing.expect_value(t, usage.peak_bytes, a.peak)
	fmt.printfln(
		"CREDENTIAL owner_bytes=%d retained_bytes=%d peak_bytes=%d allocations=%d",
		size_of(Owner),
		a.live,
		a.peak,
		a.calls,
	)
	destroy(&handle)
	destroy(&handle)
	testing.expect(t, handle == nil)
	audit_clean(t, &a)
	pkcs1, e := create(fixture_cert, fixture_pkcs1, {}, context.allocator)
	testing.expect_value(t, e, .None)
	destroy(&pkcs1)
}

@(test)
credential_every_allocation_failure_erases_full_grants :: proc(t: ^testing.T) {
	baseline := Audit {
		backing = context.allocator,
	}
	h, e := create(fixture_cert, fixture_key, {}, audit_allocator(&baseline))
	assert(e == .None)
	destroy(&h)
	audit_clean(t, &baseline)
	for mode in Audit_Mode {
		if mode == .Normal {
			continue
		}
		for fail_at in 1 ..= baseline.calls {
			a := Audit {
				backing = context.allocator,
				mode    = mode,
				fail_at = fail_at,
			}
			owner, error := create(fixture_cert, fixture_key, {}, audit_allocator(&a))
			testing.expect(
				t,
				owner == nil && error == .Allocation_Failed,
				fmt.tprintf("mode=%v allocation=%d error=%v", mode, fail_at, error),
			)
			destroy(&owner)
			audit_clean(t, &a)
		}
	}
}

@(test)
credential_storage_and_input_limits_are_independent :: proc(t: ^testing.T) {
	a := Audit {
		backing = context.allocator,
	}
	h, e := create(fixture_cert, fixture_key, {}, audit_allocator(&a))
	assert(e == .None)
	peak := storage_usage(h).peak_bytes
	destroy(&h)
	exact, ee := create(fixture_cert, fixture_key, {max_storage_bytes = peak}, context.allocator)
	testing.expect_value(t, ee, .None)
	destroy(&exact)
	below, be := create(fixture_cert, fixture_key, {max_storage_bytes = peak - 1}, context.allocator)
	testing.expect(t, below == nil && be == .Storage_Limit)
	for limit in ([]Limits {
			{max_storage_bytes = size_of(Owner) - 1},
			{max_der_bytes = 1},
			{max_chain_pem_bytes = 1},
			{max_key_pem_bytes = 1},
			{max_certificates = -1},
			{max_storage_bytes = (4 << 20) + 1},
		}) {
		owner, error := create(fixture_cert, fixture_key, limit, context.allocator)
		testing.expect(t, owner == nil && error != .None)
		destroy(&owner)
	}
	builder: strings.Builder
	defer strings.builder_destroy(&builder)
	for _ in 0 ..< 16 {strings.write_string(&builder, string(fixture_cert))}
	full, full_error := create(transmute([]u8)strings.to_string(builder), fixture_key, {}, context.allocator)
	testing.expect_value(t, full_error, .None)
	testing.expect_value(t, certificate_count(full), 16)
	destroy(&full)
	strings.write_string(&builder, string(fixture_cert))
	many, me := create(transmute([]u8)strings.to_string(builder), fixture_key, {}, context.allocator)
	testing.expect(t, many == nil && me == .Input_Limit)
	destroy(&many)
}

@(test)
credential_malformed_wrong_and_unsupported_keys_fail_closed :: proc(t: ^testing.T) {
	for c in ([]struct {
			chain, key: []u8,
			want:       Error,
		} {
			{fixture_cert, #load("../../../tests/e2e/tls/credentials/testdata/rsa4096.pem"), .Key_Mismatch},
			{
				#load("../../../tests/e2e/tls/credentials/testdata/rsa1024-valid.pem"),
				#load("../../../tests/e2e/tls/credentials/testdata/rsa1024.pem"),
				.Unsupported_Key,
			},
			{transmute([]u8)string("garbage"), fixture_key, .Malformed_PEM},
			{fixture_cert, transmute([]u8)string("garbage"), .Malformed_PEM},
			{
				fixture_cert,
				transmute([]u8)string(
					"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAA==\n-----END ENCRYPTED PRIVATE KEY-----\n",
				),
				.Unsupported_Key,
			},
			{
				transmute([]u8)string("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"),
				fixture_key,
				.Malformed_Certificate,
			},
		}) {
		a := Audit {
			backing = context.allocator,
		}
		handle, error := create(c.chain, c.key, {}, audit_allocator(&a))
		testing.expect(t, handle == nil)
		testing.expect_value(t, error, c.want)
		destroy(&handle)
		audit_clean(t, &a)
	}
	for suffix in ([]string{"trailing", string(fixture_key)}) {
		text := fmt.aprintf("%s%s", string(fixture_key), suffix)
		defer delete(text)
		h, e := create(fixture_cert, transmute([]u8)text, {}, context.allocator)
		testing.expect(t, h == nil && e == .Malformed_PEM)
		destroy(&h)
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
		text := fmt.aprintf("%s%s", first, string(fixture_key))
		defer delete(text)
		owner, error := create(fixture_cert, transmute([]u8)text, {}, context.allocator)
		testing.expect(t, owner == nil && error != .None)
		destroy(&owner)
	}
	for first in ([]string {
			"-----BEGIN CERTIFICATE-----\nAA==\n",
			"-----BEGIN CERTIFICATE-----\n",
			"-----BEGIN CERTIFICATE-----\nAA==\n-----END PRIVATE KEY-----\n",
			"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
			"-----BEGIN CERTIFICATE-----garbage\n",
		}) {
		text := fmt.aprintf("%s%s", first, string(fixture_cert))
		defer delete(text)
		owner, error := create(transmute([]u8)text, fixture_key, {}, context.allocator)
		testing.expect(t, owner == nil && error != .None)
		destroy(&owner)
	}
	crlf_chain, _ := strings.replace_all(string(fixture_cert), "\n", "\r\n")
	defer delete(crlf_chain)
	crlf_key, _ := strings.replace_all(string(fixture_key), "\n", "\r\n")
	defer delete(crlf_key)
	wrapped_chain := fmt.aprintf(" \t\r\n%s \t\r\n", crlf_chain)
	defer delete(wrapped_chain)
	wrapped_key := fmt.aprintf(" \t\r\n%s \t\r\n", crlf_key)
	defer delete(wrapped_key)
	owner, error := create(transmute([]u8)wrapped_chain, transmute([]u8)wrapped_key, {}, context.allocator)
	testing.expect_value(t, error, .None)
	destroy(&owner)
}

@(test)
credential_leaf_policy_uses_explicit_inclusive_clock :: proc(t: ^testing.T) {
	for item in ([]struct {
			chain: []u8,
			want:  Error,
		} {
			{fixture_cert, .None},
			{#load("../../../tests/e2e/tls/credentials/testdata/rsa2048-badku.pem"), .Key_Usage},
			{#load("../../../tests/e2e/tls/credentials/testdata/rsa2048-badeku.pem"), .Extended_Key_Usage},
			{
				#load("../../../tests/e2e/tls/credentials/testdata/rsa2048-critical.pem"),
				.Unhandled_Critical,
			},
			{#load("../../../tests/e2e/tls/credentials/testdata/rsa2048-absent.pem"), .None},
			{#load("../../../tests/e2e/tls/credentials/testdata/rsa2048-any.pem"), .None},
		}) {
		h, e := create(item.chain, fixture_key, {}, context.allocator)
		assert(e == .None)
		owner := cast(^Owner)h
		leaf := &owner.certs[0]
		testing.expect_value(t, check_server_leaf(h, leaf.not_before), item.want)
		testing.expect_value(t, check_server_leaf(h, leaf.not_after), item.want)
		testing.expect_value(t, check_server_leaf(h, time.from_nanoseconds(min(i64))), .Not_Yet_Valid)
		testing.expect_value(t, check_server_leaf(h, time.from_nanoseconds(max(i64))), .Expired)
		destroy(&h)
	}
}

@(test)
credential_signing_is_transactional_and_rejects_owned_aliases :: proc(t: ^testing.T) {
	h, e := create(fixture_cert, fixture_key, {}, context.allocator)
	assert(e == .None)
	defer destroy(&h)
	digest: [32]u8
	hash.hash_string_to_buffer(.SHA256, "credential fixture", digest[:])
	out: [512]u8
	for &b in out {b = 0xa5}
	_, short := sign_digest_pss_sha256(h, digest, out[:255])
	testing.expect_value(t, short, .Output_Too_Small)
	for b in out {testing.expect_value(t, b, u8(0xa5))}
	der, _ := certificate_der(h, 0)
	before, _ := fingerprint(h)
	_, alias := sign_digest_pss_sha256(h, digest, der)
	testing.expect_value(t, alias, .Output_Aliases_Owner)
	after, _ := fingerprint(h)
	testing.expect_value(t, before, after)
	owner := cast(^Owner)h
	_, owner_alias := sign_digest_pss_sha256(h, digest, (cast([^]u8)owner)[:size_of(Owner)])
	testing.expect_value(t, owner_alias, .Output_Aliases_Owner)
	n, se := sign_digest_pss_sha256(h, digest, out[:])
	testing.expect(t, se == .None && n == 256)
	pub: rsa.Public_Key
	assert(rsa.public_key_set_bytes(&pub, owner.certs[0].rsa_n, owner.certs[0].rsa_e))
	testing.expect(t, rsa.verify_pss(&pub, .SHA256, 32, digest[:], out[:n], is_prehashed = true, mgf1_algo = .SHA256))
	for b in out[n:] {testing.expect_value(t, b, u8(0xa5))}
	_, nilerr := sign_digest_pss_sha256(nil, digest, out[:])
	testing.expect_value(t, nilerr, .Invalid_Handle)
	_, indexerr := certificate_der(h, 1)
	testing.expect_value(t, indexerr, .Invalid_Index)
	testing.expect(t, bytes.equal(der, owner.certs[0].raw))
}

ec_cert :: #load("../../../tests/e2e/tls/credentials/testdata/p256-valid.pem")
ec_key :: #load("../../../tests/e2e/tls/credentials/testdata/p256.pem")
ec_sec1 :: #load("../../../tests/e2e/tls/credentials/testdata/p256-sec1.pem")

@(test)
p256_credentials_formats_signatures_and_budgets :: proc(t: ^testing.T) {
	for input in ([]string{string(ec_key), string(ec_sec1)}) {
		a := Audit {
			backing = context.allocator,
		}
		h, e := create(ec_cert, transmute([]u8)input, {}, audit_allocator(&a))
		testing.expect_value(t, e, .None)
		assert(h != nil)
		testing.expect_value(t, signature_scheme(h), .ECDSA_SECP256R1_SHA256)
		owner := cast(^Owner)h
		before := storage_usage(h)
		fmt.printf(
			"P256 credential owner=%d key union=%d native EC=%d retained=%d peak=%d allocations=%d\n",
			size_of(Owner),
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
				n, se = sign_sha256(h, .ECDSA_SECP256R1_SHA256, message, out[:])
			}
			testing.expect_value(t, se, .None)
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
		_, small := sign_sha256(h, .ECDSA_SECP256R1_SHA256, message, out[:71])
		testing.expect_value(t, small, .Output_Too_Small)
		_, wrong := sign_sha256(h, .RSA_PSS_RSAE_SHA256, message, out[:])
		testing.expect_value(t, wrong, .Unsupported_Signature_Scheme)
		_, legacy := sign_digest_pss_sha256(h, {}, out[:])
		testing.expect_value(t, legacy, .Unsupported_Key)
		for b in out {testing.expect_value(t, b, u8(0xa5))}
		der, _ := certificate_der(h, 0)
		before_der, _ := slice.clone(der)
		defer delete(before_der)
		_, alias := sign_sha256(h, .ECDSA_SECP256R1_SHA256, message, der)
		testing.expect_value(t, alias, .Output_Aliases_Owner)
		testing.expect(t, bytes.equal(der, before_der))
		_, oa := sign_sha256(h, .ECDSA_SECP256R1_SHA256, message, (cast([^]u8)owner)[:size_of(Owner)])
		testing.expect_value(t, oa, .Output_Aliases_Owner)
		testing.expect_value(t, storage_usage(h), before)
		attempts := a.calls
		destroy(&h)
		audit_clean(t, &a)
		for mode in ([]Audit_Mode{.OOM, .Nil_Success, .Undergrant, .Overgrant, .Error_Grant}) {
			for fail_at in 1 ..= attempts {
				b := Audit {
					backing = context.allocator,
					mode    = mode,
					fail_at = fail_at,
				}
				bad, be := create(ec_cert, transmute([]u8)input, {}, audit_allocator(&b))
				testing.expect(t, bad == nil && be == .Allocation_Failed)
				destroy(&bad)
				audit_clean(t, &b)
			}
		}
		exact, xe := create(ec_cert, transmute([]u8)input, {max_storage_bytes = before.peak_bytes}, context.allocator)
		testing.expect_value(t, xe, .None)
		destroy(&exact)
		limited, le := create(
			ec_cert,
			transmute([]u8)input,
			{max_storage_bytes = before.peak_bytes - 1},
			context.allocator,
		); testing.expect(t, limited == nil && le == .Storage_Limit); destroy(&limited)
	}
}

// Build SEC1 framing only; native primitives validate all scalars/points.
ec_test_der :: proc(scalar, point, curve: []u8, version := u8(1), duplicate := false) -> []u8 {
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
		curve := P256_OID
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
		original := ec_test_der(scalar[:length], point[:point_length], curve, version, mode == 10)
		defer delete(original)
		der := original
		if mode == 11 {
			appended := append_copy(der, 0)
			defer delete(appended)
			der = appended
		}
		if mode == 12 {
			der[1] = 0x80
		}
		if mode == 13 {
			der = der[:len(der) - 1]
		}
		a := Audit {
			backing = context.allocator,
		}
		owner: Owner
		cause := parse_ec_key(&owner, der, false)
		testing.expect(t, cause != .None, fmt.tprintf("mode%d", mode))
		// Full construction must also reject and erase all unpublished grants.
		text, pe := pem.encode("EC PRIVATE KEY", der)
		assert(pe == nil)
		defer delete(text)
		h, e := create(ec_cert, text, {}, audit_allocator(&a))
		testing.expect(t, h == nil && e != .None)
		destroy(&h)
		audit_clean(t, &a)
	}
	for c in ([]struct {
			cert, key: []u8,
		} {
			{ec_cert, #load("../../../tests/e2e/tls/credentials/testdata/p256-other.pem")},
			{fixture_cert, ec_key},
			{ec_cert, fixture_key},
			{
				#load("../../../tests/e2e/tls/credentials/testdata/p384-valid.pem"),
				#load("../../../tests/e2e/tls/credentials/testdata/p384.pem"),
			},
		}) {
		a := Audit {
			backing = context.allocator,
		}
		h, e := create(c.cert, c.key, {}, audit_allocator(&a))
		testing.expect(t, h == nil && e != .None)
		destroy(&h)
		audit_clean(t, &a)
	}
	// SEC1 public point may be omitted, but named curve may not.
	der := ec_test_der(one[:], nil, P256_OID)
	defer delete(der)
	owner: Owner
	testing.expect_value(t, parse_ec_key(&owner, der, false), .None)
}

append_copy :: proc(input: []u8, b: u8) -> []u8 {
	result := make([]u8, len(input) + 1)
	copy(result, input)
	result[len(input)] = b
	return result
}

@(test)
rsa_typed_message_signing_matches_legacy_digest_contract :: proc(t: ^testing.T) {
	h, e := create(fixture_cert, fixture_key, {}, context.allocator)
	assert(e == .None)
	defer destroy(&h)
	testing.expect_value(t, signature_scheme(h), .RSA_PSS_RSAE_SHA256)
	out: [512]u8
	n, se := sign_sha256(h, .RSA_PSS_RSAE_SHA256, []u8{1, 2, 3}, out[:])
	testing.expect_value(t, se, .None)
	// Existing RSA verification hashes the message once, not twice.
	digest: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, []u8{1, 2, 3}, digest[:])
	owner := cast(^Owner)h
	pub: rsa.Public_Key
	assert(rsa.public_key_set_bytes(&pub, owner.certs[0].rsa_n, owner.certs[0].rsa_e))
	defer rsa.public_key_clear(&pub)
	testing.expect(t, rsa.verify_pss(&pub, .SHA256, 32, digest[:], out[:n], is_prehashed = true, mgf1_algo = .SHA256))
	testing.expect_value(t, n, 256)
	{
		context.allocator = mem.panic_allocator()
		_, sign_error := sign_sha256(h, .RSA_PSS_RSAE_SHA256, []u8{1, 2, 3}, out[:])
		testing.expect_value(t, sign_error, .None)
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
		curve := P256_OID
		oid := EC_KEY_OID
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
			oid = RSA_KEY_OID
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
		inner := ec_test_der(one[:], point[:], inner_curve, inner_version)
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
			appended := append_copy(der, 0)
			defer delete(appended)
			der = appended
		}
		text, pe := pem.encode("PRIVATE KEY", der)
		assert(pe == nil)
		defer delete(text)
		a := Audit {
			backing = context.allocator,
		}
		h, ce := create(ec_cert, text, {}, audit_allocator(&a))
		if mode == 0 {
			testing.expect_value(t, ce, .None)
			testing.expect(t, h != nil)
		} else {
			testing.expect(t, h == nil && ce != .None, fmt.tprintf("pkcs8 mode%d", mode))
		}
		destroy(&h)
		audit_clean(t, &a)
	}
}

@(test)
pss_certificate_parameters_are_immutable_bounded_metadata :: proc(t: ^testing.T) {
	for c in ([]struct {
			chain:      []u8,
			parameters: Certificate_PSS_Parameters,
		} {
			{
				#load("../../../tests/e2e/tls/credentials/testdata/pss-rsa-chain.pem"),
				{.SHA256, .SHA256, 32},
			},
			{
				#load("../../../tests/e2e/tls/credentials/testdata/pss-salt20-chain.pem"),
				{.SHA256, .SHA256, 20},
			},
			{
				#load("../../../tests/e2e/tls/credentials/testdata/pss-sha384-chain.pem"),
				{.SHA384, .SHA384, 48},
			},
			{
				#load("../../../tests/e2e/tls/credentials/testdata/pss-mgf384-chain.pem"),
				{.SHA256, .SHA384, 32},
			},
		}) {
		a := Audit {
			backing = context.allocator,
		}
		h, e := create(c.chain, fixture_key, {}, audit_allocator(&a))
		testing.expect_value(t, e, .None)
		assert(h != nil)
		before := storage_usage(h)
		p, pe := certificate_pss_parameters(h, 0)
		testing.expect_value(t, pe, .None)
		testing.expect_value(t, p, c.parameters)
		// Returned fields are values, never a view into the immutable owner.
		p.salt_length = 0
		again, _ := certificate_pss_parameters(h, 0)
		testing.expect_value(t, again, c.parameters)
		root, re := certificate_pss_parameters(h, 1)
		testing.expect_value(t, re, .None)
		testing.expect_value(t, root, Certificate_PSS_Parameters{.SHA256, .SHA256, 32})
		_, invalid := certificate_pss_parameters(h, 2)
		testing.expect_value(t, invalid, .Invalid_Index)
		testing.expect_value(t, storage_usage(h), before)
		calls := a.calls
		destroy(&h)
		audit_clean(t, &a)
		for mode in ([]Audit_Mode{.OOM, .Nil_Success, .Undergrant, .Overgrant, .Error_Grant}) {
			for fail_at in 1 ..= calls {
				b := Audit {
					backing = context.allocator,
					mode    = mode,
					fail_at = fail_at,
				}
				bad, be := create(c.chain, fixture_key, {}, audit_allocator(&b))
				testing.expect(t, bad == nil && be == .Allocation_Failed)
				destroy(&bad)
				audit_clean(t, &b)
			}
		}
	}
	_, nil_error := certificate_pss_parameters(nil, 0)
	testing.expect_value(t, nil_error, .Invalid_Handle)
	h, e := create(fixture_cert, fixture_key, {}, context.allocator)
	assert(e == .None)
	defer destroy(&h)
	_, wrong := certificate_pss_parameters(h, 0)
	testing.expect_value(t, wrong, .Unsupported_Signature_Scheme)
	for malformed in ([][]u8 {
			#load("../../../tests/e2e/tls/credentials/testdata/pss-malformed-chain.pem"),
			#load("../../../tests/e2e/tls/credentials/testdata/pss-hash-params-chain.pem"),
			#load("../../../tests/e2e/tls/credentials/testdata/pss-mgf-params-chain.pem"),
		}) {
		a := Audit {
			backing = context.allocator,
		}
		bad, be := create(malformed, fixture_key, {}, audit_allocator(&a))
		testing.expect(t, bad == nil)
		testing.expect_value(t, be, .Malformed_Certificate)
		destroy(&bad)
		audit_clean(t, &a)
	}
}
