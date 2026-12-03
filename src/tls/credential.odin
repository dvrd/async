#+private
/*
One generation of a Certificate: an immutable, bounded parse of a chain and its
RSA or P-256 key. No transport or file I/O. Private: a handshake reaches it
through the lease that pins it (certificate.odin).
*/
package tls

import "core:bytes"
import "core:crypto"
import "core:crypto/ecdsa"
import "core:crypto/hash"
import "core:crypto/rsa"
import "core:crypto/x509"
import "core:encoding/asn1"
import "core:encoding/pem"
import "core:mem"
import "core:slice"
import "core:time"

// Opaque owned handle. Never construct, dereference, or copy its storage.
// Borrowed aliases acquire no ownership; destroy requires exclusive access.
Credential :: struct {}
Credential_Limits :: struct {
	// Zero selects defaults. Nonzero limits may only lower the fixed profile.
	max_certificates, max_der_bytes, max_chain_pem_bytes: int,
	max_key_pem_bytes, max_storage_bytes:                 int,
}

Credential_Storage_Usage :: struct {
	retained_bytes, peak_bytes: int,
}

@(private)
CREDENTIAL_MAX_CERTIFICATES :: 16
@(private)
Credential_Allocation :: struct {
	pointer:         rawptr,
	size, alignment: int,
}

@(private)
Credential_Owner :: struct {
	backing:                      mem.Allocator,
	limits:                       Credential_Limits,
	used, peak:                   int,
	limit_hit, allocation_failed: bool,
	allocations:                  [128]Credential_Allocation,
	using private: struct #raw_union {
		key: rsa.Private_Key,
		ec: ecdsa.Private_Key,
	},
	scheme: Credential_Signature_Scheme,
	certs:                        [CREDENTIAL_MAX_CERTIFICATES]x509.Certificate,
	count:                        int,
}

@(private)
credential_limits_normalize :: proc(limits: Credential_Limits) -> (Credential_Limits, bool) {
	out := limits
	defaults := Credential_Limits{ 16, 1 << 20, 2 << 20, 96 << 10, 4 << 20 }

	if out.max_certificates == 0 {
		out.max_certificates = defaults.max_certificates
	}

	if out.max_der_bytes == 0 {
		out.max_der_bytes = defaults.max_der_bytes
	}

	if out.max_chain_pem_bytes == 0 {
		out.max_chain_pem_bytes = defaults.max_chain_pem_bytes
	}

	if out.max_key_pem_bytes == 0 {
		out.max_key_pem_bytes = defaults.max_key_pem_bytes
	}

	if out.max_storage_bytes == 0 {
		out.max_storage_bytes = defaults.max_storage_bytes
	}

	return out,
		out.max_certificates > 0 &&
		out.max_certificates <= defaults.max_certificates &&
		out.max_der_bytes > 0 &&
		out.max_der_bytes <= defaults.max_der_bytes &&
		out.max_chain_pem_bytes > 0 &&
		out.max_chain_pem_bytes <= defaults.max_chain_pem_bytes &&
		out.max_key_pem_bytes > 0 &&
		out.max_key_pem_bytes <= defaults.max_key_pem_bytes &&
		out.max_storage_bytes > 0 &&
		out.max_storage_bytes <= defaults.max_storage_bytes
}

// Copies leaf-first DER and one unencrypted RSA PKCS1/PKCS8 or P-256 SEC1/PKCS8 key.
// Construction checks structure/key matching, not trust or current validity.
@(require_results)
credential_create :: proc(
	chain_pem, key_pem: []u8,
	limits: Credential_Limits,
	allocator: mem.Allocator,
) -> (
	^Credential,
	Error,
) {
	l, valid := credential_limits_normalize(limits)

	if !valid {
		return nil, .Invalid_Limits
	}

	if len(chain_pem) == 0 || len(key_pem) == 0 || allocator.procedure == nil {
		return nil, .Invalid_Input
	}

	if len(chain_pem) > l.max_chain_pem_bytes || len(key_pem) > l.max_key_pem_bytes {
		return nil, .Input_Limit
	}

	if size_of(Credential_Owner) > l.max_storage_bytes {
		return nil, .Storage_Limit
	}

	storage, allocation := allocator.procedure(
		allocator.data,
		.Alloc,
		size_of(Credential_Owner),
		align_of(Credential_Owner),
		nil,
		0,
	)
	if allocation != nil || len(storage) != size_of(Credential_Owner) || raw_data(storage) == nil {
		credential_wipe_grant(allocator, storage, align_of(Credential_Owner))
		return nil, mem.Allocator_Error.Out_Of_Memory
	}

	for &b in storage { b = 0 }
	owner := cast(^Credential_Owner)raw_data(storage)
	owner.backing = allocator; owner.limits = l; owner.used = size_of(Credential_Owner)
	owner.peak = owner.used
	handle := cast(^Credential)owner
	success := false
	defer if !success {
		credential_destroy(&handle)
	}

	budget := mem.Allocator{ credential_budget_proc, owner }
	key_input := credential_trim_whitespace(key_pem)

	if !bytes.has_prefix(key_input, transmute([]u8)string("-----BEGIN ")) {
		return nil, .No_Key_PEM
	}

	block, rest, pe := pem.decode(key_input, budget)

	if pe != nil || block == nil {
		return nil, credential_allocation_error(owner, .No_Key_PEM)
	}

	key_error: Error
	if block.label == "CERTIFICATE" {
		key_error = .Key_PEM_Is_Certificate
	} else if !credential_block_opens_input(key_input, block.label) {
		key_error = .Malformed_PEM
	} else if len(credential_trim_whitespace(rest)) != 0 {
		key_error = .Malformed_PEM
	} else if len(block.data) > x509.MAX_RSA_PKCS8_DER_SIZE {
		key_error = .Input_Limit
	} else {
		key_error = credential_parse_key(owner, block.label, block.data[:])
	}

	pem.block_delete(block)
	if key_error != nil {
		return nil, key_error
	}

	remaining := credential_trim_whitespace(chain_pem)
	der_sum := 0

	for len(remaining) > 0 {
		if owner.count == l.max_certificates {
			return nil, .Input_Limit
		}

		// The first block is the chain's PEM; a later one that is not is
		// framing this loader refuses.
		no_pem: Error = .No_Certificate_PEM if owner.count == 0 else .Malformed_PEM
		if !bytes.has_prefix(remaining, transmute([]u8)string("-----BEGIN CERTIFICATE-----")) {
			return nil, no_pem
		}

		cert_block, tail, ce := pem.decode(remaining, budget)

		if ce != nil || cert_block == nil {
			return nil, credential_allocation_error(owner, no_pem)
		}

		cert_error: Error
		if cert_block.label != "CERTIFICATE" || !credential_block_opens_input(remaining, cert_block.label) {
			cert_error = .Malformed_PEM
		} else if len(cert_block.data) == 0 || len(cert_block.data) > l.max_der_bytes - der_sum {
			cert_error = .Input_Limit
		} else {
			der, de := slice.clone(cert_block.data[:], budget)

			if de != nil || len(der) != len(cert_block.data) {
				cert_error = credential_allocation_error(owner, mem.Allocator_Error.Out_Of_Memory)
			} else {
				cert, xe := x509.parse(der, budget)

				if xe != .None {
					cert_error = credential_allocation_error(owner, xe)
				} else {
					owner.certs[owner.count] = cert; owner.count += 1; der_sum += len(der)
				}
			}
		}

		pem.block_delete(cert_block)
		if cert_error != nil {
			return nil, cert_error
		}

		remaining = credential_trim_whitespace(tail)
	}

	if owner.count == 0 {
		return nil, .No_Certificate_PEM
	}

	leaf := &owner.certs[0]

	if owner.scheme == .RSA_PSS_RSAE_SHA256 {
		modulus: [512]u8
		n := rsa.private_key_n(&owner.key, modulus[:])
		exponent: u32
		if leaf.public_key_algorithm != .RSA { return nil, .Key_Type_Mismatch }
		if len(leaf.rsa_e) > 4 { return nil, .Key_Mismatch }

		for b in leaf.rsa_e { exponent = (exponent << 8) | u32(b) }
		if !bytes.equal(leaf.rsa_n, modulus[:n]) || exponent != rsa.private_key_e(&owner.key) { return nil, .Key_Mismatch }

	} else {
		public: [65]u8
		ecdsa.private_key_public_bytes(&owner.ec, public[:])
		if leaf.public_key_algorithm != .ECDSA_P256 { return nil, .Key_Type_Mismatch }
		if !bytes.equal(leaf.ec_point, public[:]) { return nil, .Key_Mismatch }
	}

	success = true
	return handle, nil
}

// Idempotent for this owning variable. All borrowers/signers must have ended.
credential_destroy :: proc(handle: ^^Credential) {
	if handle == nil || handle^ == nil {
		return
	}

	owner := cast(^Credential_Owner)handle^
	handle^ = nil
	for &a in owner.allocations {
		if a.pointer != nil {
			credential_allocation_release(owner, &a)
		}
	}

	allocator := owner.backing
	credential_wipe_grant(allocator, (cast([^]u8)owner)[:size_of(Credential_Owner)], align_of(Credential_Owner))
}

credential_certificate_count :: proc(credential: ^Credential) -> int {
	if credential == nil {
		return 0
	}; return (cast(^Credential_Owner)credential).count
}

// Immutable borrow: do not modify/free; valid until exclusive destruction.
@(require_results)
credential_certificate_der :: proc(credential: ^Credential, index: int) -> ([]u8, Error) {
	if credential == nil {
		return nil, .Invalid_Handle
	}

	owner := cast(^Credential_Owner)credential

	if index < 0 || index >= owner.count {
		return nil, .Invalid_Index
	}

	return owner.certs[index].raw, nil
}

@(require_results)
credential_fingerprint :: proc(credential: ^Credential) -> ([32]u8, Error) {
	if credential == nil {
		return {}, .Invalid_Handle
	}

	result: [32]u8
	hash.hash_bytes_to_buffer(.SHA256, (cast(^Credential_Owner)credential).certs[0].raw, result[:])
	return result, nil
}

credential_storage_usage :: proc(credential: ^Credential) -> Credential_Storage_Usage {
	if credential == nil {
		return {}
	}

	owner := cast(^Credential_Owner)credential

	return { owner.used, owner.peak }
}

// Explicit leaf policy only; no chain verification or trust establishment.
credential_check_server_leaf :: proc(credential: ^Credential, now: time.Time) -> Error {
 return credential_check_leaf_usage(credential,now,.Server_Auth)
}

credential_check_client_leaf :: proc(credential: ^Credential, now: time.Time) -> Error {
 return credential_check_leaf_usage(credential,now,.Client_Auth)
}

@(private)
credential_check_leaf_usage :: proc(credential: ^Credential, now: time.Time, usage:x509.EKU_Bit) -> Error {
	if credential == nil {
		return .Invalid_Handle
	}

	leaf := &(cast(^Credential_Owner)credential).certs[0]
	// The leaf's validity is x509's to name, as Go's crypto/tls leaves it to
	// crypto/x509.
	if time.to_unix_nanoseconds(now) < time.to_unix_nanoseconds(leaf.not_before) {
		return x509.Error.Not_Yet_Valid
	}

	if time.to_unix_nanoseconds(now) > time.to_unix_nanoseconds(leaf.not_after) {
		return x509.Error.Expired
	}

	if leaf.unhandled_critical {
		return x509.Error.Unhandled_Critical_Extension
	}

	if leaf.has_key_usage && .Digital_Signature not_in leaf.key_usage {
		return x509.Error.Incompatible_Usage
	}

	if leaf.has_ext_key_usage &&
	   usage not_in leaf.ext_key_usage &&
	   .Any not_in leaf.ext_key_usage {
		return x509.Error.Incompatible_Usage
	}

	return nil
}

// Read-only signing supports concurrent calls with distinct output storage.
// Catastrophic native entropy failures retain core:crypto's panic policy.
@(require_results)
credential_sign_digest_pss_sha256 :: proc(
	credential: ^Credential,
	digest: [32]u8,
	out: []u8,
) -> (
	int,
	Error,
) {
	if credential == nil {
		return 0, .Invalid_Handle
	}

	if !crypto.HAS_RAND_BYTES {
		return 0, .Entropy_Unavailable
	}

	owner := cast(^Credential_Owner)credential

	if owner.scheme != .RSA_PSS_RSAE_SHA256 { return 0, .Unsupported_Key }

	n := rsa.private_key_size(&owner.key)

	if len(out) < n {
		return 0, .Output_Too_Small
	}

	if credential_overlaps(raw_data(out), len(out), owner, size_of(Credential_Owner)) {
		return 0, .Output_Aliases_Owner
	}

	for a in owner.allocations {
		if a.pointer != nil && credential_overlaps(raw_data(out), len(out), a.pointer, a.size) {
			return 0, .Output_Aliases_Owner
		}
	}

	digest_copy := digest
	defer crypto.zero_explicit(&digest_copy, size_of(digest_copy))
	scratch: [512]u8
	defer crypto.zero_explicit(&scratch, size_of(scratch))
	if !rsa.sign_pss(
		&owner.key,
		.SHA256,
		32,
		digest_copy[:],
		scratch[:n],
		is_prehashed = true,
		mgf1_algo = .SHA256,
	) {
		return 0, .Signing_Failed
	}

	copy(out[:n], scratch[:n])
	return n, nil
}

// credential_block_opens_input reports whether the first line of input is the BEGIN
// boundary of the decoded block. pem.decode skips malformed BEGIN lines in
// front of a valid block; a credential must not accept such input.
@(private)
credential_block_opens_input :: proc(input: []u8, label: string) -> bool {
	end := 0

	for end < len(input) && input[end] != '\n' && input[end] != '\r' {
		end += 1
	}

	line := string(input[:end])
	prefix :: "-----BEGIN "
	suffix :: "-----"
	if len(line) != len(prefix) + len(label) + len(suffix) {
		return false
	}

	return line[:len(prefix)] == prefix && line[len(prefix):][:len(label)] == label && line[len(prefix) + len(label):] == suffix
}

@(private)
credential_trim_whitespace :: proc(data: []u8) -> []u8 {
	start, end := 0, len(data)

	for start < end && credential_is_whitespace(data[start]) { start += 1 }
	for end > start && credential_is_whitespace(data[end - 1]) { end -= 1 }
	return data[start:end]
}

@(private)
credential_overlaps :: proc(a: rawptr, an: int, b: rawptr, bn: int) -> bool {
	if an <= 0 || bn <= 0 {
		return false
	}

	x, y := uintptr(a), uintptr(b)

	if x <= y {
		return y - x < uintptr(an)
	}

	return x - y < uintptr(bn)
}

@(private)
credential_allocation_error :: proc(owner: ^Credential_Owner, fallback: Error) -> Error {
	if owner.limit_hit {
		return .Storage_Limit
	}

	if owner.allocation_failed {
		return mem.Allocator_Error.Out_Of_Memory
	}

	return fallback
}

@(private)
credential_is_whitespace :: proc(b: u8) -> bool { return b == 32 || b == 9 || b == 13 || b == 10 }

// Parsed construction-time metadata by value; never exposes mutable X509/key storage.
Credential_Certificate_Algorithms :: struct {
	signature: x509.Signature_Algorithm,
	subject_key: x509.Public_Key_Algorithm,
}

credential_certificate_algorithms :: proc(credential: ^Credential, index: int) -> (Credential_Certificate_Algorithms, Error) {
	if credential == nil {return {}, .Invalid_Handle}
	owner := cast(^Credential_Owner)credential

	if index < 0 || index >= owner.count {return {}, .Invalid_Index}
	cert := &owner.certs[index]

	return { cert.signature_algorithm, cert.public_key_algorithm }, nil
}

@(private)
CREDENTIAL_EC_KEY_OID :: []u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1 }

@(private)
CREDENTIAL_P256_OID :: []u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7 }

@(private)
CREDENTIAL_RSA_KEY_OID :: []u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1 }

// Narrow allocation-free import; caller's unpublished owner is wiped on failure.
// SEC1 requires named P-256 parameters; PKCS8 supplies them in AlgorithmIdentifier.
// If an inner curve/public point is present it must agree, never override policy.
@(private)
credential_parse_key :: proc(owner: ^Credential_Owner, label: string, der: []u8) -> Error {
	if label == "RSA PRIVATE KEY" {
		if x509.parse_pkcs1_rsa(&owner.key, der).kind != .None {
			return .Malformed_Key
		}

		return credential_finish_rsa_key(owner)
	}

	if label == "EC PRIVATE KEY" {
		return credential_parse_ec_key(owner, der, false)
	}

	if label != "PRIVATE KEY" {
		return .Unsupported_Key
	}

	outer := asn1.Cursor {
		data = der,
	}

	info, e := asn1.read_sequence(&outer)

	if e != .None || asn1.done(&outer) != .None {
		return .Malformed_Key
	}

	version, ve := asn1.read_i64(&info)

	if ve != .None || version != 0 {
		return .Malformed_Key
	}

	algorithm, ae := asn1.read_sequence(&info)

	if ae != .None {
		return .Malformed_Key
	}

	oid, oe := asn1.read_oid(&algorithm)

	if oe != .None {
		return .Malformed_Key
	}

	if bytes.equal(oid, CREDENTIAL_RSA_KEY_OID) {
		if x509.parse_pkcs8_rsa(&owner.key, der).kind != .None {
			return .Malformed_Key
		}

		return credential_finish_rsa_key(owner)
	}

	if !bytes.equal(oid, CREDENTIAL_EC_KEY_OID) {
		return .Unsupported_Key
	}

	curve, ce := asn1.read_oid(&algorithm)

	if ce != .None || asn1.done(&algorithm) != .None {
		return .Malformed_Key
	}

	if !bytes.equal(curve, CREDENTIAL_P256_OID) {
		return .Unsupported_Key
	}

	encoded, ke := asn1.read_octet_string(&info)

	if ke != .None || asn1.done(&info) != .None {
		return .Malformed_Key
	}

	return credential_parse_ec_key(owner, encoded, true)
}

@(private)
credential_finish_rsa_key :: proc(owner: ^Credential_Owner) -> Error {
	modulus: [512]u8
	n := rsa.private_key_n(&owner.key, modulus[:])

	if n < 256 || n > 512 || n == 256 && modulus[0] < 0x80 {
		return .Unsupported_Key
	}

	owner.scheme = .RSA_PSS_RSAE_SHA256
	return nil
}

@(private)
credential_parse_ec_key :: proc(owner: ^Credential_Owner, der: []u8, outer_p256: bool) -> Error {
	if len(der) > 512 {
		return .Input_Limit
	}

	outer := asn1.Cursor {
		data = der,
	}

	info, e := asn1.read_sequence(&outer)

	if e != .None || asn1.done(&outer) != .None {
		return .Malformed_Key
	}

	version, ve := asn1.read_i64(&info)

	if ve != .None || version != 1 {
		return .Malformed_Key
	}

	scalar, se := asn1.read_octet_string(&info)

	if se != .None || len(scalar) != 32 {
		return .Malformed_Key
	}

	parameters, present, pe := asn1.read_explicit(&info, 0)

	if pe != .None {
		return .Malformed_Key
	}

	if present {
		oid, oe := asn1.read_oid(&parameters)

		if oe != .None || asn1.done(&parameters) != .None {
			return .Malformed_Key
		}

		if !bytes.equal(oid, CREDENTIAL_P256_OID) {
			return .Unsupported_Key
		}

	} else if !outer_p256 {
		return .Unsupported_Key
	}

	public, has_public, pue := asn1.read_explicit(&info, 1)

	if pue != .None || asn1.done(&info) != .None {
		return .Malformed_Key
	}

	if !ecdsa.private_key_set_bytes(&owner.ec, .SECP256R1, scalar) {
		return .Malformed_Key
	}

	if has_public {
		point, be := asn1.read_bit_string_octets(&public)

		if be != .None || asn1.done(&public) != .None {
			return .Malformed_Key
		}

		expected: [65]u8
		ecdsa.private_key_public_bytes(&owner.ec, expected[:])
		// Exact match to the natively derived point also rejects invalid,
		// infinity, compressed, noncanonical or mismatched public points.
		if !bytes.equal(point, expected[:]) {
			return .Key_Mismatch
		}
	}

	owner.scheme = .ECDSA_SECP256R1_SHA256
	return nil
}

// Construction-time values, not a signature/trust verdict. Only meaningful for
// RSA_PSS certificates. X509 already checked the parameter DER/trailer field.
Credential_Certificate_PSS_Parameters :: struct {
	digest, mgf_digest: hash.Algorithm,
	salt_length:        int,
}

credential_certificate_pss_parameters :: proc(credential: ^Credential, index: int) -> (Credential_Certificate_PSS_Parameters, Error) {
	if credential == nil {
		return {}, .Invalid_Handle
	}

	owner := cast(^Credential_Owner)credential

	if index < 0 || index >= owner.count {
		return {}, .Invalid_Index
	}

	cert := &owner.certs[index]

	if cert.signature_algorithm != .RSA_PSS {
		return {}, .Unsupported_Signing_Scheme
	}

	return { cert.pss_hash, cert.pss_mgf_hash, cert.pss_salt_len }, nil
}

// Wire identifiers of the schemes a credential signs with. Not Signature_Scheme,
// which lists every scheme the handshake knows and has no None.
Credential_Signature_Scheme :: enum u16 {
	None                   = 0,
	ECDSA_SECP256R1_SHA256 = 0x0403,
	RSA_PSS_RSAE_SHA256    = 0x0804,
}

credential_signature_scheme :: proc(credential: ^Credential) -> Credential_Signature_Scheme {
	if credential == nil {
		return .None
	}

	return (cast(^Credential_Owner)credential).scheme
}

// Hashes message exactly once with SHA256. Scheme must match the admitted key.
// Output is canonical DER for ECDSA, fixed-width PSS for RSA; failure preserves
// out. Immutable concurrent signing uses distinct per-call stack/output storage.
// Hedged native ECDSA requires OS entropy; no deterministic fallback is exposed.
@(require_results)
credential_sign_sha256 :: proc(credential: ^Credential, scheme: Credential_Signature_Scheme, message, out: []u8) -> (int, Error) {
	if credential == nil {
		return 0, .Invalid_Handle
	}

	owner := cast(^Credential_Owner)credential

	if scheme == .None || scheme != owner.scheme {
		return 0, .Unsupported_Signing_Scheme
	}

	if !crypto.HAS_RAND_BYTES {
		return 0, .Entropy_Unavailable
	}

	if scheme == .RSA_PSS_RSAE_SHA256 {
		digest: [32]u8
		defer crypto.zero_explicit(&digest, size_of(digest))
		hash.hash_bytes_to_buffer(.SHA256, message, digest[:])
		return credential_sign_digest_pss_sha256(credential, digest, out)
	}

	// Require the maximum encoded size before invoking entropy/signing.
	if len(out) < 72 {
		return 0, .Output_Too_Small
	}

	if credential_overlaps(raw_data(out), len(out), owner, size_of(Credential_Owner)) {
		return 0, .Output_Aliases_Owner
	}

	for a in owner.allocations {
		if a.pointer != nil && credential_overlaps(raw_data(out), len(out), a.pointer, a.size) {
			return 0, .Output_Aliases_Owner
		}
	}

	raw: [64]u8
	encoded: [72]u8
	defer crypto.zero_explicit(&raw, size_of(raw))
	defer crypto.zero_explicit(&encoded, size_of(encoded))
	if !ecdsa.sign_raw(&owner.ec, .SHA256, message, raw[:], deterministic = false) {
		return 0, .Signing_Failed
	}

	encoded[0] = 0x30
	n := 2

	for i in 0 ..< 2 {
		integer := raw[i * 32:(i + 1) * 32]

		for len(integer) > 1 && integer[0] == 0 { integer = integer[1:] }
		pad := 1 if integer[0] & 0x80 != 0 else 0
		encoded[n], encoded[n + 1] = 2, u8(len(integer) + pad)
		n += 2
		if pad != 0 {
			encoded[n] = 0
			n += 1
		}

		copy(encoded[n:], integer)
		n += len(integer)
	}

	encoded[1] = u8(n - 2)
	copy(out, encoded[:n])
	return n, nil
}

// Free the whole granted range, including abnormal allocator returns.
@(private)
credential_wipe_grant :: proc(allocator: mem.Allocator, grant: []u8, alignment: int) {
	if raw_data(grant) == nil {
		return
	}

	crypto.zero_explicit(raw_data(grant), len(grant))
	_, _ = allocator.procedure(allocator.data, .Free, 0, alignment, raw_data(grant), len(grant))
}

@(private)
credential_allocation_release :: proc(owner: ^Credential_Owner, a: ^Credential_Allocation) {
	credential_wipe_grant(owner.backing, (cast([^]u8)a.pointer)[:a.size], a.alignment)
	owner.used -= a.size
	a^ = {}
}

// Fixed metadata lives inside the prepaid owner. Resize charges the overlap
// before wiping/freeing the old grant; parser temporaries share the same budget.
@(private)
credential_budget_proc :: proc(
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
	owner := cast(^Credential_Owner)data

	switch mode {
	case .Query_Features:
		(cast(^mem.Allocator_Mode_Set)old)^ = {
			.Alloc,
			.Alloc_Non_Zeroed,
			.Resize,
			.Resize_Non_Zeroed,
			.Free,
			.Query_Features,
			.Query_Info,
		}

		return nil, .None
	case .Query_Info:
		info := cast(^mem.Allocator_Query_Info)old

		for a in owner.allocations {
			if a.pointer == info.pointer && a.pointer != nil {
				info.size = a.size
				info.alignment = a.alignment
				return nil, .None
			}
		}

		return nil, .Invalid_Pointer
	case .Free_All:
		return nil, .Mode_Not_Implemented
	case .Free:
		if old == nil {
			return nil, .None
		}

		for &a in owner.allocations {
			if a.pointer == old {
				credential_allocation_release(owner, &a)
				return nil, .None
			}
		}

		return nil, .Invalid_Pointer
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		if size < 0 || alignment <= 0 {
			return nil, .Invalid_Argument
		}

		prior: ^Credential_Allocation
		if mode == .Resize || mode == .Resize_Non_Zeroed {
			if old != nil {
				for &a in owner.allocations {
					if a.pointer == old {
						prior = &a
						break
					}
				}

				if prior == nil {
					return nil, .Invalid_Pointer
				}
			}
		}

		if size == 0 {
			if prior != nil {
				credential_allocation_release(owner, prior)
			}

			return nil, .None
		}

		if size > owner.limits.max_storage_bytes - owner.used {
			owner.limit_hit = true
			return nil, .Out_Of_Memory
		}

		slot: ^Credential_Allocation
		for &a in owner.allocations {
			if a.pointer == nil {
				slot = &a
				break
			}
		}

		if slot == nil {
			owner.limit_hit = true
			return nil, .Out_Of_Memory
		}

		allocated, error := owner.backing.procedure(owner.backing.data, .Alloc, size, alignment, nil, 0, loc)

		if error != nil || len(allocated) != size || raw_data(allocated) == nil {
			credential_wipe_grant(owner.backing, allocated, alignment)
			owner.allocation_failed = true
			return nil, .Out_Of_Memory
		}

		for &b in allocated { b = 0 }
		slot^ = { raw_data(allocated), size, alignment }
		owner.used += size
		owner.peak = max(owner.peak, owner.used)
		if prior != nil {
			copy(allocated, (cast([^]u8)prior.pointer)[:min(prior.size, size)])
			credential_allocation_release(owner, prior)
		}

		return allocated, .None
	}

	return nil, .Mode_Not_Implemented
}
