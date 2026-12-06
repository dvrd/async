#+build darwin
package tls

import "core:log"
import "core:mem"
import CF "core:sys/darwin/CoreFoundation"
import Sec "core:sys/darwin/Security"
import "core:testing"

@(private)
darwin_test_fail_allocation :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old: rawptr,
	old_size: int,
	loc := #caller_location,
) -> ([]u8, mem.Allocator_Error) {
	#partial switch mode {
	case .Alloc:
		return nil, .Out_Of_Memory
	case .Free:
		return nil, .None
	case:
		return nil, .Mode_Not_Implemented
	}
}

@(test)
darwin_trust_lists_push_returns_copy_allocation_failure :: proc(t: ^testing.T) {
	old_allocator := context.allocator
	context.allocator = mem.Allocator{procedure = darwin_test_fail_allocation}
	defer context.allocator = old_allocator

	lists: Darwin_Trust_Lists
	defer darwin_trust_lists_destroy(&lists)
	error := darwin_trust_lists_push(&lists, .Deny, []u8{1, 2, 3})
	testing.expect_value(t, error, Error(mem.Allocator_Error.Out_Of_Memory))
	testing.expect_value(t, len(lists.denied), 0)
	testing.expect_value(t, len(lists.trusted), 0)
}

// cert_pool_load_darwin fills only a fresh pool.
@(test)
darwin_roots_load_only_into_a_fresh_pool :: proc(t: ^testing.T) {
	testing.expect_value(t, cert_pool_load_darwin(nil), Error(General_Error.Invalid_State))

	pool := new(Cert_Pool)
	defer free(pool)
	pool.count = 1
	testing.expect_value(t, cert_pool_load_darwin(pool), Error(General_Error.Invalid_State))
	pool.count = 0
	pool.allocator = context.allocator
	testing.expect_value(t, cert_pool_load_darwin(pool), Error(General_Error.Invalid_State))
	testing.expect_value(t, pool.count, 0)
}

@(test)
darwin_roots_consume_nothing_from_no_array :: proc(t: ^testing.T) {
	pool := new(Cert_Pool)
	defer free(pool)
	testing.expect(t, !cert_pool_consume_certificates(pool, nil))
	testing.expect_value(t, pool.count, 0)
}

// The system anchors (or the system root keychain) fill the pool with
// certificates the parser admits, at most MAX_ROOT_CERTIFICATES.
@(test)
darwin_roots_load_the_system_anchors :: proc(t: ^testing.T) {
	pool := new(Cert_Pool)
	defer free(pool)
	defer cert_pool_destroy(pool)

	loaded := cert_pool_load_darwin(pool)
	if loaded == nil && pool.count == 0 {
		testing.expect_value(t, pool.count, 0)
		if trust_store_required() {
			testing.expect(t, false, "no system trust store, and CI (or ASYNC_STRICT / ASYNC_REQUIRE_INTEROP) requires one")
			return
		}
		log.info("Skipping: this system has no trust store")
		return
	}
	testing.expect_value(t, loaded, nil)
	testing.expect(t, pool.count > 0 && pool.count <= MAX_ROOT_CERTIFICATES)
	for i in 0 ..< pool.count {
		testing.expect(t, pool.roots[i] == &pool.certificates[i])
	}
}

// How one certificate's trust settings combine for SSL, as Go's darwin roots
// read them (sslTrustSettingsResult).
@(test)
darwin_trust_settings_combine_for_ssl :: proc(t: ^testing.T) {
	Case :: struct {
		settings: []Darwin_Trust_Setting,
		expected: Sec.SecTrustSettingsResult,
	}
	cases := []Case {
		// An empty array: always trust, as a root.
		{nil, .TrustRoot},
		// No result key: TrustRoot is assumed.
		{{{}}, .TrustRoot},
		{{{has_result = true, result = .TrustAsRoot}}, .TrustAsRoot},
		{{{has_result = true, result = .Unspecified}}, .Unspecified},
		// Settings for another policy or a host name do not apply.
		{{{other_policy = true, has_result = true, result = .Deny}}, .Unspecified},
		{{{host_bound = true, has_result = true, result = .TrustRoot}}, .Unspecified},
		{{{other_policy = true, has_result = true, result = .Deny}, {has_result = true, result = .TrustAsRoot}}, .TrustAsRoot},
		// The last one that applies counts, but Deny stops the walk.
		{{{has_result = true, result = .TrustRoot}, {has_result = true, result = .Unspecified}}, .Unspecified},
		{{{has_result = true, result = .Deny}, {has_result = true, result = .TrustRoot}}, .Deny},
		{{{has_result = true, result = .TrustRoot}, {has_result = true, result = .Deny}}, .Deny},
		// A result of Invalid (0) is no answer.
		{{{has_result = true, result = .Invalid}}, .Unspecified},
	}
	for c, i in cases {
		testing.expectf(t, darwin_trust_settings_result(c.settings) == c.expected, "case %d: %v", i, darwin_trust_settings_result(c.settings))
	}
}

@(test)
darwin_trust_decision_follows_the_kind_of_certificate :: proc(t: ^testing.T) {
	testing.expect_value(t, darwin_trust_decision(.TrustRoot, true, true), Darwin_Trust_Decision.Trust)
	testing.expect_value(t, darwin_trust_decision(.TrustRoot, false, true), Darwin_Trust_Decision.Ignore)
	testing.expect_value(t, darwin_trust_decision(.TrustRoot, true, false), Darwin_Trust_Decision.Ignore)
	testing.expect_value(t, darwin_trust_decision(.TrustAsRoot, false, true), Darwin_Trust_Decision.Trust)
	testing.expect_value(t, darwin_trust_decision(.TrustAsRoot, true, true), Darwin_Trust_Decision.Ignore)
	testing.expect_value(t, darwin_trust_decision(.TrustAsRoot, false, false), Darwin_Trust_Decision.Ignore)
	for self_signed in ([]bool{true, false}) {
		testing.expect_value(t, darwin_trust_decision(.Deny, self_signed, true), Darwin_Trust_Decision.Deny)
		testing.expect_value(t, darwin_trust_decision(.Deny, self_signed, false), Darwin_Trust_Decision.Deny)
		testing.expect_value(t, darwin_trust_decision(.Unspecified, self_signed, true), Darwin_Trust_Decision.Ignore)
		testing.expect_value(t, darwin_trust_decision(.Invalid, self_signed, true), Darwin_Trust_Decision.Ignore)
	}
}

@(private)
darwin_test_certificate :: proc(pem_data: []u8) -> (Sec.SecCertificateRef, []u8) {
	pool := new(Cert_Pool)
	defer free(pool)
	defer cert_pool_destroy(pool)
	added, failure := engine_cert_pool_parse(pool, pem_data)
	assert(failure == nil && added)
	der := make([]u8, len(pool.certificates[0].raw))
	copy(der, pool.certificates[0].raw)
	data := CF.DataCreate(nil, raw_data(der), CF.Index(len(der)))
	defer CF.Release(cast(CF.TypeRef)data)
	return Sec.SecCertificateCreateWithData(nil, data), der
}

// A trust settings dictionary as Security returns it: the result number, the
// host name binding and the policy.
@(test)
darwin_trust_setting_reads_a_dictionary :: proc(t: ^testing.T) {
	value := i32(Sec.SecTrustSettingsResult.Deny)
	number := CF.NumberCreate(nil, .SInt32Type, &value)
	defer CF.Release(cast(CF.TypeRef)number)
	keys := [2]rawptr{rawptr(CF.STR("kSecTrustSettingsResult")), rawptr(CF.STR("kSecTrustSettingsPolicyString"))}
	values := [2]rawptr{rawptr(number), rawptr(CF.STR("example.com"))}
	for size in 1 ..= 2 {
		dictionary := CF.DictionaryCreate(nil, &keys[0], &values[0], CF.Index(size), &CF.kTypeDictionaryKeyCallBacks, &CF.kTypeDictionaryValueCallBacks)
		defer CF.Release(cast(CF.TypeRef)dictionary)
		setting := darwin_trust_setting_read(rawptr(dictionary))
		testing.expect(t, setting.has_result && setting.result == .Deny && !setting.other_policy)
		testing.expect_value(t, setting.host_bound, size == 2)
	}
	empty := CF.DictionaryCreate(nil, nil, nil, 0, &CF.kTypeDictionaryKeyCallBacks, &CF.kTypeDictionaryValueCallBacks)
	defer CF.Release(cast(CF.TypeRef)empty)
	bare := darwin_trust_setting_read(rawptr(empty))
	testing.expect(t, !bare.has_result && !bare.host_bound && !bare.other_policy)
	testing.expect(t, darwin_trust_setting_read(rawptr(number)).other_policy)
	testing.expect(t, darwin_trust_setting_read(nil).other_policy)

	ssl := Sec.SecPolicyCreateSSL(true, nil)
	defer CF.Release(cast(CF.TypeRef)ssl)
	basic := Sec.SecPolicyCreateBasicX509()
	defer CF.Release(cast(CF.TypeRef)basic)
	testing.expect(t, darwin_policy_is_ssl(rawptr(ssl)))
	testing.expect(t, !darwin_policy_is_ssl(rawptr(basic)))
	testing.expect(t, !darwin_policy_is_ssl(rawptr(number)))
}

// A root names itself as issuer; a leaf does not. A denied certificate never
// enters the pool.
@(test)
darwin_trust_certificates_self_signed_and_denied :: proc(t: ^testing.T) {
	root, root_der := darwin_test_certificate(#load("../../tests/testdata/mtls/root.pem"))
	defer delete(root_der)
	defer CF.Release(cast(CF.TypeRef)root)
	leaf, leaf_der := darwin_test_certificate(#load("../../tests/testdata/mtls/server.pem"))
	defer delete(leaf_der)
	defer CF.Release(cast(CF.TypeRef)leaf)
	testing.expect(t, root != nil && leaf != nil)

	self_signed, known := darwin_certificate_self_signed(root)
	testing.expect(t, self_signed && known)
	self_signed, known = darwin_certificate_self_signed(leaf)
	testing.expect(t, !self_signed && known)

	for deny_root in ([]bool{false, true}) {
		values := [2]rawptr{rawptr(root), rawptr(leaf)}
		// The pool releases the array.
		array := CF.ArrayCreate(nil, &values[0], 2, &CF.kTypeArrayCallBacks)
		denied := [][]u8{root_der} if deny_root else nil
		pool := new(Cert_Pool)
		defer free(pool)
		defer cert_pool_destroy(pool)
		testing.expect(t, cert_pool_consume_certificates(pool, array, denied))
		testing.expect_value(t, pool.count, 1 if deny_root else 2)
		testing.expect_value(t, darwin_pool_holds(pool, root_der), !deny_root)
		testing.expect(t, darwin_pool_holds(pool, leaf_der))
	}
}
