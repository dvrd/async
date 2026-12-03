#+build darwin
package tls

import "core:bytes"
import CF "core:sys/darwin/CoreFoundation"
import Sec "core:sys/darwin/Security"

// Copies the system anchors into the pool, with the trust settings of the
// admin and user domains applied. SecTrustEvaluate is intentionally not used:
// the TLS verifier keeps doing the certificate and hostname checks. A
// certificate this parser cannot represent is skipped. An explicit ca_file
// never reaches this path.
//
// The trust settings follow Go's crypto/x509 on darwin as it read them
// itself (root_cgo_darwin.go, Go 1.12 to 1.17): the built-in anchors are the
// system domain; a certificate of the admin or user domain whose settings
// for SSL say TrustRoot (a self-signed certificate) or TrustAsRoot (any other)
// is added, and one they Deny is removed, from the anchors too, whatever
// another domain says. See darwin_trust_settings_result for how one
// certificate's settings combine.
@(private)
cert_pool_load_darwin :: proc(pool: ^Cert_Pool) -> Error {
	if pool == nil || pool.count != 0 || pool.allocator.procedure != nil {
		return .Invalid_State
	}

	settings: Darwin_Trust_Lists
	defer darwin_trust_lists_destroy(&settings)
	for domain in ([]Sec.SecTrustSettingsDomain{ .Admin, .User }) {
		if collect_error := darwin_trust_lists_collect(&settings, domain); collect_error != nil {
			return collect_error
		}
	}

	denied := settings.denied[:]
	cert_pool_load_anchor_certificates(pool, denied)
	if pool.count == 0 {
		cert_pool_load_system_keychain(pool, denied)
	}

	for der in settings.trusted {
		if pool.count == MAX_ROOT_CERTIFICATES {
			break
		}

		if !darwin_der_listed(denied, der) && !darwin_pool_holds(pool, der) {
			_ = cert_pool_add_der(pool, der)
		}
	}

	// No anchor at all: the pool stays empty, and the files are tried.
	return {}
}

@(private)
cert_pool_consume_certificates :: proc(pool: ^Cert_Pool, certificates: CF.ArrayRef, denied: [][]u8 = nil) -> bool {
	if certificates == nil {
		return false
	}

	defer CF.Release(cast(CF.TypeRef)certificates)
	count := int(CF.ArrayGetCount(certificates))
	admitted := false

	for i in 0 ..< count {
		if pool.count == MAX_ROOT_CERTIFICATES {
			break
		}

		item := CF.ArrayGetValueAtIndex(certificates, CF.Index(i))

		if item == nil {
			continue
		}

		certificate := cast(Sec.SecCertificateRef)item
		der := Sec.SecCertificateCopyData(certificate)

		if der == nil {
			continue
		}

		length := int(CF.DataGetLength(der))
		pointer := CF.DataGetBytePtr(der)

		if pointer != nil && length > 0 {
			bytes := ([^]u8)(rawptr(pointer))[:length]

			if !darwin_der_listed(denied, bytes) && cert_pool_add_der(pool, bytes) == nil {
				admitted = true
			}
		}

		CF.Release(cast(CF.TypeRef)der)
	}

	return admitted
}

@(private)
cert_pool_load_anchor_certificates :: proc(pool: ^Cert_Pool, denied: [][]u8 = nil) -> bool {
	anchors: CF.ArrayRef
	status := Sec.SecTrustCopyAnchorCertificates(&anchors)

	if status != 0 {
		return false
	}

	return cert_pool_consume_certificates(pool, anchors, denied)
}

// One trust setting (a dictionary of a certificate's trust settings array),
// reduced to what the decision reads.
@(private)
Darwin_Trust_Setting :: struct {
	// kSecTrustSettingsPolicy names a policy other than SSL (or one whose
	// properties cannot be read).
	other_policy: bool,
	// kSecTrustSettingsPolicyString is present: the setting is bound to a
	// host name, not a root.
	host_bound:   bool,
	// kSecTrustSettingsResult, when present; TrustRoot is assumed otherwise.
	has_result:   bool,
	result:       Sec.SecTrustSettingsResult,
}

// What one certificate's trust settings say for SSL. An empty array means
// "always trust this certificate" as a root. A setting for another policy or
// bound to a host name does not apply; of the ones that do, the last one
// counts, except that Deny stops the walk. None that applies is Unspecified.
// (Apple's SecTrustSettingsCopyTrustSettings documentation; Go's
// sslTrustSettingsResult.)
@(private)
darwin_trust_settings_result :: proc(settings: []Darwin_Trust_Setting) -> Sec.SecTrustSettingsResult {
	if len(settings) == 0 {
		return .TrustRoot
	}

	result := Sec.SecTrustSettingsResult.Invalid

	for setting in settings {
		if setting.other_policy || setting.host_bound {
			continue
		}

		result = setting.result if setting.has_result else .TrustRoot
		if result == .Deny {
			break
		}
	}

	if result == .Invalid {
		return .Unspecified
	}

	return result
}

@(private)
Darwin_Trust_Decision :: enum {
	Ignore,
	Trust,
	Deny,
}

// What a certificate of the admin or user domain does to the roots.
// TrustRoot applies only to a self-signed certificate and TrustAsRoot only to
// another one (Apple: "The former can only be applied to root (self-signed)
// certificates; the latter can only be applied to non-root certificates");
// a certificate whose names could not be compared is ignored for both.
// Unspecified means trusted through a chain only, and adds nothing.
@(private)
darwin_trust_decision :: proc(
	result: Sec.SecTrustSettingsResult,
	self_signed: bool,
	names_known: bool,
) -> Darwin_Trust_Decision {
	#partial switch result {
	case .TrustRoot:
		return .Trust if names_known && self_signed else .Ignore
	case .TrustAsRoot:
		return .Trust if names_known && !self_signed else .Ignore
	case .Deny:
		return .Deny
	}

	return .Ignore
}

// DER copies of the certificates the admin and user trust settings add and
// remove.
@(private)
Darwin_Trust_Lists :: struct {
	trusted: [dynamic][]u8,
	denied:  [dynamic][]u8,
}

@(private)
darwin_trust_lists_destroy :: proc(lists: ^Darwin_Trust_Lists) {
	for der in lists.trusted {
		delete(der)
	}

	for der in lists.denied {
		delete(der)
	}

	delete(lists.trusted)
	delete(lists.denied)
	lists^ = {}
}

@(private)
darwin_der_listed :: proc(list: [][]u8, der: []u8) -> bool {
	for listed in list {
		if bytes.equal(listed, der) {
			return true
		}
	}

	return false
}

@(private)
darwin_pool_holds :: proc(pool: ^Cert_Pool, der: []u8) -> bool {
	for i in 0 ..< pool.count {
		if bytes.equal(pool.owned[i], der) || bytes.equal(pool.certificates[i].raw, der) {
			return true
		}
	}

	return false
}

@(private)
darwin_trust_lists_push :: proc(lists: ^Darwin_Trust_Lists, decision: Darwin_Trust_Decision, source: []u8) -> Error {
	der, allocation_error := make([]u8, len(source))

	if allocation_error != nil {
		return allocation_error
	}

	copy(der, source)
	target := &lists.denied if decision == .Deny else &lists.trusted
	_, append_error := append(target, der)

	if append_error != nil {
		delete(der)
		return append_error
	}

	return nil
}

// Sorts the certificates that carry trust settings in domain into lists.
@(private)
darwin_trust_lists_collect :: proc(lists: ^Darwin_Trust_Lists, domain: Sec.SecTrustSettingsDomain) -> Error {
	certificates: CF.ArrayRef
	if Sec.SecTrustSettingsCopyCertificates(domain, &certificates) != 0 || certificates == nil {
		return nil
	}

	defer CF.Release(cast(CF.TypeRef)certificates)
	for i in 0 ..< int(CF.ArrayGetCount(certificates)) {
		item := CF.ArrayGetValueAtIndex(certificates, CF.Index(i))

		if item == nil || CF.GetTypeID(item) != Sec.SecCertificateGetTypeID() {
			continue
		}

		certificate := cast(Sec.SecCertificateRef)item
		self_signed, names_known := darwin_certificate_self_signed(certificate)
		decision := darwin_trust_decision(darwin_ssl_trust_result(certificate), self_signed, names_known)

		if decision == .Ignore {
			continue
		}

		data := Sec.SecCertificateCopyData(certificate)

		if data == nil {
			continue
		}

		length := int(CF.DataGetLength(data))
		pointer := CF.DataGetBytePtr(data)
		push_error: Error
		if pointer != nil && length > 0 {
			push_error = darwin_trust_lists_push(lists, decision, ([^]u8)(rawptr(pointer))[:length])
		}

		CF.Release(cast(CF.TypeRef)data)
		if push_error != nil {
			return push_error
		}
	}

	return nil
}

// The SSL trust result of certificate: the user domain's settings when it
// has any, else the admin domain's ("user trust settings overrule admin trust
// settings"), else Unspecified.
@(private)
darwin_ssl_trust_result :: proc(certificate: Sec.SecCertificateRef) -> Sec.SecTrustSettingsResult {
	settings: CF.ArrayRef
	status := Sec.SecTrustSettingsCopyTrustSettings(certificate, .User, &settings)

	if status != 0 || settings == nil {
		if settings != nil {
			CF.Release(cast(CF.TypeRef)settings)
			settings = nil
		}

		status = Sec.SecTrustSettingsCopyTrustSettings(certificate, .Admin, &settings)
	}

	if status != 0 || settings == nil {
		if settings != nil {
			CF.Release(cast(CF.TypeRef)settings)
		}

		return .Unspecified
	}

	defer CF.Release(cast(CF.TypeRef)settings)

	count := int(CF.ArrayGetCount(settings))
	parsed, allocation_error := make([]Darwin_Trust_Setting, count)

	if allocation_error != nil {
		return .Unspecified
	}

	defer delete(parsed)
	for i in 0 ..< count {
		parsed[i] = darwin_trust_setting_read(CF.ArrayGetValueAtIndex(settings, CF.Index(i)))
	}

	return darwin_trust_settings_result(parsed)
}

// Reads one trust settings dictionary. Something that is not one applies to
// no policy.
@(private)
darwin_trust_setting_read :: proc(item: rawptr) -> (setting: Darwin_Trust_Setting) {
	if item == nil || CF.GetTypeID(item) != CF.DictionaryGetTypeID() {
		setting.other_policy = true
		return
	}

	dictionary := cast(CF.DictionaryRef)item
	policy: rawptr
	if CF.DictionaryGetValueIfPresent(dictionary, rawptr(CF.STR("kSecTrustSettingsPolicy")), &policy) {
		setting.other_policy = !darwin_policy_is_ssl(policy)
	}

	setting.host_bound = bool(CF.DictionaryContainsKey(dictionary, rawptr(CF.STR("kSecTrustSettingsPolicyString"))))
	number: rawptr
	if CF.DictionaryGetValueIfPresent(dictionary, rawptr(CF.STR("kSecTrustSettingsResult")), &number) &&
	   number != nil &&
	   CF.GetTypeID(number) == CF.NumberGetTypeID() {
		value: i32
		if CF.NumberGetValue(cast(CF.NumberRef)number, .SInt32Type, &value) {
			setting.has_result = true
			setting.result = Sec.SecTrustSettingsResult(u32(value))
		}
	}

	return
}

@(private)
darwin_policy_is_ssl :: proc(policy: rawptr) -> bool {
	if policy == nil || CF.GetTypeID(policy) != Sec.SecPolicyGetTypeID() {
		return false
	}

	properties := Sec.SecPolicyCopyProperties(cast(Sec.SecPolicyRef)policy)

	if properties == nil {
		return false
	}

	defer CF.Release(cast(CF.TypeRef)properties)
	oid: rawptr
	if !CF.DictionaryGetValueIfPresent(properties, rawptr(Sec.kSecPolicyOid), &oid) || oid == nil {
		return false
	}

	return bool(CF.Equal(oid, cast(CF.TypeRef)Sec.kSecPolicyAppleSSL))
}

// Whether certificate's normalized subject equals its normalized issuer, and
// whether the two could be read at all.
@(private)
darwin_certificate_self_signed :: proc(certificate: Sec.SecCertificateRef) -> (self_signed, known: bool) {
	subject_error, issuer_error: CF.ErrorRef
	subject := Sec.SecCertificateCopyNormalizedSubjectContent(certificate, &subject_error)
	issuer := Sec.SecCertificateCopyNormalizedIssuerContent(certificate, &issuer_error)
	defer {
		if subject != nil do CF.Release(cast(CF.TypeRef)subject)
		if issuer != nil do CF.Release(cast(CF.TypeRef)issuer)
		if subject_error != nil do CF.Release(cast(CF.TypeRef)subject_error)
		if issuer_error != nil do CF.Release(cast(CF.TypeRef)issuer_error)
	}

	if subject == nil || issuer == nil || subject_error != nil || issuer_error != nil {
		return false, false
	}

	return bool(CF.Equal(cast(CF.TypeRef)subject, cast(CF.TypeRef)issuer)), true
}

@(private)
cert_pool_load_system_keychain :: proc(pool: ^Cert_Pool, denied: [][]u8 = nil) -> bool {
	keychain: Sec.SecKeychainRef
	opened := Sec.SecKeychainOpen(
		"/System/Library/Keychains/SystemRootCertificates.keychain",
		&keychain,
	)
	if opened != 0 || keychain == nil {
		return false
	}

	defer CF.Release(cast(CF.TypeRef)keychain)
	query := CF.DictionaryCreateMutable(
		nil,
		0,
		&CF.kTypeDictionaryKeyCallBacks,
		&CF.kTypeDictionaryValueCallBacks,
	)
	if query == nil {
		return false
	}

	defer CF.Release(cast(CF.TypeRef)query)
	keychain_value := rawptr(keychain)
	search_list := CF.ArrayCreate(nil, &keychain_value, 1, &CF.kTypeArrayCallBacks)

	if search_list == nil {
		return false
	}

	defer CF.Release(cast(CF.TypeRef)search_list)
	CF.DictionarySetValue(query, rawptr(Sec.kSecClass), rawptr(Sec.kSecClassCertificate))
	CF.DictionarySetValue(query, rawptr(Sec.kSecMatchLimit), rawptr(Sec.kSecMatchLimitAll))
	CF.DictionarySetValue(query, rawptr(Sec.kSecReturnRef), rawptr(CF.kBooleanTrue))
	CF.DictionarySetValue(query, rawptr(Sec.kSecMatchSearchList), rawptr(search_list))
	matched: CF.TypeRef
	status := Sec.SecItemCopyMatching(query, &matched)

	if status != 0 || matched == nil {
		return false
	}

	if CF.GetTypeID(matched) != CF.ArrayGetTypeID() {
		CF.Release(matched)
		return false
	}

	return cert_pool_consume_certificates(pool, cast(CF.ArrayRef)matched, denied)
}
