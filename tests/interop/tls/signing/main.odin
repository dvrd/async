/*
Concurrent signing with one generation of a Certificate, verified by Go and
OpenSSL. Signing is private to the tls package (a handshake signs with the
generation it pinned), so `task interop:tls-signing` compiles this program
inside a copy of src/tls.
*/
package tls
import "core:crypto"
import "core:fmt"
import "core:os"
import "core:thread"

Signing_Work :: struct {
	credential: ^Credential,
	scheme:     Credential_Signature_Scheme,
	signatures: [8][512]u8,
	length:     [8]int,
	error:      Error,
}

signing_run :: proc(work: ^Signing_Work) {
	for &signature, i in work.signatures {
		n, error := credential_sign_sha256(
			work.credential,
			work.scheme,
			transmute([]u8)string("credential-concurrency-fixture"),
			signature[:],
		)
		if error != nil {
			work.error = error
			return
		}
		work.length[i] = n
	}
}

main :: proc() {
	assert(len(os.args) == 4)
	cert, ce := os.read_entire_file(os.args[1], context.allocator)
	assert(ce == nil)
	defer delete(cert)
	key, ke := os.read_entire_file(os.args[2], context.allocator)
	assert(ke == nil)
	defer delete(key)
	defer crypto.zero_explicit(raw_data(key), len(key))
	owner, error := credential_create(cert, key, {}, context.allocator)
	assert(error == nil)
	defer credential_destroy(&owner)
	before := credential_storage_usage(owner)
	fingerprint, fe := credential_fingerprint(owner)
	assert(fe == nil)
	jobs: [8]Signing_Work
	threads: [8]^thread.Thread
	for &job, i in jobs {
		job.credential = owner
		job.scheme = credential_signature_scheme(owner)
		threads[i] = thread.create_and_start_with_poly_data(&job, signing_run)
		assert(threads[i] != nil)
	}
	for worker in threads {thread.join(worker); thread.destroy(worker)}
	for &job, i in jobs {
		assert(job.error == nil)
		for &signature, j in job.signatures {
			path := fmt.aprintf("%s/%d-%d.sig", os.args[3], i, j)
			assert(os.write_entire_file(path, signature[:job.length[j]]) == nil)
			delete(path)
		}
	}
	after := credential_storage_usage(owner)
	fingerprint_after, fae := credential_fingerprint(owner)
	assert(fae == nil && fingerprint == fingerprint_after)
	assert(before == after)
	fmt.printfln(
		"8 workers x8 signatures; retained=%d peak=%d; credential usage/fingerprint unchanged",
		after.retained_bytes,
		after.peak_bytes,
	)
}
