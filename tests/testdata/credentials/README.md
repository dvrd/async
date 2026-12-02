# Public synthetic fixtures

Every private key in this directory is disposable **public test material**.
Do not use these keys as credentials. Certificates are self-signed and use
`synthetic.invalid`; their fixed validity is 2026-01-01 through 2030-01-01.

`generate.go <directory>` recreates the fixture shapes using only the installed
Go standard library and local randomness. It intentionally generates new key
bytes rather than reproducing the checked-in bytes. KU/EKU/critical-extension
variants isolate leaf policy. No service account, real credential or network
provider is used. `tests/interop/tls/signing/verify.go` (`task interop:tls-signing`)
checks native RSA-PSS signatures independently with an exact 32-byte salt.


P-256 fixtures use deliberately public scalar 1 (`p256`) and scalar 2
(`p256-other`), with SEC1 and PKCS8 encodings and self-signed synthetic.invalid
certificates valid 2020–2030. P-384 is an explicit unsupported-profile fixture
for a local credential; `task interop:tls-offer` serves it from OpenSSL to
check the client's ECDSA P-384 verification.
`p256-ip-valid.pem` is the same scalar-1 key, self-signed for the iPAddress
SAN 127.0.0.1 alone (no dNSName), for dialing an IP literal without SNI.
Regenerate only these EC fixtures with `go run generate_ec.go /destination` using
an installed matching Go standard library. These keys must never be used for
service identities. Certificate signatures use the independent Go implementation.


PSS fixtures reuse the existing published RSA2048/RSA4096/P-256 keys. Run
`go run generate_pss.go /destination` to create a separate CA/root, PSS-SHA256
RSA/ECDSA leaf chains, chains signed with other PSS parameters (salt20,
SHA384, MGF384) and malformed/wrong-issuer/tampered-signature profiles. The
server sends every one of these chains whatever signature_algorithms_cert the
client lists (RFC 8446 section 4.4.2.2, as Go's crypto/tls does), so each case
checks what the client's own verification decides: Go verifies PSS-SHA384 and
refuses salt20, MGF384 and the wrong issuer; OpenSSL verifies salt20, SHA384 and
the wrong issuer's path from its CA file, and fails the MGF384 and tampered
signatures. The salt20 certificate is independently re-signed by Go with
salt20; MGF384 is a structurally valid parameter profile whose MGF1 digest
differs from the outer hash. The CA alone is trusted by independent peers,
never the real-chain leaf. All fixtures use synthetic.invalid and 2020–2030 dates. No service keys.

PSS hash-params/mgf-params fixtures carry empty OCTET STRING parameters where
NULL or absent is required; native X509 must reject them before publication.

`leaf.pem`, `key.pem` and `root.pem` are a deterministic Ed25519 chain for
`localhost`, valid 2020–2040; `go run server.go -generate -dir .` recreates
them. The ALPN interop peer and the connection gate's reference peer read this
directory with `-dir`.

`p384-chain.pem` (leaf, intermediate) and `p384-chain-root.pem` are shaped like
Let's Encrypt's ECDSA chains: a P-384 root signs a P-384 intermediate, which
signs a `localhost` leaf whose key is the public P-256 scalar 1 of `p256.pem`,
each with ecdsa-with-SHA384, valid 2020–2040. `go run generate_p384_chain.go .`
recreates them with fresh root and intermediate keys.
