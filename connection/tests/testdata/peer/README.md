Synthetic test-only credentials and independent Go peers. Never use these keys
for real services. Existing PEMs and the base Go server come from the Odin source
paths/digests in UPSTREAM.json; ODIN_LICENSE is retained unchanged. The server is
plainly altered for finite stall/header fragmentation. client.go is a new peer.
Only a separate issuer root is trusted for the native server's PSS/ECDSA chain.
Admission acknowledgements use process pipes, never bytes on the TLS stream.
No external network endpoint, downloaded module or production credential is used.
