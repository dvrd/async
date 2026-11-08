# OKAMI-88: complete outbound DNS/connect/TLS budget proof

This closes the parent workflow's remaining fourth acceptance criterion after
children 141/142 and bridge 89. It adds an executable public-API consumer recipe,
owned end-to-end gate and handoff documentation. No runtime, resolver, core TLS,
blocking API or adapter implementation changes are required.

The original three criteria remain supported by the owning implementation reports
`Odin/reports/webtools-outbound-connect-2026-11-06.md` and
`Odin/reports/webtools-resolver-2026-11-07.md`, their source/tests, and bridge 89's
`RESULTS89.md`. The current 47 public async tests pass strict ASan again.

## Final end-to-end evidence

`connection/tests/testdata/outbound/main.odin` begins bounded DNS with prepared
cryptographic IDs and caller-owned workspace, then uses DNS_Connect's existing
native numeric connect path and the optional callback adapter to authenticate an
independent Go TLS peer. The same original runtime Deadline reaches every stage;
no relative timeout is minted at a handoff. Root async still imports no TLS.

One runtime worker also executes a second task during pending DNS and TLS. Captured
heartbeat timestamps precede DNS completion and authentication. Root/trust parsing
and entropy happen before workers start. TLS stays on its pinned owner and uses
explicit deferred callbacks; there is no blocking handshake, new worker or second
executor pump. Only authenticated success within budget permits the three-byte
echo. Handshake completion rechecks budget_error before publishing success.

Eleven owned cells pass for shared and mirrored Mesa under ASan and serialized
TSan; the shared native build passes the same cells:

| Cell | Verified result |
| --- | --- |
| Success with delayed DNS | Real UDP answer, TCP connect, verified TLS and exact echo under original cutoff |
| Multiple candidates | AAAA ::1 actively refused, one observed retry yield, then A127.0.0.1 succeeds under the same budget |
| Silent DNS | Original cutoff returns Timeout, no TCP or TLS traffic |
| DNS NXDOMAIN | Name_Error, no TCP or TLS traffic |
| Refused connect | Network_Error after a valid owned DNS answer, no authentication/application write |
| Pause after DNS | Original cutoff expires before connect; no native TCP or TLS traffic |
| Pause after connect | Original cutoff expires before TLS binding; one TCP connection and zero ClientHello bytes |
| Combined delayed DNS/TLS | DNS 150 ms plus TLS 300 ms exceed only the combined 400 ms original budget; handshake/request Timeout, no app write |
| Wrong hostname | Exact X509 Hostname_Mismatch; one close, no app write |
| Cancel pending DNS | Cancelled, no TCP/TLS/app traffic, accepted DNS work drained |
| Cancel pending TLS | Cancelled after completed ClientHello write, one TLS close, no app write |

An explicitly marked compile-time **test-only** rebased control runs the same
combined delays with a fresh TLS budget. It must authenticate and echo **after**
the original cutoff, then fail the ordinary timeout assertion. Final recorded
control authentication occurs beyond the original 400 ms cutoff. This
counterexample establishes that the gate detects rebasing rather than merely
observing a generic TLS failure. Default fixture builds never select that path.

Every cell and the control release all tracked heap. Sampled native descriptors
0..4095 return from four to four at flow retirement **before runtime destruction**,
then from three to three after destruction on this host. These are local descriptor
samples, not a claim about arbitrary descriptors above the sample range. Close
callbacks and accepted operation/buffer lifetimes are checked before retirement.
DNS/connect failures and early handoff rejection clean up without creating TLS.

## Reproduction and frozen receipts

From Odin/shared (use an installed matching offline Go toolchain):

```sh
python3 async/connection/tests/outbound_gate.py \
  --odin "$PWD/../odin" \
  --go /opt/homebrew/Cellar/go/1.26.2/bin/go \
  --go-root /opt/homebrew/Cellar/go/1.26.2/libexec \
  --clang-dir /opt/homebrew/opt/llvm@22/bin \
  --sanitize address --report /tmp/outbound88-recheck.json
```

Use `--sanitize thread` for TSan or omit --sanitize for native. Gate receipts record
commands, compiler/binary/core/runtime/adapter/fixture/peer hashes, actual UDP
questions/answers, TCP accepts/bytes, phase times, terminal errors and cleanup.
Frozen final receipts are `/tmp/outbound88-frozen-shared-{asan,tsan,native}.json`
and `/tmp/outbound88-frozen-mesa-{asan,tsan}.json`; preserved copies, toolchain metadata and
fixture manifest live in `.webtools-worktrees/outbound88/evidence/`.

Darwin arm64, matching compiler dev-2026-11:c826157de, SHA256
`dac83d6eb5faaf9f62cef37297f34a0e21dbe3976a8b8a52c81f3db3d90f0b9c`, loaded LLVM22.1.8,
installed Go1.26.2. Empty and isolated async executable consumers pass. The new
Odin fixture is within Mesa's 70-line procedure/100-column limits.

## Fixture corrections and remaining boundaries

Earlier failed receipts are preserved. On this Darwin host 127.0.0.2 and bound
non-listening sockets remain Pending instead of actively refusing; small owned
socket experiments confirmed this independently. The final fallback fixture uses
AAAA-first ::1 with a closed port probed for ECONNREFUSED, followed by IPv4. It does
not change the policy that a connect timeout is terminal. The closed ephemeral
port is probed immediately before use; an external port-reuse race fails the gate.
An earlier cancellation signal preceded actual DNS submission; the final control
waits for DNS Waiting or a completed ClientHello write before cancelling. Final
receipts supersede earlier ones that only checked descriptors after destruction.
No production assertions, deadlines or address-attempt rules were weakened.

The native saturated-backlog Pending timeout limitation in child 141 remains as
recorded; deterministic/elapsed cutoffs and the new actual DNS/TLS timeouts are
separate evidence. No Linux/Windows runtime, production, performance, full HTTP
client, resumption, pooling or general application acceptance is claimed.

TLS crypto, certificate verification and core entropy may be non-preemptible.
Budget checks reject late success; they do not interrupt synchronous crypto or
promise an exact wall-clock return instant. Deferred cleanup is cooperative.
Configuration/trust file IO and entropy preparation remain outside workers.

Mesa's optional acceptance target mirrors the same consumer using its own sibling
runtime/adapter, with no production/default-import/compiler change. Parent 88's
network/TLS proof does not fix its separately recorded full-application audit,
report-copy, style or architecture baseline failures. Existing work, worktrees,
licenses and synthetic-only peer credentials are preserved. All commits stay local.
