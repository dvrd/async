# Bounded task-owned DNS

`begin_dns` and `finish_dns` resolve prepared DNS names on the existing fixed
workers using task-owned UDP. They never invoke an OS resolver, read resolver or
hosts files, run an executor bridge, or create a thread. The caller supplies
numeric nameservers, a single absolute `deadline_after` budget, and all storage.
The default zero `DNS_Family` is deterministic `A_Only`. `AAAA_Only`,
`Both_A_First`, and `Both_AAAA_First` select exact queries and result ordering.
Both modes query both families before publishing results. There is no Happy
Eyeballs race, search suffix expansion, mDNS, DNSSEC validation, cache, or TCP DNS
fallback. TC and UDP transport truncation fail the whole lookup, even if an
earlier family returned addresses.

## Ownership and use

Keep a zero-initialized `DNS_Query` at a stable address. Never copy an active
query. Supply disjoint exclusive `DNS_Workspace` backing: TX 271..4096 bytes,
RX 512..4096 bytes, 1..9 `DNS_Name` alias slots, and 1..64 `net.Endpoint` result
slots. These regions must not overlap each other, the query, the immutable IDs,
or the input nameserver table. `begin_dns` validates these regions and copies the
hostname before writing caller storage. It copies up to eight nameservers into
the query; the input nameserver table may be released after begin returns. The
TX/RX/aliases/results and ID backing must remain stable and exclusively borrowed
until terminal completion or successful close. The runtime retains only socket
readiness, never pointers to a query, workspace, or callback.

Call `begin_dns(r, owner, &query, host, port, family, config, workspace, deadline)`
once while the registered task is Waiting or from its own running callback.
`host` is an ASCII LDH DNS name (optional trailing dot), or a numeric IPv4/IPv6
address. `port` must be 1..65535. Numeric addresses bypass DNS and need neither
nameservers nor IDs; they still require valid workspace and task ownership.
An address excluded by the exact selected family returns `No_Data`.

From that task's resume callback, call `finish_dns(&query)` and return its
`Resume_Result` to the scheduler. `Waiting` means UDP readiness or a deadline is
armed. `Yield` means the finite work quantum was consumed or another bounded
query is ready to send. `Done` carries the terminal `DNS_Error`. `Pending` is
never a terminal success. Call `dns_results(&query)` only after successful Done;
it returns a slice of caller-owned results. The accessor returns nil while
pending and on any failure. Scratch output contents are unspecified before
success and on failure. Consume the results before reusing workspace or query.

`close_dns` abandons a lookup. A running callback can close only its own query;
external control may close a parked owner, following the existing socket close
contract. Serialize external calls with begin/finish and workspace reuse.
Generation checks prevent stale socket tokens from closing replacement sockets.
Copied query structs are rejected by their stable-address identity. Cancellation,
Done, unregister, and runtime destruction retain the existing task socket cleanup
rules; cancellation may retire a parked task without calling resume again. In
that case results remain unavailable and caller storage is reclaimable only once
task retirement/unregister or runtime destruction has completed. The runtime,
Task and Query lifetimes must not race init/destroy.

## Entropy and limits

Call `prepare_dns_ids(ids)` before starting callbacks, or fill the IDs using an
explicitly trusted cryptographic entropy source. The helper uses native
`core:crypto.rand_bytes`, may block during boot, and panics on system entropy
failure according to that API. It refuses calls from any async worker, including resume and on_done cleanup
callbacks.
Predictable IDs are unsafe for untrusted networks; deterministic IDs belong only
in owned fake-peer tests. Each query transmission consumes one prepared ID;
never refill or mutate borrowed IDs. Different simultaneous queries require
independent cryptographically prepared values and separate workspaces/sockets.

`DNS_Config` requires 1..8 nameservers, 1..4 retry rounds, positive
`attempt_timeout`, explicit `max_queries` 1..576, enough IDs for that query cap,
and `max_messages` 1..1024. The caller chooses a small operational cap; a normal
single-family lookup can start with max_queries=4 and four IDs. Every attempt
uses the earlier of its duration cutoff and the original absolute deadline.
Timeout, SERVFAIL, and REFUSED advance through bounded servers/rounds. A matching
NXDOMAIN, malformed response, other response code, alias cycle, truncation, or
capacity limit fails the lookup. No implicit unbounded retries occur.

Each finish call consumes at most four datagrams; message and send counts have
separate total caps. Responses contain at most 64 total records. Alias history
limits the whole family chain to eight links. Decoder names take at most 256
steps, 255 expanded wire bytes, and 253 text bytes. Answer scans are bounded by
these caps. Every terminal failure clears the published result count and closes
the current generation-owned UDP socket. Results/aliases/query/message/record
capacity exhaustion is explicit `Limit`, never silent partial success. Socket
admission is checked before opening a native socket; failed adoption also closes
its descriptor under existing UDP ownership rules.

## Wire trust profile

Accept only the selected nameserver IP and source port, transaction ID, QR=1,
standard opcode, reserved Z=0, exactly one matching case-insensitive question,
requested A/AAAA type and IN class. All record extents are checked, including
authority/additional sections. Only answer-section IN addresses for the exact
question owner or its validated CNAME chain are collected. Additional addresses
never satisfy a lookup. CNAME and address records for the same owner, conflicting
CNAME targets, cycles, malformed RDATA and non-LDH wire labels fail. The latter
restriction preserves label boundaries: a literal dot inside a wire label cannot
impersonate two labels. Unrelated answers are ignored. A CNAME without a terminal
address may issue a fresh bounded query for the validated target.

The local allocation-free compressed-name reader intentionally follows core149's
backwards-pointer, 256-step and 255-wire-byte bounds. Core's public
`decode_hostname` allocates and its record/response readers do not validate
question authority. Keeping this small reader local avoids allocator resets
between simultaneously retained owner/target names. Boundary tests cover high
14-bit pointers, cycles, truncations and the expanded-name maximum. Its stricter
LDH profile is deliberate; future core name-reader safety changes must be
reviewed here as well. Existing core parser capabilities remain unchanged.

## DNS plus numeric TCP

`begin_dns_connect(&dial, &query)` borrows a begun query and its storage until
connect completion. Keep `DNS_Connect` stable and do not copy it. Return the
resume result from `finish_dns_connect(&dial)`. It resolves once, then attempts
returned endpoints in the selected order using `begin_connect`/`finish_connect`
with the identical absolute deadline. At most the bounded returned endpoint
count is attempted, one connection at a time. Only terminal network errors
advance to another address; cancellation, deadline, configuration or capacity
errors stop. Failed generations close before advancing. Success returns a Socket
owned by the same task; the task must use or transfer it under normal async
socket rules before returning Done. The dial helper cannot close the established
stream through its consumed Connecting token. `close_dns_connect` abandons a
pending dial. No application writes are performed or replayed by this helper.

## Verification

Tests use offline byte fixtures and owned numeric loopback UDP/TCP peers only.
Cross-target checks establish compilation/semantic coverage, not Linux/Windows
runtime behavior. See the resolver worktree validation log for exact commands,
sanitizer results and known platform limitations.

## Retain the DNS/connect budget through TLS

Use the optional [callback adapter](connection/README.md) after DNS_Connect returns
its task-owned Socket. Keep the original Deadline unchanged: pass that same value
to init_executor, bind the Socket with init_transport, and start the core TLS async
client with executor(loop_owner) and wall_budget(loop_owner). Do not create a new
relative budget at the phase boundary or run a blocking TLS handshake in a worker.
An expired init_executor returns Timeout; close the unbound Socket on that path.

Prepare trust, credential files and DNS entropy before worker callbacks. Keep the
Executor/Task and every accepted operation/buffer alive through their documented
completion/retirement. TLS authentication, certificate verification and entropy
work are synchronous and non-preemptible where core documents that policy. Recheck
budget_error after handshake work and before publishing authenticated success or
application IO. A TLS callback without an error does not override an expired
original monotonic budget. TLS can expire earlier if wall time jumps forward.

Before TLS binds the stream, cancellation closes the pending DNS_Connect or the
already-established raw Socket. After binding, Task.on_cancel initiates TLS close,
calls abort, and drives accepted callbacks until the explicit TLS close completion.
No application operation is automatically replayed. The same worker owns TLS after
init_executor pins the task; no extra/global executor or worker is introduced.

`connection/tests/outbound_gate.py` is the public-API executable recipe and owned
acceptance gate. With one runtime worker it resolves through an owned UDP peer,
tries numeric candidates and authenticates an independent Go TLS peer. It verifies
other queued work during pending DNS/TLS, delayed phases under one original cutoff,
expiry between DNS/connect and connect/TLS, refused/fallback addresses, resolver and
hostname failure, cancellation, zero tracked final heap and sampled native descriptor
recovery. Its explicitly marked test-only rebased control must authenticate after
the original cutoff and fail the gate's timeout assertion; it is not the recipe.
