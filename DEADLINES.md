# Deadline polling after capacity growth

Capacity is metadata storage, not active timer volume. Armed socket interests
belong to a reactor-owned intrusive list indexed by slot token: index plus one,
with zero meaning no link. Growth may relocate the backing without invalidating
links, socket generations or task ownership. No extra array or wait allocation
is added.

Only armed interests with positive cutoffs are indexed. Readiness, task resume,
close and cancellation remove an interest once. Re-arming or shortening updates
membership under the reactor mutex. A connecting socket retains its earliest
lifetime cutoff while unarmed; that alone does not make it an active timer.
Absolute deadlines, sticky timeout results and socket ownership are unchanged.

Sparse next-deadline and expiry polling visit indexed interests. Above one
quarter density, contiguous scans avoid dependent link loads. Then capacity is
less than four times active timer count, so traversal still follows active work.
Sleeping tasks retain their separate existing active list.

Moving the socket kind before the deadline makes room for links in existing
padding. Tested Darwin arm64 layout remains 56 bytes per Waiter and 328 bytes
per Runtime. These are observed sizes, not a stable public ABI.

## Choice and limits

A plain linked traversal improved sparse polling but regressed fully populated
polling, so it is not the only traversal. An indexed heap would improve minimum
selection at very high active volume, with separate heap storage and logarithmic
updates. The chosen list and dense scan preserve constant-time allocation-free
updates and existing storage. The measured workload does not justify a timing
wheel. Index maintenance has a small measured arm/clear cost; there is no claim
that every workload or connection count becomes faster.

## Diagnostics

`tests/deadline_profile.py` copies production files into an isolated test package
and installs an inert private fixture only for that run. It measures three
repetitions of 64/1,024/4,096/65,536 reserved slots with one, sixteen and all slots
timed, plus arm/clear batches. This measures reactor cost, not HTTP latency.

```sh
python3 shared/async/tests/deadline_profile.py --odin ./odin --package-root shared/async --report reports/deadline-profile.json
```

`tests/deadline_growth_load.py` compares the `--baseline` package with current
sources; use pre-change commit e7f9eae for this change. It keeps a timed live TCP
connection across reserve from four to 65,537 slots, exercises growing loads,
then measures after excess peers close. Two workers exchange four-byte messages.
Setup is paced outside timing. The server closes first to avoid client TIME_WAIT
exhaustion; descriptor limit changes affect only the diagnostic's own processes.

```sh
python3 shared/async/tests/deadline_growth_load.py --odin ./odin --baseline /path/to/pre-change/async --candidate shared/async --report reports/deadline-load.json
```

Every repetition records p50/p95/p99, round-trip rate, capacities and sampled
server RSS. The Python client shares the host and can limit high-load results.
This is not HTTP, Go/Tokio, production throughput, retained heap or a universal
non-regression guarantee. RSS is current process RSS from ps, distinct from
allocator reservations and physical page ownership. Runtime execution was
verified on Darwin arm64; Linux/Windows semantic checks are not runtime evidence.
