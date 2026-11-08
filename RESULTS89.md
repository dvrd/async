# OKAMI-89: task runtime callback/TLS ownership bridge

Implemented the optional `async/connection` adapter with one independently retained
Executor and one releasable Transport. Root async imports no TLS. Session tasks
opt into the existing worker through `pin_current_task`; unpinned tasks retain the
ordinary FIFO head path. An optional on_cancel callback drains accepted work before
Done. The combined stream-interest API preserves overlapping reads/writes.

The Executor remains stable through Task retirement. Raw close drains accepted
read/write callbacks and queued jobs, detaches Transport, then invokes the callback
without any later Transport access. That callback may free Transport and schedule
final TLS work. Each drive has bounded entry-queued work, three operation slots,
32 deferred jobs and at most one native read/write. Accepted buffers stay borrowed
through exactly-once deferred completion; partial writes retain their offsets.

Each accepted operation samples current monotonic then wall time once, uses i128
saturation to map its absolute deadline, retains the cutoff across resumes and caps
it by the unchanged original monotonic budget. wall_budget exports the init mapping
for TLS. Callers must check budget_error after non-preemptible crypto and before
publishing success. Forward wall jumps can make TLS expire earlier. No host clock
was changed. Blocking APIs and the core thread-affinity/release contracts remain.

## Review findings and before/after evidence

The preserved review snapshot f2c921a was not integrated. Its real-heap raw close
regression reproduced ASan heap-use-after-free READ8 in progress, exit134:
`/tmp/runtime89-raw-close-reproduced.log`. The old rollback-backed allocator pass
was not negative evidence because it did not unmap released storage.

The injected clock test failed before fixing the mapper: fresh +10s mapped to
1009999001000 after a forward adjustment and 1 after a backward adjustment instead
of 15000000000. `/tmp/runtime89-clock-before.log` retains that failure. It now tests
forward/backward, zero/unlimited, elapsed/extreme values and a retained finite cap.

The corrected heap-backed test fills all32 deferred slots, drains pending read/write
callbacks before raw close, frees Transport in close, then schedules/runs final work
on the separate Executor. Exactly one close, final job and zero tracked bytes are
required. This specifically covers the object missed by earlier TLS-owner-free tests.

## Validation

Darwin arm64; matching repository compiler `dev-2026-11:c826157de`, SHA256
`dac83d6eb5faaf9f62cef37297f34a0e21dbe3976a8b8a52c81f3db3d90f0b9c`, loaded LLVM22.1.8.
Go1.26.2 is explicitly selected from its installed Cellar; no toolchain downloads.

- Strict ASan and serialized TSan: root17, public47, clock1, transport2 tests pass.
  Receipt `/tmp/runtime89-correction-units.json` records commands and source hashes.
  Transport matrix includes a real32MiB Pending write surviving an earlier read
  timeout and exact completion, plus deferred, empty, cancellation and shutdown cases.
- Final exact-source independent TLS gates:11 cells per sanitizer pass in
  `/tmp/runtime89-frozen-tls-{asan,tsan}.json`. Authenticated client/server1/16/256,
  separate issuer-root trust, ALPNhttp/1.1 server,40KB overlapping echo, stable owner
  thread, deferred buffered plaintext, exactly-once close, wrong-host/root typed
  errors, original-budget timeout, task cancellation and partial-header read cancel.
  The cancelled read retains2 header bytes then resumes the same authenticated
  connection. All sessions authenticate before application traffic; no write replay.
- Native gate: three repetitions of client/server1/16/256 plus five negative cells
  pass, `/tmp/runtime89-frozen-tls-native.json`. All tracked final heaps are zero.
  At256, client p99=53.24–55.90ms; server p99=87.70–96.70ms. Requested peak heap is
  about76.2MB client and34.9–35.1MB server including fixtures/runtime/protocol state.
  These are local end-to-end samples, not throughput/platform certification.
  Four workers are configured; native server sessions used three distinct owners.
- Task128 bytes (baseline120), Transport288, independent Executor680 on this host.
  Existing hot Task offsets are asserted. Three interleaved ordinary-task comparison
  repetitions: candidate/baseline median1/16/256 ratios0.9500/1.0004/1.0123, overlapping
  ranges; `/tmp/runtime89-frozen-default/report.json` records hashes/commands/cells.
  This comparison supports keeping the ordinary fast path, not a universal speedup.
- Linux/Windows adapter semantic checks pass with vet scoped to the new package.
  Full-package Windows vet sees existing resolver-test unused imports; no unrelated
  imports or warning policy were changed. Foreign runtime behavior is not certified.

Reproduce from shared/: `../odin test async` and `../odin test async/tests`, with
`-sanitize:address` or `-sanitize:thread -define:ODIN_TEST_THREADS=1`; add strict vet,
warnings and bad-memory failure flags. Test `async/connection` and its `tests` too.
Run `python3 async/connection/tests/tls_gate.py --odin "$PWD/../odin" --go
/opt/homebrew/Cellar/go/1.26.2/bin/go --go-root
/opt/homebrew/Cellar/go/1.26.2/libexec --clang-dir /opt/homebrew/opt/llvm@22/bin
--sanitize address --report /tmp/runtime89-recheck.json` (join as one command).
The same gate supports thread sanitizer and native --repetitions3 (with a space).

## Boundaries and ownership choice

Serialized migration would change the existing core owning-thread contract and
requires a separate allocator/crypto proof; it is not adopted. Optional whole-session
affinity uses an existing worker without an extra mailbox/thread/global IO owner.
A separate per-worker session lane would add explicit mailbox/admission storage and
extra hops for separate application tasks; it is not silently substituted or claimed
as a measured implementation. Eligible FIFO tests preserve skipped-owner order;
public tests cover all four workers,100 yields, reserve growth, cancellation and
shutdown. No scheduling fairness is promised for an unbounded callback.

Accepted callback drain is cooperative. TLS crypto, certificate checking and entropy
are non-preemptible per core. Prepare credential/root IO and configuration outside
workers. The executor is for one supported coalescing TLS owner; overfilling its
bounded queue is a caller contract error, not silent dropped work. Retained owner
storage is separate from an arena that might expire with an application request.

Surf asynchronous requests, Saba HTTPS, QUIC and parent88's complete
DNS->connect->authenticated TLS budget proof retain their own issues. Mesa's optional
sibling adapter is validated separately; default imports/compiler are unchanged.
No production-readiness, non-Darwin runtime, suppressed TSan race, pooling or broader
application migration acceptance is claimed. Existing failed receipts/worktrees are
preserved under `.webtools-worktrees/runtime89/`; final evidence is in completion/.

## Integrated consumer checks

`python3 ../ci/webtools_consumer_gate.py --odin "$PWD/../odin" --packages async
http http/v1 surf saba auth --report /tmp/runtime89-final-consumers.json` passes
empty executable and all six isolated consumers (join command lines).
`ODIN="$PWD/../odin" python3 saba/tests/async_server.py` passes all25 owned wire
checks, including1/4workers, suspended clients, fragmented requests, actual response
backpressure, capacity growth/allocation failure, stop and reload WebSockets.
No Saba source or vendored application source was implicitly updated by those tests.
All32 integrated shared source/fixture/doc files were hash-identical to corrected
staging before this report was added. Original candidate and review worktrees remain.
