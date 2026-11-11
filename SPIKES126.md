# OKAMI-126 / 127 / 128 — Darwin arm64 spike decisions

No production queue, slot vector, or arena/pool change. The harness is
`tests/spikes126` and does not alter the public runtime. A universal rewrite
was out of scope. Nothing here is a Linux result or a claim that OKAMI-107
request tails improved.

## Gate, fixed before the run

OKAMI-107's cheap HTTP/1.1, 1 KiB, 64-connection Odin cell is p50 0.149 ms,
p95 0.393 ms, p99 0.663 ms, and the report's p99 CV exceeds 15% in 71/144
groups (max 107.5%). Adopt only if the alternative's p95 and p99 are at least
20% lower on every repetition and at least 100 µs absolute, or tracked idle
retention drops by at least one Darwin page (16 KiB), and lifecycle tests
pass. Below that, keep the current representation. The printer in `main.odin`
uses that rule. Where the printer says `defer` because a regression is smaller
than 100 µs, this note still rejects a change that is slower on every rep and
has no 107-shaped benefit.

## Baseline used, not re-collected

Source: `reports/webtools-load107-2026-11-10.md` and
`reports/webtools-load107-2026-11-10/growth.csv`. Final2 was 72 process runs,
432 cells, zero errors. Native growth was 24 events, tasks/io 35/33 to 67/65.
Both-lock hold 4.000–28.750 µs, median 5.0835 µs. Copied I/O bytes were 1848
(33 × 56). Copied ready bytes were 0–160. Bookkeeping after drain stayed at
capacity 67/65 and rose from 2408 to 4712 bytes (+2304). Sampled RSS deltas
were 256–368 KiB and are not that bookkeeping. No optimization was adopted
from that report. This spike did not re-run that matrix.

## Commands

From `shared/`, with `PATH=/opt/homebrew/opt/llvm@22/bin:$PATH`. Compiler
`../odin version` was `dev-2026-11:c826157de`. `uname -m` was `arm64`.

```sh
../odin test async/tests/spikes126 -warnings-as-errors -sanitize:address \
  -define:ODIN_TEST_THREADS=1 -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true
../odin run async/tests/spikes126 -warnings-as-errors -out:/tmp/spikes126-bin
```

The timing process is not ASan. Numbers below are from
`/tmp/spikes126-metrics.txt` (184 lines, exit 0). Twelve lifecycle tests
passed under ASan on the final tree: wrapped FIFO, allocation rollback,
admission independent of an intrusive link, wake coalescing, shutdown,
retirement, concurrent producers, generation-checked handles, segmented page
stability, exact arena and owned release, bounded-slab retention, and
cross-worker free. `../odin test async` with the same ASan flags does not
build this subdirectory. That run finished 36 tests; one existing stream
probe (`n.done` expected 1, got 0) failed. The same test passed when rerun
alone. This spike did not edit that file. `git status` in `async` shows only
`SPIKES126.md` and `tests/spikes126/`.

## OKAMI-126 — intrusive ready FIFO — defer

Keep `scheduler.ready`. Do not add a ready link.

The model uses the same mutex and the same coalesce/FIFO rules. Admission for
the intrusive queue is a counter, not storage. The ring's admission stays
`len(slots)`, which is what production does today.

Locked batch of 128 enqueue+dequeue pairs, three reps, ns/batch:

| | ring p50 / p95 / p99 | intrusive p50 / p95 / p99 |
| --- | --- | --- |
| 0 | 2333 / 2375 / 2417 | 1459 / 1500 / 1542 |
| 1 | 2334 / 2583 / 2917 | 1500 / 1542 / 1584 |
| 2 | 2333 / 2334 / 2375 | 1459 / 1500 / 1500 |

That is about 18 ns/op versus 12 ns/op. The batch gap is under 1.5 µs, so the
per-op gap is a few nanoseconds. One-consumer ping-pong p99 was 9042 / 7125 /
5625 ns (ring) versus 13208 / 5167 / 3041 ns (intrusive): not the same winner
every rep. Growth of a full 35-entry queue to 67, inside the lock, p99
583 / 375 / 416 ns versus 42 ns. Absolute savings are hundreds of nanoseconds.

After a 107-shaped drain to two tasks the ring still occupies 536 bytes
(capacity 67). Intrusive links would occupy 16 bytes in those two tasks, or
536 bytes if all 67 tasks still exist. 520 bytes is not 16 KiB. Production
`wake` on the real scheduler, one worker, 800 samples: p50 542 ns, p95 666 ns,
p99 709 ns, max 2833 ns. That whole path is about 0.1% of the 107 cheap p99.

Decision: **defer**. The intrusive queue is a little cheaper in a tight loop
and avoids a sub-microsecond copy. It does not clear the 107 tail or retained
memory gate. FIFO, one membership, coalescing, concurrent producers,
cancellation, and retirement hold in the harness only.

## OKAMI-127 — segmented I/O slots — reject

Keep the contiguous `[]Waiter` and the free-index stack. Do not segment slots.

Measured on the production runtime before any storage edit. Twenty-four
`reserve_measured` calls, 2 workers, 4 yielding tasks, 35/33 to 67/65:

- both-lock p50 917 ns, p95 1583 ns, p99 1708 ns, max 3792 ns
- copy/commit p50 250 ns, p95 375 ns, p99 542 ns, max 583 ns
- copied I/O 1848 bytes every time; copied ready 24 or 32 bytes; copied free
  indices 264 bytes; 32 new slots initialized
- process RSS delta p50 32 KiB, p95 32 KiB, p99 48 KiB, max 48 KiB

This idle reserve is tighter than the loaded 107 range (4–28.75 µs). It does
not replace that range. Both are far under 100 µs and far under 0.663 ms.
Copied I/O matches 33 × 56, and the lifecycle test checks
`copied_io_bytes / 4 == 56`. RSS is page granularity plus kqueue and threads,
not the 2304-byte bookkeeping delta.

Model, same 56-byte slot, three reps:

| growth | vector p99 ns | 256-slot pages p99 | 1024-slot pages p99 |
| --- | ---: | ---: | ---: |
| 33 → 65 | 417 / 500 / 458 | 42 / 42 / 42 | 42 / 42 / 42 |
| 64 → 4096 | 17459 / 18167 / 18416 | 22666 / 20542 / 20917 | 17125 / 15375 / 15834 |

4096 is not a 107 cell. Small pages were slower than one vector realloc
because the pause is allocation count, not the 224 KiB copy (about 18 µs).
1024-slot pages beat the vector by about 2 µs. That misses 20% and 100 µs.

Lookup of 4096 live handles plus a full deadline scan, p99 ns:
vector 45625 / 51291 / 45541; 256-page 69167 / 71125 / 75292; 1024-page
68125 / 67292 / 68917. Sparse scan of 4096 slots with 64 live deadlines, 200
passes: vector 4.457 ms total, 256-page 7.467 ms total, same 12800 hits.
Indirection made the retained-capacity scan worse. The printer's `defer` only
means the slowdown was under 100 µs per sample. The change is still a
regression on every lookup and sparse rep, with no retained-memory win
(pages do not shrink, and 107 keeps the grown vector anyway).

Handles stay generation-checked. Vector growth failure frees the staged
buffer and keeps the old capacity. A failed page append does not publish.
Cancel, close, and shutdown return slots and reject stale tokens. Those
tests passed. They are not a reason to ship the slower layout.

Decision: **reject**. Keep the vector.

## OKAMI-128 — buffer / TLS pools — reject

Do not add a buffer pool, a TLS-state pool, or a worker-local cache. Keep
caller-owned buffers and the existing per-operation arenas. Async read/write
still borrow caller memory only for the call.

This process did not speak TLS or WebSocket. Sizes come from the current
consumers and the 107/research notes: TLS input 16 KiB (`saba` `TLS_State`),
connection arena 16 KiB block / 8 KiB out-of-band, WebSocket default frame
64 KiB, plain body 1024 plus the 512-byte embedded header, large body 2 MiB.
Tracked bytes use `mem.Tracking_Allocator`. RSS is `proc_pid_rusage` resident
size and is not ownership. Three reps agreed on retained bytes; p99 below is
rep 0, and the other reps are in the metrics file.

Idle tracked bytes after the bounded burst drops to zero live objects (slab
caches still held):

| workload | arena | owned chunk | bounded slab (caps 2 and 2) | unbounded slab |
| --- | ---: | ---: | ---: | ---: |
| plain, 32 × 1536 | 0 | 0 | 32768 | 49152 |
| TLS, 32 × 16 KiB | 0 | 0 | 32768 | 524288 |
| WebSocket, 16 × 64 KiB plus 1 MiB messages | 0 | 0 | 131072 | 2097152 |
| large, 2 MiB | 0 | 0 | 0 | 8388608 |

Arenas and owned chunks return to zero tracked bytes. The bounded slab keeps
its cap (32 KiB of 16 KiB blocks, or 128 KiB of 64 KiB frames) and refuses
1 MiB and 2 MiB. The unbounded slab keeps the high water, including 8 MiB
after the large burst. That is the idle-retention failure the spike describes.

Live peak, not idle: plain arena 524288 bytes (32 × 16 KiB blocks) versus
owned 49152 bytes (32 × 1536). TLS peaks are both about 512 KiB because the
object is already 16 KiB. Large peak is 8388608 for four in-flight 2 MiB
bodies on arena, owned, and bounded slab. Unbounded large retains that peak
after release.

Per-op p99, rep 0: plain arena 2167 ns (later reps 1000 ns), owned 708 ns,
either slab 125 ns. TLS arena 1500 ns, owned 1625 ns, slabs 125 ns. WebSocket
1 MiB message about 10.6–10.9 µs for arena, owned, and bounded slab;
unbounded 375 ns because it kept the page. Large 2 MiB about 20 µs versus
unbounded 625 ns, again by retaining 8 MiB. None of those deltas reach 100 µs,
so none is a clear move of the 0.663 ms 107 p99. Process RSS rose from about
3.1 MiB to about 14.6 MiB on the first large arena touch and did not fall
when tracked bytes hit zero. Do not read that RSS as a pool win or loss.

Cross-worker, 8 × 16 KiB allocated on one thread and released on another:
owned tracked 0; thread-local cache 131072 still charged after the logical
free; shared cap-2 slab 32768. All three hit 0 only after the cache objects
themselves were destroyed. Tasks may resume on any worker, so a worker-local
free list does not implement exact release.

Decision: **reject** every pool that was compared. No specific pool is
recommended. Owned chunks already release exactly and use less live memory
than a 16 KiB arena block for a 1536-byte body; that is not an async runtime
change, and the latency gap is hundreds of nanoseconds. Leave consumer arenas
where they are until a change in that tree is measured on its own workload.

## What stayed

`scheduler.odin`, `capacity.odin`, `reactor.odin`, and `task.odin` were not
edited. No Linear update, no commit, no `WEBTOOLS_STATUS.md` edit.
