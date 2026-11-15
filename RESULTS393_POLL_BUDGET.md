# Cooperative I/O polling budget — OKAMI-393

The scheduler now offers its existing single readiness driver a poll after either
32 completed task dispatches or1ms of monotonic elapsed time, when the polling
lease is available. Both blocking and nonblocking polls reset both counters after
return. FIFO, affinity, Running wake coalescing, cancellation/retirement, resource
limits and operation deadlines are unchanged. CPU-only runtimes do not enter the
new clock path. No public API, Core, crypto, fixture certificate or worker change.

This bounds polling opportunities between cooperative callbacks. It does not
preempt a long callback, prioritize every GET ahead of queued handshakes, establish
a1ms IO-latency guarantee or fix the retained32-client ASan transport failure.
The actual Linux stack diagnostic remains failed and separately source-bound.

## Regression and executable gates

Five new owned controls exercise the real worker loop: a due fake notification
while the ready queue stays nonempty; a real due timer; a held single-poller lease
with another pinned worker still progressing; the32-dispatch cap; and the
driver-free lifecycle. Synthetic work crosses a monotonic condition rather than
using a startup sleep. The unchanged2f0c379 fixture baseline fails exactly the two
new elapsed-polling assertions, while the candidate passes. Pre-fix negatives and
source hashes are retained. This is an actual ordering regression, not only a
test of a predicate mirroring the implementation.

The independent pre-existing probe fixture correction is commit2f0c379; it is not
part of the runtime delta. After that correction,18 focused cells pass on the
matched Darwin SDK: each of none/ASan/TSan runs43async-private,49public runtime,
2bridge-private,5bridge-public,12Saba facade and17selected TLS/keepalive/drain
cases,384case executions total. No test timeout, live descendant, sanitizer
report or allocation warning is accepted. Consumers use the maintained physical
closure copier,26packages/539files, with an exact candidate overlay; source/copy
hashes remain unchanged. The original restricted-bind and two temporary import
layout failures are retained as setup failures, not passing runtime evidence.

## Focused cost

Refreshed immutable pair copies start from2f0c379, include the same benchmark/tests,
and differ only in scheduler.odin. Each retained run executes200000trivial
callbacks; three predeclared alternating pairs per cell follow one build/warmup.
The shadow agent released its compile window before this sequential measurement.

| Mode | Driver | Baseline median | Candidate median | Change |
|---|---|---:|---:|---:|
| none | absent |204.8ns/dispatch|206.7ns/dispatch|+0.94%|
| none | present |205.1ns/dispatch|225.1ns/dispatch|+9.75% (+20.0ns)|
| ASan | absent |346.9ns/dispatch|354.2ns/dispatch|+2.10%|
| ASan | present |352.0ns/dispatch|399.1ns/dispatch|+13.39% (+47.1ns)|

The added clock has a measured cost for a minimal callback. The driver-free code
path adds no clock call; its small observed difference is reported rather than
assumed zero. These three-pair synthetic results have no statistical throughput
SLO or HTTP/Linux performance claim. Slow TLS work remains non-preemptible.

## Evidence and boundary

`evidence/poll-budget-20261115/receipt.json` binds the source, all commands/logs,
paired copies/binaries,384case results and24timed runs/eight warmups. SDK compiler
SHA256dac83d6e… and Darwin manifestbab05528… were verified across all1100records
before/after; Core source is2e8d3048. No SDK/cache source was changed. Original
outputs remain under /tmp/webtools-async-poll-budget-20261115; committed logs only
trim trailing whitespace/terminal empty lines, with raw and retained hashes where applicable.

No native-Linux scheduler execution, new sustained-load acceptance, Mesa vendoring,
925-map rebaseline, provider/real-account traffic, CI publication or push occurred.
The runtime owner must be reviewed before its consumer adoption. The failed
instrumented profiles remain failed; no whole-stack readiness conclusion follows.
