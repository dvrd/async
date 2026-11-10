# Task-owned callback transport

Optional `async/connection` adapts one task-owned stream to `core:net`'s
`Async_Connection` and `Async_Executor`, including existing client TLS and lean
server TLS. Root async imports no TLS or adapter package. No external executor is pumped,
no worker is created, and no global IO owner is introduced.

This package requires the modern core callback types. Probe
`async.callback_transport_supported()` without importing this package when
selecting a toolchain. Older cores can retain ordinary runtime TCP but cannot
compile an optional package whose core public types do not exist. Mesa keeps
its pinned compiler/default imports unchanged; native adapter tests explicitly
require the matching Webtools compiler/core. No compatibility TLS stack is added.

## One owner through retirement

Keep a zeroed Executor, Task and task data at stable addresses until Task.on_done
(or successful unregister after full drain). Keep the separate Transport stable
through its raw close callback, which may release it. Do not copy either active
object. In the running task, call init_executor with the original Deadline, then
init_transport with that Executor and its task-owned stream.
Success pins that task to its current existing worker for its registered lifetime;
it transfers exclusive IO use to the adapter. Failure leaves IO use with caller.
The caller still follows the runtime's descriptor ownership and retirement rules.

Call stream(transport), executor(loop_owner) and all net/TLS operations only from that task. Retained
net interface copies validate both task and thread at submission. The executor
is for exactly one TLS owner; it is not a cross-thread application mailbox. Other
threads/tasks notify the owner through the runtime's wake/cancel facilities and
application-owned synchronized state. Calls do not inherit a transient request
arena: TLS receives an explicit allocator that survives close.

Configure Task.on_cancel before registration. Normal resume drives protocol phases
and calls drive once per resume, returning its Waiting/Yield result. Submitting
more protocol work after drive requires Yield or another owner wake, not Waiting.
Read/write/close callbacks are deferred; work queued by this drive stays for a
later resume. A protocol callback may submit another operation. Each direction
accepts one pending operation, and accepted buffers/operation storage stay borrowed
through their exactly-once callback. Excess or invalid requests are rejected with
no callback. No application write or encrypted record is automatically replayed.

The cancellation callback initiates TLS close, calls abort, and keeps calling
drive until the explicit TLS close callback. It returns Done only after draining
accepted callbacks; intermediate work returns Yield. Runtime cancellation makes
new socket IO fail Cancelled, so drain cannot depend on new application IO.
Ordinary tasks without on_cancel keep their existing terminal-cancellation behavior.
As with any cooperative task, an unbounded callback or never-ending drain prevents
join. Destroy-before-start cannot have an initialized adapter: init requires the
running owning task.

The raw net close callback may free Transport and its operations. The adapter
first drains read/write callbacks and queued jobs, then detaches Transport before
emitting raw close, and never accesses it again. The separate Executor remains
alive; final TLS work scheduled by raw close runs on later resumes. TLS close may
free its TLS owner. Keep Executor/Task alive through on_done. quiescent checks
that Transport is detached and the deferred queue is empty;
it does not replace the required TLS close callback or authorize early task free.

## Bounds, partial IO and budgets

Transport has three operation slots; Executor has 32 inline deferred jobs. Supported core
client/server TLS drivers coalesce their pump schedules, so one connection has a
finite schedule backlog. Executor schedule has no rejection return: arbitrary
application scheduling/unbounded extra protocol owners are unsupported caller
contract violations, detected by an assertion rather than dropped accepted work.
Each drive processes only entry-queued jobs/notifications and at most one native
read and write. It borrows buffers across resumes explicitly; root async itself
continues to borrow buffers only during each individual read/write call.

Short writes retain offsets; cancellation/close report already accepted byte
counts without rollback. Read/write may overlap. wait_stream arms their union;
the adapter's task timer wakes at the earliest cutoff, then each operation checks
its own deadline. An earlier read expiry cannot cancel a later pending write.

init_executor snapshots wall/monotonic mapping for exporting wall_budget once.
Each accepted net operation samples current monotonic then wall time, maps its
absolute wall deadline once and retains that cutoff across resumes, capped by the
original nonzero monotonic budget. Fresh now+duration operations therefore follow
current wall time after clock adjustments. No resume rebases the accepted cutoff.
TLS may expire earlier after a forward wall jump; its own wall checks remain in
force. Saturating conversions
avoid integer wrap. Call budget_error after non-preemptible protocol work and
before publishing authentication/application success, preserving the original
monotonic cap even if wall time changes. TLS crypto, certificate verification and
OS entropy follow core's synchronous/non-preemptible contract; a worker cannot
interrupt a signature or boot-time entropy call mid-operation. Configuration,
credential/root file IO and admission belong outside worker callbacks.

### Request leases on a persistent owner

`set_request_budget(&executor, deadline)` installs the original absolute request
Deadline for future operations. It retains the immutable nonzero budget passed
to `init_executor` as a lifetime ceiling: `wall_budget`, accepted-operation caps
and `budget_error` use the earlier nonzero lifetime/request cutoff. A zero request
budget removes only the request cap. Existing callers that never set it retain
their prior behavior. Persistent sessions may initialize with no lifetime cap,
then install each request's already-running total budget before its TLS/HTTP work.
The initialization wall/monotonic mapping remains unchanged; forward wall jumps
can still cause earlier TLS expiry, never extension of the monotonic cap.

Only the same current pinned Task may replace the request cap, outside `drive`,
with no queued jobs or accepted raw read/write/close operations. A completed
operation whose callback has not run is still busy. The setter is allowed before
the first transport bind, but rejects closing, closed or detached transports.
An expired old request cap may be replaced after complete drain; an expired
lifetime cap or canceled session cannot be recovered. It never changes an
accepted operation's captured deadline, task cancellation or initialization cap.
It allocates nothing, invokes no callback and performs no I/O.

Rejection leaves all state unchanged: invalid owner/deadline is `Invalid_Config`,
foreign task/thread is `Wrong_Task`, canceled task is `Cancelled`, active drive,
queued work or pending operation is `Task_Busy`, retired/closing transport is
`Closed`, and an expired new deadline or lifetime cap is `Timeout`. A deadline
from another runtime or a nonzero epoch with nonpositive time is invalid.

This is adapter quiescence only. The caller must separately prove that its TLS
and HTTP owners have no accepted operation, deferred completion or previous
request work before changing leases. In particular, clearing a request cap is
not cancellation or protocol reset. The pool must retain its owner until all
accepted callbacks and retained body owners finish. This API supplies no pool,
HTTP request driver or cross-task ownership transfer.

Stats expose transport callbacks by direction, schedules, local Yield decisions,
resumes and actual Pending writes. The fixture's Task resumes minus one measures
actual scheduler requeues/wakes; local transport Yield counts alone are not total
queue hops. Grant/allocator stats exclude caller stacks and process RSS.

## Ownership alternatives

| Choice | Contract and cost | Decision |
| --- | --- | --- |
| Serialized migration | Serializes state but changes the current owning-thread promise; needs a new crypto/context/allocator ownership proof. | Not substituted for thread affinity. |
| Optional whole-session affinity | Same worker initializes/calls/completes TLS; no extra owner or thread. Logical worker number fits existing Task padding; cancellation hook adds eight bytes on64-bit hosts. Ordinary FIFO has a head fast path; only an ineligible pinned head scans/shifts bounded queued entries. | Implemented and measured. |
| Per-worker session lane | Can group sessions but adds explicit mailbox/admission storage and submission/completion hops if application tasks remain separate. Still requires worker ownership. | A separate alternative, not a hidden global IO thread or measured implementation claim. |

Current tests cover owner IDs, callback deferral/close free, simultaneous IO,
per-op expiry, cancellation and partial TLS-record resumption. The owned Go cells
hold all sessions authenticated before application traffic. Run the packaged
TLS gate with a matching compiler and installed offline Go (no downloads). It
reports each command, source/binary hashes, exact counts and allocator cleanup.
Sanitizers establish correctness evidence; native repetitions establish local
latency/memory samples, not universal performance or platform certification.

The separate `tests/outbound_gate.py` joins the bounded DNS_Connect helper to this
adapter under one original runtime Deadline. See [the resolver recipe](../RESOLVER.md)
for handoff rejection, cancellation ownership, non-preemptible work and required
post-handshake budget checks. It uses owned DNS and independent TLS peers, including
a deliberately incorrect test control that demonstrates detection of TLS rebasing.

`Executor.partial_writes` counts successful native writes with positive progress
smaller than the remaining submitted buffer. It is distinct from `write_waits`,
which counts readiness suspension. Read counters only on the owning task or
after it is quiescent; they do not add synchronization or change delivery policy.
