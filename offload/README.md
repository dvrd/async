# Bounded offload candidate — OKAMI-91, not integrated

This isolated shared-module candidate is not the completed issue. Its Saba/Auth
adapters, actual KDF/filesystem/database/provider lane gates and Mesa adaptation
have separate integration acceptance; kernel tests alone cannot close OKAMI-91.

The optional module gives a host fixed worker and retained-job slot counts.
Create pools outside runtime/pool callbacks, before accepting requests. Each pool
is an independently bounded lane. The module starts no per-connection workers.
A zero allocator selects the process heap; custom allocators must be thread-safe
and survive all work, handles and cleanup. Caller job payload sizes/work memory
remain a host policy; slot bounds are not a global byte-budget implementation.

`submit(pool, &work, &notification, deadline)` transfers the two source owners
only on success and clears them. Full/stopped/expired/config rejection preserves
them. Work data and every transitive borrow must be independent of request memory.
Host dependencies stay alive through pool destruction and all job leases.
Notification is optional for explicit polling. A notified adapter must independently
retain/detach its target: a raw Task/request/runtime pointer is not a safe signal.

A Work function may block and may poll its borrowed cancellation context. It
must not retain that context. context.user_ptr is cleared; default allocation uses
the pool allocator. context.temp_allocator belongs to that single function call
and expires before result publication. Returned storage must belong to work.data.
Drop functions do bounded thread-safe memory cleanup, never external IO. They
may run on an owner or pool thread and always run outside internal locks.

`poll(handle)` exposes data only for completed success, borrowed until release.
Application failures can be represented by a completed job's own result; a failed,
cancelled or expired job exposes no partial result. Job completion is not response
delivery: hosts still check their original request deadline before using results.
A host with deadlines arms its own timer/wake; blocked workers do not gain an
extra hidden timer/executor thread. Poll can observe expiry before run returns.

`cancel` and `shutdown` notify terminal outcomes promptly without interrupting a
running function. `release` clears one logical handle and abandons result ownership.
A running function keeps its own data until completion; in-flight notifications
retain their independent signal until return. Copies of handles are aliases, not
extra references. Stale generation/epoch handles cannot control replacement jobs
while the Pool storage remains alive. Using a handle after freeing Pool is invalid.
Completed unclaimed results consume slots, bounding accumulation even with idle
workers. Stats report configured workers, slots, queued/running/retained/held jobs
and notification/disposal counts; notifications are not application deliveries.

Call shutdown, then join outside network/pool callbacks. Non-interruptible host
work can delay join; there is no thread killing or hard cancellation guarantee.
Joined results remain owned until released. Destroy refuses outstanding handles
or cleanup callbacks. Init/join/destroy have one externally serialized host owner;
they may not race other calls or free the Pool storage while it is in use.

Ten public real-heap tests pass strict ASan and TSan on Darwin arm64. They cover
retained-result capacity, stale generations/epochs, queued cancellation/expiry,
release inside notifications, blocked shutdown notification, network callback
lifecycle guards, all four fixed-array allocation failures and partial worker
startup rollback, independent saturated lanes, failure nonexposure, generation
retirement and concurrent submit/cancel/release/shutdown of 4,000 owned jobs.
The generation limit is injected into an idle slot only by the boundary test;
hosts must never mutate pool internals. Earlier missing shutdown wakeup reproduced
before its fix. These tests do not certify HTTP/Auth/application integration or
other platforms. The optional [signal](../signal/README.md) supplies retained,
detachable task notification ownership for adapters.

## Shared operation/connection/global budgets

`init` and `submit` retain their original callable procedure types. Select
`init_scoped(pool, config, scope)` and `submit_scoped(..., resources=scope,
unmanaged_bytes=...)` to participate in `core:sync/budget` accounting. A pool
retains its optional ancestor scope until destruction. A per-job scope must
include that ancestor in its parent path; unrelated or sibling scopes cannot
bypass the configured ceiling. Without a per-job scope, the pool scope is used.
Both zero means explicitly unmanaged compatibility, with existing fixed worker/
retained-slot limits still enforced; it is not a process-global implicit budget.

Every admitted scoped job owns one reservation through Queued, Running and Held
(completed unclaimed result/cleanup). These phase changes do not acquire another
quota. Cancellation and releasing a running/queued handle do not refund its job
or declared bytes. Actual work and notification disposal finish before the final
reservation is released. Scope owners, requests and runtimes may retire first.
Job usage remains observable through an independently retained ancestor scope.

`unmanaged_bytes` is an explicit host declaration of whole owned backing that
will be physically released by final work/notification cleanup. It must exclude
storage already charged by a managed allocator. Returning a buffer to an
unaccounted cache/pool is not physical release; account such pool backing through
its own managed allocator instead. Arbitrary host caches, C library internals and
unreported transitive pointers cannot be inferred from rawptr. This is requested
managed/declared backing accounting, not process RSS certification.

Scoped work automatically charges the full backing of its per-call temporary
arena, including pointer tables. That arena expires when Work.run returns. Scoped context.allocator uses the same individually-free managed backing;
persistent results must retain the allocator value used to create them until
final free. Allocation references keep it alive after Work.run returns. Unmanaged
legacy calls retain the configured pool allocator. Persistent inputs use a host-
owned managed allocator or a correct explicit retained-byte declaration. `resources(work_context)` borrows the job's
scope only while Work.run is active; retain it explicitly for another owner.

Resource_Limit, Resources_Closed and Invalid_Resources reject before source
transfer. Pool Full/Stopped and deadline errors remain distinct. Root/connection/
operation limits and their current/peak/rejection counters come from the shared
budget hierarchy. Configured worker/slot metadata remains separate: changing
resource allowances does not resize metadata or create a wait queue, thread,
implicit executor, retry, cancellation rollback or job replay.
