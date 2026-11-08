# Bounded offload candidate — OKAMI-91, not integrated

This isolated candidate is not the completed issue. Saba's pre-header response
seam, retained/detachable delivery signal, Auth copied-snapshot adapter, actual
KDF/filesystem/database/provider lane gates and Mesa adaptation remain required.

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

Current narrow evidence: five public real-heap lifecycle regressions pass ASan and
TSan, including release-in-notification and shutdown while run is blocked. Earlier
missing shutdown wakeup reproduced before its fix. This does not yet establish
full kernel correctness or any HTTP/Auth/application acceptance. See ../../../NEXT91.md
in the preserved staging root for the complete acceptance and remaining work.
