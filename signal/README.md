# Detachable task notifications

`shared:async/signal` is an optional retained wake handle. Producers can notify a
registered task without retaining a raw `Task` or `Runtime` pointer. A signal does
not own or prolong either target: the task owner must detach it before freeing
its task, before its `on_done` returns, and before destroying its runtime.

Create on the target owner, then retain one reference per independent producer
before publishing it. Copies are aliases, not additional references. Each owner
releases its own reference once. A producer's reference must remain alive during
its `wake` call; releasing the same reference concurrently is unsupported.

`wake` briefly locks the signal, calls the scheduler's bounded wake operation,
and unlocks. Wakes coalesce, including a wake received before the current callback
returns `Waiting`. No user callback runs under the signal lock. `detach` clears
both pointers under that same lock, synchronizing with any in-flight wake. After
it returns, later wakes return false and cannot touch the former target. Detach
and release are idempotent for a cleared owner; detach alone does not release an
owned reference.

Call detach outside scheduler locks. The scheduler invokes `on_done` outside its
lock, so that callback is a valid final detach point. An adapter may detach sooner
when a request finishes but its connection task remains alive. The runtime owner
must still join/retire its tasks before destroying the runtime. The signal does
not cancel a job, drain producers, or deliver application results.

Two public tests pass strict ASan and TSan on Darwin arm64: 64 iterations keep a
concurrent producer running while real task and runtime heap allocations are
freed; a separate test verifies wake-before-suspension delivery and idempotent
detachment/release. These are shared-module results, not full Saba/Auth/Mesa or
OKAMI-91 acceptance.
