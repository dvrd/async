# async

A vendorable Odin library for bounded, stackless tasks and nonblocking TCP/UDP I/O.
It runs complete connection tasks on a shared worker pool. A socket belongs to a
task, and that task may resume on any worker. There is no dedicated I/O-thread
pool and no stack allocated for each suspended task.

Task-owned UDP uses the same workers, readiness and capacity budgets. See
[UDP.md](UDP.md) for bind/send/receive, datagram truncation, ownership, matching
core requirements and platform coverage.

The implementation was extracted from the validated unified scheduler. The
benchmark server now consumes this package; this package never imports the
benchmark, its protocol, or its configuration.

## Use in a project

Copy this directory into your project, for example:

```text
my-project/
  main.odin
  deps/async/
```

```odin
import async "deps/async"
```

In this Odin checkout the equivalent import is `import async "shared:async"`.
Only standard Odin collections are required. No compiler patch, code generator,
fiber library, HTTP library, TLS implementation, or benchmark files are needed.
Retain the adjacent [LICENSE](LICENSE) exactly as supplied. It currently matches
the parent Odin LICENSE, including its origin/alteration/notice restrictions;
this vendoring guidance introduces no new license or replacement notice.

Original extraction version: `0.1.0-dev`; its historical test compiler was Odin
`dev-2026-10:805dd0721`. That is not the current executable certification pair.
Use the parent [distribution guide](../../docs/WEBTOOLS_DISTRIBUTION.md) and
[toolchain evidence](../../ci/WEBTOOLS_TOOLCHAIN.md) for current compiler/Core
pairing, platform scope, supported consumer roots and upgrade provenance.

## Execution model

Each `Task` contains a `resume(data)` procedure and caller-owned persistent
state. The procedure returns:

- `Waiting`: suspend until I/O, a timer, `wake`, or cancellation makes progress
  possible. I/O procedures returning `Error.kind == .Pending` have already armed
  the readiness interest; return `Waiting`.
- `Yield`: put the task at the ready queue's tail while work remains.
- `Done`: finish permanently. The library removes I/O references and closes all
  sockets owned by this task before invoking its optional `on_done(data)` callback.

The scheduler prevents simultaneous execution of one task and coalesces duplicate
wakes. Workers take turns polling readiness and also check events periodically
under sustained runnable load. Callbacks are cooperative: do not block a worker
on ordinary socket calls, sleep, a mutex with long-held application work, or
`join`. Bound computation and return `Yield` when appropriate. The runtime cannot
preempt an arbitrary procedure.

Automatic local variables do not survive returning from `resume`. Keep partial
frames, offsets and other persistent application state in `Task.data`. A `defer`
in `resume` runs whenever that invocation returns, including `Waiting`; use
`on_done` for terminal application cleanup instead.

## Small task example

```odin
package main

import "core:fmt"
import async "deps/async"

Job :: struct { step: int }

advance :: proc(data: rawptr) -> async.Resume_Result {
    job := cast(^Job)data
    job.step += 1
    return .Yield if job.step < 10 else .Done
}

main :: proc() {
    rt: async.Runtime
    err := async.init(&rt, {workers=4, task_capacity=16, io_capacity=0})
    if err.kind != .None { fmt.eprintln(err); return }
    defer async.destroy(&rt)

    job: Job
    task := async.Task{resume=advance, data=&job}
    if err := async.spawn(&rt, &task); err.kind != .None { fmt.eprintln(err); return }
    if err := async.start(&rt); err.kind != .None { fmt.eprintln(err); return }
    if err := async.wait_idle(&rt); err.kind != .None { fmt.eprintln(err); return }
    // No producers can wake this finished task now.
    async.unregister(&rt, &task)
    async.shutdown(&rt)
    if err := async.join(&rt); err.kind != .None do fmt.eprintln(err)
}
```

`wait_idle` means no queued or executing tasks and no executing cleanup callbacks.
It does not mean that suspended connections or timers have finished, and it does
not prevent a later wake.

## TCP I/O

See [examples/echo](examples/echo/main.odin) for a complete TCP server with clean
shutdown. Run it from this checkout using:

```sh
./odin run shared/async/examples/echo
```

It prints a loopback port. Connect a client and send arbitrary bytes; the server
echoes them. Press Enter in the controller to cancel tasks, close sockets and join
workers. Its input read blocks the controller, not a pool callback.

The usual connection sequence is:

1. Initialize a `Task` and `register` it without queueing it.
2. `listen(&rt, &task, endpoint)` creates a task-owned listener, or
   `adopt(&rt, &task, native_socket)` attaches a TCP stream.
3. Finish filling application state, then `wake(&rt, &task)`.
4. Inside `resume`, call `accept`, `read` and `write`.
5. Account for returned byte counts. On `Pending`, return `Waiting`; on terminal
   errors, return `Done`; on exhausted application work budget, return `Yield`.

`accept` returns a caller-owned `net.TCP_Socket` on success. Register the child
connection task, then adopt that descriptor into it. **`adopt` consumes the native
descriptor even on failure**, closing it if adoption fails. Do not close or use a
native descriptor after handing it to `adopt`, and do not adopt an already-owned
descriptor a second time.

An owner must be registered and either waiting during setup or executing on the
calling worker. A task already queued or executing elsewhere cannot be modified
through adoption. This is why the socket setup example uses `register` followed
by `wake`, rather than `spawn`.

`read`, `write` and `accept` are called only by the owning task's `resume`.
Calls from other contexts return `Wrong_Task`. One task owns a socket's read and
write state; separate tasks performing concurrent reads/writes on one socket are
not supported. This is logical task ownership, not OS-thread affinity.
Maintain at most one pending I/O operation per socket. When it returns `Pending`,
return `Waiting` and resume that operation after the task wakes; do not arm a
second operation in the other direction on that same socket.

Read/write buffers are borrowed **only during the call**, even if it returns
`Pending`. The runtime retains no caller buffer pointer while waiting. Preserve
application data and partial-I/O offsets that the application itself still needs.
A read returning `Peer_Closed` reached EOF. A successful write may be partial;
advance the offset and continue. Empty buffers return zero with no error.

Socket handles include a generation and runtime epoch. A stale handle returns an
error and cannot close a reused descriptor or a socket in a reinitialized runtime.
Handles borrow the runtime; the `Runtime` object itself must remain alive.

`close` can be called by the owner. An outside caller may close a suspended socket,
which wakes its waiting task with `Closed`. Closing a socket while another worker
is executing its task returns `Task_Busy`; use task cancellation instead.
`set_option` and `bound_endpoint` serialize with socket cleanup.

## Deadlines and timers

`deadline_after(&rt, duration)` creates an absolute monotonic deadline scoped to
this initialized runtime. An empty `Deadline{}` disables an I/O deadline. Reuse
one deadline across repeated calls to bound a whole operation, or replace it
following progress to implement an inactivity timeout. A deadline from another
runtime returns an error.

```odin
n, err := async.read(socket, buffer[:], deadline)
if err.kind == .Pending do return .Waiting
if err.kind == .Timeout do return .Done
```

For a timer without a socket, call `sleep_until(&rt, deadline)` inside `resume`.
On `Pending`, return `Waiting`; following a wake, call it again with the same
deadline. It returns success once due. Timeouts can be delayed by long-running
cooperative callbacks; they are not real-time guarantees.

A positive `io_capacity` enables the event/timer backend. CPU-only runtimes with
`io_capacity=0` can execute and externally wake tasks, but future sleeps and socket
operations return `Unsupported`.

## Cancellation and shutdown

`cancel(&rt, &task)` requests cancellation and queues a suspended task. A queued
cancelled task terminates without another application invocation. A running
callback may observe `cancelled(&task)` and must eventually return. Its terminal
result is then enforced by the runtime. Cleanup runs once.

`shutdown` rejects new registrations, cancels all outstanding tasks, and wakes a
blocked poller. `join` waits for workers and cleanup callbacks. `destroy` performs
shutdown/join as necessary, closes remaining resources, and frees runtime storage.
Destroying before startup also closes owned sockets and runs terminal cleanup
without executing application callbacks.

Neither `resume` nor `on_done` may call `join`, `wait_idle`, `run` or `destroy`
on the same runtime; these calls return `Would_Deadlock` instead of self-waiting.
They may request `shutdown`.

A task without `on_done` remains registered after `Done` until explicitly
unregistered or the runtime is destroyed. `unregister` rejects running/queued
tasks; for a quiescent task it synchronously removes I/O references and closes
owned sockets, **without calling `on_done`**. It returns ownership to the caller.

Keep task/data storage at stable addresses while registered. Do not free a task
inside `resume`. Before freeing application state in `on_done` or following
`unregister`, stop any application-owned producer that could still call `wake`,
`cancel` or `task_state` with that pointer. The library quiesces its own socket and
timer references; it cannot invalidate arbitrary pointers held by application
threads.

## Configuration, allocation and context

`DEFAULT_CONFIG` uses one worker and capacities of 1024 tasks and 1024 sockets.
An explicitly supplied `Config` must fill workers/task_capacity/io_capacity; zero
is not an implicit default for omitted fields. Capacities include all application
tasks/listeners. Retiring callbacks keep their task capacity until cleanup ends.
Capacity exhaustion returns an error rather than expanding queues without bounds.

`start` creates the configured number of background workers. `run` instead uses
the caller as one worker, starts the remaining workers, and blocks until shutdown.
The latter includes the main thread in the worker budget.

The runtime's storage allocator defaults to `runtime.heap_allocator()`, and can
be supplied in `Config`. It must remain valid through destruction. Runtime arrays
are allocated at initialization or explicit reserve, and thread bookkeeping at
startup; readiness,
wake and socket-handle registration do not allocate after startup. Application
state/buffers are caller-owned and are not charged against these capacities.
Allocation and OS errors are returned with their causes where available.

Callbacks execute with a worker's context and the heap allocator as their default
allocator. The submitting caller's allocator/context is not captured per task.
The runtime restores worker context after `resume`/`on_done`. Use explicit saved
allocators for application data that was allocated elsewhere. Temporary allocator
storage and thread-local values must not be retained across suspension/migration.

Lifecycle operations (`init`, `start`/`run`, `join`, `destroy`) are serialized by
one controller. Stop external users before destroying runtime storage. Wake,
cancel and shutdown support concurrent producers while their inputs remain alive.
The runtime and registered tasks must not be copied after initialization.

## Platforms and current scope

- macOS/BSD: kqueue. macOS uses kevent64 at the syscall seam.
- Linux: epoll/eventfd.
- Other targets: CPU-only execution; enabling the I/O backend returns Unsupported.

The library currently provides TCP server operations, adopting already-connected
TCP sockets, timers and task execution. Async DNS, outbound connect, filesystem
I/O, UDP, channels, work stealing, and built-in TLS/HTTP are not provided. Protocol
implementations can run in task state machines; this package does not force a
protocol interface or imply compiler-generated async procedures.

macOS is the runtime-tested platform. Linux/FreeBSD and Windows CPU-only type
checks are recorded separately; a type check is not execution validation.

## Tests

```sh
ODIN="$PWD/odin" shared/async/check.sh
ODIN="$PWD/odin" shared/async/check.sh -sanitize:thread
ODIN="$PWD/odin" shared/async/check.sh -sanitize:address
ODIN="$PWD/odin" python3 shared/async/tests/vendor_project.py
```

Tests import only the public package, including actual TCP sockets, cancellation,
cleanup, timers, resource limits, allocator failures, and stale handles. The
existing comparison harness imports this same package and supplies separate
protocol/backpressure/adversarial validation.

## Growing runtime storage

`reserve(&runtime, Capacity{tasks=128, io=128})` grows bookkeeping while tasks,
producers and the I/O backend run. It never shrinks storage or changes workers.
`capacity(&runtime)` returns a synchronized capacity snapshot. Runtime init and
destroy still require exclusive lifetime ownership; these calls cannot race them.
A CPU-only runtime cannot enable an I/O backend through reserve.

The ready queue, socket slots and free-slot stack are allocated into temporary
storage. If any allocation fails, all staged storage is freed and both previous
capacities stay intact. Successful growth preserves queue order, socket indices
and generations, active waits and timers. It takes reactor then scheduler locks,
including allocation/copy time; allocators must be thread-safe and nonreentrant.
Existing buffers are freed after the swap. Allocation size overflow is rejected.

The async runtime does not choose an automatic admission policy: callers can use
fixed capacity or explicitly reserve more. Saba implements geometric growth at
80% occupancy with a configurable ceiling. Wake/read/write do not resize or
allocate bookkeeping implicitly, and request/response buffers remain caller-owned.

Numeric outbound TCP uses distinct begin/finish Connecting ownership on the same
runtime; see [CONNECT.md](CONNECT.md) for capability, deadline and lifecycle rules.
Hostname/DNS resolution remains separate.

Deadline polling follows armed work after growth; see [DEADLINES.md](DEADLINES.md) for indexing, dense traversal and reproducible diagnostics.

## Optional callback transports and TLS

`pin_current_task` binds an opt-in session to its current existing worker until
retirement. Ordinary tasks keep their movable FIFO behavior. `Task.on_cancel`
can drain accepted callbacks before Done; callers without it retain immediate
terminal cancellation. Neither hook creates workers or changes root imports.

The separate [connection adapter](connection/README.md) exposes core net callback
interfaces for existing client/server TLS. Keep its Executor and Task alive through
retirement; its independent Transport may be freed by raw close completion.
Configure credentials/trust/entropy outside callbacks and retain one original
runtime budget across phases. This does not supply Surf/Saba integration.

`sleep_until_earlier` composes current-task watchdogs without extending an
already armed earlier timer. The original `sleep_until` still replaces a timer.
I/O interests are unaffected, and the runtime clears prior timers before each
resume. Callback transports use the composing form so protocol and operation
deadlines can safely share one task.
