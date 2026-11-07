# Numeric outbound TCP

`begin_connect` starts a numeric TCP connection on the existing runtime. It does
not resolve hostnames, wait for readiness, pump another event loop, or create a
thread/task. DNS is separate work (OKAMI-142).

```odin
// Keep this state and its task at stable addresses until the task completes.
State :: struct {
    runtime: ^async.Runtime,
    task: ^async.Task,
    endpoint: net.Endpoint,
    connecting: async.Connecting_Socket,
    stream: async.Socket,
    started: bool,
}

resume :: proc(data: rawptr) -> async.Resume_Result {
    state := cast(^State)data
    if !state.started {
        pending, error := async.begin_connect(state.runtime, state.task,
            state.endpoint, async.deadline_after(state.runtime, time.Second))
        if error.kind != .None { return .Done }
        state.connecting = pending
        state.started = true
    }
    stream, error := async.finish_connect(state.connecting)
    if error.kind == .Pending { return .Waiting }
    if error.kind != .None { return .Done }
    state.stream = stream
    // Continue in a separate application phase using normal async.read/write.
    return .Done
}
```

The example finishes immediately after setup, so normal task retirement closes
the returned stream. A real protocol driver stores a phase and continues using
that stream without calling `finish_connect` again.

A successful begin means the runtime owns a **Connecting** descriptor, even when
the kernel connected immediately. Only successful finish returns an established
`Socket`; read/write/accept/UDP operations reject the Connecting kind before I/O.
Copies borrow the same generation-checked owner. Finishing consumes its state,
not its caller's value: old Connecting copies cannot close the established stream.
`close_connect` closes a still-Connecting owner and can wake a parked task;
`connect_bound_endpoint` queries its local endpoint. Runtime/task ownership,
fixed capacity and normal cancellation rules are the same as adoption.

The initial `Deadline` is retained in the 40-byte handle on 64-bit targets.
Finish can shorten it. The earliest selected cutoff also lives in the existing
slot's deadline field, surviving readiness, task resume and growth; later retries
or handle copies cannot extend it. Wrong epochs, malformed deadline arguments,
wrong owners, stale generations or an already-established kind do not alter or
close a live owner. Terminal network error, valid-owner timeout or cancellation
retires Connecting exactly once. The private slot remains 56 bytes on 64-bit
Darwin/Linux; no per-connect heap metadata, timer table or second I/O owner is
added.

These are cooperative operation deadlines. Begin rejects an already-expired
budget. A Pending finish arms the existing write readiness/timer; the task returns
Waiting and retries after wake. If application code neither calls finish nor
arms a wait, no background operation polls that socket on its behalf. Task
cancellation/retirement or runtime shutdown still closes owned descriptors.

`connect_supported()` is false when the native core capability is absent or the
platform is unsupported. Current native support is Darwin/Linux. The isolated
capability file uses procedure-local `using` solely to work around the supported
compiler's qualified `#defined(import.member)` lookup; no compiler changes or
caller build flags are required. Missing connect support does not disable
existing TCP or UDP. A CPU-only runtime cannot start a connection.

Known invalid owners, queued tasks and full capacity are rejected before native
setup. Adoption checks ownership/capacity again after setup to cover concurrent
changes; a failed adoption consumes/closes that newly created descriptor.

## Native primitive contract

`core:net.begin_tcp_connect(endpoint, options)` performs one nonblocking connect
and returns `(owned_socket, connected, error)`. On success the caller owns the
socket, whether already connected or pending. On failure no descriptor survives.
`poll_tcp_connect(socket)` uses zero-time poll plus SO_ERROR and never waits.
False/nil means still pending; true/nil means complete, still nonblocking.

Native poll retains caller ownership even on error. A terminal error consumes
SO_ERROR: close the socket and do not retry that error as a new completion query.
These primitives accept numeric endpoints only and leave existing dial APIs
unchanged. They do not imply TLS, peer authentication or application-byte delivery.

## Validation

The public socket corpus covers owned IPv4/IPv6 success/refusal, setup from the
running owner, readiness before/after parking, operation-kind guards, stale
handles, capacity, growth, cancellation and initial/shortened deadlines. An
internal regression models readiness arriving before an earlier cutoff and a
later task retry; it verifies the cutoff survives without being counted as an
armed waiter. The lifecycle fixture repeats success/refusal/elapsed/cancel and
records full-backlog outcomes with FD/heap checks and fixed worker counts.

```sh
odin test shared/async/tests -sanitize:address
odin test shared/async -sanitize:address
python3 shared/async/tests/connect_lifecycle.py --odin /path/to/odin
```

The lifecycle fixture is Darwin-specific; the socket/unit sources also compile
for Linux. Saturated queues can reset instead of leaving connects pending: a
printed timeout count is evidence only for the mode actually observed. An
elapsed budget before finish does not prove the armed pending-connect timeout
branch ran. No production load/performance, DNS or full outbound-client support
is claimed by this slice.
