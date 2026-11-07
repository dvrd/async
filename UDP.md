# Task-owned UDP

UDP uses the same bounded I/O slots, generation-checked task ownership, readiness
poller and fixed workers as TCP. It adds no I/O owner, executor loop or suspended
task stack. A task may resume on another worker; only that running task may use
its datagram socket. Runtime capacity growth preserves existing socket handles.

Register a task, then call `bind_udp(runtime, task, endpoint)` or `adopt_udp`
with a caller-owned native UDP descriptor. As with TCP adoption, adoption
consumes the descriptor on success **and failure**. Initialize the task's handle
before waking it. `udp_bound_endpoint` returns the chosen port after binding
port zero. Runtime/task completion closes owned UDP sockets before `on_done`.
`close_udp` permits the same suspended-socket/external-close rules as TCP.

`receive_udp(handle, dst, deadline)` reads exactly one message and returns its
copied byte count and source endpoint. `dst` must be nonempty. A zero-byte
successful receive is an actual empty UDP datagram, not EOF. If the packet does
not fit, `Datagram_Truncated` returns the copied prefix and source; the remainder
is discarded. Never pass truncated packets to a QUIC decoder as complete input.

`send_udp(handle, peer, src, deadline)` sends exactly one complete message,
including zero bytes. The portable payload limit is 65,507 bytes; jumbograms are
not supported. Invalid sizes/endpoints fail before I/O. A short successful native
send is surfaced as `Partial_Datagram`; it is never resumed as a second message.
UDP delivery, ordering and remote receipt remain unguaranteed.

Both calls borrow buffers only while running. `Pending` retains **no pointer**
and means no message was transferred; return `Waiting`, then retry the complete
operation on resume. Caller state must preserve any payload needed for a later
retry. Absolute runtime deadlines, cancellation and stale-handle checks match
TCP. Cancelling an already parked task performs terminal cleanup without
another resume invocation. No generic retry or connection-level policy is added.

## Native primitives and nbio audit

The implementation reuses `core:net` primitives and the current async reactor.
`core:nbio` already has UDP operations and peer addresses, but its thread-local
owner/completion model cannot be directly inserted into migrating tasks without
a separate ownership bridge. Its Darwin `recvv` also ignores `msg_flags`, so it
does not provide the required truncation guarantee. No duplicate kernel poller
or UDP-specific backend was added to this runtime.

The paired core fixes use Darwin/POSIX `recvmsg` truncation flags, preserve the
Linux peer on `Excess_Truncated`, and make Darwin/POSIX send use one `sendto`
including empty payloads. Previous Darwin behavior silently omitted empty
sends and silently truncated oversized receives. Both defects were reproduced
against the unchanged core and pass against the fixed core. Exported existing
native procedure signatures remain unchanged.

Runtime UDP support is scoped to Darwin/Linux. Other platforms return
`Unsupported`; TCP's existing platform support is unchanged. A matching core
with these native datagram fixes is required. `udp_supported()` probes the
native capability without I/O. With an older core, bind returns `Unsupported`
before opening a socket and adoption returns `Unsupported` after closing its
consumed descriptor. Existing TCP remains usable. A clean older-core consumer
exercises this fallback as well as TCP initialization.

The capability probe is isolated in `udp_capability.odin`: the supported
compiler's qualified `#defined(import.member)` checks the import declaration
scope, so that one procedure uses unqualified lookup with the existing
`using-stmt` feature. No compiler code, installation or caller build flags are
changed. Replace this narrow workaround when qualified lookup is corrected.

On tested Darwin arm64, Waiter remains 56 bytes, Runtime 328, Socket 24 and Task
120 before/after UDP: the kind bit occupies existing padding. These are struct
measurements, not RSS or a claim that application datagram buffers are free.

## Verification and limits

The shared async suite has 28 tests (21 prior plus seven UDP), with owned local
IPv4/IPv6 peers, empty/truncated packets and subsequent-message boundaries,
multiple peers, bursts before/after parking, one/four workers, cancellation,
deadlines, capacity growth/rejection, stale handles and explicit rejection of
UDP handles by TCP operations. Two native core regression cases cover empty
sends and truncation/source behavior. The Mesa runtime runs the same seven UDP
tests through its own local source adaptations.

The kernel did not deterministically produce send-side `Would_Block` or partial
UDP sends in these fixtures; those defensive branches are not claimed as
executed. No QUIC connection, real network peer interoperability, throughput,
RSS or Linux runtime certification is implied. Callbacks remain cooperative.
