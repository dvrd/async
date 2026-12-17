# Facade error model

> Sections 1-3 describe the model as it is: errors are unions of causes, as
> Odin's own packages report them (the root wave of the error change).
> Sections 4 and 5 are the task-affinity and teardown rules, unchanged.
> Sections 6-8 are history: plan 036's change list, decisions and result,
> written for the struct model that came before (an `Error` struct with a
> `kind` and cause fields, and `*_Failure` report structs); read them for why
> a condition has the value it has. docs/migration.md lists the changes for
> consumers.

The root package (`shared:async`, `src/*.odin`) returns one `Error` from
every facade: transport, HTTP/1.1, HTTP/2, HTTP/3, websocket, the unified
server and client, coding, exchanges, deferred work, the offload pool and
signals.

```odin
// shared:async/runtime
Error :: union #shared_nil {
	General_Error,                // the runtime's own causes
	net.Create_Socket_Error, net.Dial_Error, net.Listen_Error, net.Accept_Error,
	net.Bind_Error, net.TCP_Send_Error, net.UDP_Send_Error, net.TCP_Recv_Error,
	net.UDP_Recv_Error, net.Socket_Info_Error, net.Socket_Option_Error,
	net.Set_Blocking_Error, net.Shutdown_Error,
	net.Connection_Error,         // core:net's, as it reported them
	runtime.Allocator_Error,      // an allocator's
	Platform_Error,               // a system call's errno (posix.Errno, linux.Errno)
}

// shared:async (src/errors.odin)
Error :: union #shared_nil {
	General_Error, <the runtime's core:net enums>, net.Resolve_Error,
	mem.Allocator_Error, Platform_Error,
	HTTP_Error, HTTP2_Error, H2_Error_Code, Coding_Decode_Error,
	Budget_Scope_Error, WS_Upgrade_Error,
	TLS_General_Error, TLS_Protocol_Error, TLS_Client_Error, TLS_Hello_Error,
	TLS_Record_Error, TLS_Handshake_Error, TLS_Authentication_Error,
	TLS_Cert_Pool_Error, TLS_Server_Handshake_Error, TLS_IO_Error,
	Certificate_Error, x509.Error,
}
```

The variant says where the error came from and its value says what: there is
no `kind` field and no member that only says to read another field. A
failed allocation is the allocator's own `mem.Allocator_Error`, a system
call's failure its `Platform_Error`, and a socket call's failure the cause
core:net reported, exactly: `net.Dial_Error.Network_Unreachable` from a
connect stays that value up to the caller, as Go keeps `ENETUNREACH` inside
its `OpError`. `nil` is no error, and every enum's `None` is `nil`.

core:net's causes are its per-call enums, listed in the unions one by one
rather than as `net.Network_Error`: a nested union's values cannot be
compared with the outer union's at all, while its member names still make
bare names ambiguous; listed flat, each compares as itself. They are the
enums of the calls the runtime and the facades make; a resolver's
`DNS_Error`, `Parse_Endpoint_Error` and `Interfaces_Error`, which none
produces, are not variants (`error_from_net` below). core:net repeats 14
of its 40 names across its enums (`Timeout` in six, `Network_Unreachable`
in twelve), so its causes are written with their enum, as all Odin code
writes them: `err == net.Dial_Error.Refused`.

`General_Error` holds only events of this library, never a copy of one
core:net reports, and none of its names repeats one of core:net's (the
members renamed for that are listed in section 1). Go's sentinels name them:
`EOF` (io.EOF), `Handle_Closed` (net.ErrClosed), `Deadline_Exceeded`
(os.ErrDeadlineExceeded), `Host_Cancelled` (context.Canceled),
`Unsupported_Operation` (errors.ErrUnsupported).

The root's `General_Error` is the runtime's (`General_Error ::
rt.General_Error`), so the checks a caller makes most read the same at every
layer:

```odin
if err == .Pending { return .Waiting }
if err == .EOF || err == .Handle_Closed || err == .Peer_Reset { ... }
if async.is_timeout(err) { ... }          // any deadline, ours or core:net's
if err == net.Dial_Error.Network_Unreachable { ... }
if err != nil { fail(err) }
if code, system := err.(async.Platform_Error); system { ... }
```

Odin resolves `err == .X` only when exactly one variant names `X`. In the
root's union `Invalid_Config` and `Already_Initialized` are also names of a
capsule's enum (`HTTP_Error`, `TLS_Client_Error`, ...) and are written
`General_Error.Invalid_Config`. Every other `General_Error` member compares
bare.

Two category procedures read across the variants, as Go's
`net.Error.Timeout()` and core:os's `is_platform_error` do; each exists for
the root's `Error` and, in `shared:async/runtime`, for the runtime's:

- `is_timeout(err)`: `General_Error.Deadline_Exceeded`, every core:net
  `Timeout` (dial, accept, TCP and UDP send and receive), and at the root
  `HTTP_Error.Deadline_Failed`, `H2_Error_Code.Settings_Timeout` and
  `TLS_IO_Error.Handshake_Timeout`. The HTTP/1.1 facades and the resolver
  use it where they tell a deadline from another failure.
- `is_network_error(err)`: any core:net cause. The server's accept policy
  and the resolver's per-server failure use it, and so do the suites that
  check "a network error" without naming one.

The runtime's procedures that the root re-exports (`init`, `spawn`, `read`,
`accept`, `listen`, ...) return the runtime's union, which the root names
`Runtime_Error`. A runtime union does not convert into the root's by itself:
`error_from_runtime(e)` gives the same value in the root's union, and the
facades call it where they hand a runtime error on.

## 1. One value per condition

A condition has one value, whichever facade reports it. The handle's calls
return the value of the second column; the handle's `*_failure` returns the
most specific cause behind it (section 2), the third column.

| # | Condition | The calls return | `*_failure` returns |
| --- | --- | --- | --- |
| 1 | Bad argument or config value from the caller (nil pointer argument, value out of range, deadline of another runtime, payload over a per-call limit the caller controls, text that is not UTF-8) | `General_Error.Invalid_Config` | the encoder's `HTTP_Error` or `WS_Upgrade_Error` when one judged it |
| 2 | Invalid handle: never begun, destroyed, zeroed, stale id, Stream already handed to `stream_connection` | `.Not_Initialized` | the same |
| 3 | Begin on a live handle | `General_Error.Already_Initialized` | the same |
| 4 | Wrong phase: the call is never valid in the handle's state (write after finish, read before the head, respond twice, finish short of `content_length`, complete before the body was taken, I/O on a Stream still handshaking) | `.Wrong_Phase` | the same; `HTTP_Error.Invalid_Content_Length` for an exchange finished short |
| 5 | Wrong task (section 4) | `.Wrong_Task` | the same |
| 6 | Local policy refused (the address policy refused every address; a websocket upgrade refused and already answered) | `.Policy_Refused` | `WS_Upgrade_Error` for an upgrade; its HTTP status is `ws_dial_status` |
| 7 | A bound was reached: input over a configured limit, a fixed table full, the resolver busy | `.Capacity` | `HTTP_Error` (`Body_Oversized`, `Header_Oversized`, `Too_Many_Informational`, ...), `Coding_Decode_Error` (`Decoded_Limit`, ...) |
| 8 | A budget refused (`Limit_Exceeded`, `Closed`, `Depth_Exceeded`, `Overflow`; a `Foreign_Root` scope is row 1) | `.Capacity` | the `Budget_Scope_Error`, a plain `make`'s refusal included |
| 9 | A real allocation failure | the allocator's `mem.Allocator_Error` (never hard-coded where the allocator's value reaches the facade; a capsule that reports only `.Allocation_Failed` without it, the body decoder and the budget, is reported as `Out_Of_Memory`, the one value such a failure has) | the same |
| 10 | No room now, and the facade wakes the caller when room opens | `.Pending` | nil (not a failure) |
| 11 | The peer reset the stream (HTTP/2 `RST_STREAM`, HTTP/3 stream reset) | `.Peer_Reset` | the same; the peer's code is `h2_exchange_peer_code`, `h2_tunnel_peer_code`, `h3_exchange_peer_code`, `h3_tunnel_peer_code`, `client_exchange_peer_code` |
| 12 | The peer ended its side cleanly (a socket or Stream at its end, END_STREAM, GOAWAY, a Close frame, an early final response) | `.EOF` | the same; a GOAWAY's code is `h2_client_peer_code` / `h2_server_peer_code`, and a request the server did not process says so through `*_not_processed` |
| 13 | Local cancel | `.Host_Cancelled` | the same |
| 14 | Local close (this side closed, shut down or destroyed the handle or its parent) | `.Handle_Closed` | the same |
| 15 | A deadline passed | `.Deadline_Exceeded`, or core:net's own `Timeout` where core:net reported it (a TLS dial); `is_timeout` takes both | the same, or the engine's `H2_Error_Code.Settings_Timeout` for HTTP/2's settings deadline |
| 16 | TLS configuration rejected locally (trust roots, certificates, the server name, the ALPN set) | `General_Error.Invalid_Config` | the TLS cause (`TLS_General_Error`, `TLS_Client_Error`, `TLS_Cert_Pool_Error`, `Certificate_Error.No_Certificates`, ...); a leaf that expired, is not valid yet or does not allow its use is x509's (`x509.Error.Expired`) |
| 17 | TLS certificate or handshake failure (an alert, a certificate the roots do not trust, no ALPN overlap) | `net.Connection_Error.Protocol_Failed` | the TLS cause: `TLS_Protocol_Error.Bad_Certificate`, `TLS_Authentication_Error`, ... |
| 18 | Feature not supported | `.Unsupported_Operation` | the same |
| 19 | Invalid peer data (a malformed frame or head, a framing conflict, a coding error, a truncated body, a bad handshake answer) | `net.Connection_Error.Protocol_Failed` | the HTTP-level reason (`HTTP_Error`), the decoder's (`Coding_Decode_Error`), the HTTP/2 engine's (`H2_Error_Code` of the violation, `HTTP2_Error`) or the upgrade's (`WS_Upgrade_Error`) |
| 20 | Transport or system failure | core:net's cause as it reported it (`net.Dial_Error.Network_Unreachable`, `net.TCP_Recv_Error.Connection_Reset`, ...) / the `Platform_Error` | the same |
| 21 | Internal contract fault (a bridge fault, a capsule refusing what the facade built) | the `net.Connection_Error` naming the fault (`Invalid_Connection`, `Invalid_Operation`, `Invalid_Count`) | the same |

The offload pool's refusals follow the table: a full pool, the abandoned
limit and an exhausted pool identity are `.Capacity` (row 7), a budget's
refusal `.Capacity` (row 8), a stale handle `.Not_Initialized`, join or
destroy out of order `.Wrong_Phase`, a submit after shutdown `.Handle_Closed`,
a deadline already past `.Deadline_Exceeded`, and a blocking call from a
worker or a pool callback `.Would_Deadlock`, as the runtime's `run` reports
it. `offload_stats` tells the `.Capacity` causes apart.

`.Pending` keeps its runtime meaning everywhere: not ready yet, return
`.Waiting` and the named wake runs you again. A facade that cannot arm a wake
for "no room" returns `.Capacity` (row 7), never `.Pending`.

### The `General_Error` members renamed for core:net

Listing core:net's enums flat put eight of the runtime's names beside the
same names of core:net. Each was decided by what its producers report:

| Was | Producers | Event | Now |
| --- | --- | --- | --- |
| `Peer_Closed` | a runtime socket read at its end (core:net's `recv_tcp` returns 0 bytes and no error); a Stream at its end, TCP or TLS (`close_notify`); an HTTP/1.1 body at its end; an HTTP/2 or HTTP/3 stream the peer finished; GOAWAY; a websocket Close | the peer finished what it sent (Go's io.EOF) | `EOF`. core:net's own `Connection_Error.Peer_Closed` stays itself at `error_from_net`; a Stream reports it as `.EOF`, undoing the bridge's translation |
| `Closed` | a socket, Stream, exchange, client or session used or ended after this side closed, shut down or destroyed it | use after a local close (Go's net.ErrClosed) | `Handle_Closed`; core:net's `Connection_Error.Closed` stays itself |
| `Cancelled` | a task's cancel, `*_cancel`, an offload's or the resolver's cancel | the host cancelled (Go's context.Canceled) | `Host_Cancelled`; core:net's `Connection_Error.Cancelled` stays itself |
| `Timeout` | the reactor's, the sockets', the resolver's and every facade's deadline | this library's deadline (Go's os.ErrDeadlineExceeded) | `Deadline_Exceeded`; core:net's `Timeout` members stay themselves; `is_timeout` takes all |
| `Invalid_Socket` | a socket handle the reactor does not hold, or one of another kind | the runtime's handle is not a socket it can use | `Bad_Socket`; core:net's `Socket_Option_Error.Invalid_Socket` is the OS's |
| `No_Progress` | a socket send that wrote nothing and reported no error | the event core:net names `Connection_Error.No_Progress` | removed: the runtime returns `net.Connection_Error.No_Progress` |
| `Refused` | the address policy, a refused websocket upgrade | a local policy refused | `Policy_Refused`; a peer refusing a connection is `net.Dial_Error.Refused` |
| `Unsupported` | no I/O backend, a feature the platform, the protocol or the peer lacks | an unsupported operation (Go's errors.ErrUnsupported) | `Unsupported_Operation`; core:net's `Dial_Error.Unsupported` stays itself |

### `error_from_net`, `error_from_tls` and `error_from_runtime`

`error_from_net` unpacks a `net.Network_Error` into the root's flat variant,
nothing more: every cause stays the value core:net reported. A resolver's
`DNS_Error` or `Parse_Endpoint_Error`, which no facade produces, is
`Resolve_Error.Unable_To_Resolve`, and an `Interfaces_Error`
`Connection_Error.Invalid_Operation`. The runtime's `network_error` does the
same for its union.

The Stream is the one place that turns core:net values back into the
runtime's. The TLS engine reports the transport through the connection
bridge, which made core:net values out of the runtime's own events
(`connection_translate`), so `stream_net_error` undoes exactly that:
`Connection_Error.Peer_Closed`, `.Closed`, `.Cancelled` and a TCP
`Timeout` are `.EOF`, `.Handle_Closed`, `.Host_Cancelled` and
`.Deadline_Exceeded`, as a TCP Stream reports them.

`error_from_tls` gives the value a facade's call returns for a TLS error:

| TLS error | Value |
| --- | --- |
| `General_Error.Invalid_Config`, `.Invalid_Input`, `.Invalid_Trust_Roots`, `.Invalid_SNI_Hostname`; a `Certificate_Error` not in the next row | `General_Error.Invalid_Config` |
| `Certificate_Error.Certificate_Closed` / `.Busy` / `.Too_Many_Generations`, `.Identity_Exhausted` | `.Handle_Closed` / `.Wrong_Phase` / `.Capacity` |
| `General_Error.Deadline_Unsupported`, `.Nonblocking_Socket` | `.Unsupported_Operation` |
| `General_Error.Invalid_State` | `.Wrong_Phase` |
| `General_Error.Limit_Exceeded` | `.Capacity` |
| `General_Error.Address_Refused` | `.Policy_Refused` |
| `General_Error.Name_Resolution_Failed` | `net.Resolve_Error.Unable_To_Resolve` |
| `General_Error.Cancelled` | `.Host_Cancelled` |
| `General_Error.Clock_Unavailable`, `.Failed_Key_Share_Generation` | the `TLS_General_Error` itself (no errno exists) |
| `General_Error.Early_Data_Rejected`, every `Protocol_Error` alert except `Close_Notify` | `net.Connection_Error.Protocol_Failed` |
| `Protocol_Error.Close_Notify`, `io.Error.EOF` | `.EOF` |
| `io.Error.Unexpected_EOF`, other `io.Error` | `net.Connection_Error.Protocol_Failed` |
| `runtime.Allocator_Error`, `net.*` | itself; `error_from_net` (a Stream's: `stream_net_error`) |

`error_from_runtime` is the identity on the runtime's four variants.

### `connection_translate` keeps the runtime cause

The connection bridge reports core:net errors to the TLS engines, so it
turns a runtime error into one: `.EOF`, `.Handle_Closed` and `.Host_Cancelled`
into `Connection_Error.Peer_Closed`, `.Closed` and `.Cancelled`,
`.Deadline_Exceeded` into the socket call's timeout, a core:net cause into
itself, and anything else (a `Platform_Error`, an allocator's error, `.Wrong_Task`, ...)
into `TCP_*_Error.Unknown`. The bridge keeps that untranslated runtime error
(one per connection, first wins), and the Stream returns it instead of
`Unknown` (`stream_net_error`). A failed close reports `Close_Failed` and keeps
its error in the same slot.

### Budget refusals are told apart from out-of-memory

The budget allocator turns a scope's refusal into `mem.Out_Of_Memory`, so a
`make` through a budget binding cannot tell the two apart. Facade allocations
charged to a budget use `budget_allocate`/`budget_reserve`, which return
`Budget_Error` (the package's union) / `Budget_Scope_Error`, and translate by
the variant (`budget_allocator_failure`): a `Budget_Scope_Error` refusal
(`Limit_Exceeded`, `Closed`, `Depth_Exceeded`, `Overflow`) is `.Capacity`
with the `Budget_Scope_Error` as the failure's cause, `Foreign_Root` and
`Invalid_*` are `General_Error.Invalid_Config`; a `mem.Allocator_Error` is
itself; a `Budget_Allocator_Error` is mapped (`Invalid_*` to
`.Invalid_Config`, `Overflow` to `.Capacity`, `Unsupported_Mode` to
`.Unsupported_Operation`). A plain `make` through a budget allocator stays possible only
where the facade reads `budget_stats(binding).rejected` before and after
(`allocation_failure`), so the refusal is `.Capacity` and out of memory the
allocator's own error.

## 2. One failure accessor per handle

Every handle that can fail has one accessor that returns the root's `Error`:
the most specific cause it knows, which is the value the handle's calls
return when nothing more specific is known.

```odin
h1_exchange_failure :: proc(x: ^H1_Exchange) -> Error
```

- **nil** while the handle has not failed, including before begin.
- **Valid from the first failure until `*_destroy`**, first failure wins.
  Reading it does not clear it.
- **Valid after a failed begin.** A begin that fails leaves the handle in a
  failed state that holds only its failure: `*_failure` reads it,
  `*_destroy` zeroes it, and a new begin starts over.
- **Callable from the owning task, or with no task running** (section 4).

The cause is chosen in this order: a budget's refusal (`Budget_Scope_Error`),
the body decoder's error (`Coding_Decode_Error`), the HTTP-level reason
(`HTTP_Error`; its `IO_Failed` and `Deadline_Failed` only repeat the Error
and are skipped), the HTTP/2 engine's (`HTTP2_Error`, `H2_Error_Code`), the
TLS failure behind the connection (`tls_cause`: a TLS area enum, an alert, a
`Certificate_Error`),
what HTTP/3's capsule said beyond the Error (`.Certificate` is
`TLS_Protocol_Error.Bad_Certificate`, `.Body_Limit` is
`HTTP_Error.Body_Oversized`), else the Error itself.

What is not a cause is not in the Error. A fact about the failure has an
accessor of its own, named for the fact:

| Handle | Failure | Facts |
| --- | --- | --- |
| `Stream` | `stream_failure(s)`: the TLS cause, else its Error | `stream_dns_status(s) -> DNS_Status`: a dial's resolver status |
| `H1_Exchange` | `h1_exchange_failure(x)` | |
| (a request, unsent) | `h1_exchange_check(request, content_length)`: the `HTTP_Error` of the rule it breaks, nil when it would encode | |
| `H1_Server` | `h1_server_failure(c)` | |
| `H2_Client` | `h2_client_failure(c)` | `h2_client_peer_code(c) -> u32`: the server's GOAWAY code; `h2_client_peer_debug(c) -> []u8`: its debug data, the first 256 octets, for logs; `h2_client_sent_code(c) -> u32`: the code the client queued in its own GOAWAY when it ended the connection for the server's violation (ENHANCE_YOUR_CALM for a flood), zero when it queued none or NO_ERROR; the GOAWAY may not have reached the server when the transport failed; `h2_client_failure` still says why as an Error (`.Protocol_Failed` for a flood) |
| `H2_Exchange` | `h2_exchange_failure(x)` | `h2_exchange_peer_code(x) -> u32`, `h2_exchange_not_processed(x) -> bool` |
| `H2_Server` | `h2_server_failure(s)`; while it runs, the budget's refusal of a request's allocation that the connection survived | `h2_server_peer_code(s) -> u32`: the peer's GOAWAY code |
| `H2_Tunnel` | `h2_tunnel_failure(t)`: `.Peer_Reset` or `.Handle_Closed` | `h2_tunnel_peer_code(t) -> u32` |
| `H3_Exchange` | `h3_exchange_failure(x)` | `h3_exchange_peer_code(x) -> u64`, `h3_exchange_not_processed(x) -> bool` |
| `H3_Client_Tunnel` | `h3_tunnel_failure(t)` | `h3_tunnel_peer_code(t) -> u64`, `h3_tunnel_not_processed(t) -> bool` |
| `H3_Server` | `h3_server_failure(l)` | |
| `WS_Dial` | `ws_dial_failure(d)` | `ws_dial_status(d) -> HTTP_Status`: the answer's HTTP status |
| `WS_Session` | `ws_session_closed(s) -> (WS_Close, bool)`; `WS_Close.error` follows section 1 | `WS_Close`'s reason, codes, status, frame, message, upgrade and budget |
| `Client_Exchange` | `client_exchange_failure(x)` | `client_exchange_failure_protocol(x) -> Protocol`, `client_exchange_fallback_failure(x) -> Error` (HTTP/3's failure when the request fell back to TCP), `client_exchange_peer_code(x) -> u64`, `client_exchange_not_processed(x) -> bool` |
| `Server` | `server_failure(s)`: the listener's fatal accept error or the HTTP/3 listener's failure, the first | |
| `Server_Request` | `request_failure(r)`: why `request_reset` is true | |
| `Body_Encoder` | `body_encoder_failure(e)` | |

The client handles keep their failure as a record, `Client_Failure_Detail`,
`H2_Failure_Detail` and `H3_Failure_Detail`: the terminal `Error` beside each
layer's reason. `client_exchange_detail`, `h2_exchange_detail`,
`h3_exchange_detail` and `h3_tunnel_detail` return it (zero when there is
none; `name` is the accessor's own name for the task check), and
`*_failure_cause` picks the cause out of it. They are internal-tier helpers
behind `*_failure`, `*_peer_code` and `*_not_processed`; a host reads those.

## 3. The capsules' errors at the root

A capsule reports an error as Odin's own packages do: one union per package,
`Error :: union #shared_nil { ... }`, its areas each an enum, no member that
only says to read another field.

| Package | Union | Variants | At the root |
| --- | --- | --- | --- |
| `runtime` | `Error` | `General_Error`, core:net's per-call enums, `runtime.Allocator_Error`, `Platform_Error` | `Runtime_Error`; `General_Error` and `Platform_Error` are the root's own |
| `owned` | `Error` | `Owned_Error`, `mem.Allocator_Error` | `Owned_Chunk_Error` (the union `owned_allocate`, `owned_copy_bounded` and `owned_take_dynamic` return), `Owned_Error` |
| `budget` | `Error` (the scope procedures return `Scope_Error` alone) | `Scope_Error`, `Allocator_Error`, `mem.Allocator_Error` | `Budget_Error`, `Budget_Scope_Error` (listed), `Budget_Allocator_Error` (mapped) |
| `http` | `Error` | `HTTP_Error`, `mem.Allocator_Error` | `HTTP_Parse_Error` (the union `http_url_parse` and `http_alt_svc_parse` return), `HTTP_Error` (listed) |
| `http/hpack` | `Error` | `HPACK_Error`, `mem.Allocator_Error` | none (no root procedure reports it) |
| `http/v2` | `Error` | `HTTP2_Error`, `Error_Code`, `mem.Allocator_Error`, `budget.Scope_Error` | `HTTP2_Error`, `H2_Error_Code` (listed) |
| `http/v3` | `Error` | `HTTP3_Error`, `Error_Code` | none: the root reports the client's `Client_Error` (`H3_Client_Error`, mapped) |
| `websocket` | `Error` (frame and upgrade return their enum alone) | `Message_Error`, `mem.Allocator_Error` | `WS_Error` (`WS_Close.message`), `WS_Upgrade_Error` (listed), `WS_Frame_Error`, `WS_Message_Error` |
| `compress` | `Error` (the step decoders return `Decode_Error` alone) | `General_Error`, `Brotli_Error`, `io.Error`, `runtime.Allocator_Error` | `Coding_Decode_Error` (listed) |
| `tls` | `Error` | see below | `TLS_Error`; the area enums `TLS_*_Error` and `Certificate_Error` (listed) |

The root lists a capsule's enum in its own `Error` when a `*_failure` reports
it as a cause and none of its member names is a `General_Error` name other
than `Invalid_Config` and `Already_Initialized`. An enum whose names clash
is mapped onto the root's values where the facade translates (`h3_client_error`,
`error_from_tls`, `budget_allocator_failure`, `server_exchange_error`):

- `H3_Client_Error` has `Capacity` and `Peer_Reset`: mapped (row 7, 11, 12,
  13, 15; `.Certificate` and `.Body_Limit` as section 2 says).
- `Certificate_Error` is listed. Its `Capacity` is `Too_Many_Generations`
  (Go's limit names: TooManyIntermediates, TooManyConstraints), so it
  shadows no `General_Error` name.
- `x509.Error` is listed as core:crypto/x509 names it, as `net`'s and
  `mem`'s causes are: a condition has one owner and the others reuse it, as
  Go's crypto/tls wraps crypto/x509's error rather than declaring its own
  "expired". A certificate that does not parse, and a leaf that expired, is
  not valid yet, carries an unhandled critical extension or does not allow
  its use, are its `Malformed`, `Expired`, `Not_Yet_Valid`,
  `Unhandled_Critical_Extension` and `Incompatible_Usage`. None of its names
  is a `General_Error` name; `Malformed` and `Allocation_Failed` are names of
  `Coding_Decode_Error` too and take their type there.
- `Budget_Allocator_Error` is the allocator's own refusal: mapped, as before.
- `HTTP2_Error` shares `Closed`, `Invalid_Config`, `Limit_Exceeded` and
  `Invalid_Input` with other variants (core:net's `Connection_Error.Closed`
  among them): it is listed and those members take its type
  (`HTTP2_Error.Closed`).
- `HPACK_Error`, `HTTP3_Error` and HTTP/3's `Error_Code` reach no root
  procedure's result, so they have no variant.

The root's `Error` holds enums only, never a capsule's union: a lower union
does not convert into it, so each is unpacked once where the facade
translates it (`http_cause`, `http2_cause`, `tls_cause`,
`budget_allocator_failure`, `error_from_runtime`).

A procedure the root declares returns `Error`. An alias of a capsule's
procedure (`budget_*`, `owned_*`, `http_url_parse`, `cert_pool_*`,
`certificate_*`, ...) keeps its capsule's types, as section 1 of
docs/naming.md keeps their verbs; each such union has a root name.

### The TLS error is one union

Package `tls` has one error type, `tls.Error` (`TLS_Error`), a
`union #shared_nil` as in the fork's `core:crypto/tls`, and every procedure
of the package that reports an error returns it. A cause is an enum member
whose enum starts with `None`; no procedure returns a struct of the shape
`{kind, cause...}`.

- Each enum is one area, and a cause has one name in the package:
  `General_Error` (what has no area: `Invalid_State`,
  `Destination_Undersized`, `Clock_Unavailable`, ...), `Protocol_Error`
  (alerts), `Client_Error` (the Config), `Hello_Error` (ClientHello,
  ServerHello, HelloRetryRequest), `Record_Error` (reading, opening and
  sealing records), `Handshake_Error` (messages, key schedule, Finished,
  QUIC), `Authentication_Error` (Certificate, CertificateVerify,
  ServerKeyExchange), `Cert_Pool_Error` (trust roots), `Server_Handshake_Error`,
  `IO_Error` and `Certificate_Error` (a chain or key, or a `Certificate`
  refusing a call). No member name repeats across them, so
  `return .Invalid_State` and `err == .Verification_Failed` need no enum.
  The exceptions are names a library's enum in the union also has:
  `General_Error.Cancelled` (`net.Connection_Error`), `io.Error.Closed` and
  `io.Error.No_Progress`, and every member of `runtime.Allocator_Error`.
- The library causes are variants too: `net.Network_Error` (the transport;
  `Connection_Error.Peer_Closed` is an end of stream without close_notify),
  `os.Error`, `x509.Error`, `pem.Error`, `runtime.Allocator_Error`,
  `io.Error`.
- The procedures of the facade (`dial`, `handshake`, `read`, `write`,
  `conn_error`, `async_failure`, the Socket, the server and QUIC entry
  points, the trust roots) return the first seven variants, the error as
  upstream's client names it; the `certificate_*` procedures, and a server
  handshake whose certificate could not be used (or that had none to serve),
  return `Certificate_Error`. The table above covers exactly those;
  `error_from_tls` treats any other variant as a protocol failure. The
  engine procedures under them return the cause as they found it, and the
  facade translates (`handshake_error`, `io_error`, `root_error`,
  `quic_secret_error`, `server_handshake_error`,
  `server_async_failure_error` in `src/tls`). One cause can have two
  translations, which the translating procedure decides and the cause does
  not: `Interleaved_Record` is unexpected_message in a handshake and
  decode_error after it.
- An alert the peer sent is a `Protocol_Error`, like one raised here; that
  it was received, and so is not answered, is `Conn.peer_alerted`.
  `Alert_Description`, the RFC 8446 descriptions, cannot be a variant: its
  zero is close_notify, which a `#shared_nil` union would read as no error.
- A failure to seal a record is `Record_Error.Seal_Failed` once it leaves
  the procedure that sealed: `record_seal` names the cause, a failed
  handshake or transfer only that it could not seal.
- A transfer that ran the handshake fails with the handshake's error, the
  same value as `Conn.handshake_error`; the facade tells by that equality
  which translation applies.
- A byte count is not part of an error. The procedures that write or read a
  record return it beside the error (`client_hello_send`,
  `record_read_plaintext`, `handshake_record_wire_read`,
  `application_record_write`, `application_record_wire_read` and their
  TLS 1.2 counterparts); an `Async_Conn` and a `Server_Async_Conn` keep it in
  the result of their transport operation.

## 4. Task affinity

Every task-bound proc checks its caller **before it touches any state**. The
runtime's `task_caller(task)` tells the owner, no task and another task
apart; src/errors.odin's `task_check`, `owner_resume` and `owner_or_idle`
apply the rules below. A handle no task owns yet (an unbound websocket
session) takes any caller.

- **I/O and state-changing procs** (`*_begin`, `*_resume`, `*_write`,
  `*_read`, `*_finish`, `*_head`, `*_wait`, `*_respond*`, `*_accept`,
  `*_open`, `*_defer`, `*_bind`, `*_send`, `ws_session_ping`, `ws_session_close`,
  `ws_session_message_next`, `stream_*` except `stream_destroy`): the running task
  must be the owner. Otherwise `.Wrong_Task`, nothing changed. A resume or
  on_cancel driver (`*_resume`, `*_cancel` returning `Resume_Result`) from
  another task reaches `wrong_task` (a panic, as below) and, under a test's
  probe, returns `.Done` with the handle untouched.
- **Teardown and accessors** (`*_cancel` on a child handle, `*_destroy`,
  `*_reset`, `*_failure`, `*_trailers`, `*_readable`, `*_writable`,
  `*_attach`, `*_wake_at`, `*_sent`): the owner, **or no task at all** (the
  host's thread, `on_done`). A call from another running task is a
  programming error that cannot be made safe or reported later (the handle
  belongs to a task that may run at the same moment): it **panics** through
  `ensure` (kept with `-disable-assert`), with the proc's name (D5). Each
  such proc's doc comment says so. Today such a call is a
  silent no-op that leaks (`h2_exchange_destroy`, `client_exchange_destroy`,
  `h3_tunnel_destroy`, which leaves `h3_pool_destroy` at `.Task_Busy` forever)
  or a data race (`h2_client_destroy`, `h3_server_destroy`,
  `h3_exchange_destroy`, every H1 and websocket proc).
- **Any-thread by design**, unchanged and documented as such: the server
  side's `*_shutdown` (`server_shutdown`, `h1_server_shutdown`,
  `h2_server_shutdown`, `h3_server_shutdown`), `h3_server_wake`,
  `h1_server_stats` and `h2_server_stats` (atomic counters, behind the same
  gate as the shutdowns), `h3_server_port`, `server_port`,
  `deferred_producer_complete`,
  `deferred_producer_release`, the `request_*` field getters (method, path,
  headers, `request_peer_identity`, ...), and the pure procs (`error_from_*`,
  `deadline_*`, `coding_*`, `address_public_only`). The shutdowns,
  `h3_server_wake` and the two stats calls pass a gate (`Any_Thread_Gate`, server.odin) that the
  handle's destroy closes: a call racing the destroy, or made after it, does
  nothing. `client_shutdown` and `h2_client_shutdown` are not any-thread: they
  return `.Wrong_Task` off the owner's task. `ws_session_stats` is an
  accessor (owner or no task); `request_trailers` (HTTP/3) and
  `request_failure` read the connection's records and take the request's
  task.
- `deferred_*` and `body_encoder_*`/`body_decoder_*` check no task: a
  `Deferred` keeps no task to compare (`deferred_poll` and `deferred_destroy`
  belong to the waiting task by contract), and a codec is plain memory.
- A failed check is never recorded into the handle's failure (it would race
  with the owner).

Before plan 036 only the begins, the H2/H3 exchange and request procs,
`client_shutdown` and `client_exchange_*` checked. Plan 036 added the check
(the "no task check" rows of sections 6.3-6.8) to every `h1_*`, every `ws_*`,
every `stream_*` on a TLS Stream, the `*_resume`, `*_cancel` and `*_destroy`
of every protocol, `h3_client_tunnel_attach`/`wake_at` and
`h3_tunnel_failure`; `deferred_*` stayed unchecked (above). `ws_accept_h2`,
`ws_accept_h3` and `ws_connect_h2` checked only through the tunnel call they
made after `ws_session_init`; after v0.10.0 they check the connection's task
first (section 6.7's "check first").

## 5. Teardown after cancel

**Today.** The scheduler runs `on_cancel` for a cancelled task and rewrites
any result other than `.Done` to `.Yield` (src/runtime/scheduler.odin:473-478).
`sleep_until`/`sleep_until_earlier` return `.Cancelled` for a cancelled task
(runtime.odin:454-455), and every socket wait refuses it
(`owned_socket_locked`, socket.odin:129-130). A facade tearing down a TLS
Stream (waiting for close_notify to drain or for the bridge to become
quiescent) can therefore only yield, so every cancel path spins:
`stream_sleep` (transport.odin:971-984), `connection.suspend`
(connection.odin:681-691), `h1_server_cancel` (http1_server.odin:572-576),
`h2_client_cancel` (http2_client.odin:391-397), `h2_server_cancel`
(http2_server.odin:362-371), `ws_session_cancel` (websocket.odin:505-510),
`server_connection_cancel` (server.odin:1350), `client_cancel`
(client.odin:380). `STREAM_WAIT_RETRY` (server.odin:1406) bounds the poll for
a *non-cancelled* driver whose aborted Stream has nothing to wait on; for a
cancelled task its sleep fails too and it yields as well.

**Decided (D6).** A cancelled task may wait, with a deadline:

1. `sleep_current_task` accepts a cancelled task when the deadline is set
   (a zero deadline still returns `.Cancelled`).
2. `owned_socket_locked` accepts a cancelled owner for **waits**
   (`wait_stream`, `wait_datagram`) that carry a deadline; reads, writes,
   connects and new sockets stay refused (`socket_admission_locked` unchanged).
3. The scheduler keeps `.Waiting` from a cancelled task's callback when that
   callback armed a timer or an I/O wait (`task.timer_active` or a registered
   wait); otherwise it still rewrites to `.Yield`.
4. The facades pass their teardown bound as the deadline (`close_timeout`,
   the shutdown deadline, or a new `CANCEL_TEARDOWN_MAX` of 1 s where none
   exists) and return `.Waiting`; once the deadline passes they abort and end.
   `STREAM_WAIT_RETRY` (plan 033's bounded retry) goes once the wait works,
   and a cancel test counts resumes to show that teardown no longer
   busy-yields.

Risk: a cancelled task can now sit in `.Waiting`. Runtime shutdown cancels
every task and enqueues the waiting ones (scheduler.odin:534-541); a task
that waits again after that wakes at its deadline, so `join` is delayed by at
most the longest teardown deadline (today it is delayed by the same spin, at
full CPU). A callback that returns `.Waiting` with a timer but never ends
would block `join` forever; rule 1 forbids a zero deadline, and rule 3
re-yields a callback that armed nothing. The reactor must keep polling while
`stopping` and tasks are waiting; that needs a scheduler test. Tests that pin
today's refusal: tests/unit/runtime/reactor_test.odin:154 (`sleep_until_earlier`
of a cancelled task is `.Cancelled`) changes to "with a deadline: `.Pending`";
tests/unit/runtime/socket_test.odin:277 (`.Cancelled` probe) is checked again.
The STOP condition of plan 036 applies if a runtime test cannot be reconciled.

## 6. Site-by-site change list (history: the struct model)

At a5561e6. "→" gives the new kind and the cause that must be filled. Sites
that already match the table are not listed. "fail" = the exchange's sticky
error, first wins. Line numbers come from read-only inventories of each file.

### 6.1 Transport (src/transport.odin, accept.odin, dial.odin)

| Site | Proc | Old | New |
| --- | --- | --- | --- |
| transport.odin:163, 182, 230, 280, 345, 509 | `stream_drive`, `stream_read`, `stream_write`, `stream_wait`, `stream_close`, `stream_connection` | `.Invalid_Config` for invalid Stream, foreign deadline and handed Stream alike | invalid Stream → `.Not_Initialized`; handed → `.Not_Initialized`; foreign deadline → `.Invalid_Config` |
| transport.odin:769-771 | `stream_phase_error` | `.Not_Initialized`, `.Not_Started` | `.Not_Initialized`; still connecting/handshaking → `.Wrong_Phase` |
| transport.odin:773 | `stream_phase_error` | `{}` for an Open Stream, so `dial_finish` (dial.odin:253) and `accept_tls_finish` (accept.odin:167) succeed again after open | unchanged for `stream_read`/`write`; the two `*_finish` keep returning `.None` once open (idempotent, D7), documented |
| transport.odin:516 | `stream_connection` | `.Task_Busy` (own TLS op in flight) | `.Wrong_Phase` |
| transport.odin:525 | `stream_connection` | `.Closed` (engine returned no connection) | `.Network_Error` + `Invalid_Connection` |
| transport.odin:317-318 | `stream_wait` | submit-read error swallowed | returned (the sticky copy stays) |
| transport.odin:544-563 | `stream_tls_error` | `TLS_Error`; lost after close for mid-stream failures | `stream_failure -> Stream_Failure`; `stream_read`/`stream_write` record the engine's TLS failure into the Stream's failure |
| transport.odin:689-727 | `error_from_tls` | one `{Network_Error, Protocol_Failed}` | the table in section 1 |
| transport.odin:790-792 | `stream_fail` | substitutes `{Network_Error, Protocol_Failed}` for `.None` | `.Network_Error` + `Invalid_Operation` (row 21) |
| transport.odin:947 | `stream_pump` | bridge fault → `.Closed` + `Protocol_Failed`, Fault kind dropped | `.Network_Error`, `network_cause` from the Fault (`Wrong_Owner`/`Reentrant_Drive` → `Invalid_Operation`, `Queue_Overflow`/`Invalid_Callback` → `Invalid_Connection`) |
| transport.odin:971-987 | `stream_sleep` | cancelled task: `{}` (yield) | section 5 |
| accept.odin:73, 76 | `accept_tls_begin` | `.Invalid_Config` for config, nil store, `on_cancel` nil, deadline | unchanged kind (all arguments) |
| accept.odin:95, 99, 107, 131, 146, 151 | `accept_tls_begin` | failure unwinds the Stream (`s^ = {}`), TLS error lost; 131: non-`Invalid_Config` TLS refusals → `{Network_Error, Protocol_Failed}` | Stream kept failed (section 2); 131 → `error_from_tls` (section 1: `Credential_Failed` → `.Invalid_Config`, `Limit_Exceeded` → `.Capacity`) |
| accept.odin:164, 204 | `accept_tls_finish`, `accept_tls_wait` | `.Invalid_Config` (invalid, or not a TLS server Stream) | invalid → `.Not_Initialized`; wrong Stream kind → `.Invalid_Config` |
| accept.odin:187-189 | `accept_tls_finish` | `set_request_budget` `.Task_Busy` → yield | unchanged (internal retry) |
| dial.odin:183, 260, 446, 479 | `dial_finish`, `dial_wait`, `resolve_finish`, `resolve_wait` | `.Invalid_Config` for invalid handle | `.Not_Initialized` |
| dial.odin:330 | `stream_dial_tls` | every `async_client` refusal → `.Invalid_Config` (allocator failure included) | `error_from_tls(failure)`: config → `.Invalid_Config`, allocator → `.Allocation_Failed` + cause; `tls` kept |
| dial.odin:460 | `resolve_finish` | wrong-task call records `.Wrong_Task` as the Resolve's permanent failure | check the task first; return `.Wrong_Task` unrecorded |
| dial.odin:467 | `resolve_finish` | address policy refusal → `.Invalid_Config` | `.Refused` |
| dial.odin:495 | `resolve_destroy` | ignores a refused `close_dns` and frees the workspace the open query still uses | section 4 check first; a refused close keeps the workspace (fix of a use-after-free) |
| dial.odin:546 | `error_from_dns` | `.Busy` and `.Invalid_Config` merged into `.Invalid_Config` | `.Busy` → `.Capacity`; `.Invalid_Config` stays |
| dial.odin:553 | `error_from_dns` | DNS statuses (`No_Data`, `Name_Error`, `Server_Failure`, `Malformed`, `Truncated`, `Limit`, `Alias_Cycle`, ...) collapse to `Unable_To_Resolve`; only `Timeout` is `.Deadline_Exceeded` | unchanged kind and cause (the fork's `Resolve_Error` has only `Unable_To_Resolve` and `Allocation_Failure`); the status is kept as `Stream_Failure.dns: DNS_Error` (**D8**) |
| connection.odin:496-499, 579, 627 | `translate`, `drive`, `fail` | kind, `system_code`, `allocation_cause` dropped | section 1 |

### 6.2 Deferred and coding (src/deferred.odin, coding.odin)

| Site | Proc | Old | New |
| --- | --- | --- | --- |
| deferred.odin:53 | `deferred_begin` | `.Invalid_Config` for nil `d`/`r`/`task` | unchanged |
| deferred.odin:65 | `deferred_begin` | `.Allocation_Failed`, no cause (`signal_api.create` bool) | `.Allocation_Failed` + `.Out_Of_Memory` only if `create`'s only failure is an allocation; otherwise `create` must return its cause (capsule `signal` change, out of scope: **D9**) |
| deferred.odin:79-86 | `deferred_producer` | bool | section 3 |
| coding.odin:117, 123, 154 | `body_encoder_init` | `.Invalid_Config` (nil `e`, bad level, Identity) | nil `e` → `.Not_Initialized`; others unchanged |
| coding.odin:143 | `body_encoder_init` | `.Allocation_Failed`, no cause; also covers `Incompatible_Options` | allocator error → `.Allocation_Failed` + cause; `Incompatible_Options` → `.Invalid_Config` |
| coding.odin:206-216, 235-245 | `body_encoder_finish`, `body_encoder_failed` | bool | section 3; brotli codec errors reported |
| coding.odin:346, 362 | `body_decoder_init` | `.Invalid_Config` for a refused default config | `.Network_Error` + `Invalid_Operation` (row 21) |

### 6.3 HTTP/1.1 client (src/http1_client.odin)

`h1_protocol_failed` (`{Network_Error, Protocol_Failed}`) stays for row 19 only.

| Site | Proc | Old | New |
| --- | --- | --- | --- |
| 173 | `h1_exchange_begin` | `.Invalid_Config` for nil args and invalid Stream | nil args → `.Invalid_Config`; invalid Stream → `.Not_Initialized` |
| 182 | `h1_exchange_begin` | `.Invalid_Config` (Stream handed) | `.Not_Initialized` |
| 207 | `h1_exchange_begin` | `h1_allocator_error`: budget refusal → `.Allocation_Failed`/`.Out_Of_Memory`, scope refusal → `.Invalid_Config` | section 1 budget mapping; `budget` in `H1_Failure` |
| 213-219 | `h1_exchange_begin` | `make` through the budget binding: refusal = OOM | `budget_allocate`; `.Capacity` or `.Allocation_Failed` |
| 226-228 | `h1_exchange_begin` | encoder refusal → `.Invalid_Config`, failure kept only by accident (226 dead store) | `.Invalid_Config`, failure `http` set deliberately, handle left failed (section 2) |
| 244 | `h1_exchange_write` | `.Invalid_Config` (invalid, or write after finish) | `.Not_Initialized` / `.Wrong_Phase` |
| 252, 275, 281, 305, 710 | `h1_exchange_write`, `_finish`, `h1_exchange_flush` | `.Closed` (early final response) | `.Peer_Closed` |
| 294, 328 | `h1_exchange_finish`, `_head` | `.Invalid_Config` (invalid) | `.Not_Initialized` |
| 311, 340 | `h1_exchange_finish`, `_head` | `.Invalid_Config` (body short) | `.Wrong_Phase`; since v0.5.2 `_head` returns an early final response that arrived instead |
| 367 | `h1_exchange_read` | `.Invalid_Config` (invalid, or before head) | `.Not_Initialized` / `.Wrong_Phase` |
| 426 | `h1_exchange_decode` | every decoder error → row 19 | limits (`Encoded_Limit`, `Decoded_Limit`, `Metadata_Limit`, `Member_Limit`) → `.Capacity`; `Allocation_Failed` → `.Allocation_Failed` + cause; `Invalid_State`/`Overlapping_Buffers` → row 21; peer data stays row 19; `decode` set in every case |
| 444 | `h1_exchange_decode` | stall → row 19 with `Invalid_State` | row 21 |
| 518 | `h1_exchange_wire` | chunk `Body_Oversized` → row 19 | `.Capacity`, `http = Body_Oversized` |
| 548, 835 | `h1_exchange_wire`, `h1_exchange_final` | `Body_Oversized` → row 19 | `.Capacity` |
| 553 | `h1_exchange_wire` | `.Invalid_Config` (unreachable) | row 21 |
| 561 | `h1_exchange_wait` | `.Invalid_Config` | `.Not_Initialized` |
| 575 | `h1_exchange_wait` | wait failure not recorded | recorded into the exchange's failure |
| 595 | `h1_exchange_failure` | `H1_Failure{http, decode}` | adds `error`, `budget` |
| 764, 787 | `h1_exchange_decode_head` | `Header_Oversized` → row 19 | `.Capacity` |
| 795 | `h1_exchange_decode_head` | `Too_Many_Informational` → row 19 | `.Capacity` |
| 811, 867 | `h1_exchange_final` | `http.Allocation_Failed` without its `allocation` | `allocation` set; budget path as 207 |
| 818, 851 | `h1_exchange_final` | re-decode / chunk init refusal → row 19 / `.Invalid_Config` | row 21 |
| 862 | `h1_exchange_final` | decoder init allocation labelled `Content_Decoding_Failed` | `.Allocation_Failed` + cause, `http.Allocation_Failed` |
| 924 | `h1_io_failure` | every Stream error → `http.IO_Failed` | unchanged (`error` now carries the kind) |
| all public procs | — | no task check | section 4 |

### 6.4 HTTP/1.1 server (src/http1_server.odin)

| Site | Proc | Old | New |
| --- | --- | --- | --- |
| 258 | `h1_server_begin` | `.Invalid_Config` (nil args, invalid Stream) | split as 6.3:173 |
| 264 | `h1_server_begin` | `.Invalid_Config` (handed Stream) | `.Not_Initialized` |
| 281, 286, 290-299 | `h1_server_begin` | `h1_budget_error` / `h1_allocator_error`: refusals → hard-coded `.Out_Of_Memory` | section 1 budget mapping |
| 318, 740, 823, 842, 891, 1162, 1167 | `h1_server_fail` callers | Stream `Error` discarded, only `http.IO_Failed`/`Deadline_Failed` kept | `H1_Failure.error` keeps it |
| 360 | `h1_request_read` | `.Invalid_Config` (invalid, wrong phase, connection ended) | `.Not_Initialized` / `.Wrong_Phase` / `.Closed` |
| 432 | `h1_request_read` | chunked `Body_Oversized` → row 19 | `.Capacity`, `http = Body_Oversized` |
| 446 | `h1_request_read` | `.Invalid_Config` (unreachable) | row 21 |
| 458, 462 | `h1_respond` | `.Invalid_Config` (invalid, wrong phase, responded, nil `x`, head not committed) | `.Not_Initialized` / `.Wrong_Phase` / `.Invalid_Config` (nil `x`) |
| 481, 510 | `h1_respond`, `h1_respond_upgrade` | encoder refusal → `.Invalid_Config` **and** recorded as the connection's failure for its whole life | `.Invalid_Config`; not recorded (it is the request's answer, not the connection's end) |
| 502, 505 | `h1_respond_upgrade` | `.Invalid_Config` | `.Not_Initialized` / `.Wrong_Phase` |
| 588, 591 | `h1_request_defer` | `.Invalid_Config` | `.Not_Initialized` / `.Wrong_Phase` |
| 601 | `h1_request_defer` | `.Allocation_Failed`, no cause (signal retain refused) | `deferred_producer`'s Error (`.Closed`) |
| 619 | `h1_server_failure` | `http.Error`, first failure of the connection's life | `H1_Failure` |
| 751, 759 | `h1_request_begin` | budget refusal answered 503 with `http.Allocation_Failed`, no detail | 503 unchanged; budget vs OOM recorded per section 1 when the connection ends on it |
| 976 | `h1_response_pump` | `exchange.complete` refusal → `.Invalid_Config`, then recorded as `IO_Failed` | `.Wrong_Phase` (the handler's exchange was not complete), recorded as such |
| 1345, 1357 | `h1_budget_error`, `h1_allocator_error` | map refusals to OOM | removed; one shared budget mapping in the root |
| all public procs | — | no task check | section 4 |

### 6.5 HTTP/2 (src/http2_client.odin, http2_server.odin)

The rows below name the engine's errors as plan 036 found them, a struct with
a kind. The engine now reports a union (section 2, "The protocol engines' own
errors"): read `Protocol_Violation` as an `Error_Code`, `Budget_Rejected` as a
`budget.Scope_Error`, `Allocation_Failed` as an allocator's error and the other
kinds as `HTTP2_Error` members of the same name.

| Site | Proc | Old | New |
| --- | --- | --- | --- |
| client 225, server 233 | `h2_client_begin`, `h2_server_begin` | `.Invalid_Config` for invalid Stream, Stream of another task, handed Stream | `.Not_Initialized` / `.Wrong_Task` / `.Not_Initialized` |
| client 231 | `h2_client_begin` | `.Invalid_Config` (ALPN not h2) | `.Unsupported` |
| client 235, server 240 | config resolve | budget snapshot error folded into `.Invalid_Config` | section 1 budget mapping |
| client 381 | `h2_client_cancel` | `.Cancelled` with `http = IO_Failed` | `.Cancelled`, `http` zero |
| client 440, 499, 768, 1069 | `h2_client_shutdown`, `h2_exchange_begin`, `h2_tunnel_open`, `h2_exchange_client` | `.Invalid_Config` (invalid client/exchange) | `.Not_Initialized` |
| client 512, 778 | `h2_exchange_begin`, `h2_tunnel_open` | `.Closed` for local shutdown, GOAWAY, engine failure, lost transport | local shutdown → `.Closed`; GOAWAY → `.Peer_Closed`; engine/transport failure → the client's failure `error` |
| client 517, 821 | `h2_exchange_begin`, `h2_tunnel_open` | `h2_client_fields` `http.Error` dropped → `.Invalid_Config` | `.Invalid_Config` (bad URL/method, or a field section over `header_fields`: `http = Header_Limit`), `http` kept |
| client 538, 585, 631, server 436, 526 | exchange/tunnel/request misuse | `.Invalid_Config` (write on a tunnel's exchange, read on an accepted tunnel) | `.Wrong_Phase` |
| client 541 | `h2_exchange_write` | `.Closed` for after finish, closed, response ended | `.Wrong_Phase` / `.Closed` / `.Peer_Closed` |
| client 1033, 1043 | `h2_client_open` | `.Capacity` (every slot held by an undestroyed exchange) | unchanged |
| client 1047, server 1025-1040 | `h2_engine_error` | `Budget_Rejected` and `Limit_Exceeded` → `.Capacity` (budget dropped); `Invalid_State`, `Destination_Undersized`, `Overlapping_Buffers`, `Protocol_Violation` → `.Network_Error` without cause | `Budget_Rejected` → `.Capacity` + `budget`; `Invalid_State` → `.Wrong_Phase`; `Protocol_Violation` → row 19 with `engine`; the rest → row 21 |
| client 784 | `h2_tunnel_open` | `.Pending` before SETTINGS | unchanged (a wake is armed) |
| client 789 | `h2_tunnel_open` | `.Closed` (connect protocol unknown) | row 21 |
| client 805 | `h2_tunnel_open` | `.Capacity` (tunnel slots full) | `.Pending` with `_open_blocked` armed (row 10) |
| client 810 | `h2_tunnel_open` | `.Invalid_Config` (URL over 2048) | `.Capacity` |
| client 828-829, 1194, 1285, server 530, 575, 940 | various | `.Allocation_Failed` + hard-coded `.Out_Of_Memory` | the allocator's cause; server 530 (budget request allocator) → section 1 budget mapping; 575 no slot → `.Capacity` |
| server 959 | `h2_driver_init` | `signal_api.create` false → `.Out_Of_Memory` | as 6.2 deferred.odin:65 |
| client 1207, 1280 | `h2_client_event`, `h2_client_head` | `.Network_Error` without cause | row 19 (`Protocol_Failed`, `http` kept) |
| client 1211, 1297 | `h2_client_event`, `h2_client_head` | `.Capacity` + `Body_Oversized` | unchanged |
| client 1218 | `h2_client_event` | `.Allocation_Failed`, no cause | the engine error mapped (`Budget_Rejected` → `.Capacity`) |
| client 1243 | `h2_client_event(Reset)` | `.Closed`, `peer_code` | `.Peer_Reset`, `peer_code` |
| client 1251 | `h2_client_event(Not_Processed)` | `.Closed`, `not_processed` | REFUSED_STREAM → `.Peer_Reset`; GOAWAY below id → `.Peer_Closed`; `not_processed` kept |
| client 1275 | `h2_client_head` | `Too_Many_Informational` → `.Network_Error` | `.Capacity` |
| client 1327 | `h2_client_head` | decoder init error, `http = Allocation_Failed` regardless | `http` matches the error |
| client 1424-1425 | `h2_exchange_decode` | `.Network_Error` without cause for every decoder error | split as 6.3:426; `decode` now filled for H2 |
| client 1555 | `h2_client_close_all` | `.Network_Error` without cause, or `.Closed` | the client's failure `error` (Stream error, engine error, `.Timeout`), else `.Closed` / `.Peer_Closed` (GOAWAY) |
| client 855, server 305, 1122, 1300, 1476, 1506 | driver | Stream error dropped; 1122 sets only `peer_gone` | kept as the driver's `error`; a read error is a transport failure |
| server 1156, 1202, 1257, 1304 | driver | engine errors flag-only | kept as `engine` |
| server 1339 | settings timeout | ends exchanges `.Network_Error` | `.Timeout` |
| server 1352, 1357 | GOAWAY flush / write stall deadline | `peer_gone` → `.Closed` | `.Timeout` |
| server 433, 465, 498, 523, 553 | request procs | `.Closed` for peer reset, local deadline, connection end, response complete | peer reset → `.Peer_Reset`; deadline → `.Timeout`; connection end → its failure `error`; response complete → `.Closed` |
| server 475 | `h2_request_defer` | `.Allocation_Failed`, no cause | as 6.4:601 |
| server 501, 556 | `h2_respond`, `h2_tunnel_accept` | `.Already_Initialized` (answered twice) | `.Wrong_Phase` |
| server 504, 550 | `h2_respond`, `h2_tunnel_accept` | `.Invalid_Config` for nil `x`/status (argument) and wrong state | argument → `.Invalid_Config`; state → `.Wrong_Phase` |
| server 561 | `h2_tunnel_accept` | `.Invalid_Config` (headers do not fit) | `.Capacity` |
| server 1713, 1725, 1883, 1892 | `h2_tunnel_get`, `h2_server_stream` | `.Invalid_Config` / `.Closed` (stale id or tunnel) | `.Not_Initialized` |
| server 1719 | `h2_tunnel_get` | `.Wrong_Task` after scanning another task's tables | check the task first |
| server 596, 631, 678 | `h2_tunnel_read/write/finish` | `.Cancelled` (`remote_reset`) | `.Peer_Reset` with `peer_code` |
| server 2242-2244 | `h2_server_close` | marks local resets (deadline, cancel, drain, abandon, INTERNAL_ERROR) as `remote_reset` | `remote_reset` only for a peer RST; local resets → `.Closed`, `.Timeout` or `.Cancelled` by cause |
| server 1748, 1988, 1992, 1995 | events | RST code, GOAWAY code, Terminal error dropped | kept in the tunnel's / server's `H2_Failure` |
| server 2379-2380 | `h2_server_outputs` | request deadline → `request.reset` only | `request_failure` (D3) `.Timeout` |
| server 2462-2464 | `h2_server_output` | `copy_bounded` failure retried forever (yield) | fails the request `.Allocation_Failed` + cause |
| resume/cancel/destroy of both roles | — | no task check | section 4 |

### 6.6 HTTP/3 (src/http3.odin, http3_client.odin)

| Site | Proc | Old | New |
| --- | --- | --- | --- |
| http3.odin:201 | `h3_listener_begin` | `.Invalid_Config` (nil `l` too) | nil `l` → `.Not_Initialized` |
| http3.odin:241 | `h3_listener_begin` | `listener_listen` false → `.Network_Error` without cause (bad config, OOM, bind failure) | the capsule's cause per reason (needs the capsule to return it: **D9**); until then `.Network_Error` + `Invalid_Operation` |
| http3.odin:249, http3_client.odin:1577 | `h3_listener_begin`, `h3_watch_open` | `dup` failure → `.System_Error` without code; Windows always | `system_code = errno`; Windows → `.Unsupported` |
| http3.odin:265 | `h3_listener_begin` | `signal_api.create` → `.Out_Of_Memory` | as 6.2 deferred.odin:65 |
| http3.odin:310, 378 | `h3_listener_resume` | capsule death unrecorded; wait error written into the zeroed listener | `h3_listener_failure` set before teardown and kept until destroy |
| http3.odin:492, 530, 562, 599 | request procs | `.Closed` (complete or reset) | `.Handle_Closed` (complete, or reset here by a tunnel's own reset); a reset says why (`h3_release_error`, the capsule's `Release_Reason`): `.Peer_Reset` (the peer's), `.Deadline_Exceeded` (a deadline of the server: request timer, phase budget, response rate, handshake, idle), `.Host_Cancelled` (the handler's cancel or failure, the server's stop; at a stop with a failed listener, its `error`), `Protocol_Failed` (invalid data from the peer), `.Out_Of_Memory` (this side could not allocate), `.EOF` (the peer closed the connection cleanly under the request: `CONNECTION_CLOSE` with `H3_NO_ERROR` or `NO_ERROR`, row 12, as the client reports its own), `.Host_Cancelled` too for a request refused with `H3_REQUEST_REJECTED` while the connection drains, row 20 `net.UDP_Recv_Error.Connection_Refused` (the connection failed under the request: the peer's close with an error, a stateless reset, a transport error; the capsule reports no core:net cause, as for the client's lane). Never row 21: a connection that ends is not a fault of this library |
| http3.odin:495, 568, 572, 596 | request procs | `.Invalid_Config` for tunnel-vs-request misuse and exchange state | `.Wrong_Phase`; nil `x`, status range → `.Invalid_Config` |
| http3.odin:540 | `h3_request_defer` | `.Allocation_Failed`, no cause | as 6.4:601 |
| http3.odin:565, 602 | `h3_respond`, `h3_tunnel_accept` | `.Already_Initialized` | `.Wrong_Phase` |
| http3.odin:963, 976, 982, 989 | `h3_record_get`, `h3_tunnel_record` | `.Invalid_Config` / `.Closed` (stale id) | `.Not_Initialized` |
| http3.odin:993, 1019, client 859, 1715 | tunnels | peer reset → `.Cancelled` | `.Peer_Reset` |
| http3.odin:1023, client 1719 | tunnel I/O | capsule `.Failed` → `.Closed` | the connection's failure `error`, else row 21 |
| http3.odin:1152, client 287, 513, 702, 1203, 1374 | various | hard-coded `.Out_Of_Memory` | the allocator's cause |
| http3.odin:1158 | `h3_record_fields` | `.Invalid_Config` for bad field and for more than 63 fields | bad field → `.Invalid_Config`; count → `.Capacity` |
| http3.odin:1290, client 1430, 1659-1665 | callbacks | allocation failures swallowed | recorded (`.Allocation_Failed` + cause): the request is reset with `request_failure` (D3), the exchange/tunnel failed |
| client 182, 208, 248, 665, 1304, 1681 | pool/exchange/tunnel checks | `.Invalid_Config` (invalid handle) | `.Not_Initialized` |
| client 211 | `h3_pool_destroy` | `.Task_Busy` (users alive) | unchanged |
| client 280, 697 | `h3_exchange_begin`, `h3_tunnel_open` | field-building `http.Allocation_Failed` → `.Invalid_Config` | `.Allocation_Failed` + cause; `Invalid_URL` stays `.Invalid_Config` |
| client 332, 728 | begins (reuse path) | capsule error mapped, then dropped from the failure | kept in `H3_Failure.client` (handle left failed) |
| client 370, 766 | resume | empty DNS answer → `.Network_Error` without cause | `network_cause = Resolve_Error.Unable_To_Resolve` |
| client 395, 791 | resume | `.Capacity` (every lane held) arrives as a stored failure; begin's doc says begin returns it | unchanged kind; `h3_exchange_begin` (and `client_exchange_begin` over it) now returns it when every lane is held at begin, as a full TCP queue is refused; only a lane taken again while the name resolves still fails from the resume |
| client 472, 960, http3.odin:653 | write procs | `.Closed` after finish | `.Wrong_Phase` |
| client 475, 501 | `h3_exchange_write`, `_finish` | `.Invalid_Config` (over / short of `content_length`) | over → `.Invalid_Config`; short → `.Wrong_Phase` |
| client 1025 | `h3_client_tunnel_reset` | `.Closed` with `client = .Cancelled` | `.Closed`, `client` zero |
| client 1149 | `h3_target_init` | system roots load failure ignored | `.Invalid_Config` + `tls` (row 16), unless the caller gave roots |
| client 1286-1298 | `h3_client_error` | `Source`/`Invalid_Request` → `.Invalid_Config`; `Body_Limit` → `.Capacity`; `Network`/`Certificate`/`Protocol`/`Request_Rejected` → `.Network_Error` without cause | `Source` → row 21; `Invalid_Request` → `.Invalid_Config` at begin, `.Unsupported` from a peer without CONNECT; `Certificate` → row 17 (`tls` = `Bad_Certificate`, as client.odin:829-835 does); `Protocol` → row 19; `Request_Rejected` → `.Peer_Reset` + `not_processed`; `Peer_Reset` (any other reset of the response stream, plan 057; before, the capsule reported it as `Protocol`) → `.Peer_Reset` + `peer_code`; `Network` → row 20 as `net.UDP_Recv_Error.Connection_Refused` (the capsule carries no core:net cause; a lane's socket was refused or closed by an error, the failures a lane meets; a socket that could not be opened or bound is reported the same way until the capsule returns its cause, D9; before, the row-21 `Invalid_Connection`); `Peer_Closed` (a clean close before the response, added after v0.10.0) → `.Peer_Closed` |
| client 1487, 1502 | `h3_exchange_decode` | `.Network_Error` without cause | split as 6.3:426 |
| client 1685 | `h3_client_tunnel_stream` | stored error returned before the task check | task check first |
| h3_listener_resume/cancel/destroy, h3_exchange_resume/destroy, h3_tunnel_resume, h3_client_tunnel_attach/wake_at, h3_tunnel_failure | — | no task check | section 4 |

### 6.7 WebSocket (src/websocket.odin)

| Site | Proc | Old | New |
| --- | --- | --- | --- |
| 342, 379, 384-385, 529, 562, 601, 1785, 2284, 2308, 2379 | handle checks | `.Invalid_Config` (nil/invalid session, dial, tunnel, Stream) | `.Not_Initialized` |
| 379, 529, 562, 601 | bind/send/ping/close before bind or already bound | `.Invalid_Config` | `.Wrong_Phase` |
| 357-359 | `ws_session_init` | `h1_allocator_error`: budget refusal → `.Out_Of_Memory` | section 1 budget mapping: `.Capacity` or `.Allocation_Failed` + cause (where the budget reason goes: **D2**) |
| 534-535 | `ws_session_message_send` | `.Invalid_Config` (payload over `max_message_bytes`) | `.Capacity` |
| 537-538 | `ws_session_message_send` | `.Invalid_Config` (text not UTF-8) | unchanged |
| 540-542 | `ws_session_message_send` | `.Capacity` (queue full; `on_writable` fires) | `.Pending` (row 10) |
| 544-551, 759-766, 2556-2562 | buffers through the session allocator | budget refusal = `.Out_Of_Memory` | section 1 budget mapping |
| 562-563 | `ws_session_ping` | `.Invalid_Config` for invalid, unbound, payload over 125 | `.Not_Initialized` / `.Wrong_Phase` / `.Invalid_Config` |
| 578 | `ws_session_message_next` | bool | section 3 |
| 836-840 | idle/frame/message timeouts | `WS_Close.reason = .Timeout`, `error` zero | `error = .Timeout` as for the write and open timeouts |
| 979, 1203 | `ws_fill`, `ws_write_pump` | tunnel peer reset arrives as `.Transport` + `.Cancelled` | `.Transport` + `.Peer_Reset` (follows 6.5/6.6) |
| 1016-1031 | `ws_frame_begin` | `Too_Big` with no detail for frame/fragment limits; message allocation failure reported as `Too_Big` | `error = .Capacity` with `frame`/`message` detail; allocation → `error = .Allocation_Failed` + cause (`Too_Big` stays the close reason sent) |
| 1361-1371, 1389-1403, 484 | teardown | errors dropped | kept when `error` is still zero |
| 1531-1540 | `ws_stream_arm` | sleep failure ignored | returned as the session's `error` |
| 1767-1769, 1574-1579 | `ws_session_bind_h3_server`/`_h2` | peer reset → `.Cancelled`; reset vs local close → `.Closed` | follows 6.5/6.6 |
| 1965-1967 | `ws_accept_h1` | `h1_respond_upgrade` misuse → `.Invalid_Config` | follows 6.4 |
| 2013-2014, 2438-2439 | `ws_accept_h2`, `ws_connect_h2` | `.Already_Initialized` (live but bound, or a client/server session) | bound → `.Wrong_Phase`; wrong role → `.Invalid_Config` |
| 2237-2243, 2456-2458, 2523-2525 | `ws_dial_begin`, `ws_connect_h2/h3` | hard-coded `.Out_Of_Memory` | the allocator's cause / budget mapping |
| 2269-2276, 2461-2463, 2528-2530 | `upgrade_request_headers` failure | `Upgrade_Error` dropped → `.Invalid_Config` | `.Invalid_Config`, `upgrade` kept in `WS_Failure` (dial) |
| 2317-2327 | `ws_dial_finish` | dial/Stream error passed, TLS detail not exposed | `WS_Failure.tls` filled from `stream_failure` |
| 2336-2348 | `ws_dial_finish` | `H1_Failure.decode` dropped | `WS_Failure.decode` |
| 2358-2360 | `ws_dial_finish` | non-101 answer and bad 101 fields → `{Network_Error, Protocol_Failed}` | non-101 → `.Refused` (`status`, `upgrade`); bad 101 → row 19 |
| 2366-2369 | `ws_dial_finish` | `h1_exchange_detach` ok flag ignored → bind `.Invalid_Config` | detach failure → row 21 |
| 2394-2400 | `ws_dial_failure` | 3-tuple | `WS_Failure` |
| ws_accept_h2/h3, ws_connect_h2 | — | task checked after `ws_session_init` ran | check first (section 4) |
| H1 bind, resume, cancel, send, ping, close, next, `ws_dial_finish` | — | no task check | section 4 |

### 6.8 Unified server and client (src/server.odin, client.odin)

| Site | Proc | Old | New |
| --- | --- | --- | --- |
| server 254-255 | `server_begin` | `.Invalid_Config` (nil `s` too) | nil `s` → `.Not_Initialized` |
| server 898-899 | `server_config_resolve` | `.HTTP3` without TLS → `.Invalid_Config` | unchanged |
| server 282-286 | `server_begin` | `signal_api.create` → `.Out_Of_Memory` | as 6.2 deferred.odin:65 |
| server 631, 645, 711, 736, 778, 837 | request/response checks | `.Invalid_Config` (nil `r`, zero `_via`) | nil `r`/`w` → `.Not_Initialized`; zero `_via` → `.Not_Initialized` |
| server 635-636, 716-717, 764-765, 822-823 | H1 record closed | `.Closed` (done or reset) | done → `.Closed`; reset → `request_failure(r)`'s kind (D3) |
| server 725-727 | `request_defer` | `.Allocation_Failed`, no cause | as 6.4:601 |
| server 743-750 | `response_exchange_init` | `Exchange_Error` | section 3 |
| server 767-775 | `response_send` | answering twice: `.Invalid_Config` (H1), `.Already_Initialized` (H2/H3) | `.Wrong_Phase` everywhere (follows 6.4-6.6) |
| server 792 | `response_trailers` | `.Unsupported` for H1/H3 and for a zero `_via` | H1/H3 → `.Unsupported`; zero `_via` → `.Not_Initialized` |
| server 847 | `ws_accept` | `.Unsupported` (refused and answered) | `.Refused` |
| server 857-858 | `server_ws_refuse` | any `Exchange_Error` → `.Allocation_Failed` without cause | section 3 mapping |
| server 866-867 | `server_ws_refuse` | encoder refusal of the refusal head → `.Invalid_Config` | row 21 |
| server 1000-1004, 1163, 1182-1192 | accept loop, TLS | listener error and per-connection TLS failures dropped | `server_failure` (D3) for the listener; per-connection failures stay unreported (one bad client must not fail the server) |
| client 199-200 | `client_begin` | `.Invalid_Config` (nil `c` too) | nil `c` → `.Not_Initialized` |
| client 212-214 | `client_begin` | TLS without `on_cancel` → `.Invalid_Config` | unchanged |
| client 389-390, 476-477, 896-897 | handle checks | `.Invalid_Config` (invalid client or exchange) | `.Not_Initialized` |
| client 489-490 | `client_exchange_begin` | `.Closed` for shutdown and for a cancelled client | shutdown → `.Closed`; cancelled → `.Cancelled` |
| client 492-494 | `client_exchange_begin` | `url_parse`'s `http` error dropped → `.Invalid_Config` | `.Invalid_Config`, `http` kept (handle left failed) |
| client 510-518 | `client_exchange_begin` | H3 begin error returned when TCP is not allowed, failure zeroed | failure kept (section 2) |
| client 552-553, 580-581, 609-610, 647-648 | stored error, else `.Invalid_Config` (`.Idle`) | `.Invalid_Config` | row 21 |
| client 554-555, 582-583 | queued exchange | `.Pending` (waiting for a connection) | unchanged; the wake is `client_resume` |
| client 636, 662 | unreachable defaults | `.Invalid_Config` | row 21 |
| client 1038-1046 | `client_assign` | swallows H2 `.Pending`/`.Closed`/`.Capacity` | also swallows `.Peer_Closed` (GOAWAY, after 6.5) |
| client 1094-1097, 1212-1225 | dial failures | TLS detail dropped; dial error and TLS failure dropped while another connection is alive | `tls` kept in every queued exchange's failure; error kept once no connection can take them |
| client 903-904 | `client_exchange_check` | `.Closed` (client zeroed without destroy) | `.Not_Initialized` |
| client 708-747, 685-704 | `client_exchange_destroy`, `_cancel` | wrong task: silent, destroy leaks | section 4 |
| `client_resume`, `client_cancel`, `client_destroy`, `server_resume`, `server_cancel`, `server_destroy` | — | no task check | section 4 |

### 6.9 Signatures that change (the `api/async.txt` diff step 2 must match)

| Name | Today | After |
| --- | --- | --- |
| `Error_Kind` | — | adds `Wrong_Phase`, `Peer_Reset`, `Refused` (runtime) |
| `stream_tls_error` | `proc(s) -> TLS_Error` | removed; `stream_failure(s) -> Stream_Failure` |
| `Stream_Failure` | — | new struct |
| `H1_Failure`, `H2_Failure`, `H3_Failure`, `Client_Failure` | — | gain `error` (and `budget` where listed) |
| `h1_server_failure` | `-> http.Error` | `-> H1_Failure` |
| `h1_exchange_check` | `-> http.Error` | `-> H1_Failure` |
| `h2_server_failure` | — | new, `-> H2_Failure` |
| `h2_tunnel_failure` | — | new, `-> H2_Failure` (D2) |
| `h3_listener_error` | `-> Error` | removed; `h3_listener_failure(l) -> H3_Failure` |
| `WS_Failure` | — | new struct |
| `ws_dial_failure` | `-> (status, upgrade, http_failure)` | `-> WS_Failure` |
| `ws_session_message_next` | `-> bool` | `-> Error` |
| `body_encoder_failed` | `-> bool` | removed; `body_encoder_failure(e) -> Error` |
| `body_encoder_finish` | `-> bool` | `-> Error` |
| `deferred_producer` | `-> (Deferred_Producer, bool)` | `-> (Deferred_Producer, Error)` |
| `response_exchange_init` | `-> Exchange_Error` | `-> Error` |
| `server_failure`, `Server_Failure`, `request_failure` | — | new (D3) |

### 6.10 Saba and surf (read only)

Saba uses none of the changed root procs; it calls the capsules directly. What
reaches it is the meaning of kinds it compares or builds itself:

| Where | Today | Affected by |
| --- | --- | --- |
| saba src/core/http2.odin:1114-1219 (`h2_upgrade_read/write/wait`) | peer RST → `.Cancelled`; flow control `Limit_Exceeded` → `.Pending` | row 11: `.Peer_Reset` |
| saba src/core/http3.odin:860-871 (`http3_upgrade_error`) | stream reset → `.Cancelled`, `.Failed` → `.Closed` | rows 11, 20/21 |
| saba tests/http2_connect/main.odin:55, http2_multiplex/main.odin:57, http3_connect/main.odin:58, http3_shutdown/main.odin:97, http3_phases/main.odin:111-113 | count resets as `event.transport.kind == .Cancelled` | row 11 |
| saba src/core/connection.odin:1110-1131 (`tls_translate`) | builds `.Network_Error` without cause | row 20 (fill the cause) |
| saba src/core/connection.odin:1165-1229, response.odin:265-276, tests/core/internal/https80_transport_test.odin:170-175 | `.Invalid_Config` for a foreign deadline | unchanged (row 1) |
| saba src/core/response.odin:265-276 (`stream_wait`) | `.Invalid_Config` for a nil/mismatched `io` | row 2 if Saba follows (`.Not_Initialized`) |
| saba src/core/server.odin:1740-1758 (`observe_io_error`), tests/core/internal/cancellation_test.odin:85-92 | maps `.Cancelled` → Shutdown; anything else → Failed | add `.Peer_Reset` (else it reads as Failed) |
| saba src/websocket/websocket.odin:780-788 (`Close_Event.transport`) | hands `async.Error` to applications | new kinds visible to Saba's users |

surf:

| Where | Today | Affected by |
| --- | --- | --- |
| src/request.odin:641-654 (`begin_error`) | `.Invalid_Config` = bad URL, `.Unsupported` = insecure URL, `.Closed`, `.Cancelled`, `.Allocation_Failed` + `allocation_cause` | rows 2, 4 split `.Invalid_Config` (URL errors stay `.Invalid_Config`); client 489-490 (`.Cancelled`); row 8 (budget refusal now `.Capacity`) |
| src/request.odin:353-356 (`request_write_failed`) | write `.Closed` = server answered early | row 12: `.Peer_Closed` |
| src/request.odin:441-469, src/stream.odin:217-247 | read `.Peer_Closed` = end of body | unchanged |
| src/request.odin:658-718 (`exchange_error`, `dial_tls_failed`) | reads `Client_Failure.{http, decode, tls, h2, h3, not_processed}`, `.Timeout`, `.Cancelled`, `.Allocation_Failed`, `network_cause == Protocol_Failed` for TLS | `Client_Failure.error`/`budget` added (fields kept); TLS config now `.Invalid_Config` with `tls` (row 16) instead of `Protocol_Failed`; row 8 |
| src/budget.odin:93-111, tests/integration/budget/budget_test.odin:103, tests/support/budgets/main.odin:177, 250, 360 | budget refusals read as HTTP `.Allocation_Failed` | surf's own mapping of `Budget_Scope_Error` (then named `Budget_Error`); unaffected unless it starts reading the root `.Capacity` |
| src/websocket_async.odin:902-910, 929-960 | `ws_dial_failure` 3-tuple; `stream_tls_error`; switches `.Timeout`, `.Cancelled`, `.Stopping`, `.Invalid_Config`, `.Allocation_Failed`, reads `network_cause` | `WS_Failure`; `stream_failure`; `.Refused` for a refused upgrade |
| src/websocket_async.odin:996 | `ws_session_message_next` bool | `-> Error` |
| src/websocket_async.odin:1025-1037 | `ws_session_message_send` `.Capacity` = queue full | row 10: `.Pending`; `.Capacity` now means over the message limit |
| src/websocket_async.odin:1095-1120 | `WS_Close.error.kind == .Peer_Closed` | unchanged; add `.Peer_Reset` |
| src/errors.odin:11-95, 139-145 | switches on `TLS_Error` variants | unchanged type |
| tests/support/site/site.odin:87-88, 116, 133, 223 | `credential_store_*` `.kind`; `response_exchange_init(...).kind` | D4 (kept); section 3 (`Error.kind` still compiles) |
| tests/support/cancel/main.odin:308-315, 468-491 | `close_connect`/`finish_connect` kinds | runtime aliases, unchanged |

## 7. Decisions

Approved at step 1 of plan 036 (review of commit 83a5f1c).

| # | Question | Decision |
| --- | --- | --- |
| D1 | New kinds | Add `Wrong_Phase`, `Peer_Reset` and `Refused`, appended to `Error_Kind`. |
| D2 | `h2_tunnel_failure`; a failed `ws_session_init` | Add `h2_tunnel_failure`. `WS_Session` keeps `ws_session_closed` as its accessor; a failed init's detail goes only into the returned `Error`. |
| D3 | `server_failure`, `request_failure` | Add both: `request_failure(r) -> Error`, `server_failure(s) -> Server_Failure`. |
| D4 | `Credential_Error`, `Offload_Error` at the root | Keep both. (The credential store's procedures have since returned `TLS_Error`: section 3.) |
| D5 | Wrong-task call to a void or query proc | Panics through `ensure`: it is a programming error, and a silent no-op leaks. Each affected doc comment says so. |
| D6 | Cancelled-task teardown | The runtime change of section 5: a cancelled task may wait with a deadline. `STREAM_WAIT_RETRY` goes once the wait works; a cancel test counts resumes to show teardown no longer busy-yields. |
| D7 | `dial_finish`/`accept_tls_finish` after open | Return `.None` again (idempotent), documented. |
| D8 | DNS status | Kept in `Stream_Failure.dns`. |
| D9 | `signal_api.create` and `http3.listener_listen` return bools | Map to the closest row now; the capsule changes are a finding for their owner, not made here. |

The signature changes of section 6.9 are approved as listed.

D4 was reversed by plan 098: `Offload_Error` is gone; the pool returns `Error`
(section 1).

## 8. How plan 036 applied it

One commit per area, `fix:` for the seven bugs section 6 found, `feat!:`
with a `BREAKING CHANGE:` footer for the rest: the new kinds and helpers, the
cancelled-task wait (D6), transport, coding and deferred, HTTP/1.1, HTTP/2,
HTTP/3, websocket, the unified server and client, then task affinity (D5).
The public snapshot changed by the signatures of section 6.9.

Where the result differs from the draft:

| Draft | Applied | Why |
| --- | --- | --- |
| `Server_Failure { tls }` | `Server_Failure { error, h3 }` | A TLS failure is always one connection's, and one connection never fails the server; the HTTP/3 listener's failure is the server's. |
| `H2_Failure { http, engine, peer_code, not_processed, budget }` | also `decode` | The unified client's `Client_Failure.decode` now comes from HTTP/2 as from HTTP/1.1 and HTTP/3. |
| Row 11: a TCP reset is `.Peer_Reset` | `.Peer_Closed`, unchanged | core:net reports a TCP reset as `Connection_Closed`, the value of a close. |
| Row 1 vs row 2 for a nil pointer | A nil argument to a begin or init is `.Invalid_Config`; any other call on a nil or never-begun handle `.Not_Initialized` | A nil handle passed to its own begin is the caller's argument. |
| Section 5, rule 3 | The scheduler keeps `.Waiting` only from the task's `on_cancel`, and not while the runtime stops | A plain resume that arms a wait while a cancel is pending must still see on_cancel promptly; during a stop workers leave once nothing is ready. |
| Section 5, rule 4 | One helper, `stream_teardown`, with `STREAM_TEARDOWN_TIMEOUT` (1 s) | The facades share it; a Stream that cannot be waited on, or does not settle in time, ends the teardown and `stream_destroy` releases the rest. |
| `body_decoder_init` refusals of a validated config are row 21 | `.Invalid_Config`, unchanged | `max_encoded_bytes` and `max_decoded_bytes` reach the capsule unchecked: a refusal can be the caller's. |
| `stream_dial_tls` allocation failure | `.Allocation_Failed` with its cause, through `error_from_tls` | As drafted; noted because the dial used to report it as `.Invalid_Config`. |
| Section 1, budget refusals: facades allocate with `budget_allocate`/`budget_reserve`; `Foreign_Root` is `.Capacity` | No facade calls `budget_allocate`. A binding or scope the facade opens maps its error through `budget_allocator_failure`/`budget_failure` (src/errors.odin) and keeps it in `budget`: the scope's `Overflow`, `Limit_Exceeded`, `Closed`, `Depth_Exceeded` → `.Capacity`; `Foreign_Root` and `Invalid_*` → `.Invalid_Config`; the scope's `Allocation_Failed` and a backing allocator's `mem.Allocator_Error` → `.Allocation_Failed` with the backing cause (`.Out_Of_Memory` when there is none); `Unsupported_Mode` → `.Unsupported`. A plain `make` through a budget allocator goes through `allocation_failure_budget`, which reads the binding's `rejected` count before and after: `.Capacity` for a refusal, with the binding's `last_rejection` (`budget.Stats`, the scope's reason: `Limit_Exceeded`, `Closed`, ...) for `budget`; else `.Allocation_Failed` with the allocator's cause. The HTTP/1.1 client and server keep that reason in `budget`, the HTTP/2 server in `H2_Failure.budget` for a request's trailer copy, and a websocket session in `WS_Close.budget` (`ws_session_message_send`, a message the peer sends) | A foreign root is a scope from another tree that the caller passed: a wrong argument, not a full budget. The count tells a refusal from out-of-memory; `last_rejection` says which `Budget_Error` it was. It is the binding's latest refusal, and each facade binding is used by its own task only. |
| `WS_Failure { status, upgrade, http, decode, tls, budget }` | no `budget` | A dial's allocations are not charged to a budget scope; a failed `ws_session_init` returns its budget refusal in the `Error` alone (D2). |

Left as they were (each reports the closest row, not the exact cause):

- `h2_fields_clone`, `h2_headers_clone`, `h2_tunnel_create` and the HTTP/3
  lane-field copies answer a bool: their allocation failures report
  `.Out_Of_Memory` (a budget refusal through the request allocator is
  told apart by `allocation_failure` where the facade calls it).
- An HTTP/3 request record or trailer copy that cannot be allocated inside the
  capsule's callbacks still resets the stream without a recorded Error
  (http3.odin `h3_on_request`, http3_client.odin `h3_exchange_on_trailers`,
  `h3_tunnel_head`).
- The websocket teardown still drops a finish or drain error once the
  session is tearing down (`ws_teardown_step`, `ws_drain`), and
  `ws_stream_arm` still ignores a sleep it cannot arm.
- The HTTP/2 server's output still resets a stream with INTERNAL_ERROR for
  an engine refusal without recording which (`h2_server_output`), except a
  field section past a fixed bound (`Header_Section_Oversized`), which ends
  the request with `.Capacity`.

D9 findings for the capsules' owners (not changed here): `signal_api.create`
answers a bool (its only failure past its arguments is its allocation, so
`.Out_Of_Memory` is exact); `http3.listener_listen` answers a bool (a failed
bind is reported as `Bind_Error.Unknown`); `http3.listener_step_drained`'s
`alive = false` carries no cause (`Invalid_Connection`).

Fixed later (plan 041, found by plan 039's tests):

- **HTTP/1.1 server:** a request whose handler returned `.Done` was called
  once more with `request.closed` when the connection closed right after it
  (`Connection: close`, shutdown, `max_requests`). Only a connection that
  ends before `.Done` gets that call now, as `H1_Handler` documents.
- **Unified client:** after `client_exchange_cancel`, `client_exchange_head`
  returned the head already received on HTTP/2 and HTTP/3. Head, read,
  write, finish and trailers now refuse a cancelled exchange on every
  protocol: the error it failed with before the cancel, else `.Cancelled`
  (row 13).
- **HTTP/2 client:** after the server's GOAWAY with an error code,
  `h2_client_failure` kept the code but its Error was `.None`. Row 12 is read
  this way: once a connection the server sent GOAWAY on has ended, and
  recorded no error of its own, its failure is `.Peer_Closed` whatever the
  GOAWAY's code (NO_ERROR included); while requests drain after a graceful
  GOAWAY it is still zero, as for any connection that runs.
- **HTTP/3:** `H3_Failure` gains `peer_code` (row 11). The capsule keeps the
  peer's RESET_STREAM code (`Client_Stream`, `Connect_Stream`, `Client` and
  `Client_Result`'s `reset_code`), because the QUIC connection forgets it
  once the stream is reaped. An exchange whose response stream the peer reset
  now fails `.Peer_Reset` with the code instead of `.Network_Error`
  (`Protocol_Failed`); H3_REQUEST_REJECTED keeps `not_processed`. A tunnel
  the peer reset keeps the code in `h3_tunnel_failure`.

Fixed later (plan 047):

- **HTTP/2 client:** after a graceful GOAWAY (NO_ERROR) from a server that
  keeps its connection open, the client ran the server's two-phase shutdown:
  GOAWAY, a PING, and the final GOAWAY only once the PING was answered. A
  server that ignored the PING held the client until it closed (about 5 s
  against the raw test peer) or until the settings timeout ended the
  connection as `.Timeout` (10 s); `h2_client_shutdown` waited the same way.
  The barrier protects streams the peer may be opening, and a server opens
  none to a client (push is disabled), so the client now sends one GOAWAY
  (`http2.connection_shutdown_begin` with `barrier = false`) and closes once
  no exchange is open; after the server's GOAWAY its failure is
  `.Peer_Closed`. (Plan 062 later gave the HTTP/2 server the same single
  GOAWAY with no PING barrier, as Go's server does: both roles now shut down
  that way; v0.12.0 gave h2_server_shutdown the PING barrier
  back, the idle, aged and peer-GOAWAY paths keeping the single GOAWAY.)

Changed after v0.10.0:

- **HTTP/3 client:** a server that closes the connection cleanly
  (CONNECTION_CLOSE with H3_NO_ERROR, or transport error 0) no longer fails an
  exchange whose response bytes already arrived: the exchange stays up and
  `h3_exchange_read` delivers the buffered tail, then ends as usual
  (`client_peer_closed`, `client_peer_draining` in src/http/v3/client.odin;
  `conn.read` returns bytes admitted before the close). A clean close with no
  response bytes buffered fails the exchange with `client = .Peer_Closed`
  (`.Peer_Closed`, row 12: the peer's orderly end, as an HTTP/2 GOAWAY and
  close is); an error close still fails it with `client = .Network`
  (`.Network_Error` + `net.UDP_Recv_Error.Connection_Refused`, row 20; it was
  `Invalid_Connection` until the consistency review).
- **Any-thread shutdowns:** `server_shutdown`, `h1_server_shutdown`,
  `h2_server_shutdown`, `h3_listener_shutdown` and `h3_listener_wake` enter a
  gate the handle's destroy closes before it frees anything (section 4). A
  call that races the destroy, or comes after it, does nothing; they return
  no `Error`.
- **Server admission:** a TCP socket past `max_connections`,
  `max_connections_per_address` or `memory_limit`'s stop line (98%) is
  closed at accept; at `max_handshakes` the server accepts no TCP socket
  until a slot is given back, so new connections wait in the listen queue.
  An HTTP/3 Initial past `max_handshakes` or the stop line is refused. These are load decisions, not failures: no
  handler runs, no `Error` is returned, and `server_failure` stays zero. At
  95% of `memory_limit` idle connections are shut down as
  `h1_server_shutdown`/`h2_server_shutdown` do. A negative `memory_limit` is
  `.Invalid_Config` from `server_begin` (row 1).
- **Server memory minimum:** `server_begin` plans its pools from
  `memory_limit` and scales them down with it: fewer request blocks, record
  units and sessions, and a zero `max_connections` derived as what the
  connection share holds. It is `.Invalid_Config` (row 1) below the least
  plan, a limit that cannot give each of the W workers and the shared
  overflow one of every pool's least share, and when an explicit
  `max_connections` needs more than the connection share: an explicit
  count is refused, never lowered. `server_memory_required(shape)` is that
  minimum for any shape, and `server_memory_plan(limit, shape).shortfall_bytes`
  says by how much a limit misses it. Over TLS with HTTP/1.1 and HTTP/2 at
  the default limits it is
  `W × 524,571 + 10,624 + 45,120 + 100 × max(⌈233,472 × (W + 1) / 15⌉, ⌈614,464 / 5⌉, ⌈76,032 × (W + 1) / 3⌉)`:
  the workers' fixed cost (`SERVER_WORKER_FIXED_BYTES`), one connection's TLS
  state and HTTP/2 heap (`server_connection_state_bytes`), plus the larger of
  one TLS record unit (`TLS_UNIT_RECORDS` records and two batches) per share
  out of 15%, one WebSocket session slot out of 5%, and two `h2.buffer`
  buffers (38,016 B each) per share out of 3%. That is 12,869,615
  bytes at W = 1, 14,826,028 at W = 4 and 100,477,216 at W = 32. Over
  cleartext the TLS state is not there and the TLS term becomes one large
  request slot per share, 16 × 65,536 × (W + 1).
- **`request_peer_identity`** (the client certificate of the request's connection)
  returns a value, never an `Error`: the zero `Peer_Identity` over cleartext,
  without `client_auth`, or when the client sent no certificate.
- **Websocket tunnel entry points:** `ws_accept_h2`, `ws_accept_h3` and
  `ws_connect_h2` return `.Wrong_Task` off the connection's (the listener's,
  the client's) task before they read the request or touch the session.
- **Nil response handle:** `response_send`, `response_exchange_init`,
  `response_bytes`, `response_text` and `response_trailers` return
  `.Not_Initialized` for a nil `w` (row 2), as `response_min_rate` and
  `request_body_read` do; a nil `x` with a valid `w` is still
  `.Invalid_Config`.
- **A head the protocol cannot carry:** `response_send` (`h1_respond`,
  `h2_respond`, `h3_respond`) returns `.Capacity` (row 7) for a head the
  exchange accepted that the request's protocol cannot send, before anything
  is sent: HTTP/1.1's encoder past `http.MAX_HEADER_SIZE` with the status line
  and framing fields (`Header_Oversized`, which was `.Invalid_Config`),
  HTTP/2's `header_fields` and `header_list_bytes`, HTTP/3's
  `H3_RESPONSE_FIELDS` and `http3.RESPONSE_BLOCK_BYTES`. Any other head the
  HTTP/1.1 encoder refuses stays `.Invalid_Config`.
- **An HTTP/2 head the peer's limit refuses:** the engine reports a field
  section past a bound that does not change for its stream (more fields than
  `header_fields`, a size past `header_list_bytes` or the peer's
  SETTINGS_MAX_HEADER_LIST_SIZE, an HPACK block past `header_block_bytes`) as
  `HTTP2_Error.Header_Section_Oversized`, no longer as `Limit_Exceeded`, which
  now means only "no room now" (a full output queue, every stream slot taken).
  `h2_engine_error` maps it to `.Capacity` (row 7). A response head or trailers
  the server finds over the peer's limit when it sends them (after
  `response_send` took them within its own limits) resets the stream with
  INTERNAL_ERROR at once and the request ends with `.Capacity`
  (`request_failure`, `h2_request_read`); the server used to retry the head on
  every pass until the stream's deadline. The 100 (Continue) head and
  `h2_tunnel_accept` return `.Capacity` to the caller instead of `.Pending`.
  The client's request head over the server's limit fails `h2_exchange_begin`
  and `h2_tunnel_open` with `.Capacity` at once, also while other exchanges
  are open (it was `.Pending` until they ended), and its request trailers
  `h2_exchange_finish` with `.Capacity` (it was `.Pending` for good).
- **Budget refusal of a plain `make`:** a `make` through a budget
  allocator that the scope refused now names the reason. The budget allocator
  records it in `budget.Stats.last_rejection` and, for the refusing thread
  alone, in `budget.thread_rejections()` (`record_failure`,
  src/budget/allocator.odin), and `allocation_failure_budget`
  (src/errors.odin) returns it with the `.Capacity` `Error`, so
  `h1_exchange_failure` and `h1_server_failure` report `budget =
  .Limit_Exceeded` (or `.Closed`, ...) instead of zero for the exchange's
  buffers, its final head and coded-body copies, the connection's buffers and
  a request's header table. A request header table refused by the request
  scope also no longer reads the request's binding after closing it. The
  HTTP/2 server's trailer copies (a request's, and `h2_respond_trailers`)
  put the reason in `h2_server_failure(s).budget`, and a websocket session's
  refused send or peer message in the new `WS_Close.budget`
  (`ws_session_closed`).
