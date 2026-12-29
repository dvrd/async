# Facade error model

Errors are unions of causes, as Odin's own packages report them. [migration.md](migration.md) lists what each release changed.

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
  `ensure` (kept with `-disable-assert`), with the proc's name.
- **Any-thread by design**, unchanged and documented as such: the server
  side's `*_shutdown` (`server_shutdown`, `h1_server_shutdown`,
  `h2_server_shutdown`, `h3_server_shutdown`), `h3_server_wake`,
  `h1_server_stats`, `h2_server_stats`, `h3_server_stats`, `server_h3_stats`
  and `server_memory` (atomic counters, behind the same gate as the
  shutdowns), `h3_server_port`, `server_port`,
  `deferred_producer_complete`,
  `deferred_producer_release`, the `request_*` field getters (method, path,
  headers, `request_peer_identity`, ...), and the pure procs (`error_from_*`,
  `deadline_*`, `coding_*`, `address_public_only`). The shutdowns,
  `h3_server_wake` and the five reports pass a gate (`Any_Thread_Gate`,
  server.odin) that the handle's destroy closes: a call racing the destroy,
  or made after it, does nothing and reports zeros. `client_shutdown` and `h2_client_shutdown` are not any-thread: they
  return `.Wrong_Task` off the owner's task. `ws_session_stats` is an
  accessor (owner or no task); `request_trailers` (HTTP/3) and
  `request_failure` read the connection's records and take the request's
  task.
- `deferred_*` and `body_encoder_*`/`body_decoder_*` check no task: a
  `Deferred` keeps no task to compare (`deferred_poll` and `deferred_destroy`
  belong to the waiting task by contract), and a codec is plain memory.
- A failed check is never recorded into the handle's failure (it would race
  with the owner).

## 5. Teardown after cancel

A cancelled task may wait, with a deadline:

1. `sleep_current_task` accepts a cancelled task when the deadline is set; a
   zero deadline returns `.Cancelled`.
2. `owned_socket_locked` accepts a cancelled owner for waits (`wait_stream`,
   `wait_datagram`) that carry a deadline. Reads, writes, connects and new
   sockets stay refused.
3. The scheduler keeps `.Waiting` from a cancelled task's callback when that
   callback armed a timer or an I/O wait, and rewrites it to `.Yield` otherwise.
4. The facades pass their teardown bound as the deadline and return `.Waiting`;
   once it passes they abort and end.

Runtime shutdown cancels every task, so `join` is delayed by at most the
longest teardown deadline.
