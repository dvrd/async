# Facade error model

> Approved in plan 036 (step 1 review), with the decisions recorded in
> section 7, and applied by plan 036: section 8 says where the result differs
> from the draft and what was left as it was. Sections 1-5 are the rules;
> section 6 is the site-by-site change list, written against commit a5561e6
> (line numbers drift). docs/migration.md lists the changes for consumers.

The root package (`shared:async`, `src/*.odin`) returns one `Error` from
every facade: transport, HTTP/1.1, HTTP/2, HTTP/3, websocket, the unified
server and client, coding and deferred work.

```odin
Error :: struct {
	kind:             Error_Kind,
	system_code:      i32,
	network_cause:    net.Network_Error,
	allocation_cause: mem.Allocator_Error,
}
```

The kind tells the caller **what to do** (fix the call, retry, wait, read on,
give up); the cause fields and the handle's `*_failure` tell **why**. A
condition has exactly one kind, whichever facade reports it.

## 1. One kind per condition

"Cause" names what must be filled whenever the kind is returned: one of the
three `Error` fields, or a field of the handle's failure struct (section 2).
An `Error` whose cause column is filled must never leave that field zero; when
no field fits, the failure struct carries the detail.

| # | Condition | Kind | Cause that must be filled | Replaces today |
| --- | --- | --- | --- | --- |
| 1 | Bad argument or config value from the caller (nil pointer argument, value out of range, deadline of another runtime, header the encoder refuses, payload over a per-call limit the caller controls, text that is not UTF-8) | `.Invalid_Config` | none; the failure struct's protocol detail when an encoder judged it (`http`, `upgrade`) | unchanged for real arguments; it stops meaning rows 2-4, 5, 7, 13 and 16 |
| 2 | Invalid handle: never begun, destroyed, zeroed, stale id (`H2_Stream_Id`/`H3_Stream_Id` of a released request), Stream already handed to `stream_connection` | `.Not_Initialized` | none | `.Invalid_Config`, `.Closed` for stale ids |
| 3 | Begin on a live handle | `.Already_Initialized` | none | unchanged |
| 4 | Wrong phase: the call is never valid in the handle's current state (write after finish, HTTP/1.1 head before the request body is complete while no early final response arrived, read before the head, respond twice, read the body of a request accepted as a tunnel, finish short of `content_length`, I/O on a Stream still handshaking) | `.Wrong_Phase` **(new)** | none | `.Invalid_Config`, `.Closed` (H2 write after finish), `.Already_Initialized` (H2/H3 respond twice), `.Not_Started` (Stream) |
| 5 | Wrong task (section 4) | `.Wrong_Task` | none | unchanged where checked; added where missing |
| 6 | Local policy refused: the address policy refused every resolved address; a websocket upgrade refused by policy or handshake and **already answered** | `.Refused` **(new)** | address policy: none; websocket: the failure's `status` and `upgrade` | `.Invalid_Config` (dial.odin:467), `.Unsupported` (server.odin:847), `{.Network_Error, Protocol_Failed}` for a refused `ws_dial` (websocket.odin:2360) |
| 7 | A bound was reached: input over a configured limit (body, head, field count, message, frame, informational heads), a fixed table full (lanes, tunnel slots, DNS ids: resolver busy), a budget refusal | `.Capacity` | the failure's detail: `http` (`Body_Oversized`, `Header_Oversized`, ...), `budget` (row 8), `message`/`frame` for websocket | `{.Network_Error, Protocol_Failed}` (H1 limits), `.Invalid_Config` (DNS `.Busy`, ws message over limit), `.Network_Error` (H2 informational limit) |
| 8 | Budget refusal (`shared:async/budget` said no: `Limit_Exceeded`, `Closed`, `Depth_Exceeded`, `Overflow`, `Budget_Rejected`; a `Foreign_Root` scope is the caller's, row 1) | `.Capacity` | `budget: Budget_Scope_Error` in the failure struct, never zero, a plain `make`'s refusal included: `H1_Failure`, `H2_Failure` (a request's trailer copy too), `WS_Close` (a refused send or peer message) | `.Allocation_Failed` + hard-coded `.Out_Of_Memory` |
| 9 | Real allocation failure | `.Allocation_Failed` | `allocation_cause` = the allocator's own error, never hard-coded | `.Out_Of_Memory` hard-coded, cause dropped, or reported as `.Invalid_Config`/`.Network_Error` (sites in section 6) |
| 10 | No room now (backpressure) **and the facade wakes the caller when room opens** (owner's resume, the tunnel's step, `on_writable`) | `.Pending` | none (the doc comment names the wake) | `.Capacity` in `ws_session_message_send` and `h2_tunnel_open`'s slot check |
| 11 | Peer reset the stream (H2 `RST_STREAM`, H3 stream reset) | `.Peer_Reset` **(new)** | the failure's `peer_code` (H2/H3 code) | `.Closed` (H2 exchanges, H2/H3 requests), `.Cancelled` (H2/H3 tunnels, Saba's adapters). A TCP reset stays `.Peer_Closed`: the fork's `TCP_Recv_Error`/`TCP_Send_Error` report it as `Connection_Closed`, indistinguishable from a close |
| 12 | Peer ended its side cleanly (EOF, END_STREAM, GOAWAY, websocket Close frame, an early final response that stops the upload) | `.Peer_Closed` | `network_cause` when it came from the transport | `.Closed` for the early response (H1, H2) and for GOAWAY (H2 begin) |
| 13 | Local cancel (`*_cancel`, the task's cancel) | `.Cancelled` | none | unchanged, but it no longer means a peer reset |
| 14 | Local close: this side closed, shut down or destroyed the handle or its parent (`client_destroy`, `client_shutdown`, `h2_client_shutdown`, a local tunnel reset) | `.Closed` | none | unchanged; it stops meaning rows 4, 11, 12 and bridge faults |
| 15 | Deadline passed (per call, per exchange, handshake, settings, HTTP/2 frame-read (plan 082), close or write deadline, a minimum rate) | `.Timeout` | none | `.Network_Error` (H2 settings timeout), `.Closed` (H2 close/write deadline), request `reset` bool (H2 server request deadline) |
| 16 | TLS configuration rejected locally (trust roots, credentials, SNI name, ALPN set, `Invalid_Config`) | `.Invalid_Config` | `tls` in the failure struct (`Stream_Failure`, `Client_Failure`, `WS_Failure`) | `{.Network_Error, Protocol_Failed}` in `error_from_tls` and `accept_tls_begin`; detail lost on a failed accept |
| 17 | TLS certificate or handshake failure (alerts, bad certificate, protocol version, no ALPN overlap) | `.Network_Error` | `network_cause = Connection_Error.Protocol_Failed` **and** `tls` in the failure struct | unchanged kind; the `tls` detail becomes reliable (accept, H3, websocket dial) |
| 18 | Feature not supported (trailers after a Content-Length body on H1 (chunked uploads work since plan 060), trailers on H1/H3 responses, extended CONNECT not enabled by the peer, no I/O backend, no `dup` on the platform) | `.Unsupported` | none | `.Invalid_Config` (H3 `.Invalid_Request` from a peer without CONNECT), `.System_Error` (`dup` on Windows) |
| 19 | Invalid peer data (malformed frame or head, framing conflict, coding error, truncated body, bad handshake answer) | `.Network_Error` | `network_cause = Connection_Error.Protocol_Failed` **and** the failure's protocol detail (`http`, `engine`, `client`, `decode`, `frame`) | `.Network_Error` with no cause (H2, H3), `.Invalid_Config` (H3 `.Source`), `.Closed` (H3 `.Failed`) |
| 20 | Transport or system failure | `.Network_Error` / `.System_Error` | `network_cause` / `system_code`, always | the same kinds with the cause dropped (H2 driver, H3 dup, `connection.translate`) |
| 21 | Internal contract fault (bridge fault, a capsule rejecting what the facade built, an "unreachable" branch) | `.Network_Error` | `network_cause` = the `Connection_Error` naming the fault (`Invalid_Connection`, `Invalid_Operation`, `Invalid_Count`) | `{.Closed, Protocol_Failed}` (bridge fault), `.Invalid_Config` (H3 `.Source`, exchange refusals) |

`.Pending` keeps its runtime meaning everywhere: not ready yet, return
`.Waiting` and the named wake runs you again. A facade that cannot arm a wake
for "no room" returns `.Capacity` (row 7), never `.Pending`.

### New `Error_Kind` values

Three, appended after `Partial_Datagram` in src/runtime/runtime.odin so no
existing ordinal moves:

| Kind | Why no existing kind fits |
| --- | --- |
| `Wrong_Phase` | `.Invalid_Config` says "change the argument"; a wrong-phase call has right arguments at the wrong time. `.Not_Started`/`.Already_Started` are the scheduler's own states. Pairs with `.Wrong_Task`. |
| `Peer_Reset` | `.Peer_Closed` is a clean end the caller reads past; a reset loses data. `.Cancelled` must mean only a local cancel. |
| `Refused` | A refusal is final and, for websocket, already answered: the caller must neither retry nor answer. `.Unsupported` (feature missing) and `.Invalid_Config` (fix your call) both invite the wrong action. |

**D1:** approve the three names, or fold `Refused` into `.Unsupported` and keep
two.

### `error_from_net` and `error_from_tls`

`error_from_net` (transport.odin:789) is unchanged: the fork has no TCP reset
variant to map to `.Peer_Reset`.

`error_from_tls` (transport.odin:837) maps each TLS error to the row it belongs
to, instead of one `{.Network_Error, Protocol_Failed}`:

| TLS error | Kind | Cause |
| --- | --- | --- |
| `General_Error.Invalid_Config`, `.Invalid_Input`, `.Invalid_Trust_Roots`, `.Invalid_SNI_Hostname`; a `Certificate_Error` not in the next row (a chain or key, `.Invalid_Handle`, `.Invalid_Lease`, `.No_Certificate`) | `.Invalid_Config` | `tls` |
| `Certificate_Error.Certificate_Closed` / `.Busy` / `.Capacity`, `.Identity_Exhausted` | `.Closed` / `.Wrong_Phase` / `.Capacity` | `tls` |
| `General_Error.Deadline_Unsupported`, `.Nonblocking_Socket`, `.Unsupported_Client_Certificate_Requested` | `.Unsupported` | `tls` |
| `General_Error.Invalid_State` | `.Wrong_Phase` | `tls` |
| `General_Error.Limit_Exceeded` | `.Capacity` | `tls` |
| `General_Error.Address_Refused` | `.Refused` | `tls` |
| `General_Error.Name_Resolution_Failed` | `.Network_Error` | `network_cause = Resolve_Error.Unable_To_Resolve` |
| `General_Error.Cancelled` | `.Cancelled` | `network_cause = Connection_Error.Cancelled` |
| `General_Error.Entropy_Unavailable`, `.Clock_Unavailable`, `.Failed_Key_Share_Generation` | `.System_Error` | `tls` (no errno exists) |
| `General_Error.Early_Data_Rejected`, every `Protocol_Error` alert except `Close_Notify` | `.Network_Error` | `Protocol_Failed` + `tls` |
| `Protocol_Error.Close_Notify`, `io.Error.EOF` | `.Peer_Closed` | `Connection_Error.Peer_Closed` |
| `io.Error.Unexpected_EOF` | `.Network_Error` | `Protocol_Failed` (a truncation is invalid peer data) |
| other `io.Error` | `.Network_Error` | `Protocol_Failed` + `tls` |
| `runtime.Allocator_Error`, `net.*` | unchanged (`.Allocation_Failed` + cause; `error_from_net`) | |

#### The TLS error is one union

Package `tls` has one error type, `tls.Error` (`TLS_Error`), a
`union #shared_nil` as in the fork's `core:crypto/tls`, and every procedure
of the package that reports an error returns it. A cause is an enum member
whose enum starts with `None`; no procedure returns a struct of the shape
`{kind, cause...}`.

- Each enum is one area, and a cause has one name in the package:
  `General_Error` (what has no area: `Invalid_State`,
  `Destination_Undersized`, `Entropy_Unavailable`, ...), `Protocol_Error`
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

### `connection.translate` keeps the runtime cause

`translate` (`connection_translate` in src/connection.odin since the bridge moved into the root) maps every kind without a
`network_cause` (`System_Error`, `Allocation_Failed`, `Wrong_Task`,
`Invalid_Socket`, `Task_Busy`, `Unsupported`, ...) to `TCP_*_Error.Unknown`,
dropping `system_code`, `allocation_cause` and the kind. The bridge keeps the
untranslated `Error` beside the net error it reports (`translate_kept`: one
per connection, first wins), and the Stream returns that `Error` instead of
`error_from_net(Unknown)` (`stream_net_error`). A failed close
(connection.odin:671, 737) reports `Close_Failed` and keeps its `Error` in
the same slot.

### Budget refusals are told apart from out-of-memory

The budget allocator turns a scope's refusal into `mem.Out_Of_Memory`
(`allocator_error`, src/budget/allocator.odin), so a `make` through a
budget binding cannot tell the two apart. Facade allocations that are charged to a budget
use `budget_allocate`/`budget_reserve`, which return `Budget_Error` (the
package's union) / `Budget_Scope_Error` (the scope's enum), then map by the
union's variant: a `Budget_Scope_Error` is the scope's answer
(`Limit_Exceeded`/`Closed`/`Depth_Exceeded`/`Overflow` give `.Capacity` with
`budget` set, `Foreign_Root` and `Invalid_*` give `.Invalid_Config`); a
`mem.Allocator_Error` is the backing allocator's failure and gives
`.Allocation_Failed` with that cause; a `Budget_Allocator_Error` is the
allocator's own refusal (`Invalid_*` give `.Invalid_Config`, `Overflow`
`.Capacity`). This replaces
`h1_budget_error` and `h1_allocator_error` (http1_server.odin:1345, 1357),
which websocket.odin also uses. A plain `make` through a budget allocator
(the H2 request allocator, websocket buffers) stays possible only where the
failure is reported as `.Capacity` **or** `.Allocation_Failed` after reading
`budget_stats(binding).rejected` before and after.

## 2. One failure accessor shape

Every handle that can fail has exactly one accessor:

```odin
X_Failure :: struct {
	error: Error,      // the terminal Error, the one the handle's calls return
	...                // protocol detail, zero when it does not apply
}
x_failure :: proc(h: ^X) -> X_Failure
```

- **Zero** while the handle has not failed, including before begin.
- **Valid from the first failure until `*_destroy`**, first failure wins.
  Reading it does not clear it.
- **Valid after a failed begin.** A begin that fails leaves the handle in a
  failed state that holds only its failure: `*_failure` reads it,
  `*_destroy` zeroes it, and a new begin on it starts over (it does not return
  `.Already_Initialized`). Today every begin either zeroes the handle
  (`accept_tls_begin` unwinds the Stream with its TLS error; client and H3
  begins zero `x`) or leaves stale state.
- **Callable from the owning task, or with no task running** (section 4).
- `error` is set whenever any detail field is: the detail never stands alone.

| Handle | Accessor | Struct (fields after `error`) | Change |
| --- | --- | --- | --- |
| `Stream` | `stream_failure(s)` | `Stream_Failure { tls: TLS_Error, dns: DNS_Error }` | **renames** `stream_tls_error(s) -> TLS_Error`; the TLS failure is kept after close and after a failed `accept_tls_begin` |
| `H1_Exchange` | `h1_exchange_failure(x)` | `H1_Failure { http, decode, budget }` | adds `error`, `budget` |
| `H1_Server` | `h1_server_failure(c)` | `H1_Failure` | was `-> http.Error`; the connection's first ending failure, never a per-request answer |
| `H2_Client` | `h2_client_failure(c)` | `H2_Failure { http, engine, peer_code, not_processed, budget }` | adds `error`, `budget`; the Stream error is kept (no longer a flag) |
| `H2_Exchange` | `h2_exchange_failure(x)` | `H2_Failure` | adds `error` |
| `H2_Server` | `h2_server_failure(s)` | `H2_Failure` | **new** (problem 5): the Terminal error, GOAWAY code and Stream error |
| `H2_Tunnel` | `h2_tunnel_failure(t)` | `H2_Failure` | **new**, gives the peer's RST code (dropped at http2_server.odin:1748 today). **D2** |
| `H3_Exchange` | `h3_exchange_failure(x)` | `H3_Failure { http, client, decode, not_processed }` | adds `error`; keeps the capsule error from a failed begin |
| `H3_Client_Tunnel` | `h3_tunnel_failure(t)` | `H3_Failure` | adds `error`; gets the handle and task checks it lacks |
| `H3_Listener` | `h3_listener_failure(l)` | `H3_Failure` | **renames** `h3_listener_error(l) -> Error` (plan 035 dropped this rename because the proc returned the `Error` itself; it now returns the struct). Also recorded when the capsule listener dies (http3.odin:310), and kept until destroy |
| `WS_Dial` | `ws_dial_failure(d)` | `WS_Failure { status, upgrade, http, decode, tls, budget }` | was `(status, Upgrade_Error, http.Error)` |
| `WS_Session` | `ws_session_closed(s) -> (WS_Close, bool)` | unchanged; `WS_Close.error` follows section 1 | none |
| `Client_Exchange` | `client_exchange_failure(x)` | `Client_Failure { protocol, http, decode, h2, h3, tls, budget }` | adds `error`, `budget`; keeps the dial Error and TLS detail when another connection is alive (client.odin:1217-1224 drops them today) |
| `Server` | `server_failure(s)` | `Server_Failure { tls }` | **new, D3**: the listener's fatal accept error (server.odin:1000-1004) and the H3 listener's |
| `Server_Request` | `request_failure(r)` | `Error` | **new, D3**: why `request_reset` is true (peer reset, connection lost, response exchange failed, server cancel, websocket abnormal close) |
| `Body_Encoder` | `body_encoder_failure(e)` | `Error` | **renames** `body_encoder_failed(e) -> bool`; `.Capacity` for an overflow of `max_output`, `.Allocation_Failed` + cause, `.Not_Initialized` for a nil or never-initialised encoder (the one exception to "zero before begin"), `.Network_Error`/`Protocol_Failed` never (the input is local) |

`Budget_Scope_Error` already has a root name; `budget` is added only where a budget
can refuse that facade's allocations. Every type a failure struct uses has a
root name (`HTTP_Error`, `Coding_Decode_Error`, `H2_Engine_Error` with its
variants `H2_General_Error` and `H2_Error_Code`, `H3_Client_Error`,
`WS_Upgrade_Error`, `TLS_Error`, `Budget_Scope_Error`).

### The protocol engines' own errors

The HTTP/2 engine (`shared:async/http/v2`) and the HTTP/3 codec
(`shared:async/http/v3`) report a union of causes, the way Odin's packages do:
the variant says where the error came from, its value says what, and there is
no kind that only points at another field.

```odin
// http/v2
Error :: union #shared_nil {HTTP2_Error, Error_Code, mem.Allocator_Error, budget.Scope_Error}
// http/v3
Error :: union #shared_nil {HTTP3_Error, Error_Code}
```

`HTTP2_Error` and `HTTP3_Error` are each package's own refusal (a bad
argument, a call in the wrong state, a bound of its own), named after the
package as Odin's `PNG_Error` and `ZLIB_Error` are; `Error_Code` is the RFC's code for what the
peer did; the allocator's and the budget's errors are themselves. Whom the
error ends is not a cause: `Error_Scope` (the stream or the connection)
travels beside the `Error`, as the last result of the procedure that judged
the peer's input or as the `scope` field of its result. What goes on the wire
for it is separate again: HTTP/2's `Terminal_Event.code` is the GOAWAY code,
and HTTP/3's `error_code(error, scope)` is the application error code.

`H2_Failure.engine` carries the HTTP/2 union. `h2_engine_error` maps it to the
root `Error`: an `Error_Code` is row 19, `HTTP2_Error.Limit_Exceeded` and a
`budget.Scope_Error` are `.Capacity`, an allocator's error is `.Allocation_Failed`
with that cause, `Invalid_State` is `.Wrong_Phase`, `Invalid_Config` and
`Invalid_Input` are `.Invalid_Config`, `Closed` is `.Closed`, and
`Destination_Undersized` and `Overlapping_Buffers` are row 21.

## 3. Capsule error types and bool results at the root

A capsule reports an error as Odin's own packages do: one union per package,
`Error :: union #shared_nil { ... }`, whose variant says where the error came
from and whose value says what. There is no `kind` field and no kind that only
says to read another field: a failed allocation is the allocator's
`mem.Allocator_Error`, a scope's refusal the scope's `Scope_Error`.

| Package | Union | Variants | Root names |
| --- | --- | --- | --- |
| `owned` | `Error` | `Owned_Error`, `mem.Allocator_Error` | `Owned_Error`, `Owned_General_Error` |
| `budget` | `Error` (allocator and scope-tree procedures; the scope procedures return `Scope_Error` alone) | `Scope_Error`, `Allocator_Error`, `mem.Allocator_Error` | `Budget_Error`, `Budget_Scope_Error`, `Budget_Allocator_Error` |
| `http` | `Error` | `HTTP_Error`, `mem.Allocator_Error` | `HTTP_Error`, `HTTP_General_Error` |
| `http/hpack` | `Error` | `HPACK_Error`, `mem.Allocator_Error` | none |
| `websocket` | `Error` (the message procedures; frame and upgrade return `Frame_Error` and `Upgrade_Error` alone) | `Message_Error`, `mem.Allocator_Error` | `WS_Error`, `WS_Message_Error` |
| `compress` | `Error` (the one-shot Brotli procedures; the step codecs return `Decode_Error` alone) | `compress.General_Error`, `Brotli_Error`, `io.Error`, `runtime.Allocator_Error` | none |
| `tls` | `Error` | among others `Certificate_Error` (a chain or key, or a `Certificate` refusing a call) | `TLS_Error`, `Certificate_Error` |

A package whose causes are one area names its enum after the package, acronyms
in capitals, as Odin's `PNG_Error` and `ZLIB_Error`: `HTTP_Error`,
`HPACK_Error`, `HTTP2_Error`, `HTTP3_Error`, `Owned_Error`. `General_Error` is
left to a package with several areas and a shared bucket (`tls`). At the root,
`<Prefix>_Error` names a package's union, the type its procedures return and
the root's failure structs hold (`HTTP_Error` is `http.Error`, `Owned_Error`
is `owned.Error`, `TLS_Error` is `tls.Error`); the package's own enum, whose
name already carries the package, takes `<Prefix>_General_Error`
(`HTTP_General_Error` is `http.HTTP_Error`, `Owned_General_Error` is
`owned.Owned_Error`, `H2_General_Error` is `http2.HTTP2_Error`).

Two variants of one union may share a member name (`budget.Scope_Error` and
`budget.Allocator_Error` both have `Overflow`; no two enums of `tls` do).
Odin refuses the bare
`.Overflow` for such a union: write the enum's name,
`error == budget.Allocator_Error.Overflow`. A member that exists once
compares bare, as in `error == .Limit_Exceeded`.

Rule: a root proc declared in `src/*.odin` returns `Error`; the capsule's
detail lives in the handle's failure struct. Aliases of capsule procs
(`exchange_*`, `offload_*`, `budget_*`, `root_pool_*`, ...) keep their
capsule's types, as section 1 of docs/naming.md keeps their verbs.

| Proc | Today | Proposed | Note |
| --- | --- | --- | --- |
| `response_exchange_init` | `-> Exchange_Error` | `-> Error` | `Invalid_State` gives `.Wrong_Phase`, `Allocation_Failed` gives `.Allocation_Failed` + cause, `Budget_Rejected` gives `.Capacity`. surf tests/support/site/site.odin:223 reads only `.kind` |
| `h1_exchange_check` | `-> http.Error` | `-> H1_Failure` | a validator: `error` is `.Invalid_Config`/`.Unsupported`, `http` says which rule |
| `ws_dial_failure` | `-> (int, Upgrade_Error, http.Error)` | `-> WS_Failure` | section 2 |
| `h1_server_failure` | `-> http.Error` | `-> H1_Failure` | section 2 |
| `stream_tls_error` | `-> TLS_Error` | `stream_failure -> Stream_Failure` | section 2 |
| `h3_listener_error` | `-> Error` | `h3_listener_failure -> H3_Failure` | section 2 |
| `credential_store_from_pem`, `credential_store_destroy` | `TLS_Error` (its `Credential_Error` and `Credential_Store_Error` variants; a struct named `Credential_Error` when this was written) | **keep (D4)** | key material with no handle to hold a failure (`from_pem` returns nil on failure); same family as the `root_pool_*` and `server_ticket_keys_*` aliases, which return capsule errors. Alternative: `-> (^Credential_Store, Error)` and lose which PEM part failed |
| `offload_submit_deferred` | `(Offload_Handle, Offload_Error)` | **keep (D4)** | the sibling of the alias `offload_submit_scoped`; changing one of the pair splits the offload surface |
| `body_decoder_step` | `-> Coding_Decode_Result` | keep | a codec step's result (status, counts, error), not a failure report |
| `ws_accept_h1/h2/h3` | `(WS_Refusal, Error)` | keep | `WS_Refusal` is what the caller sends; `Error` follows section 1 |

Bool results:

| Proc | Today | Proposed |
| --- | --- | --- |
| `body_encoder_failed(e) -> bool` | true for nil, uninitialised and failed alike; brotli codec errors never reported | `body_encoder_failure(e) -> Error` (above) |
| `body_encoder_finish(e) -> bool` | false = pull first, or failed, or nil | `-> Error`: `.None` finished, `.Pending` pull output first, else the failure |
| `deferred_producer(d) -> (Deferred_Producer, bool)` | false = not begun or retain refused | `-> (Deferred_Producer, Error)`: `.Not_Initialized`, `.Closed` (released) |
| `ws_session_message_next(s, out) -> bool` | false = invalid, `out == nil`, or nothing yet; never says the session ended | `-> Error`: `.None` message in `out`; `.Pending` none yet; `.Not_Initialized`/`.Invalid_Config`; after the last message of an ended session, the session's end kind (`.Peer_Closed` clean close, `.Closed` local, `.Peer_Reset`, ...) |

Kept as bools (they answer a question, they do not report success):
`deferred_producer_complete` (was this the first completion), `deferred_poll`,
`stream_idle`, `stream_quiescent`, `h1_exchange_reusable`, `h2_client_can_open`,
`request_closed`, `request_reset`, `*_exchange_sent`, the `*_detach` ok flags,
`address_public_only`, `deadline_expired`.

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
  or a data race (`h2_client_destroy`, `h3_listener_destroy`,
  `h3_exchange_destroy`, every H1 and websocket proc).
- **Any-thread by design**, unchanged and documented as such: the server
  side's `*_shutdown` (`server_shutdown`, `h1_server_shutdown`,
  `h2_server_shutdown`, `h3_listener_shutdown`), `h3_listener_wake`,
  `h1_server_stats` and `h2_server_stats` (atomic counters, behind the same
  gate as the shutdowns), `h3_listener_port`, `server_port`,
  `deferred_producer_complete`,
  `deferred_producer_release`, the `request_*` field getters (method, path,
  headers, `request_peer`, ...), and the pure procs (`error_from_*`,
  `deadline_*`, `coding_*`, `address_public_only`). The shutdowns,
  `h3_listener_wake` and the two stats calls pass a gate (`Any_Thread_Gate`, server.odin) that the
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

## 6. Site-by-site change list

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
| dial.odin:553 | `error_from_dns` | DNS statuses (`No_Data`, `Name_Error`, `Malformed`, `Truncated`, `Limit`, `Alias_Cycle`, ...) collapse to `Unable_To_Resolve` | unchanged kind and cause (the fork's `Resolve_Error` has only `Unable_To_Resolve` and `Allocation_Failure`); the status is kept as `Stream_Failure.dns: DNS_Error` (**D8**) |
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
| client 517, 821 | `h2_exchange_begin`, `h2_tunnel_open` | `h2_client_fields` `http.Error` dropped → `.Invalid_Config` | `.Invalid_Config` (bad URL/method) or `.Capacity` (`Header_Limit`), `http` kept |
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
| http3.odin:492, 530, 562, 599 | request procs | `.Closed` (complete or reset) | `.Closed` / `.Peer_Reset` / the connection's `error` |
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
| client 395, 791 | resume | `.Capacity` (every lane held) arrives as a stored failure; begin's doc says begin returns it | unchanged kind; doc corrected |
| client 472, 960, http3.odin:653 | write procs | `.Closed` after finish | `.Wrong_Phase` |
| client 475, 501 | `h3_exchange_write`, `_finish` | `.Invalid_Config` (over / short of `content_length`) | over → `.Invalid_Config`; short → `.Wrong_Phase` |
| client 1025 | `h3_client_tunnel_reset` | `.Closed` with `client = .Cancelled` | `.Closed`, `client` zero |
| client 1149 | `h3_target_init` | system roots load failure ignored | `.Invalid_Config` + `tls` (row 16), unless the caller gave roots |
| client 1286-1298 | `h3_client_error` | `Source`/`Invalid_Request` → `.Invalid_Config`; `Body_Limit` → `.Capacity`; `Network`/`Certificate`/`Protocol`/`Request_Rejected` → `.Network_Error` without cause | `Source` → row 21; `Invalid_Request` → `.Invalid_Config` at begin, `.Unsupported` from a peer without CONNECT; `Certificate` → row 17 (`tls` = `Bad_Certificate`, as client.odin:829-835 does); `Protocol` → row 19; `Request_Rejected` → `.Peer_Reset` + `not_processed`; `Peer_Reset` (any other reset of the response stream, plan 057; before, the capsule reported it as `Protocol`) → `.Peer_Reset` + `peer_code`; `Network` → `.Network_Error` + `Invalid_Connection`; `Peer_Closed` (a clean close before the response, added after v0.10.0) → `.Peer_Closed` |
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
| server 898-899 | `server_config_resolve` | `.H3` without TLS → `.Invalid_Config` | unchanged |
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
  an engine refusal without recording which (`h2_server_output`).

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
  that way.)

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
  (`.Network_Error` + `Invalid_Connection`).
- **Any-thread shutdowns:** `server_shutdown`, `h1_server_shutdown`,
  `h2_server_shutdown`, `h3_listener_shutdown` and `h3_listener_wake` enter a
  gate the handle's destroy closes before it frees anything (section 4). A
  call that races the destroy, or comes after it, does nothing; they return
  no `Error`.
- **Server admission:** a TCP socket past `max_connections`,
  `max_connections_per_address`, `max_handshakes` or `memory_limit`'s stop
  line (98%) is closed at accept, and an HTTP/3 Initial past `max_handshakes`
  or the stop line is refused. These are load decisions, not failures: no
  handler runs, no `Error` is returned, and `server_failure` stays zero. At
  95% of `memory_limit` idle connections are shut down as
  `h1_server_shutdown`/`h2_server_shutdown` do. A negative `memory_limit` is
  `.Invalid_Config` from `server_begin` (row 1).
- **`request_peer`** (the client certificate of the request's connection)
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
- **Budget refusal of a plain `make`:** a `make` through a budget
  allocator that the scope refused now names the reason. The budget allocator
  records it in `budget.Stats.last_rejection` (`record_failure`,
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
