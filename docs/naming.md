# Facade naming

The root package (`shared:async`, `src/*.odin`) composes the capsules into
facades: transport, HTTP/1.1, HTTP/2, HTTP/3, websocket, the unified server
and client, coding and deferred work. This file fixes the verbs those facades
use, so one protocol's lifecycle reads like the next one's.

Scope: the procs and types declared in `src/*.odin`, and the root aliases of
key material whose lifecycle matches theirs (`server_ticket_keys_*`,
`quic_*`). The runtime aliases (`init`, `close`, `close_stream`, `shutdown`,
`destroy`, `cancel`, ...) and the `budget_*`, `scope_tree_*` and `owned_*`
aliases keep their capsule's verb, as do `signal_*`, `offload_*`,
`exchange_*` and `connection_*`, which were capsules until they moved into
the root, with the prefix of `src/async.odin`. Capsule names never change for
a facade's sake. A capsule's own names are listed where its sources are
(`src/<capsule>`), and docs/migration.md lists every rename: the `tls`
capsule's configuration names follow Go's `crypto/tls` (`next_protos`,
`root_cas`, `client_cas`, `Cert_Pool`, `Certificate`, `get_certificate`), with
this file's prefix rule for procedures (`certificate_*` takes `^Certificate`,
`cert_pool_*` takes `^Cert_Pool`).

## Rules

### Prefix

A proc's prefix names the handle it takes first: `h2_client_*` takes
`^H2_Client`, `h2_exchange_*` takes `^H2_Exchange`, `request_*` takes
`^Server_Request`. A config type is named after its handle
(`H3_Server` → `H3_Server_Config`).

The other first parameters, each by a rule of this file:

- A connection and a stream id stand for one request or response on it:
  `hN_request_*`, `hN_respond*`, `hN_response_*` (section "Client exchanges
  and server requests").
- A proc that creates a handle on a parent takes the parent first (parameter
  order, 1) and is named after what it creates: `h2_exchange_begin(c, x)`,
  `h3_tunnel_open(p, t)`, `h2_tunnel_accept(s, …)`, `h3_tunnel_accept(l, …)`,
  `client_exchange_begin(c, x)`, `deferred_producer(d)`, and the websocket
  entry points `ws_accept_h1`, `ws_accept_h2`, `ws_accept_h3`, `ws_accept`
  (the unified server's) and `ws_connect_h2`, `ws_connect_h3`, which fill a
  `WS_Session` (parameter order, 7).
- The tunnel overload groups `h3_tunnel_*` and the client-only `h3_tunnel_*`
  procs (section "Client exchanges and server requests").
- An operation on a handle it establishes is named after the operation:
  `dial_*`, `accept_tls_*` and `accept_tcp` take the `^Stream` they connect,
  with their `*_finish`/`*_wait` pairs.
- A value that needs the runtime's clock takes `^Runtime` first and the
  value's prefix: `deadline_to_tick`, `deadline_from_time`,
  `deadline_expired`, as the runtime alias `deadline_after`.
- A proc that takes no handle is named after what it works on:
  `h1_exchange_check(request, content_length)` checks what
  `h1_exchange_begin` would send, `ws_config_resolve`, `coding_negotiate`,
  `error_from_net`, `certificate_from_pem`.

### Lifecycle verbs

| Stage | Verb | Meaning |
| --- | --- | --- |
| Start, bound to a task | `*_begin(handle, task, …)` | Ties the handle to the running task and starts work that task's resumes drive. |
| Prepare, no task | `*_init(handle, config)` | Prepares a passive value no task drives: `Body_Encoder`, `Body_Decoder`, `H3_Pool` (shared by every task that runs exchanges on it), `WS_Session` (bound later), key material. |
| Drive | `*_resume(handle) -> Resume_Result` | Called from the owning task's resume; its result is returned from the resume. |
| Advance one operation | `*_finish(handle) -> Error` | `.Pending` until the operation reached its result (`dial_finish`, `resolve_finish`); for an output, ends it (`h2_exchange_finish`, `h3_tunnel_finish`, `body_encoder_finish`). |
| Arm the wait | `*_wait(handle) -> Error` | Same stem as the `*_finish` it serves. `.Pending`: return `.Waiting`; `.None`: return `.Yield`. |
| Graceful drain | `*_shutdown(handle, deadline)` | Takes no new work, lets open work finish until `deadline`, then ends what is left. For anything that multiplexes work: servers, clients, connections, listeners. |
| Close one conversation | `*_close(handle, …)` | Sends that conversation's closing message: `stream_close` (TLS close_notify), `ws_session_close` (a Close frame). Never frees. |
| on_cancel | `*_cancel(handle) -> Resume_Result` | The task's `on_cancel`: aborts now and drives teardown; return its result. On a child handle (`h2_exchange_cancel`) it abandons the child and returns nothing. |
| Free | `*_destroy(handle)` | Releases what the handle owns and zeroes it; idempotent on a zero handle. A destroy that can refuse (`h3_pool_destroy`, `certificate_destroy`) returns its error. |
| Drop a reference | `*_release(ref)` | Drops one reference to something shared (`deferred_producer_release`, `signal_release`, `offload_release`). Not a free of the owner. |
| Hand the transport back | `*_detach(handle) -> (H1_Upgrade, bool)` | The Stream and the bytes read past the last message, once the handle is done with them. |

`*_end` and `*_close`-meaning-free go away. `*_step` stays only for
callbacks an owner calls (`H2_Tunnel_Step`, `*_tunnel_attach(t, step, user)`)
and for `body_decoder_step`, a codec step that does no I/O and returns no
`Resume_Result`.

### Client exchanges and server requests

- Client side: everything on an exchange handle is `hN_exchange_*`,
  `client_exchange_*`. The client writes the request and reads the response,
  so the verbs need no direction: `*_exchange_begin`, `*_exchange_write`
  (request body), `*_exchange_finish` (end the request body),
  `*_exchange_head` (response head), `*_exchange_read` (response body),
  `*_exchange_trailers` (response trailers), plus `*_exchange_sent`,
  `*_exchange_failure`, `*_exchange_cancel`, `*_exchange_destroy`.
- Server side: `hN_request_*(conn, id?, …)` reads the request
  (`h2_request_read`, `h3_request_trailers`, `h2_request_defer`), and
  `hN_respond*` answers it. A setting of the response being answered is
  `hN_response_*(conn, id?, …)` (`h1_response_min_rate`,
  `h2_response_min_rate`, `h3_response_min_rate`), as the unified server's
  `response_*` on `Server_Response` (`response_min_rate`). The unified server
  uses `request_*` and `response_*` on `Server_Request`/`Server_Response`.
- `hN_tunnel_*`: extended CONNECT. `h3_tunnel_*` names the client-only procs
  (`open`, `resume`, `response`, `failure`, `destroy`) and the server-only
  `accept` directly, and the procs both tunnel types have as overload groups
  of `h3_client_tunnel_*` and `h3_server_tunnel_*`.

### `*_finish` and `*_wait`

Every caller-facing `*_finish` that can return `.Pending` says who arms the
wait:

- the caller, with the `*_wait` of the same stem: `dial_finish`/`dial_wait`,
  `accept_tls_finish`/`accept_tls_wait`, `resolve_finish`/`resolve_wait`,
  `ws_dial_finish`/`ws_dial_wait`, `h1_exchange_finish`/`h1_exchange_wait`;
- or the owner's resume, which the doc comment names: `h2_exchange_finish`
  (`h2_client_resume`), `h3_exchange_finish` (`h3_exchange_resume`),
  `client_exchange_finish` (`client_resume`), the tunnel `*_finish` procs
  (the tunnel's step or handler runs again).

`body_encoder_finish` does no I/O and has no wait.

### Who calls `stream_drive`

The facade, always. Every facade proc that advances I/O on a Stream calls
`stream_drive` itself before it touches the Stream. `stream_drive` runs only
the bridge completions that arrived since the last call, so a second call in
the same resume does nothing; a caller that still drives first stays correct.
Plan 035 changed `dial_finish`, `accept_tls_finish` and the `h1_exchange_*`
I/O procs to do so; before it they asked the caller to drive first.

### Parameter order

1. The parent the new handle is created on, if any (`c: ^H2_Client`,
   `p: ^H3_Pool`, `s: ^H2_Server, id`).
2. The handle.
3. The running task (`deferred_begin` takes the runtime before it: the task
   may not be registered yet).
4. The transport it runs on (`stream: ^Stream`, `socket: Socket`).
5. Inputs (`request`, `content_length`, `headers`).
6. The call's own config (`config`, `dial`, `policy`), then `handler, user`.
7. A second handle the call fills (`out`, `s: ^WS_Session`), then that
   handle's config (`ws_connect_h3(p, t, task, options, dial, s, config)`).
8. Optional parameters (`deadline: Deadline = {}`, `content_length: i64 = -1`).

A per-exchange deadline lives in the per-call config when the begin takes one
(`H1_Exchange_Config.deadline`, `Client_Exchange_Config.deadline`, H3's
`Dial_Config.deadline`, which also bounds DNS and the handshake); otherwise it is the last parameter. `content_length`
comes right after the request in every exchange begin; it defaults to -1
only where -1 (unknown length) is supported (HTTP/2, the unified client).

Every signature already fitted these rules; they changed no
order.

### Request struct fields

Server request types list their fields in this order, as `H2_Request` does:
`id`; the pseudo-header fields `method, scheme, authority, path, protocol`
(RFC 9113/9114 order); `headers`, `trailers`, `content_length`; the
protocol's own fields (`version`, `expects_continue`, `upgrade`; `peer`,
`peer_identity`, `early`); `scope`, `allocator`; `user`; `closed`, `reset`.
A protocol leaves out the fields it does not have (`H1_Request` has no `id`,
`protocol`, `trailers` or `scope`; `H3_Request` no `scope`) and keeps the
order of the rest: `H1_Request` is `method, scheme, authority, path`;
`headers`, `content_length`; `version`, `expects_continue`, `upgrade`;
`allocator`; `user`; `closed`, `reset`.

### Error type names

An enum that classifies one package's causes is named after the package, acronyms in capitals, as Odin's `PNG_Error`: `HTTP_Error`, `HTTP2_Error`, `Owned_Error`; an area of a package with several takes `<Prefix>_<Area>_Error` (`TLS_Handshake_Error`, `Budget_Scope_Error`). A package's union of causes takes the root name `<Prefix>_Error` when that name is free (`TLS_Error`, `Budget_Error`, `WS_Error`, `Runtime_Error`), and otherwise a name for what returns it (`HTTP_Parse_Error`, `Owned_Chunk_Error`, `H2_Error`). The root `Error` holds enums only (docs/errors.md, section 3).

### `Protocol` and the per-protocol fields

`Protocol` members repeat the field names of `Server_Config`: `.HTTP1`, `.HTTP2` and `.HTTP3` select `Server_Config.http1`, `http2` and `http3` (`H1_Server_Config`, `H2_Server_Config`, `H3_Server_Config`). Acronyms stay in capitals.
