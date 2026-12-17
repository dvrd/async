# Facade naming

> Approved in plan 035 (step 1 review), with the decisions recorded in
> sections 2 and 3. Plan 035 applied it; docs/migration.md lists the renames.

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

## 1. Rules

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

Every signature already fitted these rules when plan 035 ran; it changed no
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

## 2. Renames

Every public root name the rules changed; none of the old names exists any
more. "Uses" lists the files that named it before plan 035, the definition
included; step 2 updated all of them in this repository. Rows marked
*(later)* came after plan 035, when a sweep of the prefix rule found names
it had left; their "Uses" are the files before that rename
(docs/migration.md, "One prefix per handle"). Saba and surf are
read only: their uses are listed for their owners. Saba uses none of these
names (its `tls.server_ticket_keys_close` and `client.client_close` are a
capsule's and its own upstream client's).

Since v0.13.0 the HTTP/3 server's names in the tables below and in sections 3 and 4 (`H3_Listener`, `H3_Listener_Config`, `h3_listener_*`) are `H3_Server`, `H3_Server_Config` and `h3_server_*` (docs/migration.md, "The HTTP/3 server is `H3_Server`").

### Transport

| Old | New | Uses in async | Saba, surf |
| --- | --- | --- | --- |
| `resolve_end` | `resolve_destroy` | src/dial.odin, src/http3_client.odin, tests/unit/dial_test.odin, tests/e2e/async/dial_test.odin | — |

### HTTP/1.1

| Old | New | Uses in async | Saba, surf |
| --- | --- | --- | --- |
| `h1_request_write` | `h1_exchange_write` | src/http1_client.odin, src/client.odin, tests/unit/http1_client_test.odin, tests/e2e/async/http1_test.odin, docs/migration.md | — |
| `h1_request_finish` | `h1_exchange_finish` | src/http1_client.odin, src/client.odin, tests/unit/http1_client_test.odin, tests/e2e/async/http1_test.odin, docs/migration.md | — |
| `h1_response_head` | `h1_exchange_head` | src/http1_client.odin, src/client.odin, src/websocket.odin, tests/unit/http1_client_test.odin, tests/e2e/async/http1_test.odin, docs/migration.md | — |
| `h1_response_read` | `h1_exchange_read` | src/http1_client.odin, src/client.odin, tests/unit/http1_client_test.odin, tests/e2e/async/http1_test.odin, docs/migration.md | — |
| `h1_request_check` | `h1_exchange_check` | src/http1_client.odin, tests/unit/http1_client_test.odin, docs/migration.md | — |
| `h1_server_take_upgrade` | `h1_server_detach` | src/http1_server.odin, src/server.odin, src/websocket.odin, tests/unit/http1_server_test.odin, tests/e2e/async/http1_test.odin, tests/e2e/async/websocket_test.odin, docs/migration.md | — |
| `H1_Server_Connection` *(later)* | `H1_Server` (one connection, as `H2_Server`; `h1_server_*` names it, and `H1_Server_Config`, `H1_Server_Stats` already did) | src/http1_server.odin, src/server.odin, src/websocket.odin, tests/unit/http1_server_test.odin, tests/unit/server_test.odin, tests/e2e/async/http1_test.odin, tests/e2e/async/http1_rate_test.odin, tests/e2e/async/websocket_test.odin, docs/architecture.md, docs/errors.md | — |
| `H1_Client_Config` *(later)* | `H1_Exchange_Config` (it configures one `H1_Exchange`; there is no `H1_Client`) | src/http1_client.odin, src/client.odin, src/websocket.odin, tests/unit/http1_client_test.odin, docs/configs.md | — |

Plan 035 left `H1_Request.version` among the pseudo-header fields; a later
change moved it after `content_length`, with the protocol's own fields. Every
literal of `H1_Request` in this repository names its fields, so none changed.

The private `h1_exchange_head` and `h1_exchange_read` in
src/http1_client.odin take other names (`h1_exchange_decode_head`,
`h1_exchange_read_input`).

Shape changes under the same name (all three approved):

| Name | Today | Proposed | Uses in async |
| --- | --- | --- | --- |
| `h1_exchange_sent` | `(request_bytes: u64, response_started: bool)` | `(on_wire: bool, response_started: bool)`, as H2, H3 and the client | src/http1_client.odin, src/client.odin, tests/unit/http1_client_test.odin, docs/migration.md |
| `h1_exchange_failure` | `(http.Error, Coding_Decode_Error)` | `H1_Failure` (new struct: `http`, `decode`), as `H2_Failure`/`H3_Failure` | src/http1_client.odin, src/client.odin, src/websocket.odin, tests/unit/http1_client_test.odin, tests/e2e/async/http1_test.odin, docs/migration.md |
| `h1_exchange_detach` | `-> H1_Upgrade` (zero before done) | `-> (H1_Upgrade, bool)`, as `h1_server_detach` | src/http1_client.odin, src/websocket.odin, tests/unit/http1_client_test.odin, tests/e2e/async/http1_test.odin |
| `h1_server_take_upgrade` | `-> (H1_Upgrade, bool)` | renamed only (above) | |
| `H1_Request` | `method, path, authority, scheme, version` first | field order of section 1 | src/http1_server.odin, src/server.odin, src/websocket.odin, tests/unit/server_test.odin, tests/unit/http1_server_test.odin, tests/e2e/async/http1_test.odin, tests/e2e/async/websocket_test.odin, docs/migration.md |

### HTTP/2

| Old | New | Uses in async | Saba, surf |
| --- | --- | --- | --- |
| `h2_request_begin` | `h2_exchange_begin` | src/http2_client.odin, src/client.odin, tests/unit/http2_client_test.odin, tests/e2e/async/http2_client_test.odin, docs/migration.md | — |
| `h2_request_write` | `h2_exchange_write` | same files | — |
| `h2_request_finish` | `h2_exchange_finish` | same files | — |
| `h2_response_head` | `h2_exchange_head` | same files and src/websocket.odin | — |
| `h2_response_read` | `h2_exchange_read` | same files | — |
| `h2_response_trailers` | `h2_exchange_trailers` | same files | — |
| `h2_client_close` | `h2_client_shutdown` | src/http2_client.odin, src/client.odin, tests/unit/http2_client_test.odin, tests/e2e/async/http2_client_test.odin, tests/e2e/async/server_test.odin, tests/e2e/async/websocket_test.odin, tests/e2e/consumer/consumer_test.odin, docs/migration.md | — |

### HTTP/3

| Old | New | Uses in async | Saba, surf |
| --- | --- | --- | --- |
| `h3_pool_close` | `h3_pool_destroy` | src/http3_client.odin, tests/unit/http3_client_test.odin, tests/e2e/async/http3_client_test.odin, tests/e2e/async/client_test.odin, tests/e2e/async/server_test.odin, tests/e2e/async/websocket_test.odin, tests/e2e/consumer/consumer_test.odin | surf src/client.odin:430 |
| `h3_exchange_end` | `h3_exchange_destroy` | src/http3_client.odin, src/client.odin, tests/unit/http3_client_test.odin, tests/e2e/async/http3_client_test.odin, docs/migration.md | — |
| `h3_request_write` | `h3_exchange_write` | src/http3_client.odin, src/client.odin, tests/e2e/async/http3_client_test.odin, docs/migration.md | — |
| `h3_request_finish` | `h3_exchange_finish` | same files | — |
| `h3_response_head` | `h3_exchange_head` | same files | — |
| `h3_response_read` | `h3_exchange_read` | same files | — |
| `h3_response_trailers` | `h3_exchange_trailers` | same files | — |
| `h3_listen_begin` | `h3_listener_begin` | src/http3.odin, src/server.odin, tests/unit/http3_test.odin, tests/e2e/async/http3_listener_test.odin, tests/e2e/async/websocket_test.odin, docs/migration.md | — |
| `H3_Listen_Config` | `H3_Listener_Config` | same files and src/async.odin | — |
| `h3_listener_close` | `h3_listener_destroy` | src/http3.odin, src/server.odin, tests/unit/http3_test.odin, tests/e2e/async/http3_listener_test.odin, tests/e2e/async/websocket_test.odin, docs/migration.md | — |
| `h3_client_tunnel_failure` | `h3_tunnel_failure` | src/http3_client.odin, tests/unit/http3_client_test.odin | — |

The private `h3_exchange_head` and `h3_exchange_trailers` in
src/http3_client.odin take other names (`h3_exchange_on_head`,
`h3_exchange_on_trailers`). `H3_Request` takes the field order of section 1
(today `method, path, authority, scheme`; used in src/http3.odin,
src/server.odin, src/websocket.odin, tests/unit/server_test.odin,
tests/unit/http3_test.odin, tests/e2e/async/http3_listener_test.odin,
tests/e2e/async/websocket_test.odin, docs/migration.md).

### WebSocket

| Old | New | Uses in async | Saba, surf |
| --- | --- | --- | --- |
| `ws_session_step` | `ws_session_resume` | src/websocket.odin, src/server.odin, tests/unit/websocket_test.odin, tests/e2e/async/websocket_test.odin, tests/e2e/async/server_test.odin, tests/e2e/consumer/consumer_test.odin, docs/migration.md | surf src/websocket_async.odin:968 |
| `ws_dial_end` | `ws_dial_destroy` | src/websocket.odin, tests/e2e/async/websocket_test.odin, tests/e2e/async/server_test.odin, tests/e2e/consumer/consumer_test.odin, docs/migration.md | surf src/websocket_async.odin:686, 882, 903 |
| `ws_close` *(later)* | `ws_session_close` | src/websocket.odin, src/server.odin, tests/unit/websocket_test.odin, tests/e2e/async/websocket_test.odin, tests/e2e/async/server_test.odin, tests/e2e/consumer/consumer_test.odin, docs/errors.md | surf src/websocket.odin:769, 1002; Saba tests/e2e/http2_websocket/client/client.odin:467, tests/e2e/http3/websocket_client/client.odin:406 |
| `ws_ping` *(later)* | `ws_session_ping` | src/websocket.odin, tests/unit/websocket_test.odin, tests/e2e/async/websocket_test.odin, docs/errors.md | — |
| `ws_message_send` *(later)* | `ws_session_message_send` | src/websocket.odin, tests/unit/websocket_test.odin, tests/e2e/async/websocket_test.odin, tests/e2e/async/server_test.odin, tests/e2e/consumer/consumer_test.odin, examples/websocket/main.odin, README.md, docs/errors.md | surf src/websocket.odin:972; Saba tests/e2e/http2_websocket/client/client.odin:445, tests/e2e/http3/websocket_client/client.odin:386 |
| `ws_message_next` *(later)* | `ws_session_message_next` | src/websocket.odin, tests/unit/websocket_test.odin, docs/errors.md | surf src/websocket.odin:948 (and a comment at 1036) |
| `ws_end_error` *(later)* | `ws_session_end_error` | src/websocket.odin, src/server.odin, tests/e2e/async/websocket_test.odin | — |
| `WS_Config` *(later)* | `WS_Session_Config` (a config type is named after its handle), and `ws_config_resolve` → `ws_session_config_resolve` | src/websocket.odin, src/server.odin, tests/unit/websocket_test.odin, tests/e2e/async/websocket_test.odin, tests/e2e/async/server_test.odin, tests/e2e/consumer/consumer_test.odin, docs/configs.md | surf src/websocket.odin:224; Saba tests/e2e/http2_websocket/client/client.odin:365, tests/e2e/http3/websocket_client/client.odin:260, 418 |

`ws_session_init` keeps its name (a passive value: `*_init`). Plan 035 kept
`ws_close` because it sends a Close frame; that justified the verb (`*_close`
sends a conversation's closing message), not the prefix. It takes
`^WS_Session` first, so it became `ws_session_close`, with the other procs on
a session (`ping`, `message_send`, `message_next`, `end_error`). The types
keep their names (`WS_Close`, `WS_Message`, ...): the prefix rule names procs.

### Unified server and client

| Old | New | Uses in async | Saba, surf |
| --- | --- | --- | --- |
| `client_close` | `client_shutdown` | src/client.odin, tests/unit/client_test.odin, tests/e2e/async/client_test.odin, tests/e2e/async/http3_client_test.odin, tests/e2e/consumer/consumer_test.odin | surf src/origin.odin:263 |
| `client_request_begin` | `client_exchange_begin` | src/client.odin, tests/unit/client_test.odin, tests/e2e/async/client_test.odin, tests/e2e/consumer/consumer_test.odin, docs/migration.md | surf src/request.odin:176 |
| `client_request_write` | `client_exchange_write` | src/client.odin, tests/e2e/async/client_test.odin, tests/e2e/consumer/consumer_test.odin, docs/migration.md | surf src/request.odin:218 |
| `client_request_finish` | `client_exchange_finish` | src/client.odin, tests/unit/client_test.odin, tests/e2e/async/client_test.odin, tests/e2e/consumer/consumer_test.odin | surf src/request.odin:239 |
| `client_response_head` | `client_exchange_head` | src/client.odin, tests/unit/client_test.odin, tests/e2e/async/client_test.odin, tests/e2e/consumer/consumer_test.odin, docs/migration.md | surf src/request.odin:267, 376 |
| `client_response_read` | `client_exchange_read` | same files | surf src/request.odin:450, src/stream.odin:217 |
| `client_response_trailers` | `client_exchange_trailers` | src/client.odin, docs/migration.md | surf src/request.odin:466 |
| `server_websocket_accept` *(later)* | `ws_accept` (it takes `^Server_Request` first, not `^Server`; the unified form of `ws_accept_h1`, `ws_accept_h2`, `ws_accept_h3`, which it calls) | src/server.odin, tests/unit/server_test.odin, tests/e2e/async/server_test.odin, tests/e2e/consumer/consumer_test.odin, examples/websocket/main.odin, README.md, docs/architecture.md, docs/errors.md | — (docs/migration.md's Saba migration steps name it) |

`src/http/v3` has its own `client_close`; it is a capsule name and stays.
surf's `surf.client_close` is surf's own.

### Coding, deferred, keys

| Old | New | Uses in async | Saba, surf |
| --- | --- | --- | --- |
| `deferred_end` | `deferred_destroy` | src/deferred.odin, src/http2_server.odin, src/http3.odin, src/server.odin, tests/unit/deferred_test.odin, tests/e2e/async/deferred_test.odin, tests/e2e/async/http1_test.odin, docs/migration.md | — |
| `deferred_complete` *(later)* | `deferred_producer_complete` (beside `deferred_producer_release`: both take `^Deferred_Producer`) | src/deferred.odin, src/http1_server.odin, src/http2_server.odin, src/http3.odin, src/server.odin, tests/unit/deferred_test.odin, tests/unit/http1_server_test.odin, tests/e2e/async/deferred_test.odin, tests/e2e/async/http1_test.odin, tests/e2e/async/http1_rate_test.odin, tests/e2e/async/http2_server_test.odin, tests/e2e/async/http2_crowd_test.odin, tests/e2e/async/http2_hundred_test.odin, tests/e2e/async/http2_unread_test.odin, tests/e2e/async/http3_listener_test.odin, tests/e2e/async/server_test.odin, docs/errors.md | — |
| `server_ticket_keys_close` (root alias) | `server_ticket_keys_destroy` (alias of the same `tls.server_ticket_keys_close`) | src/async.odin, tests/unit/async_test.odin | — (Saba calls the capsule's `tls.server_ticket_keys_close`, unchanged) |

Kept: `body_encoder_init`, `body_decoder_init` and `h3_pool_init` (passive:
`*_init`), `deferred_producer_release` (drops a reference),
`body_decoder_step` (a codec step).

## 3. Additions for parity

| Item | Decision | Why |
| --- | --- | --- |
| `dial_wait(s) -> Error`, `accept_tls_wait(s) -> Error` | **Add.** `stream_wait(s, false, false, s._deadline)`, the wait the two docs tell the caller to arm today. | Pairs every caller-facing `*_finish` with its `*_wait`. |
| `dial_finish`, `accept_tls_finish`, `h1_exchange_*` drive the Stream | **Add.** One `stream_drive` at entry. | The `stream_drive` rule; harmless for callers that keep driving. |
| `h1_server_cancel(c) -> Resume_Result` | **Add.** Runs the handler once more with `request.closed = request.reset = true` when it holds a request, aborts the Stream and drives it until quiescent, as `h2_server_cancel` does. Wires `stream_abort`/`stream_drive`/`stream_wait` and the abandon step `server.odin` already runs for its HTTP/1.1 connections. | Cancel coverage. |
| `H1_Request.user`, `closed`, `reset` | **Add.** `user` is free for the handler, zero per request. `closed`/`reset` are set for a final handler call whenever the connection ends while the handler still holds a request: `h1_server_cancel`, a connection failure, the peer closing, or the shutdown deadline (approved behaviour change; before 035 the HTTP/1.1 handler was not called again then). The unified server's own emulation of that call goes where it became redundant; what `Server` handlers see stays the same. | Parity with `H2_Request`/`H3_Request`. |
| `h1_request_defer(c) -> (Deferred_Producer, Error)` | **Add.** The request's one Deferred, begun on the connection task at the first call and ended with the request; as `request_defer`'s HTTP/1.1 branch in src/server.odin does it. The unified server keeps its own Deferred, which outlives the 101 into a websocket session; `h1_request_defer`'s ends with the HTTP/1.1 request. `h1_server_task` stays (nothing public is removed). | Parity with `h2_request_defer`/`h3_request_defer`. |
| `h1_exchange_cancel(x)` | **Add.** Fails the exchange with `.Cancelled` through the existing `h1_exchange_fail`; the exchange is then not reusable and the caller aborts the Stream. | Cancel coverage for the H1 exchange. |
| `h3_listener_cancel(l) -> Resume_Result` | **Add.** The first half of today's `h3_listener_close` (connections told and closed, each held request's handler run with `request.closed`, records freed), returning `.Done`. `h3_listener_destroy` (today's close) runs it first when it has not run, then frees the rest and zeroes. | Cancel coverage; `server_cancel` uses it. |
| `h3_tunnel_destroy(t)` (client tunnel) | **Add.** Resets a tunnel that has not freed itself with RFC 9114's H3_REQUEST_CANCELLED (0x010c) and frees it now, through `h3_client_tunnel_reset`, which already closes and frees at once; does nothing on a tunnel that already freed itself. | Every handle has a destroy; a task cancelled mid-tunnel can free it from `on_done`. |
| `H1_Failure` | **Add** (see the shape change above). | One failure shape per protocol. |
| One `*_exchange_sent` shape | **Add** (see above). The byte count goes: src/client.odin reads only `bytes > 0`, surf does not call it, and the one unit test that checks the exact count (tests/unit/http1_client_test.odin) checks `on_wire` instead. | One retry rule for every protocol. |
| `h1_server_shutdown(c, deadline)` | **Add** (owner's decision, against the draft's drop). The first call's deadline stands (instant and epoch, as `h2_server_shutdown`); every wait the connection arms ends by it, and once it passed with a request still open the connection aborts the way `h1_server_cancel` does. Zero: no deadline, the request's own timeouts bound the drain. | One `*_shutdown(handle, deadline)` shape. |
| Moving `H1_Exchange_Config.deadline` to a parameter | **Drop.** `H1_Exchange_Config` is per exchange, and it is embedded in `Client_Config.http1` and `WS_Dial_Config.exchange`; moving it would add a deadline to `WS_Dial_Config` for no caller's benefit. The parameter-order rule states where the deadline lives. | — |
| `h3_listener_stats` | **Drop.** `h3_listener_open_requests` answers what callers ask; the stats of each protocol count different things. | — |
| `h3_listener_error` → `h3_listener_failure` | **Drop.** It returns the `Error` itself, not the detail behind one, which is what every `*_failure` returns. Plan 036 later made the rename: `h3_listener_failure` returns an `H3_Failure` ([errors.md](errors.md)). | — |

## 4. How plan 035 applied it

One commit per area (transport; deferred and keys; HTTP/2; websocket; the
unified client; HTTP/3; the HTTP/1.1 client; the HTTP/1.1 server), each
`refactor!:` or `feat!:` with a `BREAKING CHANGE:` footer naming its renames
and surf's call sites. docs/migration.md's "One naming scheme (plan 035)"
lists every change for consumers. The public snapshot (`api/async.txt`)
changed by exactly the 36 renames of section 2, the four signature changes
(`h1_exchange_sent`, `h1_exchange_failure`, `h1_exchange_detach`,
`h1_server_shutdown`) and eight new names: `dial_wait`, `accept_tls_wait`,
`h1_exchange_cancel`, `H1_Failure`, `h1_server_cancel`, `h1_request_defer`,
`h3_listener_cancel`, `h3_tunnel_destroy`.
