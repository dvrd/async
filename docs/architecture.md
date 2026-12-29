# Capsule layers

The goal is for consumers such as Saba and surf to import only `shared:async`. The root package (`src/*.odin`) re-exports the runtime names a consumer needs in `src/async.odin` (`src/runtime` keeps its internals public in `shared:async/runtime`), composes the modules into facades and may import any package.

Each other directory of Odin source files under `src/` is a capsule. A capsule may import `base:`, `core:`, `vendor:` and capsules in strictly lower layers. Imports of the root, an unlisted package or another shared library fail the harness check unless covered by a listed exception.

| Layer | Packages |
| --- | --- |
| 0 | `budget`, `compress`, `http`, `http/hpack`, `owned`, `runtime` |
| 1 | `http/v1`, `http/v2`, `tls`, `websocket` |
| 2 | `quic` |
| 3 | `http/v3` |

`tls` names its configuration after Go's `crypto/tls` (`next_protos`, `root_cas`, `client_cas`, `Client_Auth_Type`, `Cert_Pool`, `client_session_cache`, `get_certificate`). Its one key-material handle is `Certificate` (`certificate_*`, `src/tls/certificate.odin`): a chain and its key, replaced in place by `certificate_replace` while connections run. Inside, a Certificate keeps generations, the parsed chain and key of `credential.odin` (private); a handshake pins the generation it started with through a lease (private), signs with it, and a retired generation is wiped when its last handshake ends. A server picks its certificate per ClientHello where its handshake answers the Peer_Parameters event (`server_handshake_select_certificate`: `get_certificate`, else the first certificate the client can use, `client_hello_supports_certificate`: its leaf names the SNI and its key signs with a scheme the client offers, else the first that names the SNI, else the first), a client per CertificateRequest (`get_client_certificate`, else the first certificate whose key signs with a scheme the server accepts). Trust roots are a `Cert_Pool` (`cert_pool.odin`). The credential and the store were two packages of their own until every one of their users also imported `tls` (docs/migration.md, "The credential packages are part of tls"), and three public concepts until "One Certificate, chosen per handshake".

`quic` is one package, as `tls` is: packet protection and the handshake (`packet.odin`, `handshake.odin`, `retry.odin`), the loss recovery and congestion model every connection runs on (`recovery_model.odin`, `recovery.odin`, `recovery_wire.odin`), the connection (`connection.odin`, `early.odin`, `migration.odin`, `stream.odin`, `udp.odin`), the listener (`listener.odin`: the UDP socket, the connection-id table, Retry, version negotiation and the stateless reset), ECN accounting (`ecn.odin`) and the idle timeout (`idle.odin`). The connection is its main object, so `read`, `write` or `close` take a `^Connection`; a name that would not say what it acts on carries its object's prefix (`connection_init`, `recovery_init`, `ecn_init`, `idle_configure`). `listener_step` demuxes one turn on the listener's socket. HTTP/3's server is the layer above it: one `Live` per accepted `Server_Conn`.

Adding a package: give it a layer in `LAYERS` (`tools/harness/suites.odin`) equal to one more than the highest layer it imports. An import that would need a higher layer means the code belongs in a higher package or in the root. A package with no capsule dependencies belongs in layer 0. Exclude the temporary exceptions below when computing depth.

A vendored copy of the library needs all of `src/` under a `shared` collection named `async` (`<collection>/async`), because the root composes capsules that import each other as `shared:async/<capsule>`.

## The runtime's workers

Each worker of a `Runtime` (`src/runtime/scheduler.odin`, `reactor*.odin`) owns a ready queue and a reactor: its own kernel queue (epoll or kqueue), the slots of its tasks' sockets, their deadlines and its tasks' timers, each under a lock of its own. A worker polls only its own reactor, between callbacks, and from a callback that reads the runtime's clock when the worker is overdue for a poll (`worker_catch_up`), so input that came during a long callback is taken in before a deadline is judged (I/O before timers). Nothing is shared on the path of a request, so workers scale without contending for a lock.

- **A task stays on one worker.** `register` places a task on the worker with the most free task capacity (the first from a rotating cursor among equals; `Task.affinity_worker`), and it runs there until it ends. Its sockets go into that worker's reactor when it adopts them, and its timer into that worker's heap. A wake from any thread queues the task on its worker and interrupts that worker's kernel wait (an eventfd on Linux, a user event on kqueue) if it is blocked there. `pin_current_task` only confirms this.
- **Connections spread at registration.** The server's accept task registers each connection task, which lands on the emptiest worker, and adopts the accepted descriptor into that worker's reactor. One listener and one accept task serve every worker, on Linux and macOS alike. A `SO_REUSEPORT` listener per worker, with each worker's connections kept on it, measured the same on Linux, kept-alive and with a connection per request, and macOS does not balance such listeners, so it is not used.
- **Capacities are totals.** `task_capacity` is split evenly among the workers and placement fills the emptiest, so registration fails only when every worker is full. `io_capacity` is the sockets held across the runtime: each reactor starts with an even share of the slots and grows its own (allocating, under its lock, as `reserve` does) while the total allows. `reserve` raises both totals and grows each worker to its share.
- **A long callback delays its own worker only.** A callback that blocks or computes for a while holds its worker: that worker's other tasks, including any connection the accept task put there and the accept task itself if it shares the worker, wait for it, while other workers go on. Work that blocks belongs on the offload pool (`offload_submit`, `offload_submit_deferred`), which runs it on threads of its own and wakes the task when it is done.
- **`dedicated_poller`** gives each worker a poller thread of its own, so its readiness and timers are published while the worker is in a callback; a ready task still waits for its worker.
- **Lock order:** a worker's reactor, then the registry (`Scheduler.mu`: the task list, counts, placement, start and stop), then workers by number. Callbacks run with no lock held; no path holds two reactors or two workers except `reserve`, `runtime_snapshot`, `retire_group_unstarted` and `wait_idle`, which take them all in order.

## The server's memory

`server_begin` plans what the server shares and every connection it allows within `memory_limit` (`server_memory_plan`, `src/memory.odin`), reserves one region of addresses for all of it (`src/budget/region.odin`) and carves its pools from that region. A pool that is empty refuses its taker or makes it wait; nothing grows past the plan.

- **What connections share is taken at the start.** Request blocks, TLS records, stream blocks, flights and WebSocket sessions: every page of them is written before the first accept.
- **A connection's slot has memory while a connection holds it.** `server.connection`, `h2.connection` and `h3.connection` are pools on demand (`Pool_Spec.on_demand`, `src/budget/demand.odin`). A TCP connection takes the second one once it turns out to speak HTTP/2. The list of their free slots lives outside them, so a slot nobody took was never touched, and a slot that comes back returns its pages to the system, except for a few that stay ready (`SERVER_CONNECTIONS_KEPT`).
- **Slots share pages.** They are not rounded up to whole ones, so a page goes back when every slot on it is free. The lock of the pool's shared part is held while pages go back: a neighbour taken in the meantime would lose what it wrote.

## Facades

A facade is root code that composes capsules into what a host would otherwise wire by hand. Capsules never import one another to build one.

### Transport (`src/transport.odin`, `src/dial.odin`, `src/accept.odin`)

A `Stream` is a duplex byte stream, plain TCP or TLS, that one task reads, writes and waits on. It composes the runtime (sockets, timers, DNS), the root's connection bridge (`connection.odin`: `Connection_Executor`, `Connection_Transport`) and the non-blocking TLS client and server (`tls`).

- Begin: `accept_tcp` over an adopted socket; `accept_tls_begin`/`accept_tls_finish` for a TLS server with ALPN; `dial_begin`/`dial_finish` for DNS (an IP literal skips the query), an `Address_Policy` over the resolved set, a connect to exactly that set that races its addresses as Happy Eyeballs does (RFC 8305: the families interleaved, a next attempt every `connect_attempt_delay`, the first connection wins and the rest are closed) and an optional TLS client handshake over the winner. `Resolve` is the DNS and policy step alone, for transports that are not TCP; the dial uses it.
- Each resume: `stream_drive` first; then `stream_read`, `stream_write` and the begin's `finish` call. `.Pending` from any of them means call `stream_wait` once and return `.Waiting` when it reports `.Pending` or `.Yield` when it reports `.None`.
- Teardown: `stream_close` (graceful) or `stream_abort`; keep driving until `stream_quiescent`, then `stream_destroy`. The task's `on_cancel` aborts, drives and retires only when quiescent.
- A Stream never moves after its begin call. A TLS Stream owns a bridge, a TLS engine and two plaintext buffers (`Stream_Config.staging_bytes`). A plain TCP Stream uses the runtime's socket calls directly and binds a bridge only when `stream_connection` hands its byte stream to code written against `net.Async_Connection`.
- Deadlines are runtime `Deadline`s; `deadline_to_tick`, `deadline_to_time`, `deadline_from_tick`, `deadline_from_time` and `deadline_expired` convert them for calls that take another clock. `error_from_net` and `error_from_tls` turn `core:net` and TLS errors into the runtime's `Error`.

A TLS dial without its own roots (`Dial_TLS.root_cas` nil) trusts the platform's roots: Security.framework on Darwin; elsewhere the distribution's PEM bundle, which `SSL_CERT_FILE` replaces and the directories in `SSL_CERT_DIR` (colon-separated; `*.pem`, `*.crt` and hash-named files) add to. As in Go, the two variables apply on Unix only, not on Darwin. A certificate of the store that cannot be parsed is left out instead of failing every dial.

The TLS capsule's blocking `dial_until` is the same dial for blocking callers: one wall-clock deadline over resolution, connect and handshake, and the same `Address_Policy`.

### Helpers (`src/deferred.odin`, `src/coding.odin`, the budget block of `src/async.odin`)

- `Deferred` wakes a task once when work on another thread completes. The task owns the Deferred and ends it in `on_done`; each producer owns a `Deferred_Producer` with its own `Signal`, so a producer may outlive the task and the runtime. `offload_submit_deferred` completes one from an offload job.
- `Body_Encoder` and `Body_Decoder` drive the `compress` capsule's gzip and brotli codecs a step at a time; `coding_negotiate` and `Coding` come from the `http` capsule's Accept-Encoding parser; `coding_encode_smaller` encodes a whole body once.
- `Scope_Tree` and `allocate_pinned` live in the `budget` capsule, because `http/v2` uses them too; the root re-exports them with the budget and owned names a host needs, beside its own signal, offload and exchange names.

### HTTP (`src/http1_*.odin`, `src/http2_*.odin`, `src/http3*.odin`, `src/server.odin`, `src/client.odin`)

| Facade | Composes | Driven by |
| --- | --- | --- |
| `H1_Server`, `H1_Exchange` (`http1_server.odin`, `http1_client.odin`) | `http/v1`, `budget` and the root's `Exchange_Body` (`exchange.odin`) over a `Stream` | the connection's task |
| `H2_Server`, `H2_Client` on the shared `H2_Driver` (`http2_server.odin`, `http2_client.odin`) | `http/v2`, `http/hpack`, `owned`, and the root's `Exchange_Body` and `Signal` (`signal.odin`), over a `Stream` | the connection's task |
| `H3_Server`, `H3_Pool` with `H3_Exchange` and the tunnels (`http3.odin`, `http3_client.odin`) | `http/v3`'s `Server` over `quic.Listener`, and the root's `Exchange_Body` and `Signal`, over the listener's UDP socket, watched with `wait_datagram` | the server's task; each exchange's task |
| `WS_Session` (`websocket.odin`) | the `websocket` capsule's codec over a Stream after a 101 (`H1_Upgrade`), an `H2_Tunnel` or an HTTP/3 tunnel; `ws_accept_h1/h2/h3`, `ws_dial_*`, `ws_connect_h2/h3` | the Stream's task, or the connection or listener that owns the tunnel |
| `Server` (`server.odin`) | a TCP listener with a task per connection, ALPN to `H1_Server` or `H2_Server`, an optional `H3_Server` on the accept task, one `Handler` over `Server_Request`/`Server_Response`, and `ws_accept` onto `WS_Session` for any of the three (an HTTP/1.1 connection steps the session after the 101) | the accept task and the connection tasks |
| `Client` (`client.odin`) | one origin's `H1_Exchange` connections and `H2_Client`, dialed with ALPN, and `H3_Exchange`s on a shared `H3_Pool` with surf's fallback to TCP; `Client_Exchange` over all three | the client's task |

HTTP/2 receives into a fixed budget per connection (plan 079): the engine copies each DATA payload into its stream's receive buffer, in bytes, and a stream's window (64 KiB, growing while the application reads it) bounds what it holds, the connection window what all hold together. Under `Server` the copies lie in `request.block`, and the connection window follows what its open uploads may still send, as far as the server has blocks (`h2_server_window_size`). No event of one stream waits for another to be read; only flow control stops a peer's DATA, and the minimum-progress rule (`H2_Server_Config.body_min_rate`) clears a client too slow to send while it has room.

HTTP/3 does the same with the memory it plans for QUIC: a handler starts when the header section was decoded, and its request's body stays in the blocks of the stream it came on until `request_body_read` takes it, so the stream window (256 KiB) bounds what one body holds and the connection window what all hold together. The reader (`src/http/v3/body.odin`) never acts on the connection, because it runs inside a handler: it records a failure in the request's slot, and the pass that called the handler ends the request or the connection once the handler returned.

The per-protocol facades share one vocabulary: a handler or step returns `Resume_Result` and runs again on every change of its request, the end of a body is `.EOF`, a request that ended `.Handle_Closed` or the reason it was reset for, and a response is an `Exchange_Body` (`exchange.odin`) the handler keeps until the request is closed. `Server` and `Client` add no protocol of their own: they pick a facade per connection or request and adapt its calls, so `Server_Request` carries the facade's own request and copies no body. A consumer such as Saba or surf imports `shared:async` alone; `tests/e2e/consumer/` is such a program, and the harness fails a run in which it imports `shared:async/<package>`.

## API rules

Four rules decide where a name lives:

1. Nothing public is made private. A name that leaves the root stays public in its own package; the fix for an untidy API is renaming, aligning or documenting it, never `@(private)`.
2. `shared:async` covers the common case, about 90% of programs, and a consumer imports it alone. A niche customisation may import a deeper public package (`shared:async/runtime`, `shared:async/http/v2`, `shared:async/tls`, ...). When a consumer needs many deep names, the facade has a gap and the fix is in the facade.
3. Breaking changes land before v1.0.0 without deprecation aliases ([releases.md](releases.md) has the policy after v1.0.0).
4. The root has two tiers. `api/stable-names.txt` lists the stable names, the unified layer that v1 promises; every other root name is public with no compatibility promise. A new name starts internal; promoting it is a line in that file. A stable declaration may name only stable names, or names listed `opaque`, whose fields, members and variants stay internal.

## Not built

Capabilities the references have and async does not (proxies, permessage-deflate, RFC 9218 priorities, HTTP Datagrams, ECH and the rest) are listed in [roadmap.md](roadmap.md), each with the decision taken and the condition that would start the work.

## Temporary exceptions

There are none. An exception is a `{from, to}` entry in `LAYER_EXCEPTIONS` (`tools/harness/suites.odin`) for an import that breaks the layers until a planned move removes it. When the last import matching an exception disappears, the harness reports the stale entry so it can be deleted.
