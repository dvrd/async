# Migrating between releases

Each section lists the changes a consumer such as Saba or surf must make when it moves its pin past the release that carries them.

## v0.16.0

### Every status is an `HTTP_Status` and a request's method an `HTTP_Method` (breaking)

v0.14.0 gave whole requests and responses shared types, but the rest of the API still took and returned a status as an `int` and the server's `request_method` returned text, so a consumer converted at every call.

- **Taken as `HTTP_Status`:** `response_text`, `response_bytes`, `HTTP_Response_Head.status`, `WS_Refusal.status`, `http.response_body_allowed`.
- **Returned as `HTTP_Status`:** `Client_Response.status`, `WS_Close.status`, `ws_dial_status`, the status of the per-protocol responses and tunnels (`H1_`, `H2_` and `H3_`), the decoded heads of `http/v1`, `http/v2` and `http/v3`, and `websocket.upgrade_error_status`. `.None` (0) means no answer arrived.
- **`request_method(r)`** returns `HTTP_Method`. `request_method_text(r)` is new and returns the token as it arrived, which `.Unknown` needs.
- **`HTTP_Method` has every registered method** (the IANA registry's, WebDAV's included, without `PRI`, which is the HTTP/2 preface's) and `PURGE`. `HTTP_Method.Other` is renamed `.Unknown`, and is left for a token nobody registered, such as `M-SEARCH`. A client can now send all of them; only the nine it had before are retried or sent as early data.
- `HTTP_Status.Reset_Content` (205) is new, and an HTTP/1.1 answer with it carries its reason phrase.
- A code the enum does not list is written `HTTP_Status(299)`, and a range is compared as `int(status) >= 200`.
- **Hosts check:** replace the literals (`response_text(w, 200, body)` is `response_text(w, .OK, body)`) and drop the conversions around a status read from async. An exhaustive `switch` on `HTTP_Status` needs a case for `.Reset_Content`, and one on `HTTP_Method` needs `#partial`. A method that was `.Other` before, such as `PROPFIND`, now has its own member: a host that allows only some methods lists those it allows. Code that printed a status with `%v` prints the member's name: use `%d` for the number.

## v0.14.0

A consumer moving its pin from `v0.13.x` to `v0.14.0` needs the sections down to the `v0.13.0` heading.

### An HTTP/2 connection's state lives in its connection slot, and its frame and header buffers are borrowed

Past its TLS state, an idle HTTP/2 connection over TLS held about 49.5 KB of heap the memory plan did not count, 72.7 KB after one request: the engine's 16 KiB frame payload scratch, the first request's header section (16 KiB of octets and 128 fields) kept for the next, metadata for 8 streams and 8 control frames, and the engine's own records. At 100,000 such connections the gauge reached 109% of `memory_limit` (plan 149, defect 5).

- **Frame scratch and header sections are borrowed.** A new sharded pool, `h2.buffer` (`SERVER_POOL_H2_BUFFER`, 3% of the rest, stride `h2_server_buffer_bytes`: a frame payload and a header section side by side, 38,016 B at the defaults), lends one buffer to a connection for each read: the driver takes it before it takes a TLS record unit to read, the engine borrows its frame scratch from it as a frame's payload begins (`http2.Engine_Options.scratch`) and its header section as a header block begins (`Engine_Options.sections`), and the driver gives it back, the used octets wiped, once no frame is half read, no head is undelivered and its input is consumed. A frame or header block left half sent keeps the buffer. Nothing is allocated when the pool is empty: the connection stops reading (`Backpressure_Reason.Buffer`, `HTTP2_Error.Buffer_Unavailable` inside the engine) and waits on the pool holding no buffer and no record unit, and a returned buffer wakes it. Buffers are always taken before record units, and a connection about to wait for a buffer first gives back a record it holds empty, so the two waits cannot form a cycle. A half-sent frame that holds a buffer counts as receiving, so `settings_timeout` bounds how long a peer can keep it. An engine without sources (a client, a hand-built server) keeps its scratch and sections as before. New: `http2.Buffer_Source` (root `H2_Buffer_Source`), `hpack.section_init_borrowed`, `hpack.section_release`, `hpack.section_bytes_used`, `hpack.section_borrowed_bytes`, `H2_Server_Config.buffers`; the least plan holds two buffers a share.
- A client or hand-built server engine reserves metadata for 2 streams (`H2_STREAMS_INITIAL`, was 8) and 4 control frames (`OUTPUT_INITIAL_FRAMES`, was 8); both still grow on demand.
- **The rest lives in the slot, and what grows past it is lent.** Each `server.connection` slot with HTTP/2 carries a heap (`budget.Slot_Heap`: first fit, coalescing, no fallback) of `h2_server_heap_bytes(config, tls)` bytes, 45,120 over TLS and 61,568 in cleartext (the h2c ingress) at the defaults. It holds the connection's minimum: the engine's state, metadata for 2 streams and 4 control frames, the send pool records, both HPACK tables reserved at their size (a decoder's growth may not fail), the schedule and the driver's arrays. What the connection needs past it (stream metadata and runtime cells, control frames, send rings, request and reap arrays, response fields, tunnels) comes from 32 KiB extensions it borrows from `h2.extension` (`SERVER_POOL_H2_EXTENSION`, a sharded pool of 3% of the rest; the request share drops from 25% to 23%), and each extension goes back as soon as nothing in it is in use: the engine trims its stream metadata and control queue back to the minimum once no stream is open (`http2.connection_trim`). With the pool empty nothing is allocated: a new stream is refused with REFUSED_STREAM and a full control queue stops reading; the minimum in the slot always lets a connection make progress and close. The advertised limits are unchanged (100 streams, 64 control frames): the pool bounds what all connections borrow together. A request's own bytes (its header copies, DATA it has not read, the response header block and body copies) come from the connection's gauge as before. The plan carves the heap per planned connection with the TLS state (`server_connection_state_bytes`). A slot whose heap is still in use when its connection ends goes back to the pool when its last block does; destroying the server before then is a fatal error.
- The slot is 62,208 B over TLS with HTTP/1.1 and HTTP/2 (from 16,896 B before this series), all of it planned; an idle connection uses 43,072 B of its heap and holds no extension and no other memory. 40 streams open at once borrowed two extensions, both back once the streams ended.
- **Hosts check:** Saba and surf: nothing to change in code. With HTTP/2 enabled every connection's slot holds the HTTP/2 heap, so a zero `max_connections` derives fewer connections from the same `memory_limit`, each of which fits, and `server_memory_required` grows by 45,120 B per connection: 8,808,498,284 B for 100,000 connections over TLS with HTTP/1.1 and HTTP/2 at 4 workers (from 4,200,498,284), and 12,168 connections derived at 1 GiB.

### A TLS connection's state lives in its connection slot, and the plan carves it per connection

Each HTTP/1.1 or HTTP/2 connection over TLS allocated its `Stream_TLS` (480 B), `Stream_Bridge` (1,112 B), engine (`TLS_Server_Async_Conn`, 3,496 B) and, at its first traffic secret, its keys (`TLS_Server_Async_Keys`, 5,488 B) from the heap: 10,576 B the memory plan did not hold. The gauge counts the prefaulted pools plus that heap, so the connection count the plan derived could not be reached: at `memory_limit` = `server_memory_required` for 100,000 connections a server held about 68,000 HTTP/1.1 connections and shed the rest at 95%. Measured idle: a 6,272 B slot plus 10,560 B of heap.

- The four now live in the connection's `server.connection` slot (`Stream_Slot`, 10,624 B rounded): nothing is allocated for them after `server_begin`. The plan carves that state per planned connection before the shares, as it does the HTTP/3 floor, and keeps the connection's record (6,272 B with HTTP/2) in the 20% connection share. The stride is 16,896 B over TLS with HTTP/1.1 and HTTP/2; an idle HTTP/1.1 TLS connection holds no heap.
- `server_memory_required(shape)` grows by 10,624 B per connection over TLS (4,200,498,284 for 100,000 connections at 4 workers, from 3.14 GB, all of them reachable); a zero `max_connections` derives a little fewer connections from the same limit (130,952 at 5.5 GB, from 175,315), each of which fits. The least limit over TLS holds one connection's state more.
- `tls.Server_Async_Config.keys`: storage the engine keeps its keys in instead of allocating them. `accept_tls_begin_records` takes an optional `slot: ^Stream_Slot`. Root: `Stream_Slot`, `TLS_Server_Async_Keys`, `server_connection_record_bytes`, `server_connection_state_bytes`, `server_connection_stream_slot`, `server_tcp_connections`, `server_tls_state_bytes`, `server_memory_fixed`.
- **Hosts check:** Saba and surf: nothing to change. A host that sets `memory_limit` near `server_memory_required` for its TLS connections needs 10,624 B more per connection, and no longer has to add their heap by hand.

### Past 95% of `memory_limit` a server sheds two idle connections per admission, not all of them

At 95% of `memory_limit` every admission closed every idle TCP connection, scanning them all under the server's lock. Measured at 100,000 idle HTTP/1.1 connections over TLS (plan 149): the gauge crossed 95% near 96,000 connections and the server closed 98,175 of them at once.

- Each admission past 95% now sheds at most `SERVER_LOAD_SHED_BATCH` (2) idle connections, the longest open first, and skips one already shutting down. `server_shed_idle` returns how many it shed; `server_connection_shed` returns whether it shed; new `server_connection_shedding`.
- **Hosts check:** Saba and surf: nothing to change.

### A server plans each HTTP/3 connection's stream floor and ring group

Every HTTP/3 connection takes five stream blocks (its receive floor) and one ring group at adoption and is refused without them, but the memory plan sized `quic.stream_block` and `quic.stream_ring` from 10% and 2% of `memory_limit` alone. A `Server` held about one HTTP/3 connection per 820 KB of limit (3,813 at the limit `server_memory_required` gave for 100,000 connections), whatever `http3.max_connections` said.

- The plan now reserves both per connection: `quic.stream_block` and `quic.stream_ring` hold `http3.max_connections` (32 when zero) times the listener count more, 22,848 B a connection, and the shares are taken from what is left. `server_memory_required(shape)` grows by that much.
- Root: `Server_Memory_Shape.h3_connections` (set by `server_memory_shape`), `server_h3_connections`, `server_h3_floor_bytes`, `server_memory_rest`, `h3_listeners_for`.
- **Hosts check:** Saba and surf: nothing to change. A host that serves HTTP/3 with a `memory_limit` near `server_memory_required` needs 22,848 B more per HTTP/3 connection it allows.

### Shared HTTP types: every method, `http.Response` and `http.Received_Request` (`shared:async/http`)

surf, Saba and auth/http each kept their own copies of the method, header, request and response types, and a server could receive a method that `http.Method` had no member for. `shared:async/http` now carries the types all of them share.

- **`http.Method` covers every method a server can receive (breaking).** It gains `CONNECT`, `TRACE` and `Other`, the member for any other token (`PROPFIND`, `M-SEARCH`). `http.method_parse(text) -> (Method, http.Error)` (root `http_method_parse`) maps a token exactly and case-sensitively (RFC 9110 section 9.1: `get` is `.Other`, not `.GET`); a text that is no token is `.Invalid_Method`. `method_text` names `CONNECT` and `TRACE`; `.Other` has no fixed text, so `method_text(.Other)` is `""` and the caller keeps the token. The client refuses `.Other` (no token to send) and a plain `.CONNECT` (a tunnel needs an authority-form target and no client opens one; an extended CONNECT still goes through `h2_tunnel_open` and `h3_tunnel_open`) with `.Invalid_Method`, as it refused an out-of-range member. `.TRACE` is sent, retried as idempotent (RFC 9110 section 9.2.2), and `request_body_allowed(.TRACE)` is false (section 9.3.8: a client must not send content in a TRACE request). `request_method(r)` still returns the token.
- **`http.Response`** (root `HTTP_Response`): `{status: HTTP_Status, headers, trailers: []Header, body: []u8}`, a whole response that a client hands back and a handler returns. A code the enum does not list, such as 299, fits its `i32` base (`HTTP_Status(299)`). It is a plain value: whoever fills it owns its slices. `Response_Head` and the streaming client are unchanged.
- **`http.Received_Request`** (root `HTTP_Received_Request`): `{method: Method, method_text, path, query, authority: string, headers, trailers: []Header, body: []u8}`, a whole request that arrived, as opposed to `http.Request`, one to send. `method_text` keeps the token, which `.Other` needs. It is a plain value: whoever fills it owns what it points to. `request_received(r, body) -> HTTP_Received_Request` (root) fills it from a `Server_Request` whose body the handler has read whole into `body`: the path is split at its first `?`, and the strings, headers and trailers are the request's own, valid until it ends, as `request_path` and `request_header` are; `body` stays the caller's.
- **Hosts check:**
  - surf: an exhaustive `switch` on `http.Method` (or `async.HTTP_Method`) needs cases for `.CONNECT`, `.TRACE` and `.Other`, or `#partial`. Drop surf's own copies of `Method`, `Header` and `Request` for `http.Method`, `http.Header` and `http.Request` (root `HTTP_Method`, `HTTP_Header`, `HTTP_Request`). Return `http.Response` where surf hands back a whole response.
  - Saba: its `Request` (built in `src/core/request.odin`) holds an `http.Received_Request` instead of its own method, path, query, authority, header, trailer and body fields, and handlers return `http.Response`. Over the unified server `request_received` fills it. A handler that maps the request's method string by hand calls `http.method_parse` instead and keeps the string for `.Other`.
  - auth/http: takes `^http.Received_Request` and returns `http.Response`.

### The HTTP/2 engine delivers its events to a sink instead of a queue (breaking, `shared:async/http/v2`)

The engine queued every event (`Limits.events` slots) and the host polled it after each `connection_feed` or `connection_lifecycle`: `connection_poll`, then `connection_event_release`, `connection_event_defer` or `connection_headers_take`. Each event moved its header section and a stream lifetime into a slot and back out, and a full queue stopped the parser with `Backpressure` `.Events`. h2o's frame handlers call the request handler on the same stack.

The engine now calls a sink, set once with `connection_sink(c, sink, user)` (`Stream_Sink :: #type proc(user: rawptr, event: ^Event_Payload)`), from inside `connection_feed` and `connection_lifecycle`, with each event as the step that produced it finishes, in the same order as before. The connection is in the state it has between two feeds: the sink may call any connection procedure (`connection_read`, `connection_read_drop`, `connection_reset`, `connection_send_*`, `connection_shutdown_begin`, ...) except `connection_feed`, `connection_lifecycle`, `connection_destroy` and `connection_sink`, which return `.Invalid_State`. `connection_feed` and `connection_lifecycle` return `.Invalid_State` until a sink is set. A `Headers_Event` or `Promise_Event` summary (its fields and strings) is valid only during the call: copy what you keep. DATA events are no longer merged: one `Data_Event` per DATA frame; the octets stay in the stream's buffer until read or dropped, as before. The `Connection` must not move while its sink is set.

Removed: `connection_poll`, `connection_event_release`, `connection_event_defer`, `connection_headers_take`, `Event_View`, `Event_Token`, `Limits.events`, `Connection_Stats.event_borrowed`, and the root alias `H2_Event_View`. `Backpressure` `.Events` now only means the engine waits for the application to read a stream's buffered body.

**Hosts check:** Saba's `src/core/http2.odin` polls at `:300` (drain before `connection_destroy`; delete the loop) and `:415` (`h2_pump_events`). Move the body of `h2_pump_events`' switch into a sink proc that takes `^Connection_Task` (or the session) as `user`, switch on `event^`, drop the `connection_event_release` call, set it with `h2.connection_sink(&session.engine, sink, task)` right after `connection_init`, and keep the session in place while the sink is set. Its calls inside the switch (`connection_reset`, `connection_read_drop`, `h2_shutdown`, and whatever `h2_request_data` reads) stay legal there. `h2_request_trailers` and `h2_request_open`/`h2_upgrade_open` must copy the summary fields they keep. The progress `h2_pump_events` returned comes from `connection_feed`'s and `connection_lifecycle`'s `work_used`. A Saba limit set that names `events` drops the field. surf does not import `shared:async/http/v2`: nothing to change.

### HTTP/2 streams live in request blocks (plan 146, S3)

An HTTP/2 stream's server record (`H2_Server_Stream`, one of eight spares or a heap allocation), its copy of the request head (two heap allocations) and the request's `Server_Request` (a `server.request` slot) were apart, and `response_bytes` added two more heap allocations, an exchange's slots and a body copy. A stream now takes one 4 KiB block of `request.block` (now planned with HTTP/2 as well) and keeps all of them in it: the record at its start, then the head's fields and views, then the `Server_Request`, then the body `response_bytes` copies. A head or body past the block chains further blocks (a `request.large` slot for one larger than a block), up to `Server_Config.request_bytes`. The block is wiped and given back when the stream ends and the engine has released the last DATA frame that points into it.
- **Refusals.** No block for a new stream: RST_STREAM REFUSED_STREAM, as a refused allocation was. A request head whose copy needs more than `request_bytes`: 431, as a head over the engine's list size is.
- **`response_bytes` over HTTP/2** sends the head at once and the body from the block, with no exchange. A head without a body (a HEAD request, 204, 304, an empty body) now ends the stream on its HEADERS frame instead of an empty DATA frame.
- **Gone:** the `server.request` pool (`SERVER_POOL_REQUEST_RECORD`, `Server_Record_Pools.requests`, `server_request_take`/`server_request_give`, `Server_Request._pool`), `H2_SPARE_STREAMS` and `h2_server_free_spares`. **New:** `H2_Server_Config.request_bytes` and `blocks` (nil: an `H2_Server` begun on its own keeps up to `H2_SPARE_BLOCKS` blocks of its own pool), `Budget_Arena`.
- **Hosts check:** nothing for Saba and surf, which use none of these names; a handler's `request_allocator` is unchanged.

### HTTP/3 requests take their storage from the memory plan (plan 148)

An HTTP/3 request allocated and zeroed its stream buffer, field table and octets and response wire (about 48 KB at the default field limits), and wiped and freed them after, whenever its connection had more than four requests open; the facade allocated its record, its header copies, its answer's fields and the unified server's `Server_Request` on top. A `Server` that speaks HTTP/3 now plans two more pools, `h3.request` (one request block per request stream, `http3.request_block_bytes` of the listeners' configuration) and `h3.slot_page` (as many pages of stream slots), which share 10% of what the workers leave of `memory_limit` (about 1,900 requests at 1 GiB), and plans `request.block` and `request.large` for HTTP/3 too: each request's record lives in an arena on its worker's `request.block` pool. A request block is wiped only where its request wrote, when it is given back.

- A request that finds `h3.request` or `h3.slot_page` empty is reset with `H3_REQUEST_REJECTED` (unprocessed; the client may retry it) and its connection goes on, with nothing charged to the connection's glitch budget (the listener's memory ran out, not the peer's credit); one that finds no record block is answered 503. `server_memory(s).pools` reports both new pools. MAX_STREAMS is not withheld at exhaustion: stream credit is per connection while the pools are the listener's, so withholding it would mean stalling every connection's credit and granting it again as blocks come back, inside the transport; the refusal costs the client one round trip and its retry.
- A record's largest allocation (its copy of a request's head and trailers, or an answer's names) takes a `request.large` slot of `Server_Config.request_bytes`, so with HTTP/3 `request_bytes` must hold the HTTP/3 field limits: `h3_record_request_bytes(config.http3)` is the least, 36 KiB at the defaults; less is `.Invalid_Config`. Raising `http3.max_request_field_bytes` past 31 KiB needs `request_bytes` raised with it (100 KiB at 48 KiB). A record's blocks and a request block are wiped where they were written before they go back.
- New in `shared:async/http/v3`: `Live_Config.request_pool` and `page_pool` (nil: a listener begun on its own takes one request block per request, and its slot pages, from its allocator), `Request_Block_Layout`, `request_block_layout`, `request_block_bytes`, `SLOT_PAGE_BYTES`. `Live_Spares`, `SLOT_SPARES`, `spare_take`, `spare_keep`, `live_spares_free` and `live_slot_recycle` are gone.
- Root: `h3_record_request_bytes`, `H3_Server_Config.request_pools` and `record_blocks`, which the unified server sets and a `Server_Config` must leave nil; `H3_Request_Pools`; `Server_Memory_Shape`, which `server_memory_plan` and `server_memory_required` now take; `SERVER_POOL_H3_REQUEST`, `SERVER_POOL_H3_PAGE`, `SERVER_H3_SHARE_PERCENT`; `SERVER_POOLS` is 4.
- **Hosts check:** Saba and surf: nothing to change. A host that begins a `Server` with HTTP/3 and a small `memory_limit` reserves about 55 KB more per HTTP/3 request it means to hold at once; `server_memory_required` gives the least limit for its shape.

### A server plans its memory at startup: `memory_limit` is on by default, its pools prefaulted (plan 148, stage 1)

`Server_Config.memory_limit` was off at zero, and every structure allocated from the heap as it went, so a server on a 1-4 GB host could be killed by the OOM killer long before any limit refused anything. `server_begin` now plans the server's memory within `memory_limit` (`server_memory_plan`), reserves its pools' bytes (`MAP_NORESERVE` on Linux) and prefaults every page of them at once, so a machine without the memory fails at startup. A zero `memory_limit` is three quarters of the least of the machine's bounds: the cgroup v2 `memory.max` and `memory.high` and the cgroup v1 `memory.limit_in_bytes` of the process's cgroup and every ancestor (both hierarchies on a systemd hybrid host), `RLIMIT_AS`, `RLIMIT_DATA`, and physical memory (`MemTotal`, `hw.memsize`). Other platforms than Linux and Darwin read only their rlimits, so a zero limit there is usually `.Invalid_Config`. A build with `-define:ASYNC_MEMORY_LIMIT=<bytes>` takes that value instead. `.Invalid_Config` also answers a limit too small for the least plan (`server_memory_plan(limit, shape).shortfall_bytes` says by how much, `shape` a `Server_Memory_Shape`) and an explicit limit past the machine's least bound.

This stage puts the HTTP/1.1 request blocks on the region, planned only when the server speaks HTTP/1.1: `request.block` (4 KiB head buffers and request arena blocks) and `request.large` (one `request_bytes` slot per arena block larger than 4 KiB), each sharded: every worker caches at most two batches or its share if less (the share is the slots divided among the workers and one more; a batch is half a share, at most 16), and the rest sit in an overflow that any worker takes from, and gives its surplus back to, a batch at a time; a block a worker gives back, on its own thread or another, while another worker's connection waits and none of its own does goes to the overflow at once. A hot worker so reaches the whole pool but the other workers' small caches. They take 25% of what the workers leave of the limit. Only those bytes are reserved: the rest of the limit is what the other structures still allocate from the heap, counted on the gauge as before, and later stages reserve it as they move structures onto pools. The prefaulted bytes count on the gauge from startup, so the shed (95%) and stop (98%) lines see the server's real reservation.

- New: `Server_Config.request_bytes` (zero: `SERVER_DEFAULT_REQUEST_BYTES`, 64 KiB, rounded up to whole 4 KiB blocks; past `H1_MAX_REQUEST_BYTES`, 1 GiB, `.Invalid_Config`), the most one request's arena holds; a head past it is answered 503 and the connection closed. `H1_Server_Config.request_bytes` (same default), which the server sets and a host must leave zero. `server_memory(s) -> Server_Memory`: the limit, the reserved and prefaulted bytes and how long the prefault took, the bytes the lines judge, and each pool's count, used and peak.
- An empty request pool is backpressure, not a failure: a connection takes its head block and its arena's first block together before it reads a head, and with fewer than two free it reads nothing and waits, woken as blocks come back in the order the waits began across all workers (a ticket per wait), or ended by its idle timeout or a shutdown (`H1_Server_Stats.starved` counts the waits). A connection whose head block stays for the next request (pipelined or read already) keeps its arena's first block beside it, so that request, too, never finds the pool empty after its head. A head whose arena needs more than its first block and finds the pool empty, or passes `request_bytes`, is answered 503 with `Connection: close`.
- `shared:async/budget`: `Allocator_Error.Exhausted` (new; `budget_allocator_failure` maps it to `.Capacity`), `block_take` returns `budget.Error`, `block_pool_init_fixed`, `Block_Overflow`, `Block_Waiter` (`block_pool_wait`, `block_pool_wait_end`, `block_pool_unwait`, `block_pool_wake`), `block_pool_ready`, `block_pool_has`, `block_pool_batch`, `sharded_pool_keep`, `Block_Pool.fixed`/`overflow`/`large`/`peak`, `arena_init`'s `limit_bytes`, `arena_seed`, `arena_unseed`, `Memory_Plan`, `Pool_Spec`, `Pool_View`, `Region` (`region_reserve`, `region_slice`, `region_release`), `Sharded_Pool` and the machine probe (`Machine_Memory`, `Machine_Source`, `machine_memory_read`, `machine_memory_limit`). `Block_Pools` (root) is now fixed: `block_pools_init` takes the region's slices, and `REQUEST_BLOCK_KEEP` is gone.
- **Hosts check:** a `Server` that speaks HTTP/1.1 now prefaults about a fifth of the machine at startup unless `memory_limit` is set, and each server plans its own: a host that runs several servers in one process, or a test suite that begins many, sets `memory_limit` on each (or builds with `ASYNC_MEMORY_LIMIT`). A host that relied on zero meaning off now has the shed and stop lines on. Saba does not use `Server` or the block pools, and switches on no `budget.Allocator_Error`: nothing to change. surf's test site (`tests/support/site/site.odin`) begins a `Server` with a zero `memory_limit`: set one (64 MiB is ample) or build its tests with `-define:ASYNC_MEMORY_LIMIT=67108864`. A direct caller of `budget.block_take` compares its error as a `budget.Error`.

### More of a server moves onto its memory plan (plan 148, stage 2)

Each item below moves one structure from the heap onto pools carved from the region `server_begin` reserves and prefaults, sized by the plan from `memory_limit` and the limits. `Server_Memory_Shape` (new with HTTP/3's request pools) gains `tls`, and `server_memory_shape(settings, workers)` builds it from a resolved `Server_Config`.

- **TLS record buffers.** A server's TLS connections took their record and batch buffers from the heap, keeping up to 32 records and 8 batches spare per worker (about 1 MiB a worker, counted on the gauge forever). They now come from two sharded fixed pools, `tls.record` (`TLS_RECORD_STRIDE`, 16,704 B) and `tls.batch` (`TLS_BATCH_STRIDE`, 66,624 B), planned only over TLS with HTTP/1.1 or HTTP/2: 15% of what the workers leave of the limit, in whole connections' worth (three records and two batches each, one record more with HTTP/2 for its ingress); the least plan holds one connection's worth per worker and one for the overflow. An empty pool refuses the take as a full scope did: a handshake or read finds no buffer and the connection fails (`.Limit_Exceeded`), and a write's batch falls back to a record. `TLS_SPARE_RECORDS`, `TLS_SPARE_BATCHES` and `TLS_Record_Spares` are gone; `tls_record_pool_init` takes the region's two slices (both empty for a server without TLS, whose every take is refused), and `server_memory(s).pools` reports both pools. **Hosts check:** a host that builds a `TLS_Record_Pool` itself (only tests do) gives it two slices of `TLS_RECORD_STRIDE` and `TLS_BATCH_STRIDE` slots, aligned to `BUDGET_BLOCK_ALIGNMENT`, and takes from it on runtime workers. A server over TLS reserves and prefaults the pools' share at startup on top of stage 1's.
- **HTTP/1.1 grown buffers.** A head past its 2 KiB start region doubled through the heap up to `max_head_bytes`, a response head past 1 KiB took `H1_OUT_BYTES` from the heap, a chunked body's staging `max_head_bytes`, and its decoder 1,144 B, each freed with its request. Each grown buffer is now one slot of `h1.buffer`, a sharded fixed pool of `h1_buffer_bytes(max_head_bytes)` slots (the longest head, staging or response head, aligned to 64; 16,448 B by default), planned only with HTTP/1.1 at 5% of what the workers leave of the limit, the least plan three slots a share; a head that outgrows its start region takes a whole slot at once instead of doubling. The decoder comes from the request's arena. An empty pool refuses the buffer as a refusing allocator did: a head or a chunked body is answered 503 and the connection closed, a long response head is `.Capacity` from `respond`. A slot goes back when its request ends, as the heap buffer was freed then; an upgraded connection keeps the head its request's strings borrow (a slot when the head outgrew its start region) for the session's life. New: `H1_Server_Config.buffers` (the pool a grown buffer's slot comes from, its blocks at least `h1_buffer_bytes(max_head_bytes)`, else `.Invalid_Config`; the unified `Server` passes its worker's, a host leaves it nil and the connection gets a pool of its own over `allocator` that keeps no spare), `Block_Pools_Regions` (`block_pools_init` takes it), `block_pools_buffers` and `Server_Memory_Needs.head_bytes`. **Hosts check:** a host that runs `H1_Server` itself changes nothing; under a managed scope a grown buffer from a fixed pool is charged by a lease for its length while held, where the allocation used to be.
- **Connection and request records.** Each TCP connection's `Server_Connection` (3,848 B) and, for HTTP/2, its `H2_Server` (1,728 B) were two heap allocations, and each HTTP/2 or HTTP/3 request's `Server_Request` one more past the eight an HTTP/2 connection kept spare (HTTP/3 kept none). A connection's records are now one slot of `server.connection` (5,632 B with HTTP/2, 3,904 B without), `max_connections` of them reserved at startup and taken by the accept task alone; the records of HTTP/2 requests are slots of `server.request` (576 B), sharded by worker, 2% of what the workers leave of the limit (an HTTP/3 request's record lives in its own request arena, `h3_request_allocator`). A limit whose 20% share cannot hold `max_connections` connection slots is `.Invalid_Config` (`shortfall_bytes` says by how much). **Behaviour change:** with every connection slot held the accept task no longer accepts and closes a newcomer: it stops polling the listener, the newcomers wait in the listen queue, and a retiring connection's slot wakes it. An empty `server.request` abandons the request (its stream is reset), as a refused allocation did. Gone: `Server_Connection.h2_spare`/`h2_spares` and `server_h2_record_new`/`server_h2_record_free` (now `server_request_take`/`server_request_give`). New: `Server_Record_Pools`, `Server_Memory_Needs.connections`, `Budget_Memory_Plan`. Still on the heap: the `Signal` and `Deferred` states, whose producers may outlive the server and its runtime, so no pool of either can own them yet. **Hosts check:** a client past `max_connections` now waits for a slot instead of seeing its connection closed; a host that relied on the close to shed load sets `max_connections_per_address` or a smaller backlog.
- **`request_allocator(r)` is the request's arena (breaking).** It was the request's Binding, or the heap when unmanaged: memory valid until freed, from any thread, after the request too, and unbounded unless a budget was set. On HTTP/1.1 it is now the request's arena (`h1_request_allocator`), on the request pools and held to `request_bytes` with the head's own storage (64 KiB by default). The contract, for every protocol: allocate through it only on the request's task while the request is in progress; what it gave is valid until the request ends and goes with it (a free gives back only the latest allocation's bytes; nothing need be freed, and nothing may be freed after); past its room an allocation is `.Out_Of_Memory`, for the handler to answer 503 or 413, stream, or use its own allocator; after the request ends it refuses every allocation. Another thread is stopped with `ensure`. HTTP/2 and HTTP/3 keep their stream scope and listener allocator until their round of plan 148; the contract already allows that. The library's own per-request storage (the `response_bytes` copy and an exchange's slots, which an exchange may hold past the arena's clear) moved to `request_storage_allocator(r)` (new; `h1_request_storage_allocator`, the former Binding logic, for HTTP/1.1). **Hosts check:** a handler that keeps request memory past its request, frees it from another thread, or allocates more than `request_bytes` (an encoder's state, about 800 KB for gzip, a large buffered upload) moves that to its own allocator or raises `request_bytes`. Saba does not call `request_allocator` (its HTTP/2 core has its own `h2_request_allocator`), and surf does not call it: nothing to change in either.
- **WebSocket sessions are reserved (breaking).** A server's session took its output ring at `ws_accept`, its input (16 KiB) and wire (a frame) buffers at bind, a heap copy of every message it queued and a message buffer that grew, doubling, to `max_message_bytes` and stayed there, all from `Server_Config.allocator`, and the H1 connection copied the request's strings at the upgrade. Each session is now one slot of `ws.session`, a sharded pool of `ws_session_slot_bytes(Server_Config.websocket_limits)` slots (new field; its zero fields the defaults), 5% of what the workers leave of the limit, planned with HTTP/1.1 or `websocket` on, at least one in all. The slot holds the output ring, the input and wire buffers, the queued payloads (copied in queue order into a ring of `max_output_bytes`; `ws_session_message_send` returns `.Pending` when it has no contiguous room until the queue drains, as when full) and the message buffer, which never grows. An upgraded HTTP/1.1 connection keeps the head its request's strings borrow instead of copying them (`h1_server_release_buffers`). `ws_accept` is `.Invalid_Config` for a config whose slot is larger than the server planned (no fallback: nothing is allocated after startup) and `.Capacity` when every slot is taken (the handler answers 503). Bytes read past the upgrade beyond `WS_READ_BYTES` fail the bind (`.Capacity`). The defaults drop: `WS_DEFAULT_MESSAGE_BYTES` and `WS_DEFAULT_OUTPUT_BYTES` are 256 KiB (were 1 MiB), so a default slot is about 600 KB. New: `WS_Session_Config._slots` (set by the server; a host leaves it nil, and its client sessions allocate as before), `WS_Slot_Layout`, `ws_session_slot_layout`, `ws_session_slot_bytes`, `Server_Memory_Needs.ws_session`, `server_ws_slots`. **Hosts check:** a handler that passes a larger `max_message_bytes`, `max_output_bytes`, `max_frame_bytes` or `max_output_messages` to `ws_accept` than the server's `websocket_limits` sets `websocket_limits` to at least it; a client (`ws_connect_*`, `ws_dial_*`) that relied on 1 MiB messages by default sets `max_message_bytes`. Saba and surf call no `ws_accept`. Saba's async WebSocket clients (`tests/e2e/http2_websocket/client`, `tests/e2e/http3/websocket_client`) set `max_frame_bytes` 256 KiB and leave `max_message_bytes` at its default, now 256 KiB: messages up to 256 KiB still pass, larger ones need `max_message_bytes` set. A session's slot goes back wiped up to how far each part was written. `WS_Session_Config.scope` is ignored with a slot (the server's reserved memory, which no scope charges). A config whose `max_output_bytes` is below its `max_message_bytes` is now `.Invalid_Config` (such a message could never be queued, and its send waited forever). `ws_session_slot_bytes` returns `(int, bool)`, false for a config `ws_session_config_resolve` refuses. A handler that never destroys its session no longer aborts the process at `server_destroy`: the server keeps its region mapped (the leak is the handler's) and `server_leaked_ws_sessions()` counts such sessions.
- **TLS stalls at an empty record pool instead of failing; records go to a connection as a unit (breaking).** With `tls.record` or `tls.batch` empty a connection failed (`.Limit_Exceeded`), mid-response under load, without even its alert. Now a TLS connection takes its records as a unit: when it holds none, its first take takes `TLS_UNIT_RECORDS` (6) records at once, as many as it ever holds together (its read's wire and plaintext, its Stream's staging and outgoing plaintext, its engine's sealed record, an HTTP/2 driver's ingress), and its takes and gives are served from them until all are back, when the unit goes back whole. A connection so never waits while it holds a record, and an idle one holds none. With no unit free, the connection waits holding nothing, on the pool's waiter FIFO (`tls_record_wait`, stage 1's tickets), until a unit's records are free: the engine reads nothing more (`tls_api.server_async_records_ready` re-runs it from the Stream's pump), a Stream's write is `.Pending`, and an HTTP/2 driver reads nothing (it no longer drops the connection). Batches are taken when the pool has one, never waited for, and fall back to a record. Each TLS connection's slot holds a 64-byte control buffer its engine seals its alerts, close_notify and KeyUpdates in (`tls_api.Server_Async_Records.control`), so it can always fail cleanly. `block_pool_wait` now answers a wait for several blocks only when that many are there. `tls.record` holds whole units, `tls.batch` two batches a unit: the TLS share bounds the connections that read or write at once (688 at 1 GiB, 4 workers), not the connections. A zero `max_connections` is the task capacity or what the connection share holds, whichever is less (`server_memory_connections`; 37,209 TLS connections at 1 GiB, 4 workers); an explicit one past it is `.Invalid_Config`. An idle HTTP/1.1 TLS connection holds its 5,760-byte slot and about 10.7 KB of heap (engine, bridge, Stream, keys). Under a managed scope the bytes its scope is charged for, the staging's standing charge included, are left out of the gauge, so `memory_limit` counts each octet once. New in `shared:async/tls`: `Server_Async_Records.wait` and `.control`, `Server_Async_Record_Wait`, `SERVER_ASYNC_CONTROL_BYTES`, `server_async_records_ready`, `server_async_records_stalled`. In the root: `TLS_UNIT_RECORDS`, `TLS_Record_Wait`, `tls_record_wait`, `tls_record_source_waits`, `tls_record_source_end`, `SERVER_TLS_CONTROL_BYTES`, `server_connection_tls_control`, `server_memory_connections`. **Hosts check:** an active TLS connection takes about 100 KB of records while it reads or writes; a host whose clients keep many connections busy at once sets `memory_limit` accordingly. A host's own `Server_Async_Records` (none known) gains two optional fields.
- **A peer cannot pin the record units.** A record whose header came holds its connection's unit until the rest comes, and nothing bounded that: about 700 peers each sending a header and an octet held every unit at 1 GiB with 4 workers, and every other TLS connection stalled. `Accept_TLS_Config.record_timeout` (new, `ACCEPT_DEFAULT_RECORD_TIMEOUT`, 10 s) cuts a Stream whose record stays partial that long while it waits to read; the count starts over each time a record is read whole, so it bounds one record, not a peer that finishes each in time: the evictions bound that. While any connection waits for a unit, the accept task tends the pool once per `SERVER_RECORD_TEND` (50 ms): a connection that held its unit parked on its peer for `SERVER_RECORD_EVICT_QUIET` (1 s) in all, and moved fewer record octets in that time (a record still arriving counted as it comes) than the eviction floor, is cut, the least progress first, as many as waiters lack. The floor is `Server_Config.record_min_rate` (new, `SERVER_DEFAULT_RECORD_MIN_RATE`, 500 a second) times one plus the queued waiters per unit, the queue counted up to `record_wait_shed` times the units: at most 1.5 KB/s at the defaults, so a transfer above that is never cut. The residual cost: as many peers as units, each moving just above the floor, hold the pool while they keep it up. A connection holds its unit only while a record is in flight to or from its peer: one that waits on its handler, or on nothing, holds none. Waiters queue in two classes: established connections (which completed a request, or are in the middle of one) ahead of new ones, FIFO within each, so a transfer's steps do not queue behind new demand. Past `Server_Config.record_wait_shed` (new, `SERVER_RECORD_WAIT_SHED`, 2) times the pool's units of queued waiters, a new connection that would begin to wait is closed instead. `Server_Config.record_wait_timeout` (new, `SERVER_DEFAULT_RECORD_WAIT_TIMEOUT`, 10 s) cuts a connection that waited that long, sending nothing first (a 503 or GOAWAY needs the records it waits for). A unit that comes back goes to the longest waiter: a connection that never waited queues behind those that did, and a woken waiter keeps its place until it took its unit (`budget.block_pool_turn`, new, with `block_pool_wait`'s `ordered`, `Block_Pool.woken`, `first_woken` and `least`). `tls.record` keeps no per-worker cache (`budget.sharded_pool_init_shared`), and a gather moves nothing unless the overflow holds the whole shortfall, so a unit's records never strand in one worker's spares; a connection gives its unit back as its resume ends once its exchange is over (`TLS_Record_Source.settles`, `tls_record_source_settle`). `Server_Memory` counts `record_waits`, `record_evictions`, `record_wait_cuts` and `record_wait_sheds`. **Hosts check:** a client that pauses mid-record for 10 s, or moves under 500 octets a second while it holds a unit others wait for, is now cut, and under exhaustion new connections past twice the units are closed; a host with such clients raises `record_timeout`, lowers `record_min_rate` or raises `record_wait_shed`.

### An HTTP/2 stream without send window takes no send pool chunk (`shared:async/http/v2`)

The HTTP/2 server queued a response's next body chunk whatever the stream's send window, and the engine held a chunk it could not frame, with its place in the connection's send pool, until the client granted credit. A client that set `SETTINGS_INITIAL_WINDOW_SIZE` to 0, or to any window short of the engine's smallest DATA frame (`data_frame_min_bytes`, 1 KiB), on `body_chunks` streams pinned the whole pool until `response_idle_timeout`, and every other stream's response waited for a chunk. A request whose window, its stream's or the connection's, is short of its next frame now waits for credit off the pool and the ready list: the engine's watch reports a credit to its stream, and the output pass reads the connection's window once while any request waits for it. A chunk is no larger than the open window when the stream takes it, so the engine frames it whole at its next flush; two streams may each take the connection's window in one pass before either is framed, and the second's rest then waits for the connection's credit, which every stream waits for alike. A tunnel's write follows the same rule: it goes only when it fits whole in the window or the window holds `data_frame_min_bytes` (the engine's defence against a data dribble, CVE-2019-9511), so `h2_tunnel_writable` is no larger than the open window and zero below that. A tunnel held back so, or by its own frame still queued, keeps its turn among the send pool's waiters and takes it back once the engine lets it go.

- New in `shared:async/http/v2`: `Stream_Output.window` and `Stream_Output.connection_window`, the stream's and the connection's send windows. `connection_output_watch` now also calls the watch when the peer's credit grows a stream's send window (a `WINDOW_UPDATE` for it, or `SETTINGS` raising the initial window).
- **Hosts check:** nothing for Saba and surf. A direct engine user whose watch assumed only output moves (a cut or written frame) now hears credit too; a tunnel writer that relied on `h2_tunnel_writable` returning `frame_payload_bytes` gets the smaller open window, and writes return no more than it; with a window under 1 KiB a write that does not fit whole is `.Pending` until credit comes. `H2_Driver_Hooks.pool_admit` takes a `blocked` argument.

### A TLS handshake's explicit deadline is no longer cut at ten seconds (`shared:async/tls`)

`tls.dial_until`, `tls.handshake_until` and `tls.async_handshake` with a deadline document one absolute deadline for the handshake, but with `Config.handshake_timeout` left zero they ended it ten seconds after it started whatever the deadline said. The zero timeout now leaves an explicit deadline alone; a `handshake_timeout` that is set still ends the handshake when it runs out first, and without a deadline zero is still ten seconds. The root dial (`dial_begin` over TLS) passed its remaining time as the timeout to get the same effect, and no longer needs to.

- **Hosts check:** a host that gave a handshake a deadline further than ten seconds away and relied on the ten-second cut sets `Config.handshake_timeout` to keep it. Saba and surf dial through the root, whose behaviour does not change.

### `quic.exchange_udp` takes the caller's `Udp_Hold` (`shared:async/quic`)

The datagram `exchange_udp` holds while its send is pending (up to `UDP_HOLD_BYTES`, 4,096) was a field of every `quic.Connection`, including those the HTTP/3 server drives, which send through their own pending datagram and never used it. It is now a `quic.Udp_Hold` the caller owns, one per connection it drives: `exchange_udp(c, &hold, socket, peer, recv_buf, send_buf, now, deadline)`. A cancelled or closed connection's hold is wiped by the next call. The `Connection.udp_hold*` fields are gone.

- **Hosts check:** a host that drives a bare QUIC connection with `exchange_udp` keeps a `Udp_Hold` beside it and passes it to every call. Saba and surf use the HTTP/3 server and client, which are unaffected.

### `http3.pool_exchange_request` and `http3.client_exchange_request` write their result through a pointer (`shared:async/http/v3`)

`http3.pool_exchange_request(pool, ...) -> Client_Result` is now `http3.pool_exchange_request(result: ^Client_Result, pool, ...)`, and `http3.client_exchange_request(address, ...) -> Client_Result` is now `http3.client_exchange_request(result: ^Client_Result, address, ...)`. Every field of the result is written. A `Client_Result` is some 210 KiB, and Odin does no return-value optimisation: a result returned by value sat both in the procedure's frame and in its caller's, about 428 KiB of stack before any QUIC frame, so a blocking exchange overflowed a 512 KiB thread (the default for a secondary thread on macOS; Linux faulted on its guard page in CI). The exchange's own frames now take about 0.6 KiB above the client; the result lives where the caller puts it, on the heap for a small thread.

- **Hosts check:** a host that calls either procedure declares the result (or allocates it) and passes its address: `result: http3.Client_Result; http3.pool_exchange_request(&result, pool, ...)`. The root `Client` and `H3_Pool` do not change, but both procedures still have direct callers outside this repository: Saba's HTTP/3 integration tests (`client_exchange_request`, for example in `tests/integration/core/http3_client_test.odin`) and surf's http and http3 modules (see the import table below) must pass a result pointer before they bump their pin.

### Codecs are bounded by default: 16 MiB per codec, and a handler's count against `max_encoders`

A codec's memory and how many run at once were bounded only when the handler opted in. One-shot Brotli at the best level took up to 124,872,025 bytes for 1 MiB of input, a Brotli `Body_Decoder` a 16 MiB window plus 2,856,960 bytes of tables, and only encoders given `request_coding_limit(r)` were counted. Each default now fits `CODING_MAX_CALL_BYTES` (new, 16 MiB, the next power of two above the largest call at the defaults, quick Brotli on 1 MiB of incompressible input: 8,546,188 bytes), and a handler's codecs count against the server's limit whether it passes it or not:

- `coding_encode_smaller(..., best = true)` uses `CODING_BROTLI_BEST` (11) up to `CODING_BROTLI_BEST_MAX_INPUT` (new, 112 KiB: 15,943,719 bytes measured on incompressible input, its worst case) and `CODING_BROTLI_QUICK` above it. Encode a larger asset at the best level once, off the request path, with `compress.brotli_compress`.
- `BODY_DECODER_DEFAULT_BROTLI_WINDOW` is the window of WBITS 23 (8,388,592 bytes), the largest whose decoder fits: 8,388,592 + 2,856,960 of tables + 39,008 of state = 11,284,560 bytes, where 24 bits took 19,673,168. A stream that declares 24 bits fails with `.Invalid_Config` unless `brotli_window` is `BODY_DECODER_MAX_BROTLI_WINDOW` (new). The HTTP/1.1, HTTP/2 and HTTP/3 clients set it for responses, with `Body_Decoder_Config.uncounted` (new), so they decode what they did and never count against a server's limit, even when a handler drives an HTTP/1.1 exchange on its own connection task.
- `Body_Decoder_Config.limit` (new): a Brotli decoder holds a place in a `Coding_Limit` from init to destroy, as an encoder does (`.Capacity` when full). Gzip and identity decoders (`Gzip_Decoder` is 47,192 bytes) are not counted. A counted decoder is held to `CODING_MAX_CALL_BYTES` whatever its settings: a stream whose window, with `max_table_bytes` and the decoder's state, passes it fails its first step with `.Memory_Limit`, so a limit's `max_encoders` × 16 MiB bounds its codecs.
- A nil limit is now `coding_server_limit` (new, thread-local): the server sets it to `request_coding_limit(r)` while it runs a handler, so a codec a handler creates without a limit counts against `Server_Config.max_encoders`. While an offload worker runs a job it is the `coding_limit` the job was submitted with; elsewhere it is nil, no cap, as before. At the default of 16 a server's handlers hold at most 16 × 16 MiB = 256 MiB of codecs. A job a handler offloads runs on another thread: the handler passes `request_coding_limit(r)` as `offload_submit_scoped`'s new last parameter, `coding_limit`. The worker runs the job with that limit as its `coding_server_limit`, so the job's codecs pass a nil limit and count against it, and the pool holds a lease on it (`coding_limit_hold`, new) from an accepted submit until it disposes of the job, ran, released, cancelled or expired alike; a refused submit takes none. A place or a lease on a server's limit points at the server, so `server_resume` and `server_cancel` do not return `.Done` while either is held (they look again every `SERVER_CODING_POLL`, 10 ms), and the limit stays valid for the job however long it runs. A codec or lease never given back stops the server's end and so the runtime's `join`; test builds assert on it `SERVER_CLOSE_TIMEOUT` (5 s) after the wait began.

- **Hosts check:** Saba: nothing to change. It builds its servers on the HTTP/1.1, HTTP/2 and HTTP/3 facades, not `server_begin`, so `coding_server_limit` stays nil; it passes its own `Coding_Limit` to `coding_encode_smaller` (quick level) and `body_encoder_init` (`runtime_coding_limit`, src/core/content_coding.odin:83 and 701); it never creates a `Body_Decoder`; and it prepares its best-level assets with `compress.brotli_compress` directly. surf: nothing to change; its responses decode with the full window. A host on the unified server: a handler past the limit now gets `.Capacity` from `coding_encode_smaller`, `body_encoder_init` or `body_decoder_init` even when it passed no limit, and sends the body unencoded or refuses the coded request body; a request body declaring a 24-bit Brotli window passes what a counted decoder may take and fails: a handler that must take one creates its decoder with `uncounted = true` and `brotli_window = BODY_DECODER_MAX_BROTLI_WINDOW`, and bounds such decoders itself; a handler that offloads coding passes the limit to `offload_submit_scoped` as above, and pairs no lease itself.

### An HTTP/1.1 WebSocket request's strings stay valid until the handler's `.Done`

The unified server gives an upgraded HTTP/1.1 connection's start buffers back once the session is bound (`h1_server_release_buffers`), but the request's method, authority, path, version, upgrade and header fields pointed into them. On the handler's closing call, after the session ended, `request_path` read the zeroed block (`"\x00\x00\x00"`), or another connection's bytes once the block was taken again, against the rule that a request's strings stay valid until it ends. A handler that routed on the path before it checked `request_closed` never found its session and leaked it: 84,065 bytes per connection, as measured. `h1_server_release_buffers` now copies those strings first into one block of the connection's allocator, at most the head's octets (twice for an absolute-form target, whose path is kept apart), freed with the connection. The 4 KiB block still goes back. It returns an `Error`: a copy the allocator refused keeps the buffers, so the request stays valid either way.

- **Hosts check:** Saba and surf: nothing to change. A host that calls `h1_server_release_buffers` itself may read its result.

### A WebSocket session bounds its queued messages, and `ws_accept` charges its memory to the server

`ws_session_message_send` checked only the queued bytes against `max_output_bytes`, so empty messages, which count no byte, grew the queue without bound: an echo handler answering a flood of empty frames from a peer that reads slowly held one entry per frame. Each written message also moved every queued one down a slot, so draining n messages cost O(n²). The queue is now a ring of `WS_Session_Config.max_output_messages` entries (new; zero is `WS_DEFAULT_OUTPUT_MESSAGES`, 256, at most `WS_MAX_OUTPUT_MESSAGES`, 65536), reserved at `ws_session_init`: 256 × 32 bytes = 8 KiB per session. Past it the send returns `.Pending`, as for a full byte queue, and `on_writable` fires once a message was written. A message under 4 KiB (1 MiB / 256) now reaches the count before the byte bound.

`ws_accept` with a zero `config.allocator` used `context.allocator`, the heap in a handler, so over HTTP/1.1 and HTTP/2 a session's buffers (about 80 KiB) and the messages it queued bypassed `Server_Config.allocator` and the `memory_limit` gauge. A zero allocator is now `Server_Config.allocator`, counted on the gauge.

- **Hosts check:** Saba and surf: a sender that queues more than 256 messages at once without handling `.Pending` must handle it, or raise `max_output_messages`; nothing else to change.

### An HTTP/3 listener reports the receive buffer it was granted (`shared:async/quic`, root `h3_server_stats` and `server_h3_stats`)

`quic.listener_listen` reads back the UDP receive buffer the system gave its socket into the new `quic.Listener.receive_granted`, as the request size the kernel's accounting corresponds to (Linux's doubled `getsockopt` value is halved). The root's new `h3_server_stats` returns an `H3_Server_Stats` with the size asked for and the smallest of the port's listeners' grants (`receive_buffer_wanted`, `receive_buffer_granted`), and the new `server_h3_stats` returns the same for the unified `Server`'s HTTP/3 listener. The request stays best effort: a short grant is no error, and nothing is logged.

- **Hosts check:** compare `receive_buffer_granted` with `receive_buffer_wanted` after `h3_server_begin` or `server_begin`. Below it, the system capped or refused the request: on Linux raise `net.core.rmem_max` to the size asked for (the README's Requirements), or set `receive_buffer_bytes` to what the host grants.

### An HTTP/3 listener bounds its running handlers across connections, and refuses past it with 503

`H3_Server` counts the handlers started and not finished over every connection, those of closed connections included, and holds at most `max_connections` × `max_request_streams` of them (`h3_handlers_max`, 3,200 by default). A request past that is answered 503 at once, with no record and no handler call. Before, the per-connection cap began again at zero on each new connection, so a client that closed connections while their handlers ran grew the records without bound.

- **Hosts check:** a host whose handlers outlive their requests (backend work that ignores `request_closed`) sees 503s once that many are running. Raise `max_connections` or `max_request_streams`, or let handlers return `.Done` when `request_closed` is set.

### `sleep_until` judges a passed deadline by the callback's clock read

`sleep_until` and `sleep_until_earlier` decide whether their deadline has passed by the clock as the callback last read it (the read socket operations already use), not by a new read. That read can only be older than the true time, so a deadline is judged late, never early: one that passed after the callback's last clock read now returns `.Pending` and arms the timer, which fires at the worker's next poll, where it returned nil before. A deadline that read saw pass returns nil at once, as before, and a new clock read in the callback (`deadline_after`) moves the judgment with it. It saves one clock read per idle wait of a TLS connection. The library's own sleeps judge the same way: a deadline that passes during the callback that sleeps on it (a bridge's `connection_suspend`, a closing Stream's linger, a Stream's wait) may cost one more resume, at the next poll, where the old read ended the wait in the same callback.

- **Hosts check:** Saba: a resume that calls `sleep_until` late in a long callback, with a deadline that may pass during that callback, gets `.Pending` and returns `.Waiting` as for any future deadline; one that treated nil as the only outcome for a past deadline must handle `.Pending`. surf: nothing to change.

### A CRYPTO reassembly keeps coverage inline only for windows up to 4 KiB (`shared:async/quic`)

`quic.CRYPTO_INLINE_WINDOW_MAX` is 4096 (inline coverage `CRYPTO_INLINE_COVERAGE_BYTES` 512), where it was 66,560 (8,320): every `quic.Handshake`, the copy an established connection keeps among them, carried coverage for windows its handshake never had. `crypto_reassembly_init` and `quic.handshake_init` return `.Coverage_Required` for a larger window given no `coverage`. Check: a caller with CRYPTO windows over 4 KiB passes coverage of `crypto_reassembly_coverage_size(window)` bytes, as the HTTP/3 server and client now do.

### An HTTP/3 connection is prepared once (`shared:async/http/v3`)

`live_prepare`, and `live_listen` through it, return false for a connection already prepared (one with its handshake state, a socket, or established), where a second call set up new TLS state and a socket over the first and leaked them. A connection's handshake state now lives apart from it and is freed once it is established. Check: a host that called `live_listen` again on the same `Live`.

### The HTTP/2 server visits only the streams that have work; the engine and the exchange tell it which (`shared:async/http/v2`)

The HTTP/2 server's output pass walked every open request on every pass, asking the engine twice for each stream's output and judging each one's deadlines: at 100 streams a connection, about 18 `connection_stream_output` calls per request event. It now visits only the requests on a ready list. A request joins the list when something it waits on changes: an event or close marks it, its handler or another gives its exchange something to send, the engine moves its output, a tunnel closes, or its deadline or body-rate tick comes due in a per-connection deadline heap. Deadlines are judged as before, so timeouts, the 408 for a stalled body and every reset come at the same moments. About 2 calls per request event remain, and the server's CPU per request at c16m100 fell by about 0.35 µs.

- New in `shared:async/http/v2`: `connection_output_watch(c, watch, user)` and `Output_Watch`. The connection calls `watch(user, stream)` whenever it moves a stream's output by itself: it cut a DATA frame for it (flow control let one through), one of its frames left the output queue (written, or dropped with the stream), or its queued body was dropped. The connection is busy while the watch runs, so a call back into it is refused with `.Invalid_State`. A `Connection` must not move while a watch is set; nil turns it off.
- New in the root: `exchange_notify_set` and `Exchange_Notify`. An `Exchange_Body` calls its notify when its producer commits the head, has a chunk accepted, finishes, cancels or fails it, not for the consumer's own release, take or complete. The HTTP/2 server sets it on the exchange it is given and clears it when it lets the exchange go; `exchange_destroy` clears it too.
- **Hosts check:** nothing. A handler that feeds another request's exchange (from another stream's handler or a tunnel step) is served at once, as before.

### An HTTP/3 request's deadline is kept on the monotonic clock (`shared:async/http/v3`)

The capsule enforces a request's deadline, a done tunnel's closing deadline and `max_connection_duration` on its monotonic clock, so a step of the wall clock (NTP, a resumed VM) no longer moves them. `Server_Request.deadline` stays, the handler's view on the wall clock, but a handler that writes it no longer moves the deadline. Check: a handler that extended or shortened its request's deadline by writing that field.

### An HTTP/3 listener holds up to 1,048,576 connections, and grows its table as they come (`shared:async/http/v3`)

`Live_Config.max_connections` (and `H3_Server_Config.max_connections`) may now be up to `MAX_LISTENER_CONNECTIONS`, 1 << 20, where it was 256; the default is still `LISTENER_CONNECTIONS` (32). The table, its connection-id index and the schedule of the listener start empty and grow with the connections held, so a large limit reserves nothing at listen. The `live_prepare` and `listener_listen` refusal below now reads 0 to 1,048,576. Check: a host that relied on a limit above 256 being refused.

### `h3_server_wake` services the connections with a dispatched request, not every connection

A wake from another thread marks the connection of each request the facade holds (one dispatched to a handler), so the next step services those and runs their handlers. It used to service every connection, idle ones included. Check: a host that called `h3_server_wake` to make idle connections send; their timers and datagrams still wake them.

### An idle TLS connection holds no staging, ingress or start buffers, and HPACK tables grow on demand

An idle TLS connection held its Stream's 16 KiB staging, an HTTP/2 connection its 16 KiB ingress and three HPACK tables of 4 KiB and 128 slots each, and an HTTP/1.1 connection its 2 KiB head and 1 KiB response head buffers, whether it was reading or not: about 32 KB per idle HTTP/1.1 connection and 198 KB per HTTP/2 connection measured at 1,000 connections. The staging is now taken from the server's record pool for a read that has plaintext and given back zeroed once it was read, the ingress per read the same way, the HTTP/1.1 start buffers from the worker's request blocks while a request is read and answered, and each HPACK table starts empty and grows, doubling, within its table size; an idle connection holds about 12.8 KB (HTTP/1.1) and 88 KB (HTTP/2). Budgets see what they saw: the staging's, the ingress's and the start buffers' charges stand for the connection's life as their allocations did, so reading under a full scope needs no more room than before.

- In `shared:async/tls`, new: `Server_Async_Read_Buffer` and `Server_Async_Config.read_buffer`, where a read submitted without a buffer takes one when a record has plaintext, and `server_async_read_buffer_clear`, which `stream_connection` calls so a handed-off connection's reads bring their own buffers.
- In `shared:async/http/hpack`: `table_stats` reports the sizes the rings have grown to (zero for a new table), not the table size; `TABLE_INITIAL_BYTES` and `TABLE_INITIAL_ENTRIES` (new) are where they start; `table_insert` and `encoder_encode` can fail with the allocator's error when a table must grow; `block_table_copy` returns an `Error`.
- New in the root: `h1_server_release_buffers`, for a host that binds a WebSocket session after `h1_server_detach` itself, and the record pool's `tls_record_stand`, `tls_record_take_standing` and `tls_record_take_uncharged` with their gives.
- **Hosts check:** Saba and surf: nothing to change.

### HTTP/3 datagrams grow to what the path carries, up to 65527 bytes (`shared:async/quic`)

Path MTU discovery stopped at 4096 bytes (`K_MAX_DATAGRAM`), so over loopback, where nginx sends one datagram per response or less, a 16 KiB response went out in four or five datagrams, and the peer acknowledged every second one. The search now goes up to the largest UDP payload, 65527 (`K_MAX_DATAGRAM`, `CONNECTION_MAX_DATAGRAM`), held to the peer's `max_udp_payload_size` and to what the path and the socket carry. On the bench VM's loopback (h2load, 16 KiB responses, one worker) the server's CPU per request fell from 56 to 30 microseconds and its p99 latency from 165 to 24-42 ms; with four workers from 53 to 29 microseconds. What an endpoint advertises and its receive buffers hold is unchanged: 4096 (`quic.CONNECTION_MAX_RECEIVE`, new, which `http3.RECEIVE_DATAGRAM_CAP` now names). Along with it:

- A probe is never larger than the congestion window has room for, so the search steps up as the window grows; it waits for a full pacer bucket and is then not held by the pacer, going alone as one datagram (not a burst in the sense of RFC 9002 section 7.7). A connection that never pauses long enough to fill its bucket searches only in its pauses, so under steady load its datagrams may stay at the size reached (`Recovery_Emit.mtu_probe`, `recovery_mtu_probe_ready`, `recovery_mtu_probe_wait`, `Recovery.pacer_probe`, all new). A probe the pacer refused used to raise the pacer's wait to the probe's size, which held the data back behind it, and was sealed again on every pass; a probe no longer waits in the pending output, where it could hold the connection.
- A packet is sealed only once the recovery model admitted it: one the congestion window or the pacer held back used to be encrypted and thrown away. It is sealed straight into the caller's buffer.
- A STREAM frame may be longer than 16383 bytes, so a large datagram carries one frame of a stream rather than one of 16383 bytes and the rest in other packets.
- A `full_size` connection no longer pads its CONNECTION_CLOSE; the closing state keeps it in `CLOSING_DATAGRAM_MAX` (1200) bytes.
- `exchange_udp` holds a datagram of at most `quic.UDP_HOLD_BYTES` (4096, new) while its send is pending, as before.
- In `shared:async/http3`, `Pending_Datagram` keeps a datagram larger than `PENDING_INLINE` (4096) in a buffer taken from its `allocator` the first time one waits; `pending_release` frees it. `Datagram_Batch` holds two of the largest datagrams.
- The buffers of the largest datagram that building, sealing and opening a packet need are no longer on the stack, where they would have taken about 450 KiB on the send path: a thread takes up to `quic.SCRATCH_BUFFERS` (5) of 64 KiB from the heap (`scratch_take`, `scratch_give`, new), each the first time it needs that many at once, and a thread of `core:thread` frees them when it ends (`scratch_release`). The HTTP/3 UDP batch (131 KiB) is taken from the heap the first time a thread sends a pass, not static thread-local storage, which glibc carves out of every thread's stack. An HTTP/3 client exchange runs on a 512 KiB thread (macOS's default for a secondary thread), and a QUIC pair carries 64 KiB datagrams on a 256 KiB one.
- A configured `max_datagram` above the peer's `max_udp_payload_size` comes down to it (`pmtu_configure`), and `exchange_udp` holds a connection's datagrams to `UDP_HOLD_BYTES` (`pmtu_cap`, new), so a packet the recovery model admitted always fits its hold.
- A probe the socket refuses as too large (EMSGSIZE) marks its size too large at once (`pmtu_refused`, new) rather than after three losses; one the socket has no room for (EAGAIN, ENOBUFS) is tried again and not counted lost. An ordinary datagram that meets ENOBUFS or ENOMEM, which failed the connection, now waits in the pending output and is tried again after `PENDING_RETRY_US` (1 ms), since no write readiness announces buffers; while any datagram waits, the connection keeps its idle, loss and PTO timers (`quic.connection_held_timer`, new), where it served none until the socket took it.
- **Hosts check:** a host that drives `quic.Connection` itself and lets its peer advertise more than 4096 should expect datagrams up to 65527 bytes. A thread that is not one of `core:thread` and runs an HTTP/3 client or listener keeps its scratch buffers and UDP batch until it calls `h3_thread_buffers_release` (new in the root; in the capsules `quic.scratch_release`, `http3.udp_batch_release` and `http3.handshake_preview_release`). Plaintext does not stay in them: a packet's plaintext is wiped once it is sealed or opened. Saba and surf: nothing to change.

### An idle HTTP/3 lane is served by the pool's keeper; `h3_pool_destroy` may ask for a retry

A lane of an `H3_Pool` that no exchange or tunnel held was driven by nobody until its next exchange: it did not acknowledge what the server sent last, its losses were not probed, its idle timeout was found only when it was used again, and an acknowledgment it read seconds late became an RTT sample of seconds (the lane then judged itself stale); it is now read when it arrives. The pool now runs a keeper task, started on the runtime of the exchange or tunnel that gives a lane back, which serves such lanes at their earliest timer (delayed ACK, PTO, idle timeout, key update) and parks, with nothing armed, while no lane is idle; it ends when the pool is destroyed or its runtime stops. A lane whose handshake did not complete is now closed when its exchange or tunnel ends, since it borrowed their roots, certificates and session cache; one that sent a request in 0-RTT tells its server (CONNECTION_CLOSE with APPLICATION_ERROR), which now honours a close in 0-RTT and drops the request. A lane gives the opening exchange's session cache back when that exchange or tunnel ends: tickets the server sends later go to the pool's own cache. In `shared:async/http3`, `pool_maintain` serves every lane no exchange holds of a non-blocking pool (it served only draining lanes, as it still does for a blocking pool), and `pool_next_wait` (new) says when it must run next; an owner that drives a non-blocking `Pool` itself calls `pool_maintain` between exchanges, when `pool_next_wait` says.

- The keeper takes one task of that runtime's `task_capacity` from the first lane given back until the pool is destroyed or the runtime stops, and one of its `io_capacity` per idle lane, whose socket it waits on so that what the lane receives is read when it arrives. A runtime with no task to spare leaves the idle lanes to their next exchange, as before; one with no io slot to spare leaves a lane's input to its next timer.
- `h3_pool_destroy` while the keeper runs cancels it and returns `.Task_Busy` with nothing closed. Retry until it returns nil: on a task, on a later resume (return `.Yield`), since the keeper may need the same worker to end; on another thread, with a short sleep between tries. After the runtime stopped, the keeper has ended and the first call closes the pool. An `on_done` cannot retry: destroy the pool from a task, or from a thread after the runtime stopped.
- **Hosts check (breaking):** a host that destroys an `H3_Pool` while its runtime still runs must retry on `.Task_Busy` instead of ignoring the result: freeing a pool whose destroy was refused leaves its keeper using freed memory. Count the keeper in `task_capacity`.

### A TLS connection past `max_handshakes` waits in the listen queue instead of being closed

At a full `Server_Config.max_handshakes` the server accepted the next TCP connection and closed it at once, so a burst of TLS clients larger than the cap failed: 256 wrk connections against one worker at the default cap of 128 saw 440 to 860 failed connects in 8 s, though the server would have served each a moment later. The accept loop now takes no connection while the cap is full and no handshake can be evicted: newcomers wait in the kernel's listen queue (`backlog`), and the first slot given back, TCP or HTTP/3, wakes the accept task; it also looks for an evictable handshake again every `SERVER_ACCEPT_RETRY` (100 ms). actix holds its accept loop the same way at its TLS cap. The cap still bounds handshakes in progress, and eviction (`SERVER_HANDSHAKE_EVICT_QUIET`) is unchanged. A client that sent a complete TLS record and then stalls is never evicted: with the cap full of such clients, the accept is held until their `tls.handshake_timeout` (10 s by default, counted from when the server starts the connection, after any wait in the listen queue or parked) ends them, where the old code refused every newcomer for that time; lowering `handshake_timeout` bounds it. A socket accepted just as the cap filled (an HTTP/3 handshake on another worker took the last slot, or the handshake that could have been evicted woke) is held open and admitted first once a slot is given back, not closed. Past the listen queue the kernel refuses connections as it does for any full queue. A new HTTP/3 Initial past the cap is still refused. **Hosts check:** a server behind a slow handshake path keeps up to `backlog` connections queued at the cap; size `backlog` for the bursts it should absorb (the default is 128).

### One rule sends a request from HTTP/3 to TCP: surf's, or not processed and replayable

Each path from HTTP/3 to TCP now asks `client_tcp_allowed`: a request goes to TCP when surf's rule allows it (a GET or HEAD without a body or trailers, none of it on the wire), or when the server cannot have processed it and its body can be sent again. It was not processed when the server rejected it (H3_REQUEST_REJECTED, or above a GOAWAY's id) or when none of it reached the wire (RFC 9114 sections 4.1.1 and 5.2), whatever its method; its body can be sent again while the caller pushed none of it. Before, a failed HTTP/3 begin sent only surf's requests to TCP, and a retry whose second begin failed sent any request there, a POST whose body had been pushed included. **Hosts check:** a POST that HTTP/3 could not begin, or that the server rejected, now goes to TCP on a client that also speaks it, before the caller pushed its body.

### An HTTP/3 connection's graceful shutdown no longer waits for a wake between its steps

After the first GOAWAY and one PTO, the second GOAWAY, its sending and the close each waited for the listener's next wake (a datagram, a transport timer, or the listener's one-second cap), because the pass that made one due had passed the point that acts on it; a first GOAWAY the connection queued itself (its peer holding nearly every stream record) waited the same way and then went out together with the second. Each is now written or started in the pass that makes it due. The close waits for the client to acknowledge the second GOAWAY, or one PTO after it at most, so a client whose datagram with it was lost does not see the close with only the first. A draining pool's lane sends its CONNECTION_CLOSE in the `pool_maintain` call that starts the close. A server shut down with a zero deadline retired its HTTP/3 listener in 80 to 225 ms with an idle websocket client; it now takes 27 to 38 ms, about one PTO. Under load the steps took a second each. **Hosts check:** none.

### A draining HTTP/3 listener no longer waits out the closing period of a closed connection

After a graceful shutdown, an HTTP/3 connection closes without waiting for the client to acknowledge the last GOAWAY, but the listener counted those unacknowledged bytes as pending until the connection's closing period (three PTOs) ended, so `server_resume` and `h3_server_resume` returned `.Done` that much later; a peer with a long RTT stretched it past ten seconds. The listener now stops counting a connection once it closed. **Hosts check:** none; a server shut down with a zero deadline retires sooner.

### An HTTP/3 request that cannot fall back to TCP gets its whole deadline

The `Client` gave HTTP/3 half of what remained of a request's deadline in every case, keeping the other half for the fallback to TCP. A request that can never fall back (a client whose `protocols` hold no TCP protocol) failed with `.Deadline_Exceeded` at half the deadline its caller passed, the other half unused, though `client_exchange_begin` says the deadline bounds the whole exchange. Such a request now gets the whole deadline over HTTP/3; a request on a client that also speaks HTTP/1.1 or HTTP/2 gets half while it may still go to TCP (`client_tcp_allowed`), and the whole deadline from the moment it no longer may (its request reached the wire): it used to keep the half for its whole exchange, so a download running well over HTTP/3 failed at half the deadline. **Hosts check:** none; an HTTP/3-only request that used to fail at half its deadline now runs to it.

### HTTP/1.1 takes a request's head from per-worker blocks, with no allocation per request

An HTTP/1.1 request took its header table from the connection's allocator on every request: one heap allocation per request unmanaged, and through the request's Binding with a budget (plus its root-lock sections). The connection's own per-request state (the header table and the path) now lives in a request arena (`budget.Arena`, new in `shared:async/budget` with `budget.Block_Pool`) over 4 KiB blocks (`REQUEST_BLOCK_BYTES`) from a per-worker pool (`H1_Server_Config.blocks`, new, a `Budget_Block_Pool`; the unified `Server` passes its worker's; nil gives the connection a pool of its own over `allocator` that keeps no spare, so such a connection takes its request block from `allocator` per request and holds none while idle). The connection gives the block back to the pool when the request ends, so a connection idle between requests holds no request block, and the next request takes one from the pool again: no allocator call. With zero `request_limits` the arena charges the connection's scope per block, with `request_limits` each request's own scope; unmanaged, the server's load gauge counts the pool's blocks once each. `request_allocator(r)` is the request's Binding (or the backing allocator when unmanaged). Its contract, now stated exactly: allocate through it only while the request is in progress, before the handler's final `.Done`, from any thread; what it gave stays valid until freed and may be freed through it from any thread at any time, since each allocation holds its Binding. An allocator kept past its request is not the next request's: the request's Binding is closed when the request ends, so an allocation through it then breaks the rule, and test and debug builds stop it (`budget.binding_close`, new). That Binding is now opened on the request's first `request_allocator` call, so a handler that never allocates costs no allocation per request with a budget either (measured: 2.01 allocations per request before, 0 now, managed or not). On the bare facade `H1_Request.allocator` is gone: call `h1_request_allocator(c)` (new), which opens it the same way. The arena is the library's alone and never reaches a handler or an exchange (`budget.admit_chunk` refuses arena storage). New in the root: `REQUEST_BLOCK_BYTES`, `REQUEST_BLOCK_KEEP`, `Block_Pools` and `block_pools_*`. **Hosts check:** a handler on `H1_Server` that read `request.allocator` calls `h1_request_allocator(c)`; a refusal to open the Binding makes that allocator refuse every allocation and is recorded as the connection's budget failure. A budget sees an HTTP/1.1 request's head as one 4 KiB block (an 8 KiB one for a head with more fields than a block holds) while the request runs, beside what the request's Binding charges.

### A budget Binding charges its scope in blocks

A `budget.Binding` (`budget_create`, and the Bindings the server opens per connection and per request) charged its scope once per allocation, through the scope tree's root lock, twice per allocation, and found an allocation on free by walking a list of every live one. It now charges its default scope in blocks of `Budget_Binding_Config.charge_block` (new; zero is `budget.DEFAULT_CHARGE_BLOCK`, 4 KiB) and serves allocations from what it charged; a free gives the cost back and refunds what passes one block; release refunds the rest. Retaining, releasing and closing a scope and creating a child no longer take the root lock, and free finds its allocation in one step. A limit refuses at the same byte as before: when a whole block no longer fits, the Binding charges just what the allocation lacks. New in `shared:async/budget`: `extend`, `split` and `join` (leases), `Stats.spare_bytes` (`Budget_Stats.spare_bytes`). **Hosts check:** a scope's `used.bytes` (`budget_snapshot`, and the root's used bytes that `Server_Config.memory_limit` adds to the gauge) now counts, for each live Binding charging it, the costs of its live allocations (each a payload plus its header and alignment padding, as before) plus that Binding's spare: what it charged ahead and holds for its next allocations, at most one charge block (4 KiB) at any time (an allocation rounds its charge up to whole blocks and leaves less than one spare; a free refunds what passes one). The spare goes when the Binding is released. So a host that compares `used.bytes` with the sum of its own allocations sees up to 4 KiB more per live Binding, and with other Bindings live an allocation can be refused up to their spare earlier, never later. On an HTTP/1.1 connection that is the connection's Binding (its buffers) and each request's Binding (the handler's allocations), plus the request block above. `budget.deallocate`, a `Free` and a resize through a Binding's allocator need a pointer from a Binding allocator, as `mem.free` always required; `budget_allocation_info` still takes any pointer.

### A QUIC connection keeps its time in microseconds (`shared:async/quic`)

The recovery model counted whole milliseconds, so on a LAN the smoothed RTT read 0 ms: RTT samples, the loss and PTO timers and the ACK delay were coarse, and the pacer, which refills at 5/4 of the window per smoothed RTT, released one initial window per millisecond whatever the path carried (about 0.9 16 KiB responses a millisecond per connection). Every time a `quic.Connection` is handed or returns is now in microseconds: the `now` of `ingest`, `pump`, `pump_to`, `connection_timer`, `connection_on_timeout`, `output_sent`, `drain_complete` and the rest, `Timer.at`, `Recovery` times (`smoothed_rtt`, `rttvar`, `min_rtt`, `max_ack_delay`, `granularity`, `sent_at`) and `recovery_base_pto`. The pacer keeps its burst at one initial window (RFC 9002 section 7.7). `quic.MICROS` is the number of microseconds in a millisecond.

- Renamed: `K_GRANULARITY_MS` is `K_GRANULARITY`, `K_INITIAL_RTT_MS` is `K_INITIAL_RTT`, `K_MAX_ACK_DELAY_MS` is `K_MAX_ACK_DELAY` (all in microseconds), and `ack_delay_ms` is `ack_delay_micros`; `ack_delay_field` takes microseconds. `initial_handshake_pto` is 999 ms exactly (it was 997, the millisecond rounding of a half RTT).
- `configure_timing` still takes the negotiated values in milliseconds and an `Idle_State` on the caller's millisecond clock; it rescales the state to the connection's microseconds (`idle_rescaled`, `Idle_State.units_per_ms`). `Timing_Stats` stays in milliseconds.
- `http3` hands its connections `transport_now_us` (new beside `transport_now`, which stays in milliseconds for the package's own deadlines), and `transport_ms` and `transport_timer_ms` bring a connection's times back to milliseconds, rounded up.
- **Hosts check:** nothing for a host that uses the root or `shared:async/http3`. A host that drives `quic.Connection` itself must pass microseconds and read `Timer.at` as microseconds.

### An HTTP/2 connection the peer's violation ended reports the engine's code, whatever the timing

`h2_server_failure` (and the failure a unified `Server` reports for an HTTP/2 connection) gives the engine's error first, an `H2_Error_Code` for the client's violation, but only the engine's terminal event recorded it. When the read that carried the violation failed the connection and the connection ended before that event was handled, the failure fell back to `net.Connection_Error.Protocol_Failed`. The read now keeps the engine's error itself, so the same violation always reports its code: a client that floods frames past `unproductive_frames` reads `H2_Error_Code.Enhance_Your_Calm`, a malformed frame `.Protocol_Error` or `.Frame_Size_Error`. **Hosts check:** a host that matched `Protocol_Failed` for a client's HTTP/2 violation also matches the `H2_Error_Code` values (docs/errors.md row 19 lists both as invalid peer data).

### The HTTP/2 engine ends the connection on a PRIORITY of the wrong length for a closed stream

A PRIORITY frame whose length is not 5 is a stream error of type FRAME_SIZE_ERROR. For a stream that had closed, still tracked or already reaped, the engine ignored it, since no stream was left to reset; which answer a peer got hung on whether its stream had been answered and reaped before the frame arrived. Such a frame now ends the connection with GOAWAY FRAME_SIZE_ERROR (RFC 9113 section 5.4 allows any stream error to be treated as a connection error). On an open stream it still resets only that stream, and other faulty frames for a closed stream are still ignored. **Hosts check:** nothing; only a broken peer sends such a frame.

### HTTP/3 serves a port from one listener per worker (`H3_Server_Config.listeners`)

One task drove the HTTP/3 listener, so HTTP/3 used one core whatever the runtime's workers. `H3_Server_Config.listeners` binds that many UDP sockets to the port with SO_REUSEPORT, each driven by a task pinned to a worker of its own (`register_on`, new in `shared:async/runtime`, with `worker_count`). The kernel spreads clients among the sockets by address. Every connection id a listener issues carries its index (byte 2, after the reset key id), so a packet that reaches another socket, after the client's address changed or a Retry, is handed to the listener that owns its connection. Zero is one listener, as before; `Server_Config.http3` with zero takes `h3_default_listeners`: one per worker on Linux, one elsewhere (Darwin gives a port's datagrams all to the socket bound last). `max_connections` is per listener, and so are `retry_above` and the pressure that turns on Retry, which judge each listener's own table. `max_connections_per_address` counts an address's connections on every listener of the port; at the limit, a newcomer that proved its address replaces an unproven handshake of that address only on the listener it reached.

- With more than one listener the handler runs on each listener's task, at once, with that listener's `H3_Server`; the h3_ calls take the one the handler was given.
- `h3_server_cancel`, and `h3_server_resume` after a shutdown, return `.Waiting` until the other listeners ended; the last one wakes the task. Call `h3_server_destroy` only after one of them returned `.Done`. `server_cancel` waits for them too.
- **Hosts check:** a host that drives `H3_Server` itself and sets `listeners` must make its handler safe to run on several workers and wait for `.Done` before `h3_server_destroy`: an `on_cancel` that calls `h3_server_cancel` must return its result (`.Waiting` keeps the task until the last listener wakes it) rather than destroy the listener after the first call. Destroying it early asserts, and without asserts frees memory the other listeners still use. Nothing changes for a host that leaves it zero. A unified `Server` on Linux now serves HTTP/3 from every worker, and its handler already ran on several; nothing to change.

### Each worker has its own reactor, and a task stays on the worker it was placed on

Workers shared one ready queue and one reactor: any idle worker ran any ready task, and one worker at a time polled for every socket, so the reactor's and the queue's locks were taken by every worker for every request (6.7 % of CPU in `lock_slow` at four workers on Linux). Each worker now owns its queue and its reactor (epoll or kqueue, slots, deadlines, timers), and `register` places a task on the worker with the most free task capacity, where it runs, with its sockets and its timer, until it ends (docs/architecture.md, "The runtime's workers"). The server's accept task spreads connections this way: a connection stays on one worker for its life.

- A callback that runs long now delays only its own worker's tasks, but it does delay them: an idle worker no longer picks up another worker's ready task. Blocking or heavy work belongs on the offload pool (`offload_submit`, `offload_submit_deferred`).
- `Config.task_capacity` and `io_capacity` are still totals across the runtime. Each worker holds an even share of the task capacity (placement fills the emptiest, so registration fails only when all are full) and starts with an even share of the socket slots, growing its own while the total allows: `adopt`, `listen`, `bind_udp` and `begin_connect` may now allocate when one worker holds more than its share of the sockets.
- `dedicated_poller` gives each worker a poller thread of its own instead of one for the runtime.
- `pin_current_task` still returns the worker's thread id; every task is pinned already.
- `wait_idle` waits until every worker is idle at one instant.
- `Socket` names its worker (`_worker`) and is 8 bytes larger; `Runtime.reactor` became `Runtime.reactors` (one per worker) and the clock origin moved to `Runtime.started` (`runtime_now`).

**Hosts check:** look for task callbacks and handlers that block (file I/O, a lock held for long, a blocking client call, heavy compression). On a multi-worker runtime other workers used to take up the slack; now such a callback stalls every connection on its worker, so move that work to the offload pool. Nothing in the API changed.

### An HTTP/1.1 request whose response was written is no longer watched for the client leaving

While a handler holds a request (returns `.Waiting`), the HTTP/1.1 server reads the socket to notice a client that resets, and ends the request at once with `request.closed` (the long-poll case). It also did so after the response had been written whole, which cost every keep-alive request one more read through the reactor: `response_bytes` holds its request until the answer is out, so the handler was called back only after that read. The watch now ends with the response: a client that leaves after it has its answer ends the connection at the next read, after the handler returns, and the request ends normally. **Hosts check:** nothing to change; a handler that keeps a request after its response was written and relied on a reset to end it early sees it at its own end instead.

### `response_bytes` over HTTP/1.1 writes a small answer from the connection's response buffer

`response_bytes` (and `response_text`) built an exchange for every answer: a slot table and a copy of the body from `request_allocator`, both charged to the request's budget, released when the response was written. Over HTTP/1.1 an answer whose head and body fit the connection's response buffer as it is (`H1_OUT_START_BYTES`, 1 KiB, between requests) is now written there by the new `h1_respond_bytes`, with no exchange and no allocation; a larger one takes the exchange as before. The bytes on the wire and the errors are unchanged. A handler that returns `.Done` after such an answer ends the request at once (the connection writes the answer and goes on); one that returns `.Waiting` sees `request_closed` once the answer was written, as before. **Hosts check:** a request budget (`request_limits`) no longer sees small `response_bytes` bodies; nothing else to change.

### The HTTP/1.1 server reads the clock less: coarse Date, head and idle timeouts from the first wait

Each keep-alive request read the clock three times in the HTTP/1.1 server besides the runtime's own reads: the Date field, the idle deadline at the end of the request and the head deadline at the next head's first octet. The Date field (`server_date`, every protocol) now reads `server_date_clock`, which is `CLOCK_REALTIME_COARSE` on Linux: the time of the last timer tick, a few milliseconds behind at most, read through the vDSO without the hardware counter; elsewhere `CLOCK_REALTIME`. `idle_timeout` and `head_timeout` now start when the connection first waits for them, in the step that ended the request or read the head's first octets, instead of at that moment itself: a head that arrives whole never takes a head deadline. A timed-out head is still answered 408 and an idle connection still closes in silence. **Hosts check:** nothing to change; a Date field may read the previous second for a few milliseconds after the second turns.

### A socket operation that found the socket empty waits without a system call until an event comes

A read, write, accept or datagram operation that got `EAGAIN` called `wait_socket`, which returned at once when the slot held readiness, even readiness recorded before the operation began (the edge that woke the task, already spent by the operation's own data): the operation then retried its system call and found the socket empty a second time. An HTTP/1.1 keep-alive request cost five `recvfrom`, four of them empty (bpftrace on Linux, 4 workers at c256). The operation now waits through `operation_wait`: readiness recorded before it began is spent, so it suspends, and the direction stays drained (`Waiter.drained`) until the reactor records an event of it; the next operation of that direction arms its wait and returns `.Pending` without a system call (`operation_socket`). An event that came while the operation ran still makes it retry at once: the edge-triggered race stays covered, since events are published under the reactor's lock. A stream `read` shorter than its buffer drains the direction the same way, since the kernel copies until the receive queue is empty, so a request now costs one `recvfrom`. `wait_socket` and `wait_stream` keep their meaning (readiness is a hint that ends the wait and is consumed). `Waiter.previous` and `Waiter.next` are slot tokens (index plus one, 0 for none) so the two new direction sets keep a slot at 64 bytes. **Hosts check:** nothing to change; `.Pending` from an operation still means its wait is armed.

### The HTTP/1.1 server puts no limit on requests per connection by default

`H1_Server_Config.max_requests` (and the unified server's `http1.max_requests`) defaulted to 100, so a busy keep-alive client reconnected every 100 requests: a TCP handshake, an accept and a TIME_WAIT each time, about 5 % of throughput in a plaintext benchmark. Zero now means no limit, as in Go's `net/http`; `max_connection_duration` still rotates long-lived clients across servers, and a positive value still caps the count. `H1_DEFAULT_MAX_REQUESTS` is gone. **Hosts check:** a host that relied on the cap of 100 to rebalance clients sets `max_requests = 100` or `max_connection_duration`.

### An idle HTTP/1.1 server connection holds 3 KiB of buffers instead of 48 KiB

`h1_server_begin` allocated a head buffer and a staging buffer of `max_head_bytes` each and a response head buffer of `HTTP_MAX_HEADER_SIZE` up front, about 48 KiB a connection on the defaults (some 69 KiB of RSS per idle keep-alive connection with the rest of the connection). The head buffer now starts at `H1_HEAD_START_BYTES` (2 KiB) and doubles, up to `max_head_bytes`, for a head that does not fit; the response head buffer starts at `H1_OUT_START_BYTES` (1 KiB) and takes `H1_OUT_BYTES` for a request whose response head may not fit it; both return to their start sizes when the request ends. The staging buffer is taken at a chunked body's first read from the Stream and released with its request. Limits, 431, 414 and 501 answers, pipelining and draining are unchanged. **Hosts check:** a connection's budget (`connection_limits`, or the server scope) is charged 3 KiB at begin instead of 48 KiB, and the rest when a request needs it: a head whose growth the budget refuses is answered 503 and closes the connection (it used to be refused at begin), a chunked request whose decoder (taken with the request since it left the connection record) is refused is answered 503, one whose staging buffer is refused fails its reads with `.Capacity` (503 unless the handler answered), and `h1_respond` (`response_send`) returns `.Capacity` when the budget refuses room for a response head past `H1_OUT_START_BYTES`. A host that set `http1.max_head_bytes` low to save memory may raise it again.

### `tls.Socket` drops a NewSessionTicket instead of failing

The blocking `tls.Socket` client refused every post-handshake message but KeyUpdate, as upstream's client does, so against a server that sends session tickets after its handshake (OpenSSL sends two) the first `recv` sent `internal_error` and returned `Unknown`. It now drops each ticket, whole or across records; it still offers no resumption, and a KeyUpdate must still end its record. **Hosts check:** nothing to change; a host that worked around the failure by retrying on a new connection can stop.

### Sockets are close-on-exec from the moment core:net creates them

The fork pinned in `ODIN_COMMIT` (`db7615526`) creates and accepts every socket close-on-exec, and on Darwin does it under a lock that `os.process_start` takes across its fork. `listen`, `accept`, `begin_connect`, `bind_udp`, the HTTP/3 UDP sockets and the TLS capsule's blocking dials no longer set the flag after the call, so the window in which a fork+exec on another thread inherited such a descriptor is gone. `set_close_on_exec` stays for a descriptor a host creates another way. **Hosts check:** nothing to change; a host that spawns processes through something other than `os.process_start` on Darwin still sees the window for sockets created while it forks.

### `response_send` refuses a head its protocol cannot carry

A head the exchange accepts (128 fields, 16 KiB of field lines) may still be more than the request's protocol sends. `response_send` now checks it at the call on every protocol and returns `.Capacity` with nothing sent, so the handler can answer otherwise: HTTP/1.1 carries `http.MAX_HEADER_SIZE` octets of head with its status line and framing fields; HTTP/2 `Server_Config.http2`'s `limits.header_fields` fields and a section of `limits.header_list_bytes` (each name and value and 32 octets a field), its `:status`, `content-length` and `date` counted; HTTP/3 `H3_RESPONSE_FIELDS` (63) fields besides `:status` and a QPACK block of `http3.RESPONSE_BLOCK_BYTES` (7000) octets. HTTP/1.1 used to return `.Invalid_Config` for such a head; HTTP/2 accepted it and its stream never moved until a deadline, and HTTP/3 accepted a head under 63 fields whose block did not fit and reset its stream later. A limit the peer advertises is still met only when the head is sent. `H3_RESPONSE_FIELDS` is now an alias of the capsule's `http3.RESPONSE_FIELDS`; the new internal `h2_response_head_check` and `h3_response_block_bound` are the two checks. **Hosts check:** a host that matched `.Invalid_Config` from `response_send` or `h1_respond` for an oversized HTTP/1.1 head matches `.Capacity`. Saba does not use `Server` (`grep -rn "response_send\|h1_respond" ~/dev/projects/saba/src` finds nothing); surf is a client: nothing to change.

### The HTTP/2 server and client refuse a send pool that cannot hold one DATA chunk

The facades queue body chunks of `frame_payload_bytes`, and the send pool refuses a chunk larger than `limits.retained_body_bytes` with `Limit_Exceeded`, which every send site treats as "retry when the queue drains": with `retained_body_bytes` below `frame_payload_bytes` (0 included) no chunk ever fit and each response or request body waited out its deadline. `h2_server_config_resolve` and `h2_client_config_resolve` now refuse such a limit set (`Server_Config.http2` / `Client_Config.http2` fail at init), through the new `h2_limits_send_pool_valid`. The engine's `http2.limits_validate` is unchanged: callers of the engine submit chunks of their own size. No shipped default is affected (server 1 MiB, client 16 MiB, a managed scope `max(64 KiB, 2 * streams * frame_payload_bytes)`). **Hosts check:** a limit set with `retained_body_bytes < frame_payload_bytes` now fails to start. Saba's `h2_make_limits` sets `frame_payload_bytes` to `H2_FRAME_BYTES` (16384) and `retained_body_bytes` to `max(H2_BODY_BUFFER (64 KiB), 2 * allowance * 16384, window)`, at least 64 KiB, so it clears the bound and uses the engine directly; nothing to change. surf has no `retained_body_bytes` reference.

### An HTTP/2 head over a limit that cannot change fails at once: `HTTP2_Error.Header_Section_Oversized`

The HTTP/2 engine returned `HTTP2_Error.Limit_Exceeded` both when its output queue was full for now and when a field section was larger than a bound that does not change for the stream: more fields than `header_fields`, a size past `header_list_bytes` or the peer's SETTINGS_MAX_HEADER_LIST_SIZE, an HPACK block past `header_block_bytes`. The facades retried every `Limit_Exceeded`, so a response head over a limit the client advertised (`response_send` checks only the server's own) was retried on every pass and the client saw nothing until a deadline. The second case is now the new member `HTTP2_Error.Header_Section_Oversized` (from `connection_open`, `connection_send_headers`, `connection_send_trailers`, `connection_promise`, `headers_validate`, `headers_preflight` and `message_headers`); `Limit_Exceeded` means only "no room now". The HTTP/2 server resets such a stream with INTERNAL_ERROR on the first try and ends the request with `.Capacity` (`request_failure`); the connection and its other streams go on. The client fails such a request head or trailers with `.Capacity` at once. **Hosts check:** a `switch` over `HTTP2_Error` without `#partial` adds a `case .Header_Section_Oversized:`, and code that retries `Limit_Exceeded` from the engine should fail the stream on the new member instead. Saba imports `shared:async/http/v2` directly (`grep -rn "Limit_Exceeded" ~/dev/projects/saba/src`): `src/core/http2.odin:916-918` `h2_limited` retries only `Limit_Exceeded`, so its send sites (`:1627`, `:2237`) now fail the stream on the new member instead of retrying, which is the fix there too; `:923-934` `h2_connection_fatal` uses comparisons, not a `case` per member, and would call the new member fatal, but it only sees `connection_feed`, `connection_flush` and `connection_lifecycle` results, which never return it (adding it beside `.Limit_Exceeded` there keeps the intent explicit); `:2137` returns its own `Limit_Exceeded` for unrepresentable trailers and is unaffected. Surf names `Limit_Exceeded` only on its own and the budget's enums (`src/types.odin`, `tests/unit/types_test.odin`, budget tests) and does not name `HTTP2_Error`: nothing to change.

### `TLS_General_Error` starts with `None`, and `.Nonblocking_Socket` is an error

`TLS_General_Error` (`tls.General_Error`) is a variant of a `#shared_nil` union, and its first member was `Nonblocking_Socket`, so that value compared equal to nil: `client_handshake` returned nil when `net.set_blocking` failed on the socket it was given, and a caller took the failed setup for success. `None` is now the first member, as in every other error enum of a shared-nil union, so the failure returns `.Nonblocking_Socket` and `err != nil`. The numeric values of the other members move up by one; nothing in the library depends on them. **Hosts check:** a `switch` over `TLS_General_Error` without `#partial` adds a `case .None:`. surf `src/types.odin` has three (`tls_general_failure`, and the two cause switches near lines 752 and 786), each lists every member; Saba names neither `TLS_General_Error` nor `Nonblocking_Socket`.

### Eleven error members nothing could produce are gone

Removed because no code returned them, or returned them behind a condition that cannot be true:

- Never returned: `HTTP_Error.Dial_Failed`, `.TLS_Failed`, `.Redirect_Limit`, `.Invalid_Redirect`, `.Unsafe_Redirect`, `.Address_Rejected`, `.Unsupported_Content_Encoding`, and `TLS_General_Error.Unsupported_Client_Certificate_Requested` (its `error_from_tls` row went with it).
- `General_Error.Partial_Datagram`: a datagram socket sends a datagram whole or fails, so `n != len(src)` after a UDP send is now an assertion (`ensure`), not an error. QUIC's `Error.Partial`, which only `udp.odin` produced from it, is gone too.
- `TLS_General_Error.Entropy_Unavailable` (and the engine's `Server_Ticket_Error.Entropy`): the `tls` package now carries `#assert(crypto.HAS_RAND_BYTES)` and does not build without a random source, so every runtime check of it is gone. The fork's `ecdh.private_key_generate` and `mlkem.decapsulation_key_generate` fail only without one, so a failed key share is an assertion. A ClientHello whose groups cannot all be generated (none, or one twice) still fails with `Failed_Key_Share_Generation`, which the old `Entropy_Unavailable` mapped to as well.
- `Certificate_Error.Signing_Failed`: `rsa.sign_pss` and `ecdsa.sign_raw` fail only for an uninitialised key, a wrong buffer or digest size, or no random source, all controlled by the library (a loaded key is self-tested by the fork). A failed signature is now an assertion, and `credential.odin` carries `#assert(crypto.HAS_RAND_BYTES)`.

**Hosts check:** surf `src/types.odin:88`, `:606-607`, `:762` and `:797` name `Entropy_Unavailable` and must drop it; surf `src/types.odin:527-548` (`http_error_kind`) has a `case` for `.Dial_Failed`, `.TLS_Failed`, `.Redirect_Limit`, `.Invalid_Redirect`, `.Unsafe_Redirect`, `.Unsupported_Content_Encoding` and `.Address_Rejected` of `HTTP_Error` and must drop them; surf `src/types.odin:586` (`.Unsupported_Client_Certificate_Requested`), `:760`, `:795` and `:821` (`.Signing_Failed`) and the matching `tests/unit/types_test.odin:88`, `:168`, `:195`, `:225` name the TLS and certificate members and must drop them. Surf's own `Error_Kind` and `WebSocket_Error_Kind` members of the same names are its own and stay. Saba `src/upstream/response.odin:242` compares `error.http.kind == .Address_Rejected`: check which type `error.http` is (surf's own kind stays valid). Nothing in surf or Saba names `Partial_Datagram` or QUIC's `.Partial`.

### `client_exchange_begin` takes a `Client_Exchange_Config`; the deadline is its field

`client_exchange_begin(c, x, request, content_length = -1, config = {})`: the last parameter was `deadline: Deadline`; it is now `config: Client_Exchange_Config`, whose `deadline` field means exactly what the parameter meant (zero: `head_timeout` bounds the head; `CLIENT_NO_DEADLINE` bounds nothing). The struct is where later per-request settings go (Expect: 100-continue, 1xx visibility, priority: docs/roadmap.md D2-25, D2-24, D2-82) without changing the signature again. `h2_exchange_begin` and `h3_exchange_begin` are unchanged. **Hosts check**: surf passes its deadline positionally in src/request.odin:220-226: change `slot.deadline,` to `{deadline = slot.deadline},`. Calls with three or four arguments compile unchanged. Saba does not call `client_exchange_begin`: nothing to change.

### Unified server teardown fixes

After the TCP listener fails on a server without HTTP/3, the server drains, and `server_stopping` now says so: a connection still in its TLS handshake or its protocol choice finishes as on a `server_shutdown` instead of starting to serve, and an HTTP/1.1 websocket is closed with 1001, so the server ends once those connections close.

An HTTP/1.1 handler that returns `.Done` after `response_send` but before its response completed abandons the request, as the `Handler` contract says: the connection no longer reads the exchange the handler may have freed, cuts the response short and closes, and `request_failure` is `.Host_Cancelled`. HTTP/2 and HTTP/3 already reset the stream. A standalone `H1_Server` host does the same with the new `h1_respond_abandon(c)`, called from the handler before it returns `.Done`.

When a connection is cancelled (a shutdown deadline, `server_cancel`), an HTTP/2 handler's closing call is final, as on HTTP/1.1 and HTTP/3: what it returns is ignored and the request is freed with the connection. `h2_server_cancel` used to return `.Yield` until every handler returned `.Done`, so a handler that returned `.Waiting` on that call kept the worker spinning and the server never finished. A standalone `H2_Server` host whose handler returned `.Waiting` on its closing call during cancel now has the request freed after that call.

A websocket session whose `on_close` destroys it (`ws_session_destroy` allows that) now ends cleanly over HTTP/1.1 too: the handler's closing call sees `request_reset` false after a clean close. The server used to read the end from the destroyed session and reported a reset with `.Handle_Closed`. HTTP/2 and HTTP/3 were not affected. The new internal `ws_end_error(close)` is `ws_session_end_error` over a `WS_Close`.

A websocket refusal that `ws_accept` could not send (it returns that error, not `.Policy_Refused`) is no longer the server's answer: the handler's `.Done` abandons the request at once, as for any unanswered request, instead of holding it until a deadline or the peer ended it.

**Hosts check:** nothing to change for Saba (it does not use `Server`) or surf (its test site uses `Server` with plain handlers and no websocket `on_close`, `ws_accept` or `h2_server_cancel`: `grep -rn "on_close\|ws_accept\|h2_server_cancel" tests/support/site` finds nothing).

### A deadline wakes the reactor only when a poller sleeps past it

Arming a wait or a sleep with a deadline interrupted the reactor's kernel wait every time, so the next poll returned at once with nothing to do. A blocking poll now publishes the time it will wake by (`Reactor.poll_until`), and a new deadline interrupts it only when it is earlier; with one worker no poller sleeps while a task runs, so none is issued. `Reactor.interrupts` counts the interrupts issued. **Hosts check:** nothing to change.

### Only `SERVER_HANDSHAKES_OFF` and `SERVER_ENCODERS_OFF` turn the server's caps off

`Server_Config.max_handshakes` and `max_encoders` took any negative value as "off". Now `SERVER_HANDSHAKES_OFF` and `SERVER_ENCODERS_OFF` (both -1) turn them off and any other negative value makes `server_begin` return `.Invalid_Config`, as docs/configs.md R6 asks (`WS_PING_OFF`, `CLIENT_BODY_IDLE_OFF`). **Hosts check:** nothing to change: Saba and surf do not set either field (a host that passed -1 keeps its behaviour).

### `Dial_Config.policy_user` is `address_policy_user`

A callback's user value is named after the callback (`get_certificate_user`, `get_client_certificate_user`), docs/configs.md R2. **Hosts check:** rename the field: surf `src/websocket.odin:786`, `src/origin.odin:175`, `tests/unit/origin_test.odin:173`; Saba `tests/e2e/http2_websocket/client/client.odin:335`, `tests/e2e/http3/websocket_client/client.odin:71`.

### Four defaults are named `*_DEFAULT_*`

`DIAL_DNS_ROUNDS`, `DIAL_DNS_ATTEMPT_TIMEOUT`, `BODY_DECODER_BROTLI_WINDOW` and `BODY_DECODER_BROTLI_TABLE_BYTES` are `DIAL_DEFAULT_DNS_ROUNDS`, `DIAL_DEFAULT_DNS_ATTEMPT_TIMEOUT`, `BODY_DECODER_DEFAULT_BROTLI_WINDOW` and `BODY_DECODER_DEFAULT_BROTLI_TABLE_BYTES`, as docs/configs.md R6 names every default a field documents. Values unchanged. **Hosts check:** nothing to change (Saba and surf use none of them).

### `Exchange_Config.max_body_bytes` is `max_response_body_bytes`

`Exchange_Config`, which `response_exchange_init` and `exchange_init` take, bounds the response body an `Exchange_Body` produces; docs/configs.md R2 names that bound `max_response_body_bytes` (as `H1_Exchange_Config` does). Every field of the config now has its "Zero is X." comment (R3), and the two literal defaults are `EXCHANGE_DEFAULT_CHUNK_CAPACITY` (4) and `EXCHANGE_DEFAULT_MAX_RETAINED_BYTES` (64 KiB), as R6 asks. Values and behaviour are unchanged; `max_header_bytes` and `max_headers` keep their names. **Hosts check:** rename the field wherever it is set: Saba and surf, grep `max_body_bytes` next to `exchange_init` or `response_exchange_init`.

### The session-ticket key is the host's to rotate

Nothing in the library calls `server_ticket_keys_rotate`, so a `Server_Ticket_Keys` keeps the key `server_ticket_keys_init` made for the life of the process. The doc comments now say so. **Hosts check:** a host that creates ticket keys calls `server_ticket_keys_rotate` on a timer (daily, or once per `max_lifetime`). Saba forwards a `Server_Ticket_Config` (`src/core/connection.odin`, `src/core/http3.odin`) but creates no keys: its embedder rotates them. surf: nothing.

### A URL whose scheme does not match the Client's transport is refused

`client_exchange_begin` compared nothing between the URL's scheme and the client's transport, so an `https://` request on a `Client` without `Client_Config.dial.tls` went out in clear text. It now fails with `.Invalid_Config` and `client_exchange_failure` names `.Insecure_URL`; an `http://` request on a `Client` with TLS fails the same way with `.Invalid_URL`. The URL's host and port are still sent as written and need not equal the dial target. **Hosts check:** surf keys each `Client` by the URL's `secure` and sets `dial.tls` exactly when `o.secure` (`src/origin.odin:178`), so nothing changes; Saba builds no `Client` of its own (it goes through surf).

A `Client` with `.HTTP3` in `protocols` and no `dial.tls` is refused by `client_begin` with `.Invalid_Config`: HTTP/3 carries only `https://` URLs, which such a client refuses, so it could send nothing. The `.Unsupported_Operation` that `client_exchange_begin` named for an `http://` URL on an HTTP/3-only client is gone with it: that client has `dial.tls`, so the URL is `.Invalid_URL`. **Hosts check:** surf adds `.HTTP3` only for a secure origin, after it sets `dial.tls` (`src/origin.odin:178-193`), so nothing changes.

### A refused TLS read reports the Stream's error

When the TLS engine refused a read submit (its transport closed, cancelled or timed out), the Stream returned core:net's raw error; every other TLS submit already returned the Stream's own mapping. It now maps as they do: `.EOF` for `Peer_Closed`, `.Handle_Closed` for `Closed`, `.Host_Cancelled` for `Cancelled`, `.Deadline_Exceeded` for a timeout, and the bridge's kept runtime cause for a flattened `Unknown`. **Hosts check:** nothing to change. A host that compared a `stream_wait` error with `net.Connection_Error.Closed` after a TLS transport closed now sees `.Handle_Closed`; Saba's own `tls_translate` (`src/core/connection.odin:1173`) already maps core:net errors to the same values, and surf only unpacks errors by type (`src/types.odin:859`, `:912`), comparing none with `Closed`.

### HTTP/3 trailers and tunnel heads that cannot be copied fail the request

An HTTP/3 response whose trailers could not be copied (the allocation failed) succeeded without them, and an HTTP/3 tunnel whose response head could not be copied reported a status with no headers. The exchange now fails with `mem.Allocator_Error.Out_Of_Memory` and the tunnel closes with it. `h3_tunnel_head` returns a `bool` (false when the copy failed, nothing recorded); it is an internal-tier name. **Hosts check:** nothing to change (Saba and surf do not call `h3_tunnel_head`; a request that failed on memory pressure now says so instead of losing trailers).

### A failed `h2_tunnel_open` leaves the exchange not begun

An `h2_tunnel_open` that failed after its stream opened (the tunnel state could not be allocated) returned `Out_Of_Memory` but left the caller's `H2_Exchange` begun and registered on the client, a dangling pointer once the caller freed it. It now releases the exchange as `h2_exchange_destroy` does and keeps the reason, so `h2_exchange_failure(x)` still reports it and the exchange may begin again, as after any other failed begin. **Hosts check:** nothing to change (`ws_connect_h2` returns the error after destroying its session, and Saba and surf do not call `h2_tunnel_open`).

### A caller that holds an HTTP/1.1-over-TLS response head no longer spins

A `Client_Exchange` over HTTP/1.1 and TLS that had its response head and was not read yet asked to run again on every resume while decrypted bytes waited unread, so the task used a CPU core. It now waits for readable only until the head arrived, and after that only once a read found nothing; a deadline still fires. **Hosts check:** nothing to change.

### A response with Content-Length and Transfer-Encoding closes its connection

An HTTP/1.1 response carrying both fields was read as chunked, as before, and its connection went back to the pool; RFC 9112 section 6.3 says such a message may be a smuggling or splitting attempt. The body is still read as chunked, but the connection now closes after it (`v1.Response_Head.length_overridden`, honoured by `response_reuse_allowed`), so the next request goes on a new one. **Hosts check:** nothing to change.

### `Protocol` members are `HTTP1`, `HTTP2` and `HTTP3`

`Protocol.H2` is `.HTTP2` and `Protocol.H3` is `.HTTP3`, so the members read as the `Server_Config.http1`, `http2` and `http3` fields they select; `.HTTP1` is unchanged. The old names are gone (no alias). `Client_Exchange_State` and `Client_Connection_State` keep their own `.H2` and `.H3` members. **Hosts check:** Saba uses no member. surf uses `.H2` and `.H3` as `Protocol` members at `src/origin.odin:157` (`protocols = {.HTTP1, .H2}`) and `:190` (`config.protocols += {.H3}`), and in its tests (`tests/unit/origin_test.odin`, `tests/integration/alpn/alpn_test.odin`, `tests/integration/protocols/http3_test.odin`, `tests/integration/loopback/tls_test.odin`, `tests/support/loopback/tls.odin`, `tests/support/site/site.odin`; `tests/support/http2/peer.odin` may use its own enum): rename each use of the async member before bumping the pin.

### `request_peer` and `stream_peer` are `request_peer_identity` and `stream_peer_identity`

The two procedures return the TLS `Peer_Identity` (the client certificate), not the peer's address, which docs/roadmap.md D2-41 adds as `request_peer_address`. The long names say which, as `H3_Request.peer_identity` already did. Signatures and behaviour are unchanged; the old names are gone (no alias). **Hosts check:** nothing to change (Saba and surf call neither).

### `stream_shutdown_write` is `stream_close_write`

The half-close of a TCP Stream takes the name docs/roadmap.md D2-23 decided, as Go's `CloseWrite`. It still half-closes TCP only; a TLS Stream returns `.Wrong_Phase` until D2-23's close_notify lands. **Hosts check:** nothing to change (Saba and surf do not call it).

### The TLS client asks its server to rekey

A TLS 1.3 client connection (`Stream` and `Client` over TLS, `tls.Async_Conn`, the blocking `tls.Conn`) only rekeyed its own direction. Against a server that never rekeys on its own it failed with `Key_Usage_Limit` once the server's key passed the abort bound (about 23.7 million records). It now sends a KeyUpdate with update_requested once the server's key reaches the rekey bound, once per key, as the TLS server and the Socket already did. **Hosts check:** nothing to change.

### DNS answers with many records resolve, and stray datagrams no longer end a lookup

An answer with more than 64 records (answer, authority and additional) no longer fails the family with `.Limit`: its structure is checked in full and the first addresses are kept, so a name with a large round-robin pool, or any answer read over TCP, resolves. An answer that advanced the CNAME chain and was then rejected (`.Malformed`, `.Alias_Cycle`, `.Limit`) leaves the chain where it was, so the next server and the other family are no longer asked about the alias it named. `DNS_Config.max_messages` counts only answers to the query's questions (a truncated answer counts, over UDP and TCP): datagrams from another address or for another question cost their receive and nothing else, and the attempt deadline bounds them.

**Hosts check**: nothing to change. Neither Saba nor surf references `max_messages`, `DNS_Config` or `begin_dns` (grep over their `src` found none); a host that sets `max_messages` now has it count only answers.

### Brotli levels 10 and 11 bound their memory, and allocation failures no longer leak

The optimal parser of levels 10 and 11 cached every match it found, with no bound: an input made to have many matches per position took it far past what text needs (175.8 MiB for 1 MiB of such input against 118.8 MiB for text, and in principle toward a gigabyte). A position now keeps its 32 longest matches and a block at most 4 per byte, and the block splitter keeps its signals for 65536 symbols at a time instead of 13 octets per literal of the whole meta-block. Measured for 1 MiB of input, scratch and output together: level 4 (`coding_encode_smaller`'s quick level) 6.4 MiB, level 11 (its best) 119 MiB, of which 64.5 MiB are the parser's fixed tables; a 16 MiB `brotli_compress` at level 11 holds about 271 MiB. The figure documented before was far below both. Outputs at levels 10 and 11 may differ by a few octets (+0.04 % at most on this repository's text); levels 5 to 9 can differ only in a meta-block of more than 65536 commands or distances, which none of that text had, and levels 0 to 4 are unchanged. An allocator that refuses a request during a level 10 or 11 encode no longer leaves the parser's tables or the literal split allocated.

**Hosts check**: Saba's `core.encode_smaller` (src/core/content_coding.odin:33) runs level 11 through `brotli_compress` on up to 1 MiB with heap scratch when it prepares assets: each call holds up to 119 MiB while it runs (about as much as before for text, less for match-heavy input), so a host that prepares assets on several workers at once sizes for that; nothing to change otherwise. Saba's README (README.md:108, "a few MiB" per encoder) describes the per-request path, which uses the quick level and the stream encoder. surf calls neither `coding_encode_smaller` nor `brotli_compress`.

### The offload pool, signals and coding_encode_smaller return Error

`Offload_Error` is gone: `offload_init`, `offload_init_scoped`, `offload_submit`, `offload_submit_scoped`, `offload_submit_deferred`, `offload_poll`, `offload_cancel`, `offload_release`, `offload_join` and `offload_destroy` return the root `Error`, mapped as docs/errors.md section 1 says: `Full`, `Abandoned_Limit`, `Identity_Exhausted`, `Resource_Limit` and `Resources_Closed` are `.Capacity`; `Expired` is `.Deadline_Exceeded` (`is_timeout` is true); `Invalid_Handle` and `Not_Initialized` are `.Not_Initialized`; `Busy` is `.Wrong_Phase`; `Stopped` is `.Handle_Closed`; `Wrong_Context` is `.Would_Deadlock`; `Allocation_Failed` is the allocator's `mem.Allocator_Error`; `Thread_Failed` is `General_Error.Thread_Creation_Failed`; `Invalid_Config` and `Invalid_Resources` are `General_Error.Invalid_Config`; `None` is `nil`. `signal_create` and `signal_retain` return `(Signal, Error)` in place of `(Signal, bool)`: `General_Error.Invalid_Config` for a nil argument, the allocator's error, `.Not_Initialized` for a zero signal. `coding_encode_smaller` returns `(encoded, error)`: nil bytes with a nil error means "send it unencoded", nil bytes with an error says why (`.Capacity` for a full `Coding_Limit`).

**Hosts check**: Saba (production): replace `async.Offload_Error` with `async.Error` (src/core/http3.odin `http3_coding_submit` at 1427, src/offload/response.odin `admission_response` at 72 and `start` at 88), `== .None`/`!= .None` on offload results with `== nil`/`!= nil` (src/core/http3.odin:1226, 1455, 1462, 1500, 1509; src/application/application.odin:83, 93; src/offload/response.odin:111, 118, 127, 133), `error == .Expired` with `async.is_timeout(error)` (src/core/http3.odin:1501, src/offload/response.odin:73), its own `.Allocation_Failed`/`.Invalid_Config` returns with `mem.Allocator_Error.Out_Of_Memory`/`async.General_Error.Invalid_Config` (src/core/http3.odin:1430, 1436; src/offload/response.odin:91, 97); `signal_create`/`signal_retain` results from `ok` to `err == nil` (src/core/server.odin:2452, src/core/http3.odin:1433, src/offload/response.odin:93, src/upstream/response.odin:96, 275, 329); `coding_encode_smaller` takes two results (src/core/content_coding.odin:83). Saba tests: tests/unit/offload/poll_test.odin (`async.Offload_Error.None` becomes `nil`), tests/unit/offload/api_test.odin:23-24 (`admission_response(.Expired)` becomes `admission_response(.Deadline_Exceeded)`, `(.Full)` becomes `(.Capacity)`), and the fixtures, integration tests and benchmark that call `offload_init`/`offload_join`/`offload_destroy` or `signal_create`/`signal_retain` (about 30 sites). surf: src/client.odin:254 and :269 (`signal_retain`, `signal_create`: test the Error), tests/unit/websocket_test.odin:1832 (one `signal_create`). Neither host calls a `*_detail` accessor.

### HTTP/3 client pool (`shared:async/http/v3`)

The pool's lanes are now kept for the exchanges that use them, matched by what they present and touched only by an admission that may change them:

- An exchange begun with `pool_exchange_begin` and no `holder` now holds its lane until `pool_exchange_end`, as one with a holder did. Before, such a lane could be freed and given to another origin while the exchange still pointed to it, and `pool_maintain` overwrote its deadline and cancel callback. A direct user that never ends an exchange now keeps its lane: end every exchange, and do not move a `Pool_Exchange` in memory between begin and end.
- Lanes are matched to client certificates by each certificate's leaf fingerprint and generation, not by its address: a certificate destroyed and another loaded at the same address no longer reuses a lane authenticated with the first.
- A `reuse_only` admission (`pool_exchange_begin`, `pool_connect_begin`) drains, closes and recycles no lane; it takes a live lane or returns `.Capacity`.
- Only safe methods (GET, HEAD, OPTIONS, TRACE) go out in 0-RTT with `Client_Request.early_data`, as RFC 8470 section 4.1 requires; another request waits for the handshake.
- Ending an exchange sent in 0-RTT before the handshake completed cancels its request, so the next exchange on the lane gets its own response.
- A lane that failed its handshake closes its socket at the next `pool_maintain`.
- The blocking `pool_connect_open` stores and resumes sessions through `Client_Request.session_cache` (the pool's own cache without one), as the other entry points do.

**Hosts check:** Saba and surf do not call the pool; through the root `Client`, a `reuse_only` miss no longer drains other HTTP/3 lanes and client certificates replaced in memory open a new lane. Nothing to change.

### The HTTP/3 client discards its Initial keys when it sends its first Handshake packet

RFC 9001 section 4.9.1 requires a client to discard its Initial keys when it first sends a Handshake packet. The HTTP/3 client of `shared:async/http/v3` (and so the root `Client` over HTTP/3) sent a Handshake packet early, as a probe while the server's flight was incomplete, but kept its Initial keys and went on sending Initial packets (an Initial ACK, retransmitted ClientHello flights) until its Finished flight was out. Initial keys are derivable by anyone who saw the first datagram. The client now discards them, and stops sending and reading Initial packets, as soon as its first Handshake packet goes out. **Hosts check**: nothing to change.

### 0-RTT compatibility follows RFC 9000 §7.4.1 and RFC 9114 §7.2.4.2

When a server accepted 0-RTT, the HTTP/3 client compared its new transport parameters and SETTINGS with the remembered ones and also demanded an equal `max_idle_timeout`, an equal `disable_active_migration` and a `max_udp_payload_size` no smaller than before, none of which RFC 9000 section 7.4.1 lists. A server that only changed its idle timeout failed every resumed connection. The client now checks only the remembered flow-control, stream and connection-ID limits (RFC 9000 section 7.4.1) and the SETTINGS (RFC 9114 section 7.2.4.2, RFC 9204 section 3.2.3). A real reduction no longer drops the connection silently: a lowered transport limit closes it with PROTOCOL_VIOLATION (0x0a), a lowered SETTINGS value with H3_SETTINGS_ERROR (0x109); the exchange still fails with `.Protocol`. The server uses the same comparison to decide whether to accept 0-RTT, so it now accepts 0-RTT across a change of those three values too. **Hosts check**: Saba's HTTP/3 server may now accept 0-RTT after a restart that changed only its idle timeout; nothing to change. surf: nothing to change (the root client sends no 0-RTT).

### `ws_accept` requires `on_message`

A `WS_Session_Config` without `events.on_message` selects pull mode: the session holds each message until `ws_session_message_next` takes it and reads nothing more meanwhile. Under the unified server nobody can take it, because the handler is not called while the session runs, so the session took one message and then stalled for good, holding its connection (HTTP/1.1) or its stream and connection slot (HTTP/2, HTTP/3). `ws_accept` now returns `.Invalid_Config` for such a config on every protocol, before it touches the request. The standalone `ws_accept_h1`, `ws_accept_h2` and `ws_accept_h3` still allow pull mode for a host that steps the session itself. **Hosts check:** nothing to change for Saba (it does not use `Server`) or surf (it does not call `ws_accept`); a host that passed no `on_message` sets one.

### TLS handshake conformance fixes

The TLS 1.3 client refuses a resumed (PSK) flight that carries a CertificateRequest or a Certificate (RFC 8446 sections 4.3.2 and 4.4.2), keeps the resumption its ClientHello offered instead of asking a resuming server for a certificate when the clock moved, and accepts a resumed handshake whose ALPN differs from the ticket's unless early data was accepted (section 4.2.10). The TCP TLS server answers a failed PSK binder with decrypt_error instead of internal_error. The TLS 1.2 fallback refuses a ServerHello that echoes the client's compatibility session id, and ignores a warning user_canceled. The Socket reports an unreadable ServerHello as `Decode_Error` instead of nil. **Hosts check:** nothing to change.

### TLS 1.3 refuses RSA keys under 2048 bits

A TLS 1.3 server (TCP or QUIC) whose leaf certificate has an RSA key under 2048 bits, and a client certificate with one, now fail the handshake with `Invalid_Public_Key`, as TLS 1.2 already did (RFC 9325 section 4.5). **Hosts check:** nothing for Saba and surf unless they talk to a peer with such a key; that peer needs a new key.

### RETIRE_CONNECTION_ID in a 0-RTT packet closes the connection

A server accepted RETIRE_CONNECTION_ID in 0-RTT packets and deferred it until the handshake was confirmed. RFC 9000 section 17.2.3 says that frame cannot appear in 0-RTT and allows a server to treat it as a connection error, as ACK, CRYPTO, HANDSHAKE_DONE, NEW_TOKEN and PATH_RESPONSE already were: the connection now closes with PROTOCOL_VIOLATION. **Hosts check:** nothing to change; no conforming client sends the frame in 0-RTT.

### A key update waits for handshake confirmation

`quic.update_keys` started a key update on a connection adopted with `quic.adopt_established` before its HANDSHAKE_DONE arrived, which RFC 9001 section 6.1 forbids. It now returns `.Not_Ready` until the handshake is confirmed (a server's when complete, a client's when HANDSHAKE_DONE arrived); the automatic update at the AEAD confidentiality limit waits the same way. **Hosts check:** nothing to change; Saba and surf do not call `quic.update_keys`.

### An HTTP/3 request body over `max_request_body` is answered 413

A request whose body went over `Live_Config.max_request_body` (`H3_Server_Config.max_request_body_bytes` at the root) had its stream reset with H3_MESSAGE_ERROR, and a declared `content-length` over the limit was not looked at before the body arrived, while HTTP/1.1 and HTTP/2 answer 413. The HTTP/3 server now answers 413 without calling the handler, as soon as the head declares a length over the limit or the DATA received crosses it; the client sees a response and the connection stays usable. **Hosts check:** Saba's HTTP/3 server sets `max_request_body` and now answers 413 to an oversized body instead of resetting the stream; the handler is still not called; nothing to change.

### A backward wall-clock step no longer refuses Retry tokens and stateless resets

`QUIC_Retry_Tokens` (`retry_token_issue`, `retry_token_open`, `retry_token_refuse`, `retry_tokens_rotate`) and `QUIC_Reset_Secrets` (`reset_secrets_rotate`, `reset_cid_random`, `reset_cid_acquire`, `reset_packet`) returned `.Clock` for any `now` below the last one they saw. After an NTP step back the server dropped every Initial (Retry on) or failed every new HTTP/3 connection (stateless reset on) until the wall clock caught up. A `now` below one already seen now counts as that one, as `reset_cid_release` already did, and a stepped-back clock no longer refills a per-address reset bucket. A Retry token from the future of the store's clock still reads `.Clock`. **Hosts check:** nothing to change; a host that treated `.Clock` as a signal to rebuild the store no longer receives it for a backward step.

### A full handshake cap gives up a silent TCP handshake

At a full `Server_Config.max_handshakes` a new TCP connection was closed at accept and a new HTTP/3 Initial refused, while a connection that sent nothing held its slot until `handshake_timeout` (10 s by default). About 13 silent connections a second from one host kept every TLS and HTTP/3 client out. Now a newcomer at the full cap takes the slot of the TCP handshake that has waited longest on its client, once it has waited `SERVER_HANDSHAKE_EVICT_QUIET` (1 s) from its first wait with no complete TLS record read and is still waiting, and that connection is closed. A client whose ClientHello arrived is never chosen, nor an HTTP/3 handshake, nor a connection that has not run yet or was woken and waits behind busy workers: that delay is the server's. The cap, its default (`SERVER_DEFAULT_HANDSHAKES`, 128), `max_connections_per_address` (off by default) and the `memory_limit` refusal, which still comes first, are unchanged. **Hosts check:** nothing to change; a host behind no proxy still sets `max_connections_per_address` to bound one address.

### The root API has a stable tier

`api/stable-names.txt` lists the 252 root names v1.0.0 will promise, and `api/async.txt` marks every line `stable` or `internal`. No name, signature or behaviour changes, with one addition: `TLS_Server_Early_Data_Config` is a new root name for `tls.Server_Early_Data_Config`, the type `Server_Ticket_Config.early_data` points to. After v1.0.0 an internal name may change in a minor release.

**Hosts check:** nothing to change now. Internal names in use today: surf `address_public_only`, `budget_allocator`, `Budget_Allocator_Error`, `budget_allocator_scope`, `Budget_Binding`, `budget_binding_create`, `budget_binding_release`, `budget_covers`, `Budget_Error`, `Budget_Lease`, `budget_release`, `budget_release_scope`, `budget_reserve`, `budget_retain_allocator`, `budget_retain_scope`, `budget_same_root`, `CLIENT_BODY_IDLE_OFF`, `CLIENT_DEFAULT_CONNECTIONS`, `H1_DRAIN_OFF`, `HTTP_Alt_Svc`, `http_alt_svc_parse`, `HTTP_DEFAULT_MAX_BODY_SIZE`, `http_header_name_valid`, `http_header_value_valid`, `HTTP_MAX_BODY_SIZE`, `HTTP_MAX_HEADER_SIZE`, `HTTP_MAX_REDIRECTS`, `http_request_body_allowed`, `is_current_task`, `Owned_Chunk_Error`, `owned_copy_bounded`, `owned_destroy`, `Owned_Error`, `owned_take_dynamic`, `owned_valid`, `sleep_until_earlier`, `worker_thread_active`, `WS_DEFAULT_MESSAGE_BYTES`, `WS_DEFAULT_OUTPUT_BYTES`; Saba `accept`, `adopt`, `adopt_udp`, `Body_Encoder`, `Body_Encoder_Config`, `body_encoder_destroy`, `body_encoder_failure`, `body_encoder_finish`, `body_encoder_finished`, `body_encoder_init`, `body_encoder_pending`, `body_encoder_pull`, `body_encoder_write`, `bound_endpoint`, `budget_allocator`, `budget_allocator_scope`, `Budget_Binding`, `budget_binding_create`, `budget_binding_release`, `budget_covers`, `Budget_Error`, `budget_is_managed_allocator`, `Budget_Lease`, `budget_managed`, `budget_release`, `budget_release_scope`, `budget_reserve`, `budget_retain_scope`, `budget_same_scope`, `budget_snapshot`, `cancelled`, `close`, `CODING_BROTLI_BEST`, `CODING_BROTLI_QUICK`, `CODING_DEFAULT_MAX_ENCODERS`, `CODING_GZIP_BEST`, `CODING_GZIP_QUICK`, `connection_abort`, `connection_budget_error`, `connection_drive`, `connection_executor`, `Connection_Executor`, `connection_fault`, `connection_init_executor`, `connection_init_transport`, `connection_quiescent`, `connection_set_request_budget`, `connection_stream`, `Connection_Transport`, `connection_wall_budget`, `Datagram_Socket`, `error_from_runtime`, `Exchange_Backing`, `exchange_body`, `exchange_complete`, `exchange_head`, `exchange_init`, `exchange_release_body`, `exchange_submit_backing`, `H1_DEFAULT_HEAD_BYTES`, `Hpack_Field`, `http_header_name_valid`, `HTTP_MAX_BODY_SIZE`, `http_status_text`, `listen`, `owned_allocate`, `owned_copy_bounded`, `owned_destroy`, `QUIC_Reset_Secrets`, `QUIC_Retry_Tokens`, `read`, `register`, `reserve`, `retire_group_unstarted`, `sleep_until`, `sleep_until_earlier`, `Socket`, `unregister`, `wait_datagram`, `wait_stream`, `wake`, `write`.

### `http3.client_connect_step` delivers a tunnel's end that came with the server's clean close

When one `client_connect_step` took in both a tunnel's FIN and the server's clean close (H3_NO_ERROR) on a lane that had answered a request, it returned `.Peer_Closed` at once, and the End the tunnel had received was never read: a pool draining its tunnels saw an error for a tunnel that had completed. The step now reports nothing until `connect_read` has returned the tunnel's data and its End, as it already did when the close came on a lane without a response, and as `client_connect_poll` (the root's `H3_Client_Tunnel`) does. **Hosts check:** nothing; a host that drives `http3.Client_Connect` with `client_connect_step` or `client_connect_finish` reads the tunnel's `.End` where the step returned `.Peer_Closed`.

### `request_failure` over HTTP/3 says why the request ended

Over HTTP/3 `request_failure` (and every `h3_*` request call that returns the closed error) answered `.Peer_Reset` for every reset: a request timeout, a response-rate reset, a handler that cancelled its exchange, a server cancel, a shutdown deadline and a failed connection all read as the client's reset. It now gives the value HTTP/1.1 and HTTP/2 give for the same event: `.Peer_Reset` for the peer's reset, `.Deadline_Exceeded` for a deadline of the server (request timeout, phase budget, response rate, handshake, idle expiry), `.Host_Cancelled` for a handler that cancelled or failed its response and for the server's stop (the listener's `error` when it failed), `Protocol_Failed` for invalid data from the peer, `.Out_Of_Memory` when this side could not allocate, `.EOF` when the peer closed the connection cleanly under the request (`http3.Release_Reason.Peer_Closed`), `.Host_Cancelled` for a request refused while the connection drains (`.Rejected`), and `net.UDP_Recv_Error.Connection_Refused` (row 20) when the connection failed under it (`.Connection`: the peer's close with an error, a stateless reset, a transport error). The capsule's `Server_Request` carries the reason in the new `release_reason` (`http3.Release_Reason`), set before `on_request_release`; `h3_release_error` maps it to the root `Error`. A handler that cancels or fails its own exchange over HTTP/2 now reads `.Host_Cancelled` (it read `.Handle_Closed`), as on HTTP/1.1 and as `request_failure` documents. A request an HTTP/2 shutdown resets at its deadline reads `.Host_Cancelled` too (it read `.Handle_Closed`). **Hosts check:** a host that treated every HTTP/3 `.Peer_Reset` as a client reset now also sees `.Deadline_Exceeded`, `.Host_Cancelled`, `Protocol_Failed`, `.Out_Of_Memory`, `.EOF` or `net.UDP_Recv_Error.Connection_Refused`; one that read `.Handle_Closed` for a cancelled HTTP/2 exchange or a request reset at the shutdown deadline reads `.Host_Cancelled`. Saba does not use `Server`; its capsule callback `http3_release` reads only `completed` and needs no change (it may read `release_reason` to log why). surf: nothing (client only).

### The TLS client never closes its key log

`tls.Config.key_log_writer` and the Socket's `unsafe_secret_logger` were closed (and the `^os.File` freed) when the connection's secrets were cleared, except after a handshake that failed before the ServerHello. A key log shared by several connections was written after it was freed. The file is now the caller's, as Go's `KeyLogWriter` is: no connection closes it, and one file may serve any number of connections. **Hosts check:** a host that sets a key log closes it after its last connection; Saba and surf set none, nothing to change.

### `tls.handshake_until` on an established Conn returns nil

`handshake_until` with a deadline already past, on a Conn whose handshake had completed, failed the connection (keys cleared, `.Failed`) and returned a timeout. It now returns nil and leaves the connection as it is, as its doc and Go's `HandshakeContext` say; a handshake that completes after its deadline still fails. **Hosts check:** nothing; Saba and surf do not call it.

### The client never sends a request again once its response began, and an HTTP/2 request with too many fields fails at once

The unified `Client` sent a request again when HTTP/2 refused it (REFUSED_STREAM, or a stream above a GOAWAY's last stream id) or HTTP/3 rejected it (H3_REQUEST_REJECTED) even after a response head, an interim 1xx head included, had arrived, so a POST could go out twice and its caller see two heads. Such a failure is no longer "not processed" (`h2_exchange_not_processed`, `H2_Failure_Detail.not_processed`, `H3_Failure_Detail.not_processed`) and the client does not send the request again; the caller sees `.Peer_Reset` or `.EOF`. `h3_exchange_sent`'s `response_started` now includes interim heads, as `h2_exchange_sent`'s does.

An HTTP/2 request whose field section exceeds `header_fields` made `h2_exchange_begin` and `h2_tunnel_open` return `.Capacity`, which the unified client read as a full connection: the request waited until `head_timeout`, or forever with `CLIENT_NO_DEADLINE`. They now return `.Invalid_Config` with `h2_exchange_failure` naming `Header_Limit`, as HTTP/1.1 and HTTP/3 do, and the unified client fails the request at once with `client_exchange_failure` naming `Header_Limit`. `.Capacity` from them now means only that no exchange is open and none can be. **Hosts check:** `grep -rn "h2_exchange_begin\|h2_tunnel_open\|h3_exchange_sent" ~/dev/projects/saba/src ~/dev/projects/surf/src` finds no call, so nothing to change; a host that calls them and read `.Capacity` as "fields too large" matches `.Invalid_Config` with `Header_Limit` instead, and one that relied on a retry after a response head must not.

### HTTP/3 client deadlines are monotonic

A `time.Time` deadline given to `pool_exchange_begin`, `pool_connect_begin`, `pool_exchange_deadline`, `client_connect_poll`, `client_connect_step`, `client_connect_finish`, `pool_maintain`, `pool_exchange_request` or `pool_connect_open` is read against the wall clock once, when the call starts; from then on the pool counts the remaining time on the monotonic clock. A wall-clock step (NTP, a VM resume, a manual set) used to expire every HTTP/3 exchange, tunnel open and lane drain in flight at once, or extend them by the step. `Client.deadline` and `Client.drain_started` are `time.Tick`. **Hosts check**: nothing to change; a wall-clock step no longer fails HTTP/3 requests in flight.

## v0.13.0

`v0.13.0` carries every section below, down to the `v0.12.0` heading, so a consumer moving its pin from `v0.12.0` to `v0.13.0` needs all of them. The sections run newest first. `v0.13.1` and `v0.13.2` are fixes with no section here: nothing for a consumer to change.

### The HTTP/3 server is `H3_Server`; the UDP socket is `quic.Listener`

`H3_Listener`, `H3_Listener_Config` and every `h3_listener_*` procedure are `H3_Server`, `H3_Server_Config` and `h3_server_*`. `Server_Config.http3` and the handler take the new names. The capsule type is `http3.Server`: it holds the handler and one `Live` per connection. The bound UDP socket, the connection-id table, Retry, version negotiation and the stateless reset are `quic.Listener` (`listener_listen`, `listener_step`). A `Live` starts with the QUIC connection (`quic.Server_Conn`) the listener demuxes. **Hosts check:** rename the facade. A host that reached into `http3.Listener` uses `http3.Server`. Nothing about a request or a response changes.

### `Server_Config.max_encoders` caps the encoders a server's handlers run

New: `Server_Config.max_encoders` (zero is `CODING_DEFAULT_MAX_ENCODERS`, 16; negative turns the cap off, as `max_handshakes` does) and `request_coding_limit(r)`, which gives a handler the server's `Coding_Limit` (nil when off). The server leaves content coding to the host, so the cap counts the encoders the handlers run through it: pass it as `coding_encode_smaller(..., limit = request_coding_limit(r))` or `Body_Encoder_Config.limit`, and send the body unencoded when the call returns nil or init `.Capacity`. **Hosts check:** a host that compresses responses passes the limit on each encode, and with `request_allocator(r)` its scratch is charged as well.

### A task callback's temp allocator is a fixed arena emptied after each callback

`context.temp_allocator` inside a task callback (resume, `on_cancel`, `on_done`) was the fork's default temp allocator: 4 MiB per worker thread on first use, growing, and never emptied by the runtime, so a handler's `fmt.tprintf` accumulated for the life of the worker. It is now a fixed arena per worker of `Config.temp_bytes` (zero is `DEFAULT_TEMP_BYTES`, 64 KiB), taken from `Config.allocator` at `init` and emptied when each callback returns; an allocation past it fails with `.Out_Of_Memory`. `ws_connect_h3` no longer takes its URL from the temp allocator. **Hosts check:** nothing a callback takes from `context.temp_allocator` may outlive the callback (keep it in the task's own allocator instead), and a callback that formats more than 64 KiB at once raises `Config.temp_bytes`.

### `Coding_Limit` caps the encoders that run at once

New: `Coding_Limit` (`max_encoders`, zero is `CODING_DEFAULT_MAX_ENCODERS`, 16) and `coding_limit_active`. `Body_Encoder_Config.limit` makes an encoder hold a place in it from `body_encoder_init` to `body_encoder_destroy`, and init returns `.Capacity` when it is full; `coding_encode_smaller(..., limit = &l)` holds a place while it encodes and returns nil when it is full. Nil, the default, caps nothing, as before. **Hosts check:** a server that compresses responses shares one `Coding_Limit` among its handlers and sends a body unencoded when the limit refuses it.

### `coding_encode_smaller` takes its scratch from the caller's allocator

`coding_encode_smaller` allocated the codec's scratch from the process heap whatever allocator it was given, up to 6.4 MiB for a quick Brotli encode, 119 MiB for a best one and 1.4 MiB for a gzip one (measured for 1 MiB of input), which no budget scope or server load gauge saw. The scratch now comes from `allocator` and is freed before the call returns, so `request_allocator(r)` charges the whole encoding to the request (HTTP/1.1 and HTTP/2) or the server's load gauge (HTTP/3), and a scope too small for it makes the call return nil (send the body unencoded). **Hosts check:** a host that passed an arena only for the result now has the scratch in that arena until it is reset; pass `runtime.heap_allocator()` to keep the old behaviour, and size budgets that encode for the scratch.

### A websocket Close read past the close timeout ends the session cleanly

A `WS_Session` that sent its Close judged `close_timeout` after reading its input, but whether or not that input held the peer's Close. A session whose task ran only after the timeout passed read the peer's Close, which had come in time, and still ended with `.Timeout` and `.Deadline_Exceeded` in `on_close` (with `clean` set). The close timeout now stops once the peer's Close was read, and such a session ends as `.Local_Close` with no error. **Hosts check:** nothing; `.Timeout` after a Close now means the peer's Close did not come.

### TCP TLS serves tickets that allow early data

A `Server_Ticket_Config` with `early_data` set, given as `Accept_TLS_Config.tickets` (`Server_Config.tls.tickets`, which HTTP/3 also takes), failed every TCP TLS handshake: `accept_tls_begin` returned `.Invalid_Config` and the server closed the socket, so clients saw a reset after their ClientHello. Only the HTTP/3 binding completes that config (it supplies the profile and the compatibility check), and the TCP binding validated it as it was. `tls.Server_Async_Conn` now takes the tickets without `early_data`: TCP handshakes succeed and resume, their tickets allow no early data, and HTTP/3 keeps 0-RTT. **Hosts check:** a host that gave TCP a copy of its tickets without `early_data` to work around this can pass the same config to both.

### `tls.Server_Async_Conn` keeps a last-resort handshake deadline and names a write timeout

Since the handshake deadline takes in queued input first, `tls.Server_Async_Conn` left a read that found nothing to the transport's own read deadline. Over a transport that does not honor it, a client that trickled its flight past `handshake_timeout` kept the handshake open. It now fails with `Handshake_Timeout` once a read made past the deadline comes back short, the socket holding nothing more; a flight already queued is still taken in. A handshake write that times out now fails with `Handshake_Timeout` as its detail, where it was the transport's send `Timeout`; through `accept_tls` that reads `.Deadline_Exceeded`. **Hosts check:** a host of `shared:async/tls` that matched `TCP_Send_Error.Timeout` in the handshake's detail matches `Handshake_Timeout`; the operation's error is still the transport's.

### A TLS `stream_write` puts its record on the socket before it returns

Over TLS, `stream_write` and `stream_write_parts` handed the plaintext to the engine, and the record was sealed and offered to the socket only at the task's next `stream_drive` or `stream_wait`. A task that wrote and then waited on something other than its Stream (a timer, a Deferred) left the record unsent. Both calls now seal the record and offer it to the socket before they return, as a TCP write does; what the socket refuses still goes out as the task drives and waits on the Stream. **Hosts check:** nothing to change; when that work made progress, the task's next `stream_wait` returns at once (one extra immediate yield) instead of waiting.

### An HTTP/3 server takes a transiently failed receive again

The HTTP/3 listener and a standalone connection (`live_step`) took a receive that failed with `.Interrupted` or `.Insufficient_Resources` (a signal, the kernel short of buffers under memory pressure) for an empty socket: the listener's turn ended short of its datagrams, and the hold on the connections' timers was dropped while their peers' datagrams still waited. Such a receive is now tried again, up to `RECEIVE_RETRIES` (4) times. **Hosts check:** nothing.

### An HTTP/3 client lane reads its socket before it judges its idle timer and deadline

An HTTP/3 client lane judged its idle timer and its request deadline before it read its socket. A lane whose thread was not run past its idle period was ended with `.Deadline` ("idle timeout") even when the server's PINGs or its response had arrived in time and waited to be read. Each turn now takes in the datagrams already queued, at most `PHASE_RECEIVE_BACKLOG` and without waiting, before it judges them, as the server's connections do; the transport's idle timer waits meanwhile (`quic.Connection.idle_hold`). A server that sends nothing still ends the lane at its idle timeout. **Hosts check:** nothing; an acknowledgement that waited through such a stall is an RTT sample as long as the stall, so the lane's idle period (three PTOs) can grow after one.

### An HTTP/2 connection reads its socket before it judges its own deadlines

An HTTP/2 server or client pass judged the connection's deadlines (`settings_timeout` for the peer's SETTINGS ACK and for a frame or header block begun, `idle_timeout`) before it read the socket. A connection whose task ran only after such a deadline passed failed even when the peer's ACK, the rest of its frame or a new request had arrived in time and was waiting to be read: the server ended a keepalive connection with a request open for the SETTINGS ACK it had not yet read. The pass now reads and feeds first, then judges the deadlines, as the WebSocket session and the HTTP/3 connection do. **Hosts check:** nothing; silence past a deadline still ends the connection.

### An HTTP/2 stream deadline found expired is checked once more after the pass's write

An HTTP/2 stream whose `body_timeout`, `response_timeout` or `response_idle_timeout` passed while the server's task was not running was reset on the first pass after it, before that pass wrote what the client's credit, already in the socket, let out. Such a deadline is now judged once more on the next pass, after the pass that found it read its input and wrote: a stream that moved meanwhile has its timer restarted, one that did not is reset. Once per deadline, so other frames on the connection cannot keep a stalled stream. A deadline the handler fixed with `h2_response_deadline` (`response_deadline`) is not checked again: nothing the stream does moves it, and it resets the stream on the first pass past it. **Hosts check:** nothing; a stream deadline can fire one pass later than before.

### The HTTP/2 stalled-write bound is counted on ticks and judged after the write

An HTTP/2 connection (server or client) whose Stream refuses its writes for `close_timeout` (`H2_Server_Config.response_timeout` on the server) is cut, as before. The stall is now counted as the minimum-rate rules count (`http.Rate_Account`, at most `http.RATE_TICK`, a second, for a check that came late), each stall on an account of its own, and it is judged after the pass tried the write: a connection whose task was not running while the peer drained its socket is not cut for a stall that ended meanwhile. Before, it was an absolute deadline from the refusal, judged before the write, so a server the host did not run past it cut a peer that had kept reading. **Hosts check:** nothing; a peer that stopped reading is cut up to one second later when the server itself was stalled.

### HTTP/2 `body_min_rate` waits for the handler's first read of a 100-continue request

`H2_Server_Config.body_min_rate` charged a request carrying `expect: 100-continue` from its first pass, though the server sends the 100 only at the handler's first read and a compliant client sends nothing before it. A handler that took longer than `body_rate_grace` (20 s) before reading, such as one that defers to a backend authorisation first, had the stream reset with CANCEL before it asked for the body. The rule now charges such a request only once the 100 was sent, as HTTP/1.1 does. **Hosts check:** nothing; `body_timeout` still bounds a request whose handler never reads.

### `h2_client_sent_code` names the code of the HTTP/2 client's own GOAWAY

New: `h2_client_sent_code(c) -> u32`, beside `h2_client_peer_code`. It returns the error code of the GOAWAY the client queued when it ended the connection for the server's violation (ENHANCE_YOUR_CALM for a flood past its unproductive budget, PROTOCOL_ERROR for a malformed frame), and zero when it queued none or a graceful NO_ERROR; when the transport failed, that GOAWAY may not have reached the server. `h2_client_failure` is unchanged: a flood still reads `.Protocol_Failed`. The capsule `http2` gains `connection_terminal_code`, the engine's record of the code it queued, which the client reads when it closes. **Hosts check:** nothing; a host that logged only `h2_client_failure` can now also log the code the client queued.

### The clients' body idle bound charges at most one tick for a client stall

`body_idle_timeout` (`Client_Config`, `H1_Exchange_Config`, `H2_Client_Config`, `H3_Pool_Config`) was a wall-clock deadline from the read that found nothing. A client task that was not running past it (an overloaded host, another task holding its worker) failed with `.Deadline_Exceeded` when it ran again, though the server had sent the body meanwhile and it waited in the socket. The bound is now counted as the servers' rate rules count (`http.RATE_TICK`): at most one second for a check that came late, the client waking once a second while it waits. An HTTP/3 exchange checks the bound on every pass over its lane, including a pass that took datagrams other than body octets: before, it checked only on a pass that found the socket empty, and a server that kept the socket busy with PINGs or junk while it sent no body was never cut. **Hosts check:** nothing; a body idle bound can fire up to one second later than before when the client itself was stalled. The exchange `deadline` is unchanged.

### HTTP/2 `response_timeout` ends when the handler answers

`H2_Server_Config.response_timeout` bounded the wait for a response head until the server queued it. A handler that answered in time could still have its stream reset (CANCEL, `.Deadline_Exceeded`) when the server's own output was slow to queue the head: the streams of a connection are served in turn behind the send pool, and on a loaded host the last of a hundred concurrent responses waited past 5 s. The timer now ends when the handler's head is ready; from then `response_idle_timeout` bounds the stream, as it does once the head is sent. **Hosts check:** nothing; a handler that never answers is still reset after `response_timeout`.

### The minimum-rate rules charge at most one tick for a server stall

The minimum-rate rules of the three servers (HTTP/1.1 `min_transfer_rate`, `body_timeout` and `write_timeout` while waiting on the client; HTTP/2 `body_min_rate` and `response_min_rate`; HTTP/3 `response_min_rate`) now share `http.Rate_Account` (new in the `http` capsule, with `http.RATE_TICK`, one second). Time counts only while the server waits on the peer, and at most one tick between two checks: when the server was not running (an overloaded host, a handler or another task holding its worker or poller), a client that kept the rate is charged one second, not the time the server lost. Before, the whole wait was charged and such a client could be cut. The time a handler runs is the server's too and is never charged: over HTTP/1.1 and HTTP/2 the accounts skip the server's own handlers, and on HTTP/3 a response's account is ticked up to the start of any request's handler on the connection and skips the handler's run, where before a pass charged it, up to a tick, to every response waiting on its client. A server waiting on a peer now wakes once a second to tick. HTTP/3's response rule moves to the same balance as HTTP/1.1 and HTTP/2: a response that keeps up for a while and then slows is cut once it falls one grace behind the rate (up to two graces after it slowed), where before it was cut once its average since it first waited fell below the rate. **Hosts check:** nothing to change; a client that stalls is cut up to one second later, and an HTTP/3 response below the rate up to one grace later.

### A websocket session reads its queued input before it judges its deadlines

A websocket session judged its timers (`idle_timeout`, `frame_timeout`, `message_timeout`, `write_timeout` and the close timeout) before it read its tunnel, so a session whose task ran only after its idle deadline had passed closed with 1001 even when the peer's octets were already waiting to be read. The session now reads what the tunnel holds first, then judges the deadlines, as the TLS handshake and HTTP/3 deadlines do. **Hosts check:** nothing; a session outlives its idle timeout only when its task ran late and found the peer's octets waiting.

### An HTTP/3 lane is not reused near its idle timeout, and a request a lost lane never delivered is sent again

The HTTP/3 pool reused a lane quiet for its negotiated idle timeout less 25 ms. A server lets an idle connection go silently, and its idle timer runs a one-way delay ahead of the client's (more on a loaded host), so a request could go out on a connection the server had already discarded: nothing answered, and it failed with `.Deadline` ("idle timeout") when the lane's own timer ran out. A lane quiet for the negotiated timeout less one PTO is now retired, and the request opens a new lane (RFC 9000 section 10.1.2). A request whose reused lane is lost anyway (its idle timer or a stateless reset) before any response octet (an interim 1xx head counts as one) and before the server acknowledged any of it is sent once more on a new lane: always if it never left, otherwise only for an idempotent method whose body can be sent again (`http3.pool_exchange_request`, which marks it `Client_Result.retried`; the root client marks the HTTP/3 failure `H3_Failure_Detail.lane_lost` and `client_h3_retry` sends it again by the same rule, once, as it does a rejected request). A request the server acknowledged or answered is never sent again. New: `quic.send_acknowledged`, `http3.Client.lost`, `http3.Client.request_acknowledged`, `http3.Client_Result.retried`, `H3_Failure_Detail.lane_lost`. **Hosts check:** a lane now lives for a little less quiet time before a new one is opened (a handshake, resumed when tickets allow); a GET, HEAD, PUT or DELETE may reach a server twice when the acknowledgement of its first copy was lost, as over HTTP/1.1.

### An HTTP/3 lane that carries only tunnels survives a stalled host

A lane with no request in flight (its tunnels, a drain) is driven with a placeholder deadline a second ahead, set before each pass. When the host held the task for more than a second inside a pass, the lane took the placeholder for a request deadline and closed with "deadline", and every tunnel on it failed with `.Deadline_Exceeded`. The deadline is now judged only while a request is in flight or the handshake runs. **Hosts check:** nothing; a tunnel's own deadline and its lane's idle timeout still end it.

### An HTTP/3 request without a deadline is bounded until its head, as over HTTP/1.1 and HTTP/2

A request the `Client` sent over HTTP/3 without a deadline (zero or `CLIENT_NO_DEADLINE`) was bounded by `CLIENT_H3_TIMEOUT` (30 s) in all, body included, so a download that kept moving failed with `.Deadline_Exceeded` mid-body at 30 s, where HTTP/1.1 and HTTP/2 lift their bound once the head arrives. The HTTP/3 bound now ends with the head too, and `body_idle_timeout` guards the body from there. A deadline the caller passes is unchanged: it bounds the whole exchange (the HTTP/3 attempt half of what remains). New: `http3.pool_exchange_deadline`. **Hosts check:** an HTTP/3 download without a deadline may now run past 30 s; a host that relied on the old cut passes a deadline.

### `http3.client_exchange` writes its result through a pointer

`http3.client_exchange(c, ...) -> Client_Result` is now `http3.client_exchange(result: ^Client_Result, c, ...)`, and `http3.client_result_write(c, result)` is new beside `client_result`. A `Client_Result` is some 210 KiB, and below `-o:speed` every call site of a procedure that returns one by value keeps its own copy in the caller's frame: after the lost-lane resend gave `pool_exchange_request` a second call site, a blocking exchange needed about 1.25 MiB of stack before any QUIC frame, more than a secondary thread has by default (512 KiB on macOS). It now needs about 210 KiB there, less than before the resend. **Hosts check:** a host that called `http3.client_exchange` directly passes the result's address; `pool_exchange_request` is unchanged.

### A handshake takes the peer's queued input before its deadline is judged (TLS accept, TLS dial, HTTP/3)

An accepted TLS Stream failed its handshake with `.Deadline_Exceeded` when `handshake_timeout` passed while its task waited to be scheduled, even if the client's Finished had arrived in time and sat in the socket. Now, when the deadline is found passed, the server first reads what the socket holds and drives the handshake with it; it fails only if the handshake still waits on the client. A client that really is slow still times out at the deadline. The same rule now holds for a TLS dial (the client drives its handshake with the server's flight already in its socket before it fails the dial at `Dial_Config.deadline`, and a completed handshake is never turned into a timeout) and for an HTTP/3 server connection (it reads the datagrams already queued, up to `PHASE_RECEIVE_BACKLOG` in a row on its socket, a count that a listener's connections share, before it judges its handshake deadline and idle timeout; for an established connection that includes the transport's own idle timer, which `quic.idle_tick` no longer judges while the new `quic.Connection.idle_hold` is set). An HTTP/3 client lane follows it too (see the entry on HTTP/3 client lanes above). Nothing changes for a host, except that a busy server, or a busy TLS client, no longer drops handshakes its peer completed in time.

### A QUIC connection whose every packet slot is in flight still sends its PTO probe

A QUIC connection tracks at most `CONNECTION_PACKETS` (64) packets in flight per packet number space. When all 64 were in flight and the peer's acknowledgements of them were lost, the probe timeout found no slot for its probe and sent nothing; the peer, which had acknowledged those packets already, sent no ACK again, and the connection stalled until its idle timeout (30 s by default), failing an HTTP/3 exchange with `.Deadline_Exceeded`. A burst of lost datagrams on a busy host was enough. The PTO now gives up the oldest packet's slot, as a lost packet does, and sends its frames again. Nothing changes for a consumer: an exchange that stalled this way now completes.

### An HTTP/3 request phase deadline waits for the octets already in the socket

With `request_phases` on, a phase deadline that passed while the listener's thread was not scheduled was enforced on the first step after it, before the datagrams the client had sent in time were taken in: a client that finished its body before the deadline was reset because the server was busy. A deadline now waits while consecutive receives keep finding datagrams, for at most `http3.PHASE_RECEIVE_BACKLOG` (1024) of them, so the peer is charged only for octets it had not sent. New fields: `Live.receive_run`, `Live.phase_hold`, `Listener.receive_run`. **Hosts check:** nothing; a phase can end later than its budget by the time the server takes to read what was already queued.

### A blocking HTTP/3 lane reads a ready upload source without waiting in receive

A lane of a blocking `h3_pool` read its upload source (`Upload_Source.read`) once a turn and then waited for a datagram up to its 40 ms receive timeout. With a source of small chunks and a peer with nothing to send, the upload moved one chunk per 40 ms: 7-octet chunks moved about 7 KB in 30 s on a loaded host, and the server's request budget reset the request. Now a lane whose source has octets left and whose stream took everything offered takes the queued datagrams without waiting and reads on; it waits in receive only when the source is done, the stream is blocked by flow control or congestion, or the connection is no longer established (the server closed it: nothing more is sent). Nothing changes for a host.

### A blocking HTTP/3 lane takes in every queued datagram on each turn

A lane of a blocking `h3_pool` (`pool_exchange_request`) took in one datagram a turn, and each turn drove the request again, reading the upload source. When the source blocked on its reads and the server's ACKs came faster than the turns, they piled up in the lane's socket, and a reset or STOP_SENDING the server sent after them (a request past its phase budget, a refused upload) reached the client seconds late while the upload went on, or never before the request's own deadline, which it then reported as `.Deadline`. The lane now waits for the first datagram and takes in the rest already queued without waiting, up to `CLIENT_DRAIN_DATAGRAMS`, as a non-blocking lane does, then drives once on all of them. **Hosts check:** nothing; an exchange whose upload outlives a server's budget now ends with `.Peer_Reset` instead of `.Deadline`.

### A request that finds every HTTP/3 lane held is refused at begin

Over TCP, a request that would wait while `max_queued` others already do is refused by `client_exchange_begin` with `.Capacity`. Over HTTP/3, a request that found every lane of `h3_pool` held by an exchange or tunnel was accepted by `h3_exchange_begin`, resolved its name, and failed `.Capacity` from its first resume, so the same condition reached the caller as a stored failure on one protocol and as a refusal on the other. New capsule `http3.pool_lanes_held` says whether every lane the pool may keep is held; `h3_exchange_begin` checks it before resolving and returns `.Capacity` (`h3_exchange_failure` `.Capacity`) at once. Through `client_exchange_begin`, a GET or HEAD without a body falls back to TCP as after any HTTP/3 failure at begin, and any other request gets `.Capacity` from the begin. A lane given back while the name resolves can still be found held again, which fails from the resume as before. **Hosts check:** a caller that treated `.Capacity` from an HTTP/3 resume as "lanes busy" sees it from the begin now; nothing else changes.

### Oversized request trailers are answered 431 on every protocol

A request trailer section past the head's bounds was answered 431 over HTTP/1.1, while the HTTP/2 engine reset the stream with ENHANCE_YOUR_CALM and the HTTP/3 server reset it with H3_MESSAGE_ERROR, so one handler saw three outcomes and the client a status on one protocol only. The trailers now take the oversized head's path: the HTTP/2 engine (when the HPACK decoder finished the section, which it decodes and drops) delivers an `http2.Headers_Event` of kind `.Trailers` with `oversized` set and no fields, the stream half-closed, and the server answers 431 with END_STREAM in place of the handler's response, whose body reads fail with `.Capacity`, or resets the stream with ENHANCE_YOUR_CALM (reason `.Capacity`) when the response head already left; the HTTP/3 server answers 431 as it does for an oversized head (`live_refuse_request`), the request never reaching its handler. Trailers without END_STREAM, and malformed trailer sections, keep their resets. **Hosts check:** a host of `shared:async/http/v2` that treated every `oversized` Headers_Event as a request head checks `kind`; a client that matched a reset for oversized trailers now gets 431.

### `H3_Pool_Config.max_informational` bounds interim responses as HTTP/1.1 and HTTP/2 do

The HTTP/1.1 and HTTP/2 clients skip at most `max_informational` 1xx heads (7 by default) and fail the exchange with `.Capacity` and `Too_Many_Informational` on one more; the HTTP/3 client had a fixed bound, `http3.MAX_INFORMATIONAL` (16), counted with the final head, so 15 interim heads passed, the sixteenth failed the exchange `.Protocol` (H3_MESSAGE_ERROR), and nothing could change it. New `H3_Pool_Config.max_informational` (zero is new `H3_DEFAULT_INFORMATIONAL`, 16; negative is `.Invalid_Config` at `h3_pool_init`) and capsule `Client_Request.max_informational` (zero is `MAX_INFORMATIONAL`; negative refused by `client_request_valid`) count interim heads only, as the other two clients do: 16 pass by default, and one more fails the exchange with `.Capacity`, `h3_exchange_failure` / `client_exchange_failure` `Too_Many_Informational`, the stream reset with H3_EXCESSIVE_LOAD and the connection kept. The capsule's `Stream` gains `max_informational` for its frame-order check, which now admits `MAX_INFORMATIONAL` interim heads and the final one. **Hosts check:** a caller that matched `.Protocol` for a server sending too many 1xx over HTTP/3 matches `.Capacity` now; one that wants the HTTP/1.1 and HTTP/2 default sets `max_informational = 7`.

### The HTTP/1.1 server takes a 16 KiB request head by default

`H1_DEFAULT_HEAD_BYTES` was 8 KiB, while the HTTP/2 server's default `header_list_bytes` and the HTTP/3 server's `max_request_field_bytes` are 16 KiB, so one `Server_Config{}` answered a request with 9 KiB of cookies 431 over HTTP/1.1 and served it over HTTP/2 and HTTP/3. The constant is now 16 KiB, so a head that one protocol serves by default the others serve too (the units still differ at the edge, docs/configs.md "Request-head ceilings per protocol"). A chunked body's trailer section follows the same bound. **Hosts check:** each HTTP/1.1 connection holds two head buffers of `max_head_bytes` (input and staging), so a connection on the default now allocates 16 KiB more than before (32 KiB of head buffers instead of 16 KiB), about 16 MiB more at 1000 open connections; set `http1.max_head_bytes = 8 * 1024` to keep the old ceiling and memory.

### One rule for a request's connection-specific fields, applied at `client_exchange_begin`

Which request fields `Client` accepted depended on the protocol the connection ended up on, and the refusal arrived when the connection was assigned, after a nil begin: over HTTP/1.1 `Host`, `Content-Length`, `Expect`, `Trailer` and `TE` were `.Invalid_Config` (`.Reserved_Header`) and `Keep-Alive` and `Proxy-Connection` went out raw; over HTTP/2 and HTTP/3 `Host` and `Content-Length` were dropped silently, `Expect`, `Trailer` and `TE: trailers` sent, and `Keep-Alive` and `Proxy-Connection` refused. `client_exchange_begin` now applies HTTP/2's and HTTP/3's rule (RFC 9113 section 8.2.2, RFC 9114 section 4.2) once, before any connection: `Host` and `Content-Length` are taken out silently (every exchange writes its own), a `Connection` of `close` or `keep-alive` members and `Transfer-Encoding: chunked` are taken out as before, `Keep-Alive`, `Proxy-Connection`, `Upgrade`, any other `Connection` member or `Transfer-Encoding`, and `TE` other than `trailers` fail the begin with `.Invalid_Config` and `client_exchange_failure` `.Reserved_Header`, and `TE: trailers`, `Expect` and `Trailer` go through on every protocol. The HTTP/1.1 codec agrees: `v1.reserved_header` names `Keep-Alive` and `Proxy-Connection` and no longer `Expect`, `Trailer` or `TE`; `request_validate` admits `TE` with the one value `trailers` in any case, and the encoder then lists `TE` in its `Connection` field (RFC 9110 section 10.1.4), so `h1_exchange_begin` sends `TE: trailers`, `Expect: 100-continue` and `Trailer` too. **Hosts check:** a caller that set `Host` for HTTP/1.1 no longer fails; one that sent `Keep-Alive` or `Proxy-Connection` over HTTP/1.1 gets `.Reserved_Header` at begin (RFC 9110 section 7.6.1 forbids them without a `Connection` listing them, which the exchange writes itself); one that relied on `TE: trailers` being refused over HTTP/1.1 now sees it sent.

### A plain CONNECT is answered 501 on every protocol

A CONNECT without `:protocol` asks for a TCP tunnel to its authority (RFC 9110 section 9.3.6, RFC 9113 section 8.5, RFC 9114 section 4.4), which no handler of this library can open: `h2_tunnel_accept` and `h3_tunnel_accept` take an extended CONNECT only, and HTTP/1.1 opens no tunnel. The HTTP/1.1 server answered it 501 (Not Implemented) at the codec; the HTTP/2 server handed it to the handler with `request_path` `""`, and the HTTP/3 server, once the client ended its stream (a tunnel client never does), with `request_path` equal to the authority. The HTTP/2 server (`h2_server_open`) and the HTTP/3 capsule (`live_request_frames`, before any FIN) now answer it 501 themselves, as HTTP/1.1 does, and no handler sees it; an extended CONNECT reaches the handler as before. **Hosts check:** a handler that served plain CONNECT requests over HTTP/2 as ordinary requests (with an empty path) no longer sees them; the server's 501 is RFC 9110 section 15.6.2's answer for a method it does not implement.

### An HTTP/3 lane's transport failure is a transport failure, not a contract fault

Every UDP or QUIC transport failure of an HTTP/3 lane (a refused socket after ICMP port unreachable, a failed `recv` or `send`, the peer's error close, a socket that could not be opened or bound) reached `h3_exchange_failure` and `client_exchange_failure` as `net.Connection_Error.Invalid_Connection`, the value docs/errors.md row 21 reserves for a contract fault inside async (a bridge fault, a capsule refusing what the facade built), while HTTP/1.1 and HTTP/2 report a failed socket with core:net's cause (row 20). The capsule reports no core:net cause, so the lane's failure is now `net.UDP_Recv_Error.Connection_Refused`, the row-20 value for a UDP socket that was refused or closed by an error, the failures a lane meets; `h3_failure_cause` still says `.Network`. docs/errors.md section 6.6 now agrees with rows 20-21. **Hosts check:** a caller that matched `Invalid_Connection` on an HTTP/3 exchange to detect a transport failure matches `net.UDP_Recv_Error.Connection_Refused` now; `Invalid_Connection` from the HTTP/3 client is a bug in async, as the doc says.

### A Range request offers `accept-encoding: identity` over HTTP/2 and HTTP/3 too

A request with a `Range` field and no `Accept-Encoding` of its own went out with `Accept-Encoding: identity` over HTTP/1.1 and with no `accept-encoding` at all over HTTP/2 and HTTP/3, so a server that reads an absent field as "any coding" could compress the 200 it answers in place of the range over two protocols and not the third (RFC 9110 section 15.3.7: the range of a coded representation cannot be decoded alone). The HTTP/2 and HTTP/3 clients, and the unified client over them, now send `accept-encoding: identity` for a Range request, as HTTP/1.1 does. A caller's own `Accept-Encoding` is still sent as given. **Hosts check:** nothing.

### HTTP/3 takes an empty `:path` for a scheme other than http or https

`section_check` refused an empty `:path` for every scheme, while RFC 9114 section 4.3.1 forbids it for `http` and `https` URIs only, in the words of RFC 9113 section 8.3.1, which the HTTP/2 check follows: a request with `:scheme: custom+v1` and an empty `:path` was H3_MESSAGE_ERROR over HTTP/3 and delivered over HTTP/2. HTTP/3 now takes it as HTTP/2 does; an http or https request still needs a `:path` starting with `/` (or `*` for OPTIONS). **Hosts check:** a handler that serves other schemes over HTTP/3 may see `request_path` empty, as it could over HTTP/2.

### HTTP/3 takes `te: Trailers` in any case

`section_check` compared a request's `te` value with `trailers` byte for byte, so `TE: Trailers`, which `http.request_fields` lets a caller send (it lowercases the name, not the value) and the HTTP/2 server accepts, was H3_MESSAGE_ERROR on the HTTP/3 server. Transfer-coding names are case-insensitive (RFC 9112 section 7, RFC 9110 section 10.1.4), so the value is now compared without case, as HTTP/2's check does. The response and trailer rules (`te` is malformed there whatever its value) are unchanged. **Hosts check:** nothing.

### The HTTP/2 client reports its own refusal of a response head as a bound or invalid data, not a peer reset

A response head that the client's HPACK decoder dropped for its decoded size (over `header_list_bytes` or `header_fields`, 64 KiB and 128 by default) or that the engine found malformed was reset by the client itself (ENHANCE_YOUR_CALM, PROTOCOL_ERROR), but the exchange failed `.Peer_Reset` with `h2_exchange_peer_code` / `client_exchange_peer_code` 0xb or 0x1, as if the server had reset it; the HTTP/1.1 client reports the same two conditions as `.Capacity` with `Header_Oversized` and as `Protocol_Failed`. `http2.Reset_Event` now carries `remote` (the peer's RST_STREAM, or this engine's own), and the HTTP/2 client maps its own reset as HTTP/1.1 does: `.Capacity` + `Header_Oversized` for an oversized head, `net.Connection_Error.Protocol_Failed` with the engine's code as the cause for a malformed one, and no peer code. The HTTP/2 server's request reason follows the same rule: a client's RST_STREAM is `.Peer_Reset`, a trailer section the engine dropped for its size is `.Capacity`, and any other reset the engine sent for the client's fault is `Protocol_Failed`. A `Reset_Event` built without the field is a local reset: a host of `shared:async/http/v2` that forwards the engine's events sets `remote` as the engine does. **Hosts check:** a caller that matched `.Peer_Reset` with peer code 0xb to detect its own header limit matches `.Capacity` + `Header_Oversized` now, as over HTTP/1.1.

### An HTTP/2 reset after END_STREAM keeps the complete response whatever its code

The HTTP/2 engine kept a stream's unread octets after a peer RST_STREAM that followed its END_STREAM only when the code was NO_ERROR (RFC 9113 section 8.1); any other code dropped them, and the HTTP/2 client then failed the exchange `.Peer_Reset`, although `h2_exchange_head` had already delivered the head and the response had arrived whole. A server (or proxy) that cancels the upload once it answered sends RST_STREAM(CANCEL) after a complete 413, and the client lost the body it had not read yet. A reset after END_STREAM now keeps the message for any code, in the engine (`http2.Reset_Event` follows once it is read) and in the client, which ends the exchange as complete (`.EOF`) with the body readable and the code kept in `h2_exchange_peer_code`, as Go's transport does. A reset before END_STREAM still cuts the message short. **Hosts check:** a caller that treated `.Peer_Reset` after a complete head as a failure now gets the response; `client_exchange_peer_code` says a reset followed.

### An HTTP/3 request past `request_timeout` is reset alone

With `request_phases` off (the default), a dispatched request whose handler had not answered by `H3_Listener_Config.request_timeout` (30 s) closed the whole connection with H3_REQUEST_CANCELLED: every other request on it was released unanswered and the client had to reconnect and retry them all, while a request the client never finished, and a request past its phase budget with phases on, were reset alone. The late request's stream is now reset with H3_REQUEST_CANCELLED and released on its own, as HTTP/2's `response_timeout` resets only its stream, and the connection goes on. **Hosts check:** nothing, unless a test expected the connection to close; `on_request_release` runs for the late request alone.

### HTTP/2 pushes take none of the advertised request slots

`http2.Limits.streams` is advertised as SETTINGS_MAX_CONCURRENT_STREAMS, but one active-stream count covered the peer's request streams and this side's pushed streams once a push's response head had left, so a server with pushes in flight refused (REFUSED_STREAM) a client that stayed within the advertised value. The map now counts by the side that opened the stream, as RFC 9113 section 5.1.2 does: `streams` bounds the peer's request streams (and a client's own), `reserved_streams` the pushed streams whether reserved or active, and the map holds their sum at most. A server whose active pushes exceeded `reserved_streams` could reserve and activate more before; they are now refused `Limit_Exceeded` at `connection_promise` until a push ends. **Hosts check:** nothing for the facades (`H2_Server` and `H2_Client` set `reserved_streams = 0` and neither pushes); a capsule user that pushes sizes `reserved_streams` for its pushes in flight, not its reservations alone.

### `compress.GZIP_DECODER_DEFAULT_CONFIG` takes concatenated gzip members

The compress layer's default `max_members` was 1, so a direct user of `Gzip_Decoder` (not `Body_Decoder`, which already sets `BODY_DECODER_GZIP_MEMBERS`) failed a valid multi-member stream (RFC 1952 section 2.2: a gzip file is a series of members, as `cat a.gz b.gz`, pigz and streaming encoders write) with `.Member_Limit` after the first member, and the output already handed out was void. The default is now `GZIP_DECODER_MEMBERS_MAX` (1024), the ceiling, as Go's `gzip.Reader` takes concatenated members by default; `max_encoded_bytes` and `max_decoded_bytes` bound the work as before, and a byte after the last member that starts no member is still `.Trailing_Data`. **Hosts check:** a compress consumer that relied on the default to refuse a second member sets `max_members = 1` itself; `Body_Decoder` and the clients and servers over it are unchanged.

### The HTTP/1.1 server answers a client that half-closed after its request

While a handler held a complete request, the HTTP/1.1 server watched the connection and ended the request at once on any end of input, so a client that shut its write half after sending its request (a half-close, legal for a client that wants nothing more and waits for the answer) had its exchange aborted and the response was never written; `h1_server_failure` said `.EOF` and `Unexpected_EOF`. The server now stops watching, writes the response once the handler answers, with `Connection: close`, and closes the connection after it, as Go's server does (its background read cancels the request's context; the handler's response still goes out); a reset or a failed read still ends the request at once, as before. This reverses the rule of the note "An HTTP/1.1 handler that holds a request learns when its client leaves" below, which took a half-close as gone. A client that closes without a reset looks the same to the server, so a long poll whose client simply closed now ends at the handler's answer or at the first failed write, not at the FIN. `Server` inherits it. **Hosts check:** a handler that counted on `request.closed` after a client's half-close answers the request instead; a test that expected the abort.

### An HTTP/3 dial whose trust store cannot be read fails with the store's error

When a dial without `root_cas` found the system trust store unreadable (a container without `/etc/ssl/certs`, an unreadable `SSL_CERT_FILE`), the HTTP/3 pool discarded `cert_pool_load_system`'s error, dialed with no roots, and failed in the handshake with `TLS_Authentication_Error.Invalid_Trust_Roots`, as if the server's certificate were untrusted; it also re-read the missing store under the pool's mutex on every dial. The dial now fails before anything is sent, with `.Invalid_Config` and the store's error as the cause that `client_exchange_failure`, `h3_exchange_failure` and `h3_tunnel_failure` return (a `TLS_Cert_Pool_Error`, the file's `os.Error` translated as `error_from_tls` does, or `TLS_General_Error.Invalid_Trust_Roots` for a store without a certificate; docs/errors.md row 16), as a TCP dial fails through the TLS capsule; the next dial tries the store again, and a store that loads is kept for the pool. **Hosts check:** a retry policy that matched the handshake's `Invalid_Trust_Roots` for a missing store now sees `.Invalid_Config` at the dial; `root_cas` dials are unchanged.

### `offload_submit_scoped` refuses a job whose charged allocator cannot be created

For a job with a managed scope the pool created the job's `budget.Binding` (the charged allocator its function runs under) on the worker, and when that failed it skipped the function and reported the job `Failed`, indistinguishable from the function having run and failed, while `drop` ran on data the function never saw. The binding is now created at submission, under the job's lease: when it cannot be, `offload_submit_scoped` returns `Resources_Closed` (the scope closed) or `Allocation_Failed` (its metadata, from the pool's allocator), the job never enters the queue, and the work stays the caller's, as the pool's other refusals leave it. A job that was submitted runs its function or ends `Cancelled` or `Expired`; `Failed` now means the function returned false. **Hosts check:** a host that treated `Failed` as "the function failed" was right all along and sees no change; one that mapped a submit error to a retry gains the two causes.

### Two DNS families over TCP read their answers one at a time

A `Both_A_First` or `Both_AAAA_First` query whose UDP answers were both truncated (TC, or larger than `rx`: common for a name with large RRsets, since the resolver sends no EDNS) asked both families again over TCP, and both read their answers into the query's one `rx`. When either answer arrived in more than one segment (an answer over one segment, or a server that writes the 2-byte length on its own), one family's bytes overwrote the other's, and the families ended `Malformed` on every server although each answered correctly. A family's TCP answer now waits in its socket while part of the other family's is in `rx`, as a UDP answer already did. **Hosts check:** nothing.

### A DNS family that finds no reactor slot after the other resolved ends alone

Near `io_capacity`, a `Both_A_First` or `Both_AAAA_First` query whose first family had answered (closing its socket) and whose second family then needed a socket (its deferred question, or its next server after a failure) that another task's socket had taken ended the whole query `Network` with cause `.Capacity`, dropping the addresses the first family found. That family now ends alone with that error and the query succeeds with the other family's addresses, as it does when a family fails in any other way. **Hosts check:** nothing.

### A DNS answer over UDP is read while the other family's TCP answer holds `rx`

In a `Both_A_First` or `Both_AAAA_First` query, one family's UDP answer stayed in its socket while part of the other family's TCP answer was in the shared `rx`. When that TCP server stalled for the attempt timeout, the waiting family's own attempt deadline had passed too by the time it was read: the answer was dropped as a timeout and the query failed `Timeout`, though the family had answered in time. A UDP answer that arrives while `rx` holds part of the other family's TCP answer is now read into `tx`, which is idle between sends; one larger than `tx` is asked again over TCP, as one larger than `rx` is. **Hosts check:** nothing; a `tx` of 512 bytes or more (the minimum for `rx`) avoids the extra TCP question in that case.

### `begin_dns` refuses a label that starts or ends with a hyphen, and an all-numeric name

`-foo.example`, `foo-.example`, `10.0.0` and `1.2.3.4.5` (not IPv4 literals) were accepted as host names and sent to the nameservers, which answered NXDOMAIN after a round trip. `dns_host`, and so `begin_dns` and every dial through it, now refuses them with `Invalid_Config`, as RFC 1123 section 2.1 asks and Go's `isDomainName` does; a name with a letter, underscore or hyphen anywhere is still a host name (`1-2.3`, `_1`, `1a`). **Hosts check:** a host filter that let such a name through sees the resolver's `Invalid_Config` at once instead of a name error after a query.

### A closing HTTP/3 lane reads datagrams as large as it advertised

`client_closing_service` read a closing lane's socket into a 2 KiB buffer although the client advertises 4 KiB datagrams (`RECEIVE_DATAGRAM_CAP`), and ended the service turn on the first datagram that did not fit, so a server whose packets to the client were coalesced past 2 KiB had its datagrams dropped uncounted and the retained CONNECTION_CLOSE was not sent again for them (RFC 9000 section 10.2.1); the server learnt of the close only from a smaller datagram or its idle timeout. The buffer is now 4 KiB, as `client_pump`'s is, and a datagram too large for it, or an empty one, is dropped alone, the ones behind it still read and counted. **Hosts check:** nothing.

### The HTTP/3 client sends no 0-RTT packets after a HelloRetryRequest

A resumed lane that offered early data kept its 0-RTT drive running after the server answered its ClientHello with a HelloRetryRequest, so request data, PINGs and retransmissions went out in 0-RTT packets the server cannot process (RFC 8446 section 4.1.2, RFC 9001 section 4.6.2) until the Finished was sent, and were sent again in 1-RTT when the rejection was confirmed. The drive now stops at the retry; what was written before it is still resent in 1-RTT and the rest of the request goes out once the lane is adopted. **Hosts check:** nothing; `Client_Result.early_sent` is unchanged for a connection without a retry.

### The QPACK encoder takes the configured field count

`qpack_transport_init`'s `max_fields` raised only the decoder's field count; the encoder kept `DEFAULT_LIMITS.max_fields` (128) and was rebuilt with it when the peer's SETTINGS arrived, so `block_encode` refused a section of more fields with `.Limit_Exceeded` even when the endpoint was configured to take that many. The encoder now takes the same count, before and after the peer's SETTINGS. The HTTP/3 client passes `CLIENT_HEAD_FIELDS` (256) and sends at most 65 fields, so nothing changes for it; `H3_Listener` passes no count, so its response encoder stays at 128 fields. **Hosts check:** nothing.

### An HTTP/3 response carrying te is malformed

`section_check` let `te: trailers` through in every section kind, so an HTTP/3 response that carried it was accepted and the field saved as a header, while RFC 9114 section 4.2 allows the field in a request alone (any message with a connection-specific field is malformed, `te: trailers` in a request header being the one exception), as `http.response_header_forbidden_h2_h3` already says of the fields this library sends. A response with `te`, whatever its value, now fails its exchange with `.Protocol` (H3_MESSAGE_ERROR) like one with `connection`, and the connection lives on. Requests and trailer sections are unchanged (`trailers_check` already refused `te`). **Hosts check:** nothing for a conforming server.

### The HTTP/3 client refuses a PUSH_PROMISE on its type

The client, which never sends MAX_PUSH_ID, closed the connection with H3_ID_ERROR on a PUSH_PROMISE only once the whole frame had been read, so one with a payload longer than the 8192-octet stream buffer (the cap was 16 KiB) waited for input until the buffer filled and the lane failed with `.Body_Limit` (`"frame limit"`), nothing sent. The decision is now made on the frame type, before its payload, on response streams and CONNECT streams alike: the connection closes with H3_ID_ERROR (RFC 9114 section 7.2.5) and the exchange fails `.Protocol`, as a small promise always did. **Hosts check:** nothing.

### A CONNECT response head that cannot fit the tunnel's buffer fails the tunnel

The HTTP/3 client decoded a CONNECT (and extended CONNECT, so `ws_connect_h3`) response head with an 8192-octet cap into an 8192-octet stream buffer, so a head of 8190 to 8192 octets passed the cap, never fit behind its 3-octet frame header, and once the buffer filled the whole lane and every tunnel on it failed with `.Body_Limit` (`"frame limit"`), no CONNECTION_CLOSE sent, while a larger head failed only that tunnel. The frame header is now read first and a frame whose payload does not fit the buffer fails the tunnel, as one over the cap does. **Hosts check:** nothing, unless a log matched `.Body_Limit` for a tunnel whose server sends heads of that size.

### `v1.response_head_encode` trims field values

`response_head_encode` wrote a header value as given, so `{"X-Trace", " abc "}` went out as `X-Trace:  abc ` where every other encoder of a field section (`response_head_encode_profile`, `request_encode_framed`, `chunk_last_encode`, HTTP/2 and HTTP/3) sends `http.header_value_trim` of the value, as `http.header_value_trim`'s doc promises. It now trims too, in its size count and its output. **Hosts check:** nothing (no code in this repository calls it with a padded value).

### More fields may not be trailers

`http.trailer_field_forbidden`, the one rule for sent and received trailers on every protocol, also refuses `expect`, `range`, `if-match`, `if-none-match`, `if-modified-since`, `if-unmodified-since`, `if-range` (request modifiers), `keep-alive`, `proxy-connection`, `upgrade` (connection fields) and `pragma`: fields whose evaluation precedes the content (RFC 9110 section 6.5.1). A peer's trailer section carrying one is refused as a `content-length` trailer was (400 or `Invalid_Trailer` on HTTP/1.1, a stream error on HTTP/2 and HTTP/3), and a handler cannot send one (`Reserved_Header`). **Hosts check:** a handler or client that sent one of these as a trailer.

### An obs-fold in chunked trailers is read as part of the previous value

A trailer line that began with SP or HTAB failed the chunked body with `Invalid_Trailer` (the response lost on the client, a 400 from the server), while the response head decoder on the same connection unfolded it. RFC 9112 section 5.2 makes a user agent replace each obs-fold with SP before reading the value. `v1.chunk_decoder_feed` now reads such a line after a field line as more of that field's value, checked as value octets; a fold on the first line of the section is still `Invalid_Trailer`. Trailers stay validated and discarded. **Hosts check:** nothing, unless a test expected the failure.

### An oversized request line is 414, not 431

`v1.request_head_decode` and `request_head_decode_framed` answered every head past `http.MAX_RECEIVED_HEADER_SIZE` with 431, a request line that alone filled the bound included. RFC 9112 section 3: a server MUST answer a request-target longer than it parses with 414, and SHOULD answer a method longer than any it implements with 501. The decoders now return `URI_Too_Long` when the request line does not end within the bound, `Not_Implemented` when that line has no SP yet, and 431 for field lines past it, the rule the HTTP/1.1 server facade already applied to a full input buffer. **Hosts check:** a caller of the decoders that matched 431 for a long request line.

### The HTTP/1.1 client reads Transfer-Encoding as a list

A response whose `Transfer-Encoding` list held an empty element (`chunked,`, `, chunked`) failed with `Unsupported_Transfer_Encoding`, while the server accepted the same field on a request. RFC 9110 section 5.6.1 asks a recipient to skip empty list elements. `v1.response_header_decode` now reads the field with the request's rule: chunked as the only coding, empty elements skipped; another coding in the list is still `Unsupported_Transfer_Encoding`. **Hosts check:** nothing.

### `http2.Reset_Event` may name a stream the host never saw

The doc of `Reset_Event` promised an event only for a stream the application was shown. The engine has always published one for every tracked stream it reset, a request refused at admission or malformed in its first field block included, so that the host reaps the slot (the server facade relies on it). The doc now says so. **Hosts check:** a `Reset_Event` arm that treats an unknown handle as an engine fault must tolerate it instead.

### A pushed request with an unsafe method is refused

A PUSH_PROMISE whose `:method` was not safe (POST, PUT, DELETE, CONNECT, an unknown token) was offered to the client as a `Promise_Event`, though RFC 9113 section 8.4.1 requires a stream error of type PROTOCOL_ERROR on the promised stream. The engine now resets the promised stream with PROTOCOL_ERROR unless the method is GET, HEAD, OPTIONS or TRACE (RFC 9110 section 9.2.1). **Hosts check:** nothing.

### The HTTP/2 client tolerates Content-Length on a 1xx or 204 response

A response with a 1xx or 204 status that carried a `content-length` field was malformed to the HTTP/2 engine (RST_STREAM with PROTOCOL_ERROR, the response lost), though RFC 9110 section 8.6 binds the sender and the HTTP/1.1 and HTTP/3 clients of this library read such a response; nginx and many frameworks send `content-length: 0` on a 204. The engine now takes the field as received on both (`http2.headers_validate` reports it in `Header_Summary.content_length`; DATA after a 204 stays a PROTOCOL_ERROR) and still refuses to send one (`http2.message_headers` in the `.Send` direction). **Hosts check:** nothing, unless a test expected the reset.

### An oversized HTTP/2 head is refused on its stream, whatever the HPACK table's size

With `hpack_table_bytes` above `header_list_bytes` (131072 against the 65536 default, say) the HPACK decoder gave up its compression context for any field section past the limits, even one of small fields over `header_fields`, so one such request from any peer ended the connection with ENHANCE_YOUR_CALM where the default configuration refuses the stream (431 from the server). The decoder now drops the section and keeps the table under every configuration; only a literal with incremental indexing whose string is longer than the section storage while the entry would fit the table still ends the connection (`hpack.Error.Limit_Exceeded`), which a table within `header_list_bytes + 32` never meets. The decoder also keeps its context for a section whose strings exceed `hpack.Limits.string_bytes` without reaching the table. **Hosts check:** nothing, unless a test expected a connection failure for an oversized head under a large table.

### The HTTP/3 server resets a stalled response tail instead of closing the connection

A released response whose FIN the transport had already sent, but whose client stopped acknowledging it, closed the whole connection with H3_REQUEST_CANCELLED once the minimum-progress rule (`response_min_rate`, `response_rate_grace`) ran out, on the premise that a stream with its FIN sent cannot be reset. RFC 9000 section 3.1 allows RESET_STREAM until every octet is acknowledged, and the transport takes it: the tail is now reset alone, as a response the transport still holds octets of is, and the connection and its other requests go on. **Hosts check:** nothing.

### A deadline-closed HTTP/3 connection answers the peer with its CONNECTION_CLOSE

A connection closed for a local deadline (`request_timeout` with request phases off) sent one CONNECTION_CLOSE and dropped every datagram after it, so a lost close left the client waiting out its idle timeout. The closing state now feeds the peer's datagrams to the transport, which sends the retained close again on the 1st, 2nd, 4th, ... of them (RFC 9000 section 10.2.1), as a connection the server ended for an error already did. **Hosts check:** nothing.

### HTTP/3 peer-provoked bounds close with H3_EXCESSIVE_LOAD, and a full slot table turns a unidirectional stream away

A unidirectional stream that found no slot (every slot held by a cancelled request whose QPACK Stream Cancellation still waits for the decoder stream, reachable at `max_request_streams` 128) closed the connection with H3_INTERNAL_ERROR; so did a stream buffer the parser could not consume. The stream is now turned away as a request is (STOP_SENDING with H3_STREAM_CREATION_ERROR, one token of `unproductive_frames`), and the full buffer closes with H3_EXCESSIVE_LOAD (RFC 9114 section 8.1): H3_INTERNAL_ERROR is kept for this stack's own faults. A receive pass that ends the connection also no longer calls a handler for a request on it. **Hosts check:** a log or test that matched H3_INTERNAL_ERROR for these cases.

### One bound on a websocket client's subprotocol offer

`websocket.upgrade_request_encode`, `upgrade_response_validate` and `upgrade_response_headers_validate` bounded the offered subprotocols' count by `MAX_UPGRADE_HEADER_SIZE` (16384, a byte bound) with `Header_Oversized`, while `upgrade_request_headers`, which `ws_dial_begin`, `ws_connect_h2` and `ws_connect_h3` use, stops at `MAX_SUBPROTOCOLS` (32) with `Too_Many_Subprotocols`. All now apply the latter. **Hosts check:** nothing, unless a caller of the raw encoder offered more than 32 subprotocols.

### An extended CONNECT with Sec-WebSocket-Key is accepted

`ws_accept_h2` and `ws_accept_h3` (`websocket.extended_connect_validate`) refused an extended CONNECT that carried `Sec-WebSocket-Key` with 400 `Unexpected_Field`. RFC 8441 section 5 forbids only `Upgrade` and `Connection` there and says the key is not processed, so a client library that reuses its HTTP/1.1 field set over HTTP/2 got 400 from this server and 200 from others. The field is now ignored (`Upgrade_Request.key` stays `""`); `Upgrade` and `Connection` are still refused. **Hosts check:** nothing to change.

### Websocket versions 8 and 7 are spoken as their drafts define them

A server accepts `Sec-WebSocket-Version` 8 and 7 (the hybi drafts 08-12 and 07) beside 13, on the claim that only their framing matters. Two things differ. Drafts 07-10 carry the client's origin in `Sec-WebSocket-Origin`, which was never read, so a version 8 or 7 request passed `WS_Accept_Policy.origin` unasked whatever origin it named; it is now the request's origin for those versions (`Upgrade_Request.has_origin`, `origin`), both fields on one draft request are `Duplicate_Origin`, and a version 13 request's `Sec-WebSocket-Origin` is ignored as before. The drafts' close codes have 1004 for a message too big and no 1009 (draft 07 has no 1007 either): a draft peer's 1004 was answered 1002 as a protocol error, and this side sent it 1009. A session a server accepted at version 8 or 7 now takes 1004 from the peer (`WS_Close.peer_code` 1004, a clean close) and sends 1004 in place of 1009 and, at version 7, 1002 in place of 1007; `WS_Close.code` reports the code sent. Below the root: `websocket.VERSION_RFC`, `VERSION_DRAFT_8`, `VERSION_DRAFT_7`; `Upgrade_Request.version`; `upgrade_version_number`; `close_code_valid`, `close_code_for_version`; a `version` parameter, defaulted to 13, on `close_payload_validate`, `frame_encode` and `frame_encoded_header_size`. **Hosts check:** nothing for version 13 clients; a positional `websocket.Upgrade_Request{…}` literal needs the new fifth value.

### ws_session_destroy may be called from on_close

A host whose `on_close` destroyed the session crashed on an HTTP/1.1 session: the step went on with the zeroed struct, found it not closed, and called its nil wake procedure. The step now returns `.Done` after a callback that destroyed the session and touches it no more; `WS_Events.on_close` and `ws_session_destroy` say so. The struct's memory stays the host's to free once the step returned. **Hosts check:** nothing to change.

### A pull-mode websocket step yields when it holds a message

In pull mode (`WS_Events.on_message` nil) the step that completed a message held it for `ws_session_message_next`, read nothing more, and over a Stream (`ws_accept_h1`, `ws_dial_*`) armed nothing: the idle and ping clocks stand still while a message is held, so `ws_session_resume` returned `.Waiting` with no wake, and a task that followed the documented pattern (resume last, return its result) parked for good with the first message held; an echo server hung until the client gave up. The step that holds a message now returns `.Yield` once, so the task's next resume takes it with `ws_session_message_next`; a later step with the message still held waits as before. HTTP/2 and HTTP/3 server tunnels, which the connection steps, run the step once more and are otherwise unchanged. **Hosts check:** a pull-mode host over a Stream calls `ws_session_message_next` at the start of every resume, before `ws_session_resume`, as the `ws_session_resume` doc now says; one that already did sees no change.

### The websocket close timeout runs from the Close frame

`close_timeout` is documented as the peer's Close after ours, but it ran from `ws_session_close`, which writes the queued messages before the Close. With the default 1 MiB queue and 1 s timeout, a peer reading slower than 1 MiB/s had its transport aborted before any Close went out: `on_close` reported `code` 1006, `clean` false, and the peer saw a cut mid-message. The timeout now starts when the Close frame is written (the write timeout still guards the queue's progress), and when the peer never answers it, `on_close` reports `reason` `.Timeout` with `error` `.Deadline_Exceeded`, as the write timeout does and as `WS_Close_Reason.Timeout`'s doc said; the reason stayed `.Local_Close` before. **Hosts check:** a host that matched `reason == .Local_Close` together with `error == .Deadline_Exceeded` for a peer that never answered the Close now sees `.Timeout`.

### A websocket send from on_writable no longer corrupts the framing

`on_writable` fires when the queue drains, which a call outside a step (`ws_session_ping`, `ws_session_message_next`, or the `ws_session_message_send` that completed the message) can bring about. A `ws_session_message_send` or `ws_session_close` made there started a second write pump inside the first; when the tunnel took only part of the frame it wrote, the first pump's bookkeeping lost the frame's kind, so the message stayed queued (an empty FIN Continuation went out for it, which a peer refuses with 1002) or the Close was never recorded as sent (a second Close followed). Such a send now queues for the pump that is running and is written by it. **Hosts check:** nothing to change.

### `compress.brotli_decompress` reports a cut stream as short, never as malformed

The one-shot brotli decoder read a bit past the end of its input as zero and judged the structure first, so a stream cut inside a prefix code, a command's lengths or literals, a distance, a context-map run or a metadata length failed `Brotli_Error.Invalid_Prefix_Code`, `Invalid_Command`, `Invalid_Dictionary_Reference`, `Invalid_Context_Map` or `Invalid_Meta_Block`, where the same bytes fed to `brotli_decoder_step` fail `.Truncated`. Every such check now tests for short input first, so a stream cut at any byte fails `General_Error.Stream_Too_Short`, as the file header promised, and a caller can tell "more bytes needed" from "corrupt". `brotli_decoder_step` and `Body_Decoder` are unchanged. **Hosts check:** nothing, unless a caller matched one of those `Brotli_Error` values for a truncated stream.

### Brotli bodies that declare many prefix-code trees decode, and the table bound is configurable

The brotli decoders bounded the prefix-code tables of one meta-block at 512 KiB (`compress.BROTLI_DEFAULT_MAX_TABLE_BYTES`), and `Body_Decoder` could not raise it. A meta-block may declare 256 trees of each kind (RFC 7932 sections 7.3 and 9.2), whose tables take 2,856,960 bytes, and the reference encoder does declare up to that on a few megabytes of mixed text, code and binary at qualities 5 to 11, so such a `Content-Encoding: br` response failed `.Memory_Limit`, which the HTTP/1.1, HTTP/2 and HTTP/3 clients reported as `Content_Decoding_Failed`; the reference decoder, Envoy and the Go port take every such stream. `BROTLI_DEFAULT_MAX_TABLE_BYTES` is now 2,856,960, the format's maximum, so every conforming stream decodes; the storage is allocated to what a stream declares, once per decoder, and kept across meta-blocks. New `Body_Decoder_Config.max_table_bytes` (`int`, zero is `BODY_DECODER_BROTLI_TABLE_BYTES`, the same value; negative `.Invalid_Config`; gzip ignores it) lets a host that must spend less lower the bound; a stream that declares more then fails `.Memory_Limit` before its tables are allocated, as before. `compress.brotli_decoder_init` and `compress.brotli_decompress` also take zero `max_table_bytes` as the default and refuse a negative one (`.Invalid_Config`, `.Incompatible_Options`), where zero refused every compressed meta-block. **Hosts check:** a decoder that takes the default may now hold up to 2.9 MiB of tables for a stream that declares them (on top of the window it already allocates); a host with a tighter budget sets `max_table_bytes`. A positional `Body_Decoder_Config{…}` literal needs the new value before `allocator`.

### The HTTP/2 client takes a HEAD or 304 response whose Content-Length is past the body limit

A HEAD request over HTTP/2 to a resource larger than `max_response_body_bytes` (8 MiB by default) failed with `.Capacity` (`Body_Oversized`) and reset the stream, because `h2_exchange_head` compared the response's Content-Length with the limit whatever the method or status; the same request over HTTP/1.1 or HTTP/3 succeeded, so a client that picks the protocol by ALPN got a protocol-dependent answer. RFC 9110 sections 8.6 and 9.3.2: the Content-Length of a HEAD, 204 or 304 response names the selected representation and no content travels. The HTTP/2 client now checks the declared length only on a response that carries content (`http.response_body_allowed`), as the HTTP/1.1 client does, and still bounds the DATA octets it receives. `H2_Response.content_length` carries the value. **Hosts check:** nothing, unless a test relied on the failure.

### The HTTP/2 client asks again for a shutdown the engine refused

`h2_client_shutdown` (and so `client_shutdown` over an HTTP/2 connection) asked the engine for its GOAWAY once. When that ask fell in the window where the server's SETTINGS were still being applied, or the control pool was full, the engine refused it and the connection stayed open with no deadline: no GOAWAY went out, no new stream could open, and the task slept until the server closed the connection. The client now asks again on every pass until the shutdown took, for its own shutdown and for a server GOAWAY alike, as the server's connection already did. **Hosts check:** nothing.

### The HTTP/2 server sends no DATA on a HEAD response

A handler that answered a HEAD request with an exchange initialised as `.GET` and a body (code shared with HTTP/1.1, whose server drops the body from the request's method) had its response cut: the engine refused the DATA (a HEAD response has no content, RFC 9113 section 8.1.1) and the server reset the stream with INTERNAL_ERROR right after the head. The server now releases such chunks unsent and ends the stream with an empty DATA, as the HTTP/1.1 server does; the head keeps the body's `content-length`. `H2_Request`'s advice to initialise the exchange with `.HEAD` still stands (it saves producing the body). **Hosts check:** nothing.

### An HTTP/1.1 shutdown deadline spares a served request that is draining its body

`h1_server_shutdown` (and so `server_shutdown`) with a deadline that passed while a request whose response was already served, and whose handler had returned, was still draining its unread body aborted the connection and recorded `.Deadline_Exceeded` (`Deadline_Failed`) in `h1_server_failure`; the abort could also reset the socket under a response the client had not read to its end. The drain already ends at once under a shutdown, so the deadline check now leaves such a request alone: the connection closes after the drain and records no failure. A request whose handler still holds it at the deadline is ended as before. **Hosts check:** nothing, unless a test counted that failure.

### A queued request no longer reports a stale TLS cause

When a dial failed with a TLS cause while another connection could still serve the queue, the unified client kept that cause and attached it to any queued request that failed later, however much later and whatever the reason: a request that waited for a full pool and ran out its deadline hours after the dial had been retried with success reported the old certificate error as its cause (`client_exchange_failure`, `client_failure_cause`). A successful dial now clears the kept cause; a queued request that fails while no dial has succeeded since the TLS failure still carries it. **Hosts check:** nothing.

### An HTTP/3 request sent again that falls to TCP gets head_timeout afresh

A request the server did not process (H3_REQUEST_REJECTED) is sent again; when HTTP/3 could not begin it again, the unified client queued it for TCP with the deadline computed at `client_exchange_begin`, so a request without a caller's deadline whose HTTP/3 attempt had spent most of `head_timeout` reached TCP with little or none of it left and failed `.Deadline_Exceeded` before a dial. That branch now takes the same step as the first fallback to TCP: without a caller's deadline, `head_timeout` bounds the TCP attempt from the fallback. A caller's deadline stands as given. **Hosts check:** nothing.

### An HTTP/3 tunnel's task waits for the CONNECT answer instead of spinning

A step attached to an HTTP/3 tunnel before the server answered the CONNECT (`ws_connect` over HTTP/3 attaches right after `h3_tunnel_open`) made the tunnel's task yield on every resume until the answer arrived: one round trip in the normal case, the whole connect deadline against a slow server, on a busy scheduler thread per opening WebSocket. The task now waits on the lane's socket until the tunnel is ready and runs the step on the first ready pass. Outcomes are unchanged. **Hosts check:** nothing.

### A socket cause under TLS is reported as itself

`error_from_tls` had no case for a `tls.Error` that carries a whole `net.Network_Error` (a socket closed or shut down under the engine), so such a cause came out as `net.Connection_Error.Protocol_Failed`, which docs/errors.md reserves for the peer breaking the protocol. It is now unpacked through `error_from_net` to core:net's own value (row 20), so `is_network_error` and a consumer that tells a dropped network from a misbehaving peer see the right one. **Hosts check:** nothing, unless a log matched `Protocol_Failed` for a socket failure under TLS.

### client_shutdown refuses a deadline of another runtime

`client_shutdown` stored any `Deadline` and compared it later as a plain time, so one kept across a runtime restart (another epoch) drained for an arbitrary time or none. It now returns `General_Error.Invalid_Config` for a deadline of another runtime's epoch and shuts nothing down, as `client_exchange_begin` refuses one. `server_shutdown`, `h1_server_shutdown` and `h2_server_shutdown` return nothing and are unchanged. **Hosts check:** a host that passes a stored Deadline to `client_shutdown` after a runtime restart now gets `.Invalid_Config`; pass a fresh one.

### Small alignments of the unified client and the HTTP/3 client

`client_begin` refuses `Client_Config.dial.connect_attempt_delay` below zero with `.Invalid_Config` (`dial_begin` already did, so the first request's dial failed instead of `client_begin`). An HTTP/3 dial bounds its server name at `DIAL_HOST_MAX` (253 octets, RFC 1035) as the TCP dial does, where it took 256. `h3_exchange_begin` with a `content_length` below -1 records the refusal, so `h3_exchange_failure` says `.Invalid_Config` as for its other refusals. **Hosts check:** nothing.

### A TLS server's handshake timeout is reported as Handshake_Timeout

A `Server_Async_Conn` whose client sent nothing before `handshake_timeout` failed with `TLS_IO_Error.Handshake_Timeout` inside, but `tls.server_async_failure` and `tls.server_async_handshake_error` rewrote it into `Protocol_Error.Internal_Error`, so the root's `is_timeout` never saw the value its doc promised and a log blamed the server for a slow client. Both now return `IO_Error.Handshake_Timeout` (`TLS_IO_Error.Handshake_Timeout` at the root), and `is_timeout` is true for it. **Hosts check:** a log or test that matched `Internal_Error` for a handshake that timed out.

### A HelloRetryRequest with a 1024-byte cookie and a key_share is accepted

`MAX_HELLO_RETRY_REQUEST_SIZE` counted the cookie's bytes but not the cookie extension's six framing bytes, so a HelloRetryRequest that carried a key_share and a cookie between 1019 and 1024 bytes, both within the documented limits, was refused as `Retry_Cookie_Oversized`. The constant now counts the framing (`MAX_RETRY_TRANSCRIPT_SIZE` and `MAX_SERVER_HELLO_MESSAGE_SIZE` follow); a `Conn` and an `Async_Conn` grow by those six bytes. **Hosts check:** nothing.

### The TLS server sends no NewSessionTicket to a client that did not offer psk_dhe_ke

A server with `Server_Handshake_Config.tickets` issued a NewSessionTicket after every SHA-256 handshake, including to a client whose ClientHello carried no `psk_key_exchange_modes` or listed `psk_ke` alone, which cannot use the ticket: RFC 8446 section 4.2.9 says a server SHOULD NOT send one, and Go's server does not. Such a handshake now completes without resumption state (no ticket is built, sealed or queued). The TCP client sends `psk_dhe_ke` when `remember_tickets` is set and the QUIC client always does, so a client of this library that stores tickets still gets them. **Hosts check:** a test whose synthetic ClientHello expects a ticket adds `psk_key_exchange_modes` with `psk_dhe_ke`.

### session_cache_put keeps a session that is the cache's own slot

`session_cache_lookup` returns a pointer into the cache. Putting that pointer back (a `Config.session` set from a lookup, with `client_session_cache` on the same cache, after a NewSessionTicket) cleared the slot before copying it and stored the cleared struct, so the new ticket was lost and every later connection to that name did a full handshake. The put now leaves such a slot as it is and only marks it most recent. **Hosts check:** nothing.

### A refused NewSessionTicket leaves Config.session as it was

With `Config.session` set and `remember_tickets` on, a NewSessionTicket the client refuses (lifetime 0, which RFC 8446 section 4.6.1 says to discard; a lifetime over seven days; a malformed body) left the session's ticket alone but still relabelled it with this connection's `verified`, `peer_not_after`, `roots_identity`, client identity and ALPN, and put it in `client_session_cache`. A session an `insecure_skip_verify` connection had stored could so become `verified` and be resumed by a verifying connection. A refused ticket now changes nothing: the session keeps the labels of the connection that stored it and is not put in the cache. **Hosts check:** nothing.

### Early data offered to a server that negotiated TLS 1.2 is rejected, not lost

A `Conn` that offered a PSK with early data and met a server that negotiated TLS 1.2 (the `Compatible` offer's fallback) recorded neither acceptance nor rejection, so `connection_early_data_apply` and `connection_early_data_fallback` both returned `.Refused` and the caller's one effect for the handshake never ran. A TLS 1.2 ServerHello now records the rejection (RFC 8446 section 4.2.10: a server that ignores `early_data` rejects it), so `apply` returns `.Deferred` and `fallback` runs the effect, as after any other rejection. **Hosts check:** nothing.

### Connection_State.cipher_suite is zero after the TLS 1.2 fallback; the TLS 1.2 suite is tls12_cipher_suite

`tls.Connection_State.cipher_suite` is a `Cipher_Suite`, the enum of the TLS 1.3 suites, whose tables (`CIPHER_SUITE_HASH`, ...) are indexed by every member. After a `Conn` fell back to TLS 1.2 it carried 0xc02b or 0xc02f, outside the enum, so indexing a table with it read out of bounds. It is now zero when `version` is `TLS12_VERSION`, and the new field `tls12_cipher_suite` (`u16`: `TLS12_ECDHE_RSA_AES128_GCM_SHA256` or `TLS12_ECDHE_ECDSA_AES128_GCM_SHA256`) carries the TLS 1.2 suite. `Async_Conn` and `Socket` never negotiate TLS 1.2 and are unchanged. **Hosts check:** code that read `cipher_suite` after a TLS 1.2 handshake reads `tls12_cipher_suite`.

### A TLS 1.2 HelloRequest no longer ends the connection

A `Conn` that fell back to TLS 1.2 and received a HelloRequest (a server asking to renegotiate) failed the read with `Invalid_Post_Handshake` and a decode_error alert. The client never renegotiates, and RFC 5246 section 7.4.1.1 lets it ignore the request: a HelloRequest (type 0, empty body) is now dropped and the read goes on to the record behind it, as Go's client declines without ending the connection. Any other handshake message after the handshake still fails with `Invalid_Post_Handshake`. **Hosts check:** nothing, unless a test expected the failure.

### QUIC CRYPTO_ERROR codes for a refused HelloRetryRequest or key_share follow RFC 8446

The QUIC bridge reused the TCP Socket's alert table, which mirrors upstream's client. `tls.quic_hello_retry`, `tls.quic_client_hello_retry`, `tls.server_hello_decode` and the key-schedule mapping behind `tls.quic_handshake_secrets` and `tls.quic_crypto_error` now answer as RFC 8446 sections 4.1.4 and 4.2.8 say: a retry that asks for a group the hello already shared or never listed, a retry that would change nothing, a ServerHello whose group is not the retry's or was not offered, and a share of the wrong size are `Protocol_Error.Illegal_Parameter` (CRYPTO_ERROR 0x12f; they were `Unexpected_Message` 0x10a or `General_Error` 0x175), and a second HelloRetryRequest is `Unexpected_Message` (0x10a; it was `Handshake_Failure` 0x128 from the key schedule). The Socket's TCP alerts are unchanged. **Hosts check:** a log or test that matched the old codes.

### quic_application_secrets_mutual reports the cause of a refused ServerHello

`tls.quic_application_secrets_mutual` answered any ServerHello it refused with `Handshake_Error.Malformed_Message` (decode_error), whatever the cause, and an allocation failure while building the client's flight with `Key_Derivation_Failed` (internal_error). It now returns the decode's own cause, as `quic_handshake_secrets` does (so a group other than the retry's is `Illegal_Parameter`), and the allocator's own `Allocator_Error`, which `quic_crypto_error` reports as internal_error as before. **Hosts check:** nothing, unless a test matched `Malformed_Message` for that call.

### A connection the kernel gave up on reads as Timeout, not as a clean close

`tcp_transport`, the TCP transport under `tls.dial` and the sync `Conn`, took ETIMEDOUT from recv (`net.TCP_Recv_Error.Timeout`, the kernel giving up on retransmission to a vanished peer) for the expiry of a stale receive timeout: with no deadline the read cleared the socket's timeout, waited and read again, so the failure surfaced as `Connection_Error.Peer_Closed`; with a deadline it was reported as that deadline's timeout. Only EAGAIN (`.Would_Block`), which is how the deadline's receive timeout expires, is handled that way now; ETIMEDOUT is returned as `net.TCP_Recv_Error.Timeout` at once, which `is_timeout` recognises. **Hosts check:** nothing.

### A QUIC failure before Handshake keys still sends a CONNECTION_CLOSE

A connection that failed before its Handshake space was armed (a server refusing the client's first Initial, say) closed its model at once and sent nothing, so the peer retried until its idle timeout. RFC 9000 section 10.2.3 has a server send its close in an Initial packet in that case. `fail` now leaves one CONNECTION_CLOSE pending whenever the model is open and `pump` seals it in the highest space with keys, Initial included. The bytes of an authenticated datagram whose packet is refused now count toward the server's address validation budget (section 8.1), as the model already counted admitted ones, so the close fits within the anti-amplification limit. **Hosts check:** a host that stops stepping a connection the moment `ingest` reports a failure, without one more `pump`, still sends nothing; one that pumps a failed connection, as the HTTP/3 listener does, now sends the close.

### `quic.peek_post_handshake` withholds a partial message header

`peek_post_handshake` offered every contiguous byte of the Application-level CRYPTO stream, a one- to three-byte start of a TLS handshake header included. A caller that consumed such a start left the type check behind it (`post_handshake_check` reads the type and length from the buffer), so a later KeyUpdate or any other forbidden message was never refused. The bytes of a message whose four-byte header is not whole are now held back until it is; `consume_post_handshake` past them is `.Invalid`, as for any byte not offered. The HTTP/3 client only ever consumed whole messages and sees no change. **Hosts check:** a direct consumer that read partial headers now waits for the fourth byte.

### A Handshake-space ACK Delay adjusts the QUIC RTT sample

The ACK Delay of an ACK in the Handshake packet number space was dropped, so a peer that reported the time it held the acknowledgement inflated `smoothed_rtt` and the PTO for the rest of the handshake. RFC 9002 section 5.3 excuses only the Initial space's delay; a Handshake or 1-RTT frame's is now subtracted, within the usual bounds (never below `min_rtt`, capped at the peer's `max_ack_delay` once the handshake is confirmed). **Hosts check:** nothing.

### More QUIC connection-ID retirements than tracked are CONNECTION_ID_LIMIT_ERROR

A peer whose Retire Prior To jumped past the sixteen retirements this endpoint tracks (`CID_CONTROL_SLOTS`, at least twice the `active_connection_id_limit` of 4 it advertises) closed the connection with PROTOCOL_VIOLATION (0x0a). RFC 9000 section 5.1.2 names that case CONNECTION_ID_LIMIT_ERROR (0x09), which the connection now sends, with the reason `connection id limit` already used for too many active IDs. **Hosts check:** nothing, unless a log matched the code.

### STOP_SENDING for a fully acknowledged QUIC stream resets nothing

A peer's STOP_SENDING for a stream whose FIN this endpoint had already seen acknowledged (the sending part in "Data Recvd", RFC 9000 section 3.1) armed a RESET_STREAM and marked the stream reset, so a stream the application saw complete turned into a reset one. No RESET_STREAM is owed from that state (section 3.5): the frame is now noted (`Buf.stop`, `received_stop_error`) and nothing else changes. A FIN sent and not yet acknowledged is still reset, as before. **Hosts check:** nothing.

### ChaCha20 header protection takes every sample counter

A ChaCha20-Poly1305 packet whose header-protection sample began with `ff ff ff ff` was refused with `Header_Protection_Failed` and dropped, one packet in 2^32: the first four sample bytes are the ChaCha20 block counter, and every value names a valid block (RFC 9001 section 5.4.4). The mask is now computed for that block like any other. No TLS suite the capsule offers today reaches it. **Hosts check:** nothing.

### QUIC keeps the previous read keys for three PTOs after a key update

After the peer's key update, the generation its first new-phase packet replaced was dropped at once, so a packet the peer sent under the old keys that arrived behind the update failed authentication, counted toward the AEAD integrity limit and was retransmitted after a loss event. The 1-RTT read keys now retain the previous generation's packet key and IV (`quic.Packet_Keys.prev_key`, `prev_iv`, `has_prev`, and `phase_from`, the lowest packet number opened under the current phase): a packet with the other key phase and a lower number opens with them (RFC 9001 section 6.5); one with a higher number is never tried against old keys (section 6.4). The connection discards them three PTOs after the update, or when the next update arrives; new `quic.packet_keys_discard_previous` does so by hand. Write keys retain nothing. **Hosts check:** nothing.

### Every ACK frame in a QUIC packet counts

Only the first ACK frame of a packet was applied; later ones were validated and dropped, so a packet acknowledged only by a second frame (a peer that splits its ranges over several frames, RFC 9000 section 13.2.4, or sends ACK and ACK_ECN together) stayed in flight, was declared lost at the packet threshold and retransmitted, with a congestion event each time. `quic.parse_frames` now merges the ranges of every ACK frame into `Parsed.ack_ranges` (descending, disjoint; runs that overlap or touch are joined) and takes `ack_delay`, `ack_largest` and `ack_smallest` from the frame that acknowledges furthest, keeping ECN counts an earlier frame reported. **Hosts check:** nothing.

### QUIC refuses 1-RTT-only frames in Initial and Handshake packets

A peer that put HANDSHAKE_DONE, NEW_TOKEN or an application CONNECTION_CLOSE (0x1d) in an Initial or Handshake packet was obeyed: a client discarded its Handshake keys on a HANDSHAKE_DONE the server could not legitimately have sent before reading the client's Finished, and then idled out, or reported an application close the peer never made. Those frames belong to 1-RTT packets alone (RFC 9000 section 12.4, Table 3), so `quic.ingest` now fails the connection with PROTOCOL_VIOLATION (section 12.5), as it already did for stream and flow-control frames below 1-RTT. A transport close (0x1c) is still taken at every level. **Hosts check:** nothing; only a non-conforming peer sees the difference.

## v0.12.0

`v0.12.0` carries every section below, down to the `v0.11.0` heading, so a consumer moving its pin from `v0.11.0` to `v0.12.0` needs all of them. The sections run newest first.

### A TLS listener answers a plaintext HTTP request with a 400

A client that sent plaintext HTTP to a TLS port (an `http://` URL on 443, say) got an unexpected_message alert and a close, which it shows as a garbled response or a reset. When the first bytes where the ClientHello was due are an HTTP request line (a method and a space, or a long method's first five letters), `Server_Async_Conn`, and so `accept_tls` and the unified `Server`, now writes `HTTP/1.0 400 Bad Request` with the body `Client sent an HTTP request to an HTTPS server.` in place of the alert, and closes, as Go's net/http does. The handshake still fails: the cause is new `tls.Record_Error.Plaintext_HTTP`, which `server_async_failure` reports as `Protocol_Error.Unexpected_Message`, as before. Other bytes that are not TLS still get the alert. **Hosts check:** nothing, unless a log or a test matched the alert for this case.

### The HTTP/3 client keeps a closed lane until it drains

A pool lane that closed its connection (a protocol error it found in the server's input, a graceful close, a transport failure) sent one CONNECTION_CLOSE and never read its socket again, so when that packet was lost the server waited out its idle timeout; a lane whose transport failed sent nothing. A lane in that state now keeps it until `quic.drain_complete` (RFC 9000 section 10.2): each pool service turn (`pool_maintain`, which every admission but a `reuse_only` one runs) reads at most `CLIENT_DRAIN_DATAGRAMS` of its datagrams without waiting (a blocking lane's socket is made non-blocking) and sends the retained close on the server's 1st, 2nd, 4th, ... datagram (section 10.2.1), then gives back the lane's socket and transport once the closing period (three probe timeouts) ends. A closing lane never holds up a live one: it still counts as retired, and a new request takes a free slot first and the closing lane's slot only when none is free. A lane held by an exchange is serviced once its holder releases it. A failed transport's own CONNECTION_CLOSE now goes out (`client_close_application`). A standalone `Live` does the same: `live_step` answers the peer while the closing period lasts and returns true until it ends. New names: `client_closing`, `client_closing_service`. **Hosts check:** a loop that steps a standalone `Live` while `live_step` returns true now runs for the closing period after the connection ends; one that stops at `dead` is unchanged.

### The HTTP/3 client answers a HelloRetryRequest

The HTTP/3 client's ClientHello listed X25519 alone and refused a HelloRetryRequest, so a server that takes only P-256 or P-384 ended the handshake with handshake_failure, though a TLS 1.3 client must handle a retry (RFC 8446 section 4.1.4). It now lists X25519, P-256 and P-384 with one X25519 share, as the TCP client does, and answers a retry with a second ClientHello on the Initial CRYPTO stream (RFC 9001 section 4.1): a share of the group asked for in place of the first, the retry's cookie, no early_data (RFC 8446 section 4.2.10: the server rejects 0-RTT after a retry), and for a resumption offer a fresh ticket age and binder. Its keys derive over message_hash, the retry and the second ClientHello. A second retry is unexpected_message.

`shared:async/tls` and `shared:async/quic` gain what the client uses, all defaulted so existing calls compile: `tls.quic_hello_retry`, `tls.quic_client_hello_retry`, `tls.Quic_Hello_Retry` and a `retry` parameter on `tls.quic_handshake_secrets` and `quic.handshake_accept_client_hello`, a `retry_transcript` parameter on `tls.quic_application_secrets_mutual` and `tls.server_hello_decode`, the field `quic.Handshake.retry_transcript`, and `Server_Handshake_Config.curve_preferences` (`[]ecdh.Curve`, empty keeps the offer's groups), which makes a server prefer the curves listed, at the cost of a retry for a client that shared another. `tls.client_hello_encode` lists the three groups. **Hosts check:** a positional `Server_Handshake_Config{…}` literal needs the new sixth value; a test that compared the QUIC ClientHello byte for byte sees the longer supported_groups.

### The unified client takes Connection: close/keep-alive and Transfer-Encoding: chunked out of a request instead of failing

A request carrying `Connection: close` (or `keep-alive`) or `Transfer-Encoding: chunked`, as code shared with an HTTP/1.1 client often sets, failed `client_exchange_begin` (or its first call) with `.Invalid_Config` (`.Reserved_Header`) on every protocol. `client_exchange_begin` now takes a `Connection` field whose members are all `close` or `keep-alive`, and `Transfer-Encoding: chunked`, out of the request on every protocol, as Go's transport does: HTTP/2 and HTTP/3 forbid them, and the HTTP/1.1 exchange writes its own framing. `close` keeps its meaning over HTTP/1.1 (the exchange sends `Connection: close` and its connection is not reused); over HTTP/2 and HTTP/3 it is dropped. Any other connection field is refused as before. The protocol-level exchanges (`h1_exchange_begin`, `h2_exchange_begin`, `h3_exchange_begin`) are unchanged. **Hosts check:** nothing.

### Range requests offer no coding, and a 206 is never decoded

With `decode` set, the client advertised its codings on every request, Range requests included, and ran the decoder on a 206, which carries a slice of the coded representation that cannot be decoded alone (RFC 9110 section 15.3.7), so resumable downloads failed `Content_Decoding_Failed`. Now a request with a `Range` field offers `identity` alone over HTTP/1.1 and no `accept-encoding` over HTTP/2 and HTTP/3 (as Go's transport), and a 206 passes through as sent (`coding` `.Identity`) on every protocol, so a caller that sets its own Accept-Encoding on a range still gets exact bytes. **Hosts check:** nothing, unless a caller decoded 206 bodies by relying on the client.

### A caller's Accept-Encoding turns automatic decoding off, on every protocol

A request that carried its own `Accept-Encoding` failed `.Reserved_Header` over HTTP/1.1, but over HTTP/2 and HTTP/3 went out and the client still decoded whatever matched `decode`. Now, on every protocol, the caller's field is sent as given (the client adds none) and the response is read as sent (`coding` `.Identity`), as Go's transport does. HTTP/2 and HTTP/3 also pass codings stacked over two `content-encoding` fields through undecoded, as HTTP/1.1 already did. `v1.reserved_header` no longer names `Accept-Encoding`; `v1.request_header_size_connection` counts no Accept-Encoding field for an empty `accept_encoding`; new `http.request_coding_fields` reports a request's own Accept-Encoding and Range. `Content-Encoding` stays in the response headers after decoding: `coding` says whether the body was decoded. **Hosts check:** a caller that sets Accept-Encoding and relied on decoding over HTTP/2 or HTTP/3 now gets the coded bytes.

### A coded response with an empty body reads as empty

A response labelled `Content-Encoding: gzip` (or `br`) whose body has no octets (Content-Length 0, an empty chunked body, a close right after the head, or END_STREAM on HTTP/2 and HTTP/3) failed the read with `Content_Decoding_Failed` (`.Truncated`) when the client decoded that coding. CDNs send this shape; it now reads as an empty body (`.EOF` at once, `coding` still names the coding), as Go's transport reads it, on HTTP/1.1, HTTP/2 and HTTP/3. A coded body cut short after its first octet still fails `.Truncated`. `Body_Decoder` itself is unchanged. **Hosts check:** nothing, unless a caller relied on the failure.

### HTTP/1.1 head limits reach 64 KiB, the client takes 64 KiB heads by default, and trailers follow the head's bounds

Real sites send Set-Cookie and CSP heads past 16 KiB, which the HTTP/1.1 client refused, and neither side could be configured above `HTTP_MAX_HEADER_SIZE` (16 KiB) and `HTTP_MAX_HEADERS` (128). New ceilings `HTTP_MAX_RECEIVED_HEADER_SIZE` (64 KiB) and `HTTP_MAX_RECEIVED_HEADERS` (256) bound what a received head may be configured to take:

| Setting | Was | Now |
| --- | --- | --- |
| `H1_Server_Config.max_head_bytes` | default 8 KiB, at most 16 KiB | default 8 KiB, at most 64 KiB |
| `H1_Server_Config.max_headers` | default 128, at most 128 | default 128, at most 256 |
| `H1_Server_Config.max_header_value_bytes` | absent | **new**: one field value's octets, as Cowboy's `max_header_value_length`; zero leaves only `max_head_bytes` (as before), above it 431 |
| `H1_Exchange_Config.max_head_bytes` (`Client_Config.http1`) | default and at most 16 KiB | default and at most 64 KiB; the exchange's input buffer is this size |
| A chunked body's trailer section | fixed 8 KiB and 32 fields, lines at most 1 KiB, 400 above them | the head's bounds (`max_head_bytes`, `max_headers` on the server; `max_head_bytes` and 128 fields on the client), lines as long as the section; the server answers a section past them 431, as Envoy does |

`v1.response_header_decode` and `request_head_decode` take heads up to the new ceiling (their callers bound them further), and `v1.chunk_decoder_init` takes the trailer bounds as optional arguments (defaults `CHUNK_TRAILER_LIMIT`, `CHUNK_TRAILER_COUNT_LIMIT`), reporting a bound broken by the section in `Chunk_Decoder.trailers_oversized`. **Hosts check:** server defaults are unchanged; a host that wants larger request heads raises `max_head_bytes`. A client exchange now allocates a 64 KiB input buffer by default: set `http1.max_head_bytes` to keep 16 KiB.

### The HTTP/1.1 client refuses a 101 without Upgrade and Connection: upgrade

A requested upgrade answered with 101 was accepted even when the response had no `Upgrade` field or no `Connection: upgrade`, both of which a server MUST send (RFC 9110 section 7.8). Such a 101 now fails the exchange with `{.Network_Error, Protocol_Failed}` and `.Invalid_Header`, as Gun does; an unrequested 101 still fails with `.Invalid_Status`. **Hosts check:** nothing for a conforming server; which protocol the Upgrade field names stays the caller's to check.

### The client keeps an HTTP/1.1 connection whose unread response body already arrived

`client_exchange_destroy` aborted the connection of any HTTP/1.1 response the caller had not read to its end, so a client that skipped error bodies paid a new handshake for every one. New `H1_Exchange_Config.max_drain_bytes` (`Client_Config.http1`): zero is `H1_DEFAULT_MAX_DRAIN_BYTES` (256 KiB, Go's `maxPostCloseReadBytes` and the server's own bound), `H1_DRAIN_OFF` never drains, any other negative value or one over `HTTP_MAX_BODY_SIZE` is `.Invalid_Config`. On destroy the client reads and discards what already arrived of a Content-Length or chunked body, up to that bound, and keeps the connection when the body ended there; it does not wait for more. A larger remainder, a body that ends at the close, a cancel or a failure aborts the connection as before. **Hosts check:** nothing to change; set `max_drain_bytes = H1_DRAIN_OFF` to keep the old behaviour.

### An HTTP/1.1 handler that holds a request learns when its client leaves, and response_deadline bounds it

While a handler held a request (a long poll, `h1_request_defer` work) the HTTP/1 server watched nothing on the connection, so a client that closed was noticed only at the handler's own event, the shutdown or the first failed write, and dead long polls piled up. `response_deadline` also did nothing over HTTP/1.1. Now, once the request's body was read and no next request is buffered, the server watches the Stream: a close (`.EOF`, `h1_server_failure` `.Unexpected_EOF`) or a reset ends the request at once, the handler running once more with `request.closed` and `request.reset` set, as Go's background read and Cowboy do. Bytes of a pipelined request end the watch and stay buffered. A client that half-closes after its request (a FIN, legal in HTTP/1.1) is taken as gone, as Go takes it. New `h1_response_deadline(c, deadline)`, which `response_deadline` calls for an HTTP/1.1 request: at the deadline a request not yet answered gets `503 Service Unavailable` and the connection closes, and a response that began is cut off (the Stream aborted); the request closes with `.Deadline_Exceeded`. **Hosts check:** a handler that held requests after their client left now gets its closed call sooner; a client that half-closes and waits for the answer must keep its write side open.

### An overlong HTTP/1.1 method is answered 501

A request line that fills `max_head_bytes` without a CRLF was answered 414 URI Too Long whatever it held. When it holds no SP yet, what overflowed is the method, and RFC 9112 section 3 asks for 501 for a method longer than any the server implements: the server now answers `501 Not Implemented` and closes (Cowboy answers the same). A long target still gets 414. **Hosts check:** nothing to change.

### The HTTP/1.1 client reads a response with both Transfer-Encoding and Content-Length as chunked

A response carrying `Transfer-Encoding: chunked` and `Content-Length` failed with `.Conflicting_Framing`. RFC 9112 section 6.3 says Transfer-Encoding overrides Content-Length, so the client now reads the body as chunked and drops the Content-Length field from the response's headers, as Go and Gun do. The server still answers a request with both 400. **Hosts check:** nothing to change.

### A Connection list the HTTP/1.1 client cannot read closes the connection instead of failing

A response whose Connection field had a member that is not a token (`Connection: keep-alive, @invalid`) failed the exchange with `.Invalid_Header`. The client now delivers the response and does not reuse the connection after it (`v1.response_reuse_allowed` returns false without an error), as Go and Gun do. The server ignores empty members (`Connection: upgrade,`, `Connection:`), which it took as a reason to close, and still closes after a request with a member that is not a token (RFC 9110 section 5.6.1). **Hosts check:** nothing to change.

### A bad HTTP/1.1 request line is answered at its CRLF

The HTTP/1 server parsed nothing until the blank line that ends the head, so a peer that sent `GARBAGE\r\n` and stayed silent held the connection until `head_timeout` and got 408. The request line is now checked as soon as its CRLF arrives (`v1.request_line_decode`, also used by `request_head_decode`): a malformed line or target gets 400, an unsupported version 505 and CONNECT 501, then the connection closes, as Go and Cowboy do (RFC 9112 section 2.2). **Hosts check:** a host that counted 408s from scanners sees 400s instead; nothing to change.

### HTTP/1.2 through HTTP/1.9 are processed as HTTP/1.1

RFC 9110 section 2.5: a recipient SHOULD process a message with a higher minor version as the highest minor version it conforms to. The HTTP/1 server answered `GET / HTTP/1.2` with 505 and the client refused `HTTP/1.2 200 OK` with `.Invalid_Status`. The server now serves such a request as HTTP/1.1 and answers `HTTP/1.1`; the handler sees the version as sent in `request.version` (`v1.Request_Head.version`). The client reads such a response as HTTP/1.1, and its `version` is `"HTTP/1.1"`. HTTP/0.9, HTTP/2.0 and other majors keep their 505 or `.Invalid_Status`. **Hosts check:** a handler that compares `request.version` with `"HTTP/1.1"` should treat any version other than `"HTTP/1.0"` as 1.1.

### An HTTP/1.1 response with status 600-999 reaches the caller

RFC 9110 section 15 says a client SHOULD process a status outside 100..599 as a 5xx. The HTTP/1.1 client failed the exchange with `.Invalid_Status` on a three-digit 600-999; it now delivers the response with its code as sent, framed like any 5xx (`v1.response_header_decode`, `v1.response_reuse_allowed` take 100-999). 000-099 and anything but three digits still fail. **Hosts check:** a caller that switches on the status sees codes above 599 and should treat them as server errors.

### One request-target rule for HTTP/1.1, HTTP/2 and HTTP/3

`http.request_target_valid` is the one check of a request's path and query on the three protocols: printable ASCII (0x21-0x7E) passes except `#`, and `\` passes only after the first `?`; SP, control octets, DEL and any octet at or above 0x80 are refused. `%` is an ordinary octet (`/100%`, `%GG` pass), and the target stays undecoded, so `%00`, `%2F` and `%2E` reach the handler as written. HTTP/1.1 used to refuse only SP, controls, DEL and `#`: a raw `\` in the path (`GET /a\b`) or a raw UTF-8 or Latin-1 byte in the target is now answered 400 and the connection closes (RFC 9112 section 3.2). **Hosts check:** a handler that took raw non-ASCII paths over HTTP/1.1 no longer sees them; clients that percent-encode, as browsers and curl do, are unaffected.

### `h2_server_shutdown` sends two GOAWAY frames

`h2_server_shutdown` (and `server_shutdown` for its HTTP/2 connections) sent one GOAWAY with the last request processed, so a request the client sent in the same round trip came back not processed. It now takes RFC 9113 section 6.8's two steps, as Cowboy and Envoy do: GOAWAY (NO_ERROR) with 2^31-1 and a PING, then, once the client answered the PING, GOAWAY with the last request processed; requests that arrive in between are served. A client that never answers the PING holds the final GOAWAY until the shutdown's deadline or close_timeout. An idle or aged connection (`max_connection_duration`) and the answer to a client's GOAWAY keep the single GOAWAY. **Hosts check:** a client sees two GOAWAY frames on a graceful shutdown; nothing to change.

### A stalled HTTP/2 request body is answered 408

When `H2_Server_Config.body_timeout` passed on a request whose body had stopped while nothing was answered yet, the stream was reset with CANCEL. The server now answers 408 (Request Timeout, RFC 9110 section 15.5.9) with END_STREAM, as Envoy and Cowboy do, then resets with NO_ERROR since the body is still open (RFC 9113 section 8.1); the handler's reads say `.Deadline_Exceeded` as before. Once a response head left, the response timeouts and their reset apply as before. **Hosts check:** a client sees 408 where it saw a reset with CANCEL; nothing to change.

### An oversized HTTP/2 request head is answered 431

A request whose head passed the server's `limits.header_list_bytes` or `limits.header_fields` had its stream reset with ENHANCE_YOUR_CALM: the client saw a reset with no explanation, where HTTP/1.1 answers 431 for the same request. When the HPACK decoder finished the section within its copy budget (it is decoded and dropped, so the compression context stays in step), the server now answers 431 (Request Header Fields Too Large) with END_STREAM, as Go does (RFC 9113 section 10.5.1), and resets with NO_ERROR when the client is still sending a body; the handler never sees the request. Trailers past the limits, and a block the decoder cannot finish, keep the reset. Below the root, `http2.Headers_Event` gained `oversized`: a server's request head arrives with it set and no fields, its stream open for the answer. **Hosts check:** nothing; such clients now get a status they can log.

### One list of fields that may not be trailers, on every protocol and both sides

A handler that put `set-cookie` (or `content-length`, `host`, `authorization`) in its HTTP/2 response trailers had it sent: the trailer path filtered only the connection fields. RFC 9110 section 6.5.1 says a sender MUST NOT generate a trailer field whose definition does not permit it there. The new `http.trailer_field_forbidden` names the fields that frame, route or authenticate a message or carry cookies (content-length, transfer-encoding, trailer, te, connection, content-encoding, content-type, content-range, host, location, max-forwards, cache-control, authorization, proxy-authorization, www-authenticate, proxy-authenticate, cookie, set-cookie), and every protocol uses it on both sides: `h2_respond_trailers` and `response_trailers` refuse such a field with `.Reserved_Header` and keep none of the list; `h2_exchange_finish` does the same for request trailers, as HTTP/1.1's `request_trailers_validate` (`v1.forbidden_trailer`, now the same list) already did; a received HTTP/2 trailer section that carries one is malformed (a stream error, PROTOCOL_ERROR), and HTTP/3's `trailers_check` (H3_MESSAGE_ERROR) gained cookie, connection and location. HTTP/1.1 gained te, content-range, max-forwards, cache-control and the proxy and www authentication fields. **Hosts check:** a handler that sent such a field as a trailer gets `.Reserved_Header`; send it in the head instead.

### Empty cookie crumbs are skipped on HTTP/2 and HTTP/3

The HTTP/2 and HTTP/3 servers join a request's cookie fields into one with "; " (RFC 9113 section 8.2.3, RFC 9114 section 4.2.1), and an empty field took part: `cookie: ""` reached the handler as an empty cookie, and the crumbs `a=1` and `""` joined to `a=1; ` with a trailing separator. An empty crumb is no cookie-pair (RFC 6265 section 4.2.1), so the join now skips it, and a request whose cookie fields are all empty reaches the handler with no cookie field, as Envoy does. **Hosts check:** nothing; a handler that parsed cookies no longer sees an empty pair.

### HTTP/2 client: a HEAD head with DATA, GOAWAY debug data, END_STREAM on the last DATA

Three changes to the HTTP/2 client, each as Go's transport behaves:

- A HEAD response has no content (RFC 9113 section 8.1.1). A server that sent DATA after the head reset the stream with PROTOCOL_ERROR and failed the exchange with `.Peer_Reset`; the head now reaches the caller as a success with an empty body, the DATA is discarded and the stream is still reset.
- The debug data of the server's GOAWAY, its first 256 octets, is kept for logs: the new `h2_client_peer_debug` returns it beside `h2_client_peer_code`. RFC 9113 section 6.8 gives it no meaning and says it may be sensitive, so log it with care.
- A request body of known length (`content_length` of `h2_exchange_begin` or `client_exchange_begin`) ends with the DATA frame that reaches the length, which carries END_STREAM; no empty DATA frame follows. Trailers after such a body are now `.Unsupported_Operation`, as on HTTP/1.1 (`h2_exchange_finish`, `client_exchange_finish`).

**Hosts check:** a caller that sends request trailers over HTTP/2 after a body of known length passes `content_length` -1 instead (trailers need a body of unknown length on every protocol now); nothing else to change.

### The HTTP/2 client takes a status from 600 to 999

A response whose `:status` was three digits from 600 to 999 was malformed to the HTTP/2 engine, so the exchange failed with PROTOCOL_ERROR. RFC 9110 section 15 says a client SHOULD process a status outside 100..599 as a 5xx, and RFC 9113 section 8.1.1 makes only a value that is not three digits malformed, so the engine now accepts any three digits from 100 to 999 (Go and Envoy do the same): the exchange's head carries the code verbatim and its body is framed as a 5xx's. Values below 100, and anything that is not three digits, stay malformed. The servers still refuse to send such a status. **Hosts check:** a caller that branches on `status` sees codes above 599; treat them as server errors.

### The HTTP/3 client takes 64 KiB response heads; HTTP/3 trailers follow the head bounds

The HTTP/3 client advertised SETTINGS_MAX_FIELD_SECTION_SIZE 8192 and held at most 64 response fields in 8 KiB, so a site sending larger Set-Cookie or Content-Security-Policy heads failed the exchange. It now takes up to 256 fields in 64 KiB (`H3_MAX_RESPONSE_HEAD_BYTES`, `http3.CLIENT_HEAD_BYTES` and `CLIENT_HEAD_FIELDS`) and advertises the bound; the new `H3_Pool_Config.max_head_bytes` (capsule `Client_Request.max_head_bytes`) lowers it, zero is 64 KiB, a negative value or one above it is `.Invalid_Config`. Received trailer sections had a fixed bound of 32 fields and 4096 octets on both sides; the client's now follow its head bound and the server's follow `max_request_fields` and `max_request_field_bytes` (128 fields, 16 KiB by default), so trailers the server refused before are now delivered. `trailers_check` takes the bounds as optional arguments; sent trailers keep `TRAILER_FIELDS` and `TRAILER_FIELD_BYTES`. **Hosts check:** each `http3.Client` (one per pool lane) grows from about 626 KB to about 904 KB and `http3.Client_Result` from about 26 KB to about 213 KB; a host that returns `Client_Result` on a small thread stack must allow for it.

### HTTP/3 graceful shutdown sends two GOAWAY frames

An HTTP/3 connection that began to shut down (server shutdown, `max_connection_duration`, the request idle limit, a client GOAWAY, a nearly full stream table) sent one GOAWAY naming the first request stream not yet admitted, so a request the client had sent before the GOAWAY reached it was refused with H3_REQUEST_REJECTED. The server now sends GOAWAY with the largest request stream ID first and keeps taking requests; one PTO after it went out, a second GOAWAY names the real boundary and later requests are refused (RFC 9114 section 5.2). An eviction, which closes at once, still sends the real boundary at once. The close that ends a drained connection no longer waits for the client to acknowledge that last GOAWAY. **Hosts check:** a client sees two GOAWAY frames, and requests arriving within one PTO of the first are now served instead of refused.

### The unified client sends an unprocessed HTTP/3 request again

A request the HTTP/3 server did not process, reset with H3_REQUEST_REJECTED or above the id of the server's GOAWAY, failed the `Client` exchange with `.Peer_Reset` and `client_exchange_not_processed` true, while HTTP/2 sent such a request once more. RFC 9114 sections 4.1.1 and 5.2 say it may be treated as never sent, so the `Client` now sends it once more under HTTP/2's condition (the caller pushed no body octet and no trailers, it was not cancelled or retried before): to `h3_pool` again, which opens a new connection when the old one is going away, or over TCP when HTTP/3 cannot begin. A graceful HTTP/3 server restart no longer shows as client errors. **Hosts check:** a host that retried such requests itself after `client_exchange_not_processed` now sees the error only when the second attempt also was not processed; `H3_Exchange` used directly is unchanged.

### The HTTP/3 server allows 100 request streams at once, configurable

An HTTP/3 connection advertised 16 concurrent request streams (`initial_max_streams_bidi`), fixed, so a browser loading many subresources over one connection got 16 at a time; RFC 9114 section 6.1 says at least 100 SHOULD be permitted. The new `H3_Listener_Config.max_request_streams` (capsule `http3.Live_Config.max_request_streams`) sets it: zero is `H3_DEFAULT_REQUEST_STREAMS` (100), at most `H3_MAX_REQUEST_STREAMS` (128). It also bounds the handlers one connection may have started and not finished, which was `H3_CONNECTION_HANDLERS` (16); that constant is now the default, 100. The capsule's `LIVE_STREAMS` is 144 (a slot for every stream at the largest setting), `http3.SERVER_REQUEST_STREAM_LIMIT` is 100, `http3.live_transport_parameters` takes the limit, and `quic.CONNECTION_STREAMS` is 152 (was 40), so every QUIC connection holds more stream records: an `http3.Live` or `http3.Client` is about 150 KiB larger. **Hosts check:** a host sized for 16 concurrent handlers per HTTP/3 connection sets `max_request_streams = 16` to keep that; memory per connection grows as above.

### The HTTP/3 server stops streams it will not read

A unidirectional stream of an unknown or reserved (grease) type was read and discarded to its end, keeping one of the connection's stream slots and the peer's stream credit until the peer sent FIN; a peer that never did could fill the slot table. The server now aborts reading such a stream with STOP_SENDING H3_STREAM_CREATION_ERROR (RFC 9114 section 6.2) and gives its slot back at once; what still arrives on it is dropped. A request the server refuses before reading it whole (431 for a field section over the bounds) used to have the rest of its upload drained; once the response's FIN is written the server now sends STOP_SENDING H3_NO_ERROR (RFC 9114 section 4.1), so the client stops uploading. **Hosts check:** nothing; a client that uploads to a refused request sees STOP_SENDING after the complete response, which async's own client and conforming clients already handle.

### A complete HTTP/3 response survives a later RESET_STREAM

A server that sent a whole response (HEADERS, DATA and FIN) and then RESET_STREAM, for example with H3_NO_ERROR after it stopped reading the request, could make the HTTP/3 client report `Peer_Reset` and drop a complete 200 when the reset arrived before the client had read the bytes: the QUIC transport discarded a stream's buffered data on any RESET_STREAM. RFC 9114 section 4.1 says a client MUST NOT discard a complete response because its request was terminated, and RFC 9000 section 3.2 lets a receiver whose stream holds every byte up to the FIN ("Data Recvd") deliver the data. The transport now ignores a RESET_STREAM in that state, so `quic.read` returns the data and the FIN and `quic.receive_reset` stays false; a reset that comes before the data is complete is delivered as before. The same holds for the HTTP/3 server: a request whose bytes and FIN all arrived is served even if the client resets its request stream afterwards. **Hosts check:** nothing; a client that saw sporadic `Peer_Reset` on complete responses now gets them.

### The HTTP/3 client accepts a status from 600 to 999

A response whose `:status` was three digits above 599 was malformed to the HTTP/3 client (H3_MESSAGE_ERROR) and failed the exchange. RFC 9110 section 15 says a client SHOULD process such a status as a 5xx, as Go and Envoy do, so a status from 600 to 999 is now a final response with content, handed to the caller verbatim (`Response.status` 600, for example). A status below 100 or not three digits stays malformed, and the server still refuses to send one. **Hosts check:** a host that branches on `status >= 500` sees such responses there; one that assumed `status <= 599` should allow up to 999.

### An extended CONNECT to a protocol other than websocket gets 501

A websocket route that received an HTTP/2 or HTTP/3 extended CONNECT whose `:protocol` was not `websocket` (`mqtt`, `webtransport`) answered 400. The request is well formed; the server does not implement the protocol it names, which RFC 9110 section 15.6.2 answers with 501 (Not Implemented), as Cowboy does. `websocket.upgrade_error_status(.Invalid_Protocol)` is now 501, so `server_websocket_accept` sends that. **Hosts check:** a log or test that counted such refusals as 400 sees 501.

### HTTP/3 accepts a QPACK table capacity setting at or above 2^32

A peer that advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` of 2^32 or more had its connection closed with H3_EXCESSIVE_LOAD, though RFC 9204 section 5 sets no upper bound on that value. The encoder needs the exact value to encode Required Insert Counts, so it could not be clamped; it is now kept whole: `v3.Encoder.peer_max_capacity` and `v3.Peer_Settings.qpack_max_table` are `u64`, and `v3.qpack_encode_required`, `v3.prefix_size` and `v3.prefix_write` take the maximum as `u64`. The table this endpoint uses stays `min(own capacity, peer's)`. **Hosts check:** nothing through `shared:async`; code that reads those `http/v3` fields converts from `u64`.

### The HTTP/3 server resends a lost CONNECTION_CLOSE

The transport keeps a CONNECTION_CLOSE for the closing period (three probe timeouts) and sends it again on the 1st, 2nd, 4th, ... datagram the peer sends (RFC 9000 section 10.2.1), but the listener freed a connection as soon as it ended, so a lost close left the client waiting out its idle timeout. The listener now keeps a connection it closed in its slot until `quic.drain_complete`, hands it the peer's datagrams and sends what it owes; its requests, TLS and QPACK state are released when it ends, as before, and a newcomer may take its slot. A connection whose transport failed (a protocol error in the peer's packets) now sends its transport CONNECTION_CLOSE too, where it sent nothing. The HTTP/3 client and a standalone `Live` do the same (see "The HTTP/3 client keeps a closed lane until it drains"). A connection the client closed is recorded with the peer's code (`reason` reads `peer close <code>`, `graceful` is set for NO_ERROR and H3_NO_ERROR) before any write is tried; its reason used to be the first stream write that failed because the transport drains (`control write`). **Hosts check:** nothing to change; `listener_occupied` and the per-address count leave closing connections out.

### An expired Retry token is refused with INVALID_TOKEN

An Initial that returned a Retry token the HTTP/3 server had issued but that had since expired was taken as tokenless: admitted below the Retry threshold, and otherwise sent a fresh Retry, which the client must ignore (RFC 9000 section 17.2.5.2), so it waited out its handshake timeout. The server now answers it at once with an Initial CONNECTION_CLOSE(INVALID_TOKEN) and admits nothing (section 8.1.2), without keeping any state; the replies of one token store are limited to `quic.RETRY_REFUSAL_BURST`, then `quic.RETRY_REFUSAL_PER_SECOND`, and dropped past that. A token that does not authenticate (another key, another address, another server) is still taken as absent. The new `quic.retry_token_refuse` writes the reply, and `quic.Retry_Token_Error` gains `.Limited`. **Hosts check:** a client that held a token past the store's `max_age` now fails at once and connects again without it; a `switch` over `Retry_Token_Error` needs the new case.

### QUIC ACK frames carry every range received

An ACK frame acknowledged only the newest run of packets, so after a gap the packets below it were acknowledged only by earlier ACKs; when those were lost the peer declared the packets lost and sent them again. Each ACK now carries every run the 64-packet receive window holds (RFC 9000 section 13.2.3), and ACKs still go out at once. `quic.encode_ack` takes an optional `ranges` argument for the runs below the first. **Hosts check:** nothing to change; fewer spurious retransmissions under reordering or loss.

### QUIC streams take turns on the wire

The QUIC sender scanned its stream records from the first every time it built a packet, so a long response in a low slot went out whole before any later stream sent a byte: on HTTP/3 a large download held back every response opened after it until its window or credit ran out. The scan now starts at the slot after the last one served (round-robin). Each packet still carries one stream's frame. **Hosts check:** nothing to change; concurrent HTTP/3 responses on one connection now progress together.

### `quic.reset_stream_with_error` resets a stream whose FIN is unacknowledged

`quic.reset_stream_with_error` (and `reset_stream`) returned `.Protocol` once the stream's FIN had been sent, so a stream whose last packet was lost could not be abandoned, though RFC 9000 section 3.1 allows a RESET_STREAM from Data Sent. It now resets such a stream: the RESET_STREAM goes out instead of the data's retransmission. It still returns `.Protocol` once every byte and the FIN are acknowledged, or when the stream was already reset. **Hosts check:** code that called it after a FIN and relied on `.Protocol` to mean "too late" now sends a reset; check `fin_acked` first if a finished stream must not be reset.

### The TLS client offers what Go's does; the TCP server takes all three suites

The Compatible offer behind every dial (`tls.Conn`, `tls.Async_Conn`, `dial_*`, the unified `Client` over TCP) listed three CertificateVerify schemes and the groups X25519 and P-256, sent an empty legacy session id and failed on a HelloRetryRequest that asked for a share of a group it listed. A server with an ECDSA P-384 key, an RSA key that signs only with PSS-SHA384/512, a certificate chain signed with PKCS#1 SHA-384/512, or one that takes only P-256 or P-384 ended the handshake with handshake_failure. The client now offers what Go's client does, with no option to set (RFC 8446 sections 4.1.4, 4.2.3, 4.2.7 and appendix D.4):

- signature_algorithms: ECDSA P-256 and P-384, RSA-PSS-RSAE SHA-256/384/512, Ed25519, and RSA PKCS#1 v1.5 SHA-256/384/512 for certificates (never accepted in a TLS 1.3 CertificateVerify);
- supported_groups X25519, P-256 and P-384, still with one X25519 share; a HelloRetryRequest for P-256 or P-384 gets a second ClientHello with a share of that group, and the ServerHello must then select it;
- middlebox compatibility mode: a random 32-byte legacy session id and one ChangeCipherSpec before the client's encrypted flight, as the Socket facade already sent;
- the TLS 1.2 fallback of `tls.Conn` takes the same lists: an ECDHE share over P-384, an ECDSA P-384 key (signing with SHA-256 or SHA-384) and RSA signatures with SHA-384 or SHA-512.

The QUIC ClientHello lists the same CertificateVerify schemes, and the same groups with one X25519 share (see "The HTTP/3 client answers a HelloRetryRequest"). A TCP server (`accept_tls_*`, `tls.Server_Async_Conn` with the default `Server_Offer`) takes TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256 as well as TLS_AES_128_GCM_SHA256, the first of the client's list it supports (section 9.1 SHOULD); a QUIC ClientHello, which carries quic_transport_parameters, keeps AES-128-GCM. **Hosts check:** a test that compares a ClientHello byte for byte, or expected an empty session id, sees the new lists and the 32-byte id; a server that logged the suite may now see AES-256-GCM or ChaCha20-Poly1305 from clients that prefer them.

### A TLS server's CertificateRequest lists every scheme it verifies

A server with `client_auth` set asked for a client certificate with signature_algorithms {rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256, ed25519} only, and refused a CertificateVerify under any other scheme, so a client whose key is ECDSA P-384 or whose RSA key signs only with PSS-SHA384 or PSS-SHA512 had nothing to send. The CertificateRequest now lists every TLS 1.3 scheme the server verifies (ECDSA P-256 and P-384, RSA-PSS-RSAE SHA-256/384/512, Ed25519) and adds signature_algorithms_cert with those and RSA PKCS#1 v1.5 SHA-256/384/512 for the client's chain (RFC 8446 sections 4.2.3 and 4.3.2), as Go's server does; a CertificateVerify under any listed scheme is verified. The certificate_authorities extension is not sent (docs/roadmap.md). **Hosts check:** nothing; a client that held several certificates may now pick a P-384 or PSS one where it sent none.

### The TLS client tells the server why it gave up

A dial's TLS client (the Compatible offer of `tls.Conn` and `tls.Async_Conn`, so every `dial_*` and the unified `Client`) closed the connection without an alert when it refused the server's certificate, Finished, ServerHello or a record, so the server saw a bare EOF. RFC 8446 section 6.2 says an implementation SHOULD send the fatal alert, and Go's client does. The client now sends it, as the Socket facade already did: during the handshake the alert of the failure (plaintext before the handshake keys, sealed after them; under the TLS 1.2 keys once its ChangeCipherSpec went out), and on an established `Async_Conn` a sealed alert for a record that does not open (bad_record_mac), an unexpected record (unexpected_message) or a malformed post-handshake message, before the close. An alert the server sent is not answered, and nothing is sent behind a write already under way. **Hosts check:** nothing on the client; the server's logs now name the alert (bad_certificate, decrypt_error, ...) where they showed an EOF.

### A TLS server reads an IP literal or invalid SNI as no SNI; '_' is a name byte

The TLS server aborted the handshake with decode_error when the ClientHello's server_name held an IP literal, `_`, a trailing dot or any byte outside letters, digits and `-`. RFC 6066 section 3 forbids a client to send an IP literal but gives the server no duty to abort, and some clients send one. The server now reads such a name as no SNI: the default certificate answers (the first, or `get_certificate`'s choice as with no SNI), `Client_Hello_Info.server_name` is empty and the handshake goes on, as Go and BoringSSL do. A name with `_` (`my_host.internal`, `_srv.example`) is a name: it is reported and selects the certificate. A malformed server_name extension is still refused. On the client, `Dial_TLS.server_name` and the dial's host may hold `_` too (RFC 2181 section 11), where they were refused with `Invalid_SNI_Hostname`. **Hosts check:** a `get_certificate` that refused clients without SNI now also sees the clients that sent an IP literal; nothing to change otherwise.

### WebSocket upgrades with Sec-WebSocket-Version 8 or 7 are accepted

The server refused an upgrade whose `Sec-WebSocket-Version` was not 13 with 426. Versions 8 and 7, the last hybi drafts, share the opening handshake and the framing of RFC 6455, and are now accepted as 13 is, over HTTP/1.1 and extended CONNECT; any other version is still refused with 426, whose `Sec-WebSocket-Version` field now lists `13, 8, 7` (RFC 6455 section 4.4). `websocket.upgrade_version_supported` names the rule, and `upgrade_request_fields_valid` follows it. The client still sends 13. **Hosts check:** a host that counted 426 refusals for version 8 or 7 clients sees those sessions open instead.

### A WebSocket text frame fails at its first invalid UTF-8 byte

A session checked a text frame for UTF-8 once the frame was complete, so a long frame whose first bytes were ill-formed was read and buffered up to `max_frame_bytes` before the session closed with 1007. The payload is now scanned as each chunk is copied in, and the session closes with 1007 at the first ill-formed byte, the rest of the frame unread (RFC 6455 section 8.1; Autobahn 6.4.3 and 6.4.4 now pass strictly). `websocket.message_receive` is the step a caller of `message_prepare` uses to scan a chunk; `message_finish` still scans whatever was not. **Hosts check:** nothing to change; `WS_Close.message` is `.Invalid_UTF8` as before.

### The Client bounds its queue of waiting requests

`Client_Config.max_queued` and `CLIENT_DEFAULT_MAX_QUEUED` (1024) are new. A request that found no free HTTP/2 stream and no idle HTTP/1.1 connection waited for one until its deadline, in a queue with no bound, so a burst of exchanges on one task grew memory without limit. Now `client_exchange_begin` refuses a request with `.Capacity` when it would wait while `max_queued` requests already do, as Envoy's `max_pending_requests` overflow does. Zero is the default; a negative value is `.Invalid_Config`. Requests a retry or an HTTP/3 fallback puts back in the queue were admitted before and are not refused; HTTP/3 exchanges do not count. **Hosts check:** a host that begins more than 1024 exchanges at once on one client (Saba's upstream under a burst) sees `.Capacity` for the excess; treat it as overload (a 503), or raise `max_queued`.

### Nameservers that all refuse a lookup report `DNS_Status.Server_Failure`, not a timeout

When every nameserver asked answered SERVFAIL or REFUSED, the family ended with `.Timeout`, and a dial reported `.Deadline_Exceeded`: a caller could not tell its deadline passing from the servers refusing. `DNS_Status` gains `Server_Failure` (a temporary failure of the servers, like Go's `DNSError.IsTemporary` without `IsTimeout`), and a dial or the Client now fails with `net.Resolve_Error.Unable_To_Resolve`; `stream_dns_status` gives `.Server_Failure`. A per-attempt timeout is still `.Timeout` and `.Deadline_Exceeded`. **Hosts check:** a host that retried on `.Deadline_Exceeded` from a dial, or on `DNS_Status.Timeout`, to cover refusing servers, also checks `.Server_Failure`; an exhaustive `switch` over `DNS_Status` needs the new case.

### A DNS answer over TCP with the TC bit is used

After a truncated UDP answer the resolver asks again over TCP; a TCP answer that also carried TC=1 ended the family with `.Truncated`. RFC 7766 gives TC no meaning over TCP and no transport is left, so the answer that arrived is now decoded, as Go and c-ares do. `.Truncated` stays for a TCP answer longer than `DNS_Workspace.rx` (2048 in a dial) and for a platform without TCP connect. **Hosts check:** nothing to change.

### A name with more addresses than the results hold resolves to the first of them

A DNS answer with more A or AAAA records than `DNS_Workspace.results` holds (16 in a dial) ended that family with `.Limit` and kept none of its addresses, so a large pool or a CDN name failed to dial when one family was asked. The family now keeps the first records, in answer order, and succeeds, as Go and c-ares return them all. When both families are asked, the first to answer leaves half of `results` to the other while that one has not answered. **Hosts check:** nothing to change; `.Limit` from a lookup now means the alias chain, the record count (64) or the query budget, not the number of addresses.

### The resolver asks for names with '_' and skips odd records off the alias chain

`begin_dns`, and so every dial and the Client, refused a name with `_` in a label (`_srv._tcp.example`, a URL host `my_host` that the URL check already accepts) as `.Invalid_Config`, and refused a whole answer as `Malformed` (then tried the next server) when any record, an authority or additional one included, had a byte outside letters, digits and hyphen in its owner name. RFC 2181 section 11 lets a label hold any byte; LDH is a host-name rule. Names asked for and CNAME targets now take `_` (as Go's resolver does), and a record whose owner is not a host name is checked for wire structure only and skipped: it never supplies an address. A CNAME target outside letters, digits, `-` and `_` is still Malformed. **Hosts check:** nothing to change; a dial to a `_` name now reaches DNS instead of failing with `.Invalid_Config`.

### A later or cleared deadline drops an expiry the reactor recorded

When the reactor timed out a socket wait, it recorded the expiry for that direction, and the next operation in that direction (`read`, `write`, `write_parts`, `accept`, `receive_udp`, `send_udp`, `wait_stream`, `wait_datagram`, `finish_connect`) returned `.Deadline_Exceeded` whatever deadline it passed, a later one or none included. An idle timer re-armed after activity seen in the same wake therefore failed once at the boundary. As with Go's `SetDeadline`, the expiry now stands only against a deadline no later than the one that fired: a later deadline, or none, drops it and the operation runs. An operation with the same deadline still reports the expiry once. **Hosts check:** a task that recomputes a relative deadline (`deadline_after(r, d)`) on every resume and relied on the next call to report the expiry now waits again instead; keep the deadline in the task's state and pass the same value until it fires.

### An HTTP/2 peer that answers no PING no longer holds the output back

A locally reset stream (a refused request, a response deadline, a cancel) keeps its RST_STREAM ahead of live output with a hold, then waits for a checkpoint, a PING or SETTINGS the peer acknowledges, before its metadata is retired. Resets recorded one after another each need a checkpoint of their own, and a peer that never read the connection acknowledged none, so once the few barrier slots were taken every later reset kept its hold for good: `output_flush` framed no DATA of any stream, nothing reached the socket, and the write-stall bound (`close_timeout`) could not arm. A server with `unproductive_frames = 0` flooded with GETs by such a peer kept the connection open indefinitely, its task resuming about ten thousand times a second to be refused a full send pool. The hold is now released once the RST_STREAM is queued, and the checkpoint waits for a slot without it; `h2_server_output` waits for the pool's room instead of yielding for it. Such a connection ends as its bounds say: the responses waiting for credit reach `response_idle_timeout`, the idle connection closes and its unread GOAWAY ends in `close_timeout`. **Hosts check:** nothing to change; `h2_server_stats` of a connection whose peer stopped reading shows far fewer resumes.

### HTTP/2 refuses any first frame but SETTINGS with PROTOCOL_ERROR

A peer whose first frame after the connection preface is not SETTINGS sends an invalid preface, a connection error of type PROTOCOL_ERROR (RFC 9113 section 3.4). Bytes that are no frame at all, such as a server answering a prior-knowledge client in HTTP/1.1, used to read as an oversized frame and end the connection with FRAME_SIZE_ERROR instead; the type is now checked first, on the server and the client. **Hosts check:** a host that logged `h2_server_failure` or `h2_client_failure` for such peers sees `Protocol_Error` where it saw `Frame_Size_Error`; nothing else changes.

### A request past an HTTP/2 GOAWAY is retried when the close comes with the GOAWAY

A server that sends GOAWAY and closes the connection at once could leave a request on a stream above the GOAWAY's last stream identifier failed as processed: when the close arrived in the same read as the GOAWAY, the connection closed before the engine's notice that the stream was not processed reached the exchange, so `h2_exchange_not_processed` was false and the unified `Client` did not send the request again. The exchange now says it was not processed whenever its stream is above the lowest last stream identifier the server's GOAWAY frames named (RFC 9113 section 8.7), and the `Client` retries it on a new connection by its usual rules. **Hosts check:** nothing; a request that failed with `.EOF` in that race now completes on a new connection.

### HTTP/2 `request_authority` gives the Host when a request has no :authority

An HTTP/2 request may name its authority with a Host field instead of `:authority` (RFC 9113 section 8.3.1, a translated request). The engine accepted it and checked the Host as the authority, but the server copied only `:authority`, so `request_authority` (and `H2_Request.authority`) was `""` for such a request while HTTP/1.1 gave the Host. It now gives the Host's value; with both present `:authority` stays, as before (the engine refuses a Host that differs from it). The Host field is still among the request's headers. **Hosts check:** a handler that routed by `request_authority` now sees the virtual host of such requests over HTTP/2; nothing to change.

### Host names take '_' and '~'; ports above 65535 are refused everywhere

`http.url_hostname_valid`, which checks an HTTP/1.1 Host field, an absolute-form target and a client URL, refused `_` and `~` in a label, so `Host: _dmarc.example` or `http://my_host/` was answered 400 or refused with `.Invalid_URL`, though RFC 3986 reg-name allows both and Go and Envoy accept them. Labels now take them; a label that starts or ends with `-`, an empty Host and an IPv6 zone ID stay refused. `http.field_authority_parse`, behind HTTP/2's and HTTP/3's `:authority` and Host checks, did not bound the port: `a:65536` reached the handler there while HTTP/1.1 answered 400. A port above 65535, leading zeros or not, now makes the request malformed (PROTOCOL_ERROR, H3_MESSAGE_ERROR). **Hosts check:** a handler that refused `_` itself may now see such hosts; nothing else changes.

### A 205 response with content is refused

RFC 9110 section 15.3.6 says a server MUST NOT generate content in a 205 (Reset Content) response, but `http.response_head_validate`, and so `exchange_respond` and the HTTP/1 encoders, refused a positive declared length only for 1xx and 204. A 205 with `content_length > 0` is now `.Invalid_Content_Length` as a 204 is; a 205 with length 0 or unknown length is unchanged. **Hosts check:** a handler that answered 205 with a body now gets the error from `exchange_respond` (or `response_respond`); send it with no content.

### Every final response carries a Date field

No response the servers sent had a `Date` field, although an origin server with a clock MUST send one in every non-1xx response (RFC 9110 section 6.6.1). HTTP/1.1, HTTP/2 and HTTP/3 responses now carry the current time as an IMF-fixdate (`Date: Sun, 06 Nov 1994 08:49:37 GMT`, `date` over HTTP/2 and HTTP/3), the servers' own error answers (400, 408, 413, 431, 501) and tunnel accepts included; a 100 Continue and a 101 carry none, and a handler that sets its own `Date` field keeps it. Over HTTP/1.1 it follows the status line. An HTTP/3 handler that fills all 63 fields a response may carry leaves no room for it, and that response goes out without one. The new `http.date_format` writes the form, and `v1.response_head_encode_profile` and `v1.response_stream_head_encode` take an optional `date` that they write the same way. **Hosts check:** a test that compares a whole response head byte for byte sees the extra line; a handler that already set `Date` is unchanged.

### The HTTP/1 client unfolds obs-fold in a response

A response head with a field value continued on a line that starts with SP or HTAB (obs-fold) failed the exchange with `.Invalid_Header`. RFC 9112 section 5.2 says a user agent MUST replace each obs-fold with SP before it reads the value, as Go and Envoy do, so `v1.response_header_decode` now overwrites each folding CRLF in its input with two SP octets and reads the field as one value: the H1 and unified clients deliver such responses. A line that starts with whitespace right after the status line folds into no field and is still refused, and the server still answers 400 to an obs-fold in a request. **Hosts check:** `v1.response_header_decode` writes into the slice it is given when the head folds a line: pass a copy if the bytes must stay as received.

### A stray CRLF no longer starts the HTTP/1.1 head timeout

A client that sent an empty line (CRLF) after its request, as some clients do after a body, or on a fresh connection, and then stayed silent got an unrequested `408 Request Timeout` at `head_timeout`, because any octet armed the head timer. Empty lines before a request line are ignored (RFC 9112 section 2.2), so they now leave the connection waiting idle: it closes silently at `idle_timeout` (or `max_connection_duration`), and `head_timeout` starts with the first octet of a request line. **Hosts check:** nothing; a log of 408s from such clients goes quiet.

### An absolute-form target gives the handler its path, not the whole URI

`GET http://host/admin?q HTTP/1.1` reached the handler with `request_path` (and `H1_Request.path`) set to `http://host/admin?q`, so a handler that guards the `/admin` prefix was bypassed over HTTP/1.1 only; HTTP/2 and HTTP/3 give `/admin?q`. The HTTP/1 server now hands the absolute-form's path and query in origin-form, as `:path` carries them, and `/` when the target has no path (`http://host` gives `/`, `http://host?q` gives `/?q`); the authority stays in `request_authority` as before (RFC 9112 section 3.2.2). **Hosts check:** a handler that parsed a scheme and authority out of `request_path` reads `request_authority` instead.

### Wire tokens compare under ASCII case folding only

Field names, transfer codings, `Connection`, `Upgrade`, `Expect`, `TE` and content-coding tokens, and URL schemes were compared with `strings.equal_fold`, which folds Unicode: `Transfer-Encoding: chunKed` (U+212A KELVIN SIGN) framed a request as chunked, while a front proxy that compares ASCII-only sees an unknown coding, so the two disagreed on where the body ends (request smuggling, RFC 9112 section 6.3 item 4). Every such comparison in `http`, `http/v1`, `websocket` and the HTTP/1 and HTTP/2 servers now folds A-Z only (the new `http.ascii_equal_fold`), and the whitespace around list members is trimmed as OWS, SP and HTAB only (the new `http.trim_ows`), not as Unicode space: `chunked ` is not `chunked`. Such a request now gets 400 and a response such as `.Unsupported_Transfer_Encoding`. **Hosts check:** nothing; only tokens spelled with non-ASCII bytes change meaning.

### HTTP/3 takes the authority from Host when :authority is absent

An HTTP/3 request may name its authority in a Host field instead of `:authority` (RFC 9114 section 4.3.1), and the server accepted such a request, but `request_authority` (and `H3_Request.authority`, the capsule's `Server_Request.authority`) was empty for it. It now carries the Host value, as HTTP/1.1's does; when both are present they must agree, as before, and `:authority` is the one given. **Hosts check:** a handler that routed by authority now routes such requests by their Host instead of treating them as having none.

### HTTP/3 closes on a STOP_SENDING for its control or QPACK streams

A peer that sent STOP_SENDING for the server's or the client's own control, QPACK encoder or QPACK decoder stream closed that stream through the transport's reset, but the HTTP/3 layer did not notice: the connection ran on without a control stream until the next write there failed and closed it with H3_INTERNAL_ERROR. RFC 9114 section 6.2.1 and RFC 9204 section 4.2 forbid asking for that and make it a connection error of type H3_CLOSED_CRITICAL_STREAM, so both endpoints now close with that code at their next receive turn, and a write that fails on such a stream reports it too. **Hosts check:** nothing; such a peer was already out of spec.

### HTTP/3 tells the peer why TLS refused a handshake

A handshake that TLS refused (a client certificate missing where `client_auth` requires one, no common ALPN, a server certificate that does not verify, a bad Finished) ended with nothing sent, so the peer waited out its handshake timeout and reported a timeout. The listener and the client now close with CONNECTION_CLOSE carrying CRYPTO_ERROR, 0x0100 plus the TLS alert (RFC 9001 section 4.8), at once; the listener sends it in both an Initial and a Handshake packet until it knows the client has Handshake keys (RFC 9000 section 10.2.3). The new `tls.quic_crypto_error` gives that code for any `tls.Error` of a QUIC handshake. A ClientHello without quic_transport_parameters is refused with missing_extension (0x016d, RFC 9001 section 8.2) instead of TRANSPORT_PARAMETER_ERROR, and a server whose EncryptedExtensions does not choose h3 is now `tls.Protocol_Error.No_Application_Protocol` (0x0178, section 8.1) instead of `.Invalid_Config`. An HTTP/3 client that reads a CRYPTO_ERROR close after its own side of the handshake ended now fails with `.Protocol` and reason "peer close <code>", as it already did for one read earlier, instead of `.Network` and "peer closed". A server that requires a client certificate and receives none alerts certificate_required (116) over QUIC as over TCP (`Authentication_Error.Empty_Certificate_List`, `tls.Protocol_Error.Certificate_Required` through the facade; see the TLS section below), so the HTTP/3 listener closes with 0x0174 where it sent nothing. **Hosts check:** a host that matched bad_certificate or `Protocol_Error.Bad_Certificate` for a missing client certificate matches `Certificate_Required`.

### QUIC takes any number of frames of one kind in a packet, and refuses what RFC 9000 forbids

A packet with more than 32 STREAM, MAX_STREAM_DATA, CRYPTO, RESET_STREAM or STOP_SENDING frames, or more than 16 NEW_CONNECTION_ID, RETIRE_CONNECTION_ID or PATH_* frames, failed the connection with FRAME_ENCODING_ERROR; it is now processed (RFC 9000 section 12.4), and parsing still allocates nothing: `quic.Parsed` keeps its lists, records where the frames past a full list start (`payload`, `rest`), and `quic.Parsed_Walk` with `walk_streams`, `walk_credits` and the like reads every frame of a kind. The transport now refuses, as RFC 9000 and 9001 require: a packet with no frames (PROTOCOL_VIOLATION), NEW_TOKEN with an empty token (FRAME_ENCODING_ERROR) or received by a server (PROTOCOL_VIOLATION), and any TLS message after the handshake but a server's NewSessionTicket, a KeyUpdate included (unexpected_message, 0x010a), whether a session cache is configured or not. A client without a session cache drops each ticket instead of keeping it in the post-handshake buffer. The HTTP/3 client closes with PROTOCOL_VIOLATION when CRYPTO data follows the ServerHello or the server's Finished, where it ignored the first and stalled on the second until its deadline. The next 1-RTT read keys are derived when keys are installed and kept (RFC 9001 section 6.3), and a key update refused while another is pending costs an AEAD open like any other, so the response time no longer tells whether the Key Phase bit was valid. **Hosts check:** nothing; a peer that sent one of the refused cases was out of spec.

### QUIC re-sends a lost close, paces its packets and reports when it is blocked

Behaviour fixes of `shared:async/quic` (RFC 9000 and RFC 9002). The only new name is the timer kind `Recovery_Timer_Kind.Pacing`; `Connection` gains fields for the closing state and the BLOCKED frames, `Buf` for STREAM_DATA_BLOCKED, `Recovery` for the pacer and `Recovery_Packet` for persistent congestion.

| Before | Now |
| --- | --- |
| A connection sent one CONNECTION_CLOSE and dropped every later datagram, so when that packet was lost the peer waited out its idle timeout. A connection that failed with a transport error had no closing period at all | The close is kept and sent again in answer to the peer's 1st, 2nd, 4th, 8th, ... datagram until the closing period ends (RFC 9000 section 10.2.1), by `pump`, `pump_to` and the UDP driver. A failed connection does the same after its close: its phase and errors stay `.Failed`, but `connection_timer` is armed until the period ends and `drain_complete` is false until then |
| The closing and draining periods were 3 * (smoothed RTT + 4 * RTT variance) | Three PTOs with the peer's max_ack_delay (section 10.2): 75 ms longer with the default max_ack_delay |
| `pump` sent all the congestion window allowed at once | A pacer holds bursts to the initial window (ten 1200-byte datagrams) and spreads the rest at 5/4 of the window per smoothed RTT (RFC 9002 section 7.7). A packet it holds back makes `pump` return `.Congestion`, and `connection_timer` arms with kind `.Pacing` when the next may go; `connection_on_timeout` on it only sends. PTO probes and CONNECTION_CLOSE are not paced |
| Nothing told the peer that a write waited for credit or a stream for the stream limit | A write refused by flow control, and a write or `stream_admission` refused at the peer's stream limit, send one DATA_BLOCKED, STREAM_DATA_BLOCKED or STREAMS_BLOCKED per limit value (sections 4.1, 19.14), again if lost while the limit holds |
| `reset_stream_with_error` on a unidirectional stream of the peer sent RESET_STREAM, which the peer answers by closing the connection | It returns `.Protocol` and sends nothing |
| A peer's STREAM_DATA_BLOCKED was not checked; a STREAMS_BLOCKED count past 2^60 was accepted | STREAM_DATA_BLOCKED for a stream this side only sends on, or one of its own not opened, closes with STREAM_STATE_ERROR, and opens a peer stream not seen yet; a count past 2^60 closes with FRAME_ENCODING_ERROR (sections 19.13, 19.14) |
| MAX_STREAM_DATA went out after a stream's final size was known | Only MAX_DATA does (section 13.3) |
| An ACK that acknowledged nothing new reset the PTO backoff; persistent congestion ignored an acknowledgment between the two lost packets; min_rtt never restarted | The backoff stays (RFC 9002 Appendix A.7); an acknowledged packet in between ends the period (section 7.6.2); min_rtt restarts from the newest sample after persistent congestion (section 5.2) |

**Hosts check**: a driver that stops calling `pump` once a connection is `.Draining` or `.Failed` does not send the repeated close: keep ingesting and pumping until `drain_complete` (the HTTP/3 listener, the HTTP/3 client's pool and a standalone `Live` do so). A driver that waits only for ACKs after `.Congestion` must also wake at `connection_timer`, as the library's drivers do. A test that counted datagrams per call to `pump` sees at most ten full-size ones at once.

### Brotli bodies with a 23- or 24-bit window decode

`Body_Decoder` allocated `BODY_DECODER_BROTLI_WINDOW` (4 MiB, a 22-bit window) of history at `body_decoder_init` and failed any stream declaring a larger one with `.Invalid_Config`, and no client passed `brotli_window`, so a `Content-Encoding: br` response made with `brotli -w 24` failed every client. RFC 7932 allows windows up to 24 bits and asks a decoder to accept every conforming stream. `BODY_DECODER_BROTLI_WINDOW` is now `1 << 24 - 16` and `brotli_window` is a ceiling: the decoder allocates, at its first step with input, the window the stream declares in its first byte ((1 << WBITS) - 16 bytes), and refuses one above the ceiling with `.Invalid_Config` before allocating anything. A window allocation that fails ends the step with `.Allocation_Failed`. **Hosts check:** memory per decoding exchange is now what the stream asks for: less than before for streams of 16 to 21 bits, the same 4 MiB for the encoder default of 22 bits, and up to 16 MiB (from the exchange's allocator, so its budget) for 24 bits. A host that wants the old bound passes `brotli_window = 1 << 22 - 16` to its own `Body_Decoder`; the clients use the default.

### A gzip body may hold several members

`Body_Decoder` (and so every client's response decoding and the server's request decoding) refused a gzip body after its first member with `.Member_Limit`, though RFC 1952 section 2.2 defines a gzip file as a series of members and `cat a.gz b.gz`, pigz and some streaming servers write several. It now takes up to `BODY_DECODER_GZIP_MEMBERS` (1024, `compress.GZIP_DECODER_MEMBERS_MAX`) and returns their concatenation. `max_encoded_bytes` and `max_decoded_bytes` count all members together, as before, and a byte after the last member that starts no member is still `.Trailing_Data`. `compress.GZIP_DECODER_DEFAULT_CONFIG` keeps `max_members = 1` for callers of the compress layer. **Hosts check:** nothing, unless a test expected a two-member body to fail.

### The HTTP/1.1 client reports no length for a body it decodes

`H1_Response.content_length` (and so `Client_Response.content_length` over HTTP/1.1) was the response's Content-Length even when the exchange decodes the body (`coding` other than `.Identity`). That field counts the coded octets (RFC 9110 section 8.6), not the ones `h1_exchange_read` returns, while `H2_Response`, `H3_Response` and the `Client_Response` contract already said -1 for a decoded body. It is now -1 there too, over every protocol. **Hosts check:** a caller that sized a buffer or a progress bar from `content_length` of a decoded HTTP/1.1 response now sees -1 and reads to EOF; one that wants the wire length reads the Content-Length field from `headers`.

### The server picks a certificate the client can verify

With several certificates, a server served the first whose leaf named the server the client asked for (SNI), else the first, whatever the client could verify: with an ECDSA and an RSA certificate for one name, a client that offered only RSA-PSS got the ECDSA one and the handshake failed with handshake_failure although a usable certificate was configured, and without SNI the first certificate was always served. RFC 8446 section 4.4.2.2 requires the certificate's key to match a scheme of the client's signature_algorithms, so the server now serves the first certificate whose leaf names the server (when the client named one) and whose key signs with a scheme the client offers, as Go's crypto/tls does; when none qualifies it falls back to the old choice, and that handshake still fails. The new `tls.client_hello_supports_certificate(hello, cert)` is that test, as Go's `ClientHelloInfo.SupportsCertificate`, for a `get_certificate` callback choosing among its own certificates. A single certificate and `get_certificate`'s choice are served as before. **Hosts check:** a server configured with an RSA and an ECDSA certificate for the same name may now serve the RSA one to a client that does not offer ecdsa_secp256r1_sha256; nothing to change.

### The TLS server answers an oversized record with record_overflow

A protected record whose decrypted TLSInnerPlaintext exceeds 2^14 + 1 bytes was answered with unexpected_message by `Server_Async_Conn` (and so by `accept_tls`), and a record whose ciphertext exceeded 2^14 + 256 bytes or whose plaintext was too large was reported by `server_async_failure` as `Protocol_Error.Bad_Record_Mac`. RFC 8446 sections 5.2 and 5.4 name record_overflow for both, so the alert sent is now record_overflow (22) and `server_async_failure` reports `Protocol_Error.Record_Overflow`, as the TLS `Socket` already did. **Hosts check:** nothing, unless a log or a test matched `Bad_Record_Mac` for an oversized record.

### The TLS server names why a ClientHello or a client certificate was refused

A ClientHello without TLS 1.3 in supported_versions (any TLS 1.2 client) was answered handshake_failure, or decode_error when it carried supported_groups without key_share; a legacy_version other than 0x0303 was decode_error even beside supported_versions; and a compression method other than null was decode_error. RFC 8446 section 4.2.1 has the server negotiate on supported_versions alone, and appendix D and section 4.1.2 name the alerts, so now: a ClientHello without TLS 1.3 in supported_versions, or with legacy_version 0x0300 or lower, fails with `Hello_Error.Unsupported_TLS_Version` and is answered protocol_version (70); any other legacy_version is ignored when supported_versions lists TLS 1.3; and compression other than the one null method fails with `Hello_Error.Invalid_Compression`, answered illegal_parameter (47). `Server_Hello_Codec_Status` gains `.Unsupported_Version` and `.Invalid_Compression` for these.

Every client-authentication failure was `Server_Handshake_Error.Client_Authentication_Failed`, answered bad_certificate (42). The failure is now its cause, and the alert follows it (RFC 8446 sections 4.4.2.4 and 6.2): an empty client Certificate under `Require_And_Verify_Client_Cert` is `Authentication_Error.Empty_Certificate_List` (certificate_required, 116); a chain that does not verify is the `x509.Error` of `x509.verify_chain` (`.Unknown_Authority` unknown_ca 48, `.Expired`/`.Not_Yet_Valid` certificate_expired 45, `.Incompatible_Usage` certificate_unknown 46, as the client answers a server's chain); a CertificateVerify that does not verify is `Authentication_Error.Invalid_Signature` (decrypt_error, 51), one with a scheme the CertificateRequest did not list `.Unsupported_Signature_Scheme` (illegal_parameter, 47); a message other than the Certificate or CertificateVerify that was due is `.Unexpected_Handshake_Type` (unexpected_message, 10); a leaf whose key usage leaves out digitalSignature stays bad_certificate as `.Invalid_Certificate_Usage`. The facade (`server_handshake_*`, `server_async_failure`) reports the matching `Protocol_Error`. `Client_Authentication_Failed` stays in the enum but is no longer returned. **Hosts check:** code that matched `Client_Authentication_Failed` (or `Protocol_Error.Bad_Certificate` from the facade) to recognise a refused client certificate must match these causes instead; a client that offers only TLS 1.2 now reads protocol_version.

### The TLS Socket answers a bad change_cipher_spec in the flight with unexpected_message

A change_cipher_spec record other than the one byte 1 inside the server's encrypted flight made the TLS `Socket` fail with `Protocol_Error.Illegal_Parameter` and send illegal_parameter. RFC 8446 section 5 names unexpected_message, which the Socket already used for the same record before the ServerHello, so both now fail with `Protocol_Error.Unexpected_Message`. **Hosts check:** nothing.

### HTTP/2 answers frames on closed and skipped streams, and its GOAWAY survives a connection error

A peer's DATA or HEADERS on a stream it reset itself, or on a stream that was opened and has since been closed and reaped, is now a STREAM_CLOSED connection error (RFC 9113 section 5.1), as nghttp2 and Go answer it; it used to be dropped without an answer. A HEADERS frame on an identifier lower than the highest one seen that was never opened is a PROTOCOL_ERROR (section 5.1.1). Frames that arrive for a stream this side reset are still tolerated within their grace window, and streams refused without tracking still drop theirs against the unproductive-frame budget. The connection remembers the last 1024 identifiers a peer opened (256 bytes); older identifiers are treated as before. After a connection error the server and client now close with the lingering close, so the peer reads the GOAWAY instead of a TCP reset. **Hosts check:** a peer that kept sending on closed streams now loses its connection with a GOAWAY; such a peer was already out of spec.

### HTTP/2 and HTTP/3 refuse an empty port and port 0 in :authority

An HTTP/1.1 request whose Host (or absolute-form target) has an empty port (`a:`) or port 0 (`a:0`, `a:00`) is answered 400, but HTTP/2 and HTTP/3 took the same authority in `:authority`, or in a Host field they check, and the request reached the handler. Neither names a service, so `http.field_authority_parse` now refuses both, IPv6 literals included (`[::1]:`, `[::1]:0`), whatever its flags: an HTTP/2 request is malformed (stream error PROTOCOL_ERROR) and an HTTP/3 one too (H3_MESSAGE_ERROR), and no handler runs. A nonzero port with leading zeros (`a:0443`) stays valid; the port's upper bound is still not checked there. **Hosts check:** a handler that read `request_authority` and handled an empty port or port 0 itself no longer sees those requests over HTTP/2 and HTTP/3.

### Field values are sent without SP and HTAB at either end

A field value that a handler or a client set with leading or trailing SP or HTAB went out as given over HTTP/1.1, while over HTTP/2 and HTTP/3 the server reset the stream with INTERNAL_ERROR (the encoder refused the malformed section, RFC 9113 section 8.2.1, RFC 9114 section 4.2) and the clients refused the request with `.Invalid_Header`. That whitespace is not part of a field value (RFC 9110 section 5.5), so every protocol now sends the value without it: response heads, the 101 of a websocket upgrade, tunnel heads, HTTP/2 response trailers, request heads (`http.request_fields`, the HTTP/1 request encoders) and request trailers on every protocol (`v1.chunk_last_encode`, `h2_exchange_finish`, `h3_exchange_finish`). The new `http.header_value_trim` gives that form; it is a subslice, so nothing is copied. A value with another control byte (CR, LF, NUL, DEL) is refused as before; the capsules' wire-level checks (`http2.headers_validate`, `http3.section_check`) still refuse a padded value handed to them directly. **Hosts check:** a handler that set `" x"` now answers HTTP/2 and HTTP/3 requests where they were reset; nothing to change.

### `WS_Session_Config.max_fragments` reaches `max_message_bytes`

`max_fragments` was refused above 65536, so a session could not take a message sent in more fragments than that (Autobahn 9.3.1 sends 4 MiB in 64-byte fragments, 65,536 of them) however large `max_message_bytes` was. The ceiling is now `max(65536, max_message_bytes)`: past one fragment per message byte the count guards nothing that `max_message_bytes` does not. The default stays `WS_DEFAULT_FRAGMENTS` (1024), and a message with more fragments than `max_fragments` still closes with 1009 and `.Capacity`. Nothing is allocated per fragment, so a large `max_fragments` costs nothing until fragments arrive. **Hosts check:** nothing; a config that was valid stays valid, and one that raised `max_fragments` above 65536 up to its `max_message_bytes` is no longer `.Invalid_Config`.

### The TLS Socket counts KeyUpdates toward its limit of records without data

A read on the TLS `Socket` gives up with `io.Error.No_Progress` after 16 records in a row that carry no application data, but KeyUpdate messages did not count, so a peer that sent nothing but KeyUpdates kept the read busy without end. They count now, as every other client of the library counts them and as Go's crypto/tls does. **Hosts check:** nothing; a peer that sends 16 KeyUpdates in a row without data now fails the read.

### TLS 1.3 records with another legacy_record_version are read

A TLS 1.3 record whose `legacy_record_version` is not 0x0303 failed with `.Invalid_Record_Version`: on the client and the blocking server once records were protected, and on the async server for every record but a ClientHello's in 0x0301. RFC 8446 section 5.1 says the field MUST be ignored for all purposes, so it is now ignored in every TLS 1.3 record, the ClientHello's included (it is still authenticated as part of a protected record's header). TLS 1.2 records still carry the negotiated version (RFC 5246), and one that does not fails with `.Invalid_Record_Version` as before. **Hosts check:** nothing.

### `address_public_only` refuses only 3fff::/20 of the 3fxx space

`address_public_only` documented 3fff::/20 (documentation, RFC 9637) as refused but refused all of 3ff0::/12, so an address such as `3fff:1000::1` or `3ffe::1` was refused too. It now refuses 3fff::/20 alone, as documented. **Hosts check:** nothing; that space is unallocated today.

### A malformed DNS answer moves to the next nameserver

A nameserver whose answer to the question was malformed (a record running past the end, bytes after the last record, QR clear, a Z bit set, a CNAME that disagrees with the other family's) ended that family with `.Malformed`, so one broken resolver in `nameservers` failed every lookup. The family now asks the next nameserver, as it does after SERVFAIL (RFC 1034 section 5.3.3 step 4, and Go), and ends with `.Malformed` only when no server or round is left. An alias cycle and a chain or record count past the limits still end it at once. **Hosts check:** nothing; a lookup that one bad server failed may now succeed through the next, within the same deadline.

### `.onion` names end with Name_Error without a DNS query

`begin_dns`, and so `resolve_begin` and every dial by name, ends a name whose last label is `onion` (`foo.onion`, `a.b.ONION.`, in any case, with or without the trailing dot) at once with `.Name_Error`, as an NXDOMAIN, for every family (RFC 7686 section 2: resolvers MUST NOT send these Tor names to the DNS). No question goes to a nameserver, no socket or reactor slot is taken, and no nameserver need be configured. The bare name `onion` and names such as `foo.onionx` go to the nameservers as before. A dial reports it through `stream_dns_status` as `.Name_Error`. **Hosts check:** nothing, unless a host reached `.onion` names through a nameserver of its own that maps them (a Tor DNSPort): dial those through the Tor proxy instead.

### `localhost` resolves to loopback without a DNS query

`begin_dns`, and so `resolve_begin` and every dial by name, answers `localhost` and any name ending in `.localhost` (in any case, with or without the trailing dot) with loopback addresses at once, as for an IP literal (RFC 6761 section 6.3): `A_Only` gives 127.0.0.1, `AAAA_Only` gives ::1, and the two dual-stack families give both, the preferred family first (only the preferred one when the results workspace holds one address). No question goes to a nameserver, no socket or reactor slot is taken, and no nameserver need be configured. `localhostx` and `localhost.example` are ordinary names. The dial's `address_policy` still applies to the result, so a policy that refuses loopback (`address_public_only`) refuses these names. **Hosts check:** a host whose nameserver answered `localhost` or a `*.localhost` name with some other address (a development DNS mapping `app.localhost` elsewhere) now gets loopback; use a name outside `.localhost` for that.

### `no_continue` for HTTP/2, HTTP/3 and the unified server

HTTP/2 and HTTP/3 now answer `expect: 100-continue` with a 100 (Continue) as HTTP/1.1 does (RFC 9110 section 10.1.1: at the handler's first body read over HTTP/2, as soon as the head is decoded over HTTP/3), and only HTTP/1.1 could turn that off (`H1_Server_Config.no_continue`). `no_continue` is new on `H2_Server_Config`, `H3_Listener_Config` (and the capsule's `http3.Live_Config`) and `Server_Config`: true never sends the 100, and the client sends its body once its own timer runs out (curl waits one second by default). `Server_Config.no_continue` sets `http1.no_continue`, `http2.no_continue` and `http3.no_continue`; a protocol's own setting stays when the server's is off. **Hosts check:** nothing unless the host sets it; a host that set `http1.no_continue` and wants the same over HTTP/2 and HTTP/3 sets `Server_Config.no_continue` instead.

### HTTP/1.1 drains a small unread request body instead of closing

`H1_Server_Config.max_drain_bytes` is new, with `H1_DEFAULT_MAX_DRAIN_BYTES` (256 KiB, Go's `maxPostHandlerReadBytes`) and `H1_DRAIN_OFF`. The HTTP/1 server closed the connection after every response whose request body the handler had not read to its end. Now, once the response was written, it reads and discards the rest of that body and keeps the connection when the body ended within `max_drain_bytes`; the reads are held to `body_timeout` and `min_transfer_rate`. It still closes, as before, when a Content-Length remainder is over the bound (the response then says `Connection: close`), when a chunked body does not end within it (the response said `keep-alive`; the server closes anyway), when the client still waits for a 100 Continue it was never sent, when the read stalls or fails, and with `H1_DRAIN_OFF`. A drain that fails is not recorded as the connection's failure (`h1_server_failure`): the response was served. Zero is the default; any other negative value, or one over `HTTP_MAX_BODY_SIZE`, is `.Invalid_Config`. The unified server takes it through `Server_Config.http1`. **Hosts check:** a handler that answers early without reading a small upload (a redirect, a 401, a cached reply) now keeps the connection and waits up to `body_timeout` for the rest of the body after its response; a host that wants the old close sets `http1.max_drain_bytes = H1_DRAIN_OFF`.

### HTTP/1.0 keep-alive is honoured

The HTTP/1 server closed every HTTP/1.0 connection after one response. It now honours HTTP/1.0's persistence extension (RFC 9112 section 9.3 and Appendix C.2.2): a request whose Connection field names `keep-alive` (and not `close`) keeps the connection when the response's end is known, a Content-Length, or no body (HEAD, 204, 304), and the response says `Connection: keep-alive`. A response of unknown length to HTTP/1.0 is still close-delimited and closes, as does an HTTP/1.0 request without `keep-alive`; the Upgrade field of an HTTP/1.0 request is still ignored. `max_requests`, shutdown and `max_connection_duration` apply as to HTTP/1.1. **Hosts check:** a host behind which HTTP/1.0 clients (ab, health checkers, old proxies) send `Connection: keep-alive` now holds their connections until `idle_timeout`; nothing to change unless it counted on one request per HTTP/1.0 connection.

### CONNECT over HTTP/1.1 is answered 501

`CONNECT host:443 HTTP/1.1` was answered 400 Bad Request, as a target the server could not parse. The HTTP/1 server opens no tunnel, so the request is now a method it does not implement: `v1.request_head_decode` and `request_head_decode_framed` return `.Not_Implemented` for the method `CONNECT` whatever its target and version (a version the server does not speak is still 505 first), and `H1_Server` (and so `Server`) answers `501 Not Implemented` with `Connection: close` before any handler runs (RFC 9110 sections 9.3.6 and 15.6.2). `h1_server_failure` reports it as before. HTTP/2 and HTTP/3 extended CONNECT (websockets, `h2_tunnel_accept`, `h3_tunnel_accept`) are unchanged. **Hosts check:** a host that counts or logs 400s for CONNECT probes sees 501 instead; nothing else changes.

### Connections can be given a maximum duration

`max_connection_duration` is new on `Server_Config`, `H1_Server_Config`, `H2_Server_Config`, `H3_Listener_Config` (and the capsule's `http3.Live_Config`) and `Client_Config`, as Envoy's: how long a connection takes new requests. Zero is off, the default; a negative value is `.Invalid_Config`. On a server, an HTTP/1.1 connection past it answers its current or next request with `Connection: close` and closes once the response was written, and an idle one closes at once; an HTTP/2 connection drains as `h2_server_shutdown(s, {})` does (one GOAWAY, open requests finish under their own timeouts, websocket sessions over it close with 1001); an HTTP/3 connection gets GOAWAY and closes with H3_NO_ERROR once nothing is in flight. `Server_Config.max_connection_duration` is the derived default of `http1`, `http2` and `http3`'s. A client stops giving requests to a TCP connection past it (counted from the end of its dial), closes an idle HTTP/1.1 one, a busy one once its exchange ends, and shuts an HTTP/2 one down with GOAWAY; HTTP/3 lanes belong to the shared `H3_Pool` and are not covered. **Hosts check:** nothing unless the host sets it. A server behind a load balancer sets it to spread long-lived clients over its instances again; a websocket or event stream over HTTP/2 ends at the bound, so leave it off where those must last.

### The client sends a request once more when the server cannot have processed it

The unified `Client` retries once, as Go's `Transport` does. Over HTTP/1.1: a GET, HEAD, OPTIONS, PUT or DELETE that goes out on a connection that already served a request and fails by a write error, or by the connection's end or reset before any response octet arrived, is sent again on a new connection (RFC 9112 section 9.3.1: the server closed the idle connection as the request went out). A failure on a fresh connection, a timeout, or one after any response octet is not retried. Over HTTP/2: any request the server refused with REFUSED_STREAM or left past its GOAWAY's last stream ID (`client_exchange_not_processed`) is sent again (RFC 9113 section 8.7). In both cases only a request whose caller has pushed no body octet and no trailers yet is retried: a body is pushed with `client_exchange_write`, not rewound, so a request whose caller already pushed some of it fails as before. The retry keeps the exchange's deadline; the calls on the exchange return `.Pending` meanwhile, and a request the caller had finished is finished again on its new connection. Separately, `h2_exchange_not_processed` (and so `client_exchange_not_processed`) now says true for a stream the server reset with REFUSED_STREAM, as documented; it said false, because the reset failed the exchange before the engine reported it not processed. **Hosts check:** a host that retries such failures itself (surf retries idempotent requests and not-processed ones) now sees them only after the client's own retry also failed, so its retry is a second one; drop it, or count the client's when bounding attempts.

### A response body that stalls after its head fails after 30 s of silence

`Client_Config.body_idle_timeout` is new, as are `body_idle_timeout` on `H1_Exchange_Config`, `H2_Client_Config` and `H3_Pool_Config`, and the constants `CLIENT_DEFAULT_BODY_IDLE_TIMEOUT` (30 s) and `CLIENT_BODY_IDLE_OFF`. Before, an exchange begun without a deadline was bounded until its head (`head_timeout`) and then not at all, so a server that sent a head and stopped held the exchange, and its connection or stream, forever. Now, once the head arrived, a body read that finds nothing starts a timer and every body octet that arrives stops it; at `body_idle_timeout` the exchange fails with `.Deadline_Exceeded` (an HTTP/2 or HTTP/3 stream is reset, an HTTP/1.1 connection is closed). Only time the caller waits on the server counts: a caller that reads late, or not at all for a while, holds the server back by flow control and is never failed for it, and over HTTP/2 the timer starts over while the server has no window left. It applies whatever the exchange's deadline, `CLIENT_NO_DEADLINE` included. Zero is the default; `CLIENT_BODY_IDLE_OFF` turns it off; any other negative value is `.Invalid_Config`. `Client_Config.http1.body_idle_timeout` and `http2.body_idle_timeout` must be left zero (`.Invalid_Config` otherwise): the client's field covers every protocol, its HTTP/3 exchanges too, over the pool's. **Hosts check:** a download, long poll or event stream whose server may stay silent for more than 30 s between body octets while the host reads (server-sent events with rare events, a long poll answered after its head) sets `body_idle_timeout` above that silence or to `CLIENT_BODY_IDLE_OFF`; a host that uses `H1_Exchange`, `H2_Client` or `H3_Pool` directly gets the same 30 s default there.

### HTTP/2 flow control resists data dribble and WINDOW_UPDATE floods

Behaviour fixes of the HTTP/2 engine (`shared:async/http/v2`) and the HTTP/2 server, against CVE-2019-9511 (data dribble) and a flood of WINDOW_UPDATE frames that no DATA uses. Additions: `http2.Limits.data_frame_min_bytes` (`H2_Limits.data_frame_min_bytes`), `http2.DATA_FRAME_MIN`, `http2.data_frame_min_effective`, `http2.Stream_Output.data_sent`, `http2.WINDOW_UPDATE_FREE`, `http2.WINDOW_UPDATE_PER_STREAM`, `http2.WINDOW_UPDATE_PER_DATA_FRAME`.

| Before | Now |
| --- | --- |
| A DATA frame was as large as the open window allowed: a peer that granted one octet at a time got one-octet DATA frames, each a frame header and a pass of work, and each restarting the server's `response_idle_timeout` | A stream whose open window (the smaller of its own and the connection's) is below min(`data_frame_min_bytes`, its queued body) waits for more credit. The last of a queued body, or a chunk's tail when the window has room, goes out whatever its size. Zero is `http2.DATA_FRAME_MIN` (1 KiB), 1 sends whatever the window allows, more than 16384 is `.Invalid_Config` |
| WINDOW_UPDATE for stream 0 or an open stream was free: only one for a closed stream spent an unproductive token | Free up to 5, plus 2 for every stream opened and 20 for every DATA frame sent (a frame over 16384 octets counts once per 16384), as Envoy's rule; past it each spends a token of `unproductive_frames`, and with none left the connection ends with ENHANCE_YOUR_CALM |
| The server's `response_idle_timeout` restarted when the stream's held chunks and frames fell: a client that granted less than a chunk at a time let parts of one chunk out, the count never fell, and the steadily read stream was reset | It also restarts whenever more of the body is framed (`Stream_Output.data_sent` grew). A WINDOW_UPDATE alone does not restart it: a client that keeps the window below `data_frame_min_bytes` gets no octet and is reset at the timeout, as one that grants nothing |

**Hosts check**: a peer that advertises SETTINGS_INITIAL_WINDOW_SIZE below 1 KiB and grants credit only in steps below it receives no DATA until its window reaches 1 KiB or the rest of the body; set `data_frame_min_bytes = 1` to send to such a peer as before. A peer that sends more than about 20 WINDOW_UPDATEs per DATA frame it receives, beyond the base allowance, now spends the unproductive budget (Saba's 200-token burst refilled at 50 a second absorbs bursts). A direct engine user that tracks progress through `connection_stream_output` can compare `data_sent`.

### A name resolves A and AAAA at once

A behaviour change of `begin_dns`/`finish_dns` for `.Both_A_First` and `.Both_AAAA_First`, and so of every dial and `resolve_begin` that leaves `Dial_Config.family` nil, after RFC 8305 (Happy Eyeballs v2) section 3. Additions: `DNS_Config.resolution_delay`, `Dial_Config.dns_resolution_delay` and `DNS_RESOLUTION_DELAY` (50 ms). No names change, and `.A_Only`, `.AAAA_Only` and IP literals are unchanged.

| Before | Now |
| --- | --- |
| The query asked the first family, then the second once the first had answered. A failure of the second (a timeout, SERVFAIL, a truncated answer, a cap) failed the lookup and discarded the first family's validated addresses; a failure of the first other than NXDOMAIN failed it without asking the second. A name whose AAAA server was slow therefore waited the attempt timeout of every round before failing | Both questions go out at once, each family on its own socket with its own walk over the nameservers and rounds. The lookup succeeds with the addresses of every family that answered, the named family's first (`.Both_A_First`: A, then AAAA), whichever arrived first. Once one family has addresses the other gets the Resolution Delay (`resolution_delay`, zero is `DNS_RESOLUTION_DELAY`), then the lookup completes without it and drops its late answer. NXDOMAIN from either family fails the lookup with `.Name_Error`. With both families failed, the error is the named family's, or the other's when the named family only had no addresses (`.No_Data`); `.No_Data` therefore means neither family has an address. With one free reactor slot only, the second family is asked once the first's socket closes |

**Hosts check**: a lookup of both families holds two UDP sockets while it runs, so count two reactor slots per concurrent lookup when sizing `io_capacity` (one free slot still works, one family after the other). A lookup that failed with `.Timeout`, `.Truncated`, `.Response_Error` or `.Limit` may now succeed with one family's addresses: a host that needs both families (or one in particular) checks the families of `dns_results` or the resolved addresses. Both families draw their query IDs from the one `DNS_Config.max_queries`/`ids` budget, as before; a family that finds it spent ends with `.Limit` while the other may still succeed (a dial's own `DIAL_DNS_IDS` covers every round of both). A family that answers more than the Resolution Delay after the other is no longer waited for: set `dns_resolution_delay` (or `resolution_delay`) to wait longer.

### A dial races its addresses

A behaviour change of `finish_dns_connect`, and so of every `dial_begin`/`dial_finish` and every `Client` dial over TCP, after RFC 8305 (Happy Eyeballs v2) sections 4 and 5. Additions: `Dial_Config.connect_attempt_delay`, an optional `attempt_delay` parameter of `begin_dns_connect` (existing calls are unchanged), `DNS_CONNECT_ATTEMPT_DELAY` (250 ms), `DNS_CONNECT_MIN_ATTEMPT_DELAY` (10 ms), `DNS_CONNECT_RACE` (4) and, in `shared:async/runtime`, `DNS_Connect_Attempt` and `dns_connect_order`. An IP literal, one address, is unchanged.

| Before | Now |
| --- | --- |
| The connect tried the resolved addresses one at a time, in the lookup's order (the named family's addresses, then the other's). Each attempt got its share of what was left of the deadline (at least 2 s), so an address that drops SYNs (a broken IPv6 route) delayed the next by that share | The addresses are tried with the families interleaved, one address each in turn, the named family first (`.Both_A_First`: A, AAAA, A, ...). The first attempt starts at once; each next one starts once the one before has been pending for the Connection Attempt Delay (`connect_attempt_delay`, zero is `DNS_CONNECT_ATTEMPT_DELAY`; below 10 ms is raised to 10 ms; negative is `.Invalid_Config`), or at once when an attempt fails. The first connection wins and every other attempt in flight is closed. At most `DNS_CONNECT_RACE` attempts are in flight; each still ends at its share of the deadline, which frees its slot for the next when the race is full. The address policy still sees the whole set before any connect, the TLS handshake runs over the winner alone, and the dial's deadline bounds it all. With every address failed the error is the last attempt's, or `.Timeout` once the deadline passed; a cancel or `close_dns_connect` closes every attempt |

**Hosts check**: a dial of a name with several addresses holds up to `DNS_CONNECT_RACE` (4) sockets while it races, not one: when sizing `io_capacity`, count four reactor slots per concurrent dial (two while it resolves both families). With fewer free slots the dial still works; its next attempt waits for one of its own to end, as before. A server that counts connection attempts per client may see up to four for one dial; set `connect_attempt_delay` (up to RFC 8305's 2 s) to race later.

### A budget refusal is told from out of memory per thread

A behaviour fix of the facades that report a budget refusal as `.Capacity` (the HTTP/1.1 client and server, the HTTP/2 server's trailer copies, websocket sessions), and an addition to `shared:async/budget`: `Thread_Rejections` and `thread_rejections`. No names change.

| Before | Now |
| --- | --- |
| A facade told a scope's refusal of its `make` from out of memory by reading the Binding's `budget_stats(binding).rejected` before and after it. With a Binding shared by several threads, another thread's refusal in between made a real out-of-memory read as `.Capacity`, with that other allocation's `last_rejection` as the failure's `budget` | The budget allocator also counts its refusals per calling thread (`budget.thread_rejections()`: the count and the latest reason), and the facades read that count, so only the refusal of their own allocation is `.Capacity`. **Hosts check**: nothing to change |

### An HTTP/2 response that streams is bounded by an idle timeout, not response_timeout

A behaviour change of the HTTP/2 server (`H2_Server_Config`, and `Server_Config.http2`), and two additions: `H2_Server_Config.response_idle_timeout` with `H2_DEFAULT_RESPONSE_IDLE_TIMEOUT`, and `h2_response_deadline(s, id, deadline)` with the unified server's `response_deadline(w, deadline)`.

| Before | Now |
| --- | --- |
| Once the request body ended or the handler answered, `response_timeout` (5 s) reset a stream whose response queued no frame for that long, whether its head had been sent or not. Server-sent events with a pause over 5 s between events, and a long poll or `h2_request_defer` work answering after 5 s, were reset with CANCEL (`.Deadline_Exceeded`) | `response_timeout` bounds only the wait for the response head. Once the head was sent, `response_idle_timeout` (zero: 5 minutes, as Envoy's `stream_idle_timeout`; negative: `.Invalid_Config`) bounds the silence on the stream: each frame the response queues or the Stream takes, and each DATA the request receives, restarts it. A client that grants no flow-control credit therefore holds a stream up to `response_idle_timeout`, not `response_timeout`. `h2_response_deadline` (`response_deadline` in the unified server) sets one request's own deadline in place of both, or none with a zero `Deadline`, as Go's `http.ResponseController.SetWriteDeadline`; it changes nothing over HTTP/1.1, which never resets a silent handler, or HTTP/3, whose `request_timeout` bounds the wait for the head. **Hosts check:** a handler that answers its head later than `response_timeout` (a long poll) calls `response_deadline` before it waits; a host that relied on 5 s to cut a response that stalls after its head sets `response_idle_timeout` |

### A client stops resuming once the server certificate has expired

A behaviour fix of TLS and HTTP/3 session resumption, and an addition to `shared:async/tls`: `Session.peer_not_after`, `Quic_Session_Scope.peer_not_after` and `Quic_Application_Keys.peer_not_after`. No names change.

| Before | Now |
| --- | --- |
| A cached session was offered until its ticket lifetime ran out, even after the server certificate its connection verified had expired, so a resumed connection accepted a server whose certificate no longer verified | A session records the verified leaf's `not_after`, and is not offered after it; a client cache erases it like an expired ticket. As in Go's client, a session from a connection that skipped verification carries none and is checked by nothing but its lifetime. **Hosts check:** nothing for the root's clients. A caller that builds a verified `tls.Session` itself, or calls `tls.quic_session_remember` directly, sets `peer_not_after` (in the session, or in the scope from `Quic_Application_Keys.peer_not_after`): a verified or QUIC session without it is never offered, and `quic_session_remember` refuses a scope without it with `.Invalid_Input` |

## v0.11.0

`v0.11.0` carries every section below, down to the `v0.10.0` heading, so a consumer moving its pin from `v0.10.0` to `v0.11.0` needs all of them. The sections run newest first.

### The runtime and the root report error unions; the failure structs are gone

`runtime.Error` was a struct `{kind, system_code, network_cause, allocation_cause}`, and the root aliased it; seven report structs carried it beside the causes behind it. Both are unions now, as Odin's own packages report errors (docs/errors.md, sections 1-3):

```odin
// shared:async/runtime
Error :: union #shared_nil {
	General_Error,
	net.Create_Socket_Error, net.Dial_Error, net.Listen_Error, net.Accept_Error, net.Bind_Error,
	net.TCP_Send_Error, net.UDP_Send_Error, net.TCP_Recv_Error, net.UDP_Recv_Error,
	net.Socket_Info_Error, net.Socket_Option_Error, net.Set_Blocking_Error, net.Shutdown_Error,
	net.Connection_Error,
	runtime.Allocator_Error, Platform_Error,
}
// shared:async
Error :: union #shared_nil {
	General_Error, <the runtime's core:net enums>, net.Resolve_Error, mem.Allocator_Error, Platform_Error,
	HTTP_Error, HTTP2_Error, H2_Error_Code, Coding_Decode_Error, Budget_Scope_Error, WS_Upgrade_Error,
	TLS_General_Error, TLS_Protocol_Error, TLS_Client_Error, TLS_Hello_Error, TLS_Record_Error,
	TLS_Handshake_Error, TLS_Authentication_Error, TLS_Cert_Pool_Error, TLS_Server_Handshake_Error, TLS_IO_Error,
	Certificate_Error,
}
```

A socket call's failure is the cause core:net reported, kept exactly (`net.Dial_Error.Network_Unreachable`, not a generic kind): core:net's per-call enums are variants of their own, compared with their enum (`err == net.Dial_Error.Refused`), and `is_timeout(err)` tells any timeout, ours or core:net's, as Go's `net.Error.Timeout()` does. `is_network_error(err)` tells any core:net cause.

`General_Error` keeps only this library's own events; its members that repeated a core:net name are renamed after Go's sentinels:

| Old member | New | Notes |
| --- | --- | --- |
| `Peer_Closed` | `EOF` | the peer finished what it sent (io.EOF): a socket or Stream at its end, a body, a stream, GOAWAY, a Close frame. core:net's `Connection_Error.Peer_Closed` from `error_from_net` stays itself |
| `Closed` | `Handle_Closed` | this side closed, shut down or destroyed the handle (net.ErrClosed) |
| `Cancelled` | `Host_Cancelled` | the host cancelled (context.Canceled) |
| `Timeout` | `Deadline_Exceeded` | this library's deadline (os.ErrDeadlineExceeded); check any timeout with `is_timeout(err)` |
| `Invalid_Socket` | `Bad_Socket` | a socket handle the runtime does not hold, or one of another kind |
| `Refused` | `Policy_Refused` | a local policy refused; a peer refusing a connection is `net.Dial_Error.Refused` |
| `Unsupported` | `Unsupported_Operation` | errors.ErrUnsupported |
| `No_Progress` | removed: `net.Connection_Error.No_Progress` | a socket send that wrote nothing is core:net's event |

The calls of every facade return the condition they returned before, as a value of the union. Rewrites:

| Old | New |
| --- | --- |
| `err.kind == .None`, `err.kind != .None` | `err == nil`, `err != nil` |
| `err.kind == .Pending` (and `.Capacity`, `.Peer_Reset`, `.Wrong_Task`, `.Wrong_Phase`, `.Not_Initialized`, ...) | `err == .Pending` |
| `err.kind == .Peer_Closed`, `.Closed`, `.Cancelled`, `.Invalid_Socket`, `.Refused`, `.Unsupported` | `err == .EOF`, `.Handle_Closed`, `.Host_Cancelled`, `.Bad_Socket`, `.Policy_Refused`, `.Unsupported_Operation` |
| `err.kind == .Timeout` | `err == .Deadline_Exceeded` for this library's deadline; `is_timeout(err)` for any timeout |
| `err.kind == .No_Progress` | `err == net.Connection_Error.No_Progress` |
| at the root, `err.kind == .Invalid_Config`, `.Already_Initialized` | `err == General_Error.Invalid_Config`: a capsule's enum has the name too |
| `#partial switch err.kind { case .None: ... case .Pending: ... }` | `switch err { case nil: ... case .Pending: ... }` |
| `{kind = .X}`, `Error{kind = .X}` | `.X` (renamed as above; `General_Error.Invalid_Config` at the root) |
| `Error_Kind` | `General_Error` (root and runtime); a variable that held `err.kind` holds `Error` |
| `{kind = .Network_Error, network_cause = c}`; `err.network_cause` | `c` itself (`net.Dial_Error.Refused`); `err.(net.Dial_Error)` for one enum, `is_network_error(err)` for any; `error_from_net(e)` unpacks a `net.Network_Error` |
| `err.kind == .Network_Error` | `is_network_error(err)` |
| `{kind = .Allocation_Failed, allocation_cause = c}`; `err.allocation_cause` | `c`; `err.(mem.Allocator_Error)` |
| `{kind = .System_Error, system_code = n}`; `err.system_code` | `Platform_Error(n)`; `err.(Platform_Error)` (`posix.Errno` or `linux.Errno`: `err == Platform_Error.EBADF`) |
| `error_from_net` of `Connection_Error.Peer_Closed`, `.Closed`, `.Cancelled`, a `Timeout`, a `Connection_Closed` (`.Peer_Closed`, `.Closed`, `.Cancelled`, `.Timeout` kinds) | the core:net value itself. A Stream's read, write, close and handshake report the runtime's own events the TLS bridge carried as `.EOF`, `.Handle_Closed`, `.Host_Cancelled` and `.Deadline_Exceeded`, as before |
| `error_from_tls` of `Close_Notify`, `io.Error.EOF` | `.EOF` |
| `.Network_Error` + `Protocol_Failed` (invalid peer data, a TLS failure) | `net.Connection_Error.Protocol_Failed` |
| `error_from_tls` of `Entropy_Unavailable`, `Clock_Unavailable`, `Failed_Key_Share_Generation` (`.System_Error`) | the `TLS_General_Error` itself |
| a runtime procedure's error (`read`, `accept`, `adopt`, `init`, ...) returned from a facade | `error_from_runtime(err)`; a variable that holds one is `Runtime_Error` |

Each `*_failure` returns the root `Error` holding the most specific cause (a budget's refusal, the body decoder's error, the HTTP reason, the HTTP/2 engine's, the TLS cause, else the Error the calls return). What is not a cause has an accessor of its own. For each removed struct:

| Old field | New |
| --- | --- |
| `Stream_Failure.error`, `.tls` | `stream_failure(s)`: the TLS cause (a `TLS_*_Error`, a `Certificate_Error`) when there is one, else the Error |
| `Stream_Failure.dns` | `stream_dns_status(s) -> DNS_Status`; the DNS error's cause is the Stream's Error |
| `H1_Failure.error`, `.http`, `.decode`, `.budget` (`h1_exchange_failure`, `h1_server_failure`) | the `Error` returned: `Budget_Scope_Error`, `Coding_Decode_Error`, `HTTP_Error` (not its `IO_Failed`/`Deadline_Failed`, which repeat the Error), else the Error. `failure.http == .Body_Oversized` is `h1_exchange_failure(x) == HTTP_Error.Body_Oversized` |
| `h1_exchange_check(...).error`, `.http` | `h1_exchange_check(...)`: the `HTTP_Error` of the broken rule, nil when it encodes (`h1_exchange_begin` returns `.Invalid_Config` for it) |
| `H2_Failure.error`, `.http`, `.decode`, `.engine`, `.budget` (`h2_client_failure`, `h2_exchange_failure`, `h2_server_failure`, `h2_tunnel_failure`) | the `Error` returned; `.engine` is its `HTTP2_Error` or `H2_Error_Code` variant (a settings timeout is `H2_Error_Code.Settings_Timeout`). `h2_server_failure` returns a request's budget refusal while the connection runs |
| `H2_Failure.peer_code` | `h2_client_peer_code(c)`, `h2_exchange_peer_code(x)`, `h2_server_peer_code(s)`, `h2_tunnel_peer_code(t)` (`u32`) |
| `H2_Failure.not_processed` | `h2_exchange_not_processed(x)` |
| `H3_Failure.error`, `.http`, `.decode`, `.client` (`h3_exchange_failure`, `h3_tunnel_failure`, `h3_listener_failure`) | the `Error` returned; `.client` maps onto it (`.Certificate` is `TLS_Protocol_Error.Bad_Certificate`, `.Body_Limit` `HTTP_Error.Body_Oversized`, the rest the Error) |
| `H3_Failure.peer_code`, `.not_processed` | `h3_exchange_peer_code(x)`, `h3_tunnel_peer_code(t)` (`u64`); `h3_exchange_not_processed(x)`, `h3_tunnel_not_processed(t)` |
| `Client_Failure.error`, `.http`, `.decode`, `.budget`, `.tls`, `.h2.engine` (`client_exchange_failure`) | the `Error` returned |
| `Client_Failure.protocol` | `client_exchange_failure_protocol(x)` |
| `Client_Failure.h3` after a fallback to TCP | `client_exchange_fallback_failure(x)` |
| `Client_Failure.h2.peer_code`, `.h3.peer_code`, `.not_processed` | `client_exchange_peer_code(x)` (`u64`), `client_exchange_not_processed(x)` |
| `Server_Failure.error`, `.h3` (`server_failure`) | `server_failure(s)`: the first of the listener's accept error and the HTTP/3 listener's failure |
| `WS_Failure.error`, `.upgrade`, `.http`, `.decode`, `.tls` (`ws_dial_failure`) | the `Error` returned: `WS_Upgrade_Error`, `Coding_Decode_Error`, `HTTP_Error`, the TLS cause, else the Error |
| `WS_Failure.status` | `ws_dial_status(d)` |
| `x.failure.error.kind == .X` where `x` held a failure struct | the call's own return, or `x.failure == .X` when nothing more specific is known |

Root names:

| Old | New |
| --- | --- |
| `Error` (alias of `rt.Error`) | `Error`, the root's own union; the runtime's is `Runtime_Error` |
| `Error_Kind` | `General_Error` (`rt.General_Error`) |
| none | `Platform_Error`, `Runtime_Error`, `error_from_runtime`, `is_timeout`, `is_network_error` (and `is_timeout`, `is_network_error`, `network_error` in `shared:async/runtime`) |
| `Stream_Failure`, `H1_Failure`, `H2_Failure`, `H3_Failure`, `Client_Failure`, `Server_Failure`, `WS_Failure` | removed: `*_failure` returns `Error` |
| `Exchange_Error`, `Exchange_Error_Kind` | removed: `exchange_init`, `exchange_respond`, `exchange_finish`, `exchange_complete` return `Error` (`.Invalid_State` and `.Pending_Body` are `.Wrong_Phase`, `.Length_Mismatch` is `HTTP_Error.Invalid_Content_Length`, `.Invalid_Head` + `protocol` is the `HTTP_Error`, `.Budget_Rejected` + `budget` the `Budget_Scope_Error`, `.Allocation_Failed` + `allocation` the allocator's error); `exchange_fail` takes `Error`; `Exchange_Body.failure` is `Error` |
| `HTTP_Error` (`http.Error`, the union), `HTTP_General_Error` (`http.HTTP_Error`) | `HTTP_Error` is `http.HTTP_Error`; the union `http_url_parse` and `http_alt_svc_parse` return is `HTTP_Parse_Error` |
| `Owned_Error` (`owned.Error`), `Owned_General_Error` (`owned.Owned_Error`) | `Owned_Error` is `owned.Owned_Error`; the union of the `owned_*` chunk procedures is `Owned_Chunk_Error` |
| `H2_General_Error` (`http2.HTTP2_Error`) | `HTTP2_Error` |
| `H2_Engine_Error` (`http2.Error`) | removed: its variants `HTTP2_Error`, `H2_Error_Code`, `mem.Allocator_Error` and `Budget_Scope_Error` are the root's |

A certificate condition has one owner, as in Go (crypto/tls wraps crypto/x509's error and never declares its own "expired"). `Certificate_Error` (package `tls`) and `x509.Error` are variants of the root's `Error`, so `*_failure` reports either, and `Cert_Pool` reports a bundle without certificates as Go's `AppendCertsFromPEM` does, with a bool:

| Old | New |
| --- | --- |
| `Certificate_Error.Leaf_Expired`, `.Leaf_Not_Yet_Valid` | `x509.Error.Expired`, `.Not_Yet_Valid` |
| `Certificate_Error.Key_Usage`, `.Extended_Key_Usage` | `x509.Error.Incompatible_Usage` |
| `Certificate_Error.Unhandled_Critical` | `x509.Error.Unhandled_Critical_Extension` |
| `Certificate_Error.Malformed_Certificate` | the `x509.Error` the parse returned (`.Malformed`, `.Unsupported_Algorithm`, ...) |
| `Certificate_Error.Malformed_PEM` | `.No_Certificate_PEM` (no PEM data in the chain input), `.No_Key_PEM` (none in the key input), `.Key_PEM_Is_Certificate` (a CERTIFICATE block where the key belongs); `.Malformed_PEM` stays for framing Go would skip: a block that does not open its input, data after the key, a non-CERTIFICATE block later in the chain |
| `Certificate_Error.Key_Mismatch` when the key's type is not the leaf's | `.Key_Type_Mismatch`; `.Key_Mismatch` stays for a key of the leaf's type that is not its key |
| `Certificate_Error.No_Certificate` | `.No_Certificates` (Go's errNoCertificates) |
| `Certificate_Error.Capacity` | `.Too_Many_Generations` |
| `Cert_Pool_Error.No_Certificates` | removed: `cert_pool_parse`, `cert_pool_load_file` and `cert_pool_load_system` return `(added: bool, failure: Error)`; a bundle or store without a certificate is `added == false` with no error |
| `Cert_Pool_Error.Read_Failed` | removed: a store that could not be read is its `os.Error` |
| `cert_pool_*` errors of a bundle or a certificate (`General_Error.Invalid_Trust_Roots`) | the `pem.Error`, `x509.Error` or `os.Error` itself; a bound stays `General_Error.Limit_Exceeded` |
| `assert(async.cert_pool_parse(&roots, pem) == nil)` | `added, failure := async.cert_pool_parse(&roots, pem)`, then `added && failure == nil` |

`Malformed_Key` and `Unsupported_Key` keep their names: the loader tells a key whose DER is not a PKCS#1, SEC 1 or PKCS#8 key from a key of a type or size it does not sign with, and Go's messages have no name for either.

`H3_Client_Error`, `WS_Error`, `WS_Frame_Error`, `WS_Message_Error`, `Budget_Error`, `Budget_Allocator_Error` and `TLS_Error` keep their names. `runtime.Scheduler_Error` is `General_Error`.

**Hosts check** (read only, at their current trees). Saba reads `error.kind` 259 times and `err.kind` 50 times, writes about 135 `{kind = .X}` literals (some are Saba's own types), names `async.Error_Kind` 4 times and `network_cause` 10 times, and calls `h3_exchange_failure` and `h3_tunnel_failure` (2 each, into `async.H3_Failure` fields) and `h2_client_failure(...).error` once: rewrite the reads as above, keep `async.Error` in the `H3_Failure` fields and read the peer code with `h3_exchange_peer_code`/`h3_tunnel_peer_code`. Checks of the renamed members (`kind == .X`, `case .X`, `{kind = .X}`, some on Saba's own enums): `Peer_Closed` 12, `Closed` 22, `Cancelled` 19, `Timeout` 26 (each one either `.Deadline_Exceeded` or `is_timeout`), `Refused` 3, `Unsupported` 2, `Network_Error` 10 (`is_network_error`, or the core:net enum it means; Saba names `Network_Unreachable` 4 times), `System_Error` 1. Surf reads `error.kind` 287 times, names `async.Error_Kind` once, reads `network_cause` 6, `allocation_cause` 4 and `system_code` 3 times, keeps an `async.WS_Failure` (`upgrade.status`, `.upgrade`, `.http.kind`, `.tls`: use `ws_dial_failure` and `ws_dial_status`), reads `client_exchange_failure(...)`'s `.http`, `.h2.http`, `.h3.http`, `.decode` and `.tls` (13 field reads: one `client_exchange_failure` value now, switch on its variant), and takes `async.Owned_Error` in `body_chunk_error` as the owned union: that is `async.Owned_Chunk_Error` now. Its checks of the renamed members: `Peer_Closed` 6, `Closed` 20, `Cancelled` 15, `Timeout` 8, `Invalid_Socket` 1, `No_Progress` 1, `Refused` 6, `Unsupported` 1, `Network_Error` 1. Neither host names `Certificate_Error.Capacity` or the removed certificate members. Both call the cert pool's loaders under their old `root_pool_*` names today: Saba `root_pool_parse` 10 times and `root_pool_load_file` 6 times (37 with `root_pool_destroy`, whose shape does not change), surf `root_pool_parse` once, `root_pool_load_file` twice and `root_pool_load_system` twice. Each loader call becomes `added, failure := async.cert_pool_parse(&roots, pem)` (or `cert_pool_load_file`, `cert_pool_load_system`) and checks `added && failure == nil`, and a check of "no certificates" reads `!added`.

### One Certificate, chosen per handshake; TLS configs take Go's names

A host now holds one handle, `Certificate` (Go's `tls.Certificate`): a chain and its private key, loaded by `certificate_from_pem` (Go's `X509KeyPair`) and replaced in place by `certificate_replace` while connections run. The credential, the credential store and the lease were three names for it; they are one now, and each operation exists once, on `^Certificate`. Inside, a Certificate keeps what the store did: generations (at most `CERTIFICATE_MAX_GENERATIONS`, 4), handshakes pinning one (`CERTIFICATE_MAX_HANDSHAKES`, 1024), `CERTIFICATE_MAX_RETAINED_BYTES` (16 MiB), and the wiping of a retired generation's key when its last handshake ends. A handshake pins its generation itself; the lease, the parsed generation and the signing procedures are private to `tls`.

A server takes a list and a callback, as Go's `Config.Certificates` and `Config.GetCertificate`: `get_certificate(hello, user)` is called with a `Client_Hello_Info` (server name, ALPN protocols, signature schemes, QUIC transport parameters) when it is set and the list is empty or the client named a server; what it returns is served, and nil falls back to the list. With one certificate it is served; with several, the first whose leaf names the server the client asked for (SNI) and whose key signs with a scheme the client offers (see "The server picks a certificate the client can verify"), else the first that names it, else the first. With none, the handshake fails with `Certificate_Error.No_Certificates`. A client takes `certificates` and `get_client_certificate(info, user)` (Go's `GetClientCertificate`, with a `Certificate_Request_Info` holding the signature schemes of the server's CertificateRequest): the callback's choice, else the first certificate whose key signs with a scheme the server accepts, else none.

Every TLS configuration field takes Go's name where Go has the concept.

Types (`shared:async/tls`, and the root's alias where it has one):

| Old | New |
| --- | --- |
| `Credential_Store` (root and `tls`) | `Certificate` |
| `Credential` | private: the generation a `Certificate` holds |
| `Credential_Lease` | private: a handshake pins its generation |
| `Credential_Store_Config`, `CREDENTIAL_STORE_DEFAULT_CONFIG` | private; the bounds are `CERTIFICATE_MAX_GENERATIONS`, `CERTIFICATE_MAX_HANDSHAKES`, `CERTIFICATE_MAX_RETAINED_BYTES` |
| `Credential_Store_Stats` | `Certificate_Stats` (root alias too), without `config` |
| `Credential_Error` and `Credential_Store_Error` (root and `tls`) | `Certificate_Error` (one enum: they named one concept) |
| `Credential_Limits`, `Credential_Storage_Usage`, `Credential_Signature_Scheme`, `Credential_Certificate_Algorithms`, `Credential_Certificate_PSS_Parameters` | private |
| `Root_Pool` (root and `tls`) | `Cert_Pool` (Go's `x509.CertPool`) |
| `Root_Error`, root `TLS_Root_Error` | `Cert_Pool_Error`, `TLS_Cert_Pool_Error` |
| `Client_Auth_Mode` (root and `tls`) | `Client_Auth_Type` (Go's `ClientAuthType`) |
| none | `Client_Hello_Info`, `Get_Certificate`, `Certificate_Request_Info`, `Get_Client_Certificate` (root aliases too), `CLIENT_HELLO_INFO_MAX_PROTOS`, `CLIENT_HELLO_INFO_MAX_SCHEMES` |

Procedures:

| Old | New |
| --- | --- |
| root `credential_store_from_pem(chain, key, allocator)`; `credential_create` + `credential_store_create` + `credential_store_replace` | `certificate_from_pem(chain_pem, key_pem, allocator)` (root alias too) |
| `credential_store_replace(store, &credential)` (rotation) | `certificate_replace(cert, chain_pem, key_pem)` (root alias too): parses with the Certificate's allocator; on failure the Certificate is unchanged |
| root `credential_store_destroy(store)`; `tls.credential_store_destroy(&store)`; `credential_destroy` | `certificate_destroy(cert)` (root alias too): takes the handle, not the variable; nil is no error; `.Busy` while a handshake still uses a generation |
| `credential_store_close`, `credential_store_stats` | `certificate_close`, `certificate_stats` (root alias of `certificate_stats`) |
| `credential_store_fingerprint(store, lease)`, `credential_fingerprint(credential)` | `certificate_fingerprint(cert)` (root alias too): the current leaf |
| `credential_store_certificate_count(store, lease)`, `credential_certificate_count(credential)` | `certificate_count(cert) -> (int, Error)` |
| `credential_store_certificate_der(store, lease, i)`, `credential_certificate_der(credential, i)` | `certificate_der(cert, i, allocator) -> ([]u8, Error)`: a copy, which a later `certificate_replace` does not change |
| `credential_store_acquire`, `credential_store_release`, `credential_lease_retain`, `credential_lease_generation` | private; `certificate_stats(cert).current_generation` is the generation new handshakes use |
| `credential_store_signature_scheme`, `credential_store_sign_sha256`, `credential_store_sign_digest_pss_sha256`, `credential_store_check_server_leaf`, `credential_store_check_client_leaf`, `credential_store_certificate_algorithms`, `credential_store_certificate_pss_parameters`, and their `credential_*` forms, `credential_storage_usage` | private: what a handshake does with its pinned generation |
| `root_pool_parse`, `root_pool_load_file`, `root_pool_load_system`, `root_pool_destroy` (root and `tls`) | `cert_pool_parse`, `cert_pool_load_file`, `cert_pool_load_system`, `cert_pool_destroy` |
| `server_handshake_start_flight(owner, store, now)` | `server_handshake_start_flight(owner, cert, now)`; `server_handshake_select_certificate(owner, certificates, get_certificate, get_certificate_user)` chooses `cert` as Go's `getCertificate` does |
| `quic_application_secrets_mutual(…, identity, allocator, identity_lease, session, early_allowed)`, `quic.handshake_authenticate_server(…, identity, allocator, identity_lease, session, early_allowed)` | `(…, certificates, allocator, get_client_certificate, get_client_certificate_user, session, early_allowed)` |

Configuration fields:

| Struct | Old | New |
| --- | --- | --- |
| `Accept_TLS_Config` | `store` | `certificates: []^Certificate`, `get_certificate`, `get_certificate_user` (one of the two is required) |
| `Accept_TLS_Config` | `alpn` | `next_protos` |
| `Dial_TLS` | `roots` | `root_cas` |
| `Dial_TLS` | `alpn` | `next_protos` |
| `Dial_TLS` | `session_cache` | `client_session_cache` |
| `Dial_TLS` | `client_credentials` | `certificates`, `get_client_certificate`, `get_client_certificate_user` |
| `H3_Listener_Config`, `http3.Live_Config` | `credentials` | `certificates`, `get_certificate`, `get_certificate_user`; `Server_Config` fills both from `tls` when both are nil |
| `tls.Config` | `alpn_protocols` | `next_protos` |
| `tls.Config` | `session_cache` | `client_session_cache` |
| `tls.Config` | `client_credentials` | `certificates`, `get_client_certificate`, `get_client_certificate_user` |
| `tls.Config` | `client_credential_lease` | removed: no user outside the package's tests; a handshake pins its own generation |
| `tls.Config` | `unsafe_skip_verify`, `unsafe_secret_logger` | `insecure_skip_verify`, `key_log_writer` (the Socket's `client_handshake` keeps upstream's parameter names) |
| `tls.Server_Async_Config` | `store` | `certificates`, `get_certificate`, `get_certificate_user` |
| `tls.Server_Async_Config` | `credential_time` | `current_time` |
| `tls.Server_Handshake_Parameters_Config` | `alpn_protocols` | `next_protos` |
| `Client_Auth_Config` | `mode` | `client_auth` |
| `Client_Auth_Config` | `roots` | `client_cas` |
| `tls.Quic_Session_Scope` | `identity`, `identity_lease` | `certificates`, `get_client_certificate`, `get_client_certificate_user` |
| `http3.Client_Request` | `client_credentials`, `client_credential_lease` | `certificates` (at most `http3.MAX_CLIENT_CERTIFICATES`, 8), `get_client_certificate`, `get_client_certificate_user` |

Enum members:

| Enum | Old | New |
| --- | --- | --- |
| `Client_Auth_Type` | `Disabled` | `No_Client_Cert` |
| `Client_Auth_Type` | `Request` (a client may send none; one it sends must verify) | `Verify_Client_Cert_If_Given` |
| `Client_Auth_Type` | `Require` | `Require_And_Verify_Client_Cert` |
| `Certificate_Error` | `Credential_Error`'s members | the same names |
| `Certificate_Error` | `Credential_Store_Error.Invalid_Store` | `.Invalid_Handle` (the credential's name for a nil handle) |
| `Certificate_Error` | `Credential_Store_Error.Store_Closed` | `.Certificate_Closed` |
| `Certificate_Error` | `Credential_Store_Error.Store_Empty` | `.No_Certificates`, which also reports a handshake with no certificate to serve |
| `Certificate_Error` | `Credential_Store_Error.Invalid_Lease`, `.Busy`, `.Capacity`, `.Identity_Exhausted` | the same names |
| `Client_Error` | `Invalid_Client_Credentials` | `Invalid_Client_Certificate` (a nil entry in `certificates`) |

Go's `RequestClientCert` and `RequireAnyClientCert`, which accept a client certificate without verifying it, have no member: the engine verifies every certificate it accepts.

Kept, with the reason: `server_name` (Go's `ServerName`); `require_alpn`, `remember_tickets`, `session`, `early_data`, `offer`, `no_system_roots`, `handshake_timeout`, `close_timeout`, `max_owned_bytes` and `max_handshake_records` (Go's `Config` has no such field: Go stores tickets whenever `ClientSessionCache` is set, bounds the handshake with a context and fails an ALPN mismatch without a "require"); `tickets` and `Server_Ticket_Config` (Go's `SessionTicketsDisabled` and `SetSessionTicketKeys` are a different shape: our keys rotate as a value the host owns); `Client_Auth_Config` as a struct (Go has its three fields flat in `Config`); `current_time` (Go's `Time` is a clock, ours an instant, and Odin cannot name a field `time` beside the `time` package); `_cipher_suites` and `_groups` (internal, for tests).

Behaviour:

- `certificate_destroy` takes the handle and leaves the caller's variable as it was: a `defer certificate_destroy(cert)` after an explicit destroy now frees twice; set the variable to nil after an explicit destroy.
- A configuration borrows its `certificates` slice as it borrows `next_protos`: keep the slice (not only the certificates) alive while the Stream, server or Client uses the configuration. A compound literal in a procedure that returns before the connection ends leaves a dangling slice; `get_certificate` with the certificate as `get_certificate_user` needs no slice.
- An HTTP/3 client lane no longer holds a lease on its client certificate for its whole life: the handshake pins the generation while it signs, as the TCP client does. A replaced certificate still opens a new lane (the lane key includes each certificate's current generation).
- A closed client certificate in the list is skipped, as Go skips one that does not fit the request; before, a closed client store failed the handshake with `Authentication_Failed`. An HTTP/3 request naming a closed certificate is still refused before dialing (`.Certificate`).

**Hosts check** (read-only grep of ~/dev/projects/saba and ~/dev/projects/surf):

- Saba is pinned before "The credential packages are part of tls": it imports `shared:async/tls/credentials/store` (`Store`, `create`, `replace`, `stats`, `close`, `destroy`, `acquire`, `release`, `fingerprint`, `Error_Kind`; 15 `store.Store`, 22 `credential_store.destroy` and more, mostly in tests) and `shared:async/tls/credentials` (`create`, 18 in tests). Each becomes `tls.Certificate` with `certificate_from_pem`, `certificate_replace` (PEM in place of a parsed credential), `certificate_stats`, `certificate_close`, `certificate_destroy`, `certificate_fingerprint`; its one `acquire`/`release` pair (a test reading a fingerprint) becomes `certificate_fingerprint`. src/core/connection.odin sets `Server_Async_Config.store` (now `certificates`, a slice the connection borrows), `parameters.alpn_protocols` (now `next_protos`) and reads `stats.closed` and `stats.current_generation` (unchanged). src/core/http3.odin sets `Live_Config.credentials` (now `certificates` or `get_certificate`). It uses `tls.Root_Pool` 25 times, `root_pool_destroy` 21, `root_pool_parse` 10, `root_pool_load_file` 6 and `async.Root_Pool` 6 (`Cert_Pool`, `cert_pool_*`), and `tls.Client_Auth_Config` 7 times with `mode` and `roots` (`client_auth`, `client_cas`, and the member names above).
- surf: `async.credential_store_from_pem` 2, `async.credential_store_destroy` 3, `async.Credential_Store` 3 and `async.Credential_Error` 1 (src/types.odin's `Client_Credentials` wraps the store) become `certificate_from_pem`, `certificate_destroy`, `Certificate`, `Certificate_Error`. src/origin.odin and src/websocket.odin set `Dial_TLS{roots, client_credentials, session_cache}`: `root_cas`, `certificates` (a slice that must live as long as the Client, for instance a `[1]^async.Certificate` beside the certificate in `Client_Credentials`) and `client_session_cache`. `async.Root_Pool` 4, `root_pool_destroy` 3, `root_pool_load_system` 2, `root_pool_parse` 1, `root_pool_load_file` 1 and `tls.Root_Pool` 5 become `Cert_Pool` and `cert_pool_*`. Its tests set `Dial_TLS.roots` and `tls.Config.alpn_protocols`.

### One-area error enums are named after their package; the root spells HTTP in capitals

A package whose causes are one area names its enum after the package, acronyms in capitals, as Odin's `PNG_Error` and `ZLIB_Error` do. `General_Error` stays only where a package has several areas and a shared bucket (`tls`). The unions keep their name, `Error`, and their variants; only the enum's name changes, so `err == .Invalid_URL`, `return .Closed` and `err != nil` read as before.

| Package | Old | New |
| --- | --- | --- |
| `shared:async/http` | `General_Error` | `HTTP_Error` |
| `shared:async/http/hpack` | `General_Error` | `HPACK_Error` |
| `shared:async/http/v2` | `General_Error` | `HTTP2_Error` (`Error_Code` unchanged) |
| `shared:async/http/v3` | `General_Error` | `HTTP3_Error` (`Error_Code` unchanged) |
| `shared:async/owned` | `General_Error` | `Owned_Error` |

The root spells HTTP in capitals, as it does `TLS_`, `QUIC_`, `WS_`, `H2_` and `H3_`. Procedure names keep the snake case `http_` prefix (`http_url_parse`, `http_status_text`).

| Root, old | Root, new |
| --- | --- |
| `Http_Request` | `HTTP_Request` |
| `Http_Header` | `HTTP_Header` |
| `Http_Method` | `HTTP_Method` |
| `Http_URL` | `HTTP_URL` |
| `Http_Response_Head` | `HTTP_Response_Head` |
| `Http_Status` | `HTTP_Status` |
| `Http_Alt_Svc` | `HTTP_Alt_Svc` |
| `Http_Error` (the union `http.Error`) | `HTTP_Error` |
| `Http_General_Error` (the enum, now `http.HTTP_Error`) | `HTTP_General_Error` |

At the root, `<Prefix>_Error` names a package's union, the type its procedures return and the root's failure structs hold (`HTTP_Error`, `Owned_Error`, `TLS_Error`, `WS_Error`, `Budget_Error`); the package's own enum, whose name already carries the package, takes `<Prefix>_General_Error`. So `Owned_Error` (`owned.Error`), `Owned_General_Error` (now `owned.Owned_Error`), `H2_Engine_Error` (`http2.Error`) and `H2_General_Error` (now `http2.HTTP2_Error`) keep their root names. A consumer that imports a capsule writes `http.HTTP_Error.Invalid_URL` where it wrote `http.General_Error.Invalid_URL`; one that imports only `shared:async` writes `async.HTTP_General_Error.Invalid_URL`.

**Hosts check**: Saba uses `async.Http_Request` in three e2e clients (`tests/e2e/http2_websocket/client/client.odin`, `tests/e2e/http3/websocket_client/client.odin`, `tests/e2e/http3/trailers_client/client.odin`): rename to `async.HTTP_Request`. surf uses `async.Http_Header`, `async.Http_Method`, `async.Http_Request`, `async.Http_URL` and `async.Http_Error` (`src/types.odin`, `src/request.odin`, `src/submit.odin`, `src/surf.odin`, `src/redirect.odin`, `src/origin.odin`, `src/response.odin`, `src/websocket.odin`): rename each to its `HTTP_` form; its `async.Http_Error_Kind` (`src/types.odin`, `src/submit.odin`) becomes `async.HTTP_General_Error` (the section "Capsule errors are unions, one per package" below). surf's `async.Owned_Error` keeps its name. Neither host names a capsule's `General_Error` of `http`, `hpack`, `http/v2`, `http/v3` or `owned`.

### Package tls reports one error union

`tls.Error` (`TLS_Error`) is the only error type of `shared:async/tls`, as `Error` is in the fork's `core:crypto/tls`, and every procedure of the package that reports an error returns it. The thirteen structs of the shape `{kind, cause...}` that the engine procedures returned are gone, and so are the twenty-odd enums behind them: a cause has one name in the package, in the enum of its area, and no member name appears in two of the package's enums.

```odin
Error :: union #shared_nil {
	runtime.Allocator_Error, io.Error, net.TCP_Send_Error, net.TCP_Recv_Error, net.Dial_Error,
	General_Error, Protocol_Error,
	Client_Error, Hello_Error, Record_Error, Handshake_Error, Authentication_Error,
	Root_Error, Server_Handshake_Error, IO_Error,
	Credential_Error, Credential_Store_Error,
	net.Network_Error, os.Error, x509.Error, pem.Error,
}
```

The procedures of the facade return what they returned before, with the same values: `runtime.Allocator_Error`, `io.Error`, `net.TCP_Send_Error`, `net.TCP_Recv_Error`, `net.Dial_Error`, `General_Error` and `Protocol_Error`. The other variants are what the engine procedures (`engine_*`, `finished_encode`, `record_seal`, the server handshake's events) and the `result` of an `Async_Handshake_Operation` or a `Server_Async_Handshake_Operation` hold.

| Old type | New |
| --- | --- |
| struct `Handshake_Error` + `Handshake_Error_Kind`, struct `Handshake_Keys_Error` + kind, `Key_Schedule_Error`, `Finished_Error`, struct `Quic_Secret_Error` + `Quic_Secret_Kind` | enum `Handshake_Error` |
| struct `Client_Hello_Send_Error` + kind, struct `Server_Hello_Read_Error` + kind, `Server_Hello_Error`, `Client_Hello_Error` | enum `Hello_Error`; what `Client_Hello_Error` named is a `Client_Error` or `General_Error` |
| `Record_Error`, struct `Record_Read_Error` + kind, struct `Handshake_Record_Read_Error` + kind, `Record_Protection_Error` | enum `Record_Error` |
| struct `Authentication_Error` + kind, struct `TLS12_Authentication_Error` + kind | enum `Authentication_Error` |
| struct `Root_Error` + `Root_Error_Kind` | enum `Root_Error` |
| struct `IO_Error` + `IO_Error_Kind`, struct `Server_Async_Failure` + kind | enum `IO_Error` |
| struct `Dial_Error` + `Dial_Error_Kind` | no type: `General_Error.Invalid_State`, a `Client_Error`, a `net.Dial_Error` or `General_Error.Name_Resolution_Failed`, or the handshake's error |
| `Server_Handshake_Error` (the type of `server_handshake_*` results and of `Server_Handshake_Event.error`) | the same enum without the causes `General_Error` has; the procedures and the field are `Error` |

A member that only said which field to read is gone, and the cause is the variant: `.Client_Hello_Failed`, `.Server_Hello_Failed`, `.Server_Flight_Read_Failed`, `.Finished_Failed`, `.Finished_Write_Failed`, `.Deadline_Failed`, `.Allocation_Failed` (`Handshake_Error`); `.Encode_Failed`, `.Write_Failed`; `.Record_Read_Failed`, `.Peer_Alert`; `.Header_Read_Failed`, `.Body_Read_Failed`, `.Decryption_Failed`; `.Derivation_Failed`; `.Certificate_Chain_Invalid`; `.Handshake_Failed`, `.Transport_Read_Failed`, `.Transport_Write_Failed`, `.Transport_Close_Failed`, `.Unexpected_EOF`, `.Encryption_Failed`; `.TCP_Dial_Failed`; `.Invalid_PEM`, `Root_Error`'s `.Allocation_Failed`; `.Handshake`, `.Record`, `.Transport` (`Server_Async_Failure`). A transport failure is a `net.Network_Error` (`Connection_Error.Peer_Closed` for an end of stream without close_notify), a certificate or chain an `x509.Error`, a bundle a `pem.Error`, a file an `os.Error`, an allocation a `runtime.Allocator_Error`, and an alert the peer sent a `Protocol_Error`.

A member that moved or changed its name (old enum.member → new enum.member; a member not listed keeps its name in the area enum of the table above):

| Old | New |
| --- | --- |
| every `Invalid_State` | `General_Error.Invalid_State`, except `Handshake_Keys_Error.Invalid_State` → `Handshake_Error.Key_Derivation_Failed` and the server's protected record without read keys → `Record_Error.No_Read_Keys` |
| every `Destination_Undersized` | `General_Error.Destination_Undersized` (new member) |
| `Client_Hello_Send_Error.Entropy_Unavailable`, `Server_Handshake_Error.Entropy_Unavailable` | `General_Error.Entropy_Unavailable` |
| `Server_Handshake_Error.Invalid_Config`, `.Cancelled` | `General_Error.Invalid_Config`, `.Cancelled` |
| `General_Error.Credential_Failed`, `Server_Handshake_Error.Credential_Failed`, `Server_Handshake_Error.Signing_Failed` | gone: a credential that could not be used is the `Credential_Error` or `Credential_Store_Error` the credential reported (`.Signing_Failed`, `.Key_Mismatch`, `.Invalid_Lease`, ...), also from the server handshake's facade |
| `Server_Handshake_Error.Identity_Exhausted` | `Server_Handshake_Error.Event_Identity_Exhausted` (`Credential_Store_Error.Identity_Exhausted` is the store's) |
| `Quic_Secret_Kind.Invalid_Input`, `Credential_Error.Invalid_Input`, `Credential_Store_Error.Invalid_Input` | `General_Error.Invalid_Input` (new member) |
| `Credential_Store_Error.Invalid_Config`, `Credential_Error.Entropy_Unavailable` | `General_Error.Invalid_Config`, `General_Error.Entropy_Unavailable` |
| `Credential_Error.Allocation_Failed` | `runtime.Allocator_Error.Out_Of_Memory` |
| `Credential_Error.Not_Yet_Valid`, `.Expired` | `x509.Error.Not_Yet_Valid`, `.Expired` (see the root wave's section) |
| `Credential_Error.Unsupported_Signature_Scheme` | `Credential_Error.Unsupported_Signing_Scheme` (`Authentication_Error.Unsupported_Signature_Scheme` is the peer's) |
| `Credential_Store_Error.Closed`, `.Empty` | `Credential_Store_Error.Store_Closed`, `.Store_Empty` (io.Error has the old names) |
| `Server_Handshake_Error.Limit`, `Server_Async_Failure_Kind.Limit` | `General_Error.Limit_Exceeded` |
| `Authentication_Error.Invalid_Trust_Roots` | `General_Error.Invalid_Trust_Roots` |
| `Authentication_Error.Invalid_Server_Name` | `General_Error.Invalid_SNI_Hostname` |
| `Client_Hello_Error.Invalid_Server_Name`, `.Invalid_ALPN`, `Quic_Secret_Kind.Invalid_ALPN` | `Client_Error.Invalid_Server_Name`, `Client_Error.Invalid_ALPN` |
| `Handshake_Error_Kind.Invalid_ALPN` | `Handshake_Error.Unoffered_ALPN` |
| `Handshake_Error_Kind.Unsupported_Extension` | `Handshake_Error.Unexpected_Extension` |
| `Server_Hello_Error.Unsupported_Extension` | `Hello_Error.Unsolicited_Extension` |
| `Server_Hello_Error.Unexpected_Handshake_Type` | `Hello_Error.Not_A_Server_Hello` |
| `Server_Hello_Error.Duplicate_Extension`, `.Unsupported_Version` | `Hello_Error.Repeated_Extension`, `.Unsupported_TLS_Version` (x509.Error has the old names) |
| `Server_Hello_Read_Error_Kind.Invalid_Change_Cipher_Spec`, `.Record_Boundary_Violation`, `.Invalid_Server_Hello` | `Hello_Error.Invalid_Compatibility_Record`, `.Server_Hello_Unaligned`, `.Server_Hello_Unreadable` |
| `Server_Hello_Read_Error_Kind.Too_Many_Change_Cipher_Specs`, `.Interleaved_Record` | `Record_Error.Too_Many_Change_Cipher_Specs`, `.Interleaved_Record` |
| `Truncated`, `Length_Mismatch`, `Message_Oversized` of `Server_Hello_Error`, `Server_Hello_Read_Error_Kind`, `Authentication_Error_Kind`, `TLS12_Authentication_Error_Kind` | `Handshake_Error.Truncated`, `.Length_Mismatch`, `.Message_Oversized` |
| `Authentication_Error_Kind.Invalid_Certificate` | `Authentication_Error.Empty_Certificate` |
| `Authentication_Error_Kind.Length_Mismatch` of a CertificateVerify (with `message_type`) | `Authentication_Error.Certificate_Verify_Length_Mismatch` |
| `TLS12_Authentication_Error_Kind.Unexpected_Message` | `Authentication_Error.Unexpected_Handshake_Type` |
| `TLS12_Authentication_Error_Kind.Invalid_Signature` | `Authentication_Error.Invalid_Signature` |
| `Finished_Error.Invalid_Length`, `.Unexpected_Handshake_Type` | `Handshake_Error.Invalid_Finished_Length`, `.Not_A_Finished` |
| `Quic_Secret_Kind.Malformed`, `.Unsupported`, `.Derivation_Failed`, `.Authentication_Failed`, `.Finished_Failed` | `Handshake_Error.Malformed_Message`, `.Unsupported_By_QUIC`, `.Key_Derivation_Failed`, `.Authentication_Failed`, the Finished's own cause |
| `Handshake_Error.plaintext_alert` | `Handshake_Error.Extensions_Overrun` |
| `Handshake_Error.upstream_alert` | the `Protocol_Error` itself |
| `Record_Protection_Error.Authentication_Failed` | `Record_Error.Tag_Mismatch` |
| `Record_Protection_Error.Record_Oversized`, `.Empty_Handshake`, `.Invalid_Alert_Length`, `.Invalid_Legacy_Version` | `Record_Error.Ciphertext_Oversized`, `.Empty_Inner_Handshake`, `.Invalid_Inner_Alert_Length`, `.Invalid_Record_Version` |
| `Handshake_Record_Read_Error_Kind.Invalid_Change_Cipher_Spec` + `record = .Invalid_Change_Cipher_Spec_Length` | `Record_Error.Flight_Change_Cipher_Spec_Length` |
| `Handshake_Record_Read_Error_Kind.Unexpected_Content_Type` with `content_type = .Alert` | `Record_Error.Unprotected_Alert` |
| `IO_Error_Kind.Encryption_Failed` and `Handshake_Error_Kind.Finished_Write_Failed` with `protection` | `Record_Error.Seal_Failed` (`record_seal` itself still names the cause) |
| `IO_Error_Kind.EOF` | `Protocol_Error.Close_Notify` |
| `IO_Error_Kind.Closed`, `.No_Progress` | `io.Error.Closed`, `io.Error.No_Progress` |
| `IO_Error_Kind.Invalid_Record` | `Record_Error.Invalid_Alert_Length` |
| `IO_Error_Kind.Unexpected_Content_Type`, `.Interleaved_Record`, `.Record_Boundary_Violation` | the same members of `Record_Error` |
| `Server_Async_Failure_Kind.Handshake` without `engine`, `.Post_Handshake` | `IO_Error.Handshake_Timeout`, `IO_Error.Invalid_Post_Handshake` |
| `Server_Handshake_Error.Malformed`, `.Unsupported`, `.Allocation_Failed`, `.No_Application_Protocol` | `Handshake_Error.Malformed_Message`, `Server_Handshake_Error.Unsupported_Offer`, `.Allocation_Refused`, `.No_Common_Protocol` |

How code that read one of the structs or enums changes:

| Old | New |
| --- | --- |
| `e.kind != .None`, `e != .None` (a `Server_Handshake_Error`, a `Finished_Error`, ...) | `e != nil` |
| `e.kind == .Malformed_Message`, `e == Finished_Error.Verification_Failed` | `e == .Malformed_Message`, `e == .Verification_Failed`: no enum is needed |
| `e.kind == .Authentication_Failed && e.authentication.kind == .Invalid_Signature` | `e == .Invalid_Signature` |
| `e.kind == .Transport_Write_Failed`, then `e.transport` | `cause, lost := e.(net.Network_Error)` |
| `e.kind == .Peer_Alert`, then `e.alert_level`, `e.alert_description` | `alert, alerted := e.(tls.Protocol_Error)`: the member is the alert. A level that is neither warning nor fatal is `.Decode_Error`, a description without a member `.Internal_Error`. A `Conn` whose handshake ended on the peer's alert has `peer_alerted` set |
| `e.written`, `e.received`, `e.transferred`, `e.wire_transferred` | a result of the procedure that wrote or read the record (`written, err := client_hello_send(conn)`); the transport operation's `result.count` on an `Async_Conn` or `Server_Async_Conn` |
| `IO_Error{kind = .Handshake_Failed, handshake = h}` | `h` itself: a transfer that ran the handshake fails with the handshake's error, which is also `Conn.handshake_error` |
| `encode_error == .None` after `tls.finished_encode` | `encode_error == nil` |

The root aliases the eight areas: `TLS_Client_Error`, `TLS_Hello_Error`, `TLS_Record_Error`, `TLS_Handshake_Error`, `TLS_Authentication_Error`, `TLS_Root_Error`, `TLS_Server_Handshake_Error` and `TLS_IO_Error`. Those enums are public. No root name is removed, and `TLS_Error` keeps its name in every signature and failure report. `General_Error` (`TLS_General_Error`) gains `Destination_Undersized` and `Invalid_Input` and loses `Credential_Failed`. The credential enums are the ones of the section "The capsules report a union of causes" below, with the member changes of the table above.

**Hosts check**: the values a host sees do not change; three things in its source can.

- A `switch cause in err` over a `TLS_Error` that lists every variant no longer does: surf's `tls_failure` (`src/types.odin:542`) is one. Make it `#partial` (the facade still returns only the seven variants it handles) or add a default.
- A `switch` over every member of `TLS_General_Error` needs cases for `.Destination_Undersized` and `.Invalid_Input` and loses `.Credential_Failed`: surf's `tls_general_failure` (`src/types.odin`, after `tls_failure`) is one. The facade does not return `.Destination_Undersized`; where it returned `.Credential_Failed` it returns the `Credential_Error` or `Credential_Store_Error`, which `error_from_tls` still makes `.Invalid_Config` (a closed, busy or full store is `.Closed`, `.Wrong_Phase`, `.Capacity`).
- `err == .Cancelled` against a `TLS_Error` names no enum, because `net.Connection_Error` has the member too: write `tls.General_Error.Cancelled`. Every other member of `General_Error` and every alert compares unqualified (`err == .Invalid_State`, `err == .Close_Notify`).

Neither host names one of the removed types, calls `finished_encode` or reads a `server_handshake_*` result as an enum: Saba and surf import `shared:async/tls` for the facade (`Conn`, `Config`, the credential store, trust roots) and read `TLS_Error`, `TLS_General_Error` and `tls.Protocol_Error`.

### The HTTP/2 and HTTP/3 engines report a union of causes

`shared:async/http/v2` and `shared:async/http/v3` reported every failure as a struct whose `kind` said which other field to read (`{kind, scope, code, stream_id, allocation, budget}` and `{kind, scope, code}`). Each is now a union, as in Odin's own packages: the variant says where the error came from and its value says what. The conditions are the ones reported before; only the way to read them changes. Whom an error ends (the stream or the connection) is not a cause, so `Error_Scope` travels beside the `Error` instead of inside it. The root's facades (`h2_*`, `h3_*`, `server_*`, `client_*`) return the root `Error` as before; `H2_Failure.engine` keeps its name and holds the union.

`shared:async/http/v2`:

```odin
Error :: union #shared_nil {
	General_Error,       // the engine's own checks
	Error_Code,          // the peer broke RFC 9113
	mem.Allocator_Error, // an allocator's answer (runtime.Allocator_Error)
	budget.Scope_Error,  // a budget scope's refusal
}
```

| Old | New |
| --- | --- |
| `Error {kind, scope, code, stream_id, allocation, budget}` | `Error :: union #shared_nil {General_Error, Error_Code, mem.Allocator_Error, budget.Scope_Error}` |
| `Error_Kind` | removed. `None`, `Invalid_Config`, `Invalid_State`, `Invalid_Input`, `Destination_Undersized`, `Overlapping_Buffers`, `Limit_Exceeded`, `Closed` are `General_Error`; the three below only pointed at another field |
| `kind = .Protocol_Violation` with `code` | the `Error_Code` itself: `e == Error_Code.Flow_Control_Error`; `_, violation := e.(Error_Code)` for "any violation" |
| `kind = .Allocation_Failed` with `allocation` | the `mem.Allocator_Error` itself: `e == mem.Allocator_Error.Out_Of_Memory`. A failure whose package kept no allocator answer is `.Out_Of_Memory` |
| `kind = .Budget_Rejected` with `budget` | the `budget.Scope_Error` itself (the enum that was `budget.Error`): `e == budget.Scope_Error.Closed` |
| `e.kind == .None`, `e.kind != .None` | `e == nil`, `e != nil` |
| `e.kind == .Invalid_State` (also `Invalid_Input`, `Destination_Undersized`, `Overlapping_Buffers`) | `e == .Invalid_State` |
| `e.kind == .Limit_Exceeded`, `.Closed`, `.Invalid_Config` | `e == h2.General_Error.Limit_Exceeded`, ...: `budget.Scope_Error` has members of the same three names, so the compiler asks for the type |
| `return {kind = .Invalid_State}`, `Error{kind = .Closed}` | `return .Invalid_State`, `h2.General_Error.Closed` |
| `switch e.kind { ... }` | `switch cause in e { case h2.General_Error: ...; case h2.Error_Code: ...; case mem.Allocator_Error: ...; case budget.Scope_Error: ... }` |
| `e.scope` | the `Error_Scope` returned after the `Error` by `stream_transition`, `stream_map_remote`, `stream_map_step`, `flow_window_update`, `flow_receive_consume` and the ten `*_payload_decode` procedures (`payload, e, scope := h2.data_payload_decode(frame)`), and the `scope` field of `Decode_Result` and `Feed_Result` |
| `e.scope` after `headers_validate`, `message_headers`, `message_data` | not returned: an `Error_Code` from them is always a stream error (a malformed message), any other error is local |
| `e.scope` after `settings_preview`, `settings_peer_apply`, `settings_pending_ack` | not returned: an `Error_Code` from them is always a connection error |
| `e.code == .Refused_Stream` after `stream_map_remote` | scope `.Stream`: the error is the local cause (`General_Error.Limit_Exceeded`, an allocator's error) and the stream is the one to refuse with `REFUSED_STREAM` |
| `e.stream_id` | removed: it was written and never read. The frame header or the handle the caller passed names the stream |
| `Terminal_Event {error}` | `Terminal_Event {error, code}`: `code` is the error code of the GOAWAY queued for it. A peer's violation has `error == code`; a budget scope that closed has `budget.Scope_Error.Closed` and `No_Error`; an engine fault has its cause and `Internal_Error` |
| `Feed_Result.error.scope == .Connection` | `Feed_Result.scope == .Connection`: the error is the one that ended the connection |
| `connection_abort(c, {kind = .Closed})` | `connection_abort(c)` or `connection_abort(c, h2.General_Error.Closed)` |
| `connection_fail(c, .No_Error)` reported `{.Protocol_Violation, .Connection, .No_Error}` | reports `General_Error.Closed` with `code = .No_Error`: `No_Error` names no fault, and a nil error would say the connection is alive |
| `limits_validate(l).kind == .None`, `connection_init(...).kind == .None` | `limits_validate(l) == nil`, `connection_init(...) == nil` |

Root names: `H2_Engine_Error` is the union; `H2_General_Error` and `H2_Error_Code` are new aliases of its variants (`Allocator_Error` and `Budget_Scope_Error` have root names). `failure.engine.kind == .Protocol_Violation` becomes `_, violation := failure.engine.(async.H2_Error_Code)`.

`shared:async/http/v3`:

```odin
Error :: union #shared_nil {
	General_Error, // the codec's own checks
	Error_Code,    // the peer broke RFC 9114 or RFC 9204
}
```

| Old | New |
| --- | --- |
| `Error {kind, scope, code}` | `Error :: union #shared_nil {General_Error, Error_Code}` |
| `Error_Kind` | removed. `None`, `Need_Input`, `Invalid_Config`, `Invalid_Input`, `Destination_Undersized`, `Overlapping_Buffers`, `Limit_Exceeded`, `Integer_Overflow`, `Invalid_Huffman`, `Blocked` are `General_Error` |
| `kind = .Protocol` with `code` | the `Error_Code` itself: `e == Error_Code.H3_Frame_Unexpected` |
| `e.kind == .None`, `e.kind == .Need_Input`, `e.kind == .Blocked` | `e == nil`, `e == .Need_Input`, `e == .Blocked` |
| `e.scope` | the `Error_Scope` returned after the `Error`: `frame, n, e, scope := http3.frame_decode(src, max)`. Every procedure that judges the peer's input returns it: `frame_decode`, `frame_payload`, `payload_varint`, `stream_frame`, `control_frame`, `message_frame`, `data_frame`, `headers_frame`, `uni_accept`, `section_check`, `trailers_check`, `headers_decode`, `headers_encode`, `trailer_frame`, `settings_scan`, `settings_decode`, `settings_encode`, `settings_apply`, `setting_bounds`, `setting_check`, `goaway_decode`, `goaway_encode`, `goaway_queue`, `goaway_receive`, `block_decode`, `block_wait`, `prefix_decode`, `walk_fields`, `represent`, `dynamic_entry`, `insert_staged`, `encoder_one`, `decoder_one`, `encoder_stream_decode`, `decoder_instruction`, `qpack_decode_required`, `qpack_peer_settings`, `qpack_feed_encoder`, `qpack_feed_decoder`, `qpack_drain_encoder`, `encode_control`, `encode_message`, `as_qpack` (which also takes the scope) |
| `e.code` | `http3.error_code(e, scope)`: the `Error_Code`'s own value; `H3_Excessive_Load` for a `Limit_Exceeded` with a scope (a frame over the payload cap, a field section over a QPACK limit, more interim responses than the client follows: the three places that set that code before); `None` otherwise |
| `connection_error(code)`, `stream_error(code)` returned an `Error` | return `(Error, Error_Scope)` |
| `Inbound.error.scope` | `Inbound.scope` |
| `die_h3(state, site, failure)`, `client_control_failure(c, e)`, `server_control_failure(s, e)` | take the scope after the error: `die_h3(state, site, failure, scope)` |
| a dead connection's `Live.reason`: `"<site> kind <kind> code <code>"` | `"<site> error <error> code <code>"` |

`Client_Error`, `Connect_IO_Status`, `Duplex_Status` and the other status enums of `http/v3` were enums already and are unchanged; the root's `H3_Failure.client` (`H3_Client_Error`) is unchanged.

**Hosts check**: Saba must change `src/core/http2.odin`, which drives the HTTP/2 engine itself: about 30 reads of `.kind` on an `h2.Error` (`limits_validate(...).kind`, `connection_init(...).kind`, `fed.error.kind`, `flushed.error.kind`, `life.error.kind`, `error.kind == .Limit_Exceeded`, `error.kind == .Invalid_State`, ...), `h2_connection_fatal(kind: h2.Error_Kind)` (its `switch` becomes a `switch cause in error` over the four variants: a `General_Error` other than `None`, `Limit_Exceeded` and `Closed`, or any `Error_Code`, is fatal) and the `h2.Error` that `h2_request_headers` returns. Its tests read the same fields in `tests/integration/core/http2_test.odin`, `tests/integration/core/http2_wire_test.odin` (`h2.Error_Kind.None`) and `tests/integration/offload/protocol_progress_test.odin` (`decoded.error.kind` of a `Decode_Result`). Saba imports `shared:async/http/v3` in `src/core/http3.odin` and 14 test files, but only for the listener, client and tunnel procedures and their status enums: none of them reads an `http3.Error`, so nothing changes there. surf imports neither package and does not read `H2_Failure.engine`: nothing to change.

### Capsule errors are unions, one per package

Odin's own packages report an error as a union of cause enums, one union per package (`os.Error`, `compress.Error`): the variant says where the error came from and its value says what. Seven capsule error types were a struct of a `kind` and cause fields instead, with kinds (`.Allocation_Failed`, `.Budget_Rejected`, `.Backing_Failed`, `.Credential_Failed`) that only said which other field to read. They are unions now, and those kinds are gone: a failed allocation is the allocator's own `mem.Allocator_Error`, a scope's refusal the scope's `Scope_Error`, a bad certificate chain or key the `Credential_Error`. The conditions reported are the same.

| Old | New |
| --- | --- |
| `owned.Error {kind, allocation}` (root `Owned_Error`) | `owned.Error :: union #shared_nil {General_Error, mem.Allocator_Error}` (root `Owned_Error`) |
| `owned.Error_Kind` | `owned.General_Error` (root `Owned_General_Error`, new), without `Allocation_Failed` |
| `budget.Error`, the enum of scope refusals (root `Budget_Error`) | `budget.Scope_Error` (root `Budget_Scope_Error`); members unchanged. The scope procedures (`reserve`, `create_child`, `close`, ...) return it, and the `budget` field of `H1_Failure`, `H2_Failure`, `WS_Close`, `Client_Failure` and `Exchange_Error`, and what `exchange_admission_error` returns, have this type |
| `budget.Allocator_Error {kind, budget, allocation}` (root `Budget_Allocator_Error`) | `budget.Error :: union #shared_nil {Scope_Error, Allocator_Error, mem.Allocator_Error}` (root `Budget_Error`), returned by `create`, `retain`, `allocate`, `allocate_pinned`, `resize`, `deallocate`, `rebind_allocation`, `retain_allocator`, `pin_allocator`, `allocation_cost` and the `scope_tree_*` procedures |
| `budget.Allocator_Error_Kind` | `budget.Allocator_Error`, an enum (root `Budget_Allocator_Error`), without `Budget_Rejected`, `Allocation_Failed` and `Backing_Failed` |
| `http.Error {kind, allocation}` (root `Http_Error`) | `http.Error :: union #shared_nil {General_Error, mem.Allocator_Error}` (root `Http_Error`) |
| `http.Error_Kind` (root `Http_Error_Kind`) | `http.General_Error` (root `Http_General_Error`), without `Allocation_Failed` |
| `hpack.Error {kind, allocation}`, `hpack.Error_Kind` | `hpack.Error :: union #shared_nil {General_Error, mem.Allocator_Error}`; `hpack.General_Error` without `Allocation_Failed` |
| `websocket.Message_Error {kind, allocation}` (root `WS_Message_Error`), the type of `WS_Close.message` | `websocket.Error :: union #shared_nil {Message_Error, mem.Allocator_Error}` (root `WS_Error`, new), returned by `message_prepare`, `message_finish`, `message_deliver` and `message_validate` |
| `websocket.Message_Error_Kind` | `websocket.Message_Error`, an enum (root `WS_Message_Error`), without `Allocation_Failed` |
| `compress.Brotli_Any_Error` | `compress.Error`; its variants, `Brotli_Error` among them, are unchanged |
| `tls.Credential_Fault` | `tls.Credential_Error`, the enum of what is wrong with a chain or key (root `Credential_Error`); for its members see "Package tls reports one error union" |
| `tls.Credential_Error {kind, credential, allocation}` (root `Credential_Error`) | `tls.Error` (root `TLS_Error`), which gains the variants `Credential_Error` and `Credential_Store_Error`. Every `credential_*`, `credential_store_*` and `credential_lease_*` procedure that returned `Credential_Fault` or the struct returns `tls.Error`, and so do the root's `credential_store_from_pem` and `credential_store_destroy` |
| `tls.Credential_Error_Kind` | `tls.Credential_Store_Error` (root `Credential_Store_Error`, new), without `Credential_Failed` and `Allocation_Failed` |

The root's `Credential_Error` changes meaning: it named the store's struct and names the credential's enum now, as in `tls`.

How a consumer rewrites its code:

| Old | New |
| --- | --- |
| `e.kind != .None`, `e.kind == .None` | `e != nil`, `e == nil` |
| `e.kind == .X`, `expect_value(t, e.kind, .X)` | `e == .X`, `expect_value(t, e, .X)` |
| the same when two variants of the union have a member `X` (the compiler says "Invalid type ... for implicit selector expression") | `e == budget.Allocator_Error.Overflow`: name the enum. No two enums of `tls` share a member |
| `return {kind = .X}`, `Http_Error{kind = .X}` | `return .X`, `Http_General_Error.X` |
| `switch e.kind { case .X: ... }` | `switch cause in e { case http.General_Error: switch cause { case .X: ... }; case mem.Allocator_Error: ... }` |
| `e.kind == .Allocation_Failed`, `e.allocation` | `allocation, failed := e.(mem.Allocator_Error)` |
| `budget`: `e.kind == .Budget_Rejected`, `e.budget` | `refusal, refused := e.(budget.Scope_Error)` |
| `budget`: `e.kind == .Backing_Failed` (from `deallocate` or `resize`) | `e.(mem.Allocator_Error)`: the backing allocator's error, as for a failed allocation |
| store: `e.kind == .Credential_Failed`, `e.credential == .Expired` | `_, bad := e.(tls.Certificate_Error)`, `e == x509.Error.Expired` |
| `x: budget.Error`, `async.Budget_Error` holding a scope's reason | `budget.Scope_Error`, `async.Budget_Scope_Error` |

What a union cannot say, and what replaces it:

- `budget.create` and `scope_tree_adopt_operation` returned `{kind = .Invalid_Config, budget = <reason>}` for a scope they could not use. They return the scope's reason (`Scope_Error.Invalid_Handle`, `.Invalid_Config`, `.Foreign_Root`, `.Overflow`). A caller that mapped every `budget` cause to "refused" must tell these from a refusal by value: the root and `http/v2` treat `Invalid_Config`, `Invalid_Handle` and `Foreign_Root` as the caller's configuration, `Allocation_Failed` as an allocation and the rest as a refusal, whichever procedure returned them.
- `scope_tree_open_operation` returned `{kind = .Allocation_Failed, budget = .Allocation_Failed}` when the child scope could not be allocated. It returns `Scope_Error.Allocation_Failed`.
- `.Allocation_Failed` and `.Backing_Failed` of the budget allocator are both a `mem.Allocator_Error`. Which one it was follows from the procedure: `deallocate` only frees; `resize` allocates, then frees.
- An `http.Error` could be `{kind = .Allocation_Failed}` with no cause. The HTTP/1.1 server (a request refused by its budget) and the HTTP/2 client (a response buffer that could not be allocated) record `.Out_Of_Memory` there now.

**Hosts check**: both hosts must change when they bump their pin.

- Saba uses `budget.Error` as the scope's enum in `src/core/server.odin` (two places), `src/websocket/websocket.odin`, `src/upstream/response.odin` and `tests/unit/offload/poll_test.odin`: rename to `budget.Scope_Error`. It takes `http.Error` in `src/core/request.odin` (`chunk_error_status`) and `src/core/response.odin` and `http.Error_Kind` in `tests/unit/core/chunked_request_test.odin`: read the value instead of `.kind`, and rename the enum to `http.General_Error`. `src/websocket/websocket.odin` holds a `codec.Message_Error`: it is `websocket.Error` now. Its credential store code (src/core and its tests, still on the pre-merge `tls/credentials/store` import; see "The credential packages are part of tls" below) reads `.kind` of the store's error and uses `Error_Kind`: the procedures return `tls.Error`, compared as above.
- surf takes `async.Owned_Error` (`src/types.odin`, `body_chunk_error`), `async.Budget_Allocator_Error` (`src/budget.odin`, `budget_allocator_error`: now `async.Budget_Error`, read by variant), `async.Budget_Error` as the scope's reason (`src/types.odin`, `src/budget.odin`: now `async.Budget_Scope_Error`), `async.Http_Error` and `async.Http_Error_Kind` (`src/surf.odin`, `src/types.odin`, `src/submit.odin`: now `async.Http_General_Error`, and an allocation failure is the union's `mem.Allocator_Error` variant, not a member of the enum) and `async.Credential_Error` (`src/types.odin`, `credentials_error`: what `credential_store_from_pem` returns is `async.TLS_Error`).
- Neither uses `hpack.Error` or `compress.Brotli_Any_Error`.

### QUIC is one package

`shared:async/quic/conn`, `shared:async/quic/harness`, `shared:async/quic/ecn` and `shared:async/quic/idle` are part of `shared:async/quic`, as `tls` is one package, so those four import paths are gone. `quic/harness` was never a test harness: it is the loss recovery, congestion control and packet-number model that every connection runs on, and its names say so now. `shared:async/quic/sim`, the simulated link that only tests import, is no longer part of the library: it is the test support package `tests/support/quic_sim`. Every public name is kept and nothing changes behaviour. The names `shared:async/quic` had before (`Handshake`, `handshake_*`, `Packet_Keys`, `Retry_Tokens`, `Reset_Secrets`, `Error`, `Role`, ...) keep their names, and so do the root's `QUIC_*` and `quic_*` aliases.

The connection is the package's main object, so most of `quic/conn` keeps its names (`Connection`, `read`, `write`, `close`, `cancel`, `ingest`, `pump`, `established`, `adopt_established`, `migrate`, `parse_frames`, `encode_*`, `exchange_udp`, ...: 112 names). A name that would not say what it acts on in a package this size takes its object's prefix:

| Old (import path and name) | New (`shared:async/quic`) |
| --- | --- |
| `quic/conn`: `init`, `destroy`, `stats`, `pending_ack`, `timer`, `on_timeout` | `connection_init`, `connection_destroy`, `connection_stats`, `connection_pending_ack`, `connection_timer`, `connection_on_timeout` |
| `quic/conn`: `Error`, `Phase`, `Material`, `Config`, `Timer` | `Connection_Error`, `Connection_Phase`, `Connection_Material`, `Connection_Config`, `Connection_Timer` |
| `quic/conn`: `STREAMS`, `STREAM_BYTES`, `PACKETS`, `CRYPTO_BYTES`, `MAX_DATAGRAM` | `CONNECTION_STREAMS`, `CONNECTION_STREAM_BYTES`, `CONNECTION_PACKETS`, `CONNECTION_CRYPTO_BYTES`, `CONNECTION_MAX_DATAGRAM` |
| `quic/conn`: `harness_natural`; under `ODIN_TEST`, `inject_allocation_failure` | `recovery_natural`; `connection_inject_allocation_failure` |
| `quic/harness`: `Model` | `Recovery` |
| `quic/harness`: `Error`, `Role`, `Send_State`, `Recv_State`, `Packet`, `Stream`, `Space_State`, `Limits`, `Stats`, `Emit`, `Timer_Kind`, `Timer` | `Recovery_Error`, `Recovery_Role`, `Recovery_Send_State`, `Recovery_Recv_State`, `Recovery_Packet`, `Recovery_Stream`, `Recovery_Space_State`, `Recovery_Limits`, `Recovery_Stats`, `Recovery_Emit`, `Recovery_Timer_Kind`, `Recovery_Timer` |
| `quic/harness`: `init`, `destroy`, `stats`, `audit`, `self_check`, `configure`, `emit`, `receive`, `acknowledge`, `on_timeout`, `loss_detection_timer`, `base_pto`, `amplification_budget`, `pending_ack`, `pending_ack_delay`, `discard_space`, `arm_handshake`, `confirm_handshake`, `reject_zero_rtt`, `reject_early_packets`, `early_key_discard_at`, `migrate_path`, `ecn_congestion`, `abandon_send`, `consume_recv` | the same name after `recovery_`: `recovery_init`, `recovery_destroy`, `recovery_stats`, ..., `recovery_consume_recv` |
| `quic/harness`: `stream_send_admit`, `stream_send_ack`, `stream_send_reset`, `stream_send_limit`, `stream_receive_admit`, `stream_receive_reset`, `stream_receive_release`, `stream_release` | `recovery_stream_send_admit`, ..., `recovery_stream_release` |
| `quic/harness`: `HARNESS_MAGIC`, `HARNESS_VERSION`, `FLAG_ACK`, `FLAG_PING`, `FLAG_STREAM`, `FLAG_RESET`, `FLAG_MAX_DATA`, `FLAG_STOP`, `FLAG_CLOSE`, `FLAG_CONFIRM`; under `ODIN_TEST`, `inject_allocation_failure` | `RECOVERY_WIRE_MAGIC`, `RECOVERY_WIRE_VERSION`, `RECOVERY_FLAG_ACK`, ..., `RECOVERY_FLAG_CONFIRM`; `recovery_inject_allocation_failure` |
| `quic/harness`: `Space`, the `K_*` constants, `LINUX_PEER_UNSUPPORTED`, `pn_wire_length`, `pn_decode`, `initial_window`, `minimum_window`, `initial_handshake_pto`, `persistent_congestion_example`, `darwin_vs_linux_gate` | unchanged |
| `quic/ecn`: `Counts`, `State`, `Space`, `Sender`, `Feedback`, `MAX_COUNT` | `ECN_Counts`, `ECN_State`, `ECN_Space`, `ECN_Sender`, `ECN_Feedback`, `ECN_MAX_COUNT` |
| `quic/ecn`: `init`, `mark`, `sent`, `receive`, `validate`, `reset_path`, `timeout` | `ecn_init`, `ecn_mark`, `ecn_sent`, `ecn_receive`, `ecn_validate`, `ecn_reset_path`, `ecn_timeout` |
| `quic/idle`: `State` | `Idle_State` |
| `quic/idle`: `configure`, `negotiated`, `period`, `deadline`, `expired`, `received`, `sent`, `saturating_add` | `idle_configure`, `idle_negotiated`, `idle_period`, `idle_deadline`, `idle_expired`, `idle_received`, `idle_sent`, `idle_saturating_add` |
| `shared:async/quic/sim` (package `sim`) | not part of the library: `tests/support/quic_sim`, imported by a relative path from this repository's suites; its `reject_allocation`, `after` and `overlaps_storage` are public there, because its tests now sit outside it |

`Error` and `Role` are the packet and handshake ones `quic` already had; `Space` is the packet number space (the recovery model's enum), and ECN's per-space counters are `ECN_Space`. `put_u16`, `put_u32` and `put_u64` are the ones `quic/conn` exported; the harness had private copies with the same body. `shared:async/http/v3` gains `ENDPOINT_STREAMS` (`quic.CONNECTION_STREAMS`), the length of `Endpoint.streams`.

**Hosts check**: nothing to change for Saba or surf. Saba imports `shared:async/quic` for `Retry_Tokens`, `retry_tokens_init`, `retry_tokens_destroy` and `Reset_Secrets` (`src/core/http3.odin` and two integration tests), which keep their names; surf imports none of these packages. A host that imported one of the four merged packages replaces the import with `shared:async/quic` and takes the names above.

### gzip, DEFLATE and Brotli are one package, shared:async/compress

`shared:async/compress/step` (the incremental gzip and DEFLATE codec) and `shared:async/compress/brotli` were two packages under a folder that held nothing else. They are now one package, `shared:async/compress` (`src/compress/*.odin`), so the two import paths are gone. Its package name is `async_compress`, because `core:compress` owns the name `compress`: import it as `import compress "shared:async/compress"`. No behaviour changes and every public name stays public.

The names of `compress/step` keep their names: they already say their codec (`Gzip_Decoder`, `Inflate_Decoder`, `Deflate_Encoder`, `inflate_gzip_decoder_*`, `inflate_decoder_*`, `deflate_encoder_*`) or are shared by every incremental decoder, Brotli's included (`Decode_Result`, `Decode_Status`, `Decode_Error`, `DECODE_MAX_WORK`, `decode_buffers_overlap`). The Brotli names that did not say Brotli take its prefix; the rest of the package (the format's tables and the encoder's internals, such as `Brotli`, `Brotli_Error`, `DICTIONARY`, `Command`, `Finder`, `Transform`) keeps its name.

| Old (`shared:async/compress/brotli`) | New (`shared:async/compress`) |
| --- | --- |
| `compress`, `compress_to_dynamic`, `compress_to_slice`, `compress_bound` | `brotli_compress`, `brotli_compress_to_dynamic`, `brotli_compress_to_slice`, `brotli_compress_bound` |
| `decompress`, `decompress_from_bytes`, `decompress_from_context` | `brotli_decompress`, `brotli_decompress_from_bytes`, `brotli_decompress_from_context` |
| `Error` (the union those return) | `Brotli_Any_Error` (`Brotli_Error` stays the enum of stream errors) |
| `Level`, `Parameters`, `PARAMETERS` | `Brotli_Level`, `Brotli_Parameters`, `BROTLI_PARAMETERS` |
| `Decoder`, `Decoder_Phase`, `decoder_init`, `decoder_step`, `decoder_destroy` | `Brotli_Decoder`, `Brotli_Decoder_Phase`, `brotli_decoder_init`, `brotli_decoder_step`, `brotli_decoder_destroy` |
| `DECODER_WINDOW_MIN`, `DECODER_WINDOW_MAX` | `BROTLI_DECODER_WINDOW_MIN`, `BROTLI_DECODER_WINDOW_MAX` |
| `Load_Decoder`, `Entry` | `Brotli_Load_Decoder`, `Brotli_Entry` |
| `Encoder`, `encoder_begin` | `Brotli_Encoder`, `brotli_encoder_begin` |
| `Stream_Encoder` | `Brotli_Stream_Encoder` |
| `stream_reset`, `stream_write`, `stream_pull`, `stream_finish`, `stream_pending`, `stream_finished`, `stream_overflow`, `stream_encode_into`, `stream_bound` | `brotli_stream_reset`, `brotli_stream_write`, `brotli_stream_pull`, `brotli_stream_finish`, `brotli_stream_pending`, `brotli_stream_finished`, `brotli_stream_overflow`, `brotli_stream_encode_into`, `brotli_stream_bound` |
| `stream_buffer`, `stream_slide`, `stream_parse`, `stream_emit`, `stream_account` | `brotli_stream_buffer`, `brotli_stream_slide`, `brotli_stream_parse`, `brotli_stream_emit`, `brotli_stream_account` |
| `STREAM_BLOCK`, `STREAM_WINDOW`, `STREAM_WINDOW_BITS`, `STREAM_HASH_BITS`, `STREAM_COMMANDS_MAX`, `STREAM_OUTPUT_MAX` | `BROTLI_STREAM_BLOCK`, `BROTLI_STREAM_WINDOW`, `BROTLI_STREAM_WINDOW_BITS`, `BROTLI_STREAM_HASH_BITS`, `BROTLI_STREAM_COMMANDS_MAX`, `BROTLI_STREAM_OUTPUT_MAX` |
| `DEFAULT_MAX_OUTPUT_SIZE`, `DEFAULT_MAX_TABLE_BYTES`, `WINDOW_BITS_MIN`, `WINDOW_BITS_MAX` | `BROTLI_DEFAULT_MAX_OUTPUT_SIZE`, `BROTLI_DEFAULT_MAX_TABLE_BYTES`, `BROTLI_WINDOW_BITS_MIN`, `BROTLI_WINDOW_BITS_MAX` |
| `COMPRESS_INPUT_MAX`, `COMPRESS_BLOCK_OVERHEAD`, `COMPRESS_SLACK` | `BROTLI_COMPRESS_INPUT_MAX`, `BROTLI_COMPRESS_BLOCK_OVERHEAD`, `BROTLI_COMPRESS_SLACK` |
| `LITERAL_TABLE_SIZE`, `CODE_LENGTH_MAX` | `BROTLI_LITERAL_TABLE_SIZE`, `BROTLI_CODE_LENGTH_MAX` |
| every other name of `compress/brotli` | the same name in `shared:async/compress` |

| Old (`shared:async/compress/step`) | New (`shared:async/compress`) |
| --- | --- |
| every public name | the same name |

The root names do not change: `Body_Encoder`, `Body_Decoder`, `coding_*` and `Coding_Decode_Result`, `Coding_Decode_Status`, `Coding_Decode_Error`, which now alias the merged package's types.

**Hosts check**: Saba imports both paths (`src/core/content_coding.odin`, `tests/integration/core/content_coding_test.odin`, `tests/unit/assets/encoding_test.odin`) and must change them when it bumps its pin: one `import compress "shared:async/compress"`, then `brotli.Stream_Encoder`, `stream_reset`, `stream_write`, `stream_pull`, `stream_finish`, `compress`, `decompress` and `Level` become `compress.Brotli_Stream_Encoder`, `brotli_stream_reset`, `brotli_stream_write`, `brotli_stream_pull`, `brotli_stream_finish`, `brotli_compress`, `brotli_decompress` and `Brotli_Level`; `Deflate_Encoder` and the `deflate_encoder_*` procs it takes from `compress/step` only change package. `Body_Encoder` and `coding_encode_smaller` of the root replace all of them (see the `shared:async/compress` rows further down). surf imports neither path.

### The exchange and connection packages are part of the root

`shared:async/http/exchange` (the response body hand-off between a handler and its connection) and `shared:async/connection` (the bridge executor between the runtime and `core:net`'s `Async_Connection`) were packages that only the root imported. They are now `src/exchange.odin` and `src/connection.odin` in the root package, so the two import paths are gone. Every public name is kept, under the root's prefix, and no signature or behaviour changes. The root already re-exported fourteen of the exchange names, which keep those names; the others, and every bridge name, were reachable only through the package and are root names now.

| Old (import path and name) | New (root name) |
| --- | --- |
| `shared:async/http/exchange` `Exchange` | `Exchange_Body` (as before in the root) |
| `exchange.State`, `Config`, `Error`, `Error_Kind`, `Submit_Result` | `Exchange_State`, `Exchange_Config`, `Exchange_Error`, `Exchange_Error_Kind`, `Exchange_Submit_Result` (as before in the root) |
| `exchange.init`, `respond`, `submit`, `finish`, `head`, `cancel`, `fail`, `destroy` | `exchange_init`, `exchange_respond`, `exchange_submit`, `exchange_finish`, `exchange_head`, `exchange_cancel`, `exchange_fail`, `exchange_destroy` (as before in the root) |
| `exchange.Backing` | `Exchange_Backing` (new in the root; the `budget` capsule's `Chunk_Backing`) |
| `exchange.submit_backing`, `body`, `release_body`, `retained_bytes`, `complete`, `admission_error` | `exchange_submit_backing`, `exchange_body`, `exchange_release_body`, `exchange_retained_bytes`, `exchange_complete`, `exchange_admission_error` (new in the root) |
| `shared:async/connection` `Executor`, `Transport`, `Fault` | `Connection_Executor`, `Connection_Transport`, `Connection_Fault` |
| `connection.init_executor`, `init_transport`, `executor`, `stream`, `drive`, `abort`, `quiescent`, `fault`, `linger` | `connection_init_executor`, `connection_init_transport`, `connection_executor`, `connection_stream`, `connection_drive`, `connection_abort`, `connection_quiescent`, `connection_fault`, `connection_linger` |
| `connection.set_request_budget`, `wall_budget`, `tick_budget`, `budget_error`, `probe_stream` | `connection_set_request_budget`, `connection_wall_budget`, `connection_tick_budget`, `connection_budget_error`, `connection_probe_stream` |

`connection_stream` returns a bridge transport's `net.Async_Connection`; `stream_connection` is the `Stream` facade's call that binds a bridge and returns the same thing. The runtime's `probe_stream` (a `Socket`) and `cancel` keep their names beside `connection_probe_stream` (a `Connection_Transport`).

**Hosts check**: replace `import "shared:async/http/exchange"` and `import "shared:async/connection"` with `shared:async` and the names above. Saba imports `shared:async/http/exchange` in src/core/response.odin, content_coding.odin, http2.odin and http3.odin and in tests/unit/core/stream_test.odin, tests/unit/assets/file_stream_test.odin and tests/integration/core/resources_test.odin (the import alone), for `Exchange`, `Submit_Result`, `Backing`, `init`, `respond`, `submit_backing`, `finish`, `head`, `body`, `release_body`, `complete` and `destroy`; and `shared:async/connection` in src/core/connection.odin, for `Executor`, `Transport`, `init_executor`, `init_transport`, `executor`, `stream`, `drive`, `abort`, `quiescent`, `fault`, `set_request_budget`, `wall_budget` and `budget_error`. surf imports `shared:async/http/exchange` in tests/integration/budget/budget_test.odin, for `body`, `release_body` and `complete`; it does not import `shared:async/connection`. A vendored copy that listed `src/http/exchange` or `src/connection` by path loses those two directories.

### The credential packages are part of tls

`shared:async/tls/credentials` and `shared:async/tls/credentials/store` were packages of their own only because they reused each other's and `tls`'s names (`create`, `destroy`, `Error`, `Config`, `close`, `Signature_Scheme`). Every user of either also imported `shared:async/tls`, so they are now `src/tls/credential.odin`, `credential_store.odin` and `credential_lease.odin` in package `tls`, and the two import paths are gone. Every public name is kept under a prefix; the signatures, fields and enum values do not change. The store's names are the ones the root already used (`Credential_Store`, `Credential_Error`, `credential_store_*`); the root's own names and signatures are unchanged (`Credential_Store` and `Credential_Error` now alias the `tls` names).

`shared:async/tls/credentials/store`:

| Old (`store.` name) | New (`tls.` name) |
| --- | --- |
| `Store` | `Credential_Store` |
| `Config`, `DEFAULT_CONFIG` | `Credential_Store_Config`, `CREDENTIAL_STORE_DEFAULT_CONFIG` |
| `Stats` | `Credential_Store_Stats` |
| `Error`, `Error_Kind` | `Credential_Error`, `Credential_Error_Kind` |
| `Lease` | `Credential_Lease` |
| `create`, `replace`, `acquire`, `release`, `close`, `destroy`, `stats` | `credential_store_create`, `credential_store_replace`, `credential_store_acquire`, `credential_store_release`, `credential_store_close`, `credential_store_destroy`, `credential_store_stats` |
| `certificate_count`, `certificate_der`, `certificate_algorithms`, `certificate_pss_parameters`, `fingerprint` | `credential_store_certificate_count`, `credential_store_certificate_der`, `credential_store_certificate_algorithms`, `credential_store_certificate_pss_parameters`, `credential_store_fingerprint` |
| `check_server_leaf`, `check_client_leaf` | `credential_store_check_server_leaf`, `credential_store_check_client_leaf` |
| `signature_scheme`, `sign_sha256`, `sign_digest_pss_sha256` | `credential_store_signature_scheme`, `credential_store_sign_sha256`, `credential_store_sign_digest_pss_sha256` |
| `lease_generation`, `retain` | `credential_lease_generation`, `credential_lease_retain` |

`shared:async/tls/credentials`:

| Old (`credentials.` name) | New (`tls.` name) |
| --- | --- |
| `Credential` | `Credential` |
| `Limits` | `Credential_Limits` |
| `Storage_Usage` | `Credential_Storage_Usage` |
| `Error` | `Credential_Fault` |
| `Signature_Scheme` | `Credential_Signature_Scheme` |
| `Certificate_Algorithms`, `Certificate_PSS_Parameters` | `Credential_Certificate_Algorithms`, `Credential_Certificate_PSS_Parameters` |
| `create`, `destroy`, `storage_usage` | `credential_create`, `credential_destroy`, `credential_storage_usage` |
| `certificate_count`, `certificate_der`, `certificate_algorithms`, `certificate_pss_parameters`, `fingerprint` | `credential_certificate_count`, `credential_certificate_der`, `credential_certificate_algorithms`, `credential_certificate_pss_parameters`, `credential_fingerprint` |
| `check_server_leaf`, `check_client_leaf` | `credential_check_server_leaf`, `credential_check_client_leaf` |
| `signature_scheme`, `sign_sha256`, `sign_digest_pss_sha256` | `credential_signature_scheme`, `credential_sign_sha256`, `credential_sign_digest_pss_sha256` |

`credentials.Error` could not become `Credential_Error`, which the root had already given to the store's error. It is `Credential_Fault`: what is wrong with one credential, whichever call found it (loading the PEM, the leaf check, signing, a borrow by index), and the value a `Credential_Error` of kind `.Credential_Failed` carries in its `credential` field. `Credential_Signature_Scheme` stays a type of its own beside `tls.Signature_Scheme`: it has `None` and only the two schemes a credential signs with.

**Hosts check**: replace `import "shared:async/tls/credentials"` and `import "shared:async/tls/credentials/store"` with `shared:async/tls` and the names above; where the code only loads one PEM chain and key into a store and destroys it, the root's `credential_store_from_pem` and `credential_store_destroy` need no `tls` import at all. Saba imports the store 33 times (src/core and its tests) and uses `Store`, `Error_Kind`, `create`, `replace`, `acquire`, `release`, `fingerprint`, `stats`, `close` and `destroy`; it imports `credentials` 22 times (tests only) for `create` and `Error`. surf imports neither any more. A `switch` over `credentials.Error` values compiles unchanged once the type is `tls.Credential_Fault`.

### A failed non-blocking HTTP/3 exchange or tunnel keeps reporting its failure

A behaviour fix of the non-blocking HTTP/3 client in `shared:async/http/v3` (`pool_exchange_step`, `client_connect_poll`). The root `H3_Exchange` and `Client` over HTTP/3 were not affected: they end the exchange or close the tunnel on the first failure and keep that error.

| Before | Now |
| --- | --- |
| `pool_exchange_step` on an exchange whose lane died without an error of its own returned done with `.Network`, and done with `.None` on the next call, which reads as a completed response | Every later call returns done with the same error. The failure is recorded as the lane's error (`Client.err`) where it is first reported; an error the lane already had is kept |
| `client_connect_poll` on a tunnel whose lane died, whose deadline passed, or that was refused or failed before it was ready returned that error once, then `.Cancelled` on every later poll | Every later poll returns the first error: it is recorded as the tunnel's `error` before the tunnel leaves its lane. A tunnel cancelled by its owner still polls as `.Cancelled` |

**Hosts check**: a host that drives `pool_exchange_step` or `client_connect_poll` itself and calls it again after a failure now sees the failure again instead of `.None` or `.Cancelled`; one that stops on the first done or error needs no change. Neither Saba nor surf calls them (see the `shared:async/http/v3` rows further down).

### A QUIC client sends its anti-deadlock probe after one PTO

Before the handshake is confirmed, a client with nothing ack-eliciting in flight (its Initial acknowledged, the server's next flight not arrived, for example because the server is at its anti-amplification limit) arms a PTO to probe the server (RFC 9002 section 6.2.2.1). The harness computed that deadline from the time it was asked for, so every look at the connection's timer pushed it one PTO further out, `on_timeout` answered `.Not_Ready`, and the probe never went out: such a connection stalled until its idle timeout. The deadline now runs from the event that armed it (a packet sent, an ACK that acknowledged packets, a timeout handled, keys discarded, Handshake keys installed), as in RFC 9002 Appendix A.8, and backs off as every PTO does. `harness.Model` gains the fields `clock`, `timer_anchor` and `has_timer_anchor`; the loss and probe timers do not change.

**Hosts check**: nothing to change. An HTTP/3 client whose server's handshake flight is lost now probes after about one second instead of waiting for the idle timeout; a test that counted a client's datagrams during a stalled handshake sees the probes.

### QUIC packet numbers are long enough to decode

A behaviour fix of the QUIC sender (`quic/harness` `pn_wire_length`, used by `quic/conn` for every packet). No names change.

| Before | Now |
| --- | --- |
| The packet number length took the logarithm of the unacknowledged range rounded down, where RFC 9000 Appendix A.2 takes it exactly. With 129 to 255 packets unacknowledged the number went out in one byte (and likewise one byte short just past each power of two), which does not span twice that range (section 17.1): a peer that had received nothing past the acknowledged packet decoded another packet number, and the packet failed to decrypt. It needed more than 128 packets in flight without an acknowledgement | The logarithm rounds up: one byte carries up to 128 unacknowledged packets, two up to 2^15, three up to 2^23. **Hosts check**: nothing to change |

### The signal and offload packages are part of the root

`shared:async/signal` and `shared:async/offload` were packages that only the root used. They are now `src/signal.odin` and `src/offload.odin` in the root package, so the two import paths are gone. Every public name is kept, under the root's prefix; the root already re-exported most of them. Before, a few offload names were reachable only through the package: they are now root names too.

| Old (package name) | New (root name) |
| --- | --- |
| `signal.Signal`, `create`, `retain`, `wake`, `detach`, `release` | `Signal`, `signal_create`, `signal_retain`, `signal_wake`, `signal_detach`, `signal_release` |
| `offload.Pool`, `Config`, `Work`, `Work_Context`, `Notification`, `Handle`, `View`, `Stats`, `Error`, `Outcome` | `Offload_Pool`, `Offload_Config`, `Offload_Work`, `Offload_Work_Context`, `Offload_Notification`, `Offload_Handle`, `Offload_View`, `Offload_Stats`, `Offload_Error`, `Offload_Outcome` |
| `offload.init`, `init_scoped`, `submit`, `submit_scoped`, `poll`, `cancel`, `cancelled`, `release`, `resources`, `stats`, `shutdown`, `join`, `destroy` | `offload_init`, `offload_init_scoped`, `offload_submit`, `offload_submit_scoped`, `offload_poll`, `offload_cancel`, `offload_cancelled`, `offload_release`, `offload_resources`, `offload_stats`, `offload_shutdown`, `offload_join`, `offload_destroy` |
| `offload.MAX_WORKERS`, `MAX_CAPACITY` | `OFFLOAD_MAX_WORKERS`, `OFFLOAD_MAX_CAPACITY` |

**Hosts check**: replace `import "shared:async/signal"` and `import "shared:async/offload"` with `shared:async` and the names above. Saba's core/server, offload and upstream code and surf's async layer import them today (see the `shared:async/signal` and `shared:async/offload` rows further down). `owned` stays a package: the `http/v2` capsule builds on it, and a capsule cannot import the root.

### One prefix per handle

The rest of plan 035's prefix rule (`docs/naming.md`): a proc's prefix names the handle it takes first, and a type is named for what its procs call it. A sweep of the public procs found the names below; `docs/naming.md` section 1 states the rule behind every other first parameter. Nothing is kept under its old name, and the signatures do not change.

| Old | New | Why | surf, Saba call sites |
| --- | --- | --- | --- |
| `ws_close` | `ws_session_close` | takes `^WS_Session` | surf src/websocket.odin:769, 1002; Saba tests/e2e/http2_websocket/client/client.odin:467, tests/e2e/http3/websocket_client/client.odin:406 |
| `ws_ping` | `ws_session_ping` | takes `^WS_Session` | |
| `ws_message_send` | `ws_session_message_send` | takes `^WS_Session` | surf src/websocket.odin:972; Saba tests/e2e/http2_websocket/client/client.odin:445, tests/e2e/http3/websocket_client/client.odin:386 |
| `ws_message_next` | `ws_session_message_next` | takes `^WS_Session` | surf src/websocket.odin:948 |
| `ws_end_error` | `ws_session_end_error` | takes `^WS_Session` | |
| `server_websocket_accept` | `ws_accept` | takes `^Server_Request`, not `^Server`; the unified form of `ws_accept_h1`, `ws_accept_h2`, `ws_accept_h3` | |
| `deferred_complete` | `deferred_producer_complete` | takes `^Deferred_Producer`, as `deferred_producer_release` | |
| `H1_Server_Connection` | `H1_Server` | every `h1_server_*` proc takes it, as `h2_server_*` takes `H2_Server` | |
| `WS_Config` | `WS_Session_Config` | a config type is named after its handle (`WS_Session`) | surf src/websocket.odin:224; Saba tests/e2e/http2_websocket/client/client.odin:365, tests/e2e/http3/websocket_client/client.odin:260, 418 |
| `ws_config_resolve` | `ws_session_config_resolve` | follows its type | |
| `H1_Client_Config` | `H1_Exchange_Config` | a config type is named after its handle: it configures one `H1_Exchange` (there is no `H1_Client`) | |
| `H1_Request` field order | `version` moves after `content_length`, before `expects_continue` | the field order of docs/naming.md, as `H2_Request` and `H3_Request` | |

Kept, with the rule written down: `h1_response_min_rate`, `h2_response_min_rate` and `h3_response_min_rate` set the response being answered (`hN_response_*`, as the unified server's `response_min_rate`).

**Hosts check**: rename the calls above (a word-boundary replace is enough). A positional `H1_Request{…}` literal must follow the new order; one that names its fields is unaffected. surf calls `ws_close`, `ws_message_send` and `ws_message_next`; Saba's websocket e2e clients call `ws_close` and `ws_message_send`; neither names the other old names.

### A budget refusal names its reason after a plain make

A behaviour fix of `h1_exchange_failure` and `h1_server_failure`, and a field added to `budget.Stats` (what `budget_stats` returns): `last_rejection`. No names change.

| Before | Now |
| --- | --- |
| A buffer the facade allocates with a plain `make` through a budget allocator (the HTTP/1.1 exchange's buffers, its final head and coded-body copies; the HTTP/1.1 server connection's buffers and a request's header table) that the scope refused ended the handle with `.Capacity`, but the failure's `budget` stayed `.None`, against docs/errors.md row 8. A request scope that refused the header table could also crash the server: the refusal was read from the request's binding after it was released | The failure's `budget` names the scope's reason (`Limit_Exceeded`, `Closed`, `Depth_Exceeded`, `Overflow`), which the budget allocator now records in `budget_stats(binding).last_rejection` for the latest refusal. The HTTP/2 server's trailer copies (a request's, and `h2_respond_trailers`) put it in `h2_server_failure(s).budget`, and a websocket session's refused send or peer message in the new field `WS_Close.budget` (`ws_session_closed`). **Hosts check**: nothing to change; a host that logs `H1_Failure.budget` or `budget_stats` now sees the reason |

### A clean HTTP/3 close before the response is .Peer_Closed

A behaviour fix of the HTTP/3 client (`pool_exchange_request`, `client_exchange`, the non-blocking client, and the root `H3_Exchange` and `Client` over HTTP/3), and an addition to `http3.Client_Error` (`Peer_Closed`).

| Before | Now |
| --- | --- |
| A server that closed the connection cleanly (H3_NO_ERROR, or a transport close with code 0) before any of the response arrived failed the exchange with `.Network`, reason "peer closed", which the root reported as `.Network_Error` + `Invalid_Connection`, the cause of an internal fault | The capsule reports `Client_Error.Peer_Closed`, and the root `.Peer_Closed` (docs/errors.md row 12), as HTTP/2 does for a server's GOAWAY and close. An error close is still `.Network`. **Hosts check**: a host that retried or logged on `.Network_Error` for this case sees `.Peer_Closed`; a `switch` over `http3.Client_Error` needs the new case |

### h1_server_stats is safe from any thread

A behaviour fix of `h1_server_stats` and `h2_server_stats`. No names change.

| Before | Now |
| --- | --- |
| `h1_server_stats` copied counters the connection's task updated with plain writes, so a read from another thread was a data race, while `h2_server_stats` was documented as safe from any thread. A stats read on either could also overlap the destroy's zeroing | The HTTP/1.1 counters are updated and read atomically, as HTTP/2's are, and both destroys wait for a stats read in progress (the any-thread gate of the shutdown calls). Both are safe from any thread once the connection began, and return zero after the destroy. **Hosts check**: nothing to change |

### A nil response handle is .Not_Initialized

A behaviour fix of `response_send`, `response_exchange_init`, `response_bytes`, `response_text` and `response_trailers`. No names change.

| Before | Now |
| --- | --- |
| A nil `w` returned `.Invalid_Config`, unlike `response_min_rate` and `request_body_read`, which return `.Not_Initialized` for a nil handle | A nil `w` is `.Not_Initialized` (docs/errors.md row 2). A nil `x` with a valid `w` is still `.Invalid_Config`. **Hosts check**: a host that compared these calls' result with `.Invalid_Config` for a nil response compares with `.Not_Initialized` |

### The websocket tunnel entry points check the caller's task first

A behaviour fix of `ws_accept_h2`, `ws_accept_h3` and `ws_connect_h2`. No names change.

| Before | Now |
| --- | --- |
| A call from a task other than the connection's (the listener's, the client's) validated the request, ran the policy and initialised the session before the tunnel call refused it, then destroyed the session, one the caller had initialised included | The call returns `.Wrong_Task` before it reads the request or touches the session, as docs/errors.md section 4 says every call does. **Hosts check**: nothing to change; a call from the right task is unaffected |

### HTTP/3 resumes sessions with the TCP side's tickets

A behaviour change of the unified server (`Server_Config`). No names change.

| Before | Now |
| --- | --- |
| `tls.tickets` reached HTTP/1.1 and HTTP/2 only. A server that set it issued no tickets over HTTP/3 unless it also set `http3.tickets`, so HTTP/3 clients always did a full handshake | A nil `http3.tickets` is `tls.tickets`. HTTP/3 issues and accepts tickets with the same keys, lifetime and policy epoch. Early data stays off unless `http3.early` is set: without it the listener drops the tickets' `early_data`. **Hosts check**: a server with `tls.tickets` and HTTP/3 now resumes HTTP/3 sessions. To keep HTTP/3 on its own keys, set `http3.tickets` |

### HTTP/3 asks for the client certificates that TCP asks for

A behaviour change of the unified server (`Server_Config`). No names change.

| Before | Now |
| --- | --- |
| `Server_Config.tls.store` was carried over to the HTTP/3 listener, `tls.client_auth` was not. A server that required client certificates over HTTP/1.1 and HTTP/2 served anonymous HTTP/3 clients unless it also set `http3.client_auth` | A nil `http3.client_auth` is `tls.client_auth`, as a nil `http3.credentials` is `tls.store`. **Hosts check**: a server with `tls.client_auth` and HTTP/3 now asks HTTP/3 clients for a certificate too, and refuses one without it under `.Require`. To keep anonymous HTTP/3, set `http3.client_auth` to a `Client_Auth_Config` with `mode = .Disabled` |

### The unified server names a request's client certificate

An addition to the unified server: `request_peer(r)` returns the `Peer_Identity` (authenticated, and the SHA-256 of the leaf certificate) that the TLS handshake of the request's connection authenticated, over HTTP/1.1, HTTP/2 and HTTP/3, and `H3_Request.peer_identity` carries the same for an `H3_Listener` handler. Before, a handler of `Server` could not tell which client certificate `Accept_TLS_Config.client_auth` or `H3_Listener_Config.client_auth` had accepted; Saba's `tls_peer_identity` had no counterpart above `stream_peer`. The value is the zero `Peer_Identity` over cleartext, without `client_auth`, and when the client sent no certificate. **Hosts check**: nothing to change.

### A shutdown from another thread no longer races the server's destroy

A behaviour fix of `server_shutdown`, `h2_server_shutdown`, `h1_server_shutdown`, `h3_listener_shutdown` and `h3_listener_wake`, the calls documented as safe from any thread. No names change.

| Before | Now |
| --- | --- |
| The call set the shutdown flag, then woke the task through the record's signal. In between, the task could see the flag, finish, and be destroyed, which freed the signal: the call then locked freed memory. CI's address sanitizer caught it in `h2_reads_one_stream_while_others_stay_unread` | The record's destroy waits for a call already inside before it frees the signal, and a call that comes after the destroy does nothing. **Hosts check**: nothing to change; a host that calls `server_shutdown` from another thread while the server may finish on its own is now safe |

### A clean HTTP/3 close keeps a response the client has already received

A behaviour fix of the HTTP/3 client (`pool_exchange_request`, `client_exchange`, and the non-blocking client). No names change.

| Before | Now |
| --- | --- |
| A server that closed a quiet connection with `H3_NO_ERROR` (its request-idle limit, or a graceful shutdown) dropped a response the client had received and not yet read. The exchange failed with `.Network`, reason "peer closed", including when the body already sat in the receive window and the application was slow to take it. The same happened for an error close | A clean close (HTTP/3 `H3_NO_ERROR`, or a transport close with error code 0) delivers the response bytes already received, and the exchange completes. An error close, and a clean close that arrives with none of the response buffered, still fails the exchange with `.Network`, reason "peer closed". **Hosts check**: nothing to change |

### A memory limit sheds idle connections and stops new ones

`Server_Config.memory_limit` (bytes; zero: off; negative: `.Invalid_Config`) is a ceiling on the memory one server holds. The count is the bytes of TLS, of Stream staging, of an HTTP/2 connection whose scope is not managed, and of HTTP/3, plus the root scope's used bytes when `scope` is managed. A managed connection's buffers are in that scope and are not counted again. At 95% the server sheds idle TCP connections: HTTP/1.1 waiting for a request head with nothing buffered, and HTTP/2 with no stream. At 98% it also closes a newly accepted TCP socket and refuses a new HTTP/3 Initial. A connection that is serving a request is left to finish, and a handshake already in progress is left to finish. The two fractions are fixed. **Hosts check:** nothing unless the host sets `memory_limit`. Set it only to get this behaviour.

### A TLS handshake past the cap is closed at accept

`Server_Config.max_handshakes` (zero: `SERVER_DEFAULT_HANDSHAKES`, 128; negative: off) is how many TLS handshakes may be in progress, TCP and HTTP/3 together. One more TCP connection is closed as soon as it is accepted. A new HTTP/3 Initial is refused the same way. The slot is reserved at accept and released when the handshake finishes or fails, so established connections do not hold it. Cleartext is not counted. HTTP/3's own table (`LISTENER_CONNECTIONS`, 32 by default) still bounds it, so HTTP/3 alone stays under the default cap. **Hosts check:** a server that completes handshakes slowly will refuse a 129th handshake, TCP or HTTP/3, while 128 are still in progress; pass `max_handshakes = -1` for the old behaviour, under which HTTP/3 is back to its own table only. A fast handshake is unaffected.

### Accepted TCP sockets cap their send buffer

The unified server asks for a 512 KiB send buffer on each TCP socket it keeps. Linux doubles that value and reports the socket writable only after about a third of it has drained, and an uncapped buffer grows until that third takes longer than the HTTP/1.1 write stall (5 s by default) while the peer is still reading. At 110 KiB/s the capped buffer wakes inside that stall. A peer slower than about 70 KiB/s can still exceed one wait, and a peer that stops is still cut when the window passes with nothing read. A failed request leaves the system's buffer and the connection is still served. **Hosts check:** the send buffer is about 1 MiB on Linux (the kernel doubles the 512 KiB request) and 512 KiB on other systems, unless the host's limit clamps it lower. Readers slower than about 70 KiB/s can still trip the default 5 s write stall.

### HTTP/2 responses share one send pool across the connection's streams

The server facade takes each stream's next body chunk by walking its request slots from the first on every pass. The send pool holds `body_chunks` chunks (64 by default) and the stream limit is 100, so a pass filled the pool with the first streams. The chunk a written frame gave back went to those same streams, and a stream past the pool could wait out `response_timeout` with its HEADERS sent and no DATA, and be reset. A pass that finds the pool full resumes at that stream, so the freed chunk is offered to a stream that has not queued one. **Hosts check:** nothing.

## v0.10.0

`v0.10.0` carries every section below, down to the `v0.9.1` heading, so a consumer moving its pin from `v0.9.1` to `v0.10.0` needs all of them. The sections run newest first.

### An idle HTTP/2 connection holds half the memory, and a TLS server no record buffer (plan 084)

A behaviour change of the HTTP/2 engine (`shared:async/http/v2`) and the TLS server (`shared:async/tls`), which the facades and the unified server inherit. Additions in the engine: the `on_demand` parameter of `http2.owned_queue_init`, `http2.owned_queue_trim` and `http2.OWNED_QUEUE_FIRST_SLOTS`. Measured through the configured allocators at the server facade's defaults (`tests/e2e/async/http2_memory_test.odin`):

| | v0.9.0 | Now |
| --- | --- | --- |
| HTTP/2 connection, idle after the preface | 278656 bytes | 141152 |
| the same after 100 requests one by one | 278656 | 162656 |
| with 100 requests open at once | 1275636 | 386836 |
| after those 100 ended (kept for good) | 1140736 | 251936 |
| TLS HTTP/2 connection with one request open (Stream, TLS server and HTTP/2) | 372036 | 206106 |

| Every stream record carried a send ring as long as the whole send pool (`Limits.body_chunks`, 64 slots, about 7 KiB), allocated with the record and kept as long as the connection: 8 records from the start, and every record a burst of streams added | A stream's send ring is allocated by its first submit, `OWNED_QUEUE_FIRST_SLOTS` (2) long, doubles as it fills up to `body_chunks`, and is given back when the stream is reaped (`connection_reap`). A record waiting for reuse is about 0.5 KiB. **Hosts check** (direct engine users): a submit that grows the ring can now fail with `.Allocation_Failed`, which only the record's allocation could before; `owned_queue_init` without `on_demand` allocates the whole ring as before |
| Before | Now |
| --- | --- |
| Every stream record carried a send ring as long as the whole send pool (`Limits.body_chunks`, 64 slots, about 7 KiB), allocated with the record and kept as long as the connection: 8 records from the start, and every record a burst of streams added | A stream's send ring is allocated with its record, `OWNED_QUEUE_FIRST_SLOTS` (2) long, doubles as it fills up to `body_chunks`, and goes back to 2 slots when the stream is reaped (`connection_reap`). The facades keep at most two chunks per stream, so the first ring is all they use. A ring the allocator will not grow is a full queue: the submit is refused with `.Limit_Exceeded`, as at `body_chunks`, and the same chunk goes in once a buffer left; the stream is never failed for it. A refused first ring fails the record's allocation, as the whole ring's did. A record waiting for reuse is about 0.9 KiB. **Hosts check** (direct engine users): a stream that queues more than two chunks may see `.Limit_Exceeded` below `body_chunks` while memory is short; retry it as for a full queue. `owned_queue_init` without `on_demand` allocates the whole ring as before |
| The detached pool initialized every header section up front (`header_sections`: 2, the server facade 4; about 21 KiB each at the facade's limits) | A section takes its storage the first time its slot is acquired and keeps it until the pool goes: a connection holds as many as it ever had in use at once, one for requests that come one by one. No allocation per header block after that. `detached_pool_headers_acquire` can now fail with `.Allocation_Failed` |
| An established TLS server kept its receive buffers (ciphertext and plaintext) and its send buffer, 16 KiB and more each, for the life of the connection | It holds each only while it uses it: the receive buffers from a record's header until its plaintext was read, the send buffer while a record is written. An idle server owns its keys and little more (`tests/tls/idle_memory_test.odin`); each record now costs an allocation and a free per buffer it uses: two for a record read (ciphertext and plaintext), one for a record written. A buffer is zeroed by the free and, as every grant of the TLS server is, when it is granted; it is no longer also zeroed when its record was consumed. Measured over 16 MiB each way on macOS loopback (median of 5): TLS response 84.1 ms before, 82.4 ms now; TLS upload 94.2 ms, 96.5 ms; 1000 sequential 1 KiB responses over TLS 219.4 ms, 220.2 ms. Not changed: the Stream's own staging and outgoing buffers (16 KiB each, `Stream_Config.staging_bytes`) and the HPACK encoder's and decoder's block buffers (16 KiB each) |
| Stream records a burst added were kept until the connection closed | Unchanged: the records stay at their addresses while the connection lives (the engine's rule for cells); with their first rings they cost about 0.9 KiB each, and `max_stream_capacity` bounds them. Giving records back needs the stream map to shrink, a design left for later |

### The connection bridge tries recv only after the socket became readable (plan 084)

A change of the connection bridge (`shared:async/connection`, under every TLS Stream and every Stream `stream_connection` bound) with no change of behaviour a consumer can see but fewer system calls. Additions: the `connection.Executor` counters `reads`, `read_waits` and `writes`.

| Every `drive` tried `recv` for a pending read, whatever woke the task: in a download the server's TLS read stays pending for the whole response, so each resume the writes brought cost a `recv` that found nothing (Saba measured about 8% of a server's CPU) | Once a `recv` found the socket empty and armed its read readiness, the next drives try it again only after the reactor recorded the socket readable (the edge stays in the socket's slot until a wait consumes it; a check is a lock, no system call), or after the bridge's own wait consumed a readiness that may be the read's. Measured over 8 MiB written while a read waits (`tests/connection/connection_test.odin`): 1 `recv` instead of 77 |
| A write the socket took in part waited for the next drive (a resume) to offer the rest | The rest is offered again in the same drive, up to 8 times, until the socket refuses: 50 resumes instead of 78 for the same 8 MiB. Over TLS the engine holds one record at a time, so the bridge still has one record per drive to write; the Stream packs HTTP/2 frames into that record (plan 076), and the bridge sends it whole |
| Before | Now |
| --- | --- |
| Every `drive` tried `recv` for a pending read, whatever woke the task: in a download the server's TLS read stays pending for the whole response, so each resume the writes brought cost a `recv` that found nothing (Saba measured about 8% of a server's CPU) | Once a `recv` found the socket empty and armed its read readiness, the next drives try it again only after the reactor recorded the socket readable (the edge stays in the socket's slot until a wait consumes it; a check is a lock, no system call), or after the bridge's own wait consumed a readiness that may be the read's. Measured over 4 MiB written through a 16 KiB send buffer while a read waits (`tests/connection/connection_test.odin`): 1 `recv` instead of 257 in 258 resumes. A 16 MiB HTTP/2 response over TLS on Linux (client and server in one process, `strace -c -f`): 3021-3028 `recvfrom` calls that found nothing before, 34-37 now; 5167-5312 `recvfrom` calls in all before, 2181-2299 now |
| A write the socket took in part waited for the next drive (a resume) to offer the rest | The rest is offered again in the same drive, up to 8 times, until the socket refuses: with the default loopback buffers on macOS, 50 resumes instead of 78 for 8 MiB (with a 16 KiB send buffer the second offer finds it full, and nothing changes). Over TLS the engine holds one record at a time, so the bridge still has one record per drive to write; the Stream packs HTTP/2 frames into that record (plan 076), and the bridge sends it whole |
| `connection.Executor` counted callbacks, write waits and partial writes | Also `reads` and `read_waits` (`recv` calls of pending reads, and those that found nothing) and `writes` |

### A blocking TLS read with a deadline reads what arrived before a reset (plan 084)

A fix of the blocking TLS client (`shared:async/tls`: `dial`, `dial_until`); one addition, `tls.tcp_transport`.

| A `Conn` from `dial`/`dial_until` read through the fork's `net.tcp_connection`, which sets `SO_RCVTIMEO` before every `recv` and fails the read when that fails. On macOS a socket that received an RST refuses the option (`EINVAL`), so a `tls.read` with a deadline returned an error (`Invalid_Option`, `Unknown` through TLS) without reading, and a response the server wrote just before it reset the connection was lost; `set_read_deadline` on such a socket failed too | The `Conn` reads through `tls.tcp_transport` (the fork's adapter over the same `net.TCP_Connection`, with its own read and deadlines). A failed timeout update no longer fails the read: it waits for the socket with `poll` for what remains of the deadline, then tries `recv` and reports what it says: the octets that arrived, then the reset. Setting a deadline records it (each read and write applies it before its syscall), so it no longer fails on a reset socket. Timeouts, a passed deadline and a closed transport behave as before. **Hosts check**: none; the fork's `net.tcp_connection` itself is unchanged, so a host that builds its own `Conn` over it (`tls.client`) keeps the old behaviour unless it passes `tls.tcp_transport(&tcp)` instead |
| Before | Now |
| --- | --- |
| A `Conn` from `dial`/`dial_until` read through the fork's `net.tcp_connection`, which sets `SO_RCVTIMEO` before every `recv` and fails the read when that fails. On macOS a socket that received an RST refuses the option (`EINVAL`), so a `tls.read` with a deadline returned an error (`Invalid_Option`, `Unknown` through TLS) without reading, and a response the server wrote just before it reset the connection was lost; `set_read_deadline` on such a socket failed too | The `Conn` reads through `tls.tcp_transport` (the fork's adapter over the same `net.TCP_Connection`, with its own read and deadlines). A failed timeout update no longer fails the read: it waits for the socket with `poll` for what remains of the deadline, then tries `recv` and reports what it says: the octets that arrived, then the reset. Setting a deadline applies its timeout to the socket as the fork's setters do, and clearing one clears it (`SO_RCVTIMEO`/`SO_SNDTIMEO` 0), so reads and writes with no deadline wait without a bound; a reset socket that refuses the option still takes the deadline instead of failing the call. A read with no deadline that still meets a timeout left on the socket clears it and waits with `poll`. As with the fork's adapter, a `Conn`'s calls, deadline setters included, are serialized by the caller. Known: on macOS loopback a peer's reset (`SO_LINGER` 0) sometimes never reaches the client's socket (16 of 200 in a stress run, the same at v0.9.0; Linux saw 200 of 200); the read after the data then ends at its deadline instead of with the reset. Timeouts, a passed deadline and a closed transport behave as before. **Hosts check**: none; the fork's `net.tcp_connection` itself is unchanged, so a host that builds its own `Conn` over it (`tls.client`) keeps the old behaviour unless it passes `tls.tcp_transport(&tcp)` instead |

### HTTP/2 server counts its passes; a connection whose output waits on the peer takes none (plan 084)

An addition of the HTTP/2 server facade, no behaviour change: `H2_Server_Stats.passes` counts the passes of the resume loop over the connection's steps, beside `resumes`. Saba's note that the facade counts any `work_used` of `http2.connection_feed` as progress, so a connection waiting for a write keeps taking passes, was measured and does not hold at this release: a client that stops reading a 4 MiB response (plain TCP, 32 KiB receive buffer) costs the server 0 resumes and 0 passes a second while its output waits, also while it owes WINDOW_UPDATEs for an upload on a second stream, and a TLS client reading 256 KiB a second costs about 30 resumes a second (`tests/e2e/async/http2_blocked_test.odin`). The rule stays as it is; the tests guard it.

## v0.9.1

`v0.9.1` carries the section below, a patch on `v0.9.0`: no name or shape changes.

### HTTP/3: a handler that cancels or fails its exchange after answering gets a reset without a head (plan 088)

A behaviour fix of the HTTP/3 listener (`h3_respond`, `h3_tunnel_accept`, and the unified server's `response_send` over HTTP/3); no names change.

| Before | Now |
| --- | --- |
| The listener kept the response head's values borrowed from the exchange's head storage (and `h3_tunnel_accept`'s from its `headers` argument) until the capsule took the answer at its next step. A handler that called `exchange_cancel` or `exchange_fail` after `response_send` or `h3_respond`, which the contract allows, freed that storage first: the capsule read freed bytes (checked and QPACK-encoded them, possibly sending stale heap bytes in a HEADERS frame) before it reset the stream. Every release with the facade | The listener copies each name and value into the request's record when the call is made, so nothing it hands the capsule points into the exchange or the caller's memory. A handler that cancels or fails its exchange before the capsule took the answer now gets the stream reset with no HEADERS frame, as HTTP/2 does; the client sees `.Peer_Reset` and the handler `request_reset`, as before. `h3_tunnel_accept` refuses names and values longer than `HTTP_MAX_HEADER_SIZE` in all with `.Capacity` (the capsule reset such a head before). **Hosts check**: nothing to change; a handler that cancels after answering is now safe on HTTP/3 |
## v0.9.0

`v0.9.0` carries every section below, down to the `v0.8.0` heading, so a consumer moving its pin from `v0.8.0` to `v0.9.0` needs all of them. The sections run newest first; each "Before" column describes the names and shapes as they were before that plan.

### One HTTP/3 client cannot hold the connection table, handshakes, responses or handler starts (plan 081)

Behaviour changes of the HTTP/3 listener (`H3_Listener_Config`, `Server_Config.http3`, and the capsule's `http3.Listener`) with new limits; every new field's zero value is its default. New names are listed in each row.

| Before | Now |
| --- | --- |
| Without `retry` the listener never sent a Retry: a full table gave up its least recently touched unvalidated handshake to any newcomer, so 32 spoofed PING-only Initials sent within one round trip of a real client's handshake evicted it (measured: a client 50 ms away failed every attempt) | Without `retry` the listener makes a random Retry token key of its own at `listener_listen` (`http3.Listener.auto_retry`, tokens valid `http3.LISTENER_RETRY_MAX_AGE`, 10 s) and answers new Initials with a Retry while its table is full or unproven handshakes hold more than half of it (`http3.listener_pressed`, `http3.listener_unvalidated`); below that, connections are admitted without the round trip as before. A newcomer that has not proved its address no longer displaces a handshake younger than about one probe timeout (`LISTENER_EVICT_QUIET`, 1 s): it is dropped and retransmits (`http3.listener_evict_candidate` takes the newcomer's validation). `retry_above` negative turns the automatic Retry off (with `retry` set it is refused). With `retry` set nothing changes, except that a full table now challenges even below `retry_above`. An Initial whose token the listener cannot open (a NEW_TOKEN token of other software under the same name, a Retry token of an earlier process or key) is taken as one without a token (RFC 9000 section 8.1.3): admitted where a tokenless Initial would be, answered with a fresh Retry where not; before, in every mode with a key (`retry` set, as in v0.8.0), it was dropped in silence. **Hosts check**: a listener behind a UDP load balancer that routes by connection ID to several instances sets `retry` with a key they share, or sets `retry_above = -1`: a Retry token of one instance is not valid at another |
| An established connection was never given up for a newcomer, a full table refused newcomers in silence, and any packet (a QUIC PING) re-armed the idle timer: four clients that made one request each and then only PINGed held a four-slot table for as long as they liked (measured: five idle timeouts, every newcomer failed) | `H3_Listener_Config.request_idle_timeout` (`http3.Live_Config.request_idle_timeout`): a connection with no request in flight for that long is sent GOAWAY and closed with H3_NO_ERROR once nothing is in flight, whatever PINGs arrive (one still held at twice the limit is closed at once). A request is in flight while it has a slot, while the transport holds request octets not read yet, and while its response is in the transport: until every octet, the FIN or a reset is acknowledged (`http3.live_requests_in_flight`). The clock starts at the last acknowledgement. Zero is the idle timeout (30 s by default; none when `idle` is disabled), negative turns it off. QUIC's idle timeout is unchanged and is all that ends a connection with an open request. A full table also gives up, to a newcomer that proved its address (a Retry), the established connection that has gone longest without a request in flight, sent GOAWAY (with the first stream ID it did not process, RFC 9114 section 5.2) and then closed with H3_NO_ERROR (`http3.Listener.evicted_idle` counts them, `http3.live_goaway_now`); a connection with a request, a response still in the transport or a tunnel in flight is never given up. `max_connections_per_address` stays off by default: it is the control for a host that sees its clients' real addresses (not behind a proxy). **Hosts check**: a client that keeps an HTTP/3 connection warm with PINGs between requests further apart than the idle timeout now reconnects; raise `request_idle_timeout` (or turn it off) if that matters more than the slot. Known and accepted: a response the client's QUIC stack acknowledged whole but its application still reads (it fits the client's receive window) looks finished to the server, so a client whose application reads its last window slower than `request_idle_timeout` can see the connection closed under it; the default limit (the idle timeout, 30 s) leaves room for that |
| With request phases off (the default) the request deadline stopped once the response was ready: a client that never read its response and sent PINGs held the stream, its buffers and the handler's body for ever (measured: 12 s past a 2 s `request_timeout`, the slot still held) | The minimum-progress rule for responses: `H3_Listener_Config.response_min_rate` and `response_rate_grace` (`http3.Live_Config.response_min_rate`, `response_rate_grace`; zero: `H3_DEFAULT_RESPONSE_MIN_RATE` 500 octets a second and `H3_DEFAULT_RESPONSE_RATE_GRACE` 20 s, `http3.RESPONSE_MIN_RATE`, `http3.RESPONSE_RATE_GRACE`, HTTP/2's request-body values; a negative rate turns it off). Only time the response has octets the transport refuses (the peer's flow control, or data the path has not acknowledged) is measured, each interval for at most `LISTENER_MAX_WAIT` (a longer gap is the server's own stall), and only octets taken after the response first waited count: a handler with nothing ready is never the slow side. A response's tail is measured after its FIN was handed to the transport, by the octets the peer acknowledges, until all is acknowledged; a tail whose FIN already left is reset as well (it closed the connection with H3_REQUEST_CANCELLED until the fix under Unreleased, on the premise that a sent FIN bars a reset, which RFC 9000 section 3.1 does not say). Credit is banked for one grace period at most: a client that read fast and then stopped is reset about one grace period after it stopped. A response below the rate is reset with H3_REQUEST_CANCELLED and its request closes (`request.reset`). Tunnels are exempt. A response that streams by design opts out: `h3_response_min_rate(l, id, -1)` (new; `http3.Server_Request.response_min_rate` below the root). **Hosts check**: a response whose client reads it slower than 500 octets a second on average, while the server has octets ready, is now reset after 20 s; an endless response (server-sent events) to a client that reads little turns the rule off for itself |
| Rapid Reset (CVE-2023-44487): a RESET_STREAM or STOP_SENDING after the handler started freed the stream at once, the transport raised MAX_STREAMS, nothing limited resets, and the facade freed a request's record only when its handler returned `.Done`, uncounted: one connection started 8427 handlers in 3 s | A per-connection glitch budget: a request stream the peer resets or stops before its response is done, and a request turned away for want of a slot, cost a token; `H3_Listener_Config.unproductive_frames` is the burst and `unproductive_refill` the tokens a second (zero: `H3_DEFAULT_UNPRODUCTIVE_FRAMES` 200 and `H3_DEFAULT_UNPRODUCTIVE_REFILL` 50, HTTP/2's values; `http3.Live_Config.unproductive_frames`, `unproductive_refill`, `http3.UNPRODUCTIVE_FRAMES`, `http3.UNPRODUCTIVE_REFILL`, `http3.live_unproductive_spend`; a negative burst turns it off). A connection that spends it is closed with H3_EXCESSIVE_LOAD. The facade also counts handlers started and not finished per connection (`http3.Server_Request.connection`, the listener's `http3.Live.serial`): at `H3_CONNECTION_HANDLERS` (16, the request stream limit) a new request of that connection waits, its handler not started, until one returns `.Done` (Go's `curHandlers` model). MAX_STREAMS credit is still raised when a reset stream's record closes; the waiting requests hold capsule slots (`LIVE_STREAMS`, 32), and one past those is refused and charged to the budget; waiting requests start in arrival order (lowest stream ID first). `unproductive_refill` is at most `http3.MAX_UNPRODUCTIVE_REFILL` (a million a second). **Hosts check**: a client that cancels more than 200 requests in a burst, or more than 50 a second for long, on one connection is disconnected; a handler that keeps running after its request was reset holds one of its connection's 16 places until it returns `.Done` |
### HTTP/2 idle connections close at idle_timeout, whatever the peer sends without a request (plan 082)

A behaviour change of the HTTP/2 server facade, the HTTP/2 client facade and the unified server and client; no name changes. Addition in the engine (`shared:async/http/v2`): `http2.Receive_Progress` and `http2.connection_receive_progress`.

| `H2_Server_Config.idle_timeout` (5 s) was re-armed by every read: a client with no request open that sent a 13-octet WINDOW_UPDATE or a PING every few seconds, or one frame of an unknown type one octet at a time, kept its connection, and a server task and socket, for as long as it liked | The idle timer runs only while no request is open. It is armed when the connection begins and when its last request closes, and nothing the client sends without opening a request moves it: PING, WINDOW_UPDATE, SETTINGS, PRIORITY, unknown frames and partial frames do not. At the timeout the server sends GOAWAY (NO_ERROR) and closes, as Go's server does. **Hosts check**: a client that keeps an idle connection warm with PINGs (curl's and browsers' keepalives) now loses it after `idle_timeout` and opens a new one for its next request; raise `idle_timeout` to keep connections longer. A request in progress keeps the connection, PINGs or not |
| A frame or a header block the peer began could take as long as the peer liked to arrive, an octet at a time; with a request open nothing bounded it but that request's own timers | `settings_timeout` (10 s) also bounds a frame and a header block with its CONTINUATIONs from their first octet: if it has not all arrived by then the connection fails with `.Timeout` (`h2_server_failure`, `h2_client_failure`), requests open or not. A DATA frame's payload is exempt: the body's own rules pace it (`body_min_rate`, flow control). The HTTP/2 client facade applies the same bound to a server, so a hostile server can no longer hold a client's connection with a trickled frame. Known limit: a client that needs more than `settings_timeout` for one non-DATA frame, a header block over a very slow link, is closed; raise `settings_timeout` for such clients |

### HTTP/1.1 keeps a minimum rate by default, measured only while the client holds the transfer back (plan 082)

A behaviour change of the HTTP/1.1 server facade and the unified server. Additions in the root: `H1_DEFAULT_MIN_TRANSFER_RATE`, `h1_request_body_min_rate`, `h1_response_min_rate` and `response_min_rate`; `request_body_min_rate` now acts on HTTP/1.1 too.

| Before | Now |
| --- | --- |
| `H1_Server_Config.min_transfer_rate` zero was off, and a negative rate was `.Invalid_Config`. `body_timeout` and `write_timeout` (5 s) were re-armed by every octet, so at the defaults a client that sent a body one octet every few seconds, or read a response as slowly, kept its connection for as long as it liked | **Zero is now the default rate**, `H1_DEFAULT_MIN_TRANSFER_RATE` (500 octets a second, the HTTP/2 server's `H2_DEFAULT_BODY_MIN_RATE`), and **a negative rate turns the rule off**, as on HTTP/2. A request body and a response must each average the rate once measured for their stall window (`body_timeout`, `write_timeout`): a body below it is answered 408, a response below it closes the connection. **Hosts check**: a host that left `min_transfer_rate` zero to have no rule now has one; pass -1 for the old behaviour |
| The body's stall window ran from the request's start, and a handler that waited longer than `body_timeout` before its first `h1_request_read` got `.Timeout` and a 408 although the body had arrived | Only time the connection has yielded to wait on the client is measured: from the moment it waits (not from a read or write the Stream refused before the handler went on working) until it runs again. Reads and writes are tried before any bound is checked, so octets that arrived are never answered with a timeout, and a handler that reads late, works between its reads or produces slowly never runs the client's windows down. The rule is a balance: the time waited less what the octets moved cover at the rate; it fails once that passes the stall window, and a client ahead of the rate banks at most one stall window of credit, so one that moved many octets fast and then stops is cut within two stall windows, not after octets / rate seconds. A 100 Continue the client does not read is bounded by `write_timeout` (it waited with no bound before) |
| `request_body_min_rate` did nothing on HTTP/1.1, and a response had no rule to turn off | `request_body_min_rate(r, rate)` sets the request body's rate on HTTP/1.1 too (`h1_request_body_min_rate` on the facade); the new `response_min_rate(w, rate)` (`h1_response_min_rate`) sets the response's, for one that streams by design to a client that may read slowly (server-sent events, long polling). A negative rate turns the rule off for that request or response, zero restores the server's; the stall window still applies. On HTTP/2 it acts on the connection's output rule (next section); on HTTP/3 on the response's own rule (`h3_response_min_rate`, plan 081's section above) |

A websocket session over HTTP/1.1 is exempt: after the 101 the Stream leaves the facade (`h1_server_detach`) and only the session's own timeouts apply.

### HTTP/2 output keeps a minimum rate while the client holds it back (plan 082)

A behaviour change of the HTTP/2 server facade and the unified server. Additions in the root: the `H2_Server_Config` fields `response_min_rate` and `response_rate_grace`, and `h2_response_min_rate`; `response_min_rate` acts on HTTP/2.

| Before | Now |
| --- | --- |
| The write stall timer (`response_timeout`, 5 s) was cleared by any octet written: a client that read the connection a few octets at a time kept a large response, its stream and its buffers for as long as it liked | `H2_Server_Config.response_min_rate` and `response_rate_grace` (zero: `H2_DEFAULT_BODY_MIN_RATE`, 500 octets a second, and `H2_DEFAULT_BODY_RATE_GRACE`, 20 s, as for request bodies; a negative rate turns the rule off). While a request that keeps the rule has response octets waiting, the time the task waits while the Stream refuses writes that include a frame of such a request, less what the octets written cover at the rate, must stay within the grace (at most one grace of credit), or the connection is closed with `.Timeout` (`h2_server_failure`) and every request on it reset. Flow control's wait for the client's credit queues no frame and is not measured (`response_timeout` bounds it), nor is a handler that produces slowly, nor time the connection spends running handlers. The rule is the connection's, not a stream's: the Stream is what the client reads slowly, whichever streams share it, and a per-stream rule would charge each stream for the others' share of the same socket |
| A response that streams by design had no rule to meet | `response_min_rate(w, -1)` (`h2_response_min_rate(s, id, -1)`) turns the rule off for a response: refusals of output that holds only its frames, or a tunnel's (websockets, CONNECT), are not charged. **Known limit**: an opted-out response sharing a connection with a normal response that the client reads slowly is closed with it, since the rule closes the connection. **Hosts check**: a server-sent-events or long-polling handler whose clients may read slowly turns it off |
| `body_min_rate` (plan 079) measured wall-clock time between samples while the client had room, and averaged the body over the whole request: a client that sent many octets fast and then stopped kept its stream for octets / rate seconds | It counts only the time the connection waited (time spent running handlers is not the client's), and it is the same balance as the output rule and HTTP/1.1's: it fails once the time waited with room, less what the octets cover at the rate, passes the grace, and a client ahead of the rate banks at most one grace of credit, so one that stops is reset within two graces |

### The unified server can limit TCP connections per address (plan 082)

An addition to the unified server: `Server_Config.max_connections_per_address`. Nothing changes at its zero value.

| Before | Now |
| --- | --- |
| One client could take every TCP connection the server serves (`max_connections`, by default the runtime's task capacity) | `Server_Config.max_connections_per_address` closes a connection as soon as it is accepted when its peer's address already has that many, as the HTTP/3 listener's field of the same name does, and with the same key: the whole IPv4 or IPv6 address, no IPv6 prefix grouping. The TCP connections and the HTTP/3 listener count apart: a client may hold the limit on each. A connection whose peer address cannot be read is refused while the limit is set. **Zero, the default, is no per-address limit**: a server behind a proxy or a load balancer sees one address for every client. **Hosts check**: a host that faces clients directly sets it |

### A client exchange without a deadline is bounded until its head (plan 082)

A behaviour change of the unified client. Additions in the root: `CLIENT_DEFAULT_TIMEOUT`, `CLIENT_NO_DEADLINE` and `Client_Config.head_timeout` (zero is `CLIENT_DEFAULT_TIMEOUT`; a client sets its own head bound with it, negative is `.Invalid_Config`).

| Before | Now |
| --- | --- |
| `client_exchange_begin` with a zero deadline had no bound over HTTP/1.1 and HTTP/2: a server that accepted the request and never answered held it, its connection slot and the caller's task for ever | A zero deadline bounds the exchange by `CLIENT_DEFAULT_TIMEOUT` (30 s) from `client_exchange_begin` until the final response head arrived, over HTTP/1.1 and HTTP/2: the wait for a connection, the dial, the request and the head; past it the exchange fails with `.Timeout`. Once the head arrived it has no bound, as before, so a long download needs no deadline of its own (Go's client has no default total timeout for the same reason). A deadline the caller passes still bounds the whole exchange |
| No way to ask for no bound at all | `CLIENT_NO_DEADLINE` (`Deadline{at = max(i64), epoch = 0}`: the runtime makes no Deadline with epoch zero but the zero value, so it never equals a real one) bounds nothing over HTTP/1.1 and HTTP/2, the head's wait included |
| An HTTP/3 attempt without a deadline was bounded by 30 s in all, body included (`CLIENT_H3_TIMEOUT`); with one, by half of what remained | Unchanged: HTTP/3 still bounds the whole exchange, body included, by 30 s when the caller passed no deadline or `CLIENT_NO_DEADLINE`, and by half the remaining deadline otherwise |

**Known limit**: a server that sends the head and then stalls the body holds an exchange without a deadline for as long as it likes, as before; a client-side minimum receive rate is a later plan. **Hosts check**: a caller that relied on a zero deadline to wait longer than 30 s for a head (long polling) passes a later deadline or `CLIENT_NO_DEADLINE`.

## v0.8.0

`v0.8.0` carries every section below, down to the `v0.7.0` heading, so a consumer moving its pin from `v0.7.0` to `v0.8.0` needs all of them. The sections run newest first; each "Before" column describes the names and shapes as they were before that plan.

### HTTP/2 holds received DATA per stream in bytes, inside a fixed connection budget (plan 079)

A breaking change of the engine (`shared:async/http/v2`), which a direct engine user such as Saba must follow; a behaviour change of the facades and the unified server and client, which keep their names. Additions: `http2.Limits.stream_receive_window_bytes` and `stream_receive_window_max_bytes`, `http2.STREAM_RECEIVE_WINDOW`, `http2.stream_receive_window_effective`, `http2.stream_receive_window_max_effective`, `http2.Receive_Buffer`, `http2.RECEIVE_CHUNK_MIN`, `http2.Stream_Receive`, `http2.connection_stream_receive`, `http2.connection_read`, `http2.connection_read_view`, `http2.connection_read_advance`, `http2.connection_read_drop`, `http2.events_data_room`, `http2.receive_stream_window`, `http2.RECEIVE_CHUNK_MAX`, `http2.receive_buffer_slack`; in the root `H2_DEFAULT_BODY_MIN_RATE`, `H2_DEFAULT_BODY_RATE_GRACE`, the `H2_Server_Config` fields `body_min_rate` and `body_rate_grace`, `h2_request_body_min_rate` and `request_body_min_rate`. Removed: `http2.connection_data_take`, `http2.connection_consume`, `http2.connection_discard`, `http2.Data_Token`, `http2.Data_Credit`, `http2.events_data_take`, `http2.events_consume`, `http2.events_discard`, `http2.events_credit_front`, `http2.events_credit_advance`.

| Before | Now |
| --- | --- |
| A stream the application did not read held back every other stream of its connection. The facades buffered 16 DATA frames per stream (`H2_INPUT_SLOTS`) and deferred the next at the head of the engine's one event queue, so no event of any stream was delivered until that stream was read: one unread 600 KiB upload stalled a concurrent 4 MiB upload until its deadline. The engine held received DATA in per-frame pool slots and receipts (`Limits.body_chunks`, 64): a peer that split its frames ran out of slots before the window and stopped the connection's parser | The engine copies each DATA payload into the stream's receive buffer (`Receive_Buffer`, packed chunks, Go's `pipe` model) and no frame count limits anything. No DATA event is deferred; HEADERS, RST_STREAM, trailers, PING, SETTINGS and WINDOW_UPDATE of other streams are delivered while streams hold unread data, and only RFC 9113 flow control stops a peer's DATA |
| One stream window as large as the connection's (server 1 MiB, client 256 KiB): one unread stream could hold the whole connection window | A fixed connection budget, the connection window (`receive_window_bytes`, capped by `retained_body_bytes`), never raised past it: what all of a connection's streams hold unread together never exceeds it. A small stream window, `stream_receive_window_bytes` (default 64 KiB, `STREAM_RECEIVE_WINDOW`): 16 unread streams fill a 1 MiB budget. A stream being read grows: each read returns its octets and grants as many more, up to `stream_receive_window_max_bytes` (default a quarter of the budget); a stream never read keeps 64 KiB, one that stops being read gets nothing more |
| `Data_Event{stream, wire_stream_id, data, flow_bytes, consumption, end_stream}`: the event lent the frame's bytes; `connection_data_take` moved them into an `Incoming_Data` owner; `connection_consume(token, n)` returned credit for octets read, `connection_discard(token)` for octets dropped; releasing the event returned the rest | `Data_Event{stream, wire_stream_id, octets, end_stream}`: the octets wait in the stream's buffer; consecutive DATA of one stream folds into one event. Read with `connection_read(c, stream, buffer)` (copies and returns credit), or `connection_read_view(c, stream)` and `connection_read_advance(c, stream, n)` (in place); drop with `connection_read_drop(c, stream)` (the connection's credit comes back, the stream's does not); inspect with `connection_stream_receive(c, stream)` (`unread`, `allocated`, the stream's window and size, the connection's). Releasing a DATA event returns nothing: unread octets stay until read or dropped |
| A reset stream's unconsumed receipts returned their credit when the engine settled them | A reset or aborted stream's octets are dropped by the engine and their connection credit returned; a stream that ended cleanly keeps its octets until read, and `connection_reap` refuses it while it holds any |
| `Event_Stats{capacity, count, receipt_capacity, receipts, borrowed}`; `events_init(state, owner, capacity, receipt_capacity, allocator)`; `Incoming_Data` carried `consumption`; `Connection_Stats.data_slots` was `body_chunks` | `Event_Stats{capacity, count, borrowed}`; `events_init(state, owner, capacity, allocator)`; `Incoming_Data` (the detached pool's generic owner, which the engine no longer uses for DATA) has no `consumption`; `data_slots` is 0 |
| SETTINGS_INITIAL_WINDOW_SIZE advertised the connection window (1 MiB server, 256 KiB client) | It advertises `stream_receive_window_bytes` (64 KiB): a stream the peer opens before it acknowledged the SETTINGS starts at 65535 and gets the octet at the acknowledgement |
| `H2_CLIENT_DEFAULT_LIMITS.retained_body_bytes` 256 KiB, `receive_window_bytes` 1 MiB: the client held at most 256 KiB of response body unread per connection | 16 MiB each, `stream_receive_window_max_bytes` 4 MiB (Go's transport per stream, not its 1 GiB per connection): **the client's default retained-body bound per connection rises from 256 KiB to 16 MiB**. `retained_body_bytes` also bounds the send pool's bytes, which `body_chunks` (64 chunks of up to 16 KiB) still caps at 1 MiB |
| `body_timeout` reset a request whose body had not moved for 30 s; any octet moved it, so a client sending one octet every few seconds held its stream for as long as it liked | `H2_Server_Config.body_min_rate` and `body_rate_grace` (zero: `H2_DEFAULT_BODY_MIN_RATE`, 500 octets a second, and `H2_DEFAULT_BODY_RATE_GRACE`, 20 s, Apache mod_reqtimeout's; a negative rate turns the rule off): once measured for the grace, a body must average the rate or its stream is reset with CANCEL, the handler reads `.Timeout` and the octets are dropped. Only time the client has room is measured: a window of at least the smallest of a frame, the rate and a quarter of the window's size, on the stream and the connection; a handler that leaves the window full is never the client's fault |
| Every DATA event re-armed `body_timeout`, also for a request whose handler was not reading: a client trickling into such requests while the connection window was full of unread octets (when no request is measured for the rate) kept them, and the budget, for as long as it liked | DATA re-arms `body_timeout` only while the request held nothing unread before it, and the handler's reads (`h2_request_read`, `request_body_read`) re-arm it: a request whose handler does not read is reset `body_timeout` after its last read, whatever trickles in. **Hosts check**: a handler that waits longer than `body_timeout` before it reads a body that already arrived is now reset; raise `body_timeout` or read sooner |
| A body that streams by design (a bidirectional call whose client waits for the response between messages) had no rule to meet | It would meet the minimum-rate rule; its handler turns the rule off for the request with `request_body_min_rate(r, -1)` (`h2_request_body_min_rate(s, id, -1)`), or sets its own rate; zero restores the server's. On HTTP/1.1 and HTTP/3 the call does nothing |
| Received DATA allocated what it held | What the streams' buffers allocate passes their unread octets by at most `http2.receive_buffer_slack(unread, streams)`: under 4 KiB of read head chunk (`RECEIVE_CHUNK_MAX`), under 1 KiB of tail room (`RECEIVE_CHUNK_MIN`) and a chunk header per chunk, per stream holding octets: about 1.6 MiB in all for a 1 MiB budget and 100 streams. A `retained_body_bytes` below 65535 does not lower the budget below 65535 |
| `connection_submit_settings` took any SETTINGS_INITIAL_WINDOW_SIZE | It refuses (`.Invalid_Input`) one that a stream's growth would push past 2^31-1, and growth stops where the initial window plus growth would reach it |
| A client opened at most 8 streams at once whatever `H2_Limits.streams` said: the engine starts with 8 metadata slots and the client never grew them for its own requests | It grows them up to its stream limit (fixed in this release's `fix(http2)` commit) |

What a direct engine user (Saba's `core/http2.odin`) changes:

- A `Data_Event` no longer lends bytes. Where it called `connection_data_take` and kept the `Incoming_Data`, keep the stream's handle and read when the application reads: `connection_read(&engine, handle, buffer)` returns the octets and their credit at once. Where it read a taken owner in place (`incoming_data_bytes`), use `connection_read_view` and `connection_read_advance`. `connection_consume(token, n)` becomes the read itself; `connection_discard(token)` becomes `connection_read_drop(&engine, handle)`; `incoming_data_destroy` goes away.
- Release every DATA event (`connection_event_release`): there is nothing to take, and deferring one is never needed; `connection_event_defer` stays for other events. A DATA event for a stream the application has abandoned: release it and drop the stream's octets.
- Count `value.octets` where it counted `len(value.data)`; `flow_bytes` is gone (padding is credited by the engine at once).
- Read or drop a stream's octets before reaping it: `connection_reap` returns `.Invalid_State` while it holds any. A reset stream's octets are dropped by the engine.
- Its `Limits` gain `stream_receive_window_bytes` and `stream_receive_window_max_bytes`; zero takes the defaults above. To keep v0.7.0's windows set `stream_receive_window_bytes` to the connection's window (no growth then).

Known and accepted: with a fixed budget a stall cannot be removed entirely. 16 unread streams on a server (or 4 that grew to 256 KiB and then stopped being read) fill its 1 MiB budget, and then other streams' DATA waits for flow control until one is read or reset, or until the minimum-progress rule clears a slow client's. Hosts check: a handler that reads no body still answers, and its stream is reset with NO_ERROR after the response, its credit returned (unchanged); a peer or test that counted WINDOW_UPDATEs sees a different number (a 16 MiB download on default limits: 23 from the client, was 256; a 16 MiB upload: 164 from the server, was 64).

### The HTTP/3 client does not acknowledge a non-eliciting Handshake packet on its own (plan 078)

A behaviour change on the wire: no name or shape changes.

| Before | Now |
| --- | --- |
| Once the ServerHello gave the client its Handshake keys, its first Handshake packet (a PING that probes for the rest of the server's flight) also carried an ACK of every Handshake packet received so far, even when those carried only PADDING or ACK frames: a server whose first Handshake packet was padding saw it acknowledged at once (RFC 9000 section 13.2.1 lets a receiver acknowledge such packets only with an ACK sent for another reason) | The probe carries an ACK only when an ack-eliciting Handshake packet is owed one. A packet of PADDING or ACK frames alone is still recorded and is covered by the next ACK the client sends, the one in its Finished flight. Hosts check: nothing to configure; a test that counted the client's ACK frames in its first Handshake packet sees none when the server sent nothing ack-eliciting at that level |

## v0.7.0

`v0.7.0` carries every section below, down to the `v0.6.0` heading, so a consumer moving its pin from `v0.6.0` to `v0.7.0` needs all of them. The sections run newest first; each "Before" column describes the names and shapes as they were before that plan.

### HTTP/2 output goes out in gathered writes (plan 076)

Additions, and a behaviour change of the HTTP/2 facades. New root names: `stream_write_parts`, `write_parts` and `WRITE_PARTS_MAX`. Below the root: `runtime.write_parts`, `runtime.WRITE_PARTS_MAX` and `runtime.socket_send_parts_once`; `http2.connection_output_gather`, `http2.OUTPUT_GATHER_PARTS`, `http2.output_gather_fill`, `http2.Output_Disposal`, `http2.Stream_Output` (`chunks`, `end`, `frames`, `lookahead`, `room`) and `http2.connection_stream_output`.

| Before | Now |
| --- | --- |
| A Stream wrote one buffer per call (`stream_write`), and the HTTP/2 driver wrote the engine's output one view at a time (`http2.connection_output_front`): a DATA frame's 9-byte header, then its payload. Over TCP that was two `send()` calls per frame; over TLS two records and two write completions, so a 16 MiB transfer took about 2060 records toward its receiver | `stream_write_parts(stream, parts, deadline)` writes a prefix of the concatenation of several buffers in one call: over TCP one `sendmsg` of up to `WRITE_PARTS_MAX` (16) non-empty parts (`write_parts` on a bare Socket), over TLS the parts packed into the Stream's staging buffer (`Stream_Config.staging_bytes`, 16 KiB by default) as one write. `http2.connection_output_gather` lends the queued frames as parts (a DATA frame as its header and payload, up to `OUTPUT_GATHER_PARTS`, 32), under the borrow `connection_output_front` takes, and `connection_output_advance` now accepts up to every byte the borrow lent, completing several frames at once; a borrow taken by `connection_output_front` still bounds it by its one view. The facades' driver writes through both, so a 16 MiB transfer over TLS takes about one full record per 16 KiB (1043 to 1099 records measured on macOS, 1107 to 1158 in a Linux container, against 2058 to 2063) and, on macOS loopback, a 16 MiB response went from 58 to 45 ms (TCP) and from 180 to 118 ms (TLS), an upload from 34 to 21 ms and from 155 to 101 ms (medians of 5) |
| The facades queued a stream's next body chunk (or its end or trailers) only once the stream had nothing left in the engine (`http2.connection_stream_output_pending`), so the frame being written was always the only one | They queue it while at most one of the stream's frames waits for the wire and the send pool has room for a chunk for every active stream and one more (`http2.connection_stream_output`, its `lookahead`), so the writer can fill a record across two frames. Hosts check: a stream may hold two body chunks of `frame_payload_bytes` (16 KiB by default) at once instead of one, 32 KiB, but only while the pool has room to spare, so with many streams sending each still gets its first chunk as before (64 streams under the server's defaults: no refusals, as with one chunk per stream). The send pool's limits bound the connection, unchanged: `retained_body_bytes` and `body_chunks` (the server facade's defaults, 1 MiB and 64 chunks; with a managed scope `max(64 KiB, 2 * streams * frame_payload_bytes)` and `max(8, 2 * streams)`; the client facade's 256 KiB and 64 chunks) |
| The client facade's readiness reported an exchange writable, and a tunnel room to write, while the send pool was full; the write then returned `.Pending` | Readiness (`writable`) and a tunnel's room also require room in the send pool (`Stream_Output.room`), so a caller that waits for writable is woken when a write can be taken |

### The HTTP/2 receiver returns flow-control credit in batches (plan 076)

A behaviour change on the wire, for every peer; below the root, additions: `http2.control_credit_threshold`, `http2.control_credit_due`, `http2.control_credit_frame`, `http2.control_connection_due`, `http2.control_stream_due`, `http2.control_connection_window`, `http2.control_held_stream` and `Credit_Source.Held`.

| Before | Now |
| --- | --- |
| The engine (and so the server facade, the client facade and the unified server and client) answered every consumed DATA frame with a WINDOW_UPDATE on the connection and one on its stream: a 1 MiB body in 16384-octet frames cost 128 WINDOW_UPDATEs. A sender that kept up with such a receiver was granted 16 KiB at a time and wrote one frame at a time | Consumed credit (DATA, its padding, and DATA discarded for a stream that is gone) is held per window and returned in one WINDOW_UPDATE once it reaches half that window's size, as nghttp2 does: the connection window is `Limits.receive_window_bytes` (bounded by `retained_body_bytes`, at least 65535), a stream's the acknowledged SETTINGS_INITIAL_WINDOW_SIZE. The same 1 MiB over 1 MiB windows costs 2 on each. The opening raise of the connection window past 65535 still goes out at once. Credit also goes back early when DATA the application has not read crowds the window: once what the peer may still send falls below half the window, held credit returns as soon as it reaches one frame (`frame_payload_bytes`), and whenever the peer's window is spent. A peer is never left waiting for held credit: while the unread DATA, on any streams, is short of the whole window, the stream being read keeps receiving; only a window filled with DATA nobody consumes stops the peer, as flow control intends. Under such crowding the updates come a frame at a time, at worst one per read once the peer's window is spent, as before this change. A stream that ended needs no stream credit back; its connection credit stays held and goes out with the next batch. A SETTINGS_INITIAL_WINDOW_SIZE that shrinks returns a stream's held credit at once when it reaches half the new window. Hosts check: a peer or test that counted one WINDOW_UPDATE per DATA frame, or waited for one after a small body, now sees none until half a window was consumed; nothing to configure |

## v0.6.0

`v0.6.0` carries every section below, down to the `v0.5.2` heading, so a consumer moving its pin from `v0.5.2` to `v0.6.0` needs all of them. The sections run newest first; each "Before" column describes the names and shapes as they were before that plan.

### The HTTP/3 listener and client ask for a 4 MiB UDP receive buffer (plans 073, 075)

An addition and a default behaviour change: `H3_Listener_Config.receive_buffer_bytes` (also `Server_Config.http3`), `H3_Pool_Config.receive_buffer_bytes` (also the unified client's HTTP/3 exchanges, which run on `Client_Config.h3_pool`) and the constants `H3_DEFAULT_RECEIVE_BUFFER_BYTES`, `H3_MAX_RECEIVE_BUFFER_BYTES` and `H3_RECEIVE_BUFFER_OFF`; below the root, `http3.Live_Config.receive_buffer_bytes`, `http3.Client_Request.receive_buffer_bytes`, `http3.Pool_Config.receive_buffer_bytes`, `LISTENER_RECEIVE_BUFFER`, `LISTENER_RECEIVE_BUFFER_MAX`, `LISTENER_RECEIVE_BUFFER_OFF`, their general aliases `RECEIVE_BUFFER`, `RECEIVE_BUFFER_MAX`, `RECEIVE_BUFFER_OFF`, and `listener_receive_buffer`, `client_receive_buffer`, `receive_buffer_valid`, `receive_buffer_wanted` and `udp_ask_receive_buffer`.

| Before | Now |
| --- | --- |
| The listener's UDP socket kept the system's receive buffer: about 208 KiB on Linux, 768 KiB on macOS. A burst of handshakes that arrived while the listener was busy overflowed it on Linux, the kernel dropped the datagrams (`RcvbufErrors`), and the clients waited out QUIC's retransmission backoff (1 s, 2 s, 4 s) | `listener_listen` asks for 4 MiB (`SO_RCVBUF`) when `receive_buffer_bytes` is zero, or for the size set, up to 1 GiB. The request is best effort: the system grants at most its cap and a refusal is not an error. Set `receive_buffer_bytes = H3_RECEIVE_BUFFER_OFF` (`http3.LISTENER_RECEIVE_BUFFER_OFF`, -1) to keep the system's default; any other negative value is `.Invalid_Config`. Hosts check: on Linux the grant is capped by `net.core.rmem_max`, 208 KiB on a stock kernel, so a listener there keeps about the old buffer until the host raises it (`sysctl -w net.core.rmem_max=4194304`; Linux reports twice the size it grants). Memory is reserved only as datagrams queue, up to the grant |
| An HTTP/3 client's socket (each `H3_Pool` lane, a capsule `http3.Client`) kept the system's receive buffer, so a download burst that arrived while the client's task was busy could overflow it on Linux the same way | Each lane asks for `H3_Pool_Config.receive_buffer_bytes` with the listener's values: zero is 4 MiB, `H3_RECEIVE_BUFFER_OFF` keeps the system's default, other negatives and values over 1 GiB make `h3_pool_init` return `.Invalid_Config`. Below the root, a client opened by a request asks for `Client_Request.receive_buffer_bytes` (an invalid value fails `client_request_valid`), a pool's lanes for `Pool_Config.receive_buffer_bytes` instead (refused by `pool_init` and at admission), and a migrating client's new socket for what the old one asked for. Hosts check: the same `net.core.rmem_max` cap applies; a host that runs many lanes reserves up to the grant per lane only as datagrams queue |

### Sockets the library creates are close-on-exec (plan 074)

A behaviour change, and one new root name (`set_close_on_exec`).

| Before | Now |
| --- | --- |
| `listen`, `accept`, `begin_connect` (and so every dial of the unified client) and `bind_udp` (and so the DNS resolver's queries) left the descriptor's close-on-exec flag as core:net created it: clear on Darwin for all of them, and clear on Linux for an accepted connection. A child process started with exec inherited those sockets and held their ports and connections open until it exited. A host could set the flag on the sockets it saw (its listener, its accepted connections), not on those async dialed for it | Each of them sets `FD_CLOEXEC` right after creating or accepting the descriptor; failing to set it fails the call with `.System_Error` and closes the descriptor. The HTTP/3 capsule marks every UDP socket it creates too (the listener's, a client's or pool lane's, the standalone server's and a migrating client's new one, through `http3.udp_socket_open`, also for a program that imports `shared:async/http/v3` directly), the Darwin reactor its kqueue, and the TLS capsule's blocking dials (`tls.dial_until`, the Socket API's dial) their TCP socket. `adopt` and `adopt_udp` do not change a descriptor the caller created: it keeps the flag the caller gave it, so a host that hands a descriptor to a child keeps doing so. `set_close_on_exec(socket)` (new, `runtime.set_close_on_exec` below the root) sets the flag on any descriptor; a host that already sets it on its own listener and accepted sockets may keep or drop that code. Hosts check: a process that relied on a child inheriting a socket from `listen` or `accept` (a restart that passes the listener to a new process) now clears the flag itself before the exec. The flag is set after the call, not atomically: a fork followed by exec on another thread in that window still inherits the descriptor |

### HTTP/2 DATA frames fill the peer's frame size (plan 074)

A behaviour change: no name or shape changes.

| Before | Now |
| --- | --- |
| The HTTP/2 engine copied each DATA payload into one of its 256-byte control slots (`Engine_Options.control_frame_bytes`, which the server facade set to 256 and the client took by default), so the server facade, the client facade and the unified server and client sent DATA frames of at most 247 bytes: a 16 MiB body took about 68,600 frames, and each one cost a write (over TLS, a record and a write completion). The engine's work budget (`work_per_feed`) also bounded a frame | A DATA frame keeps only its 9-byte header in a control slot and sends its payload from the queued body chunk itself, uncopied, as large as the peer's SETTINGS_MAX_FRAME_SIZE (16384 unless the peer advertises more), the stream and connection windows and the chunk allow. The facades queue chunks of up to `frame_payload_bytes` (16384), so a 16 MiB body takes 1,024 frames; on loopback (`h2_unified_transfers_fill_data_frames`) a 16 MiB response went from 1.9 s to 53-93 ms over TCP and from 5.2 s to 0.17-0.47 s over TLS, and a 16 MiB upload from 1.3 s to 32-66 ms (TCP) and from 4.4 s to 0.22-0.63 s (TLS). No memory is added: a chunk whose last frame is queued but not yet written stays in the output queue until it is. The stream's send queue (its `body_chunks` and `retained_body_bytes`) stops counting it then, so the stream may queue its next chunk; the connection's send pool (the same two limits, for all streams) and the budget scope count it until it is released, as before. Hosts check: below the root, `http2.connection_output_front` now returns a DATA frame as two views, its header and then its payload, so a caller that expected a whole frame per view writes each view as it comes; a chunk's release callback runs when its last frame is written (`connection_output_advance`) or the connection is destroyed, not when it is framed; `control_frame_bytes` still sizes the control slots and no longer bounds DATA; a chunk's data must not overlap another chunk the connection still owns (one buffer submitted twice through a custom release), as `http2.connection_send_data` now states |

### A server tunnel keeps the client's code when its STOP_SENDING ends the tunnel (plan 073)

A behaviour change: no name or shape changes.

| Before | Now |
| --- | --- |
| A client that resets an HTTP/3 tunnel sends STOP_SENDING and RESET_STREAM with one code. When the STOP_SENDING arrived in an earlier datagram than the RESET_STREAM, the server ended its side of the tunnel on the STOP_SENDING, and the last resume of the duplex handler saw `http3.Connect_Stream.reset_code` unset (the capsule's duplex handlers; the root's `H3_Server_Tunnel` does not report the code) | The server's side keeps the STOP_SENDING's code in `reset_code` when the tunnel ends on it before a RESET_STREAM arrived; a RESET_STREAM's code still wins when both are known. A handler that tells the client's reset from the server's own cancellation by `reset_code` now sees the client's code whichever frame came first |

## v0.5.2

`v0.5.2` carries every section below, down to the `v0.5.1` heading, so a consumer moving its pin from `v0.5.1` to `v0.5.2` needs all of them. The sections run newest first; each "Before" column describes the names and shapes as they were before that plan.

### An HTTP/1.1 upload sends its head before the body and sees an early final response (plan 072)

A behaviour change: no name or shape changes.

| Before | Now |
| --- | --- |
| `client_exchange_begin` and `h1_exchange_begin` encoded the request head and sent it only with the first body write (or at finish). An upload whose caller had not pushed body bytes yet, or had pushed some and paused, armed no read: a server that answered at once (a `413` with `Connection: close` right after the head) went unseen until the caller wrote again, and an exchange whose caller waited for the answer before writing failed with its deadline. `client_exchange_head` and `h1_exchange_head` on an unfinished upload returned `.Wrong_Phase` without looking for a response | The client sends the head on the next `client_resume` (standalone: `h1_exchange_wait` or `h1_exchange_head`), without waiting for a write, and while the caller pushes nothing it keeps a read armed, so an early final response wakes the task, as Go's transport reads the response while the body is still going out. `client_exchange_head` (`h1_exchange_head`) on an unfinished upload then returns that response; the upload stops as an early response stops it today: writes and finish return `.Peer_Closed` and the connection is not reused. With no response yet it still returns `.Wrong_Phase`. A server that closes or resets the connection without answering while the caller pushes nothing now fails the exchange at once, over TCP as over TLS: `{.Network_Error, Protocol_Failed}` with `Unexpected_EOF` for an end, the Stream's error for a reset (`IO_Failed`), returned by `client_exchange_head` and the other calls; the connection is then aborted, as after any response not read to its end. Hosts check: `client_exchange_sent` (`h1_exchange_sent`) now reports `on_wire` once the head went out, before any body write, so a request that fails while its caller has not written yet is no longer reported as never sent. On TCP arming the read costs no system call (an exchange with a deadline arms that deadline on each resume, as every waiting exchange does); a wake that finds the socket readable costs one `recv(MSG_PEEK)`. On HTTP/2 and HTTP/3, `client_exchange_head` already returned a response that arrived during the upload |

## v0.5.1

`v0.5.1` carries every section below, down to the `v0.5.0` heading, so a consumer moving its pin from `v0.5.0` to `v0.5.1` needs all of them. The sections run newest first; each "Before" column describes the names and shapes as they were before that plan.

### The client aborts an HTTP/1.1 connection whose response it did not read (plan 071)

A behaviour change that undoes a v0.5.0 regression: no name or shape changes.

| Before | Now |
| --- | --- |
| In `v0.5.0`, when `client_exchange_destroy` released an HTTP/1.1 exchange that left its connection unusable, the connection closed through `stream_close`, which lingers. After a `client_exchange_cancel`, a deadline or any other failure, the client read and dropped what the server still sent for up to 1 s: the server's writes kept succeeding, and each such close (and the client's shutdown after it) took about a second. `v0.4.0` closed at once | The connection is aborted (`stream_abort`) unless the response was read to its end: a cancel, a timeout, a failure, a response not read to its end and no response at all close it at once, so the server sees the end immediately. A response read to its end, such as an early final response during an upload or a complete answer with `Connection: close`, still closes gracefully and lingers, as do the idle connections `client_shutdown` closes. A standalone `h1_exchange_*` user closes the Stream itself: `stream_abort` after `h1_exchange_cancel` or a failure, `stream_close` after a complete response |

## v0.5.0

`v0.5.0` carries every section below, down to the `v0.4.0` heading, so a consumer moving its pin from `v0.4.0` to `v0.5.0` needs all of them. The sections run newest first; each "Before" column describes the names and shapes as they were before that plan.

### Every `stream_close` lingers up to 1 s, TLS included (plans 066, 067, 068)

A behaviour change, and one addition below the root (`connection.linger`): no root name or shape changes.

| Before | Now |
| --- | --- |
| `stream_close` closed a TCP Stream at once, input unread included, and a TLS Stream right after its close_notify. The kernel answered that input with a reset, which discarded what the peer had not read yet: a 413 sent while the client still uploaded could reach it cut short, or followed by `ECONNRESET`. Plans 066 and 067 had added a lingering close to the cleartext TCP connections of the unified server (HTTP/1.1, `server_begin`) and of the HTTP/2 server only | `stream_close` on every TCP or TLS Stream (after close_notify on TLS) shuts the write side, then reads and drops what the peer still sends until the peer's end, a failed read, 1 s or the close deadline (RFC 9112 section 9.6), and only then closes the socket. The peer reads the whole response and then the end. Callers that close a Stream themselves, such as a standalone `H1_Server_Connection` user, get it without a change. A peer that keeps the connection open without sending holds the close up to 1 s longer than before; keep driving and waiting while `stream_close` returns `.Pending` (`stream_wait` with read = write = false wakes the task for it). A TLS close whose deadline ends the linger is aborted there and returns `.Timeout`. `stream_abort` still closes at once. Below the root, a `connection.Transport` lingers only when `connection.linger` set a bound before its close |

### HTTP/2 shuts down like Go; websockets over HTTP/2 and HTTP/3 close with 1001 at shutdown (plan 062)

A behaviour change: no name or shape changes.

| Before | Now |
| --- | --- |
| On its own shutdown (`h2_server_shutdown`, `server_shutdown`) and on a client's GOAWAY, the HTTP/2 server sent GOAWAY with the largest stream ID, a PING, and the final GOAWAY only once the client answered the PING. A client that sent GOAWAY, stayed connected and ignored the PING held the connection for the close timeout (`response_timeout`, 5 s by default) | The server sends one GOAWAY (NO_ERROR, last stream ID = the highest client stream it processed) and no PING barrier, as Go's server does. The connection closes once the streams it kept have ended. A stream the client opens after that GOAWAY left is ignored: a request racing a shutdown may come back not processed (`H2_Failure.not_processed` on our client), which the client may retry on a new connection. `http2.connection_shutdown_begin` keeps its `barrier` parameter; the facades pass `barrier = false` (v0.12.0 gave `h2_server_shutdown` the PING barrier back: "`h2_server_shutdown` sends two GOAWAY frames") |
| `server_shutdown` closed only an HTTP/1.1 websocket session with 1001. Over HTTP/2 the session's stream was reset at the drain deadline (the client saw 1006, `.Peer_Reset`); over HTTP/3 a zero deadline never finished while a session was open | Sessions over HTTP/2 and HTTP/3 tunnels are closed with 1001 too, as soon as the server (`h2_server_shutdown`) or the listener (`h3_listener_shutdown`) begins draining. They end as a clean close, and the handler sees `request_closed` without a reset |

### Consistency leftovers: HTTP/3 reset codes, websocket URLs, websockets at shutdown (plan 057)

| Before | Now |
| --- | --- |
| An HTTP/3 server's reset of a response stream with any code but H3_REQUEST_REJECTED failed the capsule's exchange as `http3.Client_Error.Protocol` (the facade turned it into `.Peer_Reset`), and a client still sending its request reset it with H3_MESSAGE_ERROR | The capsule reports `Client_Error.Peer_Reset` (new value), `H3_Failure.client` is `.Peer_Reset` and `peer_code` the server's code (docs/errors.md row 11, unchanged for the facade); a request still being sent is reset with H3_REQUEST_CANCELLED and no STOP_SENDING follows (RFC 9114 section 4.1.1, RFC 9000 section 3.5). A capsule consumer that matched `.Protocol` for a reset matches `.Peer_Reset` |
| The server side of an HTTP/3 tunnel (`http3.Connect_Stream`) left `reset_code` unset when the client reset it | `reset_code` holds the client's code in the resume that follows the reset, as on the client side |
| `h1_exchange_begin`, `h2_exchange_begin` and `h3_exchange_begin` sent a request with a `ws://` or `wss://` URL (a `wss` URL went out as `https` on HTTP/2 and HTTP/3) | They refuse it, as the unified client does: `.Invalid_Config`, and the failure's `http.kind` is `.Invalid_URL`. `http_url_is_websocket(url)` (new; `http.url_is_websocket` below the root) is the test they share. `h2_exchange_failure` now returns that refusal for an exchange whose begin refused it |
| `server_shutdown` never finished while an HTTP/1.1 websocket session was open (zero deadline), or cancelled the session at its deadline | The connection closes the session with 1001 (going away, RFC 6455 section 7.4.1); it ends as a clean close or at its `close_timeout`, and the handler sees `request_closed` as for any clean close |

### HTTP/1.1 chunked uploads and request trailers (plan 060)

An addition: a request that worked before is sent as before.

| Before | Now |
| --- | --- |
| `h1_exchange_begin` with `content_length = -1` returned `.Unsupported`, and so did `client_exchange_begin` with `-1` for a method with a body when the request went over HTTP/1.1 | The body is sent chunked: the head carries `Transfer-Encoding: chunked` and no Content-Length, each `h1_exchange_write` (`client_exchange_write`) is one chunk, an empty write sends nothing, and `h1_exchange_finish` sends the last chunk. A chunked upload finished cleanly leaves the connection reusable; an early final response stops it with `.Peer_Closed`, as for a fixed length. GET and HEAD with `-1` are `.Invalid_Config` (`Invalid_Method`) on `h1_exchange_begin`; the unified client sends them with 0, as before. A server that does not take chunked (HTTP/1.0, or one that wants a length) answers as it likes, often 411 or 400, and the exchange reads that answer: a fresh connection cannot know the server's version |
| `h1_exchange_finish(x, trailers)` (and `client_exchange_finish` over HTTP/1.1) returned `.Unsupported` for any trailers | After a chunked upload the trailers follow the last chunk (RFC 9112 section 7.1.2). A field that is not a valid header, one that frames, routes or authenticates the message (Content-Length, Transfer-Encoding, Host, Authorization, ...), more than 32 of them or a section over 8 KiB is `.Invalid_Config`, and the exchange is not failed. Trailers after a Content-Length body stay `.Unsupported`: begin with `-1` to send them |
| `h1_exchange_check(request, -1)` checked the head with `Content-Length` of `request.body`'s length | With an empty `request.body` it checks the chunked head `h1_exchange_begin` sends |
| | `shared:async/http/v1` adds `request_encode_chunked`, `chunk_size_encode`, `chunk_last_encode`, `chunk_last_size`, `request_trailers_validate` and `CHUNK_SIZE_LINE_MAX` |

### System trust roots (plan 059)

| Before | Now |
| --- | --- |
| Off Darwin, one certificate of the system bundle that could not be parsed failed the load, and every dial with nil `roots` failed | Such a certificate is left out and the others are trusted |
| The bundle paths were fixed | Off Darwin, `SSL_CERT_FILE` replaces them and `SSL_CERT_DIR` (colon-separated) adds directories, as in Go. Darwin ignores both |
| Each TLS client connection with nil `roots` loaded its own copy of the platform roots | The first such connection loads them into one process-wide pool that every later one borrows; it lives until the process exits, so a change to the store is seen after a restart. Nothing to change in a consumer |

### An HTTP/1.1 coding the client did not ask for passes through (plan 053)

| Before | Now |
| --- | --- |
| An HTTP/1.1 response with an unknown Content-Encoding, a known one outside `H1_Client_Config.decode`, or more than one Content-Encoding field failed at `h1_exchange_head` (and `client_exchange_head`) with `{.Network_Error, Protocol_Failed}` and `Unsupported_Content_Encoding` | The body passes through as sent and `H1_Response.coding` (`Client_Response.coding`) is `.Identity`, as on HTTP/2 and HTTP/3; the Content-Encoding fields stay in the headers. Only a single field naming a coding in `decode` is decoded. A consumer that relied on the failure checks `coding` and the Content-Encoding header instead |

### Consumer gaps: nil roots, three websocket names, ws:// URLs (plan 052)

| Before | Now |
| --- | --- |
| A `Dial_TLS` with `roots = nil` failed before any dial with `.Invalid_Config` (the TLS cause `.Invalid_Trust_Roots`), although the field documents the platform's roots | A nil `roots` loads the platform's roots, as documented. A handshake against a certificate they do not trust fails with `.Network_Error` and the TLS cause `.Unknown_Ca` |
| `WS_MAX_TIMEOUT`, `ws_config_resolve` and `ws_end_error` were private | They are public: validate a `WS_Config` early, and turn an ended session into an `Error` (`.Closed` for a session that has not ended) |
| `http_url_parse` answered `.Invalid_URL` for `ws://` and `wss://` | It accepts both, case-insensitively: `ws` is port 80, `wss` is secure and port 443, and `url.scheme` keeps the case as written. The unified client still refuses them: `client_exchange_begin` returns `.Invalid_Config` and `client_exchange_failure(x).http.kind` is `.Invalid_URL` |

### A fixed answer in one call (plan 048)

An addition: nothing changes for a handler that answers through `response_exchange_init` and `response_send`.

| Before | Now |
| --- | --- |
| A fixed body took a state record in `request.user`, `response_exchange_init`, `exchange_respond`, `owned_copy_bounded`, `exchange_submit`, `exchange_finish`, `response_send`, then `request_closed`, `exchange_destroy` and a free | `response_bytes(w, status, body, headers = nil) -> Error`, or `response_text` with a string body: the body is copied from `request_allocator` (charged to the request's budget), the server owns the exchange and frees it when the request closes, and the handler returns `.Done` at once. A HEAD request gets the head with `content-length` of the body and no body. Errors: `.Wrong_Phase` when the request was already answered, `.Closed` or the reset's reason when it closed, `.Capacity` when the budget refuses the copy, `.Allocation_Failed` with its cause, `.Invalid_Config` for a head the exchange refuses |
| After `server_websocket_accept` returned `.Refused`, a handler that returned `.Done` before `request_closed` abandoned the request (HTTP/2 and HTTP/3 reset the stream after the refusal) | The server owns the refusal as it owns `response_bytes`' answer: `.Done` ends the handler's part, the refusal is sent whole, and the handler is not called again. A handler that waits for `request_closed` works as before |

### Every variant of an aliased union has a root name (plan 049)

`TLS_Protocol_Error` (`tls.Protocol_Error`, the TLS alerts such as `.Bad_Certificate`, `.Unknown_Ca` and `.Certificate_Expired`) joins `TLS_Error` and `TLS_General_Error` at the root, so a type switch on a `TLS_Error` names every variant through `shared:async` alone. A consumer that imported `shared:async/tls` only for `Protocol_Error` drops that import. Nothing is renamed or removed; `task test` now fails when a union the root aliases has a variant without a root name.

## v0.4.0

`v0.4.0` carries every section below, down to the `v0.3.1` heading, so a consumer moving its pin from `v0.3.1` to `v0.4.0` needs all of them (nothing is kept under its old name). The sections run newest first. Each "Before" column describes the names and shapes as they were before that plan, so a consumer that applies them in order starts at the bottom, with plan 019, and works up to plan 037.

### One set of config rules (plan 037)

Every root config follows `docs/configs.md`: a zero field is a documented, safe default named by a public constant; one name and type per body limit; `allocator` in the config; `scope` is always the parent and `*_limits` name the child the facade opens; a nested field the unified server or client sets itself is refused instead of overwritten. Nothing is kept under its old name.

#### Config rules (plan 037)

| Config | Before | After |
| --- | --- | --- |
| `H1_Client_Config` | `max_body_bytes: u64`; `max_decoded_bytes: u64` | `max_response_body_bytes: i64`; `max_decoded_bytes: i64`; over `HTTP_MAX_BODY_SIZE` or negative is `.Invalid_Config` |
| `H1_Server_Config` | `max_body_bytes: i64` | `max_request_body_bytes: i64` |
| `H1_Server_Config` | a managed `scope` with zero `connection_limits` or `request_limits` made a child that admitted nothing (every connection failed at begin, every request got 503) | zero limits open no child: the connection charges `scope`, a request the connection's scope |
| `H1_Server_Config` | allocated through `context.allocator` at `h1_server_begin` | `allocator` field, zero is `context.allocator` at `h1_server_begin`; in `Server_Config` zero is `Server_Config.allocator` |
| `H2_Client_Config` | `max_body_bytes: u64`, decoded bound the same | `max_response_body_bytes: i64`, at most `HTTP_MAX_BODY_SIZE`; new `max_decoded_bytes: i64` (zero is `max_response_body_bytes`) |
| `H2_Client_Config`, `H2_Server_Config` | `limits: Maybe(H2_Limits)`, nil the defaults | `limits: H2_Limits`, `{}` the defaults, otherwise taken whole |
| `H2_Client_Config`, `H2_Server_Config` | `scope` was the connection's own scope | `scope` is the parent; new `connection_limits` name the connection's child (zero: the engine charges `scope`, as before) |
| `H2_Server_Config` | `stream_limits: Maybe(Budget_Limits)`, nil shares | `request_limits: Budget_Limits`, zero shares |
| `H2_Server_Config` | no request body limit | `max_request_body_bytes` (zero is `HTTP_DEFAULT_MAX_BODY_SIZE`, 8 MiB): a declared body over it is answered 413 without the handler; a body that grows past it makes `h2_request_read` return `.Capacity` and is answered 413 then `RST_STREAM(NO_ERROR)`, or reset with `CANCEL` once a response head left |
| `H3_Listener_Config` | `max_request_body: int`, zero the capsule's 64 KiB | `max_request_body_bytes: i64`, zero `H3_DEFAULT_REQUEST_BODY_BYTES` (64 KiB), at most `HTTP_MAX_BODY_SIZE` |
| `H3_Pool_Config` | `max_response_bytes: int`, **zero no limit** | `max_response_body_bytes: i64`, zero `HTTP_DEFAULT_MAX_BODY_SIZE`: a zero config refuses a response over 8 MiB with `.Capacity`; new `max_decoded_bytes` (zero: 64 MiB before, `max_response_body_bytes` now) |
| `h3_pool_init(p, config, allocator)` | allocator parameter | `h3_pool_init(p, config)`; set `H3_Pool_Config.allocator` |
| `Body_Decoder_Config` | `max_encoded_bytes`, `max_decoded_bytes: u64` | `i64`; negative is `.Invalid_Config` |
| `Accept_TLS_Config` | documented `close_timeout` zero as ten seconds | zero is `ACCEPT_DEFAULT_CLOSE_TIMEOUT` (one second, what the TLS server always used); negative sizes are `.Invalid_Config` |
| `WS_Config.ping_interval` | any negative value sends no Ping | `WS_PING_OFF` (-1) sends none; another negative value is `.Invalid_Config` |
| `WS_Dial_Config.dial.tls.alpn` | overwritten with http/1.1 | must be nil, else `.Invalid_Config` |
| `Server_Config` | `http1.scope`, `http1.connection_limits`, `http2.scope`, `http3.endpoint`, `tls.alpn`, `tls.require_alpn` overwritten | each must be zero (also the new `http2.connection_limits`), else `.Invalid_Config` from `server_begin`; HTTP/2 connections open their child themselves |
| `Client_Config` | `dial.deadline`, `dial.tls.alpn`, `http1.deadline` overwritten; `dial.dns_ids` ignored | the first three must be zero, else `.Invalid_Config` from `client_begin`; `dial.dns_ids` is still ignored (every dial draws fresh IDs) |

New constants, each the default its field names: `ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT`, `ACCEPT_DEFAULT_CLOSE_TIMEOUT`, `ACCEPT_DEFAULT_MAX_OWNED_BYTES`, `ACCEPT_DEFAULT_HANDSHAKE_RECORDS`, `CODING_DEFAULT_GZIP_LEVEL`, `H1_DEFAULT_INFORMATIONAL`, `H2_DEFAULT_INGRESS`, `H2_DEFAULT_INFORMATIONAL`, `H2_DEFAULT_SETTINGS_TIMEOUT`, `H2_DEFAULT_IDLE_TIMEOUT`, `H2_DEFAULT_BODY_TIMEOUT`, `H2_DEFAULT_RESPONSE_TIMEOUT`, `H3_DEFAULT_TIMEOUT`, `H3_DEFAULT_CONNECTIONS`, `H3_DEFAULT_REQUEST_FIELDS`, `H3_DEFAULT_REQUEST_FIELD_BYTES`, `H3_DEFAULT_REQUEST_BODY_BYTES`, `H3_DEFAULT_LANES`, `SERVER_DEFAULT_BACKLOG`, `WS_DEFAULT_OUTPUT_BYTES`, `WS_DEFAULT_FRAGMENTS`, `WS_DEFAULT_IDLE_TIMEOUT`, `WS_DEFAULT_FRAME_TIMEOUT`, `WS_DEFAULT_MESSAGE_TIMEOUT`, `WS_DEFAULT_WRITE_TIMEOUT`, `WS_DEFAULT_CLOSE_TIMEOUT`, `WS_PING_OFF`.

#### What Saba and surf check

- surf `src/origin.odin:151-152`: `http1`/`http2` `max_body_bytes = limit` becomes `max_response_body_bytes = i64(limit)`.
- surf `src/origin.odin:225-231`: `H3_Pool_Config{max_response_bytes = async.HTTP_MAX_BODY_SIZE}` becomes `max_response_body_bytes`, and `h3_pool_init(pool, config, s.allocator)` becomes `h3_pool_init(pool, config)` with `allocator = s.allocator` in the config.
- surf `src/origin.odin:146`: `Client_Config.dial.dns_ids` keeps working and keeps being ignored; the IDs it draws there are unused.
- surf `src/websocket_async.odin:842`: a negative `ping_interval` other than -1 is now refused (surf validates it at 228).
- Saba uses none of the root config structs (its `max_request_body`, `connection_limits` and `max_body_bytes` are capsule and Saba types): nothing to change.

### One error model (plan 036)

Every facade now gives a condition the same `Error_Kind`, fills the cause that kind promises, and has one failure accessor (`docs/errors.md`). Three kinds are new, appended to `Error_Kind`: `Wrong_Phase`, `Peer_Reset`, `Refused`. Nothing is kept under its old name.

#### Error model (plan 036)

| Condition | Before | After |
| --- | --- | --- |
| Invalid, never-begun or destroyed handle, stale request id, Stream handed to `stream_connection` | `.Invalid_Config`; `.Closed` for a stale H2/H3 id | `.Not_Initialized` |
| Call in the wrong phase: write after finish, finish short of `content_length`, read before the head, respond twice, a request answered as a tunnel, I/O on a Stream still handshaking | `.Invalid_Config`, `.Closed` (H2 write after finish), `.Already_Initialized` (H2/H3 respond twice), `.Not_Started` (Stream) | `.Wrong_Phase` |
| Peer reset the stream (H2 `RST_STREAM`, H3 stream reset, `REFUSED_STREAM`, H3_REQUEST_REJECTED) | `.Closed` (H2 exchanges and requests), `.Cancelled` (H2/H3 tunnels), `.Network_Error` (H3 rejected) | `.Peer_Reset`; the code in `*_Failure.peer_code` |
| Peer closed: GOAWAY, an early final response that stops the upload | `.Closed` | `.Peer_Closed` |
| Address policy refused the resolved addresses | `.Invalid_Config` | `.Refused` |
| Websocket upgrade refused and answered (`server_websocket_accept`), or refused by the server (`ws_dial_finish`, an answer other than 101) | `.Unsupported`; `{.Network_Error, Protocol_Failed}` | `.Refused` |
| Body, head, field section, message or informational count over its limit | `{.Network_Error, Protocol_Failed}` (HTTP/1.1, H2 informational), `.Invalid_Config` (websocket send) | `.Capacity`; the HTTP detail in the failure |
| Budget refused | `.Allocation_Failed` with a hard-coded `.Out_Of_Memory` | `.Capacity`; `*_Failure.budget` where the facade holds the budget's answer |
| Resolver busy (DNS `.Busy`) | `.Invalid_Config` | `.Capacity` |
| No room now, with a wake (websocket send queue, H2 tunnel slots) | `.Capacity` | `.Pending` |
| Allocation failure | cause hard-coded or dropped | `.Allocation_Failed` with the allocator's cause |
| Deadline: H2 settings timeout, close and write deadlines | `.Network_Error`, `.Closed` | `.Timeout` |
| TLS configuration the engine refused (`error_from_tls`, `accept_tls_begin`) | `{.Network_Error, Protocol_Failed}` | `.Invalid_Config`; the TLS error in `stream_failure(s).tls` |
| Server's ALPN choice the H2 client cannot use | `.Invalid_Config` | `.Unsupported` |
| A bridge fault, a capsule refusing what the facade built, H3 `.Source` | `{.Closed, Protocol_Failed}`, `.Invalid_Config` | `.Network_Error` with `Invalid_Operation` or `Invalid_Connection` |
| Transport or system failure | cause sometimes dropped | `.Network_Error` / `.System_Error` with its cause, also through the TLS bridge |
| A cancelled client's `client_exchange_begin` | `.Closed` | `.Cancelled` (`.Closed` stays for a client shutting down) |
| A request read after it was reset (unified server) | `.Closed` | why it was reset (`request_failure`) |

#### Changed shapes

| Name | Change |
| --- | --- |
| `stream_tls_error(s)` | Now `stream_failure(s) -> Stream_Failure {error, tls, dns}`. The TLS failure is kept after close and after a failed `accept_tls_begin`. |
| `h3_listener_error(l)` | Now `h3_listener_failure(l) -> H3_Failure`; its `error` is what `h3_listener_error` returned. |
| `ws_dial_failure(d)` | Returns `WS_Failure {error, status, upgrade, http, decode, tls}` instead of three values. |
| `h1_server_failure(c)` | Returns `H1_Failure`: `.http` is what it returned; `.error` keeps the connection's Error with its cause. |
| `h1_exchange_check` | Returns `H1_Failure`: `.http` is what it returned. |
| `H1_Failure`, `H2_Failure`, `H3_Failure`, `Client_Failure` | Gain `error` (and `budget`; `H2_Failure` also `decode`). Valid after a failed begin. |
| `ws_message_next(s, out)` | Returns `Error`: `.None` with a message, `.Pending` while none waits, how the session ended once it did. |
| `body_encoder_failed(e) -> bool` | Now `body_encoder_failure(e) -> Error`; `body_encoder_finish(e)` returns `Error` (`.Pending`: pull first). |
| `deferred_producer(d)` | Returns `(Deferred_Producer, Error)`. |
| `response_exchange_init` | Returns `Error` instead of `Exchange_Error`. |
| `sleep_until`, `sleep_until_earlier`, `wait_stream`, `wait_datagram` | A cancelled task may wait with a deadline: `.Pending` where it got `.Cancelled`. An on_cancel that armed such a wait and returns `.Waiting` is resumed when it fires (runtime still stopping: as before). |

#### New names

| Name | What it does |
| --- | --- |
| `Error_Kind.Wrong_Phase`, `.Peer_Reset`, `.Refused` | The new kinds above. |
| `h2_server_failure(s)` | Why an HTTP/2 server connection ended. |
| `h2_tunnel_failure(t)` | Why an HTTP/2 tunnel closed, with the peer's RST code. |
| `request_failure(r)` | Why a request of the unified server was reset. |
| `server_failure(s) -> Server_Failure` | Why the unified server stopped serving on its own. |

#### Task affinity

Every task-bound proc checks its caller. An I/O proc called from a task that does not own the handle returns `.Wrong_Task` and changes nothing (every `h1_*` proc, the websocket session's calls and the Stream's now do too). A void or query proc (`*_destroy`, `*_cancel` of a child, `*_failure`, `*_sent`, readable/writable, attach) runs on the owner or on no task (on_done) and panics from another task, where it returned silently.

#### What Saba and surf check

- surf `src/request.odin:353-356`: an early final response stops the upload with `.Peer_Closed`, not `.Closed`.
- surf `src/request.odin:641-654` (`begin_error`): a cancelled client gives `.Cancelled`; a URL the client cannot parse stays `.Invalid_Config` (its `http` error is in `client_exchange_failure`).
- surf `src/request.odin:658-718`: `Client_Failure` keeps its fields and gains `error`; a TLS configuration rejection reaches the exchange as `.Invalid_Config` with `tls` set, a certificate failure as `.Network_Error`/`Protocol_Failed` with `tls` set.
- surf `src/websocket_async.odin`: `ws_dial_failure` returns `WS_Failure` (902-910); `stream_tls_error` is `stream_failure(...).tls` (929-960); a refused upgrade is `.Refused`; `ws_message_send` answers a full queue with `.Pending` and a message over the limit with `.Capacity` (1025-1037); `ws_message_next` returns an `Error` (996).
- surf tests: `response_exchange_init(...).kind` still compiles; a refused upgrade's kind is `.Refused`.
- Saba builds `async.Error` values in its own upgrade adapters: a peer's stream reset is `.Peer_Reset` in the library now (`src/core/http2.odin:1114-1219`, `src/core/http3.odin:860-871`), and its tests count resets as `.Cancelled` (`tests/http2_connect`, `http2_multiplex`, `http3_connect`, `http3_shutdown`, `http3_phases`). `observe_io_error` (`src/core/server.odin:1740-1758`) maps unknown kinds to Failed, so `.Peer_Reset` needs a case.

### One naming scheme (plan 035)

The facades name each lifecycle stage with one verb (`docs/naming.md`): `*_begin` starts what a task drives and `*_init` prepares what none does, `*_resume` drives, `*_shutdown(…, deadline)` drains, `*_cancel` is the task's on_cancel, `*_destroy` frees, and `*_close` only sends a closing message. A client exchange's procs are `hN_exchange_*` and `client_exchange_*`; `hN_request_*` is the server side only. Every facade drives its Stream itself, so a caller's own `stream_drive` before it is harmless and no longer needed. Nothing is kept under its old name.

#### Renamed in 035

| Before | After | surf call sites |
| --- | --- | --- |
| `resolve_end` | `resolve_destroy` | |
| `deferred_end` | `deferred_destroy` | |
| `server_ticket_keys_close` | `server_ticket_keys_destroy` (still the `tls` capsule's `server_ticket_keys_close`) | |
| `h2_request_begin`, `h2_request_write`, `h2_request_finish` | `h2_exchange_begin`, `h2_exchange_write`, `h2_exchange_finish` | |
| `h2_response_head`, `h2_response_read`, `h2_response_trailers` | `h2_exchange_head`, `h2_exchange_read`, `h2_exchange_trailers` | |
| `h2_client_close` | `h2_client_shutdown` | |
| `ws_session_step` | `ws_session_resume` | surf src/websocket_async.odin:968 |
| `ws_dial_end` | `ws_dial_destroy` | surf src/websocket_async.odin:686, 882, 903 |
| `client_close` | `client_shutdown` | surf src/origin.odin:263 |
| `client_request_begin`, `client_request_write`, `client_request_finish` | `client_exchange_begin`, `client_exchange_write`, `client_exchange_finish` | surf src/request.odin:176, 218, 239 |
| `client_response_head`, `client_response_read`, `client_response_trailers` | `client_exchange_head`, `client_exchange_read`, `client_exchange_trailers` | surf src/request.odin:267, 376, 450, 466; src/stream.odin:217 |
| `h3_pool_close` | `h3_pool_destroy` | surf src/client.odin:430 |
| `h3_exchange_end` | `h3_exchange_destroy` | |
| `h3_request_write`, `h3_request_finish` | `h3_exchange_write`, `h3_exchange_finish` | |
| `h3_response_head`, `h3_response_read`, `h3_response_trailers` | `h3_exchange_head`, `h3_exchange_read`, `h3_exchange_trailers` | |
| `h3_listen_begin`, `H3_Listen_Config` | `h3_listener_begin`, `H3_Listener_Config` | |
| `h3_listener_close` | `h3_listener_destroy`; an on_cancel returns `h3_listener_cancel` first | |
| `h3_client_tunnel_failure` | `h3_tunnel_failure` | |
| `h1_request_write`, `h1_request_finish` | `h1_exchange_write`, `h1_exchange_finish` | |
| `h1_response_head`, `h1_response_read` | `h1_exchange_head`, `h1_exchange_read` | |
| `h1_request_check` | `h1_exchange_check` | |
| `h1_server_take_upgrade` | `h1_server_detach` | |

#### Changed shapes

| Name | Change |
| --- | --- |
| `h1_exchange_sent` | Returns `(on_wire: bool, response_started: bool)`, as the HTTP/2, HTTP/3 and unified client's do; `on_wire` is what `request_bytes > 0` said. |
| `h1_exchange_failure` | Returns the new `H1_Failure` struct (`http`, `decode`) instead of two values. |
| `h1_exchange_detach` | Returns `(H1_Upgrade, bool)`; false (was a zero `H1_Upgrade`) before the exchange is done. |
| `h1_server_shutdown` | Takes a deadline: `h1_server_shutdown(c, deadline)`. Zero keeps the old behaviour; past a nonzero deadline a request still open is ended as `h1_server_cancel` ends it and the Stream is aborted. |
| `H1_Request` | Fields in the order `method, scheme, authority, path, version` (was `method, path, authority, scheme, version`), and new `user`, `closed`, `reset` last. |
| `H1_Handler` | Called once more, with `request.closed` and `request.reset`, when the connection ends while the handler holds a request (cancel, a failure, the peer closing, the shutdown deadline). Before 035 it was not called again; a handler that keeps per-request state releases it there and returns `.Done`. |
| `H3_Request` | Fields in the order `method, scheme, authority, path, protocol` (was `method, path, authority, scheme`), and `allocator, user, closed, reset` last. Named struct literals need no change. |

#### New names

| Name | What it does |
| --- | --- |
| `dial_wait(s)`, `accept_tls_wait(s)` | Arm what `dial_finish` and `accept_tls_finish` wait for, with the dial's or the handshake's deadline. Both `*_finish` procs now drive the Stream themselves. |
| `h1_exchange_cancel(x)` | Abandons an HTTP/1.1 exchange: later calls fail `.Cancelled` and it is not reusable. The `h1_exchange_*` calls that move bytes drive the Stream themselves. |
| `h1_server_cancel(c)` | The HTTP/1.1 connection task's on_cancel: the handler's last call, then the Stream aborted and driven until quiescent. |
| `h1_request_defer(c)` | A Deferred producer for the request, as `h2_request_defer` and `h3_request_defer`; `h1_server_task` stays. |
| `h3_listener_cancel(l)` | The listener task's on_cancel: closes the listener at once (the first half of the old `h3_listener_close`); `h3_listener_destroy` frees the rest. |
| `h3_tunnel_destroy(t)` | Frees an HTTP/3 client tunnel now, resetting it with H3_REQUEST_CANCELLED when it is still open; nothing for a tunnel that already freed itself. |

### The root covers the common case (plan 034)

`shared:async` names every type that a public root declaration uses, and its alias list no longer carries the runtime's internals. Nothing became private: every moved name is still public in `shared:async/runtime`, which a host that drives the reactor, the scheduler or raw UDP imports beside `shared:async` (`import rt "shared:async/runtime"`, then `rt.bind_udp`). Saba and surf used none of the moved names when this was written. `api/async.txt` lists every public root name; `task test` fails when the tree differs from it, and `task api:update` rewrites it.

#### New root names

| Root name | Aliases | Used by |
| --- | --- | --- |
| `H2_Engine_Error` | `http/v2` `Error` | `H2_Failure.engine` |
| `H3_Client_Error` | `http/v3` `Client_Error` | `H3_Failure.client` |
| `WS_Frame_Error`, `WS_Message_Error`, `WS_Upgrade_Error` | `websocket` `Frame_Error`, `Message_Error`, `Upgrade_Error` | `WS_Close`, `WS_Refusal`, `ws_dial_failure` |

#### Renamed root names

Every re-export now lives in `src/async.odin` under one header per capsule, and a capsule's names take its prefix. Two groups did not and are renamed:

| Before | After |
| --- | --- |
| `Decode_Result`, `Decode_Status`, `Decode_Error` | `Coding_Decode_Result`, `Coding_Decode_Status`, `Coding_Decode_Error` |
| `Alt_Svc`, `alt_svc_parse` | `Http_Alt_Svc`, `http_alt_svc_parse` |

surf names `async.Decode_Error` (`src/surf.odin`); rewrite it as `async.Coding_Decode_Error`. `Coding`, `coding_token`, `H2_Limits`, the `H3_*` configuration names and the `QUIC_*` and `quic_*` names keep their names.

#### Moved to `shared:async/runtime`

The same names, now reached as `rt.<name>` through `shared:async/runtime`:

| Group | Names |
| --- | --- |
| Reactor | `Direction`, `Directions`, `Socket_Kind`, `Waiter`, `Reactor`, `Ready_Event`, `reactor_init`, `reactor_now`, `deadline_token`, `remove_deadline_locked`, `set_wait_deadline_locked`, `clear_wait_locked`, `remove_timer_locked`, `reactor_prepare_task`, `close_slot_locked`, `reactor_release_task_locked`, `reactor_release_task`, `reactor_wait_locked`, `reactor_sleep`, `reactor_interrupt`, `reactor_poll`, `reactor_destroy` |
| Kernel | `reactor_kernel_init`, `reactor_kernel_attach`, `reactor_kernel_interrupt`, `reactor_kernel_wait`, `reactor_kernel_destroy` |
| DNS internals and wire codec | `DNS_Region`, `dns_region`, `dns_overlap`, `dns_workspace_valid`, `dns_literal4`, `dns_literal6`, `dns_terminal`, `dns_open`, `dns_open_server`, `dns_server_failure`, `dns_retry`, `dns_close_locked`, `dns_u16`, `dns_put16`, `dns_lower`, `dns_label_byte`, `dns_equal`, `dns_host`, `dns_read_name`, `dns_encode`, `DNS_RR`, `dns_rr`, `dns_decode`, `dns_connect_failure` |
| Scheduler | `Scheduler_Error`, `SCHEDULER_POLL_BUDGET`, `Driver`, `Scheduler`, `_scheduler_init`, `_scheduler_register_locked`, `_scheduler_unregister_locked`, `_scheduler_wake`, `_scheduler_start`, `_scheduler_set_driver`, `_scheduler_driver_awake`, `_scheduler_run_current`, `_scheduler_request_stop`, `_scheduler_join`, `_scheduler_destroy` |
| Socket internals and platform probes | `adopt_socket`, `lookup_socket_locked`, `owned_socket_locked`, `operation_socket`, `wait_socket`, `close_datagram`, `close_socket_kind`, `set_option`, `socket_admission_locked`, `connect_operation_deadline`, `udp_fragmentation_policy_locked`, `stream_wait_locked`, `connect_supported`, `connect_native_begin`, `connect_native_poll`, `callback_transport_supported`, `udp_supported` |
| Raw UDP | `bind_udp`, `receive_udp`, `send_udp`, `udp_bound_endpoint`, `udp_set_option`, `receive_udp_metadata`, `send_udp_ecn`, `udp_enable_ecn`, `udp_disable_fragmentation`, `udp_fragmentation_policy`, `MAX_DATAGRAM_PAYLOAD` |

`Datagram_Socket`, `adopt_udp`, `wait_datagram`, `DNS_Status`, `Task_State`, `DEFAULT_CONFIG`, `Stream_Probe` and the diagnostics `reserve_measured`, `Reserve_Metrics`, `runtime_snapshot` and `Runtime_Snapshot` stay in the root.

### Helpers and re-exports (plan 025)

Nothing is removed. `shared:async` now re-exports the budget, owned, signal and offload names Saba and surf use, and carries the patterns both wire by hand. A file can drop its `shared:async/budget`, `owned`, `signal` and `offload` imports once every call goes through `async.`.

#### Re-exported names

Prefix the name with the package, as below; types take a capitalized prefix. `Scope_Tree` and the `scope_tree_*` procedures keep their names.

| Capsule call | Root name |
| --- | --- |
| `budget.Scope`, `Error`, `Lease`, `Limits`, `Cost`, `Snapshot`, `MAX_DEPTH` | `Budget_Scope`, `Budget_Error`, `Budget_Lease`, `Budget_Limits`, `Budget_Cost`, `Budget_Snapshot`, `BUDGET_MAX_DEPTH` |
| `budget.close`, `cost_of`, `covers`, `create_child`, `create_root`, `phase_of`, `release`, `release_scope`, `reserve`, `retain_scope`, `same_root`, `same_scope`, `scope_of`, `snapshot`, `managed` | `budget_close` … `budget_managed` (the same names, prefixed) |
| `budget.Binding`, `Allocator_Error` | `Budget_Binding`, `Budget_Allocator_Error` |
| `budget.allocate`, `allocation_info`, `allocator`, `allocator_scope`, `is_managed_allocator`, `binding_release`, `retain_allocator`, `stats`, `allocate_pinned`, `pin_allocator` | `budget_allocate` … `budget_pin_allocator` (prefixed) |
| `budget.create` (a Binding) | `budget_binding_create` |
| `owned.Chunk`, `Error`, `allocate`, `copy_bounded`, `destroy`, `move`, `take_dynamic`, `valid` | `Owned_Chunk`, `Owned_Error`, `owned_allocate`, `owned_copy_bounded`, `owned_destroy`, `owned_move`, `owned_take_dynamic`, `owned_valid` |
| `signal.Signal`, `create`, `detach`, `release`, `retain`, `wake` | `Signal`, `signal_create`, `signal_detach`, `signal_release`, `signal_retain`, `signal_wake` |
| `offload.Error`, `Handle`, `Notification`, `Pool`, `Work`, `Work_Context` | `Offload_Error`, `Offload_Handle`, `Offload_Notification`, `Offload_Pool`, `Offload_Work`, `Offload_Work_Context` |
| `offload.cancel`, `cancelled`, `init`, `shutdown`, `join`, `destroy`, `poll`, `release`, `submit_scoped` | `offload_cancel` … `offload_submit_scoped` (prefixed) |

#### Helpers that replace consumer code

| Today | Root |
| --- | --- |
| Saba `core/server.odin:1494-1532`, `core/http2.odin:973-983, 1557-1567`, `core/http3.odin:277-282`; surf `src/http.odin:1593-1729`, `src/async/client.odin:515-624`, `src/async/coordinator.odin:1194-1260`: a connection scope under the server, an operation scope and its Binding, closed in order | `Scope_Tree`: `scope_tree_open_connection` (or `scope_tree_share_connection` for a stream under its connection), `scope_tree_open_operation` or `scope_tree_adopt_operation`, `scope_tree_connection_allocator`, `scope_tree_close_operation`, `scope_tree_close` |
| surf `src/async/client.odin:637-645`, `redirect.odin:292, 383-390`, `stream/stream.odin:71-86`: `is_managed_allocator`, `retain_allocator`, `allocate`, `release` | `budget_allocate_pinned` (one allocation) or `budget_pin_allocator` (keep the Binding) |
| Saba `offload/response.odin:81-171`: a `Notice` holding a retained `Signal`, `wake`/`drop_notice`, `submit_scoped` with a tick deadline | `Deferred` with `deferred_begin`, `offload_submit_deferred(pool, &d, &work, scope, deadline)`, `deferred_poll` each resume, `deferred_end` in `on_done` |
| Saba `upstream/response.odin:160-380`; surf `src/async/coordinator.odin:20-24, 55-79`, `pool.odin:569-573`, `stream/stream.odin:302-305`: `signal.retain`, `wake`, poll, `release` | `deferred_producer` for the other thread, `deferred_complete` there, then `deferred_producer_release` |
| Saba `core/content_coding.odin:133-380` (Accept-Encoding parse and negotiation); surf `src/async/exchange/exchange.odin:964-1038` | `coding_negotiate`; `Coding`, `coding_token` |
| Saba `encode_smaller`, `brotli_compress`, `gzip_compress` (`core/content_coding.odin:47-131`) | `coding_encode_smaller(coding, input, allocator, best)` |
| Saba `Coding_Stream`'s encoder adapters reading `brotli.Stream_Encoder` and `step.Deflate_Encoder` fields (`core/content_coding.odin:570-628`) | `Body_Encoder` with `body_encoder_write`, `pull`, `pending`, `finish`, `finished`, `failed` |
| surf `deflate.inflate_gzip_decoder_step` and the identity copy with `max_decoded_bytes` (`src/async/exchange/exchange.odin:1015-1030, 1382-1424`) | `Body_Decoder` (gzip, brotli or identity) with `body_decoder_step` |

Behaviour to check before switching:

- `deferred_poll` is true once, on the first resume after the completion; a wake can be spurious, so a resume where it is false is not a completion. `deferred_complete` returns true only for the first completion of a Deferred, and it does not release the producer.
- `offload_submit_deferred` takes a runtime `Deadline`, not a `time.Tick`; a deadline from another runtime counts as expired and the pool refuses the job with `.Expired`.
- `coding_encode_smaller` returns nil for inputs over `CODING_ONE_SHOT_MAX_INPUT` (1 MiB), as Saba's `GZIP_MAX_INPUT` did; its quick levels are brotli 4 and gzip 4, its best levels brotli 11 and gzip 10.
- `Body_Encoder_Config.gzip_level` zero selects level 6; Saba's dynamic level is 4. Brotli's stream encoder has one level.
- `Body_Decoder_Config` limits of zero select 64 MiB (`BODY_DECODER_DEFAULT_LIMIT`), not zero bytes. A brotli decoder keeps `BODY_DECODER_BROTLI_WINDOW` (4 MiB) of history by default; a stream that declares a larger window fails with `.Invalid_Config`.

### Transport (plan 020)

`shared:async` now has a transport facade (`docs/architecture.md`, "Facades"). Nothing is removed: the capsules keep their interfaces, and a consumer can move one piece at a time. The table maps code that Saba and surf carry today to the facade name that replaces it.

| Today | Facade |
| --- | --- |
| Saba `src/core/connection.odin` `TLS_State` and its 16 KiB staging buffer (741-790) | `Stream` (owns the bridge, the TLS engine and `Stream_Config.staging_bytes` of staging) |
| Saba `tls_begin` (817-891): `init_executor`/`init_transport`, `server_async_server` with `{"h2","http/1.1"}`, the handshake deadline through `set_request_budget`/`wall_budget` | `accept_tls_begin` with `Accept_TLS_Config{store, alpn = {ALPN_H2, ALPN_HTTP1}, handshake_timeout, ...}` and its `deadline` |
| Saba `handle_connection` (980-1075): the drive each resume (~1052), the ALPN branch (1003-1024) | `stream_drive`; `accept_tls_finish`, then `Stream.protocol` |
| Saba `tls_start_close`, `connection_cancel`, `tls_abandon` (945-978, 1077-1104) | `stream_close`, `stream_abort`, `stream_quiescent`, `stream_destroy` |
| Saba `tls_timed_out`/`tls_translate` (1106-1131) | `error_from_net` |
| Saba `tls_deadline_valid`/`tls_tick_deadline` (1133-1151), the conversion at `websocket/websocket.odin:1093` | `deadline_valid`, `deadline_to_tick`, `deadline_to_time` |
| Saba expiry checks (`http3.odin:858`, `websocket.odin:199, 567, 592, 1185`) | `deadline_expired` |
| Saba `transport_read`/`transport_write` (1165-1255) | `stream_read`/`stream_write` (TLS writes are copied; no read retargeting) |
| Saba `tls_peer_identity` (1259) | `stream_peer` |
| Saba `TLS_Event.failure` | `stream_tls_error` |
| surf `src/async/session.odin` DNS with A/AAAA fallback (1181-1500), `session_query_begin`, `session_numeric_begin`, `session_dial_begin`, `session_dial_step` | `dial_begin`/`dial_finish` with `Dial_Config{host, port, deadline, nameservers, dns_ids, family}` |
| surf `session_policy_gate` (1313-1347) | `Dial_Config.address_policy`/`policy_user`, or `resolve_begin`/`resolve_finish` without connecting |
| surf bridge setup (1473-1482) and the lifetime budget | `Stream_Config.lifetime` (the bridge is internal) |
| surf TLS client handshake (863-997) | `Dial_Config.tls = Dial_TLS{server_name, roots, alpn, session, session_cache, remember_tickets, client_credentials}` |
| surf stream choice (744-747, 1077-1081) | `stream_read`/`stream_write` (one Stream, TCP or TLS) or `stream_connection` |
| surf teardown (724-800) | `stream_close`/`stream_abort`/`stream_quiescent` |
| surf error mapping `session_runtime_error` (94-130) | the runtime `Error` the facade returns; `error_from_net` for `core:net` causes |
| surf `tls_network` (`src/http.odin:1155`) and `session_tls_network` (`session.odin:82`) | `error_from_tls` |
| surf `Address_Policy` (`http.odin:38`) | `Address_Policy` (the same signature; `tls.Address_Policy` in the capsule) |
| surf `address_policy_public_only` (`http.odin:1440-1535`) | `address_public_only` |
| surf `websocket_async.odin` 594-898, 1692-1760 (the same dial, handshake and teardown again) | `dial_begin`/`dial_finish`, `stream_close`/`stream_abort` |
| surf blocking `http2.odin:370-440`, `websocket.odin:384-455`: a socket written into `tls.Conn.tcp` (`http2.odin:417,427`, `websocket.odin:441`) because `tls.dial` has no deadline or address policy | `tls.dial_until(conn, host, port, config, deadline, policy, user)` |
| surf `net.resolver_snapshot_name_servers` (`session.odin:1270`) | unchanged: pass the result as `Dial_Config.nameservers` |

Behaviour to check before switching:

- `Dial_Config.family` is a `Maybe`: nil resolves A and AAAA (`.Both_A_First`); set `.A_Only` explicitly to keep surf's policy-less A-only lookup.
- An address policy refusal is `Error{kind = .Invalid_Config}` from `dial_finish`/`resolve_finish`, before any connect; `tls.dial_until` reports `General_Error.Address_Refused`.
- `stream_wait` drives the bridge again when TLS work is pending; call `stream_drive` once at the start of each resume and `stream_wait` once before returning.
- The task given to a TLS begin call needs `on_cancel`; it must abort, drive and return `.Done` only once `stream_quiescent` is true.

### HTTP/1.1 (plan 026)

`shared:async` now serves and sends HTTP/1.1 over a `Stream`: `H1_Server_Connection` for one server connection (`src/http1_server.odin`) and `H1_Exchange` for one client exchange (`src/http1_client.odin`). The `http/v1` codec stays as it was and gains `Request_Profile.Upgrade` and `request_encode_profile`, which takes the advertised codings as a set; `request_encode_content` writes the same bytes as before.

| Today | Facade |
| --- | --- |
| Saba `core/server.odin` `handle_http` (126-530): the Idle, Headers, Body, Chunked_Body and Write phases, pipelined bytes carried to the next head | `h1_server_begin`, then `h1_server_resume` from every resume of the connection task (it drives the Stream) |
| Saba `prepare_request` (560-650), `request.odin` `parse_request` (23-28, `request_head_length`, `request_head_decode_framed`) | the decoded `H1_Request{method, path, authority, scheme, version, headers, content_length, expects_continue, upgrade, allocator}` handed to the `H1_Handler` |
| Saba `task_read` (652-679), the chunk feed (~377) and `continue_write` (534-558) | `h1_request_read` (buffered bytes first, de-chunked; 100 Continue at the first read; `.Peer_Closed` at the end of the body) |
| Saba `REQUEST_HEADER_LIMIT`, `REQUEST_BODY_LIMIT`, `Keep_Alive_Config`, `Timeout_Config`, `MIN_TRANSFER_RATE` (`connection.odin:1270-1350`, `server.odin:683-786`) | `H1_Server_Config{max_head_bytes, max_headers, max_body_bytes, max_requests, idle_timeout, head_timeout, body_timeout, write_timeout, min_transfer_rate, no_continue}` |
| Saba `request_wants_close`, `response_can_reuse` (`connection.odin:1375-1417`) | internal: HTTP/1.0, Connection tokens, `max_requests` and `h1_server_shutdown` end keep-alive |
| Saba `queue_response` (844-962), `response.odin` `queue_stream_response` (341-506), `produce_stream` (570-659), `stream_write_complete` (660-711) | `h1_respond(c, ^exchange.Exchange)`: Content-Length, chunked, or close-delimited for HTTP/1.0; HEAD, 204 and 304 without a body; the connection drains and completes the exchange |
| Saba error answers (400, 408, 413, 417, 431, 501, 505, 500, 503) | written by the connection with `Connection: close`; `h1_server_failure` names the cause |
| Saba `Upgrade`/`Upgrade_IO` and `release_upgrade_request` (`response.odin` ~693-768, `server.odin` 805-842) | `h1_respond_upgrade`, then `h1_server_take_upgrade` returns `H1_Upgrade{stream, prefetched}` after `.Done` |
| surf `src/async/exchange/exchange.odin` `exchange_begin` (110-192), `stream_exchange_begin` (943-990): a scratch encode to validate, then the head write | `h1_request_check` (no buffer), `h1_exchange_begin` (encodes into the write buffer) |
| surf `stream_write_step` (1548-1638), `stream_stop_upload` (1519-1546) | `h1_request_write` (`.Closed` after an early final response), `h1_request_finish` |
| surf `exchange_head_step` (762-840): head parse, `MAX_INFORMATIONAL_RESPONSES`, reuse | `h1_response_head` returning `H1_Response{status, version, headers, content_length, coding}` |
| surf `exchange_body_step`, `exchange_body_finished` (841-942) | `h1_response_read` (de-chunked; `.Peer_Closed` at the end), `h1_exchange_reusable` |
| surf request validation by scratch encode (`src/http.odin:231`, `src/http2.odin:228`, `src/async/coordinator.odin:578, 2208`, `src/async/redirect.odin:978`, `src/async/session.odin:1507`) | `h1_request_check` |
| surf retry classification inputs | `h1_exchange_sent` (request bytes, response started) and `h1_exchange_failure` |

Behaviour to check before switching:

- Handlers return `Resume_Result` and are called again on every resume until `.Done`; one that finishes without responding gets a 500 (or the 400, 408 or 413 its body read failed with) and the connection closes.
- A request body the handler did not read to its end closes the connection after the response; Saba read every body before dispatch.
- HTTP/1.0 always closes; a 1.0 response of unknown length is close-delimited. The caller closes the Stream after `h1_server_resume` returns `.Done`; the facade never does.
- The server answers 100 Continue at the first `h1_request_read`, not before dispatch, and only when no body bytes arrived with the head; `no_continue` turns it off.
- The client refuses a chunked upload (`content_length = -1`) and request trailers with `.Unsupported`, and a `request.body` or `request.trailers` given in the request with `.Invalid_Config`: push the body with `h1_request_write`.
- A response whose Content-Encoding is outside `H1_Client_Config.decode` fails at the head with `Unsupported_Content_Encoding`. A coding in `decode` (`{.Gzip, .Brotli}`) is decoded by `h1_response_read` through a `Body_Decoder` bounded by `max_decoded_bytes`; a decoding failure is `Content_Decoding_Failed`, and `h1_exchange_failure` returns the decoder's `Coding_Decode_Error` with it. `H1_Response.content_length` stays the length on the wire.
- Protocol failures on either side are `Error{kind = .Network_Error, network_cause = Protocol_Failed}`; the accessors give the `http.Error`.

### HTTP/2 server (plan 021)

`shared:async` now serves HTTP/2 on a `Stream` (`src/http2_server.odin`). It replaces the connection driver in Saba's `src/core/http2.odin`; what stays in Saba is policy: dispatch, the 503 under resource pressure, content coding, observation, the 413 body limit, `Host` from `:authority`, the query split and the request arenas. The connection task calls `h2_server_begin` once the Stream is open (ALPN `h2`, or cleartext with prior knowledge), returns `h2_server_resume` from every resume, `h2_server_cancel` from `on_cancel`, and calls `h2_server_destroy` then `stream_destroy` from `on_done`.

| Saba `core/http2.odin` | Facade |
| --- | --- |
| `H2_*` constants, `h2_make_limits`, `h2_stream_allowance` (19-129) | `H2_SERVER_DEFAULT_LIMITS` (100 streams instead of 32), `H2_Server_Config{limits, scope, stream_limits, ...}`; a managed scope lowers the streams and scales the body buffers as Saba did |
| `HTTP2_Session`, `h2_begin` (44-177) | `H2_Server`, `h2_server_begin` |
| `h2_destroy`, `h2_session_free` (179-224) | `h2_server_destroy` |
| `h2_shutdown` (226-235), `server_is_draining` | `h2_server_shutdown(s, deadline)`, from any thread |
| `h2_remember`, `h2_settle` (237-290), `h2_pump_events` (310-410), `h2_refill` (412-426) | internal to the resume loop |
| `h2_next_deadline`, `h2_write_deadline`, `h2_check_deadlines` (428-528) | `idle_timeout`, `settings_timeout`, `response_timeout`; the loop arms only the earliest deadline |
| `h2_read`, `h2_feed`, `h2_write`, `h2_pump_engine`, `h2_finished` (530-756) | internal; the loop reads and writes the `Stream` |
| `h2_step` (758-854), which slept 1 ms between polls (822-829, 842-847) | `h2_server_resume`: no fixed sleep; the task wakes on the Stream, a deadline or the connection's signal |
| `H2_Request` with its pseudo `Connection_Task` (1464-1478), `h2_request_open`, `h2_request_decode` (1525-1602, 2080-2224) | `H2_Handler(server, request, user) -> Resume_Result` with `H2_Request{id, method, scheme, authority, path, protocol, headers, trailers, content_length, scope, allocator, user, closed, reset}` |
| `h2_request_data`, `h2_request_body_reserve` (1747-1805) | `h2_request_read(s, id, buffer)`: streamed, credit returned as read, `.Peer_Closed` at the end |
| `h2_request_trailers` (1723-1746) | `H2_Request.trailers` |
| `h2_queue_response`, `h2_request_headers`, `h2_request_output` (1656-1722, 1807-2023) | `h2_respond(s, id, ^exchange.Exchange)`, `h2_respond_trailers` |
| `poll_deferred` on a timer (2024-2078) | the handler runs again when its request changes; work done elsewhere completes the request's `Deferred` from `h2_request_defer`, which wakes the connection task |
| `h2_skip_response_header` (292-299) | `http.response_header_forbidden_h2_h3`; the driver also drops `content-length` and writes it from the head |
| `H2_Upgrade`, `h2_upgrade_*` (856-1463) | `h2_tunnel_accept` and `H2_Tunnel`: `h2_tunnel_read/write/finish/reset/readable/writable`, `h2_tunnel_attach` for a session stepped by the connection |

Behaviour to check before switching:

- The handler is called for a new request and again on every change of it (body bytes, its end, trailers, exchange room, tunnel readiness, close). It returns `.Done` only once `request.closed`; an earlier `.Done` resets the stream with `CANCEL`.
- The exchange given to `h2_respond` stays the handler's: keep it until `request.closed`, then destroy it. Initialise it with `.HEAD` for `HEAD` and `.GET` otherwise, as Saba does.
- A response that ends before the request body did is followed by `RST_STREAM(NO_ERROR)` once it drained, as Saba's `awaiting_reset` did.
- `response_timeout` resets a request whose response has not moved for that long, and bounds the GOAWAY flush and a stalled write; `body_timeout` resets a request whose body has not moved. Accepted tunnels have neither.
- `h2_tunnel_writable` means "the engine takes a frame of this size now", not the peer's flow-control window.
- Every `h2_` call, handler and tunnel step runs on the connection task; another thread reaches it only through `h2_server_shutdown` and the producers of `h2_request_defer`.

### HTTP/2 client (plan 022)

`shared:async` now runs HTTP/2 client connections on a `Stream` (`src/http2_client.odin`), on the same connection core as the server. It replaces the engine pump in surf's `src/http2.odin`; connection pooling, redirects, retries and the blocking buffered path stay in surf. The connection task calls `h2_client_begin` once `dial_finish` returned `.None` (TLS with ALPN `h2`, or TCP with prior knowledge), makes its `h2_` calls on every resume and then returns `h2_client_resume`, returns `h2_client_cancel` from `on_cancel`, and calls `h2_client_destroy` then `stream_destroy` from `on_done`. Request fields come from `http.request_fields`, which the HTTP/3 client can share.

| surf `src/http2.odin` | Facade |
| --- | --- |
| `HTTP_Lane` engine fields (51-70), `h2_engine_open` (659-685) | `H2_Client`, `h2_client_begin`; `H2_CLIENT_DEFAULT_LIMITS` holds surf's values, `H2_Client_Config{limits, scope, ingress_bytes, settings_timeout, max_body_bytes, max_informational, decode, allocator}` |
| `h2_boot` (813-883) | none: exchanges may begin at once; `h2_tunnel_open` is `.Pending` until the server's SETTINGS |
| `h2_drive`, `h2_service`, `h2_poll`, `h2_feed`, `h2_read`, `h2_write_all` (885-986, 1305-1405, 1666-1831) | `h2_client_resume`: nothing blocks; the task wakes on the Stream, a deadline or the connection's signal, and `.Yield` means an exchange changed |
| `h2_engine_close`, `h2_reset_open` (687-720, 1653-1664) | `h2_client_cancel`, `h2_client_destroy`; `h2_client_close(c, deadline)` sends GOAWAY and lets open exchanges finish |
| `H2_Job` (72-89), `h2_submit`, `h2_open` (1029-1089) | `H2_Exchange` (caller memory), `h2_request_begin(c, x, request, content_length, deadline)`: `.Pending` at the stream limit, `.Closed` after GOAWAY |
| `h2_fields`, `h2_field`, `field_name_lower`, `h2_name_forbidden` (1091-1205, 1835-1850) | `http.request_fields`; `http` URLs and `te: trailers` are allowed; sensitive fields are still never indexed |
| `h2_send_body` with `Upload_Source` (1207-1303) | pushed: `h2_request_write` (one frame outstanding, `.Pending` until it left), `h2_request_finish(x, trailers)` |
| `h2_apply`, `h2_copy_headers` (1407-1651) | `h2_response_head(x) -> H2_Response{status, headers, content_length, coding}`, 1xx skipped up to `max_informational` |
| `body_storage` (1485-1534) | `h2_response_read(x, buffer)`: streamed, credit returned as read, `.Peer_Closed` at the end; decoded when `decode` names the content-encoding |
| trailers dropped (1441-1447) | `h2_response_trailers(x)` |
| `h2_fail`, `h2_map_error`, `h2_effect` (726-811) | the exchange's `Error`, `h2_exchange_failure(x) -> H2_Failure{http, engine, peer_code, not_processed}`, `h2_exchange_sent(x) -> (on_wire, response_started)`, `h2_client_failure(c)` |
| `lane.reusable`, `h2_active` (1017-1050, 1416-1428, 1544) | `h2_client_can_open(c)` |
| `h2_retire_request`, `h2_retired_requests_reap` (1947-2030) | internal: `h2_exchange_cancel`, `h2_exchange_destroy`; the driver reaps |
| `http2_websocket.odin` (100-325) | `h2_tunnel_open(c, x, authority, path, protocol, headers, out)`, then the server's `H2_Tunnel` calls |

Behaviour to check before switching:

- Every `h2_` call on a client, its exchanges and tunnels runs on the connection task. A pool that hands exchanges to other tasks wakes the connection task instead.
- `request.body` and `request.trailers` must be empty: push the body. GET and HEAD, and a `content_length` of 0, end the stream with the head; any other request ends with `h2_request_finish`.
- Response heads and trailers live until `h2_exchange_destroy`; copy what outlives the exchange. Destroy every exchange: the connection retires only once none is left.
- An exchange the caller does not read keeps its credit, so the server stops sending it once its stream window (64 KiB by default) is full; other exchanges go on until unread bodies hold the connection's 16 MiB budget (plan 079; 256 KiB before v0.8.0).
- A failed exchange whose `h2_exchange_failure(x).not_processed` is true was not processed by the server and may be retried on another connection; check `h2_exchange_sent` before retrying anything else.
- A non-2xx answer to `h2_tunnel_open` closes the tunnel; read the body from the exchange.
- surf's buffered (blocking) HTTP/2 path is surf's to migrate: the facade does not adopt an existing `tls.Conn`.

### HTTP/3 listener (plan 023, phase A)

`shared:async` now serves HTTP/3 from one task (`src/http3.odin`). It replaces the listener driver in Saba's `src/core/http3.odin`; dispatch and the rest of the policy stay in Saba. The task calls `h3_listen_begin` once, returns `h3_listener_resume` from every resume, and calls `h3_listener_close` before it returns `.Done` (its own shutdown, or `on_cancel`). The client side (an exchange and client tunnels over a non-blocking pool) is phase B; until then surf keeps the capsule's blocking pool and can already drop its own copies of the lookups below.

| Today | Facade or capsule |
| --- | --- |
| Saba `http3_listen` (151-220) assigning the 24 `Live_Config` fields (187-212) | `H3_Listen_Config` (zero fields take `http3.listener_config_default`), checked by `http3.live_config_valid` in `h3_listen_begin`; `h3_listener_port` |
| Saba `http3_resume` (222-252), which slept 1 ms between polls | `h3_listener_resume`: steps until the socket is drained, then `wait_datagram` on the socket with `http3.listener_next_wait`; `h3_listener_wake` from any thread |
| Saba request and response conversion (261-689) | `H3_Handler(l, request, user) -> Resume_Result` with `H3_Request{id, method, path, authority, scheme, protocol, headers, trailers, content_length, peer, early, closed, reset, user}`; `h3_request_read` (`.Peer_Closed` at the end), `h3_request_trailers`, `h3_respond(l, id, ^exchange.Exchange)` |
| Saba `http3_field_valid`, `http3_skip_response_header` (590-617) | the checks in `h3_respond` and `h3_tunnel_accept`: `.Invalid_Config` for an invalid name or value; forbidden fields and `content-length` dropped, the length written from the head |
| Saba deferred responses polled from the listener step | `h3_request_defer`: the producer's `deferred_complete` wakes the listener task and the handler runs again |
| Saba CONNECT tunnel (755-918) reading `Connect_Stream.cancelled` (832, 897), `input_n`/`remote_fin` (905), `output_n` (909) | `h3_tunnel_accept` and `H3_Server_Tunnel`: `h3_tunnel_read/write/finish/reset/readable/writable`, `h3_tunnel_attach` for a step run on the listener task; in the capsule, `http3.connect_stream_status` and `http3.connect_reset_code` |
| surf `alt_svc_h3` (`src/http3.odin` 665-720) | `http_alt_svc_parse` (`http.alt_svc_parse`): every alternative, `clear`, `ma`, `persist` |
| surf `http3_pool_reuse` (375-426) | `http3.pool_lookup(pool, name, port, request, roots, tunnel)`: read-only, no drained lanes |
| surf `wire.owner` (832, 1016, 1092), `&wire.stream` (1043, 1058), `wire.headers[:wire.header_count]` (982) | `http3.client_connect_open`, `http3.client_connect_stream`, `http3.client_connect_headers` (status and the regular fields) |
| quic retry and reset setup through `shared:async/quic` | `QUIC_Retry_Tokens`, `quic_retry_tokens_init/rotate/destroy`, `QUIC_Reset_Secrets`, `QUIC_Reset_Config`, `quic_reset_secrets_init/rotate/destroy`; `H3_Idle_Config`, `H3_Qpack_Config`, `H3_Request_Phases` |

Behaviour to check before switching:

- The handler runs once a request is complete (HTTP/3 delivers the body whole; an extended CONNECT runs at its headers) and again on every listener step until it answers, then on exchange room, a Deferred completion, tunnel readiness when no step is attached, and close. It returns `.Done` only once `request.closed`; an earlier `.Done` resets the stream.
- The exchange given to `h3_respond` stays the handler's: keep it until `request.closed`, then destroy it. `h3_respond` refuses a status outside 200-599.
- `h3_tunnel_write` queues into the tunnel's 8 KiB output buffer and returns what it took; `h3_tunnel_writable` is exactly what a write takes now, counting the frame headers. After `h3_tunnel_finish` the tunnel keeps reading until the peer finishes.
- The listener watches a close-on-exec duplicate of its UDP socket; the capsule still owns and closes the socket itself. `http3.listener_step` is unchanged; `http3.listener_step_drained` also says whether the socket was drained.
- `live_prepare` and `listener_listen` now refuse `max_connections` outside 0-256 through `live_config_valid` (0 to 1,048,576 since the table grows on demand; see Unreleased).

### HTTP/3 client (plan 023, phase B)

`shared:async` now runs HTTP/3 exchanges and RFC 9220 client tunnels without blocking a worker (`src/http3_client.odin`), over the capsule's pool in its new non-blocking mode. It replaces the blocking pool calls in surf's `src/http3.odin`; surf's Alt-Svc cache, redirects and retries stay in surf. The task calls `h3_exchange_begin` (or `h3_tunnel_open`), makes its `h3_` calls on every resume and then returns `h3_exchange_resume` (or `h3_tunnel_resume`); `h3_exchange_end` frees an exchange, a tunnel frees itself when it closes or on `h3_tunnel_reset`.

| Today | Facade or capsule |
| --- | --- |
| surf `execute_http3` (89-282) on the blocking `pool_exchange_request` | `H3_Pool` (`h3_pool_init/close`, `H3_Pool_Config{max_lanes, idle, qpack, ecn, max_response_bytes, decode}`) and `H3_Exchange`: `h3_exchange_begin(p, x, task, ^http.Request, content_length, Dial_Config)`, `h3_request_write/finish`, `h3_response_head -> (H3_Response{status, headers, content_length, coding}, Error)`, `h3_response_read` (`.Peer_Closed` at the end), `h3_response_trailers`, `h3_exchange_sent`, `h3_exchange_failure -> H3_Failure{http, client, decode, not_processed}`, `h3_exchange_cancel/end` |
| surf field lowercasing (117-134) | `http.request_fields`, inside `h3_exchange_begin`; accept-encoding added for `decode` |
| surf `http3_pool_reuse` (375-426) then the dummy `0.0.0.0` address (189-207) | `h3_exchange_begin` looks the lane up first (`http3.pool_lookup`) and resolves nothing on a hit; a lane that died in between gives `.Capacity` under `reuse_only` and the name is resolved then. In the capsule: `pool_exchange_begin(..., reuse_only, holder)` |
| surf websocket CONNECT (821-1119) | `h3_tunnel_open(p, t, task, authority, path, protocol, headers, dial)`, `h3_tunnel_resume`, `h3_tunnel_response`, and the `h3_tunnel_*` groups (now also over `H3_Client_Tunnel`), with `h3_tunnel_attach` and `h3_tunnel_wake_at` |
| capsule loops `client_start`, `client_request`, `pool_connect_open` | `Pool_Config.nonblocking`, `pool_exchange_begin/step/end`, `pool_connect_begin` + `client_connect_poll`, `client_pump_once`, `client_socket`, `client_next_wait`, `client_response_status/field`, `client_trailer_field`; `Upload_Source.next/trailers` with `Upload_Status` for a pushed body of known or unknown length |

Listener additions, for hosts already on the phase A listener: `h3_listener_shutdown(l, deadline)` from any thread (GOAWAY to every connection, new connections refused, open requests finish, then the listener closes and `h3_listener_resume` returns `.Done`), `h3_listener_open_requests`, `H3_Request.allocator` (the listener's allocator: the listener has no resource scope, so nothing is charged), and `h3_tunnel_wake_at` for server tunnels.

Behaviour to check before switching:

- An exchange or a tunnel holds its lane while it runs: a pool of `max_lanes` lanes runs that many at once, and more get `.Capacity`. A tunnel holds its lane until it closes, so tunnels no longer share a QUIC connection.
- A non-blocking pool refuses the blocking calls (`pool_exchange_request`, `pool_connect_open`) with `.Invalid_Request`; a blocking pool is unchanged.
- Request bodies are pushed: write, then `h3_request_finish` (also without a body). With `content_length` -1 no content-length is sent; GET and HEAD send none.
- `h3_tunnel_read` on either side returns `.Peer_Closed` for the peer's end, also after this side finished (it returned `.Closed` then).
- Only the first resolved address is dialed.
- Attached tunnel steps also run at their `h3_tunnel_wake_at` deadline; a deadline already past steps the tunnel on the next resume.

### Websocket (plan 024)

`shared:async` now runs websocket sessions (`src/websocket.odin`) and the `websocket` capsule validates both sides of the handshake. One session engine, `WS_Session`, runs over a Stream taken out of HTTP/1.1 by a 101 (`H1_Upgrade`), over an RFC 8441 tunnel of the HTTP/2 server or client (`H2_Tunnel`) and over an RFC 9220 tunnel of the HTTP/3 listener or pool (`H3_Server_Tunnel`, `^H3_Client_Tunnel`). It replaces Saba's session (`websocket/websocket.odin`), its second session and hand-written frame codec (`development/development.odin` 825-1060) and its HTTP/1, HTTP/2 and HTTP/3 upgrade adapters, and surf's two client engines and its HTTP/1.1, RFC 8441 and RFC 9220 upgrades. Origin and subprotocol policy, routing and the application stay the consumers'.

| Today | Facade or capsule |
| --- | --- |
| Saba `request_fields`, `extended_connect`, `Upgrade_Fields` (websocket.odin 839-942) | `websocket.upgrade_request_validate(method, version, headers, offered)`, `websocket.extended_connect_validate(method, protocol, authority, path, headers, offered)` -> `Upgrade_Request{key, origin, has_origin, subprotocols}`; `subprotocols_parse`; an unsupported version is `Unsupported_Version`, answered with `upgrade_error_status` (426) and `upgrade_refusal_headers` |
| Saba response headers (1036-1063) | `websocket.upgrade_response_headers(accept, protocol, out)`: the 101 form with `upgrade_accept_encoded(key)`, or the extended CONNECT 2xx form with accept `""` |
| surf `websocket.odin` upgrade helpers (36-309), `http2_websocket.odin` request fields | `websocket.upgrade_request_headers(key, origin, subprotocols, extended, storage, out)`, `websocket.upgrade_response_headers_validate(status, headers, key, offered, extended)` |
| Saba `prepare_upgrade`/`upgrade` (944-1082) with its policy (951-980); `core/response.odin` 693-768 | `ws_accept_h1(c, request, policy, s, config) -> (WS_Refusal, Error)` from the HTTP/1.1 handler; after `h1_server_resume` returns `.Done`, `ws_session_bind(s, h1_server_take_upgrade(c))` |
| Saba `core/http2.odin` upgrade adapter (856-1234) | `ws_accept_h2(server, request, policy, s, config)`: accepts the tunnel with 200 and attaches the session, which the connection steps (`h2_tunnel_attach`, timers through the new `h2_tunnel_wake_at`) |
| Saba `check_origin`, `select_subprotocol` | `WS_Accept_Policy{origin, choose_subprotocol, user}`: a nil `origin` refuses any request that carries one (403); `choose_subprotocol` returns false to refuse (400) |
| Saba `Config`, `config_normalize` (14-88, 705-727) | `WS_Config` with the same defaults; `max_output_bytes` bounds the queue, `ping_interval` 0 is `idle_timeout / 2` and negative sends none; `scope`, `allocator` |
| Saba `Application` (730-737), `Close_Event`, `Close_Reason`, `Stats` (764-788) | `WS_Events{on_message, on_writable, on_close, user}` (a nil `on_message` is pull mode: `ws_message_next`), `WS_Close{reason, clean, code, peer_code, status, error, frame, message, upgrade}`, `WS_Close_Reason`, `ws_session_stats` |
| Saba `Session`, `new_session`, `resume`, `wait`, `read_step`, `write_step` (89-131, 346-428, 584-703, 802-837, 1129-1268); surf's engines (`websocket.odin` 600-1213, `websocket_async.odin` 1149-1610) | `ws_session_init`, `ws_session_bind`, `ws_session_step` (no sleeping inside; arms the Stream, the tunnel's wake or the client's resume), `ws_session_cancel`, `ws_session_destroy` |
| Saba `send`, `close`, `subprotocol` (436-509) | `ws_message_send(s, kind, payload)` (`.Capacity` above `max_output_bytes`), `ws_ping`, `ws_close(s, code, reason)`, `ws_session_protocol`, `ws_session_closed` |
| surf blocking and non-blocking HTTP/1.1 dial (`websocket.odin` 356-470, `websocket_async.odin` 900-1035) | `WS_Dial`: `ws_dial_begin(d, task, stream, WS_Dial_Config{dial, options, exchange, session})`, `ws_dial_finish(d, out)` until not `.Pending` with `ws_dial_wait`, `ws_dial_failure`, `ws_dial_end` |
| surf RFC 8441 client (`http2_websocket.odin` 38-640) | `ws_connect_h2(c, x, options, s, config)` on the caller's `H2_Client`; the head is checked in `ws_session_step`, a refusal ends the session as `.Refused` with its status |
| Saba `core/http3.odin` CONNECT adapter (755-918) | `ws_accept_h3(l, request, policy, s, config)`: accepts the tunnel with 200 and attaches the session, which the listener steps (`h3_tunnel_attach`, timers through `h3_tunnel_wake_at`) |
| surf RFC 9220 client (`http3.odin` 821-1119) | `ws_connect_h3(p, t, task, options, dial, s, config)`: opens `t` on the caller's `H3_Pool` and attaches the session; the task returns `ws_session_step`, which runs `h3_tunnel_resume`, and the head is checked there as for HTTP/2 |

Behaviour to check before switching:

- A session over a Stream is stepped by the Stream's task: return `ws_session_step` from every resume and `ws_session_cancel` from `on_cancel`. It drives the Stream itself and closes it: the server first, the client after the server's close or `close_timeout` (RFC 6455 section 7.1.1). Destroy the session, then the Stream, once the step returned `.Done`.
- A server's HTTP/2 session is stepped by its connection; the handler keeps returning `.Waiting` and destroys the session once `request.closed`. A client's HTTP/2 session is stepped by the client's task, after its other `h2_` calls: `ws_session_step` ends with `h2_client_resume`. After `.Done`, destroy the session, then the exchange, and resume the client yourself.
- A server's HTTP/3 session is stepped by its listener, as on HTTP/2. A client's HTTP/3 session is stepped through its tunnel: return `ws_session_step` from every resume of the tunnel's task; `.Done` comes once the session ended and the tunnel closed and freed itself, then destroy the session. On `on_cancel`, `ws_session_cancel` resets the tunnel and returns `.Done`.
- An HTTP/3 session asks its tunnel to step it again right after it read input, and every millisecond while a write waits for room: the HTTP/3 tunnels do not yet step on regained room by themselves, and a message larger than their queues would otherwise stall.
- `on_close` is called once, when the session ended and its transport is finished or aborted; the step then returns `.Done`. Messages received after this side sent Close are dropped.
- Protocol violations close with 1002 (frames, sequence), 1007 (invalid UTF-8) or 1009 (frame, message or fragment limits, or an allocation the budget refused); the idle, frame and message timeouts close with 1001.
- `ws_message_send` copies the message; called outside a step on the session's own task it writes at once what the tunnel takes. A client masks every frame with a fresh key from `core:crypto`.
- No extension is negotiated: a `Sec-WebSocket-Extensions` answer fails a client's handshake, and a server ignores the offer.

### One server and one client (plan 027)

`shared:async` now has one HTTP server (`src/server.odin`) and one HTTP client (`src/client.odin`) on top of the per-protocol facades, and re-exports the HTTP vocabulary their callers need (`Http_Request`, `Http_Header`, `Http_Method`, `Http_URL`, `Http_Error`, `Http_Error_Kind`, `Http_Response_Head`, `http_url_parse`; `Exchange_Body` with `Exchange_State`, `Exchange_Config`, `Exchange_Error`, `Exchange_Error_Kind`, `Exchange_Submit_Result` and `exchange_init`, `respond`, `submit`, `finish`, `head`, `cancel`, `fail`, `destroy`). Nothing is removed: the per-protocol facades stay, and a consumer may keep using them. `tests/e2e/consumer/` is a program that imports `shared:async` and nothing else of the library; `task test` fails when it imports `shared:async/<package>`.

| Today | Facade |
| --- | --- |
| Saba `src/core/connection.odin` 462-500: the accept task, `listen`, `bound_endpoint` | `server_begin(s, task, Server_Config{endpoint, backlog, tls, protocols, ...}, handler, user)` on the accept task; `server_port` |
| Saba `accept_connections` (512-568) and `accept_error_action` (610-660) | `server_resume`: batches of 64 accepts (`SERVER_ACCEPT_BATCH`), the same policy (retry at once, pause 100 ms, or fatal for the listener), a task per connection |
| Saba 441-460: the HTTP/3 listener task beside the TCP one | `.H3` in `Server_Config.protocols`, `quic_port`, `http3` (an `H3_Listen_Config`); the listener runs on the accept task; `server_quic_port` |
| Saba 1003-1024: the ALPN branch after the TLS handshake | the server sets `Accept_TLS_Config.alpn` from `protocols` and serves `h2` with the HTTP/2 facade, anything else with HTTP/1.1; cleartext HTTP/2 only when `protocols` is exactly `{.H2}` |
| Saba's three request paths (`core/server.odin`, `core/http2.odin`, `core/http3.odin`) | one `Handler(request, response, user) -> Resume_Result`; `request_protocol`, `request_method`, `request_scheme`, `request_authority`, `request_path`, `request_upgrade`, `request_content_length`, `request_header`, `request_headers_next`, `request_trailers`, `request_body_read`, `request_allocator`, `request_closed`, `request_reset`, `request_defer`; `response_exchange_init`, `response_send`, `response_trailers` |
| Saba's drain on a signal | `server_shutdown(s, deadline)` from any thread; `server_cancel` from `on_cancel`, `server_destroy` from `on_done` |
| surf `src/http.odin` 257-302 and `src/http3.odin` 83-88: HTTP/3 first, half the remaining deadline, the fallback rule | `Client` with `.H3` in `Client_Config.protocols` and `h3_pool`: `client_request_begin` tries HTTP/3 with half the deadline and sends a GET or HEAD without a body or trailers once more over TCP when nothing reached the wire, it was not cancelled and its deadline has not passed |
| surf `src/http.odin` 380-392 and `src/http2.odin` 534-545: the ALPN branch after the dial | `Client` dials with ALPN from `protocols`; `h2` makes the connection HTTP/2, anything else HTTP/1.1 (idle HTTP/1.1 connections are reused, at most `max_connections`) |
| surf's per-request exchange calls on each protocol | `Client_Exchange`: `client_request_write/finish`, `client_response_head -> (Client_Response{protocol, status, headers, content_length, coding}, Error)`, `client_response_read`, `client_response_trailers`, `client_exchange_cancel/destroy/protocol/sent/failure` |

| Saba `websocket/websocket.odin` `prepare_upgrade`/`upgrade` (944-1082) and its HTTP/1, HTTP/2 and HTTP/3 upgrade adapters (`core/response.odin` 693-768, `core/http2.odin` 856-1234, `core/http3.odin` 755-918) | `server_websocket_accept(request, response, WS_Accept_Policy, ^WS_Session, WS_Config)` from the one handler, over any protocol; `Server_Config.websocket` advertises extended CONNECT on HTTP/2 and HTTP/3. Over HTTP/1.1 the connection hands the Stream (and the bytes read past the request) to the session after the 101 and steps it on its task |
| surf's websocket dials (`websocket.odin`, `websocket_async.odin`, `http2_websocket.odin`, `http3.odin` 821-1119) | plan 024's `ws_dial_begin/finish/wait/end` (HTTP/1.1), `ws_connect_h2` on an `H2_Client`, `ws_connect_h3` on an `H3_Pool`; the `Client` does not open websockets itself |

surf's blocking buffered path (`src/buffered.odin` 407-410), its cross-origin pool, redirects, retries and cookies stay surf's.

#### Migration order

Saba:

1. Move to the plan 019 imports and the plan 025 re-exports (budget, owned, signal, offload through `async.`).
2. Replace the accept task, the HTTP/3 listener task and the ALPN dispatch with one `Server` on the accept task. Keep Saba's router: its handler reads the request through the `request_` procedures and answers with an `Exchange_Body` through `response_send`, for all three protocols at once. Saba's admission, observability and content coding stay in that handler.
3. Move the websocket upgrade to `server_websocket_accept` in the same handler, then drop the `connection`, `tls`, `http/v1`, `http/v2`, `http/v3` and `quic` imports.

surf:

1. Move to the plan 019 imports and the plan 025 re-exports.
2. Give each origin of the asynchronous client a `Client` (surf keeps the map from origin to `Client`); requests go through `client_request_begin` and the `client_` calls, and the HTTP/3 attempt and fallback come with it.
3. Keep the blocking buffered path as it is; move the websocket dial to `ws_dial_*`, `ws_connect_h2` and `ws_connect_h3`.

Behaviour to check before switching:

- The server's handler runs on the task that owns the request: the connection's task for HTTP/1.1 and HTTP/2, the accept task for HTTP/3. It returns `.Done` only once `request_closed` (also on HTTP/1.1, where the server reports the end of the response itself); an earlier `.Done` abandons the request.
- The exchange given to `response_send` stays the handler's: destroy it once `request_closed`, before `.Done`. `response_exchange_init` allocates it from `request_storage_allocator` (`request_allocator` before plan 148, stage 2).
- Each TCP connection is a task allocated from `Server_Config.allocator`: the runtime's task capacity bounds `max_connections` (zero takes all of it).
- `server_begin` and `client_begin` run on their task (`.Wrong_Task` otherwise), so the first resume begins them.
- A websocket handler calls `server_websocket_accept`, keeps returning `.Waiting`, and once `request_closed` calls `ws_session_destroy` and returns `.Done`. A refused request (`.Unsupported`) was answered by the server (400, 403 or 426). Over HTTP/2 a session that closed cleanly may still see `request_reset` when the client drops its exchange right away; `ws_session_closed` tells how the session ended. A shutdown does not close open sessions: they end at its deadline (a zero deadline waits for them).
- `client_request_begin`'s default `content_length` is -1. HTTP/1.1 has no chunked uploads yet: a GET or HEAD sends no body, any other method with -1 is `.Unsupported` there.
- Every `client_` call before the request has a connection is `.Pending`; the client yields once it has one.

#### What Saba and surf import today

Every `shared:async/...` import in Saba's and surf's `src/` (scanned at plan 027), the names each file uses from it, and the name that replaces them in `shared:async`. "Replaced" names are the machinery of a driver the facade replaces as a whole; "missing" names have no replacement yet.

| Import (files) | Names used | In `shared:async` |
| --- | --- | --- |
| `shared:async` (Saba core, upstream, websocket, development; surf async, websocket_async) | `Deadline`, `Error`, `Resume_Result`, `Runtime`, `Socket`, `Task`, `Connecting_Socket`, `DNS_Family`, `DNS_Status`, `DNS_Error`, `DNS_Config`, `DNS_Workspace`, `DNS_Query`, `DNS_Name`, `DNS_Connect`, `accept`, `adopt`, `begin_connect`, `begin_dns`, `begin_dns_connect`, `bound_endpoint`, `cancelled`, `close`, `close_dns`, `close_dns_connect`, `deadline_after`, `destroy`, `dns_results`, `finish_connect`, `finish_dns`, `finish_dns_connect`, `init`, `is_current_task`, `listen`, `pin_current_task`, `prepare_dns_ids`, `read`, `register`, `register_group`, `reserve`, `retire_group_unstarted`, `run`, `shutdown`, `sleep_until`, `sleep_until_earlier`, `spawn`, `unregister`, `wait_stream`, `wake`, `worker_thread_active`, `write` | already the root |
| `shared:async/budget` (surf async/client, coordinator, pool, redirect, session, stream/stream, buffered, http) | `Allocator_Error`, `Binding`, `Cost`, `Error`, `Lease`, `Scope`, `Snapshot`, `allocate`, `allocation_info`, `allocator`, `allocator_scope`, `binding_release`, `cost_of`, `covers`, `create`, `is_managed_allocator`, `phase_of`, `release`, `release_scope`, `reserve`, `retain_allocator`, `retain_scope`, `same_root`, `scope_of`, `snapshot` | `Budget_<Type>`, `budget_<name>`; `create` is `budget_binding_create` |
| `shared:async/sync/budget`, pre-019 path (Saba assets, core, upstream, websocket) | `Error`, `Lease`, `Limits`, `MAX_DEPTH`, `Scope`, `Snapshot`, `close`, `covers`, `create_child`, `create_root`, `managed`, `release`, `release_scope`, `reserve`, `retain_scope`, `same_scope`, `snapshot` | `Budget_<Type>`, `BUDGET_MAX_DEPTH`, `budget_<name>` |
| `shared:async/mem/budget`, pre-019 path (Saba assets, core/server, http2, http3, websocket) | `Binding`, `allocator`, `allocator_scope`, `create`, `is_managed_allocator`, `release`, `stats` | `Budget_Binding`, `budget_allocator`, `budget_allocator_scope`, `budget_binding_create`, `budget_is_managed_allocator`, `budget_binding_release`, `budget_stats` |
| `shared:async/owned` (surf), `shared:async/mem/owned`, pre-019 path (Saba) | `Chunk`, `Error`, `allocate`, `copy_bounded`, `destroy`, `move`, `take_dynamic`, `valid` | `Owned_Chunk`, `Owned_Error`, `owned_<name>` |
| `shared:async/signal` (Saba core/server, offload, upstream; surf async) | `Signal`, `create`, `detach`, `release`, `retain`, `wake` | `Signal`, `signal_<name>` |
| `shared:async/offload` (Saba application, modules/development, offload) | `Error`, `Handle`, `Notification`, `Pool`, `Work`, `Work_Context`, `cancel`, `cancelled`, `destroy`, `init`, `join`, `poll`, `release`, `shutdown`, `submit_scoped` | `Offload_<Type>`, `offload_<name>`; `offload_submit_deferred` for the notification |
| `shared:async/quic` (Saba core/http3) | `Reset_Secrets`, `Retry_Tokens` | `QUIC_Reset_Secrets`, `QUIC_Retry_Tokens` |
| `shared:async/connection` (Saba core/connection; surf async/pool, session, stream, websocket_async) | `Executor`, `Transport`, `abort`, `budget_error`, `drive`, `executor`, `fault`, `init_executor`, `init_transport`, `quiescent`, `set_request_budget`, `stream`, `wall_budget` | replaced by `Stream` (`accept_tcp`, `accept_tls_begin`, `dial_begin`, `stream_drive`, `stream_abort`, `stream_quiescent`, `stream_connection`) |
| | `probe_stream` (surf session) | `probe_stream` (the runtime's, on the Stream's socket) |
| `shared:async/tls` (Saba core/connection, http3, saba.odin) | `Server_Async_Config`, `Server_Async_Conn`, `Server_Async_Handshake_Operation`, `SERVER_ASYNC_MAX_OWNED_BYTES`, `server_async_server`, `server_async_handshake`, `server_async_cancel_handshake`, `server_async_connection`, `server_async_connection_state`, `server_async_failure`, `server_async_abandon` | replaced by `Accept_TLS_Config`, `accept_tls_begin/finish`, `Stream.protocol`, `stream_peer`, `stream_tls_error`, `stream_abort`; and by `Server` |
| | `Client_Auth_Config`, `Server_Ticket_Config`, `Peer_Identity`, `Error` | `Client_Auth_Config`, `Server_Ticket_Config`, `Peer_Identity`, `TLS_Error` |
| | `Server_Async_Stats`, `server_async_stats` | **missing**: no TLS statistics for a Stream |
| | `client_auth_config_valid`, `server_ticket_config_valid` | **missing**: checked only by `accept_tls_begin` (`.Invalid_Config`), not at startup |
| `shared:async/tls` (surf async/client, pool, session, stream, websocket_async) | `Async_Conn`, `Async_Handshake_Operation`, `async_client`, `async_handshake`, `async_handshake_error`, `async_cancel_handshake`, `async_connection`, `async_connection_state`, `async_failure` | replaced by `dial_begin/finish` with `Dial_TLS`, `Stream.protocol`, `stream_tls_error`; and by `Client` |
| | `MAX_ALPN_PROTOCOLS` | not needed: `Dial_TLS.alpn` is a slice |
| | `async_idle_state` | `stream_idle(s) -> bool` (plan 032), for TCP and TLS Streams alike |
| | `General_Error`, `Error` | `TLS_General_Error` (plan 032), `TLS_Error` |
| `shared:async/tls` (surf buffered, http, http2, websocket: the blocking path) | `Config`, `Conn`, `client`, `dial`, `handshake_until`, `read`, `write`, `abort`, `conn_close`, `connection_state`, `config_validate`, `set_deadline`, `set_read_deadline`, `set_write_deadline`, `alpn_transport_offers`, `Protocol_Error`, `quic_roots_identity` | removed by surf's `execute` migration (below): the blocking path goes, and `execute` runs on the async client |
| | `Root_Pool`, `root_pool_destroy`, `root_pool_load_file` | `Root_Pool`, `root_pool_destroy`, `root_pool_load_file` |
| `shared:async/tls/credentials/store`, now part of `shared:async/tls` (Saba core/connection, http3; surf http2, http3) | `Store`, `Error` | `Credential_Store`, `Credential_Error` |
| | `stats` (Saba) | **missing** |
| | `Lease`, `acquire`, `lease_generation`, `release`, `retain` (surf's client certificate lease) | removed by surf's `execute` migration (below): the blocking path held the lease itself; `Dial_TLS.client_credentials` takes the store and leases inside |
| `shared:async/http` (Saba assets, core, upstream; surf async, buffered, http, http2, http3, upload) | `Request`, `Header`, `Method`, `URL`, `Error`, `Error_Kind`, `Response_Head`, `url_parse` | `Http_Request`, `Http_Header`, `Http_Method`, `Http_URL`, `Http_Error`, `Http_Error_Kind`, `Http_Response_Head`, `http_url_parse` |
| | `response_body_allowed` (Saba core/http2, http3, response; surf http2) | replaced: the facades apply it |
| | `DEFAULT_MAX_BODY_SIZE`, `MAX_BODY_SIZE`, `MAX_HEADERS`, `MAX_HEADER_SIZE`, `MAX_REDIRECTS`, `HTTP_Status`, `status_text`, `method_text`, `header_name_valid`, `header_value_valid`, `request_body_allowed` | `HTTP_DEFAULT_MAX_BODY_SIZE`, `HTTP_MAX_BODY_SIZE`, `HTTP_MAX_HEADERS`, `HTTP_MAX_HEADER_SIZE`, `HTTP_MAX_REDIRECTS`, `Http_Status`, `http_status_text`, `http_method_text`, `http_header_name_valid`, `http_header_value_valid`, `http_request_body_allowed` (plan 032) |
| | `Byte_Range`, `byte_range`, `if_none_match` (Saba assets) | **missing** |
| `shared:async/http/exchange` (Saba core/content_coding, http2, http3, response) | `Exchange`, `Submit_Result`, `init`, `respond`, `finish`, `head`, `destroy` | `Exchange_Body`, `Exchange_Submit_Result`, `exchange_<name>` |
| | `body`, `release_body`, `complete` | replaced: `response_send` hands the exchange to the facade, which drains and completes it |
| | `Backing`, `submit_backing` | **missing**: `exchange_submit` takes no backing |
| `shared:async/http/v1` (Saba core/request, server, response) | `CRLF`, `Chunk_Decoder`, `HTTP_HEADERS_END`, `HTTP_VERSION`, `HTTP_VERSION_1_0`, `RESPONSE_CONTINUE`, `Response_Profile`, `chunk_decoder_feed`, `chunk_decoder_init`, `request_head_decode_framed`, `request_head_length`, `response_fields_fault`, `response_head_encode_profile`, `response_stream_head_encode` | replaced by `Server` (the HTTP/1.1 facade behind it) |
| `shared:async/http/v1` (surf async/exchange, coordinator, redirect, session) | `Chunk_Decoder`, `Request_Accept_Encoding`, `Response_Head`, `chunk_decoder_feed`, `chunk_decoder_init`, `request_encode_content`, `response_apply_method`, `response_header_decode`, `response_reuse_allowed` | replaced by `Client` (the HTTP/1.1 facade behind it) |
| `shared:async/http/v1` (surf http, http2, upload: the blocking path) | `chunk_size_decode`, `forbidden_trailer`, `header_line_decode`, `request_encode`, `reserved_header`, `Response_Head`, `response_header_decode` | removed by surf's `execute` migration (below): the async client's HTTP/1.1 facade replaces the blocking codec |
| `shared:async/http/v2`, `shared:async/http/hpack`, `shared:async/http/v2/hpack` (Saba core/http2; surf http2) | the engine (`Connection`, `connection_*`, the event types, `Limits`, `DEFAULT_LIMITS`, `Engine_Options`, `Stream_Handle`, `Data_Token`, `Incoming_Data`, `incoming_data_*`, `limits_validate`, `Error`, `Error_Kind`, `Header_Summary`), `hpack.Field` | replaced by `Server` and `Client` (the HTTP/2 facades behind them); `H2_Limits` for the limits |
| `shared:async/http/v2` (surf http2_websocket) | `connection_connect_protocol`, `connection_open`, `headers_validate` and the tunnel's event handling | replaced by `h2_tunnel_open`, and for websockets by `ws_connect_h2` |
| `shared:async/http/v3` (Saba core/http3) | `Listener`, `listener_close`, `listener_drain`, `listener_listen`, `listener_pending`, `listener_step`, `Server_Request`, `Server_Response`, `Response_Status`, `Stream_Status`, `Field` | replaced by `Server` (the HTTP/3 listener behind it) |
| | `Idle_Config`, `Qpack_Config`, `Request_Phase_Policy`, `Early_Request_Policy` | `H3_Idle_Config`, `H3_Qpack_Config`, `H3_Request_Phases`, `H3_Early_Policy` |
| | `Connect_Stream`, `Connect_IO_Status`, `Duplex_Status`, `connect_read`, `connect_write` | `H3_Server_Tunnel` (`h3_tunnel_accept`); for websockets `server_websocket_accept` |
| | `LISTENER_CONNECTIONS`, `MAX_LISTENER_CONNECTIONS`, `MAX_REQUEST_FIELDS`, `MAX_REQUEST_FIELD_BYTES`, `REQUEST_FIELD_BYTES` | **missing**: zero `H3_Listen_Config` fields take the defaults, but the bounds are not exported |
| `shared:async/http/v3` (surf http, http3) | `Pool`, `Client_Request`, `Client_Result`, `Upload_Source`, `Body_Sink`, `Body_Status`, `pool_pick`, `pool_exchange_request`, `client_exchange_request`, `client_result_header`, `client_result_trailer`, `trailers_check`, `Field` | replaced by `H3_Pool` and the `Client` (or `H3_Exchange`) |
| | `Client_Connect`, `client_connect_abort`, `client_connect_detach`, `client_connect_finish`, `client_connect_step`, `pool_connect_open`, `connect_read`, `connect_write` | `H3_Client_Tunnel` (`h3_tunnel_open`); for websockets `ws_connect_h3` |
| | `Qpack_Config` | `H3_Qpack_Config` |
| | `qpack_config_valid` | **missing**: checked by `h3_pool_init` only |
| `shared:async/compress/brotli`, `shared:async/compress/step`, now `shared:async/compress` (Saba core/content_coding) | `Stream_Encoder`, `stream_write`, `stream_pull`, `stream_finish`, `stream_reset`, `compress`, `Deflate_Encoder`, `deflate_encoder_*` | `Body_Encoder`, `body_encoder_*`; `coding_encode_smaller` for one-shot bodies |
| | `brotli.Level` (Saba's levels 4 and 11) | one-shot: `coding_encode_smaller(..., best)` (4 or 11); streaming: **missing** (one brotli level) |
| `shared:async/compress/step`, now `shared:async/compress` (surf async/exchange, http) | `Gzip_Decoder`, `inflate_gzip_decoder_init`, `inflate_gzip_decoder_step`, `Decode_Error` | `Body_Decoder`, `body_decoder_init/step`, `Coding_Decode_Error` |

### surf: `execute` over the async client (plan 032)

surf carries two HTTP clients: the asynchronous one (`src/async`) and a blocking one behind `execute` and `execute_with_upload` (`src/http.odin`, `http2.odin`, `buffered.odin`, `upload.odin`, `websocket.odin`) with its own blocking TLS, HTTP/1.1 codec and HTTP/2 driver. Everything the blocking path needs from `shared:async` and the async client does not already use is now exported (the names are in "What Saba and surf import today": the HTTP vocabulary as `HTTP_*`, `Http_Status` and `http_*`, `TLS_General_Error`, and `stream_idle` in place of `tls.async_idle_state`). The blocking path can go: `execute` becomes a wrapper that submits to the async client and waits. Callers of `execute` (`auth`, `google`) need no change, because the signatures and `Response` stay.

Steps for surf's owner:

1. Start one process-wide async client on one runtime thread, on the first call to `execute`: a lazily created, `sync.once`-guarded holder of the `Runtime`, its thread and the `Client` (`client_init`). It lives until the process ends, or until an explicit shutdown that cancels the requests in flight, joins the thread and destroys the client.
2. `execute` calls `client_submit(c, request, deadline)` with the deadline derived from `Config.timeout`, then waits on a semaphore that the client's completion posts (the completion callback runs on the runtime thread, so it only records the result and posts). On wake it calls `client_take(c, handle, &response)` and returns that `Response` and the mapped `HTTP_Error` unchanged. A caller that is cancelled or times out calls `client_cancel` and still takes the result, so the handle is always released with `client_release`.
3. `execute_with_upload` reads the caller's `io.Stream` on the caller's thread, not on the runtime thread (a blocking source callback must not hold a worker): it copies each chunk into an `owned.Chunk` and pushes it with `client_upload_submit`, waiting on the semaphore while the client reports `.Pending`, and ends with `client_upload_finish(c, handle, source_error)`. `Upload_Source.content_length` becomes the request's content length; -1 is not allowed for HTTP/1.1 (no chunked uploads yet, see plan 027).
4. The blocking websocket API (`websocket_client`, `websocket_read_message`, `websocket_close`) runs a `WS_Session` on the runtime thread (`ws_dial_begin`/`ws_dial_finish`, or `ws_connect_h2`/`ws_connect_h3`) and hands messages across with a queue and a semaphore: the session's `WS_Events.on_message` pushes into a bounded queue and posts; a blocking read waits on it; `ws_message_send` and `ws_close` are called from the caller's thread (they copy) or through the session's task. `on_close` posts the final result, so a blocked reader wakes when the session ends.
5. Delete what the blocking path alone used: the networking in `http.odin` (`execute_tls`, `execute_tcp`, `execute_redirect`, the blocking connect and pool), `http2.odin`, `buffered.odin`, the blocking parts of `websocket.odin` and `upload.odin`, and `http2_websocket.odin`'s blocking client. Keep the pieces both paths share: `Config`, `Response`, `HTTP_Error` and its classification, `Upload_Source`, the address policy and `response_destroy`. After the deletion `surf` no longer imports `shared:async/tls` for `Conn`, `dial`, `handshake_until` or `Config`, `shared:async/http/v1` for the blocking codec, or the credential store `Lease` (`Dial_TLS.client_credentials` leases inside).

Behaviour to confirm exists in the async path before the switch, because `execute` documents each of them:

- Redirects: `Config.max_redirects` (zero disables them, at most 5, a POST follows only 307 and 308), each hop checked against `allow_http` and the address policy, an IP-literal hop refused before it is followed. The limit is `HTTP_MAX_REDIRECTS`.
- `allow_http`: a plain `http` URL is refused unless set, on the first request and on every redirect.
- Body limits: `max_body_size` zero selects `HTTP_DEFAULT_MAX_BODY_SIZE` (8 MiB), at most `HTTP_MAX_BODY_SIZE`, and it bounds redirect bodies as well.
- `setup_timeout` and `timeout`: DNS, connect and TLS together are bounded by `setup_timeout` for each new connection, always capped by the total `timeout` (the request's `deadline`).
- Address policy: `address_policy` is called with the host and the endpoints about to be dialed, before any socket opens, for every hop; a pooled connection that is reused is not checked again. In the facade this is `Dial_Config.address_policy`; a refusal is `Error{kind = .Invalid_Config}`.
- One request per connection: `execute` documents a fresh connection per redirect hop and ties `server_name` to the URL host. A shared async client pools and reuses connections, so confirm that reuse, the pool's `max_connections` and the TLS session cache are acceptable for callers that relied on this (a per-call `Config.tls` with a different root pool must not share a pooled connection with another).
- Error classification: `HTTP_Error.phase`, `write_effect` and `status` (the last status seen), which `execute_with_upload` fills after the call, come from `client_exchange_sent` and `client_exchange_failure`.

### Budgets, owned and hpack (plan 019)

Resource scopes and the allocator that charges them are now one package, and two packages left the directories they had no tie to. Behaviour is unchanged.

#### Imports

| Old import | New import |
| --- | --- |
| `shared:async/sync/budget` (usually aliased `budget`, `scopes` or `resources`) | `import "shared:async/budget"` |
| `shared:async/mem/budget` (usually aliased `charged`) | `import "shared:async/budget"` |
| `shared:async/mem/owned` | `import "shared:async/owned"` |
| `shared:async/http/v2/hpack` | `import "shared:async/http/hpack"` |

A file that imported both budget packages keeps one import. Drop the aliases: calls become `budget.X`.

#### Renamed names

Only the allocator side (the former `mem/budget`) changes names, where the two packages declared the same one. Every other name keeps its name.

| Old (`mem/budget`) | New (`budget`) |
| --- | --- |
| `Error` | `Allocator_Error` |
| `Error_Kind` | `Allocator_Error_Kind` |
| `release` (releases a `Binding`) | `binding_release` |

The scope side's `budget.Error` and `budget.release` (which releases a `Lease`) are unchanged.

#### Mechanical rewrite

Apply these replacements in this order; the order matters, because the later, shorter patterns would otherwise catch the renamed names first:

1. `charged.Error_Kind` → `budget.Allocator_Error_Kind`
2. `charged.Error` → `budget.Allocator_Error`
3. `charged.release(` → `budget.binding_release(`
4. `charged.` → `budget.`
5. `scopes.` → `budget.` and `resources.` → `budget.` for calls into the scope package

For example, with BSD or macOS `sed` (use `sed -i` on GNU):

```sh
sed -i '' -E \
  -e 's/(^|[^.[:alnum:]_])charged\.Error_Kind/\1budget.Allocator_Error_Kind/g' \
  -e 's/(^|[^.[:alnum:]_])charged\.Error([^[:alnum:]_]|$)/\1budget.Allocator_Error\2/g' \
  -e 's/(^|[^.[:alnum:]_])charged\.release\(/\1budget.binding_release(/g' \
  -e 's/(^|[^.[:alnum:]_])charged\.([[:alpha:]_])/\1budget.\2/g' \
  -e 's/(^|[^.[:alnum:]_])scopes\.([[:alpha:]_])/\1budget.\2/g' \
  FILES
```

Rewrite the import lines by hand. Beware:

- `resources.` also matches struct fields and variables named `resources` (`pool.resources`, `resources._scope`); replace it only where `resources` is the import alias.
- A parameter or local named `charged` or `scopes` matches too; check each hit that is not a package call.
- A local named `budget` now shadows the package: a function that declares one cannot call `budget.X` after it. Rename the local.
- `charged.release` used as a procedure value, without the `(`, needs the rename as well.

#### Private fields

Fields that start with `_` are private and may change without notice. A consumer that reads one, such as the `_node` of a `Scope` or `Lease` (found as `charged._node` in the usage survey for this change) or the `_state` of a `Binding`, must stop. To ask whether a scope refers to a scope node, use `budget.managed(scope)`.

## v0.3.1 and earlier

This guide starts after `v0.3.1`: moving between earlier releases has no steps recorded here.
