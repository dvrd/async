# Facade config rules

The rules every config of the root package follows. [migration.md](migration.md) lists what each release changed.

The root package (`shared:async`, `src/*.odin`) has nineteen config structs, all public:

| Struct | File | Begin call |
| --- | --- | --- |
| `Stream_Config` | src/transport.odin:45 | every Stream begin (`accept_tcp`, `accept_tls_begin`, `dial_begin`) |
| `Dial_Config` | src/dial.odin:44 | `dial_begin` |
| `Accept_TLS_Config` | src/accept.odin:17 | `accept_tls_begin` |
| `Body_Encoder_Config` | src/coding.odin:173 | `body_encoder_init` |
| `Body_Decoder_Config` | src/coding.odin:470 | `body_decoder_init` |
| `Exchange_Config` | src/exchange.odin:37 | `exchange_init`, `response_exchange_init` |
| `Offload_Config` | src/offload.odin:22 | `offload_init` |
| `H1_Exchange_Config` | src/http1_client.odin:34 | `h1_exchange_begin` |
| `H1_Server_Config` | src/http1_server.odin:67 | `h1_server_begin` |
| `H2_Client_Config` | src/http2_client.odin:75 | `h2_client_begin` |
| `H2_Server_Config` | src/http2_server.odin:96 | `h2_server_begin` |
| `H2_Driver_Config` | src/http2_server.odin:1377 | `h2_driver_init`; the HTTP/2 client and server fill it from the two above. Public, but not a facade's own input: these rules do not apply to it |
| `H3_Server_Config` | src/http3.odin:92 | `h3_server_begin` |
| `H3_Pool_Config` | src/http3_client.odin:43 | `h3_pool_init` |
| `WS_Session_Config` | src/websocket.odin:153 | `ws_session_init` |
| `WS_Dial_Config` | src/websocket.odin:2617 | `ws_dial_begin` |
| `Server_Config` | src/server.odin:62 | `server_begin` |
| `Client_Config` | src/client.odin:90 | `client_begin` |
| `Client_Exchange_Config` | src/client.odin:694 | `client_exchange_begin` |

Capsule config types reached through these (`H2_Limits` = `http2_api.Limits`,
`Budget_Limits`, `H3_Idle_Config`, `H3_Qpack_Config`, `H3_Request_Phases`,
`Client_Auth_Config`, `Server_Ticket_Config`) are out of scope and do not
change.

## 1. Rules

**R1. The zero value of every field is a documented, safe default.** A
zeroed config (`{}`) plus the fields a facade marks *Required* is always a
valid, bounded configuration. A size or count limit never means "no limit"
at zero. Where "no limit" or "off" is a real choice, it is a named constant
(R6), never zero and never an undocumented negative. One exception:
`Body_Encoder_Config.max_output` zero is unlimited, because the encoder's
output is bounded by input the caller itself supplies.

**R2. One name and one type per concept.**

| Concept | Name | Type | Zero is | Bound |
| --- | --- | --- | --- | --- |
| Request body a server accepts | `max_request_body_bytes` | `i64` | `HTTP_DEFAULT_MAX_BODY_SIZE` (8 MiB) | at most `HTTP_MAX_BODY_SIZE` (64 MiB), negative refused |
| Response body a client accepts, as received (encoded), or an `Exchange_Body` produces | `max_response_body_bytes` | `i64` | `HTTP_DEFAULT_MAX_BODY_SIZE` | at most `HTTP_MAX_BODY_SIZE`, negative refused |
| Response body once decoded | `max_decoded_bytes` | `i64` | the config's `max_response_body_bytes` | at most `HTTP_MAX_BODY_SIZE`, negative refused |
| A head (H1) | `max_head_bytes` | `int` | as today | unchanged |
| A response head and its trailers (H3 client, `H3_Pool_Config`) | `max_head_bytes` | `int` | `H3_MAX_RESPONSE_HEAD_BYTES` (64 KiB), advertised in SETTINGS_MAX_FIELD_SECTION_SIZE | at most `H3_MAX_RESPONSE_HEAD_BYTES`, negative refused |
| Allocator | `allocator` | `mem.Allocator` | R4 | - |
| Budget | `scope` + `*_limits` | `Budget_Scope`, `Budget_Limits` | R5 | - |
| A relative bound in time | `<phase>_timeout` | `time.Duration` | a named default (R6) | negative refused; at most the facade's `*_MAX_TIMEOUT` where it has one |
| An absolute bound in time | `deadline` | `Deadline` | none (the runtime-wide `Deadline` convention; unchanged) | - |

`Stream_Config.lifetime` keeps its name (owner decision, 2026-12-06):
`Dial_Config` embeds a `Stream_Config` beside its own `deadline`, and
`dial.stream.deadline` would name a bound on the Stream's whole life like the
dial's own bound.

`i64` because a body length is `i64` everywhere else in the root
(`content_length` of every request and response struct). `Body_Decoder_Config`
follows (`max_encoded_bytes`, `max_decoded_bytes` become `i64`), so the H1, H2
and H3 clients pass their limits to it without a conversion. Other byte sizes
(`max_head_bytes`, `ingress_bytes`, `staging_bytes`, websocket sizes) stay `int`:
they size buffers, not wire lengths.

`max_decoded_bytes` (and `Body_Decoder_Config.max_decoded_bytes` for a host
that decodes bodies itself, such as a server decoding request bodies) is the
guard against a decompression bomb. Decoding stops with `.Decoded_Limit` as
soon as the output crosses it, so it bounds the memory and the work of one
body exactly; a limit on the compression ratio would not, and none is applied
(Go has none either; Cowboy and Envoy offer one). A body under the limit is
decoded however far it inflates, so set the limit to the most one body may
cost, not to the largest body expected on the wire. An opt-in ratio limit is
recorded, not built, in docs/roadmap.md.

**Request-head ceilings per protocol.** One `Server_Config{}` serves a
request head under three defaults of 16 KiB, each tuned by its own field,
with its own unit:

| Protocol | Default | Counts | Field |
| --- | --- | --- | --- |
| HTTP/1.1 | `H1_DEFAULT_HEAD_BYTES` (16 KiB), `http.MAX_HEADERS` (128) fields | the whole head: request line, names, values, separators | `http1.max_head_bytes`, `http1.max_headers` |
| HTTP/2 | `H2_SERVER_DEFAULT_LIMITS.header_list_bytes` (16 KiB), `header_fields` (128) | the decoded field list, 32 octets added per field (RFC 9113 section 6.5.2) | `http2.limits.header_list_bytes`, `http2.limits.header_fields` |
| HTTP/3 | `H3_DEFAULT_REQUEST_FIELD_BYTES` (16 KiB), `H3_DEFAULT_REQUEST_FIELDS` (128) | names and values only; SETTINGS_MAX_FIELD_SECTION_SIZE advertises bytes + 32 x fields | `http3.max_request_field_bytes`, `http3.max_request_fields` |

All three answer 431 past their ceiling, and to a request trailer section
past the same bounds (HTTP/2 and HTTP/3 reset the stream instead once the
response head left). The units still differ at the edge:
a head of 12 KiB (large cookies) is served on all three, while 15 KiB of
names and values in 128 fields is served over HTTP/3 and 431 over HTTP/2
(15 KiB + 4 KiB > 16 KiB). A host that wants one ceiling sets the three
fields; whether `Server_Config` should derive them from one value is open
(docs/roadmap.md). The clients'
response-head bounds differ in unit the same way and agree at 64 KiB
(`H1_Exchange_Config.max_head_bytes` of the raw head, the HTTP/2 client's
`header_list_bytes` with the 32-octet rule, `H3_Pool_Config.max_head_bytes` of
names and values). Interim (1xx) responses: each client skips at most
`max_informational` of them and fails the exchange with `.Capacity`
(`Too_Many_Informational`) on one more: `H1_Exchange_Config` and
`H2_Client_Config` default to 7 (`H1_DEFAULT_INFORMATIONAL`,
`H2_DEFAULT_INFORMATIONAL`), `H3_Pool_Config` to 16
(`H3_DEFAULT_INFORMATIONAL`, the capsule's `http3.MAX_INFORMATIONAL`).

**R3. Doc wording.** The code carries no comments (AGENTS.md), so each
field's default is stated in this document and in the README, ending with
"Zero is X." (not "Zero uses", "zero selects", "zero:" or an inline default
without the word zero). X is a named constant, another field ("Zero is
`head_timeout`."), or a fixed phrase for allocators (R4). A struct's comment
does not list the defaults again; the field comments are the reference.
Required fields say "Required." and the begin returns `.Invalid_Config`
without them. A field a parent fills (section 4) says which parent and what.

**R4. `allocator: mem.Allocator` on every config whose facade allocates**,
documented "Zero is context.allocator at `<begin>`." A facade must not take
its allocator as a separate parameter. Exception: the coding
configs, whose zero is the process heap, because an encoder or decoder may be
created on one task and stepped from an offload worker.

**R5. Optional values.**

- `Maybe(T)` only where T's zero value is itself a meaningful choice
  (`Dial_Config.family`: `DNS_Family`'s zero is `.A_Only`) or where absence
  switches the mode (`Server_Config.tls`, `Dial_Config.tls`: cleartext;
  `WS_Dial_Config.dial`: the Stream is already open).
- A borrowed pointer for an object the caller owns, may share and must keep
  alive (`^H3_Pool`, `^Client_Auth_Config`,
  `^Server_Ticket_Config`, `^QUIC_Reset_Secrets`, `^QUIC_Retry_Tokens`,
  `^Cert_Pool`, `^Session`, `^Session_Cache`, `^Coding_Limit`). Nil is "not used", except where
  the field says *Required*. The certificates are a borrowed slice,
  `certificates: []^Certificate`, as Go's `Config.Certificates`, with the
  callback `get_certificate` (server) or `get_client_certificate` (client)
  and its `*_user`: keep the slice alive as long as the configuration is in
  use, as `next_protos`; a server needs the list or the callback.
- A plain value otherwise. `H2_*.limits` becomes plain: `H2_Limits{}` is not a
  usable limit set (every bound zero), so `{}` can mean the defaults, and a
  non-zero value is taken whole as today (per-field defaults are not used
  because some zeros are meaningful choices, such as `hpack_table_bytes = 0`).

**R6. Named defaults.** Every default a field doc names is a public constant
`<PREFIX>_DEFAULT_<WHAT>` (as `H1_DEFAULT_TIMEOUT`, `CLIENT_DEFAULT_DIAL_TIMEOUT`
already are), so a caller can compute with it. Literal defaults in resolve
procs (`5 * time.Second` in `h2_server_config_resolve`, `60 * time.Second` in
`ws_session_config_resolve`, ...) move to constants. A sentinel that turns a bound off
is a named constant of the field's type (`WS_PING_OFF :: time.Duration(-1)`);
any other negative value is `.Invalid_Config`.

**R7. Rejection.** A begin refuses a config the facade cannot honour with
`.Invalid_Config` (docs/errors.md row 1) and changes nothing: out of range,
negative where not a named sentinel, over the facade's maximum, and a nested
field set that a parent owns (section 4).

**R8. One `scope` meaning** (section 2).

**R9. Nested configs.** A parent config that embeds a child config
(`Server_Config.http1/http2/http3/tls`, `Client_Config.dial/http1/http2`,
`WS_Dial_Config.dial/exchange/session`) either passes each child field
through unchanged, or owns it. A field the parent owns must be left zero by
the caller; a non-zero value is `.Invalid_Config` from the parent's begin
(never silently overwritten). A child field whose zero the parent fills
(`allocator`, nil `http3.certificates` and `http3.get_certificate`,
`http3.client_auth` or `http3.tickets`) is a *derived default*: zero takes the
parent's value, non-zero is used as given. Section 4 assigns each field.

## 2. Budget scopes

Today three meanings exist:

| Config | `scope` today | Child opened by the facade |
| --- | --- | --- |
| `H1_Server_Config` | the server's scope (parent) | connection child with `connection_limits`; per request an operation child with `request_limits` (src/http1_server.odin:286, 795) |
| `H2_Server_Config` | the connection's scope, created by the caller (src/server.odin:1400 creates it for the unified server) | per request a child with `stream_limits` when present, else requests share it (src/http2_server.odin:2234-2251) |
| `H2_Client_Config` | the connection's scope, charged directly | none |
| `H1_Exchange_Config`, `WS_Session_Config` | charged directly through a binding (src/http1_client.odin:212, src/websocket.odin:357) | none |
| `H3_Server_Config` | none | the capsule has no budget hook |

**Found at b20905e:** a zero `Budget_Limits` is a child that admits nothing:
`admit` compares every charge with `limits.bytes - used` (src/budget/scope.odin:370),
so `create_child(parent, {})` refuses the first byte. An `H1_Server_Config`
(or `Server_Config`) with a managed `scope` and zero `connection_limits`
therefore fails every connection at begin (its head buffers are charged to
that child, src/http1_server.odin:291-306), and zero `request_limits` answers
every request 503. That breaks R1.

**Rule.** `scope` is always the **parent** the caller owns. Each `*_limits`
field next to it names a child the facade opens under it, and **zero limits
means no child: the facade charges the parent directly** (retaining it, as
`budget.scope_tree_share_connection` already does). A facade opens only the
children its limits fields ask for.

| Config | After |
| --- | --- |
| `H1_Server_Config` | unchanged fields; zero `connection_limits` shares `scope`, zero `request_limits` shares the connection scope (**behaviour change**: today both refuse everything) |
| `H2_Server_Config` | `scope` becomes the parent; **new** `connection_limits: Budget_Limits` (zero shares `scope`, which is today's behaviour for a caller that passes the connection scope); `stream_limits: Maybe(Budget_Limits)` **renamed** `request_limits: Budget_Limits` (zero shares the connection scope, which is today's nil). The facade opens and releases the connection child; `server_connection_h2` stops creating it |
| `H2_Client_Config` | `scope` is the parent; **new** `connection_limits` (zero = charge `scope`, today's behaviour) |
| `H1_Exchange_Config`, `WS_Session_Config` | unchanged: `scope` is charged directly, no limits field (an exchange or session is the operation; a caller who wants a child creates it) |
| `H3_Server_Config` | no `scope`: the HTTP/3 capsule allocates through `allocator` only, and adding a budget needs a capsule change (out of scope). Its memory is bounded by `max_connections`, the request field limits and the receive credit (section 4): a request body stays in the blocks of its stream until the handler reads it. Documented on the struct and on `Server_Config.scope` |

## 3. Timeouts

The names stay per protocol where the phases differ; R1, R3 and R6 apply.
Zero meanings at b20905e, checked in code:

| Config | Field | Zero is (code) | Change |
| --- | --- | --- | --- |
| `Stream_Config` | `lifetime` (`Deadline`) | none (transport.odin:58) | none (R2 `Deadline` convention) |
| `Accept_TLS_Config` | `handshake_timeout`, `close_timeout` | handshake ten seconds (private `STREAM_DEFAULT_HANDSHAKE`, transport.odin:41); close documented as ten seconds but one second in the TLS server (src/tls/server_async.odin:174) | `ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT` (10 s), `ACCEPT_DEFAULT_CLOSE_TIMEOUT` (1 s), filled by the facade |
| `Dial_Config` | `deadline` | Required | none |
| `Dial_Config` | `dns_attempt_timeout` | `DIAL_DEFAULT_DNS_ATTEMPT_TIMEOUT` | wording only |
| `H1_Exchange_Config` | `deadline` | none | none |
| `Client_Exchange_Config` | `deadline` | none (head_timeout bounds the head) | new |
| `H1_Server_Config` | `head_timeout`, `body_timeout`, `write_timeout` | `H1_DEFAULT_TIMEOUT` (http1_server.odin:713-723) | `write_timeout` is `H1_DEFAULT_WRITE_TIMEOUT` (60 s) |
| `H1_Server_Config` | `idle_timeout` | `head_timeout` | none |
| `H1_Server_Config` | `min_transfer_rate` | `H1_DEFAULT_MIN_TRANSFER_RATE`, 500 octets a second once measured for the stall window; a negative rate is off (was: zero off, negative invalid) | a balance: the time the connection yielded to wait on the client, less what the octets moved cover at the rate, must stay within the stall window, with at most one stall window of credit; the I/O is tried before the bound is checked; a handler turns it off or sets its own rate with `request_body_min_rate`, `response_min_rate` (`h1_request_body_min_rate`, `h1_response_min_rate`) |
| `H1_Server_Config` | `body_timeout`, `write_timeout` | 5 s, 60 s | the stall windows: time waited on the client without an octet, for an answer without one that the client's machine confirmed; a handler that reads late or produces slowly does not run them down |
| `H2_Client_Config` | `settings_timeout` | literal 10 s (http2_client.odin:967) | `H2_DEFAULT_SETTINGS_TIMEOUT` |
| `H2_Server_Config` | `idle_timeout`, `settings_timeout`, `body_timeout`, `response_timeout` | literals 5, 10, 30, 5 s (http2_server.odin:1995-2005) | `H2_DEFAULT_IDLE_TIMEOUT`, `H2_DEFAULT_SETTINGS_TIMEOUT`, `H2_DEFAULT_BODY_TIMEOUT`, `H2_DEFAULT_RESPONSE_TIMEOUT` |
| `H2_Server_Config` | `write_timeout` | `H2_DEFAULT_WRITE_TIMEOUT` (60 s); a negative value is `.Invalid_Config` | **new**: how long a connection waits on a client whose machine confirms nothing of what was sent; it was `response_timeout` (5 s), which still bounds how long a connection takes to close |
| `H2_Server_Config` | `body_min_rate`, `body_rate_grace` | 500 octets a second after 20 s; a negative rate is off | `H2_DEFAULT_BODY_MIN_RATE`, `H2_DEFAULT_BODY_RATE_GRACE`: a request body must average the rate once measured for the grace, counting only time the client had room (a window of at least the smallest of a frame, the rate and a quarter of the window, on the stream and the connection); a handler turns it off or sets its own rate for a request with `request_body_min_rate` (`h2_request_body_min_rate`), as a streaming body needs |
| `H2_Server_Config` | `body_min_rate`, `body_rate_grace` | as above | counts only time the connection waited with room, as a balance with at most one grace of credit: a body that stops after a fast start is reset within two graces; a request with `expect: 100-continue` is not measured until the handler's first read sent the 100 |
| `H2_Server_Config` | `idle_timeout` | 5 s while no request is open | armed when the connection begins and when its last request closes; nothing the client sends without opening a request re-arms it (PING, WINDOW_UPDATE, SETTINGS, PRIORITY, unknown and partial frames), so a PING keepalive does not keep an idle connection, as with Go's server |
| `H2_Server_Config`, `H2_Client_Config` | `settings_timeout` | 10 s | also the frame-read bound: a frame other than a DATA payload, or a header block with its CONTINUATIONs, must all arrive within it from its first octet, or the connection fails with `.Timeout`, streams open or not |
| `H2_Server_Config` | `response_min_rate`, `response_rate_grace` | 500 octets a second after 60 s (`H2_DEFAULT_BODY_MIN_RATE`, `H2_DEFAULT_RESPONSE_RATE_GRACE`); a negative rate is off | the connection's output: the time the task waited while the Stream refused writes that include a frame of a request keeping the rule, less what the octets the client's machine confirmed cover, must stay within the grace (one grace of credit at most). Flow control's wait is measured per request, by the progress rule of `response_idle_timeout` in the next row, which resets the one request (was: not measured). `response_min_rate` (`h2_response_min_rate`) turns both off for a response with a negative rate and gives it its own rate for the progress rule with a positive one; an opted-out response sharing a connection with a slow normal one is closed with it by the connection's rule |
| `H2_Server_Config` | `response_timeout`, `response_idle_timeout` | `H2_DEFAULT_RESPONSE_TIMEOUT` (5 s), `H2_DEFAULT_RESPONSE_IDLE_TIMEOUT` (5 min); a negative value is `.Invalid_Config` | `response_timeout` bounds the wait for the response head alone, from the end of the request body (or the handler's answer while the body is open); once the head was sent, `response_idle_timeout` bounds the silence on the stream: each frame the response queues or the Stream takes, and each DATA received, restarts it (was: `response_timeout`, restarted only by a queued frame, so server-sent events pausing over 5 s were reset). **The progress rule** (as nghttpx's `--frontend-min-write-rate`, kept per request): a response that waited for flow-control credit restarts it only once enough DATA octets left to cover the wait at `response_min_rate`; until then the deadline it has stands, and when it passes the request is reset (CANCEL, `Deadline_Exceeded`) as a silent one is. Two waits count, measured from the first wait after the last restart: the time parked for the request's own window, which only the request's own octets cover, and all the time waited for either window (parked for the connection's, or with queued DATA the connection has not cut into frames), which the DATA octets of the whole connection cover, so a request is not reset for the credit a sibling took. Time the handler produced nothing is not counted, and a request that has sent all its handler produced restarts the deadline whatever it waited. A negative `response_min_rate` leaves the plain idle timer. `h2_response_deadline` (`response_deadline`) replaces both for one request, zero meaning none, as Go's `http.ResponseController.SetWriteDeadline` |
| `H2_Server_Config` | `body_timeout` | 30 s since the body last moved | re-armed by the handler's reads, and by DATA only while the request held nothing unread before it: a request whose handler does not read is answered 408 (then reset with NO_ERROR) 30 s after its last read, whatever trickles in, unless a response head left |
| `H3_Server_Config` | `handshake_timeout`, `request_timeout` | the capsule's 30 s (`http3.listener_config_default`, src/http/v3/server.odin:167-168; facade http3.odin:952-957); undocumented on the fields | field docs say "Zero is `H3_DEFAULT_TIMEOUT` (30 s)"; new public constant equal to the capsule's. `request_timeout` runs from the moment the client opens a request's stream, whether or not an octet of it arrived, until its handler answered, and starts again at the first octet and each time the handler takes octets of the body; a request past it, whether the client never finished it or its handler is still pending, is reset alone (H3_REQUEST_CANCELLED) and released, as HTTP/2's `response_timeout` resets only its stream, and the connection's other requests go on; with `request_phases` on, each phase's budget bounds the request the same way, and the body phase counts only the time the handler waits for the client: while octets wait for the handler, `request_timeout` runs instead |
| `H3_Server_Config` | `body_min_rate`, `body_rate_grace` | 500 octets a second after 20 s; a negative rate is off | `H3_DEFAULT_BODY_MIN_RATE`, `H3_DEFAULT_BODY_RATE_GRACE`: as over HTTP/2, a balance with at most one grace of credit that charges only the time a handler waits for octets the client could send: from a read that found none until the next ones arrive, with room in the connection window (the smaller of the rate and a quarter of the window). A request with `expect: 100-continue` is not measured until the handler's first read sent the 100. Past the grace the request alone is reset (H3_REQUEST_CANCELLED, `Deadline_Exceeded`). `request_body_min_rate` (`h3_request_body_min_rate`) turns it off or sets another rate for one request |
| `WS_Session_Config` | five timeouts | literals 60, 5, 30, 5, 1 s (websocket.odin:792-805) | `WS_DEFAULT_IDLE_TIMEOUT`, `..._FRAME_...`, `..._MESSAGE_...`, `..._WRITE_...`, `..._CLOSE_...`; field docs "Zero is ..." |
| `WS_Session_Config` | `ping_interval` | `idle_timeout / 2`; negative = off | negative other than `WS_PING_OFF` is `.Invalid_Config` (today any negative is off) |
| `Client_Config` | `dial_timeout` | `CLIENT_DEFAULT_DIAL_TIMEOUT` | none |
| TLS async client (`Stream`, `Client`, the TLS `Socket`) | none: the answer to a peer's KeyUpdate, or the request for one at the peer's rekey bound | the deadline of the write in progress, else 1 s (src/tls/client.odin, the application drive) | kept (adversarial review 2026-12): RFC 8446 section 4.6.3 only orders the answer before the next application record; the second is the backstop against a peer that requested the update and stopped taking records, and a send that misses it fails the connection as a torn control record does. Not configurable |
| `client_exchange_begin` | `deadline` | zero: `CLIENT_DEFAULT_TIMEOUT` (30 s) from the call, or from the fallback to TCP after HTTP/3 failed, until the final response head arrived, then none, over HTTP/1.1 and HTTP/2 (was: none); `CLIENT_NO_DEADLINE` is none at all | a deadline the caller passes bounds the whole exchange; HTTP/3 bounds its attempt by 30 s (`CLIENT_H3_TIMEOUT`) without one, zero or `CLIENT_NO_DEADLINE`, until the head arrived and then not at all, the body idle bound guarding the body (was: the whole exchange); with one, by half the remaining deadline while the request may still go to TCP (`client_tcp_allowed`) and by the whole of it otherwise (from the moment it no longer may, such as once it is on the wire), absolute |
| `Client_Config` | `head_timeout` | `CLIENT_DEFAULT_TIMEOUT` | the head bound of an exchange begun with a zero deadline (the row above); a negative value is `.Invalid_Config` |
| `Server_Config` | `min_handshake_timeout` | `SERVER_DEFAULT_MIN_HANDSHAKE_TIMEOUT` (2 s); a negative value is `.Invalid_Config`; at or above `tls.handshake_timeout` there is no scaling | **new**: the time a TLS handshake may wait on its client at a full `max_handshakes` table ("The handshake timeout scales with the handshake table" below). `Server_Memory.handshake_cuts` counts the handshakes it ended |
| `Server_Config`, `H1_Server_Config`, `H2_Server_Config`, `H3_Server_Config`, `Client_Config` | `max_connection_duration` | off; a negative value is `.Invalid_Config` | **new**, as Envoy's `max_connection_duration`: how long a connection takes new requests. Off by default, an exception to R1: a bound that only spreads load needs no default. Server: HTTP/1.1 answers with `Connection: close` and closes once the response was written (an idle connection at once); HTTP/2 drains as an idle or peer-GOAWAY close does: one GOAWAY (NO_ERROR) with the highest request it processed, at once and without the PING barrier `h2_server_shutdown` runs (a client that reads an aged connection may not answer a PING; a request racing the GOAWAY comes back not processed and is retried), open requests finish under their own timeouts, a later shutdown's deadline still applies; HTTP/3 sends GOAWAY and closes with H3_NO_ERROR once nothing is in flight (`http3.Live_Config.max_connection_duration`, measured from admission). Client: from the end of the dial, no new request goes to the connection, an idle HTTP/1.1 one closes (a busy one when its exchange ends), an HTTP/2 one shuts down (GOAWAY); HTTP/3 lanes belong to the shared pool and are not covered |
| `Client_Config`, `H1_Exchange_Config`, `H2_Client_Config`, `H3_Pool_Config` | `body_idle_timeout` | `CLIENT_DEFAULT_BODY_IDLE_TIMEOUT` (30 s); `CLIENT_BODY_IDLE_OFF` (-1) is off; any other negative value `.Invalid_Config` | **new**, as Envoy's `per_try_idle_timeout`: the silence a response body may keep once its head arrived, whatever the exchange's deadline. A body read that finds nothing starts it and every body octet received stops it, so only time the caller waits on the server counts; a caller that does not read holds the server back by flow control and is never failed for it (over HTTP/2 the timer also starts over while the server has no stream or connection window). Expiry fails the exchange with `.Deadline_Exceeded`: HTTP/2 resets the stream (CANCEL), HTTP/3 resets the request, HTTP/1.1 is not reusable and the client aborts the connection. `Client_Config` owns `http1.body_idle_timeout` and `http2.body_idle_timeout` (section 4) and sets its own on its HTTP/3 exchanges in place of the pool's |

### No unbounded timeouts

A dial and the servers' timeouts have no value that means "wait forever",
unlike Go (a zero `Dialer.Timeout` or server timeout is no bound) and
Cowboy/Gun (`infinity`). A dial needs a deadline (`Dial_Config.deadline`; zero
is `.Invalid_Config`), `Client_Config.dial_timeout` and `head_timeout` must be
positive, and each `H1_Server_Config` timeout (`idle_timeout`, `head_timeout`,
`body_timeout`, `write_timeout`) must lie in (0, 24 h]: 24 h,
`H1_MAX_TIMEOUT`, is the ceiling. The owner kept this as the DoS guard it is:
a host that wants a timer that never fires in practice names 24 h. The
switches that do turn a bound off are named constants on a few fields where
off is a real choice (R1, R6): `CLIENT_BODY_IDLE_OFF`, `CLIENT_NO_DEADLINE`, `WS_PING_OFF`,
`SERVER_HANDSHAKES_OFF`, `SERVER_ENCODERS_OFF`, `max_connection_duration` zero,
a negative `min_transfer_rate`.

### Timers while a response is sent

While the HTTP/1.1 server sends a response, only waits on the client are
measured: `write_timeout` (the stall window while octets of the answer wait
and the client's machine confirms none) and `min_transfer_rate`, both until the
last octet left; the idle time starts after that. Both limits, and HTTP/2's
`write_timeout` and `response_rate_grace`, are at most `http.RATE_PRESSED_GRACE`
(5 s) while the server is short of room: less than a quarter of the request
memory is free, or `memory_limit` or `max_connections` is 95% used. No idle timer runs
while the handler itself is the slow side, so a handler-paced response
(server-sent events, a slow stream) is never cut for its pauses, as with
Envoy's `stream_idle_timeout`; tests/e2e/async/http1_rate_test.odin pins it
(`h1_server_rate_ignores_handler_work_while_a_write_is_refused`). Over HTTP/2
`response_idle_timeout` (5 min) bounds the silence of a response once its
head was sent, and `response_deadline` (`h2_response_deadline`) replaces it
for one request. The timeouts are per server config: a handler cannot change
them for its own request (Go's `ResponseController.SetReadDeadline` and Cowboy's
`set_options` can), and the owner chose not to add that. For a bound on how
long one connection serves, use `max_connection_duration`: past it no new
request is served on the connection, and it closes once the response in
progress was written (that response is not cut).

### What a client hears when it is cut (decided 2026-12)

`stream_abort` ends a connection whose peer has not taken what it was sent: the
client went over a time limit, or a client that waits needs what it holds. The
system would keep those octets and go on offering them, so on Linux the runtime
asks it first (`give_up`, src/runtime/socket.odin):

- The peer's machine confirms what reaches it, and only its program does not
  read: the connection is reset. The octets are freed at once, and the peer
  hears of it at once.
- Packets went unanswered, so the line is probably dead: a reset is sent once
  and would be lost, and the peer would wait for an end that never comes. The
  system goes on repeating the last octets for `STREAM_ABORT_FAREWELL` (100 s),
  and a peer whose line comes back gets them and the end. Each connection slot
  of the runtime does this for one peer at a time, and the next one it gives up
  meanwhile is reset. So clients that never confirm anything hold at most as
  many closed connections in the system as the server has had open at once: 800
  such clients, replaced for 100 s, held 41 MB.

nginx and h2o close plainly in both cases and leave the rest to the system's
own limits; nginx resets with `reset_timedout_connection on`. On other systems
the connection is closed plainly too.

### Minimum-rate rules and the server's own stalls (decided 2026-12)

The minimum-rate rules (HTTP/1.1 `min_transfer_rate` and its stall windows
`body_timeout`, `write_timeout`; HTTP/2 and HTTP/3 `body_min_rate` and
`response_min_rate`) share one account,
`http.Rate_Account` (src/http/rate.odin), after Kestrel's `TimeoutControl`.
Time is charged on ticks, only while the server waits on the peer (it has
octets the peer will not take, or wants body octets the peer could send: a
request that asked for 100 (Continue) is not waited on before the handler's
first read sends the 100),
and at most `http.RATE_TICK` (1 s) between two ticks. A waiting server ticks
at least that often, so on time the cap changes nothing.

Guarantee: time the server was not running, or not waiting on the peer, is
never charged, nor is the time its handlers run (HTTP/1.1 ticks before it
calls the handler, HTTP/2 ticks around each handler pass, HTTP/3 ticks
every body and response of the connection around each request's handler); a late check
charges at most one tick. A host that leaves the
server unscheduled, or a task that holds its worker or its poller, costs a
client that keeps the rate one tick, not the time lost, and a client below
the rate is still cut. Every octet counts, from the first: one of an answer
once the peer acknowledged it, one of an HTTP/3 request body once the handler
took it, and octets that arrived put the verdict off until they are read. Over
HTTP/1.1 and HTTP/2 the server asks the system for what was acknowledged
(`stream_confirmed`), once a tick while an answer waits. Where the system cannot
say it (anywhere but Linux and macOS), an octet counts once the socket took it:
sockets take them in steps of 100 KB or more, so there a client on a slow line
needs a longer `write_timeout`. The
balance banks at most one grace of credit and fails once it passes the grace.
tests/unit/http/rate_test.odin pins the account; each protocol's e2e suite
stalls the server under a client at twice the rate.

The clients' `body_idle_timeout` (HTTP/1.1, HTTP/2, HTTP/3) is measured the
same way: a check charges the time since the last one, at most one tick, and
the client checks at least once a tick while it waits. A client task that was
not running (an overloaded host, a task holding its worker) is charged one
tick, not the time the server's bytes waited in its socket; a server that is
silent for the bound still ends the exchange. The caller's own `deadline` is
not measured this way: it is wall clock by contract (R2).

### A handshake deadline takes in queued input first (decided 2026-12)

`Accept_TLS_Config.handshake_timeout` stays a wall-clock bound on the
handshake, as Go's handshake deadline is, but the server does not charge the
client for time its own task waited to be scheduled. When the server finds
the deadline passed, it first takes in what the socket holds and drives the
handshake with it, and fails with `.Deadline_Exceeded` (`Handshake_Timeout`)
only if the handshake still waits on the client: I/O is processed before
timers, in nginx's order. A client whose Finished has not arrived when the
server looks still times out; a client whose Finished sits in the socket is
served. This is the rule Kestrel's rate limits and the HTTP/3 request phase
timers follow (a phase deadline waits for the octets already in the socket).
The same holds on the other deadlines judged during a handshake:
- a TLS dial (`Dial_Config.deadline`): the client drives its handshake with
  the server's flight already in its socket before it fails the dial, and a
  handshake that completed is never failed for completing past the deadline;
- an HTTP/3 server connection (`H3_Server_Config.handshake_timeout`,
  `Live_Config` and the idle timeout): a connection reads its socket before
  it judges the handshake deadline and the idle timer, and while the socket
  keeps giving datagrams those timers wait, as the request phase deadlines
  do. The count of datagrams in a row (at most `PHASE_RECEIVE_BACKLOG`) is
  kept per socket, not per connection: on a listener's socket, which its
  connections share, any connection's datagrams hold every connection's
  timers, and past the count none waits until the socket is found empty;
- an HTTP/3 client lane (the pool's `idle` timeout, the request's
  deadline): each turn takes in the datagrams already in its socket, at most
  `PHASE_RECEIVE_BACKLOG` and without waiting, before it judges them, and the
  transport's own idle timer waits meanwhile (`quic.Connection.idle_hold`);
- a websocket session (`idle_timeout`, `frame_timeout`, `message_timeout`,
  `write_timeout`, the close timeout): each step reads what the tunnel holds
  before it judges the deadlines;
- an HTTP/2 connection, server or client (`settings_timeout` for the
  SETTINGS ACK and for a frame or header block begun, `idle_timeout`): each
  pass reads and feeds what the socket holds before it judges them. Its
  stream deadlines are judged once more on the pass after the one that found
  them expired, after that pass's write.
The capsule's `tls.Server_Async_Conn` judges the deadline the same way and
counts on its transport's read deadline to end a read that finds nothing;
over a transport that does not honor that deadline it still fails with
`Handshake_Timeout` once a read past the deadline came back short (the
socket held nothing more), so a client that trickles its flight cannot hold
it open. A handshake record the client does not take by the deadline (the
transport's write times out) fails with `Handshake_Timeout` too, so a client
that will not read is covered as well as one that will not send.
The blocking TLS API (`tls.handshake_until`) is outside it: its transport,
core:net's `tcp_conn_read`, fails a read whose deadline passed before it
reads.
This read-first rule covers the protocol layers (WebSocket, the TLS handshake,
HTTP/2, HTTP/3); raw runtime socket operations (`read`, `write`, `finish_connect`)
judge a passed deadline first, as Go's do.

### The handshake timeout scales with the handshake table (decided 2026-12-22)

`Accept_TLS_Config.handshake_timeout` (10 s) is what a handshake gets while
at most half of `Server_Config.max_handshakes` is held
(`SERVER_HANDSHAKE_SCALE_FROM`, 50%). Above it the time a handshake may wait
on its client shrinks linearly to `Server_Config.min_handshake_timeout`
(`SERVER_DEFAULT_MIN_HANDSHAKE_TIMEOUT`, 2 s) at a full table: with 128
slots, 10 s at 64 held, 6 s at 96, 3.6 s at 115, 2 s at 128. This is Envoy's
scaled-timer model with the table's occupancy as the pressure. Running
handshakes are measured against the current value: when a connection asks
for a slot and the table is above half, at most once per
`SERVER_HANDSHAKE_SWEEP` (100 ms), every TCP handshake whose waits on its
client add up to the scaled timeout is ended, whatever it has sent, and
`Server_Memory.handshake_cuts` counts it. A wait is on the client when the
TLS engine has a read or a write outstanding on the socket and nothing of its
own to do (`tls.server_async_awaits_peer`): time before the connection first
ran and time spent waiting for the server's record pool is not counted, and a
connection that was woken and waits behind busy workers is not ended (a wait
is measured until the task next runs, so that delay is part of the wait it
ends once the handshake waits on its client again). The
armed `handshake_timeout` deadline is untouched, and so is the 1 s rule for a
silent handshake at a full table. An HTTP/3 handshake shares the table but
belongs to its listener's worker: its deadline is scaled once, when it is
armed, through `H3_Server_Config.handshake_limit`, which the server sets.
`min_handshake_timeout` at or above `handshake_timeout` turns the scaling
off. A new HTTP/3 client is asked to prove its address with a Retry, one round
trip more, while half of `max_handshakes` is held or `memory_limit` is 91%
used (`SERVER_LOAD_H3_RETRY`), counting the memory planned for connections that
have not come, also below `http3.retry_above`: Initial packets
from forged addresses hold at most half of the table. A negative
`http3.retry_above` turns that Retry off. A client that proved its address and
finds the whole table held waits in a line of its worker, first come, first
served, for at most 5 s (`quic.LISTENER_LINE_WAIT`), as a TCP client waits in
the kernel's listen queue. The line holds at most 1,024 packets
(`quic.LISTENER_LINE`) and never more than two for each connection the worker
has free, since the first message of a client can take two. What remains: from
addresses that answer, `max_handshakes / min_handshake_timeout` stalled
handshakes a second (64 at the defaults) still fill the table;
`max_handshakes` moves that rate linearly and `max_connections_per_address`
separates a single source.

## 4. Fields a parent overwrites or ignores (ARCH-09, ARCH-11)

Checked in code at b20905e. "Reject" means R9: the parent's begin returns
`.Invalid_Config` for a non-zero value and the caller must leave it zero.

| Parent | Nested field | Today (code) | Decision | Why |
| --- | --- | --- | --- | --- |
| `Server_Config` | `http1.scope` | overwritten with `scope` (server.odin:1023) | **reject** | the server's budget tree has one root; a second scope for one protocol would split it. `scope` is the place |
| `Server_Config` | `http1.connection_limits` | overwritten with `connection_limits` (server.odin:1024) | **reject** | same; `connection_limits` covers every TCP connection whatever it negotiates |
| `Server_Config` | `http2.scope` | replaced by a child the server creates, or zeroed (server.odin:1398-1406) | **reject** | as `http1.scope` |
| `Server_Config` | `http2.connection_limits` | - | **reject** | as `http1.connection_limits`; the server passes `scope` and `connection_limits` to both facades |
| `Server_Config` | `http1.request_limits`, `http2.request_limits` | passed through (H1); `stream_limits` passed through (H2) | **pass through** | per-protocol choice, no conflict |
| `Server_Config` | `http3.endpoint` | overwritten from `endpoint.address` and `quic_port` (server.odin:335) | **reject** | `quic_port` is the field; a second endpoint would disagree with `server_quic_port` |
| `Server_Config` | `http3.handshake_admit`, `http3.handshake_release`, `http3.handshake_limit`, `http3.handshake_pressed`, `http3.handshake_user` | the server sets them | **reject** | unfinished HTTP/3 handshakes share `max_handshakes`, a new Initial is refused from 94% of `memory_limit`, the memory planned for connections that have not come included (`SERVER_LOAD_H3_STOP`), before a TCP client is at 98%, and closes no idle connection, and `handshake_limit` scales an HTTP/3 handshake's deadline by the table's occupancy when it is armed; a host leaves them zero. A listener begun on its own may set them |
| `Server_Config` | `http3.certificates`, `http3.get_certificate`, `http3.get_certificate_user` | both nil take `tls.certificates`, `tls.get_certificate` and `tls.get_certificate_user` (server.odin) | **derived default** | a separate QUIC certificate is legitimate; "both nil are `tls`'s." (`credentials`/`tls.store` before "One Certificate, chosen per handshake") |
| `Server_Config` | `http3.client_auth` | nil takes `tls.client_auth` (server.odin:405-409 at 6a8b2ff) | **derived default** | a server that asks TCP clients for a certificate asks HTTP/3 clients too, unless `http3.client_auth` says otherwise |
| `Server_Config` | `http3.tickets` | nil takes `tls.tickets` (server.odin:410-413 at 6a8b2ff) | **derived default** | HTTP/3 resumes with the tickets TCP uses; early data also needs `http3.early`. TCP ignores `tickets.early_data`: its tickets resume and allow no early data |
| `Server_Config` | `tls.tickets.early_data.replay`, `.no_anti_replay` (`http3.tickets` likewise) | passed through to the HTTP/3 server; TCP ignores both | **pass through** | the anti-replay table is on by default and a zero value never turns it off: with `http3.early` set, `replay` nil without `no_anti_replay` is `.Invalid_Config`, and so are both together. Without `http3.early` no early data is served, and `no_anti_replay` is `.Invalid_Config`: it names the request policy as the only replay defence. See "The 0-RTT anti-replay table" below |
| `Server_Config` | `http1.max_connection_duration`, `http2.max_connection_duration`, `http3.max_connection_duration` | - | **derived default** | zero takes `max_connection_duration`; a protocol may set its own |
| `Server_Config` | `http2.allocator`, `http3.allocator`, `http1.allocator` | nil takes `allocator` (server.odin:1409, 339) | **derived default** | "Zero is `Server_Config.allocator`." |
| `Server_Config` | `tls.next_protos` (`tls.alpn` before) | overwritten from `protocols` (server.odin:1273) | **reject** | the server chooses the facade from the negotiated ALPN (`server_choose`); a caller's list could negotiate a protocol nothing serves |
| `Server_Config` | `tls.require_alpn` | overwritten (server.odin:1274) | **reject** | derived from `protocols` (required when HTTP/1.1 is not offered); documented as such |
| `Server_Config` | `http2.enable_connect_protocol`, `http3.enable_connect_protocol` | set true when `websocket` (server.odin:1020-1021); never cleared | **derived (or)** | not an overwrite: `websocket` only adds. Documented as "true when `websocket` is set or this is" |
| `Server_Config` | `http1.no_continue`, `http2.no_continue`, `http3.no_continue` | - | **derived (or)** | set true when `no_continue` is; never cleared, so one protocol may turn the 100 off alone |
| `Client_Config` | `dial.deadline` | zeroed (client.odin:914); each dial gets `dial_timeout` (client.odin:1222) | **reject** | `dial_timeout` is the field: one Deadline cannot serve dials made later |
| `Client_Config` | `dial.dns_ids` | zeroed (client.odin:916) | **ignored, documented as derived** | every dial draws fresh query IDs, so a value given there has nothing to override; rejecting it would break surf (src/origin.odin:146) for no safety gain |
| `Client_Config` | `dial.tls.next_protos` (`dial.tls.alpn` before) | overwritten from `protocols` (client.odin:1224; nil for the H3 attempt, 1033) | **reject** | as `Server_Config.tls.next_protos` |
| `Client_Config` | `dial.stream.allocator`, `http2.allocator` | nil takes `allocator` (client.odin:1227, 1264) | **derived default** | as the server |
| `Client_Config` | `http1.deadline` | overwritten with the request's deadline (client.odin:1125) | **reject** | not in the plan's list but the same defect: `client_exchange_begin` takes the deadline |
| `Client_Config` | `http1.body_idle_timeout`, `http2.body_idle_timeout` | - | **reject** | `body_idle_timeout` is the field: one bound for every protocol the client picks per request (the client also sets it on its HTTP/3 exchanges, over the pool's) |
| `WS_Dial_Config` | `dial.tls.next_protos` (`dial.tls.alpn` before) | overwritten with `{http/1.1}` (websocket.odin:2431-2433) | **reject** | the upgrade is HTTP/1.1 only |
| `WS_Dial_Config` | `exchange`, `session`, the rest of `dial` | passed through | **pass through** | - |

Moving a field out of the nested struct instead (the plan's second option) was
considered for `dial.deadline`/`dns_ids`/`tls.alpn`: `Dial_Config` is used by
`dial_begin` directly, where all three are needed, so it cannot lose them.
Rejection keeps one `Dial_Config` type.

### The 0-RTT anti-replay table (decided 2026-12)

`Server_Early_Data_Config` (`TLS_Server_Early_Data_Config` in the root) decides how the HTTP/3 server accepts early data. TCP tickets allow no early data whatever it says.

| Field | Default | Meaning |
| --- | --- | --- |
| `replay` | required unless `no_anti_replay` | the `tls.Anti_Replay` table (`tls.anti_replay_init`, 1,024 entries by default, 1 to 65,536). Each accepted early-data resumption takes one entry until its ticket's `max_age` has passed, so a ticket carries early data once (RFC 8446 section 8.1). A full table refuses early data and the handshake continues in 1-RTT |
| `no_anti_replay` | false | true runs 0-RTT without the table: nothing is allocated for it and the handshake takes no lock for it. `replay` must then be nil |
| `max_age` | required, 1 s to 1 h | the oldest ticket that may carry early data |

With either setting a ticket carries early data only when the age its client reports is within 10 s of the age the server computes (RFC 8446 section 8.3), and each early request is put to `Server_Config.http3.early` (`early_request_policy` on a `shared:async/http/v3` listener) before a handler sees it.

**Keeping the table (the default): size it.** One client that holds as many tickets as the table has entries fills it, and every other client's early data falls back to 1-RTT until entries expire; nothing is replayed. `capacity` must be at least

```
early-data resumptions per second x (max_age in seconds + 11)
```

so 1,024 entries with a `max_age` of 10 s serve 48 early-data resumptions per second, and a `max_age` of one hour serves 0.28. A shorter `max_age` buys more than a larger table.

**Turning it off: the request policy is the whole defence.** An attacker who records a client's early flight can send it again any number of times for about 10 s, and each copy reaches the request policy as a new early request. RFC 8446 section 8 requires a server to accept one 0-RTT handshake at most once; without the table that guarantee is the host's to give, by approving in its policy only requests that are safe to repeat (RFC 8470: safe methods with no side effect, or an answer of 425 Too Early). BoringSSL, Go, picotls, nginx and HAProxy run this way. Nothing can fill, so one client cannot deny early data to another. The HTTP/3 server refuses `no_anti_replay` without a request policy.

A host of `shared:async/tls` that drives `Server_Handshake` itself has no request policy below it: with `no_anti_replay` every byte it reads under the early traffic secret may be a replay inside that window, and the idempotence check is its own to write.

### HTTP/3 receive limits and the stream store (decided 2026-12-22, rebuilt 2026-12-27)

A QUIC peer may send what the server's limits allow before anybody reads it: so many octets on the connection, so many on each stream, and so many streams. Octets that arrive in order go straight to the buffer of their request. The others, those past a gap and those a handler has not taken yet, wait in blocks of 1,024 octets. A server begun with `server_begin` keeps these blocks in one store (`quic.stream_block`) for all HTTP/3 connections. It allows a new peer little, more as octets arrive, and it lets no connection hold more than a part of the store.

**One setting.** `max_window_bytes` of `H3_Server_Config` (`Server_Config.http3`) is the most octets one connection may have on their way or unread. Zero is 1 MiB (`H3_DEFAULT_MAX_WINDOW_BYTES`). It takes 1,024 to `H3_MAX_WINDOW_BYTES` (1 GiB); `server_begin` and `h3_server_begin` refuse anything else with `.Invalid_Config`.

| Limit | At the start | At most | Between the two |
| --- | --- | --- | --- |
| octets of a connection (its window) | 64 KiB, or `max_window_bytes` if that is less | `max_window_bytes`, and three quarters of what the connection may hold of the store, but never under the start | 64 KiB and two octets for each that arrived in order |
| octets of a request's stream | 96 KiB | 288 KiB, and half of the connection's window, but never under 96 KiB | 96 KiB and one octet for each that was read |
| octets of a unidirectional stream | 8,320, or twice `http3.qpack.table_capacity` and 128 if that is more | the same | |
| request streams | 9, or `max_request_streams` if that is less | `max_request_streams` | twice what the peer has open, in steps of four |
| unidirectional streams | 4 | 4 | |

A client's unidirectional streams carry its control frames and what it adds to the header compression table, and the server takes both as they arrive. 8,320 octets are twice the largest control frame it accepts, and twice an entry that fills the default table. A client that waits until it may send a whole piece always may, since a limit is announced at the latest when half of it is used.

A listener begun on its own with `h3_server_begin` has no store. It takes blocks from the heap and allows `max_window_bytes` (4 MiB for zero), `max_request_streams` and 4 unidirectional streams from the start; a stream's limit grows as above.

**What a connection may hold.** A connection holds at most a sixteenth (`QUIC_STREAM_STORE_SHARE`) of the blocks its listener can reach at that moment, once to receive and once to send. The share shrinks as the store fills, so a connection that asks for all it can get always leaves some for the next one. A listener reaches its own part of the store and the shared part; what it leaves unused goes back to the shared part, half of it each second and all but 16 blocks once it holds no connection.

**When the store is empty.** A packet whose octets find no block is dropped and not acknowledged, and the peer sends it again. `H3_Server_Stats.packets_unstored` (`h3_server_stats`, `server_h3_stats`) counts these packets. Nothing is closed, and every connection still moves: octets in order need no block while their request takes them, and each connection owns one block to send from, so its answers go out at about 1 KiB per round trip until blocks come back.

**When the peer hears of a new limit.** The connection's limit is announced once it moved by half of its window. A stream's limit is announced at multiples of 96 KiB, or of 24 KiB when the request declared its length, and not at all once it covers the rest of the declared body: ngtcp2, which curl and h2load use, counts a limit that arrives after the end of an upload as a fault and closes the connection after 1,000 of them. A peer can always send 48 KiB of a stream past what was read, so a client that sends whole frames only is never left waiting. A peer that says it is blocked (DATA_BLOCKED) is told the limit that stands.

**Octets nobody reads** count against the limits. One paused upload holds the 96 to 288 KiB of its stream. When paused uploads leave their connection less than 8 KiB, it is lent up to 16 KiB more while the store has room, so its other requests go on.

**What it costs.** A connection sets aside its record and the block it sends from, 16,192 octets of `h3.connection`. While it is busy it also has a slot of 7,168 octets for its expanded keys (`quic.key_slot`); there is one for each connection, as far as 1% of the shared pools reaches. Each request its client has open takes a record of 1,024 octets of `h3.stream` until its stream is gone. From its first octet until its answer was sent it also holds blocks of 4 KB of `request.block`: one for its headers and the head of its answer, one for the server's record of it, and more for headers that do not fit. A header section of more than 4,000 octets waits in a block of `request.large` until it is whole. A client that may open more than nine requests at once has more records of its streams than the connection holds itself, 16; they come in pages of eight, 2,112 octets of `quic.stream_page`, which its connection keeps as long as the client may open that many. The store takes a part of what `memory_limit` leaves for the shared pools: 98,774 blocks (126 MB) of 1 GiB for a server of 1,000 HTTP/3 connections and nothing else. A plan that does not fit `memory_limit` is refused as any other. With HTTP/3 it fits when it holds at most 88% of the limit (`SERVER_H3_PLAN_PERCENT`); the rest is for unfinished handshakes, which HTTP/3 takes from the heap, and for what handlers allocate there.

**What an attack gets.** Measured with `tests/load/credit_hold` ([testing.md](testing.md)) against a 1 GiB server for 800 HTTP/3 connections, four workers and 95,354 blocks, over a path with a 50 ms round trip. Every hostile connection sends one octet of each block it is allowed and never the first octet of a stream, so none of it can go to a request. The times are those of other clients on new connections, medians of three.

| Hostile connections | Blocks they hold | 31 requests at once | Upload of 16 KiB | Upload of 1 MiB |
| --- | --- | --- | --- | --- |
| none | 0 | 417 ms | 184 ms | 549 ms |
| 473, new | 30,273 | 425 ms | 183 ms | 509 ms |
| 100, each after an upload of 1 MB | 89,006 | 396 ms | 188 ms | 675 ms |
| 234, each after an upload of 1 MB | 95,116 | 789 ms | 188 ms | 1.28 s |
| 472, each after an upload of 1 MB | 95,242 | 1.8 s | 188 ms | 1.35 s |

No request failed. With v0.16.2, 25 new connections held 83,688 of its 83,712 blocks: no client finished its 31 requests, and a third of the single requests failed. What stays open: a full store slows answers and large uploads down. A request that ends, for whatever reason, gives its blocks back, and one that gets nowhere ends after `request_timeout` (30 s), so a peer that wants to keep the blocks has to open new streams and send again. Octets past a gap in a unidirectional stream have no time limit, but the four streams together hold 40 blocks at most. `max_connections_per_address` and a smaller `max_window_bytes` raise the number of connections and addresses it takes.

**What an attack on requests gets.** Requests have memory of their own, `request.block` and `h3.stream`. Measured the same way, against a server with 57,693 blocks and 30,769 records. 600 connections opened all the requests they were allowed, 24,028, and left the last octet off every header section. No request of another client failed, and only the page of 31 requests took longer, 612 ms instead of 400: a client that finds no `quic.stream_page` left opens nine requests at a time. With v0.16.2, 20 such connections made a third of the others' requests fail.

A request can hold more than two blocks: an upload with long headers, or an answer that its client does not read. So a connection that holds 20 blocks or more gets another one only while it holds less than half of what is left, and one that holds more than all that is left loses its newest requests. It has a second to finish some of them first. Over HTTP/1.1, where it has only one, it is closed after that second. Records follow the same rule from the tenth request of a connection on, except that a request which a handler has seen is never lost for its record. Measured with this rule:

| Hostile connections | What each does | What others notice |
| --- | --- | --- |
| 600, HTTP/3 | opens uploads with 3,900 octets of headers and sends no body | nothing fails; a page of 31 requests takes 400 to 560 ms instead of 310 |
| 2,600, HTTP/3, on a server for 3,000 | opens every request it may and leaves the last octet off its header section | nothing fails; the page takes 360 to 530 ms instead of 350 to 390 |
| 500, HTTP/3, on a server with 256 MB | the same | nothing fails; the page takes 560 to 600 ms |
| 600, HTTP/3 | asks for a page of 30 KB on every stream it may open, reads nothing | nothing fails; the page takes 560 to 580 ms, an upload of 1 MiB 770 instead of 470 |
| 400, HTTP/2 | the same, 100 streams | nothing |
| 600, HTTP/3 | asks for a streamed answer of 1 MiB on every stream it may open, reads nothing | nothing fails; the page takes 560 to 575 ms instead of 340 to 380, an upload of 1 MiB 790 to 940 instead of 500 |
| 400, HTTP/2 | the same, 100 streams | nothing |
| 900, HTTP/2 | opens 20 uploads of 1 MiB that no handler reads | nothing fails; an upload of 1 MiB over HTTP/2 takes 1.2 s instead of 0.7 |
| 4,000, HTTP/2 | the same; 1,460 are connected | a page of 31 requests can lose 5 of them |
| 800, HTTP/1.1 | asks for a page of 1 MiB, reads nothing | nothing |
| 800, HTTP/1.1 | asks for a streamed answer of 1 MiB, reads nothing, comes back as soon as it is cut | nothing |
| 5,000, HTTP/1.1 | the same, 64 handshakes at a time; 2,550 are connected and hold all TLS records | nothing fails; an upload of 1 MiB now and then takes 1 to 1.8 s instead of 0.6 |

v0.16.2 failed every request of others with the first 100 HTTP/2 connections, and every request over HTTP/1.1 with the 800 that ask for a streamed answer. An answer that a handler streams lies in the same blocks, up to `max_retained_bytes` (64 KB) of it. 100 HTTP/2 connections that each leave 100 such answers unread take that server from 761 MB to 768, and 400 of them to 786. While they stayed in ordinary memory it was 1,447 and 2,101 MB.

What a client uploads over HTTP/2 and no handler has read lies there too. Its connection may send 65,535 octets at first, and more once uploads are open that may send more: up to 1 MiB for one connection, and for all of them together up to half of what is left. An upload whose octets find no block is reset, and its connection goes on. 400 connections that leave 20 uploads unread take the server to 828 MB. With v0.16.2 they took 1,311 MB and failed every request of others. What a handler sends through a WebSocket over HTTP/2 waits in ordinary memory, 32 KB at most for each session.

**What remains.** 20 blocks and nine records are safe for every connection, for a hostile one too. So enough of them still use up the memory for requests. On a server with 256 MB it took 700 HTTP/3 connections: about a third of the requests of others failed. On a 1 GiB server 2,600 connections that opened uploads with long headers made one page in three lose requests. `max_connections_per_address` raises the number of addresses that takes.

**What a host can observe.** A session ticket remembers the limits it was issued under. When an update or a setting lowers one of them (`max_window_bytes` under 64 KiB, `max_request_streams` under 9), an old ticket is refused early data once; the handshake goes on without it and the new ticket carries the new limits.

## 5. Stable configs before v1

The configs v1 promises (`Server_Config`, `Client_Config`, `Dial_Config`, `Stream_Config`, `Accept_TLS_Config`, `WS_Session_Config`, `Offload_Config`, `Body_Encoder_Config`, `Body_Decoder_Config`, `Exchange_Config`) were checked against R2, R3 and R6. Changed: `SERVER_HANDSHAKES_OFF` and `SERVER_ENCODERS_OFF` (other negatives `.Invalid_Config`), `Dial_Config.address_policy_user`, the four `*_DEFAULT_*` renames, `Offload_Config`'s field docs, and `Exchange_Config` (`max_response_body_bytes`, a "Zero is X." comment per field, `EXCHANGE_DEFAULT_CHUNK_CAPACITY` and `EXCHANGE_DEFAULT_MAX_RETAINED_BYTES`; `max_header_bytes` and `max_headers` bound the response's header fields, not a head, so no R2 row renames them). Kept: `Stream_Config.lifetime` (R2 above). Open: the per-protocol configs nested in `Server_Config` (`H1_`, `H2_` and `H3_Server_Config`, whose rate and timeout fields still take a bare negative as off) are opaque in the v1 snapshot, so their field shapes are deferred.
