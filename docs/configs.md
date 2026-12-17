# Facade config rules

> Approved in plan 037 (step 1 review, decisions in section 8) and applied by
> plan 037. Sections 1-3 are the rules, section 4 decides each nested field
> the unified server and client overwrite today, section 5 is the
> field-by-field change table, section 6 the additions, section 7 what
> consumers use. Line numbers are at b20905e and drift. docs/migration.md
> lists the changes for consumers.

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
(R6), never zero and never an undocumented negative. One exception (D4):
`Body_Encoder_Config.max_output` zero is unlimited, because the encoder's
output is bounded by input the caller itself supplies.

**R2. One name and one type per concept.**

| Concept | Name | Type | Zero is | Bound |
| --- | --- | --- | --- | --- |
| Request body a server accepts | `max_request_body_bytes` | `i64` | `HTTP_DEFAULT_MAX_BODY_SIZE` (8 MiB); the one exception is HTTP/3, `H3_DEFAULT_REQUEST_BODY_BYTES` (64 KiB), because the HTTP/3 capsule buffers each request body whole (D2) | at most `HTTP_MAX_BODY_SIZE` (64 MiB), negative refused |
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
its allocator as a separate parameter. Exception (D5): the coding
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
| `H3_Server_Config` | no `scope`: the HTTP/3 capsule allocates through `allocator` only, and adding a budget needs a capsule change (out of scope). Its memory is bounded by `max_connections`, the request field limits and `max_request_body_bytes` (which the capsule buffers whole per request). Documented on the struct and on `Server_Config.scope` |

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
| `Client_Exchange_Config` | `deadline` | none (head_timeout bounds the head) | new (plan 101) |
| `H1_Server_Config` | `head_timeout`, `body_timeout`, `write_timeout` | `H1_DEFAULT_TIMEOUT` (http1_server.odin:713-723) | none |
| `H1_Server_Config` | `idle_timeout` | `head_timeout` | none |
| `H1_Server_Config` | `min_transfer_rate` (plan 082) | `H1_DEFAULT_MIN_TRANSFER_RATE`, 500 octets a second once measured for the stall window; a negative rate is off (was: zero off, negative invalid) | a balance: the time the connection yielded to wait on the client, less what the octets moved cover at the rate, must stay within the stall window, with at most one stall window of credit; the I/O is tried before the bound is checked; a handler turns it off or sets its own rate with `request_body_min_rate`, `response_min_rate` (`h1_request_body_min_rate`, `h1_response_min_rate`) |
| `H1_Server_Config` | `body_timeout`, `write_timeout` (plan 082) | 5 s | the stall windows: time waited on the client without an octet; a handler that reads late or produces slowly does not run them down |
| `H2_Client_Config` | `settings_timeout` | literal 10 s (http2_client.odin:967) | `H2_DEFAULT_SETTINGS_TIMEOUT` |
| `H2_Server_Config` | `idle_timeout`, `settings_timeout`, `body_timeout`, `response_timeout` | literals 5, 10, 30, 5 s (http2_server.odin:1995-2005) | `H2_DEFAULT_IDLE_TIMEOUT`, `H2_DEFAULT_SETTINGS_TIMEOUT`, `H2_DEFAULT_BODY_TIMEOUT`, `H2_DEFAULT_RESPONSE_TIMEOUT` |
| `H2_Server_Config` | `body_min_rate`, `body_rate_grace` (plan 079) | 500 octets a second after 20 s; a negative rate is off | `H2_DEFAULT_BODY_MIN_RATE`, `H2_DEFAULT_BODY_RATE_GRACE`: a request body must average the rate once measured for the grace, counting only time the client had room (a window of at least the smallest of a frame, the rate and a quarter of the window, on the stream and the connection); a handler turns it off or sets its own rate for a request with `request_body_min_rate` (`h2_request_body_min_rate`), as a streaming body needs |
| `H2_Server_Config` | `body_min_rate`, `body_rate_grace` (plan 082) | as above | counts only time the connection waited with room, as a balance with at most one grace of credit: a body that stops after a fast start is reset within two graces; a request with `expect: 100-continue` is not measured until the handler's first read sent the 100 |
| `H2_Server_Config` | `idle_timeout` (plan 082) | 5 s while no request is open | armed when the connection begins and when its last request closes; nothing the client sends without opening a request re-arms it (PING, WINDOW_UPDATE, SETTINGS, PRIORITY, unknown and partial frames), so a PING keepalive does not keep an idle connection, as with Go's server |
| `H2_Server_Config`, `H2_Client_Config` | `settings_timeout` (plan 082) | 10 s | also the frame-read bound: a frame other than a DATA payload, or a header block with its CONTINUATIONs, must all arrive within it from its first octet, or the connection fails with `.Timeout`, streams open or not |
| `H2_Server_Config` | `response_min_rate`, `response_rate_grace` (plan 082) | 500 octets a second after 20 s (`H2_DEFAULT_BODY_MIN_RATE`, `H2_DEFAULT_BODY_RATE_GRACE`); a negative rate is off | the connection's output: the time the task waited while the Stream refused writes that include a frame of a request keeping the rule, less what the octets written cover, must stay within the grace (one grace of credit at most); flow control's wait is not measured; `response_min_rate` (`h2_response_min_rate`) turns it off for a response, and an opted-out response sharing a connection with a slow normal one is closed with it |
| `H2_Server_Config` | `response_timeout`, `response_idle_timeout` | `H2_DEFAULT_RESPONSE_TIMEOUT` (5 s), `H2_DEFAULT_RESPONSE_IDLE_TIMEOUT` (5 min); a negative value is `.Invalid_Config` | `response_timeout` bounds the wait for the response head alone, from the end of the request body (or the handler's answer while the body is open); once the head was sent, `response_idle_timeout` bounds the silence on the stream: each frame the response queues or the Stream takes, and each DATA received, restarts it (was: `response_timeout`, restarted only by a queued frame, so server-sent events pausing over 5 s were reset). `h2_response_deadline` (`response_deadline`) replaces both for one request, zero meaning none, as Go's `http.ResponseController.SetWriteDeadline` |
| `H2_Server_Config` | `body_timeout` (plan 079) | 30 s since the body last moved | re-armed by the handler's reads, and by DATA only while the request held nothing unread before it: a request whose handler does not read is answered 408 (then reset with NO_ERROR) 30 s after its last read, whatever trickles in, unless a response head left |
| `H3_Server_Config` | `handshake_timeout`, `request_timeout` | the capsule's 30 s (`http3.listener_config_default`, src/http/v3/server.odin:167-168; facade http3.odin:952-957); undocumented on the fields | field docs say "Zero is `H3_DEFAULT_TIMEOUT` (30 s)"; new public constant equal to the capsule's. `request_timeout` runs from a request's first octet until its handler answered; a request past it, whether the client never finished it or its handler is still pending, is reset alone (H3_REQUEST_CANCELLED) and released, as HTTP/2's `response_timeout` resets only its stream, and the connection's other requests go on; with `request_phases` on, each phase's budget bounds the request the same way |
| `WS_Session_Config` | five timeouts | literals 60, 5, 30, 5, 1 s (websocket.odin:792-805) | `WS_DEFAULT_IDLE_TIMEOUT`, `..._FRAME_...`, `..._MESSAGE_...`, `..._WRITE_...`, `..._CLOSE_...`; field docs "Zero is ..." |
| `WS_Session_Config` | `ping_interval` | `idle_timeout / 2`; negative = off | negative other than `WS_PING_OFF` is `.Invalid_Config` (today any negative is off) |
| `Client_Config` | `dial_timeout` | `CLIENT_DEFAULT_DIAL_TIMEOUT` | none |
| TLS async client (`Stream`, `Client`, the TLS `Socket`) | none: the answer to a peer's KeyUpdate, or the request for one at the peer's rekey bound | the deadline of the write in progress, else 1 s (src/tls/client.odin, the application drive) | kept (adversarial review 2026-12): RFC 8446 section 4.6.3 only orders the answer before the next application record; the second is the backstop against a peer that requested the update and stopped taking records, and a send that misses it fails the connection as a torn control record does. Not configurable |
| `client_exchange_begin` | `deadline` (plan 082) | zero: `CLIENT_DEFAULT_TIMEOUT` (30 s) from the call, or from the fallback to TCP after HTTP/3 failed, until the final response head arrived, then none, over HTTP/1.1 and HTTP/2 (was: none); `CLIENT_NO_DEADLINE` is none at all | a deadline the caller passes bounds the whole exchange; HTTP/3 bounds its attempt by 30 s (`CLIENT_H3_TIMEOUT`) without one, zero or `CLIENT_NO_DEADLINE`, until the head arrived and then not at all, the body idle bound guarding the body (was: the whole exchange); with one, by half the remaining deadline while the request may still go to TCP (`client_tcp_allowed`) and by the whole of it otherwise (from the moment it no longer may, such as once it is on the wire), absolute |
| `Client_Config` | `head_timeout` (plan 087) | `CLIENT_DEFAULT_TIMEOUT` | the head bound of an exchange begun with a zero deadline (the row above); a negative value is `.Invalid_Config` |
| `Server_Config`, `H1_Server_Config`, `H2_Server_Config`, `H3_Server_Config`, `Client_Config` | `max_connection_duration` (D5b) | off; a negative value is `.Invalid_Config` | **new**, as Envoy's `max_connection_duration`: how long a connection takes new requests. Off by default, an exception to R1: a bound that only spreads load needs no default. Server: HTTP/1.1 answers with `Connection: close` and closes once the response was written (an idle connection at once); HTTP/2 drains as an idle or peer-GOAWAY close does: one GOAWAY (NO_ERROR) with the highest request it processed, at once and without the PING barrier `h2_server_shutdown` runs (a client that reads an aged connection may not answer a PING; a request racing the GOAWAY comes back not processed and is retried), open requests finish under their own timeouts, a later shutdown's deadline still applies; HTTP/3 sends GOAWAY and closes with H3_NO_ERROR once nothing is in flight (`http3.Live_Config.max_connection_duration`, measured from admission). Client: from the end of the dial, no new request goes to the connection, an idle HTTP/1.1 one closes (a busy one when its exchange ends), an HTTP/2 one shuts down (GOAWAY); HTTP/3 lanes belong to the shared pool and are not covered |
| `Client_Config`, `H1_Exchange_Config`, `H2_Client_Config`, `H3_Pool_Config` | `body_idle_timeout` (D5a) | `CLIENT_DEFAULT_BODY_IDLE_TIMEOUT` (30 s); `CLIENT_BODY_IDLE_OFF` (-1) is off; any other negative value `.Invalid_Config` | **new**, as Envoy's `per_try_idle_timeout`: the silence a response body may keep once its head arrived, whatever the exchange's deadline. A body read that finds nothing starts it and every body octet received stops it, so only time the caller waits on the server counts; a caller that does not read holds the server back by flow control and is never failed for it (over HTTP/2 the timer also starts over while the server has no stream or connection window). Expiry fails the exchange with `.Deadline_Exceeded`: HTTP/2 resets the stream (CANCEL), HTTP/3 resets the request, HTTP/1.1 is not reusable and the client aborts the connection. `Client_Config` owns `http1.body_idle_timeout` and `http2.body_idle_timeout` (section 4) and sets its own on its HTTP/3 exchanges in place of the pool's |

### No unbounded timeouts (D2-68, decided 2026-12)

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

### Timers while a response is sent (D2-69, decided 2026-12)

While the HTTP/1.1 server sends a response, only waits on the client are
measured: `write_timeout` (the stall window while the handler has octets
queued and the Stream takes none) and `min_transfer_rate`. No idle timer runs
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

### Minimum-rate rules and the server's own stalls (decided 2026-12)

The minimum-rate rules (HTTP/1.1 `min_transfer_rate` and its stall windows
`body_timeout`, `write_timeout`; HTTP/2 `body_min_rate` and
`response_min_rate`; HTTP/3 `response_min_rate`) share one account,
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
every response of the connection around each request's handler); a late check
charges at most one tick. A host that leaves the
server unscheduled, or a task that holds its worker or its poller, costs a
client that keeps the rate one tick, not the time lost, and a client below
the rate is still cut. The balance banks at most one grace of credit and
fails once it passes the grace. tests/unit/http/rate_test.odin pins the
account; each protocol's e2e suite stalls the server under a client at twice
the rate.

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

## 4. Fields a parent overwrites or ignores (ARCH-09, ARCH-11)

Checked in code at b20905e. "Reject" means R9: the parent's begin returns
`.Invalid_Config` for a non-zero value and the caller must leave it zero.

| Parent | Nested field | Today (code) | Decision | Why |
| --- | --- | --- | --- | --- |
| `Server_Config` | `http1.scope` | overwritten with `scope` (server.odin:1023) | **reject** | the server's budget tree has one root; a second scope for one protocol would split it. `scope` is the place |
| `Server_Config` | `http1.connection_limits` | overwritten with `connection_limits` (server.odin:1024) | **reject** | same; `connection_limits` covers every TCP connection whatever it negotiates |
| `Server_Config` | `http2.scope` | replaced by a child the server creates, or zeroed (server.odin:1398-1406) | **reject** | as `http1.scope` |
| `Server_Config` | `http2.connection_limits` (new, section 2) | - | **reject** | as `http1.connection_limits`; the server passes `scope` and `connection_limits` to both facades |
| `Server_Config` | `http1.request_limits`, `http2.request_limits` | passed through (H1); `stream_limits` passed through (H2) | **pass through** | per-protocol choice, no conflict |
| `Server_Config` | `http3.endpoint` | overwritten from `endpoint.address` and `quic_port` (server.odin:335) | **reject** | `quic_port` is the field; a second endpoint would disagree with `server_quic_port` |
| `Server_Config` | `http3.handshake_admit`, `http3.handshake_release`, `http3.handshake_user` | the server sets them | **reject** | unfinished HTTP/3 handshakes share `max_handshakes`, and a new Initial is refused at 98% of `memory_limit`; a host leaves them zero. A listener begun on its own may set them |
| `Server_Config` | `http3.certificates`, `http3.get_certificate`, `http3.get_certificate_user` | both nil take `tls.certificates`, `tls.get_certificate` and `tls.get_certificate_user` (server.odin) | **derived default** | a separate QUIC certificate is legitimate; "both nil are `tls`'s." (`credentials`/`tls.store` before "One Certificate, chosen per handshake") |
| `Server_Config` | `http3.client_auth` | nil takes `tls.client_auth` (server.odin:405-409 at 6a8b2ff) | **derived default** | a server that asks TCP clients for a certificate asks HTTP/3 clients too, unless `http3.client_auth` says otherwise |
| `Server_Config` | `http3.tickets` | nil takes `tls.tickets` (server.odin:410-413 at 6a8b2ff) | **derived default** | HTTP/3 resumes with the tickets TCP uses; early data also needs `http3.early`. TCP ignores `tickets.early_data`: its tickets resume and allow no early data |
| `Server_Config` | `http1.max_connection_duration`, `http2.max_connection_duration`, `http3.max_connection_duration` (D5b) | - | **derived default** | zero takes `max_connection_duration`; a protocol may set its own |
| `Server_Config` | `http2.allocator`, `http3.allocator`, `http1.allocator` (new, section 6) | nil takes `allocator` (server.odin:1409, 339) | **derived default** | "Zero is `Server_Config.allocator`." |
| `Server_Config` | `tls.next_protos` (`tls.alpn` before) | overwritten from `protocols` (server.odin:1273) | **reject** | the server chooses the facade from the negotiated ALPN (`server_choose`); a caller's list could negotiate a protocol nothing serves |
| `Server_Config` | `tls.require_alpn` | overwritten (server.odin:1274) | **reject** | derived from `protocols` (required when HTTP/1.1 is not offered); documented as such |
| `Server_Config` | `http2.enable_connect_protocol`, `http3.enable_connect_protocol` | set true when `websocket` (server.odin:1020-1021); never cleared | **derived (or)** | not an overwrite: `websocket` only adds. Documented as "true when `websocket` is set or this is" |
| `Server_Config` | `http1.no_continue`, `http2.no_continue`, `http3.no_continue` | - | **derived (or)** | set true when `no_continue` is; never cleared, so one protocol may turn the 100 off alone |
| `Client_Config` | `dial.deadline` | zeroed (client.odin:914); each dial gets `dial_timeout` (client.odin:1222) | **reject** | `dial_timeout` is the field: one Deadline cannot serve dials made later |
| `Client_Config` | `dial.dns_ids` | zeroed (client.odin:916) | **ignored, documented as derived** (D1) | every dial draws fresh query IDs, so a value given there has nothing to override; rejecting it would break surf (src/origin.odin:146) for no safety gain |
| `Client_Config` | `dial.tls.next_protos` (`dial.tls.alpn` before) | overwritten from `protocols` (client.odin:1224; nil for the H3 attempt, 1033) | **reject** | as `Server_Config.tls.next_protos` |
| `Client_Config` | `dial.stream.allocator`, `http2.allocator` | nil takes `allocator` (client.odin:1227, 1264) | **derived default** | as the server |
| `Client_Config` | `http1.deadline` | overwritten with the request's deadline (client.odin:1125) | **reject** | not in the plan's list but the same defect: `client_exchange_begin` takes the deadline |
| `Client_Config` | `http1.body_idle_timeout`, `http2.body_idle_timeout` (D5a) | - | **reject** | `body_idle_timeout` is the field: one bound for every protocol the client picks per request (the client also sets it on its HTTP/3 exchanges, over the pool's) |
| `WS_Dial_Config` | `dial.tls.next_protos` (`dial.tls.alpn` before) | overwritten with `{http/1.1}` (websocket.odin:2431-2433) | **reject** | the upgrade is HTTP/1.1 only |
| `WS_Dial_Config` | `exchange`, `session`, the rest of `dial` | passed through | **pass through** | - |

Moving a field out of the nested struct instead (the plan's second option) was
considered for `dial.deadline`/`dns_ids`/`tls.alpn`: `Dial_Config` is used by
`dial_begin` directly, where all three are needed, so it cannot lose them.
Rejection keeps one `Dial_Config` type.

## 5. Change table

Area order follows step 2's commits. "Tests" lists the files that set or read
the field (grep at b20905e); "Docs" the doc lines. Behaviour changes need a
test that fails first (step 2).

### 5.1 Transport, dial, accept

| Struct | Field | Old (name, type, zero) | New | Behaviour | Tests, docs |
| --- | --- | --- | --- | --- | --- |
| `Stream_Config` | `allocator` | "Zero uses context.allocator" | "Zero is context.allocator at the begin call." | none | - |
| `Stream_Config` | `staging_bytes` | "Zero uses STREAM_DEFAULT_STAGING" (already public) | "Zero is `STREAM_DEFAULT_STAGING`." | none | - |
| `Accept_TLS_Config` | `handshake_timeout`, `close_timeout` | "Zero uses ten seconds" | "Zero is `ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT`." / "Zero is `ACCEPT_DEFAULT_CLOSE_TIMEOUT`." (the close default stays one second; only its doc was wrong) | none | tests/unit/accept_test.odin |
| `Accept_TLS_Config` | `max_owned_bytes`, `max_handshake_records` | "Zero uses the TLS server's defaults" | "Zero is ..." | none | - |
| `Dial_Config` | `family` | `Maybe(DNS_Family)`, nil = `.Both_A_First` | unchanged (R5) | none | - |
| `Dial_Config` | `dns_rounds`, `dns_attempt_timeout` | "Zero uses" | "Zero is" | none | - |

### 5.2 Coding

| Struct | Field | Old | New | Behaviour | Tests, docs |
| --- | --- | --- | --- | --- | --- |
| `Body_Decoder_Config` | `max_encoded_bytes`, `max_decoded_bytes` | `u64`, zero `BODY_DECODER_DEFAULT_LIMIT` (64 MiB) | `i64`, same zero; negative `.Invalid_Config` | type only | tests/unit/coding_test.odin:159, tests/e2e/async/coding_test.odin:67 |
| `Body_Decoder_Config` | `max_table_bytes` | absent: the brotli decoder's `compress.BROTLI_DEFAULT_MAX_TABLE_BYTES`, fixed at 512 KiB, below what valid streams declare | **new** `int`, zero `BODY_DECODER_DEFAULT_BROTLI_TABLE_BYTES` (2,856,960 bytes: the tables of 256 trees of each kind, the most a meta-block can declare, RFC 7932 sections 7.3 and 9.2); negative `.Invalid_Config`; gzip ignores it | **yes**: a `br` body of a few megabytes of mixed content, whose meta-block declares more than 512 KiB of tables, failed `.Memory_Limit` (`Content_Decoding_Failed` in the clients); it decodes. A host that must spend less lowers the bound | tests/unit/coding_test.odin, tests/unit/compress/brotli_decoder_test.odin, tests/unit/compress/brotli_decompress_test.odin |
| `Body_Decoder_Config` | `brotli_window` | zero `BODY_DECODER_DEFAULT_BROTLI_WINDOW`, WBITS 24 (16,777,200 bytes): a decoder took 19,673,168 bytes with its tables and state | zero is WBITS 23 (8,388,592), the largest whose decoder fits `CODING_MAX_CALL_BYTES` (16 MiB): 11,284,560 bytes; `BODY_DECODER_MAX_BROTLI_WINDOW` (new) takes every conforming stream, and the clients set it for responses | **yes**: a body declaring 24 bits fails with `.Invalid_Config` at the default | tests/unit/coding_test.odin (`body_decoder_brotli_takes_the_largest_window`) |
| `Body_Decoder_Config` | `limit` | absent: nothing capped how many decoders ran at once | **new** `^Coding_Limit`, borrowed: a Brotli decoder holds a place from init to destroy, `.Capacity` when full; a counted decoder whose stream window, with `max_table_bytes` and its state, passes `CODING_MAX_CALL_BYTES` fails with `.Memory_Limit`; gzip and identity ignore it. Nil is `coding_server_limit`; destroy the decoder before the server whose limit it holds | **new** | tests/unit/coding_test.odin (`coding_limit_counts_brotli_decoders`, `coding_limit_holds_a_counted_decoder_to_the_call_cap`) |
| `Body_Decoder_Config` | `uncounted` | absent | **new** `bool`: the decoder counts against no limit, not even `coding_server_limit`; with a `limit` it is `.Invalid_Config`. The clients set it for their response decoders | **new** | tests/integration/async/internal/coding_server_test.odin (`h1_client_in_a_handler_decodes_a_wide_brotli_response`) |
| (call) | `offload_submit_scoped` `coding_limit` | absent: a job passed `request_coding_limit(r)` to its codecs itself, and could outlive the server between them | **new** trailing parameter `^Coding_Limit = nil` (existing calls compile unchanged; `Offload_Work` is untouched, so positional literals keep working): the job's `coding_server_limit` while it runs; the pool holds a lease on it (`coding_limit_hold`/`coding_limit_drop`, which the server waits for as for a place) from an accepted submit to the job's disposal, whether it ran or not; a refused submit takes none. Nil counts the job's codecs against nothing | **new** | tests/integration/async/internal/coding_server_test.odin (`server_waits_for_a_lease_between_codecs`, `server_ends_after_a_queued_job_was_released`, `server_ends_after_a_refused_submit`) |
| (all codecs) | a nil `limit` | no cap | `coding_server_limit`, thread-local: the server's limit while it runs a handler (`server_handler_run`), the job's `offload_submit_scoped` `coding_limit` while an offload worker runs it, nil (no cap) elsewhere | **yes**: a handler's codecs count against `Server_Config.max_encoders` without passing it | tests/unit/coding_test.odin (`coding_nil_limit_is_the_server_limit`), tests/e2e/async/server_test.odin (`server_sends_a_response_unencoded_past_its_coding_limit`) |
| (call) | `coding_encode_smaller` `best` | level 11 at any input: up to 124,872,025 bytes for 1 MiB | level 11 up to `CODING_BROTLI_BEST_MAX_INPUT` (112 KiB, 15,943,719 bytes at most, measured), `CODING_BROTLI_QUICK` above it, so a call stays within `CODING_MAX_CALL_BYTES` | **yes**: a larger body is encoded at the quick level | tests/unit/coding_test.odin (`coding_encode_smaller_stays_within_the_call_cap`) |
| `Body_Encoder_Config` | `max_output` | `int`, **zero = unlimited** | unchanged: zero is unlimited (D4) | wording | tests/unit/coding_test.odin, tests/e2e/async/coding_test.odin |
| both | `allocator` | "Zero selects the process heap" | "Zero is the process heap." (D5) | none | - |
| `Body_Encoder_Config` | `gzip_level` | "zero selects 6" | "Zero is `CODING_DEFAULT_GZIP_LEVEL` (6)." | none | - |
| `Body_Encoder_Config` | `limit` | absent: nothing capped how many encoders ran at once | **new** `^Coding_Limit`, borrowed (R5), nil is no cap; the encoder holds a place from init to destroy and init returns `.Capacity` when the limit is full. `coding_encode_smaller` takes the same `limit` for the length of the call and returns nil when it is full. `Coding_Limit.max_encoders`: zero is `CODING_DEFAULT_MAX_ENCODERS` (16), negative `.Invalid_Config` | **new**: one limit shared by the tasks and workers that encode bounds the codec state they hold together (measured for 1 MiB of input: up to 6.4 MiB for a quick Brotli encode, 119 MiB for a best one, 1.4 MiB for gzip) | tests/unit/coding_test.odin |
| (call) | `coding_encode_smaller` scratch | the process heap, whatever `allocator` was | `allocator`, freed before the call returns | **yes**: `request_allocator(r)` charges the whole encoding to the request's scope or the server's load gauge; on HTTP/1.1 it is the request's arena, held to `request_bytes` (64 KiB), so an encoder's state (about 800 KB for gzip) is refused there and a handler passes its own allocator (plan 148, stage 2) | tests/unit/coding_test.odin |
| `compress.Gzip_Decoder_Config` | `max_members` (`GZIP_DECODER_DEFAULT_CONFIG`) | 1: a second member failed the stream with `.Member_Limit` | `GZIP_DECODER_MEMBERS_MAX` (1024), the ceiling, as `Body_Decoder` already took (`BODY_DECODER_GZIP_MEMBERS`) and as Go's `gzip.Reader` does by default | **yes**: a direct user of the compress layer with the default config decodes a multi-member stream (RFC 1952 section 2.2) to the members' concatenation; `max_encoded_bytes` and `max_decoded_bytes` bound the work as before; set 1 to refuse a second member | tests/unit/compress/gzip_decoder_test.odin |

### 5.3 HTTP/1.1

| Struct | Field | Old | New | Behaviour | Tests, docs |
| --- | --- | --- | --- | --- | --- |
| `H1_Exchange_Config` | `max_body_bytes` | `u64`, zero `HTTP_DEFAULT_MAX_BODY_SIZE` | `max_response_body_bytes: i64`, same zero, at most `HTTP_MAX_BODY_SIZE` | rename, type | src/http1_client.odin (resolve 721, checks 585, 899, 915, 922), src/client.odin (via `http1`), src/websocket.odin (`exchange`); tests/unit/http1_client_test.odin:288, 295; surf src/origin.odin:151 |
| `H1_Exchange_Config` | `max_decoded_bytes` | `u64`, zero = `max_body_bytes` | `i64`, zero = `max_response_body_bytes` | type | tests/unit/http1_client_test.odin:289, 607; surf none (its `max_decoded_bytes` is its own) |
| `H1_Server_Config` | `max_body_bytes` | `i64`, zero `HTTP_DEFAULT_MAX_BODY_SIZE`, 413 above | `max_request_body_bytes: i64`, same | rename | src/http1_server.odin:707, 730-731, 821; src/server.odin (via `http1`); tests/unit/http1_server_test.odin:298, 312, 517; docs/migration.md:250 |
| `H1_Server_Config` | `connection_limits`, `request_limits` | zero = a child that admits nothing | zero = no child, charge the parent (section 2) | **yes** | tests/unit/server_test.odin:31-32; new tests |
| `H1_Server_Config` | `min_transfer_rate` | `int`, **zero = off**, negative `.Invalid_Config`, measured from the transfer's start | zero `H1_DEFAULT_MIN_TRANSFER_RATE` (500 B/s), negative off (plan 082); measured only while the connection waits on the client | **yes**: at the defaults a body or response slower than 500 B/s once measured for 5 s is cut | tests/e2e/async/http1_rate_test.odin, tests/integration/async/internal/http1_server_test.odin |
| `H1_Server_Config` | `max_drain_bytes` (D8) | absent: a request body the handler left unread always closed the connection after the response | **new** `i64`: zero `H1_DEFAULT_MAX_DRAIN_BYTES` (256 KiB, Go's `maxPostHandlerReadBytes`), `H1_DRAIN_OFF` (-1) never drains, any other negative value or one over `HTTP_MAX_BODY_SIZE` `.Invalid_Config`. After the response the connection reads and discards the rest of the body, under `body_timeout` and `min_transfer_rate`, and keeps the connection when it ended within the bound; a declared remainder over it (the response then says `Connection: close`), a chunked body that does not end within it, a client still waiting for a 100 Continue it was not sent, or a stalled or failed read closes the connection as before, without recording a failure | **yes**: a small unread body no longer costs the connection | tests/unit/http1_server_test.odin, tests/integration/async/internal/http1_server_test.odin |
| `H1_Server_Config` | `allocator` | absent; `context.allocator` at `h1_server_begin` (http1_server.odin:284) | **new** `allocator: mem.Allocator`, "Zero is context.allocator at h1_server_begin." | none at zero | section 6.3 |
| `H1_Server_Config` | `blocks` (plan 138) | absent: each request's header table and Binding came from `allocator` | **new** `^Budget_Block_Pool`: the pool the request arenas take their `REQUEST_BLOCK_BYTES` blocks from; nil gives the connection a pool of its own over `allocator`; the unified `Server` passes its worker's | none at nil | tests/unit/http1_server_test.odin, tests/integration/async/internal/http1_server_test.odin |

### 5.4 HTTP/2

| Struct | Field | Old | New | Behaviour | Tests, docs |
| --- | --- | --- | --- | --- | --- |
| `H2_Client_Config` | `max_body_bytes` | `u64`, zero `HTTP_DEFAULT_MAX_BODY_SIZE` | `max_response_body_bytes: i64`, same zero, at most `HTTP_MAX_BODY_SIZE` (today unchecked above) | rename, type; a value over 64 MiB becomes `.Invalid_Config` | src/http2_client.odin:970, 1304, 1394, 1420-1421; tests/unit/http2_client_test.odin:30; surf src/origin.odin:152; docs/migration.md:309 |
| `H2_Client_Config` | `max_decoded_bytes` | absent: decoded bound = `max_body_bytes` (http2_client.odin:1421) | **new** `i64`, zero = `max_response_body_bytes` | none at zero | section 6.2 |
| `H2_Client_Config` | `limits` | `Maybe(H2_Limits)`, nil = `H2_CLIENT_DEFAULT_LIMITS` | `H2_Limits`, `{}` = `H2_CLIENT_DEFAULT_LIMITS`, else taken whole (R5) | none | tests/unit/http2_client_test.odin:47-48 and tests/unit/http2_server_test.odin:46 pass non-zero invalid limit sets and expect a refusal: unchanged (only `{}` changes meaning, and it was the nil case's job) |
| `H2_Client_Config` | `scope` | the connection scope, charged directly | the parent (section 2); **new** `connection_limits` | none at zero | - |
| `H2_Client_Config` | `ingress_bytes`, `settings_timeout`, `max_informational` | "Zero uses 16 KiB / ten seconds / 7" | "Zero is `H2_DEFAULT_INGRESS` / `H2_DEFAULT_SETTINGS_TIMEOUT` / `H2_DEFAULT_INFORMATIONAL`." (public) | none | - |
| `H2_Server_Config` | `max_request_body_bytes` | absent: **no request body limit** | **new** `i64`, zero `HTTP_DEFAULT_MAX_BODY_SIZE` | **yes** (section 6.1) | new tests |
| `H2_Server_Config` | `limits` | as the client | as the client | none | docs/migration.md:278 |
| `H2_Server_Config` | `scope` | the connection scope | the parent; **new** `connection_limits` | the unified server passes its own `scope` and `connection_limits` instead of creating the child (server.odin:1398-1406 removed) | tests/e2e/async/http2_server_test.odin (scoped cases, re-check) |
| `H2_Server_Config` | `stream_limits` | `Maybe(Budget_Limits)`, nil = share | `request_limits: Budget_Limits`, zero = share | rename | src/http2_server.odin:2235-2249 |
| `H2_Server_Config` | timeouts, `ingress_bytes` | literal defaults | named constants (section 3) | none | - |
| `H2_Server_Config` | `body_min_rate`, `body_rate_grace` | absent: `body_timeout` alone, which any octet re-arms | **new** (plan 079): zero `H2_DEFAULT_BODY_MIN_RATE` (500 B/s) and `H2_DEFAULT_BODY_RATE_GRACE` (20 s), a negative rate is off; a body below the rate once measured for the grace is reset with CANCEL (`.Timeout`); only time the client has room for a full frame counts | **yes**: a body slower than 500 B/s for 20 s of open window is reset | tests/e2e/async/http2_progress_test.odin |
| `H2_Server_Config` | `idle_timeout` | re-armed by every octet read | **behaviour** (plan 082): runs only while no request is open; nothing but a request moves it | **yes**: a peer that sends only PINGs, WINDOW_UPDATEs or a trickled frame is closed at the idle timeout | tests/e2e/async/http2_idle_test.odin |
| `H2_Server_Config` | `response_min_rate`, `response_rate_grace` | absent: the write stall timer alone, which any octet cleared | **new** (plan 082): zero `H2_DEFAULT_BODY_MIN_RATE` (500 B/s) and `H2_DEFAULT_BODY_RATE_GRACE` (20 s), a negative rate is off; the connection closes with `.Timeout` once its output falls below the rate | **yes**: a client that reads a response slower than 500 B/s for 20 s of refused writes loses the connection | tests/e2e/async/http2_output_rate_test.odin |
| `H2_Server_Config`, `H2_Client_Config` | `settings_timeout` | the SETTINGS acknowledgement only | **behaviour** (plan 082): also bounds a frame or header block the peer began (not a DATA payload) | **yes**: a frame trickled for longer fails the connection with `.Timeout` | tests/e2e/async/http2_idle_test.odin |
| `H2_Limits` | `data_frame_min_bytes` | absent: a DATA frame as small as the open window | **new**: zero `http2.DATA_FRAME_MIN` (1 KiB), 1 sends whatever the window allows, at most 16384 (`data_frame_min_effective`); a stream whose open window is below min(it, the queued body) waits for credit (CVE-2019-9511) | **yes**: a peer that keeps a stream's window below 1 KiB gets no DATA until it grants more | tests/unit/http/v2/send_test.odin, tests/unit/http/v2/types_test.odin |
| `H2_Limits` | `unproductive_frames` | WINDOW_UPDATE spent a token only for a closed stream | **behaviour**: WINDOW_UPDATE for stream 0 or an open stream is free up to 5, 2 per stream opened and 20 per DATA frame sent (`http2.WINDOW_UPDATE_FREE`, `WINDOW_UPDATE_PER_STREAM`, `WINDOW_UPDATE_PER_DATA_FRAME`); past it each spends a token | **yes**: a WINDOW_UPDATE flood with no DATA to return ends with ENHANCE_YOUR_CALM | tests/unit/http/v2/receive_test.odin |
| `H2_Server_Config` | `response_idle_timeout` | restarted when the stream's held chunks and frames fell | **behaviour**: also restarted when more of the body is framed (`http2.Stream_Output.data_sent`); a WINDOW_UPDATE that lets no octet out does not restart it | **yes**: a client granting less than a chunk at a time is no longer reset while octets leave; one keeping the window below `data_frame_min_bytes` is reset at the timeout | tests/e2e/async/http2_response_idle_test.odin |
| `H2_Limits` | `stream_receive_window_bytes` | absent: SETTINGS_INITIAL_WINDOW_SIZE was the connection window | **new** (plan 079): zero `http2.STREAM_RECEIVE_WINDOW` (64 KiB), at most the connection budget (`receive_window_effective`) | **yes**: a stream starts at 64 KiB | tests/unit/http/v2/receive_test.odin |
| `H2_Limits` | `stream_receive_window_max_bytes` | absent | **new** (plan 079): zero a quarter of the connection budget, at least the stream window; a stream grows to it while read (each read grants as many octets more) | **yes**: server streams grow to 256 KiB, client streams to 4 MiB | tests/unit/http/v2/receive_test.odin |
| `H2_Limits` | `receive_window_bytes`, `retained_body_bytes` | the connection's and every stream's window | the connection's receive budget, fixed: never raised, never below 65535 (a `retained_body_bytes` below it does not lower it), and what its streams hold unread together never passes it; what their buffers allocate passes the unread octets by at most `http2.receive_buffer_slack` (about 1.6 MiB in all for a 1 MiB budget and 100 streams). `H2_CLIENT_DEFAULT_LIMITS` sets both to 16 MiB (was 256 KiB retained, 1 MiB window). `retained_body_bytes` also bounds the send pool: the server and client facades refuse a limit set (`h2_limits_send_pool_valid`) whose `retained_body_bytes` is below `frame_payload_bytes`, since no body chunk would fit | **yes** for the client: 16 MiB of response body per connection | tests/unit/http2_client_test.odin, tests/unit/http2_server_test.odin, tests/unit/http/v2/receive_buffer_test.odin |

### 5.5 HTTP/3

| Struct | Field | Old | New | Behaviour | Tests, docs |
| --- | --- | --- | --- | --- | --- |
| `H3_Server_Config` | `max_request_body` | `int`, zero = the capsule's 64 KiB (src/http/v3/application.odin:531-536, 567-571), undocumented | `max_request_body_bytes: i64`, zero per D2, at most `HTTP_MAX_BODY_SIZE` | rename, type; D2 | src/http3.odin:964, 985; tests/unit/http3_test.odin:40, 51, 61; tests/e2e/async/http3_client_test.odin:223 |
| `H3_Server_Config` | `handshake_timeout`, `request_timeout` | zero = 30 s, undocumented | "Zero is `H3_DEFAULT_TIMEOUT`." | none | - |
| `H3_Server_Config` | `max_connections`, `max_request_fields`, `max_request_field_bytes` | zero = capsule defaults, named only in the struct comment | "Zero is `H3_DEFAULT_CONNECTIONS` (32) / `H3_DEFAULT_REQUEST_FIELDS` (128) / `H3_DEFAULT_REQUEST_FIELD_BYTES` (16 KiB)." | none | - |
| `H3_Server_Config` | `max_request_streams` | absent: 16 request streams at once (`http3.SERVER_REQUEST_STREAM_LIMIT`), 32 capsule slots (`LIVE_STREAMS`) | **new** `int` (D2-18): request streams a client may have open at once on one connection (initial_max_streams_bidi), and handlers started and not finished per connection; zero is `H3_DEFAULT_REQUEST_STREAMS` (100, RFC 9114 section 6.1), at most `H3_MAX_REQUEST_STREAMS` (128), negative or above it `.Invalid_Config`. Passed to `Live_Config.max_request_streams`; the capsule keeps a slot for every stream at the largest setting (`LIVE_STREAMS` 144) and `quic.CONNECTION_STREAMS` grows from 40 to 152 records | **yes**: a browser gets 100 parallel requests instead of 16; each connection (`http3.Live`, `http3.Client`) is about 150 KiB larger | tests/integration/http/v3/internal/abuse_test.odin, tests/unit/http/v3/server_test.odin, tests/unit/http3_test.odin |
| `H3_Server_Config` | `max_connections_per_address` | zero = no per-address limit | unchanged, documented as a count bounded by `max_connections` (R1 covers sizes) | none | - |
| `H3_Server_Config` | `request_idle_timeout` | absent: a connection with no request stayed open while any packet arrived | **new** `time.Duration` (plan 081): a connection with no open request is closed after this long (GOAWAY, H3_NO_ERROR), PINGs or not; zero is the idle timeout, negative off. Passed to `Live_Config.request_idle_timeout` | **yes**: a quiet connection closes after 30 s by default | tests/integration/http/v3/internal/abuse_test.odin |
| `H3_Server_Config` | `response_min_rate`, `response_rate_grace` | absent: with phases off nothing bounded a response the client did not read | **new** (plan 081): a response must average `response_min_rate` octets a second once measured for `response_rate_grace` (only while the transport refuses its octets, or holds its unacknowledged tail; credit banked for one grace period at most), or it is reset; zero is `H3_DEFAULT_RESPONSE_MIN_RATE` (500) and `H3_DEFAULT_RESPONSE_RATE_GRACE` (20 s), a negative rate turns it off; a negative grace is `.Invalid_Config`. Per response: `h3_response_min_rate` | **yes**: an unread response is reset after 20 s | tests/integration/http/v3/internal/abuse_test.odin, tests/unit/http3_test.odin |
| `H3_Server_Config` | `unproductive_frames`, `unproductive_refill` | absent: resets were free | **new** (plan 081): the per-connection glitch budget (burst, tokens a second); zero is `H3_DEFAULT_UNPRODUCTIVE_FRAMES` (200) and `H3_DEFAULT_UNPRODUCTIVE_REFILL` (50), a negative burst turns it off, a negative refill or one over a million a second is `.Invalid_Config`; exhausted, the connection closes with H3_EXCESSIVE_LOAD. With it, `max_request_streams` handlers started and not finished per connection (`H3_CONNECTION_HANDLERS`, 16 then; 100 by default since D2-18) | **yes**: Rapid Reset closes the connection | tests/integration/http/v3/internal/abuse_test.odin, tests/unit/http3_test.odin |
| `H3_Server_Config` | `retry_above` | used only with `retry`: zero challenged every connection, a positive value only above that many held | with `retry` unchanged, and a full table always challenges; **without `retry`** (plan 081) the listener makes a random token key of its own and challenges while its table is full or unvalidated handshakes hold more than half of it; negative turns that off (refused with `retry`) | **yes**: a default listener under an Initial flood answers Retry | tests/integration/http/v3/internal/abuse_test.odin |
| `H3_Server_Config` | `receive_buffer_bytes` | absent: the socket kept the system's UDP receive buffer (about 208 KiB on Linux) | **new** `int` (plan 073 B): zero is `H3_DEFAULT_RECEIVE_BUFFER_BYTES` (4 MiB), `H3_RECEIVE_BUFFER_OFF` keeps the system's, other negatives and values over `H3_MAX_RECEIVE_BUFFER_BYTES` (1 GiB) are `.Invalid_Config`; the capsule's `Live_Config.receive_buffer_bytes` takes the same values (`LISTENER_RECEIVE_BUFFER*`). Best effort: the system caps the request (`net.core.rmem_max` on Linux) and a refused `setsockopt` is no error | **yes**: a zero config now asks for 4 MiB | tests/integration/http/v3/internal/receive_buffer_test.odin, tests/unit/http3_test.odin |
| `H3_Pool_Config` | `max_response_bytes` | `int`, **zero = no limit** (capsule src/http/v3/application.odin:127) | `max_response_body_bytes: i64`, zero `HTTP_DEFAULT_MAX_BODY_SIZE`, at most `HTTP_MAX_BODY_SIZE` | **yes**: a zero config now refuses a response over 8 MiB with `.Capacity` | src/http3_client.odin:191, 313, 1505; tests/unit/http3_client_test.odin:17; surf src/origin.odin:228 (sets `HTTP_MAX_BODY_SIZE`, unaffected in value); docs/migration.md:365 |
| `H3_Pool_Config` | `max_decoded_bytes` | absent: decoded bound = `max_response_bytes`, or 64 MiB (`BODY_DECODER_DEFAULT_LIMIT`) at zero (http3_client.odin:1505-1509) | **new** `i64`, zero = `max_response_body_bytes` | at zero, 64 MiB becomes 8 MiB | section 6.2 |
| `H3_Pool_Config` | `allocator` | absent; `h3_pool_init(p, config, allocator := context.allocator)` parameter | **new** field "Zero is context.allocator at h3_pool_init."; the parameter is removed (R4) | signature | api/async.txt:401; every `h3_pool_init` call: tests/e2e/consumer/consumer_test.odin:334, tests/e2e/async/client_test.odin:278, 692, tests/e2e/async/server_test.odin:836, tests/e2e/async/websocket_test.odin:1277, tests/e2e/async/http3_client_test.odin:229, 278, 327, 507, 548, 593, 632, 633, tests/unit/http3_client_test.odin:16-31, 227, 301, 396; surf src/origin.odin:231; docs/naming.md:228 (name kept) |
| `H3_Pool_Config` | `max_lanes` | "zero: 4" | "Zero is `H3_DEFAULT_LANES`." | none | - |
| `H3_Pool_Config` | `idle` (which lane a request reuses) | a lane quiet for its negotiated idle timeout less the peer's `max_ack_delay` (25 ms) was given a new request; when the server had already let it go (its idle timer runs a one-way delay ahead of the client's, more on a loaded host) nothing answered and the request failed with `.Deadline` ("idle timeout") once the lane's own timer ran out | unchanged field; a lane quiet for the negotiated idle timeout, min(ours, the peer's), **less one PTO** is retired and the request opens a new one (RFC 9000 section 10.1.2; quic-go and Go's x/net/quic send a PING at half the timeout instead, and the pool sends no keep-alives). A request whose reused lane is lost (its idle timer, a stateless reset) before any response octet and before the server acknowledged any of it is sent once more on a new lane: always when it never left, otherwise for an idempotent method with a body that can be sent again (`http3.Client_Result.retried`; through the root client `H3_Failure_Detail.lane_lost`, retried by `client_h3_retry` as a rejected request is). A request the server acknowledged or answered is not sent again | **yes**: lanes are reused for a shorter quiet time, and such a request now succeeds instead of failing after the lane's idle timeout | tests/integration/http/v3/internal/e2e_idle_reuse_test.odin, tests/unit/http/v3/client_test.odin, tests/unit/client_test.odin, tests/unit/http3_client_test.odin, tests/unit/quic/stream_test.odin |
| `H3_Pool_Config` | `receive_buffer_bytes` | absent: each lane's socket kept the system's UDP receive buffer (about 208 KiB on Linux) | **new** `int` (plan 075): the listener's values, zero is `H3_DEFAULT_RECEIVE_BUFFER_BYTES` (4 MiB), `H3_RECEIVE_BUFFER_OFF` keeps the system's, other negatives and values over `H3_MAX_RECEIVE_BUFFER_BYTES` (1 GiB) are `.Invalid_Config` at `h3_pool_init`; passed to the capsule's `Pool_Config.receive_buffer_bytes`, which replaces `Client_Request.receive_buffer_bytes` when a lane opens (`RECEIVE_BUFFER*`, aliases of `LISTENER_RECEIVE_BUFFER*`). Best effort as the listener's | **yes**: a zero config now asks for 4 MiB per lane | tests/integration/http/v3/internal/receive_buffer_test.odin, tests/unit/http3_client_test.odin |

### 5.6 WebSocket

| Struct | Field | Old | New | Behaviour | Tests, docs |
| --- | --- | --- | --- | --- | --- |
| `WS_Session_Config` | sizes | defaults inline ("64 KiB and 1 MiB") | "Zero is `WS_DEFAULT_FRAME_BYTES`." etc. (constants exist) | none | - |
| `WS_Session_Config` | timeouts | literal defaults | section 3 | none | - |
| `WS_Session_Config` | `ping_interval` | negative = off | `WS_PING_OFF` = off; other negatives `.Invalid_Config` | **yes** for negatives other than -1 | tests/unit/websocket_test.odin:175-176, 488; tests/e2e/async/websocket_test.odin:1103, 1106, 1346, 1349 (all use -1, unchanged in value); surf src/websocket_async.odin:842 passes its own value through (surf validates it at 228; a negative there would now be refused) |
| `WS_Session_Config` | `max_fragments` | at most 65536 | zero still `WS_DEFAULT_FRAGMENTS` (1024), the flood guard; at most `max(65536, max_message_bytes)`, larger is `.Invalid_Config` at `ws_session_config_resolve` (every `ws_accept_*`, `ws_connect_*` and `ws_dial_*` session goes through it). The count is a counter: nothing is allocated per fragment | **yes**: a config above 65536 that was refused is valid when `max_message_bytes` reaches it | tests/unit/websocket_test.odin (`ws_config_defaults_and_bounds`, `ws_session_many_fragments`) |
| `WS_Session_Config` | `max_output_messages` | absent: only `max_output_bytes` bounded the queue, so an empty message (no byte) grew it without bound, and each written message shifted the rest down (`ordered_remove`) | **new** `int`: messages queued and not yet written. Zero is `WS_DEFAULT_OUTPUT_MESSAGES` (256: 256 entries of 32 bytes reserve 8 KiB per session at `ws_session_init`, and below 4 KiB a message, 1 MiB / 256, reaches it before the byte bound); at most `WS_MAX_OUTPUT_MESSAGES` (65536), larger or negative is `.Invalid_Config`. Past it `ws_session_message_send` returns `.Pending` and `on_writable` fires once a message was written. The queue is a ring reserved at init: writing a message is O(1) | **yes**: a sender with 256 messages queued gets `.Pending` | tests/unit/websocket_test.odin (`ws_output_queue_bounds_its_messages`, `ws_config_defaults_and_bounds`) |
| `WS_Session_Config` | `allocator` (through `ws_accept`) | zero was `context.allocator` at `ws_session_init`, the heap in a handler: the session's buffers and queued messages bypassed `Server_Config.allocator` and the `memory_limit` gauge | zero is `Server_Config.allocator`, counted on the server's gauge | none | tests/e2e/async/server_test.odin (`server_websocket_sessions_allocate_from_the_server`) |
| `WS_Dial_Config` | `dial.tls.alpn` | overwritten | rejected (section 4) | **yes** | new test |

### 5.7 Unified server and client

| Struct | Field | Old | New | Behaviour | Tests, docs |
| --- | --- | --- | --- | --- | --- |
| `Server_Config` | nested fields | section 4 | section 4 | **yes** (rejections) | tests/unit/server_test.odin:31-32 (expects the overwrite: becomes a rejection test plus a pass-through test), 219-222 (unchanged) |
| `Server_Config` | `http1.allocator` | - | derived default | none | - |
| `Server_Config` | `max_encoders` | absent: the handlers' encoders were uncapped | **new** `int`, zero `CODING_DEFAULT_MAX_ENCODERS` (16), `SERVER_ENCODERS_OFF` off, any other negative `.Invalid_Config` (plan 100); the server owns a `Coding_Limit` of that size and `request_coding_limit(r)` hands it to the handler (nil when off), which passes it to `coding_encode_smaller` or `Body_Encoder_Config.limit` and sends the body unencoded when refused | **new**: the server does not encode responses itself (content coding is the host's), so the cap counts what its handlers encode through it | tests/unit/server_test.odin, tests/e2e/async/server_test.odin |
| `Server_Config` | `max_connections_per_address` | absent | **new** `int` (plan 082): zero no per-address limit (the default: a server behind a proxy sees one address), negative `.Invalid_Config`; the key is the whole address, as `H3_Server_Config.max_connections_per_address`'s; a connection over it is closed at accept | none at zero | tests/e2e/async/server_limit_test.odin, tests/unit/server_test.odin |
| `Server_Config` | `max_connections` | zero was the runtime's task capacity; past it a newcomer was accepted and closed | zero is the task capacity or what the connection share of the memory plan holds (each connection's record from 20% of what the workers leave of `memory_limit`, its TLS state, 10,624 B, and with HTTP/2 its heap, `h2_server_heap_bytes` (45,120 B over TLS at the defaults), carved before that share, `server_memory_connections`), whichever is less; an explicit value past the share is `.Invalid_Config` at `server_begin`, never lowered, and `server_memory_required(shape)` with `shape.connections` set to it is the `memory_limit` that value needs; negative `.Invalid_Config`; past it a newcomer waits in the listen queue | **yes** (plan 148) | tests/unit/memory_test.odin, tests/e2e/async/server_memory_test.odin |
| `Server_Config` | `connection_limits` zero | a child that admits nothing | no child (section 2) | **yes** | new test |
| `Server_Config` | `max_handshakes` | absent: no cap on TLS handshakes in progress | **new** `int`: zero `SERVER_DEFAULT_HANDSHAKES` (128), `SERVER_HANDSHAKES_OFF` off, any other negative `.Invalid_Config` (plan 100); at it the server stops accepting TCP connections, which wait in the listen queue until a slot is given back, and a new HTTP/3 Initial is refused (HTTP/3 shares the cap through `http3.handshake_admit`, section 4), unless a TCP handshake has waited on its client for `SERVER_HANDSHAKE_EVICT_QUIET` (1 s), counted from its first wait with no complete TLS record read, and is still waiting: that connection is closed and the newcomer takes its slot (time spent queued behind busy workers is not counted); a client that sent a complete TLS record and then stalls is never evicted and holds its slot, and with the cap full the accept, until `tls.handshake_timeout` (10 s by default, counted from when the server starts the connection, after any wait in the listen queue or parked) ends it, so lowering `handshake_timeout` bounds how long stalled clients can hold the accept; cleartext and established connections hold no slot | **yes**: at most 128 handshakes at once by default | tests/unit/server_test.odin; tests/e2e/async/server_limit_test.odin (`server_holds_a_tls_burst_past_the_handshake_cap_in_the_listen_queue`, `server_evicts_silent_handshakes_holding_the_cap_for_a_held_newcomer`, `server_serves_a_held_newcomer_once_stalled_handshakes_time_out`) |
| `Server_Config` | `memory_limit` | absent | **new** `i64` (plan 148: zero is three quarters of the machine's least bound, cgroup, rlimits or physical memory, or the build's `ASYNC_MEMORY_LIMIT`; its pools planned, reserved and prefaulted at `server_begin`; `.Invalid_Config` below the least plan or past the machine; at or above the least plan the pools scale down with the limit, and a zero `max_connections` is what 20% of the rest holds; the least plan is `server_memory_required(shape)`, over TLS with HTTP/1.1 and HTTP/2 at default limits `W × 524,571 + 100 × max(⌈233,472 × (W + 1) / 15⌉, ⌈614,464 / 5⌉)`, 12.2 MiB at one worker, 13.7 MiB at four), negative `.Invalid_Config`; counts the uncharged gauge (TLS, Stream staging, an unmanaged HTTP/2 connection, HTTP/3) plus the root scope's used bytes when `scope` is managed; at 95% each admission sheds up to two idle TCP connections (`SERVER_LOAD_SHED_BATCH`), the longest open first, at 98% a new TCP socket is closed and a new HTTP/3 Initial refused; requests and handshakes under way finish | none at zero | tests/unit/server_test.odin |
| `Server_Config` | (no field) accepted TCP sockets | the system's send buffer | each accepted socket asks for a 512 KiB send buffer (`SERVER_SEND_BUFFER`) before it is served; a refused request keeps the system's | **yes**: Linux doubles and locks it (about 1 MiB), so a peer reading 110 KiB/s is writable again inside the default 5 s HTTP/1.1 write stall window (one slower than about 70 KiB/s may still pass it) | tests/unit/server_test.odin |
| `Client_Config`, `H1_Exchange_Config`, `H2_Client_Config`, `H3_Pool_Config` | `body_idle_timeout` | absent: a body that stalled after its head was bounded only by the exchange's own deadline (none by default once the head arrived) | **new** `time.Duration` (D5a, section 3): zero `CLIENT_DEFAULT_BODY_IDLE_TIMEOUT` (30 s), `CLIENT_BODY_IDLE_OFF` off | **yes**: a body silent for 30 s while the caller reads fails with `.Deadline_Exceeded` | tests/e2e/async/client_idle_test.odin, tests/unit/client_test.odin, tests/unit/http1_client_test.odin, tests/unit/http2_client_test.odin, tests/unit/http3_client_test.odin |
| `Server_Config`, `H1_Server_Config`, `H2_Server_Config`, `H3_Server_Config`, `Client_Config` | `max_connection_duration` | absent: a connection lived until it was idle, failed or shut down | **new** `time.Duration` (D5b, section 3): zero off, negative `.Invalid_Config`; the server's is the derived default of its three protocols' (section 4) | none at zero | tests/e2e/async/connection_duration_test.odin, tests/unit/server_test.odin, tests/unit/client_test.odin, tests/unit/http1_server_test.odin, tests/unit/http2_server_test.odin, tests/unit/http3_test.odin, tests/unit/http/v3/transport_test.odin |
| `Server_Config`, `H2_Server_Config`, `H3_Server_Config` (and `http3.Live_Config`) | `no_continue` | absent: HTTP/2 and HTTP/3 always sent 100 (Continue) to a request with `expect: 100-continue`; only `H1_Server_Config.no_continue` turned it off | **new** `bool`, as `H1_Server_Config.no_continue`: true never sends the 100. `Server_Config.no_continue` sets the three protocols' (section 4) | none at zero | tests/unit/server_test.odin, tests/unit/http3_test.odin, tests/unit/http/v3/application_test.odin, tests/e2e/async/http2_server_test.odin, tests/e2e/async/server_test.odin |
| `Client_Config` | `max_queued` | absent: a request that found no free HTTP/2 stream and no idle HTTP/1.1 connection waited until its deadline, in a queue with no bound | **new** `int` (D2-4): zero `CLIENT_DEFAULT_MAX_QUEUED` (1024, Envoy's `max_pending_requests`), negative `.Invalid_Config`; a request that would wait while `max_queued` already do is refused by `client_exchange_begin` with `.Capacity`. A request a retry or an HTTP/3 fallback queues again was admitted before and is not refused. HTTP/3 exchanges go to `h3_pool` and do not count; the pool has no queue, so one that finds every lane held is refused by `client_exchange_begin` with `.Capacity` too (a GET or HEAD without a body falls back to TCP instead) | **yes**: the 1025th waiting request is refused | tests/unit/client_test.odin, tests/e2e/async/client_test.odin |
| `Client_Config` | nested fields | section 4 | section 4 | **yes** (rejections) | tests/unit/client_test.odin:12-17 (passes a `dial.deadline` and expects it cleared: becomes `.Invalid_Config`); tests/e2e/async/client_test.odin:767-790 (`client_dials_with_fresh_dns_ids` passes `dns_ids` and checks that two dials send different IDs: kept, D1); surf src/origin.odin:146 |

## 6. Additions

### 6.1 `H2_Server_Config.max_request_body_bytes`

Today an HTTP/2 request body has no size limit at the facade (only the
engine's retained-buffer limits in `H2_Limits`, which bound what is held
unread, not the total), so the unified server bounds request bodies on
HTTP/1.1 and HTTP/3 but not on HTTP/2.

Enforced in the facade, no capsule change:

1. **Declared too large.** At the request's HEADERS (`h2_server_open`,
   http2_server.odin:2216-2219), a `content-length` above the limit: the
   handler is never called. The facade answers `413` (HEADERS with
   END_STREAM) and, since the peer may still be sending, then resets the
   stream with `NO_ERROR` (RFC 9113 section 8.1: a server may answer before
   the request is complete and reset with NO_ERROR). The connection lives on.
   This mirrors HTTP/1.1, which answers 413 before the handler
   (http1_server.odin:821-824).
2. **Received too much** (no `content-length`, the handler already runs). At
   the DATA event that crosses the limit (`h2_server_event`, the
   `Data_Event` case, http2_server.odin:2137), the facade releases the DATA
   (flow-control credit returned), records the request's reason
   `{kind = .Capacity}` (docs/errors.md row 7) with `Body_Oversized` as the
   protocol detail, and resets the stream: `413` then `NO_ERROR` if no
   response head was committed, otherwise `RST_STREAM(CANCEL)`. The handler's
   next `h2_request_read` returns `.Capacity` (the existing `st.reason` path,
   http2_server.odin:2060), and `request_failure` on the unified server
   returns the same.
3. `content-length` larger than the bytes then sent, or the reverse, stays
   the engine's protocol error (unchanged).

Decided (D3): case 2 answers 413 when no head was committed.

Tests (fail first): a declared body over the limit gets 413 and the handler
count stays zero; a body without `content-length` crossing the limit makes
`h2_request_read` return `.Capacity` and the peer sees 413 (or the reset);
the unified server enforces `http2.max_request_body_bytes`.

### 6.2 `max_decoded_bytes` on the H2 and H3 clients

The plan assumed the H2 and H3 clients decode without a decoded-size bound.
**At b20905e both are bounded, just not separately:** the H2 client passes
`max_body_bytes` as both `max_encoded_bytes` and `max_decoded_bytes`
(http2_client.odin:1420-1421); the H3 client passes `max_response_bytes`
as both, which at zero falls to the decoder's own 64 MiB default
(http3_client.odin:1505-1509, coding.odin `BODY_DECODER_DEFAULT_LIMIT`).

Addition: `max_decoded_bytes: i64` on `H2_Client_Config` and `H3_Pool_Config`,
zero = `max_response_body_bytes`, as `H1_Exchange_Config` has it. Over it,
`*_exchange_read` fails with `.Capacity` and `decode = .Decoded_Limit`
(docs/errors.md 6.3:426 split). The unified `Client_Config` reaches them
through `http1`, `http2` and the pool. Tests (fail first): a gzip body whose
decoded size is above `max_decoded_bytes` but whose encoded size is below
`max_response_body_bytes` fails with `.Capacity` on H2 and H3.

### 6.3 Allocators

| Config | What the facade allocates today, and from where | Change |
| --- | --- | --- |
| `H1_Server_Config` | `context.allocator` at `h1_server_begin` (`_backing`, http1_server.odin:284) backs the connection's budget tree: the head input buffer (`H1_HEAD_START_BYTES`, doubled up to `max_head_bytes` for a longer head and returned to its start size after the request), a chunked body's staging buffer (`max_head_bytes`, held by that request alone) and the response head buffer (`H1_OUT_START_BYTES`, `HTTP_MAX_HEADER_SIZE` for a request whose response head needs it), each request's header array (806) and the request operation scope's binding (795). The unified server's connection runs on a task, so this is the context of the connection task's first resume | **add** `allocator`, zero = context.allocator at `h1_server_begin`; in `Server_Config`, a derived default from `Server_Config.allocator` (as http2/http3 already do) |
| `H3_Pool_Config` | the `allocator` parameter of `h3_pool_init` (http3_client.odin:184): the capsule pool's lanes (195), each exchange's upload and response buffers (293-294), heads, trailers, field storage (527-528, 1554-1555), tunnels (749), decoders (1510). Used from every task that runs on the pool, so it must be thread-safe | **move** into the config (R4); the parameter goes |
| others | already have `allocator` | wording (R3) only |

### 6.4 Temporary allocations (`Config.temp_bytes`)

`Config` (the runtime's, `rt.Config`) gains `temp_bytes`. Each worker's `context.temp_allocator` in a task callback (resume, `on_cancel`, `on_done`) is a fixed arena of that many bytes, taken from `Config.allocator` at `init` and emptied when each callback returns; an allocation past it fails with `.Out_Of_Memory`. Zero is `DEFAULT_TEMP_BYTES` (64 KiB), negative is `.Invalid_Config`. Before, a callback got the fork's default temp allocator, which takes 4 MiB per thread on first use, grows, and was never emptied by the runtime. The library itself takes nothing from it on a task: the one use, the URL `ws_connect_h3` built, comes from the pool's allocator. An offload job keeps its own temp arena, charged to the job. Tests: tests/unit/runtime/scheduler_test.odin.

## 7. What consumers use

Read-only inventory at b20905e of `~/dev/projects/surf` and
`~/dev/projects/saba` (no edits).

**Saba** uses none of the sixteen structs: it imports `shared:async` for the
runtime and capsules, and its `max_request_body`, `connection_limits`,
`enable_connect_protocol` and `max_body_bytes` hits are its own types and the
`http/v3` and `http/exchange` capsules (src/core/http3.odin:195-207,
src/core/response.odin:227, src/core/content_coding.odin:791-808), which this
plan does not touch. Nothing for Saba to change.

**surf** must change, when it bumps its pin:

| surf site | Today | After |
| --- | --- | --- |
| src/origin.odin:146 | `Client_Config.dial.dns_ids = o.dns_ids[:]` (ignored by the client) | nothing (D1: ignored, as today). The IDs are unused and may go |
| src/origin.odin:151-152 | `http1/http2 = {max_body_bytes = limit, ...}` | `max_response_body_bytes = i64(limit)` |
| src/origin.odin:225-231 | `H3_Pool_Config{max_response_bytes = HTTP_MAX_BODY_SIZE}`, `h3_pool_init(pool, config, s.allocator)` | `max_response_body_bytes = HTTP_MAX_BODY_SIZE, allocator = s.allocator`; `h3_pool_init(pool, config)` |
| src/websocket_async.odin:773-842 | `Dial_Config` with `dns_ids` for `ws_dial_begin` (kept: the WS dial uses them), no `tls.alpn` (fine), `ping_interval` passed through | nothing, unless surf passes a negative `ping_interval` other than -1 |
| tests/support/site/site.odin:96-100 | `Server_Config{endpoint, tls = {store}, protocols, quic_port}` | nothing |

`docs/migration.md` gets a "Config rules (plan 037)" table with these rows
(step 3).

## 8. Decisions (step 1 review)

Decided by the reviewer on b40795d:

- **D1. Reject** every row marked *reject* in section 4, including
  `Client_Config.http1.deadline`, **except `Client_Config.dial.dns_ids`**,
  which stays *ignored, documented as derived*: every dial draws fresh query
  IDs, so a value given there has nothing to override, and rejecting it would
  break surf (src/origin.odin:146) for no safety gain. A test asserts that a
  client given `dns_ids` still dials with fresh IDs.
- **D2.** `H3_Server_Config.max_request_body_bytes` zero stays 64 KiB, named
  `H3_DEFAULT_REQUEST_BODY_BYTES`; R2 lists it as the one exception (the
  capsule buffers each request body whole).
- **D3.** An HTTP/2 body over the limit mid-stream: `413` then
  `RST_STREAM(NO_ERROR)` when no response head was committed, `CANCEL` once
  one was. The handler sees `.Capacity`.
- **D4.** `Body_Encoder_Config.max_output` zero stays unlimited, a documented
  exception in R1: the output is bounded by input the caller supplies.
- **D5.** The coding configs keep the process heap as their zero allocator, an
  exception written in R4.
- **D6.** Zero `Budget_Limits` shares the parent; a managed H1 server with
  zero limits gets a failing-first test.
- **D7.** `H2_*.limits` is a plain `H2_Limits`; `{}` means the defaults.
- **D8.** Every named default is a public constant (owner rule: nothing is
  private).

The HTTP/2 scope change (`scope` is the parent, plus `connection_limits` and
`request_limits`) and the unified server no longer creating the HTTP/2
connection child are approved.

## 9. Step 2 commits

One commit per area, each `feat!:` with a `BREAKING CHANGE:` footer naming
its renamed or re-meant fields: transport/dial/accept (wording, constants),
coding (`i64` limits, D4, D5), HTTP/1.1 (rename, zero limits, allocator),
HTTP/2 (rename, server body limit, decoded bound, scope, limits), HTTP/3
(renames, pool zero, decoded bound, allocator), websocket (constants,
`WS_PING_OFF`, ALPN rejection), unified server and client (section 4). Tests
that must fail first: H2 server body limit (6.1, both cases); H3 pool zero no
longer unlimited; each rejection in section 4; the H2 and H3 decoded bounds
(6.2); zero `Budget_Limits` on a managed H1 server (D6).

## 10. How plan 037 applied it

Applied in one commit per area on top of b20905e. Where the result differs
from sections 1-9 or adds to them:

- **Accept.** One `ACCEPT_DEFAULT_TIMEOUT` became four constants
  (`ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT`, `ACCEPT_DEFAULT_CLOSE_TIMEOUT`,
  `ACCEPT_DEFAULT_MAX_OWNED_BYTES`, `ACCEPT_DEFAULT_HANDSHAKE_RECORDS`),
  because the TLS server's close default is one second, not the ten the field
  documented. The facade fills each zero itself, so the constants are what
  runs. Negative sizes are now refused.
- **Constants.** Besides the ones section 3 names: `SERVER_DEFAULT_BACKLOG`,
  `WS_DEFAULT_OUTPUT_BYTES`, `WS_DEFAULT_FRAGMENTS`, and
  `H1_DEFAULT_INFORMATIONAL` and `H2_DEFAULT_INGRESS`, which were private.
  The H3 listener's constants alias the capsule's
  (`http3.LISTENER_CONNECTIONS`, `REQUEST_FIELDS`, `REQUEST_FIELD_BYTES`,
  `DEFAULT_POOL_LANES`), and the facade now fills those zeros itself.
- **HTTP/2 scopes.** The shared driver opens the connection's child (with
  `connection_limits`) and releases it with the engine, for both roles; a
  request's scope is a child of that effective scope. With nonzero
  `connection_limits`, the stream allowance comes from them rather than from
  a snapshot of `scope`.
- **HTTP/2 body limit.** As 6.1 and D3. It is not applied to extended
  CONNECT: a declared length is ignored when `:protocol` is set, and DATA
  stops being counted once a tunnel is attached (what arrives before the
  tunnel is accepted still counts). `h2_respond` on an oversized request
  returns its `.Capacity`.
- **HTTP/2 decoded bound.** At zero it is `max_response_body_bytes`, which is
  what the client already used, so only an explicit value changes anything.
- **Unified server.** `http1.allocator` is now a derived default from
  `Server_Config.allocator`, like `http2` and `http3`.
- **Tests.** The e2e HTTP/3 test server answers with an exchange allowing
  `HTTP_MAX_BODY_SIZE`, so a client's own limit is what the pool test meets.
  The client unit test that passed a `dial.deadline` now expects it refused.
  `client_dials_with_fresh_dns_ids` is unchanged and covers D1.
- **API snapshot.** The diff from b20905e is 27 new constants plus
  `h3_pool_init` losing its allocator parameter. Field renames do not show
  there: they are listed in docs/migration.md, "Config rules (plan 037)".

## 11. Stable configs before v1 (plan 100)

The configs v1 promises (`Server_Config`, `Client_Config`, `Dial_Config`, `Stream_Config`, `Accept_TLS_Config`, `WS_Session_Config`, `Offload_Config`, `Body_Encoder_Config`, `Body_Decoder_Config`, `Exchange_Config`) were checked against R2, R3 and R6. Changed: `SERVER_HANDSHAKES_OFF` and `SERVER_ENCODERS_OFF` (other negatives `.Invalid_Config`), `Dial_Config.address_policy_user`, the four `*_DEFAULT_*` renames, `Offload_Config`'s field docs, and `Exchange_Config` (`max_response_body_bytes`, a "Zero is X." comment per field, `EXCHANGE_DEFAULT_CHUNK_CAPACITY` and `EXCHANGE_DEFAULT_MAX_RETAINED_BYTES`; `max_header_bytes` and `max_headers` bound the response's header fields, not a head, so no R2 row renames them). Kept: `Stream_Config.lifetime` (R2 above). Open: the per-protocol configs nested in `Server_Config` (`H1_`, `H2_` and `H3_Server_Config`, whose rate and timeout fields still take a bare negative as off) are opaque in the v1 snapshot, so their field shapes are deferred.
