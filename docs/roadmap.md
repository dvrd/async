# Decided, not built

The December 2026 coverage audit compared async's tests with Go's standard library and x/net, Cowboy and Gun, Envoy and quic-go. Everything it found that was a correctness or interoperability defect was fixed ([migration.md](migration.md) lists those changes). The capabilities below are additive features that the references have and async does not. Each entry records the decision the owner took (2026-12) and when it would be built. Until then a host that needs one builds it on its side, or asks for it.

Each entry gives what async does today, the decision in the owner's words, what the references do, a size (S about a day, M a few days, L a week or more) and the condition that would start the work. The ids (`D2-n`) are the audit's decision numbers.

## HTTP/1.1

Items that change the unified server (`Server`) on every protocol are listed here too.

### D2-1 A request watchdog beyond the HTTP/1.1 bound

**Today:** this is split. The bound is built (see [migration.md](migration.md)): an HTTP/1.1 connection whose handler holds a request is watched for a reset (which ends the request) and for the end of the client's side (the response is still written, then the connection closes), and `response_deadline` (`src/server.odin`) is honoured on HTTP/1.1 and HTTP/2 (503 before the head, abort after). On HTTP/3 the call returns nil and changes nothing. The wait for the head is `H3_Server_Config.request_timeout`, and nothing bounds the response after the head. Any further watchdog API is not built.

**Decision (2026-12):** "watch for disconnect while a handler holds a fully read H1 request; response_deadline on HTTP/1.1". Nothing past that bound is planned.

**Elsewhere:**
- Go: a background read cancels `Request.Context`; `WriteTimeout` bounds h1 responses.
- Cowboy: `terminate/3` runs at once on `tcp_closed`.
- Envoy: `stream_idle_timeout` (5 min) and `max_stream_duration`.

**Size:** S. **Build when:** a host needs a server-wide lifetime for held requests that `response_deadline` per request cannot give.

### D2-21 Close the connection after this response

**Today:** this is split. The client half is built: the unified client drops `Connection: close`/`keep-alive` and `Transfer-Encoding: chunked` on HTTP/2 and HTTP/3. A handler still cannot make its response the connection's last: `Connection` is a reserved field (`src/http/http.odin`).

**Decision (2026-12):** "response_close(w) / Response_Head close flag -> Connection: close on h1, GOAWAY after response on h2/h3".

**Elsewhere:**
- Go: honours a handler's `Connection: close` on h1; GOAWAY after the response on h2.
- Cowboy: honours it on h1, strips it on h2.
- Envoy: strips connection headers.

**Size:** S. **Build when:** a Saba handler needs to retire its connection.

### D2-24 1xx responses and 103 Early Hints

**Today:** the server sends only the automatic 100 Continue (`exchange` refuses a status below 200, `src/exchange.odin`); clients skip 1xx heads and drop their fields.

**Decision (2026-12):** "server response_inform(w, status, headers) for 102-199 except 100/101 on h1/h2/h3 (suppressed for HTTP/1.0, refused after final head) AND client visibility of 1xx heads (callback or bounded list)".

**Note:** The unified client's per-request setting goes in `Client_Exchange_Config`; `h2_exchange_begin` and `h3_exchange_begin` gain a config of their own when this is built (they are internal tier).

**Elsewhere:**
- Go: `WriteHeader(1xx)` on every version; client `Got1xxResponse`.
- Cowboy/Gun: `cowboy_req:inform`; `gun_inform`.
- Envoy: proxies 1xx.
- quic-go: sends 103; the client handles 1xx.

**Size:** M. **Build when:** Saba wants to send Early Hints, or surf to show interim responses.

### D2-28 HTTP/1.1 trailers

**Today:** HTTP/1.1 request trailers are parsed, validated and dropped (`request_trailers` returns nil, `src/server.odin`); `response_trailers` works on HTTP/2 only and returns `.Unsupported_Operation` on HTTP/1.1 and HTTP/3 (`src/server.odin`). The HTTP/3 capsule can encode a trailer section; the server facade does not send one. The client does not expose response trailers.

**Decision (2026-12):** "h1 trailers: expose request trailers (server) and response trailers (client); server sends response trailers on chunked responses when request had TE: trailers (dropped for HEAD/length-framed)".

**Elsewhere:**
- Go: `Request.Trailer`, `Response.Trailer`, trailers sent in the last chunk.
- Cowboy/Gun: sends them when the request had `te: trailers`; `gun_trailers`.
- Envoy: drops h1 trailers unless `enable_trailers`.

**Size:** M. **Build when:** Saba serves gRPC-web or checksum trailers over HTTP/1.1.

### D2-41 The peer address on a request

**Today:** `request_peer_identity` (`src/server.odin`) returns the TLS `Peer_Identity` only; the remote address is read for `max_connections_per_address` but not kept for the handler.

**Decision (2026-12):** "request_peer_address(r) -> net.Endpoint on h1/h2/h3".

**Elsewhere:**
- Go: `Request.RemoteAddr`.
- Cowboy: `cowboy_req:peer/1`.
- Envoy: the downstream address is available to filters and logs.

**Size:** S. **Build when:** a handler logs or rate-limits by client address.

## HTTP/2

### D2-16 A second HTTP/2 connection when the first is full

**Today:** at the peer's SETTINGS_MAX_CONCURRENT_STREAMS, extra requests wait on the one connection, including at a limit of 0 (`src/client.odin`, `src/http2_client.odin`). Waiting is the decided default and is pinned; the opt-in second connection is not built.

**Decision (2026-12):** "wait by default and pin it (incl. limit 0); opt-in extra dials capped by h2 max_connections".

**Elsewhere:**
- Go: dials another connection unless `StrictMaxConcurrentStreams`.
- Gun: one connection; requests wait.
- Envoy: the pool opens connections as capacity runs out.

**Size:** M. **Build when:** a Saba upstream with a low stream limit serializes a busy client.

### D2-22 Requests per connection and stream lifetime

**Today:** the HTTP/1.1 server has `max_requests`; the HTTP/2 and HTTP/3 servers (`src/http2_server.odin`, `src/http3.odin`) and the client have `max_connection_duration` but no request count.

**Decision (2026-12):** "max_requests on h2/h3 servers (same name/meaning as h1) AND on the Client config".

**Elsewhere:**
- Go: neither for HTTP/2.
- Cowboy: `max_keepalive` (1000) on h1 only.
- Envoy: `max_requests_per_connection` and `max_stream_duration`, server and client.

**Size:** S. **Build when:** a host rotates connections by count rather than by age.

### D2-66 Host options for `_` field names and obs-text

**Today:** field names with `_`, obs-text bytes in values and proxy-auth fields in HTTP/2 requests are all accepted (`src/http/v2/headers.odin`), which is conformant.

**Decision (2026-12):** "host options: drop/reject '_' field names; reject obs-text (defaults stay accepting)".

**Elsewhere:**
- Go: accepts all three.
- Cowboy: refuses proxy-auth fields on h2.
- Envoy: allows `_` with drop and reject options; rejects obs-text by default.

**Size:** S. **Build when:** Saba bridges fields into a CGI-style environment or forwards to a strict upstream.

### D2-82 RFC 9218 extensible priorities

**Today:** the `priority` field and PRIORITY_UPDATE are ignored, and DATA is sent round-robin on HTTP/2 and HTTP/3 (`src/http/v2/send.odin`, `src/http/v3/application.odin`).

**Decision (2026-12):** "full RFC 9218: urgency buckets 0-7, round-robin among incremental, parse priority field + PRIORITY_UPDATE, h2 and h3 (and QUIC scheduling), send SETTINGS_NO_RFC7540_PRIORITIES=1".

**Note:** The unified client's per-request setting goes in `Client_Exchange_Config`; `h2_exchange_begin` and `h3_exchange_begin` gain a config of their own when this is built (they are internal tier).

**Elsewhere:**
- Go: x/net's RFC 9218 scheduler is the h2 server default.
- Cowboy: no priorities.
- Envoy: forwards the h3 priority header.
- quic-go: honours urgency and incremental.

**Size:** L. **Build when:** Saba serves page loads whose critical path competes with large responses.

## HTTP/3 and QPACK

### D2-12 Keepalive PINGs on HTTP/2 and HTTP/3

**Today:** nothing sends a PING of its own: the HTTP/2 client has no ping timer and `quic.queue_ping` (`src/quic/connection.odin`) has no caller.

**Decision (2026-12):** "H3 client PING at ~half idle timeout while awaiting data, on by default; H2 client opt-in read_idle_timeout+ping_timeout + h2_client_ping; no server PINGs".

**Elsewhere:**
- Go: `SendPingTimeout`/`PingTimeout`, off by default.
- Cowboy/Gun: no server PINGs; Gun `keepalive`.
- Envoy: `connection_keepalive`, opt-in.
- quic-go: `KeepAlivePeriod`, off by default.

**Size:** M. **Build when:** an HTTP/3 response outlasts the 30 s idle timeout with a silent wire, or a pooled h2 connection dies behind NAT.

### D2-27 Advertise the HTTP/3 listener with Alt-Svc

**Today:** the client parses and follows Alt-Svc (`src/http/alt_svc.odin`); the server never sends it, so browsers do not find Saba's h3 listener unless the host adds the field.

**Decision (2026-12):** "opt-in Server_Config alt-svc: h3=\":<port>\"; ma=<n> on h1/h2 responses while h3 listener runs".

**Elsewhere:**
- Envoy: the operator configures the header.
- quic-go: `SetQUICHeaders` and a listener-derived value.

**Size:** S. **Build when:** a Saba deployment serves HTTP/3 to browsers. Until then the handler sets `alt-svc` itself.

### D2-85 QUIC DATAGRAM, HTTP Datagrams and capsules

**Today:** no SETTINGS_H3_DATAGRAM, no max_datagram_frame_size and no capsule codec; extended CONNECT reaches the handler as a byte stream (`src/http3.odin`). The RFC 9221 error code for an unnegotiated DATAGRAM frame (PROTOCOL_VIOLATION) is fixed; the feature is not built.

**Decision (2026-12):** "RFC 9221 QUIC DATAGRAM + RFC 9297 HTTP Datagrams/capsules + SETTINGS_H3_DATAGRAM".

**Elsewhere:**
- Go: x/net implements neither.
- Cowboy: draft WebTransport over h3.
- Envoy: RFC 9297 for CONNECT-UDP; WebTransport behind a flag.
- quic-go: RFC 9221 and RFC 9297.

**Size:** L. **Build when:** Saba plans WebTransport or CONNECT-UDP. WebSocket over h3 already works.

## QUIC

### D2-96 An application close before the handshake is confirmed, in Handshake packets too

**Today:** `send_close_with` (`src/quic/connection.odin`) seals an application CONNECTION_CLOSE (type 0x1d) in the 1-RTT space whenever the application asks for it, before the handshake is confirmed included; a transport close before confirmation goes out in the Initial or Handshake space (fixed in the adversarial review: "send a CONNECTION_CLOSE for a failure before Handshake keys", [migration.md](migration.md)). A peer that cannot yet open 1-RTT packets (it has not received the server's Finished) learns of an application close only from its idle timeout.

**Decision (2026-12):** not implemented. RFC 9000 section 10.2.3 says an endpoint SHOULD send the close in both Handshake and 1-RTT packets before the handshake is confirmed, and MUST then replace a 0x1d frame by a 0x1c frame with APPLICATION_ERROR and no reason phrase in Initial and Handshake packets. The closes an application sends during the handshake here are the HTTP/3 layer's (a refused ALPN or SETTINGS), which reach a client that has the server's Finished in the same flight; the gap is the client that lost that flight.

**Elsewhere:**
- quic-go: before confirmation, packs the close for every encryption level it holds keys for, converting an application close to 0x1c with APPLICATION_ERROR and an empty reason in Initial and Handshake.
- Go: x/net/quic sends the close in every space with keys, converting the same way.
- Envoy/quiche: the same, per the RFC.

**Size:** S. **Build when:** an interop run or a host shows a client timing out instead of reading an application close that the server sent during the handshake, or when 0.5-RTT data (D2-95) makes application closes before confirmation common.

### D2-45 Delayed ACKs

**Today:** this is split. Every ACK range the receive bitmap holds is emitted; ACKs still go out immediately (`src/quic/recovery_wire.odin`), which the RFC allows.

**Decision (2026-12):** "emit every ACK range from the bitmap AND delayed ACKs (every second ack-eliciting packet or at max_ack_delay)". The delayed half is not built.

**Elsewhere:**
- Go: x/net ACKs every second packet or at max_ack_delay.
- Envoy/quiche: the same, plus ACK_FREQUENCY.
- quic-go: every second packet or at max_ack_delay.

**Size:** M. **Build when:** ACK traffic on bulk downloads shows up in profiles.

### D2-46 Several streams per packet

**Today:** this is split. Scheduling round-robins from the slot after the last one served; a packet still carries one stream's data (`send_owned_stream`, `src/quic/stream.odin`).

**Decision (2026-12):** "round-robin from the slot after the last served AND several streams per packet". The packing half is not built.

**Elsewhere:**
- Go: x/net round-robins streams per packet.
- Envoy/quiche: a write-blocked list with priorities.
- quic-go: packs several streams per packet.

**Size:** M. **Build when:** many small concurrent streams waste packets.

### D2-49 Flow-control credit at a quarter of the window

**Today:** every read sends MAX_DATA and MAX_STREAM_DATA in a packet of its own (`credit_dirty`, `src/quic/connection.odin`).

**Decision (2026-12):** "send credit at 1/4 of window consumed, always when peer could block".

**Elsewhere:**
- Go: x/net updates at 1/8 of the window.
- Envoy/quiche: at half the window.
- quic-go: when under 75% remains.

**Size:** S. **Build when:** small reads show packet overhead.

### D2-50 Keep the previous read keys after a key update

**Today:** previous read keys are kept for three PTOs after a peer key update (`previous_keys_until` in `src/quic/connection.odin`); packets reordered across it open with those keys. A KEY_UPDATE_ERROR close is not sent.

**Decision (2026-12):** "keep previous read keys 3 PTO; MAY-level KEY_UPDATE_ERROR closes stay off".

**Elsewhere:**
- Go: x/net accepts previous-phase packets.
- Envoy/quiche: keeps the previous keys.
- quic-go: keeps them 3 PTO.

**Size:** M. **Build when:** the key-update code is next changed.

### D2-51 Packet-number skipping and loss-recovery heuristics

**Today:** NewReno per RFC 9002 Appendix B (`src/quic/recovery.odin`), sequential packet numbers, no spurious-loss undo, adaptive threshold, PRR or HyStart.

**Decision (2026-12):** "PN skipping AND performance heuristics: spurious-loss undo, adaptive time threshold, PRR, HyStart".

**Elsewhere:**
- Go: x/net skips packet numbers.
- Envoy/quiche: Cubic or BBR with PRR and HyStart++.
- quic-go: all of them.

**Size:** L. **Build when:** the congestion code is next touched; PN skipping first (optimistic-ACK defence).

### D2-52 Queue 0-RTT that arrives before the Initial

**Today:** a datagram with only 0-RTT for an unknown connection ID is dropped (`src/http/v3/server.odin`); the client resends it as 1-RTT.

**Decision (2026-12):** "bounded per-ODCID queue for 0-RTT arriving before the Initial, with a memory bound".

**Elsewhere:**
- Envoy/quiche: buffers them.
- quic-go: queues them.

**Size:** M. **Build when:** Saba measures its 0-RTT hit rate and reordering costs it.

### D2-53 Version Negotiation greasing, QUIC v2 and the grease bit

**Today:** QUIC v1 only (`src/quic/packet.odin`); Version Negotiation lists 0x00000001 alone; grease_quic_bit is not advertised.

**Decision (2026-12):** "reserved version in VN + QUIC v2 (RFC 9369) + grease bit (RFC 9287)".

**Elsewhere:**
- Go: x/net is v1 only.
- Envoy/quiche: v1 and v2, greased.
- quic-go: v2 and greased VN.

**Size:** L. **Build when:** peers start preferring v2.

### D2-54 Receive-window auto-tuning

**Today:** fixed windows. QUIC's default per-stream window is 256 bytes (`CONNECTION_STREAM_BYTES` in `src/quic/connection.odin`). HTTP/3 advertises 256 KiB per stream and 4 MiB per connection (`RECEIVE_STREAM_WINDOW` and `RECEIVE_CONNECTION_WINDOW` in `src/http/v3/server.odin`).

**Decision (2026-12):** "receive-window auto-tuning up to a configurable maximum (quic-go rule)".

**Elsewhere:**
- Go: x/net is fixed.
- Envoy/quiche: auto-tunes.
- quic-go: doubles the window up to a maximum.

**Size:** M. **Build when:** single-stream throughput on long paths matters to a host.

### D2-93 NEW_TOKEN and a client token store

**Today:** the server sends no NEW_TOKEN and the client ignores received ones (`src/quic/stream.odin`), so under Retry every returning client pays the Retry round trip.

**Decision (2026-12):** "NEW_TOKEN issuance (Retry_Tokens with distinct kind byte, longer lifetime) + per-origin client token store in H3_Pool".

**Elsewhere:**
- Go: x/net has none.
- Envoy/quiche: issues address tokens.
- quic-go: issues NEW_TOKEN; client TokenStore.

**Size:** L. **Build when:** Saba runs Retry under load and returning clients feel it.

### D2-94 Path MTU discovery

**Today:** datagrams start at the configured `max_datagram` (default 1200), and DPLPMTUD (`src/quic/pmtu.odin`) raises them toward the peer's `max_udp_payload_size`, at most 65527 (`K_MAX_DATAGRAM`); endpoints advertise 4096 (`CONNECTION_MAX_RECEIVE`).

**Decision (2026-12):** "DPLPMTUD (probe upward, quic-go style)".

**Elsewhere:**
- Go: x/net is fixed at 1200.
- Envoy/quiche: optional PMTUD.
- quic-go: probes up to 1452.

**Size:** L. **Build when:** bulk throughput over HTTP/3 matters on unknown paths.

### D2-95 DCID rotation, ClientHello scrambling, 0.5-RTT

**Today:** none is implemented; the server sends application data only after the handshake completes (`src/http/v3/server.odin`).

**Decision (2026-12):** "all three: periodic DCID rotation, ClientHello fragment scrambling, server 0.5-RTT data".

**Elsewhere:**
- Go: x/net has none.
- Envoy/quiche: connection ID rotation.
- quic-go: all three.

**Size:** L. **Build when:** a privacy requirement or a latency target names one of them.

## TLS

### D2-34 certificate_authorities in CertificateRequest

**Today:** this is split. The CertificateRequest carries every scheme the server can verify; it sends no certificate_authorities, and the client's `get_client_certificate` callback does not see one (`src/tls/server.odin`, `src/tls/handshake.odin`).

**Decision (2026-12):** "certificate_authorities sent BY DEFAULT when client auth is configured (bounded); client callback sees acceptable_cas". Not built.

**Elsewhere:**
- Go: sends ClientCAs subjects; `AcceptableCAs`.
- Cowboy: Erlang ssl sends the list.
- Envoy: sends it unless suppressed.

**Size:** M. **Build when:** mTLS clients with several certificates pick the wrong one.

### D2-74 Key log for TLS 1.2 and the server

**Today:** `key_log_writer` exists on the TLS 1.3 client only (`src/tls/client.odin`); the 1.2 fallback and the server log nothing.

**Decision (2026-12):** "key log for the TLS 1.2 fallback (CLIENT_RANDOM) and server key_log_writer (debug-only)".

**Elsewhere:**
- Go: `KeyLogWriter` on both sides, 1.2 included.
- Cowboy: Erlang ssl `keep_secrets`.
- Envoy: a keylog transport-socket option.

**Size:** S. **Build when:** someone needs to decrypt a server-side capture.

### D2-75 Per-SNI configuration and a richer Client_Hello_Info

**Today:** `Client_Hello_Info` (`src/tls/server.odin`) has the name, ALPN, schemes and QUIC parameters; `get_certificate` must not block; ALPN and client auth are fixed per listener (`src/accept.odin`); IP dials never resume.

**Decision (2026-12):** "richer Client_Hello_Info (suites, groups, versions) + per-SNI ALPN/client-auth + asynchronous certificate selection + host:port-keyed resumption for IP dials".

**Elsewhere:**
- Go: `GetConfigForClient`; host:port session keys.
- Cowboy: `sni_fun`.
- Envoy: asynchronous certificate selection; cache without SNI.

**Size:** M. **Build when:** a host serves several names with different policies.

### D2-76 Dynamic record sizing and certificate compression

**Today:** writes fill 16 KiB records (`src/tls/client.odin`, the server alike); RFC 8879 certificate compression is not supported.

**Decision (2026-12):** "dynamic TLS record sizing (Go) + RFC 8879 certificate compression".

**Elsewhere:**
- Go: dynamic record sizing.
- Envoy: `max_send_fragment` and certificate compression.

**Size:** M. **Build when:** time-to-first-byte work on HTTP/1.1, or handshake size with large chains.

### D2-77 BoringSSL's BoGo suite

**Today:** TLS interop runs through `tests/interop/tls`; there is no BoGo shim.

**Decision (2026-12):** "no BoGo".

**Elsewhere:**
- Go: `TestBogoSuite` with a shim and a pinned BoringSSL.

**Size:** L. **Build when:** not planned; reopen only if the TLS matrices outgrow the interop programs.

### D2-78 Peer verification callback, chain access and CRL

**Today:** the peer is exposed as `Peer_Identity {authenticated, certificate_sha256}` only (`src/tls/handshake.odin`); no pinning hook, SAN authorisation, chain access or CRL.

**Decision (2026-12):** "verify_peer callback (both roles, parsed chain + verified state), peer leaf/chain exposed on the connection, PLUS CRL checking".

**Elsewhere:**
- Go: `VerifyPeerCertificate`, `VerifyConnection`.
- Cowboy: `cowboy_req:cert/1`.
- Envoy: SAN matchers, pins, CRL, verify depth.

**Size:** L. **Build when:** a host pins keys, authorises mTLS clients by SAN, or must honour revocation.

### D2-79 OCSP stapling

**Today:** neither side sends status_request; the server ignores it (`src/tls/server.odin`).

**Decision (2026-12):** "server-side \"staple these bytes\" (OCSP status_request) field on Certificate".

**Elsewhere:**
- Go: OCSP and SCTs on both sides.
- Cowboy: Erlang ssl staples.
- Envoy: stapling policies.

**Size:** M. **Build when:** a deployment's clients require a stapled response.

### D2-80 Keying-material exporter

**Today:** no exporter_master_secret is derived outside QUIC (`src/tls/record.odin`), so RFC 9266 channel binding is impossible.

**Decision (2026-12):** "keep exporter_master_secret and add an export_keying_material call".

**Elsewhere:**
- Go: `ExportKeyingMaterial`.
- Cowboy: Erlang ssl `export_key_materials`.

**Size:** S. **Build when:** a consumer needs channel binding.

### D2-81 Encrypted ClientHello

**Today:** not implemented; it needs HPKE and DNS HTTPS records.

**Decision (2026-12):** "implement Encrypted ClientHello (client and server; HPKE; HTTPS record from DNS)".

**Elsewhere:**
- Go: client and server ECH.
- Cowboy, Envoy: none.

**Size:** L. **Build when:** a host must hide the server name on the wire.

## WebSocket and content coding

### D2-43 Flushing a Body_Encoder

**Today:** `Body_Encoder` (`src/coding.odin`) holds its output until a block fills or `finish` runs, so a compressed streaming response stalls. Do not compress streamed responses (SSE, long poll) until this lands.

**Decision (2026-12):** "body_encoder_flush: deflate sync flush; brotli pending meta-block + empty metadata block".

**Elsewhere:**
- Go: `gzip.Writer.Flush`.
- Cowboy: `compress_buffering false`.
- Envoy: brotli and zstd compressors flush.

**Size:** M. **Build when:** Saba compresses streamed responses.

### D2-73 A compression-ratio limit on decoding

**Today:** this is split. The absolute `max_decoded_bytes` and `max_encoded_bytes` of `Body_Decoder_Config` (`src/coding.odin`) are the decompression-bomb guard and are documented as such; there is no ratio limit.

**Decision (2026-12):** "keep absolute limits (documented as bomb guard) and add opt-in Body_Decoder_Config.max_ratio". The ratio is not built.

**Elsewhere:**
- Go: none; callers wrap with `io.LimitReader`.
- Cowboy: `decompress_ratio_limit`.
- Envoy: detects excessive ratios.

**Size:** S. **Build when:** Saba decodes request bodies and wants to stop a bomb before the absolute limit.

### D2-83 permessage-deflate

**Today:** the server declines the offer (`src/websocket/upgrade.odin`), the client never offers it, and an RSV1 frame fails with 1002. Declining conforms to RFC 7692.

**Decision (2026-12):** "permessage-deflate, server first: no_context_takeover default, budgeted inflate, limits on inflated size, Autobahn 12/13 enabled".

**Elsewhere:**
- Go: x/net/websocket does not implement it.
- Cowboy/Gun: all four parameters, inflated size bounded.
- Envoy: passes it through.

**Size:** L. **Build when:** a consumer needs the bandwidth (chat-like traffic).

### D2-84 zstd content coding

**Today:** `Content_Coding` (`src/http/coding.odin`) has identity, gzip and brotli; a zstd response passes through undecoded.

**Decision (2026-12):** "zstd content coding (decoder + encoder), Window_Size capped, under Body_Decoder limits".

**Elsewhere:**
- Go, Cowboy: none.
- Envoy: compressor and decompressor.

**Size:** L. **Build when:** a consumer sees zstd responses it must read, or Saba wants to serve it.

## Client

### D2-13 Idle timeout for pooled connections

**Today:** `Client_Config` (`src/client.odin`) has dial, head and body-idle timeouts and `max_connection_duration` (off by default), but an idle pooled connection stays open until the server closes it.

**Decision (2026-12):** "Client_Config.idle_timeout default 90 s (negative off); h1 close, h2 GOAWAY(NO_ERROR)+close when no open stream".

**Elsewhere:**
- Go: `IdleConnTimeout` 90 s.
- Gun: pool `idle_timeout`.
- Envoy: upstream `idle_timeout`, 1 h.

**Size:** M. **Build when:** a long-lived client against many origins holds too many descriptors.

### D2-25 Expect: 100-continue

**Today:** `Expect` is a reserved request field (`src/http/v1/codec.odin`); an upload goes out at once, and the client stops it when an early final response arrives.

**Decision (2026-12):** "opt-in expect_continue_timeout on exchange config h1/h2/h3: send Expect, body on 100 / on timeout / never on final answer".

**Note:** The unified client's per-request setting goes in `Client_Exchange_Config`; `h2_exchange_begin` and `h3_exchange_begin` gain a config of their own when this is built (they are internal tier).

**Elsewhere:**
- Go: `ExpectContinueTimeout` (1 s).
- Gun: left to the caller; `gun_inform`.
- Envoy: proxies or answers 100-continue.

**Size:** M. **Build when:** surf uploads large bodies to servers that often refuse them.

### D2-86 Proxies and CONNECT tunnels

**Today:** the client dials its origin directly (`src/client.odin`); no HTTP CONNECT and no SOCKS5.

**Decision (2026-12):** "dial-level CONNECT tunnel + SOCKS5 in Dial_Config, bounded CONNECT response head (HTTP_PROXY/HTTPS_PROXY/NO_PROXY env reading is the consumer's; the mechanism is async's)".

**Elsewhere:**
- Go: proxy variables, CONNECT, SOCKS5.
- Gun: `gun:connect/2`.
- Envoy: CONNECT and upstream tunnelling.

**Size:** L. **Build when:** surf must reach origins through a proxy.

### D2-87 IDNA for non-ASCII hosts

**Today:** `url_parse` (`src/http/http.odin`) accepts ASCII labels only; callers pass A-labels (`xn--…`).

**Decision (2026-12):** "IDNA ToASCII inside url_parse (RFC 5891 / UTS 46 tables)".

**Elsewhere:**
- Go: `idna.Lookup.ToASCII` before dialing.

**Size:** M. **Build when:** surf takes URLs with Unicode hosts and does not convert them itself.

### D2-88 Extension methods and OPTIONS *

**Today:** `HTTP_Method` is a closed enum (`src/http/http.odin`), and `url_parse` never yields `*`. The server already passes any token method through.

**Decision (2026-12):** "extension-method string field alongside the enum (token-validated) + OPTIONS * asterisk-form".

**Elsewhere:**
- Go: any token method, plus `*`.
- Gun: any method.
- Envoy: forwards any method.

**Size:** M. **Build when:** a consumer needs QUERY or WebDAV methods.

### D2-89 Client_Config.user_agent

**Today:** neither the HTTP/1 encoder nor the unified client adds a User-Agent; the caller sets one.

**Decision (2026-12):** "Client_Config.user_agent applied when the request has none".

**Elsewhere:**
- Go: `Go-http-client/1.1` unless set.
- Envoy: forwards the client's.

**Size:** S. **Build when:** surf wants one value for every request without setting it per request.

## Runtime and DNS

### D2-14 TCP keep-alive

**Today:** no SO_KEEPALIVE is set on dialed or accepted sockets (`src/dial.odin`, `src/runtime/socket.odin`); idle and read timeouts bound every facade.

**Decision (2026-12):** "Stream_Config.keep_alive opt-in, default off; fork note for TCP_KEEPIDLE if needed".

**Elsewhere:**
- Go: on by default (15 s).
- Gun: none; relies on PING.
- Envoy: off by default, opt-in.

**Size:** S. **Build when:** a long-lived pool must notice peers that vanish while idle.

### D2-23 Public half-close

**Today:** `stream_close_write` (`src/transport.odin`) is public and half-closes a TCP Stream (SHUT_WR); a TLS Stream returns `.Wrong_Phase`. The close linger uses it.

**Decision (2026-12):** "public stream_close_write: TCP SHUT_WR; TLS close_notify then SHUT_WR; later writes .Wrong_Phase; reads continue".

**Elsewhere:**
- Go: `TCPConn.CloseWrite`, `tls.Conn.CloseWrite`.
- Gun: none.
- Envoy: `enableHalfClose`.

**Size:** S. **Build when:** a raw-stream consumer (a proxy, a tunnel) must end its upload with FIN.

### D2-38 EDNS0

**Today:** queries carry no OPT record (`src/runtime/resolver.odin`), so servers cap UDP answers at 512 bytes and large answers take TCP.

**Decision (2026-12):** "send OPT 1232; retry once without OPT on FORMERR/NOTIMP".

**Elsewhere:**
- Go: OPT with 1232 bytes.
- Envoy: c-ares EDNS0, configurable.

**Size:** M. **Build when:** TCP fallbacks show up in dial latency.

### D2-70 Abortive close

**Today:** on Linux `stream_abort` (`src/transport.odin`) resets a peer that has octets left to take and whose machine answers; one on a dead line gets up to 100 s to hear of the end, since a reset is sent once and would be lost (docs/configs.md, "What a client hears when it is cut"). Every other abort closes the descriptor plainly, and the peer sees RST only if unread input remains.

**Decision (2026-12):** "every stream_abort sets SO_LINGER{1,0} so the peer sees RST at once". When built this changes what peers see: ECONNRESET on every cancel, with a migration note.

**Elsewhere:**
- Go: `SetLinger(0)` then Close.
- Envoy: `AbortReset` close type.

**Size:** S. **Build when:** Saba sheds load and needs peers to see the reset at once.

### D2-90 System resolver configuration

**Today:** a dial with no `Dial_Config.nameservers` is `.Invalid_Config` (`src/dial.odin`); no search list, ndots, hosts file or rotation.

**Decision (2026-12):** "root helper dns_system_config (resolv.conf + hosts: nameservers, search, ndots, rounds, attempt timeout, rotate, hosts lookup); Dial_Config uses it when nameservers empty; runtime resolver stays config-driven".

**Elsewhere:**
- Go: resolv.conf, nsswitch.conf, /etc/hosts.
- Gun: the OTP resolver.
- Envoy: c-ares reads resolv.conf.

**Size:** L. **Build when:** Saba or surf wants "use the system resolver" without reading the files itself.

### D2-91 Unix-domain socket dial

**Today:** the client dials host and TCP port only (`src/dial.odin`); servers can already adopt any listening descriptor.

**Decision (2026-12):** "Dial_Config.unix_path (skips DNS and race; fork note if core:net lacks it)".

**Elsewhere:**
- Go: `net.Dial("unix", …)`.
- Gun: `{local, Path}`.
- Envoy: pipe addresses.

**Size:** M. **Build when:** Saba upstreams to a local socket.

### D2-92 Local address for a dial

**Today:** `Dial_Config` has no local address and `begin_connect` takes only the destination (`src/runtime/socket.odin`).

**Decision (2026-12):** "Dial_Config.local_address: bind before connect; bind failure ends that attempt".

**Elsewhere:**
- Go: `Dialer.LocalAddr`.
- Gun: `tcp_opts` `{ip, Addr}`.
- Envoy: `upstream_bind_config`.

**Size:** M. **Build when:** a multi-homed host must pin its egress address.

## Pinned as-is

These decisions keep or settle current behaviour; nothing is planned for them.

- **D2-6 Host and `:authority`:** `_` and `~` are accepted in host labels and a port above 65535 is refused (built); an empty Host and IPv6 zone IDs stay refused.
- **D2-19 A lone failed dial:** the client fails its queued requests at once, as Go does; no dial retry.
- **D2-35 ALPN mismatch:** an h2-only server and an http/1.1-only client end with the `no_application_protocol` alert (RFC 7301 SHALL). The unified `Server` always lists http/1.1, so only hand-built accept configs meet it.
- **D2-48 Persistent congestion:** judged per batch of losses, as quic-go and quiche do.
- **D2-64 Host differs from `:authority`:** the HTTP/2 request is malformed (RFC 9113 SHOULD), against virtual-host confusion.
- **D2-68 No infinite timeouts:** every dial and server timeout is bounded; the HTTP/1.1 server's ceiling is `H1_MAX_TIMEOUT` (24 h).
- **D2-69 Per-request timeouts:** timeouts are per server config; the idle timer does not run while a handler paces its own response. `max_connection_duration` bounds a connection in time.
- **D2-72 WebSocket versions:** the server accepts Sec-WebSocket-Version 13, 8 and 7 (the drafts share 13's framing), as Cowboy does; recorded in [migration.md](migration.md).

Audit observations, not decisions, that stay open:

- **Late AAAA answers:** the DNS dial does not add an AAAA answer that arrives after it settled on A (RFC 8305 section 3 suggests adding it).
- **Wake latency:** one e2e run under load showed 412 ms between a connection's readiness and its task's resume. Not reproduced; the reactor's readiness path is the place to look.
- **HTTP/1 encoder refusal:** when the HTTP/1 encoder refuses a request for a reason other than a connection-specific field (those are refused at `client_exchange_begin` with `.Reserved_Header` on every protocol since the consistency review), `client_exchange_failure` reports `.Invalid_Config` and records no detail.
- **One request-head ceiling:** `Server_Config{}` serves a request head under three 16 KiB defaults in three units (docs/configs.md, "Request-head ceilings per protocol": raw head on HTTP/1.1, decoded list with 32 octets per field on HTTP/2, names and values on HTTP/3). Whether `Server_Config` should derive the three from one value is open; no RFC fixes one.
- **Fork notes for `core:crypto` (TLS F5, F6):** an RSA modulus over 8192 bits must fail to parse rather than truncate, and a dNSName SAN with an embedded NUL must not match the name before the NUL. Both belong to the Odin fork's owner.
- **HTTP/3 dials one address:** the HTTP/3 pool and tunnels try only the first resolved address (src/http3_client.odin, `h3_exchange_step` and `h3_tunnel_resume`); TCP races them all (RFC 8305). A host whose first address is unreachable over UDP fails its HTTP/3 request, which goes to TCP only through `client_fallback_allowed`: a GET or HEAD without a body, not yet on the wire.
