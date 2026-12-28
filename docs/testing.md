# Testing async

Run `task test` (an alias of `task check`) for every suite. `task test:odin -- --package tls` runs one package's suites. `--unit`, `--integration` and `--e2e` select suites by kind, and can be combined: `--unit` runs only the unit suites, `--integration` only the integration suites (in-package and external), `--e2e` only the root package's public API suites.

`task test:odin -- --package compress --unit -- -define:BROTLI_LONG_TESTS=true` adds the Brotli tests that take too long for every run (about 30 s together on an idle machine): the optimal levels on 1 MiB of adversarial input and on 16 MiB + 64 KiB whose tail repeats its head from past the window.

`tests/` is laid out by kind:

| Location | Kind | Contents |
| --- | --- | --- |
| `tests/unit/<source>_test.odin` | unit | Unit tests of the root package's `src/<source>.odin` (`tests/unit/async_test.odin` for `src/async.odin`, which re-exports the runtime) |
| `tests/unit/<package>/` | unit | Unit tests of `src/<package>/`: exactly one `<source>_test.odin` for each `src/<package>/<source>.odin`, and no other file. A unit test does no real I/O (no sockets, processes or external tools) |
| `tests/integration/<package>/` | integration | A package of its own over the public names of the capsule `src/<package>`, with real sockets, threads and processes, and the peer programs it builds (`tests/integration/http/v2/{endpoint,pressure,interop}`, `tests/integration/websocket/peer`, `tests/integration/http/v3/reset_peer`) |
| `tests/integration/<package>/internal/` | integration | In-package integration tests: they declare `package <package>` to reach every declaration of the package but use sockets, threads or processes. `tests/integration/async/internal/` holds the root package's |
| `tests/e2e/async/` | e2e | The root package's public API over `shared:async`, with real sockets, threads and processes |
| `tests/e2e/consumer/` | e2e | A program that imports only `shared:async`, as Saba and surf will: the unified server and client and a websocket echo over HTTP/1.1, HTTP/2 and HTTP/3; the run fails if it imports `shared:async/<package>` (`--package consumer`) |
| `tests/support/` | | Packages that suites import but the library does not ship: `quic_sim` (package `sim`), a deterministic lossy link with explicit ticks that the QUIC integration suite and the HTTP/3 unit suite drive connections over, and `quic_raw` (package `raw`), which seals a 1-RTT packet with chosen frames on an established connection and lays out one byte per stream block. A support package holds no `*_test.odin` file; its own tests run in the suite that uses it (`tests/integration/quic/sim_test.odin`, `tests/integration/quic/raw_test.odin`) |
| `tests/e2e/programs/` | | Programs over the root package that `task test:vendor-project`, `task test:connect-lifecycle` and `task test:connect-compatibility` build |
| `tests/interop/` | | The programs and peers that `task interop:*` and `task gate:*` build: `tls/` (flight, TCP, offer matrix, signing, ClientHello, mTLS, resumption, ALPN, public owner), `quic/` (ECN, cross-path, 0-RTT, and two standalone peers), `connection/` (the TLS and outbound gate programs), `conform/` (the server the conformance suites run against, and their expected-failure lists) |
| `tests/load/` | | `load107` (the load comparison, and its metrics tests that `task test:metrics` runs), `deadline_load`, `deadline_profile`, `h3_server_cost` (the HTTP/3 server cost benchmark, see below), and `conn100k` and `credit_hold` (the server and the attacker of the stream block measurement, see below) |
| `tests/testdata/` | | Every fixture, once, by area: `credentials/` (RSA, ECDSA, RSA-PSS and the Ed25519 `leaf`/`key`/`root` chain), `mtls/`, `tls/` (ClientHello captures), `hpack/`, `http2/`, `qpack/` (an excerpt of the QIFS interop corpus), `compress/` (gzip, DEFLATE and Brotli vectors), each with its generator or source and README |
| `tools/harness/` | | The suite runner, the API snapshot check and the interop, gate, load and profile controllers; their tests are in `tools/harness/tests/`, which `task test:harness` runs and `task test` includes |

Unit and in-package integration suites declare the package they test, so they reach every declaration of the package: the runner copies a suite's files into a staged copy of `src/<package>` (`src/` for the root) for that suite's run alone and compiles them there. A `#load` or `#directory` path in such a file is therefore relative to `src/<package>`, not to the file (`#load("../../tests/testdata/mtls/root.pem")` from `tests/unit/tls/`); in every other suite and program it is relative to the file. Each source file of a package listed in `SUITE_OWNERS` in `tools/harness/suites.odin` (the root package `src/*.odin` among them) has exactly one unit test file in `tests/unit/` and each unit test file names its source; `task check` fails otherwise. A test goes to the unit file of the source file that declares the procedure it exercises, with its helpers. In-package integration suites are exempt from that rule. `task test` also rejects imports that break the capsule layers ([docs/architecture.md](architecture.md)).

A suite imports a support package by a relative path, which follows the same rule as `#load`: relative to the file in an external suite (`import sim "../../support/quic_sim"` from `tests/integration/quic/`), relative to `src/<package>` in an in-package suite (`import sim "../../../tests/support/quic_sim"` from `tests/unit/http/v3/`).

A test that needs a fixture loads it from `tests/testdata/<area>/`; a byte-identical copy elsewhere is not allowed.

## The public root API

Two checks guard what a consumer sees through `shared:async`, and `task test` runs both.

- **Root names**: a public root declaration (a procedure signature, a struct field, a union variant, a constant's value) may use a capsule's type `pkg.Name` only when the root aliases it (`X :: pkg.Name`), so a consumer can name everything a root signature hands it. Fields whose name starts with `_` are skipped.
- **The snapshot**: `api/async.txt` lists every public root name with what a consumer's build depends on: a procedure's full signature, a type's header and each of its non-`_` fields, enum members and union variants, a procedure group's members, an alias's target one level into its capsule, and a constant's type (not its value). `task test` fails when it differs from the tree; `task api:update` rewrites it. A change to the public API is therefore a diff of that file: review it like code, because it is what a consumer's build sees. Each line starts with its tier: `stable` for the names `api/stable-names.txt` lists (the v1 promise), `internal` for every other name. A new name is internal until it is listed; a stable declaration may only name stable names or names listed `opaque` (their fields, members and variants stay internal). The check reports which tier changed.

## Examples and the API reference

`task examples` compiles every program under `examples/` against this checkout and checks that each `odin` block of `README.md` is a verbatim excerpt of one of them, so a renamed or removed name fails the run instead of leaving the README stale. `task test` ends with it, and each example imports `shared:async` alone. The tool needs `python3` for the README check.

`task docs:api` runs `odin doc` on `src` and writes the root package's reference to `.build/api/async.txt`. It works on the Odin fork at `ODIN_COMMIT`; it is not part of `task test`.

## Prerequisites for `task test`

CI (`.github/workflows/test.yml`) runs `task test` on macOS with Homebrew (job `test`) and on Ubuntu 24.04 with apt (job `test-linux`). Ubuntu's curl has neither HTTP/3 nor `ws`, so both Linux jobs build their own (OpenSSL 3.5.10, ngtcp2 1.26.0, libnghttp3 and curl 8.23.0, statically, each tarball checked against a pinned SHA-256 and the result cached by version) and point `ASYNC_HTTP3_CURL` and `ASYNC_WS_CURL` at it, so the 15 curl tests run on Linux too; the build takes about three minutes uncached; it builds libnghttp3 1.19.0 from its release tarball because Ubuntu's 0.8 lacks the API the QPACK peer uses and `h3_nghttp3_peer` requires that version string. A different 1.x fails the test. The suites that use `core:nbio` need io_uring on Linux, which a default Docker or Podman container refuses: run a local Linux check with `--privileged`. CI installs the tools below, and the suites that need them fail, rather than skip, when one is missing under `CI`, `ASYNC_STRICT=1` or `ASYNC_REQUIRE_INTEROP=1`. Locally a missing tool skips its test with a numbered `Skipping: interop test N of this package without its tool: …` warning that says what was looked for. The system trust store follows the same rule: the two TLS tests that load it (`client_connections_share_the_system_roots`, `darwin_roots_load_the_system_anchors`) skip when it is missing and fail instead under `CI`, `ASYNC_STRICT=1` or `ASYNC_REQUIRE_INTEROP=1`.

| Needed | Homebrew formula | Used by |
| --- | --- | --- |
| The Odin fork at `ODIN_COMMIT` | built from source with `llvm` | every suite |
| `clang` | `llvm` | the C peers (nghttp3, nghttp2, ngtcp2) the suites build |
| curl built with HTTP/3 (`curl -V` lists `HTTP3`), HTTP/2 and WebSocket (`ws`): Homebrew's (`brew --prefix curl`) is tried before the one on `PATH`, because macOS's `/usr/bin/curl` has neither `HTTP3` nor `ws` | `curl` | HTTP/2, HTTP/3 and WebSocket suites |
| libnghttp2 | `libnghttp2` | HTTP/2 interop and the async HTTP/2 client suite |
| libnghttp3 1.19.0 | built from its release tarball in CI | the HTTP/3 QPACK peer |
| libngtcp2, OpenSSL 3 | `libngtcp2`, `openssl@3` | the QUIC peers |
| Brotli | `brotli` | regenerating the compress fixtures (`tests/testdata/compress/generate`); no suite runs it |
| Go | `go` | the `interop:tls-*` commands and the fixture generators; no suite runs it |
| Docker (Docker Desktop or Colima on macOS) | `docker`, `colima` | `task interop:autobahn`, `task interop:autobahn-client`; no suite runs them |
| `task` | `go-task` | the commands in this file |

Every suite is built with `-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true`, `test:metrics`, `test:release` and `test:harness` included: a leak or a bad free that the test runner's tracking allocator sees fails the test instead of only being logged. The harness adds the define to each suite's flags and refuses a flag that turns it or `ODIN_TEST_TRACK_MEMORY` off.

Each run gets its own temporary directory: the harness sets `TMPDIR` per run, and tests build every scratch path from it.

The suites find curl and the nghttp libraries on any platform (`interop_tools_test.odin`: three copies, identical but for their `package` line, in `tests/integration/http/v3/internal`, `tests/e2e/async` and `tests/integration/http/v2/interop`; change all three together): a variable below first, then `pkg-config` (libraries) or Homebrew (`brew --prefix`), then `PATH` (curl). A curl must list the feature or protocol the test needs in `curl -V`. A variable that is set is the only candidate, so a wrong path fails or skips instead of falling back. Setting one to `none` declares the tool absent on purpose: its tests skip with the warning even under `CI`.

| Variable | Meaning |
| --- | --- |
| `ASYNC_CURL` | A curl with HTTP/2 (nghttp2), for the HTTP/2 and HTTP/1.1 suites; `HTTP2_TEST_CURL` is the older name |
| `ASYNC_WS_CURL` | A curl with the `ws` protocol, for the WebSocket interop test |
| `ASYNC_HTTP3_CURL` | A curl with HTTP/3; `WEBTOOLS_HTTP3_CURL` and `HTTP3_TEST_CURL` are older names |
| `ASYNC_NGHTTP2_PREFIX` | A libnghttp2 prefix (`include/`, `lib/`); `HTTP2_TEST_NGHTTP2` is the older name |
| `ASYNC_NGHTTP3_PREFIX` | A libnghttp3 prefix (`include/`, `lib/`) |
| `ASYNC_REQUIRE_INTEROP`, `ASYNC_STRICT` | `1` makes a missing tool a failure, as `CI` does |
| `ASYNC_STRICT_ODIN` | `1` makes an Odin fork mismatch fatal |

## The address sanitizer

CI's `test-asan` job (Ubuntu 24.04, the `test-linux` setup plus `libclang-rt-18-dev`, clang's sanitizer runtimes, which the pinned Odin links for `-sanitize:address`) runs every suite of `async`, `runtime`, `budget`, `owned`, `compress`, `http`, `http/hpack`, `http/v1`, `websocket`, `tls`, `http/v2`, `quic`, `http/v3`, `http/v2/interop` and `consumer` with `-sanitize:address -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true`. A use-after-free that a normal build survives in silence fails there. `test:metrics`, `test:release`, `test:harness` and `examples` are not run under the sanitizer: they test the repository's own tools and compile the examples, and no peer input reaches them. To run one locally:

```sh
task test:odin -- --package async --e2e -- -sanitize:address -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true
```

On macOS Apple's clang cannot link it: put Homebrew's LLVM first, `PATH="$(brew --prefix llvm)/bin:$PATH"`, and set `ASAN_OPTIONS=log_path=<dir>/asan` to keep the reports in files. A test whose timing bound cannot hold under the sanitizer scales the bound when `.Address in ODIN_SANITIZER_FLAGS` (as `UC_STALL_DEADLINE` does, or `UC_HEAD_SCALE` for a test whose times depend on one another) or skips with a note saying why; its assertions stay as they are.

## Fuzz tests

The network parsers have seeded mutation tests (named `*_survive*_mutated_*`, in the unit file of the parser's source file): HTTP/1.1 heads and the chunk decoder, HPACK blocks, QPACK sections and instructions, Alt-Svc, Accept-Encoding, WebSocket frame headers, HTTP/2 frames and HTTP/3 frames and SETTINGS, TLS record headers, ServerHello, ClientHello layout, EncryptedExtensions and HelloRetryRequest, QUIC packet headers, transport parameters and frames, DNS answers, the request authority, and the WebSocket upgrade request and response. Each starts from valid encodings, flips, inserts and truncates bytes, and asserts an error or a value within bounds. The seed is fixed and a test runs in well under two seconds; a crash is reproducible from the seed in the file.

A directory under `tests/` that holds `*_test.odin` files but belongs to no suite fails `task test:odin` instead of silently never running; add its package to `SUITE_OWNERS` in tools/harness/suites.odin. Files directly in `tests/integration/async/` are such a directory: the root package's public API suite is `tests/e2e/async/`.

## HTTP/3 client against faulty servers

Saba once ran its binary as an HTTP/3 client against faulty aioquic servers. Those cases tested this library's client, so Saba dropped them (its commit 5328934) and they live in `tests/integration/http/v3/internal/` instead, in Odin and without new dependencies. The faulty server is one of three kinds:

- **Relay**: the package's listener behind a UDP relay that runs on the listener's own thread, between two `listener_step` calls, so it can read the connection's keys without a race. It seals packets of its own with the server's keys, holds, reorders or rewrites datagrams, and reads the client's packets with the server's keys.
- **Scripted listener**: the listener, with a request handler or a per-step hook that writes what the listener never would: raw frames on its control or request stream, rewritten SETTINGS, PINGs queued on the connection.
- **Scripted server**: the library's TLS server handshake and packet protection run by hand (`client_parameters_test.odin`), for faults inside the TLS flight that no relay can change.

| Former case | The server does | The client must | Test |
| --- | --- | --- | --- |
| handshake empty, nonminimal, appclose, ack-unsent, ack-malformed, crypto-truncated, crypto-overflow, crypto-resource, close-truncated | sends a Handshake packet with that payload ahead of its ServerHello (relay) | close with the case's QUIC code (0x0a, 0x07 or 0x0d, RFC 9000 sections 12.4, 19, 7.5), no request sent | `h3_client_handshake_faults` |
| handshake close-valid | sends a CRYPTO byte, a valid CONNECTION_CLOSE and a stray byte (relay) | fail without answering (draining, RFC 9000 section 10.2.2) | `h3_client_handshake_faults` |
| handshake bad-tag, invalid-initial, sparse-crypto | prepends a forged-tag Handshake packet, an Initial from a foreign source CID, or 33 one-byte CRYPTO gaps (relay) | complete; acknowledge the gapped packet | `h3_client_handshake_faults` |
| handshake padding-only, ack-only | sends a PADDING-only Handshake or an ACK-only Initial packet and holds its flight 400 ms (relay) | not acknowledge it while nothing else is owed (RFC 9000 section 13.2.1), then complete | `h3_client_does_not_acknowledge_non_eliciting_handshake_packets` |
| conformance vn-ignore, vn-abort | sends Version Negotiation packets (relay) | ignore a foreign CID or a list with v1; abort with "version negotiation" otherwise (RFC 9000 section 6.2) | `h3_client_conformance_relay` |
| conformance coalesce | re-sends Initial and Handshake packets coalesced and in front of 1-RTT (relay) | complete | `h3_client_conformance_relay` |
| conformance invalid-server, invalid-server-limit | sends ack_delay_exponent 21, or a 1200-byte unknown parameter (scripted server) | close with 0x08 or 0x0d, "transport parameters" (RFC 9000 section 18.2) | `h3_client_rejects_invalid_server_transport_parameters` |
| conformance zero-server-cid | uses a zero-length connection ID | complete | not covered: neither kind of server can serve a request on one |
| idle client-pool | negotiates 400 ms idle | report it, and reconnect after it (RFC 9000 section 10.1) | `h3_client_pool_reports_and_honours_the_negotiated_idle_timeout` |
| idle client-authenticated | holds a response past the idle period, sending PINGs (scripted listener) | stay connected and reuse the connection | `h3_client_stays_alive_on_server_pings_past_the_idle_timeout` |
| connect server | serves RFC 9220 websockets | open, echo, close and cancel tunnels | `e2e_four_tunnels_then_a_fifth`, `e2e_tunnel_half_close_and_reset_each_way`, `ws_h3_facade_client_against_facade_server` (the listener, well-behaved) |
| connect no-connect, invalid-setting | leaves out SETTINGS_ENABLE_CONNECT_PROTOCOL, or sets it to 2 (scripted listener) | send no CONNECT; for 2, close with H3_SETTINGS_ERROR (RFC 9220 section 3) | `h3_client_connect_needs_the_server_setting` |
| shutdown reject, wrong-id, increasing, trailing, decreasing, graceful | writes raw GOAWAY frames (scripted listener); the client drains | report a rejected POST without replaying it; close with H3_ID_ERROR or H3_FRAME_ERROR; keep the lowest id; end with H3_NO_ERROR (RFC 9114 section 5.2) | `h3_client_goaway_faults` |
| trailers client-bad | sends a response trailer with content-length (scripted listener) | fail that request only (RFC 9114 section 4.1.2) | `h3_client_rejects_content_length_in_trailers` |

## Modules

`src/tls`, `src/quic`, `src/http`, `src/websocket` and `src/compress` are imported as `shared:async/<module>`, and the budget packages `budget` and `owned` are tested beside them. Run one with `task test:odin -- --package tls`, a subpackage with `--package http/v2/interop`, and pass compiler flags after a second `--`. `quic` is one package. `--package quic/conn` matches nothing.

A program outside the harness that imports `shared:async/...` needs a shared collection whose `async` entry is this checkout's `src` directory: `-collection:shared=DIR`, where `DIR/async` links to `src`.

## The HTTP/3 server cost benchmark

`task load:h3-server-cost -- --baseline PATH --report PATH` measures what one datagram costs the HTTP/3 server as it holds more connections and more open requests. It is not part of `task test`: it reports, it does not gate. `--baseline` is the `src/` directory of a clean checkout (`git archive origin/develop src | tar -x -C DIR`, then `DIR/src`); `--candidate` is this checkout's `src/` unless given. Both copies are built with `tests/load/h3_server_cost` and run alternately on every configuration, `--repetitions` times (3 by default, at least 3).

Each configuration starts the program's server (an `H3_Server` on loopback, 256 connections at most) and its client, which opens `--connections` connections (1, 64 and 256 by default): all but one stay idle, each holding `--held` open requests (0 and 5: four RFC 9220 tunnels and one GET the server never answers), and the last one runs sequential `GET /probe` requests at each of `--rates` (200 and 2000 a second) for `--seconds` (10). `--phases` (off and on) turns the request phase deadlines on. The report gives, per run and as medians with their least and most, the server's CPU per probe request and with no probe running (`idle_cpu_percent` over `--idle-seconds`, of one core), the probe round trip (p50, p99) and the rate achieved, and in-process timings (`micro`, ns per call) of `live_timing_tick`, `server_received`, `server_service`, `h3_record_get`, a record's free and open, and one facade pass, over `--micro-streams`, `--micro-peers` and `--micro-records` (comma-separated). `largest_copy_ratio` is the largest ratio between the two copies' medians: rerun the benchmark before changing the server's service loop or the facade's record bookkeeping, and quote it. Client and server share the machine, so the numbers compare the copies; they are no capacity claim.

## The stream block measurement

`tests/load/conn100k` and `tests/load/credit_hold` measure how many connections it takes to empty the store that backs QUIC stream data (`quic.stream_block`) or the blocks and records of requests (`request.block`, `h3.stream`), and what a page load and an upload cost meanwhile. Neither is part of `task test`, and no task runs them: build each with `odin build tests/load/<name> -collection:shared=DIR -o:speed` (see Modules for `DIR`). They run on macOS and Linux; a measurement runs on Linux, where `tc netem` on the loopback interface sets the round-trip time. Both take `key=value` arguments.

`conn100k` is an `async.Server` (`port`, `workers`, `conns`, `h3`, `limit`, `protocols`, `stop`, `derive`, and `idle`, `request_timeout` in seconds and `body` in bytes for the idle period, the HTTP/3 request timeout and the request body limit; `max_window` in bytes for `http3.max_window_bytes`, zero by default). `GET /page` answers 30 KiB of HTML with 30 images, `GET /r/N` 2 KiB, `GET /large` answers `large` octets (zero by default) whole and `GET /stream` the same in parts, `/up` reads the request body to its end, and any other path answers 16 bytes. It prints its memory plan, then once a second a `stat` line: HTTP/3 connections in all and per listener, every pool as used/peak/count, the uploads it read, the requests it answered (`requests`), the CPU time of the process in microseconds, user and system (`cpu_us`), and for the stream store the blocks its workers took (`store_taken`), fetched from the shared part (`store_stolen`) and handed back to it (`store_spilled`), the takes that found nothing (`store_exhausted`) and the blocks given back by another thread than their worker's (`store_given_away`), the packets dropped because their octets found no block (`packets_unstored`), then the spare blocks each worker's part of the store holds at that moment (`store_spares`, in the order of the workers) and the shared part's (`store_shared`). Two `stat` lines give the CPU time per request between them. It stops when the `stop` file appears.

`credit_hold` opens `conns` HTTP/3 connections to `port` on loopback, one every `ramp` seconds, and on each sends bytes the server must buffer and can never deliver, in packets sealed by `tests/support/quic_raw`. With `mode=blocks` that is one byte in every 1,024-byte block but the first on up to `streams` request streams, as far as the limits of the streams and of the connection allow, and more whenever the server raises them; with `mode=streams`, one byte at offset 1 on up to `streams` streams. Three more modes hold the memory of requests and send through the stream as a client does: `mode=heads` opens up to `streams` requests whose header section of `head` octets lacks its last one, `mode=requests` opens uploads to `/up` with `head` octets of headers and never sends the body, and `mode=answers` asks for `/page` and never reads the answer. `path=` names another path for either. A refused request makes room for the next one, so a `streams` far above what the server allows goes on opening requests for as long as it runs. With `earn=N` each connection first uploads N octets to `/up` and leaves that request open, so it holds what a connection is allowed after real traffic. It keeps the connections open until `hold` seconds after the last one started, acknowledging and sending a PING every `ping` seconds, and prints one line a second: connections by phase, frames sent and the largest MAX_DATA seen. A connection that ends prints `dead` with its error and the peer's close code. Each connection has its own UDP socket.

## Interoperability checks

Run these commands separately from `task test`. The harness stages this checkout as `shared:async`. Pass arguments after `--`, for example `task interop:tls-tcp -- --report /tmp/tcp.json`. Every command except `interop:quic-ecn`, which prints its result, writes a JSON report to `--report PATH`. The path is optional for ClientHello capture and ALPN.

| Command | Coverage and dependencies |
| --- | --- |
| `task interop:tls-flight` | 16 Go cases. Add `--openssl PATH` for 11 OpenSSL cases, which also need OpenSSL headers, pkg-config and clang. |
| `task interop:tls-tcp` | 83 TCP cases using Go and OpenSSL, including headers, pkg-config and clang. Use `--case PREFIX` to select cases. |
| `task interop:tls-offer` | 63 client and server offer cases with the OpenSSL CLI. |
| `task interop:tls-signing` | Three profiles with 64 concurrent signatures each, verified by Go and OpenSSL. Signing is private to `tls`, so the program declares `package tls` and the harness compiles it inside a copy of `src/tls`. Defaults to the address sanitizer. |
| `task interop:tls-hello` | Go and OpenSSL ClientHello captures. Needs OpenSSL headers, pkg-config, a C compiler and the address sanitizer. |
| `task interop:tls-mtls` | Mutual TLS across 25 cases: a Go client against the unified `Server`, a Go server against the unified `Client` and the bare async TLS client, and the `Client` against the `Server` over HTTP/3, each with client certificates required, optional or rejected. Needs Go. |
| `task interop:tls-resumption` | 14 wire resumption cases against the library's own TLS server and client. Needs Go and OpenSSL. |
| `task interop:tls-alpn` | Loopback ALPN against a Go peer under the address sanitizer: 14 blocking and async TLS client cases, and 4 unified `Client` cases that offer `http/1.1` alone or `h2` and `http/1.1` to a server that picks `http/1.1` or none. Needs Go. |
| `task interop:tls-verify` | The `tls` suites (which hold the certificate and credential tests), public owner, flight, signing and TCP checks. Requires the flight, signing and TCP toolchains. Use `--sanitize address` (default) or `thread`. |
| `task interop:quic-ecn` | IPv4 and IPv6 ECN echo checks with a C peer built by clang. |
| `task interop:quic-cross-path` | Independent HTTP/3 server and UDP relay. Requires clang and pkg-config with ngtcp2, libngtcp2_crypto_ossl, nghttp3 and OpenSSL. |
| `task interop:quic-zero-rtt` | 14 resumption and early-data cases between the ngtcp2 peer, the http/v3 client pool and the async `H3_Server`. Requires the same C libraries and build tools as cross-path. |
| `task interop:h2spec` | The 146 cases of h2spec (generic and RFC 7540 sections) against the unified `Server` over cleartext HTTP/2 with prior knowledge, `data_frame_min_bytes = 1`. Needs Go: the task installs h2spec v2.6.0, pinned by `H2SPEC_VERSION` in `Taskfile.yml`, into `.build/h2spec-<version>/`. |
| `task interop:h2specd` | The 57 cases of h2spec's client mode (h2specd, from the same pinned module) against the root `Client` over cleartext HTTP/2 with prior knowledge: h2specd listens on one port per case from `--from-port` (default 30000) and runs `conform h2-client URL` once per case. Needs Go; the task installs h2specd beside h2spec. |
| `task interop:autobahn` | Autobahn\|Testsuite's fuzzing client (every case but 12.* and 13.*, permessage-deflate) against a websocket echo over HTTP/1.1 on the unified `Server`. Needs Docker; the published image is linux/amd64 only, so the task first builds the same wstest for the host's own architecture from `tests/interop/conform/autobahn/` (its Dockerfile pins the published image by digest, its base and every package, and copies its testsuite wheel) and runs that, natively on arm64 and amd64 alike. The build changes two things, each off unless the harness turns it on (`patch_wstest.py`): `WSTEST_TIMER_SCALE`, which the harness sets to 10, stretches wstest's per-case wall-clock budgets (0.5 to 10 s), and the harness also gives its handshake timeouts ten times their defaults, so a loaded machine cannot fail a case whose exchange was right; `WSTEST_SEQUENTIAL_PORTS=1` opens each case's connection from the next free source port, so a run never opens two from the same one (see below). The container reaches the server through the host network on Linux and through `host.docker.internal` elsewhere; `--autobahn-host NAME` overrides that. |
| `task interop:autobahn-client` | Autobahn\|Testsuite's fuzzing server (the same cases) against the websocket client: `ws_dial_*` over HTTP/1.1, echoing each message. Needs Docker and the same image; the container publishes its port 9001 on the host's loopback, so the client dials out and the container needs no route to the host. |

### The conformance suites

`task interop:h2spec`, `task interop:h2specd`, `task interop:autobahn` and `task interop:autobahn-client` run third-party conformance suites against `tests/interop/conform`, one program over the root package: `conform h2 ADDRESS` serves cleartext HTTP/2, reads each request body to its end and answers 200; `conform h2-client URL` fetches URL once through the `Client` over cleartext HTTP/2, reads the response, shuts the client down and exits 0 whatever the server did (h2specd judges the frames it saw, and waits at most three seconds for the program to exit); `conform ws ADDRESS` upgrades every request to a websocket and echoes each message, with frame, message and output limits raised to 16 MiB and the fragment limit to 65536 so that Autobahn's case 9 fits; `conform ws-client ADDRESS:PORT AUTHORITY [CASE...]` is the client side with the same limits: it asks the fuzzing server for its case count, opens one connection per case (`/runCase?case=N`, or `?casetuple=ID` for the cases named), echoes every message, and ends with `/updateReports`. AUTHORITY is the Host it sends, `localhost:9001`: the fuzzing server refuses a Host whose port is not the one it listens on in its container. Each command prints one line per case that fails, with what the suite expected and what it got, and a summary:

```
interop-autobahn: 301 cases, 298 passed, 3 expected failures, 0 unexpected failures
```

An h2spec case fails when h2spec reports an error for it; an h2specd case when its line in h2specd's output carries a cross (h2specd writes no JUnit report in client mode, so the harness reads its listing); an Autobahn case fails when its behavior or its close behavior is anything but `OK`, `NON-STRICT` or `INFORMATIONAL`, Autobahn's own passing verdicts. A failing case fails the command unless the suite's expected list names it: `tests/interop/conform/h2spec.expected` (ids as h2spec takes them, `http2/5.3.1/1`), `tests/interop/conform/h2specd.expected` (`client/4.1/1`, empty today: the `Client` passes every case), `tests/interop/conform/autobahn.expected` and `tests/interop/conform/autobahn-client.expected` (`2.10`). Each entry has a comment that gives the reason, and only a failure that is right for the library goes there: a behaviour that RFC 9113 or RFC 6455 allows, or a limit the library sets on purpose. A failure that shows a library defect is fixed, not listed. A listed case that passes is reported and does not fail the command, since some depend on timing. The lists today:

| Case | Why it fails |
| --- | --- |
| h2spec `http2/5.3.1/1`, `http2/5.3.1/2` | A stream that depends on itself. RFC 7540 made it a PROTOCOL_ERROR; RFC 9113 dropped the rule with the priority scheme, and the library reads the dependency like any other (`frame_priority_read`, `src/http/v2/frame.odin`). |
| Autobahn `2.10`, `2.11`, server and client | Ten Pings back to back. A session keeps one pending Pong and answers the latest Ping, which RFC 6455 section 5.5.3 allows; Autobahn notes the check is not required by the spec. |

Each suite must run every case it has: 146 for h2spec, 57 for h2specd, 301 for Autobahn. h2specd stops at the first case whose client never connected, so a short listing fails on that count. wstest opens one connection per case and, when one fails to open, abandons that case and every case after it, then reports what it ran; the harness compares the ids it reported with the ids its spec selects (wstest's own selection) and fails the command with the missing ids and wstest's reason. On macOS through Colima a container reaches the host through Colima's user-mode network (gvisor-tap-vsock), a gVisor TCP stack in front of the host's sockets. When the server closes first, as a websocket server does, that stack keeps the connection in TIME_WAIT for 60 s, while Linux in the VM, the passive closer, frees the port at once and may pick it again for the same server; gVisor drops that SYN without an answer, wstest waits 30 s and prints `Connection to ws://host.docker.internal:PORT/ws failed (User timeout caused connection failure.)`. A plain TCP client and server reproduce it every time (same source port 2 s or 20 s after the server closed: no answer; after 65 s: connected). That is why the harness runs wstest with `WSTEST_SEQUENTIAL_PORTS=1`; with it no case goes missing and nothing is run again. A container that exits with SIGSEGV, SIGBUS or SIGILL is reported as wstest's crash, with whether the server still answers, and fails the command; in the client run, where wstest serves in the background, the harness asks whether it still runs after each client pass, so a crashed tool is never reported as a failing client. Neither Autobahn run has a fixed deadline: a run fails when it makes no progress for 5 minutes (no output from wstest or the client, and no bytes moved by the container, which reports its network counters on stderr every 10 s while they change), and only a run still going after 3 hours stops at the hang limit. The conformance program sets every websocket timer of its server and client to 10 minutes, so a peer that a loaded machine slows down is judged on its protocol behaviour, not on the library's default limits. The client run fails the same way on a case missing from the fuzzing server's reports; its connections go from the host into the container through Colima's port forwarder, not through that stack.

CI runs all four in the `conformance` job on Ubuntu 24.04.

CI runs the `interop:tls-*` and `interop:quic-*` commands (and `test:vendor-project`, `test:connect-lifecycle`) in the `Interop async` workflow (`.github/workflows/interop.yml`) on macOS: nightly, on pull requests into `main`, and on demand; each run keeps its JSON reports as the `interop-reports` artifact. `test:connect-compatibility` is left out: it needs an older Core source root whose `core:net` predates the fork's asynchronous connect, and the upstream tags `dev-2026-10` and `dev-2026-11` make the fork's compiler fail an assertion (`runtime.Type_Info.variant must be a union of pointers`), so no Core that both predates the connect and builds is known. The QUIC peers build against OpenSSL 4 (`openssl@4`): Homebrew's `libngtcp2_crypto_ossl` links it and the zero-RTT peer calls `SSL_set1_dnsname`, which OpenSSL 3.5 does not declare, so the QUIC steps put `openssl@4`'s `pkgconfig` directory first on `PKG_CONFIG_PATH`; the TLS steps use `openssl@3`.

## The Odin fork

`ODIN_COMMIT` names the Odin fork commit that CI tests with. The harness prints, at the start of every run, whether the local fork, the compiler binary and the fork working tree match it. `task odin:pin` records the current fork commit in `ODIN_COMMIT`. `ASYNC_STRICT_ODIN=1` makes a mismatch fatal; CI sets it. CI sets `WEBTOOLS_SHARED` to an empty directory because the suites need no shared libraries other than `async` itself.

The fork's `core:nbio` loop on Linux (io_uring) blocks for a completion while a `next_tick` queued from another `next_tick` callback is still pending, so a TLS server driven through `nbio.async_executor` can stall there; servers in the suites run on the library's runtime and bridge executor instead, as production does.
