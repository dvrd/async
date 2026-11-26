# Testing async

Run `task check` for every suite. `task test:odin -- --unit` runs only the unit tests, `--e2e` only the integration suites and `--package connection` only one package.

| Location | Contents |
| --- | --- |
| `tests/async_test.odin` | Unit test of the root package `src/async.odin`, which re-exports the runtime |
| `tests/<package>/<source>_test.odin` | Unit tests of `src/<package>/<source>.odin` |
| `tests/e2e/<suite>/` | Integration suites over the public interface, with real sockets, threads and processes |
| `tests/e2e/consumer/` | A program that imports only `shared:async`, as Saba and surf will: the unified server and client and a websocket echo over HTTP/1.1, HTTP/2 and HTTP/3; the run fails if it imports `shared:async/<package>` (`--package consumer`) |
| `tests/e2e/testdata/`, `tests/e2e/load107/` | Fixture programs and the load comparison that the harness builds |
| `tests/<module>/`, `tests/e2e/<module>/` | Tests of a module package: `tls`, `quic`, `http`, `websocket`, `compress`, `budget`, `owned` and their subpackages |
| `tools/harness/` | The suite runner and the gate, load and profile controllers |

Each source file of the runtime packages (the root `src/async.odin`, `runtime`, `connection`, `offload`, `signal`) has exactly one unit test file and each unit test file names its source; `task check` fails otherwise. Module packages keep the layout they were written with, unit tests grouped by topic; they are listed in `MODULE_OWNERS` in `tools/harness/suites.odin`. Unit tests declare the package they test, so they reach private declarations: the runner compiles them inside a staged copy of `src/`. `task test` also rejects imports that break the capsule layers ([docs/architecture.md](architecture.md)).

## Modules

`src/tls`, `src/quic`, `src/http`, `src/websocket`, `src/compress`, `src/mem` and `src/sync` are imported as `shared:async/<module>`. Run one with `task test:odin -- --package tls`, a subpackage with `--package tls/credentials`, and pass compiler flags after a second `--`.

A program outside the harness that imports `shared:async/...` needs a shared collection whose `async` entry is this checkout's `src` directory: `-collection:shared=DIR`, where `DIR/async` links to `src`.

## Interoperability checks

Run these commands separately from `task test`. The harness stages this checkout as `shared:async`. Pass arguments after `--`, for example `task interop:tls-tcp -- --report /tmp/tcp.json`. Every command writes a JSON report to `--report PATH`. The path is optional for ClientHello capture and ALPN.

| Command | Coverage and dependencies |
| --- | --- |
| `task interop:tls-flight` | 16 Go cases. Add `--openssl PATH` for 11 OpenSSL cases, which also need OpenSSL headers, pkg-config and clang. |
| `task interop:tls-tcp` | 83 TCP cases using Go and OpenSSL, including headers, pkg-config and clang. Use `--case PREFIX` to select cases. |
| `task interop:tls-offer` | 63 client and server offer cases with the OpenSSL CLI. |
| `task interop:tls-signing` | Three profiles with 64 concurrent signatures each, verified by Go and OpenSSL. Defaults to the address sanitizer. |
| `task interop:tls-hello` | Go and OpenSSL ClientHello captures. Needs OpenSSL headers, pkg-config, a C compiler and the address sanitizer. |
| `task interop:tls-mtls` | Mutual TLS across 25 cases. Needs Go, surf and saba. |
| `task interop:tls-resumption` | 14 wire resumption cases. Needs Go, OpenSSL and saba. |
| `task interop:tls-alpn` | Loopback ALPN with Go, surf and the address sanitizer. The current fixture fails its no-overlap handshake assertion. |
| `task interop:tls-verify` | TLS and credential suites, public owner, flight, signing and TCP checks. Requires the flight, signing and TCP toolchains. Use `--sanitize address` (default) or `thread`. |
| `task interop:quic-ecn` | IPv4 and IPv6 ECN echo checks with a C peer built by clang. |
| `task interop:quic-cross-path` | Independent HTTP/3 server and UDP relay. Requires clang and pkg-config with ngtcp2, libngtcp2_crypto_ossl, nghttp3 and OpenSSL. |
| `task interop:quic-zero-rtt` | 17 resumption and early-data cases. Requires the same C libraries and build tools as cross-path, plus surf and saba. |

Use `--shared-root DIR` for a collection containing the required consumer libraries. A surf build failure blocks mTLS, ALPN and QUIC 0-RTT. A saba build failure also blocks TLS resumption.

## The Odin fork

`ODIN_COMMIT` names the Odin fork commit that CI tests with. The harness prints, at the start of every run, whether the local fork, the compiler binary and the fork working tree match it. `task odin:pin` records the current fork commit in `ODIN_COMMIT`. `ASYNC_STRICT_ODIN=1` makes a mismatch fatal; CI sets it. CI sets `WEBTOOLS_SHARED` to an empty directory because the suites need no shared libraries other than `async` itself.
