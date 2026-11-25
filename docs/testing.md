# Testing async

Run `task check` for every suite. `task test:odin -- --unit` runs only the unit tests, `--e2e` only the integration suites and `--package connection` only one package.

| Location | Contents |
| --- | --- |
| `tests/<source>_test.odin` | Unit tests of `src/<source>.odin` |
| `tests/<package>/<source>_test.odin` | Unit tests of `src/<package>/<source>.odin` |
| `tests/e2e/<suite>/` | Integration suites over the public interface, with real sockets, threads and processes |
| `tests/e2e/testdata/`, `tests/e2e/load107/` | Fixture programs and the load comparison that the harness builds |
| `tests/<module>/`, `tests/e2e/<module>/` | Tests of a module package: `tls`, `quic`, `http`, `compress`, `mem/budget`, `mem/owned`, `sync/budget` and their subpackages |
| `tools/harness/` | The suite runner and the gate, load and profile controllers |

Each source file of the runtime packages (`src/*.odin`, `connection`, `offload`, `signal`) has exactly one unit test file and each unit test file names its source; `task check` fails otherwise. Module packages keep the layout they were written with, unit tests grouped by topic; they are listed in `MODULE_OWNERS` in `tools/harness/suites.odin`. Unit tests declare the package they test, so they reach private declarations: the runner compiles them inside a staged copy of `src/`.

## Modules

`src/tls`, `src/quic`, `src/http`, `src/compress`, `src/mem` and `src/sync` are imported as `shared:async/<module>`. Run one with `task test:odin -- --package tls`, a subpackage with `--package tls/credentials`, and pass compiler flags after a second `--`.

A program outside the harness that imports `shared:async/...` needs a shared collection whose `async` entry is this checkout's `src` directory: `-collection:shared=DIR`, where `DIR/async` links to `src`.

## Interop scripts

The Python scripts under `tests/e2e/tls` and `tests/e2e/quic` check the library against independent peers. `task test` does not run them. Each builds its programs against this checkout through `tests/e2e/interop_layout.py`.

| Script | Needs |
| --- | --- |
| `tls/server_flight.py`, `tls/server_tcp.py` | Go, OpenSSL with headers, `pkg-config`, `clang` |
| `tls/credentials/concurrency.py` | Go, OpenSSL; `--sanitize address` or `thread` |
| `tls/offer_matrix.py` | OpenSSL |
| `tls/client_hello_capture.py` | Go, OpenSSL with headers; builds with the address sanitizer |
| `tls/server_verification.py` | Everything above; runs the TLS suites and the four scripts |
| `quic/cross_path.py` | Python with `aioquic` 1.3.0 |
| `tls/mtls.py`, `tls/resumption_wire.py`, `tls/alpn_loopback.py`, `quic/zero_rtt.py` | `--shared-root` with surf and saba, which must import TLS from `shared:async/tls` |

## The Odin fork

`ODIN_COMMIT` names the Odin fork commit that CI tests with. The harness prints, at the start of every run, whether the local fork, the compiler binary and the fork working tree match it. `task odin:pin` records the current fork commit in `ODIN_COMMIT`. `ASYNC_STRICT_ODIN=1` makes a mismatch fatal; CI sets it. CI sets `WEBTOOLS_SHARED` to an empty directory because the suites need no shared libraries other than `async` itself.
