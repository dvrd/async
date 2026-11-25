# Capsule layers

The goal is for consumers such as Saba and surf to import only `shared:async`. The root package composes the modules into facades and may import any package.

Each other directory of Odin source files under `src/` is a capsule. A capsule may import `base:`, `core:`, `vendor:` and capsules in strictly lower layers. Imports of the root, an unlisted package or another shared library fail the harness check unless covered by a listed exception.

| Layer | Packages |
| --- | --- |
| 0 | `compress/step`, `http`, `http/v2/hpack`, `mem/owned`, `sync/budget`, `tls/credentials`, `quic/ecn`, `quic/idle`, `quic/sim`, `connection`, `signal` |
| 1 | `compress/brotli`, `http/v1`, `mem/budget`, `tls/credentials/store`, `websocket` |
| 2 | `http/exchange`, `http/v2`, `offload`, `tls` |
| 3 | `quic` |
| 4 | `quic/harness` |
| 5 | `quic/conn` |
| 6 | `http/v3` |

Adding a package: give it a layer in `LAYERS` (`tools/harness/suites.odin`) equal to one more than the highest layer it imports. An import that would need a higher layer means the code belongs in a higher package or in the root. A package with no capsule dependencies belongs in layer 0. Exclude the temporary exceptions below when computing depth.

## Temporary exceptions

| From | To | Removed by |
| --- | --- | --- |
| `connection` | (root) | Plan 018 |
| `signal` | (root) | Plan 018 |
| `offload` | (root) | Plan 018 |
| `quic/conn` | (root) | Plan 018 |
| `http/v3` | `http/v2/hpack` | Plan 019 |

HTTP/3 imports a lower layer but reaches inside HTTP/2 for its HPACK package. Plan 019 moves that package to `http/hpack`. When the last import matching an exception disappears, the harness reports the stale entry so it can be deleted.
