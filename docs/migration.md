# Migrating between releases

Each section lists the changes a consumer such as Saba or surf must make when it moves its pin past the release that carries them.

## Transport (plan 020)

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

## Budgets, owned and hpack (plan 019)

Resource scopes and the allocator that charges them are now one package, and two packages left the directories they had no tie to. Behaviour is unchanged.

### Imports

| Old import | New import |
| --- | --- |
| `shared:async/sync/budget` (usually aliased `budget`, `scopes` or `resources`) | `import "shared:async/budget"` |
| `shared:async/mem/budget` (usually aliased `charged`) | `import "shared:async/budget"` |
| `shared:async/mem/owned` | `import "shared:async/owned"` |
| `shared:async/http/v2/hpack` | `import "shared:async/http/hpack"` |

A file that imported both budget packages keeps one import. Drop the aliases: calls become `budget.X`.

### Renamed names

Only the allocator side (the former `mem/budget`) changes names, where the two packages declared the same one. Every other name keeps its name.

| Old (`mem/budget`) | New (`budget`) |
| --- | --- |
| `Error` | `Allocator_Error` |
| `Error_Kind` | `Allocator_Error_Kind` |
| `release` (releases a `Binding`) | `binding_release` |

The scope side's `budget.Error` and `budget.release` (which releases a `Lease`) are unchanged.

### Mechanical rewrite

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

### Private fields

Fields that start with `_` are private and may change without notice. A consumer that reads one, such as the `_node` of a `Scope` or `Lease` (found as `charged._node` in the usage survey for this change) or the `_state` of a `Binding`, must stop. To ask whether a scope refers to a scope node, use `budget.managed(scope)`.
