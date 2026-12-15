# async

async is a task scheduler, reactor, sockets, TLS, QUIC and offload pool for Odin, with HTTP/1.1, HTTP/2, HTTP/3 and WebSocket servers and clients on top. It is the runtime of the Saba web server and the surf client. A program imports `shared:async` and nothing else of it: one `Server` and one `Client` speak all three HTTP versions, and the per-protocol, transport and codec layers they are built from are in the same package.

## Requirements

The library builds only against the Odin fork `github.com/dvrd/Odin` (branch `experimental`), checked out at `~/dev/oss/Odin`; `odin` on `PATH` must be that compiler, or set `ODIN` to it. `ODIN_COMMIT` records the fork commit that CI tests with. The library takes `core:net`, `core:crypto/x509` and `core:encoding/pem` from the fork, so a stock Odin does not compile it. Running the suites needs more tools (curl with HTTP/3, nghttp2, nghttp3, ngtcp2 and more, from Homebrew or apt; [docs/testing.md](docs/testing.md) lists them); using the library needs only the compiler.

An HTTP/3 server asks the system for a 4 MiB UDP receive buffer (`H3_Server_Config.receive_buffer_bytes`), so that a burst of datagrams waits in the kernel instead of being dropped. Linux caps the request at `net.core.rmem_max`, 212,992 octets on most distributions: a host that serves many HTTP/3 connections raises it to the size asked for, for instance `sysctl -w net.core.rmem_max=4194304` (and in `/etc/sysctl.d/` to keep it). macOS grants at most `kern.ipc.maxsockbuf`, 8 MiB by default, and how it treats a larger request depends on the release: macOS 27 caps it at that limit, while earlier releases refuse it (`ENOBUFS`) once it passes about 8/9 of the limit, a little over 7 MiB by default, and the socket keeps the system's default buffer instead. `h3_server_stats`, or `server_h3_stats` for the unified `Server`, reports what each listener asked for and the smallest buffer the system granted one of the port's listeners (`receive_buffer_wanted`, `receive_buffer_granted`): a host checks that the granted size is not below the wanted one.

## Depending on it

Releases are tags named `vMAJOR.MINOR.PATCH` ([docs/releases.md](docs/releases.md)). A consumer pins a tag in KRS and builds with a `shared` collection whose `async` entry is that checkout's `src`:

```sh
odin build . -collection:shared=DIR     # DIR/async is this repository's src
```

```odin
import async "shared:async"
```

Before v1.0.0 any release may break; [docs/migration.md](docs/migration.md) lists what changed in each release and what a host must check before it bumps its pin. From v1.0.0 the stable tier keeps its API in every minor and patch release; [docs/releases.md](docs/releases.md#compatibility) says what is promised and how each kind of change is released.

## A server

A handler runs again on every change of its request and returns `.Waiting`, `.Yield` or `.Done`. A fixed answer takes one call: `response_bytes` (or `response_text`) copies the status, headers and body, the server owns the response until it is sent, and the handler returns `.Done` at once. The complete program is [examples/server/main.odin](examples/server/main.odin); this is its handler:

```odin
handle :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	body := fmt.tprintf("hello %s\n", async.request_path(r))
	// The body is copied and the server sends it: the handler is done. On an
	// error nothing was answered, and .Done answers 500 or resets the stream.
	_ = async.response_text(w, 200, body)
	return .Done
}
```

A handler that streams its body or reads the request first keeps its state in `request.user` and its `Exchange_Body` alive until `request_closed`: `response_exchange_init`, `exchange_respond`, `exchange_submit`, `exchange_finish` and `response_send`, then `exchange_destroy` once the request closed.

`server_begin` runs on the server's task. Leave `Server_Config.tls` nil for cleartext HTTP/1.1; with `certificates` from `certificate_from_pem` (or a `get_certificate` callback that picks one per ClientHello) and `protocols = {.HTTP1, .HTTP2, .HTTP3}` the same handler serves all three versions. HTTP/1.1 and HTTP/2 share the TCP port. HTTP/3 listens on `quic_port`: set it to that same port, or leave it zero and the kernel picks a UDP port, which `server_quic_port` reports.

## A client

A `Client` is one origin's connections. `client_exchange_begin` starts a request; `client_exchange_head` and `client_exchange_read` return `.Pending` until the I/O they wait for resumes the task. The complete program is [examples/client/main.odin](examples/client/main.odin); this starts the request:

```odin
	config := async.Client_Config {
		dial = {host = "127.0.0.1", port = 8080},
	}
	f.error = async.client_begin(&f.client, &f.task, config)
	if f.error == nil {
		f.request = {
			method = .GET,
			url    = "http://127.0.0.1:8080/hello",
		}
		deadline := async.deadline_after(f.runtime, 10 * time.Second)
		f.error = async.client_exchange_begin(&f.client, &f.exchange, &f.request, -1, {deadline = deadline})
	}
```

## A websocket

`ws_accept` turns a request into a `WS_Session` over HTTP/1.1, HTTP/2 (RFC 8441) or HTTP/3 (RFC 9220). The complete echo server is [examples/websocket/main.odin](examples/websocket/main.odin):

```odin
echo :: proc(s: ^async.WS_Session, message: ^async.WS_Message, user: rawptr) {
	async.ws_session_message_send(s, message.kind, message.payload)
}

handle :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	state := cast(^Session)r.user
	if async.request_closed(r) {
		if state != nil {
			if state.open {
				async.ws_session_destroy(&state.session)
			}
			free(state)
			r.user = nil
		}
		return .Done
	}
	if async.request_path(r) != "/ws" {
		return .Done
	}
	if state == nil {
		state = new(Session)
		r.user = state
	}
	if state.open {
		return .Waiting
	}
	error := async.ws_accept(r, w, {}, &state.session, {events = {on_message = echo}})
	switch error {
	case nil:
		state.open = true
	case .Pending:
	case:
		return .Done
	}
	return .Waiting
}
```

`ws_dial_begin`, `ws_connect_h2` and `ws_connect_h3` are the client side.

`task examples` compiles the four programs under `examples/` (client, echo, server, websocket) and checks that every `odin` block above is a verbatim excerpt of one of them.

## Where things are

Start at the top and go down only when the common case does not fit:

| Layer | Names | What it is | v1 promise |
| --- | --- | --- | --- |
| Unified | `Server`, `server_*`, `Client`, `client_*` | One handler or one request API over HTTP/1.1, HTTP/2 and HTTP/3 | Stable |
| Per protocol | `H1_*`, `H2_*`, `H3_*` | The protocol facades the unified ones pick from, for a host that wants one version | Internal (their configs are named by the unified configs, contents not promised) |
| Transport | `Stream`, `dial_*`, `accept_*`, `stream_*` | A plain or TLS byte stream with DNS, an address policy and ALPN | Stable: `Stream`, `dial_*` and the `stream_*` a caller drives; internal: `accept_tls_*` |
| WebSocket | `WS_Session`, `ws_*` | Sessions over any of the three versions | Stable: `ws_accept`, `ws_dial_*`, `ws_session_*` operations; internal: `ws_connect_h2`/`ws_connect_h3` |
| Helpers | `Deferred`, `Body_Encoder`, `Body_Decoder`, `coding_*`, `Budget_*`, `owned_*` | Wake a task from another thread, gzip and brotli a step at a time, resource scopes, owned byte chunks | Stable: `Deferred`, `coding_encode_smaller`, `coding_token`, `Signal`, `offload_*`; internal: `Body_Encoder`/`Body_Decoder`, `budget_*`, `owned_*` |
| Runtime | `Runtime`, `Task`, `init`, `spawn`, `register`, `listen`, `read`, `write` | The scheduler, the reactor and sockets | Stable: the lifecycle (`init` … `destroy`, `spawn`, `cancel`, `deadline_*`); internal: raw socket I/O (`listen`, `accept`, `read`, `write`, `register`, ...) |

`api/async.txt` lists every public name of the root in two tiers. The **stable** tier, the names in `api/stable-names.txt`, is what v1 promises: from v1.0.0 a release that removes or changes one of its lines is a major. Every other root name is the **internal** tier: public, recorded in the same file, and free to change in a minor release. A name the root does not have is public in its own package (`shared:async/runtime`, `shared:async/http/v2`, `shared:async/tls`, ...): nothing is made private to tidy the API.

## API rules

`shared:async` covers the common case, about 90% of programs. A niche customisation may import a deeper public package; when a consumer needs many deep names, the facade has a gap and the fix is in the facade. Breaking changes land before v1.0.0 without deprecation aliases.

## Documentation

- [docs/naming.md](docs/naming.md): the prefixes, lifecycle verbs and parameter order every facade follows.
- [docs/errors.md](docs/errors.md): one `Error` union of causes, the failure accessors and teardown after cancel.
- [docs/configs.md](docs/configs.md): the rules every config follows, budget scopes and timeouts.
- [docs/migration.md](docs/migration.md): what each release changed and what to check.
- [docs/architecture.md](docs/architecture.md): the capsule layers and the facades.
- [docs/roadmap.md](docs/roadmap.md): what async does not do yet, the decision taken on each and what would start the work.
- [docs/testing.md](docs/testing.md), [docs/releases.md](docs/releases.md) and [AGENTS.md](AGENTS.md): for contributors.
