package async_e2e

// The websocket facade (src/websocket.odin) over real loopback sockets: the
// facade server against the facade client over HTTP/1.1 (ws_accept_h1,
// ws_dial_*), HTTP/2 extended CONNECT (ws_accept_h2, ws_connect_h2) and
// HTTP/3 extended CONNECT (ws_accept_h3, ws_connect_h3), with text, binary,
// fragmented messages, ping/pong and the close handshake; the independent
// RFC 6455 peer program (tests/integration/websocket/peer) and curl's ws:// client
// against the facade server; a raw client whose first frame travels in the
// same segment as its upgrade request (prefetched bytes); a version 8 (hybi
// draft) request accepted and a version 12 request refused with 426; and
// HTTP/2 and HTTP/3 server sessions whose idle timeout fires with no traffic
// (h2_tunnel_wake_at, h3_tunnel_wake_at). No independent RFC 8441 or RFC
// 9220 peer exists, so HTTP/2 and HTTP/3 are tested facade against facade.

import "base:runtime"
import "core:bytes"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"
import http "shared:async/http"
import hpack "shared:async/http/hpack"
import http2 "shared:async/http/v2"
import websocket "shared:async/websocket"

WSE_MAX_CONNECTIONS :: 8
WSE_BIG :: 100000
WSE_FRAME :: 4096
WSE_GREETING :: "hello from async"

wse_big_byte :: proc(i: int) -> u8 {
	return u8((i * 7 + 3) % 251)
}

wse_runtime :: proc() -> ^async.Runtime {
	r := new(async.Runtime, runtime.heap_allocator())
	assert(async.init(r, {workers = 2, task_capacity = 24, io_capacity = 48}) == nil)
	assert(async.start(r) == nil)
	return r
}

wse_end_runtime :: proc(t: ^testing.T, r: ^async.Runtime) {
	end_runtime(t, r)
	free(r, runtime.heap_allocator())
}

// Accepts an origin from loopback only; selects the first subprotocol offered.
WSE_POLICY :: async.WS_Accept_Policy {
	origin = proc(origin: string, user: rawptr) -> bool {
		return strings.has_prefix(origin, "http://127.0.0.1")
	},
	choose_subprotocol = proc(offered: []string, user: rawptr) -> (string, bool) {
		if len(offered) == 0 {
			return "", true
		}
		return offered[0], true
	},
}

// What one side of a session saw.
WSE_Seen :: struct {
	texts:    [dynamic]string,
	binaries: [dynamic][]u8,
	close:    async.WS_Close,
	closed:   bool,
	stats:    async.WS_Stats,
	protocol: [32]u8,
	protocol_n: int,
	// Close after this many messages arrived (zero: never).
	close_after: int,
}

wse_seen_free :: proc(seen: ^WSE_Seen) {
	for text in seen.texts {
		delete(text, runtime.heap_allocator())
	}
	for binary in seen.binaries {
		delete(binary, runtime.heap_allocator())
	}
	delete(seen.texts)
	delete(seen.binaries)
}

wse_record :: proc(seen: ^WSE_Seen, message: ^async.WS_Message) {
	context.allocator = runtime.heap_allocator()
	if message.kind == .Text {
		append(&seen.texts, strings.clone(string(message.payload)))
	} else {
		append(&seen.binaries, bytes.clone(message.payload))
	}
}

// An echo server's events: every message goes back as it came.
wse_echo_events :: proc(seen: ^WSE_Seen) -> async.WS_Events {
	return {
		on_message = proc(s: ^async.WS_Session, message: ^async.WS_Message, user: rawptr) {
			wse_record(cast(^WSE_Seen)user, message)
			_ = async.ws_session_message_send(s, message.kind, message.payload)
		},
		on_close = wse_on_close,
		user = seen,
	}
}

// A client's events: record, and close once close_after messages arrived.
wse_client_events :: proc(seen: ^WSE_Seen) -> async.WS_Events {
	return {
		on_message = proc(s: ^async.WS_Session, message: ^async.WS_Message, user: rawptr) {
			seen := cast(^WSE_Seen)user
			wse_record(seen, message)
			if seen.close_after > 0 && len(seen.texts) + len(seen.binaries) == seen.close_after {
				_ = async.ws_session_close(s, 1000, "done")
			}
		},
		on_close = wse_on_close,
		user = seen,
	}
}

wse_on_close :: proc(s: ^async.WS_Session, close: ^async.WS_Close, user: rawptr) {
	seen := cast(^WSE_Seen)user
	seen.close, seen.closed = close^, true
	seen.stats = async.ws_session_stats(s)
	seen.protocol_n = copy(seen.protocol[:], async.ws_session_protocol(s))
}

// What the client sends once open: text, a small binary, a binary of WSE_BIG
// bytes (fragmented at WSE_FRAME), and a Ping.
wse_send_script :: proc(s: ^async.WS_Session, size := WSE_BIG) -> bool {
	big := make([]u8, size, runtime.heap_allocator())
	defer delete(big, runtime.heap_allocator())
	for &c, i in big {
		c = wse_big_byte(i)
	}
	ok := async.ws_session_message_send(s, .Text, transmute([]u8)string("hello")) == nil
	ok = ok && async.ws_session_message_send(s, .Binary, []u8{1, 2, 3}) == nil
	ok = ok && async.ws_session_message_send(s, .Binary, big) == nil
	ok = ok && async.ws_session_ping(s, transmute([]u8)string("p1")) == nil
	return ok
}

// The echoes the script expects, and the frames each side reads: three
// messages (the big one in 25 frames), plus the Pong or the Ping, plus the
// Close.
wse_script_frames :: proc(size: int) -> u64 {
	return u64(1 + 1 + (size + WSE_FRAME - 1) / WSE_FRAME + 1 + 1)
}

wse_expect_script :: proc(t: ^testing.T, name: string, client, server: ^WSE_Seen, size := WSE_BIG) {
	testing.expectf(t, len(client.texts) == 1 && client.texts[0] == "hello", "%s: the text came back: %v", name, client.texts[:])
	testing.expectf(t, len(client.binaries) == 2, "%s: both binaries came back", name)
	if len(client.binaries) == 2 {
		testing.expectf(t, bytes.equal(client.binaries[0], []u8{1, 2, 3}), "%s: the small binary", name)
		big := client.binaries[1]
		same := len(big) == size
		for c, i in big {
			if !same {
				break
			}
			same = c == wse_big_byte(i)
		}
		testing.expectf(t, same, "%s: the %d byte binary came back intact (%d bytes)", name, size, len(big))
	}
	testing.expectf(t, client.closed && server.closed, "%s: both sides reported the close", name)
	testing.expectf(t, client.close.reason == .Local_Close && client.close.clean, "%s: client close %v", name, client.close)
	testing.expectf(t, client.close.code == 1000 && client.close.peer_code == 1000, "%s: client codes %v", name, client.close)
	testing.expectf(t, server.close.reason == .Peer_Close && server.close.clean, "%s: server close %v", name, server.close)
	testing.expectf(t, server.close.peer_code == 1000, "%s: server peer code %v", name, server.close)
	testing.expectf(t, client.stats.frames_in == wse_script_frames(size), "%s: client frames in %d", name, client.stats.frames_in)
	testing.expectf(t, server.stats.frames_in == wse_script_frames(size), "%s: server frames in %d", name, server.stats.frames_in)
	testing.expectf(t, client.stats.messages_out == 3 && server.stats.messages_out == 3, "%s: messages out %v %v", name, client.stats, server.stats)
	testing.expectf(t, string(client.protocol[:client.protocol_n]) == "chat", "%s: client protocol %q", name, string(client.protocol[:client.protocol_n]))
	testing.expectf(t, string(server.protocol[:server.protocol_n]) == "chat", "%s: server protocol %q", name, string(server.protocol[:server.protocol_n]))
}

// --- an HTTP/1.1 site: a listener, and connections that upgrade ---

WSE_Site :: struct {
	r:        ^async.Runtime,
	task:     async.Task,
	listener: async.Socket,
	port:     int,
	conns:    [WSE_MAX_CONNECTIONS]^WSE_Conn,
	accepted: int,
	config:   async.WS_Session_Config,
	// Pull mode: no on_message; each connection takes its messages with
	// ws_session_message_next before it steps the session.
	pull:     bool,
	stopped:  sync.Sema,
}

WSE_Conn :: struct {
	site:     ^WSE_Site,
	task:     async.Task,
	socket:   async.Socket,
	stream:   async.Stream,
	conn:     async.H1_Server,
	session:  async.WS_Session,
	x:        async.Exchange_Body,
	step:     enum {
		Begin,
		Serve,
		Session,
		Close,
		Quiesce,
		Finished,
	},
	greet:    bool,
	accepted: bool,
	refusal:  async.WS_Refusal,
	seen:     WSE_Seen,
	// The upgrade request's target and its X-Test field.
	target:   [64]u8,
	target_n: int,
	x_test:   [16]u8,
	x_test_n: int,
	finished: sync.Sema,
}

wse_site_start :: proc(t: ^testing.T, site: ^WSE_Site, r: ^async.Runtime, config: async.WS_Session_Config) -> bool {
	site.r = r
	site.config = config
	site.task = {
		data      = site,
		resume    = wse_site_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			site := cast(^WSE_Site)data
			_ = async.close(site.listener)
			sync.post(&site.stopped)
			return .Done
		},
	}
	if !testing.expect(t, async.register(r, &site.task) == nil) {
		return false
	}
	listener, error := async.listen(r, &site.task, {net.IP4_Loopback, 0})
	if !testing.expectf(t, error == nil, "listen: %v", error) {
		return false
	}
	site.listener = listener
	endpoint, _ := async.bound_endpoint(listener)
	site.port = endpoint.port
	async.wake(r, &site.task)

	return true
}

// Stops the listener and waits for every connection to finish.
wse_site_stop :: proc(t: ^testing.T, site: ^WSE_Site) {
	testing.expect_value(t, async.cancel(site.r, &site.task), nil)
	testing.expect(t, sync.sema_wait_with_timeout(&site.stopped, 10 * time.Second))
	for i in 0 ..< sync.atomic_load(&site.accepted) {
		c := site.conns[i]
		if !sync.sema_wait_with_timeout(&c.finished, 10 * time.Second) {
			testing.expectf(t, false, "connection %d finished", i)
			async.cancel(site.r, &c.task)
			_ = sync.sema_wait_with_timeout(&c.finished, 10 * time.Second)
		}
	}
}

wse_site_free :: proc(site: ^WSE_Site) {
	for i in 0 ..< site.accepted {
		wse_seen_free(&site.conns[i].seen)
		free(site.conns[i], runtime.heap_allocator())
	}
}

wse_site_resume :: proc(data: rawptr) -> async.Resume_Result {
	site := cast(^WSE_Site)data
	for {
		socket, error := async.accept(site.listener)
		if error != nil {
			return .Waiting
		}
		index := sync.atomic_load(&site.accepted)
		if index == WSE_MAX_CONNECTIONS {
			net.close(socket)
			continue
		}
		c := new(WSE_Conn, runtime.heap_allocator())
		c.site = site
		c.task = {
			data      = c,
			resume    = wse_conn_resume,
			on_cancel = wse_conn_cancel,
			on_done   = proc(data: rawptr) {sync.post(&(cast(^WSE_Conn)data).finished)},
		}
		site.conns[index] = c
		sync.atomic_store(&site.accepted, index + 1)
		assert(async.register(site.r, &c.task) == nil)
		adopted: async.Runtime_Error
		c.socket, adopted = async.adopt(site.r, &c.task, socket)
		assert(adopted == nil)
		async.wake(site.r, &c.task)
	}
}

wse_conn_cancel :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^WSE_Conn)data
	#partial switch c.step {
	case .Begin:
		_ = async.close(c.socket)
		return .Done
	case .Session:
		if result := async.ws_session_cancel(&c.session); result != .Done {
			return result
		}
		wse_conn_release(c)
		return .Done
	case .Finished:
		return .Done
	}
	async.stream_abort(&c.stream)
	_ = async.stream_drive(&c.stream)
	if !async.stream_quiescent(&c.stream) {
		c.step = .Quiesce
		return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
	}
	wse_conn_release(c)
	return .Done
}

wse_conn_release :: proc(c: ^WSE_Conn) {
	async.ws_session_destroy(&c.session)
	async.h1_server_destroy(&c.conn)
	async.stream_destroy(&c.stream)
	async.exchange_destroy(&c.x)
	c.step = .Finished
}

wse_conn_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^WSE_Conn)data
	for {
		switch c.step {
		case .Begin:
			if error := async.accept_tcp(&c.stream, &c.task, c.socket, {}); error != nil {
				_ = async.close(c.socket)
				c.step = .Finished
				return .Done
			}
			if error := async.h1_server_begin(&c.conn, &c.task, &c.stream, {}, wse_handler, c); error != nil {
				c.step = .Close
				continue
			}
			c.step = .Serve
		case .Serve:
			result := async.h1_server_resume(&c.conn)
			if result != .Done {
				return result
			}
			up, upgraded := async.h1_server_detach(&c.conn)
			if !upgraded || !c.accepted {
				c.step = .Close
				continue
			}
			bound := async.ws_session_bind(&c.session, up)
			// The session copied the prefetched bytes: the connection may go.
			async.h1_server_destroy(&c.conn)
			if bound != nil {
				async.ws_session_destroy(&c.session)
				c.step = .Close
				continue
			}
			if c.greet {
				_ = async.ws_session_message_send(&c.session, .Text, transmute([]u8)string(WSE_GREETING))
				_ = async.ws_session_close(&c.session, 1000, "greeted")
			}
			c.step = .Session
		case .Session:
			if c.site.pull {
				// What waits since the last step is echoed, then the step.
				for {
					message: async.WS_Message
					if async.ws_session_message_next(&c.session, &message) != nil {
						break
					}
					wse_record(&c.seen, &message)
					_ = async.ws_session_message_send(&c.session, message.kind, message.payload)
				}
			}
			result := async.ws_session_resume(&c.session)
			if result != .Done {
				return result
			}
			// The session closed the Stream and saw it quiescent.
			wse_conn_release(c)
			return .Done
		case .Close:
			error := async.stream_close(&c.stream, {})
			if error == .Pending {
				return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
			}
			c.step = .Quiesce
		case .Quiesce:
			_ = async.stream_drive(&c.stream)
			if !async.stream_quiescent(&c.stream) {
				return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
			}
			wse_conn_release(c)
			return .Done
		case .Finished:
			return .Done
		}
	}
}

// /greet sends a greeting and closes; any other path echoes. A refused
// upgrade is answered with its status and fields.
wse_handler :: proc(conn: ^async.H1_Server, request: ^async.H1_Request, user: rawptr) -> async.Resume_Result {
	c := cast(^WSE_Conn)user
	c.greet = request.path == "/greet"
	c.target_n = copy(c.target[:], request.path)
	for field in request.headers {
		if strings.equal_fold(field.name, "X-Test") {
			c.x_test_n = copy(c.x_test[:], field.value)
		}
	}
	config := c.site.config
	config.events = wse_echo_events(&c.seen)
	if c.site.pull {
		config.events = {on_close = wse_on_close, user = &c.seen}
	}
	refusal, error := async.ws_accept_h1(conn, request, WSE_POLICY, &c.session, config)
	c.refusal = refusal
	if error == nil && refusal.status == 0 {
		c.accepted = true
		return .Done
	}
	status := refusal.status if refusal.status != 0 else 500
	assert(async.exchange_init(&c.x, .GET) == nil)
	head := http.Response_Head {
		status         = status,
		headers        = refusal.headers[:refusal.header_count],
		content_length = 0,
	}
	assert(async.exchange_respond(&c.x, head) == nil)
	assert(async.exchange_finish(&c.x) == nil)
	assert(async.h1_respond(conn, &c.x) == nil)

	return .Done
}

// --- the HTTP/1.1 facade client ---

WSE_Client :: struct {
	task:     async.Task,
	r:        ^async.Runtime,
	port:     int,
	path:     string,
	stream:   async.Stream,
	dial:     async.WS_Dial,
	session:  async.WS_Session,
	step:     enum {
		Dial,
		Session,
		Abort,
		Finished,
	},
	begun:    bool,
	error:    async.Error,
	// ws_dial_failure and ws_dial_status once ws_dial_finish returned.
	failure:  async.Error,
	status:   int,
	// The Origin the request names; empty is http://127.0.0.1.
	origin:   string,
	seen:     WSE_Seen,
	finished: sync.Sema,
}

wse_client_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^WSE_Client)data
	for {
		switch c.step {
		case .Dial:
			if !c.begun {
				c.begun = true
				config := async.WS_Dial_Config {
					dial = async.Dial_Config {
						host     = "127.0.0.1",
						port     = c.port,
						deadline = async.deadline_after(c.r, 10 * time.Second),
					},
					options = {
						authority    = fmt.tprintf("127.0.0.1:%d", c.port),
						path         = c.path,
						origin       = c.origin if len(c.origin) > 0 else "http://127.0.0.1",
						subprotocols = {"chat", "superchat"},
						headers      = {{"X-Test", "1"}},
					},
					session = {max_frame_bytes = WSE_FRAME, events = wse_client_events(&c.seen)},
				}
				if error := async.ws_dial_begin(&c.dial, &c.task, &c.stream, config); error != nil {
					c.error = error
					c.step = .Finished
					continue
				}
			}
			error := async.ws_dial_finish(&c.dial, &c.session)
			if error == .Pending {
				wait := async.ws_dial_wait(&c.dial)
				if wait == .Pending {
					return .Waiting
				}
				if wait == nil {
					return .Yield
				}
				error = wait
			}
			c.failure = async.ws_dial_failure(&c.dial)
			c.status = async.ws_dial_status(&c.dial)
			async.ws_dial_destroy(&c.dial)
			if error != nil {
				c.error = error
				async.stream_abort(&c.stream)
				c.step = .Abort
				continue
			}
			if !wse_send_script(&c.session) {
				c.error = async.General_Error.Invalid_Config
			}
			c.step = .Session
		case .Session:
			result := async.ws_session_resume(&c.session)
			if result != .Done {
				return result
			}
			async.ws_session_destroy(&c.session)
			async.stream_destroy(&c.stream)
			c.step = .Finished
		case .Abort:
			_ = async.stream_drive(&c.stream)
			if !async.stream_quiescent(&c.stream) {
				return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
			}
			async.stream_destroy(&c.stream)
			c.step = .Finished
		case .Finished:
			return .Done
		}
	}
}

wse_client_run :: proc(t: ^testing.T, c: ^WSE_Client, r: ^async.Runtime, port: int, path: string) {
	c.r, c.port, c.path = r, port, path
	c.seen.close_after = 3
	c.task = {
		data      = c,
		resume    = wse_client_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			c := cast(^WSE_Client)data
			if c.step == .Session {
				if result := async.ws_session_cancel(&c.session); result != .Done {
					return result
				}
				async.ws_session_destroy(&c.session)
				async.stream_destroy(&c.stream)
				return .Done
			}
			async.ws_dial_destroy(&c.dial)
			async.stream_abort(&c.stream)
			_ = async.stream_drive(&c.stream)
			if async.stream_quiescent(&c.stream) {
				async.stream_destroy(&c.stream)
				return .Done
			}
			return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
		},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^WSE_Client)data).finished)},
	}
	assert(async.spawn(r, &c.task) == nil)
	if !sync.sema_wait_with_timeout(&c.finished, 30 * time.Second) {
		testing.expect(t, false, "the client finished in time")
		async.cancel(r, &c.task)
		_ = sync.sema_wait_with_timeout(&c.finished, 10 * time.Second)
	}
}

// The facade client against the facade server over HTTP/1.1: text, binary, a
// fragmented 100 KB binary each way, a Ping answered with a Pong, the
// subprotocol, and the client's close handshake. The request target keeps
// its query (RFC 6455 section 4.1: the resource name is path and query), and
// the extra fields of WS_Client_Options.headers reach the server.
@(test)
ws_h1_facade_client_against_facade_server :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r := wse_runtime()
	site := new(WSE_Site, allocator)
	defer free(site, allocator)
	if !wse_site_start(t, site, r, {max_frame_bytes = WSE_FRAME}) {
		return
	}
	c := new(WSE_Client, allocator)
	defer free(c, allocator)
	wse_client_run(t, c, r, site.port, "/echo?room=1")
	wse_site_stop(t, site)

	testing.expectf(t, c.error == nil, "the client ran: %v", c.error)
	testing.expect_value(t, site.accepted, 1)
	if site.accepted == 1 {
		conn := site.conns[0]
		testing.expect_value(t, string(conn.target[:conn.target_n]), "/echo?room=1")
		testing.expect_value(t, string(conn.x_test[:conn.x_test_n]), "1")
		server := &site.conns[0].seen
		wse_expect_script(t, "HTTP/1.1", &c.seen, server)
		testing.expect_value(t, len(server.texts), 1)
		testing.expect_value(t, len(server.binaries), 2)
	}
	wse_seen_free(&c.seen)
	wse_site_free(site)
	wse_end_runtime(t, r)
}

// An upgrade the server answers with something other than 101 (here, 403 for
// an Origin its policy rejects) fails ws_dial_finish with .Policy_Refused and
// leaves the status in ws_dial_status. ws_dial_failure names the handshake
// field that was wrong, as its first rule says (the status, here), not the
// Error that ws_dial_finish returned. A dial that succeeded has no failure.
@(test)
ws_dial_failure_names_the_refusal :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r := wse_runtime()
	site := new(WSE_Site, allocator)
	defer free(site, allocator)
	if !wse_site_start(t, site, r, {max_frame_bytes = WSE_FRAME}) {
		return
	}
	refused := new(WSE_Client, allocator)
	defer free(refused, allocator)
	refused.origin = "http://evil.example"
	wse_client_run(t, refused, r, site.port, "/echo")
	accepted := new(WSE_Client, allocator)
	defer free(accepted, allocator)
	wse_client_run(t, accepted, r, site.port, "/echo")
	wse_site_stop(t, site)

	testing.expect_value(t, refused.error, async.Error(.Policy_Refused))
	testing.expect_value(t, refused.failure, async.Error(websocket.Upgrade_Error.Invalid_Status))
	testing.expect_value(t, refused.status, 403)
	testing.expect_value(t, accepted.error, nil)
	testing.expect_value(t, accepted.failure, nil)
	wse_seen_free(&refused.seen)
	wse_seen_free(&accepted.seen)
	wse_site_free(site)
	wse_end_runtime(t, r)
}

// The same script against a pull-mode server (WS_Events.on_message nil): the
// step that holds a message returns .Yield, so the connection's next resume
// takes it with ws_session_message_next and echoes it. The step used to arm
// nothing and return .Waiting, which parked the connection's task for good
// with the first message held.
@(test)
ws_h1_pull_mode_server_echoes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r := wse_runtime()
	site := new(WSE_Site, allocator)
	defer free(site, allocator)
	site.pull = true
	if !wse_site_start(t, site, r, {max_frame_bytes = WSE_FRAME}) {
		return
	}
	c := new(WSE_Client, allocator)
	defer free(c, allocator)
	wse_client_run(t, c, r, site.port, "/echo")
	wse_site_stop(t, site)

	testing.expectf(t, c.error == nil, "the client ran: %v", c.error)
	testing.expect_value(t, site.accepted, 1)
	if site.accepted == 1 {
		server := &site.conns[0].seen
		wse_expect_script(t, "HTTP/1.1 pull", &c.seen, server)
		testing.expect_value(t, len(server.texts), 1)
		testing.expect_value(t, len(server.binaries), 2)
	}
	wse_seen_free(&c.seen)
	wse_site_free(site)
	wse_end_runtime(t, r)
}

// --- raw clients: the prefetched first frame, and a refused version ---

// One upgrade request and a masked text frame in one send; returns the
// response head and what followed it.
wse_raw_upgrade :: proc(port: int, version: string, frame_text: string, extra := "") -> (head: string, rest: []u8, ok: bool) {
	socket, error := e2e_dial_tcp({net.IP4_Loopback, port})
	if error != nil {
		return
	}
	defer e2e_close_tcp(socket)
	_ = net.set_option(socket, .Receive_Timeout, 5 * time.Second)
	request := fmt.tprintf(
		"GET /echo HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: %s\r\n%s",
		port,
		version,
		extra if extra != "" else "\r\n",
	)
	segment: [512]u8
	n := copy(segment[:], request)
	if frame_text != "" {
		written, encoded := websocket.frame_encode(segment[n:], true, .Text, transmute([]u8)frame_text, {7, 7, 7, 7}, true)
		assert(encoded == .None)
		n += written
	}
	if sent, send_error := net.send_tcp(socket, segment[:n]); send_error != nil || sent != n {
		return
	}
	wire := make([]u8, 1024, context.temp_allocator)
	used := 0
	for {
		got, received := net.recv_tcp(socket, wire[used:])
		if received != nil || got <= 0 {
			break
		}
		used += got
		if split := bytes.index(wire[:used], {'\r', '\n', '\r', '\n'}); split >= 0 {
			// The 101 is followed by an echo of two header bytes and the text;
			// a refusal (an unsupported version, sent without a frame, or a
			// request with a body) by nothing read here.
			if version != "13" && frame_text == "" || extra != "" || used >= split + 4 + 2 + len(frame_text) {
				break
			}
		}
	}
	split := bytes.index(wire[:used], {'\r', '\n', '\r', '\n'})
	if split < 0 {
		return
	}

	return string(wire[:split]), wire[split + 4:used], true
}

// A client whose first frame arrives in the same segment as its upgrade
// request: the server reads it from the bytes prefetched past the head. A
// version 8 request, a hybi draft with the same framing, is accepted; a
// version 12 request is refused with 426 naming versions 13, 8 and 7.
@(test)
ws_h1_prefetched_first_frame_and_refusal :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	r := wse_runtime()
	site := new(WSE_Site, allocator)
	defer free(site, allocator)
	if !wse_site_start(t, site, r, {}) {
		return
	}
	head, rest, ok := wse_raw_upgrade(site.port, "13", "early bird")
	testing.expect(t, ok, "the upgrade answered")
	testing.expectf(t, strings.has_prefix(head, "HTTP/1.1 101 "), "101: %q", head)
	testing.expect(t, strings.contains(head, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "the accept key")
	header, consumed, error := websocket.frame_header_decode(rest, false)
	testing.expectf(t, error == .None && header.opcode == .Text, "the echo frame: %v", error)
	if error == .None {
		testing.expect_value(t, string(rest[consumed:][:header.payload_length]), "early bird")
	}

	draft_head, draft_rest, draft_ok := wse_raw_upgrade(site.port, "8", "draft")
	testing.expect(t, draft_ok, "the draft upgrade answered")
	testing.expectf(t, strings.has_prefix(draft_head, "HTTP/1.1 101 "), "101 for version 8: %q", draft_head)
	header, consumed, error = websocket.frame_header_decode(draft_rest, false)
	testing.expectf(t, error == .None && header.opcode == .Text, "the draft echo frame: %v", error)
	if error == .None {
		testing.expect_value(t, string(draft_rest[consumed:][:header.payload_length]), "draft")
	}

	refused, _, answered := wse_raw_upgrade(site.port, "12", "")
	testing.expect(t, answered, "the refusal answered")
	testing.expectf(t, strings.has_prefix(refused, "HTTP/1.1 426 "), "426: %q", refused)
	testing.expect(t, strings.contains(refused, "Sec-WebSocket-Version: 13, 8, 7"), "426 names versions 13, 8 and 7")
	wse_site_stop(t, site)
	testing.expect_value(t, site.accepted, 3)
	if site.accepted == 3 {
		first := site.conns[0]
		testing.expect(t, len(first.seen.texts) == 1 && first.seen.texts[0] == "early bird", "the server read the prefetched frame")
		testing.expect_value(t, site.conns[2].refusal.status, 426)
		testing.expect_value(t, site.conns[2].refusal.upgrade, websocket.Upgrade_Error.Unsupported_Version)
	}
	wse_site_free(site)
	wse_end_runtime(t, r)
}

// An upgrade request that carries a body, by Content-Length or chunked, is
// refused with 400 and no 101: the handshake is a GET (RFC 6455 section 4.1),
// whose content has no defined semantics (RFC 9110 section 9.3.1), and bytes
// after the head would be read as frames. An Origin the accept policy
// rejects is refused with 403 (RFC 6455 section 4.2.1), also when a version 8
// client (hybi draft 08-10) carries it in Sec-WebSocket-Origin, the drafts'
// name for the field.
@(test)
ws_h1_upgrade_refused_for_a_body_or_a_foreign_origin :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	r := wse_runtime()
	site := new(WSE_Site, allocator)
	defer free(site, allocator)
	if !wse_site_start(t, site, r, {}) {
		return
	}
	bodies := []string {
		"Content-Length: 5\r\n\r\nhello",
		"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
	}
	for body in bodies {
		head, _, answered := wse_raw_upgrade(site.port, "13", "", body)
		testing.expectf(t, answered, "%q: answered", body)
		testing.expectf(t, strings.has_prefix(head, "HTTP/1.1 400 "), "%q: %q", body, head)
	}
	// An Origin the site's policy rejects: 403 on the wire.
	head, _, answered := wse_raw_upgrade(site.port, "13", "", "Origin: http://evil.example\r\n\r\n")
	testing.expect(t, answered, "the foreign origin was answered")
	testing.expectf(t, strings.has_prefix(head, "HTTP/1.1 403 "), "foreign origin: %q", head)
	draft, _, draft_answered := wse_raw_upgrade(site.port, "8", "", "Sec-WebSocket-Origin: http://evil.example\r\n\r\n")
	testing.expect(t, draft_answered, "the draft's foreign origin was answered")
	testing.expectf(t, strings.has_prefix(draft, "HTTP/1.1 403 "), "draft foreign origin: %q", draft)
	wse_site_stop(t, site)
	testing.expect_value(t, site.accepted, len(bodies) + 2)
	for i in 0 ..< min(site.accepted, len(bodies)) {
		testing.expect_value(t, site.conns[i].refusal.status, 400)
		testing.expect_value(t, site.conns[i].refusal.upgrade, websocket.Upgrade_Error.Unexpected_Field)
	}
	if site.accepted == len(bodies) + 2 {
		testing.expect_value(t, site.conns[len(bodies)].refusal.upgrade, websocket.Upgrade_Error.Invalid_Origin)
		testing.expect_value(t, site.conns[len(bodies) + 1].refusal.upgrade, websocket.Upgrade_Error.Invalid_Origin)
	}
	wse_site_free(site)
	wse_end_runtime(t, r)
}

// --- independent HTTP/1.1 clients ---

// The independent peer program of tests/integration/websocket (Core sockets and
// crypto, no library code) sends "ping" and expects it echoed unmasked.
@(test)
ws_h1_independent_peer_against_facade_server :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	r := wse_runtime()
	site := new(WSE_Site, allocator)
	defer free(site, allocator)
	if !wse_site_start(t, site, r, {}) {
		return
	}
	stdout, stderr, ran := wse_peer_program(site.port)
	testing.expectf(t, ran, "the peer ran: %s", stderr)
	testing.expect_value(t, stdout, "okami-ws-peer")
	wse_site_stop(t, site)
	testing.expect_value(t, site.accepted, 1)
	if site.accepted == 1 {
		seen := &site.conns[0].seen
		testing.expect(t, len(seen.texts) == 1 && seen.texts[0] == "ping", "the server read the peer's ping")
		testing.expect(t, seen.closed, "the session ended")
	}
	wse_site_free(site)
	wse_end_runtime(t, r)
}

// Builds and runs the peer program; ODIN, when set by the runner, is the
// staged compiler.
wse_peer_program :: proc(port: int) -> (stdout, stderr: string, ran: bool) {
	compiler := os.get_env("ODIN", context.temp_allocator)
	if compiler == "" {
		compiler = "odin"
	}
	work, made := os.make_directory_temp("", "async-ws-peer-*", context.temp_allocator)
	if made != nil {
		return "", fmt.tprintf("temp directory: %v", made), false
	}
	defer os.remove_all(work)
	binary := fmt.tprintf("%s/peer", work)
	state, _, build_err, error := os.process_exec(
		{
			command = {
				compiler,
				"build",
				#directory + "/../../integration/websocket/peer",
				"-thread-count:1",
				fmt.tprintf("-out:%s", binary),
			},
		},
		context.temp_allocator,
	)
	if error != nil || !state.exited || state.exit_code != 0 {
		return "", fmt.tprintf("build: %v %s", error, string(build_err)), false
	}
	run_state, out, err, run_error := os.process_exec({command = {binary, "127.0.0.1", fmt.tprintf("%d", port)}}, context.temp_allocator)

	return string(out), string(err), run_error == nil && run_state.exited && run_state.exit_code == 0
}

// curl's ws:// client (a second independent HTTP/1.1 client) reads the
// greeting the facade server sends, and the server's Close ends it. curl
// answers no Close of its own: it either leaves (the server's input ends,
// reason .Local_Close) or lingers until the close timeout (.Timeout); the
// server sent 1000 either way.
@(test)
ws_h1_curl_reads_a_greeting :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	curl, has_curl := interop_curl(t, .Curl_WebSocket)
	if !has_curl {
		return
	}
	allocator := runtime.heap_allocator()
	r := wse_runtime()
	site := new(WSE_Site, allocator)
	defer free(site, allocator)
	if !wse_site_start(t, site, r, {}) {
		return
	}
	state, out, err, error := os.process_exec(
		{
			command = {
				curl,
				"-sS",
				"--max-time",
				"10",
				"-H",
				"Origin: http://127.0.0.1",
				fmt.tprintf("ws://127.0.0.1:%d/greet", site.port),
			},
		},
		context.temp_allocator,
	)
	testing.expectf(t, error == nil && state.exited, "curl ran: %v", error)
	testing.expectf(t, strings.contains(string(out), WSE_GREETING), "curl printed the greeting: %q %q (exit %d)", string(out), string(err), state.exit_code)
	wse_site_stop(t, site)
	testing.expect_value(t, site.accepted, 1)
	if site.accepted == 1 {
		seen := &site.conns[0].seen
		testing.expect(t, seen.closed, "the session ended")
		testing.expectf(t, seen.close.reason == .Local_Close || seen.close.reason == .Timeout, "the server closed: %v", seen.close)
		testing.expectf(t, seen.close.code == 1000, "with 1000: %v", seen.close)
	}
	wse_site_free(site)
	wse_end_runtime(t, r)
}

// --- HTTP/2: one server connection, one client connection ---

WSE_H2_Server :: struct {
	task:    async.Task,
	socket:  async.Socket,
	stream:  async.Stream,
	server:  async.H2_Server,
	config:  async.WS_Session_Config,
	begun:   bool,
	serving: bool,
	seen:    WSE_Seen,
	accepts: int,
	// Requests that closed with a reset.
	resets:  int,
	// When the task retired (on_done).
	retired: time.Tick,
	done:    sync.Sema,
}

WSE_H2_Request :: struct {
	session:  async.WS_Session,
	x:        async.Exchange_Body,
	accepted: bool,
	refused:  bool,
}

wse_h2_server_resume :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^WSE_H2_Server)data
	if !s.begun {
		s.begun = true
		if async.accept_tcp(&s.stream, &s.task, s.socket, {}) != nil {
			_ = async.close(s.socket)
			return .Done
		}
		config := async.H2_Server_Config {
			enable_connect_protocol = true,
		}
		if async.h2_server_begin(&s.server, &s.task, &s.stream, config, wse_h2_handler, s) != nil {
			async.stream_abort(&s.stream)
			return .Done
		}
		s.serving = true
	}

	return async.h2_server_resume(&s.server)
}

wse_h2_handler :: proc(server: ^async.H2_Server, request: ^async.H2_Request, user: rawptr) -> async.Resume_Result {
	s := cast(^WSE_H2_Server)user
	q := cast(^WSE_H2_Request)request.user
	if q == nil {
		q = new(WSE_H2_Request, runtime.heap_allocator())
		request.user = q
	}
	if request.closed {
		if request.reset {
			s.resets += 1
		}
		async.ws_session_destroy(&q.session)
		async.exchange_destroy(&q.x)
		free(q, runtime.heap_allocator())
		request.user = nil
		return .Done
	}
	if q.accepted || q.refused {
		return .Waiting
	}
	config := s.config
	config.events = wse_echo_events(&s.seen)
	refusal, error := async.ws_accept_h2(server, request, WSE_POLICY, &q.session, config)
	if error == .Pending {
		return .Waiting
	}
	if error == nil && refusal.status == 0 {
		q.accepted = true
		s.accepts += 1
		return .Waiting
	}
	q.refused = true
	status := refusal.status if refusal.status != 0 else 500
	assert(async.exchange_init(&q.x, .GET) == nil)
	assert(async.exchange_respond(&q.x, {status = status, headers = refusal.headers[:refusal.header_count], content_length = 0}) == nil)
	assert(async.exchange_finish(&q.x) == nil)
	_ = async.h2_respond(server, request.id, &q.x)

	return .Waiting
}

WSE_H2_Client :: struct {
	task:         async.Task,
	r:            ^async.Runtime,
	port:         int,
	config:       async.WS_Session_Config,
	script:       bool,
	stream:       async.Stream,
	client:       async.H2_Client,
	x:            async.H2_Exchange,
	session:      async.WS_Session,
	dialing:      bool,
	serving:      bool,
	connected:    bool,
	session_done: bool,
	error:        async.Error,
	seen:         WSE_Seen,
	// When the task retired (on_done).
	retired:      time.Tick,
	finished:     sync.Sema,
}

wse_h2_client_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^WSE_H2_Client)data
	if !c.dialing {
		c.dialing = true
		config := async.Dial_Config {
			host     = "127.0.0.1",
			port     = c.port,
			deadline = async.deadline_after(c.r, 10 * time.Second),
		}
		if error := async.dial_begin(&c.stream, &c.task, config); error != nil {
			c.error = error
			return .Done
		}
	}
	if !c.serving {
		_ = async.stream_drive(&c.stream)
		error := async.dial_finish(&c.stream)
		if error == .Pending {
			return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
		}
		if error == nil {
			error = async.h2_client_begin(&c.client, &c.task, &c.stream, {})
		}
		if error != nil {
			c.error = error
			async.stream_abort(&c.stream)
			return .Done
		}
		c.serving = true
	}
	if !c.connected && !c.session_done {
		options := async.WS_Client_Options {
			authority    = fmt.tprintf("127.0.0.1:%d", c.port),
			path         = "/echo",
			origin       = "http://127.0.0.1",
			subprotocols = {"chat", "superchat"},
		}
		error := async.ws_connect_h2(&c.client, &c.x, options, &c.session, c.config)
		if error == .Pending {
			return async.h2_client_resume(&c.client)
		}
		if error != nil {
			c.error = error
			c.session_done = true
			_ = async.h2_client_shutdown(&c.client, {})
			return async.h2_client_resume(&c.client)
		}
		c.connected = true
		if c.script && !wse_send_script(&c.session) {
			c.error = async.General_Error.Invalid_Config
		}
	}
	if c.connected && !c.session_done {
		result := async.ws_session_resume(&c.session)
		if result != .Done {
			return result
		}
		async.ws_session_destroy(&c.session)
		async.h2_exchange_destroy(&c.x)
		c.session_done = true
		_ = async.h2_client_shutdown(&c.client, {})
	}

	return async.h2_client_resume(&c.client)
}

// Runs the HTTP/2 server on one accepted connection and the client against
// it until both retired.
wse_h2_run :: proc(t: ^testing.T, r: ^async.Runtime, server: ^WSE_H2_Server, client: ^WSE_H2_Client) {
	listener, port := loopback_listener()
	defer net.close(listener)
	client.r, client.port = r, port
	client.task = {
		data      = client,
		resume    = wse_h2_client_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			c := cast(^WSE_H2_Client)data
			if c.connected && !c.session_done {
				return async.ws_session_cancel(&c.session)
			}
			if c.serving {
				return async.h2_client_cancel(&c.client)
			}
			async.stream_abort(&c.stream)
			return .Done
		},
		on_done   = proc(data: rawptr) {
			c := cast(^WSE_H2_Client)data
			if c.connected && !c.session_done {
				async.ws_session_destroy(&c.session)
				async.h2_exchange_destroy(&c.x)
			}
			if c.serving {
				async.h2_client_destroy(&c.client)
			}
			if c.dialing {
				async.stream_destroy(&c.stream)
			}
			c.retired = time.tick_now()
			sync.post(&c.finished)
		},
	}
	assert(async.spawn(r, &client.task) == nil)

	socket, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == nil)
	server.task = {
		data      = server,
		resume    = wse_h2_server_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			s := cast(^WSE_H2_Server)data
			if s.serving {
				return async.h2_server_cancel(&s.server)
			}
			return .Done
		},
		on_done   = proc(data: rawptr) {
			s := cast(^WSE_H2_Server)data
			if s.serving {
				async.h2_server_destroy(&s.server)
			}
			if s.begun {
				async.stream_destroy(&s.stream)
			}
			s.retired = time.tick_now()
			sync.post(&s.done)
		},
	}
	assert(async.register(r, &server.task) == nil)
	adopted: async.Runtime_Error
	server.socket, adopted = async.adopt(r, &server.task, socket)
	assert(adopted == nil)
	assert(async.wake(r, &server.task))

	if !sync.sema_wait_with_timeout(&client.finished, 30 * time.Second) {
		testing.expect(t, false, "the client retired")
		async.cancel(r, &client.task)
		_ = sync.sema_wait_with_timeout(&client.finished, 10 * time.Second)
	}
	if !sync.sema_wait_with_timeout(&server.done, 30 * time.Second) {
		testing.expect(t, false, "the server retired")
		async.cancel(r, &server.task)
		_ = sync.sema_wait_with_timeout(&server.done, 10 * time.Second)
	}
}

// The facade client against the facade server over HTTP/2 extended CONNECT
// (RFC 8441): the same script as over HTTP/1.1.
@(test)
ws_h2_facade_client_against_facade_server :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	r := wse_runtime()
	server := new(WSE_H2_Server, allocator)
	defer free(server, allocator)
	server.config = {max_frame_bytes = WSE_FRAME}
	client := new(WSE_H2_Client, allocator)
	defer free(client, allocator)
	client.config = {max_frame_bytes = WSE_FRAME, events = wse_client_events(&client.seen)}
	client.seen.close_after = 3
	client.script = true
	wse_h2_run(t, r, server, client)
	wse_end_runtime(t, r)

	testing.expectf(t, client.error == nil, "the client ran: %v", client.error)
	testing.expect_value(t, server.accepts, 1)
	wse_expect_script(t, "HTTP/2", &client.seen, &server.seen)
	wse_seen_free(&client.seen)
	wse_seen_free(&server.seen)
}

// A websocket session over HTTP/2 that closes cleanly on both sides (Close
// frames exchanged) ends its stream with END_STREAM both ways: the client's
// h2_exchange_destroy right after the session ended never resets it, and the
// server's request never shows a reset. Twenty runs, since it is a race: the
// client closes the connection right after its END_STREAM, its socket answers
// the server's late frames with a TCP reset, and a loaded server could fail a
// write before it read that END_STREAM (it now reads on, h2_driver_write_lost).
@(test)
ws_h2_clean_close_never_resets_the_stream :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	resets := 0
	for run in 0 ..< 20 {
		r := wse_runtime()
		server := new(WSE_H2_Server, allocator)
		server.config = {max_frame_bytes = WSE_FRAME}
		client := new(WSE_H2_Client, allocator)
		client.config = {max_frame_bytes = WSE_FRAME, events = wse_client_events(&client.seen)}
		client.seen.close_after = 3
		client.script = true
		wse_h2_run(t, r, server, client)
		wse_end_runtime(t, r)

		testing.expectf(t, client.error == nil, "run %d: the client ran: %v", run, client.error)
		testing.expectf(t, client.seen.closed && client.seen.close.clean, "run %d: the client closed cleanly: %v", run, client.seen.close)
		testing.expectf(t, server.seen.closed && server.seen.close.clean, "run %d: the server closed cleanly: %v", run, server.seen.close)
		testing.expectf(t, server.resets == 0, "run %d: the server's request was reset", run)
		resets += server.resets
		wse_seen_free(&client.seen)
		wse_seen_free(&server.seen)
		free(server, allocator)
		free(client, allocator)
	}
	log.infof("clean websocket closes over HTTP/2: %d of 20 requests reset", resets)
}

// A websocket session over HTTP/2 that closes cleanly, then the client's
// GOAWAY and close: the server connection retires promptly after the client
// (h2_expect_close_gaps), twenty times over.
@(test)
ws_h2_server_retires_promptly_after_the_client_closes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	gaps: [20]time.Duration
	for &gap, run in gaps {
		r := wse_runtime()
		server := new(WSE_H2_Server, allocator)
		server.config = {max_frame_bytes = WSE_FRAME}
		client := new(WSE_H2_Client, allocator)
		client.config = {max_frame_bytes = WSE_FRAME, events = wse_client_events(&client.seen)}
		client.seen.close_after = 3
		client.script = true
		wse_h2_run(t, r, server, client)
		wse_end_runtime(t, r)

		testing.expectf(t, client.error == nil, "run %d: the client ran: %v", run, client.error)
		testing.expectf(t, server.seen.closed && server.seen.close.clean, "run %d: the server closed cleanly: %v", run, server.seen.close)
		gap = max(time.tick_diff(client.retired, server.retired), 0)
		wse_seen_free(&client.seen)
		wse_seen_free(&server.seen)
		free(server, allocator)
		free(client, allocator)
	}
	h2_expect_close_gaps(t, "websocket over HTTP/2", gaps[:])
}

// A raw HTTP/2 client (the engine over a socket, http2_server_test.odin's
// H2E_Client) opens a websocket, exchanges Close frames with the facade server
// and gets the server's END_STREAM, then closes the connection without
// sending its own END_STREAM. The connection ends under the request, which
// closes reset, and the server's session still reports the close it
// completed: clean, 1000 both ways. Before the fix the connection's end
// reached the handler before the tunnel's step: the handler destroyed the
// session, which never reported a close at all (a peer's RST_STREAM already
// went through the step first).
@(test)
ws_h2_server_reports_a_clean_close_a_reset_follows :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	r := wse_runtime()
	server := new(WSE_H2_Server, allocator)
	defer free(server, allocator)
	server.config = {max_frame_bytes = WSE_FRAME, ping_interval = -1}

	listener, port := loopback_listener()
	cl: H2E_Client
	h2e_client_init(&cl, port)
	socket, _, accept_error := e2e_accept_tcp(listener)
	net.close(listener)
	assert(accept_error == nil)
	server.task = {
		data      = server,
		resume    = wse_h2_server_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			s := cast(^WSE_H2_Server)data
			if s.serving {
				return async.h2_server_cancel(&s.server)
			}
			return .Done
		},
		on_done   = proc(data: rawptr) {
			s := cast(^WSE_H2_Server)data
			if s.serving {
				async.h2_server_destroy(&s.server)
			}
			if s.begun {
				async.stream_destroy(&s.stream)
			}
			sync.post(&s.done)
		},
	}
	assert(async.register(r, &server.task) == nil)
	adopted: async.Runtime_Error
	server.socket, adopted = async.adopt(r, &server.task, socket)
	assert(adopted == nil)
	assert(async.wake(r, &server.task))

	start := time.tick_now()
	for time.tick_since(start) < 10 * time.Second {
		if send, _, _ := http2.connection_connect_protocol(&cl.c); send {
			break
		}
		h2e_client_pump(&cl)
	}
	authority := fmt.tprintf("127.0.0.1:%d", port)
	fields := [?]hpack.Field {
		{":method", "CONNECT", false},
		{":protocol", "websocket", false},
		{":scheme", "http", false},
		{":path", "/echo", false},
		{":authority", authority, false},
		{"sec-websocket-version", "13", false},
		{"origin", "http://127.0.0.1", false},
	}
	handle, opened := http2.connection_open(&cl.c, fields[:], false)
	testing.expect_value(t, opened, nil)
	st := &cl.streams[0]
	st^ = {handle = handle}
	cl.count = 1
	testing.expect(t, h2e_client_until(&cl, st, h2e_headed), "the server answered the CONNECT")
	testing.expect_value(t, st.status, 200)

	// Close 1000, masked with a zero key (RFC 6455 section 5.3).
	testing.expect(t, h2e_client_send(&cl, st, "\x88\x82\x00\x00\x00\x00\x03\xe8", false), "sent Close")
	closed :: proc(cl: ^H2E_Client, st: ^H2E_Client_Stream) -> bool {
		return st.ended || st.reset
	}
	testing.expect(t, h2e_client_until(&cl, st, closed), "the server ended its side")
	testing.expect(t, st.ended && !st.reset, "with END_STREAM")
	testing.expectf(t, string(st.data[:]) == "\x88\x02\x03\xe8", "after its Close 1000: %v", st.data[:])
	// The connection ends with the client's END_STREAM never sent.
	h2e_client_destroy(&cl)

	if !sync.sema_wait_with_timeout(&server.done, 30 * time.Second) {
		testing.expect(t, false, "the server retired")
		async.cancel(r, &server.task)
		_ = sync.sema_wait_with_timeout(&server.done, 10 * time.Second)
	}
	wse_end_runtime(t, r)

	testing.expect_value(t, server.accepts, 1)
	testing.expect_value(t, server.resets, 1)
	testing.expectf(t, server.seen.closed, "the server's session reported its close: %v", server.seen.close)
	testing.expectf(t, server.seen.close.clean, "a clean one: %v", server.seen.close)
	testing.expectf(t, server.seen.close.reason == .Peer_Close, "the peer closed: %v", server.seen.close)
	testing.expectf(t, server.seen.close.code == 1000 && server.seen.close.peer_code == 1000, "1000 both ways: %v", server.seen.close)
	wse_seen_free(&server.seen)
}

// An HTTP/2 server session with nothing to read times out by itself: the
// connection wakes at the session's idle deadline (h2_tunnel_wake_at), the
// session sends Close 1001 and the client answers it.
@(test)
ws_h2_server_idle_timeout_fires_without_traffic :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()
	r := wse_runtime()
	server := new(WSE_H2_Server, allocator)
	defer free(server, allocator)
	server.config = {idle_timeout = 300 * time.Millisecond, ping_interval = -1}
	client := new(WSE_H2_Client, allocator)
	defer free(client, allocator)
	client.config = {ping_interval = -1, events = wse_client_events(&client.seen)}
	started := time.tick_now()
	wse_h2_run(t, r, server, client)
	elapsed := time.tick_since(started)
	wse_end_runtime(t, r)

	testing.expectf(t, client.error == nil, "the client ran: %v", client.error)
	testing.expectf(t, server.seen.closed && server.seen.close.reason == .Timeout, "the server timed out: %v", server.seen.close)
	testing.expectf(t, server.seen.close.code == 1001 && server.seen.close.clean, "with a clean 1001: %v", server.seen.close)
	testing.expectf(t, client.seen.closed && client.seen.close.reason == .Peer_Close, "the client saw the peer close: %v", client.seen.close)
	testing.expect_value(t, client.seen.close.peer_code, 1001)
	testing.expectf(t, elapsed >= 300 * time.Millisecond && elapsed < 10 * time.Second, "after the idle timeout: %v", elapsed)
	wse_seen_free(&client.seen)
	wse_seen_free(&server.seen)
}

// --- HTTP/3: a listener and a client tunnel on a pool (RFC 9220) ---

WSE_H3_Server :: struct {
	r:           ^async.Runtime,
	task:        async.Task,
	listener:    async.H3_Server,
	store:       ^async.Certificate,
	config:      async.WS_Session_Config,
	port:        int,
	begun:       bool,
	begin_error: async.Error,
	stop:        bool,
	// Ends the listener with h3_server_shutdown instead of the stop flag, so
	// it ends on its own and h3_server_resume answers .Done.
	shut:        bool,
	allocator:   runtime.Allocator,
	seen:        WSE_Seen,
	accepts:     int,
	released:    int,
	ready:       sync.Sema,
	done:        sync.Sema,
}

WSE_H3_Request :: struct {
	session:  async.WS_Session,
	x:        async.Exchange_Body,
	accepted: bool,
	refused:  bool,
}

wse_h3_server_resume :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^WSE_H3_Server)data
	if !s.begun {
		s.begun = true
		config := async.H3_Server_Config {
			endpoint                = {net.IP4_Loopback, 0},
			get_certificate         = e2e_certificate,
			get_certificate_user    = s.store,
			enable_connect_protocol = true,
			allocator               = s.allocator,
		}
		s.begin_error = async.h3_server_begin(&s.listener, &s.task, config, wse_h3_handler, s)
		if s.begin_error == nil {
			s.port = async.h3_server_port(&s.listener)
		}
		sync.post(&s.ready)
		if s.begin_error != nil {
			return .Done
		}
	}
	if sync.atomic_load(&s.stop) {
		async.h3_server_destroy(&s.listener)
		return .Done
	}

	// A listener that ended on its own is destroyed by its owner too
	// (src/http3.odin, "Lifetime").
	result := async.h3_server_resume(&s.listener)
	if result == .Done {
		async.h3_server_destroy(&s.listener)
	}
	return result
}

wse_h3_handler :: proc(l: ^async.H3_Server, request: ^async.H3_Request, user: rawptr) -> async.Resume_Result {
	s := cast(^WSE_H3_Server)user
	q := cast(^WSE_H3_Request)request.user
	if q == nil {
		q = new(WSE_H3_Request, runtime.heap_allocator())
		request.user = q
	}
	if request.closed {
		async.ws_session_destroy(&q.session)
		async.exchange_destroy(&q.x)
		free(q, runtime.heap_allocator())
		request.user = nil
		sync.atomic_add(&s.released, 1)
		return .Done
	}
	if q.accepted || q.refused {
		return .Waiting
	}
	config := s.config
	config.events = wse_echo_events(&s.seen)
	refusal, error := async.ws_accept_h3(l, request, WSE_POLICY, &q.session, config)
	if error == nil && refusal.status == 0 {
		q.accepted = true
		sync.atomic_add(&s.accepts, 1)
		return .Waiting
	}
	q.refused = true
	status := refusal.status if refusal.status != 0 else 500
	assert(async.exchange_init(&q.x, .GET) == nil)
	assert(async.exchange_respond(&q.x, {status = status, headers = refusal.headers[:refusal.header_count], content_length = 0}) == nil)
	assert(async.exchange_finish(&q.x) == nil)
	_ = async.h3_respond(l, request.id, &q.x)

	return .Waiting
}

WSE_H3_Client :: struct {
	r:        ^async.Runtime,
	task:     async.Task,
	pool:     ^async.H3_Pool,
	roots:    ^async.Cert_Pool,
	port:     int,
	config:   async.WS_Session_Config,
	script:   bool,
	size:     int,
	tunnel:   async.H3_Client_Tunnel,
	session:  async.WS_Session,
	opened:   bool,
	error:    async.Error,
	seen:     WSE_Seen,
	finished: sync.Sema,
}

wse_h3_client_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^WSE_H3_Client)data
	if !c.opened {
		c.opened = true
		dial := async.Dial_Config {
			host     = "127.0.0.1",
			port     = c.port,
			deadline = async.deadline_after(c.r, 20 * time.Second),
			tls      = async.Dial_TLS{server_name = "synthetic.invalid", root_cas = c.roots},
		}
		options := async.WS_Client_Options {
			authority    = "synthetic.invalid",
			path         = "/echo",
			origin       = "http://127.0.0.1",
			subprotocols = {"chat", "superchat"},
		}
		if error := async.ws_connect_h3(c.pool, &c.tunnel, &c.task, options, dial, &c.session, c.config); error != nil {
			c.error = error
			return .Done
		}
		if c.script && !wse_send_script(&c.session, c.size) {
			c.error = async.General_Error.Invalid_Config
		}
	}
	result := async.ws_session_resume(&c.session)
	if result == .Done {
		async.ws_session_destroy(&c.session)
	}

	return result
}

// Runs the listener and the client against it until the client finished and
// the listener released the request, then stops the listener.
wse_h3_run :: proc(t: ^testing.T, r: ^async.Runtime, server: ^WSE_H3_Server, client: ^WSE_H3_Client) {
	store, store_error := async.certificate_from_pem(H3E_CERT, H3E_KEY, runtime.heap_allocator())
	assert(store_error == nil)
	server.r, server.store = r, store
	server.task = {
		data    = server,
		resume  = wse_h3_server_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^WSE_H3_Server)data).done)},
	}
	assert(async.register(r, &server.task) == nil)
	assert(async.wake(r, &server.task))
	ready := sync.sema_wait_with_timeout(&server.ready, 5 * time.Second)
	if testing.expectf(t, ready && server.begin_error == nil, "the listener began: %v", server.begin_error) {
		roots: async.Cert_Pool
		if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		pool := new(async.H3_Pool, runtime.heap_allocator())
		assert(async.h3_pool_init(pool, {allocator = runtime.heap_allocator()}) == nil)
		client.r, client.pool, client.roots, client.port = r, pool, &roots, server.port
		defer client.roots = nil
		client.task = {
			data    = client,
			resume  = wse_h3_client_resume,
			on_done = proc(data: rawptr) {sync.post(&(cast(^WSE_H3_Client)data).finished)},
		}
		assert(async.register(r, &client.task) == nil)
		assert(async.wake(r, &client.task))
		testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 30 * time.Second), "the client retired")
		for i := 0; i < 500 && sync.atomic_load(&server.released) < sync.atomic_load(&server.accepts); i += 1 {
			time.sleep(10 * time.Millisecond)
		}
		released, accepts := sync.atomic_load(&server.released), sync.atomic_load(&server.accepts)
		testing.expectf(t, released >= accepts, "the listener released the request: %d of %d", released, accepts)
		async.h3_pool_destroy(pool)
		free(pool, runtime.heap_allocator())
		async.cert_pool_destroy(&roots)
	}
	if server.shut {
		async.h3_server_shutdown(&server.listener, async.deadline_after(r, 5 * time.Second))
	} else {
		sync.atomic_store(&server.stop, true)
	}
	async.h3_server_wake(&server.listener)
	testing.expect(t, sync.sema_wait_with_timeout(&server.done, 10 * time.Second), "the listener retired")
	end_runtime(t, r)
	testing.expect(t, async.certificate_destroy(store) == nil, "store destroyed")
}

wse_h3_runtime :: proc(r: ^async.Runtime) {
	assert(async.init(r, {workers = 2, task_capacity = 8, io_capacity = 8}) == nil)
	assert(async.start(r) == nil)
}

// The facade client against the facade listener over HTTP/3 extended CONNECT
// (RFC 9220): the same script as over HTTP/1.1 and HTTP/2.
@(test)
ws_h3_facade_client_against_facade_server :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r: async.Runtime
	wse_h3_runtime(&r)
	server := new(WSE_H3_Server, allocator)
	defer free(server, allocator)
	server.config = {max_frame_bytes = WSE_FRAME}
	client := new(WSE_H3_Client, allocator)
	defer free(client, allocator)
	client.config = {max_frame_bytes = WSE_FRAME, events = wse_client_events(&client.seen)}
	client.seen.close_after = 3
	client.script = true
	client.size = WSE_BIG
	wse_h3_run(t, &r, server, client)

	testing.expectf(t, client.error == nil, "the client ran: %v", client.error)
	testing.expect_value(t, server.accepts, 1)
	wse_expect_script(t, "HTTP/3", &client.seen, &server.seen)
	wse_seen_free(&client.seen)
	wse_seen_free(&server.seen)
}

// A listener shut down after its WebSocket session ends on its own, and its
// owner destroys it: everything it took from its allocator comes back.
@(test)
ws_h3_listener_ended_by_shutdown_is_destroyed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, allocator)
	defer mem.tracking_allocator_destroy(&track)
	r: async.Runtime
	wse_h3_runtime(&r)
	server := new(WSE_H3_Server, allocator)
	defer free(server, allocator)
	server.config = {max_frame_bytes = WSE_FRAME}
	server.shut = true
	server.allocator = mem.tracking_allocator(&track)
	client := new(WSE_H3_Client, allocator)
	defer free(client, allocator)
	client.config = {max_frame_bytes = WSE_FRAME, events = wse_client_events(&client.seen)}
	client.seen.close_after = 3
	client.script = true
	client.size = WSE_BIG
	wse_h3_run(t, &r, server, client)

	testing.expectf(t, client.error == nil, "the client ran: %v", client.error)
	testing.expectf(t, len(track.allocation_map) == 0, "the listener left %d allocations", len(track.allocation_map))
	wse_seen_free(&client.seen)
	wse_seen_free(&server.seen)
}

// An HTTP/3 server session with nothing to read times out by itself: the
// listener steps it at its idle deadline (h3_tunnel_wake_at), it sends Close
// 1001 and the client answers it.
@(test)
ws_h3_server_idle_timeout_fires_without_traffic :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r: async.Runtime
	wse_h3_runtime(&r)
	server := new(WSE_H3_Server, allocator)
	defer free(server, allocator)
	server.config = {idle_timeout = 300 * time.Millisecond, ping_interval = -1}
	client := new(WSE_H3_Client, allocator)
	defer free(client, allocator)
	client.config = {ping_interval = -1, events = wse_client_events(&client.seen)}
	started := time.tick_now()
	wse_h3_run(t, &r, server, client)
	elapsed := time.tick_since(started)

	testing.expectf(t, client.error == nil, "the client ran: %v", client.error)
	testing.expectf(t, server.seen.closed && server.seen.close.reason == .Timeout, "the server timed out: %v", server.seen.close)
	testing.expectf(t, server.seen.close.code == 1001 && server.seen.close.clean, "with a clean 1001: %v", server.seen.close)
	testing.expectf(t, client.seen.closed && client.seen.close.reason == .Peer_Close, "the client saw the peer close: %v", client.seen.close)
	testing.expect_value(t, client.seen.close.peer_code, 1001)
	testing.expectf(t, elapsed >= 300 * time.Millisecond && elapsed < 20 * time.Second, "after the idle timeout: %v", elapsed)
	wse_seen_free(&client.seen)
	wse_seen_free(&server.seen)
}

// ws_session_config_resolve, WS_MAX_TIMEOUT and ws_session_end_error are public: a consumer
// validates its own configuration and turns an ended session into an Error.
@(test)
ws_resolve_and_end_error_are_public :: proc(t: ^testing.T) {
	config, valid := async.ws_session_config_resolve({})
	testing.expect(t, valid)
	testing.expect_value(t, config.idle_timeout, async.WS_DEFAULT_IDLE_TIMEOUT)
	testing.expect_value(t, config.ping_interval, async.WS_DEFAULT_IDLE_TIMEOUT / 2)

	_, at_limit := async.ws_session_config_resolve({close_timeout = async.WS_MAX_TIMEOUT})
	testing.expect(t, at_limit)
	_, over_limit := async.ws_session_config_resolve({close_timeout = async.WS_MAX_TIMEOUT + time.Second})
	testing.expect(t, !over_limit)

	s: async.WS_Session
	testing.expect_value(t, async.ws_session_end_error(&s), .Handle_Closed)
	s._close.reason = .Peer_Close
	testing.expect_value(t, async.ws_session_end_error(&s), .EOF)
	s._close.reason = .Timeout
	testing.expect_value(t, async.ws_session_end_error(&s), .Deadline_Exceeded)
	s._close.error = net.Connection_Error.Protocol_Failed
	testing.expect_value(t, async.ws_session_end_error(&s), s._close.error)
}
