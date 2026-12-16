package main

// The server that the conformance suites run against (task interop:h2spec,
// task interop:autobahn). It serves through the root facade, as Saba does:
//
//   conform h2 ADDRESS   HTTP/2 over cleartext with prior knowledge, for
//                        h2spec. Every request's body is read to its end, then
//                        answered 200 with a short text body.
//   conform ws ADDRESS   HTTP/1.1 with websocket upgrades on every path, for
//                        Autobahn|Testsuite: each message is echoed back.
//   conform h2-client URL
//                        One GET of URL through the root Client over
//                        cleartext HTTP/2 with prior knowledge, for h2spec's
//                        client mode (h2specd), which runs it once per case.
//                        It reads the response, keeps the connection until
//                        the exchange's deadline, shuts the client down and
//                        exits 0 whatever the server did.
//
// For h2 and ws, ADDRESS is an IPv4 address; the port is picked. The program
// prints "READY ADDRESS:PORT" once it listens and stops at end of input.
//
//   conform ws-client ADDRESS:PORT AUTHORITY [CASE...]
//                        The websocket client against Autobahn's fuzzing
//                        server (task interop:autobahn-client), over HTTP/1.1
//                        through ws_dial_*: it echoes every message of each
//                        case, one connection after another, then asks the
//                        server to write its reports. Without CASE it runs
//                        every case the server's spec selects (by number,
//                        /getCaseCount); with them, those case ids only.
//                        AUTHORITY is the Host it sends: the fuzzing server
//                        refuses one whose port is not the port it listens
//                        on inside its container, which a published port
//                        changes. It
//                        prints "CASE ID-OR-NUMBER REASON CODE PEER-CODE" per
//                        case and exits 0 once the reports are written.

import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:time"
import async "shared:async"

Mode :: enum {
	H2,
	WS,
}

Site :: struct {
	task:     async.Task,
	server:   async.Server,
	runtime:  ^async.Runtime,
	mode:     Mode,
	endpoint: net.Endpoint,
	begun:    bool,
	ready:    sync.Sema,
	done:     sync.Sema,
	error:    async.Error,
}

Session :: struct {
	session: async.WS_Session,
	open:    bool,
}

// A body big enough that a flow-control window of one octet splits it
// (h2spec 6.9.1, 6.9.2).
H2_BODY :: "conformance response body: h2spec reads this over HTTP/2.\n"

// Autobahn's largest case (9.x) sends 16 MiB in one message and in one
// frame; the echo holds one such message queued. 9.3.1 and 9.4.1 split a
// 4 MiB message into 64-octet fragments, 65537 frames in all; max_fragments
// may reach max_message_bytes, so the program allows one per byte.
WS_BYTES :: 16 * mem.Megabyte + 64 * mem.Kilobyte
WS_FRAGMENTS :: WS_BYTES

// Every websocket timer of the server and the client. Autobahn judges
// protocol behaviour, not speed, but its peer is a Python process that a
// loaded machine starves: with the defaults (frame 5 s from its first byte,
// message 30 s, write 5 s without progress, close 1 s, idle 60 s) a 1 MiB
// frame that wstest sends in 64-octet chops (9.5.x, 9.6.x) took 8 to 22 s
// and the server ended it with 1001 for its frame timeout, which Autobahn
// reports as "failed by the wrong endpoint". The timers are the library's
// documented limits and stay tested in its own suites; here they are long
// enough that only a peer that stopped altogether reaches one, and shorter
// than the harness's 1800 s bound on a whole run.
WS_TIMEOUT :: 10 * time.Minute

handle_h2 :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	if async.request_closed(r) {
		return .Done
	}
	buffer: [4096]u8
	for {
		_, error := async.request_body_read(r, buffer[:])
		switch error {
		case nil:
			continue
		case .Pending:
			return .Waiting
		case .EOF:
		case:
			return .Done
		}
		break
	}
	if async.response_text(w, 200, H2_BODY) != nil {
		return .Done
	}
	return .Waiting
}

echo :: proc(s: ^async.WS_Session, message: ^async.WS_Message, user: rawptr) {
	async.ws_session_message_send(s, message.kind, message.payload)
}

any_origin :: proc(origin: string, user: rawptr) -> bool {
	return true
}

handle_ws :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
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
	if state == nil {
		state = new(Session)
		r.user = state
	}
	if state.open {
		return .Waiting
	}
	config := async.WS_Session_Config {
		max_frame_bytes   = WS_BYTES,
		max_message_bytes = WS_BYTES,
		max_output_bytes  = WS_BYTES,
		max_fragments     = WS_FRAGMENTS,
		idle_timeout      = WS_TIMEOUT,
		frame_timeout     = WS_TIMEOUT,
		message_timeout   = WS_TIMEOUT,
		write_timeout     = WS_TIMEOUT,
		close_timeout     = WS_TIMEOUT,
		events            = {on_message = echo},
	}
	switch async.ws_accept(r, w, {origin = any_origin}, &state.session, config) {
	case nil:
		state.open = true
	case .Pending:
	case:
		return .Done
	}
	return .Waiting
}

resume :: proc(data: rawptr) -> async.Resume_Result {
	site := cast(^Site)data
	if !site.begun {
		site.begun = true
		config := async.Server_Config {
			endpoint     = site.endpoint,
			// A test server: the pools prefault at startup, so a small
			// explicit limit, not three quarters of the machine.
			memory_limit = 64 * 1024 * 1024,
			// The sessions Autobahn needs (16 MiB messages, one session at
			// a time): each is one reserved slot of about 48 MiB, which the
			// websocket share (5%) of 1 GiB holds.
			websocket_limits = {
				max_frame_bytes   = WS_BYTES,
				max_message_bytes = WS_BYTES,
				max_output_bytes  = WS_BYTES,
				max_fragments     = WS_FRAGMENTS,
			},
		}
		if site.mode != .H2 {
			config.memory_limit = 1024 * 1024 * 1024
		}
		handler: async.Handler = handle_ws
		if site.mode == .H2 {
			config.protocols = {.HTTP2}
			config.http2.limits = async.H2_SERVER_DEFAULT_LIMITS
			// h2spec checks that a window of one octet still moves one
			// octet of DATA; the default would hold the body back until
			// the window reaches DATA_FRAME_MIN.
			config.http2.limits.data_frame_min_bytes = 1
			handler = handle_h2
		}
		site.error = async.server_begin(&site.server, &site.task, config, handler, site)
		sync.post(&site.ready)
		if site.error != nil {
			return .Done
		}
	}
	return async.server_resume(&site.server)
}

// One GET through the root Client, for h2specd.
Fetch :: struct {
	runtime:  ^async.Runtime,
	task:     async.Task,
	client:   async.Client,
	exchange: async.Client_Exchange,
	request:  async.HTTP_Request,
	host:     string,
	port:     int,
	// The exchange's deadline; once the response ended, the client keeps the
	// connection until then.
	deadline:   async.Deadline,
	begun:      bool,
	exchanging: bool,
	headed:     bool,
	ended:      bool,
	shut:       bool,
	error:      async.Error,
	done:       sync.Sema,
}

// h2specd waits three seconds for the client to exit: the exchange and the
// shutdown together stay well inside that. A response that ended does not end
// the connection: h2specd may send more after it and judge the answer
// (client/6.10/1 sends a PING after a response that ended with its header
// block and expects the ACK). A client that shut down at once raced those
// frames: it closed with the PING unread whenever the PING missed the read
// that ended the response, as h2specd's own close does once the case is
// judged (GOAWAY, then the close a second later). So the client keeps the
// connection until FETCH_DEADLINE and shuts down then.
FETCH_DEADLINE :: 1500 * time.Millisecond
FETCH_SHUTDOWN :: 500 * time.Millisecond

fetch_resume :: proc(data: rawptr) -> async.Resume_Result {
	f := cast(^Fetch)data
	if !f.begun {
		f.begun = true
		config := async.Client_Config {
			dial      = {host = f.host, port = f.port},
			protocols = {.HTTP2},
		}
		if f.error = async.client_begin(&f.client, &f.task, config); f.error != nil {
			return .Done
		}
		f.deadline = async.deadline_after(f.runtime, FETCH_DEADLINE)
		f.error = async.client_exchange_begin(&f.client, &f.exchange, &f.request, -1, {deadline = f.deadline})
		f.exchanging = f.error == nil
		f.ended = !f.exchanging
	}
	for !f.ended {
		if !f.headed {
			_, error := async.client_exchange_head(&f.exchange)
			if error == .Pending {
				return async.client_resume(&f.client)
			}
			if error != nil {
				f.error, f.ended = error, true
				break
			}
			f.headed = true
		}
		buffer: [4096]u8
		_, error := async.client_exchange_read(&f.exchange, buffer[:])
		switch error {
		case nil:
			continue
		case .Pending:
			return async.client_resume(&f.client)
		case .EOF:
		case:
			f.error = error
		}
		f.ended = true
	}
	if !f.shut && f.error == nil && !async.deadline_expired(f.runtime, f.deadline) {
		if async.sleep_until_earlier(f.runtime, f.deadline) == nil {
			return .Yield
		}
		return async.client_resume(&f.client)
	}
	if !f.shut {
		f.shut = true
		if f.exchanging {
			async.client_exchange_destroy(&f.exchange)
		}
		_ = async.client_shutdown(&f.client, async.deadline_after(f.runtime, FETCH_SHUTDOWN))
	}
	return async.client_resume(&f.client)
}

fetch :: proc(url: string) -> int {
	rest := url
	if !strings.has_prefix(rest, "http://") {
		fmt.eprintln("conform: not an http URL:", url)
		return 2
	}
	rest = rest[len("http://"):]
	if slash := strings.index_byte(rest, '/'); slash >= 0 {
		rest = rest[:slash]
	}
	colon := strings.last_index_byte(rest, ':')
	if colon <= 0 {
		fmt.eprintln("conform: no port in", url)
		return 2
	}
	port, parsed := strconv.parse_int(rest[colon + 1:])
	if !parsed || port <= 0 {
		fmt.eprintln("conform: no port in", url)
		return 2
	}

	runtime: async.Runtime
	if err := async.init(&runtime, {workers = 1, task_capacity = 16, io_capacity = 64}); err != nil {
		fmt.eprintln(err)
		return 1
	}
	defer async.destroy(&runtime)
	async.start(&runtime)
	f := new(Fetch)
	defer free(f)
	f.runtime = &runtime
	f.host, f.port = rest[:colon], port
	f.request = {method = .GET, url = url}
	f.task = {
		data = f,
		resume = fetch_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.client_cancel(&(cast(^Fetch)data).client)
		},
		on_done = proc(data: rawptr) {
			f := cast(^Fetch)data
			async.client_destroy(&f.client)
			sync.post(&f.done)
		},
	}
	async.spawn(&runtime, &f.task)
	if !sync.sema_wait_with_timeout(&f.done, FETCH_DEADLINE + FETCH_SHUTDOWN + 500 * time.Millisecond) {
		async.cancel(&runtime, &f.task)
		sync.wait(&f.done)
	}
	async.shutdown(&runtime)
	async.join(&runtime)
	if f.error != nil {
		fmt.eprintln("conform: h2-client:", f.error)
	}
	return 0
}

main :: proc() {
	if len(os.args) >= 4 && os.args[1] == "ws-client" {
		client_main(os.args[2], os.args[3], os.args[4:])
		return
	}
	if len(os.args) == 3 && os.args[1] == "h2-client" {
		os.exit(fetch(os.args[2]))
	}
	if len(os.args) != 3 || (os.args[1] != "h2" && os.args[1] != "ws") {
		fmt.eprintln("usage: conform h2|ws ADDRESS, conform h2-client URL, or conform ws-client ADDRESS:PORT AUTHORITY [CASE...]")
		os.exit(2)
	}
	address, parsed := net.parse_ip4_address(os.args[2])
	if !parsed {
		fmt.eprintln("conform: not an IPv4 address:", os.args[2])
		os.exit(2)
	}

	runtime: async.Runtime
	if err := async.init(&runtime, {workers = 2, task_capacity = 512, io_capacity = 1024}); err != nil {
		fmt.eprintln(err)
		os.exit(1)
	}
	defer async.destroy(&runtime)
	async.start(&runtime)

	site := new(Site)
	defer free(site)
	site.runtime = &runtime
	site.mode = .H2 if os.args[1] == "h2" else .WS
	site.endpoint = {address, 0}
	site.task = {
		data = site,
		resume = resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.server_cancel(&(cast(^Site)data).server)
		},
		on_done = proc(data: rawptr) {
			site := cast(^Site)data
			async.server_destroy(&site.server)
			sync.post(&site.done)
		},
	}
	async.spawn(&runtime, &site.task)
	sync.wait(&site.ready)
	if site.error != nil {
		fmt.eprintln("conform: server_begin:", site.error)
		os.exit(1)
	}
	fmt.printfln("READY %s:%d", os.args[2], async.server_port(&site.server))
	os.flush(os.stdout)

	input: [256]u8
	for {
		n, err := os.read(os.stdin, input[:])
		if n <= 0 || err != nil {
			break
		}
	}
	async.server_shutdown(&site.server, async.deadline_after(&runtime, 2 * time.Second))
	sync.wait(&site.done)
	async.shutdown(&runtime)
	async.join(&runtime)
}

// ---- The client against Autobahn's fuzzing server ----

// One websocket connection to the fuzzing server, on its own task: the dial,
// the upgrade, the session until it ends, and the Stream's teardown.
Connection :: struct {
	task:      async.Task,
	runtime:   ^async.Runtime,
	host:      string,
	port:      int,
	authority: string,
	path:      string,
	// Echo every message (a case); otherwise keep the first text (the case
	// count).
	echo:      bool,
	stream:    async.Stream,
	dial:      async.WS_Dial,
	session:   async.WS_Session,
	phase:     Connection_Phase,
	error:     async.Error,
	first:     [64]u8,
	first_n:   int,
	close:     async.WS_Close,
	closed:    bool,
	done:      sync.Sema,
}

Connection_Phase :: enum {
	Start,
	Upgrade,
	Session,
	Teardown,
}

connection_events :: proc(c: ^Connection) -> async.WS_Events {
	return {
		on_message = proc(s: ^async.WS_Session, message: ^async.WS_Message, user: rawptr) {
			c := cast(^Connection)user
			if c.echo {
				_ = async.ws_session_message_send(s, message.kind, message.payload)
			} else if c.first_n == 0 {
				c.first_n = copy(c.first[:], message.payload)
			}
		},
		on_close = proc(s: ^async.WS_Session, close: ^async.WS_Close, user: rawptr) {
			c := cast(^Connection)user
			c.close, c.closed = close^, true
		},
		user = c,
	}
}

connection_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^Connection)data
	switch c.phase {
	case .Start:
		config := async.WS_Dial_Config {
			dial = async.Dial_Config{host = c.host, port = c.port, deadline = async.deadline_after(c.runtime, 30 * time.Second)},
			options = {authority = c.authority, path = c.path},
			session = {
				max_frame_bytes = WS_BYTES,
				max_message_bytes = WS_BYTES,
				max_output_bytes = WS_BYTES,
				max_fragments = WS_FRAGMENTS,
				idle_timeout = WS_TIMEOUT,
				frame_timeout = WS_TIMEOUT,
				message_timeout = WS_TIMEOUT,
				write_timeout = WS_TIMEOUT,
				close_timeout = WS_TIMEOUT,
				events = connection_events(c),
			},
		}
		if error := async.ws_dial_begin(&c.dial, &c.task, &c.stream, config); error != nil {
			c.error = error
			async.stream_abort(&c.stream)
			c.phase = .Teardown
			return .Yield
		}
		c.phase = .Upgrade
		fallthrough
	case .Upgrade:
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
		async.ws_dial_destroy(&c.dial)
		if error != nil {
			c.error = error
			async.stream_abort(&c.stream)
			c.phase = .Teardown
			return .Yield
		}
		c.phase = .Session
		fallthrough
	case .Session:
		result := async.ws_session_resume(&c.session)
		if result != .Done {
			return result
		}
		// A client session ends once the server closed the Stream.
		async.ws_session_destroy(&c.session)
		c.phase = .Teardown
		fallthrough
	case .Teardown:
		_ = async.stream_drive(&c.stream)
		if async.stream_quiescent(&c.stream) {
			return .Done
		}
		return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
	}
	return .Done
}

connection_cancel :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^Connection)data
	switch c.phase {
	case .Start:
		return .Done
	case .Upgrade:
		async.ws_dial_destroy(&c.dial)
		async.stream_abort(&c.stream)
		c.phase = .Teardown
	case .Session:
		if result := async.ws_session_cancel(&c.session); result != .Done {
			return result
		}
		async.ws_session_destroy(&c.session)
		c.phase = .Teardown
	case .Teardown:
	}
	_ = async.stream_drive(&c.stream)
	if async.stream_quiescent(&c.stream) {
		return .Done
	}
	return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
}

// Runs one connection to path to its end.
connection_run :: proc(runtime: ^async.Runtime, host: string, port: int, authority, path: string, echo: bool) -> ^Connection {
	c := new(Connection)
	c^ = {
		runtime   = runtime,
		host      = host,
		port      = port,
		authority = authority,
		path      = path,
		echo      = echo,
	}
	c.task = {
		data = c,
		resume = connection_resume,
		on_cancel = connection_cancel,
		on_done = proc(data: rawptr) {
			c := cast(^Connection)data
			async.stream_destroy(&c.stream)
			sync.post(&c.done)
		},
	}
	if error := async.spawn(runtime, &c.task); error != nil {
		fmt.eprintln("conform: spawn:", error)
		os.exit(1)
	}
	sync.wait(&c.done)
	return c
}

client_main :: proc(target, authority: string, cases: []string) {
	colon := strings.last_index_byte(target, ':')
	port, parsed := 0, false
	if colon > 0 {
		port, parsed = strconv.parse_int(target[colon + 1:])
	}
	if !parsed {
		fmt.eprintln("conform: not ADDRESS:PORT:", target)
		os.exit(2)
	}
	host := target[:colon]

	runtime: async.Runtime
	if err := async.init(&runtime, {workers = 2, task_capacity = 64, io_capacity = 256}); err != nil {
		fmt.eprintln(err)
		os.exit(1)
	}
	defer async.destroy(&runtime)
	async.start(&runtime)
	defer {
		async.shutdown(&runtime)
		async.join(&runtime)
	}

	paths := make([dynamic]string)
	labels := make([dynamic]string)
	if len(cases) == 0 {
		// The server may still be starting: its port can be published
		// before it listens.
		count := -1
		for attempt in 0 ..< 60 {
			c := connection_run(&runtime, host, port, authority, "/getCaseCount", false)
			if c.error == nil && c.first_n > 0 {
				count, _ = strconv.parse_int(string(c.first[:c.first_n]))
				free(c)
				break
			}
			fmt.eprintfln("conform: /getCaseCount attempt %d: %v", attempt + 1, c.error)
			free(c)
			time.sleep(time.Second)
		}
		if count < 0 {
			fmt.eprintln("conform: the fuzzing server gave no case count")
			os.exit(1)
		}
		fmt.printfln("CASES %d", count)
		for n in 1 ..= count {
			append(&paths, fmt.aprintf("/runCase?case=%d&agent=async", n))
			append(&labels, fmt.aprintf("%d", n))
		}
	} else {
		for id in cases {
			append(&paths, fmt.aprintf("/runCase?casetuple=%s&agent=async", id))
			append(&labels, id)
		}
	}
	for path, i in paths {
		c := connection_run(&runtime, host, port, authority, path, true)
		if c.error != nil {
			fmt.printfln("CASE %s failed %v", labels[i], c.error)
		} else {
			fmt.printfln("CASE %s %v %d %d", labels[i], c.close.reason, c.close.code, c.close.peer_code)
		}
		os.flush(os.stdout)
		free(c)
	}
	c := connection_run(&runtime, host, port, authority, "/updateReports?agent=async", false)
	defer free(c)
	if c.error != nil {
		fmt.eprintln("conform: /updateReports:", c.error)
		os.exit(1)
	}
}
