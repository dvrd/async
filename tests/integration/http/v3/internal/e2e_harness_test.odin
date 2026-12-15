package http3

import "shared:async/quic"
import "shared:async/tls"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

// End-to-end fixture: this package's listener on a worker thread, this
// package's pool on the test thread, loopback UDP between them.
//
// Request targets select the server behaviour:
//   /fix/<n>[/<status>[/<flags>]]   fixed body of n pattern bytes, content-length
//   /str/<n>[/<status>[/<flags>]]   producer of n pattern bytes, no content-length
//   /echo                           the request body, fixed
//   /pend/<calls>                   .Pending for that many handler calls, then 200 "late"
//   /wait/<ms>                      .Pending until that long has passed, then 200 "late"
//   /fail                           .Failed
//   /pfail/<n>                      producer that fails after n bytes
//   /slow/<n>/<ms>                  producer that pauses ms between 1 KiB chunks
//   /hdr/<count>/<value bytes>      response with count extra fields of that size
// flags: t = trailers, a = alt-svc field.
// Every response carries x-len and x-sum of the request body and x-method.

E2E_PATTERN_SEED :: 0x5b

e2e_byte :: proc(index: int, seed: u8 = E2E_PATTERN_SEED) -> u8 {
	return u8(index) ~ (u8(index >> 8) * 7) ~ (u8(index >> 16) * 13) ~ seed
}
e2e_fill :: proc(dst: []u8, from: int, seed: u8 = E2E_PATTERN_SEED) {
	for &v, i in dst {
		v = e2e_byte(from + i, seed)
	}
}
e2e_sum :: proc(src: []u8, state: u64 = 0xcbf29ce484222325) -> u64 {
	h := state

	for v in src {
		h = (h ~ u64(v)) * 0x100000001b3
	}

	return h
}

E2E_Call :: struct {
	owner:        ^E2E,
	body:         []u8,
	total, at:    int,
	fail_at:      int,
	pend:         int,
	pause:        time.Duration,
	until:        time.Time,
	have_until:   bool,
	text:         [4][24]u8,
	headers:      [70]Field,
	trailers:     [2]Field,
	value:        []u8,
	// Tunnel state.
	tunnel_mode:  string,
	tunnel_limit: int,
	tunnel_seen:  int,
	tunnel_sent:  int,
	tunnel_buf:   [1024]u8,
	tunnel_n:     int,
	tunnel_at:    int,
}

E2E :: struct {
	listener:                               Server,
	lock:                                   sync.Mutex,
	stop:                                   bool,
	worker:                                 ^thread.Thread,
	store:                                  ^tls.Certificate,
	roots:                                  tls.Cert_Pool,
	port:                                   int,
	calls, releases, drops, live, failures: int,
	tunnel_drops, tunnel_resumes:           int,
	tunnel_seen:                            int,
	// The client's reset code, as the last tunnel to see one found it.
	tunnel_reset_code:                      Maybe(u64),
	early_calls:                            int,
	// When set, clients reach the listener through this port (a relay).
	via:                                    int,
	last_len:                               int,
	last_sum:                               u64,
	last_trailers:                          int,
	// Called with the lock held after every listener step.
	hook:                                   proc(f: ^E2E),
	hook_data:                              rawptr,
	// Reasons of connections that ended in a fault, seen before the listener
	// freed them. A peer's graceful close (NO_ERROR, H3_NO_ERROR) is counted
	// in graceful_closes instead.
	deaths:                                 [16]string,
	death_peers:                            [16]^Live,
	death_count:                            int,
	// The test's allocator: the worker thread runs with a default context,
	// and e2e_stop frees the deaths with the test's.
	deaths_allocator:                       mem.Allocator,
	graceful_peers:                         [16]^Live,
	graceful_closes:                        int,
}

e2e_segment :: proc(target: string, index: int) -> string {
	rest := target
	query := strings.index_byte(rest, '?')

	if query >= 0 {
		rest = rest[:query]
	}

	rest = strings.trim_prefix(rest, "/")

	for _ in 0 ..< index {
		cut := strings.index_byte(rest, '/')

		if cut < 0 {
			return ""
		}

		rest = rest[cut + 1:]
	}

	cut := strings.index_byte(rest, '/')

	if cut >= 0 {
		rest = rest[:cut]
	}

	return rest
}
e2e_number :: proc(target: string, index: int, fallback: int = 0) -> int {
	text := e2e_segment(target, index)

	if text == "" {
		return fallback
	}

	value, ok := strconv.parse_int(text, 10)

	if !ok {
		return fallback
	}

	return value
}

e2e_next :: proc(data: rawptr, dst: []u8) -> (int, Stream_Status) {
	call := cast(^E2E_Call)data

	if call.at >= call.total {
		return 0, .Done
	}

	if call.fail_at >= 0 && call.at >= call.fail_at {
		return 0, .Failed
	}

	if call.pause > 0 {
		if call.have_until && time.diff(time.now(), call.until) > 0 {
			return 0, .Pending
		}

		call.until = time.time_add(time.now(), call.pause)
		call.have_until = true
	}

	count := min(len(dst), call.total - call.at)

	if call.fail_at >= 0 {
		count = min(count, call.fail_at - call.at)
	}

	e2e_fill(dst[:count], call.at)
	call.at += count

	return count, .Chunk
}
e2e_drop :: proc(data: rawptr) {
	call := cast(^E2E_Call)data
	call.owner.drops += 1
}

// /tunnel/echo            every octet back; ends when the client ends
// /tunnel/close/<n>       echo, then end the server's side after n octets
// /tunnel/reset/<n>       echo, then fail the tunnel after n octets
// /tunnel/count           read to the client's end, then answer the count and end
// /tunnel/source/<n>      n pattern octets, then end, reading nothing
// /tunnel/refuse          403 instead of a tunnel
e2e_tunnel_resume :: proc(data: rawptr, s: ^Connect_Stream) -> Duplex_Status {
	call := cast(^E2E_Call)data
	call.owner.tunnel_resumes += 1

	if code, reset := s.reset_code.?; reset {
		call.owner.tunnel_reset_code = code
	}

	for _ in 0 ..< 16 {
		// What was read and not yet written goes first.
		for call.tunnel_at < call.tunnel_n {
			wrote, status := connect_write(s, call.tunnel_buf[call.tunnel_at:call.tunnel_n])

			if status == .Pending {
				return .Pending
			}

			if status != .None {
				return .Failed
			}

			call.tunnel_at += wrote
			call.tunnel_sent += wrote
		}

		call.tunnel_at = 0
		call.tunnel_n = 0

		switch call.tunnel_mode {
		case "close":
			if call.tunnel_sent >= call.tunnel_limit {
				return .Done
			}
		case "reset":
			if call.tunnel_sent >= call.tunnel_limit {
				return .Failed
			}
		case "source":
			if call.tunnel_sent >= call.tunnel_limit {
				return .Done
			}

			count := min(len(call.tunnel_buf), call.tunnel_limit - call.tunnel_sent)
			e2e_fill(call.tunnel_buf[:count], call.tunnel_sent)
			call.tunnel_n = count
			continue
		}

		room := len(call.tunnel_buf)

		if call.tunnel_mode == "close" || call.tunnel_mode == "reset" {
			room = min(room, call.tunnel_limit - call.tunnel_sent)
		}

		n, status := connect_read(s, call.tunnel_buf[:room])

		if status == .End {
			if call.tunnel_mode == "count" && call.tunnel_limit >= 0 {
				// The answer is (octets seen mod 1000) + 1 pattern octets.
				call.tunnel_n = call.tunnel_seen % 1000 + 1
				e2e_fill(call.tunnel_buf[:call.tunnel_n], 0)
				call.tunnel_limit = -1
				continue
			}

			return .Done
		}

		if status == .Pending {
			return .Pending
		}

		if status != .None {
			return .Failed
		}

		call.tunnel_seen += n
		call.owner.tunnel_seen += n

		if call.tunnel_mode != "count" {
			call.tunnel_n = n
		}
	}

	return .Pending
}
e2e_tunnel_drop :: proc(data: rawptr) {
	call := cast(^E2E_Call)data
	call.owner.tunnel_drops += 1
}

e2e_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	f := cast(^E2E)user
	call := cast(^E2E_Call)r.user_data

	if call == nil {
		call = new(E2E_Call)
		call.owner = f
		call.fail_at = -1
		call.pend = -1
		r.user_data = call
		f.calls += 1
		f.live += 1
		f.last_len = len(r.body)
		f.last_sum = e2e_sum(r.body)
		f.last_trailers = len(r.trailers)

		if r.early {
			f.early_calls += 1
		}
	}

	op := e2e_segment(r.target, 0)

	if r.protocol != "" {
		call.tunnel_mode = e2e_segment(r.target, 1)
		call.tunnel_limit = e2e_number(r.target, 2)

		if call.tunnel_mode == "refuse" {
			response.status = 403
			return .Ready
		}

		response.status = 200
		response.duplex = {
			data   = call,
			resume = e2e_tunnel_resume,
			drop   = e2e_tunnel_drop,
		}

		return .Ready
	}
	count := 0
	call.headers[count] = {"x-len", fmt.bprintf(call.text[0][:], "%d", len(r.body)), false}
	count += 1
	call.headers[count] = {"x-sum", fmt.bprintf(call.text[1][:], "%x", e2e_sum(r.body)), false}
	count += 1
	call.headers[count] = {"x-method", r.method, false}
	count += 1
	status := 200
	flags := ""

	switch op {
	case "fix", "str":
		call.total = e2e_number(r.target, 1)
		status = e2e_number(r.target, 2, 200)
		flags = e2e_segment(r.target, 3)

		if op == "fix" {
			if call.body == nil && call.total > 0 {
				call.body = make([]u8, call.total)
				e2e_fill(call.body, 0)
			}

			call.headers[count] = {"content-length", fmt.bprintf(call.text[2][:], "%d", call.total), false}
			count += 1
			response.body = call.body
		} else {
			response.stream = {
				data = call,
				next = e2e_next,
				drop = e2e_drop,
			}
		}
	case "echo":
		if call.body == nil && len(r.body) > 0 {
			call.body = make([]u8, len(r.body))
			copy(call.body, r.body)
		}

		response.body = call.body
	case "pend":
		if call.pend < 0 {
			call.pend = e2e_number(r.target, 1)
		}

		if call.pend > 0 {
			call.pend -= 1
			return .Pending
		}

		response.body = transmute([]u8)string("late")
	case "wait":
		if !call.have_until {
			call.until = time.time_add(time.now(), time.Duration(e2e_number(r.target, 1)) * time.Millisecond)
			call.have_until = true
		}

		if time.diff(time.now(), call.until) > 0 {
			return .Pending
		}

		call.have_until = false
		response.body = transmute([]u8)string("late")
	case "fail":
		f.failures += 1
		return .Failed
	case "pfail":
		call.total = e2e_number(r.target, 1) + 4096
		call.fail_at = e2e_number(r.target, 1)
		response.stream = {
			data = call,
			next = e2e_next,
			drop = e2e_drop,
		}
	case "slow":
		call.total = e2e_number(r.target, 1)
		call.pause = time.Duration(e2e_number(r.target, 2)) * time.Millisecond
		response.stream = {
			data = call,
			next = e2e_next,
			drop = e2e_drop,
		}
	case "hdr":
		extra := e2e_number(r.target, 1)
		size := e2e_number(r.target, 2)

		if call.value == nil && size > 0 {
			call.value = make([]u8, size)

			for &v in call.value {
				v = 'e'
			}
		}

		// Exactly the requested number of fields, :status excluded.
		count = 0

		for _ in 0 ..< extra {
			call.headers[count] = {"x-f", string(call.value), false}
			count += 1
		}

		response.body = transmute([]u8)string("hdr")
	case:
		response.body = transmute([]u8)string("root")
	}

	if strings.contains_rune(flags, 'a') {
		call.headers[count] = {"alt-svc", "h3=\":443\"; ma=60", false}
		count += 1
	}

	if strings.contains_rune(flags, 't') {
		call.trailers[0] = {"x-trailer", "after-body", false}
		call.trailers[1] = {"x-count", fmt.bprintf(call.text[3][:], "%d", call.total), false}
		response.trailers = call.trailers[:]
	}

	response.status = status
	response.headers = call.headers[:count]

	return .Ready
}
e2e_release :: proc(user: rawptr, r: ^Server_Request) {
	f := cast(^E2E)user
	f.releases += 1
	call := cast(^E2E_Call)r.user_data

	if call != nil {
		f.live -= 1
		delete(call.body)
		delete(call.value)
		free(call)
		r.user_data = nil
	}
}

e2e_worker :: proc(f: ^E2E) {
	for !sync.atomic_load(&f.stop) {
		sync.lock(&f.lock)
		listener_step(&f.listener)

		for c in f.listener.peers {
			peer := live_of(c)

			if peer != nil && peer.dead && peer.graceful && f.graceful_closes < len(f.graceful_peers) {
				seen := false

				for index in 0 ..< f.graceful_closes {
					seen |= f.graceful_peers[index] == peer
				}

				if !seen {
					f.graceful_peers[f.graceful_closes] = peer
					f.graceful_closes += 1
				}
			}

			if peer != nil && peer.dead && !peer.graceful && len(peer.reason) > 0 && f.death_count < len(f.deaths) {
				seen := false

				for index in 0 ..< f.death_count {
					seen |= f.death_peers[index] == peer
				}

				if !seen {
					f.death_peers[f.death_count] = peer
					f.deaths[f.death_count] = fmt.aprintf("%s", peer.reason, allocator = f.deaths_allocator)
					f.death_count += 1
				}
			}
		}

		if f.hook != nil {
			f.hook(f)
		}

		sync.unlock(&f.lock)
		thread.yield()
	}
}

// config.endpoint, credentials and the handlers are filled in here.
e2e_start :: proc(t: ^testing.T, f: ^E2E, config: Live_Config = {}) -> bool {
	f.store = retry_test_store(t)
	f.deaths_allocator = context.allocator
	f.listener.config = config
	// A caller's port is kept (a restart on the same port); zero picks one.
	f.listener.config.endpoint = {net.IP4_Loopback, config.endpoint.port}
	f.listener.config.get_certificate = h3_test_get_certificate
	f.listener.config.get_certificate_user = f.store

	if f.listener.config.on_request == nil {
		f.listener.config.on_request = e2e_handler
		f.listener.config.on_request_user = f
		f.listener.config.on_request_release = e2e_release
	}

	port, ok := listener_listen(&f.listener)

	if !testing.expect(t, ok, "listen") {
		tls.certificate_destroy(f.store)
		return false
	}

	f.port = port
	if added, roots_error := tls.cert_pool_parse(&f.roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	f.worker = thread.create_and_start_with_poly_data(f, e2e_worker)

	return true
}
e2e_stop :: proc(f: ^E2E) {
	if f.worker != nil {
		sync.atomic_store(&f.stop, true)
		thread.join(f.worker)
		thread.destroy(f.worker)
		f.worker = nil
	}

	listener_close(&f.listener)

	for index in 0 ..< f.death_count {
		delete(f.deaths[index], f.deaths_allocator)
	}

	tls.cert_pool_destroy(&f.roots)
	tls.certificate_destroy(f.store)
}
e2e_endpoint :: proc(f: ^E2E) -> net.Endpoint {
	if f.via != 0 {
		return {net.IP4_Loopback, f.via}
	}

	return {net.IP4_Loopback, f.port}
}

// Response body check: every byte against the pattern, without storing it.
E2E_Sink :: struct {
	bytes:       int,
	finals:      int,
	bad_at:      int,
	pause_every: int,
	pauses:      int,
	stall_until: time.Time,
	fail_at:     int,
	writes:      int,
}
e2e_sink_write :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, Body_Status) {
	p := cast(^E2E_Sink)data
	p.writes += 1

	if final {
		p.finals += 1
		return 0, .Ready
	}

	if p.stall_until != {} && time.diff(time.now(), p.stall_until) > 0 {
		return 0, .Pending
	}

	if p.pause_every > 0 && p.writes % p.pause_every == 0 {
		p.pauses += 1
		return 0, .Pending
	}

	if p.fail_at > 0 && p.bytes + len(chunk) >= p.fail_at {
		return 0, .Failed
	}

	for v, i in chunk {
		if v != e2e_byte(p.bytes + i) && p.bad_at < 0 {
			p.bad_at = p.bytes + i
		}
	}

	p.bytes += len(chunk)

	return len(chunk), .Ready
}
e2e_sink :: proc() -> E2E_Sink {
	return {bad_at = -1}
}

// How long an exchange, a tunnel's opening, or a tunnel run without progress
// may take before the test calls it hung: a hang guard, not a speed bound. A
// loaded host stretches the work, not its outcome: an upload read 7 octets at
// a time takes 0.76 s on an idle host and went past 8 s at load 300 while
// still sending (6400-8064 of its 8191 octets), and a 128 KiB upload in 256
// octet turns ran at 5.5 KiB/s. A test that expects a deadline, or bounds a
// wait on purpose, passes its own budget.
E2E_EXCHANGE_WAIT :: 60 * time.Second

// How soon a failure the test provoked must be reported for the test to tell
// it was reported on the fault itself, not after a timer: half the default
// idle timeout (30 s), the slowest timer a failure could ride other than the
// exchange's own deadline (E2E_EXCHANGE_WAIT). A loaded host delays such a
// failure by a second or two, so the margin is a hang guard's, not a speed
// bound's; a test whose connections idle out sooner bounds by its own.
E2E_PROMPT :: 15 * time.Second

e2e_exchange :: proc(
	f: ^E2E,
	pool: ^Pool,
	request: Client_Request,
	budget: time.Duration = E2E_EXCHANGE_WAIT,
	result: ^Client_Result,
) {
	r := request

	if r.authority == "" {
		r.authority = "synthetic.invalid"
	}

	pool_exchange_request(
		result,
		pool,
		e2e_endpoint(f),
		"synthetic.invalid",
		r,
		f.roots.roots[:f.roots.count],
		time.time_add(time.now(), budget),
	)
}
e2e_header :: proc(result: ^Client_Result, name: string) -> (string, bool) {
	for index in 0 ..< result.header_count {
		field, ok := client_result_header(result, index)

		if ok && field.name == name {
			return field.value, true
		}
	}

	return "", false
}
e2e_reason :: proc(result: ^Client_Result) -> string {
	return string(result.reason[:result.reason_len])
}

// Streams still held by either end, counted after both had time to settle.
E2E_Idle :: struct {
	client_bidi, client_uni, client_tunnels: int,
	server_bidi, server_unreleased, server_uni: int,
	server_peers, server_dead:              int,
	transport_bufs_client, transport_bufs_server: int,
}
e2e_snapshot :: proc(f: ^E2E, pool: ^Pool) -> E2E_Idle {
	idle: E2E_Idle

	if pool != nil {
		for &slot in pool.slots {
			c := slot.client

			if c == nil || c.dead {
				continue
			}

			// client_stream sweeps finished slots only when it is next called.
			c.want_id = max(u64)
			_ = client_stream(c, max(u64) - 3)

			for &s in c.streams {
				if s.used && s.id == max(u64) - 3 {
					s = {}
				}
			}

			for s in c.streams {
				if !s.used {
					continue
				}

				if s.id & 2 == 0 {
					idle.client_bidi += 1
				} else {
					idle.client_uni += 1
				}
			}

			for tunnel in c.tunnels {
				if tunnel != nil {
					idle.client_tunnels += 1
				}
			}

			if c.adopted {
				for buffer in c.transport.bufs {
					if buffer.used && buffer.id & 2 == 0 {
						idle.transport_bufs_client += 1
					}
				}
			}
		}
	}

	sync.lock(&f.lock)

	for c in f.listener.peers {
		peer := live_of(c)

		if peer == nil {
			continue
		}

		idle.server_peers += 1

		if peer.dead {
			idle.server_dead += 1
			continue
		}

		for slot_at in 0 ..< LIVE_STREAMS {
			slot := live_slot_at(peer, slot_at) or_continue
			if !slot.used {
				continue
			}

			if slot.id & 2 == 0 {
				idle.server_bidi += 1

				if !slot.released {
					idle.server_unreleased += 1
				}
			} else {
				idle.server_uni += 1
			}
		}

		if peer.adopted {
			for buffer in peer.transport.bufs {
				if buffer.used && buffer.id & 2 == 0 {
					idle.transport_bufs_server += 1
				}
			}
		}
	}

	sync.unlock(&f.lock)

	return idle
}
// Lets both ends exchange their closing acknowledgements, then reports what is
// still held. The client only moves while it is pumped, so its lanes are
// maintained here.
// Pumps the pool until both ends hold no request stream and no handler call,
// E2E_EXCHANGE_WAIT as the hang guard (was 1.5 s, which a loaded host's
// scheduling outlasts), and returns what they hold then.
e2e_settle :: proc(f: ^E2E, pool: ^Pool, patience: time.Duration = E2E_EXCHANGE_WAIT) -> E2E_Idle {
	until := time.time_add(time.now(), patience)
	idle: E2E_Idle

	for {
		if pool != nil {
			e2e_pump(pool)
		}

		idle = e2e_snapshot(f, pool)

		if idle.client_bidi == 0 &&
		   idle.server_bidi == 0 &&
		   idle.transport_bufs_client == 0 &&
		   idle.transport_bufs_server == 0 &&
		   f.live == 0 {
			break
		}

		if time.diff(time.now(), until) <= 0 {
			break
		}

		time.sleep(2 * time.Millisecond)
	}

	return idle
}
// What pool_maintain does for a draining lane, for every lane: one receive and
// send round with no exchange in flight.
e2e_pump :: proc(pool: ^Pool) {
	context.allocator = pool_allocator(pool)

	for slot in pool.slots {
		c := slot.client

		if c == nil || c.dead || !c.adopted || c.shutdown.close_started {
			continue
		}

		ready := c.response_ready
		c.response_ready = false
		c.deadline = time.tick_add(time.tick_now(), time.Second)
		c.request.cancel = nil
		c.request.cancel_data = nil
		_ = client_pump(c)
		c.response_ready = ready || c.response_ready
	}
}
e2e_expect_idle :: proc(t: ^testing.T, f: ^E2E, pool: ^Pool, where_: string, loc := #caller_location) -> bool {
	idle := e2e_settle(f, pool)
	ok := true
	ok &= testing.expectf(t, idle.client_bidi == 0, "%s: client holds %d request stream slots", where_, idle.client_bidi, loc = loc)
	ok &= testing.expectf(t, idle.server_bidi == 0, "%s: server holds %d request stream slots (%d unreleased)", where_, idle.server_bidi, idle.server_unreleased, loc = loc)
	ok &= testing.expectf(t, idle.transport_bufs_client == 0, "%s: client transport holds %d bidi stream records", where_, idle.transport_bufs_client, loc = loc)
	ok &= testing.expectf(t, idle.transport_bufs_server == 0, "%s: server transport holds %d bidi stream records", where_, idle.transport_bufs_server, loc = loc)
	sync.lock(&f.lock)
	live, calls, releases := f.live, f.calls, f.releases
	sync.unlock(&f.lock)
	ok &= testing.expectf(t, live == 0, "%s: %d handler calls never released (calls %d releases %d)", where_, live, calls, releases, loc = loc)

	return ok
}
e2e_lanes :: proc(pool: ^Pool) -> (used, alive: int) {
	for slot in pool.slots {
		if slot.used {
			used += 1
		}

		if slot.client != nil && !slot.client.dead {
			alive += 1
		}
	}

	return
}

e2e_tunnel_open :: proc(f: ^E2E, pool: ^Pool, target: string, tunnel: ^Client_Connect, budget: time.Duration = E2E_EXCHANGE_WAIT) -> Client_Error {
	return pool_connect_open(
		pool,
		e2e_endpoint(f),
		"synthetic.invalid",
		{method = "CONNECT", protocol = "websocket", target = target, authority = "synthetic.invalid"},
		f.roots.roots[:f.roots.count],
		time.time_add(time.now(), budget),
		tunnel,
	)
}

E2E_Tunnel_Result :: struct {
	sent, received: int,
	bad_at:         int,
	ended:          bool, // the server's end was read
	error:          Client_Error,
	read_status:    Connect_IO_Status,
	write_status:   Connect_IO_Status,
	timed_out:      bool,
}
// Writes `send` pattern octets (offset by sent_base) and reads until `expect`
// octets came back (checked against the pattern at received_base) or the
// server's end, whichever is asked for. Writing and reading interleave, so
// neither direction's queue can stall the other.
e2e_tunnel_run :: proc(
	tunnel: ^Client_Connect,
	send, expect: int,
	finish: bool,
	until_end: bool,
	budget: time.Duration = E2E_EXCHANGE_WAIT,
	sent_base: int = 0,
	received_base: int = 0,
	chunk: int = 4096,
) -> E2E_Tunnel_Result {
	r := E2E_Tunnel_Result {
		bad_at = -1,
	}
	deadline := time.time_add(time.now(), budget)
	out: [4096]u8
	into: [4096]u8
	finished := false

	for {
		progressed := false

		if r.sent < send {
			count := min(min(len(out), chunk), send - r.sent)
			e2e_fill(out[:count], sent_base + r.sent)
			n, status := connect_write(&tunnel.stream, out[:count])
			r.write_status = status

			if status != .None && status != .Pending {
				return r
			}

			r.sent += n
			progressed |= n > 0
		} else if finish && !finished {
			_ = connect_finish(&tunnel.stream)
			finished = true
		}

		for {
			n, status := connect_read(&tunnel.stream, into[:])
			r.read_status = status

			if status == .End {
				r.ended = true
				break
			}

			if status != .None || n == 0 {
				break
			}

			for v, i in into[:n] {
				if v != e2e_byte(received_base + r.received + i) && r.bad_at < 0 {
					r.bad_at = r.received + i
				}
			}

			r.received += n
			progressed = true
		}

		if r.read_status == .Cancelled || r.read_status == .Failed {
			return r
		}

		done := r.sent >= send && (!finish || tunnel.stream.fin_sent)

		if until_end {
			done &= r.ended
		} else {
			done &= r.received >= expect
		}

		if done {
			return r
		}

		// budget bounds a stretch with nothing moved, not the whole run.
		if progressed {
			deadline = time.time_add(time.now(), budget)
		}

		if e := client_connect_step(tunnel, deadline); e != .None {
			r.error = e
			r.timed_out = e == .Deadline
			return r
		}
	}
}

// Describes a tunnel and every lane of its pool, for a failed tunnel
// assertion: which side closed each lane, with what, and what the tunnel's
// stream still holds. The text lives in the temp allocator.
e2e_tunnel_report :: proc(pool: ^Pool, tunnel: ^Client_Connect) -> string {
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(
		&b,
		"tunnel: error %v remote_fin %v input_n %d end_read %v fin_sent %v",
		tunnel.error,
		tunnel.stream.remote_fin,
		tunnel.stream.input_n,
		tunnel.stream.end_read,
		tunnel.stream.fin_sent,
	)

	for &slot, index in pool.slots[:pool.config.max_lanes] {
		c := slot.client

		if c == nil {
			continue
		}

		code, application, closed := quic.peer_close(&c.transport)
		fmt.sbprintf(
			&b,
			"; lane %d: dead %v peer_close (code %d application %v closed %v) close_started %v err %v",
			index,
			c.dead,
			code,
			application,
			closed,
			c.shutdown.close_started,
			c.err,
		)
	}

	return strings.to_string(b)
}

// Serves the certificate the config's get_certificate_user points at: a
// listener config built in a helper borrows no slice that dies with it.
h3_test_get_certificate :: proc(hello: ^tls.Client_Hello_Info, user: rawptr) -> ^tls.Certificate {
	return cast(^tls.Certificate)user
}
