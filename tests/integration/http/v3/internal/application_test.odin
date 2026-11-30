package http3

import "shared:async/tls"
import credentials "shared:async/tls/credentials"
import credential_store "shared:async/tls/credentials/store"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Application_Probe :: struct {
	calls, releases:  int,
	valid:            bool,
	headers:          [3]Field,
	stream_at, drops: int,
}
Application_Server :: struct {
	listener: Listener,
	stop:     bool,
}
application_handler :: proc(user: rawptr, r: ^Server_Request, out: ^Server_Response) -> Response_Status {
	p := cast(^Application_Probe)user
	p.calls += 1
	auth := false

	for f in r.headers {
		if f.name == "authorization" && f.value == "Bearer synthetic-test" {
			auth = true
		}
	}

	if r.target != "/upload" {
		p.valid =
			auth &&
			r.method == "POST" &&
			r.target == "/private?q=1" &&
			r.authority == "synthetic.invalid:9443" &&
			string(r.body) == "request body"
	}

	if r.target == "/upload" {
		valid := len(r.body) == 5000

		for b, i in r.body {
			if b != u8(i % 251) {
				valid = false
			}
		}

		p.valid = p.valid && valid
		out^ = {
			status = 201,
			headers = p.headers[:],
			stream = {data = p, next = proc(data: rawptr, dst: []u8) -> (int, Stream_Status) {
					p := cast(^Application_Probe)data

					if p.stream_at == 5000 {
						return 0, .Done
					}; n := min(len(dst), 5000 - p.stream_at)
					for i in 0 ..< n {dst[i] = u8((p.stream_at + i) % 251)}; p.stream_at += n
					return n, .Chunk
				}, drop = proc(data: rawptr) {p := cast(^Application_Probe)data; p.drops += 1}},
		}

		return .Ready
	}

	out^ = {
		status  = 404,
		body    = transmute([]u8)string("not found"),
		headers = p.headers[:],
	}

	return .Ready
}
@(test)
h3_application_full_request_response_owned_loopback :: proc(t: ^testing.T) {
	application_loopback(t, false)
}
@(test)
h3_application_full_request_response_loss_reorder :: proc(t: ^testing.T) {
	application_loopback(t, true)
}
Application_Relay :: struct {
	link:        H3_Relay,
	stop:        bool,
	app_packets: int,
}
application_loopback :: proc(t: ^testing.T, loss: bool, use_dynamic: bool = false) {
	qpack: Qpack_Config

	if use_dynamic {
		qpack = {
			table_capacity  = 4096,
			blocked_streams = 4,
		}
	}

	testing.set_fail_timeout(t, 25 * time.Second)
	cred, ce := credentials.create(
		#load("../../../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../../../tests/testdata/credentials/rsa2048.pem"),
		{},
		context.allocator,
	)

	if !testing.expect_value(t, ce, .None) {
		return
	}

	store, se := credential_store.create({}, context.allocator)

	if !testing.expect_value(t, se.kind, .None) {
		credentials.destroy(&cred)
		return
	}; defer credential_store.destroy(&store)
	re := credential_store.replace(store, &cred)

	if !testing.expect_value(t, re.kind, .None) {
		credentials.destroy(&cred)
		return
	}

	roots: tls.Root_Pool

	if !testing.expect(t, tls.root_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")) == nil) {
		return
	}; defer tls.root_pool_destroy(&roots)
	p := Application_Probe {
		headers = {{"set-cookie", "a=1", false}, {"set-cookie", "b=2", false}, {"x-received", "yes", false}},
	}; server := new(Application_Server); defer free(server)
	server.listener.config = {
		qpack = qpack,
		endpoint = {net.IP4_Loopback, 0},
		credentials = store,
		on_request = application_handler,
		on_request_user = &p,
		on_request_release = proc(u: rawptr, r: ^Server_Request) {p := cast(^Application_Probe)u; p.releases += 1},
	}

	port, ok := listener_listen(&server.listener)

	if !testing.expect(t, ok) {
		return
	}; defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Application_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener)}},
	)
	defer thread.destroy(worker)
	endpoint := net.Endpoint{net.IP4_Loopback, port}
	relay: Application_Relay
	relay_worker: ^thread.Thread

	if loss {
		fd, e := net.make_unbound_udp_socket(.IP4)

		if !testing.expect(t, e == nil) {
			return
		}

		if !testing.expect(t, net.bind(fd, {net.IP4_Loopback, 0}) == .None) {
			return
		}

		_ = net.set_option(fd, .Receive_Timeout, 10 * time.Millisecond)
		ep, _ := net.bound_endpoint(fd)
		relay.link = {
			socket = fd,
			server = endpoint,
		}; endpoint = ep
		relay_worker = thread.create_and_start_with_poly_data(&relay, proc(r: ^Application_Relay) {
			for !sync.atomic_load(&r.stop) {
				data: [4096]u8
				n, from, e := net.recv_udp(r.link.socket, data[:])

				if e == nil && n > 0 {
					application_relay_packet(r, data[:n], from)
				}
			}
		})
	}

	defer {
		if loss {
			thread.destroy(relay_worker)
			net.close(relay.link.socket)
		}
	}

	if !loss {
		untrusted := client_exchange_request(
			endpoint,
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			nil,
			time.time_add(time.now(), 3 * time.Second),
		)
		testing.expect_value(t, untrusted.error, .Certificate)
		testing.expect(t, !untrusted.sent)
		mismatch := client_exchange_request(
			endpoint,
			"wrong.invalid",
			{method = "GET", target = "/", authority = "wrong.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), 3 * time.Second),
		)
		testing.expect_value(t, mismatch.error, .Certificate)
		testing.expect(t, !mismatch.sent)
	}

	pool: Pool
	defer pool_close(&pool)
	result := pool_exchange_request(
		&pool,
		endpoint,
		"synthetic.invalid",
		{
			qpack = qpack,
			method = "POST",
			target = "/private?q=1",
			authority = "synthetic.invalid:9443",
			headers = []Field{{"authorization", "Bearer synthetic-test", true}},
			body = transmute([]u8)string("request body"),
		},
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)
	upload_at := 0
	source := Upload_Source {
		data = &upload_at,
		content_length = 5000,
		read = proc(data: rawptr, dst: []u8) -> (int, bool) {
			at := cast(^int)data

			for i in 0 ..< len(dst) {
				dst[i] = u8((at^ + i) % 251)
			}

			at^ += len(dst)
			return len(dst), true
		},
	}

	uploaded := pool_exchange_request(
		&pool,
		endpoint,
		"synthetic.invalid",
		{qpack = qpack, method = "POST", target = "/upload", authority = "synthetic.invalid:9443", upload = &source},
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)
	testing.expect(t, h3_pool_holds_no_request(&pool))
	bad_source := Upload_Source {
		content_length = 10,
		read = proc(_: rawptr, _: []u8) -> (int, bool) {return 0, false},
	}

	failed := pool_exchange_request(
		&pool,
		endpoint,
		"synthetic.invalid",
		{method = "POST", target = "/upload", authority = "synthetic.invalid:9443", upload = &bad_source},
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)
	testing.expect_value(t, failed.error, .Source)

	if loss {
		sync.atomic_store(&relay.stop, true)
		thread.join(relay_worker)
		testing.expect(t, relay.link.dropped && relay.link.reordered && relay.link.slowed)
	}

	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	testing.expect_value(t, uploaded.error, .None)
	testing.expect_value(t, uploaded.status, 201)
	testing.expect_value(t, uploaded.body_len, 5000)
	testing.expect_value(t, upload_at, 5000)

	for b, i in uploaded.body[:uploaded.body_len] {
		if !testing.expect(t, b == u8(i % 251)) {
			break
		}
	}

	if use_dynamic {
		testing.expect(t, uploaded.qpack.encoded_inserts > 0 && uploaded.qpack.decoded_inserts > 0)
		observed := false

		for peer in server.listener.peers {
			if peer != nil && peer.qpack.stats.encoded_inserts > 0 && peer.qpack.stats.decoded_inserts > 0 {
				observed = true
				_, _, secret, _ := table_find(&peer.dec.table, "authorization", "Bearer synthetic-test")
				testing.expect(t, !secret)
			}
		}

		testing.expect(t, observed)
	}

	testing.expect_value(t, result.error, .None)
	testing.expect_value(t, result.status, 404)
	testing.expect(t, result.sent && string(result.body[:result.body_len]) == "not found")
	cookies := 0

	for i in 0 ..< result.header_count {
		f, found := client_result_header(&result, i)

		if found && f.name == "set-cookie" {
			cookies += 1
		}
	}

	testing.expect(t, p.valid && p.calls == 2 && p.releases == 2 && p.drops == 1 && cookies == 2)
}

@(test)
h3_application_rejects_invalid_and_cancelled_before_sending :: proc(t: ^testing.T) {
	pool: Pool
	defer pool_close(&pool)
	target := net.Endpoint{net.IP4_Loopback, 443}
	deadline := time.time_add(time.now(), time.Second)
	invalid := pool_exchange_request(
		&pool,
		target,
		"synthetic.invalid",
		{
			method = "POST",
			target = "/",
			authority = "synthetic.invalid",
			headers = []Field{{"content-length", "999", false}},
			body = transmute([]u8)string("small"),
		},
		nil,
		deadline,
	)
	testing.expect_value(t, invalid.error, .Invalid_Request)
	testing.expect(t, !invalid.sent)
	cancelled := pool_exchange_request(&pool, target, "synthetic.invalid", {
			method = "GET",
			target = "/",
			authority = "synthetic.invalid",
			cancel = proc(_: rawptr) -> bool {return true},
		}, nil, deadline)
	testing.expect_value(t, cancelled.error, .Cancelled)
	testing.expect(t, !cancelled.sent)
}

application_relay_packet :: proc(r: ^Application_Relay, packet: []u8, from: net.Endpoint) {
	relay := &r.link

	if from.port == relay.server.port {
		if relay.have_client {
			_, _ = net.send_udp(relay.socket, packet, relay.client)
		}; return
	}

	relay.client = from
	relay.have_client = true

	if packet[0] & 0x80 == 0 {
		r.app_packets += 1

		if r.app_packets == 1 {
			relay.dropped = true
			return
		}

		if r.app_packets == 2 {
			relay.held_n = copy(relay.held[:], packet)
			return
		}

		if r.app_packets == 3 {
			time.sleep(200 * time.Millisecond)
			relay.slowed = true
		}
	}

	_, _ = net.send_udp(relay.socket, packet, relay.server)

	if relay.held_n > 0 {
		_, _ = net.send_udp(relay.socket, relay.held[:relay.held_n], relay.server)
		relay.held_n = 0
		relay.reordered = true
	}
}

@(test)
h3_dynamic_qpack_owned_loopback :: proc(t: ^testing.T) {
	application_loopback(t, false, true)
}
@(test)
h3_dynamic_qpack_loss_reorder :: proc(t: ^testing.T) {
	application_loopback(t, true, true)
}

// A request is borrowed for one exchange: afterwards a pooled client points at none of it.
h3_pool_holds_no_request :: proc(pool: ^Pool) -> bool {
	for slot in pool.slots {
		c := slot.client

		if c == nil {
			continue
		}

		request := c.request

		if request.body_sink != nil || request.upload != nil || request.cancel != nil || request.cancel_data != nil {
			return false
		}

		if len(request.headers) + len(request.trailers) + len(request.body) != 0 {
			return false
		}

		if len(request.method) + len(request.target) + len(request.authority) + len(request.protocol) != 0 {
			return false
		}
	}

	return true
}
