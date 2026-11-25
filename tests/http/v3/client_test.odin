package http3

import "shared:async/tls"
import "core:crypto/x509"
import "core:fmt"
import "core:net"
import "core:os"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
h3_client_hello_carries_quic_params :: proc(t: ^testing.T) {
	client := new(Client)
	defer free(client)
	client.name = "127.0.0.1"
	client.scid_len = CLIENT_CID

	for i in 0 ..< CLIENT_CID {
		client.scid[i] = u8(i + 1)
	}

	testing.expect(t, client_write_hello(client))
	payload, found := h3_extension(client.hello[:client.hello_len], 57)
	testing.expect(t, found)
	if !found {
		return
	}
	testing.expect(t, string(payload) == string(client.params[:client.params_len]))
	testing.expect(t, !h3_param_id(payload, 0x00))
	testing.expect(t, h3_param_id(payload, 0x0f))
}

@(test)
h3_pool_evicts_fifth :: proc(t: ^testing.T) {
	pool: Pool
	origins := [?]string{"a.invalid", "b.invalid", "c.invalid", "d.invalid"}

	for origin in origins {
		index, reuse := pool_pick(&pool, origin, 443)
		testing.expect(t, !reuse)
		slot := &pool.slots[index]
		slot.used = true
		slot.port = 443
		slot.origin_len = copy(slot.origin[:], origin)
	}

	index, reuse := pool_pick(&pool, "e.invalid", 443)
	testing.expect(t, index == 0 && !reuse && pool.evict == 1)
	kept := new(Client)
	kept.authed = true
	pool.slots[1].client = kept
	again, live := pool_pick(&pool, "b.invalid", 443)
	testing.expect(t, again == 1 && live)
	pool_close(&pool)
}

@(test)
h3_peer_get :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	cert_buf: [512]u8
	body_buf: [64]u8
	port, cert, want, ok := h3_peer_env(cert_buf[:], body_buf[:])
	if !ok {
		return
	}
	roots := h3_roots(t, cert)
	if roots == nil {
		return
	}
	defer h3_roots_free(roots)
	deadline := time.time_add(time.now(), 8 * time.Second)
	result := client_exchange_request(
		{net.parse_address("127.0.0.1"), port},
		"127.0.0.1",
		h3_get_request({net.parse_address("127.0.0.1"), port}, "127.0.0.1", "/"),
		roots.roots[:roots.count],
		deadline,
	)
	body := string(result.body[:result.body_len])
	fmt.printf("h3-peer get status %d error %v sent %v body %s\n", result.status, result.error, result.sent, body)
	testing.expect_value(t, result.error, Client_Error.None)
	testing.expect(t, result.sent)
	testing.expect_value(t, result.status, 200)
	testing.expect(t, body == want, body)
}

@(test)
h3_peer_bad_cert :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	cert_buf: [512]u8
	body_buf: [64]u8
	port, _, _, ok := h3_peer_env(cert_buf[:], body_buf[:])
	if !ok {
		return
	}
	bogus_buf: [512]u8
	bogus := os.get_env_buf(bogus_buf[:], "H3_BOGUS_CERT")
	if len(bogus) == 0 {
		return
	}
	roots := h3_roots(t, bogus)
	if roots == nil {
		return
	}
	defer h3_roots_free(roots)
	deadline := time.time_add(time.now(), 8 * time.Second)
	result := client_exchange_request(
		{net.parse_address("127.0.0.1"), port},
		"127.0.0.1",
		h3_get_request({net.parse_address("127.0.0.1"), port}, "127.0.0.1", "/"),
		roots.roots[:roots.count],
		deadline,
	)
	fmt.printf("h3-peer cert error %v sent %v\n", result.error, result.sent)
	testing.expect_value(t, result.error, Client_Error.Certificate)
	testing.expect(t, !result.sent)
}

@(test)
h3_peer_udp_blocked :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	cert_buf: [512]u8
	body_buf: [64]u8
	_, cert, _, ok := h3_peer_env(cert_buf[:], body_buf[:])
	if !ok {
		return
	}
	roots := h3_roots(t, cert)
	if roots == nil {
		return
	}
	defer h3_roots_free(roots)
	deadline := time.time_add(time.now(), 400 * time.Millisecond)
	result := client_exchange_request(
		{net.parse_address("127.0.0.1"), 9},
		"127.0.0.1",
		h3_get_request({net.parse_address("127.0.0.1"), 9}, "127.0.0.1", "/"),
		roots.roots[:roots.count],
		deadline,
	)
	fmt.printf("h3-peer blocked error %v sent %v\n", result.error, result.sent)
	testing.expect(t, result.error != .None)
	testing.expect(t, !result.sent)
}

@(test)
h3_peer_pool :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	cert_buf: [512]u8
	body_buf: [64]u8
	port, cert, want, ok := h3_peer_env(cert_buf[:], body_buf[:])
	if !ok {
		return
	}
	roots := h3_roots(t, cert)
	if roots == nil {
		return
	}
	defer h3_roots_free(roots)
	pool: Pool
	defer pool_close(&pool)
	deadline := time.time_add(time.now(), 8 * time.Second)
	endpoint := net.Endpoint{net.parse_address("127.0.0.1"), port}
	view := roots.roots[:roots.count]
	first := pool_exchange_request(&pool, endpoint, "127.0.0.1", h3_get_request(endpoint, "127.0.0.1", "/"), view, deadline)
	second := pool_exchange_request(&pool, endpoint, "127.0.0.1", h3_get_request(endpoint, "127.0.0.1", "/second"), view, deadline)
	fmt.printf(
		"h3-peer pool handshakes %d requests %d status %d/%d error %v/%v body %s\n",
		second.handshakes,
		second.requests,
		first.status,
		second.status,
		first.error,
		second.error,
		string(second.body[:second.body_len]),
	)
	testing.expect_value(t, first.error, Client_Error.None)
	testing.expect_value(t, second.error, Client_Error.None)
	testing.expect_value(t, second.handshakes, 1)
	testing.expect_value(t, second.requests, 2)
	testing.expect(t, string(first.body[:first.body_len]) == want)
}

@(test)
h3_peer_loss :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	cert_buf: [512]u8
	body_buf: [64]u8
	port, cert, want, ok := h3_peer_env(cert_buf[:], body_buf[:])
	if !ok {
		return
	}
	roots := h3_roots(t, cert)
	if roots == nil {
		return
	}
	defer h3_roots_free(roots)
	relay_socket, rerr := net.make_unbound_udp_socket(.IP4)
	testing.expect(t, rerr == nil)
	if rerr != nil {
		return
	}
	defer net.close(relay_socket)
	testing.expect(t, net.bind(relay_socket, {net.IP4_Loopback, 0}) == .None)
	testing.expect(t, net.set_option(relay_socket, .Receive_Timeout, 15 * time.Millisecond) == nil)
	relay_ep, bound := net.bound_endpoint(relay_socket)
	testing.expect(t, bound == .None)
	if bound != .None {
		return
	}
	relay := H3_Relay {
		socket = relay_socket,
		server = {net.parse_address("127.0.0.1"), port},
	}

	job := H3_Job {
		endpoint = relay_ep,
		roots    = roots.roots[:roots.count],
		deadline = time.time_add(time.now(), 8 * time.Second),
	}

	worker := thread.create_and_start_with_poly_data(&job, h3_job_exchange)
	testing.expect(t, worker != nil)
	if worker == nil {
		return
	}
	defer thread.destroy(worker)
	start := time.now()

	for time.diff(start, time.now()) < 9 * time.Second && !job.done {
		buf: [2048]u8

		for _ in 0 ..< 8 {
			n, from, uerr := net.recv_udp(relay.socket, buf[:])
			if uerr != nil || n <= 0 {
				break
			}
			h3_relay_packet(&relay, buf[:n], from)
		}
	}

	thread.join(worker)
	body := string(job.result.body[:job.result.body_len])
	fmt.printf(
		"h3-peer loss error %v sent %v packets %d dropped %v reorder %v slow %v body %s\n",
		job.result.error,
		job.result.sent,
		relay.client_packets,
		relay.dropped,
		relay.reordered,
		relay.slowed,
		body,
	)
	testing.expect_value(t, job.result.error, Client_Error.None)
	testing.expect(t, job.result.sent)
	testing.expect(t, body == want, body)
	testing.expect(t, relay.dropped)
	testing.expect(t, relay.reordered)
	testing.expect(t, relay.slowed)
}

h3_get_request :: proc(endpoint: net.Endpoint, name, path: string) -> Client_Request {
	authority := name

	if endpoint.port != 443 {
		authority = fmt.tprintf("%s:%d", name, endpoint.port)
	}

	return {method = "GET", target = path, authority = authority}
}

H3_Job :: struct {
	endpoint: net.Endpoint,
	roots:    []^x509.Certificate,
	deadline: time.Time,
	result:   Client_Result,
	done:     bool,
}

h3_job_exchange :: proc(job: ^H3_Job) {
	job.result = client_exchange_request(
		job.endpoint,
		"127.0.0.1",
		h3_get_request(job.endpoint, "127.0.0.1", "/"),
		job.roots,
		job.deadline,
	)
	job.done = true
}

H3_Relay :: struct {
	socket:         net.UDP_Socket,
	server:         net.Endpoint,
	client:         net.Endpoint,
	have_client:    bool,
	client_packets: int,
	dropped:        bool,
	reordered:      bool,
	slowed:         bool,
	held:           [2048]u8,
	held_n:         int,
}

h3_relay_packet :: proc(relay: ^H3_Relay, packet: []u8, from: net.Endpoint) {
	if from.port == relay.server.port {
		if relay.have_client {
			_, _ = net.send_udp(relay.socket, packet, relay.client)
		}

		return
	}

	relay.client = from
	relay.have_client = true
	relay.client_packets += 1

	if !relay.dropped && relay.client_packets == 2 {
		relay.dropped = true
		return
	}

	if relay.held_n == 0 && !relay.reordered && relay.client_packets == 4 {
		relay.held_n = copy(relay.held[:], packet)
		return
	}

	if !relay.slowed && relay.client_packets >= 5 {
		time.sleep(200 * time.Millisecond)
		relay.slowed = true
	}

	_, _ = net.send_udp(relay.socket, packet, relay.server)

	if relay.held_n > 0 {
		_, _ = net.send_udp(relay.socket, relay.held[:relay.held_n], relay.server)
		relay.held_n = 0
		relay.reordered = true
	}
}

h3_peer_env :: proc(cert_buf, body_buf: []u8) -> (port: int, cert, body: string, ok: bool) {
	port_buf: [32]u8
	port_s := os.get_env_buf(port_buf[:], "H3_PEER_PORT")
	cert = os.get_env_buf(cert_buf, "H3_PEER_CERT")
	body = os.get_env_buf(body_buf, "H3_PEER_BODY")
	if len(port_s) == 0 || len(cert) == 0 || len(body) == 0 {
		return
	}

	for rune in port_s {
		if rune < '0' || rune > '9' {
			return
		}
		port = port * 10 + int(rune - '0')
	}

	if port <= 0 || port > 65535 {
		return
	}
	ok = true

	return
}

h3_roots :: proc(t: ^testing.T, path: string) -> ^tls.Root_Pool {
	pool := new(tls.Root_Pool)
	load_error := tls.root_pool_load_file(pool, path)
	testing.expect(t, load_error == nil)

	if load_error != nil {
		free(pool)
		return nil
	}

	return pool
}

h3_roots_free :: proc(pool: ^tls.Root_Pool) {
	if pool == nil {
		return
	}
	tls.root_pool_destroy(pool)
	free(pool)
}

h3_extension :: proc(hello: []u8, want: int) -> (payload: []u8, ok: bool) {
	if len(hello) < 50 {
		return
	}
	at := 4 + 34
	if at >= len(hello) {
		return
	}
	at += 1 + int(hello[at])
	if at + 2 > len(hello) {
		return
	}
	at += 2 + (int(hello[at]) << 8 | int(hello[at + 1]))
	if at + 1 > len(hello) {
		return
	}
	at += 1 + int(hello[at])
	if at + 2 > len(hello) {
		return
	}
	ext := int(hello[at]) << 8 | int(hello[at + 1])
	at += 2
	end := at + ext
	if end != len(hello) {
		return
	}

	for at + 4 <= end {
		kind := int(hello[at]) << 8 | int(hello[at + 1])
		size := int(hello[at + 2]) << 8 | int(hello[at + 3])
		at += 4
		if at + size > end {
			return
		}
		if kind == want {
			return hello[at:at + size], true
		}
		at += size
	}

	return
}

h3_param_id :: proc(src: []u8, id: u64) -> bool {
	at := 0

	for at < len(src) {
		pid, n, err := varint_decode(src[at:])
		if err.kind != .None {
			return false
		}
		at += n
		length, m, lerr := varint_decode(src[at:])
		if lerr.kind != .None {
			return false
		}
		at += m
		if at + int(length) > len(src) {
			return false
		}
		if pid == id {
			return true
		}
		at += int(length)
	}

	return false
}

// A full pool drains one lane for a new origin and keeps the others serving.
@(test)
h3_pool_drains_one_lane_for_a_new_origin :: proc(t: ^testing.T) {
	pool: Pool
	origins := [?]string{"a.invalid", "b.invalid", "c.invalid", "d.invalid"}
	clients: [4]^Client

	for origin, i in origins {
		index, reuse := pool_pick(&pool, origin, 443)
		testing.expect(t, !reuse)
		slot := &pool.slots[index]
		slot.used = true
		slot.port = 443
		slot.origin_len = copy(slot.origin[:], origin)
		clients[i] = new(Client)
		clients[i].authed = true
		slot.client = clients[i]
	}

	for _ in 0 ..< 3 {
		index, _ := pool_pick(&pool, "e.invalid", 443)
		testing.expect_value(t, index, -1)
	}

	draining := 0

	for c in clients {
		if c.shutdown.local_draining {
			draining += 1
		}
	}

	testing.expect_value(t, draining, 1)

	// A lane that can be reclaimed at once is taken before any is drained.
	clients[2].dead = true
	index, reuse := pool_pick(&pool, "e.invalid", 443)
	testing.expect(t, index == 2 && !reuse)
	pool_close(&pool)
}

// The slot of a retired exchange that failed before its stream ended is
// reused; a discarded stream of the server keeps its slot until it ends.
@(test)
h3_client_reclaims_slots_of_discarded_exchanges :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.want_id = 20

	for id, i in ([]u64{0, 4, 8, 20, 7, 11}) {
		c.streams[i] = {used = true, id = id, discard = true}
	}

	c.streams[1].cancel_pending = true
	c.streams[5].fin = true
	stream := client_stream(c, 24)
	testing.expect(t, stream != nil && stream.id == 24)
	held: [6]bool

	for slot in c.streams {
		for id, i in ([]u64{0, 4, 8, 20, 7, 11}) {
			if slot.used && slot.id == id {
				held[i] = true
			}
		}
	}

	testing.expect_value(t, held, [6]bool{false, true, false, true, true, false})
}
