package http3

import "core:fmt"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

// A UDP relay between the pool and the listener that drops, duplicates and
// delays (and so reorders) a seeded fraction of the datagrams in each
// direction. It serves one client socket at a time: the latest to send.
E2E_Relay_Held :: struct {
	used:    bool,
	release: time.Tick,
	to:      net.Endpoint,
	n:       int,
	data:    [1500]u8,
}
E2E_Relay :: struct {
	socket:                                net.UDP_Socket,
	port:                                  int,
	server, client:                        net.Endpoint,
	have_client:                           bool,
	stop:                                  bool,
	worker:                                ^thread.Thread,
	state:                                 u64,
	// Per mille of datagrams.
	drop, duplicate, delay:                int,
	delay_min, delay_max:                  time.Duration,
	held:                                  [64]E2E_Relay_Held,
	forwarded, dropped, duplicated, delayed: int,
	// Prints what happens to the first datagrams.
	trace:                                 int,
	started:                               time.Tick,
}
e2e_relay_random :: proc(r: ^E2E_Relay) -> u64 {
	r.state ~= r.state << 13
	r.state ~= r.state >> 7
	r.state ~= r.state << 17

	return r.state
}
e2e_relay_send :: proc(r: ^E2E_Relay, packet: []u8, to: net.Endpoint) {
	if e2e_relay_random(r) % 1000 < u64(r.delay) {
		for &held in r.held {
			if held.used {
				continue
			}

			span := u64(r.delay_max - r.delay_min)
			wait := r.delay_min

			if span > 0 {
				wait += time.Duration(e2e_relay_random(r) % span)
			}

			held.used = true
			held.release = time.tick_add(time.tick_now(), wait)
			held.to = to
			held.n = copy(held.data[:], packet)
			r.delayed += 1

			if r.trace > 0 {
				fmt.eprintfln("relay          held %v", wait)
			}

			return
		}
	}

	_, _ = net.send_udp(r.socket, packet, to)
	r.forwarded += 1
}
e2e_relay_worker :: proc(r: ^E2E_Relay) {
	buf: [4096]u8

	for !sync.atomic_load(&r.stop) {
		n, from, e := net.recv_udp(r.socket, buf[:])

		if e == nil && n > 0 && n <= 1500 {
			to := r.server

			if from == r.server {
				to = r.client
			} else {
				r.client = from
				r.have_client = true
			}

			if from != r.server || r.have_client {
				roll := e2e_relay_random(r) % 1000

				if r.trace > 0 {
					r.trace -= 1
					action := "forward"

					if roll < u64(r.drop) {
						action = "DROP"
					} else if roll < u64(r.drop + r.duplicate) {
						action = "duplicate"
					}

					fmt.eprintfln("relay %6.1fms %s %4d bytes first %02x: %s", time.duration_milliseconds(time.tick_since(r.started)), "S->C" if from == r.server else "C->S", n, buf[0], action)
				}

				if roll < u64(r.drop) {
					r.dropped += 1
				} else {
					e2e_relay_send(r, buf[:n], to)

					if roll < u64(r.drop + r.duplicate) {
						r.duplicated += 1
						e2e_relay_send(r, buf[:n], to)
					}
				}
			}
		}

		now := time.tick_now()

		for &held in r.held {
			if held.used && time.tick_diff(held.release, now) >= 0 {
				_, _ = net.send_udp(r.socket, held.data[:held.n], held.to)
				held.used = false
				r.forwarded += 1
			}
		}
	}
}
e2e_relay_start :: proc(r: ^E2E_Relay, f: ^E2E, seed: u64, drop, duplicate, delay: int) {
	socket, se := net.make_unbound_udp_socket(.IP4)
	assert(se == nil)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(socket, .Receive_Timeout, time.Millisecond) == nil)
	bound, _ := net.bound_endpoint(socket)
	r.socket = socket
	r.port = bound.port
	r.server = {net.IP4_Loopback, f.port}
	r.state = seed * 0x9e3779b97f4a7c15 + 1
	r.started = time.tick_now()
	r.drop, r.duplicate, r.delay = drop, duplicate, delay
	r.delay_min, r.delay_max = 2 * time.Millisecond, 40 * time.Millisecond
	f.via = r.port
	r.worker = thread.create_and_start_with_poly_data(r, e2e_relay_worker)
}
e2e_relay_stop :: proc(r: ^E2E_Relay) {
	sync.atomic_store(&r.stop, true)
	thread.join(r.worker)
	thread.destroy(r.worker)
	net.close(r.socket)
}

E2E_Tally :: struct {
	ok, deadline, other: int,
	first_other:         string,
	slowest:             time.Duration,
}
// An impaired exchange may complete or run out of time. Anything else, and
// any wrong octet, is a defect.
e2e_tally :: proc(t: ^testing.T, tally: ^E2E_Tally, what: string, error: Client_Error, reason: string, took, budget: time.Duration) -> bool {
	tally.slowest = max(tally.slowest, took)
	testing.expectf(t, took < budget + 500 * time.Millisecond, "%s: returned after %v with a budget of %v", what, took, budget)

	#partial switch error {
	case .None:
		tally.ok += 1
		return true
	case .Deadline:
		tally.deadline += 1
		fmt.eprintfln("DEADLINE %s after %v", what, took)
	case:
		tally.other += 1

		if tally.first_other == "" {
			tally.first_other = fmt.aprintf("%s: %v %q", what, error, reason)
		}

		testing.expectf(t, false, "%s: %v %q after %v", what, error, reason, took)
	}

	return false
}

e2e_relay_case :: proc(t: ^testing.T, seed: u64, drop, duplicate, delay: int) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {enable_connect_protocol = true, max_request_body = 1 << 20}) {
		return
	}

	defer e2e_stop(f)
	relay := new(E2E_Relay)
	defer free(relay)
	e2e_relay_start(relay, f, seed, drop, duplicate, delay)
	defer e2e_relay_stop(relay)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	assert(pool_init(pool, {max_lanes = 1}, context.allocator) == .None)
	result := new(Client_Result)
	defer free(result)
	data := make([]u8, 70000)
	defer delete(data)
	e2e_fill(data, 0, 9)
	profile := fmt.tprintf("seed %d drop %d dup %d delay %d", seed, drop, duplicate, delay)
	tally: E2E_Tally
	defer delete(tally.first_other)
	BUDGET :: 10 * time.Second

	// Scenario 1: sequential mixed requests and sized responses.
	methods := [?]string{"GET", "POST", "PUT", "HEAD"}
	sizes := [?]int{0, 1, 255, 256, 257, 1024, 1025, 8191, 8192, 8193, 20000, 65536}

	for index in 0 ..< 48 {
		method := methods[index % len(methods)]
		size := sizes[index % len(sizes)]
		upload := size if method == "POST" || method == "PUT" else 0
		sink_state := e2e_sink()
		sink := Body_Sink {
			data  = &sink_state,
			write = e2e_sink_write,
		}
		op := "fix" if index % 3 != 0 else "str"
		flags := "t" if index % 5 == 0 else "-"
		target := fmt.tprintf("/%s/%d/200/%s", op, sizes[(index * 7) % len(sizes)], flags)
		want := sizes[(index * 7) % len(sizes)] if method != "HEAD" else 0
		started := time.now()
		e2e_exchange(f, pool, {method = method, target = target, body = data[:upload], body_sink = &sink, max_response_bytes = 1 << 20}, budget = BUDGET, result = result)
		what := fmt.tprintf("%s: request %d %s %s with %d", profile, index, method, target, upload)

		if e2e_tally(t, &tally, what, result.error, e2e_reason(result), time.since(started), BUDGET) {
			testing.expectf(t, result.status == 200 && sink_state.bytes == want && sink_state.bad_at < 0 && sink_state.finals == 1, "%s: status %d body %d (want %d) bad at %d finals %d", what, result.status, sink_state.bytes, want, sink_state.bad_at, sink_state.finals)
			length, _ := e2e_header(result, "x-len")
			sum, _ := e2e_header(result, "x-sum")
			testing.expectf(t, length == fmt.tprintf("%d", upload) && sum == fmt.tprintf("%x", e2e_sum(data[:upload])), "%s: the server saw x-len %q x-sum %q", what, length, sum)
			testing.expectf(t, result.trailer_count == (2 if flags == "t" else 0), "%s: %d trailers", what, result.trailer_count)
		} else {
			testing.expectf(t, sink_state.bad_at < 0 && sink_state.bytes <= want, "%s: a failed exchange delivered %d bytes, bad at %d", what, sink_state.bytes, sink_state.bad_at)
		}
	}

	// Scenario 2: uploads through a source, and a source that fails.
	for size, index in ([?]int{1, 1024, 1025, 8193, 65537, 70000, 3000, 20000}) {
		source := E2E_Upload {
			total    = size,
			fail_at  = -1,
			short_at = -1,
		}

		if index >= 6 {
			source.fail_at = size / 2
		}

		upload := Upload_Source {
			data           = &source,
			read           = e2e_upload_read,
			content_length = i64(size),
		}
		started := time.now()
		e2e_exchange(f, pool, {method = "PUT", target = "/sum", upload = &upload}, budget = BUDGET, result = result)
		what := fmt.tprintf("%s: upload of %d (failing %v)", profile, size, index >= 6)

		if index >= 6 {
			testing.expectf(t, result.error == .Source || result.error == .Deadline, "%s: %v %q", what, result.error, e2e_reason(result))
			continue
		}

		if e2e_tally(t, &tally, what, result.error, e2e_reason(result), time.since(started), BUDGET) {
			e2e_upload_check(t, result, what, size, e2e_sum(data[:size]))
		}
	}

	// Scenario 8: tunnel echo, half-close, with requests between.
	tunnel := new(Client_Connect)
	defer free(tunnel)
	defer client_connect_abort(tunnel)

	for round in 0 ..< 3 {
		started := time.now()
		opened := e2e_tunnel_open(f, pool, "/tunnel/echo", tunnel, BUDGET)

		if !e2e_tally(t, &tally, fmt.tprintf("%s: tunnel open %d", profile, round), opened, "", time.since(started), BUDGET) {
			continue
		}

		position := 0
		alive := true

		for size in ([?]int{1, 1024, 8191, 8193, 20000}) {
			started = time.now()
			r := e2e_tunnel_run(tunnel, size, size, false, false, BUDGET, position, position)
			what := fmt.tprintf("%s: tunnel %d echo of %d", profile, round, size)
			testing.expectf(t, r.bad_at < 0, "%s: corrupt at %d", what, r.bad_at)

			if !e2e_tally(t, &tally, what, r.error, "", time.since(started), BUDGET) {
				alive = false
				break
			}

			testing.expectf(t, r.received == size, "%s: received %d", what, r.received)
			position += size
			started = time.now()
			e2e_exchange(f, pool, {method = "GET", target = "/fix/3000"}, budget = BUDGET, result = result)
			what = fmt.tprintf("%s: request beside tunnel %d", profile, round)

			if e2e_tally(t, &tally, what, result.error, e2e_reason(result), time.since(started), BUDGET) {
				testing.expectf(t, result.body_len == 3000, "%s: body %d", what, result.body_len)
			}

			if tunnel.owner == nil {
				alive = false
				break
			}
		}

		if alive {
			started = time.now()
			r := e2e_tunnel_run(tunnel, 500, 0, true, true, BUDGET, position, position)
			what := fmt.tprintf("%s: tunnel %d half-close", profile, round)

			if e2e_tally(t, &tally, what, r.error, "", time.since(started), BUDGET) {
				testing.expectf(t, r.ended && r.received == 500 && r.bad_at < 0, "%s: ended %v received %d bad at %d", what, r.ended, r.received, r.bad_at)
			}
		}

		client_connect_abort(tunnel)
	}

	fmt.eprintfln("%s: ok %d deadline %d other %d, slowest %v; relay forwarded %d dropped %d duplicated %d delayed %d; server connections %d", profile, tally.ok, tally.deadline, tally.other, tally.slowest, relay.forwarded, relay.dropped, relay.duplicated, relay.delayed, f.listener.admitted)
	testing.expectf(t, tally.other == 0, "%s: %d exchanges failed with something other than a deadline, first: %s", profile, tally.other, tally.first_other)
	testing.expectf(t, tally.ok > 0, "%s: nothing completed", profile)
}

@(test)
e2e_relay_duplicates_only :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 280 * time.Second)
	e2e_relay_case(t, 1, 0, 100, 0)
}
@(test)
e2e_relay_reordering_only :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 280 * time.Second)
	e2e_relay_case(t, 2, 0, 0, 100)
}
@(test)
e2e_relay_loss_only :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 280 * time.Second)
	e2e_relay_case(t, 3, 30, 0, 0)
}
@(test)
e2e_relay_loss_duplication_and_reordering :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 280 * time.Second)
	e2e_relay_case(t, 4, 30, 30, 50)
}
@(test)
e2e_relay_clean :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 280 * time.Second)
	e2e_relay_case(t, 5, 0, 0, 0)
}

@(test)
e2e_relay_seeds_a :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 290 * time.Second)

	for seed in 10 ..< 13 {
		e2e_relay_case(t, u64(seed), 30, 30, 50)
	}
}
@(test)
e2e_relay_seeds_b :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 290 * time.Second)

	for seed in 13 ..< 16 {
		e2e_relay_case(t, u64(seed), 30, 30, 50)
	}
}
@(test)
e2e_relay_heavy :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 290 * time.Second)
	e2e_relay_case(t, 20, 100, 50, 100)
}
