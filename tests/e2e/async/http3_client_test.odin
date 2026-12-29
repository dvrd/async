package async_e2e

import "base:intrinsics"
import "base:runtime"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"
import http "shared:async/http"
import http3 "shared:async/http/v3"

H3C_MIB :: 1 << 20

H3C_Job :: struct {
	path:      string,
	method:    http.Method,
	headers:   []http.Header,
	body:      []u8,
	kill:      bool,
	cancel_after: int,
	after_read, after_write: async.Error,
	status:    int,
	coding:    async.Coding,
	received:  [dynamic]u8,
	error:     async.Error,
	finished:  bool,
	trailers:  int,
	on_wire:   bool,
	failure:       async.Error,
	peer_code:     u64,
	not_processed: bool,
}

H3C_Client :: struct {
	r:        ^async.Runtime,
	task:     async.Task,
	pool:     ^async.H3_Pool,
	roots:    ^async.Cert_Pool,
	port:     int,
	jobs:     []H3C_Job,
	job:      int,
	x:        async.H3_Exchange,
	begun:    bool,
	sent:     int,
	have_head: bool,
	policy:   int,
	host:     string,
	refuse:   bool,
	offered:  [4]net.Endpoint,
	offers:   int,
	deadline: time.Duration,
	done:     sync.Sema,
}

h3c_policy :: proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool {
	c := cast(^H3C_Client)user
	intrinsics.atomic_add(&c.policy, 1)
	for address in addresses {
		if c.offers < len(c.offered) {
			c.offered[c.offers] = address
			c.offers += 1
		}
	}

	return !c.refuse
}

h3c_dial :: proc(c: ^H3C_Client) -> async.Dial_Config {
	deadline := c.deadline if c.deadline > 0 else 20 * time.Second

	return {
		host = c.host if c.host != "" else "127.0.0.1",
		port = c.port,
		deadline = async.deadline_after(c.r, deadline),
		address_policy = h3c_policy,
		address_policy_user = c,
		tls = async.Dial_TLS{server_name = "synthetic.invalid", root_cas = c.roots},
	}
}

h3c_url :: proc(path: string) -> string {
	return fmt.tprintf("https://synthetic.invalid%s", path)
}

h3c_end_job :: proc(c: ^H3C_Client, j: ^H3C_Job, error: async.Error) {
	j.error = error
	j.on_wire, _ = async.h3_exchange_sent(&c.x)
	j.failure = async.h3_exchange_failure(&c.x)
	j.peer_code = async.h3_exchange_peer_code(&c.x)
	j.not_processed = async.h3_exchange_not_processed(&c.x)
	j.trailers = len(async.h3_exchange_trailers(&c.x))
	async.h3_exchange_destroy(&c.x)
	c.begun = false
	c.job += 1
}

h3c_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^H3C_Client)data
	for {
		if c.job >= len(c.jobs) {
			return .Done
		}
		j := &c.jobs[c.job]
		if !c.begun {
			if j.kill {
				sync.lock(&c.pool._mutex)
				for &slot in c.pool._pool.slots {
					if slot.client != nil && !slot.client.dead {
						http3.client_close(slot.client)
					}
				}
				sync.unlock(&c.pool._mutex)
			}
			request := http.Request {
				method  = j.method,
				url     = h3c_url(j.path),
				headers = j.headers,
			}
			length := i64(len(j.body)) if j.method == .POST else -1
			if error := async.h3_exchange_begin(c.pool, &c.x, &c.task, &request, length, h3c_dial(c)); error != nil {
				j.error = error
				c.job += 1
				continue
			}
			c.begun = true
			c.sent = 0
			c.have_head = false
		}
		for c.sent < len(j.body) {
			n, error := async.h3_exchange_write(&c.x, j.body[c.sent:])
			if error == .Pending {
				break
			}
			if error != nil {
				h3c_end_job(c, j, error)
				break
			}
			c.sent += n
		}
		if !c.begun {
			continue
		}
		if c.sent == len(j.body) {
			_ = async.h3_exchange_finish(&c.x)
		}
		if !c.have_head {
			head, error := async.h3_exchange_head(&c.x)
			if error == nil {
				c.have_head = true
				j.status = int(head.status)
				j.coding = head.coding
			} else if error != .Pending {
				h3c_end_job(c, j, error)
				continue
			}
		}
		if c.have_head {
			buffer: [8192]u8
			ended := false
			for {
				n, error := async.h3_exchange_read(&c.x, buffer[:])
				if n > 0 {
					append(&j.received, ..buffer[:n])
					if j.cancel_after > 0 && len(j.received) >= j.cancel_after {
						async.h3_exchange_cancel(&c.x)
						_, read := async.h3_exchange_read(&c.x, buffer[:])
						_, write := async.h3_exchange_write(&c.x, buffer[:1])
						j.after_read, j.after_write = read, write
						h3c_end_job(c, j, read)
						ended = true
						break
					}
					continue
				}
				if error == .EOF {
					j.finished = true
					h3c_end_job(c, j, {})
					ended = true
				} else if error != .Pending && error != nil {
					h3c_end_job(c, j, error)
					ended = true
				}
				break
			}
			if ended {
				continue
			}
		}
		result := async.h3_exchange_resume(&c.x)
		if result != .Done {
			return result
		}
	}
}

h3c_done :: proc(data: rawptr) {
	c := cast(^H3C_Client)data
	sync.post(&c.done)
}

h3c_run :: proc(c: ^H3C_Client, app: ^H3E_App, pool: ^async.H3_Pool, roots: ^async.Cert_Pool, jobs: []H3C_Job) {
	c.r = app.r
	c.pool = pool
	c.roots = roots
	c.port = app.port
	c.jobs = jobs
	c.task = {
		data    = c,
		resume  = h3c_resume,
		on_done = h3c_done,
	}
	assert(async.register(app.r, &c.task) == nil)
	assert(async.wake(app.r, &c.task))
}

h3c_pattern :: proc(size: int) -> []u8 {
	body := make([]u8, size, runtime.heap_allocator())
	for &b, i in body {
		b = u8((i * 31 + i / 251) % 256)
	}

	return body
}

h3c_free_jobs :: proc(jobs: []H3C_Job) {
	for &j in jobs {
		delete(j.received)
	}
}

@(test)
h3_client_pushes_a_body_and_reuses_its_lane :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {max_request_body_bytes = 2 * H3C_MIB}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {max_lanes = 2, allocator = runtime.heap_allocator()}) == nil)
	upload := h3c_pattern(H3C_MIB)
	defer delete(upload, runtime.heap_allocator())

	jobs := []H3C_Job {
		{path = "/echo", method = .POST, body = upload},
		{path = "/hello", method = .GET},
		{path = "/hello", method = .GET},
		{path = "/hello", method = .GET, kill = true},
	}
	defer h3c_free_jobs(jobs)
	client := new(H3C_Client)
	defer free(client)
	client.deadline = 90 * time.Second
	h3c_run(client, &app, pool, &roots, jobs)
	finished := sync.sema_wait_with_timeout(&client.done, 150 * time.Second)
	testing.expect(t, finished, "the client finished")
	if finished {
		echo := &jobs[0]
		testing.expectf(t, echo.error == nil && echo.status == 200, "echo: %v %d", echo.error, echo.status)
		testing.expectf(t, len(echo.received) == H3C_MIB, "echoed %d bytes", len(echo.received))
		testing.expect(t, string(echo.received[:]) == string(upload), "the 1 MiB body came back unchanged")
		testing.expect(t, echo.on_wire, "the echo was on the wire")
		for j, i in jobs[1:] {
			testing.expectf(t, j.error == nil && j.status == 200 && string(j.received[:]) == "hello\n", "hello %d: %v %d %q", i, j.error, j.status, string(j.received[:]))
		}
		testing.expect_value(t, intrinsics.atomic_load(&client.policy), 4)
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
}

@(test)
h3_exchange_cancel_mid_response_keeps_the_lane :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {max_lanes = 1, allocator = runtime.heap_allocator()}) == nil)

	jobs := []H3C_Job {
		{path = "/stall", method = .GET, cancel_after = 1},
		{path = "/hello", method = .GET},
		{path = "/big", method = .GET},
	}
	defer h3c_free_jobs(jobs)
	client := new(H3C_Client)
	defer free(client)
	h3c_run(client, &app, pool, &roots, jobs)
	finished := sync.sema_wait_with_timeout(&client.done, 60 * time.Second)
	testing.expect(t, finished, "the client finished")
	if finished {
		cancelled := &jobs[0]
		testing.expectf(t, len(cancelled.received) >= 1, "body bytes before the cancel: %d", len(cancelled.received))
		testing.expect_value(t, cancelled.error, .Host_Cancelled)
		testing.expect_value(t, cancelled.after_read, .Host_Cancelled)
		testing.expect_value(t, cancelled.after_write, .Host_Cancelled)
		testing.expectf(t, cancelled.failure == .Host_Cancelled, "h3_exchange_failure(...): %v", cancelled.failure)
		testing.expect(t, cancelled.on_wire, "the cancelled request was on the wire")
		hello := &jobs[1]
		testing.expectf(t, hello.error == nil && hello.status == 200 && string(hello.received[:]) == "hello\n", "hello: %v %d %q", hello.error, hello.status, string(hello.received[:]))
		big := &jobs[2]
		testing.expectf(t, big.error == nil && big.status == 200 && len(big.received) == H3E_BIG, "big: %v %d %d bytes", big.error, big.status, len(big.received))
		testing.expect_value(t, intrinsics.atomic_load(&client.policy), 3)
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
	testing.expect_value(t, app.requests, 3)
	testing.expect_value(t, app.resets, 1)
}

h3c_second_user :: proc(
	t: ^testing.T,
	host: string,
	lane_offers: int,
	offered: net.Address,
) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {max_lanes = 2, allocator = runtime.heap_allocator()}) == nil)

	first_jobs := []H3C_Job{{path = "/hello", method = .GET}}
	defer h3c_free_jobs(first_jobs)
	first := new(H3C_Client)
	defer free(first)
	h3c_run(first, &app, pool, &roots, first_jobs)
	opened := sync.sema_wait_with_timeout(&first.done, 60 * time.Second)
	testing.expect(t, opened, "the first user finished")
	if opened {
		hello := &first_jobs[0]
		testing.expectf(t, hello.error == nil && hello.status == 200, "hello: %v %d", hello.error, hello.status)
	}

	second_jobs := []H3C_Job{{path = "/hello", method = .GET}}
	defer h3c_free_jobs(second_jobs)
	second := new(H3C_Client)
	defer free(second)
	second.host = host
	second.refuse = true
	if opened {
		h3c_run(second, &app, pool, &roots, second_jobs)
		refused := sync.sema_wait_with_timeout(&second.done, 60 * time.Second)
		testing.expect(t, refused, "the second user finished")
		if refused {
			j := &second_jobs[0]
			testing.expectf(t, j.error == .Policy_Refused, "the second user: %v %d", j.error, j.status)
			testing.expect(t, !j.on_wire, "the refused request was never on the wire")
			testing.expect_value(t, intrinsics.atomic_load(&second.policy), lane_offers + 1)
			testing.expect_value(t, second.offers, lane_offers + 1)
			for address in second.offered[:second.offers] {
				testing.expect_value(t, address, net.Endpoint{offered, app.port})
			}
		}
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
	testing.expect_value(t, app.requests, 1)
}

@(test)
h3_pool_asks_the_address_policy_before_it_reuses_a_lane :: proc(t: ^testing.T) {
	h3c_second_user(t, "127.0.0.1", 1, net.IP4_Loopback)
}

@(test)
h3_pool_lane_is_not_offered_to_another_dial_host :: proc(t: ^testing.T) {
	h3c_second_user(t, "127.0.0.2", 0, net.IP4_Address{127, 0, 0, 2})
}

@(test)
h3_exchange_peer_reset_is_peer_reset :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {max_lanes = 1, allocator = runtime.heap_allocator()}) == nil)

	jobs := []H3C_Job {
		{path = "/abort", method = .GET},
		{path = "/hello", method = .GET},
	}
	defer h3c_free_jobs(jobs)
	client := new(H3C_Client)
	defer free(client)
	h3c_run(client, &app, pool, &roots, jobs)
	finished := sync.sema_wait_with_timeout(&client.done, 60 * time.Second)
	testing.expect(t, finished, "the client finished")
	if finished {
		reset := &jobs[0]
		testing.expectf(t, reset.error == .Peer_Reset, "the exchange's Error: %v", reset.error)
		testing.expectf(t, reset.failure == .Peer_Reset, "h3_exchange_failure(...): %v", reset.failure)
		testing.expect_value(t, reset.peer_code, u64(http3.Error_Code.H3_Internal_Error))
		testing.expect(t, !reset.not_processed, "the server processed the request")
		testing.expect(t, !reset.finished, "the body did not end cleanly")
		hello := &jobs[1]
		testing.expectf(t, hello.error == nil && hello.status == 200 && string(hello.received[:]) == "hello\n", "hello: %v %d %q", hello.error, hello.status, string(hello.received[:]))
		testing.expect_value(t, hello.peer_code, u64(0))
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
}

@(test)
h3_client_two_tasks_share_a_pool :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {max_lanes = 2, allocator = runtime.heap_allocator()}) == nil)

	jobs: [2][4]H3C_Job
	clients: [2]^H3C_Client
	for i in 0 ..< 2 {
		for &j in jobs[i] {
			j = {path = "/big", method = .GET}
		}
		clients[i] = new(H3C_Client)
		h3c_run(clients[i], &app, pool, &roots, jobs[i][:])
	}
	for i in 0 ..< 2 {
		finished := sync.sema_wait_with_timeout(&clients[i].done, 60 * time.Second)
		testing.expectf(t, finished, "client %d finished", i)
		if !finished {
			continue
		}
		for &j, k in jobs[i] {
			same := j.error == nil && j.status == 200 && len(j.received) == H3E_BIG
			for c, n in j.received {
				if !same {
					break
				}
				same = c == h3e_byte(n)
			}
			testing.expectf(t, same, "client %d job %d: %v %d %d bytes", i, k, j.error, j.status, len(j.received))
		}
		h3c_free_jobs(jobs[i][:])
		free(clients[i])
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
}

@(test)
h3_pool_zero_config_bounds_the_response :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 7 * time.Minute)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {max_request_body_bytes = 10 * H3C_MIB, request_timeout = 6 * time.Minute}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {allocator = runtime.heap_allocator()}) == nil)
	upload := h3c_pattern(9 * H3C_MIB)
	defer delete(upload, runtime.heap_allocator())

	jobs := []H3C_Job{{path = "/echo", method = .POST, body = upload}}
	defer h3c_free_jobs(jobs)
	client := new(H3C_Client)
	defer free(client)
	client.deadline = 5 * time.Minute
	h3c_run(client, &app, pool, &roots, jobs)
	if testing.expect(t, sync.sema_wait_with_timeout(&client.done, 330 * time.Second), "the client finished") {
		j := &jobs[0]
		testing.expectf(t, j.error == .Capacity, "a 9 MiB response under a zero config: %v %d, %d bytes, %v", j.error, j.status, len(j.received), j.failure)
		testing.expect(t, len(j.received) <= async.HTTP_DEFAULT_MAX_BODY_SIZE, "no more than the default was read")
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
}

@(test)
h3_client_bounds_the_decoded_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {decode = {.Gzip}, max_decoded_bytes = 20, allocator = runtime.heap_allocator()}) == nil)

	jobs := []H3C_Job{{path = "/gzip", method = .GET}}
	defer h3c_free_jobs(jobs)
	client := new(H3C_Client)
	defer free(client)
	h3c_run(client, &app, pool, &roots, jobs)
	if testing.expect(t, sync.sema_wait_with_timeout(&client.done, 30 * time.Second), "the client finished") {
		j := &jobs[0]
		testing.expectf(t, j.error == .Capacity, "gzip past max_decoded_bytes: %v %d %v", j.error, j.status, j.failure)
		testing.expect_value(t, j.failure, async.Coding_Decode_Error.Decoded_Limit)
		testing.expect(t, len(j.received) <= 20, "no more than max_decoded_bytes was read")
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
}

@(test)
h3_client_decodes_gzip :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {decode = {.Gzip}, allocator = runtime.heap_allocator()}) == nil)

	jobs := []H3C_Job{{path = "/gzip", method = .GET}}
	defer h3c_free_jobs(jobs)
	client := new(H3C_Client)
	defer free(client)
	h3c_run(client, &app, pool, &roots, jobs)
	if testing.expect(t, sync.sema_wait_with_timeout(&client.done, 30 * time.Second), "the client finished") {
		j := &jobs[0]
		testing.expectf(t, j.error == nil && j.status == 200, "gzip: %v %d %v", j.error, j.status, j.failure)
		testing.expect_value(t, j.coding, async.Coding.Gzip)
		testing.expectf(t, string(j.received[:]) == H3E_GZIP_TEXT, "decoded %q", string(j.received[:]))
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
	testing.expect(t, app.offered, "the request offered gzip")
}

@(test)
h3_client_decodes_a_brotli_body_of_the_largest_window :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {decode = {.Brotli}, allocator = runtime.heap_allocator()}) == nil)

	jobs := []H3C_Job{{path = "/br-wide", method = .GET}}
	defer h3c_free_jobs(jobs)
	client := new(H3C_Client)
	defer free(client)
	h3c_run(client, &app, pool, &roots, jobs)
	if testing.expect(t, sync.sema_wait_with_timeout(&client.done, 30 * time.Second), "the client finished") {
		j := &jobs[0]
		testing.expectf(t, j.error == nil && j.status == 200, "br: %v %d %v", j.error, j.status, j.failure)
		testing.expect_value(t, j.coding, async.Coding.Brotli)
		testing.expect(t, string(j.received[:]) == WIDE_BROTLI_TEXT, "the body decodes to its text")
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
}

@(test)
h3_client_reads_an_empty_coded_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {decode = {.Gzip}, allocator = runtime.heap_allocator()}) == nil)

	jobs := []H3C_Job{{path = "/gzip-empty", method = .GET}}
	defer h3c_free_jobs(jobs)
	client := new(H3C_Client)
	defer free(client)
	h3c_run(client, &app, pool, &roots, jobs)
	if testing.expect(t, sync.sema_wait_with_timeout(&client.done, 30 * time.Second), "the client finished") {
		j := &jobs[0]
		testing.expectf(t, j.error == nil && j.status == 200, "empty gzip: %v %d %v", j.error, j.status, j.failure)
		testing.expect_value(t, j.coding, async.Coding.Gzip)
		testing.expect_value(t, len(j.received), 0)
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
}

@(test)
h3_client_range_offers_no_coding_and_206_passes_through :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {decode = {.Gzip}, allocator = runtime.heap_allocator()}) == nil)

	jobs := []H3C_Job{{path = "/gzip-partial", method = .GET, headers = {{"range", "bytes=0-44"}}}}
	defer h3c_free_jobs(jobs)
	client := new(H3C_Client)
	defer free(client)
	h3c_run(client, &app, pool, &roots, jobs)
	if testing.expect(t, sync.sema_wait_with_timeout(&client.done, 30 * time.Second), "the client finished") {
		j := &jobs[0]
		testing.expectf(t, j.error == nil && j.status == 206, "%v %d %v", j.error, j.status, j.failure)
		testing.expect_value(t, j.coding, async.Coding.Identity)
		testing.expectf(t, len(j.received) > 2 && j.received[0] == 0x1f && j.received[1] == 0x8b, "%d bytes as sent", len(j.received))
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
	testing.expect(t, !app.offered, "a Range request offers no gzip")
}

@(test)
h3_client_caller_accept_encoding_and_stacked_codings_pass_through :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {decode = {.Gzip}, allocator = runtime.heap_allocator()}) == nil)

	for round in 0 ..< 2 {
		jobs := []H3C_Job{{path = "/gzip", method = .GET, headers = {{"accept-encoding", "br"}}}}
		if round == 1 {
			jobs[0] = {path = "/gzip-two", method = .GET}
		}
		defer h3c_free_jobs(jobs)
		client := new(H3C_Client)
		defer free(client)
		h3c_run(client, &app, pool, &roots, jobs)
		if testing.expect(t, sync.sema_wait_with_timeout(&client.done, 30 * time.Second), "the client finished") {
			j := &jobs[0]
			testing.expectf(t, j.error == nil && j.status == 200, "%s: %v %d %v", j.path, j.error, j.status, j.failure)
			testing.expectf(t, j.coding == .Identity, "%s: coding %v", j.path, j.coding)
			testing.expectf(t, len(j.received) > 2 && j.received[0] == 0x1f && j.received[1] == 0x8b, "%s: %d bytes as sent", j.path, len(j.received))
		}
		if round == 0 {
			testing.expect(t, !app.offered, "the pool offered no gzip of its own")
		}
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
}

H3C_Head_Fail :: struct {
	r:       ^async.Runtime,
	task:    async.Task,
	pool:    ^async.H3_Pool,
	roots:   ^async.Cert_Pool,
	port:    int,
	x:       async.H3_Exchange,
	begun:   bool,
	begin:   async.Error,
	failed:  bool,
	result:  async.Resume_Result,
	held:    bool,
	failure: async.Error,
	done:    sync.Sema,
}

h3c_head_fail_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^H3C_Head_Fail)data
	if !c.begun {
		request := http.Request {
			method = .GET,
			url    = h3c_url("/gzip-stall"),
		}
		dial := async.Dial_Config {
			host     = "127.0.0.1",
			port     = c.port,
			deadline = async.deadline_after(c.r, 20 * time.Second),
			tls      = async.Dial_TLS{server_name = "synthetic.invalid", root_cas = c.roots},
		}
		c.begin = async.h3_exchange_begin(c.pool, &c.x, &c.task, &request, -1, dial)
		if c.begin != nil {
			return .Done
		}
		c.begun = true
		_ = async.h3_exchange_finish(&c.x)
	}
	result := async.h3_exchange_resume(&c.x)
	if failure := async.h3_exchange_failure(&c.x); failure != nil {
		c.failed = true
		c.result = result
		c.held = c.x._begun
		c.failure = failure
		async.h3_exchange_destroy(&c.x)
		return .Done
	}
	if result == .Done {
		async.h3_exchange_destroy(&c.x)
	}

	return result
}

@(test)
h3_exchange_failed_head_releases_the_lane :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {decode = {.Gzip}, allocator = runtime.heap_allocator()}) == nil)
	pool._config.max_decoded_bytes = -1

	c := new(H3C_Head_Fail)
	defer free(c)
	c.r, c.pool, c.roots, c.port = app.r, pool, &roots, app.port
	c.task = {
		data    = c,
		resume  = h3c_head_fail_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^H3C_Head_Fail)data).done)},
	}
	assert(async.register(app.r, &c.task) == nil)
	assert(async.wake(app.r, &c.task))
	if testing.expect(t, sync.sema_wait_with_timeout(&c.done, 30 * time.Second), "the client finished") {
		testing.expect_value(t, c.begin, nil)
		testing.expect(t, c.failed, "the exchange failed on its head")
		testing.expect_value(t, c.failure, async.General_Error.Invalid_Config)
		testing.expect_value(t, c.result, async.Resume_Result.Done)
		testing.expect(t, !c.held, "the failed exchange gave its lane back")
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
}

H3C_Tunnel :: struct {
	r:         ^async.Runtime,
	task:      async.Task,
	pool:      ^async.H3_Pool,
	roots:     ^async.Cert_Pool,
	port:      int,
	path:      string,
	tunnel:    async.H3_Client_Tunnel,
	opened:    bool,
	error:     async.Error,
	status:    async.HTTP_Status,
	header:    string,
	wrote:     bool,
	finished:  bool,
	received:  [64]u8,
	length:    int,
	end:       async.Error,
	failure:   async.Error,
	peer_code: u64,
	steps:     int,
	off_task:  int,
	bulk:      []u8,
	sent:      int,
	echo:      [dynamic]u8,
	done:      sync.Sema,
}

h3c_tunnel_step :: proc(tunnel: ^async.H3_Client_Tunnel, user: rawptr) -> async.Resume_Result {
	c := cast(^H3C_Tunnel)user
	c.steps += 1
	if !async.is_current_task(&c.task) {
		c.off_task += 1
	}
	if (c.path == "/step" || c.path == "/reset" || c.path == "/local") && !c.wrote && async.h3_tunnel_writable(tunnel) >= 5 {
		n, error := async.h3_tunnel_write(tunnel, transmute([]u8)string("hello"))
		c.wrote = error == nil && n == 5
	}
	for {
		n, error := async.h3_tunnel_read(tunnel, c.received[c.length:])
		c.length += n
		if n > 0 {
			continue
		}
		if error != .Pending && error != nil && c.end == nil {
			c.end = error
		}
		break
	}
	if !c.finished && c.path == "/local" && c.length >= len("echo:hello") {
		c.finished = true
		async.h3_client_tunnel_reset(tunnel, H3E_RESET_CODE)
		buffer: [16]u8
		_, c.end = async.h3_tunnel_read(tunnel, buffer[:])
	}
	if !c.finished && (c.path == "/timer" && c.end == .EOF || c.length >= len("echo:hello")) {
		c.finished = async.h3_tunnel_finish(tunnel) == nil
	}

	return .Waiting
}

h3c_bulk_step :: proc(tunnel: ^async.H3_Client_Tunnel, user: rawptr) -> async.Resume_Result {
	c := cast(^H3C_Tunnel)user
	c.steps += 1
	for c.sent < len(c.bulk) {
		n, error := async.h3_tunnel_write(tunnel, c.bulk[c.sent:])
		if error != nil {
			break
		}
		c.sent += n
	}
	buffer: [4096]u8
	for {
		n, error := async.h3_tunnel_read(tunnel, buffer[:])
		if n > 0 {
			append(&c.echo, ..buffer[:n])
			continue
		}
		if error != .Pending && error != nil && c.end == nil {
			c.end = error
		}
		break
	}
	if !c.finished && c.sent == len(c.bulk) {
		c.finished = async.h3_tunnel_finish(tunnel) == nil
	}

	return .Waiting
}

H3C_TUNNEL_OPEN :: 60 * time.Second

h3c_tunnel_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^H3C_Tunnel)data
	if !c.opened {
		c.opened = true
		dial := async.Dial_Config {
			host = "127.0.0.1",
			port = c.port,
			deadline = async.deadline_after(c.r, H3C_TUNNEL_OPEN),
			tls = async.Dial_TLS{server_name = "synthetic.invalid", root_cas = c.roots},
		}
		headers := []http.Header{{"Sec-WebSocket-Version", "13"}}
		if error := async.h3_tunnel_open(c.pool, &c.tunnel, &c.task, "synthetic.invalid", c.path, "websocket", headers, dial); error != nil {
			c.error = error
			return .Done
		}
		async.h3_tunnel_attach(&c.tunnel, h3c_bulk_step if c.path == "/bulk" else h3c_tunnel_step, c)
	}
	if c.status == .None {
		c.status, _ = async.h3_tunnel_response(&c.tunnel)
	}
	result := async.h3_tunnel_resume(&c.tunnel)
	if result == .Done {
		c.failure = async.h3_tunnel_failure(&c.tunnel)
		c.peer_code = async.h3_tunnel_peer_code(&c.tunnel)
		if c.tunnel._error != .Handle_Closed {
			c.error = c.tunnel._error
		}
		if c.status == .None {
			c.status, _ = async.h3_tunnel_response(&c.tunnel)
		}
	}

	return result
}

h3c_tunnel_done :: proc(data: rawptr) {
	c := cast(^H3C_Tunnel)data
	sync.post(&c.done)
}

h3c_tunnel_run :: proc(c: ^H3C_Tunnel, app: ^H3E_App, pool: ^async.H3_Pool, roots: ^async.Cert_Pool, path: string, bulk: []u8 = nil) {
	c^ = {
		r     = app.r,
		pool  = pool,
		roots = roots,
		port  = app.port,
		path  = path,
		bulk  = bulk,
		echo  = make([dynamic]u8, 0, len(bulk), runtime.heap_allocator()),
	}
	c.task = {
		data    = c,
		resume  = h3c_tunnel_resume,
		on_done = h3c_tunnel_done,
	}
	assert(async.register(app.r, &c.task) == nil)
	assert(async.wake(app.r, &c.task))
}

@(test)
h3_client_tunnel_both_ways :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 150 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {enable_connect_protocol = true}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {allocator = runtime.heap_allocator()}) == nil)

	c := new(H3C_Tunnel)
	defer free(c)
	h3c_tunnel_run(c, &app, pool, &roots, "/step")
	if testing.expect(t, sync.sema_wait_with_timeout(&c.done, 90 * time.Second), "the tunnel task finished") {
		testing.expectf(t, c.error == nil, "tunnel: %v", c.error)
		testing.expect_value(t, c.status, .OK)
		testing.expect(t, c.wrote, "the client wrote hello")
		testing.expectf(t, string(c.received[:c.length]) == "echo:hello", "received %q", string(c.received[:c.length]))
		testing.expectf(t, c.end == .EOF, "the server finished: %v", c.end)
		testing.expect(t, c.finished, "the client finished")
		testing.expect_value(t, c.off_task, 0)
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
	testing.expect_value(t, app.step.echoed, 10)
	testing.expect(t, app.step.finished, "the server's step finished")
	testing.expect_value(t, app.resets, 0)
}

@(test)
h3_tunnel_peer_reset_is_peer_reset :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 150 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {enable_connect_protocol = true}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {allocator = runtime.heap_allocator()}) == nil)

	c := new(H3C_Tunnel)
	defer free(c)
	h3c_tunnel_run(c, &app, pool, &roots, "/reset")
	if testing.expect(t, sync.sema_wait_with_timeout(&c.done, 90 * time.Second), "the tunnel task finished") {
		testing.expect_value(t, c.status, .OK)
		testing.expect(t, c.wrote, "the client wrote hello")
		testing.expectf(t, c.end == .Peer_Reset, "the first end the client read: %v", c.end)
		testing.expectf(t, c.failure == .Peer_Reset, "h3_tunnel_failure(...): %v", c.failure)
		testing.expect_value(t, c.peer_code, u64(H3E_RESET_CODE))
		testing.expectf(t, c.error == .Peer_Reset, "the tunnel's Error: %v", c.error)
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
}

@(test)
h3_tunnel_local_reset_is_not_a_peer_reset :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 150 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {enable_connect_protocol = true}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {allocator = runtime.heap_allocator()}) == nil)

	c := new(H3C_Tunnel)
	defer free(c)
	h3c_tunnel_run(c, &app, pool, &roots, "/local")
	if testing.expect(t, sync.sema_wait_with_timeout(&c.done, 90 * time.Second), "the tunnel task finished") {
		testing.expectf(t, string(c.received[:c.length]) == "echo:hello", "received %q", string(c.received[:c.length]))
		testing.expectf(t, c.end == .Handle_Closed, "the read after the local reset: %v", c.end)
		testing.expectf(t, c.failure == .Handle_Closed, "h3_tunnel_failure(...): %v", c.failure)
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
	testing.expect_value(t, app.resets, 1)
}

H3C_BULK :: 256 * 1024

@(test)
h3_tunnel_echoes_256_kib_without_polling :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 240 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {enable_connect_protocol = true}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {allocator = runtime.heap_allocator()}) == nil)
	bulk := h3c_pattern(H3C_BULK)
	defer delete(bulk, runtime.heap_allocator())

	c := new(H3C_Tunnel)
	defer free(c)
	start := time.tick_now()
	h3c_tunnel_run(c, &app, pool, &roots, "/bulk", bulk)
	finished := sync.sema_wait_with_timeout(&c.done, 180 * time.Second)
	took := time.tick_since(start)
	log.infof("256 KiB each way through an HTTP/3 tunnel: finished %v in %v, %d sent, %d echoed back, %d client steps", finished, took, c.sent, len(c.echo), c.steps)
	if testing.expectf(t, finished, "the tunnel task finished (%d of %d sent, %d echoed)", c.sent, H3C_BULK, len(c.echo)) {
		testing.expectf(t, c.error == nil, "tunnel: %v", c.error)
		testing.expect_value(t, c.status, .OK)
		testing.expect_value(t, c.sent, H3C_BULK)
		testing.expect(t, len(c.echo) == H3C_BULK && string(c.echo[:]) == string(bulk), "the echo is the bulk, whole")
		testing.expectf(t, c.end == .EOF, "the server finished: %v", c.end)
		testing.expect(t, c.finished, "the client finished")
	}

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
	delete(c.echo)
	if finished {
		testing.expect_value(t, app.bulk_echoed, H3C_BULK)
		testing.expect(t, app.bulk_finished, "the server's step finished")
	}
}

@(test)
h3_server_tunnel_wakes_at_its_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 150 * time.Second)
	r: async.Runtime
	app: H3E_App
	if !h3e_start(t, &app, &r, {enable_connect_protocol = true}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool)
	assert(async.h3_pool_init(pool, {allocator = runtime.heap_allocator()}) == nil)

	c := new(H3C_Tunnel)
	defer free(c)
	h3c_tunnel_run(c, &app, pool, &roots, "/timer")
	finished := sync.sema_wait_with_timeout(&c.done, 90 * time.Second)
	testing.expect(t, finished, "the tunnel task finished")

	h3e_pool_destroy(t, pool)
	free(pool)
	async.cert_pool_destroy(&roots)
	h3e_stop(t, &app)
	if finished {
		testing.expect(t, app.timer_fired != {}, "the 200 ms wake-up stepped the tunnel")
		waited := time.tick_diff(app.timer_set, app.timer_fired)
		log.infof("a 200 ms wake-up stepped the tunnel after %v", waited)
		testing.expectf(t, waited >= 200 * time.Millisecond && waited < 2 * time.Second, "stepped %v after the wake-up was set", waited)
		testing.expect(t, app.past_fired != {}, "a past deadline stepped the tunnel")
		late := time.tick_diff(app.past_set, app.past_fired)
		log.infof("a past deadline stepped the tunnel after %v", late)
		testing.expectf(t, late < 2 * time.Second, "a past deadline stepped it after %v", late)
		testing.expect_value(t, c.status, .OK)
	}
}

H3C_SHUTDOWN_GUARD :: 120 * time.Second

@(test)
h3_server_shutdown_finishes_open_requests :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	r: async.Runtime
	app: H3E_App
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	if !h3e_start(t, &app, &r, {allocator = mem.tracking_allocator(&track)}) {
		return
	}
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_parse(&roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	first_pool := new(async.H3_Pool)
	second_pool := new(async.H3_Pool)
	assert(async.h3_pool_init(first_pool, {allocator = runtime.heap_allocator()}) == nil)
	assert(async.h3_pool_init(second_pool, {allocator = runtime.heap_allocator()}) == nil)

	open := []H3C_Job{{path = "/slow", method = .GET}}
	defer h3c_free_jobs(open)
	first := new(H3C_Client)
	defer free(first)
	h3c_run(first, &app, first_pool, &roots, open)

	for i := 0; i < 500 && intrinsics.atomic_load(&app.requests) == 0; i += 1 {
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, intrinsics.atomic_load(&app.requests) == 1, "the slow request arrived")
	async.h3_server_shutdown(&app.listener, async.deadline_after(app.r, H3C_SHUTDOWN_GUARD))
	for i := 0; i < 500 && !intrinsics.atomic_load(&app.listener._draining); i += 1 {
		time.sleep(2 * time.Millisecond)
	}

	late := []H3C_Job{{path = "/hello", method = .GET}}
	defer h3c_free_jobs(late)
	second := new(H3C_Client)
	defer free(second)
	h3c_run(second, &app, second_pool, &roots, late)

	if testing.expect(t, sync.sema_wait_with_timeout(&first.done, 20 * time.Second), "the open request ended") {
		j := &open[0]
		testing.expectf(t, j.error == nil && j.status == 200 && string(j.received[:]) == "slow\n", "open request: %v %d %q", j.error, j.status, string(j.received[:]))
	}
	if testing.expect(t, sync.sema_wait_with_timeout(&second.done, 20 * time.Second), "the new request ended") {
		j := &late[0]
		testing.expectf(t, j.error != nil && j.status == 0, "a new connection is refused: %v %d", j.error, j.status)
	}
	ended := sync.sema_wait_with_timeout(&app.done, H3C_SHUTDOWN_GUARD / 2)
	testing.expect(t, ended, "the listener ended on its own, well before its deadline")
	testing.expect_value(t, app.closed, app.requests)
	testing.expect_value(t, app.open_seen, 1)
	testing.expect(t, app.allocator, "the request carries the listener's allocator")
	if ended {
		testing.expectf(t, len(track.allocation_map) == 0, "the listener left %d allocations", len(track.allocation_map))
		for _, entry in track.allocation_map {
			log.errorf("%d bytes allocated at %v outlived the listener", entry.size, entry.location)
		}
	}

	h3e_pool_destroy(t, first_pool)
	h3e_pool_destroy(t, second_pool)
	free(first_pool)
	free(second_pool)
	async.cert_pool_destroy(&roots)
	if ended {
		end_runtime(t, app.r)
		testing.expect(t, async.certificate_destroy(app.store) == nil, "store destroyed")
	} else {
		h3e_stop(t, &app)
	}
}
