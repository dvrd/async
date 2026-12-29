package async

import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import budget "budget"
import tls_api "tls"

CROWD_CLIENTS :: 8
CROWD_REQUESTS :: 31
CROWD_ALL :: -1

Crowd :: struct {
	r:               Runtime,
	credentials:     Pool_Credentials,
	run:             ^Pool_Server,
	clients:         []Pool_Client,
	records, blocks: Pool_Drain,
	buffers:         Pool_Drain,
	pools:           [3]^budget.Sharded_Pool,
	stores:          [1]^Certificate,
}

crowd_begin :: proc(t: ^testing.T, c: ^Crowd, clients, streams: int) -> bool {
	testing.set_fail_timeout(t, 120 * time.Second)
	if !pool_credentials_load(t, &c.credentials) {
		return false
	}
	assert(init(&c.r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	assert(start(&c.r) == nil)
	limits := H2_SERVER_DEFAULT_LIMITS
	limits.streams = streams
	c.run = new(Pool_Server)
	c.stores = {c.credentials.store}
	c.run.body = transmute([]u8)string("hello")
	c.run.config = {
		tls       = Accept_TLS_Config{certificates = c.stores[:]},
		protocols = {.HTTP1, .HTTP2},
		http2     = {limits = limits, idle_timeout = time.Hour},
	}
	if !pool_server_start(t, &c.r, c.run) {
		return false
	}
	c.pools = {&c.run.s._records.records, &c.run.s._blocks.blocks, &c.run.s._blocks.h2_buffers}
	c.records.pools, c.blocks.pools, c.buffers.pools = c.pools[:1], c.pools[1:2], c.pools[2:]
	c.clients = make([]Pool_Client, clients)
	for &client in c.clients {
		if !pool_h2_open(t, &client, c.run, &c.credentials.roots) {
			return false
		}
	}
	return true
}

crowd_end :: proc(t: ^testing.T, c: ^Crowd) {
	for drain in ([3]^Pool_Drain{&c.records, &c.blocks, &c.buffers}) {
		if len(drain.held[0]) > 0 do pool_drain_run(t, &c.r, drain, true)
		pool_drain_destroy(drain)
	}
	for &client in c.clients do pool_client_close(&client)
	delete(c.clients)
	pool_server_stop(t, &c.r, c.run)
	free(c.run)
	pool_credentials_destroy(t, &c.credentials)
}

crowd_leave :: proc(t: ^testing.T, c: ^Crowd, drain: ^Pool_Drain, count: int) {
	if count == CROWD_ALL do return
	assert(pool_drain_run(t, &c.r, drain, false))
	if count > 0 do assert(pool_drain_run(t, &c.r, drain, true, count))
}

crowd_burst :: proc(requests: int) -> [dynamic]u8 {
	burst: [dynamic]u8
	head := []u8{0x82, 0x87, 0x84, 0x41, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'}
	for i in 0 ..< requests {
		pool_h2_frame(&burst, 1, 5, u32(2 * i + 1), head)
	}
	return burst
}

Crowd_Gate :: struct {
	task:                Task,
	entered, open, left: sync.Sema,
}

crowd_gate_close :: proc(r: ^Runtime, gate: ^Crowd_Gate) {
	gate.task = {
		data    = gate,
		resume  = proc(data: rawptr) -> Resume_Result {
			gate := cast(^Crowd_Gate)data
			sync.post(&gate.entered)
			sync.wait(&gate.open)
			return .Done
		},
		on_done = proc(data: rawptr) { sync.post(&(cast(^Crowd_Gate)data).left) },
	}
	assert(spawn(r, &gate.task) == nil)
	sync.wait(&gate.entered)
}

crowd_gate_open :: proc(gate: ^Crowd_Gate) {
	sync.post(&gate.open)
	sync.wait(&gate.left)
}

crowd_settled :: proc(c: ^Pool_Client, requests: int) -> (answered, refused: int) {
	buffer: [16384]u8

	for {
		at := 0
		for len(c.text) - at >= 9 {
			length := int(c.text[at]) << 16 | int(c.text[at + 1]) << 8 | int(c.text[at + 2])
			if len(c.text) - at < 9 + length do break
			kind, flags := c.text[at + 3], c.text[at + 4]
			if kind <= 1 && flags & 1 != 0 do answered += 1
			if kind == 3 do refused += 1
			at += 9 + length
		}
		remove_range(&c.text, 0, at)
		if answered + refused >= requests do return
		n, error := tls_api.read(&c.conn, buffer[:])
		if error != nil || n <= 0 do return
		append(&c.text, ..buffer[:n])
	}
}

Crowd_Case :: struct {
	streams, units, blocks: int,
	answered:               int,
}

@(test)
server_a_crowd_over_http2_shares_the_records :: proc(t: ^testing.T) {
	server_crowd_case(t, {streams = 4, units = 2, blocks = CROWD_ALL, answered = 4})
}

@(test)
server_a_crowd_over_http2_shares_the_records_without_request_memory :: proc(t: ^testing.T) {
	server_crowd_case(t, {streams = 4, units = 2, blocks = 0, answered = 0})
}

@(test)
server_a_crowd_over_http2_waits_for_request_memory :: proc(t: ^testing.T) {
	server_crowd_case(t, {streams = 100, units = CROWD_ALL, blocks = 16, answered = CROWD_REQUESTS})
}

server_crowd_case :: proc(t: ^testing.T, crowd: Crowd_Case) {
	c: Crowd
	defer crowd_end(t, &c)
	if !crowd_begin(t, &c, CROWD_CLIENTS, crowd.streams) do return
	records := crowd.units * TLS_UNIT_RECORDS if crowd.units != CROWD_ALL else CROWD_ALL
	crowd_leave(t, &c, &c.records, records)
	crowd_leave(t, &c, &c.blocks, crowd.blocks)
	before := server_memory(&c.run.s).record_waits

	burst := crowd_burst(CROWD_REQUESTS)
	defer delete(burst)
	gate: Crowd_Gate
	crowd_gate_close(&c.r, &gate)
	for &client in c.clients {
		_, error := tls_api.write(&client.conn, burst[:])
		assert(error == nil)
	}
	opened := time.tick_now()
	crowd_gate_open(&gate)

	for &client, i in c.clients {
		answered, refused := crowd_settled(&client, CROWD_REQUESTS)
		took := time.tick_since(opened)
		testing.expectf(t, answered + refused == CROWD_REQUESTS, "client %d: %d answered, %d refused", i, answered, refused)
		testing.expectf(t, answered >= crowd.answered || took >= H2_REQUEST_WAIT, "client %d: %d answered in %v", i, answered, took)
	}
	after := server_memory(&c.run.s)
	testing.expectf(t, after.record_waits == before, "%d connections waited for records", after.record_waits - before)
	testing.expect_value(t, after.record_wait_sheds, 0)
}

Crowd_Visit :: struct {
	task:   Task,
	s:      ^Server,
	visit:  proc(s: ^Server, h: ^H2_Server) -> bool,
	answer: bool,
	done:   sync.Sema,
}

crowd_visit :: proc(c: ^Crowd, visit: proc(s: ^Server, h: ^H2_Server) -> bool) -> bool {
	v := new(Crowd_Visit)
	defer free(v)
	v.s, v.visit = &c.run.s, visit
	v.task = {
		data    = v,
		resume  = proc(data: rawptr) -> Resume_Result {
			v := cast(^Crowd_Visit)data
			v.answer = v.visit(v.s, v.s._connections[0].h2)
			return .Done
		},
		on_done = proc(data: rawptr) { sync.post(&(cast(^Crowd_Visit)data).done) },
	}
	assert(spawn(&c.r, &v.task) == nil)
	sync.wait(&v.done)
	return v.answer
}

@(test)
server_a_crowd_over_http2_waits_side_by_side :: proc(t: ^testing.T) {
	c: Crowd
	defer crowd_end(t, &c)
	if !crowd_begin(t, &c, CROWD_CLIENTS, 100) do return
	crowd_leave(t, &c, &c.records, TLS_UNIT_RECORDS)
	crowd_leave(t, &c, &c.blocks, 0)
	crowd_leave(t, &c, &c.buffers, 1)
	burst := crowd_burst(CROWD_REQUESTS)
	defer delete(burst)
	for &client in c.clients {
		_, error := tls_api.write(&client.conn, burst[:])
		assert(error == nil)
	}

	side_by_side := false
	for _ in 0 ..< 2000 {
		side_by_side = crowd_visit(&c, proc(s: ^Server, _: ^H2_Server) -> bool {
			waiting := 0
			for conn in s._connections {
				if conn == nil || conn.h2 == nil do continue
				d := &conn.h2._driver
				if !d.request_waits do continue
				d.wait_until = deadline_after(s._runtime, time.Hour)
				if d.buffer == nil && conn._records.unit_size == 0 do waiting += 1
			}
			return waiting == CROWD_CLIENTS
		})
		if side_by_side do break
		time.sleep(time.Millisecond)
	}
	testing.expect(t, side_by_side, "they do not all wait at the same time, without a record and a buffer")

	assert(pool_drain_run(t, &c.r, &c.blocks, true))
	for &client, i in c.clients {
		answered, refused := crowd_settled(&client, CROWD_REQUESTS)
		testing.expectf(t, answered == CROWD_REQUESTS, "client %d: %d answered, %d refused", i, answered, refused)
	}
}

@(test)
server_a_connection_refused_a_record_for_its_answer_ends_at_once :: proc(t: ^testing.T) {
	c: Crowd
	defer crowd_end(t, &c)
	if !crowd_begin(t, &c, 1, 4) do return
	client := &c.clients[0]
	burst := crowd_burst(1)
	defer delete(burst)
	crowd_leave(t, &c, &c.blocks, 0)
	_, error := tls_api.write(&client.conn, burst[:])
	assert(error == nil)
	waits := false
	for _ in 0 ..< 2000 {
		waits = crowd_visit(&c, proc(s: ^Server, h: ^H2_Server) -> bool { return h._driver.request_waits })
		if waits do break
		time.sleep(time.Millisecond)
	}
	testing.expect(t, waits, "the request does not wait for memory")

	crowd_leave(t, &c, &c.records, 0)
	_ = crowd_visit(&c, proc(s: ^Server, h: ^H2_Server) -> bool {
		s._config.record_wait_shed = 0
		h._driver.close_timeout = time.Minute
		return true
	})
	assert(pool_drain_run(t, &c.r, &c.blocks, true))
	buffer: [64]u8
	n, ended := tls_api.read(&client.conn, buffer[:])
	testing.expect_value(t, n, 0)
	testing.expectf(t, ended != net.TCP_Recv_Error.Timeout, "the client hears nothing")
	testing.expect_value(t, server_memory(&c.run.s).record_wait_sheds, 1)
}
