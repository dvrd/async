package async

import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:sync"
@(require) import "core:sys/linux"
@(require) import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import raw "../tests/support/quic_raw"

server_send_buffer_of :: proc(socket: net.TCP_Socket) -> (int, bool) {
	value: i32
	when ODIN_OS == .Linux {
		length := u32(size_of(value))
		SOL_SOCKET :: 1
		SO_SNDBUF :: 7
		if linux.syscall(linux.SYS_getsockopt, linux.Fd(socket), SOL_SOCKET, SO_SNDBUF, &value, &length) < 0 {
			return 0, false
		}
	} else {
		length := posix.socklen_t(size_of(value))
		if posix.getsockopt(posix.FD(socket), posix.SOL_SOCKET, .SNDBUF, &value, &length) != .OK {
			return 0, false
		}
	}

	return int(value), true
}

server_accepted :: proc(t: ^testing.T) -> (accepted, client: net.TCP_Socket, ok: bool) {
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	if !testing.expectf(t, listen_error == nil, "listen: %v", listen_error) {
		return
	}
	defer net.close(listener)
	endpoint, bound_error := net.bound_endpoint(listener)
	if !testing.expect_value(t, bound_error, net.Socket_Info_Error.None) {
		return
	}
	dial_error: net.Network_Error
	client, dial_error = net.dial_tcp({net.IP4_Loopback, endpoint.port})
	if !testing.expectf(t, dial_error == nil, "dial: %v", dial_error) {
		return
	}
	accept_error: net.Accept_Error
	accepted, _, accept_error = net.accept_tcp(listener)
	if !testing.expect_value(t, accept_error, net.Accept_Error.None) {
		net.close(client)
		return
	}

	return accepted, client, true
}

server_admit_closed :: proc(s: ^Server, accepted, client: net.TCP_Socket) -> bool {
	defer net.close(client)
	server_admit(s, accepted)
	_ = net.set_option(client, .Receive_Timeout, 2 * time.Second)
	buffer: [1]u8
	for {
		read, error := net.recv_tcp(client, buffer[:])
		if error == .Interrupted {
			continue
		}
		if (error == nil && read == 0) || error == .Connection_Closed {
			return true
		}
		break
	}
	net.close(accepted)
	return false
}

Server_Admit_Probe :: struct {
	allocs: int,
}

server_admit_probe :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	_ = size
	_ = alignment
	_ = old_memory
	_ = old_size
	_ = loc
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		probe := cast(^Server_Admit_Probe)data
		probe.allocs += 1
		return nil, .Out_Of_Memory
	}
	return nil, .Mode_Not_Implemented
}

@(test)
server_caps_an_accepted_sockets_send_buffer :: proc(t: ^testing.T) {
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	if !testing.expectf(t, listen_error == nil, "listen: %v", listen_error) {
		return
	}
	defer net.close(listener)
	endpoint, bound_error := net.bound_endpoint(listener)
	if !testing.expect_value(t, bound_error, net.Socket_Info_Error.None) {
		return
	}
	client, dial_error := net.dial_tcp({net.IP4_Loopback, endpoint.port})
	if !testing.expectf(t, dial_error == nil, "dial: %v", dial_error) {
		return
	}
	defer net.close(client)
	accepted, _, accept_error := net.accept_tcp(listener)
	if !testing.expect_value(t, accept_error, net.Accept_Error.None) {
		return
	}
	defer net.close(accepted)

	system, system_ok := server_send_buffer_of(accepted)
	testing.expect(t, system_ok, "getsockopt SO_SNDBUF before the cap")
	server_limit_send_buffer(accepted)
	capped, capped_ok := server_send_buffer_of(accepted)
	testing.expect(t, capped_ok, "getsockopt SO_SNDBUF after the cap")
	option_error := net.set_option(client, .Send_Buffer_Size, SERVER_SEND_BUFFER)
	testing.expect_value(t, option_error, net.Socket_Option_Error.None)
	asked, asked_ok := server_send_buffer_of(client)
	testing.expect(t, asked_ok, "getsockopt SO_SNDBUF on a socket that asked for the cap")
	log.infof("send buffers: the system's %d, the accepted socket %d, a socket that asks for %d gets %d", system, capped, SERVER_SEND_BUFFER, asked)
	testing.expectf(t, capped == asked, "the accepted socket has %d bytes; a socket that asks for %d gets %d (the system's was %d)", capped, SERVER_SEND_BUFFER, asked, system)
	if asked != system {
		testing.expectf(t, capped != system, "the cap left the system's %d bytes", system)
	}
}

@(test)
server_holds_a_handshake_past_the_cap :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	s._allocator = context.allocator
	s._max = 1
	s._config.max_handshakes = 1
	s._config.tls = Accept_TLS_Config{}
	s._handshakes = 1
	past, past_client, ok := server_accepted(t)
	if !ok {
		return
	}
	testing.expect(t, server_admit(s, past), "a handshake past the cap is held")
	testing.expect(t, s._held, "the accept task is held")
	testing.expect_value(t, s._handshakes, 1)
	_ = net.set_option(past_client, .Receive_Timeout, 100 * time.Millisecond)
	buffer: [1]u8
	read, read_error := net.recv_tcp(past_client, buffer[:])
	testing.expectf(t, read_error != nil && read_error != .Connection_Closed, "the held socket was closed (%d, %v)", read, read_error)
	net.close(past)
	net.close(past_client)
	s._held = false

	s._handshakes = 0
	taken, taken_client: net.TCP_Socket
	taken, taken_client, ok = server_accepted(t)
	if !ok {
		return
	}
	testing.expect(t, server_admit_closed(s, taken, taken_client), "a handshake that was not started was closed")
	testing.expect_value(t, s._handshakes, 0)

	s._config.tls = {}
	s._handshakes = 1
	clear, clear_client: net.TCP_Socket
	clear, clear_client, ok = server_accepted(t)
	if !ok {
		return
	}
	testing.expect(t, server_admit_closed(s, clear, clear_client), "cleartext was still refused, for want of a signal")
	testing.expect_value(t, s._handshakes, 1)
}

@(test)
server_closes_a_socket_past_max_connections :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	probe: Server_Admit_Probe
	s._allocator = {procedure = server_admit_probe, data = &probe}
	s._max = 1
	s._config.max_handshakes = 4
	s._config.tls = Accept_TLS_Config{}
	held := new(Server_Connection)
	defer free(held)
	s._connections = make([dynamic]^Server_Connection)
	defer delete(s._connections)
	append(&s._connections, held)

	past, past_client, ok := server_accepted(t)
	if !ok {
		return
	}
	testing.expect(t, server_admit_closed(s, past, past_client), "a socket past max_connections was closed")
	testing.expect_value(t, probe.allocs, 0)
	testing.expect_value(t, s._handshakes, 0)

	clear(&s._connections)
	freed, freed_client: net.TCP_Socket
	freed, freed_client, ok = server_accepted(t)
	if !ok {
		return
	}
	testing.expect(t, server_admit_closed(s, freed, freed_client), "the probe closed the socket")
	testing.expect_value(t, probe.allocs, 1)
	testing.expect_value(t, s._handshakes, 0)
}

@(test)
server_accepts_a_bounded_batch_per_resume :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	QUEUED :: SERVER_ACCEPT_BATCH + 8
	Probe :: struct {
		r:            Runtime,
		task:         Task,
		s:            Server,
		probe:        Server_Admit_Probe,
		first, again: Resume_Result,
		after_first:  int,
		after_again:  int,
		done:         sync.Sema,
	}
	p := new(Probe)
	defer free(p)
	assert(init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&p.r)
	p.s._runtime = &p.r
	p.s._allocator = {procedure = server_admit_probe, data = &p.probe}
	p.s._max = 1000
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^Probe)data
			p.first = server_accept(&p.s)
			p.after_first = p.probe.allocs
			p.again = server_accept(&p.s)
			p.after_again = p.probe.allocs
			_ = close(p.s._listener)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.sema_post(&(cast(^Probe)data).done)},
	}
	assert(register(&p.r, &p.task) == nil)
	listener, error := listen(&p.r, &p.task, {net.IP4_Loopback, 0}, backlog = 2 * QUEUED)
	if !testing.expect_value(t, error, nil) {
		return
	}
	p.s._listener = listener
	endpoint, bound := bound_endpoint(listener)
	if !testing.expect_value(t, bound, nil) {
		return
	}
	clients: [QUEUED]net.TCP_Socket
	dialed := 0
	defer for c in clients[:dialed] {
		net.close(c)
	}
	for &c in clients {
		socket, dial_error := net.dial_tcp(endpoint)
		if !testing.expectf(t, dial_error == nil, "dial: %v", dial_error) {
			return
		}
		c = socket
		dialed += 1
	}
	native := p.r.reactors[listener._worker].slots[int(u32(listener._token)) - 1].socket
	queued := 0
	for start := time.tick_now(); time.tick_since(start) < 10 * time.Second; {
		queued = server_test_listen_queued(native)
		if queued >= QUEUED {
			break
		}
		time.sleep(time.Millisecond)
	}
	if !testing.expect_value(t, queued, QUEUED) {
		return
	}
	assert(wake(&p.r, &p.task) && start(&p.r) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 10 * time.Second), "the accept task ended")
	assert(wait_idle(&p.r) == nil)
	testing.expect_value(t, p.first, Resume_Result.Yield)
	testing.expect_value(t, p.after_first, SERVER_ACCEPT_BATCH)
	testing.expect_value(t, p.again, Resume_Result.Waiting)
	testing.expect_value(t, p.after_again, QUEUED)
}

@(test)
server_accept_backs_off_without_accepting_then_resumes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	Probe :: struct {
		r:         Runtime,
		task:      Task,
		s:         Server,
		probe:     Server_Admit_Probe,
		resumes:   int,
		started:   time.Tick,
		first:     Resume_Result,
		waited:    int,
		accepted:  time.Duration,
		listening: bool,
		done:      sync.Sema,
	}
	p := new(Probe)
	defer free(p)
	assert(init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&p.r)
	p.s._runtime = &p.r
	p.s._allocator = {procedure = server_admit_probe, data = &p.probe}
	p.s._max = 16
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^Probe)data
			p.resumes += 1
			if p.resumes == 1 {
				p.started = time.tick_now()
				p.s._retry = deadline_after(&p.r, SERVER_ACCEPT_RETRY)
				p.first = server_accept(&p.s)
				p.waited = p.probe.allocs
				return p.first
			}
			result := server_accept(&p.s)
			if p.probe.allocs == 0 {
				return result
			}
			p.accepted = time.tick_since(p.started)
			p.listening = p.s._retry == {}
			_ = close(p.s._listener)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.sema_post(&(cast(^Probe)data).done)},
	}
	assert(register(&p.r, &p.task) == nil)
	listener, error := listen(&p.r, &p.task, {net.IP4_Loopback, 0})
	if !testing.expect_value(t, error, nil) {
		return
	}
	p.s._listener = listener
	endpoint, bound := bound_endpoint(listener)
	if !testing.expect_value(t, bound, nil) {
		return
	}
	client, dial_error := net.dial_tcp(endpoint)
	if !testing.expectf(t, dial_error == nil, "dial: %v", dial_error) {
		return
	}
	defer net.close(client)
	assert(wake(&p.r, &p.task) && start(&p.r) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 10 * time.Second), "the accept task ended")
	assert(wait_idle(&p.r) == nil)
	testing.expect_value(t, p.first, Resume_Result.Waiting)
	testing.expect_value(t, p.waited, 0)
	testing.expect_value(t, p.probe.allocs, 1)
	testing.expectf(t, p.accepted >= SERVER_ACCEPT_RETRY - 5 * time.Millisecond, "accepted after %v, within the pause", p.accepted)
	testing.expectf(t, p.accepted < SERVER_ACCEPT_RETRY + 2 * time.Second, "accepted after %v", p.accepted)
	testing.expectf(t, p.resumes <= 4, "%d resumes during the pause", p.resumes)
	testing.expect(t, p.listening, "the pause was cleared")
	testing.expect(t, p.s._failure == nil, "the backoff closed the listener")
}

@(test)
server_wakes_a_held_accept_when_a_slot_is_given_back :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	ATTEMPTS :: 20
	Probe :: struct {
		r:        Runtime,
		task:     Task,
		s:        Server,
		held_at:  time.Tick,
		holds:    int,
		early:    int,
		bad:      bool,
		result:   Resume_Result,
		finished: bool,
		held:     sync.Sema,
		done:     sync.Sema,
	}
	p := new(Probe)
	defer free(p)
	assert(init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&p.r)
	p.s._runtime = &p.r
	p.s._config.tls = Accept_TLS_Config{}
	p.s._config.max_handshakes = 1
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^Probe)data
			if p.holds > 0 && time.tick_since(p.held_at) < SERVER_ACCEPT_RETRY - time.Millisecond {
				p.early += 1
				_ = close(p.s._listener)
				return .Done
			}
			if p.holds == ATTEMPTS {
				_ = close(p.s._listener)
				return .Done
			}
			p.holds += 1
			for {
				sync.lock(&p.s._mutex)
				p.s._handshakes = 1
				sync.unlock(&p.s._mutex)
				p.held_at = time.tick_now()
				result := server_accept(&p.s)
				if result != .Waiting {
					p.bad, p.result = true, result
					_ = close(p.s._listener)
					return .Done
				}
				sync.lock(&p.s._mutex)
				held := p.s._held
				sync.unlock(&p.s._mutex)
				if held {
					break
				}
			}
			sync.sema_post(&p.held)
			return .Waiting
		},
		on_done = proc(data: rawptr) {
			p := cast(^Probe)data
			sync.atomic_store(&p.finished, true)
			sync.sema_post(&p.held)
			sync.sema_post(&p.done)
		},
	}
	signal, signal_error := signal_create(&p.r, &p.task)
	assert(signal_error == nil)
	p.s._signal = signal
	conn := new(Server_Connection)
	defer free(conn)
	conn.server = &p.s
	retained, retain_error := signal_retain(p.s._signal)
	assert(retain_error == nil)
	conn.signal = retained
	assert(register(&p.r, &p.task) == nil)
	listener, listen_error := listen(&p.r, &p.task, {net.IP4_Loopback, 0})
	if !testing.expect_value(t, listen_error, nil) {
		return
	}
	p.s._listener = listener
	p.s._listening = true
	assert(wake(&p.r, &p.task) && start(&p.r) == nil)
	for _ in 0 ..= ATTEMPTS {
		if !sync.sema_wait_with_timeout(&p.held, 10 * time.Second) || sync.atomic_load(&p.finished) {
			break
		}
		conn.handshake = true
		server_handshake_release(conn)
	}
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 10 * time.Second), "the accept task ended")
	assert(wait_idle(&p.r) == nil)
	signal_release(&conn.signal)
	signal_detach(p.s._signal)
	signal_release(&p.s._signal)
	testing.expectf(t, !p.bad, "a hold returned %v", p.result)
	testing.expectf(t, p.early == 1, "no hold of %d was ended by its release before the timer", p.holds)
}

@(test)
server_admits_a_parked_socket_first_once_a_slot_is_free :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	Probe :: struct {
		r:            Runtime,
		task:         Task,
		s:            Server,
		probe:        Server_Admit_Probe,
		first, again: Resume_Result,
		after_first:  int,
		parked_first: bool,
		after_again:  int,
		parked_again: bool,
		order:        [4]bool,
		done:         sync.Sema,
	}
	p := new(Probe)
	defer free(p)
	assert(init(&p.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&p.r)
	p.s._runtime = &p.r
	p.s._allocator = {
		procedure = proc(
			data: rawptr,
			mode: mem.Allocator_Mode,
			size, alignment: int,
			old_memory: rawptr,
			old_size: int,
			loc := #caller_location,
		) -> (
			[]u8,
			mem.Allocator_Error,
		) {
			p := cast(^Probe)data
			if (mode == .Alloc || mode == .Alloc_Non_Zeroed) && p.probe.allocs < len(p.order) {
				p.order[p.probe.allocs] = p.s._parked_on
			}
			return server_admit_probe(&p.probe, mode, size, alignment, old_memory, old_size, loc)
		},
		data      = p,
	}
	p.s._max = 16
	p.s._config.tls = Accept_TLS_Config{}
	p.s._config.max_handshakes = 1
	p.s._handshakes = 1
	parked, parked_client, ok := server_accepted(t)
	if !ok {
		return
	}
	defer net.close(parked_client)
	p.s._parked = parked
	p.s._parked_on = true
	p.task = {
		data = p,
		resume = proc(data: rawptr) -> Resume_Result {
			p := cast(^Probe)data
			p.first = server_accept(&p.s)
			p.after_first = p.probe.allocs
			p.parked_first = p.s._parked_on
			sync.lock(&p.s._mutex)
			p.s._handshakes = 0
			sync.unlock(&p.s._mutex)
			p.again = server_accept(&p.s)
			p.after_again = p.probe.allocs
			p.parked_again = p.s._parked_on
			_ = close(p.s._listener)
			return .Done
		},
		on_done = proc(data: rawptr) {sync.sema_post(&(cast(^Probe)data).done)},
	}
	assert(register(&p.r, &p.task) == nil)
	listener, error := listen(&p.r, &p.task, {net.IP4_Loopback, 0}, backlog = 4)
	if !testing.expect_value(t, error, nil) {
		return
	}
	p.s._listener = listener
	endpoint, bound := bound_endpoint(listener)
	if !testing.expect_value(t, bound, nil) {
		return
	}
	client, dial_error := net.dial_tcp(endpoint)
	if !testing.expectf(t, dial_error == nil, "dial: %v", dial_error) {
		return
	}
	defer net.close(client)
	native := p.r.reactors[listener._worker].slots[int(u32(listener._token)) - 1].socket
	queued := 0
	for start := time.tick_now(); time.tick_since(start) < 10 * time.Second; {
		queued = server_test_listen_queued(native)
		if queued >= 1 {
			break
		}
		time.sleep(time.Millisecond)
	}
	if !testing.expect_value(t, queued, 1) {
		return
	}
	assert(wake(&p.r, &p.task) && start(&p.r) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, 10 * time.Second), "the accept task ended")
	assert(wait_idle(&p.r) == nil)
	testing.expect_value(t, p.first, Resume_Result.Waiting)
	testing.expect_value(t, p.after_first, 0)
	testing.expect(t, p.parked_first, "the parked socket stays parked while the cap is full")
	testing.expect_value(t, p.again, Resume_Result.Waiting)
	testing.expect_value(t, p.after_again, 2)
	testing.expect(t, !p.parked_again, "the parked socket was admitted")
	testing.expect(t, p.order[0] && !p.order[1], "the parked socket was admitted before the queued client")
}

@(test)
server_memory_limit_sheds_idle_and_stops_accepts :: proc(t: ^testing.T) {
	s := new(Server)
	defer free(s)
	probe: Server_Admit_Probe
	s._allocator = {procedure = server_admit_probe, data = &probe}
	s._max = 4
	s._config.max_handshakes = 4
	idle := new(Server_Connection)
	defer free(idle)
	busy := new(Server_Connection)
	defer free(busy)
	idle.phase = .Serve_H1
	idle.h1._self = &idle.h1
	idle.h1._phase = .Head
	busy.phase = .Serve_H1
	busy.active = true
	busy.h1._self = &busy.h1
	busy.h1._phase = .Request
	s._connections = make([dynamic]^Server_Connection)
	defer delete(s._connections)
	append(&s._connections, idle)
	append(&s._connections, busy)
	for conn in ([]^Server_Connection{idle, busy}) {
		conn.protocol = .HTTP1
		conn.serving = true
		conn.idle = server_connection_idle(conn)
	}
	testing.expect(t, idle.idle && !busy.idle, "the idle connection published its idleness")

	sync.atomic_store(&s._gauge.shards[0].bytes, i64(1 << 30))
	s._config.memory_limit = 0
	off, off_client, ok := server_accepted(t)
	if !ok {
		return
	}
	testing.expect(t, server_admit_closed(s, off, off_client), "the probe closed the socket")
	testing.expect_value(t, probe.allocs, 1)
	testing.expect(t, !sync.atomic_load(&idle.h1._shutdown), "a zero limit shed an idle connection")
	testing.expect(t, !sync.atomic_load(&busy.h1._shutdown), "a zero limit shed a connection serving a request")

	probe.allocs = 0
	s._config.memory_limit = 10_000
	sync.atomic_store(&s._gauge.shards[0].bytes, i64(9500))
	shed, shed_client, ok2 := server_accepted(t)
	if !ok2 {
		return
	}
	testing.expect(t, server_admit_closed(s, shed, shed_client), "the probe closed the socket at 95%")
	testing.expect_value(t, probe.allocs, 1)
	testing.expect(t, sync.atomic_load(&idle.h1._shutdown), "an idle connection was shed at 95%")
	testing.expect(t, !sync.atomic_load(&busy.h1._shutdown), "a connection serving a request was shed")

	sync.atomic_store(&idle.h1._shutdown, false)
	sync.atomic_store(&idle.h1._stopping, false)
	probe.allocs = 0
	s._handshakes = 0
	s._config.tls = Accept_TLS_Config{}
	sync.atomic_store(&s._gauge.shards[0].bytes, i64(9800))
	stopped, stopped_client, ok3 := server_accepted(t)
	if !ok3 {
		return
	}
	testing.expect(t, server_admit_closed(s, stopped, stopped_client), "a socket past 98% was closed")
	testing.expect_value(t, probe.allocs, 0)
	testing.expect_value(t, s._handshakes, 0)
	testing.expect(t, sync.atomic_load(&idle.h1._shutdown), "an idle connection was shed at 98%")
	testing.expect(t, !sync.atomic_load(&busy.h1._shutdown), "a connection serving a request was shed at 98%")
}

@(test)
server_h3_takes_the_tls_client_auth_and_tickets :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	Probe :: struct {
		r:                  Runtime,
		task:               Task,
		s:                  Server,
		config:             Server_Config,
		begin:              Error,
		auth, own_auth:     ^Client_Auth_Config,
		tickets, own:       ^Server_Ticket_Config,
		done:               sync.Sema,
	}
	pem := #load("../tests/testdata/credentials/rsa2048-valid.pem")
	store, loaded := certificate_from_pem(pem, #load("../tests/testdata/credentials/rsa2048.pem"), context.allocator)
	testing.expectf(t, loaded == nil, "credentials: %v", loaded)
	defer testing.expect(t, certificate_destroy(store) == nil)
	roots: Cert_Pool
	if added, roots_error := cert_pool_parse(&roots, pem); !added || roots_error != nil {
		testing.expectf(t, false, "the trust roots did not load: %v", roots_error)
	}
	defer cert_pool_destroy(&roots)
	keys: Server_Ticket_Keys
	testing.expect(t, server_ticket_keys_init(&keys) == nil)
	defer server_ticket_keys_destroy(&keys)
	auth := Client_Auth_Config{client_auth = .Verify_Client_Cert_If_Given, client_cas = roots.roots[:roots.count]}
	own_auth := Client_Auth_Config{client_auth = .No_Client_Cert}
	tickets := Server_Ticket_Config{keys = &keys, lifetime = time.Hour, policy_epoch = 1}
	own := tickets
	own.policy_epoch = 2

	for inherit in ([]bool{true, false}) {
		p := new(Probe)
		defer free(p)
		p.config = Server_Config {
			endpoint  = {net.IP4_Loopback, 0},
			tls       = Accept_TLS_Config{certificates = {store}, client_auth = &auth, tickets = &tickets},
			protocols = {.HTTP3},
		}
		if !inherit {
			p.config.http3.client_auth, p.config.http3.tickets = &own_auth, &own
		}
		testing.expect(t, init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 8}) == nil)
		testing.expect(t, start(&p.r) == nil)
		p.task = {
			data = p,
			resume = proc(data: rawptr) -> Resume_Result {
				p := cast(^Probe)data
				handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
					return .Done
				}
				p.begin = server_begin(&p.s, &p.task, p.config, handler, nil)
				if p.begin == nil {
					p.auth, p.tickets = p.s._h3._config.client_auth, p.s._h3._config.tickets
					server_destroy(&p.s)
				}
				return .Done
			},
			on_done = proc(data: rawptr) {sync.post(&(cast(^Probe)data).done)},
		}
		testing.expect(t, spawn(&p.r, &p.task) == nil)
		testing.expect(t, sync.sema_wait_with_timeout(&p.done, 10 * time.Second), "the server began")
		testing.expect(t, wait_idle(&p.r) == nil)
		shutdown(&p.r)
		testing.expect(t, join(&p.r) == nil)
		testing.expect(t, destroy(&p.r) == nil)
		testing.expectf(t, p.begin == nil, "server_begin: %v", p.begin)
		if inherit {
			testing.expect(t, p.auth == &auth, "HTTP/3 took tls.client_auth")
			testing.expect(t, p.tickets == &tickets, "HTTP/3 took tls.tickets")
		} else {
			testing.expect(t, p.auth == &own_auth, "HTTP/3 kept its own client_auth")
			testing.expect(t, p.tickets == &own, "HTTP/3 kept its own tickets")
		}
	}
}

Server_Shed_Run :: struct {
	r:       Runtime,
	task:    Task,
	s:       Server,
	begin:   Error,
	port:    int,
	ready:   sync.Sema,
	done:    sync.Sema,
	begun:   bool,
	shedding: bool,
	sheds:   int,
}

SERVER_SHED_PREFACE :: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"

server_shed_dial :: proc(port: int) -> (net.TCP_Socket, bool) {
	socket, error := net.dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	if error != nil {
		return {}, false
	}
	_ = net.set_option(socket, .Receive_Timeout, 5 * time.Second)
	preface := SERVER_SHED_PREFACE
	if _, sent := net.send_tcp(socket, transmute([]u8)preface); sent != nil {
		net.close(socket)
		return {}, false
	}

	return socket, true
}

@(test)
server_sheds_idle_connections_while_they_retire :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	run := new(Server_Shed_Run)
	defer free(run)
	testing.expect(t, init(&run.r, {workers = 2, task_capacity = 64, io_capacity = 64}) == nil)
	testing.expect(t, start(&run.r) == nil)
	run.task = {
		data = run,
		resume = proc(data: rawptr) -> Resume_Result {
			run := cast(^Server_Shed_Run)data
			if !run.begun {
				run.begun = true
				handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
					return .Done
				}
				config := Server_Config {
					endpoint  = {net.IP4_Loopback, 0},
					protocols = {.HTTP2},
				}
				run.begin = server_begin(&run.s, &run.task, config, handler, nil)
				if run.begin != nil {
					sync.post(&run.ready)
					return .Done
				}
				run.port = server_port(&run.s)
				sync.post(&run.ready)
			}
			return server_resume(&run.s)
		},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return server_cancel(&(cast(^Server_Shed_Run)data).s)
		},
		on_done = proc(data: rawptr) {
			run := cast(^Server_Shed_Run)data
			server_destroy(&run.s)
			sync.post(&run.done)
		},
	}
	testing.expect(t, spawn(&run.r, &run.task) == nil)
	defer {
		shutdown(&run.r)
		testing.expect(t, join(&run.r) == nil)
		testing.expect(t, destroy(&run.r) == nil)
	}
	if !testing.expect(t, sync.sema_wait_with_timeout(&run.ready, 10 * time.Second), "the server began") ||
	   !testing.expectf(t, run.begin == nil, "server_begin: %v", run.begin) {
		return
	}

	socket, dialed := server_shed_dial(run.port)
	if !testing.expect(t, dialed, "the client dialed") {
		return
	}
	idle := false
	began := time.tick_now()
	for !idle && time.tick_since(began) < 5 * time.Second {
		sync.lock(&run.s._mutex)
		for conn in run.s._connections {
			idle = idle || sync.atomic_load(&conn.idle)
		}
		sync.unlock(&run.s._mutex)
		if !idle {
			time.sleep(5 * time.Millisecond)
		}
	}
	testing.expect(t, idle, "the HTTP/2 connection published that it is idle")
	server_shed_idle(&run.s)
	goaway := false
	buffer: [4096]u8
	seen := 0
	for !goaway && seen + 9 <= len(buffer) {
		n, error := net.recv_tcp(socket, buffer[seen:])
		if error != nil || n == 0 {
			break
		}
		seen += n
		at := 0
		for at + 9 <= seen {
			length := int(buffer[at]) << 16 | int(buffer[at + 1]) << 8 | int(buffer[at + 2])
			if buffer[at + 3] == 7 {
				goaway = true
				break
			}
			at += 9 + length
		}
	}
	net.close(socket)
	testing.expect(t, goaway, "the shed connection sent a GOAWAY")

	sync.atomic_store(&run.shedding, true)
	shedder := thread.create_and_start_with_poly_data(run, proc(run: ^Server_Shed_Run) {
		for sync.atomic_load(&run.shedding) {
			server_shed_idle(&run.s)
			sync.atomic_add(&run.sheds, 1)
		}
	})
	for i in 0 ..< 200 {
		client, ok := server_shed_dial(run.port)
		if !ok {
			continue
		}
		if i % 2 == 0 {
			_, _ = net.recv_tcp(client, buffer[:])
		}
		net.close(client)
	}
	sync.atomic_store(&run.shedding, false)
	thread.join(shedder)
	thread.destroy(shedder)
	testing.expect(t, sync.atomic_load(&run.sheds) > 0, "the shedding thread ran")

	server_shutdown(&run.s, {})
	testing.expect(t, sync.sema_wait_with_timeout(&run.done, 20 * time.Second), "the server retired every connection")
}

Server_Lockout_Run :: struct {
	task:   Task,
	s:      Server,
	config: Server_Config,
	begun:  bool,
	begin:  Error,
	port:   int,
	ready:  sync.Sema,
	done:   sync.Sema,
}

server_lockout_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^Server_Lockout_Run)data
	if !run.begun {
		run.begun = true
		handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
			_ = response_text(response, .OK, "hello")
			return .Done
		}
		run.begin = server_begin(&run.s, &run.task, run.config, handler, run)
		if run.begin == nil {
			run.port = server_port(&run.s)
		}
		sync.post(&run.ready)
		if run.begin != nil {
			return .Done
		}
	}

	return server_resume(&run.s)
}

server_lockout_start :: proc(t: ^testing.T, r: ^Runtime, config: Server_Config) -> ^Server_Lockout_Run {
	for _ in 0 ..< 8 {
		probe, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
		if listen_error != nil {
			continue
		}
		bound, bound_error := net.bound_endpoint(probe)
		net.close(probe)
		if bound_error != nil {
			continue
		}
		udp, udp_error := net.make_bound_udp_socket(net.IP4_Loopback, bound.port)
		if udp_error != nil {
			continue
		}
		net.close(udp)

		run := new(Server_Lockout_Run)
		run.config = config
		run.config.endpoint = {net.IP4_Loopback, bound.port}
		run.config.quic_port = bound.port
		run.task = {
			data      = run,
			resume    = server_lockout_resume,
			on_cancel = proc(data: rawptr) -> Resume_Result {
				return server_cancel(&(cast(^Server_Lockout_Run)data).s)
			},
			on_done   = proc(data: rawptr) {
				run := cast(^Server_Lockout_Run)data
				server_destroy(&run.s)
				sync.post(&run.done)
			},
		}
		if !testing.expect(t, spawn(r, &run.task) == nil, "the server task spawned") {
			free(run)
			return nil
		}
		if !testing.expect(t, sync.sema_wait_with_timeout(&run.ready, SERVER_LOCKOUT_GUARD), "the server began") {
			return nil
		}
		if run.begin == nil {
			return run
		}
		_ = sync.sema_wait_with_timeout(&run.done, SERVER_LOCKOUT_GUARD)
		if !is_network_error(run.begin) {
			testing.expectf(t, false, "server_begin: %v", run.begin)
			free(run)
			return nil
		}
		free(run)
	}

	testing.expect(t, false, "no port was free for TCP and UDP both")
	return nil
}

server_lockout_handshakes :: proc(s: ^Server) -> int {
	sync.lock(&s._mutex)
	defer sync.unlock(&s._mutex)
	return s._handshakes
}

server_lockout_await :: proc(s: ^Server, want: int, guard: time.Duration) -> bool {
	began := time.tick_now()
	for server_lockout_handshakes(s) != want {
		if time.tick_since(began) >= guard {
			return false
		}
		time.sleep(time.Millisecond)
	}

	return true
}

SERVER_LOCKOUT_GUARD :: time.Minute
SERVER_LOCKOUT_OUT_OF_REACH :: time.Hour

Server_Lockout_Client :: struct {
	r:        ^Runtime,
	task:     Task,
	client:   Client,
	config:   Client_Config,
	guard:    time.Duration,
	port:     int,
	begun:    bool,
	url:      [64]u8,
	request:  HTTP_Request,
	x:        Client_Exchange,
	stage:    int,
	status:   int,
	protocol: Protocol,
	body:     [16]u8,
	body_n:   int,
	error:    Error,
	done:     sync.Sema,
}

server_lockout_client_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^Server_Lockout_Client)data
	c := &run.client
	if !run.begun {
		run.begun = true
		if error := client_begin(c, &run.task, run.config); error != nil {
			run.error = error
			return .Done
		}
		run.request = {method = .GET, url = fmt.bprintf(run.url[:], "https://synthetic.invalid:%d/hello", run.port)}
		if error := client_exchange_begin(c, &run.x, &run.request, -1, {deadline = deadline_after(run.r, run.guard)}); error != nil {
			run.error, run.stage = error, 3
			_ = client_shutdown(c, {})
		}
	}
	loop: for run.stage < 3 {
		error: Error
		switch run.stage {
		case 0:
			if error = client_exchange_finish(&run.x); error == nil {
				run.stage = 1
			}
		case 1:
			head: Client_Response
			if head, error = client_exchange_head(&run.x); error == nil {
				run.status, run.protocol = int(head.status), head.protocol
				run.stage = 2
			}
		case 2:
			n: int
			n, error = client_exchange_read(&run.x, run.body[run.body_n:])
			run.body_n += n
			if error == .EOF {
				error = nil
				run.stage = 3
				client_exchange_destroy(&run.x)
				_ = client_shutdown(c, {})
			}
		}
		switch error {
		case nil:
		case .Pending:
			break loop
		case:
			run.error, run.stage = error, 3
			client_exchange_destroy(&run.x)
			_ = client_shutdown(c, {})
		}
	}

	return client_resume(c)
}

server_lockout_get :: proc(r: ^Runtime, port: int, config: Client_Config, guard: time.Duration) -> (protocol: Protocol, answered: bool) {
	run := new(Server_Lockout_Client)
	defer free(run)
	run.r, run.port, run.config, run.guard = r, port, config, guard
	run.config.dial_timeout = guard
	run.task = {
		data      = run,
		resume    = server_lockout_client_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return client_cancel(&(cast(^Server_Lockout_Client)data).client)
		},
		on_done   = proc(data: rawptr) {
			run := cast(^Server_Lockout_Client)data
			client_exchange_destroy(&run.x)
			client_destroy(&run.client)
			sync.post(&run.done)
		},
	}
	if spawn(r, &run.task) != nil {
		return
	}
	sync.sema_wait(&run.done)
	if run.error == nil && run.status == 200 && string(run.body[:run.body_n]) == "hello" {
		return run.protocol, true
	}
	log.infof("GET /hello over %v: %v, status %d", config.protocols, run.error, run.status)

	return
}

server_lockout_closed :: proc(socket: net.TCP_Socket) -> bool {
	buffer: [64]u8
	n, error := net.recv_tcp(socket, buffer[:])
	return error == nil && n == 0 || error != nil && error != .Would_Block && error != .Timeout && error != .Interrupted
}

server_lockout_strangers :: proc(t: ^testing.T, port, count: int) -> bool {
	BURST :: 16
	sender, sender_error := net.make_unbound_udp_socket(.IP4)
	if !testing.expectf(t, sender_error == nil, "a UDP socket: %v", sender_error) {
		return false
	}
	defer net.close(sender)

	for i in 0 ..< count {
		packet := raw.initial_ping(transmute([8]u8)(u64(1) << 63 | u64(i)))
		_, send_error := net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
		if !testing.expectf(t, send_error == nil, "Initial %d: %v", i, send_error) {
			return false
		}
		if i % BURST == BURST - 1 {
			time.sleep(time.Millisecond)
		}
	}

	return true
}

server_lockout_settled :: proc(s: ^Server, guard: time.Duration) -> i64 {
	QUIET :: 500 * time.Millisecond
	began, moved := time.tick_now(), time.tick_now()
	used := server_accounted_bytes(s)
	for time.tick_since(moved) < QUIET && time.tick_since(began) < guard {
		time.sleep(10 * time.Millisecond)
		if now := server_accounted_bytes(s); now != used {
			used, moved = now, time.tick_now()
		}
	}

	return used
}

Server_Lockout_Site :: struct {
	r:            Runtime,
	begun:        bool,
	certificates: [1]^Certificate,
	roots:        Cert_Pool,
	pool:         H3_Pool,
	run:          ^Server_Lockout_Run,
}

SERVER_LOCKOUT_WORKERS :: 2

server_lockout_credentials :: proc(t: ^testing.T, site: ^Server_Lockout_Site) -> bool {
	pem := #load("../tests/testdata/credentials/rsa2048-valid.pem")
	store, loaded := certificate_from_pem(pem, #load("../tests/testdata/credentials/rsa2048.pem"), context.allocator)
	if !testing.expectf(t, loaded == nil, "credentials: %v", loaded) {
		return false
	}
	site.certificates = {store}
	added, roots_error := cert_pool_parse(&site.roots, pem)
	return testing.expectf(t, added && roots_error == nil, "the trust roots did not load: %v", roots_error)
}

server_lockout_open :: proc(t: ^testing.T, site: ^Server_Lockout_Site, config: Server_Config) -> bool {
	if !testing.expect(t, h3_pool_init(&site.pool, {}) == nil, "the HTTP/3 pool began") {
		return false
	}
	if !testing.expect(t, init(&site.r, {workers = SERVER_LOCKOUT_WORKERS, task_capacity = 512, io_capacity = 1024}) == nil, "the runtime began") {
		return false
	}
	site.begun = true
	testing.expect(t, start(&site.r) == nil)
	site.run = server_lockout_start(t, &site.r, config)
	return site.run != nil
}

server_lockout_close :: proc(t: ^testing.T, site: ^Server_Lockout_Site) {
	if site.run != nil {
		server_shutdown(&site.run.s, deadline_after(&site.r, 100 * time.Millisecond))
		testing.expect(t, sync.sema_wait_with_timeout(&site.run.done, 30 * time.Second), "the server retired")
		free(site.run)
	}
	if site.begun {
		testing.expect(t, wait_idle(&site.r) == nil)
		shutdown(&site.r)
		testing.expect(t, join(&site.r) == nil)
		testing.expect(t, destroy(&site.r) == nil)
	}
	_ = h3_pool_destroy(&site.pool)
	cert_pool_destroy(&site.roots)
	if site.certificates[0] != nil {
		testing.expect(t, certificate_destroy(site.certificates[0]) == nil)
	}
	free(site)
}

server_lockout_expect_served :: proc(t: ^testing.T, site: ^Server_Lockout_Site, wanted: Protocol, loc := #caller_location) {
	dial := Dial_Config {
		host = "127.0.0.1",
		port = site.run.port,
		tls  = Dial_TLS{server_name = "synthetic.invalid", root_cas = &site.roots},
	}
	config := Client_Config{dial = dial, protocols = {wanted}}
	if wanted == .HTTP3 {
		config.h3_pool = &site.pool
	}
	began := time.tick_now()
	protocol, answered := server_lockout_get(&site.r, site.run.port, config, SERVER_LOCKOUT_GUARD / 2)
	log.infof("%v beside the unfinished handshakes: answered %v after %v", wanted, answered, time.tick_since(began))
	if testing.expectf(t, answered, "%v was served beside the unfinished handshakes", wanted, loc = loc) {
		testing.expect_value(t, protocol, wanted, loc = loc)
	}
}

@(test)
server_unfinished_http3_handshakes_leave_tcp_its_memory :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	STRANGERS :: 400
	site := new(Server_Lockout_Site)
	defer server_lockout_close(t, site)
	if !server_lockout_credentials(t, site) {
		return
	}
	config := Server_Config {
		tls             = Accept_TLS_Config{certificates = site.certificates[:]},
		protocols       = {.HTTP1, .HTTP2, .HTTP3},
		max_connections = 16,
		max_handshakes  = SERVER_HANDSHAKES_OFF,
		http3           = {max_connections = STRANGERS, handshake_timeout = 60 * time.Second},
	}
	settings, valid := server_config_resolve(nil, config)
	if !testing.expect(t, valid, "the configuration is valid") {
		return
	}
	limit := server_memory_required(server_memory_shape(settings, SERVER_LOCKOUT_WORKERS))
	config.memory_limit = limit
	if !server_lockout_open(t, site, config) {
		return
	}

	idle := server_accounted_bytes(&site.run.s)
	if !server_lockout_strangers(t, site.run.port, STRANGERS) {
		return
	}
	used := server_lockout_settled(&site.run.s, 10 * time.Second)
	log.infof("a limit of %d: %d idle, %d under %d unfinished handshakes", limit, idle, used, STRANGERS)
	testing.expectf(t, used > idle, "the strangers took memory: %d idle, %d under them", idle, used)
	testing.expectf(t, !server_load_reached(used, limit, SERVER_LOAD_SHED), "%d of %d, where a TCP client costs an idle one its connection", used, limit)
	server_lockout_expect_served(t, site, .HTTP2)
	server_lockout_expect_served(t, site, .HTTP3)
}

@(test)
server_an_http3_client_waits_for_a_place_in_a_full_handshake_table :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	CAP :: 4
	site := new(Server_Lockout_Site)
	defer server_lockout_close(t, site)
	if !server_lockout_credentials(t, site) {
		return
	}
	config := Server_Config {
		tls            = Accept_TLS_Config{certificates = site.certificates[:]},
		protocols      = {.HTTP1, .HTTP2, .HTTP3},
		max_handshakes = CAP,
	}
	if !server_lockout_open(t, site, config) {
		return
	}
	silent: [CAP]net.TCP_Socket
	defer for socket in silent do net.close(socket)
	for &socket in silent {
		error: net.Network_Error
		socket, error = net.dial_tcp_from_endpoint({net.IP4_Loopback, site.run.port})
		assert(error == nil)
	}
	testing.expect(t, server_lockout_await(&site.run.s, CAP, SERVER_LOCKOUT_GUARD), "the table never filled")
	server_lockout_expect_served(t, site, .HTTP3)
}

@(test)
server_unfinished_http3_handshakes_leave_half_the_table :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	CAP :: 16
	STRANGERS :: 4 * CAP
	site := new(Server_Lockout_Site)
	defer server_lockout_close(t, site)
	if !server_lockout_credentials(t, site) {
		return
	}
	config := Server_Config {
		tls                   = Accept_TLS_Config{certificates = site.certificates[:], handshake_timeout = 60 * time.Second},
		protocols             = {.HTTP1, .HTTP2, .HTTP3},
		max_handshakes        = CAP,
		min_handshake_timeout = 60 * time.Second,
		http3                 = {handshake_timeout = 60 * time.Second},
	}
	if !server_lockout_open(t, site, config) || !server_lockout_strangers(t, site.run.port, STRANGERS) {
		return
	}

	_ = server_lockout_settled(&site.run.s, 10 * time.Second)
	held := server_lockout_handshakes(&site.run.s)
	testing.expectf(t, held >= CAP / 2 && held < CAP / 2 + SERVER_LOCKOUT_WORKERS, "%d strangers hold %d of %d slots", STRANGERS, held, CAP)
	server_lockout_expect_served(t, site, .HTTP3)
	server_lockout_expect_served(t, site, .HTTP2)
}

@(test)
server_cuts_handshakes_silent_since_their_hello_for_a_newcomer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 3 * SERVER_LOCKOUT_GUARD)
	CAP :: 4
	site := new(Server_Lockout_Site)
	defer server_lockout_close(t, site)
	if !server_lockout_credentials(t, site) {
		return
	}
	config := Server_Config {
		tls                   = Accept_TLS_Config{certificates = site.certificates[:], handshake_timeout = SERVER_LOCKOUT_OUT_OF_REACH},
		protocols             = {.HTTP1},
		max_handshakes        = CAP,
		min_handshake_timeout = 50 * time.Millisecond,
	}
	if !server_lockout_open(t, site, config) {
		return
	}
	hello := pool_client_hello(t, &site.roots)
	defer delete(hello)
	silent: [CAP]net.TCP_Socket
	defer for socket in silent do net.close(socket)
	for &socket in silent {
		opened: bool
		socket, opened = pool_silent_handshake(t, site.run.port, hello[:])
		if !opened do return
	}
	for socket, i in silent {
		testing.expectf(t, pool_handshake_answered(socket, SERVER_LOCKOUT_GUARD), "silent client %d got no answer", i)
	}
	server_lockout_expect_served(t, site, .HTTP1)
	testing.expect(t, server_memory(&site.run.s).handshake_cuts > 0, "no silent handshake was cut")
}

@(test)
server_silent_handshakes_do_not_lock_out_clients :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 6 * SERVER_LOCKOUT_GUARD)
	when ODIN_OS != .Windows {
		limits: posix.rlimit
		if !testing.expect(t, posix.getrlimit(.NOFILE, &limits) == .OK, "the descriptor limit was read") {
			return
		}
		if u64(limits.rlim_cur) < 1024 {
			if !testing.expectf(t, u64(limits.rlim_max) >= 1024, "the hard descriptor limit %v is below 1024", limits.rlim_max) {
				return
			}
			limits.rlim_cur = 1024
			if !testing.expect(t, posix.setrlimit(.NOFILE, &limits) == .OK, "the descriptor limit was raised") {
				return
			}
		}
	}

	pem := #load("../tests/testdata/credentials/rsa2048-valid.pem")
	store, loaded := certificate_from_pem(pem, #load("../tests/testdata/credentials/rsa2048.pem"), context.allocator)
	if !testing.expectf(t, loaded == nil, "credentials: %v", loaded) {
		return
	}
	defer testing.expect(t, certificate_destroy(store) == nil)
	roots: Cert_Pool
	if added, roots_error := cert_pool_parse(&roots, pem); !added || roots_error != nil {
		testing.expectf(t, false, "the trust roots did not load: %v", roots_error)
		return
	}
	defer cert_pool_destroy(&roots)
	pool: H3_Pool
	if !testing.expect(t, h3_pool_init(&pool, {}) == nil, "the HTTP/3 pool began") {
		return
	}
	defer {
		_ = h3_pool_destroy(&pool)
	}

	r: Runtime
	if !testing.expect(t, init(&r, {workers = 2, task_capacity = 512, io_capacity = 1024}) == nil, "the runtime began") {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := server_lockout_start(t, &r, {
		tls                   = Accept_TLS_Config{certificates = {store}, handshake_timeout = SERVER_LOCKOUT_OUT_OF_REACH},
		protocols             = {.HTTP1, .HTTP2, .HTTP3},
		max_handshakes        = 0,
		min_handshake_timeout = SERVER_LOCKOUT_OUT_OF_REACH,
	})
	defer {
		if run != nil {
			server_shutdown(&run.s, {})
			testing.expect(t, sync.sema_wait_with_timeout(&run.done, SERVER_LOCKOUT_GUARD), "the server retired")
			free(run)
		}
		testing.expect(t, wait_idle(&r) == nil)
		shutdown(&r)
		testing.expect(t, join(&r) == nil)
		testing.expect(t, destroy(&r) == nil)
	}
	if run == nil {
		return
	}

	silent := make([dynamic]net.TCP_Socket)
	defer {
		for socket in silent {
			net.close(socket)
		}
		delete(silent)
	}
	for _ in 0 ..< SERVER_DEFAULT_HANDSHAKES {
		socket, dial_error := net.dial_tcp(net.Endpoint{net.IP4_Loopback, run.port})
		if !testing.expectf(t, dial_error == nil, "dial: %v", dial_error) {
			return
		}
		append(&silent, socket)
	}
	if !testing.expectf(t, server_lockout_await(&run.s, SERVER_DEFAULT_HANDSHAKES, SERVER_LOCKOUT_GUARD), "the silent sockets hold %d slots", server_lockout_handshakes(&run.s)) {
		return
	}

	dial := Dial_Config {
		host = "127.0.0.1",
		port = run.port,
		tls  = Dial_TLS{server_name = "synthetic.invalid", root_cas = &roots},
	}
	h2, h2_answered := server_lockout_get(&r, run.port, {dial = dial, protocols = {.HTTP2}}, SERVER_LOCKOUT_GUARD)
	if testing.expect(t, h2_answered, "an HTTP/2 client was served while silent sockets held every slot") {
		testing.expect_value(t, h2, Protocol.HTTP2)
	}

	missing := SERVER_DEFAULT_HANDSHAKES - server_lockout_handshakes(&run.s)
	for _ in 0 ..< missing {
		socket, dial_error := net.dial_tcp(net.Endpoint{net.IP4_Loopback, run.port})
		if !testing.expectf(t, dial_error == nil, "dial: %v", dial_error) {
			return
		}
		append(&silent, socket)
	}
	if !testing.expectf(t, server_lockout_await(&run.s, SERVER_DEFAULT_HANDSHAKES, SERVER_LOCKOUT_GUARD), "the silent sockets hold %d slots again", server_lockout_handshakes(&run.s)) {
		return
	}
	h3, h3_answered := server_lockout_get(&r, run.port, {dial = dial, protocols = {.HTTP3}, h3_pool = &pool}, SERVER_LOCKOUT_GUARD)
	if testing.expect(t, h3_answered, "an HTTP/3 client was served while silent sockets held every slot") {
		testing.expect_value(t, h3, Protocol.HTTP3)
	}
	testing.expect_value(t, server_memory(&run.s).handshake_cuts, 0)

	for socket in silent {
		_ = net.set_blocking(socket, false)
	}
	closed := false
	began := time.tick_now()
	for !closed && time.tick_since(began) < SERVER_LOCKOUT_GUARD {
		for socket in silent {
			if server_lockout_closed(socket) {
				closed = true
				break
			}
		}
		if !closed {
			time.sleep(time.Millisecond)
		}
	}
	testing.expect(t, closed, "the server closed a silent socket")
}
