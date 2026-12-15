package tls

import "core:bytes"
import "core:crypto/aead"
import "core:crypto/x25519"
import "core:crypto/x509"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:testing"
import "core:time"

TCP_Test_Work :: struct {
	callback: proc(rawptr),
	data:     rawptr,
}

TCP_Test_Stream :: struct {
	work:                            [dynamic]TCP_Test_Work,
	at:                              int,
	input, output:                   [dynamic]u8,
	input_at:                        int,
	read, write:                     ^net.Async_Operation,
	// The pending read's deadline: past it, a read the input cannot answer
	// fails with Timeout, as a transport's does; one it can is answered.
	read_deadline:                   time.Tick,
	destination, source:             []u8,
	read_queued, hold_write, closed: bool,
	// The transport does not honor a read's deadline: a read waits for
	// input however long.
	ignore_deadline:                 bool,
	fragment, max_write:             int,
	read_error, write_error:         net.Network_Error,
	close_calls:                     int,
	// Reads submitted.
	reads:                           int,
	// The try_read shim (tcp_test_try): its calls, the octets it returned,
	// its readability waits and their cancels; the peer ended its side; the
	// octets that arrive right after a would-block, before the wait.
	try_calls, try_bytes:            int,
	waits, wait_cancels:             int,
	waiting, peer_ended:             bool,
	wait_done:                       proc(user: rawptr, error: net.Network_Error),
	wait_user:                       rawptr,
	wait_error:                      net.Network_Error,
	arrive_on_block:                 [dynamic]u8,
	// The shim's empty hint (Server_Async_Try_Read.empty), and a connection
	// the next try_read looks at from inside a direct call: whether it is
	// claimed (_direct), and what a nested direct read of it gets.
	empty_hint:                      bool,
	nested_on_try:                   ^Server_Async_Conn,
	nested_claimed:                  bool,
	nested_outcome:                  Server_Async_Direct,
	// The try_write shim: the most it takes a call (zero: all), whether it
	// takes nothing, the error it fails with, and its calls.
	try_write_max, try_writes:       int,
	try_write_block:                 bool,
	try_write_error:                 net.Network_Error,
	// The server's certificates, which the connection borrows.
	certificates:                    [1]^Certificate,
}

TCP_Test_Audit :: struct {
	backing:                                   mem.Allocator,
	calls, fail_at, delta, delta_at, error_at: int,
	error_with_grant, dirty, bad_free:         bool,
	live, peak, freed:                         int,
	pointers:                                  [16]rawptr,
	sizes:                                     [16]int,
}

TCP_Test_Result :: struct {
	calls, count: int,
	error:        net.Network_Error,
	detail:       Error,
}

tcp_test_allocate :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	a := cast(^TCP_Test_Audit)data
	#partial switch mode {
	case .Alloc:
		a.calls += 1
		if a.calls == a.fail_at {
			return nil, .Out_Of_Memory
		}
		delta := a.delta
		if a.delta_at != 0 && a.calls != a.delta_at {
			delta = 0
		}
		grant, e := a.backing.procedure(a.backing.data, mode, size + delta, alignment, nil, 0, loc)
		if e != nil {
			return grant, e
		}
		for &b in grant {b = 0xa5}
		found := false
		for i in 0 ..< 16 {
			if a.pointers[i] == nil {
				a.pointers[i], a.sizes[i] = raw_data(grant), len(grant)
				found = true
				break
			}
		}
		assert(found)
		a.live += len(grant)
		a.peak = max(a.peak, a.live)
		return grant, .Out_Of_Memory if a.error_with_grant || a.calls == a.error_at else .None
	case .Free:
		found := false
		for i in 0 ..< 16 {
			if a.pointers[i] == old && old != nil {
				found = true
				if old_size != a.sizes[i] {
					a.bad_free = true
				}
				a.dirty = a.dirty || !mem.check_zero_ptr(old, a.sizes[i])
				a.live -= a.sizes[i]
				a.freed += 1
				a.pointers[i], a.sizes[i] = nil, 0
				break
			}
		}
		if !found {
			a.bad_free = true
		}
		return a.backing.procedure(a.backing.data, mode, size, alignment, old, old_size, loc)
	case:
		return nil, .Mode_Not_Implemented
	}
}

tcp_test_schedule :: proc(data: rawptr, callback: proc(rawptr), argument: rawptr) {
	s := cast(^TCP_Test_Stream)data
	append(&s.work, TCP_Test_Work{callback, argument})
}

tcp_test_complete :: proc(data: rawptr) {
	op := cast(^net.Async_Operation)data
	op.pending, op._owner = false, nil
	op.callback(op)
}

tcp_test_receive :: proc(data: rawptr) {
	s := cast(^TCP_Test_Stream)data
	s.read_queued = false
	if s.read == nil {
		return
	}
	op := s.read
	n := min(len(s.destination), len(s.input) - s.input_at)
	if s.fragment > 0 {
		n = min(n, s.fragment)
	}
	copy(s.destination, s.input[s.input_at:s.input_at + n])
	s.input_at += n
	op.result.count = n
	if s.input_at == len(s.input) {
		op.result.err = s.read_error
	}
	s.read, s.destination = nil, nil
	tcp_test_complete(op)
}

tcp_test_wake :: proc(s: ^TCP_Test_Stream) {
	if s.waiting && (s.input_at < len(s.input) || s.peer_ended || s.wait_error != nil) {
		s.waiting = false
		tcp_test_schedule(s, tcp_test_readable, s)
	}

	if s.read != nil && !s.read_queued && (s.input_at < len(s.input) || s.read_error != nil) {
		s.read_queued = true
		tcp_test_schedule(s, tcp_test_receive, s)
	} else if s.read != nil && !s.read_queued && !s.ignore_deadline && s.read_deadline != {} && time.tick_diff(s.read_deadline, time.tick_now()) >= 0 {
		// Nothing to read past the deadline: the read times out.
		op := s.read
		s.read, s.destination = nil, nil
		op.result = {err = net.TCP_Recv_Error.Timeout}
		tcp_test_schedule(s, tcp_test_complete, op)
	}
}

tcp_test_send :: proc(s: ^TCP_Test_Stream) {
	op := s.write
	assert(op != nil)
	n := len(s.source)
	if s.max_write > 0 {
		n = min(n, s.max_write)
	}
	append(&s.output, ..s.source[:n])
	op.result = {
		count = n,
		err   = s.write_error,
	}
	s.write, s.source = nil, nil
	tcp_test_schedule(s, tcp_test_complete, op)
}

tcp_test_submit :: proc(
	data: rawptr,
	op: ^net.Async_Operation,
	kind: net.Async_Operation_Kind,
	buffer: []u8,
	deadline: time.Tick,
) -> net.Network_Error {
	s := cast(^TCP_Test_Stream)data
	op.kind, op.pending, op.result, op._owner = kind, true, {}, s
	switch kind {
	case .Read:
		assert(s.read == nil)
		s.reads += 1
		s.read, s.destination, s.read_deadline = op, buffer, deadline
		tcp_test_wake(s)
	case .Write:
		assert(s.write == nil)
		s.write, s.source = op, buffer
		if !s.hold_write {
			tcp_test_send(s)
		}
	case .Close:
		assert(s.read == nil && s.write == nil)
		s.close_calls += 1
		s.closed = true
		tcp_test_schedule(s, tcp_test_complete, op)
	}
	return {}
}

tcp_test_cancel :: proc(data: rawptr, op: ^net.Async_Operation) -> net.Network_Error {
	s := cast(^TCP_Test_Stream)data
	if op == s.read {
		s.read_error = net.Connection_Error.Cancelled
		tcp_test_wake(s)
	} else if op == s.write {
		s.max_write = 1
		s.write_error = net.Connection_Error.Cancelled
		tcp_test_send(s)
	}
	return {}
}

// The readability wait's end, from the schedule.
tcp_test_readable :: proc(data: rawptr) {
	s := cast(^TCP_Test_Stream)data
	error := s.wait_error
	s.wait_error = nil
	s.wait_done(s.wait_user, error)
}

tcp_test_try_read :: proc(
	user: rawptr,
	dst: []u8,
) -> (int, Server_Async_Try_Read_Result, net.Network_Error) {
	s := cast(^TCP_Test_Stream)user
	s.try_calls += 1
	if conn := s.nested_on_try; conn != nil {
		s.nested_on_try = nil
		s.nested_claimed = conn._direct
		nested: [8]u8
		_, s.nested_outcome, _ = server_async_read_direct(conn, nested[:])
	}
	if s.input_at < len(s.input) {
		n := min(len(dst), len(s.input) - s.input_at)
		if s.fragment > 0 {
			n = min(n, s.fragment)
		}
		copy(dst, s.input[s.input_at:s.input_at + n])
		s.input_at += n
		s.try_bytes += n
		return n, .Read, nil
	}
	if s.peer_ended {
		return 0, .End, nil
	}
	// What arrives now, after the would-block and before the wait, must
	// still end the wait.
	if len(s.arrive_on_block) > 0 {
		append(&s.input, ..s.arrive_on_block[:])
		clear(&s.arrive_on_block)
	}
	return 0, .Would_Block, nil
}

tcp_test_wait_readable :: proc(
	user: rawptr,
	deadline: time.Tick,
	done: proc(done_user: rawptr, error: net.Network_Error),
	done_user: rawptr,
) -> net.Network_Error {
	s := cast(^TCP_Test_Stream)user
	if s.waiting {
		return net.Connection_Error.Operation_Pending
	}
	s.waits += 1
	s.waiting, s.wait_done, s.wait_user = true, done, done_user
	tcp_test_wake(s)
	return nil
}

tcp_test_cancel_readable :: proc(user: rawptr) {
	s := cast(^TCP_Test_Stream)user
	s.waiting = false
	s.wait_cancels += 1
}

// A server config whose transport also reads at once and waits for
// readability (Server_Async_Try_Read), through the shim on stream.
tcp_test_try_config :: proc(stream: ^TCP_Test_Stream) -> Server_Async_Config {
	return {
		try_read = {
			read = tcp_test_try_read,
			wait = tcp_test_wait_readable,
			cancel = tcp_test_cancel_readable,
			empty = tcp_test_empty,
			user = stream,
		},
		try_write = { write = tcp_test_try_write, user = stream },
	}
}

tcp_test_try_write :: proc(
	user: rawptr,
	src: []u8,
) -> (int, Server_Async_Try_Write_Result, net.Network_Error) {
	s := cast(^TCP_Test_Stream)user
	s.try_writes += 1
	if s.try_write_error != nil {
		return 0, .Failed, s.try_write_error
	}
	if s.try_write_block {
		return 0, .Would_Block, nil
	}
	n := len(src)
	if s.try_write_max > 0 {
		n = min(n, s.try_write_max)
	}
	append(&s.output, ..src[:n])
	return n, .Wrote, nil
}

tcp_test_empty :: proc(user: rawptr) -> bool {
	return (cast(^TCP_Test_Stream)user).empty_hint
}

tcp_test_run :: proc(s: ^TCP_Test_Stream) {
	for s.at < len(s.work) {assert(s.at < 100000); w := s.work[s.at]; s.at += 1; w.callback(w.data)}
}

tcp_test_destroy :: proc(s: ^TCP_Test_Stream) {delete(s.work); delete(s.input); delete(s.output); delete(s.arrive_on_block)}

tcp_test_io :: proc(op: ^net.Async_Operation) {
	r := cast(^TCP_Test_Result)op.user_data
	r.calls += 1
	r.count = op.result.count
	r.error = op.result.err
}

tcp_test_handshake :: proc(op: ^Server_Async_Handshake_Operation) {
	r := cast(^TCP_Test_Result)op.user_data
	r.calls += 1
	r.error = op.err
	r.detail = op.result
}

tcp_test_op :: proc(r: ^TCP_Test_Result) -> net.Async_Operation {return {callback = tcp_test_io, user_data = r}}

tcp_test_init :: proc(
	t: ^testing.T,
	s: ^Server_Async_Conn,
	stream: ^TCP_Test_Stream,
	a: ^TCP_Test_Audit,
	store: ^Certificate,
	source := Server_Async_Config{},
) {
	config := source
	stream.certificates[0] = store
	config.certificates = stream.certificates[:]
	config.current_time = time.from_nanoseconds(1790000000 * 1000000000)
	testing.expect_value(
		t,
		engine_server_async_server(
			s,
			{data = stream, submit = tcp_test_submit, cancel = tcp_test_cancel},
			{data = stream, schedule = tcp_test_schedule},
			config,
			{tcp_test_allocate, a},
		),
		.None,
	)
}

tcp_test_clean :: proc(t: ^testing.T, s: ^Server_Async_Conn, a: ^TCP_Test_Audit) {
	testing.expect_value(t, a.live, 0)
	testing.expect(t, !a.dirty && !a.bad_free)
	testing.expect_value(t, server_async_stats(s).live_bytes, 0)
}

tcp_test_close :: proc(t: ^testing.T, s: ^Server_Async_Conn, stream: ^TCP_Test_Stream, a: ^TCP_Test_Audit) {
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	testing.expect_value(t, net.async_close(server_async_connection(s), &op), nil)
	testing.expect_value(t, r.calls, 0)
	tcp_test_run(stream)
	testing.expect_value(t, r.calls, 1)
	tcp_test_clean(t, s, a)
}

tcp_test_plain :: proc(stream: ^TCP_Test_Stream, kind: TLS_Content_Type, body: []u8) {
	header := record_header_encode({content_type = kind, legacy_version = LEGACY_TLS_1_2, length = u16(len(body))})
	append(&stream.input, ..header[:])
	append(&stream.input, ..body)
	tcp_test_wake(stream)
}

tcp_test_record :: proc(stream: ^TCP_Test_Stream, protection: ^Record_Protection, kind: TLS_Content_Type, body: []u8) {
	wire: [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8
	n, e := engine_record_seal(protection, wire[:], kind, body)
	assert(e == nil)
	append(&stream.input, ..wire[:n])
	tcp_test_wake(stream)
}

// engine_record_seal without protection_state_validate: a peer that ignores
// the rekey bound, as most TLS stacks do.
// With check_content false it also seals content the record layer refuses to
// send, such as more than 2^14 bytes.
tcp_test_record_past_limit :: proc(
	stream: ^TCP_Test_Stream,
	protection: ^Record_Protection,
	kind: TLS_Content_Type,
	body: []u8,
	check_content := true,
) {
	assert(protection.initialized && protection.failure == nil)
	assert(!check_content || protection_content_validate(kind, len(body)) == nil)
	wire: [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8
	inner_size := len(body) + 1
	encrypted_size := inner_size + GCM_TAG_SIZE
	wire_size := RECORD_HEADER_SIZE + encrypted_size
	header := record_header_encode(
		{content_type = .Application_Data, legacy_version = LEGACY_TLS_1_2, length = u16(encrypted_size)},
	)
	copy(wire[:RECORD_HEADER_SIZE], header[:])
	inner := wire[RECORD_HEADER_SIZE:][:inner_size]
	copy(inner, body)
	inner[len(body)] = u8(kind)
	nonce := protection_nonce(protection)
	aead.seal_ctx(
		&protection.ctx,
		inner,
		wire[RECORD_HEADER_SIZE + inner_size:wire_size],
		nonce[:],
		wire[:RECORD_HEADER_SIZE],
		inner,
	)
	protection.seq += 1
	append(&stream.input, ..wire[:wire_size])
	tcp_test_wake(stream)
}

// A separate client-side transcript/keys, using only emitted TLS records and
// the fixture's client key, constructs an actual Finished for driver tests.
tcp_test_establish :: proc(
	t: ^testing.T,
	s: ^Server_Async_Conn,
	stream: ^TCP_Test_Stream,
	a: ^TCP_Test_Audit,
	store: ^Certificate,
	bad_finished := false,
	// Offer early_data with a PSK the server does not know, and send early
	// (the client's 0-RTT records) right after the ClientHello.
	offer_early := false,
	early: []u8 = nil,
	// legacy_record_version of the record that carries the ClientHello.
	hello_version: u16 = 0x0303,
	config := Server_Async_Config{},
) -> (
	write: Record_Protection,
	read: Record_Protection,
	secrets: Application_Secrets,
) {
	tcp_test_init(t, s, stream, a, store, config)
	storage: [1024]u8
	hello, private := flight_test_hello(storage[:])
	if offer_early {
		hello, private = tcp_test_early_hello(storage[:])
	}
	hello_at := len(stream.input)
	tcp_test_plain(stream, .Handshake, hello)
	stream.input[hello_at + 1], stream.input[hello_at + 2] = u8(hello_version >> 8), u8(hello_version)
	append(&stream.input, ..early)
	result: TCP_Test_Result
	op := Server_Async_Handshake_Operation {
		callback  = tcp_test_handshake,
		user_data = &result,
	}
	testing.expect_value(t, engine_server_async_handshake(s, &op), nil)
	testing.expect_value(t, result.calls, 0)
	tcp_test_run(stream)
	testing.expect_value(t, result.calls, 0)
	if result.calls != 0 {
		return
	}
	assert(len(stream.output) > 5)
	size := 5 + (int(stream.output[3]) << 8 | int(stream.output[4]))
	sh := stream.output[5:size]
	key := private
	shared: [32]u8
	x25519.scalarmult(shared[:], key[:], sh[len(sh) - 32:])
	hs, e := handshake_secrets_derive(shared, hello, sh)
	assert(e == nil)
	transcript: Handshake_Transcript
	transcript_init(&transcript)
	transcript_update(&transcript, hello)
	transcript_update(&transcript, sh)
	server: Record_Protection
	record_protection_init(&server, hs.server_key, hs.server_iv)
	for at := size; at < len(stream.output); {
		n := 5 + (int(stream.output[at + 3]) << 8 | int(stream.output[at + 4]))
		plain: [MAX_CIPHERTEXT_SIZE]u8
		kind, body, error := engine_record_open(&server, plain[:], stream.output[at:at + n])
		assert(error == nil && kind == .Handshake)
		if at == size && offer_early {
			testing.expect(t, !tcp_test_extensions_carry(body, 42))
		}
		transcript_update(&transcript, body)
		at += n
	}
	secrets = application_secrets_derive(hs.handshake_secret, transcript_snapshot(&transcript))
	finished: [36]u8
	_, fe := finished_encode(finished[:], hs.client_traffic_secret, transcript_snapshot(&transcript))
	assert(fe == nil)
	client: Record_Protection
	record_protection_init(&client, hs.client_key, hs.client_iv)
	if bad_finished {
		finished[35] ~= 1
	}
	tcp_test_record(stream, &client, .Handshake, finished[:])
	tcp_test_run(stream)
	testing.expect_value(t, result.calls, 1)
	testing.expect_value(t, result.error, net.Network_Error(net.Connection_Error.Protocol_Failed) if bad_finished else nil)
	testing.expect_value(t, server_async_connection_state(s).handshake_complete, !bad_finished)
	testing.expect_value(t, server_async_stats(s).engine.live_bytes, 0)
	record_protection_init(&write, secrets.client_key, secrets.client_iv)
	record_protection_init(&read, secrets.server_key, secrets.server_iv)
	return
}

// flight_test_hello plus psk_key_exchange_modes, early_data and a PSK whose
// one-byte ticket no server knows: the handshake is a full one.
tcp_test_early_hello :: proc(dst: []u8) -> ([]u8, [32]u8) {
	private: [32]u8
	for &b, i in private[:] {b = u8(i + 1)}
	public: [32]u8
	x25519.scalarmult_basepoint(public[:], private[:])
	share := hello_test_share()
	copy(share[6:], public[:])
	base := hello_test_extensions(share[:])
	signatures := [4]u8{0, 2, 4, 1}
	modes := [2]u8{1, 1}
	psk := tcp_test_unknown_psk()
	extensions: [9]Hello_Test_Extension
	copy(extensions[:], base[:])
	extensions[5] = {50, signatures[:]}
	extensions[6] = {45, modes[:]}
	extensions[7] = {42, nil}
	extensions[8] = {41, psk[:]}
	return hello_test_wire(dst, extensions[:]), private
}

tcp_test_unknown_psk :: proc() -> [44]u8 {
	psk: [44]u8
	psk[0], psk[1], psk[2], psk[3], psk[4] = 0, 7, 0, 1, 'x'
	psk[9], psk[10], psk[11] = 0, 33, 32
	return psk
}

// Whether the first message of a decrypted flight (EncryptedExtensions)
// carries the extension kind.
tcp_test_extensions_carry :: proc(flight: []u8, kind: u16) -> bool {
	assert(len(flight) >= 6 && flight[0] == 8)
	end := 4 + (int(flight[1]) << 16 | int(flight[2]) << 8 | int(flight[3]))
	for at := 6; at + 4 <= end; at += 4 + int(hello_u16(flight, at + 2)) {
		if hello_u16(flight, at) == kind {
			return true
		}
	}
	return false
}

// 0-RTT application records of the given plaintext sizes, sealed under a key
// the server cannot derive; every byte of their plaintext is 0xee.
tcp_test_early_records :: proc(dst: ^[dynamic]u8, sizes: []int) {
	key: [16]u8
	iv: [12]u8
	for &b in key {b = 0x42}
	protection: Record_Protection
	record_protection_init(&protection, key, iv)
	body: [MAX_PLAINTEXT_SIZE]u8
	for &b in body {b = 0xee}
	for size in sizes {
		wire: [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8
		n, e := engine_record_seal(&protection, wire[:], .Application_Data, body[:size])
		assert(e == nil)
		append(dst, ..wire[:n])
	}
}

@(test)
server_async_initialization_size_and_deferred_close :: proc(t: ^testing.T) {
	fmt.printf(
		"async server owner=%d keys=%d record wire=%d default budget=%d\n",
		size_of(Server_Async_Conn),
		size_of(Server_Async_Keys),
		RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE,
		SERVER_ASYNC_MAX_OWNED_BYTES,
	)
	testing.expect(t, size_of(Server_Async_Conn) <= 4096)
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	for config in ([]Server_Async_Config {
			{parameters = {mode = .QUIC}},
			{handshake_timeout = -1},
			{max_owned_bytes = 1023},
			{max_handshake_records = 65537},
			{parameters = {next_protos = []string{"x", "x"}}},
			// Records half set: a buffer would go back to the wrong place.
			{records = {take = records_test_take}},
			{records = {give = records_test_give}},
		}) {
		c := config
		c.certificates = {store}
		testing.expect_value(
			t,
			engine_server_async_server(
				&s,
				{data = &stream, submit = tcp_test_submit, cancel = tcp_test_cancel},
				{data = &stream, schedule = tcp_test_schedule},
				c,
				{tcp_test_allocate, &a},
			),
			.Invalid_Config,
		)
		testing.expect(t, s._self == nil)
	}
	tcp_test_init(t, &s, &stream, &a, store)
	testing.expect_value(t, a.calls, 0)
	alias := s
	testing.expect(t, server_async_connection(&alias).submit == nil)
	tcp_test_close(t, &s, &stream, &a)
	testing.expect_value(t, a.calls, 0)
}

@(test)
server_async_authenticated_records_buffering_and_overlap :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream := TCP_Test_Stream {
		fragment = 1,
	}
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store)
	ss, _ := certificate_stats(store)
	testing.expect_value(t, ss.active_leases, 0)
	input: [40000]u8
	for &b, i in input[:] {b = u8(i)}
	read_result, write_result: TCP_Test_Result
	rop, wop := tcp_test_op(&read_result), tcp_test_op(&write_result)
	buffer: [3]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &rop, buffer[:]), nil)
	testing.expect_value(t, net.async_write(server_async_connection(&s), &wop, input[:]), nil)
	start := len(stream.output)
	tcp_test_record(&stream, &peer, .Application_Data, []u8{1, 2, 3, 4, 5})
	tcp_test_run(&stream)
	testing.expect_value(t, read_result.calls, 1)
	testing.expect_value(t, buffer, [3]u8{1, 2, 3})
	testing.expect_value(t, write_result.calls, 1)
	testing.expect_value(t, write_result.count, 40000)
	copied := 0
	for at := start; at < len(stream.output); {
		n := 5 + (int(stream.output[at + 3]) << 8 | int(stream.output[at + 4]))
		plain: [MAX_CIPHERTEXT_SIZE]u8
		kind, body, e := engine_record_open(&receiver, plain[:], stream.output[at:at + n])
		testing.expect_value(t, e, nil)
		testing.expect_value(t, kind, .Application_Data)
		testing.expect_value(t, string(body), string(input[copied:copied + len(body)]))
		copied += len(body)
		at += n
	}
	testing.expect_value(t, copied, 40000)
	testing.expect_value(t, net.async_read(server_async_connection(&s), &rop, buffer[:]), nil)
	testing.expect_value(t, read_result.calls, 1)
	tcp_test_run(&stream)
	testing.expect_value(t, read_result.calls, 2)
	testing.expect_value(t, read_result.count, 2)
	testing.expect_value(t, string(buffer[:2]), "\x04\x05")
	tcp_test_close(t, &s, &stream, &a)
}

@(test)
server_async_partial_record_cancel_timeout_and_resume :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 3 {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store)
		wire: [128]u8
		n, e := engine_record_seal(&peer, wire[:], .Application_Data, []u8{7, 8, 9})
		assert(e == nil)
		prefix := 3 if mode == 0 else 9
		append(&stream.input, ..wire[:prefix])
		r: TCP_Test_Result
		op := tcp_test_op(&r)
		buffer: [3]u8
		net.async_read(server_async_connection(&s), &op, buffer[:])
		tcp_test_run(&stream)
		if mode == 2 {
			stream.read_error = net.TCP_Recv_Error.Timeout
			tcp_test_wake(&stream)
		} else {
			net.async_cancel(server_async_connection(&s), &op)
		}
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, 1)
		testing.expect_value(t, r.error, net.Network_Error(net.TCP_Recv_Error.Timeout) if mode == 2 else net.Network_Error(net.Connection_Error.Cancelled))
		stream.read_error = {}
		append(&stream.input, ..wire[prefix:n])
		tcp_test_wake(&stream)
		net.async_read(server_async_connection(&s), &op, buffer[:])
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, 2)
		testing.expect_value(t, r.error, nil)
		testing.expect_value(t, buffer, [3]u8{7, 8, 9})
		tcp_test_close(t, &s, &stream, &a)
	}
}

// network_error_is matches the variant and the value: the same name in
// another variant (a send's Timeout against a receive's) is not a match, and
// nil matches nothing.
@(test)
network_error_is_matches_variant_and_value :: proc(t: ^testing.T) {
	e: net.Network_Error = net.TCP_Send_Error.Timeout
	testing.expect(t, network_error_is(e, net.TCP_Send_Error.Timeout))
	testing.expect(t, !network_error_is(e, net.TCP_Recv_Error.Timeout))
	testing.expect(t, !network_error_is(e, net.TCP_Send_Error.Connection_Closed))
	testing.expect(t, !network_error_is(net.Network_Error(nil), net.TCP_Send_Error.Timeout))
	e = net.Connection_Error.Cancelled
	testing.expect(t, network_error_is(e, net.Connection_Error.Cancelled))
	testing.expect(t, !network_error_is(e, net.Connection_Error.Peer_Closed))
}

// A write the transport took only in part is terminal for the write
// direction (modes 0 and 1). A whole record that reports the cancellation or
// the send timeout it raced is sent (modes 2 and 3); any other error, a
// receive timeout included, is not (mode 4).
@(test)
server_async_partial_write_is_terminal_and_full_record_wins :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 5 {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		tcp_test_establish(t, &s, &stream, &a, store)
		stream.write_error = net.Connection_Error.Cancelled
		if mode < 2 {
			stream.max_write = 3
		}
		switch mode {
		case 1:
			stream.write_error = {}
		case 3:
			stream.write_error = net.TCP_Send_Error.Timeout
		case 4:
			stream.write_error = net.TCP_Recv_Error.Timeout
		}
		r: TCP_Test_Result
		op := tcp_test_op(&r)
		net.async_write(server_async_connection(&s), &op, []u8{1, 2, 3})
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, 1)
		if mode == 4 {
			testing.expect_value(t, r.error, net.Network_Error(net.TCP_Recv_Error.Timeout))
			testing.expect(t, !stream.closed)
		} else if mode < 2 {
			// Terminal for the write direction only: the transport stays
			// open for reads and later writes fail at once.
			testing.expect(t, r.error != nil)
			testing.expect_value(t, r.count, 0)
			testing.expect(t, !stream.closed)
			testing.expect_value(t, net.async_write(server_async_connection(&s), &op, []u8{4}), r.error)
			_, lost := engine_server_async_failure(&s).(net.Network_Error)
			testing.expectf(t, lost, "the failure is the transport's: %v", engine_server_async_failure(&s))
		} else {
			testing.expect_value(t, r.error, nil)
			testing.expect_value(t, r.count, 3)
		}
		stream.write_error = {}
		stream.max_write = 0
		tcp_test_close(t, &s, &stream, &a)
	}
}

// The response stalls in a held record and is cancelled partway; the client's
// next request and its close_notify still reach the reader, and close sends
// nothing more.
@(test)
server_async_torn_write_keeps_reading :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store)
	api := server_async_connection(&s)
	stream.hold_write = true

	written, read: TCP_Test_Result
	wop, rop := tcp_test_op(&written), tcp_test_op(&read)
	buffer: [16]u8
	testing.expect_value(t, net.async_write(api, &wop, []u8{1, 2, 3}), nil)
	testing.expect_value(t, net.async_read(api, &rop, buffer[:]), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, net.async_cancel(api, &wop), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, written.calls, 1)
	testing.expect_value(t, written.error, net.Network_Error(net.Connection_Error.Cancelled))
	testing.expect_value(t, read.calls, 0)
	sent := len(stream.output)

	tcp_test_record(&stream, &peer, .Application_Data, []u8{7, 8, 9})
	tcp_test_record(&stream, &peer, .Alert, []u8{1, 0})
	tcp_test_run(&stream)
	testing.expect_value(t, read.calls, 1)
	testing.expect_value(t, read.error, nil)
	testing.expect_value(t, string(buffer[:read.count]), "\x07\x08\x09")
	testing.expect_value(t, net.async_read(api, &rop, buffer[:]), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, read.calls, 2)
	testing.expect_value(t, read.error, net.Network_Error(net.Connection_Error.Peer_Closed))

	testing.expect_value(t, net.async_write(api, &wop, []u8{4}), net.Connection_Error.Cancelled)
	testing.expect_value(t, engine_server_async_key_update(&s), net.Connection_Error.Cancelled)
	stream.hold_write = false
	stream.write_error, stream.max_write = {}, 0
	tcp_test_close(t, &s, &stream, &a)
	testing.expect_value(t, len(stream.output), sent)
}

@(test)
server_async_key_update_role_order_and_boundaries :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, receiver, secrets := tcp_test_establish(t, &s, &stream, &a, store)
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [4]u8
	net.async_read(server_async_connection(&s), &op, buffer[:])
	at := len(stream.output)
	tcp_test_record(&stream, &peer, .Handshake, []u8{24, 0})
	tcp_test_record(&stream, &peer, .Handshake, []u8{0, 1, 1})
	new_read := traffic_secret_update(secrets.client_traffic_secret)
	key, iv := traffic_key_iv(new_read)
	record_protection_init(&peer, key, iv)
	tcp_test_record(&stream, &peer, .Application_Data, []u8{9, 8, 7, 6})
	tcp_test_run(&stream)
	testing.expect_value(t, r.error, nil)
	testing.expect_value(t, buffer, [4]u8{9, 8, 7, 6})
	plain: [128]u8
	kind, body, e := engine_record_open(&receiver, plain[:], stream.output[at:])
	testing.expect_value(t, e, nil)
	testing.expect_value(t, kind, .Handshake)
	testing.expect_value(t, string(body), "\x18\x00\x00\x01\x00")
	updated := traffic_secret_update(secrets.server_traffic_secret)
	key, iv = traffic_key_iv(updated)
	record_protection_init(&receiver, key, iv)
	at = len(stream.output)
	testing.expect_value(t, engine_server_async_key_update(&s, true), nil)
	tcp_test_run(&stream)
	kind, body, e = engine_record_open(&receiver, plain[:], stream.output[at:])
	testing.expect_value(t, e, nil)
	testing.expect_value(t, string(body), "\x18\x00\x00\x01\x01")
	testing.expect_value(t, server_async_stats(&s).sent_key_updates, 2)
	testing.expect_value(t, server_async_stats(&s).received_key_updates, 1)
	tcp_test_close(t, &s, &stream, &a)
}

// The rekey bound binds the sender (RFC 8446 section 5.5). A peer that keeps
// its key past it is still accepted until the abort bound.
@(test)
server_async_peer_records_past_the_rekey_bound_are_accepted :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store)
	server_async_keys(&s).read.seq = AEAD_REKEY_SEQ[.AES_GCM_128] - 1
	peer.seq = AEAD_REKEY_SEQ[.AES_GCM_128] - 1
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [4]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_record_past_limit(&stream, &peer, .Application_Data, []u8{1, 2})
	tcp_test_record_past_limit(&stream, &peer, .Application_Data, []u8{3, 4})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, nil)
	testing.expect_value(t, string(buffer[:r.count]), "\x01\x02\x03\x04")
	testing.expect_value(t, server_async_keys(&s).read.seq, AEAD_REKEY_SEQ[.AES_GCM_128] + 1)
	tcp_test_close(t, &s, &stream, &a)
}

// Most TLS stacks never rekey on their own, so the server asks the peer to
// once the peer's key reaches the rekey bound.
@(test)
server_async_asks_the_peer_to_rekey_at_the_bound :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store)
	server_async_keys(&s).read.seq = AEAD_REKEY_SEQ[.AES_GCM_128] - 1
	peer.seq = AEAD_REKEY_SEQ[.AES_GCM_128] - 1
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [4]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	at := len(stream.output)
	tcp_test_record(&stream, &peer, .Application_Data, []u8{5, 6})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, nil)
	testing.expect_value(t, string(buffer[:r.count]), "\x05\x06")
	testing.expect(t, len(stream.output) > at, "no KeyUpdate sent")
	plain: [128]u8
	kind, body, e := engine_record_open(&receiver, plain[:], stream.output[at:])
	testing.expect_value(t, e, nil)
	testing.expect_value(t, kind, .Handshake)
	testing.expect_value(t, string(body), "\x18\x00\x00\x01\x01")
	testing.expect_value(t, server_async_stats(&s).sent_key_updates, 1)
	tcp_test_close(t, &s, &stream, &a)
}

// close_notify erases the peer's read key. The cleared key must not look like
// one at its rekey bound: a KeyUpdate sent to a peer that has closed, and
// often already shut its socket, makes it reset the connection, and the
// server's own close_notify then fails.
@(test)
server_async_sends_nothing_after_the_peer_closes :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store)
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [4]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	at := len(stream.output)
	tcp_test_record(&stream, &peer, .Alert, []u8{1, 0})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Peer_Closed))
	testing.expect_value(t, len(stream.output), at)
	testing.expect_value(t, server_async_stats(&s).sent_key_updates, 0)

	// Close sends exactly one record: the server's close_notify.
	tcp_test_close(t, &s, &stream, &a)
	testing.expect(t, len(stream.output) > at, "no close_notify sent")
	plain: [128]u8
	kind, body, e := engine_record_open(&receiver, plain[:], stream.output[at:])
	testing.expect_value(t, e, nil)
	testing.expect_value(t, kind, .Alert)
	testing.expect_value(t, string(body), "\x01\x00")
	size := 5 + (int(stream.output[at + 3]) << 8 | int(stream.output[at + 4]))
	testing.expect_value(t, len(stream.output), at + size)
}

@(test)
server_async_protocol_truncation_close_and_post_handshake_failure :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 5 {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store)
		r: TCP_Test_Result
		op := tcp_test_op(&r)
		buffer: [4]u8
		net.async_read(server_async_connection(&s), &op, buffer[:])
		if mode == 0 {
			stream.read_error = net.Connection_Error.Peer_Closed
			tcp_test_wake(&stream)
		}
		if mode == 1 {
			tcp_test_record(&stream, &peer, .Alert, []u8{1, 0})
		}
		if mode == 2 {
			tcp_test_record(&stream, &peer, .Handshake, []u8{4, 0, 0, 1, 0})
		}
		if mode == 3 {
			tcp_test_record(&stream, &peer, .Handshake, []u8{24, 0, 0, 1, 2})
		}
		if mode == 4 {
			tcp_test_record(&stream, &peer, .Application_Data, []u8{1})
			stream.input[len(stream.input) - 1] ~= 1
		}
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, 1)
		testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Peer_Closed) if mode == 1 else net.Network_Error(net.Connection_Error.Protocol_Failed))
		if mode != 1 {
			tcp_test_clean(t, &s, &a)
		}
		tcp_test_close(t, &s, &stream, &a)
	}
}

@(test)
server_async_allocation_failure_and_handshake_cancel :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for point in 1 ..= 6 {
		for fault in 0 ..< 4 {
			stream: TCP_Test_Stream
			defer tcp_test_destroy(&stream)
			a := TCP_Test_Audit {
				backing = context.allocator,
			}
			s: Server_Async_Conn
			if fault == 0 {
				a.fail_at = point
			} else if fault < 3 {
				a.delta_at = point
				a.delta = -1 if fault == 1 else 17
			} else {
				a.error_at = point
			}
			tcp_test_init(t, &s, &stream, &a, store)
			storage: [1024]u8
			hello, _ := flight_test_hello(storage[:])
			tcp_test_plain(&stream, .Handshake, hello)
			r: TCP_Test_Result
			op := Server_Async_Handshake_Operation {
				callback  = tcp_test_handshake,
				user_data = &r,
			}
			engine_server_async_handshake(&s, &op)
			tcp_test_run(&stream)
			if point == 6 && r.calls == 0 {
				secret: [32]u8
				copy(secret[:], s._engine._flight.client_handshake_secret[:32])
				key, iv := traffic_key_iv(secret)
				client: Record_Protection
				record_protection_init(&client, key, iv)
				bad: [36]u8
				tcp_test_record(&stream, &client, .Handshake, bad[:])
				tcp_test_run(&stream)
			}
			testing.expect_value(t, r.calls, 1)
			testing.expect(t, r.error != nil)
			tcp_test_clean(t, &s, &a)
			ss, _ := certificate_stats(store)
			testing.expect_value(t, ss.active_leases, 0)
			tcp_test_close(t, &s, &stream, &a)
		}
	}
}

@(test)
server_async_handshake_policy_budget_deadline_and_bad_finished :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 7 {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		config: Server_Async_Config
		if mode == 0 {
			config.max_owned_bytes = 1024
		}
		if mode == 1 {
			config.max_handshake_records = 1
		}
		tcp_test_init(t, &s, &stream, &a, store, config)
		storage: [1024]u8
		hello, _ := flight_test_hello(storage[:])
		if mode == 1 {
			tcp_test_plain(&stream, .Handshake, hello[:20])
			tcp_test_plain(&stream, .Handshake, hello[20:])
		} else if mode < 3 {
			tcp_test_plain(&stream, .Handshake, hello)
		}
		if mode == 3 {
			append(&stream.input, ..([]u8{22, 3, 3, 255, 255}))
		}
		if mode == 4 {
			tcp_test_plain(&stream, .Change_Cipher_Spec, []u8{1})
		}
		if mode == 5 {
			tcp_test_plain(&stream, .Handshake, []u8{2, 0, 0, 0})
		}
		r: TCP_Test_Result
		op := Server_Async_Handshake_Operation {
			callback  = tcp_test_handshake,
			user_data = &r,
		}
		deadline := time.Time{}
		if mode == 2 {
			deadline = time.time_add(time.now(), -time.Second)
		}
		engine_server_async_handshake(&s, &op, deadline)
		tcp_test_run(&stream)
		if mode == 6 {
			testing.expect_value(t, engine_server_async_cancel_handshake(&s), nil)
			tcp_test_run(&stream)
		}
		testing.expect_value(t, r.calls, 1)
		testing.expect(t, r.error != nil)
		if mode == 2 {
			testing.expect_value(t, r.error, net.Network_Error(net.TCP_Recv_Error.Timeout))
		}
		if mode == 3 {
			testing.expect_value(t, server_async_stats(&s).engine.allocation_attempts, 0)
			testing.expect_value(t, a.calls, 1)
			testing.expect_value(t, string(stream.output[:]), "\x15\x03\x03\x00\x02\x02\x16")
		}
		tcp_test_clean(t, &s, &a)
		tcp_test_close(t, &s, &stream, &a)
	}
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	_, reader, _ := tcp_test_establish(t, &s, &stream, &a, store, true)
	plain: [64]u8
	kind, body, error := engine_record_open(&reader, plain[:], stream.output[len(stream.output) - 24:])
	testing.expect_value(t, error, nil)
	testing.expect_value(t, kind, .Alert)
	testing.expect_value(t, string(body), "\x02\x33")
	testing.expect_value(t, engine_server_async_failure(&s), Error(Server_Handshake_Error.Finished_Failed))
	tcp_test_clean(t, &s, &a)
	tcp_test_close(t, &s, &stream, &a)
}

TCP_Test_Free :: struct {
	result: TCP_Test_Result,
	owner:  ^Server_Async_Conn,
}

tcp_test_free_close :: proc(op: ^net.Async_Operation) {
	state := cast(^TCP_Test_Free)op.user_data
	state.result.calls += 1
	state.result.error = op.result.err
	assert(server_async_stats(state.owner).live_bytes == 0)
	free(state.owner)
	state.owner = nil
}

@(test)
server_async_pending_close_callback_can_free_owner :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for established in ([]bool{true, false}) {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s := new(Server_Async_Conn)
		if established {
			tcp_test_establish(t, s, &stream, &a, store)
		} else {
			tcp_test_init(t, s, &stream, &a, store)
		}
		hr: TCP_Test_Result
		hs := Server_Async_Handshake_Operation {
			callback  = tcp_test_handshake,
			user_data = &hr,
		}
		r, w: TCP_Test_Result
		rop, wop := tcp_test_op(&r), tcp_test_op(&w)
		buffer: [8]u8
		if established {
			net.async_read(server_async_connection(s), &rop, buffer[:])
			stream.hold_write = true
			net.async_write(server_async_connection(s), &wop, []u8{1, 2, 3, 4})
		} else {
			engine_server_async_handshake(s, &hs)
		}
		tcp_test_run(&stream)
		state := TCP_Test_Free {
			owner = s,
		}
		op := net.Async_Operation {
			callback  = tcp_test_free_close,
			user_data = &state,
		}
		net.async_close(server_async_connection(s), &op)
		tcp_test_run(&stream)
		testing.expect_value(t, state.result.calls, 1)
		testing.expect(t, state.owner == nil)
		testing.expect_value(t, a.live, 0)
		testing.expect(t, !a.dirty && !a.bad_free)
		if established {
			testing.expect_value(t, r.calls, 1)
			testing.expect_value(t, w.calls, 1)
		} else {
			testing.expect_value(t, hr.calls, 1)
		}
	}
}

@(test)
server_async_key_usage_reservation_and_control_caps :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 3 {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		peer, receiver, secrets := tcp_test_establish(t, &s, &stream, &a, store)
		r: TCP_Test_Result
		op := tcp_test_op(&r)
		buffer: [8]u8
		if mode == 0 {
			server_async_keys(&s).write.seq = AEAD_REKEY_SEQ[.AES_GCM_128] - 1
			receiver.seq = AEAD_REKEY_SEQ[.AES_GCM_128] - 1
			at := len(stream.output)
			net.async_write(server_async_connection(&s), &op, []u8{9, 8})
			tcp_test_run(&stream)
			testing.expect_value(t, r.error, nil)
			first := 5 + (int(stream.output[at + 3]) << 8 | int(stream.output[at + 4]))
			plain: [128]u8
			kind, body, e := engine_record_open(&receiver, plain[:], stream.output[at:at + first])
			testing.expect_value(t, e, nil)
			testing.expect_value(t, kind, .Handshake)
			testing.expect_value(t, string(body), "\x18\x00\x00\x01\x00")
			secret := traffic_secret_update(secrets.server_traffic_secret)
			key, iv := traffic_key_iv(secret)
			record_protection_init(&receiver, key, iv)
			kind, body, e = engine_record_open(&receiver, plain[:], stream.output[at + first:])
			testing.expect_value(t, e, nil)
			testing.expect_value(t, kind, .Application_Data)
			testing.expect_value(t, string(body), "\x09\x08")
		} else {
			net.async_read(server_async_connection(&s), &op, buffer[:])
			if mode == 1 {
				tcp_test_record(&stream, &peer, .Handshake, []u8{24, 0, 0, 1, 0, 24, 0, 0, 1, 0})
			} else {
				s._non_application_records = MAX_NON_APPLICATION_RECORDS
				tcp_test_record(&stream, &peer, .Application_Data, nil)
			}
			tcp_test_run(&stream)
			testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Protocol_Failed))
		}
		tcp_test_close(t, &s, &stream, &a)
	}
}

@(test)
server_async_maximum_retry_budget_is_charged_and_erased :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	first, second: [65536]u8
	ch1 := retry_test_hello(first[:], .Secp256r1, false)
	retry_test_pad(first[:], ch1)
	ch2 := retry_test_hello(second[:], .Secp256r1, true)
	retry_test_pad(second[:], ch2)
	for limited in ([]bool{false, true}) {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		config: Server_Async_Config
		if limited {
			config.max_owned_bytes = 166409
		}
		tcp_test_init(t, &s, &stream, &a, store, config)
		for at := 0;
		    at < len(first);
		    at += MAX_PLAINTEXT_SIZE {tcp_test_plain(&stream, .Handshake, first[at:at + MAX_PLAINTEXT_SIZE])}
		r: TCP_Test_Result
		op := Server_Async_Handshake_Operation {
			callback  = tcp_test_handshake,
			user_data = &r,
		}
		engine_server_async_handshake(&s, &op)
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, 0)
		for at := 0;
		    at < len(second);
		    at += MAX_PLAINTEXT_SIZE {tcp_test_plain(&stream, .Handshake, second[at:at + MAX_PLAINTEXT_SIZE])}
		tcp_test_run(&stream)
		if limited {
			testing.expect_value(t, r.calls, 1)
			testing.expect(t, r.error != nil)
			testing.expect(t, server_async_stats(&s).peak_bytes <= 166409)
		} else {
			testing.expect_value(t, server_async_stats(&s).peak_bytes, 166410)
			fmt.printf(
				"async server max retry+record buffers=%d accepted bytes; owner=%d\n",
				server_async_stats(&s).peak_bytes,
				size_of(s),
			)
			engine_server_async_cancel_handshake(&s)
			tcp_test_run(&stream)
		}
		tcp_test_clean(t, &s, &a)
		tcp_test_close(t, &s, &stream, &a)
	}
}

// Abandon must release what a completed close releases, with the transport and
// the executor unusable: a submission or a scheduled callback fails the test.
tcp_test_expect_abandoned :: proc(
	t: ^testing.T,
	s: ^Server_Async_Conn,
	stream: ^TCP_Test_Stream,
	a: ^TCP_Test_Audit,
	store: ^Certificate,
) {
	submitted, scheduled := stream.close_calls, len(stream.work)
	engine_server_async_abandon(s)
	tcp_test_clean(t, s, a)
	leases, _ := certificate_stats(store)
	testing.expect_value(t, leases.active_leases, 0)
	testing.expect_value(t, s._phase, Server_Async_Phase.Closed)
	testing.expect(t, !server_async_connection_state(s).handshake_complete)
	testing.expect(t, !s._rx.pending && !s._tx.pending && !s._shutdown.pending)

	// Refused without reaching the transport or the executor, close included.
	late: TCP_Test_Result
	op := tcp_test_op(&late)
	buffer: [8]u8
	api := server_async_connection(s)
	testing.expect(t, net.async_read(api, &op, buffer[:]) == net.Connection_Error.Closed)
	testing.expect(t, net.async_write(api, &op, buffer[:]) == net.Connection_Error.Closed)
	testing.expect(t, net.async_close(api, &op) == net.Connection_Error.Closed)
	handshake := Server_Async_Handshake_Operation {
		callback  = tcp_test_handshake,
		user_data = &late,
	}
	testing.expect(t, engine_server_async_handshake(s, &handshake) == net.Connection_Error.Closed)
	testing.expect(t, engine_server_async_key_update(s) == net.Connection_Error.Invalid_Connection)
	testing.expect(t, !op.pending && !handshake.pending)
	testing.expect_value(t, late.calls, 0)

	// Again, and a pump the dead executor still held, change nothing.
	engine_server_async_abandon(s)
	server_async_pump(s)
	tcp_test_clean(t, s, a)
	testing.expect_value(t, stream.close_calls, submitted)
	testing.expect_value(t, len(stream.work), scheduled)
}

@(test)
server_async_abandon_releases_a_handshake_without_transport_or_callbacks :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn

	// Nothing to release before initialization.
	engine_server_async_abandon(nil)
	engine_server_async_abandon(&s)
	testing.expect(t, s._self == nil)

	tcp_test_init(t, &s, &stream, &a, store)
	storage: [1024]u8
	hello, _ := flight_test_hello(storage[:])
	tcp_test_plain(&stream, .Handshake, hello)
	result: TCP_Test_Result
	op := Server_Async_Handshake_Operation {
		callback  = tcp_test_handshake,
		user_data = &result,
	}
	testing.expect_value(t, engine_server_async_handshake(&s, &op), nil)
	tcp_test_run(&stream)

	// The server flight is out and the connection waits for the client's
	// Finished, holding handshake state, keys and record buffers.
	testing.expect_value(t, result.calls, 0)
	testing.expect(t, op.pending && s._rx.pending && a.live > 0)
	testing.expect_value(t, s._phase, Server_Async_Phase.Handshaking)
	tcp_test_expect_abandoned(t, &s, &stream, &a, store)
	testing.expect_value(t, result.calls, 0)
	testing.expect(t, !op.pending)
	testing.expect(t, op.err == net.Connection_Error.Closed)
}

@(test)
server_async_abandon_releases_an_established_connection_and_drops_its_operations :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	tcp_test_establish(t, &s, &stream, &a, store)

	// A read waiting for a record, a write stuck in the transport and a close
	// behind them: the state a failed transport leaves.
	read_result, write_result, close_result: TCP_Test_Result
	rop, wop, cop := tcp_test_op(&read_result), tcp_test_op(&write_result), tcp_test_op(&close_result)
	input, output: [64]u8
	stream.hold_write = true
	api := server_async_connection(&s)
	testing.expect_value(t, net.async_read(api, &rop, input[:]), nil)
	testing.expect_value(t, net.async_write(api, &wop, output[:]), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, net.async_close(api, &cop), nil)
	testing.expect(t, rop.pending && wop.pending && cop.pending)
	testing.expect(t, s._rx.pending && s._tx.pending && a.live > 0)

	tcp_test_expect_abandoned(t, &s, &stream, &a, store)
	testing.expect_value(t, read_result.calls + write_result.calls + close_result.calls, 0)
	testing.expect(t, !rop.pending && !wop.pending && !cop.pending)
	testing.expect(t, rop._owner == nil && wop._owner == nil && cop._owner == nil)
	testing.expect(t, cop.result.err == net.Connection_Error.Closed)
	testing.expect_value(t, stream.close_calls, 0)
}

@(test)
server_async_abandon_after_a_completed_close_changes_nothing :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	tcp_test_establish(t, &s, &stream, &a, store)
	tcp_test_close(t, &s, &stream, &a)
	freed := a.freed
	engine_server_async_abandon(&s)
	testing.expect_value(t, a.freed, freed)
	tcp_test_clean(t, &s, &a)
}

// RFC 8446 section 4.2.10: a server that does not accept 0-RTT omits early_data
// from EncryptedExtensions and skips the records it cannot decrypt with the
// handshake key, up to SERVER_SKIPPED_EARLY_DATA_MAX bytes. None of their
// plaintext reaches the application, and the handshake completes.
@(test)
server_async_skips_early_data_it_does_not_accept :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	early: [dynamic]u8
	defer delete(early)
	// Exactly the bound: the last skipped byte is still allowed.
	tcp_test_early_records(&early, []int{16000, 383, 1})
	s: Server_Async_Conn
	writer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, offer_early = true, early = early[:])
	testing.expect(t, server_async_connection_state(&s).handshake_complete)
	if !server_async_connection_state(&s).handshake_complete {
		return
	}
	testing.expect(t, !server_async_connection_state(&s).resumed)
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [64]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_record(&stream, &writer, .Application_Data, transmute([]u8)string("after"))
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, nil)
	testing.expect_value(t, string(buffer[:r.count]), "after")
	tcp_test_close(t, &s, &stream, &a)
}

// Tickets whose early_data only an HTTP/3 binding completes (no profile, no
// compatible) are taken: the handshake gets them without early_data.
@(test)
server_async_takes_tickets_without_their_early_data :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	keys: Server_Ticket_Keys
	testing.expect_value(t, engine_server_ticket_keys_init(&keys, time.Hour), .None)
	defer server_ticket_keys_close(&keys)
	replay: Anti_Replay
	testing.expect_value(t, engine_anti_replay_init(&replay, 8), .None)
	defer anti_replay_close(&replay)
	early := Server_Early_Data_Config {
		replay  = &replay,
		max_age = 10 * time.Second,
	}
	tickets := Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &early,
	}
	s: Server_Async_Conn
	tcp_test_init(t, &s, &stream, &a, store, {handshake = {tickets = &tickets}})
	if s._self == nil {
		return
	}
	taken := s._engine._config.tickets
	testing.expect(t, taken != nil && taken != &tickets)
	testing.expect(t, taken.keys == &keys)
	testing.expect_value(t, taken.lifetime, time.Hour)
	testing.expect_value(t, taken.policy_epoch, 1)
	testing.expect(t, taken.early_data == nil)
	testing.expect(t, tickets.early_data == &early)
	tcp_test_close(t, &s, &stream, &a)
}

// Past the bound, the records that fail to decrypt end the handshake with
// bad_record_mac; one byte over is enough.
@(test)
server_async_early_data_past_the_skip_bound_is_bad_record_mac :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	tcp_test_init(t, &s, &stream, &a, store)
	storage: [1024]u8
	hello, _ := tcp_test_early_hello(storage[:])
	tcp_test_plain(&stream, .Handshake, hello)
	tcp_test_early_records(&stream.input, []int{16000, 385})
	r: TCP_Test_Result
	op := Server_Async_Handshake_Operation {
		callback  = tcp_test_handshake,
		user_data = &r,
	}
	testing.expect_value(t, engine_server_async_handshake(&s, &op), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Protocol_Failed))
	failure := engine_server_async_failure(&s)
	testing.expect_value(t, failure, Error(Record_Error.Tag_Mismatch))
	testing.expect_value(t, server_async_alert(failure), 20)
	testing.expect(t, s._fatal_alert_sent)
	// The server's flight went out, then the alert under its handshake key.
	testing.expect_value(t, stream.output[0], 22)
	last := 0
	for at := 0; at + 5 <= len(stream.output); at += 5 + int(hello_u16(stream.output[:], at + 3)) {last = at}
	testing.expect_value(t, stream.output[last], 23)
	tcp_test_clean(t, &s, &a)
	tcp_test_close(t, &s, &stream, &a)
}

// After a HelloRetryRequest the server has no key to try the 0-RTT records
// with: it skips application_data records until the second ClientHello, within
// the same bound, and the handshake goes on (RFC 8446 section 4.2.10).
@(test)
server_async_skips_early_data_before_the_retried_client_hello :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	modes := [2]u8{1, 1}
	psk := tcp_test_unknown_psk()
	offered := []Hello_Test_Extension{{45, modes[:]}, {42, nil}, {41, psk[:]}}
	retried := []Hello_Test_Extension{{45, modes[:]}, {41, psk[:]}}
	first, second: [1024]u8
	ch1 := retry_test_hello(first[:], .X25519, false, offered)
	ch2 := retry_test_hello(second[:], .X25519, true, retried)
	for over in ([]bool{false, true}) {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		tcp_test_init(t, &s, &stream, &a, store)
		tcp_test_plain(&stream, .Handshake, ch1)
		tcp_test_early_records(&stream.input, []int{16000, 385 if over else 384})
		tcp_test_plain(&stream, .Handshake, ch2)
		r: TCP_Test_Result
		op := Server_Async_Handshake_Operation {
			callback  = tcp_test_handshake,
			user_data = &r,
		}
		testing.expect_value(t, engine_server_async_handshake(&s, &op), nil)
		tcp_test_run(&stream)
		// The HelloRetryRequest is the first record either way.
		testing.expect(t, len(stream.output) > 43)
		if len(stream.output) <= 43 {
			engine_server_async_cancel_handshake(&s)
			tcp_test_run(&stream)
			tcp_test_close(t, &s, &stream, &a)
			continue
		}
		testing.expect_value(t, stream.output[5], 2)
		testing.expect_value(t, string(stream.output[11:43]), string(HELLO_RETRY_REQUEST_RANDOM))
		hrr := 5 + int(hello_u16(stream.output[:], 3))
		if over {
			testing.expect_value(t, r.calls, 1)
			failure := engine_server_async_failure(&s)
			testing.expect_value(t, failure, Error(Record_Error.Tag_Mismatch))
			// No keys yet: the bad_record_mac alert is in plaintext.
			testing.expect_value(t, string(stream.output[hrr:]), "\x15\x03\x03\x00\x02\x02\x14")
		} else {
			// The second ClientHello is answered with a ServerHello and the
			// rest of the flight.
			testing.expect_value(t, r.calls, 0)
			testing.expect(t, len(stream.output) > hrr + 6)
			if len(stream.output) > hrr + 6 {
				testing.expect_value(t, stream.output[hrr], 22)
				testing.expect_value(t, stream.output[hrr + 5], 2)
			}
			engine_server_async_cancel_handshake(&s)
			tcp_test_run(&stream)
		}
		tcp_test_clean(t, &s, &a)
		tcp_test_close(t, &s, &stream, &a)
	}
}

// An application_data record too short for the tag and the content type
// cannot decrypt: it ends the handshake with bad_record_mac (RFC 8446 section
// 5.2) and is never counted as skipped early data, so a run of them cannot
// lower the count and let more than SERVER_SKIPPED_EARLY_DATA_MAX through.
// Both skip modes: trial decryption, and after a HelloRetryRequest.
@(test)
server_async_short_records_cannot_lower_the_skipped_early_data :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	modes := [2]u8{1, 1}
	psk := tcp_test_unknown_psk()
	offered := []Hello_Test_Extension{{45, modes[:]}, {42, nil}, {41, psk[:]}}
	retried := []Hello_Test_Extension{{45, modes[:]}, {41, psk[:]}}
	first, second, storage: [1024]u8
	ch1 := retry_test_hello(first[:], .X25519, false, offered)
	ch2 := retry_test_hello(second[:], .X25519, true, retried)
	hello, _ := tcp_test_early_hello(storage[:])
	for retry in ([]bool{false, true}) {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		tcp_test_init(t, &s, &stream, &a, store)
		tcp_test_plain(&stream, .Handshake, ch1 if retry else hello)
		// Were each one-byte record counted as 1 - 17 bytes, these 1000
		// would make room for 16000 bytes past the bound.
		for _ in 0 ..< 1000 {
			append(&stream.input, 23, 3, 3, 0, 1, 0)
		}
		tcp_test_early_records(&stream.input, []int{16000, 16000, 385})
		if retry {
			tcp_test_plain(&stream, .Handshake, ch2)
		}
		r: TCP_Test_Result
		op := Server_Async_Handshake_Operation {
			callback  = tcp_test_handshake,
			user_data = &r,
		}
		testing.expect_value(t, engine_server_async_handshake(&s, &op), nil)
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, 1)
		failure := engine_server_async_failure(&s)
		testing.expect_value(t, failure, Error(Record_Error.Ciphertext_Too_Short))
		testing.expect_value(t, server_async_alert(failure), 20)
		testing.expect(t, s._early_skipped >= 0 && s._early_skipped <= SERVER_SKIPPED_EARLY_DATA_MAX)
		if retry && len(stream.output) > 5 {
			hrr := 5 + int(hello_u16(stream.output[:], 3))
			testing.expect_value(t, string(stream.output[hrr:]), "\x15\x03\x03\x00\x02\x02\x14")
		}
		tcp_test_clean(t, &s, &a)
		tcp_test_close(t, &s, &stream, &a)
	}
}

// RFC 8446 §5.1: the ClientHello precedes the server's key change, so it
// ends its record. Handshake bytes after it in the same record end the
// handshake before a ServerHello or any key is produced; the same ClientHello
// alone is answered.
@(test)
server_async_client_hello_sharing_its_record_is_terminal :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	storage: [1024]u8
	hello := retry_test_hello(storage[:], .X25519, true)
	for extra in ([]int{0, 4}) {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		tcp_test_init(t, &s, &stream, &a, store)
		record: [dynamic]u8
		defer delete(record)
		append(&record, ..hello)
		if extra > 0 {
			append(&record, 20, 0, 0, 32) // A Finished header.
		}
		tcp_test_plain(&stream, .Handshake, record[:])
		r: TCP_Test_Result
		op := Server_Async_Handshake_Operation {
			callback  = tcp_test_handshake,
			user_data = &r,
		}
		testing.expect_value(t, engine_server_async_handshake(&s, &op), nil)
		tcp_test_run(&stream)
		if extra == 0 {
			testing.expect_value(t, r.calls, 0)
			testing.expect(t, len(stream.output) > 5 && stream.output[0] == 22 && stream.output[5] == 2)
			engine_server_async_cancel_handshake(&s)
			tcp_test_run(&stream)
		} else {
			testing.expect_value(t, r.calls, 1)
			testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Protocol_Failed))
			testing.expect(t, engine_server_async_failure(&s) != nil)
			// Nothing but a plaintext alert went out.
			testing.expect(t, len(stream.output) == 0 || stream.output[0] == 21)
		}
		tcp_test_clean(t, &s, &a)
		tcp_test_close(t, &s, &stream, &a)
	}
}

// RFC 8446 section 5.1: legacy_record_version MUST be ignored for all
// purposes, in the ClientHello's record and in every protected record after
// it.
@(test)
server_async_ignores_the_legacy_record_version :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for hello_version in ([?]u16{0x0301, 0x0304, 0x1234}) {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, hello_version = hello_version)
		testing.expect(t, server_async_connection_state(&s).handshake_complete)
		for version in ([?]u16{0x0304, 0x0301, 0x1234}) {
			result: TCP_Test_Result
			op := tcp_test_op(&result)
			buffer: [8]u8
			testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
			wire: [RECORD_HEADER_SIZE + 64]u8
			n := record_test_seal_version(&peer, wire[:], version, .Application_Data, []u8{4, 5, 6})
			append(&stream.input, ..wire[:n])
			tcp_test_wake(&stream)
			tcp_test_run(&stream)
			testing.expect_value(t, result.calls, 1)
			testing.expect_value(t, result.error, nil)
			testing.expect_value(t, string(buffer[:result.count]), "\x04\x05\x06")
		}
		tcp_test_close(t, &s, &stream, &a)
	}
}

// Every failure the server answers names its alert (RFC 8446 section 6.2):
// record_overflow for any record over its limit (section 5.2, 5.4),
// protocol_version and illegal_parameter for a ClientHello's version and
// compression (appendix D, section 4.1.2), and for a client that does not
// authenticate, certificate_required, the chain's own alert, decrypt_error or
// unexpected_message (section 4.4.2.4).
@(test)
server_async_alert_names_each_failure :: proc(t: ^testing.T) {
	cases := [?]struct {
		failure: Error,
		alert:   u8,
	}{
		{Server_Handshake_Error.No_Common_Protocol, 120},
		{Server_Handshake_Error.Finished_Failed, 51},
		{Server_Handshake_Error.Binder_Failed, 51},
		{Server_Handshake_Error.Unsupported_Offer, 40},
		{Server_Handshake_Error.Wrong_Level, 10},
		{Handshake_Error.Malformed_Message, 50},
		{Record_Error.Tag_Mismatch, 20},
		{Record_Error.Ciphertext_Too_Short, 20},
		{Record_Error.Invalid_Record_Version, 70},
		{Record_Error.Ciphertext_Oversized, 22},
		{Record_Error.Record_Oversized, 22},
		{Record_Error.Inner_Plaintext_Oversized, 22},
		{Record_Error.Unexpected_Content_Type, 10},
		{Record_Error.Missing_Content_Type, 10},
		{IO_Error.Invalid_Post_Handshake, 10},
		{Hello_Error.Unsupported_TLS_Version, 70},
		{Hello_Error.Invalid_Compression, 47},
		{Authentication_Error.Empty_Certificate_List, 116},
		{Authentication_Error.Unexpected_Handshake_Type, 10},
		{Authentication_Error.Invalid_Signature, 51},
		{Authentication_Error.Signature_Key_Mismatch, 51},
		{Authentication_Error.Certificate_Verify_Length_Mismatch, 50},
		{Authentication_Error.Unsupported_Signature_Scheme, 47},
		{Authentication_Error.Invalid_Certificate_Usage, 42},
		{Handshake_Error.Truncated, 50},
		{x509.Error.Unknown_Authority, 48},
		{x509.Error.Expired, 45},
		{x509.Error.Not_Yet_Valid, 45},
		{x509.Error.Unsupported_Algorithm, 43},
		{x509.Error.Incompatible_Usage, 46},
		{General_Error.Limit_Exceeded, 80},
	}
	for c in cases {
		testing.expectf(t, server_async_alert(c.failure) == c.alert, "%v: %d", c.failure, server_async_alert(c.failure))
	}
}

// A ClientHello without TLS 1.3 in supported_versions (here a TLS 1.2 one) is
// answered protocol_version, one with legacy_version 0x0300 too, and one with
// a compression method other than null illegal_parameter, in plaintext.
@(test)
server_async_refuses_a_client_hello_version_or_compression_with_its_alert :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	share := hello_test_share()
	base := hello_test_extensions(share[:])
	tls12 := []Hello_Test_Extension{{10, hello_test_groups[:]}, {13, hello_test_signatures[:]}}
	for mode in 0 ..< 3 {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		tcp_test_init(t, &s, &stream, &a, store)
		storage: [1024]u8
		hello := hello_test_wire(storage[:], tls12 if mode == 0 else base[:])
		if mode == 1 {
			hello[4], hello[5] = 3, 0
		}
		if mode == 2 {
			hello[46] = 1
		}
		tcp_test_plain(&stream, .Handshake, hello)
		r: TCP_Test_Result
		op := Server_Async_Handshake_Operation {
			callback  = tcp_test_handshake,
			user_data = &r,
		}
		engine_server_async_handshake(&s, &op)
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, 1)
		testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Protocol_Failed))
		expected := "\x15\x03\x03\x00\x02\x02\x2f" if mode == 2 else "\x15\x03\x03\x00\x02\x02\x46"
		testing.expectf(t, string(stream.output[:]) == expected, "mode %d: % x", mode, stream.output[:])
		tcp_test_clean(t, &s, &a)
		tcp_test_close(t, &s, &stream, &a)
	}
}

// RFC 8446 section 5.4: a TLSInnerPlaintext over 2^14 + 1 bytes (here 2^14 + 1
// bytes of content and its type) is answered record_overflow.
@(test)
server_async_answers_an_oversized_inner_plaintext_with_record_overflow :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store)
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [4]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	at := len(stream.output)
	content: [MAX_PLAINTEXT_SIZE + 1]u8
	tcp_test_record_past_limit(&stream, &peer, .Application_Data, content[:], check_content = false)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Protocol_Failed))
	testing.expect_value(t, engine_server_async_failure(&s), Error(Record_Error.Inner_Plaintext_Oversized))
	testing.expect_value(t, server_async_failure(&s), Error(Protocol_Error.Record_Overflow))
	tcp_test_close(t, &s, &stream, &a)
	testing.expect(t, len(stream.output) > at, "no alert sent")
	plain: [64]u8
	kind, body, e := engine_record_open(&receiver, plain[:], stream.output[at:])
	testing.expect_value(t, e, nil)
	testing.expect_value(t, kind, .Alert)
	testing.expect_value(t, string(body), "\x02\x16")
}

// A plaintext HTTP request where the ClientHello was due is answered with
// Go's 400, outside any record, in place of an alert; other bytes that are no
// record still get unexpected_message.
@(test)
server_async_answers_plaintext_http_with_a_400 :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 2 {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		tcp_test_init(t, &s, &stream, &a, store)
		input := "GET / HTTP/1.1\r\nHost: x\r\n\r\n" if mode == 0 else "XXXXX / HTTP/1.1\r\n\r\n"
		append(&stream.input, ..transmute([]u8)input)
		tcp_test_wake(&stream)
		r: TCP_Test_Result
		op := Server_Async_Handshake_Operation {
			callback  = tcp_test_handshake,
			user_data = &r,
		}
		engine_server_async_handshake(&s, &op)
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, 1)
		testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Protocol_Failed))
		if mode == 0 {
			testing.expect_value(t, engine_server_async_failure(&s), Error(Record_Error.Plaintext_HTTP))
			testing.expect_value(t, string(stream.output[:]), SERVER_PLAINTEXT_HTTP_ANSWER)
		} else {
			testing.expect_value(t, engine_server_async_failure(&s), Error(Record_Error.Unknown_Content_Type))
			testing.expect_value(t, string(stream.output[:]), "\x15\x03\x03\x00\x02\x02\x0a")
		}
		testing.expect_value(t, server_async_failure(&s), Error(Protocol_Error.Unexpected_Message))
		tcp_test_clean(t, &s, &a)
		tcp_test_close(t, &s, &stream, &a)
	}
}

// RFC 8446 section 6: a client's alert during the handshake fails it with that
// alert, and is not answered with one of the server's.
@(test)
server_async_a_peer_alert_during_the_handshake_is_not_answered :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 2 {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		tcp_test_init(t, &s, &stream, &a, store)
		if mode == 1 {
			// Inside a ClientHello split over two records.
			storage: [1024]u8
			hello, _ := flight_test_hello(storage[:])
			tcp_test_plain(&stream, .Handshake, hello[:20])
		}
		tcp_test_plain(&stream, .Alert, []u8{2, 40})
		r: TCP_Test_Result
		op := Server_Async_Handshake_Operation {
			callback  = tcp_test_handshake,
			user_data = &r,
		}
		engine_server_async_handshake(&s, &op)
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, 1)
		testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Protocol_Failed))
		testing.expect_value(t, engine_server_async_failure(&s), Error(Protocol_Error.Handshake_Failure))
		testing.expect_value(t, len(stream.output), 0)
		tcp_test_clean(t, &s, &a)
		tcp_test_close(t, &s, &stream, &a)
		testing.expect_value(t, len(stream.output), 0)
	}
}

// RFC 8446 section 6.1: user_canceled after the handshake is ignored, but
// counts toward the records without data a connection takes in a row.
@(test)
server_async_ignores_user_canceled_up_to_the_record_limit :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store)
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [4]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_record(&stream, &peer, .Alert, []u8{1, 90})
	tcp_test_record(&stream, &peer, .Application_Data, []u8{'h', 'i'})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, nil)
	testing.expect_value(t, string(buffer[:r.count]), "hi")

	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	for _ in 0 ..< MAX_NON_APPLICATION_RECORDS {
		tcp_test_record(&stream, &peer, .Alert, []u8{1, 90})
	}
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	tcp_test_record(&stream, &peer, .Alert, []u8{1, 90})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 2)
	testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Protocol_Failed))
	testing.expect_value(t, engine_server_async_failure(&s), Error(General_Error.Limit_Exceeded))
	tcp_test_close(t, &s, &stream, &a)
}

// RFC 8446 section 6.1: the peer's close_notify closes only its direction.
// The server still writes, and its own close sends its close_notify.
@(test)
server_async_writes_after_the_peer_closes :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store)
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [4]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_record(&stream, &peer, .Alert, []u8{1, 0})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Peer_Closed))

	at := len(stream.output)
	w: TCP_Test_Result
	wop := tcp_test_op(&w)
	testing.expect_value(t, net.async_write(server_async_connection(&s), &wop, []u8{'o', 'k'}), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, w.calls, 1)
	testing.expect_value(t, w.error, nil)
	testing.expect_value(t, w.count, 2)
	tcp_test_close(t, &s, &stream, &a)
	plain: [64]u8
	kinds := [2]TLS_Content_Type{.Application_Data, .Alert}
	bodies := [2]string{"ok", "\x01\x00"}
	for i in 0 ..< 2 {
		if !testing.expectf(t, len(stream.output) > at + 5, "record %d missing", i) {
			return
		}
		n := 5 + (int(stream.output[at + 3]) << 8 | int(stream.output[at + 4]))
		kind, body, e := engine_record_open(&receiver, plain[:], stream.output[at:at + n])
		testing.expect_value(t, e, nil)
		testing.expect_value(t, kind, kinds[i])
		testing.expect_value(t, string(body), bodies[i])
		at += n
	}
	testing.expect_value(t, len(stream.output), at)
}

// Over a transport that does not honor a read's deadline, the handshake
// deadline still holds as a last resort: a client that trickles its
// ClientHello past the deadline fails with Handshake_Timeout once a read past
// it came back short (the socket held nothing more), not while octets keep
// coming. A ClientHello whose octets are all queued when the server looks
// past the deadline is still taken in and answered (input before timers).
@(test)
server_async_handshake_deadline_holds_over_a_transport_that_ignores_it :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for queued in ([]bool{false, true}) {
		stream := TCP_Test_Stream {
			ignore_deadline = true,
		}
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		tcp_test_init(t, &s, &stream, &a, store)
		storage: [1024]u8
		hello, _ := flight_test_hello(storage[:])
		record := make([dynamic]u8, context.temp_allocator)
		header := record_header_encode({content_type = .Handshake, legacy_version = LEGACY_TLS_1_2, length = u16(len(hello))})
		append(&record, ..header[:])
		append(&record, ..hello)
		r: TCP_Test_Result
		op := Server_Async_Handshake_Operation {
			callback  = tcp_test_handshake,
			user_data = &r,
		}
		engine_server_async_handshake(&s, &op, time.time_add(time.now(), -time.Second))
		if queued {
			append(&stream.input, ..record[:])
			tcp_test_wake(&stream)
			tcp_test_run(&stream)
			testing.expect_value(t, r.calls, 0)
			testing.expect(t, len(stream.output) > 0, "the queued ClientHello was not answered")
			testing.expect_value(t, engine_server_async_failure(&s), nil)
		} else {
			// One octet at a time, each read past the deadline.
			for octet in record[:] {
				if r.calls > 0 {
					break
				}
				append(&stream.input, octet)
				tcp_test_wake(&stream)
				tcp_test_run(&stream)
			}
			testing.expect_value(t, r.calls, 1)
			testing.expect_value(t, r.detail, Error(.Handshake_Timeout))
			testing.expect_value(t, len(stream.output), 0)
		}
		tcp_test_close(t, &s, &stream, &a)
	}
}

// A handshake record the client does not take by the deadline (the
// transport's write times out) fails the handshake with Handshake_Timeout,
// as a read that finds nothing does.
@(test)
server_async_handshake_write_timeout_is_a_handshake_timeout :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream := TCP_Test_Stream {
		max_write   = 1,
		write_error = net.TCP_Send_Error.Timeout,
	}
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	tcp_test_init(t, &s, &stream, &a, store)
	storage: [1024]u8
	hello, _ := flight_test_hello(storage[:])
	tcp_test_plain(&stream, .Handshake, hello)
	r: TCP_Test_Result
	op := Server_Async_Handshake_Operation {
		callback  = tcp_test_handshake,
		user_data = &r,
	}
	engine_server_async_handshake(&s, &op, {})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, net.Network_Error(net.TCP_Send_Error.Timeout))
	testing.expect_value(t, r.detail, Error(.Handshake_Timeout))
	tcp_test_close(t, &s, &stream, &a)
}

// An application_data record before the handshake derived any read key
// cannot be opened: the connection fails with No_Read_Keys.
@(test)
server_async_reports_no_read_keys_for_an_application_record_before_the_keys :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	tcp_test_init(t, &s, &stream, &a, store)
	tcp_test_plain(&stream, .Application_Data, []u8{1})
	r: TCP_Test_Result
	op := Server_Async_Handshake_Operation {
		callback  = tcp_test_handshake,
		user_data = &r,
	}
	engine_server_async_handshake(&s, &op, time.Time{})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Protocol_Failed))
	testing.expect_value(t, engine_server_async_failure(&s), Error(Record_Error.No_Read_Keys))
	tcp_test_clean(t, &s, &a)
	tcp_test_close(t, &s, &stream, &a)
}

// Hands out its three buffers in turn; sizes holds the size of each take.
Records_Test :: struct {
	buffers:      [3][SERVER_ASYNC_BATCH_BYTES]u8,
	taken, given: int,
	sizes:        [8]int,
	refuse:       bool,
	// Refuses a batch-sized buffer only.
	refuse_batch: bool,
}

records_test_take :: proc(user: rawptr, size: int) -> [^]u8 {
	r := cast(^Records_Test)user

	if r.refuse || r.refuse_batch && size == SERVER_ASYNC_BATCH_BYTES {
		return nil
	}

	if r.taken - r.given == len(r.buffers) {
		return nil
	}

	r.sizes[r.taken % len(r.sizes)] = size
	r.taken += 1
	return raw_data(r.buffers[(r.taken - 1) % len(r.buffers)][:])
}

records_test_give :: proc(user: rawptr, buffer: [^]u8, size: int) {
	r := cast(^Records_Test)user
	r.given += 1
}

// With a source of records, a record buffer comes from it, counts in the
// connection's stats and goes back to it with the plaintext zeroed; the
// connection's allocator is not used.
@(test)
server_async_record_buffers_come_from_the_source :: proc(t: ^testing.T) {
	records := new(Records_Test)
	defer free(records)
	s: Server_Async_Conn
	s._config.max_owned_bytes = max(int)
	s._config.records = { take = records_test_take, give = records_test_give, user = records }

	slot: []u8
	testing.expect(t, server_async_record_take(&s, &slot, MAX_CIPHERTEXT_SIZE))
	testing.expect_value(t, len(slot), MAX_CIPHERTEXT_SIZE)
	testing.expect(t, raw_data(slot) == raw_data(records.buffers[0][:]), "the source's buffer")
	testing.expect_value(t, s._stats.live_bytes, SERVER_ASYNC_RECORD_BYTES)
	testing.expect(t, server_async_record_take(&s, &slot, MAX_CIPHERTEXT_SIZE))
	testing.expect_value(t, records.taken, 1)

	for &b in slot {
		b = 0xab
	}
	server_async_record_give(&s, &slot, 100)
	testing.expect(t, slot == nil, "given back")
	testing.expect_value(t, records.given, 1)
	testing.expect_value(t, s._stats.live_bytes, 0)
	testing.expect(t, records.buffers[0][0] == 0 && records.buffers[0][99] == 0, "zeroed")
	testing.expect_value(t, records.buffers[0][100], 0xab)
	server_async_record_give(&s, &slot, 100)
	testing.expect_value(t, records.given, 1)
}

// A source that refuses a record buffer fails the handshake as a failed
// allocation would, and the connection holds nothing after.
@(test)
server_async_refused_record_buffer_fails_the_handshake :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	records := new(Records_Test)
	defer free(records)
	records.refuse = true
	s: Server_Async_Conn
	config: Server_Async_Config
	config.records = { take = records_test_take, give = records_test_give, user = records }
	tcp_test_init(t, &s, &stream, &a, store, config)
	storage: [1024]u8
	hello, _ := flight_test_hello(storage[:])
	tcp_test_plain(&stream, .Handshake, hello)
	r: TCP_Test_Result
	op := Server_Async_Handshake_Operation {
		callback  = tcp_test_handshake,
		user_data = &r,
	}
	engine_server_async_handshake(&s, &op)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.detail, Error(.Limit_Exceeded))
	testing.expect_value(t, records.taken, records.given)
	tcp_test_clean(t, &s, &a)
	tcp_test_close(t, &s, &stream, &a)
}

// Opens the application data records in output from at, in order (each at the
// next sequence number), and returns their plaintext and count.
tcp_test_open_all :: proc(
	t: ^testing.T,
	receiver: ^Record_Protection,
	output: []u8,
	at: int,
	plain: ^[dynamic]u8,
) -> int {
	records := 0
	for at := at; at < len(output); {
		n := 5 + (int(output[at + 3]) << 8 | int(output[at + 4]))
		buffer: [MAX_CIPHERTEXT_SIZE]u8
		kind, body, e := engine_record_open(receiver, buffer[:], output[at:at + n])
		testing.expect_value(t, e, nil)
		testing.expect_value(t, kind, TLS_Content_Type.Application_Data)
		append(plain, ..body)
		records += 1
		at += n
	}
	return records
}

// A write of several records seals them at consecutive sequence numbers and
// sends them as one transport write, up to SERVER_ASYNC_BATCH_RECORDS a
// write, from a buffer of one batch; a write of one record or less takes one
// record's buffer.
@(test)
server_async_batches_a_writes_records_into_one_send :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	records := new(Records_Test)
	defer free(records)
	config: Server_Async_Config
	config.records = { take = records_test_take, give = records_test_give, user = records }
	s: Server_Async_Conn
	_, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store, config = config)

	SIZE :: (SERVER_ASYNC_BATCH_RECORDS + 1) * MAX_PLAINTEXT_SIZE + 100
	input := make([]u8, SIZE)
	defer delete(input)
	for &b, i in input {
		b = u8(i * 7)
	}
	cases := [?]struct {
		size, writes, records: int,
		buffer:                int,
	} {
		{200, 1, 1, SERVER_ASYNC_RECORD_BYTES},
		{3 * MAX_PLAINTEXT_SIZE + 1, 1, 4, SERVER_ASYNC_BATCH_BYTES},
		{SIZE, 2, SERVER_ASYNC_BATCH_RECORDS + 2, SERVER_ASYNC_BATCH_BYTES},
	}
	for c in cases {
		result: TCP_Test_Result
		op := tcp_test_op(&result)
		before := server_async_stats(&s)
		taken, held := records.taken, records.taken - records.given
		start := len(stream.output)
		testing.expect_value(t, net.async_write(server_async_connection(&s), &op, input[:c.size]), nil)
		tcp_test_run(&stream)
		testing.expect_value(t, result.calls, 1)
		testing.expect_value(t, result.count, c.size)
		after := server_async_stats(&s)
		testing.expectf(t, after.writes - before.writes == c.writes, "%d: %d writes", c.size, after.writes - before.writes)
		testing.expect_value(t, after.written_records - before.written_records, c.records)
		if c.buffer == SERVER_ASYNC_BATCH_BYTES {
			testing.expect_value(t, records.sizes[taken % len(records.sizes)], c.buffer)
		} else {
			for i in taken ..< records.taken {
				testing.expect_value(t, records.sizes[i % len(records.sizes)], c.buffer)
			}
		}
		testing.expect(t, records.taken - records.given <= held, "the write's buffer given back")
		plain := make([dynamic]u8)
		defer delete(plain)
		testing.expect_value(t, tcp_test_open_all(t, &receiver, stream.output[:], start, &plain), c.records)
		testing.expect(t, string(plain[:]) == string(input[:c.size]), "the plaintext in order")
	}
	tcp_test_close(t, &s, &stream, &a)
}

// A batch buffer the source refuses (the connection's scope has no room for
// it) does not fail the write: its records go one at a time, as a write
// always could.
@(test)
server_async_refused_batch_buffer_sends_one_record_at_a_time :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	records := new(Records_Test)
	defer free(records)
	config: Server_Async_Config
	config.records = { take = records_test_take, give = records_test_give, user = records }
	s: Server_Async_Conn
	_, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store, config = config)
	records.refuse_batch = true

	tcp_test_write_by_record(t, &s, &stream, &receiver)
	tcp_test_close(t, &s, &stream, &a)
}

// A connection whose max_owned_bytes has no room for a batch buffer sends a
// write's records one at a time.
@(test)
server_async_owned_bytes_short_of_a_batch_send_one_record_at_a_time :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	_, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store)
	// Room for the record buffer the connection holds and two more: less
	// than a batch's.
	s._config.max_owned_bytes = s._stats.live_bytes + 2 * SERVER_ASYNC_RECORD_BYTES

	tcp_test_write_by_record(t, &s, &stream, &receiver)
	tcp_test_close(t, &s, &stream, &a)
}

// Writes a batch's worth of plaintext to s and expects it to go out whole,
// one record a transport write.
tcp_test_write_by_record :: proc(
	t: ^testing.T,
	s: ^Server_Async_Conn,
	stream: ^TCP_Test_Stream,
	receiver: ^Record_Protection,
) {
	input := make([]u8, SERVER_ASYNC_BATCH_RECORDS * MAX_PLAINTEXT_SIZE)
	defer delete(input)
	for &b, i in input {
		b = u8(i * 5)
	}
	result: TCP_Test_Result
	op := tcp_test_op(&result)
	before := server_async_stats(s)
	start := len(stream.output)
	testing.expect_value(t, net.async_write(server_async_connection(s), &op, input), nil)
	tcp_test_run(stream)
	testing.expect_value(t, result.calls, 1)
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, result.count, len(input))
	after := server_async_stats(s)
	testing.expect_value(t, after.writes - before.writes, SERVER_ASYNC_BATCH_RECORDS)
	plain := make([dynamic]u8)
	defer delete(plain)
	testing.expect_value(
		t,
		tcp_test_open_all(t, receiver, stream.output[:], start, &plain),
		SERVER_ASYNC_BATCH_RECORDS,
	)
	testing.expect(t, string(plain[:]) == string(input), "the plaintext in order")
}

// A batch ends before the write key's rekey bound: the KeyUpdate goes out at
// the record before it, and the rest of the write follows under the new key.
@(test)
server_async_batch_stops_at_the_rekey_bound :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	_, receiver, secrets := tcp_test_establish(t, &s, &stream, &a, store)
	LIMIT := AEAD_REKEY_SEQ[.AES_GCM_128]
	server_async_keys(&s).write.seq = LIMIT - 3
	receiver.seq = LIMIT - 3

	input := make([]u8, SERVER_ASYNC_BATCH_RECORDS * MAX_PLAINTEXT_SIZE)
	defer delete(input)
	for &b, i in input {
		b = u8(i * 3)
	}
	result: TCP_Test_Result
	op := tcp_test_op(&result)
	start := len(stream.output)
	testing.expect_value(t, net.async_write(server_async_connection(&s), &op, input), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, result.calls, 1)
	testing.expect_value(t, result.error, nil)
	testing.expect_value(t, result.count, len(input))

	// Two records at LIMIT - 3 and LIMIT - 2, the KeyUpdate at LIMIT - 1, then
	// the last two under the updated key.
	plain := make([dynamic]u8)
	defer delete(plain)
	kinds: [dynamic]TLS_Content_Type
	defer delete(kinds)
	output := stream.output[:]
	for at := start; at < len(output); {
		n := 5 + (int(output[at + 3]) << 8 | int(output[at + 4]))
		buffer: [MAX_CIPHERTEXT_SIZE]u8
		kind, body, e := engine_record_open(&receiver, buffer[:], output[at:at + n])
		testing.expect_value(t, e, nil)
		append(&kinds, kind)
		if kind == .Handshake {
			testing.expect_value(t, string(body), "\x18\x00\x00\x01\x00")
			secret := traffic_secret_update(secrets.server_traffic_secret)
			key, iv := traffic_key_iv(secret)
			record_protection_init(&receiver, key, iv)
		} else {
			append(&plain, ..body)
		}
		at += n
	}
	testing.expect_value(t, len(kinds), 5)
	if len(kinds) == 5 {
		testing.expect_value(t, kinds[2], TLS_Content_Type.Handshake)
	}
	testing.expect(t, string(plain[:]) == string(input), "the plaintext in order")

	// The connection lives on.
	again: TCP_Test_Result
	op = tcp_test_op(&again)
	testing.expect_value(t, net.async_write(server_async_connection(&s), &op, input[:10]), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, again.error, nil)
	testing.expect_value(t, again.count, 10)
	tcp_test_close(t, &s, &stream, &a)
}

// The records that came together are read at once: after the first header,
// one transport read takes what the socket holds, and one read of the connection returns the
// plaintext of every whole record among it that fits, as rustls' reader
// decrypts every whole record it holds. A record cut short waits for its
// rest.
@(test)
server_async_reads_the_records_that_came_together_at_once :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store)
	before := stream.reads
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [64]u8
	tcp_test_record(&stream, &peer, .Application_Data, []u8{1, 2})
	tcp_test_record(&stream, &peer, .Application_Data, []u8{3, 4, 5})
	tcp_test_record(&stream, &peer, .Application_Data, []u8{6})
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, nil)
	testing.expect_value(t, string(buffer[:r.count]), "\x01\x02\x03\x04\x05\x06")
	// The first record's header alone, then the rest of what came.
	testing.expect_value(t, stream.reads - before, 2)

	// A short read stops at what fits; the rest comes with the next one.
	small: [2]u8
	tcp_test_record(&stream, &peer, .Application_Data, []u8{7, 8})
	tcp_test_record(&stream, &peer, .Application_Data, []u8{9})
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, small[:]), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, string(small[:r.count]), "\x07\x08")
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, small[:]), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, string(small[:r.count]), "\x09")
	tcp_test_close(t, &s, &stream, &a)
}

// Records opened before a failure were authenticated: a read that holds their
// plaintext completes with it, and the next read reports the failure (here
// the peer's fatal alert, read with them in one transport read).
@(test)
server_async_data_before_a_fatal_alert_reaches_the_reader :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store)
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [64]u8
	tcp_test_record(&stream, &peer, .Application_Data, []u8{1, 2, 3})
	tcp_test_record(&stream, &peer, .Alert, []u8{2, 40})
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, nil)
	testing.expect_value(t, string(buffer[:r.count]), "\x01\x02\x03")

	submitted := net.async_read(server_async_connection(&s), &op, buffer[:])
	if submitted == nil {
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, 2)
		testing.expect(t, r.error != nil, "the next read reports the alert")
	}
	testing.expect_value(t, s._detail, Error(peer_alert_error(2, 40)))
	tcp_test_close(t, &s, &stream, &a)
}

// A connection that waits for a record holds no record buffer: the
// handshake's go back when it completes, the header is read alone, and the
// read ahead starts only once it came. A read that times out leaves none held
// either.
@(test)
server_async_idle_read_holds_no_record_buffer :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	tcp_test_establish(t, &s, &stream, &a, store)
	held :: proc(s: ^Server_Async_Conn) -> int {
		return len(s._rx_wire) + len(s._rx_plain) + len(s._tx_wire)
	}
	testing.expect_value(t, held(&s), 0)
	live := s._stats.live_bytes

	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [16]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 0)
	testing.expect_value(t, held(&s), 0)
	testing.expect_value(t, s._stats.live_bytes, live)

	stream.read_error = net.TCP_Recv_Error.Timeout
	tcp_test_wake(&stream)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, net.Network_Error(net.TCP_Recv_Error.Timeout))
	testing.expect_value(t, held(&s), 0)
	testing.expect_value(t, s._stats.live_bytes, live)
	stream.read_error = {}
	tcp_test_close(t, &s, &stream, &a)
}

// Records that came in one read are opened into one plaintext buffer, kept
// from one to the next rather than given back and taken again for each: the
// read takes its ciphertext buffer and its plaintext buffer once.
@(test)
server_async_read_ahead_keeps_the_plaintext_buffer :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store)
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [16]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_run(&stream)
	attempts := s._stats.allocation_attempts
	tcp_test_record(&stream, &peer, .Application_Data, []u8{1, 2})
	tcp_test_record(&stream, &peer, .Application_Data, []u8{3})
	tcp_test_record(&stream, &peer, .Application_Data, []u8{4, 5, 6})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, string(buffer[:r.count]), "\x01\x02\x03\x04\x05\x06")
	testing.expect_value(t, s._stats.allocation_attempts - attempts, 2)
	testing.expect_value(t, len(s._rx_plain), 0)
	tcp_test_close(t, &s, &stream, &a)
}

// Reading ahead takes no buffer beyond the ones a record always took (its
// ciphertext and its plaintext): a max_owned_bytes that fits exactly those
// still serves two records that came in one read.
@(test)
server_async_read_ahead_fits_the_records_own_buffers :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store)
	// Room for a record's ciphertext and plaintext buffers (the one it does
	// not hold yet), and no more.
	room := SERVER_ASYNC_RECORD_BYTES
	if len(s._rx_plain) == 0 {
		room += SERVER_ASYNC_RECORD_BYTES
	}
	if len(s._rx_wire) != 0 {
		room -= SERVER_ASYNC_RECORD_BYTES
	}
	s._config.max_owned_bytes = s._stats.live_bytes + room
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [16]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_run(&stream)
	tcp_test_record(&stream, &peer, .Application_Data, []u8{1, 2})
	tcp_test_record(&stream, &peer, .Application_Data, []u8{3})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, nil)
	testing.expect_value(t, string(buffer[:r.count]), "\x01\x02\x03")
	tcp_test_close(t, &s, &stream, &a)
}

// With try_read, an established connection reads each record with one read
// of what the socket holds, and waits for the next without a read or a
// buffer: no asynchronous read of the transport in the steady state, one
// try that returns octets per record, and no record buffer held while it
// waits.
@(test)
server_async_try_read_reads_a_record_at_once_and_waits_without_a_buffer :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit{backing = context.allocator}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
	reads := stream.reads
	// What the established connection holds besides record buffers.
	held := server_async_stats(&s).live_bytes
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [64]u8
	for i in 0 ..< 5 {
		tries := stream.try_calls
		testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
		tcp_test_run(&stream)
		// Nothing yet: one try found nothing, and the wait holds no buffer.
		testing.expect_value(t, stream.try_calls - tries, 1)
		testing.expect(t, stream.waiting)
		testing.expect_value(t, server_async_stats(&s).live_bytes, held)
		tcp_test_record(&stream, &peer, .Application_Data, []u8{u8(i), 2, 3})
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, i + 1)
		testing.expect_value(t, r.error, nil)
		testing.expect_value(t, string(buffer[:r.count]), string([]u8{u8(i), 2, 3}))
		testing.expect_value(t, stream.try_calls - tries, 2)
	}
	testing.expect_value(t, stream.reads - reads, 0)
	testing.expect_value(t, stream.waits, 5)
	tcp_test_close(t, &s, &stream, &a)
}

// What arrives between the would-block and the wait ends the wait: the
// shim delivers the record at exactly that point.
@(test)
server_async_try_read_misses_no_record_that_arrives_before_the_wait :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit{backing = context.allocator}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
	wire: [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8
	n, e := engine_record_seal(&peer, wire[:], .Application_Data, []u8{7, 8, 9})
	assert(e == nil)
	append(&stream.arrive_on_block, ..wire[:n])
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [64]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, string(buffer[:r.count]), "\x07\x08\x09")
	tcp_test_close(t, &s, &stream, &a)
}

// A deadline or a cancel during the readability wait ends the read and
// gives back nothing: the wait held no buffer.
@(test)
server_async_try_read_wait_ends_on_deadline_and_cancel_holding_nothing :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit{backing = context.allocator}
	s: Server_Async_Conn
	tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
	held := server_async_stats(&s).live_bytes
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [64]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_run(&stream)
	assert(stream.waiting)
	// The transport's wait reports its deadline.
	stream.wait_error = net.TCP_Recv_Error.Timeout
	tcp_test_wake(&stream)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.error, net.Network_Error(net.TCP_Recv_Error.Timeout))
	testing.expect_value(t, server_async_stats(&s).live_bytes, held)
	// A cancel ends the next wait without its done.
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_run(&stream)
	assert(stream.waiting)
	testing.expect_value(t, net.async_cancel(server_async_connection(&s), &op), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 2)
	testing.expect_value(t, r.error, net.Network_Error(net.Connection_Error.Cancelled))
	testing.expect_value(t, stream.wait_cancels, 1)
	testing.expect(t, !stream.waiting)
	testing.expect_value(t, server_async_stats(&s).live_bytes, held)
	tcp_test_close(t, &s, &stream, &a)
}

// The peer's end while the connection waits is the transport's end, as on
// the asynchronous path, never a record of no octets.
@(test)
server_async_try_read_reports_the_peers_end_as_the_async_path_does :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	results: [2]TCP_Test_Result
	for with_try, i in ([2]bool{false, true}) {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit{backing = context.allocator}
		s: Server_Async_Conn
		config := tcp_test_try_config(&stream) if with_try else Server_Async_Config{}
		tcp_test_establish(t, &s, &stream, &a, store, config = config)
		held := server_async_stats(&s).live_bytes
		op := tcp_test_op(&results[i])
		buffer: [64]u8
		testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
		tcp_test_run(&stream)
		// The end: the async read completes with no octets, the try reports it.
		stream.peer_ended = true
		stream.read_error = net.Connection_Error.Peer_Closed if !with_try else nil
		tcp_test_wake(&stream)
		tcp_test_run(&stream)
		testing.expect_value(t, results[i].calls, 1)
		testing.expect(t, results[i].error != nil)
		testing.expect(t, server_async_stats(&s).live_bytes <= held)
	}
	testing.expect_value(t, results[1].error, results[0].error)
}

// A record split at every offset across reads opens the same, with try_read
// and without.
@(test)
server_async_reads_a_record_split_at_every_offset_on_both_paths :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for with_try in ([2]bool{false, true}) {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit{backing = context.allocator}
		s: Server_Async_Conn
		config := tcp_test_try_config(&stream) if with_try else Server_Async_Config{}
		peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = config)
		body := [?]u8{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
		wire: [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8
		r: TCP_Test_Result
		op := tcp_test_op(&r)
		buffer: [64]u8
		// The sealed record's size: header, body, content type, tag.
		probe := RECORD_HEADER_SIZE + len(body) + 1 + GCM_TAG_SIZE
		for cut in 1 ..< probe {
			n, e := engine_record_seal(&peer, wire[:], .Application_Data, body[:])
			assert(e == nil && n == probe)
			calls := r.calls
			testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
			append(&stream.input, ..wire[:cut])
			tcp_test_wake(&stream)
			tcp_test_run(&stream)
			testing.expect_value(t, r.calls, calls)
			append(&stream.input, ..wire[cut:n])
			tcp_test_wake(&stream)
			tcp_test_run(&stream)
			testing.expectf(t, r.calls == calls + 1 && r.error == nil, "cut %d: %v", cut, r.error)
			testing.expect_value(t, string(buffer[:r.count]), string(body[:]))
		}
		tcp_test_close(t, &s, &stream, &a)
	}
}

// A connection without room for a record buffer while it waits reads the
// header alone, as without try_read.
@(test)
server_async_try_read_without_room_reads_the_header_alone :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit{backing = context.allocator}
	s: Server_Async_Conn
	config := tcp_test_try_config(&stream)
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = config)
	// No room left for a record buffer.
	s._config.max_owned_bytes = s._stats.live_bytes
	reads := stream.reads
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	buffer: [64]u8
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	tcp_test_run(&stream)
	testing.expect(t, !stream.waiting)
	testing.expect_value(t, stream.reads - reads, 1)
	testing.expect_value(t, len(stream.destination), 5)
	s._config.max_owned_bytes = 1 << 30
	tcp_test_record(&stream, &peer, .Application_Data, []u8{5})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, string(buffer[:r.count]), "\x05")
	tcp_test_close(t, &s, &stream, &a)
}

// The read buffer a test's read_buffer.take hands out, and how often.
Read_Buffer_Shim :: struct {
	buffer: [64]u8,
	takes:  int,
	refuse: bool,
}

read_buffer_shim_take :: proc(user: rawptr) -> []u8 {
	shim := cast(^Read_Buffer_Shim)user
	shim.takes += 1
	if shim.refuse {
		return nil
	}
	return shim.buffer[:]
}

// A read submitted without a buffer, with read_buffer set, waits for
// plaintext as any read does and takes its buffer only when a record has
// some: none while it waits, one take per record, the plaintext in the
// taken buffer. Without read_buffer such a read completes at once. A take
// that comes back empty fails the connection as a refused record buffer does.
@(test)
server_async_bufferless_read_takes_its_buffer_only_with_plaintext :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit{backing = context.allocator}
	s: Server_Async_Conn
	shim: Read_Buffer_Shim
	config := tcp_test_try_config(&stream)
	config.read_buffer = {take = read_buffer_shim_take, user = &shim}
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = config)
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	for i in 0 ..< 3 {
		testing.expect_value(t, net.async_read(server_async_connection(&s), &op, nil), nil)
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, i)
		testing.expect_value(t, shim.takes, i)
		testing.expect(t, stream.waiting, "waits for the record without a buffer")
		tcp_test_record(&stream, &peer, .Application_Data, []u8{u8(i), 5, 6})
		tcp_test_run(&stream)
		testing.expect_value(t, r.calls, i + 1)
		testing.expect_value(t, shim.takes, i + 1)
		testing.expect_value(t, r.error, nil)
		testing.expect_value(t, string(shim.buffer[:r.count]), string([]u8{u8(i), 5, 6}))
	}

	shim.refuse = true
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, nil), nil)
	tcp_test_record(&stream, &peer, .Application_Data, []u8{9})
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 4)
	testing.expect(t, r.error != nil, "a refused take fails the read")
	testing.expect(t, server_async_failure(&s) != nil, "and the connection")
	tcp_test_close(t, &s, &stream, &a)
}

// Without read_buffer a read with no buffer completes at once, as before.
@(test)
server_async_bufferless_read_without_read_buffer_completes_at_once :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit{backing = context.allocator}
	s: Server_Async_Conn
	_, _, _ = tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, nil), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.count, 0)
	testing.expect_value(t, r.error, nil)
	tcp_test_close(t, &s, &stream, &a)
}

// Once read_buffer is cleared, a read with no buffer completes at once with
// nothing, as without read_buffer, and takes nothing, plaintext or not.
@(test)
server_async_read_buffer_clear_stops_the_takes :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit{backing = context.allocator}
	s: Server_Async_Conn
	shim: Read_Buffer_Shim
	config := tcp_test_try_config(&stream)
	config.read_buffer = {take = read_buffer_shim_take, user = &shim}
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = config)
	server_async_read_buffer_clear(&s)
	tcp_test_record(&stream, &peer, .Application_Data, []u8{1, 2, 3})
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, nil), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 1)
	testing.expect_value(t, r.count, 0)
	testing.expect_value(t, r.error, nil)
	testing.expect_value(t, shim.takes, 0)
	tcp_test_close(t, &s, &stream, &a)
}

// A direct read opens a record straight into the caller's buffer, makes no
// operation and leaves no plaintext buffer held.
@(test)
server_async_read_direct_opens_into_the_callers_buffer :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
	tcp_test_record(&stream, &peer, .Application_Data, transmute([]u8)string("GET / HTTP/1.1"))
	reads := stream.reads
	buffer: [64]u8
	n, outcome, e := server_async_read_direct(&s, buffer[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Done)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, string(buffer[:n]), "GET / HTTP/1.1")
	testing.expect_value(t, stream.reads, reads)
	testing.expect_value(t, len(s._rx_plain), 0)
	testing.expect_value(t, len(s._rx_wire), 0)
	testing.expect_value(t, s._stats.direct_reads, 1)
	testing.expect(t, buffer[n] == 0, "the content type octet is not left behind")

	stream.empty_hint = true
	n, outcome, e = server_async_read_direct(&s, buffer[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Would_Block)
	testing.expect_value(t, len(s._rx_wire), 0)
	tcp_test_close(t, &s, &stream, &a)
}

// Records that came together are all read before the transport, and a
// buffer too small for a record gets it in parts, the rest kept.
@(test)
server_async_read_direct_reads_ahead_and_in_parts :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
	tcp_test_record(&stream, &peer, .Application_Data, transmute([]u8)string("abc"))
	tcp_test_record(&stream, &peer, .Application_Data, transmute([]u8)string("defg"))
	small: [2]u8
	n, outcome, _ := server_async_read_direct(&s, small[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Done)
	testing.expect_value(t, string(small[:n]), "ab")
	testing.expect(t, server_async_direct_pending(&s), "the rest and the next record are held")
	tries := stream.try_calls
	// The transport has nothing more; the hint says so too.
	stream.empty_hint = true
	n, outcome, _ = server_async_read_direct(&s, small[:])
	testing.expect_value(t, string(small[:n]), "c")
	big: [16]u8
	n, outcome, _ = server_async_read_direct(&s, big[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Done)
	testing.expect_value(t, string(big[:n]), "defg")
	testing.expect_value(t, stream.try_calls, tries)
	testing.expect(t, !server_async_direct_pending(&s))
	n, outcome, _ = server_async_read_direct(&s, big[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Would_Block)

	// A record that comes in two reads is read whole across them.
	stream.empty_hint = false
	stream.fragment = 7
	tcp_test_record(&stream, &peer, .Application_Data, transmute([]u8)string("split record"))
	n, outcome, _ = server_async_read_direct(&s, big[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Done)
	testing.expect_value(t, string(big[:n]), "split record")
	stream.fragment = 0
	tcp_test_close(t, &s, &stream, &a)
}

// close_notify ends the read side; a record whose tag fails leaves nothing
// of its plaintext in the caller's buffer and fails the connection.
@(test)
server_async_read_direct_end_and_bad_tag :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 2 {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
		buffer: [64]u8
		for &b in buffer {
			b = 0xAA
		}

		if mode == 0 {
			tcp_test_record(&stream, &peer, .Alert, []u8{1, 0})
			n, outcome, _ := server_async_read_direct(&s, buffer[:])
			testing.expect_value(t, n, 0)
			testing.expect_value(t, outcome, Server_Async_Direct.End)
		} else {
			tcp_test_record(&stream, &peer, .Application_Data, transmute([]u8)string("secret plaintext"))
			stream.input[len(stream.input) - 1] ~= 1
			n, outcome, e := server_async_read_direct(&s, buffer[:])
			testing.expect_value(t, n, 0)
			testing.expect_value(t, outcome, Server_Async_Direct.Failed)
			testing.expect(t, e != nil)
			inner := len("secret plaintext") + 1
			for b, i in buffer {
				if i < inner {
					testing.expectf(t, b == 0, "octet %d of the failed record is %x, not zero", i, b)
				} else {
					testing.expectf(t, b == 0xAA, "octet %d past the record changed", i)
				}
			}
			// The failure's alert goes out on the next pump.
			tcp_test_run(&stream)
			testing.expect(t, len(stream.output) > 0, "the alert was sent")
		}

		tcp_test_close(t, &s, &stream, &a)
	}
}

// A KeyUpdate that asks for ours is left to the asynchronous drive, which
// answers it; a connection with an operation in flight is not read directly.
@(test)
server_async_read_direct_falls_back :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
	tcp_test_record(&stream, &peer, .Handshake, []u8{24, 0, 0, 1, 1})
	buffer: [64]u8
	n, outcome, _ := server_async_read_direct(&s, buffer[:])
	testing.expect_value(t, n, 0)
	testing.expect_value(t, outcome, Server_Async_Direct.Fallback)
	testing.expect(t, s._queued, "the drive is queued to answer")
	sent := len(stream.output)
	tcp_test_run(&stream)
	testing.expect(t, len(stream.output) > sent, "the asynchronous drive sent our KeyUpdate")
	testing.expect_value(t, s._stats.sent_key_updates, 1)

	r: TCP_Test_Result
	op := tcp_test_op(&r)
	testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
	n, outcome, _ = server_async_read_direct(&s, buffer[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Fallback)
	tcp_test_close(t, &s, &stream, &a)
}

// A direct call claims the connection for its whole length: from inside it
// (one of its own callbacks) the connection is claimed and a nested direct
// read is refused, and the call's record and sequence numbers are intact.
// A pump inside it is a broken contract: server_async_pump asserts.
@(test)
server_async_read_direct_claims_the_connection :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
	tcp_test_record(&stream, &peer, .Application_Data, transmute([]u8)string("first"))
	stream.nested_on_try = &s
	stream.nested_outcome = .Done
	buffer: [64]u8
	n, outcome, _ := server_async_read_direct(&s, buffer[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Done)
	testing.expect_value(t, string(buffer[:n]), "first")
	testing.expect(t, stream.nested_claimed, "the connection is claimed inside the call")
	testing.expect_value(t, stream.nested_outcome, Server_Async_Direct.Fallback)
	testing.expect(t, !s._direct, "the claim ends with the call")
	tcp_test_record(&stream, &peer, .Application_Data, transmute([]u8)string("second"))
	n, outcome, _ = server_async_read_direct(&s, buffer[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Done)
	testing.expect_value(t, string(buffer[:n]), "second")
	tcp_test_close(t, &s, &stream, &a)
}

// A batch whose buffer the records source refuses is written as its first
// record only: a short write, full, and the rest goes with the next call.
@(test)
server_async_write_direct_short_when_the_batch_is_refused :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	records := new(Records_Test)
	defer free(records)
	records.refuse_batch = true
	config := tcp_test_try_config(&stream)
	config.records = { take = records_test_take, give = records_test_give, user = records }
	s: Server_Async_Conn
	_, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store, config = config)
	at := len(stream.output)
	big := make([]u8, 2 * MAX_PLAINTEXT_SIZE)
	defer delete(big)
	for &b, i in big {
		b = u8(i * 7)
	}
	one := [1][]u8{ big }
	n, outcome, _ := server_async_write_direct(&s, one[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Done)
	testing.expect_value(t, n, MAX_PLAINTEXT_SIZE)
	rest := [1][]u8{ big[n:] }
	n, outcome, _ = server_async_write_direct(&s, rest[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Done)
	testing.expect_value(t, n, MAX_PLAINTEXT_SIZE)
	plain: [dynamic]u8
	defer delete(plain)
	testing.expect_value(t, tcp_test_open_all(t, &receiver, stream.output[:], at, &plain), 2)
	testing.expect(t, bytes.equal(plain[:], big))
	tcp_test_close(t, &s, &stream, &a)
}

// A direct write seals the concatenation of its parts into a record and
// sends it at once, with no operation; whole records go as one batch, and a
// write that would leave a part record behind falls back.
@(test)
server_async_write_direct_seals_parts_and_sends_at_once :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	_, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
	at := len(stream.output)
	parts := [3][]u8{ transmute([]u8)string("ab"), nil, transmute([]u8)string("cdef") }
	n, outcome, e := server_async_write_direct(&s, parts[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Done)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, n, 6)
	testing.expect(t, stream.write == nil, "no operation went to the transport")
	testing.expect_value(t, stream.try_writes, 1)
	testing.expect_value(t, len(s._tx_wire), 0)

	big := make([]u8, 2 * MAX_PLAINTEXT_SIZE)
	defer delete(big)
	for &b, i in big {
		b = u8(i)
	}
	// Whole records go as one batch in one send.
	one := [1][]u8{ big }
	n, outcome, _ = server_async_write_direct(&s, one[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Done)
	testing.expect_value(t, n, len(big))
	testing.expect_value(t, stream.try_writes, 2)
	// A part record past whole ones, or more than a batch, falls back: the
	// asynchronous path keeps records full.
	ragged := [2][]u8{ big, transmute([]u8)string("x") }
	n, outcome, _ = server_async_write_direct(&s, ragged[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Fallback)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, stream.try_writes, 2)

	plain: [dynamic]u8
	defer delete(plain)
	testing.expect_value(t, tcp_test_open_all(t, &receiver, stream.output[:], at, &plain), 3)
	testing.expect_value(t, string(plain[:6]), "abcdef")
	testing.expect(t, bytes.equal(plain[6:], big))
	tcp_test_close(t, &s, &stream, &a)
}

// What the transport does not take of a direct write stays the
// connection's send: the next direct write falls back instead of passing
// it, the asynchronous path sends the rest first, and the records reach the
// peer in order.
@(test)
server_async_write_direct_keeps_order_under_backpressure :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 2 {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		_, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
		at := len(stream.output)
		if mode == 0 {
			stream.try_write_max = 10
		} else {
			stream.try_write_block = true
		}
		stream.hold_write = true
		first := [1][]u8{ transmute([]u8)string("first response") }
		n, outcome, _ := server_async_write_direct(&s, first[:])
		testing.expect_value(t, outcome, Server_Async_Direct.Done)
		testing.expect_value(t, n, len("first response"))
		testing.expect(t, s._tx.pending, "the rest is the connection's send")

		second := [1][]u8{ transmute([]u8)string("second") }
		n, outcome, _ = server_async_write_direct(&s, second[:])
		testing.expect_value(t, outcome, Server_Async_Direct.Fallback)
		testing.expect_value(t, n, 0)

		r: TCP_Test_Result
		op := tcp_test_op(&r)
		testing.expect_value(t, net.async_write(server_async_connection(&s), &op, second[0]), nil)
		stream.hold_write = false
		stream.try_write_max, stream.try_write_block = 0, false
		tcp_test_send(&stream)
		tcp_test_run(&stream)
		for stream.write != nil {
			tcp_test_send(&stream)
			tcp_test_run(&stream)
		}
		testing.expect_value(t, r.calls, 1)
		testing.expect_value(t, r.error, nil)

		third := [1][]u8{ transmute([]u8)string("third") }
		n, outcome, _ = server_async_write_direct(&s, third[:])
		testing.expect_value(t, outcome, Server_Async_Direct.Done)

		plain: [dynamic]u8
		defer delete(plain)
		testing.expect_value(t, tcp_test_open_all(t, &receiver, stream.output[:], at, &plain), 3)
		testing.expect_value(t, string(plain[:]), "first responsesecondthird")
		tcp_test_close(t, &s, &stream, &a)
	}
}

// A transport that fails a direct write fails the write direction only:
// later writes fail, and reads go on directly. A batch that would reach the
// write key's bound falls back, for the KeyUpdate to go first.
@(test)
server_async_write_direct_failure_and_key_bound :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
	limit := record_protection_limit(&server_async_keys(&s).write)
	saved := server_async_keys(&s).write.seq
	server_async_keys(&s).write.seq = limit - 2
	data := [1][]u8{ transmute([]u8)string("x") }
	_, outcome, _ := server_async_write_direct(&s, data[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Fallback)
	server_async_keys(&s).write.seq = saved

	stream.try_write_error = net.TCP_Send_Error.Connection_Closed
	n, outcome2, e := server_async_write_direct(&s, data[:])
	testing.expect_value(t, n, 0)
	testing.expect_value(t, outcome2, Server_Async_Direct.Failed)
	testing.expect_value(t, e, net.Network_Error(net.TCP_Send_Error.Connection_Closed))
	tcp_test_run(&stream)
	r: TCP_Test_Result
	op := tcp_test_op(&r)
	testing.expect(t, net.async_write(server_async_connection(&s), &op, data[0]) != nil)
	stream.try_write_error = nil

	tcp_test_record(&stream, &peer, .Application_Data, transmute([]u8)string("still read"))
	buffer: [32]u8
	got, read_outcome, _ := server_async_read_direct(&s, buffer[:])
	testing.expect_value(t, read_outcome, Server_Async_Direct.Done)
	testing.expect_value(t, string(buffer[:got]), "still read")
	tcp_test_close(t, &s, &stream, &a)
}

// A close after a direct write the transport took only in part waits for
// the rest: the data the caller was told was written goes out whole, never
// cancelled, and close_notify follows it.
@(test)
server_async_close_after_a_partial_direct_write_sends_it_whole_then_close_notify :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	stream: TCP_Test_Stream
	defer tcp_test_destroy(&stream)
	a := TCP_Test_Audit {
		backing = context.allocator,
	}
	s: Server_Async_Conn
	_, receiver, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
	at := len(stream.output)
	stream.try_write_max = 10
	stream.hold_write = true
	body := [1][]u8{ transmute([]u8)string("the last response of the connection") }
	n, outcome, _ := server_async_write_direct(&s, body[:])
	testing.expect_value(t, outcome, Server_Async_Direct.Done)
	testing.expect_value(t, n, len(body[0]))
	testing.expect(t, server_async_sending(&s), "the rest is still on its way")

	r: TCP_Test_Result
	op := tcp_test_op(&r)
	testing.expect_value(t, net.async_close(server_async_connection(&s), &op), nil)
	tcp_test_run(&stream)
	testing.expect_value(t, r.calls, 0)
	stream.hold_write = false
	for stream.write != nil {
		tcp_test_send(&stream)
		tcp_test_run(&stream)
	}
	testing.expect_value(t, r.calls, 1)
	testing.expect(t, !server_async_sending(&s))

	kinds: [dynamic]TLS_Content_Type
	defer delete(kinds)
	plain: [dynamic]u8
	defer delete(plain)
	for i := at; i < len(stream.output); {
		size := 5 + (int(stream.output[i + 3]) << 8 | int(stream.output[i + 4]))
		buffer: [MAX_CIPHERTEXT_SIZE]u8
		kind, opened, e := engine_record_open(&receiver, buffer[:], stream.output[i:i + size])
		if !testing.expect_value(t, e, nil) {
			break
		}
		append(&kinds, kind)
		append(&plain, ..opened)
		i += size
	}
	testing.expect_value(t, len(kinds), 2)
	if len(kinds) == 2 {
		testing.expect_value(t, kinds[0], TLS_Content_Type.Application_Data)
		testing.expect_value(t, kinds[1], TLS_Content_Type.Alert)
		testing.expect_value(t, string(plain[:len(body[0])]), string(body[0]))
		testing.expect_value(t, string(plain[len(body[0]):]), "\x01\x00")
	}
	tcp_test_clean(t, &s, &a)
}

// Application data between the pieces of a post-handshake message (a
// KeyUpdate split across records) fails the connection with
// Invalid_Post_Handshake on the direct path as on the asynchronous one,
// and none of it is delivered.
@(test)
server_async_application_data_inside_a_split_key_update_fails_both_paths :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for direct in ([]bool{true, false}) {
		stream: TCP_Test_Stream
		defer tcp_test_destroy(&stream)
		a := TCP_Test_Audit {
			backing = context.allocator,
		}
		s: Server_Async_Conn
		peer, _, _ := tcp_test_establish(t, &s, &stream, &a, store, config = tcp_test_try_config(&stream))
		tcp_test_record(&stream, &peer, .Handshake, []u8{24, 0})
		tcp_test_record(&stream, &peer, .Application_Data, transmute([]u8)string("smuggled"))
		buffer: [64]u8
		if direct {
			n, outcome, e := server_async_read_direct(&s, buffer[:])
			testing.expect_value(t, n, 0)
			testing.expect_value(t, outcome, Server_Async_Direct.Failed)
			testing.expect(t, e != nil)
			for b in buffer {
				testing.expect_value(t, b, 0)
			}
		} else {
			r: TCP_Test_Result
			op := tcp_test_op(&r)
			testing.expect_value(t, net.async_read(server_async_connection(&s), &op, buffer[:]), nil)
			tcp_test_run(&stream)
			testing.expect_value(t, r.calls, 1)
			testing.expect_value(t, r.count, 0)
			testing.expect(t, r.error != nil)
		}
		testing.expectf(t, engine_server_async_failure(&s) == Error(IO_Error.Invalid_Post_Handshake), "direct %v: %v", direct, engine_server_async_failure(&s))
		tcp_test_run(&stream)
		tcp_test_close(t, &s, &stream, &a)
	}
}
