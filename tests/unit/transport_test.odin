package async

import "base:sanitizer"
import "core:io"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import budget "budget"
import rt "runtime"
import tls_api "tls"

// A deadline converts to a tick and to wall time and back within one runtime,
// to within the time the conversions themselves take.
@(test)
deadline_conversions_round_trip :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	slack :: 500 * time.Millisecond // Ten times the conversions; a busy runner stalls longer than 50 ms.

	d := deadline_after(&r, 2 * time.Second)
	tick := deadline_to_tick(&r, d)
	ahead := time.tick_diff(time.tick_now(), tick)
	testing.expectf(t, ahead > 2 * time.Second - slack && ahead <= 2 * time.Second, "tick %v ahead", ahead)
	back := deadline_from_tick(&r, tick)
	testing.expect_value(t, back.epoch, r.epoch)
	testing.expectf(t, abs(back.at - d.at) < i64(slack), "tick round trip off by %v", back.at - d.at)

	wall := deadline_to_time(&r, d)
	later := time.diff(time.now(), wall)
	testing.expectf(t, later > 2 * time.Second - slack && later <= 2 * time.Second, "time %v ahead", later)
	again := deadline_from_time(&r, wall)
	testing.expect_value(t, again.epoch, r.epoch)
	testing.expectf(t, abs(again.at - d.at) < i64(slack), "time round trip off by %v", again.at - d.at)

	// Zero is no deadline both ways, and never expires.
	testing.expect_value(t, deadline_to_tick(&r, {}), time.Tick{})
	testing.expect_value(t, deadline_to_time(&r, {}), time.Time{})
	testing.expect_value(t, deadline_from_tick(&r, {}), Deadline{})
	testing.expect_value(t, deadline_from_time(&r, {}), Deadline{})
	testing.expect(t, !deadline_expired(&r, {}))

	testing.expect(t, !deadline_expired(&r, d))
	past := deadline_from_time(&r, time.time_add(time.now(), -time.Second))
	testing.expect(t, past.at > 0 && deadline_expired(&r, past))
	testing.expect(t, deadline_expired(&r, deadline_from_tick(&r, time.tick_add(time.tick_now(), -time.Second))))
}

// A deadline from another runtime's epoch means nothing on this clock: it
// converts as already expired.
@(test)
deadline_of_another_runtime_is_expired :: proc(t: ^testing.T) {
	a, b: Runtime
	testing.expect(t, init(&a, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&a) == nil)
	testing.expect(t, init(&b, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&b) == nil)
	testing.expect(t, a.epoch != b.epoch)

	elsewhere := deadline_after(&b, time.Hour)
	testing.expect(t, deadline_expired(&a, elsewhere))
	// Read the clock after converting: the result is already behind it.
	tick := deadline_to_tick(&a, elsewhere)
	testing.expect(t, tick != {} && time.tick_diff(time.tick_now(), tick) < 0)
	wall := deadline_to_time(&a, elsewhere)
	testing.expect(t, wall != {} && time.diff(time.now(), wall) < 0)
	testing.expect(t, !deadline_expired(&b, elsewhere))
}

@(test)
net_errors_map_to_runtime_errors :: proc(t: ^testing.T) {
	testing.expect_value(t, error_from_net(nil), Error{})
	testing.expect_value(t, error_from_net(net.Connection_Error.None), Error{})
	Case :: struct {
		cause: net.Network_Error,
		want:  Error,
	}
	// Each cause is the per-call enum core:net reported, as it is; is_timeout
	// tells the timeouts.
	cases := []Case {
		{net.TCP_Recv_Error.Timeout, net.TCP_Recv_Error.Timeout},
		{net.TCP_Send_Error.Timeout, net.TCP_Send_Error.Timeout},
		{net.Dial_Error.Timeout, net.Dial_Error.Timeout},
		{net.Dial_Error.Network_Unreachable, net.Dial_Error.Network_Unreachable},
		{net.Connection_Error.Cancelled, net.Connection_Error.Cancelled},
		{net.Connection_Error.Peer_Closed, net.Connection_Error.Peer_Closed},
		{net.TCP_Recv_Error.Connection_Closed, net.TCP_Recv_Error.Connection_Closed},
		{net.TCP_Send_Error.Connection_Closed, net.TCP_Send_Error.Connection_Closed},
		{net.Connection_Error.Closed, net.Connection_Error.Closed},
		{net.Connection_Error.No_Progress, net.Connection_Error.No_Progress},
		{net.Dial_Error.Refused, net.Dial_Error.Refused},
		{net.Connection_Error.Protocol_Failed, net.Connection_Error.Protocol_Failed},
		{net.Shutdown_Error.Connection_Closed, net.Shutdown_Error.Connection_Closed},
		{net.Resolve_Error.Unable_To_Resolve, net.Resolve_Error.Unable_To_Resolve},
	}
	for c in cases {
		e := error_from_net(c.cause)
		testing.expectf(t, e == c.want, "%v -> %v", c.cause, e)
	}
	testing.expect(t, is_timeout(error_from_net(net.TCP_Recv_Error.Timeout)) && is_timeout(error_from_net(net.Dial_Error.Timeout)))
	testing.expect(t, is_timeout(.Deadline_Exceeded) && !is_timeout(net.Dial_Error.Refused))
	testing.expect(t, is_network_error(net.Dial_Error.Refused) && !is_network_error(.EOF))
}

@(test)
tls_errors_map_to_runtime_errors :: proc(t: ^testing.T) {
	testing.expect_value(t, error_from_tls(nil), Error{})
	testing.expect_value(t, error_from_tls(net.TCP_Recv_Error.Timeout), net.TCP_Recv_Error.Timeout)
	refused := error_from_tls(net.Dial_Error.Refused)
	testing.expect_value(t, refused, net.Dial_Error.Refused)
	testing.expect_value(t, error_from_tls(tls_api.Protocol_Error.Close_Notify), .EOF)
	testing.expect_value(t, error_from_tls(tls_api.General_Error.Cancelled), .Host_Cancelled)
	testing.expect_value(t, error_from_tls(io.Error.EOF), .EOF)
	allocation := error_from_tls(mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, allocation, mem.Allocator_Error.Out_Of_Memory)
	// A certificate or handshake failure, and invalid peer data, are
	// Protocol_Failed (docs/errors.md, row 17).
	protocol_failed := net.Connection_Error.Protocol_Failed
	failures := []TLS_Error{tls_api.Protocol_Error.Bad_Certificate, io.Error.Unknown, io.Error.Unexpected_EOF, tls_api.General_Error.Early_Data_Rejected}
	for failure in failures {
		e := error_from_tls(failure)
		testing.expectf(t, e == protocol_failed, "%v -> %v", failure, e)
	}
	// A configuration the engine refused is the caller's (row 16), and the
	// other local General_Errors each take their row.
	Row :: struct {
		failure: TLS_Error,
		want:    Error,
	}
	rows := []Row {
		{tls_api.General_Error.Invalid_Config, General_Error.Invalid_Config},
		{tls_api.General_Error.Invalid_Trust_Roots, General_Error.Invalid_Config},
		{tls_api.Certificate_Error.Key_Mismatch, General_Error.Invalid_Config},
		{tls_api.General_Error.Invalid_Input, General_Error.Invalid_Config},
		{tls_api.General_Error.Invalid_SNI_Hostname, General_Error.Invalid_Config},
		{tls_api.General_Error.Deadline_Unsupported, .Unsupported_Operation},
		{tls_api.General_Error.Invalid_State, .Wrong_Phase},
		{tls_api.General_Error.Limit_Exceeded, .Capacity},
		{tls_api.General_Error.Address_Refused, .Policy_Refused},
		{tls_api.General_Error.Name_Resolution_Failed, net.Resolve_Error.Unable_To_Resolve},
		// The system failed the engine without an error number: the cause.
		{tls_api.General_Error.Clock_Unavailable, TLS_General_Error.Clock_Unavailable},
	}
	for row in rows {
		e := error_from_tls(row.failure)
		testing.expectf(t, e == row.want, "%v -> %v", row.failure, e)
	}
	// A core:net cause the engine kept as a whole net.Network_Error (a
	// socket closed or shut down under it) is unpacked to itself (row 20),
	// not reported as the peer breaking the protocol.
	shut := error_from_tls(net.Network_Error(net.Shutdown_Error.Connection_Closed))
	testing.expect_value(t, shut, net.Shutdown_Error.Connection_Closed)
	closed := error_from_tls(net.Network_Error(net.TCP_Recv_Error.Connection_Closed))
	testing.expect_value(t, closed, net.TCP_Recv_Error.Connection_Closed)
}

// The facade's declarations keep the shapes plans 021-024 build on.
@(test)
transport_declares_the_stream_interface :: proc(t: ^testing.T) {
	testing.expect(t, ALPN_HTTP1 == "http/1.1")
	testing.expect(t, ALPN_H2 == "h2")
	testing.expect(t, STREAM_DEFAULT_STAGING == 16 * 1024)

	s: Stream
	testing.expect(t, s.kind == .TCP && s.protocol == "")

	drive: proc(_: ^Stream) -> Error = stream_drive
	read: proc(_: ^Stream, _: []u8, _: Deadline) -> (int, Error) = stream_read
	write: proc(_: ^Stream, _: []u8, _: Deadline) -> (int, Error) = stream_write
	write_parts: proc(_: ^Stream, _: [][]u8, _: Deadline) -> (int, Error) = stream_write_parts
	wait: proc(_: ^Stream, _, _: bool, _: Deadline) -> Error = stream_wait
	close: proc(_: ^Stream, _: Deadline) -> Error = stream_close
	abort: proc(_: ^Stream) = stream_abort
	quiescent: proc(_: ^Stream) -> bool = stream_quiescent
	destroy: proc(_: ^Stream) = stream_destroy
	connection: proc(_: ^Stream) -> (net.Async_Connection, Error) = stream_connection
	peer: proc(_: ^Stream) -> Peer_Identity = stream_peer_identity
	close_write: proc(_: ^Stream) -> Error = stream_close_write
	failure: proc(_: ^Stream) -> Error = stream_failure
	dns_status: proc(_: ^Stream) -> DNS_Status = stream_dns_status
	idle: proc(_: ^Stream) -> bool = stream_idle
	testing.expect(t, idle != nil && write_parts != nil && dns_status != nil && close_write != nil)
	testing.expect(t, drive != nil && read != nil && write != nil && wait != nil && close != nil)
	testing.expect(t, abort != nil && quiescent != nil && destroy != nil && connection != nil)
	testing.expect(t, peer != nil && failure != nil)

	to_tick: proc(_: ^Runtime, _: Deadline) -> time.Tick = deadline_to_tick
	to_time: proc(_: ^Runtime, _: Deadline) -> time.Time = deadline_to_time
	from_tick: proc(_: ^Runtime, _: time.Tick) -> Deadline = deadline_from_tick
	from_time: proc(_: ^Runtime, _: time.Time) -> Deadline = deadline_from_time
	expired: proc(_: ^Runtime, _: Deadline) -> bool = deadline_expired
	from_net: proc(_: net.Network_Error) -> Error = error_from_net
	from_tls: proc(_: TLS_Error) -> Error = error_from_tls
	testing.expect(t, to_tick != nil && to_time != nil && from_tick != nil && from_time != nil)
	testing.expect(t, expired != nil && from_net != nil && from_tls != nil)
}

// stream_write_parts refuses a Stream that is missing or was never begun, as
// stream_write does, whatever the parts.
@(test)
stream_write_parts_needs_an_open_stream :: proc(t: ^testing.T) {
	data := [3]u8{1, 2, 3}
	parts := [2][]u8{data[:1], data[1:]}
	n, error := stream_write_parts(nil, parts[:], {})
	testing.expect(t, n == 0 && error == .Not_Initialized)
	s: Stream
	n, error = stream_write_parts(&s, parts[:], {})
	testing.expect(t, n == 0 && error == .Not_Initialized)
	n, error = stream_write_parts(&s, nil, {})
	testing.expect(t, n == 0 && error == .Not_Initialized)
}

// A Stream that is missing, never begun or copied from another is not idle.
@(test)
stream_idle_is_false_without_an_open_stream :: proc(t: ^testing.T) {
	testing.expect(t, !stream_idle(nil))
	s: Stream
	testing.expect(t, !stream_idle(&s))
}

// A begin that fails leaves the Stream holding only its failure
// (docs/errors.md, section 2): stream_failure reads it, a new begin starts
// over instead of answering .Already_Initialized, stream_destroy zeroes it.
@(test)
failed_begin_keeps_its_failure :: proc(t: ^testing.T) {
	_, error, restarted := run_on_task(t, proc(p: ^Wait_Probe) {
		s := new(Stream)
		defer free(s)
		s^ = {
			kind     = .TLS_Server,
			_self    = s,
			_runtime = &p.r,
			_task    = &p.task,
			_phase   = .Handshaking,
		}
		_ = stream_unwind(s, General_Error.Invalid_Config, tls_api.Certificate_Error.Key_Mismatch)
		p.error = s._error
		// stream_failure gives the certificate cause; stream_tls_failure keeps
		// the TLS error.
		p.flag = stream_failure(s) == Certificate_Error.Key_Mismatch &&
			stream_tls_failure(s) == TLS_Error(tls_api.Certificate_Error.Key_Mismatch) &&
			stream_begin_check(s, &p.task) == nil
		stream_destroy(s)
		p.flag = p.flag && s._self == nil && stream_failure(s) == nil
	})
	testing.expect_value(t, error, General_Error.Invalid_Config)
	testing.expect(t, restarted, "the TLS failure is kept, a new begin may start, destroy zeroes it")
}

// Closing a Stream that failed keeps its failure: an operation after the
// close reports what broke it, not .Handle_Closed.
@(test)
stream_close_keeps_a_failure :: proc(t: ^testing.T) {
	_, error, kept := run_on_task(t, proc(p: ^Wait_Probe) {
		s := new(Stream)
		defer free(s)
		b := new(Stream_Bridge)
		defer free(b)
		b.close_submitted, b.close_done, b.abandoned = true, true, true
		s^ = {
			kind     = .TCP,
			_self    = s,
			_runtime = &p.r,
			_task    = &p.task,
			_phase   = .Failed,
			_error   = .Deadline_Exceeded,
			_bridge  = b,
		}
		p.error = stream_close(s, {})
		buffer: [4]u8
		_, read := stream_read(s, buffer[:], {})
		_, write := stream_write(s, buffer[:], {})
		p.flag = read == Error(.Deadline_Exceeded) && write == Error(.Deadline_Exceeded) && stream_quiescent(s)
	})
	testing.expect_value(t, error, nil)
	testing.expect(t, kept, "the failure outlives the close")
}

// The runtime Error a bridge kept when core:net could not carry it is what the
// Stream returns for the Unknown the TLS engine reported.
@(test)
stream_net_error_returns_the_kept_cause :: proc(t: ^testing.T) {
	s: Stream
	b: Stream_Bridge
	s._bridge = &b
	testing.expect_value(t, stream_net_error(&s, net.TCP_Recv_Error.Unknown), net.TCP_Recv_Error.Unknown)
	b.transport.cause = Platform_Error(54)
	testing.expect_value(t, stream_net_error(&s, net.TCP_Recv_Error.Unknown), error_from_runtime(b.transport.cause))
	testing.expect_value(t, stream_net_error(&s, net.Connection_Error.Close_Failed), error_from_runtime(b.transport.cause))
	testing.expect_value(t, stream_net_error(&s, net.TCP_Recv_Error.Timeout), .Deadline_Exceeded)
}

// Creating a Stream counts its record and its staging buffer, and destroying
// it gives those bytes back. It holds no outgoing buffer until it writes.
@(test)
server_gauge_counts_a_streams_staging :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	source := Load_Source {
		gauge   = &gauge,
		backing = context.allocator,
	}
	allocator := load_allocator(&source)
	staging := 4096
	stream: Stream
	stream._allocator = allocator
	stream._config.staging_bytes = staging
	error := stream_tls_new(&stream)
	testing.expect_value(t, error, nil)
	want := i64(size_of(Stream_TLS) + staging)
	testing.expect_value(t, load_gauge_bytes(&gauge), want)
	if stream._tls != nil {
		testing.expect(t, stream._tls.outgoing == nil, "no outgoing while idle")
		stream_tls_free(stream._tls, allocator)
	}
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(0))
}

// A write's outgoing buffer is one record's for a write up to it and a
// batch's past it, whole records of the write up to STREAM_TLS_WRITE_BYTES;
// it comes from the Stream's records when it has them, else its allocator,
// and goes back zeroed.
@(test)
stream_tls_outgoing_is_taken_per_write :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	source := Load_Source {
		gauge   = &gauge,
		backing = context.allocator,
	}
	allocator := load_allocator(&source)
	stream: Stream
	stream._allocator = allocator
	stream._config.staging_bytes = 16
	testing.expect_value(t, stream_tls_new(&stream), nil)
	defer stream_tls_free(stream._tls, allocator)
	tls := stream._tls
	idle := load_gauge_bytes(&gauge)

	cases := [?]struct {
		size, length, class: int,
	} {
		{200, 200, TLS_RECORD_BYTES},
		{40000, 2 * TLS_MAX_PLAINTEXT, TLS_BATCH_BYTES},
		{TLS_MAX_PLAINTEXT + 1, TLS_MAX_PLAINTEXT, TLS_RECORD_BYTES},
		{1 << 20, STREAM_TLS_WRITE_BYTES, TLS_BATCH_BYTES},
	}
	for c in cases {
		testing.expect_value(t, stream_tls_outgoing_take(&stream, c.size), nil)
		testing.expect_value(t, len(tls.outgoing), c.length)
		testing.expect_value(t, tls.outgoing_class, c.class)
		testing.expect(t, load_gauge_bytes(&gauge) - idle >= i64(c.class), "from the allocator")
		stream_tls_outgoing_give(tls, allocator)
		testing.expect(t, tls.outgoing == nil, "given back")
		testing.expect_value(t, load_gauge_bytes(&gauge), idle)
	}

	pool_gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &pool_gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	records: TLS_Record_Source
	tls.records = tls_record_source_init(&records, &pool, context.allocator)
	// On a worker, whose shard serves the take.
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	testing.expect_value(t, stream_tls_outgoing_take(&stream, 40000), nil)
	testing.expect_value(t, len(tls.outgoing), 2 * TLS_MAX_PLAINTEXT)
	testing.expect_value(t, records.held, TLS_BATCH_BYTES)
	testing.expect_value(t, load_gauge_bytes(&gauge), idle)
	for &b in tls.outgoing {
		b = 0xab
	}
	buffer := raw_data(tls.outgoing)
	stream_tls_outgoing_give(tls, allocator)
	testing.expect_value(t, records.held, 0)
	// A peek into the given slot, past the pool's link.
	sanitizer.address_unpoison(buffer[:2 * TLS_MAX_PLAINTEXT])
	last := 2 * TLS_MAX_PLAINTEXT - 1
	testing.expect(t, buffer[size_of(budget.Block_Link)] == 0 && buffer[last] == 0, "zeroed")
	tls.records = {}
}

// A batch's outgoing buffer the pool refuses (the connection's scope has no
// room for it) falls back to one record's, so the write still goes out, a
// record at a time; only a refused record's fails the write.
@(test)
stream_tls_outgoing_falls_back_to_one_record :: proc(t: ^testing.T) {
	scope, created := budget.create_root({ bytes = TLS_RECORD_BYTES })
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	testing.expect_value(t, bound, nil)
	defer budget.binding_release(&binding)
	allocator := budget.allocator(binding)

	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	records: TLS_Record_Source
	stream: Stream
	stream._allocator = context.allocator
	stream._config.staging_bytes = 16
	testing.expect_value(t, stream_tls_new(&stream), nil)
	defer stream_tls_free(stream._tls, context.allocator)
	tls := stream._tls
	tls.records = tls_record_source_init(&records, &pool, allocator)
	defer tls.records = {}

	testing.expect_value(t, stream_tls_outgoing_take(&stream, 1 << 20), nil)
	testing.expect_value(t, len(tls.outgoing), TLS_MAX_PLAINTEXT)
	testing.expect_value(t, tls.outgoing_class, TLS_RECORD_BYTES)
	held := tls.outgoing
	tls.outgoing = nil
	error := stream_tls_outgoing_take(&stream, 1 << 20)
	testing.expect(t, error == Error(mem.Allocator_Error.Out_Of_Memory), "a record refused")
	tls.outgoing = held
	stream_tls_outgoing_give(tls, context.allocator)
	testing.expect_value(t, records.held, 0)
}

// With the batch pool empty (plan 148: an empty pool refuses as a full
// scope does), a write's outgoing buffer falls back to one record of the
// connection's unit.
@(test)
stream_tls_outgoing_falls_back_to_a_record_when_the_batches_run_out :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	records: TLS_Record_Source
	stream: Stream
	stream._allocator = context.allocator
	stream._config.staging_bytes = 16
	testing.expect_value(t, stream_tls_new(&stream), nil)
	defer stream_tls_free(stream._tls, context.allocator)
	tls := stream._tls
	tls.records = tls_record_source_init(&records, &pool, context.allocator)
	defer tls.records = {}

	batch := tls.records.take(tls.records.user, TLS_BATCH_BYTES)
	testing.expect(t, batch != nil, "the only batch")
	testing.expect_value(t, stream_tls_outgoing_take(&stream, 1 << 20), nil)
	testing.expect_value(t, tls.outgoing_class, TLS_RECORD_BYTES)
	stream_tls_outgoing_give(tls, context.allocator)
	tls.records.give(tls.records.user, batch, TLS_BATCH_BYTES)
	testing.expect_value(t, records.held, 0)
	tls_record_source_end(&records)
}

// A Stream waits for records only over TLS, and only while its outgoing
// take queued for a unit (or its engine stalled for one): never a cleartext
// Stream.
@(test)
stream_waits_for_records_only_while_a_take_waits :: proc(t: ^testing.T) {
	plain: Stream
	testing.expect(t, !stream_waits_for_records(&plain), "a cleartext Stream waits for records")
	stream: Stream
	stream._allocator = context.allocator
	stream._config.staging_bytes = 16
	testing.expect_value(t, stream_tls_new(&stream), nil)
	defer stream_tls_free(stream._tls, context.allocator)
	testing.expect(t, !stream_waits_for_records(&stream), "a TLS Stream waits before any take")
	stream._tls.outgoing_waits = true
	testing.expect(t, stream_waits_for_records(&stream), "a queued outgoing take")
}

// A read the TLS engine refuses because its transport closed is the Stream's
// .Handle_Closed, as for a refused write, not core:net's raw Closed.
@(test)
stream_tls_submit_read_maps_a_refused_read_as_the_stream_does :: proc(t: ^testing.T) {
	engine := new(tls_api.Async_Conn)
	defer free(engine)
	engine.initialized = true
	engine.transport_closed = true
	tls := new(Stream_TLS)
	defer free(tls)
	tls.client = engine
	tls.staging = make([]u8, 16)
	defer delete(tls.staging)
	tls.read.callback = proc(operation: ^net.Async_Operation) {}
	s: Stream
	s._tls = tls
	testing.expect_value(t, stream_tls_submit_read(&s), Error(.Handle_Closed))
	testing.expect_value(t, tls.read_error, net.Network_Error(net.Connection_Error.Closed))
}

// A read that ends a linger says why: the peer's end, or a failure.
@(test)
linger_end_of_read_tells_the_peers_end_from_a_failure :: proc(t: ^testing.T) {
	testing.expect_value(t, linger_end_of_read(.EOF), Linger_End.Peer_Closed)
	testing.expect_value(t, linger_end_of_read(.Handle_Closed), Linger_End.Read_Failed)
	testing.expect_value(t, linger_end_of_read(net.TCP_Recv_Error.Connection_Closed), Linger_End.Read_Failed)
}

// stream_linger records why it ended: a failed read before its bound, its
// bound once that passed whatever the read found, and nothing for a Stream
// that never lingered. stream_linger_end reads the record. The Stream's
// socket names no descriptor, so every read fails.
@(test)
stream_linger_records_why_it_ended :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer testing.expect(t, destroy(&r) == nil)
	testing.expect_value(t, stream_linger_end(nil), Linger_End.None)

	lingering := Stream {
		kind    = .TCP,
		_socket = {_runtime = &r},
		_phase  = .Closing,
		_linger = {active = true, until = deadline_after(&r, time.Hour)},
	}
	testing.expect_value(t, stream_linger(&lingering, &lingering._linger, {}), Resume_Result.Done)
	testing.expect_value(t, lingering._linger.ended, Linger_End.Read_Failed)
	testing.expect(t, lingering._linger.done && !lingering._linger.active)
	testing.expect_value(t, stream_linger_end(&lingering), Linger_End.Read_Failed)

	past := Stream {
		kind    = .TCP,
		_socket = {_runtime = &r},
		_phase  = .Closing,
		_linger = {active = true, until = deadline_from_tick(&r, time.tick_add(time.tick_now(), -time.Second))},
	}
	testing.expect_value(t, stream_linger(&past, &past._linger, {}), Resume_Result.Done)
	testing.expect_value(t, stream_linger_end(&past), Linger_End.Deadline)

	failed := Stream {
		kind    = .TCP,
		_socket = {_runtime = &r},
		_phase  = .Failed,
	}
	testing.expect_value(t, stream_linger(&failed, &failed._linger, {}), Resume_Result.Done)
	testing.expect(t, failed._linger.done)
	testing.expect_value(t, stream_linger_end(&failed), Linger_End.None)

	// A bridged Stream's linger is its bridge's.
	b: Stream_Bridge
	b.transport.linger_ended = .Peer_Closed
	bridged := Stream {
		_bridge = &b,
	}
	testing.expect_value(t, stream_linger_end(&bridged), Linger_End.Peer_Closed)
}

// A lazy Stream (an accepted TLS server's) holds no staging until its engine
// has plaintext for a read: then it takes a record buffer from its records,
// counted and charged as they are, falling back to its allocator, counted on
// the gauge, when it has none. It gives the buffer back once read, with what
// the read wrote zeroed, so the next connection to take it sees none of it.
@(test)
stream_tls_lazy_staging_is_held_only_while_unread :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	source := Load_Source {
		gauge   = &gauge,
		backing = context.allocator,
	}
	allocator := load_allocator(&source)
	stream: Stream
	stream._allocator = allocator
	stream._config.staging_bytes = STREAM_DEFAULT_STAGING
	testing.expect_value(t, stream_tls_new(&stream, lazy_staging = true), nil)
	defer stream_tls_free(stream._tls, allocator)
	tls := stream._tls
	idle := load_gauge_bytes(&gauge)
	testing.expect(t, tls.staging == nil, "no staging until a read has plaintext")

	// No records: the Stream's allocator, counted on the gauge.
	staging := stream_tls_staging_take(&stream)
	testing.expect_value(t, len(staging), STREAM_DEFAULT_STAGING)
	testing.expect(t, load_gauge_bytes(&gauge) - idle >= i64(TLS_RECORD_BYTES), "counted on the gauge")
	tls.staged_end = 5
	stream_tls_staging_give(tls, allocator)
	testing.expect(t, tls.staging == nil, "given back")
	testing.expect_value(t, load_gauge_bytes(&gauge), idle)

	// From the records, on a worker, so the buffer stays a spare to look at.
	pool_gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &pool_gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	records: TLS_Record_Source
	tls.records = tls_record_source_init(&records, &pool, context.allocator)
	defer tls.records = {}
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	staging = stream_tls_staging_take(&stream)
	testing.expect_value(t, records.held, TLS_RECORD_BYTES)
	testing.expect_value(t, load_gauge_bytes(&gauge), idle)
	// A read the engine completed and the Stream has not read yet: zeroed
	// too when the Stream goes before it reads it.
	copy(staging, "secret request")
	tls.read.result.count = len("secret request")
	buffer := raw_data(staging)
	stream_tls_staging_give(tls, allocator)
	testing.expect_value(t, records.held, 0)
	// A peek into the given slot: the pool poisoned it and keeps its link
	// in the first octets.
	sanitizer.address_unpoison(buffer[:len("secret request")])
	for i in size_of(budget.Block_Link) ..< len("secret request") {
		testing.expectf(t, buffer[i] == 0, "byte %d not zeroed", i)
	}

	// Taken again: a record of a new unit.
	again := stream_tls_staging_take(&stream)
	testing.expect(t, len(again) > 0, "taken again")
	tls.read.result.count = 0
	stream_tls_staging_give(tls, allocator)
}

// A records scope with no room refuses the staging: the take comes back
// empty, which fails the connection as a refused record buffer does, and
// takes nothing from the pool.
@(test)
stream_tls_lazy_staging_refused_by_the_scope_takes_nothing :: proc(t: ^testing.T) {
	scope, created := budget.create_root({ bytes = 1024 })
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	binding, bound := budget.create(scope)
	testing.expect_value(t, bound, nil)
	defer budget.binding_release(&binding)
	gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved
	records: TLS_Record_Source
	stream: Stream
	stream._allocator = context.allocator
	stream._config.staging_bytes = STREAM_DEFAULT_STAGING
	testing.expect_value(t, stream_tls_new(&stream, lazy_staging = true), nil)
	defer stream_tls_free(stream._tls, context.allocator)
	tls := stream._tls
	tls.records = tls_record_source_init(&records, &pool, budget.allocator(binding))
	defer tls.records = {}
	testing.expect(t, len(stream_tls_staging_take(&stream)) == 0, "refused")
	testing.expect(t, tls.staging == nil)
	testing.expect_value(t, records.held, 0)
	testing.expect_value(t, budget.sharded_pool_view(&pool.records, "").used, 0)
}

// A read the engine started and never completed may have copied plaintext
// into the staging without reporting it (abandon resets its count): the
// whole buffer goes back zeroed.
@(test)
stream_tls_lazy_staging_of_an_unfinished_read_goes_back_zeroed :: proc(t: ^testing.T) {
	stream: Stream
	stream._allocator = context.allocator
	stream._config.staging_bytes = STREAM_DEFAULT_STAGING
	testing.expect_value(t, stream_tls_new(&stream, lazy_staging = true), nil)
	defer stream_tls_free(stream._tls, context.allocator)
	tls := stream._tls
	pool_gauge: Load_Gauge
	pool: TLS_Record_Pool
	region := tls_records_test_pool(t, &pool, &pool_gauge, TLS_UNIT_RECORDS, 1)
	defer pool_region_free(region)
	defer tls_record_pool_destroy(&pool)
	records: TLS_Record_Source
	tls.records = tls_record_source_init(&records, &pool, context.allocator)
	defer tls.records = {}
	saved := rt._worker_number
	rt._worker_number = 1
	defer rt._worker_number = saved

	staging := stream_tls_staging_take(&stream)
	testing.expect_value(t, len(staging), STREAM_DEFAULT_STAGING)
	for &b in staging {
		b = 's'
	}
	tls.read_started, tls.read_done = true, false
	tls.read.result.count = 0
	buffer := raw_data(staging)
	stream_tls_staging_give(tls, context.allocator)
	tls.read_started = false
	testing.expect_value(t, records.held, 0)
	// A peek into the given slot, past the pool's link.
	sanitizer.address_unpoison(buffer[:STREAM_DEFAULT_STAGING])
	zero := 0
	for i in size_of(budget.Block_Link) ..< STREAM_DEFAULT_STAGING {
		zero += int(buffer[i] == 0)
	}
	testing.expect_value(t, zero, STREAM_DEFAULT_STAGING - size_of(budget.Block_Link))
}
