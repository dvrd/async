package async

import "core:io"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import tls_api "tls"

// A deadline converts to a tick and to wall time and back within one runtime,
// to within the time the conversions themselves take.
@(test)
deadline_conversions_round_trip :: proc(t: ^testing.T) {
	r: Runtime
	testing.expect(t, init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer testing.expect(t, destroy(&r).kind == .None)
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
	testing.expect(t, init(&a, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer testing.expect(t, destroy(&a).kind == .None)
	testing.expect(t, init(&b, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer testing.expect(t, destroy(&b).kind == .None)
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
		kind:  Error_Kind,
	}
	cases := []Case {
		{net.TCP_Recv_Error.Timeout, .Timeout},
		{net.TCP_Send_Error.Timeout, .Timeout},
		{net.Dial_Error.Timeout, .Timeout},
		{net.Connection_Error.Cancelled, .Cancelled},
		{net.Connection_Error.Peer_Closed, .Peer_Closed},
		{net.TCP_Recv_Error.Connection_Closed, .Peer_Closed},
		{net.TCP_Send_Error.Connection_Closed, .Peer_Closed},
		{net.Connection_Error.Closed, .Closed},
		{net.Connection_Error.No_Progress, .No_Progress},
		{net.Dial_Error.Refused, .Network_Error},
		{net.Connection_Error.Protocol_Failed, .Network_Error},
	}
	for c in cases {
		e := error_from_net(c.cause)
		testing.expectf(t, e.kind == c.kind && e.network_cause == c.cause, "%v -> %v", c.cause, e)
	}
}

@(test)
tls_errors_map_to_runtime_errors :: proc(t: ^testing.T) {
	testing.expect_value(t, error_from_tls(nil), Error{})
	testing.expect_value(t, error_from_tls(net.TCP_Recv_Error.Timeout).kind, Error_Kind.Timeout)
	refused := error_from_tls(net.Dial_Error.Refused)
	testing.expect(t, refused.kind == .Network_Error && refused.network_cause == net.Network_Error(net.Dial_Error.Refused))
	testing.expect_value(t, error_from_tls(tls_api.Protocol_Error.Close_Notify).kind, Error_Kind.Peer_Closed)
	testing.expect_value(t, error_from_tls(tls_api.General_Error.Cancelled).kind, Error_Kind.Cancelled)
	testing.expect_value(t, error_from_tls(io.Error.EOF).kind, Error_Kind.Peer_Closed)
	allocation := error_from_tls(mem.Allocator_Error.Out_Of_Memory)
	testing.expect(t, allocation.kind == .Allocation_Failed && allocation.allocation_cause == .Out_Of_Memory)
	// A certificate or handshake failure, and invalid peer data, are
	// .Network_Error with Protocol_Failed (docs/errors.md, row 17).
	protocol_failed := net.Network_Error(net.Connection_Error.Protocol_Failed)
	failures := []TLS_Error{tls_api.Protocol_Error.Bad_Certificate, io.Error.Unknown, io.Error.Unexpected_EOF, tls_api.General_Error.Early_Data_Rejected}
	for failure in failures {
		e := error_from_tls(failure)
		testing.expectf(t, e.kind == .Network_Error && e.network_cause == protocol_failed, "%v -> %v", failure, e)
	}
	// A configuration the engine refused is the caller's (row 16), and the
	// other local General_Errors each take their row.
	Row :: struct {
		failure: TLS_Error,
		kind:    Error_Kind,
	}
	rows := []Row {
		{tls_api.General_Error.Invalid_Config, .Invalid_Config},
		{tls_api.General_Error.Invalid_Trust_Roots, .Invalid_Config},
		{tls_api.Certificate_Error.Key_Mismatch, .Invalid_Config},
		{tls_api.General_Error.Invalid_Input, .Invalid_Config},
		{tls_api.General_Error.Invalid_SNI_Hostname, .Invalid_Config},
		{tls_api.General_Error.Deadline_Unsupported, .Unsupported},
		{tls_api.General_Error.Invalid_State, .Wrong_Phase},
		{tls_api.General_Error.Limit_Exceeded, .Capacity},
		{tls_api.General_Error.Address_Refused, .Refused},
		{tls_api.General_Error.Name_Resolution_Failed, .Network_Error},
		{tls_api.General_Error.Entropy_Unavailable, .System_Error},
	}
	for row in rows {
		e := error_from_tls(row.failure)
		testing.expectf(t, e.kind == row.kind, "%v -> %v", row.failure, e)
	}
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
	peer: proc(_: ^Stream) -> Peer_Identity = stream_peer
	failure: proc(_: ^Stream) -> Stream_Failure = stream_failure
	idle: proc(_: ^Stream) -> bool = stream_idle
	testing.expect(t, idle != nil && write_parts != nil)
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
	testing.expect(t, n == 0 && error.kind == .Not_Initialized)
	s: Stream
	n, error = stream_write_parts(&s, parts[:], {})
	testing.expect(t, n == 0 && error.kind == .Not_Initialized)
	n, error = stream_write_parts(&s, nil, {})
	testing.expect(t, n == 0 && error.kind == .Not_Initialized)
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
		_ = stream_unwind(s, {kind = .Invalid_Config}, tls_api.Certificate_Error.Key_Mismatch)
		failure := stream_failure(s)
		p.error = failure.error
		p.flag = failure.tls == TLS_Error(tls_api.Certificate_Error.Key_Mismatch) &&
			stream_begin_check(s, &p.task).kind == .None
		stream_destroy(s)
		p.flag = p.flag && s._self == nil && stream_failure(s) == {}
	})
	testing.expect_value(t, error.kind, Error_Kind.Invalid_Config)
	testing.expect(t, restarted, "the TLS failure is kept, a new begin may start, destroy zeroes it")
}

// The runtime Error a bridge kept when core:net could not carry it is what the
// Stream returns for the Unknown the TLS engine reported.
@(test)
stream_net_error_returns_the_kept_cause :: proc(t: ^testing.T) {
	s: Stream
	b: Stream_Bridge
	s._bridge = &b
	testing.expect_value(t, stream_net_error(&s, net.TCP_Recv_Error.Unknown).kind, Error_Kind.Network_Error)
	b.transport.cause = {kind = .System_Error, system_code = 54}
	testing.expect_value(t, stream_net_error(&s, net.TCP_Recv_Error.Unknown), b.transport.cause)
	testing.expect_value(t, stream_net_error(&s, net.Connection_Error.Close_Failed), b.transport.cause)
	testing.expect_value(t, stream_net_error(&s, net.TCP_Recv_Error.Timeout).kind, Error_Kind.Timeout)
}

// Creating a Stream counts its record and its two staging buffers, and
// destroying it gives those bytes back.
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
	testing.expect_value(t, error.kind, .None)
	want := i64(size_of(Stream_TLS) + 2 * staging)
	testing.expect_value(t, sync.atomic_load(&gauge.bytes), want)
	if stream._tls != nil {
		stream_tls_free(stream._tls, allocator)
	}
	testing.expect_value(t, sync.atomic_load(&gauge.bytes), i64(0))
}
