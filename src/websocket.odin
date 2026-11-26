package async

// The websocket facade: one RFC 6455 session engine over any tunnel a facade
// hands out, and the upgrades that open one.
//
// The engine is a step machine with no sleeping inside: ws_session_step reads
// and parses frames, answers pings, runs the close handshake, writes queued
// messages and arms exactly the wake the session needs. It sees its tunnel
// only through a private operations table (read, write, finish, abort,
// quiescent, arm_wake), so the same engine runs over:
//
// - H1_Upgrade: a TCP or TLS Stream taken out of HTTP/1.1 by a 101, with the
//   bytes read past the upgrade (h1_server_take_upgrade, h1_exchange_detach).
//   The task that owns the Stream steps the session.
// - H2_Tunnel of an H2_Server (RFC 8441): engine calls run only on the
//   connection task, so the session attaches itself to the tunnel
//   (h2_tunnel_attach) and the connection steps it; deadlines come back
//   through h2_tunnel_wake_at.
// - H2_Tunnel of an H2_Client: stepped by the task that owns the client;
//   ws_session_step ends with that task's h2_client_resume.
//
// Lifted from Saba's session (websocket/websocket.odin: Config 705-727,
// config_normalize 14-88, Session 802-837, resume 639-703, wait 584-637,
// read_step 346-428, write_step 1129-1268, send 436-480, close 482-502) and
// its Upgrade_IO, which already ran one session over three transports; the
// frame parsing follows surf's (websocket_async.odin 1149-1530) without its
// executor. Routing, policy and application callbacks stay the caller's.

import "core:crypto"
import "core:mem"
import "core:time"
import "core:unicode/utf8"
import budget "budget"
import websocket "websocket"

// Defaults and bounds of WS_Config (Saba DEFAULT_FRAME_BYTES,
// DEFAULT_MESSAGE_BYTES, MAX_MESSAGE_BYTES, websocket.odin:14-16).
WS_DEFAULT_FRAME_BYTES :: 64 * mem.Kilobyte
WS_DEFAULT_MESSAGE_BYTES :: 1 * mem.Megabyte
WS_MAX_MESSAGE_BYTES :: 64 * mem.Megabyte

// The longest timeout or ping interval a configuration may name.
@(private)
WS_MAX_TIMEOUT :: 24 * time.Hour
// Bytes read from the tunnel at a time.
@(private)
WS_READ_BYTES :: 16 * mem.Kilobyte
// Rounds of one step before it yields to other tasks.
@(private)
WS_STEP_LIMIT :: 64
@(private)
WS_PUMP_ROUNDS :: 32
// Close codes that never travel (RFC 6455 section 7.4.1).
@(private)
WS_CLOSE_NO_STATUS :: 1005
@(private)
WS_CLOSE_ABNORMAL :: 1006
// HTTP/2 CANCEL, for a tunnel the session abandons.
@(private)
WS_H2_CANCEL :: 0x8

WS_Role :: enum {
	// Reads masked frames and writes unmasked ones; closes the transport first.
	Server,
	// Masks every frame it writes; waits for the server to close first.
	Client,
}

WS_Message_Kind :: enum {
	Text,
	Binary,
}

// A complete message. payload borrows the session: in on_message until the
// callback returns, from ws_message_next until the next ws_message_next or
// ws_session_step.
WS_Message :: struct {
	kind:    WS_Message_Kind,
	payload: []u8,
}

// Why a session ended.
WS_Close_Reason :: enum {
	None,
	// The server refused the upgrade (WS_Close.status, WS_Close.upgrade).
	Refused,
	// The peer sent Close first.
	Peer_Close,
	// ws_close.
	Local_Close,
	// The peer broke the protocol: Close 1002 (WS_Close.frame or .message).
	Protocol_Error,
	// A text message or close reason that is not UTF-8: Close 1007.
	Invalid_Data,
	// A frame, message or fragment count above the configured limits, or an
	// allocation the budget refused: Close 1009.
	Too_Big,
	// The idle, frame, message, write or close timeout passed. The idle,
	// frame and message timeouts send Close 1001.
	Timeout,
	// The tunnel failed or ended without a Close (WS_Close.error).
	Transport,
	// ws_session_cancel.
	Cancelled,
}

// How a session ended, as on_close and ws_session_closed report it.
WS_Close :: struct {
	reason:    WS_Close_Reason,
	// Both Close frames were exchanged.
	clean:     bool,
	// The code this side sent and the code the peer sent: 1005 for a Close
	// without one, 1006 when no Close was sent or received.
	code:      u16,
	peer_code: u16,
	// Refused: the HTTP status of the answer.
	status:    int,
	error:     Error,
	frame:     websocket.Frame_Error,
	message:   websocket.Message_Error,
	upgrade:   websocket.Upgrade_Error,
}

// The application's callbacks, called from ws_session_step (or
// ws_session_cancel for on_close) on the task that steps the session.
WS_Events :: struct {
	// A complete message. Nil selects pull mode: the session holds each message
	// for ws_message_next and reads nothing more until it is taken.
	on_message:  proc(s: ^WS_Session, message: ^WS_Message, user: rawptr),
	// The queued output fell below max_output_bytes after ws_message_send
	// returned .Capacity.
	on_writable: proc(s: ^WS_Session, user: rawptr),
	// Once, when the session ended; ws_session_step then returns .Done. close
	// is valid during the call.
	on_close:    proc(s: ^WS_Session, close: ^WS_Close, user: rawptr),
	user:        rawptr,
}

// Settings of one session; zero values select the defaults named, lifted from
// Saba's config_normalize (websocket.odin:14-88).
WS_Config :: struct {
	// One received frame's payload and one whole message: 64 KiB and 1 MiB,
	// at most WS_MAX_MESSAGE_BYTES. Above either the session closes with 1009.
	// max_frame_bytes also bounds the frames this side writes.
	max_frame_bytes:   int,
	max_message_bytes: int,
	// Message bytes queued and not yet written: 1 MiB. Above it
	// ws_message_send returns .Capacity.
	max_output_bytes:  int,
	// Fragments of one received message: 1024, at most 65536.
	max_fragments:     int,
	// Without any received byte (60 s); one frame from its first byte (5 s);
	// one fragmented message from its first fragment (30 s); one written frame
	// without progress (5 s); the peer's Close after ours, and each step of
	// the transport's teardown (1 s). Each at most 24 hours.
	idle_timeout:      time.Duration,
	frame_timeout:     time.Duration,
	message_timeout:   time.Duration,
	write_timeout:     time.Duration,
	close_timeout:     time.Duration,
	// A Ping after this long without a received frame, so a peer that only
	// listens keeps the session alive with its Pong. Zero is idle_timeout / 2;
	// negative sends none.
	ping_interval:     time.Duration,
	events:            WS_Events,
	// Charges the session's buffers and messages. Zero is unmanaged.
	scope:             Budget_Scope,
	// The session's buffers. Zero is context.allocator at ws_session_init.
	allocator:         mem.Allocator,
}

// What a session runs over. Copies of a tunnel are aliases.
WS_Tunnel :: union {
	H1_Upgrade,
	H2_Tunnel,
}

WS_Stats :: struct {
	frames_in, frames_out, messages_in, messages_out: u64,
}

// One websocket session. Never copy or move it between ws_session_init and
// ws_session_destroy.
WS_Session :: struct {
	_self:             ^WS_Session,
	_runtime:          ^Runtime,
	_config:           WS_Config,
	_role:             WS_Role,
	_allocator:        mem.Allocator,
	_binding:          budget.Binding,
	_tunnel:           WS_Tunnel,
	_transport:        WS_Transport,
	_ops:              WS_Ops,
	_ops_user:         rawptr,
	_phase:            WS_Phase,
	_stepping:         bool,
	// Input: [_in_at, _in_used) of _in is unparsed. The upgrade's prefetched
	// bytes are copied in at bind.
	_in:               []u8,
	_in_at, _in_used:  int,
	// The frame being read: its payload goes to _frame_dst at _frame_offset.
	_reading:          bool,
	_discard:          bool,
	_frame:            websocket.Frame_Header,
	_frame_left:       u64,
	_frame_offset:     u64,
	_frame_dst:        []u8,
	_control:          [125]u8,
	_message:          websocket.Message_State,
	_fragments:        int,
	// Pull mode: a complete message waits for ws_message_next (_held), or was
	// handed out and is released at the next step (_taken).
	_held, _taken:     bool,
	// The peer ended its side of the tunnel.
	_read_end:         bool,
	// A protocol violation: nothing more is parsed.
	_read_stop:        bool,
	// Output: whole messages, framed one frame at a time into _wire.
	_outputs:          [dynamic]WS_Output,
	_queued:           int,
	_writable_wanted:  bool,
	_wire:             []u8,
	_wire_at:          int,
	_wire_used:        int,
	_wire_what:        WS_Wire,
	_pong:             [125]u8,
	_pong_n:           int,
	_pong_pending:     bool,
	_ping:             [125]u8,
	_ping_n:           int,
	_ping_pending:     bool,
	_auto_ping:        bool,
	// The close handshake.
	_close_payload:    [125]u8,
	_close_n:          int,
	_close_queued:     bool,
	_close_sent:       bool,
	_close_received:   bool,
	_drop_outputs:     bool,
	_sent_code:        u16,
	_peer_code:        u16,
	// Teardown: the transport was aborted; its graceful finish was made.
	_aborted:          bool,
	_finished:         bool,
	_close:            WS_Close,
	_closed:           bool,
	// What the last pumps waited on.
	_want_read:        bool,
	_want_write:       bool,
	_idle:             Deadline,
	_ping_at:          Deadline,
	_frame_deadline:   Deadline,
	_message_deadline: Deadline,
	_write_deadline:   Deadline,
	_close_deadline:   Deadline,
	_teardown:         Deadline,
	// An HTTP/2 client tunnel: its exchange, the key and the offer its head
	// is checked against.
	_h2_exchange:      ^H2_Exchange,
	_key:              [16]u8,
	_offered:          []string,
	_offered_storage:  []u8,
	_protocol:         [websocket.MAX_SUBPROTOCOL_SIZE]u8,
	_protocol_n:       int,
	_stats:            WS_Stats,
}

@(private)
WS_Transport :: enum u8 {
	None,
	Stream,
	H2_Server,
	H2_Client,
	// A test's in-memory tunnel.
	Custom,
}

@(private)
WS_Phase :: enum u8 {
	// Initialised, not bound to a tunnel.
	Unbound,
	// An HTTP/2 client tunnel whose response head has not arrived.
	Opening,
	Open,
	// A Close is queued or sent; waiting for the peer's.
	Closing,
	// The transport is being finished or aborted.
	Teardown,
	// on_close is due.
	Finished,
}

// What the frame in _wire is.
@(private)
WS_Wire :: enum u8 {
	None,
	Control,
	Close,
	Fragment,
	Final,
}

@(private)
WS_Output :: struct {
	kind:    WS_Message_Kind,
	payload: []u8,
	offset:  int,
}

// The tunnel as the engine sees it. read and write return .Pending when
// nothing moved, .Peer_Closed when the peer ended its side; any other error is
// the tunnel's failure. finish ends this side gracefully (.Pending: retry);
// abort abandons the tunnel; quiescent reports that no teardown is left;
// arm_wake arms the waits for read, write and deadline and returns what the
// step returns.
@(private)
WS_Ops :: struct {
	read:      proc(s: ^WS_Session, buffer: []u8) -> (int, Error),
	write:     proc(s: ^WS_Session, data: []u8) -> (int, Error),
	finish:    proc(s: ^WS_Session) -> Error,
	abort:     proc(s: ^WS_Session),
	quiescent: proc(s: ^WS_Session) -> bool,
	arm_wake:  proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result,
}

// Prepares s for role with config; ws_session_bind gives it a tunnel. The
// ws_accept_ and ws_connect_ calls make this call themselves.
ws_session_init :: proc(s: ^WS_Session, role: WS_Role, config: WS_Config) -> Error {
	if s == nil {
		return {kind = .Invalid_Config}
	}
	if s._self == s {
		return {kind = .Already_Initialized}
	}
	resolved, valid := ws_config_resolve(config)
	if !valid {
		return {kind = .Invalid_Config}
	}
	candidate := WS_Session {
		_config    = resolved,
		_role      = role,
		_allocator = resolved.allocator,
	}
	if budget.managed(resolved.scope) {
		binding, error := budget.create(resolved.scope, {backing = resolved.allocator})
		if error.kind != .None {
			return h1_allocator_error(error)
		}
		candidate._binding = binding
		candidate._allocator = budget.allocator(binding)
	}
	s^ = candidate
	s._self = s
	s._outputs = make([dynamic]WS_Output, s._allocator)

	return {}
}

// Binds the session to its tunnel, on the task that owns the tunnel. For an
// H1_Upgrade the prefetched bytes are copied, so the HTTP/1.1 connection or
// exchange that handed them out may be destroyed. A server's H2_Tunnel gets
// the session attached as its step (h2_tunnel_attach): its connection steps
// the session from then on. Every other tunnel is stepped by its own task
// with ws_session_step.
ws_session_bind :: proc(s: ^WS_Session, tunnel: WS_Tunnel) -> Error {
	if !ws_session_valid(s) || s._phase != .Unbound {
		return {kind = .Invalid_Config}
	}
	switch t in tunnel {
	case H1_Upgrade:
		stream := t.stream
		if !stream_valid(stream) || stream._handed {
			return {kind = .Invalid_Config}
		}
		if stream._phase != .Open {
			return stream_phase_error(stream)
		}
		s._tunnel = t
		return ws_session_bind_ops(s, WS_STREAM_OPS, nil, stream._runtime, .Stream, t.prefetched)
	case H2_Tunnel:
		return ws_session_bind_h2(s, t)
	}

	return {kind = .Invalid_Config}
}

// Advances the session: reads and handles frames (calling on_message),
// writes what is queued, answers pings, runs the close handshake and the
// timeouts, then arms its waits.
//
// Over a Stream, call it from every resume of the Stream's task after nothing
// else and return its result; it drives the Stream itself. .Done comes after
// on_close, once the Stream is quiescent: the server closes it first, the
// client waits close_timeout for the server's close (RFC 6455 section 7.1.1).
// Then destroy the session, and the Stream with stream_destroy.
//
// Over an HTTP/2 client tunnel, call it in the client task's resume after any
// other h2_ calls: it ends with h2_client_resume and returns .Yield when either
// yields. After .Done the caller resumes the client itself again.
//
// A server's HTTP/2 tunnel steps the session itself; do not call this then.
ws_session_step :: proc(s: ^WS_Session) -> Resume_Result {
	if !ws_session_valid(s) || s._phase == .Unbound || s._closed {
		return .Done
	}
	if s._stepping {
		return .Yield
	}
	s._stepping = true
	defer s._stepping = false

	if s._transport == .Stream {
		if error := stream_drive(ws_stream(s)); error.kind != .None {
			ws_fail(s, .Transport, error)
		}
	}
	ws_release_taken(s)

	for round in 0 ..< WS_STEP_LIMIT {
		s._want_read, s._want_write = false, false
		progress := ws_advance(s)
		if s._closed {
			return .Done
		}
		if !progress {
			break
		}
		if round == WS_STEP_LIMIT - 1 {
			return .Yield
		}
	}

	return s._ops.arm_wake(s, s._want_read, s._want_write, ws_next_deadline(s))
}

// Ends the session at once from the task's on_cancel: the tunnel is aborted,
// on_close reports .Cancelled, and the result is on_cancel's. Over a Stream
// it is .Done once the Stream is quiescent; over an HTTP/2 client tunnel it is
// h2_client_cancel's.
ws_session_cancel :: proc(s: ^WS_Session) -> Resume_Result {
	if !ws_session_valid(s) || s._phase == .Unbound {
		return .Done
	}
	if s._transport == .Stream {
		_ = stream_drive(ws_stream(s))
	}
	if !s._closed {
		if s._close.reason == .None {
			s._close.reason = .Cancelled
			s._close.error = {kind = .Cancelled}
		}
		if !s._aborted && s._phase != .Finished {
			ws_abort(s)
		}
		s._phase = .Teardown
		if s._ops.quiescent(s) {
			ws_finish(s)
		}
	}
	switch s._transport {
	case .H2_Client:
		if c := ws_h2_client(s); c != nil {
			return h2_client_cancel(c)
		}
	case .Stream:
		if !s._closed {
			if stream_wait(ws_stream(s), false, false, {}).kind == .Pending {
				return .Waiting
			}
			return .Yield
		}
	case .None, .H2_Server, .Custom:
	}

	return .Done
}

// Queues a message whole; it is written in frames of at most max_frame_bytes.
// .Capacity: the queue would pass max_output_bytes (on_writable tells when it
// fell below). .Closed: the session is closing. .Invalid_Config: a text
// message that is not UTF-8, or one above max_message_bytes. payload is
// copied.
//
// From the task that steps the session but outside a step, the queue is
// written at once as far as the tunnel takes it, and an attached HTTP/2
// session is woken to flush the rest.
ws_message_send :: proc(s: ^WS_Session, kind: WS_Message_Kind, payload: []u8) -> Error {
	if !ws_session_valid(s) || s._phase == .Unbound {
		return {kind = .Invalid_Config}
	}
	if s._phase > .Open || s._close_queued {
		return {kind = .Closed}
	}
	if len(payload) > s._config.max_message_bytes {
		return {kind = .Invalid_Config}
	}
	if kind == .Text && !utf8.valid_string(string(payload)) {
		return {kind = .Invalid_Config}
	}
	if len(payload) > s._config.max_output_bytes - s._queued {
		s._writable_wanted = true
		return {kind = .Capacity}
	}
	copied, allocation := make([]u8, len(payload), s._allocator)
	if allocation != nil {
		return {kind = .Allocation_Failed, allocation_cause = allocation}
	}
	copy(copied, payload)
	if _, appended := append(&s._outputs, WS_Output{kind = kind, payload = copied}); appended != nil {
		delete(copied, s._allocator)
		return {kind = .Allocation_Failed, allocation_cause = appended}
	}
	s._queued += len(payload)
	ws_flush_outside(s)

	return {}
}

// Queues a Ping with payload (at most 125 bytes), ahead of queued messages. A
// Ping not yet sent is replaced.
ws_ping :: proc(s: ^WS_Session, payload: []u8) -> Error {
	if !ws_session_valid(s) || s._phase == .Unbound || len(payload) > len(s._ping) {
		return {kind = .Invalid_Config}
	}
	if s._phase > .Open || s._close_queued {
		return {kind = .Closed}
	}
	s._ping_n = copy(s._ping[:], payload)
	s._ping_pending = true
	ws_flush_outside(s)

	return {}
}

// The next complete message in pull mode (WS_Events.on_message nil), false
// when none waits. The message borrows the session until the next
// ws_message_next or ws_session_step; reading resumes after it is taken.
ws_message_next :: proc(s: ^WS_Session, out: ^WS_Message) -> bool {
	if !ws_session_valid(s) || out == nil {
		return false
	}
	ws_release_taken(s)
	if !s._held {
		return false
	}
	out^ = {
		kind    = ws_message_kind(s._message.message_opcode),
		payload = s._message.message[:],
	}
	s._held, s._taken = false, true
	ws_flush_outside(s)

	return true
}

// Starts the close handshake: queued messages are written first, then a Close
// with code, which must be one an endpoint may send (RFC 6455 section 7.4),
// and reason, at most 123 bytes of UTF-8. Messages received after it are
// dropped. Closing a session that is already closing is not an error.
ws_close :: proc(s: ^WS_Session, code: u16, reason: string) -> Error {
	if !ws_session_valid(s) || s._phase == .Unbound || len(reason) > 123 {
		return {kind = .Invalid_Config}
	}
	payload: [125]u8
	payload[0], payload[1] = u8(code >> 8), u8(code)
	n := 2 + copy(payload[2:], reason)
	if websocket.close_payload_validate(payload[:n]) != .None {
		return {kind = .Invalid_Config}
	}
	if s._phase > .Open || s._close_queued {
		return {}
	}
	if s._close.reason == .None {
		s._close.reason = .Local_Close
	}
	if s._phase == .Opening {
		// No Close can travel before the tunnel opened.
		ws_teardown_begin(s, true)
		return {}
	}
	ws_queue_close(s, payload[:n], false)
	ws_flush_outside(s)

	return {}
}

// The subprotocol the handshake selected, "" for none.
ws_session_protocol :: proc(s: ^WS_Session) -> string {
	if !ws_session_valid(s) {
		return ""
	}

	return string(s._protocol[:s._protocol_n])
}

// How the session ended, and whether it did (on_close was called).
ws_session_closed :: proc(s: ^WS_Session) -> (WS_Close, bool) {
	if !ws_session_valid(s) {
		return {}, false
	}

	return s._close, s._closed
}

ws_session_stats :: proc(s: ^WS_Session) -> WS_Stats {
	if !ws_session_valid(s) {
		return {}
	}

	return s._stats
}

// Releases what the session owns and zeroes it. It never touches the Stream,
// the HTTP/2 connection or the exchange of a client tunnel, which stay their
// owners'. A session attached to a server's HTTP/2 tunnel is destroyed only
// after on_close, or once its request closed: before that the connection
// still steps it.
ws_session_destroy :: proc(s: ^WS_Session) {
	if s == nil || s._self != s {
		return
	}
	allocator := s._allocator
	for output in s._outputs {
		delete(output.payload, allocator)
	}
	delete(s._outputs)
	websocket.message_release(&s._message)
	delete(s._in, allocator)
	delete(s._wire, allocator)
	delete(s._offered, allocator)
	delete(s._offered_storage, allocator)
	budget.binding_release(&s._binding)
	s^ = {}
}

// ---------------------------------------------------------------------------
// The engine.

@(private)
ws_session_valid :: proc(s: ^WS_Session) -> bool {
	return s != nil && s._self == s
}

// Fills the defaults of a configuration and checks its bounds.
@(private)
ws_config_resolve :: proc(config: WS_Config) -> (WS_Config, bool) {
	result := config
	if result.max_frame_bytes == 0 {
		result.max_frame_bytes = WS_DEFAULT_FRAME_BYTES
	}
	if result.max_message_bytes == 0 {
		result.max_message_bytes = WS_DEFAULT_MESSAGE_BYTES
	}
	if result.max_output_bytes == 0 {
		result.max_output_bytes = WS_DEFAULT_MESSAGE_BYTES
	}
	if result.max_fragments == 0 {
		result.max_fragments = 1024
	}
	if result.idle_timeout == 0 {
		result.idle_timeout = 60 * time.Second
	}
	if result.frame_timeout == 0 {
		result.frame_timeout = 5 * time.Second
	}
	if result.message_timeout == 0 {
		result.message_timeout = 30 * time.Second
	}
	if result.write_timeout == 0 {
		result.write_timeout = 5 * time.Second
	}
	if result.close_timeout == 0 {
		result.close_timeout = time.Second
	}
	if result.ping_interval == 0 {
		result.ping_interval = result.idle_timeout / 2
	}
	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}
	valid :=
		result.max_frame_bytes > 0 &&
		result.max_frame_bytes <= WS_MAX_MESSAGE_BYTES &&
		result.max_message_bytes > 0 &&
		result.max_message_bytes <= WS_MAX_MESSAGE_BYTES &&
		result.max_output_bytes > 0 &&
		result.max_output_bytes <= WS_MAX_MESSAGE_BYTES &&
		result.max_fragments > 0 &&
		result.max_fragments <= 65536 &&
		result.ping_interval <= WS_MAX_TIMEOUT

	for timeout in ([5]time.Duration {
			result.idle_timeout,
			result.frame_timeout,
			result.message_timeout,
			result.write_timeout,
			result.close_timeout,
		}) {
		valid = valid && timeout > 0 && timeout <= WS_MAX_TIMEOUT
	}

	return result, valid
}

// Gives the session its operations and buffers and starts its timers.
@(private)
ws_session_bind_ops :: proc(
	s: ^WS_Session,
	ops: WS_Ops,
	user: rawptr,
	r: ^Runtime,
	transport: WS_Transport,
	prefetched: []u8,
) -> Error {
	if r == nil {
		return {kind = .Invalid_Config}
	}
	allocator := s._allocator
	input, allocation := make([]u8, max(WS_READ_BYTES, len(prefetched)), allocator)
	if allocation != nil {
		return {kind = .Allocation_Failed, allocation_cause = allocation}
	}
	wire, refused := make([]u8, s._config.max_frame_bytes + websocket.MAX_FRAME_HEADER_SIZE, allocator)
	if refused != nil {
		delete(input, allocator)
		return {kind = .Allocation_Failed, allocation_cause = refused}
	}
	s._in, s._wire = input, wire
	s._in_at, s._in_used = 0, copy(input, prefetched)
	s._ops, s._ops_user = ops, user
	s._runtime = r
	s._transport = transport
	s._phase = .Open
	ws_activity(s)

	return {}
}

// One round of the engine. True when anything moved.
@(private)
ws_advance :: proc(s: ^WS_Session) -> bool {
	progress := false

	if s._phase == .Opening {
		progress = ws_open_step(s)
	}
	if s._phase == .Open || s._phase == .Closing {
		if ws_check_deadlines(s) {
			progress = true
		}
	}
	if s._phase == .Open || s._phase == .Closing {
		if ws_read_pump(s) {
			progress = true
		}
		if ws_write_pump(s) {
			progress = true
		}
		if s._phase == .Closing && s._close_sent && (s._close_received || s._read_stop || s._read_end) {
			ws_teardown_begin(s, false)
			progress = true
		}
	}
	if s._phase == .Teardown {
		if ws_teardown_step(s) {
			progress = true
		}
	}
	if s._phase == .Finished && !s._closed {
		ws_finish(s)
		progress = true
	}

	return progress
}

// Retires the timers that passed. True on a change.
@(private)
ws_check_deadlines :: proc(s: ^WS_Session) -> bool {
	r := s._runtime
	if s._write_deadline != {} && deadline_expired(r, s._write_deadline) {
		ws_fail(s, .Timeout, {kind = .Timeout})
		return true
	}
	if s._phase == .Closing && deadline_expired(r, s._close_deadline) {
		// The peer's Close did not come.
		if s._close.error.kind == .None {
			s._close.error = {kind = .Timeout}
		}
		ws_teardown_begin(s, true)
		return true
	}
	if s._phase != .Open {
		return false
	}
	if deadline_expired(r, s._idle) ||
	   deadline_expired(r, s._frame_deadline) ||
	   deadline_expired(r, s._message_deadline) {
		s._frame_deadline, s._message_deadline = {}, {}
		ws_protocol_close(s, 1001, .Timeout)
		return true
	}
	if s._ping_at != {} && deadline_expired(r, s._ping_at) {
		s._auto_ping = true
		s._ping_at = deadline_after(r, s._config.ping_interval)
		return true
	}

	return false
}

// The earliest timer the session waits on.
@(private)
ws_next_deadline :: proc(s: ^WS_Session) -> Deadline {
	wake := s._write_deadline
	switch s._phase {
	case .Opening:
		wake = h2_earlier(wake, s._idle)
	case .Open:
		wake = h2_earlier(wake, s._idle)
		wake = h2_earlier(wake, s._ping_at)
		wake = h2_earlier(wake, s._frame_deadline)
		wake = h2_earlier(wake, s._message_deadline)
	case .Closing:
		wake = h2_earlier(wake, s._close_deadline)
	case .Teardown:
		// An aborted transport only waits for its own quiescence.
		wake = {} if s._aborted else s._teardown
	case .Unbound, .Finished:
	}

	return wake
}

// Something arrived: the idle and ping timers start again.
@(private)
ws_activity :: proc(s: ^WS_Session) {
	r := s._runtime
	s._idle = deadline_after(r, s._config.idle_timeout)
	if s._config.ping_interval > 0 {
		s._ping_at = deadline_after(r, s._config.ping_interval)
	}
}

// Reads and handles frames while input moves. True on progress.
@(private)
ws_read_pump :: proc(s: ^WS_Session) -> bool {
	progress := false

	for _ in 0 ..< WS_PUMP_ROUNDS {
		if s._close_received || s._read_stop || s._read_end || s._phase > .Closing {
			return progress
		}
		if s._held && !s._close_queued {
			// Pull mode: nothing more is read until the message is taken. Once
			// closing, data is dropped and the peer's Close is still read.
			return progress
		}
		if !s._reading {
			available := s._in[s._in_at:s._in_used]
			if len(available) > 0 && s._frame_deadline == {} {
				s._frame_deadline = deadline_after(s._runtime, s._config.frame_timeout)
			}
			header, consumed, failure := websocket.frame_header_decode(available, s._role == .Server)
			if failure == .Header_Incomplete {
				if !ws_fill(s) {
					return progress
				}
				progress = true
				continue
			}
			if failure != .None {
				s._close.frame = failure
				ws_protocol_close(s, 1002, .Protocol_Error)
				return true
			}
			s._in_at += consumed
			progress = true
			if !ws_frame_begin(s, header) {
				return true
			}
		}
		if s._frame_left > 0 {
			if s._in_at == s._in_used {
				if !ws_fill(s) {
					return progress
				}
				progress = true
			}
			n := int(min(s._frame_left, u64(s._in_used - s._in_at)))
			if !s._discard {
				dst := s._frame_dst[s._frame_offset:][:n]
				copy(dst, s._in[s._in_at:][:n])
				if s._frame.masked {
					websocket.mask_payload(dst, s._frame.masking_key, s._frame_offset)
				}
			}
			s._in_at += n
			s._frame_offset += u64(n)
			s._frame_left -= u64(n)
			progress = true
		}
		if s._frame_left == 0 {
			ws_frame_end(s)
			progress = true
		}
	}

	return progress
}

// Reads more input. False when nothing arrived (the read is armed, or the
// input ended or failed).
@(private)
ws_fill :: proc(s: ^WS_Session) -> bool {
	if s._in_at == s._in_used {
		s._in_at, s._in_used = 0, 0
	} else if s._in_used == len(s._in) {
		s._in_used = copy(s._in, s._in[s._in_at:s._in_used])
		s._in_at = 0
	}
	n, error := s._ops.read(s, s._in[s._in_used:])
	if n > 0 {
		s._in_used += n
		ws_activity(s)
	}

	#partial switch error.kind {
	case .None:
		return n > 0
	case .Pending:
		s._want_read = true
		return false
	case .Peer_Closed:
		s._read_end = true
		ws_peer_gone(s)
		return false
	}
	ws_fail(s, .Transport, error)

	return false
}

// The peer ended its side without a Close of its own.
@(private)
ws_peer_gone :: proc(s: ^WS_Session) {
	if s._close_received {
		return
	}
	if s._close.reason == .None {
		s._close.reason = .Transport
		s._close.error = {kind = .Peer_Closed}
	}
	ws_teardown_begin(s, false)
}

// Starts reading a frame whose header was decoded. False when it broke a limit
// or the protocol (the session is closing).
@(private)
ws_frame_begin :: proc(s: ^WS_Session, header: websocket.Frame_Header) -> bool {
	s._frame = header
	s._frame_left = header.payload_length
	s._frame_offset = 0
	s._frame_dst = nil
	s._discard = false

	#partial switch header.opcode {
	case .Close, .Ping, .Pong:
		s._frame_dst = s._control[:header.payload_length]
	case:
		if s._close_queued {
			// Closing: data is dropped.
			s._discard = true
			break
		}
		if header.payload_length > u64(s._config.max_frame_bytes) {
			ws_protocol_close(s, 1009, .Too_Big)
			return false
		}
		if header.opcode == .Continuation || !header.fin {
			s._fragments += 1
			if s._fragments > s._config.max_fragments {
				ws_protocol_close(s, 1009, .Too_Big)
				return false
			}
		}
		dst, failure := websocket.message_prepare(&s._message, header, s._config.max_message_bytes, s._allocator)
		if failure.kind != .None {
			s._close.message = failure
			if failure.kind == .Message_Oversized || failure.kind == .Allocation_Failed {
				ws_protocol_close(s, 1009, .Too_Big)
			} else {
				ws_protocol_close(s, 1002, .Protocol_Error)
			}
			return false
		}
		if header.opcode != .Continuation && !header.fin {
			s._message_deadline = deadline_after(s._runtime, s._config.message_timeout)
		}
		s._frame_dst = dst
	}
	s._reading = true

	return true
}

// A frame's payload is complete.
@(private)
ws_frame_end :: proc(s: ^WS_Session) {
	s._reading = false
	s._frame_deadline = {}
	s._stats.frames_in += 1
	header := s._frame
	if s._discard {
		s._discard = false
		return
	}

	#partial switch header.opcode {
	case .Ping:
		if !s._close_queued {
			s._pong_n = copy(s._pong[:], s._control[:header.payload_length])
			s._pong_pending = true
		}
	case .Pong:
	case .Close:
		ws_peer_close(s, s._control[:header.payload_length])
	case:
		failure := websocket.message_finish(&s._message, header.fin)
		if failure.kind != .None {
			s._close.message = failure
			ws_protocol_close(s, 1007, .Invalid_Data)
			return
		}
		if !header.fin {
			return
		}
		s._fragments = 0
		s._message_deadline = {}
		s._stats.messages_in += 1
		if on_message := s._config.events.on_message; on_message != nil {
			message := WS_Message {
				kind    = ws_message_kind(s._message.message_opcode),
				payload = s._message.message[:],
			}
			on_message(s, &message, s._config.events.user)
			ws_message_drop(s)
		} else {
			s._held = true
		}
	}
}

// The peer's Close: validated, recorded and answered.
@(private)
ws_peer_close :: proc(s: ^WS_Session, payload: []u8) {
	s._close_received = true
	s._peer_code = WS_CLOSE_NO_STATUS
	if len(payload) >= 2 {
		s._peer_code = u16(payload[0]) << 8 | u16(payload[1])
	}
	if failure := websocket.close_payload_validate(payload); failure != .None {
		s._close.frame = failure
		if failure == .Invalid_UTF8 {
			ws_protocol_close(s, 1007, .Invalid_Data)
		} else {
			ws_protocol_close(s, 1002, .Protocol_Error)
		}
		return
	}
	if s._close.reason == .None {
		s._close.reason = .Peer_Close
	}
	if s._close_queued {
		s._drop_outputs = true
		return
	}
	// Echo the status code (RFC 6455 section 5.5.1).
	ws_queue_close(s, payload[:min(len(payload), 2)], true)
}

// Closes for a violation or a timeout: queued output is dropped, nothing more
// is parsed after a violation, and a Close with code is sent.
@(private)
ws_protocol_close :: proc(s: ^WS_Session, code: u16, reason: WS_Close_Reason) {
	if s._close.reason == .None || s._close.reason == .Peer_Close || s._close.reason == .Local_Close {
		s._close.reason = reason
	}
	if reason != .Timeout {
		// The input can no longer be parsed.
		s._read_stop = true
	}
	if s._held {
		s._held = false
		ws_message_drop(s)
	}
	if s._close_queued {
		s._drop_outputs = true
		return
	}
	payload := [2]u8{u8(code >> 8), u8(code)}
	ws_queue_close(s, payload[:], true)
}

@(private)
ws_queue_close :: proc(s: ^WS_Session, payload: []u8, drop: bool) {
	s._close_n = copy(s._close_payload[:], payload)
	s._close_queued = true
	s._drop_outputs = s._drop_outputs || drop
	s._sent_code = WS_CLOSE_NO_STATUS
	if len(payload) >= 2 {
		s._sent_code = u16(payload[0]) << 8 | u16(payload[1])
	}
	s._close_deadline = deadline_after(s._runtime, s._config.close_timeout)
	s._phase = .Closing
}

// The tunnel failed: no Close can be exchanged any more.
@(private)
ws_fail :: proc(s: ^WS_Session, reason: WS_Close_Reason, error: Error) {
	if s._phase >= .Teardown {
		return
	}
	if s._close.reason == .None || s._close.reason == .Peer_Close || s._close.reason == .Local_Close {
		s._close.reason = reason
	}
	if s._close.error.kind == .None {
		s._close.error = error
	}
	ws_teardown_begin(s, true)
}

// Writes queued frames while the tunnel takes them. True on progress.
@(private)
ws_write_pump :: proc(s: ^WS_Session) -> bool {
	progress := false

	for _ in 0 ..< WS_PUMP_ROUNDS {
		if s._phase > .Closing || s._phase < .Open {
			return progress
		}
		if s._wire_at == s._wire_used {
			if !ws_next_frame(s) {
				return progress
			}
			progress = true
		}
		n, error := s._ops.write(s, s._wire[s._wire_at:s._wire_used])
		if n > 0 {
			s._wire_at += n
			s._write_deadline = deadline_after(s._runtime, s._config.write_timeout)
			progress = true
		}
		#partial switch error.kind {
		case .None:
			if n == 0 {
				s._want_write = true
				return progress
			}
		case .Pending:
			s._want_write = true
			return progress
		case:
			ws_fail(s, .Transport, error)
			return true
		}
		if s._wire_at < s._wire_used {
			continue
		}
		s._wire_at, s._wire_used = 0, 0
		s._write_deadline = {}
		s._stats.frames_out += 1
		#partial switch s._wire_what {
		case .Close:
			s._close_sent = true
		case .Final:
			ws_output_done(s)
		}
		s._wire_what = .None
	}

	return progress
}

// Frames the next thing to send into _wire: the Close once the queue drained
// (or at once when it is dropped), a Pong, a Ping, then the next frame of the
// first queued message. False when nothing is due.
@(private)
ws_next_frame :: proc(s: ^WS_Session) -> bool {
	if s._close_sent {
		return false
	}
	if s._close_queued && (s._drop_outputs || len(s._outputs) == 0) {
		ws_outputs_clear(s)
		ws_encode(s, true, .Close, s._close_payload[:s._close_n], .Close)
		return true
	}
	if s._pong_pending {
		s._pong_pending = false
		ws_encode(s, true, .Pong, s._pong[:s._pong_n], .Control)
		return true
	}
	if s._ping_pending {
		s._ping_pending = false
		ws_encode(s, true, .Ping, s._ping[:s._ping_n], .Control)
		return true
	}
	if s._auto_ping {
		s._auto_ping = false
		ws_encode(s, true, .Ping, nil, .Control)
		return true
	}
	if len(s._outputs) == 0 {
		return false
	}
	output := &s._outputs[0]
	count := min(s._config.max_frame_bytes, len(output.payload) - output.offset)
	opcode := websocket.Opcode.Continuation
	if output.offset == 0 {
		opcode = .Text if output.kind == .Text else .Binary
	}
	final := output.offset + count == len(output.payload)
	ws_encode(s, final, opcode, output.payload[output.offset:][:count], .Final if final else .Fragment)
	output.offset += count

	return true
}

// Frames payload into _wire, masked with a fresh key for a client.
@(private)
ws_encode :: proc(s: ^WS_Session, fin: bool, opcode: websocket.Opcode, payload: []u8, what: WS_Wire) {
	mask: [4]u8
	masked := s._role == .Client
	if masked {
		crypto.rand_bytes(mask[:])
	}
	n, failure := websocket.frame_encode(s._wire, fin, opcode, payload, mask, masked)
	assert(failure == .None)
	s._wire_at, s._wire_used = 0, n
	s._wire_what = what
	s._write_deadline = deadline_after(s._runtime, s._config.write_timeout)
}

// The first queued message is written.
@(private)
ws_output_done :: proc(s: ^WS_Session) {
	if len(s._outputs) == 0 {
		return
	}
	output := s._outputs[0]
	ordered_remove(&s._outputs, 0)
	s._queued -= len(output.payload)
	delete(output.payload, s._allocator)
	s._stats.messages_out += 1
	if s._writable_wanted && s._queued < s._config.max_output_bytes {
		s._writable_wanted = false
		if on_writable := s._config.events.on_writable; on_writable != nil {
			on_writable(s, s._config.events.user)
		}
	}
}

@(private)
ws_outputs_clear :: proc(s: ^WS_Session) {
	for output in s._outputs {
		delete(output.payload, s._allocator)
	}
	clear(&s._outputs)
	s._queued = 0
}

// Begins the transport's teardown: aborted at once, or finished gracefully.
@(private)
ws_teardown_begin :: proc(s: ^WS_Session, abort: bool) {
	if s._phase >= .Teardown {
		return
	}
	s._phase = .Teardown
	s._teardown = deadline_after(s._runtime, s._config.close_timeout)
	s._write_deadline = {}
	if abort {
		ws_abort(s)
	}
}

@(private)
ws_abort :: proc(s: ^WS_Session) {
	if !s._aborted {
		s._aborted = true
		s._ops.abort(s)
	}
}

// One step of the teardown. A server Stream closes first; a client Stream
// waits for the server's close (RFC 6455 section 7.1.1); a tunnel ends its
// side, then waits for the peer's. Past the teardown deadline the transport
// is aborted.
@(private)
ws_teardown_step :: proc(s: ^WS_Session) -> bool {
	if s._aborted {
		if s._ops.quiescent(s) {
			s._phase = .Finished
			return true
		}
		return false
	}
	if deadline_expired(s._runtime, s._teardown) {
		ws_abort(s)
		return true
	}
	end_first := s._transport == .Stream && s._role == .Client
	if end_first && !s._read_end {
		return ws_drain(s)
	}
	if !s._finished {
		error := s._ops.finish(s)
		if error.kind == .Pending {
			s._want_write = true
			return false
		}
		s._finished = true
		if error.kind != .None && s._transport != .Stream {
			// The tunnel is already gone: nothing is left to wait for.
			s._read_end = true
		}
		return true
	}
	if s._transport != .Stream && !s._read_end {
		return ws_drain(s)
	}
	if s._ops.quiescent(s) {
		s._phase = .Finished
		return true
	}

	return false
}

// Reads and drops what the peer still sends until its side ends.
@(private)
ws_drain :: proc(s: ^WS_Session) -> bool {
	progress := false
	for _ in 0 ..< WS_PUMP_ROUNDS {
		n, error := s._ops.read(s, s._in[:])
		#partial switch error.kind {
		case .None:
			if n == 0 {
				return progress
			}
			progress = true
			continue
		case .Pending:
			s._want_read = true
			return progress
		}
		// The end, or a failure: either way the peer's side is over.
		s._read_end = true
		return true
	}

	return progress
}

// Reports the end once: on_close, then .Done from the step.
@(private)
ws_finish :: proc(s: ^WS_Session) {
	if s._closed {
		return
	}
	s._phase = .Finished
	s._closed = true
	close := &s._close
	close.clean = s._close_sent && s._close_received && close.frame == .None
	close.code = s._sent_code if s._close_sent else WS_CLOSE_ABNORMAL
	close.peer_code = s._peer_code if s._close_received else WS_CLOSE_ABNORMAL
	ws_outputs_clear(s)
	if on_close := s._config.events.on_close; on_close != nil {
		reported := s._close
		on_close(s, &reported, s._config.events.user)
	}
}

// Releases a message ws_message_next handed out.
@(private)
ws_release_taken :: proc(s: ^WS_Session) {
	if s._taken {
		s._taken = false
		ws_message_drop(s)
	}
}

@(private)
ws_message_drop :: proc(s: ^WS_Session) {
	s._message.message_ready = false
	clear(&s._message.message)
}

@(private)
ws_message_kind :: proc(opcode: websocket.Opcode) -> WS_Message_Kind {
	return .Text if opcode == .Text else .Binary
}

// Outside a step, on the task that steps the session: writes what the tunnel
// takes now, and wakes an attached session to flush the rest and see what
// changed.
@(private)
ws_flush_outside :: proc(s: ^WS_Session) {
	if s._stepping || s._phase < .Open || s._phase > .Closing || !ws_on_owner_task(s) {
		return
	}
	_ = ws_write_pump(s)
	if s._transport == .H2_Server {
		ws_h2_wake(s, deadline_after(s._runtime, 0))
	}
}

@(private)
ws_on_owner_task :: proc(s: ^WS_Session) -> bool {
	switch s._transport {
	case .Stream:
		return is_current_task(ws_stream(s)._task)
	case .H2_Server, .H2_Client:
		t := s._tunnel.(H2_Tunnel)
		return t._driver != nil && is_current_task(t._driver.task)
	case .None, .Custom:
	}

	return false
}

// ---------------------------------------------------------------------------
// A Stream taken out of HTTP/1.1.

@(private)
WS_STREAM_OPS :: WS_Ops {
	read      = ws_stream_read,
	write     = ws_stream_write,
	finish    = ws_stream_finish,
	abort     = ws_stream_abort,
	quiescent = ws_stream_quiescent,
	arm_wake  = ws_stream_arm,
}

@(private)
ws_stream :: proc(s: ^WS_Session) -> ^Stream {
	return s._tunnel.(H1_Upgrade).stream
}

@(private)
ws_stream_read :: proc(s: ^WS_Session, buffer: []u8) -> (int, Error) {
	return stream_read(ws_stream(s), buffer, {})
}

@(private)
ws_stream_write :: proc(s: ^WS_Session, data: []u8) -> (int, Error) {
	return stream_write(ws_stream(s), data, {})
}

@(private)
ws_stream_finish :: proc(s: ^WS_Session) -> Error {
	return stream_close(ws_stream(s), s._teardown)
}

@(private)
ws_stream_abort :: proc(s: ^WS_Session) {
	stream_abort(ws_stream(s))
}

@(private)
ws_stream_quiescent :: proc(s: ^WS_Session) -> bool {
	return stream_quiescent(ws_stream(s))
}

@(private)
ws_stream_arm :: proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result {
	stream := ws_stream(s)
	if read || write || stream._bridge != nil {
		error := stream_wait(stream, read, write, {})
		#partial switch error.kind {
		case .Pending:
		case .None:
			return .Yield
		case:
			ws_fail(s, .Transport, error)
			return .Yield
		}
	}
	if deadline != {} {
		if error := sleep_until_earlier(s._runtime, deadline); error.kind == .None {
			return .Yield
		}
	}

	return .Waiting
}

// ---------------------------------------------------------------------------
// HTTP/2 tunnels (step 4).

@(private)
ws_session_bind_h2 :: proc(s: ^WS_Session, t: H2_Tunnel) -> Error {
	return {kind = .Unsupported}
}

@(private)
ws_h2_client :: proc(s: ^WS_Session) -> ^H2_Client {
	return nil
}

@(private)
ws_h2_wake :: proc(s: ^WS_Session, deadline: Deadline) {
}

@(private)
ws_open_step :: proc(s: ^WS_Session) -> bool {
	return false
}
