package async

// The websocket facade: one RFC 6455 session engine over any tunnel a facade
// hands out, and the upgrades that open one.
//
// The engine is a step machine with no sleeping inside: ws_session_resume reads
// and parses frames, answers pings, runs the close handshake, writes queued
// messages and arms exactly the wake the session needs. It sees its tunnel
// only through a private operations table (read, write, finish, abort,
// quiescent, arm_wake), so the same engine runs over:
//
// - H1_Upgrade: a TCP or TLS Stream taken out of HTTP/1.1 by a 101, with the
//   bytes read past the upgrade (h1_server_detach, h1_exchange_detach).
//   The task that owns the Stream steps the session.
// - H2_Tunnel of an H2_Server (RFC 8441): engine calls run only on the
//   connection task, so the session attaches itself to the tunnel
//   (h2_tunnel_attach) and the connection steps it; deadlines come back
//   through h2_tunnel_wake_at.
// - H2_Tunnel of an H2_Client: stepped by the task that owns the client;
//   ws_session_resume ends with that task's h2_client_resume.
//
// The session follows Saba's (its config, resume, wait, read, write, send and
// close steps and an Upgrade_IO that already ran one session over three
// transports); the frame parsing follows surf's, without its executor. Routing, policy and
// application callbacks stay the caller's.

import "core:crypto"
import "core:mem"
import "core:net"
import "core:time"
import "core:unicode/utf8"
import budget "budget"
import http "http"
import rt "runtime"
import websocket "websocket"

// Defaults and bounds of WS_Session_Config. A message and the queued
// output default to 256 KiB (plan 148, 4.2): a server reserves a session's
// whole storage (ws_session_slot_bytes) for each session it plans.
WS_DEFAULT_FRAME_BYTES :: 64 * mem.Kilobyte
WS_DEFAULT_MESSAGE_BYTES :: 256 * mem.Kilobyte
WS_MAX_MESSAGE_BYTES :: 64 * mem.Megabyte
WS_DEFAULT_OUTPUT_BYTES :: WS_DEFAULT_MESSAGE_BYTES
// Messages queued and not yet written. The ring is reserved at
// ws_session_init: 256 entries of size_of(WS_Output) (32 bytes) are 8 KiB per
// session. At 256 a message under 1 KiB (WS_DEFAULT_OUTPUT_BYTES / 256)
// reaches this bound before the byte bound, and an empty one, which costs no
// queued byte, is bounded at all.
WS_DEFAULT_OUTPUT_MESSAGES :: 256
WS_MAX_OUTPUT_MESSAGES :: 65536
WS_DEFAULT_FRAGMENTS :: 1024
// The timeouts of WS_Session_Config, as Saba's config_normalize sets them.
WS_DEFAULT_IDLE_TIMEOUT :: 60 * time.Second
WS_DEFAULT_FRAME_TIMEOUT :: 5 * time.Second
WS_DEFAULT_MESSAGE_TIMEOUT :: 30 * time.Second
WS_DEFAULT_WRITE_TIMEOUT :: 5 * time.Second
WS_DEFAULT_CLOSE_TIMEOUT :: time.Second
// WS_Session_Config.ping_interval that sends no Ping.
WS_PING_OFF :: time.Duration(-1)

// The longest timeout or ping interval a WS_Session_Config may name: ws_session_config_resolve
// refuses a larger one.
WS_MAX_TIMEOUT :: 24 * time.Hour
// Bytes read from the tunnel at a time.
WS_READ_BYTES :: 16 * mem.Kilobyte
// Rounds of one step before it yields to other tasks.
WS_STEP_LIMIT :: 64
WS_PUMP_ROUNDS :: 32
// Close codes that never travel (RFC 6455 section 7.4.1).
WS_CLOSE_NO_STATUS :: 1005
WS_CLOSE_ABNORMAL :: 1006
// HTTP/2 CANCEL and HTTP/3 H3_REQUEST_CANCELLED, for a tunnel the session
// abandons.
WS_H2_CANCEL :: 0x8
WS_H3_CANCEL :: 0x10c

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
// callback returns, from ws_session_message_next until the next ws_session_message_next or
// ws_session_resume.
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
	// ws_session_close.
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
	message:   websocket.Error,
	upgrade:   websocket.Upgrade_Error,
	// The reason of the session's latest budget refusal (docs/errors.md row
	// 8): of a peer's message that ended the session with 1009 and .Capacity,
	// or of a ws_session_message_send that returned .Capacity (the session
	// goes on). .None when the budget refused nothing.
	budget:    Budget_Scope_Error,
}

// The application's callbacks, called from ws_session_resume (or
// ws_session_cancel for on_close) on the task that steps the session.
WS_Events :: struct {
	// A complete message. Nil selects pull mode: the session holds each message
	// for ws_session_message_next and reads nothing more until it is taken; the
	// step that holds one returns .Yield, so the next resume can take it.
	on_message:  proc(s: ^WS_Session, message: ^WS_Message, user: rawptr),
	// The queued output fell below max_output_bytes after ws_session_message_send
	// returned .Pending for a full queue.
	on_writable: proc(s: ^WS_Session, user: rawptr),
	// Once, when the session ended; ws_session_resume then returns .Done. close
	// is valid during the call. The callback may destroy the session
	// (ws_session_destroy): the step touches it no more, so free its memory
	// once the step returned.
	on_close:    proc(s: ^WS_Session, close: ^WS_Close, user: rawptr),
	user:        rawptr,
}

// Settings of one session; zero values select the defaults named, as Saba's
// config normalisation does.
WS_Session_Config :: struct {
	// One received frame's payload and one whole message, each at most
	// WS_MAX_MESSAGE_BYTES. Above either the session closes with 1009.
	// max_frame_bytes also bounds the frames this side writes. Zero is
	// WS_DEFAULT_FRAME_BYTES and WS_DEFAULT_MESSAGE_BYTES.
	max_frame_bytes:     int,
	max_message_bytes:   int,
	// Message bytes queued and not yet written, at most WS_MAX_MESSAGE_BYTES.
	// Past it ws_session_message_send returns .Pending, and on_writable fires
	// once the queue fell below. Zero is WS_DEFAULT_OUTPUT_BYTES.
	max_output_bytes:    int,
	// Messages queued and not yet written, at most WS_MAX_OUTPUT_MESSAGES:
	// an empty message counts no byte, so this bounds the queue's entries.
	// ws_session_init reserves the ring. Past it ws_session_message_send
	// returns .Pending, as for max_output_bytes. Zero is
	// WS_DEFAULT_OUTPUT_MESSAGES.
	max_output_messages: int,
	// Fragments of one received message, a guard against a flood of tiny
	// or empty fragments. At most 65536 or max_message_bytes, whichever is
	// larger: past one fragment per message byte the bound no longer guards
	// anything max_message_bytes does not. Zero is WS_DEFAULT_FRAGMENTS.
	max_fragments:       int,
	// Without any received byte; one frame from its first byte; one
	// fragmented message from its first fragment; one written frame without
	// progress; the peer's Close after ours, and each step of the transport's
	// teardown. The idle and ping clocks stand still while a message waits
	// for ws_session_message_next. Each at most 24 hours. Zero is WS_DEFAULT_IDLE_TIMEOUT,
	// WS_DEFAULT_FRAME_TIMEOUT, WS_DEFAULT_MESSAGE_TIMEOUT,
	// WS_DEFAULT_WRITE_TIMEOUT and WS_DEFAULT_CLOSE_TIMEOUT.
	idle_timeout:        time.Duration,
	frame_timeout:       time.Duration,
	message_timeout:     time.Duration,
	write_timeout:       time.Duration,
	close_timeout:       time.Duration,
	// A Ping after this long without a received frame, so a peer that only
	// listens keeps the session alive with its Pong. WS_PING_OFF sends none;
	// any other negative value is refused. Zero is idle_timeout / 2.
	ping_interval:       time.Duration,
	events:              WS_Events,
	// Charges the session's buffers and messages. Zero is unmanaged.
	// Ignored with a slot (_slots): the slot is the server's reserved
	// memory, which no scope charges.
	scope:               Budget_Scope,
	// The session's buffers. Zero is context.allocator at ws_session_init.
	// Unused with slots.
	allocator:           mem.Allocator,
	// The pool whose one slot holds all of the session's storage, taken at
	// ws_session_init and given back at ws_session_destroy: its output
	// ring, its input and wire buffers, the payloads it queues and its
	// message buffer (ws_session_slot_layout). Its blocks must hold
	// ws_session_slot_bytes(config) (.Invalid_Config otherwise); an empty
	// pool is .Capacity. The unified Server sets it in ws_accept (plan 148:
	// nothing is allocated after startup); a host leaves it nil, and
	// allocator serves them as they come.
	_slots:              ^Budget_Block_Pool,
}

// Where a session's storage lies in its slot, each part aligned to a block:
// the output ring, the input buffer (WS_READ_BYTES), the wire buffer (a
// frame and its header), the queued payloads (max_output_bytes) and the
// message buffer (max_message_bytes); bytes is the whole.
WS_Slot_Layout :: struct {
	outputs, input, wire, payloads, message, bytes: int,
}

// What a session runs over. Copies of a tunnel are aliases.
WS_Tunnel :: union {
	H1_Upgrade,
	H2_Tunnel,
	H3_Server_Tunnel,
	^H3_Client_Tunnel,
}

WS_Stats :: struct {
	frames_in, frames_out, messages_in, messages_out: u64,
}

// One websocket session. Never copy or move it between ws_session_init and
// ws_session_destroy.
WS_Session :: struct {
	_self:             ^WS_Session,
	_runtime:          ^Runtime,
	_config:           WS_Session_Config,
	_role:             WS_Role,
	// The Sec-WebSocket-Version the handshake agreed on: websocket.VERSION_RFC,
	// or a draft a server accepted, whose close codes differ.
	_version:          int,
	_allocator:        mem.Allocator,
	_binding:          budget.Binding,
	// With config._slots: the slot holding the session's storage, the pool
	// it goes back to, and where its parts lie.
	_slot:             [^]u8,
	_slot_pool:        ^budget.Block_Pool,
	_layout:           WS_Slot_Layout,
	// With a slot: the queued payloads, copied into _ring in queue order.
	// Live bytes are [_ring_start, _ring_end), or, once a payload wrapped to
	// the front, [_ring_start, _ring_wrap) and [0, _ring_end); _ring_live
	// counts the non-empty payloads queued (ws_ring_take, ws_ring_give).
	_ring:             []u8,
	_ring_start:       int,
	_ring_end:         int,
	_ring_wrap:        int,
	_ring_live:        int,
	// With a slot: how far each part was ever written (its input, wire,
	// payload ring and message buffer), which ws_session_destroy wipes
	// before the slot goes back.
	_in_high, _wire_high, _ring_high, _message_high: int,
	_tunnel:           WS_Tunnel,
	// The HTTP/2 and HTTP/3 tunnels, addressable for the tunnel calls.
	_h2:               H2_Tunnel,
	_h3s:              H3_Server_Tunnel,
	_h3c:              ^H3_Client_Tunnel,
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
	// Pull mode: a complete message waits for ws_session_message_next (_held), or was
	// handed out and is released at the next step (_taken). _held_unseen: the
	// step that holds it has not yet given the application its turn.
	_held, _taken:     bool,
	_held_unseen:      bool,
	// The peer ended its side of the tunnel.
	_read_end:         bool,
	// A protocol violation: nothing more is parsed.
	_read_stop:        bool,
	// Output: whole messages, framed one frame at a time into _wire. A ring
	// of max_output_messages entries: _output_count from _output_head on.
	_outputs:          []WS_Output,
	_output_head:      int,
	_output_count:     int,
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
	// Where ws_finish also writes the end, before on_close: the unified
	// server's record, which outlives a session that on_close destroys.
	_end_copy:         ^WS_Close,
	// The server request's reference to the session (Server_Request._ws):
	// cleared when the session is destroyed, so the server never reads a
	// session the handler destroyed, and dropped when the session is
	// orphaned (ws_session_orphan).
	_owner_ref:        ^^WS_Session,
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

WS_Transport :: enum u8 {
	None,
	Stream,
	H2_Server,
	H2_Client,
	H3_Server,
	H3_Client,
	// A test's in-memory tunnel.
	Custom,
}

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
WS_Wire :: enum u8 {
	None,
	Control,
	Close,
	Fragment,
	Final,
}

WS_Output :: struct {
	kind:    WS_Message_Kind,
	payload: []u8,
	offset:  int,
}

// The tunnel as the engine sees it. read and write return .Pending when
// nothing moved, .EOF when the peer ended its side; any other error is
// the tunnel's failure. finish ends this side gracefully (.Pending: retry);
// abort abandons the tunnel; quiescent reports that no teardown is left;
// arm_wake arms the waits for read, write and deadline and returns what the
// step returns.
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
ws_session_init :: proc(s: ^WS_Session, role: WS_Role, config: WS_Session_Config) -> Error {
	if s == nil {
		return General_Error.Invalid_Config
	}

	if s._self == s {
		return General_Error.Already_Initialized
	}

	resolved, valid := ws_session_config_resolve(config)

	if !valid {
		return General_Error.Invalid_Config
	}

	candidate := WS_Session {
		_config    = resolved,
		_role      = role,
		_version   = websocket.VERSION_RFC,
		_allocator = resolved.allocator,
	}

	if resolved._slots != nil {
		return ws_session_init_slot(s, candidate)
	}

	if budget.managed(resolved.scope) {
		binding, error := budget.create(resolved.scope, { backing = resolved.allocator })

		if error != nil {
			return budget_allocator_failure(error)
		}

		candidate._binding = binding
		candidate._allocator = budget.allocator(binding)
	}

	rejected := budget_rejections(candidate._allocator)
	outputs, allocation := make([]WS_Output, resolved.max_output_messages, candidate._allocator)

	if allocation != nil {
		error := allocation_failure(candidate._allocator, allocation, rejected)
		budget.binding_release(&candidate._binding)
		return error
	}

	s^ = candidate
	s._self = s
	s._outputs = outputs

	return {}
}

// The layout of a session's slot for its resolved config.
ws_session_slot_layout :: proc(config: WS_Session_Config) -> WS_Slot_Layout {
	assert(config.max_output_messages > 0)
	assert(config.max_frame_bytes > 0)
	round :: proc(bytes: int) -> int {
		align := BUDGET_BLOCK_ALIGNMENT

		return (bytes + align - 1) &~ (align - 1)
	}

	layout: WS_Slot_Layout
	layout.input = round(config.max_output_messages * size_of(WS_Output))
	layout.wire = layout.input + round(WS_READ_BYTES)
	layout.payloads = layout.wire + round(config.max_frame_bytes + websocket.MAX_FRAME_HEADER_SIZE)
	layout.message = layout.payloads + round(config.max_output_bytes)
	layout.bytes = layout.message + round(config.max_message_bytes)
	return layout
}

// The bytes of a session's slot for config, its zero fields the defaults:
// what a pool's blocks must hold for ws_session_init to take one. false for
// a config ws_session_config_resolve refuses.
ws_session_slot_bytes :: proc(config: WS_Session_Config) -> (int, bool) {
	resolved, valid := ws_session_config_resolve(config)

	if !valid {
		return 0, false
	}

	return ws_session_slot_layout(resolved).bytes, true
}

// ws_session_init over one slot of candidate's config._slots: .Invalid_Config
// when its config needs more than a slot holds (it asks for more than the
// server planned), .Capacity when the pool has none (plan 148, 4.4).
ws_session_init_slot :: proc(s: ^WS_Session, candidate: WS_Session) -> Error {
	pool := candidate._config._slots
	layout := ws_session_slot_layout(candidate._config)

	if layout.bytes > pool.block_bytes {
		return General_Error.Invalid_Config
	}

	slot, taken := budget.block_take(pool)

	if taken != nil {
		return budget_allocator_failure(taken)
	}

	s^ = candidate
	s._self = s
	s._slot, s._slot_pool, s._layout = slot, pool, layout
	count := s._config.max_output_messages
	s._outputs = (cast([^]WS_Output)slot)[:count]
	mem.zero_slice(s._outputs)
	s._ring = slot[layout.payloads:][:s._config.max_output_bytes]
	// The message buffer is the slot's, as long as max_message_bytes: it
	// never grows, so message_prepare never allocates (its allocator only
	// frees, nothing).
	raw := (^mem.Raw_Dynamic_Array)(&s._message.message)
	raw^ = {
		data      = slot[layout.message:],
		len       = 0,
		cap       = s._config.max_message_bytes,
		allocator = mem.nil_allocator(),
	}

	return {}
}

// A payload's room of n octets in the slot's ring, behind those queued; ok
// false when the ring has no contiguous room for it now (the caller returns
// .Pending, as for a full queue).
ws_ring_take :: proc(s: ^WS_Session, n: int) -> (room: []u8, ok: bool) {
	assert(n > 0)
	capacity := len(s._ring)

	if s._ring_live == 0 {
		s._ring_start, s._ring_end, s._ring_wrap = 0, 0, 0
	}

	at := -1

	if s._ring_wrap == 0 {
		if s._ring_end + n <= capacity {
			at = s._ring_end
		} else if n <= s._ring_start {
			s._ring_wrap = s._ring_end
			at = 0
		}

	} else if s._ring_end + n <= s._ring_start {
		at = s._ring_end
	}

	if at < 0 {
		return nil, false
	}

	s._ring_end = at + n
	s._ring_high = max(s._ring_high, s._ring_end)
	s._ring_live += 1
	return s._ring[at:][:n], true
}

// The oldest queued payload is written: its room is free again.
ws_ring_give :: proc(s: ^WS_Session, payload: []u8) {
	assert(len(payload) > 0)
	assert(s._ring_live > 0)
	at := int(uintptr(raw_data(payload)) - uintptr(raw_data(s._ring)))

	assert(at >= 0 && at + len(payload) <= len(s._ring))
	s._ring_live -= 1
	if s._ring_live == 0 {
		s._ring_start, s._ring_end, s._ring_wrap = 0, 0, 0
		return
	}

	s._ring_start = at + len(payload)
	if s._ring_wrap != 0 && s._ring_start == s._ring_wrap {
		s._ring_start, s._ring_wrap = 0, 0
	}
}

// A queued payload's storage goes back: to the ring or the allocator.
ws_payload_free :: proc(s: ^WS_Session, payload: []u8) {
	if len(payload) == 0 {
		return
	}

	if s._slot != nil {
		ws_ring_give(s, payload)
		return
	}

	delete(payload, s._allocator)
}

// Binds the session to its tunnel, on the task that owns the tunnel. For an
// H1_Upgrade the prefetched bytes are copied, so the HTTP/1.1 connection or
// exchange that handed them out may be destroyed. A server's H2_Tunnel gets
// the session attached as its step (h2_tunnel_attach): its connection steps
// the session from then on. Every other tunnel is stepped by its own task
// with ws_session_resume.
ws_session_bind :: proc(s: ^WS_Session, tunnel: WS_Tunnel) -> Error {
	if !ws_session_valid(s) {
		return .Not_Initialized
	}

	if s._phase != .Unbound {
		return .Wrong_Phase
	}

	switch t in tunnel {
	case H1_Upgrade:
		stream := t.stream

		if !stream_valid(stream) || stream._handed {
			return .Not_Initialized
		}

		if error := task_check(stream._task); error != nil {
			return error
		}

		if stream._phase != .Open {
			return stream_phase_error(stream)
		}

		s._tunnel = t
		return ws_session_bind_ops(s, WS_STREAM_OPS, nil, stream._runtime, .Stream, t.prefetched)
	case H2_Tunnel:
		return ws_session_bind_h2(s, t)
	case H3_Server_Tunnel:
		return ws_session_bind_h3_server(s, t)
	case ^H3_Client_Tunnel:
		return ws_session_bind_h3_client(s, t)
	}

	return General_Error.Invalid_Config
}

// Advances the session: reads and handles frames (calling on_message),
// writes what is queued, answers pings, runs the close handshake and the
// timeouts, then arms its waits.
//
// Over a Stream, call it from every resume of the Stream's task after nothing
// else and return its result; it drives the Stream itself. .Done comes after
// on_close, once the Stream is quiescent: the server closes it first, the
// client waits close_timeout for the server's close (RFC 6455 section 7.1.1).
// Then destroy the session, and the Stream with stream_destroy. In pull mode
// (WS_Events.on_message nil) the step that holds a message returns .Yield
// once, since it reads nothing more and arms nothing until the message is
// taken: call ws_session_message_next in the next resume, before this.
//
// Over an HTTP/2 client tunnel, call it in the client task's resume after any
// other h2_ calls: it ends with h2_client_resume and returns .Yield when either
// yields. After .Done the caller resumes the client itself again.
//
// Over an HTTP/3 client tunnel, call it from every resume of the tunnel's task
// and return its result: it runs h3_tunnel_resume, which steps the session
// (attached to the tunnel). .Done comes once the session ended and the tunnel
// closed and freed itself.
//
// A server's HTTP/2 or HTTP/3 tunnel steps the session itself; do not call
// this then.
ws_session_resume :: proc(s: ^WS_Session) -> Resume_Result {
	if !ws_session_valid(s) || s._phase == .Unbound {
		return .Done
	}

	if !owner_resume(ws_owner_task(s), "ws_session_resume") {
		return .Done
	}

	if s._transport == .H3_Client {
		return ws_h3_client_resume(s)
	}

	if s._closed {
		return .Done
	}

	if s._stepping {
		return .Yield
	}

	return ws_session_run(s)
}

// The engine's step itself: what ws_session_resume runs, and what an attached
// tunnel step runs.
ws_session_run :: proc(s: ^WS_Session) -> Resume_Result {
	if !ws_session_valid(s) || s._closed {
		return .Done
	}

	s._stepping = true
	// on_close, which ws_advance runs, may destroy the session.
	defer if ws_session_valid(s) {
		s._stepping = false
	}

	if s._transport == .Stream {
		if error := stream_drive(ws_stream(s)); error != nil {
			ws_fail(s, .Transport, error)
		}
	}

	ws_release_taken(s)

	for round in 0 ..< WS_STEP_LIMIT {
		s._want_read, s._want_write = false, false
		progress := ws_advance(s)

		if !ws_session_valid(s) || s._closed {
			return .Done
		}

		if !progress {
			break
		}

		if round == WS_STEP_LIMIT - 1 {
			return .Yield
		}
	}

	result := s._ops.arm_wake(s, s._want_read, s._want_write, ws_next_deadline(s))

	if s._held_unseen {
		// Pull mode: a message waits for ws_session_message_next, and nothing
		// is read or armed until it is taken. The application gets its turn,
		// once; a Stream's task would otherwise park with no wake.
		s._held_unseen = false
		if result == .Waiting {
			return .Yield
		}
	}

	return result
}

// Ends the session at once from the task's on_cancel: the tunnel is aborted,
// on_close reports .Host_Cancelled, and the result is on_cancel's. Over a Stream
// it is .Done once the Stream is quiescent; over an HTTP/2 client tunnel it is
// h2_client_cancel's.
ws_session_cancel :: proc(s: ^WS_Session) -> Resume_Result {
	if !ws_session_valid(s) || s._phase == .Unbound {
		return .Done
	}

	if !owner_resume(ws_owner_task(s), "ws_session_cancel") {
		return .Done
	}

	if s._transport == .Stream {
		_ = stream_drive(ws_stream(s))
	}

	if !s._closed {
		if s._close.reason == .None {
			s._close.reason = .Cancelled
			s._close.error = .Host_Cancelled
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
			// Waits for the aborted Stream to settle, bounded; one that
			// cannot be waited on ends the session now.
			result := stream_teardown(ws_stream(s))

			if result != .Done {
				return result
			}

			ws_finish(s)
		}
	case .None, .H2_Server, .H3_Server, .H3_Client, .Custom:
		// The abort reset the tunnel; an HTTP/3 client tunnel freed itself.
	}

	return .Done
}

// Queues a message whole; it is written in frames of at most max_frame_bytes.
// .Pending: the queue would pass max_output_bytes or hold more than
// max_output_messages (on_writable tells when it fell below).
// .Handle_Closed: the session is closing. .Capacity: a message above
// max_message_bytes, or one the session's budget refused. .Invalid_Config: a
// text message that is not UTF-8. .Wrong_Phase before ws_session_bind.
// payload is copied.
//
// From the task that steps the session but outside a step, the queue is
// written at once as far as the tunnel takes it, and an attached HTTP/2
// session is woken to flush the rest.
ws_session_message_send :: proc(s: ^WS_Session, kind: WS_Message_Kind, payload: []u8) -> Error {
	if !ws_session_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(ws_owner_task(s)); error != nil {
		return error
	}

	if s._phase == .Unbound {
		return .Wrong_Phase
	}

	if s._phase > .Open || s._close_queued {
		return .Handle_Closed
	}

	if len(payload) > s._config.max_message_bytes {
		return .Capacity
	}

	if kind == .Text && !utf8.valid_string(string(payload)) {
		return General_Error.Invalid_Config
	}

	if len(payload) > s._config.max_output_bytes - s._queued ||
	   s._output_count == len(s._outputs) {
		// No room now: on_writable fires once the queue drains.
		s._writable_wanted = true
		return .Pending
	}

	copied: []u8

	if len(payload) > 0 && s._slot != nil {
		room, ok := ws_ring_take(s, len(payload))

		if !ok {
			// No contiguous room until the queue drains: on_writable fires.
			s._writable_wanted = true
			return .Pending
		}

		copied = room
	} else if len(payload) > 0 {
		rejected := budget_rejections(s._allocator)
		allocation: mem.Allocator_Error
		copied, allocation = make([]u8, len(payload), s._allocator)

		if allocation != nil {
			return ws_allocation_failure(s, allocation, rejected)
		}
	}

	copy(copied, payload)
	tail := (s._output_head + s._output_count) % len(s._outputs)
	s._outputs[tail] = { kind = kind, payload = copied }
	s._output_count += 1
	s._queued += len(payload)
	ws_flush_outside(s)

	return {}
}

// Queues a Ping with payload (at most 125 bytes, else .Invalid_Config), ahead
// of queued messages. A Ping not yet sent is replaced.
ws_session_ping :: proc(s: ^WS_Session, payload: []u8) -> Error {
	if !ws_session_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(ws_owner_task(s)); error != nil {
		return error
	}

	if s._phase == .Unbound {
		return .Wrong_Phase
	}

	if len(payload) > len(s._ping) {
		return General_Error.Invalid_Config
	}

	if s._phase > .Open || s._close_queued {
		return .Handle_Closed
	}

	s._ping_n = copy(s._ping[:], payload)
	s._ping_pending = true
	ws_flush_outside(s)

	return {}
}

// The next complete message in pull mode (WS_Events.on_message nil): .None
// with the message in out; .Pending while none waits; once the session ended
// and no message is left, how it ended (.EOF for the peer's Close,
// .Handle_Closed for ws_session_close, the session's Error otherwise). The message borrows
// the session until the next ws_session_message_next or ws_session_resume; reading
// resumes after it is taken.
ws_session_message_next :: proc(s: ^WS_Session, out: ^WS_Message) -> Error {
	if out == nil {
		return General_Error.Invalid_Config
	}

	if !ws_session_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(ws_owner_task(s)); error != nil {
		return error
	}

	ws_release_taken(s)
	if !s._held {
		if s._closed {
			return ws_session_end_error(s)
		}

		return .Pending
	}

	out^ = {
		kind    = ws_message_kind(s._message.message_opcode),
		payload = s._message.message[:],
	}

	s._held, s._taken, s._held_unseen = false, true, false
	if s._phase == .Open && !s._close_queued {
		// The hold was the application's time, not the peer's silence.
		ws_activity(s)
	}

	ws_flush_outside(s)

	return {}
}

// How an ended session ended, as an Error: the Error it recorded, else the one
// its WS_Close.reason names (.EOF, .Policy_Refused, a protocol failure,
// .Capacity, .Deadline_Exceeded, .Host_Cancelled), else .Handle_Closed (a local close). A session
// that has not ended has no reason, so it answers .Handle_Closed: check
// ws_session_closed first.
ws_session_end_error :: proc(s: ^WS_Session) -> Error {
	return ws_end_error(s._close)
}

// ws_session_end_error over a WS_Close: for an end kept past the session.
ws_end_error :: proc(close: WS_Close) -> Error {
	if close.error != nil {
		return close.error
	}

	#partial switch close.reason {
	case .Peer_Close:
		return .EOF
	case .Refused:
		return .Policy_Refused
	case .Protocol_Error, .Invalid_Data:
		return protocol_failed()
	case .Too_Big:
		return .Capacity
	case .Timeout:
		return .Deadline_Exceeded
	case .Cancelled:
		return .Host_Cancelled
	}

	return .Handle_Closed
}

// Starts the close handshake: queued messages are written first, then a Close
// with code, which must be one an endpoint may send (RFC 6455 section 7.4),
// and reason, at most 123 bytes of UTF-8. Messages received after it are
// dropped. Closing a session that is already closing is not an error.
ws_session_close :: proc(s: ^WS_Session, code: u16, reason: string) -> Error {
	if !ws_session_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(ws_owner_task(s)); error != nil {
		return error
	}

	if s._phase == .Unbound {
		return .Wrong_Phase
	}

	if len(reason) > 123 {
		return General_Error.Invalid_Config
	}

	payload: [125]u8
	payload[0], payload[1] = u8(code >> 8), u8(code)
	n := 2 + copy(payload[2:], reason)

	if websocket.close_payload_validate(payload[:n], s._version) != .None {
		return General_Error.Invalid_Config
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

	if !owner_or_idle(ws_owner_task(s), "ws_session_protocol") {
		return ""
	}

	return string(s._protocol[:s._protocol_n])
}

// allocation_failure for the session's allocator, keeping a budget's reason
// in WS_Close.budget.
ws_allocation_failure :: proc(s: ^WS_Session, cause: mem.Allocator_Error, rejected: u64) -> Error {
	error, refusal := allocation_failure_budget(s._allocator, cause, rejected)

	if refusal != .None {
		s._close.budget = refusal
	}

	return error
}

// How the session ended, and whether it did (on_close was called). Before
// the end, WS_Close.budget already holds a refused send's reason.
ws_session_closed :: proc(s: ^WS_Session) -> (WS_Close, bool) {
	if !ws_session_valid(s) {
		return {}, false
	}

	if !owner_or_idle(ws_owner_task(s), "ws_session_closed") {
		return {}, false
	}

	return s._close, s._closed
}

ws_session_stats :: proc(s: ^WS_Session) -> WS_Stats {
	if !ws_session_valid(s) {
		return {}
	}

	if !owner_or_idle(ws_owner_task(s), "ws_session_stats") {
		return {}
	}

	return s._stats
}

// Releases what the session owns and zeroes it. It never touches the Stream,
// the HTTP/2 connection or the exchange of a client tunnel, which stay their
// owners'. A session attached to a server's HTTP/2 tunnel is destroyed only
// after on_close, or once its request closed: before that the connection
// still steps it. From on_close itself the call is allowed: the step that
// ran the callback returns .Done and touches the session no more.
ws_session_destroy :: proc(s: ^WS_Session) {
	if s == nil || s._self != s {
		return
	}

	if !ws_destroy_allowed(s) {
		return
	}

	if s._owner_ref != nil {
		s._owner_ref^ = nil
		s._owner_ref = nil
	}

	allocator := s._allocator
	ws_outputs_clear(s)
	if s._slot != nil {
		// Every part is the slot's: it goes back whole, with what any part
		// held of the session's traffic wiped.
		assert(s._ring_live == 0)
		layout := s._layout
		slot := s._slot
		mem.zero_explicit(slot, layout.input)
		mem.zero_explicit(slot[layout.input:], s._in_high)
		mem.zero_explicit(slot[layout.wire:], s._wire_high)
		mem.zero_explicit(slot[layout.payloads:], s._ring_high)
		mem.zero_explicit(slot[layout.message:], s._message_high)
		pool := s._slot_pool
		s^ = {}
		server_ws_slot_give(pool, slot)
		return
	}

	delete(s._outputs, allocator)
	websocket.message_release(&s._message)
	delete(s._in, allocator)
	delete(s._wire, allocator)
	delete(s._offered, allocator)
	delete(s._offered_storage, allocator)
	budget.binding_release(&s._binding)
	s^ = {}
}

// Whether the calling thread may destroy s. Another task than its owner
// may not (owner_or_idle). Nor may a thread that runs no task while a
// bound session's owner can still run: the owner could step the session at
// the same moment, so that is refused the same way. Once the owner is done
// or its runtime stopped, or from a worker's own cleanup (on_done), the
// host may destroy it; an orphaned or unbound session, from anywhere.
ws_destroy_allowed :: proc(s: ^WS_Session) -> bool {
	owner := ws_owner_task(s)

	if !owner_or_idle(owner, "ws_session_destroy") {
		return false
	}

	if owner == nil || rt.task_caller(owner) != .None || rt.worker_thread_active() {
		return true
	}

	if !ws_task_live(owner) {
		return true
	}

	wrong_task("ws_session_destroy")
	return false
}

// Whether task can still run: registered, not done, its runtime started and
// not stopping.
ws_task_live :: proc(task: ^Task) -> bool {
	r := task.runtime

	if r == nil || !r.scheduler.started || r.scheduler.stopping {
		return false
	}

	state, error := task_state(r, task)

	return error == nil && state != .Done
}

// The transport the session ran over is gone with its connection, while
// the handler still holds the session: the session forgets it and is
// finished, so whatever is called on it later (its ws_session_destroy, from
// any thread) touches only its own storage.
ws_session_orphan :: proc(s: ^WS_Session) {
	s._transport = .None
	s._tunnel = nil
	s._phase = .Finished
	s._end_copy = nil
	s._owner_ref = nil
}

// ---------------------------------------------------------------------------
// The engine.

ws_session_valid :: proc(s: ^WS_Session) -> bool {
	return s != nil && s._self == s
}

// Returns the configuration with every zero field replaced by its default
// (WS_DEFAULT_*, ping_interval half of idle_timeout, allocator
// context.allocator), and whether the result is within bounds: sizes positive
// and at most WS_MAX_MESSAGE_BYTES, at most max(65536, max_message_bytes)
// fragments, every timeout positive and at most WS_MAX_TIMEOUT, ping_interval
// WS_PING_OFF or in [0, WS_MAX_TIMEOUT]. ws_connect_*, ws_dial_* and ws_accept_* run it
// themselves; call it to validate a configuration early.
ws_session_config_resolve :: proc(config: WS_Session_Config) -> (WS_Session_Config, bool) {
	result := config

	if result.max_frame_bytes == 0 {
		result.max_frame_bytes = WS_DEFAULT_FRAME_BYTES
	}

	if result.max_message_bytes == 0 {
		result.max_message_bytes = WS_DEFAULT_MESSAGE_BYTES
	}

	if result.max_output_bytes == 0 {
		result.max_output_bytes = WS_DEFAULT_OUTPUT_BYTES
	}

	if result.max_output_messages == 0 {
		result.max_output_messages = WS_DEFAULT_OUTPUT_MESSAGES
	}

	if result.max_fragments == 0 {
		result.max_fragments = WS_DEFAULT_FRAGMENTS
	}

	if result.idle_timeout == 0 {
		result.idle_timeout = WS_DEFAULT_IDLE_TIMEOUT
	}

	if result.frame_timeout == 0 {
		result.frame_timeout = WS_DEFAULT_FRAME_TIMEOUT
	}

	if result.message_timeout == 0 {
		result.message_timeout = WS_DEFAULT_MESSAGE_TIMEOUT
	}

	if result.write_timeout == 0 {
		result.write_timeout = WS_DEFAULT_WRITE_TIMEOUT
	}

	if result.close_timeout == 0 {
		result.close_timeout = WS_DEFAULT_CLOSE_TIMEOUT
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
		// A message the queue can never hold would wait for room forever.
		result.max_output_bytes >= result.max_message_bytes &&
		result.max_output_messages > 0 &&
		result.max_output_messages <= WS_MAX_OUTPUT_MESSAGES &&
		result.max_fragments > 0 &&
		result.max_fragments <= max(65536, result.max_message_bytes) &&
		(result.ping_interval >= 0 || result.ping_interval == WS_PING_OFF) &&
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
ws_session_bind_ops :: proc(
	s: ^WS_Session,
	ops: WS_Ops,
	user: rawptr,
	r: ^Runtime,
	transport: WS_Transport,
	prefetched: []u8,
) -> Error {
	if r == nil {
		return General_Error.Invalid_Config
	}

	input, wire: []u8

	if s._slot != nil {
		// The bytes read past the upgrade fit the slot's input buffer, or
		// the session cannot take them.
		if len(prefetched) > WS_READ_BYTES {
			return .Capacity
		}

		layout := s._layout
		input = s._slot[layout.input:][:WS_READ_BYTES]
		wire = s._slot[layout.wire:][:s._config.max_frame_bytes + websocket.MAX_FRAME_HEADER_SIZE]
	} else {
		allocator := s._allocator
		allocation: mem.Allocator_Error
		input, allocation = make([]u8, max(WS_READ_BYTES, len(prefetched)), allocator)

		if allocation != nil {
			return allocation
		}

		wire, allocation = make(
			[]u8,
			s._config.max_frame_bytes + websocket.MAX_FRAME_HEADER_SIZE,
			allocator,
		)

		if allocation != nil {
			delete(input, allocator)
			return allocation
		}
	}

	s._in, s._wire = input, wire
	s._in_at, s._in_used = 0, copy(input, prefetched)
	s._in_high = s._in_used
	s._ops, s._ops_user = ops, user
	s._runtime = r
	s._transport = transport
	s._phase = .Open
	ws_activity(s)

	return {}
}

// One round of the engine. True when anything moved.
ws_advance :: proc(s: ^WS_Session) -> bool {
	progress := false

	if s._phase == .Opening {
		progress = ws_open_step(s)
	}

	// I/O before timers: the input already in the tunnel is read before the
	// deadlines are judged, so a deadline that passed while this task was not
	// scheduled is not charged to a peer whose octets were waiting.
	if s._phase == .Open || s._phase == .Closing {
		if ws_read_pump(s) {
			progress = true
		}

		if ws_check_deadlines(s) {
			progress = true
		}
	}

	if s._phase == .Open || s._phase == .Closing {
		if ws_write_pump(s) {
			progress = true
		}

		if s._phase == .Closing &&
		   s._close_sent &&
		   (s._close_received || s._read_stop || s._read_end) {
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
ws_check_deadlines :: proc(s: ^WS_Session) -> bool {
	r := s._runtime

	if s._write_deadline != {} && deadline_expired(r, s._write_deadline) {
		ws_fail(s, .Timeout, .Deadline_Exceeded)
		return true
	}

	if s._phase == .Closing &&
	   s._close_sent &&
	   !s._close_received &&
	   deadline_expired(r, s._close_deadline) {
		// The peer's Close did not come after ours.
		ws_fail(s, .Timeout, .Deadline_Exceeded)
		return true
	}

	if s._phase != .Open {
		return false
	}

	paused := ws_idle_paused(s)

	if (!paused && deadline_expired(r, s._idle)) ||
	   deadline_expired(r, s._frame_deadline) ||
	   deadline_expired(r, s._message_deadline) {
		s._frame_deadline, s._message_deadline = {}, {}
		if s._close.error == nil {
			// As the write and open timeouts do.
			s._close.error = .Deadline_Exceeded
		}

		ws_protocol_close(s, 1001, .Timeout)
		return true
	}

	if !paused && s._ping_at != {} && deadline_expired(r, s._ping_at) {
		s._auto_ping = true
		s._ping_at = deadline_after(r, s._config.ping_interval)
		return true
	}

	return false
}

// The earliest timer the session waits on.
ws_next_deadline :: proc(s: ^WS_Session) -> Deadline {
	wake := s._write_deadline

	switch s._phase {
	case .Opening:
		wake = h2_earlier(wake, s._idle)
	case .Open:
		if !ws_idle_paused(s) {
			wake = h2_earlier(wake, s._idle)
			wake = h2_earlier(wake, s._ping_at)
		}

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

// Pull mode with a message held: the session reads nothing until the
// application takes it, so the idle and ping timers, which measure the peer's
// silence, stand still; ws_session_message_next starts them again.
ws_idle_paused :: proc(s: ^WS_Session) -> bool {
	return s._held && !s._close_queued
}

// Something arrived, or reading resumes after a held message: the idle and
// ping timers start again.
ws_activity :: proc(s: ^WS_Session) {
	r := s._runtime
	s._idle = deadline_after(r, s._config.idle_timeout)
	if s._config.ping_interval > 0 {
		s._ping_at = deadline_after(r, s._config.ping_interval)
	}
}

// Reads and handles frames while input moves. True on progress.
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

			header, consumed, failure := websocket.frame_header_decode(
				available,
				s._role == .Server,
			)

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

				if op := s._frame.opcode; op == .Text || op == .Binary || op == .Continuation {
					// Text is checked as it arrives: the first ill-formed
					// byte closes with 1007 before the rest of the frame is
					// read (RFC 6455 section 8.1).
					if failure := websocket.message_receive(&s._message, n); failure != nil {
						s._close.message = failure
						ws_protocol_close(s, 1007, .Invalid_Data)
						return true
					}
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
		s._in_high = max(s._in_high, s._in_used)
		ws_activity(s)
	}

	switch error {
	case nil:
		return n > 0
	case .Pending:
		s._want_read = true
		return false
	case .EOF:
		s._read_end = true
		ws_peer_gone(s)
		return false
	}

	ws_fail(s, .Transport, error)

	return false
}

// The peer ended its side without a Close of its own.
ws_peer_gone :: proc(s: ^WS_Session) {
	if s._close_received {
		return
	}

	if s._close.reason == .None {
		s._close.reason = .Transport
		s._close.error = .EOF
	}

	ws_teardown_begin(s, false)
}

// Starts reading a frame whose header was decoded. False when it broke a limit
// or the protocol (the session is closing).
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
			ws_close_error(s, .Capacity)
			ws_protocol_close(s, 1009, .Too_Big)
			return false
		}

		if header.opcode == .Continuation || !header.fin {
			s._fragments += 1
			if s._fragments > s._config.max_fragments {
				ws_close_error(s, .Capacity)
				ws_protocol_close(s, 1009, .Too_Big)
				return false
			}
		}

		rejected := budget_rejections(s._allocator)
		defer s._message_high = max(s._message_high, len(s._message.message))
		dst, failure := websocket.message_prepare(
			&s._message,
			header,
			s._config.max_message_bytes,
			s._allocator,
		)

		if failure != nil {
			s._close.message = failure
			allocation, allocation_failed := failure.(mem.Allocator_Error)

			if failure == .Message_Oversized || allocation_failed {
				// Close 1009 either way; the Error tells a limit or a budget
				// refusal (.Capacity) from out of memory.
				error: Error = .Capacity
				if allocation_failed {
					error = ws_allocation_failure(s, allocation, rejected)
				}

				ws_close_error(s, error)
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

		if failure != nil {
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
			s._held, s._held_unseen = true, true
		}
	}
}

// The peer's Close: validated, recorded and answered.
ws_peer_close :: proc(s: ^WS_Session, payload: []u8) {
	s._close_received = true
	s._peer_code = WS_CLOSE_NO_STATUS
	if len(payload) >= 2 {
		s._peer_code = u16(payload[0]) << 8 | u16(payload[1])
	}

	if failure := websocket.close_payload_validate(payload, s._version); failure != .None {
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
// is parsed after a violation, and a Close with code (RFC 6455's; a draft
// peer gets its own, close_code_for_version) is sent.
ws_protocol_close :: proc(s: ^WS_Session, code: u16, reason: WS_Close_Reason) {
	wire := websocket.close_code_for_version(code, s._version)

	if s._close.reason == .None ||
	   s._close.reason == .Peer_Close ||
	   s._close.reason == .Local_Close {
		s._close.reason = reason
	}

	if reason != .Timeout {
		// The input can no longer be parsed.
		s._read_stop = true
	}

	if s._held {
		s._held, s._held_unseen = false, false
		ws_message_drop(s)
	}

	if s._close_queued {
		s._drop_outputs = true
		return
	}

	payload := [2]u8{ u8(wire >> 8), u8(wire) }
	ws_queue_close(s, payload[:], true)
}

ws_queue_close :: proc(s: ^WS_Session, payload: []u8, drop: bool) {
	s._close_n = copy(s._close_payload[:], payload)
	s._close_queued = true
	s._drop_outputs = s._drop_outputs || drop
	s._sent_code = WS_CLOSE_NO_STATUS
	if len(payload) >= 2 {
		s._sent_code = u16(payload[0]) << 8 | u16(payload[1])
	}

	// The close timeout starts when the Close frame is written (ws_write_pump):
	// queued messages go first, and the write timeout guards their progress.
	s._phase = .Closing
}

// The tunnel failed: no Close can be exchanged any more.
ws_fail :: proc(s: ^WS_Session, reason: WS_Close_Reason, error: Error) {
	if s._phase >= .Teardown {
		return
	}

	if s._close.reason == .None ||
	   s._close.reason == .Peer_Close ||
	   s._close.reason == .Local_Close {
		s._close.reason = reason
	}

	if s._close.error == nil {
		s._close.error = error
	}

	ws_teardown_begin(s, true)
}

// Writes queued frames while the tunnel takes them. True on progress.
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

		switch error {
		case nil:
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
			s._close_deadline = deadline_after(s._runtime, s._config.close_timeout)
		case .Final:
			ws_output_done(s)
		}

		s._wire_what = .None
	}

	return progress
}

// Frames the next thing to send into _wire: a Pong, the Close once the queue
// drained (or at once when it is dropped), a Ping, then the next frame of the
// first queued message. False when nothing is due. The Pong goes before the
// Close: its Ping arrived before the peer's Close (RFC 6455 section 5.5.2),
// though both may be read in one pass. A violation fails the connection, and
// its Close goes alone.
ws_next_frame :: proc(s: ^WS_Session) -> bool {
	if s._close_sent {
		return false
	}

	if s._pong_pending && !s._read_stop {
		s._pong_pending = false
		ws_encode(s, true, .Pong, s._pong[:s._pong_n], .Control)
		return true
	}

	if s._close_queued && (s._drop_outputs || s._output_count == 0) {
		ws_outputs_clear(s)
		ws_encode(s, true, .Close, s._close_payload[:s._close_n], .Close)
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

	if s._output_count == 0 {
		return false
	}

	output := &s._outputs[s._output_head]
	count := min(s._config.max_frame_bytes, len(output.payload) - output.offset)
	opcode := websocket.Opcode.Continuation

	if output.offset == 0 {
		opcode = .Text if output.kind == .Text else .Binary
	}

	final := output.offset + count == len(output.payload)
	ws_encode(
		s,
		final,
		opcode,
		output.payload[output.offset:][:count],
		.Final if final else .Fragment,
	)
	output.offset += count

	return true
}

// Frames payload into _wire, masked with a fresh key for a client.
ws_encode :: proc(
	s: ^WS_Session,
	fin: bool,
	opcode: websocket.Opcode,
	payload: []u8,
	what: WS_Wire,
) {
	mask: [4]u8
	masked := s._role == .Client

	if masked {
		crypto.rand_bytes(mask[:])
	}

	n, failure := websocket.frame_encode(s._wire, fin, opcode, payload, mask, masked, s._version)
	assert(failure == .None)
	s._wire_at, s._wire_used = 0, n
	s._wire_high = max(s._wire_high, n)
	s._wire_what = what
	s._write_deadline = deadline_after(s._runtime, s._config.write_timeout)
}

// The first queued message is written.
ws_output_done :: proc(s: ^WS_Session) {
	if s._output_count == 0 {
		return
	}

	output := s._outputs[s._output_head]
	s._outputs[s._output_head] = {}
	s._output_head = (s._output_head + 1) % len(s._outputs)
	s._output_count -= 1
	s._queued -= len(output.payload)
	ws_payload_free(s, output.payload)
	s._stats.messages_out += 1
	if s._writable_wanted && s._queued < s._config.max_output_bytes {
		s._writable_wanted = false
		if on_writable := s._config.events.on_writable; on_writable != nil {
			on_writable(s, s._config.events.user)
		}
	}
}

ws_outputs_clear :: proc(s: ^WS_Session) {
	for i in 0 ..< s._output_count {
		output := &s._outputs[(s._output_head + i) % len(s._outputs)]
		ws_payload_free(s, output.payload)
		output^ = {}
	}

	s._output_head = 0
	s._output_count = 0
	s._queued = 0
}

// Begins the transport's teardown: aborted at once, or finished gracefully.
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

ws_abort :: proc(s: ^WS_Session) {
	if !s._aborted {
		s._aborted = true
		// An HTTP/3 client tunnel runs its step once more as it closes: the
		// session is mid-step for it.
		stepping := s._stepping
		s._stepping = true
		s._ops.abort(s)
		s._stepping = stepping
	}
}

// One step of the teardown. A server Stream closes first; a client Stream
// waits for the server's close (RFC 6455 section 7.1.1); a tunnel ends its
// side, then waits for the peer's. Past the teardown deadline the transport
// is aborted.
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

		if error == .Pending {
			s._want_write = true
			return false
		}

		s._finished = true
		if error != nil && s._transport != .Stream {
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
ws_drain :: proc(s: ^WS_Session) -> bool {
	progress := false

	for _ in 0 ..< WS_PUMP_ROUNDS {
		n, error := s._ops.read(s, s._in[:])
		// The peer's octets land in the input: its wipe must reach them.
		s._in_high = max(s._in_high, n)

		switch error {
		case nil:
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
	if s._end_copy != nil {
		s._end_copy^ = s._close
	}

	if on_close := s._config.events.on_close; on_close != nil {
		reported := s._close
		on_close(s, &reported, s._config.events.user)
	}
}

// Releases a message ws_session_message_next handed out.
ws_release_taken :: proc(s: ^WS_Session) {
	if s._taken {
		s._taken = false
		ws_message_drop(s)
	}
}

ws_message_drop :: proc(s: ^WS_Session) {
	s._message.message_ready = false
	clear(&s._message.message)
}

ws_message_kind :: proc(opcode: websocket.Opcode) -> WS_Message_Kind {
	return .Text if opcode == .Text else .Binary
}

// Outside a step, on the task that steps the session: writes what the tunnel
// takes now, and wakes an attached session to flush the rest and see what
// changed.
//
// The pump runs as a step: a message it completes fires on_writable, and a
// send made there must queue for this pump, not start a second one. A nested
// pump framed the next message into _wire; when the tunnel took only part of
// it, this pump's bookkeeping (_wire_what = .None) lost the frame's kind, so
// its completion removed no output (an empty FIN Continuation followed) or
// recorded no Close as sent (a second Close followed).
ws_flush_outside :: proc(s: ^WS_Session) {
	if s._stepping || s._phase < .Open || s._phase > .Closing || !ws_on_owner_task(s) {
		return
	}

	s._stepping = true
	_ = ws_write_pump(s)
	s._stepping = false
	ws_tunnel_wake(s, deadline_after(s._runtime, 0))
}

// The task that steps the session: the Stream's, the tunnel's connection or
// listener task. nil while it has none.
ws_owner_task :: proc(s: ^WS_Session) -> ^Task {
	switch s._transport {
	case .Stream:
		return ws_stream(s)._task
	case .H2_Server, .H2_Client:
		if t := s._tunnel.(H2_Tunnel); t._driver != nil {
			return t._driver.task
		}
	case .H3_Server:
		if s._h3s._listener != nil {
			return s._h3s._listener._task
		}
	case .H3_Client:
		if t := s._h3c; t != nil && t._self == t {
			return t._task
		}
	case .None, .Custom:
	}

	// Unbound, or over a transport no task owns: any caller.
	return nil
}

// Whether the running task steps the session.
ws_on_owner_task :: proc(s: ^WS_Session) -> bool {
	switch s._transport {
	case .Stream:
		return is_current_task(ws_stream(s)._task)
	case .H2_Server, .H2_Client:
		t := s._tunnel.(H2_Tunnel)

		return t._driver != nil && is_current_task(t._driver.task)
	case .H3_Server:
		return s._h3s._listener != nil && is_current_task(s._h3s._listener._task)
	case .H3_Client:
		t := s._h3c

		return t != nil && t._self == t && is_current_task(t._task)
	case .Custom:
		// A test's tunnel, which no task owns: any caller, as ws_owner_task.
		return true
	case .None:
	}

	return false
}

// ---------------------------------------------------------------------------
// A Stream taken out of HTTP/1.1.

WS_STREAM_OPS :: WS_Ops {
	read      = ws_stream_read,
	write     = ws_stream_write,
	finish    = ws_stream_finish,
	abort     = ws_stream_abort,
	quiescent = ws_stream_quiescent,
	arm_wake  = ws_stream_arm,
}

ws_stream :: proc(s: ^WS_Session) -> ^Stream {
	return s._tunnel.(H1_Upgrade).stream
}

ws_stream_read :: proc(s: ^WS_Session, buffer: []u8) -> (int, Error) {
	return stream_read(ws_stream(s), buffer, {})
}

ws_stream_write :: proc(s: ^WS_Session, data: []u8) -> (int, Error) {
	return stream_write(ws_stream(s), data, {})
}

ws_stream_finish :: proc(s: ^WS_Session) -> Error {
	return stream_close(ws_stream(s), s._teardown)
}

ws_stream_abort :: proc(s: ^WS_Session) {
	stream_abort(ws_stream(s))
}

ws_stream_quiescent :: proc(s: ^WS_Session) -> bool {
	return stream_quiescent(ws_stream(s))
}

ws_stream_arm :: proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result {
	stream := ws_stream(s)

	if read || write || stream._bridge != nil {
		error := stream_wait(stream, read, write, {})

		switch error {
		case .Pending:
		case nil:
			return .Yield
		case:
			ws_fail(s, .Transport, error)
			return .Yield
		}
	}

	if deadline != {} {
		if error := sleep_until_earlier(s._runtime, deadline); error == nil {
			return .Yield
		}
	}

	return .Waiting
}

// ---------------------------------------------------------------------------
// HTTP/2 tunnels (RFC 8441), lifted from Saba's adapter (core/http2.odin
// 856-1234) and surf's (http2_websocket.odin 38-640).

WS_H2_SERVER_OPS :: WS_Ops {
	read      = ws_h2_read,
	write     = ws_h2_write,
	finish    = ws_h2_finish,
	abort     = ws_h2_abort,
	quiescent = ws_h2_quiescent,
	arm_wake  = ws_h2_server_arm,
}

WS_H2_CLIENT_OPS :: WS_Ops {
	read      = ws_h2_read,
	write     = ws_h2_write,
	finish    = ws_h2_finish,
	abort     = ws_h2_abort,
	quiescent = ws_h2_quiescent,
	arm_wake  = ws_h2_client_arm,
}

// A server's tunnel gets the session attached as its step; a client's is
// stepped by the client's task and opens once its response head was checked.
ws_session_bind_h2 :: proc(s: ^WS_Session, t: H2_Tunnel) -> Error {
	t := t
	state, error := h2_tunnel_get(&t)

	if error != nil {
		return error
	}

	if state.closed {
		return .Handle_Closed
	}

	d := state.driver
	client := d.hooks.tunnel == h2_client_tunnel_changed

	if client != (s._role == .Client) {
		return General_Error.Invalid_Config
	}

	s._tunnel, s._h2 = t, t
	if client {
		s._h2_exchange = cast(^H2_Exchange)state.owner
		if bound := ws_session_bind_ops(s, WS_H2_CLIENT_OPS, nil, d.runtime, .H2_Client, nil);
		   bound != nil {
			return bound
		}

		s._phase = .Opening
		return {}
	}

	if bound := ws_session_bind_ops(s, WS_H2_SERVER_OPS, nil, d.runtime, .H2_Server, nil);
	   bound != nil {
		return bound
	}

	h2_tunnel_attach(&s._h2, ws_h2_step, s)

	return {}
}

// The attached step of a server's tunnel. A server shutting down closes the
// session with 1001 (going away, RFC 6455 section 7.4.1), as the HTTP/1.1
// connection does for a session over its Stream.
ws_h2_step :: proc(t: ^H2_Tunnel, user: rawptr) -> Resume_Result {
	s := cast(^WS_Session)user

	if h2_tunnel_server_draining(t) {
		_ = ws_session_close(s, 1001, "server shutdown")
	}

	return ws_session_resume(s)
}

ws_h2_client :: proc(s: ^WS_Session) -> ^H2_Client {
	if s._transport != .H2_Client { return nil }
	if s._h2_exchange == nil { return nil }
	if s._h2_exchange._self != s._h2_exchange { return nil }

	return s._h2_exchange._client
}

// Steps an attached session again at deadline (a past one: at the next
// pass of its owner).
ws_tunnel_wake :: proc(s: ^WS_Session, deadline: Deadline) {
	#partial switch s._transport {
	case .H2_Server:
		h2_tunnel_wake_at(&s._h2, deadline)
	case .H3_Server:
		h3_tunnel_wake_at(&s._h3s, deadline)
	case .H3_Client:
		h3_tunnel_wake_at(s._h3c, deadline)
	}
}

// A client tunnel's response head (HTTP/2 or HTTP/3): a 2xx whose fields pass
// upgrade_response_headers_validate opens the session; anything else ends it
// as Refused with the status, and the teardown resets the tunnel (CANCEL), so
// the response body is not read.
ws_open_step :: proc(s: ^WS_Session) -> bool {
	if deadline_expired(s._runtime, s._idle) {
		ws_fail(s, .Timeout, .Deadline_Exceeded)
		return true
	}

	status: int
	headers: []http.Header
	error: Error
	if s._transport == .H3_Client {
		t := s._h3c
		status, headers = h3_tunnel_response(t)
		if status == 0 {
			error = .Pending
			if t._self != t {
				// The tunnel closed before any answer.
				error = t._error if t._error != nil else .Handle_Closed
			}
		}

	} else {
		response: H2_Response
		response, error = h2_exchange_head(s._h2_exchange)
		status, headers = response.status, response.headers
	}

	if error == .Pending {
		return false
	}

	if error != nil {
		ws_fail(s, .Transport, error)
		return true
	}

	upgrade, failure := websocket.upgrade_response_headers_validate(
		status,
		headers,
		s._key,
		s._offered,
		true,
	)

	if failure != .None {
		s._close.reason = .Refused
		s._close.status = status
		s._close.upgrade = failure
		ws_teardown_begin(s, true)
		return true
	}

	s._protocol_n = copy(s._protocol[:], upgrade.subprotocol)
	s._phase = .Open
	ws_activity(s)

	return true
}

ws_h2_read :: proc(s: ^WS_Session, buffer: []u8) -> (int, Error) {
	return h2_tunnel_read(&s._h2, buffer)
}

ws_h2_write :: proc(s: ^WS_Session, data: []u8) -> (int, Error) {
	return h2_tunnel_write(&s._h2, data)
}

ws_h2_finish :: proc(s: ^WS_Session) -> Error {
	return h2_tunnel_finish(&s._h2)
}

ws_h2_abort :: proc(s: ^WS_Session) {
	h2_tunnel_reset(&s._h2, WS_H2_CANCEL)
}

ws_h2_quiescent :: proc(s: ^WS_Session) -> bool {
	return true
}

// The connection steps the session on readiness; its timers come back
// through h2_tunnel_wake_at.
ws_h2_server_arm :: proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result {
	h2_tunnel_wake_at(&s._h2, deadline)

	return .Waiting
}

// The session's timer, then the client's own resume, which arms the
// connection's waits and yields when the tunnel changed.
ws_h2_client_arm :: proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result {
	c := ws_h2_client(s)

	if c == nil {
		ws_fail(s, .Transport, .Handle_Closed)
		return .Yield
	}

	yield := false

	if deadline != {} && sleep_until_earlier(s._runtime, deadline) == nil {
		yield = true
	}

	result := h2_client_resume(c)

	if yield || result != .Waiting {
		// .Done: the connection ended; the next step sees the tunnel closed.
		return .Yield
	}

	return .Waiting
}

// ---------------------------------------------------------------------------
// HTTP/3 tunnels (RFC 9220), lifted from Saba's adapter (core/http3.odin
// 755-918) and surf's (http3.odin 821-1119). Both ends attach the session as
// the tunnel's step: a server's is run by the listener, a client's by
// h3_tunnel_resume on the tunnel's own task. Timers come back through
// h3_tunnel_wake_at.

WS_H3_SERVER_OPS :: WS_Ops {
	read      = ws_h3_server_read,
	write     = ws_h3_server_write,
	finish    = ws_h3_server_finish,
	abort     = ws_h3_server_abort,
	quiescent = ws_h2_quiescent,
	arm_wake  = ws_h3_arm,
}

WS_H3_CLIENT_OPS :: WS_Ops {
	read      = ws_h3_client_read,
	write     = ws_h3_client_write,
	finish    = ws_h3_client_finish,
	abort     = ws_h3_client_abort,
	quiescent = ws_h2_quiescent,
	arm_wake  = ws_h3_arm,
}

ws_session_bind_h3_server :: proc(s: ^WS_Session, t: H3_Server_Tunnel) -> Error {
	t := t
	rec, error := h3_tunnel_record(&t)

	if error != nil {
		return error
	}

	if s._role != .Server {
		return General_Error.Invalid_Config
	}

	s._tunnel, s._h3s = t, t
	if bound := ws_session_bind_ops(
		s,
		WS_H3_SERVER_OPS,
		nil,
		rec.listener._runtime,
		.H3_Server,
		nil,
	);
	   bound != nil {
		return bound
	}

	h3_tunnel_attach(&s._h3s, ws_h3_server_step, s)

	return {}
}

ws_session_bind_h3_client :: proc(s: ^WS_Session, t: ^H3_Client_Tunnel) -> Error {
	if t == nil || t._self != t {
		return .Not_Initialized
	}

	if !is_current_task(t._task) {
		return .Wrong_Task
	}

	if s._role != .Client {
		return General_Error.Invalid_Config
	}

	s._tunnel, s._h3c = t, t
	if bound := ws_session_bind_ops(s, WS_H3_CLIENT_OPS, nil, t._runtime, .H3_Client, nil);
	   bound != nil {
		return bound
	}

	s._phase = .Opening
	h3_tunnel_attach(t, ws_h3_client_step, s)

	return {}
}

// The attached steps. A step the tunnel runs while the session is already
// stepping (an abort that closes the tunnel runs it once more) does nothing.
ws_h3_server_step :: proc(t: ^H3_Server_Tunnel, user: rawptr) -> Resume_Result {
	s := cast(^WS_Session)user

	if s._stepping {
		return .Waiting
	}

	// A listener shutting down closes the session with 1001, as ws_h2_step.
	if h3_tunnel_listener_draining(t) {
		_ = ws_session_close(s, 1001, "server shutdown")
	}

	return ws_session_run(s)
}

ws_h3_client_step :: proc(t: ^H3_Client_Tunnel, user: rawptr) -> Resume_Result {
	s := cast(^WS_Session)user

	if s._stepping {
		return .Waiting
	}

	return ws_session_run(s)
}

// ws_session_resume over an HTTP/3 client tunnel: the tunnel's resume, which
// runs the session as its step; then, once the session ended, the tunnel's
// resume until it closed and freed itself.
ws_h3_client_resume :: proc(s: ^WS_Session) -> Resume_Result {
	t := s._h3c

	if t._self != t {
		// The tunnel closed: the session sees it in its own calls and ends.
		for _ in 0 ..< 4 {
			if !ws_session_valid(s) || s._closed {
				break
			}

			_ = ws_session_run(s)
		}

		return .Done if !ws_session_valid(s) || s._closed else .Yield
	}

	result := h3_tunnel_resume(t)

	if result != .Done {
		return result
	}

	if ws_session_valid(s) && !s._closed {
		return .Yield
	}

	return .Done
}

ws_h3_server_read :: proc(s: ^WS_Session, buffer: []u8) -> (int, Error) {
	return h3_tunnel_read(&s._h3s, buffer)
}

ws_h3_server_write :: proc(s: ^WS_Session, data: []u8) -> (int, Error) {
	return h3_tunnel_write(&s._h3s, data)
}

ws_h3_server_finish :: proc(s: ^WS_Session) -> Error {
	return h3_tunnel_finish(&s._h3s)
}

ws_h3_server_abort :: proc(s: ^WS_Session) {
	h3_tunnel_reset(&s._h3s, WS_H3_CANCEL)
}

ws_h3_client_read :: proc(s: ^WS_Session, buffer: []u8) -> (int, Error) {
	return h3_tunnel_read(s._h3c, buffer)
}

ws_h3_client_write :: proc(s: ^WS_Session, data: []u8) -> (int, Error) {
	return h3_tunnel_write(s._h3c, data)
}

ws_h3_client_finish :: proc(s: ^WS_Session) -> Error {
	return h3_tunnel_finish(s._h3c)
}

ws_h3_client_abort :: proc(s: ^WS_Session) {
	h3_tunnel_reset(s._h3c, WS_H3_CANCEL)
}

// The tunnel steps the session on readiness changes; its timers come back
// through h3_tunnel_wake_at.
ws_h3_arm :: proc(s: ^WS_Session, read, write: bool, deadline: Deadline) -> Resume_Result {
	ws_tunnel_wake(s, deadline)

	return .Waiting
}

// ---------------------------------------------------------------------------
// Server upgrades.

// What the server's policy decides for an upgrade request.
WS_Accept_Policy :: struct {
	// Whether a request that carries Origin (Sec-WebSocket-Origin on a
	// version 8 or 7 request) may open a session. Nil refuses every request
	// with an Origin (403); requests without one pass.
	origin:             proc(origin: string, user: rawptr) -> bool,
	// The subprotocol to select from the offer, "" for none; false refuses the
	// request (400). Nil selects none. A name not offered refuses it too.
	choose_subprotocol: proc(offered: []string, user: rawptr) -> (string, bool),
	user:               rawptr,
}

// A refused upgrade: answer it with status and headers (the 426 of an
// unsupported version names versions 13, 8 and 7). status 0: not refused.
WS_Refusal :: struct {
	status:       int,
	upgrade:      websocket.Upgrade_Error,
	headers:      [2]http.Header,
	header_count: int,
}

// Answers an HTTP/1.1 upgrade request from the handler: validates it
// (upgrade_request_validate, and no body), applies policy, initialises s as a
// server session and answers 101 (h1_respond_upgrade). A refusal returns its
// answer, which the handler sends with h1_respond; s is not initialised then.
// After the 101, h1_server_resume returns .Done: take the Stream with
// h1_server_detach and give it to ws_session_bind, then step the session
// on the connection's task. Saba prepare_upgrade/upgrade, websocket.odin:
// 944-1082.
ws_accept_h1 :: proc(
	c: ^H1_Server,
	request: ^H1_Request,
	policy: WS_Accept_Policy,
	s: ^WS_Session,
	config: WS_Session_Config,
) -> (
	WS_Refusal,
	Error,
) {
	if c == nil || request == nil || s == nil {
		return {}, General_Error.Invalid_Config
	}

	offered: [websocket.MAX_SUBPROTOCOLS]string
	upgrade, failure := websocket.upgrade_request_validate(
		request.method,
		request.version,
		request.headers,
		offered[:],
	)

	if failure == .None && request.content_length != 0 {
		failure = .Unexpected_Field
	}

	if failure != .None {
		return ws_refusal(failure, false), {}
	}

	protocol, refusal := ws_policy_apply(policy, upgrade)

	if refusal.status != 0 {
		return refusal, {}
	}

	if error := ws_session_init(s, .Server, config); error != nil {
		return {}, error
	}

	s._version = upgrade.version
	s._protocol_n = copy(s._protocol[:], protocol)
	accept := websocket.upgrade_accept_encoded(upgrade.key)
	headers: [3]http.Header
	n := websocket.upgrade_response_headers(string(accept[:]), ws_session_protocol(s), headers[:])

	if error := h1_respond_upgrade(c, headers[:n]); error != nil {
		ws_session_destroy(s)
		return {}, error
	}

	return {}, {}
}

// Answers an extended CONNECT (RFC 8441) from the handler: validates it
// (extended_connect_validate), applies policy, accepts the tunnel with 200
// (h2_tunnel_accept) and binds s to it as a server session, which the
// connection steps from then on. .Pending: the head could not be queued yet;
// call again from the handler's next run (s stays initialised). A refusal
// returns its answer for h2_respond. Keep calling the handler's work until
// request.closed, then destroy s.
ws_accept_h2 :: proc(
	server: ^H2_Server,
	request: ^H2_Request,
	policy: WS_Accept_Policy,
	s: ^WS_Session,
	config: WS_Session_Config,
) -> (
	WS_Refusal,
	Error,
) {
	if server == nil || request == nil || s == nil {
		return {}, General_Error.Invalid_Config
	}

	// The connection's task, before the request or s is touched.
	if error := task_check(server._driver.task); error != nil {
		return {}, error
	}

	offered: [websocket.MAX_SUBPROTOCOLS]string
	upgrade, failure := websocket.extended_connect_validate(
		request.method,
		request.protocol,
		request.authority,
		request.path,
		request.headers,
		offered[:],
	)
	if failure != .None {
		return ws_refusal(failure, true), {}
	}

	protocol, refusal := ws_policy_apply(policy, upgrade)

	if refusal.status != 0 {
		return refusal, {}
	}

	if s._self != s {
		if error := ws_session_init(s, .Server, config); error != nil {
			return {}, error
		}

	} else if s._role != .Server {
		return {}, General_Error.Invalid_Config
	} else if s._phase != .Unbound {
		return {}, .Wrong_Phase
	}

	s._version = upgrade.version
	s._protocol_n = copy(s._protocol[:], protocol)
	headers: [1]http.Header
	n := websocket.upgrade_response_headers("", ws_session_protocol(s), headers[:])
	tunnel: H2_Tunnel
	if error := h2_tunnel_accept(server, request.id, 200, headers[:n], &tunnel); error != nil {
		if error != .Pending {
			ws_session_destroy(s)
		}

		return {}, error
	}

	if error := ws_session_bind(s, tunnel); error != nil {
		h2_tunnel_reset(&tunnel, WS_H2_CANCEL)
		ws_session_destroy(s)
		return {}, error
	}

	return {}, {}
}

// Answers an extended CONNECT (RFC 9220) from the listener's handler:
// validates it (extended_connect_validate), applies policy, accepts the tunnel
// with 200 (h3_tunnel_accept) and binds s to it as a server session, which the
// listener steps from then on. A refusal returns its answer for h3_respond.
// Keep returning .Waiting from the handler until request.closed, then destroy
// s.
ws_accept_h3 :: proc(
	l: ^H3_Server,
	request: ^H3_Request,
	policy: WS_Accept_Policy,
	s: ^WS_Session,
	config: WS_Session_Config,
) -> (
	WS_Refusal,
	Error,
) {
	if l == nil || request == nil || s == nil {
		return {}, General_Error.Invalid_Config
	}

	// The listener's task, before the request or s is touched.
	if error := task_check(l._task); error != nil {
		return {}, error
	}

	offered: [websocket.MAX_SUBPROTOCOLS]string
	upgrade, failure := websocket.extended_connect_validate(
		request.method,
		request.protocol,
		request.authority,
		request.path,
		request.headers,
		offered[:],
	)
	if failure != .None {
		return ws_refusal(failure, true), {}
	}

	protocol, refusal := ws_policy_apply(policy, upgrade)

	if refusal.status != 0 {
		return refusal, {}
	}

	if error := ws_session_init(s, .Server, config); error != nil {
		return {}, error
	}

	s._version = upgrade.version
	s._protocol_n = copy(s._protocol[:], protocol)
	headers: [1]http.Header
	n := websocket.upgrade_response_headers("", ws_session_protocol(s), headers[:])
	tunnel: H3_Server_Tunnel
	if error := h3_tunnel_accept(l, request.id, 200, headers[:n], &tunnel); error != nil {
		ws_session_destroy(s)
		return {}, error
	}

	if error := ws_session_bind(s, tunnel); error != nil {
		h3_tunnel_reset(&tunnel, WS_H3_CANCEL)
		ws_session_destroy(s)
		return {}, error
	}

	return {}, {}
}

// The refusal of an invalid request. HTTP/2 carries no Upgrade field.
ws_refusal :: proc(failure: websocket.Upgrade_Error, extended: bool) -> WS_Refusal {
	refusal := WS_Refusal {
		status  = websocket.upgrade_error_status(failure),
		upgrade = failure,
	}

	fields: [2]http.Header
	count := websocket.upgrade_refusal_headers(failure, fields[:])

	for field in fields[:count] {
		if extended && field.name == "Upgrade" {
			continue
		}

		refusal.headers[refusal.header_count] = field
		refusal.header_count += 1
	}

	return refusal
}

// Origin and subprotocol policy: the selected
// subprotocol, or a refusal.
ws_policy_apply :: proc(
	policy: WS_Accept_Policy,
	upgrade: websocket.Upgrade_Request,
) -> (string, WS_Refusal) {
	if upgrade.has_origin && (policy.origin == nil || !policy.origin(upgrade.origin, policy.user)) {
		return "", { status = 403, upgrade = .Invalid_Origin }
	}

	if policy.choose_subprotocol == nil {
		return "", {}
	}

	selected, ok := policy.choose_subprotocol(upgrade.subprotocols, policy.user)

	if !ok {
		return "", { status = 400, upgrade = .Unoffered_Subprotocol }
	}

	if selected == "" {
		return "", {}
	}

	for offered in upgrade.subprotocols {
		if offered == selected {
			return offered, {}
		}
	}

	return "", { status = 400, upgrade = .Unoffered_Subprotocol }
}

// ---------------------------------------------------------------------------
// Client upgrades.

// What a client asks for. The upgrade copies what it needs later, except the
// strings of headers, which are borrowed until it finished (ws_dial_finish
// returned other than .Pending, or ws_connect_h2 returned).
WS_Client_Options :: struct {
	// The server's host[:port], sent as Host (:authority), and the target, ""
	// for "/".
	authority, path: string,
	// Sent as Origin when not "".
	origin:          string,
	// The subprotocols offered, in preference order.
	subprotocols:    []string,
	// More request fields; none may repeat the handshake's own.
	headers:         []http.Header,
}

WS_Dial_Config :: struct {
	// Nil: the Stream given to ws_dial_begin is already open. Otherwise it is
	// dialed with this configuration; a TLS dial offers ALPN http/1.1 only,
	// so dial.tls.next_protos must be left nil (.Invalid_Config otherwise).
	dial:     Maybe(Dial_Config),
	options:  WS_Client_Options,
	// The upgrade request's exchange.
	exchange: H1_Exchange_Config,
	// The session's settings.
	session:  WS_Session_Config,
}

// An HTTP/1.1 client upgrade in progress. Never copy or move it between
// ws_dial_begin and ws_dial_destroy.
WS_Dial :: struct {
	_self:     ^WS_Dial,
	_task:     ^Task,
	_stream:   ^Stream,
	// What the dial keeps of its configuration: options are copied into
	// _storage.
	_exchange_config: H1_Exchange_Config,
	_session_config:  WS_Session_Config,
	_exchange: H1_Exchange,
	_key:      [16]u8,
	// The URL, the origin, the offer, the encoded key and the joined offer.
	_storage:  []u8,
	_url:      string,
	_headers:  []http.Header,
	_offered:  []string,
	_phase:    WS_Dial_Phase,
	_error:    Error,
	_status:   int,
	_upgrade:  websocket.Upgrade_Error,
	_failure:  http.Error,
	_decode:   Coding_Decode_Error,
	_tls:      TLS_Error,
}

WS_Dial_Phase :: enum u8 {
	Dialing,
	Begin,
	Exchanging,
	Done,
	Failed,
}

// The ALPN a websocket dial offers.
ws_alpn := [1]string{ ALPN_HTTP1 }

// Starts an HTTP/1.1 upgrade on stream from task, the running task: dials it
// first when config.dial is set, otherwise stream must be open and idle.
// Then call ws_dial_finish from every resume until it is not .Pending.
// stream stays the caller's and nothing here closes it: after a failure (of
// this call, ws_dial_finish or ws_dial_wait) the caller aborts an open or
// dialing stream (stream_abort), drives it until stream_quiescent and
// destroys it, as after a failed dial.
ws_dial_begin :: proc(d: ^WS_Dial, task: ^Task, stream: ^Stream, config: WS_Dial_Config) -> Error {
	if d == nil || task == nil || stream == nil {
		return General_Error.Invalid_Config
	}

	if d._self == d {
		return General_Error.Already_Initialized
	}

	options := config.options
	path := options.path if options.path != "" else "/"

	if options.authority == "" || path[0] != '/' {
		return General_Error.Invalid_Config
	}

	if dial, dialing := config.dial.?; dialing {
		// The upgrade sets the ALPN offer itself (docs/configs.md section 4).
		if tls, secure := dial.tls.?; secure && tls.next_protos != nil {
			return General_Error.Invalid_Config
		}
	}

	allocator := context.allocator

	if config.exchange.allocator.procedure != nil {
		allocator = config.exchange.allocator
	}

	scheme := "http://"
	// The URL, the origin and each offered subprotocol are copied; the
	// encoded key and the joined offer are written by upgrade_request_headers.
	protocols := 0

	for protocol, i in options.subprotocols {
		protocols += 2 * len(protocol) + (2 if i > 0 else 0)
	}

	size := len(scheme) + len(options.authority) + len(path) + len(options.origin) + 24 + protocols
	storage, allocation := make([]u8, size, allocator)

	if allocation != nil {
		return ws_dial_begin_failed(d, allocation, .None)
	}

	headers, refused := make([]http.Header, 5 + len(options.headers), allocator)
	offered, unmade := make([]string, len(options.subprotocols), allocator)

	if refused != nil || unmade != nil {
		delete(offered, allocator)
		delete(headers, allocator)
		delete(storage, allocator)
		cause := refused if refused != nil else unmade

		return ws_dial_begin_failed(d, cause, .None)
	}

	candidate := WS_Dial {
		_task            = task,
		_stream          = stream,
		_exchange_config = config.exchange,
		_session_config  = config.session,
		_storage         = storage,
		_headers         = headers,
		_offered         = offered,
		_phase           = .Begin,
	}

	candidate._exchange_config.allocator = allocator
	crypto.rand_bytes(candidate._key[:])
	at := copy(storage, scheme)
	at += copy(storage[at:], options.authority)
	at += copy(storage[at:], path)
	candidate._url = string(storage[:at])
	origin_at := at
	at += copy(storage[at:], options.origin)
	origin := string(storage[origin_at:at])

	for protocol, i in options.subprotocols {
		start := at
		at += copy(storage[at:], protocol)
		offered[i] = string(storage[start:at])
	}

	count, failure := websocket.upgrade_request_headers(
		candidate._key,
		origin,
		offered,
		false,
		storage[at:],
		headers,
	)

	if failure == .None {
		copy(headers[count:], options.headers)
		candidate._headers = headers[:count + len(options.headers)]
	}

	error: Error
	if failure != .None {
		error = General_Error.Invalid_Config
	} else if dial, ok := config.dial.?; ok {
		if tls, secure := dial.tls.?; secure {
			tls.next_protos = ws_alpn[:]
			dial.tls = tls
		}

		error = dial_begin(stream, task, dial)
		candidate._phase = .Dialing
	} else if !stream_valid(stream) {
		error = .Not_Initialized
	} else if stream._phase != .Open {
		error = stream_phase_error(stream)
	}

	if error != nil {
		delete(offered, allocator)
		delete(headers, allocator)
		delete(storage, allocator)
		return ws_dial_begin_failed(d, error, failure)
	}

	d^ = candidate
	d._self = d

	return {}
}

// Advances the upgrade: the dial, the request, the 101 and its fields
// (upgrade_response_headers_validate). It drives the Stream itself. .Pending:
// call ws_dial_wait and return what it says. .None: out is a client session
// bound to the Stream, with the bytes that followed the 101; step it from now
// on. A refusal (an answer other than 101) is .Policy_Refused, a 101 with wrong
// handshake fields { .Network_Error, Protocol_Failed }; ws_dial_failure says
// why, the dial's TLS failure included.
ws_dial_finish :: proc(d: ^WS_Dial, out: ^WS_Session) -> Error {
	if out == nil {
		return General_Error.Invalid_Config
	}

	if d == nil || d._self != d {
		return .Not_Initialized
	}

	if error := task_check(d._task); error != nil {
		return error
	}

	if d._phase == .Done {
		return {}
	}

	if d._phase == .Failed {
		return d._error
	}

	if error := stream_drive(d._stream); error != nil {
		return ws_dial_fail(d, error)
	}

	if d._phase == .Dialing {
		error := dial_finish(d._stream)

		if error == .Pending {
			return error
		}

		if error != nil {
			return ws_dial_fail(d, error)
		}

		d._phase = .Begin
	}

	if d._phase == .Begin {
		request := http.Request {
			method  = .GET,
			url     = d._url,
			headers = d._headers,
		}

		if error := h1_exchange_begin(
			&d._exchange,
			d._task,
			d._stream,
			&request,
			0,
			d._exchange_config,
		);
		   error != nil {
			d._failure, d._decode = d._exchange._failure, d._exchange._decode_failure
			return ws_dial_fail(d, error)
		}

		d._phase = .Exchanging
	}

	response, error := h1_exchange_head(&d._exchange)

	if error == .Pending {
		return error
	}

	if error != nil {
		d._failure, d._decode = d._exchange._failure, d._exchange._decode_failure
		return ws_dial_fail(d, error)
	}

	d._status = response.status
	upgrade, failure := websocket.upgrade_response_headers_validate(
		response.status,
		response.headers,
		d._key,
		d._offered,
		false,
	)
	if failure != .None {
		d._upgrade = failure
		// An answer other than 101 is the server's refusal; a 101 with wrong
		// fields is invalid peer data.
		if response.status != 101 {
			return ws_dial_fail(d, .Policy_Refused)
		}

		return ws_dial_fail(d, protocol_failed())
	}

	detached, ok := h1_exchange_detach(&d._exchange)

	if !ok {
		// A 101 ends its exchange at once, so the Stream is always handed
		// over; an exchange that does not is a fault here, not the peer's.
		return ws_dial_fail(d, net.Connection_Error.Invalid_Operation)
	}

	if begun := ws_session_init(out, .Client, d._session_config); begun != nil {
		return ws_dial_fail(d, begun)
	}

	out._protocol_n = copy(out._protocol[:], upgrade.subprotocol)
	if bound := ws_session_bind(out, detached); bound != nil {
		ws_session_destroy(out)
		return ws_dial_fail(d, bound)
	}

	d._phase = .Done

	return {}
}

// Arms what ws_dial_finish waits for: .Pending means return .Waiting, .None
// return .Yield, as every *_wait call.
ws_dial_wait :: proc(d: ^WS_Dial) -> Error {
	if d == nil || d._self != d {
		return .Not_Initialized
	}

	if error := task_check(d._task); error != nil {
		return error
	}

	#partial switch d._phase {
	case .Dialing:
		return stream_wait(d._stream, false, false, {})
	case .Exchanging:
		return h1_exchange_wait(&d._exchange)
	}

	return {}
}

// Why the upgrade failed, its most specific cause: the handshake field that
// was wrong (WS_Upgrade_Error), the exchange's body decoder's or HTTP failure,
// the dial's TLS failure (a certificate, an alert, a refused configuration),
// else the Error ws_dial_finish returns. An answer other than 101 is
// .Invalid_Status here and .Policy_Refused from ws_dial_finish; its status is
// ws_dial_status. nil while it has not failed; valid until
// ws_dial_destroy, after a failed ws_dial_begin too.
ws_dial_failure :: proc(d: ^WS_Dial) -> Error {
	if d == nil || (d._self == d && !owner_or_idle(d._task, "ws_dial_failure")) {
		return nil
	}

	if d._error == nil {
		return nil
	}

	if d._upgrade != .None {
		return d._upgrade
	}

	if d._decode != .None {
		return d._decode
	}

	if d._failure != nil && d._failure != .IO_Failed && d._failure != .Deadline_Failed {
		return http_cause(d._failure)
	}

	if d._tls != nil {
		return tls_cause(d._tls)
	}

	return d._error
}

// The HTTP status of the server's answer to the upgrade (a refused upgrade's
// 4xx or 5xx), zero before one arrived. Valid until ws_dial_destroy.
ws_dial_status :: proc(d: ^WS_Dial) -> int {
	if d == nil || (d._self == d && !owner_or_idle(d._task, "ws_dial_status")) {
		return 0
	}

	return d._status
}

// A ws_dial_begin that failed: d keeps only its failure.
ws_dial_begin_failed :: proc(d: ^WS_Dial, error: Error, upgrade: websocket.Upgrade_Error) -> Error {
	d^ = { _phase = .Failed, _error = error, _upgrade = upgrade }

	return error
}

// Releases the upgrade's state. It never touches the Stream or the session.
ws_dial_destroy :: proc(d: ^WS_Dial) {
	if d == nil || d._self != d {
		return
	}

	if !owner_or_idle(d._task, "ws_dial_destroy") {
		return
	}

	allocator := d._exchange_config.allocator
	h1_exchange_destroy(&d._exchange)
	delete(d._offered, allocator)
	delete(d._headers, allocator)
	delete(d._storage, allocator)
	d^ = {}
}

ws_dial_fail :: proc(d: ^WS_Dial, error: Error) -> Error {
	d._phase = .Failed
	d._error = error
	if d._tls == nil {
		d._tls = stream_tls_failure(d._stream)
	}

	return error
}

// Records why the session is ending, first wins.
ws_close_error :: proc(s: ^WS_Session, error: Error) {
	if s._close.error == nil {
		s._close.error = error
	}
}

// Opens a websocket over an RFC 8441 tunnel on c, the caller's HTTP/2 client,
// with x its zeroed exchange: h2_tunnel_open with the extended CONNECT fields,
// then s is initialised and bound as a client session. .Pending: the server's
// SETTINGS have not arrived; call again in a later resume (s stays
// initialised). The response head is checked in ws_session_resume: a refusal
// ends the session with WS_Close.reason .Refused and its status
// (ws_session_end_error: .Policy_Refused); the tunnel is reset, its body
// unread. Destroy x after ws_session_destroy.
ws_connect_h2 :: proc(
	c: ^H2_Client,
	x: ^H2_Exchange,
	options: WS_Client_Options,
	s: ^WS_Session,
	config: WS_Session_Config,
) -> Error {
	if c == nil || x == nil || s == nil {
		return General_Error.Invalid_Config
	}

	// The client's task, before s is touched.
	if error := task_check(c._driver.task); error != nil {
		return error
	}

	if s._self != s {
		if error := ws_session_init(s, .Client, config); error != nil {
			return error
		}

	} else if s._role != .Client {
		return General_Error.Invalid_Config
	} else if s._phase != .Unbound {
		return .Wrong_Phase
	}

	allocator := s._allocator

	if s._offered == nil && len(options.subprotocols) > 0 {
		if error := ws_offer_copy(s, options.subprotocols); error != nil {
			ws_session_destroy(s)
			return error
		}
	}

	protocols := 0

	for protocol, i in options.subprotocols {
		protocols += len(protocol) + (2 if i > 0 else 0)
	}

	storage, allocation := make([]u8, protocols, allocator)
	headers, refused := make([]http.Header, 3 + len(options.headers), allocator)
	defer delete(storage, allocator)
	defer delete(headers, allocator)
	if allocation != nil || refused != nil {
		ws_session_destroy(s)
		cause := allocation if allocation != nil else refused

		return cause
	}

	count, failure := websocket.upgrade_request_headers(
		{},
		options.origin,
		options.subprotocols,
		true,
		storage,
		headers,
	)

	if failure != .None {
		ws_session_destroy(s)
		return General_Error.Invalid_Config
	}

	copy(headers[count:], options.headers)
	tunnel: H2_Tunnel
	opened := h2_tunnel_open(
		c,
		x,
		options.authority,
		options.path,
		"websocket",
		headers[:count + len(options.headers)],
		&tunnel,
	)

	if opened == .Pending {
		// Before the server's SETTINGS: the client yields once they arrived,
		// and the caller retries.
		return opened
	}

	if opened != nil {
		ws_session_destroy(s)
		return opened
	}

	if error := ws_session_bind(s, tunnel); error != nil {
		ws_session_destroy(s)
		return error
	}

	return {}
}

// Opens a websocket over an RFC 9220 tunnel from p: h3_tunnel_open into t
// (the caller's zeroed tunnel) with the extended CONNECT fields, from task,
// the running task, dialing as dial says (its deadline bounds the open). s is
// initialised and bound as a client session attached to t. From then on the
// task returns ws_session_resume from every resume: the response head is
// checked there, and a refusal ends the session as .Refused with its status
// (ws_session_end_error: .Policy_Refused), the tunnel reset and its body
// unread. The tunnel frees itself once closed; destroy s after
// ws_session_resume returned .Done.
ws_connect_h3 :: proc(
	p: ^H3_Pool,
	t: ^H3_Client_Tunnel,
	task: ^Task,
	options: WS_Client_Options,
	dial: Dial_Config,
	s: ^WS_Session,
	config: WS_Session_Config,
) -> Error {
	if p == nil || t == nil || task == nil || s == nil {
		return General_Error.Invalid_Config
	}

	if error := ws_session_init(s, .Client, config); error != nil {
		return error
	}

	allocator := s._allocator

	if len(options.subprotocols) > 0 {
		if error := ws_offer_copy(s, options.subprotocols); error != nil {
			ws_session_destroy(s)
			return error
		}
	}

	protocols := 0

	for protocol, i in options.subprotocols {
		protocols += len(protocol) + (2 if i > 0 else 0)
	}

	storage, allocation := make([]u8, protocols, allocator)
	headers, refused := make([]http.Header, 3 + len(options.headers), allocator)
	defer delete(storage, allocator)
	defer delete(headers, allocator)
	if allocation != nil || refused != nil {
		ws_session_destroy(s)
		cause := allocation if allocation != nil else refused

		return cause
	}

	count, failure := websocket.upgrade_request_headers(
		{},
		options.origin,
		options.subprotocols,
		true,
		storage,
		headers,
	)

	if failure != .None {
		ws_session_destroy(s)
		return General_Error.Invalid_Config
	}

	copy(headers[count:], options.headers)
	path := options.path if options.path != "" else "/"

	if error := h3_tunnel_open(
		p,
		t,
		task,
		options.authority,
		path,
		"websocket",
		headers[:count + len(options.headers)],
		dial,
	);
	   error != nil {
		ws_session_destroy(s)
		return error
	}

	if error := ws_session_bind(s, t); error != nil {
		h3_tunnel_reset(t, WS_H3_CANCEL)
		ws_session_destroy(s)
		return error
	}

	return {}
}

// Keeps a copy of the offered subprotocols for the response check.
ws_offer_copy :: proc(s: ^WS_Session, subprotocols: []string) -> Error {
	bytes := 0

	for protocol in subprotocols {
		bytes += len(protocol)
	}

	allocator := s._allocator
	storage, allocation := make([]u8, bytes, allocator)

	if allocation != nil {
		return allocation
	}

	offered, refused := make([]string, len(subprotocols), allocator)

	if refused != nil {
		delete(storage, allocator)
		return refused
	}

	at := 0

	for protocol, i in subprotocols {
		start := at
		at += copy(storage[at:], protocol)
		offered[i] = string(storage[start:at])
	}

	s._offered, s._offered_storage = offered, storage

	return {}
}
