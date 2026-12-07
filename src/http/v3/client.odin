package http3

import "core:crypto"
import "core:crypto/ecdh"
import "shared:async/tls"
import "core:crypto/sha2"
import "core:crypto/x25519"
import "core:crypto/x509"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "core:mem"
import "core:time"

// QUIC HTTP/3 client over core:net/quic and this package's QPACK.
// A nil early-data policy is never passed to the handshake.

POOL_CAP :: 32
DEFAULT_POOL_LANES :: 4
POOL_DRAIN_PATIENCE :: time.Second
CLIENT_BODY :: 64 * 1024
CLIENT_CID :: 8
CLIENT_PN :: 2
CLIENT_CRYPTO :: 16384
CLIENT_FLIGHTS :: 8
// Unidirectional streams the server may open in the connection's life (the
// client never raises the limit), and tunnels a connection carries at once.
CLIENT_UNI_STREAMS :: 8
CLIENT_TUNNELS :: 4
// One slot for each stream that can be live at once: every stream the server
// may open, the request in flight and the tunnels. A server that uses its
// whole allowance on streams of unknown type, which are read and discarded
// (RFC 9114 section 6.2), therefore never leaves a request without a slot.
CLIENT_STREAMS :: CLIENT_UNI_STREAMS + 1 + CLIENT_TUNNELS
// The largest response head (and trailer section) a client takes, in octets
// of names and values, and in fields: Client_Request.max_head_bytes may lower
// the octets. Real sites send Set-Cookie and Content-Security-Policy heads
// above 16 KiB (RFC 9110 section 5.4 leaves the limit to the recipient).
CLIENT_HEAD_BYTES :: 64 * 1024
CLIENT_HEAD_FIELDS :: 256
// A HEADERS frame larger than a stream's buffer is gathered here: the
// section's octets and QPACK's few octets of prefix per name and value.
CLIENT_HEAD_FRAME :: CLIENT_HEAD_BYTES + 16 * CLIENT_HEAD_FIELDS + 64

Client_Error :: enum {
	None,
	Deadline,
	Network,
	Certificate,
	Protocol,
	Invalid_Request,
	Body_Limit,
	Source,
	Cancelled,
	Capacity,
	Request_Rejected,
	// The server reset the response stream with a code other than
	// H3_REQUEST_REJECTED (client_result's reset_code holds it): the request
	// may have been processed. Not a malformed response (RFC 9114 sections
	// 4.1.1 and 8.1).
	Peer_Reset,
	// The server closed the connection cleanly (H3_NO_ERROR, or a transport
	// close with code 0) before any of the response arrived. An error close
	// is Network.
	Peer_Closed,
}

Header_Offset :: struct {
	name, value, length_name, length_value: int,
}

Client_Result :: struct {
	timing:                              quic.Timing_Stats,
	received_bytes:                      u64,
	rejected:                            bool,
	goaway:                              Maybe(u64),
	resumed, early_sent, early_accepted: bool,
	trailer_count, trailer_bytes:        int,
	trailer_offsets:                     [CLIENT_HEAD_FIELDS]Header_Offset,
	trailer_storage:                     [CLIENT_HEAD_BYTES]u8,
	qpack:                               Qpack_Stats,
	header_count, header_bytes:          int,
	header_offsets:                      [CLIENT_HEAD_FIELDS]Header_Offset,
	header_storage:                      [CLIENT_HEAD_BYTES]u8,
	status:                              int,
	body:                                [CLIENT_BODY]u8,
	body_len:                            int,
	sent:                                bool,
	handshakes:                          int,
	requests:                            int,
	error:                               Client_Error,
	reason:                              [96]u8,
	reason_len:                          int,
	altsvc:                              [160]u8,
	altsvc_len:                          int,
	// The peer's RESET_STREAM error code when it reset the response stream.
	reset_code:                          Maybe(u64),
	// pool_exchange_request sent the request a second time, on a new lane:
	// the lane it first went out on was lost before the server could have
	// processed it (pool_exchange_retry_allowed). The rest of the result is
	// the second attempt's.
	retried:                             bool,
}

Pool_Slot :: struct {
	roots_identity:        [32]u8,
	ecn:                   bool,
	// The client certificates of the lane (client_certificates_key).
	client_certificates:   [32]u8,
	qpack:                 Qpack_Config,
	used:                  bool,
	port:                  int,
	origin:                [256]u8,
	origin_len:            int,
	client:                ^Client,
	// Who holds the lane, and how many times (pool_admit with a holder):
	// a held lane is used, drained and maintained only by its holder, and
	// never freed while held; pool_lookup skips it. Released by
	// pool_exchange_end and when a tunnel leaves the lane.
	holder:                rawptr,
	holds:                 int,
}

Pool_Config :: struct {
	max_lanes:   int,
	idle:        Idle_Config,
	// Lane sockets are non-blocking and nothing waits: pool_exchange_begin,
	// pool_exchange_step, pool_connect_begin and client_connect_poll drive
	// lanes, and the blocking entry points (pool_exchange_request,
	// pool_connect_open) refuse with .Invalid_Request.
	nonblocking: bool,
	// The UDP receive buffer each lane's socket asks for, in bytes, with the
	// values of Client_Request.receive_buffer_bytes (zero is RECEIVE_BUFFER,
	// 4 MiB); it replaces the request's when a lane opens.
	receive_buffer_bytes: int,
}

Pool :: struct {
	config:         Pool_Config,
	allocator:      mem.Allocator,
	have_allocator: bool,
	draining:       bool,
	sessions:       tls.Session_Cache,
	slots:          [POOL_CAP]Pool_Slot,
	evict:          int,
}

Client_Flight :: struct {
	sent_pn:          [HANDSHAKE_PACKET_HISTORY]u64,
	sent_count:       int,
	sent_at_ms:       i64,
	used, acked, pad: bool,
	level:            int,
	pn:               u64,
	n:                int,
	frames:           [1400]u8,
}

Client_Stream :: struct {
	frame_kind, frame_remaining:                 u64,
	frame_active, body_backpressure, body_final: bool,
	cancel_pending:                              bool,
	connect_backpressure:                        bool,
	discard:                                     bool,
	opened, qpack_waiting:                       bool,
	class:                                       Stream_Class,
	message:                                     Stream,
	used, fin:                                   bool,
	id:                                          u64,
	n, parsed:                                   int,
	buf:                                         [8192]u8,
	// The peer's RESET_STREAM error code, once it reset this stream. Kept
	// here because the transport forgets the stream once it is reaped.
	reset_code:                                  Maybe(u64),
}

Client :: struct {
	idle:                                                                         quic.Idle_State,
	peer_idle_ms, peer_ack_delay_ms:                                              u64,
	// The peer's ack_delay_exponent (0x0a), which scales its ACK Delay.
	peer_ack_delay_exponent:                                                      u64,
	last_timing:                                                                  quic.Timing_Stats,
	initial_at:                                                                   int,
	received_bytes:                                                               u64,
	shutdown:                                                                     Goaway_State,
	session_cache:                                                                ^tls.Session_Cache,
	roots_identity:                                                               [32]u8,
	offered_session:                                                              tls.Session,
	have_session, early_offered, early_started, early_request_queued, early_sent: bool,
	early_parameters:                                                             [tls.SERVER_QUIC_PARAMETERS_CAP]u8,
	early_parameters_n:                                                           int,
	held_application:                                                             [8192]u8,
	held_application_n:                                                           int,
	early_settings:                                                               Peer_Settings,
	early_settings_ready:                                                         bool,
	early_local_profile:                                                          [32]u8,
	peer_bidi_local:                                                              u64,
	trailer_count, trailer_bytes:                                                 int,
	trailer_offsets:                                                              [CLIENT_HEAD_FIELDS]Header_Offset,
	trailer_storage:                                                              [CLIENT_HEAD_BYTES]u8,
	request_trailers_sent:                                                        bool,
	tunnels:                                                                      [CLIENT_TUNNELS]^Client_Connect,
	connect_allowed:                                                              bool,
	handshake_ecn:                                                                Handshake_ECN,
	ecn_capable:                                                                  bool,
	// The receive buffer the client's socket asked for (client_receive_buffer
	// at start), asked again by a migration's new socket; zero asked nothing.
	receive_buffer:                                                               int,
	migration_ready:                                                              bool,
	incoming_peer:                                                                net.Endpoint,
	incoming_metadata:                                                            net.UDP_Metadata,
	pending_output:                                                               Pending_Datagram,
	peer_active_cid:                                                              u64,
	peer_disables_migration:                                                      bool,
	peer_reset_token:                                                             [16]u8,
	have_peer_reset_token:                                                        bool,
	peer_preferred_cid:                                                           [20]u8,
	peer_preferred_token:                                                         [16]u8,
	peer_preferred_cid_len:                                                       int,
	peer_preferred_retired:                                                       bool,
	// The request's client certificates, kept for the lane's life: its
	// handshake chooses among them and its sessions are scoped by them.
	client_certificates:                                                          [MAX_CLIENT_CERTIFICATES]^tls.Certificate,
	client_certificate_count:                                                     int,
	get_client_certificate:                                                       tls.Get_Client_Certificate,
	get_client_certificate_user:                                                  rawptr,
	finished_at:                                                                  int,
	finished_started:                                                             bool,
	// When the last Handshake-level probe was sent, and how many went
	// unanswered (client_retransmit_due).
	handshake_probe_at:                                                           i64,
	// When the client found itself with an acknowledged ClientHello and no
	// ServerHello, or last sent an Initial PING for it.
	initial_probe_at:                                                             i64,
	// Datagrams taken from the peer, and the count when the request in
	// flight began: a peer silent for a whole exchange is taken for gone.
	datagrams_in, exchange_datagrams:                                             u64,
	// Turns of a blocking lane whose receive waited out its timeout while its
	// read source still had octets to give and its stream had taken all it
	// was offered (client_upload_ready): a wait the lane must not make.
	upload_ready_waits:                                                           u64,
	// When this connection began to drain (client_begin_shutdown).
	drain_started:                                                                time.Tick,
	handshake_probes:                                                             int,
	qpack:                                                                        Qpack_Transport,
	ends:                                                                         Endpoint_Streams,
	retry:                                                                        Client_Retry,
	transport:                                                                    quic.Connection,
	adopted:                                                                      bool,
	request:                                                                      Client_Request,
	header_count, header_bytes:                                                   int,
	header_offsets:                                                               [CLIENT_HEAD_FIELDS]Header_Offset,
	header_storage:                                                               [CLIENT_HEAD_BYTES]u8,
	// The octets a response head or trailer section may hold on this
	// connection, as its SETTINGS_MAX_FIELD_SECTION_SIZE says (client_head_bytes).
	head_bytes:                                                                   int,
	// A HEADERS frame larger than its stream's buffer, gathered whole before
	// it is decoded (client_parse_response), and the fields of a section.
	head_frame:                                                                   [CLIENT_HEAD_FRAME]u8,
	head_frame_stream:                                                            u64,
	head_frame_len, head_frame_n:                                                 int,
	head_fields:                                                                  [CLIENT_HEAD_FIELDS]Field,
	head_decoded:                                                                 [CLIENT_HEAD_BYTES]u8,
	request_wire:                                                                 [8192]u8,
	request_n, request_at, request_body_at:                                       int,
	upload_read:                                                                  i64,
	request_headers_ready, request_fin:                                           bool,
	control:                                                                      Out_Stream,
	encoder_out:                                                                  Out_Stream,
	decoder_out:                                                                  Out_Stream,
	hs:                                                                           quic.Handshake,
	socket:                                                                       net.UDP_Socket,
	have_socket:                                                                  bool,
	peer:                                                                         net.Endpoint,
	name:                                                                         string,
	name_buf:                                                                     [256]u8,
	roots:                                                                        []^x509.Certificate,
	deadline:                                                                     time.Tick,
	odcid:                                                                        [20]u8,
	odcid_len:                                                                    int,
	scid:                                                                         [20]u8,
	scid_len:                                                                     int,
	dcid:                                                                         [20]u8,
	dcid_len:                                                                     int,
	have_dcid:                                                                    bool,
	// The Initial CRYPTO stream: the ClientHello, and after a
	// HelloRetryRequest the second one, which starts at hello_at.
	hello:                                                                        [CLIENT_HELLO_CAP]u8,
	hello_len, hello_at:                                                          int,
	server_hello:                                                                 [512]u8,
	server_hello_len:                                                             int,
	// Where the ServerHello starts in the server's Initial CRYPTO stream: after
	// the HelloRetryRequest, if one came.
	server_hello_at:                                                              int,
	// A HelloRetryRequest was answered: the transcript before the second
	// ClientHello, and the key of the group it asked for (Invalid when it
	// asked for none and the X25519 key stays).
	hello_retried:                                                                bool,
	retry_transcript:                                                             [tls.MAX_RETRY_TRANSCRIPT_SIZE]u8,
	retry_transcript_len:                                                         int,
	retry_key:                                                                    ecdh.Private_Key,
	// The length of the server's Handshake flight, once authenticated: the
	// end of the Handshake CRYPTO stream.
	server_flight_len:                                                            int,
	params:                                                                       [256]u8,
	params_len:                                                                   int,
	private_key:                                                                  [32]u8,
	crypto_buf:                                                                   [3][CLIENT_CRYPTO]u8,
	flights:                                                                      [CLIENT_FLIGHTS]Client_Flight,
	streams:                                                                      [CLIENT_STREAMS]Client_Stream,
	ack_win:                                                                      [3]Ack_Window,
	ack_dirty:                                                                    [3]bool,
	next_pn:                                                                      [3]u64,
	initial_sent:                                                                 bool,
	initial_dropped:                                                              bool,
	accepted:                                                                     bool,
	authed:                                                                       bool,
	finished_sent:                                                                bool,
	request_queued:                                                               bool,
	request_on_wire:                                                              bool,
	response_ready:                                                               bool,
	have_status:                                                                  bool,
	// Interim heads of the current exchange's response so far.
	informational:                                                                int,
	dead:                                                                         bool,
	err:                                                                          Client_Error,
	// The lane ended without a word from its peer, by its idle timer or a
	// stateless reset (client_lane_lost).
	lost:                                                                         bool,
	// The peer acknowledged some of the request in flight
	// (client_request_acknowledged_note): it may have read it.
	request_acknowledged:                                                         bool,
	// The peer's RESET_STREAM error code when it reset the current request's
	// stream (client_result's reset_code).
	reset_code:                                                                   Maybe(u64),
	handshakes:                                                                   int,
	requests:                                                                     int,
	next_bidi:                                                                    u64,
	peer_data:                                                                    u64,
	peer_bidi:                                                                    u64,
	peer_uni:                                                                     u64,
	peer_bidi_n:                                                                  u64,
	peer_uni_n:                                                                   u64,
	want_id:                                                                      u64,
	body:                                                                         [CLIENT_BODY]u8,
	body_len:                                                                     int,
	status:                                                                       int,
	altsvc:                                                                       [160]u8,
	altsvc_len:                                                                   int,
	method_buf:                                                                   [16]u8,
	method_len:                                                                   int,
	auth_buf:                                                                     [300]u8,
	auth_len:                                                                     int,
	path_buf:                                                                     [256]u8,
	path_len:                                                                     int,
	reason_buf:                                                                   [96]u8,
	reason_len:                                                                   int,
	enc:                                                                          Encoder,
	dec:                                                                          Decoder,
	codec_ready:                                                                  bool,
	held:                                                                         [2048]u8,
	held_n:                                                                       int,
	saw_odcid:                                                                    bool,
	// The lane's socket is non-blocking (Pool_Config.nonblocking).
	nonblocking:                                                                  bool,
	// The socket of a blocking lane was made non-blocking for its closing
	// state (client_closing_service).
	closing_nonblocking:                                                          bool,
	// client_pump is taking in a batch of datagrams and drives after it.
	ingest_batch:                                                                 bool,
	// The last client_pump found the socket empty (or did not read it).
	recv_idle:                                                                    bool,
	// An Upload_Source.next reported End.
	upload_ended:                                                                 bool,
}

// Pool lanes are finite; pinned CONNECT/WebSocket owners are never evicted.
// With reuse_only only a live lane that takes the request is picked, and no
// other lane is touched: none is closed, drained, recycled or evicted, and
// no free slot is handed out (-1 otherwise).
pool_pick :: proc(
	pool: ^Pool,
	origin: string,
	port: int,
	qpack: Qpack_Config = {},
	client_certificates: [32]u8 = {},
	ecn: bool = false,
	roots_identity: [32]u8 = {},
	tunnel: bool = false,
	holder: rawptr = nil,
	reuse_only := false,
) -> (
	index: int,
	reuse: bool,
) {
	if pool == nil || pool.draining {
		return -1, false
	}

	limit := pool.config.max_lanes

	if limit == 0 {
		limit = DEFAULT_POOL_LANES
	}

	if limit < 1 || limit > POOL_CAP {
		return -1, false
	}

	// A lane of this origin in its closing state: its slot is taken only when
	// no slot is free, so that it may answer its peer until it drains.
	closing := -1

	for i in 0 ..< limit {
		slot := &pool.slots[i]

		if !slot.used { continue }
		if slot.port != port { continue }
		if slot.qpack != qpack { continue }
		if slot.ecn != ecn { continue }
		if slot.roots_identity != roots_identity { continue }
		if slot.client_certificates != client_certificates { continue }
		if string(slot.origin[:slot.origin_len]) != origin { continue }

		// A lane another holder drives is left alone: not used, not drained.
		if slot.holds > 0 && (holder == nil || slot.holder != holder) {
			continue
		}

		c := slot.client

		// One exchange at a time on a lane, held or not: its request is one
		// field, and a second exchange would take over the first's response
		// (pool_lookup does not count such a lane either). A busy lane is left
		// alone, neither reused nor drained.
		if !tunnel && c != nil && c.request_queued {
			continue
		}

		// A lane whose tunnel table is full cannot carry one more tunnel. It
		// is healthy and keeps its tunnels; the new one goes to another lane.
		if tunnel && c != nil && !c.dead && client_tunnels_full(c) {
			continue
		}

		alive := c != nil && !c.dead && client_timing_tick(c)
		stale := alive && client_idle_stale(c, transport_now())

		if alive && !stale && c.authed && client_accepts_new(c) && client_stream_budget(c) {
			return i, true
		}

		// Reuse only leaves a lane that cannot take the request as it is.
		if reuse_only {
			continue
		}

		// A lane quiet for the negotiated idle timeout may be gone at its peer
		// (client_idle_stale). One no tunnel or holder needs is closed now, its
		// CONNECTION_CLOSE releasing the connection if the peer still holds it,
		// and gives its slot to its successor; another is drained below.
		if stale && slot.holds == 0 && !client_has_tunnels(c) {
			client_close(c)
			_ = client_fail(c, .Deadline, "idle timeout")
		}

		// A lane of this origin that is gone gives its slot to its successor,
		// so that one origin does not come to hold every slot with dead lanes.
		// A held lane is not: an exchange may still point to its client.
		if client_retire_ready(c) {
			if slot.holds > 0 {
				continue
			}

			if client_closing(c) {
				if closing < 0 {
					closing = i
				}

				continue
			}

			return i, false
		}

		// A lane of this origin that cannot take the request is drained. The
		// drain is timed like any other, so the wait below does not take it
		// for one that has outlasted its patience.
		if c != nil && !c.dead {
			client_begin_shutdown(c)
		}
	}

	if reuse_only {
		return -1, false
	}

	for i in 0 ..< limit {
		if !pool.slots[i].used {
			return i, false
		}
	}

	if closing >= 0 {
		return closing, false
	}

	// A full pool gives up one lane for the new origin, never all of them: a
	// lane that can be reclaimed now is taken first, one in its closing state
	// last. Otherwise one lane is drained and the caller waits for it; the
	// others keep serving.
	for pass in 0 ..< 2 {
		for offset in 0 ..< limit {
			index = (pool.evict + offset) % limit
			c := pool.slots[index].client

			if pool.slots[index].holds > 0 {
				continue
			}

			if !client_has_tunnels(c) && client_retire_ready(c) && (pass == 1 || !client_closing(c)) {
				pool.evict = index + 1
				return index, false
			}
		}
	}

	// A lane already draining is the one to wait for: a drain takes a round
	// trip. One that has not finished within POOL_DRAIN_PATIENCE has a peer
	// that stopped answering, and the next lane is drained as well so that a
	// dead peer cannot hold a new origin out until its idle timeout.
	victim := -1
	waiting := false
	waiting_since: time.Tick

	for offset in 0 ..< limit {
		index = (pool.evict + offset) % limit
		c := pool.slots[index].client

		if client_has_tunnels(c) || pool.slots[index].holds > 0 {
			continue
		}

		// Its own start is what a drain's patience is measured from, whoever
		// began it: this pool, or the server with a GOAWAY.
		if c.shutdown.local_draining {
			waiting = true

			if time.tick_diff(waiting_since, c.drain_started) > 0 {
				waiting_since = c.drain_started
			}

			continue
		}

		// Failing a draining lane, one its peer is closing goes first: it
		// takes no new request anyway.
		if victim < 0 || !client_accepts_new(c) && client_accepts_new(pool.slots[victim].client) {
			victim = index
		}
	}

	if waiting && time.tick_since(waiting_since) < POOL_DRAIN_PATIENCE {
		return -1, false
	}

	if victim >= 0 {
		client_begin_shutdown(pool.slots[victim].client)
	}

	return -1, false
}

// Whether a request with these keys would reuse a lane now, without changing
// the pool: pool_pick's match (origin, port, QPACK, ECN, roots identity, client
// certificates and their generations, tunnel room) and its health check, read
// only. Unlike pool_pick it drains no lane, hands out no slot and runs no
// lane's timers: idle expiry is read from the clock. A lane with an exchange in
// flight does not count. The credential generation is taken as pool_admit
// takes it (a lease acquired, or retained from request.client_credential_lease,
// then released). Use it to decide whether a request needs its name resolved.
pool_lookup :: proc(
	pool: ^Pool,
	name: string,
	port: int,
	request: Client_Request,
	roots: []^x509.Certificate,
	tunnel := false,
) -> bool {
	if pool == nil || pool.draining || len(name) == 0 || len(name) > 256 || port <= 0 {
		return false
	}

	limit := pool.config.max_lanes

	if limit == 0 {
		limit = DEFAULT_POOL_LANES
	}

	if limit < 1 || limit > POOL_CAP {
		return false
	}

	client_certificates, key_error := client_certificates_key(request)

	if key_error != .None {
		return false
	}

	roots_identity := tls.quic_roots_identity(roots)
	now := transport_now()

	for i in 0 ..< limit {
		slot := &pool.slots[i]

		if !slot.used { continue }
		if slot.port != port { continue }
		if slot.qpack != request.qpack { continue }
		if slot.ecn != request.ecn { continue }
		if slot.roots_identity != roots_identity { continue }
		if slot.client_certificates != client_certificates { continue }
		if string(slot.origin[:slot.origin_len]) != name { continue }

		c := slot.client

		if slot.holds > 0 || c == nil || c.dead || !c.authed || c.request_queued {
			continue
		}

		if tunnel && client_tunnels_full(c) {
			continue
		}

		if client_idle_expired(c, now) || client_idle_stale(c, now) {
			continue
		}

		if client_accepts_new(c) && client_stream_budget(c) {
			return true
		}
	}

	return false
}

// Whether every lane the pool may keep is held by a holder
// (pool_exchange_begin or pool_connect_begin with one): pool_pick leaves a
// held lane alone, neither reused nor drained, so a request no holder
// already drives finds no lane until one is given back (pool_exchange_end)
// and its admission is .Capacity. Read only, as pool_lookup; a caller decides
// with it, before resolving a name, that a request must be refused now.
pool_lanes_held :: proc(pool: ^Pool) -> bool {
	if pool == nil {
		return false
	}

	limit := pool.config.max_lanes

	if limit == 0 {
		limit = DEFAULT_POOL_LANES
	}

	if limit < 1 || limit > POOL_CAP {
		return false
	}

	for i in 0 ..< limit {
		if !pool.slots[i].used || pool.slots[i].holds <= 0 {
			return false
		}
	}

	return true
}

// client_timing_tick's expiry test without its side effects.
client_idle_expired :: proc(c: ^Client, now: i64) -> bool {
	if c.adopted || c.early_started {
		t := &c.transport

		if !t.initialized || t.idle_expired {
			return true
		}

		if t.phase == .Closed || t.phase == .Draining || t.phase == .Failed || t.want_close {
			return false
		}

		return quic.idle_expired(&t.idle, quic.recovery_base_pto(&t.model), now)
	}

	return quic.idle_expired(&c.idle, 1000, now)
}

// Whether a lane has been quiet long enough that its peer may have discarded
// it, so that a new request must not be given to it (RFC 9000 section
// 10.1.2). The peer lets an idle connection go silently at the negotiated
// timeout, min(ours, its own) (section 10.1), counted from what it last
// received, which is about a one-way delay before what this end last heard
// from it; and the request still has to reach it. The lane is stale once it
// has been quiet for the negotiated timeout less one PTO (smoothed RTT plus
// four deviations plus the peer's max_ack_delay), the round trip and its
// variation that section 10.1.2 names as the window in which "the peer could
// time out soon". quic-go and Go's x/net/quic keep a lane alive instead with
// a PING at half the timeout, "to ensure we have time for the ping to
// arrive"; this pool sends no keep-alives, so it retires the lane and opens a
// new one. A lane whose PTO is the timeout or more is always stale. A lane lost
// anyway, its peer's timer having run further ahead than the PTO allows for,
// does not lose an unprocessed request (pool_exchange_retry_allowed). The
// connection's own idle timer keeps the PTO floor (client_timing_tick); this
// only decides what a new request reuses.
client_idle_stale :: proc(c: ^Client, now: i64) -> bool {
	if c == nil {
		return false
	}

	state := &c.idle
	margin_ms: i64 = 0

	if c.adopted || c.early_started {
		state = &c.transport.idle
		margin_ms = max(quic.recovery_base_pto(&c.transport.model), 0)
	}

	negotiated_ms := quic.idle_negotiated(state)

	if negotiated_ms == 0 {
		return false
	}

	if negotiated_ms > u64(max(i64)) {
		return false
	}

	assert(margin_ms >= 0)
	limit_ms := i64(negotiated_ms) - margin_ms
	assert(limit_ms <= i64(negotiated_ms))

	return now - state.last_activity >= limit_ms
}

pool_close :: proc(pool: ^Pool) {
	if pool == nil {
		return
	}

	context.allocator = pool_allocator(pool)
	tls.session_cache_clear(&pool.sessions)

	for &slot in pool.slots {
		if slot.client != nil {
			client_close(slot.client)
			free(slot.client, pool_allocator(pool))
			slot.client = nil
		}

		slot.used = false
		slot.holder = nil
		slot.holds = 0
	}

	// A closed pool is as good as new: a drain that preceded the close does
	// not outlive it.
	pool.draining = false
}

// Shared admission prologue of pool_exchange_request and pool_connect_open:
// key the client certificates, pick or recycle a lane and record its identity.
pool_admit :: proc(
	pool: ^Pool,
	address: net.Endpoint,
	name: string,
	request: Client_Request,
	roots: []^x509.Certificate,
	deadline: time.Time,
	tunnel: bool = false,
	reuse_only := false,
	holder: rawptr = nil,
) -> (
	slot: ^Pool_Slot,
	reuse: bool,
	error: Client_Error,
) {
	client_certificates, key_error := client_certificates_key(request)

	if key_error != .None {
		return nil, false, key_error
	}

	roots_identity := tls.quic_roots_identity(roots)

	if pool.config.max_lanes < 0 { return nil, false, .Invalid_Request }
	if pool.config.max_lanes > POOL_CAP { return nil, false, .Invalid_Request }
	if !idle_config_valid(pool.config.idle) { return nil, false, .Invalid_Request }

	if !receive_buffer_valid(pool.config.receive_buffer_bytes) {
		return nil, false, .Invalid_Request
	}

	until := deadline_tick(deadline)
	context.allocator = pool_allocator(pool)
	// Reuse only touches no other lane (neither here nor in pool_pick):
	// nothing is sent for this request unless a live lane takes it, and no
	// lane is maintained, closed, drained or recycled.
	if !reuse_only {
		_ = pool_maintain(pool, deadline)
	}

	index, picked := pool_pick(
		pool,
		name,
		address.port,
		request.qpack,
		client_certificates,
		request.ecn,
		roots_identity,
		tunnel,
		holder,
		reuse_only,
	)

	if reuse_only && (index < 0 || !picked) {
		return nil, false, .Capacity
	}

	// A non-blocking pool never waits for a draining lane: the caller retries.
	for !reuse_only &&
	    !pool.config.nonblocking &&
	    index < 0 &&
	    pool_has_retiring_lane(pool) && !pool.draining && !tick_passed(until) {
		if maintain_error := pool_maintain(pool, deadline); maintain_error != .None {
			return nil, false, maintain_error
		}

		index, picked = pool_pick(
			pool,
			name,
			address.port,
			request.qpack,
			client_certificates,
			request.ecn,
			roots_identity,
			tunnel,
			holder,
		)
	}

	if index < 0 {
		return nil, false, .Capacity
	}

	slot = &pool.slots[index]

	if !picked && slot.client != nil {
		assert(slot.holds == 0, "a held lane is never recycled")
		client_close(slot.client)
		free(slot.client, pool_allocator(pool))
		slot.client = nil
		slot.used = false
	}

	if slot.client == nil {
		if !pool.have_allocator {
			pool.allocator = context.allocator
			pool.have_allocator = true
		}

		slot.client = new(Client, pool.allocator)

		if slot.client == nil {
			return nil, false, .Network
		}

		slot.holder = nil
		slot.holds = 0
	}

	slot.origin_len = copy(slot.origin[:], name)
	slot.port = address.port
	slot.roots_identity = roots_identity
	slot.qpack = request.qpack
	slot.ecn = request.ecn
	slot.client_certificates = client_certificates
	slot.used = true

	if holder != nil {
		slot.holder = holder
		slot.holds += 1
	}

	return slot, picked, {}
}

pool_exchange_request :: proc(
	pool: ^Pool,
	address: net.Endpoint,
	name: string,
	request: Client_Request,
	roots: []^x509.Certificate,
	deadline: time.Time,
) -> Client_Result {
	result: Client_Result
	if !client_request_valid(request) ||
	   pool != nil && (!idle_config_valid(pool.config.idle) || pool.config.nonblocking) {
		result.error = .Invalid_Request
		return result
	}

	if request.cancel != nil && request.cancel(request.cancel_data) {
		result.error = .Cancelled
		return result
	}

	if pool != nil && (pool.config.max_lanes < 0 || pool.config.max_lanes > POOL_CAP) {
		result.error = .Invalid_Request
		return result
	}

	if pool == nil || len(name) == 0 || len(name) > 256 || address.port <= 0 {
		result.error = .Protocol
		result.reason_len = copy(result.reason[:], "bad target")
		return result
	}

	slot, reuse, admit_error := pool_admit(pool, address, name, request, roots, deadline)

	if admit_error != .None {
		result.error = admit_error
		#partial switch admit_error {
		case .Capacity:
			result.reason_len = copy(result.reason[:], "pool admission")
		case .Network:
			result.reason_len = copy(result.reason[:], "alloc")
		}

		return result
	}

	context.allocator = pool_allocator(pool)
	cache := request.session_cache

	if cache == nil {
		cache = &pool.sessions
	}

	lane_request := request
	lane_request.receive_buffer_bytes = pool.config.receive_buffer_bytes
	client_exchange(&result, slot.client, reuse, address, name, lane_request, cache, roots, deadline, pool.config.idle)

	if !pool_exchange_retry_allowed(slot.client, reuse, request, deadline, &result) {
		return result
	}

	// The lane is gone and the server never processed the request: it goes
	// out once more, on the lane pool_admit gives now (a new one, in the
	// slot the lost lane gives up), with what is left of its deadline.
	slot, reuse, admit_error = pool_admit(pool, address, name, request, roots, deadline)

	if admit_error != .None {
		return result
	}

	client_exchange(&result, slot.client, reuse, address, name, lane_request, cache, roots, deadline, pool.config.idle)
	result.retried = true

	return result
}

// Whether pool_exchange_request may send a request once more on another lane
// after its lane was lost, because the server cannot have processed it, as
// Go's Transport decides for HTTP/1.1 (shouldRetryRequest) and the root
// client does (client_retry_allowed):
//
// - the lane served a request before: a new lane's failure is the server's
//   or the path's, and is not retried;
// - the lane ended without a word from its peer (client_lane_lost: its idle
//   timer or a stateless reset), not at the request's deadline, by its
//   cancel or by an error either end reported;
// - no response octet arrived, not even an interim head;
// - the request never reached the wire, or the peer acknowledged none of it.
//   A server reads a request from its first octet, the HEADERS frame, and
//   the peer may still have read it with its acknowledgement lost, so a
//   request that reached the wire is retried only for an idempotent method
//   (RFC 9110 section 9.2.2), whose second delivery does no harm;
// - its body can be sent again: a slice, not an upload source already read;
// - it was not cancelled, and its deadline has not passed.
pool_exchange_retry_allowed :: proc(
	c: ^Client,
	reuse: bool,
	request: Client_Request,
	deadline: time.Time,
	result: ^Client_Result,
) -> bool {
	assert(result != nil)

	if c == nil || !reuse || !c.lost {
		return false
	}

	if result.received_bytes > 0 || result.status != 0 || result.header_count > 0 {
		return false
	}

	// An interim head (100, 103) is a response octet too: the server read
	// the request to answer it.
	if c.informational > 0 {
		return false
	}

	if result.sent {
		if c.request_acknowledged {
			return false
		}

		if !client_method_idempotent(request.method) {
			return false
		}
	}

	if request.upload != nil {
		return false
	}

	if request.cancel != nil && request.cancel(request.cancel_data) {
		return false
	}

	assert(c.dead)

	return !tick_passed(deadline_tick(deadline))
}

// The methods RFC 9110 section 9.2.2 calls idempotent: sending one twice has
// the effect of sending it once.
client_method_idempotent :: proc(method: string) -> bool {
	switch method {
	case "GET", "HEAD", "OPTIONS", "PUT", "DELETE", "TRACE":
		return true
	}

	return false
}

// Records that the lane ended without a word from its peer: its idle timer
// ran out or a stateless reset came. The peer may have let the connection go
// before the request in flight reached it (pool_exchange_retry_allowed).
client_lane_lost :: proc(c: ^Client) {
	assert(c != nil)
	c.lost = true
	assert(c.lost)
}

// Notes, after the transport took in an authenticated packet and at the start
// of every turn, whether the peer has acknowledged any of the request in
// flight. It is noted as it happens because the transport forgets its streams
// the moment the lane is lost (quic.idle_tick), and a request the peer
// acknowledged may have been read: it is not sent again.
client_request_acknowledged_note :: proc(c: ^Client) {
	assert(c != nil)

	if !c.request_queued || c.request_acknowledged {
		return
	}

	acknowledged, known := quic.send_acknowledged(&c.transport, c.want_id)

	if known && acknowledged {
		c.request_acknowledged = true
	}

	assert(c.request_queued)
}

// The request is borrowed for this one exchange: the client reads it while the
// exchange runs and holds none of it afterwards, so a pooled client never points
// into its caller's frame. The session cache and the client certificates outlive
// the client by contract and are held in their own fields. The result is
// written through a pointer: a Client_Result is some 210 KiB, and one
// returned by value costs its caller's frame a copy for each call site
// below -o:speed, which a secondary thread's stack (512 KiB on macOS) cannot
// spare.
client_exchange :: proc(
	result: ^Client_Result,
	c: ^Client,
	reuse: bool,
	address: net.Endpoint,
	name: string,
	request: Client_Request,
	session_cache: ^tls.Session_Cache,
	roots: []^x509.Certificate,
	deadline: time.Time,
	idle_config: Idle_Config,
) {
	assert(result != nil)
	defer c.request = {}
	defer client_request_abandon(c)

	if !reuse {
		initial_request := request
		initial_request.session_cache = session_cache
		if !client_start(c, address, name, roots, deadline, &initial_request, idle_config) {
			client_result_write(c, result)
			return
		}

	} else {
		c.deadline = deadline_tick(deadline)
		c.roots = roots
	}

	_ = client_request(c, request, deadline)
	client_result_write(c, result)
}

// A response may complete, or the exchange may fail on a client that lives on for
// its tunnels, before the request is fully sent. The rest of the request is the
// caller's memory, so the stream's send side ends here instead of on a later pump.
client_request_abandon :: proc(c: ^Client) {
	if c.request_queued && !c.request_fin && (c.adopted || c.early_started) && !c.dead {
		_ = quic.reset_stream_with_error(&c.transport, c.want_id, u64(Error_Code.H3_Request_Cancelled))
	}

	c.request_queued = false
	c.early_request_queued = false
}

client_result :: proc(c: ^Client) -> (result: Client_Result) {
	client_result_write(c, &result)
	return result
}

// Fills result with what the client holds of its exchange, in place: every
// field is written, as client_result's would be.
client_result_write :: proc(c: ^Client, result: ^Client_Result) {
	assert(result != nil)
	result^ = {}

	if c == nil {
		result.error = .Protocol
		return
	}

	result.rejected = c.err == .Request_Rejected
	result.reset_code = c.reset_code

	if c.shutdown.received {
		result.goaway = c.shutdown.received_id
	}

	result.received_bytes = c.received_bytes
	result.qpack = c.qpack.stats
	result.status = c.status
	result.body_len = copy(result.body[:], c.body[:c.body_len])
	result.sent = c.request_on_wire
	result.header_count = c.header_count
	result.header_bytes = c.header_bytes
	result.header_offsets = c.header_offsets
	result.header_storage = c.header_storage
	result.handshakes = c.handshakes
	result.trailer_count = c.trailer_count
	result.trailer_bytes = c.trailer_bytes
	result.trailer_offsets = c.trailer_offsets
	result.trailer_storage = c.trailer_storage
	result.requests = c.requests
	result.timing = c.last_timing

	if c.adopted || c.early_started {
		result.timing = quic.timing_stats(&c.transport, transport_now())
	}

	result.error = c.err
	result.reason_len = copy(result.reason[:], c.reason_buf[:c.reason_len])
	result.altsvc_len = copy(result.altsvc[:], c.altsvc[:c.altsvc_len])
	result.early_sent = c.early_sent

	if c.adopted {
		// Both describe this exchange, not the connection it ran on.
		result.early_accepted = c.early_sent && c.transport.hs.early_accepted
		result.resumed = c.transport.hs.resumed
	}
}

client_close :: proc(c: ^Client) {
	if c == nil {
		return
	}

	extended_client_detach(c, c.err)

	// A connection given up while it is alive says so, so that the server
	// releases it and its handlers now and not at its idle timeout. One that
	// already closed with an error (client_fail_code) sends the close the
	// socket held back, if it did.
	if c.adopted && !c.dead && c.have_socket {
		client_close_application(c, .H3_No_Error)
		_ = udp_flush(c.socket, &c.pending_output)
	} else if c.adopted && c.have_socket && c.transport.close_sent && !c.transport.idle_expired {
		_ = udp_flush(c.socket, &c.pending_output)
	}

	if c.have_socket {
		net.close(c.socket)
		c.have_socket = false
	}

	if c.adopted || c.early_started {
		quic.connection_destroy(&c.transport)
		c.adopted = false
		c.early_started = false
	}

	qpack_transport_destroy(&c.qpack)
	quic.handshake_fail(&c.hs)
	crypto.zero_explicit(&c.private_key, size_of(c.private_key))
	ecdh.private_key_clear(&c.retry_key)
	tls.session_clear(&c.offered_session)
	c.pending_output = {}
	c.dead = true
}

// Ends the lane: the first failure is kept as its error and reason. Its
// tunnels leave it with that error (client_connect_poll reports it), so a
// dead lane holds no tunnel and can be retired. Nothing is sent: a lane that
// died of its socket, its idle timeout or its peer's close has nobody to tell.
// A protocol error the client found in the peer's input goes through
// client_fail_code instead, which tells the server.
client_fail :: proc(c: ^Client, err: Client_Error, reason: string) -> bool {
	failure_error := err
	failure_reason := reason
	idle := c.transport.idle_expired

	if idle {
		client_lane_lost(c)
		c.last_timing = quic.timing_stats(&c.transport, transport_now())
		failure_error = .Deadline
		failure_reason = "idle timeout"
	}

	if c.err == .None {
		c.err = failure_error
	}

	if c.reason_len == 0 {
		c.reason_len = copy(c.reason_buf[:], failure_reason)
	}

	if idle {
		client_close(c)
	}

	c.dead = true
	extended_client_detach(c, c.err)

	return false
}

// Ends the lane for a connection error the client found in the peer's input
// (RFC 9114 section 8): an established connection is closed with code
// (H3_GENERAL_PROTOCOL_ERROR when code is None), so the server learns why
// and releases the connection now, as the server's live_die tells a client.
// The transport refuses a connection that already failed, closed or drains,
// and one whose idle period ran out is never answered: nothing is sent then.
client_fail_code :: proc(c: ^Client, err: Client_Error, reason: string, code: Error_Code) -> bool {
	if c.adopted && !c.dead && c.have_socket && !c.transport.idle_expired {
		// A datagram the socket held goes first: the close takes its place.
		_ = udp_flush(c.socket, &c.pending_output)
		client_close_application(c, code if code != .None else .H3_General_Protocol_Error)
	}

	return client_fail(c, err, reason)
}

// The code that closes a connection for error (error_code), or fallback when
// the error carries none.
error_code_or :: proc(error: Error, scope: Error_Scope, fallback: Error_Code) -> Error_Code {
	if code := error_code(error, scope); code != .None {
		return code
	}

	return fallback
}

// The request still holds response bytes the application has not taken: in
// the HTTP/3 stream buffer, or in the transport, which read returns after a
// close.
client_response_buffered :: proc(c: ^Client) -> bool {
	if c == nil || !c.request_queued {
		return false
	}

	if stream := client_stream(c, c.want_id); stream != nil {
		if stream.parsed < stream.n || stream.body_backpressure {
			return true
		}
	}

	return quic.recv_pending(&c.transport, c.want_id)
}

// A clean finish: transport NO_ERROR, or HTTP/3's H3_NO_ERROR. An error close
// still fails the exchange.
client_clean_close :: proc(c: ^Client) -> bool {
	code, application, closed := quic.peer_close(&c.transport)

	if !closed {
		return false
	}

	if application {
		return code == u64(Error_Code.H3_No_Error)
	}

	return code == 0
}

// The peer has closed cleanly and this lane is only delivering what it
// already received. Sends have nothing to do.
client_peer_draining :: proc(c: ^Client) -> bool {
	if c == nil {
		return false
	}

	phase := c.transport.phase

	if phase != .Draining && phase != .Closed {
		return false
	}

	return client_clean_close(c)
}

// Core accepts authenticated CONNECTION_CLOSE while entering Draining; its
// ingest result can still be None. Preserve completed response metadata until
// the pool owner destroys this dead lane, and detach its borrowed tunnels now.
// A clean close leaves a response the application has not finished reading:
// the bytes already received are still delivered, and the lane stays up for
// that. The server cannot see that pace, so it may close a quiet connection
// while they sit in the buffer.
client_peer_closed :: proc(c: ^Client) -> bool {
	// A clean close leaves each tunnel what it received, as it leaves a
	// response: its data, then its end (connect_read).
	clean := client_clean_close(c)
	extended_client_detach(c, .Peer_Closed if clean else .Network, keep = clean)

	if !c.response_ready {
		// CRYPTO_ERROR (0x0100 plus a TLS alert, RFC 9001 section 4.8): the
		// server refused the handshake, as a close read before adoption says.
		if code, application, _ := quic.peer_close(&c.transport); !application && code >= 0x100 && code <= 0x1ff {
			note: [32]u8
			return client_fail(c, .Protocol, fmt.bprintf(note[:], "peer close %d", code))
		}

		if !clean {
			return client_fail(c, .Network, "peer closed")
		}

		if client_response_buffered(c) {
			return true
		}

		return client_fail(c, .Peer_Closed, "peer closed")
	}

	c.dead = true

	return c.err == .None
}

// The UDP receive buffer a client that request opens asks for, in bytes;
// zero when it leaves the system's default.
client_receive_buffer :: proc(request: Client_Request) -> int {
	return receive_buffer_wanted(request.receive_buffer_bytes)
}

client_due :: proc(c: ^Client) -> bool {
	return tick_passed(c.deadline)
}

client_start :: proc(
	c: ^Client,
	address: net.Endpoint,
	name: string,
	roots: []^x509.Certificate,
	deadline: time.Time,
	request: ^Client_Request,
	idle_config: Idle_Config = {},
) -> bool {
	if !client_start_open(c, address, name, roots, deadline, request, idle_config, false) {
		return false
	}

	for !c.authed {
		if !client_pump(c) {
			return false
		}
	}

	return true
}

// client_start up to the first flight: the socket is made and the Initial
// sent; the handshake goes on in client_pump. A non-blocking client gets a
// non-blocking socket and no receive timeout.
client_start_open :: proc(
	c: ^Client,
	address: net.Endpoint,
	name: string,
	roots: []^x509.Certificate,
	deadline: time.Time,
	request: ^Client_Request,
	idle_config: Idle_Config,
	nonblocking: bool,
) -> bool {
	c^ = {}
	c.nonblocking = nonblocking
	if !idle_config_valid(idle_config) {
		return client_fail(c, .Invalid_Request, "idle config")
	}

	_ = quic.idle_configure(&c.idle, idle_config_ms(idle_config), 0, transport_now())
	c.peer_ack_delay_ms = 25
	// RFC 9000's default, for a peer that does not advertise one.
	c.peer_ack_delay_exponent = 3
	c.qpack.config = request.qpack
	c.session_cache = request.session_cache
	c.request = request^
	c.peer_active_cid = 2
	if len(request.certificates) > MAX_CLIENT_CERTIFICATES {
		return client_fail(c, .Invalid_Request, "client certificates")
	}

	c.client_certificate_count = copy(c.client_certificates[:], request.certificates)
	c.get_client_certificate = request.get_client_certificate
	c.get_client_certificate_user = request.get_client_certificate_user
	c.peer = address
	// The name outlives this call (a session ticket that arrives later is
	// stored under it), so the client keeps its own copy.
	c.name = string(c.name_buf[:copy(c.name_buf[:], name)])
	c.roots = roots
	c.roots_identity = tls.quic_roots_identity(roots)
	c.deadline = deadline_tick(deadline)
	if client_due(c) {
		return client_fail(c, .Deadline, "deadline")
	}

	c.scid_len = CLIENT_CID
	c.odcid_len = CLIENT_CID
	crypto.rand_bytes(c.scid[:c.scid_len])
	crypto.rand_bytes(c.odcid[:c.odcid_len])
	if quic.handshake_init(
		   &c.hs,
		   .Client,
		   []string{ "h3" },
		   c.crypto_buf[0][:],
		   c.crypto_buf[1][:],
		   c.crypto_buf[2][:],
	   ) !=
	   .None {
		return client_fail(c, .Protocol, "handshake init")
	}

	if _, se := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len]); se != .None {
		return client_fail(c, .Protocol, "initial keys")
	}

	if !client_early_choose(c) {
		return false
	}

	if !client_write_hello(c) {
		return false
	}

	socket, opened := udp_socket_open(net.family_from_endpoint(address))

	if !opened {
		return client_fail(c, .Network, "socket")
	}

	if policy := net.udp_disable_fragmentation(socket, net.family_from_endpoint(address));
	   policy.status != .Configured {
		net.close(socket)
		return client_fail(c, .Network, "udp fragmentation")
	}

	c.socket = socket
	c.have_socket = true
	c.ecn_capable = net.udp_enable_ecn(socket, net.family_from_endpoint(address))
	handshake_ecn_init(&c.handshake_ecn, request.ecn, c.ecn_capable)
	c.receive_buffer = client_receive_buffer(request^)
	udp_ask_receive_buffer(socket, c.receive_buffer)
	bind_address: net.Endpoint = { net.IP4_Any, 0 }
	if net.family_from_endpoint(address) == .IP6 {
		bind_address.address = net.IP6_Any
	}

	if net.bind(socket, bind_address) != .None {
		return client_fail(c, .Network, "bind")
	}

	if nonblocking {
		if net.set_blocking(socket, false) != nil {
			return client_fail(c, .Network, "nonblocking")
		}

	} else if net.set_option(socket, .Receive_Timeout, 40 * time.Millisecond) != nil {
		return client_fail(c, .Network, "timeout")
	}

	if !client_send_initial(c) {
		return false
	}

	if c.early_offered {
		if !client_early_start(c, request^) {
			return false
		}
	}

	return true
}

client_request :: proc(c: ^Client, request: Client_Request, deadline: time.Time) -> bool {
	if !client_request_open(c, request, deadline) {
		return false
	}

	for !c.response_ready {
		if !client_pump(c) {
			return false
		}
	}

	return c.err == .None
}

// client_request without waiting: the request is queued on its stream (or,
// sent as early data, already is) and client_pump carries it. False when it
// could not be queued; c.err says why.
client_request_open :: proc(c: ^Client, request: Client_Request, deadline: time.Time) -> bool {
	return client_request_open_tick(c, request, deadline_tick(deadline))
}

// client_request_open for a deadline already taken as a tick.
client_request_open_tick :: proc(c: ^Client, request: Client_Request, deadline: time.Tick) -> bool {
	if c.early_request_queued {
		c.early_request_queued = false
		c.deadline = deadline

		return true
	}

	method, path := request.method, request.target
	c.request = request
	c.header_count = 0
	c.header_bytes = 0
	c.request_headers_ready = false
	c.request_n = 0
	c.request_at = 0
	c.request_body_at = 0
	c.upload_read = 0
	c.upload_ended = false
	c.request_fin = false
	c.request_trailers_sent = false
	c.trailer_count = 0
	c.trailer_bytes = 0
	c.head_frame_len, c.head_frame_n = 0, 0
	c.err = .None
	c.reason_len = 0
	c.reset_code = nil
	// Nothing of the previous exchange is reported for this one, whichever
	// way it ends.
	c.request_on_wire = false
	c.request_acknowledged = false
	c.response_ready = false
	c.have_status = false
	c.informational = 0
	c.body_len = 0
	c.received_bytes = 0
	c.status = 0
	c.altsvc_len = 0
	c.early_sent = false

	if c.dead || !c.authed {
		return client_fail(c, .Protocol, "not ready")
	}

	c.deadline = deadline

	// A deadline the caller let pass is that request's failure. The
	// connection, and the tunnels it carries, are untouched.
	if client_due(c) {
		c.err = .Deadline
		c.reason_len = copy(c.reason_buf[:], "deadline")
		return false
	}

	if len(method) == 0 ||
	   len(method) > len(c.method_buf) ||
	   len(path) == 0 ||
	   len(path) > len(c.path_buf) ||
	   path[0] != '/' {
		// The caller's mistake: nothing was sent and the connection is fine.
		c.err = .Invalid_Request
		c.reason_len = copy(c.reason_buf[:], "request")
		return false
	}

	c.method_len = copy(c.method_buf[:], method)
	c.path_len = copy(c.path_buf[:], path)
	c.auth_len = copy(c.auth_buf[:], request.authority)

	if !client_accepts_new(c) {
		c.err = .Request_Rejected
		return false
	}

	if c.adopted && quic.stream_admission(&c.transport, c.next_bidi) != .None {
		c.err = .Capacity
		c.reason_len = copy(c.reason_buf[:], "stream admission")
		return false
	}

	c.want_id = c.next_bidi
	c.next_bidi += 4
	c.exchange_datagrams = c.datagrams_in
	c.request_queued = true
	c.request_on_wire = false
	c.response_ready = false
	c.have_status = false
	c.informational = 0
	c.body_len = 0
	c.received_bytes = 0
	c.status = 0
	stream := client_stream(c, c.want_id)

	if stream == nil {
		// The stream was never opened: its ID is given back, or every later
		// stream would be out of order for the transport.
		c.next_bidi -= 4
		c.request_queued = false
		c.err = .Capacity
		c.reason_len = copy(c.reason_buf[:], "stream cap")
		return false
	}

	stream^ = {}
	stream.used = true
	stream.id = c.want_id
	c.requests += 1

	return true
}

client_pump :: proc(c: ^Client) -> bool {
	c.recv_idle = false

	if c.dead {
		return false
	}

	if !client_take_queued(c) {
		return false
	}

	// Before the idle check, which forgets the streams of a lane it ends:
	// an acknowledgement taken in may have come into effect after the turn
	// that read it (client_request_acknowledged_note).
	if c.adopted {
		client_request_acknowledged_note(c)
	}

	if !client_timing_tick(c) {
		return false
	}

	handshake_ecn_tick(&c.handshake_ecn, transport_now(), 1000)
	tunnels := c.authed && client_has_tunnels(c)

	// The deadline bounds a request, or a handshake. An authenticated lane
	// with no request in flight (its tunnels, a drain) has none: what it
	// holds then is a placeholder a second ahead (client_connect_lane_timer,
	// pool_maintain), set before each pass, which a pass the host stalls
	// leaves behind, and the lane must not close for it.
	due := client_due(c) && (c.request_queued || !c.authed)

	if due && !(tunnels && c.response_ready) {
		// On an established connection a deadline ends its request, which is
		// reset; the connection goes back to the pool for the next one. Not
		// so when the peer sent nothing at all since the request began: that
		// connection is closed, so the next request opens a new one and does
		// not wait out its own deadline on a dead peer.
		// A connection that carries tunnels is never closed for a request's
		// deadline: a budget shorter than the round trip proves nothing.
		if c.adopted &&
		   c.request_queued &&
		   !c.response_ready &&
		   (tunnels || c.datagrams_in != c.exchange_datagrams) {
			stream := client_stream(c, c.want_id)

			if stream != nil {
				client_exchange_error(c, stream, .Deadline, "deadline", .H3_Request_Cancelled)
				// The cancellation is written now: the exchange returns, and
				// nothing else would drive this connection until its next use.
				client_drive(c)
				return !c.dead
			}
		}

		return client_deadline_close(c)
	}

	if c.request.cancel != nil && !(tunnels && c.response_ready) && c.request.cancel(c.request.cancel_data) {
		if c.adopted && c.request_queued && !c.response_ready {
			stream := client_stream(c, c.want_id)

			if stream != nil {
				client_exchange_error(c, stream, .Cancelled, "cancelled", .H3_Request_Cancelled)
				client_drive(c)
				return !c.dead
			}
		}

		return client_fail(c, .Cancelled, "cancelled")
	}

	if !c.initial_sent && !client_send_initial(c) {
		return false
	}

	client_drive(c)

	if c.dead {
		return false
	}

	if c.response_ready && !client_has_tunnels(c) && !client_shutdown_pending(c) {
		c.recv_idle = true
		return true
	}

	// Handshake loss recovery runs on its own timers, on every turn: waiting
	// for the socket to fall silent would let any stream of stray datagrams
	// hold it off for good.
	if !c.adopted && c.initial_sent && !client_retransmit_due(c) {
		return false
	}

	// A lane takes in every datagram already waiting before it drives again:
	// a drive reads the upload and writes stream data, and an incoming ACK or
	// packet that waits behind it inflates the peer's RTT and holds its
	// window. A blocking lane waits for the first datagram and takes the rest
	// without waiting: its socket does not block until the turn ends, or it
	// would wait out its receive timeout on an empty queue. One datagram a
	// turn is not enough: the source may block on every read, the peer's ACKs
	// then arrive faster than the turns take them, and what the peer sends
	// after them (a reset, a STOP_SENDING, a GOAWAY) waits behind a backlog
	// that keeps growing while the upload goes on.
	buf: [4096]u8
	unblocked := false
	// A lane that closed during the batch keeps the socket as its closing
	// state found it (client_closing_service).
	defer if unblocked && c.have_socket && !c.closing_nonblocking {
		_ = net.set_blocking(c.socket, true)
	}

	// A blocking lane whose read source has the next chunk to give and whose
	// stream can send it does not wait out its receive timeout first: it
	// takes what the socket holds without waiting and drives again. Waiting
	// there cost a source of small chunks one receive timeout (40 ms) a
	// chunk whenever the peer had nothing to send, which a loaded server's
	// request budget then reset. It waits only when the source has nothing
	// left to give or the stream is blocked (client_upload_ready).
	if !c.nonblocking {
		if c.adopted {
			if client_upload_ready(c) {
				unblocked = net.set_blocking(c.socket, false) == nil
			}
		}
	}

	for taken := 1; ; taken += 1 {
		n, from, metadata, rerr := net.recv_udp_metadata(c.socket, buf[:])
		// Linux reports a receive timeout as EAGAIN, which is Would_Block.
		if rerr == .Timeout || rerr == .Would_Block || rerr == .Interrupted {
			if taken > 1 {
				// The queue is drained: the next turn drives with all of it
				// taken in, the upload included. A blocking lane drives on it
				// now, as it drove on each datagram it took in one a turn: its
				// next turn may wait on an empty socket, and a read source
				// gives one chunk a drive.
				if unblocked {
					client_drive(c)
				}

				return true
			}

			c.recv_idle = true
			if !c.nonblocking && !unblocked && rerr != .Interrupted {
				// A blocking receive waited out its timeout (Linux reports it
				// as Would_Block).
				if client_upload_ready(c) {
					c.upload_ready_waits += 1
				}
			}

			if c.early_started && !c.finished_sent {
				if !client_early_drive(c) {
					return false
				}

				return client_retransmit(c)
			}

			if c.adopted {
				return client_application_drive(c)
			}

			return client_retransmit(c)
		}

		// Nothing is known about the sender yet: an empty datagram, or one too
		// large for the buffer, is dropped like any other that is not a packet of
		// this connection. Only a failure of the socket itself ends it.
		if rerr == .Excess_Truncated || rerr == nil && n <= 0 {
			return true
		}

		if rerr != nil {
			if rerr == .Connection_Refused {
				return client_fail(c, .Network, "refused")
			}

			return client_fail(c, .Network, "recv")
		}

		if !c.adopted && from != c.peer {
			return true
		}

		c.incoming_peer = from
		c.incoming_metadata = metadata
		// Within a batch the drive waits for the batch: one ACK then covers
		// every packet of it, where a drive per datagram sends one each.
		batch := c.adopted && (c.nonblocking || unblocked || net.set_blocking(c.socket, false) == nil)
		unblocked = batch && !c.nonblocking
		c.ingest_batch = batch
		ingested := client_ingest(c, buf[:n])
		c.ingest_batch = false

		if !ingested {
			return false
		}

		if !batch || c.dead || taken >= CLIENT_DRAIN_DATAGRAMS {
			// The next turn starts with the drive the batch held back.
			if unblocked && !c.dead {
				client_drive(c)
			}

			return true
		}
	}
}

// Input before timers, as the server's connections take theirs
// (live_hold): the datagrams already in the lane's socket are taken in before
// its idle timer and its deadline are judged, so a lane whose thread was not
// run is not ended for a peer whose packets arrived in time. The transport's
// own idle timer waits meanwhile (quic.Connection.idle_hold). At most
// PHASE_RECEIVE_BACKLOG datagrams, and none is waited for: a socket that
// never empties cannot hold the timers back for long, and a silent peer
// leaves nothing to take. Nothing is driven here; the turn that follows
// drives on all of it. False once the lane is dead.
client_take_queued :: proc(c: ^Client) -> bool {
	if c.dead {
		return false
	}

	if !c.have_socket || c.closing_nonblocking {
		return true
	}

	if !c.nonblocking {
		if net.set_blocking(c.socket, false) != nil {
			return true
		}
	}

	defer if !c.nonblocking && c.have_socket && !c.closing_nonblocking {
		_ = net.set_blocking(c.socket, true)
	}

	c.transport.idle_hold = true
	defer c.transport.idle_hold = false
	buf: [4096]u8

	for _ in 0 ..< PHASE_RECEIVE_BACKLOG {
		n, from, metadata, rerr := net.recv_udp_metadata(c.socket, buf[:])

		if rerr != nil && rerr != .Excess_Truncated {
			// Empty, or a failure the turn's own receive reports.
			return true
		}

		if rerr == .Excess_Truncated || n <= 0 {
			continue
		}

		if !c.adopted && from != c.peer {
			continue
		}

		c.incoming_peer = from
		c.incoming_metadata = metadata
		c.ingest_batch = c.adopted
		ingested := client_ingest(c, buf[:n])
		c.ingest_batch = false
		if !ingested || c.dead {
			return false
		}
	}

	return true
}

// The lane's read source has octets left to give and its stream took every
// octet it was offered: the next drive can send, so a turn has no reason to
// wait in receive first. False for a pushed source (next), which says itself
// when it has nothing, for a body given whole, and once the connection is
// no longer established.
client_upload_ready :: proc(c: ^Client) -> bool {
	assert(c != nil)
	upload := c.request.upload

	if upload == nil {
		return false
	}

	if upload.next != nil {
		return false
	}

	if upload.read == nil {
		return false
	}

	if !c.request_queued {
		return false
	}

	if c.request_fin {
		return false
	}

	// A connection that closes, drains or closed sends nothing more: the
	// drive does not read the source (client_application_drive), so the
	// source would look ready on every turn and the lane would spin on its
	// socket instead of waiting for the close to finish or the deadline.
	if c.transport.phase != .Established {
		return false
	}

	assert(c.upload_read <= upload.content_length)
	if c.upload_read == upload.content_length {
		return false
	}

	// A frame still partly unwritten: the stream is blocked on flow control
	// or congestion, and the lane waits for the peer.
	return c.request_at >= c.request_n
}

client_drive :: proc(c: ^Client) {
	client_progress(c)

	if c.dead {
		return
	}

	if c.authed && !c.finished_sent {
		client_send_finished(c)
	}

	if c.early_started && !c.finished_sent {
		client_early_drive(c)
	}

	if c.finished_sent {
		if !client_drain_held_application(c) {
			return
		}

		if client_application_drive(c) {
			client_early_capture(c)
		}
	}
}

client_write_hello :: proc(c: ^Client) -> bool {
	c.params_len = client_transport_parameters(c.params[:], c.scid[:c.scid_len], c.idle.local_ms)

	if c.params_len <= 0 {
		return client_fail(c, .Protocol, "parameters")
	}

	hello: tls.Client_Hello
	crypto.rand_bytes(hello.random[:])
	crypto.rand_bytes(c.private_key[:])
	x25519.scalarmult_basepoint(hello.x25519_public_key[:], c.private_key[:])
	hello.server_name = c.name
	hello.alpn_protocols = []string{ "h3" }
	written, err := tls.client_hello_encode(c.hello[:], hello)

	if err != nil || written <= 0 {
		return client_fail(c, .Protocol, "client hello")
	}

	n, ok := client_append_quic_params(c.hello[:], written, c.params[:c.params_len])

	if !ok {
		return client_fail(c, .Protocol, "quic params")
	}

	c.hello_len = n
	offered: ^tls.Session

	if c.have_session {
		offered = &c.offered_session
	}

	scope := client_session_scope(c)
	size, e := tls.quic_client_hello_offer(c.hello[:], c.hello_len, offered, scope, time.now(), c.early_offered)

	if e != nil {
		return client_fail(c, .Protocol, "session offer")
	}

	c.hello_len = size

	return true
}

// Answers a HelloRetryRequest: a key of the group it asked for, and the second
// ClientHello after the first on the Initial CRYPTO stream (RFC 8446 section
// 4.1.2; RFC 9001 section 4.1.1 carries both in Initial packets). The
// transcript before it stays for the key derivation.
client_answer_retry :: proc(c: ^Client, retry: []u8, curve: ecdh.Curve) -> bool {
	share_storage: [97]u8 // An uncompressed P-384 point.
	share: []u8

	if curve != .Invalid {
		if !ecdh.private_key_generate(&c.retry_key, curve) {
			return client_fail(c, .Protocol, "retry key")
		}

		share = share_storage[:ecdh.PUBLIC_KEY_SIZES[curve]]
		ecdh.private_key_public_bytes(&c.retry_key, share)
	}

	size, transcript_size, err := tls.quic_client_hello_retry(
		c.hello[c.hello_len:],
		c.retry_transcript[:],
		c.hello[:c.hello_len],
		retry,
		share,
		client_offered_session(c),
		time.now(),
	)

	if err != nil {
		return client_crypto_error(c, .Protocol, "hello retry", tls.quic_crypto_error(err))
	}

	c.hello_retried = true
	c.retry_transcript_len = transcript_size
	c.hello_at = c.hello_len
	c.hello_len += size
	c.initial_sent = false

	return client_initial_progress(c)
}

// Whether the ClientHello in force offered early data: a second one, sent
// after a HelloRetryRequest, never does (RFC 8446 section 4.2.10).
client_early_allowed :: proc(c: ^Client) -> bool {
	return c.early_offered && !c.hello_retried
}

// Appends extension 0x0039 and fixes the handshake and extension lengths.
client_append_quic_params :: proc(hello: []u8, n: int, params: []u8) -> (int, bool) {
	if n < 50 || len(params) > 600 || n + 4 + len(params) > len(hello) {
		return 0, false
	}

	at := 4 + 34

	if at >= n {
		return 0, false
	}

	sid := int(hello[at])
	at += 1 + sid

	if at + 2 > n {
		return 0, false
	}

	cs := int(hello[at]) << 8 | int(hello[at + 1])
	at += 2 + cs

	if at + 1 > n {
		return 0, false
	}

	comp := int(hello[at])
	at += 1 + comp

	if at + 2 > n {
		return 0, false
	}

	ext := int(hello[at]) << 8 | int(hello[at + 1])

	if at + 2 + ext != n {
		return 0, false
	}

	added := 4 + len(params)
	hello[at] = u8((ext + added) >> 8)
	hello[at + 1] = u8(ext + added)
	body := int(hello[1]) << 16 | int(hello[2]) << 8 | int(hello[3])
	body += added
	hello[1] = u8(body >> 16)
	hello[2] = u8(body >> 8)
	hello[3] = u8(body)
	hello[n] = 0
	hello[n + 1] = 57
	hello[n + 2] = u8(len(params) >> 8)
	hello[n + 3] = u8(len(params))
	copy(hello[n + 4:], params)

	return n + added, true
}

client_transport_parameters :: proc(dst, scid: []u8, local_idle_ms: u64 = 30000) -> int {
	at := 0
	live_put_limits(dst, &at, local_idle_ms, CLIENT_BIDI_STREAMS, CLIENT_UNI_STREAMS)
	live_put_param(dst, &at, 0x0f, scid)

	return at
}

client_send_initial :: proc(c: ^Client) -> bool {
	return client_initial_progress(c)
}

// RFC 9001 section 4.9.1: a client discards its Initial keys when it first
// sends a Handshake packet.
client_discard_initial :: proc(c: ^Client) -> bool {
	if c.initial_dropped {
		return true
	}

	if quic.handshake_note_handshake_packet(&c.hs, true) != .None {
		return client_fail(c, .Protocol, "drop initial")
	}

	c.initial_dropped = true
	client_retire_level(c, 0)

	return true
}

client_send_finished :: proc(c: ^Client) -> bool {
	msg, e := quic.handshake_client_finished(&c.hs)

	if e != .None {
		return client_fail(c, .Protocol, "finished")
	}

	frames: [1400]u8

	if !c.finished_started {
		if !c.initial_dropped {
			fn := handshake_ecn_write_ack(&c.handshake_ecn, 0, frames[:], &c.ack_win[0])

			if fn > 0 {
				flight := client_new_flight(c, 0, frames[:fn], true)

				if flight == nil {
					return true
				}

				if !client_transmit(c, flight) {
					return false
				}

				c.ack_dirty[0] = false
			}
		}

		c.finished_started = true
	}

	// The retained flight can contain a certificate chain. Keep servicing ACKs
	// between bounded batches; a full journal is backpressure, not data loss.
	for _ in 0 ..< 2 {
		if c.finished_at == len(msg) {
			break
		}

		fn := handshake_ecn_write_ack(&c.handshake_ecn, 1, frames[:], &c.ack_win[1])
		amount := min(900, len(msg) - c.finished_at)
		wrote := live_write_crypto(frames[fn:], u64(c.finished_at), msg[c.finished_at:c.finished_at + amount])

		if wrote <= 0 {
			return client_fail(c, .Protocol, "authentication flight")
		}

		flight := client_new_flight(c, 1, frames[:fn + wrote], false)

		if flight == nil {
			return true
		}

		if !client_transmit(c, flight) {
			return false
		}

		c.ack_dirty[1] = false
		c.finished_at += amount
	}

	if c.finished_at < len(msg) {
		return true
	}

	if !client_discard_initial(c) {
		return false
	}

	if quic.handshake_note_finished_sent(&c.hs) != .None {
		return client_fail(c, .Protocol, "finished sent")
	}

	c.finished_sent = true

	return true
}

client_new_flight :: proc(c: ^Client, level: int, frames: []u8, pad: bool) -> ^Client_Flight {
	if len(frames) > 1400 {
		return nil
	}

	for &flight in c.flights {
		if flight.used && !flight.acked {
			continue
		}

		flight = {}
		flight.used = true
		flight.level = level
		flight.pad = pad
		flight.n = copy(flight.frames[:], frames)
		return &flight
	}

	return nil
}

client_retransmit :: proc(c: ^Client) -> bool {
	return client_retransmit_due(c)
}

client_transmit :: proc(c: ^Client, flight: ^Client_Flight) -> bool {
	return client_transmit_owned(c, flight)
}

client_seal :: proc(c: ^Client, dst: []u8, flight: ^Client_Flight) -> int {
	level := quic.Encryption_Level.Initial

	if flight.level == 1 {
		level = .Handshake
	}

	if flight.level == 2 {
		level = .One_RTT
	}

	dcid := c.odcid[:c.odcid_len]

	if c.have_dcid {
		dcid = c.dcid[:c.dcid_len]
	}

	scid := c.scid[:c.scid_len]
	plain_len := flight.n
	pn := flight.pn

	if flight.level == 2 {
		header, _, err := quic.short_header_encode_v1(
			dst,
			{ destination_id = dcid, packet_number = u32(pn), packet_number_length = CLIENT_PN },
		)

		if err != .None {
			return -1
		}

		sealed, serr := quic.handshake_payload_seal(
			&c.hs,
			dst[header:],
			dst[:header],
			flight.frames[:plain_len],
			level,
			pn,
		)

		if serr != .None {
			return -1
		}

		total := header + sealed

		if quic.handshake_header_protection_apply(&c.hs, dst[:total], level, len(dcid)) != .None {
			return -1
		}

		return total
	}

	token := client_retry_token(c, flight.level)
	token_width := 0

	if flight.level == 0 {
		token_width, _ = quic.varint_size(u64(len(token)))
	}

	length_value := u64(CLIENT_PN + plain_len + 16)
	width := 1

	if length_value >= 64 {
		width = 2
	}

	header_len := 7 + len(dcid) + len(scid) + width + CLIENT_PN

	if flight.level == 0 {
		header_len += token_width + len(token)
	}

	target := 0

	if flight.pad {
		width = 2
		header_len = 7 + len(dcid) + len(scid) + token_width + len(token) + width + CLIENT_PN
		target = max(1200, header_len + flight.n + 16)
		plain_len = target - header_len - 16

		if plain_len < flight.n || plain_len > 1400 {
			return -1
		}
	}

	plain: [1400]u8
	copy(plain[:flight.n], flight.frames[:flight.n])
	kind := quic.Packet_Kind.Initial

	if flight.level == 1 {
		kind = .Handshake
	}

	hn, _, herr := quic.long_header_encode_v1(
		dst,
		{
			kind = kind,
			destination_id = dcid,
			source_id = scid,
			packet_number = u32(pn),
			packet_number_length = CLIENT_PN,
			ciphertext_length = u64(plain_len + 16),
			length_width = width,
			token_length_width = token_width,
			token = token,
		},
	)

	if herr != .None || hn != header_len {
		return -1
	}

	sealed, serr := quic.handshake_payload_seal(&c.hs, dst[hn:], dst[:hn], plain[:plain_len], level, pn)

	if serr != .None || sealed != plain_len + 16 {
		return -1
	}

	total := hn + sealed

	if target > 0 && total != target {
		return -1
	}

	if quic.handshake_header_protection_apply(&c.hs, dst[:total], level, len(dcid)) != .None {
		return -1
	}

	return total
}

client_ingest :: proc(c: ^Client, datagram: []u8) -> bool {
	if c.adopted && quic.observe_unrouted_reset(&c.transport, datagram) {
		return client_reset_terminal(c)
	}

	at := 0
	first_destination: []u8

	for at < len(datagram) && !c.dead {
		view, consumed, err := quic.packet_decode_v1(datagram[at:], c.scid_len)

		if err != .None || consumed <= 0 {
			// Structural failures are unauthenticated UDP, including truncated
			// Retry. Discard without changing a live authenticated connection.
			return true
		}

		if at == 0 {
			first_destination = view.invariant.destination_id
		} else if string(view.invariant.destination_id) != string(first_destination) {
			at += consumed
			continue
		}

		packet := datagram[at:][:consumed]
		at += consumed

		if view.kind == .Version_Negotiation {
			if !client_receive_version_negotiation(c, view) {
				return false
			}

			continue
		}

		if view.kind == .Retry {
			if !client_receive_retry(c, packet, view) {
				return false
			}

			continue
		}

		if view.kind != .Version_Negotiation {
			if c.adopted {
				if !quic.accepts_destination_id(&c.transport, view.invariant.destination_id) {
					continue
				}

			} else if string(view.invariant.destination_id) != string(c.scid[:c.scid_len]) {
				continue
			}
		}

		if (view.kind == .Initial || view.kind == .Handshake) &&
		   (c.hs.have_largest[0] || c.accepted) &&
		   string(view.invariant.source_id) != string(c.dcid[:c.dcid_len]) {
			continue
		}

		// After adoption the transport still takes Handshake packets until
		// those keys are discarded: a server that rejects the client's
		// Finished or certificate says so at that level, and the request
		// must not wait out its deadline for it.
		if c.adopted &&
		   view.kind != .One_RTT &&
		   !(view.kind == .Handshake && !c.transport.hs.handshake_discarded) {
			continue
		}

		switch view.kind {
		case .Initial:
			if len(view.token) > 0 {
				continue
			}

			// Initial keys are discarded once a Handshake packet has been
			// sent (RFC 9001 section 4.9.1). They are derivable by anyone
			// who saw the first datagram, and must not let a forged close or
			// error end a handshake that has moved on.
			if c.initial_dropped {
				continue
			}

			if !client_open(c, packet, 0, 0) {
				return false
			}

			if c.hs.have_handshake && c.held_n > 0 {
				held := c.held_n
				c.held_n = 0

				if !client_open(c, c.held[:held], 1, 0) {
					return false
				}
			}
		case .Handshake:
			if c.adopted {
				from := c.incoming_peer

				if from.address == nil {
					from = c.peer
				}

				// Anything but a close is the transport's own business, and a
				// packet it cannot use at this level is simply dropped.
				_ = quic.ingest_from_ecn(
					&c.transport,
					transport_now(),
					from,
					packet,
					c.incoming_metadata.ecn,
					c.incoming_metadata.ecn_valid,
				)

				if c.transport.phase == .Draining || c.transport.phase == .Closed {
					return client_peer_closed(c)
				}

				continue
			}

			if !c.hs.have_handshake {
				if c.held_n == 0 && len(packet) <= len(c.held) {
					c.held_n = copy(c.held[:], packet)
				}

				continue
			}

			if !client_open(c, packet, 1, 0) {
				return false
			}
		case .One_RTT:
			if !c.finished_sent {
				if !client_hold_application(c, packet) {
					return false
				}

				continue
			}

			if !client_adopt(c) {
				return false
			}

			from := c.incoming_peer

			if from.address == nil {
				from = c.peer
			}

			e := quic.ingest_from_ecn(
				&c.transport,
				transport_now(),
				from,
				packet,
				c.incoming_metadata.ecn,
				c.incoming_metadata.ecn_valid,
			)

			if e != .None && e != .Discarded {
				if e == .Stateless_Reset {
					return client_reset_terminal(c)
				}

				return client_fail(c, .Protocol, "application packet")
			}

			// A datagram whose packets were partly discarded may still have
			// carried an ACK of the request.
			client_request_acknowledged_note(c)

			// Only a packet the transport authenticated is a sign of life.
			if e == .None {
				c.datagrams_in += 1
			}

			if !client_application_receive(c) {
				return false
			}

			if c.transport.phase == .Draining || c.transport.phase == .Closed {
				return client_peer_closed(c)
			}
		case .Zero_RTT:
			// Servers have no 0-RTT send direction. No receive secret exists,
			// so an unauthenticated datagram cannot terminate this connection.
			continue
		case .Retry, .Version_Negotiation:
			return client_fail(c, .Protocol, "retry")
		}
	}

	if !c.ingest_batch {
		client_drive(c)
	}

	return !c.dead
}

client_open :: proc(c: ^Client, packet: []u8, level, dcid_len: int) -> bool {
	local: [4096]u8

	if len(packet) > len(local) {
		return true
	}

	copy(local[:len(packet)], packet)
	qlevel := quic.Encryption_Level.Initial

	if level == 1 {
		qlevel = .Handshake
	}

	if level == 2 {
		qlevel = .One_RTT
	}

	if quic.handshake_header_protection_remove(&c.hs, local[:len(packet)], qlevel, dcid_len) != .None {
		return true
	}

	pn_offset := 0
	pn_len := 0

	if level == 2 {
		pn_offset = 1 + dcid_len

		if pn_offset >= len(packet) {
			return true
		}

		pn_len = int(local[0] & 3) + 1
	} else {
		opened, _, oerr := quic.packet_decode_v1(local[:len(packet)], c.scid_len)

		if oerr != .None {
			return true
		}

		fields, ferr := quic.unprotected_fields_decode(opened, local[:len(packet)])

		if ferr != .None {
			return true
		}

		pn_offset = opened.packet_number_offset
		pn_len = fields.packet_number_length
	}

	if pn_offset + pn_len > len(packet) {
		return true
	}

	truncated: u64

	for b in local[pn_offset:pn_offset + pn_len] {
		truncated = (truncated << 8) | u64(b)
	}

	full, rerr := quic.handshake_reconstruct_pn(&c.hs, qlevel, truncated, pn_len * 8)

	if rerr != .None {
		return true
	}

	plain: [4096]u8
	n, perr := quic.handshake_payload_open(
		&c.hs,
		plain[:],
		local[:pn_offset + pn_len],
		local[pn_offset + pn_len:len(packet)],
		qlevel,
		full,
	)

	if perr == .Invalid_Header {
		return client_handshake_error(c, { error_code = 0x0a })
	}

	if perr != .None {
		return true
	}

	reserved_mask: u8 = 0x0c

	if level == 2 {
		reserved_mask = 0x18
	}

	if local[0] & reserved_mask != 0 {
		return client_handshake_error(c, { error_code = 0x0a })
	}

	check := handshake_frames_validate(plain[:n], level, c.next_pn[level], &c.hs.crypto[level])

	if check.error_code != 0 {
		if level == 0 {
			return true
		}

		return client_handshake_error(c, check)
	}

	if check.close {
		return client_handshake_peer_close(c, check.close_payload)
	}

	// CID selection is a consequence of successful packet authentication.
	// A forged Initial must not redirect subsequent client flights.
	if level == 0 && !c.hs.have_largest[0] {
		authenticated, _, decode_error := quic.packet_decode_v1(local[:len(packet)], c.scid_len)

		if decode_error != .None {
			return true
		}

		c.dcid_len = copy(c.dcid[:], authenticated.invariant.source_id)
		c.have_dcid = true

		if c.early_started {
			if quic.early_update_peer_id(&c.transport, c.dcid[:c.dcid_len]) != .None {
				return client_fail(c, .Protocol, "early authenticated cid")
			}
		}
	}

	quic.handshake_note_authenticated_pn(&c.hs, qlevel, full)
	handshake_ecn_receive(&c.handshake_ecn, level, full, c.incoming_metadata)
	client_note_ack(c, level, full, check.eliciting)
	quic.idle_received(&c.idle, transport_now())

	if c.early_started {
		quic.idle_received(&c.transport.idle, transport_now())
	}

	return client_frames(c, level, plain[:n], true)
}

client_note_ack :: proc(c: ^Client, level: int, pn: u64, eliciting: bool = true) {
	w := &c.ack_win[level]

	if !w.have {
		w.have = true
		w.base = pn
		w.bits = 1
	} else if pn >= w.base && pn < w.base + 64 {
		w.bits |= u64(1) << uint(pn - w.base)
	} else if pn >= w.base + 64 {
		w.base = pn
		w.bits = 1
	}

	if eliciting {
		c.ack_dirty[level] = true
	}
}

client_frames :: proc(c: ^Client, level: int, plain: []u8, admitted: bool = false) -> bool {
	if !admitted {
		check := handshake_frames_validate(plain, level, c.next_pn[level], &c.hs.crypto[level])

		if check.error_code != 0 {
			if level == 0 {
				return true
			}

			return client_handshake_error(c, check)
		}

		if check.close {
			return client_handshake_peer_close(c, check.close_payload)
		}
	}

	at := 0

	for at < len(plain) {
		id, n, error := quic.varint_decode(plain[at:])

		if error != .None {
			return client_handshake_error(c, { error_code = 7 })
		}

		at += n

		switch id {
		case 0, 1:
		case 2, 3:
			if !client_take_ack(c, level, plain[at:], id == 3, &at) {
				return false
			}
		case 6:
			offset, ok := live_read_var(plain, &at)
			length, good := live_read_var(plain, &at)

			if !ok || !good || length > u64(len(plain) - at) {
				return client_handshake_error(c, { error_code = 7, frame_type = 6 })
			}

			// A level whose flow ended (the ServerHello was taken, the
			// Handshake flight authenticated) takes no data past that end
			// (RFC 9001 section 4.1.3). Anyone who saw the client's first
			// datagram can forge an Initial, so such an Initial packet is
			// dropped, as other invalid Initial packets are; a Handshake one
			// is a PROTOCOL_VIOLATION.
			if level == 0 && c.accepted && offset + length > u64(c.server_hello_at + c.server_hello_len) {
				return true
			}

			if level == 1 && c.authed && offset + length > u64(c.server_flight_len) {
				return client_handshake_error(c, { error_code = 0x0a, frame_type = 6 })
			}

			if length > 0 {
				result := quic.handshake_ingest_crypto(&c.hs, client_level(level), offset, plain[at:at + int(length)])

				if result != .None && result != .Discarded {
					return client_handshake_error(c, { error_code = 1, frame_type = 6 })
				}
			}

			at += int(length)
		case 0x1c:
			return client_handshake_peer_close(c, plain[at:])
		case:
			return client_handshake_error(c, { error_code = 1, frame_type = id })
		}
	}

	client_progress(c)

	return !c.dead
}

client_handshake_peer_close :: proc(c: ^Client, src: []u8) -> bool {
	at := 0
	code, _ := live_read_var(src, &at)
	note: [32]u8

	// CONNECTION_REFUSED (RFC 9000 section 20.1): the server takes no new
	// connection. Nothing was processed, and it is no fault of the protocol.
	if code == 0x02 {
		return client_fail(c, .Network, "refused")
	}

	return client_fail(c, .Protocol, fmt.bprintf(note[:], "peer close %d", code))
}

client_level :: proc(level: int) -> quic.Encryption_Level {
	if level == 0 {
		return .Initial
	}

	if level == 1 {
		return .Handshake
	}

	return .One_RTT
}

client_take_ack :: proc(c: ^Client, level: int, src: []u8, has_ecn: bool, at: ^int) -> bool {
	ack, used, valid := handshake_ack_decode(src, has_ecn)

	if !valid {
		return client_handshake_error(c, { error_code = 7, frame_type = 2 })
	}

	if ack.largest >= c.next_pn[level] {
		return client_handshake_error(c, { error_code = 0x0a, frame_type = 2 })
	}

	_ = handshake_ecn_ack(&c.handshake_ecn, level, ack, has_ecn)
	cursor: Handshake_ACK_Cursor

	for {
		interval, ok := handshake_ack_next(ack, &cursor)

		if !ok {
			break
		}

		client_retire_range(c, level, interval[0], interval[1])
	}

	at^ += used

	return true
}

client_retire_range :: proc(c: ^Client, level: int, lo, hi: u64) {
	client_ack_flights(c, level, lo, hi)
}

client_retire_level :: proc(c: ^Client, level: int) {
	for &flight in c.flights {
		if flight.used && flight.level == level {
			flight.acked = true
		}
	}
}

client_stream :: proc(c: ^Client, id: u64) -> ^Client_Stream {
	// A retired exchange gives its slot back when its stream finished, or was
	// discarded: what still arrives for it is drained without a slot. A
	// discarded stream of the server (grease, an unknown type) keeps its slot
	// until it ends, so that later octets are not read as a new stream.
	for &slot in c.streams {
		if !slot.used { continue }
		if slot.cancel_pending { continue }
		if slot.qpack_waiting { continue }
		if slot.id == c.want_id { continue }
		if client_connect_find(c, slot.id) != nil { continue }

		if slot.id & 2 == 0 && (slot.fin || slot.discard) || slot.id & 2 != 0 && slot.fin && slot.discard {
			slot = {}
		}
	}

	for &stream in c.streams {
		if stream.used && stream.id == id {
			return &stream
		}
	}

	for &stream in c.streams {
		if stream.used {
			continue
		}

		stream = {}
		stream.used = true
		stream.id = id
		return &stream
	}

	return nil
}

client_progress :: proc(c: ^Client) {
	if c.dead || c.authed {
		return
	}

	keys_before: quic.Handshake
	defer crypto.zero_explicit(&keys_before, size_of(keys_before))

	if !c.accepted {
		stream, err := quic.handshake_crypto_bytes(&c.hs, .Initial)

		if err != .None || len(stream) < c.server_hello_at + 4 {
			return
		}

		bytes := stream[c.server_hello_at:]
		msg := client_message_len(bytes)

		if msg <= 0 {
			return
		}

		// A HelloRetryRequest is answered once, with a second ClientHello;
		// the ServerHello follows it on the same level (RFC 8446 section
		// 4.1.4). A second one fails the ServerHello's decode below.
		if !c.hello_retried {
			retry, curve, rerr := tls.quic_hello_retry(c.hello[:c.hello_len], bytes[:msg])

			if rerr != nil {
				client_crypto_error(c, .Protocol, "hello retry", tls.quic_crypto_error(rerr))
				return
			}

			if retry {
				if !client_answer_retry(c, bytes[:msg], curve) {
					return
				}

				c.server_hello_at += msg
				bytes = bytes[msg:]
				msg = client_message_len(bytes)

				if len(bytes) < 4 || msg <= 0 {
					return
				}
			}
		}

		// The Initial level carries the ServerHello alone: bytes after it
		// extend a flow that ends there (RFC 9001 section 4.1.3, and RFC
		// 8446 section 5.1: a message must not span a key change).
		if len(bytes) > msg {
			client_handshake_error(c, { error_code = 0x0a, frame_type = 6 })
			return
		}

		retry_transcript := c.retry_transcript[:c.retry_transcript_len]
		sh, serr := tls.server_hello_decode(bytes[:msg], c.have_session, retry_transcript)

		if serr != nil {
			client_crypto_error(c, .Protocol, "server hello", tls.quic_crypto_error(serr))
			return
		}

		shared: [32]u8
		defer crypto.zero_explicit(&shared, size_of(shared))
		wide: [48]u8
		defer crypto.zero_explicit(&wide, size_of(wide))
		retry := tls.Quic_Hello_Retry{ transcript = retry_transcript }

		if ecdh.curve(&c.retry_key) == .Invalid {
			x25519.scalarmult(shared[:], c.private_key[:], sh.x25519_public_key[:])
		} else {
			// The share of the group the retry asked for. A point that is
			// not on its curve is refused (RFC 8446 section 4.2.8.2).
			curve := ecdh.curve(&c.retry_key)
			secret := wide[:ecdh.SHARED_SECRET_SIZES[curve]]
			peer: ecdh.Public_Key
			defer ecdh.public_key_clear(&peer)

			if !ecdh.public_key_set_bytes(&peer, curve, sh.key_share[:sh.key_share_size]) ||
			   !ecdh.ecdh(&c.retry_key, &peer, secret) {
				client_crypto_error(c, .Protocol, "key share", 0x100 + 47) // illegal_parameter
				return
			}

			retry.shared_secret = secret
		}

		c.server_hello_len = copy(c.server_hello[:], bytes[:msg])
		// A refusal discards every key of c.hs; the close that reports it is
		// sealed with the keys held before the call.
		keys_before = c.hs
		qerr := quic.handshake_accept_client_hello(
			&c.hs,
			shared,
			c.hello[c.hello_at:c.hello_len],
			c.server_hello[:c.server_hello_len],
			c.params[:c.params_len],
			client_offered_session(c),
			client_early_allowed(c),
			retry,
		)

		if qerr != nil {
			c.hs = keys_before
			client_crypto_error(c, .Protocol, "accept", tls.quic_crypto_error(qerr))
			quic.handshake_fail(&c.hs)
			return
		}

		c.accepted = true
	}

	bytes, err := quic.handshake_crypto_bytes(&c.hs, .Handshake)

	if err != .None {
		return
	}

	complete, trailing := client_four_messages(bytes)

	if trailing {
		client_handshake_error(c, { error_code = 0x0a, frame_type = 6 })
		return
	}

	if !complete {
		return
	}

	peer, pok, well_formed := client_ee_params(bytes)

	if !pok {
		// EncryptedExtensions without quic_transport_parameters is
		// missing_extension (RFC 9001 section 8.2); a malformed one is
		// decode_error.
		code: u64 = 0x100 + 109 if well_formed else 0x100 + 50
		client_crypto_error(c, .Protocol, "peer params", code)
		return
	}

	if !client_check_peer_params(c, peer) {
		return
	}

	c.early_parameters_n = copy(c.early_parameters[:], peer)
	keys_before = c.hs
	qerr := quic.handshake_authenticate_server(
		&c.hs,
		c.hello[c.hello_at:c.hello_len],
		c.server_hello[:c.server_hello_len],
		bytes,
		c.name,
		c.roots,
		time.now(),
		peer,
		c.client_certificates[:c.client_certificate_count],
		context.allocator,
		c.get_client_certificate,
		c.get_client_certificate_user,
		client_offered_session(c),
		client_early_allowed(c),
	)

	if qerr != nil {
		kind := Client_Error.Protocol

		// What the TLS package reports for a peer whose certificate chain,
		// name or proof of possession did not verify.
		if alert, protocol := qerr.(tls.Protocol_Error); protocol {
			#partial switch alert {
			case .Bad_Certificate,
			     .Unsupported_Certificate,
			     .Certificate_Revoked,
			     .Certificate_Expired,
			     .Certificate_Unknown,
			     .Unknown_Ca,
			     .Certificate_Required:
				kind = .Certificate
			}
		}

		c.hs = keys_before
		client_crypto_error(c, kind, "authenticate", tls.quic_crypto_error(qerr))
		quic.handshake_fail(&c.hs)
		return
	}

	c.authed = true
	c.server_flight_len = len(bytes)
	c.handshakes += 1
}

client_message_len :: proc(src: []u8) -> int {
	if len(src) < 4 {
		return 0
	}

	n := int(src[1]) << 16 | int(src[2]) << 8 | int(src[3])

	if n < 0 || 4 + n > len(src) {
		return 0
	}

	return 4 + n
}

// Whether src holds the server's whole Handshake flight: complete
// EE/[CertificateRequest]/Certificate/Verify/Finished, or EE/Finished when
// resumed. trailing: bytes follow its Finished, which RFC 9001 section 4.1.3
// makes a PROTOCOL_VIOLATION.
client_four_messages :: proc(src: []u8) -> (complete: bool, trailing: bool) {
	at := 0
	count := 0

	for at < len(src) {
		n := client_message_len(src[at:])

		if n <= 0 {
			return false, false
		}

		last := src[at]
		at += n
		count += 1

		if last == 20 {
			return count == 2 || count == 4 || count == 5, at < len(src)
		}

		if count > 5 {
			return false, false
		}
	}

	return false, false
}

// The quic_transport_parameters of the EncryptedExtensions that src starts
// with. well_formed: the message parsed, so a false found means the extension
// is missing.
client_ee_params :: proc(src: []u8) -> (params: []u8, found: bool, well_formed: bool) {
	n := client_message_len(src)

	if n < 6 || src[0] != 8 {
		return nil, false, false
	}

	ext := int(src[4]) << 8 | int(src[5])

	if 6 + ext != n {
		return nil, false, false
	}

	at := 6

	for at + 4 <= n {
		kind := int(src[at]) << 8 | int(src[at + 1])
		size := int(src[at + 2]) << 8 | int(src[at + 3])
		at += 4

		if at + size > n {
			return nil, false, false
		}

		if kind == 57 {
			return src[at:at + size], true, true
		}

		at += size
	}

	return nil, false, at == n
}

// Ends a handshake that TLS refused and tells the server why: CRYPTO_ERROR,
// 0x0100 plus the TLS alert (RFC 9001 section 4.8), in a CONNECTION_CLOSE at
// the highest level the client has keys for.
client_crypto_error :: proc(c: ^Client, err: Client_Error, reason: string, code: u64) -> bool {
	client_send_close(c, code, 0x06)

	return client_fail(c, err, reason)
}

client_check_peer_params :: proc(c: ^Client, src: []u8) -> bool {
	params_context := quic.Transport_Parameter_Context {
		sender                  = .Server,
		initial_source_id       = c.dcid[:c.dcid_len],
		original_destination_id = c.odcid[:c.odcid_len],
		retry_used              = c.retry.accepted,
		retry_source_id         = c.retry.source_id[:c.retry.source_id_len],
	}

	validation := quic.transport_parameters_validate(src, params_context)

	if validation != .None {
		return client_parameter_error(c, validation)
	}

	// The parameters of this handshake replace what a session remembered for
	// early data: one the server now leaves out takes its protocol default,
	// not the remembered value.
	c.peer_data = 0
	c.peer_bidi = 0
	c.peer_bidi_local = 0
	c.peer_uni = 0
	c.peer_bidi_n = 0
	c.peer_uni_n = 0
	c.peer_active_cid = 2

	at := 0
	saw_scid := false

	for at < len(src) {
		id, ok := live_read_var(src, &at)
		length, lok := live_read_var(src, &at)

		if !ok || !lok || at + int(length) > len(src) {
			return client_fail(c, .Protocol, "param")
		}

		value := src[at:at + int(length)]
		at += int(length)
		integer, n, err := quic.varint_decode(value)
		whole := err == .None && n == len(value)

		switch id {
		case 0x01:
			c.peer_idle_ms = integer
			_ = quic.idle_configure(&c.idle, c.idle.local_ms, integer, transport_now())
		case 0x0b:
			c.peer_ack_delay_ms = integer
		case 0x0a:
			if whole {
				c.peer_ack_delay_exponent = integer
			}
		case 0x00:
			if len(value) != c.odcid_len || string(value) != string(c.odcid[:c.odcid_len]) {
				return client_fail(c, .Protocol, "odcid")
			}

			c.saw_odcid = true
		case 0x10:
			if !client_retry_peer_parameter(c, value) {
				return false
			}
		case 0x02:
			if len(value) != 16 {
				return client_fail(c, .Protocol, "reset token")
			}

			copy(c.peer_reset_token[:], value)
			c.have_peer_reset_token = true
		case 0x0c:
			if len(value) != 0 {
				return client_fail(c, .Protocol, "disable migration")
			}

			c.peer_disables_migration = true
		case 0x0d:
			size := int(value[24])
			c.peer_preferred_cid_len = copy(c.peer_preferred_cid[:], value[25:25 + size])
			copy(c.peer_preferred_token[:], value[25 + size:41 + size])
		case 0x0e:
			if !whole || integer < 2 {
				return client_fail(c, .Protocol, "active cid limit")
			}

			c.peer_active_cid = integer
		case 0x04:
			if whole {
				c.peer_data = integer
			}
		case 0x05:
			if whole {
				c.peer_bidi_local = integer
			}
		case 0x06:
			if whole {
				c.peer_bidi = integer
			}
		case 0x07:
			if whole {
				c.peer_uni = integer
			}
		case 0x08:
			if whole {
				c.peer_bidi_n = integer
			}
		case 0x09:
			if whole {
				c.peer_uni_n = integer
			}
		case 0x0f:
			if len(value) != c.dcid_len || string(value) != string(c.dcid[:c.dcid_len]) {
				return client_fail(c, .Protocol, "server scid")
			}

			saw_scid = true
		}
	}

	if c.retry.accepted && !c.retry.saw_parameter {
		return client_fail(c, .Protocol, "missing retry source id")
	}

	if !c.saw_odcid {
		return client_fail(c, .Protocol, "missing odcid")
	}

	if !saw_scid {
		return client_fail(c, .Protocol, "missing scid")
	}

	return true
}

// Stable caller-owned handle. All operations, including ordinary pool requests,
// are serialized. Closing a pool safely detaches its live handles before free.
Client_Connect :: struct {
	stream:          Connect_Stream,
	owner:           ^Client,
	status:          int,
	ready:           bool,
	error:           Client_Error,
	headers:         [64]Field,
	storage:         [8192]u8,
	header_count:    int,
	wire:            [8192]u8,
	wire_n, wire_at: int,
	// pool_connect_begin: the lane has not reached the point where the
	// stream opens. request is borrowed until then.
	opening:         bool,
	request:         Client_Request,
	// The lane the tunnel holds (pool_admit with a holder), released when
	// the tunnel leaves the lane.
	slot:            ^Pool_Slot,
	holder:          rawptr,
}

client_has_tunnels :: proc(c: ^Client) -> bool {
	if c != nil {
		for t in c.tunnels {
			if t != nil {
				return true
			}
		}
	}

	return false
}

client_tunnels_full :: proc(c: ^Client) -> bool {
	for t in c.tunnels {
		if t == nil {
			return false
		}
	}

	return true
}

client_connect_find :: proc(c: ^Client, id: u64) -> ^Client_Connect {
	for t in c.tunnels {
		if t != nil && t.stream.id == id {
			return t
		}
	}

	return nil
}

// Detaches every tunnel from a lane that ends. failure, unless None, becomes
// each tunnel's error, which client_connect_poll reports from then on. keep:
// the peer closed the connection cleanly, and a tunnel it answered keeps what
// it received for connect_read (its data, then End when the peer's FIN came)
// instead of being cancelled.
extended_client_detach :: proc(c: ^Client, failure := Client_Error.None, keep := false) {
	for &t in c.tunnels {
		if t != nil {
			kept :=
				keep &&
				t.ready &&
				t.stream.accepted &&
				!t.stream.cancelled &&
				!t.stream.failed &&
				(t.stream.input_n > 0 || t.stream.remote_fin)
			if !kept {
				t.stream.cancelled = true
			}

			if failure != .None {
				_ = client_connect_record_failure(t, failure)
			}

			t.stream.transport = nil
			t.owner = nil
			client_connect_release(t)
			t = nil
		}
	}
}

// A tunnel its lane's clean close detached with data or its peer's FIN still
// to read: client_connect_poll and client_connect_step report nothing until
// connect_read has handed over the data and the End.
client_connect_draining :: proc(t: ^Client_Connect) -> bool {
	return(
		t.owner == nil &&
		t.error == .Peer_Closed &&
		t.ready &&
		!t.stream.cancelled &&
		!t.stream.failed &&
		(t.stream.input_n > 0 || t.stream.remote_fin && !t.stream.end_read) \
	)
}

// Gives back the tunnel's hold on its lane.
client_connect_release :: proc(t: ^Client_Connect) {
	if t.slot != nil && t.holder != nil && t.slot.holder == t.holder && t.slot.holds > 0 {
		t.slot.holds -= 1
		if t.slot.holds == 0 {
			t.slot.holder = nil
		}
	}

	t.slot = nil
	t.holder = nil
	t.opening = false
	t.request = {}
}

client_connect_abort :: proc(t: ^Client_Connect) {
	if t == nil {
		return
	}

	connect_reset(&t.stream)
	client_connect_detach(t)
}

client_connect_step :: proc(t: ^Client_Connect, deadline: time.Time) -> Client_Error {
	if t != nil && client_connect_draining(t) {
		return .None
	}

	if t == nil || t.owner == nil {
		return .Cancelled
	}

	until := deadline_tick(deadline)

	if tick_passed(until) {
		connect_reset(&t.stream)
		return .Deadline
	}

	c := t.owner
	client_connect_lane_timer(c)
	alive := client_pump(c)

	// A clean close this pass took in left the tunnel what it received. The
	// pass reports such a close as a success when the lane keeps a response
	// (client_peer_closed), and as its end otherwise.
	if client_connect_draining(t) {
		return .None
	}

	if !alive {
		return c.err
	}

	if tick_passed(until) {
		connect_reset(&t.stream)
		return .Deadline
	}

	// What refused the tunnel is reported before the reset it caused: an open
	// turned away by GOAWAY is Request_Rejected, which is safe to retry.
	if t.error != .None && t.stream.cancelled {
		return t.error
	}

	if t.stream.cancelled {
		return .Cancelled
	}

	if t.stream.failed {
		return .Protocol
	}

	return t.error
}

client_connect_finish :: proc(t: ^Client_Connect, deadline: time.Time) -> Client_Error {
	if t == nil || t.owner == nil {
		return .Cancelled
	}

	_ = connect_finish(&t.stream)

	for !t.stream.fin_sent {
		if e := client_connect_step(t, deadline); e != .None {
			client_connect_abort(t)
			return e
		}
	}

	return .None
}

extended_client_pump :: proc(c: ^Client) -> bool {
	for t in c.tunnels {
		if t == nil || t.opening {
			continue
		}

		if t.stream.cancelled {
			continue
		}

		if t.wire_at < t.wire_n {
			n, e := conn_write_connect(&t.stream, t.wire[t.wire_at:t.wire_n])
			t.wire_at += n

			if e == .Failed {
				t.stream.failed = true
				continue
			}
		}

		if t.wire_at == t.wire_n && !connect_flush(&t.stream) {
			t.stream.failed = true
		}
	}

	return true
}

// Header writes are already framed, so do not wrap them in DATA.
conn_write_connect :: proc(s: ^Connect_Stream, src: []u8) -> (int, Connect_IO_Status) {
	// A peer window with less than this chunk left is a wait, not a failure.
	n, e := bounded_stream_write(s.transport, s.id, src[:min(len(src), quic.CONNECTION_STREAM_BYTES)], false)

	if stream_write_wait(e) {
		return n, .Pending
	}

	if e != .None {
		return n, .Failed
	}

	return n, .None
}

extended_client_receive :: proc(c: ^Client, s: ^Client_Stream) -> (bool, bool) {
	t := client_connect_find(c, s.id)

	if t == nil {
		return false, true
	}

	if s.n > 0 || s.fin {
		t.stream.peer_known = true
	}

	s.connect_backpressure = false

	if quic.receive_reset(&c.transport, s.id) {
		if code, ok := quic.receive_reset_error(&c.transport, s.id); ok {
			s.reset_code = code
			t.stream.reset_code = code
		}

		t.stream.cancelled = true
		s.discard = true
		return true, true
	}

	for s.parsed < s.n {
		if t.ready && t.stream.accepted {
			blocked, ok := connect_parse_tunnel(&t.stream, s.buf[:s.n], &s.parsed)
			s.connect_backpressure = blocked

			if !ok {
				return true, client_fail_code(c, .Protocol, "tunnel frame", .H3_Frame_Error)
			}

			// A stream that ends cleanly inside a frame, or inside a frame
			// header, carries a truncated frame: a connection error of type
			// H3_FRAME_ERROR (RFC 9114 section 7.1).
			if s.fin && (s.parsed == s.n || !blocked) {
				if t.stream.frame_remaining != 0 || s.parsed != s.n {
					return true, client_fail_code(c, .Protocol, "truncated frame", .H3_Frame_Error)
				}

				t.stream.remote_fin = true
			}

			return true, true
		}

		// The header first: a frame whose payload does not fit the stream
		// buffer after it would wait for input for ever, and the full buffer
		// would end the connection. A CONNECT response has no gather buffer
		// (client_parse_response gathers a large response head), so a frame
		// over what the buffer holds is over this client's own size cap: the
		// tunnel's failure, as a frame over the cap below is.
		kind, length, header, header_error := normal_frame_header(s.buf[s.parsed:s.n])

		if header_error == .Need_Input {
			if s.fin {
				return true, client_fail_code(c, .Protocol, "truncated frame", .H3_Frame_Error)
			}

			return true, true
		}

		if header_error != nil {
			return true, client_fail_code(c, .Protocol, "tunnel frame", error_code_or(header_error, .Connection, .H3_Frame_Error))
		}

		// This client never sends MAX_PUSH_ID, so every push ID is above the
		// limit: a promise is a connection error (RFC 9114 section 7.2.5),
		// decided on its type before a payload that may never fit is read.
		if kind == FRAME_PUSH_PROMISE {
			return true, client_fail_code(c, .Protocol, "push promise", .H3_Id_Error)
		}

		if !frame_reserved(kind) && length > u64(len(s.buf) - header) {
			t.stream.failed = true
			connect_reset(&t.stream)
			// What is left of the stream is drained, not parsed.
			s.discard = true
			s.parsed = s.n
			return true, true
		}

		frame, used, e, e_scope := frame_decode(s.buf[s.parsed:s.n], 8192)

		if e == .Need_Input {
			if s.fin {
				return true, client_fail_code(c, .Protocol, "truncated frame", .H3_Frame_Error)
			}

			return true, true
		}

		// A fault the RFC puts on the connection ends it here as on any other
		// response stream; only a stream's own fault resets just the tunnel.
		// A frame over this client's own size cap is the tunnel's failure,
		// whatever scope the decoder stamps on its limits.
		if e != nil {
			if e_scope == .Connection && e != .Limit_Exceeded && e != .Destination_Undersized {
				return true, client_fail_code(c, .Protocol, "tunnel frame", error_code_or(e, e_scope, .H3_Frame_Error))
			}

			t.stream.failed = true
			connect_reset(&t.stream)
			// What is left of the stream is drained, not parsed.
			s.discard = true
			s.parsed = s.n
			return true, true
		}

		trial := s.message

		if e, e_scope = stream_frame(&trial, .Server, frame.type); e != nil {
			if e_scope == .Connection {
				return true, client_fail_code(c, .Protocol, "tunnel sequence", error_code_or(e, e_scope, .H3_Frame_Unexpected))
			}

			t.stream.failed = true
			connect_reset(&t.stream)
			// What is left of the stream is drained, not parsed.
			s.discard = true
			s.parsed = s.n
			return true, true
		}

		switch frame.type {
		case FRAME_HEADERS:
			if t.ready {
				t.stream.failed = true
				connect_reset(&t.stream)
				// What is left of the stream is drained, not parsed.
				s.discard = true
				s.parsed = s.n
				return true, true
			}

			if !qpack_out_room(&c.decoder_out, 16) {
				s.qpack_waiting = true
				return true, true
			}

			count, _, _, ack, he, he_scope := headers_decode(
				&c.dec,
				s.id,
				frame.payload,
				t.headers[:],
				t.storage[:],
				.Response,
				true,
			)

			if he == .Blocked {
				s.qpack_waiting = true
				return true, true
			}

			s.qpack_waiting = false

			// A section that was decoded is acknowledged even when its fields
			// are then refused; one that was not is cancelled.
			if ack {
				if qe := qpack_ack_section(&c.qpack, &c.decoder_out, s.id); qe != nil {
					return true, false
				}
			}

			if he != nil {
				if he_scope == .Connection && he != .Limit_Exceeded && he != .Destination_Undersized {
					return true, client_fail_code(
						c,
						.Protocol,
						"tunnel compression",
						error_code_or(he, he_scope, .Qpack_Decompression_Failed),
					)
				}

				t.stream.failed = true
				connect_reset(&t.stream)
				// What is left of the stream is drained, not parsed.
				s.discard = true
				s.parsed = s.n
				s.cancel_pending = !ack
				_ = client_cancel_sections(c)
				return true, true
			}

			status := 0

			for field in t.headers[:count] {
				if field.name == ":status" {
					for b in field.value {
						status = status * 10 + int(b - '0')
					}
				}
			}

			if status == 101 {
				t.stream.failed = true
				connect_reset(&t.stream)
				s.discard = true
				s.parsed = s.n
				return true, true
			}

			// A 2xx answer to CONNECT turns the stream into the tunnel: a
			// client MUST ignore any Content-Length or Transfer-Encoding it
			// carries (RFC 9110 section 9.3.6), so neither fails the tunnel.

			if status >= 200 {
				t.status = status
				t.header_count = count
				t.ready = true
				t.stream.accepted = status < 300
				trial.tunnel = status < 300

				if status >= 300 {
					t.error = .Protocol
				}
			}
		case FRAME_DATA:
			if !t.ready || !t.stream.accepted {
				t.stream.failed = true
				connect_reset(&t.stream)
				// What is left of the stream is drained, not parsed.
				s.discard = true
				s.parsed = s.n
				return true, true
			}

			if !connect_receive(&t.stream, frame.payload) {
				s.connect_backpressure = true
				return true, true
			}
		}

		s.message = trial
		s.parsed += used
	}

	if s.fin {
		if t.stream.frame_remaining != 0 {
			return true, client_fail_code(c, .Protocol, "truncated frame", .H3_Frame_Error)
		}

		t.stream.remote_fin = true

		// A stream that ended before it answered is the tunnel's failure.
		if !t.ready {
			t.stream.failed = true
		}
	}

	return true, true
}

pool_connect_open :: proc(
	pool: ^Pool,
	address: net.Endpoint,
	name: string,
	request: Client_Request,
	roots: []^x509.Certificate,
	deadline: time.Time,
	tunnel: ^Client_Connect,
) -> Client_Error {
	if pool == nil || pool.config.nonblocking || tunnel == nil || tunnel.owner != nil {
		return .Invalid_Request
	}

	fields: [64]Field
	count, checked := pool_connect_check(address, name, request, deadline, fields[:])

	if checked != .None {
		return checked
	}

	slot, reuse, admit_error := pool_admit(pool, address, name, request, roots, deadline, true)

	if admit_error != .None {
		return admit_error
	}

	context.allocator = pool_allocator(pool)
	c := slot.client

	if !reuse {
		open_request := Client_Request {
			qpack                = request.qpack,
			ecn                  = request.ecn,
			cancel               = request.cancel,
			cancel_data          = request.cancel_data,
			certificates                = request.certificates,
			get_client_certificate      = request.get_client_certificate,
			get_client_certificate_user = request.get_client_certificate_user,
			session_cache               = request.session_cache,
			receive_buffer_bytes        = pool.config.receive_buffer_bytes,
		}

		if open_request.session_cache == nil {
			open_request.session_cache = &pool.sessions
		}

		if !client_start(c, address, name, roots, deadline, &open_request, pool.config.idle) {
			return c.err
		}
	}

	c.deadline = deadline_tick(deadline)
	for !c.adopted || !client_connect_settings(c) {
		if !client_pump(c) {
			return c.err
		}
	}

	tunnel^ = {}
	if e := client_connect_start(c, tunnel, fields[:count]); e != .None {
		client_connect_abort(tunnel)
		return e
	}

	committed := false
	defer if !committed {
		client_connect_abort(tunnel)
	}

	for !tunnel.ready {
		// The caller may give up while the server has not answered yet.
		if request.cancel != nil && request.cancel(request.cancel_data) {
			client_connect_abort(tunnel)
			return .Cancelled
		}

		if e := client_connect_step(tunnel, deadline); e != .None {
			client_connect_abort(tunnel)
			return e
		}
	}

	if tunnel.error != .None {
		client_connect_abort(tunnel)
		return tunnel.error
	}

	committed = true
	return .None
}

// The checks pool_connect_open and pool_connect_begin make before a lane is
// touched, and the request's field section in fields.
pool_connect_check :: proc(
	address: net.Endpoint,
	name: string,
	request: Client_Request,
	deadline: time.Time,
	fields: []Field,
) -> (
	int,
	Client_Error,
) {
	if len(name) == 0 { return 0, .Invalid_Request }
	if len(name) > 256 { return 0, .Invalid_Request }
	if address.port <= 0 { return 0, .Invalid_Request }
	if request.method != "CONNECT" { return 0, .Invalid_Request }
	if request.protocol == "" { return 0, .Invalid_Request }
	if len(request.authority) == 0 { return 0, .Invalid_Request }
	if len(request.authority) > 300 { return 0, .Invalid_Request }
	if len(request.body) > 0 { return 0, .Invalid_Request }
	if request.upload != nil { return 0, .Invalid_Request }
	if len(request.trailers) > 0 { return 0, .Invalid_Request }
	if !qpack_config_valid(request.qpack) { return 0, .Invalid_Request }
	if len(request.headers) > 58 { return 0, .Invalid_Request }
	if len(fields) < 5 + len(request.headers) { return 0, .Invalid_Request }

	// A deadline the caller let pass costs nothing: no connection is touched.
	if tick_passed(deadline_tick(deadline)) {
		return 0, .Deadline
	}

	fields[0] = { ":method", "CONNECT", false }
	fields[1] = { ":protocol", request.protocol, false }
	fields[2] = { ":scheme", "https", false }
	fields[3] = { ":authority", request.authority, false }
	fields[4] = { ":path", request.target, false }
	copy(fields[5:], request.headers)
	count := 5 + len(request.headers)

	if checked, _ := section_check(fields[:count], .Request, true); checked != nil {
		return 0, .Invalid_Request
	}

	return count, .None
}

// Opens the tunnel's stream on an adopted lane whose SETTINGS arrived and
// queues its HEADERS. A tunnel registered while it was opening keeps its
// entry; otherwise it takes a free one. On failure the tunnel may already be
// registered on the lane with its stream id taken: the caller aborts it
// (client_connect_abort), which resets that stream and detaches the tunnel.
client_connect_start :: proc(c: ^Client, tunnel: ^Client_Connect, fields: []Field) -> Client_Error {
	if !c.connect_allowed {
		return .Invalid_Request
	}

	if !client_accepts_new(c) {
		return .Request_Rejected
	}

	if quic.stream_admission(&c.transport, c.next_bidi) != .None {
		return .Capacity
	}

	entry := -1

	for t, i in c.tunnels {
		if t == tunnel {
			entry = i
			break
		}
	}

	if entry < 0 {
		for t, i in c.tunnels {
			if t == nil {
				entry = i
				break
			}
		}
	}

	if entry < 0 {
		return .Capacity
	}

	id := c.next_bidi
	c.next_bidi += 4
	s := client_stream(c, id)

	if s == nil {
		c.next_bidi -= 4
		return .Capacity
	}

	s^ = {
		used = true,
		id   = id,
	}

	tunnel.owner = c
	tunnel.opening = false
	tunnel.stream = { transport = &c.transport, id = id }
	c.tunnels[entry] = tunnel
	block: [7000]u8
	if e := qpack_prepare_fields(&c.qpack, &c.enc, &c.encoder_out, fields); e != nil {
		return .Protocol
	}

	bn, be, _ := headers_encode(&c.enc, id, block[:], fields, .Request, true)

	if be != nil {
		return .Invalid_Request
	}

	n, fe := frame_encode(tunnel.wire[:], FRAME_HEADERS, block[:bn])

	if fe != nil {
		return .Invalid_Request
	}

	tunnel.wire_n = n

	return .None
}

client_connect_settings :: proc(c: ^Client) -> bool {
	for &s in c.streams {
		if s.used && s.opened && s.class == .Control && s.message.settings_seen {
			return true
		}
	}

	return false
}

// Removes a gracefully finished handle without issuing RESET_STREAM. Stream
// tombstones remain in the client so late FIN/DATA cannot become another request.
// The tunnel belongs to a live lane: pool_connect_open succeeded and neither
// side has detached it.
client_connect_open :: proc(t: ^Client_Connect) -> bool {
	return t != nil && t.owner != nil
}

// The tunnel's byte stream, for connect_read, connect_write and
// connect_stream_status.
client_connect_stream :: proc(t: ^Client_Connect) -> ^Connect_Stream {
	if t == nil {
		return nil
	}

	return &t.stream
}

// The final response status and its regular fields (pseudo-fields left out),
// once the server answered; zero and nil before. The fields live in t.
client_connect_headers :: proc(t: ^Client_Connect) -> (status: int, headers: []Field) {
	if t == nil || !t.ready {
		return 0, nil
	}

	fields := t.headers[:t.header_count]
	first := 0

	for first < len(fields) && len(fields[first].name) > 0 && fields[first].name[0] == ':' {
		first += 1
	}

	return t.status, fields[first:]
}

client_connect_detach :: proc(t: ^Client_Connect) {
	if t == nil {
		return
	}

	c := t.owner

	if c != nil {
		for &entry in c.tunnels {
			if entry == t {
				entry = nil
			}
		}

		for &s in c.streams {
			if s.used && s.id == t.stream.id {
				s.discard = true
			}
		}
	}

	t.owner = nil
	t.stream.transport = nil
	client_connect_release(t)
}

CONNECT_BUFFER :: 8192
Connect_IO_Status :: enum {
	None,
	Pending,
	End,
	Cancelled,
	Failed,
}

Duplex_Status :: enum {
	Pending,
	Done,
	Failed,
}

Duplex_Handler :: struct {
	data:   rawptr,
	resume: proc(_: rawptr, _: ^Connect_Stream) -> Duplex_Status,
	drop:   proc(_: rawptr),
}

// Borrowed until request release (server) or owned by stable Client_Connect
// storage (client). Calls are serialized by the transport owner, never reentrant.
Connect_Stream :: struct {
	transport:                                                    ^quic.Connection,
	id:                                                           u64,
	input, output:                                                [CONNECT_BUFFER]u8,
	input_n, output_n, output_at:                                 int,
	remote_fin, local_fin, fin_sent, cancelled, failed, accepted: bool,
	app_done, dropped:                                            bool,
	// connect_read has reported End.
	end_read:                                                     bool,
	// The peer's RESET_STREAM error code, once it reset the stream: on a
	// client tunnel cancelled is set then too; a server tunnel sees it in the
	// resume that follows the reset. A server tunnel that the client's
	// STOP_SENDING ended before its RESET_STREAM arrived keeps the
	// STOP_SENDING's code (a client's reset sends both, with one code). Kept
	// here: the transport forgets the stream once it is reaped.
	reset_code:                                                   Maybe(u64),
	// The peer opened this stream or has sent on it.
	peer_known:                                                   bool,
	frame_remaining, frame_type:                                  u64,
	closing_deadline:                                             time.Time,
}

connect_read :: proc(s: ^Connect_Stream, dst: []u8) -> (int, Connect_IO_Status) {
	if s == nil || s.cancelled {
		return 0, .Cancelled
	}

	if s.failed {
		return 0, .Failed
	}

	// A stream that left its connection without a reset (a clean close of
	// the peer's) still hands over what it received, then its end; with
	// nothing left it is gone.
	if s.transport == nil && s.input_n == 0 && !s.remote_fin {
		return 0, .Cancelled
	}

	if len(dst) == 0 {
		return 0, .None
	}

	if s.input_n > 0 {
		n := copy(dst, s.input[:s.input_n])
		copy(s.input[:], s.input[n:s.input_n])
		s.input_n -= n
		return n, .None
	}

	if s.remote_fin {
		s.end_read = true
		return 0, .End
	}

	return 0, .Pending
}

connect_write :: proc(s: ^Connect_Stream, src: []u8) -> (int, Connect_IO_Status) {
	if s == nil || s.cancelled || s.transport == nil {
		return 0, .Cancelled
	}

	if s.failed {
		return 0, .Failed
	}

	if s.local_fin {
		return 0, .End
	}

	if len(src) == 0 {
		return 0, .None
	}

	if s.output_at > 0 {
		copy(s.output[:], s.output[s.output_at:s.output_n])
		s.output_n -= s.output_at
		s.output_at = 0
	}

	room := len(s.output) - s.output_n

	// Four octets of room hold a frame header and nothing of the content.
	if room <= 4 {
		return 0, .Pending
	}

	count := min(len(src), min(1024, room - 4))
	n, e := frame_encode(s.output[s.output_n:], FRAME_DATA, src[:count])

	if e != nil {
		return 0, .Pending
	}

	s.output_n += n

	return count, .None
}

connect_finish :: proc(s: ^Connect_Stream) -> Connect_IO_Status {
	if s == nil || s.cancelled || s.transport == nil {
		return .Cancelled
	}

	s.local_fin = true

	return .None
}

connect_reset :: proc(s: ^Connect_Stream) {
	connect_reset_code(s, u64(Error_Code.H3_Request_Cancelled))
}

// connect_reset with the application error code sent in RESET_STREAM and
// STOP_SENDING.
connect_reset_code :: proc(s: ^Connect_Stream, code: u64) {
	if s == nil {
		return
	}

	s.cancelled = true

	// The peer is asked to stop only on a stream it is known to have: one it
	// opened, or one it has answered on. Before that it may never have seen
	// the stream, and a STOP_SENDING for an unknown stream could be taken
	// for a stream-state error of the connection (see client_exchange_error).
	if s.transport != nil {
		if s.peer_known {
			_ = quic.stop_sending_with_error(s.transport, s.id, code)
		}

		_ = quic.reset_stream_with_error(s.transport, s.id, code)
	}
}

// A tunnel's state without reaching into its fields. readable: octets
// connect_read returns now. writable: octets a loop of connect_write accepts
// now, counting the compaction connect_write does and the frame header each
// call spends. remote_fin: the peer ended its side (input may still be
// readable). cancelled: the stream was reset, either way.
connect_stream_status :: proc(s: ^Connect_Stream) -> (readable, writable: int, remote_fin, cancelled: bool) {
	if s == nil {
		return 0, 0, false, true
	}

	readable = s.input_n
	remote_fin = s.remote_fin
	// A stream detached by a clean close reads as cancelled once its
	// input is taken (connect_read).
	cancelled = s.cancelled || s.transport == nil && s.input_n == 0

	if cancelled || s.failed || s.local_fin || s.transport == nil {
		return
	}

	// connect_write compacts the queue first, then frames at most 1024 octets
	// a call into the room left after a 4-octet allowance.
	room := len(s.output) - (s.output_n - s.output_at)

	for room > 4 {
		count := min(1024, room - 4)
		length, _ := varint_size(u64(count))
		writable += count
		room -= count + 1 + length
	}

	return
}

connect_flush :: proc(s: ^Connect_Stream) -> bool {
	if s.cancelled || s.failed || s.transport == nil {
		return false
	}

	for _ in 0 ..< 8 {
		if s.output_at < s.output_n {
			n, e := bounded_stream_write(
				s.transport,
				s.id,
				s.output[s.output_at:min(s.output_n, s.output_at + quic.CONNECTION_STREAM_BYTES)],
				false,
			)

			if e != .None && !stream_write_wait(e) {
				s.failed = true
				return false
			}

			s.output_at += n

			if s.output_at < s.output_n {
				return true
			}
		}

		s.output_at = 0
		s.output_n = 0

		if s.local_fin && !s.fin_sent {
			_, e := bounded_stream_write(s.transport, s.id, nil, true)

			if stream_write_wait(e) {
				return true
			}

			if e != .None {
				s.failed = true
				return false
			}

			s.fin_sent = true
		}

		return true
	}

	return true
}

connect_receive :: proc(s: ^Connect_Stream, payload: []u8) -> bool {
	if s.cancelled {
		return true
	}

	if len(payload) > len(s.input) - s.input_n {
		return false
	}

	s.input_n += copy(s.input[s.input_n:], payload)

	return true
}

extended_server_step :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	endpoint := slot.connect
	endpoint.accepted = true

	if !connect_flush(endpoint) {
		connect_reset(endpoint)
		live_release(s, slot, .Connection)
		return true
	}

	// A handler that is done reads no more: what the peer still sends is
	// dropped, so that its end is seen and the tunnel can close.
	if endpoint.app_done {
		endpoint.input_n = 0
	}

	if !endpoint.app_done && slot.response.duplex.resume != nil {
		switch slot.response.duplex.resume(slot.response.duplex.data, endpoint) {
		case .Pending:
		case .Done:
			endpoint.app_done = true
			_ = connect_finish(endpoint)

			if s.config.request_phases.enabled {
				request_phase_begin(s, slot, .Connect_Closing, s.config.request_phases.connect_close, transport_now())
			} else {
				duration := s.config.request_timeout

				if duration <= 0 {
					duration = 30 * time.Second
				}

				endpoint.closing_deadline = time.time_add(time.now(), duration)
			}
		case .Failed:
			// The handler is done with the tunnel: release does not resume it.
			endpoint.app_done = true
			connect_reset(endpoint)
			live_release(s, slot, .Handler)
			return true
		}
	}

	if !connect_flush(endpoint) {
		connect_reset(endpoint)
		live_release(s, slot, .Connection)
		return true
	}

	// Both directions have ended, and the handler is done: it may still be
	// reading what the peer sent before its end, one resume at a time.
	if endpoint.fin_sent && endpoint.remote_fin && (endpoint.app_done || slot.response.duplex.resume == nil) {
		slot.request.completed = true
		slot.sent = true
		live_release(s, slot, .Completed)
	} else if endpoint.app_done &&
	   endpoint.closing_deadline != (time.Time{}) &&
	   time.diff(time.now(), endpoint.closing_deadline) <= 0 {
		connect_reset(endpoint)
		live_release(s, slot, .Deadline)
	}

	return true
}

extended_release :: proc(s: ^Live, slot: ^In_Stream) {
	// A duplex handler set on a response that is no tunnel is still dropped,
	// once: the response owns it from the moment the handler returns it.
	if !slot.extended || slot.connect == nil {
		if slot.response.duplex.drop != nil {
			slot.response.duplex.drop(slot.response.duplex.data)
		}

		slot.response.duplex = {}
		return
	}

	if slot.connect.dropped {
		return
	}

	endpoint := slot.connect
	endpoint.dropped = true

	// The client's reset ends a tunnel here: its code is kept for the last
	// resume below, as a client tunnel keeps the server's. A client that
	// resets a tunnel also asks the server to stop sending, with the same
	// code, and its STOP_SENDING can arrive in a datagram before its
	// RESET_STREAM: the tunnel then ends on the STOP_SENDING, whose code is
	// kept instead.
	if code, reset := quic.receive_reset_error(&s.transport, slot.id); reset {
		endpoint.reset_code = code
	} else if stop_code, stopped := quic.receive_stop_error(&s.transport, slot.id); stopped {
		endpoint.reset_code = stop_code
	}

	if !slot.request.completed {
		connect_reset(endpoint)

		if slot.response.duplex.resume != nil && endpoint.accepted && !endpoint.app_done {
			_ = slot.response.duplex.resume(slot.response.duplex.data, endpoint)
		}
	}

	if slot.response.duplex.drop != nil {
		slot.response.duplex.drop(slot.response.duplex.data)
	}

	slot.response.duplex = {}
	endpoint.transport = nil
}

// Tunnel DATA payloads are streamed incrementally, so a peer's large HTTP3 DATA
// frame never requires enlarging the fixed per-stream parser or endpoint queue.
connect_parse_tunnel :: proc(endpoint: ^Connect_Stream, src: []u8, at: ^int) -> (bool, bool) {
	for at^ < len(src) {
		if endpoint.frame_remaining == 0 {
			kind, kn, ke := varint_decode(src[at^:])

			if ke == .Need_Input {
				return false, true
			}

			if ke != nil {
				return false, false
			}

			length, ln, le := varint_decode(src[at^ + kn:])

			if le == .Need_Input {
				return false, true
			}

			if le != nil {
				return false, false
			}

			if frame_reserved(kind) || !normal_incremental(kind) {
				return false, false
			}

			endpoint.frame_type = kind
			endpoint.frame_remaining = length
			at^ += kn + ln

			if length == 0 {
				continue
			}
		}

		n := min(u64(len(src) - at^), endpoint.frame_remaining)

		// A handler that is done reads no more: content for it is skipped, so
		// that the peer's end of the stream is still reached.
		// Nothing of the frame's content has arrived yet: that is a wait for
		// input, not a queue without room.
		if at^ == len(src) {
			return false, true
		}

		if endpoint.frame_type == FRAME_DATA && !endpoint.app_done {
			n = min(n, u64(len(endpoint.input) - endpoint.input_n))

			if n == 0 {
				return true, true
			}

			endpoint.input_n += copy(endpoint.input[endpoint.input_n:], src[at^:at^ + int(n)])
		}

		at^ += int(n)
		endpoint.frame_remaining -= n
	}

	return false, true
}

extended_server_frames :: proc(s: ^Live, slot: ^In_Stream) -> bool {
	blocked, ok := connect_parse_tunnel(slot.connect, slot.buf[:slot.contig], &slot.parsed)
	slot.connect_backpressure = blocked

	if !ok {
		die_h3(s, "tunnel frame", connection_error(.H3_Frame_Unexpected))
		return false
	}

	// A stream that ends cleanly inside a frame, or inside a frame header,
	// carries a truncated frame: a connection error of type H3_FRAME_ERROR
	// (RFC 9114 section 7.1), as on any other request stream.
	if slot.fin && !blocked && (slot.parsed != slot.contig || slot.connect.frame_remaining != 0) {
		die_h3(s, "truncated frame", connection_error(.H3_Frame_Error))
		return false
	}

	return true
}

// The most client certificates a request may present.
MAX_CLIENT_CERTIFICATES :: 8

// The key a lane is matched by for a request's client certificates: zero
// without any; otherwise the SHA-256 of each certificate's leaf fingerprint
// and current generation and of the callback and its user pointer, so that a
// request presenting other certificates, or a certificate replaced since,
// opens a new lane. Two certificate objects with the same leaf and
// generation share lanes.
// .Certificate when one of them can serve no handshake (closed or destroyed).
client_certificates_key :: proc(request: Client_Request) -> (key: [32]u8, error: Client_Error) {
	if len(request.certificates) == 0 && request.get_client_certificate == nil {
		return
	}

	if len(request.certificates) > MAX_CLIENT_CERTIFICATES {
		return {}, .Invalid_Request
	}

	h: sha2.Context_256
	sha2.init_256(&h)
	for cert in request.certificates {
		stats, stats_error := tls.certificate_stats(cert)

		if stats_error != nil || stats.closed || stats.current_generation == 0 {
			return {}, .Certificate
		}

		fingerprint, fingerprint_error := tls.certificate_fingerprint(cert)

		if fingerprint_error != nil {
			return {}, .Certificate
		}

		generation := stats.current_generation
		sha2.update(&h, fingerprint[:])
		sha2.update(&h, mem.ptr_to_bytes(&generation))
	}

	callback := request.get_client_certificate
	user := request.get_client_certificate_user
	sha2.update(&h, mem.ptr_to_bytes(&callback))
	sha2.update(&h, mem.ptr_to_bytes(&user))
	sha2.final(&h, key[:])
	return
}
