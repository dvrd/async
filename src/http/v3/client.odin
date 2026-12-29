package http3

import "shared:async/http"
import "core:crypto"
import async "shared:async/runtime"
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

POOL_CAP :: 32
DEFAULT_POOL_LANES :: 4
POOL_DRAIN_PATIENCE :: time.Second
CLIENT_BODY :: 64 * 1024
CLIENT_CID :: 8
CLIENT_PN :: 2
CLIENT_CRYPTO :: 16384

client_crypto_coverage :: proc(c: ^Client) -> [3][]u8 {
	return { c.crypto_coverage[0][:], c.crypto_coverage[1][:], c.crypto_coverage[2][:] }
}

CLIENT_FLIGHTS :: 8
CLIENT_UNI_STREAMS :: 8
CLIENT_TUNNELS :: 4
CLIENT_STREAMS :: CLIENT_UNI_STREAMS + 1 + CLIENT_TUNNELS
CLIENT_HEAD_BYTES :: 64 * 1024
CLIENT_HEAD_FIELDS :: 256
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
	Peer_Reset,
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
	status:                              http.HTTP_Status,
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
	reset_code:                          Maybe(u64),
	retried:                             bool,
}

Pool_Slot :: struct {
	roots_identity:        [32]u8,
	ecn:                   bool,
	client_certificates:   [32]u8,
	qpack:                 Qpack_Config,
	used:                  bool,
	port:                  int,
	origin:                [256]u8,
	origin_len:            int,
	host_identity:         [32]u8,
	client:                ^Client,
	lane:                  u64,
	holder:                rawptr,
	holds:                 int,
}

Pool_Config :: struct {
	max_lanes:   int,
	idle:        Idle_Config,
	nonblocking: bool,
	receive_buffer_bytes: int,
}

Pool :: struct {
	config:         Pool_Config,
	allocator:      mem.Allocator,
	have_allocator: bool,
	draining:       bool,
	sessions:       tls.Session_Cache,
	slots:          [POOL_CAP]Pool_Slot,
	lanes:          u64,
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
	reset_code:                                  Maybe(u64),
}

Client :: struct {
	idle:                                                                         quic.Idle_State,
	peer_idle_ms, peer_ack_delay_ms:                                              u64,
	peer_ack_delay_exponent: u64,
	peer_max_udp_payload:    u64,
	last_timing:             quic.Timing_Stats,
	initial_at:              int,
	received_bytes:          u64,
	shutdown:                Goaway_State,
	session_cache:           ^tls.Session_Cache,
	pool_sessions:           ^tls.Session_Cache,
	roots_identity:          [32]u8,
	offered_session:         tls.Session,
	have_session, early_offered, early_started, early_request_queued, early_sent: bool,
	early_parameters:             [tls.SERVER_QUIC_PARAMETERS_CAP]u8,
	early_parameters_n:           int,
	held_application:             [8192]u8,
	held_application_n:           int,
	early_settings:               Peer_Settings,
	early_settings_ready:         bool,
	early_local_profile:          [32]u8,
	peer_bidi_local:              u64,
	trailer_count, trailer_bytes: int,
	trailer_offsets:              [CLIENT_HEAD_FIELDS]Header_Offset,
	trailer_storage:              [CLIENT_HEAD_BYTES]u8,
	request_trailers_sent:        bool,
	tunnels:                      [CLIENT_TUNNELS]^Client_Connect,
	connect_allowed:              bool,
	handshake_ecn:                Handshake_ECN,
	ecn_capable:                  bool,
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
	client_certificates:         [MAX_CLIENT_CERTIFICATES]^tls.Certificate,
	client_certificate_count:    int,
	get_client_certificate:      tls.Get_Client_Certificate,
	get_client_certificate_user: rawptr,
	client_identity:             [32]u8,
	client_identity_present:     bool,
	client_identity_valid:       bool,
	finished_at:                 int,
	finished_started:            bool,
	handshake_probe_at:                                                           i64,
	initial_probe_at:                                                             i64,
	datagrams_in, exchange_datagrams:                                             u64,
	upload_ready_waits:                                                           u64,
	drain_started:              time.Tick,
	handshake_probes:           int,
	qpack:                      Qpack_Transport,
	ends:                       Endpoint_Streams,
	retry:                      Client_Retry,
	transport:                  quic.Connection,
	keys:                       quic.Key_Cache,
	key_slot:                   quic.Key_Slot,
	adopted:                    bool,
	request:                    Client_Request,
	header_count, header_bytes: int,
	header_offsets:             [CLIENT_HEAD_FIELDS]Header_Offset,
	header_storage:             [CLIENT_HEAD_BYTES]u8,
	head_bytes:                                                                   int,
	head_frame:                             [CLIENT_HEAD_FRAME]u8,
	head_frame_stream:                      u64,
	head_frame_len, head_frame_n:           int,
	head_fields:                            [CLIENT_HEAD_FIELDS]Field,
	head_decoded:                           [CLIENT_HEAD_BYTES]u8,
	request_wire:                           [8192]u8,
	request_n, request_at, request_body_at: int,
	upload_read:                            i64,
	request_headers_ready, request_fin:     bool,
	control:                                Out_Stream,
	encoder_out:                            Out_Stream,
	decoder_out:                            Out_Stream,
	hs:                                     quic.Handshake,
	levels:                                 quic.Handshake_Levels,
	socket:                                 net.UDP_Socket,
	have_socket:                            bool,
	peer:                                   net.Endpoint,
	name:                                   string,
	name_buf:                               [256]u8,
	roots:                                  []^x509.Certificate,
	deadline:                               time.Tick,
	odcid:                                  [20]u8,
	odcid_len:                              int,
	scid:                                   [20]u8,
	scid_len:                               int,
	dcid:                                   [20]u8,
	dcid_len:                               int,
	have_dcid:                              bool,
	hello:               [CLIENT_HELLO_CAP]u8,
	hello_len, hello_at: int,
	server_hello:        [512]u8,
	server_hello_len:    int,
	server_hello_at:                                                              int,
	hello_retried:        bool,
	retry_transcript:     [tls.MAX_RETRY_TRANSCRIPT_SIZE]u8,
	retry_transcript_len: int,
	retry_key:            ecdh.Private_Key,
	server_flight_len: int,
	params:            [256]u8,
	params_len:        int,
	private_key:       [32]u8,
	crypto_buf:        [3][CLIENT_CRYPTO]u8,
	crypto_coverage:   [3][CLIENT_CRYPTO / 8]u8,
	flights:           [CLIENT_FLIGHTS]Client_Flight,
	streams:           [CLIENT_STREAMS]Client_Stream,
	ack_win:           [3]Ack_Window,
	ack_dirty:         [3]bool,
	next_pn:           [3]u64,
	initial_sent:      bool,
	initial_dropped:   bool,
	accepted:          bool,
	authed:            bool,
	finished_sent:     bool,
	request_queued:    bool,
	request_on_wire:   bool,
	response_ready:    bool,
	have_status:       bool,
	informational:                                                                int,
	dead:                                                                         bool,
	err:                                                                          Client_Error,
	lost:                                                                         bool,
	request_acknowledged:                                                         bool,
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
	status:                                                                       http.HTTP_Status,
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
	nonblocking:                                                                  bool,
	closing_nonblocking:                                                          bool,
	ingest_batch:                                                                 bool,
	recv_idle:                                                                    bool,
	upload_ended:                                                                 bool,
}

lane_route_host :: proc(route: Lane_Route, name: string) -> string {
	if route.host == "" {
		return name
	}

	return route.host
}

lane_route_identity :: proc(route: Lane_Route, name: string) -> (identity: [32]u8) {
	host := lane_route_host(route, name)

	if host == name {
		return
	}

	hash: sha2.Context_256
	sha2.init_256(&hash)
	sha2.update(&hash, transmute([]u8)host)
	sha2.final(&hash, identity[:])
	return
}

lane_route_admits :: proc(route: Lane_Route, name: string, c: ^Client) -> bool {
	if route.address_policy == nil {
		return true
	}

	addresses := [1]net.Endpoint{ c.peer }

	return route.address_policy(
		lane_route_host(route, name),
		addresses[:],
		route.address_policy_user,
	)
}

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
	route: Lane_Route = {},
) -> (
	index: int,
	reuse: bool,
) {
	if pool == nil || pool.draining {
		return -1, false
	}

	host_identity := lane_route_identity(route, origin)
	limit := pool.config.max_lanes

	if limit == 0 {
		limit = DEFAULT_POOL_LANES
	}

	if limit < 1 || limit > POOL_CAP {
		return -1, false
	}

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
		if slot.host_identity != host_identity { continue }

		if slot.holds > 0 && (holder == nil || slot.holder != holder) {
			continue
		}

		c := slot.client

		if !tunnel && c != nil && c.request_queued {
			continue
		}

		if tunnel && c != nil && !c.dead && client_tunnels_full(c) {
			continue
		}

		alive := c != nil && !c.dead && client_timing_tick(c)
		stale := alive && client_idle_stale(c, transport_now())

		if alive && !stale && c.authed && client_accepts_new(c) && client_stream_budget(c) {
			if !lane_route_admits(route, origin, c) {
				continue
			}

			return i, true
		}

		if reuse_only {
			continue
		}

		if stale && slot.holds == 0 && !client_has_tunnels(c) {
			client_close(c)
			_ = client_fail(c, .Deadline, "idle timeout")
		}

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

	for pass in 0 ..< 2 {
		for offset in 0 ..< limit {
			index = (pool.evict + offset) % limit
			c := pool.slots[index].client

			if pool.slots[index].holds > 0 {
				continue
			}

			if !client_has_tunnels(c) &&
			   client_retire_ready(c) &&
			   (pass == 1 || !client_closing(c)) {
				pool.evict = index + 1
				return index, false
			}
		}
	}

	victim := -1
	waiting := false
	waiting_since: time.Tick

	for offset in 0 ..< limit {
		index = (pool.evict + offset) % limit
		c := pool.slots[index].client

		if client_has_tunnels(c) || pool.slots[index].holds > 0 {
			continue
		}

		if c.shutdown.local_draining {
			if !waiting || time.tick_diff(c.drain_started, waiting_since) > 0 {
				waiting_since = c.drain_started
			}

			waiting = true

			continue
		}

		if victim < 0 || !client_accepts_new(c) && client_accepts_new(pool.slots[victim].client) {
			victim = index
		}
	}

	if waiting && time.tick_diff(waiting_since, async.clock_tick()) < POOL_DRAIN_PATIENCE {
		return -1, false
	}

	if victim >= 0 {
		client_begin_shutdown(pool.slots[victim].client)
	}

	return -1, false
}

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
	host_identity := lane_route_identity(request.route, name)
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
		if slot.host_identity != host_identity { continue }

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

client_idle_expired :: proc(c: ^Client, now: i64) -> bool {
	if c.adopted || c.early_started {
		t := &c.transport

		if !t.initialized || t.idle_expired {
			return true
		}

		if t.phase == .Closed || t.phase == .Draining || t.phase == .Failed || t.want_close {
			return false
		}

		return quic.idle_expired(&t.idle, quic.recovery_base_pto(&t.model), now * quic.MICROS)
	}

	return quic.idle_expired(&c.idle, 1000, now)
}

client_idle_stale :: proc(c: ^Client, now: i64) -> bool {
	if c == nil {
		return false
	}

	state := &c.idle
	margin_ms: i64 = 0

	if c.adopted || c.early_started {
		state = &c.transport.idle
		margin_ms = max(transport_ms(quic.recovery_base_pto(&c.transport.model)), 0)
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

	return now - state.last_activity / max(state.units_per_ms, 1) >= limit_ms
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

	pool.draining = false
}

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
		request.route,
	)

	if reuse_only && (index < 0 || !picked) {
		return nil, false, .Capacity
	}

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
			route = request.route,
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

		pool.lanes += 1
		slot.lane = pool.lanes

		slot.holder = nil
		slot.holds = 0
	}

	slot.origin_len = copy(slot.origin[:], name)
	slot.host_identity = lane_route_identity(request.route, name)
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
	result: ^Client_Result,
	pool: ^Pool,
	address: net.Endpoint,
	name: string,
	request: Client_Request,
	roots: []^x509.Certificate,
	deadline: time.Time,
) {
	assert(result != nil)
	mem.zero_item(result)

	if !client_request_valid(request) ||
	   pool != nil && (!idle_config_valid(pool.config.idle) || pool.config.nonblocking) {
		result.error = .Invalid_Request
		return
	}

	if request.cancel != nil && request.cancel(request.cancel_data) {
		result.error = .Cancelled
		return
	}

	if pool != nil && (pool.config.max_lanes < 0 || pool.config.max_lanes > POOL_CAP) {
		result.error = .Invalid_Request
		return
	}

	if pool == nil || len(name) == 0 || len(name) > 256 || address.port <= 0 {
		result.error = .Protocol
		result.reason_len = copy(result.reason[:], "bad target")
		return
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

		return
	}

	context.allocator = pool_allocator(pool)
	cache := request.session_cache

	if cache == nil {
		cache = &pool.sessions
	}

	lane_request := request
	lane_request.receive_buffer_bytes = pool.config.receive_buffer_bytes
	client_exchange(
		result,
		slot.client,
		reuse,
		address,
		name,
		lane_request,
		cache,
		roots,
		deadline,
		pool.config.idle,
	)

	if !pool_exchange_retry_allowed(slot.client, reuse, request, deadline, result) {
		return
	}

	slot, reuse, admit_error = pool_admit(pool, address, name, request, roots, deadline)

	if admit_error != .None {
		return
	}

	client_exchange(
		result,
		slot.client,
		reuse,
		address,
		name,
		lane_request,
		cache,
		roots,
		deadline,
		pool.config.idle,
	)
	result.retried = true
}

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

	if result.received_bytes > 0 || result.status != .None || result.header_count > 0 {
		return false
	}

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

client_method_idempotent :: proc(method: string) -> bool {
	switch method {
	case "GET", "HEAD", "OPTIONS", "PUT", "DELETE", "TRACE":
		return true
	}

	return false
}

client_lane_lost :: proc(c: ^Client) {
	assert(c != nil)
	c.lost = true
	assert(c.lost)
}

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

client_request_abandon :: proc(c: ^Client) {
	if c.request_queued && !c.request_fin && (c.adopted || c.early_started) && !c.dead {
		_ = quic.reset_stream_with_error(
			&c.transport,
			c.want_id,
			u64(Error_Code.H3_Request_Cancelled),
		)
	}

	c.request_queued = false
	c.early_request_queued = false
}

client_result :: proc(c: ^Client) -> (result: Client_Result) {
	client_result_write(c, &result)
	return result
}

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
		result.timing = quic.timing_stats(&c.transport, transport_now_us())
	}

	result.error = c.err
	result.reason_len = copy(result.reason[:], c.reason_buf[:c.reason_len])
	result.altsvc_len = copy(result.altsvc[:], c.altsvc[:c.altsvc_len])
	result.early_sent = c.early_sent

	if c.adopted {
		result.early_accepted = c.early_sent && c.transport.hs.early_accepted
		result.resumed = c.transport.hs.resumed
	}
}

client_close :: proc(c: ^Client) {
	if c == nil {
		return
	}

	extended_client_detach(c, c.err)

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

	for out in ([3]^Out_Stream{ &c.control, &c.encoder_out, &c.decoder_out }) {
		out_release(&c.qpack, out)
	}

	qpack_transport_destroy(&c.qpack)
	quic.handshake_fail(&c.hs)
	crypto.zero_explicit(&c.private_key, size_of(c.private_key))
	ecdh.private_key_clear(&c.retry_key)
	tls.session_clear(&c.offered_session)
	pending_release(&c.pending_output)
	c.pending_output = {}
	c.dead = true
}

client_fail :: proc(c: ^Client, err: Client_Error, reason: string) -> bool {
	failure_error := err
	failure_reason := reason
	idle := c.transport.idle_expired

	if idle {
		client_lane_lost(c)
		c.last_timing = quic.timing_stats(&c.transport, transport_now_us())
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

client_fail_code :: proc(c: ^Client, err: Client_Error, reason: string, code: Error_Code) -> bool {
	if c.adopted && !c.dead && c.have_socket && !c.transport.idle_expired {
		_ = udp_flush(c.socket, &c.pending_output)
		client_close_application(c, code if code != .None else .H3_General_Protocol_Error)
	}

	return client_fail(c, err, reason)
}

error_code_or :: proc(error: Error, scope: Error_Scope, fallback: Error_Code) -> Error_Code {
	if code := error_code(error, scope); code != .None {
		return code
	}

	return fallback
}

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

client_peer_closed :: proc(c: ^Client) -> bool {
	clean := client_clean_close(c)
	extended_client_detach(c, .Peer_Closed if clean else .Network, keep = clean)

	if !c.response_ready {
		if code, application, _ := quic.peer_close(&c.transport);
		   !application && code >= 0x100 && code <= 0x1ff {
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
	pending_release(&c.pending_output)
	c^ = {}
	c.pending_output.allocator = context.allocator
	c.nonblocking = nonblocking
	if !idle_config_valid(idle_config) {
		return client_fail(c, .Invalid_Request, "idle config")
	}

	_ = quic.idle_configure(&c.idle, idle_config_ms(idle_config), 0, transport_now())
	c.peer_ack_delay_ms = 25
	c.peer_ack_delay_exponent = 3
	c.peer_max_udp_payload = PEER_MAX_UDP_PAYLOAD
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
	c.client_identity, c.client_identity_present, c.client_identity_valid =
		tls.client_certificates_identity(
			c.client_certificates[:c.client_certificate_count],
			c.get_client_certificate,
			c.get_client_certificate_user,
		)
	c.peer = address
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
		   &c.levels,
		   .Client,
		   []string{ "h3" },
		   c.crypto_buf[0][:],
		   c.crypto_buf[1][:],
		   c.crypto_buf[2][:],
		   client_crypto_coverage(c),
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
	quic.udp_ask_send_buffer(socket)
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

client_request_open :: proc(c: ^Client, request: Client_Request, deadline: time.Time) -> bool {
	return client_request_open_tick(c, request, deadline_tick(deadline))
}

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
	c.request_on_wire = false
	c.request_acknowledged = false
	c.response_ready = false
	c.have_status = false
	c.informational = 0
	c.body_len = 0
	c.received_bytes = 0
	c.status = .None
	c.altsvc_len = 0
	c.early_sent = false

	if c.dead || !c.authed {
		return client_fail(c, .Protocol, "not ready")
	}

	c.deadline = deadline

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
	c.status = .None
	stream := client_stream(c, c.want_id)

	if stream == nil {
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

	if c.adopted {
		client_request_acknowledged_note(c)
	}

	if !client_timing_tick(c) {
		return false
	}

	handshake_ecn_tick(&c.handshake_ecn, transport_now(), 1000)
	tunnels := c.authed && client_has_tunnels(c)

	due := client_due(c) && (c.request_queued || !c.authed)

	if due && !(tunnels && c.response_ready) {
		if c.adopted &&
		   c.request_queued &&
		   !c.response_ready &&
		   (tunnels || c.datagrams_in != c.exchange_datagrams) {
			stream := client_stream(c, c.want_id)

			if stream != nil {
				client_exchange_error(c, stream, .Deadline, "deadline", .H3_Request_Cancelled)
				client_drive(c)
				return !c.dead
			}
		}

		return client_deadline_close(c)
	}

	if c.request.cancel != nil &&
	   !(tunnels && c.response_ready) &&
	   c.request.cancel(c.request.cancel_data) {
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

	if !c.adopted && c.initial_sent && !client_retransmit_due(c) {
		return false
	}

	buf: [RECEIVE_DATAGRAM_CAP]u8
	unblocked := false
	defer if unblocked && c.have_socket && !c.closing_nonblocking {
		_ = net.set_blocking(c.socket, true)
	}

	if !c.nonblocking {
		if c.adopted {
			if client_upload_ready(c) {
				unblocked = net.set_blocking(c.socket, false) == nil
			}
		}
	}

	for taken := 1; ; taken += 1 {
		n, from, metadata, rerr := net.recv_udp_metadata(c.socket, buf[:])

		if rerr == .Timeout || rerr == .Would_Block || rerr == .Interrupted {
			if taken > 1 {
				if unblocked {
					client_drive(c)
				}

				return true
			}

			c.recv_idle = true
			if !c.nonblocking && !unblocked && rerr != .Interrupted {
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
		batch :=
			c.adopted &&
			(c.nonblocking || unblocked || net.set_blocking(c.socket, false) == nil)
		unblocked = batch && !c.nonblocking
		c.ingest_batch = batch
		ingested := client_ingest(c, buf[:n])
		c.ingest_batch = false

		if !ingested {
			return false
		}

		if !batch || c.dead || taken >= CLIENT_DRAIN_DATAGRAMS {
			if unblocked && !c.dead {
				client_drive(c)
			}

			return true
		}
	}
}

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
	buf: [RECEIVE_DATAGRAM_CAP]u8

	for _ in 0 ..< PHASE_RECEIVE_BACKLOG {
		n, from, metadata, rerr := net.recv_udp_metadata(c.socket, buf[:])

		if rerr != nil && rerr != .Excess_Truncated {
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

	if c.transport.phase != .Established {
		return false
	}

	assert(c.upload_read <= upload.content_length)
	if c.upload_read == upload.content_length {
		return false
	}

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
	size, e := tls.quic_client_hello_offer(
		c.hello[:],
		c.hello_len,
		offered,
		scope,
		async.clock_wall(),
		c.early_offered,
	)

	if e != nil {
		return client_fail(c, .Protocol, "session offer")
	}

	c.hello_len = size

	return true
}

client_answer_retry :: proc(c: ^Client, retry: []u8, curve: ecdh.Curve) -> bool {
	share_storage: [97]u8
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
		async.clock_wall(),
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

client_early_allowed :: proc(c: ^Client) -> bool {
	return c.early_offered && !c.hello_retried
}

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
	limits := quic.Credit_Limits {
		window = RECEIVE_CONNECTION_WINDOW,
		stream_window = RECEIVE_STREAM_WINDOW,
		uni_stream_window = RECEIVE_STREAM_WINDOW,
		streams = { CLIENT_BIDI_STREAMS, CLIENT_UNI_STREAMS },
	}

	live_put_limits(dst, &at, local_idle_ms, limits)
	live_put_param(dst, &at, 0x0f, scid)

	return at
}

client_send_initial :: proc(c: ^Client) -> bool {
	return client_initial_progress(c)
}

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

	for _ in 0 ..< 2 {
		if c.finished_at == len(msg) {
			break
		}

		fn := handshake_ecn_write_ack(&c.handshake_ecn, 1, frames[:], &c.ack_win[1])
		amount := min(900, len(msg) - c.finished_at)
		wrote := live_write_crypto(
			frames[fn:],
			u64(c.finished_at),
			msg[c.finished_at:c.finished_at + amount],
		)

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

	sealed, serr := quic.handshake_payload_seal(
		&c.hs,
		dst[hn:],
		dst[:hn],
		plain[:plain_len],
		level,
		pn,
	)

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

				_ = quic.ingest_from_ecn(
					&c.transport,
					transport_now_us(),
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
				transport_now_us(),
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

			client_request_acknowledged_note(c)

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

	if quic.handshake_header_protection_remove(
		&c.hs,
		local[:len(packet)],
		qlevel,
		dcid_len,
	) != .None {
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
		quic.idle_received(&c.transport.idle, transport_now_us())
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

			if level == 0 &&
			   c.accepted &&
			   offset + length > u64(c.server_hello_at + c.server_hello_len) {
				return true
			}

			if level == 1 && c.authed && offset + length > u64(c.server_flight_len) {
				return client_handshake_error(c, { error_code = 0x0a, frame_type = 6 })
			}

			if length > 0 {
				result := quic.handshake_ingest_crypto(
					&c.hs,
					client_level(level),
					offset,
					plain[at:at + int(length)],
				)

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
	for &slot in c.streams {
		if !slot.used { continue }
		if slot.cancel_pending { continue }
		if slot.qpack_waiting { continue }
		if slot.id == c.want_id { continue }
		if client_connect_find(c, slot.id) != nil { continue }

		if slot.id & 2 == 0 && (slot.fin || slot.discard) ||
		   slot.id & 2 != 0 && slot.fin && slot.discard {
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

	keys_before: quic.Handshake_Saved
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
			curve := ecdh.curve(&c.retry_key)
			secret := wide[:ecdh.SHARED_SECRET_SIZES[curve]]
			peer: ecdh.Public_Key
			defer ecdh.public_key_clear(&peer)

			if !ecdh.public_key_set_bytes(&peer, curve, sh.key_share[:sh.key_share_size]) ||
			   !ecdh.ecdh(&c.retry_key, &peer, secret) {
				client_crypto_error(c, .Protocol, "key share", 0x100 + 47)
				return
			}

			retry.shared_secret = secret
		}

		c.server_hello_len = copy(c.server_hello[:], bytes[:msg])
		quic.handshake_save(&keys_before, &c.hs)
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
			quic.handshake_copy(&c.hs, &keys_before.handshake)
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
		code: u64 = 0x100 + 109 if well_formed else 0x100 + 50
		client_crypto_error(c, .Protocol, "peer params", code)
		return
	}

	if !client_check_peer_params(c, peer) {
		return
	}

	c.early_parameters_n = copy(c.early_parameters[:], peer)
	quic.handshake_save(&keys_before, &c.hs)
	qerr := quic.handshake_authenticate_server(
		&c.hs,
		c.hello[c.hello_at:c.hello_len],
		c.server_hello[:c.server_hello_len],
		bytes,
		c.name,
		c.roots,
		async.clock_wall(),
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

		quic.handshake_copy(&c.hs, &keys_before.handshake)
		client_crypto_error(c, kind, "authenticate", tls.quic_crypto_error(qerr))
		quic.handshake_fail(&c.hs)
		return
	}

	c.authed = true
	c.client_certificates = {}
	c.client_certificate_count = 0
	c.get_client_certificate = nil
	c.get_client_certificate_user = nil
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
		case 0x03:
			if whole {
				c.peer_max_udp_payload = integer
			}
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

Client_Connect :: struct {
	stream:          Connect_Stream,
	owner:           ^Client,
	status:          http.HTTP_Status,
	ready:           bool,
	error:           Client_Error,
	headers:         [64]Field,
	storage:         [8192]u8,
	header_count:    int,
	wire:            [8192]u8,
	wire_n, wire_at: int,
	opening:         bool,
	request:         Client_Request,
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

client_connect_release :: proc(t: ^Client_Connect) {
	if c := t.slot.client if t.slot != nil else nil; c != nil && !c.dead {
		if !c.adopted {
			client_abandon_handshake(c)
		}

		client_session_cache_return(c)
	}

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

conn_write_connect :: proc(s: ^Connect_Stream, src: []u8) -> (int, Connect_IO_Status) {
	n, e := bounded_stream_write(
		s.transport,
		s.id,
		src[:min(len(src), quic.CONNECTION_STREAM_BYTES)],
		false,
	)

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

			if s.fin && (s.parsed == s.n || !blocked) {
				if t.stream.frame_remaining != 0 || s.parsed != s.n {
					return true, client_fail_code(c, .Protocol, "truncated frame", .H3_Frame_Error)
				}

				t.stream.remote_fin = true
			}

			return true, true
		}

		kind, length, header, header_error := normal_frame_header(s.buf[s.parsed:s.n])

		if header_error == .Need_Input {
			if s.fin {
				return true, client_fail_code(c, .Protocol, "truncated frame", .H3_Frame_Error)
			}

			return true, true
		}

		if header_error != nil {
			return true, client_fail_code(
				c,
				.Protocol,
				"tunnel frame",
				error_code_or(header_error, .Connection, .H3_Frame_Error),
			)
		}

		if kind == FRAME_PUSH_PROMISE {
			return true, client_fail_code(c, .Protocol, "push promise", .H3_Id_Error)
		}

		if !frame_reserved(kind) && length > u64(len(s.buf) - header) {
			t.stream.failed = true
			connect_reset(&t.stream)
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

		if e != nil {
			if e_scope == .Connection && e != .Limit_Exceeded && e != .Destination_Undersized {
				return true, client_fail_code(
					c,
					.Protocol,
					"tunnel frame",
					error_code_or(e, e_scope, .H3_Frame_Error),
				)
			}

			t.stream.failed = true
			connect_reset(&t.stream)
			s.discard = true
			s.parsed = s.n
			return true, true
		}

		trial := s.message

		if e, e_scope = stream_frame(&trial, .Server, frame.type); e != nil {
			if e_scope == .Connection {
				return true, client_fail_code(
					c,
					.Protocol,
					"tunnel sequence",
					error_code_or(e, e_scope, .H3_Frame_Unexpected),
				)
			}

			t.stream.failed = true
			connect_reset(&t.stream)
			s.discard = true
			s.parsed = s.n
			return true, true
		}

		switch frame.type {
		case FRAME_HEADERS:
			if t.ready {
				t.stream.failed = true
				connect_reset(&t.stream)
				s.discard = true
				s.parsed = s.n
				return true, true
			}

			if !qpack_out_room(&c.qpack, &c.decoder_out, 16) {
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

			if ack {
				if qe := qpack_ack_section(&c.qpack, &c.decoder_out, s.id); qe != nil {
					return true, false
				}
			}

			if he != nil {
				if he_scope == .Connection &&
				   he != .Limit_Exceeded &&
				   he != .Destination_Undersized {
					return true, client_fail_code(
						c,
						.Protocol,
						"tunnel compression",
						error_code_or(he, he_scope, .Qpack_Decompression_Failed),
					)
				}

				t.stream.failed = true
				connect_reset(&t.stream)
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

			if status >= 200 {
				t.status = http.HTTP_Status(status)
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

		c.pool_sessions = &pool.sessions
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

client_connect_open :: proc(t: ^Client_Connect) -> bool {
	return t != nil && t.owner != nil
}

client_connect_stream :: proc(t: ^Client_Connect) -> ^Connect_Stream {
	if t == nil {
		return nil
	}

	return &t.stream
}

client_connect_headers :: proc(t: ^Client_Connect) -> (status: http.HTTP_Status, headers: []Field) {
	if t == nil || !t.ready {
		return .None, nil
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

Connect_Stream :: struct {
	transport:                                                    ^quic.Connection,
	id:                                                           u64,
	input, output:                                                [CONNECT_BUFFER]u8,
	input_n, output_n, output_at:                                 int,
	remote_fin, local_fin, fin_sent, cancelled, failed, accepted: bool,
	app_done, dropped:                                            bool,
	end_read:                                                     bool,
	reset_code:                                                   Maybe(u64),
	peer_known:                                                   bool,
	frame_remaining, frame_type:                                  u64,
	closing_us:                                                   i64,
}

connect_read :: proc(s: ^Connect_Stream, dst: []u8) -> (int, Connect_IO_Status) {
	if s == nil || s.cancelled {
		return 0, .Cancelled
	}

	if s.failed {
		return 0, .Failed
	}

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

connect_reset_code :: proc(s: ^Connect_Stream, code: u64) {
	if s == nil {
		return
	}

	s.cancelled = true

	if s.transport != nil {
		if s.peer_known {
			_ = quic.stop_sending_with_error(s.transport, s.id, code)
		}

		_ = quic.reset_stream_with_error(s.transport, s.id, code)
	}
}

connect_stream_status :: proc(
	s: ^Connect_Stream,
) -> (readable, writable: int, remote_fin, cancelled: bool) {
	if s == nil {
		return 0, 0, false, true
	}

	readable = s.input_n
	remote_fin = s.remote_fin
	cancelled = s.cancelled || s.transport == nil && s.input_n == 0

	if cancelled || s.failed || s.local_fin || s.transport == nil {
		return
	}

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
				request_phase_begin(
					s,
					slot,
					.Connect_Closing,
					s.config.request_phases.connect_close,
					transport_now(),
				)
			} else {
				assert(endpoint.app_done, "a tunnel closes once its application is done")
				duration := live_request_timeout(s.config^)
				endpoint.closing_us = transport_now_us() + duration_us(duration)
			}
		case .Failed:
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

	if endpoint.fin_sent &&
	   endpoint.remote_fin &&
	   (endpoint.app_done || slot.response.duplex.resume == nil) {
		slot.request.completed = true
		slot.sent = true
		live_release(s, slot, .Completed)
	} else if endpoint.app_done &&
	   endpoint.closing_us != 0 &&
	   transport_now_us() >= endpoint.closing_us {
		connect_reset(endpoint)
		live_release(s, slot, .Deadline)
	}

	return true
}

extended_release :: proc(s: ^Live, slot: ^In_Stream) {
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

	if slot.fin && !blocked && (slot.parsed != slot.contig || slot.connect.frame_remaining != 0) {
		die_h3(s, "truncated frame", connection_error(.H3_Frame_Error))
		return false
	}

	return true
}

MAX_CLIENT_CERTIFICATES :: 8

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
