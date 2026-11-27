package tls

import "core:bytes"
import "core:crypto"
import "core:crypto/aead"
import "core:crypto/hash"
import "core:crypto/hkdf"
import "core:crypto/hmac"
import transport "core:net"
import "core:time"

// The engine keeps its deadlines on the wall clock; a connection takes a
// monotonic tick. Each is the other, the same time from now.
@(private)
deadline_time :: proc(tick: time.Tick) -> time.Time {
	if tick == {} {
		return {}
	}
	return time.time_add(time.now(), time.tick_diff(time.tick_now(), tick))
}

@(private)
deadline_tick :: proc(deadline: time.Time) -> time.Tick {
	if deadline == {} {
		return {}
	}
	tick := time.tick_add(time.tick_now(), time.diff(time.now(), deadline))
	// The zero tick means no deadline; a real one never maps onto it.
	if tick == {} {
		return time.Tick{_nsec = 1}
	}
	return tick
}

// Record headers and plaintext validation

RECORD_HEADER_SIZE :: TLS_RECORD_HEADER_SIZE

MAX_PLAINTEXT_SIZE :: TLS13_MAX_RECORD_SIZE
MAX_CIPHERTEXT_SIZE :: MAX_PLAINTEXT_SIZE + 256

@(private)
TLS_Legacy_Record_Version :: distinct u16

@(private)
LEGACY_TLS_1_0 :: cast(TLS_Legacy_Record_Version)0x0301
@(private)
LEGACY_TLS_1_2 :: cast(TLS_Legacy_Record_Version)0x0303

TLS_Content_Type :: Content_Type


@(private)
Record_Header :: struct {
	content_type:   TLS_Content_Type,
	legacy_version: TLS_Legacy_Record_Version,
	length:         u16,
}

@(private)
Record_Error :: enum {
	None,
	Unknown_Content_Type,
	Unexpected_Content_Type,
	Record_Oversized,
	Empty_Handshake,
	Invalid_Alert_Length,
	Invalid_Change_Cipher_Spec_Length,
}

@(private)
record_header_encode :: proc(header: Record_Header) -> [5]u8 {
	version := cast(u16)header.legacy_version
	return {
		cast(u8)header.content_type,
		cast(u8)(version >> 8) & 0xff,
		cast(u8)version & 0xff,
		cast(u8)(header.length >> 8) & 0xff,
		cast(u8)header.length & 0xff,
	}
}

@(private)
record_header_decode :: proc(data: [5]u8) -> (header: Record_Header, error: Record_Error) {
	content_type := cast(TLS_Content_Type)data[0]

	#partial switch content_type {
	case .Change_Cipher_Spec, .Alert, .Handshake, .Application_Data:
		version := cast(u16)data[1] << 8 | cast(u16)data[2]
		header = {
			content_type   = cast(TLS_Content_Type)data[0],
			legacy_version = cast(TLS_Legacy_Record_Version)version,
			length         = cast(u16)data[3] << 8 | cast(u16)data[4],
		}
	case:
		return {}, .Unknown_Content_Type
	}

	return header, .None
}

@(private)
is_plaintext :: proc(content_type: TLS_Content_Type) -> bool {
	#partial switch content_type {
	case .Change_Cipher_Spec, .Alert, .Handshake:
		return true
	}
	return false
}

@(private)
record_header_validate_plaintext :: proc(header: Record_Header) -> Record_Error {
	if !is_plaintext(header.content_type) {
		return .Unexpected_Content_Type
	}

	if cast(int)header.length > MAX_PLAINTEXT_SIZE {
		return .Record_Oversized
	}

	#partial switch header.content_type {
	case .Handshake:
		if header.length == 0 {
			return .Empty_Handshake
		}

	case .Alert:
		if header.length != 2 {
			return .Invalid_Alert_Length
		}

	case .Change_Cipher_Spec:
		if header.length != 1 {
			return .Invalid_Change_Cipher_Spec_Length
		}
	}

	return .None
}

// Plaintext record I/O

@(private)
Record_Read_Error_Kind :: enum {
	None,
	Destination_Undersized,
	Header_Read_Failed,
	Invalid_Header,
	Body_Read_Failed,
}

@(private)
Record_Read_Error :: struct {
	kind:      Record_Read_Error_Kind,
	record:    Record_Error,
	transport: transport.Network_Error,
	received:  int, // Bytes received during the failed header/body read.
}

// Reads one unprotected TLS record.
//
// dst must hold MAX_PLAINTEXT_SIZE bytes.
// The returned body borrows dst.
//
// Destination_Undersized consumes no bytes and can be retried.
// Every other error requires abandoning this connection;
// this reader does not retain state for resuming failed reads.
@(private)
record_read_plaintext :: proc {
	record_read_plaintext_tcp,
	record_read_plaintext_conn,
}

// Compatibility entry point; the socket remains owned by the caller.
@(private)
record_read_plaintext_tcp :: proc(
	socket: transport.TCP_Socket,
	dst: []u8,
) -> (
	Record_Header,
	[]u8,
	Record_Read_Error,
) {
	tcp := transport.TCP_Connection {
		socket = socket,
	}
	return record_read_plaintext_conn(transport.tcp_connection(&tcp), dst)
}

@(private)
record_read_plaintext_conn :: proc(
	conn: transport.Connection,
	dst: []u8,
) -> (
	header: Record_Header,
	body: []u8,
	error: Record_Read_Error,
) {
	if len(dst) < MAX_PLAINTEXT_SIZE {
		return {}, nil, {kind = .Destination_Undersized}
	}

	wire_header: [RECORD_HEADER_SIZE]u8

	header_received, header_err := transport.read_exact(conn, wire_header[:])

	if header_err != nil {
		return {}, nil, {
			kind = .Header_Read_Failed,
			transport = header_err,
			received = header_received,
		}
	}

	decoded, decode_err := record_header_decode(wire_header)
	if decode_err != .None {
		return {}, nil, {kind = .Invalid_Header, record = decode_err}
	}

	header = decoded

	validation_err := record_header_validate_plaintext(header)
	if validation_err != .None {
		return header, nil, {kind = .Invalid_Header, record = validation_err}
	}

	body_buffer := dst[:cast(int)header.length]

	body_received, body_err := transport.read_exact(conn, body_buffer)

	if body_err != nil {
		return header, nil, {
			kind = .Body_Read_Failed,
			transport = body_err,
			received = body_received,
		}
	}

	return header, body_buffer, {}
}

// Authenticated record encryption

GCM_TAG_SIZE :: AEAD_TAG_SIZE
MAX_INNER_PLAINTEXT_SIZE :: MAX_PLAINTEXT_SIZE + 1
@(private)
Record_Protection_Error :: enum {
	None,
	Invalid_State,
	Key_Usage_Limit,
	Destination_Undersized,
	Overlapping_Buffers,
	Header_Incomplete,
	Unexpected_Outer_Content_Type,
	Invalid_Legacy_Version,
	Record_Length_Mismatch,
	Ciphertext_Too_Short,
	Record_Oversized,
	Inner_Plaintext_Oversized,
	Authentication_Failed,
	Missing_Content_Type,
	Unexpected_Inner_Content_Type,
	Empty_Handshake,
	Invalid_Alert_Length,
}

// One direction under one set of traffic keys: upstream's Aead_State (AEAD
// context, IV, sequence and key generation) plus a fail-closed latch. Do not
// copy initialized state or share it between reading and writing: each
// direction has its own nonce sequence. Reinitialization is only safe when
// installing fresh traffic keys.
Record_Protection :: struct {
	using state: Aead_State,
	initialized: bool,
	failure:     Record_Protection_Error,
}

record_protection_init :: proc {
	record_protection_init_secret,
	record_protection_init_key,
	record_protection_install,
}

// Derives the key and IV of one traffic secret of suite with upstream's
// update_connection_aead and installs them at sequence zero.
@(private)
record_protection_init_secret :: proc(state: ^Record_Protection, suite: Cipher_Suite, traffic_secret: []u8) {
	if state == nil {
		return
	}

	scratch: Connection_Secrets
	defer clear_connection_secrets(&scratch)

	schedule_load_secret(&scratch, suite, traffic_secret, true)
	update_connection_aead(&scratch, true, false)
	record_protection_install(state, &scratch.client_aead)
}

// AES-128-GCM with an explicit key and IV, for peers that hold raw keys.
@(private)
record_protection_init_key :: proc(state: ^Record_Protection, key: [16]u8, iv: [12]u8) {
	if state == nil {
		return
	}

	record_protection_clear(state)
	key_copy := key
	defer crypto.zero_explicit(&key_copy, size_of(key_copy))

	aead.init(&state.ctx, .AES_GCM_128, key_copy[:])
	state.iv = iv
	state.initialized = true
}

// Takes over an AEAD state the schedule just derived. The source keeps its
// generation counter and loses its key, so one direction's keys live in
// exactly one place.
@(private)
record_protection_install :: proc(state: ^Record_Protection, derived: ^Aead_State) {
	if state == nil || derived == nil {
		return
	}

	record_protection_clear(state)
	state.state = derived^
	state.seq = 0
	state.initialized = true

	aead.reset(&derived.ctx)
	crypto.zero_explicit(&derived.iv, size_of(derived.iv))
}

record_protection_clear :: proc(state: ^Record_Protection) {
	if state != nil {
		crypto.zero_explicit(state, size_of(Record_Protection))
	}
}

// Records one direction may protect under one key before it must be rekeyed.
@(private)
record_protection_limit :: proc(state: ^Record_Protection) -> u64 {
	return AEAD_REKEY_SEQ[aead.algorithm(&state.ctx)]
}

// Records a peer may send under one key before this endpoint stops
// accepting them. The rekey bound binds the sender; the receiver fails
// only at the abort bound (RFC 8446 section 5.5). Zero means no bound.
@(private)
record_receive_limit :: proc(state: ^Record_Protection) -> u64 {
	limit := AEAD_ABORT_SEQ[aead.algorithm(&state.ctx)]
	return limit if limit != 0 else AEAD_REKEY_SEQ[aead.algorithm(&state.ctx)]
}

// Whether a direction may take another key. RFC 8446, section 4.7.3 stops
// AES-128-GCM after 2^48 of them; the other suites have no such bound.
@(private)
record_protection_can_rekey :: proc(state: ^Record_Protection) -> bool {
	if aead.algorithm(&state.ctx) == .AES_GCM_128 {
		return state.gen + 1 != 1 << 48
	}
	return true
}

// Produces a complete TLSCiphertext record without optional zero padding.
// dst and body must not overlap. Invalid local arguments consume no nonce and
// can be corrected and retried. The caller must send the returned record once.
@(private)
engine_record_seal :: proc(
	state: ^Record_Protection,
	dst: []u8,
	content_type: TLS_Content_Type,
	body: []u8,
) -> (
	written: int,
	error: Record_Protection_Error,
) {
	if err := protection_state_validate(state, false); err != .None {
		return 0, err
	}

	if err := protection_content_validate(content_type, len(body)); err != .None {
		return 0, err
	}

	inner_size := len(body) + 1
	encrypted_size := inner_size + GCM_TAG_SIZE
	wire_size := RECORD_HEADER_SIZE + encrypted_size
	if len(dst) < wire_size {
		return 0, .Destination_Undersized
	}

	if bytes.alias(dst[:wire_size], body) {
		return 0, .Overlapping_Buffers
	}

	header := record_header_encode(
		{
			content_type = .Application_Data,
			legacy_version = LEGACY_TLS_1_2,
			length = cast(u16)encrypted_size,
		},
	)
	copy(dst[:RECORD_HEADER_SIZE], header[:])
	inner := dst[RECORD_HEADER_SIZE:][:inner_size]
	copy(inner, body)
	inner[len(body)] = cast(u8)content_type
	nonce := protection_nonce(state)
	aead.seal_ctx(
		&state.ctx,
		inner,
		dst[RECORD_HEADER_SIZE + inner_size:wire_size],
		nonce[:],
		dst[:RECORD_HEADER_SIZE],
		inner,
	)
	state.seq += 1
	return wire_size, .None
}

// Authenticates and opens one complete TLSCiphertext record. dst needs room
// for the inner plaintext (ciphertext length minus the 16-byte AEAD tag), which
// includes content type and padding. Returned content borrows dst. dst and
// wire must not overlap. Destination/alias errors are retryable without nonce
// consumption; malformed records and authentication failures poison the state.
@(private)
engine_record_open :: proc(
	state: ^Record_Protection,
	dst: []u8,
	wire: []u8,
) -> (
	content_type: TLS_Content_Type,
	body: []u8,
	error: Record_Protection_Error,
) {
	return record_open_any(state, dst, wire, false)
}

// engine_record_open for a record that may have been sealed under another key:
// a client's 0-RTT record that the server skips (RFC 8446 section 4.2.10). An
// authentication failure returns .Authentication_Failed with dst wiped and
// leaves the state as it was, key and sequence number included. Every other
// error poisons the state as engine_record_open does.
@(private)
record_trial_open :: proc(
	state: ^Record_Protection,
	dst: []u8,
	wire: []u8,
) -> (
	content_type: TLS_Content_Type,
	body: []u8,
	error: Record_Protection_Error,
) {
	return record_open_any(state, dst, wire, true)
}

@(private)
record_open_any :: proc(
	state: ^Record_Protection,
	dst: []u8,
	wire: []u8,
	trial: bool,
) -> (
	content_type: TLS_Content_Type,
	body: []u8,
	error: Record_Protection_Error,
) {
	if err := protection_state_validate(state, true); err != .None {
		return {}, nil, err
	}

	inner_size, size_error := record_open_inner_size(state, wire)
	if size_error != .None {
		return {}, nil, size_error
	}

	if len(dst) < inner_size {
		return {}, nil, .Destination_Undersized
	}

	if bytes.alias(dst[:inner_size], wire) {
		return {}, nil, .Overlapping_Buffers
	}

	inner := dst[:inner_size]
	nonce := protection_nonce(state)
	valid := aead.open_ctx(
		&state.ctx,
		inner,
		nonce[:],
		wire[:RECORD_HEADER_SIZE],
		wire[RECORD_HEADER_SIZE:][:inner_size],
		wire[RECORD_HEADER_SIZE + inner_size:],
	)
	if !valid {
		// core:crypto/aead also clears this slice on failure. Keep the TLS
		// boundary explicit so no unauthenticated plaintext can escape.
		crypto.zero_explicit(raw_data(inner), len(inner))
		if trial {
			return {}, nil, .Authentication_Failed
		}
		return {}, nil, protection_fail(state, .Authentication_Failed)
	}

	at := inner_size - 1
	for at >= 0 && inner[at] == 0 {
		at -= 1
	}
	if at < 0 {
		crypto.zero_explicit(raw_data(inner), len(inner))
		return {}, nil, protection_fail(state, .Missing_Content_Type)
	}

	content_type = cast(TLS_Content_Type)inner[at]
	if err := protection_content_validate(content_type, at); err != .None {
		crypto.zero_explicit(raw_data(inner), len(inner))
		return {}, nil, protection_fail(state, err)
	}

	state.seq += 1
	return content_type, inner[:at], .None
}

@(private)
record_open_inner_size :: proc(
	state: ^Record_Protection,
	wire: []u8,
) -> (
	int,
	Record_Protection_Error,
) {
	if len(wire) < RECORD_HEADER_SIZE {
		return 0, protection_fail(state, .Header_Incomplete)
	}

	if wire[0] != cast(u8)TLS_Content_Type.Application_Data {
		return 0, protection_fail(state, .Unexpected_Outer_Content_Type)
	}

	if wire[1] != 3 || wire[2] != 3 {
		return 0, protection_fail(state, .Invalid_Legacy_Version)
	}

	encrypted_size := cast(int)wire[3] << 8 | cast(int)wire[4]
	if encrypted_size > MAX_CIPHERTEXT_SIZE {
		return 0, protection_fail(state, .Record_Oversized)
	}

	if len(wire) != RECORD_HEADER_SIZE + encrypted_size {
		return 0, protection_fail(state, .Record_Length_Mismatch)
	}

	if encrypted_size < GCM_TAG_SIZE + 1 {
		return 0, protection_fail(state, .Ciphertext_Too_Short)
	}

	inner_size := encrypted_size - GCM_TAG_SIZE
	// Padding counts toward this limit too (RFC 8446 section 5.4).
	if inner_size > MAX_INNER_PLAINTEXT_SIZE {
		return 0, protection_fail(state, .Inner_Plaintext_Oversized)
	}

	return inner_size, .None
}

@(private)
protection_content_validate :: proc(
	content_type: TLS_Content_Type,
	size: int,
) -> Record_Protection_Error {
	if size > MAX_PLAINTEXT_SIZE {
		return .Inner_Plaintext_Oversized
	}

	#partial switch content_type {
	case .Application_Data:
	case .Handshake:
		if size == 0 {
			return .Empty_Handshake
		}

	case .Alert:
		if size != 2 {
			return .Invalid_Alert_Length
		}

	case:
		return .Unexpected_Inner_Content_Type
	}
	return .None
}

@(private)
protection_state_validate :: proc(state: ^Record_Protection, receive: bool) -> Record_Protection_Error {
	if state == nil {
		return .Invalid_State
	}

	if state.failure != .None {
		return state.failure
	}

	if !state.initialized {
		return .Invalid_State
	}

	limit := record_receive_limit(state) if receive else record_protection_limit(state)
	if state.seq >= limit {
		return protection_fail(state, .Key_Usage_Limit)
	}

	return .None
}

@(private)
protection_nonce :: proc(state: ^Record_Protection) -> [AEAD_IV_SIZE]u8 {
	nonce := state.iv
	for i in 0 ..< 8 {
		nonce[11 - i] ~= cast(u8)(state.seq >> cast(uint)(i * 8))
	}
	return nonce
}

@(private)
protection_fail :: proc(
	state: ^Record_Protection,
	err: Record_Protection_Error,
) -> Record_Protection_Error {
	aead.reset(&state.ctx)
	crypto.zero_explicit(&state.iv, size_of(state.iv))
	state.initialized = false
	state.failure = err
	return err
}


// Asynchronous record operations

@(private)
async_receive_start :: proc(conn: ^Async_Conn, deadline: time.Time) {
	if conn.rx.pending do return
	if conn.rx_expected == 0 do conn.rx_expected = RECORD_HEADER_SIZE
	if conn.rx_error != nil {
		async_queue(conn)
		return
	}
	error := transport.async_read(
		conn.transport,
		&conn.rx,
		conn.rx_wire[conn.rx_used:conn.rx_expected],
		deadline_tick(deadline),
	)
	if error != nil {
		conn.rx_error = error; async_queue(conn)
	}
}

@(private)
async_receive_done :: proc(op: ^transport.Async_Operation) {
	conn := cast(^Async_Conn)op.user_data
	n := op.result.count
	if n < 0 || n > conn.rx_expected - conn.rx_used {
		conn.rx_error = transport.Connection_Error.Invalid_Count
	} else {
		conn.rx_used += n
		conn.rx_error = op.result.err
		if n == 0 && conn.rx_error == nil do conn.rx_error = transport.Connection_Error.No_Progress
	}
	async_queue(conn)
}

// Returns a complete record without reading ahead into the next one. Partial
// record bytes survive read cancellation/timeouts, permitting a later retry.
@(private)
async_receive_record :: proc(conn: ^Async_Conn, deadline: time.Time) -> (Record_Header, bool) {
	if conn.rx.pending do return {}, false
	if conn.rx_expected == 0 do conn.rx_expected = RECORD_HEADER_SIZE
	if conn.rx_used == RECORD_HEADER_SIZE && conn.rx_expected == RECORD_HEADER_SIZE {
		header_bytes: [RECORD_HEADER_SIZE]u8
		copy(header_bytes[:], conn.rx_wire[:RECORD_HEADER_SIZE])
		header, err := record_header_decode(header_bytes)
		if err != .None || int(header.length) > MAX_CIPHERTEXT_SIZE {
			if err == .None do err = .Record_Oversized
			async_terminal(conn, transport.Connection_Error.Protocol_Failed, {kind = .Invalid_Record, record = err})
			return {}, false
		}
		conn.rx_expected += int(header.length)
	}
	if conn.rx_used == conn.rx_expected {
		header_bytes: [RECORD_HEADER_SIZE]u8
		copy(header_bytes[:], conn.rx_wire[:RECORD_HEADER_SIZE])
		header, _ := record_header_decode(header_bytes)
		// Full-record bytes win transient timeout/cancellation errors.
		if conn.rx_error == transport.Connection_Error.Cancelled || conn.rx_error == transport.TCP_Recv_Error.Timeout do conn.rx_error = nil
		return header, true
	}
	if conn.rx_error != nil {
		error := conn.rx_error
		if conn.protocol.phase == .Established &&
		   (error == transport.Connection_Error.Cancelled || error == transport.TCP_Recv_Error.Timeout) {
			conn.rx_error = nil
			async_emit(conn, .Read, error)
		} else {
			details := IO_Error {
				kind      = .Transport_Read_Failed,
				transport = error,
			}
			if error == transport.Connection_Error.Peer_Closed do details.kind = .Unexpected_EOF
			async_terminal(
				conn,
				error if \
					error != transport.Connection_Error.Peer_Closed else \
					transport.Connection_Error.Protocol_Failed,
				details,
			)
		}
		return {}, false
	}
	async_receive_start(conn, deadline)
	return {}, false
}

@(private)
async_record_consumed :: proc(conn: ^Async_Conn) {
	conn.rx_used, conn.rx_expected = 0, 0
	crypto.zero_explicit(&conn.rx_plain, size_of(conn.rx_plain))
}

@(private)
async_send_start :: proc(
	conn: ^Async_Conn,
	kind: Async_Send_Kind,
	size: int,
	deadline: time.Time,
) {
	conn.tx_kind, conn.tx_size = kind, size
	error := transport.async_write(conn.transport, &conn.tx, conn.tx_wire[:size], deadline_tick(deadline))
	if error != nil {
		conn.tx.result = {
			err = error,
		}
		conn.tx_done = true
		async_queue(conn)
	}
}

@(private)
async_send_done :: proc(op: ^transport.Async_Operation) {
	conn := cast(^Async_Conn)op.user_data
	conn.tx_done = true
	async_queue(conn)
}

@(private)
async_send_process :: proc(conn: ^Async_Conn) {
	kind := conn.tx_kind
	conn.tx_kind = .None
	error := conn.tx.result.err
	if conn.tx.result.count == conn.tx_size && (error == transport.Connection_Error.Cancelled || error == transport.TCP_Send_Error.Timeout) do error = nil
	if conn.tx.result.count != conn.tx_size || error != nil {
		if error == nil do error = transport.TCP_Send_Error.Unknown
		if kind == .Notify do conn.close_error = error
		details := IO_Error {
			kind        = .Transport_Write_Failed,
			transport   = error,
			transferred = conn.tx.result.count,
		}
		// A torn application record corrupts only the send direction. Every
		// other record (handshake, KeyUpdate, alert, close_notify) ends both.
		if kind == .Data && conn.protocol.phase == .Established {
			async_write_terminal(conn, error, details)
		} else {
			async_terminal(conn, error, details)
		}
		return
	}
	switch kind {
	case .Client_Auth:
		// The next handshake drive emits the remaining auth records or Finished.
	case .Hello, .Retry:
		conn.protocol.phase = .Awaiting_Server_Hello
	case .Finished:
		handshake_application_activate(&conn.protocol, false)
		async_handshake_complete(conn, {})
	case .Data:
		if conn.write_op != nil {
			conn.write_op.result.count += conn.tx_plain_count
			if conn.write_op.result.count == len(conn.write_buffer) do async_emit(conn, .Write, {})
		}
	case .Key_Update:
		application_rotate_send_key(&conn.protocol)
	case .Notify:
		conn.notify_sent = true
	case .Alert:
		// The handshake has failed; shutdown continues from the pump.
	case .None:
	}
}

// The handshake and connection key schedule is upstream's (internal.odin):
// Handshake_Keys carries the early, handshake and master secret, and
// Connection_Secrets the traffic secrets and AEAD state of the negotiated
// suite. This file adds what that schedule does not name: a PSK early secret,
// the secrets derived from a transcript digest (binder, early traffic,
// resumption), and the SHA-256 by-value forms the QUIC hooks and the pure
// codecs expose.

@(private)
Key_Schedule_Error :: enum {
	None,
	Invalid_Shared_Secret,
	Invalid_Client_Hello,
	Invalid_Server_Hello,
	Invalid_Secret_Length,
	Invalid_Label_Length,
	Context_Oversized,
	Output_Oversized,
}

// TLS 1.3 HKDF-Expand-Label (RFC 8446 section 7.1) for the hash of the suite.
// Performs all validation before writing dst. Labels exclude the "tls13 "
// prefix and must be nonempty; output is bounded by the hash's HKDF limit.
@(private)
engine_hkdf_expand_label :: proc(
	secret: []u8,
	label: string,
	label_context: []u8,
	dst: []u8,
	algorithm: hash.Algorithm = .SHA256,
) -> Key_Schedule_Error {
	digest_size := hash.DIGEST_SIZES[algorithm]
	if digest_size == 0 || len(secret) != digest_size {
		return .Invalid_Secret_Length
	}

	if len(label) < 1 || len(label) > 249 {
		return .Invalid_Label_Length
	}

	if len(label_context) > 255 {
		return .Context_Oversized
	}

	if len(dst) > 255 * digest_size {
		return .Output_Oversized
	}

	info: [2 + 1 + 255 + 1 + 255]u8
	info[0] = u8(len(dst) >> 8)
	info[1] = u8(len(dst))
	info[2] = u8(6 + len(label))
	copy(info[3:9], "tls13 ")
	copy(info[9:][:len(label)], label)

	at := 9 + len(label)
	info[at] = u8(len(label_context))
	at += 1
	copy(info[at:][:len(label_context)], label_context)
	at += len(label_context)

	hkdf.expand(algorithm, secret, info[:at], dst)
	return .None
}

// Every internal call uses secrets sized by their hash and known TLS labels,
// so label validation cannot fail unless this code is changed.
@(private)
schedule_expand :: proc(algorithm: hash.Algorithm, secret: []u8, label: string, context_bytes, dst: []u8) {
	err := engine_hkdf_expand_label(secret, label, context_bytes, dst, algorithm)
	assert(err == .None, "invalid internal TLS HKDF parameters")
}

// The current stage secret of keys: early, handshake or master.
@(private)
schedule_secret :: proc(keys: ^Handshake_Keys) -> []u8 {
	return keys.secret[:hash.DIGEST_SIZES[keys.hash]]
}

// Early secret of the schedule. An empty psk is the full handshake's zero
// IKM (upstream's init_handshake_keys); a resumption PSK replaces that IKM.
@(private)
schedule_init :: proc(keys: ^Handshake_Keys, algorithm: hash.Algorithm, psk: []u8 = nil) {
	init_handshake_keys(keys, algorithm)
	if len(psk) == 0 {
		return
	}

	zeroes: [hash.MAX_DIGEST_SIZE]u8
	hkdf.extract(algorithm, zeroes[:hash.DIGEST_SIZES[algorithm]], psk, schedule_secret(keys))
}

// Derive-Secret(stage secret, label, transcript) for a transcript digest.
@(private)
schedule_derive_secret :: proc(keys: ^Handshake_Keys, label: string, transcript_digest: []u8, dst: []u8) {
	schedule_expand(keys.hash, schedule_secret(keys), label, transcript_digest, dst)
}

// The Finished MAC over a transcript digest (RFC 8446 section 4.4.4), also the
// PSK binder when base_key is the binder key. dst holds one digest.
@(private)
schedule_finished_mac :: proc(algorithm: hash.Algorithm, base_key, transcript_digest, dst: []u8) {
	finished_key_storage: [hash.MAX_DIGEST_SIZE]u8
	defer crypto.zero_explicit(&finished_key_storage, size_of(finished_key_storage))

	finished_key := finished_key_storage[:hash.DIGEST_SIZES[algorithm]]
	schedule_expand(algorithm, base_key, "finished", nil, finished_key)
	hmac.sum(algorithm, dst, transcript_digest, finished_key)
}

// Loads one traffic secret of suite into the role's slot of scratch secrets,
// so upstream's per-direction derivations can run on a secret that was
// exported, stored or received as an event.
@(private)
schedule_load_secret :: proc(secrets: ^Connection_Secrets, suite: Cipher_Suite, traffic_secret: []u8, is_client: bool) {
	secrets.hash = CIPHER_SUITE_HASH[suite]
	secrets.aead = CIPHER_SUITE_AEAD[suite]
	secrets.is_client = is_client
	if is_client {
		copy(secrets.client_secret[:], traffic_secret)
	} else {
		copy(secrets.server_secret[:], traffic_secret)
	}
}

@(private)
schedule_message_valid :: proc(wire: []u8, message_type: Handshake_Type) -> bool {
	if len(wire) < 4 || wire[0] != u8(message_type) {
		return false
	}

	body_size := int(wire[1]) << 16 | int(wire[2]) << 8 | int(wire[3])
	return body_size == len(wire) - 4
}

// SHA-256 by-value forms
//
// TLS_AES_128_GCM_SHA256 only: the secrets QUIC consumes and the pure codecs
// the tests and harnesses drive. They hold no schedule logic of their own
// beyond naming the labels for a transcript digest.

@(private)
Handshake_Secrets :: struct {
	handshake_secret:      [32]u8,
	client_traffic_secret: [32]u8,
	server_traffic_secret: [32]u8,
	client_key:            [16]u8,
	server_key:            [16]u8,
	client_iv:             [12]u8,
	server_iv:             [12]u8,
}

// AES-128-GCM/SHA-256 handshake schedule (RFC 8446 sections 7.1, 7.3).
// psk is empty for a full handshake (zero IKM). A 32-byte resumption PSK
// selects psk_dhe_ke. This does not derive early traffic keys or a replay window.
// Hashes exact ClientHello || ServerHello handshake messages, including their
// four-byte headers and excluding record headers. Message semantics must have
// been checked by the handshake layer; this procedure checks framing only.
// The returned secrets remain unauthenticated until CertificateVerify and
// Finished verification complete. The caller owns and must clear the result.
@(private)
handshake_secrets_derive :: proc(
	shared_secret: [32]u8,
	client_hello: []u8,
	server_hello: []u8,
	transcript_prefix: []u8 = nil,
	psk: []u8 = nil,
) -> (
	secrets: Handshake_Secrets,
	err: Key_Schedule_Error,
) {
	if !schedule_message_valid(client_hello, .Client_Hello) {
		return {}, .Invalid_Client_Hello
	}

	if !schedule_message_valid(server_hello, .Server_Hello) {
		return {}, .Invalid_Server_Hello
	}

	t: Handshake_Transcript
	transcript_init(&t)
	transcript_update(&t, transcript_prefix)
	transcript_update(&t, client_hello)
	transcript_update(&t, server_hello)
	return handshake_secrets_derive_from_hash(shared_secret, transcript_snapshot(&t), psk)
}

// The caller has validated message framing/order. Hash CH through SH inclusive,
// with the synthetic message_hash prefix when retry was accepted. Returned
// client/server directions are protocol roles, independent of the local role.
@(private)
handshake_secrets_derive_from_hash :: proc(
	shared_secret: [32]u8,
	transcript_hash: [32]u8,
	psk: []u8 = nil,
) -> (secrets: Handshake_Secrets, err: Key_Schedule_Error) {
	shared := shared_secret
	defer crypto.zero_explicit(&shared, size_of(shared))

	if len(psk) != 0 && len(psk) != 32 {
		return {}, .Invalid_Secret_Length
	}

	if crypto.is_zero_constant_time(shared[:]) == 1 {
		return {}, .Invalid_Shared_Secret
	}

	keys: Handshake_Keys
	defer clear_handshake_keys(&keys)

	schedule_init(&keys, .SHA256, psk)
	update_handshake_keys(&keys, shared[:])
	copy(secrets.handshake_secret[:], schedule_secret(&keys))

	digest := transcript_hash
	schedule_derive_secret(&keys, "c hs traffic", digest[:], secrets.client_traffic_secret[:])
	schedule_derive_secret(&keys, "s hs traffic", digest[:], secrets.server_traffic_secret[:])
	secrets.client_key, secrets.client_iv = traffic_key_iv(secrets.client_traffic_secret)
	secrets.server_key, secrets.server_iv = traffic_key_iv(secrets.server_traffic_secret)
	return secrets, .None
}

// Finished verification and application key derivation

FINISHED_MESSAGE_SIZE :: 4 + 32
@(private)
MAX_FINISHED_MESSAGE_SIZE :: 4 + MAX_TRANSCRIPT_HASH_SIZE

@(private)
Finished_Error :: enum {
	None,
	Destination_Undersized,
	Invalid_Length,
	Unexpected_Handshake_Type,
	Verification_Failed,
}

Application_Secrets :: struct {
	master_secret:         [32]u8,
	client_traffic_secret: [32]u8,
	server_traffic_secret: [32]u8,
	client_key:            [16]u8,
	server_key:            [16]u8,
	client_iv:             [12]u8,
	server_iv:             [12]u8,
}

// RFC 8446 section 4.4.4. transcript_hash excludes the Finished being
// generated/verified, but includes all preceding handshake message headers.
@(private)
finished_verify_data :: proc(traffic_secret: [32]u8, transcript_hash: [32]u8) -> (verify_data: [32]u8) {
	secret := traffic_secret
	defer crypto.zero_explicit(&secret, size_of(secret))

	digest := transcript_hash
	schedule_finished_mac(.SHA256, secret[:], digest[:], verify_data[:])
	return
}

// Takes exactly one complete SHA-256 Finished handshake message. MAC bytes
// are compared in constant time after checking the public framing fields.
@(private)
engine_finished_verify :: proc(
	message: []u8,
	traffic_secret: [32]u8,
	transcript_hash: [32]u8,
) -> Finished_Error {
	if len(message) != FINISHED_MESSAGE_SIZE {
		return .Invalid_Length
	}

	if message[0] != u8(Handshake_Type.Finished) {
		return .Unexpected_Handshake_Type
	}

	if message[1] != 0 || message[2] != 0 || message[3] != 32 {
		return .Invalid_Length
	}

	expected := finished_verify_data(traffic_secret, transcript_hash)
	defer crypto.zero_explicit(&expected, size_of(expected))

	if crypto.compare_constant_time(message[4:], expected[:]) != 1 {
		return .Verification_Failed
	}

	return .None
}

finished_encode :: proc(
	dst: []u8,
	traffic_secret: [32]u8,
	transcript_hash: [32]u8,
) -> (
	written: int,
	err: Finished_Error,
) {
	if len(dst) < FINISHED_MESSAGE_SIZE {
		return 0, .Destination_Undersized
	}

	verify_data := finished_verify_data(traffic_secret, transcript_hash)
	defer crypto.zero_explicit(&verify_data, size_of(verify_data))

	finished_header_encode(dst, 32)
	copy(dst[4:FINISHED_MESSAGE_SIZE], verify_data[:])
	return FINISHED_MESSAGE_SIZE, .None
}

@(private)
finished_header_encode :: proc(dst: []u8, verify_data_size: int) {
	dst[0] = u8(Handshake_Type.Finished)
	dst[1] = 0
	dst[2] = 0
	dst[3] = u8(verify_data_size)
}

// RFC 8446 sections 7.1 and 7.3. The hash includes the server Finished but
// excludes client Finished. Only install/use these keys after authenticating
// the server and its Finished, and send client Finished under handshake keys.
// The caller owns the returned secrets and must erase them when no longer used.
@(private)
application_secrets_derive :: proc(
	handshake_secret: [32]u8,
	server_finished_transcript_hash: [32]u8,
) -> (
	secrets: Application_Secrets,
) {
	keys: Handshake_Keys
	defer clear_handshake_keys(&keys)

	// Stage the handshake secret, then let upstream take it to the master secret.
	init_handshake_keys(&keys, .SHA256)
	local := handshake_secret
	defer crypto.zero_explicit(&local, size_of(local))
	copy(schedule_secret(&keys), local[:])

	zeroes: [32]u8
	update_handshake_keys(&keys, zeroes[:])
	copy(secrets.master_secret[:], schedule_secret(&keys))

	digest := server_finished_transcript_hash
	schedule_derive_secret(&keys, "c ap traffic", digest[:], secrets.client_traffic_secret[:])
	schedule_derive_secret(&keys, "s ap traffic", digest[:], secrets.server_traffic_secret[:])
	secrets.client_key, secrets.client_iv = traffic_key_iv(secrets.client_traffic_secret)
	secrets.server_key, secrets.server_iv = traffic_key_iv(secrets.server_traffic_secret)
	return secrets
}

// RFC 8446 section 7.2. Install the result only after sending/receiving the
// KeyUpdate record using the old key, and reset that direction's sequence.
traffic_secret_update :: proc(secret: [32]u8) -> (updated: [32]u8) {
	scratch: Connection_Secrets
	defer clear_connection_secrets(&scratch)

	local := secret
	defer crypto.zero_explicit(&local, size_of(local))

	schedule_load_secret(&scratch, .TLS_AES_128_GCM_SHA256, local[:], true)
	update_connection_secret(&scratch, true)
	copy(updated[:], scratch.client_secret[:32])
	return
}

traffic_key_iv :: proc(secret: [32]u8) -> (key: [16]u8, iv: [12]u8) {
	local := secret
	defer crypto.zero_explicit(&local, size_of(local))

	schedule_expand(.SHA256, local[:], "key", nil, key[:])
	schedule_expand(.SHA256, local[:], "iv", nil, iv[:])
	return key, iv
}

// Transcript hash of the negotiated cipher suite. Feed exact handshake bytes
// (including headers), once and in order. Framing, message order and HRR
// eligibility belong to the caller. Retains only hash state and its partial
// block; no input borrows, complete transcript buffer or allocations.
@(private)
CLIENT_CERTIFICATE_VERIFY_CONTEXT :: "TLS 1.3, client CertificateVerify"

Handshake_Transcript :: hash.Context

// The largest transcript hash and traffic secret of a TLS 1.3 suite (SHA-384).
MAX_TRANSCRIPT_HASH_SIZE :: 48
MAX_MESSAGE_HASH_SIZE :: 4 + MAX_TRANSCRIPT_HASH_SIZE
@(private)
MAX_CERTIFICATE_VERIFY_INPUT_SIZE :: 64 + len(SERVER_CERTIFICATE_VERIFY_CONTEXT) + 1 + MAX_TRANSCRIPT_HASH_SIZE

@(private)
transcript_init :: proc(t: ^Handshake_Transcript, algorithm: hash.Algorithm = .SHA256) {
	hash.init(t, algorithm)
}

@(private)
transcript_update :: proc(t: ^Handshake_Transcript, bytes: []u8) {
	hash.update(t, bytes)
}

// Digest of the bytes fed so far, without finalizing the live state. dst must
// hold the digest of the transcript's algorithm; the result borrows dst.
transcript_hash :: proc(t: ^Handshake_Transcript, dst: []u8) -> []u8 {
	digest := dst[:hash.digest_size(t)]
	hash.final(t, digest, true)
	return digest
}

// SHA-256 transcripts only: the by-value digest of the fixed-size codecs.
@(private)
transcript_snapshot :: proc(t: ^Handshake_Transcript) -> (digest: [32]u8) {
	assert(hash.algorithm(t) == .SHA256, "tls: transcript_snapshot requires a SHA-256 transcript")
	hash.final(t, digest[:], true)
	return
}

// RFC 8446 section 4.4.1: replace CH1 by message_hash(Hash(CH1)). Call only
// after hashing the complete CH1 and before hashing the single accepted HRR.
@(private)
transcript_retry :: proc(t: ^Handshake_Transcript) {
	algorithm := hash.algorithm(t)
	digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
	digest := transcript_hash(t, digest_storage[:])

	message_storage: [MAX_MESSAGE_HASH_SIZE]u8
	message := transcript_message_hash_encode(message_storage[:], digest)

	transcript_init(t, algorithm)
	transcript_update(t, message)
}

// Writes the synthetic message_hash handshake message for digest into dst.
@(private)
transcript_message_hash_encode :: proc(dst: []u8, digest: []u8) -> []u8 {
	dst[0] = u8(Handshake_Type.Message_Hash)
	dst[1] = 0
	dst[2] = 0
	dst[3] = u8(len(digest))
	copy(dst[4:], digest)
	return dst[:4 + len(digest)]
}

@(private)
transcript_message_hash :: proc(digest: [32]u8) -> (message: [36]u8) {
	local := digest
	transcript_message_hash_encode(message[:], local[:])
	return
}

// Hash of the empty string for algorithm; the result borrows dst.
@(private)
transcript_empty_hash_into :: proc(algorithm: hash.Algorithm, dst: []u8) -> []u8 {
	return hash.hash_bytes_to_buffer(algorithm, nil, dst)
}

@(private)
transcript_empty_hash :: proc() -> (digest: [32]u8) {
	transcript_empty_hash_into(.SHA256, digest[:])
	return
}

// The bytes covered by a CertificateVerify signature (RFC 8446 section 4.4.3).
// The role is the signer, independently of which side consumes this input.
// The result borrows dst, which must hold MAX_CERTIFICATE_VERIFY_INPUT_SIZE.
@(private)
certificate_verify_content :: proc(dst: []u8, transcript_hash: []u8, server: bool) -> []u8 {
	for i in 0 ..< 64 {
		dst[i] = 0x20
	}

	label := CLIENT_CERTIFICATE_VERIFY_CONTEXT
	if server {
		label = SERVER_CERTIFICATE_VERIFY_CONTEXT
	}

	at := 64
	at += copy(dst[at:], transmute([]u8)label)
	dst[at] = 0
	at += 1
	at += copy(dst[at:], transcript_hash)
	return dst[:at]
}

// SHA-256 transcript form of certificate_verify_content.
@(private)
certificate_verify_input :: proc(digest: [32]u8, server: bool) -> (signed: [64 + len(SERVER_CERTIFICATE_VERIFY_CONTEXT) + 1 + 32]u8) {
	local := digest
	certificate_verify_content(signed[:], local[:], server)
	return
}

@(private)
certificate_verify_digest :: proc(digest: [32]u8, server: bool) -> (out: [32]u8) {
	signed := certificate_verify_input(digest, server)
	hash.hash_bytes_to_buffer(.SHA256, signed[:], out[:])
	return
}
