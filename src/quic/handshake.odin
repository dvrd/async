package quic

import "core:bytes"
import "core:crypto"
import "core:crypto/aes"
import "core:crypto/x509"
import "core:mem"
import "core:time"
import "shared:async/tls"

// Client and server are the QUIC roles. 0-RTT is not a level. It is installed
// only by handshake_install_zero_rtt when the caller passes a replay-safe policy.
Role :: enum {
	Client,
	Server,
}

Encryption_Level :: enum {
	Initial,
	Handshake,
	One_RTT,
}

Session_Error :: enum {
	None,
	Invalid_State,
	Invalid_ALPN,
	Discarded,
	Zero_RTT_Disabled,
	Unauthenticated,
}

// Bounded CRYPTO buffers are caller-owned. Failure and level changes zero
// keys. 1-RTT open/seal waits until the client Finished is marked sent.
Handshake :: struct {
	role:                   Role,
	failed:                 bool,
	peer_authenticated:     bool,
	handshake_complete:     bool,
	initial_discarded:      bool,
	handshake_discarded:    bool,
	have_initial:           bool,
	have_handshake:         bool,
	have_one_rtt:           bool,
	initial:                Initial_Key_Pair,
	handshake_read:         Packet_Keys,
	handshake_write:        Packet_Keys,
	one_rtt_read:           Packet_Keys,
	one_rtt_write:          Packet_Keys,
	zero_rtt_write:         Packet_Keys,
	zero_rtt_read:          Packet_Keys,
	resumption_master:      [32]u8,
	have_resumption_master: bool,
	early_accepted:         bool,
	resumed:                bool,
	// When the server's verified leaf expires; tickets remembered carry it.
	peer_not_after:         time.Time,
	have_zero_rtt:          bool,
	handshake_secret:       [32]u8,
	client_finished:        [tls.FINISHED_MESSAGE_SIZE]u8,
	client_finished_len:    int,
	// Owned only for a mutual-auth flight; the legacy Finished stays inline.
	client_auth_flight:     []u8,
	client_auth_allocator:  mem.Allocator,
	crypto:                 [3]Crypto_Reassembly,
	largest_pn:             [3]u64,
	have_largest:           [3]bool,
	local_parameters:       []u8,
	// After a HelloRetryRequest, the transcript before the second
	// ClientHello (tls.Quic_Hello_Retry); borrowed, like local_parameters.
	retry_transcript:       []u8,
}

handshake_init :: proc(
	h: ^Handshake,
	role: Role,
	alpn: []string,
	initial_crypto, handshake_crypto, one_rtt_crypto: []u8,
	coverage: [3][]u8 = {},
) -> Session_Error {
	if h == nil {
		return .Invalid_State
	}

	handshake_release_client_flight(h)
	h^ = {}
	h.failed = true
	if role != .Client && role != .Server {
		return .Invalid_State
	}

	if tls.alpn_transport_offers(.QUIC, alpn) != nil {
		return .Invalid_ALPN
	}

	if crypto_reassembly_init(&h.crypto[0], initial_crypto, coverage[0]) != .None {
		return .Invalid_State
	}

	if crypto_reassembly_init(&h.crypto[1], handshake_crypto, coverage[1]) != .None {
		return .Invalid_State
	}

	if crypto_reassembly_init(&h.crypto[2], one_rtt_crypto, coverage[2]) != .None {
		return .Invalid_State
	}

	h.role = role
	h.failed = false
	return .None
}

handshake_fail :: proc(h: ^Handshake) {
	if h == nil {
		return
	}

	initial_key_pair_clear(&h.initial)
	packet_keys_clear(&h.handshake_read)
	packet_keys_clear(&h.handshake_write)
	packet_keys_clear(&h.one_rtt_read)
	packet_keys_clear(&h.one_rtt_write)
	packet_keys_clear(&h.zero_rtt_write)
	packet_keys_clear(&h.zero_rtt_read)
	crypto.zero_explicit(&h.resumption_master, size_of(h.resumption_master))
	h.have_resumption_master = false
	h.have_zero_rtt = false
	h.early_accepted = false
	h.resumed = false
	crypto.zero_explicit(&h.handshake_secret, size_of(h.handshake_secret))
	handshake_release_client_flight(h)
	crypto.zero_explicit(&h.client_finished, size_of(h.client_finished))
	h.client_finished_len = 0
	for i in 0 ..< 3 {
		crypto_reassembly_discard(&h.crypto[i])
	}

	h.have_initial = false
	h.have_handshake = false
	h.have_one_rtt = false
	h.peer_authenticated = false
	h.handshake_complete = false
	h.initial_discarded = true
	h.handshake_discarded = true
	h.largest_pn = {}
	h.have_largest = {}
	h.local_parameters = nil
	h.retry_transcript = nil
	h.failed = true
}

// Does not derive or retain the early secret unless policy is set. A nil policy
// is the default and returns Zero_RTT_Disabled without installing keys.
// early_secret is HKDF-Extract(0, PSK). client_hello must be the offered hello.
handshake_install_zero_rtt :: proc(
	h: ^Handshake,
	early_secret: []u8,
	policy: ^tls.Early_Data_Policy = nil,
	client_hello: []u8 = nil,
) -> Session_Error {
	if h == nil || h.failed {
		return .Discarded
	}

	if policy == nil || policy.allow == nil {
		return .Zero_RTT_Disabled
	}

	if h.have_zero_rtt || len(early_secret) != 32 || len(client_hello) == 0 {
		return .Invalid_State
	}

	secret: [32]u8
	copy(secret[:], early_secret)
	defer crypto.zero_explicit(&secret, size_of(secret))
	keys, err := tls.quic_early_packet_keys(secret, policy, client_hello)
	defer tls.quic_direction_keys_clear(&keys)
	if err != nil {
		return .Zero_RTT_Disabled
	}

	if packet_keys_set_aes(
		&h.zero_rtt_write,
		keys.key[:],
		keys.iv[:],
		keys.hp[:],
		keys.secret[:],
		false,
	) != .None {
		packet_keys_clear(&h.zero_rtt_write)
		return .Invalid_State
	}

	h.zero_rtt_write.zero_rtt = true
	h.have_zero_rtt = true
	return .None
}

handshake_install_initial :: proc(
	h: ^Handshake,
	original_destination_id: []u8,
) -> (Protection_Error, Session_Error) {
	if h == nil || h.failed {
		return .Invalid_Keys, .Discarded
	}

	if h.initial_discarded || h.have_initial {
		return .Invalid_Keys, .Invalid_State
	}

	pair, e := initial_keys_derive_v1(original_destination_id)
	defer initial_key_pair_clear(&pair)
	if e != .None {
		return e, .None
	}

	h.initial = pair
	h.have_initial = true
	return .None, .None
}

// Client only. A transcript or ALPN failure discards every key and CRYPTO buffer.
// After a HelloRetryRequest, client_hello is the second ClientHello and retry
// carries the transcript before it, which must outlive the handshake.
handshake_accept_client_hello :: proc(
	h: ^Handshake,
	shared_secret: [32]u8,
	client_hello, server_hello, local_parameters: []u8,
	session: ^tls.Session = nil,
	early_allowed: bool = false,
	retry: tls.Quic_Hello_Retry = {},
) -> tls.Error {
	shared := shared_secret
	defer crypto.zero_explicit(&shared, size_of(shared))
	if h == nil || h.role != .Client || h.failed || h.have_handshake {
		return tls.General_Error.Invalid_Config
	}

	keys, e := tls.quic_handshake_secrets(
		shared,
		client_hello,
		server_hello,
		local_parameters,
		session,
		early_allowed,
		retry,
	)
	defer tls.quic_handshake_keys_clear(&keys)
	if e != nil {
		handshake_fail(h)
		return e
	}

	if packet_keys_set_aes(
		   &h.handshake_write,
		   keys.client.key[:],
		   keys.client.iv[:],
		   keys.client.hp[:],
		   keys.client.secret[:],
		   false,
	   ) !=
		   .None ||
	   packet_keys_set_aes(
		   &h.handshake_read,
		   keys.server.key[:],
		   keys.server.iv[:],
		   keys.server.hp[:],
		   keys.server.secret[:],
		   false,
	   ) !=
		   .None {
		handshake_fail(h)
		return tls.Protocol_Error.Internal_Error
	}

	h.handshake_secret = keys.handshake_secret
	h.local_parameters = local_parameters
	h.retry_transcript = retry.transcript
	h.have_handshake = true
	return {}
}

// Existing TLS certificate, hostname, signature and Finished checks. Mismatched
// transport parameters fail before those checks and still discard handshake state.
handshake_authenticate_server :: proc(
	h: ^Handshake,
	client_hello, server_hello, handshake_messages: []u8,
	server_name: string,
	roots: []^x509.Certificate,
	now: time.Time,
	peer_parameters: []u8,
	certificates: []^tls.Certificate = nil,
	allocator: mem.Allocator = context.allocator,
	get_client_certificate: tls.Get_Client_Certificate = nil,
	get_client_certificate_user: rawptr = nil,
	session: ^tls.Session = nil,
	early_allowed: bool = false,
) -> tls.Error {
	if h == nil || h.role != .Client || h.failed || !h.have_handshake || h.peer_authenticated {
		return tls.General_Error.Invalid_Config
	}

	keys, finished, e := tls.quic_application_secrets_mutual(
		h.handshake_secret,
		client_hello,
		server_hello,
		handshake_messages,
		server_name,
		roots,
		now,
		h.local_parameters,
		peer_parameters,
		certificates,
		allocator,
		get_client_certificate,
		get_client_certificate_user,
		session,
		early_allowed,
		h.retry_transcript,
	)
	defer tls.quic_application_keys_clear(&keys)
	h.resumed = session != nil && len(handshake_messages) >= 4 && quic_server_resumed(server_hello)
	h.resumption_master = keys.resumption_master
	h.have_resumption_master = e == nil
	h.early_accepted = keys.early_accepted
	h.peer_not_after = keys.peer_not_after
	retained := false
	defer if !retained && raw_data(finished) != nil {
		crypto.zero_explicit(raw_data(finished), len(finished))
		delete(finished, allocator)
	}

	if e != nil {
		handshake_fail(h)
		return e
	}

	if packet_keys_set_aes(
		   &h.one_rtt_write,
		   keys.client.key[:],
		   keys.client.iv[:],
		   keys.client.hp[:],
		   keys.client.secret[:],
		   true,
	   ) !=
		   .None ||
	   packet_keys_set_aes(
		   &h.one_rtt_read,
		   keys.server.key[:],
		   keys.server.iv[:],
		   keys.server.hp[:],
		   keys.server.secret[:],
		   true,
	   ) !=
		   .None {
		handshake_fail(h)
		return tls.Protocol_Error.Internal_Error
	}

	if len(finished) == tls.FINISHED_MESSAGE_SIZE {
		copy(h.client_finished[:], finished)
	} else {
		h.client_auth_flight = finished
		h.client_auth_allocator = allocator
		retained = true
	}

	h.client_finished_len = len(finished)
	h.have_one_rtt = true
	h.peer_authenticated = true
	return {}
}

handshake_client_finished :: proc(h: ^Handshake) -> ([]u8, Session_Error) {
	if h == nil { return nil, .Unauthenticated }
	if h.failed { return nil, .Unauthenticated }
	if !h.peer_authenticated { return nil, .Unauthenticated }
	if h.client_finished_len < tls.FINISHED_MESSAGE_SIZE { return nil, .Unauthenticated }

	if h.client_finished_len > tls.FINISHED_MESSAGE_SIZE {
		if len(h.client_auth_flight) != h.client_finished_len {
			return nil, .Unauthenticated
		}

		return h.client_auth_flight, .None
	}

	return h.client_finished[:h.client_finished_len], .None
}

// Client has sent its Finished. 1-RTT packets stay refused until this call.
handshake_note_finished_sent :: proc(h: ^Handshake) -> Session_Error {
	if h == nil || h.failed {
		return .Discarded
	}

	if h.role != .Client { return .Unauthenticated }
	if !h.peer_authenticated { return .Unauthenticated }
	if h.client_finished_len < tls.FINISHED_MESSAGE_SIZE { return .Unauthenticated }

	h.handshake_complete = true
	return .None
}

// RFC 9001 section 4.9.1. Client drops Initial keys when it first sends Handshake.
// Server drops them when it first successfully processes Handshake.
handshake_note_handshake_packet :: proc(h: ^Handshake, sent: bool) -> Session_Error {
	if h == nil || h.failed {
		return .Discarded
	}

	drop := (h.role == .Client && sent) || (h.role == .Server && !sent)

	if !drop {
		return .None
	}

	return handshake_discard_initial(h)
}

handshake_discard_initial :: proc(h: ^Handshake) -> Session_Error {
	if h == nil || h.failed {
		return .Discarded
	}

	initial_key_pair_clear(&h.initial)
	crypto_reassembly_discard(&h.crypto[int(Encryption_Level.Initial)])
	h.have_initial = false
	h.initial_discarded = true
	h.largest_pn[int(Encryption_Level.Initial)] = 0
	h.have_largest[int(Encryption_Level.Initial)] = false
	return .None
}

handshake_discard_handshake_keys :: proc(h: ^Handshake) -> Session_Error {
	if h == nil || h.failed {
		return .Discarded
	}

	packet_keys_clear(&h.handshake_read)
	packet_keys_clear(&h.handshake_write)
	crypto.zero_explicit(&h.handshake_secret, size_of(h.handshake_secret))
	crypto_reassembly_discard(&h.crypto[int(Encryption_Level.Handshake)])
	h.have_handshake = false
	h.handshake_discarded = true
	h.largest_pn[int(Encryption_Level.Handshake)] = 0
	h.have_largest[int(Encryption_Level.Handshake)] = false
	h.local_parameters = nil
	if len(h.client_auth_flight) > 0 {
		handshake_release_client_flight(h)
		h.client_finished_len = 0
	}

	return .None
}

handshake_release_client_flight :: proc(h: ^Handshake) {
	if h == nil {
		return
	}

	if raw_data(h.client_auth_flight) != nil {
		crypto.zero_explicit(raw_data(h.client_auth_flight), len(h.client_auth_flight))
		delete(h.client_auth_flight, h.client_auth_allocator)
	}

	h.client_auth_flight = nil
	h.client_auth_allocator = {}
}

// Sender advances the 1-RTT write secret one phase. The read generation changes
// only when a peer packet opens under the next key and IV.
handshake_advance_one_rtt :: proc(h: ^Handshake) -> Session_Error {
	if e := handshake_one_rtt_ready(h); e != .None {
		return e
	}

	if packet_keys_advance(&h.one_rtt_write) != .None {
		return .Invalid_State
	}

	return .None
}

handshake_confirm_one_rtt :: proc(h: ^Handshake) -> Session_Error {
	if e := handshake_one_rtt_ready(h); e != .None {
		return e
	}

	if packet_keys_confirm_update(&h.one_rtt_write) != .None {
		return .Invalid_State
	}

	return .None
}

handshake_one_rtt_ready :: proc(h: ^Handshake) -> Session_Error {
	if h == nil || h.failed {
		return .Discarded
	}

	if h.role != .Client && h.role != .Server {
		return .Invalid_State
	}

	if !h.handshake_complete {
		return .Unauthenticated
	}

	if !h.have_one_rtt {
		return .Invalid_State
	}

	return .None
}

// Handshake keys are dropped only once the handshake is confirmed.
handshake_confirm :: proc(h: ^Handshake) -> Session_Error {
	if h == nil || h.failed {
		return .Discarded
	}

	if !h.handshake_complete {
		return .Unauthenticated
	}

	return handshake_discard_handshake_keys(h)
}

handshake_ingest_crypto :: proc(
	h: ^Handshake,
	level: Encryption_Level,
	offset: u64,
	data: []u8,
) -> Crypto_Error {
	if h == nil || h.failed {
		return .Discarded
	}

	if level == .Initial && h.initial_discarded || level == .Handshake && h.handshake_discarded {
		return .Discarded
	}

	e := crypto_reassembly_write(&h.crypto[int(level)], offset, data)

	if e == .Cap_Overflow || e == .Overlap_Mismatch || e == .Span_Exhausted {
		handshake_fail(h)
	}

	return e
}

// Records a packet number only after AEAD success. Reconstruction uses that
// space's largest; before any success the expected number is 0.
handshake_note_authenticated_pn :: proc(
	h: ^Handshake,
	level: Encryption_Level,
	full: u64,
) -> Protection_Error {
	if h == nil || h.failed {
		return .Invalid_Keys
	}

	if full > MAX_VARINT {
		return .Invalid_Packet_Number
	}

	i := int(level)

	if !h.have_largest[i] || full > h.largest_pn[i] {
		h.largest_pn[i] = full
		h.have_largest[i] = true
	}

	return .None
}

handshake_reconstruct_pn :: proc(
	h: ^Handshake,
	level: Encryption_Level,
	truncated: u64,
	pn_nbits: int,
) -> (
	u64,
	Protection_Error,
) {
	if h == nil || h.failed {
		return 0, .Invalid_Keys
	}

	i := int(level)

	return packet_number_reconstruct(h.have_largest[i], h.largest_pn[i], truncated, pn_nbits)
}

handshake_crypto_bytes :: proc(h: ^Handshake, level: Encryption_Level) -> ([]u8, Crypto_Error) {
	if h == nil || h.failed {
		return nil, .Discarded
	}

	return crypto_reassembly_bytes(&h.crypto[int(level)])
}

// The AES contexts of a Handshake's 1-RTT keys, which its owner keeps beside
// it (Connection.ciphers), keyed when the keys are installed or updated: every
// packet after the handshake uses them, so none keys AES. The Handshake does
// not hold them, so that its copies stay small; the other levels carry a few
// packets each and key per packet. The read keys' next and previous
// generations have theirs too (Packet_Generations), so that no open of a
// 1-RTT packet keys AES, whatever its key phase bit.
One_RTT_Ciphers :: struct {
	read, write:      Packet_Cipher,
	read_generations: Packet_Generations,
}

// Keys ciphers with h's 1-RTT keys.
one_rtt_ciphers_key :: proc(ciphers: ^One_RTT_Ciphers, h: ^Handshake) {
	packet_cipher_key(&ciphers.read, &h.one_rtt_read)
	packet_cipher_key(&ciphers.write, &h.one_rtt_write)
	packet_generations_key(&ciphers.read_generations, &h.one_rtt_read)
}

one_rtt_ciphers_wipe :: proc(ciphers: ^One_RTT_Ciphers) {
	packet_cipher_wipe(&ciphers.read)
	packet_cipher_wipe(&ciphers.write)
	packet_generations_wipe(&ciphers.read_generations)
}

// ciphers, when given, are h's 1-RTT ciphers (One_RTT_Ciphers), and so for
// the other procedures below.
handshake_payload_seal :: proc(
	h: ^Handshake,
	dst, header, plaintext: []u8,
	level: Encryption_Level,
	full_packet_number: u64,
	implementation := aes.DEFAULT_IMPLEMENTATION,
	ciphers: ^One_RTT_Ciphers = nil,
) -> (
	int,
	Protection_Error,
) {
	keys, e := handshake_direction_keys(h, level, true, ciphers)

	if e != .None {
		return 0, e
	}

	if level == .Initial {
		return initial_payload_seal(
			dst,
			header,
			plaintext,
			keys.initial,
			full_packet_number,
			implementation,
		)
	}

	return payload_seal(
		dst,
		header,
		plaintext,
		keys.packet,
		full_packet_number,
		implementation,
		keys.cipher,
	)
}

handshake_payload_open :: proc(
	h: ^Handshake,
	dst, header, ciphertext_and_tag: []u8,
	level: Encryption_Level,
	full_packet_number: u64,
	implementation := aes.DEFAULT_IMPLEMENTATION,
	ciphers: ^One_RTT_Ciphers = nil,
) -> (
	int,
	Protection_Error,
) {
	keys, e := handshake_direction_keys(h, level, false, ciphers)

	if e != .None {
		return 0, e
	}

	if level == .Initial {
		return initial_payload_open(
			dst,
			header,
			ciphertext_and_tag,
			keys.initial,
			full_packet_number,
			implementation,
		)
	}

	return payload_open(
		dst,
		header,
		ciphertext_and_tag,
		keys.packet,
		full_packet_number,
		implementation,
		keys.cipher,
		keys.generations,
	)
}

handshake_header_protection_apply :: proc(
	h: ^Handshake,
	packet: []u8,
	level: Encryption_Level,
	destination_id_len: int = 0,
	implementation := aes.DEFAULT_IMPLEMENTATION,
	ciphers: ^One_RTT_Ciphers = nil,
) -> Protection_Error {
	return handshake_header_protection(
		h,
		packet,
		level,
		destination_id_len,
		false,
		implementation,
		ciphers,
	)
}

handshake_header_protection_remove :: proc(
	h: ^Handshake,
	packet: []u8,
	level: Encryption_Level,
	destination_id_len: int = 0,
	implementation := aes.DEFAULT_IMPLEMENTATION,
	ciphers: ^One_RTT_Ciphers = nil,
) -> Protection_Error {
	return handshake_header_protection(
		h,
		packet,
		level,
		destination_id_len,
		true,
		implementation,
		ciphers,
	)
}

Direction_Keys :: struct {
	initial: ^Initial_Keys,
	packet:  ^Packet_Keys,
	// The 1-RTT keys' cipher, and for the read keys their other
	// generations', when the caller gave them; nil at the other levels.
	cipher:      ^Packet_Cipher,
	generations: ^Packet_Generations,
}

handshake_direction_keys :: proc(
	h: ^Handshake,
	level: Encryption_Level,
	send: bool,
	ciphers: ^One_RTT_Ciphers = nil,
) -> (
	Direction_Keys,
	Protection_Error,
) {
	if h == nil || h.failed {
		return {}, .Invalid_Keys
	}

	if level == .One_RTT && !h.handshake_complete {
		return {}, .Unauthenticated
	}

	switch level {
	case .Initial:
		if !h.have_initial || h.initial_discarded {
			return {}, .Invalid_Keys
		}

		keys := &h.initial.client

		if (h.role == .Client) != send {
			keys = &h.initial.server
		}

		return { initial = keys }, .None
	case .Handshake:
		if !h.have_handshake || h.handshake_discarded {
			return {}, .Invalid_Keys
		}

		keys := &h.handshake_write

		if !send {
			keys = &h.handshake_read
		}

		return { packet = keys }, .None
	case .One_RTT:
		if !h.have_one_rtt {
			return {}, .Invalid_Keys
		}

		keys := Direction_Keys {
			packet = &h.one_rtt_write if send else &h.one_rtt_read,
		}

		if ciphers != nil && send {
			keys.cipher = &ciphers.write
		}

		if ciphers != nil && !send {
			keys.cipher = &ciphers.read
			keys.generations = &ciphers.read_generations
		}

		return keys, .None
	}

	return {}, .Invalid_Header
}

handshake_header_protection :: proc(
	h: ^Handshake,
	packet: []u8,
	level: Encryption_Level,
	destination_id_len: int,
	remove: bool,
	implementation: aes.Implementation,
	ciphers: ^One_RTT_Ciphers,
) -> Protection_Error {
	keys, e := handshake_direction_keys(h, level, !remove, ciphers)

	if e != .None {
		return e
	}

	if level == .Initial {
		if remove {
			return initial_header_protection_remove(packet, keys.initial, implementation)
		}

		return initial_header_protection_apply(packet, keys.initial, implementation)
	}

	kind: Packet_Kind = .Handshake
	if level == .One_RTT {
		kind = .One_RTT
	}

	if remove {
		return header_protection_remove(
			packet,
			keys.packet,
			kind,
			destination_id_len,
			implementation,
			keys.cipher,
		)
	}

	return header_protection_apply(
		packet,
		keys.packet,
		kind,
		destination_id_len,
		implementation,
		keys.cipher,
	)
}

quic_server_resumed :: proc(hello: []u8) -> bool {
	parameters, e := tls.server_hello_decode(hello, true)

	return e == nil && parameters.psk_selected
}

// Legacy symbols remain source compatible; fragment density no longer uses a
// span table or returns Span_Exhausted. Normal TLS/H3 windows need no allocation.
CRYPTO_SPAN_CAP :: 32
// The largest window whose coverage a reassembly keeps inline (512 bytes):
// a QUIC connection's own handshake windows (CONNECTION_CRYPTO_BYTES) fit,
// and a larger window brings its coverage (crypto_reassembly_init), so a
// handshake an established connection keeps holds no coverage it does not
// use.
CRYPTO_INLINE_WINDOW_MAX :: 4096
CRYPTO_INLINE_COVERAGE_BYTES :: CRYPTO_INLINE_WINDOW_MAX / 8

Crypto_Error :: enum {
	None,
	Discarded,
	Cap_Overflow,
	Overlap_Mismatch,
	Span_Exhausted,
	Invalid_Input,
	Coverage_Required,
}

// buf and optional external coverage are borrowed. Inline coverage is a value,
// never a self-referential slice. Use clone for an independent transactional
// preview: copying only buf would alias external coverage supplied by a caller.
Crypto_Reassembly :: struct {
	buf:                                    []u8,
	span_count, contiguous, received_bytes: int,
	discarded:                              bool,
	// Its storage went back to its owner (connection_release_crypto): what
	// the peer sends at its level is dropped, not refused.
	released:                               bool,
	_external_coverage:                     []u8,
	_inline_coverage:                       [CRYPTO_INLINE_COVERAGE_BYTES]u8,
}

// Exact metadata budget; division avoids overflow for arbitrarily large slices.
crypto_reassembly_coverage_size :: proc(storage_bytes: int) -> int {
	if storage_bytes <= 0 {
		return 0
	}

	return storage_bytes / 8 + int(storage_bytes % 8 != 0)
}

crypto_reassembly_state_bytes :: proc(r: ^Crypto_Reassembly) -> []u8 {
	return (cast([^]u8)r)[:size_of(Crypto_Reassembly)]
}

crypto_reassembly_coverage :: proc(r: ^Crypto_Reassembly) -> []u8 {
	count := crypto_reassembly_coverage_size(len(r.buf))

	if len(r._external_coverage) >= count && count > 0 {
		return r._external_coverage[:count]
	}

	if count > len(r._inline_coverage) {
		return nil
	}

	return r._inline_coverage[:count]
}

// A larger window requires explicit caller-owned coverage; no clamp or hidden
// heap allocation occurs. All size/alias validation precedes any owner mutation.
crypto_reassembly_init :: proc(
	r: ^Crypto_Reassembly,
	storage: []u8,
	coverage: []u8 = nil,
) -> Crypto_Error {
	if r == nil { return .Invalid_Input }
	if len(storage) > 0 && raw_data(storage) == nil { return .Invalid_Input }
	if len(coverage) > 0 && raw_data(coverage) == nil { return .Invalid_Input }

	need := crypto_reassembly_coverage_size(len(storage))
	external: []u8
	if len(coverage) > 0 {
		if len(coverage) < need {
			return .Coverage_Required
		}

		external = coverage[:need]
	} else if need > CRYPTO_INLINE_COVERAGE_BYTES {
		return .Coverage_Required
	}

	state := crypto_reassembly_state_bytes(r)

	if bytes.alias(storage, state) { return .Invalid_Input }
	if bytes.alias(external, state) { return .Invalid_Input }
	if bytes.alias(storage, external) { return .Invalid_Input }

	r^ = {}
	r.buf = storage
	r._external_coverage = external
	if len(external) > 0 {
		crypto.zero_explicit(raw_data(external), len(external))
	}

	return .None
}

crypto_reassembly_discard :: proc(r: ^Crypto_Reassembly) {
	if r == nil {
		return
	}

	buf, external := r.buf, r._external_coverage

	if len(buf) > 0 && raw_data(buf) != nil {
		crypto.zero_explicit(raw_data(buf), len(buf))
	}

	if len(external) > 0 && raw_data(external) != nil {
		crypto.zero_explicit(raw_data(external), len(external))
	}

	r^ = {}
	r.buf = buf
	r._external_coverage = external
	r.discarded = true
}

crypto_reassembly_bytes :: proc(r: ^Crypto_Reassembly) -> ([]u8, Crypto_Error) {
	if r == nil || r.discarded {
		return nil, .Discarded
	}

	return r.buf[:r.contiguous], .None
}

// Independent preview storage must not overlap either source plane or owner.
// Default-sized previews own coverage inline; larger previews supply coverage.
crypto_reassembly_clone :: proc(
	dst,
	source: ^Crypto_Reassembly,
	storage: []u8,
	coverage: []u8 = nil,
) -> Crypto_Error {
	if dst == nil || source == nil {
		return .Invalid_Input
	}

	if source.discarded {
		return .Discarded
	}

	if len(storage) < len(source.buf) {
		return .Cap_Overflow
	}

	need := crypto_reassembly_coverage_size(len(source.buf))
	external: []u8
	if len(coverage) > 0 {
		if len(coverage) < need {
			return .Coverage_Required
		}

		external = coverage[:need]
	} else if need > CRYPTO_INLINE_COVERAGE_BYTES {
		return .Coverage_Required
	}

	data := storage[:len(source.buf)]
	source_map := crypto_reassembly_coverage(source)

	if len(source_map) != need {
		return .Invalid_Input
	}

	source_state := crypto_reassembly_state_bytes(source)
	target_state := crypto_reassembly_state_bytes(dst)

	if bytes.alias(source_state, target_state) { return .Invalid_Input }
	if bytes.alias(data, source_state) { return .Invalid_Input }
	if bytes.alias(external, source_state) { return .Invalid_Input }
	if bytes.alias(target_state, source.buf) { return .Invalid_Input }
	if bytes.alias(target_state, source_map) { return .Invalid_Input }
	if bytes.alias(data, source.buf) { return .Invalid_Input }
	if bytes.alias(data, source_map) { return .Invalid_Input }
	if bytes.alias(external, source.buf) { return .Invalid_Input }
	if bytes.alias(external, source_map) { return .Invalid_Input }

	if e := crypto_reassembly_init(dst, data, external); e != .None {
		return e
	}

	copy(dst.buf, source.buf)
	copy(crypto_reassembly_coverage(dst), source_map)
	dst.span_count = source.span_count
	dst.contiguous = source.contiguous
	dst.received_bytes = source.received_bytes
	return .None
}

crypto_coverage_has :: proc(bits: []u8, offset: int) -> bool {
	return bits[offset / 8] & (u8(1) << uint(offset % 8)) != 0
}

// Identical overlap is idempotent. Validate every overlapping byte before the
// memmove, then update coverage in linear time. Fragment count is not a resource.
crypto_reassembly_write :: proc(r: ^Crypto_Reassembly, offset: u64, data: []u8) -> Crypto_Error {
	if r == nil || r.discarded {
		return .Discarded
	}

	if offset > u64(len(r.buf)) || u64(len(data)) > u64(len(r.buf)) - offset {
		crypto_reassembly_discard(r)
		return .Cap_Overflow
	}

	if len(data) == 0 {
		return .None
	}

	bits := crypto_reassembly_coverage(r)

	if len(bits) != crypto_reassembly_coverage_size(len(r.buf)) {
		crypto_reassembly_discard(r)
		return .Coverage_Required
	}

	start := int(offset)
	end := start + len(data)

	for position in start ..< end {
		if crypto_coverage_has(bits, position) && r.buf[position] != data[position - start] {
			crypto_reassembly_discard(r)
			return .Overlap_Mismatch
		}
	}

	copy(r.buf[start:end], data)
	for position in start ..< end {
		if crypto_coverage_has(bits, position) {
			continue
		}

		left := position > 0 && crypto_coverage_has(bits, position - 1)
		right := position + 1 < len(r.buf) && crypto_coverage_has(bits, position + 1)

		if left && right {
			r.span_count -= 1
		} else if !left && !right {
			r.span_count += 1
		}

		bits[position / 8] |= u8(1) << uint(position % 8)
		r.received_bytes += 1
	}

	for r.contiguous < len(r.buf) && crypto_coverage_has(bits, r.contiguous) { r.contiguous += 1 }
	return .None
}

// One CRYPTO frame at the front of src. data borrows src.
crypto_frame_decode :: proc(src: []u8) -> (offset: u64, data: []u8, consumed: int, err: Error) {
	typ, w, e := varint_decode(src)

	if e != .None {
		return 0, nil, 0, e
	}

	if typ != 6 {
		return 0, nil, 0, .Invalid_Input
	}

	p := w
	offset, w, e = varint_decode(src[p:])
	if e != .None {
		return 0, nil, 0, e
	}

	p += w
	length: u64
	length, w, e = varint_decode(src[p:])
	if e != .None {
		return 0, nil, 0, e
	}

	p += w
	if length > u64(len(src) - p) {
		return 0, nil, 0, .Truncated
	}

	n := int(length)

	return offset, src[p:p + n], p + n, .None
}

// Server read keys come only from the TLS engine's admitted early-secret event.
handshake_install_zero_rtt_read :: proc(h: ^Handshake, traffic_secret: []u8) -> Session_Error {
	if h == nil { return .Invalid_State }
	if h.failed { return .Invalid_State }
	if h.role != .Server { return .Invalid_State }
	if len(traffic_secret) != 32 { return .Invalid_State }
	if h.zero_rtt_read.initialized { return .Invalid_State }

	secret: [32]u8
	copy(secret[:], traffic_secret)
	defer crypto.zero_explicit(&secret, size_of(secret))
	keys, e := tls.quic_packet_keys_derive(secret, .Application)
	defer tls.quic_direction_keys_clear(&keys)
	if e != nil {
		return .Invalid_State
	}

	if packet_keys_set_aes(
		&h.zero_rtt_read,
		keys.key[:],
		keys.iv[:],
		keys.hp[:],
		keys.secret[:],
		false,
	) != .None {
		return .Invalid_State
	}

	h.zero_rtt_read.zero_rtt = true
	h.have_zero_rtt = true
	return .None
}

handshake_discard_zero_rtt :: proc(h: ^Handshake) {
	if h != nil {
		packet_keys_clear(&h.zero_rtt_write)
		packet_keys_clear(&h.zero_rtt_read)
		h.have_zero_rtt = false
	}
}

handshake_zero_rtt_header_protection_apply :: proc(
	h: ^Handshake,
	packet: []u8,
) -> Protection_Error {
	if h == nil || h.failed || h.role != .Client || !h.have_zero_rtt {
		return .Invalid_Keys
	}

	return header_protection_apply(packet, &h.zero_rtt_write, .Zero_RTT)
}

handshake_zero_rtt_header_protection_remove :: proc(
	h: ^Handshake,
	packet: []u8,
) -> Protection_Error {
	if h == nil || h.failed || h.role != .Server || !h.have_zero_rtt {
		return .Invalid_Keys
	}

	return header_protection_remove(packet, &h.zero_rtt_read, .Zero_RTT)
}

handshake_zero_rtt_payload_seal :: proc(
	h: ^Handshake,
	dst,
	header,
	plain: []u8,
	pn: u64,
) -> (int, Protection_Error) {
	if h == nil || h.failed || h.role != .Client || !h.have_zero_rtt {
		return 0, .Invalid_Keys
	}

	return payload_seal(dst, header, plain, &h.zero_rtt_write, pn)
}

handshake_zero_rtt_payload_open :: proc(
	h: ^Handshake,
	dst,
	header,
	cipher: []u8,
	pn: u64,
) -> (int, Protection_Error) {
	if h == nil || h.failed || h.role != .Server || !h.have_zero_rtt {
		return 0, .Invalid_Keys
	}

	return payload_open(dst, header, cipher, &h.zero_rtt_read, pn)
}

handshake_remember_ticket :: proc(
	h: ^Handshake,
	message: []u8,
	session: ^tls.Session,
	scope: tls.Quic_Session_Scope,
	now: time.Time,
) -> tls.Error {
	if h == nil || h.failed || !h.peer_authenticated || !h.have_resumption_master {
		return tls.General_Error.Invalid_Config
	}

	scope := scope
	scope.peer_not_after = h.peer_not_after
	return tls.quic_session_remember(session, h.resumption_master, message, scope, now)
}

// Matches the bounded TLS QUIC-extension profile. No allocation or retained
// slices: the binding validates before publishing any parameter side effects.
TRANSPORT_PARAMETERS_MAX :: 1024

Transport_Parameter_Error :: enum {
	None,
	Malformed,
	Duplicate,
	Role,
	Missing,
	CID_Mismatch,
	Range,
	Limit,
	Invalid_Context,
}

Transport_Parameter_Context :: struct {
	sender:                                                      Role,
	initial_source_id, original_destination_id, retry_source_id: []u8,
	retry_used:                                                  bool,
}

transport_parameters_validate :: proc(
	src: []u8,
	ctx: Transport_Parameter_Context,
) -> Transport_Parameter_Error {
	if ctx.sender != .Client && ctx.sender != .Server { return .Invalid_Context }
	if len(ctx.initial_source_id) > 20 { return .Invalid_Context }
	if len(ctx.original_destination_id) > 20 { return .Invalid_Context }
	if len(ctx.retry_source_id) > 20 { return .Invalid_Context }
	if ctx.sender == .Server && len(ctx.original_destination_id) < 8 { return .Invalid_Context }

	if ctx.sender == .Server && ctx.retry_used && len(ctx.retry_source_id) == 0 {
		return .Invalid_Context
	}

	if len(src) > TRANSPORT_PARAMETERS_MAX {
		return .Limit
	}

	seen: [TRANSPORT_PARAMETERS_MAX / 2]u64
	count := 0
	at := 0
	have_source, have_original, have_retry := false, false, false
	preferred_id, preferred_token, reset_token: []u8
	for at < len(src) {
		id, in_n, ie := varint_decode(src[at:])

		if ie != .None {
			return .Malformed
		}

		at += in_n
		size, sn, se := varint_decode(src[at:])

		if se != .None {
			return .Malformed
		}

		at += sn
		if size > u64(len(src) - at) {
			return .Malformed
		}

		if count == len(seen) {
			return .Limit
		}

		for previous in seen[:count] {
			if previous == id {
				return .Duplicate
			}
		}

		seen[count] = id
		count += 1
		value := src[at:at + int(size)]
		at += int(size)
		if ctx.sender == .Client && (id == 0 || id == 2 || id == 0x0d || id == 0x10) {
			return .Role
		}

		switch id {
		case 0:
			if len(value) > 20 {
				return .Range
			}

			if string(value) != string(ctx.original_destination_id) {
				return .CID_Mismatch
			}

			have_original = true
		case 0x0f:
			if len(value) > 20 {
				return .Range
			}

			if string(value) != string(ctx.initial_source_id) {
				return .CID_Mismatch
			}

			have_source = true
		case 0x10:
			if !ctx.retry_used {
				return .Role
			}

			if len(value) > 20 {
				return .Range
			}

			if string(value) != string(ctx.retry_source_id) {
				return .CID_Mismatch
			}

			have_retry = true
		case 2:
			if len(value) != 16 || len(ctx.initial_source_id) == 0 {
				return .Range
			}

			reset_token = value
		case 0x0c:
			if len(value) != 0 {
				return .Malformed
			}
		case 0x0d:
			if len(ctx.initial_source_id) == 0 || len(value) < 42 {
				return .Range
			}

			n := int(value[24])

			if n < 1 || n > 20 || len(value) != 41 + n {
				return .Malformed
			}

			preferred_id = value[25:25 + n]
			preferred_token = value[25 + n:]
		case 1, 3, 4, 5, 6, 7, 8, 9, 0x0a, 0x0b, 0x0e:
			integer, n, e := varint_decode(value)

			if e != .None || n != len(value) {
				return .Malformed
			}

			if id == 3 && integer < 1200 { return .Range }
			if id == 8 && integer > u64(1) << 60 { return .Range }
			if id == 9 && integer > u64(1) << 60 { return .Range }
			if id == 0x0a && integer > 20 { return .Range }
			if id == 0x0b && integer >= u64(1) << 14 { return .Range }
			if id == 0x0e && integer < 2 { return .Range }
		}
	}

	if len(preferred_id) > 0 &&
	   (string(preferred_id) == string(ctx.initial_source_id) ||
			   len(reset_token) > 0 && string(preferred_token) == string(reset_token)) {
		return .CID_Mismatch
	}

	if !have_source || ctx.sender == .Server && (!have_original || ctx.retry_used && !have_retry) {
		return .Missing
	}

	return .None
}
