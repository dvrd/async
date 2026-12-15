package quic

import "core:crypto"
import "core:crypto/aes"
import "core:crypto/hmac"
import "core:encoding/endian"
import "core:net"
import "core:sync"

// RFC 9001 section 5.8. v1 fixed key and nonce. Not a traffic secret.
RETRY_INTEGRITY_KEY :: [16]u8 {
	0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
}

RETRY_INTEGRITY_NONCE :: [12]u8 {
	0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
}

RETRY_PSEUDO_CAP :: 2048

// original_destination_id is the DCID of the Initial that triggered this Retry.
// retry_without_tag is the Retry header and token, excluding the 16-byte tag.
retry_integrity_tag :: proc(
	dst_tag, original_destination_id, retry_without_tag: []u8,
	implementation := aes.DEFAULT_IMPLEMENTATION,
) -> Protection_Error {
	if implementation != .Portable && implementation != .Hardware {
		return .Invalid_Implementation
	}

	if len(original_destination_id) > 20 {
		return .Invalid_Connection_ID
	}

	if len(dst_tag) < 16 {
		return .Destination_Undersized
	}

	pseudo: [RETRY_PSEUDO_CAP]u8
	defer crypto.zero_explicit(&pseudo, size_of(pseudo))
	n := 1 + len(original_destination_id) + len(retry_without_tag)

	if n > len(pseudo) {
		return .Invalid_Length
	}

	pseudo[0] = u8(len(original_destination_id))
	copy(pseudo[1:], original_destination_id)
	copy(pseudo[1 + len(original_destination_id):], retry_without_tag)
	key := RETRY_INTEGRITY_KEY
	nonce := RETRY_INTEGRITY_NONCE
	defer crypto.zero_explicit(&key, size_of(key))
	defer crypto.zero_explicit(&nonce, size_of(nonce))
	ctx: aes.Context_GCM
	aes.init_gcm(&ctx, key[:], implementation)
	defer aes.reset_gcm(&ctx)
	empty: []u8
	aes.seal_gcm(&ctx, empty, dst_tag[:16], nonce[:], pseudo[:n], empty)
	return .None
}

// retry_packet includes its 16-byte tag. Failure leaves no tag copy behind.
retry_integrity_verify :: proc(
	original_destination_id, retry_packet: []u8,
	implementation := aes.DEFAULT_IMPLEMENTATION,
) -> Protection_Error {
	if len(retry_packet) < 16 {
		return .Invalid_Length
	}

	tag: [16]u8
	defer crypto.zero_explicit(&tag, size_of(tag))
	body := retry_packet[:len(retry_packet) - 16]

	if e := retry_integrity_tag(tag[:], original_destination_id, body, implementation); e != .None {
		return e
	}

	if crypto.compare_constant_time(tag[:], retry_packet[len(retry_packet) - 16:]) != 1 {
		return .Authentication_Failed
	}

	return .None
}

// Retry tokens carry public connection metadata; the MAC authenticates it and
// the exact remote endpoint. Keys are supplied by the application, never fixed.
// A store must stay at a stable address. Do not copy it after initialization.
RETRY_TOKEN_CAP :: 91
RETRY_TOKEN_KEY_BYTES :: 32
RETRY_TOKEN_MAX_AGE :: i64(3600)

Retry_Token_Error :: enum {
	None,
	Invalid,
	Destination_Undersized,
	Authentication,
	Expired,
	Clock,
	// retry_token_refuse: the store's budget of refusals is spent for now.
	Limited,
}

// The budget of retry_token_refuse replies a store sends: a burst, then this
// many a second.
RETRY_REFUSAL_BURST :: 64
RETRY_REFUSAL_PER_SECOND :: 64

Retry_Claims :: struct {
	original_destination_id:     [20]u8,
	original_destination_id_len: int,
	retry_source_id:             [20]u8,
	retry_source_id_len:         int,
	issued_at:                   i64,
}

Retry_Key :: struct {
	present: bool,
	id:      u64,
	secret:  [RETRY_TOKEN_KEY_BYTES]u8,
	expires: i64,
}

Retry_Tokens :: struct {
	_mutex:              sync.Mutex,
	_initialized:        bool,
	_current, _previous: Retry_Key,
	_max_age, _last_now: i64,
	_refusals:           Reset_Rate,
}

// now and max_age are Unix seconds. A now below one already seen counts as
// that one: a wall-clock step back does not refuse tokens.
// One previous key is retained for max_age after rotation. Rotating again evicts
// the older key; callers needing uninterrupted validity must space rotations.
retry_tokens_init :: proc(
	store: ^Retry_Tokens,
	secret: []u8,
	key_id: u64,
	max_age,
	now: i64,
) -> Retry_Token_Error {
	if store == nil { return .Invalid }
	if len(secret) != RETRY_TOKEN_KEY_BYTES { return .Invalid }
	if max_age <= 0 { return .Invalid }
	if max_age > RETRY_TOKEN_MAX_AGE { return .Invalid }
	if now < 0 { return .Invalid }
	if now > max(i64) - max_age { return .Invalid }

	sync.mutex_lock(&store._mutex)
	defer sync.mutex_unlock(&store._mutex)
	if store._initialized {
		return .Invalid
	}

	store._current = {
		present = true,
		id      = key_id,
	}

	copy(store._current.secret[:], secret)
	store._previous = {}
	store._max_age = max_age
	store._last_now = now
	store._initialized = true
	return .None
}

retry_tokens_rotate :: proc(
	store: ^Retry_Tokens,
	secret: []u8,
	key_id: u64,
	now: i64,
) -> Retry_Token_Error {
	if store == nil || len(secret) != RETRY_TOKEN_KEY_BYTES {
		return .Invalid
	}

	sync.mutex_lock(&store._mutex)
	defer sync.mutex_unlock(&store._mutex)
	if !store._initialized { return .Invalid }
	if now < 0 { return .Invalid }

	clamped := max(now, store._last_now)

	if clamped > max(i64) - store._max_age { return .Invalid }
	if key_id == store._current.id { return .Invalid }
	if store._previous.present && key_id == store._previous.id { return .Invalid }

	replacement: [RETRY_TOKEN_KEY_BYTES]u8
	copy(replacement[:], secret)
	defer crypto.zero_explicit(&replacement, size_of(replacement))
	crypto.zero_explicit(&store._previous, size_of(store._previous))
	store._previous = store._current
	store._previous.expires = clamped + store._max_age
	store._current = {
		present = true,
		id      = key_id,
	}

	copy(store._current.secret[:], replacement[:])
	store._last_now = clamped
	return .None
}

retry_tokens_destroy :: proc(store: ^Retry_Tokens) {
	if store == nil {
		return
	}

	sync.mutex_lock(&store._mutex)
	defer sync.mutex_unlock(&store._mutex)
	crypto.zero_explicit(&store._current, size_of(store._current))
	crypto.zero_explicit(&store._previous, size_of(store._previous))
	store._initialized = false
	store._max_age = 0
	store._last_now = 0
}

retry_endpoint :: proc(dst: []u8, peer: net.Endpoint) -> (int, bool) {
	if len(dst) < 19 || peer.port < 0 || peer.port > 65535 {
		return 0, false
	}

	dst[1] = u8(peer.port >> 8)
	dst[2] = u8(peer.port)
	switch a in peer.address {
	case net.IP4_Address:
		dst[0] = 4
		for b, i in a { dst[3 + i] = b }; return 7, true
	case net.IP6_Address:
		dst[0] = 6
		for word, i in a { dst[3 + i * 2] = u8(word >> 8); dst[4 + i * 2] = u8(word) }
		return 19, true
	}

	return 0, false
}

retry_token_mac :: proc(tag: []u8, payload, endpoint, key: []u8) {
	ctx: hmac.Context
	hmac.init(&ctx, .SHA256, key)
	hmac.update(&ctx, transmute([]u8)string("odin/quic/v1/retry-token/v1"))
	hmac.update(&ctx, endpoint)
	hmac.update(&ctx, payload)
	hmac.final(&ctx, tag)
}

retry_token_issue :: proc(
	store: ^Retry_Tokens,
	dst: []u8,
	peer: net.Endpoint,
	original_destination_id, retry_source_id: []u8,
	now: i64,
) -> (
	int,
	Retry_Token_Error,
) {
	endpoint: [19]u8
	en, valid := retry_endpoint(endpoint[:], peer)

	if store == nil { return 0, .Invalid }
	if !valid { return 0, .Invalid }
	if len(original_destination_id) < 8 { return 0, .Invalid }
	if len(original_destination_id) > 20 { return 0, .Invalid }
	if len(retry_source_id) == 0 { return 0, .Invalid }
	if len(retry_source_id) > 20 { return 0, .Invalid }
	if string(original_destination_id) == string(retry_source_id) { return 0, .Invalid }

	n := 19 + len(original_destination_id) + len(retry_source_id) + 32

	if len(dst) < n {
		return 0, .Destination_Undersized
	}

	key: Retry_Key
	defer crypto.zero_explicit(&key, size_of(key))
	clamped: i64
	{
		sync.mutex_lock(&store._mutex)
		defer sync.mutex_unlock(&store._mutex)
		if !store._initialized {
			return 0, .Invalid
		}

		clamped = max(now, store._last_now)
		store._last_now = clamped
		key = store._current
	}

	token: [RETRY_TOKEN_CAP]u8
	token[0] = 1
	endian.put_u64(token[1:9], .Big, key.id)
	endian.put_u64(token[9:17], .Big, u64(clamped))
	token[17] = u8(len(original_destination_id))
	copy(token[18:], original_destination_id)
	at := 18 + len(original_destination_id)
	token[at] = u8(len(retry_source_id))
	at += 1
	at += copy(token[at:], retry_source_id)
	retry_token_mac(token[at:at + 32], token[:at], endpoint[:en], key.secret[:])
	copy(dst[:n], token[:n])
	return n, .None
}

retry_token_open :: proc(
	store: ^Retry_Tokens,
	token: []u8,
	peer: net.Endpoint,
	retry_source_id: []u8,
	now: i64,
) -> (
	Retry_Claims,
	Retry_Token_Error,
) {
	endpoint: [19]u8
	en, valid := retry_endpoint(endpoint[:], peer)

	if store == nil || !valid || len(token) < 60 || len(token) > RETRY_TOKEN_CAP || token[0] != 1 {
		return {}, .Invalid
	}

	original_n := int(token[17])
	at := 18 + original_n

	if original_n < 8 || original_n > 20 || at >= len(token) - 32 {
		return {}, .Invalid
	}

	retry_n := int(token[at])
	at += 1
	if retry_n == 0 { return {}, .Invalid }
	if retry_n > 20 { return {}, .Invalid }
	if at + retry_n + 32 != len(token) { return {}, .Invalid }
	if len(retry_source_id) != retry_n { return {}, .Invalid }

	key_id, _ := endian.get_u64(token[1:9], .Big)
	issued, _ := endian.get_u64(token[9:17], .Big)
	key: Retry_Key
	defer crypto.zero_explicit(&key, size_of(key))
	age: i64
	clamped: i64
	{
		sync.mutex_lock(&store._mutex)
		defer sync.mutex_unlock(&store._mutex)
		if !store._initialized {
			return {}, .Invalid
		}

		clamped = max(now, store._last_now)
		store._last_now = clamped
		age = store._max_age
		if key_id == store._current.id {
			key = store._current
		} else if store._previous.present &&
		          key_id == store._previous.id &&
		          clamped < store._previous.expires {
			key = store._previous
		} else {
			return {}, .Authentication
		}
	}

	tag: [32]u8
	defer crypto.zero_explicit(&tag, size_of(tag))
	payload_n := len(token) - 32
	retry_token_mac(tag[:], token[:payload_n], endpoint[:en], key.secret[:])
	if crypto.compare_constant_time(tag[:], token[payload_n:]) != 1 { return {}, .Authentication }

	if crypto.compare_constant_time(token[at:at + retry_n], retry_source_id) != 1 {
		return {}, .Authentication
	}

	if issued > u64(clamped) {
		return {}, .Clock
	}

	if u64(clamped) - issued >= u64(age) {
		return {}, .Expired
	}

	claims := Retry_Claims {
		issued_at                   = i64(issued),
		original_destination_id_len = original_n,
		retry_source_id_len         = retry_n,
	}

	copy(claims.original_destination_id[:], token[18:18 + original_n])
	copy(claims.retry_source_id[:], token[at:at + retry_n])
	return claims, .None
}

// retry_token_refuse writes the reply to a client Initial whose token
// retry_token_open authenticated as this store's but refused as .Expired: an
// Initial packet with CONNECTION_CLOSE(INVALID_TOKEN), protected with the
// Initial keys of the client's Destination Connection ID, sent without
// keeping any state (RFC 9000 section 8.1.2: the server "SHOULD immediately
// close ... the connection with an INVALID_TOKEN error"). The client stops at
// once instead of waiting out its handshake timeout, since it must ignore a
// second Retry. A token that does not authenticate is taken as absent
// instead (section 8.1.3). Replies are limited to RETRY_REFUSAL_BURST, then
// RETRY_REFUSAL_PER_SECOND; past that the result is .Limited and nothing is
// written. now is Unix seconds, as for the other procedures of the store.
retry_token_refuse :: proc(
	store: ^Retry_Tokens,
	dst: []u8,
	client_destination_id, client_source_id: []u8,
	now: i64,
) -> (
	int,
	Retry_Token_Error,
) {
	if store == nil || len(client_destination_id) > 20 || len(client_source_id) > 20 {
		return 0, .Invalid
	}

	if len(dst) < initial_close_size(client_destination_id, client_source_id) {
		return 0, .Destination_Undersized
	}

	{
		sync.mutex_lock(&store._mutex)
		defer sync.mutex_unlock(&store._mutex)
		if !store._initialized {
			return 0, .Invalid
		}

		clamped := max(now, store._last_now)

		if clamped > max(i64) / 1000 {
			return 0, .Clock
		}

		store._last_now = clamped
		if !reset_rate_take(
			&store._refusals,
			RETRY_REFUSAL_PER_SECOND,
			RETRY_REFUSAL_BURST,
			clamped * 1000,
		) {
			return 0, .Limited
		}
	}

	return initial_close_seal(dst, client_destination_id, client_source_id, 0x0b)
}

// The octets initial_close_seal writes for these connection IDs.
initial_close_size :: proc(client_destination_id, client_source_id: []u8) -> int {
	header: [64]u8
	hn, _, he := long_header_encode_v1(
		header[:],
		{
			kind = .Initial,
			destination_id = client_source_id,
			source_id = client_destination_id,
			packet_number_length = 1,
			ciphertext_length = 4 + 16,
		},
	)
	assert(he == .None, "a long header of IDs within 20 octets")

	return hn + 4 + 16
}

// An Initial packet carrying CONNECTION_CLOSE of type 0x1c with the
// transport error code (one octet, under 64: INVALID_TOKEN 0x0b,
// CONNECTION_REFUSED 0x02), no frame type and no reason, protected with the
// Initial keys of the client's Destination Connection ID and addressed back
// to its Source Connection ID: a server's answer to a handshake it keeps no
// state for. Not ack-eliciting, so the datagram needs no padding (RFC 9000
// section 14.1). Written into dst, which it neither keeps nor grows.
initial_close_seal :: proc(
	dst, client_destination_id, client_source_id: []u8,
	code: u8,
) -> (
	int,
	Retry_Token_Error,
) {
	assert(code < 64, "a one-octet varint")

	if len(client_destination_id) > 20 || len(client_source_id) > 20 {
		return 0, .Invalid
	}

	frame := [4]u8{ 0x1c, code, 0x00, 0x00 }
	header: [64]u8
	hn, _, he := long_header_encode_v1(
		header[:],
		{
			kind = .Initial,
			destination_id = client_source_id,
			source_id = client_destination_id,
			packet_number_length = 1,
			ciphertext_length = u64(len(frame) + 16),
		},
	)
	if he != .None {
		return 0, .Invalid
	}

	if len(dst) < hn + len(frame) + 16 {
		return 0, .Destination_Undersized
	}

	pair, ke := initial_keys_derive_v1(client_destination_id)
	defer initial_key_pair_clear(&pair)
	if ke != .None {
		return 0, .Invalid
	}

	copy(dst[:hn], header[:hn])
	n, se := initial_payload_seal(dst[hn:], header[:hn], frame[:], &pair.server, 0)

	if se != .None || initial_header_protection_apply(dst[:hn + n], &pair.server) != .None {
		return 0, .Invalid
	}

	return hn + n, .None
}

retry_tokens_max_age :: proc(store: ^Retry_Tokens) -> i64 {
	if store == nil {
		return 0
	}

	sync.mutex_lock(&store._mutex)
	defer sync.mutex_unlock(&store._mutex)
	if !store._initialized {
		return 0
	}

	return store._max_age
}

RESET_CID_LEN :: 16
RESET_LEASES :: 256
RESET_PEERS :: 32

Reset_Error :: enum {
	None,
	Invalid,
	Clock,
	Busy,
	Capacity,
	Unknown_Key,
	Limited,
	Discarded,
}

Reset_Config :: struct {
	retention_ms:                i64,
	burst, per_second:           u32,
	peer_burst, peer_per_second: u32,
}

Reset_CID_Lease :: struct {
	id, generation: u64,
	held:           bool,
	token:          [16]u8,
	owner:          rawptr,
}

Reset_Key :: struct {
	present:      bool,
	id:           u16,
	generation:   u64,
	secret:       [32]u8,
	refs:         int,
	retain_until: i64,
}

Reset_Lease_Record :: struct {
	used:           bool,
	id, generation: u64,
}

Reset_Rate :: struct {
	used:   bool,
	peer:   net.Endpoint,
	tokens: u64,
	at:     i64,
}

Reset_Secrets :: struct {
	_mutex:                        sync.Mutex,
	_initialized:                  bool,
	_config:                       Reset_Config,
	_current, _previous:           Reset_Key,
	_next_generation, _next_lease: u64,
	_leases:                       [RESET_LEASES]Reset_Lease_Record,
	_peers:                        [RESET_PEERS]Reset_Rate,
	_global:                       Reset_Rate,
	_last_now:                     i64,
}

reset_secrets_init :: proc(
	s: ^Reset_Secrets,
	secret: []u8,
	key_id: u16,
	config: Reset_Config,
	now_unix_ms: i64,
) -> Reset_Error {
	cfg := config

	if cfg.retention_ms == 0 {
		cfg.retention_ms = 3_600_000
	}

	if cfg.burst == 0 {
		cfg.burst = 64
	}

	if cfg.per_second == 0 {
		cfg.per_second = 32
	}

	if cfg.peer_burst == 0 {
		cfg.peer_burst = 4
	}

	if cfg.peer_per_second == 0 {
		cfg.peer_per_second = 2
	}

	if s == nil { return .Invalid }
	if len(secret) != 32 { return .Invalid }
	if cfg.retention_ms <= 0 { return .Invalid }
	if cfg.retention_ms > 86_400_000 { return .Invalid }
	if cfg.burst == 0 { return .Invalid }
	if cfg.per_second == 0 { return .Invalid }
	if cfg.peer_burst == 0 { return .Invalid }
	if cfg.peer_per_second == 0 { return .Invalid }
	if now_unix_ms < 0 { return .Invalid }
	if now_unix_ms > max(i64) - cfg.retention_ms { return .Invalid }

	sync.mutex_lock(&s._mutex)
	defer sync.mutex_unlock(&s._mutex)
	if s._initialized {
		return .Invalid
	}

	s._config = cfg
	s._current = Reset_Key {
		present    = true,
		id         = key_id,
		generation = 1,
	}

	copy(s._current.secret[:], secret)
	s._previous = {}
	s._next_generation = 2
	s._next_lease = 1
	s._leases = {}
	s._peers = {}
	s._global = Reset_Rate {
		used   = true,
		tokens = u64(cfg.burst) * 1000,
		at     = now_unix_ms,
	}

	s._last_now = now_unix_ms
	s._initialized = true
	return .None
}

// A now below one already seen counts as that one. Returns the time to use.
reset_clock :: proc(s: ^Reset_Secrets, now: i64) -> (i64, Reset_Error) {
	if !s._initialized {
		return 0, .Invalid
	}

	clamped := max(now, s._last_now)

	if clamped > max(i64) - s._config.retention_ms {
		return 0, .Clock
	}

	s._last_now = clamped
	return clamped, .None
}

reset_secrets_rotate :: proc(
	s: ^Reset_Secrets,
	secret: []u8,
	key_id: u16,
	now_unix_ms: i64,
) -> Reset_Error {
	if s == nil || len(secret) != 32 {
		return .Invalid
	}

	sync.mutex_lock(&s._mutex)
	defer sync.mutex_unlock(&s._mutex)
	now, e := reset_clock(s, now_unix_ms)

	if e != .None {
		return e
	}

	if s._next_generation == 0 {
		return .Capacity
	}

	if key_id == s._current.id || s._previous.present && key_id == s._previous.id {
		return .Invalid
	}

	if s._previous.present && (s._previous.refs > 0 || now < s._previous.retain_until) {
		return .Busy
	}

	replacement: [32]u8
	copy(replacement[:], secret)
	defer crypto.zero_explicit(&replacement, size_of(replacement))
	crypto.zero_explicit(&s._previous, size_of(s._previous))
	s._previous = s._current
	s._previous.retain_until = max(s._previous.retain_until, now + s._config.retention_ms)
	s._current = Reset_Key {
		present    = true,
		id         = key_id,
		generation = s._next_generation,
	}

	s._next_generation += 1
	copy(s._current.secret[:], replacement[:])
	return .None
}

reset_secrets_destroy :: proc(s: ^Reset_Secrets) -> Reset_Error {
	if s == nil {
		return .Invalid
	}

	sync.mutex_lock(&s._mutex)
	defer sync.mutex_unlock(&s._mutex)
	if s._current.refs > 0 || s._previous.refs > 0 {
		return .Busy
	}

	crypto.zero_explicit(&s._current, size_of(s._current))
	crypto.zero_explicit(&s._previous, size_of(s._previous))
	crypto.zero_explicit(&s._leases, size_of(s._leases))
	s._initialized = false
	return .None
}

reset_secrets_retention_ms :: proc(s: ^Reset_Secrets) -> i64 {
	if s == nil {
		return 0
	}

	sync.mutex_lock(&s._mutex)
	defer sync.mutex_unlock(&s._mutex)
	if !s._initialized {
		return 0
	}

	return s._config.retention_ms
}

reset_key :: proc(s: ^Reset_Secrets, cid: []u8, now: i64) -> ^Reset_Key {
	if len(cid) != RESET_CID_LEN {
		return nil
	}

	id := u16(cid[0]) << 8 | u16(cid[1])

	if s._current.present && s._current.id == id {
		return &s._current
	}

	if s._previous.present &&
	   s._previous.id == id &&
	   (s._previous.refs > 0 || now <= s._previous.retain_until) {
		return &s._previous
	}

	return nil
}

reset_token :: proc(key: ^Reset_Key, cid: []u8) -> [16]u8 {
	h: hmac.Context
	hmac.init(&h, .SHA256, key.secret[:])
	defer crypto.zero_explicit(&h, size_of(h))
	hmac.update(&h, transmute([]u8)string("odin.quic.v1.stateless-reset\x00"))
	hmac.update(&h, []u8{ u8(len(cid)) })
	hmac.update(&h, cid)
	digest: [32]u8
	hmac.final(&h, digest[:])
	defer crypto.zero_explicit(&digest, size_of(digest))
	token: [16]u8
	copy(token[:], digest[:16])
	return token
}

reset_cid_random :: proc(s: ^Reset_Secrets, dst: []u8, now_unix_ms: i64) -> Reset_Error {
	if s == nil || len(dst) != RESET_CID_LEN {
		return .Invalid
	}

	sync.mutex_lock(&s._mutex)
	defer sync.mutex_unlock(&s._mutex)
	now, e := reset_clock(s, now_unix_ms)

	if e != .None {
		return e
	}

	crypto.rand_bytes(dst)
	dst[0] = u8(s._current.id >> 8)
	dst[1] = u8(s._current.id)
	s._current.retain_until = max(s._current.retain_until, now + s._config.retention_ms)
	return .None
}

reset_cid_acquire :: proc(
	s: ^Reset_Secrets,
	cid: []u8,
	now_unix_ms: i64,
) -> (Reset_CID_Lease, Reset_Error) {
	if s == nil {
		return {}, .Invalid
	}

	sync.mutex_lock(&s._mutex)
	defer sync.mutex_unlock(&s._mutex)
	now, e := reset_clock(s, now_unix_ms)

	if e != .None {
		return {}, e
	}

	key := reset_key(s, cid, now)

	if key == nil {
		return {}, .Unknown_Key
	}

	for &record in s._leases {
		if !record.used {
			if s._next_lease == 0 {
				return {}, .Capacity
			}

			record = Reset_Lease_Record {
				used       = true,
				id         = s._next_lease,
				generation = key.generation,
			}

			s._next_lease += 1
			key.refs += 1
			return Reset_CID_Lease {
					owner = s,
					id = record.id,
					generation = record.generation,
					held = true,
					token = reset_token(key, cid),
				},
				.None
		}
	}

	return {}, .Capacity
}

// A fresh connection id in dst, marked with shard (cid_mark), and its lease.
reset_cid_issue :: proc(
	s: ^Reset_Secrets,
	dst: []u8,
	now_unix_ms: i64,
	shard: Maybe(u8) = nil,
) -> (Reset_CID_Lease, Reset_Error) {
	if e := reset_cid_random(s, dst, now_unix_ms); e != .None {
		return {}, e
	}

	cid_mark(dst, shard)

	return reset_cid_acquire(s, dst, now_unix_ms)
}

reset_cid_release :: proc(
	s: ^Reset_Secrets,
	lease: ^Reset_CID_Lease,
	now_unix_ms: i64,
) -> Reset_Error {
	if s == nil || lease == nil || !lease.held || lease.owner != s {
		return .Invalid
	}

	sync.mutex_lock(&s._mutex)
	defer sync.mutex_unlock(&s._mutex)
	if !s._initialized {
		return .Invalid
	}

	now := min(max(now_unix_ms, s._last_now), max(i64) - s._config.retention_ms)
	s._last_now = now
	for &record in s._leases {
		if record.used && record.id == lease.id && record.generation == lease.generation {
			key: ^Reset_Key
			if record.generation == s._current.generation {
				key = &s._current
			} else if record.generation == s._previous.generation {
				key = &s._previous
			}

			if key == nil || key.refs <= 0 {
				return .Invalid
			}

			key.refs -= 1
			key.retain_until = max(key.retain_until, now + s._config.retention_ms)
			record = {}
			crypto.zero_explicit(lease, size_of(lease^))
			return .None
		}
	}

	return .Invalid
}

reset_rate_take :: proc(bucket: ^Reset_Rate, rate, burst: u32, now: i64) -> bool {
	elapsed := u64(now - bucket.at)
	ceiling := u64(burst) * 1000
	// Saturate before multiplying elapsed by rate.
	if elapsed >= ceiling / u64(rate) + 1 {
		bucket.tokens = ceiling
	} else {
		bucket.tokens = min(ceiling, bucket.tokens + elapsed * u64(rate))
	}

	bucket.at = now
	if bucket.tokens < 1000 {
		return false
	}

	bucket.tokens -= 1000
	return true
}

reset_packet :: proc(
	s: ^Reset_Secrets,
	dst, trigger: []u8,
	peer: net.Endpoint,
	now_unix_ms: i64,
) -> (
	int,
	Reset_Error,
) {
	if s == nil || peer.address == nil {
		return 0, .Invalid
	}

	if len(trigger) <= 21 || trigger[0] & 0xc0 != 0x40 || len(dst) < 21 {
		return 0, .Discarded
	}

	cid := trigger[1:1 + RESET_CID_LEN]
	sync.mutex_lock(&s._mutex)
	defer sync.mutex_unlock(&s._mutex)
	now, e := reset_clock(s, now_unix_ms)

	if e != .None {
		return 0, e
	}

	key := reset_key(s, cid, now)

	if key == nil {
		return 0, .Unknown_Key
	}

	if !reset_rate_take(&s._global, s._config.per_second, s._config.burst, now) {
		return 0, .Limited
	}

	index := -1
	oldest := 0

	for bucket, i in s._peers {
		if bucket.used && bucket.peer.address == peer.address {
			index = i
			break
		}

		if !bucket.used {
			oldest = i
		} else if s._peers[oldest].used && bucket.at < s._peers[oldest].at {
			oldest = i
		}
	}

	if index < 0 {
		index = oldest
		s._peers[index] = Reset_Rate {
			used   = true,
			peer   = peer,
			tokens = u64(s._config.peer_burst) * 1000,
			at     = now,
		}
	}

	if !reset_rate_take(&s._peers[index], s._config.peer_per_second, s._config.peer_burst, now) {
		return 0, .Limited
	}

	random: [1]u8
	crypto.rand_bytes(random[:])
	limit := min(min(43, len(trigger) - 1), len(dst))
	n := 21 + int(random[0]) % (limit - 20)
	token := reset_token(key, cid)
	crypto.rand_bytes(dst[:n - 16])
	dst[0] = (dst[0] & 0x3f) | 0x40
	copy(dst[n - 16:n], token[:])
	return n, .None
}
